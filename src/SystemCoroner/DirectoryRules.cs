using System.Globalization;

namespace SystemCoroner;

/// <summary>Changes that a domain controller records when a directory is prepared for, or used in, an attack.</summary>
/// <remarks>4662, 5136, 5137 and 5141 need directory service auditing. 4738, 4742 and 4794 are recorded by default.</remarks>
internal static class DirectoryRules
{
    private const string ValueAdded = "%%14674";

    // DS-Replication-Get-Changes-All and -In-Filtered-Set. DS-Replication-Get-Changes alone does not release secrets.
    private const string ReplicateAll = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2";
    private const string ReplicateFiltered = "89e95b76-444d-4c62-991a-0facbeda640c";

    private const int NoPreAuthentication = 0x10000;   // in the SAM representation used by 4738, not the directory one

    public static Finding? Evaluate(SecurityEvent e)
    {
        var by = SignalRules.Value(e, "SubjectUserName");
        var target = SignalRules.Value(e, "TargetUserName");
        switch (e.EventId)
        {
            case 4662 when Has(e, "Properties", ReplicateAll) || Has(e, "Properties", ReplicateFiltered):
                // Domain controllers and directory synchronisation do this all day. Their names can be imitated, so it is kept as Low.
                return new(SignalIds.CredentialTheft, LooksLikeService(e.Field("SubjectUserName")) ? SignalSeverity.Low : SignalSeverity.High, "T1003.006", $"{by} asked a domain controller to replicate password data.");

            case 4738 or 4742 when IsSet(e.Field("SidHistory")):
            case 4765:
                return new(SignalIds.DirectoryTampering, SignalSeverity.High, "T1134.005", $"The SID history of {target} was changed by {by}, which can grant it the rights of another account.");
            case 4742 when HasGlobalCatalogName(e.Field("ServicePrincipalNames")):
                return new(SignalIds.DirectoryTampering, SignalSeverity.Medium, "T1207", $"Computer {target} was given the service names of a domain controller by {by}.");
            case 4738 or 4742 when IsSet(e.Field("AllowedToDelegateTo")):
                return new(SignalIds.DirectoryTampering, SignalSeverity.Medium, "T1098", $"{target} was allowed to act for other users by {by}.");
            case 4738 when Bits(e, "NewUacValue") is { } now && (now & ~(Bits(e, "OldUacValue") ?? 0) & NoPreAuthentication) != 0:
                return new(SignalIds.DirectoryTampering, SignalSeverity.Medium, "T1558.004", $"Kerberos pre-authentication was turned off for {target} by {by}, so its password can be guessed offline.");

            case 4781 when e.Field("TargetSid")?.EndsWith("-500", StringComparison.Ordinal) == true:
                return new(SignalIds.DirectoryTampering, SignalSeverity.Medium, "T1078.003", $"The built-in administrator account was renamed by {by}.");
            case 4794:
                return new(SignalIds.DirectoryTampering, SignalSeverity.High, "T1098", $"The recovery password of a domain controller was set by {by}.");

            case 5136 when e.Field("OperationType") == ValueAdded:
                return Modified(e, by);
            case 5137:
                return Type(e) switch
                {
                    "ntdsdsa" or "server" => new(SignalIds.DirectoryTampering, SignalSeverity.Medium, "T1207", $"A domain controller was registered by {by}: {Name(e)}."),
                    "grouppolicycontainer" => new(SignalIds.DirectoryTampering, SignalSeverity.Medium, "T1484.001", $"A group policy was created by {by}: {Name(e)}."),
                    "trusteddomain" => new(SignalIds.DirectoryTampering, SignalSeverity.High, "T1484.002", $"A domain trust was created by {by}: {Name(e)}."),
                    _ => null,
                };
            case 5141 when Type(e) == "grouppolicycontainer":
                return new(SignalIds.DirectoryTampering, SignalSeverity.Medium, "T1484.001", $"A group policy was deleted by {by}: {Name(e)}.");
        }
        return null;
    }

    private static Finding? Modified(SecurityEvent e, string by)
    {
        var type = Type(e);
        var value = e.Field("AttributeValue");
        switch (e.Field("AttributeLDAPDisplayName")?.ToLowerInvariant())
        {
            case "sidhistory":
                return new(SignalIds.DirectoryTampering, SignalSeverity.High, "T1134.005", $"SID history was added to {Name(e)} by {by}, which can grant it the rights of another account.");
            case "serviceprincipalname" when type == "user":
                return new(SignalIds.DirectoryTampering, SignalSeverity.Medium, "T1098", $"User {Name(e)} was given a service name by {by}, so its password can be guessed offline.");
            case "serviceprincipalname" when HasGlobalCatalogName(value):
                return new(SignalIds.DirectoryTampering, SignalSeverity.Medium, "T1207", $"{Name(e)} was given the service names of a domain controller by {by}.");
            case "msds-allowedtoactonbehalfofotheridentity" or "msds-allowedtodelegateto":
                return new(SignalIds.DirectoryTampering, SignalSeverity.High, "T1098", $"The accounts that may act for other users on {Name(e)} were changed by {by}.");
            case "msds-keycredentiallink" when !IsItself(e):
                return new(SignalIds.DirectoryTampering, LooksLikeService(e.Field("SubjectUserName")) ? SignalSeverity.Medium : SignalSeverity.High, "T1098", $"A logon key was added to {Name(e)} by {by}.");

            // Whoever controls the domain object or AdminSDHolder controls every administrator.
            case "ntsecuritydescriptor":
                var severity = type == "domaindns" || e.Field("ObjectDN")?.StartsWith("CN=AdminSDHolder,", StringComparison.OrdinalIgnoreCase) == true ? SignalSeverity.High
                    : type is "user" or "group" or "computer" or "organizationalunit" or "container" ? SignalSeverity.Medium
                    : SignalSeverity.Low;
                return new(SignalIds.DirectoryTampering, severity, "T1222.001", $"The permissions of {Name(e)} were changed by {by}.");

            case "gplink":
                return new(SignalIds.DirectoryTampering, SignalSeverity.Medium, "T1484.001", $"Which group policies apply to {Name(e)} was changed by {by}.");
            case "gpcmachineextensionnames" or "gpcuserextensionnames" when type == "grouppolicycontainer":
                return new(SignalIds.DirectoryTampering, SignalSeverity.Medium, "T1484.001", $"What group policy {Name(e)} does was changed by {by}.");
            case "flags" when type == "grouppolicycontainer" && value is not (null or "0"):
                return new(SignalIds.DirectoryTampering, SignalSeverity.Medium, "T1484.001", $"Group policy {Name(e)} was disabled by {by}.");
        }
        return null;
    }

    private static bool LooksLikeService(string? user) => user is not null && (user.EndsWith('$') || user.StartsWith("MSOL_", StringComparison.OrdinalIgnoreCase));

    // A computer registers a key for itself.
    private static bool IsItself(SecurityEvent e) =>
        e.Field("SubjectUserName") is { } user && user.EndsWith('$') && e.Field("ObjectDN")?.StartsWith($"CN={user[..^1]},", StringComparison.OrdinalIgnoreCase) == true;

    private static string? Type(SecurityEvent e) => e.Field("ObjectClass")?.ToLowerInvariant();

    /// <summary>The first part of a distinguished name, or all of it when the object is a domain.</summary>
    private static string Name(SecurityEvent e)
    {
        var name = e.Field("ObjectDN") ?? "an unknown object";
        var start = name.IndexOf('=', StringComparison.Ordinal);
        var end = name.IndexOf(',', StringComparison.Ordinal);
        return SignalRules.Clip(start < 0 || end < start || name.StartsWith("DC=", StringComparison.OrdinalIgnoreCase) ? name : name[(start + 1)..end]);
    }

    private static bool Has(SecurityEvent e, string field, string part) => e.Field(field)?.Contains(part, StringComparison.OrdinalIgnoreCase) == true;

    // %%1793 is "value not set".
    private static bool IsSet(string? value) => value is not (null or "%%1793");

    private static bool HasGlobalCatalogName(string? names) =>
        names?.Split([' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries).Any(n => n.StartsWith("GC/", StringComparison.OrdinalIgnoreCase)) == true;

    private static int? Bits(SecurityEvent e, string field) =>
        e.Field(field) is { } text && text.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
        && int.TryParse(text.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var bits) ? bits : null;
}
