using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace SystemCoroner;

/// <summary>Recognises single records that matter on their own. Stateless and safe to call from several threads.</summary>
public static partial class SignalRules
{
    private const int MaxValueLength = 200;

    /// <summary>Evaluates one Windows event. Returns <c>null</c> for the vast majority, which mean nothing alone.</summary>
    public static SecuritySignal? Evaluate(SecurityEvent e)
    {
        ArgumentNullException.ThrowIfNull(e);
        SecuritySignal Signal(string id, SignalSeverity severity, string technique, string summary) => new(id, severity, technique, summary, e.Time, e.Host);

        switch (e.Provider, e.EventId)
        {
            case (Providers.EventLog, 1102):
                return Signal(SignalIds.LogCleared, SignalSeverity.High, "T1070.001", $"The Security log was cleared by {Value(e, "SubjectUserName")}.");
            case (Providers.EventLog, 104):
                return Signal(SignalIds.LogCleared, e.Field("Channel") is "System" or "Security" ? SignalSeverity.High : SignalSeverity.Medium, "T1070.001",
                    $"The {Value(e, "Channel")} log was cleared by {Value(e, "SubjectUserName")}.");

            // %%8448 and %%8450 are "success removed" and "failure removed"; the other two codes add auditing.
            case (Providers.SecurityAuditing, 4719):
                var removed = e.Field("AuditPolicyChanges") is { } changes
                              && (changes.Contains("%%8448", StringComparison.Ordinal) || changes.Contains("%%8450", StringComparison.Ordinal));
                return Signal(SignalIds.AuditPolicyChanged, removed ? SignalSeverity.High : SignalSeverity.Low, "T1562.002",
                    $"Auditing was {(removed ? "reduced" : "changed")} by {Value(e, "SubjectUserName")}.");

            case (Providers.SecurityAuditing, 4720):
                return Signal(SignalIds.AccountCreated, SignalSeverity.Medium, "T1136",
                    $"Account {Value(e, "TargetUserName")} was created by {Value(e, "SubjectUserName")}.");

            case (Providers.SecurityAuditing, 4728 or 4732 or 4756):
                return GroupSeverity(e.Field("TargetSid")) is { } severity
                    ? Signal(SignalIds.PrivilegedGroupMember, severity, "T1098.007",
                        $"{Clip(e.Field("MemberName") ?? e.Field("MemberSid") ?? "An account")} was added to {Value(e, "TargetUserName")} by {Value(e, "SubjectUserName")}.")
                    : null;

            case (Providers.ServiceControlManager, 7045):
                return Installed(e.Field("ImagePath"), Value(e, "ServiceName"));
            case (Providers.SecurityAuditing, 4697):
                return Installed(e.Field("ServiceFileName"), Value(e, "ServiceName"));

            case (Providers.SecurityAuditing, 4698):
                var suspiciousTask = IsSuspiciousTask(e.Field("TaskContent"));
                return Signal(SignalIds.ScheduledTaskCreated, suspiciousTask ? SignalSeverity.High : SignalSeverity.Low, "T1053.005",
                    $"Scheduled task {Value(e, "TaskName")} was created by {Value(e, "SubjectUserName")}{(suspiciousTask ? " and runs a command typical of malware" : "")}.");

            case (Providers.Defender, 5001 or 5010 or 5012):
                return Signal(SignalIds.ProtectionWeakened, SignalSeverity.High, "T1562.001", "Malware protection was turned off.");
            case (Providers.Defender, 5007):
                return e.Fields.FirstOrDefault(f => f.Key is "New Value" or "1").Value is { } value && value.Contains(@"\Exclusions\", StringComparison.OrdinalIgnoreCase)
                    ? Signal(SignalIds.ProtectionWeakened, SignalSeverity.High, "T1562.001", $"Malware protection was given an exclusion: {Clip(value)}.")
                    : null;
            case (Providers.Defender, 1116):
                return Signal(SignalIds.MalwareDetected, SignalSeverity.High, "T1204", $"Malware was detected: {Value(e, "Threat Name")}.");
        }

        // 15457: option name, old value, new value.
        if (Providers.IsSqlServer(e.Provider) && e.EventId == 15457 && e.Field("2") == "1" && e.Field("1") == "0"
            && e.Field("0") is { } option && option.ToLowerInvariant() is "xp_cmdshell" or "ole automation procedures")
            return Signal(SignalIds.DatabaseCodeExecutionEnabled, SignalSeverity.High, "T1505.001", $"SQL Server option {Clip(option)} was enabled.");

        return null;

        SecuritySignal Installed(string? path, string name)
        {
            var suspicious = IsSuspiciousCommand(path);
            return Signal(SignalIds.ServiceInstalled, suspicious ? SignalSeverity.High : SignalSeverity.Low, "T1543.003",
                $"Service {name} was installed{(suspicious ? " and runs a command typical of malware" : "")}: {Clip(Program(path) ?? "unknown path")}.");
        }
    }

    /// <summary>Evaluates one message written by the Linux account tools (<c>useradd</c>, <c>usermod</c>, <c>gpasswd</c>).</summary>
    /// <param name="message">The text after the <c>program[pid]:</c> prefix.</param>
    /// <param name="time">When it was written.</param>
    /// <param name="host">The machine that wrote it.</param>
    public static SecuritySignal? EvaluateLinuxAccountMessage(string message, DateTimeOffset time, string host)
    {
        ArgumentNullException.ThrowIfNull(message);
        if (NewUserPattern().Match(message) is { Success: true } user)
        {
            var root = user.Groups["uid"].Value == "0";
            return new SecuritySignal(SignalIds.AccountCreated, root ? SignalSeverity.High : SignalSeverity.Medium, "T1136.001",
                $"Account {Clip(user.Groups["name"].Value)} was created{(root ? " with root's user ID" : "")}.", time, host);
        }
        var member = PrivilegedMemberPattern().Match(message);
        return member.Success
            ? new SecuritySignal(SignalIds.PrivilegedGroupMember, SignalSeverity.High, "T1098.007",
                $"{Clip(member.Groups["name"].Value)} was added to {member.Groups["group"].Value}.", time, host)
            : null;
    }

    /// <summary>The program of a command line. Arguments are left out because they often hold passwords and tokens.</summary>
    private static string? Program(string? command) => command is null ? null : ProgramPattern().Match(command.Trim()).Value.Trim('"');

    private static string Value(SecurityEvent e, string field) => Clip(e.Field(field) ?? "an unknown name");

    /// <summary>Keeps attacker-chosen text short and on one line.</summary>
    internal static string Clip(string value)
    {
        value = ControlPattern().Replace(value, " ").Trim();
        return value.Length <= MaxValueLength ? value : value[..MaxValueLength] + "…";
    }

    // Groups are matched by SID: their names are translated on localised systems.
    private static SignalSeverity? GroupSeverity(string? sid) => sid switch
    {
        null => null,
        "S-1-5-32-544" => SignalSeverity.High,                                       // Administrators
        "S-1-5-32-551" or "S-1-5-32-548" or "S-1-5-32-549" => SignalSeverity.High,   // Backup, Account and Server Operators
        "S-1-5-32-555" or "S-1-5-32-580" => SignalSeverity.Medium,                   // Remote Desktop Users, Remote Management Users
        _ when sid.StartsWith("S-1-5-21-", StringComparison.Ordinal)
               && (sid.EndsWith("-512", StringComparison.Ordinal) || sid.EndsWith("-518", StringComparison.Ordinal) || sid.EndsWith("-519", StringComparison.Ordinal))
            => SignalSeverity.High,                                                  // Domain, Schema and Enterprise Admins
        _ => null,
    };

    // A task definition keeps the program and its arguments in separate, escaped elements.
    // The raw text is checked as well, so a definition that cannot be read is not treated as harmless.
    private static bool IsSuspiciousTask(string? definition)
    {
        if (definition is null || IsSuspiciousCommand(definition)) return definition is not null;
        try
        {
            using var reader = XmlReader.Create(new StringReader(definition), new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, CheckCharacters = false });
            return XDocument.Load(reader).Descendants().Where(e => e.Name.LocalName == "Exec").Any(exec =>
                IsSuspiciousCommand($"{Child(exec, "Command")} {Child(exec, "Arguments")}"));
        }
        catch (XmlException)
        {
            return false;
        }

        static string? Child(XElement parent, string name) => parent.Elements().FirstOrDefault(e => e.Name.LocalName == name)?.Value.Trim();
    }

    private static bool IsSuspiciousCommand(string? command) => command is not null && SuspiciousCommandPattern().IsMatch(command);

    [GeneratedRegex(@"\\(?:temp|users\\public|perflogs|\$recycle\.bin)\\|%(?:temp|tmp|comspec)%|\\\\127\.0\.0\.1\\|\\admin\$\\|(?:powershell|pwsh)(?:\.exe)?""?\s(?:.*[\s""'^])?[-/–—―](?:ec|en?|enc\w*|w\w*[""']?[\s:]+[""']?(?:h\w*|1))(?![\w-])|\b(?:mshta|bitsadmin|certutil|regsvr32)(?:\.exe)?\b|downloadstring|frombase64string",
        RegexOptions.Singleline | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SuspiciousCommandPattern();

    // An unquoted command line does not say where the program ends, so only the well-known folder may contain a space:
    // a shortened path is better than repeating an argument that may be a secret.
    [GeneratedRegex(@"^(?:""[^""]*""|(?:[a-z]:|%\w+%)\\Program Files(?: \(x86\))?\\\S+|\S+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ProgramPattern();

    [GeneratedRegex(@"^new user: name=(?<name>[^,]+), UID=(?<uid>\d+)", RegexOptions.CultureInvariant)]
    private static partial Regex NewUserPattern();

    [GeneratedRegex(@"^(?:add '(?<name>[^']+)' to group '(?<group>root|sudo|wheel|admin|docker)'|user (?<name>\S+) added by .+ to group (?<group>root|sudo|wheel|admin|docker)$|members of group (?<group>root|sudo|wheel|admin|docker) set by \S+ to (?<name>\S.*)$)", RegexOptions.CultureInvariant)]
    private static partial Regex PrivilegedMemberPattern();

    [GeneratedRegex(@"[\p{C}\s]+", RegexOptions.CultureInvariant)]
    private static partial Regex ControlPattern();
}
