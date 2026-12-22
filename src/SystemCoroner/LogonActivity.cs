using System.Net;
using System.Text.RegularExpressions;

namespace SystemCoroner;

/// <summary>One attempt to sign in, whatever system recorded it.</summary>
/// <param name="Time">When it happened.</param>
/// <param name="Host">The machine that was signed in to.</param>
/// <param name="Service">What was signed in to: <c>windows</c>, <c>mssql</c> or <c>ssh</c>.</param>
/// <param name="Succeeded">Whether the attempt succeeded.</param>
/// <param name="Account">The account name as given, without its domain. <c>null</c> when it was not recorded.</param>
/// <param name="Source">Where it came from: an address, or a workstation name when no address was recorded. <c>null</c> when neither was.</param>
public sealed partial record LogonActivity(DateTimeOffset Time, string Host, string Service, bool Succeeded, string? Account, string? Source)
{
    /// <summary>The <see cref="Service"/> value for Windows logons.</summary>
    public const string Windows = "windows";

    /// <summary>The <see cref="Service"/> value for SQL Server logins.</summary>
    public const string SqlServer = "mssql";

    /// <summary>The <see cref="Service"/> value for OpenSSH logins.</summary>
    public const string Ssh = "ssh";

    /// <summary>Reads a Windows logon (4624, 4625) or a SQL Server login (18453, 18454, 18455, 18456). Anything else gives <c>null</c>.</summary>
    public static LogonActivity? From(SecurityEvent e)
    {
        ArgumentNullException.ThrowIfNull(e);
        if (e.Provider == Providers.SecurityAuditing && e.EventId is (4624 or 4625)) return FromWindows(e);
        if (Providers.IsSqlServer(e.Provider) && e.EventId is >= 18453 and <= 18456)
        {
            // The client is the last value, "[<localised word>: <address>]".
            var client = e.Fields.Where(f => f.Key is "0" or "1" or "2").Select(f => ClientPattern().Match(f.Value)).LastOrDefault(m => m.Success);
            return new LogonActivity(e.Time, e.Host, SqlServer, e.EventId != 18456, AccountName(e.Field("0")), Address(client?.Groups["address"].Value));
        }
        return null;
    }

    private static LogonActivity? FromWindows(SecurityEvent e)
    {
        // Services, batch jobs, unlocks and the system itself sign in constantly and are not somebody arriving.
        if (e.EventId == 4624 && e.Field("LogonType") is not ("2" or "3" or "8" or "10")) return null;
        var account = AccountName(e.Field("TargetUserName"));
        if (e.EventId == 4624 && (account is null || account.EndsWith('$') || e.Field("TargetUserSid") is "S-1-5-7" or "S-1-5-18" or "S-1-5-19" or "S-1-5-20"
            || e.Field("TargetUserSid")?.StartsWith("S-1-5-90-", StringComparison.Ordinal) == true
            || e.Field("TargetUserSid")?.StartsWith("S-1-5-96-", StringComparison.Ordinal) == true))
            return null;
        return new LogonActivity(e.Time, e.Host, Windows, e.EventId == 4624, account, Address(e.Field("IpAddress")) ?? e.Field("WorkstationName"));
    }

    /// <summary>
    /// Reads one OpenSSH server message (the text after the <c>sshd[pid]:</c> prefix). A connection that names an unknown user is
    /// counted once, from its "Invalid user" line, because that line is written whether or not passwords are enabled.
    /// </summary>
    public static LogonActivity? FromSshd(string message, DateTimeOffset time, string host)
    {
        ArgumentNullException.ThrowIfNull(message);
        var match = SshdPattern().Match(message);
        return match.Success
            ? new LogonActivity(time, host, Ssh, match.Groups["ok"].Success, AccountName(match.Groups["user"].Value), Address(match.Groups["address"].Value))
            : null;
    }

    private static string? AccountName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return null;
        name = name.Trim();
        var slash = name.LastIndexOf('\\');
        return slash >= 0 && slash < name.Length - 1 ? name[(slash + 1)..] : name;
    }

    private static string? Address(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        text = text.Trim();
        if (!IPAddress.TryParse(text, out var ip)) return text.StartsWith('<') ? "local" : text;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        return IPAddress.IsLoopback(ip) ? "local" : ip.ToString();
    }

    [GeneratedRegex(@"\[[^\]:]*:\s*(?<address>[^\]]+)\]\s*$", RegexOptions.CultureInvariant)]
    private static partial Regex ClientPattern();

    // The user name is attacker-controlled and may contain spaces or a forged "from"; the greedy match keeps the last, genuine address.
    [GeneratedRegex(@"^(?:(?<ok>Accepted \S+ for )|Failed \S+ for (?!invalid user )|Invalid user )(?<user>.*) from (?<address>\S+)(?: port \d+)?(?: ssh2.*)?$",
        RegexOptions.CultureInvariant)]
    private static partial Regex SshdPattern();
}
