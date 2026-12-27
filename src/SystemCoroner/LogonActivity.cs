using System.Net;
using System.Text.RegularExpressions;

namespace SystemCoroner;

/// <summary>One attempt to sign in, or to become another user, whatever system recorded it.</summary>
/// <param name="Time">When it happened.</param>
/// <param name="Host">The machine that was signed in to.</param>
/// <param name="Service">What was signed in to: <c>windows</c>, <c>windows-credential</c>, <c>mssql</c>, <c>ssh</c>, <c>su</c> or <c>sudo</c>.</param>
/// <param name="Succeeded">Whether the attempt succeeded.</param>
/// <param name="Account">The account name as given, without its domain. <c>null</c> when it was not recorded.</param>
/// <param name="Source">Where it came from: an address, or a workstation name when no address was recorded. For <c>su</c> and <c>sudo</c>, the user who called it. <c>null</c> when none was.</param>
public sealed partial record LogonActivity(DateTimeOffset Time, string Host, string Service, bool Succeeded, string? Account, string? Source)
{
    /// <summary>The <see cref="Service"/> value for Windows logons.</summary>
    public const string Windows = "windows";

    /// <summary>
    /// The <see cref="Service"/> value for passwords checked on behalf of another machine, as a domain controller does. Kept apart from
    /// <see cref="Windows"/> because a local account's failure is recorded both ways on one machine and would otherwise count twice.
    /// </summary>
    public const string WindowsCredential = "windows-credential";

    /// <summary>The <see cref="Service"/> value for SQL Server logins.</summary>
    public const string SqlServer = "mssql";

    /// <summary>The <see cref="Service"/> value for OpenSSH logins.</summary>
    public const string Ssh = "ssh";

    /// <summary>The <see cref="Service"/> value for becoming another user with <c>su</c>.</summary>
    public const string Su = "su";

    /// <summary>The <see cref="Service"/> value for running a command as another user with <c>sudo</c>.</summary>
    public const string Sudo = "sudo";

    /// <summary>
    /// Whether the success may have needed no password: sudo writes the same line when its rules ask for none and when it remembers an
    /// earlier password. Such a success can complete the recent guessing of its own source, but it does not show that failures were mistakes.
    /// </summary>
    public bool Unconfirmed { get; init; }

    // More than sudo can be made to ask for in earnest; it keeps a corrupt number from filling memory.
    private const int MaxAttempts = 100;

    /// <summary>Reads a Windows logon (4624, 4625), a rejected password check (4771, 4776) or a SQL Server login (18453, 18454, 18455, 18456). Anything else gives <c>null</c>.</summary>
    public static LogonActivity? From(SecurityEvent e)
    {
        ArgumentNullException.ThrowIfNull(e);
        if (e.Provider == Providers.SecurityAuditing && e.EventId is (4624 or 4625)) return FromWindows(e);
        // Failures only: the matching successes say that a password was right, not that somebody arrived.
        if (e.Provider == Providers.SecurityAuditing && IsRejectedPassword(e))
            return new LogonActivity(e.Time, e.Host, WindowsCredential, false, AccountName(e.Field("TargetUserName")),
                Address(e.EventId == 4771 ? e.Field("IpAddress") : e.Field("Workstation")));
        if (Providers.IsSqlServer(e.Provider) && e.EventId is >= 18453 and <= 18456)
        {
            // The client is the last value, "[<localised word>: <address>]".
            var client = e.Fields.Where(f => f.Key is "0" or "1" or "2").Select(f => ClientPattern().Match(f.Value)).LastOrDefault(m => m.Success);
            return new LogonActivity(e.Time, e.Host, SqlServer, e.EventId != 18456, AccountName(e.Field("0")), Address(client?.Groups["address"].Value));
        }
        return null;
    }

    // 0x18 is the Kerberos code for a wrong password; the others (clock skew, expired keys, missing pre-authentication) are not guesses.
    private static bool IsRejectedPassword(SecurityEvent e) => (e.EventId, e.Field("Status")?.ToLowerInvariant()) switch
    {
        (4771, "0x18") => true,
        (4776, { } status) => status is not ("0x0" or "0x00000000"),
        _ => false,
    };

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

    /// <summary>
    /// Reads one <c>su</c> message (the text after the <c>su[pid]:</c> prefix): who became, or failed to become, whom. The line that
    /// PAM adds for the same attempt gives <c>null</c>. root is not asked for a password, so its success is <see cref="Unconfirmed"/>; it is
    /// not left out, because su names the user who logged in, who may have become somebody else since.
    /// </summary>
    public static LogonActivity? FromSu(string message, DateTimeOffset time, string host)
    {
        ArgumentNullException.ThrowIfNull(message);
        var match = SuPattern().Match(message);
        if (!match.Success) return null;
        var (ok, caller) = (!match.Groups["failed"].Success, match.Groups["caller"].Value);
        return new LogonActivity(time, host, Su, ok, AccountName(match.Groups["account"].Value), caller) { Unconfirmed = ok && caller == "root" };
    }

    /// <summary>
    /// Reads one <c>sudo</c> message (the text after the <c>sudo:</c> prefix). It reports several wrong passwords in one line, and each
    /// counts as one failure. sudo asks for the caller's own password, so the caller is both the account and the source. A refusal
    /// (not in sudoers, command not allowed) is not a guess and gives nothing, as does a call by root. sudo-rs does not record wrong passwords.
    /// </summary>
    public static IReadOnlyList<LogonActivity> FromSudo(string message, DateTimeOffset time, string host)
    {
        ArgumentNullException.ThrowIfNull(message);
        var match = SudoPattern().Match(message);
        if (!match.Success || match.Groups["caller"].Value is var caller && caller == "root") return [];
        var wrong = match.Groups["wrong"];
        var attempts = !wrong.Success ? 1 : int.TryParse(wrong.ValueSpan, out var count) ? Math.Min(count, MaxAttempts) : MaxAttempts;
        return [.. Enumerable.Repeat(new LogonActivity(time, host, Sudo, !wrong.Success, caller, caller) { Unconfirmed = !wrong.Success }, attempts)];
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

    // The account asked for is typed by the user and may contain anything; the greedy match keeps the last, genuine caller.
    [GeneratedRegex(@"^(?<failed>FAILED SU )?\(to (?<account>.*)\) (?<caller>\S+) on \S+$", RegexOptions.CultureInvariant)]
    private static partial Regex SuPattern();

    // Whatever follows the first field, the command included, is chosen by the user, so only the start of the line is read.
    [GeneratedRegex(@"^\s*(?<caller>\S+) :\s+(?:(?<wrong>[0-9]+) incorrect password attempts? ;|(?:HOST|TTY|PWD)=)", RegexOptions.CultureInvariant)]
    private static partial Regex SudoPattern();
}
