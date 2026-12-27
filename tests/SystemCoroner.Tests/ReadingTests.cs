using SystemCoroner;
using static SystemCoroner.Tests.Records;

namespace SystemCoroner.Tests;

public class ReadingTests
{
    [Fact]
    public void Named_event_data_is_read_by_name()
    {
        var e = Assert.Single(WindowsEventXml.ParseMany(Xml(Security, 4625,
            "<EventData><Data Name='TargetUserName'>admin</Data><Data Name='IpAddress'>-</Data></EventData>")));
        Assert.Equal((Security, 4625, "SRV1", "Security", 0, 42L), (e.Provider, e.EventId, e.Host, e.Channel, e.Level, e.RecordId));
        Assert.Equal("admin", e.Field("TargetUserName"));
        Assert.Null(e.Field("IpAddress"));
        Assert.Equal(new DateTimeOffset(2026, 1, 5, 3, 0, 0, TimeSpan.Zero).AddTicks(1234567), e.Time);
    }

    [Fact]
    public void User_data_is_read_by_name()
    {
        var e = Assert.Single(WindowsEventXml.ParseMany(Xml("Microsoft-Windows-Eventlog", 1102,
            "<UserData><LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'><SubjectUserName>eve</SubjectUserName></LogFileCleared></UserData>")));
        Assert.Equal("The Security log was cleared by eve.", SignalRules.Evaluate(e)!.Summary);
    }

    [Fact]
    public void Records_without_an_event_number_are_skipped_and_the_rest_kept() =>
        Assert.Single(WindowsEventXml.ParseMany(Xml(Security, 4625, "").Replace("4625", "x") + Xml(Security, 4625, "")));

    [Fact]
    public void A_damaged_record_never_hides_its_neighbours()
    {
        static string Named(string name) => Xml(Security, 4625, $"<EventData><Data Name='TargetUserName'>{name}</Data></EventData>");
        var events = WindowsEventXml.ParseMany(Named("a&#x1;b") + Named("c\u0001\uD800d") + Named("<broken") + Named("last&#10;&lt;Event&gt;"), out var skipped);
        Assert.Equal(["a\uFFFDb", "c\uFFFD\uFFFDd", "last\n<Event>"], events.Select(e => e.Field("TargetUserName")));
        Assert.Equal(1, skipped);
    }

    [Theory]
    [InlineData("CLIENT", "203.0.113.7", "203.0.113.7")]
    [InlineData("클라이언트", "203.0.113.7", "203.0.113.7")]
    [InlineData("CLIENT", "<local machine>", "local")]
    [InlineData("CLIENT", "2001:db8::1", "2001:db8::1")]
    public void Sql_server_logins_are_read_in_any_language(string word, string address, string expected)
    {
        var xml = Xml("MSSQL$SALES", 18456, $"<EventData><Data>sa</Data><Data> Reason: x.</Data><Data> [{word}: {address.Replace("<", "&lt;")}]</Data></EventData>");
        var logon = LogonActivity.From(Assert.Single(WindowsEventXml.ParseMany(xml)))!;
        Assert.Equal((LogonActivity.SqlServer, false, "sa", expected), (logon.Service, logon.Succeeded, logon.Account, logon.Source));
    }

    [Fact]
    public void A_windows_failure_falls_back_to_the_workstation_name()
    {
        var logon = LogonActivity.From(Event(Security, 4625, ("TargetUserName", @"DOM\admin"), ("IpAddress", "-"), ("WorkstationName", "PC7"), ("LogonType", "3")))!;
        Assert.Equal(("admin", "PC7", false), (logon.Account, logon.Source, logon.Succeeded));
    }

    [Theory]
    [InlineData("5", "svc", "S-1-5-21-1-2-3-1001")]           // service
    [InlineData("3", "SRV1$", "S-1-5-21-1-2-3-1001")]         // machine account
    [InlineData("3", "ANONYMOUS LOGON", "S-1-5-7")]
    [InlineData("2", "DWM-1", "S-1-5-90-0-1")]
    public void Routine_windows_logons_are_not_arrivals(string type, string user, string sid) =>
        Assert.Null(LogonActivity.From(Event(Security, 4624, ("LogonType", type), ("TargetUserName", user), ("TargetUserSid", sid))));

    [Theory]
    [InlineData("Failed password for root from 192.0.2.1 port 4242 ssh2", false, "root", "192.0.2.1")]
    [InlineData("Accepted publickey for deploy from 192.0.2.2 port 22 ssh2: ED25519 SHA256:abc", true, "deploy", "192.0.2.2")]
    [InlineData("Invalid user test from 192.0.2.3 port 22", false, "test", "192.0.2.3")]
    [InlineData("Invalid user x from 198.51.100.9 port 1 from 192.0.2.3 port 22", false, "x from 198.51.100.9 port 1", "192.0.2.3")]
    public void Sshd_messages_are_read(string message, bool ok, string user, string address)
    {
        var logon = LogonActivity.FromSshd(message, Start, "web1")!;
        Assert.Equal((ok, user, address), (logon.Succeeded, logon.Account, logon.Source));
    }

    [Theory]
    [InlineData("Failed password for invalid user test from 192.0.2.3 port 22 ssh2")] // already counted by its "Invalid user" line
    [InlineData("Connection closed by 192.0.2.3 port 22")]
    public void Other_sshd_messages_are_not_logons(string message) => Assert.Null(LogonActivity.FromSshd(message, Start, "web1"));

    [Theory]
    [InlineData("FAILED SU (to deploy) alice on pts/0", false, "deploy", "alice")]
    [InlineData("FAILED SU (to root) alice on none", false, "root", "alice")]
    [InlineData("(to deploy) alice on pts/0", true, "deploy", "alice")]
    [InlineData("FAILED SU (to deploy) root on pts/0", false, "deploy", "root")] // logged in as root, may be somebody else by now
    // The name asked for is typed by the user; the caller at the end is written by su.
    [InlineData("FAILED SU (to x) root on none) alice on pts/0", false, "x) root on none", "alice")]
    public void Su_messages_are_read(string message, bool ok, string account, string caller)
    {
        var logon = LogonActivity.FromSu(message, Start, "web1")!;
        Assert.Equal((LogonActivity.Su, ok, account, caller), (logon.Service, logon.Succeeded, logon.Account, logon.Source));
    }

    [Fact]
    public void A_success_of_su_is_unconfirmed_when_root_called_it()
    {
        Assert.True(LogonActivity.FromSu("(to postgres) root on none", Start, "web1")!.Unconfirmed);
        Assert.False(LogonActivity.FromSu("(to postgres) alice on none", Start, "web1")!.Unconfirmed);
        Assert.False(LogonActivity.FromSu("FAILED SU (to postgres) root on none", Start, "web1")!.Unconfirmed);
    }

    [Theory]
    [InlineData("pam_unix(su-l:auth): authentication failure; logname= uid=1002 euid=0 tty= ruser=alice rhost=  user=deploy")] // the same attempt, already counted
    [InlineData("pam_unix(su:session): session opened for user deploy(uid=1001) by (uid=1002)")]
    public void Other_su_messages_are_not_logons(string message) => Assert.Null(LogonActivity.FromSu(message, Start, "web1"));

    [Theory]
    [InlineData("   alice : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id", 3, false)]
    [InlineData("alice : 1 incorrect password attempt ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id", 1, false)]
    [InlineData("alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id", 1, true)]
    [InlineData("alice : PWD=/ ; USER=root ; COMMAND=/usr/bin/id", 1, true)]
    [InlineData("alice :  PWD=/ ; USER=root ; COMMAND=/usr/bin/id ", 1, true)] // sudo-rs
    [InlineData("alice : 2147483648 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id", 100, false)]
    public void Sudo_messages_are_read(string message, int attempts, bool ok)
    {
        var logons = LogonActivity.FromSudo(message, Start, "web1");
        Assert.Equal(attempts, logons.Count);
        // sudo asks for the caller's own password, so that is the account being guessed.
        Assert.All(logons, l => Assert.Equal((LogonActivity.Sudo, ok, ok, "alice", "alice"), (l.Service, l.Succeeded, l.Unconfirmed, l.Account, l.Source)));
    }

    [Theory]
    [InlineData("root : TTY=pts/0 ; PWD=/ ; USER=deploy ; COMMAND=/usr/bin/id")]
    [InlineData("alice : a password is required ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id")]
    [InlineData("alice : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id")]
    [InlineData("alice : command not allowed ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id")]
    [InlineData("alice : user NOT in sudoers ; PWD=/ ; USER=root ; COMMAND=/bin/echo bob : 9 incorrect password attempts ; x")]
    [InlineData("pam_unix(sudo:auth): authentication failure; logname= uid=1002 euid=0 tty= ruser=alice rhost=  user=alice")]
    public void Other_sudo_messages_are_not_logons(string message) => Assert.Empty(LogonActivity.FromSudo(message, Start, "web1"));

    [Theory]
    [InlineData(4776, "Workstation", "PC7", "0xc000006a", "PC7")]
    [InlineData(4776, "Workstation", "PC7", "0xC0000064", "PC7")]
    [InlineData(4771, "IpAddress", "::ffff:192.0.2.10", "0x18", "192.0.2.10")]
    public void A_password_rejected_for_another_machine_is_a_failed_logon(int id, string field, string value, string status, string source)
    {
        var logon = LogonActivity.From(Event(Security, id, ("TargetUserName", "admin"), (field, value), ("Status", status)))!;
        Assert.Equal((LogonActivity.WindowsCredential, false, "admin", source), (logon.Service, logon.Succeeded, logon.Account, logon.Source));
    }

    [Theory]
    [InlineData(4776, "0x0")]
    [InlineData(4776, null)]
    [InlineData(4771, "0x25")]
    [InlineData(4771, "0x17")]
    public void Other_password_checks_are_not_logons(int id, string? status) =>
        Assert.Null(LogonActivity.From(status is null ? Event(Security, id, ("TargetUserName", "admin")) : Event(Security, id, ("TargetUserName", "admin"), ("Status", status))));

    [Fact]
    public void One_attempt_recorded_both_ways_is_not_counted_twice()
    {
        var correlator = new LogonCorrelator();
        for (var i = 0; i < 6; i++)
        {
            Assert.Empty(correlator.Observe(LogonActivity.From(Event(Security, 4625, ("TargetUserName", "admin"), ("WorkstationName", "PC7")))!));
            Assert.Empty(correlator.Observe(LogonActivity.From(Event(Security, 4776, ("TargetUserName", "admin"), ("Workstation", "PC7"), ("Status", "0xc000006a")))!));
        }
    }
}
