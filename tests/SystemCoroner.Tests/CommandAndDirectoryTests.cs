using System.Diagnostics;
using SystemCoroner;
using static SystemCoroner.Tests.Records;

namespace SystemCoroner.Tests;

// Complete attack commands are left out on purpose: malware scanners remove files that hold them.
public class CommandAndDirectoryTests
{
    private const string Sysmon = "Microsoft-Windows-Sysmon";
    private const string System32 = @"C:\Windows\System32\";

    private static SecuritySignal? Run(string program, string command, string parent = @"C:\Windows\explorer.exe") =>
        SignalRules.Evaluate(Event(Security, 4688, ("NewProcessName", System32 + program), ("CommandLine", command), ("ParentProcessName", parent), ("SubjectUserName", "kim")));

    [Theory]
    [InlineData("tool.exe", "tool.exe lsass.exe out.dmp", "T1003.001")]
    [InlineData("reg.exe", @"reg  SAVE ""HKEY_LOCAL_MACHINE\SAM"" x", "T1003.002")]
    [InlineData("cmd.exe", @"cmd.exe /c dir 1> \\127.0.0.1\ADMIN$\__1", "T1021.002")]
    [InlineData("tscon.exe", "tscon 2 /dest:rdp-tcp#1", "T1563.002")]
    [InlineData("wevtutil.exe", "wevtutil cl Security", "T1685.005")]
    [InlineData("netsh.exe", "netsh advfirewall set allprofiles state off", "T1686")]
    [InlineData("bcdedit.exe", "bcdedit /set {default} recoveryenabled No", "T1490")]
    [InlineData("reg.exe", @"reg add HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential /t REG_DWORD /d 1", "T1112")]
    public void Commands_of_an_intrusion_are_recognised(string program, string command, string technique)
    {
        var signal = Run(program, command)!;
        Assert.Equal((SignalSeverity.High, technique), (signal.Severity, signal.Technique));
    }

    [Theory]
    [InlineData(@"C:\x\renamed.exe", "renamed   cl   Security")]
    [InlineData(@"C:\Windows\System32\wevtutil.exe", "w^evtutil \"c\"l 'Security'")]
    public void Spelling_and_renaming_do_not_hide_a_command(string image, string command) =>
        Assert.Equal(SignalIds.LogCleared, SignalRules.Evaluate(Event(Sysmon, 1, ("Image", image), ("OriginalFileName", "wevtutil.exe"), ("CommandLine", command)))?.Id);

    [Theory]
    [InlineData("reg.exe", @"reg query HKLM\SAM")]
    [InlineData("reg.exe", @"reg export HKLM\SOFTWARE\Vendor a.reg")]
    [InlineData("net1.exe", "net1 user kim")]
    [InlineData("net1.exe", "net1 stop Spooler")]
    [InlineData("vssadmin.exe", "vssadmin list shadows")]
    [InlineData("wevtutil.exe", "wevtutil qe Security /c:5")]
    [InlineData("msiexec.exe", @"msiexec /i C:\setup\agent.msi /qn")]
    [InlineData("msiexec.exe", @"msiexec /Y ""C:\Program Files\Vendor\a.dll""")]
    [InlineData("rundll32.exe", "rundll32.exe shell32.dll,Control_RunDLL")]
    [InlineData("powershell.exe", @"powershell -File C:\ops\backup.ps1")]
    [InlineData("powershell.exe", "powershell Invoke-WebRequest https://example.com/a.zip -OutFile a.zip")]
    [InlineData("schtasks.exe", @"schtasks /create /tn Backup /tr C:\ops\b.cmd /sc daily")]
    [InlineData("cmd.exe", "")]
    public void Everyday_commands_are_quiet(string program, string command) => Assert.Null(Run(program, command));

    [Theory]
    [InlineData(@"C:\Windows\System32\inetsrv\w3wp.exe", "T1505.003")]
    [InlineData(@"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE", "T1566.001")]
    [InlineData(@"C:\Windows\explorer.exe", null)]
    public void What_started_an_interpreter_matters(string parent, string? technique) => Assert.Equal(technique, Run("cmd.exe", "cmd /c hostname", parent)?.Technique);

    // Run as a command line these would be one statement. As a script, every line is its own.
    [Theory]
    [InlineData("Invoke-WebRequest https://example.com/a.zip -OutFile a.zip\n$x = 1\nInvoke-Expression $build", null)]
    [InlineData("$p = Get-CimInstance Win32_Process\nInvoke-CimMethod -InputObject $disk -MethodName Chkdsk", null)]
    [InlineData("$p = New-ScheduledTaskPrincipal -UserId kim -LogonType S4U -RunLevel Highest", null)]
    [InlineData("$c = 1\nInvoke-WebRequest https://example.com/a.ps1 | Invoke-Expression", "T1059.001")]
    [InlineData("Invoke-WebRequest https://example.com/a.ps1 |\r\n  Invoke-Expression", "T1059.001")]
    [InlineData("Invoke-WebRequest `\n https://example.com/a.ps1 | iex", "T1059.001")]
    [InlineData("x.exe s4u /user:web /impersonateuser:admin /msdsspn:cifs/dc", "T1550.003")]
    public void A_script_is_judged_statement_by_statement(string script, string? technique) => Assert.Equal(technique, Script(script)?.Technique);

    [Theory]
    [InlineData(@"C:\Windows\System32\WindowsPowerShell\v1.0\Modules\Microsoft.PowerShell.Management\a.psd1", false)]
    [InlineData(@"C:\Windows\System32\WindowsPowerShell\v1.0\profile.ps1", true)]
    [InlineData(@"C:\Users\kim\Windows\System32\WindowsPowerShell\v1.0\Modules\a.psm1", true)]
    [InlineData("", true)]
    public void Modules_of_PowerShell_may_name_the_commands_they_define(string path, bool reported) =>
        Assert.Equal(reported, Script("CmdletsToExport = 'Clear-EventLog'", path) is not null);

    private static SecuritySignal? Script(string text, string path = "") =>
        SignalRules.Evaluate(Event("Microsoft-Windows-PowerShell", 4104, ("ScriptBlockText", text), ("Path", path)));

    [Fact]
    public void A_command_is_never_repeated() => Assert.DoesNotContain("SECRET", Run("net1.exe", "net1 user kim SECRET /add")!.Summary);

    [Fact]
    public void Time_grows_only_with_the_length_of_the_command()
    {
        var clock = Stopwatch.StartNew();
        Run("cmd.exe", string.Concat(Enumerable.Repeat("lsass comsvcs shadowcopy ", 50_000)));
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(5), clock.Elapsed.ToString());
    }

    [Theory]
    [InlineData("kim", SignalSeverity.High)]
    [InlineData("-", SignalSeverity.High)]
    [InlineData("DC1$", SignalSeverity.Low)]
    [InlineData("MSOL_0a1b", SignalSeverity.Low)]
    public void Replication_by_what_looks_like_a_service_is_kept_as_low(string user, SignalSeverity expected) =>
        Assert.Equal(expected, SignalRules.Evaluate(Event(Security, 4662, ("SubjectUserName", user), ("Properties", "%%7688 {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}")))!.Severity);

    [Theory]
    [InlineData("PC1$", "CN=PC1,DC=example,DC=com", null)]
    [InlineData("PC1$", "CN=PC2,DC=example,DC=com", SignalSeverity.Medium)]
    [InlineData("kim", "CN=PC2,DC=example,DC=com", SignalSeverity.High)]
    public void A_computer_may_register_a_key_only_for_itself(string user, string dn, SignalSeverity? expected) =>
        Assert.Equal(expected, SignalRules.Evaluate(Event(Security, 5136, ("SubjectUserName", user), ("ObjectClass", "computer"), ("ObjectDN", dn),
            ("AttributeLDAPDisplayName", "msDS-KeyCredentialLink"), ("AttributeValue", "x"), ("OperationType", "%%14674")))?.Severity);

    [Theory]
    [InlineData("reg add HKLM\\X\\WDigest /v UseLogonCredential /d 0x1 /f", true)]
    [InlineData("reg add HKLM\\X\\WDigest /v UseLogonCredential /d 0 /f", false)]
    [InlineData("reg add HKLM\\X\\WDigest /v UseLogonCredential /d 00000001 /f", true)]
    [InlineData("powershell Set-ItemProperty HKLM:\\X\\WDigest UseLogonCredential 1", true)]
    [InlineData("powershell Set-ItemProperty HKLM:\\X\\WDigest UseLogonCredential -Value:1", true)]
    [InlineData("powershell Set-ItemProperty HKLM:\\X\\WDigest UseLogonCredential -Value 0", false)]
    [InlineData("powershell Remove-ItemProperty HKLM:\\X\\WDigest UseLogonCredential", false)]
    public void Only_the_harmless_number_silences_a_switch(string command, bool reported) => Assert.Equal(reported, Run(command.Split(' ')[0] + ".exe", command) is not null);

    [Fact]
    public void A_renamed_interpreter_is_still_an_interpreter() =>
        Assert.Equal("T1505.003", SignalRules.Evaluate(Event(Sysmon, 1, ("Image", @"C:\x\a.exe"), ("OriginalFileName", "Cmd.Exe"), ("CommandLine", "a /c hostname"), ("ParentImage", @"C:\Windows\System32\inetsrv\w3wp.exe")))?.Technique);

    [Theory]
    [InlineData(@"C:\Windows\System32\inetsrv\iissetup.exe", false)]
    [InlineData(@"C:\Users\kim\iissetup.exe", true)]
    public void Only_the_real_web_server_setup_may_add_modules(string parent, bool reported) => Assert.Equal(reported, Run("appcmd.exe", "appcmd install module /name:a", parent) is not null);

    [Theory]
    [InlineData(@"C:\Windows\System32\services.exe", false)]
    [InlineData(@"C:\Users\kim\services.exe", true)]
    public void Only_the_real_service_manager_may_write_services(string image, bool reported) =>
        Assert.Equal(reported, SignalRules.Evaluate(Event(Sysmon, 13, ("TargetObject", @"HKLM\System\CurrentControlSet\Services\a\ImagePath"), ("Details", @"C:\Users\Public\a.exe"), ("Image", image))) is not null);

    [Theory]
    [InlineData("domainDNS", "DC=example,DC=com", "nTSecurityDescriptor", SignalSeverity.High)]
    [InlineData("container", "CN=AdminSDHolder,CN=System,DC=example,DC=com", "nTSecurityDescriptor", SignalSeverity.High)]
    [InlineData("dnsNode", "DC=a,DC=example.com", "nTSecurityDescriptor", SignalSeverity.Low)]
    [InlineData("user", "CN=svc,DC=example,DC=com", "sIDHistory", SignalSeverity.High)]
    [InlineData("computer", "CN=a,DC=example,DC=com", "msDS-AllowedToActOnBehalfOfOtherIdentity", SignalSeverity.High)]
    [InlineData("user", "CN=svc,DC=example,DC=com", "servicePrincipalName", SignalSeverity.Medium)]
    [InlineData("user", "CN=svc,DC=example,DC=com", "telephoneNumber", null)]
    public void Directory_changes_are_weighed_by_what_they_grant(string type, string dn, string attribute, SignalSeverity? expected)
    {
        SecuritySignal? Change(string operation) => SignalRules.Evaluate(Event(Security, 5136, ("SubjectUserName", "kim"), ("ObjectClass", type), ("ObjectDN", dn),
            ("AttributeLDAPDisplayName", attribute), ("AttributeValue", "x"), ("OperationType", operation)));
        Assert.Equal(expected, Change("%%14674")?.Severity);
        Assert.Null(Change("%%14675"));   // the old value, removed by the same change
    }

    [Fact]
    public void A_directory_change_with_missing_fields_is_still_read() =>
        Assert.NotNull(SignalRules.Evaluate(Event(Security, 5136, ("OperationType", "%%14674"), ("AttributeLDAPDisplayName", "nTSecurityDescriptor"))));

    [Theory]
    [InlineData("0x10", "0x10010", true)]
    [InlineData("0x10010", "0x10010", false)]
    [InlineData("0x11", "0x10", false)]
    public void Only_turning_off_preauthentication_is_reported(string before, string after, bool reported) =>
        Assert.Equal(reported, SignalRules.Evaluate(Event(Security, 4738, ("OldUacValue", before), ("NewUacValue", after), ("SidHistory", "-"))) is not null);

    [Theory]
    [InlineData(@"C:\Users\kim\a.exe", "0x1010", "ntdll.dll+1|UNKNOWN(1)", true)]
    [InlineData(@"C:\Users\kim\a.exe", "0x1fffff", @"C:\Windows\SYSTEM32\dbgcore.DLL+1", true)]
    [InlineData(@"C:\Users\kim\viewer.exe", "0x1fffff", @"C:\Users\kim\viewer.exe+1", false)]
    [InlineData(@"C:\Users\kim\a.exe", "0x1000", "UNKNOWN(1)", false)]
    [InlineData(@"C:\Program Files\Agent\agent.exe", "0x1010", "UNKNOWN(1)", false)]
    [InlineData(@"C:\Windows\System32\svchost.exe", "0x1410", "UNKNOWN(1)", false)]
    [InlineData(@"C:\Windows\Tasks\svchost.exe", "0x1410", "UNKNOWN(1)", true)]
    [InlineData(@"C:\Users\kim\C\Program Files\a.exe", "0x1010", "UNKNOWN(1)", true)]
    [InlineData(@"C:\Program Files\..\Users\kim\a.exe", "0x1010", "UNKNOWN(1)", true)]
    [InlineData("-", "0x1010", "UNKNOWN(1)", true)]
    public void Only_unknown_programs_reading_logon_memory_are_reported(string source, string access, string trace, bool reported) =>
        Assert.Equal(reported, SignalRules.Evaluate(Event(Sysmon, 10, ("SourceImage", source), ("TargetImage", @"C:\Windows\system32\lsass.exe"), ("GrantedAccess", access), ("CallTrace", trace))) is not null);

    [Theory]
    [InlineData(@"\\*\ADMIN$", "a.exe", "0x2", true)]
    [InlineData(@"\\*\ADMIN$", "a.exe", "0x1", false)]
    [InlineData(@"\\*\ADMIN$", "a.log", "0x2", false)]
    [InlineData(@"\\*\Files", "a.exe", "0x2", false)]
    public void Programs_written_to_an_administrative_share_are_reported(string share, string file, string access, bool reported) =>
        Assert.Equal(reported, SignalRules.Evaluate(Event(Security, 5145, ("ShareName", share), ("RelativeTargetName", file), ("AccessMask", access))) is not null);

    [Theory]
    [InlineData(@"\SystemRoot\System32\drivers\a.sys", SignalSeverity.Low)]
    [InlineData(@"C:\Windows\a.sys", SignalSeverity.Low)]
    [InlineData(@"\??\C:\Program Files\Agent\a.sys", SignalSeverity.Low)]
    [InlineData(@"system32\DRIVERS\a.sys", SignalSeverity.Low)]
    [InlineData(@"C:\Users\kim\system32\a.sys", SignalSeverity.High)]
    [InlineData(@"C:\Windows\System32\spool\drivers\color\a.sys", SignalSeverity.High)]
    [InlineData(@"C:\Windows\Temp\a.sys", SignalSeverity.High)]
    [InlineData(@"C:\Tools\a.sys", SignalSeverity.High)]
    [InlineData(@"C:\Tool\a.sys", SignalSeverity.High)]
    public void Drivers_belong_in_the_system_folder(string path, SignalSeverity expected) =>
        Assert.Equal(expected, SignalRules.Evaluate(Event("Service Control Manager", 7045, ("ServiceName", "a"), ("ServiceType", "kernel mode driver"), ("ImagePath", path)))!.Severity);

    [Theory]
    [InlineData(@"HKLM\System\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential", "DWORD (0x00000001)", "T1112")]
    [InlineData(@"HKLM\System\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential", "DWORD (0x00000000)", null)]
    [InlineData(@"HKLM\System\CurrentControlSet\Control\Terminal Server\fDenyTSConnections", "DWORD (0x00000000)", "T1021.001")]
    [InlineData(@"HKLM\Schema\wcm://Vendor\metadata\elements\fDenyTSConnections\@default", "Binary Data", null)]
    [InlineData(@"HKCR\Player.folder\shell\open\command\(Default)", @"C:\Program Files\Player\a.exe", null)]
    [InlineData(@"HKU\S-1_Classes\ms-settings\shell\open\command\(Default)", "cmd.exe", "T1548.002")]
    [InlineData(@"HKU\S-1\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\a", @"C:\Users\Public\a.exe", "T1547.001")]
    [InlineData(@"HKU\S-1\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\a", @"C:\Program Files\Agent\a.exe", null)]
    public void Registry_changes_are_weighed_by_key_and_value(string key, string value, string? technique) =>
        Assert.Equal(technique, SignalRules.Evaluate(Event(Sysmon, 13, ("TargetObject", key), ("Details", value), ("Image", @"C:\a.exe")))?.Technique);

    [Fact]
    public void Scripts_recorded_by_powershell_are_read() =>
        Assert.Equal("T1546.003", SignalRules.Evaluate(Event("Microsoft-Windows-PowerShell", 4104, ("ScriptBlockText", "class CommandLineEventConsumer")))!.Technique);
}
