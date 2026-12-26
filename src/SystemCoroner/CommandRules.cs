using System.Globalization;
using System.Text;
using static SystemCoroner.SignalSeverity;

namespace SystemCoroner;

/// <summary>What a rule recognised, before the time and the machine are added.</summary>
internal sealed record Finding(string Id, SignalSeverity Severity, string Technique, string Summary);

/// <summary>Commands, scripts and registry changes that are rare in administration and common in intrusions.</summary>
/// <remarks>
/// A rule is a list of texts that must all occur. There is no backtracking, so the time taken grows only with the length of the
/// command, whatever an attacker writes. Commands that administrators use every day are left out even though intruders use them too.
/// </remarks>
internal static class CommandRules
{
    private sealed record Rule(string Id, SignalSeverity Severity, string Technique, string[] Programs, string[][] Needles, string What, long? Harmless = null);

    // "a|b" is "a or b". No programs means any program. See Normalise for the spelling that the texts are compared with.
    private static Rule R(string id, SignalSeverity severity, string technique, string programs, string what, params string[] needles) =>
        new(id, severity, technique, programs.Length == 0 ? [] : programs.Split('|'), [.. needles.Select(n => n.Split('|'))], what);

    private const string Shells = "powershell|pwsh|powershell_ise";

    private static readonly Rule[] Commands =
    [
        // Credentials
        R(SignalIds.CredentialTheft, High, "T1003.001", "", "copies the memory that holds logon secrets", "lsass", " -ma | -mm | -mp |minidump|.dmp"),
        R(SignalIds.CredentialTheft, High, "T1003.001", "", "copies the memory of another process with a system library", "comsvcs", "minidump|#24|#+24|#-"),
        R(SignalIds.CredentialTheft, High, "T1003.006", "", "asks a domain controller to replicate password data", "lsadump::dcsync|invoke-dcsync|get-adreplaccount"),
        R(SignalIds.CredentialTheft, High, "T1003.001", "", "runs a known credential theft tool", "sekurlsa::|lsadump::|mimikatz|nanodump|safetykatz|sharpkatz|pypykatz"),
        R(SignalIds.CredentialTheft, High, "T1003.003", "ntdsutil", "exports the directory database, which holds all password hashes", "ifm|create full"),
        R(SignalIds.CredentialTheft, High, "T1003.003", "", "copies the directory database, which holds all password hashes", "ntds.dit", "shadowcopy| copy |copy-item|esentutl|ninjacopy|-vss"),
        R(SignalIds.CredentialTheft, High, "T1003.002", "", "copies password hashes from a disk snapshot", "harddiskvolumeshadowcopy", @"\config\sam|\config\security|\config\system"),
        R(SignalIds.CredentialTheft, High, "T1003.002", "reg", "exports the registry parts that hold password hashes", " save | export ", @"hklm\sam|hklm\security|hklm\system "),
        R(SignalIds.CredentialTheft, Medium, "T1003.003", "vssadmin|wmic|diskshadow", "creates a disk snapshot, a way to read locked password stores", "create shadow|shadowcopy call create| -s "),
        R(SignalIds.CredentialTheft, High, "T1558.003", "", "requests service tickets to guess their passwords offline", "kerberoast|getuserspns"),
        R(SignalIds.CredentialTheft, Medium, "T1558.003", "setspn", "lists every service account of the domain", " -q ", "*/*"),
        R(SignalIds.CredentialTheft, High, "T1558.004", "", "collects logon replies to guess their passwords offline", "asreproast|asrep-roast|get-asrephash|getnpusers"),
        R(SignalIds.CredentialTheft, High, "T1550.003", "", "uses a stolen or forged Kerberos ticket", "kerberos::ptt|kerberos::golden|kerberos::silver|rubeus ptt|rubeus.exe ptt| asktgt | asktgs "),
        // "S4U" alone is also an ordinary logon type of scheduled tasks.
        R(SignalIds.CredentialTheft, High, "T1550.003", "", "uses a stolen or forged Kerberos ticket", " s4u ", " -impersonateuser:| -msdsspn:| -tgs:"),
        R(SignalIds.CredentialTheft, High, "T1552.006", "", "searches group policy files for passwords", "cpassword|get-gpppassword|get-gppautologon"),
        R(SignalIds.CredentialTheft, Medium, "T1649", "certutil", "exports the certification authority or its key", " -backupdb| -backupkey| -backup "),
        R(SignalIds.CredentialTheft, Medium, "T1555.004", "cmdkey|vaultcmd", "lists stored credentials", " -list"),
        R(SignalIds.CredentialTheft, Medium, "T1555.003", "", "reads passwords stored by a web browser", @"\login data|\logins.json|sharpchrome|lazagne"),

        // Running commands on other machines
        R(SignalIds.RemoteExecution, High, "T1021.002", "cmd|powershell", "sends its output to an administrative share, as remote control tools do", @"\\127.0.0.1\admin$|\\127.0.0.1\c$|\admin$\__|\c$\__output"),
        R(SignalIds.RemoteExecution, High, "T1047", "wmic", "starts a program on another machine", " -node:", "process call create"),
        R(SignalIds.RemoteExecution, Medium, "T1047", "wmic", "starts a program through WMI", "process call create"),
        R(SignalIds.RemoteExecution, Medium, "T1047", Shells, "starts a program through WMI", "win32_process", "invoke-wmimethod|invoke-cimmethod|create("),
        R(SignalIds.RemoteExecution, Medium, "T1021.003", Shells, "controls a program on another machine through DCOM", "gettypefromprogid|gettypefromclsid", "createinstance"),
        R(SignalIds.RemoteExecution, Medium, "T1569.002", "psexec|psexec64|paexec|remcom|csexec|winexe", "runs a program on another machine", @" \\"),
        R(SignalIds.RemoteExecution, Medium, "T1569.002", "psexesvc|remcomsvc|paexec|winexesvc|csexecsvc", "runs commands sent from another machine"),
        R(SignalIds.RemoteExecution, High, "T1569.002", "", "runs a known remote execution tool", "invoke-psexec|invoke-smbexec|invoke-wmiexec"),
        R(SignalIds.RemoteExecution, Medium, "T1543.003", "sc", "creates or changes a service on another machine", @" \\", " create | config "),
        R(SignalIds.RemoteExecution, Medium, "T1053.005", "schtasks", "creates a task on another machine", " -create ", " -s "),
        R(SignalIds.RemoteExecution, Medium, "T1053.002", "at", "creates a task on another machine", @" \\"),
        R(SignalIds.RemoteExecution, Medium, "T1021.002", "net|net1", "connects to an administrative share", " use ", @"\admin$|\c$|\ipc$"),
        R(SignalIds.RemoteExecution, High, "T1563.002", "", "takes over the session of another user", "tscon ", " -dest:"),
        R(SignalIds.RemoteExecution, Medium, "T1563.002", "mstsc", "watches or controls the session of another user", " -shadow:", " -noconsentprompt"),
        R(SignalIds.RemoteExecution, High, "T1572", "plink|ssh|putty", "opens a tunnel to remote desktop", " -r | -l | -d ", ":3389"),
        R(SignalIds.RemoteExecution, Medium, "T1090.001", "netsh", "forwards a network port to another machine", "portproxy", " add "),

        // Running code through trusted programs
        R(SignalIds.SuspiciousCommand, High, "T1059.001", "", "runs code straight from the network", "downloadstring|downloaddata|invoke-webrequest|iwr |invoke-restmethod|irm ", "downloadstring|invoke-expression| iex |iex(|reflection.assembly"),
        R(SignalIds.SuspiciousCommand, High, "T1059.001", "", "runs a known attack framework", "invoke-shellcode|invoke-empire|powersploit|nishang|invoke-obfuscation|invoke-reflectivepeinjection|invoke-psinject|cobaltstrike|amsiinitfailed|amsiutils"),
        R(SignalIds.SuspiciousCommand, High, "T1105", "certutil", "downloads a file with a certificate tool", "-urlcache|-verifyctl", "http|ftp"),
        R(SignalIds.SuspiciousCommand, High, "T1105", "mpcmdrun", "downloads a file with the malware scanner", " -downloadfile", " -url"),
        R(SignalIds.SuspiciousCommand, Medium, "T1140", "certutil", "decodes a hidden file", " -decode"),
        R(SignalIds.SuspiciousCommand, Medium, "T1197", "bitsadmin", "downloads or runs a file through a background transfer", " -transfer| -addfile| -setnotifycmdline"),
        R(SignalIds.SuspiciousCommand, High, "T1218.005", "mshta", "runs a script from the network or from its command line", "http|javascript:|vbscript:"),
        R(SignalIds.SuspiciousCommand, High, "T1218.010", "regsvr32", "runs a script through a registration tool", "scrobj| -i:http| -i:ftp"),
        R(SignalIds.SuspiciousCommand, High, "T1218.011", "rundll32", "runs a script through a library loader", "javascript:|vbscript:|url.dll,|launchinfsection|setupinfobjectinstallaction|pcwutl.dll,launchapplication|zipfldr.dll,routethecall"),
        R(SignalIds.SuspiciousCommand, Medium, "T1218.007", "msiexec", "installs a package from the network", "http:|https:|ftp:"),
        R(SignalIds.SuspiciousCommand, Medium, "T1218.007", "msiexec", "loads a library from a personal folder through the installer", " -y | -z ", ".dll", @"\users\|\temp\|\programdata\"),
        R(SignalIds.SuspiciousCommand, Medium, "T1218.008", "odbcconf", "loads a library through a database tool", "regsvr|.rsp| -f "),
        R(SignalIds.SuspiciousCommand, Medium, "T1218.003", "cmstp", "runs an installation script", ".inf| -s | -au "),
        R(SignalIds.SuspiciousCommand, Medium, "T1218.004", "installutil", "runs code while hiding its log", " -logfile= | -logtoconsole=false| -u "),
        R(SignalIds.SuspiciousCommand, Medium, "T1218.009", "regasm|regsvcs", "runs code through a registration tool", @" -u |\temp\|\appdata\|\users\public\"),
        R(SignalIds.SuspiciousCommand, Medium, "T1218.001", "hh", "opens or unpacks a help file that can run code", " -decompile|http|.chm::"),
        R(SignalIds.SuspiciousCommand, High, "T1218", "msdt", "runs code through a troubleshooting tool", "it_browseforfile|it_rebrowseforfile"),
        R(SignalIds.SuspiciousCommand, High, "T1218", "wuauclt", "loads a library through the update client", " -updatedeploymentprovider", " -runhandlercomserver"),
        R(SignalIds.SuspiciousCommand, High, "T1218.013", "mavinject", "inserts code into another process", " -injectrunning"),
        R(SignalIds.SuspiciousCommand, High, "T1216", "", "runs commands through a signed script", "syncappvpublishingserver", ";"),
        R(SignalIds.SuspiciousCommand, High, "T1216.001", "", "runs commands through a signed script", "pubprn.vbs", "script:"),
        R(SignalIds.SuspiciousCommand, High, "T1216", "", "runs commands through a signed script", "cl_invocation|cl_mutexverifiers", "syncinvoke|runafterandcleanup"),
        R(SignalIds.SuspiciousCommand, Medium, "T1202", "forfiles|pcalua|scriptrunner", "starts another program to hide its origin", " -c cmd| -c powershell| -a | -appvscript"),
        R(SignalIds.SuspiciousCommand, High, "T1220", "wmic|msxsl", "runs a script through a style sheet", " -format:http| -format:ftp|.xsl"),

        // Weakening defences and removing traces
        R(SignalIds.LogCleared, High, "T1685.005", "wevtutil", "clears an event log", " cl | clear-log "),
        R(SignalIds.LogCleared, High, "T1685.005", Shells, "clears an event log", "clear-eventlog|remove-eventlog"),
        R(SignalIds.LogCleared, Medium, "T1070", "fsutil", "deletes the record of file changes", " usn ", "deletejournal"),
        R(SignalIds.AuditPolicyChanged, High, "T1685.001", "auditpol", "turns off auditing", " -clear|:disable| -remove"),
        R(SignalIds.AuditPolicyChanged, Medium, "T1685.001", "appcmd", "turns off web server logging", "httplogging", "dontlog:true"),
        R(SignalIds.ProtectionWeakened, High, "T1685", "", "turns off malware protection or gives it an exclusion", "set-mppreference|add-mppreference", "-disable|-exclusion"),
        R(SignalIds.ProtectionWeakened, High, "T1685", "sc|net|net1|taskkill", "stops malware protection or security logging", " stop | delete | -im | config ", " windefend | sense | sysmon| eventlog | msmpeng"),
        R(SignalIds.ProtectionWeakened, High, "T1685", "fltmc", "unloads a file system driver, as is done to blind security software", " unload "),
        R(SignalIds.ProtectionWeakened, High, "T1686", "netsh", "turns off the firewall", "firewall", "state off|opmode disable|mode=disable"),
        R(SignalIds.ProtectionWeakened, Medium, "T1553.006", "bcdedit", "allows unsigned drivers", "testsigning on|nointegritychecks on"),
        R(SignalIds.RecoveryDisabled, High, "T1490", "", "deletes the snapshots and backups needed for recovery", "vssadmin|shadowcopy|wbadmin", " delete |resize shadowstorage|remove-wmiobject|.delete()"),
        R(SignalIds.RecoveryDisabled, High, "T1490", "bcdedit", "turns off automatic recovery", "recoveryenabled no|ignoreallfailures"),

        // Staying in. net.exe hands its work to net1.exe, so only the second is matched.
        R(SignalIds.AccountCreated, Medium, "T1136.001", "net1", "creates an account", " user ", " -add"),
        R(SignalIds.AccountCreated, Medium, "T1136.001", Shells, "creates an account", "new-localuser"),
        R(SignalIds.PrivilegedGroupMember, High, "T1098.007", "net1", "adds an account to the administrators", " localgroup | group ", "administrators |domain admins|enterprise admins", " -add"),
        R(SignalIds.PersistenceAdded, High, "T1546.003", "", "makes WMI run a command on an event", "commandlineeventconsumer|activescripteventconsumer|__filtertoconsumerbinding"),
        R(SignalIds.PersistenceAdded, High, "T1546.007", "netsh", "loads a library whenever the network shell starts", " add helper "),
        R(SignalIds.PersistenceAdded, Medium, "T1505.004", "appcmd|gacutil", "adds a module to the web server", "install module|add module| -i "),
        R(SignalIds.PersistenceAdded, Medium, "T1505.004", Shells, "adds a module to the web server", "new-webglobalmodule|enable-webglobalmodule"),
        R(SignalIds.PersistenceAdded, Medium, "T1547.001", "reg", "makes a command run at every logon", " add ", @"\currentversion\run"),
        R(SignalIds.PersistenceAdded, Medium, "T1546.015", "reg", "replaces a component that programs load", " add ", @"hkcu\software\classes\clsid", "server32"),

        // Mapping the network: only commands that ask about a whole domain.
        R(SignalIds.Reconnaissance, High, "T1087.002", "", "maps the domain for an attack", "sharphound|bloodhound|powerview|invoke-userhunter|get-netuser|get-netcomputer|get-domainuser|get-domaincomputer|find-localadminaccess"),
        R(SignalIds.Reconnaissance, Medium, "T1087.002", "adfind|ldifde|csvde", "exports directory objects", " -f | -gcb"),
        R(SignalIds.Reconnaissance, Medium, "T1482", "nltest", "lists the domain's trusts", " -domain_trusts| -trusted_domains"),
        R(SignalIds.Reconnaissance, Medium, "T1069.002", "net1", "lists the domain's administrators", " group ", "domain admins|enterprise admins|domain controllers", " -dom"),
    ];

    // Compared with "key\value = data", and with commands that write the registry.
    private static readonly Rule[] Registry =
    [
        R(SignalIds.PersistenceAdded, High, "T1547.005", "", "loads a library into the logon process", @"\control\lsa", "security packages"),
        R(SignalIds.PersistenceAdded, High, "T1547.002", "", "loads a library into the logon process", @"\control\lsa", "authentication packages|notification packages"),
        R(SignalIds.DirectoryTampering, High, "T1098", "", "lets the recovery account of a domain controller log on", @"\control\lsa", "dsrmadminlogonbehavior") with { Harmless = 0 },
        R(SignalIds.CredentialTheft, High, "T1112", "", "keeps logon passwords in memory in plain text", @"\wdigest", "uselogoncredential") with { Harmless = 0 },
        R(SignalIds.PersistenceAdded, High, "T1546.012", "", "runs another program whenever a chosen program starts or ends", @"\image file execution options\|\silentprocessexit\", "debugger|monitorprocess"),
        R(SignalIds.PersistenceAdded, High, "T1546.010", "", "loads a library into every program", "appinit_dlls", ".dll"),
        R(SignalIds.SuspiciousCommand, High, "T1548.002", "", "prepares a way around the administrator prompt", @"\ms-settings\shell\open\command|\mscfile\shell\open\command|\exefile\shell\runas\command|\folder\shell\open\command"),
        R(SignalIds.ProtectionWeakened, High, "T1685", "", "turns off malware protection", @"\windows defender", "disablerealtimemonitoring|disableantispyware|disablebehaviormonitoring|disableioavprotection") with { Harmless = 0 },
        R(SignalIds.RemoteExecution, Medium, "T1021.001", "", "allows remote desktop", @"\control\terminal server|\windows nt\terminal services", "fdenytsconnections") with { Harmless = 1 },
    ];

    private static readonly HashSet<string> Interpreters =
        ["cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "certutil", "bitsadmin", "msdt", "msbuild", "installutil"];

    /// <summary>Evaluates a started program. The command itself is never repeated: it can hold passwords.</summary>
    /// <param name="image">The path of the program.</param>
    /// <param name="original">The name its publisher gave it, when known. Unlike the path it survives renaming.</param>
    /// <param name="command">Its command line.</param>
    /// <param name="parent">The path of the program that started it.</param>
    /// <param name="user">Who ran it.</param>
    public static Finding? Process(string? image, string? original, string? command, string? parent, string user)
    {
        var program = ProgramName(image);
        var text = Normalise(command);
        var published = ProgramName(original);
        if (program == "appcmd" && TrustedPath.IsFile(parent, @"Windows\System32\inetsrv\iissetup.exe")) return null;   // installing the web server itself
        var best = Match(Commands, text, program, published);
        if (((program == "reg" || published == "reg") && text.Contains(" add ", StringComparison.Ordinal)) || WritesRegistry(text))
            best = Worse(best, Match(Registry, text, program, null));
        if (Interpreters.Contains(program) || Interpreters.Contains(published))
            best = Worse(best, StartedBy(ProgramName(parent)));
        return best is null ? null : new(best.Id, best.Severity, best.Technique, $"{SignalRules.Clip(program.Length == 0 ? "A program" : program)}, run by {user}, {best.What}.");
    }

    /// <summary>Evaluates a script that PowerShell recorded.</summary>
    /// <remarks>
    /// A rule about commands has to be met by one statement: a long script that downloads a file in one place and runs something else in
    /// another is ordinary. Registry rules look at the whole script, which usually names the key first and writes it later.
    /// </remarks>
    /// <param name="script">The text of the script.</param>
    /// <param name="path">The file it came from, when it came from a file.</param>
    public static Finding? Script(string? script, string? path)
    {
        // The modules of PowerShell itself define and list these commands. Profiles lie outside the module folders and stay covered.
        if (TrustedPath.IsUnder(path, @"Windows\System32\WindowsPowerShell\v1.0\Modules\", @"Windows\SysWOW64\WindowsPowerShell\v1.0\Modules\", @"Program Files\PowerShell\7\Modules\", @"Windows\diagnostics\")) return null;
        var text = Normalise(script);
        Rule? best = null;
        foreach (var statement in Statements(script)) best = Worse(best, Match(Commands, Normalise(statement), "powershell", null));
        if (WritesRegistry(text)) best = Worse(best, Match(Registry, text, "powershell", null));
        return best is null ? null : new(best.Id, best.Severity, best.Technique, $"A PowerShell script {best.What}.");
    }

    /// <summary>The lines of a script, with the lines that PowerShell reads as one put together.</summary>
    private static IEnumerable<string> Statements(string? script)
    {
        var open = new StringBuilder();
        foreach (var line in (script ?? "").Split('\n'))
        {
            var text = line.TrimEnd();
            open.Append(text).Append(' ');
            if (text.EndsWith('`') || text.EndsWith('|') || text.EndsWith('(')) continue;
            yield return open.ToString();
            open.Clear();
        }
        if (open.Length > 0) yield return open.ToString();
    }

    /// <summary>Evaluates a registry value that was written.</summary>
    public static Finding? RegistryValue(string? path, string? data, string? image)
    {
        // The service manager writes the key of every new service, which the system log records as well.
        if (path is null || (path.Contains(@"\Services\", StringComparison.OrdinalIgnoreCase) && TrustedPath.IsFile(image, @"Windows\System32\services.exe"))) return null;
        var rule = Match(Registry, Normalise($"{path} = {data}"), "", null);
        if (rule is null && SignalRules.IsSuspiciousCommand(data))
            rule = path.Contains(@"\CurrentVersion\Run", StringComparison.OrdinalIgnoreCase) ? R(SignalIds.PersistenceAdded, High, "T1547.001", "", "makes a command typical of malware run at every logon")
                : path.Contains(@"\Services\", StringComparison.OrdinalIgnoreCase) && path.EndsWith(@"\ImagePath", StringComparison.OrdinalIgnoreCase)
                    ? R(SignalIds.ServiceInstalled, High, "T1543.003", "", "makes a service run a command typical of malware")
                : path.Contains(@"\CLSID\", StringComparison.OrdinalIgnoreCase) && path.Contains("Server32", StringComparison.OrdinalIgnoreCase)
                    ? R(SignalIds.PersistenceAdded, High, "T1546.015", "", "replaces a component that programs load")
                : null;
        return rule is null ? null : new(rule.Id, rule.Severity, rule.Technique, $"A registry change by {SignalRules.Clip(image is null ? "an unknown program" : ProgramName(image))} {rule.What}.");
    }

    // For a command interpreter, what started it can say more than what it was told to do.
    private static Rule? StartedBy(string parent) => parent switch
    {
        "winword" or "excel" or "powerpnt" or "outlook" or "msaccess" or "mspub" or "visio" => R(SignalIds.SuspiciousCommand, High, "T1566.001", "", "was started by an Office document"),
        "w3wp" or "httpd" or "nginx" or "php" or "php-cgi" => R(SignalIds.SuspiciousCommand, High, "T1505.003", "", "was started by a web server"),
        "sqlservr" => R(SignalIds.SuspiciousCommand, High, "T1505.001", "", "was started by a database server"),
        "fodhelper" or "computerdefaults" or "eventvwr" or "sdclt" => R(SignalIds.SuspiciousCommand, High, "T1548.002", "", "was started by a program that skips the administrator prompt"),
        "mmc" => R(SignalIds.RemoteExecution, Medium, "T1021.003", "", "was started by a management console, which can be controlled from another machine"),
        "wmiprvse" => R(SignalIds.RemoteExecution, Medium, "T1047", "", "was started through WMI, which can be used from another machine"),
        "winrshost" => R(SignalIds.RemoteExecution, Medium, "T1021.006", "", "was started from another machine"),
        _ => null,
    };

    private static bool WritesRegistry(string text) => text.Contains("itemproperty", StringComparison.Ordinal) && !text.Contains("remove-itemproperty", StringComparison.Ordinal);

    /// <summary>The number being written, when it can be read. A rule about a switch stays silent only for the harmless number.</summary>
    private static long? Written(string text)
    {
        foreach (var marker in (ReadOnlySpan<string>)["(0x", " -d ", " -value ", " -value:", " = "])
        {
            var start = text.LastIndexOf(marker, StringComparison.Ordinal);
            if (start < 0) continue;
            var rest = text.AsSpan(start + marker.Length);
            var end = rest.IndexOfAny(' ', ')', ';');
            var word = end < 0 ? rest : rest[..end];
            var hex = marker == "(0x" || word.StartsWith("0x", StringComparison.Ordinal);
            if (marker != "(0x" && hex) word = word[2..];
            if (long.TryParse(word, hex ? NumberStyles.AllowHexSpecifier : NumberStyles.None, CultureInfo.InvariantCulture, out var number)) return number;
        }
        return null;
    }

    private static Rule? Worse(Rule? first, Rule? second) => first is null || second?.Severity > first.Severity ? second : first;

    private static Rule? Match(Rule[] rules, string text, string program, string? original)
    {
        Rule? best = null;
        foreach (var rule in rules)
            if ((best is null || rule.Severity > best.Severity)
                && (rule.Programs.Length == 0 || rule.Programs.Contains(program) || (original is { Length: > 0 } && rule.Programs.Contains(original)))
                && rule.Needles.All(any => any.Any(n => text.Contains(n, StringComparison.Ordinal)))
                && (rule.Harmless is null || Written(text) != rule.Harmless))
                best = rule;
        return best;
    }

    /// <summary>The file name of a path, in lower case and without <c>.exe</c>.</summary>
    internal static string ProgramName(string? path)
    {
        if (path is null) return "";
        var name = path.AsSpan().Trim().Trim('"');
        name = name[(name.LastIndexOfAny('\\', '/') + 1)..];
        if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) name = name[..^4];
        return name.ToString().ToLowerInvariant();
    }

    /// <summary>One spelling for the many that Windows accepts: lower case, no quotes or escapes, single spaces (also for <c>|</c>), options as <c>-x</c>, short root key names.</summary>
    internal static string Normalise(string? command)
    {
        var text = new StringBuilder((command?.Length ?? 0) + 2).Append(' ');
        foreach (var raw in command ?? "")
        {
            if (raw is '"' or '\'' or '^' or '`') continue;
            var c = raw is '–' or '—' or '―' ? '-' : raw == '|' || char.IsWhiteSpace(raw) ? ' ' : char.ToLowerInvariant(raw);
            if (c == ' ' && text[^1] == ' ') continue;
            text.Append(c == '/' && text[^1] == ' ' ? '-' : c);
        }
        if (text[^1] != ' ') text.Append(' ');
        return text.Replace("hkey_local_machine", "hklm").Replace("hkey_current_user", "hkcu").Replace(@"hklm:\", @"hklm\").Replace(@"hkcu:\", @"hkcu\").ToString();
    }
}
