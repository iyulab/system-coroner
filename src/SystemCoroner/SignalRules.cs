using System.Globalization;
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
                return Signal(SignalIds.LogCleared, SignalSeverity.High, "T1685.005", $"The Security log was cleared by {Value(e, "SubjectUserName")}.");
            case (Providers.EventLog, 104):
                return Signal(SignalIds.LogCleared, e.Field("Channel") is "System" or "Security" ? SignalSeverity.High : SignalSeverity.Medium, "T1685.005",
                    $"The {Value(e, "Channel")} log was cleared by {Value(e, "SubjectUserName")}.");

            // %%8448 and %%8450 are "success removed" and "failure removed"; the other two codes add auditing.
            case (Providers.SecurityAuditing, 4719):
                var removed = e.Field("AuditPolicyChanges") is { } changes
                              && (changes.Contains("%%8448", StringComparison.Ordinal) || changes.Contains("%%8450", StringComparison.Ordinal));
                return Signal(SignalIds.AuditPolicyChanged, removed ? SignalSeverity.High : SignalSeverity.Low, "T1685.001",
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
                return Installed(e.Field("ImagePath"), Value(e, "ServiceName"), e.Field("ServiceType")?.Contains("kernel", StringComparison.OrdinalIgnoreCase) == true);
            case (Providers.SecurityAuditing, 4697):
                return Installed(e.Field("ServiceFileName"), Value(e, "ServiceName"), e.Field("ServiceType") is "0x1" or "0x2");

            case (Providers.SecurityAuditing, 4698):
                var suspiciousTask = IsSuspiciousTask(e.Field("TaskContent"));
                return Signal(SignalIds.ScheduledTaskCreated, suspiciousTask ? SignalSeverity.High : SignalSeverity.Low, "T1053.005",
                    $"Scheduled task {Value(e, "TaskName")} was created by {Value(e, "SubjectUserName")}{(suspiciousTask ? " and runs a command typical of malware" : "")}.");

            case (Providers.SecurityAuditing, 4688):
                return From(CommandRules.Process(e.Field("NewProcessName"), null, e.Field("CommandLine"), e.Field("ParentProcessName"), Value(e, "SubjectUserName")));
            case (Providers.Sysmon, 1):
                return From(CommandRules.Process(e.Field("Image"), e.Field("OriginalFileName"), e.Field("CommandLine"), e.Field("ParentImage"), Value(e, "User")));
            case (Providers.PowerShell, 4104):
                return From(CommandRules.Script(e.Field("ScriptBlockText"), e.Field("Path")));
            case (Providers.SecurityAuditing, 4657):
                return From(CommandRules.RegistryValue($@"{e.Field("ObjectName")}\{e.Field("ObjectValueName")}", e.Field("NewValue"), e.Field("ProcessName")));
            case (Providers.Sysmon, 13):
                return From(CommandRules.RegistryValue(e.Field("TargetObject"), e.Field("Details"), e.Field("Image")));

            // Windows, installers and process viewers open the logon process too. A memory dump goes through the debug library,
            // and injected code reads from memory that belongs to no file.
            case (Providers.Sysmon, 10) when CommandRules.ProgramName(e.Field("TargetImage")) == "lsass" && ReadsMemory(e.Field("GrantedAccess")) && IsDumpOrInjected(e.Field("CallTrace")) && !IsInstalled(e.Field("SourceImage")):
                return Signal(SignalIds.CredentialTheft, SignalSeverity.High, "T1003.001", $"{Clip(CommandRules.ProgramName(e.Field("SourceImage")))} read the memory that holds logon secrets.");

            // An administrative share takes programs when software is spread from one machine to the next.
            case (Providers.SecurityAuditing, 5145) when e.Field("ShareName") is { } share && (share.EndsWith(@"\ADMIN$", StringComparison.OrdinalIgnoreCase) || share.EndsWith(@"\C$", StringComparison.OrdinalIgnoreCase))
                && WritesFile(e.Field("AccessMask")) && IsProgram(e.Field("RelativeTargetName")):
                return Signal(SignalIds.RemoteExecution, SignalSeverity.Medium, "T1021.002",
                    $"{Value(e, "SubjectUserName")} wrote the program {Value(e, "RelativeTargetName")} to an administrative share from {Value(e, "IpAddress")}.");

            case (Providers.SecurityAuditing, 4876):
                return Signal(SignalIds.CredentialTheft, SignalSeverity.Medium, "T1649", $"The certification authority was backed up by {Value(e, "SubjectUserName")}.");
            case (Providers.SecurityAuditing, 4662 or 4738 or 4742 or 4765 or 4781 or 4794 or 5136 or 5137 or 5141):
                return From(DirectoryRules.Evaluate(e));

            case (Providers.Defender, 5001 or 5010 or 5012):
                return Signal(SignalIds.ProtectionWeakened, SignalSeverity.High, "T1685", "Malware protection was turned off.");
            case (Providers.Defender, 5007):
                return e.Fields.FirstOrDefault(f => f.Key is "New Value" or "1").Value is { } value && value.Contains(@"\Exclusions\", StringComparison.OrdinalIgnoreCase)
                    ? Signal(SignalIds.ProtectionWeakened, SignalSeverity.High, "T1685", $"Malware protection was given an exclusion: {Clip(value)}.")
                    : null;
            case (Providers.Defender, 1116):
                return Signal(SignalIds.MalwareDetected, SignalSeverity.High, "T1204", $"Malware was detected: {Value(e, "Threat Name")}.");
        }

        // 15457: option name, old value, new value.
        if (Providers.IsSqlServer(e.Provider) && e.EventId == 15457 && e.Field("2") == "1" && e.Field("1") == "0"
            && e.Field("0") is { } option && option.ToLowerInvariant() is "xp_cmdshell" or "ole automation procedures")
            return Signal(SignalIds.DatabaseCodeExecutionEnabled, SignalSeverity.High, "T1505.001", $"SQL Server option {Clip(option)} was enabled.");

        return null;

        SecuritySignal? From(Finding? found) => found is null ? null : Signal(found.Id, found.Severity, found.Technique, found.Summary);

        SecuritySignal Installed(string? path, string name, bool driver)
        {
            if (CommandRules.ProgramName(Program(path)) is "psexesvc" or "remcomsvc" or "paexec" or "winexesvc" or "csexecsvc")
                return Signal(SignalIds.RemoteExecution, SignalSeverity.Medium, "T1569.002", $"Service {name} was installed to run commands sent from another machine.");
            if (driver && !IsDriverFolder(path))
                return Signal(SignalIds.ServiceInstalled, SignalSeverity.High, "T1543.003", $"Driver {name} was installed from an unusual folder: {Clip(Program(path) ?? "unknown path")}.");
            var suspicious = IsSuspiciousCommand(path);
            return Signal(SignalIds.ServiceInstalled, suspicious ? SignalSeverity.High : SignalSeverity.Low, "T1543.003",
                $"Service {name} was installed{(suspicious ? " and runs a command typical of malware" : "")}: {Clip(Program(path) ?? "unknown path")}.");
        }
    }

    /// <summary>
    /// Evaluates the command of a Linux service that was just enabled or started. The log names only the service, so read the
    /// command from its definition (<c>systemctl show --property=ExecStart</c>, or the unit file).
    /// </summary>
    /// <param name="unit">The name of the service.</param>
    /// <param name="command">What the service runs, arguments included; the signal never repeats the arguments.</param>
    /// <param name="time">When it was enabled or started.</param>
    /// <param name="host">The machine it runs on.</param>
    /// <returns>A signal when the command is typical of malware; otherwise null, as starting a service is ordinary administration.
    /// The command is matched against common forms, not interpreted: null does not show that it is harmless, and a script it names is not read.</returns>
    public static SecuritySignal? EvaluateLinuxService(string unit, string? command, DateTimeOffset time, string host)
    {
        ArgumentNullException.ThrowIfNull(unit);
        if (command is null) return null;
        var what = TemporaryProgramPattern().IsMatch(command) ? "runs a program from a folder for temporary files"
            : DownloadAndRunPattern().IsMatch(command) ? "downloads a command and runs it"
            : RemoteShellPattern().IsMatch(command) ? "gives a shell to another machine"
            : HiddenCodePattern().IsMatch(command) ? "runs code that it keeps encoded"
            : null;
        return what is null ? null
            : new SecuritySignal(SignalIds.ServiceInstalled, SignalSeverity.High, "T1543.002", $"Service {Clip(unit)} {what}.", time, host);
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

    internal static string Value(SecurityEvent e, string field) => Clip(e.Field(field) ?? "an unknown name");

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

    // PROCESS_VM_READ. Tools that only list processes ask for less.
    private static bool ReadsMemory(string? access) => Mask(access) is { } mask && (mask & 0x10) != 0;

    private static bool IsDumpOrInjected(string? trace) => trace is not null
        && (trace.Contains("UNKNOWN(", StringComparison.Ordinal) || trace.Contains("dbgcore", StringComparison.OrdinalIgnoreCase) || trace.Contains("dbghelp", StringComparison.OrdinalIgnoreCase));

    // FILE_WRITE_DATA
    private static bool WritesFile(string? access) => Mask(access) is { } mask && (mask & 0x2) != 0;

    private static long? Mask(string? value) =>
        value is not null && value.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
        && long.TryParse(value.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var mask) ? mask : null;

    private static bool IsProgram(string? file) =>
        file is not null && Path.GetExtension(file.AsSpan()) is { Length: > 0 } extension
        && (extension.Equals(".exe", StringComparison.OrdinalIgnoreCase) || extension.Equals(".dll", StringComparison.OrdinalIgnoreCase) || extension.Equals(".bat", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".ps1", StringComparison.OrdinalIgnoreCase) || extension.Equals(".sys", StringComparison.OrdinalIgnoreCase));

    // Script hosts and library loaders are Windows programs too, but they do what they are told.
    private static bool IsInstalled(string? path) =>
        TrustedPath.IsUnder(path, @"Program Files\", @"Program Files (x86)\", @"ProgramData\Microsoft\Windows Defender\")
        || (TrustedPath.IsIn(path, @"Windows\System32\", @"Windows\SysWOW64\", @"Windows\System32\wbem\")
            && CommandRules.ProgramName(path) is not ("rundll32" or "regsvr32" or "cscript" or "wscript" or "cmd" or "taskmgr"));

    private static bool IsDriverFolder(string? path) =>
        path is null || TrustedPath.IsIn(path, @"Windows\")
        || TrustedPath.IsUnder(path, @"Windows\System32\drivers\", @"Windows\System32\DriverStore\", @"Windows\WinSxS\", @"Program Files\", @"Program Files (x86)\", @"ProgramData\Microsoft\Windows Defender\")
        || TrustedPath.IsIn(path, @"Windows\System32\");

    internal static bool IsSuspiciousCommand(string? command) => command is not null && SuspiciousCommandPattern().IsMatch(command);

    [GeneratedRegex(@"\\(?:temp|users\\public|perflogs|\$recycle\.bin)\\|%(?:temp|tmp|comspec)%|\\\\127\.0\.0\.1\\|\\admin\$\\|(?:powershell|pwsh)(?:\.exe)?""?\s(?:.*[\s""'^])?[-/–—―](?:ec|en?|enc\w*|w\w*[""']?[\s:]+[""']?(?:h\w*|1))(?![\w-])|\b(?:mshta|bitsadmin|certutil|regsvr32)(?:\.exe)?\b|downloadstring|frombase64string",
        RegexOptions.Singleline | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SuspiciousCommandPattern();

    // An unquoted command line does not say where the program ends, so only the well-known folder may contain a space:
    // a shortened path is better than repeating an argument that may be a secret.
    [GeneratedRegex(@"^(?:""[^""]*""|(?:[a-z]:|%\w+%)\\Program Files(?: \(x86\))?\\\S+|\S+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ProgramPattern();

    // Linear in the length of the command, so all of it is read: whoever adds the service could hide the part that matters behind padding.
    private const string Shell = @"(?:/\S*/)?(?:ba|da|z|k|a)?sh\b";
    private const string Interpreter = @"(?:/\S*/)?(?:python[\d.]*|perl|ruby|node|php)";
    // sudo -u root · env A=1 · timeout 5: programs that only start the next one, with their options.
    private const string Wrappers = @"(?:(?:/\S*/)?(?:sudo|env|exec|nohup|command|setsid|nice|timeout|busybox)\s+(?:(?:-\S+(?:\s+[\w.:-]+)?|\w+=\S*|\d\S*)\s+)*)*";
    private const string TemporaryFolder = @"(?:/+[^\s/]+/+\.\.)*/+(?:\./+)*(?:tmp|var/+tmp|dev/+shm)/+\S";
    // & separates commands only when it stands alone: not in quotes, in an address, nor in a redirection such as 2>&1.
    private const string SameCommand = @"(?:[^;&]|""[^""]*""|'[^']*'|[<>]&|&>|&[^&\s])*";
    // A pipe into another program is ordinary, and so is one into an interpreter that was given its own code.
    private const string IntoInterpreter = @"\|&?\s*" + Wrappers + "(?:" + Shell + "|" + Interpreter + @"\s*(?:-\w*\s*)*(?:$|['"";|&}]))";
    private const string Substituted = @"(?:\b(?:ba|da|z|k|a)?sh\b|\beval\b)[^;|]*(?:<\(|\$\(|`)[^;]*";
    private const string Decoding = @"\bbase64\s+(?:\S+\s+)*?(?:-\w*[dD]\w*|--d\w*)\b";

    // The program comes first (systemd allows the prefixes @ - : + ! |), after path= or argv[]= in the output of systemctl show,
    // after a separator, or as the script of an interpreter.
    [GeneratedRegex(@"(?:^[\s@:+!|-]*|path=|argv\[\]=|ExecStart=[\s@:+!|-]*|[;&|'""]\s*)" + Wrappers + TemporaryFolder + @"|\b(?:(?:ba|da|z|k|a)?sh|python[\d.]*|perl|ruby|node|php)\s+(?:-\S+\s+)*" + TemporaryFolder, RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex TemporaryProgramPattern();

    // curl … | sh · sh <(curl …) · sh -c "$(curl …)"
    [GeneratedRegex(@"\b(?:curl|wget)\b" + SameCommand + IntoInterpreter + "|" + Substituted + @"\b(?:curl|wget)\b", RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex DownloadAndRunPattern();

    [GeneratedRegex(@"/dev/(?:tcp|udp)/|\b(?:nc|ncat|netcat)\b[^;|]*\s(?:-[a-z]*[ec][\s=]*|--(?:sh-)?exec[\s=]+)['""]?" + Shell + @"|\bsocat\b[^;|]*\b(?:exec|system|shell):", RegexOptions.NonBacktracking | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RemoteShellPattern();

    [GeneratedRegex(Decoding + SameCommand + IntoInterpreter + "|" + Substituted + Decoding + @"|\bexec\s*\(.*b64decode", RegexOptions.NonBacktracking | RegexOptions.Singleline | RegexOptions.CultureInvariant)]
    private static partial Regex HiddenCodePattern();

    [GeneratedRegex(@"^new user: name=(?<name>[^,]+), UID=(?<uid>\d+)", RegexOptions.CultureInvariant)]
    private static partial Regex NewUserPattern();

    [GeneratedRegex(@"^(?:add '(?<name>[^']+)' to group '(?<group>root|sudo|wheel|admin|docker)'|user (?<name>\S+) added by .+ to group (?<group>root|sudo|wheel|admin|docker)$|members of group (?<group>root|sudo|wheel|admin|docker) set by \S+ to (?<name>\S.*)$)", RegexOptions.CultureInvariant)]
    private static partial Regex PrivilegedMemberPattern();

    [GeneratedRegex(@"[\p{C}\s]+", RegexOptions.CultureInvariant)]
    private static partial Regex ControlPattern();
}
