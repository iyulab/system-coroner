namespace SystemCoroner;

/// <summary>How much attention a signal deserves on its own.</summary>
public enum SignalSeverity
{
    /// <summary>Worth keeping as context; common in normal administration.</summary>
    Low = 1,

    /// <summary>Should be explained by a known change.</summary>
    Medium = 2,

    /// <summary>One occurrence should be investigated.</summary>
    High = 3,

    /// <summary>Consistent with an attack that has already succeeded.</summary>
    Critical = 4,
}

/// <summary>A possible trace of an intrusion.</summary>
/// <param name="Id">A stable identifier, for example <c>log-cleared</c>. See <see cref="SignalIds"/>.</param>
/// <param name="Severity">How much attention it deserves.</param>
/// <param name="Technique">The MITRE ATT&amp;CK technique, for example <c>T1685.005</c>.</param>
/// <param name="Summary">One sentence stating what was observed. It can contain text chosen by an attacker.</param>
/// <param name="Time">When it was observed.</param>
/// <param name="Host">Where it was observed.</param>
public sealed record SecuritySignal(string Id, SignalSeverity Severity, string Technique, string Summary, DateTimeOffset Time, string Host);

/// <summary>The identifiers used in <see cref="SecuritySignal.Id"/>. They do not change between versions.</summary>
public static class SignalIds
{
    /// <summary>An event log was cleared.</summary>
    public const string LogCleared = "log-cleared";
    /// <summary>The audit policy was changed.</summary>
    public const string AuditPolicyChanged = "audit-policy-changed";
    /// <summary>A user account was created.</summary>
    public const string AccountCreated = "account-created";
    /// <summary>An account was added to a privileged group.</summary>
    public const string PrivilegedGroupMember = "privileged-group-member";
    /// <summary>A service was installed.</summary>
    public const string ServiceInstalled = "service-installed";
    /// <summary>A scheduled task was created.</summary>
    public const string ScheduledTaskCreated = "scheduled-task-created";
    /// <summary>Malware protection was turned off or given an exclusion.</summary>
    public const string ProtectionWeakened = "protection-weakened";
    /// <summary>Malware was detected.</summary>
    public const string MalwareDetected = "malware-detected";
    /// <summary>Stored or remembered credentials were read, exported or requested.</summary>
    public const string CredentialTheft = "credential-theft";
    /// <summary>A domain directory was changed in a way that grants or hides control.</summary>
    public const string DirectoryTampering = "directory-tampering";
    /// <summary>A command was run on, or from, another machine.</summary>
    public const string RemoteExecution = "remote-execution";
    /// <summary>A command that has few everyday uses was run.</summary>
    public const string SuspiciousCommand = "suspicious-command";
    /// <summary>Something was set up to run again later.</summary>
    public const string PersistenceAdded = "persistence-added";
    /// <summary>Backups or recovery were removed.</summary>
    public const string RecoveryDisabled = "recovery-disabled";
    /// <summary>A whole domain was mapped.</summary>
    public const string Reconnaissance = "reconnaissance";
    /// <summary>A database option that allows running code on the host was enabled.</summary>
    public const string DatabaseCodeExecutionEnabled = "database-code-execution-enabled";
    /// <summary>Many failed logons from one source.</summary>
    public const string BruteForce = "brute-force";
    /// <summary>One source failed to log on to many accounts.</summary>
    public const string PasswordSpray = "password-spray";
    /// <summary>Many sources failed to log on to one account.</summary>
    public const string DistributedGuessing = "distributed-guessing";
    /// <summary>Failed logons spread thinly over many hours.</summary>
    public const string SlowGuessing = "slow-guessing";
    /// <summary>A logon succeeded after repeated failures.</summary>
    public const string SuccessAfterFailures = "success-after-failures";
}
