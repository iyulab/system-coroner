# SystemCoroner

Finds traces of an intrusion in Windows, SQL Server and OpenSSH logs.

- **Reads structure, not text.** Decisions use the provider, event number, field values and SIDs, so they are the same on every display language.
- **Knows single events that matter.** Cleared logs, reduced auditing, new administrators, suspicious services and tasks, disabled malware protection, `xp_cmdshell`. Each maps to a MITRE ATT&CK technique.
- **Correlates logons.** Brute force, password spray, distributed guessing, slow guessing, and a success after repeated failures.
- **Runs anywhere.** No dependencies, Native AOT compatible, bounded memory. It performs no I/O: you supply the records.

```csharp
var correlator = new LogonCorrelator();

foreach (var e in WindowsEventXml.ParseMany(xml))          // wevtutil qe Security /f:xml
{
    if (SignalRules.Evaluate(e) is { } signal)
        Report(signal);
    if (LogonActivity.From(e) is { } logon)
        foreach (var finding in correlator.Observe(logon))
            Report(finding);
}
```

For OpenSSH, use `LogonActivity.FromSshd(message, time, host)`; for `useradd` and `usermod`, `SignalRules.EvaluateLinuxAccountMessage`.

## What to know before relying on it

- It only sees what was logged. Windows logs failed logons and account changes to the `Security` channel, which needs administrator rights to read; scheduled tasks and `4697` need auditing that is off by default.
- `LogonCorrelator` starts empty. Give it the last day of stored logs after a restart if slow guessing matters.
- `SecuritySignal.Summary` can contain names chosen by an attacker. Encode it before display, and never treat it as instructions when passing it to a language model.
- The default thresholds are starting points. A service with an outdated password looks like brute force.
