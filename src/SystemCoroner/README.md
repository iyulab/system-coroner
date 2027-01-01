# SystemCoroner

Finds traces of an intrusion in Windows, SQL Server and OpenSSH logs.

- **Reads structure, not text.** Decisions use the provider, event number, field values and SIDs, so they are the same on every display language.
- **Knows single events that matter.** Cleared logs, reduced auditing, new administrators, suspicious services and tasks, disabled malware protection, `xp_cmdshell`, credential theft, changes to a domain directory, commands typical of intrusions. Each maps to a MITRE ATT&CK technique.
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

For OpenSSH, use `LogonActivity.FromSshd(message, time, host)`; for `su` and `sudo`, `FromSu` and `FromSudo`; for `useradd` and `usermod`, `SignalRules.EvaluateLinuxAccountMessage`; for the command of a service that was just enabled, `EvaluateLinuxService`.

`SigmaRuleSet` applies public [Sigma](https://sigmahq.io) rules to the same events. The rules come in a package of their own, [`SystemCoroner.SigmaRules`](https://www.nuget.org/packages/SystemCoroner.SigmaRules), because their license is not the one of this library: the author of a rule has to be shown with its match.

## What to know before relying on it

- It only sees what was logged. Windows logs failed logons and account changes to the `Security` channel, which needs administrator rights to read; scheduled tasks and `4697` need auditing that is off by default.
- `LogonCorrelator` starts empty. Give it the last day of stored logs after a restart if slow guessing matters.
- Most rules need only the events that Windows records by default. Started programs need process creation auditing with command lines (4688) or Sysmon; directory changes other than accounts need directory service auditing (4662, 5136, 5137, 5141); writes to shares need detailed file share auditing (5145).
- `SigmaRuleSet.Events` lists what the rules look at. Image loads, network connections, file and DNS events (Sysmon 3, 7, 11, 22) are numerous; leave them out with the filter of `Load` when the machine cannot spare the reading.
- A summary names the program that ran, never its arguments: they can hold passwords.
- `SecuritySignal.Summary` can contain names chosen by an attacker. Encode it before display, and never treat it as instructions when passing it to a language model.
- The default thresholds are starting points. A service with an outdated password looks like brute force.
