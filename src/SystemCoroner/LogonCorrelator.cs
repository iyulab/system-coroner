namespace SystemCoroner;

/// <summary>Thresholds for <see cref="LogonCorrelator"/>.</summary>
public sealed record LogonCorrelatorOptions
{
    /// <summary>The period in which fast attacks are counted. A finding is not repeated within it.</summary>
    public TimeSpan Window { get; init; } = TimeSpan.FromMinutes(10);

    /// <summary>Failures from one source within <see cref="Window"/> that count as brute force.</summary>
    public int BruteForceFailures { get; init; } = 10;

    /// <summary>Different accounts one source fails on within <see cref="Window"/> that count as a password spray.</summary>
    public int SprayAccounts { get; init; } = 5;

    /// <summary>Different sources that fail on one account within <see cref="Window"/> that count as distributed guessing.</summary>
    public int DistributedSources { get; init; } = 5;

    /// <summary>Failures within <see cref="Window"/> that make a following success suspicious.</summary>
    public int FailuresBeforeSuccess { get; init; } = 5;

    /// <summary>
    /// The period in which steady guessing is counted: attempts minutes apart, too far apart for <see cref="Window"/> and over too soon for the
    /// 24-hour limits below.
    /// </summary>
    public TimeSpan SteadyWindow { get; init; } = TimeSpan.FromHours(1);

    /// <summary>
    /// Failures from one source, or on one account, within <see cref="SteadyWindow"/> and spread over more than <see cref="Window"/>, that count
    /// as slow guessing. A failure that the same source followed with a success on the same account does not count: that is a mistyped password.
    /// </summary>
    public int SteadyFailures { get; init; } = 6;

    /// <summary>Different accounts one source fails on, or different sources that fail on one account, in the last 24 hours that count as slow guessing.</summary>
    public int SlowDistinct { get; init; } = 10;

    /// <summary>
    /// Counts a source or an account over all hosts together. Turn it on where logons of several machines arrive in one place and
    /// a source means the same thing on each of them; an attack spread over machines is invisible otherwise.
    /// </summary>
    public bool AcrossHosts { get; init; }

    /// <summary>Different hours of the last 24 in which one source failed that count as slow guessing.</summary>
    public int SlowHours { get; init; } = 6;

    /// <summary>Failures in the last 24 hours that slow guessing needs in addition to <see cref="SlowHours"/>.</summary>
    public int SlowFailures { get; init; } = 20;

    /// <summary>Sources and accounts remembered at once. The least recently seen is forgotten first, so memory stays bounded.</summary>
    public int MaxTracked { get; init; } = 10_000;
}

/// <summary>
/// Finds attacks that no single logon shows. Feed it every <see cref="LogonActivity"/> in the order it is read. Time is taken from
/// the events, so stored logs and live logs give the same result. Not thread-safe.
/// </summary>
public sealed class LogonCorrelator(LogonCorrelatorOptions? options = null)
{
    private const int MaxRecent = 1_000;

    private readonly LogonCorrelatorOptions _options = options ?? new();
    private readonly Dictionary<(string Kind, string Host, string Service, string Name), History> _histories = [];

    /// <summary>Takes one logon into account and returns what it reveals; usually nothing.</summary>
    public IReadOnlyList<SecuritySignal> Observe(LogonActivity logon)
    {
        ArgumentNullException.ThrowIfNull(logon);
        List<SecuritySignal> found = [];
        // Windows account names ignore case; treating the others alike only merges names that differ in case.
        var account = logon.Account?.ToLowerInvariant();
        var bySource = logon.Source is { } source ? Get("source", logon, source) : null;
        var byAccount = account is not null ? Get("account", logon, account) : null;

        if (logon.Succeeded)
        {
            var from = logon.Time - _options.Window;
            // Several people can share one address, so failures on other accounts count only when the source tried many of them.
            var spraying = bySource?.DistinctSince(from) >= _options.SprayAccounts;
            // Without a password in it, a success says nothing about what others guessed.
            var others = logon.Unconfirmed ? null : byAccount;
            var failures = Math.Max(bySource?.FailuresSince(from, spraying ? null : account) ?? 0, others?.FailuresSince(from) ?? 0);
            var summary = $"{Name(logon.Account)} logged on to {logon.Service} from {Name(logon.Source)} after {failures} failures.";
            var suspicious = failures >= _options.FailuresBeforeSuccess;

            // A source that has been guessing for hours and gets in for the first time. One that got in before is a known client.
            if (!suspicious && !logon.Unconfirmed && bySource is not null && IsSlow(bySource, logon.Time) && !bySource.HasSucceeded(account))
            {
                suspicious = true;
                summary = $"{Name(logon.Account)} logged on to {logon.Service} from {Name(logon.Source)} for the first time, after {bySource.LastDay(logon.Time).Total} failures from there in 24 hours.";
            }
            // The same for guesses minutes apart, as long as they were still going on.
            if (!suspicious && bySource?.HasSucceeded(account) != true
                && Math.Max(StillGuessing(bySource, account, logon.Time), StillGuessing(others, null, logon.Time)) is var steady && steady >= _options.FailuresBeforeSuccess)
            {
                suspicious = true;
                summary = $"{Name(logon.Account)} logged on to {logon.Service} from {Name(logon.Source)} for the first time, after {steady} failures within {_options.SteadyWindow.TotalMinutes:0} minutes.";
            }
            if (!logon.Unconfirmed)
            {
                bySource?.AddSuccess(account, logon.Time);
                byAccount?.AddSuccess(logon.Source, logon.Time);
            }
            if (suspicious && (byAccount ?? bySource)!.ShouldReport(SignalIds.SuccessAfterFailures, logon.Time, _options.Window))
                found.Add(Signal(SignalIds.SuccessAfterFailures, SignalSeverity.Critical, "T1110", summary));
            return found;
        }

        bySource?.AddFailure(logon.Time, account);
        byAccount?.AddFailure(logon.Time, logon.Source);
        var since = logon.Time - _options.Window;

        if (bySource is not null)
        {
            var failures = bySource.FailuresSince(since);
            var accounts = bySource.DistinctSince(since);
            if (accounts >= _options.SprayAccounts && bySource.ShouldReport(SignalIds.PasswordSpray, logon.Time, _options.Window))
                found.Add(Signal(SignalIds.PasswordSpray, SignalSeverity.High, "T1110.003",
                    $"{Name(logon.Source)} failed to log on to {logon.Service} as {accounts} different accounts ({failures} failures)."));
            if (failures >= _options.BruteForceFailures && bySource.ShouldReport(SignalIds.BruteForce, logon.Time, _options.Window))
                // A client that used to get in with this account and no longer does usually has an outdated password.
                found.Add(Signal(SignalIds.BruteForce, bySource.HasSucceeded(account) && accounts <= 1 ? SignalSeverity.Medium : SignalSeverity.High, "T1110.001",
                    $"{Name(logon.Source)} failed to log on to {logon.Service} {failures} times within {_options.Window.TotalMinutes:0} minutes."));
            // A burst is reported above. Slow guessing is what stays under those thresholds, so it needs more than one hour.
            if (accounts < _options.SprayAccounts && failures < _options.BruteForceFailures && bySource.LastDay(logon.Time).Hours > 1
                && IsSlow(bySource, logon.Time) && bySource.ShouldReport(SignalIds.SlowGuessing, logon.Time, TimeSpan.FromDays(1)))
            {
                var (hours, total) = bySource.LastDay(logon.Time);
                found.Add(Signal(SignalIds.SlowGuessing, SignalSeverity.Medium, "T1110",
                    $"{Name(logon.Source)} failed to log on to {logon.Service} {total} times as {Math.Max(bySource.DistinctLastDay(logon.Time), 1)} accounts, spread over {hours} hours of the last 24."));
            }
            else if (IsSteady(bySource, logon.Time, out var steady) && bySource.ShouldReport(SignalIds.SlowGuessing, logon.Time, TimeSpan.FromDays(1)))
                found.Add(Signal(SignalIds.SlowGuessing, SignalSeverity.Medium, "T1110",
                    $"{Name(logon.Source)} failed to log on to {logon.Service} {steady} times within {_options.SteadyWindow.TotalMinutes:0} minutes, minutes apart."));
        }

        if (byAccount is not null)
        {
            var sources = byAccount.DistinctSince(since);
            if (sources >= _options.DistributedSources && byAccount.ShouldReport(SignalIds.DistributedGuessing, logon.Time, _options.Window))
                found.Add(Signal(SignalIds.DistributedGuessing, SignalSeverity.High, "T1110",
                    $"{sources} different sources failed to log on to {logon.Service} as {Name(logon.Account)}."));
            else if (sources < _options.DistributedSources && byAccount.LastDay(logon.Time).Hours > 1
                     && byAccount.DistinctLastDay(logon.Time) is var daily && daily >= _options.SlowDistinct
                     && byAccount.ShouldReport(SignalIds.SlowGuessing, logon.Time, TimeSpan.FromDays(1)))
                found.Add(Signal(SignalIds.SlowGuessing, SignalSeverity.Medium, "T1110",
                    $"{daily} different sources failed to log on to {logon.Service} as {Name(logon.Account)} in the last 24 hours."));
            // One source is reported above; an account adds something only when the attempts came from several.
            else if (IsSteady(byAccount, logon.Time, out var steady) && byAccount.DistinctSince(logon.Time - _options.SteadyWindow) > 1
                     && byAccount.ShouldReport(SignalIds.SlowGuessing, logon.Time, TimeSpan.FromDays(1)))
                found.Add(Signal(SignalIds.SlowGuessing, SignalSeverity.Medium, "T1110",
                    $"{steady} attempts to log on to {logon.Service} as {Name(logon.Account)} failed within {_options.SteadyWindow.TotalMinutes:0} minutes, from different sources."));
        }
        return found;

        SecuritySignal Signal(string id, SignalSeverity severity, string technique, string summary) => new(id, severity, technique, summary, logon.Time, logon.Host);
    }

    private bool IsSlow(History source, DateTimeOffset now)
    {
        var (hours, total) = source.LastDay(now);
        return (hours >= _options.SlowHours && total >= _options.SlowFailures) || source.DistinctLastDay(now) >= _options.SlowDistinct;
    }

    private bool IsSteady(History history, DateTimeOffset now, out int failures)
    {
        var (count, first, _) = history.UnresolvedSince(now - _options.SteadyWindow);
        failures = count;
        // A burst has been reported as what it is.
        return count >= _options.SteadyFailures && now - first > _options.Window && !history.ReportedSince(now - _options.SteadyWindow);
    }

    /// <summary>Unanswered failures of the last <see cref="LogonCorrelatorOptions.SteadyWindow"/>, or 0 when the last one is older than <see cref="LogonCorrelatorOptions.Window"/>.</summary>
    private int StillGuessing(History? history, string? other, DateTimeOffset now) =>
        history?.UnresolvedSince(now - _options.SteadyWindow, other) is { } found && now - found.Last <= _options.Window ? found.Count : 0;

    private static string Name(string? value) => value is null ? "an unknown name" : SignalRules.Clip(value);

    private History Get(string kind, LogonActivity logon, string name)
    {
        var key = (kind, _options.AcrossHosts ? "" : logon.Host, logon.Service, name);
        if (!_histories.TryGetValue(key, out var history))
        {
            if (_histories.Count >= Math.Max(_options.MaxTracked, 2))
                // Dropping a tenth at a time keeps the cost of the sort away from most calls.
                foreach (var old in _histories.OrderBy(h => h.Value.LastSeen).Take(Math.Max(1, _histories.Count / 10)).Select(h => h.Key).ToList())
                    _histories.Remove(old);
            _histories[key] = history = new History();
        }
        if (logon.Time > history.LastSeen) history.LastSeen = logon.Time;
        return history;
    }

    private sealed class History
    {
        private readonly Queue<(DateTimeOffset Time, string? Other)> _recent = new();
        private readonly Dictionary<long, int> _hours = [];
        private readonly Dictionary<string, DateTimeOffset> _reported = [];
        private readonly Dictionary<string, DateTimeOffset> _others = [];
        private readonly Dictionary<string, DateTimeOffset> _succeeded = [];

        public DateTimeOffset LastSeen { get; set; } = DateTimeOffset.MinValue;

        public void AddFailure(DateTimeOffset time, string? other)
        {
            _recent.Enqueue((time, other));
            if (_recent.Count > MaxRecent) _recent.Dequeue();
            if (other is not null)
            {
                if (_others.Count >= MaxRecent && !_others.ContainsKey(other))
                    foreach (var old in _others.OrderBy(o => o.Value).Take(MaxRecent / 10).Select(o => o.Key).ToList()) _others.Remove(old);
                _others[other] = time;
            }
            var hour = Hour(time);
            _hours[hour] = _hours.GetValueOrDefault(hour) + 1;
            if (_hours.Count > 25)
                foreach (var old in _hours.Keys.Where(h => h <= Hour(LastSeen) - 24).ToList()) _hours.Remove(old);
        }

        public int FailuresSince(DateTimeOffset since, string? other = null)
        {
            var count = 0;
            foreach (var failure in _recent)
                if (failure.Time >= since && (other is null || failure.Other == other)) count++;
            return count;
        }

        /// <summary>Failures that no later success of the same account and source answered.</summary>
        public (int Count, DateTimeOffset First, DateTimeOffset Last) UnresolvedSince(DateTimeOffset since, string? other = null)
        {
            var (count, first, last) = (0, DateTimeOffset.MaxValue, DateTimeOffset.MinValue);
            foreach (var failure in _recent)
            {
                if (failure.Time < since || (other is not null && failure.Other != other)) continue;
                if (Answered(failure.Other, failure.Time)) continue;
                count++;
                if (failure.Time < first) first = failure.Time;
                if (failure.Time > last) last = failure.Time;
            }
            return (count, first, last);
        }

        public int DistinctSince(DateTimeOffset since) =>
            _recent.Where(f => f.Time >= since && f.Other is not null).Select(f => f.Other).Distinct(StringComparer.Ordinal).Count();

        public int DistinctLastDay(DateTimeOffset now)
        {
            var from = now.AddDays(-1);
            var count = 0;
            foreach (var (other, time) in _others)
                if (time > from && !Answered(other, time)) count++;
            return count;
        }

        public void AddSuccess(string? other, DateTimeOffset time)
        {
            if (other is not null && (_succeeded.Count < MaxRecent || _succeeded.ContainsKey(other))) _succeeded[other] = time;
        }

        private bool Answered(string? other, DateTimeOffset failure) => other is not null && _succeeded.TryGetValue(other, out var success) && success >= failure;

        public bool HasSucceeded(string? other) => other is not null && _succeeded.ContainsKey(other);

        public (int Hours, int Total) LastDay(DateTimeOffset now)
        {
            var from = Hour(now) - 24;
            int hours = 0, total = 0;
            foreach (var (hour, count) in _hours)
                if (hour > from) { hours++; total += count; }
            return (hours, total);
        }

        public bool ReportedSince(DateTimeOffset since)
        {
            foreach (var time in _reported.Values)
                if (time >= since) return true;
            return false;
        }

        public bool ShouldReport(string id, DateTimeOffset now, TimeSpan quiet)
        {
            if (_reported.TryGetValue(id, out var last) && now - last < quiet) return false;
            _reported[id] = now;
            return true;
        }

        private static long Hour(DateTimeOffset time) => time.UtcTicks / TimeSpan.TicksPerHour;
    }
}
