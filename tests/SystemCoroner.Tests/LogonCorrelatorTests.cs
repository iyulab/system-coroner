using SystemCoroner;
using static SystemCoroner.Tests.Records;

namespace SystemCoroner.Tests;

public class LogonCorrelatorTests
{
    private static List<string> Run(IEnumerable<LogonActivity> logons, LogonCorrelatorOptions? options = null)
    {
        var correlator = new LogonCorrelator(options);
        return [.. logons.SelectMany(correlator.Observe).Select(s => s.Id)];
    }

    [Fact]
    public void Brute_force_is_reported_once_per_window()
    {
        Assert.Empty(Run(Enumerable.Range(0, 9).Select(i => Fail(i * 0.1))));
        Assert.Equal([SignalIds.BruteForce], Run(Enumerable.Range(0, 80).Select(i => Fail(i * 0.1))));
        Assert.Equal([SignalIds.BruteForce, SignalIds.BruteForce], Run(Enumerable.Range(0, 150).Select(i => Fail(i * 0.1))));
    }

    [Fact]
    public void A_spray_is_found_before_it_reaches_the_brute_force_threshold() =>
        Assert.Equal([SignalIds.PasswordSpray], Run(Enumerable.Range(0, 5).Select(i => Fail(i, $"user{i}"))));

    [Fact]
    public void Names_that_differ_only_in_case_are_one_account() =>
        Assert.Empty(Run(new[] { "admin", "Admin", "ADMIN", "aDmin", "adMin" }.Select((a, i) => Fail(i, a))));

    [Fact]
    public void Distributed_guessing_is_found_by_account() =>
        Assert.Equal([SignalIds.DistributedGuessing], Run(Enumerable.Range(0, 5).Select(i => Fail(i, source: $"192.0.2.{i}"))));

    [Fact]
    public void A_success_after_failures_is_critical()
    {
        var correlator = new LogonCorrelator();
        for (var i = 0; i < 5; i++) correlator.Observe(Fail(i));
        var signal = Assert.Single(correlator.Observe(Success(5)));
        Assert.Equal((SignalIds.SuccessAfterFailures, SignalSeverity.Critical), (signal.Id, signal.Severity));
        Assert.Contains("after 5 failures", signal.Summary);
    }

    [Fact]
    public void A_spray_that_guesses_one_password_is_critical() =>
        Assert.Equal([SignalIds.PasswordSpray, SignalIds.SuccessAfterFailures],
            Run([.. Enumerable.Range(0, 6).Select(i => Fail(i * 0.1, $"user{i}")), Success(1, "user3")]));

    [Theory]
    [InlineData(2, 3, "admin")]    // a mistyped password
    [InlineData(5, 60, "admin")]   // failures long before
    [InlineData(5, 5, "other")]    // another account behind the same address
    public void An_ordinary_success_is_not_reported(int failures, double minute, string account) =>
        Assert.Empty(Run([.. Enumerable.Range(0, failures).Select(i => Fail(i)), Success(minute, account)]));

    [Fact]
    public void Slow_guessing_is_found_without_ever_reaching_the_fast_threshold()
    {
        Assert.Equal([SignalIds.SlowGuessing], Run(Enumerable.Range(0, 60).Select(i => Fail(i * 20))));
        Assert.Empty(Run(Enumerable.Range(0, 10).Select(i => Fail(i * 120))));
    }

    [Fact]
    public void A_spray_or_a_distributed_attack_spread_over_a_day_is_found()
    {
        Assert.Equal([SignalIds.SlowGuessing], Run(Enumerable.Range(0, 12).Select(i => Fail(i * 60, $"user{i}"))));
        Assert.Equal([SignalIds.SlowGuessing], Run(Enumerable.Range(0, 12).Select(i => Fail(i * 60, source: $"192.0.2.{i}"))));
        Assert.Empty(Run(Enumerable.Range(0, 12).Select(i => Fail(i * 600, $"user{i}"))));
    }

    [Fact]
    public void A_burst_is_not_also_reported_as_slow_guessing()
    {
        // Twelve accounts, or twelve sources, within one minute - and again when the burst runs across the turn of an hour or one more failure follows it.
        Assert.Equal([SignalIds.PasswordSpray, SignalIds.BruteForce], Run(Enumerable.Range(0, 12).Select(i => Fail(i / 12.0, $"user{i}"))));
        Assert.Equal([SignalIds.DistributedGuessing], Run(Enumerable.Range(0, 12).Select(i => Fail(i / 12.0, source: $"192.0.2.{i}"))));
        Assert.Equal([SignalIds.PasswordSpray, SignalIds.BruteForce], Run(Enumerable.Range(0, 12).Select(i => Fail(59.5 + i / 12.0, $"user{i}"))));
        Assert.Equal([SignalIds.PasswordSpray, SignalIds.BruteForce], Run([.. Enumerable.Range(0, 12).Select(i => Fail(i / 12.0, $"user{i}")), Fail(25, "user0")]));
    }

    [Fact]
    public void A_first_success_after_a_burst_has_gone_quiet_is_still_critical() =>
        Assert.Contains(SignalIds.SuccessAfterFailures, Run([.. Enumerable.Range(0, 12).Select(i => Fail(i / 12.0, $"user{i}")), Success(30, "user3")]));

    [Fact]
    public void A_first_success_after_a_day_of_guessing_is_critical_but_a_known_client_is_not()
    {
        var attack = Enumerable.Range(0, 60).Select(i => Fail(i * 20)).ToList();
        Assert.Equal([SignalIds.SlowGuessing, SignalIds.SuccessAfterFailures], Run([.. attack, Success(1300)]));
        Assert.Equal([SignalIds.SlowGuessing], Run([Success(-1), .. attack, Success(1300)]));
    }

    [Fact]
    public void A_client_with_an_outdated_password_is_less_severe_than_a_stranger()
    {
        LogonCorrelator known = new(), stranger = new();
        known.Observe(Success(-60));
        SecuritySignal? a = null, b = null;
        for (var i = 0; i < 10; i++)
        {
            a = known.Observe(Fail(i)).FirstOrDefault() ?? a;
            b = stranger.Observe(Fail(i)).FirstOrDefault() ?? b;
        }
        Assert.Equal((SignalSeverity.Medium, SignalSeverity.High), (a!.Severity, b!.Severity));
    }

    [Fact]
    public void Hosts_are_counted_apart_unless_asked_otherwise()
    {
        var logons = Enumerable.Range(0, 18).Select(i => Fail(i * 0.1) with { Host = $"SRV{i % 2}" }).ToList();
        Assert.Empty(Run(logons));
        Assert.Equal([SignalIds.BruteForce], Run(logons, new LogonCorrelatorOptions { AcrossHosts = true }));
    }

    [Fact]
    public void Failures_without_a_source_or_account_are_accepted() => Assert.Empty(Run(Enumerable.Range(0, 50).Select(i => Fail(i * 0.1, null, null))));

    [Fact]
    public void Forgetting_old_sources_keeps_the_active_one()
    {
        var noise = Enumerable.Range(0, 2_000).SelectMany(i => new[] { Fail(i * 0.001, null, $"n{i}"), Fail(i * 0.001, null, "192.0.2.10") });
        Assert.Contains(SignalIds.BruteForce, Run(noise, new LogonCorrelatorOptions { MaxTracked = 50 }));
    }

    [Fact]
    public void Guesses_minutes_apart_are_found_within_the_hour()
    {
        Assert.Equal([SignalIds.SlowGuessing], Run(Enumerable.Range(0, 12).Select(i => Fail(i * 4))));                                 // one account
        Assert.Equal([SignalIds.SlowGuessing], Run(Enumerable.Range(0, 8).Select(i => Fail(i * 4, $"user{i}"))));                       // many accounts
        Assert.Equal([SignalIds.SlowGuessing], Run(Enumerable.Range(0, 8).Select(i => Fail(i * 4, source: $"192.0.2.{i}"))));           // many sources
        Assert.Empty(Run(Enumerable.Range(0, 5).Select(i => Fail(i * 4))));
        Assert.Empty(Run(Enumerable.Range(0, 5).Select(i => Fail(i * 15))));
        Assert.Empty(Run(Enumerable.Range(0, 8).Select(i => Fail(i * 0.5))));                                                          // a short burst has its own limits
    }

    [Fact]
    public void A_burst_is_not_reported_again_as_slow_guessing() =>
        Assert.Equal([SignalIds.BruteForce], Run([.. Enumerable.Range(0, 12).Select(i => Fail(i * 0.1)), Fail(14)]));

    [Fact]
    public void Mistyped_passwords_that_were_then_typed_correctly_do_not_add_up()
    {
        Assert.Empty(Run(Enumerable.Range(0, 10).SelectMany(i => new[] { Fail(i * 5), Success(i * 5 + 0.1) })));                         // one person, every session
        Assert.Empty(Run(Enumerable.Range(0, 10).SelectMany(i => new[] { Fail(i * 5, $"user{i}"), Success(i * 5 + 0.1, $"user{i}") }))); // colleagues behind one address
        // Somebody else's success answers nothing.
        Assert.Equal([SignalIds.SlowGuessing], Run(Enumerable.Range(0, 8).SelectMany(i => new[] { Fail(i * 4), Success(i * 4 + 0.1, "other") })));
    }

    [Fact]
    public void Guessing_another_accounts_password_with_su_is_found()
    {
        LogonActivity Su(double minute, string message) => LogonActivity.FromSu(message, Start.AddMinutes(minute), "web1")!;
        var guesses = Enumerable.Range(0, 5).Select(i => Su(i * 0.1, "FAILED SU (to deploy) alice on pts/0")).ToList();
        Assert.Equal([SignalIds.SuccessAfterFailures], Run([.. guesses, Su(1, "(to deploy) alice on pts/0")]));
        Assert.Empty(Run([.. guesses.Take(3), Su(1, "(to deploy) alice on pts/0")]));  // mistyped
        Assert.Equal([SignalIds.BruteForce], Run(Enumerable.Range(0, 12).Select(i => Su(i * 0.1, "FAILED SU (to root) alice on pts/0"))));
        // Logged in as root, then became somebody else: su still says root.
        Assert.Equal([SignalIds.SuccessAfterFailures], Run([.. Enumerable.Range(0, 5).Select(i => Su(i * 0.1, "FAILED SU (to deploy) root on pts/0")), Su(1, "(to deploy) root on pts/0")]));
        // A scheduled job of root is not the one who guessed.
        Assert.Empty(Run([.. guesses, Su(1, "(to deploy) root on none")]));
        Assert.DoesNotContain(SignalIds.SuccessAfterFailures, Run(Enumerable.Range(0, 60).SelectMany(i => new[] { Su(i * 20, "FAILED SU (to locked) root on none"), Su(i * 20 + 15, "(to deploy) root on none") })));
    }

    [Fact]
    public void Guessing_a_password_with_sudo_is_found_and_a_colleague_is_not_blamed()
    {
        IReadOnlyList<LogonActivity> Sudo(double minute, string message) => LogonActivity.FromSudo(message, Start.AddMinutes(minute), "web1");
        const string Rest = " ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id";
        var guesses = Enumerable.Range(0, 2).SelectMany(i => Sudo(i, "alice : 3 incorrect password attempts" + Rest)).ToList();
        Assert.Equal([SignalIds.SuccessAfterFailures], Run([.. guesses, .. Sudo(3, "alice : " + Rest[3..])]));
        Assert.Empty(Run([.. guesses, .. Sudo(3, "bob : " + Rest[3..])]));
        Assert.Equal([SignalIds.BruteForce], Run(Enumerable.Range(0, 4).SelectMany(i => Sudo(i, "alice : 3 incorrect password attempts" + Rest))));
    }

    [Fact]
    public void A_success_that_may_have_needed_no_password_excuses_no_failure()
    {
        LogonActivity Free(double minute) => Success(minute) with { Unconfirmed = true };
        Assert.Contains(SignalIds.SlowGuessing, Run(Enumerable.Range(0, 10).SelectMany(i => new[] { Fail(i * 5), Free(i * 5 + 0.1) })));
        var correlator = new LogonCorrelator();
        correlator.Observe(Free(-60));
        Assert.Equal(SignalSeverity.High, Enumerable.Range(0, 10).SelectMany(i => correlator.Observe(Fail(i * 0.1))).Single().Severity);
    }

    [Fact]
    public void A_first_success_in_the_middle_of_slow_guessing_is_critical()
    {
        LogonActivity[] attack = [.. Enumerable.Range(0, 7).Select(i => Fail(i * 4))];
        Assert.Equal([SignalIds.SlowGuessing, SignalIds.SuccessAfterFailures], Run([.. attack, Success(28)]));
        Assert.Equal([SignalIds.SlowGuessing], Run([Success(-1), .. attack, Success(28)]));  // a client that got in before
        Assert.Equal([SignalIds.SlowGuessing], Run([.. attack, Success(50)]));               // long after the last attempt
    }
}
