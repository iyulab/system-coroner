using System.Text;
using SystemCoroner;
using SystemCoroner.SigmaRules;
using static SystemCoroner.Tests.Records;

namespace SystemCoroner.Tests;

public class SigmaRuleSetTests
{
    private static SigmaRuleSet Rules(string when, string channel = "Security", int id = 1, string level = "high") => SigmaRuleSet.Load(new MemoryStream(Encoding.UTF8.GetBytes(
        $$"""{"source":"s","version":"v","license":"l","rules":[{"id":"r1","title":"T","level":"{{level}}","author":"Ann, Bo","link":"https://example.org/r1","techniques":["T1003.001"],"on":[{"channel":"{{channel}}","ids":[{{id}}],"when":{{when}}}]}]}""")));

    private static bool Matches(string when, params (string Name, string Value)[] fields) => Rules(when).Match(Event("p", 1, fields) with { Channel = "Security" }).Count == 1;

    [Theory]
    [InlineData("equals", "ABC", true)]
    [InlineData("equals", "ab", false)]
    [InlineData("equals!", "ABC", false)]
    [InlineData("contains", "B", true)]
    [InlineData("contains!", "B", false)]
    [InlineData("startswith", "AB", true)]
    [InlineData("endswith", "BC", true)]
    [InlineData("endswith", "AB", false)]
    [InlineData("re", "^a.c$", true)]
    [InlineData("re", "^A", false)]
    [InlineData("like", "a\\u0000c", true)]
    [InlineData("like", "ab\\u0000bc", false)]
    [InlineData("like", "\\u0000b\\u0000", true)]
    public void An_operator_compares_the_whole_value(string op, string value, bool matches) =>
        Assert.Equal(matches, Matches($$"""["F","{{op}}",false,["{{value}}"]]""", ("F", "abc")));

    [Fact]
    public void All_values_or_any_value() =>
        Assert.Equal((true, false), (Matches("""["F","contains",false,["a","x"]]""", ("F", "abc")), Matches("""["F","contains",true,["a","x"]]""", ("F", "abc"))));

    [Fact]
    public void Nodes_combine_tests()
    {
        const string when = """["and",["F","contains",false,["a"]],["not",["or",["G","equals",false,["1"]],["G","equals",false,["2"]]]]]""";
        Assert.True(Matches(when, ("F", "a"), ("G", "3")));
        Assert.True(Matches(when, ("F", "a")));
        Assert.False(Matches(when, ("F", "a"), ("G", "2")));
    }

    [Theory]
    [InlineData("192.0.2.77", true)]
    [InlineData("::ffff:192.0.2.77", true)]
    [InlineData("198.51.100.1", false)]
    [InlineData("-", false)]
    public void Networks_contain_addresses(string address, bool matches) => Assert.Equal(matches, Matches("""["Ip","cidr",false,["192.0.2.0/24"]]""", ("Ip", address)));

    [Fact]
    public void A_missing_value_matches_only_null()
    {
        Assert.True(Matches("""["F","null",false,[""]]"""));
        Assert.False(Matches("""["F","null",false,[""]]""", ("F", "x")));
        Assert.False(Matches("""["F","contains",false,[""]]"""));
    }

    [Fact]
    public void Registry_audit_records_are_read_under_the_names_that_rules_use() =>
        Assert.True(Matches("""["$registry","equals",false,["HKLM\\SOFTWARE\\X\\Y"]]""", ("ObjectName", @"\REGISTRY\MACHINE\SOFTWARE\X"), ("ObjectValueName", "Y")));

    [Theory]
    [InlineData(@"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\EventLog", @"HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Start")]
    [InlineData(@"\REGISTRY\MACHINE\SYSTEM\ControlSetup\X", @"HKLM\SYSTEM\ControlSetup\X\Start")]
    [InlineData(@"\REGISTRY\USER\S-1-5-21-1\Software", @"HKU\S-1-5-21-1\Software\Start")]
    public void A_key_has_the_name_that_rules_use(string key, string name) =>
        Assert.True(Matches($$"""["$registry","equals",false,[{{System.Text.Json.JsonSerializer.Serialize(name)}}]]""", ("ObjectName", key), ("ObjectValueName", "Start")));

    [Theory]
    [InlineData("%%1876", "4", "DWORD (0x00000004)")]
    [InlineData("%%1876", "4294967295", "DWORD (0xffffffff)")]
    [InlineData("%%1883", "0x0", "QWORD (0x00000000-0x00000000)")]
    [InlineData("%%1883", "0x1d68fee7614abe0", "QWORD (0x01d68fee-0x7614abe0)")]
    [InlineData("%%1875", "%%1800", "Binary Data")]
    [InlineData("%%1873", "", "(Empty)")]
    [InlineData("%%1873", "4", "4")]
    public void A_registry_value_is_written_the_way_that_rules_expect(string type, string value, string written) =>
        Assert.True(Matches($$"""["$details","equals",false,["{{written}}"]]""", ("NewValueType", type), ("NewValue", value)));

    [Theory]
    [InlineData("S-1-5-18", "HOST$", "S-1-0-0", "-", @"NT AUTHORITY\SYSTEM")]
    [InlineData("S-1-5-18", "HOST$", "S-1-5-19", "LOCAL SERVICE", @"NT AUTHORITY\LOCAL SERVICE")]
    [InlineData("S-1-5-18", "HOST$", "S-1-5-21-1-1001", "ann", @"D\ann")]
    [InlineData("S-1-5-21-1-1001", "ann", "S-1-0-0", "-", @"D\ann")]
    public void A_program_belongs_to_the_account_it_runs_as(string startedBySid, string startedBy, string forSid, string startedFor, string user) =>
        Assert.True(Matches($$"""["$user","equals",false,[{{System.Text.Json.JsonSerializer.Serialize(user)}}]]""",
            ("SubjectUserSid", startedBySid), ("SubjectUserName", startedBy), ("SubjectDomainName", "D"), ("TargetUserSid", forSid), ("TargetUserName", startedFor), ("TargetDomainName", "D")));

    [Fact]
    public void A_match_names_the_author()
    {
        var rule = Assert.Single(Rules("""["F","equals",false,["x"]]""", level: "critical").Match(Event("p", 1, ("F", "x")) with { Channel = "Security" }));
        Assert.Equal(("Ann, Bo", "https://example.org/r1", SignalSeverity.Critical), (rule.Author, rule.Link, rule.Severity));
    }

    [Theory]
    [InlineData("""["F","soundslike",false,["x"]]""")]
    [InlineData("""["xor",["F","equals",false,["x"]]]""")]
    [InlineData("""["F","re",false,["(a)\\1"]]""")]
    [InlineData("[]")]
    public void Rules_that_cannot_be_read_are_refused(string when) => Assert.Throws<InvalidDataException>(() => Rules(when));

    [Fact]
    public void Every_rule_of_the_package_can_be_read_and_names_its_author()
    {
        var all = SigmaHqRules.Load();
        Assert.True(all.Rules.Count > 1000);
        Assert.All(all.Rules, r => Assert.True(r.Author.Length > 0 && r.Link.StartsWith("https://github.com/SigmaHQ/sigma/blob/", StringComparison.Ordinal)));
        Assert.Contains(4688, all.Events["Security"]);
        Assert.Equal("Detection Rule License 1.1", all.License);
    }

    [Fact]
    public void Rules_and_events_can_be_left_out()
    {
        var off = SigmaHqRules.Load().Rules[0].Id;
        var some = SigmaHqRules.Load((rule, channel, id) => rule.Id != off && channel == "Security" && id != 4688);
        Assert.DoesNotContain(some.Rules, r => r.Id == off);
        Assert.Equal("Security", Assert.Single(some.Events).Key);
        Assert.DoesNotContain(4688, some.Events["Security"]);
    }

    [Fact]
    public void Text_chosen_by_an_attacker_does_not_slow_the_rules_down()
    {
        var all = SigmaHqRules.Load();
        var text = string.Concat(Enumerable.Repeat("powershell -e ^\"^\"aaaa$( ", 40_000));
        var e = Event("Microsoft-Windows-PowerShell", 4104, ("ScriptBlockText", text)) with { Channel = "Microsoft-Windows-PowerShell/Operational" };
        var clock = System.Diagnostics.Stopwatch.StartNew();
        all.Match(e);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10), $"{clock.Elapsed}");
    }
}
