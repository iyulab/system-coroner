using System.Collections.Frozen;
using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace SystemCoroner;

/// <summary>A public detection rule. Whoever shows a match must show <see cref="Author"/> with it: the rules are licensed on that condition.</summary>
/// <param name="Id">The identifier its author gave it.</param>
/// <param name="Title">What it detects, in the words of its author.</param>
/// <param name="Severity">How much attention a match deserves.</param>
/// <param name="Author">Who wrote it.</param>
/// <param name="Link">Where the original is.</param>
/// <param name="Techniques">The MITRE ATT&amp;CK techniques its author named.</param>
public sealed record SigmaRule(string Id, string Title, SignalSeverity Severity, string Author, string Link, IReadOnlyList<string> Techniques);

/// <summary>
/// Public Sigma rules, compiled ahead of time, applied to one event at a time. Safe to call from several threads.
/// This library holds no rules: they are data under a licence of their own and come in a package of their own.
/// </summary>
/// <remarks>Matching takes time proportional to the length of the event, whatever text an attacker puts in it.</remarks>
public sealed class SigmaRuleSet
{
    private readonly FrozenDictionary<(string Channel, int EventId), Entry[]> _byEvent;

    private sealed record Entry(SigmaRule Rule, string? Provider, Func<SecurityEvent, bool> Matches);

    /// <summary>Which collection the rules come from.</summary>
    public string Source { get; }

    /// <summary>The release of the collection.</summary>
    public string Version { get; }

    /// <summary>The licence of the rules.</summary>
    public string License { get; }

    /// <summary>The rules in use.</summary>
    public IReadOnlyList<SigmaRule> Rules { get; }

    /// <summary>What has to be read for every rule to see its events: channel and event numbers.</summary>
    public IReadOnlyDictionary<string, IReadOnlyList<int>> Events { get; }

    private SigmaRuleSet(string source, string version, string license, List<(string Channel, int EventId, Entry Entry)> entries)
    {
        (Source, Version, License) = (source, version, license);
        Rules = [.. entries.Select(e => e.Entry.Rule).DistinctBy(r => r.Id)];
        _byEvent = entries.GroupBy(e => (e.Channel, e.EventId)).ToFrozenDictionary(g => g.Key, g => g.Select(e => e.Entry).ToArray());
        Events = _byEvent.Keys.GroupBy(k => k.Channel).ToFrozenDictionary(g => g.Key, IReadOnlyList<int> (g) => [.. g.Select(k => k.EventId).Order()]);
    }

    /// <summary>Reads compiled rules.</summary>
    /// <param name="json">The output of the rule compiler.</param>
    /// <param name="include">Which rules to use on which channel and event number; all of them when left out. Use it to turn single rules off, or to leave out events that are too many to read.</param>
    /// <exception cref="InvalidDataException">The file is not a compiled rule set, or it needs a newer version of this library.</exception>
    public static SigmaRuleSet Load(Stream json, Func<SigmaRule, string, int, bool>? include = null)
    {
        ArgumentNullException.ThrowIfNull(json);
        try
        {
            using var document = JsonDocument.Parse(json);
            var root = document.RootElement;
            var entries = new List<(string, int, Entry)>();
            foreach (var r in root.GetProperty("rules").EnumerateArray())
            {
                var rule = new SigmaRule(Text(r, "id"), Text(r, "title"), Text(r, "level") == "critical" ? SignalSeverity.Critical : SignalSeverity.High, Text(r, "author"), Text(r, "link"),
                    [.. r.GetProperty("techniques").EnumerateArray().Select(t => t.GetString()!)]);
                foreach (var on in r.GetProperty("on").EnumerateArray())
                {
                    var channel = Text(on, "channel");
                    var ids = on.GetProperty("ids").EnumerateArray().Select(i => i.GetInt32()).Where(i => include?.Invoke(rule, channel, i) ?? true).ToList();
                    if (ids.Count == 0) continue;
                    var entry = new Entry(rule, on.TryGetProperty("provider", out var provider) ? provider.GetString() : null, Node(on.GetProperty("when")));
                    entries.AddRange(ids.Select(i => (channel, i, entry)));
                }
            }
            return new SigmaRuleSet(Text(root, "source"), Text(root, "version"), Text(root, "license"), entries);
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException or FormatException or ArgumentException or NotSupportedException or IndexOutOfRangeException)
        {
            throw new InvalidDataException("Not a rule set that this version can read: " + e.Message, e);
        }

        static string Text(JsonElement e, string name) => e.GetProperty(name).GetString() ?? throw new FormatException($"{name} is null");
    }

    /// <summary>The rules that an event matches, the most severe first. Empty for the vast majority.</summary>
    public IReadOnlyList<SigmaRule> Match(SecurityEvent e)
    {
        ArgumentNullException.ThrowIfNull(e);
        if (e.Channel is null || !_byEvent.TryGetValue((e.Channel, e.EventId), out var entries)) return [];
        List<SigmaRule>? found = null;
        foreach (var entry in entries)
            if ((entry.Provider is null || entry.Provider == e.Provider) && entry.Matches(e)) (found ??= []).Add(entry.Rule);
        return found is null ? [] : [.. found.OrderByDescending(r => r.Severity)];
    }

    // ["and"|"or", nodes...], ["not", node] or [field, operator, all, values].
    private static Func<SecurityEvent, bool> Node(JsonElement n)
    {
        var head = n[0].GetString();
        if (n.GetArrayLength() == 4 && n[2].ValueKind is JsonValueKind.True or JsonValueKind.False) return Test(head!, n[1].GetString()!, n[2].GetBoolean(), [.. n[3].EnumerateArray().Select(v => v.GetString()!)]);
        var nodes = n.EnumerateArray().Skip(1).Select(Node).ToArray();
        switch (head)
        {
            case "not" when nodes.Length == 1: return e => !nodes[0](e);
            case "and": return e => { foreach (var node in nodes) if (!node(e)) return false; return true; };
            case "or": return e => { foreach (var node in nodes) if (node(e)) return true; return false; };
            default: throw new FormatException($"unknown node {head}");
        }
    }

    private static Func<SecurityEvent, bool> Test(string field, string op, bool all, string[] values)
    {
        if (values.Length == 0) throw new FormatException("no values");
        if (op == "null") return e => string.IsNullOrEmpty(Read(e, field));
        var cased = op.EndsWith('!');
        var by = cased ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;
        Func<string, bool>[] tests = op.TrimEnd('!') switch
        {
            "equals" => Each(v => s => s.Equals(v, by)),
            "contains" => Each(v => s => s.Contains(v, by)),
            "startswith" => Each(v => s => s.StartsWith(v, by)),
            "endswith" => Each(v => s => s.EndsWith(v, by)),
            "like" => Each(v => { var parts = v.Split('\0'); return s => Like(s, parts, by); }),
            "re" => Each(Pattern),
            "cidr" => Each(v => { var network = IPNetwork.Parse(v); return s => IPAddress.TryParse(s, out var a) && network.Contains(a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a); }),
            _ => throw new FormatException($"unknown operator {op}"),
        };
        if (field == "$any") return e => all ? Array.TrueForAll(tests, t => e.Fields.Values.Any(t)) : e.Fields.Values.Any(s => Array.Exists(tests, t => t(s)));
        return e => Read(e, field) is { } s && (all ? Array.TrueForAll(tests, t => t(s)) : Array.Exists(tests, t => t(s)));

        Func<string, bool>[] Each(Func<string, Func<string, bool>> make) => [.. values.Select(make)];
    }

    private static Func<string, bool> Pattern(string pattern)
    {
        _ = Make();   // a bad one is refused when the rules are read
        // Kept only once an event gets this far: together the patterns take many times the memory of the rules, and most are never reached.
        var made = new Lazy<Regex>(Make);
        return s => made.Value.IsMatch(s);

        // Not the backtracking engine: an attacker chooses the text.
        Regex Make() => new(pattern, RegexOptions.NonBacktracking | RegexOptions.CultureInvariant);
    }

    /// <summary>The first and the last part are fixed to the ends; the others follow in order, anything between them.</summary>
    private static bool Like(string s, string[] parts, StringComparison by)
    {
        var end = s.Length - parts[^1].Length;
        if (end < parts[0].Length || !s.StartsWith(parts[0], by) || !s.EndsWith(parts[^1], by)) return false;
        var at = parts[0].Length;
        for (var i = 1; i < parts.Length - 1; i++)
        {
            var found = s.IndexOf(parts[i], at, end - at, by);
            if (found < 0) return false;
            at = found + parts[i].Length;
        }
        return true;
    }

    private static string? Read(SecurityEvent e, string field) => field switch
    {
        "$provider" => e.Provider,
        "$channel" => e.Channel,
        "$id" => e.EventId.ToString(CultureInfo.InvariantCulture),
        "$level" => e.Level?.ToString(CultureInfo.InvariantCulture),
        "$user" => User(e),
        "$details" => Details(e.Fields.GetValueOrDefault("NewValueType"), e.Fields.GetValueOrDefault("NewValue")),
        "$registry" => Registry($@"{e.Fields.GetValueOrDefault("ObjectName")}\{e.Fields.GetValueOrDefault("ObjectValueName")}"),
        _ => e.Fields.GetValueOrDefault(field),
    };

    // The rules are written for the values that Sysmon records. The audit records of Windows say the same differently.

    /// <summary>The account a program runs as: the one it was started for when Windows names one, else the one that started it.</summary>
    private static string User(SecurityEvent e)
    {
        var who = e.Fields.GetValueOrDefault("TargetUserName") is { Length: > 0 } and not "-" ? "Target" : "Subject";
        return e.Fields.GetValueOrDefault(who + "UserSid") switch
        {
            "S-1-5-18" => @"NT AUTHORITY\SYSTEM",   // recorded under the name of the computer
            "S-1-5-19" => @"NT AUTHORITY\LOCAL SERVICE",
            "S-1-5-20" => @"NT AUTHORITY\NETWORK SERVICE",
            _ => $@"{e.Fields.GetValueOrDefault(who + "DomainName")}\{e.Fields.GetValueOrDefault(who + "UserName")}",
        };
    }

    private const string Machine = @"\REGISTRY\MACHINE\", Users = @"\REGISTRY\USER\", ControlSet = @"SYSTEM\ControlSet";

    private static string Registry(string path)
    {
        if (path.StartsWith(Users, StringComparison.OrdinalIgnoreCase)) return @"HKU\" + path[Users.Length..];
        if (!path.StartsWith(Machine, StringComparison.OrdinalIgnoreCase)) return path;
        path = path[Machine.Length..];
        var number = ControlSet.Length;   // of three digits
        if (path.StartsWith(ControlSet, StringComparison.OrdinalIgnoreCase) && path.Length > number + 3 && path[number + 3] == '\\' && path.AsSpan(number, 3).IndexOfAnyExceptInRange('0', '9') < 0)
            path = @"SYSTEM\CurrentControlSet" + path[(number + 3)..];
        return @"HKLM\" + path;
    }

    private static string? Details(string? type, string? value)
    {
        var hex = value?.StartsWith("0x", StringComparison.OrdinalIgnoreCase) == true;
        var number = ulong.TryParse(hex ? value.AsSpan(2) : value, hex ? NumberStyles.AllowHexSpecifier : NumberStyles.None, CultureInfo.InvariantCulture, out var n);
        return type switch
        {
            "%%1876" when number => $"DWORD (0x{n:x8})",
            "%%1883" when number => $"QWORD (0x{n >> 32:x8}-0x{n & uint.MaxValue:x8})",
            "%%1875" => "Binary Data",
            "%%1873" or "%%1874" or "%%1879" when string.IsNullOrEmpty(value) => "(Empty)",
            _ => value,
        };
    }
}
