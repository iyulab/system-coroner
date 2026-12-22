using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace SystemCoroner;

/// <summary>Reads Windows event XML, as printed by <c>wevtutil qe /f:xml</c> or <c>/f:RenderedXml</c> or returned by <c>EventRecord.ToXml()</c>.</summary>
/// <remarks>
/// Event data can hold text chosen by an attacker, including characters that XML forbids. Each record is read by itself, so a
/// damaged one never hides its neighbours.
/// </remarks>
public static partial class WindowsEventXml
{
    private static readonly XNamespace Ns = "http://schemas.microsoft.com/win/2004/08/events/event";

    /// <summary>Parses one <c>Event</c> element. Returns <c>null</c> when it has no usable event number or time.</summary>
    public static SecurityEvent? Parse(XElement element)
    {
        ArgumentNullException.ThrowIfNull(element);
        var system = element.Element(Ns + "System");
        if (system is null
            || !int.TryParse(system.Element(Ns + "EventID")?.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var id)
            || !DateTimeOffset.TryParse(system.Element(Ns + "TimeCreated")?.Attribute("SystemTime")?.Value, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal, out var time))
            return null;

        return new SecurityEvent(
            time,
            system.Element(Ns + "Computer")?.Value ?? string.Empty,
            system.Element(Ns + "Provider")?.Attribute("Name")?.Value ?? string.Empty,
            id,
            ReadFields(element),
            system.Element(Ns + "Channel")?.Value,
            int.TryParse(system.Element(Ns + "Level")?.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var level) ? level : null,
            long.TryParse(system.Element(Ns + "EventRecordID")?.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var record) ? record : null);
    }

    /// <summary>Parses a sequence of <c>Event</c> elements without a common root. Records that cannot be used are skipped.</summary>
    public static IReadOnlyList<SecurityEvent> ParseMany(string xml) => ParseMany(xml, out _);

    /// <summary>Parses a sequence of <c>Event</c> elements without a common root.</summary>
    /// <param name="xml">The elements, one after another.</param>
    /// <param name="skipped">How many records could not be used. Report it: a skipped record may be the interesting one.</param>
    public static IReadOnlyList<SecurityEvent> ParseMany(string xml, out int skipped)
    {
        var events = ReadElements(xml, out skipped).Select(Parse).ToList();
        skipped += events.Count(e => e is null);
        return [.. events.OfType<SecurityEvent>()];
    }

    /// <summary>Splits a sequence of <c>Event</c> elements for callers that need more than <see cref="SecurityEvent"/> holds. Forbidden characters are replaced by U+FFFD.</summary>
    /// <param name="xml">The elements, one after another.</param>
    /// <param name="skipped">How many records are not well-formed.</param>
    public static IReadOnlyList<XElement> ReadElements(string xml, out int skipped)
    {
        ArgumentNullException.ThrowIfNull(xml);
        var elements = new List<XElement>();
        skipped = 0;
        // Splitting on the tags is safe: event data is escaped, so it cannot contain them.
        for (var start = NextStart(xml, 0); start >= 0;)
        {
            var next = NextStart(xml, start + 1);
            var record = xml[start..(next < 0 ? xml.Length : next)];
            try
            {
                elements.Add(XElement.Parse(ForbiddenPattern().Replace(record, Allowed)));
            }
            catch (XmlException)
            {
                skipped++;
            }
            start = next;
        }
        return elements;
    }

    private static int NextStart(string xml, int from)
    {
        for (var i = from; (i = xml.IndexOf("<Event", i, StringComparison.Ordinal)) >= 0; i++)
            if (i + 6 < xml.Length && (xml[i + 6] == '>' || char.IsWhiteSpace(xml[i + 6]))) return i;
        return -1;
    }

    private static string Allowed(Match match)
    {
        if (!match.Groups["code"].Success) return "\uFFFD";
        var text = match.Groups["code"].Value;
        var valid = text[0] is 'x' or 'X'
            ? int.TryParse(text.AsSpan(1), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var code)
            : int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out code);
        return valid && (code is 0x9 or 0xA or 0xD or (>= 0x20 and <= 0xD7FF) or (>= 0xE000 and <= 0xFFFD) or (>= 0x10000 and <= 0x10FFFF)) ? match.Value : "\uFFFD";
    }

    // Character references, control characters, the two noncharacters XML forbids, and surrogates without their other half.
    [GeneratedRegex(@"&#(?<code>[xX][0-9a-fA-F]+|[0-9]+);|[\x00-\x08\x0B\x0C\x0E-\x1F\uFFFE\uFFFF]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]", RegexOptions.CultureInvariant)]
    private static partial Regex ForbiddenPattern();

    private static Dictionary<string, string> ReadFields(XElement element)
    {
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        var position = 0;
        foreach (var data in element.Element(Ns + "EventData")?.Elements(Ns + "Data") ?? [])
        {
            // The position counts every value, so a provider that names only some of them keeps stable numbers.
            fields.TryAdd(data.Attribute("Name")?.Value ?? position.ToString(CultureInfo.InvariantCulture), data.Value);
            position++;
        }
        // UserData (used by log-cleared records) nests its values one level down, in a namespace of its own.
        foreach (var value in element.Element(Ns + "UserData")?.Elements().FirstOrDefault()?.Elements() ?? [])
            fields.TryAdd(value.Name.LocalName, value.Value);
        return fields;
    }
}
