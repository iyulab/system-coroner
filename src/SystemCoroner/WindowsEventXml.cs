using System.Globalization;
using System.Xml.Linq;

namespace SystemCoroner;

/// <summary>Reads Windows event XML, as printed by <c>wevtutil qe /f:xml</c> or <c>/f:RenderedXml</c> or returned by <c>EventRecord.ToXml()</c>.</summary>
public static class WindowsEventXml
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
    /// <exception cref="System.Xml.XmlException">The text is not well-formed XML.</exception>
    public static IReadOnlyList<SecurityEvent> ParseMany(string xml)
    {
        ArgumentNullException.ThrowIfNull(xml);
        return [.. XElement.Parse($"<Events>{xml}</Events>").Elements(Ns + "Event").Select(Parse).OfType<SecurityEvent>()];
    }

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
