namespace SystemCoroner;

/// <summary>
/// One log record with its structure kept. Decisions are made from <see cref="Provider"/>, <see cref="EventId"/> and
/// <see cref="Fields"/>, never from rendered text, so they do not depend on the display language of the operating system.
/// </summary>
/// <param name="Time">When the event was recorded.</param>
/// <param name="Host">The machine that recorded it.</param>
/// <param name="Provider">The event source, for example <c>Microsoft-Windows-Security-Auditing</c>.</param>
/// <param name="EventId">The event number within the provider.</param>
/// <param name="Fields">Event data by name. Unnamed values use their position: <c>"0"</c>, <c>"1"</c>, ...</param>
/// <param name="Channel">The log it was read from, for example <c>Security</c>.</param>
/// <param name="Level">The Windows level number (1 critical to 5 verbose, 0 for audit events), when known.</param>
/// <param name="RecordId">The record number within the channel, when known.</param>
public sealed record SecurityEvent(
    DateTimeOffset Time,
    string Host,
    string Provider,
    int EventId,
    IReadOnlyDictionary<string, string> Fields,
    string? Channel = null,
    int? Level = null,
    long? RecordId = null)
{
    /// <summary>A field value, or <c>null</c> when it is missing, blank or the placeholder <c>-</c>.</summary>
    public string? Field(string name) =>
        Fields.TryGetValue(name, out var value) && !string.IsNullOrWhiteSpace(value) && value.Trim() != "-" ? value.Trim() : null;
}
