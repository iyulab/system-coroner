using SystemCoroner;

namespace SystemCoroner.Tests;

internal static class Records
{
    public static readonly DateTimeOffset Start = new(2026, 1, 5, 3, 0, 0, TimeSpan.Zero);
    public const string Security = "Microsoft-Windows-Security-Auditing";

    public static SecurityEvent Event(string provider, int id, params (string Name, string Value)[] fields) =>
        new(Start, "SRV1", provider, id, fields.ToDictionary(f => f.Name, f => f.Value));

    public static LogonActivity Fail(double minute, string? account = "admin", string? source = "192.0.2.10") =>
        new(Start.AddMinutes(minute), "SRV1", LogonActivity.Windows, false, account, source);

    public static LogonActivity Success(double minute, string? account = "admin", string? source = "192.0.2.10") => Fail(minute, account, source) with { Succeeded = true };

    public static string Xml(string provider, int id, string data) =>
        $"""
        <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='{provider}'/><EventID>{id}</EventID><Level>0</Level>
        <TimeCreated SystemTime='2026-01-05T03:00:00.1234567Z'/><EventRecordID>42</EventRecordID><Channel>Security</Channel><Computer>SRV1</Computer></System>{data}</Event>
        """;
}
