namespace SystemCoroner;

internal static class Providers
{
    public const string SecurityAuditing = "Microsoft-Windows-Security-Auditing";
    public const string EventLog = "Microsoft-Windows-Eventlog";
    public const string ServiceControlManager = "Service Control Manager";
    public const string Defender = "Microsoft-Windows-Windows Defender";
    public const string Sysmon = "Microsoft-Windows-Sysmon";
    public const string PowerShell = "Microsoft-Windows-PowerShell";

    /// <summary>The default instance is <c>MSSQLSERVER</c>, a named one <c>MSSQL$NAME</c>.</summary>
    public static bool IsSqlServer(string provider) =>
        provider == "MSSQLSERVER" || provider.StartsWith("MSSQL$", StringComparison.Ordinal);
}
