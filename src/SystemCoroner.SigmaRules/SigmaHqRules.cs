using System.IO.Compression;

namespace SystemCoroner.SigmaRules;

/// <summary>The SigmaHQ rules in this package.</summary>
public static class SigmaHqRules
{
    /// <summary>Reads the rules.</summary>
    /// <param name="include">Which rules to use on which channel and event number; all of them when left out.</param>
    public static SigmaRuleSet Load(Func<SigmaRule, string, int, bool>? include = null)
    {
        using var packed = typeof(SigmaHqRules).Assembly.GetManifestResourceStream("rules.json.gz")!;
        using var json = new GZipStream(packed, CompressionMode.Decompress);
        return SigmaRuleSet.Load(json, include);
    }
}
