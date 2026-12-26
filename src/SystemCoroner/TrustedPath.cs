namespace SystemCoroner;

/// <summary>Whether a path lies in a folder that only administrators can write to. Text that merely contains such a folder does not count.</summary>
internal static class TrustedPath
{
    /// <summary>In one of the folders or below it. Folders are given without the drive and end with a backslash.</summary>
    public static bool IsUnder(string? path, params ReadOnlySpan<string> folders) => Find(path, folders) is not null;

    /// <summary>Directly in one of the folders.</summary>
    public static bool IsIn(string? path, params ReadOnlySpan<string> folders)
    {
        foreach (var folder in folders)
            if (Find(path, [folder]) is { } rest && !rest.Contains('\\')) return true;
        return false;
    }

    /// <summary>Exactly this file.</summary>
    public static bool IsFile(string? path, string file) => Plain(path)?.Equals(file, StringComparison.OrdinalIgnoreCase) == true;

    private static string? Find(string? path, ReadOnlySpan<string> folders)
    {
        var plain = Plain(path);
        if (plain is not null)
            foreach (var folder in folders)
                if (plain.StartsWith(folder, StringComparison.OrdinalIgnoreCase)) return plain[folder.Length..];
        return null;
    }

    // Without the drive, in the one spelling that the folders above use. Null when the path is relative, remote or climbs upwards.
    private static string? Plain(string? path)
    {
        if (path is null) return null;
        path = path.Trim().Trim('"').Replace('/', '\\');
        if (path.StartsWith(@"\??\", StringComparison.Ordinal)) path = path[4..];
        foreach (var root in (ReadOnlySpan<string>)[@"\SystemRoot\", @"%SystemRoot%\", @"%windir%\"])
            if (path.StartsWith(root, StringComparison.OrdinalIgnoreCase)) path = @"C:\Windows\" + path[root.Length..];
        if (path.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase)) path = @"C:\Windows\" + path;
        return path.Length > 3 && char.IsAsciiLetter(path[0]) && path[1] == ':' && path[2] == '\\' && !path.Contains(@"\..", StringComparison.Ordinal) ? path[3..] : null;
    }
}
