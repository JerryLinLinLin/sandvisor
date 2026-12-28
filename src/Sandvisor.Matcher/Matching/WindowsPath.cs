namespace Sandvisor.Matcher.Matching;

/// <summary>Keep guest path boundaries when replaying Windows events on a non-Windows host.</summary>
internal static class WindowsPath
{
    internal static bool IsFullyQualified(string path) => OperatingSystem.IsWindows()
        ? Path.IsPathFullyQualified(path)
        : (path.Length >= 3 && HasDrive(path) && IsSeparator(path[2]))
            || (path.Length >= 2 && IsSeparator(path[0]) && (IsSeparator(path[1]) || path[1] == '?'));

    internal static ReadOnlySpan<char> FileName(ReadOnlySpan<char> path)
    {
        if (OperatingSystem.IsWindows())
        {
            return Path.GetFileName(path);
        }

        int start = path.LastIndexOfAny('\\', '/') + 1;
        if (start == 0 && HasDrive(path))
        {
            return path[2..];
        }

        // A UNC server or share name is part of the root, never a file.
        if (path.Length >= 2 && IsSeparator(path[0]) && IsSeparator(path[1]))
        {
            int root = path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase) ? 8 : 2;
            int serverEnd = path[root..].IndexOfAny('\\', '/');
            if (serverEnd < 0 || start <= root + serverEnd + 1)
            {
                return [];
            }
        }

        return path[start..];
    }

    internal static ReadOnlySpan<char> Extension(ReadOnlySpan<char> path) =>
        Path.GetExtension(OperatingSystem.IsWindows() ? path : path[(path.LastIndexOf('\\') + 1)..]);

    internal static string? DirectoryName(string? path)
    {
        if (OperatingSystem.IsWindows() || path is null)
        {
            return Path.GetDirectoryName(path);
        }

        // Preserve the initial UNC separator pair across separator normalization.
        bool unc = path.Length >= 2 && IsSeparator(path[0]) && IsSeparator(path[1]);
        string? parent = Path.GetDirectoryName(path.Replace('\\', '/'))?.Replace('/', '\\');
        return unc && parent is not null ? @"\" + parent : parent;
    }

    private static bool IsSeparator(char value) => value is '\\' or '/';

    private static bool HasDrive(ReadOnlySpan<char> path) =>
        path.Length >= 2 && char.IsAsciiLetter(path[0]) && path[1] == ':';
}
