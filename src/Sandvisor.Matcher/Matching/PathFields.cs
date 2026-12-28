using System.Globalization;

namespace Sandvisor.Matcher.Matching;

/// <summary>Lexical Windows path parts. No file-system reads or resolution against the host's current directory.</summary>
internal readonly struct PathFields
{
    private readonly string? _leaf;

    private PathFields(string? fullPath, string? leaf, string? fileName)
    {
        FullPath = fullPath;
        _leaf = leaf;
        FileName = fileName;
    }

    internal string? FullPath { get; }

    internal string? FileName { get; }

    internal string? Stem => Path.GetFileNameWithoutExtension(FileName);

    internal string? NameLength => Stem?.Length.ToString(CultureInfo.InvariantCulture);

    internal string? Extension => Path.GetExtension(FileName)?.TrimStart('.');

    internal string? Directory => WindowsPath.DirectoryName(FullPath) is { } dir ? dir.TrimEnd('\\') + "\\" : null;

    internal string? Stream
    {
        get
        {
            if (_leaf is null)
            {
                return null;
            }

            int colon = _leaf.IndexOf(':');
            if (colon < 0)
            {
                return string.Empty;
            }

            int type = _leaf.IndexOf(':', colon + 1);
            return type < 0 ? _leaf[(colon + 1)..] : _leaf[(colon + 1)..type];
        }
    }

    internal static PathFields Image(string? path, string? processName, int maxLength)
    {
        if (!Qualified(path, maxLength) || path!.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
        {
            path = null;
        }

        // An image's observed leaf is its name. File operations instead have
        // separate file and stream targets, so File() strips the stream suffix.
        string? name = path is null ? processName : WindowsPath.FileName(path).ToString();
        if (string.IsNullOrWhiteSpace(name) || name.StartsWith("pid-", StringComparison.OrdinalIgnoreCase))
        {
            name = null;
        }

        return new PathFields(path, name, name);
    }

    internal static PathFields File(string? path, int maxLength)
    {
        if (!Qualified(path, maxLength) || WindowsPath.FileName(path) is not { Length: > 0 } name)
        {
            return default;
        }

        string leaf = name.ToString();
        int colon = leaf.IndexOf(':');
        return new PathFields(path, leaf, colon < 0 ? leaf : leaf[..colon]);
    }

    private static bool Qualified(string? path, int maxLength) =>
        !string.IsNullOrWhiteSpace(path) && path.Length <= maxLength && !path.Contains('\0')
        && WindowsPath.IsFullyQualified(path);
}
