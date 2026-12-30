using System.Security.Cryptography;
using System.Text;

namespace Sandvisor.Setup.Engine;

internal static class PayloadManifestParser
{
    private const int Sha256HexLength = SHA256.HashSizeInBytes * 2;
    private const int MaxRelativePathLength = 160;
    private const int MaxPathDepth = 4;

    private static readonly string[] s_reservedDosNames =
    [
        "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
        "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];

    public static IReadOnlyDictionary<string, byte[]> Parse(Stream manifestStream)
    {
        ArgumentNullException.ThrowIfNull(manifestStream);

        using var reader = new StreamReader(manifestStream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, leaveOpen: true);
        string content = reader.ReadToEnd();
        return ParseText(content);
    }

    public static IReadOnlyDictionary<string, byte[]> ParseText(string manifestText)
    {
        ArgumentNullException.ThrowIfNull(manifestText);

        var entries = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
        using var reader = new StringReader(manifestText);
        string? rawLine;
        while ((rawLine = reader.ReadLine()) is not null)
        {
            string line = rawLine.Trim();
            if (string.IsNullOrEmpty(line))
            {
                continue;
            }

            int splitIndex = line.IndexOf(' ', StringComparison.Ordinal);
            if (splitIndex != Sha256HexLength)
            {
                throw new InvalidDataException($"Malformed SHA-256 manifest line: '{line}'.");
            }

            string hexHash = line[..splitIndex];
            byte[] expectedHash;
            try
            {
                expectedHash = Convert.FromHexString(hexHash);
            }
            catch (FormatException ex)
            {
                throw new InvalidDataException($"Invalid SHA-256 hex digest in manifest line: '{line}'.", ex);
            }

            if (expectedHash.Length != SHA256.HashSizeInBytes)
            {
                throw new InvalidDataException($"Unexpected SHA-256 digest length in manifest line: '{line}'.");
            }

            string rawPath = line[splitIndex..].Trim();
            string normalizedPath = NormalizeManifestRelativePath(rawPath);

            if (string.Equals(normalizedPath, "manifest.sha256", StringComparison.OrdinalIgnoreCase)
                || string.Equals(normalizedPath, "stage-manifest.sha256", StringComparison.OrdinalIgnoreCase)
                || string.Equals(normalizedPath, InstallerEngine.InstalledSetupFileName, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException($"Disallowed manifest entry path: '{rawPath}'.");
            }

            if (!entries.TryAdd(normalizedPath, expectedHash))
            {
                throw new InvalidDataException($"Duplicate manifest entry path: '{rawPath}'.");
            }
        }

        if (entries.Count == 0)
        {
            throw new InvalidDataException("Payload SHA-256 manifest is empty.");
        }

        return entries;
    }

    public static string NormalizeManifestRelativePath(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath) || rawPath.Length > MaxRelativePathLength)
        {
            throw new InvalidDataException($"Invalid payload relative path: '{rawPath}'.");
        }

        string trimmed = rawPath.Trim();
        if (Path.IsPathRooted(trimmed)
            || trimmed.StartsWith('/')
            || trimmed.StartsWith('\\')
            || trimmed.EndsWith('/')
            || trimmed.EndsWith('\\'))
        {
            throw new InvalidDataException($"Payload relative path cannot be rooted or have leading/trailing separators: '{rawPath}'.");
        }

        for (int i = 0; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            if (c < 0x20 || c == 0x7F || c is ':' or '*' or '?' or '"' or '<' or '>' or '|')
            {
                throw new InvalidDataException($"Payload relative path contains disallowed character: '{rawPath}'.");
            }
        }

        string unified = trimmed.Replace('/', '\\');
        string[] segments = unified.Split('\\');
        if (segments.Length == 0 || segments.Length > MaxPathDepth)
        {
            throw new InvalidDataException($"Payload relative path depth is invalid: '{rawPath}'.");
        }

        for (int i = 0; i < segments.Length; i++)
        {
            string segment = segments[i];
            if (string.IsNullOrEmpty(segment)
                || segment is "." or ".."
                || segment.EndsWith('.')
                || segment.EndsWith(' '))
            {
                throw new InvalidDataException($"Payload relative path contains unsafe segment '{segment}': '{rawPath}'.");
            }

            int dotIdx = segment.IndexOf('.', StringComparison.Ordinal);
            string stem = (dotIdx >= 0 ? segment[..dotIdx] : segment).TrimEnd(' ');
            if (string.IsNullOrEmpty(stem) || IsReservedDosDeviceName(stem))
            {
                throw new InvalidDataException($"Payload relative path uses reserved Windows device name '{segment}': '{rawPath}'.");
            }
        }

        return unified;
    }

    private static bool IsReservedDosDeviceName(string stem)
    {
        for (int i = 0; i < s_reservedDosNames.Length; i++)
        {
            if (string.Equals(stem, s_reservedDosNames[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
