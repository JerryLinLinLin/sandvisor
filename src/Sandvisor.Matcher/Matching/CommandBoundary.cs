namespace Sandvisor.Matcher.Matching;

/// <summary>Lexical boundaries in a captured command line, without interpreting or executing it.</summary>
internal static class CommandBoundary
{
    // Strip only an executable token corroborated independently by the image.
    // Leave the argument text intact, apart from the separator after that token.
    internal static string? ArgumentTail(string? commandLine, string? imagePath, string? imageName, int maxLength)
    {
        if (string.IsNullOrEmpty(commandLine) || commandLine.Length > maxLength || commandLine.Contains('\0'))
        {
            return null;
        }

        ReadOnlySpan<char> line = commandLine.AsSpan().TrimStart(" \t");
        if (line.IsEmpty)
        {
            return null;
        }

        // An unquoted path can contain spaces. Require the complete observed
        // path and an argument boundary before using it as the executable token.
        if (!string.IsNullOrWhiteSpace(imagePath)
            && line.StartsWith(imagePath, StringComparison.OrdinalIgnoreCase)
            && (line.Length == imagePath.Length || line[imagePath.Length] is ' ' or '\t'))
        {
            return line[imagePath.Length..].TrimStart(" \t").ToString();
        }

        bool quoted = line[0] == '"';
        if (quoted)
        {
            line = line[1..];
        }

        int end = quoted ? line.IndexOf('"') : line.IndexOfAny(' ', '\t');
        if (!quoted && end < 0)
        {
            end = line.Length;
        }

        if (end <= 0)
        {
            return null;
        }

        ReadOnlySpan<char> token = line[..end];
        if (!token.Equals(imagePath, StringComparison.OrdinalIgnoreCase)
            && !token.Equals(imageName, StringComparison.OrdinalIgnoreCase)
            && !token.Equals(Path.GetFileNameWithoutExtension(imageName.AsSpan()), StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        line = line[(quoted ? end + 1 : end)..];
        return line.IsEmpty || line[0] is ' ' or '\t' ? line.TrimStart(" \t").ToString() : null;
    }

    /// <summary>The end index is exclusive.</summary>
    internal static bool IsTerm(ReadOnlySpan<char> text, bool option, int start, int end)
    {
        if (start < 0 || end <= start || end > text.Length
            || !char.IsAsciiLetter(text[start]) || !char.IsAsciiLetterOrDigit(text[end - 1]))
        {
            return false;
        }

        if (option)
        {
            return start > 0 && text[start - 1] is '-' or '/'
                && (start == 1 || IsSpace(text[start - 2]))
                && (end == text.Length || text[end] == ':' || IsSpace(text[end]));
        }

        return (start == 0 || !IsContinuation(text[start - 1]))
            && (end == text.Length || !IsContinuation(text[end]));
    }

    private static bool IsContinuation(char c) => char.IsAsciiLetterOrDigit(c) || c is '_' or '-';

    private static bool IsSpace(char c) => c is ' ' or >= '\t' and <= '\r';
}
