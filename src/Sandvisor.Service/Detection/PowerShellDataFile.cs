namespace Sandvisor.Service.Detection;

/// <summary>
/// Recognizes PowerShell text that holds data and runs nothing, such as the module manifest that every PowerShell
/// start loads. A manifest names many commands, but only inside quotes. The text is read once from start to end,
/// and anything that is not plainly data makes the answer no.
/// </summary>
internal static class PowerShellDataFile
{
    /// <summary>The guest agent puts this in place of the middle of a long script.</summary>
    private const string TruncationMarker = "...[TRUNCATED]...";

    public static bool IsDataOnly(string text)
    {
        // The part that was left out may have run something, and the marker can stand inside a string.
        if (text.Contains(TruncationMarker, StringComparison.Ordinal))
        {
            return false;
        }

        var open = new Stack<char>();
        bool started = false;
        bool keyMayStart = false;
        bool keyEnded = false;
        bool valueEnded = false;
        int position = 0;
        while (position < text.Length)
        {
            char c = text[position];
            char next = position + 1 < text.Length ? text[position + 1] : '\0';
            switch (c)
            {
                case ' ' or '\t':
                    position++;
                    break;

                case '\r' or '\n':
                    keyMayStart |= valueEnded && open.TryPeek(out char inside) && inside == '{';
                    keyEnded = false;
                    position++;
                    break;

                case '#':
                    // Without a line break, there is no telling where the comment ends and code begins.
                    int lineLength = text.AsSpan(position).IndexOfAny('\r', '\n');
                    if (lineLength < 0)
                    {
                        return false;
                    }

                    position += lineLength;
                    break;

                case '<' when next == '#':
                    int commentEnd = text.IndexOf("#>", position + 2, StringComparison.Ordinal);
                    if (commentEnd < 0)
                    {
                        return false;
                    }

                    position = commentEnd + 2;
                    break;

                case '@' when next == '{' || (next == '(' && started):
                    open.Push(next);
                    started = true;
                    keyMayStart = next == '{';
                    keyEnded = false;
                    valueEnded = false;
                    position += 2;
                    break;

                case '}' or ')':
                    if (!open.TryPop(out char opened) || opened != (c == '}' ? '{' : '('))
                    {
                        return false;
                    }

                    keyMayStart = false;
                    keyEnded = false;
                    valueEnded = true;
                    position++;
                    break;

                case '=' when keyEnded:
                    keyEnded = false;
                    valueEnded = false;
                    position++;
                    break;

                case ',' or ';' when started:
                    keyMayStart = c == ';' && open.TryPeek(out char container) && container == '{';
                    keyEnded = false;
                    valueEnded = false;
                    position++;
                    break;

                case '\'' or '"' when started:
                    position = SkipString(text, position);
                    if (position < 0)
                    {
                        return false;
                    }

                    keyEnded = keyMayStart;
                    valueEnded = !keyMayStart;
                    keyMayStart = false;
                    break;

                default:
                    int end = SkipWord(text, position);
                    ReadOnlySpan<char> word = text.AsSpan(position, end - position);
                    bool isKey = keyMayStart && (char.IsAsciiLetter(c) || c == '_') && IsFollowedByEquals(text, end);
                    if (!started || !(isKey || IsNumber(word)) || !IsWordEnd(text, end))
                    {
                        return false;
                    }

                    keyEnded = keyMayStart;
                    valueEnded = !keyMayStart;
                    keyMayStart = false;
                    position = end;
                    break;
            }
        }

        return started;
    }

    /// <summary>
    /// Returns the position after a quoted string, or -1 when PowerShell could run something inside it or could end
    /// it elsewhere. PowerShell also accepts typographic quotes as the end of a string.
    /// </summary>
    private static int SkipString(string text, int start)
    {
        char quote = text[start];
        for (int i = start + 1; i < text.Length; i++)
        {
            char c = text[i];
            if (c is >= '\u2018' and <= '\u201E' || (quote == '"' && c is '$' or '`'))
            {
                return -1;
            }

            if (c == quote)
            {
                if (i + 1 >= text.Length || text[i + 1] != quote)
                {
                    return i + 1;
                }

                i++;
            }
        }

        return text.Length;
    }

    private static int SkipWord(string text, int start)
    {
        int end = start;
        while (end < text.Length && (char.IsAsciiLetterOrDigit(text[end]) || text[end] is '_' or '.' or '-'))
        {
            end++;
        }

        return end;
    }

    private static bool IsWordEnd(string text, int end) =>
        end == text.Length || text[end] is ' ' or '\t' or '\r' or '\n' or '=' or ',' or ';' or ')' or '}';

    private static bool IsFollowedByEquals(string text, int position)
    {
        while (position < text.Length && text[position] is ' ' or '\t')
        {
            position++;
        }

        return position < text.Length && text[position] == '=';
    }

    /// <summary>A word such as 7z or 1.2.3 is not a number, so PowerShell looks for a command of that name.</summary>
    private static bool IsNumber(ReadOnlySpan<char> word)
    {
        int dot = word.IndexOf('.');
        ReadOnlySpan<char> whole = dot < 0 ? word : word[..dot];
        return IsDigits(whole) && (dot < 0 || IsDigits(word[(dot + 1)..]));
    }

    private static bool IsDigits(ReadOnlySpan<char> text) => !text.IsEmpty && !text.ContainsAnyExceptInRange('0', '9');
}
