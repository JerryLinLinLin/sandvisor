namespace Sandvisor.Matcher.OpenRules;

internal sealed partial class OpenExpression
{
    // Counted repetitions can expand the automaton during construction, before
    // either the match timeout or the event budget can help. Check the bounds
    // first, then leave full syntax validation to the nonbacktracking engine.
    private const int MaxRepetition = 256;

    private static void ValidatePattern(ReadOnlySpan<char> text)
    {
        Span<int> groups = stackalloc int[MaxPatternChars];
        int depth = 0;
        int lastRepeat = -1;
        for (int i = 0; i < text.Length; i++)
        {
            switch (text[i])
            {
                case '\\':
                    // A control escape such as \c[ consumes the bracket too.
                    i += i + 1 < text.Length && text[i + 1] == 'c' ? 2 : 1;
                    break;
                case '[':
                    i = EndOfClass(text, i + 1);
                    break;
                case '(':
                    if (i + 1 < text.Length && text[i + 1] == '?' && (i + 2 == text.Length || text[i + 2] != ':'))
                    {
                        throw new InvalidDataException("Unsupported regular expression group.");
                    }

                    groups[depth++] = i;
                    break;
                case ')' when depth > 0:
                    // A counted group must not contain another counted repetition.
                    if (groups[--depth] < lastRepeat && StartsCount(text, i + 1))
                    {
                        throw new InvalidDataException("Nested counted repetitions are unsupported.");
                    }

                    break;
                case '{' when StartsCount(text, i):
                    lastRepeat = i;
                    int end = ReadBound(text, i + 1);
                    if (end < text.Length && text[end] == ',')
                    {
                        ReadBound(text, end + 1);
                    }

                    break;
            }
        }
    }

    private static bool StartsCount(ReadOnlySpan<char> text, int index) =>
        index + 1 < text.Length && text[index] == '{' && char.IsAsciiDigit(text[index + 1]);

    private static int ReadBound(ReadOnlySpan<char> text, int index)
    {
        int count = 0;
        for (; index < text.Length && char.IsAsciiDigit(text[index]); index++)
        {
            count = count * 10 + text[index] - '0';
            if (count > MaxRepetition)
            {
                throw new InvalidDataException("Regular expression repetition exceeds the limit.");
            }
        }

        return index;
    }

    private static int EndOfClass(ReadOnlySpan<char> text, int i)
    {
        if (i < text.Length && text[i] == '^')
        {
            i++;
        }

        // A closing bracket in first position is literal.
        if (i < text.Length && text[i] == ']')
        {
            i++;
        }

        for (; i < text.Length; i++)
        {
            if (text[i] == '\\')
            {
                i += i + 1 < text.Length && text[i + 1] == 'c' ? 2 : 1;
            }
            else if (text[i] == ']')
            {
                return i;
            }
            else if (text[i] == '-' && i + 1 < text.Length && text[i + 1] == '[')
            {
                throw new InvalidDataException("Character class subtraction is unsupported.");
            }
        }

        throw new InvalidDataException("Unclosed character class.");
    }
}
