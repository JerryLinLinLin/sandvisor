using System.Buffers;
using System.Security.Cryptography;
using System.Text;

namespace Sandvisor.Service.Detection;

/// <summary>
/// Local summary of a reassembled, digest-checked AMSI capture. The transport can verify
/// those bytes, not the completeness of the original source or its execution. Keep no text.
/// </summary>
internal sealed class ScriptArtifact
{
    // Checkpoint bit assignments are append-only.
    [Flags]
    internal enum Capabilities
    {
        None = 0,
        Read = 1,
        Write = 2,
        Network = 4,
        Process = 8,
        Archive = 16,
    }

    internal enum ContentStatus
    {
        Lexical,
        Invalid,
        Incomplete,
        Limit,
    }

    internal const int MaxBytes = 64 * 1024;
    private const int MaxDepth = 32;
    private const int MaxTokens = 4096;

    private ScriptArtifact(int pid, ulong startKey, DateTimeOffset at, Guid fingerprint,
        ContentStatus status, Capabilities terms)
    {
        Pid = pid;
        StartKey = startKey;
        At = at;
        Fingerprint = fingerprint;
        Status = status;
        Terms = status == ContentStatus.Lexical ? terms : Capabilities.None;
    }

    internal int Pid { get; }
    internal ulong StartKey { get; }
    internal DateTimeOffset At { get; }
    internal Guid Fingerprint { get; }
    internal ContentStatus Status { get; }
    internal Capabilities Terms { get; }

    internal static ScriptArtifact Create(int pid, ulong startKey, DateTimeOffset at, ReadOnlySpan<byte> content)
    {
        if (content.Length > MaxBytes)
        {
            // Do not hash or partially parse unbounded input. These are omission markers.
            return new(pid, startKey, at, Guid.Empty, ContentStatus.Limit, Capabilities.None);
        }

        Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(content, digest);
        var fingerprint = new Guid(digest[..16]);
        ContentStatus status = InspectTerms(content, out Capabilities terms);
        return new(pid, startKey, at, fingerprint, status, terms);
    }

    // A launch copy can share the bounded lexer without creating an AMSI capture or actor.
    internal static ContentStatus InspectTerms(ReadOnlySpan<byte> content, out Capabilities terms)
    {
        terms = Capabilities.None;
        if (content.Length > MaxBytes)
        {
            return ContentStatus.Limit;
        }

        if (content.IsEmpty || content.StartsWith("MZ"u8))
        {
            return ContentStatus.Invalid;
        }

        // The hook can capture UTF-8 buffers and UTF-16LE strings without a BOM.
        Encoding encoding = content is [0xff, 0xfe, ..] or [_, 0, _, 0, ..]
            ? Encoding.Unicode : Encoding.UTF8;
        if (content.StartsWith(encoding.Preamble))
        {
            content = content[encoding.Preamble.Length..];
        }

        char[] buffer = ArrayPool<char>.Shared.Rent(content.Length);
        try
        {
            int length = encoding.GetChars(content, buffer);
            ContentStatus status = Examine(buffer.AsSpan(0, length), out Capabilities recognized);
            if (status == ContentStatus.Lexical)
            {
                terms = recognized;
            }

            return status;
        }
        finally
        {
            ArrayPool<char>.Shared.Return(buffer, clearArray: true);
        }
    }

    // A bounded lexical pass over literal command positions. No evaluation, decoding of
    // embedded data, path/URL extraction, expansion, or arbitrary command-name output.
    private static ContentStatus Examine(ReadOnlySpan<char> text, out Capabilities terms)
    {
        terms = Capabilities.None;
        if (text.IsWhiteSpace())
        {
            return ContentStatus.Invalid;
        }

        foreach (char c in text)
        {
            if (c == '\ufffd' || (char.IsControl(c) && c is not ('\t' or '\r' or '\n')))
            {
                return ContentStatus.Invalid;
            }
        }

        Span<char> closers = stackalloc char[MaxDepth];
        int depth = 0;
        int tokens = 0;
        bool command = true;
        char quote = '\0';
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            char next = i + 1 < text.Length ? text[i + 1] : '\0';
            if (c == '`' && quote != '\'')
            {
                if (++i == text.Length)
                {
                    return ContentStatus.Incomplete;
                }

                command = false;
                continue;
            }

            if (quote != '\0')
            {
                if (c == quote && next == c)
                {
                    i++;
                }
                else if (c == quote)
                {
                    quote = '\0';
                }

                continue;
            }

            if (c == '<' && next == '#')
            {
                int end = text[(i + 2)..].IndexOf("#>", StringComparison.Ordinal);
                if (end < 0)
                {
                    return ContentStatus.Incomplete;
                }

                i += end + 3;
                continue;
            }

            if (c == '#')
            {
                int end = text[i..].IndexOfAny('\r', '\n');
                i = end < 0 ? text.Length : i + end - 1;
                continue;
            }

            if (c is '\r' or '\n' or ';' or '|')
            {
                command = true;
                continue;
            }

            if (char.IsWhiteSpace(c))
            {
                continue;
            }

            if (++tokens > MaxTokens)
            {
                return ContentStatus.Limit;
            }

            if (c is '\'' or '"')
            {
                quote = c;
            }
            else if (c is '(' or '[' or '{')
            {
                if (depth == MaxDepth)
                {
                    return ContentStatus.Limit;
                }

                closers[depth++] = c switch { '(' => ')', '[' => ']', _ => '}' };
                command = c != '[';
                continue;
            }
            else if (c is ')' or ']' or '}')
            {
                if (depth == 0 || closers[--depth] != c)
                {
                    return ContentStatus.Incomplete;
                }
            }
            else if (char.IsAsciiLetter(c))
            {
                int start = i;
                while (i + 1 < text.Length && (char.IsAsciiLetterOrDigit(text[i + 1]) || text[i + 1] == '-'))
                {
                    i++;
                }

                if (command && (i + 1 == text.Length || char.IsWhiteSpace(text[i + 1]) || text[i + 1] is ';' or '|'))
                {
                    terms |= Identify(text[start..(i + 1)]);
                }
            }

            command = c == '=';
        }

        return quote == '\0' && depth == 0 ? ContentStatus.Lexical : ContentStatus.Incomplete;
    }

    private static Capabilities Identify(ReadOnlySpan<char> token)
    {
        Span<char> upper = stackalloc char[24];
        if (token.Length > upper.Length)
        {
            return Capabilities.None;
        }

        int length = token.ToUpperInvariant(upper);
        return upper[..length] switch
        {
            "GET-CONTENT" or "IMPORT-CSV" => Capabilities.Read,
            "SET-CONTENT" or "ADD-CONTENT" or "OUT-FILE" or "EXPORT-CSV" => Capabilities.Write,
            "INVOKE-WEBREQUEST" or "INVOKE-RESTMETHOD" => Capabilities.Network,
            "START-PROCESS" => Capabilities.Process,
            "COMPRESS-ARCHIVE" or "EXPAND-ARCHIVE" => Capabilities.Archive,
            _ => Capabilities.None,
        };
    }
}
