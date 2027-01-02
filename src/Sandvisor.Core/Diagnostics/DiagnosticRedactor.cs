using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Sandvisor.Core.Diagnostics;

/// <summary>
/// Export-time streaming privacy redactor for Sandvisor diagnostic bundles.
/// Uses a per-export ephemeral random HMAC-SHA256 key so anonymized tokens
/// (<c>&lt;USER-xxxxxx&gt;</c>, <c>&lt;SID-xxxxxx&gt;</c>, <c>&lt;HOST-xxxxxx&gt;</c>,
/// <c>&lt;EMAIL-xxxxxx&gt;</c>) correlate consistently across every file in one bundle
/// (including Service and Client files) without persisting any lookup table or risking
/// rainbow-table reversal.
/// </summary>
public sealed partial class DiagnosticRedactor
{
    public const string RedactionNoticeFileName = "REDACTION.txt";
    public const string RedactedSecretPlaceholder = "[REDACTED]";

    public const string RedactionNoticeText = """
        Sandvisor Diagnostic Bundle Privacy Notice
        ==========================================
        This diagnostic bundle was automatically redacted during export using a one-time
        ephemeral key (discarded immediately after export):

        - User profile folder names (e.g., C:\Users\<name>\) -> <USER-xxxxxx>
        - Windows user/domain SIDs (S-1-5-21-...) -> S-1-5-21-<SID-xxxxxx>
          (Standard built-in Windows SIDs such as SYSTEM/Administrators are preserved.)
        - Machine/UNC host names -> <HOST-xxxxxx>
        - Email/UPN addresses -> <EMAIL-xxxxxx>
        - Stored passwords, Authorization headers, and URL credentials -> [REDACTED]

        Identical anonymous tokens within this archive refer to the same user, SID, or host
        so multi-process timelines can still be correlated.

        Best-effort notice: relative filenames, sandbox names, custom command-line arguments,
        network whitelist rules, and VPN adapter names are preserved for troubleshooting.
        Please review the archive briefly before attaching it to a public issue if any of
        those contain sensitive information.
        """;

    private const int KeyLengthBytes = 16;

    private static readonly UTF8Encoding s_utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private static readonly HashSet<string> s_preservedProfileDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        "Public",
        "Default",
        "Default User",
        "All Users",
        "DefaultAppPool",
        "WDAGUtilityAccount",
        "SandvisorUser",
    };

    private static readonly HashSet<string> s_preservedAccountNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "SYSTEM",
        "LOCAL SERVICE",
        "NETWORK SERVICE",
        "Administrator",
        "Administrators",
        "Guest",
        "SandvisorUser",
        "defaultuser0",
        "WDAGUtilityAccount",
        "ANONYMOUS LOGON",
        "none",
        "null",
        "true",
        "false",
        "-",
    };

    private static readonly HashSet<string> s_preservedHostNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "localhost",
        "127.0.0.1",
        "::1",
        "tsclient",
        "vboxsvr",
        "WORKGROUP",
        "NT AUTHORITY",
        "BUILTIN",
        "Window Manager",
        "Font Driver Host",
        "none",
        "null",
        "-",
    };

    private static readonly HashSet<string> s_genericMachineNameStopList = new(StringComparer.OrdinalIgnoreCase)
    {
        "DESKTOP",
        "LAPTOP",
        "LOCALHOST",
        "WINDOWS",
        "WIN11",
        "WIN10",
        "ADMIN",
        "SERVER",
        "CLIENT",
        "SYSTEM",
        "SANDVISOR",
        "WORKGROUP",
        "DEFAULT",
    };

    private const int RegexTimeoutMilliseconds = 500;
    private const int MaxSinglePassRedactionChars = 16_384;
    private static readonly TimeSpan s_regexTimeout = TimeSpan.FromMilliseconds(RegexTimeoutMilliseconds);

    private readonly byte[] _hmacKey;
    private readonly string? _machineName;
    private readonly Regex? _machineNameRegex;
    private readonly Regex? _machineQualifiedUserRegex;

    public DiagnosticRedactor(string? base64Key = null, string? machineNameOverride = null)
    {
        _hmacKey = DecodeOrCreateKey(base64Key);
        KeyBase64 = Convert.ToBase64String(_hmacKey);

        string candidateMachine = (machineNameOverride ?? Environment.MachineName)?.Trim() ?? string.Empty;
        if (candidateMachine.Length >= 5 && !s_genericMachineNameStopList.Contains(candidateMachine))
        {
            _machineName = candidateMachine;
            string escaped = Regex.Escape(candidateMachine);
            _machineQualifiedUserRegex = new Regex(
                $@"(?i)(?:(?<![A-Za-z0-9_])|(?<=(?-i:\\u(?:002[27]|003[CcEe]|000[AaDd])|\\[nrt]))){escaped}(?:(?<sep>\\\\\\\\)(?!(?-i:u(?:0022|0027|002[Ff]|005[Cc]|000[AaDd]|003[CcEe])))(?<user>(?:(?-i:\\\\?u)(?!(?:0022|0027|002[Ff]|005[Cc]|000[AaDd]|003[CcEe]))[0-9A-Fa-f]{{4}}|(?:'|(?-i:\\\\?u)0027)(?=[^\s\\""',;}}\]\r\n<>=]|(?-i:\\\\?u)(?!(?:0022|0027|002[Ff]|005[Cc]|000[AaDd]|003[CcEe]))[0-9A-Fa-f]{{4}})|[^\s\\""',;}}\]\r\n<>=])+)|(?<sep>\\\\)(?!(?-i:u(?:0022|0027|002[Ff]|005[Cc]|000[AaDd]|003[CcEe])))(?<user>(?:(?-i:\\u)(?!(?:0022|0027|002[Ff]|005[Cc]|000[AaDd]|003[CcEe]))[0-9A-Fa-f]{{4}}|(?:'|(?-i:\\u)0027)(?=[^\s\\""',;}}\]\r\n<>=]|(?-i:\\u)(?!(?:0022|0027|002[Ff]|005[Cc]|000[AaDd]|003[CcEe]))[0-9A-Fa-f]{{4}})|[^\s\\""',;}}\]\r\n<>=])+)|(?<sep>\\)(?!(?-i:u(?:0022|0027|002[Ff]|005[Cc]|000[AaDd]|003[CcEe])))(?<user>(?:'(?=[^\s\\""',;}}\]\r\n<>=])|[^\s\\""',;}}\]\r\n<>=])+))",
                RegexOptions.CultureInvariant,
                s_regexTimeout);
            _machineNameRegex = new Regex(
                $@"(?i)(?:(?<![A-Za-z0-9_-])|(?<=(?-i:\\u(?:002[27]|003[CcEe]|000[AaDd])|\\[nrt]))){escaped}(?![A-Za-z0-9_-])",
                RegexOptions.CultureInvariant,
                s_regexTimeout);
        }
    }

    public string KeyBase64 { get; }

    public string RedactText(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return text;
        }

        if (text.Length <= MaxSinglePassRedactionChars)
        {
            return RedactChunk(text);
        }

        // Chunk very large single lines/payloads along natural delimiters so backtracking
        // regex passes never spend quadratic CPU time on a guest-crafted multi-megabyte line.
        var output = new StringBuilder(text.Length);
        int offset = 0;
        while (offset < text.Length)
        {
            int remaining = text.Length - offset;
            int chunkLen = Math.Min(remaining, MaxSinglePassRedactionChars);
            if (offset + chunkLen < text.Length)
            {
                int splitAt = FindSafeChunkSplitIndex(text, offset, chunkLen);
                if (splitAt > offset)
                {
                    chunkLen = splitAt - offset;
                }
            }

            output.Append(RedactChunk(text.Substring(offset, chunkLen)));
            offset += chunkLen;
        }

        return output.ToString();
    }

    private static int FindSafeChunkSplitIndex(string text, int offset, int maxLen)
    {
        int end = offset + maxLen;
        int minSplit = offset + (maxLen / 2);

        // Pass 1: Prefer splitting strictly on a line boundary so multi-line files
        // (state-redacted.json, event-logs.txt, environment.txt) never sever a key/value
        // secret (e.g., "protectedPasswordBase64": "...") across chunk boundaries.
        for (int i = end - 1; i >= minSplit; i--)
        {
            if (text[i] is '\n' or '\r')
            {
                return i + 1;
            }
        }

        // Pass 2 (giant single line without newlines): split on delimiters while avoiding
        // immediately splitting right after ':', '=', or auth scheme keywords.
        for (int i = end - 1; i >= minSplit; i--)
        {
            char c = text[i];
            if (c is ',' or ';')
            {
                return i + 1;
            }

            if (c is ' ' or '\t')
            {
                int prev = i - 1;
                while (prev >= offset && text[prev] is ' ' or '\t')
                {
                    prev--;
                }

                if (prev >= offset && text[prev] is ':' or '=')
                {
                    continue;
                }

                ReadOnlySpan<char> prefixSpan = text.AsSpan(offset, Math.Max(0, prev - offset + 1));
                if (prefixSpan.EndsWith("Bearer", StringComparison.OrdinalIgnoreCase)
                    || prefixSpan.EndsWith("Basic", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                return i + 1;
            }
        }

        return end;
    }

    private static string SafeRegexReplace(Regex regex, string input, MatchEvaluator evaluator)
    {
        try
        {
            return regex.Replace(input, evaluator);
        }
        catch (RegexMatchTimeoutException)
        {
            return input;
        }
    }

    private static string SafeRegexReplace(Regex regex, string input, string replacement)
    {
        try
        {
            return regex.Replace(input, replacement);
        }
        catch (RegexMatchTimeoutException)
        {
            return input;
        }
    }

    public static string SanitizeModelErrorMessage(string? message, int maxLength = 512)
    {
        if (string.IsNullOrWhiteSpace(message))
        {
            return string.Empty;
        }

        string scrubbed = ScrubSecretsOnly(message);
        int effectiveMax = Math.Max(16, maxLength);
        var builder = new StringBuilder(Math.Min(scrubbed.Length, effectiveMax));
        bool lastWasSpace = false;

        for (int i = 0; i < scrubbed.Length; i++)
        {
            char c = scrubbed[i];
            if (c is '\r' or '\n' or '\t')
            {
                if (!lastWasSpace && builder.Length > 0)
                {
                    builder.Append(' ');
                    lastWasSpace = true;
                }

                continue;
            }

            UnicodeCategory category = CharUnicodeInfo.GetUnicodeCategory(c);
            if (category is UnicodeCategory.Control or UnicodeCategory.Format)
            {
                continue;
            }

            if (c == ' ')
            {
                if (!lastWasSpace && builder.Length > 0)
                {
                    builder.Append(' ');
                    lastWasSpace = true;
                }

                continue;
            }

            if (builder.Length >= effectiveMax - 3)
            {
                builder.Append("...");
                return builder.ToString().TrimEnd();
            }

            builder.Append(c);
            lastWasSpace = false;
        }

        return builder.ToString().Trim();
    }

    private static string ScrubSecretsOnly(string text)
    {
        string result = text;
        result = SafeRegexReplace(
            AuthorizationHeaderRegex(),
            result,
            static m => $"{m.Groups["prefix"].Value}{RedactedSecretPlaceholder}");
        result = SafeRegexReplace(
            ApiKeyHeaderRegex(),
            result,
            static m => $"{m.Groups["prefix"].Value}{RedactedSecretPlaceholder}");
        result = SafeRegexReplace(
            ApiKeyJsonFieldRegex(),
            result,
            static m => $"{m.Groups["prefix"].Value}{RedactedSecretPlaceholder}{m.Groups["end"].Value}");
        result = SafeRegexReplace(
            ApiKeyQueryParamRegex(),
            result,
            static m => $"{m.Groups["prefix"].Value}{RedactedSecretPlaceholder}");
        result = SafeRegexReplace(
            UrlCredentialsRegex(),
            result,
            static m => $"{m.Groups["scheme"].Value}{RedactedSecretPlaceholder}:{RedactedSecretPlaceholder}@");
        result = SafeRegexReplace(
            ApiKeyTokenPrefixRegex(),
            result,
            RedactedSecretPlaceholder);
        return result;
    }

    private string RedactChunk(string text)
    {
        string result = text;
        result = SafeRegexReplace(
            ProtectedPasswordJsonRegex(),
            result,
            static m => $"{m.Groups["prefix"].Value}{RedactedSecretPlaceholder}{m.Groups["end"].Value}");
        result = SafeRegexReplace(
            EscapedProtectedPasswordJsonRegex(),
            result,
            static m => $"{m.Groups["prefix"].Value}{RedactedSecretPlaceholder}{m.Groups["end"].Value}");
        result = ScrubSecretsOnly(result);
        result = SafeRegexReplace(UserProfileWithTrailingSeparatorRegex(), result, ReplaceUserProfileMatch);
        result = SafeRegexReplace(DoubleQuotedUserProfileAtBoundaryRegex(), result, ReplaceUserProfileMatch);
        result = SafeRegexReplace(SingleQuotedUserProfileAtBoundaryRegex(), result, ReplaceUserProfileMatch);
        result = SafeRegexReplace(EscapedQuotedUserProfileAtBoundaryRegex(), result, ReplaceUserProfileMatch);
        result = SafeRegexReplace(UserProfileAtBoundaryRegex(), result, ReplaceUserProfileMatch);
        result = SafeRegexReplace(DomainUserSidRegex(), result, ReplaceSidMatch);
        result = SafeRegexReplace(JsonUncPathRegex(), result, ReplaceUncMatch);
        result = SafeRegexReplace(UncPathRegex(), result, ReplaceUncMatch);
        result = SafeReplaceKeyValueUserPass(DoubleQuotedKeyValueUserRegex(), result, trimControlTail: false);
        result = SafeReplaceKeyValueUserPass(EscapedKeyValueUserRegex(), result, trimControlTail: false);
        result = SafeReplaceKeyValueUserPass(SingleQuotedKeyValueUserRegex(), result, trimControlTail: false);
        result = SafeReplaceKeyValueUserPass(QuotedAccountPhraseRegex(), result, trimControlTail: false);
        result = SafeReplaceKeyValueUserPass(UnquotedKeyValueUserRegex(), result, trimControlTail: true);
        result = SafeRegexReplace(DoubleQuotedKeyValueHostRegex(), result, ReplaceKeyValueHostMatch);
        result = SafeRegexReplace(EscapedKeyValueHostRegex(), result, ReplaceKeyValueHostMatch);
        result = SafeRegexReplace(SingleQuotedKeyValueHostRegex(), result, ReplaceKeyValueHostMatch);
        result = SafeRegexReplace(UnquotedKeyValueHostRegex(), result, ReplaceKeyValueHostMatch);
        result = SafeRegexReplace(XmlComputerElementRegex(), result, ReplaceXmlComputerMatch);
        result = SafeRegexReplace(EmailUpnRegex(), result, ReplaceEmailMatch);

        if (_machineQualifiedUserRegex is not null && _machineName is not null)
        {
            try
            {
                result = ReplaceMachineQualifiedUserPass(_machineQualifiedUserRegex, result);
            }
            catch (RegexMatchTimeoutException)
            {
            }
        }

        if (_machineNameRegex is not null && _machineName is not null)
        {
            string hostToken = FormatToken("HOST", _machineName);
            result = SafeRegexReplace(_machineNameRegex, result, hostToken);
        }

        return result;
    }

    private string SafeReplaceKeyValueUserPass(Regex regex, string sourceText, bool trimControlTail)
    {
        try
        {
            return ReplaceKeyValueUserPass(regex, sourceText, trimControlTail);
        }
        catch (RegexMatchTimeoutException)
        {
            return sourceText;
        }
    }

    public async Task WriteRedactedTextEntryAsync(
        ZipArchive archive,
        string entryName,
        string content,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(archive);
        ArgumentException.ThrowIfNullOrWhiteSpace(entryName);

        if (archive.Mode == ZipArchiveMode.Update)
        {
            archive.GetEntry(entryName)?.Delete();
        }

        ZipArchiveEntry entry = archive.CreateEntry(entryName, CompressionLevel.Optimal);
        await using Stream entryStream = entry.Open();
        string redacted = RedactText(content);
        byte[] utf8Bytes = s_utf8NoBom.GetBytes(redacted);
        await entryStream.WriteAsync(utf8Bytes, cancellationToken).ConfigureAwait(false);
    }

    public async Task CopyRedactedLogTailAsync(
        Stream sourceStream,
        Stream destinationStream,
        long maxTailBytes,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sourceStream);
        ArgumentNullException.ThrowIfNull(destinationStream);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxTailBytes);

        long totalLength = sourceStream.Length;
        bool truncated = totalLength > maxTailBytes;
        if (truncated)
        {
            long seekOffset = totalLength - maxTailBytes;
            sourceStream.Seek(seekOffset, SeekOrigin.Begin);
            long skippedPartialBytes = SkipToNextLineBoundary(sourceStream);
            long totalSkipped = seekOffset + skippedPartialBytes;
            long keptBytes = Math.Max(0, totalLength - totalSkipped);

            string header = string.Create(
                CultureInfo.InvariantCulture,
                $"[...truncated first {totalSkipped} bytes; showing last {keptBytes} bytes...]{Environment.NewLine}");
            byte[] headerBytes = s_utf8NoBom.GetBytes(header);
            await destinationStream.WriteAsync(headerBytes, cancellationToken).ConfigureAwait(false);
        }

        using var reader = new StreamReader(
            sourceStream,
            Encoding.UTF8,
            detectEncodingFromByteOrderMarks: !truncated,
            bufferSize: 16384,
            leaveOpen: true);
        await using var writer = new StreamWriter(
            destinationStream,
            s_utf8NoBom,
            bufferSize: 16384,
            leaveOpen: true);

        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string? line = await reader.ReadLineAsync(cancellationToken).ConfigureAwait(false);
            if (line is null)
            {
                break;
            }

            await writer.WriteLineAsync(RedactText(line).AsMemory(), cancellationToken).ConfigureAwait(false);
        }

        await writer.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public static async Task EnsureRedactionNoticeEntryAsync(
        ZipArchive archive,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(archive);
        if (archive.Mode == ZipArchiveMode.Update && archive.GetEntry(RedactionNoticeFileName) is not null)
        {
            return;
        }

        ZipArchiveEntry entry = archive.CreateEntry(RedactionNoticeFileName, CompressionLevel.Optimal);
        await using Stream stream = entry.Open();
        byte[] bytes = s_utf8NoBom.GetBytes(RedactionNoticeText + Environment.NewLine);
        await stream.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
    }

    private enum QuoteEscapingMode
    {
        Plain = 0,
        Json = 1,
        NestedJson = 2,
    }

    private string ReplaceUserProfileMatch(Match match)
    {
        string prefix = match.Groups["prefix"].Value;
        string rawUser = match.Groups["user"].Value;
        bool allowDoubleEscaped = prefix.EndsWith("\\\\\\\\", StringComparison.Ordinal)
            || prefix.StartsWith("\\\"", StringComparison.Ordinal)
            || prefix.StartsWith("\\u0022", StringComparison.OrdinalIgnoreCase)
            || prefix.StartsWith("\\\\u0027", StringComparison.OrdinalIgnoreCase)
            || ContainsDoubleEscapedUnicode(rawUser);
        string decodedUser = DecodeJsonUnicodeEscapes(rawUser, allowDoubleEscaped);
        if (string.IsNullOrWhiteSpace(decodedUser)
            || IsAlreadyRedactedToken(rawUser)
            || IsAlreadyRedactedToken(decodedUser)
            || s_preservedProfileDirectories.Contains(decodedUser))
        {
            return match.Value;
        }

        string token = FormatToken("USER", decodedUser);
        string suffix = match.Groups["suffix"].Success ? match.Groups["suffix"].Value : string.Empty;
        return $"{prefix}{token}{suffix}";
    }

    private string ReplaceSidMatch(Match match)
    {
        string sid = match.Value;
        string hash = ComputeShortHash("SID", sid);
        return $"S-1-5-21-<SID-{hash}>";
    }

    private string ReplaceUncMatch(Match match)
    {
        string host = match.Groups["host"].Value;
        if (string.IsNullOrWhiteSpace(host)
            || IsAlreadyRedactedToken(host)
            || s_preservedHostNames.Contains(host))
        {
            return match.Value;
        }

        string sep = match.Groups["sep"].Value;
        string doubleSep = match.Groups["lead"].Value;
        string share = match.Groups["share"].Value;
        return $"{doubleSep}{FormatToken("HOST", host)}{sep}{share}";
    }

    private string ReplaceKeyValueUserPass(Regex regex, string sourceText, bool trimControlTail)
    {
        Match match = regex.Match(sourceText);
        if (!match.Success)
        {
            return sourceText;
        }

        var depthScanner = new JsonQuoteDepthScanner(sourceText);
        var builder = new StringBuilder(sourceText.Length);
        int cursor = 0;

        while (match.Success)
        {
            builder.Append(sourceText, cursor, match.Index - cursor);
            string replacement = ReplaceKeyValueUserMatch(match, ref depthScanner, trimControlTail, out int unconsumedTailLength);
            builder.Append(replacement);

            int nextCursor = match.Index + match.Length - unconsumedTailLength;
            if (nextCursor <= match.Index)
            {
                nextCursor = match.Index + match.Length;
            }

            cursor = nextCursor;
            match = cursor < sourceText.Length ? regex.Match(sourceText, cursor) : Match.Empty;
        }

        builder.Append(sourceText, cursor, sourceText.Length - cursor);
        return builder.ToString();
    }

    private string ReplaceKeyValueUserMatch(
        Match match,
        ref JsonQuoteDepthScanner depthScanner,
        bool trimControlTail,
        out int unconsumedTailLength)
    {
        unconsumedTailLength = 0;
        string key = match.Groups["key"].Value;
        string rawValue = match.Groups["val"].Value.Trim();
        int jsonDepth = rawValue.Contains('\\') ? depthScanner.GetDepthAt(match.Index) : 0;

        if (trimControlTail
            && jsonDepth > 0
            && TryTrimJsonControlEscapeTail(rawValue, jsonDepth, out string trimmedValue, out string controlTail))
        {
            rawValue = trimmedValue;
            unconsumedTailLength = controlTail.Length;
        }

        QuoteEscapingMode escapingMode = ResolveQuoteEscapingMode(key, rawValue, jsonDepth);
        bool allowDoubleEscaped = escapingMode == QuoteEscapingMode.NestedJson;
        string decodedWhole = DecodeJsonUnicodeEscapes(rawValue, allowDoubleEscaped);
        if (string.IsNullOrWhiteSpace(decodedWhole)
            || IsAlreadyRedactedToken(rawValue)
            || IsAlreadyRedactedToken(decodedWhole)
            || s_preservedAccountNames.Contains(decodedWhole))
        {
            return unconsumedTailLength > 0
                ? match.Value[..^unconsumedTailLength]
                : match.Value;
        }

        if (TrySplitDomainAndUser(rawValue, escapingMode, out string domain, out string sep, out string user))
        {
            string decodedUser = DecodeJsonUnicodeEscapes(user, allowDoubleEscaped);
            if (s_preservedAccountNames.Contains(decodedUser))
            {
                return unconsumedTailLength > 0
                    ? match.Value[..^unconsumedTailLength]
                    : match.Value;
            }

            string decodedDomain = DecodeJsonUnicodeEscapes(domain, allowDoubleEscaped);
            string domainReplacement = s_preservedHostNames.Contains(decodedDomain)
                ? domain
                : FormatToken("HOST", decodedDomain);
            return $"{key}{domainReplacement}{sep}{FormatToken("USER", decodedUser)}";
        }

        return $"{key}{FormatToken("USER", decodedWhole)}";
    }

    private string ReplaceKeyValueHostMatch(Match match)
    {
        string key = match.Groups["key"].Value;
        string rawValue = match.Groups["val"].Value;
        bool allowDoubleEscaped = ResolveQuoteEscapingMode(key, rawValue, jsonDepth: 0) == QuoteEscapingMode.NestedJson;
        string decodedValue = DecodeJsonUnicodeEscapes(rawValue, allowDoubleEscaped);
        if (string.IsNullOrWhiteSpace(decodedValue)
            || IsAlreadyRedactedToken(rawValue)
            || IsAlreadyRedactedToken(decodedValue)
            || s_preservedHostNames.Contains(decodedValue))
        {
            return match.Value;
        }

        return $"{key}{FormatToken("HOST", decodedValue)}";
    }

    private string ReplaceXmlComputerMatch(Match match)
    {
        string host = match.Groups["host"].Value.Trim();
        if (string.IsNullOrWhiteSpace(host)
            || IsAlreadyRedactedToken(host)
            || s_preservedHostNames.Contains(host))
        {
            return match.Value;
        }

        return $"<Computer>{FormatToken("HOST", host)}</Computer>";
    }

    private string ReplaceEmailMatch(Match match)
    {
        string email = match.Value;
        return FormatToken("EMAIL", email);
    }

    private string ReplaceMachineQualifiedUserPass(Regex regex, string sourceText)
    {
        Match match = regex.Match(sourceText);
        if (!match.Success)
        {
            return sourceText;
        }

        var depthScanner = new JsonQuoteDepthScanner(sourceText);
        var builder = new StringBuilder(sourceText.Length);
        int cursor = 0;

        while (match.Success)
        {
            builder.Append(sourceText, cursor, match.Index - cursor);
            string replacement = ReplaceMachineQualifiedUserMatch(match, ref depthScanner, out int unconsumedTailLength);
            builder.Append(replacement);

            int nextCursor = match.Index + match.Length - unconsumedTailLength;
            if (nextCursor <= match.Index)
            {
                nextCursor = match.Index + match.Length;
            }

            cursor = nextCursor;
            match = cursor < sourceText.Length ? regex.Match(sourceText, cursor) : Match.Empty;
        }

        builder.Append(sourceText, cursor, sourceText.Length - cursor);
        return builder.ToString();
    }

    private string ReplaceMachineQualifiedUserMatch(
        Match match,
        ref JsonQuoteDepthScanner depthScanner,
        out int unconsumedTailLength)
    {
        unconsumedTailLength = 0;
        string rawUser = match.Groups["user"].Value;
        string sep = match.Groups["sep"].Value;
        string hostToken = FormatToken("HOST", _machineName!);
        bool mayBeJsonControlEscape = rawUser.Length > 0 && IsJsonControlEscapeChar(rawUser[0]) && sep.Length <= 2;
        int jsonDepth = (mayBeJsonControlEscape || sep.Length >= 2) ? depthScanner.GetDepthAt(match.Index) : 0;

        // Inside JSON strings, a single \n/\r/\t (or \\n/\\r/\\t in nested JSON) is a control escape,
        // never a MACHINE\user separator; redact only the machine name and leave the control tail unconsumed
        // so subsequent occurrences on later JSON lines are matched normally on the next cursor step.
        if (mayBeJsonControlEscape
            && ((jsonDepth == 1 && sep.Length == 1) || (jsonDepth >= 2 && sep.Length is 1 or 2)))
        {
            unconsumedTailLength = sep.Length + rawUser.Length;
            return hostToken;
        }

        bool allowDoubleEscaped = sep.Length >= 4 || jsonDepth >= 2 || ContainsDoubleEscapedUnicode(rawUser);
        string decodedUser = sep.Length >= 2 || allowDoubleEscaped
            ? DecodeJsonUnicodeEscapes(rawUser, allowDoubleEscaped)
            : rawUser;
        if (s_preservedAccountNames.Contains(decodedUser)
            || IsAlreadyRedactedToken(rawUser)
            || IsAlreadyRedactedToken(decodedUser))
        {
            return $"{hostToken}{sep}{rawUser}";
        }

        return $"{hostToken}{sep}{FormatToken("USER", decodedUser)}";
    }

    private static QuoteEscapingMode ResolveQuoteEscapingMode(string key, string rawValue, int jsonDepth)
    {
        if (jsonDepth >= 2
            || key.EndsWith("\\\"", StringComparison.Ordinal)
            || key.EndsWith("\\u0022", StringComparison.OrdinalIgnoreCase)
            || key.EndsWith("\\\\u0027", StringComparison.OrdinalIgnoreCase))
        {
            return QuoteEscapingMode.NestedJson;
        }

        if (key.EndsWith('"'))
        {
            return QuoteEscapingMode.Json;
        }

        return ContainsDoubleEscapedUnicode(rawValue)
            ? QuoteEscapingMode.NestedJson
            : QuoteEscapingMode.Plain;
    }

    private struct JsonQuoteDepthScanner(string text)
    {
        private readonly string _text = text;
        private int _cursor;
        private bool _inDoubleQuote;
        private bool _inNestedEscapedQuote;

        public int GetDepthAt(int position)
        {
            if (string.IsNullOrEmpty(_text) || position <= 0)
            {
                return 0;
            }

            if (position < _cursor)
            {
                _cursor = 0;
                _inDoubleQuote = false;
                _inNestedEscapedQuote = false;
            }

            int limit = Math.Min(position, _text.Length);
            while (_cursor < limit)
            {
                char ch = _text[_cursor];
                if (ch is '\n' or '\r')
                {
                    _inDoubleQuote = false;
                    _inNestedEscapedQuote = false;
                    _cursor++;
                    continue;
                }

                if (!_inDoubleQuote)
                {
                    if (ch == '"')
                    {
                        _inDoubleQuote = true;
                    }

                    _cursor++;
                    continue;
                }

                if (ch == '"')
                {
                    _inDoubleQuote = false;
                    _inNestedEscapedQuote = false;
                    _cursor++;
                    continue;
                }

                if (ch == '\\')
                {
                    if (_cursor + 1 < limit && _text[_cursor + 1] == '"')
                    {
                        _inNestedEscapedQuote = !_inNestedEscapedQuote;
                        _cursor += 2;
                        continue;
                    }

                    if (_cursor + 5 < limit
                        && _text[_cursor + 1] == 'u'
                        && _text[_cursor + 2] == '0'
                        && _text[_cursor + 3] == '0'
                        && _text[_cursor + 4] == '2'
                        && _text[_cursor + 5] == '2')
                    {
                        _inNestedEscapedQuote = !_inNestedEscapedQuote;
                        _cursor += 6;
                        continue;
                    }

                    _cursor += _cursor + 1 < limit ? 2 : 1;
                    continue;
                }

                _cursor++;
            }

            if (!_inDoubleQuote)
            {
                return 0;
            }

            return _inNestedEscapedQuote ? 2 : 1;
        }
    }

    private static bool TryTrimJsonControlEscapeTail(
        string rawValue,
        int jsonDepth,
        out string trimmedValue,
        out string controlTail)
    {
        trimmedValue = rawValue;
        controlTail = string.Empty;

        int i = 0;
        while (i < rawValue.Length)
        {
            if (rawValue[i] != '\\')
            {
                i++;
                continue;
            }

            int runStart = i;
            while (i < rawValue.Length && rawValue[i] == '\\')
            {
                i++;
            }

            int runLength = i - runStart;
            if (i >= rawValue.Length)
            {
                break;
            }

            if (IsJsonControlEscapeChar(rawValue[i]))
            {
                bool isControlEscape = jsonDepth == 1
                    ? (runLength & 1) == 1
                    : (runLength % 4) is 1 or 2;

                if (isControlEscape)
                {
                    int escapeSlashes = jsonDepth == 1
                        ? 1
                        : (runLength % 4);
                    int splitIndex = i - escapeSlashes;
                    if (splitIndex > 0)
                    {
                        trimmedValue = rawValue[..splitIndex];
                        controlTail = rawValue[splitIndex..];
                        return true;
                    }
                }
            }
        }

        return false;
    }

    private static bool IsJsonControlEscapeChar(char ch) =>
        ch is 'n' or 'r' or 't';

    private static bool ContainsDoubleEscapedUnicode(string value)
    {
        if (string.IsNullOrEmpty(value) || value.IndexOf("\\\\u", StringComparison.Ordinal) < 0)
        {
            return false;
        }

        int i = 0;
        while (i < value.Length)
        {
            if (value[i] != '\\')
            {
                i++;
                continue;
            }

            int runStart = i;
            while (i < value.Length && value[i] == '\\')
            {
                i++;
            }

            int runLength = i - runStart;
            int lastSlash = i - 1;
            if ((runLength % 4) == 2
                && IsUnicodeEscapeAt(value, lastSlash)
                && ushort.TryParse(
                    value.AsSpan(lastSlash + 2, 4),
                    NumberStyles.HexNumber,
                    CultureInfo.InvariantCulture,
                    out ushort codeUnit)
                && (runStart == 0
                    || runLength >= 6
                    || codeUnit is >= 0x0080 or 0x0026 or 0x0027 or 0x002B or 0x0060))
            {
                return true;
            }
        }

        return false;
    }

    private static bool TrySplitDomainAndUser(
        string rawValue,
        QuoteEscapingMode escapingMode,
        out string domain,
        out string sep,
        out string user)
    {
        domain = string.Empty;
        sep = string.Empty;
        user = string.Empty;

        int cursor = rawValue.Length - 1;
        while (cursor > 0)
        {
            if (rawValue[cursor] != '\\')
            {
                cursor--;
                continue;
            }

            int runEnd = cursor;
            int runStart = cursor;
            while (runStart > 0 && rawValue[runStart - 1] == '\\')
            {
                runStart--;
            }

            if (runStart > 0 && runEnd + 1 < rawValue.Length)
            {
                int runLength = runEnd - runStart + 1;
                int separatorLength = ComputeDomainSeparatorLength(rawValue, runEnd, runLength, escapingMode);

                if (separatorLength > 0)
                {
                    domain = rawValue[..runStart];
                    sep = rawValue[runStart..(runStart + separatorLength)];
                    user = rawValue[(runStart + separatorLength)..];
                    if (user.Length > 0 && user[0] != '"')
                    {
                        return true;
                    }
                }
            }

            cursor = runStart - 1;
        }

        return false;
    }

    private static int ComputeDomainSeparatorLength(
        string rawValue,
        int runEnd,
        int runLength,
        QuoteEscapingMode escapingMode)
    {
        if (escapingMode == QuoteEscapingMode.NestedJson)
        {
            if (IsUnicodeEscapeAt(rawValue, runEnd))
            {
                // In double-serialized JSON, domain separators are 4 backslashes (\\\\), while Unicode escapes
                // carry either 2 backslashes (\\uXXXX from inner JSON) or 1 backslash (\uXXXX from outer STJ).
                int remainder = runLength % 4;
                int escapeSlashes = remainder switch
                {
                    1 => 1,
                    2 => 2,
                    3 => 1,
                    _ => 0,
                };
                return runLength - escapeSlashes;
            }

            if (rawValue[runEnd + 1] == '"' && (runLength & 1) == 1)
            {
                return runLength - 1;
            }

            return runLength;
        }

        if (IsUnicodeEscapeAt(rawValue, runEnd)
            || (escapingMode == QuoteEscapingMode.Json && rawValue[runEnd + 1] == '"'))
        {
            return (runLength & 1) == 1 ? runLength - 1 : runLength;
        }

        return runLength;
    }

    private static string DecodeJsonUnicodeEscapes(string value, bool allowDoubleEscaped)
    {
        if (string.IsNullOrEmpty(value) || value.IndexOf("\\u", StringComparison.Ordinal) < 0)
        {
            return value;
        }

        var builder = new StringBuilder(value.Length);
        int i = 0;
        while (i < value.Length)
        {
            if (allowDoubleEscaped
                && value[i] == '\\'
                && i + 3 < value.Length
                && value[i + 1] == '\\'
                && value[i + 2] == '\\'
                && value[i + 3] == '\\')
            {
                builder.Append("\\\\\\\\");
                i += 4;
                continue;
            }

            if (allowDoubleEscaped
                && value[i] == '\\'
                && IsUnicodeEscapeAt(value, i + 1)
                && ushort.TryParse(value.AsSpan(i + 3, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out ushort doubleCodeUnit))
            {
                builder.Append((char)doubleCodeUnit);
                i += 7;
                continue;
            }

            if (!allowDoubleEscaped && value[i] == '\\' && i + 1 < value.Length && value[i + 1] == '\\')
            {
                builder.Append('\\');
                builder.Append('\\');
                i += 2;
                continue;
            }

            if (IsUnicodeEscapeAt(value, i)
                && ushort.TryParse(value.AsSpan(i + 2, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out ushort codeUnit))
            {
                builder.Append((char)codeUnit);
                i += 6;
                continue;
            }

            builder.Append(value[i]);
            i++;
        }

        return builder.ToString();
    }

    private static bool IsUnicodeEscapeAt(string value, int backslashIndex) =>
        backslashIndex >= 0
        && backslashIndex + 5 < value.Length
        && value[backslashIndex] == '\\'
        && value[backslashIndex + 1] == 'u'
        && char.IsAsciiHexDigit(value[backslashIndex + 2])
        && char.IsAsciiHexDigit(value[backslashIndex + 3])
        && char.IsAsciiHexDigit(value[backslashIndex + 4])
        && char.IsAsciiHexDigit(value[backslashIndex + 5]);

    private string FormatToken(string kind, string rawValue)
    {
        return $"<{kind}-{ComputeShortHash(kind, rawValue)}>";
    }

    private string ComputeShortHash(string kind, string rawValue)
    {
        string normalized = string.Concat(kind, ":", rawValue.Trim().ToLowerInvariant());
        byte[] inputBytes = s_utf8NoBom.GetBytes(normalized);
        Span<byte> mac = stackalloc byte[32];
        HMACSHA256.HashData(_hmacKey, inputBytes, mac);
        return Convert.ToHexStringLower(mac[..3]);
    }

    private static bool IsAlreadyRedactedToken(string value)
    {
        return value.StartsWith("<USER-", StringComparison.Ordinal)
            || value.StartsWith("<SID-", StringComparison.Ordinal)
            || value.StartsWith("<HOST-", StringComparison.Ordinal)
            || value.StartsWith("<EMAIL-", StringComparison.Ordinal)
            || string.Equals(value, RedactedSecretPlaceholder, StringComparison.Ordinal);
    }

    private static byte[] DecodeOrCreateKey(string? base64Key)
    {
        if (!string.IsNullOrWhiteSpace(base64Key))
        {
            try
            {
                byte[] decoded = Convert.FromBase64String(base64Key.Trim());
                if (decoded.Length >= KeyLengthBytes)
                {
                    return decoded;
                }
            }
            catch (FormatException)
            {
            }
        }

        byte[] generated = new byte[KeyLengthBytes];
        RandomNumberGenerator.Fill(generated);
        return generated;
    }

    private static long SkipToNextLineBoundary(Stream stream)
    {
        long skipped = 0;
        int b;
        while ((b = stream.ReadByte()) != -1)
        {
            skipped++;
            if (b == '\n')
            {
                break;
            }
        }

        return skipped;
    }

    [GeneratedRegex("(?<prefix>\"protectedPasswordBase64\"[ \\t]*:[ \\t]*\")(?:\\\\.|[^\"\\\\\\r\\n])*(?<end>\")", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex ProtectedPasswordJsonRegex();

    [GeneratedRegex("(?<prefix>(?:\\\\u0022|\\\\\")protectedPasswordBase64(?:\\\\u0022|\\\\\")[ \\t]*:[ \\t]*(?<q>\\\\u0022|\\\\\"))(?:(?!\\k<q>)[^\\r\\n])*(?<end>\\k<q>)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex EscapedProtectedPasswordJsonRegex();

    [GeneratedRegex("(?i)(?<prefix>\\bAuthorization[ \\t]*:[ \\t]*(?:Bearer|Basic)[ \\t]+)[^\\s\"',;}\\]\\\\]+", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex AuthorizationHeaderRegex();

    [GeneratedRegex("(?i)(?<prefix>\\b(?:x-goog-api-key|x-api-key)[ \\t]*[:=][ \\t]*\"?)[^\\s\"',;}\\]\\\\]+", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex ApiKeyHeaderRegex();

    [GeneratedRegex("(?i)(?<prefix>\"(?:apiKey|api_key|x-api-key|x-goog-api-key)\"[ \\t]*:[ \\t]*\")(?:\\\\.|[^\"\\\\\\r\\n])*(?<end>\")", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex ApiKeyJsonFieldRegex();

    [GeneratedRegex("(?i)(?<prefix>[?&](?:api_)?key=)[^&\\s\"'#<>\\\\]+", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex ApiKeyQueryParamRegex();

    [GeneratedRegex("\\b(?:sk-proj-[A-Za-z0-9_-]{8,}|sk-ant-[A-Za-z0-9_-]{8,}|sk-[A-Za-z0-9_-]{12,}|AIza[0-9A-Za-z_-]{12,}|AQ\\.[A-Za-z0-9_.-]{12,}|gh[pou]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,})", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex ApiKeyTokenPrefixRegex();

    [GeneratedRegex("(?i)\\b(?<scheme>(?:https?|ftp|rdp|socks(?:4a?|5h?)?)://)[^/\\s:@\"'\\\\]+:[^/\\s@\"'\\\\]+@", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex UrlCredentialsRegex();

    [GeneratedRegex("(?i)(?:(?<prefix>(?:[A-Za-z]:)?\\\\\\\\\\\\\\\\Users\\\\\\\\\\\\\\\\)(?<user>(?:(?-i:\\\\\\\\?u)(?!(?:0022|002[Ff]|005[Cc]|000[AaDd]|003[CcEe]))[0-9A-Fa-f]{4}|[^\\\\/\"\\r\\n<>|:*?])+?)(?<suffix>\\\\\\\\\\\\\\\\)|(?<prefix>(?:[A-Za-z]:)?\\\\\\\\Users\\\\\\\\)(?<user>(?:(?-i:\\\\u)(?!(?:0022|002[Ff]|005[Cc]|000[AaDd]|003[CcEe]))[0-9A-Fa-f]{4}|[^\\\\/\"\\r\\n<>|:*?])+?)(?<suffix>\\\\\\\\)|(?<prefix>(?:[A-Za-z]:)?/Users/)(?<user>(?:(?-i:\\\\\\\\?u)(?!(?:0022|002[Ff]|005[Cc]|000[AaDd]|003[CcEe]))[0-9A-Fa-f]{4}|[^\\\\/\"\\r\\n<>|:*?])+?)(?<suffix>/)|(?<prefix>(?:[A-Za-z]:)?(?:\\\\|/)Users(?:\\\\|/))(?<user>[^\\\\/\"\\r\\n<>|:*?]+?)(?<suffix>\\\\|/))", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex UserProfileWithTrailingSeparatorRegex();

    [GeneratedRegex("(?i)(?:(?<prefix>\"(?:[A-Za-z]:)?\\\\\\\\\\\\\\\\Users\\\\\\\\\\\\\\\\)(?<user>(?:(?-i:\\\\\\\\?u)(?!(?:0022|002[Ff]|005[Cc]|000[AaDd]|003[CcEe]))[0-9A-Fa-f]{4}|[^\\\\/\"\\r\\n<>|:*?])+?)(?<suffix>\")|(?<prefix>\"(?:[A-Za-z]:)?(?:\\\\\\\\|/)Users(?:\\\\\\\\|/))(?<user>(?:(?-i:\\\\u)(?!(?:0022|002[Ff]|005[Cc]|000[AaDd]|003[CcEe]))[0-9A-Fa-f]{4}|[^\\\\/\"\\r\\n<>|:*?])+?)(?<suffix>\")|(?<prefix>\"(?:[A-Za-z]:)?(?:\\\\|/)Users(?:\\\\|/))(?<user>[^\\\\/\"\\r\\n<>|:*?]+?)(?<suffix>\"))", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex DoubleQuotedUserProfileAtBoundaryRegex();

    [GeneratedRegex("(?i)(?<prefix>(?<q>'|(?-i:\\\\\\\\?u)0027)(?:[A-Za-z]:)?(?:\\\\\\\\\\\\\\\\|\\\\\\\\|\\\\|/)Users(?:\\\\\\\\\\\\\\\\|\\\\\\\\|\\\\|/))(?<user>(?:(?!\\k<q>)(?:(?-i:\\\\\\\\?u)(?!(?:0022|0027|002[Ff]|005[Cc]|000[AaDd]|003[CcEe]))[0-9A-Fa-f]{4}|[^\\\\/\"'\\r\\n<>|:*?]))+?)(?<suffix>\\k<q>)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex SingleQuotedUserProfileAtBoundaryRegex();

    [GeneratedRegex("(?i)(?<prefix>(?<q>(?-i:\\\\\\\\?u)0022|\\\\\")(?:[A-Za-z]:)?(?:\\\\\\\\\\\\\\\\|\\\\\\\\|\\\\|/)Users(?:\\\\\\\\\\\\\\\\|\\\\\\\\|\\\\|/))(?<user>(?:(?!\\k<q>)(?:(?-i:\\\\\\\\?u)(?!(?:0022|002[Ff]|005[Cc]|000[AaDd]|003[CcEe]))[0-9A-Fa-f]{4}|[^\\\\/\"\\r\\n<>|:*?]))+?)(?<suffix>\\k<q>)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex EscapedQuotedUserProfileAtBoundaryRegex();

    [GeneratedRegex("(?i)(?:(?<prefix>(?:[A-Za-z]:)?\\\\\\\\\\\\\\\\Users\\\\\\\\\\\\\\\\)(?<user>(?:(?-i:\\\\\\\\?u)(?!(?:0022|0027|002[Ff]|005[Cc]|000[AaDd]|003[CcEe]))[0-9A-Fa-f]{4}|(?:'|(?-i:\\\\\\\\?u)0027)(?=[^\\\\/\"'\\r\\n<>|:*?\\s,;\\)\\]]|(?-i:\\\\\\\\?u)(?!(?:0022|0027|002[Ff]|005[Cc]|000[AaDd]|003[CcEe]))[0-9A-Fa-f]{4})|[^\\\\/\"'\\r\\n<>|:*?\\s,;\\)\\]])+)|(?<prefix>(?:[A-Za-z]:)?(?:\\\\\\\\|/)Users(?:\\\\\\\\|/))(?<user>(?:(?-i:\\\\u)(?!(?:0022|0027|002[Ff]|005[Cc]|000[AaDd]|003[CcEe]))[0-9A-Fa-f]{4}|(?:'|(?-i:\\\\u)0027)(?=[^\\\\/\"'\\r\\n<>|:*?\\s,;\\)\\]]|(?-i:\\\\u)(?!(?:0022|0027|002[Ff]|005[Cc]|000[AaDd]|003[CcEe]))[0-9A-Fa-f]{4})|[^\\\\/\"'\\r\\n<>|:*?\\s,;\\)\\]])+)|(?<prefix>(?:[A-Za-z]:)?(?:\\\\|/)Users(?:\\\\|/))(?<user>(?:'(?=[^\\\\/\"'\\r\\n<>|:*?\\s,;\\)\\]])|[^\\\\/\"'\\r\\n<>|:*?\\s,;\\)\\]])+))(?=$|[\"'\\s,;\\)\\]]|\\\\\"|(?-i:\\\\\\\\?[nrt])|(?-i:\\\\\\\\?u)(?:0022|0027|002[Ff]|005[Cc]|000[AaDd]|003[CcEe]))", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex UserProfileAtBoundaryRegex();

    [GeneratedRegex("(?i)\\bS-1-5-21-\\d+-\\d+-\\d+(?:-\\d+)?\\b", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex DomainUserSidRegex();

    [GeneratedRegex("(?<![\\\\/:A-Za-z0-9])(?<lead>\\\\\\\\\\\\\\\\)(?<host>[A-Za-z0-9][A-Za-z0-9._-]{0,62})(?<sep>\\\\\\\\)(?<share>[^\\\\/\"'\\r\\n<>|:*?\\s,;\\)\\]]+)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex JsonUncPathRegex();

    [GeneratedRegex("(?<![\\\\/:A-Za-z0-9])(?<lead>\\\\\\\\)(?!(?-i:u[0-9A-Fa-f]{4}))(?<host>[A-Za-z0-9][A-Za-z0-9._-]{0,62})(?<sep>\\\\)(?!(?-i:u[0-9A-Fa-f]{4})|\")(?<share>[^\\\\/\"'\\r\\n<>|:*?\\s,;\\)\\]]+)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex UncPathRegex();

    [GeneratedRegex("(?i)(?<key>(?:\\b|(?<=(?-i:\\\\u(?:002[27]|000[AaDd])|\\\\[nrt])))(?:UserName|Username|GuestUsername|TemplateGuestUsername|TargetUserName|SubjectUserName|AccountName)\"?[ \\t]*[=:][ \\t]*\")(?<val>(?:\\\\.|[^\"\\\\\\r\\n<>])+)(?=\")", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex DoubleQuotedKeyValueUserRegex();

    [GeneratedRegex("(?i)(?<key>(?:(?-i:\\\\\\\\?u)0022|\\\\\"|(?<!\\w)|(?<=(?-i:\\\\u(?:002[27]|000[AaDd])|\\\\[nrt])))(?:UserName|Username|GuestUsername|TemplateGuestUsername|TargetUserName|SubjectUserName|AccountName)(?:(?-i:\\\\\\\\?u)0022|\\\\\")?[ \\t]*[=:][ \\t]*(?<q>(?-i:\\\\\\\\?u)0022|\\\\\"))(?<val>(?:(?!\\k<q>)[^\\r\\n<>])+)(?=\\k<q>)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex EscapedKeyValueUserRegex();

    [GeneratedRegex("(?i)(?<key>(?:\\b|(?<=(?-i:\\\\u(?:002[27]|000[AaDd])|\\\\[nrt])))(?:UserName|Username|GuestUsername|TemplateGuestUsername|TargetUserName|SubjectUserName|AccountName)(?:'|(?-i:\\\\\\\\?u)0027)?[ \\t]*[=:][ \\t]*(?<q>'|(?-i:\\\\\\\\?u)0027))(?<val>(?:(?!\\k<q>)[^'\\r\\n<>])+)(?=\\k<q>)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex SingleQuotedKeyValueUserRegex();

    // Guest log lines and errors that name the sandbox account in prose, such as: sandbox user 'name'.
    [GeneratedRegex("(?i)(?<key>\\b(?:sandbox user|guest account|for user|user profile for|user SID for|template username) (?<q>'|(?-i:\\\\\\\\?u)0027))(?<val>(?:(?!\\k<q>)[^'\\r\\n<>])+)(?=\\k<q>)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex QuotedAccountPhraseRegex();

    [GeneratedRegex("(?i)(?<key>(?:\\b|(?<=(?-i:\\\\u(?:002[27]|000[AaDd])|\\\\[nrt])))(?:UserName|Username|GuestUsername|TemplateGuestUsername|TargetUserName|SubjectUserName|AccountName)[ \\t]*[=:][ \\t]*)(?!'|(?-i:\\\\\\\\?u)0027)(?<val>(?:NT AUTHORITY(?:\\\\\\\\\\\\\\\\|\\\\\\\\|\\\\)(?!(?-i:u(?:0022|0027|002[Ff]|005[Cc]|000[AaDd]|003[CcEe])))(?:(?-i:\\\\\\\\?u)(?!(?:0022|0027|002[Ff]|005[Cc]|000[AaDd]|003[CcEe]))[0-9A-Fa-f]{4}|(?:'|(?-i:\\\\\\\\?u)0027)(?=[^\"'\\\\\\s,;}\\]\\r\\n<>=]|(?-i:\\\\\\\\?u)(?!(?:0022|0027|002[Ff]|005[Cc]|000[AaDd]|003[CcEe]))[0-9A-Fa-f]{4})|[^\"'\\\\\\s,;}\\]\\r\\n<>=])+|(?:(?:(?-i:\\\\\\\\?u)(?!(?:0022|0027|002[Ff]|005[Cc]|000[AaDd]|003[CcEe]))[0-9A-Fa-f]{4}|(?:'|(?-i:\\\\\\\\?u)0027)(?=[^\"'\\\\\\s,;}\\]\\r\\n<>=]|(?-i:\\\\\\\\?u)(?!(?:0022|0027|002[Ff]|005[Cc]|000[AaDd]|003[CcEe]))[0-9A-Fa-f]{4})|[^\"'\\\\\\s,;}\\]\\r\\n<>=])+)(?:(?:\\\\\\\\\\\\\\\\|\\\\\\\\|\\\\)(?!(?-i:u(?:0022|0027|002[Ff]|005[Cc]|000[AaDd]|003[CcEe])))(?:(?-i:\\\\\\\\?u)(?!(?:0022|0027|002[Ff]|005[Cc]|000[AaDd]|003[CcEe]))[0-9A-Fa-f]{4}|(?:'|(?-i:\\\\\\\\?u)0027)(?=[^\"'\\\\\\s,;}\\]\\r\\n<>=]|(?-i:\\\\\\\\?u)(?!(?:0022|0027|002[Ff]|005[Cc]|000[AaDd]|003[CcEe]))[0-9A-Fa-f]{4})|[^\"'\\\\\\s,;}\\]\\r\\n<>=])+)*))", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex UnquotedKeyValueUserRegex();

    [GeneratedRegex("(?i)(?<key>(?:\\b|(?<=(?-i:\\\\u(?:002[27]|000[AaDd])|\\\\[nrt])))(?:ComputerName|WorkstationName|TargetDomainName|SubjectDomainName)\"?[ \\t]*[=:][ \\t]*\")(?<val>(?:\\\\.|[^\"\\\\\\r\\n<>])+)(?=\")", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex DoubleQuotedKeyValueHostRegex();

    [GeneratedRegex("(?i)(?<key>(?:(?-i:\\\\\\\\?u)0022|\\\\\"|(?<!\\w)|(?<=(?-i:\\\\u(?:002[27]|000[AaDd])|\\\\[nrt])))(?:ComputerName|WorkstationName|TargetDomainName|SubjectDomainName)(?:(?-i:\\\\\\\\?u)0022|\\\\\")?[ \\t]*[=:][ \\t]*(?<q>(?-i:\\\\\\\\?u)0022|\\\\\"))(?<val>(?:(?!\\k<q>)[^\\r\\n<>])+)(?=\\k<q>)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex EscapedKeyValueHostRegex();

    [GeneratedRegex("(?i)(?<key>(?:\\b|(?<=(?-i:\\\\u(?:002[27]|000[AaDd])|\\\\[nrt])))(?:ComputerName|WorkstationName|TargetDomainName|SubjectDomainName)(?:'|(?-i:\\\\\\\\?u)0027)?[ \\t]*[=:][ \\t]*(?<q>'|(?-i:\\\\\\\\?u)0027))(?<val>(?:(?!\\k<q>)[^'\\r\\n<>])+)(?=\\k<q>)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex SingleQuotedKeyValueHostRegex();

    [GeneratedRegex("(?i)(?<key>(?:\\b|(?<=(?-i:\\\\u(?:002[27]|000[AaDd])|\\\\[nrt])))(?:ComputerName|WorkstationName|TargetDomainName|SubjectDomainName)[ \\t]*[=:][ \\t]*)(?!'|(?-i:\\\\\\\\?u)0027)(?<val>(?:(?-i:\\\\\\\\?u)(?!(?:0022|0027|002[Ff]|005[Cc]|000[AaDd]|003[CcEe]))[0-9A-Fa-f]{4}|[^\"'\\\\\\s,;}\\]\\r\\n<>])+)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex UnquotedKeyValueHostRegex();

    [GeneratedRegex("<Computer>(?<host>[^<\\r\\n]+)</Computer>", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex XmlComputerElementRegex();

    [GeneratedRegex("(?i)\\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,24}\\b", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking, matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex EmailUpnRegex();
}
