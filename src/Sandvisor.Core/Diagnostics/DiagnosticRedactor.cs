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
                $@"(?i)(?<![A-Za-z0-9_]){escaped}(?<sep>\\\\|\\)(?<user>[^\s\\""',;}}\]\r\n<>]+)",
                RegexOptions.CultureInvariant);
            _machineNameRegex = new Regex(
                $@"(?i)(?<![A-Za-z0-9_-]){escaped}(?![A-Za-z0-9_-])",
                RegexOptions.CultureInvariant);
        }
    }

    public string KeyBase64 { get; }

    public string RedactText(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return text;
        }

        string result = text;
        result = ProtectedPasswordJsonRegex().Replace(
            result,
            static m => $"{m.Groups["prefix"].Value}{RedactedSecretPlaceholder}{m.Groups["end"].Value}");
        result = EscapedProtectedPasswordJsonRegex().Replace(
            result,
            static m => $"{m.Groups["prefix"].Value}{RedactedSecretPlaceholder}{m.Groups["end"].Value}");
        result = AuthorizationHeaderRegex().Replace(
            result,
            static m => $"{m.Groups["prefix"].Value}{RedactedSecretPlaceholder}");
        result = UrlCredentialsRegex().Replace(
            result,
            static m => $"{m.Groups["scheme"].Value}{RedactedSecretPlaceholder}:{RedactedSecretPlaceholder}@");
        result = UserProfileWithTrailingSeparatorRegex().Replace(result, ReplaceUserProfileMatch);
        result = DoubleQuotedUserProfileAtBoundaryRegex().Replace(result, ReplaceUserProfileMatch);
        result = SingleQuotedUserProfileAtBoundaryRegex().Replace(result, ReplaceUserProfileMatch);
        result = EscapedQuotedUserProfileAtBoundaryRegex().Replace(result, ReplaceUserProfileMatch);
        result = UserProfileAtBoundaryRegex().Replace(result, ReplaceUserProfileMatch);
        result = DomainUserSidRegex().Replace(result, ReplaceSidMatch);
        result = JsonUncPathRegex().Replace(result, ReplaceUncMatch);
        result = UncPathRegex().Replace(result, ReplaceUncMatch);
        result = DoubleQuotedKeyValueUserRegex().Replace(result, ReplaceKeyValueUserMatch);
        result = EscapedKeyValueUserRegex().Replace(result, ReplaceKeyValueUserMatch);
        result = SingleQuotedKeyValueUserRegex().Replace(result, ReplaceKeyValueUserMatch);
        result = UnquotedKeyValueUserRegex().Replace(result, ReplaceKeyValueUserMatch);
        result = DoubleQuotedKeyValueHostRegex().Replace(result, ReplaceKeyValueHostMatch);
        result = EscapedKeyValueHostRegex().Replace(result, ReplaceKeyValueHostMatch);
        result = SingleQuotedKeyValueHostRegex().Replace(result, ReplaceKeyValueHostMatch);
        result = UnquotedKeyValueHostRegex().Replace(result, ReplaceKeyValueHostMatch);
        result = XmlComputerElementRegex().Replace(result, ReplaceXmlComputerMatch);
        result = EmailUpnRegex().Replace(result, ReplaceEmailMatch);

        if (_machineQualifiedUserRegex is not null && _machineName is not null)
        {
            result = _machineQualifiedUserRegex.Replace(result, ReplaceMachineQualifiedUserMatch);
        }

        if (_machineNameRegex is not null && _machineName is not null)
        {
            string hostToken = FormatToken("HOST", _machineName);
            result = _machineNameRegex.Replace(result, hostToken);
        }

        return result;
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

    private string ReplaceUserProfileMatch(Match match)
    {
        string user = match.Groups["user"].Value;
        if (string.IsNullOrWhiteSpace(user)
            || IsAlreadyRedactedToken(user)
            || s_preservedProfileDirectories.Contains(user))
        {
            return match.Value;
        }

        string token = FormatToken("USER", user);
        string suffix = match.Groups["suffix"].Success ? match.Groups["suffix"].Value : string.Empty;
        return $"{match.Groups["prefix"].Value}{token}{suffix}";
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

    private string ReplaceKeyValueUserMatch(Match match)
    {
        string rawValue = match.Groups["val"].Value.Trim();
        if (string.IsNullOrWhiteSpace(rawValue)
            || IsAlreadyRedactedToken(rawValue)
            || s_preservedAccountNames.Contains(rawValue))
        {
            return match.Value;
        }

        int slashIndex = rawValue.LastIndexOf('\\');
        if (slashIndex > 0 && slashIndex < rawValue.Length - 1)
        {
            int sepStart = slashIndex;
            while (sepStart > 0 && rawValue[sepStart - 1] == '\\')
            {
                sepStart--;
            }

            if (sepStart > 0)
            {
                string domain = rawValue[..sepStart];
                string sep = rawValue[sepStart..(slashIndex + 1)];
                string user = rawValue[(slashIndex + 1)..];
                // Ignore escaped quotes like a\"b where the backslash is a JSON escape rather than DOMAIN\user.
                if (user.Length > 0 && user[0] != '"')
                {
                    if (s_preservedAccountNames.Contains(user))
                    {
                        return match.Value;
                    }

                    string domainReplacement = s_preservedHostNames.Contains(domain)
                        ? domain
                        : FormatToken("HOST", domain);
                    return $"{match.Groups["key"].Value}{domainReplacement}{sep}{FormatToken("USER", user)}";
                }
            }
        }

        return $"{match.Groups["key"].Value}{FormatToken("USER", rawValue)}";
    }

    private string ReplaceKeyValueHostMatch(Match match)
    {
        string rawValue = match.Groups["val"].Value;
        if (string.IsNullOrWhiteSpace(rawValue)
            || IsAlreadyRedactedToken(rawValue)
            || s_preservedHostNames.Contains(rawValue))
        {
            return match.Value;
        }

        return $"{match.Groups["key"].Value}{FormatToken("HOST", rawValue)}";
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

    private string ReplaceMachineQualifiedUserMatch(Match match)
    {
        string user = match.Groups["user"].Value;
        string sep = match.Groups["sep"].Value;
        string hostToken = FormatToken("HOST", _machineName!);
        if (s_preservedAccountNames.Contains(user) || IsAlreadyRedactedToken(user))
        {
            return $"{hostToken}{sep}{user}";
        }

        return $"{hostToken}{sep}{FormatToken("USER", user)}";
    }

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

    [GeneratedRegex("(?<prefix>\"protectedPasswordBase64\"[ \\t]*:[ \\t]*\")(?:\\\\.|[^\"\\\\\\r\\n])*(?<end>\")", RegexOptions.CultureInvariant)]
    private static partial Regex ProtectedPasswordJsonRegex();

    [GeneratedRegex("(?<prefix>(?:\\\\u0022|\\\\\")protectedPasswordBase64(?:\\\\u0022|\\\\\")[ \\t]*:[ \\t]*(?<q>\\\\u0022|\\\\\"))(?:(?!\\k<q>)[^\\r\\n])*(?<end>\\k<q>)", RegexOptions.CultureInvariant)]
    private static partial Regex EscapedProtectedPasswordJsonRegex();

    [GeneratedRegex("(?i)(?<prefix>\\bAuthorization[ \\t]*:[ \\t]*(?:Bearer|Basic)[ \\t]+)[^\\s\"',;}\\]\\\\]+", RegexOptions.CultureInvariant)]
    private static partial Regex AuthorizationHeaderRegex();

    [GeneratedRegex("(?i)\\b(?<scheme>(?:https?|ftp|rdp|socks5?)://)[^/\\s:@\"'\\\\]+:[^/\\s@\"'\\\\]+@", RegexOptions.CultureInvariant)]
    private static partial Regex UrlCredentialsRegex();

    [GeneratedRegex("(?i)(?<prefix>(?:[A-Za-z]:)?(?:\\\\\\\\\\\\\\\\|\\\\\\\\|\\\\|/)Users(?:\\\\\\\\\\\\\\\\|\\\\\\\\|\\\\|/))(?<user>[^\\\\/\"\\r\\n<>|:*?]+?)(?<suffix>\\\\\\\\\\\\\\\\|\\\\\\\\|\\\\|/)", RegexOptions.CultureInvariant)]
    private static partial Regex UserProfileWithTrailingSeparatorRegex();

    [GeneratedRegex("(?i)(?<prefix>\"(?:[A-Za-z]:)?(?:\\\\\\\\\\\\\\\\|\\\\\\\\|\\\\|/)Users(?:\\\\\\\\\\\\\\\\|\\\\\\\\|\\\\|/))(?<user>[^\\\\/\"\\r\\n<>|:*?]+?)(?<suffix>\")", RegexOptions.CultureInvariant)]
    private static partial Regex DoubleQuotedUserProfileAtBoundaryRegex();

    [GeneratedRegex("(?i)(?<prefix>'(?:[A-Za-z]:)?(?:\\\\\\\\|\\\\|/)Users(?:\\\\\\\\|\\\\|/))(?<user>[^\\\\/\"'\\r\\n<>|:*?]+?)(?<suffix>')", RegexOptions.CultureInvariant)]
    private static partial Regex SingleQuotedUserProfileAtBoundaryRegex();

    [GeneratedRegex("(?i)(?<prefix>(?<q>\\\\u0022|\\\\\")(?:[A-Za-z]:)?(?:\\\\\\\\\\\\\\\\|\\\\\\\\|\\\\|/)Users(?:\\\\\\\\\\\\\\\\|\\\\\\\\|\\\\|/))(?<user>(?:(?!\\k<q>)[^\\\\/\"\\r\\n<>|:*?])+?)(?<suffix>\\k<q>)", RegexOptions.CultureInvariant)]
    private static partial Regex EscapedQuotedUserProfileAtBoundaryRegex();

    [GeneratedRegex("(?i)(?<prefix>(?:[A-Za-z]:)?(?:\\\\\\\\\\\\\\\\|\\\\\\\\|\\\\|/)Users(?:\\\\\\\\\\\\\\\\|\\\\\\\\|\\\\|/))(?<user>[^\\\\/\"\\r\\n<>|:*?\\s,;\\)\\]]+?)(?=$|[\"\\s,;\\)\\]]|\\\\\"|\\\\u0022)", RegexOptions.CultureInvariant)]
    private static partial Regex UserProfileAtBoundaryRegex();

    [GeneratedRegex("(?i)\\bS-1-5-21-\\d+-\\d+-\\d+(?:-\\d+)?\\b", RegexOptions.CultureInvariant)]
    private static partial Regex DomainUserSidRegex();

    [GeneratedRegex("(?<![\\\\/:A-Za-z0-9])(?<lead>\\\\\\\\\\\\\\\\)(?<host>[A-Za-z0-9][A-Za-z0-9._-]{0,62})(?<sep>\\\\\\\\)(?<share>[^\\\\/\"'\\r\\n<>|:*?\\s,;\\)\\]]+)", RegexOptions.CultureInvariant)]
    private static partial Regex JsonUncPathRegex();

    [GeneratedRegex("(?<![\\\\/:A-Za-z0-9])(?<lead>\\\\\\\\)(?<host>[A-Za-z0-9][A-Za-z0-9._-]{0,62})(?<sep>\\\\)(?<share>[^\\\\/\"'\\r\\n<>|:*?\\s,;\\)\\]]+)", RegexOptions.CultureInvariant)]
    private static partial Regex UncPathRegex();

    [GeneratedRegex("(?i)(?<key>\\b(?:UserName|Username|TargetUserName|SubjectUserName|AccountName)\"?[ \\t]*[=:][ \\t]*\")(?<val>(?:\\\\.|[^\"\\\\\\r\\n<>])+)(?=\")", RegexOptions.CultureInvariant)]
    private static partial Regex DoubleQuotedKeyValueUserRegex();

    [GeneratedRegex("(?i)(?<key>(?:\\\\u0022|\\\\\"|(?<!\\w))(?:UserName|Username|TargetUserName|SubjectUserName|AccountName)(?:\\\\u0022|\\\\\")?[ \\t]*[=:][ \\t]*(?<q>\\\\u0022|\\\\\"))(?<val>(?:(?!\\k<q>)[^\\r\\n<>])+)(?=\\k<q>)", RegexOptions.CultureInvariant)]
    private static partial Regex EscapedKeyValueUserRegex();

    [GeneratedRegex("(?i)(?<key>\\b(?:UserName|Username|TargetUserName|SubjectUserName|AccountName)'?[ \\t]*[=:][ \\t]*')(?<val>[^'\\r\\n<>]+)(?=')", RegexOptions.CultureInvariant)]
    private static partial Regex SingleQuotedKeyValueUserRegex();

    [GeneratedRegex("(?i)(?<key>\\b(?:UserName|Username|TargetUserName|SubjectUserName|AccountName)[ \\t]*[=:][ \\t]*)(?!')(?<val>(?:NT AUTHORITY(?:\\\\\\\\|\\\\)[^\"'\\\\\\s,;}\\]\\r\\n<>]+|(?:(?:'(?=[^\"'\\\\\\s,;}\\]\\r\\n<>])|[^\"'\\\\\\s,;}\\]\\r\\n<>])+)(?:(?:\\\\\\\\|\\\\)(?!u0022)(?:'(?=[^\"'\\\\\\s,;}\\]\\r\\n<>])|[^\"'\\\\\\s,;}\\]\\r\\n<>])+)*))", RegexOptions.CultureInvariant)]
    private static partial Regex UnquotedKeyValueUserRegex();

    [GeneratedRegex("(?i)(?<key>\\b(?:ComputerName|WorkstationName|TargetDomainName|SubjectDomainName)\"?[ \\t]*[=:][ \\t]*\")(?<val>(?:\\\\.|[^\"\\\\\\r\\n<>])+)(?=\")", RegexOptions.CultureInvariant)]
    private static partial Regex DoubleQuotedKeyValueHostRegex();

    [GeneratedRegex("(?i)(?<key>(?:\\\\u0022|\\\\\"|(?<!\\w))(?:ComputerName|WorkstationName|TargetDomainName|SubjectDomainName)(?:\\\\u0022|\\\\\")?[ \\t]*[=:][ \\t]*(?<q>\\\\u0022|\\\\\"))(?<val>(?:(?!\\k<q>)[^\\r\\n<>])+)(?=\\k<q>)", RegexOptions.CultureInvariant)]
    private static partial Regex EscapedKeyValueHostRegex();

    [GeneratedRegex("(?i)(?<key>\\b(?:ComputerName|WorkstationName|TargetDomainName|SubjectDomainName)'?[ \\t]*[=:][ \\t]*')(?<val>[^'\\r\\n<>]+)(?=')", RegexOptions.CultureInvariant)]
    private static partial Regex SingleQuotedKeyValueHostRegex();

    [GeneratedRegex("(?i)(?<key>\\b(?:ComputerName|WorkstationName|TargetDomainName|SubjectDomainName)[ \\t]*[=:][ \\t]*)(?<val>[^\"'\\\\\\s,;}\\]\\r\\n<>]+)", RegexOptions.CultureInvariant)]
    private static partial Regex UnquotedKeyValueHostRegex();

    [GeneratedRegex("<Computer>(?<host>[^<\\r\\n]+)</Computer>", RegexOptions.CultureInvariant)]
    private static partial Regex XmlComputerElementRegex();

    [GeneratedRegex("(?i)\\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,24}\\b", RegexOptions.CultureInvariant)]
    private static partial Regex EmailUpnRegex();
}
