using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Sandvisor.Analysis;

/// <summary>Bounds applied when reading offline Suricata EVE JSONL logs.</summary>
public sealed record SuricataEveParseOptions(
    int MaxBytes = SuricataEveParseOptions.DefaultMaxBytes,
    int MaxLines = SuricataEveParseOptions.DefaultMaxLines,
    int MaxLineBytes = SuricataEveParseOptions.DefaultMaxLineBytes,
    int MaxAlerts = SuricataEveParseOptions.DefaultMaxAlerts,
    int MaxJsonDepth = SuricataEveParseOptions.DefaultMaxJsonDepth)
{
    public const int DefaultMaxBytes = 16 * 1024 * 1024;
    public const int DefaultMaxLines = 50_000;
    public const int DefaultMaxLineBytes = 64 * 1024;
    public const int DefaultMaxAlerts = 4_096;
    public const int DefaultMaxJsonDepth = 16;

    public static SuricataEveParseOptions Default { get; } = new();
}

/// <summary>Outcome of bounded offline Suricata EVE JSONL parsing.</summary>
public sealed record SuricataEveParseResult(
    bool IsValid,
    bool Truncated,
    int LinesRead,
    int AlertLinesParsed,
    int IgnoredEventLines,
    string? FailureReason,
    IReadOnlyList<SuricataAlertRecord> Alerts,
    IReadOnlyList<string> Diagnostics);

/// <summary>Bounded, AOT-safe offline parser for Suricata EVE JSONL alert records, including minimized alerts without signature text.</summary>
public static class SuricataEveParser
{
    private const int ReadChunkSize = 8_192;

    private static readonly UTF8Encoding s_strictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static SuricataEveParseResult Parse(
        ReadOnlySpan<byte> utf8Bytes,
        SuricataEveParseOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        SuricataEveParseOptions effective = ValidateOptions(options ?? SuricataEveParseOptions.Default);
        using MemoryStream stream = new(utf8Bytes.ToArray(), writable: false);
        return Parse(stream, effective, cancellationToken);
    }

    public static SuricataEveParseResult Parse(
        Stream utf8Stream,
        SuricataEveParseOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(utf8Stream);
        SuricataEveParseOptions effective = ValidateOptions(options ?? SuricataEveParseOptions.Default);

        List<SuricataAlertRecord> alerts = [];
        List<string> diagnostics = [];
        List<byte> lineBuffer = new(Math.Min(effective.MaxLineBytes, 1_024));
        byte[] chunk = new byte[ReadChunkSize];
        JsonDocumentOptions docOptions = new()
        {
            AllowTrailingCommas = false,
            AllowDuplicateProperties = false,
            CommentHandling = JsonCommentHandling.Disallow,
            MaxDepth = effective.MaxJsonDepth,
        };

        long totalBytes = 0;
        int linesRead = 0;
        int ignoredEvents = 0;
        bool firstChunk = true;

        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int read = utf8Stream.Read(chunk, 0, chunk.Length);
            if (read == 0)
            {
                break;
            }

            int startIndex = 0;
            if (firstChunk)
            {
                firstChunk = false;
                if (read >= 3 && chunk[0] == 0xEF && chunk[1] == 0xBB && chunk[2] == 0xBF)
                {
                    startIndex = 3;
                }
            }

            totalBytes += read;
            if (totalBytes > effective.MaxBytes)
            {
                return Fail("eve_size_limit_exceeded", truncated: true, linesRead, alerts.Count, ignoredEvents, diagnostics);
            }

            for (int i = startIndex; i < read; i++)
            {
                byte current = chunk[i];
                if (current == 0)
                {
                    return Fail("eve_nul_byte_rejected", truncated: false, linesRead, alerts.Count, ignoredEvents, diagnostics);
                }

                if (current == (byte)'\n')
                {
                    if (!ProcessLine(lineBuffer, effective, docOptions, ref linesRead, ref ignoredEvents, alerts, diagnostics, out SuricataEveParseResult? failure))
                    {
                        return failure!;
                    }

                    lineBuffer.Clear();
                    continue;
                }

                if (lineBuffer.Count >= effective.MaxLineBytes)
                {
                    return Fail("eve_line_limit_exceeded", truncated: true, linesRead, alerts.Count, ignoredEvents, diagnostics);
                }

                lineBuffer.Add(current);
            }
        }

        if (lineBuffer.Count > 0
            && !ProcessLine(lineBuffer, effective, docOptions, ref linesRead, ref ignoredEvents, alerts, diagnostics, out SuricataEveParseResult? tailFailure))
        {
            return tailFailure!;
        }

        return new SuricataEveParseResult(
            IsValid: true,
            Truncated: false,
            LinesRead: linesRead,
            AlertLinesParsed: alerts.Count,
            IgnoredEventLines: ignoredEvents,
            FailureReason: null,
            Alerts: alerts,
            Diagnostics: diagnostics);
    }

    private static SuricataEveParseOptions ValidateOptions(SuricataEveParseOptions options)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.MaxBytes, 0);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.MaxLines, 0);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.MaxLineBytes, 0);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.MaxAlerts, 0);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.MaxJsonDepth, 0);
        return options;
    }

    private static bool ProcessLine(
        List<byte> lineBuffer,
        SuricataEveParseOptions options,
        JsonDocumentOptions docOptions,
        ref int linesRead,
        ref int ignoredEvents,
        List<SuricataAlertRecord> alerts,
        List<string> diagnostics,
        out SuricataEveParseResult? failure)
    {
        failure = null;
        int length = lineBuffer.Count;
        if (length > 0 && lineBuffer[length - 1] == (byte)'\r')
        {
            length--;
        }

        if (length == 0)
        {
            return true;
        }

        linesRead++;
        if (linesRead > options.MaxLines)
        {
            failure = Fail("eve_line_count_exceeded", truncated: true, linesRead - 1, alerts.Count, ignoredEvents, diagnostics);
            return false;
        }

        byte[] rawLine = lineBuffer.GetRange(0, length).ToArray();
        try
        {
            _ = s_strictUtf8.GetCharCount(rawLine);
        }
        catch (DecoderFallbackException)
        {
            failure = Fail("eve_invalid_utf8", truncated: false, linesRead, alerts.Count, ignoredEvents, diagnostics);
            return false;
        }

        if (!TryParseSingleObject(rawLine, docOptions, out bool isAlert, out SuricataAlertRecord? record, out string? error))
        {
            failure = Fail(error ?? "eve_malformed_json", truncated: false, linesRead, alerts.Count, ignoredEvents, diagnostics);
            return false;
        }

        if (!isAlert)
        {
            ignoredEvents++;
            return true;
        }

        if (alerts.Count >= options.MaxAlerts)
        {
            failure = Fail("eve_alert_limit_exceeded", truncated: true, linesRead, alerts.Count, ignoredEvents, diagnostics);
            return false;
        }

        alerts.Add(record!);
        return true;
    }

    private static bool TryParseSingleObject(
        ReadOnlyMemory<byte> utf8Line,
        JsonDocumentOptions docOptions,
        out bool isAlert,
        out SuricataAlertRecord? record,
        out string? error)
    {
        isAlert = false;
        record = null;
        error = null;

        try
        {
            using JsonDocument document = JsonDocument.Parse(utf8Line, docOptions);
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                error = "eve_line_not_object";
                return false;
            }

            if (!root.TryGetProperty("event_type", out JsonElement eventTypeProp)
                || eventTypeProp.ValueKind != JsonValueKind.String)
            {
                error = "eve_missing_event_type";
                return false;
            }

            string? eventType = eventTypeProp.GetString();
            if (string.IsNullOrEmpty(eventType))
            {
                error = "eve_missing_event_type";
                return false;
            }

            if (!string.Equals(eventType, "alert", StringComparison.Ordinal))
            {
                return true;
            }

            isAlert = true;
            return TryExtractAlert(root, out record, out error);
        }
        catch (JsonException)
        {
            error = "eve_malformed_json";
            return false;
        }
    }

    private static bool TryExtractAlert(
        JsonElement root,
        out SuricataAlertRecord? record,
        out string? error)
    {
        record = null;
        error = null;

        long? timestampUs = null;
        if (root.TryGetProperty("timestamp", out JsonElement tsProp) && tsProp.ValueKind != JsonValueKind.Null)
        {
            if (tsProp.ValueKind != JsonValueKind.String
                || !TryParseEveTimestampUs(tsProp.GetString(), out long parsedTs))
            {
                error = "eve_invalid_timestamp";
                return false;
            }

            timestampUs = parsedTs;
        }

        if (!TryGetRequiredString(root, "proto", out string? rawProto)
            || !NetworkValidation.IsSafeToken(rawProto, 32))
        {
            error = "eve_invalid_protocol";
            return false;
        }

        if (!TryGetRequiredString(root, "src_ip", out string? rawSrcIp)
            || !TryGetRequiredInt(root, "src_port", out int srcPort)
            || !TryGetRequiredString(root, "dest_ip", out string? rawDestIp)
            || !TryGetRequiredInt(root, "dest_port", out int destPort)
            || !CanonicalEndpointPair.TryCreate(rawSrcIp, srcPort, rawDestIp, destPort, out _, out DirectedEndpoints directed))
        {
            error = "eve_invalid_endpoints";
            return false;
        }

        if (!root.TryGetProperty("alert", out JsonElement alertObj) || alertObj.ValueKind != JsonValueKind.Object)
        {
            error = "eve_missing_alert_object";
            return false;
        }

        if (!TryGetRequiredInt(alertObj, "gid", out int gid) || gid < 0
            || !TryGetRequiredInt(alertObj, "signature_id", out int sid) || sid < 1
            || !TryGetRequiredInt(alertObj, "rev", out int rev) || rev < 0)
        {
            error = "eve_invalid_alert_identity";
            return false;
        }

        int severity = 0;
        if (alertObj.TryGetProperty("severity", out JsonElement sevProp))
        {
            if (sevProp.ValueKind != JsonValueKind.Number
                || !sevProp.TryGetInt32(out int parsedSeverity)
                || parsedSeverity < 0
                || parsedSeverity > 10)
            {
                error = "eve_invalid_severity";
                return false;
            }

            severity = parsedSeverity;
        }

        string alertId = NetworkValidation.FormatSuricataAlertId(gid, sid, rev);
        string? rawSignature = alertObj.TryGetProperty("signature", out JsonElement sigProp) && sigProp.ValueKind == JsonValueKind.String
            ? sigProp.GetString()
            : null;
        string title = NetworkValidation.SanitizeDisplayText(rawSignature, NetworkValidation.MaxTitleLength, alertId);

        string? category = null;
        if (alertObj.TryGetProperty("category", out JsonElement catProp) && catProp.ValueKind == JsonValueKind.String)
        {
            string? rawCategory = catProp.GetString();
            if (!string.IsNullOrWhiteSpace(rawCategory))
            {
                category = NetworkValidation.SanitizeDisplayText(rawCategory, NetworkValidation.MaxCategoryLength, string.Empty);
                if (category.Length == 0)
                {
                    category = null;
                }
            }
        }

        record = new SuricataAlertRecord(
            AlertId: alertId,
            Gid: gid,
            SignatureId: sid,
            Revision: rev,
            Title: title,
            Category: category,
            Severity: severity,
            Protocol: rawProto!.ToUpperInvariant(),
            SourceAddress: directed.Local.Address,
            SourcePort: directed.Local.Port,
            DestinationAddress: directed.Remote.Address,
            DestinationPort: directed.Remote.Port,
            TimestampUs: timestampUs);
        return true;
    }

    private static bool TryGetRequiredString(JsonElement obj, string name, out string? value)
    {
        value = null;
        if (!obj.TryGetProperty(name, out JsonElement prop) || prop.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        value = prop.GetString();
        return !string.IsNullOrEmpty(value);
    }

    private static bool TryGetRequiredInt(JsonElement obj, string name, out int value)
    {
        value = 0;
        return obj.TryGetProperty(name, out JsonElement prop)
            && prop.ValueKind == JsonValueKind.Number
            && prop.TryGetInt32(out value);
    }

    private static bool TryParseEveTimestampUs(string? raw, out long timestampUs)
    {
        timestampUs = 0;
        if (string.IsNullOrEmpty(raw)
            || raw.Length > 64
            || char.IsWhiteSpace(raw[0])
            || char.IsWhiteSpace(raw[^1]))
        {
            return false;
        }

        if (!DateTimeOffset.TryParse(
            raw,
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
            out DateTimeOffset parsed))
        {
            return false;
        }

        long deltaTicks = parsed.UtcTicks - DateTime.UnixEpoch.Ticks;
        if (deltaTicks < 0)
        {
            return false;
        }

        timestampUs = deltaTicks / TimeSpan.TicksPerMicrosecond;
        return true;
    }

    private static SuricataEveParseResult Fail(
        string reason,
        bool truncated,
        int linesRead,
        int alertCount,
        int ignoredEvents,
        List<string> diagnostics)
    {
        diagnostics.Add(reason);
        return new SuricataEveParseResult(
            IsValid: false,
            Truncated: truncated,
            LinesRead: linesRead,
            AlertLinesParsed: alertCount,
            IgnoredEventLines: ignoredEvents,
            FailureReason: reason,
            Alerts: [],
            Diagnostics: diagnostics);
    }
}
