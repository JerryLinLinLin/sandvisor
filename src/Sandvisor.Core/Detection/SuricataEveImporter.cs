using System.Buffers;
using System.Globalization;
using System.Net;
using System.Text.Json;

namespace Sandvisor.Core.Detection;

/// <summary>Unverified sensor metadata. PacketIndex is zero based in the supplied capture.</summary>
public sealed record SuricataAlert(
    int PacketIndex,
    uint GeneratorId,
    uint SignatureId,
    uint Revision,
    int Severity,
    DateTimeOffset Timestamp)
{
    public int NanosecondRemainder { get; init; }
}

public sealed record SuricataEveResult(
    IReadOnlyList<SuricataAlert> Alerts,
    int Invalid,
    int Ignored,
    int Duplicates,
    int Unmatched,
    int Ambiguous,
    bool Truncated);

/// <summary>
/// Correlates offline EVE records to the packet on which the sensor reported an alert.
/// The caller must supply the matching log and capture. Agreement on packet metadata does
/// not authenticate the log, identify a process or prove which packet contains the payload.
/// </summary>
public static class SuricataEveImporter
{
    private readonly record struct PacketKey(
        DateTimeOffset Timestamp, int NanosecondRemainder, string Protocol, string SourceIp, uint SourcePort,
        string DestinationIp, uint DestinationPort);

    private sealed record Event(
        PacketKey Key, uint? PacketNumber, uint GeneratorId, uint SignatureId, uint Revision, int Severity);

    public const int MaxEveBytes = 4 * 1024 * 1024;
    private static readonly SearchValues<char> s_addressCharacters = SearchValues.Create("0123456789abcdefABCDEF:.");
    private const int MaxLineBytes = 64 * 1024;
    private const int MaxLines = 4096;
    private const int MaxAlerts = 256;
    private static readonly JsonDocumentOptions s_options = new() { AllowDuplicateProperties = false, MaxDepth = 16 };
    private static readonly string[] s_formats =
    [
        "yyyy-MM-dd'T'HH:mm:ss.FFFFFFFzzz", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'",
        "yyyy-MM-dd'T'HH:mm:sszzz", "yyyy-MM-dd'T'HH:mm:ss'Z'",
    ];

    public static SuricataEveResult Import(bool enabled, ReadOnlyMemory<byte> eveJson, NetworkCaptureResult capture)
    {
        if (!enabled)
        {
            return new([], 0, 0, 0, 0, 0, false);
        }
        // Missing packets can hide a second match even when the visible tuple and timestamp look unique.
        if (capture.IsPartial || eveJson.Length > MaxEveBytes || capture.Packets.Count > NetworkCapture.MaxPackets)
        {
            return new([], 0, 0, 0, 0, 0, true);
        }

        var packets = new Dictionary<PacketKey, int>();
        for (int i = 0; i < capture.Packets.Count; i++)
        {
            CapturedPacket packet = capture.Packets[i];
            var key = new PacketKey(packet.TimestampUtc, packet.NanosecondRemainder, packet.Protocol,
                packet.SourceIp, packet.SourcePort, packet.DestinationIp, packet.DestinationPort);
            if (!packets.TryAdd(key, i))
            {
                packets[key] = -1;
            }
        }

        var seen = new HashSet<(int PacketIndex, uint GeneratorId, uint SignatureId)>();
        var alerts = new List<SuricataAlert>();
        int invalid = 0, ignored = 0, duplicates = 0, unmatched = 0, ambiguous = 0;
        bool truncated = false;
        for (int lineNumber = 0; !eveJson.IsEmpty; lineNumber++)
        {
            if (lineNumber >= MaxLines || alerts.Count >= MaxAlerts)
            {
                truncated = true;
                break;
            }

            int end = eveJson.Span.IndexOf((byte)'\n');
            ReadOnlyMemory<byte> line = end < 0 ? eveJson : eveJson[..end];
            eveJson = end < 0 ? default : eveJson[(end + 1)..];
            if (line.Length > MaxLineBytes)
            {
                truncated = true;
                invalid++;
                continue;
            }

            if (!TryParse(line, out Event? item))
            {
                invalid++;
            }
            else if (item is null)
            {
                ignored++;
            }
            else if (!packets.TryGetValue(item.Key, out int index))
            {
                unmatched++;
            }
            else if (index < 0)
            {
                ambiguous++;
            }
            else if (item.PacketNumber is uint number && capture.Packets[index].PacketNumber != number)
            {
                unmatched++;
            }
            else if (!seen.Add((index, item.GeneratorId, item.SignatureId)))
            {
                duplicates++;
            }
            else
            {
                alerts.Add(new(index, item.GeneratorId, item.SignatureId, item.Revision, item.Severity, item.Key.Timestamp)
                {
                    NanosecondRemainder = item.Key.NanosecondRemainder,
                });
            }
        }

        return new(alerts.AsReadOnly(), invalid, ignored, duplicates, unmatched, ambiguous, truncated);
    }

    private static bool TryParse(ReadOnlyMemory<byte> line, out Event? item)
    {
        item = null;
        try
        {
            using JsonDocument document = JsonDocument.Parse(line, s_options);
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object || Text(root, "event_type") is not string type)
            {
                return false;
            }
            if (type != "alert")
            {
                return true;
            }

            if (Text(root, "proto") is not string protocol || protocol is not ("TCP" or "UDP")
                || Address(Text(root, "src_ip")) is not string source
                || Address(Text(root, "dest_ip")) is not string destination
                || Number(root, "src_port") is not uint sourcePort || sourcePort > ushort.MaxValue
                || Number(root, "dest_port") is not uint destinationPort || destinationPort > ushort.MaxValue
                || !TryTimestamp(Text(root, "timestamp"), out DateTimeOffset timestamp, out int remainder)
                || !root.TryGetProperty("alert", out JsonElement alert) || alert.ValueKind != JsonValueKind.Object
                || Number(alert, "gid") is not uint gid
                || Number(alert, "signature_id") is not uint sid
                || Number(alert, "rev", allowZero: true) is not uint revision
                || Number(alert, "severity") is not uint severity || severity > byte.MaxValue)
            {
                return false;
            }

            uint? ordinal = Number(root, "pcap_cnt");
            if (ordinal is null && root.TryGetProperty("pcap_cnt", out _))
            {
                return false;
            }

            var key = new PacketKey(timestamp, remainder, protocol, source, sourcePort, destination, destinationPort);
            item = new(key, ordinal, gid, sid, revision, (int)severity);
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
        catch (InvalidOperationException)
        {
            // JsonDocument can defer decoding invalid UTF-8 or escaped surrogate pairs until GetString.
            return false;
        }
    }

    private static string? Address(string? text)
    {
        if (text is not { Length: > 0 and <= 45 } || text.AsSpan().ContainsAnyExcept(s_addressCharacters)
            || !IPAddress.TryParse(text, out IPAddress? address))
        {
            return null;
        }

        // PCAP decoding uses IPAddress.ToString(). Accept equivalent IPv6 spellings without
        // admitting ambiguous abbreviated or octal IPv4 forms, scopes or bracketed endpoints.
        string canonical = address.ToString();
        return text.Contains(':') || canonical == text ? canonical : null;
    }

    private static bool TryTimestamp(string? text, out DateTimeOffset timestamp, out int remainder)
    {
        timestamp = default;
        remainder = 0;
        if (text is not { Length: >= 20 and <= 35 })
        {
            return false;
        }

        // The seven digits after the decimal point fit DateTimeOffset. Keep the two
        // remaining nanosecond digits in the key so adjacent packets never round together.
        const int FractionStart = 20;
        const int TickEnd = FractionStart + 7;
        if (text[FractionStart - 1] == '.')
        {
            int end = FractionStart;
            while (end < text.Length && char.IsAsciiDigit(text[end]))
            {
                end++;
            }
            if (end == FractionStart || end > TickEnd + 2)
            {
                return false;
            }
            if (end > TickEnd)
            {
                remainder = (text[TickEnd] - '0') * 10 + (end == TickEnd + 2 ? text[TickEnd + 1] - '0' : 0);
                text = text.Remove(TickEnd, end - TickEnd);
            }
        }

        return DateTimeOffset.TryParseExact(text, s_formats, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out timestamp);
    }

    private static string? Text(JsonElement element, string name) =>
        element.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String
            ? value.GetString() : null;

    private static uint? Number(JsonElement element, string name, bool allowZero = false) =>
        element.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.Number
            && value.TryGetUInt32(out uint number) && (allowZero || number > 0) ? number : null;
}
