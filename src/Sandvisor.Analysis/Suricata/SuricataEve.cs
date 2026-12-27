using System.Buffers;
using System.Text;
using System.Text.Json;

namespace Sandvisor.Analysis;

/// <summary>Read a bounded Suricata 8 offline log, requiring engine totals before acknowledging alerts.</summary>
internal static class SuricataEve
{
    private const int MaxAlerts = 4096;
    private const int MaxLineBytes = 128 * 1024;

    internal static SuricataResult Read(SuricataRequest request, ReadOnlyMemory<byte> file, CancellationToken token)
    {
        int packets = 0;
        int evaluated = 0;
        int reportedAlerts = -1;
        bool loss = false;
        List<string> alerts = [];
        var options = new JsonDocumentOptions { MaxDepth = 20, AllowDuplicateProperties = false };
        while (!file.IsEmpty)
        {
            token.ThrowIfCancellationRequested();
            int newline = file.Span.IndexOf((byte)'\n');
            int length = newline < 0 ? file.Length : newline;
            if (length is 0 or > MaxLineBytes)
            {
                throw new JsonException();
            }

            using JsonDocument row = JsonDocument.Parse(file[..length], options);
            file = newline < 0 ? default : file[(newline + 1)..];
            JsonElement root = row.RootElement;
            JsonElement type = Field(root, "event_type");
            if (type.ValueKind != JsonValueKind.String)
            {
                throw new JsonException();
            }

            if (type.ValueEquals("alert"))
            {
                if (alerts.Count >= MaxAlerts)
                {
                    loss = true;
                    continue;
                }
                alerts.Add(Minimize(root));
            }
            else if (type.ValueEquals("stats"))
            {
                JsonElement stats = Field(root, "stats");
                JsonElement decoder = Field(stats, "decoder");
                JsonElement detect = Field(stats, "detect");
                JsonElement engines = Field(detect, "engines");
                if (engines.ValueKind != JsonValueKind.Array || engines.GetArrayLength() != 1)
                {
                    throw new JsonException();
                }

                packets = Count(decoder, "pkts");
                reportedAlerts = Count(detect, "alert");
                evaluated = Count(engines[0], "rules_loaded");
                JsonElement tcp = Field(stats, "tcp");
                loss |= Count(engines[0], "rules_failed") != 0 || Count(engines[0], "rules_skipped") != 0 ||
                    Count(decoder, "invalid") != 0 || Count(detect, "alert_queue_overflow") != 0 ||
                    Count(tcp, "invalid_checksum") != 0 || Count(tcp, "reassembly_gap") != 0 ||
                    Count(tcp, "ssn_memcap_drop") != 0 || Count(tcp, "segment_memcap_drop") != 0;
            }
        }

        string reason = reportedAlerts < 0 ? "missing-stats"
            : evaluated == 0 ? "no-rules"
            : packets == 0 ? "no-packets"
            : loss || reportedAlerts != alerts.Count ? "incomplete"
            : "verified";
        bool complete = reason == "verified";
        return new SuricataResult(request.Run, request.Epoch, request.Capture.Sha256.ToLowerInvariant(),
            request.Rules.Sha256.ToLowerInvariant(),
            complete ? "complete" : "partial", reason, packets, evaluated, complete ? alerts.AsReadOnly() : []);
    }

    private static int Count(JsonElement row, string key)
    {
        JsonElement field = Field(row, key);
        return field.ValueKind == JsonValueKind.Number && field.TryGetInt32(out int count) && count >= 0
            ? count : throw new JsonException();
    }

    private static JsonElement Field(JsonElement row, string key) =>
        row.ValueKind == JsonValueKind.Object && row.TryGetProperty(key, out JsonElement field)
            ? field : throw new JsonException();

    private static string Minimize(JsonElement row)
    {
        JsonElement alert = Field(row, "alert");
        if (Count(alert, "signature_id") == 0)
        {
            throw new JsonException();
        }

        // Never retain application-layer details, payload, packet bytes or rule message text.
        var buffer = new ArrayBufferWriter<byte>();
        using var writer = new Utf8JsonWriter(buffer);
        writer.WriteStartObject();
        foreach (JsonProperty property in row.EnumerateObject())
        {
            if (property.Name is "timestamp" or "flow_id" or "pcap_cnt" or "event_type" or
                "src_ip" or "src_port" or "dest_ip" or "dest_port" or "proto" or "direction")
            {
                if (property.Value.ValueKind is not (JsonValueKind.String or JsonValueKind.Number))
                {
                    throw new JsonException();
                }
                property.WriteTo(writer);
            }
        }
        writer.WriteStartObject("alert");
        foreach (JsonProperty property in alert.EnumerateObject())
        {
            if (property.Name is "gid" or "signature_id" or "rev" or "severity")
            {
                writer.WriteNumber(property.Name, Count(alert, property.Name));
            }
        }
        writer.WriteEndObject();
        writer.WriteEndObject();
        writer.Flush();
        return Encoding.UTF8.GetString(buffer.WrittenSpan);
    }
}
