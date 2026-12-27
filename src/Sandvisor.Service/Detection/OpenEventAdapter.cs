using System.Globalization;
using Sandvisor.Core.Models;
using Sandvisor.Matcher.OpenRules;

namespace Sandvisor.Service.Detection;

/// <summary>
/// Projects one bounded telemetry batch. Process context can recur on later pages and is
/// deduplicated by the session.
/// </summary>
internal static class OpenEventAdapter
{
    // These rows advance the same guest cursor. They must never masquerade as file/registry evidence.
    internal const string ApiCursor = "api.cursor";
    internal const string OtherCursor = "telemetry.cursor";

    internal static IReadOnlyList<OpenEvent> Project(GuestTelemetryBatch batch, out bool partial,
        out bool unresolvedStart)
    {
        partial = false;
        unresolvedStart = false;
        if (batch is not { Processes: not null, Files: not null, Registry: not null, Network: not null }
            || batch.LastSequence < 0)
        {
            partial = true;
            return [];
        }

        var events = new List<OpenEvent>();
        var actors = new Dictionary<ulong, TelemetryProcessRecord>();
        foreach (TelemetryProcessRecord process in batch.Processes)
        {
            // The job can report a child before its kernel start, just like a root.
            // It has no generation yet. Never make a PID-only node or disrupt
            // unrelated joins when this snapshot recurs on later pages.
            if (process is { Source: TelemetrySource.LiveKernel, ProcessId: > 0, ProcessStartKey: 0 })
            {
                unresolvedStart |= !process.IsTrackedRoot;
                continue;
            }
            if (process is not { Source: TelemetrySource.LiveKernel, ProcessId: > 0, ProcessStartKey: > 0 and <= long.MaxValue }
                || process.StartedAtUtc == default || process.ExitedAtUtc < process.StartedAtUtc
                || !actors.TryAdd(process.ProcessStartKey, process))
            {
                partial = true;
                continue;
            }

            var fields = new Dictionary<string, string>(StringComparer.Ordinal);
            Add(fields, "process", process.ImageName, ref partial);
            Add(fields, "imagePath", process.ImagePath, ref partial);
            Add(fields, "commandLine", process.CommandLine, ref partial);
            Add(fields, "creationMethod", process.CreationMethod, ref partial);
            events.Add(new OpenEvent("process.start", 0, process.StartedAtUtc.ToUniversalTime(),
                process.ProcessId, process.ProcessStartKey, fields)
            {
                ParentProcessId = process.ParentProcessId,
                ParentProcessStartKey = process.ParentProcessStartKey,
                ProcessExitTicks = process.ExitedAtUtc?.UtcTicks,
            });
        }

        // Keep operation sequence numbers exactly as persisted. A duplicate across
        // tables is ambiguous, so admit neither record for that sequence.
        var sequences = new HashSet<long>();
        HashSet<long>? duplicates = null;
        foreach (TelemetryFileEvent file in batch.Files)
        {
            if (file is { Source: TelemetrySource.UserApiHook, Action: "MemoryCapture" })
            {
                // A capture artifact belongs to the sensor, not the observed program's file activity.
                Operation(OtherCursor, file.Sequence, file.TimestampUtc, file.ProcessId,
                    file.ProcessStartKey, null, ref partial);
                continue;
            }
            if (file is null || file.Source != TelemetrySource.LiveKernel || string.IsNullOrWhiteSpace(file.Path))
            {
                Reject(file?.Sequence, ref partial);
                continue;
            }
            // These are observations, not proof of completion or bytes transferred.
            string? name = file.Action switch
            {
                TelemetryFileEvent.ReadRequestAction => "file.read",
                "Modified" => "file.write",
                "Created" => "file.create",
                "Deleted" => "file.delete",
                "Renamed" => "file.rename",
                _ => null,
            };
            Dictionary<string, string>? fields = Operation(name, file.Sequence, file.TimestampUtc,
                file.ProcessId, file.ProcessStartKey, file.ProcessName, ref partial);
            if (fields is not null)
            {
                Add(fields, "path", file.Path, ref partial);
                // A default zero is also used for unmeasured sizes.
                if (file.SizeBytes > 0)
                {
                    fields.Add("sizeBytes", file.SizeBytes.ToString(CultureInfo.InvariantCulture));
                }
                Add(fields, "sha256", file.Sha256, ref partial);
                if (name == "file.rename")
                {
                    Add(fields, "oldPath", file.OldPath, ref partial);
                }
            }
        }

        foreach (TelemetryRegistryEvent entry in batch.Registry)
        {
            if (entry is null || entry.Source != TelemetrySource.LiveKernel || string.IsNullOrWhiteSpace(entry.KeyPath))
            {
                Reject(entry?.Sequence, ref partial);
                continue;
            }
            // IsPersistence describes the location, not the operation.
            string? name = entry.Action switch
            {
                "SetValue" => "registry.set",
                "DeleteValue" => "registry.delete",
                "CreateKey" => "registry.createKey",
                "DeleteKey" => "registry.deleteKey",
                _ => null,
            };
            Dictionary<string, string>? fields = Operation(name, entry.Sequence, entry.TimestampUtc,
                entry.ProcessId, entry.ProcessStartKey, entry.ProcessName, ref partial);
            if (fields is not null)
            {
                Add(fields, "key", entry.KeyPath, ref partial);
                if (name is "registry.set" or "registry.delete")
                {
                    Add(fields, "value", entry.ValueName, ref partial);
                }
                if (name == "registry.set")
                {
                    // Display preview only. Never synthesize data from predicate hashes or flags.
                    Add(fields, "data", entry.ValueData, ref partial);
                }
            }
        }

        foreach (TelemetryNetworkEvent socket in batch.Network)
        {
            if (socket is null || socket.Source is not (TelemetrySource.LiveKernel or TelemetrySource.HostNetwork)
                || string.IsNullOrWhiteSpace(socket.Protocol) || string.IsNullOrWhiteSpace(socket.RemoteEndpoint))
            {
                Reject(socket?.Sequence, ref partial);
                continue;
            }
            Dictionary<string, string>? fields = Operation("network.observe", socket.Sequence, socket.TimestampUtc,
                socket.ProcessId, socket.ProcessStartKey, socket.ProcessName, ref partial);
            if (fields is not null)
            {
                Add(fields, "protocol", socket.Protocol, ref partial);
                Add(fields, "endpoint", socket.RemoteEndpoint, ref partial);
                Add(fields, "domain", socket.DomainName, ref partial);
                if (socket.IsBlocked)
                {
                    fields.Add("blocked", "true");
                }
                if (socket.BytesSent > 0)
                {
                    fields.Add("bytesSent", socket.BytesSent.ToString(CultureInfo.InvariantCulture));
                }
                if (socket.RemotePort > 0)
                {
                    fields.Add("port", socket.RemotePort.ToString(CultureInfo.InvariantCulture));
                }
            }
        }

        if (batch.ApiEvents is not null)
        {
            foreach (TelemetryApiEvent api in batch.ApiEvents)
            {
                if (api is { Source: TelemetrySource.LiveKernel, ApiId: 0, ApiName: "DotNetModuleLoad" }
                    or { Source: TelemetrySource.UserApiHook, ApiName: "MemoryPayloadCapture", ModuleName: "Sandvisor.Hook" })
                {
                    // Runtime ETW and synthetic capture receipts share the operation sequence.
                    Operation(OtherCursor, api.Sequence, api.TimestampUtc, api.ProcessId,
                        api.ProcessStartKey, null, ref partial);
                    continue;
                }
                if (api is not { Source: TelemetrySource.UserApiHook, ProcessId: > 0, ApiId: > 0 }
                    || api.TimestampUtc == default)
                {
                    Reject(api?.Sequence, ref partial);
                    continue;
                }
                Operation(ApiCursor, api.Sequence, api.TimestampUtc, api.ProcessId,
                    api.ProcessStartKey, null, ref partial);
            }
        }

        if (duplicates is not null)
        {
            events.RemoveAll(item => duplicates.Contains(item.Sequence));
        }
        events.Sort(static (left, right) =>
        {
            int order = left.Sequence.CompareTo(right.Sequence);
            if (order == 0)
            {
                order = left.TimestampUtc.CompareTo(right.TimestampUtc);
            }
            return order != 0 ? order : left.ProcessStartKey.CompareTo(right.ProcessStartKey);
        });

        // Starts have no operation sequence. Merge them by time into the durable
        // operation order. A child launch can follow a write within the same page.
        int firstOperation = events.FindIndex(static item => item.Sequence > 0);
        if (firstOperation <= 0 || events[firstOperation - 1].TimestampUtc <= events[firstOperation].TimestampUtc)
        {
            return events;
        }
        var ordered = new List<OpenEvent>(events.Count);
        int start = 0;
        for (int i = firstOperation; i < events.Count; i++)
        {
            while (start < firstOperation && events[start].TimestampUtc <= events[i].TimestampUtc)
            {
                ordered.Add(events[start++]);
            }
            ordered.Add(events[i]);
        }
        while (start < firstOperation)
        {
            ordered.Add(events[start++]);
        }
        return ordered;

        // Rejected rows may still occupy a durable sequence in the DB. Reserve their
        // slot so a later valid-looking row cannot cite the wrong record (and vice versa).
        void Reject(long? sequence, ref bool incomplete)
        {
            incomplete = true;
            if (sequence is > 0 && sequence <= batch.LastSequence && !sequences.Add(sequence.Value))
            {
                (duplicates ??= []).Add(sequence.Value);
            }
        }

        Dictionary<string, string>? Operation(string? name, long sequence, DateTimeOffset time,
            int pid, ulong key, string? processName, ref bool incomplete)
        {
            if (sequence <= 0 || sequence > batch.LastSequence || !sequences.Add(sequence))
            {
                incomplete = true;
                if (sequence > 0 && sequence <= batch.LastSequence)
                {
                    (duplicates ??= []).Add(sequence);
                }
                return null;
            }
            if (name is null || time == default || pid < 0 || key > long.MaxValue || pid == 0 && key != 0)
            {
                incomplete = true;
                return null;
            }

            if (actors.TryGetValue(key, out TelemetryProcessRecord? actor))
            {
                if (actor.ProcessId != pid || time < actor.StartedAtUtc || time > actor.ExitedAtUtc)
                {
                    incomplete = true;
                    return null;
                }
                processName = string.IsNullOrWhiteSpace(actor.ImageName) ? processName : actor.ImageName;
            }
            var fields = new Dictionary<string, string>(StringComparer.Ordinal);
            Add(fields, "process", processName, ref incomplete);
            events.Add(new OpenEvent(name, sequence, time.ToUniversalTime(), pid, key, fields));
            return fields;
        }
    }

    private static void Add(Dictionary<string, string> fields, string name, string? value, ref bool partial)
    {
        if (value is { Length: > 32_768 } || value?.Contains('\0') == true)
        {
            partial = true;
        }
        else if (!string.IsNullOrWhiteSpace(value))
        {
            fields.Add(name, value);
        }
    }
}
