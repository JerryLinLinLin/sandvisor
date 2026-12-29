using System.Buffers;
using Sandvisor.Core.Models;

namespace Sandvisor.Service.Detection;

internal sealed partial class DecisionEvidence
{
    private sealed class FilePairs
    {
        public Dictionary<int, int> Files { get; } = [];
        public Dictionary<int, int> Apis { get; } = [];
    }

    private readonly record struct FileKey(int Pid, ulong Start, string Action, string Path, string? OldPath = null);
    private readonly record struct Candidate(int ApiIndex, int FileIndex = -1);

    private static readonly SearchValues<char> s_hexDigits = SearchValues.Create("0123456789ABCDEF");
    private static readonly SearchValues<char> s_invalidPathChars = SearchValues.Create("<>:/\"|?*");

    // The two streams have unrelated arrival order and no shared operation ID. Annotate
    // one-to-one candidates on a complete page only. Never subtract from either stream.
    private FilePairs? FindFilePairs(IReadOnlyList<TelemetryFileEvent> files, IReadOnlyList<TelemetryApiEvent> apis)
    {
        const long MaxDelayTicks = 50 * TimeSpan.TicksPerMillisecond;
        if (files.Count == 0 || apis.Count == 0)
        {
            return null;
        }

        var candidates = new Dictionary<FileKey, Candidate?>();
        for (int i = 0; i < apis.Count; i++)
        {
            if (HookFileKey(apis[i]) is not { } key)
            {
                continue;
            }

            if (!candidates.TryAdd(key, new Candidate(i)))
            {
                candidates[key] = null;
            }
            else if (candidates.Count > MaxPaths)
            {
                return null;
            }
        }

        if (candidates.Count == 0)
        {
            return null;
        }

        for (int i = 0; i < files.Count; i++)
        {
            TelemetryFileEvent file = files[i];
            if (file.Source != TelemetrySource.LiveKernel || file.Action is not ("Created" or "Deleted" or "Renamed")
                || AbsolutePath(file.Path) is not { } path)
            {
                continue;
            }

            string? old = file.Action == "Renamed" ? AbsolutePath(file.OldPath) : null;
            var key = new FileKey(file.ProcessId, file.ProcessStartKey, file.Action, path, old);
            if (candidates.TryGetValue(key, out Candidate? entry) && entry is { } candidate)
            {
                candidates[key] = candidate.FileIndex < 0 ? candidate with { FileIndex = i } : null;
            }
        }

        FilePairs? pairs = null;
        foreach (Candidate? entry in candidates.Values)
        {
            if (entry is not { FileIndex: >= 0 } candidate)
            {
                continue;
            }

            TelemetryFileEvent file = files[candidate.FileIndex];
            TelemetryApiEvent api = apis[candidate.ApiIndex];
            // These wrappers publish after returning from the operation. A small time
            // window rejects stale matches even for the same process and exact target.
            long delay = api.TimestampUtc.UtcTicks - file.TimestampUtc.UtcTicks;
            if (file.Sequence <= 0 || file.Sequence == api.Sequence || delay is < 0 or > MaxDelayTicks
                || !_lifetimes.IsCompatible(api.ProcessId, api.ProcessStartKey, api.TimestampUtc)
                || Actor(file.ProcessId, file.ProcessStartKey, file.TimestampUtc) == 0)
            {
                continue;
            }

            pairs ??= new FilePairs();
            int id = pairs.Files.Count + 1;
            pairs.Files.Add(candidate.FileIndex, id);
            pairs.Apis.Add(candidate.ApiIndex, id);
        }

        return pairs;
    }

    private static FileKey? HookFileKey(TelemetryApiEvent api)
    {
        // HookRingConsumer joins legacy arguments with ", " and formats NtCreateFile
        // TLV fields by slot. Reject ambiguous joins, truncation and recovered pointers.
        const uint TlvPayload = 0x0400;
        if (api.Category != "File" || api.Sequence <= 0
            || !HookProcessLifetimes.IsKnown(api.ProcessId, api.ProcessStartKey)
            || api.ArgumentsSummary is not { Length: > 0 and <= MaxPathChars } summary
            || HookApiObservation.Decode(api) is not { Outcome: "ok" } observation)
        {
            return null;
        }

        switch (observation.Symbol, api.Flags)
        {
            case ("NtCreateFile", TlvPayload):
                string[] fields = summary.Split(", ", StringSplitOptions.None);
                if (fields.Length is 4 or 5 && fields[0].StartsWith("path=", StringComparison.Ordinal)
                    && HasMask(fields[1], "access=") && HasMask(fields[2], "share=")
                    && fields[3] == "disposition=FILE_CREATE"
                    && (fields.Length == 4 || HasMask(fields[4], "attrs="))
                    && AbsolutePath(fields[0][5..]) is { } created)
                {
                    return new(api.ProcessId, api.ProcessStartKey, "Created", created);
                }

                break;
            case ("NtDeleteFile", 0):
            case ("DeleteFileW", 0):
                if (AbsolutePath(summary) is { } deleted)
                {
                    return new(api.ProcessId, api.ProcessStartKey, "Deleted", deleted);
                }

                break;
            case ("MoveFileWithProgressW", 0):
                if (summary.Split(", ", StringSplitOptions.None) is [string source, string destination]
                    && AbsolutePath(source) is { } old && AbsolutePath(destination) is { } moved && old != moved)
                {
                    return new(api.ProcessId, api.ProcessStartKey, "Renamed", moved, old);
                }

                break;
        }

        return null;
    }

    // The formatter emits masks as uppercase symbols, zero or a hex remainder.
    // We use only the disposition, but require the other slots to be intact.
    private static bool HasMask(string field, string prefix)
    {
        if (field.Length <= prefix.Length || !field.StartsWith(prefix, StringComparison.Ordinal))
        {
            return false;
        }

        ReadOnlySpan<char> value = field.AsSpan(prefix.Length);
        foreach (Range range in value.Split('|'))
        {
            ReadOnlySpan<char> part = value[range];
            if (part.IsEmpty)
            {
                return false;
            }

            if (part is "0")
            {
                return value.Length == 1;
            }

            if (part.StartsWith("0x", StringComparison.Ordinal))
            {
                return range.End.Value == value.Length && part.Length is >= 3 and <= 10
                    && part[2..].IndexOfAnyExcept(s_hexDigits) < 0;
            }

            foreach (char symbol in part)
            {
                if (!char.IsAsciiLetterUpper(symbol) && symbol != '_')
                {
                    return false;
                }
            }
        }

        return true;
    }

    // Legacy hook summaries join argument strings with ", ". A kernel path is one
    // field and can legitimately contain the same two characters.
    private static string? AbsolutePath(string? path) =>
        path?.Contains(", ", StringComparison.Ordinal) == true ? null : ValidatedDrivePath(path, 180)?.ToUpperInvariant();

    private static string? ValidatedDrivePath(string? path, int maxChars)
    {
        if (path is not { Length: > 3 } || path.Length > maxChars
            || path.Contains('\uFFFD', StringComparison.Ordinal) || path.Any(char.IsControl))
        {
            return null;
        }

        if (path.StartsWith(@"\??\", StringComparison.Ordinal) || path.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            path = path[4..];
        }

        if (path.Length <= 3 || !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\'
            || path.AsSpan(3).IndexOfAny(s_invalidPathChars) >= 0)
        {
            return null;
        }

        ReadOnlySpan<char> suffix = path.AsSpan(3);
        foreach (Range range in suffix.Split('\\'))
        {
            ReadOnlySpan<char> segment = suffix[range];
            if (segment.IsEmpty || segment[^1] is '.' or ' ')
            {
                return null;
            }
        }

        return path;
    }
}
