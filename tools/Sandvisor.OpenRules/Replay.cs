using System.Text;
using System.Text.Json;
using Sandvisor.Matcher.OpenRules;

namespace Sandvisor.OpenRules;

internal static class Replay
{
    private const int MaxLines = 32_768;
    private const int MaxLineBytes = 64 * 1024;
    private const int MaxOutputChars = 8 * 1024 * 1024;
    private static readonly JsonDocumentOptions s_options = new() { MaxDepth = 4, AllowDuplicateProperties = false };

    internal static async Task<int> RunAsync(OpenRuleSet[] packs, ReadOnlyMemory<byte> input)
    {
        if (input.Span.StartsWith(Encoding.UTF8.Preamble))
        {
            input = input[Encoding.UTF8.Preamble.Length..];
        }
        OpenRuleSession[] sessions = Array.ConvertAll(packs, static pack => pack.CreateSession());
        int lines = 0;
        int hits = 0;
        int gaps = 0;
        int sequenceGaps = 0;
        long cursor = 0;
        int firstPartialLine = 0;
        int remaining = 32_000_000;
        var output = new StringBuilder();
        while (!input.IsEmpty)
        {
            int end = input.Span.IndexOf((byte)'\n');
            var row = end < 0 ? input : input[..end];
            input = end < 0 ? ReadOnlyMemory<byte>.Empty : input[(end + 1)..];
            lines++;
            if (lines > MaxLines || row.Length > MaxLineBytes)
            {
                throw new InvalidDataException("Replay accepts at most 32768 lines of up to 64 KiB each.");
            }

            OpenEvent? item;
            try
            {
                item = Parse(row);
            }
            catch (Exception ex) when (ex is JsonException or InvalidOperationException or FormatException)
            {
                throw new InvalidDataException(FormattableString.Invariant(
                    $"Expected one normalized event or gap on line {lines}."), ex);
            }
            // Zero is reserved for repeatable process snapshots. A missing operation
            // invalidates earlier leads, but the current row can still produce a hit.
            // Signals have their own monotonically increasing IDs. They cannot fill a missing operation.
            bool discontinuity = item is { Sequence: > 0, Event: not "api.signal" } && item.Sequence - 1 != cursor;
            if (item is null)
            {
                gaps++;
            }
            else if (item is { Sequence: > 0, Event: not "api.signal" })
            {
                if (discontinuity)
                {
                    sequenceGaps++;
                }
                cursor = Math.Max(cursor, item.Sequence);
            }
            for (int i = 0; i < sessions.Length; i++)
            {
                OpenRuleSession session = sessions[i];
                if (item is null || discontinuity)
                {
                    session.Gap();
                }
                if (item is not null)
                {
                    remaining -= packs[i].EvaluationCost(item.Event);
                    var matches = session.Observe(item);
                    if ((remaining -= session.LastSearchSteps) < 0)
                    {
                        throw new InvalidDataException("Replay work limit exceeded. Replay a shorter capture.");
                    }
                    foreach (OpenHit hit in matches)
                    {
                        string json = sessions.Length == 1
                            ? JsonSerializer.Serialize(hit, ReplayJson.Default.OpenHit)
                            : JsonSerializer.Serialize(new ReplayMatch(i + 1, hit), ReplayJson.Default.ReplayMatch);
                        if (json.Length >= MaxOutputChars - output.Length)
                        {
                            throw new InvalidDataException("Hit report exceeds 8 MiB. Replay a shorter capture.");
                        }
                        output.Append(json).Append('\n');
                        hits++;
                    }
                }
                if (session.Partial && firstPartialLine == 0)
                {
                    firstPartialLine = lines;
                }
            }
        }
        if (lines == 0)
        {
            throw new InvalidDataException("The event file is empty.");
        }
        // A malformed final record must not silently publish just the prefix.
        await Console.Out.WriteAsync(output.ToString()).ConfigureAwait(false);
        Console.Error.WriteLine(FormattableString.Invariant(
            $"Event rows: {lines - gaps}, explicit gaps: {gaps}, sequence gaps: {sequenceGaps}, hits: {hits}."));
        if (firstPartialLine != 0)
        {
            Console.Error.WriteLine(FormattableString.Invariant($"Partial coverage from line {firstPartialLine}."));
            return 3;
        }
        return 0;
    }

    private static OpenEvent? Parse(ReadOnlyMemory<byte> row)
    {
        using var document = JsonDocument.Parse(row, s_options);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
        {
            throw new JsonException();
        }
        if (root.TryGetProperty("gap", out var gap))
        {
            if (gap.ValueKind != JsonValueKind.True || root.GetPropertyCount() != 1)
            {
                throw new JsonException();
            }
            return null;
        }
        // An offset-free timestamp would otherwise depend on the local time zone.
        if (!root.TryGetProperty("timestampUtc", out var time) || time.GetString() is not { } stamp
            || !(stamp.EndsWith('Z') || stamp.EndsWith("+00:00", StringComparison.Ordinal)))
        {
            throw new JsonException();
        }
        return root.Deserialize(ReplayJson.Default.OpenEvent) ?? throw new JsonException();
    }
}
