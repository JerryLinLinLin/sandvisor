using Sandvisor.Core.Models;
using Sandvisor.GuestAgent.Hooks;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class BackgroundGroupingTests
{
    private const string ReadPath = @"C:\Windows\private-marker.txt";
    private static readonly DateTimeOffset s_start = DateTimeOffset.UnixEpoch.AddDays(21000);
    private static readonly TelemetryProcessRecord s_root = new(200, 0, "private-marker", null, null,
        s_start, IsTrackedRoot: true, ProcessStartKey: 2100);
    private static readonly TelemetryProcessRecord s_service = new(300, 0, "private-marker", null, null,
        s_start.AddMinutes(-5), ProcessStartKey: 3100);

    [Fact]
    public void InterleavedBackgroundTrafficKeepsBothSensorsAndTheForegroundTail()
    {
        string quiet = Render(BuildNoiseBatch(background: true, repetitions: 0));
        string grouped = Render(BuildNoiseBatch(background: true));
        string unknown = Render(BuildNoiseBatch(background: false));

        Assert.True(grouped.Length < unknown.Length);
        Assert.Contains("trimmed=0", grouped, StringComparison.Ordinal);
        Assert.Contains("trimmed=1", unknown, StringComparison.Ordinal);
        Assert.DoesNotContain("interleaved", unknown, StringComparison.Ordinal);
        Assert.Contains("rows=197 repeats=0 background(rows/runs)=193/193 unknown=0", grouped, StringComparison.Ordinal);
        Assert.Contains("NtOpenFile ok scope=background x95 interleaved s4..s192", grouped, StringComparison.Ordinal);
        Assert.Contains("read windows prior-read scope=background x95 interleaved s5..s193", grouped, StringComparison.Ordinal);
        Assert.Contains("read windows unknown scope=background x1", grouped, StringComparison.Ordinal);
        Assert.Contains("write user-data unknown scope=direct", grouped, StringComparison.Ordinal);
        Assert.Contains("write temp unknown scope=linked", grouped, StringComparison.Ordinal);
        Assert.Equal(RelevantRows(quiet), RelevantRows(grouped));
        foreach (string text in new[] { grouped, unknown })
        {
            Assert.Contains("reads=96", text, StringComparison.Ordinal);
            Assert.Contains("api_records=97", text, StringComparison.Ordinal);
            Assert.Contains("NtOpenFile=96/0/0/0", text, StringComparison.Ordinal);
            Assert.DoesNotContain("possible_etw_hook_pairs", text, StringComparison.Ordinal);
            Assert.DoesNotContain("private-marker", text, StringComparison.Ordinal);
        }

        static string[] RelevantRows(string text) =>
            [.. text.Split('\n').Where(static row => row.Contains("scope=direct", StringComparison.Ordinal)
                || row.Contains("scope=linked", StringComparison.Ordinal))];
    }

    [Fact]
    public void AdjacentCountsAndBatchBoundariesSurviveInterleaving()
    {
        var evidence = new DecisionEvidence();
        evidence.Observe(new GuestTelemetryBatch(8, [s_root, s_service],
            [Read(1), Read(3), Read(4), Read(6), Read(8)], [], [], ApiEvents: [Open(2), Open(5), Open(7)]));
        evidence.Observe(new GuestTelemetryBatch(12, [], [Read(10), Read(12)], [], [], ApiEvents: [Open(9), Open(11)]));
        string text = evidence.Render();
        Assert.Contains("rows=14 repeats=1 background(rows/runs)=13/12", text, StringComparison.Ordinal);
        Assert.Contains("b1 p2 hook/File NtOpenFile ok scope=background x3 interleaved s2..s7", text, StringComparison.Ordinal);
        Assert.Contains("b1 p2 read windows prior-read scope=background x4 interleaved s3..s8", text, StringComparison.Ordinal);
        Assert.Contains("b2 p2 hook/File NtOpenFile ok scope=background x2 interleaved s9..s11", text, StringComparison.Ordinal);
        Assert.Contains("b2 p2 read windows prior-read scope=background x2 interleaved s10..s12", text, StringComparison.Ordinal);
    }

    [Fact]
    public void FailedOpensMutationsAndPairsRemainInPlaceAndGapsDisableFolding()
    {
        const string Removed = @"C:\Temp\private-marker.txt";
        TelemetryApiEvent delete = Open(9) with
        {
            ApiId = (uint)SvApiId.NtDeleteFile, ApiName = "NtDeleteFile", ArgumentsSummary = Removed,
            TimestampUtc = s_start.AddSeconds(3),
        };
        string text = Render(new GuestTelemetryBatch(11, [s_root, s_service],
            [
                Read(1), Read(3), Read(5), Read(7) with { Action = "Modified" }, Read(8),
                Read(10) with { Action = "Deleted", Path = Removed, TimestampUtc = delete.TimestampUtc }, Read(11),
            ], [], [], ApiEvents: [Open(2), Open(4) with { ReturnStatus = "0xC0000022" }, Open(6), delete]));
        Assert.DoesNotContain("interleaved", text, StringComparison.Ordinal);
        Assert.Contains("NtOpenFile failed scope=background", text, StringComparison.Ordinal);
        Assert.Contains("write windows prior-read scope=background", text, StringComparison.Ordinal);
        Assert.Contains("possible_etw_hook_pairs=1", text, StringComparison.Ordinal);
        Assert.Contains("NtDeleteFile ok pair?1 scope=background", text, StringComparison.Ordinal);
        Assert.Contains("delete temp unknown pair?1 scope=background", text, StringComparison.Ordinal);

        GuestTelemetryBatch batch = BuildNoiseBatch(background: true, repetitions: 4);
        string gap = Render(batch with { CategoryDropDelta = new(ApiDropped: 1) });
        Assert.Contains("loss_reported=1", gap, StringComparison.Ordinal);
        Assert.DoesNotContain("interleaved", gap, StringComparison.Ordinal);
    }

    internal static GuestTelemetryBatch BuildNoiseBatch(bool background, int repetitions = 96)
    {
        TelemetryProcessRecord service = background ? s_service : s_service with { StartedAtUtc = s_start.AddSeconds(1) };
        var files = new List<TelemetryFileEvent>
        {
            new(1, s_start.AddSeconds(2), "Modified", @"C:\Documents\private-marker", null, 200, ProcessStartKey: 2100),
        };
        var calls = new List<TelemetryApiEvent>();
        long sequence = 1;
        for (int i = 0; i < repetitions; i++)
        {
            calls.Add(Open(++sequence));
            files.Add(Read(++sequence));
        }

        calls.Add(new(++sequence, s_start.AddSeconds(4), (uint)SvApiId.NtOpenProcess, "Process", "NtOpenProcess",
            null, "targetPid=300", "0", null, 200, ProcessStartKey: 2100, Flags: HookAbiConstants.EventFlagTlvPayload));
        files.Add(new(++sequence, s_start.AddSeconds(5), "Modified", @"C:\Temp\private-marker", null, 300,
            ProcessStartKey: 3100));
        return new(sequence, [s_root, service], files, [], [], ApiEvents: calls);
    }

    private static TelemetryApiEvent Open(long sequence) =>
        new(sequence, s_start.AddSeconds(3), (uint)SvApiId.NtOpenFile, "File", "NtOpenFile", null, ReadPath,
            "0", null, 300, ProcessStartKey: 3100);

    private static TelemetryFileEvent Read(long sequence) =>
        new(sequence, s_start.AddSeconds(3), "Read", ReadPath, null, 300, ProcessStartKey: 3100);

    private static string Render(GuestTelemetryBatch batch)
    {
        var evidence = new DecisionEvidence();
        evidence.Observe(batch);
        return evidence.Render();
    }
}
