using Sandvisor.Core.Models;
using Sandvisor.GuestAgent.Hooks;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class EvidenceCorrelationTests
{
    private const string Path = @"C:\Users\private-marker\Documents\private-file.txt";
    private const int Caller = 71234;
    private const int Destination = 71235;
    private const ulong CallerKey = 94632;
    private static readonly DateTimeOffset s_time = DateTimeOffset.UnixEpoch.AddDays(15000);

    [Fact]
    public void ReplayIsCountedOnceButASecondOperationAndAnAgentRestartRemainVisible()
    {
        var evidence = new DecisionEvidence();
        GuestTelemetryBatch first = DeleteBatch();
        evidence.Observe(first);
        evidence.Observe(first);
        string replay = evidence.Render();
        Assert.Contains("repeated_sequences_ignored=2", replay, StringComparison.Ordinal);
        Assert.Contains("file_effects=1 possible_etw_hook_pairs=1", replay, StringComparison.Ordinal);
        Assert.Contains("changes(write/rename/delete)=0/0/1", replay, StringComparison.Ordinal);
        Assert.Contains("api_records=1", replay, StringComparison.Ordinal);
        Assert.Contains("NtDeleteFile=1/0/0/0", replay, StringComparison.Ordinal);
        Assert.Contains("b1 p1 delete user-data unknown pair?1", replay, StringComparison.Ordinal);
        Assert.Contains("b1 p1 hook/File NtDeleteFile ok pair?1", replay, StringComparison.Ordinal);

        evidence.Observe(first with
        {
            LastSequence = 4,
            Files = [first.Files[0] with { Sequence = 3, TimestampUtc = s_time.AddSeconds(1) }],
            ApiEvents = [first.ApiEvents![0] with { Sequence = 4, TimestampUtc = s_time.AddSeconds(1) }],
        });
        evidence.Observe(first with { AgentInstanceId = "private-marker-restarted" });
        string text = evidence.Render();
        Assert.Contains("file_effects=3 possible_etw_hook_pairs=3", text, StringComparison.Ordinal);
        Assert.Contains("api_records=3", text, StringComparison.Ordinal);
        Assert.Contains("b3 p1 delete user-data", text, StringComparison.Ordinal);
        Assert.Contains("b4 p2 delete user-data", text, StringComparison.Ordinal);
        AssertPrivate(text);
    }

    [Fact]
    public void OldReplaysOutsideTheRememberedRangeReportLossInsteadOfNewEffects()
    {
        var evidence = new DecisionEvidence();
        var batch = DeleteBatch();
        evidence.Observe(batch);
        evidence.Observe(batch with
        {
            LastSequence = 65539,
            Files = [batch.Files[0] with { Sequence = 65536 }],
            ApiEvents = [batch.ApiEvents![0] with { Sequence = 65539 }],
        });
        evidence.Observe(batch);
        string text = evidence.Render();
        Assert.Contains("loss_reported=1", text, StringComparison.Ordinal);
        Assert.Contains("file_effects=2", text, StringComparison.Ordinal);
        Assert.Contains("api_records=2", text, StringComparison.Ordinal);
        evidence.Observe(batch with
        {
            LastSequence = 65539,
            Files = [batch.Files[0] with { Sequence = 65537 }],
            ApiEvents = [batch.ApiEvents![0] with { Sequence = 65538 }],
        });
        Assert.Contains("file_effects=3", evidence.Render(), StringComparison.Ordinal);
        Assert.Contains("api_records=3", evidence.Render(), StringComparison.Ordinal);
    }

    [Fact]
    public void EarlierProcessStopRefinesAPollExitAndATiedGenerationStaysUnknown()
    {
        var table = new HookProcessLifetimes(4);
        var child = ChildRecord() with { IsAlive = false, ExitedAtUtc = s_time.AddSeconds(5) };
        DateTimeOffset stop = s_time.AddSeconds(3);
        table.Observe(child);
        table.Observe(child with { ExitedAtUtc = stop });
        table.Observe(child);
        Assert.True(table.TryResolve(Destination, stop.AddTicks(-1), out ulong key));
        Assert.False(table.TryResolve(Destination, stop, out _));
        Assert.True(table.IsCompatible(Destination, child.ProcessStartKey, stop));
        Assert.Equal(child.ProcessStartKey, key);
        Assert.False(table.TryResolve(Destination, stop.AddTicks(1), out _));

        var instant = child with { ProcessStartKey = 88723, StartedAtUtc = stop, ExitedAtUtc = stop };
        table.Observe(instant);
        Assert.True(table.IsCompatible(Destination, instant.ProcessStartKey, stop));
        Assert.False(table.TryResolve(Destination, stop, out _));
        Assert.True(table.TryResolve(Destination, s_time, out _));
    }

    [Fact]
    public void FilePairsRequireAnUnambiguousActorObjectTimeAndOutcomeOnBothStreams()
    {
        GuestTelemetryBatch batch = DeleteBatch();
        TelemetryFileEvent file = batch.Files[0];
        TelemetryApiEvent api = batch.ApiEvents![0];
        GuestTelemetryBatch[] ambiguous =
        [
            batch with { ApiEvents = [api with { TimestampUtc = s_time.AddTicks(-1) }] },
            batch with { ApiEvents = [api with { Category = "Memory" }] },
            batch with { ApiEvents = [api with { ApiId = (uint)SvApiId.NtOpenFile }] },
            batch with { ApiEvents = [api with { ReturnStatus = "0x00000103" }] },
            batch with { ApiEvents = [api with { ProcessId = Destination }] },
            batch with { Files = [file with { Source = TelemetrySource.DiskDiff }] },
            batch with { Files = [file with { Sequence = 2 }] },
            batch with { Files = [file, file] },
            batch with { Files = [file, file with { Sequence = 2, Path = Path + ".other" }] },
            batch with { ApiEvents = [api, api] },
            batch with { CategoryDropDelta = new(FileMutationDropped: 1) },
            batch with { HealthMetrics = [new(s_time, "private-marker", 0, 0, 0, HookRingDropped: 1)] },
            batch with { Processes = [CallerRecord() with { StartedAtUtc = s_time.AddMilliseconds(1) }] },
            batch with { Processes = [CallerRecord() with { ExitedAtUtc = s_time.AddMilliseconds(1), IsAlive = false }] },
            batch with
            {
                LastSequence = 3,
                ApiEvents = [api, api with { Sequence = 3, ApiId = (uint)SvApiId.DeleteFileW,
                    ApiName = "DeleteFileW", ReturnStatus = "1" }],
            },
            batch with
            {
                LastSequence = 3,
                ApiEvents = [api with { Sequence = 3 }, api with { ArgumentsSummary = Path + ".other" }],
            },
        ];
        foreach (GuestTelemetryBatch sample in ambiguous)
        {
            var evidence = new DecisionEvidence();
            evidence.Observe(sample);
            string text = evidence.Render();
            Assert.DoesNotContain("pair?", text, StringComparison.Ordinal);
            Assert.DoesNotContain("possible_etw_hook_pairs", text, StringComparison.Ordinal);
            AssertPrivate(text);
        }
    }

    [Fact]
    public void DelayedHookTargetsUseTheLifetimeAtEventTimeAndKeepAttemptsSeparateFromSuccess()
    {
        var evidence = new DecisionEvidence();
        TelemetryProcessRecord child = ChildRecord();
        TelemetryProcessRecord replacement = child with
        {
            ProcessStartKey = 94634, StartedAtUtc = s_time.AddSeconds(3),
            ParentProcessId = 0, ParentProcessStartKey = 0, ImagePath = @"C:\Windows\private-marker.exe",
        };
        evidence.Observe(new GuestTelemetryBatch(0, [CallerRecord(), child], [], [], []));
        evidence.Observe(new GuestTelemetryBatch(0,
            [replacement, child with { IsAlive = false, ExitedAtUtc = s_time.AddSeconds(2) }], [], [], []));
        // An older live snapshot arriving after exit must not reopen the first lifetime.
        evidence.Observe(new GuestTelemetryBatch(4, [child], [], [], [], ApiEvents:
        [
            Call(1, s_time.AddSeconds(4)),
            Call(2, s_time.AddSeconds(1)) with { ReturnStatus = "0" },
            Call(3, s_time.AddSeconds(2)),
            Call(4, s_time.AddSeconds(1)) with
            {
                ProcessId = Destination, ProcessStartKey = child.ProcessStartKey,
                ArgumentsSummary = "target=pid=71234 (0xAA01)",
            },
        ]));
        string text = evidence.Render();
        Assert.Contains("ok target=different generation=p3 role=process image=windows relation=unknown",
            text, StringComparison.Ordinal);
        Assert.Contains("failed target=different generation=p2 role=process image=temp relation=child start-vs-actor=later",
            text, StringComparison.Ordinal);
        Assert.Contains("ok target=different generation=?", text, StringComparison.Ordinal);
        Assert.Contains("b3 p2 hook/Memory WriteProcessMemory ok target=different generation=p1 role=tracked-root",
            text, StringComparison.Ordinal);
        Assert.Contains("relation=parent start-vs-actor=earlier", text, StringComparison.Ordinal);
        Assert.Contains("WriteProcessMemory=3/1/0/0", text, StringComparison.Ordinal);
        AssertPrivate(text);
    }

    [Fact]
    public void MissingOrSyntheticKeysNeverCreateGenerationsOrPairs()
    {
        foreach (ulong key in new ulong[] { 0, (1UL << 63) | Caller, 0x2000_0000_0000_0012UL })
        {
            var evidence = new DecisionEvidence();
            GuestTelemetryBatch batch = DeleteBatch();
            evidence.Observe(batch with
            {
                LastSequence = 3,
                Processes = [CallerRecord() with { ProcessStartKey = key }, ChildRecord() with { ParentProcessStartKey = key }],
                Files = [batch.Files[0] with { ProcessStartKey = key }],
                ApiEvents =
                [
                    batch.ApiEvents![0] with { ProcessStartKey = key },
                    Call(3, s_time) with { ProcessStartKey = key },
                ],
            });

            string text = evidence.Render();
            Assert.Contains("p? delete user-data", text, StringComparison.Ordinal);
            Assert.Contains("p? hook/Memory WriteProcessMemory ok target=different generation=?", text, StringComparison.Ordinal);
            Assert.DoesNotContain("pair?", text, StringComparison.Ordinal);
            Assert.DoesNotContain("parent=p", text, StringComparison.Ordinal);
            AssertPrivate(text);
        }
    }

    [Fact]
    public void AmbiguousOrLostLifetimesNeverResolveFromPidAlone()
    {
        TelemetryProcessRecord child = ChildRecord();
        var batch = new GuestTelemetryBatch(1, [CallerRecord(), child], [], [], [], ApiEvents: [Call(1, s_time)]);
        foreach (GuestTelemetryBatch sample in new[]
        {
            batch with { Processes = [CallerRecord(), child, child with { ProcessStartKey = 99876 }] },
            batch with { Processes = [CallerRecord(), child with { StartedAtUtc = default }] },
            batch with { Processes = [CallerRecord(), child with { ProcessStartKey = 0 }] },
            batch with { Processes = [CallerRecord(), child with { ProcessStartKey = CallerKey }] },
            batch with { Processes = [CallerRecord(), child with { StartedAtUtc = s_time.AddMinutes(1) }] },
            batch with { Processes = [CallerRecord(), child with { IsAlive = false }] },
            batch with { HealthMetrics = [new(s_time, "private-marker", 1, 0, 0)] },
        })
        {
            var evidence = new DecisionEvidence();
            evidence.Observe(sample);
            Assert.Contains("target=different generation=?", evidence.Render(), StringComparison.Ordinal);
        }
    }

    private static GuestTelemetryBatch DeleteBatch() => new(2, [CallerRecord()],
        [new(1, s_time, "Deleted", Path, null, Caller, ProcessStartKey: CallerKey)], [], [],
        AgentInstanceId: "private-marker", ApiEvents:
        [
            new(2, s_time.AddMilliseconds(2), (uint)SvApiId.NtDeleteFile, "File", "NtDeleteFile",
                null, Path, "0x00000000", null, Caller, ProcessStartKey: CallerKey),
        ]);

    private static TelemetryProcessRecord CallerRecord() =>
        new(Caller, 0, "private-marker", @"C:\Program Files\private-marker.exe", "private-marker",
            s_time.AddSeconds(-5), IsTrackedRoot: true, ProcessStartKey: CallerKey);

    private static TelemetryProcessRecord ChildRecord() =>
        new(Destination, Caller, "private-marker", @"C:\Temp\private-marker.exe", "private-marker",
            s_time.AddSeconds(-1), ProcessStartKey: 94633, ParentProcessStartKey: CallerKey);

    private static TelemetryApiEvent Call(long sequence, DateTimeOffset time) =>
        new(sequence, time, (uint)SvApiId.WriteProcessMemory, "Memory", "WriteProcessMemory", "private-marker",
            "target=pid=71235 (0xAA01), address=private-marker", "1", "private-marker", Caller,
            ProcessStartKey: CallerKey, Flags: HookAbiConstants.EventFlagTlvPayload);

    private static void AssertPrivate(string text)
    {
        foreach (string value in new[] { "private-", "71234", "71235", "9463", "AA01", @"C:\" })
        {
            Assert.DoesNotContain(value, text, StringComparison.OrdinalIgnoreCase);
        }
    }
}
