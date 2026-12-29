using System.Text;
using Sandvisor.Core.Models;
using Sandvisor.GuestAgent.Hooks;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class JuliusActorNoveltyTests
{
    private static readonly DateTimeOffset s_start = DateTimeOffset.UnixEpoch.AddDays(20000);

    [Fact]
    public void ASecondCallerSurvivesRoutineTrafficAndRestoreWithoutChargingEveryGeneration()
    {
        var evidence = new DecisionEvidence();
        var first = new TelemetryProcessRecord(17, 0, "worker.exe", null, null, s_start,
            s_start.AddSeconds(1), IsAlive: false, ProcessStartKey: 12);
        var target = new TelemetryProcessRecord(18, 0, "peer.exe", null, null, s_start, ProcessStartKey: 13);
        var second = new TelemetryProcessRecord(17, 0, "worker.exe", null, null, s_start.AddSeconds(2),
            ProcessStartKey: 14);
        TelemetryProcessRecord third = second with { ProcessId = 19, ProcessStartKey = 15 };
        evidence.Observe(new GuestTelemetryBatch(0, [first, target, second, third], [], [], []));
        long sequence = 0;
        Observe(first, write: true);
        Observe(first, write: false);
        long revision = evidence.NoveltyRevision;
        Observe(second, write: false);
        Assert.Equal(revision, evidence.NoveltyRevision);
        Observe(second, write: true);
        Assert.Equal(revision + 1, evidence.NoveltyRevision);
        Observe(second, write: true);
        Observe(third, write: true);
        for (int i = 0; i < 80; i++)
        {
            Observe(i % 2 == 0 ? second : third, write: false);
        }

        Assert.Equal(revision + 1, evidence.NoveltyRevision);
        var restored = new DecisionEvidence();
        restored.RestoreCheckpoint(evidence.CaptureCheckpoint(), resumed: true);
        string episodes = restored.RenderEpisodes(320);
        Assert.Equal(evidence.RenderEpisodes(320), episodes);
        Assert.Contains("p1 WriteProcessMemory ok target=p2", episodes, StringComparison.Ordinal);
        Assert.Contains("p3 WriteProcessMemory ok target=p2", episodes, StringComparison.Ordinal);
        Assert.DoesNotContain("p4 WriteProcessMemory", episodes, StringComparison.Ordinal);

        void Observe(TelemetryProcessRecord caller, bool write)
        {
            DateTimeOffset at = caller.StartedAtUtc.AddMilliseconds(++sequence);
            TelemetryApiEvent call = write
                ? new(sequence, at, 0x0112, "Memory", "WriteProcessMemory", null, "target=pid=18 (0x8D)",
                    "1", caller.ImageName, caller.ProcessId, ProcessStartKey: caller.ProcessStartKey,
                    Flags: HookAbiConstants.EventFlagTlvPayload)
                : new(sequence, at, 0x0202, "File", "NtOpenFile", null, null, "0",
                    caller.ImageName, caller.ProcessId, ProcessStartKey: caller.ProcessStartKey);
            evidence.Observe(new GuestTelemetryBatch(sequence, [], [], [], [], ApiEvents: [call]));
        }
    }

    [Fact]
    public void AFailedFirstCallerDoesNotSpendEitherSuccessfulCallerSlot()
    {
        var evidence = new DecisionEvidence();
        TelemetryProcessRecord[] workers = [.. Enumerable.Range(1, 4).Select(i =>
            new TelemetryProcessRecord(i, 0, "worker.exe", null, null, s_start, ProcessStartKey: (ulong)i))];
        evidence.Observe(new GuestTelemetryBatch(0, workers, [], [], []));
        Observe(1, "0xC0000022");
        Observe(2, "0");
        long revision = evidence.NoveltyRevision;
        Observe(3, "0");
        Assert.Equal(revision + 1, evidence.NoveltyRevision);
        Observe(4, "0");
        Assert.Equal(revision + 1, evidence.NoveltyRevision);

        void Observe(int pid, string status)
        {
            var call = new TelemetryApiEvent(pid, s_start.AddSeconds(pid), 0x021C, "File", "VssDeleteSnapshots",
                null, null, status, "worker.exe", pid, ProcessStartKey: (ulong)pid);
            evidence.Observe(new GuestTelemetryBatch(pid, [], [], [], [], ApiEvents: [call]));
        }
    }

    [Fact]
    public void ClippedHookTableKeepsChangeOutcomesAheadOfRoutineCatalogEntries()
    {
        var evidence = new DecisionEvidence();
        var calls = new List<TelemetryApiEvent>();
        long sequence = 0;
        foreach (SvApiId id in Enum.GetValues<SvApiId>())
        {
            if ((SvApiCategory)((uint)id >> 8) == SvApiCategory.CryptoTls)
            {
                (string name, _) = HookMetadataGenerated.ResolveApiMetadata((uint)id);
                calls.Add(new(++sequence, s_start, (uint)id, "CryptoTls", name, null, null, "0",
                    "worker.exe", 17, ProcessStartKey: 12));
            }
        }

        var write = new TelemetryApiEvent(++sequence, s_start, 0x0112, "Memory", "WriteProcessMemory",
            null, "target=pid=18 (0x8D)", "0", "worker.exe", 17, ProcessStartKey: 12,
            Flags: HookAbiConstants.EventFlagTlvPayload);
        calls.Add(write);
        calls.Add(write with { Sequence = ++sequence, ReturnStatus = "1" });
        calls.Add(new(++sequence, s_start, 0x021C, "File", "VssDeleteSnapshots", null, null, "0",
            "worker.exe", 17, ProcessStartKey: 12));
        evidence.Observe(new GuestTelemetryBatch(sequence, [], [], [], [], ApiEvents: calls));

        const int Budget = 1200;
        string prompt = evidence.Render(Budget, out bool limited);
        Assert.True(limited);
        Assert.InRange(Encoding.UTF8.GetByteCount(prompt), 1, Budget);
        Assert.Contains("more_omitted=1", prompt, StringComparison.Ordinal);
        Assert.Contains("WriteProcessMemory=1/1/0/0[ok:self=0,different=1,unresolved=0]", prompt, StringComparison.Ordinal);
        Assert.Contains("VssDeleteSnapshots=1/0/0/0", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("target=p", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("more_omitted", evidence.Render(), StringComparison.Ordinal);
    }
}
