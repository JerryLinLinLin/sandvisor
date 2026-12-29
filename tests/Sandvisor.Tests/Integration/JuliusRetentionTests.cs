using System.Text;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.GuestAgent.Hooks;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class JuliusRetentionTests
{
    [Fact]
    public void CatalogBurstsKeepOneDeletionAndBothResultsForTheResolvedMemoryTarget()
    {
        var evidence = new DecisionEvidence();
        DateTimeOffset start = DateTimeOffset.UnixEpoch.AddDays(20000);
        var caller = new TelemetryProcessRecord(17, 0, "private-one.exe", null, null, start,
            IsTrackedRoot: true, ProcessStartKey: 12);
        var peer = new TelemetryProcessRecord(18, 0, "private-two.exe", null, null, start, ProcessStartKey: 13);
        long sequence = 0;
        evidence.Observe(new GuestTelemetryBatch(0, [caller, peer], [], [], []));
        Flood(caller);
        Assert.Equal(96, evidence.CaptureEpisodes().Length);

        var write = new TelemetryApiEvent(++sequence, start.AddMilliseconds(sequence), 0x0403, "Memory",
            "NtWriteVirtualMemory", null, "target=pid=18 (0x8D), address=0x10", "0xC0000022",
            caller.ImageName, caller.ProcessId, ProcessStartKey: caller.ProcessStartKey,
            Flags: HookAbiConstants.EventFlagTlvPayload);
        var deleted = new TelemetryFileEvent(++sequence, start.AddMilliseconds(sequence), "Deleted",
            @"C:\Users\Guest\Documents\private-note.txt", caller.ImageName, caller.ProcessId,
            ProcessStartKey: caller.ProcessStartKey);
        evidence.Observe(new GuestTelemetryBatch(sequence, [], [deleted], [], [], ApiEvents: [write]));
        var redirect = new TelemetryApiEvent(++sequence, start.AddMilliseconds(sequence), 0x0105, "Process",
            "NtSetContextThread", null, "target=pid=95 (0xA0)", "0", caller.ImageName, caller.ProcessId,
            ProcessStartKey: caller.ProcessStartKey, Flags: HookAbiConstants.EventFlagTlvPayload);
        evidence.Observe(new GuestTelemetryBatch(sequence, [], [], [], [], ApiEvents: [redirect]));
        Flood(peer);
        TelemetryApiEvent success = write with
        {
            Sequence = ++sequence, TimestampUtc = start.AddMilliseconds(sequence), ReturnStatus = "0",
        };
        evidence.Observe(new GuestTelemetryBatch(sequence, [], [], [], [], ApiEvents: [success]));

        ObservationCheckpoint checkpoint = evidence.CaptureCheckpoint();
        Assert.Equal(96, checkpoint.Episodes.Count);
        Assert.Equal(checkpoint.Episodes.OrderBy(static item => item.Sequence), checkpoint.Episodes);
        var restored = new DecisionEvidence();
        restored.RestoreCheckpoint(checkpoint, resumed: true);
        const int Budget = 230;
        string prompt = evidence.RenderEpisodes(Budget);
        Assert.Equal(prompt, restored.RenderEpisodes(Budget));
        Assert.Contains("omitted=1", prompt, StringComparison.Ordinal);
        Assert.Contains("p1 NtWriteVirtualMemory failed target=p2", prompt, StringComparison.Ordinal);
        Assert.Contains("p1 NtWriteVirtualMemory ok target=p2", prompt, StringComparison.Ordinal);
        Assert.Contains("delete user-data unknown", prompt, StringComparison.Ordinal);
        Assert.Contains("p1 NtSetContextThread ok different generation=?", restored.RenderEpisodes(400),
            StringComparison.Ordinal);
        Assert.DoesNotContain("private-", prompt, StringComparison.Ordinal);
        Assert.InRange(Encoding.UTF8.GetByteCount(prompt), 1, Budget);

        void Flood(TelemetryProcessRecord actor)
        {
            var calls = new List<TelemetryApiEvent>();
            string[] results = ["0", "1", "0xC0000022", "unknown"];
            foreach (SvApiId id in Enum.GetValues<SvApiId>())
            {
                if (id is SvApiId.NtWriteVirtualMemory or SvApiId.WriteProcessMemory or SvApiId.NtSetContextThread)
                {
                    continue;
                }

                (string name, _) = HookMetadataGenerated.ResolveApiMetadata((uint)id);
                string category = HookMetadataGenerated.FormatCategory((SvApiCategory)((uint)id >> 8));
                foreach (string result in results)
                {
                    calls.Add(new(++sequence, start.AddMilliseconds(sequence), (uint)id, category, name, null, null,
                        result, actor.ImageName, actor.ProcessId, ProcessStartKey: actor.ProcessStartKey));
                }
            }

            evidence.Observe(new GuestTelemetryBatch(sequence, [], [], [], [], ApiEvents: calls));
        }
    }
}
