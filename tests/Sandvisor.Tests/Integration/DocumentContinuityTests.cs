using System.Text;
using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class DocumentContinuityTests
{
    private const string Document = @"C:\Users\Example\Documents\private-marker.txt";
    private const string Temporary = @"C:\Temp\edit.tmp";
    private const string Library = @"C:\Windows\System32\module.dll";
    private static readonly DateTimeOffset s_start = DateTimeOffset.UnixEpoch.AddDays(21000);
    private static readonly TelemetryProcessRecord s_editor = new(
        300, 0, "editor.exe", null, null, s_start, IsTrackedRoot: true, ProcessStartKey: 101);
    private static readonly TelemetryProcessRecord s_peer = s_editor with { ProcessId = 301, ProcessStartKey = 102 };

    [Fact]
    public void InterleavedLibraryReadsRemainSeparateFromDirectWritesAndDoNotHideALaterDelete()
    {
        var evidence = new DecisionEvidence();
        evidence.Observe(new GuestTelemetryBatch(3, [s_editor],
            [Row(1, "Read"), Row(2, "Read", Library), Row(3, "Read", Library)], [], []));
        evidence.Observe(new GuestTelemetryBatch(5, [],
            [Row(4, "Modified", Temporary), Row(5, "Modified", Temporary)], [], []));
        string initial = evidence.Render();
        Assert.Contains("other-path writes=0", initial, StringComparison.Ordinal);
        Assert.Contains("DLL read then other-path write=1", initial, StringComparison.Ordinal);
        Assert.Contains("no later change seen (any actor)=1/1", initial, StringComparison.Ordinal);
        Assert.DoesNotContain("private-marker", initial, StringComparison.OrdinalIgnoreCase);

        evidence.Observe(new GuestTelemetryBatch(6, [], [Row(6, "Deleted")], [], []));
        string result = evidence.Render();
        Assert.Contains("same-path(write/rename/delete)=0/0/1", result, StringComparison.Ordinal);
        Assert.Contains("rename onto read path/delete read path=0/1", result, StringComparison.Ordinal);
        Assert.Contains("no later change seen (any actor)=0/1", result, StringComparison.Ordinal);
        Assert.Contains("Copy and original state unknown", result, StringComparison.Ordinal);
    }

    [Fact]
    public void OnlyExactRenameFromTheWrittenPathCountsAndCannotSupplyAnotherRead()
    {
        DecisionEvidence evidence = AfterOtherWrite();
        evidence.Observe(new GuestTelemetryBatch(5, [],
            [
                Row(3, "Modified", Temporary),
                Row(4, "Renamed") with { OldPath = Temporary },
                Row(5, "Deleted"),
            ], [], []));
        string result = evidence.Render();
        Assert.Contains("same-path(write/rename/delete)=0/0/0 other-path writes=1", result, StringComparison.Ordinal);
        Assert.Contains("rename onto read path/delete read path=1/0", result, StringComparison.Ordinal);
        Assert.Contains("no later change seen (any actor)=0/1", result, StringComparison.Ordinal);
    }

    [Fact]
    public void CrossActorChangesAndRepeatedReadsCannotEraseObservedMutations()
    {
        DecisionEvidence evidence = AfterOtherWrite();
        evidence.Observe(new GuestTelemetryBatch(5, [s_peer],
            [
                Row(3, "Renamed") with
                {
                    OldPath = Temporary, ProcessId = s_peer.ProcessId, ProcessStartKey = s_peer.ProcessStartKey,
                },
                Row(4, "Read"),
                Row(5, "Read", Document + ".second"),
            ], [], []));
        string result = evidence.Render();
        Assert.DoesNotContain("rename onto read path", result, StringComparison.Ordinal);
        Assert.Contains("no later change seen (any actor)=1/2", result, StringComparison.Ordinal);
    }

    [Fact]
    public void InterveningMutationsWrongEndpointsAndLateOrInvertedTimesBreakTheSequence()
    {
        TelemetryFileEvent rename = Row(3, "Renamed") with { OldPath = Temporary };
        NoTransition([rename with { OldPath = Library }]);
        NoTransition([rename with { TimestampUtc = s_start.AddSeconds(6) }]);
        NoTransition([rename with { TimestampUtc = s_start.AddMilliseconds(200) }]);
        NoTransition([Row(3, "Created", Temporary), Row(4, "Deleted")]);
        NoTransition([Row(3, "Modified"), Row(4, "Deleted")]);

        static void NoTransition(TelemetryFileEvent[] rows)
        {
            DecisionEvidence evidence = AfterOtherWrite();
            evidence.Observe(new GuestTelemetryBatch(rows[^1].Sequence, [], rows, [], []));
            Assert.DoesNotContain("rename onto read path", evidence.Render(), StringComparison.Ordinal);
        }
    }

    [Fact]
    public void LossAndCapacityPressureSuppressMissingChangeCountsAndPendingTransitions()
    {
        DecisionEvidence interrupted = AfterOtherWrite();
        interrupted.Observe(new GuestTelemetryBatch(3, [], [], [], [],
            CategoryDropDelta: new(FileMutationDropped: 1)));
        interrupted.Observe(new GuestTelemetryBatch(4, [], [Row(4, "Deleted")], [], []));
        VerifyIncomplete(interrupted, "partial gap");

        DecisionEvidence full = AfterOtherWrite();
        TelemetryFileEvent[] burst = [.. Enumerable.Range(3, 513).Select(i =>
            Row(i, "Read", Document + i) with { TimestampUtc = s_start.AddSeconds(1) })];
        full.Observe(new GuestTelemetryBatch(515, [], burst, [], []));
        full.Observe(new GuestTelemetryBatch(516, [],
            [Row(516, "Deleted") with { TimestampUtc = s_start.AddSeconds(2) }], [], []));
        VerifyIncomplete(full, "partial capacity");

        static void VerifyIncomplete(DecisionEvidence evidence, string reason)
        {
            string result = evidence.Render(3100, out bool limited);
            Assert.True(limited);
            Assert.Contains(reason, result, StringComparison.Ordinal);
            Assert.DoesNotContain("rename onto read path", result, StringComparison.Ordinal);
            Assert.DoesNotContain("no later change seen", result, StringComparison.Ordinal);
            Assert.InRange(Encoding.UTF8.GetByteCount(evidence.Render(1024)), 1, 1024);
        }
    }

    [Fact]
    public void ZeroByteNotificationAfterMeasuredWriteDoesNotHideReplacement()
    {
        DecisionEvidence evidence = AfterOtherWrite();
        evidence.Observe(new GuestTelemetryBatch(4, [],
            [
                Row(3, "Modified", Temporary) with { SizeBytes = 0 },
                Row(4, "Renamed") with { OldPath = Temporary },
            ], [], []));
        Assert.Contains("rename onto read path/delete read path=1/0", evidence.Render(), StringComparison.Ordinal);
    }

    private static DecisionEvidence AfterOtherWrite()
    {
        var evidence = new DecisionEvidence();
        evidence.Observe(new GuestTelemetryBatch(2, [s_editor],
            [Row(1, "Read"), Row(2, "Modified", Temporary)], [], []));
        return evidence;
    }

    private static TelemetryFileEvent Row(int sequence, string action, string path = Document) =>
        new(sequence, s_start.AddMilliseconds(100 * sequence), action, path, s_editor.ImageName, s_editor.ProcessId,
            SizeBytes: action == "Deleted" ? 0 : 4096, ProcessStartKey: s_editor.ProcessStartKey);
}
