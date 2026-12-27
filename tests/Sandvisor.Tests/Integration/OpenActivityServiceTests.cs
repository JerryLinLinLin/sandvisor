using System.Text.Json;
using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Xunit;
using KernelTelemetryCollector = Sandvisor.GuestAgent.Services.KernelTelemetryCollector;

namespace Sandvisor.Tests.Integration;

/// <summary>Guest batches through service profile loading, SQLite, summary IPC and reopen.</summary>
public sealed class OpenActivityServiceTests : IDisposable
{
    private const string Launch = """
        {"version":2,"rules":[
          {"id":"launch","title":"Child start","group":"output","groupTitle":"Generated output",
           "severity":"suspicious","withinSeconds":15,"activityGraph":{
             "identity":"path","actions":[
               {"event":"file.create","actor":0,"artifact":0,"where":{"extension":"exe"}},
               {"event":"process.start","actor":1,"artifact":0,"where":{"process":"Viewer.exe"},"after":[0]}
             ],"edges":[{"parent":0,"child":1,"relation":"child"}]}},
          {"id":"save","title":"Save settings","group":"output","groupTitle":"Generated output",
           "event":"registry.set","where":{"value":"Theme"}}
        ]}
        """;

    private static string Transfer(string identity) => $$$"""
        {"version":2,"rules":[
          {"id":"report","title":"Child read after parent write","withinSeconds":15,"activityGraph":{
             "identity":"{{{identity}}}","actions":[
               {"event":"file.write","actor":0,"artifact":0,"where":{"fileName":"Report.txt"}},
               {"event":"file.read","actor":1,"artifact":0,"where":{"process":"Viewer.exe"},"after":[0]}
             ],"edges":[{"parent":0,"child":1,"relation":"child"}]}}
        ]}
        """;

    private readonly string _root = Directory.CreateTempSubdirectory("OpenActivity-").FullName;
    private readonly Guid _vm = Guid.NewGuid();
    private static readonly DateTimeOffset Start = DateTimeOffset.UnixEpoch.AddDays(20_000);
    private static readonly TelemetryProcessRecord Parent =
        new(20, 0, "Writer.exe", @"C:\Demo\Writer.exe", null, Start, ProcessStartKey: 101);
    private static readonly TelemetryProcessRecord Child =
        new(30, 20, "Viewer.exe", @"C:\Demo\Viewer.exe", null, Start.AddSeconds(2),
            ProcessStartKey: 102, ParentProcessStartKey: 101);
    private static readonly TelemetryFileEvent Create =
        new(1, Start.AddSeconds(1), "Created", @"C:\Demo\Viewer.exe", "Writer.exe", 20, ProcessStartKey: 101);
    private static readonly TelemetryFileEvent Write =
        new(1, Start.AddSeconds(1), "Modified", @"C:\Demo\Report.txt", "Writer.exe", 20,
            SizeBytes: 64, Sha256: new string('A', 64), ProcessStartKey: 101);
    private static readonly TelemetryFileEvent Read =
        new(3, Start.AddSeconds(4), TelemetryFileEvent.ReadRequestAction, @"C:\Demo\Report.txt", "Viewer.exe", 30,
            SizeBytes: 64, Sha256: new string('A', 64), ProcessStartKey: 102);
    private static readonly TelemetryRegistryEvent Save =
        new(2, Start.AddSeconds(3), "SetValue", @"HKCU\Software\Demo", "Theme", "blue", "Writer.exe", 20,
            ProcessStartKey: 101);

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private SandboxTelemetryDatabase Open(string? rules = null)
    {
        if (rules is not null)
        {
            string folder = Directory.CreateDirectory(Path.Combine(_root, "detection")).FullName;
            File.WriteAllText(Path.Combine(folder, "engines.json"), """
                {"version":1,"captureFileReads":true,"sources":[{"id":"local","file":"activity.json"}]}
                """);
            File.WriteAllText(Path.Combine(folder, "activity.json"), rules);
        }
        var profile = DetectionProfile.Load(_root);
        Assert.False(profile.Invalid);
        return new("demo", "Demo", Path.Combine(_root, "summary.db"), rules: profile);
    }

    private static BehaviorRuleSummary Summary(SandboxTelemetryDatabase db) =>
        Assert.IsType<BehaviorRuleSummary>(db.GetSummary(null, true, true, false).BehaviorRules);

    [Fact]
    public void ChildStartIsTheWitnessAcrossPollingWeakerMatchesAndReopen()
    {
        GuestTelemetryBatch page = new(1, [Child, Parent], [Create], [], []);
        using (var db = Open(Launch))
        {
            db.MergeGuestBatch(null, page, _vm);
            db.MergeGuestBatch(null, page, _vm);
            var first = Assert.Single(Summary(db).Findings);
            Assert.Equal(1, first.Occurrences);
            Assert.Equal("path", first.ArtifactBinding);
            db.MergeGuestBatch(null, new(2, [], [], [Save], []), _vm);
        }

        using var reopened = Open();
        var summary = reopened.GetSummary(null, true, true, false);
        string json = JsonSerializer.Serialize(summary, SandvisorIpcJsonContext.Default.TelemetrySummaryResponse);
        var restored = JsonSerializer.Deserialize(json, SandvisorIpcJsonContext.Default.TelemetrySummaryResponse);
        Assert.NotNull(restored);
        Assert.NotNull(restored.BehaviorRules);
        var finding = Assert.Single(restored.BehaviorRules.Findings);
        Assert.Equal<string>(["launch", "save"], finding.MemberIds);
        Assert.Equal(2, finding.Occurrences);
        Assert.Equal("suspicious", finding.Severity);
        Assert.Equal("path", finding.ArtifactBinding);
        Assert.Equal("process.start", finding.Event);
        Assert.Equal(0, finding.GuestSequence);
        Assert.Null(finding.EvidenceSequence);
        Assert.Equal(Child.StartedAtUtc, finding.WitnessUtc);
        Assert.Equal(Save.TimestampUtc, finding.LastUtc);
        Assert.Equal(Child.ProcessId, finding.ProcessId);
        Assert.Equal(Child.ProcessStartKey, finding.ProcessStartKey);
        Assert.Contains(restored.GraphProcesses, row => row.ProcessStartKey == finding.ProcessStartKey &&
            row.ProcessId == finding.ProcessId && row.StartedAtUtc == finding.WitnessUtc);
    }

    [Fact]
    public void CrossPageReadLinksToPersistedFileRowDespiteDifferentHostOrdering()
    {
        GuestTelemetryBatch terminal = new(3, [Child, Parent], [Read], [Save], []);
        using (var db = Open(Transfer("path")))
        {
            db.MergeGuestBatch(null, new(1, [Parent], [Write], [], []), _vm);
            Assert.Empty(Summary(db).Findings);
            db.MergeGuestBatch(null, terminal, _vm);
            db.MergeGuestBatch(null, terminal, _vm);
        }

        using var reopened = Open();
        var summary = reopened.GetSummary(null, true, true, false);
        Assert.NotNull(summary.BehaviorRules);
        var finding = Assert.Single(summary.BehaviorRules.Findings);
        Assert.Equal("file.read", finding.Event);
        Assert.Equal("path", finding.ArtifactBinding);
        Assert.Equal(1, finding.Occurrences);
        Assert.Equal(Child.ProcessStartKey, finding.ProcessStartKey);
        Assert.Equal(Read.TimestampUtc, finding.WitnessUtc);
        Assert.Equal(Read.Sequence, finding.GuestSequence);
        Assert.NotNull(finding.EvidenceSequence);
        // The database inserts the file before the earlier registry operation in the same batch.
        Assert.NotEqual(finding.GuestSequence, finding.EvidenceSequence.Value);
        var witness = Assert.Single(summary.GraphFiles, row => row.Sequence == finding.EvidenceSequence);
        Assert.Equal(Read.ProcessId, witness.ProcessId);
        Assert.Equal(Read.Path, witness.Path);
        Assert.Equal(Read.Action, witness.Action);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void PagedGuestBurstResolvesTheFileBeforeTheChildLaunch(bool deletedOnSecondPage)
    {
        const int writer = 813_045;
        const int child = 813_049;
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        long? previousRevision = collector.DrainOrGetSince(0).ProcessRevision;
        collector.AddWatchedLaunchPaths([Parent.ImagePath!]);
        collector.RecordProcessStart(writer, 0, Parent.ImagePath, startedAtUtc: Start, processStartKey: 101);
        for (int i = 1; i < KernelTelemetryCollector.MaxDrainEventsPerCategory; i++)
        {
            collector.RecordFileEvent("Modified", Write.Path, writer, sizeBytes: 64, timestampUtc: Start.AddTicks(i));
        }

        // The first page ends with a file event, but its latest timestamp is a registry
        // event. The process that started at that same instant belongs on page one.
        var boundary = Start.AddMilliseconds(500);
        collector.RecordProcessStart(writer + 8, writer, @"C:\Demo\Helper.exe", startedAtUtc: boundary,
            processStartKey: 103, parentProcessStartKey: 101);
        collector.RecordRegistryEvent("SetValue", Save.KeyPath, "Other", null, writer, boundary);
        collector.RecordFileEvent(deletedOnSecondPage ? "Created" : "Modified",
            deletedOnSecondPage ? Create.Path : Write.Path, writer, timestampUtc: boundary.AddTicks(-1));
        collector.RecordFileEvent(deletedOnSecondPage ? "Deleted" : "Created",
            Create.Path, writer, timestampUtc: Create.TimestampUtc);
        collector.RecordProcessStart(child, writer, Child.ImagePath, startedAtUtc: Child.StartedAtUtc,
            processStartKey: 102, parentProcessStartKey: 101);

        collector.RecordSecuritySignal(new(0, Child.StartedAtUtc.AddSeconds(1), "ScreenCapture", "Input",
            TelemetrySignalSeverity.High, TelemetryTrustLevel.GuestReported, 80, "fixture",
            ProcessId: child, ProcessStartKey: 102, Source: TelemetrySource.UserApiHook), isUrgent: true);
        using var db = Open(Launch);
        var first = collector.DrainOrGetSince(0, afterProcessRevision: previousRevision);
        Assert.Equal<ulong>([101, 103], first.Processes.Select(p => p.ProcessStartKey));
        Assert.Null(first.ProcessRevision);
        Assert.True(first.ProcessPrefixRevision > previousRevision);
        Assert.Empty(first.SecuritySignals ?? []);
        if (deletedOnSecondPage)
        {
            Assert.False(collector.TryBuildStreamBatch(0, 0, previousRevision, true, null, 1_000,
                out _, out _, out _, out _, out _));
        }
        Assert.True(collector.TryBuildStreamBatch(0, 0, previousRevision, false, null,
            KernelTelemetryCollector.MaxDrainEventsPerCategory, out var streamed, out _,
            out long pageCursor, out long signalCursor, out long? pageRevision));
        Assert.NotNull(streamed);
        Assert.Equal(first.ProcessPrefixRevision, streamed.ProcessPrefixRevision);
        Assert.Empty(streamed.SecuritySignals ?? []);
        Assert.Equal(0, signalCursor);
        Assert.Equal(first.Processes, collector.DrainOrGetSince(0, afterProcessRevision: previousRevision).Processes);
        db.MergeGuestBatch(null, first, _vm);
        Assert.Empty(Summary(db).Findings);

        // Reserved credit can carry a shutdown notification between file pages.
        // A premature child start could hide a creation or precede a queued deletion.
        collector.RequestOsShutdownDyingGasp();
        Assert.True(collector.TryBuildStreamBatch(pageCursor, signalCursor, pageRevision, true, null,
            1_000, out var urgent, out _, out long cursor, out long heldSignal, out long? revision));
        Assert.NotNull(urgent);
        Assert.Empty(urgent.SecuritySignals ?? []);
        Assert.Equal(signalCursor, heldSignal);
        Assert.Equal(first.LastSequence, cursor);
        Assert.Null(revision);
        Assert.Null(urgent.ProcessRevision);
        Assert.Empty(urgent.Processes);
        db.MergeGuestBatch(null, urgent, _vm);
        Assert.Empty(Summary(db).Findings);

        Assert.True(collector.TryBuildStreamBatch(cursor, heldSignal, revision, false, null, 1_000,
            out var last, out _, out long finalCursor, out long finalSignal, out long? finalRevision));
        Assert.NotNull(last);
        Assert.Equal(last.LastSequence, finalCursor);
        Assert.Equal(1, finalSignal);
        Assert.Equal(last.ProcessRevision, finalRevision);
        var polled = collector.DrainOrGetSince(cursor, afterProcessRevision: revision);
        Assert.Equal(102UL, Assert.Single(polled.SecuritySignals!).ProcessStartKey);
        Assert.NotNull(last.ProcessRevision);
        Assert.Equal(first.ProcessPrefixRevision, last.ProcessRevision);
        Assert.Null(last.ProcessPrefixRevision);
        Assert.Equal(102UL, Assert.Single(last.SecuritySignals!).ProcessStartKey);
        Assert.Single(last.Files);
        Assert.Equal<ulong>([101, 103, 102], last.Processes.Select(p => p.ProcessStartKey));
        db.MergeGuestBatch(null, last, _vm);
        Assert.Empty(collector.DrainOrGetSince(last.LastSequence, afterProcessRevision: last.ProcessRevision).Processes);
        if (deletedOnSecondPage)
        {
            Assert.Empty(Summary(db).Findings);
        }
        else
        {
            var hit = Assert.Single(Summary(db).Findings);
            Assert.Equal(Child.ProcessStartKey, hit.ProcessStartKey);
            Assert.Equal(1, hit.Occurrences);
        }
    }

    [Theory]
    [InlineData("version", 64)]
    [InlineData("path", 0)]
    public void MissingRevisionOrUnmeasuredOverwriteLimitsEvidence(string identity, long requested)
    {
        using var db = Open(Transfer(identity));
        // Matching paths and digests cannot replace an independent revision identity.
        db.MergeGuestBatch(null, new(3, [Parent, Child], [Read, Write with { SizeBytes = requested }], [Save], []), _vm);
        var view = Summary(db);
        Assert.Equal("active", view.Status);
        Assert.True(view.Partial);
        Assert.Equal("limited", Assert.Single(view.Sources).Status);
        Assert.Empty(view.Findings);
        Assert.Equal(2, db.GetSummary(null, true, true, false).FileCount);
    }

    [Theory]
    [InlineData(@"C:\Other\Viewer.exe", 101, 2)]
    [InlineData(@"C:\Demo\Viewer.exe", 0, 2)]
    [InlineData(@"C:\Demo\Viewer.exe", 100, 2)]
    [InlineData(@"C:\Demo\Viewer.exe", 101, 1)]
    [InlineData(@"C:\Demo\Viewer.exe", 101, 17)]
    public void LaunchNeedsAnOrderedInWindowMatchAndVerifiedParent(string image, int key, int second)
    {
        using var db = Open(Launch);
        var viewer = Child with
        {
            ImagePath = image,
            ParentProcessStartKey = (ulong)key,
            StartedAtUtc = Start.AddSeconds(second),
        };
        db.MergeGuestBatch(null, new(1, [Parent, viewer], [Create], [], []), _vm);
        var view = Summary(db);
        Assert.Equal("active", view.Status);
        Assert.Empty(view.Findings);
        if (key == 0)
        {
            Assert.True(view.Partial);
        }
    }

    [Fact]
    public void ProvisionalJobChildrenCannotBreakVerifiedEvidenceAcrossPolls()
    {
        using var db = Open(Launch);
        var job = Child with { ProcessId = 45, ProcessStartKey = 0, IsTrackedRoot = false };
        db.MergeGuestBatch(null, new(1, [Parent, job], [Create], [], []), _vm);
        Assert.Empty(Summary(db).Findings);
        db.MergeGuestBatch(null, new(1, [Parent, job, Child], [], [], []), _vm);
        var view = Summary(db);
        Assert.True(view.Partial);
        Assert.Equal("limited", Assert.Single(view.Sources).Status);
        Assert.Equal(Child.ProcessStartKey, Assert.Single(view.Findings).ProcessStartKey);
    }

    [Fact]
    public void ReopeningDoesNotJoinAnUnfinishedGraphAcrossTheInterruption()
    {
        using (var db = Open(Transfer("path")))
        {
            db.MergeGuestBatch(null, new(1, [Parent], [Write], [], []), _vm);
            Assert.Empty(Summary(db).Findings);
        }
        using var reopened = Open();
        reopened.MergeGuestBatch(null, new(3, [Parent, Child], [Read], [Save], []), _vm);
        var view = Summary(reopened);
        Assert.True(view.Partial);
        Assert.Empty(view.Findings);
    }
}
