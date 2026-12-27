using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class OpenRuleServiceTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("OpenRuleTests-").FullName;
    private readonly Guid _vm = Guid.NewGuid();
    private static readonly DateTimeOffset Start = DateTimeOffset.Parse("2026-04-18T14:00:00Z",
        System.Globalization.CultureInfo.InvariantCulture);

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private SandboxTelemetryDatabase Open(DetectionProfile? rules = null) =>
        new("example", "Example", Path.Combine(_root, "summary.db"), rules: rules ?? DetectionProfile.Load(_root));

    private static BehaviorRuleSummary Summary(SandboxTelemetryDatabase db) =>
        Assert.IsType<BehaviorRuleSummary>(db.GetSummary(null, true, true, false).BehaviorRules);

    private static TelemetryRegistryEvent Policy(long seq, string? preview) =>
        new(seq, Start.AddSeconds(seq), "SetValue",
            @"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System",
            "DisableTaskMgr", preview, "example.exe", 9, ProcessStartKey: 99);

    [Fact]
    public void CorrectingAParentPidCannotCarryOverThePreviousParentsGeneration()
    {
        var child = new TelemetryProcessRecord(51, 50, "viewer.exe", null, null, Start,
            ProcessStartKey: 502, ParentProcessStartKey: 501);
        using var db = Open();

        void Merge(int parent, ulong key, int expectedParent, ulong expectedKey)
        {
            var row = child with { ParentProcessId = parent, ParentProcessStartKey = key };
            db.MergeGuestBatch(null, new(0, [row], [], [], []), _vm);
            var stored = Assert.Single(db.GetSummary(null, true, true, false).GraphProcesses);
            Assert.Equal(expectedParent, stored.ParentProcessId);
            Assert.Equal(expectedKey, stored.ParentProcessStartKey);
        }

        Merge(50, 501, 50, 501);
        Merge(50, 0, 50, 501);
        Merge(52, 0, 52, 0);
        Merge(52, 503, 52, 503);
        Merge(0, 501, 52, 503);
    }

    [Fact]
    public void MixedProfilePersistsOneGraphAndOneWriteThenChildSequence()
    {
        string folder = Directory.CreateDirectory(Path.Combine(_root, "detection")).FullName;
        File.WriteAllText(Path.Combine(folder, "engines.json"), """
            {"version":1,"sources":[{"bundle":"system"},{"id":"local","file":"personal.json"}]}
            """);
        File.WriteAllText(Path.Combine(folder, "personal.json"), """
            {"version":2,"rules":[
              {"id":"chain","title":"Write and start","withinSeconds":15,"sequence":[
                {"event":"file.write","where":{"path|glob":"*.txt"}},
                {"event":"process.start","relation":"child","where":{"process":"viewer.exe"}}]},
              {"id":"tree","title":"Parent and child","withinSeconds":15,"graph":{
                "nodes":[{"where":{"process":"editor.exe"}},{"where":{"process":"viewer.exe"}}],
                "edges":[{"parent":0,"child":1,"relation":"child"}]}}]}
            """);
        var root = new TelemetryProcessRecord(50, 0, "editor.exe", null, null, Start, ProcessStartKey: 501);
        var child = new TelemetryProcessRecord(51, 50, "viewer.exe", null, null, Start.AddSeconds(2),
            ProcessStartKey: 502, ParentProcessStartKey: 501);
        var file = new TelemetryFileEvent(1, Start.AddSeconds(1), "Modified", @"C:\demo.txt", "editor.exe", 50,
            ProcessStartKey: 501);
        GuestTelemetryBatch page = new(1, [child, root], [file], [], []);
        using (var db = Open())
        {
            db.MergeGuestBatch(null, page, _vm);
            db.MergeGuestBatch(null, page, _vm);
            var view = Summary(db);
            Assert.Equal(2, view.Sources.Length);
            Assert.Equal(["chain", "tree"], view.Findings.Select(row => row.Group).Order(StringComparer.Ordinal));
            Assert.All(view.Findings, row => Assert.Equal(1, row.Occurrences));
        }
        using var resumed = Open();
        resumed.MergeGuestBatch(null, page, _vm);
        Assert.Equal(2, Summary(resumed).Findings.Sum(row => row.Occurrences));
    }

    [Fact]
    public void FileRateReportsOnceAcrossPollsAndPersistsItsTerminalWrite()
    {
        string folder = Directory.CreateDirectory(Path.Combine(_root, "detection")).FullName;
        File.WriteAllText(Path.Combine(folder, "engines.json"), """
            {"version":1,"sources":[{"id":"local","file":"personal.json"}]}
            """);
        File.WriteAllText(Path.Combine(folder, "personal.json"), """
            {"version":2,"lists":{"documents":["txt"]},"rules":[
              {"id":"burst","title":"Two report writes","fileRate":{
                "activity":"write","extensions":"documents","tier":0,"count":2,"withinMilliseconds":2000}}]}
            """);
        GuestTelemetryBatch Page(int sequence) => new(sequence, [],
            [new(sequence, Start.AddSeconds(sequence), "Modified", @"C:\report.txt", "editor.exe", 50,
                SizeBytes: 20, ProcessStartKey: 501)], [], []);
        using (var db = Open())
        {
            db.MergeGuestBatch(null, Page(1), _vm);
            db.MergeGuestBatch(null, Page(1), _vm);
            Assert.Empty(Summary(db).Findings);
            db.MergeGuestBatch(null, Page(2), _vm);
            db.MergeGuestBatch(null, Page(3), _vm);
            var hit = Assert.Single(Summary(db).Findings);
            Assert.Equal("burst", hit.Group);
            Assert.Equal(1, hit.Occurrences);
            Assert.Equal(2, hit.GuestSequence);
        }
        using var resumed = Open();
        resumed.MergeGuestBatch(null, Page(4), _vm);
        resumed.MergeGuestBatch(null, Page(5), _vm);
        Assert.Equal(1, Assert.Single(Summary(resumed).Findings).Occurrences);
    }

    private static GuestTelemetryBatch Example() =>
        new(3, [new(7, 0, "whoami.exe", @"C:\Windows\System32\whoami.exe", "whoami.exe", Start, ProcessStartKey: 42)],
            [new(2, Start.AddSeconds(2), TelemetryFileEvent.ReadRequestAction,
                @"C:\Demo\example.txt", "example.exe", 9, ProcessStartKey: 99)],
            [Policy(1, "0x00000001 (1)"), Policy(3, "0x00000000 (0)")], []);

    [Fact]
    public void PollReplayAndReopenRetainStrongestWitnessWithoutDoubleCounting()
    {
        using (var db = Open())
        {
            Assert.Equal("waiting", Summary(db).Status);
            db.MergeGuestBatch(null, Example(), _vm);
            db.MergeGuestBatch(null, Example(), _vm);
            var snapshot = db.GetSummary(null, true, true, false);
            Assert.Equal(0, snapshot.ArtifactCount);
            Assert.Equal(1, snapshot.FileCount);
            var view = Summary(db);
            Assert.Equal("active", view.Status);
            Assert.Equal(219, view.Sources.Sum(s => s.Enabled));
            Assert.Equal(1, Assert.Single(view.Findings, f => f.Group == "Behmon.A.identity").Occurrences);
            var hit = Assert.Single(view.Findings, f => f.Group == "Behmon.B.jokeware");
            Assert.Equal(2, hit.Occurrences);
            Assert.Equal("suspicious", hit.Severity);
            Assert.Equal(1, hit.GuestSequence);
            Assert.Equal(2L, hit.EvidenceSequence);
            Assert.Equal(Start.AddSeconds(1), hit.WitnessUtc);
            Assert.Equal(Start.AddSeconds(3), hit.LastUtc);
            Assert.Contains("Behmon.B.jokeware.taskmgr-restrict", hit.MemberIds);
        }
        using var restored = Open();
        Assert.Equal(2, Summary(restored).Findings.Length);
        restored.MergeGuestBatch(null, Example(), _vm);
        var reopened = Summary(restored);
        Assert.True(reopened.Partial);
        Assert.Equal(3, reopened.Findings.Sum(f => f.Occurrences));
        restored.MergeGuestBatch(null, new(0, [], [], [], []), Guid.NewGuid());
        Assert.Empty(Summary(restored).Findings);
    }

    [Fact]
    public void ResumeAdmitsSameTickAndEarlierProcessesAndEnrichesKnownOnes()
    {
        var original = Example().Processes[0] with { CommandLine = null };
        using (var first = Open())
        {
            first.MergeGuestBatch(null, new(0, [original], [], [], []), _vm);
            Assert.Equal(1, Assert.Single(Summary(first).Findings).Occurrences);
        }

        using var resumed = Open();
        var enriched = original with { CommandLine = "whoami.exe Microsoft-Windows-Sysmon/Operational" };
        var other = original with { ProcessId = 8, ProcessStartKey = 43 };
        var earlier = original with { ProcessId = 9, ProcessStartKey = 44, StartedAtUtc = Start.AddSeconds(-1) };
        GuestTelemetryBatch page = new(0, [enriched, other, earlier], [], [], []);
        resumed.MergeGuestBatch(null, page, _vm);
        resumed.MergeGuestBatch(null, page, _vm);
        var view = Summary(resumed);
        Assert.True(view.Partial);
        Assert.Equal(3, Assert.Single(view.Findings, row => row.Group == "Behmon.A.identity").Occurrences);
        Assert.Equal(1, Assert.Single(view.Findings, row => row.Group == "Behmon.C.sysmoncheck").Occurrences);
    }

    [Fact]
    public void NewSelectionInTheMiddleOfARunHasIncompleteHistory()
    {
        var profile = DetectionProfile.Load(_root);
        Assert.False(profile.CaptureFileReads);
        using (var db = Open())
        {
            db.MergeGuestBatch(null, Example(), _vm);
        }
        using var resumed = Open(new([profile.Sources[1]]));
        resumed.MergeGuestBatch(null, new(4, [], [], [Policy(4, null)], []), _vm);
        var view = Summary(resumed);
        Assert.Equal("partial", Assert.Single(view.Sources).Status);
        Assert.Equal(1, Assert.Single(view.Findings).Occurrences);
    }

    [Fact]
    public void MissingFieldsAndDeliveryGapsPreserveIndependentEvidence()
    {
        using var db = Open();
        db.MergeGuestBatch(null, new(5, [], [], [Policy(5, null)], []), _vm);
        var view = Summary(db);
        Assert.True(view.Partial);
        Assert.All(view.Sources, s => Assert.Equal("partial", s.Status));
        Assert.Equal("info", Assert.Single(view.Findings).Severity);
    }

    [Fact]
    public void ExplicitProfileLoadsLocalAndEmbeddedRulesTogether()
    {
        string folder = Directory.CreateDirectory(Path.Combine(_root, "detection")).FullName;
        File.WriteAllText(Path.Combine(folder, "engines.json"), """
            {"version":1,"captureFileReads":true,"sources":[{"bundle":"system"},{"id":"personal","file":"mine.json"}]}
            """);
        File.WriteAllText(Path.Combine(folder, "mine.json"), """
            {"version":1,"rules":[{"id":"personal.read","event":"file.read","title":"Example read",
              "where":{"path|endsWith":"\\example.txt"}}]}
            """);
        Sandvisor.Core.Interop.DirectoryAclHelper.EnsureAdminOnlyDirectoryAtomically(_root,
            quarantineUntrustedExisting: false, takeOwnershipIfExistingRealDirectory: true);
        var profile = DetectionProfile.Load(_root);
        Assert.False(profile.Invalid);
        Assert.Equal(2, profile.Sources.Count);
        Assert.True(profile.CaptureFileReads);
        Assert.True(profile.Sources[1].Rules.UsesFileReads);
        using var db = Open(profile);
        db.MergeGuestBatch(null, Example(), _vm);
        var view = Summary(db);
        Assert.Equal(2, view.Findings.Length);
        var read = Assert.Single(view.Findings, item => item.Source == "personal");
        Assert.Equal("personal.read", read.Group);
        Assert.False(read.Grouped);
        Assert.Equal(1L, read.EvidenceSequence);
        Assert.Equal(2L, read.GuestSequence);
    }

    [Fact]
    public void DisabledIntervalClearsThePreviousSummary()
    {
        using (var first = Open())
        {
            first.MergeGuestBatch(null, Example(), _vm);
            Assert.NotEmpty(Summary(first).Findings);
        }
        using (var disabled = Open(new([])))
        {
            disabled.MergeGuestBatch(null, new(4, [], [], [Policy(4, null)], []), _vm);
        }
        using var next = Open();
        Assert.Equal("waiting", Summary(next).Status);
    }

    [Fact]
    public void AgentRestartAndProfileChangeDoNotReusePriorEvidence()
    {
        var profile = DetectionProfile.Load(_root);
        using (var first = Open(profile))
        {
            first.MergeGuestBatch(null, Example() with { AgentInstanceId = Guid.NewGuid().ToString("D") }, _vm);
            Assert.NotEmpty(Summary(first).Findings);
        }
        using (var other = Open(new([profile.Sources[0]])))
        {
            Assert.Equal("waiting", Summary(other).Status);
        }
        using var resumed = Open(profile);
        resumed.ResetGuestCursorForAgentRestart(Guid.NewGuid().ToString("D"));
        Assert.Empty(Summary(resumed).Findings);
    }

    [Theory]
    [InlineData(true, "unavailable", true)]
    [InlineData(false, "off", false)]
    public void DisabledOrInvalidRulesNeverStopTelemetry(bool invalid, string status, bool partial)
    {
        using var db = Open(new([], invalid));
        db.MergeGuestBatch(null, Example(), _vm);
        Assert.Equal(2, db.GetSummary(null, true, true, false).RegistryCount);
        Assert.Equal(status, Summary(db).Status);
        Assert.Equal(partial, Summary(db).Partial);
        Assert.Empty(Summary(db).Findings);
    }

    [Theory]
    [InlineData("""[{"bundle":"system"},{"bundle":"System"}]""")]
    [InlineData("""[{"id":"mine","file":"../custom.json"}]""")]
    [InlineData("""[{"bundle":"unknown"}]""")]
    [InlineData("""[{"bundle":"community","id":"other"}]""")]
    public void InvalidSelectionNeverFallsBackToDefaults(string items)
    {
        string dir = Directory.CreateDirectory(Path.Combine(_root, "detection")).FullName;
        File.WriteAllText(Path.Combine(dir, "engines.json"), "{\"version\":1,\"sources\":" + items + "}");
        var profile = DetectionProfile.Load(_root);
        Assert.True(profile.Invalid);
        Assert.Empty(profile.Sources);
    }
}
