using System.Text.Json;
using Sandvisor.Analysis;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InspectorCategoryPredictionTests
{
    private static readonly Guid s_runA = Guid.Parse("11111111-2222-4333-8444-555555555501");
    private static readonly Guid s_runB = Guid.Parse("11111111-2222-4333-8444-555555555502");
    private static readonly Guid s_epoch1 = Guid.Parse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeee1");
    private static readonly Guid s_epoch2 = Guid.Parse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeee2");
    private static readonly DateTimeOffset s_baseUtc = new(2026, 4, 1, 0, 0, 0, TimeSpan.Zero);

    private const string ActorA = "actor-a001";
    private const string ActorB = "actor-b002";
    private const string ActorC = "actor-c003";

    private static ObservationSlice MakeSlice(
        int index,
        IReadOnlyList<BehaviorSignal>? signals = null,
        bool partial = false,
        Guid? run = null,
        Guid? epoch = null,
        int processStarts = 1,
        int fileReads = 0,
        int fileWrites = 0,
        int renames = 0,
        int registryChanges = 0,
        int connections = 0) =>
        new(
            Run: run ?? s_runA,
            Epoch: epoch ?? s_epoch1,
            Index: index,
            EndUtc: s_baseUtc.AddSeconds(index * 5),
            Partial: partial,
            ProcessStarts: processStarts,
            FileReads: fileReads,
            FileWrites: fileWrites,
            Renames: renames,
            RegistryChanges: registryChanges,
            Connections: connections,
            Signals: signals ?? []);

    private static BehaviorSignal MakeSignal(
        string reference,
        string actor,
        string code,
        string kind,
        int count = 1,
        bool suspicious = false,
        IReadOnlyList<string>? techniques = null) =>
        new(reference, actor, code, kind, count, suspicious, techniques ?? []);

    private static AxisPrediction Axis(CategoryPredictionSnapshot snapshot, BehaviorCategoryAxis axis) =>
        snapshot.Axes.Single(a => a.Axis == axis);

    private static CategoryPredictionReport Predict(IReadOnlyList<ObservationSlice> slices) =>
        BehaviorCategories.Predict(slices, TestContext.Current.CancellationToken);

    [Fact]
    public void EmptyAndNoSignalSlicesRemainUnknownWithCanonicalTwelveAxes()
    {
        BehaviorCategoryAxis[] expectedOrder =
        [
            BehaviorCategoryAxis.Installer,
            BehaviorCategoryAxis.Updater,
            BehaviorCategoryAxis.Browser,
            BehaviorCategoryAxis.Developer,
            BehaviorCategoryAxis.Utility,
            BehaviorCategoryAxis.Office,
            BehaviorCategoryAxis.Stealer,
            BehaviorCategoryAxis.Ransomware,
            BehaviorCategoryAxis.Backdoor,
            BehaviorCategoryAxis.Miner,
            BehaviorCategoryAxis.Worm,
            BehaviorCategoryAxis.Loader,
        ];
        Assert.Equal(expectedOrder, BehaviorCategories.RadarAxes);

        Func<IReadOnlyList<ObservationSlice>, CategoryPredictionReport> oneArgPredict = BehaviorCategories.Predict;
        CategoryPredictionReport empty = oneArgPredict([]);
        Assert.Equal(BehaviorCategories.ModelSchema, empty.ModelSchema);
        Assert.Equal(BehaviorCategories.ModelVersion, empty.ModelVersion);
        Assert.Equal(CoverageQuality.Empty, empty.RunSummary.Coverage);
        Assert.Empty(empty.Slices);
        Assert.Empty(empty.RunSummary.ActiveAxes);
        Assert.Equal(12, empty.RunSummary.Axes.Count);
        Assert.All(empty.RunSummary.Axes, static a =>
        {
            Assert.Equal(PredictionLevel.Unknown, a.Level);
            Assert.Equal(0, a.RadarScore);
            Assert.True(a.IsUnknown);
            Assert.Empty(a.Evidence);
            Assert.False(string.IsNullOrWhiteSpace(a.Caveat));
        });

        // High raw counters alone (10,000 generic reads, writes, connections) never imply theft or any category.
        CategoryPredictionReport quietCounts = Predict(
        [
            MakeSlice(1, fileReads: 10_000, fileWrites: 500, renames: 25, registryChanges: 200, connections: 80),
        ]);
        Assert.Equal(CoverageQuality.Empty, quietCounts.RunSummary.Coverage);
        Assert.Empty(quietCounts.RunSummary.ActiveAxes);
        Assert.All(quietCounts.RunSummary.Axes, static a =>
        {
            Assert.Equal(PredictionLevel.Unknown, a.Level);
            Assert.Equal(0, a.RadarScore);
        });
    }

    [Fact]
    public void GenericReadsAndSingleCredentialReadNeverEstablishStealerWhileCorroboratedAccessDoes()
    {
        // 1. Generic reads + archiving alone must leave Stealer Unknown.
        CategoryPredictionReport archiveOnly = Predict(
        [
            MakeSlice(1, fileReads: 5_000, signals:
            [
                MakeSignal("ref-1", ActorA, "Behmon.A.archivechild.temp", "file.write", suspicious: true),
            ]),
        ]);
        AxisPrediction archiveStealer = Axis(archiveOnly.RunSummary, BehaviorCategoryAxis.Stealer);
        Assert.Equal(PredictionLevel.Unknown, archiveStealer.Level);
        Assert.Equal(0, archiveStealer.RadarScore);
        Assert.Equal(PredictionLevel.Moderate, Axis(archiveOnly.RunSummary, BehaviorCategoryAxis.Loader).Level);

        // 2. Single credential-store read with caller-tampered Suspicious=true and bogus technique stays Low and strips fake technique.
        CategoryPredictionReport singleRead = Predict(
        [
            MakeSlice(1, fileReads: 200, signals:
            [
                MakeSignal("ref-2", ActorA, "Behmon.A.credentialstore.read", "file.read", count: 50, suspicious: true, techniques: ["T9999"]),
            ]),
        ]);
        AxisPrediction readStealer = Axis(singleRead.RunSummary, BehaviorCategoryAxis.Stealer);
        Assert.Equal(PredictionLevel.Low, readStealer.Level);
        Assert.Equal(15, readStealer.RadarScore);
        Assert.Single(readStealer.Evidence);
        Assert.Empty(readStealer.Evidence[0].Techniques);
        Assert.Contains("does not establish credential theft", readStealer.Caveat, StringComparison.OrdinalIgnoreCase);

        // 3. Same-actor corroborated SAM hive write + credential read + archive staging reaches High Stealer.
        CategoryPredictionReport corroborated = Predict(
        [
            MakeSlice(1, signals:
            [
                MakeSignal("ref-10", ActorA, "Behmon.A.accounthive.write", "file.write", suspicious: true),
                MakeSignal("ref-11", ActorA, "Behmon.A.credentialstore.read", "file.read"),
            ]),
            MakeSlice(2, signals:
            [
                MakeSignal("ref-12", ActorA, "Behmon.A.archivechild.temp", "file.write", suspicious: true),
            ]),
        ]);
        AxisPrediction highStealer = Axis(corroborated.RunSummary, BehaviorCategoryAxis.Stealer);
        Assert.Equal(PredictionLevel.High, highStealer.Level);
        Assert.Equal(80, highStealer.RadarScore);
        Assert.Equal(ActorA, highStealer.LeadActor);
        Assert.Equal(3, highStealer.Evidence.Count);
        Assert.Contains(highStealer.Evidence, static e => e.RuleCode == "Behmon.A.accounthive.write" && e.Techniques.Count == 0);

        // Unsupported axes remain Unknown even during rich corroborated activity.
        foreach (BehaviorCategoryAxis unsupported in new[] { BehaviorCategoryAxis.Office, BehaviorCategoryAxis.Miner, BehaviorCategoryAxis.Worm })
        {
            AxisPrediction pred = Axis(corroborated.RunSummary, unsupported);
            Assert.Equal(PredictionLevel.Unknown, pred.Level);
            Assert.False(pred.HasDirectApprovedSignals);
            Assert.Equal(0, pred.RadarScore);
        }
    }

    [Fact]
    public void MultiLabelPredictionsCoverWorkloadAndThreatProfilesWithEvidenceLinks()
    {
        // Workload profile: Installer + Updater + Browser + Developer + Utility across separate actors.
        CategoryPredictionReport workloads = Predict(
        [
            MakeSlice(1, signals:
            [
                MakeSignal("w-1", ActorA, "Behmon.A.deployment.launch", "process.start"),
                MakeSignal("w-2", ActorA, "Behmon.B.services.image", "registry.set"),
                MakeSignal("w-3", ActorA, "Behmon.B.shell.handlers", "registry.set"),
                MakeSignal("w-4", ActorB, "Behmon.B.updates.source", "registry.set"),
                MakeSignal("w-5", ActorB, "Behmon.B.updates.automatic", "registry.set"),
                MakeSignal("w-6", ActorB, "Behmon.B.updates.reboot", "registry.set"),
                MakeSignal("w-7", ActorC, "Behmon.A.compiler.launch", "process.start"),
                MakeSignal("w-8", ActorC, "Behmon.B.environment.profiler", "registry.set"),
                MakeSignal("w-9", ActorC, "Behmon.B.diagnostic.folder", "registry.set"),
            ]),
            MakeSlice(2, signals:
            [
                MakeSignal("w-10", "actor-br01", "Behmon.A.browserhelper.create", "registry.createKey"),
                MakeSignal("w-11", "actor-br01", "Behmon.B.browser.proxy", "registry.set"),
                MakeSignal("w-12", "actor-ut01", "Behmon.A.discovery.inventory", "process.start"),
                MakeSignal("w-13", "actor-ut01", "Behmon.A.networkdiscovery.utility", "process.start"),
                MakeSignal("w-14", "actor-ut01", "Behmon.A.backup.disk", "registry.set"),
            ]),
        ]);

        Assert.Equal(CoverageQuality.Complete, workloads.RunSummary.Coverage);
        Assert.Equal(PredictionLevel.High, Axis(workloads.RunSummary, BehaviorCategoryAxis.Installer).Level);
        Assert.Equal(PredictionLevel.High, Axis(workloads.RunSummary, BehaviorCategoryAxis.Updater).Level);
        Assert.Equal(PredictionLevel.Moderate, Axis(workloads.RunSummary, BehaviorCategoryAxis.Browser).Level);
        Assert.Equal(PredictionLevel.High, Axis(workloads.RunSummary, BehaviorCategoryAxis.Developer).Level);
        Assert.Equal(PredictionLevel.High, Axis(workloads.RunSummary, BehaviorCategoryAxis.Utility).Level);
        Assert.Equal(PredictionLevel.Unknown, Axis(workloads.RunSummary, BehaviorCategoryAxis.Ransomware).Level);
        Assert.Equal(PredictionLevel.Unknown, Axis(workloads.RunSummary, BehaviorCategoryAxis.Stealer).Level);

        // Multi-label threat profile: Ransomware + Backdoor + Loader on distinct and shared actors.
        CategoryPredictionReport threats = Predict(
        [
            MakeSlice(1, signals:
            [
                MakeSignal("t-1", ActorA, "Behmon.C.renameburst.distinct", "file.rename"),
                MakeSignal("t-2", ActorA, "Behmon.A.safemoderemoval.key", "registry.deleteKey"),
                MakeSignal("t-3", ActorA, "Behmon.B.restrictions.paired", "registry.set", suspicious: true),
                MakeSignal("t-4", ActorB, "Behmon.A.moduleinjection.launch", "process.start", suspicious: true),
                MakeSignal("t-5", ActorB, "Behmon.B.execution.appinit", "registry.set", suspicious: true),
                MakeSignal("t-6", ActorB, "Behmon.B.logon.notify", "registry.set", suspicious: true),
                MakeSignal("t-7", ActorB, "Behmon.C.sysmonsettings.disable", "registry.set", suspicious: true),
            ]),
        ]);

        Assert.Equal(PredictionLevel.High, Axis(threats.RunSummary, BehaviorCategoryAxis.Ransomware).Level);
        Assert.Equal(95, Axis(threats.RunSummary, BehaviorCategoryAxis.Ransomware).RadarScore);
        Assert.Equal(PredictionLevel.High, Axis(threats.RunSummary, BehaviorCategoryAxis.Loader).Level);
        Assert.Equal(PredictionLevel.High, Axis(threats.RunSummary, BehaviorCategoryAxis.Backdoor).Level);
        Assert.Contains(BehaviorCategoryAxis.Ransomware, threats.RunSummary.ActiveAxes);
        Assert.Contains(BehaviorCategoryAxis.Loader, threats.RunSummary.ActiveAxes);
        Assert.Contains(BehaviorCategoryAxis.Backdoor, threats.RunSummary.ActiveAxes);
    }

    [Fact]
    public void DuplicateReferencesHighCountsAndSameFeatureVariantsNeverInflateScore()
    {
        CategoryPredictionReport report = Predict(
        [
            MakeSlice(1, signals:
            [
                // Exact same Reference replayed twice + high Count=500 + 3 sibling startup-folder rules in same feature group.
                MakeSignal("dup-1", ActorA, "Behmon.B.autostart.folder-create", "file.create", count: 500),
                MakeSignal("dup-1", ActorA, "Behmon.B.autostart.folder-create", "file.create", count: 500),
                MakeSignal("dup-2", ActorA, "Behmon.B.autostart.folder-write", "file.write", count: 250),
                MakeSignal("dup-3", ActorA, "Behmon.B.autostart.folder-rename", "file.rename", count: 100),
                // Multiple backup-settings rules collapse into one utility.backup_recovery feature (+25).
                MakeSignal("bak-1", ActorA, "Behmon.A.backup.disk", "registry.set"),
                MakeSignal("bak-2", ActorA, "Behmon.A.backup.network", "registry.set"),
                MakeSignal("bak-3", ActorA, "Behmon.A.backup.optical", "registry.set"),
                MakeSignal("bak-4", ActorA, "Behmon.A.recovery.setup", "registry.set"),
            ]),
            MakeSlice(2, signals:
            [
                // Cross-slice replay of dup-1 must also be deduplicated.
                MakeSignal("dup-1", ActorA, "Behmon.B.autostart.folder-create", "file.create", count: 500),
            ]),
        ]);

        Assert.Equal(2, report.RunSummary.DuplicateReferencesSkipped);
        Assert.Equal(PredictionLevel.Low, Axis(report.RunSummary, BehaviorCategoryAxis.Backdoor).Level);
        Assert.Equal(15, Axis(report.RunSummary, BehaviorCategoryAxis.Backdoor).RadarScore);
        Assert.Single(Axis(report.RunSummary, BehaviorCategoryAxis.Backdoor).Evidence);

        Assert.Equal(PredictionLevel.Low, Axis(report.RunSummary, BehaviorCategoryAxis.Utility).Level);
        Assert.Equal(25, Axis(report.RunSummary, BehaviorCategoryAxis.Utility).RadarScore);
        Assert.Single(Axis(report.RunSummary, BehaviorCategoryAxis.Utility).Evidence);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void OverlappingRenameCountsKeepOnlyTheStrongerWitness(bool distinctFirst)
    {
        var total = MakeSignal("total", ActorA, "Behmon.C.renameburst.documents", "file.rename");
        var distinct = MakeSignal("distinct", ActorA, "Behmon.C.renameburst.distinct", "file.rename");
        BehaviorSignal[] signals = distinctFirst ? [distinct, total] : [total, distinct];
        var report = Predict([MakeSlice(1, signals, renames: 12)]);

        Assert.Equal(2, report.RunSummary.SignalsEvaluated);
        AxisPrediction ransomware = Axis(report.RunSummary, BehaviorCategoryAxis.Ransomware);
        Assert.Equal(PredictionLevel.Low, ransomware.Level);
        Assert.Equal(35, ransomware.RadarScore);
        var evidence = Assert.Single(ransomware.Evidence);
        Assert.Equal("ransomware.rename_burst", evidence.FeatureId);
        Assert.Equal(distinct.Reference, evidence.SignalReference);
    }

    [Fact]
    public void ShellFolderLocationAloneDoesNotImplyExtensionInstallation()
    {
        var location = MakeSignal("folder", ActorA, "Behmon.B.shell.folders", "registry.set");
        var report = Predict([MakeSlice(1, [location], registryChanges: 1)]);
        Assert.Equal(1, report.RunSummary.SignalsEvaluated);
        Assert.Equal(PredictionLevel.Unknown, Axis(report.RunSummary, BehaviorCategoryAxis.Installer).Level);
    }

    [Fact]
    public void UnrelatedActorsNeverCombineToTriggerOrElevateCategory()
    {
        // Actor A renames documents, unrelated Actor B deletes Safe Mode key, unrelated Actor C restricts tools.
        // Actor A reads credential store, unrelated Actor B writes credential store.
        CategoryPredictionReport report = Predict(
        [
            MakeSlice(1, signals:
            [
                MakeSignal("u-1", ActorA, "Behmon.C.renameburst.distinct", "file.rename"),
                MakeSignal("u-2", ActorB, "Behmon.A.safemoderemoval.key", "registry.deleteKey"),
                MakeSignal("u-3", ActorC, "Behmon.B.restrictions.paired", "registry.set", suspicious: true),
                MakeSignal("u-4", ActorA, "Behmon.A.credentialstore.read", "file.read"),
                MakeSignal("u-5", ActorB, "Behmon.A.credentialstore.write", "file.write"),
            ]),
        ]);

        AxisPrediction ransomware = Axis(report.RunSummary, BehaviorCategoryAxis.Ransomware);
        Assert.Equal(PredictionLevel.Low, ransomware.Level);
        Assert.Equal(35, ransomware.RadarScore);
        Assert.Single(ransomware.Evidence);

        AxisPrediction stealer = Axis(report.RunSummary, BehaviorCategoryAxis.Stealer);
        Assert.Equal(PredictionLevel.Low, stealer.Level);
        Assert.Equal(30, stealer.RadarScore);
        Assert.Equal(ActorB, stealer.LeadActor);
        Assert.Single(stealer.Evidence);
    }

    [Fact]
    public void GapsEpochChangesPartialSlicesAndInvalidSignalsFailClosedAndPreventCrossGapCorroboration()
    {
        // 1. Missing slice 2 (Index 1 -> 3) resets continuity segment: Slice 1 + Slice 3 on Actor A cannot combine to High.
        CategoryPredictionReport gapped = Predict(
        [
            MakeSlice(1, signals:
            [
                MakeSignal("g-1", ActorA, "Behmon.C.renameburst.distinct", "file.rename"),
            ]),
            MakeSlice(3, signals:
            [
                MakeSignal("g-2", ActorA, "Behmon.A.safemoderemoval.key", "registry.deleteKey"),
                MakeSignal("g-3", ActorA, "Behmon.B.restrictions.paired", "registry.set", suspicious: true),
            ]),
        ]);

        Assert.Equal(CoverageQuality.Gapped, gapped.RunSummary.Coverage);
        Assert.True(gapped.RunSummary.HasGaps);
        Assert.Contains("slice_index_gap", gapped.RunSummary.GapReasons);
        AxisPrediction gapRansom = Axis(gapped.RunSummary, BehaviorCategoryAxis.Ransomware);
        Assert.Equal(PredictionLevel.Moderate, gapRansom.Level);
        Assert.Equal(60, gapRansom.RadarScore);
        Assert.Equal(2, gapRansom.Evidence.Count); // Only Slice 3's two features; Slice 1 never bridged the gap!

        // 2. Epoch rotation resets actor continuity across reboots.
        CategoryPredictionReport rotated = Predict(
        [
            MakeSlice(1, epoch: s_epoch1, signals:
            [
                MakeSignal("e-1", ActorA, "Behmon.A.accounthive.write", "file.write", suspicious: true),
            ]),
            MakeSlice(2, epoch: s_epoch2, signals:
            [
                MakeSignal("e-2", ActorA, "Behmon.A.credentialstore.read", "file.read"),
                MakeSignal("e-3", ActorA, "Behmon.A.archivechild.temp", "file.write", suspicious: true),
            ]),
        ]);
        Assert.Equal(CoverageQuality.Gapped, rotated.RunSummary.Coverage);
        Assert.Contains("epoch_changed", rotated.RunSummary.GapReasons);
        Assert.Equal(PredictionLevel.Moderate, Axis(rotated.RunSummary, BehaviorCategoryAxis.Stealer).Level);
        Assert.Equal(45, Axis(rotated.RunSummary, BehaviorCategoryAxis.Stealer).RadarScore);

        // 3. Partial slice isolates loss segment: Slice 1 (clean) + Slice 2 (Partial) + Slice 3 (clean)
        //    must NEVER bridge Slice 1's evidence across Slice 2 to corroborate Slice 3.
        CategoryPredictionReport partialBridge = Predict(
        [
            MakeSlice(1, signals:
            [
                MakeSignal("pb-1", ActorA, "Behmon.C.renameburst.distinct", "file.rename"),
            ]),
            MakeSlice(2, partial: true, signals: []),
            MakeSlice(3, signals:
            [
                MakeSignal("pb-2", ActorA, "Behmon.A.safemoderemoval.key", "registry.deleteKey"),
                MakeSignal("pb-3", ActorA, "Behmon.B.restrictions.paired", "registry.set", suspicious: true),
            ]),
        ]);
        AxisPrediction bridgedRansom = Axis(partialBridge.RunSummary, BehaviorCategoryAxis.Ransomware);
        Assert.Equal(CoverageQuality.Partial, partialBridge.RunSummary.Coverage);
        Assert.Equal(PredictionLevel.Moderate, bridgedRansom.Level);
        Assert.Equal(60, bridgedRansom.RadarScore);
        Assert.Equal(2, bridgedRansom.Evidence.Count); // Only Slice 3; Slice 1 could not cross partial Slice 2!

        // 4. Partial slice caps High threat prediction to Moderate (<= 60) with CappedByGap=true.
        CategoryPredictionReport partialHigh = Predict(
        [
            MakeSlice(1, partial: true, signals:
            [
                MakeSignal("p-1", ActorA, "Behmon.C.renameburst.distinct", "file.rename"),
                MakeSignal("p-2", ActorA, "Behmon.A.safemoderemoval.key", "registry.deleteKey"),
                MakeSignal("p-3", ActorA, "Behmon.B.restrictions.paired", "registry.set", suspicious: true),
            ]),
        ]);
        AxisPrediction cappedRansom = Axis(partialHigh.RunSummary, BehaviorCategoryAxis.Ransomware);
        Assert.Equal(CoverageQuality.Partial, partialHigh.RunSummary.Coverage);
        Assert.Equal(PredictionLevel.Moderate, cappedRansom.Level);
        Assert.Equal(60, cappedRansom.RadarScore);
        Assert.True(cappedRansom.CappedByGap);

        // 5. Kind mismatch, unapproved rule code, blank actor, and non-positive Count are rejected fail-closed.
        CategoryPredictionReport invalid = Predict(
        [
            MakeSlice(1, signals:
            [
                MakeSignal("bad-1", ActorA, "Behmon.A.accounthive.write", "file.read", suspicious: true),
                MakeSignal("bad-2", ActorA, "Behmon.Z.fabricated.rule", "process.start", suspicious: true),
                MakeSignal("bad-3", "   ", "Behmon.A.accounthive.write", "file.write", suspicious: true),
                MakeSignal("bad-4", ActorA, "Behmon.A.accounthive.write", "file.write", count: 0, suspicious: true),
            ]),
        ]);
        Assert.Equal(4, invalid.RunSummary.InvalidSignalsRejected);
        Assert.Equal(0, invalid.RunSummary.SignalsEvaluated);
        Assert.Empty(invalid.RunSummary.ActiveAxes);
        Assert.Contains("invalid_or_unapproved_signal_rejected", invalid.RunSummary.GapReasons);

        // 6. Missing Signals list (null!) fails closed with missing_signals_collection gap reason.
        ObservationSlice nullSignalsSlice = MakeSlice(1) with { Signals = null! };
        CategoryPredictionReport missingList = Predict([nullSignalsSlice]);
        Assert.Equal(CoverageQuality.Partial, missingList.RunSummary.Coverage);
        Assert.Contains("missing_signals_collection", missingList.RunSummary.GapReasons);
        Assert.Empty(missingList.RunSummary.ActiveAxes);

        // 7. Invalid signal in Slice 2 isolates loss segment symmetrically: neither Slice 1+2 nor Slice 1+3 combine.
        CategoryPredictionReport invalidIsolates = Predict(
        [
            MakeSlice(1, signals:
            [
                MakeSignal("ii-1", ActorA, "Behmon.C.renameburst.distinct", "file.rename"),
            ]),
            MakeSlice(2, signals:
            [
                MakeSignal("ii-2", ActorA, "Behmon.A.safemoderemoval.key", "registry.deleteKey"),
                MakeSignal("ii-bad", ActorA, "Behmon.Z.unapproved.rule", "registry.set"),
            ]),
            MakeSlice(3, signals:
            [
                MakeSignal("ii-3", ActorA, "Behmon.B.restrictions.paired", "registry.set", suspicious: true),
            ]),
        ]);
        AxisPrediction isolatedRansom = Axis(invalidIsolates.RunSummary, BehaviorCategoryAxis.Ransomware);
        Assert.Equal(CoverageQuality.Partial, invalidIsolates.RunSummary.Coverage);
        Assert.Equal(PredictionLevel.Low, isolatedRansom.Level);
        Assert.Equal(35, isolatedRansom.RadarScore);
        Assert.Single(isolatedRansom.Evidence);

        // 8. Exceeding MaxTrackedActorsPerSegment across contiguous slices caps the segment cleanly
        //    and records actor_table_capped without throwing or losing the incoming slice.
        var slice1Signals = new List<BehaviorSignal>(2_500);
        var slice2Signals = new List<BehaviorSignal>(2_500);
        for (int i = 0; i < 2_500; i++)
        {
            slice1Signals.Add(MakeSignal($"cap1-{i}", $"actor-s1-{i}", "Behmon.A.deployment.launch", "process.start"));
            slice2Signals.Add(MakeSignal($"cap2-{i}", $"actor-s2-{i}", "Behmon.A.deployment.launch", "process.start"));
        }
        CategoryPredictionReport cappedActors = Predict([MakeSlice(1, signals: slice1Signals), MakeSlice(2, signals: slice2Signals)]);
        Assert.Equal(CoverageQuality.Partial, cappedActors.RunSummary.Coverage);
        Assert.Contains("actor_table_capped", cappedActors.RunSummary.GapReasons);
        Assert.Equal(5_000, cappedActors.RunSummary.SignalsEvaluated);
        Assert.True(cappedActors.RunSummary.GapReasons.Count <= BehaviorCategories.MaxGapReasons);
        Assert.All(cappedActors.RunSummary.Axes, static a => Assert.True(a.Evidence.Count <= BehaviorCategories.MaxEvidencePerAxis));
    }

    [Fact]
    public void ConservativeTechniquesForMapsOnlyReviewedSuspiciousOpenV2Rules()
    {
        Assert.Equal(233, BehaviorCategories.ReviewedRuleCount);
        Assert.Equal(29, BehaviorCategories.MappedTechniqueRuleCount);

        Assert.Equal(["T1218.013"], BehaviorCategories.TechniquesFor("Behmon.A.moduleinjection.launch"));
        Assert.Equal(["T1218.013"], BehaviorCategories.TechniquesFor("behmon.a.moduleinjection.launch"));
        Assert.Equal(["T1547.001"], BehaviorCategories.TechniquesFor("Behmon.B.autostart.policy"));
        Assert.Equal(["T1547.001"], BehaviorCategories.TechniquesFor("Behmon.B.autostart.legacy"));
        Assert.Equal(["T1547.001"], BehaviorCategories.TechniquesFor("Behmon.B.startupscript.renamed"));
        Assert.Equal(["T1547"], BehaviorCategories.TechniquesFor("Behmon.B.logon.shell-policy"));
        Assert.Equal(["T1547.004"], BehaviorCategories.TechniquesFor("Behmon.B.logon.extensions"));
        Assert.Equal(["T1547.004"], BehaviorCategories.TechniquesFor("Behmon.B.logon.notify"));
        Assert.Equal(["T1547"], BehaviorCategories.TechniquesFor("Behmon.B.logon.terminal"));
        Assert.Equal(["T1547"], BehaviorCategories.TechniquesFor("Behmon.B.boot.session"));
        Assert.Equal(["T1547"], BehaviorCategories.TechniquesFor("Behmon.B.authentication.packages"));
        Assert.Equal(["T1547.005"], BehaviorCategories.TechniquesFor("Behmon.B.authentication.providers"));
        Assert.Equal(["T1556"], BehaviorCategories.TechniquesFor("Behmon.B.authentication.registration"));
        Assert.Equal(["T1546.001"], BehaviorCategories.TechniquesFor("Behmon.B.execution.association"));
        Assert.Equal(["T1546.010"], BehaviorCategories.TechniquesFor("Behmon.B.execution.appinit"));
        Assert.Equal(["T1546.012"], BehaviorCategories.TechniquesFor("Behmon.B.execution.verifier"));
        Assert.Equal(["T1574"], BehaviorCategories.TechniquesFor("Behmon.B.execution.libraries"));
        Assert.Equal(["T1574"], BehaviorCategories.TechniquesFor("Behmon.B.execution.bits"));
        Assert.Equal(["T1685"], BehaviorCategories.TechniquesFor("Behmon.B.security.integrity-off"));
        Assert.Equal(["T1685"], BehaviorCategories.TechniquesFor("Behmon.B.security.blocklist-off"));
        Assert.Equal(["T1685"], BehaviorCategories.TechniquesFor("Behmon.B.security.logging-off"));
        Assert.Equal(["T1685.005"], BehaviorCategories.TechniquesFor("Behmon.C.sysmonlog.remove"));
        Assert.Equal(["T1685.005"], BehaviorCategories.TechniquesFor("Behmon.C.etwlog.remove"));
        Assert.Equal(["T1685.001"], BehaviorCategories.TechniquesFor("Behmon.C.sysmonsettings.disable"));
        Assert.Equal(["T1685.001"], BehaviorCategories.TechniquesFor("Behmon.C.sysmonsettings.key-removed"));
        Assert.Equal(["T1685.001"], BehaviorCategories.TechniquesFor("Behmon.C.etwsettings.disable"));
        Assert.Equal(["T1685.001"], BehaviorCategories.TechniquesFor("Behmon.C.etwsettings.key-removed"));

        // Returned array must be a defensive copy so caller mutation cannot corrupt catalog state.
        string[] copy = BehaviorCategories.TechniquesFor("Behmon.B.execution.appinit");
        copy[0] = "MUTATED";
        Assert.Equal(["T1546.010"], BehaviorCategories.TechniquesFor("Behmon.B.execution.appinit"));

        // No blanket or unproven claims: account hive write != credential dumping; handler/windir setting != UAC bypass;
        // kiosk/UI policies, informational rules, and unknown IDs all stay unmapped.
        string?[] unmapped =
        [
            null,
            "",
            "   ",
            "Behmon.Unknown.rule",
            "Behmon.A.accounthive.write",
            "Behmon.A.settingshandler.delegate",
            "Behmon.B.environment.system",
            "Behmon.B.authentication.extensions",
            "Behmon.B.execution.cert-library",
            "Behmon.B.jokeware.taskmgr-restrict",
            "Behmon.B.jokeware.regedit-restrict",
            "Behmon.B.jokeware.shell-restrict",
            "Behmon.B.jokeware.desktop-restrict",
            "Behmon.B.jokeware.pages-restrict",
            "Behmon.B.restrictions.paired",
            "Behmon.A.credentialstore.read",
            "Behmon.A.credentialstore.write",
            "Behmon.A.vault.list",
            "Behmon.A.staging.url",
            "Behmon.A.archivechild.temp",
            "Behmon.A.discovery.inventory",
            "Behmon.A.fileencryption.utility",
            "Behmon.B.autostart.run",
            "Behmon.B.jokeware.taskmgr",
            "Behmon.B.trust.root",
            "Behmon.C.renameburst.documents",
            "Behmon.C.renameburst.distinct",
            "Behmon.C.taskfiles.create",
        ];
        foreach (string? id in unmapped)
        {
            Assert.Empty(BehaviorCategories.TechniquesFor(id!));
        }
    }

    [Fact]
    public void StructuralValidationCancellationAndAotJsonRoundTripWorkCleanly()
    {
        Assert.Throws<ArgumentNullException>(() => Predict(null!));
        Assert.Throws<ArgumentException>(() => Predict([MakeSlice(1, run: Guid.Empty)]));
        Assert.Throws<ArgumentException>(() => Predict([MakeSlice(1, epoch: Guid.Empty)]));
        Assert.Throws<ArgumentException>(() => Predict([MakeSlice(1, run: s_runA), MakeSlice(2, run: s_runB)]));
        Assert.Throws<ArgumentException>(() => Predict([MakeSlice(2), MakeSlice(2)]));
        Assert.Throws<ArgumentException>(() => Predict([MakeSlice(1, fileReads: -1)]));

        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Assert.Throws<OperationCanceledException>(() => BehaviorCategories.Predict([MakeSlice(1)], cts.Token));

        CategoryPredictionReport report = Predict(
        [
            MakeSlice(1, signals:
            [
                MakeSignal("json-1", ActorA, "Behmon.B.authentication.packages", "registry.set", suspicious: true),
            ]),
        ]);
        string json = JsonSerializer.Serialize(report, BehaviorCategoriesJsonContext.Default.CategoryPredictionReport);
        CategoryPredictionReport? roundTrip = JsonSerializer.Deserialize(
            json,
            BehaviorCategoriesJsonContext.Default.CategoryPredictionReport);

        Assert.NotNull(roundTrip);
        Assert.Equal(report.ModelSchema, roundTrip.ModelSchema);
        Assert.Equal(report.Run, roundTrip.Run);
        Assert.Equal(PredictionLevel.Moderate, Axis(roundTrip.RunSummary, BehaviorCategoryAxis.Stealer).Level);
        Assert.Equal(["T1547"], Axis(roundTrip.RunSummary, BehaviorCategoryAxis.Stealer).Evidence[0].Techniques);
    }
}
