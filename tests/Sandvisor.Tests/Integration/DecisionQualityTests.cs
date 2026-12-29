using System.Security.Cryptography;
using System.Text;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class DecisionQualityTests
{
    private static readonly DateTimeOffset s_epoch = DateTimeOffset.UnixEpoch.AddDays(15000);

    private static readonly JuliusModelAnswer s_benign = new(1, 0, 0, 0,
        new Dictionary<string, double> { [DetectionRadarAxes.Installer] = 1 },
        new Dictionary<string, double> { [DetectionRadarAxes.Ransomware] = 0 });

    private static SandboxDetectionPipeline Create()
    {
        string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        var clients = new ModelProtocolClients();
        return new SandboxDetectionPipeline("fixture", "fixture", null, new RulePackManager(root),
            new ModelVaultStore(root, clients), clients, new NeroReportEngine(clients));
    }

    private static GuestTelemetryBatch Workload(int files, string result, bool created)
    {
        const int Pid = 872;
        const ulong Key = 15872;
        const string Image = "private-setup.exe";
        var api = new TelemetryApiEvent(1, s_epoch, 0x216, "File", "RmStartSession", null, null, "0", Image, Pid,
            ProcessStartKey: Key);
        long sequence = 2;
        var changes = new List<TelemetryFileEvent>();
        for (int i = 0; i < files; i++)
        {
            string path = $@"C:\Users\Example\Documents\Example\private-{i}.txt";
            if (created)
            {
                changes.Add(FileEvent("Created", path));
            }

            changes.Add(FileEvent("Read", path));
            changes.Add(FileEvent("Modified", path));
        }

        return new GuestTelemetryBatch(sequence,
            [new TelemetryProcessRecord(Pid, 0, Image, null, null, s_epoch, IsTrackedRoot: true, ProcessStartKey: Key)],
            changes, [], [], ApiEvents:
            [api, api with { Sequence = 2, ApiId = 0x219, ApiName = "RmShutdown",
                TimestampUtc = s_epoch.AddMilliseconds(2), ReturnStatus = result }]);

        TelemetryFileEvent FileEvent(string action, string name) =>
            new(++sequence, s_epoch.AddMilliseconds(sequence), action, name, Image, Pid, 128, ProcessStartKey: Key);
    }

    [Theory]
    [InlineData(1, "0x00000000", false, false)]
    [InlineData(6, "0x00000005", false, false)]
    [InlineData(6, "0x00000000", true, false)]
    [InlineData(6, "0x00000000", false, true)]
    public void IndependentInputSeparatesRoutineCopiesFromCorroboratedOverwrites(
        int count, string status, bool created, bool expectWarning)
    {
        SandboxDetectionPipeline pipeline = Create();
        DetectionBatchOutput batch = pipeline.EvaluateGuestBatch(Workload(count, status, created));
        string prompt = batch.AsyncDecisionPlan!.ZeroGuestStringPrompt;
        Assert.True(Encoding.UTF8.GetByteCount(prompt) <= JuliusScoringEngine.MaxDecisionPromptUtf8Bytes);
        Assert.Contains(status.EndsWith('5') ? "RmShutdown failed" : "RmShutdown ok", prompt, StringComparison.Ordinal);
        foreach (string banned in new[] { "Ransomware", "T1486", "ceiling=", "private-", "RULES:", "persist_risk", "sig_high" })
        {
            Assert.DoesNotContain(banned, prompt, StringComparison.OrdinalIgnoreCase);
        }

        const string Overwrite = "Specific.Ransomware.RestartManagerThenDocOverwrite";
        if (expectWarning)
        {
            Assert.Contains(batch.Findings, static f => f.RuleId == Overwrite
                && f.Severity == TelemetrySignalSeverity.Medium && !f.IsStrong);
        }
        else
        {
            Assert.DoesNotContain(batch.Findings, static f => f.RuleId == Overwrite);
            Assert.Equal(100, batch.Slice!.SafetyScore);
        }

        Assert.Equal(100, batch.UpdatedState!.HardCeiling);
        Assert.Empty(batch.UpdatedState.StrongMaliciousAxes!);
        var applied = pipeline.ApplyAsyncDecisionBackfill(1, 0, 100, s_benign)!.UpdatedState;
        Assert.Equal(100, applied.HardCeiling);
        Assert.Empty(applied.StrongMaliciousAxes!);
        Assert.True(applied.LastSafetyScore >= JuliusScoringEngine.SafeThreshold);
    }

    [Fact]
    public void ContraryFinalAnswerCanCorrectAProvisionalLowScore()
    {
        SandboxDetectionPipeline pipeline = Create();
        pipeline.EvaluateGuestBatch(Workload(1, "0", false));
        var early = pipeline.ApplyAsyncDecisionBackfill(1, 0, 100, s_benign with
        {
            BenignProbability = 0, MaliciousProbability = 1,
        })!.UpdatedState;
        Assert.True(early.LastSafetyScore < JuliusScoringEngine.SuspiciousThreshold);
        pipeline.FinalizeSessionEvaluation(s_epoch.AddSeconds(10));
        var final = pipeline.ApplyAsyncDecisionBackfill(1, 1, early.LastSafetyScore, s_benign, true)!.UpdatedState;
        Assert.False(final.IrreversibleRedPeakHit);
        Assert.True(final.LastSafetyScore >= JuliusScoringEngine.SafeThreshold);
    }

    [Fact]
    public void LiveAuditExposesDistinctRuleAndModelEvidenceButRemoteInputOmitsIdentities()
    {
        SandboxDetectionPipeline pipeline = Create();
        string file = typeof(DecisionQualityTests).Assembly.Location;
        using var stream = File.OpenRead(file);
        string hash = Convert.ToHexString(SHA256.HashData(stream));
        LaunchFileEvidence launch = Assert.IsType<LaunchFileEvidence>(
            LaunchFileInspector.Inspect(stream.SafeFileHandle, file, stream.Length, hash));
        Assert.NotEqual(LaunchImageKind.Unknown, launch.ImageKind);
        Guid runtime = Guid.NewGuid();
        pipeline.RecordLaunchDelivery(runtime, 1, runtime,
            new(@"C:\Drop\private-setup.exe", stream.Length, s_epoch.UtcDateTime, hash, launch, runtime, s_epoch));
        DetectionBatchOutput first = pipeline.EvaluateGuestBatch(Workload(1, "0", false));
        string prompt = first.AsyncDecisionPlan!.ZeroGuestStringPrompt;
        Assert.Contains("execution_identity=unconfirmed", prompt, StringComparison.Ordinal);
        Assert.Contains("launch_access=Unobserved", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("host_copy", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain(hash, prompt, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(file, prompt, StringComparison.Ordinal);
        JuliusModelAnswer answer = ModelProtocolClients.ParseDecisionResponse(
            """{"answers":{"risk_level":{"choice":"low_risk","probabilities":{"benign":0.1,"low_risk":0.8,"suspicious":0.1,"malicious":0}},"is_surveillance":{"noul":0.81},"insufficient_evidence":{"noul":0.75}}}"""u8);
        pipeline.ApplyAsyncDecisionBackfill(1, 0, 100, answer);
        var snapshot = new DetectionAnalysisResponse("fixture", 1, 1, true, false, 100, 100, 0, DetectionVerdict.Safe, 100,
            false, null, 0, [], [], [], [], [], "example", false);
        DetectionAnalysisResponse result = pipeline.AttachLiveEvidence(snapshot);
        var entry = Assert.Single(result.DecisionAudit!);
        Assert.Equal(100, entry.RuleSafety);
        Assert.True(entry.ModelSafety < 100);
        Assert.Equal(0.81, entry.Answer!.BehaviorProbabilities!["surveillance"]);
        Assert.False(entry.Answer.BehaviorProbabilities.ContainsKey("destructive"));
        Assert.Equal(launch, result.LaunchFile);
        Assert.Null(pipeline.AttachLiveEvidence(snapshot with { BootSeq = 2 }).LaunchFile);
    }

    [Fact]
    public void UnrelatedDropsPreserveOriginAndReadRequestsAreNotMutations()
    {
        GuestTelemetryBatch workload = Workload(1, "0", false);
        TelemetryFileEvent read = workload.Files![0];
        GuestTelemetryBatch request = workload with { Files = [read with { Action = "ReadRequested" }] };
        string prompt = Create().EvaluateGuestBatch(request).AsyncDecisionPlan!.ZeroGuestStringPrompt;
        Assert.Contains("file_changes=0", prompt, StringComparison.Ordinal);
        Assert.Contains("read-request user-data", prompt, StringComparison.Ordinal);
        Assert.Contains("reads=0", prompt, StringComparison.Ordinal);

        var evidence = new DecisionEvidence();
        evidence.Observe(workload with { Files = [read with { Action = "Created" }] });
        evidence.Observe(workload with
        {
            Files = [workload.Files[1]],
            CategoryDropDelta = new TelemetryCategoryDropDelta(NetworkDropped: 1),
        });
        string result = evidence.Render();
        Assert.Contains("loss_reported=1", result, StringComparison.Ordinal);
        Assert.Contains("write user-data new", result, StringComparison.Ordinal);
    }

    [Fact]
    public void EarlierOrEvictedDecisionsCannotReplaceNewerEvidence()
    {
        var input = new JuliusSliceInput(2, s_epoch, s_epoch.AddSeconds(1), 1, true, false, false, null, []);
        JuliusDecisionResult live = JuliusScoringEngine.EvaluateSlice(new JuliusStateSnapshot(), input, s_benign);
        var earlier = new JuliusBackfillSliceRecord(1, 100, 100, false, false, false,
            live.Slice with { SliceIndex = 1 });
        JuliusModelAnswer contrary = s_benign with { BenignProbability = 0, MaliciousProbability = 1 };
        JuliusBackfillResult stale = JuliusScoringEngine.ApplyAsyncModelBackfill(live.State, 1, contrary, [earlier]);
        Assert.Empty(stale.UpdatedSlices);
        Assert.Same(live.State, stale.UpdatedState);
        var empty = new JuliusStateSnapshot();
        JuliusBackfillResult evicted = JuliusScoringEngine.ApplyAsyncModelBackfill(empty, 0, contrary, [earlier]);
        Assert.Empty(evicted.UpdatedSlices);
        Assert.Same(empty, evicted.UpdatedState);
    }

    [Fact]
    public void ExpiredModelAnswersLeaveOnlyHostPolicyInBothLiveAndBackfilledWindows()
    {
        var input = new JuliusSliceInput(0, s_epoch, s_epoch.AddSeconds(1), 1, true, false, false, null, []);
        JuliusDecisionResult first = JuliusScoringEngine.EvaluateSlice(new JuliusStateSnapshot(), input, s_benign);
        JuliusDecisionResult last = JuliusScoringEngine.EvaluateSlice(first.State, input with { SliceIndex = 60 });
        JuliusBackfillResult replay = JuliusScoringEngine.ApplyAsyncModelBackfill(new JuliusStateSnapshot(), 0, s_benign,
        [
            new(0, first.DeterministicScore, 100, false, false, false, first.Slice),
            new(60, last.DeterministicScore, 100, false, false, false, last.Slice),
        ]);
        Assert.Equal("stale_model", last.Slice.Source);
        Assert.Equal(last.DeterministicScore, last.Slice.SafetyScore);
        Assert.Null(last.ModelScore);
        Assert.Equal(0, last.EffectiveLambda);
        Assert.True(last.EffectiveModelConfidence < first.EffectiveModelConfidence);
        Assert.Equal(last.Slice.Source, replay.UpdatedSlices[1].Source);
        Assert.Equal(last.Slice.SafetyScore, replay.UpdatedSlices[1].SafetyScore);
    }

    [Theory]
    [InlineData(null, "Behmon.A.imagedebugger.write", "Behmon.A.remotedesktop.connections")]
    [InlineData("system", "Behmon.A.imagedebugger.write", "Behmon.A.remotedesktop.connections")]
    [InlineData("community", "Behmon.B.execution.debugger", "Behmon.B.remote.restriction")]
    public void RegistryAliasesPreserveIndependentPacksAndDistinctEvents(string? disabled, string debugger, string remote)
    {
        string root = Directory.CreateTempSubdirectory().FullName;
        try
        {
            var clients = new ModelProtocolClients();
            var manager = new RulePackManager(root);
            if (disabled is not null)
            {
                Assert.True(manager.HandleToggleRulePack("disable", new ToggleRulePackRequest(disabled, false)).Success);
            }

            var pipeline = new SandboxDetectionPipeline("fixture", "fixture", null, manager,
                new ModelVaultStore(root, clients), clients, new NeroReportEngine(clients));
            var write = new TelemetryRegistryEvent(1, s_epoch, "SetValue",
                @"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\demo.exe",
                "Debugger", "debug.exe", null, 872, ProcessStartKey: 15872);
            GuestTelemetryBatch batch = Workload(1, "0", false) with
            {
                Files = [], ApiEvents = [], LastSequence = 3,
                Registry = [write, write with { Sequence = 2 }, new(3, s_epoch, "SetValue",
                    @"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections", "1",
                    null, 872, ProcessStartKey: 15872)],
            };
            DetectionBatchOutput result = pipeline.EvaluateGuestBatch(batch);
            var rows = result.Findings.Where(static f => f.RuleId is "Behmon.A.imagedebugger.write"
                or "Behmon.A.remotedesktop.connections" or "Behmon.B.execution.debugger" or "Behmon.B.remote.restriction").ToArray();
            Assert.Equal(3, rows.Length);
            Assert.Equal(2, rows.Last(f => f.RuleId == debugger).Occurrences);
            Assert.Single(rows, f => f.RuleId == remote);
            if (disabled is null)
            {
                Assert.Contains("Behmon.B.execution.debugger", rows[0].Detail, StringComparison.Ordinal);
            }
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Theory]
    [InlineData(ModelProtocolKind.GeminiDecisions, false)]
    [InlineData(ModelProtocolKind.OpenAiDecisions, true)]
    [InlineData(ModelProtocolKind.JevDecisions, false)]
    public async Task LaunchAndBehaviorQuestionsAreIndependent(ModelProtocolKind protocol, bool openAi)
    {
        var profile = new ModelProfileRecord("test", "test", ModelRoleKind.LiveDecision, protocol,
            "https://example.invalid", "test", "fixture");
        var endpoint = new Uri("https://example.invalid");
        using var launch = ModelProtocolClients.BuildDecisionRequest(profile, "test", endpoint, openAi,
            "STATIC_METADATA_ONLY", includeAllRadarQuestions: false, metadataOnly: true);
        using var behavior = ModelProtocolClients.BuildDecisionRequest(profile, "test", endpoint, openAi,
            "SANDBOX_OBSERVATIONS_V2", includeAllRadarQuestions: true);
        string file = await launch.Content!.ReadAsStringAsync(TestContext.Current.CancellationToken);
        string live = await behavior.Content!.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.Contains("coarse metadata alone", file, StringComparison.Ordinal);
        Assert.DoesNotContain("API totals", file, StringComparison.Ordinal);
        Assert.DoesNotContain("is_surveillance", file, StringComparison.Ordinal);
        Assert.Contains("is_surveillance", live, StringComparison.Ordinal);
        if (openAi)
        {
            Assert.Contains("sandvisor-launch-v1", file, StringComparison.Ordinal);
            Assert.DoesNotContain(ModelProtocolClients.DefaultOpenAiDecisionsCacheKey, file, StringComparison.Ordinal);
            Assert.Contains(ModelProtocolClients.DefaultOpenAiDecisionsCacheKey, live, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void AbandonedReservationDoesNotConsumeTheFileAssessment()
    {
        var file = new LaunchFileEvidence(LaunchImageKind.PeX64, LaunchSignature.ConfirmedUnsigned, 1024, "test", false);
        var assessment = new LaunchAssessment(file);
        var plan = new AsyncDecisionDispatchPlan(1, 0, 100, "test", "test")
        {
            Launch = assessment,
            BeforeReservation = (0, null, false),
        };
        var pipeline = Create();
        pipeline.ReleaseReservedDecisionDispatchSlot(plan, rollbackBudget: true);
        Assert.Null(plan.Launch);
        Assert.Null(plan.BeforeReservation);
        Assert.True(assessment.TryStart());
        Assert.False(assessment.TryStart());
    }

    [Theory]
    [InlineData(0, 0, 0, 0)]
    [InlineData(0.25, 0.25, 0.25, 0.25)]
    [InlineData(double.NaN, 0, 0, 1)]
    [InlineData(1, 0, -1, 0)]
    public void UninformativeAnswerCannotChangePolicyOrDisplacePriorEstimate(
        double benign, double low, double suspicious, double malicious)
    {
        var invalid = s_benign with { BenignProbability = benign, LowRiskProbability = low,
            SuspiciousProbability = suspicious, MaliciousProbability = malicious };
        var input = new JuliusSliceInput(0, s_epoch, s_epoch, 1, true, false, false, null, []);
        var state = new JuliusStateSnapshot(PersistRisk: 65);
        var result = JuliusScoringEngine.EvaluateSlice(state, input, invalid);
        Assert.Equal(result.DeterministicScore, result.Slice.SafetyScore);
        Assert.Equal(0, result.EffectiveLambda);
        Assert.Equal(1, result.State.DecisionCallsUsed);
        Assert.Null(result.State.LastModelScore);
        var valid = JuliusScoringEngine.EvaluateSlice(state, input, s_benign);
        var carried = JuliusScoringEngine.EvaluateSlice(valid.State, input with { SliceIndex = 1 }, invalid);
        Assert.Equal(valid.State.LastModelScore, carried.ModelScore);
        Assert.Equal(valid.State.LastModelSliceIndex, carried.State.LastModelSliceIndex);
        var backfill = JuliusScoringEngine.ApplyAsyncModelBackfill(carried.State, 1, invalid,
            [new(1, carried.DeterministicScore, 100, false, false, false, carried.Slice)]);
        Assert.Empty(backfill.UpdatedSlices);
        Assert.Same(carried.State, backfill.UpdatedState);
    }

    [Theory]
    [InlineData(0.04, 0.09, 0.54, 0.33, DetectionVerdict.Suspicious)]
    [InlineData(0.02, 0.04, 0.12, 0.82, DetectionVerdict.Malicious)]
    [InlineData(0.65, 0.24, 0.07, 0.04, DetectionVerdict.Safe)]
    public void ModelVerdictRemainsWithinThePosteriorMedianBand(
        double benign, double low, double suspicious, double malicious, DetectionVerdict expected)
    {
        var answer = s_benign with { BenignProbability = benign, LowRiskProbability = low,
            SuspiciousProbability = suspicious, MaliciousProbability = malicious };
        var input = new JuliusSliceInput(0, s_epoch, s_epoch, 1, true, false, false, null, []);
        var direct = JuliusScoringEngine.EvaluateSlice(new JuliusStateSnapshot(), input, answer);
        var noisy = JuliusScoringEngine.EvaluateSlice(new JuliusStateSnapshot(PersistRisk: 65), input, answer);
        Assert.NotEqual(direct.DeterministicScore, noisy.DeterministicScore);
        Assert.Equal(direct.Slice.SafetyScore, noisy.Slice.SafetyScore);
        Assert.Equal(expected, JuliusScoringEngine.ClassifyVerdict(direct.Slice.SafetyScore));
    }
}
