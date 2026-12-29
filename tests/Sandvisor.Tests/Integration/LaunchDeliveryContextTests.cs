using System.Text;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class LaunchDeliveryContextTests
{
    private const string Destination = @"C:\Drop\private-package.exe";
    private static readonly Guid s_runtime = Guid.NewGuid();
    private static readonly DateTimeOffset s_delivered = DateTimeOffset.UnixEpoch.AddDays(20000);
    private static readonly LaunchFileEvidence s_file = new(LaunchImageKind.PeX64, LaunchSignature.VerifiedOffline,
        64 * 1024 * 1024, new string('A', 64), false,
        Container: new(LaunchContainerKind.Unknown, LaunchContainerStatus.LimitExceeded),
        StaticEvidence: new(LaunchSuffixHint.Executable, LaunchHeaderKind.Pe, LaunchInspectionStatus.SectionTable,
            Pe: new(7, 1, 0, false, false, true)));
    private static readonly CopiedInBaselineFile s_delivery = new(Destination, s_file.SizeBytes,
        s_delivered.UtcDateTime, s_file.Sha256, s_file, s_runtime, s_delivered);
    private static readonly TelemetryProcessRecord s_image = new(718, 0, "private-package.exe", Destination,
        "private-user", s_delivered.AddSeconds(1), IsTrackedRoot: true, ProcessStartKey: 355);
    private static readonly GuestTelemetryBatch s_gap = new(2, [], [], [], [],
        CategoryDropDelta: new(FileMutationDropped: 1));

    [Theory]
    [InlineData("new_observation", true)]
    [InlineData("sensor_observation", false)]
    [InlineData("host_observation", false)]
    public async Task OptionalFileQuestionBindsOnlyTheFirstOrdinaryLiveDispatch(string trigger, bool expected)
    {
        const string Reply = """
            {"answers":{"risk_level":{"probabilities":{"benign":0.90,"low_risk":0.05,"suspicious":0.03,"malicious":0.02}},"file_installer":0.62,"file_document":0.99}}
            """;
        await using var server = new DetectionPipelineIntegrationTests.LoopbackHttpMockServer(static _ => (200, Reply));
        string root = Directory.CreateTempSubdirectory().FullName;
        try
        {
            var clients = new ModelProtocolClients();
            var vault = new ModelVaultStore(root, clients);
            LongSessionDispatchTests.ConfigureLoopbackProfile(vault, server.BaseUrl);
            using var db = new SandboxTelemetryDatabase("fixture", "fixture", Path.Combine(root, "telemetry.db"));
            var pipeline = new SandboxDetectionPipeline("fixture", "fixture", LongSessionDispatchTests.Owner,
                new RulePackManager(root), vault, clients, new NeroReportEngine(clients));
            pipeline.EnsureHydrated(db);
            pipeline.RecordLaunchDelivery(s_runtime, pipeline.BootSeq, s_runtime, s_delivery);
            DetectionBatchOutput output = pipeline.EvaluateGuestBatch(new(1, [s_image], [], [], []));
            pipeline.PersistBatchOutput(db, output);
            var plan = Assert.IsType<AsyncDecisionDispatchPlan>(output.AsyncDecisionPlan) with { TriggerReason = trigger };
            Assert.NotNull(plan.ObservedFile);
            Assert.True(pipeline.TryReserveDecisionDispatch(plan, db));
            JuliusModelAnswer? received = null;
            await pipeline.LaunchReservedAsyncDecisionCall(plan, (_, _, _, result, _) =>
            {
                received = result;
                return Task.CompletedTask;
            }, TestContext.Current.CancellationToken);

            Assert.NotNull(received);
            Assert.Equal(expected ? 2 : 1, server.Requests.Count);
            string behavior = server.Requests[^1].Body;
            Assert.DoesNotContain("private-", behavior, StringComparison.Ordinal);
            Assert.DoesNotContain("Static safety=", behavior, StringComparison.Ordinal);
            Assert.DoesNotContain("file_installer", behavior, StringComparison.Ordinal);
            Assert.DoesNotContain("P(Document)", behavior, StringComparison.Ordinal);
            if (expected)
            {
                Assert.Contains("file_installer", server.Requests[0].Body, StringComparison.Ordinal);
                Assert.DoesNotContain("private-", server.Requests[0].Body, StringComparison.Ordinal);
                Assert.Contains("P(Installer)=0.62", behavior, StringComparison.Ordinal);
                Assert.Contains("P(Installer)=0.62", plan.DispatchedPrompt, StringComparison.Ordinal);
                Assert.Null(plan.Launch!.ForSeries("changed-endpoint"));

                var repeated = plan with { Launch = null };
                Assert.Equal(plan.ZeroGuestStringPrompt, pipeline.PrepareBehaviorPrompt(repeated));
                string full = plan.ZeroGuestStringPrompt + new string('x',
                    JuliusScoringEngine.MaxDecisionPromptUtf8Bytes - Encoding.UTF8.GetByteCount(plan.ZeroGuestStringPrompt));
                var limited = plan with { ZeroGuestStringPrompt = full, LimitedCoverage = false };
                Assert.Equal(full, pipeline.PrepareBehaviorPrompt(limited));
                Assert.True(limited.FileHintOmitted);
                Assert.False(limited.LimitedCoverage);
                pipeline.EvaluateGuestBatch(s_gap);
                Assert.Equal(plan.ZeroGuestStringPrompt, pipeline.PrepareBehaviorPrompt(plan));
            }
            else
            {
                Assert.Equal(plan.ZeroGuestStringPrompt, plan.DispatchedPrompt);
                Assert.False(plan.ObservedFile.Assessment.Started);
            }
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public void FileHypothesisNeedsOneCompatibleFiniteRoleAndNeverExposesRawMetadata()
    {
        var estimate = new LaunchDecisionEvidence(98, 0.5, [new(LaunchRole.Installer, 0.7)]);
        const LaunchConsumptionState Image = LaunchConsumptionState.ImageStart;
        Assert.Null(LaunchProfile.Describe(s_file, estimate, LaunchConsumptionState.Incomplete));
        Assert.Null(LaunchProfile.Describe(s_file, estimate with { Confidence = 0 }, Image));
        Assert.Null(LaunchProfile.Describe(s_file, estimate with { Roles = [] }, Image));
        Assert.Null(LaunchProfile.Describe(s_file, estimate with { Roles = [new(LaunchRole.Script, 1)] }, Image));
        Assert.Null(LaunchProfile.Describe(s_file, estimate with { Roles = [new(LaunchRole.Installer, double.NaN)] }, Image));
        var input = NeroEvidenceTests.CreateInput([]) with
        {
            DeliveredFile = s_file,
            FileAssessment = estimate,
            FileAccess = Image,
        };
        string payload = NeroReportEngine.BuildRedactedTelemetryPayload(input);
        Assert.Contains("P(Installer)=0.70", payload, StringComparison.Ordinal);
        Assert.DoesNotContain("Static safety=", payload, StringComparison.Ordinal);
        Assert.DoesNotContain(s_file.Sha256, payload, StringComparison.Ordinal);
        string missing = NeroReportEngine.BuildRedactedTelemetryPayload(input with { FileAccess = null });
        Assert.DoesNotContain("P(Installer)", missing, StringComparison.Ordinal);
    }

    [Fact]
    public void FinalInstallerPromptKeepsOnlyHostFactsWhenAccessCoverageBreaks()
    {
        SandboxDetectionPipeline pipeline = Create();
        DetectionBatchOutput first = pipeline.EvaluateGuestBatch(new(1, [s_image], [], [], []));
        Assert.Contains("launch_access=ImageStart guest_actor=", first.AsyncDecisionPlan!.ZeroGuestStringPrompt,
            StringComparison.Ordinal);
        pipeline.EvaluateGuestBatch(s_gap);
        pipeline.EvaluateGuestBatch(new(3, [s_image], [], [], []));
        DetectionBatchOutput final = pipeline.EvaluateOfflineDiff(new OfflineDiffResult([], Installer: new(1, 0)),
            s_delivered.AddMinutes(2), isFinalEvaluation: true);
        AsyncDecisionDispatchPlan plan = Assert.IsType<AsyncDecisionDispatchPlan>(final.AsyncDecisionPlan);
        Assert.True(plan.LimitedCoverage);
        string prompt = plan.ZeroGuestStringPrompt;
        Assert.Contains("new_uninstall_keys=1", prompt, StringComparison.Ordinal);
        Assert.Contains("loss_reported=1", prompt, StringComparison.Ordinal);
        Assert.Contains("launch_access=Incomplete execution_identity=unconfirmed", prompt, StringComparison.Ordinal);
        Assert.Contains("delivery_only consumer=unknown", prompt, StringComparison.Ordinal);
        Assert.Contains("host_copy kind=PeX64 signature=VerifiedOffline size=large", prompt, StringComparison.Ordinal);
        Assert.Contains("declared_sections=7", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("guest_actor=", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("guest_metadata_unverified", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("private-", prompt, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(s_file.Sha256, prompt, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ReplacementOnOrAfterAGapRevokesTheCopySummary(bool duringGap)
    {
        SandboxDetectionPipeline pipeline = Create();
        pipeline.EvaluateGuestBatch(new(1, [s_image], [], [], []));
        var replacement = new TelemetryFileEvent(2, s_delivered.AddSeconds(2), "Modified", Destination,
            s_image.ImageName, s_image.ProcessId, 32, ProcessStartKey: s_image.ProcessStartKey);
        if (duringGap)
        {
            pipeline.EvaluateGuestBatch(s_gap with { Files = [replacement] });
        }
        else
        {
            pipeline.EvaluateGuestBatch(s_gap);
            pipeline.EvaluateGuestBatch(new(3, [], [replacement with
            {
                Sequence = 3, Action = "Read", Sha256 = new string('B', 64),
            }], [], []));
        }

        string prompt = FinalPrompt(pipeline);
        Assert.Contains("launch_access=Changed", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("host_copy", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("host_static", prompt, StringComparison.Ordinal);
    }

    [Fact]
    public void AnAmbiguousConsumerOrSupersededDeliveryCannotInheritHostFacts()
    {
        SandboxDetectionPipeline ambiguous = Create();
        TelemetryProcessRecord other = s_image with { ProcessId = 719, ProcessStartKey = 356, IsTrackedRoot = false };
        ambiguous.EvaluateGuestBatch(new(1, [s_image, other], [], [], []));
        ambiguous.EvaluateGuestBatch(s_gap);
        string prompt = FinalPrompt(ambiguous);
        Assert.Contains("launch_access=Ambiguous", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("host_copy", prompt, StringComparison.Ordinal);

        SandboxDetectionPipeline superseded = Create();
        superseded.EvaluateGuestBatch(s_gap);
        Guid next = Guid.NewGuid();
        superseded.RecordLaunchDelivery(next, 1, s_runtime, s_delivery with { LaunchRuntimeVmId = next });
        string waiting = FinalPrompt(superseded);
        Assert.Contains("launch_context=unknown", waiting, StringComparison.Ordinal);
        Assert.DoesNotContain("host_copy", waiting, StringComparison.Ordinal);
    }

    [Fact]
    public void SaturatedPromptDropsOptionalPeDetailsBeforeObservedBehavior()
    {
        const string Access = "launch_access=Incomplete execution_identity=unconfirmed\n";
        var evidence = new DecisionEvidence();
        // Keep this payload saturated even when repeated blocks of up to five rows are folded.
        TelemetryFileEvent[] changes = [.. Enumerable.Range(1, 32).Select(static i =>
            new TelemetryFileEvent(i, s_delivered.AddSeconds(i), i % 2 == 0 ? "Modified" : "Read",
                i % 3 == 0 ? @"C:\Temp\scratch.txt" : @"C:\Users\Guest\Documents\private-data.txt",
                s_image.ImageName, s_image.ProcessId, 32,
                ProcessStartKey: s_image.ProcessStartKey))];
        evidence.Observe(s_gap with { LastSequence = changes.Length, Processes = [s_image], Files = changes });
        string compact = SandboxDetectionPipeline.ComposeDecisionInput("", Access, evidence, out _,
            s_file with { StaticEvidence = null });
        string header = new('x', JuliusScoringEngine.MaxDecisionPromptUtf8Bytes - Encoding.UTF8.GetByteCount(compact));
        string prompt = SandboxDetectionPipeline.ComposeDecisionInput(header, Access, evidence, out bool limited, s_file);
        Assert.True(limited);
        Assert.Equal(JuliusScoringEngine.MaxDecisionPromptUtf8Bytes, Encoding.UTF8.GetByteCount(prompt));
        Assert.Equal(header + compact, prompt);
        Assert.Contains("host_copy kind=PeX64", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("host_static", prompt, StringComparison.Ordinal);
        Assert.Contains("loss_reported=1", prompt, StringComparison.Ordinal);
        Assert.Contains("write user-data", prompt, StringComparison.Ordinal);
    }

    private static string FinalPrompt(SandboxDetectionPipeline pipeline) =>
        pipeline.FinalizeSessionEvaluation(s_delivered.AddMinutes(1)).AsyncDecisionPlan!.ZeroGuestStringPrompt;

    private static SandboxDetectionPipeline Create()
    {
        string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        var clients = new ModelProtocolClients();
        var pipeline = new SandboxDetectionPipeline("fixture", "fixture", null, new RulePackManager(root),
            new ModelVaultStore(root, clients), clients, new NeroReportEngine(clients));
        pipeline.RecordLaunchDelivery(s_runtime, 1, s_runtime, s_delivery);
        return pipeline;
    }
}
