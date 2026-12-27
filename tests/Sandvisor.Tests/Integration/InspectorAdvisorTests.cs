using System.Text;
using System.Text.Json;
using Sandvisor.Analysis;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InspectorAdvisorTests
{
    private static readonly Guid s_runId = Guid.Parse("11111111-2222-3333-4444-555555555555");
    private static readonly Guid s_epochId = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
    private static readonly DateTimeOffset s_startUtc = new(2026, 12, 26, 16, 0, 0, TimeSpan.Zero);

    private static ObservationSlice MakeSlice(
        int index,
        bool partial = false,
        int processStarts = 0,
        int fileReads = 0,
        int fileWrites = 0,
        int renames = 0,
        int registryChanges = 0,
        int connections = 0,
        IReadOnlyList<BehaviorSignal>? signals = null) =>
        new(
            Run: s_runId,
            Epoch: s_epochId,
            Index: index,
            EndUtc: s_startUtc.AddSeconds(index * 2),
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
        string code,
        string kind,
        string actor = "actor-0001",
        int count = 1,
        bool suspicious = false,
        IReadOnlyList<string>? techniques = null) =>
        new(reference, actor, code, kind, count, suspicious, techniques ?? []);

    [Fact]
    public async Task OnDemandPrefixIsImmutableAndRejectsPostmortemArtifactMetrics()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        var advisor = new IntentAdvisor();
        var mutableList = new List<ObservationSlice>
        {
            MakeSlice(
                1,
                processStarts: 1,
                fileWrites: 2,
                signals: [MakeSignal("sig-1", "Behmon.A.startup.write", "file.write", suspicious: false)]),
        };

        AdvisorReport prefixAtOne = await advisor.AnalyzeOnDemandAsync(mutableList, cancellationToken: ct);

        // Append a suspicious later slice and verify prefix-1 analysis is strictly unchanged when re-run on slice 1.
        mutableList.Add(MakeSlice(
            2,
            fileWrites: 5,
            renames: 4,
            signals: [MakeSignal("sig-2", "Behmon.B.bulk.rename", "file.rename", suspicious: true, techniques: ["T1486"])]));

        AdvisorReport rerunPrefixAtOne = await advisor.AnalyzeOnDemandAsync(mutableList.GetRange(0, 1), cancellationToken: ct);
        AdvisorReport prefixAtTwo = await advisor.AnalyzeOnDemandAsync(mutableList, cancellationToken: ct);

        Assert.Equal(AdvisorMode.OnDemand, prefixAtOne.Mode);
        Assert.Equal(1, prefixAtOne.AnalyzedSliceCount);
        Assert.True(prefixAtOne.PartialCoverage);
        Assert.Equal(prefixAtOne.Hypothesis.Text, rerunPrefixAtOne.Hypothesis.Text);
        Assert.Equal(prefixAtOne.Hypothesis.EvidenceIds, rerunPrefixAtOne.Hypothesis.EvidenceIds);
        Assert.Equal(prefixAtOne.EvidenceLinks, rerunPrefixAtOne.EvidenceLinks);
        Assert.Empty(prefixAtOne.TechniqueIds);
        Assert.Contains(prefixAtOne.Limitations, text => text.Contains("pending until the run ends", StringComparison.OrdinalIgnoreCase));

        Assert.Equal(2, prefixAtTwo.AnalyzedSliceCount);
        Assert.Equal(["T1486"], prefixAtTwo.TechniqueIds);

        var finalMetrics = new FinalArtifactMetrics(1, 1, 0, 0, 1, 0, 2, Partial: false);
        var invalidOnDemand = new AdvisorRequest(AdvisorMode.OnDemand, mutableList, FinalArtifacts: finalMetrics);
        await Assert.ThrowsAsync<ArgumentException>(() => advisor.AnalyzeAsync(invalidOnDemand, ct));
    }

    [Fact]
    public async Task DeterministicFallbackHandlesEmptyAndAllAbstentionSlicesHonestly()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        var advisor = new IntentAdvisor();

        AdvisorReport emptyReport = await advisor.AnalyzeOnDemandAsync([], cancellationToken: ct);
        Assert.Equal(AdvisorReportSource.DeterministicFallback, emptyReport.Source);
        Assert.Equal(AdvisorFallbackReason.NoProviderConfigured, emptyReport.FallbackReason);
        Assert.Equal(0, emptyReport.AnalyzedSliceCount);
        Assert.True(emptyReport.PartialCoverage);
        Assert.NotEmpty(emptyReport.BenignAlternatives);
        Assert.Contains("cannot be evaluated", emptyReport.Hypothesis.Text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("safe", emptyReport.Hypothesis.Text, StringComparison.OrdinalIgnoreCase);

        // One informational rule finding + all experimental scores abstained: never imply benign verdict or disagreement.
        List<ObservationSlice> slices =
        [
            MakeSlice(
                1,
                processStarts: 1,
                signals: [MakeSignal("ref-1", "Behmon.C.etwcheck.reference", "process.start", suspicious: false)]),
            MakeSlice(2),
            MakeSlice(3),
        ];
        List<SliceSuspicionScore> scores =
        [
            new(1, ExperimentalScoreOutcome.Abstention, ReviewPreference: 0.15),
            new(2, ExperimentalScoreOutcome.Abstention, ReviewPreference: 0.12),
            new(3, ExperimentalScoreOutcome.Abstention, ReviewPreference: 0.10),
        ];

        AdvisorReport report = await advisor.AnalyzePostmortemAsync(slices, scores, cancellationToken: ct);
        Assert.Equal(AdvisorReportSource.DeterministicFallback, report.Source);
        Assert.Contains("abstained in all 3 scored slices", report.Hypothesis.Text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("disagree", report.Hypothesis.Text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("favored routine", report.Hypothesis.Text, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(report.Limitations, text => text.Contains("abstentions never imply benign", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(report.EvidenceLinks, link => link.EvidenceId == "rule:ref-1" && link.Kind == AdvisorEvidenceKind.BehaviorRule);
    }

    [Fact]
    public async Task FirstTechniqueWitnessKeepsItsOwnSeverity()
    {
        var advisor = new IntentAdvisor();
        var report = await advisor.AnalyzeOnDemandAsync(
        [
            MakeSlice(1, signals: [MakeSignal("one", "behavior.one", "file.rename", actor: "A", techniques: ["T1486"])]),
            MakeSlice(2, signals: [MakeSignal("two", "behavior.two", "file.rename", actor: "B",
                suspicious: true, techniques: ["T1486"])]),
        ], cancellationToken: TestContext.Current.CancellationToken);
        var witness = Assert.Single(report.EvidenceLinks, e => e.EvidenceId == "attack:T1486");
        Assert.Equal("A", witness.Actor);
        Assert.Equal(1, witness.SliceIndex);
        Assert.False(witness.Suspicious);
        Assert.Contains(report.EvidenceLinks, e => e.Actor == "B" && e.Suspicious);
    }

    [Fact]
    public async Task SeparatesBehaviorRulesEtAlertsAttackTechniquesAndPostmortemArtifacts()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        var advisor = new IntentAdvisor();
        using var highEntropyStream = new MemoryStream(CreateUniform256BytePattern(4096));
        ArtifactStreamSummary inspected = await ArtifactStreamAnalyzer.AnalyzeAsync("artifact-01", highEntropyStream, cancellationToken: ct);

        List<ObservationSlice> slices =
        [
            MakeSlice(
                1,
                processStarts: 2,
                fileWrites: 3,
                renames: 2,
                connections: 1,
                signals:
                [
                    MakeSignal("beh-1", "Behmon.B.file.staging", "file.rename", actor: "actor-0001", count: 2, suspicious: true, techniques: ["T1486", "T1027.002"]),
                    MakeSignal("et-1", "ET:2010935", "network.connect", actor: "actor-0002", count: 1, suspicious: true, techniques: ["T1071.001"]),
                ]),
        ];
        List<SliceSuspicionScore> scores = [new(1, ExperimentalScoreOutcome.Review, ReviewPreference: 0.82)];
        var metrics = new FinalArtifactMetrics(
            CreatedFiles: 2,
            ModifiedFiles: 1,
            RenamedOrReplacedFiles: 2,
            DeletedFiles: 0,
            RetainedVersions: 3,
            ReadRequests: 4,
            WriteRequests: 3,
            Partial: false,
            InspectedArtifacts: [inspected]);

        AdvisorReport filesOnly = await advisor.AnalyzePostmortemAsync(
            [MakeSlice(1, fileWrites: 3, renames: 2)], finalArtifacts: metrics, cancellationToken: ct);
        Assert.Contains("high entropy", filesOnly.Hypothesis.Text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("changes", filesOnly.Hypothesis.Text, StringComparison.OrdinalIgnoreCase);

        AdvisorReport report = await advisor.AnalyzePostmortemAsync(slices, scores, metrics, ct);

        Assert.Contains(report.EvidenceLinks, link => link.EvidenceId == "rule:beh-1" && link.Kind == AdvisorEvidenceKind.BehaviorRule);
        Assert.Contains(report.EvidenceLinks, link => link.EvidenceId == "et:et-1" && link.Kind == AdvisorEvidenceKind.EtAlert);
        Assert.Contains(report.EvidenceLinks, link => link.EvidenceId == "attack:T1486" && link.Kind == AdvisorEvidenceKind.AttackTechnique);
        Assert.Contains(report.EvidenceLinks, link => link.EvidenceId == "attack:T1027.002" && link.Kind == AdvisorEvidenceKind.AttackTechnique);
        Assert.Contains(report.EvidenceLinks, link => link.EvidenceId == "attack:T1071.001" && link.Kind == AdvisorEvidenceKind.AttackTechnique);
        Assert.Contains(report.EvidenceLinks, link => link.EvidenceId == "score:slice-1" && link.Kind == AdvisorEvidenceKind.ExperimentalScore);
        Assert.Contains(report.EvidenceLinks, link => link.EvidenceId == "artifact:summary" && link.Kind == AdvisorEvidenceKind.ArtifactMetric);
        Assert.Contains(report.EvidenceLinks, link => link.EvidenceId == "stream:artifact-01" && link.Kind == AdvisorEvidenceKind.ArtifactStream);

        Assert.Equal(["T1027.002", "T1071.001", "T1486"], report.TechniqueIds);
        Assert.Contains(report.Limitations, text => text.Contains("does not prove encryption", StringComparison.OrdinalIgnoreCase));
        Assert.NotEmpty(report.BenignAlternatives);
        Assert.NotEmpty(report.Facts);
        Assert.All(report.Facts, fact => Assert.NotEmpty(fact.EvidenceIds));
    }

    [Fact]
    public void PromptFormatterEnforcesStrictByteCapAndContainsNoRawPaths()
    {
        var slices = new List<ObservationSlice>();
        for (int i = 1; i <= 40; i++)
        {
            slices.Add(MakeSlice(
                i,
                processStarts: 1,
                fileWrites: 2,
                signals:
                [
                    MakeSignal($"sig-{i}", "Behmon.A.config.write", "registry.set", actor: $"actor-{i:D4}", count: 1, techniques: ["T1112"]),
                ]));
        }

        var tightOptions = new AdvisorOptions(MaxContextBytes: 1_024);
        var request = new AdvisorRequest(AdvisorMode.OnDemand, slices);
        LocalAdvisorModelRequest formatted = AdvisorPromptFormatter.Format(request, tightOptions);

        Assert.Equal(AdvisorPromptFormatter.PromptSchemaVersion, formatted.SchemaVersion);
        Assert.Equal(s_runId, formatted.Run);
        Assert.Equal(s_epochId, formatted.Epoch);
        Assert.True(formatted.ContextTruncated);
        Assert.True(Encoding.UTF8.GetByteCount(formatted.StructuredContextJson) <= tightOptions.MaxContextBytes);
        Assert.DoesNotContain(@"C:\", formatted.StructuredContextJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("/Users/", formatted.StructuredContextJson, StringComparison.OrdinalIgnoreCase);

        using JsonDocument parsed = JsonDocument.Parse(formatted.StructuredContextJson);
        Assert.Equal("on-demand", parsed.RootElement.GetProperty("mode").GetString());
        Assert.True(parsed.RootElement.GetProperty("contextTruncated").GetBoolean());
        Assert.Equal(parsed.RootElement.GetProperty("evidence").EnumerateArray()
            .Select(static row => row.GetProperty("id").GetString()), formatted.AllowedEvidenceIds);

        // Empty slice prefix sets Run/Epoch to default (Guid.Empty).
        LocalAdvisorModelRequest emptyFormatted = AdvisorPromptFormatter.Format(new AdvisorRequest(AdvisorMode.OnDemand, []));
        Assert.Equal(Guid.Empty, emptyFormatted.Run);
        Assert.Equal(Guid.Empty, emptyFormatted.Epoch);

        // Fail closed on mixed epochs or runs in AdvisorPromptFormatter.
        var mixedEpoch = MakeSlice(2) with { Epoch = Guid.Parse("ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee") };
        Assert.Throws<ArgumentException>(() =>
            AdvisorPromptFormatter.Format(new AdvisorRequest(AdvisorMode.OnDemand, [MakeSlice(1), mixedEpoch])));
        var mixedRun = MakeSlice(2) with { Run = Guid.Parse("99999999-2222-3333-4444-555555555555") };
        Assert.Throws<ArgumentException>(() =>
            AdvisorPromptFormatter.Format(new AdvisorRequest(AdvisorMode.OnDemand, [MakeSlice(1), mixedRun])));
    }

    [Fact]
    public async Task LocalModelOutputIsAcceptedWhenGroundedAndPreservesMandatoryLimitations()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var highEntropyStream = new MemoryStream(CreateUniform256BytePattern(2048));
        ArtifactStreamSummary inspected = await ArtifactStreamAnalyzer.AnalyzeAsync("art-1", highEntropyStream, cancellationToken: ct);

        List<ObservationSlice> slices =
        [
            MakeSlice(
                1,
                fileWrites: 2,
                renames: 1,
                signals: [MakeSignal("sig-1", "Behmon.B.file.rename", "file.rename", suspicious: true, techniques: ["T1486"])]),
        ];
        var metrics = new FinalArtifactMetrics(1, 1, 1, 0, 2, 1, 2, Partial: true, InspectedArtifacts: [inspected]);

        string validJson = """
            {
              "hypothesis": "Observed file writes and a rename linked to a review rule and an inspected high-entropy output stream.",
              "hypothesisEvidenceIds": ["rule:sig-1", "stream:art-1"],
              "benignAlternatives": [
                "Archive tools and updaters write compressed outputs and atomically rename them into place."
              ],
              "facts": [
                {
                  "text": "Unsupported paraphrase about file counts.",
                  "evidenceIds": ["rule:sig-1", "attack:T1486"]
                },
                {
                  "text": "Inspected stream art-1 had high entropy without proving encryption.",
                  "evidenceIds": ["stream:art-1"]
                }
              ],
              "limitations": [
                "Custom provider note: only minimized telemetry was supplied."
              ]
            }
            """;

        LocalAdvisorModelRequest? capturedRequest = null;
        var provider = new StubModelProvider("stub-local-llm", (req, _) =>
        {
            capturedRequest = req;
            return Task.FromResult<LocalAdvisorModelResponse?>(new(validJson));
        });
        var advisor = new IntentAdvisor(provider);

        AdvisorReport report = await advisor.AnalyzePostmortemAsync(slices, finalArtifacts: metrics, cancellationToken: ct);

        Assert.NotNull(capturedRequest);
        Assert.Equal(s_runId, capturedRequest.Run);
        Assert.Equal(s_epochId, capturedRequest.Epoch);
        Assert.Equal(AdvisorReportSource.LocalModel, report.Source);
        Assert.Equal(AdvisorFallbackReason.None, report.FallbackReason);
        Assert.Equal("stub-local-llm", report.ModelProviderName);
        Assert.Equal(["rule:sig-1", "stream:art-1"], report.Hypothesis.EvidenceIds);
        Assert.Equal(3, report.Facts.Count);
        Assert.All(report.Facts, fact => Assert.Single(fact.EvidenceIds));
        Assert.DoesNotContain("Unsupported paraphrase", report.Facts[0].Text, StringComparison.Ordinal);
        Assert.Contains("Behmon.B.file.rename", report.Facts[0].Text, StringComparison.Ordinal);
        Assert.Single(report.BenignAlternatives);
        // Mandatory deterministic caveats (partial metrics + non-encryption) must still be present alongside model limitation.
        Assert.Contains(report.Limitations, text => text.Contains("does not prove encryption", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(report.Limitations, text => text.Contains("Final artifact metrics are partial", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(report.Limitations, text => text.Contains("Custom provider note", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(
        """{"hypothesis":"Claim.","hypothesisEvidenceIds":["rule:does-not-exist"],"benignAlternatives":["Benign."],"facts":[{"text":"Fact.","evidenceIds":["rule:sig-1"]}],"limitations":["Limited."]}""",
        AdvisorFallbackReason.InvalidEvidenceId)]
    [InlineData(
        """{"hypothesis":"Claim.","hypothesisEvidenceIds":["rule:sig-1"],"benignAlternatives":["Benign."],"facts":[{"text":"Fact.","evidenceIds":["rule:future-slice-99"]}],"limitations":["Limited."]}""",
        AdvisorFallbackReason.InvalidEvidenceId)]
    [InlineData(
        """{"hypothesis":"Wrote C:\\Windows\\Temp\\secret.bin.","hypothesisEvidenceIds":["rule:sig-1"],"benignAlternatives":["Benign."],"facts":[{"text":"Fact.","evidenceIds":["rule:sig-1"]}],"limitations":["Limited."]}""",
        AdvisorFallbackReason.UnsafeContent)]
    [InlineData(
        """{"hypothesis":"Read /Users/alice/private.txt.","hypothesisEvidenceIds":["rule:sig-1"],"benignAlternatives":["Benign."],"facts":[{"text":"Fact.","evidenceIds":["rule:sig-1"]}],"limitations":["Limited."]}""",
        AdvisorFallbackReason.UnsafeContent)]
    [InlineData(
        """{"hypothesis":"Bidi \u202E override.","hypothesisEvidenceIds":["rule:sig-1"],"benignAlternatives":["Benign."],"facts":[{"text":"Fact.","evidenceIds":["rule:sig-1"]}],"limitations":["Limited."]}""",
        AdvisorFallbackReason.UnsafeContent)]
    [InlineData(
        """{"hypothesis":"Missing benign alternatives.","hypothesisEvidenceIds":["rule:sig-1"],"benignAlternatives":[],"facts":[{"text":"Fact.","evidenceIds":["rule:sig-1"]}],"limitations":["Limited."]}""",
        AdvisorFallbackReason.MalformedResponse)]
    [InlineData(
        """{"hypothesis":"Missing facts.","hypothesisEvidenceIds":["rule:sig-1"],"benignAlternatives":["Benign."],"facts":[],"limitations":["Limited."]}""",
        AdvisorFallbackReason.MalformedResponse)]
    [InlineData(
        "not valid json at all",
        AdvisorFallbackReason.MalformedResponse)]
    public async Task RejectsUngroundedUnsafeOrMalformedModelOutputAndFallsBackCleanly(
        string responseJson,
        AdvisorFallbackReason expectedReason)
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        List<ObservationSlice> slices =
        [
            MakeSlice(
                1,
                fileWrites: 1,
                signals: [MakeSignal("sig-1", "Behmon.A.demo", "file.write", suspicious: false)]),
        ];
        var provider = new StubModelProvider("stub-bad", (_, _) => Task.FromResult<LocalAdvisorModelResponse?>(new(responseJson)));
        var advisor = new IntentAdvisor(provider);

        AdvisorReport report = await advisor.AnalyzeOnDemandAsync(slices, cancellationToken: ct);

        Assert.Equal(AdvisorReportSource.DeterministicFallback, report.Source);
        Assert.Equal(expectedReason, report.FallbackReason);
        Assert.NotEmpty(report.Hypothesis.Text);
        Assert.NotEmpty(report.BenignAlternatives);
        Assert.NotEmpty(report.Facts);
        Assert.DoesNotContain(@"C:\", report.Hypothesis.Text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("/Users/", report.Hypothesis.Text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task HandlesOversizedEmptyFailedAndCancelledModelProviderCalls()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        List<ObservationSlice> slices =
        [
            MakeSlice(1, processStarts: 1, signals: [MakeSignal("sig-1", "Behmon.A.demo", "process.start")]),
        ];

        // Oversized response
        string huge = new('a', 1_024);
        var oversizedProvider = new StubModelProvider("stub-big", (_, _) => Task.FromResult<LocalAdvisorModelResponse?>(new(huge)));
        var tightAdvisor = new IntentAdvisor(oversizedProvider, new AdvisorOptions(MaxModelResponseBytes: 512));
        AdvisorReport oversized = await tightAdvisor.AnalyzeOnDemandAsync(slices, cancellationToken: ct);
        Assert.Equal(AdvisorReportSource.DeterministicFallback, oversized.Source);
        Assert.Equal(AdvisorFallbackReason.ResponseTooLarge, oversized.FallbackReason);

        // Empty response
        var emptyProvider = new StubModelProvider("stub-empty", (_, _) => Task.FromResult<LocalAdvisorModelResponse?>(null));
        AdvisorReport empty = await new IntentAdvisor(emptyProvider).AnalyzeOnDemandAsync(slices, cancellationToken: ct);
        Assert.Equal(AdvisorFallbackReason.ProviderReturnedEmpty, empty.FallbackReason);

        // Provider IO failure falls back cleanly
        var failingProvider = new StubModelProvider("stub-io", (_, _) => Task.FromException<LocalAdvisorModelResponse?>(new IOException("Local pipe closed")));
        AdvisorReport failed = await new IntentAdvisor(failingProvider).AnalyzeOnDemandAsync(slices, cancellationToken: ct);
        Assert.Equal(AdvisorFallbackReason.ProviderFailed, failed.FallbackReason);

        // Caller cancellation MUST propagate rather than silently falling back
        using var cts = new CancellationTokenSource();
        var cancellingProvider = new StubModelProvider("stub-cancel", async (_, token) =>
        {
            await Task.Delay(TimeSpan.FromSeconds(5), token);
            return null;
        });
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            new IntentAdvisor(cancellingProvider).AnalyzeOnDemandAsync(slices, cancellationToken: cts.Token));
    }

    [Fact]
    public async Task InputValidationRejectsMalformedPrefixesDuplicateReferencesAndPathLikeIdentifiers()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        var advisor = new IntentAdvisor();

        // Non-contiguous slice index
        await Assert.ThrowsAsync<ArgumentException>(() => advisor.AnalyzeOnDemandAsync([MakeSlice(2)], cancellationToken: ct));

        // Mismatched Run or Epoch across slices fails closed
        var mismatchedRun = MakeSlice(2) with { Run = Guid.Parse("99999999-2222-3333-4444-555555555555") };
        await Assert.ThrowsAsync<ArgumentException>(() => advisor.AnalyzeOnDemandAsync([MakeSlice(1), mismatchedRun], cancellationToken: ct));
        var mismatchedEpoch = MakeSlice(2) with { Epoch = Guid.Parse("ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee") };
        await Assert.ThrowsAsync<ArgumentException>(() => advisor.AnalyzeOnDemandAsync([MakeSlice(1), mismatchedEpoch], cancellationToken: ct));
        await Assert.ThrowsAsync<ArgumentException>(() => advisor.AnalyzePostmortemAsync([MakeSlice(1), mismatchedEpoch], cancellationToken: ct));

        // Duplicate signal reference across slices
        await Assert.ThrowsAsync<ArgumentException>(() => advisor.AnalyzeOnDemandAsync(
            [
                MakeSlice(1, signals: [MakeSignal("dup-1", "Behmon.A.one", "file.write")]),
                MakeSlice(2, signals: [MakeSignal("dup-1", "Behmon.A.two", "file.write")]),
            ],
            cancellationToken: ct));

        // Path-like actor alias rejected
        await Assert.ThrowsAsync<ArgumentException>(() => advisor.AnalyzeOnDemandAsync(
            [MakeSlice(1, signals: [MakeSignal("s-1", "Behmon.A.one", "file.write", actor: @"C:\Temp\app.exe")])],
            cancellationToken: ct));

        // Invalid Kind or ATT&CK ID rejected
        await Assert.ThrowsAsync<ArgumentException>(() => advisor.AnalyzeOnDemandAsync(
            [MakeSlice(1, signals: [MakeSignal("s-1", "Behmon.A.one", "File Write")])],
            cancellationToken: ct));
        await Assert.ThrowsAsync<ArgumentException>(() => advisor.AnalyzeOnDemandAsync(
            [MakeSlice(1, signals: [MakeSignal("s-1", "Behmon.A.one", "file.write", techniques: ["NOT-MITRE"])])],
            cancellationToken: ct));

        // Out-of-prefix experimental score rejected
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => advisor.AnalyzeOnDemandAsync(
            [MakeSlice(1)],
            experimentalScores: [new SliceSuspicionScore(2, ExperimentalScoreOutcome.Review, 0.9)],
            cancellationToken: ct));
    }

    private static byte[] CreateUniform256BytePattern(int length)
    {
        byte[] data = new byte[length];
        for (int i = 0; i < length; i++)
        {
            data[i] = (byte)(i & 0xFF);
        }

        return data;
    }

    private sealed class StubModelProvider(
        string providerName,
        Func<LocalAdvisorModelRequest, CancellationToken, Task<LocalAdvisorModelResponse?>> handler)
        : ILocalAdvisorModelProvider
    {
        public string ProviderName { get; } = providerName;

        public Task<LocalAdvisorModelResponse?> GenerateAsync(
            LocalAdvisorModelRequest request,
            CancellationToken cancellationToken = default) =>
            handler(request, cancellationToken);
    }
}
