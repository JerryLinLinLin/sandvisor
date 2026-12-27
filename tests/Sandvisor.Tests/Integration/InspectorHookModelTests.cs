using System.Text;
using System.Text.Json;
using Sandvisor.Analysis;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InspectorHookModelTests
{
    private const string Actor = "P0123456789abcdef01234567";
    private static readonly HookActivity s_files = new(Actor, HookCategory.File, 3, 2, 1, 1, 1, 1, 0);
    private static readonly HookActivity s_input = new(Actor, HookCategory.Input, 0, 0, 0, 0, 0, 0, 2);

    private static ObservationSlice Slice(params HookActivity[] rows) =>
        new(Guid.NewGuid(), Guid.NewGuid(), 1, DateTimeOffset.UnixEpoch, false, 0, 0, 0, 0, 0, 0, [])
        {
            ApiCalls = rows.Sum(row => row.Calls),
            Hooks = new(HookSummary.CurrentVersion, 0, 0, 0, false, rows),
        };

    [Fact]
    public async Task ChoicePromptCountsReportsOnceAndFrozenPrefixesRemainCitable()
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        string? prompt = null;
        var scorer = new LocalChoiceScorer("field-test", (text, _) =>
        {
            prompt = text;
            return ValueTask.FromResult<BehaviorScoreWeights?>(new(0.1, 0.2, 0.7));
        });
        var session = new InspectorSession(new() { Mode = ExperimentalScoringMode.LocalModel }, scorer);
        HookActivity[] rows = [s_files, s_input];
        ObservationSlice first = Slice(rows);
        var window = new ObservationWindow(ObservationWindow.CurrentVersion, false, [first]);
        await session.UpdateAsync(window, token);
        Assert.NotNull(prompt);
        Assert.Contains(" | H 3 1 1 1 1 1 2 0 0 0 0 Input=0/2, File=3/0", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain(Actor, prompt, StringComparison.Ordinal);
        InspectorSnapshot prefix = session.Snapshot();
        rows[0] = s_files with { Succeeded = 0 };
        await Assert.ThrowsAsync<ArgumentException>(() => session.UpdateAsync(window, token));
        var replay = window with { Slices = [first with { Hooks = Slice(s_files, s_input).Hooks }] };
        await session.UpdateAsync(replay, token);
        AdvisorReport report = await prefix.AnalyzeNowAsync(token);
        AdvisorEvidenceLink link = Assert.Single(report.EvidenceLinks, e => e.Kind == AdvisorEvidenceKind.HookSummary);
        Assert.Equal("hook:1", link.EvidenceId);
        Assert.Equal(Actor, link.Actor);
        Assert.Contains("File=3/0", link.Summary, StringComparison.Ordinal);
        Assert.Contains("Input=0/2", link.Summary, StringComparison.Ordinal);
        Assert.Contains(report.Facts, fact => fact.EvidenceIds.Contains(link.EvidenceId));
        Assert.Contains(report.Limitations, text => text.Contains("ETW", StringComparison.Ordinal));
        Assert.Empty(report.TechniqueIds);
        Assert.Equal(1, prefix.ThroughIndex);
    }

    [Fact]
    public async Task OnlyReviewedGuestReportsWithMatchingActorCategoryAndKindSupplyHints()
    {
        string? prompt = null;
        var scorer = new LocalChoiceScorer("hint-test", (value, _) =>
        {
            prompt = value;
            return ValueTask.FromResult<BehaviorScoreWeights?>(new(0.1, 0.2, 0.7));
        });
        var session = new InspectorSession(new() { Mode = ExperimentalScoringMode.LocalModel }, scorer);
        var slice = Slice(s_input, s_files with { Signals = 1 }) with
        {
            Signals =
            [
                new("one", Actor, "Behmon.A.discovery.inventory", "process.start", 1, false, []),
                new("two", Actor, "Hook.UnknownPrivateToken", "api.signal", 1, false, []),
                new("three", Actor, "Hook.ChromiumAbeAttempt", "api.signal", 1, true, []),
                new("four", Actor, "Hook.ScreenCapture", "api.call", 1, false, []),
                new("five", "Pffffffffffffffffffffffff", "Hook.ScreenCapture", "api.signal", 1, false, []),
                new("six", Actor, "Hook.VssShadowCopyDelete", "api.signal", 1, true, []),
            ],
        };
        await session.UpdateAsync(new(1, false, [slice]), TestContext.Current.CancellationToken);
        Assert.NotNull(prompt);
        Assert.Contains(" | guest reports shadow copy deletion request", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("Hook.", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("screen copy", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("browser secret", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("PrivateToken", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain(Actor, prompt, StringComparison.Ordinal);
        Assert.Throws<ArgumentException>(() => AdvisorPromptFormatter.Format(new(AdvisorMode.OnDemand, [slice])));
        var wrongCategory = slice with { Signals = [slice.Signals[2]] };
        Assert.Throws<ArgumentException>(() => AdvisorPromptFormatter.Format(new(AdvisorMode.OnDemand, [wrongCategory])));
        Assert.Equal(1, BehaviorCategories.Predict([wrongCategory], TestContext.Current.CancellationToken).RunSummary.InvalidSignalsRejected);
        var valid = slice with { Signals = [slice.Signals[^1] with { Techniques = ["T1490"] }] };
        LocalAdvisorModelRequest request = AdvisorPromptFormatter.Format(new(AdvisorMode.OnDemand, [valid]));
        Assert.Contains("rule:six", request.AllowedEvidenceIds);
        Assert.Contains("hook:1", request.AllowedEvidenceIds);
        Assert.Contains("attempts", request.SystemInstructions, StringComparison.Ordinal);
    }

    [Fact]
    public async Task InvalidCountsIdentitiesAndConflictingCopiesNeverReachInference()
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        var scorer = new LocalChoiceScorer("reject", (_, _) => throw new InvalidOperationException());
        var engine = new ExperimentalBehaviorScoringEngine(new() { Mode = ExperimentalScoringMode.LocalModel }, scorer);
        foreach (ObservationSlice invalid in new[]
        {
            Slice(s_files) with { ApiCalls = 4 },
            Slice(s_files with { Actor = @"C:\untrusted\data.txt" }),
            Slice(s_files with { EtwPairs = 3 }),
            Slice(s_files) with { Hooks = new(1, 0, 0, 0, true, [s_files]) },
            Slice(s_input) with { Hooks = new(1, 0, 0, 1, false, [s_input]) },
            Slice(s_files, s_files),
            Slice(s_files with { Category = (HookCategory)999 }),
        })
        {
            Assert.Equal(SliceIngestionDisposition.InvalidSliceRejected, (await engine.ObserveAsync(invalid, token)).Disposition);
            Assert.Throws<ArgumentException>(() => AdvisorPromptFormatter.Format(new(AdvisorMode.Postmortem, [invalid])));
        }
        var row = new TemporalSliceFeatures(1, 0, false, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, [])
        { ApiCalls = 3, Hooks = Slice(s_files).Hooks };
        var input = new TemporalScoringInput(ExperimentalScoringOptions.CurrentContractVersion, Guid.NewGuid(),
            Guid.NewGuid(), 1, DateTimeOffset.UnixEpoch, false, false, row, [row]);
        string wire = JsonSerializer.Serialize(input, ScoringJsonContext.Default.TemporalScoringInput);
        TemporalScoringInput? restored = JsonSerializer.Deserialize(wire, ScoringJsonContext.Default.TemporalScoringInput);
        Assert.NotNull(restored);
        Assert.NotNull(LocalChoiceScorer.FormatPrompt(restored));
        Assert.Null(LocalChoiceScorer.FormatPrompt(input with { CurrentSlice = row with { Hooks = null } }));
    }

    [Fact]
    public async Task SignalOnlyPostmortemKeepsCoverageAndGroundsModelFacts()
    {
        var provider = new SelectHookEvidence();
        var session = new InspectorSession(new() { Mode = ExperimentalScoringMode.ExperimentalFeatureBaseline },
            advisor: provider);
        var slice = Slice(s_input);
        slice = slice with { Hooks = slice.Hooks! with { Partial = true, UnattributedSignals = 1 } };
        CancellationToken token = TestContext.Current.CancellationToken;
        ScoringRunSnapshot? scores = await session.UpdateAsync(new(1, false, [slice]), token);
        Assert.Equal(1, scores?.Overall.PartialSliceCount);
        Assert.Equal(ScoringOutcome.Insufficient, scores?.Latest?.Outcome);
        AdvisorReport final = await session.Snapshot().AnalyzePostmortemAsync(cancellationToken: token);
        Assert.True(final.PartialCoverage);
        Assert.Equal(AdvisorReportSource.LocalModel, final.Source);
        AdvisorClaim fact = Assert.Single(final.Facts);
        Assert.Equal("hook:1", Assert.Single(fact.EvidenceIds));
        Assert.Contains("Input=0/2", fact.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("unsupported", fact.Text, StringComparison.OrdinalIgnoreCase);
        Assert.Null(Assert.Single(final.EvidenceLinks, link => link.EvidenceId == "hook:1").Actor);
        Assert.Contains(final.Limitations, note => note.Contains("ETW", StringComparison.Ordinal));
    }

    [Fact]
    public async Task GroundedIntegrityReportsAreDistinctAndUnsupportedActorsCannotRaiseTheBaseline()
    {
        var row = new HookActivity(Actor, HookCategory.Integrity, 0, 0, 0, 0, 0, 0, 1);
        BehaviorSignal report = new("first", Actor, "Hook.UnhookProtectText", "api.signal", 1, true, []);
        var slice = Slice(row);
        TemporalScoringInput Input(BehaviorSignal signal)
        {
            var features = new TemporalSliceFeatures(1, 0, false, 0, 0, 0, 0, 0, 0, 1,
                signal.Suspicious ? 1 : 0, 1, 1, 1, 0, 0, [signal]) { Hooks = slice.Hooks };
            return new(ExperimentalScoringOptions.CurrentContractVersion, slice.Run, slice.Epoch,
                1, slice.EndUtc, false, false, features, [features]);
        }
        string? prompt = LocalChoiceScorer.FormatPrompt(Input(report));
        Assert.Contains("guest reports hook integrity change", prompt, StringComparison.Ordinal);
        Assert.NotEqual(prompt, LocalChoiceScorer.FormatPrompt(Input(report with
        {
            Code = "Hook.ApiHookCircuitBreakerTripped", Suspicious = false,
        })));
        var forged = report with { Actor = "Pffffffffffffffffffffffff" };
        var scorer = new TransparentFeatureBaselineScorer();
        CancellationToken token = TestContext.Current.CancellationToken;
        var valid = await scorer.ScoreAsync(Input(report), token);
        var invalid = await scorer.ScoreAsync(Input(forged), token);
        Assert.NotNull(valid);
        Assert.NotNull(invalid);
        Assert.True(valid.Suspicious > invalid.Suspicious);
        Assert.Throws<ArgumentException>(() => AdvisorPromptFormatter.Format(new(AdvisorMode.OnDemand,
            [slice with { Signals = [report, report with { Reference = "duplicate" }] }])));
    }

    [Fact]
    public void LargestCategoriesStayBoundedAndLegacyInputsKeepTheirOriginalText()
    {
        HookActivity[] rows = Enum.GetValues<HookCategory>()
            .Select(category => new HookActivity(Actor, category, 500_000, 1, 1, 2, 3, 1, 500_000)).ToArray();
        ObservationSlice slice = Slice(rows);
        TemporalSliceFeatures[] window = Enumerable.Range(1, 32).Select(index =>
            new TemporalSliceFeatures(index, long.MaxValue, false, 10_000_000, 10_000_000, 10_000_000,
                10_000_000, 10_000_000, 10_000_000, 0, 0, 0, 0, 0, 0, 0, [])
            { ApiCalls = slice.ApiCalls, Hooks = slice.Hooks }).ToArray();
        var input = new TemporalScoringInput(ExperimentalScoringOptions.CurrentContractVersion, slice.Run,
            slice.Epoch, 32, slice.EndUtc, false, false, window[^1], window);
        string? text = LocalChoiceScorer.FormatPrompt(input);
        Assert.NotNull(text);
        Assert.Contains("+13 more", text, StringComparison.Ordinal);
        Assert.InRange(Encoding.UTF8.GetByteCount(text), 1, LocalChoiceScorer.MaxPromptBytes);
        var legacy = window[^1] with { Hooks = null };
        string? old = LocalChoiceScorer.FormatPrompt(input with { CurrentSlice = legacy, ContiguousWindow = [legacy] });
        Assert.NotNull(old);
        Assert.DoesNotContain("Guest hooks", old, StringComparison.Ordinal);
        var request = AdvisorPromptFormatter.Format(new(AdvisorMode.Postmortem, [slice]), new(MaxContextBytes: 512));
        Assert.True(request.ContextTruncated);
        Assert.InRange(Encoding.UTF8.GetByteCount(request.StructuredContextJson), 1, 512);
        Assert.DoesNotContain("hook:1", request.AllowedEvidenceIds);
    }

    private sealed class SelectHookEvidence : ILocalAdvisorModelProvider
    {
        public string ProviderName => "test-advisor";

        public Task<LocalAdvisorModelResponse?> GenerateAsync(
            LocalAdvisorModelRequest request, CancellationToken cancellationToken = default)
        {
            Assert.Equal(AdvisorMode.Postmortem, request.Mode);
            Assert.Contains("hook:1", request.AllowedEvidenceIds);
            Assert.Contains("Input=0/2", request.StructuredContextJson, StringComparison.Ordinal);
            return Task.FromResult<LocalAdvisorModelResponse?>(new("""
                {"hypothesis":"The guest reported input activity.","hypothesisEvidenceIds":["hook:1"],
                 "benignAlternatives":["Ordinary desktop use."],
                 "facts":[{"text":"Unsupported model assertion.","evidenceIds":["hook:1"]}],
                 "limitations":["Only aggregate counts are available."]}
                """));
        }
    }
}
