using System.Text.Json;
using Sandvisor.Analysis;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Matcher.OpenRules;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InspectorHookPipelineTests
{
    private const string GuestText = "arbitrary-test-payload";
    private static readonly DateTimeOffset s_start = DateTimeOffset.UnixEpoch.AddDays(20_000);
    private static readonly TelemetryProcessRecord s_actor =
        new(41, 0, "fixture.exe", null, GuestText, s_start, ProcessStartKey: 490);
    private static readonly TelemetryApiEvent s_call = new(1, s_start.AddSeconds(1), 0x0204, "File",
        "NtDeleteFile", "ntdll.dll", GuestText, "0x00000000", GuestText, 41, ProcessStartKey: 490,
        CallerModule: GuestText, Detail: GuestText);
    private static readonly TelemetryFileEvent s_delete =
        new(2, s_call.TimestampUtc.AddMilliseconds(1), "Deleted", GuestText, null, 41, ProcessStartKey: 490);
    private static readonly TelemetrySecuritySignal s_signal = new(1, s_call.TimestampUtc,
        "RemotePeInjection", "Memory", TelemetrySignalSeverity.High, TelemetryTrustLevel.GuestReported,
        71, GuestText, GuestText, GuestText, 41, 490, TelemetrySource.UserApiHook);
    private static readonly DetectionProfile s_profile = new(
        [DetectionProfile.Bundle("community", true), DetectionProfile.Bundle("system", true),
         DetectionProfile.Bundle("monitoring", true), DetectionProfile.Bundle("hooks")])
    {
        CaptureBehaviorSlices = true,
    };

    private static OpenRuleRun NewRun() => new(s_profile, Guid.NewGuid(), "fixture", null, null, 0);

    private static GuestTelemetryBatch Wire(GuestTelemetryBatch page)
    {
        const TelemetryStreamFrameKind Kind = TelemetryStreamFrameKind.Batch;
        return TelemetryStreamProtocol.DecodePayload(Kind,
            TelemetryStreamProtocol.EncodePayload(new(Kind, Batch: page))).Batch!;
    }

    [Fact]
    public void RegistryPressurePreservesIndependentReportsAndMarksMatcherLoss()
    {
        var run = NewRun();
        var registry = new TelemetryRegistryEvent[Sandvisor.Service.Orchestration.SandboxTelemetryDatabase.MaxBatchRegistryEvents];
        for (int i = 0; i < registry.Length; i++)
        {
            registry[i] = new(i + 1, s_start.AddMilliseconds(i), "SetValue",
                @"HKCU\Software\Synthetic", "Value", "1", "fixture.exe", 41, ProcessStartKey: 490);
        }
        var page = new GuestTelemetryBatch(registry.Length, [s_actor], [], registry, [],
            ProcessRevision: 1, SecuritySignals: [s_signal]);
        run.Observe(page, 0, false, null, 0, new Dictionary<long, long> { [1] = 90_000 });
        BehaviorRuleSummary snapshot = run.Snapshot();
        Assert.True(snapshot.Truncated);
        Assert.True(snapshot.Partial);
        var report = Assert.Single(snapshot.Findings, finding => finding.Source == "hooks");
        Assert.Equal(90_000, report.EvidenceSequence);
        ObservationSlice slice = Assert.Single(snapshot.Window!.Slices);
        Assert.True(slice.Partial);
        Assert.Equal(registry.Length, slice.RegistryChanges);
        Assert.Equal(1, Assert.Single(slice.Hooks!.Activities).Signals);
        Assert.Contains(slice.Signals, item => item.Kind == "api.signal");
    }

    [Fact]
    public void AllCatalogRowsAndBundledHookRulesSurviveTransportAndInspectorProjection()
    {
        OpenRuleSet.ValidateSelection(s_profile.Sources.Select(s => s.Rules));
        Assert.Equal(304, s_profile.Sources.Sum(s => s.Rules.Count));
        var reached = new HashSet<string>(StringComparer.Ordinal);
        foreach (HookSpecManifestEntry api in HookCoverageManifestGenerated.AllApis)
        {
            Observe(new(1, [s_actor], [], [], [], ApiEvents: [s_call with
            {
                ApiId = api.ApiId, ApiName = api.ApiName, ModuleName = api.ModuleName,
                Category = api.Category == "Unhook" ? "Integrity" : api.Category,
            }]));
        }
        foreach (var entry in HookCoverageManifestGenerated.AllSignals)
        {
            Report(entry.SignalCode, entry.Category);
        }
        Report("AgentPipeOrPathProbed", "AgentTamper");
        Report("AgentOpenProcessTamperAttempt", "AgentTamper");
        Report("AgentTerminateProcessAttempt", "AgentTamper");
        Report("HookRingTampered", "Integrity");
        Report("ApiHookCircuitBreakerTripped", "Integrity");
        Assert.Equal(71, reached.Count);

        void Report(string code, string category) => Observe(new(0, [s_actor], [], [], [],
            SecuritySignals: [s_signal with { SignalCode = code, Category = category }]));

        void Observe(GuestTelemetryBatch batch)
        {
            var run = NewRun();
            run.Observe(Wire(batch), 0, false, null);
            var window = Assert.IsType<ObservationWindow>(run.Snapshot().Window);
            Assert.True(window.IsValid());
            var interval = Assert.Single(window.Slices);
            var summary = Assert.IsType<HookSummary>(interval.Hooks);
            Assert.Equal(0, summary.Unattributed + summary.Unclassified + summary.UnattributedSignals);
            var row = Assert.Single(summary.Activities);
            Assert.Equal(1, row.Calls + row.Signals);
            foreach (var signal in interval.Signals.Where(s => s.Kind is "api.call" or "api.signal"))
            {
                Assert.Equal(row.Actor, signal.Actor);
                reached.Add(signal.Code);
            }
            Assert.Equal(0, BehaviorCategories.Predict([interval], TestContext.Current.CancellationToken)
                .RunSummary.InvalidSignalsRejected);
            _ = AdvisorPromptFormatter.Format(new(AdvisorMode.OnDemand, [interval]));
            Assert.DoesNotContain(GuestText, JsonSerializer.Serialize(window), StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task SignalOnlyPageReachesBothModelsAndDoesNotChangeAnEarlierSnapshot()
    {
        var run = NewRun();
        var token = TestContext.Current.CancellationToken;
        var prompts = new List<string>();
        var model = new LocalChoiceScorer("fixture", (prompt, _) =>
        {
            prompts.Add(prompt);
            Assert.True(BehaviorScoreWeights.TryCreate(0.1, 0.6, 0.3, out var weights));
            return ValueTask.FromResult<BehaviorScoreWeights?>(weights);
        });
        var session = new InspectorSession(new() { Mode = ExperimentalScoringMode.LocalModel }, model);
        run.Observe(Wire(new(2, [s_actor], [s_delete], [], [], ProcessRevision: 1, ApiEvents: [s_call])),
            0, false, new Dictionary<long, long> { [1] = 8, [2] = 7 });
        var finding = Assert.Single(run.Snapshot().Findings, f => f.Event == "api.call");
        Assert.Equal(8, finding.EvidenceSequence);
        Assert.Equal(new NearbyEtwObservation("file.delete", 7, TimeSpan.TicksPerMillisecond), finding.NearbyEtw);
        await session.UpdateAsync(run.Snapshot().Window!, token);
        InspectorSnapshot first = session.Snapshot();
        GuestTelemetryBatch report = Wire(new(2, [], [], [], [], ProcessRevision: 1, SecuritySignals: [s_signal]));
        run.Observe(report, 2, false, null, 0, new Dictionary<long, long> { [1] = 9 });
        run.Observe(report, 2, false, null, 1);
        var window = run.Snapshot().Window!;
        Assert.Equal(2, window.Slices.Count);
        Assert.Equal(1, window.Slices.Sum(s => s.ApiCalls));
        Assert.Equal(9, Assert.Single(run.Snapshot().Findings, f => f.Event == "api.signal").EvidenceSequence);
        var scores = await session.UpdateAsync(window, token);
        Assert.Equal(2, scores!.Points.Count);
        Assert.Equal(2, prompts.Count);
        Assert.All(prompts, p =>
        {
            Assert.Contains(" | H ", p, StringComparison.Ordinal);
            Assert.DoesNotContain(GuestText, p, StringComparison.Ordinal);
        });
        Assert.Empty((await first.AnalyzeNowAsync(token)).TechniqueIds);
        InspectorSnapshot final = session.Snapshot();
        Assert.Contains(final.PredictCategories(token).RunSummary.Axes,
            axis => axis.Axis == BehaviorCategoryAxis.Loader && axis.Evidence.Any(e => e.RuleCode == "Hook.RemotePeInjection"));
        foreach (var analysis in new[] { await final.AnalyzeNowAsync(token), await final.AnalyzePostmortemAsync(null, token) })
        {
            Assert.Contains("T1055.002", analysis.TechniqueIds);
            Assert.Contains(analysis.EvidenceLinks, l => l.Kind == AdvisorEvidenceKind.HookSummary);
            Assert.DoesNotContain(GuestText, JsonSerializer.Serialize(analysis), StringComparison.Ordinal);
        }
    }

    [Fact]
    public void WrongGenerationAndStaleOrMissingLifetimeCannotSupportAnApiRule()
    {
        foreach (var actor in new[] { s_actor with { ProcessId = 55 }, s_actor with { ProcessStartKey = 999 },
            s_actor with { StartedAtUtc = s_start.AddSeconds(3) },
            s_actor with { ExitedAtUtc = s_call.TimestampUtc, IsAlive = false } })
        {
            var run = NewRun();
            run.Observe(new(0, [actor], [], [], [], ProcessRevision: 1), 0, false, null);
            run.Observe(new(1, [], [], [], [], ProcessRevision: 1, ApiEvents: [s_call], SecuritySignals: [s_signal]),
                0, false, null);
            AssertUnresolved(run);
        }
        var stale = NewRun();
        stale.Observe(new(0, [s_actor], [], [], [], ProcessRevision: 2), 0, false, null);
        stale.Observe(new(1, [], [], [], [], ProcessRevision: 3, ApiEvents: [s_call], SecuritySignals: [s_signal]),
            0, false, null);
        AssertUnresolved(stale);

        static void AssertUnresolved(OpenRuleRun run)
        {
            var summary = run.Snapshot();
            Assert.DoesNotContain(summary.Findings, f => f.Source == "hooks");
            Assert.True(summary.Window!.Slices[^1].Partial);
            Assert.Equal(1, summary.Window.Slices[^1].Hooks!.Unattributed);
            Assert.Equal(1, summary.Window.Slices[^1].Hooks!.UnattributedSignals);
        }
    }

    [Fact]
    public void ASignalCursorHoleIsPartialAndAnAmbiguousDuplicateGetsNoCredit()
    {
        var run = NewRun();
        var late = s_signal with { Sequence = 2 };
        run.Observe(new(0, [s_actor], [], [], [], SecuritySignals: [late]), 0, false, null);
        var view = run.Snapshot();
        Assert.True(Assert.Single(view.Window!.Slices).Partial);
        Assert.Equal("partial", Assert.Single(view.Sources, s => s.Id == "hooks").Status);
        Assert.DoesNotContain(view.Sources, s => s.Id != "hooks" && s.Status == "partial");
        Assert.Single(view.Findings, f => f.Event == "api.signal");
        run = NewRun();
        run.Observe(new(0, [s_actor], [], [], [], SecuritySignals: [s_signal, s_signal]), 0, false, null);
        view = run.Snapshot();
        Assert.True(Assert.Single(view.Window!.Slices).Partial);
        Assert.DoesNotContain(view.Findings, f => f.Event == "api.signal");
    }

    [Fact]
    public void RuntimeEtwAndSyntheticMemoryReceiptsAdvanceTheCursorOnly()
    {
        var run = NewRun();
        run.Observe(new(3, [s_actor], [s_delete with
        {
            Sequence = 3, Source = TelemetrySource.UserApiHook, Action = "MemoryCapture",
        }], [], [], ApiEvents:
        [
            s_call with { Source = TelemetrySource.LiveKernel, ApiId = 0, ApiName = "DotNetModuleLoad" },
            s_call with { Sequence = 2, ApiName = "MemoryPayloadCapture", ModuleName = "Sandvisor.Hook" },
        ]), 0, false, null);
        var summary = run.Snapshot();
        var slice = Assert.Single(summary.Window!.Slices);
        Assert.Null(slice.Hooks);
        Assert.Equal(0, slice.ApiCalls + slice.FileWrites);
        Assert.False(slice.Partial);
        Assert.DoesNotContain(summary.Findings, f => f.Source == "hooks");
    }

    [Fact]
    public void InspectorActorLimitNeverDisablesMatchingOrCrowdsOutALateReport()
    {
        var actors = Enumerable.Range(1, HookSummary.MaxActivities + 8)
            .Select(i => s_actor with { ProcessStartKey = (ulong)i, ProcessId = 100 + i }).ToArray();
        var calls = actors.Select(actor => s_call with
        {
            ProcessId = actor.ProcessId, ProcessStartKey = actor.ProcessStartKey, Sequence = (long)actor.ProcessStartKey,
        }).ToArray();
        var signal = s_signal with { ProcessId = actors[^1].ProcessId, ProcessStartKey = actors[^1].ProcessStartKey };
        var run = NewRun();
        run.Observe(new(calls.Length, actors, [], [], [], ApiEvents: calls, SecuritySignals: [signal]), 0, false, null);
        var view = run.Snapshot();
        var slice = Assert.Single(view.Window!.Slices);
        Assert.True(slice.Partial);
        Assert.True(view.Window.IsValid());
        Assert.Equal(calls.Length, Assert.Single(view.Findings, f => f.Event == "api.call").Occurrences);
        Assert.Equal(HookSummary.MaxActivities, slice.Hooks!.Activities.Count);
        Assert.Equal(9, slice.Hooks.Unattributed);
        Assert.Contains(slice.Signals, item => item.Code == "Hook.RemotePeInjection");
    }

    [Fact]
    public void AnAmbiguousLateFailedOrCrossGenerationObservationCannotBePaired()
    {
        var late = s_delete with { TimestampUtc = s_call.TimestampUtc.AddMilliseconds(251) };
        var other = s_delete with { ProcessId = 99, ProcessStartKey = 99 };
        var failed = s_call with { ReturnStatus = "0xC0000022" };
        Check([s_call], [late]);
        Check([s_call], [other]);
        Check([failed], [s_delete]);
        Check([s_call], [s_delete, s_delete with { Sequence = 3 }]);
        Check([s_call, s_call with { Sequence = 3 }], [s_delete]);

        static void Check(TelemetryApiEvent[] calls, TelemetryFileEvent[] files)
        {
            var run = NewRun();
            run.Observe(new(calls.Length + files.Length, [s_actor], files, [], [], ApiEvents: calls),
                0, false, new Dictionary<long, long> { [1] = 101, [2] = 104, [3] = 112 });
            var summary = run.Snapshot();
            var activity = Assert.Single(Assert.Single(summary.Window!.Slices).Hooks!.Activities);
            Assert.Equal(0, activity.EtwPairs);
            Assert.Null(Assert.Single(summary.Findings, f => f.Event == "api.call").NearbyEtw);
        }
    }
}
