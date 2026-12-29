using System.Diagnostics;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class LongSessionDispatchTests
{
    private const string Sandbox = "long-session";
    internal const string Owner = "S-1-5-21-1000000001-2000000002-3000000003-1001";
    private const string Reply = """
        {"answers":{"risk_level":{"probabilities":{"benign":0.90,"low_risk":0.05,"suspicious":0.03,"malicious":0.02}}}}
        """;

    [Fact]
    public async Task RollingDispatchSurvivesSameBootReopenAndSendsExactlyOneFinalRequest()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await using var server = new DetectionPipelineIntegrationTests.LoopbackHttpMockServer(static _ => (200, Reply));
        string root = Directory.CreateTempSubdirectory().FullName;
        try
        {
            string path = Path.Combine(root, "telemetry.db");
            var clients = new ModelProtocolClients();
            var vault = new ModelVaultStore(root, clients);
            ConfigureLoopbackProfile(vault, server.BaseUrl);
            var rules = new RulePackManager(root);
            long ticks = 0;
            long sequence = 0;
            var admission = new DecisionAdmission(() => ticks);
            DateTimeOffset epoch = DateTimeOffset.UnixEpoch.AddDays(20000);

            using (var db = new SandboxTelemetryDatabase(Sandbox, Sandbox, path))
            {
                SandboxDetectionPipeline pipeline = Hydrate(db);
                await RunLiveAsync(db, pipeline, 1, 19, ct);
                ticks += 5 * Stopwatch.Frequency;
                DetectionBatchOutput changed = ObserveWrite(db, pipeline, "Created");
                Assert.Null(changed.AsyncDecisionPlan);
                pipeline.PersistBatchOutput(db, changed);
                Assert.True(db.LoadDetectionSessionState()?.Window?.HasUnchargedNovelty);
            }

            using (var db = new SandboxTelemetryDatabase(Sandbox, Sandbox, path))
            {
                SandboxDetectionPipeline pipeline = Hydrate(db);
                ticks += 6 * Stopwatch.Frequency;
                DetectionBatchOutput due = ObserveWrite(db, pipeline, "Created");
                Assert.Equal("new_observation", due.AsyncDecisionPlan?.TriggerReason);
                await DispatchAsync(db, pipeline, due, ct);
                Assert.False(db.LoadDetectionSessionState()?.Window?.HasUnchargedNovelty);
            }

            using (var db = new SandboxTelemetryDatabase(Sandbox, Sandbox, path))
            {
                SandboxDetectionPipeline pipeline = Hydrate(db);
                Assert.Equal(1, pipeline.BootSeq);
                Assert.NotEmpty(Assert.IsType<DecisionWindow>(db.LoadDetectionSessionState()?.Window).Ages);
                ticks += 15 * Stopwatch.Frequency;
                DetectionBatchOutput repeat = ObserveWrite(db, pipeline);
                Assert.Null(repeat.AsyncDecisionPlan);
                pipeline.PersistBatchOutput(db, repeat);
                await RunLiveAsync(db, pipeline, 21, 26, ct);

                // Stop immediately after call 26, with the regular throttle still in effect.
                DetectionBatchOutput stop = pipeline.FinalizeSessionEvaluation(Now());
                Assert.True(stop.AsyncDecisionPlan is { IsFinalEvaluation: true });
                // Another sandbox owns the final lane. No persisted charge
                // until the same plan can reserve it successfully.
                pipeline.PersistBatchOutput(db, stop);
                using (var blocker = admission.TryReserve(Owner, 1, isFinal: true))
                {
                    Assert.NotNull(blocker);
                    Assert.False(pipeline.TryReserveDecisionDispatch(stop.AsyncDecisionPlan!, db));
                    Assert.False(db.LoadDetectionSessionState()?.Window?.FinalSpent);
                }

                await DispatchAsync(db, pipeline, stop, ct, persisted: true);
                Assert.Null(await pipeline.QueryReservedFinalDecisionAsync(stop.AsyncDecisionPlan!, ct));
                Assert.True(db.LoadDetectionSessionState()?.Window is { FinalSpent: true });
            }

            using (var db = new SandboxTelemetryDatabase(Sandbox, Sandbox, path))
            {
                SandboxDetectionPipeline pipeline = Hydrate(db);
                ticks += 700 * Stopwatch.Frequency;
                Assert.Null(pipeline.FinalizeSessionEvaluation(Now()).AsyncDecisionPlan);
                Assert.Equal(27, db.LoadDetectionSlices(1).Count(static slice => slice.Source == "decision_model"));
            }

            IReadOnlyList<DetectionPipelineIntegrationTests.CapturedHttpRequest> requests = server.Requests;
            Assert.Equal(27, requests.Count);
            Assert.All(requests, static request =>
            {
                Assert.Equal("POST", request.Method);
                Assert.Equal("/v1/decisions", request.Path);
            });
            Assert.All(requests.Take(26),
                static request => Assert.Contains("final=0", request.Body, StringComparison.Ordinal));
            Assert.Contains("final=1", requests[^1].Body, StringComparison.Ordinal);

            DateTimeOffset Now() => epoch.AddSeconds(ticks / Stopwatch.Frequency);

            SandboxDetectionPipeline Hydrate(SandboxTelemetryDatabase db)
            {
                var pipeline = new SandboxDetectionPipeline(Sandbox, Sandbox, Owner, rules, vault, clients,
                    new NeroReportEngine(clients), timestampProvider: () => ticks, admission: admission);
                pipeline.EnsureHydrated(db);
                return pipeline;
            }

            DetectionBatchOutput ObserveWrite(SandboxTelemetryDatabase db, SandboxDetectionPipeline pipeline,
                string action = "Modified")
            {
                sequence++;
                var batch = new GuestTelemetryBatch(sequence, [],
                    [new(sequence, Now(), action, @"C:\work\progress.log", "worker.exe", 872, 64,
                        ProcessStartKey: 15872)], [], []);
                DetectionBatchOutput output = pipeline.EvaluateGuestBatch(batch);
                db.MergeGuestBatch(Sandbox, batch, ownerSid: Owner);
                return output;
            }

            async Task RunLiveAsync(SandboxTelemetryDatabase db, SandboxDetectionPipeline pipeline,
                int first, int last, CancellationToken cancellationToken)
            {
                for (int call = first; call <= last; call++)
                {
                    ticks += 65 * Stopwatch.Frequency;
                    // An idle page cannot trigger a heartbeat even when enough time has passed.
                    DetectionBatchOutput idle = pipeline.EvaluateGuestBatch(new(sequence, [], [], [], []));
                    Assert.Null(idle.AsyncDecisionPlan);
                    pipeline.PersistBatchOutput(db, idle);

                    await DispatchAsync(db, pipeline, ObserveWrite(db, pipeline), cancellationToken);
                    if (call is 5 or 18 or 23)
                    {
                        // A new sequence number for the same write is still routine activity.
                        ticks += 15 * Stopwatch.Frequency;
                        DetectionBatchOutput repeat = ObserveWrite(db, pipeline);
                        Assert.NotNull(repeat.Slice);
                        Assert.Null(repeat.AsyncDecisionPlan);
                        pipeline.PersistBatchOutput(db, repeat);
                    }

                    Assert.Equal(call, server.Requests.Count);
                }
            }
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    private static async Task DispatchAsync(SandboxTelemetryDatabase db, SandboxDetectionPipeline pipeline,
        DetectionBatchOutput output, CancellationToken cancellationToken, bool persisted = false)
    {
        if (!persisted)
        {
            pipeline.PersistBatchOutput(db, output);
        }

        AsyncDecisionDispatchPlan plan = Assert.IsType<AsyncDecisionDispatchPlan>(output.AsyncDecisionPlan);
        Assert.True(pipeline.TryReserveDecisionDispatch(plan, db));
        JuliusModelAnswer? answer = null;
        if (plan.IsFinalEvaluation)
        {
            answer = await pipeline.QueryReservedFinalDecisionAsync(plan, cancellationToken);
        }
        else
        {
            // Await the actual worker, including its finally block releasing the in-flight slot.
            await pipeline.LaunchReservedAsyncDecisionCall(plan, (_, _, _, result, _) =>
            {
                answer = result;
                return Task.CompletedTask;
            }, cancellationToken);
        }

        Assert.NotNull(answer);
        (int lowest, double elapsed) = db.GetPreTargetLowestSafetyScore(plan.BootSeq, plan.TargetSliceIndex);
        JuliusBackfillResult? backfill = pipeline.ApplyAsyncDecisionBackfill(plan.BootSeq, plan.TargetSliceIndex,
            plan.PreviousScoreBeforeTarget, answer, plan.IsFinalEvaluation, lowest, elapsed, plan);
        Assert.NotNull(backfill);
        DetectionSliceDto point = Assert.Single(backfill.UpdatedSlices);
        Assert.Equal("decision_model", point.Source);
        Assert.True(JuliusEstimateFactory.IsValid(point.ModelEstimate));
        Assert.Empty(point.ModelEstimate.Probabilities);
        db.ApplyAsyncModelBackfill(plan.BootSeq, backfill);
        Assert.Equal(point.ModelEstimate.ComparisonKey,
            db.LoadDetectionSlices(plan.BootSeq)[^1].ModelEstimate?.ComparisonKey);
    }

    internal static void ConfigureLoopbackProfile(ModelVaultStore vault, string baseUrl)
    {
        const string Profile = "loopback-only";
        var caller = new CallerIdentityInfo(Environment.ProcessId, Owner);
        IpcResponse save = vault.HandleSaveModelProfile("save", new SaveModelProfileRequest(
            Profile, "Loopback fixture", ModelRoleKind.LiveDecision, ModelProtocolKind.OpenAiDecisions,
            baseUrl, "fixture-v1", ApiKey: "synthetic-loopback-test-only"), caller, isAdmin: false);
        Assert.True(save.Success, save.ErrorMessage);
        IpcResponse select = vault.HandleSaveUserAiPreferences("select",
            new SaveUserAiPreferencesRequest(Profile, null), caller, isAdmin: false);
        Assert.True(select.Success, select.ErrorMessage);
    }
}
