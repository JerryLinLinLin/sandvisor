using System.Diagnostics;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class DetectionReplayTests
{
    private const string Staging = @"C:\Users\Example\AppData\Local\Temp\SampleDesk\package.tmp";
    private const string Library = @"C:\Program Files\SampleDesk\client.dll";
    private const string Registration = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\SampleDesk";
    private static readonly DateTimeOffset s_start = new(2026, 1, 2, 12, 0, 0, TimeSpan.Zero);
    private static readonly TelemetryProcessRecord s_root = new(5100, 0, "SampleDesk.exe",
        @"C:\Apps\SampleDesk.exe", null, s_start, IsTrackedRoot: true, ProcessStartKey: 85100);

    // Ground truth belongs to the fixture. Neither the scenario name nor a rule result is an observation.
    internal static IEnumerable<(string Name, bool Adverse, GuestTelemetryBatch[] Batches)> Cases()
    {
        yield return ("installer-complete", false, Installation(cancel: false));
        yield return ("installer-cancelled", false, Installation(cancel: true));
        yield return ("package-update", false, Maintenance(remove: false));
        yield return ("package-removal", false, Maintenance(remove: true));
        yield return ("delayed-helper-with-loss", false, DelayedHelper());

        // Reuse the matched document controls without changing their event order or observed effects.
        foreach (string label in new[] { "snapshot-delete-overwrites", "encrypted-backup-copies" })
        {
            (string name, bool adverse, GuestTelemetryBatch batch) =
                BehaviorControlTests.Cases().Single(item => item.Name == label);
            IReadOnlyList<TelemetryApiEvent> calls = batch.ApiEvents!;
            long split = calls.First(static call => call.ApiName == "BCryptEncrypt").Sequence;
            yield return ("split-" + name, adverse,
            [
                batch with
                {
                    LastSequence = split,
                    Files = batch.Files.Where(file => file.Sequence <= split).ToArray(),
                    ApiEvents = calls.Where(call => call.Sequence <= split).ToArray(),
                },
                batch with
                {
                    Processes = [],
                    Files = batch.Files.Where(file => file.Sequence > split).ToArray(),
                    ApiEvents = calls.Where(call => call.Sequence > split).ToArray(),
                },
            ]);
        }
    }

    [Fact]
    public void RoutineMaintenanceStaysSafeAndTheSplitRewriteRaisesAnUncappedWarning()
    {
        Assert.All(Cases(), static sample =>
        {
            string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
            var clients = new ModelProtocolClients();
            long ticks = 0;
            var pipeline = new SandboxDetectionPipeline("replay", "replay", null, new RulePackManager(root),
                new ModelVaultStore(root, clients), clients, new NeroReportEngine(clients), timestampProvider: () => ticks);
            var outputs = new List<DetectionBatchOutput>();
            foreach (GuestTelemetryBatch batch in sample.Batches)
            {
                ticks += 6 * Stopwatch.Frequency;
                outputs.Add(pipeline.EvaluateGuestBatch(batch));
            }

            DetectionBatchOutput final = pipeline.FinalizeSessionEvaluation(s_start.AddMinutes(2));
            outputs.Add(final);
            if (sample.Adverse)
            {
                Assert.Contains(outputs.SelectMany(static output => output.Findings), static finding =>
                    finding.RuleId == "Specific.Ransomware.VssApiThenDocEncrypt" && !finding.IsStrong
                    && finding.Severity == TelemetrySignalSeverity.Medium
                    && finding.TrustLevel == TelemetryTrustLevel.GuestReported);
            }
            else
            {
                Assert.All(outputs, static output =>
                {
                    Assert.DoesNotContain(output.Findings, static finding =>
                        finding.Layer == AstaRuleLayer.Specific || finding.IsStrong);
                    if (output.Slice is { } slice)
                    {
                        Assert.InRange(slice.SafetyScore, JuliusScoringEngine.SafeThreshold, 100);
                    }
                });
            }

            Assert.Equal(100, final.UpdatedState!.HardCeiling);
            Assert.Empty(final.UpdatedState.StrongMaliciousAxes!);
            foreach (DetectionBatchOutput output in outputs)
            {
                if (output.AsyncDecisionPlan is { } plan)
                {
                    Assert.DoesNotContain(sample.Name, plan.ZeroGuestStringPrompt, StringComparison.OrdinalIgnoreCase);
                    Assert.DoesNotContain("SampleDesk", plan.ZeroGuestStringPrompt, StringComparison.OrdinalIgnoreCase);
                    Assert.DoesNotContain("FictionalDesk", plan.ZeroGuestStringPrompt, StringComparison.OrdinalIgnoreCase);
                    Assert.DoesNotContain("Draft1", plan.ZeroGuestStringPrompt, StringComparison.OrdinalIgnoreCase);
                }
            }

            string prompt = Assert.IsType<AsyncDecisionDispatchPlan>(final.AsyncDecisionPlan).ZeroGuestStringPrompt;
            if (sample.Name == "delayed-helper-with-loss")
            {
                Assert.Contains("loss_reported=1", prompt, StringComparison.Ordinal);
                Assert.Contains("NtOpenFile failed", prompt, StringComparison.Ordinal);
            }
        });
    }

    [Theory]
    [InlineData(false, "partial=1 critical_gap=0")]
    [InlineData(true, "partial=1 critical_gap=1")]
    public void ReadLossAndMutationLossHaveDifferentSeverityInTheActualPrompt(bool mutation, string expected)
    {
        var clients = new ModelProtocolClients();
        string root = Directory.CreateTempSubdirectory().FullName;
        try
        {
            var pipeline = new SandboxDetectionPipeline("loss", "loss", null, new RulePackManager(root),
                new ModelVaultStore(root, clients), clients, new NeroReportEngine(clients), timestampProvider: () => 0);
            var batch = DelayedHelper()[^1];
            var loss = mutation ? new TelemetryCategoryDropDelta(FileMutationDropped: 1) : batch.CategoryDropDelta;
            var page = pipeline.EvaluateGuestBatch(batch with { CategoryDropDelta = loss });
            Assert.Contains(expected, page.AsyncDecisionPlan!.ZeroGuestStringPrompt, StringComparison.Ordinal);
            var final = pipeline.FinalizeSessionEvaluation(s_start.AddMinutes(2));
            Assert.Contains("partial=0 critical_gap=0", final.AsyncDecisionPlan!.ZeroGuestStringPrompt, StringComparison.Ordinal);
            Assert.Contains("loss_reported=1", final.AsyncDecisionPlan.ZeroGuestStringPrompt, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void InstallerReplayConnectsTheDeleteWithItsHookAndCountsRetransmissionOnce()
    {
        var batches = Installation(cancel: true);
        var evidence = new DecisionEvidence();
        evidence.Observe(batches[0]);
        var cleanup = batches[1];
        var call = cleanup.ApiEvents![1] with
        {
            ArgumentsSummary = Staging,
            TimestampUtc = cleanup.Files[0].TimestampUtc.AddMilliseconds(4),
        };
        var page = cleanup with { ApiEvents = [cleanup.ApiEvents[0], call] };
        evidence.Observe(page);
        evidence.Observe(page);
        string text = evidence.Render();
        Assert.Contains("possible_etw_hook_pairs=1", text, StringComparison.Ordinal);
        Assert.Contains("repeated_sequences_ignored=3", text, StringComparison.Ordinal);
        Assert.DoesNotContain("SampleDesk", text, StringComparison.OrdinalIgnoreCase);
    }

    private static GuestTelemetryBatch[] Installation(bool cancel)
    {
        var prepare = new GuestTelemetryBatch(6, [s_root],
            [FileEvent(1, "Created", Staging), FileEvent(2, "Modified", Staging)], [], [],
            ApiEvents:
            [
                Call(3, 0x0216, "File", "RmStartSession", "rstrtmgr.dll", "0"),
                Call(4, 0x0217, "File", "RmRegisterResources", "rstrtmgr.dll", "0"),
                Call(5, 0x0218, "File", "RmGetList", "rstrtmgr.dll", "234"),
                Call(6, 0x0218, "File", "RmGetList", "rstrtmgr.dll", "0"),
            ]);
        if (cancel)
        {
            return [prepare, new GuestTelemetryBatch(9,
                [s_root with { IsAlive = false, ExitedAtUtc = s_start.AddSeconds(10), ExitCode = 1602 }],
                [FileEvent(9, "Deleted", Staging)], [], [], ApiEvents:
                [
                    Call(7, 0x021A, "File", "RmEndSession", "rstrtmgr.dll", "0"),
                    Call(8, 0x0209, "File", "DeleteFileW", "kernel32.dll", "1"),
                ])];
        }

        return [prepare, new GuestTelemetryBatch(13, [],
            [FileEvent(9, "Created", Library), FileEvent(10, "Modified", Library), FileEvent(13, "Deleted", Staging)],
            [RegistrationEvent(11, "SetValue", "1.0")], [], ApiEvents:
            [
                Call(7, 0x0219, "File", "RmShutdown", "rstrtmgr.dll", "0"),
                Call(8, 0x020B, "File", "CopyFileExW", "kernel32.dll", "1"),
                Call(12, 0x021A, "File", "RmEndSession", "rstrtmgr.dll", "0"),
            ])];
    }

    private static GuestTelemetryBatch[] Maintenance(bool remove)
    {
        var inspect = new GuestTelemetryBatch(3, [s_root], [FileEvent(2, "Read", Library)], [], [],
            ApiEvents:
            [
                Call(1, 0x0202, "File", "NtOpenFile", "ntdll.dll", "0"),
                Call(3, 0x0501, "CryptoTls", "BCryptHashData", "bcrypt.dll", "0"),
            ]);
        if (remove)
        {
            return [inspect, new GuestTelemetryBatch(7, [], [FileEvent(6, "Deleted", Library)],
                [RegistrationEvent(7, "DeleteKey", null)], [], ApiEvents:
                [
                    Call(4, 0x0209, "File", "DeleteFileW", "kernel32.dll", "0"),
                    Call(5, 0x0209, "File", "DeleteFileW", "kernel32.dll", "1"),
                ])];
        }

        const string Next = Library + ".new";
        return [inspect, new GuestTelemetryBatch(8, [],
            [
                FileEvent(4, "Created", Next), FileEvent(5, "Modified", Next),
                FileEvent(7, "Renamed", Library) with { OldPath = Next },
            ],
            [RegistrationEvent(8, "SetValue", "1.1")], [],
            ApiEvents: [Call(6, 0x020A, "File", "MoveFileWithProgressW", "kernel32.dll", "1")])];
    }

    private static GuestTelemetryBatch[] DelayedHelper()
    {
        const string Report = @"C:\Users\Example\Documents\SampleDesk-report.txt";
        var helper = new TelemetryProcessRecord(5200, s_root.ProcessId, "SampleDeskWorker.exe",
            @"C:\Apps\SampleDeskWorker.exe", null, s_start.AddSeconds(45),
            ProcessStartKey: 85200, ParentProcessStartKey: s_root.ProcessStartKey);
        return
        [
            new(1, [s_root], [FileEvent(1, "Read", Library)], [], []),
            new(2, [helper], [], [], [], ApiEvents:
                [Call(2, 0x0101, "Process", "NtCreateUserProcess", "ntdll.dll", "0")
                    with { TimestampUtc = helper.StartedAtUtc }]),
            new(5, [], [FileEvent(4, "Created", Report, helper), FileEvent(5, "Modified", Report, helper)], [], [],
                ApiEvents: [Call(3, 0x0202, "File", "NtOpenFile", "ntdll.dll", "0xC0000022", helper)],
                CategoryDropDelta: new TelemetryCategoryDropDelta(FileReadDropped: 1)),
        ];
    }

    private static TelemetryRegistryEvent RegistrationEvent(int sequence, string action, string? version) =>
        new(sequence, s_start.AddSeconds(sequence), action, Registration, version is null ? null : "DisplayVersion",
            version, s_root.ImageName, s_root.ProcessId, ProcessStartKey: s_root.ProcessStartKey);

    private static TelemetryFileEvent FileEvent(
        int sequence, string action, string path, TelemetryProcessRecord? actor = null)
    {
        actor ??= s_root;
        return new(sequence, actor.StartedAtUtc.AddSeconds(sequence), action, path, actor.ImageName, actor.ProcessId,
            4096, ProcessStartKey: actor.ProcessStartKey);
    }

    private static TelemetryApiEvent Call(int sequence, uint id, string category, string name,
        string module, string result, TelemetryProcessRecord? actor = null)
    {
        actor ??= s_root;
        return new(sequence, actor.StartedAtUtc.AddSeconds(sequence), id, category, name, module, null,
            result, actor.ImageName, actor.ProcessId, ProcessStartKey: actor.ProcessStartKey);
    }
}
