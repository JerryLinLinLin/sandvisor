using System.Diagnostics;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class DecisionRecoveryTests
{
    [Fact]
    public void NewServiceInstanceInheritsRateChargesButNeverInheritsDeadConcurrencySlots()
    {
        const string Owner = "S-1-5-21-1234";
        string root = Directory.CreateTempSubdirectory().FullName;
        try
        {
            long ticks = 0;
            var initial = new DecisionAdmission(() => ticks, root);
            for (int i = 0; i < 11; i++)
            {
                Assert.IsType<DecisionAdmission.Lease>(initial.TryReserve(Owner, 2, false)).Dispose();
            }

            // Simulate an interrupted provider request with no completion notification.
            using var interrupted = Assert.IsType<DecisionAdmission.Lease>(initial.TryReserve(Owner, 1, false));
            string file = Assert.Single(Directory.GetFiles(root));
            Assert.DoesNotContain(Owner, File.ReadAllText(file), StringComparison.OrdinalIgnoreCase);
            var recovered = new DecisionAdmission(() => ticks, root);
            using var last = Assert.IsType<DecisionAdmission.Lease>(recovered.TryReserve(Owner.ToLowerInvariant(), 1, false));
            Assert.Null(recovered.TryReserve(Owner, 1, false));
            Assert.IsType<DecisionAdmission.Lease>(recovered.TryReserve(Owner, 1, true)).Dispose();
            Assert.IsType<DecisionAdmission.Lease>(recovered.TryReserve("other", 1, false)).Dispose();
            ticks += 60 * Stopwatch.Frequency;
            Assert.IsType<DecisionAdmission.Lease>(recovered.TryReserve(Owner, 2, false)).Dispose();

            File.WriteAllText(file, "[");
            var unreadable = new DecisionAdmission(() => ticks, root);
            Assert.Null(unreadable.TryReserve(Owner, 1, false));
            ticks += 60 * Stopwatch.Frequency;
            Assert.IsType<DecisionAdmission.Lease>(unreadable.TryReserve(Owner, 1, false)).Dispose();
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public void CursorAndUnflushedNoveltyRecoverTogetherWithoutRechargingOrDuplicatingSlices()
    {
        const string Id = "pending";
        string root = Directory.CreateTempSubdirectory().FullName;
        string path = Path.Combine(root, "telemetry.db");
        DateTimeOffset epoch = DateTimeOffset.UnixEpoch.AddDays(21000);
        long ticks = 0;
        var clients = new ModelProtocolClients();
        SandboxDetectionPipeline Open() => new(Id, Id, null, new RulePackManager(root),
            new ModelVaultStore(root, clients), clients, new NeroReportEngine(clients), timestampProvider: () => ticks);
        GuestTelemetryBatch Page(long sequence, string action) => new(sequence, [],
            [new(sequence, epoch.AddSeconds(sequence), action, @"C:\test\sample.txt", "test.exe", 55, 128)], [], []);
        try
        {
            Guid runtime = Guid.NewGuid();
            GuestTelemetryBatch second = Page(2, "Created");
            using (var db = new SandboxTelemetryDatabase(Id, Id, path))
            {
                db.PreparePollCursor(Id, runtime);
                var initial = Open();
                initial.EnsureHydrated(db);
                GuestTelemetryBatch first = Page(1, "Modified");
                var start = initial.EvaluateGuestBatch(first);
                Assert.NotNull(start.Slice);
                db.MergeGuestBatch(Id, first, runtime, decisionState: start.UpdatedState, decisionSlice: start.Slice);
                ticks += Stopwatch.Frequency;
                var pending = initial.EvaluateGuestBatch(second);
                Assert.Null(pending.Slice);
                Assert.True(pending.UpdatedState?.Checkpoint?.PendingSlice);
                db.MergeGuestBatch(Id, second, runtime, decisionState: pending.UpdatedState);
                // Deliberately skip the follow-on rule and rollup persistence.
            }

            using var resume = new SandboxTelemetryDatabase(Id, Id, path);
            Assert.Equal(2, resume.LastGuestSequence);
            Assert.Single(resume.LoadDetectionSlices(1));
            var saved = Assert.IsType<JuliusStateSnapshot>(resume.LoadDetectionSessionState());
            Assert.True(saved.Window?.HasUnchargedNovelty);
            Assert.Equal(0, saved.DecisionCallsUsed);
            var restored = new DecisionEvidence();
            restored.RestoreCheckpoint(saved.Checkpoint, true, resume.LastGuestSequence);
            restored.Observe(second);
            Assert.Contains("creates=1", restored.Render(), StringComparison.Ordinal);
            Assert.Contains("repeated_sequences_ignored=1", restored.Render(), StringComparison.Ordinal);
            var incomplete = new DecisionEvidence();
            incomplete.RestoreCheckpoint(saved.Checkpoint, true, 3);
            Assert.Contains("loss_reported=1", incomplete.Render(), StringComparison.Ordinal);

            var recovered = Open();
            recovered.EnsureHydrated(resume);
            ticks += 6 * Stopwatch.Frequency;
            var idle = new GuestTelemetryBatch(2, [], [], [], []);
            var flushed = recovered.EvaluateGuestBatch(idle);
            Assert.Equal(1, flushed.Slice?.SliceIndex);
            Assert.False(flushed.UpdatedState?.Checkpoint?.PendingSlice);
            resume.MergeGuestBatch(Id, idle, runtime, decisionState: flushed.UpdatedState, decisionSlice: flushed.Slice);
            var afterFlush = Open();
            afterFlush.EnsureHydrated(resume);
            ticks += 6 * Stopwatch.Frequency;
            Assert.Null(afterFlush.EvaluateGuestBatch(idle).Slice);
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public async Task RejectedSliceRollsBackCursorAndRetryStartsAtTheSameIndex()
    {
        const string Id = "rollback";
        string root = Directory.CreateTempSubdirectory().FullName;
        try
        {
            using var config = new SandvisorConfigStore(root);
            config.EnsureDirectoryStructure();
            var hcs = new HcsComputeManager();
            using var hcn = new HcnNetworkManager();
            var disks = new VhdxManager();
            await using var pool = new WarmStandbyPool(config, hcs, hcn, disks);
            var guest = new GuestControlClient();
            var runtime = new SandboxRuntimeCoordinator(config, hcs, hcn, disks, pool, guest, NullLogger.Instance);
            using var telemetry = new SandboxTelemetryCoordinator(config, guest, runtime);
            string path = Path.Combine(root, "rollback.db");
            using var db = new SandboxTelemetryDatabase(Id, Id, path);
            Guid boot = Guid.NewGuid();
            db.PreparePollCursor(Id, boot);
            using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = path,
                Pooling = false,
            }.ConnectionString);
            connection.Open();
            using SqliteCommand command = connection.CreateCommand();
            command.CommandText = """
                CREATE TRIGGER reject_slice BEFORE INSERT ON detection_slices
                BEGIN SELECT RAISE(ABORT, 'fixture'); END;
                """;
            command.ExecuteNonQuery();
            var batch = new GuestTelemetryBatch(1, [],
                [new(1, DateTimeOffset.UnixEpoch.AddDays(21000), "Created", @"C:\example.txt", "test.exe", 55, 128)], [], []);
            void Ingest() => telemetry.IngestGuestBatchWithDetectionLocked(db, Id, Id, batch, boot,
                SandboxTelemetryDatabase.DefaultMaxStorageBytes, null, false);

            Assert.Throws<SqliteException>(Ingest);
            Assert.Equal(0, db.LastGuestSequence);
            Assert.Empty(db.LoadDetectionSlices(1));
            Assert.Null(db.LoadDetectionSessionState());
            command.CommandText = "DROP TRIGGER reject_slice";
            command.ExecuteNonQuery();
            Ingest();
            Assert.Equal(1, db.LastGuestSequence);
            Assert.Equal(0, Assert.Single(db.LoadDetectionSlices(1)).SliceIndex);
            Assert.Equal(1, db.LoadDetectionSessionState()?.Checkpoint?.GuestSequence);
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public void PendingScriptBeforeFirstPageDoesNotInventASafeScore()
    {
        const string Id = "script-first";
        string root = Directory.CreateTempSubdirectory().FullName;
        try
        {
            long ticks = 0;
            var clients = new ModelProtocolClients();
            using var db = new SandboxTelemetryDatabase(Id, Id, Path.Combine(root, "telemetry.db"));
            db.PreparePollCursor(Id, Guid.NewGuid());
            var pipeline = new SandboxDetectionPipeline(Id, Id, null, new RulePackManager(root),
                new ModelVaultStore(root, clients), clients, new NeroReportEngine(clients), timestampProvider: () => ticks);
            pipeline.EnsureHydrated(db);
            var script = ScriptArtifact.Create(405, 451, DateTimeOffset.UnixEpoch, "Get-Content example"u8);
            var pending = Assert.IsType<JuliusStateSnapshot>(pipeline.ObserveScriptArtifact(script));
            db.SaveDetectionSessionState(pending);
            var report = db.GetDetectionAnalysis(new(Id));
            Assert.Null(report.CurrentSafetyScore);
            Assert.Equal(DetectionVerdict.Unknown, report.Verdict);
            ticks += 6 * Stopwatch.Frequency;
            Assert.NotNull(pipeline.EvaluateGuestBatch(new(0, [], [], [], [])).Slice);
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public void PruningAndSavedStateReopenPreserveEvidenceAndNewBootIsIndependent()
    {
        const string Id = "prune-resume";
        const int Cap = SandboxTelemetryDatabase.MaxDetectionSliceRows;
        DateTimeOffset epoch = DateTimeOffset.UnixEpoch.AddDays(21000);
        string root = Directory.CreateTempSubdirectory().FullName;
        string path = Path.Combine(root, "telemetry.db");
        try
        {
            var evidence = new DecisionEvidence();
            var page = new GuestTelemetryBatch(5, [], [], [], [], ApiEvents:
                [new(5, epoch, 0x0202, "File", "NtOpenFile", null, null, "0", null, 11)]);
            evidence.Observe(page);
            using (var db = new SandboxTelemetryDatabase(Id, Id, path))
            {
                db.PreparePollCursor(Id, Guid.NewGuid());
                var first = new DetectionSliceDto(0, epoch, epoch, 0, 100, 0, false, null, "offline");
                db.AppendDetectionSlice(1, first);

                // Seed the page immediately below the production cap in one transaction.
                using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
                {
                    DataSource = path,
                    Pooling = false,
                }.ConnectionString);
                connection.Open();
                using SqliteCommand command = connection.CreateCommand();
                command.CommandText = """
                    WITH RECURSIVE ticks(n) AS (VALUES(1) UNION ALL SELECT n + 1 FROM ticks WHERE n < $max)
                    INSERT INTO detection_slices (boot_seq, slice_index, start_utc, end_utc, active_elapsed_sec,
                        safety_score, safety_delta, is_partial, gap_reason, source, drivers_json)
                    SELECT 1, n, start_utc, end_utc, n * 5, 100, 0, 0, NULL, 'offline', NULL
                    FROM ticks CROSS JOIN detection_slices WHERE boot_seq = 1 AND slice_index = 0;
                    """;
                command.Parameters.AddWithValue("$max", Cap - 1);
                Assert.Equal(Cap - 1, command.ExecuteNonQuery());
                db.AppendDetectionSlice(1, first with { SliceIndex = Cap },
                    new JuliusStateSnapshot(BootSeq: 1, DecisionCallsUsed: 1,
                        Window: new([8], HasUnchargedNovelty: true), Checkpoint: evidence.CaptureCheckpoint()));
            }

            using var resume = new SandboxTelemetryDatabase(Id, Id, path);
            resume.PreparePollCursor(Id, Guid.NewGuid(), isResumingSavedState: true);
            Assert.Equal(1, resume.GetCurrentBoot().BootSeq);
            List<DetectionSliceDto> slices = resume.LoadDetectionSlices(1, Cap);
            Assert.Equal(Cap, slices.Count);
            Assert.DoesNotContain(slices, static s => s.SliceIndex == 1);
            Assert.Contains(slices, static s => s.SliceIndex == Cap);
            var saved = Assert.IsType<JuliusStateSnapshot>(resume.LoadDetectionSessionState());
            Assert.True(saved.Window?.HasUnchargedNovelty);
            var restored = new DecisionEvidence();
            restored.RestoreCheckpoint(saved.Checkpoint, true);
            restored.Observe(page);
            Assert.Contains("api_records=1", restored.Render(), StringComparison.Ordinal);
            Assert.Contains("repeated_sequences_ignored=1", restored.Render(), StringComparison.Ordinal);
            resume.PreparePollCursor(Id, Guid.NewGuid());
            Assert.Equal(2, resume.GetCurrentBoot().BootSeq);
            Assert.Null(resume.LoadDetectionSessionState(2));
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }
}
