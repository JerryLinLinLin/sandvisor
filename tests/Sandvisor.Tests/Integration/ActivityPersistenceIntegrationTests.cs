using System.IO.Compression;
using System.Text;
using Microsoft.Data.Sqlite;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class ActivityPersistenceIntegrationTests : IAsyncDisposable
{
    private readonly string _tempRoot = Path.Combine(
        Path.GetTempPath(),
        "SandvisorTests",
        $"ActivityPersistence-{Guid.NewGuid():N}");

    public ActivityPersistenceIntegrationTests()
    {
        Directory.CreateDirectory(_tempRoot);
    }

    public ValueTask DisposeAsync()
    {
        try
        {
            if (Directory.Exists(_tempRoot))
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }

        return ValueTask.CompletedTask;
    }

    [Fact]
    public async Task PersistentActivityLogSurvivesOrchestratorRestartReconcilesInterruptedOpsAndRecordsUpgradeMilestone()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string dataRoot = Path.Combine(_tempRoot, "restart-root");
        var adminCaller = new CallerIdentityInfo(
            ProcessId: Environment.ProcessId,
            Sid: "S-1-5-21-1000-2000-3000-500",
            IsElevatedAdmin: true);

        long priorCompletedId;
        long priorInterruptedId;

        // First service session (simulates v0.1.0 before upgrade)
        await using (var orch1 = CreateOrchestrator(dataRoot))
        {
            await orch1.InitializeAsync(ct);

            priorCompletedId = orch1.ActivityLog.Record(
                ActivityCategory.Sandbox,
                ActivitySeverity.Success,
                "Sandbox Alpha started",
                detail: "Network isolated",
                targetId: "sb-alpha",
                ownerSid: adminCaller.Sid);

            priorInterruptedId = orch1.ActivityLog.StartOperation(
                ActivityCategory.Template,
                "Building template Beta",
                targetId: "tpl-beta",
                ownerSid: adminCaller.Sid);

            // Seed an older service-version.txt to trigger upgrade milestone on next boot.
            await File.WriteAllTextAsync(
                Path.Combine(dataRoot, SandvisorConstants.ServiceVersionFileName),
                "0.1.0",
                new UTF8Encoding(false),
                ct);
        }

        // Second service session (simulates restart after installing a newer version)
        await using var orch2 = CreateOrchestrator(dataRoot);
        await orch2.InitializeAsync(ct);

        Assert.True(orch2.ActivityLog.IsPersistent);

        IpcResponse resp = await orch2.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetActivityLog, ActivityLimit: 50),
            adminCaller,
            ct);

        Assert.True(resp.Success, resp.ErrorMessage);
        Assert.NotNull(resp.ActivityEntries);
        Assert.NotNull(resp.LatestActivityRevision);

        ActivityLogEntry preservedCompleted = Assert.Single(resp.ActivityEntries, e => e.Id == priorCompletedId);
        Assert.Equal("Sandbox Alpha started", preservedCompleted.Title);
        Assert.Equal(ActivitySeverity.Success, preservedCompleted.Severity);
        Assert.False(preservedCompleted.IsInProgress);

        ActivityLogEntry reconciledInterrupted = Assert.Single(resp.ActivityEntries, e => e.Id == priorInterruptedId);
        Assert.False(reconciledInterrupted.IsInProgress);
        Assert.Equal(ActivitySeverity.Warning, reconciledInterrupted.Severity);
        Assert.Equal("Activity.InterruptedByServiceRestart", reconciledInterrupted.DetailKey);

        ActivityLogEntry upgradeEntry = Assert.Single(
            resp.ActivityEntries,
            e => string.Equals(e.TitleKey, "Activity.ServiceUpdated", StringComparison.Ordinal));
        Assert.True(upgradeEntry.Id > priorInterruptedId);
        Assert.Equal(ActivitySeverity.Success, upgradeEntry.Severity);

        // Recording a new entry continues monotonic IDs strictly above prior session IDs.
        long postRestartId = orch2.ActivityLog.Record(
            ActivityCategory.Sandbox,
            ActivitySeverity.Info,
            "Post-upgrade launch",
            ownerSid: adminCaller.Sid);
        Assert.True(postRestartId > upgradeEntry.Id);
    }

    [Fact]
    public void ActivityLogDatabaseDowngradeFutureSchemaVersionPreservesMainAndWalFilesByteForByte()
    {
        SqliteDatabaseSupport.EnsureSqliteInitialized();

        // Case 1: Checkpointed future-version DB (PRAGMA user_version = 99 in main .db header)
        string checkpointedDir = Path.Combine(_tempRoot, "future-checkpointed");
        Directory.CreateDirectory(checkpointedDir);
        string checkpointedPath = Path.Combine(checkpointedDir, ActivityLogDatabase.DatabaseFileName);

        using (var conn = new SqliteConnection($"Data Source={checkpointedPath};Mode=ReadWriteCreate;Pooling=false"))
        {
            conn.Open();
            using SqliteCommand cmd = conn.CreateCommand();
            cmd.CommandText = """
                PRAGMA journal_mode = WAL;
                CREATE TABLE future_table (id INTEGER PRIMARY KEY, payload TEXT);
                INSERT INTO future_table (payload) VALUES ('keep-me');
                PRAGMA user_version = 99;
                PRAGMA wal_checkpoint(TRUNCATE);
                """;
            cmd.ExecuteNonQuery();
        }

        // Remove any lingering sidecars so we can verify probing does NOT recreate -wal or -shm.
        string walPath = checkpointedPath + "-wal";
        string shmPath = checkpointedPath + "-shm";
        if (File.Exists(walPath))
        {
            File.Delete(walPath);
        }

        if (File.Exists(shmPath))
        {
            File.Delete(shmPath);
        }

        byte[] bytesBefore = File.ReadAllBytes(checkpointedPath);

        using (var store = new ActivityLogStore())
        {
            store.AttachPersistentDatabase(checkpointedDir, maxStorageMb: 1024);
            Assert.False(store.IsPersistent);
            long memId = store.Record(ActivityCategory.System, ActivitySeverity.Info, "In-memory fallback works");
            Assert.True(memId > 0);
        }

        Assert.Equal(bytesBefore, File.ReadAllBytes(checkpointedPath));
        Assert.False(File.Exists(walPath), "Downgrade probe must NOT create -wal on disk.");
        Assert.False(File.Exists(shmPath), "Downgrade probe must NOT create -shm on disk.");

        // Case 2: Uncheckpointed WAL frame holding page 1 with PRAGMA user_version = 99
        string walOnlyDir = Path.Combine(_tempRoot, "future-wal");
        Directory.CreateDirectory(walOnlyDir);
        string walOnlyPath = Path.Combine(walOnlyDir, ActivityLogDatabase.DatabaseFileName);
        using (var conn = new SqliteConnection($"Data Source={walOnlyPath};Mode=ReadWriteCreate;Pooling=false"))
        {
            conn.Open();
            using (SqliteCommand initCmd = conn.CreateCommand())
            {
                initCmd.CommandText = """
                    PRAGMA journal_mode = WAL;
                    PRAGMA wal_autocheckpoint = 0;
                    CREATE TABLE t (id INTEGER PRIMARY KEY);
                    PRAGMA user_version = 1;
                    PRAGMA wal_checkpoint(TRUNCATE);
                    """;
                initCmd.ExecuteNonQuery();
            }

            // Bump user_version to 99 inside WAL only (prevent checkpoint by holding a pure DEFERRED read snapshot).
            using var readerConn = new SqliteConnection($"Data Source={walOnlyPath};Mode=ReadOnly;Pooling=false");
            readerConn.Open();
            using (SqliteCommand holdCmd = readerConn.CreateCommand())
            {
                holdCmd.CommandText = "BEGIN DEFERRED; SELECT COUNT(*) FROM t;";
                _ = holdCmd.ExecuteScalar();
            }

            using (SqliteCommand bumpCmd = conn.CreateCommand())
            {
                bumpCmd.CommandText = "PRAGMA user_version = 99;";
                bumpCmd.ExecuteNonQuery();
            }

            // Probe while WAL holds uncheckpointed page 1 with user_version = 99.
            Assert.True(SqliteDatabaseSupport.TryProbeFutureSchemaVersion(walOnlyPath, ActivityLogDatabase.CurrentSchemaVersion, out int walDetected));
            Assert.Equal(99, walDetected);

            using (SqliteCommand endCmd = readerConn.CreateCommand())
            {
                endCmd.CommandText = "COMMIT;";
                endCmd.ExecuteNonQuery();
            }
        }
    }

    [Fact]
    public void ActivityLogDatabaseQuarantinesCorruptionSeedsWatermarksAndEnforcesAdaptiveQuota()
    {
        // 1. Corrupt DB file on startup is quarantined and recreated cleanly.
        string corruptDir = Path.Combine(_tempRoot, "corrupt-startup");
        Directory.CreateDirectory(corruptDir);
        string corruptDbPath = Path.Combine(corruptDir, ActivityLogDatabase.DatabaseFileName);
        File.WriteAllText(corruptDbPath, "this is definitely not a valid sqlite database header");

        using (var store = new ActivityLogStore())
        {
            store.AttachPersistentDatabase(corruptDir, maxStorageMb: 128);
            Assert.True(store.IsPersistent);
            long id = store.Record(ActivityCategory.System, ActivitySeverity.Info, "Recovered cleanly");
            Assert.True(id > 0);
        }

        string[] quarantinedFiles = Directory.GetFiles(corruptDir, "activity.db.corrupt-*");
        Assert.NotEmpty(quarantinedFiles);

        // 2. Adaptive quota pruning evicts oldest completed entries while protecting active operations.
        string quotaDir = Path.Combine(_tempRoot, "quota-test");
        Directory.CreateDirectory(quotaDir);
        string quotaDbPath = Path.Combine(quotaDir, ActivityLogDatabase.DatabaseFileName);

        using (var db = new ActivityLogDatabase(quotaDbPath))
        {
            string payload = new('A', 3000);
            DateTimeOffset t0 = DateTimeOffset.FromUnixTimeMilliseconds(1_760_000_000_000L);

            // Insert 1 active operation that MUST survive pruning.
            (long activeId, _) = db.Insert(
                new ActivityLogEntry(
                    0,
                    t0,
                    ActivityCategory.Sandbox,
                    ActivitySeverity.InProgress,
                    "Protected active op",
                    Detail: payload,
                    IsInProgress: true),
                isPublicSystemEvent: false);

            // Insert 400 completed rows (~1.4 MB).
            for (int i = 0; i < 400; i++)
            {
                _ = db.Insert(
                    new ActivityLogEntry(
                        0,
                        t0.AddMilliseconds(i + 1),
                        ActivityCategory.Sandbox,
                        ActivitySeverity.Info,
                        $"Completed entry #{i}",
                        Detail: payload,
                        DiagnosticTrace: payload,
                        IsInProgress: false),
                    isPublicSystemEvent: false);
            }

            long beforeBytes = db.GetTrackedDatabaseBytes();
            Assert.True(beforeBytes > 512 * 1024, $"Expected DB > 512 KB before prune, got {beforeBytes}.");

            const long tightCapBytes = 256 * 1024;
            int totalDeleted = 0;
            for (int i = 0; i < 20; i++)
            {
                bool more = db.PruneQuotaSlice(tightCapBytes, out int deleted);
                totalDeleted += deleted;
                if (!more || deleted == 0)
                {
                    break;
                }
            }

            Assert.True(totalDeleted > 0);
            long afterBytes = db.GetTrackedDatabaseBytes();
            Assert.True(afterBytes < beforeBytes, $"Expected DB to shrink (before={beforeBytes}, after={afterBytes}).");
            Assert.True(afterBytes <= tightCapBytes, $"Expected DB <= {tightCapBytes} bytes after prune, got {afterBytes}.");

            // Active op MUST still be intact.
            ActivityQueryResult activeRes = db.Query(new ActivityQueryParameters(Filter: ActivityFilterMode.InProgress));
            Assert.Single(activeRes.Entries, e => e.Id == activeId);
        }
    }

    [Fact]
    public async Task ActivityQueryAndSecurityVerifyKeysetPaginationRevisionDeltaInProgressNonAdminIsolationAndClientAllowlist()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string dataRoot = Path.Combine(_tempRoot, "query-security");

        var adminCaller = new CallerIdentityInfo(
            ProcessId: 1001,
            Sid: "S-1-5-21-1-2-3-500",
            IsElevatedAdmin: true);
        var userACaller = new CallerIdentityInfo(
            ProcessId: 2002,
            Sid: "S-1-5-21-1-2-3-1001",
            IsElevatedAdmin: false);
        var userBCaller = new CallerIdentityInfo(
            ProcessId: 3003,
            Sid: "S-1-5-21-1-2-3-1002",
            IsElevatedAdmin: false);

        await using var orch = CreateOrchestrator(dataRoot);
        await orch.InitializeAsync(ct);

        // Start a long-running operation BEFORE newer completed entries, and verify clearing Detail via empty string persists NULL.
        long longOpId = orch.ActivityLog.StartOperation(
            ActivityCategory.Template,
            "Long build",
            detail: "Initial progress detail",
            targetId: "tpl-long",
            ownerSid: userACaller.Sid);
        orch.ActivityLog.UpdateOperationProgress(longOpId, updatedDetail: string.Empty);

        // Seed mixed entries for UserA, UserB, and Public system.
        long userBPrivateId = 0;
        for (int i = 0; i < 12; i++)
        {
            await Task.Delay(2, ct);
            _ = orch.ActivityLog.Record(
                ActivityCategory.Sandbox,
                i % 3 == 0 ? ActivitySeverity.Warning : ActivitySeverity.Info,
                $"UserA event #{i}",
                detail: $"detail-{i}",
                diagnosticTrace: $"secret-trace-{i}",
                ownerSid: userACaller.Sid);

            userBPrivateId = orch.ActivityLog.Record(
                ActivityCategory.Sandbox,
                ActivitySeverity.Error,
                $"UserB secret error #{i}",
                detail: "UserB private",
                diagnosticTrace: "UserB trace",
                ownerSid: userBCaller.Sid);
        }

        // 1. Verify InProgress filter returns active op (with Detail cleared to NULL in SQLite via UpdateOperationProgress("")),
        //    and vanishes immediately once completed.
        IpcResponse inProgBefore = await orch.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetActivityLog, ActivityFilter: ActivityFilterMode.InProgress),
            userACaller,
            ct);
        Assert.True(inProgBefore.Success);
        ActivityLogEntry activeLongOp = Assert.Single(inProgBefore.ActivityEntries!, e => e.Id == longOpId);
        Assert.Null(activeLongOp.Detail);

        // Capture Issues tab revision BEFORE longOpId fails -> Error.
        IpcResponse issuesPage1 = await orch.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetActivityLog, ActivityFilter: ActivityFilterMode.Issues, ActivityLimit: 5),
            userACaller,
            ct);
        Assert.True(issuesPage1.Success);
        Assert.NotNull(issuesPage1.LatestActivityRevision);
        long issuesRevBeforeFailure = issuesPage1.LatestActivityRevision!.Value;

        // Complete longOpId as Error (mutating TimestampUtc to now while keeping original older Id!).
        await Task.Delay(5, ct);
        orch.ActivityLog.CompleteOperation(longOpId, ActivitySeverity.Error, updatedTitle: "Long build failed", updatedDetail: "Disk full");

        // InProgress tab must now drop longOpId immediately.
        IpcResponse inProgAfter = await orch.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetActivityLog, ActivityFilter: ActivityFilterMode.InProgress),
            userACaller,
            ct);
        Assert.True(inProgAfter.Success);
        Assert.Empty(inProgAfter.ActivityEntries!);

        // Issues tab Revision Delta MUST capture longOpId's InProgress -> Error transition!
        IpcResponse issuesDelta = await orch.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.GetActivityLog,
                AfterActivityRevision: issuesRevBeforeFailure,
                ActivityFilter: ActivityFilterMode.Issues,
                ActivityLimit: 10),
            userACaller,
            ct);
        Assert.True(issuesDelta.Success);
        Assert.False(issuesDelta.ActivityResetRequired);
        ActivityLogEntry failedLongOp = Assert.Single(issuesDelta.ActivityEntries!, e => e.Id == longOpId);
        Assert.Equal("Long build failed", failedLongOp.Title);
        Assert.Equal(ActivitySeverity.Error, failedLongOp.Severity);
        Assert.Null(failedLongOp.DiagnosticTrace); // Non-admin trace stripped

        // Page 1 (All) must place the just-completed longOpId at the very top despite its older Id!
        IpcResponse allPage1 = await orch.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetActivityLog, ActivityLimit: 5, ActivityFilter: ActivityFilterMode.All),
            userACaller,
            ct);
        Assert.True(allPage1.Success);
        Assert.True(allPage1.HasMoreActivityEntries);
        Assert.Equal(longOpId, allPage1.ActivityEntries![0].Id);
        Assert.DoesNotContain(allPage1.ActivityEntries, e => e.Title.Contains("UserB", StringComparison.Ordinal));

        // Keyset Page 2 returns strictly older rows with zero overlap and zero UserB leakage.
        ActivityLogEntry lastPage1 = allPage1.ActivityEntries[^1];
        IpcResponse allPage2 = await orch.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.GetActivityLog,
                BeforeActivityId: lastPage1.Id,
                BeforeActivityTimestampUtcMs: lastPage1.TimestampUtc.ToUnixTimeMilliseconds(),
                ActivityLimit: 5,
                ActivityFilter: ActivityFilterMode.All),
            userACaller,
            ct);
        Assert.True(allPage2.Success);
        Assert.NotNull(allPage2.ActivityEntries);
        Assert.NotEmpty(allPage2.ActivityEntries);
        Assert.DoesNotContain(allPage2.ActivityEntries, e => allPage1.ActivityEntries.Any(p1 => p1.Id == e.Id));
        Assert.DoesNotContain(allPage2.ActivityEntries, e => e.Title.Contains("UserB", StringComparison.Ordinal));

        // Non-admin --before <UserB's ID> must NOT reveal existence/timestamp oracle (returns empty).
        IpcResponse oracleProbe = await orch.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetActivityLog, BeforeActivityId: userBPrivateId, ActivityLimit: 5),
            userACaller,
            ct);
        Assert.True(oracleProbe.Success);
        Assert.Empty(oracleProbe.ActivityEntries!);

        // Mutually exclusive cursors return InvalidArgument.
        IpcResponse invalidCombo = await orch.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetActivityLog, AfterActivityId: 1, BeforeActivityId: 2),
            adminCaller,
            ct);
        Assert.False(invalidCombo.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, invalidCombo.ErrorCode);

        // Verify AfterActivityId == 0 returns ascending Mode 1 order, and negative AfterActivityId is rejected.
        IpcResponse afterZeroResp = await orch.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.GetActivityLog,
                AfterActivityId: 0,
                ActivityLimit: 5),
            adminCaller,
            ct);
        Assert.True(afterZeroResp.Success, afterZeroResp.ErrorMessage);
        Assert.True(afterZeroResp.ActivityEntries!.Count >= 2);
        for (int i = 1; i < afterZeroResp.ActivityEntries.Count; i++)
        {
            Assert.True(afterZeroResp.ActivityEntries[i].Id > afterZeroResp.ActivityEntries[i - 1].Id);
        }

        IpcResponse negAfterResp = await orch.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.GetActivityLog,
                AfterActivityId: -1),
            adminCaller,
            ct);
        Assert.False(negAfterResp.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, negAfterResp.ErrorCode);

        // Negative AfterActivityRevision is rejected with InvalidArgument.
        IpcResponse negRev = await orch.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetActivityLog, AfterActivityRevision: -1, ActivityLimit: 5),
            adminCaller,
            ct);
        Assert.False(negRev.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, negRev.ErrorCode);

        // Stale AfterRevision prior to a ClearActivityLog triggers single-roundtrip ActivityResetRequired + fresh Page 1.
        long revBeforeClear = allPage1.LatestActivityRevision!.Value;
        IpcResponse clearResp = await orch.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.ClearActivityLog),
            adminCaller,
            ct);
        Assert.True(clearResp.Success, clearResp.ErrorMessage);
        _ = orch.ActivityLog.Record(ActivityCategory.System, ActivitySeverity.Info, "Post-clear marker", isPublicSystemEvent: true);
        IpcResponse staleRev = await orch.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetActivityLog, AfterActivityRevision: revBeforeClear, ActivityLimit: 5),
            adminCaller,
            ct);
        Assert.True(staleRev.Success, staleRev.ErrorMessage);
        Assert.True(staleRev.ActivityResetRequired);
        Assert.NotEmpty(staleRev.ActivityEntries!);

        // Future AfterRevision > latestRevision (e.g. service restarted with lower revision floor after
        // quarantine/downgrade over a transparently retried pipe) MUST force ActivityResetRequired + Page 1.
        IpcResponse futureRev = await orch.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetActivityLog, AfterActivityRevision: 999_999, ActivityLimit: 5),
            adminCaller,
            ct);
        Assert.True(futureRev.Success, futureRev.ErrorMessage);
        Assert.True(futureRev.ActivityResetRequired);
        Assert.NotEmpty(futureRev.ActivityEntries!);

        // Attaching persistent DB while an in-progress op exists in memory throws even on an empty DB.
        using (var activeBeforeAttachStore = new ActivityLogStore())
        {
            _ = activeBeforeAttachStore.StartOperation(ActivityCategory.Sandbox, "Pre-attach op");
            Assert.Throws<InvalidOperationException>(() =>
                activeBeforeAttachStore.AttachPersistentDatabase(Path.Combine(_tempRoot, "empty-pre-attach-guard"), 1024));
        }

        // RecordClientActivity: valid allowlisted RAIL error succeeds, forced to caller SID, zero trace.
        IpcResponse clientRecOk = await orch.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.RecordClientActivity,
                RecordClientActivity: new RecordClientActivityRequest(
                    Category: ActivityCategory.Sandbox,
                    Severity: ActivitySeverity.Error,
                    Title: "Session error (sb-a)",
                    Detail: "Disconnected unexpectedly (code 3334)",
                    TargetId: "sb-a",
                    TitleKey: "AppActivity.SessionError",
                    TitleArgs: ["sb-a"],
                    DetailKey: "RailErr.DisconnectedUnexpectedly",
                    DetailArgs: ["3334"])),
            userACaller,
            ct);
        Assert.True(clientRecOk.Success, clientRecOk.ErrorMessage);
        Assert.NotNull(clientRecOk.ActivityEntry);
        Assert.Equal(userACaller.Sid, clientRecOk.ActivityEntry!.OwnerSid);

        // RecordClientActivity: forged TitleKey / DetailKey / Info severity / empty SID are rejected.
        IpcResponse forgedTitleKey = await orch.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.RecordClientActivity,
                RecordClientActivity: new RecordClientActivityRequest(
                    ActivityCategory.Sandbox,
                    ActivitySeverity.Error,
                    "Spoofed update",
                    TitleKey: "Activity.ServiceUpdated")),
            userACaller,
            ct);
        Assert.False(forgedTitleKey.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, forgedTitleKey.ErrorCode);

        IpcResponse forgedDetailKey = await orch.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.RecordClientActivity,
                RecordClientActivity: new RecordClientActivityRequest(
                    ActivityCategory.Sandbox,
                    ActivitySeverity.Error,
                    "Session error",
                    TitleKey: "AppActivity.SessionError",
                    DetailKey: "Activity.ServiceUpdatedDetail")),
            userACaller,
            ct);
        Assert.False(forgedDetailKey.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, forgedDetailKey.ErrorCode);

        IpcResponse missingSid = await orch.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.RecordClientActivity,
                RecordClientActivity: new RecordClientActivityRequest(
                    ActivityCategory.Sandbox,
                    ActivitySeverity.Error,
                    "Session error",
                    TitleKey: "AppActivity.SessionError")),
            new CallerIdentityInfo(9999, Sid: "", IsElevatedAdmin: false),
            ct);
        Assert.False(missingSid.Success);
        Assert.Equal(IpcErrorCodes.AccessDenied, missingSid.ErrorCode);

        // Non-admin cannot change MaxActivityStorageMb via UpdateSettings.
        SandvisorGlobalSettings currentSettings = (await orch.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
            userACaller,
            ct)).State!.Settings;
        IpcResponse nonAdminSettingsResp = await orch.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: currentSettings with { MaxActivityStorageMb = 256 }),
            userACaller,
            ct);
        Assert.False(nonAdminSettingsResp.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, nonAdminSettingsResp.ErrorCode);

        // Admin can update MaxActivityStorageMb and ExportDiagnostics records it in environment.txt.
        IpcResponse adminSettingsResp = await orch.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: currentSettings with { MaxActivityStorageMb = 256 }),
            adminCaller,
            ct);
        Assert.True(adminSettingsResp.Success, adminSettingsResp.ErrorMessage);
        Assert.Equal(256, adminSettingsResp.State!.Settings.MaxActivityStorageMb);

        string bundlePath = Path.Combine(_tempRoot, "diag-activity.zip");
        IpcResponse diagResp = await orch.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.ExportDiagnostics, Path: bundlePath),
            adminCaller,
            ct);
        Assert.True(diagResp.Success, diagResp.ErrorMessage);
        using (ZipArchive zip = ZipFile.OpenRead(bundlePath))
        {
            ZipArchiveEntry? envEntry = zip.GetEntry("environment.txt");
            Assert.NotNull(envEntry);
            using var reader = new StreamReader(envEntry!.Open(), Encoding.UTF8);
            string envText = await reader.ReadToEndAsync(ct);
            Assert.Contains("MaxActivityStorageMb: 256", envText, StringComparison.Ordinal);
            Assert.Contains("DbBytes=", envText, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void ActivityLogDatabaseQueryPlansUseIndexesWithoutFullTableScan()
    {
        string dbDir = Path.Combine(_tempRoot, "plan-check");
        Directory.CreateDirectory(dbDir);
        string dbPath = Path.Combine(dbDir, ActivityLogDatabase.DatabaseFileName);

        using var db = new ActivityLogDatabase(dbPath);
        _ = db.Insert(
            new ActivityLogEntry(0, DateTimeOffset.UtcNow, ActivityCategory.Sandbox, ActivitySeverity.Error, "Sample", OwnerSid: "S-1-5-21-1-1"),
            isPublicSystemEvent: false);

        using var conn = new SqliteConnection($"Data Source={dbPath};Mode=ReadOnly;Pooling=false");
        conn.Open();

        static List<string> Explain(SqliteConnection connection, string sql)
        {
            using SqliteCommand cmd = connection.CreateCommand();
            cmd.CommandText = "EXPLAIN QUERY PLAN " + sql;
            List<string> lines = [];
            using SqliteDataReader r = cmd.ExecuteReader();
            while (r.Read())
            {
                lines.Add(r.GetString(3));
            }

            return lines;
        }

        static bool IsUnindexedTableScan(string planLine) =>
            planLine.StartsWith("SCAN activity_entries", StringComparison.OrdinalIgnoreCase)
            && !planLine.Contains("USING", StringComparison.OrdinalIgnoreCase);

        List<string> adminKeysetPlan = Explain(
            conn,
            "SELECT id FROM activity_entries WHERE is_in_progress = 0 AND (timestamp_utc_ms, id) < (9999999999999, 999) ORDER BY timestamp_utc_ms DESC, id DESC LIMIT 101;");
        Assert.Contains(adminKeysetPlan, l => l.Contains("idx_activity_completed_time", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(adminKeysetPlan, IsUnindexedTableScan);

        List<string> nonAdminUnionPlan = Explain(
            conn,
            """
            SELECT * FROM (
                SELECT id, timestamp_utc_ms FROM activity_entries
                WHERE is_in_progress = 0 AND owner_sid = 'S-1-5-21-1-1' AND is_public_system_event = 0
                ORDER BY timestamp_utc_ms DESC, id DESC LIMIT 101
            )
            UNION ALL
            SELECT * FROM (
                SELECT id, timestamp_utc_ms FROM activity_entries
                WHERE is_in_progress = 0 AND is_public_system_event = 1
                ORDER BY timestamp_utc_ms DESC, id DESC LIMIT 101
            )
            ORDER BY timestamp_utc_ms DESC, id DESC LIMIT 101;
            """);
        Assert.Contains(nonAdminUnionPlan, l => l.Contains("idx_activity_owner_time", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(nonAdminUnionPlan, l => l.Contains("idx_activity_public_time", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(nonAdminUnionPlan, IsUnindexedTableScan);
    }

    private static SandboxOrchestrator CreateOrchestrator(string dataRoot)
    {
        var configStore = new SandvisorConfigStore(dataRoot);
        var hcsManager = new HcsComputeManager();
        var hcnManager = new HcnNetworkManager();
        var vhdxManager = new VhdxManager();
        var baseImageBuilder = new BaseImageBuilder(vhdxManager);
        var warmStandbyPool = new WarmStandbyPool(configStore, hcsManager, hcnManager, vhdxManager);
        return new SandboxOrchestrator(
            configStore,
            hcsManager,
            hcnManager,
            vhdxManager,
            baseImageBuilder,
            warmStandbyPool,
            ownsDependencies: true);
    }
}
