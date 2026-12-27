using System.Text.Json;
using Microsoft.Data.Sqlite;
using Sandvisor.Analysis;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InspectorHookDatabaseTests : IDisposable
{
    private const string PrivateText = "private-test-argument";
    private const string Agent = "agent-1";
    private const ulong StartKey = (1UL << 48) | 19;
    private static readonly DateTimeOffset s_start = DateTimeOffset.UnixEpoch.AddDays(20_000);
    private static readonly TelemetryProcessRecord s_process =
        new(51, 0, "example.exe", null, PrivateText, s_start, ProcessStartKey: StartKey);
    private static readonly TelemetryApiEvent s_call = new(1, s_start.AddSeconds(1), 0x0204, "File",
        "NtDeleteFile", "ntdll.dll", PrivateText, "0x00000000", "example.exe", 51, ThreadId: 52,
        ProcessStartKey: StartKey, Detail: PrivateText, Source: TelemetrySource.UserApiHook);
    private static readonly TelemetrySecuritySignal s_signal = new(1, s_start.AddSeconds(2), "ScreenCapture",
        "Input", TelemetrySignalSeverity.High, TelemetryTrustLevel.GuestReported, 80, PrivateText,
        PrivateText, "example.exe", 51, StartKey, TelemetrySource.UserApiHook);
    private static readonly GuestTelemetryBatch s_first = new(0, [s_process], [], [], [],
        AgentInstanceId: Agent, ProcessRevision: 1);
    private readonly string _root = Directory.CreateTempSubdirectory("InspectorHook-").FullName;
    private readonly Guid _vm = Guid.NewGuid();

    public void Dispose() => Directory.Delete(_root, recursive: true);

    [Fact]
    public void HooksOnlyReconnectCountsEachProcessGenerationOnceAcrossDatabaseReopens()
    {
        GuestTelemetryBatch updated = s_first with
        {
            Processes = [s_process, s_process with { ProcessId = 52, ProcessStartKey = StartKey + 1 }],
            ProcessRevision = 2,
        };
        using (SandboxTelemetryDatabase db = Open())
        {
            db.MergeGuestBatch(null, s_first, _vm);
            db.MergeGuestBatch(null, updated, _vm);
        }

        using SandboxTelemetryDatabase reopened = Open();
        reopened.MergeGuestBatch(null, updated, _vm);
        ObservationWindow window = Assert.IsType<ObservationWindow>(
            reopened.GetSummary(null, true, true, false).BehaviorRules!.Window);
        Assert.Equal(2, window.Slices.Sum(static slice => slice.ProcessStarts));
        Assert.True(window.Slices[^1].Partial);
        Assert.Equal(0, window.Slices[^1].ProcessStarts);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void HookWitnessesSurviveOmittedProcessSnapshotsReplaysAndDatabaseReopen(bool separateSignalPage)
    {
        // Operation 1 and signal 1 must link to different SQLite rows, even on a combined page.
        GuestTelemetryBatch combined = s_first with
        {
            LastSequence = 1, Processes = [], ApiEvents = [s_call], SecuritySignals = [s_signal],
        };
        const TelemetryStreamFrameKind Kind = TelemetryStreamFrameKind.Batch;
        GuestTelemetryBatch streamPage = separateSignalPage ? combined with { SecuritySignals = null } : combined;
        byte[] payload = TelemetryStreamProtocol.EncodePayload(new(Kind, Batch: streamPage));
        GuestTelemetryBatch decoded = Assert.IsType<GuestTelemetryBatch>(TelemetryStreamProtocol.DecodePayload(Kind, payload).Batch);
        var format = SandvisorIpcJsonContext.Default.GuestTelemetryBatch;
        GuestTelemetryBatch poll = separateSignalPage ? combined with { ApiEvents = null } : combined;
        GuestTelemetryBatch polled = Assert.IsType<GuestTelemetryBatch>(
            JsonSerializer.Deserialize(JsonSerializer.SerializeToUtf8Bytes(poll, format), format));

        using (SandboxTelemetryDatabase db = Open())
        {
            db.MergeGuestBatch(null, s_first, _vm);
            db.MergeGuestBatch(null, decoded, _vm);
            db.MergeGuestBatch(null, polled, _vm);
            VerifyWitnesses(db);
            using SqliteConnection reader = Connect(db);
            using SqliteCommand query = reader.CreateCommand();
            query.CommandText = "SELECT value FROM meta WHERE key = 'open_rule_summary_v1';";
            string checkpoint = Assert.IsType<string>(query.ExecuteScalar());
            Assert.DoesNotContain(PrivateText, checkpoint, StringComparison.Ordinal);
        }

        using SandboxTelemetryDatabase reopened = Open();
        VerifyWitnesses(reopened);
        reopened.MergeGuestBatch(null, combined, _vm);
        VerifyWitnesses(reopened);
        reopened.MergeGuestBatch(null, s_first with { AgentInstanceId = "agent-2" }, _vm);
        Assert.Empty(reopened.GetSummary(null, true, true, false).BehaviorRules!.Findings);
    }

    [Fact]
    public void OutOfOrderSignalsAndNearbyKernelRowsKeepDistinctWitnessLinks()
    {
        var nearby = new TelemetryFileEvent(2, s_call.TimestampUtc.AddMilliseconds(30), "Deleted",
            @"C:\Example.txt", "example.exe", 51, ProcessStartKey: StartKey);
        var other = s_signal with { Sequence = 2, SignalCode = "Other", Source = TelemetrySource.LiveKernel };
        using (SandboxTelemetryDatabase db = Open())
        {
            db.MergeGuestBatch(null, s_first with
            {
                LastSequence = 2, Files = [nearby], ApiEvents = [s_call], SecuritySignals = [other, s_signal],
            }, _vm);
        }

        using SandboxTelemetryDatabase reopened = Open();
        TelemetrySummaryResponse summary = reopened.GetSummary(null, true, true, false);
        BehaviorRuleSummary rules = Assert.IsType<BehaviorRuleSummary>(summary.BehaviorRules);
        Assert.Equal(2, summary.SecuritySignalCount);
        BehaviorRuleFinding signal = Assert.Single(rules.Findings, row => row.Event == "api.signal");
        Assert.Equal(Assert.Single(summary.SecuritySignals!, row => row.SignalCode == "ScreenCapture").Sequence,
            signal.EvidenceSequence);
        BehaviorRuleFinding call = Assert.Single(rules.Findings, row => row.Event == "api.call");
        NearbyEtwObservation context = Assert.IsType<NearbyEtwObservation>(call.NearbyEtw);
        Assert.Equal("file.delete", context.Event);
        Assert.Equal(TimeSpan.FromMilliseconds(30).Ticks, context.OffsetTicks);
        Assert.Equal(Assert.Single(summary.GraphFiles).Sequence, context.EvidenceSequence);
        Assert.NotEqual(context.EvidenceSequence, call.EvidenceSequence);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CheckpointRejectsMissingGenerationOrEtwPairOnSignal(bool invalidPair)
    {
        using (SandboxTelemetryDatabase db = Open())
        {
            db.MergeGuestBatch(null, s_first with { SecuritySignals = [s_signal] }, _vm);
            using SqliteConnection writer = Connect(db);
            using SqliteCommand command = writer.CreateCommand();
            command.CommandText = "SELECT value FROM meta WHERE key = 'open_rule_summary_v1';";
            var format = RuleStorageJson.Default.RuleCheckpoint;
            RuleCheckpoint checkpoint = Assert.IsType<RuleCheckpoint>(
                JsonSerializer.Deserialize(Assert.IsType<string>(command.ExecuteScalar()), format));
            BehaviorRuleFinding signal = Assert.Single(checkpoint.View.Findings);
            checkpoint.View.Findings[0] = invalidPair
                ? signal with { NearbyEtw = new("file.delete", 999, 0) }
                : signal with { ProcessStartKey = 0 };
            command.CommandText = "UPDATE meta SET value = $value WHERE key = 'open_rule_summary_v1';";
            command.Parameters.AddWithValue("$value", JsonSerializer.Serialize(checkpoint, format));
            Assert.Equal(1, command.ExecuteNonQuery());
        }

        using SandboxTelemetryDatabase reopened = Open();
        BehaviorRuleSummary rules = Assert.IsType<BehaviorRuleSummary>(
            reopened.GetSummary(null, true, true, false).BehaviorRules);
        Assert.Equal("unavailable", rules.Status);
        Assert.Empty(rules.Findings);
    }

    [Fact]
    public async Task StorageFailureWithholdsAcknowledgementAndLeavesBothCursorsReplayable()
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        using SandboxTelemetryDatabase db = Open();
        db.MergeGuestBatch(null, s_first, _vm);
        GuestTelemetryBatch page = s_first with
        {
            LastSequence = 1, Processes = [], ApiEvents = [s_call], SecuritySignals = [s_signal],
        };
        using var replies = new MemoryStream();
        long? Commit(GuestTelemetryBatch batch)
        {
            db.MergeGuestBatch(null, batch, _vm);
            return db.LastGuestSequence;
        }

        Assert.False(await SandboxTelemetryCoordinator.TryCommitStreamBatchAsync(replies, page, false, Commit, token));
        Assert.False(await SandboxTelemetryCoordinator.TryCommitStreamBatchAsync(replies, page, true, static _ => null, token));
        Assert.Equal(0, db.LastGuestSequence);
        using SqliteConnection writer = Connect(db);
        using SqliteCommand command = writer.CreateCommand();
        command.CommandText = """
            CREATE TRIGGER fail_cursor BEFORE INSERT ON meta WHEN NEW.key = 'last_guest_signal_sequence'
            BEGIN SELECT RAISE(ABORT, 'interrupted write'); END;
            """;
        command.ExecuteNonQuery();
        await Assert.ThrowsAsync<SqliteException>(() =>
            SandboxTelemetryCoordinator.TryCommitStreamBatchAsync(replies, page, true, Commit, token).AsTask());
        Assert.Equal(0, replies.Length);
        Assert.Equal(0, db.LastGuestSequence);

        command.CommandText = "DROP TRIGGER fail_cursor;";
        command.ExecuteNonQuery();
        Assert.True(await SandboxTelemetryCoordinator.TryCommitStreamBatchAsync(replies, page, true, Commit, token));
        replies.Position = 0;
        TelemetryStreamFrame? frame = await TelemetryStreamProtocol.ReadFrameAsync(replies, token);
        Assert.Equal(1, frame!.CreditAck!.AckedSequence);
        Assert.Equal(1, frame.CreditAck.GrantedCredits);
        Assert.Null(await TelemetryStreamProtocol.ReadFrameAsync(replies, token));
        VerifyWitnesses(db);
    }

    [Fact]
    public void AdmissionChecksEveryEvidenceCategoryBeforeReadingAnyRows()
    {
        Assert.True(SandboxTelemetryDatabase.FitsEvidencePage(s_first));
        Assert.False(SandboxTelemetryDatabase.FitsEvidencePage(s_first with
            { Processes = new TelemetryProcessRecord[SandboxTelemetryDatabase.MaxBatchProcesses + 1] }));
        Assert.False(SandboxTelemetryDatabase.FitsEvidencePage(s_first with
            { Registry = new TelemetryRegistryEvent[SandboxTelemetryDatabase.MaxBatchRegistryEvents + 1] }));
        Assert.False(SandboxTelemetryDatabase.FitsEvidencePage(s_first with
            { Network = new TelemetryNetworkEvent[SandboxTelemetryDatabase.MaxBatchNetworkEvents + 1] }));
        Assert.False(SandboxTelemetryDatabase.FitsEvidencePage(s_first with
            { ApiEvents = new TelemetryApiEvent[SandboxTelemetryDatabase.MaxBatchApiEvents + 1] }));
        Assert.False(SandboxTelemetryDatabase.FitsEvidencePage(s_first with
            { SecuritySignals = new TelemetrySecuritySignal[SandboxTelemetryDatabase.MaxBatchSecuritySignals + 1] }));
        Assert.False(SandboxTelemetryDatabase.FitsEvidencePage(s_first with
            { HealthMetrics = new TelemetryHealthMetric[SandboxTelemetryDatabase.MaxBatchHealthMetrics + 1] }));
    }

    [Fact]
    public async Task OversizedWirePageDoesNotAcknowledgeUnstoredRowsAndCanReplayInFull()
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        using SandboxTelemetryDatabase db = Open();
        long? Commit(GuestTelemetryBatch batch)
        {
            db.MergeGuestBatch(null, batch, _vm);
            return db.LastGuestSequence;
        }

        const int Width = SandboxTelemetryDatabase.MaxBatchFileEvents;
        var files = Enumerable.Range(1, Width + 1_000)
            .Select(i => new TelemetryFileEvent(i, s_start.AddMilliseconds(i), "Created",
                @"C:\example\item.txt", "example.exe", 51, ProcessStartKey: StartKey))
            .ToArray();
        const TelemetryStreamFrameKind Kind = TelemetryStreamFrameKind.Batch;
        GuestTelemetryBatch oversized = s_first with { LastSequence = files.Length, Files = files, SecuritySignals = [s_signal] };
        byte[] bytes = TelemetryStreamProtocol.EncodePayload(new(Kind, Batch: oversized));
        var decoded = Assert.IsType<GuestTelemetryBatch>(TelemetryStreamProtocol.DecodePayload(Kind, bytes).Batch);
        Assert.Equal(files.Length, decoded.Files.Count);
        using var replies = new MemoryStream();
        Assert.False(await SandboxTelemetryCoordinator.TryCommitStreamBatchAsync(replies, decoded, true, Commit, token));
        Assert.Equal(0, replies.Length);
        Assert.Equal(0, db.LastGuestSequence);
        TelemetrySummaryResponse empty = db.GetSummary(null, true, true, false);
        Assert.Equal(0, empty.FileCount);
        Assert.Equal(0, empty.SecuritySignalCount);

        var first = decoded with { LastSequence = Width, Files = files[..Width] };
        var tail = decoded with { Processes = [], Files = files[Width..], SecuritySignals = null };
        Assert.True(await SandboxTelemetryCoordinator.TryCommitStreamBatchAsync(replies, first, true, Commit, token));
        Assert.True(await SandboxTelemetryCoordinator.TryCommitStreamBatchAsync(replies, tail, true, Commit, token));
        replies.Position = 0;
        Assert.Equal(Width, (await TelemetryStreamProtocol.ReadFrameAsync(replies, token))!.CreditAck!.AckedSequence);
        Assert.Equal(files.Length, (await TelemetryStreamProtocol.ReadFrameAsync(replies, token))!.CreditAck!.AckedSequence);
        Assert.Null(await TelemetryStreamProtocol.ReadFrameAsync(replies, token));
        TelemetrySummaryResponse summary = db.GetSummary(null, true, true, false);
        Assert.Equal(files.Length, summary.FileCount);
        Assert.Equal(s_signal.SignalCode, Assert.Single(summary.SecuritySignals!).SignalCode);
    }

    [Fact]
    public async Task OnlyAnEmptyShutdownFrameCanReturnCreditWithoutStorage()
    {
        var token = TestContext.Current.CancellationToken;
        using var stream = new MemoryStream();
        var frame = new TelemetryStreamFrame(TelemetryStreamFrameKind.DyingGasp,
            Flags: TelemetryStreamBatchFlags.OsShutdownPending, Batch: new(5, [], [], [], []));
        var decoded = TelemetryStreamProtocol.DecodePayload(frame.Kind, TelemetryStreamProtocol.EncodePayload(frame));
        Assert.Equal(frame.Flags, decoded.Flags);
        GuestTelemetryBatch page = Assert.IsType<GuestTelemetryBatch>(decoded.Batch);
        static long? Fail(GuestTelemetryBatch _) => throw new InvalidOperationException();
        Assert.False(await SandboxTelemetryCoordinator.TryCommitStreamBatchAsync(stream, page, false, Fail, token));
        Assert.False(await SandboxTelemetryCoordinator.TryCommitStreamBatchAsync(stream, page, false, Fail, token, 4));
        var metric = new TelemetryHealthMetric(DateTimeOffset.UnixEpoch, "health", 0, 0, 0, HookRingDropped: 1);
        Assert.False(await SandboxTelemetryCoordinator.TryCommitStreamBatchAsync(
            stream, page with { HealthMetrics = [metric] }, false, Fail, token, 5));
        Assert.Empty(stream.ToArray());
        Assert.True(await SandboxTelemetryCoordinator.TryCommitStreamBatchAsync(stream, page, false, Fail, token, 5));
        stream.Position = 0;
        var ack = await TelemetryStreamProtocol.ReadFrameAsync(stream, token);
        Assert.Equal(5, ack!.CreditAck!.AckedSequence);
        Assert.Equal(1, ack.CreditAck.GrantedCredits);
    }

    private SandboxTelemetryDatabase Open() => new("example", "Example", Path.Combine(_root, "hooks.db"),
        rules: new DetectionProfile([DetectionProfile.Bundle("hooks")]) { CaptureBehaviorSlices = true });

    private static SqliteConnection Connect(SandboxTelemetryDatabase db)
    {
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = db.DbPath, Pooling = false, Mode = SqliteOpenMode.ReadWrite,
        }.ToString());
        connection.Open();
        return connection;
    }

    private static void VerifyWitnesses(SandboxTelemetryDatabase db)
    {
        TelemetrySummaryResponse summary = db.GetSummary(null, true, true, false);
        BehaviorRuleSummary rules = Assert.IsType<BehaviorRuleSummary>(summary.BehaviorRules);
        BehaviorRuleFinding call = Assert.Single(rules.Findings, row => row.MemberIds.Contains("Hook.FileDelete"));
        BehaviorRuleFinding signal = Assert.Single(rules.Findings, row => row.MemberIds.Contains("Hook.ScreenCapture"));
        Assert.Equal("api.call", call.Event);
        Assert.Equal("api.signal", signal.Event);
        Assert.Equal(1, call.GuestSequence);
        Assert.Equal(1, signal.GuestSequence);
        Assert.Equal(1, call.Occurrences);
        Assert.Equal(1, signal.Occurrences);
        Assert.NotEqual(call.EvidenceSequence, signal.EvidenceSequence);
        TelemetryPageResponse page = db.QueryPage(new(db.SandboxId, TelemetryPageTab.Api,
            LocateItemKey: FormattableString.Invariant($"api:{call.EvidenceSequence}")));
        Assert.Equal(0, page.LocatedRowIndexOnPage);
        Assert.Equal(call.EvidenceSequence, Assert.Single(page.ApiEvents!).Sequence);
        Assert.Equal(signal.EvidenceSequence, Assert.Single(summary.SecuritySignals!).Sequence);
        var query = new TelemetryPageQueryRequest(db.SandboxId, TelemetryPageTab.HookSignal,
            LocateItemKey: FormattableString.Invariant($"signal:{signal.EvidenceSequence}"));
        var witness = Assert.IsType<TelemetrySecuritySignal>(db.QueryPage(query).HookSignal);
        Assert.Equal(signal.EvidenceSequence, witness.Sequence);
        Assert.Equal("ScreenCapture", witness.SignalCode);
        Assert.Empty(witness.Summary);
        Assert.Null(witness.Detail);
        Assert.Null(witness.ProcessName);
        Assert.Null(db.QueryPage(query with { LocateItemKey = "signal:invalid" }).HookSignal);
        Assert.Null(db.QueryPage(query with
        {
            LocateItemKey = FormattableString.Invariant($"signal:{call.EvidenceSequence}"),
        }).HookSignal);
        ObservationWindow window = Assert.IsType<ObservationWindow>(rules.Window);
        Assert.True(window.IsValid());
        Assert.Equal(1, window.Slices.Sum(slice => slice.ApiCalls));
        Assert.Equal(1, window.Slices.Sum(slice => slice.Hooks?.Activities.Sum(row => row.Signals) ?? 0));
    }
}
