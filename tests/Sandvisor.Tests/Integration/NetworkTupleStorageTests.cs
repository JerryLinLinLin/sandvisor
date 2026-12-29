using Microsoft.Data.Sqlite;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class NetworkTupleStorageTests : IDisposable
{
    private const string Id = "network-tuples";
    private readonly string _root = Directory.CreateTempSubdirectory().FullName;

    private string DbPath => Path.Combine(_root, "telemetry.db");

    public void Dispose() => Directory.Delete(_root, recursive: true);

    [Fact]
    public void SnapshotAfterReopenRetainsOnlyCompleteLiveKernelEndpoints()
    {
        var first = new TelemetryNetworkEvent(
            1, DateTimeOffset.UnixEpoch.AddDays(21000), "TCP", "192.0.2.8", null, 443, "client.exe", 4100,
            ProcessStartKey: 123, LocalAddress: "192.0.2.4", LocalPort: 49155);
        Guid runtime = Guid.NewGuid();
        using (var db = new SandboxTelemetryDatabase(Id, Id, DbPath))
        {
            db.PreparePollCursor(Id, runtime);
            db.MergeGuestBatch(Id, new GuestTelemetryBatch(7, [], [], [],
                [
                    first,
                    first with { Sequence = 2, RemoteEndpoint = "2001:db8::8", LocalAddress = "2001:db8::4", LocalPort = 65535 },
                    first with { Sequence = 3, Source = TelemetrySource.UserApiHook },
                    first with { Sequence = 4, Source = TelemetrySource.HostNetwork },
                    first with { Sequence = 5, LocalAddress = "private-name.invalid" },
                    first with { Sequence = 6, LocalPort = 0 },
                    first with { Sequence = 7, LocalAddress = "127.0.0.1" },
                ]), runtime);
            db.InsertHostNetworkEvent(first);
        }

        using var reopened = new SandboxTelemetryDatabase(Id, Id, DbPath);
        IReadOnlyList<TelemetryNetworkEvent> events = Snapshot(reopened);
        Assert.Equal(8, events.Count);
        Assert.Equal(first.LocalAddress, events[0].LocalAddress);
        Assert.Equal(first.LocalPort, events[0].LocalPort);
        Assert.Equal(first.ProcessStartKey, events[0].ProcessStartKey);
        Assert.Equal("2001:db8::4", events[1].LocalAddress);
        Assert.Equal(ushort.MaxValue, events[1].LocalPort);
        Assert.Equal(TelemetrySource.HostNetwork, events[^1].Source);
        Assert.All(events.Skip(2), AssertNoLocalEndpoint);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(70000)]
    public void DamagedLocalPortDoesNotBreakQueriesOrEstablishOwnership(int port)
    {
        var row = new TelemetryNetworkEvent(1, DateTimeOffset.FromUnixTimeSeconds(1767225600),
            "TCP", "198.51.100.20", null, 8080, null, 50, ProcessStartKey: 22,
            LocalAddress: "192.0.2.10", LocalPort: 51000);
        Guid runtime = Guid.NewGuid();
        using (var db = new SandboxTelemetryDatabase(Id, Id, DbPath))
        {
            db.PreparePollCursor(Id, runtime);
            db.MergeGuestBatch(Id, new GuestTelemetryBatch(1, [], [], [], [row]), runtime);
        }

        using (SqliteConnection connection = OpenSqlite(DbPath))
        using (SqliteCommand update = connection.CreateCommand())
        {
            update.CommandText = "UPDATE network_events SET local_port = @port;";
            update.Parameters.AddWithValue("@port", port);
            Assert.Equal(1, update.ExecuteNonQuery());
        }

        using var reopened = new SandboxTelemetryDatabase(Id, Id, DbPath);
        _ = reopened.GetSummary(Id, true, true, false);
        TelemetryNetworkEvent stored = Assert.Single(Snapshot(reopened));
        Assert.Equal((ushort)0, stored.LocalPort);
        var capture = NetworkCapture.Parse(NetworkCaptureIntegrationTests.Pcap(
            (1767225600, NetworkCaptureIntegrationTests.Tcp(51000))));
        Assert.Equal(FlowAttribution.Incomplete, Assert.Single(
            NetworkCapture.Correlate(capture, "192.0.2.10", [stored])).Attribution);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void LossRemainsVisibleBeyondTheLastTwentyHealthSamples(bool category)
    {
        Guid runtime = Guid.NewGuid();
        var clean = new TelemetryHealthMetric(DateTimeOffset.UnixEpoch, "test", 0, 0, 0);
        using (var db = new SandboxTelemetryDatabase(Id, Id, DbPath))
        {
            db.PreparePollCursor(Id, runtime);
            db.MergeGuestBatch(Id, new GuestTelemetryBatch(0, [], [], [], [],
                HealthMetrics: category ? null : [clean with { EventsLost = 1 }],
                CategoryDropDelta: category ? new(NetworkDropped: 1) : null), runtime);
            db.MergeGuestBatch(Id, new GuestTelemetryBatch(1, [], [], [], [],
                HealthMetrics: Enumerable.Repeat(clean, 22).ToArray()), runtime);
        }

        using var reopened = new SandboxTelemetryDatabase(Id, Id, DbPath);
        SandboxTelemetrySnapshot snapshot = reopened.BuildSnapshot(Id, true, true, false, null);
        Assert.All(snapshot.HealthMetrics!, metric => Assert.Equal(0, metric.EventsLost));
        Assert.True(snapshot.NetworkScopeIncomplete);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void QuotaLossSurvivesReopenUntilAnExplicitDatabaseReset(bool preserveBaseline)
    {
        Guid runtime = Guid.NewGuid();
        using (var db = new SandboxTelemetryDatabase(Id, Id, DbPath))
        {
            db.PreparePollCursor(Id, runtime);
            TelemetryNetworkEvent[] events = Enumerable.Range(1, 256).Select(sequence => new TelemetryNetworkEvent(
                sequence, DateTimeOffset.UnixEpoch.AddDays(21000), "TCP", "192.0.2.8", null, 443,
                null, 11, ProcessStartKey: 105)).ToArray();
            db.MergeGuestBatch(Id, new GuestTelemetryBatch(events.Length, [], [], [], events), runtime);
            Assert.False(db.BuildSnapshot(Id, true, true, false, null).NetworkScopeIncomplete);
            db.EnforceRollingQuotaNow(1024);
            Assert.True(db.PruneRevision > 0);
        }

        using var reopened = new SandboxTelemetryDatabase(Id, Id, DbPath);
        Assert.True(reopened.BuildSnapshot(Id, true, true, false, null).NetworkScopeIncomplete);
        reopened.ResetDatabase(preserveCopiedInBaseline: preserveBaseline);
        Assert.False(reopened.BuildSnapshot(Id, true, true, false, null).NetworkScopeIncomplete);
    }

    [Fact]
    public void InterruptedVersionSevenUpgradeRollsBackAndReopensWithoutInventingHistoricalEndpoints()
    {
        using (SqliteConnection connection = OpenSqlite(DbPath))
        using (SqliteCommand seed = connection.CreateCommand())
        {
            seed.CommandText = """
                PRAGMA user_version = 7;
                CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
                INSERT INTO meta VALUES ('schema_version', '7'), ('sandbox_name', 'network-tuples'), ('global_sequence', '8');
                CREATE TABLE network_events (
                    sequence INTEGER PRIMARY KEY, timestamp_utc TEXT NOT NULL, protocol TEXT NOT NULL,
                    remote_endpoint TEXT NOT NULL, domain_name TEXT, remote_port INTEGER NOT NULL,
                    process_name TEXT, process_id INTEGER NOT NULL, is_blocked INTEGER NOT NULL,
                    bytes_sent INTEGER NOT NULL, source INTEGER NOT NULL, process_start_key INTEGER NOT NULL DEFAULT 0);
                INSERT INTO network_events VALUES
                    (8, '2026-10-01T00:00:00.0000000Z', 'TCP', '192.0.2.8', NULL, 443, 'client.exe', 4100, 0, 50, 0, 123);
                CREATE TRIGGER interrupt_upgrade BEFORE INSERT ON meta WHEN NEW.key = 'schema_version'
                BEGIN SELECT RAISE(ABORT, 'fixture interruption'); END;
                """;
            seed.ExecuteNonQuery();
        }

        SqliteException failure = Assert.Throws<SqliteException>(() => _ = new SandboxTelemetryDatabase(Id, Id, DbPath));
        Assert.Contains("fixture interruption", failure.Message, StringComparison.Ordinal);
        VerifyVersionSeven(DbPath);
        VerifyVersionSeven(DbPath + ".bak-v7");

        using (SqliteConnection connection = OpenSqlite(DbPath))
        using (SqliteCommand resume = connection.CreateCommand())
        {
            resume.CommandText = "DROP TRIGGER interrupt_upgrade;";
            resume.ExecuteNonQuery();
        }

        for (int attempt = 0; attempt < 2; attempt++)
        {
            using var db = new SandboxTelemetryDatabase(Id, Id, DbPath);
            TelemetryNetworkEvent historical = Assert.Single(Snapshot(db));
            Assert.Equal("192.0.2.8", historical.RemoteEndpoint);
            Assert.Equal(123UL, historical.ProcessStartKey);
            AssertNoLocalEndpoint(historical);
        }

        using SqliteConnection migrated = OpenSqlite(DbPath);
        using SqliteCommand version = migrated.CreateCommand();
        version.CommandText = "PRAGMA user_version;";
        Assert.Equal(9L, Assert.IsType<long>(version.ExecuteScalar()));
        version.CommandText = "SELECT value FROM meta WHERE key = 'schema_version';";
        Assert.Equal("9", Assert.IsType<string>(version.ExecuteScalar()));
    }

    private static void AssertNoLocalEndpoint(TelemetryNetworkEvent row)
    {
        Assert.Null(row.LocalAddress);
        Assert.Equal((ushort)0, row.LocalPort);
    }

    private static IReadOnlyList<TelemetryNetworkEvent> Snapshot(SandboxTelemetryDatabase database) =>
        database.BuildSnapshot(Id, isRunning: false, isMonitoringEnabled: true, canOfflineScan: false, afterSequence: null).Network;

    private static void VerifyVersionSeven(string path)
    {
        Assert.True(File.Exists(path));
        using SqliteConnection connection = OpenSqlite(path);
        using SqliteCommand check = connection.CreateCommand();
        check.CommandText = "PRAGMA user_version;";
        Assert.Equal(7L, Assert.IsType<long>(check.ExecuteScalar()));
        check.CommandText = "SELECT COUNT(*) FROM pragma_table_info('network_events') WHERE name IN ('local_address','local_port');";
        Assert.Equal(0L, Assert.IsType<long>(check.ExecuteScalar()));
        check.CommandText = "SELECT bytes_sent FROM network_events WHERE sequence = 8;";
        Assert.Equal(50L, Assert.IsType<long>(check.ExecuteScalar()));
    }

    private static SqliteConnection OpenSqlite(string path)
    {
        SqliteDatabaseSupport.EnsureSqliteInitialized();
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Pooling = false,
        }.ConnectionString);
        connection.Open();
        return connection;
    }
}
