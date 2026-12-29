using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Data.Sqlite;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed partial class ModelHistoryTests : IDisposable
{
    private sealed record LegacySlice(int SliceIndex, int SafetyScore, int SafetyDelta, string Source);

    [JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
    [JsonSerializable(typeof(LegacySlice))]
    private sealed partial class LegacyJsonContext : JsonSerializerContext;

    private const string Id = "model-history";
    private static readonly JuliusEstimateDto s_answer = new(86.25, 0.875, new string('a', 64),
        new Dictionary<string, double> { ["adware"] = 0, ["pua"] = 0.82, [JuliusTaxonomy.InsufficientEvidence] = 0.1 });
    private readonly string _root = Directory.CreateTempSubdirectory().FullName;

    private string DbPath => Path.Combine(_root, "telemetry.db");

    public void Dispose() => Directory.Delete(_root, recursive: true);

    [Fact]
    public void VersionSixUpgradePreservesHostHistoryAndNeverInfersAnAnswerFromSource()
    {
        using (SqliteConnection connection = OpenSqlite(DbPath))
        using (SqliteCommand seed = connection.CreateCommand())
        {
            seed.CommandText = """
                PRAGMA user_version = 6;
                CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
                INSERT INTO meta VALUES ('schema_version', '6'), ('sandbox_name', 'model-history');
                CREATE TABLE detection_slices (
                    boot_seq INTEGER NOT NULL, slice_index INTEGER NOT NULL,
                    start_utc TEXT NOT NULL, end_utc TEXT NOT NULL, active_elapsed_sec REAL NOT NULL,
                    safety_score INTEGER NOT NULL, safety_delta INTEGER NOT NULL, is_partial INTEGER NOT NULL DEFAULT 0,
                    gap_reason TEXT, source TEXT NOT NULL, drivers_json TEXT, PRIMARY KEY (boot_seq, slice_index));
                INSERT INTO detection_slices VALUES
                    (1, 0, '2026-10-01T00:00:00.0000000Z', '2026-10-01T00:00:05.0000000Z', 5,
                     23, -77, 1, 'lost', 'decision_model', NULL);
                """;
            seed.ExecuteNonQuery();
        }

        for (int pass = 0; pass < 2; pass++)
        {
            using var db = new SandboxTelemetryDatabase(Id, Id, DbPath);
            DetectionSliceDto legacy = Assert.Single(db.LoadDetectionSlices(1));
            Assert.Equal(23, legacy.SafetyScore);
            Assert.Equal(-77, legacy.SafetyDelta);
            Assert.Equal("lost", legacy.GapReason);
            Assert.Null(legacy.ModelEstimate);
        }

        Assert.True(File.Exists(DbPath + ".bak-v6"));
        using SqliteConnection backup = OpenSqlite(DbPath + ".bak-v6");
        using SqliteCommand verify = backup.CreateCommand();
        verify.CommandText = "PRAGMA user_version;";
        Assert.Equal(6L, Assert.IsType<long>(verify.ExecuteScalar()));
        verify.CommandText = "SELECT safety_score FROM detection_slices;";
        Assert.Equal(23L, Assert.IsType<long>(verify.ExecuteScalar()));

        using SqliteConnection upgraded = OpenSqlite(DbPath);
        using SqliteCommand version = upgraded.CreateCommand();
        version.CommandText = "PRAGMA user_version;";
        Assert.Equal(9L, Assert.IsType<long>(version.ExecuteScalar()));
        version.CommandText = "SELECT value FROM meta WHERE key = 'schema_version';";
        Assert.Equal("9", Assert.IsType<string>(version.ExecuteScalar()));
    }

    [Fact]
    public void AsyncAnswerCommitsWithSessionStateAndOnlyOnItsOwnSliceAcrossReopen()
    {
        DetectionSliceDto target = Slice(1) with { SafetyScore = 32, Source = "decision_model", ModelEstimate = s_answer };
        DetectionSliceDto carry = Slice(2) with { Source = "posterior_carry", ModelEstimate = s_answer };
        var state = new JuliusStateSnapshot(LastModelScore: s_answer.Safety, LastModelSliceIndex: 1);
        using (var db = new SandboxTelemetryDatabase(Id, Id, DbPath))
        {
            db.AppendDetectionSlice(1, Slice(0));
            db.AppendDetectionSlice(1, Slice(1));
            db.AppendDetectionSlice(1, Slice(2));
            db.AppendDetectionSlice(1, Slice(3) with { Source = "stale_model", ModelEstimate = s_answer });
            db.AppendDetectionSlice(2, Slice(1));

            using SqliteConnection connection = OpenSqlite(DbPath);
            using SqliteCommand trigger = connection.CreateCommand();
            trigger.CommandText = """
                CREATE TRIGGER fail_state BEFORE INSERT ON detection_session_state
                BEGIN SELECT RAISE(ABORT, 'fixture'); END;
                """;
            trigger.ExecuteNonQuery();
            Assert.Throws<SqliteException>(() => db.ApplyAsyncModelBackfill(1, [target, carry], state));
            Assert.Null(db.LoadDetectionSessionState(1));
            Assert.Equal(Slice(1), db.LoadDetectionSlices(1)[1]);
            trigger.CommandText = "DROP TRIGGER fail_state;";
            trigger.ExecuteNonQuery();
            db.ApplyAsyncModelBackfill(1, [target, carry], state);
        }

        using var reopened = new SandboxTelemetryDatabase(Id, Id, DbPath);
        DetectionAnalysisResponse report = reopened.GetDetectionAnalysis(new(Id, BootSeq: 1));
        Assert.Equal(s_answer.Safety, reopened.LoadDetectionSessionState(1)?.LastModelScore);
        DetectionSliceDto point = Assert.Single(report.Slices, static slice => slice.ModelEstimate is not null);
        Assert.Equal(1, point.SliceIndex);
        Assert.Equal(32, point.SafetyScore);
        JuliusEstimateDto answer = Assert.IsType<JuliusEstimateDto>(point.ModelEstimate);
        Assert.Equal(s_answer.Safety, answer.Safety);
        Assert.Equal(s_answer.Confidence, answer.Confidence);
        Assert.Equal(s_answer.ComparisonKey, answer.ComparisonKey);
        Assert.Equal(0, answer.Probabilities["adware"]);
        Assert.Equal(0.82, JuliusEstimateFactory.PuaProbability(point));
        Assert.False(answer.Probabilities.ContainsKey(DetectionRadarAxes.Installer));
        Assert.Equal("posterior_carry", report.Slices[2].Source);
        Assert.Null(Assert.Single(reopened.LoadDetectionSlices(2)).ModelEstimate);

        string wire = JsonSerializer.Serialize(point, SandvisorIpcJsonContext.Default.DetectionSliceDto);
        DetectionSliceDto current = Assert.IsType<DetectionSliceDto>(
            JsonSerializer.Deserialize(wire, SandvisorIpcJsonContext.Default.DetectionSliceDto));
        Assert.Equal(s_answer.Safety, current.ModelEstimate?.Safety);
        Assert.Equal(0.82, JuliusEstimateFactory.PuaProbability(current));
        LegacySlice legacy = Assert.IsType<LegacySlice>(
            JsonSerializer.Deserialize(wire, LegacyJsonContext.Default.LegacySlice));
        Assert.Equal(32, legacy.SafetyScore);
        Assert.Equal("decision_model", legacy.Source);
        string oldWire = JsonSerializer.Serialize(legacy, LegacyJsonContext.Default.LegacySlice);
        DetectionSliceDto old = Assert.IsType<DetectionSliceDto>(
            JsonSerializer.Deserialize(oldWire, SandvisorIpcJsonContext.Default.DetectionSliceDto));
        Assert.Equal(32, old.SafetyScore);
        Assert.Null(old.ModelEstimate);
    }

    [Fact]
    public void DamagedOrIncompleteRowsRemainGapsAlongsideARealZero()
    {
        using var db = new SandboxTelemetryDatabase(Id, Id, DbPath);
        DetectionSliceDto point = Slice(0) with
        {
            Source = "decision_model",
            ModelEstimate = s_answer with { Safety = 0, LimitedCoverage = true },
        };
        for (int i = 0; i < 6; i++)
        {
            db.AppendDetectionSlice(1, point with { SliceIndex = i });
        }

        using SqliteConnection connection = OpenSqlite(DbPath);
        using SqliteCommand damage = connection.CreateCommand();
        damage.CommandText = """
            UPDATE detection_slices SET model_estimate_json = CASE slice_index
                WHEN 1 THEN '{'
                WHEN 2 THEN json_remove(model_estimate_json, '$.safety')
                WHEN 3 THEN json_set(model_estimate_json, '$.confidence', -1)
                WHEN 4 THEN '{"safety":100,' || substr(model_estimate_json, 2)
                WHEN 5 THEN model_estimate_json || printf('%4096s', '')
                END WHERE slice_index > 0;
            """;
        damage.ExecuteNonQuery();
        List<DetectionSliceDto> history = db.LoadDetectionSlices(1);
        Assert.Equal(6, history.Count);
        JuliusEstimateDto zero = Assert.IsType<JuliusEstimateDto>(history[0].ModelEstimate);
        Assert.Equal(0, zero.Safety);
        Assert.True(zero.LimitedCoverage);
        Assert.All(history.Skip(1), static row => Assert.Null(row.ModelEstimate));
        db.AppendDetectionSlice(1, point with { ModelEstimate = null });
        Assert.Null(db.LoadDetectionSlices(1)[0].ModelEstimate);
    }

    [Fact]
    public void PruningAndSmallRequestsKeepSparseAnswersAndHostExtremes()
    {
        const int Cap = SandboxTelemetryDatabase.MaxDetectionSliceRows;
        using var db = new SandboxTelemetryDatabase(Id, Id, DbPath);
        db.AppendDetectionSlice(1, Slice(0));
        db.AppendDetectionSlice(1, Slice(1) with { Source = "decision_model", ModelEstimate = s_answer });
        using SqliteConnection connection = OpenSqlite(DbPath);
        using SqliteCommand seed = connection.CreateCommand();
        seed.CommandText = """
            WITH RECURSIVE ticks(n) AS (VALUES(2) UNION ALL SELECT n+1 FROM ticks WHERE n < $last)
            INSERT INTO detection_slices (boot_seq, slice_index, start_utc, end_utc, active_elapsed_sec,
                safety_score, safety_delta, source)
            SELECT 1, n, start_utc, end_utc, n * 5, CASE n WHEN 3 THEN 4 ELSE 85 END, 0, 'stale_model'
            FROM ticks CROSS JOIN detection_slices WHERE boot_seq = 1 AND slice_index = 0;
            """;
        seed.Parameters.AddWithValue("$last", Cap - 1);
        seed.ExecuteNonQuery();
        db.ApplyAsyncModelBackfill(1, [Slice(Cap)], new JuliusStateSnapshot());
        seed.CommandText = "SELECT COUNT(*) FROM detection_slices;";
        seed.Parameters.Clear();
        Assert.Equal((long)Cap, Assert.IsType<long>(seed.ExecuteScalar()));
        List<DetectionSliceDto> small = db.LoadDetectionSlices(1, 4);
        Assert.Equal([0, 1, 3, Cap], small.Select(static slice => slice.SliceIndex).ToArray());
        Assert.Equal(s_answer.Safety, small[1].ModelEstimate?.Safety);
        Assert.Equal(Cap, Assert.Single(db.LoadDetectionSlices(1, 1)).SliceIndex);
    }

    private static DetectionSliceDto Slice(int index)
    {
        DateTimeOffset start = DateTimeOffset.UnixEpoch.AddDays(21000).AddSeconds(index * 5);
        return new(index, start, start.AddSeconds(5), (index + 1) * 5, 85, 0, false, null, "offline");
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
