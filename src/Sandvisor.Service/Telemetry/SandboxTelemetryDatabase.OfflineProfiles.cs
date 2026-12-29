using System.Text.Json;
using Microsoft.Data.Sqlite;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;

namespace Sandvisor.Service.Orchestration;

internal sealed record StoredOfflineProfile(long Sequence, string Sha256, long Size, OfflineFileProfile Profile)
{
    public static OfflineFileProfile? Match(List<StoredOfflineProfile> profiles, TelemetryArtifactRecord artifact)
    {
        StoredOfflineProfile? found = null;
        foreach (StoredOfflineProfile? candidate in profiles)
        {
            if (candidate is null || candidate.Sequence != artifact.LatestSequence)
            {
                continue;
            }

            if (found is not null || candidate.Size != artifact.SizeBytes || candidate.Sha256 is not { Length: 64 }
                || !candidate.Sha256.Equals(artifact.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            found = candidate;
        }

        return found?.Profile;
    }
}

internal sealed partial class SandboxTelemetryDatabase
{
    private const string OfflineProfilesKey = "offline_content_sample_v1";

    // One optional entry in the existing metadata store. It belongs to the latest
    // complete transaction and is replaced even when the next scan has no files.
    // Prioritize bounded comparisons, then pure disk rows. Both sides use the
    // same order so newer background activity cannot crowd out every comparison.
    private const int OfflineSampleLimit = NeroReportEngine.MaxArtifactsInPrompt / 2;
    private const string OfflineSampleOrder =
        "(source = 2 AND first_sequence = latest_sequence) DESC, latest_sequence DESC";

    private static string ComparisonPredicate(IEnumerable<long> sequences, out List<SqliteParameter> parameters)
    {
        parameters = [];
        foreach (long sequence in sequences.Take(OfflineSampleLimit))
        {
            parameters.Add(new SqliteParameter($"@pair{parameters.Count}", sequence));
        }

        return parameters.Count == 0
            ? "0 = 1"
            : $"latest_sequence IN ({string.Join(", ", parameters.Select(p => p.ParameterName))})";
    }

    private void SaveOfflineProfilesLocked(
        SqliteTransaction tx, IReadOnlyList<TelemetryFileEvent> files, long firstSequence)
    {
        var profiles = new List<StoredOfflineProfile>();
        var paired = new List<long>();
        for (int i = files.Count - 1; i >= 0 && paired.Count < OfflineSampleLimit; i--)
        {
            TelemetryFileEvent ev = files[i];
            if (ev.Source == TelemetrySource.DiskDiff && ev.Action == "Modified"
                && ev.OfflineProfile?.OriginalSha256 is { Length: 64 })
            {
                paired.Add(firstSequence + i);
            }
        }

        string comparison = ComparisonPredicate(paired, out List<SqliteParameter> parameters);
        using (SqliteCommand cmd = _connection.CreateCommand())
        {
            cmd.Transaction = tx;
            cmd.CommandText = $"""
                SELECT latest_sequence FROM artifacts
                WHERE is_from_disk_scan = 1 AND
                    ((source = 2 AND first_sequence = latest_sequence) OR (source = 0 AND {comparison}))
                ORDER BY ({comparison}) DESC, {OfflineSampleOrder}
                LIMIT {OfflineSampleLimit};
                """;
            AddClonedParameters(cmd, parameters);
            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                long seq = reader.GetInt64(0);
                long index = seq - firstSequence;
                if (index < 0 || index >= files.Count)
                {
                    continue;
                }

                TelemetryFileEvent ev = files[(int)index];
                if (ev.Source == TelemetrySource.DiskDiff && ev.OfflineProfile is { } profile
                    && ev.SizeBytes >= 8 && NormalizeOptionalSha256(ev.Sha256) is { } digest)
                {
                    profiles.Add(new StoredOfflineProfile(seq, digest, ev.SizeBytes, profile));
                }
            }
        }

        string value = JsonSerializer.Serialize(profiles, ServiceDetectionStorageJsonContext.Default.ListStoredOfflineProfile);
        UpsertMetaLocked(tx, OfflineProfilesKey, value);
    }

    private List<StoredOfflineProfile> ReadOfflineProfilesLocked()
    {
        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = "SELECT value FROM meta WHERE key = @key AND length(value) <= 16384 LIMIT 1;";
        cmd.Parameters.AddWithValue("@key", OfflineProfilesKey);
        if (cmd.ExecuteScalar() is not string json)
        {
            return [];
        }

        try
        {
            var profiles = JsonSerializer.Deserialize(json, ServiceDetectionStorageJsonContext.Default.ListStoredOfflineProfile);
            return profiles is { Count: <= NeroReportEngine.MaxArtifactsInPrompt } ? profiles : [];
        }
        catch (JsonException)
        {
            return [];
        }
    }
}
