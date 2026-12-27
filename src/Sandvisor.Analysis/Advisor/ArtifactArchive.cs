using System.IO.Compression;

namespace Sandvisor.Analysis;

/// <summary>Read only selected Sandvisor extraction archives. Never unpack, execute or expose guest names.</summary>
internal static class ArtifactArchive
{
    private const int MaxArchiveBytes = 8 * 1024 * 1024;
    private const int MaxEntries = 16;

    internal static async Task<FinalArtifactMetrics> InspectAsync(
        Stream stream, FinalArtifactMetrics metrics, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(metrics);
        token.ThrowIfCancellationRequested();
        if (!stream.CanRead || !stream.CanSeek || stream.Position != 0 || stream.Length > MaxArchiveBytes
            || metrics.InspectedArtifacts is { Count: > 0 })
        {
            throw new ArgumentException("Use a fresh, bounded extraction archive and uninspected metrics.");
        }

        using var archive = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true);
        if (archive.Entries.Count > MaxEntries + 1)
        {
            throw new InvalidDataException("Select fewer artifacts.");
        }

        // A caller-selected archive does not attest that every changed file could be acquired.
        bool partial = metrics.Partial || metrics.CreatedFiles + (long)metrics.ModifiedFiles > MaxEntries;
        var results = new List<ArtifactStreamSummary>();
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            token.ThrowIfCancellationRequested();
            if (entry.FullName == "manifest.txt")
            {
                continue;
            }
            // Only the service-generated ordinal survives. Names and manifest may contain private paths.
            string name = entry.FullName;
            int delimiter = name.IndexOf('_');
            if (!name.StartsWith("files/", StringComparison.Ordinal) || delimiter is < 9 or > 12
                || !name.EndsWith(".artifact", StringComparison.Ordinal)
                || name.AsSpan(6).ContainsAny('/', '\\', ':') || name.Contains("..", StringComparison.Ordinal)
                || name.AsSpan(6, delimiter - 6).ContainsAnyExceptInRange('0', '9')
                || results.Count >= MaxEntries || !ids.Add(name[6..delimiter]))
            {
                throw new InvalidDataException("Unexpected extraction archive entry.");
            }

            using Stream payload = entry.Open();
            ArtifactStreamSummary summary = await ArtifactStreamAnalyzer.AnalyzeAsync(
                "F" + name[6..delimiter], payload, cancellationToken: token).ConfigureAwait(false);
            results.Add(summary);
            partial |= summary.Truncated || entry.Length != summary.BytesInspected;
        }
        partial |= results.Count == 0 || results.Count < metrics.RetainedVersions
            || results.Count < metrics.CreatedFiles + (long)metrics.ModifiedFiles;
        return metrics with { InspectedArtifacts = results.AsReadOnly(), Partial = partial };
    }
}
