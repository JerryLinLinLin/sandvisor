using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Service.Orchestration;

namespace Sandvisor.Service.Detection;

/// <summary>
/// Sandbox-level file event sample. Never open a guest path or persist a second copy.
/// Repeated paths may be different operations. Only identical database sequences overlap.
/// </summary>
internal sealed record NeroArtifactSample(IReadOnlyList<NeroArtifactHighlight> Items, bool IsIncomplete)
{
    public static NeroArtifactSample FromSummary(TelemetrySummaryResponse summary)
    {
        ArgumentNullException.ThrowIfNull(summary);
        return Create(summary.GraphFiles, Math.Max(summary.ArtifactCount, summary.FileCount),
            summary.HasCoverageGap || summary.IsForensicHoldActive);
    }

    internal static NeroArtifactSample Create(IReadOnlyList<TelemetryFileEvent> files, int total, bool hasGap)
    {
        const int MaxRows = 2 * NeroReportEngine.MaxArtifactsInPrompt;
        var items = new List<NeroArtifactHighlight>(Math.Min(files.Count, NeroReportEngine.MaxArtifactsInPrompt));
        var seen = new HashSet<long>();
        bool partial = hasGap || total < 0 || files.Count > MaxRows;
        for (int i = 0; i < Math.Min(files.Count, MaxRows); i++)
        {
            TelemetryFileEvent file = files[i];
            if (file.Sequence <= 0 || file.Source is not (TelemetrySource.LiveKernel or TelemetrySource.DiskDiff)
                || file.Path is not { Length: > 0 and <= 4096 }
                || file.Action is not ("Created" or "Modified" or "Deleted" or "Renamed" or "Read" or "Write" or "Written" or "Observed"))
            {
                partial = true;
                continue;
            }

            if (!seen.Add(file.Sequence))
            {
                continue;
            }

            if (items.Count >= NeroReportEngine.MaxArtifactsInPrompt)
            {
                partial = true;
                break;
            }

            // Split both separators regardless of the host OS. A suffix is only an untrusted hint.
            string leaf = file.Path[(file.Path.LastIndexOfAny(['/', '\\']) + 1)..];
            if (leaf.Length is 0 or > 255 || leaf.Contains(':') || leaf.Any(char.IsControl))
            {
                partial = true;
                continue;
            }

            bool disk = file.Source == TelemetrySource.DiskDiff;
            OfflineFileProfile? profile = disk && file.SizeBytes >= 8 ? file.OfflineProfile : null;
            bool? matchesTemplate = null;
            double? delta = null;
            if (file.Action == "Modified" && profile is
                {
                    OriginalPrefixKind: not null,
                    OriginalSizeBytes: >= 8 and <= VhdxOfflineDiffer.MaxTemplateProfileBytes,
                    OriginalEntropy: >= 0 and <= 8,
                    Entropy: >= 0 and <= 8,
                    OriginalSha256: { Length: 64 } priorHash,
                }
                && file.Sha256 is { Length: 64 } finalHash
                && priorHash.All(char.IsAsciiHexDigit) && finalHash.All(char.IsAsciiHexDigit))
            {
                bool same = priorHash.Equals(finalHash, StringComparison.OrdinalIgnoreCase);
                if (!same || (file.SizeBytes == profile.OriginalSizeBytes && profile.PrefixKind == profile.OriginalPrefixKind
                    && profile.Entropy == profile.OriginalEntropy))
                {
                    matchesTemplate = same;
                    if (!same && file.SizeBytes >= 4096 && profile.OriginalSizeBytes >= 4096)
                    {
                        delta = profile.Entropy - profile.OriginalEntropy;
                    }
                }
            }

            items.Add(new NeroArtifactHighlight(leaf, file.Action, Math.Max(0, file.SizeBytes),
                ShannonEntropy: file.SizeBytes >= 4096 ? profile?.Entropy : null,
                ObservedPrefix: profile?.PrefixKind,
                IsFromDiskScan: disk, ArtifactKind: ClassifyExtension(leaf),
                SizeKnown: file.SizeBytes > 0 || (disk && file.SizeBytes == 0 && file.Action != "Deleted"),
                MatchesTemplateHash: matchesTemplate,
                OriginalPrefix: matchesTemplate == false ? profile?.OriginalPrefixKind : null,
                OriginalSizeBytes: matchesTemplate == false ? profile?.OriginalSizeBytes : null,
                EntropyDelta: delta));
        }

        return new(items, partial || items.Count < total);
    }

    private static string ClassifyExtension(string leaf) => Path.GetExtension(leaf).ToLowerInvariant() switch
    {
        ".doc" or ".docx" or ".docm" or ".xlsx" or ".xlsm" or ".pptx" or ".pdf" or ".rtf" => "document",
        ".exe" or ".dll" or ".sys" or ".scr" or ".com" => "executable",
        ".ps1" or ".vbs" or ".js" or ".bat" or ".cmd" or ".wsf" => "script",
        ".zip" or ".cab" or ".7z" or ".rar" or ".gz" or ".tar" => "archive",
        ".png" or ".jpg" or ".jpeg" or ".bmp" or ".gif" => "image",
        "" => "unknown",
        _ => "other",
    };
}
