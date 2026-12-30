using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Matcher.OpenRules;
using Sandvisor.Service.Orchestration;
using CoreAstaRuleLayer = Sandvisor.Core.Detection.AstaRuleLayer;

namespace Sandvisor.Service.Detection;

internal sealed partial class SandboxDetectionPipeline
{
    private const int MaxJuliusProcessContexts = 8;
    private const int MaxNeroCommandLineSnippetChars = 256;

    private readonly ProcessTrustTable _processTrustTable;
    private readonly HostAuthenticodeVerifier? _authenticodeVerifier;
    private readonly Dictionary<string, OfflineDiskSignatureSnapshot> _offlineFileSignaturesByPath =
        new(StringComparer.OrdinalIgnoreCase);

    internal ProcessTrustTable ProcessTrustTable => _processTrustTable;

    private bool IsHostVerifiedLocalAppDataBrowser(int pid, ulong startKey, string? imagePath)
    {
        ProcessTrustSnapshot? trust = _processTrustTable.TryGetProcessTrust(pid, startKey);
        if (trust is not null
            && trust.IsVerifiedLocalAppDataBrowser
            && trust.SignatureValid
            && !trust.IsLolBin
            && !trust.DampingRevoked
            && !trust.IsMixedTrustLineage
            && trust.Anomalies == HostAuthenticodeAnomalies.None)
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(imagePath)
            && _processTrustTable.TryGetActivePreSeededLaunchFile(imagePath, out PreVerifiedLaunchFileSignature? pre)
            && pre is not null
            && pre.VerificationResult.SignatureValid
            && pre.VerificationResult.Anomalies == HostAuthenticodeAnomalies.None
            && !TrustDampingPolicy.IsLolBin(TrustDampingPolicy.NormalizeOriginalFileName(pre.VerificationResult.VersionOriginalFileName))
            && TrustDampingPolicy.IsVerifiedLocalAppDataBrowser(
                imagePath,
                pre.VerificationResult.SignatureValid,
                pre.VerificationResult.VerifiedPublisherOrg,
                pre.VerificationResult.VersionOriginalFileName,
                isLolBin: false))
        {
            return true;
        }

        return false;
    }

    private List<SignatureAnomalyDescriptor>? PreEvaluateGuestBatchTrust(GuestTelemetryBatch batch)
    {
        // 1. Seed process lineage FIRST so pre-Slice-0 HostVerified launch signatures attach immediately.
        if (batch.Processes is { Count: > 0 } processes)
        {
            for (int i = 0; i < processes.Count; i++)
            {
                TelemetryProcessRecord proc = processes[i];
                if (proc.ProcessId <= 0)
                {
                    continue;
                }

                _ = _processTrustTable.RecordProcessLineage(
                    proc.ProcessId,
                    proc.ProcessStartKey,
                    proc.ParentProcessId,
                    proc.ParentProcessStartKey,
                    proc.ImagePath ?? proc.ImageName);
            }
        }

        // 2. Invalidate writable copied-in launch entries whenever the guest mutates those paths.
        if (batch.Files is { Count: > 0 } files)
        {
            for (int i = 0; i < files.Count; i++)
            {
                TelemetryFileEvent f = files[i];
                if (string.Equals(f.Action, "Read", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(f.Action, "Closed", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (!string.IsNullOrWhiteSpace(f.Path))
                {
                    _ = _processTrustTable.InvalidateWritablePath(f.Path, f.Action);
                }

                if (!string.IsNullOrWhiteSpace(f.OldPath))
                {
                    _ = _processTrustTable.InvalidateWritablePath(f.OldPath, f.Action);
                }
            }
        }

        // 3. Verify incoming SVE2 Tag 7 guest image signatures exclusively on the Host.
        if (batch.ProcessImageSignatures is null || batch.ProcessImageSignatures.Count == 0 || _authenticodeVerifier is null)
        {
            return null;
        }

        List<SignatureAnomalyDescriptor>? anomalies = null;
        for (int i = 0; i < batch.ProcessImageSignatures.Count; i++)
        {
            GuestProcessImageSignatureEvent sigEvent = batch.ProcessImageSignatures[i];
            HostAuthenticodeVerificationResult verified = _authenticodeVerifier.VerifyGuestEvent(sigEvent);
            IReadOnlyList<SignatureAnomalyDescriptor> itemAnomalies =
                _processTrustTable.RecordGuestImageSignature(sigEvent, verified);
            if (itemAnomalies.Count > 0)
            {
                anomalies ??= new List<SignatureAnomalyDescriptor>(itemAnomalies.Count);
                for (int j = 0; j < itemAnomalies.Count; j++)
                {
                    anomalies.Add(itemAnomalies[j]);
                }
            }
        }

        return anomalies;
    }

    private double? EvaluatePostMatchTrustDamping(
        OpenMatch match,
        CoreAstaRuleLayer coreLayer,
        TelemetrySignalSeverity severity,
        TelemetryTrustLevel trustLevel,
        ProcessTreeResolution tree,
        JuliusFindingInput juliusFinding)
    {
        if (severity == TelemetrySignalSeverity.Info
            || coreLayer == CoreAstaRuleLayer.Custom
            || trustLevel == TelemetryTrustLevel.HostVerified
            || match.ProcessId <= 0)
        {
            return null;
        }

        string? imagePath = _adapter.TryGetTrackedProcessImagePath(match.ProcessId, tree.ResolvedStartKey);
        bool isUnbacked = match.RuleId.Contains("Unbacked", StringComparison.OrdinalIgnoreCase)
            || match.GroupKey.Contains("Unbacked", StringComparison.OrdinalIgnoreCase);

        _ = _processTrustTable.RecordSuspiciousBehavior(
            match.ProcessId,
            tree.ResolvedStartKey,
            severity,
            juliusFinding.AttckIds,
            juliusFinding.MaliciousAxes,
            match.RuleId,
            match.GroupKey,
            isUnbacked);

        var ctx = new TrustDampingContext(
            ProcessId: match.ProcessId,
            ProcessStartKey: tree.ResolvedStartKey,
            ImagePath: imagePath,
            RuleId: match.RuleId,
            GroupKey: match.GroupKey,
            Layer: coreLayer,
            Severity: severity,
            AttckIds: juliusFinding.AttckIds,
            MaliciousAxes: juliusFinding.MaliciousAxes,
            IsUnbackedMemoryExecution: isUnbacked);

        TrustDampingDecision decision = _processTrustTable.EvaluateDamping(ctx);
        return decision.IsDamped ? decision.WeightMultiplier : null;
    }

    private void AppendSignatureAnomalyFindings(
        List<SignatureAnomalyDescriptor>? anomalies,
        DateTimeOffset batchTimestampUtc,
        Dictionary<string, DetectionFindingDto> updatedFindingsById,
        HashSet<string> dirtyRollupKeys)
    {
        if (anomalies is null || anomalies.Count == 0)
        {
            return;
        }

        for (int i = 0; i < anomalies.Count; i++)
        {
            SignatureAnomalyDescriptor anomaly = anomalies[i];
            ProcessTreeResolution tree = _adapter.ResolveTreeGroup(
                anomaly.ProcessId,
                anomaly.ProcessStartKey,
                EventTrustLevel.GuestReported);

            string findingId = BuildFindingId(
                _bootSeq,
                CoreAstaRuleLayer.Specific,
                anomaly.GroupKey,
                tree.ExecutionTreeGroup);

            bool isCriticalIntegrityTamper = anomaly.Severity >= TelemetrySignalSeverity.Critical;
            string[] attckIds = [anomaly.AttckId];

            DetectionFindingDto dto = MergeFinding(
                findingId,
                CoreAstaRuleLayer.Specific,
                anomaly.RuleId,
                anomaly.GroupKey,
                tree.ExecutionTreeGroup,
                anomaly.Severity,
                TelemetryTrustLevel.HostVerified,
                anomaly.Title,
                anomaly.Detail,
                attckIds,
                batchTimestampUtc,
                tree.LeadActor ?? TrustDampingPolicy.ExtractFileName(anomaly.ImagePath),
                anomaly.ProcessId,
                isStrong: isCriticalIntegrityTamper);
            updatedFindingsById[dto.FindingId] = dto;

            JuliusAxisContribution[] malContributions =
            [
                new(DetectionRadarAxes.Loader, isCriticalIntegrityTamper ? 70 : 45, IsStrong: isCriticalIntegrityTamper, IsPrimary: true),
            ];
            var juliusInput = new JuliusFindingInput(
                RuleId: anomaly.RuleId,
                GroupKey: anomaly.GroupKey,
                ExecutionTreeGroup: tree.ExecutionTreeGroup,
                Layer: CoreAstaRuleLayer.Specific,
                Severity: anomaly.Severity,
                TrustLevel: TelemetryTrustLevel.HostVerified,
                Occurrences: 1,
                IsStrong: isCriticalIntegrityTamper,
                IsIrreversibleCeiling30: false,
                IsIrreversibleCeiling45: isCriticalIntegrityTamper,
                IsCrossProcess: false,
                AttckIds: attckIds,
                MaliciousAxes: [DetectionRadarAxes.Loader],
                Title: anomaly.Title,
                BaseWeight: isCriticalIntegrityTamper ? 42.0 : 28.0,
                MaliciousContributions: malContributions);

            _pendingSliceFindings.Add(juliusInput);
            _sessionJuliusFindings[findingId] = juliusInput with { Occurrences = dto.Occurrences };
            _pendingHasHighSeverityHit = true;
            _pendingSignalHighCriticalCount++;

            if (tree.InstanceKey is not null)
            {
                RecordProcessRollup(tree.InstanceKey, anomaly.Severity, anomaly.GroupKey, dirtyRollupKeys);
            }
        }
    }

    private List<JuliusProcessContextSummary>? BuildJuliusProcessContexts()
    {
        IReadOnlyList<ProcessTrustSnapshot> snapshots = _processTrustTable.GetProcessTrustSnapshots(maxCount: 64);
        if (snapshots.Count == 0)
        {
            return null;
        }

        // Prioritize anomalous, mixed-trust, and verified non-system processes; deduplicate identical
        // context tuples so Julius receives maximum signal within the 4 KiB prompt budget.
        var ordered = new List<ProcessTrustSnapshot>(snapshots);
        ordered.Sort(static (a, b) =>
        {
            int scoreA = ComputeContextPriority(a);
            int scoreB = ComputeContextPriority(b);
            int cmp = scoreB.CompareTo(scoreA);
            return cmp != 0 ? cmp : a.ProcessId.CompareTo(b.ProcessId);
        });

        var result = new List<JuliusProcessContextSummary>(Math.Min(ordered.Count, MaxJuliusProcessContexts));
        var seen = new HashSet<string>(StringComparer.Ordinal);

        for (int i = 0; i < ordered.Count && result.Count < MaxJuliusProcessContexts; i++)
        {
            ProcessTrustSnapshot p = ordered[i];
            if (p.TrustTier == ImageSignatureTrustTier.Unknown
                && p.Anomalies == HostAuthenticodeAnomalies.None
                && !p.IsMixedTrustLineage
                && p.Marker == PeInstallerRuntimeMarker.None)
            {
                continue;
            }

            string dirBucket = ClassifyDirectoryBucket(p.ImagePath);
            string? verifiedOrg = p.SignatureValid ? p.VerifiedPublisherOrg : null;
            string? anomaliesText = FormatAnomaliesCompact(p.Anomalies);
            string trustText = p.TrustTier.ToString();
            string markerText = p.Marker.ToString();

            string dedupKey = string.Concat(
                trustText, "|", verifiedOrg ?? string.Empty, "|", dirBucket, "|", markerText, "|",
                p.IsLolBin ? "1" : "0", "|", p.IsMixedTrustLineage ? "1" : "0", "|", anomaliesText ?? string.Empty);

            if (!seen.Add(dedupKey))
            {
                continue;
            }

            result.Add(new JuliusProcessContextSummary(
                TrustTier: trustText,
                VerifiedPublisherOrg: verifiedOrg,
                DirBucket: dirBucket,
                Marker: markerText,
                IsLolBin: p.IsLolBin,
                IsMixedTrust: p.IsMixedTrustLineage,
                SignatureAnomalies: anomaliesText));
        }

        return result.Count > 0 ? result : null;
    }

    private static int ComputeContextPriority(ProcessTrustSnapshot p)
    {
        int score = 0;
        if (p.Anomalies != HostAuthenticodeAnomalies.None)
        {
            score += 100;
        }

        if (p.IsMixedTrustLineage)
        {
            score += 80;
        }

        if (p.TrustTier is ImageSignatureTrustTier.Tampered or ImageSignatureTrustTier.Revoked or ImageSignatureTrustTier.UntrustedRoot)
        {
            score += 60;
        }
        else if (p.TrustTier == ImageSignatureTrustTier.Unsigned)
        {
            score += 35;
        }
        else if (p.SignatureValid)
        {
            score += 20;
        }

        if (p.IsLolBin)
        {
            score += 15;
        }

        if (p.Marker != PeInstallerRuntimeMarker.None)
        {
            score += 10;
        }

        return score;
    }

    private static string ClassifyDirectoryBucket(string? imagePath)
    {
        if (string.IsNullOrWhiteSpace(imagePath))
        {
            return "<OTHER>";
        }

        string norm = imagePath.Trim().Replace('/', '\\');
        if (norm.StartsWith(@"C:\Windows\System32\", StringComparison.OrdinalIgnoreCase)
            || norm.StartsWith(@"C:\Windows\SysWOW64\", StringComparison.OrdinalIgnoreCase)
            || norm.StartsWith(@"C:\Windows\", StringComparison.OrdinalIgnoreCase))
        {
            return "<SYS32>";
        }

        if (norm.StartsWith(@"C:\Program Files\", StringComparison.OrdinalIgnoreCase)
            || norm.StartsWith(@"C:\Program Files (x86)\", StringComparison.OrdinalIgnoreCase))
        {
            return "<PROG_FILES>";
        }

        if (norm.Contains(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase)
            || norm.StartsWith(@"C:\Windows\Temp\", StringComparison.OrdinalIgnoreCase))
        {
            return "<USER_TEMP>";
        }

        if (norm.Contains(@"\AppData\", StringComparison.OrdinalIgnoreCase))
        {
            return "<USER_APPDATA>";
        }

        if (norm.Contains(@"\Desktop\", StringComparison.OrdinalIgnoreCase)
            || norm.Contains(@"\Documents\", StringComparison.OrdinalIgnoreCase)
            || norm.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase)
            || norm.Contains(@"\Pictures\", StringComparison.OrdinalIgnoreCase))
        {
            return "<USER_DOCS>";
        }

        if (norm.StartsWith(@"C:\Shared\", StringComparison.OrdinalIgnoreCase)
            || norm.StartsWith(@"\\tsclient\", StringComparison.OrdinalIgnoreCase))
        {
            return "<SHARED>";
        }

        return "<OTHER>";
    }

    private static string? FormatAnomaliesCompact(HostAuthenticodeAnomalies anomalies) =>
        anomalies == HostAuthenticodeAnomalies.None
            ? null
            : anomalies.ToString().Replace(" ", string.Empty, StringComparison.Ordinal);

    private static string? TruncateSingleLineCommandLine(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return null;
        }

        string trimmed = commandLine.Trim().Replace('\r', ' ').Replace('\n', ' ');
        return trimmed.Length <= MaxNeroCommandLineSnippetChars
            ? trimmed
            : trimmed[..MaxNeroCommandLineSnippetChars];
    }

    private NeroProcessHighlight EnrichProcessHighlightWithTrust(
        TelemetryProcessRecord p,
        int signalCount)
    {
        ProcessTrustSnapshot? trust = p.ProcessId > 0
            ? _processTrustTable.TryGetProcessTrust(p.ProcessId, p.ProcessStartKey)
            : null;

        string? sigStatus = trust is not null && trust.TrustTier != ImageSignatureTrustTier.Unknown
            ? trust.TrustTier.ToString()
            : null;
        string? verifiedPublisher = trust is { SignatureValid: true }
            ? trust.VerifiedPublisherOrg
            : null;
        string? marker = trust is not null && trust.Marker != PeInstallerRuntimeMarker.None
            ? trust.Marker.ToString()
            : null;
        string? anomalies = trust is not null
            ? FormatAnomaliesCompact(trust.Anomalies)
            : null;

        return new NeroProcessHighlight(
            ProcessId: p.ProcessId,
            ImageStem: p.ImageName,
            Depth: p.IsTrackedRoot ? 0 : 1,
            IsAlive: p.IsAlive,
            ExitCode: p.ExitCode,
            SignalCount: signalCount,
            SignatureStatus: sigStatus,
            VerifiedPublisher: verifiedPublisher,
            InstallerMarker: marker,
            SignatureAnomalies: anomalies,
            ImagePath: p.ImagePath,
            CommandLineSnippet: TruncateSingleLineCommandLine(p.CommandLine));
    }

    private NeroArtifactHighlight EnrichArtifactHighlightWithSignature(TelemetryFileEvent f)
    {
        string? key = !string.IsNullOrWhiteSpace(f.Path) ? f.Path.Trim() : null;
        double? shannonEntropy = key is not null
            && _offlineFileEntropiesByPath.TryGetValue(key, out double cachedEntropy)
            ? cachedEntropy
            : null;

        string? sigStatus = null;
        string? verifiedPublisher = null;
        if (key is not null && _offlineFileSignaturesByPath.TryGetValue(key, out OfflineDiskSignatureSnapshot? sig))
        {
            sigStatus = sig.SignatureStatus;
            verifiedPublisher = sig.SignatureValid ? sig.Signer : null;
        }

        return new NeroArtifactHighlight(
            FileNameStem: Path.GetFileName(f.Path),
            InitialAction: f.Action,
            SizeBytes: f.SizeBytes,
            Sha256Prefix: f.Sha256 is { Length: >= 12 } ? f.Sha256[..12] : f.Sha256,
            ShannonEntropy: shannonEntropy,
            IsFromDiskScan: f.Source == TelemetrySource.DiskDiff,
            SignatureStatus: sigStatus,
            VerifiedPublisher: verifiedPublisher);
    }
}
