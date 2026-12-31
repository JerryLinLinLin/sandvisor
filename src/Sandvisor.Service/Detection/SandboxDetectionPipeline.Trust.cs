using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Core.StaticAnalysis;
using Sandvisor.Matcher.OpenRules;
using Sandvisor.Service.Orchestration;
using CoreAstaRuleLayer = Sandvisor.Core.Detection.AstaRuleLayer;

namespace Sandvisor.Service.Detection;

internal sealed partial class SandboxDetectionPipeline
{
    private const int MaxJuliusProcessContexts = 8;

    private readonly ProcessTrustTable _processTrustTable;
    private readonly HostAuthenticodeVerifier? _authenticodeVerifier;
    private readonly Dictionary<string, OfflineDiskSignatureSnapshot> _offlineFileSignaturesByPath =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _persistedStaticProfileHashes =
        new(StringComparer.Ordinal);

    internal ProcessTrustTable ProcessTrustTable => _processTrustTable;

    public void RecordStaticCapabilityProfile(StaticCapabilityProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        _processTrustTable.RecordStaticCapabilityProfile(profile);
    }

    public IReadOnlyList<NeroStaticProfileHighlight> GetStaticProfileHighlights()
    {
        IReadOnlyList<StaticCapabilityProfile> profiles = _processTrustTable.GetStaticCapabilityProfiles(maxCount: 16);
        if (profiles.Count == 0)
        {
            return [];
        }

        var highlights = new List<NeroStaticProfileHighlight>(profiles.Count);
        for (int i = 0; i < profiles.Count; i++)
        {
            StaticCapabilityProfile profile = profiles[i];
            IReadOnlyList<string> capTags = StaticCapabilityProfile.FormatCompactCapabilityTags(
                profile.CapabilityBits,
                profile.StructuralFlags,
                maxTags: 8);
            List<string> structFlags = FormatStructuralFlagNames(profile.StructuralFlags);

            highlights.Add(new NeroStaticProfileHighlight(
                FileStem: ExtractSafeFileStem(profile.GuestPathOrArtifactRef),
                SourceKind: profile.SourceKind.ToString(),
                FormatKind: profile.FormatKind.ToString(),
                MaxEntropy: profile.MaxCodeOrContentEntropy,
                PackerOrRuntimeTag: profile.PackerOrRuntimeTag,
                ImphashMd5: profile.ImphashMd5,
                StructuralFlags: structFlags,
                Capabilities: capTags,
                AttckIds: profile.AttckIds));
        }

        return highlights;
    }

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

                // Prefer unspoofable ETW CreatorProcessId over spoofed ParentProcessId when building
                // lineage for MixedTrustLineage ancestor damping revocation.
                int effectiveParentPid = proc.CreatorProcessId > 4 && proc.CreatorProcessId != proc.ParentProcessId
                    ? proc.CreatorProcessId
                    : proc.ParentProcessId;
                bool hasOtherCreator = effectiveParentPid != proc.ParentProcessId;
                ulong effectiveParentStartKey = hasOtherCreator ? 0ul : proc.ParentProcessStartKey;
                _ = _processTrustTable.RecordProcessLineage(
                    proc.ProcessId,
                    proc.ProcessStartKey,
                    effectiveParentPid,
                    effectiveParentStartKey,
                    proc.ImagePath ?? proc.ImageName,
                    declaredParentProcessId: hasOtherCreator ? proc.ParentProcessId : 0,
                    declaredParentProcessStartKey: hasOtherCreator ? proc.ParentProcessStartKey : 0ul,
                    isStartPending: proc.IsStartPending);
            }
        }

        // 2. Invalidate writable copied-in launch entries whenever the guest mutates those paths.
        if (HasLostFileWriteEvents(batch))
        {
            _processTrustTable.RecordFileWriteEventLoss();
        }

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
                    _ = _processTrustTable.InvalidateWritablePath(f.Path, f.Action, f.ProcessId, f.ProcessStartKey);
                }

                if (!string.IsNullOrWhiteSpace(f.OldPath))
                {
                    _ = _processTrustTable.InvalidateWritablePath(f.OldPath, f.Action, f.ProcessId, f.ProcessStartKey);
                }
            }
        }

        // 2b. Process kernel ETW ModuleLoad SignatureLevel == 1 (unsigned) sideload-prone modules and
        //     unchecked (level 0) modules in Windows folders without overwriting main EXE trust entries.
        if (batch.StructuredEtwEvents is { Count: > 0 } structuredEtw)
        {
            for (int i = 0; i < structuredEtw.Count; i++)
            {
                TelemetryStructuredEtwEvent etw = structuredEtw[i];
                if (etw.Kind == TelemetryStructuredEtwKind.ModuleLoad
                    && etw.SignatureLevel <= 1
                    && etw.ProcessId > 4
                    && !string.IsNullOrWhiteSpace(etw.Target))
                {
                    _ = _processTrustTable.RecordLoadedModuleSignal(
                        etw.ProcessId,
                        etw.ProcessStartKey,
                        etw.Target,
                        etw.SignatureLevel);
                }
            }
        }

        // 3. Ingest SVE2 Tag 12 lightweight static hints AND verify incoming Tag 7/12 guest image
        //    signatures exclusively on the Host.
        if (batch.ProcessImageSignatures is null || batch.ProcessImageSignatures.Count == 0)
        {
            return null;
        }

        List<SignatureAnomalyDescriptor>? anomalies = null;
        for (int i = 0; i < batch.ProcessImageSignatures.Count; i++)
        {
            GuestProcessImageSignatureEvent sigEvent = batch.ProcessImageSignatures[i];

            if (sigEvent.StaticCapabilityBits != StaticCapabilityBits.None
                || sigEvent.StaticStructuralAnomalies != StaticStructuralAnomalies.None
                || sigEvent.Marker != PeInstallerRuntimeMarker.None
                || sigEvent.ArchitectureCode != 0
                || sigEvent.MaxEntropyCenti != 0
                || sigEvent.ImportCount != 0)
            {
                StaticCapabilityProfile tag12Profile = StaticIntentAnalyzer.FromGuestTag12Hint(sigEvent);
                _processTrustTable.RecordStaticCapabilityProfile(tag12Profile);
            }

            if (_authenticodeVerifier is null)
            {
                continue;
            }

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

    /// <summary>
    /// File mutation events travel in the guest's bulk ETW session, whose loss counters are cumulative.
    /// </summary>
    private static bool HasLostFileWriteEvents(GuestTelemetryBatch batch)
    {
        if (batch.CategoryDropDelta is { FileMutationDropped: > 0 })
        {
            return true;
        }

        if (batch.HealthMetrics is not { Count: > 0 } health)
        {
            return false;
        }

        for (int i = 0; i < health.Count; i++)
        {
            TelemetryHealthMetric metric = health[i];
            if ((metric.EventsLost > 0 || metric.RealTimeBuffersLost > 0 || metric.RingDropped > 0)
                && metric.SessionName?.TrimEnd().EndsWith("_Bulk", StringComparison.OrdinalIgnoreCase) == true)
            {
                return true;
            }
        }

        return false;
    }

    private JuliusFindingInput EnrichJuliusFindingWithTrustAndStaticIntent(
        OpenMatch match,
        CoreAstaRuleLayer coreLayer,
        TelemetrySignalSeverity severity,
        TelemetryTrustLevel trustLevel,
        ProcessTreeResolution tree,
        JuliusFindingInput juliusFinding)
    {
        ProcessTrustSnapshot? trust = match.ProcessId > 0
            ? _processTrustTable.TryGetProcessTrust(match.ProcessId, tree.ResolvedStartKey)
            : null;

        double? dampingMultiplier = EvaluatePostMatchTrustDamping(
            match,
            coreLayer,
            severity,
            trustLevel,
            tree,
            juliusFinding);

        // Re-fetch trust snapshot after RecordSuspiciousBehavior in case MixedTrustLineage just activated.
        if (match.ProcessId > 0)
        {
            trust = _processTrustTable.TryGetProcessTrust(match.ProcessId, tree.ResolvedStartKey);
        }

        double? staticLift = ComputeStaticCorroborationLift(trust, juliusFinding);

        bool isBrowserActor = IsBrowserActorProcess(tree.LeadActor, trust);
        bool isMixedTrustActor = trust?.IsMixedTrustLineage ?? false;
        bool isSignedCleanActor = IsSignedCleanActor(trust);
        bool isUntrustedOrLolBinActor = trust?.IsUntrustedActor ?? TrustDampingPolicy.IsLolBin(tree.LeadActor);

        return juliusFinding with
        {
            TrustDampingMultiplier = dampingMultiplier,
            StaticCorroborationLift = staticLift,
            IsRedline = IsRedlineRule(coreLayer, match.RuleId),
            IsSignedCleanActor = isSignedCleanActor,
            IsBrowserActor = isBrowserActor,
            IsMixedTrustActor = isMixedTrustActor,
            IsUntrustedOrLolBinActor = isUntrustedOrLolBinActor,
        };
    }

    private static bool IsSignedCleanActor(ProcessTrustSnapshot? trust) =>
        trust is
        {
            SignatureValid: true,
            IsUntrustedActor: false,
            IsMixedTrustLineage: false,
            DampingRevoked: false,
            ChainTrust: not ProcessChainTrust.UntrustedAncestor,
            HasOwnInstallerPlugin: false,
            IsInjectedByOther: false,
            TrustTier: ImageSignatureTrustTier.MicrosoftOs
                or ImageSignatureTrustTier.MicrosoftApp
                or ImageSignatureTrustTier.TrustedVendor,
        };

    private static bool IsRedlineRule(CoreAstaRuleLayer layer, string ruleId) =>
        layer != CoreAstaRuleLayer.Custom
        && (ruleId.Contains("Unbacked", StringComparison.OrdinalIgnoreCase)
            || (RuleCatalogMetadata.TryGet(ruleId, out RuleCatalogEntry? entry) && entry is { IsRedline: true }));

    private static double? ComputeStaticCorroborationLift(
        ProcessTrustSnapshot? trust,
        JuliusFindingInput finding)
    {
        if (finding.Severity == TelemetrySignalSeverity.Info
            || finding.Layer == CoreAstaRuleLayer.Custom
            || trust is null)
        {
            return null;
        }

        // Clean Microsoft OS/App binaries (e.g. Chromium sandbox brokers in msedge.exe) legitimately
        // import token/thread APIs; never amplify generic findings solely from their static IAT.
        if (trust.SignatureValid
            && !trust.IsLolBin
            && !trust.IsMixedTrustLineage
            && trust.Anomalies == HostAuthenticodeAnomalies.None
            && trust.TrustTier is ImageSignatureTrustTier.MicrosoftOs or ImageSignatureTrustTier.MicrosoftApp)
        {
            return null;
        }

        StaticCapabilityProfile? profile = trust.StaticProfile;
        StaticCapabilityBits bits = trust.StaticCapabilityBits | (profile?.CapabilityBits ?? StaticCapabilityBits.None);
        StaticStructuralAnomalies flags = trust.StaticStructuralFlags | (profile?.StructuralFlags ?? StaticStructuralAnomalies.None);

        bool hasHighSpecificity = (profile?.HasHighSpecificityMaliciousPrimitive ?? false)
            || (flags & (StaticStructuralAnomalies.Tier2PebAccess
                | StaticStructuralAnomalies.Tier2DirectSyscall
                | StaticStructuralAnomalies.Tier2ApiHashLoop
                | StaticStructuralAnomalies.Tier2NzxorLoop
                | StaticStructuralAnomalies.Tier2StackStrings
                | StaticStructuralAnomalies.ScriptAmsiOrEtwBypass)) != 0
            || (flags & (StaticStructuralAnomalies.LnkIconMasquerade | StaticStructuralAnomalies.LnkHiddenWindow))
                == (StaticStructuralAnomalies.LnkIconMasquerade | StaticStructuralAnomalies.LnkHiddenWindow)
            || (bits & (StaticCapabilityBits.ShadowCopyInhibit
                | StaticCapabilityBits.ScriptAmsiOrEtwBypass)) != 0;

        if (!hasHighSpecificity)
        {
            return null;
        }

        // 1. Direct ATT&CK technique match between static profile and dynamic finding.
        if (profile is { AttckIds.Count: > 0 } && finding.AttckIds is { Count: > 0 })
        {
            bool rootMatch = false;
            for (int i = 0; i < profile.AttckIds.Count; i++)
            {
                string staticId = profile.AttckIds[i];
                if (string.IsNullOrWhiteSpace(staticId))
                {
                    continue;
                }

                string staticRoot = ExtractAttckRoot(staticId);
                for (int j = 0; j < finding.AttckIds.Count; j++)
                {
                    string dynId = finding.AttckIds[j];
                    if (string.IsNullOrWhiteSpace(dynId))
                    {
                        continue;
                    }

                    if (string.Equals(staticId, dynId, StringComparison.OrdinalIgnoreCase))
                    {
                        return 1.20;
                    }

                    if (string.Equals(staticRoot, ExtractAttckRoot(dynId), StringComparison.OrdinalIgnoreCase))
                    {
                        rootMatch = true;
                    }
                }
            }

            if (rootMatch)
            {
                return 1.18;
            }
        }

        // 2. Sub-family / primitive corroboration match (only when static high-specificity primitive
        //    directly corresponds to the dynamic finding's malicious family or tactic).
        bool hasLoader = ContainsAxis(finding.MaliciousAxes, DetectionRadarAxes.Loader);
        bool hasStealer = ContainsAxis(finding.MaliciousAxes, DetectionRadarAxes.Stealer);
        bool hasRansomware = ContainsAxis(finding.MaliciousAxes, DetectionRadarAxes.Ransomware);
        string tactic = finding.PrimaryTactic ?? string.Empty;

        const StaticStructuralAnomalies Tier2ShellcodeFlags =
            StaticStructuralAnomalies.Tier2DirectSyscall
            | StaticStructuralAnomalies.Tier2PebAccess
            | StaticStructuralAnomalies.Tier2ApiHashLoop
            | StaticStructuralAnomalies.Tier2NzxorLoop
            | StaticStructuralAnomalies.Tier2StackStrings;

        if ((flags & Tier2ShellcodeFlags) != 0
            && (hasLoader
                || string.Equals(tactic, "Defense Evasion", StringComparison.OrdinalIgnoreCase)
                || string.Equals(tactic, "Execution", StringComparison.OrdinalIgnoreCase)))
        {
            return 1.20;
        }

        if ((bits & StaticCapabilityBits.LsassAccess) != 0
            && (hasStealer || string.Equals(tactic, "Credential Access", StringComparison.OrdinalIgnoreCase)))
        {
            return 1.20;
        }

        if ((bits & StaticCapabilityBits.ShadowCopyInhibit) != 0
            && (hasRansomware || string.Equals(tactic, "Impact", StringComparison.OrdinalIgnoreCase)))
        {
            return 1.20;
        }

        if (((bits & StaticCapabilityBits.ScriptAmsiOrEtwBypass) != 0
                || (flags & StaticStructuralAnomalies.ScriptAmsiOrEtwBypass) != 0)
            && string.Equals(tactic, "Defense Evasion", StringComparison.OrdinalIgnoreCase))
        {
            return 1.18;
        }

        if ((bits & StaticCapabilityBits.ProcessInjection) != 0
            && (hasLoader || string.Equals(tactic, "Defense Evasion", StringComparison.OrdinalIgnoreCase)))
        {
            return 1.15;
        }

        if ((bits & StaticCapabilityBits.AntiDebugOrAntiVm) != 0
            && string.Equals(tactic, "Defense Evasion", StringComparison.OrdinalIgnoreCase))
        {
            return 1.15;
        }

        if ((flags & (StaticStructuralAnomalies.LnkIconMasquerade | StaticStructuralAnomalies.LnkHiddenWindow))
                == (StaticStructuralAnomalies.LnkIconMasquerade | StaticStructuralAnomalies.LnkHiddenWindow)
            && (hasLoader
                || string.Equals(tactic, "Execution", StringComparison.OrdinalIgnoreCase)
                || string.Equals(tactic, "Initial Access", StringComparison.OrdinalIgnoreCase)))
        {
            return 1.15;
        }

        return null;
    }

    private static string ExtractAttckRoot(string techniqueId)
    {
        string trimmed = techniqueId.Trim();
        int dot = trimmed.IndexOf('.');
        return dot > 0 ? trimmed[..dot] : trimmed;
    }

    private static bool ContainsAxis(IReadOnlyList<string>? axes, string targetAxis)
    {
        if (axes is null || axes.Count == 0)
        {
            return false;
        }

        for (int i = 0; i < axes.Count; i++)
        {
            if (string.Equals(axes[i], targetAxis, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private bool IsProcessConfirmedUntrustedOrMixedTrust(int pid, ulong startKey)
    {
        if (pid <= 0)
        {
            return false;
        }

        ProcessTrustSnapshot? trust = _processTrustTable.TryGetProcessTrust(pid, startKey);
        if (trust is null)
        {
            return false;
        }

        if (trust.IsMixedTrustLineage
            || trust.DampingRevoked
            || trust.IsInjectedByOther
            || trust.Anomalies != HostAuthenticodeAnomalies.None)
        {
            return true;
        }

        // Callers use this to decide who may be excused by name and folder alone. A file that nothing vouches for
        // may not, even though it lies in a Windows folder and no write to it was seen.
        return trust.IsSystemPathUnverified
            || (!trust.SignatureValid && trust.TrustTier != ImageSignatureTrustTier.Unknown);
    }

    private static bool IsBrowserActorProcess(string? imageName, ProcessTrustSnapshot? trust)
    {
        if (trust is null)
        {
            return false;
        }

        if (!trust.SignatureValid
            || trust.IsLolBin
            || trust.DampingRevoked
            || trust.IsMixedTrustLineage
            || trust.Anomalies != HostAuthenticodeAnomalies.None)
        {
            return false;
        }

        if (trust.IsVerifiedLocalAppDataBrowser)
        {
            return true;
        }

        string candidate = !string.IsNullOrWhiteSpace(imageName)
            ? TrustDampingPolicy.ExtractFileName(imageName)
            : TrustDampingPolicy.ExtractFileName(trust.ImageName ?? trust.ImagePath);
        if (candidate.Length == 0 || !s_browserProcessNames.Contains(candidate))
        {
            return false;
        }

        // Require canonical Program Files browser install path (never treat unsigned or user-temp
        // masquerades like %TEMP%\chrome.exe as trusted browser clusters).
        string normalizedPath = TrustDampingPolicy.NormalizePath(trust.ImagePath);
        return normalizedPath.StartsWith(@"C:\PROGRAM FILES\", StringComparison.Ordinal)
            || normalizedPath.StartsWith(@"C:\PROGRAM FILES (X86)\", StringComparison.Ordinal);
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
                MaliciousContributions: malContributions,
                PrimaryTactic: "Defense Evasion",
                RuleRole: "Observation",
                IsRedline: true,
                IsUntrustedOrLolBinActor: true,
                PackId: BuiltInRulePackRegistry.HostIntegrityPackId);

            _pendingSliceFindings.Add(juliusInput);
            TrackSessionFinding(findingId, juliusInput, dto.Occurrences, anomaly.ProcessId, anomaly.ProcessStartKey);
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

        // Prioritize the processes behind the strongest hits, then anomalous, mixed-trust, and verified
        // non-system processes; deduplicate identical context tuples so Julius receives maximum signal
        // within the 4 KiB prompt budget.
        var ordered = new List<ProcessTrustSnapshot>(snapshots);
        ordered.Sort(static (a, b) =>
        {
            int scoreA = ComputeContextPriority(a);
            int scoreB = ComputeContextPriority(b);
            int cmp = scoreB.CompareTo(scoreA);
            return cmp != 0 ? cmp : a.ProcessId.CompareTo(b.ProcessId);
        });
        List<ProcessTrustSnapshot> causes = GetFindingActorSnapshots(MaxJuliusProcessContexts);
        ordered.InsertRange(0, causes);

        var result = new List<JuliusProcessContextSummary>(Math.Min(ordered.Count, MaxJuliusProcessContexts));
        var seen = new HashSet<string>(StringComparer.Ordinal);

        for (int i = 0; i < ordered.Count && result.Count < MaxJuliusProcessContexts; i++)
        {
            ProcessTrustSnapshot p = ordered[i];
            bool hasStaticCaps = p.StaticCapabilityBits != StaticCapabilityBits.None
                || p.StaticStructuralFlags != StaticStructuralAnomalies.None;
            if (p.TrustTier == ImageSignatureTrustTier.Unknown
                && !p.IsSystemPathUnverified
                && p.Anomalies == HostAuthenticodeAnomalies.None
                && !p.IsMixedTrustLineage
                && p.Marker == PeInstallerRuntimeMarker.None
                && !hasStaticCaps)
            {
                continue;
            }

            ProcessTreeResolution tree = _adapter.ResolveTreeGroup(
                p.ProcessId,
                p.ProcessStartKey,
                EventTrustLevel.GuestReported);
            string dirBucket = ClassifyDirectoryBucket(p.ImagePath);
            string? verifiedOrg = p.SignatureValid ? p.VerifiedPublisherOrg : null;
            string? anomaliesText = FormatAnomaliesCompact(p.Anomalies);
            string trustText = p.TrustTier.ToString();
            string markerText = p.Marker.ToString();
            IReadOnlyList<string> staticCaps = StaticCapabilityProfile.FormatCompactCapabilityTags(
                p.StaticCapabilityBits,
                p.StaticStructuralFlags,
                maxTags: 6);
            string staticCapsKey = staticCaps.Count > 0 ? string.Join(',', staticCaps) : string.Empty;

            string dedupKey = string.Concat(
                tree.ExecutionTreeGroup, "|", trustText, p.IsSystemPathUnverified ? "*|" : "|", verifiedOrg ?? string.Empty, "|", dirBucket, "|", markerText, "|",
                p.IsLolBin ? "1" : "0", "|", p.IsMixedTrustLineage ? "1" : "0", "|", anomaliesText ?? string.Empty, "|", staticCapsKey, "|",
                p.HasOwnInstallerPlugin ? "1" : "0", "|", p.ChainTrust.ToString());

            // Every process behind a hit keeps its own line, since the rule lines refer to it by process ID.
            if (!seen.Add(dedupKey) && i >= causes.Count)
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
                SignatureAnomalies: anomaliesText,
                ProcessId: p.ProcessId,
                ClusterId: tree.ExecutionTreeGroup,
                StaticCapabilities: staticCaps.Count > 0 ? staticCaps : null,
                IsSystemFileUnverified: p.IsSystemPathUnverified,
                IsSignedCleanActor: IsSignedCleanActor(p),
                HasOwnInstallerPlugin: p.HasOwnInstallerPlugin,
                ChainTrust: MapChainTrust(p.ChainTrust)));
        }

        return result.Count > 0 ? result : null;
    }

    private List<StaticProfileDbRecord>? BuildDirtyStaticProfiles(DateTimeOffset updatedUtc)
    {
        DateTimeOffset ts = updatedUtc == default ? DateTimeOffset.UtcNow : updatedUtc.ToUniversalTime();
        List<StaticProfileDbRecord>? dirty = null;

        void TryEmit(StaticProfileDbRecord record)
        {
            int fingerprint = ComputeStaticProfileFingerprint(record);
            if (_persistedStaticProfileHashes.TryGetValue(record.ProfileKey, out int existingHash)
                && existingHash == fingerprint)
            {
                return;
            }

            _persistedStaticProfileHashes[record.ProfileKey] = fingerprint;
            dirty ??= [];
            dirty.Add(record);
        }

        // 1. Tracked processes with trust or static analyzer metadata.
        IReadOnlyList<ProcessTrustSnapshot> procSnapshots = _processTrustTable.GetProcessTrustSnapshots(maxCount: 256);
        for (int i = 0; i < procSnapshots.Count; i++)
        {
            ProcessTrustSnapshot p = procSnapshots[i];
            bool hasStatic = p.StaticProfile is not null
                || p.StaticCapabilityBits != StaticCapabilityBits.None
                || p.StaticStructuralFlags != StaticStructuralAnomalies.None
                || p.Marker != PeInstallerRuntimeMarker.None;
            bool hasTrust = p.TrustTier != ImageSignatureTrustTier.Unknown
                || p.Anomalies != HostAuthenticodeAnomalies.None
                || p.IsMixedTrustLineage
                || p.IsLolBin;
            if (!hasStatic && !hasTrust)
            {
                continue;
            }

            ProcessTreeResolution tree = _adapter.ResolveTreeGroup(p.ProcessId, p.ProcessStartKey, EventTrustLevel.GuestReported);
            string? instKey = tree.InstanceKey;
            if (string.IsNullOrEmpty(instKey))
            {
                if (p.ProcessStartKey != 0UL)
                {
                    instKey = string.Create(System.Globalization.CultureInfo.InvariantCulture, $"b:{_bootSeq}:k:{p.ProcessStartKey}");
                }
                else
                {
                    continue;
                }
            }

            StaticCapabilityProfile? sp = p.StaticProfile;
            StaticProfileSourcePriority priority = ResolveProcessSourcePriority(p, sp);
            string normPath = TrustDampingPolicy.NormalizePath(p.ImagePath);
            IReadOnlyList<TelemetryStaticCapabilityDto>? caps = ConvertStaticCapabilities(sp);

            TryEmit(new StaticProfileDbRecord(
                ProfileKey: "proc:" + instKey,
                SubjectKind: StaticProfileSubjectKind.Process,
                SourceKind: priority,
                ProcessStartKey: p.ProcessStartKey,
                NormalizedPath: normPath.Length > 0 ? normPath : null,
                SignatureTrustTier: p.TrustTier,
                SignatureValid: p.SignatureValid,
                VerifiedPublisherOrg: p.SignatureValid ? p.VerifiedPublisherOrg : null,
                SignatureAnomalies: p.Anomalies,
                IsLolBin: p.IsLolBin,
                IsMixedTrustLineage: p.IsMixedTrustLineage,
                InstallerMarker: p.Marker,
                FormatKind: sp is not null ? (int)sp.FormatKind : 0,
                Architecture: sp?.Architecture,
                FileSizeBytes: sp?.FileSizeBytes ?? 0L,
                MaxEntropy: sp?.MaxCodeOrContentEntropy ?? 0.0,
                OverlaySizeBytes: sp?.OverlaySizeBytes ?? 0L,
                OverlayEntropy: sp?.OverlayEntropy,
                ImportCount: sp?.ImportCount ?? 0,
                ExportCount: sp?.ExportCount ?? 0,
                ImphashMd5: sp?.ImphashMd5,
                PackerOrRuntimeTag: sp?.PackerOrRuntimeTag,
                StructuralFlags: (uint)(p.StaticStructuralFlags | (sp?.StructuralFlags ?? StaticStructuralAnomalies.None)),
                CapabilityBits: (ulong)(p.StaticCapabilityBits | (sp?.CapabilityBits ?? StaticCapabilityBits.None)),
                Capabilities: caps,
                AttckIds: sp is { AttckIds.Count: > 0 } ? sp.AttckIds : null,
                Sha256: sp?.Sha256Hex,
                UpdatedUtc: ts));
        }

        // Merge Sections 2, 3, and 4 by artifact ProfileKey so each "art:" key is emitted at most once
        // per batch with combined signature + static capability fields (avoiding hash ping-pong and
        // needless _processRevision churn).
        var mergedArtifacts = new Dictionary<string, StaticProfileDbRecord>(StringComparer.OrdinalIgnoreCase);

        static StaticProfileDbRecord MergeArtifactProfiles(StaticProfileDbRecord existing, StaticProfileDbRecord incoming)
        {
            bool incomingSignificantAnomaly = (incoming.SignatureAnomalies & HostAuthenticodeAnomalyMasks.SecuritySignificantMask) != HostAuthenticodeAnomalies.None;
            bool existingSignificantAnomaly = (existing.SignatureAnomalies & HostAuthenticodeAnomalyMasks.SecuritySignificantMask) != HostAuthenticodeAnomalies.None;
            bool preferIncomingSig = incomingSignificantAnomaly
                || (!existingSignificantAnomaly
                    && incoming.SignatureTrustTier != ImageSignatureTrustTier.Unknown
                    && (existing.SignatureTrustTier == ImageSignatureTrustTier.Unknown || incoming.SourceKind >= existing.SourceKind));
            bool preferIncomingMetrics = incoming.FormatKind != 0
                && (existing.FormatKind == 0 || incoming.SourceKind >= existing.SourceKind);

            return existing with
            {
                SourceKind = incoming.SourceKind > existing.SourceKind ? incoming.SourceKind : existing.SourceKind,
                SignatureTrustTier = preferIncomingSig ? incoming.SignatureTrustTier : existing.SignatureTrustTier,
                SignatureValid = preferIncomingSig ? incoming.SignatureValid : existing.SignatureValid,
                VerifiedPublisherOrg = preferIncomingSig ? incoming.VerifiedPublisherOrg : existing.VerifiedPublisherOrg,
                SignatureAnomalies = existing.SignatureAnomalies | incoming.SignatureAnomalies,
                IsLolBin = existing.IsLolBin || incoming.IsLolBin,
                IsMixedTrustLineage = existing.IsMixedTrustLineage || incoming.IsMixedTrustLineage,
                InstallerMarker = existing.InstallerMarker != PeInstallerRuntimeMarker.None ? existing.InstallerMarker : incoming.InstallerMarker,
                FormatKind = preferIncomingMetrics ? incoming.FormatKind : existing.FormatKind,
                Architecture = preferIncomingMetrics ? (incoming.Architecture ?? existing.Architecture) : (existing.Architecture ?? incoming.Architecture),
                FileSizeBytes = preferIncomingMetrics ? (incoming.FileSizeBytes > 0 ? incoming.FileSizeBytes : existing.FileSizeBytes) : (existing.FileSizeBytes > 0 ? existing.FileSizeBytes : incoming.FileSizeBytes),
                MaxEntropy = preferIncomingMetrics ? (incoming.MaxEntropy > 0 ? incoming.MaxEntropy : existing.MaxEntropy) : (existing.MaxEntropy > 0 ? existing.MaxEntropy : incoming.MaxEntropy),
                OverlaySizeBytes = preferIncomingMetrics ? (incoming.OverlaySizeBytes > 0 ? incoming.OverlaySizeBytes : existing.OverlaySizeBytes) : (existing.OverlaySizeBytes > 0 ? existing.OverlaySizeBytes : incoming.OverlaySizeBytes),
                OverlayEntropy = preferIncomingMetrics ? (incoming.OverlayEntropy ?? existing.OverlayEntropy) : (existing.OverlayEntropy ?? incoming.OverlayEntropy),
                ImportCount = preferIncomingMetrics ? (incoming.ImportCount > 0 ? incoming.ImportCount : existing.ImportCount) : (existing.ImportCount > 0 ? existing.ImportCount : incoming.ImportCount),
                ExportCount = preferIncomingMetrics ? (incoming.ExportCount > 0 ? incoming.ExportCount : existing.ExportCount) : (existing.ExportCount > 0 ? existing.ExportCount : incoming.ExportCount),
                ImphashMd5 = preferIncomingMetrics ? (incoming.ImphashMd5 ?? existing.ImphashMd5) : (existing.ImphashMd5 ?? incoming.ImphashMd5),
                PackerOrRuntimeTag = preferIncomingMetrics ? (incoming.PackerOrRuntimeTag ?? existing.PackerOrRuntimeTag) : (existing.PackerOrRuntimeTag ?? incoming.PackerOrRuntimeTag),
                StructuralFlags = existing.StructuralFlags | incoming.StructuralFlags,
                CapabilityBits = existing.CapabilityBits | incoming.CapabilityBits,
                Capabilities = preferIncomingMetrics ? (incoming.Capabilities ?? existing.Capabilities) : (existing.Capabilities ?? incoming.Capabilities),
                AttckIds = preferIncomingMetrics ? (incoming.AttckIds ?? existing.AttckIds) : (existing.AttckIds ?? incoming.AttckIds),
                Sha256 = preferIncomingMetrics ? (incoming.Sha256 ?? existing.Sha256) : (existing.Sha256 ?? incoming.Sha256),
            };
        }

        void AddOrMergeArtifact(StaticProfileDbRecord rec)
        {
            mergedArtifacts[rec.ProfileKey] = mergedArtifacts.TryGetValue(rec.ProfileKey, out StaticProfileDbRecord? existing)
                ? MergeArtifactProfiles(existing, rec)
                : rec;
        }

        // 2. Pre-seeded Host-verified launch files (Plan 9 mapped / copied-in).
        IReadOnlyList<PreVerifiedLaunchFileSignature> preSeeded = _processTrustTable.GetPreSeededLaunchFilesSnapshot(maxCount: 128);
        for (int i = 0; i < preSeeded.Count; i++)
        {
            PreVerifiedLaunchFileSignature pre = preSeeded[i];
            string normPath = TrustDampingPolicy.NormalizePath(pre.GuestPath);
            if (normPath.Length == 0)
            {
                continue;
            }

            HostAuthenticodeVerificationResult ver = pre.VerificationResult;
            StaticCapabilityProfile? sp = pre.StaticProfile;
            AddOrMergeArtifact(new StaticProfileDbRecord(
                ProfileKey: "art:" + normPath,
                SubjectKind: StaticProfileSubjectKind.Artifact,
                SourceKind: StaticProfileSourcePriority.HostVerified,
                ProcessStartKey: 0UL,
                NormalizedPath: normPath,
                SignatureTrustTier: ver.TrustTier,
                SignatureValid: ver.SignatureValid,
                VerifiedPublisherOrg: ver.SignatureValid ? ver.VerifiedPublisherOrg : null,
                SignatureAnomalies: ver.Anomalies,
                IsLolBin: TrustDampingPolicy.IsLolBin(pre.GuestPath),
                IsMixedTrustLineage: false,
                InstallerMarker: ver.Marker,
                FormatKind: sp is not null ? (int)sp.FormatKind : 0,
                Architecture: sp?.Architecture,
                FileSizeBytes: sp?.FileSizeBytes ?? pre.ExpectedSizeBytes,
                MaxEntropy: sp?.MaxCodeOrContentEntropy ?? 0.0,
                OverlaySizeBytes: sp?.OverlaySizeBytes ?? 0L,
                OverlayEntropy: sp?.OverlayEntropy,
                ImportCount: sp?.ImportCount ?? 0,
                ExportCount: sp?.ExportCount ?? 0,
                ImphashMd5: sp?.ImphashMd5,
                PackerOrRuntimeTag: sp?.PackerOrRuntimeTag,
                StructuralFlags: (uint)(sp?.StructuralFlags ?? StaticStructuralAnomalies.None),
                CapabilityBits: (ulong)(sp?.CapabilityBits ?? StaticCapabilityBits.None),
                Capabilities: ConvertStaticCapabilities(sp),
                AttckIds: sp is { AttckIds.Count: > 0 } ? sp.AttckIds : null,
                Sha256: sp?.Sha256Hex,
                UpdatedUtc: ts));
        }

        // 3. Host-analyzed & offline static capability profiles (artifacts, memory captures, scripts, PE drops).
        IReadOnlyList<StaticCapabilityProfile> staticProfiles = _processTrustTable.GetStaticCapabilityProfiles(maxCount: 128);
        for (int i = 0; i < staticProfiles.Count; i++)
        {
            StaticCapabilityProfile sp = staticProfiles[i];
            if (sp.SourceKind == StaticArtifactSourceKind.GuestLaunchedPeHint)
            {
                continue;
            }

            string normPath = TrustDampingPolicy.NormalizePath(sp.GuestPathOrArtifactRef);
            if (normPath.Length == 0)
            {
                continue;
            }

            _offlineFileSignaturesByPath.TryGetValue(sp.GuestPathOrArtifactRef, out OfflineDiskSignatureSnapshot? offSig);
            ImageSignatureTrustTier tier = ImageSignatureTrustTier.Unknown;
            bool sigValid = false;
            string? pubOrg = null;
            if (offSig is not null)
            {
                _ = Enum.TryParse(offSig.SignatureStatus, ignoreCase: true, out tier);
                sigValid = offSig.SignatureValid;
                pubOrg = offSig.SignatureValid ? offSig.Signer : null;
            }

            StaticProfileSourcePriority priority = sp.SourceKind == StaticArtifactSourceKind.OfflineDiskDrop
                ? StaticProfileSourcePriority.HostOffline
                : StaticProfileSourcePriority.HostVerified;

            AddOrMergeArtifact(new StaticProfileDbRecord(
                ProfileKey: "art:" + normPath,
                SubjectKind: StaticProfileSubjectKind.Artifact,
                SourceKind: priority,
                ProcessStartKey: 0UL,
                NormalizedPath: normPath,
                SignatureTrustTier: tier,
                SignatureValid: sigValid,
                VerifiedPublisherOrg: pubOrg,
                SignatureAnomalies: HostAuthenticodeAnomalies.None,
                IsLolBin: TrustDampingPolicy.IsLolBin(sp.GuestPathOrArtifactRef),
                IsMixedTrustLineage: false,
                InstallerMarker: PeInstallerRuntimeMarker.None,
                FormatKind: (int)sp.FormatKind,
                Architecture: sp.Architecture,
                FileSizeBytes: sp.FileSizeBytes,
                MaxEntropy: sp.MaxCodeOrContentEntropy,
                OverlaySizeBytes: sp.OverlaySizeBytes,
                OverlayEntropy: sp.OverlayEntropy,
                ImportCount: sp.ImportCount,
                ExportCount: sp.ExportCount,
                ImphashMd5: sp.ImphashMd5,
                PackerOrRuntimeTag: sp.PackerOrRuntimeTag,
                StructuralFlags: (uint)sp.StructuralFlags,
                CapabilityBits: (ulong)sp.CapabilityBits,
                Capabilities: ConvertStaticCapabilities(sp),
                AttckIds: sp.AttckIds is { Count: > 0 } ? sp.AttckIds : null,
                Sha256: sp.Sha256Hex,
                UpdatedUtc: ts));
        }

        // 4. Offline disk signatures for dropped PEs (merged cleanly with any Section 2/3 profile).
        foreach (KeyValuePair<string, OfflineDiskSignatureSnapshot> pair in _offlineFileSignaturesByPath)
        {
            string normPath = TrustDampingPolicy.NormalizePath(pair.Key);
            if (normPath.Length == 0 || pair.Value is null)
            {
                continue;
            }

            _ = Enum.TryParse(pair.Value.SignatureStatus, ignoreCase: true, out ImageSignatureTrustTier tier);
            AddOrMergeArtifact(new StaticProfileDbRecord(
                ProfileKey: "art:" + normPath,
                SubjectKind: StaticProfileSubjectKind.Artifact,
                SourceKind: StaticProfileSourcePriority.HostOffline,
                ProcessStartKey: 0UL,
                NormalizedPath: normPath,
                SignatureTrustTier: tier,
                SignatureValid: pair.Value.SignatureValid,
                VerifiedPublisherOrg: pair.Value.SignatureValid ? pair.Value.Signer : null,
                SignatureAnomalies: HostAuthenticodeAnomalies.None,
                IsLolBin: TrustDampingPolicy.IsLolBin(pair.Key),
                IsMixedTrustLineage: false,
                InstallerMarker: PeInstallerRuntimeMarker.None,
                FormatKind: 0,
                Architecture: null,
                FileSizeBytes: 0L,
                MaxEntropy: 0.0,
                OverlaySizeBytes: 0L,
                OverlayEntropy: null,
                ImportCount: 0,
                ExportCount: 0,
                ImphashMd5: null,
                PackerOrRuntimeTag: null,
                StructuralFlags: 0u,
                CapabilityBits: 0UL,
                Capabilities: null,
                AttckIds: null,
                Sha256: null,
                UpdatedUtc: ts));
        }

        foreach (StaticProfileDbRecord artRec in mergedArtifacts.Values)
        {
            TryEmit(artRec);
        }

        return dirty;
    }

    private static StaticProfileSourcePriority ResolveProcessSourcePriority(
        ProcessTrustSnapshot trust,
        StaticCapabilityProfile? sp)
    {
        if (trust.IsHostPreVerified)
        {
            return StaticProfileSourcePriority.HostVerified;
        }

        if (sp is not null)
        {
            if (sp.SourceKind == StaticArtifactSourceKind.OfflineDiskDrop)
            {
                return StaticProfileSourcePriority.HostOffline;
            }

            if (sp.SourceKind != StaticArtifactSourceKind.GuestLaunchedPeHint)
            {
                return StaticProfileSourcePriority.HostVerified;
            }
        }

        return StaticProfileSourcePriority.GuestHint;
    }

    private static List<TelemetryStaticCapabilityDto>? ConvertStaticCapabilities(StaticCapabilityProfile? sp)
    {
        if (sp is null || sp.Capabilities.Count == 0)
        {
            return null;
        }

        int count = Math.Min(sp.Capabilities.Count, 32);
        var list = new List<TelemetryStaticCapabilityDto>(count);
        for (int i = 0; i < count; i++)
        {
            StaticCapabilityHit hit = sp.Capabilities[i];
            list.Add(new TelemetryStaticCapabilityDto(
                CapabilityId: hit.CapabilityId,
                Namespace: hit.Namespace,
                Title: hit.Title,
                AttckIds: hit.AttckIds,
                IsHighSpecificityMalicious: hit.IsHighSpecificityMalicious));
        }

        return list;
    }

    private static int ComputeStaticProfileFingerprint(StaticProfileDbRecord r)
    {
        var hash = new HashCode();
        hash.Add((int)r.SubjectKind);
        hash.Add((int)r.SourceKind);
        hash.Add((int)r.SignatureTrustTier);
        hash.Add(r.SignatureValid);
        hash.Add(r.VerifiedPublisherOrg, StringComparer.Ordinal);
        hash.Add((uint)r.SignatureAnomalies);
        hash.Add(r.IsLolBin);
        hash.Add(r.IsMixedTrustLineage);
        hash.Add((int)r.InstallerMarker);
        hash.Add(r.FormatKind);
        hash.Add(r.Architecture, StringComparer.Ordinal);
        hash.Add(r.ImportCount);
        hash.Add(r.ExportCount);
        hash.Add((int)Math.Round(r.MaxEntropy * 100.0));
        hash.Add(r.StructuralFlags);
        hash.Add(r.CapabilityBits);
        hash.Add(r.Capabilities?.Count ?? 0);
        hash.Add(r.PackerOrRuntimeTag, StringComparer.Ordinal);
        hash.Add(r.Sha256, StringComparer.Ordinal);
        return hash.ToHashCode();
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

        if (p.StaticProfile is { HasHighSpecificityMaliciousPrimitive: true })
        {
            score += 70;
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

        if (p.ChainTrust == ProcessChainTrust.UntrustedAncestor || p.HasOwnInstallerPlugin)
        {
            score += 10;
        }

        if (p.Marker != PeInstallerRuntimeMarker.None
            || p.StaticCapabilityBits != StaticCapabilityBits.None
            || p.StaticStructuralFlags != StaticStructuralAnomalies.None)
        {
            score += 10;
        }

        return score;
    }

    private static string ExtractSafeFileStem(string? guestPathOrRef)
    {
        if (string.IsNullOrWhiteSpace(guestPathOrRef))
        {
            return "artifact";
        }

        string leaf = TrustDampingPolicy.ExtractFileName(guestPathOrRef);
        return leaf.Length > 0 ? leaf : "artifact";
    }

    private static List<string> FormatStructuralFlagNames(StaticStructuralAnomalies flags)
    {
        if (flags == StaticStructuralAnomalies.None)
        {
            return [];
        }

        var list = new List<string>(8);
        string[] parts = flags.ToString().Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        for (int i = 0; i < parts.Length && list.Count < 8; i++)
        {
            if (!string.Equals(parts[i], "None", StringComparison.Ordinal))
            {
                list.Add(parts[i]);
            }
        }

        return list;
    }

    private static string ClassifyDirectoryBucket(string? imagePath)
    {
        if (string.IsNullOrWhiteSpace(imagePath))
        {
            return "<OTHER>";
        }

        string norm = imagePath.Trim().Replace('/', '\\');
        if (norm.Contains(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase)
            || norm.StartsWith(@"C:\Windows\Temp\", StringComparison.OrdinalIgnoreCase))
        {
            return "<USER_TEMP>";
        }

        if (norm.StartsWith(@"C:\Windows\", StringComparison.OrdinalIgnoreCase))
        {
            return "<SYS32>";
        }

        if (norm.StartsWith(@"C:\Program Files\", StringComparison.OrdinalIgnoreCase)
            || norm.StartsWith(@"C:\Program Files (x86)\", StringComparison.OrdinalIgnoreCase))
        {
            return "<PROG_FILES>";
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

    private static string? NormalizeSingleLineCommandLine(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return null;
        }

        // Preserve full SQLite-bounded command line (up to 4096 chars) so NeroReportEngine redacts
        // secrets and host prefixes BEFORE truncating to 256 chars (preventing boundary-split leaks).
        return commandLine.Trim().Replace('\r', ' ').Replace('\n', ' ');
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
            CommandLineSnippet: NormalizeSingleLineCommandLine(p.CommandLine));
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
