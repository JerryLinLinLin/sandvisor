using System.Collections.Concurrent;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.StaticAnalysis;
using Sandvisor.Service.Detection;

namespace Sandvisor.Service.Orchestration;

internal sealed partial class SandboxTelemetryCoordinator
{
    private const int MaxPreVerifiedSignaturesPerSandbox = 512;

    private readonly HostAuthenticodeVerifier _authenticodeVerifier = new();
    private readonly ConcurrentDictionary<string, ConcurrentDictionary<string, PreVerifiedLaunchFileSignature>> _preVerifiedLaunchSignatures =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, ProcessTrustTable> _processTrustTables =
        new(StringComparer.OrdinalIgnoreCase);

    internal HostAuthenticodeVerifier AuthenticodeVerifier => _authenticodeVerifier;

    internal ProcessTrustTable GetOrCreateProcessTrustTable(string sandboxId)
    {
        string trimmedId = sandboxId.Trim();
        return _processTrustTables.GetOrAdd(trimmedId, static _ => new ProcessTrustTable());
    }

    internal bool TryGetProcessTrustTable(string sandboxId, out ProcessTrustTable? trustTable)
    {
        trustTable = null;
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return false;
        }

        return _processTrustTables.TryGetValue(sandboxId.Trim(), out trustTable);
    }

    /// <summary>
    /// Verifies pinned Host-side launch files via the shared <see cref="HostAuthenticodeVerifier"/>
    /// (zero raw <c>LocalSystem</c> path opens) and pre-seeds both per-sandbox signature records
    /// and the sandbox's <see cref="ProcessTrustTable"/> strictly BEFORE <see cref="RunningSandboxInfo"/>
    /// is returned and before Slice 0 executes.
    /// </summary>
    public void RecordPreVerifiedLaunchFiles(
        string sandboxId,
        IReadOnlyList<PreVerifiedLaunchFileInput> files)
    {
        if (string.IsNullOrWhiteSpace(sandboxId)
            || files is null or { Count: 0 }
            || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return;
        }

        ConcurrentDictionary<string, PreVerifiedLaunchFileSignature> sandboxMap =
            _preVerifiedLaunchSignatures.GetOrAdd(
                trimmedId,
                static _ => new ConcurrentDictionary<string, PreVerifiedLaunchFileSignature>(StringComparer.OrdinalIgnoreCase));
        ProcessTrustTable trustTable = GetOrCreateProcessTrustTable(trimmedId);
        DateTimeOffset verifiedAtUtc = DateTimeOffset.UtcNow;

        List<StaticCapabilityProfile>? staticProfilesToRecord = null;
        for (int i = 0; i < files.Count; i++)
        {
            PreVerifiedLaunchFileInput input = files[i];
            if (input is null || string.IsNullOrWhiteSpace(input.GuestPath))
            {
                continue;
            }

            string trimmedGuestPath = input.GuestPath.Trim();
            if (input.StaticProfile is not null)
            {
                StaticCapabilityProfile boundProfile = string.Equals(
                    input.StaticProfile.GuestPathOrArtifactRef,
                    trimmedGuestPath,
                    StringComparison.Ordinal)
                    ? input.StaticProfile
                    : input.StaticProfile with { GuestPathOrArtifactRef = trimmedGuestPath };
                staticProfilesToRecord ??= [];
                staticProfilesToRecord.Add(boundProfile);
            }

            if (input.Inspection is null || !input.Inspection.IsPe)
            {
                continue;
            }

            HostAuthenticodeVerificationResult verified = _authenticodeVerifier.VerifyStaticInspection(input.Inspection);
            var record = new PreVerifiedLaunchFileSignature(
                GuestPath: trimmedGuestPath,
                ExpectedSizeBytes: input.FileSizeBytes,
                ExpectedAuthentihashSha256Hex: input.Inspection.AuthentihashSha256Hex,
                IsWritableCopy: input.IsWritableCopy,
                VerificationResult: verified,
                VerifiedAtUtc: verifiedAtUtc,
                StaticProfile: input.StaticProfile);

            string normalizedKey = TrustDampingPolicy.NormalizePath(record.GuestPath);
            if (normalizedKey.Length > 0 && (sandboxMap.Count < MaxPreVerifiedSignaturesPerSandbox || sandboxMap.ContainsKey(normalizedKey)))
            {
                sandboxMap[normalizedKey] = record;
            }

            trustTable.SeedHostVerifiedLaunchFile(record);
        }

        if (staticProfilesToRecord is { Count: > 0 })
        {
            RecordStaticCapabilityProfiles(trimmedId, staticProfilesToRecord);
        }
    }

    /// <summary>
    /// Verifies a batch of Guest-reported SVE2 Tag 7 image signatures exclusively on the Host,
    /// updates the sandbox's <see cref="ProcessTrustTable"/>, and returns any synthesized
    /// high-confidence <c>T1553.002</c> anomaly descriptors.
    /// </summary>
    internal IReadOnlyList<SignatureAnomalyDescriptor> IngestGuestImageSignatures(
        string sandboxId,
        IReadOnlyList<GuestProcessImageSignatureEvent>? events)
    {
        if (string.IsNullOrWhiteSpace(sandboxId)
            || events is null or { Count: 0 }
            || Volatile.Read(ref _disposed) != 0)
        {
            return [];
        }

        ProcessTrustTable trustTable = GetOrCreateProcessTrustTable(sandboxId);
        List<SignatureAnomalyDescriptor>? anomalies = null;

        for (int i = 0; i < events.Count; i++)
        {
            GuestProcessImageSignatureEvent ev = events[i];
            HostAuthenticodeVerificationResult verified = _authenticodeVerifier.VerifyGuestEvent(ev);
            IReadOnlyList<SignatureAnomalyDescriptor> itemAnomalies = trustTable.RecordGuestImageSignature(ev, verified);
            if (itemAnomalies.Count > 0)
            {
                anomalies ??= new List<SignatureAnomalyDescriptor>(itemAnomalies.Count);
                for (int j = 0; j < itemAnomalies.Count; j++)
                {
                    anomalies.Add(itemAnomalies[j]);
                }
            }
        }

        return anomalies ?? (IReadOnlyList<SignatureAnomalyDescriptor>)[];
    }

    internal IReadOnlyList<PreVerifiedLaunchFileSignature> GetPreVerifiedLaunchSignaturesSnapshot(string sandboxId)
    {
        if (string.IsNullOrWhiteSpace(sandboxId)
            || !_preVerifiedLaunchSignatures.TryGetValue(sandboxId.Trim(), out ConcurrentDictionary<string, PreVerifiedLaunchFileSignature>? map)
            || map.IsEmpty)
        {
            return [];
        }

        return [.. map.Values];
    }

    internal void ResetPreVerifiedLaunchSignaturesForReboot(string sandboxId)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return;
        }

        string trimmedId = sandboxId.Trim();
        if (_preVerifiedLaunchSignatures.TryGetValue(trimmedId, out ConcurrentDictionary<string, PreVerifiedLaunchFileSignature>? map))
        {
            foreach (KeyValuePair<string, PreVerifiedLaunchFileSignature> pair in map)
            {
                if (pair.Value.IsWritableCopy)
                {
                    _ = map.TryRemove(pair.Key, out _);
                }
            }
        }

        // Reset the existing ProcessTrustTable in place (preserving read-only Plan 9 mount pre-seeds
        // transferred across guest OS reboot) so newly created pipelines share the same table instance.
        if (_processTrustTables.TryGetValue(trimmedId, out ProcessTrustTable? trustTable))
        {
            trustTable.ResetForNewBoot();
        }
    }

    internal void ClearPreVerifiedLaunchSignatures(string sandboxId)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return;
        }

        string trimmedId = sandboxId.Trim();
        _ = _preVerifiedLaunchSignatures.TryRemove(trimmedId, out _);
        _ = _processTrustTables.TryRemove(trimmedId, out _);
    }

    /// <summary>
    /// Host-direct Authenticode inspection callback for <see cref="VhdxOfflineDiffer.ScanVhdxDiffAsync"/>
    /// running strictly on mounted read-only VHDX volumes (never triggers online CRL/OCSP requests).
    /// </summary>
    internal OfflineDiskSignatureSnapshot? InspectOfflineDiskFileSignature(string mountedFilePath)
    {
        if (string.IsNullOrWhiteSpace(mountedFilePath) || Volatile.Read(ref _disposed) != 0)
        {
            return null;
        }

        try
        {
            PeStaticInspectionResult inspection = PeStaticInspector.InspectFile(mountedFilePath);
            if (!inspection.IsPe)
            {
                return null;
            }

            HostAuthenticodeVerificationResult verified = _authenticodeVerifier.VerifyStaticInspection(inspection);
            return new OfflineDiskSignatureSnapshot(
                SignatureStatus: verified.TrustTier.ToString(),
                SignatureValid: verified.SignatureValid,
                Signer: verified.SignatureValid ? verified.VerifiedPublisherOrg : null);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)
        {
            return null;
        }
    }

    /// <summary>
    /// Host-direct static capability inspection callback for <see cref="VhdxOfflineDiffer.ScanVhdxDiffAsync"/>
    /// covering both PE images and non-PE scripts/documents/shortcuts on mounted read-only VHDX volumes.
    /// </summary>
    internal StaticCapabilityProfile? InspectOfflineDiskFileStaticCapabilities(
        string mountedFilePath,
        long fileLength)
    {
        if (string.IsNullOrWhiteSpace(mountedFilePath)
            || fileLength <= 0
            || Volatile.Read(ref _disposed) != 0)
        {
            return null;
        }

        try
        {
            StaticCapabilityProfile profile = StaticIntentAnalyzer.Shared.AnalyzeFile(
                mountedFilePath,
                guestPath: Path.GetFileName(mountedFilePath),
                sourceKind: StaticArtifactSourceKind.OfflineDiskDrop,
                allowTier2: false);
            if (profile.FormatKind == StaticArtifactFormatKind.Unknown
                && profile.CapabilityBits == StaticCapabilityBits.None
                && profile.StructuralFlags == StaticStructuralAnomalies.None
                && profile.Capabilities.Count == 0)
            {
                return null;
            }

            return profile;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException or InvalidDataException)
        {
            return null;
        }
    }
}
