using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.StaticAnalysis;
using Sandvisor.Core.Storage;

namespace Sandvisor.Service.Orchestration;

internal sealed record OfflineDiskSignatureSnapshot(
    string SignatureStatus,
    bool SignatureValid,
    string? Signer);

internal sealed record OfflineDiskFileDiff(
    string Path,
    string Action,
    long SizeBytes,
    string? Sha256,
    double? ShannonEntropy,
    bool DocumentHeaderLost,
    bool IsPeHeader,
    bool IsSystemVersionDowngrade,
    string? BaselineFileVersion = null,
    string? ActiveFileVersion = null,
    OfflineDiskSignatureSnapshot? Signature = null,
    StaticCapabilityProfile? StaticProfile = null);

internal sealed record OfflineDiffResult(
    IReadOnlyList<TelemetryFileEvent> Files,
    bool GuestAgentBinaryTampered = false,
    string? GuestAgentBinaryTamperDetail = null,
    string? ObservedGuestAgentSha256 = null,
    IReadOnlyList<OfflineRegistryDiffEntry>? RegistryChanges = null,
    bool GuestAgentServiceTampered = false,
    string? GuestAgentServiceTamperDetail = null,
    IReadOnlyDictionary<string, double>? FileEntropiesByPath = null,
    IReadOnlySet<string>? DocumentHeaderLostPaths = null,
    IReadOnlyDictionary<string, OfflineDiskSignatureSnapshot>? OfflineFileSignaturesByPath = null,
    IReadOnlySet<string>? PeHeaderPaths = null,
    IReadOnlySet<string>? SystemVersionDowngradePaths = null,
    IReadOnlyDictionary<string, StaticCapabilityProfile>? OfflineStaticProfilesByPath = null,
    IReadOnlyDictionary<string, OfflineDiskFileDiff>? FileDiffsByPath = null,
    int UnreadableFileCount = 0,
    string? FirstReadError = null)
{
    public bool TryGetFileEntropy(string? guestPath, out double entropy)
    {
        if (!string.IsNullOrWhiteSpace(guestPath)
            && FileEntropiesByPath is not null
            && FileEntropiesByPath.TryGetValue(guestPath.Trim(), out entropy))
        {
            return true;
        }

        entropy = 0.0;
        return false;
    }

    public bool IsDocumentHeaderLost(string? guestPath)
    {
        return !string.IsNullOrWhiteSpace(guestPath)
            && DocumentHeaderLostPaths is not null
            && DocumentHeaderLostPaths.Contains(guestPath.Trim());
    }

    public bool TryGetOfflineFileSignature(string? guestPath, out OfflineDiskSignatureSnapshot? signature)
    {
        if (!string.IsNullOrWhiteSpace(guestPath)
            && OfflineFileSignaturesByPath is not null
            && OfflineFileSignaturesByPath.TryGetValue(guestPath.Trim(), out signature))
        {
            return true;
        }

        signature = null;
        return false;
    }

    public bool IsPeHeader(string? guestPath)
    {
        if (string.IsNullOrWhiteSpace(guestPath))
        {
            return false;
        }

        string trimmed = guestPath.Trim();
        return (PeHeaderPaths is not null && PeHeaderPaths.Contains(trimmed))
            || (FileDiffsByPath is not null
                && FileDiffsByPath.TryGetValue(trimmed, out OfflineDiskFileDiff? diff)
                && diff.IsPeHeader);
    }

    public bool IsSystemVersionDowngrade(string? guestPath)
    {
        if (string.IsNullOrWhiteSpace(guestPath))
        {
            return false;
        }

        string trimmed = guestPath.Trim();
        return (SystemVersionDowngradePaths is not null && SystemVersionDowngradePaths.Contains(trimmed))
            || (FileDiffsByPath is not null
                && FileDiffsByPath.TryGetValue(trimmed, out OfflineDiskFileDiff? diff)
                && diff.IsSystemVersionDowngrade);
    }

    public bool TryGetOfflineStaticProfile(string? guestPath, out StaticCapabilityProfile? profile)
    {
        if (!string.IsNullOrWhiteSpace(guestPath))
        {
            string trimmed = guestPath.Trim();
            if (OfflineStaticProfilesByPath is not null
                && OfflineStaticProfilesByPath.TryGetValue(trimmed, out profile))
            {
                return true;
            }

            if (FileDiffsByPath is not null
                && FileDiffsByPath.TryGetValue(trimmed, out OfflineDiskFileDiff? diff)
                && diff.StaticProfile is not null)
            {
                profile = diff.StaticProfile;
                return true;
            }
        }

        profile = null;
        return false;
    }

    public bool TryGetFileDiff(string? guestPath, out OfflineDiskFileDiff? fileDiff)
    {
        if (!string.IsNullOrWhiteSpace(guestPath)
            && FileDiffsByPath is not null
            && FileDiffsByPath.TryGetValue(guestPath.Trim(), out fileDiff))
        {
            return true;
        }

        fileDiff = null;
        return false;
    }
}

/// <summary>
/// Performs strictly read-only offline VHDX filesystem diffing against a sandbox's
/// parent template (or creation timestamp fallback) without writing a single byte
/// to <c>active.vhdx</c>.
/// </summary>
internal sealed class VhdxOfflineDiffer
{
    internal readonly record struct BinaryFileVersion(int Major, int Minor, int Build, int Private)
        : IComparable<BinaryFileVersion>
    {
        public int CompareTo(BinaryFileVersion other)
        {
            int cmp = Major.CompareTo(other.Major);
            if (cmp != 0)
            {
                return cmp;
            }

            cmp = Minor.CompareTo(other.Minor);
            if (cmp != 0)
            {
                return cmp;
            }

            cmp = Build.CompareTo(other.Build);
            if (cmp != 0)
            {
                return cmp;
            }

            return Private.CompareTo(other.Private);
        }

        public override string ToString() =>
            string.Create(CultureInfo.InvariantCulture, $"{Major}.{Minor}.{Build}.{Private}");
    }

    private readonly record struct BaselineFileEntry(
        long SizeBytes,
        DateTime LastWriteTimeUtc,
        BinaryFileVersion? FileVersion = null);

    private readonly record struct DiffFilesOutput(
        List<TelemetryFileEvent> Files,
        Dictionary<string, double> EntropiesByPath,
        HashSet<string> DocumentHeaderLostPaths,
        Dictionary<string, OfflineDiskSignatureSnapshot> SignaturesByPath,
        HashSet<string> PeHeaderPaths,
        HashSet<string> SystemVersionDowngradePaths,
        Dictionary<string, StaticCapabilityProfile> StaticProfilesByPath,
        Dictionary<string, OfflineDiskFileDiff> FileDiffsByPath,
        int UnreadableFileCount,
        string? FirstReadError);

    private const int MaxFileEvents = 5000;
    private const long MaxHashFileBytes = 64L * 1024 * 1024;
    private const long MaxTotalHashedBytes = 512L * 1024 * 1024;
    private const long MaxCopiedInHashFileBytes = 512L * 1024 * 1024;
    private const long MaxTotalCopiedInHashedBytes = 1024L * 1024 * 1024;
    private const int MaxOfflineStaticInspectorFiles = 64;
    private const long MaxOfflineStaticInspectorTotalBytes = 32L * 1024 * 1024;
    private const int MaxScannedDirectories = 25_000;
    private const int MaxQueuedPerRoot = 8_192;
    private const int MaxSubdirsPerDirectory = 2_048;
    private const int MaxDirectoryDepth = 32;
    private const double ModifiedTimestampToleranceSeconds = 2.0;
    private const double DocumentHeaderLostEntropyThreshold = 7.5;

    private static readonly TimeSpan s_baselineScanTimeout = TimeSpan.FromSeconds(20);
    private static readonly TimeSpan s_activeDiffScanTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan s_offlineStaticInspectorBudget = TimeSpan.FromSeconds(2);

    private static readonly EnumerationOptions s_safeEnumOptions = new()
    {
        AttributesToSkip = FileAttributes.ReparsePoint,
        IgnoreInaccessible = true,
        RecurseSubdirectories = false,
        ReturnSpecialDirectories = false,
    };

    private static readonly string[] s_scanFolders =
    [
        "Users",
        "ProgramData",
        "Program Files",
        "Program Files (x86)",
        @"Windows\Temp",
        @"Windows\Tasks",
        @"Windows\System32\Tasks",
        @"Windows\System32\drivers",
    ];

    private static readonly string[] s_criticalSystemBinaryDirectories =
    [
        @"Windows\System32",
        @"Windows\SysWOW64",
    ];

    private static readonly string[] s_criticalSystemBinaryNames =
    [
        "sethc.exe",
        "utilman.exe",
        "osk.exe",
        "narrator.exe",
        "magnify.exe",
        "cmd.exe",
        "amsi.dll",
        "ntdll.dll",
    ];

    private static readonly string[] s_noisyPathPrefixes =
    [
        @"ProgramData\Microsoft\Windows Defender\",
        @"ProgramData\Microsoft\Search\",
        @"ProgramData\Microsoft\Diagnosis\",
        @"ProgramData\Microsoft\Windows\WER\",
        @"ProgramData\Microsoft\Windows\AppRepository\",
        @"ProgramData\Microsoft\Windows\ClipSVC\",
        @"ProgramData\Microsoft\Windows\DeviceMetadataCache\",
        @"ProgramData\Microsoft\Windows\Models\",
        @"ProgramData\Microsoft\Windows\PowerEfficiencyDiagnostics\",
        @"ProgramData\Microsoft\Windows\SystemData\",
        @"ProgramData\Microsoft\Windows\UUS\",
        @"ProgramData\Microsoft\Windows\wfp\",
        @"ProgramData\Microsoft\EdgeUpdate\",
        @"ProgramData\Microsoft\Crypto\",
        @"ProgramData\Microsoft\Network\",
        @"ProgramData\USOPrivate\",
        @"ProgramData\USOShared\",
        @"ProgramData\NVIDIA Corporation\NV_Cache\",
        @"Windows\Tasks\SA.DAT",
        @"Windows\Temp\MpCmdRun.log",
    ];

    private static readonly string[] s_noisyPathSubstrings =
    [
        @"\AppData\Local\Microsoft\Windows\WebCache\",
        @"\AppData\Local\Microsoft\Windows\INetCache\",
        @"\AppData\Local\Microsoft\Windows\Explorer\",
        @"\AppData\Local\Microsoft\Windows\Caches\",
        @"\AppData\Local\Microsoft\Windows\AppCache\",
        @"\AppData\Local\Microsoft\Windows\ActionCenterCache\",
        @"\AppData\Local\Microsoft\Windows\CloudStore\",
        @"\AppData\Local\Microsoft\Windows\History\",
        @"\AppData\Local\Microsoft\Windows\Notifications\",
        @"\AppData\Local\Microsoft\Windows\SettingSync\",
        @"\AppData\Local\Microsoft\Windows\Temporary Internet Files\",
        @"\AppData\Local\Microsoft\Windows\WER\",
        @"\AppData\Local\Microsoft\Windows\UsrClass.dat",
        @"\AppData\Local\Microsoft\TokenBroker\",
        @"\AppData\Local\Microsoft\InputPersonalization\",
        @"\AppData\Local\Microsoft\CLR_v",
        @"\AppData\Local\Comms\",
        @"\AppData\Local\Publishers\",
        @"\AppData\Local\PeerDistRepub\",
        @"\AppData\Local\Packages\",
        @"\AppData\Local\ConnectedDevicesPlatform\",
        @"\AppData\Local\D3DSCache\",
        @"\AppData\Local\NVIDIA\DXCache\",
        @"\AppData\Local\NVIDIA\GLCache\",
        @"\AppData\Local\NVIDIA Corporation\NV_Cache\",
        @"\AppData\LocalLow\NVIDIA\PerDriverVersion\DXCache\",
        @"\AppData\LocalLow\NVIDIA\PerDriverVersion\GLCache\",
        @"\AppData\LocalLow\Microsoft\CryptnetUrlCache\",
        @"\AppData\Local\AMD\DxCache\",
        @"\AppData\Local\AMD\DxcCache\",
        @"\AppData\Local\AMD\GLCache\",
        @"\AppData\Local\AMD\VkCache\",
        @"\AppData\LocalLow\AMD\DxCache\",
        @"\AppData\Local\Intel\ShaderCache\",
        @"\AppData\LocalLow\Intel\ShaderCache\",
        @"\AppData\Roaming\Microsoft\Protect\",
        @"\AppData\Roaming\Microsoft\Crypto\",
        @"\AppData\Roaming\Microsoft\SystemCertificates\",
        @"\AppData\Local\Temp\~DF",
    ];

    private static readonly string[] s_noisyExtensions =
    [
        ".etl",
        ".evtx",
        ".blf",
        ".regtrans-ms",
        ".log1",
        ".log2",
    ];

    public async Task<OfflineDiffResult> ScanVhdxDiffAsync(
        string activeVhdxPath,
        string? templateVhdxPath,
        DateTimeOffset createdAfterUtc,
        IReadOnlyList<string>? additionalExcludedPrefixes = null,
        IReadOnlyDictionary<string, CopiedInBaselineEntry>? copiedInBaselineFiles = null,
        string? guestAgentExecutablePath = null,
        string? expectedGuestAgentSha256 = null,
        string? guestAgentServiceName = null,
        bool includeRegistryDiff = false,
        Func<Stream, OfflineDiskSignatureSnapshot?>? offlineSignatureInspector = null,
        Func<string, Stream, StaticCapabilityProfile?>? offlineStaticInspector = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(activeVhdxPath);

        string fullActivePath = Path.GetFullPath(activeVhdxPath);
        if (!File.Exists(fullActivePath))
        {
            throw new FileNotFoundException($"Active sandbox VHDX '{fullActivePath}' does not exist.", fullActivePath);
        }

        // Mount template and active VHDX sequentially (never simultaneously) because differencing disks
        // share identical GPT disk/partition GUIDs and simultaneous attachment causes Windows disk signature collisions.
        // Give template baseline capture and active diffing independent bounded budgets so a template baseline
        // timeout cleanly falls back to createdAfterUtc diffing instead of cancelling the active scan immediately.
        Dictionary<string, BaselineFileEntry>? baselineFiles = null;
        OfflineRegistryHiveDiffer.VolumeRegistrySnapshot? baselineRegistrySnapshot = null;
        if (!string.IsNullOrWhiteSpace(templateVhdxPath))
        {
            string fullTemplatePath = Path.GetFullPath(templateVhdxPath);
            if (File.Exists(fullTemplatePath)
                && !string.Equals(fullTemplatePath, fullActivePath, StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    using ReadOnlyVhdxVolumeMount templateMount = await ReadOnlyVhdxVolumeMount
                        .AttachAsync(fullTemplatePath, cancellationToken)
                        .ConfigureAwait(false);

                    using var baselineTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    baselineTimeoutCts.CancelAfter(s_baselineScanTimeout);

                    (baselineFiles, baselineRegistrySnapshot) = await Task.Run(
                        () =>
                        {
                            using var templateReader = new NtfsVolumeReader(templateMount.VolumeRootPath);
                            Dictionary<string, BaselineFileEntry>? capturedFiles = CaptureBaselineFiles(
                                templateMount.VolumeRootPath,
                                templateReader.OpenRead,
                                additionalExcludedPrefixes,
                                baselineTimeoutCts.Token,
                                cancellationToken);
                            OfflineRegistryHiveDiffer.VolumeRegistrySnapshot? capturedRegistry = includeRegistryDiff
                                ? CaptureRegistrySnapshotBestEffort(
                                    templateMount.VolumeRootPath,
                                    guestAgentServiceName,
                                    baselineTimeoutCts.Token,
                                    cancellationToken)
                                : null;
                            return (capturedFiles, capturedRegistry);
                        },
                        cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex) when (ex is OperationCanceledException or IOException or TimeoutException or InvalidOperationException or System.ComponentModel.Win32Exception)
                {
                    // Fall back cleanly to createdAfterUtc comparison if the parent template cannot be attached or timed out.
                    baselineFiles = null;
                    baselineRegistrySnapshot = null;
                }
            }
        }

        using ReadOnlyVhdxVolumeMount activeMount = await ReadOnlyVhdxVolumeMount
            .AttachAsync(fullActivePath, cancellationToken)
            .ConfigureAwait(false);

        using var activeDiffTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        activeDiffTimeoutCts.CancelAfter(s_activeDiffScanTimeout);

        return await Task.Run(
            () =>
            {
                using var activeReader = new NtfsVolumeReader(activeMount.VolumeRootPath);
                DiffFilesOutput diffOutput = DiffFiles(
                    activeMount.VolumeRootPath,
                    activeReader.OpenRead,
                    baselineFiles,
                    createdAfterUtc,
                    additionalExcludedPrefixes,
                    copiedInBaselineFiles,
                    offlineSignatureInspector,
                    offlineStaticInspector,
                    activeDiffTimeoutCts.Token,
                    cancellationToken);

                return BuildForensicDiffResult(
                    activeMount.VolumeRootPath,
                    activeReader.OpenRead,
                    diffOutput,
                    baselineRegistrySnapshot,
                    guestAgentExecutablePath,
                    expectedGuestAgentSha256,
                    guestAgentServiceName,
                    includeRegistryDiff,
                    activeDiffTimeoutCts.Token,
                    cancellationToken);
            },
            cancellationToken).ConfigureAwait(false);
    }

    public static OfflineDiffResult DiffDirectories(
        string? templateRootDir,
        string activeRootDir,
        DateTimeOffset createdAfterUtc,
        CancellationToken cancellationToken = default)
    {
        return DiffDirectories(
            templateRootDir,
            activeRootDir,
            createdAfterUtc,
            additionalExcludedPrefixes: null,
            copiedInBaselineFiles: null,
            guestAgentExecutablePath: null,
            expectedGuestAgentSha256: null,
            guestAgentServiceName: null,
            includeRegistryDiff: false,
            offlineSignatureInspector: null,
            offlineStaticInspector: null,
            cancellationToken: cancellationToken);
    }

    public static OfflineDiffResult DiffDirectories(
        string? templateRootDir,
        string activeRootDir,
        DateTimeOffset createdAfterUtc,
        IReadOnlyList<string>? additionalExcludedPrefixes,
        IReadOnlyDictionary<string, CopiedInBaselineEntry>? copiedInBaselineFiles = null,
        string? guestAgentExecutablePath = null,
        string? expectedGuestAgentSha256 = null,
        string? guestAgentServiceName = null,
        bool includeRegistryDiff = false,
        Func<Stream, OfflineDiskSignatureSnapshot?>? offlineSignatureInspector = null,
        Func<string, Stream, StaticCapabilityProfile?>? offlineStaticInspector = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(activeRootDir);

        Dictionary<string, BaselineFileEntry>? baselineFiles = null;
        OfflineRegistryHiveDiffer.VolumeRegistrySnapshot? baselineRegistrySnapshot = null;
        if (!string.IsNullOrWhiteSpace(templateRootDir) && Directory.Exists(templateRootDir))
        {
            using var baselineTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            baselineTimeoutCts.CancelAfter(s_baselineScanTimeout);
            baselineFiles = CaptureBaselineFiles(templateRootDir, OpenFile, additionalExcludedPrefixes, baselineTimeoutCts.Token, cancellationToken);
            if (includeRegistryDiff)
            {
                baselineRegistrySnapshot = CaptureRegistrySnapshotBestEffort(
                    templateRootDir,
                    guestAgentServiceName,
                    baselineTimeoutCts.Token,
                    cancellationToken);
            }
        }

        using var activeDiffTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        activeDiffTimeoutCts.CancelAfter(s_activeDiffScanTimeout);

        DiffFilesOutput diffOutput = DiffFiles(
            activeRootDir,
            OpenFile,
            baselineFiles,
            createdAfterUtc,
            additionalExcludedPrefixes,
            copiedInBaselineFiles,
            offlineSignatureInspector,
            offlineStaticInspector,
            activeDiffTimeoutCts.Token,
            cancellationToken);

        return BuildForensicDiffResult(
            activeRootDir,
            OpenFile,
            diffOutput,
            baselineRegistrySnapshot,
            guestAgentExecutablePath,
            expectedGuestAgentSha256,
            guestAgentServiceName,
            includeRegistryDiff,
            activeDiffTimeoutCts.Token,
            cancellationToken);
    }

    private static OfflineDiffResult BuildForensicDiffResult(
        string activeVolumeRoot,
        Func<string, Stream> openRead,
        DiffFilesOutput diffOutput,
        OfflineRegistryHiveDiffer.VolumeRegistrySnapshot? baselineRegistrySnapshot,
        string? guestAgentExecutablePath,
        string? expectedGuestAgentSha256,
        string? guestAgentServiceName,
        bool includeRegistryDiff,
        CancellationToken scanToken,
        CancellationToken callerToken)
    {
        bool binaryTampered = false;
        string? binaryTamperDetail = null;
        string? observedSha256 = null;

        if (!string.IsNullOrWhiteSpace(guestAgentExecutablePath)
            && !string.IsNullOrWhiteSpace(expectedGuestAgentSha256))
        {
            (binaryTampered, binaryTamperDetail, observedSha256) = VerifyGuestAgentBinaryOnVolume(
                activeVolumeRoot,
                openRead,
                guestAgentExecutablePath,
                expectedGuestAgentSha256,
                scanToken);
        }

        IReadOnlyList<OfflineRegistryDiffEntry>? registryChanges = null;
        bool serviceTampered = false;
        string? serviceTamperDetail = null;

        if (includeRegistryDiff)
        {
            OfflineRegistryHiveDiffer.VolumeRegistrySnapshot? activeRegistry = CaptureRegistrySnapshotBestEffort(
                activeVolumeRoot,
                guestAgentServiceName,
                scanToken,
                callerToken);
            if (activeRegistry is not null)
            {
                OfflineRegistryDiffResult regDiff = OfflineRegistryHiveDiffer.DiffSnapshots(
                    baselineRegistrySnapshot,
                    activeRegistry,
                    guestAgentServiceName);
                registryChanges = regDiff.Entries;
                serviceTampered = regDiff.GuestAgentServiceTampered;
                serviceTamperDetail = regDiff.GuestAgentServiceTamperDetail;
            }
        }

        return new OfflineDiffResult(
            Files: diffOutput.Files,
            GuestAgentBinaryTampered: binaryTampered,
            GuestAgentBinaryTamperDetail: binaryTamperDetail,
            ObservedGuestAgentSha256: observedSha256,
            RegistryChanges: registryChanges,
            GuestAgentServiceTampered: serviceTampered,
            GuestAgentServiceTamperDetail: serviceTamperDetail,
            FileEntropiesByPath: diffOutput.EntropiesByPath.Count > 0 ? diffOutput.EntropiesByPath : null,
            DocumentHeaderLostPaths: diffOutput.DocumentHeaderLostPaths.Count > 0 ? diffOutput.DocumentHeaderLostPaths : null,
            OfflineFileSignaturesByPath: diffOutput.SignaturesByPath.Count > 0 ? diffOutput.SignaturesByPath : null,
            PeHeaderPaths: diffOutput.PeHeaderPaths.Count > 0 ? diffOutput.PeHeaderPaths : null,
            SystemVersionDowngradePaths: diffOutput.SystemVersionDowngradePaths.Count > 0 ? diffOutput.SystemVersionDowngradePaths : null,
            OfflineStaticProfilesByPath: diffOutput.StaticProfilesByPath.Count > 0 ? diffOutput.StaticProfilesByPath : null,
            FileDiffsByPath: diffOutput.FileDiffsByPath.Count > 0 ? diffOutput.FileDiffsByPath : null,
            UnreadableFileCount: diffOutput.UnreadableFileCount,
            FirstReadError: diffOutput.FirstReadError);
    }

    private static OfflineRegistryHiveDiffer.VolumeRegistrySnapshot? CaptureRegistrySnapshotBestEffort(
        string volumeRoot,
        string? guestAgentServiceName,
        CancellationToken scanToken,
        CancellationToken callerToken)
    {
        try
        {
            return OfflineRegistryHiveDiffer.CaptureVolumeSnapshot(
                volumeRoot,
                guestAgentServiceName,
                scanToken);
        }
        catch (OperationCanceledException) when (!callerToken.IsCancellationRequested)
        {
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            return null;
        }
    }

    private static (bool Tampered, string? Detail, string? ObservedSha256) VerifyGuestAgentBinaryOnVolume(
        string volumeRoot,
        Func<string, Stream> openRead,
        string guestAgentExecutablePath,
        string expectedSha256,
        CancellationToken cancellationToken)
    {
        string normalizedRelative = NormalizeGuestPathToVolumeRelative(guestAgentExecutablePath);
        if (string.IsNullOrWhiteSpace(normalizedRelative))
        {
            return (false, null, null);
        }

        if (ContainsReparsePointInRelativePath(volumeRoot, normalizedRelative))
        {
            return (
                true,
                $"GuestAgent binary path '{guestAgentExecutablePath}' contains an untrusted reparse point.",
                null);
        }

        string fullPath = Path.Combine(volumeRoot, normalizedRelative);
        if (!File.Exists(fullPath))
        {
            return (
                true,
                $"GuestAgent binary '{guestAgentExecutablePath}' is missing from the offline sandbox disk.",
                null);
        }

        string? actualSha256 = TryComputeFileSha256AndEntropy(
            openRead,
            fullPath,
            MaxHashFileBytes,
            computeEntropy: false,
            extensionForMagicCheck: null,
            cancellationToken,
            out _,
            out _,
            out _,
            out _,
            out string? readError);
        if (string.IsNullOrWhiteSpace(actualSha256))
        {
            return (
                true,
                $"GuestAgent binary '{guestAgentExecutablePath}' could not be hashed on the offline sandbox disk: {readError ?? "the file is too large"}",
                null);
        }

        if (!string.Equals(actualSha256, expectedSha256.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            return (
                true,
                $"GuestAgent binary SHA-256 mismatch on disk (expected={expectedSha256.Trim()}, actual={actualSha256}).",
                actualSha256);
        }

        return (false, null, actualSha256);
    }

    private static string NormalizeGuestPathToVolumeRelative(string guestPath)
    {
        string trimmed = guestPath.Trim().Replace('/', '\\');
        if (trimmed.Length >= 3 && char.IsAsciiLetter(trimmed[0]) && trimmed[1] == ':' && trimmed[2] == '\\')
        {
            return trimmed[3..].TrimStart('\\');
        }

        return trimmed.TrimStart('\\');
    }

    internal static bool IsNoisyRelativePath(string relativePath) =>
        ShouldSkipRelativePath(relativePath, additionalExcludedPrefixes: null);

    internal static bool ShouldSkipRelativePath(
        string relativePath,
        IReadOnlyList<string>? additionalExcludedPrefixes = null)
    {
        if (string.IsNullOrWhiteSpace(relativePath))
        {
            return true;
        }

        string normalized = relativePath.Replace('/', '\\').TrimStart('\\');

        if (additionalExcludedPrefixes is { Count: > 0 })
        {
            for (int i = 0; i < additionalExcludedPrefixes.Count; i++)
            {
                string prefix = additionalExcludedPrefixes[i];
                if (string.IsNullOrWhiteSpace(prefix))
                {
                    continue;
                }

                string normalizedPrefix = prefix.Replace('/', '\\').TrimStart('\\');
                if (normalized.StartsWith(normalizedPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        for (int i = 0; i < s_noisyPathPrefixes.Length; i++)
        {
            if (normalized.StartsWith(s_noisyPathPrefixes[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        for (int i = 0; i < s_noisyPathSubstrings.Length; i++)
        {
            if (normalized.Contains(s_noisyPathSubstrings[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        string fileName = Path.GetFileName(normalized);
        if (fileName.StartsWith("NTUSER.DAT", StringComparison.OrdinalIgnoreCase)
            || fileName.StartsWith("UsrClass.dat", StringComparison.OrdinalIgnoreCase)
            || fileName.StartsWith("thumbcache_", StringComparison.OrdinalIgnoreCase)
            || fileName.StartsWith("iconcache_", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string extension = Path.GetExtension(fileName);
        for (int i = 0; i < s_noisyExtensions.Length; i++)
        {
            if (string.Equals(extension, s_noisyExtensions[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    internal static bool ContainsReparsePointInRelativePath(string rootDir, string relativePath)
    {
        if (string.IsNullOrWhiteSpace(rootDir) || string.IsNullOrWhiteSpace(relativePath))
        {
            return true;
        }

        string normalizedRelative = relativePath.Replace('/', '\\').TrimStart('\\');
        if (string.IsNullOrWhiteSpace(normalizedRelative))
        {
            return true;
        }

        string[] segments = normalizedRelative.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0)
        {
            return true;
        }

        string currentPath = rootDir;
        for (int i = 0; i < segments.Length; i++)
        {
            string segment = segments[i];
            if (string.Equals(segment, ".", StringComparison.Ordinal)
                || string.Equals(segment, "..", StringComparison.Ordinal)
                || segment.Contains(':', StringComparison.Ordinal))
            {
                return true;
            }

            currentPath = Path.Combine(currentPath, segment);
            try
            {
                FileAttributes attributes = File.GetAttributes(currentPath);
                if ((attributes & FileAttributes.ReparsePoint) != 0)
                {
                    return true;
                }
            }
            catch (FileNotFoundException)
            {
                return false;
            }
            catch (DirectoryNotFoundException)
            {
                return false;
            }
            catch (IOException)
            {
                return true;
            }
            catch (UnauthorizedAccessException)
            {
                return true;
            }
        }

        return false;
    }

    private static Dictionary<string, BaselineFileEntry>? CaptureBaselineFiles(
        string rootDir,
        Func<string, Stream> openRead,
        IReadOnlyList<string>? additionalExcludedPrefixes,
        CancellationToken scanToken,
        CancellationToken callerToken)
    {
        var baselineFiles = new Dictionary<string, BaselineFileEntry>(StringComparer.OrdinalIgnoreCase);

        try
        {
            bool completedWithoutTruncation = EnumerateTargetFiles(
                rootDir,
                (relativePath, fileInfo) =>
                {
                    string guestPath = ToGuestPath(relativePath);
                    BinaryFileVersion? fileVersion = null;
                    if (IsSystem32OrSysWow64BinaryPath(relativePath)
                        && TryReadBinaryFileVersion(openRead, fileInfo.FullName, out BinaryFileVersion parsedVersion))
                    {
                        fileVersion = parsedVersion;
                    }

                    baselineFiles[guestPath] = new BaselineFileEntry(
                        fileInfo.Length,
                        fileInfo.LastWriteTimeUtc,
                        fileVersion);
                    return true;
                },
                additionalExcludedPrefixes,
                scanToken);

            // If baseline enumeration truncated on a cap, discard the partial baseline so DiffFiles
            // safely falls back to createdAfterUtc instead of flagging unvisited baseline files as Created.
            return completedWithoutTruncation ? baselineFiles : null;
        }
        catch (OperationCanceledException) when (!callerToken.IsCancellationRequested)
        {
            return null;
        }
    }

    private static DiffFilesOutput DiffFiles(
        string activeRootDir,
        Func<string, Stream> openRead,
        Dictionary<string, BaselineFileEntry>? templateFiles,
        DateTimeOffset createdAfterUtc,
        IReadOnlyList<string>? additionalExcludedPrefixes,
        IReadOnlyDictionary<string, CopiedInBaselineEntry>? copiedInBaselineFiles,
        Func<Stream, OfflineDiskSignatureSnapshot?>? offlineSignatureInspector,
        Func<string, Stream, StaticCapabilityProfile?>? offlineStaticInspector,
        CancellationToken scanToken,
        CancellationToken callerToken)
    {
        List<TelemetryFileEvent> results = [];
        var entropiesByPath = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
        var documentHeaderLostPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var signaturesByPath = new Dictionary<string, OfflineDiskSignatureSnapshot>(StringComparer.OrdinalIgnoreCase);
        var peHeaderPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var systemVersionDowngradePaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var staticProfilesByPath = new Dictionary<string, StaticCapabilityProfile>(StringComparer.OrdinalIgnoreCase);
        var fileDiffsByPath = new Dictionary<string, OfflineDiskFileDiff>(StringComparer.OrdinalIgnoreCase);
        long sequence = 0;
        long totalHashedBytes = 0;
        long totalCopiedInHashedBytes = 0;
        long totalSignatureBytes = 0;
        int inspectedSignatureFiles = 0;
        long totalStaticInspectorBytes = 0;
        int inspectedStaticFiles = 0;
        TimeSpan elapsedStaticInspectorTime = TimeSpan.Zero;
        const int MaxOfflineSignatureFiles = 256;
        const long MaxOfflineSignatureTotalBytes = 256L * 1024 * 1024;
        DateTime thresholdUtc = createdAfterUtc.UtcDateTime;
        int unreadableFileCount = 0;
        string? firstReadError = null;

        try
        {
            _ = EnumerateTargetFiles(
                activeRootDir,
                (relativePath, fileInfo) =>
                {
                    if (results.Count >= MaxFileEvents)
                    {
                        return false;
                    }

                    string guestPath = ToGuestPath(relativePath);
                    string extension = fileInfo.Extension;
                    string? action = null;
                    string? precomputedSha256 = null;
                    double? precomputedEntropy = null;
                    bool precomputedHeaderLost = false;
                    bool precomputedIsPeHeader = false;
                    string? readError = null;
                    bool isSparse = (fileInfo.Attributes & FileAttributes.SparseFile) != 0;

                    // Filter unmodified host-copied input files from offline artifacts while still reporting
                    // copied-in files that processes inside the sandbox subsequently modified (including
                    // same-size/same-mtime in-place tampering detected via SHA-256).
                    if (copiedInBaselineFiles is not null
                        && copiedInBaselineFiles.TryGetValue(guestPath, out CopiedInBaselineEntry copiedEntry))
                    {
                        if (!string.IsNullOrWhiteSpace(copiedEntry.Sha256))
                        {
                            if (isSparse || fileInfo.Length != copiedEntry.SizeBytes)
                            {
                                action = "Modified";
                            }
                            else if (fileInfo.Length <= MaxCopiedInHashFileBytes
                                && totalCopiedInHashedBytes <= MaxTotalCopiedInHashedBytes - fileInfo.Length)
                            {
                                precomputedSha256 = TryComputeFileSha256AndEntropy(
                                    openRead,
                                    fileInfo.FullName,
                                    MaxCopiedInHashFileBytes,
                                    computeEntropy: true,
                                    extensionForMagicCheck: extension,
                                    scanToken,
                                    out long copiedHashedBytes,
                                    out precomputedEntropy,
                                    out precomputedHeaderLost,
                                    out precomputedIsPeHeader,
                                    out readError);
                                totalCopiedInHashedBytes += copiedHashedBytes;

                                if (precomputedSha256 is not null
                                    && string.Equals(precomputedSha256, copiedEntry.Sha256, StringComparison.OrdinalIgnoreCase))
                                {
                                    return true;
                                }

                                action = "Modified";
                            }
                            else
                            {
                                // Fail closed to Modified when copied-in file exceeds verification hash budget.
                                action = "Modified";
                            }
                        }
                        else
                        {
                            if (fileInfo.Length == copiedEntry.SizeBytes
                                && Math.Abs((fileInfo.LastWriteTimeUtc - copiedEntry.LastWriteTimeUtc).TotalSeconds) <= ModifiedTimestampToleranceSeconds)
                            {
                                return true;
                            }

                            action = "Modified";
                        }
                    }
                    else if (templateFiles is not null)
                    {
                        if (!templateFiles.TryGetValue(guestPath, out BaselineFileEntry baseEntry))
                        {
                            action = "Created";
                        }
                        else if (fileInfo.Length != baseEntry.SizeBytes
                            || Math.Abs((fileInfo.LastWriteTimeUtc - baseEntry.LastWriteTimeUtc).TotalSeconds) > ModifiedTimestampToleranceSeconds)
                        {
                            action = "Modified";
                        }
                    }
                    else
                    {
                        if (fileInfo.CreationTimeUtc >= thresholdUtc)
                        {
                            action = "Created";
                        }
                        else if (fileInfo.LastWriteTimeUtc >= thresholdUtc)
                        {
                            action = "Modified";
                        }
                    }

                    if (action is null)
                    {
                        return true;
                    }

                    string? sha256 = precomputedSha256;
                    double? entropy = precomputedEntropy;
                    bool headerLost = precomputedHeaderLost;
                    bool isPeHeader = precomputedIsPeHeader;
                    if (sha256 is null
                        && !isSparse
                        && fileInfo.Length >= 0
                        && fileInfo.Length <= MaxHashFileBytes
                        && totalHashedBytes + fileInfo.Length <= MaxTotalHashedBytes)
                    {
                        sha256 = TryComputeFileSha256AndEntropy(
                            openRead,
                            fileInfo.FullName,
                            MaxHashFileBytes,
                            computeEntropy: true,
                            extensionForMagicCheck: string.Equals(action, "Modified", StringComparison.OrdinalIgnoreCase)
                                ? extension
                                : null,
                            scanToken,
                            out long hashedBytes,
                            out entropy,
                            out headerLost,
                            out isPeHeader,
                            out readError);
                        totalHashedBytes += hashedBytes;
                    }

                    if (readError is not null)
                    {
                        unreadableFileCount++;
                        firstReadError ??= $"{guestPath}: {readError}";
                    }

                    bool effectiveDocumentHeaderLost = false;
                    if (entropy.HasValue)
                    {
                        entropiesByPath[guestPath] = entropy.Value;
                        if (string.Equals(action, "Modified", StringComparison.OrdinalIgnoreCase)
                            && headerLost
                            && entropy.Value >= DocumentHeaderLostEntropyThreshold)
                        {
                            effectiveDocumentHeaderLost = true;
                            documentHeaderLostPaths.Add(guestPath);
                        }
                    }

                    if (isPeHeader)
                    {
                        peHeaderPaths.Add(guestPath);
                    }

                    bool isSystemVersionDowngrade = false;
                    string? baselineVersionText = null;
                    string? activeVersionText = null;
                    if (string.Equals(action, "Modified", StringComparison.OrdinalIgnoreCase)
                        && templateFiles is not null
                        && IsSystem32OrSysWow64BinaryPath(relativePath)
                        && templateFiles.TryGetValue(guestPath, out BaselineFileEntry versionBaseline)
                        && versionBaseline.FileVersion.HasValue
                        && TryReadBinaryFileVersion(openRead, fileInfo.FullName, out BinaryFileVersion activeVersion))
                    {
                        baselineVersionText = versionBaseline.FileVersion.Value.ToString();
                        activeVersionText = activeVersion.ToString();
                        if (activeVersion.CompareTo(versionBaseline.FileVersion.Value) < 0)
                        {
                            isSystemVersionDowngrade = true;
                            systemVersionDowngradePaths.Add(guestPath);
                        }
                    }

                    OfflineDiskSignatureSnapshot? fileSignature = null;
                    if (offlineSignatureInspector is not null
                        && !isSparse
                        && (IsSignablePeExtension(extension) || isPeHeader)
                        && fileInfo.Length >= 0
                        && fileInfo.Length <= MaxHashFileBytes)
                    {
                        if (inspectedSignatureFiles < MaxOfflineSignatureFiles
                            && totalSignatureBytes + fileInfo.Length <= MaxOfflineSignatureTotalBytes)
                        {
                            inspectedSignatureFiles++;
                            totalSignatureBytes += fileInfo.Length;
                            try
                            {
                                using Stream content = openRead(fileInfo.FullName);
                                OfflineDiskSignatureSnapshot? sig = offlineSignatureInspector(content);
                                if (sig is not null)
                                {
                                    fileSignature = sig;
                                    signaturesByPath[guestPath] = sig;
                                }
                            }
                            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Win32Exception)
                            {
                                // Keep offline diff resilient when signature verification cannot inspect a locked or malformed file.
                            }
                        }
                        else
                        {
                            fileSignature = new OfflineDiskSignatureSnapshot("SkippedBudget", SignatureValid: false, Signer: null);
                            signaturesByPath[guestPath] = fileSignature;
                        }
                    }

                    StaticCapabilityProfile? staticProfile = null;
                    if (offlineStaticInspector is not null
                        && !isSparse
                        && !scanToken.IsCancellationRequested
                        && (isPeHeader || IsStaticInspectableExtension(extension))
                        && fileInfo.Length > 0
                        && fileInfo.Length <= MaxOfflineStaticInspectorTotalBytes
                        && inspectedStaticFiles < MaxOfflineStaticInspectorFiles
                        && totalStaticInspectorBytes + fileInfo.Length <= MaxOfflineStaticInspectorTotalBytes
                        && elapsedStaticInspectorTime < s_offlineStaticInspectorBudget)
                    {
                        inspectedStaticFiles++;
                        totalStaticInspectorBytes += fileInfo.Length;
                        long inspectStart = Stopwatch.GetTimestamp();
                        try
                        {
                            using Stream content = openRead(fileInfo.FullName);
                            StaticCapabilityProfile? inspected = offlineStaticInspector(fileInfo.Name, content);
                            if (inspected is not null)
                            {
                                staticProfile = inspected;
                                staticProfilesByPath[guestPath] = inspected;
                            }
                        }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or Win32Exception)
                        {
                            // Keep offline diff resilient if static inspection fails on a corrupted/inaccessible file.
                        }
                        finally
                        {
                            elapsedStaticInspectorTime += Stopwatch.GetElapsedTime(inspectStart);
                        }
                    }

                    fileDiffsByPath[guestPath] = new OfflineDiskFileDiff(
                        Path: guestPath,
                        Action: action,
                        SizeBytes: fileInfo.Length,
                        Sha256: sha256,
                        ShannonEntropy: entropy,
                        DocumentHeaderLost: effectiveDocumentHeaderLost,
                        IsPeHeader: isPeHeader,
                        IsSystemVersionDowngrade: isSystemVersionDowngrade,
                        BaselineFileVersion: baselineVersionText,
                        ActiveFileVersion: activeVersionText,
                        Signature: fileSignature,
                        StaticProfile: staticProfile);

                    DateTime timestampUtc = DateTime.SpecifyKind(fileInfo.LastWriteTimeUtc, DateTimeKind.Utc);
                    results.Add(new TelemetryFileEvent(
                        Sequence: ++sequence,
                        TimestampUtc: new DateTimeOffset(timestampUtc),
                        Action: action,
                        Path: guestPath,
                        ProcessName: null,
                        ProcessId: 0,
                        SizeBytes: fileInfo.Length,
                        Sha256: sha256,
                        CanExtract: true,
                        Source: TelemetrySource.DiskDiff));

                    return results.Count < MaxFileEvents;
                },
                additionalExcludedPrefixes,
                scanToken);
        }
        catch (OperationCanceledException) when (!callerToken.IsCancellationRequested)
        {
            // Bound offline diff runtime on pathological guest directory trees and return events collected so far.
        }

        // Detect deleted baseline user documents so host-verified mass document deletion rules fire reliably.
        if (templateFiles is not null && !scanToken.IsCancellationRequested && results.Count < MaxFileEvents)
        {
            DateTimeOffset deletedTimestamp = DateTimeOffset.UtcNow;
            foreach ((string baseGuestPath, BaselineFileEntry baseEntry) in templateFiles)
            {
                if (scanToken.IsCancellationRequested || results.Count >= MaxFileEvents)
                {
                    break;
                }

                if (fileDiffsByPath.ContainsKey(baseGuestPath)
                    || !IsDeletedUserDocumentCandidatePath(baseGuestPath))
                {
                    continue;
                }

                string relPath = baseGuestPath.Length > 3 && baseGuestPath[1] == ':' && baseGuestPath[2] == '\\'
                    ? baseGuestPath[3..]
                    : baseGuestPath.TrimStart('\\');
                if (relPath.Length == 0 || ContainsReparsePointInRelativePath(activeRootDir, relPath))
                {
                    continue;
                }

                string activeFullPath = Path.Combine(activeRootDir, relPath);
                if (File.Exists(activeFullPath))
                {
                    continue;
                }

                fileDiffsByPath[baseGuestPath] = new OfflineDiskFileDiff(
                    Path: baseGuestPath,
                    Action: "Deleted",
                    SizeBytes: baseEntry.SizeBytes,
                    Sha256: null,
                    ShannonEntropy: null,
                    DocumentHeaderLost: false,
                    IsPeHeader: false,
                    IsSystemVersionDowngrade: false);

                results.Add(new TelemetryFileEvent(
                    Sequence: ++sequence,
                    TimestampUtc: deletedTimestamp,
                    Action: "Deleted",
                    Path: baseGuestPath,
                    ProcessName: null,
                    ProcessId: 0,
                    SizeBytes: baseEntry.SizeBytes,
                    Sha256: null,
                    CanExtract: false,
                    Source: TelemetrySource.DiskDiff));
            }
        }

        return new DiffFilesOutput(
            results,
            entropiesByPath,
            documentHeaderLostPaths,
            signaturesByPath,
            peHeaderPaths,
            systemVersionDowngradePaths,
            staticProfilesByPath,
            fileDiffsByPath,
            unreadableFileCount,
            firstReadError);
    }

    private static bool IsDeletedUserDocumentCandidatePath(string guestPath)
    {
        if (string.IsNullOrWhiteSpace(guestPath)
            || !guestPath.StartsWith(@"C:\Users\", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        bool inUserDocFolder = guestPath.Contains(@"\Desktop\", StringComparison.OrdinalIgnoreCase)
            || guestPath.Contains(@"\Documents\", StringComparison.OrdinalIgnoreCase)
            || guestPath.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase)
            || guestPath.Contains(@"\OneDrive\", StringComparison.OrdinalIgnoreCase)
            || guestPath.Contains(@"\Pictures\", StringComparison.OrdinalIgnoreCase);
        if (!inUserDocFolder)
        {
            return false;
        }

        string ext = Path.GetExtension(guestPath);
        return ext.Equals(".csv", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".db", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".doc", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".docx", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".jpg", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".odt", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".pdf", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".png", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".ppt", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".pptx", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".rtf", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".sql", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".txt", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".xls", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".xlsx", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".zip", StringComparison.OrdinalIgnoreCase);
    }

    private static bool EnumerateTargetFiles(
        string volumeRoot,
        Func<string, FileInfo, bool> onFile,
        IReadOnlyList<string>? additionalExcludedPrefixes,
        CancellationToken cancellationToken)
    {
        string normalizedRoot = Path.TrimEndingDirectorySeparator(volumeRoot);

        // Targeted top-level check for critical Windows system binaries (accessibility backdoors,
        // cmd.exe, amsi.dll, ntdll.dll) without recursing into System32/SysWOW64/WinSxS.
        for (int d = 0; d < s_criticalSystemBinaryDirectories.Length; d++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string relativeDir = s_criticalSystemBinaryDirectories[d];
            if (ContainsReparsePointInRelativePath(volumeRoot, relativeDir))
            {
                continue;
            }

            string dirPath = Path.Combine(volumeRoot, relativeDir);
            if (!Directory.Exists(dirPath))
            {
                continue;
            }

            for (int f = 0; f < s_criticalSystemBinaryNames.Length; f++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string relativeFile = Path.Combine(relativeDir, s_criticalSystemBinaryNames[f]);
                if (ShouldSkipRelativePath(relativeFile, additionalExcludedPrefixes))
                {
                    continue;
                }

                string fullFilePath = Path.Combine(volumeRoot, relativeFile);
                try
                {
                    if (!File.Exists(fullFilePath))
                    {
                        continue;
                    }

                    var fileInfo = new FileInfo(fullFilePath);
                    if ((fileInfo.Attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        continue;
                    }

                    if (!onFile(relativeFile, fileInfo))
                    {
                        return true;
                    }
                }
                catch (IOException)
                {
                    // Skip inaccessible or transient system files.
                }
                catch (UnauthorizedAccessException)
                {
                    // Skip protected system files.
                }
            }
        }

        var rootQueues = new List<Queue<(string DirPath, int Depth)>>(s_scanFolders.Length);

        for (int i = 0; i < s_scanFolders.Length; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (ContainsReparsePointInRelativePath(volumeRoot, s_scanFolders[i]))
            {
                continue;
            }

            string folderPath = Path.Combine(volumeRoot, s_scanFolders[i]);
            if (!Directory.Exists(folderPath))
            {
                continue;
            }

            var queue = new Queue<(string DirPath, int Depth)>();
            queue.Enqueue((folderPath, 0));
            rootQueues.Add(queue);
        }

        int scannedDirectories = 0;
        bool truncated = false;

        while (true)
        {
            bool anyDequeued = false;
            for (int q = 0; q < rootQueues.Count; q++)
            {
                Queue<(string DirPath, int Depth)> queue = rootQueues[q];
                if (queue.Count == 0)
                {
                    continue;
                }

                anyDequeued = true;
                cancellationToken.ThrowIfCancellationRequested();
                if (scannedDirectories >= MaxScannedDirectories)
                {
                    return false;
                }

                (string currentDir, int currentDepth) = queue.Dequeue();
                scannedDirectories++;

                try
                {
                    FileAttributes dirAttrs = File.GetAttributes(currentDir);
                    if ((dirAttrs & FileAttributes.ReparsePoint) != 0)
                    {
                        continue;
                    }
                }
                catch (IOException)
                {
                    continue;
                }
                catch (UnauthorizedAccessException)
                {
                    continue;
                }

                try
                {
                    foreach (string filePath in Directory.EnumerateFiles(currentDir, "*", s_safeEnumOptions))
                    {
                        cancellationToken.ThrowIfCancellationRequested();

                        string relativePath = Path.GetRelativePath(normalizedRoot, filePath);
                        if (ShouldSkipRelativePath(relativePath, additionalExcludedPrefixes))
                        {
                            continue;
                        }

                        try
                        {
                            var fileInfo = new FileInfo(filePath);
                            if ((fileInfo.Attributes & FileAttributes.ReparsePoint) != 0)
                            {
                                continue;
                            }

                            if (!onFile(relativePath, fileInfo))
                            {
                                return !truncated;
                            }
                        }
                        catch (IOException)
                        {
                            // Skip inaccessible or transient files.
                        }
                        catch (UnauthorizedAccessException)
                        {
                            // Skip protected files.
                        }
                    }

                    if (currentDepth < MaxDirectoryDepth)
                    {
                        int childSubdirs = 0;
                        foreach (string subDir in Directory.EnumerateDirectories(currentDir, "*", s_safeEnumOptions))
                        {
                            cancellationToken.ThrowIfCancellationRequested();

                            string relativeSubDir = Path.GetRelativePath(normalizedRoot, subDir);
                            if (ShouldSkipRelativePath(relativeSubDir + @"\", additionalExcludedPrefixes))
                            {
                                continue;
                            }

                            if (childSubdirs >= MaxSubdirsPerDirectory || queue.Count >= MaxQueuedPerRoot)
                            {
                                truncated = true;
                                break;
                            }

                            childSubdirs++;
                            queue.Enqueue((subDir, currentDepth + 1));
                        }
                    }
                }
                catch (IOException)
                {
                    // Skip unreadable directories.
                }
                catch (UnauthorizedAccessException)
                {
                    // Skip protected directories.
                }
            }

            if (!anyDequeued)
            {
                break;
            }
        }

        return !truncated;
    }

    private static string ToGuestPath(string relativePath)
    {
        return @"C:\" + relativePath.Replace('/', '\\').TrimStart('\\');
    }

    internal static double ComputeShannonEntropy(ReadOnlySpan<long> byteCounts, long totalBytes)
    {
        if (totalBytes <= 0 || byteCounts.Length < 256)
        {
            return 0.0;
        }

        double entropy = 0.0;
        double invTotal = 1.0 / totalBytes;
        for (int b = 0; b < 256; b++)
        {
            long count = byteCounts[b];
            if (count > 0)
            {
                double probability = count * invTotal;
                entropy -= probability * Math.Log2(probability);
            }
        }

        return Math.Clamp(entropy, 0.0, 8.0);
    }

    private static bool IsSignablePeExtension(string? extension) =>
        !string.IsNullOrEmpty(extension)
        && (extension.Equals(".exe", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".dll", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".sys", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".ocx", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".cpl", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".scr", StringComparison.OrdinalIgnoreCase));

    private static bool IsStaticInspectableExtension(string? extension) =>
        IsSignablePeExtension(extension)
        || (!string.IsNullOrEmpty(extension)
            && (extension.Equals(".msi", StringComparison.OrdinalIgnoreCase)
                || extension.Equals(".lnk", StringComparison.OrdinalIgnoreCase)
                || extension.Equals(".ps1", StringComparison.OrdinalIgnoreCase)
                || extension.Equals(".psm1", StringComparison.OrdinalIgnoreCase)
                || extension.Equals(".psd1", StringComparison.OrdinalIgnoreCase)
                || extension.Equals(".bat", StringComparison.OrdinalIgnoreCase)
                || extension.Equals(".cmd", StringComparison.OrdinalIgnoreCase)
                || extension.Equals(".vbs", StringComparison.OrdinalIgnoreCase)
                || extension.Equals(".vbe", StringComparison.OrdinalIgnoreCase)
                || extension.Equals(".js", StringComparison.OrdinalIgnoreCase)
                || extension.Equals(".jse", StringComparison.OrdinalIgnoreCase)
                || extension.Equals(".hta", StringComparison.OrdinalIgnoreCase)
                || extension.Equals(".wsf", StringComparison.OrdinalIgnoreCase)
                || extension.Equals(".wsh", StringComparison.OrdinalIgnoreCase)
                || extension.Equals(".doc", StringComparison.OrdinalIgnoreCase)
                || extension.Equals(".docm", StringComparison.OrdinalIgnoreCase)
                || extension.Equals(".docx", StringComparison.OrdinalIgnoreCase)
                || extension.Equals(".xls", StringComparison.OrdinalIgnoreCase)
                || extension.Equals(".xlsm", StringComparison.OrdinalIgnoreCase)
                || extension.Equals(".xlsx", StringComparison.OrdinalIgnoreCase)
                || extension.Equals(".ppt", StringComparison.OrdinalIgnoreCase)
                || extension.Equals(".pptm", StringComparison.OrdinalIgnoreCase)
                || extension.Equals(".pptx", StringComparison.OrdinalIgnoreCase)
                || extension.Equals(".rtf", StringComparison.OrdinalIgnoreCase)
                || extension.Equals(".pdf", StringComparison.OrdinalIgnoreCase)));

    internal static bool IsSystem32OrSysWow64BinaryPath(string? relativeOrGuestPath)
    {
        if (string.IsNullOrWhiteSpace(relativeOrGuestPath))
        {
            return false;
        }

        string normalized = NormalizeGuestPathToVolumeRelative(relativeOrGuestPath);
        bool inSystemDir = normalized.StartsWith(@"Windows\System32\", StringComparison.OrdinalIgnoreCase)
            || normalized.StartsWith(@"Windows\SysWOW64\", StringComparison.OrdinalIgnoreCase);
        return inSystemDir && IsSignablePeExtension(Path.GetExtension(normalized));
    }

    private static bool TryReadBinaryFileVersion(
        Func<string, Stream> openRead,
        string fullFilePath,
        out BinaryFileVersion version)
    {
        version = default;
        if (string.IsNullOrWhiteSpace(fullFilePath))
        {
            return false;
        }

        // Parse VS_FIXEDFILEINFO purely in managed code over a bounded RT_VERSION read
        // instead of Win32 FileVersionInfo.GetVersionInfo (FILE_VER_GET_LOCALISED), so
        // LocalSystem never follows untrusted guest .mui companion symlinks to SMB or host paths.
        try
        {
            using Stream content = openRead(fullFilePath);
            if (!PeStaticInspector.TryReadFixedFileVersion(
                content,
                out int major,
                out int minor,
                out int build,
                out int revision))
            {
                return false;
            }

            version = new BinaryFileVersion(major, minor, build, revision);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    internal static bool HasPeHeaderMagic(ReadOnlySpan<byte> leadingBytes)
    {
        if (leadingBytes.Length < 0x40
            || leadingBytes[0] != (byte)'M'
            || leadingBytes[1] != (byte)'Z')
        {
            return false;
        }

        int peOffset = BinaryPrimitives.ReadInt32LittleEndian(leadingBytes.Slice(0x3C, 4));
        if (peOffset < 4 || peOffset > leadingBytes.Length - 4)
        {
            return false;
        }

        return leadingBytes[peOffset] == (byte)'P'
            && leadingBytes[peOffset + 1] == (byte)'E'
            && leadingBytes[peOffset + 2] == 0
            && leadingBytes[peOffset + 3] == 0;
    }

    internal static bool IsDocumentMagicDestroyed(string? extension, ReadOnlySpan<byte> header)
    {
        if (string.IsNullOrEmpty(extension) || header.Length < 4)
        {
            return false;
        }

        if (extension.Equals(".pdf", StringComparison.OrdinalIgnoreCase))
        {
            return header.Length < 5
                || header[0] != (byte)'%'
                || header[1] != (byte)'P'
                || header[2] != (byte)'D'
                || header[3] != (byte)'F'
                || header[4] != (byte)'-';
        }

        if (extension.Equals(".docx", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".xlsx", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".pptx", StringComparison.OrdinalIgnoreCase))
        {
            bool isZipMagic = header[0] == 0x50 && header[1] == 0x4B
                && ((header[2] == 0x03 && header[3] == 0x04)
                    || (header[2] == 0x05 && header[3] == 0x06)
                    || (header[2] == 0x07 && header[3] == 0x08));
            // MS-OFFCRYPTO password-protected OOXML documents are validly wrapped in OLE2 Compound Documents.
            bool isOleEncryptedOoxml = header[0] == 0xD0 && header[1] == 0xCF && header[2] == 0x11 && header[3] == 0xE0;
            return !isZipMagic && !isOleEncryptedOoxml;
        }

        if (extension.Equals(".zip", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".odt", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".ods", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".odp", StringComparison.OrdinalIgnoreCase))
        {
            bool isZipMagic = header[0] == 0x50 && header[1] == 0x4B
                && ((header[2] == 0x03 && header[3] == 0x04)
                    || (header[2] == 0x05 && header[3] == 0x06)
                    || (header[2] == 0x07 && header[3] == 0x08));
            return !isZipMagic;
        }

        if (extension.Equals(".png", StringComparison.OrdinalIgnoreCase))
        {
            return header.Length < 8
                || header[0] != 0x89
                || header[1] != 0x50
                || header[2] != 0x4E
                || header[3] != 0x47
                || header[4] != 0x0D
                || header[5] != 0x0A
                || header[6] != 0x1A
                || header[7] != 0x0A;
        }

        if (extension.Equals(".jpg", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".jpeg", StringComparison.OrdinalIgnoreCase))
        {
            return header[0] != 0xFF || header[1] != 0xD8 || header[2] != 0xFF;
        }

        if (extension.Equals(".rtf", StringComparison.OrdinalIgnoreCase))
        {
            return header.Length < 5
                || header[0] != (byte)'{'
                || header[1] != (byte)'\\'
                || header[2] != (byte)'r'
                || header[3] != (byte)'t'
                || header[4] != (byte)'f';
        }

        if (extension.Equals(".doc", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".xls", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".ppt", StringComparison.OrdinalIgnoreCase))
        {
            bool isOle = header[0] == 0xD0 && header[1] == 0xCF && header[2] == 0x11 && header[3] == 0xE0;
            bool isRtf = header.Length >= 5
                && header[0] == (byte)'{'
                && header[1] == (byte)'\\'
                && header[2] == (byte)'r'
                && header[3] == (byte)'t'
                && header[4] == (byte)'f';
            bool isZip = header[0] == 0x50 && header[1] == 0x4B && header[2] == 0x03 && header[3] == 0x04;
            return !isOle && !isRtf && !isZip;
        }

        return false;
    }

    private static FileStream OpenFile(string path) => new(
        path,
        FileMode.Open,
        FileAccess.Read,
        FileShare.ReadWrite | FileShare.Delete);

    private static string? TryComputeFileSha256AndEntropy(
        Func<string, Stream> openRead,
        string filePath,
        long maxBytes,
        bool computeEntropy,
        string? extensionForMagicCheck,
        CancellationToken cancellationToken,
        out long bytesReadTotal,
        out double? shannonEntropy,
        out bool documentHeaderLost,
        out bool isPeHeader,
        out string? readError)
    {
        readError = null;
        bytesReadTotal = 0;
        shannonEntropy = null;
        documentHeaderLost = false;
        isPeHeader = false;
        try
        {
            using Stream stream = openRead(filePath);
            using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            Span<long> byteCounts = stackalloc long[256];
            Span<byte> headerBytes = stackalloc byte[8];
            Span<byte> peLeadingBytes = stackalloc byte[4096];
            int headerLength = 0;
            int peLeadingLength = 0;
            bool peCheckedOnFirstChunk = false;
            byte[] buffer = new byte[65536];
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int read = stream.Read(buffer, 0, buffer.Length);
                if (read <= 0)
                {
                    break;
                }

                if (bytesReadTotal == 0 && read >= peLeadingBytes.Length)
                {
                    isPeHeader = HasPeHeaderMagic(buffer.AsSpan(0, read));
                    peCheckedOnFirstChunk = true;
                }
                else if (!peCheckedOnFirstChunk && peLeadingLength < peLeadingBytes.Length)
                {
                    int toCopyPe = Math.Min(peLeadingBytes.Length - peLeadingLength, read);
                    buffer.AsSpan(0, toCopyPe).CopyTo(peLeadingBytes[peLeadingLength..]);
                    peLeadingLength += toCopyPe;
                }

                if (headerLength < headerBytes.Length)
                {
                    int toCopy = Math.Min(headerBytes.Length - headerLength, read);
                    buffer.AsSpan(0, toCopy).CopyTo(headerBytes[headerLength..]);
                    headerLength += toCopy;
                }

                bytesReadTotal += read;
                if (bytesReadTotal > maxBytes)
                {
                    return null;
                }

                hasher.AppendData(buffer, 0, read);
                if (computeEntropy)
                {
                    for (int i = 0; i < read; i++)
                    {
                        byteCounts[buffer[i]]++;
                    }
                }
            }

            if (!peCheckedOnFirstChunk && peLeadingLength >= 0x40)
            {
                isPeHeader = HasPeHeaderMagic(peLeadingBytes[..peLeadingLength]);
            }

            if (computeEntropy)
            {
                shannonEntropy = ComputeShannonEntropy(byteCounts, bytesReadTotal);
            }

            if (!string.IsNullOrEmpty(extensionForMagicCheck) && headerLength > 0)
            {
                documentHeaderLost = IsDocumentMagicDestroyed(extensionForMagicCheck, headerBytes[..headerLength]);
            }

            return Convert.ToHexStringLower(hasher.GetHashAndReset());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            readError = ex.Message;
            return null;
        }
    }
}
