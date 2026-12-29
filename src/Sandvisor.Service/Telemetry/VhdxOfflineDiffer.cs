using System.Security.Cryptography;
using Sandvisor.Core.Models;
using Sandvisor.Core.Storage;

namespace Sandvisor.Service.Orchestration;

internal sealed record OfflineDiffResult(
    IReadOnlyList<TelemetryFileEvent> Files,
    bool GuestAgentBinaryTampered = false,
    string? GuestAgentBinaryTamperDetail = null,
    string? ObservedGuestAgentSha256 = null,
    IReadOnlyList<OfflineRegistryDiffEntry>? RegistryChanges = null,
    bool GuestAgentServiceTampered = false,
    string? GuestAgentServiceTamperDetail = null,
    IReadOnlyDictionary<string, double>? FileEntropiesByPath = null,
    InstallerObservations? Installer = null)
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
}

/// <summary>
/// Performs strictly read-only offline VHDX filesystem diffing against a sandbox's
/// parent template (or creation timestamp fallback) without writing a single byte
/// to <c>active.vhdx</c>.
/// </summary>
internal sealed class VhdxOfflineDiffer
{
    private sealed record TemplateProfile(string GuestPath, long SizeBytes, string Sha256, string PrefixKind, double Entropy);
    private readonly record struct BaselineFileEntry(
        long SizeBytes, DateTime LastWriteTimeUtc, TemplateProfile? Profile = null);
    private sealed record TemplateVerification(string RelativePath, FileInfo File, TemplateProfile Original);

    private sealed class FileScan
    {
        public List<TelemetryFileEvent> Files { get; } = [];
        public Dictionary<string, double> EntropiesByPath { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<TemplateVerification> Pending { get; } = [];

        public void Add(string guestPath, FileInfo fileInfo, string action, string? sha256, long observedLength,
            string? prefixKind, double? entropy, TemplateProfile? original)
        {
            if (entropy.HasValue)
            {
                EntropiesByPath[guestPath] = entropy.Value;
            }

            DateTime timestampUtc = DateTime.SpecifyKind(fileInfo.LastWriteTimeUtc, DateTimeKind.Utc);
            Files.Add(new TelemetryFileEvent(
                Sequence: Files.Count + 1,
                TimestampUtc: new DateTimeOffset(timestampUtc),
                Action: action,
                Path: guestPath,
                ProcessName: null,
                ProcessId: 0,
                SizeBytes: fileInfo.Length,
                Sha256: sha256,
                CanExtract: true,
                Source: TelemetrySource.DiskDiff)
            {
                OfflineProfile = sha256 is not null && observedLength == fileInfo.Length
                    && prefixKind is not null && entropy is double measured
                    ? new OfflineFileProfile(prefixKind, measured, original?.PrefixKind, original?.SizeBytes,
                        original?.Entropy, original?.Sha256)
                    : null,
            });
        }
    }

    private const int MaxFileEvents = 5000;
    private const int MaxTemplateProfiles = 128;
    internal const long MaxTemplateProfileBytes = 8L * 1024 * 1024;
    private const long MaxTotalTemplateProfileBytes = 32L * 1024 * 1024;
    private const long MaxHashFileBytes = 64L * 1024 * 1024;
    private const long MaxTotalHashedBytes = 512L * 1024 * 1024;
    private const long MaxCopiedInHashFileBytes = 512L * 1024 * 1024;
    private const long MaxTotalCopiedInHashedBytes = 1024L * 1024 * 1024;
    private const int MaxScannedDirectories = 25_000;
    private const int MaxQueuedPerRoot = 8_192;
    private const int MaxSubdirsPerDirectory = 2_048;
    private const int MaxDirectoryDepth = 32;
    private const double ModifiedTimestampToleranceSeconds = 2.0;

    private static readonly TimeSpan s_baselineScanTimeout = TimeSpan.FromSeconds(20);
    private static readonly TimeSpan s_activeDiffScanTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan s_templateVerificationTimeout = TimeSpan.FromSeconds(2);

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
                        () => CaptureBaseline(templateMount.VolumeRootPath, additionalExcludedPrefixes,
                            guestAgentServiceName, includeRegistryDiff, baselineTimeoutCts.Token, cancellationToken),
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
                FileScan scan = DiffFiles(
                    activeMount.VolumeRootPath,
                    baselineFiles,
                    createdAfterUtc,
                    additionalExcludedPrefixes,
                    copiedInBaselineFiles,
                    activeDiffTimeoutCts.Token,
                    cancellationToken);

                return BuildForensicDiffResult(
                    activeMount.VolumeRootPath,
                    scan,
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
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(activeRootDir);

        Dictionary<string, BaselineFileEntry>? baselineFiles = null;
        OfflineRegistryHiveDiffer.VolumeRegistrySnapshot? baselineRegistrySnapshot = null;
        if (!string.IsNullOrWhiteSpace(templateRootDir) && Directory.Exists(templateRootDir))
        {
            using var baselineTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            baselineTimeoutCts.CancelAfter(s_baselineScanTimeout);
            (baselineFiles, baselineRegistrySnapshot) = CaptureBaseline(templateRootDir, additionalExcludedPrefixes,
                guestAgentServiceName, includeRegistryDiff, baselineTimeoutCts.Token, cancellationToken);
        }

        using var activeDiffTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        activeDiffTimeoutCts.CancelAfter(s_activeDiffScanTimeout);

        FileScan scan = DiffFiles(
            activeRootDir,
            baselineFiles,
            createdAfterUtc,
            additionalExcludedPrefixes,
            copiedInBaselineFiles,
            activeDiffTimeoutCts.Token,
            cancellationToken);

        return BuildForensicDiffResult(
            activeRootDir,
            scan,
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
        FileScan scan,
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
                guestAgentExecutablePath,
                expectedGuestAgentSha256,
                scanToken);
        }

        IReadOnlyList<OfflineRegistryDiffEntry>? registryChanges = null;
        InstallerObservations? installer = null;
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
                installer = activeRegistry.Installer?.Compare(baselineRegistrySnapshot?.Installer);
                serviceTampered = regDiff.GuestAgentServiceTampered;
                serviceTamperDetail = regDiff.GuestAgentServiceTamperDetail;
            }
        }

        VerifyMatchingMetadata(activeVolumeRoot, scan, scanToken, callerToken);
        return new OfflineDiffResult(
            Files: scan.Files,
            GuestAgentBinaryTampered: binaryTampered,
            GuestAgentBinaryTamperDetail: binaryTamperDetail,
            ObservedGuestAgentSha256: observedSha256,
            RegistryChanges: registryChanges,
            Installer: installer,
            GuestAgentServiceTampered: serviceTampered,
            GuestAgentServiceTamperDetail: serviceTamperDetail,
            FileEntropiesByPath: scan.EntropiesByPath.Count > 0 ? scan.EntropiesByPath : null);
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
            fullPath,
            MaxHashFileBytes,
            computeEntropy: false,
            cancellationToken,
            out _,
            out _,
            out _);
        if (string.IsNullOrWhiteSpace(actualSha256))
        {
            return (
                true,
                $"GuestAgent binary '{guestAgentExecutablePath}' could not be hashed on the offline sandbox disk.",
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

    private static bool IsPriorityUserFile(string guestPath)
    {
        // The caller has already restricted this to C:\Users\. Look only at the
        // first directory below the user so a nested download cannot take its place.
        int separator = guestPath.IndexOf('\\', @"C:\Users\".Length);
        if (separator < 0)
        {
            return false;
        }

        ReadOnlySpan<char> relative = guestPath.AsSpan(separator + 1);
        return relative.StartsWith(@"Documents\", StringComparison.OrdinalIgnoreCase)
            || relative.StartsWith(@"Desktop\", StringComparison.OrdinalIgnoreCase)
            || relative.StartsWith(@"Pictures\", StringComparison.OrdinalIgnoreCase);
    }

    private static (Dictionary<string, BaselineFileEntry>? Files,
        OfflineRegistryHiveDiffer.VolumeRegistrySnapshot? Registry) CaptureBaseline(
        string rootDir,
        IReadOnlyList<string>? additionalExcludedPrefixes,
        string? guestAgentServiceName,
        bool includeRegistryDiff,
        CancellationToken scanToken,
        CancellationToken callerToken)
    {
        var baselineFiles = new Dictionary<string, BaselineFileEntry>(StringComparer.OrdinalIgnoreCase);
        // Each tier holds at most one sample's worth of descriptors. Charge the shared
        // hash budget only after enumeration, even if a large Downloads folder came first.
        var preferred = new Dictionary<string, (string RelativePath, FileInfo File)>(StringComparer.OrdinalIgnoreCase);
        var other = new Dictionary<string, (string RelativePath, FileInfo File)>(StringComparer.OrdinalIgnoreCase);
        bool completedWithoutTruncation = false;

        try
        {
            completedWithoutTruncation = EnumerateTargetFiles(
                rootDir,
                (relativePath, fileInfo) =>
                {
                    string guestPath = ToGuestPath(relativePath);
                    var entry = new BaselineFileEntry(fileInfo.Length, fileInfo.LastWriteTimeUtc);
                    if (!baselineFiles.TryAdd(guestPath, entry))
                    {
                        // A case-sensitive directory can have multiple paths under one comparison key.
                        preferred.Remove(guestPath);
                        other.Remove(guestPath);
                        baselineFiles[guestPath] = entry;
                    }
                    else if (entry.SizeBytes is >= 8 and <= MaxTemplateProfileBytes
                        && guestPath.StartsWith(@"C:\Users\", StringComparison.OrdinalIgnoreCase)
                        && !guestPath.Contains(@"\AppData\", StringComparison.OrdinalIgnoreCase)
                        && (fileInfo.Attributes & FileAttributes.SparseFile) == 0)
                    {
                        Dictionary<string, (string RelativePath, FileInfo File)> tier =
                            IsPriorityUserFile(guestPath) ? preferred : other;
                        if (tier.Count < MaxTemplateProfiles)
                        {
                            tier.Add(guestPath, (relativePath, fileInfo));
                        }
                    }

                    return true;
                },
                additionalExcludedPrefixes,
                scanToken);
        }
        catch (OperationCanceledException) when (!callerToken.IsCancellationRequested)
        {
            // An incomplete baseline cannot establish whether an unvisited path is new.
        }

        OfflineRegistryHiveDiffer.VolumeRegistrySnapshot? registry = includeRegistryDiff
            ? CaptureRegistrySnapshotBestEffort(rootDir, guestAgentServiceName, scanToken, callerToken)
            : null;
        if (!completedWithoutTruncation)
        {
            return (null, registry);
        }

        // Use only the time left on the existing read-only template mount. No path supplied by
        // the active disk is ever opened on the parent, and a timeout preserves completed metadata.
        try
        {
            long remainingBytes = MaxTotalTemplateProfileBytes;
            int attempts = 0;
            foreach (KeyValuePair<string, (string RelativePath, FileInfo File)> candidate in preferred.Concat(other))
            {
                scanToken.ThrowIfCancellationRequested();
                if (attempts >= MaxTemplateProfiles)
                {
                    break;
                }

                string path = candidate.Key;
                (string relativePath, FileInfo file) = candidate.Value;
                BaselineFileEntry entry = baselineFiles[path];
                if (entry.SizeBytes > remainingBytes || ContainsReparsePointInRelativePath(rootDir, relativePath))
                {
                    continue;
                }

                attempts++;
                remainingBytes -= entry.SizeBytes;
                string? hash = TryComputeFileSha256AndEntropy(file.FullName, entry.SizeBytes, true, scanToken,
                    out long length, out double? entropy, out string? prefix);
                if (hash is not null && length == entry.SizeBytes && entropy is double measured && prefix is not null)
                {
                    baselineFiles[path] = entry with { Profile = new TemplateProfile(path, length, hash, prefix, measured) };
                }
            }
        }
        catch (OperationCanceledException) when (!callerToken.IsCancellationRequested)
        {
            // A partially read file has no profile.
        }

        return (baselineFiles, registry);
    }

    private static FileScan DiffFiles(
        string activeRootDir,
        Dictionary<string, BaselineFileEntry>? templateFiles,
        DateTimeOffset createdAfterUtc,
        IReadOnlyList<string>? additionalExcludedPrefixes,
        IReadOnlyDictionary<string, CopiedInBaselineEntry>? copiedInBaselineFiles,
        CancellationToken scanToken,
        CancellationToken callerToken)
    {
        var scan = new FileScan();
        long totalHashedBytes = 0;
        long totalCopiedInHashedBytes = 0;
        DateTime thresholdUtc = createdAfterUtc.UtcDateTime;

        try
        {
            _ = EnumerateTargetFiles(
                activeRootDir,
                (relativePath, fileInfo) =>
                {
                    if (scan.Files.Count >= MaxFileEvents)
                    {
                        return false;
                    }

                    string guestPath = ToGuestPath(relativePath);
                    string? action = null;
                    string? precomputedSha256 = null;
                    double? precomputedEntropy = null;
                    string? prefixKind = null;
                    TemplateProfile? original = null;
                    long observedLength = 0;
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
                                    fileInfo.FullName,
                                    MaxCopiedInHashFileBytes,
                                    computeEntropy: true,
                                    scanToken,
                                    out long copiedHashedBytes,
                                    out precomputedEntropy,
                                    out prefixKind);
                                observedLength = copiedHashedBytes;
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
                        else
                        {
                            if (baseEntry.Profile is { } prior && prior.GuestPath.Equals(guestPath, StringComparison.Ordinal))
                            {
                                original = prior;
                            }

                            if (fileInfo.Length != baseEntry.SizeBytes
                                || Math.Abs((fileInfo.LastWriteTimeUtc - baseEntry.LastWriteTimeUtc).TotalSeconds) > ModifiedTimestampToleranceSeconds)
                            {
                                action = "Modified";
                            }
                            else if (original is not null && !isSparse && scan.Pending.Count < MaxTemplateProfiles)
                            {
                                scan.Pending.Add(new TemplateVerification(relativePath, fileInfo, original));
                            }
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
                    if (sha256 is null
                        && !isSparse
                        && fileInfo.Length >= 0
                        && fileInfo.Length <= MaxHashFileBytes
                        && totalHashedBytes + fileInfo.Length <= MaxTotalHashedBytes)
                    {
                        sha256 = TryComputeFileSha256AndEntropy(
                            fileInfo.FullName,
                            MaxHashFileBytes,
                            computeEntropy: true,
                            scanToken,
                            out long hashedBytes,
                            out entropy,
                            out prefixKind);
                        observedLength = hashedBytes;
                        totalHashedBytes += hashedBytes;
                    }

                    scan.Add(guestPath, fileInfo, action, sha256, observedLength, prefixKind, entropy, original);
                    return scan.Files.Count < MaxFileEvents;
                },
                additionalExcludedPrefixes,
                scanToken);
        }
        catch (OperationCanceledException) when (!callerToken.IsCancellationRequested)
        {
            // Bound offline diff runtime on pathological guest directory trees and return events collected so far.
        }

        return scan;
    }

    private static void VerifyMatchingMetadata(
        string activeRoot, FileScan scan, CancellationToken scanToken, CancellationToken callerToken)
    {
        if (scan.Pending.Count == 0 || scan.Files.Count >= MaxFileEvents)
        {
            return;
        }

        // Ordinary file, binary and registry checks have already run. Recheck only the
        // bounded template sample, within the remaining active timer and a shorter sublimit.
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(scanToken);
        timeout.CancelAfter(s_templateVerificationTimeout);
        long remainingBytes = MaxTotalTemplateProfileBytes;
        try
        {
            foreach (TemplateVerification pending in scan.Pending.OrderByDescending(p => IsPriorityUserFile(p.Original.GuestPath)))
            {
                timeout.Token.ThrowIfCancellationRequested();
                if (scan.Files.Count >= MaxFileEvents)
                {
                    break;
                }

                TemplateProfile original = pending.Original;
                if (original.SizeBytes > remainingBytes || ContainsReparsePointInRelativePath(activeRoot, pending.RelativePath))
                {
                    continue;
                }

                remainingBytes -= original.SizeBytes;
                string? hash = TryComputeFileSha256AndEntropy(pending.File.FullName, original.SizeBytes, true,
                    timeout.Token, out long length, out double? entropy, out string? prefix);
                if (length == original.SizeBytes && hash is not null && prefix is not null && entropy.HasValue
                    && !hash.Equals(original.Sha256, StringComparison.OrdinalIgnoreCase))
                {
                    scan.Add(original.GuestPath, pending.File, "Modified", hash, length, prefix, entropy, original);
                }
            }
        }
        catch (OperationCanceledException) when (!callerToken.IsCancellationRequested)
        {
            // An incomplete comparison cannot establish a modification.
        }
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

    // Signatures are hints only. Never decompress, render or interpret a guest file.
    private static string ClassifyPrefix(ReadOnlySpan<byte> prefix) => prefix switch
    {
        [0x50, 0x4B, 0x03, 0x04, ..] => "zip",
        [0x25, 0x50, 0x44, 0x46, 0x2D, ..] => "pdf",
        [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A] => "png",
        [0xFF, 0xD8, 0xFF, ..] => "jpeg",
        [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1] => "compound",
        [0x4D, 0x5A, ..] => "mz",
        _ => "unrecognized",
    };

    private static string? TryComputeFileSha256AndEntropy(
        string filePath,
        long maxBytes,
        bool computeEntropy,
        CancellationToken cancellationToken,
        out long bytesReadTotal,
        out double? shannonEntropy,
        out string? prefixKind)
    {
        prefixKind = null;
        bytesReadTotal = 0;
        shannonEntropy = null;
        try
        {
            using var stream = new FileStream(
                filePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete,
                bufferSize: 65536,
                FileOptions.SequentialScan);
            using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            Span<long> byteCounts = stackalloc long[256];
            byteCounts.Clear();
            Span<byte> prefix = stackalloc byte[8];
            byte[] buffer = new byte[65536];
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int read = stream.Read(buffer, 0, buffer.Length);
                if (read <= 0)
                {
                    break;
                }

                if (computeEntropy && bytesReadTotal < prefix.Length)
                {
                    Span<byte> remaining = prefix[(int)bytesReadTotal..];
                    buffer.AsSpan(0, Math.Min(read, remaining.Length)).CopyTo(remaining);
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

            if (computeEntropy)
            {
                shannonEntropy = ComputeShannonEntropy(byteCounts, bytesReadTotal);
                if (bytesReadTotal >= prefix.Length)
                {
                    prefixKind = ClassifyPrefix(prefix);
                }
            }

            return Convert.ToHexStringLower(hasher.GetHashAndReset());
        }
        catch (IOException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
    }
}
