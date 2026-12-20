using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Storage;

public sealed record GpuDriverManifestCopyEntry(
    string DestinationFileName,
    bool IsWow64,
    bool Overwrite);

public sealed record GpuDriverManifest(
    int SchemaVersion,
    string DriverHash,
    IReadOnlyList<string> PackageFolders,
    IReadOnlyList<GpuDriverManifestCopyEntry> CopyToVmEntries);

public sealed record GpuDriverCacheArtifact(
    string Hash,
    string VhdxPath,
    IReadOnlyList<HostGpuDeviceInfo> TargetGpus);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    WriteIndented = false,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(GpuDriverManifest))]
[JsonSerializable(typeof(GpuDriverManifestCopyEntry))]
public sealed partial class GpuDriverManifestJsonContext : JsonSerializerContext;

/// <summary>
/// Builds and caches a content-addressed, read-only NTFS VHDX (<c>cache\gpu-drivers-&lt;hash&gt;.vhdx</c>)
/// containing the active host GPU's DriverStore closure (<c>\FileRepository\&lt;pkg&gt;\...</c>) and
/// <c>CopyToVm*</c> runtime binaries (<c>\System32\*</c>, <c>\SysWOW64\*</c>) with GPT attributes
/// <c>NO_DRIVE_LETTER | READ_ONLY</c> (<c>0x9000000000000000</c>) and AppContainer/LPAC-compatible NTFS ACLs.
/// Attached read-only to GPU-ON sandboxes on SCSI LUN 1 so <c>GuestAgent</c> mounts a native kernel NTFS
/// <c>C:\Windows\System32\HostDriverStore\</c> volume with zero host-side RW mounting of <c>active.vhdx</c>
/// and zero Plan 9 overhead.
/// </summary>
public sealed partial class GpuDriverCacheManager
{
    public const string CacheFilePrefix = "gpu-drivers-";
    public const string SessionAttachmentFilePrefix = "gpu-lun1-";
    public const string ManifestFileName = "sandvisor-gpu-manifest.json";
    public const int CurrentManifestSchemaVersion = 1;

    private const uint FileShareRead = 0x00000001u;
    private const uint FileShareWrite = 0x00000002u;
    private const uint GenericRead = 0x80000000u;
    private const uint GenericWrite = 0x40000000u;
    private const uint OpenExisting = 3u;
    private const uint FsctlLockVolume = 0x00090018u;
    private const uint FsctlDismountVolume = 0x00090020u;
    private const ulong OneGiB = 1024UL * 1024UL * 1024UL;
    private const ulong MinimumCacheVhdxBytes = 4UL * OneGiB;
    private const ulong HeadroomBytes = 512UL * 1024UL * 1024UL;
    private const int VolumeMountPollMaxAttempts = 100;
    private const int VolumeMountPollDelayMs = 100;

    private static readonly UTF8Encoding s_utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
    private static readonly SemaphoreSlim s_buildGate = new(1, 1);
    private static readonly TimeSpan s_defaultClosureCacheTtl = TimeSpan.FromSeconds(30);

    private static readonly HashSet<string> s_excludedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".so",
        ".cab",
        ".log",
        ".etl",
        ".tmp",
        ".dmp",
    };

    private readonly string _cacheDirectory;
    private readonly VhdxManager _vhdxManager;
    private readonly IDiagnosticSink? _diagnosticSink;
    private readonly Lock _closureCacheLock = new();
    private string? _cachedClosureKey;
    private string? _cachedDriverHash;
    private string? _cachedVhdxPath;
    private long _cachedClosureTimestamp;

    public GpuDriverCacheManager(
        string cacheDirectory,
        VhdxManager vhdxManager,
        IDiagnosticSink? diagnosticSink = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(cacheDirectory);
        ArgumentNullException.ThrowIfNull(vhdxManager);

        _cacheDirectory = Path.GetFullPath(cacheDirectory);
        _vhdxManager = vhdxManager;
        _diagnosticSink = diagnosticSink;
    }

    public string CacheDirectory => _cacheDirectory;

    internal TimeSpan ClosureCacheTtl { get; set; } = s_defaultClosureCacheTtl;

    public static bool IsExcludedDriverStoreFile(string fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName))
        {
            return true;
        }

        string ext = Path.GetExtension(fileName);
        if (s_excludedExtensions.Contains(ext))
        {
            return true;
        }

        // Skip Linux/WSL versioned shared objects (e.g. libopencl-clang2.so.14).
        return fileName.Contains(".so.", StringComparison.OrdinalIgnoreCase);
    }

    public static string GetCacheVhdxPath(string cacheDirectory, string driverHash)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(cacheDirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(driverHash);

        return Path.Combine(Path.GetFullPath(cacheDirectory), $"{CacheFilePrefix}{driverHash}.vhdx");
    }

    public static string GetSessionAttachmentVhdxPath(string ephemeralDirectory, Guid vmGuid)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ephemeralDirectory);

        if (vmGuid == Guid.Empty)
        {
            throw new ArgumentException("VM identifier must be non-empty.", nameof(vmGuid));
        }

        return Path.Combine(Path.GetFullPath(ephemeralDirectory), $"{SessionAttachmentFilePrefix}{vmGuid:N}.vhdx");
    }

    /// <summary>
    /// Creates an ephemeral per-VM differencing VHDX backed by the immutable shared read-only
    /// <paramref name="cacheVhdxPath"/> parent so multiple concurrent GPU-ON VMs can attach
    /// SCSI LUN 1 simultaneously without hitting <c>vhdmp.sys</c> exclusive leaf ownership
    /// (<c>0x80070005</c>).
    /// </summary>
    public string CreateSessionAttachmentVhdx(
        string cacheVhdxPath,
        string ephemeralDirectory,
        Guid vmGuid)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(cacheVhdxPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(ephemeralDirectory);

        string normalizedCachePath = Path.GetFullPath(cacheVhdxPath);
        if (!File.Exists(normalizedCachePath))
        {
            throw new FileNotFoundException(
                $"GPU driver cache VHDX '{normalizedCachePath}' does not exist.",
                normalizedCachePath);
        }

        string normalizedEphemeralDir = Path.GetFullPath(ephemeralDirectory);
        Directory.CreateDirectory(normalizedEphemeralDir);

        string attachmentPath = GetSessionAttachmentVhdxPath(normalizedEphemeralDir, vmGuid);
        _vhdxManager.CreateDifferencingVhdx(attachmentPath, normalizedCachePath);
        return attachmentPath;
    }

    /// <summary>
    /// Computes a deterministic 16-hex-char content fingerprint over all DriverStore package files
    /// and <c>CopyToVm*</c> entries that would be staged for <paramref name="targetGpus"/>.
    /// Returns <see langword="null"/> when no verified DriverStore folder exists.
    /// </summary>
    public static string? ComputeDriverClosureHash(
        IReadOnlyList<HostGpuDeviceInfo> targetGpus,
        out List<string> packageFolders,
        out List<GpuCopyToVmEntry> copyToVmEntries,
        out ulong totalPayloadBytes)
    {
        ArgumentNullException.ThrowIfNull(targetGpus);

        packageFolders = [];
        copyToVmEntries = [];
        totalPayloadBytes = 0;

        string fileRepositoryRoot = Path.TrimEndingDirectorySeparator(
            Path.GetFullPath(GpuDiscovery.GetHostDriverStoreFileRepositoryPath())) + Path.DirectorySeparatorChar;
        var seenFolders = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var copyEntriesByDest = new Dictionary<(bool IsWow64, string DestName), GpuCopyToVmEntry>();

        for (int i = 0; i < targetGpus.Count; i++)
        {
            HostGpuDeviceInfo gpu = targetGpus[i];
            IReadOnlyList<string> candidateFolders = gpu.DriverStoreFolderPaths is { Count: > 0 }
                ? gpu.DriverStoreFolderPaths
                : (!string.IsNullOrWhiteSpace(gpu.DriverStoreFolderPath) ? [gpu.DriverStoreFolderPath] : []);

            for (int f = 0; f < candidateFolders.Count; f++)
            {
                string rawFolder = candidateFolders[f];
                if (string.IsNullOrWhiteSpace(rawFolder) || !Directory.Exists(rawFolder))
                {
                    continue;
                }

                string normalized = Path.TrimEndingDirectorySeparator(Path.GetFullPath(rawFolder));
                if (!normalized.StartsWith(fileRepositoryRoot, StringComparison.OrdinalIgnoreCase)
                    || GpuDiscovery.HasAnyReparsePointSegment(fileRepositoryRoot, normalized))
                {
                    continue;
                }

                if (seenFolders.Add(normalized))
                {
                    packageFolders.Add(normalized);
                }
            }

            IReadOnlyList<GpuCopyToVmEntry> gpuCopyEntries = GpuDiscovery.CollectCopyToVmEntries(gpu);
            for (int c = 0; c < gpuCopyEntries.Count; c++)
            {
                GpuCopyToVmEntry entry = gpuCopyEntries[c];
                var key = (entry.IsWow64, entry.DestinationFileName.ToUpperInvariant());
                if (!copyEntriesByDest.TryGetValue(key, out GpuCopyToVmEntry? existing)
                    || (entry.Overwrite && !existing.Overwrite))
                {
                    copyEntriesByDest[key] = entry;
                }
            }
        }

        if (packageFolders.Count == 0)
        {
            return null;
        }

        packageFolders.Sort(StringComparer.OrdinalIgnoreCase);
        copyToVmEntries.AddRange(copyEntriesByDest.Values);
        copyToVmEntries.Sort(static (a, b) =>
        {
            int wowCmp = a.IsWow64.CompareTo(b.IsWow64);
            return wowCmp != 0
                ? wowCmp
                : StringComparer.OrdinalIgnoreCase.Compare(a.DestinationFileName, b.DestinationFileName);
        });

        var fingerprintBuilder = new StringBuilder(4096);
        fingerprintBuilder.Append("sandvisor-gpu-cache-v");
        fingerprintBuilder.Append(CurrentManifestSchemaVersion.ToString(CultureInfo.InvariantCulture));
        fingerprintBuilder.Append('\n');

        for (int p = 0; p < packageFolders.Count; p++)
        {
            string pkgDir = packageFolders[p];
            string pkgName = Path.GetFileName(pkgDir);
            fingerprintBuilder.Append("PKG|").Append(pkgName.ToUpperInvariant()).Append('\n');

            List<(string RelativePath, long Length, long LastWriteTicks)> files = [];
            EnumerateSafePackageFiles(pkgDir, pkgDir, files);
            files.Sort(static (a, b) => StringComparer.OrdinalIgnoreCase.Compare(a.RelativePath, b.RelativePath));

            for (int f = 0; f < files.Count; f++)
            {
                (string relPath, long length, long ticks) = files[f];
                totalPayloadBytes += (ulong)Math.Max(0L, length);
                fingerprintBuilder
                    .Append("F|")
                    .Append(relPath.ToUpperInvariant())
                    .Append('|')
                    .Append(length.ToString(CultureInfo.InvariantCulture))
                    .Append('|')
                    .Append(ticks.ToString(CultureInfo.InvariantCulture))
                    .Append('\n');
            }
        }

        for (int c = 0; c < copyToVmEntries.Count; c++)
        {
            GpuCopyToVmEntry entry = copyToVmEntries[c];
            var info = new FileInfo(entry.SourceHostPath);
            if (!info.Exists)
            {
                continue;
            }

            totalPayloadBytes += (ulong)Math.Max(0L, info.Length);
            fingerprintBuilder
                .Append("C|")
                .Append(entry.IsWow64 ? "32|" : "64|")
                .Append(entry.Overwrite ? "O|" : "N|")
                .Append(entry.DestinationFileName.ToUpperInvariant())
                .Append('|')
                .Append(info.Length.ToString(CultureInfo.InvariantCulture))
                .Append('|')
                .Append(info.LastWriteTimeUtc.Ticks.ToString(CultureInfo.InvariantCulture))
                .Append('\n');
        }

        byte[] digest = SHA256.HashData(s_utf8NoBom.GetBytes(fingerprintBuilder.ToString()));
        return Convert.ToHexStringLower(digest.AsSpan(0, 8));
    }

    public async Task<GpuDriverCacheArtifact?> EnsureDriverCacheVhdxAsync(
        IReadOnlyList<HostGpuDeviceInfo> targetGpus,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(targetGpus);

        if (targetGpus.Count == 0)
        {
            return null;
        }

        string closureKey = BuildTargetGpuCacheKey(targetGpus);
        TimeSpan cacheTtl = ClosureCacheTtl;
        if (cacheTtl > TimeSpan.Zero && TryGetCachedReadyArtifact(closureKey, cacheTtl, out string cachedHash, out string cachedVhdxPath))
        {
            return new GpuDriverCacheArtifact(cachedHash, cachedVhdxPath, targetGpus);
        }

        string? driverHash = ComputeDriverClosureHash(
            targetGpus,
            out List<string> packageFolders,
            out List<GpuCopyToVmEntry> copyToVmEntries,
            out ulong totalPayloadBytes);

        if (string.IsNullOrWhiteSpace(driverHash) || packageFolders.Count == 0)
        {
            return null;
        }

        string finalVhdxPath = GetCacheVhdxPath(_cacheDirectory, driverHash);
        if (IsCacheVhdxReady(finalVhdxPath))
        {
            StoreCachedReadyArtifact(closureKey, driverHash, finalVhdxPath, cacheTtl);
            if (_diagnosticSink?.IsEnabled(DiagnosticLogSeverity.Debug) == true)
            {
                _diagnosticSink.LogDebug(
                    "GpuDriverCache",
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"Reusing cached GPU driver VHDX hash={driverHash} packages={packageFolders.Count} copyToVm={copyToVmEntries.Count} payloadBytes={totalPayloadBytes}."));
            }

            return new GpuDriverCacheArtifact(driverHash, finalVhdxPath, targetGpus);
        }

        await s_buildGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (IsCacheVhdxReady(finalVhdxPath))
            {
                StoreCachedReadyArtifact(closureKey, driverHash, finalVhdxPath, cacheTtl);
                return new GpuDriverCacheArtifact(driverHash, finalVhdxPath, targetGpus);
            }

            _diagnosticSink?.LogInfo(
                "GpuDriverCache",
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"Building GPU driver cache VHDX hash={driverHash} gpus={targetGpus.Count} packages={packageFolders.Count} copyToVm={copyToVmEntries.Count} payloadMb={totalPayloadBytes / (1024.0 * 1024.0):F1}."));

            Directory.CreateDirectory(_cacheDirectory);
            await BuildCacheVhdxCoreAsync(
                driverHash,
                finalVhdxPath,
                packageFolders,
                copyToVmEntries,
                totalPayloadBytes,
                cancellationToken).ConfigureAwait(false);

            StoreCachedReadyArtifact(closureKey, driverHash, finalVhdxPath, cacheTtl);
            _diagnosticSink?.LogInfo("GpuDriverCache", $"Built GPU driver cache VHDX hash={driverHash} at '{finalVhdxPath}'.");
            return new GpuDriverCacheArtifact(driverHash, finalVhdxPath, targetGpus);
        }
        finally
        {
            s_buildGate.Release();
        }
    }

    private bool TryGetCachedReadyArtifact(
        string closureKey,
        TimeSpan cacheTtl,
        out string driverHash,
        out string vhdxPath)
    {
        string? candidateHash = null;
        string? candidateVhdxPath = null;

        lock (_closureCacheLock)
        {
            if (_cachedClosureTimestamp != 0
                && string.Equals(_cachedClosureKey, closureKey, StringComparison.Ordinal)
                && !string.IsNullOrWhiteSpace(_cachedDriverHash)
                && !string.IsNullOrWhiteSpace(_cachedVhdxPath)
                && Stopwatch.GetElapsedTime(_cachedClosureTimestamp) < cacheTtl)
            {
                candidateHash = _cachedDriverHash;
                candidateVhdxPath = _cachedVhdxPath;
            }
        }

        if (!string.IsNullOrWhiteSpace(candidateHash)
            && !string.IsNullOrWhiteSpace(candidateVhdxPath)
            && IsCacheVhdxReady(candidateVhdxPath))
        {
            driverHash = candidateHash;
            vhdxPath = candidateVhdxPath;
            return true;
        }

        driverHash = string.Empty;
        vhdxPath = string.Empty;
        return false;
    }

    private void StoreCachedReadyArtifact(
        string closureKey,
        string driverHash,
        string vhdxPath,
        TimeSpan cacheTtl)
    {
        if (cacheTtl <= TimeSpan.Zero)
        {
            return;
        }

        lock (_closureCacheLock)
        {
            _cachedClosureKey = closureKey;
            _cachedDriverHash = driverHash;
            _cachedVhdxPath = vhdxPath;
            _cachedClosureTimestamp = Stopwatch.GetTimestamp();
        }
    }

    private static string BuildTargetGpuCacheKey(IReadOnlyList<HostGpuDeviceInfo> targetGpus)
    {
        var sb = new StringBuilder(targetGpus.Count * 128);
        for (int i = 0; i < targetGpus.Count; i++)
        {
            HostGpuDeviceInfo gpu = targetGpus[i];
            sb.Append(gpu.DeviceInterfacePath?.ToUpperInvariant())
                .Append('|')
                .Append(gpu.DeviceInstanceId?.ToUpperInvariant())
                .Append('|')
                .Append(gpu.DriverStoreFolderPath?.ToUpperInvariant());

            if (gpu.DriverStoreFolderPaths is { Count: > 0 } folders)
            {
                for (int f = 0; f < folders.Count; f++)
                {
                    sb.Append(';').Append(folders[f]?.ToUpperInvariant());
                }
            }

            sb.Append('\n');
        }

        return sb.ToString();
    }

    public static int ParseBasicDataPartitionNumber(string diskpartOutput)
    {
        List<(int PartitionNumber, int SizeValue, string SizeUnit, string TypeName)> rows = [];
        bool pastSeparator = false;

        using var reader = new StringReader(diskpartOutput);
        while (reader.ReadLine() is string rawLine)
        {
            string trimmed = rawLine.Trim();
            if (trimmed.Length == 0)
            {
                continue;
            }

            if (trimmed.StartsWith("---", StringComparison.Ordinal))
            {
                pastSeparator = true;
                rows.Clear();
                continue;
            }

            if (!pastSeparator)
            {
                continue;
            }

            Match match = DiskpartPartitionRowRegex().Match(rawLine);
            if (match.Success
                && int.TryParse(match.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int partNum)
                && int.TryParse(match.Groups[3].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int sizeVal))
            {
                rows.Add((partNum, sizeVal, match.Groups[4].Value, match.Groups[2].Value.Trim()));
            }
        }

        // Convert-to-GPT on disks > 128 MB automatically creates Partition 1 as 16 MB MSR;
        // our formatted NTFS volume is always the largest / last primary data partition.
        for (int i = rows.Count - 1; i >= 0; i--)
        {
            (int partNum, int sizeVal, string unit, _) = rows[i];
            if (unit.Length > 0 && unit[0] is 'G' or 'g' or 'Г' or 'г')
            {
                return partNum;
            }

            if (sizeVal >= 128)
            {
                return partNum;
            }
        }

        if (rows.Count > 0)
        {
            return rows[^1].PartitionNumber;
        }

        throw new InvalidOperationException(
            $"Unable to determine the NTFS data partition index from diskpart output: {diskpartOutput.Trim()}");
    }

    private static bool IsCacheVhdxReady(string vhdxPath)
    {
        if (!File.Exists(vhdxPath))
        {
            return false;
        }

        try
        {
            return new FileInfo(vhdxPath).Length > 0;
        }
        catch (IOException)
        {
            return false;
        }
    }

    private async Task BuildCacheVhdxCoreAsync(
        string driverHash,
        string finalVhdxPath,
        IReadOnlyList<string> packageFolders,
        IReadOnlyList<GpuCopyToVmEntry> copyToVmEntries,
        ulong totalPayloadBytes,
        CancellationToken cancellationToken)
    {
        string buildToken = Guid.NewGuid().ToString("N")[..10];
        string tmpVhdxPath = Path.Combine(_cacheDirectory, $"{CacheFilePrefix}{driverHash}-{buildToken}.vhdx.tmp");
        string workDir = Path.Combine(_cacheDirectory, $"gpu-cache-work-{buildToken}");
        string mountDir = Path.Combine(workDir, "mnt");
        string phase1ScriptPath = Path.Combine(workDir, "phase1.txt");
        string phase2ScriptPath = Path.Combine(workDir, "phase2.txt");

        SafeVirtualDiskHandle? vhdxHandle = null;
        bool vhdxAttached = false;
        bool mountPointAssigned = false;
        bool published = false;

        Directory.CreateDirectory(mountDir);

        try
        {
            ulong virtualSizeBytes = ComputeVirtualSizeBytes(totalPayloadBytes);
            _vhdxManager.CreateDynamicBaseVhdx(tmpVhdxPath, virtualSizeBytes);

            using (await HostVhdxAttachGate.AcquireAsync(cancellationToken).ConfigureAwait(false))
            {
                vhdxHandle = VirtDisk.OpenVhdx(
                    tmpVhdxPath,
                    readOnly: false,
                    getInfoOnly: false,
                    VirtDisk.OPEN_VIRTUAL_DISK_FLAG.OPEN_VIRTUAL_DISK_FLAG_NONE);

                VirtDisk.Attach(
                    vhdxHandle,
                    VirtDisk.ATTACH_VIRTUAL_DISK_FLAG.ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER,
                    tmpVhdxPath);
                vhdxAttached = true;

                string physicalPath = VirtDisk.GetPhysicalPath(vhdxHandle, tmpVhdxPath);
                int diskNumber = ParsePhysicalDriveNumber(physicalPath);

                // Phase 1: GPT + NO_DRIVE_LETTER BEFORE format (prevents Explorer drive-letter flash).
                string normalizedMount = Path.TrimEndingDirectorySeparator(mountDir);
                string phase1Script = string.Join(
                    "\r\n",
                    $"select disk {diskNumber.ToString(CultureInfo.InvariantCulture)}",
                    "online disk noerr",
                    "attributes disk clear readonly noerr",
                    "clean",
                    "convert gpt",
                    "create partition primary",
                    "gpt attributes=0x8000000000000000",
                    "format quick fs=ntfs label=\"GpuDrivers\"",
                    "remove all noerr",
                    $"assign mount=\"{normalizedMount}\"",
                    "list partition",
                    "exit",
                    string.Empty);

                await File.WriteAllTextAsync(phase1ScriptPath, phase1Script, s_utf8NoBom, cancellationToken)
                    .ConfigureAwait(false);

                mountPointAssigned = true;
                string phase1Output = await RunDiskpartAsync(phase1ScriptPath, cancellationToken).ConfigureAwait(false);
                int dataPartitionNumber = ParseBasicDataPartitionNumber(phase1Output);

                string volumeGuidPath = await WaitForVolumeMountReadyAsync(mountDir, cancellationToken)
                    .ConfigureAwait(false);

                // Stage DriverStore closure + CopyToVm binaries + manifest JSON + hardened AppContainer/LPAC ACLs.
                await Task.Run(
                    () => PopulateCacheVolume(mountDir, driverHash, packageFolders, copyToVmEntries, cancellationToken),
                    cancellationToken).ConfigureAwait(false);

                // Flush NTFS metadata and lock/dismount cleanly before marking GPT partition read-only.
                RemoveVolumeMountPointBestEffort(mountDir);
                mountPointAssigned = false;

                FlushAndDismountVolume(volumeGuidPath);

                // Phase 2: Mark GPT partition NO_DRIVE_LETTER | READ_ONLY (0x9000000000000000) and offline cleanly.
                string phase2Script = string.Join(
                    "\r\n",
                    $"select disk {diskNumber.ToString(CultureInfo.InvariantCulture)}",
                    $"select partition {dataPartitionNumber.ToString(CultureInfo.InvariantCulture)}",
                    "gpt attributes=0x9000000000000000",
                    "offline disk",
                    "exit",
                    string.Empty);

                await File.WriteAllTextAsync(phase2ScriptPath, phase2Script, s_utf8NoBom, cancellationToken)
                    .ConfigureAwait(false);

                _ = await RunDiskpartAsync(phase2ScriptPath, cancellationToken).ConfigureAwait(false);

                VirtDisk.Detach(vhdxHandle, tmpVhdxPath);
                vhdxAttached = false;
                vhdxHandle.Dispose();
                vhdxHandle = null;
            }

            // Grant NT VIRTUAL MACHINE\Virtual Machines read access BEFORE locking file ReadOnly.
            ComputeCore.GrantVmGroupAccess(tmpVhdxPath);
            _vhdxManager.SetReadOnlyLock(tmpVhdxPath, readOnly: true);

            if (File.Exists(finalVhdxPath))
            {
                // Another race finished publishing the exact same content-addressed hash.
                _vhdxManager.DeleteEphemeralDisk(tmpVhdxPath);
            }
            else
            {
                File.Move(tmpVhdxPath, finalVhdxPath);
            }

            published = true;
        }
        finally
        {
            if (mountPointAssigned)
            {
                RemoveVolumeMountPointBestEffort(mountDir);
            }

            if (vhdxHandle is not null)
            {
                try
                {
                    if (vhdxAttached && !vhdxHandle.IsInvalid && !vhdxHandle.IsClosed)
                    {
                        _ = VirtDisk.DetachVirtualDisk(
                            vhdxHandle,
                            VirtDisk.DETACH_VIRTUAL_DISK_FLAG.DETACH_VIRTUAL_DISK_FLAG_NONE,
                            providerSpecificFlags: 0);
                    }
                }
                finally
                {
                    vhdxHandle.Dispose();
                }
            }

            if (!published && File.Exists(tmpVhdxPath))
            {
                try
                {
                    _vhdxManager.DeleteEphemeralDisk(tmpVhdxPath);
                }
                catch (IOException)
                {
                    // Best-effort temp VHDX cleanup.
                }
                catch (UnauthorizedAccessException)
                {
                    // Best-effort temp VHDX cleanup.
                }
            }

            TryDeleteDirectoryBestEffort(workDir);
        }
    }

    private static ulong ComputeVirtualSizeBytes(ulong payloadBytes)
    {
        ulong padded = payloadBytes + (payloadBytes / 3) + HeadroomBytes;
        ulong rounded = ((padded + OneGiB - 1) / OneGiB) * OneGiB;
        return Math.Max(MinimumCacheVhdxBytes, rounded);
    }

    private static void PopulateCacheVolume(
        string mountRoot,
        string driverHash,
        IReadOnlyList<string> packageFolders,
        IReadOnlyList<GpuCopyToVmEntry> copyToVmEntries,
        CancellationToken cancellationToken)
    {
        string fileRepoRoot = Path.Combine(mountRoot, "FileRepository");
        Directory.CreateDirectory(fileRepoRoot);

        List<string> packageNames = new(packageFolders.Count);
        for (int p = 0; p < packageFolders.Count; p++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string srcPkgDir = packageFolders[p];
            string pkgName = Path.GetFileName(srcPkgDir);
            packageNames.Add(pkgName);

            string dstPkgDir = Path.Combine(fileRepoRoot, pkgName);
            CopySafeDriverStoreDirectory(srcPkgDir, dstPkgDir, cancellationToken);
        }

        string sys32Dir = Path.Combine(mountRoot, "System32");
        string sysWow64Dir = Path.Combine(mountRoot, "SysWOW64");
        List<GpuDriverManifestCopyEntry> manifestCopyEntries = new(copyToVmEntries.Count);

        for (int c = 0; c < copyToVmEntries.Count; c++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            GpuCopyToVmEntry entry = copyToVmEntries[c];
            if (!File.Exists(entry.SourceHostPath))
            {
                continue;
            }

            string targetDir = entry.IsWow64 ? sysWow64Dir : sys32Dir;
            Directory.CreateDirectory(targetDir);
            string targetFile = Path.Combine(targetDir, entry.DestinationFileName);
            File.Copy(entry.SourceHostPath, targetFile, overwrite: true);
            File.SetAttributes(targetFile, FileAttributes.Normal);
            File.SetLastWriteTimeUtc(targetFile, File.GetLastWriteTimeUtc(entry.SourceHostPath));

            manifestCopyEntries.Add(new GpuDriverManifestCopyEntry(
                entry.DestinationFileName,
                entry.IsWow64,
                entry.Overwrite));
        }

        var manifest = new GpuDriverManifest(
            SchemaVersion: CurrentManifestSchemaVersion,
            DriverHash: driverHash,
            PackageFolders: packageNames,
            CopyToVmEntries: manifestCopyEntries);

        string manifestJson = JsonSerializer.Serialize(
            manifest,
            GpuDriverManifestJsonContext.Default.GpuDriverManifest);
        File.WriteAllText(Path.Combine(mountRoot, ManifestFileName), manifestJson, s_utf8NoBom);

        ApplyGuestDriverStoreAcl(mountRoot);
    }

    private static void CopySafeDriverStoreDirectory(
        string sourceDir,
        string destinationDir,
        CancellationToken cancellationToken)
    {
        if ((File.GetAttributes(sourceDir) & FileAttributes.ReparsePoint) != 0)
        {
            return;
        }

        Directory.CreateDirectory(destinationDir);

        foreach (string filePath in Directory.EnumerateFiles(sourceDir))
        {
            cancellationToken.ThrowIfCancellationRequested();
            string fileName = Path.GetFileName(filePath);
            if (IsExcludedDriverStoreFile(fileName))
            {
                continue;
            }

            FileAttributes attrs;
            try
            {
                attrs = File.GetAttributes(filePath);
            }
            catch (IOException)
            {
                continue;
            }
            catch (UnauthorizedAccessException)
            {
                continue;
            }

            if ((attrs & FileAttributes.ReparsePoint) != 0)
            {
                continue;
            }

            string targetFile = Path.Combine(destinationDir, fileName);
            try
            {
                File.Copy(filePath, targetFile, overwrite: true);
                File.SetAttributes(targetFile, FileAttributes.Normal);
                File.SetLastWriteTimeUtc(targetFile, File.GetLastWriteTimeUtc(filePath));
            }
            catch (IOException) when (IsTransientDriverLog(fileName))
            {
                // Skip host-locked transient driver log files.
            }
        }

        foreach (string subDir in Directory.EnumerateDirectories(sourceDir))
        {
            cancellationToken.ThrowIfCancellationRequested();
            FileAttributes attrs = File.GetAttributes(subDir);
            if ((attrs & FileAttributes.ReparsePoint) != 0)
            {
                continue;
            }

            string targetSubDir = Path.Combine(destinationDir, Path.GetFileName(subDir));
            CopySafeDriverStoreDirectory(subDir, targetSubDir, cancellationToken);
        }
    }

    private static bool IsTransientDriverLog(string fileName) =>
        fileName.EndsWith(".log", StringComparison.OrdinalIgnoreCase)
        || fileName.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase);

    private static void EnumerateSafePackageFiles(
        string rootDir,
        string currentDir,
        List<(string RelativePath, long Length, long LastWriteTicks)> results)
    {
        if ((File.GetAttributes(currentDir) & FileAttributes.ReparsePoint) != 0)
        {
            return;
        }

        foreach (string filePath in Directory.EnumerateFiles(currentDir))
        {
            string fileName = Path.GetFileName(filePath);
            if (IsExcludedDriverStoreFile(fileName))
            {
                continue;
            }

            try
            {
                var info = new FileInfo(filePath);
                if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    continue;
                }

                string rel = Path.GetRelativePath(rootDir, filePath);
                results.Add((rel, info.Length, info.LastWriteTimeUtc.Ticks));
            }
            catch (IOException)
            {
                // Skip unreadable transient files.
            }
            catch (UnauthorizedAccessException)
            {
                // Skip unreadable transient files.
            }
        }

        foreach (string subDir in Directory.EnumerateDirectories(currentDir))
        {
            if ((File.GetAttributes(subDir) & FileAttributes.ReparsePoint) != 0)
            {
                continue;
            }

            EnumerateSafePackageFiles(rootDir, subDir, results);
        }
    }

    private static void ApplyGuestDriverStoreAcl(string mountRoot)
    {
        const InheritanceFlags InheritSubtree = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl,
            InheritSubtree,
            PropagationFlags.None,
            AccessControlType.Allow));

        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            FileSystemRights.FullControl,
            InheritSubtree,
            PropagationFlags.None,
            AccessControlType.Allow));

        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
            FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize,
            InheritSubtree,
            PropagationFlags.None,
            AccessControlType.Allow));

        // Required for AppContainer & LPAC GPU sandboxes (Chrome, Edge, Electron, WebView2, UWP).
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier("S-1-15-2-1"),
            FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize,
            InheritSubtree,
            PropagationFlags.None,
            AccessControlType.Allow));

        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier("S-1-15-2-2"),
            FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize,
            InheritSubtree,
            PropagationFlags.None,
            AccessControlType.Allow));

        var rootInfo = new DirectoryInfo(mountRoot);
        rootInfo.SetAccessControl(security);

        // Apply the protected ACL strictly to our staged directories and manifest file so we never touch
        // Windows-managed volume metadata such as "System Volume Information".
        FileSecurity fileSecurity = CreateGuestDriverStoreFileSecurity();
        string[] stagedDirectoryNames = ["FileRepository", "System32", "SysWOW64"];
        for (int i = 0; i < stagedDirectoryNames.Length; i++)
        {
            string stagedDir = Path.Combine(mountRoot, stagedDirectoryNames[i]);
            if (!Directory.Exists(stagedDir))
            {
                continue;
            }

            new DirectoryInfo(stagedDir).SetAccessControl(security);
            foreach (string dir in Directory.EnumerateDirectories(stagedDir, "*", SearchOption.AllDirectories))
            {
                new DirectoryInfo(dir).SetAccessControl(security);
            }

            foreach (string file in Directory.EnumerateFiles(stagedDir, "*", SearchOption.AllDirectories))
            {
                new FileInfo(file).SetAccessControl(fileSecurity);
            }
        }

        string manifestPath = Path.Combine(mountRoot, ManifestFileName);
        if (File.Exists(manifestPath))
        {
            new FileInfo(manifestPath).SetAccessControl(fileSecurity);
        }
    }

    private static FileSecurity CreateGuestDriverStoreFileSecurity()
    {
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl,
            AccessControlType.Allow));

        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            FileSystemRights.FullControl,
            AccessControlType.Allow));

        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
            FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize,
            AccessControlType.Allow));

        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier("S-1-15-2-1"),
            FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize,
            AccessControlType.Allow));

        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier("S-1-15-2-2"),
            FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize,
            AccessControlType.Allow));

        return security;
    }

    private static async Task<string> WaitForVolumeMountReadyAsync(
        string mountDir,
        CancellationToken cancellationToken)
    {
        string mountWithSlash = mountDir.EndsWith('\\') ? mountDir : $"{mountDir}\\";
        for (int attempt = 0; attempt < VolumeMountPollMaxAttempts; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string? volumeGuid = TryGetVolumeNameForMountPoint(mountWithSlash);
            if (!string.IsNullOrEmpty(volumeGuid) && Directory.Exists(mountDir))
            {
                return volumeGuid;
            }

            await Task.Delay(VolumeMountPollDelayMs, cancellationToken).ConfigureAwait(false);
        }

        throw new TimeoutException($"Timed out waiting for GPU driver cache volume mount at '{mountDir}'.");
    }

    private static unsafe string? TryGetVolumeNameForMountPoint(string mountWithSlash)
    {
        char[] buffer = new char[256];
        fixed (char* ptr = buffer)
        {
            if (VirtDisk.GetVolumeNameForVolumeMountPoint(mountWithSlash, ptr, (uint)buffer.Length) == 0)
            {
                return null;
            }
        }

        int nullIdx = Array.IndexOf(buffer, '\0');
        int len = nullIdx >= 0 ? nullIdx : buffer.Length;
        return len > 0 ? new string(buffer, 0, len) : null;
    }

    private static unsafe void FlushAndDismountVolume(string volumeGuidPath)
    {
        string devicePath = volumeGuidPath.TrimEnd('\\');
        using SafeKernelHandle volumeHandle = CreateFileW(
            devicePath,
            GenericRead | GenericWrite,
            FileShareRead | FileShareWrite,
            nint.Zero,
            OpenExisting,
            0u,
            nint.Zero);

        if (volumeHandle.IsInvalid)
        {
            int err = Marshal.GetLastPInvokeError();
            throw new Win32Exception(err, $"Unable to open GPU driver cache volume '{devicePath}' for clean dismount (Win32 error {err}).");
        }

        _ = FlushFileBuffers(volumeHandle);
        _ = DeviceIoControl(volumeHandle, FsctlLockVolume, null, 0, null, 0, out _, nint.Zero);
        _ = DeviceIoControl(volumeHandle, FsctlDismountVolume, null, 0, null, 0, out _, nint.Zero);
    }

    private static void RemoveVolumeMountPointBestEffort(string mountDir)
    {
        if (!Directory.Exists(mountDir))
        {
            return;
        }

        string withSlash = mountDir.EndsWith('\\') ? mountDir : $"{mountDir}\\";
        _ = VirtDisk.DeleteVolumeMountPoint(withSlash);
    }

    private static async Task<string> RunDiskpartAsync(string scriptPath, CancellationToken cancellationToken)
    {
        string diskpartExe = Path.Combine(Environment.SystemDirectory, "diskpart.exe");
        var startInfo = new ProcessStartInfo
        {
            FileName = diskpartExe,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        startInfo.ArgumentList.Add("/s");
        startInfo.ArgumentList.Add(scriptPath);

        using var process = new Process { StartInfo = startInfo };
        if (!process.Start())
        {
            throw new InvalidOperationException($"Failed to launch '{diskpartExe}'.");
        }

        Task<string> stdOutTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
        Task<string> stdErrTask = process.StandardError.ReadToEndAsync(cancellationToken);

        try
        {
            await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            await Task.WhenAll(stdOutTask, stdErrTask).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            try
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                    _ = process.WaitForExit(5000);
                }
            }
            catch (InvalidOperationException)
            {
                // Process already exited.
            }
            catch (Win32Exception)
            {
                // Process is terminating.
            }

            throw;
        }

        string stdOut = await stdOutTask.ConfigureAwait(false);
        string stdErr = await stdErrTask.ConfigureAwait(false);

        if (process.ExitCode != 0)
        {
            throw new InvalidOperationException(
                $"diskpart.exe failed with exit code {process.ExitCode} while building GPU driver cache VHDX. Output: {stdOut.Trim()} {stdErr.Trim()}");
        }

        return stdOut;
    }

    private static int ParsePhysicalDriveNumber(string physicalPath)
    {
        Match match = PhysicalDriveRegex().Match(physicalPath);
        if (!match.Success
            || !int.TryParse(match.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int diskNumber))
        {
            throw new InvalidOperationException(
                $"Unexpected physical disk path '{physicalPath}' returned for GPU driver cache VHDX.");
        }

        return diskNumber;
    }

    private static void TryDeleteDirectoryBestEffort(string directoryPath)
    {
        try
        {
            if (Directory.Exists(directoryPath))
            {
                Directory.Delete(directoryPath, recursive: true);
            }
        }
        catch (IOException)
        {
            // Best-effort temp cleanup.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort temp cleanup.
        }
    }

    [GeneratedRegex(@"PhysicalDrive(\d+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PhysicalDriveRegex();

    [GeneratedRegex(@"^\s*(?:\*\s+)?\S+\s+(\d+)\s+(.+?)\s+(\d+)\s*([A-Za-z\p{L}]+)\s+\d+\s*[A-Za-z\p{L}]+\s*$", RegexOptions.CultureInvariant)]
    private static partial Regex DiskpartPartitionRowRegex();

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial SafeKernelHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        nint lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        nint hTemplateFile);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool FlushFileBuffers(SafeKernelHandle hFile);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool DeviceIoControl(
        SafeKernelHandle hDevice,
        uint dwIoControlCode,
        void* lpInBuffer,
        uint nInBufferSize,
        void* lpOutBuffer,
        uint nOutBufferSize,
        out uint lpBytesReturned,
        nint lpOverlapped);
}
