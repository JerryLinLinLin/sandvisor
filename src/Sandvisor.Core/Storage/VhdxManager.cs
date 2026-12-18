using System.ComponentModel;
using Sandvisor.Core.Interop;

namespace Sandvisor.Core.Storage;

public sealed class VhdxManager
{
    public const uint DefaultBlockSizeBytes = 32 * 1024 * 1024;

    private const ulong MinimumVhdxSizeBytes = 3UL * 1024 * 1024;
    private const uint SectorAlignmentBytes = 512;
    private const uint MinVhdxBlockSizeBytes = 1 * 1024 * 1024;
    private const uint MaxVhdxBlockSizeBytes = 256 * 1024 * 1024;
    private const int MaxParentChainDepth = 64;

    public void CreateDynamicBaseVhdx(
        string path,
        ulong maxSizeBytes,
        uint blockSizeBytes = DefaultBlockSizeBytes)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        if (maxSizeBytes < MinimumVhdxSizeBytes)
        {
            throw new ArgumentOutOfRangeException(
                nameof(maxSizeBytes),
                maxSizeBytes,
                $"VHDX maximum size must be at least {MinimumVhdxSizeBytes} bytes (3 MiB).");
        }

        if (maxSizeBytes % SectorAlignmentBytes != 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(maxSizeBytes),
                maxSizeBytes,
                $"VHDX maximum size must be a multiple of {SectorAlignmentBytes} bytes.");
        }

        if (blockSizeBytes != 0
            && (blockSizeBytes < MinVhdxBlockSizeBytes
                || blockSizeBytes > MaxVhdxBlockSizeBytes
                || blockSizeBytes % MinVhdxBlockSizeBytes != 0))
        {
            throw new ArgumentOutOfRangeException(
                nameof(blockSizeBytes),
                blockSizeBytes,
                "VHDX block size must be 0 (default) or a multiple of 1 MiB between 1 MiB and 256 MiB.");
        }

        string fullPath = Path.GetFullPath(path);
        if (File.Exists(fullPath))
        {
            throw new IOException($"Target VHDX path '{fullPath}' already exists.");
        }

        EnsureParentDirectoryExists(fullPath);

        using SafeVirtualDiskHandle handle = VirtDisk.CreateDynamicVhdx(fullPath, maxSizeBytes, blockSizeBytes);
    }

    public void CreateDifferencingVhdx(string childPath, string parentPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(childPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(parentPath);

        string fullChildPath = Path.GetFullPath(childPath);
        string fullParentPath = Path.GetFullPath(parentPath);

        if (!File.Exists(fullParentPath))
        {
            throw new FileNotFoundException(
                $"Parent VHDX '{fullParentPath}' does not exist.",
                fullParentPath);
        }

        if (string.Equals(fullChildPath, fullParentPath, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException(
                "Child differencing VHDX path cannot be identical to its parent VHDX path.",
                nameof(childPath));
        }

        if (File.Exists(fullChildPath))
        {
            throw new IOException($"Target differencing VHDX path '{fullChildPath}' already exists.");
        }

        EnsureParentDirectoryExists(fullChildPath);

        // Lock parent VHDX read-only so accidental writes can never invalidate child differencing chains.
        SetReadOnlyLock(fullParentPath, readOnly: true);

        using SafeVirtualDiskHandle handle = VirtDisk.CreateDifferencingVhdx(fullChildPath, fullParentPath);
    }

    public void SetReadOnlyLock(string vhdxPath, bool readOnly)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vhdxPath);

        string fullPath = Path.GetFullPath(vhdxPath);
        if (!File.Exists(fullPath))
        {
            throw new FileNotFoundException($"VHDX file '{fullPath}' does not exist.", fullPath);
        }

        FileAttributes currentAttributes = File.GetAttributes(fullPath);
        FileAttributes updatedAttributes = readOnly
            ? currentAttributes | FileAttributes.ReadOnly
            : currentAttributes & ~FileAttributes.ReadOnly;

        if (updatedAttributes != currentAttributes)
        {
            File.SetAttributes(fullPath, updatedAttributes);
        }
    }

    public string? GetParentPath(string vhdxPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vhdxPath);

        string fullPath = Path.GetFullPath(vhdxPath);
        if (!File.Exists(fullPath))
        {
            throw new FileNotFoundException($"VHDX file '{fullPath}' does not exist.", fullPath);
        }

        using SafeVirtualDiskHandle handle = VirtDisk.OpenVhdx(
            fullPath,
            readOnly: true,
            getInfoOnly: true,
            VirtDisk.OPEN_VIRTUAL_DISK_FLAG.OPEN_VIRTUAL_DISK_FLAG_NO_PARENTS);

        if (!VirtDisk.TryGetParentLocation(handle, out _, out IReadOnlyList<string> candidates, fullPath)
            || candidates.Count == 0)
        {
            return null;
        }

        string baseDirectory = Path.GetDirectoryName(fullPath) ?? string.Empty;
        return SelectBestParentCandidate(candidates, baseDirectory);
    }

    public IReadOnlyList<string> ResolveParentChain(string vhdxPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vhdxPath);

        string fullLeafPath = Path.GetFullPath(vhdxPath);
        if (!File.Exists(fullLeafPath))
        {
            throw new FileNotFoundException($"VHDX file '{fullLeafPath}' does not exist.", fullLeafPath);
        }

        List<string> chain = [];
        HashSet<string> visited = new(StringComparer.OrdinalIgnoreCase);
        string current = fullLeafPath;

        while (true)
        {
            if (!visited.Add(current))
            {
                throw new InvalidOperationException(
                    $"Cycle detected in VHDX differencing chain at '{current}'.");
            }

            if (chain.Count >= MaxParentChainDepth)
            {
                throw new InvalidOperationException(
                    $"VHDX differencing chain starting at '{fullLeafPath}' exceeds the maximum depth of {MaxParentChainDepth}.");
            }

            chain.Add(current);

            string? parentPath = GetParentPath(current);
            if (parentPath is null)
            {
                break;
            }

            if (!File.Exists(parentPath))
            {
                throw new FileNotFoundException(
                    $"Broken VHDX differencing chain: '{current}' references missing parent '{parentPath}'.",
                    parentPath);
            }

            current = parentPath;
        }

        // Let the Windows VHD driver validate parent linkage identifiers across the entire chain.
        using SafeVirtualDiskHandle verificationHandle = VirtDisk.OpenVhdx(
            fullLeafPath,
            readOnly: true,
            getInfoOnly: true,
            VirtDisk.OPEN_VIRTUAL_DISK_FLAG.OPEN_VIRTUAL_DISK_FLAG_NONE);

        return chain;
    }

    public (ulong VirtualSize, ulong PhysicalSize) GetDiskSizeInfo(string vhdxPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vhdxPath);

        string fullPath = Path.GetFullPath(vhdxPath);
        if (!File.Exists(fullPath))
        {
            throw new FileNotFoundException($"VHDX file '{fullPath}' does not exist.", fullPath);
        }

        using SafeVirtualDiskHandle handle = VirtDisk.OpenVhdx(
            fullPath,
            readOnly: true,
            getInfoOnly: true,
            VirtDisk.OPEN_VIRTUAL_DISK_FLAG.OPEN_VIRTUAL_DISK_FLAG_NO_PARENTS);

        VirtDisk.GET_VIRTUAL_DISK_INFO_SIZE sizeInfo = VirtDisk.GetSizeInfo(handle, fullPath);
        return (sizeInfo.VirtualSize, sizeInfo.PhysicalSize);
    }

    public void CreateSnapshot(string activeVhdxPath, string snapshotFrozenPath, string newActivePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(activeVhdxPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(snapshotFrozenPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(newActivePath);

        string fullActivePath = Path.GetFullPath(activeVhdxPath);
        string fullSnapshotPath = Path.GetFullPath(snapshotFrozenPath);
        string fullNewActivePath = Path.GetFullPath(newActivePath);

        if (!File.Exists(fullActivePath))
        {
            throw new FileNotFoundException(
                $"Active VHDX '{fullActivePath}' does not exist.",
                fullActivePath);
        }

        if (string.Equals(fullActivePath, fullSnapshotPath, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException(
                "Frozen snapshot path must differ from the active VHDX path.",
                nameof(snapshotFrozenPath));
        }

        if (string.Equals(fullSnapshotPath, fullNewActivePath, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException(
                "New active VHDX path must differ from the frozen snapshot path.",
                nameof(newActivePath));
        }

        if (File.Exists(fullSnapshotPath))
        {
            throw new IOException($"Snapshot path '{fullSnapshotPath}' already exists.");
        }

        bool reusesActivePath = string.Equals(fullNewActivePath, fullActivePath, StringComparison.OrdinalIgnoreCase);
        if (!reusesActivePath && File.Exists(fullNewActivePath))
        {
            throw new IOException($"New active VHDX path '{fullNewActivePath}' already exists.");
        }

        string? originalParentPath = GetParentPath(fullActivePath);

        EnsureParentDirectoryExists(fullSnapshotPath);
        EnsureParentDirectoryExists(fullNewActivePath);

        SetReadOnlyLock(fullActivePath, readOnly: false);
        File.Move(fullActivePath, fullSnapshotPath, overwrite: false);

        try
        {
            // Refresh parent locator metadata if the frozen snapshot moved into a different directory.
            if (originalParentPath is not null)
            {
                UpdateParentLocator(fullSnapshotPath, originalParentPath);
            }

            SetReadOnlyLock(fullSnapshotPath, readOnly: true);
            CreateDifferencingVhdx(fullNewActivePath, fullSnapshotPath);
        }
        catch
        {
            RollbackFailedSnapshotMove(fullActivePath, fullSnapshotPath, fullNewActivePath, originalParentPath);
            throw;
        }
    }

    public void RollbackToSnapshot(
        string currentActivePath,
        string targetFrozenSnapshotPath,
        string newActivePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(currentActivePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(targetFrozenSnapshotPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(newActivePath);

        string fullCurrentActivePath = Path.GetFullPath(currentActivePath);
        string fullTargetSnapshotPath = Path.GetFullPath(targetFrozenSnapshotPath);
        string fullNewActivePath = Path.GetFullPath(newActivePath);

        if (string.Equals(fullCurrentActivePath, fullTargetSnapshotPath, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException(
                "Current active VHDX path cannot be identical to the target frozen snapshot.",
                nameof(currentActivePath));
        }

        if (string.Equals(fullNewActivePath, fullTargetSnapshotPath, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException(
                "New active VHDX path cannot be identical to the target frozen snapshot.",
                nameof(newActivePath));
        }

        if (!File.Exists(fullTargetSnapshotPath))
        {
            throw new FileNotFoundException(
                $"Target frozen snapshot '{fullTargetSnapshotPath}' does not exist.",
                fullTargetSnapshotPath);
        }

        bool reusesCurrentPath = string.Equals(
            fullCurrentActivePath,
            fullNewActivePath,
            StringComparison.OrdinalIgnoreCase);

        if (!reusesCurrentPath && File.Exists(fullNewActivePath))
        {
            throw new IOException($"Target active VHDX path '{fullNewActivePath}' already exists.");
        }

        // Verify the snapshot chain is completely intact before deleting the current active diff.
        _ = ResolveParentChain(fullTargetSnapshotPath);

        SetReadOnlyLock(fullTargetSnapshotPath, readOnly: true);
        DeleteEphemeralDisk(fullCurrentActivePath);
        CreateDifferencingVhdx(fullNewActivePath, fullTargetSnapshotPath);
    }

    public async Task<long> CompactOfflineAsync(string vhdxPath, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vhdxPath);

        string fullPath = Path.GetFullPath(vhdxPath);
        if (!File.Exists(fullPath))
        {
            throw new FileNotFoundException($"VHDX file '{fullPath}' does not exist.", fullPath);
        }

        FileAttributes attributes = File.GetAttributes(fullPath);
        if ((attributes & FileAttributes.ReadOnly) != 0)
        {
            throw new InvalidOperationException(
                $"Cannot compact read-only VHDX '{fullPath}'. Only writable dynamic or active differencing disks can be compacted.");
        }

        long beforeSize = new FileInfo(fullPath).Length;

        using (await HostVhdxAttachGate.AcquireAsync(cancellationToken).ConfigureAwait(false))
        {
            await Task.Run(
                () => CompactSynchronously(fullPath, cancellationToken),
                cancellationToken).ConfigureAwait(false);
        }

        long afterSize = new FileInfo(fullPath).Length;
        return Math.Max(0L, beforeSize - afterSize);
    }

    public void MergeIntoParent(string childVhdxPath, uint mergeDepth = VirtDisk.MERGE_VIRTUAL_DISK_DEFAULT_MERGE_DEPTH)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(childVhdxPath);
        ArgumentOutOfRangeException.ThrowIfZero(mergeDepth);

        string fullPath = Path.GetFullPath(childVhdxPath);
        if (!File.Exists(fullPath))
        {
            throw new FileNotFoundException($"VHDX file '{fullPath}' does not exist.", fullPath);
        }

        using SafeVirtualDiskHandle handle = VirtDisk.OpenVhdxForMerge(fullPath, mergeDepth + 1);
        VirtDisk.Merge(handle, mergeDepth, fullPath);
    }

    public void DeleteEphemeralDisk(string vhdxPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vhdxPath);

        string fullPath = Path.GetFullPath(vhdxPath);
        if (!File.Exists(fullPath))
        {
            return;
        }

        FileAttributes attributes = File.GetAttributes(fullPath);
        if ((attributes & FileAttributes.ReadOnly) != 0)
        {
            File.SetAttributes(fullPath, attributes & ~FileAttributes.ReadOnly);
        }

        File.Delete(fullPath);
    }

    private static void CompactSynchronously(string fullPath, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        using SafeVirtualDiskHandle handle = VirtDisk.OpenVhdx(
            fullPath,
            readOnly: false,
            getInfoOnly: false,
            VirtDisk.OPEN_VIRTUAL_DISK_FLAG.OPEN_VIRTUAL_DISK_FLAG_NONE);

        // Phase 1: Attach read-only with no drive letter for NTFS file-system-aware compaction.
        bool attached = false;
        try
        {
            VirtDisk.Attach(
                handle,
                VirtDisk.ATTACH_VIRTUAL_DISK_FLAG.ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY
                    | VirtDisk.ATTACH_VIRTUAL_DISK_FLAG.ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER,
                fullPath);
            attached = true;

            cancellationToken.ThrowIfCancellationRequested();
            VirtDisk.Compact(
                handle,
                VirtDisk.COMPACT_VIRTUAL_DISK_FLAG.COMPACT_VIRTUAL_DISK_FLAG_NONE,
                fullPath);
        }
        finally
        {
            if (attached)
            {
                VirtDisk.Detach(handle, fullPath);
            }
        }

        // Phase 2: Detached file-system-agnostic zero-block scan to reclaim any remaining zeroed blocks.
        cancellationToken.ThrowIfCancellationRequested();
        VirtDisk.Compact(
            handle,
            VirtDisk.COMPACT_VIRTUAL_DISK_FLAG.COMPACT_VIRTUAL_DISK_FLAG_NONE,
            fullPath);
    }

    private static void UpdateParentLocator(string childVhdxPath, string parentVhdxPath)
    {
        using SafeVirtualDiskHandle handle = VirtDisk.OpenVhdx(
            childVhdxPath,
            readOnly: false,
            getInfoOnly: false,
            VirtDisk.OPEN_VIRTUAL_DISK_FLAG.OPEN_VIRTUAL_DISK_FLAG_NO_PARENTS);

        VirtDisk.SetParentFilePath(handle, parentVhdxPath, childVhdxPath);
    }

    private static void RollbackFailedSnapshotMove(
        string fullActivePath,
        string fullSnapshotPath,
        string fullNewActivePath,
        string? originalParentPath)
    {
        try
        {
            if (File.Exists(fullNewActivePath)
                && !string.Equals(fullNewActivePath, fullSnapshotPath, StringComparison.OrdinalIgnoreCase))
            {
                FileAttributes newAttributes = File.GetAttributes(fullNewActivePath);
                if ((newAttributes & FileAttributes.ReadOnly) != 0)
                {
                    File.SetAttributes(fullNewActivePath, newAttributes & ~FileAttributes.ReadOnly);
                }

                File.Delete(fullNewActivePath);
            }

            if (File.Exists(fullSnapshotPath) && !File.Exists(fullActivePath))
            {
                FileAttributes snapAttributes = File.GetAttributes(fullSnapshotPath);
                if ((snapAttributes & FileAttributes.ReadOnly) != 0)
                {
                    File.SetAttributes(fullSnapshotPath, snapAttributes & ~FileAttributes.ReadOnly);
                }

                File.Move(fullSnapshotPath, fullActivePath, overwrite: false);

                if (originalParentPath is not null)
                {
                    UpdateParentLocator(fullActivePath, originalParentPath);
                }
            }
        }
        catch (IOException)
        {
            // Preserve the original snapshot creation exception if best-effort rollback fails.
        }
        catch (UnauthorizedAccessException)
        {
            // Preserve the original snapshot creation exception if best-effort rollback fails.
        }
        catch (Win32Exception)
        {
            // Preserve the original snapshot creation exception if best-effort rollback fails.
        }
    }

    private static string SelectBestParentCandidate(IReadOnlyList<string> candidates, string baseDirectory)
    {
        string? firstNonVolumeCandidate = null;
        string? firstExistingVolumeCandidate = null;

        for (int i = 0; i < candidates.Count; i++)
        {
            string rawCandidate = candidates[i];
            bool isVolumePath = rawCandidate.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase);
            string resolved = ResolveCandidatePath(rawCandidate, baseDirectory, isVolumePath);

            if (!isVolumePath)
            {
                firstNonVolumeCandidate ??= resolved;
                if (File.Exists(resolved))
                {
                    return resolved;
                }
            }
            else if (firstExistingVolumeCandidate is null && File.Exists(resolved))
            {
                firstExistingVolumeCandidate = resolved;
            }
        }

        if (firstExistingVolumeCandidate is not null)
        {
            return firstExistingVolumeCandidate;
        }

        return firstNonVolumeCandidate ?? ResolveCandidatePath(candidates[0], baseDirectory, isVolumePath: false);
    }

    private static string ResolveCandidatePath(string candidate, string baseDirectory, bool isVolumePath)
    {
        if (isVolumePath)
        {
            return candidate;
        }

        if (Path.IsPathFullyQualified(candidate))
        {
            return Path.GetFullPath(candidate);
        }

        return string.IsNullOrEmpty(baseDirectory)
            ? Path.GetFullPath(candidate)
            : Path.GetFullPath(candidate, baseDirectory);
    }

    private static void EnsureParentDirectoryExists(string fullFilePath)
    {
        string? directory = Path.GetDirectoryName(fullFilePath);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }
    }
}
