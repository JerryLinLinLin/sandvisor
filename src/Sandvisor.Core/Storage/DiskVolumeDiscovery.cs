using System.ComponentModel;
using System.Globalization;
using System.Runtime.InteropServices;
using Sandvisor.Core.Interop;

namespace Sandvisor.Core.Storage;

internal readonly record struct DiskVolumeInfo(
    string VolumeGuidPath,
    int PartitionNumber,
    string FileSystemName,
    string VolumeLabel);

internal static partial class DiskVolumeDiscovery
{
    private const uint FileShareRead = 0x00000001u;
    private const uint FileShareWrite = 0x00000002u;
    private const uint FileShareDelete = 0x00000004u;
    private const uint OpenExisting = 3u;
    private const uint IoctlStorageGetDeviceNumber = 0x002D1080u;
    private const uint FileDeviceDisk = 7u;

    [StructLayout(LayoutKind.Sequential)]
    internal struct StorageDeviceNumber
    {
        public uint DeviceType;
        public uint DeviceNumber;
        public uint PartitionNumber;
    }

    static unsafe DiskVolumeDiscovery()
    {
        if (sizeof(StorageDeviceNumber) != 12)
        {
            throw new InvalidOperationException(
                $"StorageDeviceNumber native struct size mismatch: {sizeof(StorageDeviceNumber)} != 12.");
        }
    }

    internal static unsafe int NativeStorageDeviceNumberSize => sizeof(StorageDeviceNumber);

    internal static unsafe IReadOnlyList<DiskVolumeInfo> EnumerateVolumesForDisk(int targetDiskNumber)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(targetDiskNumber);

        var volumes = new List<DiskVolumeInfo>();
        char[] volumeBuffer = new char[256];

        fixed (char* bufferPtr = volumeBuffer)
        {
            using SafeFindVolumeHandle findHandle = VirtDisk.FindFirstVolume(bufferPtr, (uint)volumeBuffer.Length);
            if (findHandle.IsInvalid)
            {
                return volumes;
            }

            while (true)
            {
                int nullIndex = Array.IndexOf(volumeBuffer, '\0');
                int length = nullIndex >= 0 ? nullIndex : volumeBuffer.Length;
                if (length > 0)
                {
                    string volumeGuidPath = EnsureTrailingBackslash(new string(volumeBuffer, 0, length));
                    if (TryGetDiskPartitionNumber(volumeGuidPath, out uint diskNumber, out uint partitionNumber)
                        && diskNumber == (uint)targetDiskNumber
                        && partitionNumber is > 0 and <= int.MaxValue
                        && TryGetVolumeFileSystemAndLabel(volumeGuidPath, out string fileSystem, out string label))
                    {
                        volumes.Add(new DiskVolumeInfo(
                            VolumeGuidPath: volumeGuidPath,
                            PartitionNumber: checked((int)partitionNumber),
                            FileSystemName: fileSystem,
                            VolumeLabel: label));
                    }
                }

                Array.Clear(volumeBuffer);
                if (VirtDisk.FindNextVolume(findHandle, bufferPtr, (uint)volumeBuffer.Length) == 0)
                {
                    break;
                }
            }
        }

        volumes.Sort(static (left, right) => left.PartitionNumber.CompareTo(right.PartitionNumber));
        return volumes;
    }

    internal static async Task<DiskVolumeInfo> WaitForSingleVolumeAsync(
        int diskNumber,
        string expectedFileSystem,
        string? expectedLabel,
        int maxAttempts,
        int delayMs,
        CancellationToken cancellationToken)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(diskNumber);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedFileSystem);

        for (int attempt = 0; attempt < maxAttempts; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            IReadOnlyList<DiskVolumeInfo> volumes = EnumerateVolumesForDisk(diskNumber);
            for (int i = 0; i < volumes.Count; i++)
            {
                DiskVolumeInfo candidate = volumes[i];
                if (!candidate.FileSystemName.Equals(expectedFileSystem, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (!string.IsNullOrWhiteSpace(expectedLabel)
                    && !candidate.VolumeLabel.Equals(expectedLabel, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (Directory.Exists(candidate.VolumeGuidPath))
                {
                    return candidate;
                }
            }

            await Task.Delay(delayMs, cancellationToken).ConfigureAwait(false);
        }

        throw new TimeoutException(
            string.Create(
                CultureInfo.InvariantCulture,
                $"Timed out waiting for formatted {expectedFileSystem} volume (label='{expectedLabel ?? string.Empty}') on PhysicalDrive{diskNumber}."));
    }

    internal static async Task<(DiskVolumeInfo EfiVolume, DiskVolumeInfo WindowsVolume)> WaitForBaseImageVolumesAsync(
        int diskNumber,
        int maxAttempts,
        int delayMs,
        CancellationToken cancellationToken)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(diskNumber);

        for (int attempt = 0; attempt < maxAttempts; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            IReadOnlyList<DiskVolumeInfo> volumes = EnumerateVolumesForDisk(diskNumber);
            DiskVolumeInfo? efiVolume = null;
            DiskVolumeInfo? windowsVolume = null;

            for (int i = 0; i < volumes.Count; i++)
            {
                DiskVolumeInfo candidate = volumes[i];
                if (!Directory.Exists(candidate.VolumeGuidPath))
                {
                    continue;
                }

                if (efiVolume is null
                    && candidate.FileSystemName.Equals("FAT32", StringComparison.OrdinalIgnoreCase)
                    && candidate.VolumeLabel.Equals("System", StringComparison.OrdinalIgnoreCase))
                {
                    efiVolume = candidate;
                }
                else if (windowsVolume is null
                    && candidate.FileSystemName.Equals("NTFS", StringComparison.OrdinalIgnoreCase)
                    && candidate.VolumeLabel.Equals("Windows", StringComparison.OrdinalIgnoreCase))
                {
                    windowsVolume = candidate;
                }
            }

            if (efiVolume.HasValue && windowsVolume.HasValue)
            {
                return (efiVolume.Value, windowsVolume.Value);
            }

            await Task.Delay(delayMs, cancellationToken).ConfigureAwait(false);
        }

        throw new TimeoutException(
            string.Create(
                CultureInfo.InvariantCulture,
                $"Timed out waiting for formatted System (FAT32) and Windows (NTFS) volumes on PhysicalDrive{diskNumber}."));
    }

    internal static void MountVolumeToDirectory(string mountDirectory, string volumeGuidPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(mountDirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(volumeGuidPath);

        string mountWithSlash = EnsureTrailingBackslash(mountDirectory);
        string volumeWithSlash = EnsureTrailingBackslash(volumeGuidPath);

        if (VirtDisk.SetVolumeMountPoint(mountWithSlash, volumeWithSlash) != 0)
        {
            return;
        }

        int errorCode = Marshal.GetLastPInvokeError();
        throw new Win32Exception(
            errorCode,
            $"SetVolumeMountPointW failed mounting '{volumeWithSlash}' to '{mountWithSlash}' (Win32 error {errorCode}).");
    }

    internal static string EnsureTrailingBackslash(string path) =>
        path.EndsWith('\\') ? path : $"{path}\\";

    private static unsafe bool TryGetDiskPartitionNumber(
        string volumeGuidPath,
        out uint diskNumber,
        out uint partitionNumber)
    {
        diskNumber = 0;
        partitionNumber = 0;

        string devicePath = volumeGuidPath.TrimEnd('\\');
        if (string.IsNullOrWhiteSpace(devicePath))
        {
            return false;
        }

        using SafeKernelHandle volumeHandle = CreateFileW(
            devicePath,
            dwDesiredAccess: 0,
            FileShareRead | FileShareWrite | FileShareDelete,
            lpSecurityAttributes: nint.Zero,
            OpenExisting,
            dwFlagsAndAttributes: 0,
            hTemplateFile: nint.Zero);

        if (volumeHandle.IsInvalid)
        {
            return false;
        }

        StorageDeviceNumber deviceNumber = default;
        if (!DeviceIoControl(
                volumeHandle,
                IoctlStorageGetDeviceNumber,
                lpInBuffer: null,
                nInBufferSize: 0,
                &deviceNumber,
                (uint)sizeof(StorageDeviceNumber),
                out _,
                lpOverlapped: nint.Zero))
        {
            return false;
        }

        if (deviceNumber.DeviceType != FileDeviceDisk)
        {
            return false;
        }

        diskNumber = deviceNumber.DeviceNumber;
        partitionNumber = deviceNumber.PartitionNumber;
        return true;
    }

    private static unsafe bool TryGetVolumeFileSystemAndLabel(
        string volumeRootWithSlash,
        out string fileSystemName,
        out string volumeLabel)
    {
        fileSystemName = string.Empty;
        volumeLabel = string.Empty;

        char* labelBuffer = stackalloc char[261];
        char* fsBuffer = stackalloc char[64];
        labelBuffer[0] = '\0';
        fsBuffer[0] = '\0';

        if (!GetVolumeInformationW(
                volumeRootWithSlash,
                labelBuffer,
                261u,
                out _,
                out _,
                out _,
                fsBuffer,
                64u))
        {
            return false;
        }

        fileSystemName = ReadNullTerminated(fsBuffer, 64);
        volumeLabel = ReadNullTerminated(labelBuffer, 261);
        return !string.IsNullOrEmpty(fileSystemName);
    }

    private static unsafe string ReadNullTerminated(char* buffer, int maxChars)
    {
        int length = 0;
        while (length < maxChars && buffer[length] != '\0')
        {
            length++;
        }

        return length > 0 ? new string(buffer, 0, length) : string.Empty;
    }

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

    [LibraryImport("kernel32.dll", EntryPoint = "DeviceIoControl", SetLastError = true)]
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

    [LibraryImport("kernel32.dll", EntryPoint = "GetVolumeInformationW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool GetVolumeInformationW(
        string lpRootPathName,
        char* lpVolumeNameBuffer,
        uint nVolumeNameSize,
        out uint lpVolumeSerialNumber,
        out uint lpMaximumComponentLength,
        out uint lpFileSystemFlags,
        char* lpFileSystemNameBuffer,
        uint nFileSystemNameSize);
}
