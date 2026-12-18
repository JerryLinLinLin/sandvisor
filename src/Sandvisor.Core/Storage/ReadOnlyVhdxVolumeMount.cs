using System.Globalization;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Sandvisor.Core.Interop;

namespace Sandvisor.Core.Storage;

/// <summary>
/// Attaches a VHDX strictly read-only with no drive letter (<c>ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY |
/// ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER</c>) and resolves its Windows NTFS <c>\\?\Volume{GUID}\</c>
/// root path via <c>IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS</c> so offline inspection and artifact extraction
/// never mutate the virtual disk or invalidate saved VM state (<c>.vmrs</c>).
/// </summary>
public sealed partial class ReadOnlyVhdxVolumeMount : IDisposable
{
    [StructLayout(LayoutKind.Sequential)]
    private struct DiskExtent
    {
        public uint DiskNumber;
        public long StartingOffset;
        public long ExtentLength;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct VolumeDiskExtents
    {
        public uint NumberOfDiskExtents;
        public DiskExtent FirstExtent;
    }

    private const uint FileShareRead = 0x00000001u;
    private const uint FileShareWrite = 0x00000002u;
    private const uint FileShareDelete = 0x00000004u;
    private const uint OpenExisting = 3u;
    private const uint IoctlVolumeGetVolumeDiskExtents = 0x00560000u;
    private const int ErrorMoreData = 234;
    private const int VolumePollMaxAttempts = 100;
    private const int FallbackAcceptAttemptThreshold = 20;
    private const int VolumePollDelayMs = 100;

    private readonly SafeVirtualDiskHandle _handle;
    private readonly HostVhdxAttachGate.Lease _attachLease;
    private int _disposed;

    private ReadOnlyVhdxVolumeMount(
        SafeVirtualDiskHandle handle,
        HostVhdxAttachGate.Lease attachLease,
        string volumeRootPath,
        int diskNumber)
    {
        _handle = handle;
        _attachLease = attachLease;
        VolumeRootPath = volumeRootPath;
        DiskNumber = diskNumber;
    }

    public string VolumeRootPath { get; }

    public int DiskNumber { get; }

    public static Task<ReadOnlyVhdxVolumeMount> AttachAsync(
        string vhdxPath,
        CancellationToken cancellationToken = default) =>
        AttachInternalAsync(vhdxPath, readOnly: true, cancellationToken);

    public static Task<ReadOnlyVhdxVolumeMount> AttachReadWriteAsync(
        string vhdxPath,
        CancellationToken cancellationToken = default) =>
        AttachInternalAsync(vhdxPath, readOnly: false, cancellationToken);

    private static async Task<ReadOnlyVhdxVolumeMount> AttachInternalAsync(
        string vhdxPath,
        bool readOnly,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vhdxPath);

        string fullPath = Path.GetFullPath(vhdxPath);
        if (!File.Exists(fullPath))
        {
            throw new FileNotFoundException($"VHDX file '{fullPath}' does not exist.", fullPath);
        }

        HostVhdxAttachGate.Lease attachLease = await HostVhdxAttachGate
            .AcquireAsync(cancellationToken)
            .ConfigureAwait(false);
        SafeVirtualDiskHandle? handle = null;
        bool attached = false;
        try
        {
            handle = VirtDisk.OpenVhdx(
                fullPath,
                readOnly: readOnly,
                getInfoOnly: false,
                VirtDisk.OPEN_VIRTUAL_DISK_FLAG.OPEN_VIRTUAL_DISK_FLAG_NONE);

            VirtDisk.ATTACH_VIRTUAL_DISK_FLAG flags = readOnly
                ? VirtDisk.ATTACH_VIRTUAL_DISK_FLAG.ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY
                    | VirtDisk.ATTACH_VIRTUAL_DISK_FLAG.ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER
                : VirtDisk.ATTACH_VIRTUAL_DISK_FLAG.ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER;

            VirtDisk.Attach(handle, flags, fullPath);
            attached = true;

            string physicalPath = VirtDisk.GetPhysicalPath(handle, fullPath);
            int diskNumber = ParsePhysicalDriveNumber(physicalPath);
            string volumeRoot = await WaitForWindowsVolumeAsync(
                diskNumber,
                fullPath,
                cancellationToken).ConfigureAwait(false);

            return new ReadOnlyVhdxVolumeMount(handle, attachLease, volumeRoot, diskNumber);
        }
        catch
        {
            if (handle is not null)
            {
                if (attached)
                {
                    DetachAndDispose(handle);
                }
                else
                {
                    handle.Dispose();
                }
            }

            attachLease.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try
        {
            DetachAndDispose(_handle);
        }
        finally
        {
            _attachLease.Dispose();
        }
    }

    [GeneratedRegex(@"PhysicalDrive(\d+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PhysicalDriveRegex();

    private static int ParsePhysicalDriveNumber(string physicalPath)
    {
        Match match = PhysicalDriveRegex().Match(physicalPath);
        if (!match.Success
            || !int.TryParse(match.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int diskNumber))
        {
            throw new InvalidOperationException(
                $"Unexpected physical disk path '{physicalPath}' returned for read-only VHDX mount.");
        }

        return diskNumber;
    }

    private static async Task<string> WaitForWindowsVolumeAsync(
        int diskNumber,
        string vhdxPath,
        CancellationToken cancellationToken)
    {
        string? fallbackVolume = null;

        for (int attempt = 0; attempt < VolumePollMaxAttempts; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            (string? osVolume, string? nonEfiFallback) = FindVolumeForDisk((uint)diskNumber);
            if (!string.IsNullOrEmpty(osVolume))
            {
                return osVolume;
            }

            if (!string.IsNullOrEmpty(nonEfiFallback))
            {
                fallbackVolume = nonEfiFallback;
                if (attempt >= FallbackAcceptAttemptThreshold && Directory.Exists(fallbackVolume))
                {
                    return fallbackVolume;
                }
            }

            await Task.Delay(VolumePollDelayMs, cancellationToken).ConfigureAwait(false);
        }

        if (!string.IsNullOrEmpty(fallbackVolume) && Directory.Exists(fallbackVolume))
        {
            return fallbackVolume;
        }

        throw new TimeoutException(
            $"Timed out waiting for a readable Windows volume on read-only mounted VHDX '{vhdxPath}' (PhysicalDrive{diskNumber}).");
    }

    private static unsafe (string? OsVolume, string? FallbackVolume) FindVolumeForDisk(uint targetDiskNumber)
    {
        char[] volumeBuffer = new char[256];
        string? fallbackVolume = null;

        fixed (char* bufferPtr = volumeBuffer)
        {
            using SafeFindVolumeHandle findHandle = VirtDisk.FindFirstVolume(bufferPtr, (uint)volumeBuffer.Length);
            if (findHandle.IsInvalid)
            {
                return (null, null);
            }

            while (true)
            {
                int nullIndex = Array.IndexOf(volumeBuffer, '\0');
                int length = nullIndex >= 0 ? nullIndex : volumeBuffer.Length;
                if (length > 0)
                {
                    string volumeGuidPath = new(volumeBuffer, 0, length);
                    if (VolumeBelongsToDisk(volumeGuidPath, targetDiskNumber) && Directory.Exists(volumeGuidPath))
                    {
                        if (Directory.Exists(Path.Combine(volumeGuidPath, "Windows")))
                        {
                            return (volumeGuidPath, volumeGuidPath);
                        }

                        if (!Directory.Exists(Path.Combine(volumeGuidPath, "EFI")))
                        {
                            fallbackVolume ??= volumeGuidPath;
                        }
                    }
                }

                Array.Clear(volumeBuffer);
                if (VirtDisk.FindNextVolume(findHandle, bufferPtr, (uint)volumeBuffer.Length) == 0)
                {
                    break;
                }
            }
        }

        return (null, fallbackVolume);
    }

    private static unsafe bool VolumeBelongsToDisk(string volumeGuidPath, uint targetDiskNumber)
    {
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

        VolumeDiskExtents extents = default;
        bool ok = DeviceIoControl(
            volumeHandle,
            IoctlVolumeGetVolumeDiskExtents,
            lpInBuffer: null,
            nInBufferSize: 0,
            &extents,
            (uint)sizeof(VolumeDiskExtents),
            out _,
            lpOverlapped: nint.Zero);

        if (!ok)
        {
            int error = Marshal.GetLastPInvokeError();
            if (error != ErrorMoreData)
            {
                return false;
            }
        }

        return extents.NumberOfDiskExtents >= 1 && extents.FirstExtent.DiskNumber == targetDiskNumber;
    }

    private static void DetachAndDispose(SafeVirtualDiskHandle handle)
    {
        try
        {
            if (!handle.IsInvalid && !handle.IsClosed)
            {
                _ = VirtDisk.DetachVirtualDisk(
                    handle,
                    VirtDisk.DETACH_VIRTUAL_DISK_FLAG.DETACH_VIRTUAL_DISK_FLAG_NONE,
                    providerSpecificFlags: 0);
            }
        }
        finally
        {
            handle.Dispose();
        }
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
}
