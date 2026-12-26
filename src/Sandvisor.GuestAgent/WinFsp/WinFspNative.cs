using System.Reflection;
using Microsoft.Win32;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Sandvisor.GuestAgent.WinFsp;

/// <summary>
/// Bit-exact Native AOT C ABI bindings for WinFsp (winfsp-x64.dll / winfsp-a64.dll) matching official
/// winfsp/inc/winfsp/fsctl.h and winfsp/inc/winfsp/winfsp.h static assertions
/// (VolumeParams=504, VolumeInfo=88, FileInfo=72, DirInfo=104, Interface=64 ptrs).
/// </summary>
internal static unsafe partial class WinFspNative
{
    public const string DiskDeviceName = "WinFsp.Disk";

    public const int StatusSuccess = 0x00000000;
    public const int StatusInvalidParameter = unchecked((int)0xC000000D);
    public const int StatusNoSuchFile = unchecked((int)0xC000000F);
    public const int StatusEndOfFile = unchecked((int)0xC0000011);
    public const int StatusAccessDenied = unchecked((int)0xC0000022);
    public const int StatusBufferTooSmall = unchecked((int)0xC0000023);
    public const int StatusObjectNameInvalid = unchecked((int)0xC0000033);
    public const int StatusObjectNameNotFound = unchecked((int)0xC0000034);
    public const int StatusObjectNameCollision = unchecked((int)0xC0000035);
    public const int StatusObjectPathNotFound = unchecked((int)0xC000003A);
    public const int StatusMediaWriteProtected = unchecked((int)0xC00000A2);
    public const int StatusFileIsADirectory = unchecked((int)0xC00000BA);
    public const int StatusDirectoryNotEmpty = unchecked((int)0xC0000101);
    public const int StatusNotADirectory = unchecked((int)0xC0000103);
    public const int StatusNotImplemented = unchecked((int)0xC0000002);
    public const int StatusIoDeviceError = unchecked((int)0xC0000185);

    public const uint FileAttributeReadOnly = 0x00000001;
    public const uint FileAttributeDirectory = 0x00000010;
    public const uint FileAttributeArchive = 0x00000020;
    public const uint FileAttributeNormal = 0x00000080;

    public const uint FileDirectoryFile = 0x00000001;
    public const uint FspCleanupDelete = 0x00000001;
    public const int VolumeNameMaxChars = 256;

    private const string LogicalDllName = "winfsp";

    private static readonly Lock s_loadLock = new();
    private static nint s_loadedDllHandle;

    public static string DllName => RuntimeInformation.ProcessArchitecture == Architecture.Arm64
        ? "winfsp-a64.dll"
        : "winfsp-x64.dll";

    static WinFspNative()
    {
        // Compile-time / startup ABI layout guards matching official winfsp/fsctl.h static_asserts
        if (sizeof(FspFsctlVolumeParams) != 504)
        {
            throw new InvalidOperationException($"FspFsctlVolumeParams size mismatch: {sizeof(FspFsctlVolumeParams)} != 504.");
        }

        if (sizeof(FspFsctlVolumeInfo) != 88)
        {
            throw new InvalidOperationException($"FspFsctlVolumeInfo size mismatch: {sizeof(FspFsctlVolumeInfo)} != 88.");
        }

        if (sizeof(FspFsctlFileInfo) != 72)
        {
            throw new InvalidOperationException($"FspFsctlFileInfo size mismatch: {sizeof(FspFsctlFileInfo)} != 72.");
        }

        if (sizeof(FspFsctlDirInfoHeader) != 104)
        {
            throw new InvalidOperationException($"FspFsctlDirInfoHeader size mismatch: {sizeof(FspFsctlDirInfoHeader)} != 104.");
        }

        if (sizeof(FspFileSystemInterface) != 64 * sizeof(nint))
        {
            throw new InvalidOperationException($"FspFileSystemInterface size mismatch: {sizeof(FspFileSystemInterface)} != {64 * sizeof(nint)}.");
        }

        if (nint.Size == 8)
        {
            if (Marshal.OffsetOf<FspFileSystemHeader>(nameof(FspFileSystemHeader.UserContext)) != 8
                || Marshal.OffsetOf<FspFileSystemHeader>(nameof(FspFileSystemHeader.VolumeName)) != 16
                || Marshal.OffsetOf<FspFileSystemHeader>(nameof(FspFileSystemHeader.VolumeHandle)) != 528)
            {
                throw new InvalidOperationException(
                    "FspFileSystemHeader 64-bit ABI layout mismatch with winfsp.h.");
            }
        }

        NativeLibrary.SetDllImportResolver(typeof(WinFspNative).Assembly, ResolveWinFspLibrary);
    }

    public static bool TryEnsureWinFspLoaded()
    {
        if (Volatile.Read(ref s_loadedDllHandle) != nint.Zero)
        {
            return true;
        }

        lock (s_loadLock)
        {
            if (s_loadedDllHandle != nint.Zero)
            {
                return true;
            }

            string architectureDllName = DllName;
            if (NativeLibrary.TryLoad(architectureDllName, out nint direct))
            {
                Volatile.Write(ref s_loadedDllHandle, direct);
                return true;
            }

            IReadOnlyList<string> candidates = ResolveCandidateDllPaths(
                architectureDllName,
                TryReadWinFspInstallDir(RegistryView.Registry32),
                TryReadWinFspInstallDir(RegistryView.Registry64));

            for (int i = 0; i < candidates.Count; i++)
            {
                string path = candidates[i];
                if (File.Exists(path) && NativeLibrary.TryLoad(path, out nint handle))
                {
                    Volatile.Write(ref s_loadedDllHandle, handle);
                    return true;
                }
            }

            return false;
        }
    }

    internal static IReadOnlyList<string> ResolveCandidateDllPaths(
        string architectureDllName,
        string? registryInstallDir32,
        string? registryInstallDir64)
    {
        List<string> candidates = [];

        void TryAddInstallDir(string? installDir)
        {
            if (string.IsNullOrWhiteSpace(installDir))
            {
                return;
            }

            string trimmed = installDir.Trim().Trim('"').TrimEnd('\\');
            if (string.IsNullOrWhiteSpace(trimmed))
            {
                return;
            }

            string dllPath = Path.Combine(trimmed, "bin", architectureDllName);
            for (int i = 0; i < candidates.Count; i++)
            {
                if (string.Equals(candidates[i], dllPath, StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }
            }

            candidates.Add(dllPath);
        }

        TryAddInstallDir(registryInstallDir32);
        TryAddInstallDir(registryInstallDir64);
        TryAddInstallDir(@"C:\Program Files (x86)\WinFsp");
        TryAddInstallDir(@"C:\Program Files\WinFsp");
        return candidates;
    }

    internal static string? TryReadWinFspInstallDir() =>
        TryReadWinFspInstallDir(RegistryView.Registry32) ?? TryReadWinFspInstallDir(RegistryView.Registry64);

    internal static string? TryReadWinFspInstallDir(RegistryView view)
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        try
        {
            using RegistryKey baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using RegistryKey? winFspKey = baseKey.OpenSubKey(@"SOFTWARE\WinFsp", writable: false);
            return winFspKey?.GetValue("InstallDir") as string;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
        catch (System.Security.SecurityException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
    }

    private static nint ResolveWinFspLibrary(
        string libraryName,
        Assembly assembly,
        DllImportSearchPath? searchPath)
    {
        if (string.Equals(libraryName, LogicalDllName, StringComparison.OrdinalIgnoreCase)
            || string.Equals(libraryName, "winfsp-x64.dll", StringComparison.OrdinalIgnoreCase)
            || string.Equals(libraryName, "winfsp-a64.dll", StringComparison.OrdinalIgnoreCase))
        {
            return TryEnsureWinFspLoaded() ? Volatile.Read(ref s_loadedDllHandle) : nint.Zero;
        }

        return nint.Zero;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FspFsctlVolumeParams
    {
        public ushort Version;
        public ushort SectorSize;
        public ushort SectorsPerAllocationUnit;
        public ushort MaxComponentLength;
        public ulong VolumeCreationTime;
        public uint VolumeSerialNumber;
        public uint TransactTimeout;
        public uint IrpTimeout;
        public uint IrpCapacity;
        public uint FileInfoTimeout;
        public uint Flags; // Bitfield: bit0=CaseSensitive, bit1=CasePreserved, bit2=UnicodeOnDisk, bit9=ReadOnlyVolume, bit10=PostCleanupWhenModifiedOnly, bit16=UmFileContextIsUserContext2
        public fixed char Prefix[192];
        public fixed char FileSystemName[16];
        public uint V1Flags;
        public uint VolumeInfoTimeout;
        public uint DirInfoTimeout;
        public uint SecurityTimeout;
        public uint StreamInfoTimeout;
        public uint EaTimeout;
        public uint FsextControlCode;
        public uint Reserved32;
        public ulong Reserved64_0;
        public ulong Reserved64_1;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FspFsctlVolumeInfo
    {
        public ulong TotalSize;
        public ulong FreeSize;
        public ushort VolumeLabelLength;
        public fixed char VolumeLabel[32];
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FspFsctlFileInfo
    {
        public uint FileAttributes;
        public uint ReparseTag;
        public ulong AllocationSize;
        public ulong FileSize;
        public ulong CreationTime;
        public ulong LastAccessTime;
        public ulong LastWriteTime;
        public ulong ChangeTime;
        public ulong IndexNumber;
        public uint HardLinks;
        public uint EaSize;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FspFsctlDirInfoHeader
    {
        public ushort Size;
        public FspFsctlFileInfo FileInfo;
        public ulong NextOffset;
        public ulong Padding1;
        public ulong Padding2;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FspFileSystemHeader
    {
        public ushort Version;
        public nint UserContext;
        public fixed char VolumeName[VolumeNameMaxChars];
        public nint VolumeHandle;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FspFileSystemInterface
    {
        public delegate* unmanaged[Cdecl]<nint, FspFsctlVolumeInfo*, int> GetVolumeInfo;
        public delegate* unmanaged[Cdecl]<nint, char*, FspFsctlVolumeInfo*, int> SetVolumeLabel;
        public delegate* unmanaged[Cdecl]<nint, char*, uint*, nint, nuint*, int> GetSecurityByName;
        public delegate* unmanaged[Cdecl]<nint, char*, uint, uint, uint, nint, ulong, nint*, FspFsctlFileInfo*, int> Create;
        public delegate* unmanaged[Cdecl]<nint, char*, uint, uint, nint*, FspFsctlFileInfo*, int> Open;
        public delegate* unmanaged[Cdecl]<nint, nint, uint, byte, ulong, FspFsctlFileInfo*, int> Overwrite;
        public delegate* unmanaged[Cdecl]<nint, nint, char*, uint, void> Cleanup;
        public delegate* unmanaged[Cdecl]<nint, nint, void> Close;
        public delegate* unmanaged[Cdecl]<nint, nint, nint, ulong, uint, uint*, int> Read;
        public delegate* unmanaged[Cdecl]<nint, nint, nint, ulong, uint, byte, byte, uint*, FspFsctlFileInfo*, int> Write;
        public delegate* unmanaged[Cdecl]<nint, nint, FspFsctlFileInfo*, int> Flush;
        public delegate* unmanaged[Cdecl]<nint, nint, FspFsctlFileInfo*, int> GetFileInfo;
        public delegate* unmanaged[Cdecl]<nint, nint, uint, ulong, ulong, ulong, ulong, FspFsctlFileInfo*, int> SetBasicInfo;
        public delegate* unmanaged[Cdecl]<nint, nint, ulong, byte, FspFsctlFileInfo*, int> SetFileSize;
        public delegate* unmanaged[Cdecl]<nint, nint, char*, int> CanDelete;
        public delegate* unmanaged[Cdecl]<nint, nint, char*, char*, byte, int> Rename;
        public delegate* unmanaged[Cdecl]<nint, nint, nint, nuint*, int> GetSecurity;
        public delegate* unmanaged[Cdecl]<nint, nint, uint, nint, int> SetSecurity;
        public delegate* unmanaged[Cdecl]<nint, nint, char*, char*, nint, uint, uint*, int> ReadDirectory;
        public nint ResolveReparsePoints;
        public nint GetReparsePoint;
        public nint SetReparsePoint;
        public nint DeleteReparsePoint;
        public nint GetStreamInfo;
        public delegate* unmanaged[Cdecl]<nint, nint, char*, FspFsctlDirInfoHeader*, int> GetDirInfoByName;
        public nint Control;
        public nint SetDelete;
        public nint CreateEx;
        public nint OverwriteEx;
        public nint GetEa;
        public nint SetEa;
        public nint Obsolete0;
        public nint DispatcherStopped;
        public Reserved31 Reserved;
    }

    [InlineArray(31)]
    public struct Reserved31
    {
        private nint _element0;
    }

    [LibraryImport(LogicalDllName, StringMarshalling = StringMarshalling.Utf16)]
    public static partial int FspFileSystemCreate(
        string devicePath,
        in FspFsctlVolumeParams volumeParams,
        in FspFileSystemInterface fsInterface,
        out nint fileSystem);

    [LibraryImport(LogicalDllName)]
    public static partial void FspFileSystemDelete(nint fileSystem);

    [LibraryImport(LogicalDllName)]
    public static partial int FspFsctlMakeMountdev(
        nint volumeHandle,
        [MarshalAs(UnmanagedType.U1)] bool persistent,
        out Guid uniqueId);

    [LibraryImport(LogicalDllName, StringMarshalling = StringMarshalling.Utf16)]
    public static partial int FspFileSystemSetMountPoint(nint fileSystem, string? mountPoint);

    [LibraryImport(LogicalDllName)]
    public static partial int FspFileSystemStartDispatcher(nint fileSystem, uint threadCount);

    [LibraryImport(LogicalDllName)]
    public static partial void FspFileSystemStopDispatcher(nint fileSystem);

    [LibraryImport(LogicalDllName)]
    [return: MarshalAs(UnmanagedType.U1)]
    public static partial bool FspFileSystemAddDirInfo(
        nint dirInfo,
        nint buffer,
        uint length,
        ref uint bytesTransferred);
}
