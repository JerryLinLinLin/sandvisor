using System.ComponentModel;
using System.Globalization;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Sandvisor.Core.Interop;

public sealed class SafeVirtualDiskHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    public SafeVirtualDiskHandle()
        : base(ownsHandle: true)
    {
    }

    internal SafeVirtualDiskHandle(nint preexistingHandle, bool ownsHandle = true)
        : base(ownsHandle)
    {
        SetHandle(preexistingHandle);
    }

    protected override bool ReleaseHandle()
    {
        return VirtDisk.CloseHandle(handle) != 0;
    }
}

internal sealed class SafeFindVolumeHandle : SafeHandleMinusOneIsInvalid
{
    public SafeFindVolumeHandle()
        : base(ownsHandle: true)
    {
    }

    protected override bool ReleaseHandle()
    {
        return VirtDisk.FindVolumeClose(handle) != 0;
    }
}

internal static unsafe partial class VirtDisk
{
    public const uint ERROR_SUCCESS = 0;
    public const uint ERROR_INSUFFICIENT_BUFFER = 122;
    public const uint ERROR_VHD_PARENT_VHD_NOT_FOUND = 0xC03A000D;
    public const uint ERROR_VHD_INVALID_TYPE = 0xC03A001B;

    public const uint VIRTUAL_STORAGE_TYPE_DEVICE_UNKNOWN = 0;
    public const uint VIRTUAL_STORAGE_TYPE_DEVICE_ISO = 1;
    public const uint VIRTUAL_STORAGE_TYPE_DEVICE_VHD = 2;
    public const uint VIRTUAL_STORAGE_TYPE_DEVICE_VHDX = 3;
    public const uint VIRTUAL_STORAGE_TYPE_DEVICE_VHDSET = 4;

    public const uint CREATE_VIRTUAL_DISK_PARAMETERS_DEFAULT_BLOCK_SIZE = 0;
    public const uint CREATE_VIRTUAL_DISK_PARAMETERS_DEFAULT_SECTOR_SIZE = 0;
    public const uint OPEN_VIRTUAL_DISK_RW_DEPTH_DEFAULT = 1;
    public const uint MERGE_VIRTUAL_DISK_DEFAULT_MERGE_DEPTH = 1;

    private const int ParentLocationResolvedOffset = 8;
    private const int ParentLocationBufferOffset = 12;

    public static readonly Guid VIRTUAL_STORAGE_TYPE_VENDOR_UNKNOWN = Guid.Empty;
    public static readonly Guid VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT = new("EC984AEC-A0F9-47E9-901F-71415A66345B");

    [Flags]
    internal enum VIRTUAL_DISK_ACCESS_MASK : uint
    {
        VIRTUAL_DISK_ACCESS_NONE = 0x00000000,
        VIRTUAL_DISK_ACCESS_ATTACH_RO = 0x00010000,
        VIRTUAL_DISK_ACCESS_ATTACH_RW = 0x00020000,
        VIRTUAL_DISK_ACCESS_DETACH = 0x00040000,
        VIRTUAL_DISK_ACCESS_GET_INFO = 0x00080000,
        VIRTUAL_DISK_ACCESS_CREATE = 0x00100000,
        VIRTUAL_DISK_ACCESS_METAOPS = 0x00200000,
        VIRTUAL_DISK_ACCESS_READ = 0x000D0000,
        VIRTUAL_DISK_ACCESS_ALL = 0x003F0000,
        VIRTUAL_DISK_ACCESS_WRITABLE = 0x00320000,
    }

    internal enum OPEN_VIRTUAL_DISK_VERSION : uint
    {
        OPEN_VIRTUAL_DISK_VERSION_UNSPECIFIED = 0,
        OPEN_VIRTUAL_DISK_VERSION_1 = 1,
        OPEN_VIRTUAL_DISK_VERSION_2 = 2,
        OPEN_VIRTUAL_DISK_VERSION_3 = 3,
    }

    [Flags]
    internal enum OPEN_VIRTUAL_DISK_FLAG : uint
    {
        OPEN_VIRTUAL_DISK_FLAG_NONE = 0x00000000,
        OPEN_VIRTUAL_DISK_FLAG_NO_PARENTS = 0x00000001,
        OPEN_VIRTUAL_DISK_FLAG_BLANK_FILE = 0x00000002,
        OPEN_VIRTUAL_DISK_FLAG_BOOT_DRIVE = 0x00000004,
        OPEN_VIRTUAL_DISK_FLAG_CACHED_IO = 0x00000008,
        OPEN_VIRTUAL_DISK_FLAG_CUSTOM_DIFF_CHAIN = 0x00000010,
        OPEN_VIRTUAL_DISK_FLAG_PARENT_CACHED_IO = 0x00000020,
        OPEN_VIRTUAL_DISK_FLAG_VHDSET_FILE_ONLY = 0x00000040,
        OPEN_VIRTUAL_DISK_FLAG_IGNORE_RELATIVE_PARENT_LOCATOR = 0x00000080,
        OPEN_VIRTUAL_DISK_FLAG_NO_WRITE_HARDENING = 0x00000100,
        OPEN_VIRTUAL_DISK_FLAG_SUPPORT_COMPRESSED_VOLUMES = 0x00000200,
        OPEN_VIRTUAL_DISK_FLAG_SUPPORT_SPARSE_FILES_ANY_FS = 0x00000400,
        OPEN_VIRTUAL_DISK_FLAG_SUPPORT_ENCRYPTED_FILES = 0x00000800,
    }

    internal enum CREATE_VIRTUAL_DISK_VERSION : uint
    {
        CREATE_VIRTUAL_DISK_VERSION_UNSPECIFIED = 0,
        CREATE_VIRTUAL_DISK_VERSION_1 = 1,
        CREATE_VIRTUAL_DISK_VERSION_2 = 2,
    }

    [Flags]
    internal enum CREATE_VIRTUAL_DISK_FLAG : uint
    {
        CREATE_VIRTUAL_DISK_FLAG_NONE = 0x00000000,
        CREATE_VIRTUAL_DISK_FLAG_FULL_PHYSICAL_ALLOCATION = 0x00000001,
        CREATE_VIRTUAL_DISK_FLAG_PREVENT_WRITES_TO_SOURCE_DISK = 0x00000002,
        CREATE_VIRTUAL_DISK_FLAG_DO_NOT_COPY_METADATA_FROM_PARENT = 0x00000004,
        CREATE_VIRTUAL_DISK_FLAG_CREATE_BACKING_STORAGE = 0x00000008,
        CREATE_VIRTUAL_DISK_FLAG_SPARSE_FILE = 0x00000080,
        CREATE_VIRTUAL_DISK_FLAG_SUPPORT_COMPRESSED_VOLUMES = 0x00000200,
        CREATE_VIRTUAL_DISK_FLAG_SUPPORT_SPARSE_FILES_ANY_FS = 0x00000400,
    }

    internal enum ATTACH_VIRTUAL_DISK_VERSION : uint
    {
        ATTACH_VIRTUAL_DISK_VERSION_UNSPECIFIED = 0,
        ATTACH_VIRTUAL_DISK_VERSION_1 = 1,
        ATTACH_VIRTUAL_DISK_VERSION_2 = 2,
    }

    [Flags]
    internal enum ATTACH_VIRTUAL_DISK_FLAG : uint
    {
        ATTACH_VIRTUAL_DISK_FLAG_NONE = 0x00000000,
        ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY = 0x00000001,
        ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER = 0x00000002,
        ATTACH_VIRTUAL_DISK_FLAG_PERMANENT_LIFETIME = 0x00000004,
        ATTACH_VIRTUAL_DISK_FLAG_NO_LOCAL_HOST = 0x00000008,
        ATTACH_VIRTUAL_DISK_FLAG_NO_SECURITY_DESCRIPTOR = 0x00000010,
        ATTACH_VIRTUAL_DISK_FLAG_BYPASS_DEFAULT_ENCRYPTION_POLICY = 0x00000020,
        ATTACH_VIRTUAL_DISK_FLAG_NON_PNP = 0x00000040,
        ATTACH_VIRTUAL_DISK_FLAG_RESTRICTED_RANGE = 0x00000080,
        ATTACH_VIRTUAL_DISK_FLAG_SINGLE_PARTITION = 0x00000100,
        ATTACH_VIRTUAL_DISK_FLAG_REGISTER_VOLUME = 0x00000200,
        ATTACH_VIRTUAL_DISK_FLAG_AT_BOOT = 0x00000400,
    }

    [Flags]
    internal enum DETACH_VIRTUAL_DISK_FLAG : uint
    {
        DETACH_VIRTUAL_DISK_FLAG_NONE = 0x00000000,
    }

    internal enum COMPACT_VIRTUAL_DISK_VERSION : uint
    {
        COMPACT_VIRTUAL_DISK_VERSION_UNSPECIFIED = 0,
        COMPACT_VIRTUAL_DISK_VERSION_1 = 1,
    }

    [Flags]
    internal enum COMPACT_VIRTUAL_DISK_FLAG : uint
    {
        COMPACT_VIRTUAL_DISK_FLAG_NONE = 0x00000000,
        COMPACT_VIRTUAL_DISK_FLAG_NO_ZERO_SCAN = 0x00000001,
        COMPACT_VIRTUAL_DISK_FLAG_NO_BLOCK_MOVES = 0x00000002,
    }

    internal enum MERGE_VIRTUAL_DISK_VERSION : uint
    {
        MERGE_VIRTUAL_DISK_VERSION_UNSPECIFIED = 0,
        MERGE_VIRTUAL_DISK_VERSION_1 = 1,
        MERGE_VIRTUAL_DISK_VERSION_2 = 2,
    }

    [Flags]
    internal enum MERGE_VIRTUAL_DISK_FLAG : uint
    {
        MERGE_VIRTUAL_DISK_FLAG_NONE = 0x00000000,
    }

    internal enum GET_VIRTUAL_DISK_INFO_VERSION : uint
    {
        GET_VIRTUAL_DISK_INFO_UNSPECIFIED = 0,
        GET_VIRTUAL_DISK_INFO_SIZE = 1,
        GET_VIRTUAL_DISK_INFO_IDENTIFIER = 2,
        GET_VIRTUAL_DISK_INFO_PARENT_LOCATION = 3,
        GET_VIRTUAL_DISK_INFO_PARENT_IDENTIFIER = 4,
        GET_VIRTUAL_DISK_INFO_PARENT_TIMESTAMP = 5,
        GET_VIRTUAL_DISK_INFO_VIRTUAL_STORAGE_TYPE = 6,
        GET_VIRTUAL_DISK_INFO_PROVIDER_SUBTYPE = 7,
        GET_VIRTUAL_DISK_INFO_IS_4K_ALIGNED = 8,
        GET_VIRTUAL_DISK_INFO_PHYSICAL_DISK = 9,
        GET_VIRTUAL_DISK_INFO_VHD_PHYSICAL_SECTOR_SIZE = 10,
        GET_VIRTUAL_DISK_INFO_SMALLEST_SAFE_VIRTUAL_SIZE = 11,
        GET_VIRTUAL_DISK_INFO_FRAGMENTATION = 12,
        GET_VIRTUAL_DISK_INFO_IS_LOADED = 13,
        GET_VIRTUAL_DISK_INFO_VIRTUAL_DISK_ID = 14,
        GET_VIRTUAL_DISK_INFO_CHANGE_TRACKING_STATE = 15,
    }

    internal enum SET_VIRTUAL_DISK_INFO_VERSION : uint
    {
        SET_VIRTUAL_DISK_INFO_UNSPECIFIED = 0,
        SET_VIRTUAL_DISK_INFO_PARENT_PATH = 1,
        SET_VIRTUAL_DISK_INFO_IDENTIFIER = 2,
        SET_VIRTUAL_DISK_INFO_PARENT_PATH_WITH_DEPTH = 3,
        SET_VIRTUAL_DISK_INFO_PHYSICAL_SECTOR_SIZE = 4,
        SET_VIRTUAL_DISK_INFO_VIRTUAL_DISK_ID = 5,
        SET_VIRTUAL_DISK_INFO_CHANGE_TRACKING_STATE = 6,
        SET_VIRTUAL_DISK_INFO_PARENT_LOCATOR = 7,
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct VIRTUAL_STORAGE_TYPE
    {
        public uint DeviceId;
        public Guid VendorId;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct OPEN_VIRTUAL_DISK_PARAMETERS_VERSION1
    {
        public uint RWDepth;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct OPEN_VIRTUAL_DISK_PARAMETERS_VERSION2
    {
        public int GetInfoOnly;
        public int ReadOnly;
        public Guid ResiliencyGuid;
    }

    [StructLayout(LayoutKind.Explicit)]
    internal struct OPEN_VIRTUAL_DISK_PARAMETERS_UNION
    {
        [FieldOffset(0)]
        public OPEN_VIRTUAL_DISK_PARAMETERS_VERSION1 Version1;

        [FieldOffset(0)]
        public OPEN_VIRTUAL_DISK_PARAMETERS_VERSION2 Version2;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct OPEN_VIRTUAL_DISK_PARAMETERS
    {
        public OPEN_VIRTUAL_DISK_VERSION Version;
        public OPEN_VIRTUAL_DISK_PARAMETERS_UNION Data;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct CREATE_VIRTUAL_DISK_PARAMETERS_VERSION2
    {
        public Guid UniqueId;
        public ulong MaximumSize;
        public uint BlockSizeInBytes;
        public uint SectorSizeInBytes;
        public uint PhysicalSectorSizeInBytes;
        public nint ParentPath;
        public nint SourcePath;
        public OPEN_VIRTUAL_DISK_FLAG OpenFlags;
        public VIRTUAL_STORAGE_TYPE ParentVirtualStorageType;
        public VIRTUAL_STORAGE_TYPE SourceVirtualStorageType;
        public Guid ResiliencyGuid;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct CREATE_VIRTUAL_DISK_PARAMETERS
    {
        public CREATE_VIRTUAL_DISK_VERSION Version;
        public CREATE_VIRTUAL_DISK_PARAMETERS_VERSION2 Version2;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct ATTACH_VIRTUAL_DISK_PARAMETERS_VERSION1
    {
        public uint Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct ATTACH_VIRTUAL_DISK_PARAMETERS_VERSION2
    {
        public ulong RestrictedOffset;
        public ulong RestrictedLength;
    }

    [StructLayout(LayoutKind.Explicit)]
    internal struct ATTACH_VIRTUAL_DISK_PARAMETERS_UNION
    {
        [FieldOffset(0)]
        public ATTACH_VIRTUAL_DISK_PARAMETERS_VERSION1 Version1;

        [FieldOffset(0)]
        public ATTACH_VIRTUAL_DISK_PARAMETERS_VERSION2 Version2;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct ATTACH_VIRTUAL_DISK_PARAMETERS
    {
        public ATTACH_VIRTUAL_DISK_VERSION Version;
        public ATTACH_VIRTUAL_DISK_PARAMETERS_UNION Data;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct COMPACT_VIRTUAL_DISK_PARAMETERS_VERSION1
    {
        public uint Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct COMPACT_VIRTUAL_DISK_PARAMETERS
    {
        public COMPACT_VIRTUAL_DISK_VERSION Version;
        public COMPACT_VIRTUAL_DISK_PARAMETERS_VERSION1 Version1;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct MERGE_VIRTUAL_DISK_PARAMETERS_VERSION1
    {
        public uint MergeDepth;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct MERGE_VIRTUAL_DISK_PARAMETERS_VERSION2
    {
        public uint MergeSourceDepth;
        public uint MergeTargetDepth;
    }

    [StructLayout(LayoutKind.Explicit)]
    internal struct MERGE_VIRTUAL_DISK_PARAMETERS_UNION
    {
        [FieldOffset(0)]
        public MERGE_VIRTUAL_DISK_PARAMETERS_VERSION1 Version1;

        [FieldOffset(0)]
        public MERGE_VIRTUAL_DISK_PARAMETERS_VERSION2 Version2;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct MERGE_VIRTUAL_DISK_PARAMETERS
    {
        public MERGE_VIRTUAL_DISK_VERSION Version;
        public MERGE_VIRTUAL_DISK_PARAMETERS_UNION Data;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct GET_VIRTUAL_DISK_INFO_SIZE
    {
        public ulong VirtualSize;
        public ulong PhysicalSize;
        public uint BlockSize;
        public uint SectorSize;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct GET_VIRTUAL_DISK_INFO_PARENT_LOCATION
    {
        public int ParentResolved;
        public ushort ParentLocationBuffer;
    }

    [StructLayout(LayoutKind.Explicit)]
    internal struct GET_VIRTUAL_DISK_INFO_UNION
    {
        [FieldOffset(0)]
        public GET_VIRTUAL_DISK_INFO_SIZE Size;

        [FieldOffset(0)]
        public Guid Identifier;

        [FieldOffset(0)]
        public GET_VIRTUAL_DISK_INFO_PARENT_LOCATION ParentLocation;

        [FieldOffset(0)]
        public Guid ParentIdentifier;

        [FieldOffset(0)]
        public VIRTUAL_STORAGE_TYPE VirtualStorageType;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct GET_VIRTUAL_DISK_INFO
    {
        public GET_VIRTUAL_DISK_INFO_VERSION Version;
        public GET_VIRTUAL_DISK_INFO_UNION Data;
    }

    [StructLayout(LayoutKind.Explicit)]
    internal struct SET_VIRTUAL_DISK_INFO_UNION
    {
        [FieldOffset(0)]
        public nint ParentFilePath;

        [FieldOffset(0)]
        public Guid UniqueIdentifier;

        [FieldOffset(0)]
        public uint VhdPhysicalSectorSize;

        [FieldOffset(0)]
        public int ChangeTrackingEnabled;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct SET_VIRTUAL_DISK_INFO
    {
        public SET_VIRTUAL_DISK_INFO_VERSION Version;
        public SET_VIRTUAL_DISK_INFO_UNION Data;
    }

    public static VIRTUAL_STORAGE_TYPE VhdxStorageType => new()
    {
        DeviceId = VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
        VendorId = VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
    };

    public static VIRTUAL_STORAGE_TYPE IsoStorageType => new()
    {
        DeviceId = VIRTUAL_STORAGE_TYPE_DEVICE_ISO,
        VendorId = VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
    };

    public static VIRTUAL_STORAGE_TYPE UnknownStorageType => new()
    {
        DeviceId = VIRTUAL_STORAGE_TYPE_DEVICE_UNKNOWN,
        VendorId = VIRTUAL_STORAGE_TYPE_VENDOR_UNKNOWN,
    };

    [LibraryImport("virtdisk.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial uint CreateVirtualDisk(
        in VIRTUAL_STORAGE_TYPE virtualStorageType,
        string path,
        VIRTUAL_DISK_ACCESS_MASK virtualDiskAccessMask,
        nint securityDescriptor,
        CREATE_VIRTUAL_DISK_FLAG flags,
        uint providerSpecificFlags,
        in CREATE_VIRTUAL_DISK_PARAMETERS parameters,
        nint overlapped,
        out SafeVirtualDiskHandle handle);

    [LibraryImport("virtdisk.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial uint OpenVirtualDisk(
        in VIRTUAL_STORAGE_TYPE virtualStorageType,
        string path,
        VIRTUAL_DISK_ACCESS_MASK virtualDiskAccessMask,
        OPEN_VIRTUAL_DISK_FLAG flags,
        in OPEN_VIRTUAL_DISK_PARAMETERS parameters,
        out SafeVirtualDiskHandle handle);

    [LibraryImport("virtdisk.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial uint AttachVirtualDisk(
        SafeVirtualDiskHandle virtualDiskHandle,
        nint securityDescriptor,
        ATTACH_VIRTUAL_DISK_FLAG flags,
        uint providerSpecificFlags,
        in ATTACH_VIRTUAL_DISK_PARAMETERS parameters,
        nint overlapped);

    [LibraryImport("virtdisk.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial uint DetachVirtualDisk(
        SafeVirtualDiskHandle virtualDiskHandle,
        DETACH_VIRTUAL_DISK_FLAG flags,
        uint providerSpecificFlags);

    [LibraryImport("virtdisk.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial uint CompactVirtualDisk(
        SafeVirtualDiskHandle virtualDiskHandle,
        COMPACT_VIRTUAL_DISK_FLAG flags,
        in COMPACT_VIRTUAL_DISK_PARAMETERS parameters,
        nint overlapped);

    [LibraryImport("virtdisk.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial uint MergeVirtualDisk(
        SafeVirtualDiskHandle virtualDiskHandle,
        MERGE_VIRTUAL_DISK_FLAG flags,
        in MERGE_VIRTUAL_DISK_PARAMETERS parameters,
        nint overlapped);

    [LibraryImport("virtdisk.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial uint GetVirtualDiskInformation(
        SafeVirtualDiskHandle virtualDiskHandle,
        ref uint virtualDiskInfoSize,
        ref GET_VIRTUAL_DISK_INFO virtualDiskInfo,
        out uint sizeUsed);

    [LibraryImport("virtdisk.dll", EntryPoint = "GetVirtualDiskInformation", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial uint GetVirtualDiskInformationRaw(
        SafeVirtualDiskHandle virtualDiskHandle,
        ref uint virtualDiskInfoSize,
        byte* virtualDiskInfo,
        out uint sizeUsed);

    [LibraryImport("virtdisk.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial uint SetVirtualDiskInformation(
        SafeVirtualDiskHandle virtualDiskHandle,
        in SET_VIRTUAL_DISK_INFO virtualDiskInfo);

    [LibraryImport("virtdisk.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial uint GetVirtualDiskPhysicalPath(
        SafeVirtualDiskHandle virtualDiskHandle,
        ref uint diskPathSizeInBytes,
        char* diskPath);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int CloseHandle(nint hObject);

    [LibraryImport("kernel32.dll", EntryPoint = "QueryDosDeviceW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint QueryDosDevice(
        string? lpDeviceName,
        char* lpTargetPath,
        uint ucchMax);

    [LibraryImport("kernel32.dll", EntryPoint = "FindFirstVolumeW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial SafeFindVolumeHandle FindFirstVolume(
        char* lpszVolumeName,
        uint cchBufferLength);

    [LibraryImport("kernel32.dll", EntryPoint = "FindNextVolumeW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int FindNextVolume(
        SafeFindVolumeHandle hFindVolume,
        char* lpszVolumeName,
        uint cchBufferLength);

    [LibraryImport("kernel32.dll", EntryPoint = "FindVolumeClose", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int FindVolumeClose(nint hFindVolume);

    [LibraryImport("kernel32.dll", EntryPoint = "GetVolumeNameForVolumeMountPointW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int GetVolumeNameForVolumeMountPoint(
        string lpszVolumeMountPoint,
        char* lpszVolumeName,
        uint cchBufferLength);

    [LibraryImport("kernel32.dll", EntryPoint = "SetVolumeMountPointW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int SetVolumeMountPoint(string lpszVolumeMountPoint, string lpszVolumeName);

    [LibraryImport("kernel32.dll", EntryPoint = "DeleteVolumeMountPointW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int DeleteVolumeMountPoint(string lpszVolumeMountPoint);

    public static void ThrowIfFailed(uint errorCode, string operation, string? path = null)
    {
        if (errorCode == ERROR_SUCCESS)
        {
            return;
        }

        int signedError = unchecked((int)errorCode);
        string nativeMessage = new Win32Exception(signedError).Message;
        string pathSuffix = string.IsNullOrEmpty(path) ? string.Empty : $" for '{path}'";
        string hexCode = errorCode.ToString("X8", CultureInfo.InvariantCulture);
        throw new Win32Exception(
            signedError,
            $"{operation} failed{pathSuffix} (Win32 error 0x{hexCode}: {nativeMessage}).");
    }

    public static SafeVirtualDiskHandle CreateDynamicVhdx(string path, ulong maxSizeBytes, uint blockSizeBytes)
    {
        VIRTUAL_STORAGE_TYPE storageType = VhdxStorageType;
        var parameters = new CREATE_VIRTUAL_DISK_PARAMETERS
        {
            Version = CREATE_VIRTUAL_DISK_VERSION.CREATE_VIRTUAL_DISK_VERSION_2,
            Version2 = new CREATE_VIRTUAL_DISK_PARAMETERS_VERSION2
            {
                UniqueId = Guid.Empty,
                MaximumSize = maxSizeBytes,
                BlockSizeInBytes = blockSizeBytes,
                SectorSizeInBytes = CREATE_VIRTUAL_DISK_PARAMETERS_DEFAULT_SECTOR_SIZE,
                PhysicalSectorSizeInBytes = CREATE_VIRTUAL_DISK_PARAMETERS_DEFAULT_SECTOR_SIZE,
                OpenFlags = OPEN_VIRTUAL_DISK_FLAG.OPEN_VIRTUAL_DISK_FLAG_NONE,
            },
        };

        uint result = CreateVirtualDisk(
            in storageType,
            path,
            VIRTUAL_DISK_ACCESS_MASK.VIRTUAL_DISK_ACCESS_NONE,
            securityDescriptor: 0,
            CREATE_VIRTUAL_DISK_FLAG.CREATE_VIRTUAL_DISK_FLAG_NONE,
            providerSpecificFlags: 0,
            in parameters,
            overlapped: 0,
            out SafeVirtualDiskHandle handle);

        if (result != ERROR_SUCCESS)
        {
            handle.Dispose();
            ThrowIfFailed(result, nameof(CreateVirtualDisk), path);
        }

        return handle;
    }

    public static SafeVirtualDiskHandle CreateDifferencingVhdx(string childPath, string parentPath)
    {
        VIRTUAL_STORAGE_TYPE storageType = VhdxStorageType;

        fixed (char* parentPathPtr = parentPath)
        {
            var parameters = new CREATE_VIRTUAL_DISK_PARAMETERS
            {
                Version = CREATE_VIRTUAL_DISK_VERSION.CREATE_VIRTUAL_DISK_VERSION_2,
                Version2 = new CREATE_VIRTUAL_DISK_PARAMETERS_VERSION2
                {
                    UniqueId = Guid.Empty,
                    MaximumSize = 0,
                    BlockSizeInBytes = CREATE_VIRTUAL_DISK_PARAMETERS_DEFAULT_BLOCK_SIZE,
                    SectorSizeInBytes = CREATE_VIRTUAL_DISK_PARAMETERS_DEFAULT_SECTOR_SIZE,
                    PhysicalSectorSizeInBytes = CREATE_VIRTUAL_DISK_PARAMETERS_DEFAULT_SECTOR_SIZE,
                    ParentPath = (nint)parentPathPtr,
                    SourcePath = 0,
                    OpenFlags = OPEN_VIRTUAL_DISK_FLAG.OPEN_VIRTUAL_DISK_FLAG_NONE,
                    ParentVirtualStorageType = VhdxStorageType,
                },
            };

            uint result = CreateVirtualDisk(
                in storageType,
                childPath,
                VIRTUAL_DISK_ACCESS_MASK.VIRTUAL_DISK_ACCESS_NONE,
                securityDescriptor: 0,
                CREATE_VIRTUAL_DISK_FLAG.CREATE_VIRTUAL_DISK_FLAG_NONE,
                providerSpecificFlags: 0,
                in parameters,
                overlapped: 0,
                out SafeVirtualDiskHandle handle);

            if (result != ERROR_SUCCESS)
            {
                handle.Dispose();
                ThrowIfFailed(result, nameof(CreateVirtualDisk), childPath);
            }

            return handle;
        }
    }

    public static SafeVirtualDiskHandle OpenVhdx(
        string path,
        bool readOnly,
        bool getInfoOnly,
        OPEN_VIRTUAL_DISK_FLAG flags = OPEN_VIRTUAL_DISK_FLAG.OPEN_VIRTUAL_DISK_FLAG_NONE)
    {
        VIRTUAL_STORAGE_TYPE storageType = VhdxStorageType;
        var parameters = new OPEN_VIRTUAL_DISK_PARAMETERS
        {
            Version = OPEN_VIRTUAL_DISK_VERSION.OPEN_VIRTUAL_DISK_VERSION_2,
            Data = new OPEN_VIRTUAL_DISK_PARAMETERS_UNION
            {
                Version2 = new OPEN_VIRTUAL_DISK_PARAMETERS_VERSION2
                {
                    GetInfoOnly = getInfoOnly ? 1 : 0,
                    ReadOnly = readOnly ? 1 : 0,
                    ResiliencyGuid = Guid.Empty,
                },
            },
        };

        uint result = OpenVirtualDisk(
            in storageType,
            path,
            VIRTUAL_DISK_ACCESS_MASK.VIRTUAL_DISK_ACCESS_NONE,
            flags,
            in parameters,
            out SafeVirtualDiskHandle handle);

        if (result != ERROR_SUCCESS)
        {
            handle.Dispose();
            ThrowIfFailed(result, nameof(OpenVirtualDisk), path);
        }

        return handle;
    }

    public static SafeVirtualDiskHandle OpenVhdxForMerge(string path, uint rwDepth)
    {
        VIRTUAL_STORAGE_TYPE storageType = VhdxStorageType;
        var parameters = new OPEN_VIRTUAL_DISK_PARAMETERS
        {
            Version = OPEN_VIRTUAL_DISK_VERSION.OPEN_VIRTUAL_DISK_VERSION_1,
            Data = new OPEN_VIRTUAL_DISK_PARAMETERS_UNION
            {
                Version1 = new OPEN_VIRTUAL_DISK_PARAMETERS_VERSION1
                {
                    RWDepth = rwDepth,
                },
            },
        };

        uint result = OpenVirtualDisk(
            in storageType,
            path,
            VIRTUAL_DISK_ACCESS_MASK.VIRTUAL_DISK_ACCESS_ALL,
            OPEN_VIRTUAL_DISK_FLAG.OPEN_VIRTUAL_DISK_FLAG_NONE,
            in parameters,
            out SafeVirtualDiskHandle handle);

        if (result != ERROR_SUCCESS)
        {
            handle.Dispose();
            ThrowIfFailed(result, nameof(OpenVirtualDisk), path);
        }

        return handle;
    }

    public static SafeVirtualDiskHandle OpenIso(string isoPath)
    {
        VIRTUAL_STORAGE_TYPE storageType = IsoStorageType;
        var parameters = new OPEN_VIRTUAL_DISK_PARAMETERS
        {
            Version = OPEN_VIRTUAL_DISK_VERSION.OPEN_VIRTUAL_DISK_VERSION_2,
            Data = new OPEN_VIRTUAL_DISK_PARAMETERS_UNION
            {
                Version2 = new OPEN_VIRTUAL_DISK_PARAMETERS_VERSION2
                {
                    GetInfoOnly = 0,
                    ReadOnly = 1,
                    ResiliencyGuid = Guid.Empty,
                },
            },
        };

        uint result = OpenVirtualDisk(
            in storageType,
            isoPath,
            VIRTUAL_DISK_ACCESS_MASK.VIRTUAL_DISK_ACCESS_NONE,
            OPEN_VIRTUAL_DISK_FLAG.OPEN_VIRTUAL_DISK_FLAG_NONE,
            in parameters,
            out SafeVirtualDiskHandle handle);

        if (result != ERROR_SUCCESS)
        {
            handle.Dispose();
            ThrowIfFailed(result, nameof(OpenVirtualDisk), isoPath);
        }

        return handle;
    }

    public static void Attach(SafeVirtualDiskHandle handle, ATTACH_VIRTUAL_DISK_FLAG flags, string? path = null)
    {
        var parameters = new ATTACH_VIRTUAL_DISK_PARAMETERS
        {
            Version = ATTACH_VIRTUAL_DISK_VERSION.ATTACH_VIRTUAL_DISK_VERSION_1,
        };

        uint result = AttachVirtualDisk(
            handle,
            securityDescriptor: 0,
            flags,
            providerSpecificFlags: 0,
            in parameters,
            overlapped: 0);

        ThrowIfFailed(result, nameof(AttachVirtualDisk), path);
    }

    public static void Detach(SafeVirtualDiskHandle handle, string? path = null)
    {
        uint result = DetachVirtualDisk(
            handle,
            DETACH_VIRTUAL_DISK_FLAG.DETACH_VIRTUAL_DISK_FLAG_NONE,
            providerSpecificFlags: 0);

        ThrowIfFailed(result, nameof(DetachVirtualDisk), path);
    }

    public static void Compact(
        SafeVirtualDiskHandle handle,
        COMPACT_VIRTUAL_DISK_FLAG flags = COMPACT_VIRTUAL_DISK_FLAG.COMPACT_VIRTUAL_DISK_FLAG_NONE,
        string? path = null)
    {
        var parameters = new COMPACT_VIRTUAL_DISK_PARAMETERS
        {
            Version = COMPACT_VIRTUAL_DISK_VERSION.COMPACT_VIRTUAL_DISK_VERSION_1,
        };

        uint result = CompactVirtualDisk(
            handle,
            flags,
            in parameters,
            overlapped: 0);

        ThrowIfFailed(result, nameof(CompactVirtualDisk), path);
    }

    public static void Merge(
        SafeVirtualDiskHandle handle,
        uint mergeDepth = MERGE_VIRTUAL_DISK_DEFAULT_MERGE_DEPTH,
        string? path = null)
    {
        var parameters = new MERGE_VIRTUAL_DISK_PARAMETERS
        {
            Version = MERGE_VIRTUAL_DISK_VERSION.MERGE_VIRTUAL_DISK_VERSION_1,
            Data = new MERGE_VIRTUAL_DISK_PARAMETERS_UNION
            {
                Version1 = new MERGE_VIRTUAL_DISK_PARAMETERS_VERSION1
                {
                    MergeDepth = mergeDepth,
                },
            },
        };

        uint result = MergeVirtualDisk(
            handle,
            MERGE_VIRTUAL_DISK_FLAG.MERGE_VIRTUAL_DISK_FLAG_NONE,
            in parameters,
            overlapped: 0);

        ThrowIfFailed(result, nameof(MergeVirtualDisk), path);
    }

    public static GET_VIRTUAL_DISK_INFO_SIZE GetSizeInfo(SafeVirtualDiskHandle handle, string? path = null)
    {
        var info = new GET_VIRTUAL_DISK_INFO
        {
            Version = GET_VIRTUAL_DISK_INFO_VERSION.GET_VIRTUAL_DISK_INFO_SIZE,
        };

        uint infoSize = (uint)sizeof(GET_VIRTUAL_DISK_INFO);
        uint result = GetVirtualDiskInformation(handle, ref infoSize, ref info, out _);
        ThrowIfFailed(result, nameof(GetVirtualDiskInformation), path);
        return info.Data.Size;
    }

    public static Guid GetIdentifier(SafeVirtualDiskHandle handle, string? path = null)
    {
        var info = new GET_VIRTUAL_DISK_INFO
        {
            Version = GET_VIRTUAL_DISK_INFO_VERSION.GET_VIRTUAL_DISK_INFO_IDENTIFIER,
        };

        uint infoSize = (uint)sizeof(GET_VIRTUAL_DISK_INFO);
        uint result = GetVirtualDiskInformation(handle, ref infoSize, ref info, out _);
        ThrowIfFailed(result, nameof(GetVirtualDiskInformation), path);
        return info.Data.Identifier;
    }

    public static bool TryGetParentLocation(
        SafeVirtualDiskHandle handle,
        out bool parentResolved,
        out IReadOnlyList<string> parentPaths,
        string? path = null)
    {
        uint bufferSize = 1024;
        byte[] buffer = new byte[bufferSize];

        while (true)
        {
            Array.Clear(buffer);
            MemoryMarshal.Write(buffer.AsSpan(0, sizeof(uint)), (uint)GET_VIRTUAL_DISK_INFO_VERSION.GET_VIRTUAL_DISK_INFO_PARENT_LOCATION);

            uint requestedSize = bufferSize;
            uint result;
            uint sizeUsed;

            fixed (byte* bufferPtr = buffer)
            {
                result = GetVirtualDiskInformationRaw(handle, ref requestedSize, bufferPtr, out sizeUsed);
            }

            if (result == ERROR_VHD_INVALID_TYPE)
            {
                parentResolved = false;
                parentPaths = [];
                return false;
            }

            if (result == ERROR_INSUFFICIENT_BUFFER)
            {
                bufferSize = Math.Max(requestedSize, bufferSize * 2);
                buffer = new byte[bufferSize];
                continue;
            }

            ThrowIfFailed(result, nameof(GetVirtualDiskInformation), path);

            parentResolved = MemoryMarshal.Read<int>(buffer.AsSpan(ParentLocationResolvedOffset, sizeof(int))) != 0;

            int validBytes = (int)Math.Min(sizeUsed == 0 ? requestedSize : sizeUsed, (uint)buffer.Length);
            if (validBytes <= ParentLocationBufferOffset)
            {
                parentPaths = [];
                return true;
            }

            ReadOnlySpan<char> chars = MemoryMarshal.Cast<byte, char>(
                buffer.AsSpan(ParentLocationBufferOffset, validBytes - ParentLocationBufferOffset));

            parentPaths = ParseMultiSz(chars);
            return true;
        }
    }

    public static void SetParentFilePath(SafeVirtualDiskHandle handle, string parentFilePath, string? path = null)
    {
        fixed (char* parentPtr = parentFilePath)
        {
            var info = new SET_VIRTUAL_DISK_INFO
            {
                Version = SET_VIRTUAL_DISK_INFO_VERSION.SET_VIRTUAL_DISK_INFO_PARENT_PATH,
                Data = new SET_VIRTUAL_DISK_INFO_UNION
                {
                    ParentFilePath = (nint)parentPtr,
                },
            };

            uint result = SetVirtualDiskInformation(handle, in info);
            ThrowIfFailed(result, nameof(SetVirtualDiskInformation), path);
        }
    }

    public static string GetPhysicalPath(SafeVirtualDiskHandle handle, string? path = null)
    {
        uint bufferSizeBytes = 1024;

        while (true)
        {
            int charCount = (int)((bufferSizeBytes + 1) / sizeof(char));
            char[] buffer = new char[charCount];
            uint requestedBytes = bufferSizeBytes;
            uint result;

            fixed (char* bufferPtr = buffer)
            {
                result = GetVirtualDiskPhysicalPath(handle, ref requestedBytes, bufferPtr);
            }

            if (result == ERROR_INSUFFICIENT_BUFFER)
            {
                bufferSizeBytes = Math.Max(requestedBytes, bufferSizeBytes * 2);
                continue;
            }

            ThrowIfFailed(result, nameof(GetVirtualDiskPhysicalPath), path);

            int nullIndex = Array.IndexOf(buffer, '\0');
            int length = nullIndex >= 0 ? nullIndex : buffer.Length;
            return new string(buffer, 0, length);
        }
    }

    private static List<string> ParseMultiSz(ReadOnlySpan<char> chars)
    {
        List<string> items = [];
        int start = 0;

        while (start < chars.Length)
        {
            int relativeNull = chars[start..].IndexOf('\0');
            if (relativeNull < 0)
            {
                string trailing = new(chars[start..]);
                if (!string.IsNullOrWhiteSpace(trailing))
                {
                    items.Add(trailing);
                }

                break;
            }

            if (relativeNull == 0)
            {
                break;
            }

            string entry = new(chars.Slice(start, relativeNull));
            if (!string.IsNullOrWhiteSpace(entry))
            {
                items.Add(entry);
            }

            start += relativeNull + 1;
        }

        return items;
    }
}
