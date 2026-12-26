using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;

namespace Sandvisor.GuestAgent.WinFsp;

public readonly record struct Plan9FileInfo(
    uint FileAttributes,
    ulong AllocationSize,
    ulong FileSize,
    ulong CreationTime,
    ulong LastAccessTime,
    ulong LastWriteTime,
    ulong ChangeTime,
    ulong IndexNumber)
{
    internal WinFspNative.FspFsctlFileInfo ToNative()
    {
        return new WinFspNative.FspFsctlFileInfo
        {
            FileAttributes = FileAttributes,
            ReparseTag = 0,
            AllocationSize = AllocationSize,
            FileSize = FileSize,
            CreationTime = CreationTime,
            LastAccessTime = LastAccessTime,
            LastWriteTime = LastWriteTime,
            ChangeTime = ChangeTime,
            IndexNumber = IndexNumber,
            HardLinks = 0,
            EaSize = 0,
        };
    }
}

public sealed record Plan9VolumeInfo(
    ulong TotalSize,
    ulong FreeSize,
    string VolumeLabel);

public sealed record Plan9SecurityByNameResult(
    int Status,
    uint FileAttributes,
    byte[] SecurityDescriptor);

public sealed record Plan9OpenResult(
    int Status,
    Plan9OpenHandle? Handle,
    Plan9FileInfo FileInfo);

public sealed record Plan9FileInfoResult(
    int Status,
    Plan9FileInfo FileInfo);

public sealed record Plan9ReadResult(
    int Status,
    uint BytesRead);

public sealed record Plan9WriteResult(
    int Status,
    uint BytesWritten,
    Plan9FileInfo FileInfo);

public sealed record Plan9DirectoryEntryInfo(
    string Name,
    Plan9FileInfo FileInfo);

public sealed record Plan9ReadDirectoryResult(
    int Status,
    IReadOnlyList<Plan9DirectoryEntryInfo> Entries);

public sealed record Plan9DirInfoByNameResult(
    int Status,
    string? Name,
    Plan9FileInfo FileInfo);

public sealed record Plan9MountEntry(
    string ShareAccessName,
    string MountPoint,
    bool ReadOnly,
    uint Plan9Port,
    Plan9WinFspHost Host);

public sealed class Plan9OpenHandle
{
    private readonly Lock _stateLock = new();
    private string[] _segments;
    private List<P9DirEntry>? _cachedDirectoryEntries;
    private int _closed;
    private int _deleted;
    private int _pendingDeleteOnClose;

    internal Plan9OpenHandle(uint fid, string[] segments, bool isDirectory, uint ioUnit)
    {
        Fid = fid;
        _segments = segments;
        IsDirectory = isDirectory;
        IoUnit = ioUnit;
    }

    public uint Fid { get; }

    public bool IsDirectory { get; }

    public uint IoUnit { get; }

    public bool IsClosed => Volatile.Read(ref _closed) != 0;

    internal bool Deleted
    {
        get => Volatile.Read(ref _deleted) != 0;
        set => Volatile.Write(ref _deleted, value ? 1 : 0);
    }

    internal bool PendingDeleteOnClose
    {
        get => Volatile.Read(ref _pendingDeleteOnClose) != 0;
        set => Volatile.Write(ref _pendingDeleteOnClose, value ? 1 : 0);
    }

    public string[] GetSegmentsSnapshot()
    {
        lock (_stateLock)
        {
            return _segments;
        }
    }

    internal void UpdateSegments(string[] newSegments)
    {
        lock (_stateLock)
        {
            _segments = newSegments;
        }
    }

    internal List<P9DirEntry>? GetCachedDirectoryEntries()
    {
        lock (_stateLock)
        {
            return _cachedDirectoryEntries;
        }
    }

    internal void SetCachedDirectoryEntries(List<P9DirEntry>? entries)
    {
        lock (_stateLock)
        {
            _cachedDirectoryEntries = entries;
        }
    }

    internal bool TryMarkClosed()
    {
        return Interlocked.Exchange(ref _closed, 1) == 0;
    }
}

public sealed class Plan9WinFspHost : IAsyncDisposable
{
    private const int StatusBufferOverflow = unchecked((int)0x80000005);
    private const int StatusInvalidHandle = unchecked((int)0xC0000008);
    private const int StatusDiskFull = unchecked((int)0xC000007F);
    private const int StatusInsufficientResources = unchecked((int)0xC000009A);
    private const int StatusNotSameDevice = unchecked((int)0xC00000D4);
    private const int StatusCancelled = unchecked((int)0xC0000120);

    private const uint FileNonDirectoryFile = 0x00000040u;
    private const uint FileWriteData = 0x00000002u;
    private const uint FileAppendData = 0x00000004u;
    private const uint GenericWrite = 0x40000000u;

    private const uint VolumeFlagCasePreserved = 1u << 1;
    private const uint VolumeFlagUnicodeOnDisk = 1u << 2;
    private const uint VolumeFlagReadOnlyVolume = 1u << 9;
    private const uint VolumeFlagPostCleanupWhenModifiedOnly = 1u << 10;
    private const uint VolumeFlagPassQueryDirectoryFileName = 1u << 13;
    private const uint VolumeFlagUmFileContextIsUserContext2 = 1u << 16;

    private const uint VolumeV1FlagVolumeInfoTimeoutValid = 1u << 0;
    private const uint VolumeV1FlagDirInfoTimeoutValid = 1u << 1;
    private const uint VolumeV1FlagSecurityTimeoutValid = 1u << 2;

    private const ushort DefaultSectorSize = 4096;
    private const ushort DefaultSectorsPerAllocationUnit = 1;
    private const ulong AllocationUnitBytes = 4096ul;
    private const ushort DefaultMaxComponentLength = 255;
    private const uint DefaultFileInfoTimeoutMs = 1000;
    private const uint DefaultVolumeInfoTimeoutMs = 5000;
    private const uint DefaultDirInfoTimeoutMs = 1000;
    private const uint DefaultSecurityTimeoutMs = 5000;
    private static readonly TimeSpan s_clunkTimeout = TimeSpan.FromSeconds(1);
    private const uint ReadReplyHeaderOverhead = Plan9Protocol.HeaderSize + sizeof(uint);
    private const uint WriteRequestHeaderOverhead = Plan9Protocol.HeaderSize + sizeof(uint) + sizeof(ulong) + sizeof(uint);
    private const uint ReadDirRequestChunkSize = 32768u;
    private const uint SddlRevision1 = 1u;
    private const ulong UnixEpochFileTime = 116_444_736_000_000_000ul;
    private const ulong MaxSafeUnixSeconds = 900_000_000_000ul;
    private const ulong FileTimeDoNotChangeMinusOne = ulong.MaxValue;
    private const ulong FileTimeDoNotChangeMinusTwo = unchecked((ulong)-2L);

    private const string ReadWriteSddl = "O:WDG:WDD:(A;;FA;;;WD)";
    private const string ReadOnlySddl = "O:BAG:BAD:(A;;FRFX;;;WD)";

    private static readonly Lock s_staticInitLock = new();
    private static readonly Lock s_mountMgrAutoMountLock = new();
    private static nint s_staticInterfacePtr;
    private static byte[]? s_readWriteSecurityDescriptor;
    private static byte[]? s_readOnlySecurityDescriptor;

    private readonly Plan9Client _client;
    private readonly uint _rootFid;
    private readonly bool _ownsClient;
    private readonly ILogger<Plan9WinFspHost>? _logger;
    private readonly CancellationTokenSource _shutdownCts = new();
    private readonly ConcurrentDictionary<nint, Plan9OpenHandle> _openHandles = new();
    private readonly Lock _mountLock = new();

    private nint _fileSystemPtr;
    private GCHandle _selfHandle;
    private bool _dispatcherStarted;
    private bool _mountedViaMountMgrDirectory;
    private long _lastUnexpectedErrorLogTimestamp;
    private int _disposed;

    public Plan9WinFspHost(
        Plan9Client client,
        uint rootFid,
        string shareAccessName,
        string mountPoint,
        bool readOnly,
        bool ownsClient = true,
        ILogger<Plan9WinFspHost>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentException.ThrowIfNullOrWhiteSpace(shareAccessName);
        ArgumentException.ThrowIfNullOrWhiteSpace(mountPoint);

        _client = client;
        _rootFid = rootFid;
        ShareAccessName = shareAccessName;
        MountPoint = NormalizeMountPoint(mountPoint);
        ReadOnly = readOnly;
        VolumeLabel = BuildVolumeLabel(shareAccessName);
        _ownsClient = ownsClient;
        _logger = logger;
    }

    public string ShareAccessName { get; }

    public string MountPoint { get; }

    public bool ReadOnly { get; }

    public string VolumeLabel { get; }

    public bool IsMounted
    {
        get
        {
            lock (_mountLock)
            {
                return _dispatcherStarted && _fileSystemPtr != nint.Zero;
            }
        }
    }

    public int OpenHandleCount => _openHandles.Count;

    public static async Task<Plan9WinFspHost> ConnectAsync(
        Stream transportStream,
        string shareAccessName,
        string mountPoint,
        bool readOnly,
        bool leaveStreamOpen = false,
        uint requestedMSize = Plan9Protocol.DefaultMSize,
        ILogger<Plan9WinFspHost>? logger = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(transportStream);
        ArgumentException.ThrowIfNullOrWhiteSpace(shareAccessName);
        ArgumentException.ThrowIfNullOrWhiteSpace(mountPoint);

        var client = new Plan9Client(transportStream, leaveOpen: leaveStreamOpen);
        try
        {
            _ = await client.NegotiateVersionAsync(
                requestedMSize,
                Plan9Protocol.ProtocolVersion,
                cancellationToken).ConfigureAwait(false);

            uint rootFid = await client.AttachAsync(
                shareAccessName,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            return new Plan9WinFspHost(
                client,
                rootFid,
                shareAccessName,
                mountPoint,
                readOnly,
                ownsClient: true,
                logger: logger);
        }
        catch
        {
            await client.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public static bool TryParsePathSegments(string? windowsPath, out string[] segments)
    {
        if (string.IsNullOrEmpty(windowsPath))
        {
            segments = [];
            return true;
        }

        string[] parts = windowsPath.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < parts.Length; i++)
        {
            string part = parts[i];
            if (string.Equals(part, ".", StringComparison.Ordinal)
                || string.Equals(part, "..", StringComparison.Ordinal)
                || part.Contains('\0', StringComparison.Ordinal)
                || part.Contains(':', StringComparison.Ordinal))
            {
                segments = [];
                return false;
            }
        }

        segments = parts;
        return true;
    }

    public static ulong UnixToFileTime(ulong seconds, ulong nanoseconds)
    {
        if (seconds == 0 && nanoseconds == 0)
        {
            return UnixEpochFileTime;
        }

        ulong extraSeconds = nanoseconds / 1_000_000_000ul;
        ulong remainderTicks = (nanoseconds % 1_000_000_000ul) / 100ul;
        ulong totalSeconds = seconds > MaxSafeUnixSeconds - extraSeconds
            ? MaxSafeUnixSeconds
            : seconds + extraSeconds;

        return UnixEpochFileTime + (totalSeconds * 10_000_000ul) + remainderTicks;
    }

    public static (ulong Seconds, ulong Nanoseconds) FileTimeToUnix(ulong fileTime)
    {
        if (fileTime <= UnixEpochFileTime)
        {
            return (0ul, 0ul);
        }

        ulong diffTicks = fileTime - UnixEpochFileTime;
        ulong seconds = diffTicks / 10_000_000ul;
        ulong nanoseconds = (diffTicks % 10_000_000ul) * 100ul;
        return (seconds, nanoseconds);
    }

    public static string NormalizeMountPoint(string mountPoint)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(mountPoint);

        string trimmed = mountPoint.Trim().Trim('"');
        if (trimmed.Length == 3 && char.IsAsciiLetter(trimmed[0]) && trimmed[1] == ':' && trimmed[2] is '\\' or '/')
        {
            return string.Concat(char.ToUpperInvariant(trimmed[0]), ":");
        }

        if (trimmed.Length == 2 && char.IsAsciiLetter(trimmed[0]) && trimmed[1] == ':')
        {
            return string.Concat(char.ToUpperInvariant(trimmed[0]), ":");
        }

        return Path.TrimEndingDirectorySeparator(Path.GetFullPath(trimmed));
    }

    public static string FormatWinFspMountPoint(string normalizedMountPoint, bool useMountManager)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(normalizedMountPoint);

        string trimmed = normalizedMountPoint.Trim();
        if (!useMountManager)
        {
            return trimmed;
        }

        if (trimmed.StartsWith(@"\\.\", StringComparison.Ordinal)
            || trimmed.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            return trimmed;
        }

        if (IsDriveLetterMountPoint(trimmed))
        {
            return string.Concat(@"\\.\", char.ToUpperInvariant(trimmed[0]), ":");
        }

        if (trimmed.Length >= 3 && char.IsAsciiLetter(trimmed[0]) && trimmed[1] == ':' && trimmed[2] == '\\')
        {
            return string.Concat(@"\\.\", trimmed);
        }

        return trimmed;
    }

    internal static byte[] BuildMountMgrTargetNameBuffer(string deviceName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(deviceName);

        string cleaned = deviceName.TrimEnd('\0');
        if (cleaned.Length == 0)
        {
            throw new ArgumentException("Device name cannot be empty.", nameof(deviceName));
        }

        ushort byteLength = checked((ushort)(cleaned.Length * sizeof(char)));
        byte[] buffer = new byte[Math.Max(4, sizeof(ushort) + byteLength)];
        BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(0, sizeof(ushort)), byteLength);
        _ = Encoding.Unicode.GetBytes(cleaned, buffer.AsSpan(sizeof(ushort), byteLength));
        return buffer;
    }

    internal static byte[] BuildMountMgrQueryPointsInputBuffer(string deviceName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(deviceName);

        string cleaned = deviceName.TrimEnd('\0');
        if (cleaned.Length == 0)
        {
            throw new ArgumentException("Device name cannot be empty.", nameof(deviceName));
        }

        ushort byteLength = checked((ushort)(cleaned.Length * sizeof(char)));
        int headerSize = MountMgrNative.MountMgrMountPointSize;
        byte[] buffer = new byte[headerSize + byteLength];
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(16, sizeof(uint)), (uint)headerSize);
        BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(20, sizeof(ushort)), byteLength);
        _ = Encoding.Unicode.GetBytes(cleaned, buffer.AsSpan(headerSize, byteLength));
        return buffer;
    }

    internal static bool TryParseMountMgrVolumeGuidPath(ReadOnlySpan<byte> outputBuffer, out string volumeGuidPath)
    {
        volumeGuidPath = string.Empty;
        if (outputBuffer.Length < 8)
        {
            return false;
        }

        uint count = BinaryPrimitives.ReadUInt32LittleEndian(outputBuffer.Slice(4, sizeof(uint)));
        int entrySize = MountMgrNative.MountMgrMountPointSize;

        for (uint i = 0; i < count; i++)
        {
            long entryOffsetLong = 8L + ((long)i * entrySize);
            if (entryOffsetLong + entrySize > outputBuffer.Length)
            {
                break;
            }

            int entryOffset = (int)entryOffsetLong;
            uint symOffset = BinaryPrimitives.ReadUInt32LittleEndian(outputBuffer.Slice(entryOffset, sizeof(uint)));
            ushort symLength = BinaryPrimitives.ReadUInt16LittleEndian(outputBuffer.Slice(entryOffset + 4, sizeof(ushort)));

            if (symLength < sizeof(char)
                || (symLength & 1) != 0
                || symOffset > (uint)outputBuffer.Length
                || symLength > (uint)outputBuffer.Length - symOffset)
            {
                continue;
            }

            string symName = Encoding.Unicode
                .GetString(outputBuffer.Slice((int)symOffset, symLength))
                .TrimEnd('\0');

            // Canonical MountMgr volume GUID symbolic link: \??\Volume{8-4-4-4-12} (48 chars).
            if (symName.Length == 48
                && symName.StartsWith(@"\??\Volume{", StringComparison.OrdinalIgnoreCase)
                && symName[^1] == '}')
            {
                volumeGuidPath = string.Concat(@"\\?\", symName.AsSpan(4), @"\");
                return true;
            }
        }

        return false;
    }

    internal static void PrepareMountPointDirectoryForMountMgr(string normalizedMountPoint)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(normalizedMountPoint);

        if (IsDriveLetterMountPoint(normalizedMountPoint))
        {
            return;
        }

        string? parentDir = Path.GetDirectoryName(normalizedMountPoint);
        if (!string.IsNullOrEmpty(parentDir))
        {
            Directory.CreateDirectory(parentDir);
        }

        if (Directory.Exists(normalizedMountPoint))
        {
            FileAttributes attributes = File.GetAttributes(normalizedMountPoint);
            if ((attributes & FileAttributes.ReparsePoint) != 0)
            {
                // Clear genuine MountMgr volume mount points first; if a legacy/stale junction
                // reparse point remains (e.g. WinFsp \Device\Volume{...}\), remove the reparse
                // directory entry directly without traversing into its dead target.
                _ = MountMgrNative.DeleteVolumeMountPointW(EnsureTrailingBackslash(normalizedMountPoint));

                if (Directory.Exists(normalizedMountPoint)
                    && (File.GetAttributes(normalizedMountPoint) & FileAttributes.ReparsePoint) != 0)
                {
                    Directory.Delete(normalizedMountPoint, recursive: false);
                }
            }
        }

        Directory.CreateDirectory(normalizedMountPoint);
    }

    public static uint MapWindowsFileAttributes(P9StatAttr attr, bool readOnlyMount)
    {
        ArgumentNullException.ThrowIfNull(attr);

        bool isReadOnly = readOnlyMount || (attr.Mode & 0x80u) == 0;
        if (attr.IsDirectory)
        {
            return isReadOnly
                ? WinFspNative.FileAttributeDirectory | WinFspNative.FileAttributeReadOnly
                : WinFspNative.FileAttributeDirectory;
        }

        return isReadOnly
            ? WinFspNative.FileAttributeReadOnly
            : WinFspNative.FileAttributeNormal;
    }

    public static Plan9FileInfo PopulateFileInfo(P9StatAttr attr, bool readOnlyMount)
    {
        ArgumentNullException.ThrowIfNull(attr);

        ulong lastAccessTime = UnixToFileTime(attr.AtimeSec, attr.AtimeNsec);
        ulong lastWriteTime = UnixToFileTime(attr.MtimeSec, attr.MtimeNsec);
        ulong changeTime = attr.CtimeSec != 0 || attr.CtimeNsec != 0
            ? UnixToFileTime(attr.CtimeSec, attr.CtimeNsec)
            : lastWriteTime;
        ulong creationTime = attr.BtimeSec != 0 || attr.BtimeNsec != 0
            ? UnixToFileTime(attr.BtimeSec, attr.BtimeNsec)
            : lastWriteTime;

        ulong fileSize = attr.IsDirectory ? 0ul : attr.Size;
        ulong allocationSize = attr.IsDirectory ? 0ul : AlignUp(fileSize, AllocationUnitBytes);

        return new Plan9FileInfo(
            FileAttributes: MapWindowsFileAttributes(attr, readOnlyMount),
            AllocationSize: allocationSize,
            FileSize: fileSize,
            CreationTime: creationTime,
            LastAccessTime: lastAccessTime,
            LastWriteTime: lastWriteTime,
            ChangeTime: changeTime,
            IndexNumber: attr.Qid.Path);
    }

    public static byte[] GetSecurityDescriptorBytes(bool readOnly)
    {
        EnsureSecurityDescriptorsInitialized();
        return readOnly ? s_readOnlySecurityDescriptor! : s_readWriteSecurityDescriptor!;
    }

    public unsafe void StartMount()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        lock (_mountLock)
        {
            if (_dispatcherStarted)
            {
                return;
            }

            if (!WinFspNative.TryEnsureWinFspLoaded())
            {
                throw new InvalidOperationException(
                    $"Unable to load WinFsp runtime '{WinFspNative.DllName}'. Ensure WinFsp is installed.");
            }

            EnsureSecurityDescriptorsInitialized();
            bool isElevated = IsRunningElevated();
            bool useMountMgrDirectory = isElevated && !IsDriveLetterMountPoint(MountPoint);
            if (useMountMgrDirectory)
            {
                PrepareMountPointDirectoryForMountMgr(MountPoint);
            }
            else
            {
                PrepareMountPointDirectory(MountPoint);
            }

            WinFspNative.FspFsctlVolumeParams volumeParams = BuildVolumeParams();
            WinFspNative.FspFileSystemInterface* fsInterfacePtr = GetOrCreateStaticInterfacePtr();

            int createStatus = WinFspNative.FspFileSystemCreate(
                WinFspNative.DiskDeviceName,
                in volumeParams,
                in *fsInterfacePtr,
                out nint fsPtr);

            if (createStatus < 0 || fsPtr == nint.Zero)
            {
                throw new IOException(
                    $"FspFileSystemCreate failed for share '{ShareAccessName}' with NTSTATUS 0x{createStatus:X8}.");
            }

            GCHandle selfHandle = GCHandle.Alloc(this, GCHandleType.Normal);
            bool mounted = false;
            bool dispatcherStarted = false;
            bool mountMgrDirectoryMounted = false;
            try
            {
                WinFspNative.FspFileSystemHeader* header = (WinFspNative.FspFileSystemHeader*)fsPtr;
                header->UserContext = GCHandle.ToIntPtr(selfHandle);

                if (useMountMgrDirectory)
                {
                    // Bypass WinFsp's FspMountSet_MountmgrDirectory (upstream issues #641/#612),
                    // which sets an NTFS junction to \Device\Volume{...}\ and causes AppInfo /
                    // GetFinalPathNameByHandleW to fail with ERROR_PATH_NOT_FOUND (3) on UAC elevation.
                    // Instead, register the WinFsp volume with Windows Mount Manager directly and attach
                    // the empty directory via SetVolumeMountPointW("\??\Volume{GUID}\").
                    string volumeName = ReadFixedNullTerminatedString(header->VolumeName, WinFspNative.VolumeNameMaxChars);
                    nint volumeHandle = header->VolumeHandle;
                    if (string.IsNullOrWhiteSpace(volumeName)
                        || volumeHandle == nint.Zero
                        || volumeHandle == new nint(-1))
                    {
                        throw new IOException(
                            $"WinFsp returned an invalid volume header for share '{ShareAccessName}'.");
                    }

                    string volumeGuidPath = RegisterVolumeWithMountManager(volumeHandle, volumeName);

                    int startStatus = WinFspNative.FspFileSystemStartDispatcher(fsPtr, 0);
                    if (startStatus < 0)
                    {
                        throw new IOException(
                            $"FspFileSystemStartDispatcher failed for '{MountPoint}' with NTSTATUS 0x{startStatus:X8}.");
                    }

                    dispatcherStarted = true;

                    string mountPointWithSlash = EnsureTrailingBackslash(MountPoint);
                    if (!MountMgrNative.SetVolumeMountPointW(mountPointWithSlash, volumeGuidPath))
                    {
                        int error = Marshal.GetLastPInvokeError();
                        throw new IOException(
                            $"SetVolumeMountPointW('{mountPointWithSlash}', '{volumeGuidPath}') failed with Win32 error {error}.",
                            new Win32Exception(error));
                    }

                    mountMgrDirectoryMounted = true;
                }
                else
                {
                    string winFspMountPoint = FormatWinFspMountPoint(MountPoint, isElevated);
                    int mountStatus = WinFspNative.FspFileSystemSetMountPoint(fsPtr, winFspMountPoint);
                    if (mountStatus < 0)
                    {
                        throw new IOException(
                            $"FspFileSystemSetMountPoint('{winFspMountPoint}') failed with NTSTATUS 0x{mountStatus:X8}.");
                    }

                    int startStatus = WinFspNative.FspFileSystemStartDispatcher(fsPtr, 0);
                    if (startStatus < 0)
                    {
                        throw new IOException(
                            $"FspFileSystemStartDispatcher failed for '{MountPoint}' with NTSTATUS 0x{startStatus:X8}.");
                    }

                    dispatcherStarted = true;
                }

                _fileSystemPtr = fsPtr;
                _selfHandle = selfHandle;
                _dispatcherStarted = true;
                _mountedViaMountMgrDirectory = mountMgrDirectoryMounted;
                mounted = true;

                if (_logger is not null)
                {
                    Plan9WinFspHostLog.ShareMounted(_logger, ShareAccessName, MountPoint, ReadOnly);
                }
            }
            finally
            {
                if (!mounted)
                {
                    if (mountMgrDirectoryMounted)
                    {
                        CleanupMountMgrDirectoryMountPointBestEffort(MountPoint);
                    }

                    if (dispatcherStarted)
                    {
                        WinFspNative.FspFileSystemStopDispatcher(fsPtr);
                    }

                    WinFspNative.FspFileSystemDelete(fsPtr);
                    if (selfHandle.IsAllocated)
                    {
                        selfHandle.Free();
                    }
                }
            }
        }
    }

    public async Task<Plan9VolumeInfo> GetVolumeInfoAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        P9StatFs statFs = await _client.StatFsAsync(_rootFid, cancellationToken).ConfigureAwait(false);
        ulong blockSize = statFs.BlockSize == 0 ? DefaultSectorSize : statFs.BlockSize;
        ulong totalSize = MultiplyClamp(statFs.Blocks, blockSize);
        ulong freeBlocks = statFs.BlocksAvailable > 0 ? statFs.BlocksAvailable : statFs.BlocksFree;
        ulong freeSize = Math.Min(totalSize, MultiplyClamp(freeBlocks, blockSize));
        return new Plan9VolumeInfo(totalSize, freeSize, VolumeLabel);
    }

    public async Task<Plan9SecurityByNameResult> GetSecurityByNameAsync(
        string windowsPath,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (!TryParsePathSegments(windowsPath, out string[] segments))
        {
            return new Plan9SecurityByNameResult(WinFspNative.StatusObjectNameInvalid, 0, []);
        }

        uint walkedFid = 0;
        bool hasWalkedFid = false;
        try
        {
            P9WalkResult walk = await _client.WalkAsync(_rootFid, segments, cancellationToken).ConfigureAwait(false);
            walkedFid = walk.NewFid;
            hasWalkedFid = true;

            P9StatAttr attr = await _client.GetAttrAsync(walkedFid, P9GetattrMask.All, cancellationToken)
                .ConfigureAwait(false);

            uint attributes = MapWindowsFileAttributes(attr, ReadOnly);
            byte[] securityDescriptor = GetSecurityDescriptorBytes(ReadOnly);
            return new Plan9SecurityByNameResult(WinFspNative.StatusSuccess, attributes, securityDescriptor);
        }
        catch (P9Exception ex) when (ex.ErrorCode == P9Errno.ENOENT)
        {
            int notFoundStatus = await ResolveNotFoundStatusAsync(segments, cancellationToken).ConfigureAwait(false);
            return new Plan9SecurityByNameResult(notFoundStatus, 0, []);
        }
        catch (P9Exception ex)
        {
            return new Plan9SecurityByNameResult(MapP9ErrnoToNtStatus(ex.ErrorCode), 0, []);
        }
        finally
        {
            if (hasWalkedFid)
            {
                await TryClunkFidAsync(walkedFid).ConfigureAwait(false);
            }
        }
    }

    public async Task<Plan9OpenResult> OpenHandleAsync(
        string windowsPath,
        uint createOptions,
        uint grantedAccess,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (!TryParsePathSegments(windowsPath, out string[] segments))
        {
            return new Plan9OpenResult(WinFspNative.StatusObjectNameInvalid, null, default);
        }

        uint walkedFid = 0;
        bool hasWalkedFid = false;
        try
        {
            P9WalkResult walk = await _client.WalkAsync(_rootFid, segments, cancellationToken).ConfigureAwait(false);
            walkedFid = walk.NewFid;
            hasWalkedFid = true;

            P9StatAttr attr = await _client.GetAttrAsync(walkedFid, P9GetattrMask.All, cancellationToken)
                .ConfigureAwait(false);

            if ((createOptions & WinFspNative.FileDirectoryFile) != 0 && !attr.IsDirectory)
            {
                return new Plan9OpenResult(WinFspNative.StatusNotADirectory, null, default);
            }

            if ((createOptions & FileNonDirectoryFile) != 0 && attr.IsDirectory)
            {
                return new Plan9OpenResult(WinFspNative.StatusFileIsADirectory, null, default);
            }

            bool wantsWriteData = (grantedAccess & (FileWriteData | FileAppendData | GenericWrite)) != 0;
            if (ReadOnly && wantsWriteData)
            {
                return new Plan9OpenResult(WinFspNative.StatusMediaWriteProtected, null, default);
            }

            uint openFlags = !attr.IsDirectory && wantsWriteData
                ? P9OpenFlags.O_RDWR
                : P9OpenFlags.O_RDONLY;

            P9OpenResult opened = await _client.OpenAsync(walkedFid, openFlags, cancellationToken)
                .ConfigureAwait(false);

            var handle = new Plan9OpenHandle(walkedFid, segments, attr.IsDirectory, opened.IoUnit);
            hasWalkedFid = false;

            Plan9FileInfo fileInfo = PopulateFileInfo(attr, ReadOnly);
            return new Plan9OpenResult(WinFspNative.StatusSuccess, handle, fileInfo);
        }
        catch (P9Exception ex) when (ex.ErrorCode == P9Errno.ENOENT)
        {
            int status = await ResolveNotFoundStatusAsync(segments, cancellationToken).ConfigureAwait(false);
            return new Plan9OpenResult(status, null, default);
        }
        catch (P9Exception ex)
        {
            return new Plan9OpenResult(MapP9ErrnoToNtStatus(ex.ErrorCode), null, default);
        }
        finally
        {
            if (hasWalkedFid)
            {
                await TryClunkFidAsync(walkedFid).ConfigureAwait(false);
            }
        }
    }

    public async Task<Plan9OpenResult> CreateHandleAsync(
        string windowsPath,
        uint createOptions,
        uint fileAttributes,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (ReadOnly)
        {
            return new Plan9OpenResult(WinFspNative.StatusMediaWriteProtected, null, default);
        }

        if (!TryParsePathSegments(windowsPath, out string[] segments) || segments.Length == 0)
        {
            int invalidStatus = segments.Length == 0
                ? WinFspNative.StatusObjectNameCollision
                : WinFspNative.StatusObjectNameInvalid;
            return new Plan9OpenResult(invalidStatus, null, default);
        }

        string leafName = segments[^1];
        bool createDirectory = (createOptions & WinFspNative.FileDirectoryFile) != 0;
        bool markReadOnly = (fileAttributes & WinFspNative.FileAttributeReadOnly) != 0;

        uint parentFid = 0;
        bool ownsParentFid = false;
        uint childFid = 0;
        bool ownsChildFid = false;

        try
        {
            P9WalkResult parentWalk = await _client.WalkAsync(
                _rootFid,
                segments.AsSpan(0, segments.Length - 1),
                cancellationToken).ConfigureAwait(false);
            parentFid = parentWalk.NewFid;
            ownsParentFid = true;

            if (createDirectory)
            {
                uint dirMode = markReadOnly
                    ? P9FileMode.ReadOnlyDirectoryPermissions
                    : P9FileMode.DefaultDirectoryPermissions;

                _ = await _client.MkDirAsync(parentFid, leafName, dirMode, cancellationToken: cancellationToken)
                    .ConfigureAwait(false);

                P9WalkResult dirWalk = await _client.WalkAsync(parentFid, [leafName], cancellationToken)
                    .ConfigureAwait(false);
                childFid = dirWalk.NewFid;
                ownsChildFid = true;

                P9OpenResult openedDir = await _client.OpenAsync(childFid, P9OpenFlags.O_RDONLY, cancellationToken)
                    .ConfigureAwait(false);

                P9StatAttr dirAttr = await _client.GetAttrAsync(childFid, P9GetattrMask.All, cancellationToken)
                    .ConfigureAwait(false);

                var dirHandle = new Plan9OpenHandle(childFid, segments, isDirectory: true, openedDir.IoUnit);
                ownsChildFid = false;

                return new Plan9OpenResult(WinFspNative.StatusSuccess, dirHandle, PopulateFileInfo(dirAttr, ReadOnly));
            }

            uint fileMode = markReadOnly
                ? P9FileMode.ReadOnlyFilePermissions
                : P9FileMode.DefaultFilePermissions;

            P9OpenResult created = await _client.CreateAsync(
                parentFid,
                leafName,
                P9OpenFlags.O_RDWR | P9OpenFlags.O_CREAT | P9OpenFlags.O_EXCL,
                fileMode,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            // In 9P2000.L, Tlcreate transitions parentFid in-place to the opened file fid.
            childFid = parentFid;
            ownsParentFid = false;
            ownsChildFid = true;

            if (markReadOnly)
            {
                await _client.SetAttrAsync(
                    childFid,
                    new P9SetAttrRequest(Valid: P9SetattrMask.Mode, Mode: P9FileMode.ReadOnlyFilePermissions),
                    cancellationToken).ConfigureAwait(false);
            }

            P9StatAttr fileAttr = await _client.GetAttrAsync(childFid, P9GetattrMask.All, cancellationToken)
                .ConfigureAwait(false);

            var fileHandle = new Plan9OpenHandle(childFid, segments, isDirectory: false, created.IoUnit);
            ownsChildFid = false;

            return new Plan9OpenResult(WinFspNative.StatusSuccess, fileHandle, PopulateFileInfo(fileAttr, ReadOnly));
        }
        catch (P9Exception ex) when (ex.ErrorCode == P9Errno.ENOENT)
        {
            return new Plan9OpenResult(WinFspNative.StatusObjectPathNotFound, null, default);
        }
        catch (P9Exception ex)
        {
            return new Plan9OpenResult(MapP9ErrnoToNtStatus(ex.ErrorCode), null, default);
        }
        finally
        {
            if (ownsChildFid)
            {
                await TryClunkFidAsync(childFid).ConfigureAwait(false);
            }

            if (ownsParentFid)
            {
                await TryClunkFidAsync(parentFid).ConfigureAwait(false);
            }
        }
    }

    public async Task<Plan9FileInfoResult> OverwriteHandleAsync(
        Plan9OpenHandle handle,
        uint fileAttributes,
        bool replaceFileAttributes,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(handle);

        if (ReadOnly)
        {
            return new Plan9FileInfoResult(WinFspNative.StatusMediaWriteProtected, default);
        }

        if (handle.IsDirectory)
        {
            return new Plan9FileInfoResult(WinFspNative.StatusFileIsADirectory, default);
        }

        try
        {
            uint validMask = P9SetattrMask.Size;
            uint mode = 0;

            if (replaceFileAttributes)
            {
                validMask |= P9SetattrMask.Mode;
                mode = (fileAttributes & WinFspNative.FileAttributeReadOnly) != 0
                    ? P9FileMode.ReadOnlyFilePermissions
                    : P9FileMode.DefaultFilePermissions;
            }
            else if ((fileAttributes & WinFspNative.FileAttributeReadOnly) != 0)
            {
                validMask |= P9SetattrMask.Mode;
                mode = P9FileMode.ReadOnlyFilePermissions;
            }

            await _client.SetAttrAsync(
                handle.Fid,
                new P9SetAttrRequest(Valid: validMask, Mode: mode, Size: 0ul),
                cancellationToken).ConfigureAwait(false);

            P9StatAttr attr = await _client.GetAttrAsync(handle.Fid, P9GetattrMask.All, cancellationToken)
                .ConfigureAwait(false);

            return new Plan9FileInfoResult(WinFspNative.StatusSuccess, PopulateFileInfo(attr, ReadOnly));
        }
        catch (P9Exception ex)
        {
            return new Plan9FileInfoResult(MapP9ErrnoToNtStatus(ex.ErrorCode), default);
        }
    }

    public async Task<Plan9ReadResult> ReadHandleAsync(
        Plan9OpenHandle handle,
        Memory<byte> destination,
        ulong offset,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(handle);

        if (handle.IsDirectory)
        {
            return new Plan9ReadResult(WinFspNative.StatusFileIsADirectory, 0u);
        }

        if (destination.IsEmpty)
        {
            return new Plan9ReadResult(WinFspNative.StatusSuccess, 0u);
        }

        try
        {
            uint maxChunk = GetMaxReadChunkSize(handle);
            uint totalRead = 0;
            ulong currentOffset = offset;

            while (totalRead < (uint)destination.Length)
            {
                uint remaining = (uint)destination.Length - totalRead;
                uint chunkSize = Math.Min(remaining, maxChunk);

                uint bytesReadNow = await _client.ReadIntoAsync(
                    handle.Fid,
                    currentOffset,
                    destination.Slice((int)totalRead, (int)chunkSize),
                    cancellationToken).ConfigureAwait(false);

                if (bytesReadNow == 0)
                {
                    break;
                }

                totalRead += bytesReadNow;
                currentOffset += bytesReadNow;

                if (bytesReadNow < chunkSize)
                {
                    break;
                }
            }

            if (totalRead == 0)
            {
                return new Plan9ReadResult(WinFspNative.StatusEndOfFile, 0u);
            }

            return new Plan9ReadResult(WinFspNative.StatusSuccess, totalRead);
        }
        catch (P9Exception ex)
        {
            return new Plan9ReadResult(MapP9ErrnoToNtStatus(ex.ErrorCode), 0u);
        }
    }

    public async Task<Plan9WriteResult> WriteHandleAsync(
        Plan9OpenHandle handle,
        ReadOnlyMemory<byte> source,
        ulong offset,
        bool writeToEndOfFile,
        bool constrainedIo,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(handle);

        if (ReadOnly)
        {
            return new Plan9WriteResult(WinFspNative.StatusMediaWriteProtected, 0u, default);
        }

        if (handle.IsDirectory)
        {
            return new Plan9WriteResult(WinFspNative.StatusFileIsADirectory, 0u, default);
        }

        try
        {
            ulong writeOffset = offset;
            int writeLength = source.Length;

            if (writeToEndOfFile || constrainedIo)
            {
                P9StatAttr currentAttr = await _client.GetAttrAsync(handle.Fid, P9GetattrMask.Size, cancellationToken)
                    .ConfigureAwait(false);

                if (writeToEndOfFile)
                {
                    writeOffset = currentAttr.Size;
                }

                if (constrainedIo)
                {
                    if (writeOffset >= currentAttr.Size)
                    {
                        P9StatAttr unchangedAttr = await _client.GetAttrAsync(
                            handle.Fid,
                            P9GetattrMask.All,
                            cancellationToken).ConfigureAwait(false);
                        return new Plan9WriteResult(
                            WinFspNative.StatusSuccess,
                            0u,
                            PopulateFileInfo(unchangedAttr, ReadOnly));
                    }

                    ulong maxWritable = currentAttr.Size - writeOffset;
                    if ((ulong)writeLength > maxWritable)
                    {
                        writeLength = checked((int)maxWritable);
                    }
                }
            }

            uint maxChunk = GetMaxWriteChunkSize(handle);
            uint totalWritten = 0;
            ulong currentOffset = writeOffset;

            while (totalWritten < (uint)writeLength)
            {
                int chunkSize = (int)Math.Min((uint)writeLength - totalWritten, maxChunk);
                ReadOnlyMemory<byte> slice = source.Slice((int)totalWritten, chunkSize);

                uint writtenNow = await _client.WriteAsync(handle.Fid, currentOffset, slice, cancellationToken)
                    .ConfigureAwait(false);

                if (writtenNow == 0)
                {
                    break;
                }

                uint clamped = Math.Min(writtenNow, (uint)chunkSize);
                totalWritten += clamped;
                currentOffset += clamped;

                if (clamped < (uint)chunkSize)
                {
                    break;
                }
            }

            P9StatAttr updatedAttr = await _client.GetAttrAsync(handle.Fid, P9GetattrMask.All, cancellationToken)
                .ConfigureAwait(false);

            return new Plan9WriteResult(WinFspNative.StatusSuccess, totalWritten, PopulateFileInfo(updatedAttr, ReadOnly));
        }
        catch (P9Exception ex)
        {
            return new Plan9WriteResult(MapP9ErrnoToNtStatus(ex.ErrorCode), 0u, default);
        }
    }

    public async Task<Plan9FileInfoResult> FlushHandleAsync(
        Plan9OpenHandle handle,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(handle);

        try
        {
            if (!ReadOnly && !handle.IsDirectory)
            {
                try
                {
                    await _client.FsyncAsync(handle.Fid, cancellationToken: cancellationToken).ConfigureAwait(false);
                }
                catch (P9Exception ex) when (ex.ErrorCode is P9Errno.ENOSYS or P9Errno.EOPNOTSUPP)
                {
                    // Some Plan 9 servers do not support fsync; proceed to refresh metadata.
                }
            }

            P9StatAttr attr = await _client.GetAttrAsync(handle.Fid, P9GetattrMask.All, cancellationToken)
                .ConfigureAwait(false);

            return new Plan9FileInfoResult(WinFspNative.StatusSuccess, PopulateFileInfo(attr, ReadOnly));
        }
        catch (P9Exception ex)
        {
            return new Plan9FileInfoResult(MapP9ErrnoToNtStatus(ex.ErrorCode), default);
        }
    }

    public async Task<Plan9FileInfoResult> GetFileInfoAsync(
        Plan9OpenHandle handle,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(handle);

        try
        {
            P9StatAttr attr = await _client.GetAttrAsync(handle.Fid, P9GetattrMask.All, cancellationToken)
                .ConfigureAwait(false);
            return new Plan9FileInfoResult(WinFspNative.StatusSuccess, PopulateFileInfo(attr, ReadOnly));
        }
        catch (P9Exception ex)
        {
            return new Plan9FileInfoResult(MapP9ErrnoToNtStatus(ex.ErrorCode), default);
        }
    }

    public async Task<Plan9FileInfoResult> SetBasicInfoAsync(
        Plan9OpenHandle handle,
        uint fileAttributes,
        ulong creationTime,
        ulong lastAccessTime,
        ulong lastWriteTime,
        ulong changeTime,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(handle);

        if (ReadOnly)
        {
            return new Plan9FileInfoResult(WinFspNative.StatusMediaWriteProtected, default);
        }

        _ = creationTime;
        _ = changeTime;

        try
        {
            uint validMask = 0;
            uint mode = 0;
            ulong atimeSec = 0;
            ulong atimeNsec = 0;
            ulong mtimeSec = 0;
            ulong mtimeNsec = 0;

            if (fileAttributes != 0 && fileAttributes != uint.MaxValue)
            {
                bool isReadOnly = (fileAttributes & WinFspNative.FileAttributeReadOnly) != 0;
                mode = handle.IsDirectory
                    ? isReadOnly ? P9FileMode.ReadOnlyDirectoryPermissions : P9FileMode.DefaultDirectoryPermissions
                    : isReadOnly ? P9FileMode.ReadOnlyFilePermissions : P9FileMode.DefaultFilePermissions;
                validMask |= P9SetattrMask.Mode;
            }

            if (IsActionableFileTime(lastAccessTime))
            {
                (atimeSec, atimeNsec) = FileTimeToUnix(lastAccessTime);
                validMask |= P9SetattrMask.Atime | P9SetattrMask.AtimeSet;
            }

            if (IsActionableFileTime(lastWriteTime))
            {
                (mtimeSec, mtimeNsec) = FileTimeToUnix(lastWriteTime);
                validMask |= P9SetattrMask.Mtime | P9SetattrMask.MtimeSet;
            }

            if (validMask != 0)
            {
                await _client.SetAttrAsync(
                    handle.Fid,
                    new P9SetAttrRequest(
                        Valid: validMask,
                        Mode: mode,
                        AtimeSec: atimeSec,
                        AtimeNsec: atimeNsec,
                        MtimeSec: mtimeSec,
                        MtimeNsec: mtimeNsec),
                    cancellationToken).ConfigureAwait(false);
            }

            P9StatAttr attr = await _client.GetAttrAsync(handle.Fid, P9GetattrMask.All, cancellationToken)
                .ConfigureAwait(false);

            return new Plan9FileInfoResult(WinFspNative.StatusSuccess, PopulateFileInfo(attr, ReadOnly));
        }
        catch (P9Exception ex)
        {
            return new Plan9FileInfoResult(MapP9ErrnoToNtStatus(ex.ErrorCode), default);
        }
    }

    public async Task<Plan9FileInfoResult> SetFileSizeAsync(
        Plan9OpenHandle handle,
        ulong newSize,
        bool setAllocationSize,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(handle);

        if (ReadOnly)
        {
            return new Plan9FileInfoResult(WinFspNative.StatusMediaWriteProtected, default);
        }

        if (handle.IsDirectory)
        {
            return new Plan9FileInfoResult(WinFspNative.StatusFileIsADirectory, default);
        }

        try
        {
            bool shouldUpdateSize = !setAllocationSize;
            if (setAllocationSize)
            {
                P9StatAttr current = await _client.GetAttrAsync(handle.Fid, P9GetattrMask.Size, cancellationToken)
                    .ConfigureAwait(false);
                shouldUpdateSize = newSize < current.Size;
            }

            if (shouldUpdateSize)
            {
                await _client.SetAttrAsync(
                    handle.Fid,
                    new P9SetAttrRequest(Valid: P9SetattrMask.Size, Size: newSize),
                    cancellationToken).ConfigureAwait(false);
            }

            P9StatAttr updated = await _client.GetAttrAsync(handle.Fid, P9GetattrMask.All, cancellationToken)
                .ConfigureAwait(false);

            return new Plan9FileInfoResult(WinFspNative.StatusSuccess, PopulateFileInfo(updated, ReadOnly));
        }
        catch (P9Exception ex)
        {
            return new Plan9FileInfoResult(MapP9ErrnoToNtStatus(ex.ErrorCode), default);
        }
    }

    public async Task<int> CanDeleteHandleAsync(
        Plan9OpenHandle handle,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(handle);

        if (ReadOnly)
        {
            return WinFspNative.StatusMediaWriteProtected;
        }

        string[] segments = handle.GetSegmentsSnapshot();
        if (segments.Length == 0)
        {
            return WinFspNative.StatusAccessDenied;
        }

        if (!handle.IsDirectory)
        {
            return WinFspNative.StatusSuccess;
        }

        uint tempFid = 0;
        bool hasTempFid = false;
        try
        {
            P9WalkResult walk = await _client.WalkAsync(_rootFid, segments, cancellationToken).ConfigureAwait(false);
            tempFid = walk.NewFid;
            hasTempFid = true;

            _ = await _client.OpenAsync(tempFid, P9OpenFlags.O_RDONLY, cancellationToken).ConfigureAwait(false);

            ulong offset = 0;
            while (true)
            {
                IReadOnlyList<P9DirEntry> entries = await _client.ReadDirAsync(
                    tempFid,
                    offset,
                    ReadDirRequestChunkSize,
                    cancellationToken).ConfigureAwait(false);

                if (entries.Count == 0)
                {
                    return WinFspNative.StatusSuccess;
                }

                for (int i = 0; i < entries.Count; i++)
                {
                    string name = entries[i].Name;
                    if (!string.Equals(name, ".", StringComparison.Ordinal)
                        && !string.Equals(name, "..", StringComparison.Ordinal))
                    {
                        return WinFspNative.StatusDirectoryNotEmpty;
                    }
                }

                ulong nextOffset = entries[^1].Offset;
                if (nextOffset <= offset)
                {
                    return WinFspNative.StatusSuccess;
                }

                offset = nextOffset;
            }
        }
        catch (P9Exception ex)
        {
            return MapP9ErrnoToNtStatus(ex.ErrorCode);
        }
        finally
        {
            if (hasTempFid)
            {
                await TryClunkFidAsync(tempFid).ConfigureAwait(false);
            }
        }
    }

    public async Task<int> DeletePathAsync(
        string[] segments,
        bool isDirectory,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (ReadOnly)
        {
            return WinFspNative.StatusMediaWriteProtected;
        }

        if (segments.Length == 0)
        {
            return WinFspNative.StatusAccessDenied;
        }

        string leafName = segments[^1];
        uint parentFid = 0;
        bool hasParentFid = false;

        try
        {
            P9WalkResult parentWalk = await _client.WalkAsync(
                _rootFid,
                segments.AsSpan(0, segments.Length - 1),
                cancellationToken).ConfigureAwait(false);
            parentFid = parentWalk.NewFid;
            hasParentFid = true;

            uint unlinkFlags = isDirectory ? P9UnlinkFlags.AT_REMOVEDIR : 0u;
            await _client.UnlinkAtAsync(parentFid, leafName, unlinkFlags, cancellationToken).ConfigureAwait(false);
            return WinFspNative.StatusSuccess;
        }
        catch (P9Exception ex)
        {
            return MapP9ErrnoToNtStatus(ex.ErrorCode);
        }
        finally
        {
            if (hasParentFid)
            {
                await TryClunkFidAsync(parentFid).ConfigureAwait(false);
            }
        }
    }

    public async Task<int> RenamePathAsync(
        Plan9OpenHandle? handle,
        string oldWindowsPath,
        string newWindowsPath,
        bool replaceIfExists,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (ReadOnly)
        {
            return WinFspNative.StatusMediaWriteProtected;
        }

        if (!TryParsePathSegments(oldWindowsPath, out string[] oldSegments)
            || !TryParsePathSegments(newWindowsPath, out string[] newSegments))
        {
            return WinFspNative.StatusObjectNameInvalid;
        }

        if (oldSegments.Length == 0 || newSegments.Length == 0)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        if (AreSegmentsEqual(oldSegments, newSegments, StringComparison.Ordinal))
        {
            return WinFspNative.StatusSuccess;
        }

        uint oldParentFid = 0;
        uint newParentFid = 0;
        bool hasOldParent = false;
        bool hasNewParent = false;

        try
        {
            if (!replaceIfExists && !AreSegmentsEqual(oldSegments, newSegments, StringComparison.OrdinalIgnoreCase))
            {
                bool targetExists = await PathExistsAsync(newSegments, cancellationToken).ConfigureAwait(false);
                if (targetExists)
                {
                    return WinFspNative.StatusObjectNameCollision;
                }
            }

            P9WalkResult oldParentWalk = await _client.WalkAsync(
                _rootFid,
                oldSegments.AsSpan(0, oldSegments.Length - 1),
                cancellationToken).ConfigureAwait(false);
            oldParentFid = oldParentWalk.NewFid;
            hasOldParent = true;

            P9WalkResult newParentWalk = await _client.WalkAsync(
                _rootFid,
                newSegments.AsSpan(0, newSegments.Length - 1),
                cancellationToken).ConfigureAwait(false);
            newParentFid = newParentWalk.NewFid;
            hasNewParent = true;

            await _client.RenameAtAsync(
                oldParentFid,
                oldSegments[^1],
                newParentFid,
                newSegments[^1],
                cancellationToken).ConfigureAwait(false);

            handle?.UpdateSegments(newSegments);
            return WinFspNative.StatusSuccess;
        }
        catch (P9Exception ex) when (ex.ErrorCode == P9Errno.ENOENT)
        {
            return WinFspNative.StatusObjectPathNotFound;
        }
        catch (P9Exception ex)
        {
            return MapP9ErrnoToNtStatus(ex.ErrorCode);
        }
        finally
        {
            if (hasNewParent)
            {
                await TryClunkFidAsync(newParentFid).ConfigureAwait(false);
            }

            if (hasOldParent)
            {
                await TryClunkFidAsync(oldParentFid).ConfigureAwait(false);
            }
        }
    }

    public async Task<Plan9ReadDirectoryResult> ReadDirectoryEntriesAsync(
        Plan9OpenHandle handle,
        string? marker = null,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(handle);

        if (!handle.IsDirectory)
        {
            return new Plan9ReadDirectoryResult(WinFspNative.StatusNotADirectory, []);
        }

        uint walkBaseFid = _rootFid;
        bool ownsWalkBaseFid = false;
        try
        {
            List<P9DirEntry> rawEntries = await LoadDirectorySnapshotAsync(handle, marker, cancellationToken)
                .ConfigureAwait(false);

            int startIndex = FindStartIndexAfterMarker(rawEntries, marker);
            string[] dirSegments = handle.GetSegmentsSnapshot();
            var result = new List<Plan9DirectoryEntryInfo>(Math.Max(0, rawEntries.Count - startIndex));

            if (dirSegments.Length > 0 && startIndex < rawEntries.Count)
            {
                P9WalkResult parentWalk = await _client.WalkAsync(_rootFid, dirSegments, cancellationToken)
                    .ConfigureAwait(false);
                walkBaseFid = parentWalk.NewFid;
                ownsWalkBaseFid = true;
            }

            for (int i = startIndex; i < rawEntries.Count; i++)
            {
                P9DirEntry entry = rawEntries[i];
                if (dirSegments.Length == 0
                    && (string.Equals(entry.Name, ".", StringComparison.Ordinal)
                        || string.Equals(entry.Name, "..", StringComparison.Ordinal)))
                {
                    continue;
                }

                Plan9FileInfo? info = await TryBuildDirectoryEntryFileInfoAsync(
                    handle,
                    walkBaseFid,
                    dirSegments,
                    entry,
                    cancellationToken).ConfigureAwait(false);

                if (info is Plan9FileInfo resolvedInfo)
                {
                    result.Add(new Plan9DirectoryEntryInfo(entry.Name, resolvedInfo));
                }
            }

            return new Plan9ReadDirectoryResult(WinFspNative.StatusSuccess, result);
        }
        catch (P9Exception ex)
        {
            return new Plan9ReadDirectoryResult(MapP9ErrnoToNtStatus(ex.ErrorCode), []);
        }
        finally
        {
            if (ownsWalkBaseFid)
            {
                await TryClunkFidAsync(walkBaseFid).ConfigureAwait(false);
            }
        }
    }

    public async Task<Plan9DirInfoByNameResult> GetDirInfoByNameAsync(
        Plan9OpenHandle parentHandle,
        string fileName,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(parentHandle);

        if (!parentHandle.IsDirectory)
        {
            return new Plan9DirInfoByNameResult(WinFspNative.StatusNotADirectory, null, default);
        }

        if (string.IsNullOrEmpty(fileName))
        {
            return new Plan9DirInfoByNameResult(WinFspNative.StatusInvalidParameter, null, default);
        }

        if (fileName.Length > DefaultMaxComponentLength
            || fileName.Contains('\\', StringComparison.Ordinal)
            || fileName.Contains('/', StringComparison.Ordinal)
            || fileName.Contains('\0', StringComparison.Ordinal)
            || fileName.Contains(':', StringComparison.Ordinal))
        {
            return new Plan9DirInfoByNameResult(WinFspNative.StatusObjectNameInvalid, null, default);
        }

        string[] dirSegments = parentHandle.GetSegmentsSnapshot();

        if (string.Equals(fileName, ".", StringComparison.Ordinal))
        {
            try
            {
                P9StatAttr selfAttr = await _client.GetAttrAsync(parentHandle.Fid, P9GetattrMask.All, cancellationToken)
                    .ConfigureAwait(false);
                return new Plan9DirInfoByNameResult(
                    WinFspNative.StatusSuccess,
                    fileName,
                    PopulateFileInfo(selfAttr, ReadOnly));
            }
            catch (P9Exception ex)
            {
                return new Plan9DirInfoByNameResult(MapP9ErrnoToNtStatus(ex.ErrorCode), null, default);
            }
        }

        string[] targetSegments;
        if (string.Equals(fileName, "..", StringComparison.Ordinal))
        {
            if (dirSegments.Length == 0)
            {
                return new Plan9DirInfoByNameResult(WinFspNative.StatusObjectNameNotFound, null, default);
            }

            targetSegments = dirSegments.Length == 1 ? [] : dirSegments[..^1];
        }
        else
        {
            targetSegments = new string[dirSegments.Length + 1];
            Array.Copy(dirSegments, targetSegments, dirSegments.Length);
            targetSegments[^1] = fileName;
        }

        uint entryFid = 0;
        bool hasEntryFid = false;
        try
        {
            P9WalkResult walk = await _client.WalkAsync(_rootFid, targetSegments, cancellationToken)
                .ConfigureAwait(false);
            entryFid = walk.NewFid;
            hasEntryFid = true;

            P9StatAttr attr = await _client.GetAttrAsync(entryFid, P9GetattrMask.All, cancellationToken)
                .ConfigureAwait(false);

            return new Plan9DirInfoByNameResult(
                WinFspNative.StatusSuccess,
                fileName,
                PopulateFileInfo(attr, ReadOnly));
        }
        catch (P9Exception ex) when (ex.ErrorCode == P9Errno.ENOENT)
        {
            return new Plan9DirInfoByNameResult(WinFspNative.StatusObjectNameNotFound, null, default);
        }
        catch (P9Exception ex)
        {
            return new Plan9DirInfoByNameResult(MapP9ErrnoToNtStatus(ex.ErrorCode), null, default);
        }
        finally
        {
            if (hasEntryFid)
            {
                await TryClunkFidAsync(entryFid).ConfigureAwait(false);
            }
        }
    }

    public async Task CloseHandleAsync(Plan9OpenHandle handle)
    {
        ArgumentNullException.ThrowIfNull(handle);

        if (!handle.TryMarkClosed())
        {
            return;
        }

        await TryClunkFidAsync(handle.Fid).ConfigureAwait(false);

        if (handle.PendingDeleteOnClose && !handle.Deleted && !ReadOnly)
        {
            try
            {
                int deleteStatus = await DeletePathAsync(
                    handle.GetSegmentsSnapshot(),
                    handle.IsDirectory,
                    CancellationToken.None).ConfigureAwait(false);

                if (deleteStatus == WinFspNative.StatusSuccess)
                {
                    handle.Deleted = true;
                }
            }
            catch (IOException)
            {
                // Best-effort deferred unlink during close.
            }
            catch (ObjectDisposedException)
            {
                // Host is already shutting down.
            }
        }
    }

    public async Task FlushAllOpenFilesAsync(CancellationToken cancellationToken = default)
    {
        if (ReadOnly || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        foreach (Plan9OpenHandle handle in _openHandles.Values)
        {
            if (handle.IsClosed || handle.IsDirectory)
            {
                continue;
            }

            try
            {
                await _client.FsyncAsync(handle.Fid, cancellationToken: cancellationToken).ConfigureAwait(false);
            }
            catch (P9Exception)
            {
                // Ignore individual handle fsync failures during bulk flush.
            }
            catch (IOException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        nint fsPtr;
        GCHandle selfHandle;
        bool dispatcherStarted;
        bool mountedViaMountMgrDirectory;

        lock (_mountLock)
        {
            fsPtr = _fileSystemPtr;
            selfHandle = _selfHandle;
            dispatcherStarted = _dispatcherStarted;
            mountedViaMountMgrDirectory = _mountedViaMountMgrDirectory;
            _fileSystemPtr = nint.Zero;
            _selfHandle = default;
            _dispatcherStarted = false;
            _mountedViaMountMgrDirectory = false;
        }

        await _shutdownCts.CancelAsync().ConfigureAwait(false);

        if (fsPtr != nint.Zero)
        {
            if (mountedViaMountMgrDirectory)
            {
                CleanupMountMgrDirectoryMountPointBestEffort(MountPoint);
            }

            if (dispatcherStarted)
            {
                WinFspNative.FspFileSystemStopDispatcher(fsPtr);
            }

            WinFspNative.FspFileSystemDelete(fsPtr);

            if (_logger is not null)
            {
                Plan9WinFspHostLog.ShareUnmounted(_logger, ShareAccessName, MountPoint);
            }
        }

        if (selfHandle.IsAllocated)
        {
            selfHandle.Free();
        }

        foreach (KeyValuePair<nint, Plan9OpenHandle> pair in _openHandles)
        {
            if (_openHandles.TryRemove(pair.Key, out Plan9OpenHandle? openHandle))
            {
                await CloseHandleAsync(openHandle).ConfigureAwait(false);
                GCHandle gcHandle = GCHandle.FromIntPtr(pair.Key);
                if (gcHandle.IsAllocated)
                {
                    gcHandle.Free();
                }
            }
        }

        await TryClunkFidAsync(_rootFid).ConfigureAwait(false);

        if (_ownsClient)
        {
            await _client.DisposeAsync().ConfigureAwait(false);
        }

        _shutdownCts.Dispose();
    }

    private static unsafe WinFspNative.FspFileSystemInterface* GetOrCreateStaticInterfacePtr()
    {
        if (s_staticInterfacePtr != nint.Zero)
        {
            return (WinFspNative.FspFileSystemInterface*)s_staticInterfacePtr;
        }

        lock (s_staticInitLock)
        {
            if (s_staticInterfacePtr != nint.Zero)
            {
                return (WinFspNative.FspFileSystemInterface*)s_staticInterfacePtr;
            }

            WinFspNative.FspFileSystemInterface* ptr = (WinFspNative.FspFileSystemInterface*)
                NativeMemory.AllocZeroed((nuint)sizeof(WinFspNative.FspFileSystemInterface));

            ptr->GetVolumeInfo = &GetVolumeInfoCallback;
            ptr->GetSecurityByName = &GetSecurityByNameCallback;
            ptr->Create = &CreateCallback;
            ptr->Open = &OpenCallback;
            ptr->Overwrite = &OverwriteCallback;
            ptr->Cleanup = &CleanupCallback;
            ptr->Close = &CloseCallback;
            ptr->Read = &ReadCallback;
            ptr->Write = &WriteCallback;
            ptr->Flush = &FlushCallback;
            ptr->GetFileInfo = &GetFileInfoCallback;
            ptr->SetBasicInfo = &SetBasicInfoCallback;
            ptr->SetFileSize = &SetFileSizeCallback;
            ptr->CanDelete = &CanDeleteCallback;
            ptr->Rename = &RenameCallback;
            ptr->GetSecurity = &GetSecurityCallback;
            ptr->SetSecurity = &SetSecurityCallback;
            ptr->ReadDirectory = &ReadDirectoryCallback;
            ptr->GetDirInfoByName = &GetDirInfoByNameCallback;

            s_staticInterfacePtr = (nint)ptr;
            return ptr;
        }
    }

    private static void EnsureSecurityDescriptorsInitialized()
    {
        if (s_readWriteSecurityDescriptor is not null && s_readOnlySecurityDescriptor is not null)
        {
            return;
        }

        lock (s_staticInitLock)
        {
            s_readWriteSecurityDescriptor ??= ConvertSddlToSelfRelativeBytes(ReadWriteSddl);
            s_readOnlySecurityDescriptor ??= ConvertSddlToSelfRelativeBytes(ReadOnlySddl);
        }
    }

    private static byte[] ConvertSddlToSelfRelativeBytes(string sddl)
    {
        if (!Plan9SecurityNative.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl,
                SddlRevision1,
                out nint nativeDescriptor,
                out uint descriptorSize))
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(
                error,
                $"ConvertStringSecurityDescriptorToSecurityDescriptorW failed for '{sddl}' with Win32 error {error}.");
        }

        try
        {
            byte[] managed = new byte[checked((int)descriptorSize)];
            Marshal.Copy(nativeDescriptor, managed, 0, managed.Length);
            return managed;
        }
        finally
        {
            _ = Plan9SecurityNative.LocalFree(nativeDescriptor);
        }
    }

    private static unsafe string ReadFixedNullTerminatedString(char* buffer, int maxChars)
    {
        int length = 0;
        while (length < maxChars && buffer[length] != '\0')
        {
            length++;
        }

        return new string(buffer, 0, length);
    }

    private static string EnsureTrailingBackslash(string path)
    {
        return path.EndsWith('\\') ? path : string.Concat(path, @"\");
    }

    private static void CleanupMountMgrDirectoryMountPointBestEffort(string mountPoint)
    {
        if (string.IsNullOrWhiteSpace(mountPoint) || IsDriveLetterMountPoint(mountPoint))
        {
            return;
        }

        _ = MountMgrNative.DeleteVolumeMountPointW(EnsureTrailingBackslash(mountPoint));

        try
        {
            if (Directory.Exists(mountPoint)
                && (File.GetAttributes(mountPoint) & FileAttributes.ReparsePoint) == 0
                && !Directory.EnumerateFileSystemEntries(mountPoint).Any())
            {
                Directory.Delete(mountPoint, recursive: false);
            }
        }
        catch (IOException)
        {
            // Best-effort empty mount directory cleanup during unmount.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort empty mount directory cleanup during unmount.
        }
    }

    private static unsafe string RegisterVolumeWithMountManager(nint volumeHandle, string volumeName)
    {
        int mountdevStatus = WinFspNative.FspFsctlMakeMountdev(volumeHandle, persistent: false, out _);
        if (mountdevStatus < 0)
        {
            throw new IOException(
                $"FspFsctlMakeMountdev('{volumeName}') failed with NTSTATUS 0x{mountdevStatus:X8}.");
        }

        byte[] arrivalInput = BuildMountMgrTargetNameBuffer(volumeName);
        byte[] queryInput = BuildMountMgrQueryPointsInputBuffer(volumeName);

        lock (s_mountMgrAutoMountLock)
        {
            using SafeKernelHandle mountMgrHandle = MountMgrNative.CreateFileW(
                MountMgrNative.MountPointManagerDevicePath,
                MountMgrNative.GenericRead | MountMgrNative.GenericWrite,
                MountMgrNative.FileShareRead | MountMgrNative.FileShareWrite,
                nint.Zero,
                MountMgrNative.OpenExisting,
                0u,
                nint.Zero);

            if (mountMgrHandle.IsInvalid)
            {
                int openError = Marshal.GetLastPInvokeError();
                throw new IOException(
                    $"Unable to open '{MountMgrNative.MountPointManagerDevicePath}' (Win32 error {openError}).",
                    new Win32Exception(openError));
            }

            uint originalAutoMount = 1u;
            uint bytesReturned = 0;
            bool disabledAutoMount = false;

            if (!MountMgrNative.DeviceIoControl(
                    mountMgrHandle,
                    MountMgrNative.IoctlMountMgrQueryAutoMount,
                    nint.Zero,
                    0u,
                    (nint)(&originalAutoMount),
                    sizeof(uint),
                    out bytesReturned,
                    nint.Zero))
            {
                int queryAutoError = Marshal.GetLastPInvokeError();
                throw new IOException(
                    $"IOCTL_MOUNTMGR_QUERY_AUTO_MOUNT failed with Win32 error {queryAutoError}.",
                    new Win32Exception(queryAutoError));
            }

            if (originalAutoMount != 0u)
            {
                uint disabledValue = 0u;
                if (!MountMgrNative.DeviceIoControl(
                        mountMgrHandle,
                        MountMgrNative.IoctlMountMgrSetAutoMount,
                        (nint)(&disabledValue),
                        sizeof(uint),
                        nint.Zero,
                        0u,
                        out bytesReturned,
                        nint.Zero))
                {
                    int disableError = Marshal.GetLastPInvokeError();
                    throw new IOException(
                        $"IOCTL_MOUNTMGR_SET_AUTO_MOUNT(0) failed with Win32 error {disableError}.",
                        new Win32Exception(disableError));
                }

                disabledAutoMount = true;
            }

            try
            {
                fixed (byte* arrivalPtr = arrivalInput)
                {
                    if (!MountMgrNative.DeviceIoControl(
                            mountMgrHandle,
                            MountMgrNative.IoctlMountMgrVolumeArrivalNotification,
                            (nint)arrivalPtr,
                            (uint)arrivalInput.Length,
                            nint.Zero,
                            0u,
                            out bytesReturned,
                            nint.Zero))
                    {
                        int arrivalError = Marshal.GetLastPInvokeError();
                        throw new IOException(
                            $"IOCTL_MOUNTMGR_VOLUME_ARRIVAL_NOTIFICATION('{volumeName}') failed with Win32 error {arrivalError}.",
                            new Win32Exception(arrivalError));
                    }
                }
            }
            finally
            {
                if (disabledAutoMount)
                {
                    uint restoreValue = originalAutoMount;
                    _ = MountMgrNative.DeviceIoControl(
                        mountMgrHandle,
                        MountMgrNative.IoctlMountMgrSetAutoMount,
                        (nint)(&restoreValue),
                        sizeof(uint),
                        nint.Zero,
                        0u,
                        out _,
                        nint.Zero);
                }
            }

            byte[] outputBuffer = new byte[1024];
            for (int attempt = 0; attempt < 3; attempt++)
            {
                bool queried;
                int queryError = 0;

                fixed (byte* queryPtr = queryInput)
                fixed (byte* outputPtr = outputBuffer)
                {
                    queried = MountMgrNative.DeviceIoControl(
                        mountMgrHandle,
                        MountMgrNative.IoctlMountMgrQueryPoints,
                        (nint)queryPtr,
                        (uint)queryInput.Length,
                        (nint)outputPtr,
                        (uint)outputBuffer.Length,
                        out bytesReturned,
                        nint.Zero);
                    if (!queried)
                    {
                        queryError = Marshal.GetLastPInvokeError();
                    }
                }

                if (queried)
                {
                    int validLength = (int)Math.Min((uint)outputBuffer.Length, bytesReturned);
                    if (TryParseMountMgrVolumeGuidPath(outputBuffer.AsSpan(0, validLength), out string volumeGuidPath))
                    {
                        return volumeGuidPath;
                    }

                    throw new IOException(
                        $"Mount Manager did not report a volume GUID symbolic link for '{volumeName}'.");
                }

                if (queryError == MountMgrNative.ErrorMoreData && outputBuffer.Length >= sizeof(uint))
                {
                    uint requiredSize = BinaryPrimitives.ReadUInt32LittleEndian(outputBuffer.AsSpan(0, sizeof(uint)));
                    if (requiredSize > (uint)outputBuffer.Length && requiredSize <= MountMgrNative.MaxQueryPointsBufferBytes)
                    {
                        outputBuffer = new byte[requiredSize];
                        continue;
                    }
                }

                throw new IOException(
                    $"IOCTL_MOUNTMGR_QUERY_POINTS('{volumeName}') failed with Win32 error {queryError}.",
                    new Win32Exception(queryError));
            }

            throw new IOException(
                $"IOCTL_MOUNTMGR_QUERY_POINTS('{volumeName}') exceeded retry attempts.");
        }
    }

    private static bool IsDriveLetterMountPoint(string path)
    {
        return (path.Length == 2 && char.IsAsciiLetter(path[0]) && path[1] == ':')
            || (path.Length == 3 && char.IsAsciiLetter(path[0]) && path[1] == ':' && path[2] is '\\' or '/');
    }

    private static bool IsRunningElevated()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        if (identity.IsSystem)
        {
            return true;
        }

        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    private static void PrepareMountPointDirectory(string normalizedMountPoint)
    {
        if (normalizedMountPoint.Length == 2 && normalizedMountPoint[1] == ':')
        {
            return;
        }

        string? parentDir = Path.GetDirectoryName(normalizedMountPoint);
        if (!string.IsNullOrEmpty(parentDir))
        {
            Directory.CreateDirectory(parentDir);
        }

        if (Directory.Exists(normalizedMountPoint) && !Directory.EnumerateFileSystemEntries(normalizedMountPoint).Any())
        {
            Directory.Delete(normalizedMountPoint, recursive: false);
        }
    }

    private static string BuildVolumeLabel(string shareAccessName)
    {
        string trimmed = shareAccessName.Trim();
        return trimmed.Length <= 32 ? trimmed : trimmed[..32];
    }

    private static uint ComputeVolumeSerialNumber(string shareAccessName)
    {
        uint hash = 2166136261u;
        for (int i = 0; i < shareAccessName.Length; i++)
        {
            hash ^= char.ToUpperInvariant(shareAccessName[i]);
            hash *= 16777619u;
        }

        return hash == 0 ? 0x53414E44u : hash;
    }

    private static ulong AlignUp(ulong value, ulong alignment)
    {
        if (value == 0)
        {
            return 0;
        }

        ulong remainder = value % alignment;
        return remainder == 0 ? value : value + (alignment - remainder);
    }

    private static ulong MultiplyClamp(ulong left, ulong right)
    {
        if (left == 0 || right == 0)
        {
            return 0;
        }

        return left > ulong.MaxValue / right ? ulong.MaxValue : left * right;
    }

    private static bool IsActionableFileTime(ulong fileTime)
    {
        return fileTime != 0
            && fileTime != FileTimeDoNotChangeMinusOne
            && fileTime != FileTimeDoNotChangeMinusTwo;
    }

    private static bool AreSegmentsEqual(string[] left, string[] right, StringComparison comparison)
    {
        if (left.Length != right.Length)
        {
            return false;
        }

        for (int i = 0; i < left.Length; i++)
        {
            if (!string.Equals(left[i], right[i], comparison))
            {
                return false;
            }
        }

        return true;
    }

    private static int FindStartIndexAfterMarker(List<P9DirEntry> entries, string? marker)
    {
        if (string.IsNullOrEmpty(marker))
        {
            return 0;
        }

        for (int i = 0; i < entries.Count; i++)
        {
            if (string.Equals(entries[i].Name, marker, StringComparison.Ordinal))
            {
                return i + 1;
            }
        }

        for (int i = 0; i < entries.Count; i++)
        {
            if (string.Equals(entries[i].Name, marker, StringComparison.OrdinalIgnoreCase))
            {
                return i + 1;
            }
        }

        return entries.Count;
    }

    private static unsafe int CopySecurityDescriptor(
        byte[] descriptor,
        nint destinationBuffer,
        nuint* securityDescriptorSize,
        int tooSmallStatus)
    {
        if (securityDescriptorSize is null)
        {
            return WinFspNative.StatusSuccess;
        }

        nuint required = (nuint)descriptor.Length;
        if (required > *securityDescriptorSize)
        {
            *securityDescriptorSize = required;
            return tooSmallStatus;
        }

        *securityDescriptorSize = required;
        if (destinationBuffer != nint.Zero)
        {
            Marshal.Copy(descriptor, 0, destinationBuffer, descriptor.Length);
        }

        return WinFspNative.StatusSuccess;
    }

    private static int MapP9ErrnoToNtStatus(uint errorCode)
    {
        return errorCode switch
        {
            P9Errno.ENOENT => WinFspNative.StatusObjectNameNotFound,
            P9Errno.EACCES or P9Errno.EPERM => WinFspNative.StatusAccessDenied,
            P9Errno.EROFS => WinFspNative.StatusMediaWriteProtected,
            P9Errno.EEXIST => WinFspNative.StatusObjectNameCollision,
            P9Errno.EISDIR => WinFspNative.StatusFileIsADirectory,
            P9Errno.ENOTDIR => WinFspNative.StatusNotADirectory,
            P9Errno.ENOTEMPTY => WinFspNative.StatusDirectoryNotEmpty,
            P9Errno.EINVAL => WinFspNative.StatusInvalidParameter,
            P9Errno.ENAMETOOLONG => WinFspNative.StatusObjectNameInvalid,
            P9Errno.ENOSPC => StatusDiskFull,
            P9Errno.ENOMEM => StatusInsufficientResources,
            P9Errno.ENOSYS or P9Errno.EOPNOTSUPP => WinFspNative.StatusNotImplemented,
            P9Errno.EBADF => StatusInvalidHandle,
            P9Errno.EXDEV => StatusNotSameDevice,
            _ => WinFspNative.StatusIoDeviceError,
        };
    }

    private static int MapExceptionToNtStatus(Exception exception, Plan9WinFspHost? host = null)
    {
        if (host is not null
            && exception is not P9Exception
            && exception is not OperationCanceledException
            && exception is not ObjectDisposedException
            && exception is not UnauthorizedAccessException
            && exception is not ArgumentException
            && exception is not NotSupportedException)
        {
            host.LogUnexpectedTransportErrorThrottled(exception);
        }

        return exception switch
        {
            P9Exception p9 => MapP9ErrnoToNtStatus(p9.ErrorCode),
            OperationCanceledException or ObjectDisposedException => StatusCancelled,
            UnauthorizedAccessException => WinFspNative.StatusAccessDenied,
            ArgumentException => WinFspNative.StatusInvalidParameter,
            NotSupportedException => WinFspNative.StatusNotImplemented,
            _ => WinFspNative.StatusIoDeviceError,
        };
    }

    private void LogUnexpectedTransportErrorThrottled(Exception exception)
    {
        if (_logger is null || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        long now = System.Diagnostics.Stopwatch.GetTimestamp();
        long previous = Interlocked.Read(ref _lastUnexpectedErrorLogTimestamp);
        if (previous != 0 && System.Diagnostics.Stopwatch.GetElapsedTime(previous, now) < TimeSpan.FromSeconds(10))
        {
            return;
        }

        if (Interlocked.CompareExchange(ref _lastUnexpectedErrorLogTimestamp, now, previous) == previous)
        {
            Plan9WinFspHostLog.TransportOperationError(_logger, ShareAccessName, MountPoint, exception);
        }
    }

    private static unsafe Plan9WinFspHost? GetHostFromFileSystem(nint fileSystemPtr)
    {
        if (fileSystemPtr == nint.Zero)
        {
            return null;
        }

        WinFspNative.FspFileSystemHeader* header = (WinFspNative.FspFileSystemHeader*)fileSystemPtr;
        if (header->UserContext == nint.Zero)
        {
            return null;
        }

        GCHandle handle = GCHandle.FromIntPtr(header->UserContext);
        return handle.IsAllocated ? handle.Target as Plan9WinFspHost : null;
    }

    private static Plan9OpenHandle? GetOpenHandle(nint fileContext)
    {
        if (fileContext == nint.Zero)
        {
            return null;
        }

        GCHandle handle = GCHandle.FromIntPtr(fileContext);
        return handle.IsAllocated ? handle.Target as Plan9OpenHandle : null;
    }

    internal unsafe WinFspNative.FspFsctlVolumeParams BuildVolumeParams()
    {
        uint flags = VolumeFlagCasePreserved
            | VolumeFlagUnicodeOnDisk
            | VolumeFlagPostCleanupWhenModifiedOnly
            | VolumeFlagPassQueryDirectoryFileName
            | VolumeFlagUmFileContextIsUserContext2;

        if (ReadOnly)
        {
            flags |= VolumeFlagReadOnlyVolume;
        }

        // WinFsp fsctl.h requires Version == sizeof(FSP_FSCTL_VOLUME_PARAMS) (504) to activate V1 fields.
        WinFspNative.FspFsctlVolumeParams volumeParams = new()
        {
            Version = (ushort)sizeof(WinFspNative.FspFsctlVolumeParams),
            SectorSize = DefaultSectorSize,
            SectorsPerAllocationUnit = DefaultSectorsPerAllocationUnit,
            MaxComponentLength = DefaultMaxComponentLength,
            VolumeCreationTime = (ulong)DateTime.UtcNow.ToFileTimeUtc(),
            VolumeSerialNumber = ComputeVolumeSerialNumber(ShareAccessName),
            FileInfoTimeout = DefaultFileInfoTimeoutMs,
            Flags = flags,
            V1Flags = VolumeV1FlagVolumeInfoTimeoutValid
                | VolumeV1FlagDirInfoTimeoutValid
                | VolumeV1FlagSecurityTimeoutValid,
            VolumeInfoTimeout = DefaultVolumeInfoTimeoutMs,
            DirInfoTimeout = DefaultDirInfoTimeoutMs,
            SecurityTimeout = DefaultSecurityTimeoutMs,
        };

        // Report "NTFS" so Windows shell APIs and installer bootstrappers (Inno Setup, MSI, NSIS)
        // recognize the directory mount volume without failing with ERROR_UNRECOGNIZED_VOLUME (1005).
        const string FileSystemNameText = "NTFS";
        for (int i = 0; i < FileSystemNameText.Length && i < 15; i++)
        {
            volumeParams.FileSystemName[i] = FileSystemNameText[i];
        }

        return volumeParams;
    }

    private nint RegisterOpenHandle(Plan9OpenHandle openHandle)
    {
        GCHandle gcHandle = GCHandle.Alloc(openHandle, GCHandleType.Normal);
        nint ptr = GCHandle.ToIntPtr(gcHandle);
        _openHandles[ptr] = openHandle;
        return ptr;
    }

    private uint GetMaxReadChunkSize(Plan9OpenHandle handle)
    {
        uint msize = _client.NegotiatedMSize;
        uint maxByMsize = msize > ReadReplyHeaderOverhead ? msize - ReadReplyHeaderOverhead : 4096u;
        return handle.IoUnit > 0 ? Math.Min(maxByMsize, handle.IoUnit) : maxByMsize;
    }

    private uint GetMaxWriteChunkSize(Plan9OpenHandle handle)
    {
        uint msize = _client.NegotiatedMSize;
        uint maxByMsize = msize > WriteRequestHeaderOverhead ? msize - WriteRequestHeaderOverhead : 4096u;
        return handle.IoUnit > 0 ? Math.Min(maxByMsize, handle.IoUnit) : maxByMsize;
    }

    private async Task<int> ResolveNotFoundStatusAsync(string[] segments, CancellationToken cancellationToken)
    {
        if (segments.Length <= 1)
        {
            return WinFspNative.StatusObjectNameNotFound;
        }

        uint parentFid = 0;
        bool hasParent = false;
        try
        {
            P9WalkResult parentWalk = await _client.WalkAsync(
                _rootFid,
                segments.AsSpan(0, segments.Length - 1),
                cancellationToken).ConfigureAwait(false);
            parentFid = parentWalk.NewFid;
            hasParent = true;

            P9StatAttr parentAttr = await _client.GetAttrAsync(parentFid, P9GetattrMask.Mode, cancellationToken)
                .ConfigureAwait(false);

            return parentAttr.IsDirectory
                ? WinFspNative.StatusObjectNameNotFound
                : WinFspNative.StatusObjectPathNotFound;
        }
        catch (P9Exception)
        {
            return WinFspNative.StatusObjectPathNotFound;
        }
        finally
        {
            if (hasParent)
            {
                await TryClunkFidAsync(parentFid).ConfigureAwait(false);
            }
        }
    }

    private async Task<bool> PathExistsAsync(string[] segments, CancellationToken cancellationToken)
    {
        uint tempFid = 0;
        bool hasTemp = false;
        try
        {
            P9WalkResult walk = await _client.WalkAsync(_rootFid, segments, cancellationToken).ConfigureAwait(false);
            tempFid = walk.NewFid;
            hasTemp = true;
            return true;
        }
        catch (P9Exception ex) when (ex.ErrorCode == P9Errno.ENOENT)
        {
            return false;
        }
        finally
        {
            if (hasTemp)
            {
                await TryClunkFidAsync(tempFid).ConfigureAwait(false);
            }
        }
    }

    private async Task<List<P9DirEntry>> LoadDirectorySnapshotAsync(
        Plan9OpenHandle handle,
        string? marker,
        CancellationToken cancellationToken)
    {
        if (!string.IsNullOrEmpty(marker))
        {
            List<P9DirEntry>? cached = handle.GetCachedDirectoryEntries();
            if (cached is not null)
            {
                return cached;
            }
        }

        var entries = new List<P9DirEntry>();
        ulong offset = 0;

        while (true)
        {
            IReadOnlyList<P9DirEntry> page = await _client.ReadDirAsync(
                handle.Fid,
                offset,
                ReadDirRequestChunkSize,
                cancellationToken).ConfigureAwait(false);

            if (page.Count == 0)
            {
                break;
            }

            for (int i = 0; i < page.Count; i++)
            {
                entries.Add(page[i]);
            }

            ulong nextOffset = page[^1].Offset;
            if (nextOffset <= offset)
            {
                break;
            }

            offset = nextOffset;
        }

        handle.SetCachedDirectoryEntries(entries);
        return entries;
    }

    private async Task<Plan9FileInfo?> TryBuildDirectoryEntryFileInfoAsync(
        Plan9OpenHandle dirHandle,
        uint walkBaseFid,
        string[] dirSegments,
        P9DirEntry entry,
        CancellationToken cancellationToken)
    {
        if (string.Equals(entry.Name, ".", StringComparison.Ordinal))
        {
            P9StatAttr selfAttr = await _client.GetAttrAsync(dirHandle.Fid, P9GetattrMask.All, cancellationToken)
                .ConfigureAwait(false);
            return PopulateFileInfo(selfAttr, ReadOnly);
        }

        uint entryFid = 0;
        bool hasEntryFid = false;
        try
        {
            P9WalkResult walk;
            if (string.Equals(entry.Name, "..", StringComparison.Ordinal))
            {
                ReadOnlySpan<string> parentSegments = dirSegments.Length <= 1
                    ? ReadOnlySpan<string>.Empty
                    : dirSegments.AsSpan(0, dirSegments.Length - 1);
                walk = await _client.WalkAsync(_rootFid, parentSegments, cancellationToken)
                    .ConfigureAwait(false);
            }
            else
            {
                walk = await _client.WalkAsync(walkBaseFid, [entry.Name], cancellationToken)
                    .ConfigureAwait(false);
            }

            entryFid = walk.NewFid;
            hasEntryFid = true;

            P9StatAttr attr = await _client.GetAttrAsync(entryFid, P9GetattrMask.All, cancellationToken)
                .ConfigureAwait(false);

            return PopulateFileInfo(attr, ReadOnly);
        }
        catch (P9Exception ex) when (ex.ErrorCode == P9Errno.ENOENT)
        {
            return null;
        }
        finally
        {
            if (hasEntryFid)
            {
                await TryClunkFidAsync(entryFid).ConfigureAwait(false);
            }
        }
    }

    private async Task TryClunkFidAsync(uint fid)
    {
        try
        {
            using var clunkCts = new CancellationTokenSource(s_clunkTimeout);
            await _client.ClunkAsync(fid, clunkCts.Token).ConfigureAwait(false);
        }
        catch (P9Exception)
        {
            // Fid already released by server.
        }
        catch (OperationCanceledException)
        {
            // Bounded clunk timeout prevents shutdown hangs if host Plan 9 HvSocket dropped.
        }
        catch (IOException)
        {
            // Transport closed during cleanup.
        }
        catch (ObjectDisposedException)
        {
            // Client already disposed during shutdown.
        }
    }

    // Synchronous bridge required exclusively at the WinFsp C ABI callback boundary.
    // WinFsp invokes these callbacks on its own native dispatcher threads (no SynchronizationContext),
    // and all awaited operations inside Plan9Client use ConfigureAwait(false).
    private T RunCallbackSync<T>(Func<CancellationToken, Task<T>> operation)
    {
        return operation(_shutdownCts.Token).GetAwaiter().GetResult();
    }

    private void RunCallbackSync(Func<CancellationToken, Task> operation)
    {
        operation(_shutdownCts.Token).GetAwaiter().GetResult();
    }

    private async Task<(int Status, uint BytesTransferred)> ReadDirectoryIntoNativeBufferAsync(
        Plan9OpenHandle handle,
        string? marker,
        nint buffer,
        uint length,
        CancellationToken cancellationToken)
    {
        List<P9DirEntry> rawEntries = await LoadDirectorySnapshotAsync(handle, marker, cancellationToken)
            .ConfigureAwait(false);

        int startIndex = FindStartIndexAfterMarker(rawEntries, marker);
        string[] dirSegments = handle.GetSegmentsSnapshot();
        uint transferred = 0;
        uint walkBaseFid = _rootFid;
        bool ownsWalkBaseFid = false;

        try
        {
            if (dirSegments.Length > 0 && startIndex < rawEntries.Count)
            {
                P9WalkResult parentWalk = await _client.WalkAsync(_rootFid, dirSegments, cancellationToken)
                    .ConfigureAwait(false);
                walkBaseFid = parentWalk.NewFid;
                ownsWalkBaseFid = true;
            }

            for (int i = startIndex; i < rawEntries.Count; i++)
            {
                P9DirEntry entry = rawEntries[i];
                if (dirSegments.Length == 0
                    && (string.Equals(entry.Name, ".", StringComparison.Ordinal)
                        || string.Equals(entry.Name, "..", StringComparison.Ordinal)))
                {
                    continue;
                }

                Plan9FileInfo? info = await TryBuildDirectoryEntryFileInfoAsync(
                    handle,
                    walkBaseFid,
                    dirSegments,
                    entry,
                    cancellationToken).ConfigureAwait(false);

                if (info is not Plan9FileInfo resolvedInfo)
                {
                    continue;
                }

                bool added = AddDirectoryEntryToWinFspBuffer(
                    entry.Name,
                    resolvedInfo.ToNative(),
                    buffer,
                    length,
                    ref transferred);
                if (!added)
                {
                    return (WinFspNative.StatusSuccess, transferred);
                }
            }

            _ = WinFspNative.FspFileSystemAddDirInfo(nint.Zero, buffer, length, ref transferred);
            return (WinFspNative.StatusSuccess, transferred);
        }
        finally
        {
            if (ownsWalkBaseFid)
            {
                await TryClunkFidAsync(walkBaseFid).ConfigureAwait(false);
            }
        }
    }

    private static unsafe bool AddDirectoryEntryToWinFspBuffer(
        string entryName,
        WinFspNative.FspFsctlFileInfo fileInfo,
        nint buffer,
        uint length,
        ref uint bytesTransferred)
    {
        int headerSize = sizeof(WinFspNative.FspFsctlDirInfoHeader);
        int nameBytes = entryName.Length * sizeof(char);
        int totalSize = headerSize + nameBytes;
        if (totalSize > ushort.MaxValue)
        {
            return true;
        }

        if (totalSize <= 1024)
        {
            ulong* alignedStack = stackalloc ulong[128];
            byte* rawPtr = (byte*)alignedStack;
            new Span<byte>(rawPtr, headerSize).Clear();

            WinFspNative.FspFsctlDirInfoHeader* dirInfo = (WinFspNative.FspFsctlDirInfoHeader*)rawPtr;
            dirInfo->Size = (ushort)totalSize;
            dirInfo->FileInfo = fileInfo;

            char* nameDst = (char*)(rawPtr + headerSize);
            entryName.AsSpan().CopyTo(new Span<char>(nameDst, entryName.Length));

            return WinFspNative.FspFileSystemAddDirInfo((nint)rawPtr, buffer, length, ref bytesTransferred);
        }

        byte* heapPtr = (byte*)NativeMemory.AllocZeroed((nuint)totalSize);
        try
        {
            WinFspNative.FspFsctlDirInfoHeader* dirInfo = (WinFspNative.FspFsctlDirInfoHeader*)heapPtr;
            dirInfo->Size = (ushort)totalSize;
            dirInfo->FileInfo = fileInfo;

            char* nameDst = (char*)(heapPtr + headerSize);
            entryName.AsSpan().CopyTo(new Span<char>(nameDst, entryName.Length));

            return WinFspNative.FspFileSystemAddDirInfo((nint)heapPtr, buffer, length, ref bytesTransferred);
        }
        finally
        {
            NativeMemory.Free(heapPtr);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int GetVolumeInfoCallback(nint fileSystem, WinFspNative.FspFsctlVolumeInfo* volumeInfo)
    {
        if (volumeInfo is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        if (host is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        try
        {
            Plan9VolumeInfo info = host.RunCallbackSync(host.GetVolumeInfoAsync);
            volumeInfo->TotalSize = info.TotalSize;
            volumeInfo->FreeSize = info.FreeSize;

            int labelChars = Math.Min(info.VolumeLabel.Length, 32);
            volumeInfo->VolumeLabelLength = (ushort)(labelChars * sizeof(char));
            for (int i = 0; i < labelChars; i++)
            {
                volumeInfo->VolumeLabel[i] = info.VolumeLabel[i];
            }

            return WinFspNative.StatusSuccess;
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int GetSecurityByNameCallback(
        nint fileSystem,
        char* fileNamePtr,
        uint* fileAttributes,
        nint securityDescriptor,
        nuint* securityDescriptorSize)
    {
        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        if (host is null || fileNamePtr is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        try
        {
            string fileName = new(fileNamePtr);
            Plan9SecurityByNameResult result = host.RunCallbackSync(
                ct => host.GetSecurityByNameAsync(fileName, ct));

            if (result.Status != WinFspNative.StatusSuccess)
            {
                return result.Status;
            }

            if (fileAttributes is not null)
            {
                *fileAttributes = result.FileAttributes;
            }

            return CopySecurityDescriptor(
                result.SecurityDescriptor,
                securityDescriptor,
                securityDescriptorSize,
                StatusBufferOverflow);
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int CreateCallback(
        nint fileSystem,
        char* fileNamePtr,
        uint createOptions,
        uint grantedAccess,
        uint fileAttributes,
        nint securityDescriptor,
        ulong allocationSize,
        nint* fileContext,
        WinFspNative.FspFsctlFileInfo* fileInfo)
    {
        _ = grantedAccess;
        _ = securityDescriptor;
        _ = allocationSize;

        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        if (host is null || fileNamePtr is null || fileContext is null || fileInfo is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        *fileContext = nint.Zero;

        try
        {
            string fileName = new(fileNamePtr);
            Plan9OpenResult result = host.RunCallbackSync(
                ct => host.CreateHandleAsync(fileName, createOptions, fileAttributes, ct));

            if (result.Status != WinFspNative.StatusSuccess || result.Handle is null)
            {
                return result.Status;
            }

            *fileContext = host.RegisterOpenHandle(result.Handle);
            *fileInfo = result.FileInfo.ToNative();
            return WinFspNative.StatusSuccess;
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int OpenCallback(
        nint fileSystem,
        char* fileNamePtr,
        uint createOptions,
        uint grantedAccess,
        nint* fileContext,
        WinFspNative.FspFsctlFileInfo* fileInfo)
    {
        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        if (host is null || fileNamePtr is null || fileContext is null || fileInfo is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        *fileContext = nint.Zero;

        try
        {
            string fileName = new(fileNamePtr);
            Plan9OpenResult result = host.RunCallbackSync(
                ct => host.OpenHandleAsync(fileName, createOptions, grantedAccess, ct));

            if (result.Status != WinFspNative.StatusSuccess || result.Handle is null)
            {
                return result.Status;
            }

            *fileContext = host.RegisterOpenHandle(result.Handle);
            *fileInfo = result.FileInfo.ToNative();
            return WinFspNative.StatusSuccess;
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int OverwriteCallback(
        nint fileSystem,
        nint fileContext,
        uint fileAttributes,
        byte replaceFileAttributes,
        ulong allocationSize,
        WinFspNative.FspFsctlFileInfo* fileInfo)
    {
        _ = allocationSize;

        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        Plan9OpenHandle? handle = GetOpenHandle(fileContext);
        if (host is null || handle is null || fileInfo is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        try
        {
            Plan9FileInfoResult result = host.RunCallbackSync(
                ct => host.OverwriteHandleAsync(handle, fileAttributes, replaceFileAttributes != 0, ct));

            if (result.Status == WinFspNative.StatusSuccess)
            {
                *fileInfo = result.FileInfo.ToNative();
            }

            return result.Status;
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void CleanupCallback(nint fileSystem, nint fileContext, char* fileNamePtr, uint flags)
    {
        if ((flags & WinFspNative.FspCleanupDelete) == 0)
        {
            return;
        }

        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        Plan9OpenHandle? handle = GetOpenHandle(fileContext);
        if (host is null || handle is null || host.ReadOnly || handle.Deleted)
        {
            return;
        }

        try
        {
            string[] segments;
            if (fileNamePtr is not null && TryParsePathSegments(new string(fileNamePtr), out string[] parsed) && parsed.Length > 0)
            {
                segments = parsed;
            }
            else
            {
                segments = handle.GetSegmentsSnapshot();
            }

            if (segments.Length == 0)
            {
                return;
            }

            int status = host.RunCallbackSync(ct => host.DeletePathAsync(segments, handle.IsDirectory, ct));
            if (status == WinFspNative.StatusSuccess)
            {
                handle.Deleted = true;
            }
            else
            {
                handle.PendingDeleteOnClose = true;
            }
        }
        catch (Exception)
        {
            handle.PendingDeleteOnClose = true;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void CloseCallback(nint fileSystem, nint fileContext)
    {
        if (fileContext == nint.Zero)
        {
            return;
        }

        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        if (host is not null && host._openHandles.TryRemove(fileContext, out Plan9OpenHandle? handle))
        {
            try
            {
                host.RunCallbackSync(_ => host.CloseHandleAsync(handle));
            }
            catch (Exception)
            {
                // Unmanaged callback must never throw across native boundary.
            }
            finally
            {
                GCHandle gcHandle = GCHandle.FromIntPtr(fileContext);
                if (gcHandle.IsAllocated)
                {
                    gcHandle.Free();
                }
            }
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int ReadCallback(
        nint fileSystem,
        nint fileContext,
        nint buffer,
        ulong offset,
        uint length,
        uint* bytesTransferred)
    {
        if (bytesTransferred is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        *bytesTransferred = 0;

        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        Plan9OpenHandle? handle = GetOpenHandle(fileContext);
        if (host is null || handle is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        if (length == 0)
        {
            return WinFspNative.StatusSuccess;
        }

        if (buffer == nint.Zero)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        int requestedLength = checked((int)length);
        byte[] rented = ArrayPool<byte>.Shared.Rent(requestedLength);
        try
        {
            Plan9ReadResult result = host.RunCallbackSync(
                ct => host.ReadHandleAsync(handle, rented.AsMemory(0, requestedLength), offset, ct));

            if (result.Status == WinFspNative.StatusSuccess && result.BytesRead > 0)
            {
                Marshal.Copy(rented, 0, buffer, checked((int)result.BytesRead));
                *bytesTransferred = result.BytesRead;
            }

            return result.Status;
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int WriteCallback(
        nint fileSystem,
        nint fileContext,
        nint buffer,
        ulong offset,
        uint length,
        byte writeToEndOfFile,
        byte constrainedIo,
        uint* bytesTransferred,
        WinFspNative.FspFsctlFileInfo* fileInfo)
    {
        if (bytesTransferred is null || fileInfo is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        *bytesTransferred = 0;

        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        Plan9OpenHandle? handle = GetOpenHandle(fileContext);
        if (host is null || handle is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        if (host.ReadOnly)
        {
            return WinFspNative.StatusMediaWriteProtected;
        }

        int writeLength = checked((int)length);
        byte[] rented = writeLength > 0 ? ArrayPool<byte>.Shared.Rent(writeLength) : [];
        try
        {
            if (writeLength > 0)
            {
                if (buffer == nint.Zero)
                {
                    return WinFspNative.StatusInvalidParameter;
                }

                Marshal.Copy(buffer, rented, 0, writeLength);
            }

            Plan9WriteResult result = host.RunCallbackSync(
                ct => host.WriteHandleAsync(
                    handle,
                    rented.AsMemory(0, writeLength),
                    offset,
                    writeToEndOfFile != 0,
                    constrainedIo != 0,
                    ct));

            if (result.Status == WinFspNative.StatusSuccess)
            {
                *bytesTransferred = result.BytesWritten;
                *fileInfo = result.FileInfo.ToNative();
            }

            return result.Status;
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
        finally
        {
            if (rented.Length > 0)
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int FlushCallback(nint fileSystem, nint fileContext, WinFspNative.FspFsctlFileInfo* fileInfo)
    {
        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        if (host is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        if (fileContext == nint.Zero)
        {
            try
            {
                host.RunCallbackSync(host.FlushAllOpenFilesAsync);
                return WinFspNative.StatusSuccess;
            }
            catch (Exception ex)
            {
                return MapExceptionToNtStatus(ex, host);
            }
        }

        Plan9OpenHandle? handle = GetOpenHandle(fileContext);
        if (handle is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        try
        {
            Plan9FileInfoResult result = host.RunCallbackSync(
                ct => host.FlushHandleAsync(handle, ct));

            if (result.Status == WinFspNative.StatusSuccess && fileInfo is not null)
            {
                *fileInfo = result.FileInfo.ToNative();
            }

            return result.Status;
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int GetFileInfoCallback(nint fileSystem, nint fileContext, WinFspNative.FspFsctlFileInfo* fileInfo)
    {
        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        Plan9OpenHandle? handle = GetOpenHandle(fileContext);
        if (host is null || handle is null || fileInfo is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        try
        {
            Plan9FileInfoResult result = host.RunCallbackSync(
                ct => host.GetFileInfoAsync(handle, ct));

            if (result.Status == WinFspNative.StatusSuccess)
            {
                *fileInfo = result.FileInfo.ToNative();
            }

            return result.Status;
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int SetBasicInfoCallback(
        nint fileSystem,
        nint fileContext,
        uint fileAttributes,
        ulong creationTime,
        ulong lastAccessTime,
        ulong lastWriteTime,
        ulong changeTime,
        WinFspNative.FspFsctlFileInfo* fileInfo)
    {
        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        Plan9OpenHandle? handle = GetOpenHandle(fileContext);
        if (host is null || handle is null || fileInfo is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        try
        {
            Plan9FileInfoResult result = host.RunCallbackSync(
                ct => host.SetBasicInfoAsync(
                    handle,
                    fileAttributes,
                    creationTime,
                    lastAccessTime,
                    lastWriteTime,
                    changeTime,
                    ct));

            if (result.Status == WinFspNative.StatusSuccess)
            {
                *fileInfo = result.FileInfo.ToNative();
            }

            return result.Status;
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int SetFileSizeCallback(
        nint fileSystem,
        nint fileContext,
        ulong newSize,
        byte setAllocationSize,
        WinFspNative.FspFsctlFileInfo* fileInfo)
    {
        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        Plan9OpenHandle? handle = GetOpenHandle(fileContext);
        if (host is null || handle is null || fileInfo is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        try
        {
            Plan9FileInfoResult result = host.RunCallbackSync(
                ct => host.SetFileSizeAsync(handle, newSize, setAllocationSize != 0, ct));

            if (result.Status == WinFspNative.StatusSuccess)
            {
                *fileInfo = result.FileInfo.ToNative();
            }

            return result.Status;
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int CanDeleteCallback(nint fileSystem, nint fileContext, char* fileNamePtr)
    {
        _ = fileNamePtr;

        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        Plan9OpenHandle? handle = GetOpenHandle(fileContext);
        if (host is null || handle is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        try
        {
            return host.RunCallbackSync(ct => host.CanDeleteHandleAsync(handle, ct));
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int RenameCallback(
        nint fileSystem,
        nint fileContext,
        char* fileNamePtr,
        char* newFileNamePtr,
        byte replaceIfExists)
    {
        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        if (host is null || fileNamePtr is null || newFileNamePtr is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        try
        {
            Plan9OpenHandle? handle = GetOpenHandle(fileContext);
            string oldPath = new(fileNamePtr);
            string newPath = new(newFileNamePtr);

            return host.RunCallbackSync(
                ct => host.RenamePathAsync(handle, oldPath, newPath, replaceIfExists != 0, ct));
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int GetSecurityCallback(
        nint fileSystem,
        nint fileContext,
        nint securityDescriptor,
        nuint* securityDescriptorSize)
    {
        _ = fileContext;

        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        if (host is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        try
        {
            byte[] descriptor = GetSecurityDescriptorBytes(host.ReadOnly);
            return CopySecurityDescriptor(
                descriptor,
                securityDescriptor,
                securityDescriptorSize,
                StatusBufferOverflow);
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static int SetSecurityCallback(
        nint fileSystem,
        nint fileContext,
        uint securityInformation,
        nint modificationDescriptor)
    {
        _ = fileContext;
        _ = securityInformation;
        _ = modificationDescriptor;

        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        if (host is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        return host.ReadOnly ? WinFspNative.StatusMediaWriteProtected : WinFspNative.StatusSuccess;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int ReadDirectoryCallback(
        nint fileSystem,
        nint fileContext,
        char* patternPtr,
        char* markerPtr,
        nint buffer,
        uint length,
        uint* bytesTransferred)
    {
        _ = patternPtr;

        if (bytesTransferred is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        *bytesTransferred = 0;

        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        Plan9OpenHandle? handle = GetOpenHandle(fileContext);
        if (host is null || handle is null || buffer == nint.Zero)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        if (!handle.IsDirectory)
        {
            return WinFspNative.StatusNotADirectory;
        }

        try
        {
            string? marker = markerPtr is not null ? new string(markerPtr) : null;
            (int status, uint transferred) = host.RunCallbackSync(
                ct => host.ReadDirectoryIntoNativeBufferAsync(handle, marker, buffer, length, ct));
            *bytesTransferred = transferred;
            return status;
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int GetDirInfoByNameCallback(
        nint fileSystem,
        nint fileContext,
        char* fileNamePtr,
        WinFspNative.FspFsctlDirInfoHeader* dirInfo)
    {
        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        Plan9OpenHandle? handle = GetOpenHandle(fileContext);
        if (host is null || handle is null || fileNamePtr is null || dirInfo is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        if (!handle.IsDirectory)
        {
            return WinFspNative.StatusNotADirectory;
        }

        try
        {
            string fileName = new(fileNamePtr);
            Plan9DirInfoByNameResult result = host.RunCallbackSync(
                ct => host.GetDirInfoByNameAsync(handle, fileName, ct));

            if (result.Status != WinFspNative.StatusSuccess || string.IsNullOrEmpty(result.Name))
            {
                return result.Status;
            }

            int headerSize = sizeof(WinFspNative.FspFsctlDirInfoHeader);
            int nameBytes = result.Name.Length * sizeof(char);
            int totalSize = headerSize + nameBytes;
            if (result.Name.Length > DefaultMaxComponentLength || totalSize > ushort.MaxValue)
            {
                return WinFspNative.StatusObjectNameInvalid;
            }

            *dirInfo = default;
            dirInfo->Size = (ushort)totalSize;
            dirInfo->FileInfo = result.FileInfo.ToNative();

            char* nameDst = (char*)((byte*)dirInfo + headerSize);
            result.Name.AsSpan().CopyTo(new Span<char>(nameDst, result.Name.Length));
            return WinFspNative.StatusSuccess;
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }
}

public sealed class Plan9MountManager : IAsyncDisposable
{
    private readonly Func<uint, CancellationToken, Task<Stream>> _transportFactory;
    private readonly bool _startWinFspDispatcher;
    private readonly ILoggerFactory? _loggerFactory;
    private readonly SemaphoreSlim _mountLock = new(1, 1);
    private readonly Dictionary<string, Plan9MountEntry> _mountsByShareName = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, Plan9MountEntry> _mountsByMountPoint = new(StringComparer.OrdinalIgnoreCase);

    private int _activeMountCount;
    private int _disposed;

    public Plan9MountManager(
        Func<uint, CancellationToken, Task<Stream>>? transportFactory = null,
        bool startWinFspDispatcher = true,
        ILoggerFactory? loggerFactory = null)
    {
        _transportFactory = transportFactory ?? ConnectDefaultHvSocketAsync;
        _startWinFspDispatcher = startWinFspDispatcher;
        _loggerFactory = loggerFactory;
    }

    public int ActiveMountCount => Volatile.Read(ref _activeMountCount);

    public async Task<Plan9MountEntry> MountAsync(
        string shareAccessName,
        string mountPoint,
        bool readOnly,
        uint plan9Port = SandvisorConstants.Plan9Port,
        ReadOnlyMemory<byte>? virtualPlan9SessionKey = null,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(shareAccessName);
        ArgumentException.ThrowIfNullOrWhiteSpace(mountPoint);

        string normalizedMountPoint = Plan9WinFspHost.NormalizeMountPoint(mountPoint);
        uint resolvedPort = plan9Port == 0 ? SandvisorConstants.Plan9Port : plan9Port;

        await _mountLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            if (_mountsByMountPoint.TryGetValue(normalizedMountPoint, out Plan9MountEntry? occupyingMount)
                && !string.Equals(occupyingMount.ShareAccessName, shareAccessName, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    $"Mount point '{normalizedMountPoint}' is already occupied by share '{occupyingMount.ShareAccessName}'.");
            }

            if (_mountsByShareName.TryGetValue(shareAccessName, out Plan9MountEntry? existingMount))
            {
                await UnmountLockedAsync(existingMount).ConfigureAwait(false);
            }

            Stream transport = await _transportFactory(resolvedPort, cancellationToken).ConfigureAwait(false);
            Plan9WinFspHost? host = null;
            try
            {
                if (virtualPlan9SessionKey is { IsEmpty: false } sessionKey)
                {
                    await HvSocketChannelAuth.AuthenticateClientAsync(
                        transport,
                        sessionKey,
                        HvSocketAuthChannel.VirtualPlan9,
                        cancellationToken: cancellationToken).ConfigureAwait(false);
                }

                host = await Plan9WinFspHost.ConnectAsync(
                    transport,
                    shareAccessName,
                    normalizedMountPoint,
                    readOnly,
                    leaveStreamOpen: false,
                    logger: _loggerFactory?.CreateLogger<Plan9WinFspHost>(),
                    cancellationToken: cancellationToken).ConfigureAwait(false);

                if (_startWinFspDispatcher)
                {
                    host.StartMount();
                }

                var entry = new Plan9MountEntry(
                    shareAccessName,
                    normalizedMountPoint,
                    readOnly,
                    resolvedPort,
                    host);

                _mountsByShareName[shareAccessName] = entry;
                _mountsByMountPoint[normalizedMountPoint] = entry;
                Volatile.Write(ref _activeMountCount, _mountsByShareName.Count);
                return entry;
            }
            catch
            {
                if (host is not null)
                {
                    await host.DisposeAsync().ConfigureAwait(false);
                }
                else
                {
                    await transport.DisposeAsync().ConfigureAwait(false);
                }

                throw;
            }
        }
        finally
        {
            _mountLock.Release();
        }
    }

    public async Task<bool> UnmountAsync(string shareNameOrMountPoint, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(shareNameOrMountPoint);

        await _mountLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!_mountsByShareName.TryGetValue(shareNameOrMountPoint, out Plan9MountEntry? entry))
            {
                string normalized = Plan9WinFspHost.NormalizeMountPoint(shareNameOrMountPoint);
                if (!_mountsByMountPoint.TryGetValue(normalized, out entry))
                {
                    return false;
                }
            }

            await UnmountLockedAsync(entry).ConfigureAwait(false);
            return true;
        }
        finally
        {
            _mountLock.Release();
        }
    }

    public string BuildDiagnosticSummary()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return "Disposed";
        }

        if (!_mountLock.Wait(250))
        {
            return string.Create(
                System.Globalization.CultureInfo.InvariantCulture,
                $"ActiveMounts={ActiveMountCount} (lock busy)");
        }

        try
        {
            if (_mountsByShareName.Count == 0)
            {
                return "ActiveMounts=0";
            }

            var sb = new StringBuilder(256);
            sb.Append(System.Globalization.CultureInfo.InvariantCulture, $"ActiveMounts={_mountsByShareName.Count}");
            foreach (Plan9MountEntry entry in _mountsByShareName.Values)
            {
                sb.AppendLine();
                sb.Append(System.Globalization.CultureInfo.InvariantCulture, $"  - share='{entry.ShareAccessName}' mount='{entry.MountPoint}' readOnly={entry.ReadOnly} port={entry.Plan9Port} openHandles={entry.Host.OpenHandleCount}");
            }

            return sb.ToString();
        }
        finally
        {
            _mountLock.Release();
        }
    }

    public async Task<IReadOnlyList<Plan9MountEntry>> GetActiveMountsAsync(
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        await _mountLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return [.. _mountsByShareName.Values];
        }
        finally
        {
            _mountLock.Release();
        }
    }

    public async Task FlushAllAsync(CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        IReadOnlyList<Plan9MountEntry> snapshot = await GetActiveMountsAsync(cancellationToken).ConfigureAwait(false);
        for (int i = 0; i < snapshot.Count; i++)
        {
            await snapshot[i].Host.FlushAllOpenFilesAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task UnmountAllAsync(CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        await _mountLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            Plan9MountEntry[] snapshot = [.. _mountsByShareName.Values];
            for (int i = 0; i < snapshot.Length; i++)
            {
                await UnmountLockedAsync(snapshot[i]).ConfigureAwait(false);
            }
        }
        finally
        {
            _mountLock.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _mountLock.WaitAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            Plan9MountEntry[] snapshot = [.. _mountsByShareName.Values];
            for (int i = 0; i < snapshot.Length; i++)
            {
                await UnmountLockedAsync(snapshot[i]).ConfigureAwait(false);
            }
        }
        finally
        {
            _mountLock.Release();
            _mountLock.Dispose();
        }
    }

    private static async Task<Stream> ConnectDefaultHvSocketAsync(uint plan9Port, CancellationToken cancellationToken)
    {
        Guid serviceId = SandvisorConstants.PortToHvSocketServiceId(plan9Port);
        return await HvSocketClient.ConnectAsync(HvSocket.HvGuidParent, serviceId, cancellationToken)
            .ConfigureAwait(false);
    }

    private async Task UnmountLockedAsync(Plan9MountEntry entry)
    {
        _mountsByShareName.Remove(entry.ShareAccessName);
        _mountsByMountPoint.Remove(entry.MountPoint);
        Volatile.Write(ref _activeMountCount, _mountsByShareName.Count);
        await entry.Host.DisposeAsync().ConfigureAwait(false);
    }
}

internal static partial class Plan9WinFspHostLog
{
    [LoggerMessage(
        EventId = 1001,
        Level = LogLevel.Information,
        Message = "Mounted Plan 9 share '{ShareAccessName}' at '{MountPoint}' (ReadOnly={ReadOnly}).")]
    internal static partial void ShareMounted(ILogger logger, string shareAccessName, string mountPoint, bool readOnly);

    [LoggerMessage(
        EventId = 1002,
        Level = LogLevel.Information,
        Message = "Unmounted Plan 9 share '{ShareAccessName}' from '{MountPoint}'.")]
    internal static partial void ShareUnmounted(ILogger logger, string shareAccessName, string mountPoint);

    [LoggerMessage(
        EventId = 1003,
        Level = LogLevel.Warning,
        Message = "Unexpected Plan 9 / WinFsp transport error on share '{ShareAccessName}' ('{MountPoint}').")]
    internal static partial void TransportOperationError(
        ILogger logger,
        string shareAccessName,
        string mountPoint,
        Exception exception);
}

internal static partial class Plan9SecurityNative
{
    [LibraryImport(
        "advapi32.dll",
        EntryPoint = "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string stringSecurityDescriptor,
        uint stringSecurityDescriptorRevision,
        out nint securityDescriptor,
        out uint securityDescriptorSize);

    [LibraryImport("kernel32.dll", EntryPoint = "LocalFree", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint LocalFree(nint memoryHandle);
}

internal static partial class MountMgrNative
{
    public const string MountPointManagerDevicePath = @"\\.\MountPointManager";
    public const uint GenericRead = 0x80000000u;
    public const uint GenericWrite = 0x40000000u;
    public const uint FileShareRead = 0x00000001u;
    public const uint FileShareWrite = 0x00000002u;
    public const uint OpenExisting = 3u;
    public const int ErrorMoreData = 234;
    public const int MountMgrMountPointSize = 24;
    public const uint MaxQueryPointsBufferBytes = 1024u * 1024u;

    public const uint IoctlMountMgrQueryPoints = 0x006D0008u;
    public const uint IoctlMountMgrVolumeArrivalNotification = 0x006D402Cu;
    public const uint IoctlMountMgrQueryAutoMount = 0x006D003Cu;
    public const uint IoctlMountMgrSetAutoMount = 0x006DC040u;

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial SafeKernelHandle CreateFileW(
        string fileName,
        uint desiredAccess,
        uint shareMode,
        nint securityAttributes,
        uint creationDisposition,
        uint flagsAndAttributes,
        nint templateFile);

    [LibraryImport("kernel32.dll", EntryPoint = "DeviceIoControl", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool DeviceIoControl(
        SafeKernelHandle deviceHandle,
        uint ioControlCode,
        nint inBuffer,
        uint inBufferSize,
        nint outBuffer,
        uint outBufferSize,
        out uint bytesReturned,
        nint overlapped);

    [LibraryImport("kernel32.dll", EntryPoint = "SetVolumeMountPointW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool SetVolumeMountPointW(
        string volumeMountPoint,
        string volumeName);

    [LibraryImport("kernel32.dll", EntryPoint = "DeleteVolumeMountPointW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool DeleteVolumeMountPointW(
        string volumeMountPoint);
}
