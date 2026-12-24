using System.Buffers;
using System.Buffers.Binary;
using System.Text;

namespace Sandvisor.Core.Protocols;

public enum P9MessageType : byte
{
    Rlerror = 7,
    Tstatfs = 8,
    Rstatfs = 9,
    Tlopen = 12,
    Rlopen = 13,
    Tlcreate = 14,
    Rlcreate = 15,
    Tgetattr = 24,
    Rgetattr = 25,
    Tsetattr = 26,
    Rsetattr = 27,
    Treaddir = 40,
    Rreaddir = 41,
    Tfsync = 50,
    Rfsync = 51,
    Tmkdir = 72,
    Rmkdir = 73,
    Trenameat = 74,
    Rrenameat = 75,
    Tunlinkat = 76,
    Runlinkat = 77,
    Tversion = 100,
    Rversion = 101,
    Tattach = 104,
    Rattach = 105,
    Tflush = 108,
    Rflush = 109,
    Twalk = 110,
    Rwalk = 111,
    Tread = 116,
    Rread = 117,
    Twrite = 118,
    Rwrite = 119,
    Tclunk = 120,
    Rclunk = 121,
}

public static class P9QidType
{
    public const byte File = 0x00;
    public const byte Symlink = 0x02;
    public const byte Tmp = 0x04;
    public const byte Auth = 0x08;
    public const byte Mount = 0x10;
    public const byte Excl = 0x20;
    public const byte Append = 0x40;
    public const byte Dir = 0x80;
}

public static class P9DirEntryType
{
    public const byte Unknown = 0;
    public const byte Fifo = 1;
    public const byte Chr = 2;
    public const byte Dir = 4;
    public const byte Blk = 6;
    public const byte Reg = 8;
    public const byte Lnk = 10;
    public const byte Sock = 12;
}

public static class P9FileMode
{
    public const uint TypeMask = 0xF000u;
    public const uint Directory = 0x4000u;
    public const uint RegularFile = 0x8000u;
    public const uint SymbolicLink = 0xA000u;
    public const uint DefaultDirectoryPermissions = 0x01EDu;
    public const uint ReadOnlyDirectoryPermissions = 0x016Du;
    public const uint DefaultFilePermissions = 0x01A4u;
    public const uint ReadOnlyFilePermissions = 0x0124u;
}

public static class P9OpenFlags
{
    public const uint O_RDONLY = 0x00000000u;
    public const uint O_WRONLY = 0x00000001u;
    public const uint O_RDWR = 0x00000002u;
    public const uint O_ACCMODE = 0x00000003u;
    public const uint O_CREAT = 0x00000040u;
    public const uint O_EXCL = 0x00000080u;
    public const uint O_TRUNC = 0x00000200u;
    public const uint O_APPEND = 0x00000400u;
    public const uint O_DIRECTORY = 0x00010000u;
}

public static class P9UnlinkFlags
{
    public const uint AT_REMOVEDIR = 0x00000200u;
}

public static class P9GetattrMask
{
    public const ulong Mode = 0x00000001ul;
    public const ulong Nlink = 0x00000002ul;
    public const ulong Uid = 0x00000004ul;
    public const ulong Gid = 0x00000008ul;
    public const ulong Rdev = 0x00000010ul;
    public const ulong Atime = 0x00000020ul;
    public const ulong Mtime = 0x00000040ul;
    public const ulong Ctime = 0x00000080ul;
    public const ulong Ino = 0x00000100ul;
    public const ulong Size = 0x00000200ul;
    public const ulong Blocks = 0x00000400ul;
    public const ulong Btime = 0x00000800ul;
    public const ulong Gen = 0x00001000ul;
    public const ulong DataVersion = 0x00002000ul;
    public const ulong Basic = 0x000007FFul;
    public const ulong All = 0x00003FFFul;
}

public static class P9SetattrMask
{
    public const uint Mode = 0x00000001u;
    public const uint Uid = 0x00000002u;
    public const uint Gid = 0x00000004u;
    public const uint Size = 0x00000008u;
    public const uint Atime = 0x00000010u;
    public const uint Mtime = 0x00000020u;
    public const uint Ctime = 0x00000040u;
    public const uint AtimeSet = 0x00000080u;
    public const uint MtimeSet = 0x00000100u;
}

public static class P9Errno
{
    public const uint EPERM = 1;
    public const uint ENOENT = 2;
    public const uint EIO = 5;
    public const uint EBADF = 9;
    public const uint ENOMEM = 12;
    public const uint EACCES = 13;
    public const uint EEXIST = 17;
    public const uint EXDEV = 18;
    public const uint ENOTDIR = 20;
    public const uint EISDIR = 21;
    public const uint EINVAL = 22;
    public const uint ENOSPC = 28;
    public const uint EROFS = 30;
    public const uint ENAMETOOLONG = 36;
    public const uint ENOSYS = 38;
    public const uint ENOTEMPTY = 39;
    public const uint EOPNOTSUPP = 95;

    private const int Win32ErrorFileNotFound = 2;
    private const int Win32ErrorPathNotFound = 3;
    private const int Win32ErrorAccessDenied = 5;
    private const int Win32ErrorWriteProtect = 19;
    private const int Win32ErrorFileExists = 80;
    private const int Win32ErrorDiskFull = 112;
    private const int Win32ErrorDirNotEmpty = 145;
    private const int Win32ErrorAlreadyExists = 183;
    private const int Win32ErrorFilenameExcedRange = 206;
    private const int Win32ErrorDirectory = 267;

    public static string Describe(uint errorCode)
    {
        return errorCode switch
        {
            EPERM => "EPERM (Operation not permitted)",
            ENOENT => "ENOENT (No such file or directory)",
            EIO => "EIO (Input/output error)",
            EBADF => "EBADF (Bad file descriptor)",
            ENOMEM => "ENOMEM (Out of memory)",
            EACCES => "EACCES (Permission denied)",
            EEXIST => "EEXIST (File exists)",
            EXDEV => "EXDEV (Invalid cross-device link)",
            ENOTDIR => "ENOTDIR (Not a directory)",
            EISDIR => "EISDIR (Is a directory)",
            EINVAL => "EINVAL (Invalid argument)",
            ENOSPC => "ENOSPC (No space left on device)",
            EROFS => "EROFS (Read-only file system)",
            ENAMETOOLONG => "ENAMETOOLONG (File name too long)",
            ENOSYS => "ENOSYS (Function not implemented)",
            ENOTEMPTY => "ENOTEMPTY (Directory not empty)",
            EOPNOTSUPP => "EOPNOTSUPP (Operation not supported)",
            _ => $"ERRNO({errorCode})",
        };
    }

    public static P9Exception ToException(uint errorCode, string? detail = null)
    {
        return detail is null
            ? new P9Exception(errorCode)
            : new P9Exception(errorCode, $"9P2000.L error {errorCode} ({Describe(errorCode)}): {detail}");
    }

    public static uint FromException(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);

        if (exception is P9Exception p9Exception)
        {
            return p9Exception.ErrorCode;
        }

        if (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            return ENOENT;
        }

        if (exception is UnauthorizedAccessException)
        {
            return EACCES;
        }

        if (exception is PathTooLongException)
        {
            return ENAMETOOLONG;
        }

        if (exception is ArgumentException)
        {
            return EINVAL;
        }

        if (exception is NotSupportedException)
        {
            return EOPNOTSUPP;
        }

        if (exception is IOException ioException)
        {
            int win32Code = ioException.HResult & 0xFFFF;
            return win32Code switch
            {
                Win32ErrorFileNotFound or Win32ErrorPathNotFound => ENOENT,
                Win32ErrorAccessDenied => EACCES,
                Win32ErrorWriteProtect => EROFS,
                Win32ErrorFileExists or Win32ErrorAlreadyExists => EEXIST,
                Win32ErrorDiskFull => ENOSPC,
                Win32ErrorDirNotEmpty => ENOTEMPTY,
                Win32ErrorFilenameExcedRange => ENAMETOOLONG,
                Win32ErrorDirectory => ENOTDIR,
                _ => EIO,
            };
        }

        return EIO;
    }
}

public sealed class P9Exception : IOException
{
    public P9Exception(uint errorCode)
        : base($"9P2000.L error {errorCode}: {P9Errno.Describe(errorCode)}.")
    {
        ErrorCode = errorCode;
    }

    public P9Exception(uint errorCode, string message)
        : base(message)
    {
        ErrorCode = errorCode;
    }

    public P9Exception(uint errorCode, string message, Exception innerException)
        : base(message, innerException)
    {
        ErrorCode = errorCode;
    }

    public uint ErrorCode { get; }
}

public readonly record struct P9Qid(byte Type, uint Version, ulong Path)
{
    public bool IsDirectory => (Type & P9QidType.Dir) != 0;
}

public sealed record P9StatAttr(
    ulong Valid,
    P9Qid Qid,
    uint Mode,
    uint Uid,
    uint Gid,
    ulong Nlink,
    ulong Rdev,
    ulong Size,
    ulong BlkSize,
    ulong Blocks,
    ulong AtimeSec,
    ulong AtimeNsec,
    ulong MtimeSec,
    ulong MtimeNsec,
    ulong CtimeSec,
    ulong CtimeNsec,
    ulong BtimeSec = 0,
    ulong BtimeNsec = 0,
    ulong Gen = 0,
    ulong DataVersion = 0)
{
    public bool IsDirectory => (Mode & P9FileMode.TypeMask) == P9FileMode.Directory;
}

public sealed record P9SetAttrRequest(
    uint Valid,
    uint Mode = 0,
    uint Uid = 0,
    uint Gid = 0,
    ulong Size = 0,
    ulong AtimeSec = 0,
    ulong AtimeNsec = 0,
    ulong MtimeSec = 0,
    ulong MtimeNsec = 0);

public sealed record P9DirEntry(
    P9Qid Qid,
    ulong Offset,
    byte Type,
    string Name);

public sealed record P9StatFs(
    uint Type,
    uint BlockSize,
    ulong Blocks,
    ulong BlocksFree,
    ulong BlocksAvailable,
    ulong Files,
    ulong FilesFree,
    ulong FsId,
    uint NameLen);

public abstract record P9Message(ushort Tag)
{
    public abstract P9MessageType Type { get; }
}

public sealed record RlerrorMessage(ushort Tag, uint ErrorCode) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Rlerror;
}

public sealed record TstatfsMessage(ushort Tag, uint Fid) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Tstatfs;
}

public sealed record RstatfsMessage(ushort Tag, P9StatFs StatFs) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Rstatfs;
}

public sealed record TlopenMessage(ushort Tag, uint Fid, uint Flags) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Tlopen;
}

public sealed record RlopenMessage(ushort Tag, P9Qid Qid, uint IoUnit) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Rlopen;
}

public sealed record TlcreateMessage(
    ushort Tag,
    uint Fid,
    string Name,
    uint Flags,
    uint Mode,
    uint Gid) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Tlcreate;
}

public sealed record RlcreateMessage(ushort Tag, P9Qid Qid, uint IoUnit) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Rlcreate;
}

public sealed record TgetattrMessage(ushort Tag, uint Fid, ulong RequestMask) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Tgetattr;
}

public sealed record RgetattrMessage(ushort Tag, P9StatAttr Attr) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Rgetattr;
}

public sealed record TsetattrMessage(ushort Tag, uint Fid, P9SetAttrRequest Attr) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Tsetattr;
}

public sealed record RsetattrMessage(ushort Tag) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Rsetattr;
}

public sealed record TreaddirMessage(ushort Tag, uint Fid, ulong Offset, uint Count) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Treaddir;
}

public sealed record RreaddirMessage(ushort Tag, IReadOnlyList<P9DirEntry> Entries) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Rreaddir;
}

public sealed record TfsyncMessage(ushort Tag, uint Fid, uint DataSync = 0) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Tfsync;
}

public sealed record RfsyncMessage(ushort Tag) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Rfsync;
}

public sealed record TmkdirMessage(
    ushort Tag,
    uint DirFid,
    string Name,
    uint Mode,
    uint Gid) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Tmkdir;
}

public sealed record RmkdirMessage(ushort Tag, P9Qid Qid) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Rmkdir;
}

public sealed record TrenameatMessage(
    ushort Tag,
    uint OldDirFid,
    string OldName,
    uint NewDirFid,
    string NewName) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Trenameat;
}

public sealed record RrenameatMessage(ushort Tag) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Rrenameat;
}

public sealed record TunlinkatMessage(
    ushort Tag,
    uint DirFid,
    string Name,
    uint Flags) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Tunlinkat;
}

public sealed record RunlinkatMessage(ushort Tag) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Runlinkat;
}

public sealed record TversionMessage(ushort Tag, uint MSize, string Version) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Tversion;
}

public sealed record RversionMessage(ushort Tag, uint MSize, string Version) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Rversion;
}

public sealed record TattachMessage(
    ushort Tag,
    uint Fid,
    uint AuthFid,
    string Uname,
    string Aname,
    uint NUname) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Tattach;
}

public sealed record RattachMessage(ushort Tag, P9Qid Qid) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Rattach;
}

public sealed record TflushMessage(ushort Tag, ushort OldTag) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Tflush;
}

public sealed record RflushMessage(ushort Tag) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Rflush;
}

public sealed record TwalkMessage(
    ushort Tag,
    uint Fid,
    uint NewFid,
    IReadOnlyList<string> Names) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Twalk;
}

public sealed record RwalkMessage(ushort Tag, IReadOnlyList<P9Qid> Qids) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Rwalk;
}

public sealed record TreadMessage(ushort Tag, uint Fid, ulong Offset, uint Count) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Tread;
}

public sealed record RreadMessage(ushort Tag, ReadOnlyMemory<byte> Data) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Rread;
}

public sealed record TwriteMessage(
    ushort Tag,
    uint Fid,
    ulong Offset,
    ReadOnlyMemory<byte> Data) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Twrite;
}

public sealed record RwriteMessage(ushort Tag, uint Count) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Rwrite;
}

public sealed record TclunkMessage(ushort Tag, uint Fid) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Tclunk;
}

public sealed record RclunkMessage(ushort Tag) : P9Message(Tag)
{
    public override P9MessageType Type => P9MessageType.Rclunk;
}

public static class Plan9Protocol
{
    private ref struct P9SpanWriter
    {
        private readonly Span<byte> _buffer;
        private int _position;

        public P9SpanWriter(Span<byte> buffer)
        {
            _buffer = buffer;
            _position = 0;
        }

        public readonly int Position => _position;

        public void WriteByte(byte value)
        {
            _buffer[_position++] = value;
        }

        public void WriteUInt16(ushort value)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(_buffer[_position..], value);
            _position += sizeof(ushort);
        }

        public void WriteUInt32(uint value)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(_buffer[_position..], value);
            _position += sizeof(uint);
        }

        public void WriteUInt64(ulong value)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(_buffer[_position..], value);
            _position += sizeof(ulong);
        }

        public void WriteQid(P9Qid qid)
        {
            WriteByte(qid.Type);
            WriteUInt32(qid.Version);
            WriteUInt64(qid.Path);
        }

        public void WriteString(string value)
        {
            int byteCount = Encoding.UTF8.GetByteCount(value);
            if (byteCount > ushort.MaxValue)
            {
                throw new ArgumentException(
                    $"9P string exceeds maximum UTF-8 length of {ushort.MaxValue} bytes.",
                    nameof(value));
            }

            WriteUInt16((ushort)byteCount);
            if (byteCount > 0)
            {
                int written = Encoding.UTF8.GetBytes(value, _buffer.Slice(_position, byteCount));
                _position += written;
            }
        }

        public void WriteBytes(ReadOnlySpan<byte> bytes)
        {
            if (bytes.IsEmpty)
            {
                return;
            }

            bytes.CopyTo(_buffer.Slice(_position, bytes.Length));
            _position += bytes.Length;
        }
    }

    private ref struct P9SpanReader
    {
        private readonly ReadOnlySpan<byte> _buffer;
        private int _position;

        public P9SpanReader(ReadOnlySpan<byte> buffer)
        {
            _buffer = buffer;
            _position = 0;
        }

        public readonly int Remaining => _buffer.Length - _position;

        public byte ReadByte()
        {
            EnsureRemaining(sizeof(byte));
            return _buffer[_position++];
        }

        public ushort ReadUInt16()
        {
            EnsureRemaining(sizeof(ushort));
            ushort value = BinaryPrimitives.ReadUInt16LittleEndian(_buffer[_position..]);
            _position += sizeof(ushort);
            return value;
        }

        public uint ReadUInt32()
        {
            EnsureRemaining(sizeof(uint));
            uint value = BinaryPrimitives.ReadUInt32LittleEndian(_buffer[_position..]);
            _position += sizeof(uint);
            return value;
        }

        public ulong ReadUInt64()
        {
            EnsureRemaining(sizeof(ulong));
            ulong value = BinaryPrimitives.ReadUInt64LittleEndian(_buffer[_position..]);
            _position += sizeof(ulong);
            return value;
        }

        public P9Qid ReadQid()
        {
            byte qidType = ReadByte();
            uint version = ReadUInt32();
            ulong path = ReadUInt64();
            return new P9Qid(qidType, version, path);
        }

        public string ReadString()
        {
            ushort byteCount = ReadUInt16();
            if (byteCount == 0)
            {
                return string.Empty;
            }

            ReadOnlySpan<byte> utf8Bytes = ReadBytes(byteCount);
            return Encoding.UTF8.GetString(utf8Bytes);
        }

        public ReadOnlySpan<byte> ReadBytes(int count)
        {
            if (count < 0)
            {
                throw new InvalidDataException($"Negative byte count {count} in 9P frame.");
            }

            EnsureRemaining(count);
            ReadOnlySpan<byte> slice = _buffer.Slice(_position, count);
            _position += count;
            return slice;
        }

        private readonly void EnsureRemaining(int requiredBytes)
        {
            if (Remaining < requiredBytes)
            {
                throw new InvalidDataException(
                    $"Truncated 9P frame: needed {requiredBytes} bytes, only {Remaining} bytes remain.");
            }
        }
    }

    public const int HeaderSize = 7;
    public const int QidSize = 13;
    public const uint DefaultMSize = 65536;
    public const uint MaxMessageSize = 16 * 1024 * 1024;
    public const ushort NoTag = ushort.MaxValue;
    public const uint NoFid = uint.MaxValue;
    public const int MaxWalkElements = 16;
    public const string ProtocolVersion = "9P2000.L";

    private const int StatFsPayloadSize = 60;
    private const int GetAttrPayloadSize = 153;
    private const int SetAttrPayloadSize = 60;

    public static int GetStringEncodedSize(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        int byteCount = Encoding.UTF8.GetByteCount(value);
        if (byteCount > ushort.MaxValue)
        {
            throw new ArgumentException($"9P string exceeds maximum UTF-8 length of {ushort.MaxValue} bytes.", nameof(value));
        }

        return sizeof(ushort) + byteCount;
    }

    public static int GetDirEntryEncodedSize(P9DirEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return QidSize + sizeof(ulong) + sizeof(byte) + GetStringEncodedSize(entry.Name);
    }

    public static int CalculateEncodedSize(P9Message message)
    {
        ArgumentNullException.ThrowIfNull(message);

        return message switch
        {
            RlerrorMessage => HeaderSize + sizeof(uint),
            TstatfsMessage => HeaderSize + sizeof(uint),
            RstatfsMessage => HeaderSize + StatFsPayloadSize,
            TlopenMessage => HeaderSize + sizeof(uint) + sizeof(uint),
            RlopenMessage => HeaderSize + QidSize + sizeof(uint),
            TlcreateMessage m => HeaderSize + sizeof(uint) + GetStringEncodedSize(m.Name) + (3 * sizeof(uint)),
            RlcreateMessage => HeaderSize + QidSize + sizeof(uint),
            TgetattrMessage => HeaderSize + sizeof(uint) + sizeof(ulong),
            RgetattrMessage => HeaderSize + GetAttrPayloadSize,
            TsetattrMessage => HeaderSize + SetAttrPayloadSize,
            RsetattrMessage => HeaderSize,
            TreaddirMessage => HeaderSize + sizeof(uint) + sizeof(ulong) + sizeof(uint),
            RreaddirMessage m => HeaderSize + sizeof(uint) + CalculateDirEntriesByteCount(m.Entries),
            TfsyncMessage => HeaderSize + sizeof(uint) + sizeof(uint),
            RfsyncMessage => HeaderSize,
            TmkdirMessage m => HeaderSize + sizeof(uint) + GetStringEncodedSize(m.Name) + (2 * sizeof(uint)),
            RmkdirMessage => HeaderSize + QidSize,
            TrenameatMessage m => HeaderSize + sizeof(uint) + GetStringEncodedSize(m.OldName)
                + sizeof(uint) + GetStringEncodedSize(m.NewName),
            RrenameatMessage => HeaderSize,
            TunlinkatMessage m => HeaderSize + sizeof(uint) + GetStringEncodedSize(m.Name) + sizeof(uint),
            RunlinkatMessage => HeaderSize,
            TversionMessage m => HeaderSize + sizeof(uint) + GetStringEncodedSize(m.Version),
            RversionMessage m => HeaderSize + sizeof(uint) + GetStringEncodedSize(m.Version),
            TattachMessage m => HeaderSize + (2 * sizeof(uint))
                + GetStringEncodedSize(m.Uname) + GetStringEncodedSize(m.Aname) + sizeof(uint),
            RattachMessage => HeaderSize + QidSize,
            TflushMessage => HeaderSize + sizeof(ushort),
            RflushMessage => HeaderSize,
            TwalkMessage m => HeaderSize + (2 * sizeof(uint)) + sizeof(ushort) + CalculateWalkNamesSize(m.Names),
            RwalkMessage m => HeaderSize + sizeof(ushort) + (m.Qids.Count * QidSize),
            TreadMessage => HeaderSize + sizeof(uint) + sizeof(ulong) + sizeof(uint),
            RreadMessage m => HeaderSize + sizeof(uint) + m.Data.Length,
            TwriteMessage m => HeaderSize + sizeof(uint) + sizeof(ulong) + sizeof(uint) + m.Data.Length,
            RwriteMessage => HeaderSize + sizeof(uint),
            TclunkMessage => HeaderSize + sizeof(uint),
            RclunkMessage => HeaderSize,
            _ => throw new NotSupportedException($"Unsupported 9P message type '{message.GetType().Name}'."),
        };
    }

    public static byte[] Encode(P9Message message)
    {
        int totalSize = CalculateEncodedSize(message);
        byte[] buffer = new byte[totalSize];
        _ = Encode(message, buffer);
        return buffer;
    }

    public static int Encode(P9Message message, Span<byte> destination)
    {
        ArgumentNullException.ThrowIfNull(message);

        int totalSize = CalculateEncodedSize(message);
        if (destination.Length < totalSize)
        {
            throw new ArgumentException(
                $"Destination buffer length {destination.Length} is smaller than required 9P message size {totalSize}.",
                nameof(destination));
        }

        var writer = new P9SpanWriter(destination[..totalSize]);
        writer.WriteUInt32((uint)totalSize);
        writer.WriteByte((byte)message.Type);
        writer.WriteUInt16(message.Tag);

        switch (message)
        {
            case RlerrorMessage m:
                writer.WriteUInt32(m.ErrorCode);
                break;

            case TstatfsMessage m:
                writer.WriteUInt32(m.Fid);
                break;

            case RstatfsMessage m:
                writer.WriteUInt32(m.StatFs.Type);
                writer.WriteUInt32(m.StatFs.BlockSize);
                writer.WriteUInt64(m.StatFs.Blocks);
                writer.WriteUInt64(m.StatFs.BlocksFree);
                writer.WriteUInt64(m.StatFs.BlocksAvailable);
                writer.WriteUInt64(m.StatFs.Files);
                writer.WriteUInt64(m.StatFs.FilesFree);
                writer.WriteUInt64(m.StatFs.FsId);
                writer.WriteUInt32(m.StatFs.NameLen);
                break;

            case TlopenMessage m:
                writer.WriteUInt32(m.Fid);
                writer.WriteUInt32(m.Flags);
                break;

            case RlopenMessage m:
                writer.WriteQid(m.Qid);
                writer.WriteUInt32(m.IoUnit);
                break;

            case TlcreateMessage m:
                writer.WriteUInt32(m.Fid);
                writer.WriteString(m.Name);
                writer.WriteUInt32(m.Flags);
                writer.WriteUInt32(m.Mode);
                writer.WriteUInt32(m.Gid);
                break;

            case RlcreateMessage m:
                writer.WriteQid(m.Qid);
                writer.WriteUInt32(m.IoUnit);
                break;

            case TgetattrMessage m:
                writer.WriteUInt32(m.Fid);
                writer.WriteUInt64(m.RequestMask);
                break;

            case RgetattrMessage m:
                writer.WriteUInt64(m.Attr.Valid);
                writer.WriteQid(m.Attr.Qid);
                writer.WriteUInt32(m.Attr.Mode);
                writer.WriteUInt32(m.Attr.Uid);
                writer.WriteUInt32(m.Attr.Gid);
                writer.WriteUInt64(m.Attr.Nlink);
                writer.WriteUInt64(m.Attr.Rdev);
                writer.WriteUInt64(m.Attr.Size);
                writer.WriteUInt64(m.Attr.BlkSize);
                writer.WriteUInt64(m.Attr.Blocks);
                writer.WriteUInt64(m.Attr.AtimeSec);
                writer.WriteUInt64(m.Attr.AtimeNsec);
                writer.WriteUInt64(m.Attr.MtimeSec);
                writer.WriteUInt64(m.Attr.MtimeNsec);
                writer.WriteUInt64(m.Attr.CtimeSec);
                writer.WriteUInt64(m.Attr.CtimeNsec);
                writer.WriteUInt64(m.Attr.BtimeSec);
                writer.WriteUInt64(m.Attr.BtimeNsec);
                writer.WriteUInt64(m.Attr.Gen);
                writer.WriteUInt64(m.Attr.DataVersion);
                break;

            case TsetattrMessage m:
                writer.WriteUInt32(m.Fid);
                writer.WriteUInt32(m.Attr.Valid);
                writer.WriteUInt32(m.Attr.Mode);
                writer.WriteUInt32(m.Attr.Uid);
                writer.WriteUInt32(m.Attr.Gid);
                writer.WriteUInt64(m.Attr.Size);
                writer.WriteUInt64(m.Attr.AtimeSec);
                writer.WriteUInt64(m.Attr.AtimeNsec);
                writer.WriteUInt64(m.Attr.MtimeSec);
                writer.WriteUInt64(m.Attr.MtimeNsec);
                break;

            case RsetattrMessage:
                break;

            case TreaddirMessage m:
                writer.WriteUInt32(m.Fid);
                writer.WriteUInt64(m.Offset);
                writer.WriteUInt32(m.Count);
                break;

            case RreaddirMessage m:
                int entriesByteCount = CalculateDirEntriesByteCount(m.Entries);
                writer.WriteUInt32((uint)entriesByteCount);
                for (int i = 0; i < m.Entries.Count; i++)
                {
                    P9DirEntry entry = m.Entries[i];
                    writer.WriteQid(entry.Qid);
                    writer.WriteUInt64(entry.Offset);
                    writer.WriteByte(entry.Type);
                    writer.WriteString(entry.Name);
                }

                break;

            case TfsyncMessage m:
                writer.WriteUInt32(m.Fid);
                writer.WriteUInt32(m.DataSync);
                break;

            case RfsyncMessage:
                break;

            case TmkdirMessage m:
                writer.WriteUInt32(m.DirFid);
                writer.WriteString(m.Name);
                writer.WriteUInt32(m.Mode);
                writer.WriteUInt32(m.Gid);
                break;

            case RmkdirMessage m:
                writer.WriteQid(m.Qid);
                break;

            case TrenameatMessage m:
                writer.WriteUInt32(m.OldDirFid);
                writer.WriteString(m.OldName);
                writer.WriteUInt32(m.NewDirFid);
                writer.WriteString(m.NewName);
                break;

            case RrenameatMessage:
                break;

            case TunlinkatMessage m:
                writer.WriteUInt32(m.DirFid);
                writer.WriteString(m.Name);
                writer.WriteUInt32(m.Flags);
                break;

            case RunlinkatMessage:
                break;

            case TversionMessage m:
                writer.WriteUInt32(m.MSize);
                writer.WriteString(m.Version);
                break;

            case RversionMessage m:
                writer.WriteUInt32(m.MSize);
                writer.WriteString(m.Version);
                break;

            case TattachMessage m:
                writer.WriteUInt32(m.Fid);
                writer.WriteUInt32(m.AuthFid);
                writer.WriteString(m.Uname);
                writer.WriteString(m.Aname);
                writer.WriteUInt32(m.NUname);
                break;

            case RattachMessage m:
                writer.WriteQid(m.Qid);
                break;

            case TflushMessage m:
                writer.WriteUInt16(m.OldTag);
                break;

            case RflushMessage:
                break;

            case TwalkMessage m:
                if (m.Names.Count > ushort.MaxValue)
                {
                    throw new ArgumentException($"Twalk element count {m.Names.Count} exceeds ushort.MaxValue.", nameof(message));
                }

                writer.WriteUInt32(m.Fid);
                writer.WriteUInt32(m.NewFid);
                writer.WriteUInt16((ushort)m.Names.Count);
                for (int i = 0; i < m.Names.Count; i++)
                {
                    writer.WriteString(m.Names[i]);
                }

                break;

            case RwalkMessage m:
                if (m.Qids.Count > ushort.MaxValue)
                {
                    throw new ArgumentException($"Rwalk qid count {m.Qids.Count} exceeds ushort.MaxValue.", nameof(message));
                }

                writer.WriteUInt16((ushort)m.Qids.Count);
                for (int i = 0; i < m.Qids.Count; i++)
                {
                    writer.WriteQid(m.Qids[i]);
                }

                break;

            case TreadMessage m:
                writer.WriteUInt32(m.Fid);
                writer.WriteUInt64(m.Offset);
                writer.WriteUInt32(m.Count);
                break;

            case RreadMessage m:
                writer.WriteUInt32((uint)m.Data.Length);
                writer.WriteBytes(m.Data.Span);
                break;

            case TwriteMessage m:
                writer.WriteUInt32(m.Fid);
                writer.WriteUInt64(m.Offset);
                writer.WriteUInt32((uint)m.Data.Length);
                writer.WriteBytes(m.Data.Span);
                break;

            case RwriteMessage m:
                writer.WriteUInt32(m.Count);
                break;

            case TclunkMessage m:
                writer.WriteUInt32(m.Fid);
                break;

            case RclunkMessage:
                break;

            default:
                throw new NotSupportedException($"Unsupported 9P message type '{message.GetType().Name}'.");
        }

        if (writer.Position != totalSize)
        {
            throw new InvalidOperationException(
                $"Internal 9P encoder size mismatch: wrote {writer.Position} bytes, expected {totalSize}.");
        }

        return totalSize;
    }

    public static P9Message Decode(ReadOnlySpan<byte> frame)
    {
        if (frame.Length < HeaderSize)
        {
            throw new InvalidDataException($"9P frame length {frame.Length} is shorter than {HeaderSize}-byte header.");
        }

        var reader = new P9SpanReader(frame);
        uint wireSize = reader.ReadUInt32();
        if (wireSize != (uint)frame.Length)
        {
            throw new InvalidDataException(
                $"9P frame header size {wireSize} does not match actual buffer length {frame.Length}.");
        }

        var messageType = (P9MessageType)reader.ReadByte();
        ushort tag = reader.ReadUInt16();

        return messageType switch
        {
            P9MessageType.Rlerror => new RlerrorMessage(tag, reader.ReadUInt32()),
            P9MessageType.Tstatfs => new TstatfsMessage(tag, reader.ReadUInt32()),
            P9MessageType.Rstatfs => new RstatfsMessage(
                tag,
                new P9StatFs(
                    Type: reader.ReadUInt32(),
                    BlockSize: reader.ReadUInt32(),
                    Blocks: reader.ReadUInt64(),
                    BlocksFree: reader.ReadUInt64(),
                    BlocksAvailable: reader.ReadUInt64(),
                    Files: reader.ReadUInt64(),
                    FilesFree: reader.ReadUInt64(),
                    FsId: reader.ReadUInt64(),
                    NameLen: reader.ReadUInt32())),
            P9MessageType.Tlopen => new TlopenMessage(tag, reader.ReadUInt32(), reader.ReadUInt32()),
            P9MessageType.Rlopen => new RlopenMessage(tag, reader.ReadQid(), reader.ReadUInt32()),
            P9MessageType.Tlcreate => new TlcreateMessage(
                tag,
                Fid: reader.ReadUInt32(),
                Name: reader.ReadString(),
                Flags: reader.ReadUInt32(),
                Mode: reader.ReadUInt32(),
                Gid: reader.ReadUInt32()),
            P9MessageType.Rlcreate => new RlcreateMessage(tag, reader.ReadQid(), reader.ReadUInt32()),
            P9MessageType.Tgetattr => new TgetattrMessage(tag, reader.ReadUInt32(), reader.ReadUInt64()),
            P9MessageType.Rgetattr => new RgetattrMessage(
                tag,
                new P9StatAttr(
                    Valid: reader.ReadUInt64(),
                    Qid: reader.ReadQid(),
                    Mode: reader.ReadUInt32(),
                    Uid: reader.ReadUInt32(),
                    Gid: reader.ReadUInt32(),
                    Nlink: reader.ReadUInt64(),
                    Rdev: reader.ReadUInt64(),
                    Size: reader.ReadUInt64(),
                    BlkSize: reader.ReadUInt64(),
                    Blocks: reader.ReadUInt64(),
                    AtimeSec: reader.ReadUInt64(),
                    AtimeNsec: reader.ReadUInt64(),
                    MtimeSec: reader.ReadUInt64(),
                    MtimeNsec: reader.ReadUInt64(),
                    CtimeSec: reader.ReadUInt64(),
                    CtimeNsec: reader.ReadUInt64(),
                    BtimeSec: reader.ReadUInt64(),
                    BtimeNsec: reader.ReadUInt64(),
                    Gen: reader.ReadUInt64(),
                    DataVersion: reader.ReadUInt64())),
            P9MessageType.Tsetattr => new TsetattrMessage(
                tag,
                Fid: reader.ReadUInt32(),
                new P9SetAttrRequest(
                    Valid: reader.ReadUInt32(),
                    Mode: reader.ReadUInt32(),
                    Uid: reader.ReadUInt32(),
                    Gid: reader.ReadUInt32(),
                    Size: reader.ReadUInt64(),
                    AtimeSec: reader.ReadUInt64(),
                    AtimeNsec: reader.ReadUInt64(),
                    MtimeSec: reader.ReadUInt64(),
                    MtimeNsec: reader.ReadUInt64())),
            P9MessageType.Rsetattr => new RsetattrMessage(tag),
            P9MessageType.Treaddir => new TreaddirMessage(
                tag,
                Fid: reader.ReadUInt32(),
                Offset: reader.ReadUInt64(),
                Count: reader.ReadUInt32()),
            P9MessageType.Rreaddir => DecodeRreaddir(tag, ref reader),
            P9MessageType.Tfsync => new TfsyncMessage(
                tag,
                Fid: reader.ReadUInt32(),
                DataSync: reader.Remaining >= sizeof(uint) ? reader.ReadUInt32() : 0u),
            P9MessageType.Rfsync => new RfsyncMessage(tag),
            P9MessageType.Tmkdir => new TmkdirMessage(
                tag,
                DirFid: reader.ReadUInt32(),
                Name: reader.ReadString(),
                Mode: reader.ReadUInt32(),
                Gid: reader.ReadUInt32()),
            P9MessageType.Rmkdir => new RmkdirMessage(tag, reader.ReadQid()),
            P9MessageType.Trenameat => new TrenameatMessage(
                tag,
                OldDirFid: reader.ReadUInt32(),
                OldName: reader.ReadString(),
                NewDirFid: reader.ReadUInt32(),
                NewName: reader.ReadString()),
            P9MessageType.Rrenameat => new RrenameatMessage(tag),
            P9MessageType.Tunlinkat => new TunlinkatMessage(
                tag,
                DirFid: reader.ReadUInt32(),
                Name: reader.ReadString(),
                Flags: reader.ReadUInt32()),
            P9MessageType.Runlinkat => new RunlinkatMessage(tag),
            P9MessageType.Tversion => new TversionMessage(tag, reader.ReadUInt32(), reader.ReadString()),
            P9MessageType.Rversion => new RversionMessage(tag, reader.ReadUInt32(), reader.ReadString()),
            P9MessageType.Tattach => new TattachMessage(
                tag,
                Fid: reader.ReadUInt32(),
                AuthFid: reader.ReadUInt32(),
                Uname: reader.ReadString(),
                Aname: reader.ReadString(),
                NUname: reader.ReadUInt32()),
            P9MessageType.Rattach => new RattachMessage(tag, reader.ReadQid()),
            P9MessageType.Tflush => new TflushMessage(tag, reader.ReadUInt16()),
            P9MessageType.Rflush => new RflushMessage(tag),
            P9MessageType.Twalk => DecodeTwalk(tag, ref reader),
            P9MessageType.Rwalk => DecodeRwalk(tag, ref reader),
            P9MessageType.Tread => new TreadMessage(
                tag,
                Fid: reader.ReadUInt32(),
                Offset: reader.ReadUInt64(),
                Count: reader.ReadUInt32()),
            P9MessageType.Rread => DecodeRread(tag, ref reader),
            P9MessageType.Twrite => DecodeTwrite(tag, ref reader),
            P9MessageType.Rwrite => new RwriteMessage(tag, reader.ReadUInt32()),
            P9MessageType.Tclunk => new TclunkMessage(tag, reader.ReadUInt32()),
            P9MessageType.Rclunk => new RclunkMessage(tag),
            _ => throw new InvalidDataException($"Unknown 9P2000.L message type {(byte)messageType}."),
        };
    }

    public static async ValueTask WriteMessageAsync(
        Stream stream,
        P9Message message,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(message);

        int totalSize = CalculateEncodedSize(message);
        if ((uint)totalSize > MaxMessageSize)
        {
            throw new InvalidDataException(
                $"9P message size {totalSize} exceeds maximum allowed size {MaxMessageSize}.");
        }

        byte[] buffer = ArrayPool<byte>.Shared.Rent(totalSize);
        try
        {
            _ = Encode(message, buffer.AsSpan(0, totalSize));
            await stream.WriteAsync(buffer.AsMemory(0, totalSize), cancellationToken).ConfigureAwait(false);
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    public static async ValueTask<P9Message?> ReadMessageAsync(
        Stream stream,
        uint maxMessageSize = MaxMessageSize,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxMessageSize, (uint)HeaderSize);

        byte[] sizeBuffer = ArrayPool<byte>.Shared.Rent(sizeof(uint));
        try
        {
            int firstRead = await stream.ReadAsync(sizeBuffer.AsMemory(0, sizeof(uint)), cancellationToken)
                .ConfigureAwait(false);

            if (firstRead == 0)
            {
                return null;
            }

            if (firstRead < sizeof(uint))
            {
                await stream.ReadExactlyAsync(
                    sizeBuffer.AsMemory(firstRead, sizeof(uint) - firstRead),
                    cancellationToken).ConfigureAwait(false);
            }

            uint messageSize = BinaryPrimitives.ReadUInt32LittleEndian(sizeBuffer.AsSpan(0, sizeof(uint)));
            if (messageSize < HeaderSize || messageSize > maxMessageSize)
            {
                throw new InvalidDataException(
                    $"Invalid 9P message size {messageSize} (valid range {HeaderSize}..{maxMessageSize}).");
            }

            int totalLength = (int)messageSize;
            byte[] frameBuffer = ArrayPool<byte>.Shared.Rent(totalLength);
            try
            {
                sizeBuffer.AsSpan(0, sizeof(uint)).CopyTo(frameBuffer.AsSpan(0, sizeof(uint)));
                await stream.ReadExactlyAsync(
                    frameBuffer.AsMemory(sizeof(uint), totalLength - sizeof(uint)),
                    cancellationToken).ConfigureAwait(false);

                return Decode(frameBuffer.AsSpan(0, totalLength));
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(frameBuffer);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(sizeBuffer);
        }
    }

    private static int CalculateDirEntriesByteCount(IReadOnlyList<P9DirEntry> entries)
    {
        int total = 0;
        for (int i = 0; i < entries.Count; i++)
        {
            total += GetDirEntryEncodedSize(entries[i]);
        }

        return total;
    }

    private static int CalculateWalkNamesSize(IReadOnlyList<string> names)
    {
        int total = 0;
        for (int i = 0; i < names.Count; i++)
        {
            total += GetStringEncodedSize(names[i]);
        }

        return total;
    }

    public static bool IsRequestMessageType(byte rawMessageType)
    {
        return (P9MessageType)rawMessageType is P9MessageType.Tstatfs
            or P9MessageType.Tlopen
            or P9MessageType.Tlcreate
            or P9MessageType.Tgetattr
            or P9MessageType.Tsetattr
            or P9MessageType.Treaddir
            or P9MessageType.Tfsync
            or P9MessageType.Tmkdir
            or P9MessageType.Trenameat
            or P9MessageType.Tunlinkat
            or P9MessageType.Tversion
            or P9MessageType.Tattach
            or P9MessageType.Tflush
            or P9MessageType.Twalk
            or P9MessageType.Tread
            or P9MessageType.Twrite
            or P9MessageType.Tclunk;
    }

    private static RreaddirMessage DecodeRreaddir(ushort tag, ref P9SpanReader reader)
    {
        uint dataByteCount = reader.ReadUInt32();
        if (dataByteCount > (uint)reader.Remaining)
        {
            throw new InvalidDataException(
                $"9P Rreaddir payload length {dataByteCount} exceeds remaining frame bytes ({reader.Remaining}).");
        }

        ReadOnlySpan<byte> dataSpan = reader.ReadBytes((int)dataByteCount);
        var entryReader = new P9SpanReader(dataSpan);
        var entries = new List<P9DirEntry>();

        while (entryReader.Remaining > 0)
        {
            P9Qid qid = entryReader.ReadQid();
            ulong offset = entryReader.ReadUInt64();
            byte entryType = entryReader.ReadByte();
            string name = entryReader.ReadString();
            entries.Add(new P9DirEntry(qid, offset, entryType, name));
        }

        return new RreaddirMessage(tag, entries);
    }

    private static TwalkMessage DecodeTwalk(ushort tag, ref P9SpanReader reader)
    {
        uint fid = reader.ReadUInt32();
        uint newFid = reader.ReadUInt32();
        ushort count = reader.ReadUInt16();
        if (count > MaxWalkElements)
        {
            throw new InvalidDataException(
                $"9P Twalk element count {count} exceeds maximum allowed ({MaxWalkElements}).");
        }

        if (count * sizeof(ushort) > reader.Remaining)
        {
            throw new InvalidDataException(
                $"9P Twalk element count {count} exceeds remaining frame bytes ({reader.Remaining}).");
        }

        string[] names = count == 0 ? [] : new string[count];
        for (int i = 0; i < count; i++)
        {
            names[i] = reader.ReadString();
        }

        return new TwalkMessage(tag, fid, newFid, names);
    }

    private static RwalkMessage DecodeRwalk(ushort tag, ref P9SpanReader reader)
    {
        ushort count = reader.ReadUInt16();
        if (count > MaxWalkElements)
        {
            throw new InvalidDataException(
                $"9P Rwalk QID count {count} exceeds maximum allowed ({MaxWalkElements}).");
        }

        if (count * QidSize > reader.Remaining)
        {
            throw new InvalidDataException(
                $"9P Rwalk QID count {count} exceeds remaining frame bytes ({reader.Remaining}).");
        }

        P9Qid[] qids = count == 0 ? [] : new P9Qid[count];
        for (int i = 0; i < count; i++)
        {
            qids[i] = reader.ReadQid();
        }

        return new RwalkMessage(tag, qids);
    }

    private static RreadMessage DecodeRread(ushort tag, ref P9SpanReader reader)
    {
        uint count = reader.ReadUInt32();
        if (count > (uint)reader.Remaining)
        {
            throw new InvalidDataException(
                $"9P Rread payload length {count} exceeds remaining frame bytes ({reader.Remaining}).");
        }

        byte[] payload = count == 0 ? [] : reader.ReadBytes((int)count).ToArray();
        return new RreadMessage(tag, payload);
    }

    private static TwriteMessage DecodeTwrite(ushort tag, ref P9SpanReader reader)
    {
        uint fid = reader.ReadUInt32();
        ulong offset = reader.ReadUInt64();
        uint count = reader.ReadUInt32();
        if (count > (uint)reader.Remaining)
        {
            throw new InvalidDataException(
                $"9P Twrite payload length {count} exceeds remaining frame bytes ({reader.Remaining}).");
        }

        byte[] payload = count == 0 ? [] : reader.ReadBytes((int)count).ToArray();
        return new TwriteMessage(tag, fid, offset, payload);
    }
}
