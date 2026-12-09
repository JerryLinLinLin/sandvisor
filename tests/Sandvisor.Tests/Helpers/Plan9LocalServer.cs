using Sandvisor.Core.Protocols;

namespace Sandvisor.Tests.Helpers;

public sealed class Plan9LocalServer
{
    private sealed class FidState : IDisposable
    {
        public FidState(string fullPath)
        {
            FullPath = fullPath;
        }

        public string FullPath { get; set; }

        public bool IsOpen { get; set; }

        public uint OpenFlags { get; set; }

        public FileStream? OpenFileStream { get; set; }

        public List<P9DirEntry>? CachedDirEntries { get; set; }

        public void Dispose()
        {
            OpenFileStream?.Dispose();
            OpenFileStream = null;
            CachedDirEntries = null;
        }
    }

    private sealed class ServerSession : IDisposable
    {
        private readonly Dictionary<string, ulong> _pathToInode = new(StringComparer.OrdinalIgnoreCase);
        private ulong _nextInode = 1;

        public uint NegotiatedMSize { get; set; } = Plan9Protocol.DefaultMSize;

        public Dictionary<uint, FidState> Fids { get; } = [];

        public ulong GetOrCreateInode(string fullPath)
        {
            if (_pathToInode.TryGetValue(fullPath, out ulong existing))
            {
                return existing;
            }

            ulong inode = _nextInode++;
            _pathToInode[fullPath] = inode;
            return inode;
        }

        public void ResetFids()
        {
            foreach (FidState state in Fids.Values)
            {
                state.Dispose();
            }

            Fids.Clear();
        }

        public void Dispose()
        {
            ResetFids();
        }
    }

    private const uint V9FsMagic = 0x01021997u;
    private const uint DefaultBlockSize = 4096u;
    private const uint MaxFileNameLength = 255u;

    private readonly string _rootDirectory;
    private readonly string _rootDirectoryPrefix;
    private readonly string? _expectedShareName;

    public Plan9LocalServer(string rootDirectory, bool readOnly = false, string? expectedShareName = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rootDirectory);

        string normalized = Path.TrimEndingDirectorySeparator(Path.GetFullPath(rootDirectory));
        if (!Directory.Exists(normalized))
        {
            throw new DirectoryNotFoundException($"Plan 9 root directory '{normalized}' does not exist.");
        }

        _rootDirectory = normalized;
        _rootDirectoryPrefix = Path.EndsInDirectorySeparator(normalized)
            ? normalized
            : normalized + Path.DirectorySeparatorChar;
        ReadOnly = readOnly;
        _expectedShareName = expectedShareName;
    }

    public string RootDirectory => _rootDirectory;

    public bool ReadOnly { get; }

    public async Task ServeAsync(Stream stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);

        using var session = new ServerSession();
        while (!cancellationToken.IsCancellationRequested)
        {
            P9Message? request = await Plan9Protocol.ReadMessageAsync(
                stream,
                Math.Max(session.NegotiatedMSize, Plan9Protocol.MaxMessageSize),
                cancellationToken).ConfigureAwait(false);

            if (request is null)
            {
                break;
            }

            P9Message response = DispatchRequest(session, request);
            await Plan9Protocol.WriteMessageAsync(stream, response, cancellationToken).ConfigureAwait(false);
        }
    }

    private P9Message DispatchRequest(ServerSession session, P9Message request)
    {
        try
        {
            return request switch
            {
                TversionMessage m => HandleVersion(session, m),
                TattachMessage m => HandleAttach(session, m),
                TwalkMessage m => HandleWalk(session, m),
                TlopenMessage m => HandleOpen(session, m),
                TlcreateMessage m => HandleCreate(session, m),
                TreadMessage m => HandleRead(session, m),
                TwriteMessage m => HandleWrite(session, m),
                TgetattrMessage m => HandleGetAttr(session, m),
                TsetattrMessage m => HandleSetAttr(session, m),
                TreaddirMessage m => HandleReadDir(session, m),
                TmkdirMessage m => HandleMkDir(session, m),
                TunlinkatMessage m => HandleUnlinkAt(session, m),
                TrenameatMessage m => HandleRenameAt(session, m),
                TstatfsMessage m => HandleStatFs(session, m),
                TfsyncMessage m => HandleFsync(session, m),
                TflushMessage m => new RflushMessage(m.Tag),
                TclunkMessage m => HandleClunk(session, m),
                _ => new RlerrorMessage(request.Tag, P9Errno.EOPNOTSUPP),
            };
        }
        catch (P9Exception ex)
        {
            return new RlerrorMessage(request.Tag, ex.ErrorCode);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return new RlerrorMessage(request.Tag, P9Errno.FromException(ex));
        }
    }

    private static RversionMessage HandleVersion(ServerSession session, TversionMessage request)
    {
        session.ResetFids();
        uint negotiated = Math.Clamp(request.MSize, 4096u, Plan9Protocol.MaxMessageSize);
        session.NegotiatedMSize = negotiated;

        string replyVersion = request.Version.StartsWith(Plan9Protocol.ProtocolVersion, StringComparison.Ordinal)
            ? Plan9Protocol.ProtocolVersion
            : "unknown";

        return new RversionMessage(request.Tag, negotiated, replyVersion);
    }

    private RattachMessage HandleAttach(ServerSession session, TattachMessage request)
    {
        if (request.Fid == Plan9Protocol.NoFid || session.Fids.ContainsKey(request.Fid))
        {
            throw new P9Exception(P9Errno.EINVAL);
        }

        if (_expectedShareName is not null
            && !string.Equals(request.Aname, _expectedShareName, StringComparison.OrdinalIgnoreCase))
        {
            throw new P9Exception(P9Errno.ENOENT);
        }

        session.Fids[request.Fid] = new FidState(_rootDirectory);
        return new RattachMessage(request.Tag, BuildQid(session, _rootDirectory, isDirectory: true));
    }

    private RwalkMessage HandleWalk(ServerSession session, TwalkMessage request)
    {
        FidState source = GetRequiredFid(session, request.Fid);
        if (source.IsOpen)
        {
            throw new P9Exception(P9Errno.EINVAL);
        }

        if (request.NewFid == Plan9Protocol.NoFid)
        {
            throw new P9Exception(P9Errno.EINVAL);
        }

        if (request.NewFid != request.Fid && session.Fids.ContainsKey(request.NewFid))
        {
            throw new P9Exception(P9Errno.EINVAL);
        }

        if (request.Names.Count == 0)
        {
            if (request.NewFid != request.Fid)
            {
                session.Fids[request.NewFid] = new FidState(source.FullPath);
            }

            return new RwalkMessage(request.Tag, []);
        }

        if (request.Names.Count > Plan9Protocol.MaxWalkElements)
        {
            throw new P9Exception(P9Errno.EINVAL);
        }

        var qids = new List<P9Qid>(request.Names.Count);
        string currentPath = source.FullPath;

        for (int i = 0; i < request.Names.Count; i++)
        {
            if (!Directory.Exists(currentPath))
            {
                if (i == 0)
                {
                    throw new P9Exception(P9Errno.ENOTDIR);
                }

                break;
            }

            string candidatePath = ResolveChildPath(currentPath, request.Names[i]);
            bool isDir = Directory.Exists(candidatePath);
            bool isFile = !isDir && File.Exists(candidatePath);
            if (!isDir && !isFile)
            {
                if (i == 0)
                {
                    throw new P9Exception(P9Errno.ENOENT);
                }

                break;
            }

            qids.Add(BuildQid(session, candidatePath, isDir));
            currentPath = candidatePath;
        }

        if (qids.Count == request.Names.Count)
        {
            if (request.NewFid == request.Fid)
            {
                source.FullPath = currentPath;
            }
            else
            {
                session.Fids[request.NewFid] = new FidState(currentPath);
            }
        }

        return new RwalkMessage(request.Tag, qids);
    }

    private RlopenMessage HandleOpen(ServerSession session, TlopenMessage request)
    {
        FidState fid = GetRequiredFid(session, request.Fid);
        if (fid.IsOpen)
        {
            throw new P9Exception(P9Errno.EINVAL);
        }

        uint accessMode = request.Flags & P9OpenFlags.O_ACCMODE;
        bool requestsWrite = accessMode != P9OpenFlags.O_RDONLY
            || (request.Flags & (P9OpenFlags.O_CREAT | P9OpenFlags.O_TRUNC | P9OpenFlags.O_APPEND)) != 0;

        if (ReadOnly && requestsWrite)
        {
            throw new P9Exception(P9Errno.EROFS);
        }

        uint ioUnit = Math.Max(4096u, session.NegotiatedMSize - 24u);

        if (Directory.Exists(fid.FullPath))
        {
            if (requestsWrite)
            {
                throw new P9Exception(P9Errno.EISDIR);
            }

            fid.IsOpen = true;
            fid.OpenFlags = request.Flags;
            return new RlopenMessage(request.Tag, BuildQid(session, fid.FullPath, isDirectory: true), ioUnit);
        }

        if (!File.Exists(fid.FullPath))
        {
            throw new P9Exception(P9Errno.ENOENT);
        }

        if ((request.Flags & P9OpenFlags.O_DIRECTORY) != 0)
        {
            throw new P9Exception(P9Errno.ENOTDIR);
        }

        FileAccess fileAccess = accessMode switch
        {
            P9OpenFlags.O_WRONLY => FileAccess.Write,
            P9OpenFlags.O_RDWR => FileAccess.ReadWrite,
            _ => FileAccess.Read,
        };

        FileMode fileMode = (request.Flags & P9OpenFlags.O_TRUNC) != 0
            ? FileMode.Truncate
            : FileMode.Open;

        fid.OpenFileStream = new FileStream(
            fid.FullPath,
            fileMode,
            fileAccess,
            FileShare.ReadWrite | FileShare.Delete);
        fid.IsOpen = true;
        fid.OpenFlags = request.Flags;

        return new RlopenMessage(request.Tag, BuildQid(session, fid.FullPath, isDirectory: false), ioUnit);
    }

    private RlcreateMessage HandleCreate(ServerSession session, TlcreateMessage request)
    {
        if (ReadOnly)
        {
            throw new P9Exception(P9Errno.EROFS);
        }

        FidState fid = GetRequiredFid(session, request.Fid);
        if (fid.IsOpen)
        {
            throw new P9Exception(P9Errno.EINVAL);
        }

        if (!Directory.Exists(fid.FullPath))
        {
            throw new P9Exception(P9Errno.ENOTDIR);
        }

        if (string.Equals(request.Name, ".", StringComparison.Ordinal)
            || string.Equals(request.Name, "..", StringComparison.Ordinal))
        {
            throw new P9Exception(P9Errno.EINVAL);
        }

        string targetPath = ResolveChildPath(fid.FullPath, request.Name);
        if (Directory.Exists(targetPath))
        {
            throw new P9Exception(P9Errno.EISDIR);
        }

        bool exclusive = (request.Flags & P9OpenFlags.O_EXCL) != 0;
        bool truncate = (request.Flags & P9OpenFlags.O_TRUNC) != 0;
        FileMode creationMode = exclusive
            ? FileMode.CreateNew
            : truncate ? FileMode.Create : FileMode.OpenOrCreate;

        uint accessMode = request.Flags & P9OpenFlags.O_ACCMODE;
        FileStream openedStream;

        if (accessMode == P9OpenFlags.O_RDONLY)
        {
            using (new FileStream(targetPath, creationMode, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete))
            {
            }

            openedStream = new FileStream(
                targetPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);
        }
        else
        {
            FileAccess fileAccess = accessMode == P9OpenFlags.O_WRONLY ? FileAccess.Write : FileAccess.ReadWrite;
            openedStream = new FileStream(
                targetPath,
                creationMode,
                fileAccess,
                FileShare.ReadWrite | FileShare.Delete);
        }

        fid.FullPath = targetPath;
        fid.IsOpen = true;
        fid.OpenFlags = request.Flags;
        fid.OpenFileStream = openedStream;
        fid.CachedDirEntries = null;

        uint ioUnit = Math.Max(4096u, session.NegotiatedMSize - 24u);
        return new RlcreateMessage(request.Tag, BuildQid(session, targetPath, isDirectory: false), ioUnit);
    }

    private static RreadMessage HandleRead(ServerSession session, TreadMessage request)
    {
        FidState fid = GetRequiredFid(session, request.Fid);
        if (!fid.IsOpen)
        {
            throw new P9Exception(P9Errno.EBADF);
        }

        if (fid.OpenFileStream is null)
        {
            throw new P9Exception(P9Errno.EISDIR);
        }

        if (!fid.OpenFileStream.CanRead)
        {
            throw new P9Exception(P9Errno.EBADF);
        }

        uint maxPayload = Math.Max(1u, session.NegotiatedMSize - (uint)(Plan9Protocol.HeaderSize + sizeof(uint)));
        int readLength = (int)Math.Min(request.Count, maxPayload);
        if (readLength == 0 || request.Offset >= (ulong)fid.OpenFileStream.Length)
        {
            return new RreadMessage(request.Tag, ReadOnlyMemory<byte>.Empty);
        }

        fid.OpenFileStream.Seek(checked((long)request.Offset), SeekOrigin.Begin);
        byte[] buffer = new byte[readLength];
        int totalRead = 0;
        while (totalRead < readLength)
        {
            int n = fid.OpenFileStream.Read(buffer, totalRead, readLength - totalRead);
            if (n == 0)
            {
                break;
            }

            totalRead += n;
        }

        return new RreadMessage(request.Tag, buffer.AsMemory(0, totalRead));
    }

    private RwriteMessage HandleWrite(ServerSession session, TwriteMessage request)
    {
        if (ReadOnly)
        {
            throw new P9Exception(P9Errno.EROFS);
        }

        FidState fid = GetRequiredFid(session, request.Fid);
        if (!fid.IsOpen)
        {
            throw new P9Exception(P9Errno.EBADF);
        }

        if (fid.OpenFileStream is null)
        {
            throw new P9Exception(P9Errno.EISDIR);
        }

        if (!fid.OpenFileStream.CanWrite)
        {
            throw new P9Exception(P9Errno.EBADF);
        }

        if ((fid.OpenFlags & P9OpenFlags.O_APPEND) != 0)
        {
            fid.OpenFileStream.Seek(0, SeekOrigin.End);
        }
        else
        {
            fid.OpenFileStream.Seek(checked((long)request.Offset), SeekOrigin.Begin);
        }

        fid.OpenFileStream.Write(request.Data.Span);
        fid.OpenFileStream.Flush();
        return new RwriteMessage(request.Tag, (uint)request.Data.Length);
    }

    private RgetattrMessage HandleGetAttr(ServerSession session, TgetattrMessage request)
    {
        FidState fid = GetRequiredFid(session, request.Fid);
        if (fid.OpenFileStream is { CanWrite: true })
        {
            fid.OpenFileStream.Flush();
        }

        bool isDir = Directory.Exists(fid.FullPath);
        if (!isDir && !File.Exists(fid.FullPath))
        {
            throw new P9Exception(P9Errno.ENOENT);
        }

        FileSystemInfo info = isDir
            ? new DirectoryInfo(fid.FullPath)
            : new FileInfo(fid.FullPath);

        ulong size = isDir ? DefaultBlockSize : (ulong)((FileInfo)info).Length;
        bool isReadOnlyEntry = ReadOnly || (info.Attributes & FileAttributes.ReadOnly) != 0;
        uint mode = isDir
            ? P9FileMode.Directory | (isReadOnlyEntry
                ? P9FileMode.ReadOnlyDirectoryPermissions
                : P9FileMode.DefaultDirectoryPermissions)
            : P9FileMode.RegularFile | (isReadOnlyEntry
                ? P9FileMode.ReadOnlyFilePermissions
                : P9FileMode.DefaultFilePermissions);

        (ulong atimeSec, ulong atimeNsec) = ToUnixTimestamp(info.LastAccessTimeUtc);
        (ulong mtimeSec, ulong mtimeNsec) = ToUnixTimestamp(info.LastWriteTimeUtc);
        (ulong btimeSec, ulong btimeNsec) = ToUnixTimestamp(info.CreationTimeUtc);
        P9Qid qid = BuildQid(session, fid.FullPath, isDir, mtimeSec);

        var attr = new P9StatAttr(
            Valid: request.RequestMask & P9GetattrMask.All,
            Qid: qid,
            Mode: mode,
            Uid: 0,
            Gid: 0,
            Nlink: isDir ? 2ul : 1ul,
            Rdev: 0,
            Size: size,
            BlkSize: DefaultBlockSize,
            Blocks: (size + 511ul) / 512ul,
            AtimeSec: atimeSec,
            AtimeNsec: atimeNsec,
            MtimeSec: mtimeSec,
            MtimeNsec: mtimeNsec,
            CtimeSec: mtimeSec,
            CtimeNsec: mtimeNsec,
            BtimeSec: btimeSec,
            BtimeNsec: btimeNsec,
            Gen: 0,
            DataVersion: 0);

        return new RgetattrMessage(request.Tag, attr);
    }

    private RsetattrMessage HandleSetAttr(ServerSession session, TsetattrMessage request)
    {
        if (ReadOnly)
        {
            throw new P9Exception(P9Errno.EROFS);
        }

        FidState fid = GetRequiredFid(session, request.Fid);
        bool isDir = Directory.Exists(fid.FullPath);
        if (!isDir && !File.Exists(fid.FullPath))
        {
            throw new P9Exception(P9Errno.ENOENT);
        }

        if (fid.OpenFileStream is { CanWrite: true })
        {
            fid.OpenFileStream.Flush();
        }

        uint valid = request.Attr.Valid;

        if ((valid & P9SetattrMask.Size) != 0)
        {
            if (isDir)
            {
                throw new P9Exception(P9Errno.EISDIR);
            }

            if (fid.OpenFileStream is { CanWrite: true })
            {
                fid.OpenFileStream.SetLength(checked((long)request.Attr.Size));
                fid.OpenFileStream.Flush();
            }
            else
            {
                using var fs = new FileStream(
                    fid.FullPath,
                    FileMode.Open,
                    FileAccess.Write,
                    FileShare.ReadWrite | FileShare.Delete);
                fs.SetLength(checked((long)request.Attr.Size));
            }
        }

        if ((valid & P9SetattrMask.Mode) != 0 && !isDir)
        {
            FileAttributes attributes = File.GetAttributes(fid.FullPath);
            bool ownerWritable = (request.Attr.Mode & 0x80u) != 0;
            FileAttributes updated = ownerWritable
                ? attributes & ~FileAttributes.ReadOnly
                : attributes | FileAttributes.ReadOnly;

            if (updated != attributes)
            {
                File.SetAttributes(fid.FullPath, updated);
            }
        }

        if ((valid & P9SetattrMask.Atime) != 0)
        {
            DateTime accessTimeUtc = (valid & P9SetattrMask.AtimeSet) != 0
                ? FromUnixTimestamp(request.Attr.AtimeSec, request.Attr.AtimeNsec)
                : DateTime.UtcNow;

            if (isDir)
            {
                Directory.SetLastAccessTimeUtc(fid.FullPath, accessTimeUtc);
            }
            else
            {
                File.SetLastAccessTimeUtc(fid.FullPath, accessTimeUtc);
            }
        }

        if ((valid & P9SetattrMask.Mtime) != 0)
        {
            DateTime writeTimeUtc = (valid & P9SetattrMask.MtimeSet) != 0
                ? FromUnixTimestamp(request.Attr.MtimeSec, request.Attr.MtimeNsec)
                : DateTime.UtcNow;

            if (isDir)
            {
                Directory.SetLastWriteTimeUtc(fid.FullPath, writeTimeUtc);
            }
            else
            {
                File.SetLastWriteTimeUtc(fid.FullPath, writeTimeUtc);
            }
        }

        return new RsetattrMessage(request.Tag);
    }

    private RreaddirMessage HandleReadDir(ServerSession session, TreaddirMessage request)
    {
        FidState fid = GetRequiredFid(session, request.Fid);
        if (!fid.IsOpen)
        {
            throw new P9Exception(P9Errno.EBADF);
        }

        if (!Directory.Exists(fid.FullPath))
        {
            throw new P9Exception(P9Errno.ENOTDIR);
        }

        if (request.Offset == 0 || fid.CachedDirEntries is null)
        {
            fid.CachedDirEntries = BuildDirectorySnapshot(session, fid.FullPath);
        }

        List<P9DirEntry> snapshot = fid.CachedDirEntries;
        if (request.Offset >= (ulong)snapshot.Count)
        {
            return new RreaddirMessage(request.Tag, []);
        }

        int maxBytes = (int)Math.Min(
            request.Count,
            Math.Max(0u, session.NegotiatedMSize - (uint)(Plan9Protocol.HeaderSize + sizeof(uint))));

        var batch = new List<P9DirEntry>();
        int usedBytes = 0;

        for (int i = (int)request.Offset; i < snapshot.Count; i++)
        {
            P9DirEntry entry = snapshot[i];
            int entrySize = Plan9Protocol.GetDirEntryEncodedSize(entry);
            if (usedBytes + entrySize > maxBytes)
            {
                break;
            }

            batch.Add(entry);
            usedBytes += entrySize;
        }

        return new RreaddirMessage(request.Tag, batch);
    }

    private RmkdirMessage HandleMkDir(ServerSession session, TmkdirMessage request)
    {
        if (ReadOnly)
        {
            throw new P9Exception(P9Errno.EROFS);
        }

        FidState dirFid = GetRequiredFid(session, request.DirFid);
        if (!Directory.Exists(dirFid.FullPath))
        {
            throw new P9Exception(P9Errno.ENOTDIR);
        }

        if (string.Equals(request.Name, ".", StringComparison.Ordinal)
            || string.Equals(request.Name, "..", StringComparison.Ordinal))
        {
            throw new P9Exception(P9Errno.EEXIST);
        }

        string targetPath = ResolveChildPath(dirFid.FullPath, request.Name);
        if (Directory.Exists(targetPath) || File.Exists(targetPath))
        {
            throw new P9Exception(P9Errno.EEXIST);
        }

        _ = Directory.CreateDirectory(targetPath);
        return new RmkdirMessage(request.Tag, BuildQid(session, targetPath, isDirectory: true));
    }

    private RunlinkatMessage HandleUnlinkAt(ServerSession session, TunlinkatMessage request)
    {
        if (ReadOnly)
        {
            throw new P9Exception(P9Errno.EROFS);
        }

        FidState dirFid = GetRequiredFid(session, request.DirFid);
        if (!Directory.Exists(dirFid.FullPath))
        {
            throw new P9Exception(P9Errno.ENOTDIR);
        }

        if (string.Equals(request.Name, ".", StringComparison.Ordinal)
            || string.Equals(request.Name, "..", StringComparison.Ordinal))
        {
            throw new P9Exception(P9Errno.EINVAL);
        }

        string targetPath = ResolveChildPath(dirFid.FullPath, request.Name);
        bool removeDirectory = (request.Flags & P9UnlinkFlags.AT_REMOVEDIR) != 0;

        if (removeDirectory)
        {
            if (File.Exists(targetPath))
            {
                throw new P9Exception(P9Errno.ENOTDIR);
            }

            if (!Directory.Exists(targetPath))
            {
                throw new P9Exception(P9Errno.ENOENT);
            }

            if (Directory.EnumerateFileSystemEntries(targetPath).Any())
            {
                throw new P9Exception(P9Errno.ENOTEMPTY);
            }

            Directory.Delete(targetPath, recursive: false);
        }
        else
        {
            if (Directory.Exists(targetPath))
            {
                throw new P9Exception(P9Errno.EISDIR);
            }

            if (!File.Exists(targetPath))
            {
                throw new P9Exception(P9Errno.ENOENT);
            }

            File.Delete(targetPath);
        }

        return new RunlinkatMessage(request.Tag);
    }

    private RrenameatMessage HandleRenameAt(ServerSession session, TrenameatMessage request)
    {
        if (ReadOnly)
        {
            throw new P9Exception(P9Errno.EROFS);
        }

        FidState oldDir = GetRequiredFid(session, request.OldDirFid);
        FidState newDir = GetRequiredFid(session, request.NewDirFid);
        if (!Directory.Exists(oldDir.FullPath) || !Directory.Exists(newDir.FullPath))
        {
            throw new P9Exception(P9Errno.ENOTDIR);
        }

        if (string.Equals(request.OldName, ".", StringComparison.Ordinal)
            || string.Equals(request.OldName, "..", StringComparison.Ordinal)
            || string.Equals(request.NewName, ".", StringComparison.Ordinal)
            || string.Equals(request.NewName, "..", StringComparison.Ordinal))
        {
            throw new P9Exception(P9Errno.EINVAL);
        }

        string sourcePath = ResolveChildPath(oldDir.FullPath, request.OldName);
        string destinationPath = ResolveChildPath(newDir.FullPath, request.NewName);

        if (Directory.Exists(sourcePath))
        {
            if (File.Exists(destinationPath))
            {
                throw new P9Exception(P9Errno.ENOTDIR);
            }

            Directory.Move(sourcePath, destinationPath);
        }
        else if (File.Exists(sourcePath))
        {
            if (Directory.Exists(destinationPath))
            {
                throw new P9Exception(P9Errno.EISDIR);
            }

            File.Move(sourcePath, destinationPath, overwrite: true);
        }
        else
        {
            throw new P9Exception(P9Errno.ENOENT);
        }

        return new RrenameatMessage(request.Tag);
    }

    private RstatfsMessage HandleStatFs(ServerSession session, TstatfsMessage request)
    {
        FidState fid = GetRequiredFid(session, request.Fid);
        string? root = Path.GetPathRoot(fid.FullPath);

        ulong totalBlocks = 1024ul * 1024ul;
        ulong freeBlocks = 512ul * 1024ul;
        ulong availableBlocks = freeBlocks;

        if (!string.IsNullOrEmpty(root))
        {
            try
            {
                var drive = new DriveInfo(root);
                if (drive.IsReady)
                {
                    totalBlocks = (ulong)drive.TotalSize / DefaultBlockSize;
                    freeBlocks = (ulong)drive.TotalFreeSpace / DefaultBlockSize;
                    availableBlocks = (ulong)drive.AvailableFreeSpace / DefaultBlockSize;
                }
            }
            catch (IOException)
            {
                // Keep default synthetic capacity values if DriveInfo is unavailable for UNC/virtual roots.
            }
            catch (ArgumentException)
            {
                // Keep default synthetic capacity values if root is not a standard drive letter.
            }
        }

        var statFs = new P9StatFs(
            Type: V9FsMagic,
            BlockSize: DefaultBlockSize,
            Blocks: totalBlocks,
            BlocksFree: freeBlocks,
            BlocksAvailable: availableBlocks,
            Files: 1_000_000ul,
            FilesFree: 900_000ul,
            FsId: session.GetOrCreateInode(_rootDirectory),
            NameLen: MaxFileNameLength);

        return new RstatfsMessage(request.Tag, statFs);
    }

    private static RfsyncMessage HandleFsync(ServerSession session, TfsyncMessage request)
    {
        FidState fid = GetRequiredFid(session, request.Fid);
        if (fid.OpenFileStream is { CanWrite: true })
        {
            fid.OpenFileStream.Flush(flushToDisk: true);
        }

        return new RfsyncMessage(request.Tag);
    }

    private static RclunkMessage HandleClunk(ServerSession session, TclunkMessage request)
    {
        if (!session.Fids.Remove(request.Fid, out FidState? state))
        {
            throw new P9Exception(P9Errno.ENOENT);
        }

        state.Dispose();
        return new RclunkMessage(request.Tag);
    }

    private List<P9DirEntry> BuildDirectorySnapshot(ServerSession session, string directoryPath)
    {
        var entries = new List<P9DirEntry>();
        string parentPath = string.Equals(directoryPath, _rootDirectory, StringComparison.OrdinalIgnoreCase)
            ? _rootDirectory
            : Directory.GetParent(directoryPath)?.FullName ?? _rootDirectory;

        if (!IsWithinRoot(parentPath))
        {
            parentPath = _rootDirectory;
        }

        entries.Add(new P9DirEntry(BuildQid(session, directoryPath, isDirectory: true), 1ul, P9DirEntryType.Dir, "."));
        entries.Add(new P9DirEntry(BuildQid(session, parentPath, isDirectory: true), 2ul, P9DirEntryType.Dir, ".."));

        string[] children = Directory.GetFileSystemEntries(directoryPath);
        Array.Sort(children, StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < children.Length; i++)
        {
            string childPath = children[i];
            bool isDir = Directory.Exists(childPath);
            string name = Path.GetFileName(childPath);
            ulong nextOffset = (ulong)(entries.Count + 1);
            entries.Add(new P9DirEntry(
                BuildQid(session, childPath, isDir),
                nextOffset,
                isDir ? P9DirEntryType.Dir : P9DirEntryType.Reg,
                name));
        }

        return entries;
    }

    private string ResolveChildPath(string parentPath, string segment)
    {
        if (string.IsNullOrEmpty(segment)
            || segment.Contains('/', StringComparison.Ordinal)
            || segment.Contains('\\', StringComparison.Ordinal)
            || segment.Contains('\0', StringComparison.Ordinal)
            || segment.Contains(':', StringComparison.Ordinal))
        {
            throw new P9Exception(P9Errno.EINVAL);
        }

        if (string.Equals(segment, ".", StringComparison.Ordinal))
        {
            return parentPath;
        }

        if (string.Equals(segment, "..", StringComparison.Ordinal))
        {
            if (string.Equals(parentPath, _rootDirectory, StringComparison.OrdinalIgnoreCase))
            {
                return _rootDirectory;
            }

            string? parent = Directory.GetParent(parentPath)?.FullName;
            if (parent is null || !IsWithinRoot(parent))
            {
                return _rootDirectory;
            }

            return Path.TrimEndingDirectorySeparator(parent);
        }

        string combined = Path.TrimEndingDirectorySeparator(Path.GetFullPath(Path.Combine(parentPath, segment)));
        if (!IsWithinRoot(combined))
        {
            throw new P9Exception(P9Errno.EACCES);
        }

        return combined;
    }

    private bool IsWithinRoot(string fullPath)
    {
        return string.Equals(fullPath, _rootDirectory, StringComparison.OrdinalIgnoreCase)
            || fullPath.StartsWith(_rootDirectoryPrefix, StringComparison.OrdinalIgnoreCase);
    }

    private static FidState GetRequiredFid(ServerSession session, uint fid)
    {
        if (!session.Fids.TryGetValue(fid, out FidState? state))
        {
            throw new P9Exception(P9Errno.ENOENT);
        }

        return state;
    }

    private static P9Qid BuildQid(ServerSession session, string fullPath, bool isDirectory, ulong? versionHint = null)
    {
        ulong inode = session.GetOrCreateInode(fullPath);
        uint version = versionHint.HasValue
            ? (uint)(versionHint.Value & 0xFFFFFFFFul)
            : 0u;
        return new P9Qid(isDirectory ? P9QidType.Dir : P9QidType.File, version, inode);
    }

    private static (ulong Seconds, ulong Nanoseconds) ToUnixTimestamp(DateTime utcTime)
    {
        if (utcTime <= DateTime.UnixEpoch)
        {
            return (0ul, 0ul);
        }

        long ticks = utcTime.Ticks - DateTime.UnixEpoch.Ticks;
        ulong seconds = (ulong)(ticks / TimeSpan.TicksPerSecond);
        ulong nanoseconds = (ulong)((ticks % TimeSpan.TicksPerSecond) * 100L);
        return (seconds, nanoseconds);
    }

    private static DateTime FromUnixTimestamp(ulong seconds, ulong nanoseconds)
    {
        ulong extraSeconds = nanoseconds / 1_000_000_000ul;
        ulong remNanoseconds = nanoseconds % 1_000_000_000ul;
        ulong totalSeconds = seconds + extraSeconds;

        const ulong MaxUnixSeconds = 253_402_300_799ul;
        if (totalSeconds >= MaxUnixSeconds)
        {
            return DateTime.MaxValue;
        }

        long ticks = (long)(totalSeconds * (ulong)TimeSpan.TicksPerSecond) + (long)(remNanoseconds / 100ul);
        return new DateTime(DateTime.UnixEpoch.Ticks + ticks, DateTimeKind.Utc);
    }
}
