using System.Buffers;
using System.Buffers.Binary;

namespace Sandvisor.Core.Protocols;

public readonly record struct P9VersionResult(uint MSize, string Version);

public sealed record P9WalkResult(uint NewFid, IReadOnlyList<P9Qid> Qids);

public readonly record struct P9OpenResult(P9Qid Qid, uint IoUnit);

public sealed class Plan9Client : IDisposable, IAsyncDisposable
{
    private const int ReadReplyHeaderOverhead = Plan9Protocol.HeaderSize + sizeof(uint);
    private const int WriteRequestHeaderOverhead = Plan9Protocol.HeaderSize + sizeof(uint) + sizeof(ulong) + sizeof(uint);

    private readonly Stream _stream;
    private readonly bool _leaveOpen;
    private readonly SemaphoreSlim _rpcLock = new(1, 1);
    private readonly byte[] _readHeaderBuffer = new byte[ReadReplyHeaderOverhead];

    private uint _negotiatedMSize = Plan9Protocol.DefaultMSize;
    private string _negotiatedVersion = Plan9Protocol.ProtocolVersion;
    private uint _nextFid;
    private ushort _nextTag;
    private int _disposed;

    public Plan9Client(Stream stream, bool leaveOpen = false)
    {
        ArgumentNullException.ThrowIfNull(stream);
        _stream = stream;
        _leaveOpen = leaveOpen;
    }

    public uint NegotiatedMSize => Volatile.Read(ref _negotiatedMSize);

    public string NegotiatedVersion => _negotiatedVersion;

    public async Task<P9VersionResult> NegotiateVersionAsync(
        uint msize = Plan9Protocol.DefaultMSize,
        string version = Plan9Protocol.ProtocolVersion,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(msize, 4096u);
        ArgumentException.ThrowIfNullOrWhiteSpace(version);

        var request = new TversionMessage(Plan9Protocol.NoTag, msize, version);
        RversionMessage response = await SendRpcAsync<RversionMessage>(
            request,
            useNoTag: true,
            cancellationToken).ConfigureAwait(false);

        if (string.Equals(response.Version, "unknown", StringComparison.OrdinalIgnoreCase))
        {
            throw new NotSupportedException($"9P server rejected protocol version '{version}'.");
        }

        Volatile.Write(ref _negotiatedMSize, response.MSize);
        _negotiatedVersion = response.Version;
        return new P9VersionResult(response.MSize, response.Version);
    }

    public Task<uint> AttachAsync(
        string aname,
        uint nUname = 0,
        CancellationToken cancellationToken = default)
    {
        return AttachAsync(aname, string.Empty, nUname, cancellationToken);
    }

    public async Task<uint> AttachAsync(
        string aname,
        string uname,
        uint nUname = 0,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(aname);
        ArgumentNullException.ThrowIfNull(uname);

        uint rootFid = AllocateFid();
        var request = new TattachMessage(0, rootFid, Plan9Protocol.NoFid, uname, aname, nUname);
        _ = await SendRpcAsync<RattachMessage>(request, useNoTag: false, cancellationToken).ConfigureAwait(false);
        return rootFid;
    }

    public Task<P9WalkResult> WalkAsync(
        uint fid,
        ReadOnlySpan<string> pathSegments,
        CancellationToken cancellationToken = default)
    {
        string[] segments = pathSegments.Length == 0 ? [] : pathSegments.ToArray();
        return WalkCoreAsync(fid, segments, cancellationToken);
    }

    public async Task<P9OpenResult> OpenAsync(
        uint fid,
        uint flags,
        CancellationToken cancellationToken = default)
    {
        var request = new TlopenMessage(0, fid, flags);
        RlopenMessage response = await SendRpcAsync<RlopenMessage>(request, useNoTag: false, cancellationToken)
            .ConfigureAwait(false);
        return new P9OpenResult(response.Qid, response.IoUnit);
    }

    public async Task<P9OpenResult> CreateAsync(
        uint dirFid,
        string name,
        uint flags,
        uint mode,
        uint gid = 0,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);

        var request = new TlcreateMessage(0, dirFid, name, flags, mode, gid);
        RlcreateMessage response = await SendRpcAsync<RlcreateMessage>(request, useNoTag: false, cancellationToken)
            .ConfigureAwait(false);
        return new P9OpenResult(response.Qid, response.IoUnit);
    }

    public async Task<uint> ReadIntoAsync(
        uint fid,
        ulong offset,
        Memory<byte> destination,
        CancellationToken cancellationToken = default)
    {
        if (destination.IsEmpty)
        {
            return 0;
        }

        uint maxPayload = Math.Max(1u, NegotiatedMSize - ReadReplyHeaderOverhead);
        int totalRead = 0;
        ulong currentOffset = offset;

        while (totalRead < destination.Length)
        {
            int chunkSize = (int)Math.Min((uint)(destination.Length - totalRead), maxPayload);
            uint bytesReadNow = await ReadChunkDirectAsync(
                fid,
                currentOffset,
                destination.Slice(totalRead, chunkSize),
                cancellationToken).ConfigureAwait(false);

            if (bytesReadNow == 0)
            {
                break;
            }

            totalRead += (int)bytesReadNow;
            currentOffset += bytesReadNow;

            if (bytesReadNow < (uint)chunkSize)
            {
                break;
            }
        }

        return (uint)totalRead;
    }

    public async Task<byte[]> ReadAsync(
        uint fid,
        ulong offset,
        uint count,
        CancellationToken cancellationToken = default)
    {
        if (count == 0)
        {
            return [];
        }

        uint maxPayload = Math.Max(1u, NegotiatedMSize - ReadReplyHeaderOverhead);
        if (count <= maxPayload)
        {
            var singleRequest = new TreadMessage(0, fid, offset, count);
            RreadMessage singleResponse = await SendRpcAsync<RreadMessage>(
                singleRequest,
                useNoTag: false,
                cancellationToken).ConfigureAwait(false);
            return singleResponse.Data.ToArray();
        }

        using var accumulator = new MemoryStream((int)Math.Min(count, 1024u * 1024u));
        ulong currentOffset = offset;
        uint remaining = count;

        while (remaining > 0)
        {
            uint chunk = Math.Min(remaining, maxPayload);
            var chunkRequest = new TreadMessage(0, fid, currentOffset, chunk);
            RreadMessage chunkResponse = await SendRpcAsync<RreadMessage>(
                chunkRequest,
                useNoTag: false,
                cancellationToken).ConfigureAwait(false);

            if (chunkResponse.Data.IsEmpty)
            {
                break;
            }

            await accumulator.WriteAsync(chunkResponse.Data, cancellationToken).ConfigureAwait(false);
            uint bytesRead = (uint)chunkResponse.Data.Length;
            currentOffset += bytesRead;
            remaining -= bytesRead;

            if (bytesRead < chunk)
            {
                break;
            }
        }

        return accumulator.ToArray();
    }

    public async Task<uint> WriteAsync(
        uint fid,
        ulong offset,
        ReadOnlyMemory<byte> data,
        CancellationToken cancellationToken = default)
    {
        if (data.IsEmpty)
        {
            return 0;
        }

        int maxPayload = (int)Math.Max(1u, NegotiatedMSize - WriteRequestHeaderOverhead);
        int writtenTotal = 0;
        ulong currentOffset = offset;

        while (writtenTotal < data.Length)
        {
            int chunkSize = Math.Min(data.Length - writtenTotal, maxPayload);
            ReadOnlyMemory<byte> slice = data.Slice(writtenTotal, chunkSize);
            var request = new TwriteMessage(0, fid, currentOffset, slice);
            RwriteMessage response = await SendRpcAsync<RwriteMessage>(request, useNoTag: false, cancellationToken)
                .ConfigureAwait(false);

            if (response.Count == 0)
            {
                break;
            }

            int writtenNow = checked((int)Math.Min(response.Count, (uint)chunkSize));
            writtenTotal += writtenNow;
            currentOffset += (ulong)writtenNow;

            if (writtenNow < chunkSize)
            {
                break;
            }
        }

        return (uint)writtenTotal;
    }

    public async Task<P9StatAttr> GetAttrAsync(
        uint fid,
        ulong requestMask = P9GetattrMask.Basic,
        CancellationToken cancellationToken = default)
    {
        var request = new TgetattrMessage(0, fid, requestMask);
        RgetattrMessage response = await SendRpcAsync<RgetattrMessage>(request, useNoTag: false, cancellationToken)
            .ConfigureAwait(false);
        return response.Attr;
    }

    public async Task SetAttrAsync(
        uint fid,
        P9SetAttrRequest attr,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(attr);

        var request = new TsetattrMessage(0, fid, attr);
        _ = await SendRpcAsync<RsetattrMessage>(request, useNoTag: false, cancellationToken).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<P9DirEntry>> ReadDirAsync(
        uint fid,
        ulong offset,
        uint count,
        CancellationToken cancellationToken = default)
    {
        uint maxPayload = Math.Max(1u, NegotiatedMSize - ReadReplyHeaderOverhead);
        uint clampedCount = Math.Min(count, maxPayload);

        var request = new TreaddirMessage(0, fid, offset, clampedCount);
        RreaddirMessage response = await SendRpcAsync<RreaddirMessage>(request, useNoTag: false, cancellationToken)
            .ConfigureAwait(false);
        return response.Entries;
    }

    public async Task<P9Qid> MkDirAsync(
        uint dirFid,
        string name,
        uint mode,
        uint gid = 0,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);

        var request = new TmkdirMessage(0, dirFid, name, mode, gid);
        RmkdirMessage response = await SendRpcAsync<RmkdirMessage>(request, useNoTag: false, cancellationToken)
            .ConfigureAwait(false);
        return response.Qid;
    }

    public async Task UnlinkAtAsync(
        uint dirFid,
        string name,
        uint flags = 0,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);

        var request = new TunlinkatMessage(0, dirFid, name, flags);
        _ = await SendRpcAsync<RunlinkatMessage>(request, useNoTag: false, cancellationToken).ConfigureAwait(false);
    }

    public async Task RenameAtAsync(
        uint oldDirFid,
        string oldName,
        uint newDirFid,
        string newName,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(oldName);
        ArgumentException.ThrowIfNullOrEmpty(newName);

        var request = new TrenameatMessage(0, oldDirFid, oldName, newDirFid, newName);
        _ = await SendRpcAsync<RrenameatMessage>(request, useNoTag: false, cancellationToken).ConfigureAwait(false);
    }

    public async Task<P9StatFs> StatFsAsync(uint fid, CancellationToken cancellationToken = default)
    {
        var request = new TstatfsMessage(0, fid);
        RstatfsMessage response = await SendRpcAsync<RstatfsMessage>(request, useNoTag: false, cancellationToken)
            .ConfigureAwait(false);
        return response.StatFs;
    }

    public async Task FsyncAsync(uint fid, uint dataSync = 0, CancellationToken cancellationToken = default)
    {
        var request = new TfsyncMessage(0, fid, dataSync);
        _ = await SendRpcAsync<RfsyncMessage>(request, useNoTag: false, cancellationToken).ConfigureAwait(false);
    }

    public async Task FlushAsync(ushort oldTag, CancellationToken cancellationToken = default)
    {
        var request = new TflushMessage(0, oldTag);
        _ = await SendRpcAsync<RflushMessage>(request, useNoTag: false, cancellationToken).ConfigureAwait(false);
    }

    public async Task ClunkAsync(uint fid, CancellationToken cancellationToken = default)
    {
        var request = new TclunkMessage(0, fid);
        _ = await SendRpcAsync<RclunkMessage>(request, useNoTag: false, cancellationToken).ConfigureAwait(false);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _rpcLock.Dispose();
        if (!_leaveOpen)
        {
            _stream.Dispose();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _rpcLock.Dispose();
        if (!_leaveOpen)
        {
            await _stream.DisposeAsync().ConfigureAwait(false);
        }
    }

    private async Task<P9WalkResult> WalkCoreAsync(
        uint fid,
        string[] segments,
        CancellationToken cancellationToken)
    {
        if (segments.Length == 0)
        {
            uint clonedFid = AllocateFid();
            var cloneRequest = new TwalkMessage(0, fid, clonedFid, []);
            RwalkMessage cloneResponse = await SendRpcAsync<RwalkMessage>(
                cloneRequest,
                useNoTag: false,
                cancellationToken).ConfigureAwait(false);
            return new P9WalkResult(clonedFid, cloneResponse.Qids);
        }

        var collectedQids = new List<P9Qid>(segments.Length);
        uint currentFid = fid;
        bool ownsCurrentFid = false;
        int offset = 0;

        try
        {
            while (offset < segments.Length)
            {
                int batchSize = Math.Min(Plan9Protocol.MaxWalkElements, segments.Length - offset);
                string[] batch = offset == 0 && batchSize == segments.Length
                    ? segments
                    : segments[offset..(offset + batchSize)];

                uint targetFid = AllocateFid();
                var request = new TwalkMessage(0, currentFid, targetFid, batch);
                RwalkMessage response = await SendRpcAsync<RwalkMessage>(
                    request,
                    useNoTag: false,
                    cancellationToken).ConfigureAwait(false);

                if (response.Qids.Count < batch.Length)
                {
                    throw new P9Exception(
                        P9Errno.ENOENT,
                        $"9P walk failed at segment '{batch[response.Qids.Count]}': {P9Errno.Describe(P9Errno.ENOENT)}.");
                }

                collectedQids.AddRange(response.Qids);

                if (ownsCurrentFid)
                {
                    await ClunkAsync(currentFid, cancellationToken).ConfigureAwait(false);
                }

                currentFid = targetFid;
                ownsCurrentFid = true;
                offset += batchSize;
            }

            return new P9WalkResult(currentFid, collectedQids);
        }
        catch
        {
            if (ownsCurrentFid)
            {
                try
                {
                    await ClunkAsync(currentFid, CancellationToken.None).ConfigureAwait(false);
                }
                catch (IOException)
                {
                    // Best-effort cleanup of intermediate fid after walk failure.
                }
            }

            throw;
        }
    }

    private async Task<uint> ReadChunkDirectAsync(
        uint fid,
        ulong offset,
        Memory<byte> destination,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        await _rpcLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            ushort tag = AllocateTagLocked();
            var request = new TreadMessage(tag, fid, offset, (uint)destination.Length);
            await Plan9Protocol.WriteMessageAsync(_stream, request, cancellationToken).ConfigureAwait(false);

            uint maxReadSize = Math.Max(NegotiatedMSize, Plan9Protocol.DefaultMSize);
            while (true)
            {
                int firstRead = await _stream
                    .ReadAsync(_readHeaderBuffer.AsMemory(0, Plan9Protocol.HeaderSize), cancellationToken)
                    .ConfigureAwait(false);

                if (firstRead == 0)
                {
                    throw new EndOfStreamException("9P2000.L connection closed while awaiting Rread response.");
                }

                if (firstRead < Plan9Protocol.HeaderSize)
                {
                    await _stream
                        .ReadExactlyAsync(
                            _readHeaderBuffer.AsMemory(firstRead, Plan9Protocol.HeaderSize - firstRead),
                            cancellationToken)
                        .ConfigureAwait(false);
                }

                uint wireSize = BinaryPrimitives.ReadUInt32LittleEndian(_readHeaderBuffer.AsSpan(0, sizeof(uint)));
                if (wireSize < Plan9Protocol.HeaderSize || wireSize > maxReadSize)
                {
                    throw new InvalidDataException(
                        $"Invalid 9P message size {wireSize} (valid range {Plan9Protocol.HeaderSize}..{maxReadSize}).");
                }

                var messageType = (P9MessageType)_readHeaderBuffer[sizeof(uint)];
                ushort responseTag = BinaryPrimitives.ReadUInt16LittleEndian(
                    _readHeaderBuffer.AsSpan(sizeof(uint) + sizeof(byte), sizeof(ushort)));
                int bodyRemaining = (int)(wireSize - Plan9Protocol.HeaderSize);

                if (responseTag != tag)
                {
                    await DrainBytesAsync(bodyRemaining, cancellationToken).ConfigureAwait(false);
                    continue;
                }

                if (messageType == P9MessageType.Rlerror)
                {
                    if (bodyRemaining < sizeof(uint))
                    {
                        await DrainBytesAsync(bodyRemaining, cancellationToken).ConfigureAwait(false);
                        throw new InvalidDataException("Truncated 9P Rlerror response.");
                    }

                    await _stream
                        .ReadExactlyAsync(
                            _readHeaderBuffer.AsMemory(Plan9Protocol.HeaderSize, sizeof(uint)),
                            cancellationToken)
                        .ConfigureAwait(false);

                    if (bodyRemaining > sizeof(uint))
                    {
                        await DrainBytesAsync(bodyRemaining - sizeof(uint), cancellationToken).ConfigureAwait(false);
                    }

                    uint errno = BinaryPrimitives.ReadUInt32LittleEndian(
                        _readHeaderBuffer.AsSpan(Plan9Protocol.HeaderSize, sizeof(uint)));
                    throw new P9Exception(errno);
                }

                if (messageType != P9MessageType.Rread)
                {
                    await DrainBytesAsync(bodyRemaining, cancellationToken).ConfigureAwait(false);
                    throw new InvalidDataException(
                        $"Unexpected 9P response type {messageType} for request {P9MessageType.Tread} (expected {nameof(RreadMessage)}).");
                }

                if (bodyRemaining < sizeof(uint))
                {
                    await DrainBytesAsync(bodyRemaining, cancellationToken).ConfigureAwait(false);
                    throw new InvalidDataException("Truncated 9P Rread response header.");
                }

                await _stream
                    .ReadExactlyAsync(
                        _readHeaderBuffer.AsMemory(Plan9Protocol.HeaderSize, sizeof(uint)),
                        cancellationToken)
                    .ConfigureAwait(false);

                uint dataCount = BinaryPrimitives.ReadUInt32LittleEndian(
                    _readHeaderBuffer.AsSpan(Plan9Protocol.HeaderSize, sizeof(uint)));
                int payloadRemaining = bodyRemaining - sizeof(uint);
                if (dataCount > (uint)payloadRemaining || dataCount > (uint)destination.Length)
                {
                    await DrainBytesAsync(payloadRemaining, cancellationToken).ConfigureAwait(false);
                    throw new InvalidDataException(
                        $"9P Rread payload length {dataCount} exceeds frame payload ({payloadRemaining}) or destination ({destination.Length}).");
                }

                if (dataCount > 0)
                {
                    await _stream
                        .ReadExactlyAsync(destination[..(int)dataCount], cancellationToken)
                        .ConfigureAwait(false);
                }

                int trailing = payloadRemaining - (int)dataCount;
                if (trailing > 0)
                {
                    await DrainBytesAsync(trailing, cancellationToken).ConfigureAwait(false);
                }

                return dataCount;
            }
        }
        finally
        {
            _rpcLock.Release();
        }
    }

    private async Task DrainBytesAsync(int byteCount, CancellationToken cancellationToken)
    {
        if (byteCount <= 0)
        {
            return;
        }

        int scratchSize = Math.Min(byteCount, 4096);
        byte[] scratch = ArrayPool<byte>.Shared.Rent(scratchSize);
        try
        {
            int remaining = byteCount;
            while (remaining > 0)
            {
                int toRead = Math.Min(remaining, scratchSize);
                await _stream.ReadExactlyAsync(scratch.AsMemory(0, toRead), cancellationToken).ConfigureAwait(false);
                remaining -= toRead;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(scratch);
        }
    }

    private async Task<TResponse> SendRpcAsync<TResponse>(
        P9Message request,
        bool useNoTag,
        CancellationToken cancellationToken)
        where TResponse : P9Message
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        await _rpcLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            ushort tag = useNoTag ? Plan9Protocol.NoTag : AllocateTagLocked();
            P9Message taggedRequest = request.Tag == tag ? request : request with { Tag = tag };

            await Plan9Protocol.WriteMessageAsync(_stream, taggedRequest, cancellationToken).ConfigureAwait(false);

            uint maxReadSize = Math.Max(NegotiatedMSize, Plan9Protocol.DefaultMSize);
            while (true)
            {
                P9Message? response = await Plan9Protocol.ReadMessageAsync(_stream, maxReadSize, cancellationToken)
                    .ConfigureAwait(false);

                if (response is null)
                {
                    throw new EndOfStreamException("9P2000.L connection closed while awaiting response.");
                }

                if (response.Tag != tag)
                {
                    continue;
                }

                if (response is RlerrorMessage error)
                {
                    throw new P9Exception(error.ErrorCode);
                }

                if (response is TResponse typedResponse)
                {
                    return typedResponse;
                }

                throw new InvalidDataException(
                    $"Unexpected 9P response type {response.Type} for request {taggedRequest.Type} (expected {typeof(TResponse).Name}).");
            }
        }
        finally
        {
            _rpcLock.Release();
        }
    }

    private uint AllocateFid()
    {
        while (true)
        {
            uint candidate = Interlocked.Increment(ref _nextFid);
            if (candidate != Plan9Protocol.NoFid)
            {
                return candidate;
            }
        }
    }

    private ushort AllocateTagLocked()
    {
        _nextTag++;
        if (_nextTag == 0 || _nextTag == Plan9Protocol.NoTag)
        {
            _nextTag = 1;
        }

        return _nextTag;
    }
}
