using Microsoft.Win32.SafeHandles;

namespace Sandvisor.Core.Storage;

/// <summary>Reads a file from its clusters through the volume handle, which stays owned by the volume reader.</summary>
internal sealed class NtfsExtentStream(SafeFileHandle volume, int bytesPerSector, NtfsDataLocation location) : Stream
{
    private const int MinBufferBytes = 64 * 1024;

    // Volume reads have to start and end at a sector.
    private readonly byte[] _buffer = new byte[Math.Max(MinBufferBytes, bytesPerSector)];
    private long _bufferFileOffset;
    private int _bufferedBytes;
    private int _extentIndex;
    private long _position;

    public override bool CanRead => true;

    public override bool CanSeek => true;

    public override bool CanWrite => false;

    public override long Length => location.Length;

    public override long Position
    {
        get => _position;
        set
        {
            ArgumentOutOfRangeException.ThrowIfNegative(value);
            _position = value;
        }
    }

    /// <summary>
    /// Fills the buffer unless the file ends, like a normal file does. Callers check headers in their first read,
    /// so a fragmented file must not return less.
    /// </summary>
    public override int Read(Span<byte> buffer)
    {
        int total = 0;
        while (total < buffer.Length)
        {
            int read = ReadNext(buffer[total..]);
            if (read == 0)
            {
                break;
            }

            total += read;
        }

        return total;
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override long Seek(long offset, SeekOrigin origin)
    {
        Position = origin switch
        {
            SeekOrigin.Begin => offset,
            SeekOrigin.Current => _position + offset,
            SeekOrigin.End => location.Length + offset,
            _ => throw new ArgumentOutOfRangeException(nameof(origin)),
        };
        return _position;
    }

    public override void Flush()
    {
    }

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    private int ReadNext(Span<byte> buffer)
    {
        int count = (int)Math.Min(buffer.Length, Math.Max(0, location.Length - _position));
        if (count == 0)
        {
            return 0;
        }

        if (_position >= location.ValidLength)
        {
            buffer[..count].Clear();
            _position += count;
            return count;
        }

        long bufferIndex = _position - _bufferFileOffset;
        if (bufferIndex < 0 || bufferIndex >= _bufferedBytes)
        {
            FillBuffer();
            bufferIndex = _position - _bufferFileOffset;
        }

        count = (int)Math.Min(count, _bufferedBytes - bufferIndex);
        _buffer.AsSpan((int)bufferIndex, count).CopyTo(buffer);
        _position += count;
        return count;
    }

    private void FillBuffer()
    {
        NtfsExtent extent = FindExtent();
        long startInExtent = (_position - extent.FileOffset) / bytesPerSector * bytesPerSector;
        int count = (int)Math.Min(_buffer.Length, extent.Length - startInExtent);
        _bufferedBytes = 0;
        int read = RandomAccess.Read(volume, _buffer.AsSpan(0, count), extent.VolumeOffset + startInExtent);
        if (read != count)
        {
            throw new EndOfStreamException("The guest disk ended before the file's data.");
        }

        _bufferFileOffset = extent.FileOffset + startInExtent;
        // The last cluster can hold old data after the valid part of the file.
        _bufferedBytes = (int)Math.Min(read, location.ValidLength - _bufferFileOffset);
    }

    private NtfsExtent FindExtent()
    {
        IReadOnlyList<NtfsExtent> extents = location.Extents;
        if (_position < extents[_extentIndex].FileOffset)
        {
            _extentIndex = 0;
        }

        while (_position >= extents[_extentIndex].FileOffset + extents[_extentIndex].Length)
        {
            _extentIndex++;
        }

        return extents[_extentIndex];
    }
}
