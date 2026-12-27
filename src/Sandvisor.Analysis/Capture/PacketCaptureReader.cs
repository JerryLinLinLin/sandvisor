using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Sandvisor.Analysis;

/// <summary>Reads an already authorized capture. The caller supplies its run identity and owns the stream.
/// Only transport metadata leaves the parser. This does not validate checksums or determine process ownership.</summary>
public static class PacketCaptureReader
{
    private const int ByteLimit = 16 * 1024 * 1024;
    private const int PacketLimit = 50_000;
    private const int BlockLimit = 128 * 1024;
    private const uint SectionHeader = 0x0A0D0D0A;

    public static async Task<PacketCapture> ReadAsync(
        Stream source, Guid run, Guid epoch, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (!source.CanRead || run == Guid.Empty || epoch == Guid.Empty || run == epoch)
        {
            throw new ArgumentException("A readable capture and distinct run and epoch identifiers are required.");
        }

        using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] scratch = ArrayPool<byte>.Shared.Rent(BlockLimit);
        try
        {
            var reader = new Reader(source, scratch, digest, cancellationToken);
            return await reader.ReadAsync(run, epoch).ConfigureAwait(false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(scratch, clearArray: true);
        }
    }

    private readonly record struct CaptureInterface(ushort LinkType, uint SnapLength, ulong Units, long Offset);

    private sealed class Reader(Stream source, byte[] buffer, IncrementalHash digest, CancellationToken cancellationToken)
    {
        private readonly List<CapturedPacket> _packets = [];
        private readonly List<CaptureInterface> _interfaces = [];
        private int _bytes;
        private int _total;
        private bool _bigEndian;
        private bool _complete;
        private CaptureIssues _issues;

        internal async Task<PacketCapture> ReadAsync(Guid run, Guid epoch)
        {
            if (await FillAsync(0, 12).ConfigureAwait(false))
            {
                uint magic = UInt32At(0);
                if (magic == SectionHeader)
                {
                    await ReadPcapNgAsync().ConfigureAwait(false);
                }
                else
                {
                    await ReadPcapAsync(magic).ConfigureAwait(false);
                }
            }

            string? hash = _complete ? Convert.ToHexStringLower(digest.GetHashAndReset()) : null;
            return new PacketCapture(run, epoch, hash, _packets.AsReadOnly(), _total, _issues);
        }

        private async ValueTask<bool> FillAsync(int offset, int count, bool boundary = false)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (count > BlockLimit - offset)
            {
                return Stop(CaptureIssues.LimitExceeded);
            }

            // Probe one byte past the budget only to distinguish exact EOF from a longer stream.
            int size = Math.Min(count, ByteLimit - _bytes + 1);
            int n = await source.ReadAtLeastAsync(buffer.AsMemory(offset, size), size,
                throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false);
            if (boundary && n == 0)
            {
                _complete = true;
                return false;
            }

            _bytes += n;
            if (_bytes > ByteLimit || n != count)
            {
                return Stop(_bytes > ByteLimit ? CaptureIssues.LimitExceeded : CaptureIssues.Truncated);
            }

            digest.AppendData(buffer, offset, count);
            return true;
        }

        private async Task ReadPcapAsync(uint magic)
        {
            _bigEndian = magic is 0xD4C3B2A1 or 0x4D3CB2A1;
            if (!_bigEndian && magic is not (0xA1B2C3D4 or 0xA1B23C4D))
            {
                _issues |= CaptureIssues.Unsupported;
                return;
            }

            if (!await FillAsync(12, 12).ConfigureAwait(false))
            {
                return;
            }

            if (UInt16At(4) != 2 || UInt16At(6) != 4 || UInt32At(16) == 0)
            {
                _issues |= CaptureIssues.Malformed;
                return;
            }

            ulong units = magic is 0x4D3CB2A1 or 0xA1B23C4D ? 1_000_000_000UL : 1_000_000UL;
            var adapter = new CaptureInterface((ushort)(UInt32At(20) & 0xFFFF), UInt32At(16), units, 0);
            while (await FillAsync(0, 16, boundary: true).ConfigureAwait(false))
            {
                if (_total >= PacketLimit)
                {
                    _issues |= CaptureIssues.LimitExceeded;
                    return;
                }

                _total++;
                uint fraction = UInt32At(4);
                uint length = UInt32At(8);
                uint original = UInt32At(12);
                ulong timestamp = UInt32At(0) * units + fraction;
                if (fraction >= units || length == 0 || length > original || length > adapter.SnapLength)
                {
                    _issues |= CaptureIssues.Malformed;
                    return;
                }

                if (length > BlockLimit)
                {
                    _issues |= CaptureIssues.LimitExceeded;
                    return;
                }

                if (!await FillAsync(0, (int)length).ConfigureAwait(false))
                {
                    return;
                }

                Record(adapter, 0, timestamp, CaptureDirection.Unknown, buffer.AsSpan(0, (int)length), original);
            }
        }

        private async Task ReadPcapNgAsync()
        {
            _bigEndian = UInt32At(8) == 0x4D3C2B1A;
            if (UInt32At(8) != 0x1A2B3C4D)
            {
                _issues |= CaptureIssues.Malformed;
                return;
            }

            long sectionEnd = -1;
            int blocks = 0;
            do
            {
                uint type = UInt32At(0);
                uint length = UInt32At(4);
                if (length < 12 || length % 4 != 0 || (sectionEnd >= 0 && _bytes - 12L + length > sectionEnd))
                {
                    _issues |= CaptureIssues.Malformed;
                    return;
                }

                if (++blocks > 65_536 || length > BlockLimit || (type is 2 or 3 or 6 && _total >= PacketLimit))
                {
                    _issues |= CaptureIssues.LimitExceeded;
                    return;
                }

                if (!await FillAsync(12, (int)length - 12).ConfigureAwait(false))
                {
                    return;
                }

                int end = (int)length - 4;
                if (UInt32At(end) != length)
                {
                    _issues |= CaptureIssues.Malformed;
                    return;
                }

                if (type == SectionHeader)
                {
                    if (blocks != 1 || length < 28 || UInt16At(12) != 1 || UInt16At(14) != 0)
                    {
                        _issues |= CaptureIssues.Unsupported;
                        return;
                    }

                    long sectionLength = unchecked((long)UInt64At(16));
                    if (sectionLength < -1 || sectionLength > ByteLimit - _bytes)
                    {
                        _issues |= sectionLength < -1 ? CaptureIssues.Malformed : CaptureIssues.LimitExceeded;
                        return;
                    }

                    sectionEnd = sectionLength == -1 ? -1 : _bytes + sectionLength;
                }
                else if (!ReadBlock(type, end))
                {
                    return;
                }
            }
            while (await FillAsync(0, 12, boundary: true).ConfigureAwait(false));

            if (sectionEnd >= 0 && _bytes != sectionEnd)
            {
                _issues |= CaptureIssues.Truncated;
            }
        }

        private bool ReadBlock(uint type, int end)
        {
            if (type is 2 or 3)
            {
                _total++;
                _issues |= CaptureIssues.Unsupported;
                return true;
            }

            if (type is not (1 or 5 or 6))
            {
                return true; // Skip extension and metadata blocks without interpreting opaque bytes.
            }

            int options = type switch { 1 => 16, 5 => 20, _ => 28 };
            if (end < options || (type != 1 && UInt32At(8) >= _interfaces.Count))
            {
                return Stop(CaptureIssues.Malformed);
            }

            int id = type == 1 ? _interfaces.Count : (int)UInt32At(8);
            var adapter = type == 1 ? new CaptureInterface(UInt16At(8), UInt32At(12), 1_000_000, 0) : _interfaces[id];
            uint length = 0;
            if (type == 6)
            {
                _total++;
                length = UInt32At(20);
                if (length == 0 || length > end - 28 || length > UInt32At(24)
                    || (adapter.SnapLength != 0 && length > adapter.SnapLength))
                {
                    return Stop(CaptureIssues.Malformed);
                }
                options += Align((int)length);
            }

            CaptureDirection direction = CaptureDirection.Unknown;
            if (!ReadOptions(type, options, end, ref adapter, ref direction))
            {
                return false;
            }

            if (type == 1)
            {
                if (_interfaces.Count >= 64)
                {
                    return Stop(CaptureIssues.LimitExceeded);
                }

                _interfaces.Add(adapter);
            }
            else if (type == 6)
            {
                ulong timestamp = ((ulong)UInt32At(12) << 32) | UInt32At(16);
                Record(adapter, id, timestamp, direction, buffer.AsSpan(28, (int)length), UInt32At(24));
            }

            return true;
        }

        private bool ReadOptions(uint type, int offset, int end, ref CaptureInterface adapter, ref CaptureDirection direction)
        {
            uint seen = 0;
            while (offset < end)
            {
                ushort code = UInt16At(offset);
                ushort size = UInt16At(offset + 2);
                offset += 4;
                if (code == 0)
                {
                    return (size == 0 && offset == end) || Stop(CaptureIssues.Malformed);
                }

                if (size > end - offset)
                {
                    return Stop(CaptureIssues.Malformed);
                }

                if ((type, code) is (1, 9 or 14) or (6, 2 or 4) or (5, 5 or 7))
                {
                    int expected = (type, code) switch { (1, 9) => 1, (6, 2) => 4, _ => 8 };
                    if (size != expected || (seen & (1u << code)) != 0)
                    {
                        return Stop(CaptureIssues.Malformed);
                    }

                    seen |= 1u << code;
                    if (type == 1 && code == 9)
                    {
                        byte resolution = buffer[offset];
                        int exponent = resolution & 0x7F;
                        bool binary = resolution >= 128;
                        if (exponent > (binary ? 63 : 18))
                        {
                            return Stop(CaptureIssues.Unsupported);
                        }

                        ulong units = 1;
                        for (int i = 0; i < exponent; i++)
                        {
                            units *= binary ? 2UL : 10UL;
                        }
                        adapter = adapter with { Units = units };
                    }
                    else if (type == 1)
                    {
                        adapter = adapter with { Offset = unchecked((long)UInt64At(offset)) };
                    }
                    else if (type == 6 && code == 2)
                    {
                        direction = (CaptureDirection)(UInt32At(offset) & 3);
                        if (direction > CaptureDirection.Outbound)
                        {
                            return Stop(CaptureIssues.Malformed);
                        }
                    }
                    else if (UInt64At(offset) != 0)
                    {
                        _issues |= CaptureIssues.ReportedLoss;
                    }
                }

                offset += Align(size);
            }

            return true;
        }

        private void Record(CaptureInterface adapter, int id, ulong timestamp, CaptureDirection direction,
            ReadOnlySpan<byte> packet, uint original)
        {
            if (packet.Length != original)
            {
                _issues |= CaptureIssues.Truncated;
                return;
            }

            Int128 ticks = ((Int128)timestamp * TimeSpan.TicksPerSecond / adapter.Units)
                + ((Int128)adapter.Offset * TimeSpan.TicksPerSecond);
            if (ticks <= 0 || ticks > DateTimeOffset.MaxValue.Ticks - DateTimeOffset.UnixEpoch.Ticks)
            {
                _issues |= CaptureIssues.Malformed;
                return;
            }

            _issues |= CapturedPacket.TryDecode(_total, id, DateTimeOffset.UnixEpoch.AddTicks((long)ticks),
                direction, adapter.LinkType, packet, _packets);
        }

        private bool Stop(CaptureIssues reason)
        {
            _issues |= reason;
            return false;
        }

        private ushort UInt16At(int index) => _bigEndian
            ? BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(index))
            : BinaryPrimitives.ReadUInt16LittleEndian(buffer.AsSpan(index));

        private uint UInt32At(int index) => _bigEndian
            ? BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(index))
            : BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(index));

        private ulong UInt64At(int index) => _bigEndian
            ? BinaryPrimitives.ReadUInt64BigEndian(buffer.AsSpan(index))
            : BinaryPrimitives.ReadUInt64LittleEndian(buffer.AsSpan(index));

        private static int Align(int size) => (size + 3) & ~3;
    }
}
