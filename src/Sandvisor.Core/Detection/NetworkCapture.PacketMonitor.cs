using System.Buffers.Binary;

namespace Sandvisor.Core.Detection;

public static partial class NetworkCapture
{
    // Packet Monitor's single-NIC export. Only little-endian v1.0, one Ethernet
    // interface, default microseconds, option-free packets and final drop count.
    // Other layouts must never silently change the clock, frame index or loss state.
    private static NetworkCaptureResult ParsePacketMonitor(ReadOnlySpan<byte> input, bool hasLoss)
    {
        const uint Section = 0x0A0D0D0A;
        const uint Interface = 1;
        const uint Statistics = 5;
        const uint EnhancedPacket = 6;
        var packets = new List<CapturedPacket>();
        if (!TakeBlock(ref input, Section, out ReadOnlySpan<byte> header)
            || header.Length < 16 || !ValidSectionOptions(header[16..])
            || Read32(header, true) != 0x1A2B3C4D
            || Read32(header[4..], true) != 1 || BinaryPrimitives.ReadUInt64LittleEndian(header[8..]) != ulong.MaxValue
            || !TakeBlock(ref input, Interface, out ReadOnlySpan<byte> nic)
            || !EndsAfterFields(nic, 8) || Read32(nic, true) != Ethernet)
        {
            return new([], true);
        }

        uint snap = Read32(nic[4..], true);
        if (snap > MaxFrameBytes)
        {
            return new([], true);
        }

        int ordinal = 0;
        while (input.Length >= 12 && Read32(input, true) == EnhancedPacket)
        {
            if (++ordinal > MaxPackets || !TakeBlock(ref input, EnhancedPacket, out ReadOnlySpan<byte> body)
                || body.Length < 20 || Read32(body, true) != 0)
            {
                return new(packets, true);
            }

            ulong micros = ((ulong)Read32(body[4..], true) << 32) | Read32(body[8..], true);
            uint size = Read32(body[12..], true);
            if (micros > (ulong)DateTimeOffset.MaxValue.ToUnixTimeMilliseconds() * 1000 + 999
                || size is 0 or > MaxFrameBytes || (snap != 0 && size > snap)
                || size != Read32(body[16..], true) || ((size + 3) & ~3u) != body.Length - 20)
            {
                return new(packets, true);
            }

            var at = DateTimeOffset.UnixEpoch.AddTicks((long)micros * 10);
            ReadOnlySpan<byte> frame = body.Slice(20, (int)size);
            CapturedPacket? packet = Decode(frame, Ethernet, at, ordinal, 0);
            if (packet is null)
            {
                // Preserve the wire ordinal for EVE even when a frame cannot
                // participate. An unknown transport could conceal a missing flow.
                hasLoss |= !IsControlFrame(frame);
                continue;
            }

            packets.Add(packet);
        }

        // Packet Monitor writes a terminal interface statistics block with isb_ifdrop.
        // A missing trailer can mean the file was cut exactly at a packet boundary.
        bool complete = TakeBlock(ref input, Statistics, out ReadOnlySpan<byte> stats)
            && input.IsEmpty && EndsAfterFields(stats, 24) && Read32(stats, true) == 0
            && Read16(stats[12..], true) == 5 && Read16(stats[14..], true) == 8
            && BinaryPrimitives.ReadUInt64LittleEndian(stats[16..]) == 0;
        return new(packets.AsReadOnly(), hasLoss || !complete);
    }

    private static bool EndsAfterFields(ReadOnlySpan<byte> body, int length) =>
        body.Length == length || (body.Length == length + 4 && Read32(body[length..], true) == 0);

    private static bool IsControlFrame(ReadOnlySpan<byte> frame)
    {
        if (frame.Length < 14)
        {
            return false;
        }

        ReadOnlySpan<byte> data = frame[14..];
        return Read16(frame[12..]) switch
        {
            0x0806 => data.Length >= 28 && Read32(data, false) == 0x00010800 && Read16(data[4..]) == 0x0604
                && Read16(data[6..]) is 1 or 2,
            0x0800 => data.Length >= 28 && data[0] == 0x45 && data[9] == 1
                && (Read16(data[6..]) & 0xbfff) == 0 && Read16(data[2..]) is >= 28
                && Read16(data[2..]) <= data.Length,
            0x86dd => data.Length >= 48 && data[0] >> 4 == 6 && data[6] == 58
                && Read16(data[4..]) >= 8 && Read16(data[4..]) <= data.Length - 40,
            _ => false,
        };
    }

    // The section may identify the OS, machine and writer. Check framing only.
    // Some exports end exactly at the last padded option without an end marker.
    private static bool ValidSectionOptions(ReadOnlySpan<byte> options)
    {
        while (options.Length >= 4)
        {
            int code = Read16(options, true);
            int size = Read16(options[2..], true);
            options = options[4..];
            if (code == 0)
            {
                return size == 0 && options.IsEmpty;
            }

            int padded = (size + 3) & ~3;
            if (code > 4 || padded > options.Length)
            {
                return false;
            }

            options = options[padded..];
        }

        return options.IsEmpty;
    }

    private static bool TakeBlock(ref ReadOnlySpan<byte> input, uint type, out ReadOnlySpan<byte> body)
    {
        body = default;
        if (input.Length < 12 || Read32(input, true) != type)
        {
            return false;
        }

        uint size = Read32(input[4..], true);
        if (size < 12 || size > input.Length || size % 4 != 0 || Read32(input[((int)size - 4)..], true) != size)
        {
            return false;
        }

        body = input.Slice(8, (int)size - 12);
        input = input[(int)size..];
        return true;
    }
}
