using System.Buffers.Binary;
using System.Net;

namespace Sandvisor.Core.Detection;

/// <summary>
/// A packet observation without its payload. IsTls indicates a complete TLS-shaped record
/// at the start of this TCP segment. Its absence says nothing about plaintext or encryption.
/// PacketNumber is the one-based file record number, including skipped frames.
/// NanosecondRemainder preserves 0..99 ns beyond the final complete TimestampUtc tick.
/// </summary>
public sealed record CapturedPacket(
    DateTimeOffset TimestampUtc,
    string Protocol,
    string SourceIp,
    ushort SourcePort,
    string DestinationIp,
    ushort DestinationPort,
    int PayloadBytes,
    bool IsTls)
{
    public int PacketNumber { get; init; }
    public int NanosecondRemainder { get; init; }
}

public sealed record NetworkCaptureResult(IReadOnlyList<CapturedPacket> Packets, bool IsPartial);

/// <summary>
/// Offline classic PCAP 2.4 and single-interface Packet Monitor PCAPNG. No stream reassembly, decryption, payload storage or active capture.
/// Read the file with a byte limit before calling Parse. PCAP does not report upstream drops,
/// so the caller must supply known loss. Any undecodable record prevents process attribution.
/// </summary>
public static partial class NetworkCapture
{
    public const int MaxCaptureBytes = 4 * 1024 * 1024;
    public const int MaxPackets = 4096;
    private const int FileHeaderBytes = 24;
    private const int RecordHeaderBytes = 16;
    private const int MaxFrameBytes = 262144;
    private const uint Ethernet = 1;
    private const uint RawIp = 101;
    private const uint RawIpv4 = 228;
    private const uint RawIpv6 = 229;

    public static NetworkCaptureResult Parse(ReadOnlySpan<byte> pcap, bool hasLoss = false)
    {
        if (pcap.Length is < FileHeaderBytes or > MaxCaptureBytes)
        {
            return new([], true);
        }

        uint magic = BinaryPrimitives.ReadUInt32BigEndian(pcap);
        if (magic == 0x0A0D0D0A)
        {
            return ParsePacketMonitor(pcap, hasLoss);
        }

        bool little = magic is 0xd4c3b2a1 or 0x4d3cb2a1;
        bool nanos = magic is 0xa1b23c4d or 0x4d3cb2a1;
        uint snapLength = Read32(pcap[16..], little);
        uint link = Read32(pcap[20..], little);
        if ((!little && magic is not (0xa1b2c3d4 or 0xa1b23c4d))
            || Read16(pcap[4..], little) != 2 || Read16(pcap[6..], little) != 4
            || snapLength is 0 or > MaxFrameBytes || link is not (Ethernet or RawIp or RawIpv4 or RawIpv6))
        {
            return new([], true);
        }

        var packets = new List<CapturedPacket>();
        int ordinal = 0;
        pcap = pcap[FileHeaderBytes..];
        while (!pcap.IsEmpty)
        {
            if (ordinal == MaxPackets || pcap.Length < RecordHeaderBytes)
            {
                hasLoss = true;
                break;
            }

            ordinal++;
            uint seconds = Read32(pcap, little);
            uint fraction = Read32(pcap[4..], little);
            uint captured = Read32(pcap[8..], little);
            uint original = Read32(pcap[12..], little);
            pcap = pcap[RecordHeaderBytes..];
            if (captured > snapLength || captured > pcap.Length)
            {
                hasLoss = true;
                break;
            }

            ReadOnlySpan<byte> frame = pcap[..(int)captured];
            pcap = pcap[(int)captured..];
            if (captured == 0 || captured != original || fraction >= (nanos ? 1_000_000_000u : 1_000_000u))
            {
                hasLoss = true;
                continue;
            }

            DateTimeOffset timestamp = DateTimeOffset.FromUnixTimeSeconds(seconds)
                .AddTicks(nanos ? fraction / 100 : fraction * 10);
            CapturedPacket? packet = Decode(frame, link, timestamp, ordinal, nanos ? (int)(fraction % 100) : 0);
            if (packet is null)
            {
                hasLoss = true;
                continue;
            }

            packets.Add(packet);
        }

        return new(packets.AsReadOnly(), hasLoss);
    }

    private static CapturedPacket? Decode(
        ReadOnlySpan<byte> frame, uint link, DateTimeOffset timestamp, int ordinal, int nanosecondRemainder)
    {
        int version = frame[0] >> 4;
        if (link == Ethernet)
        {
            if (frame.Length < 14)
            {
                return null;
            }

            int type = Read16(frame[12..]);
            frame = frame[14..];
            for (int depth = 0; depth < 2 && type is 0x8100 or 0x88a8; depth++)
            {
                if (frame.Length < 4)
                {
                    return null;
                }

                type = Read16(frame[2..]);
                frame = frame[4..];
            }

            version = type switch { 0x0800 => 4, 0x86dd => 6, _ => 0 };
        }
        else if ((link == RawIpv4 && version != 4) || (link == RawIpv6 && version != 6))
        {
            return null;
        }

        // Restrict to plain unfragmented IP headers. Ignore Ethernet padding outside the IP length.
        int length;
        int header;
        int addressOffset;
        int addressSize;
        int protocol;
        if (version == 4 && frame.Length >= 20 && frame[0] == 0x45 && (Read16(frame[6..]) & 0xbfff) == 0)
        {
            header = 20;
            length = Read16(frame[2..]);
            addressOffset = 12;
            addressSize = 4;
            protocol = frame[9];
        }
        else if (version == 6 && frame.Length >= 40 && frame[0] >> 4 == 6)
        {
            header = 40;
            length = header + Read16(frame[4..]);
            addressOffset = 8;
            addressSize = 16;
            protocol = frame[6];
        }
        else
        {
            return null;
        }

        if (length < header || length > frame.Length || (link != Ethernet && length != frame.Length))
        {
            return null;
        }

        ReadOnlySpan<byte> transport = frame[header..length];
        int dataOffset;
        if (protocol == 6 && transport.Length >= 20)
        {
            dataOffset = (transport[12] >> 4) * 4;
            if (dataOffset < 20 || dataOffset > transport.Length)
            {
                return null;
            }
        }
        else if (protocol == 17 && transport.Length >= 8 && Read16(transport[4..]) == transport.Length)
        {
            dataOffset = 8;
        }
        else
        {
            return null;
        }

        ushort source = Read16(transport);
        ushort destination = Read16(transport[2..]);
        if (source == 0 || destination == 0)
        {
            return null;
        }

        ReadOnlySpan<byte> payload = transport[dataOffset..];
        bool tls = protocol == 6 && payload.Length >= 5 && payload[0] is >= 20 and <= 23
            && payload[1] == 3 && payload[2] is >= 1 and <= 3
            && Read16(payload[3..]) is > 0 and <= 18432 && Read16(payload[3..]) <= payload.Length - 5;
        return new CapturedPacket(
            timestamp, protocol == 6 ? "TCP" : "UDP",
            new IPAddress(frame.Slice(addressOffset, addressSize)).ToString(), source,
            new IPAddress(frame.Slice(addressOffset + addressSize, addressSize)).ToString(), destination,
            payload.Length, tls)
        {
            PacketNumber = ordinal,
            NanosecondRemainder = nanosecondRemainder,
        };
    }

    private static ushort Read16(ReadOnlySpan<byte> bytes, bool little = false) =>
        little ? BinaryPrimitives.ReadUInt16LittleEndian(bytes) : BinaryPrimitives.ReadUInt16BigEndian(bytes);

    private static uint Read32(ReadOnlySpan<byte> bytes, bool little) =>
        little ? BinaryPrimitives.ReadUInt32LittleEndian(bytes) : BinaryPrimitives.ReadUInt32BigEndian(bytes);
}
