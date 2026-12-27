using System.Buffers.Binary;
using System.Net;

namespace Sandvisor.Analysis;

/// <summary>Number is the original one-based packet ordinal. Direction is reported by the interface, never inferred.</summary>
public sealed record CapturedPacket(
    int Number, int InterfaceId, DateTimeOffset TimestampUtc, string Protocol,
    string SourceAddress, ushort SourcePort, string DestinationAddress, ushort DestinationPort,
    CaptureDirection Direction)
{
    internal static CaptureIssues TryDecode(int number, int id, DateTimeOffset timestamp,
        CaptureDirection direction, ushort linkType, ReadOnlySpan<byte> data, List<CapturedPacket> packets)
    {
        if (linkType == 1) // Ethernet with at most two VLAN tags.
        {
            if (data.Length < 14)
            {
                return CaptureIssues.Malformed;
            }

            int offset = 14;
            ushort etherType = BinaryPrimitives.ReadUInt16BigEndian(data[12..]);
            while (etherType is 0x8100 or 0x88A8 && offset < 22)
            {
                if (data.Length < offset + 4)
                {
                    return CaptureIssues.Malformed;
                }
                etherType = BinaryPrimitives.ReadUInt16BigEndian(data[(offset + 2)..]);
                offset += 4;
            }

            linkType = etherType switch { 0x0800 => 228, 0x86DD => 229, _ => 0 };
            data = data[offset..];
        }

        if (linkType is not (101 or 228 or 229))
        {
            return CaptureIssues.Unsupported;
        }

        bool ipv6 = linkType == 229 || (linkType == 101 && !data.IsEmpty && data[0] >> 4 == 6);
        if (data.Length < (ipv6 ? 40 : 20) || data[0] >> 4 != (ipv6 ? 6 : 4))
        {
            return CaptureIssues.Malformed;
        }

        int header = ipv6 ? 40 : (data[0] & 15) * 4;
        int length = ipv6
            ? 40 + BinaryPrimitives.ReadUInt16BigEndian(data[4..])
            : BinaryPrimitives.ReadUInt16BigEndian(data[2..]);
        if (header < 20 || length < header || length > data.Length)
        {
            return CaptureIssues.Malformed;
        }

        byte protocol = ipv6 ? data[6] : data[9];
        if (ipv6 ? protocol == 44 : (BinaryPrimitives.ReadUInt16BigEndian(data[6..]) & 0x3FFF) != 0)
        {
            return CaptureIssues.Fragmented;
        }

        if (protocol is not (6 or 17))
        {
            return CaptureIssues.Unsupported; // Includes IPv6 extension chains. Never guess transport offsets.
        }

        ReadOnlySpan<byte> transport = data[header..length];
        bool tcp = protocol == 6;
        if (tcp ? transport.Length < 20 || transport[12] >> 4 < 5 || (transport[12] >> 4) * 4 > transport.Length
                : transport.Length < 8 || BinaryPrimitives.ReadUInt16BigEndian(transport[4..]) != transport.Length)
        {
            return CaptureIssues.Malformed;
        }

        ushort source = BinaryPrimitives.ReadUInt16BigEndian(transport);
        ushort destination = BinaryPrimitives.ReadUInt16BigEndian(transport[2..]);
        if (source == 0 || destination == 0)
        {
            return CaptureIssues.Unsupported;
        }

        string from = new IPAddress(ipv6 ? data[8..24] : data[12..16]).ToString();
        string to = new IPAddress(ipv6 ? data[24..40] : data[16..20]).ToString();
        packets.Add(new CapturedPacket(number, id, timestamp, tcp ? "TCP" : "UDP", from, source, to, destination, direction));
        return CaptureIssues.None;
    }
}
