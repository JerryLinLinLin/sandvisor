using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Sandvisor.Core.Networking;

public readonly record struct VpnSocks5Request(
    byte Command,
    byte AddressType,
    IPAddress? IpAddress,
    string? DomainName,
    ushort Port);

public readonly record struct VpnUdpInTcpDatagram(
    IPAddress? DestinationIp,
    string? DestinationDomain,
    ushort DestinationPort,
    int PayloadLength);

/// <summary>
/// Native AOT-safe RFC 1928 SOCKS5 + hev-socks5-core UDP-in-TCP (CMD 0x05) wire codec.
/// </summary>
public static class VpnSocks5Protocol
{
    public const byte Version5 = 0x05;
    public const byte AuthNoAuth = 0x00;
    public const byte AuthNoAcceptable = 0xFF;

    public const byte CmdConnect = 0x01;
    public const byte CmdUdpAssociate = 0x03;
    public const byte CmdUdpInTcp = 0x05; // hev-socks5-tunnel udp: 'tcp' extension

    public const byte AtypIpv4 = 0x01;
    public const byte AtypDomain = 0x03;
    public const byte AtypIpv6 = 0x04;

    public const byte ReplySucceeded = 0x00;
    public const byte ReplyGeneralFailure = 0x01;
    public const byte ReplyNotAllowedByRuleset = 0x02;
    public const byte ReplyNetworkUnreachable = 0x03;
    public const byte ReplyHostUnreachable = 0x04;
    public const byte ReplyConnectionRefused = 0x05;
    public const byte ReplyCommandNotSupported = 0x07;
    public const byte ReplyAddressTypeNotSupported = 0x08;

    public const int MaxUdpPayloadBytes = 65507;

    public static async Task<VpnSocks5Request?> ReadServerHandshakeAsync(
        Stream stream,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);

        byte[] header = new byte[4];
        if (!await VpnTunnelMux.TryReadExactAsync(stream, header, 2, cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        if (header[0] != Version5)
        {
            throw new InvalidDataException($"Unsupported SOCKS version 0x{header[0]:X2}.");
        }

        int methodCount = header[1];
        if (methodCount <= 0)
        {
            throw new InvalidDataException("SOCKS5 greeting contained zero authentication methods.");
        }

        byte[] methods = new byte[methodCount];
        if (!await VpnTunnelMux.TryReadExactAsync(stream, methods, methodCount, cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        bool supportsNoAuth = false;
        for (int i = 0; i < methodCount; i++)
        {
            if (methods[i] == AuthNoAuth)
            {
                supportsNoAuth = true;
                break;
            }
        }

        byte[] methodReply = [Version5, supportsNoAuth ? AuthNoAuth : AuthNoAcceptable];
        await stream.WriteAsync(methodReply, cancellationToken).ConfigureAwait(false);
        if (!supportsNoAuth)
        {
            return null;
        }

        // Read SOCKS5 request header: VER | CMD | RSV | ATYP
        if (!await VpnTunnelMux.TryReadExactAsync(stream, header, 4, cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        if (header[0] != Version5)
        {
            throw new InvalidDataException($"Invalid SOCKS5 request version 0x{header[0]:X2}.");
        }

        byte command = header[1];
        byte atyp = header[3];
        (IPAddress? ip, string? domain, ushort port)? target = await ReadAddressAndPortAsync(
            stream,
            atyp,
            cancellationToken).ConfigureAwait(false);

        if (target is null)
        {
            return null;
        }

        return new VpnSocks5Request(command, atyp, target.Value.ip, target.Value.domain, target.Value.port);
    }

    public static async Task WriteServerReplyAsync(
        Stream stream,
        byte replyCode,
        IPAddress? boundAddress,
        ushort boundPort,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);

        IPAddress addr = boundAddress ?? IPAddress.Any;
        if (addr.IsIPv4MappedToIPv6)
        {
            addr = addr.MapToIPv4();
        }

        if (addr.AddressFamily == AddressFamily.InterNetworkV6)
        {
            byte[] reply = new byte[22];
            reply[0] = Version5;
            reply[1] = replyCode;
            reply[2] = 0x00;
            reply[3] = AtypIpv6;
            addr.TryWriteBytes(reply.AsSpan(4, 16), out _);
            BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(20, 2), boundPort);
            await stream.WriteAsync(reply, cancellationToken).ConfigureAwait(false);
            return;
        }

        byte[] replyV4 = new byte[10];
        replyV4[0] = Version5;
        replyV4[1] = replyCode;
        replyV4[2] = 0x00;
        replyV4[3] = AtypIpv4;
        addr.TryWriteBytes(replyV4.AsSpan(4, 4), out _);
        BinaryPrimitives.WriteUInt16BigEndian(replyV4.AsSpan(8, 2), boundPort);
        await stream.WriteAsync(replyV4, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Reads one hev-socks5-core UDP-in-TCP datagram frame:
    /// DATLEN(2 BE) | HDRLEN(1) | ATYP(1) | ADDR | PORT(2 BE) | DATA(DATLEN).
    /// </summary>
    public static async Task<VpnUdpInTcpDatagram?> ReadUdpInTcpDatagramAsync(
        Stream stream,
        byte[] payloadBuffer,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(payloadBuffer);

        byte[] prefix = new byte[3];
        if (!await VpnTunnelMux.TryReadExactAsync(stream, prefix, 3, cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        int dataLength = BinaryPrimitives.ReadUInt16BigEndian(prefix.AsSpan(0, 2));
        int headerLength = prefix[2];
        if (headerLength < 6)
        {
            throw new InvalidDataException($"Invalid UDP-in-TCP header length {headerLength}.");
        }

        int remainingHeaderBytes = headerLength - 3;
        byte[] headerBody = ArrayPool<byte>.Shared.Rent(remainingHeaderBytes);
        try
        {
            if (!await VpnTunnelMux.TryReadExactAsync(stream, headerBody, remainingHeaderBytes, cancellationToken)
                .ConfigureAwait(false))
            {
                return null;
            }

            byte atyp = headerBody[0];
            IPAddress? ip = null;
            string? domain = null;
            ushort port;

            switch (atyp)
            {
                case AtypIpv4:
                    if (remainingHeaderBytes < 1 + 4 + 2)
                    {
                        throw new InvalidDataException("Truncated IPv4 UDP-in-TCP header.");
                    }

                    ip = new IPAddress(headerBody.AsSpan(1, 4));
                    port = BinaryPrimitives.ReadUInt16BigEndian(headerBody.AsSpan(5, 2));
                    break;

                case AtypIpv6:
                    if (remainingHeaderBytes < 1 + 16 + 2)
                    {
                        throw new InvalidDataException("Truncated IPv6 UDP-in-TCP header.");
                    }

                    ip = new IPAddress(headerBody.AsSpan(1, 16));
                    port = BinaryPrimitives.ReadUInt16BigEndian(headerBody.AsSpan(17, 2));
                    break;

                case AtypDomain:
                    if (remainingHeaderBytes < 4)
                    {
                        throw new InvalidDataException("Truncated Domain UDP-in-TCP header.");
                    }

                    int domainLen = headerBody[1];
                    if (remainingHeaderBytes < 2 + domainLen + 2)
                    {
                        throw new InvalidDataException("Truncated Domain UDP-in-TCP header.");
                    }

                    domain = Encoding.ASCII.GetString(headerBody, 2, domainLen);
                    port = BinaryPrimitives.ReadUInt16BigEndian(headerBody.AsSpan(2 + domainLen, 2));
                    break;

                default:
                    throw new InvalidDataException($"Unsupported UDP-in-TCP ATYP 0x{atyp:X2}.");
            }

            if (dataLength > payloadBuffer.Length)
            {
                throw new InvalidDataException(
                    $"UDP-in-TCP payload length {dataLength} exceeds buffer size {payloadBuffer.Length}.");
            }

            if (dataLength > 0
                && !await VpnTunnelMux.TryReadExactAsync(stream, payloadBuffer, dataLength, cancellationToken)
                    .ConfigureAwait(false))
            {
                return null;
            }

            return new VpnUdpInTcpDatagram(ip, domain, port, dataLength);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(headerBody);
        }
    }

    /// <summary>
    /// Writes one hev-socks5-core UDP-in-TCP datagram frame:
    /// DATLEN(2 BE) | HDRLEN(1) | ATYP(1) | ADDR | PORT(2 BE) | DATA(DATLEN).
    /// </summary>
    public static async Task WriteUdpInTcpDatagramAsync(
        Stream stream,
        IPAddress remoteAddress,
        ushort remotePort,
        ReadOnlyMemory<byte> payload,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(remoteAddress);

        if (payload.Length > ushort.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(payload), "UDP payload exceeds 65535 bytes.");
        }

        IPAddress addr = remoteAddress.IsIPv4MappedToIPv6 ? remoteAddress.MapToIPv4() : remoteAddress;
        bool isV6 = addr.AddressFamily == AddressFamily.InterNetworkV6;
        int headerLength = isV6 ? 22 : 10; // 2 (DATLEN) + 1 (HDRLEN) + 1 (ATYP) + (4|16) + 2 (PORT)
        int totalLength = headerLength + payload.Length;

        byte[] frame = ArrayPool<byte>.Shared.Rent(totalLength);
        try
        {
            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(0, 2), (ushort)payload.Length);
            frame[2] = (byte)headerLength;
            frame[3] = isV6 ? AtypIpv6 : AtypIpv4;
            addr.TryWriteBytes(frame.AsSpan(4, isV6 ? 16 : 4), out _);
            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(isV6 ? 20 : 8, 2), remotePort);
            if (!payload.IsEmpty)
            {
                payload.Span.CopyTo(frame.AsSpan(headerLength));
            }

            await stream.WriteAsync(frame.AsMemory(0, totalLength), cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(frame);
        }
    }

    public static async Task<byte> PerformClientHandshakeAsync(
        Stream stream,
        byte command,
        IPAddress destinationIp,
        ushort destinationPort,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(destinationIp);

        byte[] greeting = [Version5, 0x01, AuthNoAuth];
        await stream.WriteAsync(greeting, cancellationToken).ConfigureAwait(false);

        byte[] methodReply = new byte[2];
        if (!await VpnTunnelMux.TryReadExactAsync(stream, methodReply, 2, cancellationToken).ConfigureAwait(false))
        {
            throw new IOException("SOCKS5 server closed connection during greeting.");
        }

        if (methodReply[0] != Version5 || methodReply[1] != AuthNoAuth)
        {
            throw new IOException($"SOCKS5 server rejected authentication (0x{methodReply[1]:X2}).");
        }

        IPAddress addr = destinationIp.IsIPv4MappedToIPv6 ? destinationIp.MapToIPv4() : destinationIp;
        bool isV6 = addr.AddressFamily == AddressFamily.InterNetworkV6;
        byte[] req = new byte[isV6 ? 22 : 10];
        req[0] = Version5;
        req[1] = command;
        req[2] = 0x00;
        req[3] = isV6 ? AtypIpv6 : AtypIpv4;
        addr.TryWriteBytes(req.AsSpan(4, isV6 ? 16 : 4), out _);
        BinaryPrimitives.WriteUInt16BigEndian(req.AsSpan(isV6 ? 20 : 8, 2), destinationPort);
        await stream.WriteAsync(req, cancellationToken).ConfigureAwait(false);

        byte[] replyHeader = new byte[4];
        if (!await VpnTunnelMux.TryReadExactAsync(stream, replyHeader, 4, cancellationToken).ConfigureAwait(false))
        {
            throw new IOException("SOCKS5 server closed connection during command reply.");
        }

        if (replyHeader[0] != Version5)
        {
            throw new IOException($"Invalid SOCKS5 reply version 0x{replyHeader[0]:X2}.");
        }

        _ = await ReadAddressAndPortAsync(stream, replyHeader[3], cancellationToken).ConfigureAwait(false);
        return replyHeader[1];
    }

    private static async Task<(IPAddress? Ip, string? Domain, ushort Port)?> ReadAddressAndPortAsync(
        Stream stream,
        byte atyp,
        CancellationToken cancellationToken)
    {
        switch (atyp)
        {
            case AtypIpv4:
            {
                byte[] buf = new byte[6];
                if (!await VpnTunnelMux.TryReadExactAsync(stream, buf, 6, cancellationToken).ConfigureAwait(false))
                {
                    return null;
                }

                var ip = new IPAddress(buf.AsSpan(0, 4));
                ushort port = BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(4, 2));
                return (ip, null, port);
            }

            case AtypIpv6:
            {
                byte[] buf = new byte[18];
                if (!await VpnTunnelMux.TryReadExactAsync(stream, buf, 18, cancellationToken).ConfigureAwait(false))
                {
                    return null;
                }

                var ip = new IPAddress(buf.AsSpan(0, 16));
                ushort port = BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(16, 2));
                return (ip, null, port);
            }

            case AtypDomain:
            {
                byte[] lenBuf = new byte[1];
                if (!await VpnTunnelMux.TryReadExactAsync(stream, lenBuf, 1, cancellationToken).ConfigureAwait(false))
                {
                    return null;
                }

                int domainLen = lenBuf[0];
                byte[] buf = new byte[domainLen + 2];
                if (!await VpnTunnelMux.TryReadExactAsync(stream, buf, buf.Length, cancellationToken)
                    .ConfigureAwait(false))
                {
                    return null;
                }

                string domain = Encoding.ASCII.GetString(buf, 0, domainLen);
                ushort port = BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(domainLen, 2));
                return (null, domain, port);
            }

            default:
                throw new InvalidDataException($"Unsupported SOCKS5 address type 0x{atyp:X2}.");
        }
    }
}
