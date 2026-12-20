using System.Security.Cryptography;

namespace Sandvisor.Core.Protocols;

public enum HvSocketAuthChannel : byte
{
    Control = 1,
    Vpn = 2,
    Rdp = 3,
    VirtualPlan9 = 4,
}

/// <summary>
/// Lightweight 1-RTT mutual HMAC-SHA256 channel authentication preamble shared across
/// Host-to-Guest HvSocket channels (Control, VPN Mux, and RDP Tunnel).
/// </summary>
public static class HvSocketChannelAuth
{
    public const int ProtocolVersion = 1;
    public const int SessionKeyBytes = 32;
    public const int NonceBytes = 16;
    public const int MacBytes = 32;

    private const int MagicBytes = 4;
    private const int ClientHelloBytes = MagicBytes + 1 + NonceBytes;
    private const int ServerHelloBytes = NonceBytes + MacBytes;
    private const int LabelBytes = 6;
    private const int TranscriptBytes = LabelBytes + 1 + NonceBytes + NonceBytes;

    public static readonly TimeSpan DefaultHandshakeTimeout = TimeSpan.FromSeconds(5);

    private static ReadOnlySpan<byte> MagicHeader => "SVA1"u8;
    private static ReadOnlySpan<byte> ServerLabel => "SVA1-S"u8;
    private static ReadOnlySpan<byte> ClientLabel => "SVA1-C"u8;

    public static byte[] CreateSessionKey()
    {
        return RandomNumberGenerator.GetBytes(SessionKeyBytes);
    }

    public static async Task AuthenticateClientAsync(
        Stream stream,
        ReadOnlyMemory<byte> sessionKey,
        HvSocketAuthChannel channel,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ValidateKeyLength(sessionKey.Length);

        using var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        handshakeCts.CancelAfter(timeout ?? DefaultHandshakeTimeout);
        CancellationToken token = handshakeCts.Token;

        byte[] clientHello = new byte[ClientHelloBytes];
        BuildClientHello(clientHello, channel);

        try
        {
            await stream.WriteAsync(clientHello, token).ConfigureAwait(false);
            await stream.FlushAsync(token).ConfigureAwait(false);

            byte[] serverHello = new byte[ServerHelloBytes];
            await stream.ReadExactlyAsync(serverHello, token).ConfigureAwait(false);

            byte[] clientMac = new byte[MacBytes];
            if (!VerifyServerAndComputeClientMac(
                    sessionKey.Span,
                    channel,
                    clientHello.AsSpan(MagicBytes + 1, NonceBytes),
                    serverHello.AsSpan(0, NonceBytes),
                    serverHello.AsSpan(NonceBytes, MacBytes),
                    clientMac))
            {
                throw new UnauthorizedAccessException(
                    $"GuestAgent failed HvSocket channel authentication for channel '{channel}' (MAC mismatch).");
            }

            await stream.WriteAsync(clientMac, token).ConfigureAwait(false);
            await stream.FlushAsync(token).ConfigureAwait(false);
        }
        catch (EndOfStreamException ex)
        {
            throw new UnauthorizedAccessException(
                $"GuestAgent closed HvSocket channel '{channel}' before completing authentication.",
                ex);
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException(
                $"HvSocket channel '{channel}' authentication timed out.",
                ex);
        }
    }

    public static async Task<bool> AuthenticateServerAsync(
        Stream stream,
        ReadOnlyMemory<byte> sessionKey,
        HvSocketAuthChannel channel,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ValidateKeyLength(sessionKey.Length);

        using var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        handshakeCts.CancelAfter(timeout ?? DefaultHandshakeTimeout);
        CancellationToken token = handshakeCts.Token;

        try
        {
            byte[] clientHello = new byte[ClientHelloBytes];
            if (!await TryReadExactlyAsync(stream, clientHello, token).ConfigureAwait(false))
            {
                return false;
            }

            if (!IsValidClientHelloHeader(clientHello, channel))
            {
                return false;
            }

            byte[] serverHello = new byte[ServerHelloBytes];
            BuildServerHello(
                sessionKey.Span,
                channel,
                clientHello.AsSpan(MagicBytes + 1, NonceBytes),
                serverHello);

            await stream.WriteAsync(serverHello, token).ConfigureAwait(false);
            await stream.FlushAsync(token).ConfigureAwait(false);

            byte[] clientMac = new byte[MacBytes];
            if (!await TryReadExactlyAsync(stream, clientMac, token).ConfigureAwait(false))
            {
                return false;
            }

            return VerifyClientMac(
                sessionKey.Span,
                channel,
                clientHello.AsSpan(MagicBytes + 1, NonceBytes),
                serverHello.AsSpan(0, NonceBytes),
                clientMac);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
        catch (ObjectDisposedException)
        {
            return false;
        }
    }

    private static void ValidateKeyLength(int length)
    {
        if (length != SessionKeyBytes)
        {
            throw new ArgumentException(
                $"HvSocket session key must be exactly {SessionKeyBytes} bytes.",
                nameof(length));
        }
    }

    private static void BuildClientHello(Span<byte> destination, HvSocketAuthChannel channel)
    {
        MagicHeader.CopyTo(destination);
        destination[MagicBytes] = (byte)channel;
        RandomNumberGenerator.Fill(destination.Slice(MagicBytes + 1, NonceBytes));
    }

    private static bool IsValidClientHelloHeader(ReadOnlySpan<byte> clientHello, HvSocketAuthChannel expectedChannel)
    {
        return clientHello.Length == ClientHelloBytes
            && clientHello[..MagicBytes].SequenceEqual(MagicHeader)
            && clientHello[MagicBytes] == (byte)expectedChannel;
    }

    private static void BuildServerHello(
        ReadOnlySpan<byte> sessionKey,
        HvSocketAuthChannel channel,
        ReadOnlySpan<byte> clientNonce,
        Span<byte> serverHello)
    {
        Span<byte> serverNonce = serverHello[..NonceBytes];
        RandomNumberGenerator.Fill(serverNonce);
        ComputeMac(sessionKey, ServerLabel, channel, clientNonce, serverNonce, serverHello.Slice(NonceBytes, MacBytes));
    }

    private static bool VerifyServerAndComputeClientMac(
        ReadOnlySpan<byte> sessionKey,
        HvSocketAuthChannel channel,
        ReadOnlySpan<byte> clientNonce,
        ReadOnlySpan<byte> serverNonce,
        ReadOnlySpan<byte> receivedServerMac,
        Span<byte> clientMacOut)
    {
        Span<byte> expectedServerMac = stackalloc byte[MacBytes];
        ComputeMac(sessionKey, ServerLabel, channel, clientNonce, serverNonce, expectedServerMac);
        if (!CryptographicOperations.FixedTimeEquals(receivedServerMac, expectedServerMac))
        {
            return false;
        }

        ComputeMac(sessionKey, ClientLabel, channel, clientNonce, serverNonce, clientMacOut);
        return true;
    }

    private static bool VerifyClientMac(
        ReadOnlySpan<byte> sessionKey,
        HvSocketAuthChannel channel,
        ReadOnlySpan<byte> clientNonce,
        ReadOnlySpan<byte> serverNonce,
        ReadOnlySpan<byte> receivedClientMac)
    {
        Span<byte> expectedClientMac = stackalloc byte[MacBytes];
        ComputeMac(sessionKey, ClientLabel, channel, clientNonce, serverNonce, expectedClientMac);
        return CryptographicOperations.FixedTimeEquals(receivedClientMac, expectedClientMac);
    }

    private static void ComputeMac(
        ReadOnlySpan<byte> sessionKey,
        ReadOnlySpan<byte> label,
        HvSocketAuthChannel channel,
        ReadOnlySpan<byte> clientNonce,
        ReadOnlySpan<byte> serverNonce,
        Span<byte> destination)
    {
        Span<byte> transcript = stackalloc byte[TranscriptBytes];
        label.CopyTo(transcript);
        transcript[LabelBytes] = (byte)channel;
        clientNonce.CopyTo(transcript.Slice(LabelBytes + 1, NonceBytes));
        serverNonce.CopyTo(transcript.Slice(LabelBytes + 1 + NonceBytes, NonceBytes));

        if (!HMACSHA256.TryHashData(sessionKey, transcript, destination, out int written) || written != MacBytes)
        {
            throw new CryptographicException("Failed to compute HMAC-SHA256 channel authentication tag.");
        }
    }

    private static async Task<bool> TryReadExactlyAsync(
        Stream stream,
        byte[] buffer,
        CancellationToken cancellationToken)
    {
        try
        {
            await stream.ReadExactlyAsync(buffer, cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (EndOfStreamException)
        {
            return false;
        }
    }
}
