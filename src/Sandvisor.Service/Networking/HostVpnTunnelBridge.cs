using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;

namespace Sandvisor.Service.Networking;

/// <summary>
/// Host-side HvSocket multiplexed egress proxy for <see cref="NetworkIsolationMode.VpnTunnel"/>.
/// Receives multiplexed SOCKS5 TCP CONNECT and UDP-in-TCP datagrams from <c>Sandvisor.GuestAgent</c>,
/// enforces host/LAN/peer-sandbox access barriers and Kill-Switch teardown, rewrites virtual guest DNS
/// queries to the target VPN adapter's DNS server, and pins all outbound sockets onto the selected VPN interface.
/// </summary>
public sealed partial class HostVpnTunnelBridge : IAsyncDisposable
{
    private readonly record struct AdapterPolicyState(
        ResolvedHostVpnAdapter? Adapter,
        VpnEgressAccessPolicy Policy,
        long ExpiresAtTimestamp);

    private readonly record struct VirtualDnsKey(
        IPAddress UpstreamIp,
        ushort UpstreamPort,
        ushort TransactionId)
    {
        public bool Equals(VirtualDnsKey other) =>
            UpstreamPort == other.UpstreamPort
            && TransactionId == other.TransactionId
            && UpstreamIp.Equals(other.UpstreamIp);

        public override int GetHashCode() => HashCode.Combine(UpstreamIp, UpstreamPort, TransactionId);
    }

    private readonly record struct UpstreamEndpointKey(
        IPAddress UpstreamIp,
        ushort UpstreamPort)
    {
        public bool Equals(UpstreamEndpointKey other) =>
            UpstreamPort == other.UpstreamPort && UpstreamIp.Equals(other.UpstreamIp);

        public override int GetHashCode() => HashCode.Combine(UpstreamIp, UpstreamPort);
    }

    private readonly record struct VirtualDnsMapping(
        IPAddress VirtualGatewayIp,
        ushort VirtualGatewayPort,
        long RecordedAtTimestamp);

    private sealed class UdpSessionState : IAsyncDisposable
    {
        private readonly Lock _socketLock = new();
        private readonly Lock _dnsMapLock = new();
        private readonly Dictionary<VirtualDnsKey, VirtualDnsMapping> _dnsByTxId = [];
        private readonly Dictionary<UpstreamEndpointKey, VirtualDnsMapping> _dnsLatestByUpstream = [];
        private readonly Dictionary<UpstreamEndpointKey, long> _directTargets = [];

        public UdpSessionState(CancellationToken bridgeToken)
        {
            SessionCts = CancellationTokenSource.CreateLinkedTokenSource(bridgeToken);
            WriteLock = new SemaphoreSlim(1, 1);
        }

        public CancellationTokenSource SessionCts { get; }

        public SemaphoreSlim WriteLock { get; }

        public Socket? UdpV4Socket { get; private set; }

        public long UdpV4SocketKey { get; set; }

        public Task? UdpV4ReceiveTask { get; set; }

        public Socket? UdpV6Socket { get; private set; }

        public long UdpV6SocketKey { get; set; }

        public Task? UdpV6ReceiveTask { get; set; }

        public bool TryGetOrAttachSocket(
            AddressFamily family,
            Func<Socket> socketFactory,
            Action<Socket> startReceiveLoop,
            out Socket socket,
            out long existingSocketKey)
        {
            lock (_socketLock)
            {
                Socket? existing = family == AddressFamily.InterNetworkV6 ? UdpV6Socket : UdpV4Socket;
                if (existing is not null)
                {
                    socket = existing;
                    existingSocketKey = family == AddressFamily.InterNetworkV6 ? UdpV6SocketKey : UdpV4SocketKey;
                    return false;
                }

                socket = socketFactory();
                if (family == AddressFamily.InterNetworkV6)
                {
                    UdpV6Socket = socket;
                }
                else
                {
                    UdpV4Socket = socket;
                }

                startReceiveLoop(socket);
                existingSocketKey = family == AddressFamily.InterNetworkV6 ? UdpV6SocketKey : UdpV4SocketKey;
                return true;
            }
        }

        public void RecordVirtualDnsRewrite(
            IPAddress upstreamIp,
            ushort upstreamPort,
            ushort? txId,
            IPAddress virtualGatewayIp,
            ushort virtualGatewayPort)
        {
            long now = Stopwatch.GetTimestamp();
            var mapping = new VirtualDnsMapping(virtualGatewayIp, virtualGatewayPort, now);

            lock (_dnsMapLock)
            {
                if (_dnsByTxId.Count >= MaxDnsMappingsPerSession)
                {
                    PruneExpiredDnsMappingsLocked();
                }

                if (txId.HasValue)
                {
                    _dnsByTxId[new VirtualDnsKey(upstreamIp, upstreamPort, txId.Value)] = mapping;
                }

                _dnsLatestByUpstream[new UpstreamEndpointKey(upstreamIp, upstreamPort)] = mapping;
            }
        }

        public void RecordDirectTarget(IPAddress targetIp, ushort targetPort)
        {
            long now = Stopwatch.GetTimestamp();
            lock (_dnsMapLock)
            {
                if (_directTargets.Count >= MaxDnsMappingsPerSession)
                {
                    PruneExpiredDnsMappingsLocked();
                }

                _directTargets[new UpstreamEndpointKey(targetIp, targetPort)] = now;
            }
        }

        public bool HasActiveDirectTarget(IPAddress targetIp, ushort targetPort)
        {
            lock (_dnsMapLock)
            {
                if (_directTargets.TryGetValue(new UpstreamEndpointKey(targetIp, targetPort), out long recordedAt))
                {
                    if (Stopwatch.GetElapsedTime(recordedAt) <= s_dnsMappingTtl)
                    {
                        return true;
                    }

                    _ = _directTargets.Remove(new UpstreamEndpointKey(targetIp, targetPort));
                }

                return false;
            }
        }

        public bool ResolveReplyEndpoint(
            IPAddress upstreamIp,
            ushort upstreamPort,
            ReadOnlySpan<byte> payload,
            out IPAddress reportedSourceIp,
            out ushort reportedSourcePort)
        {
            ushort? txId = payload.Length >= 2 ? BinaryPrimitives.ReadUInt16BigEndian(payload[..2]) : null;
            var upstreamKey = new UpstreamEndpointKey(upstreamIp, upstreamPort);

            lock (_dnsMapLock)
            {
                if (txId.HasValue
                    && _dnsByTxId.Remove(new VirtualDnsKey(upstreamIp, upstreamPort, txId.Value), out VirtualDnsMapping exact)
                    && Stopwatch.GetElapsedTime(exact.RecordedAtTimestamp) <= s_dnsMappingTtl)
                {
                    reportedSourceIp = exact.VirtualGatewayIp;
                    reportedSourcePort = exact.VirtualGatewayPort;
                    return true;
                }

                bool hasActiveDirect = _directTargets.TryGetValue(upstreamKey, out long directAt)
                    && Stopwatch.GetElapsedTime(directAt) <= s_dnsMappingTtl;
                if (!hasActiveDirect
                    && _dnsLatestByUpstream.TryGetValue(upstreamKey, out VirtualDnsMapping latest)
                    && Stopwatch.GetElapsedTime(latest.RecordedAtTimestamp) <= s_dnsMappingTtl)
                {
                    reportedSourceIp = latest.VirtualGatewayIp;
                    reportedSourcePort = latest.VirtualGatewayPort;
                    return true;
                }
            }

            reportedSourceIp = upstreamIp;
            reportedSourcePort = upstreamPort;
            return false;
        }

        private void PruneExpiredDnsMappingsLocked()
        {
            List<VirtualDnsKey>? expiredTxKeys = null;
            foreach (KeyValuePair<VirtualDnsKey, VirtualDnsMapping> entry in _dnsByTxId)
            {
                if (Stopwatch.GetElapsedTime(entry.Value.RecordedAtTimestamp) > s_dnsMappingTtl)
                {
                    expiredTxKeys ??= [];
                    expiredTxKeys.Add(entry.Key);
                }
            }

            if (expiredTxKeys is not null)
            {
                for (int i = 0; i < expiredTxKeys.Count; i++)
                {
                    _ = _dnsByTxId.Remove(expiredTxKeys[i]);
                }
            }

            if (_dnsByTxId.Count >= MaxDnsMappingsPerSession)
            {
                _dnsByTxId.Clear();
            }

            List<UpstreamEndpointKey>? expiredLatestKeys = null;
            foreach (KeyValuePair<UpstreamEndpointKey, VirtualDnsMapping> entry in _dnsLatestByUpstream)
            {
                if (Stopwatch.GetElapsedTime(entry.Value.RecordedAtTimestamp) > s_dnsMappingTtl)
                {
                    expiredLatestKeys ??= [];
                    expiredLatestKeys.Add(entry.Key);
                }
            }

            if (expiredLatestKeys is not null)
            {
                for (int i = 0; i < expiredLatestKeys.Count; i++)
                {
                    _ = _dnsLatestByUpstream.Remove(expiredLatestKeys[i]);
                }
            }

            List<UpstreamEndpointKey>? expiredDirectKeys = null;
            foreach (KeyValuePair<UpstreamEndpointKey, long> entry in _directTargets)
            {
                if (Stopwatch.GetElapsedTime(entry.Value) > s_dnsMappingTtl)
                {
                    expiredDirectKeys ??= [];
                    expiredDirectKeys.Add(entry.Key);
                }
            }

            if (expiredDirectKeys is not null)
            {
                for (int i = 0; i < expiredDirectKeys.Count; i++)
                {
                    _ = _directTargets.Remove(expiredDirectKeys[i]);
                }
            }

            if (_directTargets.Count >= MaxDnsMappingsPerSession)
            {
                _directTargets.Clear();
            }
        }

        public async ValueTask DisposeAsync()
        {
            try
            {
                await SessionCts.CancelAsync().ConfigureAwait(false);
            }
            catch (ObjectDisposedException)
            {
                // Already disposed.
            }

            Socket? v4Socket;
            Socket? v6Socket;
            Task? v4Task;
            Task? v6Task;

            lock (_socketLock)
            {
                v4Socket = UdpV4Socket;
                v6Socket = UdpV6Socket;
                v4Task = UdpV4ReceiveTask;
                v6Task = UdpV6ReceiveTask;
                UdpV4Socket = null;
                UdpV6Socket = null;
            }

            CloseSocketBestEffort(v4Socket);
            CloseSocketBestEffort(v6Socket);

            if (v4Task is not null)
            {
                await AwaitTaskIgnoreShutdownErrorsAsync(v4Task).ConfigureAwait(false);
            }

            if (v6Task is not null)
            {
                await AwaitTaskIgnoreShutdownErrorsAsync(v6Task).ConfigureAwait(false);
            }

            WriteLock.Dispose();
            SessionCts.Dispose();
        }
    }

    // Verified against Windows SDK 10.0.26100.0 shared/ws2ipdef.h lines 156 and 796.
    // Microsoft Learn: IP_UNICAST_IF uses network byte order; IPV6_UNICAST_IF uses host byte order.
    private const int IpUnicastIf = 31;
    private const int Ipv6UnicastIf = 31;
    private const int SioUdpConnReset = unchecked((int)0x9800000C);
    private const int RelayBufferSize = 65536;
    private const int TcpPeekBufferSize = 4096;
    private const long TcpBytesUpdateWatermark = 65_536L;
    private const long MaxTcpBytesUpdateStep = 4L * 1024L * 1024L;
    private const int MaxDnsMappingsPerSession = 256;
    private const int MaxConcurrentUdpSessions = 64;
    private const ushort StandardDnsPort = 53;

    private static readonly IPAddress s_virtualDnsGatewayV4 = IPAddress.Parse(SandvisorConstants.GuestVpnGatewayIpv4);
    private static readonly IPAddress s_virtualDnsGatewayV6 = IPAddress.Parse(SandvisorConstants.GuestVpnGatewayIpv6);
    private static readonly IPAddress s_fallbackDnsV4 = IPAddress.Parse("1.1.1.1");
    private static readonly IPAddress s_fallbackDnsV6 = IPAddress.Parse("2606:4700:4700::1111");

    private static readonly TimeSpan s_hvSocketConnectTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan s_tcpConnectTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan s_tcpPeekTimeout = TimeSpan.FromMilliseconds(250);
    private static readonly TimeSpan s_dnsResolveTimeout = TimeSpan.FromSeconds(4);
    private static readonly TimeSpan s_adapterCacheTtl = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan s_killSwitchPollInterval = TimeSpan.FromMilliseconds(500);
    private static readonly TimeSpan s_dnsMappingTtl = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan s_udpReplyWriteTimeout = TimeSpan.FromSeconds(10);

    private static readonly byte[][] s_httpVerbs =
    [
        "GET "u8.ToArray(),
        "POST "u8.ToArray(),
        "PUT "u8.ToArray(),
        "HEAD "u8.ToArray(),
        "DELETE "u8.ToArray(),
        "PATCH "u8.ToArray(),
        "OPTIONS "u8.ToArray(),
        "CONNECT "u8.ToArray(),
        "TRACE "u8.ToArray(),
    ];

    internal enum TcpPeekParseResult
    {
        NeedMoreData = 0,
        Matched = 1,
        NotMatched = 2,
    }

    private enum TcpPeekMode
    {
        PendingChunk1 = 0,
        Tls = 1,
        Http = 2,
        TcpDns = 3,
        Done = 4,
    }

    private sealed class TcpStreamTelemetryState : IDisposable
    {
        private readonly HostVpnTunnelBridge _bridge;
        private readonly string _defaultProtocol;
        private readonly string _remoteEndpoint;
        private readonly ushort _remotePort;
        private readonly string? _fallbackDomain;
        private readonly bool _isTcpDnsPort;
        private readonly Lock _lock = new();

        private Timer? _timeoutTimer;
        private byte[]? _peekBuffer;
        private int _peekLength;
        private TcpPeekMode _peekMode;
        private bool _initialEmitted;
        private bool _closed;
        private string _emittedProtocol;
        private string? _emittedDomain;
        private long _streamBytesSent;
        private long _lastReportedBytesSent;
        private long _nextBytesWatermark = TcpBytesUpdateWatermark;

        public TcpStreamTelemetryState(
            HostVpnTunnelBridge bridge,
            string defaultProtocol,
            string remoteEndpoint,
            ushort remotePort,
            string? fallbackDomain,
            bool isTcpDnsPort)
        {
            _bridge = bridge;
            _defaultProtocol = defaultProtocol;
            _remoteEndpoint = remoteEndpoint;
            _remotePort = remotePort;
            _fallbackDomain = fallbackDomain;
            _isTcpDnsPort = isTcpDnsPort;
            _emittedProtocol = defaultProtocol;
            _emittedDomain = fallbackDomain;
            _peekMode = TcpPeekMode.PendingChunk1;
        }

        public void StartTimeout()
        {
            lock (_lock)
            {
                if (_closed || _initialEmitted || _timeoutTimer is not null)
                {
                    return;
                }

                _timeoutTimer = new Timer(
                    static state => ((TcpStreamTelemetryState)state!).OnTimeoutElapsed(),
                    this,
                    dueTime: (int)s_tcpPeekTimeout.TotalMilliseconds,
                    period: Timeout.Infinite);
            }
        }

        public void OnChunkSent(ReadOnlySpan<byte> chunk)
        {
            Timer? timerToDispose = null;
            byte[]? bufferToReturn = null;
            bool shouldEmitInitial = false;
            string initialProtocol = _defaultProtocol;
            string? initialDomain = _fallbackDomain;
            long bytesUpdateDelta = 0;
            string updateProtocol = _defaultProtocol;
            string? updateDomain = _fallbackDomain;

            lock (_lock)
            {
                _streamBytesSent += chunk.Length;

                if (!_initialEmitted && chunk.Length > 0)
                {
                    if (_peekMode == TcpPeekMode.PendingChunk1)
                    {
                        if (_isTcpDnsPort)
                        {
                            _peekMode = TcpPeekMode.TcpDns;
                        }
                        else if (chunk[0] == 0x16)
                        {
                            _peekMode = TcpPeekMode.Tls;
                        }
                        else if (CouldStartWithHttpVerb(chunk))
                        {
                            _peekMode = TcpPeekMode.Http;
                        }
                        else
                        {
                            _peekMode = TcpPeekMode.Done;
                        }
                    }

                    if (_peekMode != TcpPeekMode.Done)
                    {
                        _peekBuffer ??= ArrayPool<byte>.Shared.Rent(TcpPeekBufferSize);
                        int copyLen = Math.Min(chunk.Length, TcpPeekBufferSize - _peekLength);
                        if (copyLen > 0)
                        {
                            chunk[..copyLen].CopyTo(_peekBuffer.AsSpan(_peekLength, copyLen));
                            _peekLength += copyLen;
                        }

                        ReadOnlySpan<byte> peekSpan = _peekBuffer.AsSpan(0, _peekLength);
                        TcpPeekParseResult parseResult;
                        string? parsedHost;
                        switch (_peekMode)
                        {
                            case TcpPeekMode.Tls:
                                parseResult = TryParseTlsClientHelloSni(peekSpan, out parsedHost);
                                break;
                            case TcpPeekMode.Http:
                                parseResult = TryParseHttpHostHeader(peekSpan, out parsedHost);
                                break;
                            case TcpPeekMode.TcpDns:
                                parseResult = TryParseTcpDnsQuestionName(peekSpan, out parsedHost);
                                break;
                            default:
                                parseResult = TcpPeekParseResult.NotMatched;
                                parsedHost = null;
                                break;
                        }

                        if (parseResult == TcpPeekParseResult.Matched && !string.IsNullOrWhiteSpace(parsedHost))
                        {
                            string resolvedProtocol = _peekMode == TcpPeekMode.TcpDns ? "DNS" : _defaultProtocol;
                            FinishInitialLocked(
                                resolvedProtocol,
                                parsedHost,
                                out timerToDispose,
                                out bufferToReturn);
                            shouldEmitInitial = true;
                            initialProtocol = _emittedProtocol;
                            initialDomain = _emittedDomain;
                        }
                        else if (parseResult == TcpPeekParseResult.NotMatched || _peekLength >= TcpPeekBufferSize)
                        {
                            FinishInitialLocked(
                                _defaultProtocol,
                                _fallbackDomain,
                                out timerToDispose,
                                out bufferToReturn);
                            shouldEmitInitial = true;
                            initialProtocol = _emittedProtocol;
                            initialDomain = _emittedDomain;
                        }
                    }
                    else
                    {
                        FinishInitialLocked(
                            _defaultProtocol,
                            _fallbackDomain,
                            out timerToDispose,
                            out bufferToReturn);
                        shouldEmitInitial = true;
                        initialProtocol = _emittedProtocol;
                        initialDomain = _emittedDomain;
                    }
                }

                if (_initialEmitted && _streamBytesSent >= _nextBytesWatermark)
                {
                    if (_streamBytesSent > _lastReportedBytesSent)
                    {
                        _lastReportedBytesSent = _streamBytesSent;
                        _nextBytesWatermark = ComputeNextWatermark(_streamBytesSent);
                        bytesUpdateDelta = _streamBytesSent;
                        updateProtocol = _emittedProtocol;
                        updateDomain = _emittedDomain;
                    }
                }
            }

            if (bufferToReturn is not null)
            {
                ArrayPool<byte>.Shared.Return(bufferToReturn);
            }

            timerToDispose?.Dispose();

            if (shouldEmitInitial)
            {
                _bridge.EmitHostNetworkEventBestEffort(
                    protocol: initialProtocol,
                    remoteEndpoint: _remoteEndpoint,
                    domainName: initialDomain,
                    remotePort: _remotePort,
                    isBlocked: false,
                    bytesSent: 0);
            }

            if (bytesUpdateDelta > 0)
            {
                _bridge.EmitHostNetworkEventBestEffort(
                    protocol: updateProtocol,
                    remoteEndpoint: _remoteEndpoint,
                    domainName: updateDomain,
                    remotePort: _remotePort,
                    isBlocked: false,
                    bytesSent: bytesUpdateDelta,
                    outcome: "bytes_update");
            }
        }

        public void OnStreamClosed()
        {
            Timer? timerToDispose;
            byte[]? bufferToReturn;
            bool emitInitial = false;
            long initialBytes = 0;
            long closeUpdateDelta = 0;
            string protocol;
            string? domain;

            lock (_lock)
            {
                if (_closed)
                {
                    return;
                }

                _closed = true;
                if (!_initialEmitted)
                {
                    FinishInitialLocked(
                        _defaultProtocol,
                        _fallbackDomain,
                        out timerToDispose,
                        out bufferToReturn);
                    emitInitial = true;
                    initialBytes = _streamBytesSent;
                    _lastReportedBytesSent = _streamBytesSent;
                    protocol = _emittedProtocol;
                    domain = _emittedDomain;
                }
                else
                {
                    timerToDispose = _timeoutTimer;
                    _timeoutTimer = null;
                    bufferToReturn = _peekBuffer;
                    _peekBuffer = null;
                    protocol = _emittedProtocol;
                    domain = _emittedDomain;
                    if (_streamBytesSent > _lastReportedBytesSent)
                    {
                        closeUpdateDelta = _streamBytesSent;
                        _lastReportedBytesSent = _streamBytesSent;
                    }
                }
            }

            if (bufferToReturn is not null)
            {
                ArrayPool<byte>.Shared.Return(bufferToReturn);
            }

            timerToDispose?.Dispose();

            if (emitInitial)
            {
                _bridge.EmitHostNetworkEventBestEffort(
                    protocol: protocol,
                    remoteEndpoint: _remoteEndpoint,
                    domainName: domain,
                    remotePort: _remotePort,
                    isBlocked: false,
                    bytesSent: initialBytes);
            }
            else if (closeUpdateDelta > 0)
            {
                _bridge.EmitHostNetworkEventBestEffort(
                    protocol: protocol,
                    remoteEndpoint: _remoteEndpoint,
                    domainName: domain,
                    remotePort: _remotePort,
                    isBlocked: false,
                    bytesSent: closeUpdateDelta,
                    outcome: "bytes_update");
            }
        }

        public void Dispose() => OnStreamClosed();

        private void OnTimeoutElapsed()
        {
            Timer? timerToDispose;
            byte[]? bufferToReturn;
            string protocol;
            string? domain;

            lock (_lock)
            {
                if (_initialEmitted)
                {
                    return;
                }

                FinishInitialLocked(
                    _defaultProtocol,
                    _fallbackDomain,
                    out timerToDispose,
                    out bufferToReturn);
                protocol = _emittedProtocol;
                domain = _emittedDomain;
            }

            if (bufferToReturn is not null)
            {
                ArrayPool<byte>.Shared.Return(bufferToReturn);
            }

            timerToDispose?.Dispose();

            _bridge.EmitHostNetworkEventBestEffort(
                protocol: protocol,
                remoteEndpoint: _remoteEndpoint,
                domainName: domain,
                remotePort: _remotePort,
                isBlocked: false,
                bytesSent: 0);
        }

        private void FinishInitialLocked(
            string protocol,
            string? domain,
            out Timer? timerToDispose,
            out byte[]? bufferToReturn)
        {
            _initialEmitted = true;
            _peekMode = TcpPeekMode.Done;
            _emittedProtocol = protocol;
            _emittedDomain = domain;
            timerToDispose = _timeoutTimer;
            _timeoutTimer = null;
            bufferToReturn = _peekBuffer;
            _peekBuffer = null;
        }

        private static long ComputeNextWatermark(long currentBytes)
        {
            long next = currentBytes < MaxTcpBytesUpdateStep
                ? Math.Min(MaxTcpBytesUpdateStep, Math.Max(TcpBytesUpdateWatermark * 4L, currentBytes * 4L))
                : currentBytes + MaxTcpBytesUpdateStep;
            return next <= currentBytes ? currentBytes + TcpBytesUpdateWatermark : next;
        }
    }

    private readonly Func<CancellationToken, Task<Stream>> _transportFactory;
    private readonly Func<string?, string?, ResolvedHostVpnAdapter?> _adapterResolver;
    private readonly Func<ResolvedHostVpnAdapter?, VpnEgressAccessPolicy> _policyBuilder;
    private readonly Func<byte[]?>? _sessionKeyProvider;
    private readonly Action<TelemetryNetworkEvent>? _onHostNetworkEvent;
    private readonly bool _allowLoopbackForTests;
    private readonly ushort _dnsPortOverride;
    private readonly ILogger? _logger;
    private readonly Lock _cacheLock = new();
    private readonly Lock _networkEventsLock = new();
    private readonly CancellationTokenSource _shutdownCts = new();
    private readonly ConcurrentDictionary<long, Socket> _activeSockets = new();
    private readonly HostDnsResolutionTable _dnsResolutionTable = new();

    private string? _vpnAdapterId;
    private string? _vpnAdapterName;
    private AdapterPolicyState? _cachedState;
    private bool _wasAdapterUsable;
    private string? _lastObservedAdapterId;
    private int? _lastObservedV4IfIndex;
    private IPAddress? _lastObservedV4Ip;
    private int? _lastObservedV6IfIndex;
    private IPAddress? _lastObservedV6Ip;

    internal const int MaxActiveSockets = 1024;

    [StructLayout(LayoutKind.Explicit, Size = 128)]
    private struct PaddedAtomicInt64
    {
        [FieldOffset(64)]
        public long Value;
    }

    public long TotalBytesSent => Interlocked.Read(ref _totalBytesSent.Value);

    public long TotalBytesReceived => Interlocked.Read(ref _totalBytesReceived.Value);

    private VpnTunnelMux? _activeMux;
    private Task? _reconnectLoopTask;
    private long _nextSocketKey;
    private int _activeSocketCount;
    private int _activeUdpSessions;
    private PaddedAtomicInt64 _totalBytesSent;
    private PaddedAtomicInt64 _totalBytesReceived;
    private int _started;
    private int _networkEventsSubscribed;
    private int _disposed;

    public HostVpnTunnelBridge(
        Guid runtimeVmId,
        string? vpnAdapterId,
        string? vpnAdapterName,
        ILogger? logger = null,
        Func<byte[]?>? sessionKeyProvider = null,
        Action<TelemetryNetworkEvent>? onHostNetworkEvent = null)
        : this(
            async ct => await HvSocketClient.ConnectAsync(
                runtimeVmId,
                SandvisorConstants.VpnTunnelServiceId,
                s_hvSocketConnectTimeout,
                ct).ConfigureAwait(false),
            HostVpnAdapterDiscovery.ResolveAdapterBinding,
            HostVpnAdapterDiscovery.BuildHostAndNonVpnBlockedPolicy,
            vpnAdapterId,
            vpnAdapterName,
            allowLoopbackForTests: false,
            dnsPortOverride: StandardDnsPort,
            logger: logger,
            sessionKeyProvider: sessionKeyProvider,
            onHostNetworkEvent: onHostNetworkEvent)
    {
        if (runtimeVmId == Guid.Empty)
        {
            throw new ArgumentException("Runtime VM ID must be non-empty.", nameof(runtimeVmId));
        }
    }

    internal HostVpnTunnelBridge(
        Func<CancellationToken, Task<Stream>> transportFactory,
        Func<string?, string?, ResolvedHostVpnAdapter?>? adapterResolver = null,
        Func<ResolvedHostVpnAdapter?, VpnEgressAccessPolicy>? policyBuilder = null,
        string? vpnAdapterId = null,
        string? vpnAdapterName = null,
        bool allowLoopbackForTests = false,
        ushort dnsPortOverride = StandardDnsPort,
        ILogger? logger = null,
        Func<byte[]?>? sessionKeyProvider = null,
        Action<TelemetryNetworkEvent>? onHostNetworkEvent = null)
    {
        ArgumentNullException.ThrowIfNull(transportFactory);

        _transportFactory = transportFactory;
        _adapterResolver = adapterResolver ?? HostVpnAdapterDiscovery.ResolveAdapterBinding;
        _policyBuilder = policyBuilder ?? HostVpnAdapterDiscovery.BuildHostAndNonVpnBlockedPolicy;
        _sessionKeyProvider = sessionKeyProvider;
        _onHostNetworkEvent = onHostNetworkEvent;
        _vpnAdapterId = string.IsNullOrWhiteSpace(vpnAdapterId) ? null : vpnAdapterId.Trim();
        _vpnAdapterName = string.IsNullOrWhiteSpace(vpnAdapterName) ? null : vpnAdapterName.Trim();
        _allowLoopbackForTests = allowLoopbackForTests;
        _dnsPortOverride = dnsPortOverride == 0 ? StandardDnsPort : dnsPortOverride;
        _logger = logger;
    }

    public bool IsRunning => Volatile.Read(ref _started) != 0 && Volatile.Read(ref _disposed) == 0;

    public bool IsMuxConnected => Volatile.Read(ref _activeMux)?.IsConnected == true;

    public int ActiveOutboundSocketCount => _activeSockets.Count;

    internal HostDnsResolutionTable DnsResolutionTable => _dnsResolutionTable;

    public void Start()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (Interlocked.CompareExchange(ref _started, 1, 0) != 0)
        {
            throw new InvalidOperationException("HostVpnTunnelBridge has already been started.");
        }

        lock (_networkEventsLock)
        {
            if (Volatile.Read(ref _disposed) == 0 && _networkEventsSubscribed == 0)
            {
                NetworkChange.NetworkAddressChanged += OnNetworkEnvironmentChanged;
                NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailabilityChanged;
                _networkEventsSubscribed = 1;
            }
        }

        _ = GetOrRefreshAdapterState();
        _reconnectLoopTask = Task.Run(() => ReconnectLoopAsync(_shutdownCts.Token), CancellationToken.None);
    }

    public void UpdateTargetAdapter(string? adapterId, string? adapterName)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        string? normalizedId = string.IsNullOrWhiteSpace(adapterId) ? null : adapterId.Trim();
        string? normalizedName = string.IsNullOrWhiteSpace(adapterName) ? null : adapterName.Trim();

        lock (_cacheLock)
        {
            _vpnAdapterId = normalizedId;
            _vpnAdapterName = normalizedName;
            _cachedState = null;
            _wasAdapterUsable = false;
            _lastObservedAdapterId = null;
            _lastObservedV4IfIndex = null;
            _lastObservedV4Ip = null;
            _lastObservedV6IfIndex = null;
            _lastObservedV6Ip = null;
        }

        AbortAllActiveConnections();
        _dnsResolutionTable.Clear();
        _ = GetOrRefreshAdapterState();

        if (_logger is not null && _logger.IsEnabled(LogLevel.Information))
        {
            string targetIdDisplay = normalizedId ?? "(none)";
            string targetNameDisplay = normalizedName ?? "(none)";
            HostVpnTunnelBridgeLog.TargetAdapterUpdated(_logger, targetIdDisplay, targetNameDisplay);
        }
    }

    internal void InvalidateAndEvaluateKillSwitchForTesting()
    {
        lock (_cacheLock)
        {
            _cachedState = null;
        }

        _ = GetOrRefreshAdapterState();
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        lock (_networkEventsLock)
        {
            if (_networkEventsSubscribed != 0)
            {
                NetworkChange.NetworkAddressChanged -= OnNetworkEnvironmentChanged;
                NetworkChange.NetworkAvailabilityChanged -= OnNetworkAvailabilityChanged;
                _networkEventsSubscribed = 0;
            }
        }

        try
        {
            await _shutdownCts.CancelAsync().ConfigureAwait(false);
        }
        catch (ObjectDisposedException)
        {
            // Already disposed.
        }

        AbortAllActiveConnections();

        VpnTunnelMux? mux = Interlocked.Exchange(ref _activeMux, null);
        if (mux is not null)
        {
            await DisposeMuxBestEffortAsync(mux).ConfigureAwait(false);
        }

        if (_reconnectLoopTask is not null)
        {
            await AwaitTaskIgnoreShutdownErrorsAsync(_reconnectLoopTask).ConfigureAwait(false);
            _reconnectLoopTask = null;
        }

        _shutdownCts.Dispose();
    }

    private void OnNetworkEnvironmentChanged(object? sender, EventArgs e)
    {
        HandleHostNetworkChanged();
    }

    private void OnNetworkAvailabilityChanged(object? sender, NetworkAvailabilityEventArgs e)
    {
        HandleHostNetworkChanged();
    }

    private void HandleHostNetworkChanged()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        lock (_cacheLock)
        {
            _cachedState = null;
        }

        try
        {
            _ = GetOrRefreshAdapterState();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Ignore transient enumeration failure inside network notification callback.
        }
    }

    private (ResolvedHostVpnAdapter? Adapter, VpnEgressAccessPolicy Policy) GetOrRefreshAdapterState()
    {
        long now = Stopwatch.GetTimestamp();
        string? adapterId;
        string? adapterName;

        lock (_cacheLock)
        {
            if (_cachedState is AdapterPolicyState cached && now < cached.ExpiresAtTimestamp)
            {
                return (cached.Adapter, cached.Policy);
            }

            adapterId = _vpnAdapterId;
            adapterName = _vpnAdapterName;
        }

        ResolvedHostVpnAdapter? resolved = _adapterResolver(adapterId, adapterName);
        VpnEgressAccessPolicy policy = _policyBuilder(resolved);
        long expiresAt = now + (long)(s_adapterCacheTtl.TotalSeconds * Stopwatch.Frequency);
        bool killSwitchTriggered = false;
        string? lostAdapterName = null;

        lock (_cacheLock)
        {
            // Only commit cache if target adapter didn't change concurrently.
            if (!string.Equals(_vpnAdapterId, adapterId, StringComparison.OrdinalIgnoreCase)
                || !string.Equals(_vpnAdapterName, adapterName, StringComparison.OrdinalIgnoreCase))
            {
                if (_cachedState is AdapterPolicyState newer)
                {
                    return (newer.Adapter, newer.Policy);
                }

                return (resolved, policy);
            }

            _cachedState = new AdapterPolicyState(resolved, policy, expiresAt);

            bool nowUsable = resolved is not null && resolved.IsUp;
            if (_wasAdapterUsable)
            {
                bool bindingChanged = !nowUsable
                    || !string.Equals(resolved!.Id, _lastObservedAdapterId, StringComparison.OrdinalIgnoreCase)
                    || resolved.Ipv4InterfaceIndex != _lastObservedV4IfIndex
                    || !Equals(resolved.Ipv4Address, _lastObservedV4Ip)
                    || resolved.Ipv6InterfaceIndex != _lastObservedV6IfIndex
                    || !Equals(resolved.Ipv6Address, _lastObservedV6Ip);

                if (bindingChanged)
                {
                    killSwitchTriggered = true;
                    lostAdapterName = _vpnAdapterName ?? _lastObservedAdapterId ?? "(unknown)";
                }
            }

            _wasAdapterUsable = nowUsable;
            _lastObservedAdapterId = resolved?.Id;
            _lastObservedV4IfIndex = resolved?.Ipv4InterfaceIndex;
            _lastObservedV4Ip = resolved?.Ipv4Address;
            _lastObservedV6IfIndex = resolved?.Ipv6InterfaceIndex;
            _lastObservedV6Ip = resolved?.Ipv6Address;
        }

        if (killSwitchTriggered)
        {
            AbortAllActiveConnections();
            if (_logger is not null && _logger.IsEnabled(LogLevel.Warning))
            {
                string safeAdapterName = lostAdapterName ?? "(unknown)";
                HostVpnTunnelBridgeLog.KillSwitchActivated(_logger, safeAdapterName);
            }
        }

        return (resolved, policy);
    }

    private void AbortAllActiveConnections()
    {
        foreach (KeyValuePair<long, Socket> entry in _activeSockets)
        {
            if (_activeSockets.TryRemove(entry.Key, out Socket? socket))
            {
                Interlocked.Decrement(ref _activeSocketCount);
                CloseSocketBestEffort(socket);
            }
        }

        Volatile.Read(ref _activeMux)?.ResetAllActiveStreams();
    }

    private bool TryTrackSocket(Socket socket, out long key)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            CloseSocketBestEffort(socket);
            key = 0;
            return false;
        }

        if (Interlocked.Increment(ref _activeSocketCount) > MaxActiveSockets)
        {
            Interlocked.Decrement(ref _activeSocketCount);
            CloseSocketBestEffort(socket);
            key = 0;
            return false;
        }

        key = Interlocked.Increment(ref _nextSocketKey);
        _activeSockets[key] = socket;
        if (Volatile.Read(ref _disposed) != 0 && _activeSockets.TryRemove(key, out _))
        {
            Interlocked.Decrement(ref _activeSocketCount);
            CloseSocketBestEffort(socket);
            key = 0;
            return false;
        }

        return true;
    }

    private void UntrackSocket(long key, Socket? socket)
    {
        if (key != 0 && _activeSockets.TryRemove(key, out _))
        {
            Interlocked.Decrement(ref _activeSocketCount);
        }

        CloseSocketBestEffort(socket);
    }

    private async Task ReconnectLoopAsync(CancellationToken shutdownToken)
    {
        int consecutiveFailures = 0;

        while (!shutdownToken.IsCancellationRequested)
        {
            long attemptStart = Stopwatch.GetTimestamp();
            VpnTunnelMux? mux = null;

            try
            {
                Stream transport = await _transportFactory(shutdownToken).ConfigureAwait(false);
                if (shutdownToken.IsCancellationRequested)
                {
                    await transport.DisposeAsync().ConfigureAwait(false);
                    break;
                }

                byte[]? sessionKey = _sessionKeyProvider?.Invoke();
                if (sessionKey is not null)
                {
                    try
                    {
                        await HvSocketChannelAuth.AuthenticateClientAsync(
                            transport,
                            sessionKey,
                            HvSocketAuthChannel.Vpn,
                            cancellationToken: shutdownToken).ConfigureAwait(false);
                    }
                    catch
                    {
                        await transport.DisposeAsync().ConfigureAwait(false);
                        throw;
                    }
                }

                mux = new VpnTunnelMux(transport, HandleIncomingStreamAsync, ownsTransport: true);
                Volatile.Write(ref _activeMux, mux);

                if (_logger is not null && _logger.IsEnabled(LogLevel.Debug))
                {
                    HostVpnTunnelBridgeLog.MuxConnected(_logger);
                }

                _ = GetOrRefreshAdapterState();

                while (!shutdownToken.IsCancellationRequested && !mux.Completion.IsCompleted)
                {
                    using var waitCts = CancellationTokenSource.CreateLinkedTokenSource(shutdownToken);
                    waitCts.CancelAfter(s_killSwitchPollInterval);
                    try
                    {
                        await mux.Completion.WaitAsync(waitCts.Token).ConfigureAwait(false);
                        break;
                    }
                    catch (OperationCanceledException) when (!shutdownToken.IsCancellationRequested)
                    {
                        _ = GetOrRefreshAdapterState();
                    }
                }

                consecutiveFailures = Stopwatch.GetElapsedTime(attemptStart) >= TimeSpan.FromSeconds(2)
                    ? 0
                    : consecutiveFailures + 1;
            }
            catch (OperationCanceledException) when (shutdownToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex) when (ex is IOException or SocketException or TimeoutException or ObjectDisposedException or OperationCanceledException or UnauthorizedAccessException)
            {
                consecutiveFailures++;
                if (_logger is not null && _logger.IsEnabled(LogLevel.Debug))
                {
                    HostVpnTunnelBridgeLog.MuxTransportRetry(_logger, consecutiveFailures, ex.Message);
                }
            }
            finally
            {
                if (mux is not null)
                {
                    _ = Interlocked.CompareExchange(ref _activeMux, null, mux);
                    await DisposeMuxBestEffortAsync(mux).ConfigureAwait(false);
                }
            }

            if (shutdownToken.IsCancellationRequested)
            {
                break;
            }

            int delayMs = consecutiveFailures switch
            {
                <= 0 => 100,
                1 => 150,
                2 => 300,
                3 => 600,
                _ => 1200,
            };

            try
            {
                await Task.Delay(delayMs, shutdownToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private async Task HandleIncomingStreamAsync(VpnMuxStream muxStream, CancellationToken bridgeToken)
    {
        VpnSocks5Request? maybeRequest = await VpnSocks5Protocol
            .ReadServerHandshakeAsync(muxStream, bridgeToken)
            .ConfigureAwait(false);

        if (maybeRequest is null)
        {
            await muxStream.ShutdownWriteAsync(bridgeToken).ConfigureAwait(false);
            return;
        }

        VpnSocks5Request request = maybeRequest.Value;
        (ResolvedHostVpnAdapter? adapter, VpnEgressAccessPolicy policy) = GetOrRefreshAdapterState();
        if (adapter is null || !adapter.IsUp)
        {
            await SendReplyBestEffortAsync(muxStream, VpnSocks5Protocol.ReplyNetworkUnreachable, bridgeToken)
                .ConfigureAwait(false);
            return;
        }

        switch (request.Command)
        {
            case VpnSocks5Protocol.CmdConnect:
                await HandleTcpConnectAsync(muxStream, request, adapter, policy, bridgeToken).ConfigureAwait(false);
                break;

            case VpnSocks5Protocol.CmdUdpInTcp:
                await HandleUdpInTcpAsync(muxStream, request, bridgeToken).ConfigureAwait(false);
                break;

            default:
                await SendReplyBestEffortAsync(muxStream, VpnSocks5Protocol.ReplyCommandNotSupported, bridgeToken)
                    .ConfigureAwait(false);
                break;
        }
    }

    private async Task HandleTcpConnectAsync(
        VpnMuxStream muxStream,
        VpnSocks5Request request,
        ResolvedHostVpnAdapter adapter,
        VpnEgressAccessPolicy policy,
        CancellationToken bridgeToken)
    {
        IPAddress? targetIp = request.IpAddress;
        ushort targetPort = request.Port;
        bool isDnsQuery = false;

        if (request.AddressType == VpnSocks5Protocol.AtypDomain)
        {
            if (string.IsNullOrWhiteSpace(request.DomainName))
            {
                await SendReplyBestEffortAsync(muxStream, VpnSocks5Protocol.ReplyAddressTypeNotSupported, bridgeToken)
                    .ConfigureAwait(false);
                return;
            }

            string domain = request.DomainName.Trim();
            if (IPAddress.TryParse(domain, out IPAddress? parsedDomainIp))
            {
                targetIp = parsedDomainIp;
            }
            else
            {
                targetIp = await TryResolveDomainViaPinnedDnsAsync(domain, adapter, policy, bridgeToken)
                    .ConfigureAwait(false);
                if (targetIp is null)
                {
                    await SendReplyBestEffortAsync(muxStream, VpnSocks5Protocol.ReplyAddressTypeNotSupported, bridgeToken)
                        .ConfigureAwait(false);
                    return;
                }
            }
        }

        if (targetIp is null)
        {
            await SendReplyBestEffortAsync(muxStream, VpnSocks5Protocol.ReplyAddressTypeNotSupported, bridgeToken)
                .ConfigureAwait(false);
            return;
        }

        if (targetIp.IsIPv4MappedToIPv6)
        {
            targetIp = targetIp.MapToIPv4();
        }

        // Rewrite virtual guest DNS IP (10.253.0.1 / fd53:5650:4e00::1) on port 53 to VPN DNS server.
        if (IsVirtualDnsGateway(targetIp) && targetPort == StandardDnsPort)
        {
            if (!TrySelectDnsForwardTarget(targetIp, adapter, out IPAddress? dnsIp))
            {
                await SendReplyBestEffortAsync(muxStream, VpnSocks5Protocol.ReplyNetworkUnreachable, bridgeToken)
                    .ConfigureAwait(false);
                return;
            }

            targetIp = dnsIp;
            targetPort = _dnsPortOverride;
            isDnsQuery = true;
        }

        bool isTcpDnsPort = isDnsQuery || targetPort == StandardDnsPort || targetPort == _dnsPortOverride;
        // Only trust DNS answers from an authorized VPN DNS resolver (never from arbitrary public port-53 peers)
        // when indexing IP->domain mappings into _dnsResolutionTable, preventing HostVerified domain spoofing.
        bool isTrustedTcpDnsResolver = isDnsQuery
            || ((targetPort == StandardDnsPort || targetPort == _dnsPortOverride)
                && policy.IsAllowedDnsAddress(targetIp));
        string? initialDomain = ResolveInitialDomainName(request.DomainName, targetIp);

        // IPv6 leak guard & IPv4 presence check.
        if (targetIp.AddressFamily == AddressFamily.InterNetworkV6 && !SupportsIpv6(adapter))
        {
            EmitHostNetworkEventBestEffort(
                protocol: isDnsQuery ? "DNS" : "TCP",
                remoteEndpoint: targetIp.ToString(),
                domainName: initialDomain,
                remotePort: targetPort,
                isBlocked: false,
                bytesSent: 0,
                outcome: "ipv6_unsupported");
            await SendReplyBestEffortAsync(muxStream, VpnSocks5Protocol.ReplyNetworkUnreachable, bridgeToken)
                .ConfigureAwait(false);
            return;
        }

        if (targetIp.AddressFamily == AddressFamily.InterNetwork && !SupportsIpv4(adapter))
        {
            await SendReplyBestEffortAsync(muxStream, VpnSocks5Protocol.ReplyNetworkUnreachable, bridgeToken)
                .ConfigureAwait(false);
            return;
        }

        if (!_allowLoopbackForTests && policy.IsBlocked(targetIp, isDnsQuery))
        {
            EmitHostNetworkEventBestEffort(
                protocol: isDnsQuery ? "DNS" : "TCP",
                remoteEndpoint: targetIp.ToString(),
                domainName: initialDomain,
                remotePort: targetPort,
                isBlocked: true,
                bytesSent: 0);
            await SendReplyBestEffortAsync(muxStream, VpnSocks5Protocol.ReplyNotAllowedByRuleset, bridgeToken)
                .ConfigureAwait(false);
            return;
        }

        var outboundSocket = new Socket(targetIp.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
        {
            NoDelay = true,
        };

        if (!TryTrackSocket(outboundSocket, out long socketKey))
        {
            await SendReplyBestEffortAsync(muxStream, VpnSocks5Protocol.ReplyGeneralFailure, bridgeToken)
                .ConfigureAwait(false);
            return;
        }
        try
        {
            PinSocketToAdapter(outboundSocket, targetIp.AddressFamily, adapter, bindAlwaysForUdp: false);

            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(bridgeToken);
            connectCts.CancelAfter(s_tcpConnectTimeout);

            try
            {
                await outboundSocket.ConnectAsync(new IPEndPoint(targetIp, targetPort), connectCts.Token)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!bridgeToken.IsCancellationRequested)
            {
                EmitHostNetworkEventBestEffort(
                    protocol: isDnsQuery ? "DNS" : "TCP",
                    remoteEndpoint: targetIp.ToString(),
                    domainName: initialDomain,
                    remotePort: targetPort,
                    isBlocked: false,
                    bytesSent: 0,
                    outcome: "failed");
                await SendReplyBestEffortAsync(muxStream, VpnSocks5Protocol.ReplyHostUnreachable, bridgeToken)
                    .ConfigureAwait(false);
                return;
            }
            catch (SocketException ex)
            {
                EmitHostNetworkEventBestEffort(
                    protocol: isDnsQuery ? "DNS" : "TCP",
                    remoteEndpoint: targetIp.ToString(),
                    domainName: initialDomain,
                    remotePort: targetPort,
                    isBlocked: false,
                    bytesSent: 0,
                    outcome: "failed");
                byte replyCode = MapSocketErrorToSocksReply(ex.SocketErrorCode);
                await SendReplyBestEffortAsync(muxStream, replyCode, bridgeToken).ConfigureAwait(false);
                return;
            }

            // Never echo the host VPN adapter's local IP or ephemeral source port back to the guest.
            IPAddress zeroBindAddr = targetIp.AddressFamily == AddressFamily.InterNetworkV6
                ? IPAddress.IPv6Any
                : IPAddress.Any;
            await VpnSocks5Protocol.WriteServerReplyAsync(
                muxStream,
                VpnSocks5Protocol.ReplySucceeded,
                zeroBindAddr,
                0,
                bridgeToken).ConfigureAwait(false);

            using TcpStreamTelemetryState? telemetryState = _onHostNetworkEvent is not null
                ? new TcpStreamTelemetryState(
                    this,
                    defaultProtocol: isDnsQuery ? "DNS" : "TCP",
                    remoteEndpoint: targetIp.ToString(),
                    remotePort: targetPort,
                    fallbackDomain: initialDomain,
                    isTcpDnsPort: isTcpDnsPort)
                : null;

            using var relayCts = CancellationTokenSource.CreateLinkedTokenSource(bridgeToken);
            Task streamToSocket = RelayMuxToTcpSocketAsync(muxStream, outboundSocket, relayCts, telemetryState);
            Task socketToStream = RelayTcpSocketToMuxAsync(outboundSocket, muxStream, relayCts, isTrustedTcpDnsResolver);

            await Task.WhenAll(streamToSocket, socketToStream).ConfigureAwait(false);
        }
        finally
        {
            UntrackSocket(socketKey, outboundSocket);
        }
    }

    private async Task HandleUdpInTcpAsync(
        VpnMuxStream muxStream,
        VpnSocks5Request request,
        CancellationToken bridgeToken)
    {
        _ = request;
        if (Interlocked.Increment(ref _activeUdpSessions) > MaxConcurrentUdpSessions)
        {
            Interlocked.Decrement(ref _activeUdpSessions);
            await SendReplyBestEffortAsync(muxStream, VpnSocks5Protocol.ReplyGeneralFailure, bridgeToken)
                .ConfigureAwait(false);
            return;
        }

        try
        {
            await HandleUdpInTcpCoreAsync(muxStream, bridgeToken).ConfigureAwait(false);
        }
        finally
        {
            Interlocked.Decrement(ref _activeUdpSessions);
        }
    }

    private async Task HandleUdpInTcpCoreAsync(
        VpnMuxStream muxStream,
        CancellationToken bridgeToken)
    {
        await VpnSocks5Protocol.WriteServerReplyAsync(
            muxStream,
            VpnSocks5Protocol.ReplySucceeded,
            IPAddress.Any,
            0,
            bridgeToken).ConfigureAwait(false);

        await using var session = new UdpSessionState(bridgeToken);
        CancellationToken sessionToken = session.SessionCts.Token;
        byte[] payloadBuffer = ArrayPool<byte>.Shared.Rent(VpnSocks5Protocol.MaxUdpPayloadBytes);

        try
        {
            while (!sessionToken.IsCancellationRequested)
            {
                VpnUdpInTcpDatagram? maybeDatagram = await VpnSocks5Protocol
                    .ReadUdpInTcpDatagramAsync(muxStream, payloadBuffer, sessionToken)
                    .ConfigureAwait(false);

                if (maybeDatagram is null)
                {
                    break;
                }

                VpnUdpInTcpDatagram datagram = maybeDatagram.Value;
                (ResolvedHostVpnAdapter? adapter, VpnEgressAccessPolicy policy) = GetOrRefreshAdapterState();
                if (adapter is null || !adapter.IsUp)
                {
                    AbortAllActiveConnections();
                    break;
                }

                IPAddress? targetIp = datagram.DestinationIp;
                ushort targetPort = datagram.DestinationPort;
                if (targetIp is null)
                {
                    if (string.IsNullOrWhiteSpace(datagram.DestinationDomain))
                    {
                        continue;
                    }

                    string domain = datagram.DestinationDomain.Trim();
                    if (IPAddress.TryParse(domain, out IPAddress? parsedIp))
                    {
                        targetIp = parsedIp;
                    }
                    else
                    {
                        targetIp = await TryResolveDomainViaPinnedDnsAsync(domain, adapter, policy, sessionToken)
                            .ConfigureAwait(false);
                        if (targetIp is null)
                        {
                            continue;
                        }
                    }
                }

                if (targetIp.IsIPv4MappedToIPv6)
                {
                    targetIp = targetIp.MapToIPv4();
                }

                bool isVirtualDnsRewrite = false;
                bool isDnsQuery;
                if (IsVirtualDnsGateway(targetIp) && targetPort == StandardDnsPort)
                {
                    if (!TrySelectDnsForwardTarget(targetIp, adapter, out IPAddress? dnsIp))
                    {
                        continue;
                    }

                    ushort? txId = datagram.PayloadLength >= 2
                        ? BinaryPrimitives.ReadUInt16BigEndian(payloadBuffer.AsSpan(0, 2))
                        : null;

                    session.RecordVirtualDnsRewrite(
                        upstreamIp: dnsIp,
                        upstreamPort: _dnsPortOverride,
                        txId: txId,
                        virtualGatewayIp: targetIp,
                        virtualGatewayPort: StandardDnsPort);

                    targetIp = dnsIp;
                    targetPort = _dnsPortOverride;
                    isDnsQuery = true;
                    isVirtualDnsRewrite = true;
                }
                else
                {
                    bool isDnsPort = targetPort == StandardDnsPort || targetPort == _dnsPortOverride;
                    isDnsQuery = isDnsPort && IsPlausibleDnsQueryPayload(payloadBuffer.AsSpan(0, datagram.PayloadLength));
                }

                string? udpDomain = string.IsNullOrWhiteSpace(datagram.DestinationDomain)
                    ? (isDnsQuery
                        ? TryExtractDnsQuestionName(payloadBuffer.AsSpan(0, datagram.PayloadLength))
                        : ResolveInitialDomainName(null, targetIp))
                    : datagram.DestinationDomain.Trim();

                if (!isVirtualDnsRewrite)
                {
                    if (targetIp.AddressFamily == AddressFamily.InterNetworkV6 && !SupportsIpv6(adapter))
                    {
                        EmitHostNetworkEventBestEffort(
                            protocol: isDnsQuery ? "DNS" : "UDP",
                            remoteEndpoint: targetIp.ToString(),
                            domainName: udpDomain,
                            remotePort: targetPort,
                            isBlocked: false,
                            bytesSent: datagram.PayloadLength,
                            outcome: "ipv6_unsupported");
                        continue;
                    }

                    if (targetIp.AddressFamily == AddressFamily.InterNetwork && !SupportsIpv4(adapter))
                    {
                        continue;
                    }
                }

                if (!_allowLoopbackForTests && policy.IsBlocked(targetIp, isDnsQuery))
                {
                    EmitHostNetworkEventBestEffort(
                        protocol: isDnsQuery ? "DNS" : "UDP",
                        remoteEndpoint: targetIp.ToString(),
                        domainName: udpDomain,
                        remotePort: targetPort,
                        isBlocked: true,
                        bytesSent: datagram.PayloadLength);
                    continue;
                }

                if (!isVirtualDnsRewrite
                    && (policy.IsBlocked(targetIp) || policy.IsAllowedDnsAddress(targetIp)))
                {
                    session.RecordDirectTarget(targetIp, targetPort);
                }

                Socket? udpSocket = GetOrCreateSessionUdpSocket(session, targetIp.AddressFamily, adapter, muxStream);
                if (udpSocket is null)
                {
                    continue;
                }

                try
                {
                    int udpBytesSent = await udpSocket.SendToAsync(
                        payloadBuffer.AsMemory(0, datagram.PayloadLength),
                        SocketFlags.None,
                        new IPEndPoint(targetIp, targetPort),
                        sessionToken).ConfigureAwait(false);
                    if (udpBytesSent > 0)
                    {
                        Interlocked.Add(ref _totalBytesSent.Value, udpBytesSent);
                    }

                    EmitHostNetworkEventBestEffort(
                        protocol: isDnsQuery ? "DNS" : "UDP",
                        remoteEndpoint: targetIp.ToString(),
                        domainName: udpDomain,
                        remotePort: targetPort,
                        isBlocked: false,
                        bytesSent: datagram.PayloadLength);
                }
                catch (SocketException)
                {
                    // Drop individual failed UDP sends cleanly without killing session unless canceled.
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Expected on session close or kill-switch abort.
        }
        catch (IOException)
        {
            // Expected when mux stream closes or resets.
        }
        catch (ObjectDisposedException)
        {
            // Expected during teardown.
        }
        finally
        {
            if (session.UdpV4SocketKey != 0 && _activeSockets.TryRemove(session.UdpV4SocketKey, out _))
            {
                Interlocked.Decrement(ref _activeSocketCount);
            }

            if (session.UdpV6SocketKey != 0 && _activeSockets.TryRemove(session.UdpV6SocketKey, out _))
            {
                Interlocked.Decrement(ref _activeSocketCount);
            }

            ArrayPool<byte>.Shared.Return(payloadBuffer);
        }
    }

    private Socket? GetOrCreateSessionUdpSocket(
        UdpSessionState session,
        AddressFamily family,
        ResolvedHostVpnAdapter adapter,
        VpnMuxStream muxStream)
    {
        if (Volatile.Read(ref _disposed) != 0 || session.SessionCts.IsCancellationRequested)
        {
            return null;
        }

        try
        {
            _ = session.TryGetOrAttachSocket(
                family,
                socketFactory: () =>
                {
                    var sock = new Socket(family, SocketType.Dgram, ProtocolType.Udp);
                    try
                    {
                        try
                        {
                            sock.IOControl(SioUdpConnReset, new byte[4], null);
                        }
                        catch (SocketException)
                        {
                            // Ignore if platform doesn't support SIO_UDP_CONNRESET.
                        }

                        PinSocketToAdapter(sock, family, adapter, bindAlwaysForUdp: true);
                        if (!TryTrackSocket(sock, out long key))
                        {
                            throw new SocketException((int)SocketError.TooManyOpenSockets);
                        }
                        if (family == AddressFamily.InterNetworkV6)
                        {
                            session.UdpV6SocketKey = key;
                        }
                        else
                        {
                            session.UdpV4SocketKey = key;
                        }

                        return sock;
                    }
                    catch
                    {
                        sock.Dispose();
                        throw;
                    }
                },
                startReceiveLoop: createdSocket =>
                {
                    Task recvTask = Task.Run(
                        () => ReceiveUdpRepliesLoopAsync(createdSocket, family, session, muxStream),
                        CancellationToken.None);

                    if (family == AddressFamily.InterNetworkV6)
                    {
                        session.UdpV6ReceiveTask = recvTask;
                    }
                    else
                    {
                        session.UdpV4ReceiveTask = recvTask;
                    }
                },
                out Socket result,
                out _);

            return result;
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.TooManyOpenSockets)
        {
            return null;
        }
        catch (SocketException)
        {
            lock (_cacheLock)
            {
                _cachedState = null;
            }

            return null;
        }
        catch (ObjectDisposedException)
        {
            return null;
        }
    }

    private async Task ReceiveUdpRepliesLoopAsync(
        Socket udpSocket,
        AddressFamily family,
        UdpSessionState session,
        VpnMuxStream muxStream)
    {
        byte[] recvBuffer = ArrayPool<byte>.Shared.Rent(VpnSocks5Protocol.MaxUdpPayloadBytes);
        var remoteAny = new IPEndPoint(family == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        CancellationToken token = session.SessionCts.Token;

        try
        {
            while (!token.IsCancellationRequested)
            {
                SocketReceiveFromResult result = await udpSocket
                    .ReceiveFromAsync(recvBuffer, SocketFlags.None, remoteAny, token)
                    .ConfigureAwait(false);

                if (result.ReceivedBytes <= 0 || result.RemoteEndPoint is not IPEndPoint senderEp)
                {
                    continue;
                }

                IPAddress sourceIp = senderEp.Address;
                if (sourceIp.IsIPv4MappedToIPv6)
                {
                    sourceIp = sourceIp.MapToIPv4();
                }

                ushort sourcePort = unchecked((ushort)senderEp.Port);
                ReadOnlyMemory<byte> payloadSlice = recvBuffer.AsMemory(0, result.ReceivedBytes);
                bool wasVirtualDnsRewrite = session.ResolveReplyEndpoint(
                    sourceIp,
                    sourcePort,
                    payloadSlice.Span,
                    out IPAddress reportedSourceIp,
                    out ushort reportedSourcePort);

                bool isTrustedDirectDns = false;
                if (!wasVirtualDnsRewrite && !_allowLoopbackForTests)
                {
                    (_, VpnEgressAccessPolicy currentPolicy) = GetOrRefreshAdapterState();
                    bool isDnsPort = sourcePort == StandardDnsPort || sourcePort == _dnsPortOverride;
                    bool isAllowedDnsIp = currentPolicy.IsAllowedDnsAddress(sourceIp);
                    bool hasActiveDirect = session.HasActiveDirectTarget(sourceIp, sourcePort);

                    if (currentPolicy.IsBlocked(sourceIp))
                    {
                        // Private/blocked IPs may reply only on DNS port when explicitly allowed as VPN DNS
                        // AND directly queried by the guest (not an expired virtual-DNS rewrite).
                        if (!isDnsPort || !isAllowedDnsIp || !hasActiveDirect)
                        {
                            continue;
                        }
                    }
                    else if (isAllowedDnsIp && isDnsPort && !hasActiveDirect)
                    {
                        // Public VPN DNS resolver (e.g. 1.1.1.1:53): drop expired/unmatched virtual-DNS
                        // replies unless the guest explicitly queried that resolver directly.
                        // Non-DNS ports (e.g. QUIC/443, DoQ/853) remain unaffected.
                        continue;
                    }

                    isTrustedDirectDns = isDnsPort && isAllowedDnsIp && hasActiveDirect;
                }

                if (wasVirtualDnsRewrite
                    || isTrustedDirectDns
                    || (_allowLoopbackForTests && (sourcePort == StandardDnsPort || sourcePort == _dnsPortOverride)))
                {
                    _ = TryIndexDnsResponseRecords(payloadSlice.Span, _dnsResolutionTable);
                }

                using var writeTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(token);
                writeTimeoutCts.CancelAfter(s_udpReplyWriteTimeout);
                try
                {
                    await session.WriteLock.WaitAsync(writeTimeoutCts.Token).ConfigureAwait(false);
                    try
                    {
                        await VpnSocks5Protocol.WriteUdpInTcpDatagramAsync(
                            muxStream,
                            reportedSourceIp,
                            reportedSourcePort,
                            payloadSlice,
                            writeTimeoutCts.Token).ConfigureAwait(false);
                        Interlocked.Add(ref _totalBytesReceived.Value, result.ReceivedBytes);
                    }
                    finally
                    {
                        session.WriteLock.Release();
                    }
                }
                catch (OperationCanceledException) when (!token.IsCancellationRequested)
                {
                    // Guest stalled UDP mux consumption (withheld WindowUpdate); tear down stalled session.
                    try
                    {
                        await session.SessionCts.CancelAsync().ConfigureAwait(false);
                    }
                    catch (ObjectDisposedException)
                    {
                        // Session already torn down.
                    }

                    break;
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Expected on session close.
        }
        catch (SocketException)
        {
            // Socket closed by Kill-Switch or session teardown.
        }
        catch (IOException)
        {
            // Mux stream closed.
        }
        catch (ObjectDisposedException)
        {
            // Disposed concurrently.
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(recvBuffer);
        }
    }

    private async Task<IPAddress?> TryResolveDomainViaPinnedDnsAsync(
        string domain,
        ResolvedHostVpnAdapter adapter,
        VpnEgressAccessPolicy policy,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(domain) || domain.Length > 253)
        {
            return null;
        }

        if (!TrySelectDnsForwardTarget(s_virtualDnsGatewayV4, adapter, out IPAddress? dnsServerIp))
        {
            if (!TrySelectDnsForwardTarget(s_virtualDnsGatewayV6, adapter, out dnsServerIp))
            {
                return null;
            }
        }

        if (dnsServerIp is null)
        {
            return null;
        }

        if (!_allowLoopbackForTests && policy.IsBlocked(dnsServerIp, isDnsQuery: true))
        {
            EmitHostNetworkEventBestEffort(
                protocol: "DNS",
                remoteEndpoint: dnsServerIp.ToString(),
                domainName: domain,
                remotePort: _dnsPortOverride,
                isBlocked: true,
                bytesSent: 0);
            return null;
        }

        ushort queryType = SupportsIpv4(adapter) ? (ushort)1 : (ushort)28; // A (1) or AAAA (28)
        IPAddress? resolved = await QuerySingleDnsRecordTypeAsync(
            domain,
            queryType,
            dnsServerIp,
            adapter,
            cancellationToken).ConfigureAwait(false);

        if (resolved is null && queryType == 1 && SupportsIpv6(adapter))
        {
            resolved = await QuerySingleDnsRecordTypeAsync(
                domain,
                28,
                dnsServerIp,
                adapter,
                cancellationToken).ConfigureAwait(false);
        }

        EmitHostNetworkEventBestEffort(
            protocol: "DNS",
            remoteEndpoint: resolved?.ToString() ?? dnsServerIp.ToString(),
            domainName: domain,
            remotePort: _dnsPortOverride,
            isBlocked: false,
            bytesSent: 0);

        return resolved;
    }

    private async Task<IPAddress?> QuerySingleDnsRecordTypeAsync(
        string domain,
        ushort qType,
        IPAddress dnsServerIp,
        ResolvedHostVpnAdapter adapter,
        CancellationToken cancellationToken)
    {
        ushort txId = unchecked((ushort)Random.Shared.Next(1, ushort.MaxValue));
        byte[]? queryPacket = BuildDnsQueryPacket(domain, qType, txId);
        if (queryPacket is null)
        {
            return null;
        }

        var udpSocket = new Socket(dnsServerIp.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        if (!TryTrackSocket(udpSocket, out long socketKey))
        {
            return null;
        }

        try
        {
            PinSocketToAdapter(udpSocket, dnsServerIp.AddressFamily, adapter, bindAlwaysForUdp: true);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(s_dnsResolveTimeout);

            var dnsEndpoint = new IPEndPoint(dnsServerIp, _dnsPortOverride);
            int dnsSent = await udpSocket.SendToAsync(queryPacket, SocketFlags.None, dnsEndpoint, timeoutCts.Token)
                .ConfigureAwait(false);
            if (dnsSent > 0)
            {
                Interlocked.Add(ref _totalBytesSent.Value, dnsSent);
            }

            byte[] responseBuffer = new byte[1024];
            IPAddress expectedDnsIp = dnsServerIp.IsIPv4MappedToIPv6 ? dnsServerIp.MapToIPv4() : dnsServerIp;
            var anyRemote = new IPEndPoint(
                dnsServerIp.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any,
                0);

            while (!timeoutCts.IsCancellationRequested)
            {
                SocketReceiveFromResult recv = await udpSocket
                    .ReceiveFromAsync(
                        responseBuffer,
                        SocketFlags.None,
                        anyRemote,
                        timeoutCts.Token)
                    .ConfigureAwait(false);

                if (recv.RemoteEndPoint is not IPEndPoint senderEp || senderEp.Port != _dnsPortOverride)
                {
                    continue;
                }

                IPAddress actualSenderIp = senderEp.Address.IsIPv4MappedToIPv6
                    ? senderEp.Address.MapToIPv4()
                    : senderEp.Address;
                if (!actualSenderIp.Equals(expectedDnsIp))
                {
                    continue;
                }

                ReadOnlySpan<byte> packet = responseBuffer.AsSpan(0, recv.ReceivedBytes);
                if (packet.Length < 12)
                {
                    continue;
                }

                ushort responseTxId = BinaryPrimitives.ReadUInt16BigEndian(packet[..2]);
                ushort responseFlags = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(2, 2));
                if (responseTxId != txId || (responseFlags & 0x8000) == 0)
                {
                    continue;
                }

                if (recv.ReceivedBytes > 0)
                {
                    Interlocked.Add(ref _totalBytesReceived.Value, recv.ReceivedBytes);
                }

                _ = TryIndexDnsResponseRecords(packet, _dnsResolutionTable);

                // Authoritative response for our transaction ID (including NXDOMAIN / empty answer):
                // return immediately instead of waiting for the full 4-second timeout.
                return ParseFirstAddressFromDnsResponse(packet, txId);
            }

            return null;
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException or ObjectDisposedException)
        {
            return null;
        }
        finally
        {
            UntrackSocket(socketKey, udpSocket);
        }
    }

    internal static bool IsPlausibleDnsQueryPayload(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 12)
        {
            return false;
        }

        ushort flags = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(2, 2));
        bool isResponse = (flags & 0x8000) != 0;
        if (isResponse)
        {
            return false;
        }

        ushort qdCount = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(4, 2));
        ushort anCount = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(6, 2));
        ushort nsCount = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(8, 2));
        ushort arCount = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(10, 2));
        if (qdCount is < 1 or > 8 || anCount != 0 || nsCount != 0 || arCount > 4)
        {
            return false;
        }

        int offset = 12;
        for (int i = 0; i < qdCount; i++)
        {
            if (!TrySkipDnsName(payload, ref offset) || offset + 4 > payload.Length)
            {
                return false;
            }

            offset += 4; // QTYPE + QCLASS
        }

        return true;
    }

    private static byte[]? BuildDnsQueryPacket(string domain, ushort qType, ushort txId)
    {
        string trimmed = domain.TrimEnd('.');
        if (trimmed.Length == 0 || trimmed.Length > 253)
        {
            return null;
        }

        string[] labels = trimmed.Split('.');
        int qnameLength = 1; // Trailing zero byte.
        for (int i = 0; i < labels.Length; i++)
        {
            int labelByteCount = Encoding.ASCII.GetByteCount(labels[i]);
            if (labelByteCount is <= 0 or > 63)
            {
                return null;
            }

            qnameLength += 1 + labelByteCount;
        }

        byte[] packet = new byte[12 + qnameLength + 4];
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(0, 2), txId);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), 0x0100); // Standard query, Recursion Desired.
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), 1); // QDCOUNT = 1

        int offset = 12;
        for (int i = 0; i < labels.Length; i++)
        {
            int len = Encoding.ASCII.GetBytes(labels[i], packet.AsSpan(offset + 1));
            packet[offset] = (byte)len;
            offset += 1 + len;
        }

        packet[offset++] = 0; // Root label terminator.
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(offset, 2), qType);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(offset + 2, 2), 1); // QCLASS = IN
        return packet;
    }

    private static IPAddress? ParseFirstAddressFromDnsResponse(ReadOnlySpan<byte> response, ushort expectedTxId)
    {
        if (response.Length < 12)
        {
            return null;
        }

        ushort txId = BinaryPrimitives.ReadUInt16BigEndian(response[..2]);
        ushort flags = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(2, 2));
        if (txId != expectedTxId || (flags & 0x8000) == 0 || (flags & 0x000F) != 0)
        {
            return null;
        }

        ushort qdCount = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(4, 2));
        ushort anCount = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(6, 2));
        if (anCount == 0)
        {
            return null;
        }

        int offset = 12;
        for (int i = 0; i < qdCount; i++)
        {
            if (!TrySkipDnsName(response, ref offset) || offset + 4 > response.Length)
            {
                return null;
            }

            offset += 4; // QTYPE + QCLASS
        }

        for (int i = 0; i < anCount; i++)
        {
            if (!TrySkipDnsName(response, ref offset) || offset + 10 > response.Length)
            {
                return null;
            }

            ushort type = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(offset, 2));
            ushort @class = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(offset + 2, 2));
            ushort rdLength = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(offset + 8, 2));
            offset += 10;

            if (offset + rdLength > response.Length)
            {
                return null;
            }

            if (@class == 1)
            {
                if (type == 1 && rdLength == 4)
                {
                    return new IPAddress(response.Slice(offset, 4));
                }

                if (type == 28 && rdLength == 16)
                {
                    return new IPAddress(response.Slice(offset, 16));
                }
            }

            offset += rdLength;
        }

        return null;
    }

    private string? ResolveInitialDomainName(string? explicitDomain, IPAddress targetIp)
    {
        if (!string.IsNullOrWhiteSpace(explicitDomain))
        {
            string trimmed = explicitDomain.Trim();
            if (!IPAddress.TryParse(trimmed, out _))
            {
                return trimmed;
            }
        }

        return _dnsResolutionTable.TryGetLatestDomain(targetIp, out string? cachedDomain)
            ? cachedDomain
            : null;
    }

    internal static int TryIndexDnsResponseRecords(
        ReadOnlySpan<byte> response,
        HostDnsResolutionTable table)
    {
        ArgumentNullException.ThrowIfNull(table);

        if (response.Length < 12)
        {
            return 0;
        }

        ushort flags = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(2, 2));
        // Require QR=1 (response) and RCODE=0 (NOERROR).
        if ((flags & 0x8000) == 0 || (flags & 0x000F) != 0)
        {
            return 0;
        }

        ushort qdCount = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(4, 2));
        ushort anCount = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(6, 2));
        if (anCount == 0 || qdCount > 16 || anCount > 64)
        {
            return 0;
        }

        Span<char> questionChars = stackalloc char[255];
        int questionLen = 0;
        int offset = 12;
        for (int i = 0; i < qdCount; i++)
        {
            if (i == 0)
            {
                if (!TryReadDnsName(response, ref offset, questionChars, out questionLen))
                {
                    return 0;
                }
            }
            else if (!TrySkipDnsName(response, ref offset))
            {
                return 0;
            }

            if (offset + 4 > response.Length)
            {
                return 0;
            }

            offset += 4; // QTYPE + QCLASS
        }

        string? questionDomain = questionLen > 0 ? new string(questionChars[..questionLen]) : null;
        if (string.IsNullOrEmpty(questionDomain))
        {
            return 0;
        }

        // Track valid in-bailiwick names (starting with the queried domain plus any CNAME targets
        // linked from it within the same response) so out-of-bailiwick Answer owners are ignored.
        HashSet<string>? allowedOwners = null;
        Span<char> ownerChars = stackalloc char[255];
        Span<char> cnameChars = stackalloc char[255];
        int recorded = 0;

        for (int i = 0; i < anCount; i++)
        {
            if (!TryReadDnsName(response, ref offset, ownerChars, out int ownerLen)
                || offset + 10 > response.Length)
            {
                break;
            }

            ushort type = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(offset, 2));
            ushort @class = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(offset + 2, 2));
            ushort rdLength = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(offset + 8, 2));
            offset += 10;

            if (offset + rdLength > response.Length)
            {
                break;
            }

            if (@class == 1 && ownerLen > 0)
            {
                string ownerName = new string(ownerChars[..ownerLen]);
                bool ownerMatchesChain = ownerName.Equals(questionDomain, StringComparison.OrdinalIgnoreCase)
                    || (allowedOwners is not null && allowedOwners.Contains(ownerName));

                if (type == 5 && ownerMatchesChain)
                {
                    // CNAME record: authorize its target name for subsequent A/AAAA answers in this reply.
                    int cnameOffset = offset;
                    if (TryReadDnsName(response, ref cnameOffset, cnameChars, out int cnameLen) && cnameLen > 0)
                    {
                        allowedOwners ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        allowedOwners.Add(new string(cnameChars[..cnameLen]));
                    }
                }
                else if (ownerMatchesChain && ((type == 1 && rdLength == 4) || (type == 28 && rdLength == 16)))
                {
                    var resolvedIp = new IPAddress(response.Slice(offset, rdLength));
                    table.Record(resolvedIp, questionDomain);
                    recorded++;
                }
            }

            offset += rdLength;
        }

        return recorded;
    }

    private static bool TryReadDnsName(
        ReadOnlySpan<byte> packet,
        ref int offset,
        Span<char> destination,
        out int charCount)
    {
        charCount = 0;
        int current = offset;
        bool jumped = false;
        int jumps = 0;

        for (int guard = 0; guard < 128; guard++)
        {
            if (current < 0 || current >= packet.Length)
            {
                return false;
            }

            byte len = packet[current];
            if (len == 0)
            {
                if (!jumped)
                {
                    offset = current + 1;
                }

                return true;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (current + 2 > packet.Length || ++jumps > 8)
                {
                    return false;
                }

                int pointer = ((len & 0x3F) << 8) | packet[current + 1];
                if (pointer >= packet.Length)
                {
                    return false;
                }

                if (!jumped)
                {
                    offset = current + 2;
                    jumped = true;
                }

                current = pointer;
                continue;
            }

            if ((len & 0xC0) != 0)
            {
                return false;
            }

            current++;
            if (current + len > packet.Length)
            {
                return false;
            }

            int needed = (charCount > 0 ? 1 : 0) + len;
            if (charCount + needed > destination.Length || charCount + needed > 253)
            {
                return false;
            }

            if (charCount > 0)
            {
                destination[charCount++] = '.';
            }

            for (int i = 0; i < len; i++)
            {
                byte b = packet[current + i];
                if (b is < 0x21 or > 0x7E)
                {
                    return false;
                }

                destination[charCount++] = (char)(b is >= (byte)'A' and <= (byte)'Z' ? b + 32 : b);
            }

            current += len;
        }

        return false;
    }

    internal static TcpPeekParseResult TryParseTcpDnsQuestionName(
        ReadOnlySpan<byte> data,
        out string? questionName)
    {
        questionName = null;
        if (data.Length < 2)
        {
            return TcpPeekParseResult.NeedMoreData;
        }

        ushort messageLength = BinaryPrimitives.ReadUInt16BigEndian(data[..2]);
        if (messageLength < 12 || messageLength > TcpPeekBufferSize - 2)
        {
            return TcpPeekParseResult.NotMatched;
        }

        if (data.Length < 2 + messageLength)
        {
            return TcpPeekParseResult.NeedMoreData;
        }

        ReadOnlySpan<byte> dnsMessage = data.Slice(2, messageLength);
        if (!IsPlausibleDnsQueryPayload(dnsMessage))
        {
            return TcpPeekParseResult.NotMatched;
        }

        questionName = TryExtractDnsQuestionName(dnsMessage);
        return string.IsNullOrWhiteSpace(questionName)
            ? TcpPeekParseResult.NotMatched
            : TcpPeekParseResult.Matched;
    }

    internal static TcpPeekParseResult TryParseTlsClientHelloSni(
        ReadOnlySpan<byte> data,
        out string? serverName)
    {
        serverName = null;
        if (data.Length < 5)
        {
            return data.Length == 0 || data[0] == 0x16
                ? TcpPeekParseResult.NeedMoreData
                : TcpPeekParseResult.NotMatched;
        }

        if (data[0] != 0x16 || data[1] != 0x03 || data[2] > 0x04)
        {
            return TcpPeekParseResult.NotMatched;
        }

        ushort firstRecordLength = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(3, 2));
        if (firstRecordLength == 0 || firstRecordLength > 16_384)
        {
            return TcpPeekParseResult.NotMatched;
        }

        // Fast zero-copy path for standard single-record TLS ClientHello (including PQ X25519MLKEM768
        // ClientHellos split across multiple TCP segments within one ~1.8 KB TLS handshake record).
        if (data.Length <= 5 + firstRecordLength)
        {
            return TryParseTlsClientHelloHandshake(data[5..], out serverName);
        }

        // Reassemble multi-record fragmented TLS handshake records up to TcpPeekBufferSize.
        Span<byte> reassembled = stackalloc byte[TcpPeekBufferSize];
        int assembledLen = 0;
        int recordOffset = 0;
        bool sawNonHandshakeRecord = false;
        while (recordOffset + 5 <= data.Length && assembledLen < TcpPeekBufferSize)
        {
            if (data[recordOffset] != 0x16 || data[recordOffset + 1] != 0x03 || data[recordOffset + 2] > 0x04)
            {
                sawNonHandshakeRecord = true;
                break;
            }

            int recLen = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(recordOffset + 3, 2));
            if (recLen == 0 || recLen > 16_384)
            {
                return TcpPeekParseResult.NotMatched;
            }

            int payloadStart = recordOffset + 5;
            int available = Math.Min(recLen, data.Length - payloadStart);
            int toCopy = Math.Min(available, TcpPeekBufferSize - assembledLen);
            if (toCopy > 0)
            {
                data.Slice(payloadStart, toCopy).CopyTo(reassembled.Slice(assembledLen, toCopy));
                assembledLen += toCopy;
            }

            if (available < recLen)
            {
                break;
            }

            recordOffset = payloadStart + recLen;
        }

        TcpPeekParseResult result = TryParseTlsClientHelloHandshake(reassembled[..assembledLen], out serverName);
        return result == TcpPeekParseResult.NeedMoreData && sawNonHandshakeRecord
            ? TcpPeekParseResult.NotMatched
            : result;
    }

    private static TcpPeekParseResult TryParseTlsClientHelloHandshake(
        ReadOnlySpan<byte> hs,
        out string? serverName)
    {
        serverName = null;
        if (hs.Length < 4)
        {
            return TcpPeekParseResult.NeedMoreData;
        }

        // HandshakeType 0x01 = ClientHello.
        if (hs[0] != 0x01)
        {
            return TcpPeekParseResult.NotMatched;
        }

        int handshakeLength = (hs[1] << 16) | (hs[2] << 8) | hs[3];
        if (handshakeLength < 38 || handshakeLength > 65_535)
        {
            return TcpPeekParseResult.NotMatched;
        }

        int handshakeEnd = 4 + handshakeLength;
        int pos = 4;

        // Legacy client version (2) + Random (32) + SessionId length (1).
        if (pos + 35 > hs.Length)
        {
            return TcpPeekParseResult.NeedMoreData;
        }

        pos += 34;
        int sessionIdLen = hs[pos++];
        if (pos + sessionIdLen > handshakeEnd)
        {
            return TcpPeekParseResult.NotMatched;
        }

        if (pos + sessionIdLen > hs.Length)
        {
            return TcpPeekParseResult.NeedMoreData;
        }

        pos += sessionIdLen;

        // Cipher suites.
        if (pos + 2 > handshakeEnd)
        {
            return TcpPeekParseResult.NotMatched;
        }

        if (pos + 2 > hs.Length)
        {
            return TcpPeekParseResult.NeedMoreData;
        }

        int cipherSuitesLen = BinaryPrimitives.ReadUInt16BigEndian(hs.Slice(pos, 2));
        pos += 2;
        if (cipherSuitesLen == 0 || (cipherSuitesLen & 1) != 0 || pos + cipherSuitesLen > handshakeEnd)
        {
            return TcpPeekParseResult.NotMatched;
        }

        if (pos + cipherSuitesLen > hs.Length)
        {
            return TcpPeekParseResult.NeedMoreData;
        }

        pos += cipherSuitesLen;

        // Compression methods.
        if (pos + 1 > handshakeEnd)
        {
            return TcpPeekParseResult.NotMatched;
        }

        if (pos + 1 > hs.Length)
        {
            return TcpPeekParseResult.NeedMoreData;
        }

        int compressionMethodsLen = hs[pos++];
        if (compressionMethodsLen == 0 || pos + compressionMethodsLen > handshakeEnd)
        {
            return TcpPeekParseResult.NotMatched;
        }

        if (pos + compressionMethodsLen > hs.Length)
        {
            return TcpPeekParseResult.NeedMoreData;
        }

        pos += compressionMethodsLen;

        // Extensions block.
        if (pos == handshakeEnd)
        {
            return TcpPeekParseResult.NotMatched;
        }

        if (pos + 2 > handshakeEnd)
        {
            return TcpPeekParseResult.NotMatched;
        }

        if (pos + 2 > hs.Length)
        {
            return TcpPeekParseResult.NeedMoreData;
        }

        int extensionsTotalLen = BinaryPrimitives.ReadUInt16BigEndian(hs.Slice(pos, 2));
        pos += 2;
        int extensionsEnd = pos + extensionsTotalLen;
        if (extensionsEnd > handshakeEnd)
        {
            return TcpPeekParseResult.NotMatched;
        }

        while (pos < extensionsEnd)
        {
            if (pos + 4 > extensionsEnd)
            {
                return TcpPeekParseResult.NotMatched;
            }

            if (pos + 4 > hs.Length)
            {
                return TcpPeekParseResult.NeedMoreData;
            }

            ushort extType = BinaryPrimitives.ReadUInt16BigEndian(hs.Slice(pos, 2));
            ushort extLen = BinaryPrimitives.ReadUInt16BigEndian(hs.Slice(pos + 2, 2));
            pos += 4;

            if (pos + extLen > extensionsEnd)
            {
                return TcpPeekParseResult.NotMatched;
            }

            if (pos + extLen > hs.Length)
            {
                return TcpPeekParseResult.NeedMoreData;
            }

            if (extType == 0x0000) // server_name (SNI)
            {
                if (extLen < 5)
                {
                    return TcpPeekParseResult.NotMatched;
                }

                ushort listLen = BinaryPrimitives.ReadUInt16BigEndian(hs.Slice(pos, 2));
                int listPos = pos + 2;
                int listEnd = Math.Min(pos + extLen, listPos + listLen);
                while (listPos + 3 <= listEnd)
                {
                    byte nameType = hs[listPos];
                    ushort nameLen = BinaryPrimitives.ReadUInt16BigEndian(hs.Slice(listPos + 1, 2));
                    listPos += 3;
                    if (listPos + nameLen > listEnd)
                    {
                        return TcpPeekParseResult.NotMatched;
                    }

                    if (nameType == 0x00 && nameLen is > 0 and <= 253)
                    {
                        ReadOnlySpan<byte> nameBytes = hs.Slice(listPos, nameLen);
                        if (TryNormalizeAsciiHostname(nameBytes, out string? parsedSni))
                        {
                            serverName = parsedSni;
                            return TcpPeekParseResult.Matched;
                        }
                    }

                    listPos += nameLen;
                }

                return TcpPeekParseResult.NotMatched;
            }

            pos += extLen;
        }

        return TcpPeekParseResult.NotMatched;
    }

    internal static bool CouldStartWithHttpVerb(ReadOnlySpan<byte> data)
    {
        if (data.Length == 0)
        {
            return false;
        }

        for (int i = 0; i < s_httpVerbs.Length; i++)
        {
            ReadOnlySpan<byte> verb = s_httpVerbs[i];
            int compareLen = Math.Min(data.Length, verb.Length);
            if (data[..compareLen].SequenceEqual(verb[..compareLen]))
            {
                return true;
            }
        }

        return false;
    }

    internal static TcpPeekParseResult TryParseHttpHostHeader(
        ReadOnlySpan<byte> data,
        out string? hostName)
    {
        hostName = null;
        if (data.Length == 0)
        {
            return TcpPeekParseResult.NeedMoreData;
        }

        if (!CouldStartWithHttpVerb(data))
        {
            return TcpPeekParseResult.NotMatched;
        }

        int firstNewLine = data.IndexOf((byte)'\n');
        if (firstNewLine < 0)
        {
            return data.Length >= 512 ? TcpPeekParseResult.NotMatched : TcpPeekParseResult.NeedMoreData;
        }

        ReadOnlySpan<byte> requestLine = data[..firstNewLine];
        if (requestLine.Length > 0 && requestLine[^1] == (byte)'\r')
        {
            requestLine = requestLine[..^1];
        }

        if (requestLine.IndexOf(" HTTP/"u8) < 0)
        {
            return TcpPeekParseResult.NotMatched;
        }

        int lineStart = firstNewLine + 1;
        while (lineStart < data.Length)
        {
            int relNewLine = data[lineStart..].IndexOf((byte)'\n');
            if (relNewLine < 0)
            {
                return TcpPeekParseResult.NeedMoreData;
            }

            ReadOnlySpan<byte> line = data.Slice(lineStart, relNewLine);
            if (line.Length > 0 && line[^1] == (byte)'\r')
            {
                line = line[..^1];
            }

            if (line.Length == 0)
            {
                // Reached end of HTTP header block without a Host: header.
                return TcpPeekParseResult.NotMatched;
            }

            if (line.Length >= 5
                && (line[0] is (byte)'H' or (byte)'h')
                && (line[1] is (byte)'O' or (byte)'o')
                && (line[2] is (byte)'S' or (byte)'s')
                && (line[3] is (byte)'T' or (byte)'t')
                && line[4] == (byte)':')
            {
                ReadOnlySpan<byte> value = line[5..];
                while (value.Length > 0 && value[0] is (byte)' ' or (byte)'\t')
                {
                    value = value[1..];
                }

                while (value.Length > 0 && value[^1] is (byte)' ' or (byte)'\t')
                {
                    value = value[..^1];
                }

                // Strip optional :port suffix (skipping bracketed IPv6 literals).
                if (value.Length > 0 && value[0] == (byte)'[')
                {
                    return TcpPeekParseResult.NotMatched;
                }

                int colon = value.LastIndexOf((byte)':');
                if (colon > 0)
                {
                    value = value[..colon];
                }

                if (TryNormalizeAsciiHostname(value, out string? parsedHost))
                {
                    hostName = parsedHost;
                    return TcpPeekParseResult.Matched;
                }

                return TcpPeekParseResult.NotMatched;
            }

            lineStart += relNewLine + 1;
        }

        return TcpPeekParseResult.NeedMoreData;
    }

    private static bool TryNormalizeAsciiHostname(
        ReadOnlySpan<byte> rawBytes,
        [NotNullWhen(true)] out string? hostName)
    {
        hostName = null;
        while (rawBytes.Length > 0 && rawBytes[^1] == (byte)'.')
        {
            rawBytes = rawBytes[..^1];
        }

        if (rawBytes.Length == 0 || rawBytes.Length > 253)
        {
            return false;
        }

        Span<char> chars = stackalloc char[rawBytes.Length];
        for (int i = 0; i < rawBytes.Length; i++)
        {
            byte b = rawBytes[i];
            bool valid = (b is >= (byte)'a' and <= (byte)'z')
                || (b is >= (byte)'A' and <= (byte)'Z')
                || (b is >= (byte)'0' and <= (byte)'9')
                || b is (byte)'-' or (byte)'.' or (byte)'_';
            if (!valid)
            {
                return false;
            }

            chars[i] = (char)(b is >= (byte)'A' and <= (byte)'Z' ? b + 32 : b);
        }

        string candidate = new(chars);
        if (IPAddress.TryParse(candidate, out _))
        {
            return false;
        }

        hostName = candidate;
        return true;
    }

    private void EmitHostNetworkEventBestEffort(
        string protocol,
        string remoteEndpoint,
        string? domainName,
        ushort remotePort,
        bool isBlocked,
        long bytesSent,
        string? outcome = null)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        Action<TelemetryNetworkEvent>? callback = _onHostNetworkEvent;
        if (callback is null)
        {
            return;
        }

        try
        {
            callback(new TelemetryNetworkEvent(
                Sequence: 0,
                TimestampUtc: DateTimeOffset.UtcNow,
                Protocol: protocol,
                RemoteEndpoint: remoteEndpoint,
                DomainName: domainName,
                RemotePort: remotePort,
                ProcessName: null,
                ProcessId: 0,
                IsBlocked: isBlocked,
                BytesSent: bytesSent,
                Source: TelemetrySource.HostNetwork,
                Outcome: outcome));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Host network telemetry observation must never disrupt VPN packet forwarding.
        }
    }

    internal static string? TryExtractDnsQuestionName(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 14)
        {
            return null;
        }

        ushort flags = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(2, 2));
        if ((flags & 0x8000) != 0)
        {
            return null;
        }

        ushort qdCount = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(4, 2));
        if (qdCount == 0)
        {
            return null;
        }

        var builder = new StringBuilder(64);
        int offset = 12;
        for (int guard = 0; guard < 64 && offset < payload.Length; guard++)
        {
            byte labelLen = payload[offset++];
            if (labelLen == 0)
            {
                return builder.Length > 0 ? builder.ToString() : null;
            }

            if ((labelLen & 0xC0) != 0 || offset + labelLen > payload.Length || builder.Length + labelLen + 1 > 253)
            {
                return null;
            }

            if (builder.Length > 0)
            {
                builder.Append('.');
            }

            ReadOnlySpan<byte> labelBytes = payload.Slice(offset, labelLen);
            for (int b = 0; b < labelBytes.Length; b++)
            {
                byte ch = labelBytes[b];
                if (ch is < 0x21 or > 0x7E or (byte)'"' or (byte)'\'' or (byte)'\\' or (byte)'<' or (byte)'>')
                {
                    return null;
                }

                builder.Append(ch is >= (byte)'A' and <= (byte)'Z' ? (char)(ch + 32) : (char)ch);
            }

            offset += labelLen;
        }

        return null;
    }

    private static bool TrySkipDnsName(ReadOnlySpan<byte> packet, ref int offset)
    {
        for (int guard = 0; guard < 128 && offset < packet.Length; guard++)
        {
            byte len = packet[offset];
            if (len == 0)
            {
                offset++;
                return true;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (offset + 2 > packet.Length)
                {
                    return false;
                }

                offset += 2;
                return true;
            }

            if ((len & 0xC0) != 0)
            {
                return false;
            }

            offset += 1 + len;
            if (offset > packet.Length)
            {
                return false;
            }
        }

        return false;
    }

    private void PinSocketToAdapter(
        Socket socket,
        AddressFamily family,
        ResolvedHostVpnAdapter adapter,
        bool bindAlwaysForUdp)
    {
        if (!_allowLoopbackForTests)
        {
            if (family == AddressFamily.InterNetworkV6)
            {
                int v6IfIndex = adapter.Ipv6InterfaceIndex
                    ?? throw new SocketException((int)SocketError.NetworkUnreachable);
                IPAddress localV6 = adapter.Ipv6Address
                    ?? throw new SocketException((int)SocketError.NetworkUnreachable);

                // Verified: IPV6_UNICAST_IF expects IF_INDEX in HOST byte order.
                socket.SetSocketOption(SocketOptionLevel.IPv6, (SocketOptionName)Ipv6UnicastIf, v6IfIndex);
                socket.Bind(new IPEndPoint(localV6, 0));
            }
            else
            {
                int v4IfIndex = adapter.Ipv4InterfaceIndex
                    ?? throw new SocketException((int)SocketError.NetworkUnreachable);
                IPAddress localV4 = adapter.Ipv4Address
                    ?? throw new SocketException((int)SocketError.NetworkUnreachable);

                // Verified: IP_UNICAST_IF expects IF_INDEX in NETWORK byte order.
                int netOrderIfIndex = IPAddress.HostToNetworkOrder(v4IfIndex);
                socket.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)IpUnicastIf, netOrderIfIndex);
                socket.Bind(new IPEndPoint(localV4, 0));
            }

            return;
        }

        if (bindAlwaysForUdp)
        {
            IPAddress anyIp = family == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any;
            socket.Bind(new IPEndPoint(anyIp, 0));
        }
    }

    private bool SupportsIpv4(ResolvedHostVpnAdapter adapter) =>
        _allowLoopbackForTests
            ? (adapter.Ipv4InterfaceIndex is > 0 || adapter.Ipv4Address is not null)
            : (adapter.Ipv4InterfaceIndex is > 0 && adapter.Ipv4Address is not null);

    private static bool SupportsIpv6(ResolvedHostVpnAdapter adapter) =>
        adapter.Ipv6InterfaceIndex is > 0 && adapter.Ipv6Address is not null;

    private static bool IsVirtualDnsGateway(IPAddress address) =>
        address.Equals(s_virtualDnsGatewayV4) || address.Equals(s_virtualDnsGatewayV6);

    private bool TrySelectDnsForwardTarget(
        IPAddress requestedVirtualGateway,
        ResolvedHostVpnAdapter adapter,
        [NotNullWhen(true)] out IPAddress? selectedDns)
    {
        if (requestedVirtualGateway.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (SupportsIpv6(adapter))
            {
                IPAddress? v6Candidate = FindUsableDns(adapter.DnsServersV6, allowV6LinkLocal: false);
                if (v6Candidate is not null)
                {
                    selectedDns = v6Candidate;
                    return true;
                }
            }

            // If VPN is IPv4-only (or has no usable IPv6 DNS), rewrite IPv6 virtual DNS to VPN IPv4 DNS
            // so guest DNS lookups never stall waiting on unreachable IPv6 resolvers.
            if (SupportsIpv4(adapter))
            {
                IPAddress? v4Candidate = FindUsableDns(adapter.DnsServersV4, allowV6LinkLocal: false);
                selectedDns = v4Candidate ?? s_fallbackDnsV4;
                return true;
            }

            if (SupportsIpv6(adapter))
            {
                selectedDns = s_fallbackDnsV6;
                return true;
            }

            selectedDns = null;
            return false;
        }

        if (SupportsIpv4(adapter))
        {
            IPAddress? v4Candidate = FindUsableDns(adapter.DnsServersV4, allowV6LinkLocal: false);
            selectedDns = v4Candidate ?? s_fallbackDnsV4;
            return true;
        }

        if (SupportsIpv6(adapter))
        {
            IPAddress? v6Candidate = FindUsableDns(adapter.DnsServersV6, allowV6LinkLocal: false);
            selectedDns = v6Candidate ?? s_fallbackDnsV6;
            return true;
        }

        selectedDns = null;
        return false;
    }

    private IPAddress? FindUsableDns(IReadOnlyList<IPAddress> candidates, bool allowV6LinkLocal)
    {
        for (int i = 0; i < candidates.Count; i++)
        {
            IPAddress dns = candidates[i];
            if (!_allowLoopbackForTests && IPAddress.IsLoopback(dns))
            {
                continue;
            }

            if (!allowV6LinkLocal && dns.IsIPv6LinkLocal)
            {
                continue;
            }

            if (IsVirtualDnsGateway(dns))
            {
                continue;
            }

            return dns;
        }

        return null;
    }

    private static byte MapSocketErrorToSocksReply(SocketError error) => error switch
    {
        SocketError.ConnectionRefused => VpnSocks5Protocol.ReplyConnectionRefused,
        SocketError.NetworkUnreachable or SocketError.NetworkDown or SocketError.NetworkReset =>
            VpnSocks5Protocol.ReplyNetworkUnreachable,
        SocketError.HostUnreachable or SocketError.HostDown or SocketError.TimedOut =>
            VpnSocks5Protocol.ReplyHostUnreachable,
        SocketError.AccessDenied => VpnSocks5Protocol.ReplyNotAllowedByRuleset,
        _ => VpnSocks5Protocol.ReplyGeneralFailure,
    };

    private static async Task SendReplyBestEffortAsync(
        VpnMuxStream stream,
        byte replyCode,
        CancellationToken cancellationToken)
    {
        try
        {
            await VpnSocks5Protocol
                .WriteServerReplyAsync(stream, replyCode, IPAddress.Any, 0, cancellationToken)
                .ConfigureAwait(false);
            await stream.ShutdownWriteAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
        {
            // Mux stream already closing.
        }
    }

    private async Task RelayMuxToTcpSocketAsync(
        VpnMuxStream muxStream,
        Socket socket,
        CancellationTokenSource relayCts,
        TcpStreamTelemetryState? telemetryState = null)
    {
        telemetryState?.StartTimeout();
        byte[] buffer = ArrayPool<byte>.Shared.Rent(RelayBufferSize);
        try
        {
            while (true)
            {
                int read = await muxStream.ReadAsync(buffer.AsMemory(0, RelayBufferSize), relayCts.Token)
                    .ConfigureAwait(false);
                if (read == 0)
                {
                    try
                    {
                        socket.Shutdown(SocketShutdown.Send);
                    }
                    catch (SocketException)
                    {
                        // Socket already closed.
                    }
                    catch (ObjectDisposedException)
                    {
                        // Socket already disposed.
                    }

                    break;
                }

                // Always forward every chunk immediately so server-first protocols (SSH/SMTP)
                // and fragmented PQ TLS ClientHellos never stall or deadlock.
                int sent = 0;
                while (sent < read)
                {
                    int n = await socket.SendAsync(
                        buffer.AsMemory(sent, read - sent),
                        SocketFlags.None,
                        relayCts.Token).ConfigureAwait(false);
                    if (n <= 0)
                    {
                        CancelTokenSafely(relayCts);
                        return;
                    }

                    sent += n;
                    Interlocked.Add(ref _totalBytesSent.Value, n);
                }

                telemetryState?.OnChunkSent(buffer.AsSpan(0, read));
            }
        }
        catch (OperationCanceledException)
        {
            // Relay canceled.
        }
        catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
        {
            CancelTokenSafely(relayCts);
        }
        finally
        {
            telemetryState?.OnStreamClosed();
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private async Task RelayTcpSocketToMuxAsync(
        Socket socket,
        VpnMuxStream muxStream,
        CancellationTokenSource relayCts,
        bool parseTcpDnsResponse = false)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(RelayBufferSize);
        byte[]? tcpDnsRespBuffer = null;
        int tcpDnsRespLen = 0;
        bool tcpDnsRespDone = !parseTcpDnsResponse;
        try
        {
            while (true)
            {
                int read = await socket.ReceiveAsync(
                    buffer.AsMemory(0, RelayBufferSize),
                    SocketFlags.None,
                    relayCts.Token).ConfigureAwait(false);

                if (read == 0)
                {
                    await muxStream.ShutdownWriteAsync(relayCts.Token).ConfigureAwait(false);
                    break;
                }

                await muxStream.WriteAsync(buffer.AsMemory(0, read), relayCts.Token)
                    .ConfigureAwait(false);
                Interlocked.Add(ref _totalBytesReceived.Value, read);

                if (!tcpDnsRespDone)
                {
                    tcpDnsRespBuffer ??= ArrayPool<byte>.Shared.Rent(TcpPeekBufferSize);
                    int toCopy = Math.Min(read, TcpPeekBufferSize - tcpDnsRespLen);
                    if (toCopy > 0)
                    {
                        buffer.AsSpan(0, toCopy).CopyTo(tcpDnsRespBuffer.AsSpan(tcpDnsRespLen, toCopy));
                        tcpDnsRespLen += toCopy;
                    }

                    if (tcpDnsRespLen >= 2)
                    {
                        ushort dnsMsgLen = BinaryPrimitives.ReadUInt16BigEndian(tcpDnsRespBuffer.AsSpan(0, 2));
                        if (dnsMsgLen < 12 || dnsMsgLen > TcpPeekBufferSize - 2)
                        {
                            tcpDnsRespDone = true;
                        }
                        else if (tcpDnsRespLen >= 2 + dnsMsgLen)
                        {
                            _ = TryIndexDnsResponseRecords(
                                tcpDnsRespBuffer.AsSpan(2, dnsMsgLen),
                                _dnsResolutionTable);
                            tcpDnsRespDone = true;
                        }
                    }

                    if (tcpDnsRespDone || tcpDnsRespLen >= TcpPeekBufferSize)
                    {
                        tcpDnsRespDone = true;
                        ArrayPool<byte>.Shared.Return(tcpDnsRespBuffer);
                        tcpDnsRespBuffer = null;
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Relay canceled.
        }
        catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
        {
            CancelTokenSafely(relayCts);
        }
        finally
        {
            if (tcpDnsRespBuffer is not null)
            {
                ArrayPool<byte>.Shared.Return(tcpDnsRespBuffer);
            }

            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static void CancelTokenSafely(CancellationTokenSource cts)
    {
        try
        {
            cts.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Already disposed.
        }
    }

    private static void CloseSocketBestEffort(Socket? socket)
    {
        if (socket is null)
        {
            return;
        }

        try
        {
            socket.Close();
        }
        catch (ObjectDisposedException)
        {
            // Already closed.
        }
        catch (SocketException)
        {
            // Ignore shutdown socket errors.
        }
    }

    private static async Task DisposeMuxBestEffortAsync(VpnTunnelMux mux)
    {
        try
        {
            await mux.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
        {
            // Best-effort mux teardown.
        }
    }

    private static async Task AwaitTaskIgnoreShutdownErrorsAsync(Task task)
    {
        try
        {
            await task.ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException or IOException)
        {
            // Expected during bridge shutdown.
        }
    }
}

internal static partial class HostVpnTunnelBridgeLog
{
    [LoggerMessage(
        EventId = 2301,
        Level = LogLevel.Information,
        Message = "Updated VPN tunnel target adapter binding to Id='{AdapterId}', Name='{AdapterName}'.")]
    internal static partial void TargetAdapterUpdated(ILogger logger, string adapterId, string adapterName);

    [LoggerMessage(
        EventId = 2302,
        Level = LogLevel.Warning,
        Message = "VPN Kill-Switch activated: adapter '{AdapterName}' became unavailable or changed; aborted all active tunnel streams and sockets.")]
    internal static partial void KillSwitchActivated(ILogger logger, string adapterName);

    [LoggerMessage(
        EventId = 2303,
        Level = LogLevel.Debug,
        Message = "VPN tunnel mux connected to guest.")]
    internal static partial void MuxConnected(ILogger logger);

    [LoggerMessage(
        EventId = 2304,
        Level = LogLevel.Debug,
        Message = "VPN tunnel mux transport disconnected (attempt={Attempt}): {Reason}")]
    internal static partial void MuxTransportRetry(ILogger logger, int attempt, string reason);
}
