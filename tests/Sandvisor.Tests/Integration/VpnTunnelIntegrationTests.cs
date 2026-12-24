using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.GuestAgent.Services;
using Sandvisor.GuestAgent.WinFsp;
using Sandvisor.Service.Networking;
using Sandvisor.Service.Orchestration;
using Sandvisor.Tests.Helpers;
using Xunit;

namespace Sandvisor.Tests.Integration;

[SuppressMessage(
    "Naming",
    "CA1707:Identifiers should not contain underscores",
    Justification = "xUnit integration test naming convention.")]
public sealed class VpnTunnelIntegrationTests : IAsyncDisposable
{
    private sealed class LoopbackTcpEchoServer : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new();
        private readonly ConcurrentDictionary<long, Task> _clientTasks = new();
        private readonly Task _acceptLoop;
        private long _nextClientId;

        public LoopbackTcpEchoServer()
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _acceptLoop = Task.Run(() => AcceptLoopAsync(_cts.Token), CancellationToken.None);
        }

        public int Port { get; }

        public async ValueTask DisposeAsync()
        {
            await _cts.CancelAsync().ConfigureAwait(false);
            _listener.Stop();

            try
            {
                await _acceptLoop.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                // Best-effort wait on loopback echo accept loop exit.
            }

            Task[] pendingClients = [.. _clientTasks.Values];
            if (pendingClients.Length > 0)
            {
                try
                {
                    await Task.WhenAll(pendingClients).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
                }
                catch (TimeoutException)
                {
                    // Best-effort wait on loopback echo client handlers.
                }
            }

            _listener.Dispose();
            _cts.Dispose();
        }

        private async Task AcceptLoopAsync(CancellationToken cancellationToken)
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await _listener.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (SocketException)
                {
                    break;
                }

                long clientId = Interlocked.Increment(ref _nextClientId);
                Task clientTask = Task.Run(
                    () => EchoClientAsync(clientId, client, cancellationToken),
                    CancellationToken.None);

                if (!clientTask.IsCompleted)
                {
                    _clientTasks[clientId] = clientTask;
                    if (clientTask.IsCompleted)
                    {
                        _clientTasks.TryRemove(clientId, out _);
                    }
                }
            }
        }

        private async Task EchoClientAsync(long clientId, TcpClient client, CancellationToken cancellationToken)
        {
            try
            {
                using (client)
                {
                    client.NoDelay = true;
                    NetworkStream stream = client.GetStream();
                    byte[] buffer = new byte[16_384];
                    while (true)
                    {
                        int bytesRead = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                        if (bytesRead == 0)
                        {
                            break;
                        }

                        await stream.WriteAsync(buffer.AsMemory(0, bytesRead), cancellationToken).ConfigureAwait(false);
                    }

                    client.Client.Shutdown(SocketShutdown.Send);
                }
            }
            catch (OperationCanceledException)
            {
                // Expected during teardown.
            }
            catch (IOException)
            {
                // Client disconnected or reset.
            }
            catch (SocketException)
            {
                // Client disconnected or reset.
            }
            catch (ObjectDisposedException)
            {
                // Disposed during shutdown.
            }
            finally
            {
                _clientTasks.TryRemove(clientId, out _);
            }
        }
    }

    private sealed class LoopbackUdpEchoServer : IAsyncDisposable
    {
        private readonly UdpClient _udpClient;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _receiveLoop;

        public LoopbackUdpEchoServer()
        {
            _udpClient = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            Port = ((IPEndPoint)_udpClient.Client.LocalEndPoint!).Port;
            _receiveLoop = Task.Run(() => ReceiveLoopAsync(_cts.Token), CancellationToken.None);
        }

        public int Port { get; }

        public async ValueTask DisposeAsync()
        {
            await _cts.CancelAsync().ConfigureAwait(false);
            _udpClient.Dispose();

            try
            {
                await _receiveLoop.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                // Best-effort wait on UDP echo loop exit.
            }

            _cts.Dispose();
        }

        private async Task ReceiveLoopAsync(CancellationToken cancellationToken)
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                try
                {
                    UdpReceiveResult received = await _udpClient
                        .ReceiveAsync(cancellationToken)
                        .ConfigureAwait(false);

                    _ = await _udpClient
                        .SendAsync(received.Buffer, received.RemoteEndPoint, cancellationToken)
                        .ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (SocketException)
                {
                    if (cancellationToken.IsCancellationRequested)
                    {
                        break;
                    }
                }
            }
        }
    }

    private sealed class LoopbackDnsStubServer : IAsyncDisposable
    {
        private readonly UdpClient _udpClient;
        private readonly CancellationTokenSource _cts = new();
        private readonly TaskCompletionSource<byte[]> _firstQueryTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly Task _receiveLoop;

        public LoopbackDnsStubServer()
        {
            _udpClient = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            Port = ((IPEndPoint)_udpClient.Client.LocalEndPoint!).Port;
            _receiveLoop = Task.Run(() => ReceiveLoopAsync(_cts.Token), CancellationToken.None);
        }

        public int Port { get; }

        public Task<byte[]> FirstQueryReceived => _firstQueryTcs.Task;

        public static byte[] BuildExpectedResponse(ReadOnlySpan<byte> query)
        {
            // Minimal valid DNS A-record response preserving the query transaction ID and question section.
            byte[] response = new byte[query.Length + 16];
            query.CopyTo(response);
            BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(2, 2), 0x8180); // Standard response, recursion available, NOERROR.
            BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(6, 2), 1); // ANCOUNT = 1

            int answerOffset = query.Length;
            BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(answerOffset, 2), 0xC00C); // Pointer to QNAME at offset 12.
            BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(answerOffset + 2, 2), 1); // TYPE = A
            BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(answerOffset + 4, 2), 1); // CLASS = IN
            BinaryPrimitives.WriteUInt32BigEndian(response.AsSpan(answerOffset + 6, 4), 60u); // TTL = 60s
            BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(answerOffset + 10, 2), 4); // RDLENGTH = 4
            response[answerOffset + 12] = 93;
            response[answerOffset + 13] = 184;
            response[answerOffset + 14] = 216;
            response[answerOffset + 15] = 34;
            return response;
        }

        public async ValueTask DisposeAsync()
        {
            await _cts.CancelAsync().ConfigureAwait(false);
            _udpClient.Dispose();

            try
            {
                await _receiveLoop.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                // Best-effort wait on DNS stub loop exit.
            }

            _cts.Dispose();
        }

        private async Task ReceiveLoopAsync(CancellationToken cancellationToken)
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                try
                {
                    UdpReceiveResult received = await _udpClient
                        .ReceiveAsync(cancellationToken)
                        .ConfigureAwait(false);

                    byte[] query = received.Buffer;
                    _ = _firstQueryTcs.TrySetResult(query);

                    byte[] response = BuildExpectedResponse(query);
                    _ = await _udpClient
                        .SendAsync(response, received.RemoteEndPoint, cancellationToken)
                        .ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (SocketException)
                {
                    if (cancellationToken.IsCancellationRequested)
                    {
                        break;
                    }
                }
            }
        }
    }

    private readonly string _tempRoot;

    public VpnTunnelIntegrationTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorVpnTunnelTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    [Fact]
    public async Task VpnTunnelMux_ConcurrentStreams_FlowControlAndHalfCloseWorkEndToEnd()
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(25));
        CancellationToken ct = timeoutCts.Token;

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        Task<TcpClient> acceptTask = listener.AcceptTcpClientAsync(ct).AsTask();
        using var clientTcp = new TcpClient { NoDelay = true };
        await clientTcp.ConnectAsync(IPAddress.Loopback, port, ct);
        using TcpClient serverTcp = await acceptTask;
        serverTcp.NoDelay = true;

        await using var serverMux = new VpnTunnelMux(
            serverTcp.GetStream(),
            incomingStreamHandler: EchoMuxStreamWithHalfCloseAsync,
            ownsTransport: true);

        await using var clientMux = new VpnTunnelMux(
            clientTcp.GetStream(),
            incomingStreamHandler: null,
            ownsTransport: true);

        Assert.True(clientMux.IsConnected);
        Assert.True(serverMux.IsConnected);
        await clientMux.SendPingAsync(ct);

        const int LargePayloadBytes = 1_400_000;
        byte[] largePayload = CreateDeterministicPayload(LargePayloadBytes);
        Assert.True(largePayload.Length > VpnTunnelMux.InitialStreamWindowBytes * 2);

        await using VpnMuxStream streamA = await clientMux.OpenStreamAsync(ct);
        await using VpnMuxStream streamB = await clientMux.OpenStreamAsync(ct);

        // Start pumping >2x InitialStreamWindowBytes over Stream A while leaving Stream A's reader paused initially
        // so Stream A saturates its flow-control window while Stream B exchanges echo messages with zero HOL blocking.
        Task writeStreamATask = Task.Run(
            async () =>
            {
                await streamA.WriteAsync(largePayload, ct);
                await streamA.ShutdownWriteAsync(ct);
            },
            ct);

        for (int i = 0; i < 4; i++)
        {
            await VerifySmallMuxEchoRoundTripAsync(streamB, i, ct);
        }

        // Now drain Stream A concurrently with additional Stream B exchanges so WindowUpdate refills flow both ways.
        Task<byte[]> readStreamATask = ReadStreamToEndAsync(streamA, LargePayloadBytes, ct);

        for (int i = 4; i < 16; i++)
        {
            await VerifySmallMuxEchoRoundTripAsync(streamB, i, ct);
        }

        // Verify clean half-close on Stream B.
        await streamB.ShutdownWriteAsync(ct);
        Assert.False(streamB.CanWrite);
        byte[] streamBEofProbe = new byte[16];
        int streamBEofRead = await streamB.ReadAsync(streamBEofProbe, ct);
        Assert.Equal(0, streamBEofRead);

        await writeStreamATask;
        byte[] receivedStreamA = await readStreamATask;

        Assert.False(streamA.CanWrite);
        Assert.Equal(largePayload.Length, receivedStreamA.Length);
        Assert.True(
            receivedStreamA.AsSpan().SequenceEqual(largePayload),
            "Stream A echoed payload differed from original bytes across multi-window flow control.");
    }

    [Fact]
    public async Task VpnTunnelEndToEnd_TcpConnect_UdpInTcp_DnsRewrite_KillSwitch_AndIpv6LeakGuard()
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(25));
        CancellationToken ct = timeoutCts.Token;

        await using var tcpEchoServer = new LoopbackTcpEchoServer();
        await using var udpEchoServer = new LoopbackUdpEchoServer();
        await using var dnsStubServer = new LoopbackDnsStubServer();

        var muxListener = new TcpListener(IPAddress.Loopback, 0);
        await using var guestTunnel = new GuestVpnTunnelService(
            muxListener,
            ownsListener: true,
            enforceTunnelProcessPid: false,
            launchTunnelBinary: false);

        await guestTunnel.EnableAsync(SandvisorConstants.GuestVpnMtu, ct);
        Assert.True(guestTunnel.IsActive);
        Assert.NotNull(guestTunnel.LocalSocksPort);
        Assert.NotNull(guestTunnel.MuxTcpListenPort);

        int socksPort = guestTunnel.LocalSocksPort.Value;
        int muxPort = guestTunnel.MuxTcpListenPort.Value;

        ResolvedHostVpnAdapter currentAdapter = new(
            Id: "{sandvisor-test-vpn-adapter}",
            Name: "Sandvisor Test VPN",
            Description: "WireGuard Tunnel",
            IsUp: true,
            IsLikelyVpn: true,
            Ipv4InterfaceIndex: 42,
            Ipv6InterfaceIndex: null,
            Ipv4Address: IPAddress.Parse("10.8.0.2"),
            Ipv6Address: null,
            DnsServersV4: [IPAddress.Loopback],
            DnsServersV6: [],
            HasIpv4DefaultRoute: true,
            HasIpv6DefaultRoute: false);

        await using var hostBridge = new HostVpnTunnelBridge(
            transportFactory: token => ConnectLoopbackStreamAsync(muxPort, token),
            adapterResolver: (_, _) => Volatile.Read(ref currentAdapter),
            policyBuilder: HostVpnAdapterDiscovery.BuildHostAndNonVpnBlockedPolicy,
            vpnAdapterId: currentAdapter.Id,
            vpnAdapterName: currentAdapter.Name,
            allowLoopbackForTests: true,
            dnsPortOverride: checked((ushort)dnsStubServer.Port));

        hostBridge.Start();
        Assert.True(hostBridge.IsRunning);

        await WaitUntilAsync(
            () => hostBridge.IsMuxConnected && guestTunnel.IsMuxConnected,
            TimeSpan.FromSeconds(5),
            ct);

        // 1. Real TCP echo through Guest SOCKS5 CmdConnect -> VpnTunnelMux -> HostVpnTunnelBridge -> local TcpListener.
        using (var tcpSocksClient = new TcpClient { NoDelay = true })
        {
            await tcpSocksClient.ConnectAsync(IPAddress.Loopback, socksPort, ct);
            NetworkStream tcpSocksStream = tcpSocksClient.GetStream();

            byte tcpReply = await VpnSocks5Protocol.PerformClientHandshakeAsync(
                tcpSocksStream,
                VpnSocks5Protocol.CmdConnect,
                IPAddress.Loopback,
                checked((ushort)tcpEchoServer.Port),
                ct);
            Assert.Equal(VpnSocks5Protocol.ReplySucceeded, tcpReply);

            byte[] tcpPayload = CreateDeterministicPayload(8192);
            await tcpSocksStream.WriteAsync(tcpPayload, ct);
            byte[] echoedTcp = await ReadExactBytesAsync(tcpSocksStream, tcpPayload.Length, ct);
            Assert.True(echoedTcp.AsSpan().SequenceEqual(tcpPayload));
        }

        // 2. Real UDP echo and Virtual DNS rewrite through CmdUdpInTcp.
        using (var udpSocksClient = new TcpClient { NoDelay = true })
        {
            await udpSocksClient.ConnectAsync(IPAddress.Loopback, socksPort, ct);
            NetworkStream udpSocksStream = udpSocksClient.GetStream();

            byte udpReply = await VpnSocks5Protocol.PerformClientHandshakeAsync(
                udpSocksStream,
                VpnSocks5Protocol.CmdUdpInTcp,
                IPAddress.Any,
                0,
                ct);
            Assert.Equal(VpnSocks5Protocol.ReplySucceeded, udpReply);

            byte[] udpPayload = Encoding.UTF8.GetBytes("sandvisor-udp-in-tcp-echo-check");
            await VpnSocks5Protocol.WriteUdpInTcpDatagramAsync(
                udpSocksStream,
                IPAddress.Loopback,
                checked((ushort)udpEchoServer.Port),
                udpPayload,
                ct);

            byte[] udpRecvBuffer = new byte[4096];
            VpnUdpInTcpDatagram? maybeEchoDatagram = await VpnSocks5Protocol.ReadUdpInTcpDatagramAsync(
                udpSocksStream,
                udpRecvBuffer,
                ct);

            Assert.True(maybeEchoDatagram.HasValue);
            Assert.Equal(IPAddress.Loopback, maybeEchoDatagram.Value.DestinationIp);
            Assert.Equal(checked((ushort)udpEchoServer.Port), maybeEchoDatagram.Value.DestinationPort);
            Assert.Equal(udpPayload.Length, maybeEchoDatagram.Value.PayloadLength);
            Assert.True(udpRecvBuffer.AsSpan(0, maybeEchoDatagram.Value.PayloadLength).SequenceEqual(udpPayload));

            // Virtual DNS rewrite: guest sends DNS query to 10.253.0.1:53; host rewrites to local DNS stub
            // and rewrites the reply source back to 10.253.0.1:53.
            IPAddress virtualDnsIp = IPAddress.Parse(SandvisorConstants.GuestVpnGatewayIpv4);
            byte[] dnsQuery = BuildDnsQueryPacket("sandvisor.test", transactionId: 0x5A3C);

            await VpnSocks5Protocol.WriteUdpInTcpDatagramAsync(
                udpSocksStream,
                virtualDnsIp,
                53,
                dnsQuery,
                ct);

            VpnUdpInTcpDatagram? maybeDnsReply = await VpnSocks5Protocol.ReadUdpInTcpDatagramAsync(
                udpSocksStream,
                udpRecvBuffer,
                ct);

            byte[] stubReceivedQuery = await dnsStubServer.FirstQueryReceived.WaitAsync(TimeSpan.FromSeconds(5), ct);
            Assert.True(
                stubReceivedQuery.AsSpan().SequenceEqual(dnsQuery),
                "Local stub DNS server did not receive the expected rewritten DNS query payload.");

            byte[] expectedDnsResponse = LoopbackDnsStubServer.BuildExpectedResponse(dnsQuery);
            Assert.True(maybeDnsReply.HasValue);
            Assert.Equal(virtualDnsIp, maybeDnsReply.Value.DestinationIp);
            Assert.Equal((ushort)53, maybeDnsReply.Value.DestinationPort);
            Assert.Equal(expectedDnsResponse.Length, maybeDnsReply.Value.PayloadLength);
            Assert.True(
                udpRecvBuffer.AsSpan(0, maybeDnsReply.Value.PayloadLength).SequenceEqual(expectedDnsResponse));
        }

        // 3. IPv6 leak guard: VPN adapter has Ipv6InterfaceIndex = null -> IPv6 CmdConnect returns NetworkUnreachable.
        using (var ipv6SocksClient = new TcpClient { NoDelay = true })
        {
            await ipv6SocksClient.ConnectAsync(IPAddress.Loopback, socksPort, ct);
            NetworkStream ipv6SocksStream = ipv6SocksClient.GetStream();

            byte ipv6Reply = await VpnSocks5Protocol.PerformClientHandshakeAsync(
                ipv6SocksStream,
                VpnSocks5Protocol.CmdConnect,
                IPAddress.Parse("2606:4700:4700::1111"),
                443,
                ct);
            Assert.Equal(VpnSocks5Protocol.ReplyNetworkUnreachable, ipv6Reply);
        }

        // 4. Kill-Switch: flip adapter IsUp = false and invoke UpdateTargetAdapter -> active stream resets
        // and subsequent TCP CmdConnect immediately returns ReplyNetworkUnreachable (0x03).
        using (var activeTcpClient = new TcpClient { NoDelay = true })
        {
            await activeTcpClient.ConnectAsync(IPAddress.Loopback, socksPort, ct);
            NetworkStream activeStream = activeTcpClient.GetStream();

            byte activeReply = await VpnSocks5Protocol.PerformClientHandshakeAsync(
                activeStream,
                VpnSocks5Protocol.CmdConnect,
                IPAddress.Loopback,
                checked((ushort)tcpEchoServer.Port),
                ct);
            Assert.Equal(VpnSocks5Protocol.ReplySucceeded, activeReply);

            byte[] probe = Encoding.ASCII.GetBytes("killswitch-alive");
            await activeStream.WriteAsync(probe, ct);
            byte[] probeEcho = await ReadExactBytesAsync(activeStream, probe.Length, ct);
            Assert.True(probeEcho.AsSpan().SequenceEqual(probe));

            byte[] waitBuffer = new byte[64];
            Task<int> activeReadTask = activeStream.ReadAsync(waitBuffer, ct).AsTask();

            Volatile.Write(ref currentAdapter, currentAdapter with { IsUp = false });
            hostBridge.UpdateTargetAdapter(currentAdapter.Id, currentAdapter.Name);

            bool streamAbortedOrClosed = false;
            try
            {
                int bytesAfterKill = await activeReadTask.WaitAsync(TimeSpan.FromSeconds(5), ct);
                streamAbortedOrClosed = bytesAfterKill == 0;
            }
            catch (IOException)
            {
                streamAbortedOrClosed = true;
            }
            catch (SocketException)
            {
                streamAbortedOrClosed = true;
            }

            Assert.True(streamAbortedOrClosed, "Active VPN tunnel stream should reset or close immediately on Kill-Switch.");
            Assert.Equal(0, hostBridge.ActiveOutboundSocketCount);
        }

        using (var postKillClient = new TcpClient { NoDelay = true })
        {
            await postKillClient.ConnectAsync(IPAddress.Loopback, socksPort, ct);
            NetworkStream postKillStream = postKillClient.GetStream();

            byte postKillReply = await VpnSocks5Protocol.PerformClientHandshakeAsync(
                postKillStream,
                VpnSocks5Protocol.CmdConnect,
                IPAddress.Loopback,
                checked((ushort)tcpEchoServer.Port),
                ct);
            Assert.Equal(VpnSocks5Protocol.ReplyNetworkUnreachable, postKillReply);
        }
    }

    [Fact]
    public void VpnEgressAccessPolicy_BlocksHostAndNonVpnLan_WhileAllowingVpnDnsAndPublicInternet()
    {
        // Verify native MIB_IPFORWARD_ROW2 x64 struct size matches Windows SDK netioapi.h (104 bytes).
        MethodInfo? verifySizeMethod = typeof(HostVpnAdapterDiscovery).GetMethod(
            "VerifyMibIpForwardRow2Size",
            BindingFlags.NonPublic | BindingFlags.Static);
        Assert.NotNull(verifySizeMethod);
        int mibRowSize = Assert.IsType<int>(verifySizeMethod.Invoke(null, null));
        Assert.Equal(104, mibRowSize);
        Assert.Equal(1352, WindowsNetworkInterfaceTable.NativeRowSize);

        // Verify live GetIfTable2Ex metadata excludes NDIS filter drivers and localized idle WAN Miniports.
        Dictionary<Guid, WindowsNetworkInterfaceMetadata> liveIfTable = WindowsNetworkInterfaceTable.TryQueryByGuid();
        Assert.NotEmpty(liveIfTable);

        Assert.True(WindowsNetworkInterfaceTable.ContainsHiddenMiniportStarNumber("Local Area Connection* 1"));
        Assert.True(WindowsNetworkInterfaceTable.ContainsHiddenMiniportStarNumber("本地连接* 12"));
        Assert.True(WindowsNetworkInterfaceTable.ContainsHiddenMiniportStarNumber("區域連線* 3"));
        Assert.True(WindowsNetworkInterfaceTable.ContainsHiddenMiniportStarNumber("ローカル エリア接続* 4"));
        Assert.False(WindowsNetworkInterfaceTable.ContainsHiddenMiniportStarNumber("WireGuard Tunnel"));

        var filterDriverMeta = new WindowsNetworkInterfaceMetadata(
            Guid.NewGuid(), "以太网-QoS 数据包计划程序-0000", 6u, 0u, 14u, 2u,
            HardwareInterface: false, FilterInterface: true, ConnectorPresent: false, OperStatus: 1u);
        var idleWanMiniportMeta = new WindowsNetworkInterfaceMetadata(
            Guid.NewGuid(), "本地连接* 4", 131u, 0u, 0u, 3u,
            HardwareInterface: false, FilterInterface: false, ConnectorPresent: false, OperStatus: 2u);
        var activeRasVpnMeta = new WindowsNetworkInterfaceMetadata(
            Guid.NewGuid(), "Corp IKEv2", 23u, 0u, 0u, 3u,
            HardwareInterface: false, FilterInterface: false, ConnectorPresent: false, OperStatus: 1u);
        var offlineWintunMeta = new WindowsNetworkInterfaceMetadata(
            Guid.NewGuid(), "WireGuard * 1", 53u, 0u, 0u, 2u,
            HardwareInterface: false, FilterInterface: false, ConnectorPresent: false, OperStatus: 2u);
        var unpluggedPhysicalNicMeta = new WindowsNetworkInterfaceMetadata(
            Guid.NewGuid(), "以太网", 6u, 0u, 14u, 2u,
            HardwareInterface: true, FilterInterface: false, ConnectorPresent: true, OperStatus: 2u);

        Assert.False(filterDriverMeta.IsPhysicalBridgeCandidate);
        Assert.True(filterDriverMeta.IsExcludedForVpnDiscovery);
        Assert.True(idleWanMiniportMeta.IsExcludedForVpnDiscovery);
        Assert.False(activeRasVpnMeta.IsExcludedForVpnDiscovery);
        Assert.False(offlineWintunMeta.IsExcludedForVpnDiscovery);
        Assert.True(unpluggedPhysicalNicMeta.IsPhysicalBridgeCandidate);

        // Verify live host adapter enumeration filters out Loopback, Hyper-V vEthernet switches, and NDIS filters.
        IReadOnlyList<HostVpnAdapterInfo> liveAdapters = HostVpnAdapterDiscovery.EnumerateHostVpnAdapters();
        Assert.All(
            liveAdapters,
            adapter =>
            {
                if (WindowsNetworkInterfaceTable.TryParseNetworkInterfaceGuid(adapter.Id, out Guid adapterGuid)
                    && liveIfTable.TryGetValue(adapterGuid, out WindowsNetworkInterfaceMetadata meta))
                {
                    Assert.False(meta.FilterInterface, $"NDIS filter interface '{adapter.Name}' must be excluded.");
                    Assert.False(meta.IsExcludedForVpnDiscovery, $"Excluded interface '{adapter.Name}' leaked into VPN list.");
                }

                Assert.False(
                    adapter.Name.StartsWith("Loopback", StringComparison.OrdinalIgnoreCase),
                    $"Loopback adapter '{adapter.Name}' must be excluded.");
                Assert.False(
                    adapter.Name.StartsWith("vEthernet", StringComparison.OrdinalIgnoreCase),
                    $"Hyper-V virtual adapter '{adapter.Name}' must be excluded.");
                Assert.DoesNotContain("Loopback", adapter.Description, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("Hyper-V Virtual", adapter.Description, StringComparison.OrdinalIgnoreCase);
            });

        // Build live policy from real host interfaces with a VPN DNS server inside a normally-blocked range.
        IPAddress vpnDnsServer = IPAddress.Parse("172.28.0.53");
        var targetVpnAdapter = new ResolvedHostVpnAdapter(
            Id: "{synthetic-vpn-policy-test}",
            Name: "Synthetic VPN",
            Description: "WireGuard Tunnel",
            IsUp: true,
            IsLikelyVpn: true,
            Ipv4InterfaceIndex: 99,
            Ipv6InterfaceIndex: null,
            Ipv4Address: IPAddress.Parse("10.8.0.2"),
            Ipv6Address: null,
            DnsServersV4: [vpnDnsServer],
            DnsServersV6: [],
            HasIpv4DefaultRoute: true,
            HasIpv6DefaultRoute: false);

        VpnEgressAccessPolicy livePolicy = HostVpnAdapterDiscovery.BuildHostAndNonVpnBlockedPolicy(targetVpnAdapter);

        // Always-blocked special ranges: loopback, link-local, Hyper-V ICS.
        Assert.True(livePolicy.IsBlocked(IPAddress.Loopback));
        Assert.True(livePolicy.IsBlocked(IPAddress.IPv6Loopback));
        Assert.True(livePolicy.IsBlocked(IPAddress.Parse("::ffff:127.0.0.1")));
        Assert.True(livePolicy.IsBlocked(IPAddress.Parse("169.254.10.20")));
        Assert.True(livePolicy.IsBlocked(IPAddress.Parse("fe80::1")));
        Assert.True(livePolicy.IsBlocked(IPAddress.Parse("172.28.0.5")));

        // Verify live host's own IPv4 and non-VPN LAN subnet peer are blocked when a live non-VPN adapter exists.
        if (TryFindLiveHostNonVpnIpv4AndLanPeer(out IPAddress? liveHostIp, out IPAddress? liveLanPeerIp))
        {
            Assert.True(livePolicy.IsBlocked(liveHostIp));
            Assert.True(livePolicy.IsBlocked(liveLanPeerIp));
        }

        // Public Internet and target VPN DNS (when isDnsQuery: true) are allowed.
        Assert.False(livePolicy.IsBlocked(IPAddress.Parse("1.1.1.1")));
        Assert.False(livePolicy.IsBlocked(vpnDnsServer, isDnsQuery: true));
        Assert.True(livePolicy.IsBlocked(vpnDnsServer, isDnsQuery: false));

        // Clash Fake-IP and Tailscale CGNAT are allowed whenever not shadowed by another non-target host NIC.
        IPAddress clashFakeIp = IPAddress.Parse("198.18.0.42");
        IPAddress tailscaleCgnatIp = IPAddress.Parse("100.100.100.100");
        if (!IsAddressInAnyLiveHostSubnet(clashFakeIp))
        {
            Assert.False(livePolicy.IsBlocked(clashFakeIp));
        }

        if (!IsAddressInAnyLiveHostSubnet(tailscaleCgnatIp))
        {
            Assert.False(livePolicy.IsBlocked(tailscaleCgnatIp));
        }

        // Deterministic policy check covering host own IP, physical LAN subnet, ICS, Clash Fake-IP,
        // Tailscale CGNAT, public Internet, and VPN DNS query exemption unconditionally across all hosts.
        IPAddress syntheticHostIp = IPAddress.Parse("192.168.50.10");
        IPAddress syntheticLanMask = IPAddress.Parse("255.255.255.0");
        IPAddress syntheticLanPeer = IPAddress.Parse("192.168.50.99");
        IPAddress syntheticVpnOwnIp = IPAddress.Parse("10.8.0.2");
        IPAddress syntheticVpnDns = IPAddress.Parse("192.168.50.1");

        var deterministicPolicy = new VpnEgressAccessPolicy(
            blockedIpv4Rules:
            [
                Ipv4SubnetRule.FromPrefix(0xAC10_0000u, 12), // 172.16.0.0/12 Hyper-V ICS
                Ipv4SubnetRule.FromHostAddress(syntheticHostIp),
                Ipv4SubnetRule.FromAddressAndMask(syntheticHostIp, syntheticLanMask),
                Ipv4SubnetRule.FromHostAddress(syntheticVpnOwnIp),
            ],
            blockedIpv6Addresses: [],
            allowedDnsAddresses: [syntheticVpnDns]);

        Assert.True(deterministicPolicy.IsBlocked(IPAddress.Loopback));
        Assert.True(deterministicPolicy.IsBlocked(IPAddress.IPv6Loopback));
        Assert.True(deterministicPolicy.IsBlocked(IPAddress.Parse("169.254.10.20")));
        Assert.True(deterministicPolicy.IsBlocked(IPAddress.Parse("fe80::1")));
        Assert.True(deterministicPolicy.IsBlocked(IPAddress.Parse("172.28.0.5")));
        Assert.True(deterministicPolicy.IsBlocked(syntheticHostIp));
        Assert.True(deterministicPolicy.IsBlocked(syntheticLanPeer));
        Assert.True(deterministicPolicy.IsBlocked(syntheticVpnOwnIp));
        Assert.True(deterministicPolicy.IsBlocked(syntheticVpnDns, isDnsQuery: false));

        Assert.False(deterministicPolicy.IsBlocked(syntheticVpnDns, isDnsQuery: true));
        Assert.False(deterministicPolicy.IsBlocked(IPAddress.Parse("1.1.1.1")));
        Assert.False(deterministicPolicy.IsBlocked(clashFakeIp));
        Assert.False(deterministicPolicy.IsBlocked(tailscaleCgnatIp));
    }

    [Fact]
    public async Task GuestControlServer_CheckFileSha256_VerifiesExistingMissingAndRejectsAds()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        string existingFile = Path.Combine(_tempRoot, "vpn-component.bin");
        byte[] fileBytes = CreateDeterministicPayload(4096);
        await File.WriteAllBytesAsync(existingFile, fileBytes, ct);
        string expectedSha256 = Convert.ToHexStringLower(SHA256.HashData(fileBytes));

        await using var mountManager = new Plan9MountManager(startWinFspDispatcher: false);
        await using GuestControlServer server = GuestControlServer.CreateForTcpLoopback(
            listenPort: 0,
            mountManager: mountManager,
            ownsMountManager: false);

        server.Start();
        Assert.True(server.IsRunning);
        Assert.NotNull(server.LocalListenPort);

        using var client = new TcpClient { NoDelay = true };
        await client.ConnectAsync(IPAddress.Loopback, server.LocalListenPort.Value, ct);
        NetworkStream stream = client.GetStream();

        // 1. Existing file returns exact lowercase SHA-256 hex digest.
        GuestControlResponse existingResponse = await SendControlRequestAsync(
            stream,
            new GuestControlRequest(
                RequestId: "sha-existing",
                Command: GuestControlCommands.CheckFileSha256,
                DestinationPath: existingFile),
            ct);

        Assert.True(existingResponse.Success, existingResponse.ErrorMessage);
        Assert.True(existingResponse.FileExists);
        Assert.Equal(expectedSha256, existingResponse.FileSha256, StringComparer.Ordinal);
        Assert.Equal(Path.GetFullPath(existingFile), existingResponse.ResolvedGuestPath, StringComparer.OrdinalIgnoreCase);

        // 2. Missing file returns Success = true and FileExists = false.
        string missingFile = Path.Combine(_tempRoot, "missing-component.bin");
        GuestControlResponse missingResponse = await SendControlRequestAsync(
            stream,
            new GuestControlRequest(
                RequestId: "sha-missing",
                Command: GuestControlCommands.CheckFileSha256,
                DestinationPath: missingFile),
            ct);

        Assert.True(missingResponse.Success, missingResponse.ErrorMessage);
        Assert.False(missingResponse.FileExists);
        Assert.Null(missingResponse.FileSha256);

        // 3. NTFS Alternate Data Stream path (:stream) is strictly rejected.
        string adsPath = $"{existingFile}:hiddenstream";
        GuestControlResponse adsResponse = await SendControlRequestAsync(
            stream,
            new GuestControlRequest(
                RequestId: "sha-ads",
                Command: GuestControlCommands.CheckFileSha256,
                DestinationPath: adsPath),
            ct);

        Assert.False(adsResponse.Success);
        Assert.NotNull(adsResponse.ErrorMessage);
        Assert.Contains("Alternate data streams", adsResponse.ErrorMessage, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void SandboxRuntimeCoordinator_EvaluateVpnAvailabilityWarning_ReturnsExpectedLocalizedWarnings()
    {
        static ResolvedHostVpnAdapter CreateAdapter(bool isUp)
        {
            return new ResolvedHostVpnAdapter(
                Id: "{11111111-1111-1111-1111-111111111111}",
                Name: "wg0",
                Description: "WireGuard Tunnel",
                IsUp: isUp,
                IsLikelyVpn: true,
                Ipv4InterfaceIndex: 42,
                Ipv6InterfaceIndex: null,
                Ipv4Address: IPAddress.Parse("10.66.0.2"),
                Ipv6Address: null,
                DnsServersV4: [],
                DnsServersV6: [],
                HasIpv4DefaultRoute: isUp,
                HasIpv6DefaultRoute: false);
        }

        static ResolvedHostVpnAdapter? ThrowIfCalled(string? adapterId, string? adapterName) =>
            throw new InvalidOperationException("Non-VPN modes must not probe host VPN adapters.");

        // 1. Non-VPN modes (and null network) never warn and never probe VPN adapters.
        Assert.Null(SandboxRuntimeCoordinator.EvaluateVpnAvailabilityWarning(null, ThrowIfCalled));
        Assert.Null(SandboxRuntimeCoordinator.EvaluateVpnAvailabilityWarning(
            new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            ThrowIfCalled));
        Assert.Null(SandboxRuntimeCoordinator.EvaluateVpnAvailabilityWarning(
            new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            ThrowIfCalled));
        Assert.Null(SandboxRuntimeCoordinator.EvaluateVpnAvailabilityWarning(
            new NetworkProfileConfig(NetworkIsolationMode.StandardNat),
            ThrowIfCalled));
        Assert.Null(SandboxRuntimeCoordinator.EvaluateVpnAvailabilityWarning(
            new NetworkProfileConfig(NetworkIsolationMode.Transparent, ExternalAdapterName: "Ethernet"),
            ThrowIfCalled));

        var configuredWg0 = new NetworkProfileConfig(
            Mode: NetworkIsolationMode.VpnTunnel,
            VpnAdapterId: "{11111111-1111-1111-1111-111111111111}",
            VpnAdapterName: "wg0");
        var unconfiguredVpn = new NetworkProfileConfig(Mode: NetworkIsolationMode.VpnTunnel);

        // 2. VpnTunnel with a resolved Up adapter produces no warning.
        Assert.Null(SandboxRuntimeCoordinator.EvaluateVpnAvailabilityWarning(
            configuredWg0,
            (_, _) => CreateAdapter(isUp: true)));

        // 3. EN localized warnings for unconfigured, missing, and disconnected VPN adapters.
        using (SandvisorLocalizer.BeginScope(SandvisorLocalizer.EnglishLanguageCode))
        {
            string? unconfiguredWarning = SandboxRuntimeCoordinator.EvaluateVpnAvailabilityWarning(
                unconfiguredVpn,
                ThrowIfCalled);
            Assert.Equal(SandvisorLocalizer.Get("ServiceWarn.VpnNotConfiguredBlocked"), unconfiguredWarning);

            string? missingWarning = SandboxRuntimeCoordinator.EvaluateVpnAvailabilityWarning(
                configuredWg0,
                (_, _) => null);
            Assert.Equal(SandvisorLocalizer.Format("ServiceWarn.VpnUnavailableBlocked", "wg0"), missingWarning);

            string? downWarning = SandboxRuntimeCoordinator.EvaluateVpnAvailabilityWarning(
                configuredWg0,
                (_, _) => CreateAdapter(isUp: false));
            Assert.Equal(SandvisorLocalizer.Format("ServiceWarn.VpnUnavailableBlocked", "wg0"), downWarning);
        }

        // 4. ZH localized warnings for unconfigured, missing, and disconnected VPN adapters.
        using (SandvisorLocalizer.BeginScope(SandvisorLocalizer.SimplifiedChineseLanguageCode))
        {
            string? unconfiguredZh = SandboxRuntimeCoordinator.EvaluateVpnAvailabilityWarning(
                unconfiguredVpn,
                ThrowIfCalled);
            Assert.NotNull(unconfiguredZh);
            Assert.Contains("未选择 VPN 网卡", unconfiguredZh, StringComparison.Ordinal);
            Assert.Equal(SandvisorLocalizer.Get("ServiceWarn.VpnNotConfiguredBlocked"), unconfiguredZh);

            string? missingZh = SandboxRuntimeCoordinator.EvaluateVpnAvailabilityWarning(
                configuredWg0,
                (_, _) => null);
            Assert.NotNull(missingZh);
            Assert.Contains("VPN「wg0」不可用", missingZh, StringComparison.Ordinal);
            Assert.Equal(SandvisorLocalizer.Format("ServiceWarn.VpnUnavailableBlocked", "wg0"), missingZh);

            string? downZh = SandboxRuntimeCoordinator.EvaluateVpnAvailabilityWarning(
                configuredWg0,
                (_, _) => CreateAdapter(isUp: false));
            Assert.NotNull(downZh);
            Assert.Contains("VPN「wg0」不可用", downZh, StringComparison.Ordinal);
            Assert.Equal(SandvisorLocalizer.Format("ServiceWarn.VpnUnavailableBlocked", "wg0"), downZh);
        }
    }

    [Fact]
    public async Task TemplateProvisioningService_PrefersVerifiedSiblingWinFspAndRejectsCorruptCache()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        string dataRoot = Path.Combine(_tempRoot, "provisioning-data");
        Directory.CreateDirectory(dataRoot);

        using var configStore = new SandvisorConfigStore(dataRoot);
        configStore.EnsureDirectoryStructure();

        var vhdxManager = new VhdxManager();
        var baseImageBuilder = new BaseImageBuilder(vhdxManager);
        var hcsComputeManager = new HcsComputeManager();
        var guestControlClient = new GuestControlClient(NullLogger.Instance);

        await using var provisioningService = new TemplateProvisioningService(
            configStore,
            vhdxManager,
            baseImageBuilder,
            hcsComputeManager,
            guestControlClient,
            NullLogger.Instance,
            ct);

        // Verify expected WinFsp SHA-256 constant format and reject mismatched/missing temp files.
        Assert.Equal(64, SandvisorConstants.WinFspExpectedSha256.Length);
        Assert.All(SandvisorConstants.WinFspExpectedSha256, ch => Assert.True(char.IsAsciiHexDigitLower(ch)));

        string corruptTempFile = Path.Combine(_tempRoot, "corrupt-winfsp.msi");
        byte[] corruptPayload = Encoding.UTF8.GetBytes("corrupted-winfsp-installer-bytes");
        await File.WriteAllBytesAsync(corruptTempFile, corruptPayload, ct);
        string expectedCorruptSha = Convert.ToHexStringLower(SHA256.HashData(corruptPayload));

        Assert.False(TemplateProvisioningService.VerifyWinFspSha256(corruptTempFile, out string? syncCorruptSha));
        Assert.Equal(expectedCorruptSha, syncCorruptSha, StringComparer.Ordinal);

        (bool asyncCorruptValid, string? asyncCorruptSha) = await TemplateProvisioningService.VerifyWinFspSha256Async(
            corruptTempFile,
            ct);
        Assert.False(asyncCorruptValid);
        Assert.Equal(expectedCorruptSha, asyncCorruptSha, StringComparer.Ordinal);

        string missingTempFile = Path.Combine(_tempRoot, "nonexistent-winfsp.msi");
        Assert.False(TemplateProvisioningService.VerifyWinFspSha256(missingTempFile, out string? missingSyncSha));
        Assert.Null(missingSyncSha);

        (bool missingAsyncValid, string? missingAsyncSha) = await TemplateProvisioningService.VerifyWinFspSha256Async(
            missingTempFile,
            ct);
        Assert.False(missingAsyncValid);
        Assert.Null(missingAsyncSha);

        string siblingMsi = Path.Combine(AppContext.BaseDirectory, SandvisorConstants.WinFspInstallerFileName);
        string cachedMsi = Path.Combine(configStore.CacheDirectory, SandvisorConstants.WinFspInstallerFileName);
        bool siblingPreExisted = File.Exists(siblingMsi);
        string? localVerifiedSource = TryFindLocalVerifiedWinFspMsiPath();

        try
        {
            if (!siblingPreExisted)
            {
                // 1. Corrupt cached MSI with no sibling present must be rejected and deleted.
                await File.WriteAllBytesAsync(cachedMsi, corruptPayload, ct);
                Assert.True(File.Exists(cachedMsi));

                string? resolvedCorruptOnly = provisioningService.ResolveExistingWinFspPath(null);
                Assert.Null(resolvedCorruptOnly);
                Assert.False(File.Exists(cachedMsi));

                if (localVerifiedSource is not null)
                {
                    // 2. Real verified WinFsp MSI passes both sync and async SHA-256 verification.
                    Assert.True(TemplateProvisioningService.VerifyWinFspSha256(localVerifiedSource, out string? verifiedSyncSha));
                    Assert.Equal(SandvisorConstants.WinFspExpectedSha256, verifiedSyncSha, StringComparer.Ordinal);

                    (bool verifiedAsyncValid, string? verifiedAsyncSha) = await TemplateProvisioningService.VerifyWinFspSha256Async(
                        localVerifiedSource,
                        ct);
                    Assert.True(verifiedAsyncValid);
                    Assert.Equal(SandvisorConstants.WinFspExpectedSha256, verifiedAsyncSha, StringComparer.Ordinal);

                    // 3. Corrupt sibling is ignored and resolution falls back to verified cached MSI.
                    await File.WriteAllBytesAsync(siblingMsi, corruptPayload, ct);
                    File.Copy(localVerifiedSource, cachedMsi, overwrite: true);

                    string? resolvedFromCache = provisioningService.ResolveExistingWinFspPath(null);
                    Assert.Equal(cachedMsi, resolvedFromCache, StringComparer.OrdinalIgnoreCase);
                    Assert.True(File.Exists(siblingMsi));

                    // 4. Verified sibling WinFsp MSI is preferred over cached MSI.
                    File.Copy(localVerifiedSource, siblingMsi, overwrite: true);

                    string? resolvedFromSibling = provisioningService.ResolveExistingWinFspPath(null);
                    Assert.Equal(siblingMsi, resolvedFromSibling, StringComparer.OrdinalIgnoreCase);
                }
                else
                {
                    // Offline checkout without vendor-cache: corrupt sibling + corrupt cache both rejected, cache cleaned.
                    await File.WriteAllBytesAsync(siblingMsi, corruptPayload, ct);
                    await File.WriteAllBytesAsync(cachedMsi, corruptPayload, ct);

                    string? resolvedBothCorrupt = provisioningService.ResolveExistingWinFspPath(null);
                    Assert.Null(resolvedBothCorrupt);
                    Assert.False(File.Exists(cachedMsi));
                }
            }
            else
            {
                // Pre-existing sibling MSI in output directory is verified and preferred over corrupt cache.
                Assert.True(TemplateProvisioningService.VerifyWinFspSha256(siblingMsi, out string? preExistingSha));
                Assert.Equal(SandvisorConstants.WinFspExpectedSha256, preExistingSha, StringComparer.Ordinal);

                await File.WriteAllBytesAsync(cachedMsi, corruptPayload, ct);
                string? resolvedSibling = provisioningService.ResolveExistingWinFspPath(null);
                Assert.Equal(siblingMsi, resolvedSibling, StringComparer.OrdinalIgnoreCase);
            }
        }
        finally
        {
            if (!siblingPreExisted && File.Exists(siblingMsi))
            {
                try
                {
                    File.Delete(siblingMsi);
                }
                catch (IOException)
                {
                    // Best-effort cleanup of test-staged sibling MSI.
                }
                catch (UnauthorizedAccessException)
                {
                    // Best-effort cleanup of test-staged sibling MSI.
                }
            }
        }
    }

    [Fact]
    public async Task GuestVpnTunnelService_SupportsRandomizedBinaryAndAdapterWithNeutralTempConfigAndTelemetryExclusion()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        GuestEnvironmentLayout layout = GuestEnvironmentLayoutGenerator.Generate();

        string vpnDir = Path.Combine(_tempRoot, "randomized-vpn-runtime");
        Directory.CreateDirectory(vpnDir);
        string stagedWintunPath = Path.Combine(vpnDir, SandvisorConstants.WintunDllFileName);
        string stagedTunnelExePath = Path.Combine(vpnDir, layout.GuestVpnTunnelFileName);

        var muxListener = new TcpListener(IPAddress.Loopback, 0);
        await using var guestTunnel = new GuestVpnTunnelService(
            muxListener,
            ownsListener: true,
            enforceTunnelProcessPid: false,
            launchTunnelBinary: false);

        // 1. Missing wintun.dll or renamed tunnel executable must fail fast with FileNotFoundException.
        await Assert.ThrowsAsync<FileNotFoundException>(
            () => guestTunnel.EnableAsync(1400, stagedTunnelExePath, layout.GuestVpnAdapterName, ct));

        await File.WriteAllBytesAsync(stagedWintunPath, "stub-wintun"u8.ToArray(), ct);
        await Assert.ThrowsAsync<FileNotFoundException>(
            () => guestTunnel.EnableAsync(1400, stagedTunnelExePath, layout.GuestVpnAdapterName, ct));

        await File.WriteAllBytesAsync(stagedTunnelExePath, "stub-tunnel-exe"u8.ToArray(), ct);

        // 2. Enabling with randomized executable path and neutral adapter writes a neutral .tmp YAML config.
        await guestTunnel.EnableAsync(1400, stagedTunnelExePath, layout.GuestVpnAdapterName, ct);

        Assert.True(guestTunnel.IsActive);
        Assert.Equal(layout.GuestVpnAdapterName, guestTunnel.ActiveAdapterName);
        Assert.Equal(Path.GetFullPath(stagedTunnelExePath), guestTunnel.ActiveTunnelExecutablePath, StringComparer.OrdinalIgnoreCase);

        string? configPath = guestTunnel.ActiveConfigPath;
        Assert.NotNull(configPath);
        Assert.False(string.IsNullOrWhiteSpace(configPath));
        Assert.True(File.Exists(configPath));

        string configFileName = Path.GetFileName(configPath);
        Assert.EndsWith(".tmp", configFileName, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("sandvisor-vpn-", configFileName, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("sandvisor", configFileName, StringComparison.OrdinalIgnoreCase);

        string yamlContent = await File.ReadAllTextAsync(configPath, ct);
        Assert.Contains($"name: {layout.GuestVpnAdapterName}", yamlContent, StringComparison.Ordinal);
        Assert.Contains("mtu: 1400", yamlContent, StringComparison.Ordinal);
        Assert.DoesNotContain("SandvisorVPN", yamlContent, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Sandvisor", yamlContent, StringComparison.OrdinalIgnoreCase);

        await guestTunnel.DisableAsync(ct);
        Assert.False(guestTunnel.IsActive);
        Assert.False(File.Exists(configPath));

        // 3. Service constructor registers the randomized tunnel executable filename as excluded in KernelTelemetryCollector.
        using var telemetry = new KernelTelemetryCollector(enableEtwSession: false);
        telemetry.SetTelemetryEnabled(true);
        telemetry.SetTrackInteractiveShellChildren(true);
        telemetry.RegisterExplorerProcess(704_001);

        await using var serviceModeTunnel = new GuestVpnTunnelService(
            telemetryCollector: telemetry,
            tunnelExecutablePath: stagedTunnelExePath,
            adapterName: layout.GuestVpnAdapterName);

        Assert.True(telemetry.IsExcludedInfraProcessName(layout.GuestVpnTunnelFileName));
        telemetry.RecordProcessStart(704_005, 704_001, stagedTunnelExePath, $"\"{configPath}\"");
        Assert.False(telemetry.IsPidTracked(704_005));
        GuestTelemetryBatch batch = telemetry.DrainOrGetSince(0);
        Assert.DoesNotContain(batch.Processes, p => p.ProcessId == 704_005);

        // 4. BaseImageBuilder VPN path/adapter resolvers resolve template-first even when BaseImageRecord is a pure v2 OS disk
        //    with all null Guest* fields, and prefer template values over legacy base-image fields.
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var pureBaseImage = new BaseImageRecord(
            Id: "base-vpn-pure-v2",
            Name: "Win11 Pure v2 Base",
            EditionName: "Windows 11 Pro",
            VhdxPath: Path.Combine(_tempRoot, "base-vpn-pure-v2.vhdx"),
            VirtualSizeBytes: 1024,
            FileSizeBytes: 1024,
            GuestUsername: string.Empty,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: now,
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion,
            Architecture: "amd64",
            ImageLanguage: "en-US");

        var template = new SoftwareTemplateRecord(
            Id: "tpl-vpn-rand",
            Name: "Win11 VPN Stealth Template",
            Description: "Template owning randomized VPN layout",
            BaseImageId: pureBaseImage.Id,
            VhdxPath: Path.Combine(_tempRoot, "tpl-vpn-rand.vhdx"),
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            GuestAgentExecutablePath: layout.GuestAgentExecutablePath,
            GuestAgentServiceName: layout.GuestAgentServiceName,
            GuestRailTrackerPipeName: layout.GuestRailTrackerPipeName,
            GuestEtwSessionName: layout.GuestEtwSessionName,
            GuestVpnDirectory: layout.GuestVpnDirectory,
            GuestVpnTunnelExecutablePath: layout.GuestVpnTunnelExecutablePath,
            GuestVpnAdapterName: layout.GuestVpnAdapterName,
            GuestWinFspInstallDirectory: layout.GuestWinFspInstallDirectory,
            GuestComputerName: layout.GuestComputerName);

        Assert.Equal(layout.GuestVpnDirectory, BaseImageBuilder.ResolveGuestVpnDirectory(template, pureBaseImage));
        Assert.Equal(layout.GuestVpnTunnelExecutablePath, BaseImageBuilder.ResolveGuestVpnTunnelExecutablePath(template, pureBaseImage));
        Assert.Equal(layout.GuestVpnAdapterName, BaseImageBuilder.ResolveGuestVpnAdapterName(template, pureBaseImage));

        GuestEnvironmentLayout fallbackLayout = GuestEnvironmentLayoutGenerator.Generate();
        BaseImageRecord baseWithLegacyFields = pureBaseImage with
        {
            GuestVpnDirectory = fallbackLayout.GuestVpnDirectory,
            GuestVpnTunnelExecutablePath = fallbackLayout.GuestVpnTunnelExecutablePath,
            GuestVpnAdapterName = fallbackLayout.GuestVpnAdapterName,
        };
        Assert.Equal(layout.GuestVpnDirectory, BaseImageBuilder.ResolveGuestVpnDirectory(template, baseWithLegacyFields));
        Assert.Equal(layout.GuestVpnTunnelExecutablePath, BaseImageBuilder.ResolveGuestVpnTunnelExecutablePath(template, baseWithLegacyFields));
        Assert.Equal(layout.GuestVpnAdapterName, BaseImageBuilder.ResolveGuestVpnAdapterName(template, baseWithLegacyFields));
        Assert.DoesNotContain("Sandvisor", SandvisorConstants.GuestVpnAdapterName, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void IpHelperNative_StructSizesAndReadOnlyWindowsInterfaceQueriesMatchWin32Abi()
    {
        // 1. Native IP Helper struct sizes and Wintun poll interval match Windows SDK netioapi.h ABI.
        Assert.Equal(28, IpHelperNative.SockaddrInetSize);
        Assert.Equal(32, IpHelperNative.IpAddressPrefixSize);
        Assert.Equal(104, IpHelperNative.MibIpForwardRow2Size);
        Assert.Equal(104, GuestVpnTunnelService.MibIpForwardRow2Size);
        if (Environment.Is64BitProcess)
        {
            Assert.Equal(64, IpHelperNative.DnsInterfaceSettingsSize);
            Assert.Equal(64, GuestVpnTunnelService.DnsInterfaceSettingsSize);
        }

        Assert.Equal(TimeSpan.FromMilliseconds(25), GuestVpnTunnelService.AdapterPollInterval);

        // 2. Real iphlpapi!InitializeIpForwardEntry populates documented MIB_IPFORWARD_ROW2 defaults,
        //    verifying native field offsets across SockaddrInet and IpAddressPrefix.
        IpHelperNative.InitializeIpForwardEntry(out IpHelperNative.MibIpForwardRow2 row);
        Assert.Equal(0UL, row.InterfaceLuid);
        Assert.Equal(0u, row.InterfaceIndex);
        Assert.Equal(byte.MaxValue, row.SitePrefixLength);
        Assert.Equal(uint.MaxValue, row.ValidLifetime);
        Assert.Equal(uint.MaxValue, row.PreferredLifetime);
        Assert.Equal(uint.MaxValue, row.Metric);

        // 3. Real read-only LUID/GUID and DNS settings queries against live local network interfaces (zero mutation).
        List<(NetworkInterface Nic, uint Ipv4Index, bool IsUpNonLoopback)> liveInterfaces = [];
        foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            try
            {
                IPv4InterfaceProperties? v4Props = nic.GetIPProperties().GetIPv4Properties();
                if (v4Props is null || v4Props.Index <= 0)
                {
                    continue;
                }

                bool isUpNonLoopback = nic.OperationalStatus == OperationalStatus.Up
                    && nic.NetworkInterfaceType != NetworkInterfaceType.Loopback;
                liveInterfaces.Add((nic, checked((uint)v4Props.Index), isUpNonLoopback));
            }
            catch (NetworkInformationException)
            {
                // Skip interfaces without an IPv4 stack binding.
            }
        }

        Assert.NotEmpty(liveInterfaces);
        liveInterfaces.Sort(static (left, right) => right.IsUpNonLoopback.CompareTo(left.IsUpNonLoopback));

        (NetworkInterface primaryNic, uint primaryIndex, _) = liveInterfaces[0];
        bool primaryResolved = IpHelperNative.TryResolveInterfaceLuidAndGuid(
            primaryIndex,
            out ulong primaryLuid,
            out Guid primaryGuid,
            out uint primaryResolveError);
        Assert.True(
            primaryResolved,
            $"TryResolveInterfaceLuidAndGuid failed for '{primaryNic.Name}' (index={primaryIndex}, error={primaryResolveError}).");
        Assert.Equal(IpHelperNative.NoError, primaryResolveError);
        Assert.NotEqual(0UL, primaryLuid);
        Assert.NotEqual(Guid.Empty, primaryGuid);
        if (Guid.TryParse(primaryNic.Id, out Guid expectedPrimaryGuid))
        {
            Assert.Equal(expectedPrimaryGuid, primaryGuid);
        }

        const uint ErrorInvalidParameter = 87u;
        bool anyUpNonLoopback = false;
        bool anyDnsQuerySucceeded = false;

        for (int i = 0; i < liveInterfaces.Count; i++)
        {
            (_, uint ifIndex, bool isUpNonLoopback) = liveInterfaces[i];
            if (isUpNonLoopback)
            {
                anyUpNonLoopback = true;
            }

            if (!IpHelperNative.TryResolveInterfaceLuidAndGuid(ifIndex, out _, out Guid ifGuid, out _))
            {
                continue;
            }

            bool dnsOk = IpHelperNative.TryGetInterfaceDnsNameServers(
                ifGuid,
                ipv6: false,
                out _,
                out uint dnsError);

            Assert.NotEqual(ErrorInvalidParameter, dnsError);
            if (dnsOk)
            {
                Assert.Equal(IpHelperNative.NoError, dnsError);
                anyDnsQuerySucceeded = true;
                break;
            }
        }

        if (anyUpNonLoopback)
        {
            Assert.True(
                anyDnsQuerySucceeded,
                "Expected read-only GetInterfaceDnsSettings to succeed for at least one active non-loopback IPv4 interface.");
        }

        // Invalid interface index fails cleanly without throwing.
        bool invalidResolved = IpHelperNative.TryResolveInterfaceLuidAndGuid(
            uint.MaxValue,
            out ulong invalidLuid,
            out Guid invalidGuid,
            out uint invalidError);
        Assert.False(invalidResolved);
        Assert.Equal(0UL, invalidLuid);
        Assert.Equal(Guid.Empty, invalidGuid);
        Assert.NotEqual(IpHelperNative.NoError, invalidError);
    }

    [Fact]
    public void WarmStandbyPool_IsStandbyConfigurationMatch_IsolatesPrewarmedVpnTunnelFromAirGapped()
    {
        using var dummyHandle = new SafeHcsSystemHandle();
        string vhdxPath = Path.Combine(_tempRoot, "standby-vpn.vhdx");
        string vmgsPath = Path.ChangeExtension(vhdxPath, ".vmgs");
        DateTimeOffset now = DateTimeOffset.UtcNow;

        ActiveVmHandle CreateStandby(
            NetworkIsolationMode networkMode,
            bool vpnTunnelPrewarmed,
            HcnEndpointAllocation? endpoint = null)
        {
            return new ActiveVmHandle(
                computeSystemId: $"standby-{networkMode}-{vpnTunnelPrewarmed}",
                runtimeVmId: Guid.NewGuid(),
                systemHandle: dummyHandle,
                templateId: "tpl-vpn-standby",
                templateName: "VPN Standby Template",
                baseImageId: "base-vpn-standby",
                guestUsername: SandvisorConstants.DefaultGuestUsername,
                protectedPasswordBase64: string.Empty,
                ephemeralVhdxPath: vhdxPath,
                vmgsPath: vmgsPath,
                networkEndpoint: endpoint,
                networkMode: networkMode,
                seedPlan9Share: null,
                bootedAtUtc: now,
                guestAgentReady: true,
                gpuMode: GpuMode.Default,
                hasGpuPv: false,
                processorCount: 4,
                memoryLimitMb: 4096,
                vpnTunnelPrewarmed: vpnTunnelPrewarmed);
        }

        // 1. Pre-warmed VPN standby matches VpnTunnel ONLY — never AirGapped (prevents Wintun driver leakage).
        ActiveVmHandle prewarmedVpn = CreateStandby(NetworkIsolationMode.VpnTunnel, vpnTunnelPrewarmed: true);
        Assert.True(prewarmedVpn.VpnTunnelPrewarmed);
        Assert.True(WarmStandbyPool.IsStandbyConfigurationMatch(
            prewarmedVpn,
            "tpl-vpn-standby",
            NetworkIsolationMode.VpnTunnel,
            GpuMode.Default,
            processorCount: 4,
            memoryLimitMb: 4096));
        Assert.False(WarmStandbyPool.IsStandbyConfigurationMatch(
            prewarmedVpn,
            "tpl-vpn-standby",
            NetworkIsolationMode.AirGapped,
            GpuMode.Default,
            processorCount: 4,
            memoryLimitMb: 4096));
        Assert.False(WarmStandbyPool.IsStandbyConfigurationMatch(
            prewarmedVpn,
            "tpl-vpn-standby",
            NetworkIsolationMode.InternetOnly,
            GpuMode.Default,
            processorCount: 4,
            memoryLimitMb: 4096));

        // Pre-warmed VPN standby with an unexpected HCN vNIC endpoint must never match VpnTunnel.
        var unexpectedEndpoint = new HcnEndpointAllocation(
            Guid.NewGuid(),
            Guid.NewGuid(),
            "unexpected-ep",
            NetworkIsolationMode.VpnTunnel);
        ActiveVmHandle prewarmedWithEndpoint = CreateStandby(
            NetworkIsolationMode.VpnTunnel,
            vpnTunnelPrewarmed: true,
            endpoint: unexpectedEndpoint);
        Assert.False(WarmStandbyPool.IsStandbyConfigurationMatch(
            prewarmedWithEndpoint,
            "tpl-vpn-standby",
            NetworkIsolationMode.VpnTunnel,
            GpuMode.Default,
            processorCount: 4,
            memoryLimitMb: 4096));

        // 2. Non-prewarmed AirGapped standby (no vNIC) matches both AirGapped and VpnTunnel,
        //    while rejecting host-routed modes like InternetOnly.
        ActiveVmHandle airGappedStandby = CreateStandby(NetworkIsolationMode.AirGapped, vpnTunnelPrewarmed: false);
        Assert.False(airGappedStandby.VpnTunnelPrewarmed);
        Assert.True(WarmStandbyPool.IsStandbyConfigurationMatch(
            airGappedStandby,
            "tpl-vpn-standby",
            NetworkIsolationMode.AirGapped,
            GpuMode.Default,
            processorCount: 4,
            memoryLimitMb: 4096));
        Assert.True(WarmStandbyPool.IsStandbyConfigurationMatch(
            airGappedStandby,
            "tpl-vpn-standby",
            NetworkIsolationMode.VpnTunnel,
            GpuMode.Default,
            processorCount: 4,
            memoryLimitMb: 4096));
        Assert.False(WarmStandbyPool.IsStandbyConfigurationMatch(
            airGappedStandby,
            "tpl-vpn-standby",
            NetworkIsolationMode.InternetOnly,
            GpuMode.Default,
            processorCount: 4,
            memoryLimitMb: 4096));

        // Non-prewarmed AirGapped standby with an attached endpoint cannot be reused for VpnTunnel.
        ActiveVmHandle airGappedWithEndpoint = CreateStandby(
            NetworkIsolationMode.AirGapped,
            vpnTunnelPrewarmed: false,
            endpoint: unexpectedEndpoint);
        Assert.False(WarmStandbyPool.IsStandbyConfigurationMatch(
            airGappedWithEndpoint,
            "tpl-vpn-standby",
            NetworkIsolationMode.VpnTunnel,
            GpuMode.Default,
            processorCount: 4,
            memoryLimitMb: 4096));
    }

    [Fact]
    public async Task VpnTunnelEnforcesZeroBoundAddrIpv6IsolationDnsValidationAndReceiveBufferBudget()
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeoutCts.Token;

        // 1. E5b: VpnEgressAccessPolicy blocks ULA, NAT64, and non-VPN host IPv6 prefixes while allowing public IPv6.
        var ipv6Policy = new VpnEgressAccessPolicy(
            blockedIpv4Rules: [],
            blockedIpv6Addresses: [],
            allowedDnsAddresses: [IPAddress.Parse("10.66.0.1")],
            blockedIpv6Prefixes:
            [
                Ipv6PrefixRule.FromAddressAndPrefixLength(IPAddress.Parse("fc00::"), 7),
                Ipv6PrefixRule.FromAddressAndPrefixLength(IPAddress.Parse("64:ff9b::"), 96),
                Ipv6PrefixRule.FromAddressAndPrefixLength(IPAddress.Parse("64:ff9b:1::"), 48),
                Ipv6PrefixRule.FromAddressAndPrefixLength(IPAddress.Parse("2001:db8:abcd::"), 64),
            ]);

        Assert.True(ipv6Policy.IsBlocked(IPAddress.Parse("fd12:3456:789a::1")));
        Assert.True(ipv6Policy.IsBlocked(IPAddress.Parse("64:ff9b::192.168.1.1")));
        Assert.True(ipv6Policy.IsBlocked(IPAddress.Parse("64:ff9b:1::10.0.0.1")));
        Assert.True(ipv6Policy.IsBlocked(IPAddress.Parse("2001:db8:abcd::42")));
        Assert.False(ipv6Policy.IsBlocked(IPAddress.Parse("2606:4700:4700::1111")));
        Assert.True(ipv6Policy.IsAllowedDnsAddress(IPAddress.Parse("10.66.0.1")));
        Assert.False(ipv6Policy.IsAllowedDnsAddress(IPAddress.Parse("10.66.0.2")));

        // 2. E5a: Port-53 DNS query validation accepts RFC 1035 DNS queries and rejects arbitrary payloads.
        byte[] validDnsQuery = BuildDnsQueryPacket("example.com", 0x4242);
        Assert.True(HostVpnTunnelBridge.IsPlausibleDnsQueryPayload(validDnsQuery));
        Assert.False(HostVpnTunnelBridge.IsPlausibleDnsQueryPayload("GET / HTTP/1.1\r\n\r\n"u8));
        Assert.False(HostVpnTunnelBridge.IsPlausibleDnsQueryPayload(new byte[8]));

        byte[] dnsResponseNotQuery = LoopbackDnsStubServer.BuildExpectedResponse(validDnsQuery);
        Assert.False(HostVpnTunnelBridge.IsPlausibleDnsQueryPayload(dnsResponseNotQuery));

        // 3. L3: SOCKS5 TCP CONNECT reply masks BND.ADDR and BND.PORT to 0.0.0.0:0 (zero host IP/port leak).
        await using var tcpEchoServer = new LoopbackTcpEchoServer();
        var muxListener = new TcpListener(IPAddress.Loopback, 0);
        await using var guestTunnel = new GuestVpnTunnelService(
            muxListener,
            ownsListener: true,
            enforceTunnelProcessPid: false,
            launchTunnelBinary: false);
        await guestTunnel.EnableAsync(SandvisorConstants.GuestVpnMtu, ct);

        int socksPort = guestTunnel.LocalSocksPort!.Value;
        int muxPort = guestTunnel.MuxTcpListenPort!.Value;
        var adapter = new ResolvedHostVpnAdapter(
            Id: "{sandvisor-l3-test}",
            Name: "L3 Test VPN",
            Description: "WireGuard Tunnel",
            IsUp: true,
            IsLikelyVpn: true,
            Ipv4InterfaceIndex: 42,
            Ipv6InterfaceIndex: null,
            Ipv4Address: IPAddress.Parse("10.8.0.2"),
            Ipv6Address: null,
            DnsServersV4: [IPAddress.Loopback],
            DnsServersV6: [],
            HasIpv4DefaultRoute: true,
            HasIpv6DefaultRoute: false);

        await using var hostBridge = new HostVpnTunnelBridge(
            transportFactory: token => ConnectLoopbackStreamAsync(muxPort, token),
            adapterResolver: (_, _) => adapter,
            policyBuilder: HostVpnAdapterDiscovery.BuildHostAndNonVpnBlockedPolicy,
            vpnAdapterId: adapter.Id,
            vpnAdapterName: adapter.Name,
            allowLoopbackForTests: true);
        hostBridge.Start();
        await WaitUntilAsync(() => hostBridge.IsMuxConnected && guestTunnel.IsMuxConnected, TimeSpan.FromSeconds(5), ct);

        using (var rawSocksClient = new TcpClient { NoDelay = true })
        {
            await rawSocksClient.ConnectAsync(IPAddress.Loopback, socksPort, ct);
            NetworkStream s = rawSocksClient.GetStream();

            // Greeting: VER=5, NMETHODS=1, NOAUTH=0.
            await s.WriteAsync(new byte[] { 0x05, 0x01, 0x00 }, ct);
            byte[] methodSel = await ReadExactBytesAsync(s, 2, ct);
            Assert.Equal(new byte[] { 0x05, 0x00 }, methodSel);

            // CONNECT 127.0.0.1:<tcpEchoServer.Port>.
            byte[] connectReq = new byte[10];
            connectReq[0] = 0x05;
            connectReq[1] = VpnSocks5Protocol.CmdConnect;
            connectReq[2] = 0x00;
            connectReq[3] = 0x01; // IPv4
            connectReq[4] = 127;
            connectReq[5] = 0;
            connectReq[6] = 0;
            connectReq[7] = 1;
            BinaryPrimitives.WriteUInt16BigEndian(connectReq.AsSpan(8, 2), checked((ushort)tcpEchoServer.Port));
            await s.WriteAsync(connectReq, ct);

            // Reply must be VER=5, REP=0 (Succeeded), RSV=0, ATYP=1 (IPv4), BND.ADDR=0.0.0.0, BND.PORT=0.
            byte[] reply = await ReadExactBytesAsync(s, 10, ct);
            Assert.Equal(0x05, reply[0]);
            Assert.Equal(VpnSocks5Protocol.ReplySucceeded, reply[1]);
            Assert.Equal(0x01, reply[3]);
            Assert.Equal(new byte[] { 0, 0, 0, 0 }, reply[4..8]);
            Assert.Equal(0, BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(8, 2)));
        }

        // 4. D5: VpnTunnelMux exposes bounded global receive budget and releases accounting cleanly on read/dispose.
        Assert.Equal(512, VpnTunnelMux.MaxConcurrentStreams);
        Assert.Equal(32L * 1024 * 1024, VpnTunnelMux.MaxTotalQueuedReceiveBytes);

        using var pairListener = new TcpListener(IPAddress.Loopback, 0);
        pairListener.Start();
        int pairPort = ((IPEndPoint)pairListener.LocalEndpoint).Port;

        using var muxClientTcp = new TcpClient { NoDelay = true };
        Task<TcpClient> acceptTask = pairListener.AcceptTcpClientAsync(ct).AsTask();
        await muxClientTcp.ConnectAsync(IPAddress.Loopback, pairPort, ct);
        using TcpClient muxServerTcp = await acceptTask;

        byte[] payload = CreateDeterministicPayload(32_768);
        var receivedBytesTcs = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var serverMux = new VpnTunnelMux(
            muxServerTcp.GetStream(),
            incomingStreamHandler: async (incoming, token) =>
            {
                byte[] bytes = await ReadExactBytesAsync(incoming, payload.Length, token).ConfigureAwait(false);
                receivedBytesTcs.TrySetResult(bytes);
            },
            ownsTransport: false);
        await using var clientMux = new VpnTunnelMux(muxClientTcp.GetStream(), ownsTransport: false);

        await using VpnMuxStream senderStream = await clientMux.OpenStreamAsync(ct);
        await senderStream.WriteAsync(payload, ct);
        byte[] readBack = await receivedBytesTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.Equal(payload, readBack);
        await WaitUntilAsync(() => serverMux.TotalQueuedReceiveBytes == 0L, TimeSpan.FromSeconds(5), ct);

        // 5. Reconnect loop survives a transient UnauthorizedAccessException during HvSocketChannelAuth
        //    (e.g. peer restart or delayed key sync) and connects cleanly once valid key is provided.
        byte[] validAuthKey = HvSocketChannelAuth.CreateSessionKey();
        byte[] badAuthKey = HvSocketChannelAuth.CreateSessionKey();
        var authStore = new GuestSessionKeyStore(
            enableVolatileRegistryPersistence: false,
            requireAuthenticatedChannelsForVpnAndRdp: true);
        Assert.True(authStore.TryInitializeKey(validAuthKey));

        var authMuxListener = new TcpListener(IPAddress.Loopback, 0);
        await using var authGuestTunnel = new GuestVpnTunnelService(
            authMuxListener,
            ownsListener: true,
            enforceTunnelProcessPid: false,
            launchTunnelBinary: false,
            sessionKeyStore: authStore);
        await authGuestTunnel.EnableAsync(SandvisorConstants.GuestVpnMtu, ct);
        int authMuxPort = authGuestTunnel.MuxTcpListenPort!.Value;

        int authAttempts = 0;
        await using var resilientBridge = new HostVpnTunnelBridge(
            transportFactory: token => ConnectLoopbackStreamAsync(authMuxPort, token),
            adapterResolver: (_, _) => adapter,
            policyBuilder: HostVpnAdapterDiscovery.BuildHostAndNonVpnBlockedPolicy,
            vpnAdapterId: adapter.Id,
            vpnAdapterName: adapter.Name,
            allowLoopbackForTests: true,
            sessionKeyProvider: () => Interlocked.Increment(ref authAttempts) == 1 ? badAuthKey : validAuthKey);
        resilientBridge.Start();

        await WaitUntilAsync(
            () => resilientBridge.IsMuxConnected && authGuestTunnel.IsMuxConnected,
            TimeSpan.FromSeconds(5),
            ct);
        Assert.True(Volatile.Read(ref authAttempts) >= 2);
    }

    [Fact]
    public async Task AuthenticodeVerifierAndPeStripperVerifyNativeHashStripRealWindowsSignedPeAndHandleVpnSignedAndUnsignedPaths()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string realSignedPePath = PeTestHelper.ResolveEmbeddedSignedWindowsPePath();

        string workDir = Path.Combine(_tempRoot, "pe-strip-verify");
        Directory.CreateDirectory(workDir);
        string signedCopyPath = Path.Combine(workDir, "signed-sample.exe");
        File.Copy(realSignedPePath, signedCopyPath, overwrite: true);

        // 1. Real Windows signed PE verifies as signed and yields a 64-char lowercase Authenticode SHA-256 hash.
        string? originalSignerThumbprint = AuthenticodeVerifier.TryGetSignerThumbprint(signedCopyPath);
        Assert.False(string.IsNullOrWhiteSpace(originalSignerThumbprint));

        string? signedAuthenticodeSha = AuthenticodeVerifier.TryComputeAuthenticodeSha256Hex(signedCopyPath);
        Assert.NotNull(signedAuthenticodeSha);
        Assert.Equal(64, signedAuthenticodeSha.Length);
        Assert.All(signedAuthenticodeSha, ch => Assert.True(char.IsAsciiHexDigitLower(ch)));

        byte[] signedBytes = await File.ReadAllBytesAsync(signedCopyPath, ct);
        (uint origCertOffset, uint origCertSize) = PeTestHelper.ReadSecurityDirectory(signedBytes);
        Assert.True(origCertOffset > 0 && origCertSize > 0);
        Assert.Equal((long)signedBytes.Length, (long)origCertOffset + origCertSize);

        // 2. PeAuthenticodeStripper strips WIN_CERTIFICATE in memory, zeroes DataDirectory[4],
        //    recomputes the exact Windows CheckSumMappedFile checksum, and leaves the PE strictly NotSigned.
        byte[] strippedBytes = PeAuthenticodeStripper.StripToBytes(signedBytes);
        Assert.Equal((int)origCertOffset, strippedBytes.Length);
        (uint strippedCertOffset, uint strippedCertSize) = PeTestHelper.ReadSecurityDirectory(strippedBytes);
        Assert.Equal(0u, strippedCertOffset);
        Assert.Equal(0u, strippedCertSize);

        uint headerCheckSum = PeTestHelper.ReadOptionalHeaderCheckSum(strippedBytes);
        uint expectedWinCheckSum = PeTestHelper.ComputeWindowsImageHlpCheckSum(strippedBytes);
        Assert.Equal(expectedWinCheckSum, headerCheckSum);

        string strippedCopyPath = Path.Combine(workDir, "stripped-sample.exe");
        await PeAuthenticodeStripper.CopyStrippedToFileAsync(signedCopyPath, strippedCopyPath, ct);
        Assert.Equal(strippedBytes, await File.ReadAllBytesAsync(strippedCopyPath, ct));
        Assert.Null(AuthenticodeVerifier.TryGetSignerThumbprint(strippedCopyPath));
        Assert.Null(AuthenticodeVerifier.TryGetVerifiedSignerIdentity(strippedCopyPath));

        // Native Windows Authenticode SHA-256 matches identically between the signed and stripped PE.
        string? strippedAuthenticodeSha = AuthenticodeVerifier.TryComputeAuthenticodeSha256Hex(strippedCopyPath);
        Assert.Equal(signedAuthenticodeSha, strippedAuthenticodeSha, StringComparer.OrdinalIgnoreCase);

        // 3. Flipping a single code/body byte changes the Authenticode SHA-256 immediately.
        byte[] tamperedBytes = (byte[])strippedBytes.Clone();
        tamperedBytes[^1] ^= 0xFF;
        string tamperedPath = Path.Combine(workDir, "tampered-sample.exe");
        await File.WriteAllBytesAsync(tamperedPath, tamperedBytes, ct);
        string? tamperedAuthenticodeSha = AuthenticodeVerifier.TryComputeAuthenticodeSha256Hex(tamperedPath);
        Assert.NotNull(tamperedAuthenticodeSha);
        Assert.NotEqual(signedAuthenticodeSha, tamperedAuthenticodeSha, StringComparer.OrdinalIgnoreCase);

        // 4. Unsigned PE input passes through unchanged; invalid/non-PE input throws InvalidDataException.
        Assert.Equal(strippedBytes, PeAuthenticodeStripper.StripToBytes(strippedBytes));
        using (MemoryStream strippedStream = PeAuthenticodeStripper.StripToStream(signedBytes))
        {
            Assert.Equal(strippedBytes, strippedStream.ToArray());
        }

        Assert.Throws<InvalidDataException>(() => PeAuthenticodeStripper.StripToBytes("not-a-pe-file"u8));

        // 5. GuestControlClient VPN runtime verification:
        //    - IsSandvisorServiceBinary guard keeps ServiceSignerThumbprint null under dotnet test.
        var defaultClient = new GuestControlClient(NullLogger.Instance);
        Assert.Null(defaultClient.ServiceSignerThumbprint);

        Assert.Equal(64, SandvisorConstants.HevSocks5TunnelExpectedPeAuthenticodeSha256.Length);
        Assert.All(SandvisorConstants.HevSocks5TunnelExpectedPeAuthenticodeSha256, ch => Assert.True(char.IsAsciiHexDigitLower(ch)));

        string signedVpnDir = Path.Combine(workDir, "vpn-host");
        Directory.CreateDirectory(signedVpnDir);
        string hevPath = Path.Combine(signedVpnDir, SandvisorConstants.HevSocks5TunnelFileName);
        File.Copy(signedCopyPath, hevPath, overwrite: true);

        const string PublisherThumbprint = "1111111111111111111111111111111111111111111111111111111111111111";
        var signedVpnClient = new GuestControlClient(
            logger: NullLogger.Instance,
            hostBinaryDirectory: signedVpnDir,
            serviceImagePath: @"C:\Program Files\Sandvisor\Sandvisor.Service.exe",
            serviceSignerThumbprint: PublisherThumbprint,
            useExplicitSignerThumbprint: true,
            signerThumbprintResolver: _ => PublisherThumbprint,
            authenticodeSha256Resolver: _ => SandvisorConstants.HevSocks5TunnelExpectedPeAuthenticodeSha256);

        (byte[] deployedHevBytes, string deployedHevSha) = await signedVpnClient.PrepareVerifiedVpnTunnelPayloadAsync(ct);
        Assert.Equal(strippedBytes, deployedHevBytes);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(strippedBytes)), deployedHevSha, StringComparer.OrdinalIgnoreCase);

        // Wrong publisher thumbprint or wrong Authenticode SHA-256 must fail closed.
        var badPublisherVpnClient = new GuestControlClient(
            logger: NullLogger.Instance,
            hostBinaryDirectory: signedVpnDir,
            serviceImagePath: @"C:\Program Files\Sandvisor\Sandvisor.Service.exe",
            serviceSignerThumbprint: PublisherThumbprint,
            useExplicitSignerThumbprint: true,
            signerThumbprintResolver: _ => "2222222222222222222222222222222222222222222222222222222222222222",
            authenticodeSha256Resolver: _ => SandvisorConstants.HevSocks5TunnelExpectedPeAuthenticodeSha256);
        await Assert.ThrowsAsync<InvalidDataException>(() => badPublisherVpnClient.PrepareVerifiedVpnTunnelPayloadAsync(ct));

        var badHashVpnClient = new GuestControlClient(
            logger: NullLogger.Instance,
            hostBinaryDirectory: signedVpnDir,
            serviceImagePath: @"C:\Program Files\Sandvisor\Sandvisor.Service.exe",
            serviceSignerThumbprint: PublisherThumbprint,
            useExplicitSignerThumbprint: true,
            signerThumbprintResolver: _ => PublisherThumbprint,
            authenticodeSha256Resolver: _ => new string('0', 64));
        await Assert.ThrowsAsync<InvalidDataException>(() => badHashVpnClient.PrepareVerifiedVpnTunnelPayloadAsync(ct));

        // Unsigned service path rejects a mismatched raw SHA-256 hev-socks5-tunnel.exe.
        var unsignedVpnClient = new GuestControlClient(
            logger: NullLogger.Instance,
            hostBinaryDirectory: signedVpnDir,
            serviceImagePath: @"C:\Dev\Sandvisor.Service.exe",
            serviceSignerThumbprint: null,
            useExplicitSignerThumbprint: true);
        await Assert.ThrowsAsync<InvalidDataException>(() => unsignedVpnClient.PrepareVerifiedVpnTunnelPayloadAsync(ct));
    }

    [Fact]
    public async Task Round3VpnTunnelMuxHardeningEnforcesHandlerBoundsDuplicateOpenMemoryOverheadAndControlChannels()
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(25));
        CancellationToken ct = timeoutCts.Token;

        static async Task<(TcpClient Client, TcpClient Server)> CreateLoopbackPairAsync(CancellationToken token)
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var client = new TcpClient { NoDelay = true };
            Task<TcpClient> acceptTask = listener.AcceptTcpClientAsync(token).AsTask();
            await client.ConnectAsync(IPAddress.Loopback, port, token);
            TcpClient server = await acceptTask;
            server.NoDelay = true;
            return (client, server);
        }

        // 1. Duplicate Open on a live stream ID must preserve the live stream without emitting Reset
        //    and without tearing down the active handler.
        {
            (TcpClient clientTcp, TcpClient serverTcp) = await CreateLoopbackPairAsync(ct);
            using (clientTcp)
            using (serverTcp)
            {
                var echoReady = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                await using var serverMux = new VpnTunnelMux(
                    serverTcp.GetStream(),
                    incomingStreamHandler: async (incoming, token) =>
                    {
                        echoReady.TrySetResult();
                        await EchoMuxStreamWithHalfCloseAsync(incoming, token);
                    },
                    ownsTransport: false);

                NetworkStream rawClient = clientTcp.GetStream();
                byte[] openFrame = new byte[9];
                openFrame[0] = (byte)VpnMuxFrameType.Open;
                BinaryPrimitives.WriteUInt32BigEndian(openFrame.AsSpan(1, 4), 10u);
                BinaryPrimitives.WriteInt32BigEndian(openFrame.AsSpan(5, 4), 0);

                // Send initial Open, read OpenAck, then send duplicate Open for stream 10.
                await rawClient.WriteAsync(openFrame, ct);
                byte[] ackHdr = await ReadExactBytesAsync(rawClient, 9, ct);
                Assert.Equal((byte)VpnMuxFrameType.OpenAck, ackHdr[0]);
                Assert.Equal(10u, BinaryPrimitives.ReadUInt32BigEndian(ackHdr.AsSpan(1, 4)));
                await echoReady.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

                await rawClient.WriteAsync(openFrame, ct);

                // Immediately send Data + Fin on stream 10 and confirm echo succeeds with zero Reset frame.
                byte[] msg = "dup-open-survivor"u8.ToArray();
                byte[] dataFrame = new byte[9 + msg.Length];
                dataFrame[0] = (byte)VpnMuxFrameType.Data;
                BinaryPrimitives.WriteUInt32BigEndian(dataFrame.AsSpan(1, 4), 10u);
                BinaryPrimitives.WriteInt32BigEndian(dataFrame.AsSpan(5, 4), msg.Length);
                msg.CopyTo(dataFrame.AsSpan(9));
                await rawClient.WriteAsync(dataFrame, ct);

                byte[] replyHdr = await ReadExactBytesAsync(rawClient, 9, ct);
                while (replyHdr[0] == (byte)VpnMuxFrameType.WindowUpdate)
                {
                    int wLen = BinaryPrimitives.ReadInt32BigEndian(replyHdr.AsSpan(5, 4));
                    if (wLen > 0)
                    {
                        _ = await ReadExactBytesAsync(rawClient, wLen, ct);
                    }

                    replyHdr = await ReadExactBytesAsync(rawClient, 9, ct);
                }

                Assert.Equal((byte)VpnMuxFrameType.Data, replyHdr[0]);
                int replyLen = BinaryPrimitives.ReadInt32BigEndian(replyHdr.AsSpan(5, 4));
                byte[] replyPayload = await ReadExactBytesAsync(rawClient, replyLen, ct);
                Assert.Equal(msg, replyPayload);
            }
        }

        // 2. Stalled handler receives immediate cancellation via linked AbortToken when peer sends Reset.
        {
            (TcpClient clientTcp, TcpClient serverTcp) = await CreateLoopbackPairAsync(ct);
            using (clientTcp)
            using (serverTcp)
            {
                var handlerStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                var handlerCanceled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                await using var serverMux = new VpnTunnelMux(
                    serverTcp.GetStream(),
                    incomingStreamHandler: async (incoming, token) =>
                    {
                        handlerStarted.TrySetResult();
                        try
                        {
                            await Task.Delay(Timeout.InfiniteTimeSpan, token);
                        }
                        catch (OperationCanceledException)
                        {
                            handlerCanceled.TrySetResult(true);
                        }
                    },
                    ownsTransport: false);
                await using var clientMux = new VpnTunnelMux(clientTcp.GetStream(), ownsTransport: false);

                VpnMuxStream stream = await clientMux.OpenStreamAsync(ct);
                await handlerStarted.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
                await stream.DisposeAsync();
                Assert.True(await handlerCanceled.Task.WaitAsync(TimeSpan.FromSeconds(5), ct));
            }
        }

        // 3. 1-byte Data frame burst trips backing-memory ChargedBytes cap and releases global budget on Reset/fault.
        {
            (TcpClient clientTcp, TcpClient serverTcp) = await CreateLoopbackPairAsync(ct);
            using (clientTcp)
            using (serverTcp)
            {
                var holdHandler = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                await using var serverMux = new VpnTunnelMux(
                    serverTcp.GetStream(),
                    incomingStreamHandler: async (_, token) =>
                    {
                        try
                        {
                            await holdHandler.Task.WaitAsync(token);
                        }
                        catch (OperationCanceledException)
                        {
                        }
                    },
                    ownsTransport: false);

                NetworkStream rawClient = clientTcp.GetStream();
                byte[] openFrame = new byte[9];
                openFrame[0] = (byte)VpnMuxFrameType.Open;
                BinaryPrimitives.WriteUInt32BigEndian(openFrame.AsSpan(1, 4), 21u);
                await rawClient.WriteAsync(openFrame, ct);
                _ = await ReadExactBytesAsync(rawClient, 9, ct); // OpenAck

                // Send > MaxQueuedChunksPerStream (2048) 1-byte Data frames without server reading.
                // Each 1-byte frame is backed by a >= 16 B rented buffer + 64 B overhead and counts against chunk cap.
                byte[] oneByteBatch = new byte[10 * 256];
                for (int i = 0; i < 256; i++)
                {
                    int off = i * 10;
                    oneByteBatch[off] = (byte)VpnMuxFrameType.Data;
                    BinaryPrimitives.WriteUInt32BigEndian(oneByteBatch.AsSpan(off + 1, 4), 21u);
                    BinaryPrimitives.WriteInt32BigEndian(oneByteBatch.AsSpan(off + 5, 4), 1);
                    oneByteBatch[off + 9] = 0x41;
                }

                for (int batch = 0; batch < 10; batch++)
                {
                    await rawClient.WriteAsync(oneByteBatch, ct);
                }

                // Server must emit Reset for stream 21 and drain global accounting back to 0 immediately.
                byte[] resetHdr = await ReadExactBytesAsync(rawClient, 9, ct);
                Assert.Equal((byte)VpnMuxFrameType.Reset, resetHdr[0]);
                Assert.Equal(21u, BinaryPrimitives.ReadUInt32BigEndian(resetHdr.AsSpan(1, 4)));
                await WaitUntilAsync(() => serverMux.TotalQueuedReceiveBytes == 0L, TimeSpan.FromSeconds(5), ct);
                holdHandler.TrySetResult();
            }
        }

        // 4. Full-window MSS (1,460 B) & TLS 1.3 record (16,405 B) transfers complete with zero false resets,
        //    and a 10,000 Ping burst stays strictly bounded without stalling data frames.
        {
            (TcpClient clientTcp, TcpClient serverTcp) = await CreateLoopbackPairAsync(ct);
            using (clientTcp)
            using (serverTcp)
            {
                await using var serverMux = new VpnTunnelMux(
                    serverTcp.GetStream(),
                    incomingStreamHandler: EchoMuxStreamWithHalfCloseAsync,
                    ownsTransport: false);
                await using var clientMux = new VpnTunnelMux(clientTcp.GetStream(), ownsTransport: false);

                // (a) 1,460 B MSS burst (512 KiB total = > full initial 512 KiB stream window)
                byte[] mssPayload = CreateDeterministicPayload(1460 * 360);
                await using (VpnMuxStream mssStream = await clientMux.OpenStreamAsync(ct))
                {
                    Task<byte[]> readTask = ReadExactBytesAsync(mssStream, mssPayload.Length, ct);
                    for (int off = 0; off < mssPayload.Length; off += 1460)
                    {
                        await mssStream.WriteAsync(mssPayload.AsMemory(off, Math.Min(1460, mssPayload.Length - off)), ct);
                    }

                    byte[] echoed = await readTask;
                    Assert.Equal(mssPayload, echoed);
                }

                // (b) 16,405 B TLS 1.3 record burst (64 records = ~1 MiB)
                byte[] tlsPayload = CreateDeterministicPayload(16_405 * 64);
                await using (VpnMuxStream tlsStream = await clientMux.OpenStreamAsync(ct))
                {
                    Task<byte[]> readTask = ReadExactBytesAsync(tlsStream, tlsPayload.Length, ct);
                    for (int off = 0; off < tlsPayload.Length; off += 16_405)
                    {
                        await tlsStream.WriteAsync(tlsPayload.AsMemory(off, Math.Min(16_405, tlsPayload.Length - off)), ct);
                    }

                    byte[] echoed = await readTask;
                    Assert.Equal(tlsPayload, echoed);
                }

                await WaitUntilAsync(() => serverMux.TotalQueuedReceiveBytes == 0L, TimeSpan.FromSeconds(5), ct);
            }
        }

        // 5. 10,000 Ping burst on raw peer transport never exhausts memory or stalls subsequent streams.
        {
            (TcpClient clientTcp, TcpClient serverTcp) = await CreateLoopbackPairAsync(ct);
            using (clientTcp)
            using (serverTcp)
            {
                await using var serverMux = new VpnTunnelMux(
                    serverTcp.GetStream(),
                    incomingStreamHandler: EchoMuxStreamWithHalfCloseAsync,
                    ownsTransport: false);

                NetworkStream rawClient = clientTcp.GetStream();
                byte[] pingBurst = new byte[9 * 500];
                for (int i = 0; i < 500; i++)
                {
                    pingBurst[i * 9] = (byte)VpnMuxFrameType.Ping;
                }

                for (int batch = 0; batch < 20; batch++)
                {
                    await rawClient.WriteAsync(pingBurst, ct);
                }

                // Follow with a normal Open + Data to prove server remains responsive & bounded.
                byte[] open = new byte[9];
                open[0] = (byte)VpnMuxFrameType.Open;
                BinaryPrimitives.WriteUInt32BigEndian(open.AsSpan(1, 4), 77u);
                await rawClient.WriteAsync(open, ct);

                bool sawOpenAck = false;
                int pongCount = 0;
                while (!sawOpenAck)
                {
                    byte[] hdr = await ReadExactBytesAsync(rawClient, 9, ct);
                    int len = BinaryPrimitives.ReadInt32BigEndian(hdr.AsSpan(5, 4));
                    if (len > 0)
                    {
                        _ = await ReadExactBytesAsync(rawClient, len, ct);
                    }

                    if (hdr[0] == (byte)VpnMuxFrameType.Pong)
                    {
                        pongCount++;
                    }
                    else if (hdr[0] == (byte)VpnMuxFrameType.OpenAck
                        && BinaryPrimitives.ReadUInt32BigEndian(hdr.AsSpan(1, 4)) == 77u)
                    {
                        sawOpenAck = true;
                    }
                }

                Assert.True(sawOpenAck);
                // Coalescing collapses the 10,000-Ping flood to strictly fewer Pongs without dropping stream control.
                Assert.True(pongCount < 10_000, $"Expected coalesced Pong count < 10000, got {pongCount}.");
            }
        }

        // 6. R1-A regression: unknown frame type with non-zero payload faults mux cleanly (single ArrayPool return, no double-return),
        //    and WindowUpdate with delta = int.MaxValue clamps positively instead of wrapping negative.
        {
            (TcpClient clientTcp, TcpClient serverTcp) = await CreateLoopbackPairAsync(ct);
            using (clientTcp)
            using (serverTcp)
            {
                await using var serverMux = new VpnTunnelMux(
                    serverTcp.GetStream(),
                    incomingStreamHandler: EchoMuxStreamWithHalfCloseAsync,
                    ownsTransport: false);

                NetworkStream rawClient = clientTcp.GetStream();

                // Open stream 88 and send hostile WindowUpdate(int.MaxValue), then verify server can still echo data.
                byte[] open88 = new byte[9];
                open88[0] = (byte)VpnMuxFrameType.Open;
                BinaryPrimitives.WriteUInt32BigEndian(open88.AsSpan(1, 4), 88u);
                await rawClient.WriteAsync(open88, ct);
                _ = await ReadExactBytesAsync(rawClient, 9, ct); // OpenAck

                byte[] overflowWin = new byte[13];
                overflowWin[0] = (byte)VpnMuxFrameType.WindowUpdate;
                BinaryPrimitives.WriteUInt32BigEndian(overflowWin.AsSpan(1, 4), 88u);
                BinaryPrimitives.WriteInt32BigEndian(overflowWin.AsSpan(5, 4), 4);
                BinaryPrimitives.WriteInt32BigEndian(overflowWin.AsSpan(9, 4), int.MaxValue);
                await rawClient.WriteAsync(overflowWin, ct);

                byte[] pingData = "post-overflow"u8.ToArray();
                byte[] data88 = new byte[9 + pingData.Length];
                data88[0] = (byte)VpnMuxFrameType.Data;
                BinaryPrimitives.WriteUInt32BigEndian(data88.AsSpan(1, 4), 88u);
                BinaryPrimitives.WriteInt32BigEndian(data88.AsSpan(5, 4), pingData.Length);
                pingData.CopyTo(data88.AsSpan(9));
                await rawClient.WriteAsync(data88, ct);

                byte[] echoedHdr = await ReadExactBytesAsync(rawClient, 9, ct);
                Assert.Equal((byte)VpnMuxFrameType.Data, echoedHdr[0]);
                int echoedLen = BinaryPrimitives.ReadInt32BigEndian(echoedHdr.AsSpan(5, 4));
                Assert.Equal(pingData, await ReadExactBytesAsync(rawClient, echoedLen, ct));

                // Now send unknown frame type 0xFF with 16-byte payload -> mux faults cleanly without double-returning buffer.
                byte[] unknownFrame = new byte[9 + 16];
                unknownFrame[0] = 0xFF;
                BinaryPrimitives.WriteUInt32BigEndian(unknownFrame.AsSpan(1, 4), 88u);
                BinaryPrimitives.WriteInt32BigEndian(unknownFrame.AsSpan(5, 4), 16);
                await rawClient.WriteAsync(unknownFrame, ct);

                await WaitUntilAsync(() => !serverMux.IsConnected, TimeSpan.FromSeconds(5), ct);
                await WaitUntilAsync(() => serverMux.ActiveIncomingHandlerCount == 0, TimeSpan.FromSeconds(5), ct);
            }
        }
    }

    [Fact]
    public async Task VpnTunnelMuxPreservesHalfClosedUnreadDataAcrossTrailingResetAndDeliversSocks5RejectionsReliably()
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(25));
        CancellationToken ct = timeoutCts.Token;

        static async Task<(TcpClient Client, TcpClient Server)> CreateLoopbackPairAsync(CancellationToken token)
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var client = new TcpClient { NoDelay = true };
            Task<TcpClient> acceptTask = listener.AcceptTcpClientAsync(token).AsTask();
            await client.ConnectAsync(IPAddress.Loopback, port, token);
            TcpClient server = await acceptTask;
            server.NoDelay = true;
            return (client, server);
        }

        static byte[] BuildFrame(VpnMuxFrameType type, uint streamId, ReadOnlySpan<byte> payload = default)
        {
            byte[] frame = new byte[VpnTunnelMux.FrameHeaderSize + payload.Length];
            frame[0] = (byte)type;
            BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(1, 4), streamId);
            BinaryPrimitives.WriteInt32BigEndian(frame.AsSpan(5, 4), payload.Length);
            payload.CopyTo(frame.AsSpan(VpnTunnelMux.FrameHeaderSize));
            return frame;
        }

        // 1. Coalesced OpenAck + Data + HalfClose + Reset arrives before client reads:
        //    unread bytes finalized by HalfClose survive trailing Reset, while writes fail closed.
        {
            (TcpClient clientTcp, TcpClient serverTcp) = await CreateLoopbackPairAsync(ct);
            using (clientTcp)
            using (serverTcp)
            {
                await using var clientMux = new VpnTunnelMux(clientTcp.GetStream(), ownsTransport: false);
                NetworkStream rawServer = serverTcp.GetStream();

                byte[] expectedReply = [0x05, VpnSocks5Protocol.ReplyNetworkUnreachable, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
                Task<VpnMuxStream> openTask = clientMux.OpenStreamAsync(ct);

                byte[] openHdr = await ReadExactBytesAsync(rawServer, VpnTunnelMux.FrameHeaderSize, ct);
                Assert.Equal((byte)VpnMuxFrameType.Open, openHdr[0]);
                uint streamId = BinaryPrimitives.ReadUInt32BigEndian(openHdr.AsSpan(1, 4));

                byte[] burst =
                [
                    .. BuildFrame(VpnMuxFrameType.OpenAck, streamId),
                    .. BuildFrame(VpnMuxFrameType.Data, streamId, expectedReply),
                    .. BuildFrame(VpnMuxFrameType.HalfClose, streamId),
                    .. BuildFrame(VpnMuxFrameType.Reset, streamId),
                ];
                await rawServer.WriteAsync(burst, ct);

                await using VpnMuxStream stream = await openTask;
                // Wait until client ReadLoopAsync has finished FailFromMux for the trailing Reset before reading.
                await WaitUntilAsync(
                    () => clientMux.ActiveStreamCount == 0
                        && !stream.CanWrite
                        && stream.AbortToken.IsCancellationRequested,
                    TimeSpan.FromSeconds(5),
                    ct);

                // Read in two chunks (4 + 6) matching PerformClientHandshakeAsync, then verify clean EOF.
                byte[] headerPart = await ReadExactBytesAsync(stream, 4, ct);
                byte[] addressPart = await ReadExactBytesAsync(stream, 6, ct);
                byte[] receivedReply = [.. headerPart, .. addressPart];
                Assert.Equal(expectedReply, receivedReply);

                byte[] eofProbe = new byte[16];
                Assert.Equal(0, await stream.ReadAsync(eofProbe, ct));
                Assert.Equal(0L, clientMux.TotalQueuedReceiveBytes);

                Assert.False(stream.CanWrite);
                await Assert.ThrowsAsync<IOException>(
                    async () => await stream.WriteAsync("after-reset"u8.ToArray(), ct));
            }
        }

        // 2. Abrupt Reset WITHOUT HalfClose still drains queued receive chunks immediately (DoS reclamation)
        //    and surfaces IOException on ReadAsync.
        {
            (TcpClient clientTcp, TcpClient serverTcp) = await CreateLoopbackPairAsync(ct);
            using (clientTcp)
            using (serverTcp)
            {
                await using var clientMux = new VpnTunnelMux(clientTcp.GetStream(), ownsTransport: false);
                NetworkStream rawServer = serverTcp.GetStream();

                byte[] abandonedPayload = CreateDeterministicPayload(4096);
                Task<VpnMuxStream> openTask = clientMux.OpenStreamAsync(ct);

                byte[] openHdr = await ReadExactBytesAsync(rawServer, VpnTunnelMux.FrameHeaderSize, ct);
                Assert.Equal((byte)VpnMuxFrameType.Open, openHdr[0]);
                uint streamId = BinaryPrimitives.ReadUInt32BigEndian(openHdr.AsSpan(1, 4));

                byte[] burst =
                [
                    .. BuildFrame(VpnMuxFrameType.OpenAck, streamId),
                    .. BuildFrame(VpnMuxFrameType.Data, streamId, abandonedPayload),
                    .. BuildFrame(VpnMuxFrameType.Reset, streamId),
                ];
                await rawServer.WriteAsync(burst, ct);

                await using VpnMuxStream stream = await openTask;
                await WaitUntilAsync(
                    () => clientMux.ActiveStreamCount == 0
                        && clientMux.TotalQueuedReceiveBytes == 0L
                        && stream.AbortToken.IsCancellationRequested,
                    TimeSpan.FromSeconds(5),
                    ct);

                byte[] readBuf = new byte[64];
                await Assert.ThrowsAsync<IOException>(async () => _ = await stream.ReadAsync(readBuf, ct));
            }
        }

        // 3. End-to-end GuestVpnTunnelService + HostVpnTunnelBridge delivers rapid SOCKS5 rejection replies
        //    (IPv6 leak guard and unsupported auth method) reliably without Reset truncation.
        {
            var muxListener = new TcpListener(IPAddress.Loopback, 0);
            await using var guestTunnel = new GuestVpnTunnelService(
                muxListener,
                ownsListener: true,
                enforceTunnelProcessPid: false,
                launchTunnelBinary: false);

            await guestTunnel.EnableAsync(SandvisorConstants.GuestVpnMtu, ct);
            int socksPort = guestTunnel.LocalSocksPort!.Value;
            int muxPort = guestTunnel.MuxTcpListenPort!.Value;

            ResolvedHostVpnAdapter adapter = new(
                Id: "{sandvisor-test-vpn-rejections}",
                Name: "Sandvisor Test VPN",
                Description: "WireGuard Tunnel",
                IsUp: true,
                IsLikelyVpn: true,
                Ipv4InterfaceIndex: 42,
                Ipv6InterfaceIndex: null,
                Ipv4Address: IPAddress.Parse("10.8.0.2"),
                Ipv6Address: null,
                DnsServersV4: [IPAddress.Loopback],
                DnsServersV6: [],
                HasIpv4DefaultRoute: true,
                HasIpv6DefaultRoute: false);

            await using var hostBridge = new HostVpnTunnelBridge(
                transportFactory: token => ConnectLoopbackStreamAsync(muxPort, token),
                adapterResolver: (_, _) => adapter,
                policyBuilder: HostVpnAdapterDiscovery.BuildHostAndNonVpnBlockedPolicy,
                vpnAdapterId: adapter.Id,
                vpnAdapterName: adapter.Name,
                allowLoopbackForTests: true);

            hostBridge.Start();
            await WaitUntilAsync(
                () => hostBridge.IsMuxConnected && guestTunnel.IsMuxConnected,
                TimeSpan.FromSeconds(5),
                ct);

            for (int i = 0; i < 20; i++)
            {
                using var ipv6Client = new TcpClient { NoDelay = true };
                await ipv6Client.ConnectAsync(IPAddress.Loopback, socksPort, ct);
                byte reply = await VpnSocks5Protocol.PerformClientHandshakeAsync(
                    ipv6Client.GetStream(),
                    VpnSocks5Protocol.CmdConnect,
                    IPAddress.Parse("2606:4700:4700::1111"),
                    443,
                    ct);
                Assert.Equal(VpnSocks5Protocol.ReplyNetworkUnreachable, reply);
            }

            // Unsupported auth method rejection ([0x05, 0xFF]) also survives trailing Reset cleanly.
            for (int i = 0; i < 10; i++)
            {
                using var badAuthClient = new TcpClient { NoDelay = true };
                await badAuthClient.ConnectAsync(IPAddress.Loopback, socksPort, ct);
                NetworkStream authStream = badAuthClient.GetStream();
                await authStream.WriteAsync(new byte[] { VpnSocks5Protocol.Version5, 0x01, 0x02 }, ct);
                byte[] authReply = await ReadExactBytesAsync(authStream, 2, ct);
                Assert.Equal(VpnSocks5Protocol.Version5, authReply[0]);
                Assert.Equal(VpnSocks5Protocol.AuthNoAcceptable, authReply[1]);
            }
        }
    }

    public ValueTask DisposeAsync()
    {
        for (int attempt = 0; attempt < 5; attempt++)
        {
            if (!Directory.Exists(_tempRoot))
            {
                break;
            }

            try
            {
                Directory.Delete(_tempRoot, recursive: true);
                break;
            }
            catch (IOException)
            {
                Thread.Sleep(50);
            }
            catch (UnauthorizedAccessException)
            {
                Thread.Sleep(50);
            }
        }

        return ValueTask.CompletedTask;
    }

    private static async Task EchoMuxStreamWithHalfCloseAsync(VpnMuxStream stream, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[32_768];
        while (true)
        {
            int read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                await stream.ShutdownWriteAsync(cancellationToken).ConfigureAwait(false);
                break;
            }

            await stream.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
        }
    }

    private static async Task VerifySmallMuxEchoRoundTripAsync(
        VpnMuxStream stream,
        int sequence,
        CancellationToken cancellationToken)
    {
        byte[] request = Encoding.UTF8.GetBytes(
            string.Create(CultureInfo.InvariantCulture, $"vpn-mux-small-echo-{sequence:D3}"));
        await stream.WriteAsync(request, cancellationToken).ConfigureAwait(false);
        byte[] response = await ReadExactBytesAsync(stream, request.Length, cancellationToken).ConfigureAwait(false);
        Assert.True(response.AsSpan().SequenceEqual(request));
    }

    private static async Task<byte[]> ReadStreamToEndAsync(
        Stream stream,
        int initialCapacity,
        CancellationToken cancellationToken)
    {
        using var output = new MemoryStream(initialCapacity);
        byte[] buffer = new byte[32_768];
        while (true)
        {
            int read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                return output.ToArray();
            }

            output.Write(buffer, 0, read);
        }
    }

    private static async Task<byte[]> ReadExactBytesAsync(
        Stream stream,
        int count,
        CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[count];
        int offset = 0;
        while (offset < count)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset, count - offset), cancellationToken)
                .ConfigureAwait(false);
            Assert.True(read > 0, $"Unexpected EOF after reading {offset} of {count} bytes.");
            offset += read;
        }

        return buffer;
    }

    private static async Task<Stream> ConnectLoopbackStreamAsync(int port, CancellationToken cancellationToken)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)
        {
            NoDelay = true,
        };

        try
        {
            await socket.ConnectAsync(IPAddress.Loopback, port, cancellationToken).ConfigureAwait(false);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static async Task WaitUntilAsync(
        Func<bool> condition,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        long startedAt = Stopwatch.GetTimestamp();
        while (!condition())
        {
            if (Stopwatch.GetElapsedTime(startedAt) >= timeout)
            {
                Assert.Fail(
                    string.Create(CultureInfo.InvariantCulture, $"Condition was not met within {timeout.TotalSeconds:F1}s."));
            }

            await Task.Delay(20, cancellationToken).ConfigureAwait(false);
        }
    }

    private static async Task<GuestControlResponse> SendControlRequestAsync(
        Stream stream,
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        await IpcFraming.SendAsync(
            stream,
            request,
            SandvisorIpcJsonContext.Default.GuestControlRequest,
            cancellationToken).ConfigureAwait(false);

        GuestControlResponse? response = await IpcFraming.ReceiveAsync(
            stream,
            SandvisorIpcJsonContext.Default.GuestControlResponse,
            cancellationToken).ConfigureAwait(false);

        Assert.NotNull(response);
        return response;
    }

    private static byte[] BuildDnsQueryPacket(string domain, ushort transactionId)
    {
        string[] labels = domain.Split('.');
        int qnameLength = 1;
        for (int i = 0; i < labels.Length; i++)
        {
            qnameLength += 1 + Encoding.ASCII.GetByteCount(labels[i]);
        }

        byte[] packet = new byte[12 + qnameLength + 4];
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(0, 2), transactionId);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), 0x0100); // Standard query, RD=1.
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), 1); // QDCOUNT = 1

        int offset = 12;
        for (int i = 0; i < labels.Length; i++)
        {
            int written = Encoding.ASCII.GetBytes(labels[i], packet.AsSpan(offset + 1));
            packet[offset] = (byte)written;
            offset += 1 + written;
        }

        packet[offset++] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(offset, 2), 1); // QTYPE = A
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(offset + 2, 2), 1); // QCLASS = IN
        return packet;
    }

    private static byte[] CreateDeterministicPayload(int length)
    {
        byte[] data = new byte[length];
        for (int i = 0; i < data.Length; i++)
        {
            data[i] = (byte)((i * 37 + 13) & 0xFF);
        }

        return data;
    }

    private static bool TryFindLiveHostNonVpnIpv4AndLanPeer(
        [NotNullWhen(true)] out IPAddress? hostIp,
        [NotNullWhen(true)] out IPAddress? lanPeerIp)
    {
        hostIp = null;
        lanPeerIp = null;

        try
        {
            NetworkInterface[] interfaces = NetworkInterface.GetAllNetworkInterfaces();
            for (int i = 0; i < interfaces.Length; i++)
            {
                NetworkInterface nic = interfaces[i];
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback
                    || nic.OperationalStatus != OperationalStatus.Up)
                {
                    continue;
                }

                IPInterfaceProperties ipProps;
                try
                {
                    ipProps = nic.GetIPProperties();
                }
                catch (NetworkInformationException)
                {
                    continue;
                }

                foreach (UnicastIPAddressInformation unicast in ipProps.UnicastAddresses)
                {
                    IPAddress addr = unicast.Address;
                    if (addr.AddressFamily != AddressFamily.InterNetwork
                        || IPAddress.IsLoopback(addr)
                        || unicast.IPv4Mask is null)
                    {
                        continue;
                    }

                    uint addrVal = ReadIpv4HostOrder(addr);
                    if ((addrVal & 0xFFFF_0000u) == 0xA9FE_0000u)
                    {
                        continue;
                    }

                    uint maskVal = ReadIpv4HostOrder(unicast.IPv4Mask);
                    if (maskVal == 0u || maskVal == 0xFFFF_FFFFu || ~maskVal < 3u)
                    {
                        continue;
                    }

                    uint network = addrVal & maskVal;
                    uint broadcast = network | ~maskVal;
                    uint peerVal = addrVal + 1u < broadcast ? addrVal + 1u : addrVal - 1u;
                    if (peerVal <= network || peerVal >= broadcast || peerVal == addrVal)
                    {
                        continue;
                    }

                    hostIp = addr;
                    lanPeerIp = CreateIpv4Address(peerVal);
                    return true;
                }
            }
        }
        catch (NetworkInformationException)
        {
            return false;
        }

        return false;
    }

    private static IPAddress CreateIpv4Address(uint hostOrder)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, hostOrder);
        return new IPAddress(bytes);
    }

    private static bool IsAddressInAnyLiveHostSubnet(IPAddress candidate)
    {
        uint candidateVal = ReadIpv4HostOrder(candidate);

        try
        {
            NetworkInterface[] interfaces = NetworkInterface.GetAllNetworkInterfaces();
            for (int i = 0; i < interfaces.Length; i++)
            {
                NetworkInterface nic = interfaces[i];
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                IPInterfaceProperties ipProps;
                try
                {
                    ipProps = nic.GetIPProperties();
                }
                catch (NetworkInformationException)
                {
                    continue;
                }

                foreach (UnicastIPAddressInformation unicast in ipProps.UnicastAddresses)
                {
                    IPAddress addr = unicast.Address;
                    if (addr.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(addr))
                    {
                        continue;
                    }

                    uint addrVal = ReadIpv4HostOrder(addr);
                    if (addrVal == candidateVal)
                    {
                        return true;
                    }

                    if (unicast.IPv4Mask is not null)
                    {
                        uint maskVal = ReadIpv4HostOrder(unicast.IPv4Mask);
                        if (maskVal != 0u
                            && maskVal != 0xFFFF_FFFFu
                            && (candidateVal & maskVal) == (addrVal & maskVal))
                        {
                            return true;
                        }
                    }
                }
            }
        }
        catch (NetworkInformationException)
        {
            return false;
        }

        return false;
    }

    private static uint ReadIpv4HostOrder(IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[4];
        bool ok = address.TryWriteBytes(bytes, out int written);
        Assert.True(ok && written == 4);
        return BinaryPrimitives.ReadUInt32BigEndian(bytes);
    }

    private static string? TryFindLocalVerifiedWinFspMsiPath()
    {
        string sibling = Path.Combine(AppContext.BaseDirectory, SandvisorConstants.WinFspInstallerFileName);
        if (File.Exists(sibling) && TemplateProvisioningService.VerifyWinFspSha256(sibling, out _))
        {
            return sibling;
        }

        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int depth = 0; depth < 8 && dir is not null; depth++)
        {
            string vendorCandidate = Path.Combine(
                dir.FullName,
                "artifacts",
                "vendor-cache",
                SandvisorConstants.WinFspInstallerFileName);
            if (File.Exists(vendorCandidate) && TemplateProvisioningService.VerifyWinFspSha256(vendorCandidate, out _))
            {
                return vendorCandidate;
            }

            dir = dir.Parent;
        }

        string programDataCandidate = Path.Combine(
            SandvisorConstants.DefaultDataRoot,
            "cache",
            SandvisorConstants.WinFspInstallerFileName);
        if (File.Exists(programDataCandidate) && TemplateProvisioningService.VerifyWinFspSha256(programDataCandidate, out _))
        {
            return programDataCandidate;
        }

        return null;
    }
}
