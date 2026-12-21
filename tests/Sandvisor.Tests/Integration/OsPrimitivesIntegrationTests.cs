using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class OsPrimitivesIntegrationTests
{
    private sealed class LoopbackEchoServer : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _acceptLoop;

        public LoopbackEchoServer()
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _acceptLoop = Task.Run(() => AcceptLoopAsync(_cts.Token));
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
                // Best-effort wait on loopback server teardown.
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

                _ = Task.Run(() => EchoClientAsync(client, cancellationToken), CancellationToken.None);
            }
        }

        private static async Task EchoClientAsync(TcpClient client, CancellationToken cancellationToken)
        {
            using (client)
            {
                try
                {
                    client.NoDelay = true;
                    NetworkStream stream = client.GetStream();
                    byte[] buffer = new byte[16384];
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
                catch (OperationCanceledException)
                {
                    // Expected during shutdown.
                }
                catch (IOException)
                {
                    // Client disconnected.
                }
                catch (SocketException)
                {
                    // Client reset connection.
                }
            }
        }
    }

    [Fact]
    public async Task ProcessTreeJobTrackerWaitsForGrandchildAfterParentExitsEarly()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        string pingPath = Path.Combine(Environment.SystemDirectory, "ping.exe");

        await using var tracker = new ProcessTreeJobTracker(killOnClose: true);

        // Parent cmd.exe launches a grandchild ping.exe (~3s duration) in the background and exits immediately.
        int parentPid = tracker.LaunchAndTrackProcess(
            cmdPath,
            $"/c start /b \"\" \"{pingPath}\" -n 4 127.0.0.1 >nul",
            createNoWindow: true);

        Task waitAllExitedTask = tracker.WaitForAllProcessesExitedAsync(TimeSpan.FromMilliseconds(150), ct);

        await WaitForSingleProcessExitAsync(parentPid, TimeSpan.FromSeconds(5), ct);

        // Once the parent cmd.exe has exited, the Job Object must still keep tracking the surviving grandchild.
        Assert.False(waitAllExitedTask.IsCompleted);
        Assert.True(
            tracker.GetActiveProcessCount() >= 1,
            "Expected grandchild process to remain active inside the Windows Job Object after parent exited.");
        Assert.True(
            tracker.GetTotalProcessCount() >= 2,
            "Expected Job Object accounting to record both parent and grandchild processes.");

        await waitAllExitedTask.WaitAsync(TimeSpan.FromSeconds(15), ct);
        Assert.Equal(0, tracker.GetActiveProcessCount());
    }

    [Fact]
    public async Task NamedPipeSecurityAndIpcFramingAuthenticateCallerAndRejectSidMismatch()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string pipeName = $"Sandvisor.TestPipe.{Guid.NewGuid():N}";
        string currentUserSidString = PipeSecurityHelper.GetCurrentUserSid();
        var currentUserSid = new SecurityIdentifier(currentUserSidString);
        var unauthorizedSid = new SecurityIdentifier(WellKnownSidType.AnonymousSid, null);

        await using NamedPipeServerStream serverPipe = PipeSecurityHelper.CreateAuthenticatedServerPipe(
            pipeName,
            allowedUserSid: currentUserSid);
        await using var clientPipe = new NamedPipeClientStream(
            ".",
            pipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous);

        Task waitConnectionTask = serverPipe.WaitForConnectionAsync(ct);
        await clientPipe.ConnectAsync(5000, ct);
        await waitConnectionTask;

        CallerIdentityInfo caller = PipeSecurityHelper.VerifyClientCaller(serverPipe, expectedUserSid: currentUserSid);
        Assert.Equal(Environment.ProcessId, caller.ProcessId);
        Assert.Equal(currentUserSidString, caller.Sid, StringComparer.OrdinalIgnoreCase);

        // Reject when expectedUserSid does not match the authentic peer token SID.
        Assert.Throws<UnauthorizedAccessException>(
            () => PipeSecurityHelper.VerifyClientCaller(serverPipe, expectedUserSid: unauthorizedSid));

        // Round-trip source-generated length-prefixed JSON IPC request and response.
        var outgoingLaunch = new LaunchSandboxRequest(
            TargetPath: @"C:\Tools\portable.exe",
            Arguments: "--safe",
            LifecycleMode: LifecycleMode.Ephemeral,
            NetworkOverride: NetworkIsolationMode.AirGapped);
        var outgoingRequest = new IpcRequest(
            RequestId: "req-42",
            Command: "launch",
            Launch: outgoingLaunch);

        await IpcFraming.SendAsync(clientPipe, outgoingRequest, SandvisorIpcJsonContext.Default.IpcRequest, ct);

        IpcRequest? receivedRequest = await IpcFraming.ReceiveAsync(
            serverPipe,
            SandvisorIpcJsonContext.Default.IpcRequest,
            ct);

        Assert.NotNull(receivedRequest);
        Assert.Equal(outgoingRequest.RequestId, receivedRequest.RequestId);
        Assert.Equal(outgoingRequest.Command, receivedRequest.Command);
        Assert.NotNull(receivedRequest.Launch);
        Assert.Equal(outgoingLaunch.TargetPath, receivedRequest.Launch.TargetPath);
        Assert.Equal(NetworkIsolationMode.AirGapped, receivedRequest.Launch.NetworkOverride);

        var outgoingResponse = new IpcResponse(
            RequestId: receivedRequest.RequestId,
            Success: true,
            CompactedSavedBytes: 4096);

        await IpcFraming.SendAsync(serverPipe, outgoingResponse, SandvisorIpcJsonContext.Default.IpcResponse, ct);

        IpcResponse? receivedResponse = await IpcFraming.ReceiveAsync(
            clientPipe,
            SandvisorIpcJsonContext.Default.IpcResponse,
            ct);

        Assert.NotNull(receivedResponse);
        Assert.Equal("req-42", receivedResponse.RequestId);
        Assert.True(receivedResponse.Success);
        Assert.Equal(4096L, receivedResponse.CompactedSavedBytes);
    }

    [Fact]
    public async Task LoopbackHvSocketTunnelRelaysAuthorizedPeerAndRejectsUnauthorizedPid()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await using var echoServer = new LoopbackEchoServer();

        int authorizedUpstreamCalls = 0;
        await using var authorizedTunnel = new LoopbackHvSocketTunnel(
            async token =>
            {
                Interlocked.Increment(ref authorizedUpstreamCalls);
                return await ConnectToEchoStreamAsync(echoServer.Port, token).ConfigureAwait(false);
            },
            allowedProcessIds: [Environment.ProcessId],
            authorizedUserSid: LoopbackHvSocketTunnel.GetCurrentUserSid());

        int authorizedPort = authorizedTunnel.Start();
        Assert.True(authorizedPort > 0);
        Assert.True(authorizedTunnel.IsRunning);

        // Send a 128 KiB payload exceeding the 64 KiB relay buffer to exercise streaming relay.
        byte[] payload = CreatePayload(131_072);
        byte[] echoed = await EchoThroughTunnelAsync(authorizedPort, payload, ct);

        Assert.Equal(payload, echoed);
        Assert.Equal(1, Volatile.Read(ref authorizedUpstreamCalls));
        Assert.Equal(0, authorizedTunnel.RejectedConnectionCount);

        // Configure a tunnel that only allows PID 4 (Windows System process) and no fallback user SID.
        int restrictedUpstreamCalls = 0;
        await using var restrictedTunnel = new LoopbackHvSocketTunnel(
            async token =>
            {
                Interlocked.Increment(ref restrictedUpstreamCalls);
                return await ConnectToEchoStreamAsync(echoServer.Port, token).ConfigureAwait(false);
            },
            allowedProcessIds: [4],
            authorizedUserSid: null);

        int restrictedPort = restrictedTunnel.Start();

        bool wasRejected = await VerifyConnectionRejectedAsync(restrictedPort, ct);
        Assert.True(wasRejected, "Expected loopback tunnel to close unauthorized PID connection immediately.");
        Assert.Equal(0, Volatile.Read(ref restrictedUpstreamCalls));
        Assert.True(restrictedTunnel.RejectedConnectionCount >= 1);

        // Granting the current PID dynamically enables relay; revoking it rejects subsequent connections.
        restrictedTunnel.AllowProcessId(Environment.ProcessId);
        byte[] smallPayload = "authorized-after-allow"u8.ToArray();
        byte[] smallEcho = await EchoThroughTunnelAsync(restrictedPort, smallPayload, ct);
        Assert.Equal(smallPayload, smallEcho);
        Assert.Equal(1, Volatile.Read(ref restrictedUpstreamCalls));

        Assert.True(restrictedTunnel.RevokeProcessId(Environment.ProcessId));
        bool rejectedAfterRevoke = await VerifyConnectionRejectedAsync(restrictedPort, ct);
        Assert.True(rejectedAfterRevoke);
        Assert.Equal(1, Volatile.Read(ref restrictedUpstreamCalls));
    }

    [Fact]
    public void DpapiProtectorRoundTripsUserAndMachineScopesAndRejectsTampering()
    {
        const string Secret = "Sandvisor!Guest#Pass_2026_中文测试";

        string userCipher1 = DpapiProtector.ProtectString(Secret, localMachineScope: false);
        string userCipher2 = DpapiProtector.ProtectString(Secret, localMachineScope: false);
        string machineCipher = DpapiProtector.ProtectString(Secret, localMachineScope: true);

        Assert.NotEqual(Secret, userCipher1);
        Assert.NotEqual(userCipher1, userCipher2);
        Assert.Equal(Secret, DpapiProtector.UnprotectString(userCipher1));
        Assert.Equal(Secret, DpapiProtector.UnprotectString(userCipher2));
        Assert.Equal(Secret, DpapiProtector.UnprotectString(machineCipher));

        // Flipping a bit inside the DPAPI blob must fail native CryptUnprotectData integrity verification.
        byte[] rawCiphertext = Convert.FromBase64String(userCipher1);
        rawCiphertext[^1] ^= 0xFF;
        string tamperedBase64 = Convert.ToBase64String(rawCiphertext);

        Assert.Throws<Win32Exception>(() => DpapiProtector.UnprotectString(tamperedBase64));
    }

    private static async Task WaitForSingleProcessExitAsync(
        int processId,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        try
        {
            using Process process = Process.GetProcessById(processId);
            await process.WaitForExitAsync(cancellationToken).WaitAsync(timeout, cancellationToken);
        }
        catch (ArgumentException)
        {
            // Parent process already exited before GetProcessById ran.
        }
        catch (InvalidOperationException)
        {
            // Parent process exited concurrently.
        }
    }

    private static async Task<Stream> ConnectToEchoStreamAsync(int echoPort, CancellationToken cancellationToken)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)
        {
            NoDelay = true,
        };
        try
        {
            await socket.ConnectAsync(IPAddress.Loopback, echoPort, cancellationToken).ConfigureAwait(false);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static async Task<byte[]> EchoThroughTunnelAsync(
        int tunnelPort,
        byte[] payload,
        CancellationToken cancellationToken)
    {
        using var client = new TcpClient { NoDelay = true };
        await client.ConnectAsync(IPAddress.Loopback, tunnelPort, cancellationToken).ConfigureAwait(false);
        NetworkStream stream = client.GetStream();

        Task writeTask = Task.Run(
            async () =>
            {
                await stream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
                client.Client.Shutdown(SocketShutdown.Send);
            },
            cancellationToken);

        using var received = new MemoryStream(payload.Length);
        byte[] buffer = new byte[16384];
        while (true)
        {
            int bytesRead = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (bytesRead == 0)
            {
                break;
            }

            await received.WriteAsync(buffer.AsMemory(0, bytesRead), cancellationToken).ConfigureAwait(false);
        }

        await writeTask.ConfigureAwait(false);
        return received.ToArray();
    }

    [Fact]
    public async Task ForegroundWindowHelperResolvesNamedPipeServerPidAndValidatesBoundaries()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string currentUserSid = PipeSecurityHelper.GetCurrentUserSid();
        string pipeName = $"SandvisorForegroundPipe_{Guid.NewGuid():N}";

        await using NamedPipeServerStream server = PipeSecurityHelper.CreateAuthenticatedServerPipe(
            pipeName,
            new SecurityIdentifier(currentUserSid),
            maxNumberOfServerInstances: 1);
        Task waitTask = server.WaitForConnectionAsync(ct);

        await using var client = new NamedPipeClientStream(
            ".",
            pipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification);
        await client.ConnectAsync(5000, ct);
        await waitTask;

        Assert.True(ForegroundWindowHelper.TryGetNamedPipeServerProcessId(client.SafePipeHandle, out int serverPid));
        Assert.Equal(Environment.ProcessId, serverPid);

        // Handoff against a live pipe handle must never throw (win32k may return true or false depending on session foreground state).
        _ = ForegroundWindowHelper.TryAllowSetForegroundWindowForPipeServer(client.SafePipeHandle);

        SafePipeHandle closedPipeHandle = client.SafePipeHandle;
        await client.DisposeAsync();
        Assert.False(ForegroundWindowHelper.TryGetNamedPipeServerProcessId(closedPipeHandle, out int closedPid));
        Assert.Equal(0, closedPid);
        Assert.False(ForegroundWindowHelper.TryAllowSetForegroundWindowForPipeServer(closedPipeHandle));

        Assert.False(ForegroundWindowHelper.TryGetNamedPipeServerProcessId(null, out int nullPid));
        Assert.Equal(0, nullPid);
        Assert.False(ForegroundWindowHelper.TryAllowSetForegroundWindow(0, out int zeroPidError));
        Assert.Equal(87, zeroPidError);
        Assert.False(ForegroundWindowHelper.TryAllowSetForegroundWindow(-1));
        Assert.False(ForegroundWindowHelper.TryBringWindowToForeground(nint.Zero));
    }

    private static async Task<bool> VerifyConnectionRejectedAsync(int tunnelPort, CancellationToken cancellationToken)
    {
        using var client = new TcpClient { NoDelay = true };
        await client.ConnectAsync(IPAddress.Loopback, tunnelPort, cancellationToken).ConfigureAwait(false);
        NetworkStream stream = client.GetStream();

        byte[] probe = new byte[16];
        try
        {
            int read = await stream.ReadAsync(probe, cancellationToken)
                .AsTask()
                .WaitAsync(TimeSpan.FromSeconds(5), cancellationToken)
                .ConfigureAwait(false);
            return read == 0;
        }
        catch (IOException)
        {
            return true;
        }
        catch (SocketException)
        {
            return true;
        }
    }

    private sealed class RecordingDiagnosticSink : IDiagnosticSink
    {
        public ConcurrentQueue<string> WarningsAndErrors { get; } = new();

        public bool IsEnabled(DiagnosticLogSeverity severity) => severity >= DiagnosticLogSeverity.Warning;

        public void Write(
            DiagnosticLogSeverity severity,
            string category,
            string message,
            Exception? exception = null)
        {
            if (severity >= DiagnosticLogSeverity.Warning)
            {
                WarningsAndErrors.Enqueue($"{severity}|{category}|{message}|{exception?.GetType().Name}:{exception?.Message}");
            }
        }
    }

    [Fact]
    public async Task HcnNetworkManagerConcurrentAddressChangeCallbacksAndDisposeNeverThrowObjectDisposed()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        var failures = new ConcurrentQueue<Exception>();
        var diagnosticSink = new RecordingDiagnosticSink();

        for (int round = 0; round < 12; round++)
        {
            var manager = new HcnNetworkManager(wfpSubLayerKey: Guid.NewGuid(), diagnosticSink: diagnosticSink);
            manager.TrackManagedEndpointForTesting(Guid.NewGuid(), new NetworkProfileConfig(NetworkIsolationMode.InternetOnly));

            using var startBarrier = new ManualResetEventSlim(initialState: false);
            Task[] workers = new Task[16];
            for (int w = 0; w < workers.Length; w++)
            {
                int workerIndex = w;
                workers[w] = Task.Run(
                    () =>
                    {
                        startBarrier.Wait(ct);
                        try
                        {
                            for (int i = 0; i < 64; i++)
                            {
                                if (workerIndex == 0 && i == 32)
                                {
                                    manager.Dispose();
                                }
                                else
                                {
                                    manager.TriggerHostNetworkAddressChangedForTesting();
                                }
                            }
                        }
                        catch (Exception ex)
                        {
                            failures.Enqueue(ex);
                        }
                    },
                    ct);
            }

            startBarrier.Set();
            await Task.WhenAll(workers).WaitAsync(TimeSpan.FromSeconds(10), ct);
            manager.Dispose();
        }

        Assert.Empty(failures);
        Assert.Empty(diagnosticSink.WarningsAndErrors);
    }

    [Fact]
    public async Task SystemPowerMonitorRegistersLiveWin32HooksAndCoalescesModernStandbyTransitions()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // Verify exact 76-byte Win32 SYSTEM_POWER_CAPABILITIES layout (winnt.h).
        Assert.Equal(76, Marshal.SizeOf<SystemPowerMonitor.SystemPowerCapabilities>());
        Assert.Equal(
            20,
            Marshal.OffsetOf<SystemPowerMonitor.SystemPowerCapabilities>(
                nameof(SystemPowerMonitor.SystemPowerCapabilities.AoAc)).ToInt32());

        // Exercise live PowrProf.dll registration and synchronous unregistration cleanly.
        using (var liveMonitor = new SystemPowerMonitor())
        {
            liveMonitor.Start();
            _ = liveMonitor.IsModernStandbyPlatform;
            _ = liveMonitor.IsSystemSuspended;
        }

        // Non-AoAc (traditional S3/S4): console display off must NOT mark system suspended.
        using (SystemPowerMonitor legacyMonitor = SystemPowerMonitor.CreateManualForTesting(
            isModernStandbyPlatform: false))
        {
            Assert.False(legacyMonitor.IsSystemSuspended);
            legacyMonitor.SimulateConsoleDisplayStateForTesting(0u);
            Assert.False(legacyMonitor.IsSystemSuspended);

            var legacyEvents = new ConcurrentQueue<bool>();
            var resumedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            legacyMonitor.PowerStateChanged += suspended =>
            {
                legacyEvents.Enqueue(suspended);
                if (!suspended)
                {
                    resumedTcs.TrySetResult();
                }
            };

            legacyMonitor.SimulateApmSuspendForTesting();
            Assert.True(legacyMonitor.IsSystemSuspended);
            legacyMonitor.SimulateApmResumeForTesting();
            Assert.False(legacyMonitor.IsSystemSuspended);

            await resumedTcs.Task.WaitAsync(TimeSpan.FromSeconds(3), ct);
            Assert.False(legacyMonitor.IsSystemSuspended);
            Assert.False(legacyEvents.Last());
        }

        // Modern Standby (AoAc): service starting while console display is already off must report
        // IsSystemSuspended == true immediately without emitting a spurious transition event.
        using (SystemPowerMonitor aoacMonitor = SystemPowerMonitor.CreateManualForTesting(
            isModernStandbyPlatform: true,
            initialConsoleDisplayOff: true))
        {
            Assert.True(aoacMonitor.IsSystemSuspended);

            var received = new ConcurrentQueue<bool>();
            var sawAwakeTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            aoacMonitor.PowerStateChanged += suspended =>
            {
                received.Enqueue(suspended);
                if (!suspended)
                {
                    sawAwakeTcs.TrySetResult();
                }
            };

            // Maintenance APM resume while display remains off keeps Modern Standby active.
            aoacMonitor.SimulateApmResumeForTesting();
            Assert.True(aoacMonitor.IsSystemSuspended);

            // Physical display Off -> On clears suspend and notifies subscribers.
            aoacMonitor.SimulateConsoleDisplayStateForTesting(1u);
            await sawAwakeTcs.Task.WaitAsync(TimeSpan.FromSeconds(3), ct);
            Assert.False(aoacMonitor.IsSystemSuspended);

            // On -> Dim (2) must NOT clear _apmSuspended (guards S4 hibernate race).
            aoacMonitor.SimulateApmSuspendForTesting();
            aoacMonitor.SimulateConsoleDisplayStateForTesting(2u);
            Assert.True(aoacMonitor.IsSystemSuspended);

            // Rapid flap storm must coalesce cleanly and converge to final awake state in order.
            int flapCallbackCount = 0;
            bool lastFlapValue = true;
            aoacMonitor.PowerStateChanged += suspended =>
            {
                Volatile.Write(ref lastFlapValue, suspended);
                Interlocked.Increment(ref flapCallbackCount);
            };

            for (int i = 0; i < 20; i++)
            {
                aoacMonitor.SimulateConsoleDisplayStateForTesting(0u);
                aoacMonitor.SimulateConsoleDisplayStateForTesting(1u);
            }

            long deadline = Stopwatch.GetTimestamp() + (long)(3.0 * Stopwatch.Frequency);
            while (Stopwatch.GetTimestamp() < deadline)
            {
                if (!aoacMonitor.HasPendingDispatchForTesting
                    && Volatile.Read(ref flapCallbackCount) > 0
                    && !Volatile.Read(ref lastFlapValue))
                {
                    break;
                }

                await Task.Delay(15, ct);
            }

            Assert.False(aoacMonitor.HasPendingDispatchForTesting);
            Assert.False(aoacMonitor.IsSystemSuspended);
            Assert.True(Volatile.Read(ref flapCallbackCount) > 0);
            Assert.False(Volatile.Read(ref lastFlapValue));
        }
    }

    private static byte[] CreatePayload(int length)
    {
        byte[] buffer = new byte[length];
        for (int i = 0; i < buffer.Length; i++)
        {
            buffer[i] = (byte)((i * 73 + 11) & 0xFF);
        }

        return buffer;
    }
}
