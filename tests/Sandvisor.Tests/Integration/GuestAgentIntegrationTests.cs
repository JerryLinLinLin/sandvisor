using System.Diagnostics.CodeAnalysis;
using System.IO.Pipes;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using Sandvisor.App.Rail;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.GuestAgent;
using Sandvisor.GuestAgent.Hooks;
using Sandvisor.GuestAgent.Services;
using Sandvisor.GuestAgent.WinFsp;
using Sandvisor.Matcher.OpenRules;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Sandvisor.Tests.Helpers;
using Xunit;

namespace Sandvisor.Tests.Integration;

[SuppressMessage(
    "Naming",
    "CA1707:Identifiers should not contain underscores",
    Justification = "xUnit integration test naming convention.")]
public sealed partial class GuestAgentIntegrationTests : IAsyncDisposable
{
    // NTSTATUS and Win32 attribute constants matching WinFspNative.
    private const int StatusSuccess = 0x00000000;
    private const int StatusEndOfFile = unchecked((int)0xC0000011);
    private const int StatusObjectNameNotFound = unchecked((int)0xC0000034);
    private const int StatusMediaWriteProtected = unchecked((int)0xC00000A2);

    private const uint FileAttributeReadOnly = 0x00000001u;
    private const uint FileAttributeDirectory = 0x00000010u;
    private const uint FileAttributeNormal = 0x00000080u;
    private const uint FileDirectoryFile = 0x00000001u;
    private const uint FileWriteData = 0x00000002u;

    private readonly string _tempRoot;

    public GuestAgentIntegrationTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorGuestAgentTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    [Fact]
    public async Task GuestControlServerHandlesPingMultiChunkReceiveFileAndProcessTreeExitOverLoopbackTcp()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        await using var mountManager = new Plan9MountManager(startWinFspDispatcher: false);
        await using GuestControlServer server = GuestControlServer.CreateForTcpLoopback(
            listenPort: 0,
            mountManager: mountManager,
            ownsMountManager: false,
            launchProcessesWithoutWindow: true);

        server.Start();
        Assert.True(server.IsRunning);
        Assert.NotNull(server.LocalListenPort);
        Assert.True(server.LocalListenPort.Value > 0);

        using var client = new TcpClient { NoDelay = true };
        await client.ConnectAsync(IPAddress.Loopback, server.LocalListenPort.Value, ct);
        NetworkStream stream = client.GetStream();

        // 1. Ping reports dynamic AgentVersion and executable SHA-256 identity.
        GuestControlResponse pingResponse = await SendControlRequestAsync(
            stream,
            new GuestControlRequest("ping-1", GuestControlCommands.Ping),
            ct);

        Assert.True(pingResponse.Success);
        Assert.Equal("ping-1", pingResponse.RequestId);
        Assert.Equal(GuestControlServer.AgentVersion, pingResponse.GuestAgentVersion);
        Assert.NotNull(pingResponse.AgentSha256);
        Assert.Equal(GuestControlServer.AgentSha256, pingResponse.AgentSha256);
        Assert.NotNull(pingResponse.GuestInstalledLanguages);
        Assert.NotEmpty(pingResponse.GuestInstalledLanguages);
        Assert.NotNull(pingResponse.GuestDefaultKeyboardLayout);
        Assert.Equal(8, pingResponse.GuestDefaultKeyboardLayout.Length);
        Assert.All(pingResponse.GuestDefaultKeyboardLayout, c => Assert.True(char.IsAsciiHexDigit(c)));
        if (!string.IsNullOrWhiteSpace(Environment.ProcessPath) && File.Exists(Environment.ProcessPath))
        {
            Assert.Equal(64, pingResponse.AgentSha256.Length);
            Assert.All(pingResponse.AgentSha256, c => Assert.True(char.IsAsciiHexDigit(c)));
        }

        // 2. Multi-chunk ReceiveFile writes at explicit offsets and produces exact bytes on disk.
        byte[] fullPayload = CreateDeterministicPayload(98_304);
        int chunk1Len = 30_000;
        int chunk2Len = 35_000;
        int chunk3Len = fullPayload.Length - chunk1Len - chunk2Len;

        string destinationPath = Path.Combine(_tempRoot, "incoming", "nested", "payload.bin");

        GuestControlResponse chunk1Resp = await SendControlRequestAsync(
            stream,
            new GuestControlRequest(
                "recv-1",
                GuestControlCommands.ReceiveFile,
                DestinationPath: destinationPath,
                ContentBase64: Convert.ToBase64String(fullPayload, 0, chunk1Len),
                IsFinalChunk: false,
                FileOffset: 0),
            ct);
        Assert.True(chunk1Resp.Success);

        GuestControlResponse chunk2Resp = await SendControlRequestAsync(
            stream,
            new GuestControlRequest(
                "recv-2",
                GuestControlCommands.ReceiveFile,
                DestinationPath: destinationPath,
                ContentBase64: Convert.ToBase64String(fullPayload, chunk1Len, chunk2Len),
                IsFinalChunk: false,
                FileOffset: chunk1Len),
            ct);
        Assert.True(chunk2Resp.Success);

        GuestControlResponse chunk3Resp = await SendControlRequestAsync(
            stream,
            new GuestControlRequest(
                "recv-3",
                GuestControlCommands.ReceiveFile,
                DestinationPath: destinationPath,
                ContentBase64: Convert.ToBase64String(fullPayload, chunk1Len + chunk2Len, chunk3Len),
                IsFinalChunk: true,
                FileOffset: chunk1Len + chunk2Len),
            ct);

        Assert.True(chunk3Resp.Success);
        Assert.Equal(Path.GetFullPath(destinationPath), chunk3Resp.ResolvedGuestPath, StringComparer.OrdinalIgnoreCase);
        Assert.True(File.Exists(destinationPath));
        byte[] writtenBytes = await File.ReadAllBytesAsync(destinationPath, ct);
        Assert.Equal(fullPayload, writtenBytes);

        // 3. Overlapping LaunchProcess requests reuse one IOCP job monitor and detect full tree exit.
        string cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        GuestControlResponse launchResponse = await SendControlRequestAsync(
            stream,
            new GuestControlRequest(
                "launch-1",
                GuestControlCommands.LaunchProcess,
                ExecutablePath: cmdPath,
                Arguments: "/c ping -n 2 127.0.0.1 >nul",
                GracePeriodSeconds: 1),
            ct);

        Assert.True(launchResponse.Success);
        Assert.NotNull(launchResponse.LaunchedProcessId);
        Assert.True(launchResponse.LaunchedProcessId.Value > 0);
        Assert.False(launchResponse.ProcessTreeExited);

        GuestControlResponse secondLaunchResponse = await SendControlRequestAsync(
            stream,
            new GuestControlRequest(
                "launch-2",
                GuestControlCommands.LaunchProcess,
                ExecutablePath: cmdPath,
                Arguments: "/c ping -n 2 127.0.0.1 >nul",
                GracePeriodSeconds: 1),
            ct);

        Assert.True(secondLaunchResponse.Success);
        Assert.NotNull(secondLaunchResponse.LaunchedProcessId);
        Assert.True(secondLaunchResponse.LaunchedProcessId.Value > 0);
        Assert.False(secondLaunchResponse.ProcessTreeExited);

        // Poll GetActiveProcesses until the process tree exits and the grace period elapses.
        DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(15);
        GuestControlResponse? finalStatus = null;
        int pollIndex = 0;

        while (DateTimeOffset.UtcNow < deadline)
        {
            pollIndex++;
            GuestControlResponse statusResponse = await SendControlRequestAsync(
                stream,
                new GuestControlRequest($"poll-{pollIndex}", GuestControlCommands.GetActiveProcesses),
                ct);

            Assert.True(statusResponse.Success);
            if (statusResponse.ProcessTreeExited == true)
            {
                finalStatus = statusResponse;
                break;
            }

            await Task.Delay(TimeSpan.FromMilliseconds(150), ct);
        }

        Assert.NotNull(finalStatus);
        Assert.True(finalStatus.ProcessTreeExited);
        Assert.Equal(0, finalStatus.ActiveProcessCount);
    }

    [Fact]
    public async Task GuestRdpBridgeRelaysBidirectionalTcpTrafficAndDisposesCleanly()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await using var echoServer = new LoopbackTcpEchoServer();

        GuestRdpBridge bridge = GuestRdpBridge.CreateForTcpLoopback(
            listenPort: 0,
            targetPort: echoServer.Port);

        int bridgePort;
        await using (bridge)
        {
            bridge.Start();
            Assert.True(bridge.IsRunning);
            Assert.NotNull(bridge.LocalListenPort);
            bridgePort = bridge.LocalListenPort.Value;
            Assert.True(bridgePort > 0);

            // Send 192 KiB (exceeding 64 KiB relay buffer) across two separate request-response exchanges.
            byte[] firstPayload = CreateDeterministicPayload(131_072);
            byte[] secondPayload = CreateDeterministicPayload(65_536);

            using var client = new TcpClient { NoDelay = true };
            await client.ConnectAsync(IPAddress.Loopback, bridgePort, ct);
            NetworkStream stream = client.GetStream();

            byte[] firstEcho = await ExchangeFullDuplexAsync(stream, firstPayload, ct);
            Assert.Equal(firstPayload, firstEcho);

            byte[] secondEcho = await ExchangeFullDuplexAsync(stream, secondPayload, ct);
            Assert.Equal(secondPayload, secondEcho);

            // Half-close client send side and verify clean EOF propagation back from echo server.
            client.Client.Shutdown(SocketShutdown.Send);
            byte[] eofProbe = new byte[16];
            int eofRead = await stream.ReadAsync(eofProbe, ct)
                .AsTask()
                .WaitAsync(TimeSpan.FromSeconds(5), ct);
            Assert.Equal(0, eofRead);
        }

        Assert.False(bridge.IsRunning);
        Assert.Equal(0, bridge.ActiveConnectionCount);

        // Confirm listener stopped after DisposeAsync.
        using var afterDisposeClient = new TcpClient();
        await Assert.ThrowsAnyAsync<SocketException>(
            () => afterDisposeClient.ConnectAsync(IPAddress.Loopback, bridgePort, ct).AsTask());
    }

    [Fact]
    public async Task Plan9WinFspHostPerformsDirectReadWriteLifecycleAndEnforcesReadOnlyProtection()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // Part 1: Read-write Plan9WinFspHost over real TCP-backed Plan9LocalServer.
        string rwRoot = Path.Combine(_tempRoot, "plan9-rw");
        Directory.CreateDirectory(rwRoot);

        await using (LoopbackPlan9HostSession rwSession = await LoopbackPlan9HostSession.StartAsync(
            rwRoot,
            shareAccessName: "workspace-rw",
            mountPoint: @"Z:\WorkspaceRw",
            readOnly: false,
            ct))
        {
            Plan9WinFspHost host = rwSession.Host;

            // Verify WinFsp V1 metadata caching parameters are enabled (Version == sizeof(FspFsctlVolumeParams) == 504).
            WinFspNative.FspFsctlVolumeParams volumeParams = host.BuildVolumeParams();
            Assert.Equal((ushort)System.Runtime.InteropServices.Marshal.SizeOf<WinFspNative.FspFsctlVolumeParams>(), volumeParams.Version);
            Assert.Equal((ushort)504, volumeParams.Version);
            Assert.Equal(0x07u, volumeParams.V1Flags & 0x07u);
            Assert.True(volumeParams.VolumeInfoTimeout > 0);
            Assert.True(volumeParams.DirInfoTimeout > 0);
            Assert.True(volumeParams.SecurityTimeout > 0);

            Plan9VolumeInfo volumeInfo = await host.GetVolumeInfoAsync(ct);
            Assert.True(volumeInfo.TotalSize > 0);
            Assert.Equal("workspace-rw", volumeInfo.VolumeLabel);

            // Create directory.
            Plan9OpenResult dirCreate = await host.CreateHandleAsync(
                @"\project",
                FileDirectoryFile,
                FileAttributeDirectory,
                ct);
            Assert.Equal(StatusSuccess, dirCreate.Status);
            Assert.NotNull(dirCreate.Handle);
            Assert.True(dirCreate.Handle.IsDirectory);
            Assert.True(Directory.Exists(Path.Combine(rwRoot, "project")));
            await host.CloseHandleAsync(dirCreate.Handle);

            // Create file, write payload, flush, and read back.
            Plan9OpenResult fileCreate = await host.CreateHandleAsync(
                @"\project\notes.bin",
                createOptions: 0,
                FileAttributeNormal,
                ct);
            Assert.Equal(StatusSuccess, fileCreate.Status);
            Assert.NotNull(fileCreate.Handle);
            Assert.False(fileCreate.Handle.IsDirectory);

            byte[] payload = CreateDeterministicPayload(70_000);
            Plan9WriteResult writeResult = await host.WriteHandleAsync(
                fileCreate.Handle,
                payload,
                offset: 0,
                writeToEndOfFile: false,
                constrainedIo: false,
                ct);
            Assert.Equal(StatusSuccess, writeResult.Status);
            Assert.Equal((uint)payload.Length, writeResult.BytesWritten);
            Assert.Equal((ulong)payload.Length, writeResult.FileInfo.FileSize);

            Plan9FileInfoResult flushResult = await host.FlushHandleAsync(fileCreate.Handle, ct);
            Assert.Equal(StatusSuccess, flushResult.Status);

            byte[] readBuffer = new byte[payload.Length];
            Plan9ReadResult readResult = await host.ReadHandleAsync(
                fileCreate.Handle,
                readBuffer,
                offset: 0,
                ct);
            Assert.Equal(StatusSuccess, readResult.Status);
            Assert.Equal((uint)payload.Length, readResult.BytesRead);
            Assert.Equal(payload, readBuffer);

            byte[] eofBuffer = new byte[64];
            Plan9ReadResult eofResult = await host.ReadHandleAsync(
                fileCreate.Handle,
                eofBuffer,
                offset: (ulong)payload.Length,
                ct);
            Assert.Equal(StatusEndOfFile, eofResult.Status);
            Assert.Equal(0u, eofResult.BytesRead);

            await host.CloseHandleAsync(fileCreate.Handle);

            // List directory contents.
            Plan9OpenResult dirOpen = await host.OpenHandleAsync(
                @"\project",
                FileDirectoryFile,
                grantedAccess: 0,
                ct);
            Assert.Equal(StatusSuccess, dirOpen.Status);
            Assert.NotNull(dirOpen.Handle);

            Plan9ReadDirectoryResult dirEntries = await host.ReadDirectoryEntriesAsync(
                dirOpen.Handle,
                marker: null,
                ct);
            Assert.Equal(StatusSuccess, dirEntries.Status);
            Plan9DirectoryEntryInfo notesEntry = Assert.Single(
                dirEntries.Entries,
                entry => string.Equals(entry.Name, "notes.bin", StringComparison.Ordinal));
            Assert.Equal((ulong)payload.Length, notesEntry.FileInfo.FileSize);

            // Direct single-entry lookup via GetDirInfoByName avoids enumerating the directory.
            Plan9DirInfoByNameResult foundByName = await host.GetDirInfoByNameAsync(
                dirOpen.Handle,
                "notes.bin",
                ct);
            Assert.Equal(StatusSuccess, foundByName.Status);
            Assert.Equal("notes.bin", foundByName.Name);
            Assert.Equal((ulong)payload.Length, foundByName.FileInfo.FileSize);

            Plan9DirInfoByNameResult missingByName = await host.GetDirInfoByNameAsync(
                dirOpen.Handle,
                "does-not-exist.dll",
                ct);
            Assert.Equal(StatusObjectNameNotFound, missingByName.Status);

            await host.CloseHandleAsync(dirOpen.Handle);

            // Rename file.
            int renameStatus = await host.RenamePathAsync(
                handle: null,
                oldWindowsPath: @"\project\notes.bin",
                newWindowsPath: @"\project\renamed.bin",
                replaceIfExists: false,
                ct);
            Assert.Equal(StatusSuccess, renameStatus);
            Assert.False(File.Exists(Path.Combine(rwRoot, "project", "notes.bin")));
            Assert.True(File.Exists(Path.Combine(rwRoot, "project", "renamed.bin")));
            Assert.Equal(
                payload,
                await File.ReadAllBytesAsync(Path.Combine(rwRoot, "project", "renamed.bin"), ct));

            // Unlink file and then empty directory.
            int unlinkFileStatus = await host.DeletePathAsync(
                ["project", "renamed.bin"],
                isDirectory: false,
                ct);
            Assert.Equal(StatusSuccess, unlinkFileStatus);
            Assert.False(File.Exists(Path.Combine(rwRoot, "project", "renamed.bin")));

            Plan9SecurityByNameResult missingCheck = await host.GetSecurityByNameAsync(
                @"\project\renamed.bin",
                ct);
            Assert.Equal(StatusObjectNameNotFound, missingCheck.Status);

            int unlinkDirStatus = await host.DeletePathAsync(
                ["project"],
                isDirectory: true,
                ct);
            Assert.Equal(StatusSuccess, unlinkDirStatus);
            Assert.False(Directory.Exists(Path.Combine(rwRoot, "project")));
        }

        // Part 2: Read-only Plan9WinFspHost permits reads and rejects all mutations with StatusMediaWriteProtected.
        string roRoot = Path.Combine(_tempRoot, "plan9-ro");
        Directory.CreateDirectory(roRoot);
        string seedFilePath = Path.Combine(roRoot, "immutable.txt");
        byte[] seedBytes = Encoding.UTF8.GetBytes("Read-only host share contents");
        await File.WriteAllBytesAsync(seedFilePath, seedBytes, ct);

        await using (LoopbackPlan9HostSession roSession = await LoopbackPlan9HostSession.StartAsync(
            roRoot,
            shareAccessName: "workspace-ro",
            mountPoint: @"Z:\WorkspaceRo",
            readOnly: true,
            ct))
        {
            Plan9WinFspHost roHost = roSession.Host;

            Plan9SecurityByNameResult secResult = await roHost.GetSecurityByNameAsync(
                @"\immutable.txt",
                ct);
            Assert.Equal(StatusSuccess, secResult.Status);
            Assert.NotEqual(0u, secResult.FileAttributes & FileAttributeReadOnly);

            Plan9OpenResult roOpen = await roHost.OpenHandleAsync(
                @"\immutable.txt",
                createOptions: 0,
                grantedAccess: 0,
                ct);
            Assert.Equal(StatusSuccess, roOpen.Status);
            Assert.NotNull(roOpen.Handle);

            byte[] roReadBuffer = new byte[seedBytes.Length];
            Plan9ReadResult roRead = await roHost.ReadHandleAsync(
                roOpen.Handle,
                roReadBuffer,
                offset: 0,
                ct);
            Assert.Equal(StatusSuccess, roRead.Status);
            Assert.Equal((uint)seedBytes.Length, roRead.BytesRead);
            Assert.Equal(seedBytes, roReadBuffer);

            // Every mutation path must return StatusMediaWriteProtected (0xC00000A2).
            Plan9OpenResult openForWrite = await roHost.OpenHandleAsync(
                @"\immutable.txt",
                createOptions: 0,
                grantedAccess: FileWriteData,
                ct);
            Assert.Equal(StatusMediaWriteProtected, openForWrite.Status);
            Assert.Null(openForWrite.Handle);

            Plan9OpenResult createBlocked = await roHost.CreateHandleAsync(
                @"\blocked.txt",
                createOptions: 0,
                FileAttributeNormal,
                ct);
            Assert.Equal(StatusMediaWriteProtected, createBlocked.Status);
            Assert.Null(createBlocked.Handle);

            Plan9WriteResult writeBlocked = await roHost.WriteHandleAsync(
                roOpen.Handle,
                "tamper"u8.ToArray(),
                offset: 0,
                writeToEndOfFile: false,
                constrainedIo: false,
                ct);
            Assert.Equal(StatusMediaWriteProtected, writeBlocked.Status);

            Plan9FileInfoResult overwriteBlocked = await roHost.OverwriteHandleAsync(
                roOpen.Handle,
                FileAttributeNormal,
                replaceFileAttributes: false,
                ct);
            Assert.Equal(StatusMediaWriteProtected, overwriteBlocked.Status);

            Plan9FileInfoResult resizeBlocked = await roHost.SetFileSizeAsync(
                roOpen.Handle,
                newSize: 0,
                setAllocationSize: false,
                ct);
            Assert.Equal(StatusMediaWriteProtected, resizeBlocked.Status);

            Plan9FileInfoResult setBasicBlocked = await roHost.SetBasicInfoAsync(
                roOpen.Handle,
                FileAttributeNormal,
                creationTime: 0,
                lastAccessTime: 0,
                lastWriteTime: 0,
                changeTime: 0,
                ct);
            Assert.Equal(StatusMediaWriteProtected, setBasicBlocked.Status);

            int canDeleteBlocked = await roHost.CanDeleteHandleAsync(roOpen.Handle, ct);
            Assert.Equal(StatusMediaWriteProtected, canDeleteBlocked);

            int renameBlocked = await roHost.RenamePathAsync(
                roOpen.Handle,
                @"\immutable.txt",
                @"\tampered.txt",
                replaceIfExists: false,
                ct);
            Assert.Equal(StatusMediaWriteProtected, renameBlocked);

            int deleteBlocked = await roHost.DeletePathAsync(
                ["immutable.txt"],
                isDirectory: false,
                ct);
            Assert.Equal(StatusMediaWriteProtected, deleteBlocked);

            await roHost.CloseHandleAsync(roOpen.Handle);
        }

        // Confirm host read-only share files remained completely intact.
        Assert.Equal(seedBytes, await File.ReadAllBytesAsync(seedFilePath, ct));
        Assert.False(File.Exists(Path.Combine(roRoot, "blocked.txt")));
        Assert.False(File.Exists(Path.Combine(roRoot, "tampered.txt")));
    }

    [Fact]
    public async Task HvSocketStreamPerformsEventDrivenFullDuplexIoAndUnblocksImmediatelyOnCancelAndDispose()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        HvSocket.EnsureWinsockInitialized();

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        using var peerClient = new TcpClient { NoDelay = true };
        Task<Socket> acceptTask = listener.AcceptSocketAsync(ct).AsTask();
        await peerClient.ConnectAsync(IPAddress.Loopback, port, ct);
        using Socket acceptedSocket = await acceptTask;
        acceptedSocket.NoDelay = true;

        using var safeHandle = new Sandvisor.Core.Interop.SafeSocketHandle(acceptedSocket.Handle, ownsHandle: false);
        using var hvStream = new HvSocketStream(safeHandle, Guid.Empty, Guid.Empty);
        NetworkStream peerStream = peerClient.GetStream();

        // 1. Concurrent bidirectional full-duplex transfer over WSAEventSelect-backed HvSocketStream.
        byte[] hostToPeerPayload = CreateDeterministicPayload(96 * 1024);
        byte[] peerToHostPayload = CreateDeterministicPayload(80 * 1024);
        byte[] receivedByHv = new byte[peerToHostPayload.Length];
        byte[] receivedByPeer = new byte[hostToPeerPayload.Length];

        Task hvWrite = hvStream.WriteAsync(hostToPeerPayload, ct).AsTask();
        Task peerWrite = peerStream.WriteAsync(peerToHostPayload, ct).AsTask();
        Task hvRead = ReadExactAsync(hvStream, receivedByHv, ct);
        Task peerRead = ReadExactAsync(peerStream, receivedByPeer, ct);

        await Task.WhenAll(hvWrite, peerWrite, hvRead, peerRead).WaitAsync(TimeSpan.FromSeconds(10), ct);
        Assert.Equal(hostToPeerPayload, receivedByPeer);
        Assert.Equal(peerToHostPayload, receivedByHv);

        // 2. Idle blocked ReadAsync unblocks immediately on CancellationToken cancellation.
        using var cancelReadCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(120));
        byte[] idleBuf = new byte[64];
        var cancelWatch = Stopwatch.StartNew();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => hvStream.ReadAsync(idleBuf, cancelReadCts.Token).AsTask());
        cancelWatch.Stop();
        Assert.True(cancelWatch.Elapsed < TimeSpan.FromSeconds(3));

        // 3. Idle blocked ReadAsync unblocks immediately when HvSocketStream is disposed.
        Task<int> blockedRead = hvStream.ReadAsync(idleBuf, ct).AsTask();
        await Task.Delay(50, ct);
        var disposeWatch = Stopwatch.StartNew();
        hvStream.Dispose();
        await Assert.ThrowsAnyAsync<Exception>(() => blockedRead.WaitAsync(TimeSpan.FromSeconds(3), ct));
        disposeWatch.Stop();
        Assert.True(disposeWatch.Elapsed < TimeSpan.FromSeconds(3));
    }

    [Fact]
    public async Task RailLauncherLifecycleWindowFilterAndGracePropagationWorkEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. Explorer minimized shell helper and Win11 ShellHost.exe are ignored; minimized CabinetWClass stays alive.
        Assert.False(GuestInteractiveWindowMonitor.EvaluateUserApplicationWindow(
            className: "TrayDummySearchControl",
            title: string.Empty,
            processFileName: "explorer.exe",
            exStyle: 0,
            isVisible: true,
            isMinimized: true,
            isCloaked: false,
            width: 0,
            height: 0,
            currentProcessId: 100,
            windowProcessId: 200));

        Assert.True(GuestInteractiveWindowMonitor.EvaluateUserApplicationWindow(
            className: "CabinetWClass",
            title: "Downloads",
            processFileName: "explorer.exe",
            exStyle: 0,
            isVisible: true,
            isMinimized: true,
            isCloaked: false,
            width: 0,
            height: 0,
            currentProcessId: 100,
            windowProcessId: 200));

        Assert.False(GuestInteractiveWindowMonitor.EvaluateUserApplicationWindow(
            className: "ApplicationFrameWindow",
            title: "ShellHost",
            processFileName: "ShellHost.exe",
            exStyle: 0,
            isVisible: true,
            isMinimized: false,
            isCloaked: false,
            width: 800,
            height: 600,
            currentProcessId: 100,
            windowProcessId: 200));

        // 2. Direct EXE fast-stub startup grace waits for a delayed window to materialize, then exits after close.
        string cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        string pipeName = $"Sandvisor.TestRailTracker.{Guid.NewGuid():N}";

        await using var mountManager = new Plan9MountManager(startWinFspDispatcher: false);
        await using var controlServer = GuestControlServer.CreateForTcpLoopback(
            listenPort: 0,
            mountManager: mountManager,
            ownsMountManager: false,
            railTrackerPipeName: pipeName,
            launchProcessesWithoutWindow: true);
        controlServer.Start();

        var stubWatch = Stopwatch.StartNew();
        int windowCounterCalls = 0;
        var fastStubOptions = new RailExecOptions(
            ExecutablePath: cmdPath,
            FilePath: null,
            WorkingDirectory: null,
            Arguments: "/c exit 0",
            PipeName: pipeName,
            GracePeriodSeconds: 1,
            MonitorInteractiveDesktopWindows: true,
            CustomUserWindowCounter: () =>
            {
                int call = Interlocked.Increment(ref windowCounterCalls);
                // Window appears after ~600ms and closes at ~1400ms.
                return stubWatch.ElapsedMilliseconds is >= 600 and < 1400 ? 1 : 0;
            },
            StartupActivationGraceMs: 2500,
            IdleConfirmationMs: 200,
            CreateNoWindow: true);

        int stubExitCode = await RailProcessLauncher.RunAsync(fastStubOptions, ct);
        stubWatch.Stop();
        Assert.Equal(0, stubExitCode);
        Assert.True(
            stubWatch.ElapsedMilliseconds >= 1350,
            $"Fast direct-EXE stub should stay alive while delayed user window is open (elapsed {stubWatch.ElapsedMilliseconds}ms).");

        // 3. Session 0 active Job Object count reported via RailTrackerAck keeps --rail-exec alive.
        GuestControlResponse bgLaunch = await controlServer.HandleRequestAsync(
            new GuestControlRequest(
                "bg-session0",
                GuestControlCommands.LaunchProcess,
                ExecutablePath: cmdPath,
                Arguments: "/c ping -n 3 127.0.0.1 >nul",
                GracePeriodSeconds: 0),
            ct);
        Assert.True(bgLaunch.Success);

        var session0Watch = Stopwatch.StartNew();
        var session0Options = new RailExecOptions(
            ExecutablePath: cmdPath,
            FilePath: null,
            WorkingDirectory: null,
            Arguments: "/c exit 0",
            PipeName: pipeName,
            GracePeriodSeconds: 0,
            MonitorInteractiveDesktopWindows: false,
            StartupActivationGraceMs: 0,
            IdleConfirmationMs: 100,
            CreateNoWindow: true);

        int session0ExitCode = await RailProcessLauncher.RunAsync(session0Options, ct);
        session0Watch.Stop();
        Assert.Equal(0, session0ExitCode);
        Assert.True(
            session0Watch.ElapsedMilliseconds >= 1000,
            $"--rail-exec should remain alive while Session 0 Job Object has active processes (elapsed {session0Watch.ElapsedMilliseconds}ms).");

        // 4. RAIL --grace-seconds and --pipe argument propagation, RailWorkerCommand serialization, and localized RailErr.* keys.
        string railArgs = RailSessionManager.BuildRailExecArguments(
            @"C:\Sandbox\app.exe",
            filePath: null,
            workingDirectory: @"C:\Sandbox",
            arguments: "--flag",
            gracePeriodSeconds: 9,
            railTrackerPipeName: "msipc.sess.a1b2c3d4e5");
        Assert.Contains("--grace-seconds 9", railArgs, StringComparison.Ordinal);
        Assert.Contains("--pipe \"msipc.sess.a1b2c3d4e5\"", railArgs, StringComparison.Ordinal);

        string railArgsWithoutPipe = RailSessionManager.BuildRailExecArguments(
            @"C:\Sandbox\app.exe",
            filePath: null,
            workingDirectory: @"C:\Sandbox",
            arguments: "--flag",
            gracePeriodSeconds: 9);
        Assert.DoesNotContain("--pipe", railArgsWithoutPipe, StringComparison.Ordinal);

        var workerCommand = new RailWorkerCommand(
            CommandId: "cmd-1",
            Kind: RailWorkerCommandKinds.Init,
            GracePeriodSeconds: 12,
            UiLanguage: SandvisorLocalizer.SimplifiedChineseLanguageCode);
        string serialized = JsonSerializer.Serialize(workerCommand, RailWorkerJsonContext.Default.RailWorkerCommand);
        RailWorkerCommand? deserialized = JsonSerializer.Deserialize(serialized, RailWorkerJsonContext.Default.RailWorkerCommand);
        Assert.NotNull(deserialized);
        Assert.Equal(12, deserialized.GracePeriodSeconds);
        Assert.Equal(SandvisorLocalizer.SimplifiedChineseLanguageCode, deserialized.UiLanguage);

        using (SandvisorLocalizer.BeginScope(SandvisorLocalizer.EnglishLanguageCode))
        {
            Assert.NotEqual("RailErr.SessionNotActive", SandvisorLocalizer.Get("RailErr.SessionNotActive"));
            Assert.Contains("42", SandvisorLocalizer.Format("RailErr.FatalError", 42), StringComparison.Ordinal);
        }

        using (SandvisorLocalizer.BeginScope(SandvisorLocalizer.SimplifiedChineseLanguageCode))
        {
            Assert.NotEqual("RailErr.WorkerTimeout", SandvisorLocalizer.Get("RailErr.WorkerTimeout"));
            Assert.Contains("42", SandvisorLocalizer.Format("RailErr.LogonFailed", 42), StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Plan9WinFspMountPointFormattingAndExplorerParentSpoofingWorkRealistically()
    {
        // 1. WinFsp Mount Manager prefix applies to both directories and drive letters when elevated.
        Assert.Equal(
            @"\\.\C:\SandvisorShares\Incoming",
            Plan9WinFspHost.FormatWinFspMountPoint(@"C:\SandvisorShares\Incoming", useMountManager: true));
        Assert.Equal(
            @"\\.\C:\SandvisorShares\Incoming",
            Plan9WinFspHost.FormatWinFspMountPoint(@"\\.\C:\SandvisorShares\Incoming", useMountManager: true));
        Assert.Equal(
            @"C:\SandvisorShares\Incoming",
            Plan9WinFspHost.FormatWinFspMountPoint(@"C:\SandvisorShares\Incoming", useMountManager: false));
        Assert.Equal(
            @"\\.\Z:",
            Plan9WinFspHost.FormatWinFspMountPoint("Z:", useMountManager: true));
        Assert.Equal(
            @"\\.\Z:",
            Plan9WinFspHost.FormatWinFspMountPoint(@"Z:\", useMountManager: true));
        Assert.Equal(
            "Z:",
            Plan9WinFspHost.FormatWinFspMountPoint("Z:", useMountManager: false));

        // 2. Real explorer.exe parent process assignment verified via NtQueryInformationProcess.
        string cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        int? explorerPid = GuestProcessStarter.TryFindInteractiveExplorerProcessId();

        using (var directTracker = new ProcessTreeJobTracker(killOnClose: true))
        {
            int directPid = GuestProcessStarter.LaunchAndTrackWithExplorerParent(
                directTracker,
                cmdPath,
                arguments: "/c ping -n 5 127.0.0.1 >nul",
                workingDirectory: null,
                spoofExplorerParent: false,
                createNoWindow: true);
            try
            {
                int directParentPid = QueryParentProcessId(directPid);
                Assert.Equal(Environment.ProcessId, directParentPid);
            }
            finally
            {
                directTracker.TerminateAll();
            }
        }

        if (explorerPid is int expectedExplorerPid)
        {
            using var spoofedTracker = new ProcessTreeJobTracker(killOnClose: true);
            int spoofedPid = GuestProcessStarter.LaunchAndTrackWithExplorerParent(
                spoofedTracker,
                cmdPath,
                arguments: "/c ping -n 5 127.0.0.1 >nul",
                workingDirectory: null,
                spoofExplorerParent: true,
                createNoWindow: true);
            try
            {
                int actualParentPid = QueryParentProcessId(spoofedPid);
                Assert.Equal(expectedExplorerPid, actualParentPid);
            }
            finally
            {
                spoofedTracker.TerminateAll();
            }
        }
    }

    [Fact]
    public async Task GuestControlServerReadFileMemoryDumpFlushVolumesUpgradeAndTelemetryWorkEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. KernelTelemetryCollector path normalization, noise filtering, DNS parsing, and persistence detection.
        var syntheticDeviceMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [@"\Device\HarddiskVolume3"] = "C:",
            [@"\Device\HarddiskVolume30"] = "D:",
        };
        Assert.Equal(
            @"C:\Users\admin\drop.exe",
            KernelTelemetryCollector.NormalizeDevicePath(@"\Device\HarddiskVolume3\Users\admin\drop.exe", syntheticDeviceMap));
        Assert.Equal(
            @"D:\data.bin",
            KernelTelemetryCollector.NormalizeDevicePath(@"\Device\HarddiskVolume30\data.bin", syntheticDeviceMap));
        Assert.Equal(
            @"C:\Windows\notepad.exe",
            KernelTelemetryCollector.NormalizeDevicePath(@"\??\C:\Windows\notepad.exe", syntheticDeviceMap));

        Assert.Equal(
            @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            KernelTelemetryCollector.NormalizeRegistryPath(@"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"));
        Assert.Equal(
            @"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
            KernelTelemetryCollector.NormalizeRegistryPath(@"\REGISTRY\USER\S-1-5-21-123456-7890-1001\Software\Microsoft\Windows\CurrentVersion\RunOnce"));
        Assert.Equal(
            @"HKCU\Software\Classes\exefile\shell\open\command",
            KernelTelemetryCollector.NormalizeRegistryPath(@"\REGISTRY\USER\S-1-5-21-123456-7890-1001_Classes\exefile\shell\open\command"));

        Assert.True(KernelTelemetryCollector.IsPersistenceRegistryPath(@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"));
        Assert.True(KernelTelemetryCollector.IsPersistenceRegistryPath(@"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce"));
        Assert.True(KernelTelemetryCollector.IsPersistenceRegistryPath(@"HKLM\SYSTEM\CurrentControlSet\Services\UpdaterSvc"));
        Assert.True(KernelTelemetryCollector.IsPersistenceRegistryPath(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"));
        Assert.True(KernelTelemetryCollector.IsPersistenceRegistryPath(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe"));
        Assert.True(KernelTelemetryCollector.IsPersistenceRegistryPath(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\PersistTask"));
        Assert.True(KernelTelemetryCollector.IsPersistenceRegistryPath(@"HKCU\Software\Classes\exefile\Shell\Open\Command"));
        Assert.False(KernelTelemetryCollector.IsPersistenceRegistryPath(@"HKCU\Software\Contoso\AppSettings"));

        Assert.True(KernelTelemetryCollector.ShouldFilterNoisyFilePath(@"C:\Windows\Prefetch\CMD.EXE-1234.pf"));
        Assert.True(KernelTelemetryCollector.ShouldFilterNoisyFilePath(@"C:\Windows\System32\winevt\Logs\System.evtx"));
        Assert.True(KernelTelemetryCollector.ShouldFilterNoisyFilePath(@"C:\$Mft"));
        Assert.True(KernelTelemetryCollector.ShouldFilterNoisyFilePath(@"C:\$LogFile"));
        Assert.False(KernelTelemetryCollector.ShouldFilterNoisyFilePath(@"C:\Users\admin\Downloads\sample.exe"));

        IReadOnlyList<string> parsedIps = KernelTelemetryCollector.ParseDnsQueryResultAddresses(
            "type: 5 edge.cdn.example;::ffff:93.184.216.34;2606:2800:220:1:248:1893:25c8:1946;");
        Assert.Equal(["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"], parsedIps);

        // Verify live ETW collector Start/Dispose succeeds when elevated and degrades gracefully when non-elevated.
        using (var liveEtwProbe = new KernelTelemetryCollector(
            sessionName: $"WinTaskMonTest_{Guid.NewGuid():N}",
            enableEtwSession: true))
        {
            liveEtwProbe.Start();
            _ = liveEtwProbe.DrainOrGetSince(0);
        }

        using var telemetry = new KernelTelemetryCollector(enableEtwSession: false);
        await using var mountManager = new Plan9MountManager(startWinFspDispatcher: false);
        await using GuestControlServer server = GuestControlServer.CreateForTcpLoopback(
            listenPort: 0,
            mountManager: mountManager,
            ownsMountManager: false,
            telemetryCollector: telemetry,
            ownsTelemetryCollector: false,
            allowedUpgradeDirectory: _tempRoot);
        server.Start();

        using var client = new TcpClient { NoDelay = true };
        await client.ConnectAsync(IPAddress.Loopback, server.LocalListenPort!.Value, ct);
        NetworkStream stream = client.GetStream();

        // 2. ReadFile streams multi-chunk files capped to 1 MiB per request.
        byte[] sourcePayload = CreateDeterministicPayload(1200 * 1024);
        string sourceFilePath = Path.Combine(_tempRoot, "artifact-read.bin");
        await File.WriteAllBytesAsync(sourceFilePath, sourcePayload, ct);

        using var reassembled = new MemoryStream(sourcePayload.Length);
        long readOffset = 0;
        int chunkCount = 0;
        while (true)
        {
            chunkCount++;
            GuestControlResponse readResp = await SendControlRequestAsync(
                stream,
                new GuestControlRequest(
                    $"read-{chunkCount}",
                    GuestControlCommands.ReadFile,
                    FilePath: sourceFilePath,
                    FileOffset: readOffset,
                    MaxChunkBytes: 2 * 1024 * 1024),
                ct);

            Assert.True(readResp.Success);
            Assert.Equal(sourcePayload.Length, readResp.TotalFileBytes);
            byte[] chunkBytes = string.IsNullOrEmpty(readResp.ContentBase64)
                ? []
                : Convert.FromBase64String(readResp.ContentBase64);
            Assert.True(chunkBytes.Length <= 1024 * 1024);
            await reassembled.WriteAsync(chunkBytes, ct);
            readOffset += chunkBytes.Length;

            if (readResp.IsEndOfFile == true)
            {
                break;
            }
        }

        Assert.Equal(2, chunkCount);
        Assert.Equal(sourcePayload, reassembled.ToArray());

        // 2b. ReadFile with DeleteAfterRead deletes a temp .dmp file only on EOF,
        // and refuses to delete non-.dmp or non-temp files.
        string tempDumpPath = Path.Combine(_tempRoot, "auto-delete.dmp");
        await File.WriteAllBytesAsync(tempDumpPath, sourcePayload, ct);

        using var dumpReassembled = new MemoryStream(sourcePayload.Length);
        GuestControlResponse dumpRead1 = await SendControlRequestAsync(
            stream,
            new GuestControlRequest(
                "read-dmp-1",
                GuestControlCommands.ReadFile,
                FilePath: tempDumpPath,
                FileOffset: 0,
                MaxChunkBytes: 1024 * 1024,
                DeleteAfterRead: true),
            ct);
        Assert.True(dumpRead1.Success);
        Assert.False(dumpRead1.IsEndOfFile);
        Assert.True(File.Exists(tempDumpPath));
        byte[] dumpChunk1 = Convert.FromBase64String(dumpRead1.ContentBase64!);
        await dumpReassembled.WriteAsync(dumpChunk1, ct);

        GuestControlResponse dumpRead2 = await SendControlRequestAsync(
            stream,
            new GuestControlRequest(
                "read-dmp-2",
                GuestControlCommands.ReadFile,
                FilePath: tempDumpPath,
                FileOffset: dumpChunk1.Length,
                MaxChunkBytes: 1024 * 1024,
                DeleteAfterRead: true),
            ct);
        Assert.True(dumpRead2.Success);
        Assert.True(dumpRead2.IsEndOfFile);
        byte[] dumpChunk2 = Convert.FromBase64String(dumpRead2.ContentBase64!);
        await dumpReassembled.WriteAsync(dumpChunk2, ct);
        Assert.Equal(sourcePayload, dumpReassembled.ToArray());
        Assert.False(File.Exists(tempDumpPath));

        string tempNonDumpPath = Path.Combine(_tempRoot, "keep-temp.txt");
        await File.WriteAllTextAsync(tempNonDumpPath, "do-not-delete", ct);
        GuestControlResponse nonDumpReadResp = await SendControlRequestAsync(
            stream,
            new GuestControlRequest(
                "read-nondmp",
                GuestControlCommands.ReadFile,
                FilePath: tempNonDumpPath,
                FileOffset: 0,
                DeleteAfterRead: true),
            ct);
        Assert.True(nonDumpReadResp.Success);
        Assert.True(nonDumpReadResp.IsEndOfFile);
        Assert.True(File.Exists(tempNonDumpPath));

        string nonTempDumpPath = Path.Combine(
            AppContext.BaseDirectory,
            $"sandvisor-nontemp-{Guid.NewGuid():N}.dmp");
        await File.WriteAllBytesAsync(nonTempDumpPath, "MDMP-non-temp"u8.ToArray(), ct);
        try
        {
            GuestControlResponse nonTempReadResp = await SendControlRequestAsync(
                stream,
                new GuestControlRequest(
                    "read-nontemp-dmp",
                    GuestControlCommands.ReadFile,
                    FilePath: nonTempDumpPath,
                    FileOffset: 0,
                    DeleteAfterRead: true),
                ct);
            Assert.True(nonTempReadResp.Success);
            Assert.True(nonTempReadResp.IsEndOfFile);
            Assert.True(File.Exists(nonTempDumpPath));
        }
        finally
        {
            if (File.Exists(nonTempDumpPath))
            {
                File.Delete(nonTempDumpPath);
            }
        }

        Assert.False(GuestFileTransferHandler.IsAllowedTempDumpDeletionPath(@"C:\Windows\Temp\..\System32\escape.dmp"));
        Assert.False(GuestFileTransferHandler.IsAllowedTempDumpDeletionPath(@"C:\Windows\TempEvil\prefix.dmp"));

        // 2c. ReceiveFile with GrantUserAccess: false writes cleanly without adding BUILTIN\Users Modify,
        // and TryResetToInheritedAcl strips explicit ACEs and restores parent directory inheritance.
        var builtinUsersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, domainSid: null);
        string privilegedDir = Path.Combine(_tempRoot, "privileged");
        string privilegedStagingPath = Path.Combine(privilegedDir, "staged-agent.bin");
        byte[] stagedPayload = "privileged-upgrade-payload"u8.ToArray();

        GuestControlResponse noAclReceiveResp = await SendControlRequestAsync(
            stream,
            new GuestControlRequest(
                "recv-no-acl",
                GuestControlCommands.ReceiveFile,
                DestinationPath: privilegedStagingPath,
                ContentBase64: Convert.ToBase64String(stagedPayload),
                IsFinalChunk: true,
                FileOffset: 0,
                GrantUserAccess: false),
            ct);
        Assert.True(noAclReceiveResp.Success, noAclReceiveResp.ErrorMessage);
        Assert.Equal(stagedPayload, await File.ReadAllBytesAsync(privilegedStagingPath, ct));

        FileSecurity noAclSecurity = new FileInfo(privilegedStagingPath).GetAccessControl(AccessControlSections.Access);
        AuthorizationRuleCollection noAclExplicitRules = noAclSecurity.GetAccessRules(
            includeExplicit: true,
            includeInherited: false,
            typeof(SecurityIdentifier));
        Assert.DoesNotContain(
            noAclExplicitRules.Cast<FileSystemAccessRule>(),
            rule => rule.IdentityReference.Equals(builtinUsersSid));

        string resetAclPath = Path.Combine(privilegedDir, "promoted-agent.exe");
        GuestControlResponse userAclReceiveResp = await SendControlRequestAsync(
            stream,
            new GuestControlRequest(
                "recv-with-acl",
                GuestControlCommands.ReceiveFile,
                DestinationPath: resetAclPath,
                ContentBase64: Convert.ToBase64String(stagedPayload),
                IsFinalChunk: true,
                FileOffset: 0,
                GrantUserAccess: true),
            ct);
        Assert.True(userAclReceiveResp.Success, userAclReceiveResp.ErrorMessage);

        GuestControlServer.TryResetToInheritedAcl(resetAclPath);
        FileSecurity resetSecurity = new FileInfo(resetAclPath).GetAccessControl(AccessControlSections.Access);
        Assert.False(resetSecurity.AreAccessRulesProtected);
        Assert.Empty(resetSecurity.GetAccessRules(
            includeExplicit: true,
            includeInherited: false,
            typeof(SecurityIdentifier)));
        Assert.NotEmpty(resetSecurity.GetAccessRules(
            includeExplicit: false,
            includeInherited: true,
            typeof(SecurityIdentifier)));

        string crossDirSourcePath = Path.Combine(_tempRoot, "user-drop-dir", "moved-agent.exe");
        GuestControlResponse crossDirReceiveResp = await SendControlRequestAsync(
            stream,
            new GuestControlRequest(
                "recv-cross-dir",
                GuestControlCommands.ReceiveFile,
                DestinationPath: crossDirSourcePath,
                ContentBase64: Convert.ToBase64String(stagedPayload),
                IsFinalChunk: true,
                FileOffset: 0,
                GrantUserAccess: true),
            ct);
        Assert.True(crossDirReceiveResp.Success, crossDirReceiveResp.ErrorMessage);

        string crossDirDestPath = Path.Combine(privilegedDir, "moved-agent.exe");
        File.Move(crossDirSourcePath, crossDirDestPath);
        GuestControlServer.TryResetToInheritedAcl(crossDirDestPath);
        FileSecurity movedSecurity = new FileInfo(crossDirDestPath).GetAccessControl(AccessControlSections.Access);
        Assert.False(movedSecurity.AreAccessRulesProtected);
        Assert.Empty(movedSecurity.GetAccessRules(
            includeExplicit: true,
            includeInherited: false,
            typeof(SecurityIdentifier)));
        Assert.DoesNotContain(
            movedSecurity.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
                .Cast<FileSystemAccessRule>(),
            rule => rule.IdentityReference.Equals(builtinUsersSid)
                && (rule.FileSystemRights & FileSystemRights.WriteData) != 0);

        // 3. Real MiniDumpWriteDump via DumpProcessMemory produces a valid MDMP full memory dump.
        string cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        string dumpReadyMarker = Path.Combine(_tempRoot, $"dump-ready-{Guid.NewGuid():N}.txt");
        string? createdDumpPath = null;
        using (var dumpTargetTracker = new ProcessTreeJobTracker(killOnClose: true))
        {
            int targetPid = GuestProcessStarter.LaunchAndTrackWithExplorerParent(
                dumpTargetTracker,
                cmdPath,
                arguments: $"/c echo ready > \"{dumpReadyMarker}\" & ping -n 10 127.0.0.1 >nul",
                workingDirectory: null,
                spoofExplorerParent: false,
                createNoWindow: true);

            // Wait until the target process finishes loader/PEB initialization so MiniDumpWriteDump
            // never races LdrInitializeThunk with ERROR_PARTIAL_COPY (0x8007012B) on busy runners.
            DateTimeOffset readyDeadline = DateTimeOffset.UtcNow.AddSeconds(5);
            while (!File.Exists(dumpReadyMarker) && DateTimeOffset.UtcNow < readyDeadline)
            {
                await Task.Delay(25, ct);
            }

            try
            {
                GuestControlResponse dumpResponse = await SendControlRequestAsync(
                    stream,
                    new GuestControlRequest(
                        "dump-1",
                        GuestControlCommands.DumpProcessMemory,
                        ProcessId: targetPid),
                    ct);

                Assert.True(dumpResponse.Success, dumpResponse.ErrorMessage);
                Assert.False(string.IsNullOrWhiteSpace(dumpResponse.ResolvedGuestPath));
                createdDumpPath = dumpResponse.ResolvedGuestPath;
                Assert.True(File.Exists(createdDumpPath));
                Assert.True(dumpResponse.TotalFileBytes is > 4);

                byte[] header = new byte[4];
                await using (var dumpFs = new FileStream(createdDumpPath, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    int headerRead = await dumpFs.ReadAsync(header, ct);
                    Assert.Equal(4, headerRead);
                }

                Assert.Equal("MDMP"u8.ToArray(), header);
            }
            finally
            {
                dumpTargetTracker.TerminateAll();
                if (!string.IsNullOrWhiteSpace(createdDumpPath) && File.Exists(createdDumpPath))
                {
                    File.Delete(createdDumpPath);
                }
            }
        }

        // 4. FlushVolumes succeeds cleanly and UpgradeAgent rejects SHA-256 mismatch.
        GuestControlResponse flushResponse = await SendControlRequestAsync(
            stream,
            new GuestControlRequest("flush-1", GuestControlCommands.FlushVolumes),
            ct);
        Assert.True(flushResponse.Success);

        string stagedBinaryPath = Path.Combine(_tempRoot, "Sandvisor.GuestAgent.exe.next");
        await File.WriteAllBytesAsync(stagedBinaryPath, "not-matching-payload"u8.ToArray(), ct);
        GuestControlResponse badUpgradeResponse = await SendControlRequestAsync(
            stream,
            new GuestControlRequest(
                "upgrade-bad",
                GuestControlCommands.UpgradeAgent,
                FilePath: stagedBinaryPath,
                ExpectedSha256: "0000000000000000000000000000000000000000000000000000000000000000"),
            ct);
        Assert.False(badUpgradeResponse.Success);
        Assert.Contains("SHA-256", badUpgradeResponse.ErrorMessage, StringComparison.OrdinalIgnoreCase);

        string dummyExe = Path.Combine(_tempRoot, "DummyAgent.exe");
        string dummyPrev = $"{dummyExe}.prev";
        await File.WriteAllBytesAsync(dummyExe, [1, 2, 3], ct);
        await File.WriteAllBytesAsync(dummyPrev, [4, 5, 6], ct);
        GuestControlServer.TryDeletePreviousBinaryLeftover(dummyExe);
        Assert.False(File.Exists(dummyPrev));

        // 5. GetTelemetry returns tracked processes + incremental File/Registry/Network events filtered by AfterSequence.
        string telemetrySampleCmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        using var sampleTelemetryTracker = new ProcessTreeJobTracker(killOnClose: true);
        int samplePid = GuestProcessStarter.LaunchAndTrackWithExplorerParent(
            sampleTelemetryTracker,
            telemetrySampleCmdPath,
            arguments: "/c ping -n 30 127.0.0.1 >nul",
            workingDirectory: null,
            spoofExplorerParent: false,
            createNoWindow: true);
        try
        {
            telemetry.AddWatchedLaunchPaths([@"C:\Users\admin\sample.exe"]);
            telemetry.RecordProcessStart(samplePid, 1000, @"C:\Users\admin\sample.exe", "--demo");
            telemetry.RecordDnsResolution("c2.example.invalid", "type: 1;::ffff:198.51.100.42;");
            telemetry.RecordFileEvent("Created", @"C:\Users\admin\dropped.dll", samplePid, sizeBytes: 4096);
            telemetry.RecordFileEvent("Modified", @"C:\Windows\Prefetch\SAMPLE.EXE-1234.pf", samplePid, sizeBytes: 128);
            telemetry.RecordRegistryEvent(
                "SetValue",
                @"\REGISTRY\USER\S-1-5-21-1000-2000-1001\Software\Microsoft\Windows\CurrentVersion\Run",
                "Updater",
                @"C:\Users\admin\sample.exe",
                samplePid);
            telemetry.RecordNetworkEvent("TCP", "198.51.100.42", 443, samplePid, bytesSent: 512);

            GuestControlResponse telemetryResp1 = await SendControlRequestAsync(
                stream,
                new GuestControlRequest("tel-1", GuestControlCommands.GetTelemetry, AfterSequence: 0),
                ct);

            Assert.True(telemetryResp1.Success);
            Assert.NotNull(telemetryResp1.Telemetry);
            GuestTelemetryBatch batch1 = telemetryResp1.Telemetry;
            Assert.True(batch1.LastSequence >= 3);
            Assert.Contains(batch1.Processes, p => p.ProcessId == samplePid && p.ImageName == "sample.exe");
            TelemetryFileEvent fileEvent1 = Assert.Single(batch1.Files);
            Assert.Equal("Created", fileEvent1.Action);
            Assert.Equal(@"C:\Users\admin\dropped.dll", fileEvent1.Path);
            Assert.True(fileEvent1.CanExtract);
            TelemetryRegistryEvent regEvent1 = Assert.Single(batch1.Registry);
            Assert.Equal(@"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", regEvent1.KeyPath);
            Assert.True(regEvent1.IsPersistence);
            TelemetryNetworkEvent netEvent1 = Assert.Single(batch1.Network);
            Assert.Equal("198.51.100.42", netEvent1.RemoteEndpoint);
            Assert.Equal("c2.example.invalid", netEvent1.DomainName);
            Assert.Equal((ushort)443, netEvent1.RemotePort);

            // Record one more event and verify AfterSequence returns only incremental deltas.
            telemetry.RecordFileEvent("Deleted", @"C:\Users\admin\dropped.dll", samplePid);
            GuestControlResponse telemetryResp2 = await SendControlRequestAsync(
                stream,
                new GuestControlRequest("tel-2", GuestControlCommands.GetTelemetry, AfterSequence: batch1.LastSequence),
                ct);

            Assert.True(telemetryResp2.Success);
            Assert.NotNull(telemetryResp2.Telemetry);
            GuestTelemetryBatch batch2 = telemetryResp2.Telemetry;
            Assert.True(batch2.LastSequence > batch1.LastSequence);
            TelemetryFileEvent fileEvent2 = Assert.Single(batch2.Files);
            Assert.Equal("Deleted", fileEvent2.Action);
            Assert.True(fileEvent2.Sequence > batch1.LastSequence);
            Assert.Empty(batch2.Registry);
            Assert.Empty(batch2.Network);
        }
        finally
        {
            sampleTelemetryTracker.TerminateAll();
        }
    }

    [Fact]
    public async Task GuestControlServerTelemetryScopedLineageConfigureModesAndHardeningWorkEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string railPipeName = $"Sandvisor.TestScopedRail.{Guid.NewGuid():N}";

        using var telemetry = new KernelTelemetryCollector(enableEtwSession: false);
        await using var mountManager = new Plan9MountManager(startWinFspDispatcher: false);
        await using GuestControlServer server = GuestControlServer.CreateForTcpLoopback(
            listenPort: 0,
            mountManager: mountManager,
            ownsMountManager: false,
            railTrackerPipeName: railPipeName,
            telemetryCollector: telemetry,
            ownsTelemetryCollector: false,
            launchProcessesWithoutWindow: true);
        server.Start();

        using var client = new TcpClient { NoDelay = true };
        await client.ConnectAsync(IPAddress.Loopback, server.LocalListenPort!.Value, ct);
        NetworkStream stream = client.GetStream();

        // 1. Unrelated OS background processes and all their File/Registry/Network events are 100% filtered out.
        // Use high non-multiple-of-4 synthetic PIDs so they can never collide with Environment.ProcessId on Windows.
        telemetry.RecordProcessStart(701_001, 4, @"C:\Windows\System32\svchost.exe", "-k netsvcs");
        telemetry.RecordProcessStart(701_002, 701_001, @"C:\Windows\System32\tzsync.exe");
        telemetry.RecordProcessStart(701_003, 701_001, @"C:\Windows\System32\OOBEFodSetup.exe");

        telemetry.RecordFileEvent("Created", @"C:\Users\admin\svchost-noise.tmp", 701_001, sizeBytes: 64);
        telemetry.RecordRegistryEvent("SetValue", @"\REGISTRY\MACHINE\SOFTWARE\Noise", "V", "1", 701_002);
        telemetry.RecordNetworkEvent("TCP", "192.0.2.99", 443, 701_003, bytesSent: 128);

        // 2. Tracked root + child + grandchild processes and their events ARE captured (with global DNS enrichment).
        telemetry.RecordDnsResolution("api.example.invalid", "type: 1;::ffff:203.0.113.10;");
        telemetry.RegisterTrackedRootProcess(702_001, @"C:\Users\admin\target-root.exe", "--run");
        telemetry.RecordProcessStart(702_001, 701_001, @"C:\Users\admin\target-root.exe", "--run");
        telemetry.RecordProcessStart(702_002, 702_001, @"C:\Windows\System32\cmd.exe", "/c child");
        telemetry.RecordProcessStart(702_003, 702_002, @"C:\Windows\System32\curl.exe", "https://api.example.invalid");

        telemetry.RecordFileEvent("Created", @"C:\Users\admin\root-artifact.txt", 702_001, sizeBytes: 120);
        telemetry.RecordRegistryEvent(
            "SetValue",
            @"\REGISTRY\USER\S-1-5-21-1000-2000-1001\Software\Microsoft\Windows\CurrentVersion\Run",
            "ChildEntry",
            @"C:\Users\admin\target-root.exe",
            702_002);
        telemetry.RecordNetworkEvent("TCP", "203.0.113.10", 443, 702_003, bytesSent: 512);

        GuestControlResponse resp1 = await SendControlRequestAsync(
            stream,
            new GuestControlRequest("scoped-1", GuestControlCommands.GetTelemetry, AfterSequence: 0),
            ct);
        Assert.True(resp1.Success);
        GuestTelemetryBatch batch1 = resp1.Telemetry!;

        Assert.DoesNotContain(batch1.Processes, p => p.ProcessId is 701_001 or 701_002 or 701_003);
        Assert.Contains(batch1.Processes, p => p.ProcessId == 702_001 && p.IsTrackedRoot);
        Assert.Contains(batch1.Processes, p => p.ProcessId == 702_002 && !p.IsTrackedRoot && p.ParentProcessId == 702_001);
        Assert.Contains(batch1.Processes, p => p.ProcessId == 702_003 && !p.IsTrackedRoot && p.ParentProcessId == 702_002);

        TelemetryFileEvent rootFile = Assert.Single(batch1.Files);
        Assert.Equal(702_001, rootFile.ProcessId);
        Assert.Equal(@"C:\Users\admin\root-artifact.txt", rootFile.Path);

        TelemetryRegistryEvent childReg = Assert.Single(batch1.Registry);
        Assert.Equal(702_002, childReg.ProcessId);
        Assert.True(childReg.IsPersistence);

        TelemetryNetworkEvent grandchildNet = Assert.Single(batch1.Network);
        Assert.Equal(702_003, grandchildNet.ProcessId);
        Assert.Equal("api.example.invalid", grandchildNet.DomainName);

        // 3. Mode A/B: ConfigureTelemetry(WatchLaunchPaths) catches UAC/AppInfo-reparented executables (ppid=svchost),
        //    dropped .tmp installers, .msi via msiexec command line, watched drop directories, and second dropped apps.
        GuestControlResponse cfgModeAb = await SendControlRequestAsync(
            stream,
            new GuestControlRequest(
                "cfg-ab-1",
                GuestControlCommands.ConfigureTelemetry,
                WatchLaunchPaths:
                [
                    @"C:\Users\Public\Downloads\rufus-4.15.exe",
                    @"C:\Users\Public\Downloads\pkg.msi",
                    @"C:\Shared\Incoming",
                ]),
            ct);
        Assert.True(cfgModeAb.Success);

        // UAC/AppInfo reparents rufus-4.15.exe under svchost.exe (PID 701_001).
        telemetry.RecordProcessStart(703_001, 701_001, @"C:\Users\Public\Downloads\rufus-4.15.exe");
        telemetry.RecordProcessStart(703_002, 703_001, @"C:\Windows\System32\diskpart.exe", "/s script.txt");
        telemetry.RecordFileEvent("Created", @"C:\Users\admin\AppData\Local\Temp\is-abc.tmp\sublime_text_setup.tmp", 703_001, sizeBytes: 2048);

        // Dropped installer .tmp re-launched via UAC under svchost.exe is auto-watched and tracked.
        telemetry.RecordProcessStart(703_003, 701_001, @"C:\Users\admin\AppData\Local\Temp\is-abc.tmp\sublime_text_setup.tmp");

        // .msi launched under msiexec.exe matches via command line.
        telemetry.RecordProcessStart(
            703_005,
            701_001,
            @"C:\Windows\System32\msiexec.exe",
            "/i \"C:\\Users\\Public\\Downloads\\pkg.msi\"");

        // Watched drop directory matches user payload while rejecting noisy system helper.
        telemetry.RecordProcessStart(703_006, 701_001, @"C:\Shared\Incoming\drop-tool.exe");
        telemetry.RecordProcessStart(703_007, 701_001, @"C:\Shared\Incoming\tzsync.exe");

        // Second dropped executable in Downloads is NOT tracked until its own watched path is registered.
        telemetry.RecordProcessStart(703_101, 701_001, @"C:\Users\Public\Downloads\second-app.exe");
        telemetry.RecordFileEvent("Created", @"C:\Users\admin\second-before-watch.txt", 703_101, sizeBytes: 10);

        GuestControlResponse cfgSecondDrop = await SendControlRequestAsync(
            stream,
            new GuestControlRequest(
                "cfg-ab-2",
                GuestControlCommands.ConfigureTelemetry,
                WatchLaunchPaths: [@"C:\Users\Public\Downloads\second-app.exe"]),
            ct);
        Assert.True(cfgSecondDrop.Success);

        telemetry.RecordProcessStart(703_102, 701_001, @"C:\Users\Public\Downloads\second-app.exe");
        telemetry.RecordFileEvent("Created", @"C:\Users\admin\second-after-watch.txt", 703_102, sizeBytes: 20);

        // Extensible PromotePidToTracked promotes an untracked PID and retroactively adopts its children.
        telemetry.RecordProcessStart(703_201, 701_001, @"C:\Users\admin\injected-host.exe");
        telemetry.RecordProcessStart(703_202, 703_201, @"C:\Windows\System32\whoami.exe");
        telemetry.PromotePidToTracked(703_201, isTrackedRoot: false);

        GuestControlResponse resp2 = await SendControlRequestAsync(
            stream,
            new GuestControlRequest("scoped-2", GuestControlCommands.GetTelemetry, AfterSequence: batch1.LastSequence),
            ct);
        Assert.True(resp2.Success);
        GuestTelemetryBatch batch2 = resp2.Telemetry!;

        Assert.Contains(batch2.Processes, p => p.ProcessId == 703_001 && p.IsTrackedRoot && p.ImageName == "rufus-4.15.exe");
        Assert.Contains(batch2.Processes, p => p.ProcessId == 703_002 && !p.IsTrackedRoot && p.ParentProcessId == 703_001);
        Assert.Contains(batch2.Processes, p => p.ProcessId == 703_003 && p.IsTrackedRoot && p.ImageName == "sublime_text_setup.tmp");
        Assert.Contains(batch2.Processes, p => p.ProcessId == 703_005 && p.IsTrackedRoot && p.ImageName == "msiexec.exe");
        Assert.Contains(batch2.Processes, p => p.ProcessId == 703_006 && p.IsTrackedRoot && p.ImageName == "drop-tool.exe");
        Assert.Contains(batch2.Processes, p => p.ProcessId == 703_007 && p.IsTrackedRoot && p.ImageName == "tzsync.exe");
        Assert.DoesNotContain(batch2.Processes, p => p.ProcessId == 703_101);
        Assert.Contains(batch2.Processes, p => p.ProcessId == 703_102 && p.IsTrackedRoot && p.ImageName == "second-app.exe");
        Assert.Contains(batch2.Processes, p => p.ProcessId == 703_201 && p.ImageName == "injected-host.exe");
        Assert.Contains(batch2.Processes, p => p.ProcessId == 703_202 && p.ParentProcessId == 703_201 && p.ImageName == "whoami.exe");
        Assert.DoesNotContain(batch2.Files, f => f.ProcessId == 703_101);
        Assert.Contains(batch2.Files, f => f.ProcessId == 703_102 && f.Path == @"C:\Users\admin\second-after-watch.txt");

        // 4. Mode C: TrackInteractiveShellChildren promotes direct user children of explorer.exe ONLY,
        //    while rejecting StartMenuExperienceHost.exe, SearchHost.exe -> msedgewebview2.exe,
        //    unrelated Edge identity_helper.exe, unrelated BackgroundTransferHost.exe, dynamically excluded
        //    infrastructure binaries, and noisy OS helpers.
        GuestControlResponse cfgModeC = await SendControlRequestAsync(
            stream,
            new GuestControlRequest(
                "cfg-c",
                GuestControlCommands.ConfigureTelemetry,
                TrackInteractiveShellChildren: true),
            ct);
        Assert.True(cfgModeC.Success);

        string cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        using var modeCTracker = new ProcessTreeJobTracker(killOnClose: true);
        int modeCAppPid = GuestProcessStarter.LaunchAndTrackWithExplorerParent(
            modeCTracker,
            cmdPath,
            arguments: "/c ping -n 30 127.0.0.1 >nul",
            workingDirectory: null,
            spoofExplorerParent: false,
            createNoWindow: true);
        try
        {
            telemetry.AddExcludedInfraProcessName("sysdisp9a1b2c.exe");

            telemetry.RecordProcessStart(704_001, 701_001, @"C:\Windows\explorer.exe");
            telemetry.RecordProcessStart(704_002, 704_001, @"C:\Windows\System32\tzsync.exe");
            telemetry.RecordProcessStart(704_003, 704_001, @"C:\Windows\System32\backgroundTaskHost.exe");
            telemetry.RecordProcessStart(704_005, 704_001, @"C:\ProgramData\Microsoft\Windows\SysCache_9a1b2c\sysdisp9a1b2c.exe");
            telemetry.RecordProcessStart(704_006, 701_001, @"C:\Windows\SystemApps\StartMenuExperienceHost.exe");

            telemetry.RecordProcessStart(modeCAppPid, 704_001, @"C:\Windows\System32\notepad.exe");
            telemetry.RecordProcessStart(704_011, modeCAppPid, @"C:\Windows\System32\cmd.exe", "/c echo hi");
            telemetry.RecordProcessStart(704_013, 704_006, @"C:\Windows\System32\calc.exe");
            telemetry.RecordProcessStart(
                704_014,
                701_001,
                @"C:\Program Files (x86)\Microsoft\Edge\Application\152.0.4191.66\identity_helper.exe",
                packageFullName: "Microsoft.MicrosoftEdge.Stable_152.0.4191.66_x64__8wekyb3d8bbwe",
                sessionId: 1);
            telemetry.RecordProcessStart(
                704_015,
                701_001,
                @"C:\Windows\System32\BackgroundTransferHost.exe",
                packageFullName: "Microsoft.WindowsStore_22409.1401.2.0_x64__8wekyb3d8bbwe",
                sessionId: 1);
            telemetry.RecordProcessStart(
                704_017,
                701_001,
                @"C:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\SearchHost.exe",
                packageFullName: "MicrosoftWindows.Client.CBS_1000.26100.0.0_x64__cw5n1h2txyewy",
                sessionId: 1);
            telemetry.RecordProcessStart(
                704_018,
                704_017,
                @"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\152.0.4191.66\msedgewebview2.exe",
                sessionId: 1);
            telemetry.RecordFileEvent("Created", @"C:\Users\admin\notes.txt", modeCAppPid, sizeBytes: 42);
            telemetry.RecordFileEvent("Created", @"C:\Users\admin\bg-noise.txt", 704_003, sizeBytes: 42);

            GuestControlResponse resp3 = await SendControlRequestAsync(
                stream,
                new GuestControlRequest("scoped-3", GuestControlCommands.GetTelemetry, AfterSequence: batch2.LastSequence),
                ct);
            Assert.True(resp3.Success);
            GuestTelemetryBatch batch3 = resp3.Telemetry!;

            Assert.DoesNotContain(
                batch3.Processes,
                p => p.ProcessId is 704_001 or 704_002 or 704_003 or 704_005 or 704_006 or 704_013 or 704_014 or 704_015 or 704_017 or 704_018);
            Assert.Contains(batch3.Processes, p => p.ProcessId == modeCAppPid && p.IsTrackedRoot && p.ImageName == "notepad.exe");
            Assert.Contains(batch3.Processes, p => p.ProcessId == 704_011 && !p.IsTrackedRoot && p.ParentProcessId == modeCAppPid);
            TelemetryFileEvent modeCFile = Assert.Single(batch3.Files);
            Assert.Equal(modeCAppPid, modeCFile.ProcessId);
            Assert.Equal(@"C:\Users\admin\notes.txt", modeCFile.Path);

            // 5. ConfigureTelemetry(TelemetryEnabled: false) disables collection and TelemetryEnabled: true re-enables it.
            GuestControlResponse disableResp = await SendControlRequestAsync(
                stream,
                new GuestControlRequest(
                    "cfg-disable",
                    GuestControlCommands.ConfigureTelemetry,
                    TelemetryEnabled: false),
                ct);
            Assert.True(disableResp.Success);
            Assert.False(telemetry.IsTelemetryEnabled);

            telemetry.RecordProcessStart(704_021, modeCAppPid, @"C:\Windows\System32\ping.exe");
            telemetry.RecordFileEvent("Created", @"C:\Users\admin\dropped-while-disabled.txt", modeCAppPid, sizeBytes: 16);
            telemetry.RecordRegistryEvent("SetValue", @"\REGISTRY\MACHINE\SOFTWARE\DisabledTest", "V", "1", modeCAppPid);
            telemetry.RecordNetworkEvent("TCP", "203.0.113.10", 80, modeCAppPid, bytesSent: 32);

            GuestControlResponse whileDisabledResp = await SendControlRequestAsync(
                stream,
                new GuestControlRequest("scoped-disabled", GuestControlCommands.GetTelemetry, AfterSequence: batch3.LastSequence),
                ct);
            Assert.True(whileDisabledResp.Success);
            GuestTelemetryBatch disabledBatch = whileDisabledResp.Telemetry!;
            Assert.DoesNotContain(disabledBatch.Processes, p => p.ProcessId == 704_021);
            Assert.Empty(disabledBatch.Files);
            Assert.Empty(disabledBatch.Registry);
            Assert.Empty(disabledBatch.Network);

            GuestControlResponse reenableResp = await SendControlRequestAsync(
                stream,
                new GuestControlRequest(
                    "cfg-enable",
                    GuestControlCommands.ConfigureTelemetry,
                    TelemetryEnabled: true),
                ct);
            Assert.True(reenableResp.Success);
            Assert.True(telemetry.IsTelemetryEnabled);

            telemetry.RecordProcessStart(704_022, modeCAppPid, @"C:\Windows\System32\findstr.exe");
            telemetry.RecordFileEvent("Created", @"C:\Users\admin\after-reenable.txt", modeCAppPid, sizeBytes: 32);

            GuestControlResponse afterEnableResp = await SendControlRequestAsync(
                stream,
                new GuestControlRequest("scoped-reenable", GuestControlCommands.GetTelemetry, AfterSequence: disabledBatch.LastSequence),
                ct);
            Assert.True(afterEnableResp.Success);
            GuestTelemetryBatch reenableBatch = afterEnableResp.Telemetry!;
            Assert.Contains(reenableBatch.Processes, p => p.ProcessId == 704_022 && p.ImageName == "findstr.exe");
            TelemetryFileEvent reenableFile = Assert.Single(reenableBatch.Files);
            Assert.Equal(@"C:\Users\admin\after-reenable.txt", reenableFile.Path);
        }
        finally
        {
            modeCTracker.TerminateAll();
        }

        // 6. RAIL PreLaunch message over real Named Pipe registers WatchLaunchPath before launch,
        //    and LaunchAndTrackWithExplorerParent invokes onProcessCreatedSuspended before ResumeThread.
        using (var railPipe = new System.IO.Pipes.NamedPipeClientStream(
            ".",
            railPipeName,
            System.IO.Pipes.PipeDirection.InOut,
            System.IO.Pipes.PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification))
        {
            await railPipe.ConnectAsync(3000, ct);
            await IpcFraming.SendAsync(
                railPipe,
                new RailTrackerMessage(
                    Action: RailTrackerActions.PreLaunch,
                    SessionId: "prelaunch-sess",
                    TargetPath: @"C:\Users\Public\Downloads\rail-uac.exe"),
                RailTrackerJsonContext.Default.RailTrackerMessage,
                ct);
            RailTrackerAck? preLaunchAck = await IpcFraming.ReceiveAsync(
                railPipe,
                RailTrackerJsonContext.Default.RailTrackerAck,
                ct);
            Assert.NotNull(preLaunchAck);
            Assert.True(preLaunchAck.Success);
        }

        telemetry.RecordProcessStart(705_001, 701_001, @"C:\Users\Public\Downloads\rail-uac.exe");
        Assert.True(telemetry.IsPidTracked(705_001));

        using (var suspendedTracker = new ProcessTreeJobTracker(killOnClose: true))
        {
            int callbackPid = 0;
            int launchedPid = GuestProcessStarter.LaunchAndTrackWithExplorerParent(
                suspendedTracker,
                cmdPath,
                arguments: "/c exit 0",
                workingDirectory: null,
                spoofExplorerParent: false,
                onProcessCreatedSuspended: pid => callbackPid = pid,
                createNoWindow: true);
            Assert.True(launchedPid > 0);
            Assert.Equal(launchedPid, callbackPid);
        }

        // 7. ApplyGuestSessionHardeningToHive updates UAC/TZ policies and removes tzsync autorun values
        //    using an isolated temporary HKCU subkey (never touching host HKLM).
        string hardeningTestBase = $@"Software\SandvisorHardeningTest_{Guid.NewGuid():N}";
        try
        {
            using RegistryKey testHive = Registry.CurrentUser.CreateSubKey(hardeningTestBase, writable: true)!;
            using (RegistryKey sysPol = testHive.CreateSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", writable: true)!)
            {
                sysPol.SetValue("PromptOnSecureDesktop", 1, RegistryValueKind.DWord);
            }

            using (RegistryKey tsPol = testHive.CreateSubKey(@"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services", writable: true)!)
            {
                tsPol.SetValue("fEnableTimeZoneRedirection", 1, RegistryValueKind.DWord);
            }

            using (RegistryKey runOnce = testHive.CreateSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", writable: true)!)
            {
                runOnce.SetValue("TzSync", @"C:\Windows\System32\tzsync.exe", RegistryValueKind.String);
                runOnce.SetValue("KeepMe", @"C:\Program Files\App\keep.exe", RegistryValueKind.String);
            }

            using (RegistryKey runKey = testHive.CreateSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", writable: true)!)
            {
                runKey.SetValue("SyncTimeZone", @"C:\Windows\System32\TZSYNC.EXE /silent", RegistryValueKind.String);
                runKey.SetValue("OtherStartup", @"C:\Program Files\App\other.exe", RegistryValueKind.String);
            }

            GuestControlServer.ApplyGuestSessionHardeningToHive(testHive);
            Assert.True(GuestBackgroundHardening.ApplyUserHiveHardening(testHive));

            using (RegistryKey sysPol = testHive.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System")!)
            {
                Assert.Equal(0, sysPol.GetValue("PromptOnSecureDesktop"));
            }

            using (RegistryKey tsPol = testHive.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services")!)
            {
                Assert.Equal(0, tsPol.GetValue("fEnableTimeZoneRedirection"));
            }

            using (RegistryKey oobePol = testHive.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\OOBE")!)
            {
                Assert.Equal(1, oobePol.GetValue("DisablePrivacyExperience"));
            }

            using (RegistryKey cloudPol = testHive.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\CloudContent")!)
            {
                Assert.Equal(1, cloudPol.GetValue("DisableWindowsConsumerFeatures"));
                Assert.Equal(1, cloudPol.GetValue("DisableSoftLanding"));
                Assert.Equal(1, cloudPol.GetValue("DisableCloudOptimizedContent"));
                Assert.Equal(1, cloudPol.GetValue("DisableGetStarted"));
            }

            using (RegistryKey pdeIntent = testHive.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\CloudExperienceHost\Intent\PersonalDataExport")!)
            {
                Assert.Equal(2, pdeIntent.GetValue("PDEShown"));
            }

            using (RegistryKey scoobeKey = testHive.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\UserProfileEngagement")!)
            {
                Assert.Equal(0, scoobeKey.GetValue("ScoobeSystemSettingEnabled"));
            }

            using (RegistryKey runOnce = testHive.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce")!)
            {
                Assert.Null(runOnce.GetValue("TzSync"));
                Assert.Equal(@"C:\Program Files\App\keep.exe", runOnce.GetValue("KeepMe"));
            }

            using (RegistryKey runKey = testHive.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run")!)
            {
                Assert.Null(runKey.GetValue("SyncTimeZone"));
                Assert.Equal(@"C:\Program Files\App\other.exe", runKey.GetValue("OtherStartup"));
            }
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(hardeningTestBase, throwOnMissingSubKey: false);
        }
    }

    [Fact]
    public void GuestBackgroundHardeningIsIdempotentSpaceSafeAndDiscoversDynamicEdgeTargets()
    {
        string testRootKey = $@"Software\SandvisorBgHardeningTest_{Guid.NewGuid():N}";
        string edgeRootDir = Path.Combine(_tempRoot, "EdgeUpdateProbe");
        string edgeVersionDir = Path.Combine(edgeRootDir, "1.3.233.3");
        Directory.CreateDirectory(edgeVersionDir);

        string rootUpdaterExe = Path.Combine(edgeRootDir, "MicrosoftEdgeUpdate.exe");
        string versionUpdaterExe = Path.Combine(edgeVersionDir, "MicrosoftEdgeUpdate.exe");
        string versionCoreExe = Path.Combine(edgeVersionDir, "MicrosoftEdgeUpdateCore.exe");
        string unrelatedExe = Path.Combine(edgeVersionDir, "OtherTool.exe");
        File.WriteAllBytes(rootUpdaterExe, []);
        File.WriteAllBytes(versionUpdaterExe, []);
        File.WriteAllBytes(versionCoreExe, []);
        File.WriteAllBytes(unrelatedExe, []);

        try
        {
            using RegistryKey root = Registry.CurrentUser.CreateSubKey(testRootKey, writable: true)!;
            using RegistryKey machineHive = root.CreateSubKey("Machine", writable: true)!;
            using RegistryKey userHive = root.CreateSubKey("User", writable: true)!;

            // Seed one existing standard service, one legacy-disabled DoSvc, one per-user template service,
            // and one AutoLogger; intentionally omit others to verify OpenSubKey-only behavior never creates missing keys.
            using (RegistryKey svcKey = machineHive.CreateSubKey(
                GuestBackgroundOptimizationPolicy.ServicesSubKeyPrefix + "edgeupdate",
                writable: true)!)
            {
                svcKey.SetValue("Start", 2, RegistryValueKind.DWord);
            }

            using (RegistryKey doSvcKey = machineHive.CreateSubKey(
                GuestBackgroundOptimizationPolicy.ServicesSubKeyPrefix + "DoSvc",
                writable: true)!)
            {
                doSvcKey.SetValue("Start", 4, RegistryValueKind.DWord);
            }

            using (RegistryKey perUserSvcKey = machineHive.CreateSubKey(
                GuestBackgroundOptimizationPolicy.ServicesSubKeyPrefix + "CDPUserSvc",
                writable: true)!)
            {
                perUserSvcKey.SetValue("Start", 2, RegistryValueKind.DWord);
                perUserSvcKey.SetValue("UserServiceFlags", 3, RegistryValueKind.DWord);
            }

            using (RegistryKey autoLoggerKey = machineHive.CreateSubKey(
                GuestBackgroundOptimizationPolicy.AutoLoggerSubKeyPrefix + "AutoLogger-Diagtrack-Listener",
                writable: true)!)
            {
                autoLoggerKey.SetValue("Start", 1, RegistryValueKind.DWord);
            }

            // Seed Run/RunOnce/WOW6432Node entries including space-containing names and false-positive traps.
            using (RegistryKey runKey = machineHive.CreateSubKey(GuestBackgroundOptimizationPolicy.RunSubKey, writable: true)!)
            {
                runKey.SetValue(
                    "MicrosoftEdgeAutoLaunch_ABC123",
                    "\"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe\" --no-startup-window",
                    RegistryValueKind.String);
                runKey.SetValue(
                    "Microsoft Edge Update",
                    "\"C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe\" /c",
                    RegistryValueKind.String);
                runKey.SetValue(
                    "LedgerLive",
                    "\"C:\\Program Files\\Ledger Live\\Ledger Live.exe\"",
                    RegistryValueKind.String);
                runKey.SetValue(
                    "EdgeDB",
                    "\"C:\\Program Files\\EdgeDB\\edgedb-server.exe\"",
                    RegistryValueKind.String);
            }

            using (RegistryKey wowRunKey = machineHive.CreateSubKey(GuestBackgroundOptimizationPolicy.Wow64RunSubKey, writable: true)!)
            {
                wowRunKey.SetValue(
                    "OneDriveSetup",
                    @"C:\Windows\SysWOW64\OneDriveSetup.exe /thfirstsetup",
                    RegistryValueKind.String);
                wowRunKey.SetValue(
                    "My Custom Tool",
                    @"C:\Tools\custom.exe",
                    RegistryValueKind.String);
            }

            Assert.True(GuestBackgroundHardening.ApplyMachineHiveHardening(machineHive));

            // Representative ADMX-verified policies
            using (RegistryKey doKey = machineHive.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization")!)
            {
                Assert.Equal(99, doKey.GetValue("DODownloadMode"));
            }

            using (RegistryKey wuKey = machineHive.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate")!)
            {
                Assert.Equal(0, wuKey.GetValue("ManagePreviewBuildsPolicyValue"));
            }

            using (RegistryKey dcKey = machineHive.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\DataCollection")!)
            {
                Assert.Equal(0, dcKey.GetValue("AllowTelemetry"));
                Assert.Equal(1, dcKey.GetValue("DisableOneSettingsDownloads"));
            }

            using (RegistryKey edgeKey = machineHive.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Edge")!)
            {
                Assert.Equal(0, edgeKey.GetValue("ComponentUpdatesEnabled"));
                Assert.Equal(0, edgeKey.GetValue("Microsoft365CopilotChatIconEnabled"));
                Assert.Equal(0, edgeKey.GetValue("NewTabPageContentEnabled"));
            }

            using (RegistryKey edgeUpdateKey = machineHive.OpenSubKey(@"SOFTWARE\Policies\Microsoft\EdgeUpdate")!)
            {
                Assert.Equal(0, edgeUpdateKey.GetValue("UpdateDefault"));
            }

            // Existing services/AutoLoggers updated; missing keys untouched.
            using (RegistryKey svcKey = machineHive.OpenSubKey(GuestBackgroundOptimizationPolicy.ServicesSubKeyPrefix + "edgeupdate")!)
            {
                Assert.Equal(4, svcKey.GetValue("Start"));
            }

            // Legacy disabled DoSvc (Start=4) must be restored to Manual (Start=3) while DODownloadMode=99 stays intact.
            Assert.DoesNotContain("DoSvc", GuestBackgroundOptimizationPolicy.DisabledStandardServices, StringComparer.OrdinalIgnoreCase);
            Assert.Contains("DoSvc", GuestBackgroundOptimizationPolicy.RestoredManualServices, StringComparer.OrdinalIgnoreCase);
            Assert.True(GuestBackgroundOptimizationPolicy.CurrentBaselineRevision >= 6);
            var defaultUserHiveLines = new List<string>();
            GuestBackgroundOptimizationPolicy.AppendDefaultUserHiveCommands(
                defaultUserHiveLines,
                @"HKU\DefaultUserTmp",
                trimBackgroundServices: false);
            Assert.Contains(
                defaultUserHiveLines,
                line => line.Contains(GuestBackgroundOptimizationPolicy.UserExplorerAdvancedSubKey, StringComparison.OrdinalIgnoreCase)
                    && line.Contains(GuestBackgroundOptimizationPolicy.EnableSnapBarValueName, StringComparison.Ordinal));
            Assert.Contains(
                defaultUserHiveLines,
                line => line.Contains(GuestBackgroundOptimizationPolicy.UserExplorerAdvancedSubKey, StringComparison.OrdinalIgnoreCase)
                    && line.Contains(GuestBackgroundOptimizationPolicy.SnapAssistValueName, StringComparison.Ordinal));
            Assert.Contains(
                defaultUserHiveLines,
                line => line.Contains(GuestBackgroundOptimizationPolicy.UserExplorerAdvancedSubKey, StringComparison.OrdinalIgnoreCase)
                    && line.Contains(GuestBackgroundOptimizationPolicy.EnableSnapAssistFlyoutValueName, StringComparison.Ordinal));
            Assert.Contains(
                defaultUserHiveLines,
                line => line.Contains(GuestBackgroundOptimizationPolicy.UserCdpSubKey, StringComparison.OrdinalIgnoreCase)
                    && line.Contains(GuestBackgroundOptimizationPolicy.DragTrayEnabledValueName, StringComparison.Ordinal));
            Assert.DoesNotContain(
                defaultUserHiveLines,
                line => line.Contains("WindowArrangementActive", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(@"\Microsoft\Windows\Registry\rgnupdt-run", GuestBackgroundOptimizationPolicy.PreOobeScheduledTasks, StringComparer.OrdinalIgnoreCase);
            Assert.Contains(@"\Microsoft\Windows\Registry\rgnupdt-cleanup", GuestBackgroundOptimizationPolicy.PreOobeScheduledTasks, StringComparer.OrdinalIgnoreCase);
            Assert.Contains(@"\Microsoft\Windows\Registry\rgnupdt-run", GuestBackgroundOptimizationPolicy.DisabledScheduledTasks, StringComparer.OrdinalIgnoreCase);
            Assert.Contains(@"\Microsoft\Windows\Registry\rgnupdt-cleanup", GuestBackgroundOptimizationPolicy.DisabledScheduledTasks, StringComparer.OrdinalIgnoreCase);
            var provisioningLines = new List<string>();
            GuestBackgroundOptimizationPolicy.AppendProvisioningCommands(provisioningLines);
            Assert.Contains(
                provisioningLines,
                line => line.Contains(@"\Microsoft\Windows\Registry\rgnupdt-run", StringComparison.OrdinalIgnoreCase)
                    && line.Contains("/DISABLE", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(
                provisioningLines,
                line => line.Contains(@"\Microsoft\Windows\Registry\rgnupdt-cleanup", StringComparison.OrdinalIgnoreCase)
                    && line.Contains("/DISABLE", StringComparison.OrdinalIgnoreCase));
            using (RegistryKey doSvcKey = machineHive.OpenSubKey(GuestBackgroundOptimizationPolicy.ServicesSubKeyPrefix + "DoSvc")!)
            {
                Assert.Equal(3, doSvcKey.GetValue("Start"));
            }

            Assert.Null(machineHive.OpenSubKey(GuestBackgroundOptimizationPolicy.ServicesSubKeyPrefix + "MicrosoftEdgeElevationService"));

            using (RegistryKey perUserSvcKey = machineHive.OpenSubKey(GuestBackgroundOptimizationPolicy.ServicesSubKeyPrefix + "CDPUserSvc")!)
            {
                Assert.Equal(4, perUserSvcKey.GetValue("Start"));
                Assert.Equal(0, perUserSvcKey.GetValue("UserServiceFlags"));
            }

            Assert.Null(machineHive.OpenSubKey(GuestBackgroundOptimizationPolicy.ServicesSubKeyPrefix + "OneSyncSvc"));

            using (RegistryKey autoLoggerKey = machineHive.OpenSubKey(GuestBackgroundOptimizationPolicy.AutoLoggerSubKeyPrefix + "AutoLogger-Diagtrack-Listener")!)
            {
                Assert.Equal(0, autoLoggerKey.GetValue("Start"));
            }

            Assert.Null(machineHive.OpenSubKey(GuestBackgroundOptimizationPolicy.AutoLoggerSubKeyPrefix + "ReadyBoot"));

            // Space-safe narrow Run cleanup without false positives
            using (RegistryKey runKey = machineHive.OpenSubKey(GuestBackgroundOptimizationPolicy.RunSubKey)!)
            {
                Assert.Null(runKey.GetValue("MicrosoftEdgeAutoLaunch_ABC123"));
                Assert.Null(runKey.GetValue("Microsoft Edge Update"));
                Assert.Equal("\"C:\\Program Files\\Ledger Live\\Ledger Live.exe\"", runKey.GetValue("LedgerLive"));
                Assert.Equal("\"C:\\Program Files\\EdgeDB\\edgedb-server.exe\"", runKey.GetValue("EdgeDB"));
            }

            using (RegistryKey wowRunKey = machineHive.OpenSubKey(GuestBackgroundOptimizationPolicy.Wow64RunSubKey)!)
            {
                Assert.Null(wowRunKey.GetValue("OneDriveSetup"));
                Assert.Equal(@"C:\Tools\custom.exe", wowRunKey.GetValue("My Custom Tool"));
            }

            // Second machine pass must perform zero modifications.
            Assert.False(GuestBackgroundHardening.ApplyMachineHiveHardening(machineHive));

            // User hive hardening and idempotency
            using (RegistryKey userRun = userHive.CreateSubKey(GuestBackgroundOptimizationPolicy.UserRunSubKey, writable: true)!)
            {
                userRun.SetValue("OneDrive", @"%LocalAppData%\Microsoft\OneDrive\OneDrive.exe /background", RegistryValueKind.ExpandString);
                userRun.SetValue("UserKeepApp", @"C:\Users\App\keep.exe", RegistryValueKind.String);
            }

            Assert.True(GuestBackgroundHardening.ApplyUserHiveHardening(userHive, trimBackgroundServices: true, out bool railSnapOverlaysModified));
            Assert.True(railSnapOverlaysModified);

            using (RegistryKey advKey = userHive.OpenSubKey(GuestBackgroundOptimizationPolicy.UserExplorerAdvancedSubKey)!)
            {
                Assert.Equal(0, advKey.GetValue(GuestBackgroundOptimizationPolicy.EnableSnapBarValueName));
                Assert.Equal(0, advKey.GetValue(GuestBackgroundOptimizationPolicy.SnapAssistValueName));
                Assert.Equal(0, advKey.GetValue(GuestBackgroundOptimizationPolicy.EnableSnapAssistFlyoutValueName));
            }

            using (RegistryKey cdpKey = userHive.OpenSubKey(GuestBackgroundOptimizationPolicy.UserCdpSubKey)!)
            {
                Assert.Equal(0, cdpKey.GetValue(GuestBackgroundOptimizationPolicy.DragTrayEnabledValueName));
            }

            using (RegistryKey cdmKey = userHive.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager")!)
            {
                Assert.Equal(0, cdmKey.GetValue("SilentInstalledAppsEnabled"));
                Assert.Equal(0, cdmKey.GetValue("SubscribedContent-338388Enabled"));
            }

            using (RegistryKey userCloudKey = userHive.OpenSubKey(@"Software\Policies\Microsoft\Windows\CloudContent")!)
            {
                Assert.Equal(1, userCloudKey.GetValue("DisableWindowsSpotlightFeatures"));
            }

            using (RegistryKey pdeKey = userHive.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\CloudExperienceHost\Intent\PersonalDataExport")!)
            {
                Assert.Equal(2, pdeKey.GetValue("PDEShown"));
            }

            using (RegistryKey scoobeKey = userHive.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\UserProfileEngagement")!)
            {
                Assert.Equal(0, scoobeKey.GetValue("ScoobeSystemSettingEnabled"));
            }

            using (RegistryKey userRun = userHive.OpenSubKey(GuestBackgroundOptimizationPolicy.UserRunSubKey)!)
            {
                Assert.Null(userRun.GetValue("OneDrive"));
                Assert.Equal(@"C:\Users\App\keep.exe", userRun.GetValue("UserKeepApp"));
            }

            Assert.False(GuestBackgroundHardening.ApplyUserHiveHardening(userHive, trimBackgroundServices: true, out bool snapModifiedSecondPass));
            Assert.False(snapModifiedSecondPass);

            // TaskCache\Tree discovery for both static catalog tasks and dynamic root prefix tasks
            using (RegistryKey tree = machineHive.CreateSubKey(GuestBackgroundOptimizationPolicy.TaskCacheTreeSubKey, writable: true)!)
            {
                using (RegistryKey appraiser = tree.CreateSubKey(@"Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser", writable: true)!)
                {
                    appraiser.SetValue("Id", "{11111111-1111-1111-1111-111111111111}", RegistryValueKind.String);
                }

                using (tree.CreateSubKey(@"Microsoft\Windows\Defrag", writable: true)!)
                {
                    // Folder node without an Id value must not be treated as a task.
                }

                using (RegistryKey edgeCore = tree.CreateSubKey("MicrosoftEdgeUpdateTaskMachineCore{11B7-TEST}", writable: true)!)
                {
                    edgeCore.SetValue("Id", "{22222222-2222-2222-2222-222222222222}", RegistryValueKind.String);
                }

                using (RegistryKey edgeUa = tree.CreateSubKey("MicrosoftEdgeUpdateTaskMachineUA{ABCD-TEST}", writable: true)!)
                {
                    edgeUa.SetValue("Id", "{33333333-3333-3333-3333-333333333333}", RegistryValueKind.String);
                }

                using (RegistryKey oneDriveTask = tree.CreateSubKey("OneDrive Standalone Update Task-S-1-5-21-1001", writable: true)!)
                {
                    oneDriveTask.SetValue("Id", "{44444444-4444-4444-4444-444444444444}", RegistryValueKind.String);
                }

                using (RegistryKey unrelated = tree.CreateSubKey("CustomVendorBackup", writable: true)!)
                {
                    unrelated.SetValue("Id", "{55555555-5555-5555-5555-555555555555}", RegistryValueKind.String);
                }
            }

            IReadOnlyList<string> discoveredTasks = GuestBackgroundHardening.DiscoverPresentTargetScheduledTasks(
                machineHive,
                out bool treeReadable);
            Assert.True(treeReadable);
            Assert.Contains(@"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser", discoveredTasks);
            Assert.Contains(@"\MicrosoftEdgeUpdateTaskMachineCore{11B7-TEST}", discoveredTasks);
            Assert.Contains(@"\MicrosoftEdgeUpdateTaskMachineUA{ABCD-TEST}", discoveredTasks);
            Assert.Contains(@"\OneDrive Standalone Update Task-S-1-5-21-1001", discoveredTasks);
            Assert.DoesNotContain(@"\CustomVendorBackup", discoveredTasks);
            Assert.Equal(4, discoveredTasks.Count);
            // Dynamic EdgeUpdate/OneDrive updater tasks must be prioritized ahead of static Windows tasks.
            Assert.Equal(@"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser", discoveredTasks[^1]);

            // Dynamic EdgeUpdate binary discovery across root and versioned subdirectories
            IReadOnlyList<string> discoveredBinaries = GuestBackgroundHardening.DiscoverEdgeUpdateBinaries(
                [edgeRootDir, Path.Combine(_tempRoot, "DoesNotExist")]);
            Assert.Equal(3, discoveredBinaries.Count);
            Assert.Contains(rootUpdaterExe, discoveredBinaries);
            Assert.Contains(versionUpdaterExe, discoveredBinaries);
            Assert.Contains(versionCoreExe, discoveredBinaries);
            Assert.DoesNotContain(unrelatedExe, discoveredBinaries);

            // BaselineRevision read/write never synthesizes missing service keys
            Assert.Equal(0, GuestBackgroundHardening.ReadBaselineRevision(machineHive, "MissingSvc"));
            GuestBackgroundHardening.WriteBaselineRevision(machineHive, "MissingSvc", 1);
            Assert.Null(machineHive.OpenSubKey(GuestBackgroundOptimizationPolicy.ServicesSubKeyPrefix + "MissingSvc"));

            using (RegistryKey agentSvcKey = machineHive.CreateSubKey(GuestBackgroundOptimizationPolicy.ServicesSubKeyPrefix + "TestAgentSvc", writable: true)!)
            {
                agentSvcKey.SetValue(
                    "ImagePath",
                    $"\"{rootUpdaterExe}\" --service --service-name TestAgentSvc",
                    RegistryValueKind.ExpandString);
            }

            // One-shot --init-policy safety guard only permits execution for a registered service matching the current binary.
            Assert.True(GuestBackgroundHardening.IsRegisteredServiceForExecutable(machineHive, "TestAgentSvc", rootUpdaterExe));
            Assert.False(GuestBackgroundHardening.IsRegisteredServiceForExecutable(machineHive, "TestAgentSvc", versionCoreExe));
            Assert.False(GuestBackgroundHardening.IsRegisteredServiceForExecutable(machineHive, "MissingSvc", rootUpdaterExe));

            GuestAgentOptions initPolicyOptions = GuestAgentOptions.Parse(
                ["--init-policy", "--service-name", "TestAgentSvc"]);
            Assert.True(initPolicyOptions.InitPolicy);
            Assert.Equal("TestAgentSvc", initPolicyOptions.ServiceName);

            GuestBackgroundHardening.WriteBaselineRevision(machineHive, "TestAgentSvc", GuestBackgroundOptimizationPolicy.CurrentBaselineRevision);
            Assert.Equal(
                GuestBackgroundOptimizationPolicy.CurrentBaselineRevision,
                GuestBackgroundHardening.ReadBaselineRevision(machineHive, "TestAgentSvc"));

            // Anti-detection invariant: zero product-identifying tokens in guest-side names
            Assert.DoesNotContain("Sandvisor", GuestBackgroundOptimizationPolicy.EdgeUpdateFirewallRuleNamePrefix, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("Sandvisor", GuestBackgroundOptimizationPolicy.BaselineRevisionValueName, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(testRootKey, throwOnMissingSubKey: false);
        }
    }

    [Fact]
    public async Task GuestBackgroundTrimFlagWindowsSecurityPolicyAndLoopbackRpcWorkEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string testRootKey = $@"Software\SandvisorTest_{Guid.NewGuid():N}";
        try
        {
            using RegistryKey root = Registry.CurrentUser.CreateSubKey(testRootKey, writable: true)!;
            using RegistryKey machineHive = root.CreateSubKey("Machine", writable: true)!;
            using RegistryKey userHive = root.CreateSubKey("User", writable: true)!;

            // 1. BackgroundTrimEnabled defaults to true when absent (legacy v2 templates) and respects explicit 0.
            Assert.True(GuestBackgroundHardening.ReadBackgroundTrimEnabled(machineHive, "MissingSvc"));
            Assert.Null(machineHive.OpenSubKey(GuestBackgroundOptimizationPolicy.ServicesSubKeyPrefix + "MissingSvc"));

            using (RegistryKey paramKey = machineHive.CreateSubKey(
                GuestBackgroundOptimizationPolicy.ServicesSubKeyPrefix + "TestAgentSvc\\Parameters",
                writable: true)!)
            {
                paramKey.SetValue(GuestBackgroundOptimizationPolicy.BackgroundTrimEnabledValueName, 0, RegistryValueKind.DWord);
            }

            Assert.False(GuestBackgroundHardening.ReadBackgroundTrimEnabled(machineHive, "TestAgentSvc"));

            // Seed optional services, AutoLoggers, tasks, and Run entries that must stay untouched when trim is disabled.
            using (RegistryKey edgeSvc = machineHive.CreateSubKey(GuestBackgroundOptimizationPolicy.ServicesSubKeyPrefix + "edgeupdate", writable: true)!)
            {
                edgeSvc.SetValue("Start", 2, RegistryValueKind.DWord);
            }

            using (RegistryKey diagLogger = machineHive.CreateSubKey(GuestBackgroundOptimizationPolicy.AutoLoggerSubKeyPrefix + "AutoLogger-Diagtrack-Listener", writable: true)!)
            {
                diagLogger.SetValue("Start", 1, RegistryValueKind.DWord);
            }

            using (RegistryKey userRun = userHive.CreateSubKey(GuestBackgroundOptimizationPolicy.UserRunSubKey, writable: true)!)
            {
                userRun.SetValue("OneDrive", @"%LocalAppData%\Microsoft\OneDrive\OneDrive.exe /background", RegistryValueKind.ExpandString);
            }

            using (RegistryKey tree = machineHive.CreateSubKey(GuestBackgroundOptimizationPolicy.TaskCacheTreeSubKey, writable: true)!)
            {
                using (RegistryKey rgnRun = tree.CreateSubKey(@"Microsoft\Windows\Registry\rgnupdt-run", writable: true)!)
                {
                    rgnRun.SetValue("Id", "{10000000-0000-0000-0000-000000000001}", RegistryValueKind.String);
                }

                using (RegistryKey appraiser = tree.CreateSubKey(@"Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser", writable: true)!)
                {
                    appraiser.SetValue("Id", "{10000000-0000-0000-0000-000000000002}", RegistryValueKind.String);
                }

                using (RegistryKey edgeTask = tree.CreateSubKey("MicrosoftEdgeUpdateTaskMachineCore{AABB}", writable: true)!)
                {
                    edgeTask.SetValue("Id", "{10000000-0000-0000-0000-000000000003}", RegistryValueKind.String);
                }
            }

            Assert.True(GuestBackgroundHardening.ApplyMachineHiveHardening(machineHive, trimBackgroundServices: false));
            Assert.False(GuestBackgroundHardening.ApplyMachineHiveHardening(machineHive, trimBackgroundServices: false));

            // Core session policies are applied, while optional telemetry/Edge/service/AutoLogger trims are skipped.
            using (RegistryKey winlogon = machineHive.OpenSubKey(GuestBackgroundOptimizationPolicy.SystemPoliciesSubKey)!)
            {
                Assert.Equal(0, winlogon.GetValue("EnableFirstLogonAnimation"));
                Assert.Equal(1, winlogon.GetValue("DisableAutomaticRestartSignOn"));
            }

            Assert.Null(machineHive.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\DataCollection"));
            Assert.Null(machineHive.OpenSubKey(@"SOFTWARE\Policies\Microsoft\EdgeUpdate"));
            using (RegistryKey edgeSvcAfter = machineHive.OpenSubKey(GuestBackgroundOptimizationPolicy.ServicesSubKeyPrefix + "edgeupdate")!)
            {
                Assert.Equal(2, edgeSvcAfter.GetValue("Start"));
            }

            using (RegistryKey diagLoggerAfter = machineHive.OpenSubKey(GuestBackgroundOptimizationPolicy.AutoLoggerSubKeyPrefix + "AutoLogger-Diagtrack-Listener")!)
            {
                Assert.Equal(1, diagLoggerAfter.GetValue("Start"));
            }

            IReadOnlyList<string> coreOnlyTasks = GuestBackgroundHardening.DiscoverPresentTargetScheduledTasks(
                machineHive,
                out bool treeReadable,
                trimBackgroundServices: false);
            Assert.True(treeReadable);
            Assert.Equal([@"\Microsoft\Windows\Registry\rgnupdt-run"], coreOnlyTasks);

            Assert.True(GuestBackgroundHardening.ApplyUserHiveHardening(userHive, trimBackgroundServices: false, out bool coreSnapOverlaysModified));
            Assert.True(coreSnapOverlaysModified);
            Assert.False(GuestBackgroundHardening.ApplyUserHiveHardening(userHive, trimBackgroundServices: false, out bool coreSnapOverlaysSecondPass));
            Assert.False(coreSnapOverlaysSecondPass);
            using (RegistryKey advKey = userHive.OpenSubKey(GuestBackgroundOptimizationPolicy.UserExplorerAdvancedSubKey)!)
            {
                Assert.Equal(0, advKey.GetValue(GuestBackgroundOptimizationPolicy.EnableSnapBarValueName));
                Assert.Equal(0, advKey.GetValue(GuestBackgroundOptimizationPolicy.SnapAssistValueName));
                Assert.Equal(0, advKey.GetValue(GuestBackgroundOptimizationPolicy.EnableSnapAssistFlyoutValueName));
            }

            using (RegistryKey cdpKey = userHive.OpenSubKey(GuestBackgroundOptimizationPolicy.UserCdpSubKey)!)
            {
                Assert.Equal(0, cdpKey.GetValue(GuestBackgroundOptimizationPolicy.DragTrayEnabledValueName));
            }

            // Updating only DragTrayEnabled does not signal a ShellAppRuntime Snap-flag restart.
            using (RegistryKey cdpWriteKey = userHive.OpenSubKey(GuestBackgroundOptimizationPolicy.UserCdpSubKey, writable: true)!)
            {
                cdpWriteKey.SetValue(GuestBackgroundOptimizationPolicy.DragTrayEnabledValueName, 1, RegistryValueKind.DWord);
            }

            Assert.True(GuestBackgroundHardening.ApplyUserHiveHardening(userHive, trimBackgroundServices: false, out bool snapChangedOnDragTrayOnly));
            Assert.False(snapChangedOnDragTrayOnly);
            using (RegistryKey userRunAfter = userHive.OpenSubKey(GuestBackgroundOptimizationPolicy.UserRunSubKey)!)
            {
                Assert.NotNull(userRunAfter.GetValue("OneDrive"));
            }

            // 2. Dynamic Windows Security policy toggle (SmartScreen + Defender) and TamperProtection detection.
            using (RegistryKey features = machineHive.CreateSubKey(GuestBackgroundOptimizationPolicy.DefenderFeaturesSubKey, writable: true)!)
            {
                features.SetValue(GuestBackgroundOptimizationPolicy.TamperProtectionValueName, 5, RegistryValueKind.DWord);
            }

            Assert.True(GuestBackgroundHardening.IsTamperProtectionActive(machineHive));
            GuestBackgroundHardening.WindowsSecurityPolicyApplyResult disableResult = GuestBackgroundHardening.ApplyWindowsSecurityPolicyToHives(
                machineHive,
                userHive,
                disableWindowsSecurity: true);
            Assert.True(disableResult.Modified);
            Assert.True(disableResult.TamperProtectionActive);

            using (RegistryKey sysKey = machineHive.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\System")!)
            {
                Assert.Equal(0, sysKey.GetValue("EnableSmartScreen"));
            }

            using (RegistryKey explorerKey = machineHive.OpenSubKey(GuestBackgroundOptimizationPolicy.ExplorerSubKey)!)
            {
                Assert.Equal("Off", explorerKey.GetValue(GuestBackgroundOptimizationPolicy.ExplorerSmartScreenEnabledValueName));
            }

            using (RegistryKey rtpKey = machineHive.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection")!)
            {
                Assert.Equal(1, rtpKey.GetValue("DisableRealtimeMonitoring"));
                Assert.Equal(1, rtpKey.GetValue("DisableBehaviorMonitoring"));
                Assert.Equal(1, rtpKey.GetValue("DisableIOAVProtection"));
                Assert.Equal(1, rtpKey.GetValue("DisableScriptScanning"));
            }

            using (RegistryKey appHostKey = userHive.OpenSubKey(GuestBackgroundOptimizationPolicy.UserAppHostSubKey)!)
            {
                Assert.Equal(0, appHostKey.GetValue(GuestBackgroundOptimizationPolicy.AppHostEnableWebContentEvaluationValueName));
            }

            // Second disable call is idempotent.
            Assert.False(GuestBackgroundHardening.ApplyWindowsSecurityPolicyToHives(
                machineHive,
                userHive,
                disableWindowsSecurity: true).Modified);

            // Unlock TamperProtection (= 4) as clean template creation does, then re-enable Windows Security.
            using (RegistryKey features = machineHive.CreateSubKey(GuestBackgroundOptimizationPolicy.DefenderFeaturesSubKey, writable: true)!)
            {
                features.SetValue(
                    GuestBackgroundOptimizationPolicy.TamperProtectionValueName,
                    unchecked((int)GuestBackgroundOptimizationPolicy.TamperProtectionDisabledValue),
                    RegistryValueKind.DWord);
            }

            Assert.False(GuestBackgroundHardening.IsTamperProtectionActive(machineHive));
            GuestBackgroundHardening.WindowsSecurityPolicyApplyResult restoreResult = GuestBackgroundHardening.ApplyWindowsSecurityPolicyToHives(
                machineHive,
                userHive,
                disableWindowsSecurity: false);
            Assert.True(restoreResult.Modified);
            Assert.False(restoreResult.TamperProtectionActive);

            using (RegistryKey sysKey = machineHive.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\System")!)
            {
                Assert.Null(sysKey.GetValue("EnableSmartScreen"));
            }

            using (RegistryKey explorerKey = machineHive.OpenSubKey(GuestBackgroundOptimizationPolicy.ExplorerSubKey)!)
            {
                Assert.Equal("Warn", explorerKey.GetValue(GuestBackgroundOptimizationPolicy.ExplorerSmartScreenEnabledValueName));
            }

            using (RegistryKey rtpKey = machineHive.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection")!)
            {
                Assert.Null(rtpKey.GetValue("DisableRealtimeMonitoring"));
            }

            using (RegistryKey appHostKey = userHive.OpenSubKey(GuestBackgroundOptimizationPolicy.UserAppHostSubKey)!)
            {
                Assert.Equal(1, appHostKey.GetValue(GuestBackgroundOptimizationPolicy.AppHostEnableWebContentEvaluationValueName));
            }

            Assert.False(GuestBackgroundHardening.ApplyWindowsSecurityPolicyToHives(
                machineHive,
                userHive,
                disableWindowsSecurity: false).Modified);

            // Defender local preference drift detection avoids spawning PowerShell on clean defaults,
            // yet detects stuck local disable=1 overrides so true->false re-enable self-heals.
            Assert.False(GuestBackgroundHardening.HasDefenderRealtimePreferenceDrift(machineHive, disableWindowsSecurity: false));
            Assert.True(GuestBackgroundHardening.HasDefenderRealtimePreferenceDrift(machineHive, disableWindowsSecurity: true));
            using (RegistryKey localRtp = machineHive.CreateSubKey(GuestBackgroundOptimizationPolicy.DefenderLocalRealTimeSubKey, writable: true)!)
            {
                localRtp.SetValue("DisableRealtimeMonitoring", 1, RegistryValueKind.DWord);
                localRtp.SetValue("DisableBehaviorMonitoring", 1, RegistryValueKind.DWord);
                localRtp.SetValue("DisableIOAVProtection", 1, RegistryValueKind.DWord);
                localRtp.SetValue("DisableScriptScanning", 1, RegistryValueKind.DWord);
            }

            Assert.False(GuestBackgroundHardening.HasDefenderRealtimePreferenceDrift(machineHive, disableWindowsSecurity: true));
            Assert.True(GuestBackgroundHardening.HasDefenderRealtimePreferenceDrift(machineHive, disableWindowsSecurity: false));

            // 3. Real TCP loopback GuestControlServer RPC dispatch for ConfigureWindowsSecurityPolicy.
            await using var mountManager = new Plan9MountManager(startWinFspDispatcher: false);
            await using GuestControlServer server = GuestControlServer.CreateForTcpLoopback(
                listenPort: 0,
                mountManager: mountManager,
                ownsMountManager: false,
                launchProcessesWithoutWindow: true);
            server.Start();

            using var client = new TcpClient { NoDelay = true };
            await client.ConnectAsync(IPAddress.Loopback, server.LocalListenPort!.Value, ct);
            NetworkStream stream = client.GetStream();

            GuestControlResponse missingParamResp = await SendControlRequestAsync(
                stream,
                new GuestControlRequest("winsec-missing", GuestControlCommands.ConfigureWindowsSecurityPolicy),
                ct);
            Assert.False(missingParamResp.Success);
            Assert.Contains("DisableWindowsSecurity", missingParamResp.ErrorMessage, StringComparison.Ordinal);

            GuestControlResponse validResp = await SendControlRequestAsync(
                stream,
                new GuestControlRequest(
                    "winsec-on",
                    GuestControlCommands.ConfigureWindowsSecurityPolicy,
                    DisableWindowsSecurity: true),
                ct);
            Assert.True(validResp.Success, validResp.ErrorMessage);
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(testRootKey, throwOnMissingSubKey: false);
        }
    }

    [Fact]
    public void KernelTelemetryWinFspMountPrefixNormalizationAndUnregisterWorkEndToEnd()
    {
        var boundaryMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [@"\Device\HarddiskVolume1"] = "C:",
            [@"\Device\HarddiskVolume10"] = "D:",
        };
        Assert.Equal(
            @"D:\sub\app.exe",
            KernelTelemetryCollector.NormalizeDevicePath(@"\Device\HarddiskVolume10\sub\app.exe", boundaryMap));

        using var telemetry = new KernelTelemetryCollector(enableEtwSession: false);
        const string VolumeDevicePrefix = @"\Device\Volume{11111111-2222-3333-4444-555555555555}";
        const string ShareMountPoint = @"C:\Shared\Incoming";

        telemetry.RegisterMountPointMapping(VolumeDevicePrefix, ShareMountPoint);

        Assert.Equal(
            @"C:\Shared\Incoming\rufus-4.15.exe",
            telemetry.NormalizeDevicePath($@"{VolumeDevicePrefix}\rufus-4.15.exe"));

        telemetry.AddWatchedLaunchPaths([@"C:\Shared\Incoming\rufus-4.15.exe"]);
        telemetry.RecordProcessStart(
            processId: 706_101,
            parentProcessId: 701_001,
            rawImagePath: $@"{VolumeDevicePrefix}\rufus-4.15.exe");

        Assert.True(telemetry.IsPidTracked(706_101));
        GuestTelemetryBatch batch = telemetry.DrainOrGetSince(0);
        TelemetryProcessRecord matchedProcess = Assert.Single(batch.Processes, p => p.ProcessId == 706_101);
        Assert.Equal("rufus-4.15.exe", matchedProcess.ImageName);
        Assert.Equal(@"C:\Shared\Incoming\rufus-4.15.exe", matchedProcess.ImagePath);

        string liveDir = Path.Combine(_tempRoot, "live-mount-probe");
        Directory.CreateDirectory(liveDir);
        telemetry.RegisterLiveMountPoint(liveDir);

        telemetry.UnregisterMountPoint(ShareMountPoint);
        Assert.Equal(
            $@"{VolumeDevicePrefix}\rufus-4.15.exe",
            telemetry.NormalizeDevicePath($@"{VolumeDevicePrefix}\rufus-4.15.exe"));
    }

    [Fact]
    public void GuestSystemNativeCommandLineQueryAndNonExecutableRootProtectionWorkEndToEnd()
    {
        string? currentCmdLine = GuestSystemNative.TryQueryProcessCommandLine(Environment.ProcessId);
        Assert.False(string.IsNullOrWhiteSpace(currentCmdLine));

        using var telemetry = new KernelTelemetryCollector(enableEtwSession: false);
        string cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        using var childTracker = new ProcessTreeJobTracker(killOnClose: true);
        int childPid = GuestProcessStarter.LaunchAndTrackWithExplorerParent(
            childTracker,
            cmdPath,
            arguments: "/c ping -n 30 127.0.0.1 >nul",
            workingDirectory: null,
            spoofExplorerParent: false,
            createNoWindow: true);

        try
        {
            string? childCmdLine = GuestSystemNative.TryQueryProcessCommandLine(childPid);
            Assert.False(string.IsNullOrWhiteSpace(childCmdLine));
            Assert.Contains("/c", childCmdLine, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("ping", childCmdLine, StringComparison.OrdinalIgnoreCase);

            // Passing a non-executable .msi/.bat FilePath must NOT overwrite real live cmd.exe image metadata.
            telemetry.RegisterTrackedRootProcess(
                childPid,
                imagePath: @"C:\SandvisorShares\Incoming\installer.msi",
                commandLine: "/i installer.msi");

            GuestTelemetryBatch batch = telemetry.DrainOrGetSince(0);
            TelemetryProcessRecord liveRecord = Assert.Single(batch.Processes, p => p.ProcessId == childPid);
            Assert.Equal("cmd.exe", liveRecord.ImageName, StringComparer.OrdinalIgnoreCase);
            Assert.NotNull(liveRecord.ImagePath);
            Assert.EndsWith(@"\cmd.exe", liveRecord.ImagePath, StringComparison.OrdinalIgnoreCase);

            // Existing prior ETW metadata is also preserved when a non-executable path is supplied.
            const int syntheticBatPid = 1_906_200;
            telemetry.RecordProcessStart(syntheticBatPid, 1000, @"C:\Windows\System32\cmd.exe", @"/c ""C:\drop\run.bat""");
            telemetry.RegisterTrackedRootProcess(syntheticBatPid, @"C:\drop\run.bat");

            GuestTelemetryBatch afterBatch = telemetry.DrainOrGetSince(0);
            TelemetryProcessRecord batRecord = Assert.Single(afterBatch.Processes, p => p.ProcessId == syntheticBatPid);
            Assert.Equal("cmd.exe", batRecord.ImageName, StringComparer.OrdinalIgnoreCase);
            Assert.NotNull(batRecord.ImagePath);
            Assert.Equal(@"C:\Windows\System32\cmd.exe", batRecord.ImagePath, StringComparer.OrdinalIgnoreCase);

            // Pending document-open activation matches default associated handler without file path on CLI.
            string? associatedTxtExe = GuestSystemNative.TryResolveAssociatedExecutable(".txt");
            if (!string.IsNullOrWhiteSpace(associatedTxtExe) && Path.IsPathRooted(associatedTxtExe))
            {
                telemetry.AddWatchedLaunchPaths([@"C:\SandvisorShares\Incoming\readme.txt"]);
                const int syntheticTxtPid = 1_906_204;
                telemetry.RecordProcessStart(syntheticTxtPid, 1000, associatedTxtExe, "-Embedding");
                Assert.True(telemetry.IsPidTracked(syntheticTxtPid));
            }
        }
        finally
        {
            childTracker.TerminateAll();
        }
    }

    [Fact]
    public void FileChangesAreReportedForHardLinksAndForProcessesThatHaveJustEnded()
    {
        const int WriterPid = 900_940;
        const ulong FirstKey = 0x0001_0000_0000_0200ul;
        const ulong SecondKey = FirstKey + 8ul;
        const ushort Write = 16;
        const ushort DeletePath = 26;
        const ushort SetLinkPath = 28;
        const ushort CreateNewFile = 30;
        const string Source = @"C:\Temp\x.exe";
        const string Link = @"C:\Windows\System32\x.exe";
        const string Late = @"C:\Windows\System32\late.exe";
        const string AgentFile = @"C:\ProgramData\Contoso\Agent\agent.dll";

        foreach (bool isIdReusedByTrackedProcess in new[] { false, true })
        {
            using var collector = new KernelTelemetryCollector(enableEtwSession: false);
            collector.SetTelemetryEnabled(true);
            collector.ConfigureReverseMonitoringIdentity(
                serviceName: "SysDispBroker112233",
                railTrackerPipeName: "nt.broker.1122334455",
                agentDirectory: @"C:\ProgramData\Contoso\Agent",
                guestVpnDirectory: null,
                winFspInstallDirectory: null);
            DateTimeOffset beforeStart = DateTimeOffset.UtcNow;
            Start(FirstKey, @"C:\Tools\writer.exe", isTracked: true);

            // The new name is reported, and the file keeps the one it was opened with.
            Report(CreateNewFile, FirstKey, EtwTestPayloads.CreateNewFile(0x10ul, Source));
            Report(SetLinkPath, FirstKey, EtwTestPayloads.ChangeFileName(0x10ul, Link));
            Report(Write, FirstKey, EtwTestPayloads.WriteFile(0x10ul, 64u));
            Assert.Equal(
                [("Created", Source, "writer.exe"), ("Created", Link, "writer.exe"), ("Modified", Source, "writer.exe")],
                Files(FirstKey));

            // The stop is read before the last changes, and then another process gets the same ID.
            collector.RecordProcessStop(WriterPid, exitCode: 0, processStartKey: FirstKey);
            Report(CreateNewFile, FirstKey, EtwTestPayloads.CreateNewFile(0x20ul, Late));
            Start(SecondKey, @"C:\Tools\other.exe", isIdReusedByTrackedProcess);
            Report(Write, FirstKey, EtwTestPayloads.WriteFile(0x20ul, 64u));
            Report(DeletePath, FirstKey, EtwTestPayloads.ChangeFileName(0x30ul, AgentFile));
            Report(CreateNewFile, SecondKey, EtwTestPayloads.CreateNewFile(0x40ul, @"C:\Temp\other.txt"));

            Assert.Equal(
                [("Created", Late, "writer.exe"), ("Modified", Late, "writer.exe"), ("Deleted", AgentFile, "writer.exe")],
                Files(FirstKey).Skip(3));
            Assert.Equal(isIdReusedByTrackedProcess ? [("Created", @"C:\Temp\other.txt", "other.exe")] : [], Files(SecondKey));
            GuestTelemetryBatch batch = collector.DrainOrGetSince(0);
            Assert.Equal(isIdReusedByTrackedProcess ? 7 : 6, batch.Files.Count);
            TelemetrySecuritySignal signal = Assert.Single(
                batch.SecuritySignals ?? [], static s => s.SignalCode == "AgentPipeOrPathProbed");
            Assert.Equal((FirstKey, "writer.exe"), (signal.ProcessStartKey, signal.ProcessName));
            Assert.Null(batch.CategoryDropDelta);

            // Both have ended, and still each change is known to be from one of them, or from a process before them that
            // is not tracked.
            collector.RecordProcessStop(WriterPid, exitCode: 0, processStartKey: SecondKey);
            Report(CreateNewFile, FirstKey, EtwTestPayloads.CreateNewFile(0x48ul, @"C:\Temp\last.txt"));
            Report(CreateNewFile, FirstKey - 8ul, EtwTestPayloads.CreateNewFile(0x49ul, @"C:\Temp\before.txt"), beforeStart);
            GuestTelemetryBatch afterBoth = collector.DrainOrGetSince(0);
            Assert.Equal(("Created", @"C:\Temp\last.txt", "writer.exe"), Files(FirstKey).Last());
            Assert.Equal(batch.Files.Count + 1, afterBoth.Files.Count);
            Assert.Null(afterBoth.CategoryDropDelta);

            // A change that cannot be told to be from either of them is counted as lost.
            Report(CreateNewFile, 0ul, EtwTestPayloads.CreateNewFile(0x50ul, @"C:\Windows\System32\lost.exe"), beforeStart);
            Assert.Equal(1L, collector.DrainOrGetSince(0).CategoryDropDelta?.FileMutationDropped);

            // A process that ends at once is known without a start key. The next one with its ID is not tracked, so
            // nothing is lost when that one changes files.
            const int ProbePid = WriterPid + 4;
            const ulong NextKey = SecondKey + 8ul;
            collector.RegisterTrackedRootProcess(ProbePid, @"C:\Windows\System32\cmd.exe", "cmd.exe");
            collector.RecordProcessStop(ProbePid, exitCode: 0);
            collector.RecordProcessStart(
                ProbePid, parentProcessId: 0, @"C:\Tools\next.exe", commandLine: null, processStartKey: NextKey);
            Report(CreateNewFile, NextKey, EtwTestPayloads.CreateNewFile(0x60ul, @"C:\Temp\next.txt"), pid: ProbePid);
            Assert.Equal(1L, collector.DrainOrGetSince(0).CategoryDropDelta?.FileMutationDropped);
            Report(CreateNewFile, NextKey - 1ul, EtwTestPayloads.CreateNewFile(0x70ul, @"C:\Temp\cmd.txt"), beforeStart, ProbePid);
            Assert.Equal(2L, collector.DrainOrGetSince(0).CategoryDropDelta?.FileMutationDropped);

            void Start(ulong startKey, string imagePath, bool isTracked)
            {
                if (isTracked)
                {
                    collector.RegisterTrackedRootProcess(WriterPid, imagePath, Path.GetFileName(imagePath));
                }

                collector.RecordProcessStart(
                    WriterPid, parentProcessId: 0, imagePath, commandLine: null, processStartKey: startKey);
            }

            void Report(ushort eventId, ulong startKey, byte[] payload, DateTimeOffset? at = null, int pid = WriterPid) =>
                collector.HandleKernelFileEvent(
                    eventId, version: 1, pid, startKey, pointerSize: 8, payload, (at ?? DateTimeOffset.UtcNow).ToFileTime());

            IEnumerable<(string Action, string Path, string? ProcessName)> Files(ulong startKey) =>
                collector.DrainOrGetSince(0).Files
                    .Where(file => file.ProcessStartKey == startKey)
                    .Select(static file => (file.Action, file.Path, file.ProcessName));
        }
    }

    [Fact]
    public void RegistryChangesAndScriptsAreReportedForProcessesThatHaveJustEnded()
    {
        const int ToolPid = 900_941;
        const ulong FirstKey = 0x0001_0000_0000_0210ul;
        const ulong SecondKey = FirstKey + 8ul;
        const ushort CreateKey = 1;
        const ushort DeleteKey = 3;
        const ushort SetValue = 5;
        const ushort DeleteValue = 6;
        const string RunKey = @"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        const string ToolKey = @"\REGISTRY\MACHINE\SOFTWARE\Contoso\Tool";
        const string AgentKey = @"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\SysDispBroker112233";

        foreach (bool isIdReusedByTrackedProcess in new[] { false, true })
        {
            using var collector = new KernelTelemetryCollector(enableEtwSession: false);
            collector.SetTelemetryEnabled(true);
            collector.ConfigureReverseMonitoringIdentity(
                serviceName: "SysDispBroker112233",
                railTrackerPipeName: "nt.broker.1122334455",
                agentDirectory: @"C:\ProgramData\Contoso\Agent",
                guestVpnDirectory: null,
                winFspInstallDirectory: null);
            DateTimeOffset beforeStart = DateTimeOffset.UtcNow;

            // A tool that ends at once: all it did is read after its stop, some of it after its ID went to another one.
            Start(FirstKey, @"C:\Windows\System32\reg.exe", isTracked: true);
            collector.RecordProcessStop(ToolPid, exitCode: 0, processStartKey: FirstKey);
            Report(SetValue, FirstKey, EtwTestPayloads.SetValueKey(RunKey, "Updater", type: 1u, sizeBytes: 64u));
            collector.HandlePowerShellScriptBlockEvent(
                isCore: false,
                eventId: 4104,
                ToolPid,
                FirstKey,
                EtwTestPayloads.ScriptBlock("Get-Item example", "script-1"),
                DateTimeOffset.UtcNow.ToFileTime());
            Start(SecondKey, @"C:\Tools\other.exe", isIdReusedByTrackedProcess);
            Report(CreateKey, FirstKey, EtwTestPayloads.OpenKey(ToolKey));
            Report(DeleteValue, FirstKey, EtwTestPayloads.DeleteValueKey(RunKey, "Old"));
            Report(DeleteKey, FirstKey, EtwTestPayloads.ChangeKey(ToolKey));
            if (isIdReusedByTrackedProcess)
            {
                Report(SetValue, FirstKey, EtwTestPayloads.SetValueKey(AgentKey, "Start"));
            }
            else
            {
                Report(CreateKey, FirstKey, EtwTestPayloads.OpenKey(AgentKey + @"\Performance"));
            }

            Report(SetValue, SecondKey, EtwTestPayloads.SetValueKey(ToolKey, "Other"));

            GuestTelemetryBatch batch = collector.DrainOrGetSince(0);
            Assert.Equal(
                [
                    ("SetValue", "Updater"), ("CreateKey", null), ("DeleteValue", "Old"), ("DeleteKey", null),
                    isIdReusedByTrackedProcess ? ("SetValue", "Start") : ("CreateKey", null),
                ],
                batch.Registry.Where(static change => change.ProcessStartKey == FirstKey && change.ProcessName == "reg.exe")
                    .Select(static change => (change.Action, change.ValueName)));
            Assert.Equal(isIdReusedByTrackedProcess ? 6 : 5, batch.Registry.Count);
            TelemetryScriptBlobEvent script = Assert.Single(batch.ScriptBlobs ?? []);
            Assert.Equal((FirstKey, "reg.exe"), (script.ProcessStartKey, script.ProcessName));
            TelemetrySecuritySignal signal = Assert.Single(
                batch.SecuritySignals ?? [], static s => s.SignalCode == "AgentOrEtwRegistryTamperProbe");
            Assert.Equal((FirstKey, "reg.exe"), (signal.ProcessStartKey, signal.ProcessName));
            Assert.Null(batch.CategoryDropDelta);

            // A change that cannot be told to be from either of them is counted as lost.
            collector.RecordProcessStop(ToolPid, exitCode: 0, processStartKey: SecondKey);
            Report(SetValue, 0ul, EtwTestPayloads.SetValueKey(ToolKey, "Lost"), beforeStart);
            Assert.Equal(1L, collector.DrainOrGetSince(0).CategoryDropDelta?.RegistryDropped);

            void Start(ulong startKey, string imagePath, bool isTracked)
            {
                if (isTracked)
                {
                    collector.RegisterTrackedRootProcess(ToolPid, imagePath, Path.GetFileName(imagePath));
                }

                collector.RecordProcessStart(
                    ToolPid, parentProcessId: 0, imagePath, commandLine: null, processStartKey: startKey);
            }

            void Report(ushort eventId, ulong startKey, byte[] payload, DateTimeOffset? at = null)
            {
                Assert.True(collector.IsBulkEventWanted(ToolPid));
                collector.HandleKernelRegistryEvent(
                    eventId, ToolPid, startKey, pointerSize: 8, payload, (at ?? DateTimeOffset.UtcNow).ToFileTime());
            }
        }
    }

    [Fact]
    public void WhatAProgramOfTheAgentDidBeforeItEndedIsReportedLater()
    {
        // The agent knows of the end of the programs it runs at once. Every event about such a short program, its start
        // included, arrives after that.
        const int ChildPid = 900_948;
        const ushort SetValue = 5;
        string cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        collector.SetTelemetryEnabled(true);
        using Process program = StartWaitingSort(cmdPath);
        try
        {
            ulong startKey = ApiHookInjector.TryQueryProcessStartKey(program.Handle);
            collector.RegisterTrackedRootProcess(program.Id, cmdPath, "cmd.exe /c example", isHeadlessExec: true, suppressLateAttach: true);
            collector.MarkHeadlessExecProcessExited(program.Id, exitCode: 0);

            collector.RecordProcessStart(program.Id, Environment.ProcessId, cmdPath, commandLine: null, processStartKey: startKey);
            collector.RecordProcessStart(
                ChildPid, program.Id, @"C:\Tools\child.exe", commandLine: null, processStartKey: startKey + 1ul, parentProcessStartKey: startKey);
            // The child is known, and it still belongs to a command that the sandbox does not wait for.
            Assert.True(collector.IsPidTracked(ChildPid));
            Assert.Equal(0, collector.ActiveNonExecTrackedProcessCount);

            Assert.True(collector.IsBulkEventWanted(program.Id));
            collector.HandleKernelRegistryEvent(
                SetValue,
                program.Id,
                startKey,
                pointerSize: 8,
                EtwTestPayloads.SetValueKey(@"\REGISTRY\MACHINE\SOFTWARE\Contoso\Tool", "Example"),
                DateTimeOffset.UtcNow.ToFileTime());
            collector.RecordFileEvent("Created", @"C:\Data\example.txt", program.Id, headerStartKey: startKey);
            collector.RecordProcessStop(program.Id, exitCode: 0, processStartKey: startKey);

            GuestTelemetryBatch batch = collector.DrainOrGetSince(0);
            Assert.Equal((startKey, "cmd.exe"), (Assert.Single(batch.Registry).ProcessStartKey, batch.Registry[0].ProcessName));
            Assert.Equal((startKey, "cmd.exe"), (Assert.Single(batch.Files).ProcessStartKey, batch.Files[0].ProcessName));
            Assert.Null(batch.CategoryDropDelta);
            TelemetryProcessRecord root = Assert.Single(batch.Processes, record => record.ProcessId == program.Id);
            Assert.Equal((startKey, false, "cmd.exe /c example"), (root.ProcessStartKey, root.IsAlive, root.CommandLine));
        }
        finally
        {
            program.Kill(entireProcessTree: true);
        }
    }

    [Fact]
    public void WrittenRegistryValuesAreReadBackOnlyWhereARuleLooksAtThem()
    {
        const int WriterPid = 900_945;
        const ulong WriterKey = 0x0001_0000_0000_0240ul;
        const ushort SetValue = 5;
        const uint String = 1u;
        const uint Dword = 4u;
        const string Command = @"wscript.exe //B C:\Users\Public\update.vbs";
        string testRoot = $@"Software\SandvisorTest\RegistryValues_{Guid.NewGuid():N}";
        string kernelRoot = $@"\REGISTRY\USER\{WindowsIdentity.GetCurrent().User!.Value}\{testRoot}";
        const string RunKey = @"Microsoft\Windows\CurrentVersion\Run";
        const string WinlogonKey = @"Microsoft\Windows NT\CurrentVersion\Winlogon";
        const string DotNetKey = @"Microsoft\.NETFramework";

        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        collector.SetTelemetryEnabled(true);
        collector.RegisterTrackedRootProcess(WriterPid, @"C:\Tools\writer.exe", "writer.exe");
        collector.RecordProcessStart(
            WriterPid, parentProcessId: 0, @"C:\Tools\writer.exe", commandLine: null, processStartKey: WriterKey);
        try
        {
            using (RegistryKey run = Registry.CurrentUser.CreateSubKey($@"{testRoot}\{RunKey}", writable: true))
            using (RegistryKey winlogon = Registry.CurrentUser.CreateSubKey($@"{testRoot}\{WinlogonKey}", writable: true))
            using (RegistryKey dotNet = Registry.CurrentUser.CreateSubKey($@"{testRoot}\{DotNetKey}", writable: true))
            {
                dotNet.SetValue("ETWEnabled", 0, RegistryValueKind.DWord);
                run.SetValue("Updater", Command, RegistryValueKind.String);
                run.SetValue("Flag", 1, RegistryValueKind.DWord);
                winlogon.SetValue("DefaultPassword", "example", RegistryValueKind.String);
            }

            uint commandBytes = (uint)((Command.Length + 1) * sizeof(char));
            Report(RunKey, "Updater", String, commandBytes);
            Report(RunKey, "Flag", Dword, sizeof(uint));

            // Written again with other content since then, gone, and of no interest to any rule.
            Report(RunKey, "Updater", String, commandBytes - sizeof(char));
            Report(RunKey, "Flag", String, sizeof(uint));
            Report(RunKey, "Removed", String, commandBytes);
            Report(WinlogonKey, "DefaultPassword", String, 16u);

            // The collector itself looks for .NET programs that are kept from reporting what they do.
            Report(DotNetKey, "ETWEnabled", Dword, sizeof(uint));

            GuestTelemetryBatch batch = collector.DrainOrGetSince(0);
            Assert.Equal(
                [
                    ("Updater", Command), ("Flag", "0x00000001 (1)"), ("Updater", null), ("Flag", null), ("Removed", null),
                    ("DefaultPassword", null), ("ETWEnabled", "0x00000000 (0)"),
                ],
                batch.Registry.Select(static written => (written.ValueName, written.ValueData)));
            TelemetrySecuritySignal signal = Assert.Single(batch.SecuritySignals ?? []);
            Assert.Equal(("DotNetEtwTampered", WriterKey), (signal.SignalCode, signal.ProcessStartKey));
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(testRoot, throwOnMissingSubKey: false);
        }

        void Report(string key, string valueName, uint type, uint sizeBytes) =>
            collector.HandleKernelRegistryEvent(
                SetValue,
                WriterPid,
                WriterKey,
                pointerSize: 8,
                EtwTestPayloads.SetValueKey($@"{kernelRoot}\{key}", valueName, type: type, sizeBytes: sizeBytes),
                DateTimeOffset.UtcNow.ToFileTime());
    }

    [Fact]
    public async Task LongTextsOfAProgramNeverMakeABatchTooLargeToSend()
    {
        const int WriterPid = 900_946;
        const ulong WriterKey = 0x0001_0000_0000_0241ul;
        const int Values = 1_000;
        const int Files = 200;
        const int Children = 200;
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        collector.SetTelemetryEnabled(true);
        collector.RegisterTrackedRootProcess(WriterPid, @"C:\Tools\writer.exe", "writer.exe");
        collector.RecordProcessStart(
            WriterPid, parentProcessId: 0, @"C:\Tools\writer.exe", commandLine: null, processStartKey: WriterKey);

        // Characters that take three bytes each and that do not compress.
        var random = new Random(1);
        string Text(int length) => string.Create(length, random, static (span, source) =>
        {
            foreach (ref char character in span)
            {
                character = (char)source.Next(0x4E00, 0x9FFF);
            }
        });
        for (int i = 0; i < Values; i++)
        {
            collector.RecordRegistryEvent(
                "SetValue", @"HKCU\Software\Policies\Example", $"v{i}", Text(4_096), WriterPid, headerStartKey: WriterKey);
        }

        for (int i = 0; i < Files; i++)
        {
            collector.RecordFileEvent("Create", $@"C:\Data\{Text(30_000)}", WriterPid, headerStartKey: WriterKey);
        }

        for (int i = 1; i <= Children; i++)
        {
            collector.RecordProcessStart(
                WriterPid + i, WriterPid, @"C:\Tools\child.exe", commandLine: Text(30_000), processStartKey: WriterKey + (ulong)i);
        }

        // What has to reach the host in spite of all that.
        const string Tampering = "AgentOrEtwRegistryTamperProbe";
        collector.HandleKernelRegistryEvent(
            5,
            WriterPid,
            WriterKey,
            pointerSize: 8,
            EtwTestPayloads.SetValueKey(@"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Control\WMI\Autologger\Example", "Start"),
            DateTimeOffset.UtcNow.ToFileTime());

        GuestTelemetryBatch polled = collector.DrainOrGetSince(0);
        using (var wire = new MemoryStream())
        {
            await IpcFraming.SendAsync(
                wire,
                new GuestControlResponse("poll", Success: true, Telemetry: polled),
                SandvisorIpcJsonContext.Default.GuestControlResponse,
                ct);
        }

        List<TelemetryRegistryEvent> registry = [];
        List<TelemetryFileEvent> files = [];
        List<string> signals = [];
        int processes = 0;
        long eventSequence = 0;
        long signalSequence = 0;
        long? processRevision = null;
        while (collector.TryBuildStreamBatch(
            eventSequence,
            signalSequence,
            processRevision,
            criticalOnly: false,
            agentInstanceId: null,
            maxEventsPerFrame: 1_000,
            out GuestTelemetryBatch? batch,
            out TelemetryStreamBatchFlags flags,
            out eventSequence,
            out signalSequence,
            out processRevision,
            out _))
        {
            using var wire = new MemoryStream();
            await TelemetryStreamProtocol.WriteFrameAsync(
                wire, new TelemetryStreamFrame(TelemetryStreamFrameKind.Batch, flags, Batch: batch), ct);
            wire.Position = 0;
            GuestTelemetryBatch received = (await TelemetryStreamProtocol.ReadFrameAsync(wire, ct))!.Batch!;
            registry.AddRange(received.Registry);
            files.AddRange(received.Files);
            processes = Math.Max(processes, received.Processes.Count);
            signals.AddRange(received.SecuritySignals?.Select(static signal => signal.SignalCode) ?? []);
            collector.AcknowledgeStreamEvents(eventSequence, signalSequence);
        }

        Assert.Equal(Enumerable.Range(0, Values).Select(static i => $"v{i}"), registry.Take(Values).Select(static written => written.ValueName));
        Assert.All(registry.Take(Values), static written => Assert.Equal(4_096, written.ValueData!.Length));
        Assert.Equal(Files, files.Count);
        Assert.Equal(Children + 1, processes);
        Assert.Contains(Tampering, signals);
    }

    [Fact]
    public void EveryRegistryValueThatARuleLooksIntoIsReadBack()
    {
        int looks = 0;
        List<string> notReadBack = [];
        foreach (RulePackDescriptor pack in BuiltInRulePackRegistry.AllDescriptors)
        {
            using Stream stream = typeof(BuiltInRulePackRegistry).Assembly.GetManifestResourceStream(pack.ResourceName)!;
            using JsonDocument document = JsonDocument.Parse(stream);
            foreach (JsonElement rule in document.RootElement.GetProperty("rules").EnumerateArray())
            {
                foreach (JsonElement step in Objects(rule).Where(static o =>
                    o.TryGetProperty("event", out JsonElement name) && Literals(name).Contains("registry.set")))
                {
                    if (!Conditions(step, "data").Any())
                    {
                        continue;
                    }

                    string[] keys = [.. Conditions(step, "key").SelectMany(Literals)];
                    string[] valueNames = [.. Conditions(step, "value").SelectMany(Literals).DefaultIfEmpty("AnyName")];
                    Assert.NotEmpty(keys);
                    if (Array.Exists(keys, static key => key.StartsWith("HK", StringComparison.Ordinal)))
                    {
                        // The other parts only narrow down the key that is written in full.
                        keys = Array.FindAll(keys, static key => key.StartsWith("HK", StringComparison.Ordinal));
                    }

                    foreach (string key in keys)
                    {
                        looks++;
                        notReadBack.AddRange(valueNames
                            .Where(valueName => !KernelTelemetryCollector.IsInspectedRegistryValue(key, valueName))
                            .Select(valueName => $"{rule.GetProperty("id").GetString()}: {key} -> {valueName}"));
                    }
                }
            }
        }

        Assert.True(notReadBack.Count == 0, string.Join(Environment.NewLine, notReadBack));
        Assert.True(looks > 40, $"Only {looks} looks into registry values were found in the rules.");

        static IEnumerable<JsonElement> Objects(JsonElement element) =>
            element.ValueKind switch
            {
                JsonValueKind.Object => element.EnumerateObject().SelectMany(static p => Objects(p.Value)).Prepend(element),
                JsonValueKind.Array => element.EnumerateArray().SelectMany(Objects),
                _ => [],
            };

        // A condition is written as "field|operator": value or as { "field": ..., "op": ..., "value": ... }, and a
        // pattern only narrows down a key or a name that another condition gives.
        static IEnumerable<JsonElement> Conditions(JsonElement step, string field) =>
            Objects(step).SelectMany(o => o.TryGetProperty("field", out JsonElement name)
                ? name.GetString() != field || (field != "data" && o.GetProperty("op").GetString() == "regex") ? []
                    : [o.TryGetProperty("value", out JsonElement value) ? value : default]
                : o.EnumerateObject().Where(p => p.Name.Split('|')[0] == field).Select(static p => p.Value));

        static IEnumerable<string> Literals(JsonElement element) =>
            element.ValueKind switch
            {
                JsonValueKind.String => [element.GetString()!],
                JsonValueKind.Array => element.EnumerateArray().SelectMany(Literals),
                _ => [],
            };
    }

    [Fact]
    public void ScriptTextLosesItsCommentsButNothingThatPowerShellRuns()
    {
        const int ScriptPid = 900_950;
        const string Payload = "IEX $payload";
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        collector.SetTelemetryEnabled(true);
        collector.RegisterTrackedRootProcess(ScriptPid, @"C:\Tools\powershell.exe", "powershell.exe");
        List<(string Script, string? Expected)> scripts = [];

        // An ordinary script is compacted whatever line ends it has.
        const string Script =
            "# Copies the files (it's needed)\r\n\r\nfunction Copy-All { # all of them\r\n    Copy-Item  'a #1'  C:\\b\r\n}\r\n"
            + "<# more\r\n text #> $x = @'\r\nit's #1\r\n'@ # done\r\nCopy-All";
        const string Compacted = "function Copy-All {\nCopy-Item 'a #1' C:\\b\n}\n$x = @'\nit's #1\n'@\nCopy-All";
        foreach (string lineEnd in new[] { "\r\n", "\n", "\r" })
        {
            // The same text is recorded only once, so each variant gets a line of its own.
            string last = $"\nWrite-Host {scripts.Count}";
            scripts.Add((Script.Replace("\r\n", lineEnd, StringComparison.Ordinal) + last, Compacted + last));
        }

        scripts.Add(("#" + new string('A', 20_000) + "\r" + Payload, Payload));

        // PowerShell sees no comment around the payload in any of these.
        string[] tricks =
        [
            "echo a#b; IEX $payload",
            "echo a` #b; IEX $payload",
            "echo ${a}#b; IEX $payload",
            "echo ${#a}; IEX $payload",
            "echo a$(1)#b; IEX $payload",
            "b$(# );IEX $payload",
            "b\"$( #IEX $payload\n)\"",
            "echo \"$(1 #(\n)\" #b\n)\"; IEX $payload",
            "cmd --% # | IEX $payload",
            "cmd -`-% # | IEX $payload",
            "$x=<#'#>1; $y=' #'; IEX $payload",
            "$a#'\n$y=' #'; IEX $payload",
            "$x = @'\rit's #1\r'@; IEX $payload",
            "$x = @\"\na`\n\"@ #b\n\"@; IEX $payload",
            "echo -x`\"|#\"; IEX $payload",
            "echo -x`'|#'; IEX $payload",
        ];
        scripts.AddRange(tricks.Select(static trick => (trick, (string?)null)));
        for (int i = 0; i < scripts.Count; i++)
        {
            Report(EtwTestPayloads.ScriptBlock(scripts[i].Script, $"script-{i}"));
        }

        // Without its first part, the text may start inside a string.
        const string LostStart = "script-without-start";
        Report(EtwTestPayloads.ScriptBlock(" #1'; IEX $payload", LostStart, messageNumber: 2, messageTotal: 4));
        Report(EtwTestPayloads.ScriptBlock(new string('b', 30_000), LostStart, messageNumber: 3, messageTotal: 4));
        Report(EtwTestPayloads.ScriptBlock(new string('b', 40_000), LostStart, messageNumber: 4, messageTotal: 4));

        Dictionary<string, string> recorded = [];
        GuestTelemetryBatch page = collector.DrainOrGetSince(0);
        while (page.ScriptBlobs is { Count: > 0 } blobs)
        {
            foreach (TelemetryScriptBlobEvent blob in blobs)
            {
                recorded.Add(blob.ScriptId!, blob.Content);
            }

            page = collector.DrainOrGetSince(page.LastSequence);
        }

        for (int i = 0; i < scripts.Count; i++)
        {
            (string script, string? expected) = scripts[i];
            string text = recorded[$"script-{i}"];
            Assert.True(
                expected is null ? text.Contains(Payload, StringComparison.Ordinal) : text == expected,
                $"{script[..Math.Min(script.Length, 200)]} became {text}");
        }

        Assert.Contains(Payload, recorded[LostStart], StringComparison.Ordinal);

        void Report(byte[] payload) =>
            collector.HandlePowerShellScriptBlockEvent(
                isCore: false, eventId: 4104, ScriptPid, headerStartKey: 0ul, payload, DateTime.UtcNow.ToFileTimeUtc());
    }

    [Fact]
    public async Task KernelTelemetryPidReusePruningEvictionAndStaleParentCleanupWorkEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");

        // 1. PruneExitedTrackedProcessesLocked clears _trackedPids/_trackedPidSet so reused PIDs are not hijacked.
        using (var telemetry = new KernelTelemetryCollector(enableEtwSession: false))
        {
            using var fastTracker = new ProcessTreeJobTracker(killOnClose: true);
            int exitedPid = GuestProcessStarter.LaunchAndTrackWithExplorerParent(
                fastTracker,
                cmdPath,
                arguments: "/c exit 0",
                workingDirectory: null,
                spoofExplorerParent: false,
                createNoWindow: true);

            await fastTracker.WaitForAllProcessesExitedAsync(TimeSpan.Zero, ct)
                .WaitAsync(TimeSpan.FromSeconds(5), ct);

            telemetry.RegisterTrackedRootProcess(exitedPid, cmdPath, "/c exit 0");
            telemetry.RecordProcessStart(exitedPid, 1000, cmdPath, "/c exit 0");

            GuestTelemetryBatch prunedBatch = telemetry.DrainOrGetSince(0);
            Assert.Contains(prunedBatch.Processes, p => p.ProcessId == exitedPid && !p.IsAlive);
            Assert.False(telemetry.IsPidTracked(exitedPid));

            telemetry.RecordProcessStart(exitedPid, 1000, @"C:\Windows\System32\unrelated.exe");
            Assert.False(telemetry.IsPidTracked(exitedPid));
        }

        // 2. Reused PID promoted after RecordProcessStop starts fresh (IsAlive=true, no stale ExitCode/children).
        using (var telemetry = new KernelTelemetryCollector(enableEtwSession: false))
        {
            using var liveTracker = new ProcessTreeJobTracker(killOnClose: true);
            int reusedLivePid = GuestProcessStarter.LaunchAndTrackWithExplorerParent(
                liveTracker,
                cmdPath,
                arguments: "/c ping -n 30 127.0.0.1 >nul",
                workingDirectory: null,
                spoofExplorerParent: false,
                createNoWindow: true);

            try
            {
                // Old untracked process with child link 6302 stops before PID reuse.
                telemetry.RecordProcessStart(reusedLivePid, 1000, @"C:\old\legacy-app.exe", "--old");
                telemetry.RecordProcessStart(6302, reusedLivePid, @"C:\old\stale-child.exe");
                telemetry.RecordProcessStop(reusedLivePid, exitCode: 42);
                Assert.False(telemetry.IsPidTracked(reusedLivePid));

                // Also verify tracked process stopped via RecordProcessStop cannot be hijacked and leaves fresh root clean.
                telemetry.AddWatchedLaunchPaths([@"C:\old\watched-legacy.exe"]);
                telemetry.RecordProcessStart(reusedLivePid, 1000, @"C:\old\watched-legacy.exe", "--watched");
                telemetry.RecordProcessStop(reusedLivePid, exitCode: 7);
                Assert.False(telemetry.IsPidTracked(reusedLivePid));

                // Promote the live reused PID as a fresh tracked root; stale old-app metadata & child must be purged.
                telemetry.RegisterTrackedRootProcess(reusedLivePid, imagePath: null, commandLine: "--fresh");

                GuestTelemetryBatch batch = telemetry.DrainOrGetSince(0);
                TelemetryProcessRecord freshRecord = Assert.Single(batch.Processes, p => p.ProcessId == reusedLivePid);
                Assert.True(freshRecord.IsAlive);
                Assert.Null(freshRecord.ExitCode);
                Assert.Null(freshRecord.ExitedAtUtc);
                Assert.Equal("cmd.exe", freshRecord.ImageName, StringComparer.OrdinalIgnoreCase);
                Assert.Equal("--fresh", freshRecord.CommandLine);
                Assert.DoesNotContain(batch.Processes, p => p.ProcessId == 6302);
            }
            finally
            {
                liveTracker.TerminateAll();
            }
        }

        // 3. Eviction prefers exited processes and purges all tracking sets so reused PID cannot be hijacked.
        using (var telemetry = new KernelTelemetryCollector(enableEtwSession: false))
        {
            telemetry.AddWatchedLaunchPaths([@"C:\EvictScope\"]);
            DateTimeOffset baseTime = DateTimeOffset.UtcNow.AddMinutes(-10);

            telemetry.RecordProcessStart(7000, 1000, @"C:\EvictScope\alive.exe", startedAtUtc: baseTime);
            telemetry.RecordProcessStart(7001, 1000, @"C:\EvictScope\exited.exe", startedAtUtc: baseTime.AddSeconds(1));
            telemetry.RecordProcessStop(7001, exitCode: 0, exitedAtUtc: baseTime.AddSeconds(2));

            for (int pid = 7002; pid <= 9000; pid++)
            {
                telemetry.RecordProcessStart(
                    pid,
                    1000,
                    @"C:\EvictScope\worker.exe",
                    startedAtUtc: baseTime.AddSeconds(2 + pid - 7000));
            }

            Assert.False(telemetry.IsPidTracked(7001));
            telemetry.RecordProcessStart(7001, 1000, @"C:\Windows\System32\unrelated.exe");
            Assert.False(telemetry.IsPidTracked(7001));
        }
    }

    [Fact]
    public async Task GuestProcessStarterSystemHostResolutionEtwFailureAndControlServerCleanupWorkEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. System shell host paths resolve to rooted System32 executables (no bare filenames).
        string batHost = GuestProcessStarter.ResolveSystemShellHostPath(".bat");
        string cmdHost = GuestProcessStarter.ResolveSystemShellHostPath(".cmd");
        string msiHost = GuestProcessStarter.ResolveSystemShellHostPath(".msi");
        string ps1Host = GuestProcessStarter.ResolveSystemShellHostPath(".ps1");

        Assert.Equal(Path.Combine(Environment.SystemDirectory, "cmd.exe"), batHost, StringComparer.OrdinalIgnoreCase);
        Assert.Equal(Path.Combine(Environment.SystemDirectory, "cmd.exe"), cmdHost, StringComparer.OrdinalIgnoreCase);
        Assert.Equal(Path.Combine(Environment.SystemDirectory, "msiexec.exe"), msiHost, StringComparer.OrdinalIgnoreCase);
        Assert.Equal(
            Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
            ps1Host,
            StringComparer.OrdinalIgnoreCase);

        // 2. Transient/invalid ETW start failure leaves IsStarted=false and IsEtwSessionActive=false without wedging.
        // Leading NUL marshals as an empty LPCWSTR to StartTraceW, deterministically returning ERROR_INVALID_NAME even when elevated.
        const string invalidSessionName = "\0invalid-etw-session";
        using (var failedEtw = new KernelTelemetryCollector(sessionName: invalidSessionName, enableEtwSession: true))
        {
            failedEtw.Start();
            Assert.False(failedEtw.IsStarted);
            Assert.False(failedEtw.IsEtwSessionActive);

            failedEtw.SetTelemetryEnabled(true);
            Assert.False(failedEtw.IsStarted);
            Assert.False(failedEtw.IsEtwSessionActive);
        }

        // 3. GuestControlServer LaunchProcess retiredTracker cleanup on LaunchTarget failure & directory Explorer tracking.
        string railPipeName = $"Sandvisor.TestCleanupRail.{Guid.NewGuid():N}";
        using var telemetry = new KernelTelemetryCollector(enableEtwSession: false);
        await using var mountManager = new Plan9MountManager(startWinFspDispatcher: false);
        await using GuestControlServer server = GuestControlServer.CreateForTcpLoopback(
            listenPort: 0,
            mountManager: mountManager,
            ownsMountManager: false,
            railTrackerPipeName: railPipeName,
            telemetryCollector: telemetry,
            ownsTelemetryCollector: false,
            launchProcessesWithoutWindow: true);
        server.Start();

        using var client = new TcpClient { NoDelay = true };
        await client.ConnectAsync(IPAddress.Loopback, server.LocalListenPort!.Value, ct);
        NetworkStream stream = client.GetStream();

        string cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        GuestControlResponse firstLaunch = await SendControlRequestAsync(
            stream,
            new GuestControlRequest(
                "cleanup-launch-1",
                GuestControlCommands.LaunchProcess,
                ExecutablePath: cmdPath,
                Arguments: "/c exit 0",
                GracePeriodSeconds: 0),
            ct);
        Assert.True(firstLaunch.Success);

        bool exited = false;
        for (int attempt = 0; attempt < 40; attempt++)
        {
            GuestControlResponse activeResp = await SendControlRequestAsync(
                stream,
                new GuestControlRequest($"cleanup-poll-{attempt}", GuestControlCommands.GetActiveProcesses),
                ct);
            if (activeResp.ProcessTreeExited == true)
            {
                exited = true;
                break;
            }

            await Task.Delay(50, ct);
        }

        Assert.True(exited);

        string missingExePath = Path.Combine(_tempRoot, "does-not-exist.exe");
        GuestControlResponse failedLaunch = await SendControlRequestAsync(
            stream,
            new GuestControlRequest("cleanup-launch-fail", GuestControlCommands.LaunchProcess, ExecutablePath: missingExePath),
            ct);
        Assert.False(failedLaunch.Success);

        GuestControlResponse recoveryLaunch = await SendControlRequestAsync(
            stream,
            new GuestControlRequest(
                "cleanup-launch-2",
                GuestControlCommands.LaunchProcess,
                ExecutablePath: cmdPath,
                Arguments: "/c exit 0",
                GracePeriodSeconds: 0),
            ct);
        Assert.True(recoveryLaunch.Success);

        // Directory target reported via RAIL tracker registers Explorer PID rather than tracked root.
        using var explorerSimTracker = new ProcessTreeJobTracker(killOnClose: true);
        int simDirPid = GuestProcessStarter.LaunchAndTrackWithExplorerParent(
            explorerSimTracker,
            cmdPath,
            arguments: "/c ping -n 30 127.0.0.1 >nul",
            workingDirectory: null,
            spoofExplorerParent: false,
            createNoWindow: true);
        try
        {
            using var railPipe = new System.IO.Pipes.NamedPipeClientStream(
                ".",
                railPipeName,
                System.IO.Pipes.PipeDirection.InOut,
                System.IO.Pipes.PipeOptions.Asynchronous,
                TokenImpersonationLevel.Identification);
            await railPipe.ConnectAsync(3000, ct);

            await IpcFraming.SendAsync(
                railPipe,
                new RailTrackerMessage(
                    Action: RailTrackerActions.Start,
                    SessionId: "dir-launch-sess",
                    ProcessId: simDirPid,
                    ActiveProcessCount: 1,
                    TargetPath: _tempRoot),
                RailTrackerJsonContext.Default.RailTrackerMessage,
                ct);
            RailTrackerAck? startAck = await IpcFraming.ReceiveAsync(
                railPipe,
                RailTrackerJsonContext.Default.RailTrackerAck,
                ct);
            Assert.NotNull(startAck);
            Assert.True(startAck.Success);
            Assert.False(telemetry.IsPidTracked(simDirPid));
        }
        finally
        {
            explorerSimTracker.TerminateAll();
        }
    }

    [Fact]
    public void Plan9WinFspMountManagerBuffersReparseCleanupAndAbiOffsetsWorkCorrectly()
    {
        // 1. Verify 64-bit WinFsp FSP_FILE_SYSTEM header ABI offsets against winfsp.h.
        if (nint.Size == 8)
        {
            Assert.Equal(8, Marshal.OffsetOf<WinFspNative.FspFileSystemHeader>(nameof(WinFspNative.FspFileSystemHeader.UserContext)));
            Assert.Equal(16, Marshal.OffsetOf<WinFspNative.FspFileSystemHeader>(nameof(WinFspNative.FspFileSystemHeader.VolumeName)));
            Assert.Equal(528, Marshal.OffsetOf<WinFspNative.FspFileSystemHeader>(nameof(WinFspNative.FspFileSystemHeader.VolumeHandle)));
        }

        // 2. Verify MOUNTMGR_TARGET_NAME and MOUNTMGR_MOUNT_POINT query input layouts.
        const string DeviceName = @"\Device\Volume{11111111-2222-3333-4444-555555555555}";
        byte[] targetBuf = Plan9WinFspHost.BuildMountMgrTargetNameBuffer(DeviceName);
        ushort expectedByteLen = checked((ushort)(DeviceName.Length * sizeof(char)));
        Assert.Equal(sizeof(ushort) + expectedByteLen, targetBuf.Length);
        Assert.Equal(expectedByteLen, BinaryPrimitives.ReadUInt16LittleEndian(targetBuf.AsSpan(0, 2)));
        Assert.Equal(DeviceName, Encoding.Unicode.GetString(targetBuf, 2, expectedByteLen));

        byte[] queryBuf = Plan9WinFspHost.BuildMountMgrQueryPointsInputBuffer(DeviceName);
        Assert.Equal(24 + expectedByteLen, queryBuf.Length);
        Assert.Equal(24u, BinaryPrimitives.ReadUInt32LittleEndian(queryBuf.AsSpan(16, 4)));
        Assert.Equal(expectedByteLen, BinaryPrimitives.ReadUInt16LittleEndian(queryBuf.AsSpan(20, 2)));
        Assert.Equal(DeviceName, Encoding.Unicode.GetString(queryBuf, 24, expectedByteLen));

        // 3. Verify MOUNTMGR_MOUNT_POINTS parser selects canonical \??\Volume{GUID} among multiple entries.
        const string DriveLink = @"\DosDevices\Z:";
        const string VolumeLink = @"\??\Volume{abcdef01-2345-6789-abcd-ef0123456789}";
        byte[] driveBytes = Encoding.Unicode.GetBytes(DriveLink);
        byte[] volBytes = Encoding.Unicode.GetBytes(VolumeLink);
        int stringsStart = 8 + (2 * 24);
        byte[] mountPointsBuf = new byte[stringsStart + driveBytes.Length + volBytes.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(mountPointsBuf.AsSpan(0, 4), (uint)mountPointsBuf.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(mountPointsBuf.AsSpan(4, 4), 2u);
        // Entry 0: \DosDevices\Z:
        BinaryPrimitives.WriteUInt32LittleEndian(mountPointsBuf.AsSpan(8, 4), (uint)stringsStart);
        BinaryPrimitives.WriteUInt16LittleEndian(mountPointsBuf.AsSpan(12, 2), (ushort)driveBytes.Length);
        // Entry 1: \??\Volume{...}
        BinaryPrimitives.WriteUInt32LittleEndian(mountPointsBuf.AsSpan(32, 4), (uint)(stringsStart + driveBytes.Length));
        BinaryPrimitives.WriteUInt16LittleEndian(mountPointsBuf.AsSpan(36, 2), (ushort)volBytes.Length);
        driveBytes.CopyTo(mountPointsBuf, stringsStart);
        volBytes.CopyTo(mountPointsBuf, stringsStart + driveBytes.Length);

        Assert.True(Plan9WinFspHost.TryParseMountMgrVolumeGuidPath(mountPointsBuf, out string parsedGuidPath));
        Assert.Equal(@"\\?\Volume{abcdef01-2345-6789-abcd-ef0123456789}\", parsedGuidPath);
        Assert.False(Plan9WinFspHost.TryParseMountMgrVolumeGuidPath(mountPointsBuf.AsSpan(0, 8), out _));

        // 4. Verify PrepareMountPointDirectoryForMountMgr clears a real NTFS junction without deleting target files.
        string targetDir = Path.Combine(_tempRoot, "junction-target");
        Directory.CreateDirectory(targetDir);
        string sentinelFile = Path.Combine(targetDir, "keep.txt");
        File.WriteAllText(sentinelFile, "do-not-delete");

        string junctionDir = Path.Combine(_tempRoot, "shares", "Incoming");
        Directory.CreateDirectory(Path.GetDirectoryName(junctionDir)!);
        using (var mklink = Process.Start(new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe"),
            Arguments = $"/c mklink /J \"{junctionDir}\" \"{targetDir}\"",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        }))
        {
            Assert.NotNull(mklink);
            mklink.WaitForExit(5000);
            Assert.Equal(0, mklink.ExitCode);
        }

        Assert.True((File.GetAttributes(junctionDir) & FileAttributes.ReparsePoint) != 0);

        Plan9WinFspHost.PrepareMountPointDirectoryForMountMgr(junctionDir);

        Assert.True(Directory.Exists(junctionDir));
        Assert.Equal(0, (int)(File.GetAttributes(junctionDir) & FileAttributes.ReparsePoint));
        Assert.Empty(Directory.EnumerateFileSystemEntries(junctionDir));
        Assert.True(File.Exists(sentinelFile));
    }

    [Fact]
    public async Task RailPreLaunchHoldsSessionDuringUacWaitAndTearsDownOnLaunchFailure()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string pipeName = $"Sandvisor.Test.RailUac.{Guid.NewGuid():N}";

        await using var server = GuestControlServer.CreateForTcpLoopback(
            listenPort: 0,
            railTrackerPipeName: pipeName);
        server.Start();

        // 1. PreLaunch holds an active interactive session while a blocking UAC consent dialog is open.
        using (var preLaunchPipe = new System.IO.Pipes.NamedPipeClientStream(
            ".",
            pipeName,
            System.IO.Pipes.PipeDirection.InOut,
            System.IO.Pipes.PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification))
        {
            await preLaunchPipe.ConnectAsync(3000, ct);
            await IpcFraming.SendAsync(
                preLaunchPipe,
                new RailTrackerMessage(
                    Action: RailTrackerActions.PreLaunch,
                    SessionId: "uac-wait-sess",
                    ProcessId: 0,
                    ActiveProcessCount: 0,
                    GracePeriodSeconds: 0,
                    TargetPath: @"C:\SandvisorShares\Incoming\rufus-4.15.exe"),
                RailTrackerJsonContext.Default.RailTrackerMessage,
                ct);
            RailTrackerAck? preAck = await IpcFraming.ReceiveAsync(
                preLaunchPipe,
                RailTrackerJsonContext.Default.RailTrackerAck,
                ct);
            Assert.NotNull(preAck);
            Assert.True(preAck.Success);

            GuestControlResponse duringWait = await server.HandleRequestAsync(
                new GuestControlRequest("active-during-uac", GuestControlCommands.GetActiveProcesses),
                ct);
            Assert.True(duringWait.Success);
            Assert.Equal(1, duringWait.ActiveProcessCount);
            Assert.False(duringWait.ProcessTreeExited);
        }

        // 2. When LaunchTarget throws (e.g. UAC declined -> ERROR_CANCELLED), RailProcessLauncher notifies Exited
        //    so a cold sandbox transitions to ProcessTreeExited=true instead of staying orphaned.
        string missingExe = Path.Combine(_tempRoot, "missing-uac-app.exe");
        string diagLog = Path.Combine(_tempRoot, "rail-uac-fail.log");
        int exitCode = await RailProcessLauncher.RunAsync(
            new RailExecOptions(
                ExecutablePath: missingExe,
                FilePath: null,
                WorkingDirectory: _tempRoot,
                Arguments: null,
                PipeName: pipeName,
                GracePeriodSeconds: 0,
                DiagnosticLogPath: diagLog,
                MonitorInteractiveDesktopWindows: false,
                CreateNoWindow: true),
            ct);

        Assert.Equal(1, exitCode);
        Assert.True(File.Exists(diagLog));

        GuestControlResponse? finalStatus = null;
        for (int i = 0; i < 40; i++)
        {
            finalStatus = await server.HandleRequestAsync(
                new GuestControlRequest($"active-after-fail-{i}", GuestControlCommands.GetActiveProcesses),
                ct);
            if (finalStatus.ProcessTreeExited == true)
            {
                break;
            }

            await Task.Delay(50, ct);
        }

        Assert.NotNull(finalStatus);
        Assert.True(finalStatus.Success);
        Assert.Equal(0, finalStatus.ActiveProcessCount);
        Assert.True(finalStatus.ProcessTreeExited);

        // Part 3: Continuous disconnected WTS session reaps an otherwise-orphaned --rail-exec process cleanly.
        string cmdExe = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        int disconnectedExit = await RailProcessLauncher.RunAsync(
            new RailExecOptions(
                ExecutablePath: cmdExe,
                FilePath: null,
                WorkingDirectory: _tempRoot,
                Arguments: "/c ping -n 20 127.0.0.1 >nul",
                PipeName: pipeName,
                GracePeriodSeconds: 0,
                MonitorInteractiveDesktopWindows: false,
                CustomUserWindowCounter: static () => 1,
                DisconnectedSessionGraceMs: 400,
                CustomSessionDisconnectedCheck: static () => true,
                CreateNoWindow: true),
            ct);

        Assert.Equal(0, disconnectedExit);

        GuestControlResponse? postDisconnectStatus = null;
        for (int i = 0; i < 40; i++)
        {
            postDisconnectStatus = await server.HandleRequestAsync(
                new GuestControlRequest($"active-after-disconnect-{i}", GuestControlCommands.GetActiveProcesses),
                ct);
            if (postDisconnectStatus.ProcessTreeExited == true)
            {
                break;
            }

            await Task.Delay(50, ct);
        }

        Assert.NotNull(postDisconnectStatus);
        Assert.Equal(0, postDisconnectStatus.ActiveProcessCount);
        Assert.True(postDisconnectStatus.ProcessTreeExited);

        // Part 4: An elevated process attached to Session 0's Job Object via attach-pid is also terminated
        // when the interactive RAIL session sends Exited(TerminateOrphanedElevated: true) on permanent disconnect.
        using Process orphanCandidate = Process.Start(new ProcessStartInfo
        {
            FileName = cmdExe,
            Arguments = "/c ping -n 30 127.0.0.1 >nul",
            UseShellExecute = false,
            CreateNoWindow = true,
        })!;
        try
        {
            using var elevatedPipe = new System.IO.Pipes.NamedPipeClientStream(
                ".",
                pipeName,
                System.IO.Pipes.PipeDirection.InOut,
                System.IO.Pipes.PipeOptions.Asynchronous);
            await elevatedPipe.ConnectAsync(3000, ct);

            await IpcFraming.SendAsync(
                elevatedPipe,
                new RailTrackerMessage(
                    Action: RailTrackerActions.AttachPid,
                    SessionId: "elevated-orphan-session",
                    ProcessId: orphanCandidate.Id,
                    ActiveProcessCount: 1,
                    GracePeriodSeconds: 0,
                    TargetPath: cmdExe),
                RailTrackerJsonContext.Default.RailTrackerMessage,
                ct);
            RailTrackerAck? attachAck = await IpcFraming.ReceiveAsync(
                elevatedPipe,
                RailTrackerJsonContext.Default.RailTrackerAck,
                ct);
            Assert.NotNull(attachAck);
            Assert.True(attachAck.Success, attachAck.ErrorMessage);
            Assert.True(attachAck.Session0ActiveProcessCount >= 1);

            await IpcFraming.SendAsync(
                elevatedPipe,
                new RailTrackerMessage(
                    Action: RailTrackerActions.Exited,
                    SessionId: "elevated-orphan-session",
                    ProcessId: orphanCandidate.Id,
                    ActiveProcessCount: 0,
                    GracePeriodSeconds: 0,
                    TerminateOrphanedElevated: true),
                RailTrackerJsonContext.Default.RailTrackerMessage,
                ct);
            RailTrackerAck? exitAck = await IpcFraming.ReceiveAsync(
                elevatedPipe,
                RailTrackerJsonContext.Default.RailTrackerAck,
                ct);
            Assert.NotNull(exitAck);
            Assert.True(exitAck.Success, exitAck.ErrorMessage);
            Assert.Equal(0, exitAck.Session0ActiveProcessCount);

            await orphanCandidate.WaitForExitAsync(ct).WaitAsync(TimeSpan.FromSeconds(5), ct);
            Assert.True(orphanCandidate.HasExited);
        }
        finally
        {
            if (!orphanCandidate.HasExited)
            {
                orphanCandidate.Kill(entireProcessTree: true);
            }
        }
    }

    private static unsafe int QueryParentProcessId(int processId)
    {
        const uint ProcessQueryLimitedInformation = 0x1000u;
        nint processHandle = OpenProcess(ProcessQueryLimitedInformation, inheritHandle: false, (uint)processId);
        Assert.NotEqual(nint.Zero, processHandle);

        try
        {
            ProcessBasicInformation basicInfo = default;
            int status = NtQueryInformationProcess(
                processHandle,
                processInformationClass: 0,
                &basicInfo,
                (uint)sizeof(ProcessBasicInformation),
                out _);
            Assert.Equal(0, status);
            return checked((int)basicInfo.InheritedFromUniqueProcessId);
        }
        finally
        {
            _ = CloseHandle(processHandle);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessBasicInformation
    {
        public nint ExitStatus;
        public nint PebBaseAddress;
        public nuint AffinityMask;
        public nint BasePriority;
        public nuint UniqueProcessId;
        public nuint InheritedFromUniqueProcessId;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint OpenProcess(
        uint desiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandle,
        uint processId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(nint handle);

    [LibraryImport("ntdll.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int NtQueryInformationProcess(
        nint processHandle,
        int processInformationClass,
        void* processInformation,
        uint processInformationLength,
        out uint returnLength);

    private static async Task ReadExactAsync(Stream stream, byte[] buffer, CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), cancellationToken)
                .ConfigureAwait(false);
            Assert.True(read > 0, "Unexpected EOF while reading full-duplex test stream.");
            offset += read;
        }
    }

    [Fact]
    public void SystemProcessNamesOnlyCountInTheFolderWindowsKeepsThemIn()
    {
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string system32 = Path.Combine(windows, "System32");
        string agentName = Path.GetFileName(Environment.ProcessPath!);
        string windowsDevice = QueryDeviceName(windows[..2]) + windows[2..];

        foreach (string path in new[]
        {
            Path.Combine(system32, "svchost.exe"),
            Path.Combine(windows, @"SysWOW64\svchost.exe"),
            Path.Combine(system32, "LSASS.EXE").ToUpperInvariant(),
            @"\SystemRoot\System32\smss.exe",
            @"\??\" + Path.Combine(system32, "csrss.exe"),
            @"\\?\" + Path.Combine(system32, "conhost.exe"),
            windowsDevice + @"\System32\services.exe",
            Path.Combine(system32, @"wbem\WmiPrvSE.exe"),
            Path.Combine(windows, "explorer.exe"),
            Path.Combine(windows, @"WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.26100.1_none_0\TiWorker.exe"),
            Path.Combine(programData, @"Microsoft\Windows Defender\Platform\4.18.26050.15-0\MsMpEng.exe"),
            Path.Combine(programFiles, @"WindowsApps\MicrosoftWindows.Client.WebExperience_525.1.0.0_x64__cw5n1h2txyewy\Dashboard\Widgets.exe"),
            Environment.ProcessPath!,
            "svchost.exe",
            agentName,
        })
        {
            Assert.True(collector.IsNoisyOrInfraProcess(Path.GetFileName(path), path), path);
        }

        foreach (string path in new[]
        {
            Path.Combine(Path.GetTempPath(), "svchost.exe"),
            Path.Combine(windows, @"Temp\svchost.exe"),
            Path.Combine(windows, @"Tasks\svchost.exe"),
            Path.Combine(windows, "svchost.exe"),
            Path.Combine(system32, @"spool\drivers\color\svchost.exe"),
            Path.Combine(system32, @"..\Temp\svchost.exe"),
            Path.Combine(system32, "explorer.exe"),
            Path.Combine(windows, @"SysWOW64\lsass.exe"),
            @"D:\Windows\System32\svchost.exe",
            @"\\server\share\Windows\System32\svchost.exe",
            @"\Device\HarddiskVolume9999\Windows\System32\svchost.exe",
            Path.Combine(programData, @"Microsoft\Windows Defender\Platform\MsMpEng.exe"),
            Path.Combine(programData, @"Microsoft\Windows Defender\Platform\4.18.1.0-0\extra\MsMpEng.exe"),
            Path.Combine(windows, @"WinSxS\Temp\TiWorker.exe"),
            Path.Combine(Path.GetTempPath(), "System"),
            Path.Combine(Path.GetTempPath(), "sv-copy", agentName),
            Path.Combine(Path.GetTempPath(), "hev-socks5-tunnel.exe"),

            // Different names, although Windows path functions turn them into the real ones.
            windows + @".\System32\svchost.exe",
            windows + @" \System32\svchost.exe",
            @"\\?\" + windows + @".\System32\svchost.exe",
            @"\??\" + system32 + @". \svchost.exe",
            windowsDevice + @".\System32\services.exe",
            windows.Replace('\\', '/') + "./System32/svchost.exe",
            system32 + @".\..\System32\svchost.exe",
            Path.Combine(system32, "svchost.exe "),
        })
        {
            Assert.False(collector.IsNoisyOrInfraProcess(Path.GetFileName(path), path), path);
        }

        // The table has to fit the Windows it runs on, or an operating system process would be hooked.
        foreach (Process process in Process.GetProcesses())
        {
            using (process)
            {
                string? path = TryGetImagePath(process);
                if (path is not null
                    && path.StartsWith(windows + @"\", StringComparison.OrdinalIgnoreCase)
                    && collector.IsNoisyOrInfraProcess(Path.GetFileName(path), imagePath: null))
                {
                    Assert.True(collector.IsNoisyOrInfraProcess(Path.GetFileName(path), path), path);
                }
            }
        }

        static string? TryGetImagePath(Process process)
        {
            using SafeKernelHandle handle = GuestSystemNative.OpenProcess(
                GuestSystemNative.ProcessQueryLimitedInformation,
                inheritHandle: false,
                unchecked((uint)process.Id));
            return handle.IsInvalid ? null : ApiHookInjector.TryQueryProcessImageName(handle.DangerousGetHandle());
        }

        static unsafe string QueryDeviceName(string drive)
        {
            char* target = stackalloc char[512];
            Assert.NotEqual(0u, GuestSystemNative.QueryDosDeviceW(drive, target, 512u));
            return new string(target);
        }
    }

    [Theory]
    [InlineData(@"C:\Users\Public\Downloads")]
    [InlineData(@"C:\Windows.\System32")]
    public void ProgramsNamedLikeSystemProcessesAreTrackedAndMonitored(string folder)
    {
        const int ExplorerPid = 904_001;
        const int RealHostPid = 905_101;
        const int RenamedHostPid = 905_102;
        const int RealLsassPid = 905_103;
        const int RenamedLsassPid = 905_104;
        const uint TerminateAccess = 0x0001u;
        string system32 = Environment.SystemDirectory;

        // Started by the user.
        using (var collector = new KernelTelemetryCollector(enableEtwSession: false))
        {
            collector.SetTelemetryEnabled(true);
            collector.SetTrackInteractiveShellChildren(true);
            collector.RegisterExplorerProcess(ExplorerPid);
            collector.RecordProcessStart(RealHostPid, ExplorerPid, Path.Combine(system32, "svchost.exe"), sessionId: 1);
            collector.RecordProcessStart(RenamedHostPid, ExplorerPid, folder + @"\svchost.exe", sessionId: 1);
            Assert.Equal([RenamedHostPid], collector.DrainOrGetSince(0).Processes.Select(static p => p.ProcessId));
        }

        // Not tracked, but touching the agent, or being touched by the tracked program.
        using (var collector = new KernelTelemetryCollector(enableEtwSession: false))
        {
            collector.SetTelemetryEnabled(true);
            collector.RecordProcessStart(RealHostPid, 0, Path.Combine(system32, "svchost.exe"));
            collector.RecordProcessStart(RenamedHostPid, 0, folder + @"\svchost.exe");
            collector.RecordProcessStart(RealLsassPid, 0, Path.Combine(system32, "lsass.exe"));
            collector.RecordProcessStart(RenamedLsassPid, 0, folder + @"\lsass.exe");
            foreach (int caller in new[] { RealHostPid, RenamedHostPid })
            {
                collector.HandleAuditApiCallsEvent(
                    eventId: 5,
                    version: 0,
                    pointerSize: 8,
                    caller,
                    callerStartKey: 0ul,
                    EtwTestPayloads.OpenProcess(Environment.ProcessId, TerminateAccess),
                    DateTime.UtcNow.ToFileTimeUtc());
            }

            TelemetrySecuritySignal signal = Assert.Single(collector.DrainOrGetSince(0).SecuritySignals ?? []);
            Assert.Equal("AgentOpenProcessTamperAttempt", signal.SignalCode);
            Assert.Equal(RenamedHostPid, signal.ProcessId);

            const int SamplePid = 905_201;
            collector.RegisterTrackedRootProcess(SamplePid, folder + @"\sample.exe", "sample.exe");
            InvokeHandleRemoteThreadStart(collector, headerPid: SamplePid, targetPid: RealLsassPid);
            InvokeHandleRemoteThreadStart(collector, headerPid: SamplePid, targetPid: RenamedLsassPid);
            Assert.Equal(
                [SamplePid, RenamedLsassPid],
                collector.DrainOrGetSince(0).Processes.Select(static p => p.ProcessId).OrderDescending());
        }
    }

    [Fact]
    public void KernelTelemetryCollectorTracksInteractiveMsixAndExplorerChildrenWhileFilteringNoise()
    {
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        collector.SetTelemetryEnabled(true);
        collector.SetTrackInteractiveShellChildren(true);
        collector.RegisterExplorerProcess(704_001);
        collector.AddWatchedLaunchPaths([@"C:\Users\Public\Desktop\sample.msix"]);

        // 1. Interactive MSIX installer (AppInstaller.exe) activated via DCOM svchost (PID 700_801) referencing watched .msix.
        collector.RecordProcessStart(
            processId: 705_101,
            parentProcessId: 700_801,
            rawImagePath: @"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.24.0.0_x64__8wekyb3d8bbwe\AppInstaller.exe",
            commandLine: "\"AppInstaller.exe\" \"C:\\Users\\Public\\Desktop\\sample.msix\"",
            packageFullName: "Microsoft.DesktopAppInstaller_1.24.0.0_x64__8wekyb3d8bbwe",
            sessionId: 1);

        // 2. Third-party installed MSIX app correlated via Explorer ShellCore activation + its Win32 child helper.
        InvokeHandleShellCoreCommand(collector, headerPid: 704_001, targetPid: 0, command: "Contoso.SampleApp_abcdef1234567!App");
        collector.RecordProcessStart(
            processId: 705_102,
            parentProcessId: 700_801,
            rawImagePath: @"C:\Program Files\WindowsApps\Contoso.SampleApp_2.0.0.0_x64__abcdef1234567\SampleApp.exe",
            packageFullName: "Contoso.SampleApp_2.0.0.0_x64__abcdef1234567",
            sessionId: 1);
        collector.RecordProcessStart(
            processId: 705_103,
            parentProcessId: 705_102,
            rawImagePath: @"C:\Users\admin\AppData\Local\Temp\helper.exe",
            sessionId: 1);

        // 3. Executable launched from a mounted ISO drive or extracted ZIP via Explorer.
        collector.RecordProcessStart(
            processId: 705_105,
            parentProcessId: 704_001,
            rawImagePath: @"E:\setup.exe",
            sessionId: 1);

        // 4. Uncorrelated packaged apps (Session 0 or Session 1) and noisy Windows shell UWP packages stay filtered out.
        collector.RecordProcessStart(
            processId: 705_201,
            parentProcessId: 700_801,
            rawImagePath: @"C:\Program Files\WindowsApps\Contoso.BgService_1.0.0.0_x64__abcdef1234567\BgService.exe",
            packageFullName: "Contoso.BgService_1.0.0.0_x64__abcdef1234567",
            sessionId: 0);
        collector.RecordProcessStart(
            processId: 705_202,
            parentProcessId: 700_801,
            rawImagePath: @"C:\Windows\SystemApps\Microsoft.Windows.Search_cw5n1h2txyewy\SearchApp.exe",
            packageFullName: "Microsoft.Windows.Search_1.14.0.0_neutral_neutral_cw5n1h2txyewy",
            sessionId: 1);
        collector.RecordProcessStart(
            processId: 705_203,
            parentProcessId: 700_801,
            rawImagePath: @"C:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\TextInputHost.exe",
            packageFullName: "MicrosoftWindows.Client.CBS_1000.26100.0.0_x64__cw5n1h2txyewy",
            sessionId: 1);
        collector.RecordProcessStart(
            processId: 705_205,
            parentProcessId: 700_801,
            rawImagePath: @"C:\Program Files (x86)\Microsoft\Edge\Application\152.0.4191.66\identity_helper.exe",
            packageFullName: "Microsoft.MicrosoftEdge.Stable_152.0.4191.66_x64__8wekyb3d8bbwe",
            sessionId: 1);

        GuestTelemetryBatch batch = collector.DrainOrGetSince(0);
        HashSet<int> trackedPids = [.. batch.Processes.Select(p => p.ProcessId)];

        Assert.Contains(705_101, trackedPids);
        Assert.Contains(705_102, trackedPids);
        Assert.Contains(705_103, trackedPids);
        Assert.Contains(705_105, trackedPids);
        Assert.DoesNotContain(705_201, trackedPids);
        Assert.DoesNotContain(705_202, trackedPids);
        Assert.DoesNotContain(705_203, trackedPids);
        Assert.DoesNotContain(705_205, trackedPids);
    }

    [Fact]
    public async Task Round4JobAttributionProcessStartKeyGraceWindowBreakawayAndZeroCopyFramingWorkEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");

        // 1. Real Windows ProcessTreeJobTracker.ProcessAdded IOCP events + GetActiveProcessIds() reconciliation
        //    capture nested child/grandchild processes inside KernelTelemetryCollector.
        using (var jobCollector = new KernelTelemetryCollector(enableEtwSession: false))
        using (var jobTracker = new ProcessTreeJobTracker(killOnClose: true))
        {
            var addedPids = new ConcurrentBag<int>();
            jobTracker.ProcessAdded += pid =>
            {
                addedPids.Add(pid);
                jobCollector.RegisterJobTrackedProcess(pid);
            };

            int rootJobPid = jobTracker.LaunchAndTrackProcess(
                cmdPath,
                "/c \"cmd.exe /c ping -n 2 127.0.0.1 >nul\"",
                createNoWindow: true);

            var observedActivePids = new HashSet<int>();
            DateTimeOffset sampleDeadline = DateTimeOffset.UtcNow.AddSeconds(3);
            while (DateTimeOffset.UtcNow < sampleDeadline)
            {
                int[] activeIds = jobTracker.GetActiveProcessIds();
                for (int i = 0; i < activeIds.Length; i++)
                {
                    observedActivePids.Add(activeIds[i]);
                }

                jobCollector.ReconcileJobTrackedProcesses(activeIds);

                if (observedActivePids.Count >= 2 && addedPids.Distinct().Count() >= 2)
                {
                    break;
                }

                await Task.Delay(30, ct);
            }

            await jobTracker.WaitForAllProcessesExitedAsync(TimeSpan.Zero, ct)
                .WaitAsync(TimeSpan.FromSeconds(15), ct);

            DateTimeOffset iocpDrainDeadline = DateTimeOffset.UtcNow.AddSeconds(2);
            while (addedPids.Distinct().Count() < 2 && DateTimeOffset.UtcNow < iocpDrainDeadline)
            {
                await Task.Delay(25, ct);
            }

            HashSet<int> distinctAdded = [.. addedPids];
            Assert.NotEmpty(observedActivePids);
            Assert.Contains(rootJobPid, distinctAdded);
            Assert.True(
                distinctAdded.Count >= 2,
                $"Expected IOCP ProcessAdded to deliver root + child/grandchild PIDs, received {distinctAdded.Count}.");

            GuestTelemetryBatch jobBatch = jobCollector.DrainOrGetSince(0);
            Assert.Contains(jobBatch.Processes, p => p.ProcessId == rootJobPid);
            Assert.Contains(jobBatch.Processes, p => p.ProcessId != rootJobPid && distinctAdded.Contains(p.ProcessId));
        }

        // 2. ProcessStartKey PID reuse, 10s exited-parent grace window, and retroactive adoption of fast-exiting child.
        using (var lineageCollector = new KernelTelemetryCollector(enableEtwSession: false))
        using (var reuseLiveTracker = new ProcessTreeJobTracker(killOnClose: true))
        {
            // Keep a real live process for the reused PID slot so DrainOrGetSince pruning preserves IsAlive == true
            // on the second ProcessStartKey incarnation while the exited first incarnation coexists.
            int reusedPid = GuestProcessStarter.LaunchAndTrackWithExplorerParent(
                reuseLiveTracker,
                cmdPath,
                arguments: "/c ping -n 30 127.0.0.1 >nul",
                workingDirectory: null,
                spoofExplorerParent: false,
                createNoWindow: true);

            try
            {
                lineageCollector.AddWatchedLaunchPaths([@"C:\Round4\root.exe"]);
                lineageCollector.RecordProcessStart(
                    processId: 6001,
                    parentProcessId: 1000,
                    rawImagePath: @"C:\Round4\root.exe",
                    processStartKey: 1001ul);
                Assert.True(lineageCollector.IsPidTracked(6001));

                // Child starts under root 6001 (startKey 1002) and immediately exits before grandchild ETW arrives.
                lineageCollector.RecordProcessStart(
                    processId: reusedPid,
                    parentProcessId: 6001,
                    rawImagePath: @"C:\Round4\short-lived-child.exe",
                    processStartKey: 1002ul,
                    parentProcessStartKey: 1001ul);
                Assert.True(lineageCollector.IsPidTracked(reusedPid));

                lineageCollector.RecordProcessStop(reusedPid, exitCode: 0, processStartKey: 1002ul);
                Assert.False(lineageCollector.IsPidTracked(reusedPid));

                // Grandchild arrives within the 10-second exited-parent grace window referencing parentStartKey 1002.
                lineageCollector.RecordProcessStart(
                    processId: 6003,
                    parentProcessId: reusedPid,
                    rawImagePath: @"C:\Round4\grandchild.exe",
                    processStartKey: 1003ul,
                    parentProcessStartKey: 1002ul);
                Assert.True(lineageCollector.IsPidTracked(6003));

                // Reuse the exact same OS PID with a distinct ProcessStartKey (2002) under root 6001.
                lineageCollector.RecordProcessStart(
                    processId: reusedPid,
                    parentProcessId: 6001,
                    rawImagePath: @"C:\Round4\reused-incarnation.exe",
                    processStartKey: 2002ul,
                    parentProcessStartKey: 1001ul);
                Assert.True(lineageCollector.IsPidTracked(reusedPid));

                // Fast-exiting retroactive child: untracked parent 61001 spawns child 61002 which exits before 61001 is promoted.
                lineageCollector.RecordProcessStart(
                    processId: 61001,
                    parentProcessId: 1000,
                    rawImagePath: @"C:\Round4\late-parent.exe",
                    processStartKey: 3100ul);
                lineageCollector.RecordProcessStart(
                    processId: 61002,
                    parentProcessId: 61001,
                    rawImagePath: @"C:\Round4\fast-child.exe",
                    processStartKey: 3101ul,
                    parentProcessStartKey: 3100ul);
                lineageCollector.RecordProcessStop(61002, exitCode: 7, processStartKey: 3101ul);
                Assert.False(lineageCollector.IsPidTracked(61001));
                Assert.False(lineageCollector.IsPidTracked(61002));

                lineageCollector.PromotePidToTracked(61001, isTrackedRoot: true);

                GuestTelemetryBatch lineageBatch = lineageCollector.DrainOrGetSince(0);

                TelemetryProcessRecord exitedIncarnation = Assert.Single(
                    lineageBatch.Processes,
                    p => p.ProcessId == reusedPid && p.ProcessStartKey == 1002ul);
                Assert.False(exitedIncarnation.IsAlive);
                Assert.Equal(0, exitedIncarnation.ExitCode);
                Assert.Equal("short-lived-child.exe", exitedIncarnation.ImageName);

                TelemetryProcessRecord aliveIncarnation = Assert.Single(
                    lineageBatch.Processes,
                    p => p.ProcessId == reusedPid && p.ProcessStartKey == 2002ul);
                Assert.True(aliveIncarnation.IsAlive);
                Assert.Equal("reused-incarnation.exe", aliveIncarnation.ImageName);

                TelemetryProcessRecord grandchild = Assert.Single(
                    lineageBatch.Processes,
                    p => p.ProcessId == 6003);
                Assert.Equal(reusedPid, grandchild.ParentProcessId);
                Assert.Equal(1002ul, grandchild.ParentProcessStartKey);

                TelemetryProcessRecord adoptedFastChild = Assert.Single(
                    lineageBatch.Processes,
                    p => p.ProcessId == 61002);
                Assert.False(adoptedFastChild.IsAlive);
                Assert.Equal(7, adoptedFastChild.ExitCode);
                Assert.Equal(61001, adoptedFastChild.ParentProcessId);
                Assert.Equal(3100ul, adoptedFastChild.ParentProcessStartKey);
                Assert.Equal("fast-child.exe", adoptedFastChild.ImageName);
            }
            finally
            {
                reuseLiveTracker.TerminateAll();
            }
        }

        // 3. PPID spoofing (CreatorProcessId != ParentProcessId), DLL-less ETW breakaway bridges
        //    (RemoteThread, Wmi, Service with pre-existing svchost guard, ScheduledTask),
        //    and strict same-package broker attribution for BackgroundTransferHost.exe.
        using (var breakawayCollector = new KernelTelemetryCollector(enableEtwSession: false))
        {
            breakawayCollector.AddWatchedLaunchPaths([@"C:\Round4\attacker.exe"]);
            breakawayCollector.RecordProcessStart(
                processId: 62001,
                parentProcessId: 1000,
                rawImagePath: @"C:\Round4\attacker.exe",
                processStartKey: 4001ul);
            Assert.True(breakawayCollector.IsPidTracked(62001));

            // (a) PPID spoof: OS parent is untracked explorer (4000) while ETW header CreatorProcessId is tracked 62001.
            breakawayCollector.RecordProcessStart(
                processId: 62002,
                parentProcessId: 4000,
                rawImagePath: @"C:\Windows\System32\cmd.exe",
                commandLine: "/c whoami",
                processStartKey: 4002ul,
                parentProcessStartKey: 999ul,
                creatorProcessId: 62001);

            // (b) Remote thread injection into pre-existing untracked notepad.exe.
            breakawayCollector.RecordProcessStart(
                processId: 62003,
                parentProcessId: 1000,
                rawImagePath: @"C:\Windows\System32\notepad.exe",
                processStartKey: 4003ul);
            Assert.False(breakawayCollector.IsPidTracked(62003));
            InvokeHandleRemoteThreadStart(breakawayCollector, headerPid: 62001, targetPid: 62003);

            // (c) WMI Win32_Process.Create breakaway spawned under untracked WmiPrvSE (1000).
            breakawayCollector.RecordProcessStart(
                processId: 62005,
                parentProcessId: 1000,
                rawImagePath: @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                processStartKey: 4005ul);
            Assert.False(breakawayCollector.IsPidTracked(62005));
            InvokeRecordWmiCreatedProcess(
                breakawayCollector,
                clientPid: 62001,
                createdPid: 62005,
                commandLine: "powershell.exe -NoP -c whoami");

            // (d) Service Control Manager breakaway + pre-existing shared svchost.exe (>5s old) guard.
            breakawayCollector.RecordServiceClientAttribution(
                serviceName: "SandvisorTestSvc",
                clientPid: 62001,
                clientStartKey: 4001ul,
                requestedAtUtc: DateTimeOffset.UtcNow);
            breakawayCollector.RecordProcessStart(
                processId: 62006,
                parentProcessId: 1000,
                rawImagePath: @"C:\Users\admin\svc-payload.exe",
                processStartKey: 4006ul);
            breakawayCollector.HandleServiceStarted(
                servicePid: 62006,
                serviceName: "SandvisorTestSvc",
                imageName: @"C:\Users\admin\svc-payload.exe");

            breakawayCollector.RecordProcessStart(
                processId: 62007,
                parentProcessId: 1000,
                rawImagePath: @"C:\Windows\System32\svchost.exe",
                startedAtUtc: DateTimeOffset.UtcNow.AddMinutes(-5),
                processStartKey: 3907ul);
            breakawayCollector.RecordServiceClientAttribution(
                serviceName: "PreExistingSharedHostSvc",
                clientPid: 62001,
                clientStartKey: 4001ul,
                requestedAtUtc: DateTimeOffset.UtcNow);
            breakawayCollector.HandleServiceStarted(
                servicePid: 62007,
                serviceName: "PreExistingSharedHostSvc",
                imageName: @"C:\Windows\System32\svchost.exe");

            // (e) Task Scheduler breakaway.
            InvokeRecordScheduledTaskRegisteredOrUpdated(
                breakawayCollector,
                taskName: @"\SandvisorPersistTask",
                headerPid: 62001);
            breakawayCollector.RecordProcessStart(
                processId: 62009,
                parentProcessId: 1000,
                rawImagePath: @"C:\Users\admin\task-payload.exe",
                processStartKey: 4009ul);
            InvokeHandleScheduledTaskProcessStarted(
                breakawayCollector,
                taskName: @"\SandvisorPersistTask",
                actionPath: @"C:\Users\admin\task-payload.exe",
                targetPid: 62009);

            // (f) Strict same-package broker rule: BackgroundTransferHost.exe is tracked ONLY when an
            //     already-tracked process owns that exact PackageFullName.
            const string OwnedPackage = "Contoso.TrackedApp_1.0.0.0_x64__abcdef1234567";
            const string UnrelatedPackage = "Microsoft.WindowsStore_22409.1401.2.0_x64__8wekyb3d8bbwe";

            breakawayCollector.RecordProcessStart(
                processId: 62010,
                parentProcessId: 1000,
                rawImagePath: @"C:\Windows\System32\BackgroundTransferHost.exe",
                packageFullName: OwnedPackage,
                processStartKey: 4010ul);
            Assert.False(breakawayCollector.IsPidTracked(62010));

            breakawayCollector.RecordProcessStart(
                processId: 62011,
                parentProcessId: 62001,
                rawImagePath: $@"C:\Program Files\WindowsApps\{OwnedPackage}\TrackedApp.exe",
                packageFullName: OwnedPackage,
                processStartKey: 4011ul);
            Assert.True(breakawayCollector.IsPidTracked(62011));

            breakawayCollector.RecordProcessStart(
                processId: 62013,
                parentProcessId: 1000,
                rawImagePath: @"C:\Windows\System32\BackgroundTransferHost.exe",
                packageFullName: OwnedPackage,
                processStartKey: 4013ul);
            breakawayCollector.RecordProcessStart(
                processId: 62014,
                parentProcessId: 1000,
                rawImagePath: @"C:\Windows\System32\BackgroundTransferHost.exe",
                packageFullName: UnrelatedPackage,
                processStartKey: 4014ul);
            Assert.True(breakawayCollector.IsPidTracked(62013));
            Assert.False(breakawayCollector.IsPidTracked(62014));

            GuestTelemetryBatch breakawayBatch = breakawayCollector.DrainOrGetSince(0);

            TelemetryProcessRecord ppidSpoofed = Assert.Single(breakawayBatch.Processes, p => p.ProcessId == 62002);
            Assert.Equal(4000, ppidSpoofed.ParentProcessId);
            Assert.Equal(62001, ppidSpoofed.CreatorProcessId);
            Assert.Equal("PpidSpoofed", ppidSpoofed.CreationMethod);

            TelemetryProcessRecord injectedVictim = Assert.Single(breakawayBatch.Processes, p => p.ProcessId == 62003);
            Assert.Equal(62001, injectedVictim.CreatorProcessId);
            Assert.Equal("RemoteThread", injectedVictim.CreationMethod);
            Assert.Equal("notepad.exe", injectedVictim.ImageName);

            TelemetryProcessRecord wmiChild = Assert.Single(breakawayBatch.Processes, p => p.ProcessId == 62005);
            Assert.Equal(62001, wmiChild.CreatorProcessId);
            Assert.Equal("Wmi", wmiChild.CreationMethod);
            Assert.Equal("powershell.exe -NoP -c whoami", wmiChild.CommandLine);

            TelemetryProcessRecord svcChild = Assert.Single(breakawayBatch.Processes, p => p.ProcessId == 62006);
            Assert.Equal(62001, svcChild.CreatorProcessId);
            Assert.Equal("Service", svcChild.CreationMethod);
            Assert.Equal("svc-payload.exe", svcChild.ImageName);

            Assert.DoesNotContain(breakawayBatch.Processes, p => p.ProcessId == 62007);

            TelemetryProcessRecord taskChild = Assert.Single(breakawayBatch.Processes, p => p.ProcessId == 62009);
            Assert.Equal(62001, taskChild.CreatorProcessId);
            Assert.Equal("ScheduledTask", taskChild.CreationMethod);
            Assert.Equal("task-payload.exe", taskChild.ImageName);

            Assert.DoesNotContain(breakawayBatch.Processes, p => p.ProcessId is 62010 or 62014);
            TelemetryProcessRecord matchedBroker = Assert.Single(breakawayBatch.Processes, p => p.ProcessId == 62013);
            Assert.Equal("BackgroundTransferHost.exe", matchedBroker.ImageName);
        }

        // 4. Zero-copy pooled IpcFraming.SendAsync / ReceiveAsync round-trip with TelemetryPageQueryRequest
        //    carrying a multi-condition TelemetryFilterGroup.
        var filterGroup = new TelemetryFilterGroup(
            TelemetryFilterLogic.And,
            [
                new TelemetryFilterCondition("Action", TelemetryFilterOperator.Equals, "Created"),
                new TelemetryFilterCondition("Path", TelemetryFilterOperator.Contains, "AppData"),
                new TelemetryFilterCondition("Path", TelemetryFilterOperator.NotContains, ".tmp"),
                new TelemetryFilterCondition("Size", TelemetryFilterOperator.GreaterThan, "50 KB"),
            ]);
        var pageQuery = new TelemetryPageQueryRequest(
            SandboxId: "sbx-round4-framing",
            Tab: TelemetryPageTab.Files,
            Page: 2,
            PageSize: 100,
            SearchText: "beacon",
            FilterKey: "All",
            SortColumn: "Size",
            SortDescending: true,
            LocateItemKey: "file:42",
            IncludeIcons: false,
            FilterGroup: filterGroup);

        using var frameStream = new MemoryStream();
        await IpcFraming.SendAsync(
            frameStream,
            pageQuery,
            SandvisorIpcJsonContext.Default.TelemetryPageQueryRequest,
            ct);

        byte[] rawFrame = frameStream.ToArray();
        Assert.True(rawFrame.Length > IpcFraming.LengthPrefixSizeBytes);
        int encodedPayloadLength = BinaryPrimitives.ReadInt32LittleEndian(
            rawFrame.AsSpan(0, IpcFraming.LengthPrefixSizeBytes));
        Assert.Equal(rawFrame.Length - IpcFraming.LengthPrefixSizeBytes, encodedPayloadLength);

        frameStream.Position = 0;
        TelemetryPageQueryRequest? decoded = await IpcFraming.ReceiveAsync(
            frameStream,
            SandvisorIpcJsonContext.Default.TelemetryPageQueryRequest,
            ct);
        Assert.NotNull(decoded);
        Assert.Equal(pageQuery.SandboxId, decoded.SandboxId);
        Assert.Equal(TelemetryPageTab.Files, decoded.Tab);
        Assert.Equal(2, decoded.Page);
        Assert.Equal(100, decoded.PageSize);
        Assert.Equal("beacon", decoded.SearchText);
        Assert.Equal("Size", decoded.SortColumn);
        Assert.True(decoded.SortDescending);
        Assert.Equal("file:42", decoded.LocateItemKey);
        Assert.False(decoded.IncludeIcons);
        Assert.NotNull(decoded.FilterGroup);
        Assert.Equal(TelemetryFilterLogic.And, decoded.FilterGroup.Logic);
        Assert.Equal(filterGroup.Conditions, decoded.FilterGroup.Conditions);
    }

    [Fact]
    public async Task ServiceHostIsTrackedOnlyWhenCreatedForTheTrackedProcessRequest()
    {
        const ulong BootPrefix = 0x0007_0000_0000_0000UL;
        const int RequesterPid = 900_001;
        const ulong RequesterKey = BootPrefix | 5_000UL;
        const string LsassPath = @"C:\Windows\System32\lsass.exe";
        const string SvchostPath = @"C:\Windows\System32\svchost.exe";
        DateTimeOffset now = DateTimeOffset.UtcNow;

        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        collector.SetTelemetryEnabled(true);
        collector.AddWatchedLaunchPaths([@"C:\Probe\installer.exe"]);

        // Every host below is present in the process table before the tracked process asks for anything.
        StartProcess(900_010, LsassPath, now.AddHours(-1), sequence: 12);
        StartProcess(900_011, @"C:\Program Files\Vendor\multihost.exe", now.AddMinutes(-30), sequence: 4_100);
        StartProcess(RequesterPid, @"C:\Probe\installer.exe", now.AddMinutes(-3), sequence: 5_000);
        StartProcess(900_012, SvchostPath, now.AddSeconds(-110), sequence: 5_010);
        Assert.True(collector.IsPidTracked(RequesterPid));

        // Hosts that were already running stay untracked, whatever their image is.
        RequestService("KeyHostedInLsass", now.AddSeconds(-100));
        ReportServiceStarted("KeyHostedInLsass", 900_010, LsassPath);
        RequestService("SecondServiceOfVendorHost", now.AddSeconds(-100));
        ReportServiceStarted("SecondServiceOfVendorHost", 900_011, @"C:\Program Files\Vendor\multihost.exe");
        RequestService("SharedSvchostService", now.AddSeconds(-100));
        ReportServiceStarted("SharedSvchostService", 900_012, SvchostPath);
        Assert.False(IsInProcessTree(900_010));
        Assert.False(IsInProcessTree(900_011));
        Assert.False(IsInProcessTree(900_012));

        // A clock that ran backwards after boot makes lsass.exe look newer than the request.
        StartProcess(900_013, LsassPath, now.AddHours(5), sequence: 13);
        RequestService("ClockSkewedLsassService", now.AddSeconds(-90));
        ReportServiceStarted("ClockSkewedLsassService", 900_013, LsassPath);
        Assert.False(IsInProcessTree(900_013));

        // A new service process is tracked even when it needs far longer than five seconds to report running,
        // and even when the sample touches the service again after its process exists.
        RequestService("SlowSvchostGroup", now.AddSeconds(-80));
        StartProcess(900_020, SvchostPath, now.AddSeconds(-79), sequence: 5_020);
        RequestService("SlowSvchostGroup", now.AddSeconds(-20));
        ReportServiceStarted("SlowSvchostGroup", 900_020, SvchostPath);
        Assert.True(IsInProcessTree(900_020));

        // Setting the clock back between the request and the start does not hide the new process.
        RequestService("ClockRollbackService", now.AddSeconds(-60));
        StartProcess(900_021, @"C:\Probe\rollback.exe", now.AddHours(-2), sequence: 5_030);
        ReportServiceStarted("ClockRollbackService", 900_021, @"C:\Probe\rollback.exe");
        Assert.True(IsInProcessTree(900_021));

        // The same holds when the service has crashed and Windows is restarting it in a new process.
        StartProcess(900_022, SvchostPath, now.AddSeconds(-50), sequence: 5_040);
        RequestService("SlowSvchostGroup", now.AddSeconds(-10));
        ReportServiceStarted("SlowSvchostGroup", 900_022, SvchostPath);
        Assert.True(IsInProcessTree(900_022));

        // A second request does not make a host that was already there before the first one new.
        RequestService("SharedSvchostService", now.AddSeconds(-10));
        ReportServiceStarted("SharedSvchostService", 900_012, SvchostPath);
        Assert.False(IsInProcessTree(900_012));

        // No creation evidence at all: a sample's own service image is still tracked.
        RequestService("UnknownAgeService", now.AddSeconds(-5));
        ReportServiceStarted("UnknownAgeService", 900_030, @"C:\Probe\unknown-age.exe");
        Assert.True(IsInProcessTree(900_030));

        // PID reuse: the cached identity belongs to an old process, the live process was created after the request.
        DateTimeOffset beforeLiveStart = DateTimeOffset.UtcNow;
        RequestService("ReusedPidService", beforeLiveStart);
        using Process live = Process.Start(new ProcessStartInfo(
            Path.Combine(Environment.SystemDirectory, "cmd.exe"), "/c pause")
        {
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            UseShellExecute = false,
        })!;
        try
        {
            StartProcess(live.Id, @"C:\Program Files\Vendor\old-tenant.exe", now.AddHours(-3), sequence: 90);
            ReportServiceStarted("ReusedPidService", live.Id, @"C:\Probe\reused-pid.exe");
            Assert.True(IsInProcessTree(live.Id));

            // The same live process without a cached identity is recognised as pre-existing for a later request.
            using var lateCollector = new KernelTelemetryCollector(enableEtwSession: false);
            lateCollector.SetTelemetryEnabled(true);
            lateCollector.RegisterTrackedRootProcess(RequesterPid, @"C:\Probe\installer.exe", "installer.exe");
            lateCollector.RecordServiceClientAttribution(
                "LateRequest",
                RequesterPid,
                clientStartKey: 0ul,
                requestedAtUtc: DateTimeOffset.UtcNow.AddMinutes(1));
            lateCollector.HandleServiceStarted(live.Id, "LateRequest", @"C:\Probe\already-running.exe");
            Assert.False(lateCollector.IsPidTracked(live.Id));
        }
        finally
        {
            live.Kill();
            await live.WaitForExitAsync(TestContext.Current.CancellationToken);
        }

        // The service start itself stays visible as evidence even when its host is not tracked.
        GuestTelemetryBatch batch = collector.DrainOrGetSince(0);
        Assert.NotNull(batch.StructuredEtwEvents);
        Assert.Contains(
            batch.StructuredEtwEvents,
            e => e.Action == "ServiceStart" && e.Target == "KeyHostedInLsass" && e.TargetProcessId == 900_010);

        bool IsInProcessTree(int pid) =>
            collector.DrainOrGetSince(0).Processes.Any(p => p.ProcessId == pid);

        void StartProcess(int pid, string imagePath, DateTimeOffset startedAtUtc, ulong sequence) =>
            collector.RecordProcessStart(
                processId: pid,
                parentProcessId: 1000,
                rawImagePath: imagePath,
                startedAtUtc: startedAtUtc,
                processStartKey: BootPrefix | sequence);

        void RequestService(string serviceName, DateTimeOffset requestedAtUtc) =>
            collector.HandleServicesEvent(
                eventId: 201,
                headerPid: 700,
                EtwTestPayloads.ServiceStartTypeChanged(serviceName, RequesterKey, RequesterPid),
                requestedAtUtc.ToFileTime());

        void ReportServiceStarted(string serviceName, int hostPid, string imagePath) =>
            collector.HandleServicesEvent(
                eventId: 105,
                headerPid: 700,
                EtwTestPayloads.ServiceStart(hostPid, serviceName, imagePath),
                DateTimeOffset.UtcNow.ToFileTime());
    }

    [Fact]
    public void ProcessIconExtractorAndKernelTelemetryAckPruningWorkOnRealWindowsExecutables()
    {
        string explorerExe = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            "explorer.exe");
        string notepadExe = Path.Combine(Environment.SystemDirectory, "notepad.exe");
        Assert.True(File.Exists(explorerExe));
        Assert.True(File.Exists(notepadExe));

        // 1. Direct real Win32 icon extraction produces valid PNG bytes and caches repeat lookups.
        string? iconBase64 = ProcessIconExtractor.TryExtractIconPngBase64(explorerExe);
        Assert.False(string.IsNullOrWhiteSpace(iconBase64));
        byte[] pngBytes = Convert.FromBase64String(iconBase64!);
        Assert.True(pngBytes.Length > 64);
        Assert.Equal(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }, pngBytes[..8]);
        Assert.Equal(iconBase64, ProcessIconExtractor.TryExtractIconPngBase64(explorerExe));
        Assert.Null(ProcessIconExtractor.TryExtractIconPngBase64(@"C:\NonExistent\SandvisorMissingApp.exe"));

        // 2. KernelTelemetryCollector extracts icons lazily during DrainOrGetSince, delivers once,
        //    re-delivers on reconnect (afterSequence == 0), and prunes ACKed events.
        using var collector = new KernelTelemetryCollector();
        collector.SetTelemetryEnabled(true);
        const int syntheticNotepadPid = 1_906_100;
        collector.RegisterTrackedRootProcess(syntheticNotepadPid, notepadExe, $"\"{notepadExe}\"");
        collector.RecordFileEvent("Created", @"C:\Users\admin\Documents\first.txt", syntheticNotepadPid, 128);
        collector.RecordRegistryEvent("SetValue", @"HKCU\Software\SandvisorTest", "K1", "V1", syntheticNotepadPid);
        collector.RecordNetworkEvent("TCP", "93.184.216.34", 443, syntheticNotepadPid, 64);
        collector.RecordFileEvent("Modified", @"C:\Users\admin\Documents\second.txt", syntheticNotepadPid, 256);

        GuestTelemetryBatch batch1 = collector.DrainOrGetSince(0);
        Assert.Single(batch1.Processes);
        Assert.Equal(2, batch1.Files.Count);
        Assert.Single(batch1.Registry);
        Assert.Single(batch1.Network);
        Assert.NotNull(batch1.ProcessIconsBase64);
        Assert.True(batch1.ProcessIconsBase64.ContainsKey(notepadExe));
        byte[] notepadPng = Convert.FromBase64String(batch1.ProcessIconsBase64[notepadExe]);
        Assert.Equal(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }, notepadPng[..8]);

        // Incremental drain ACKs through the network event (first.txt + registry + network),
        // omits already-sent icon, and returns only second.txt.
        long ackSeq = batch1.Network[0].Sequence;
        GuestTelemetryBatch batch2 = collector.DrainOrGetSince(ackSeq);
        Assert.Single(batch2.Processes);
        Assert.Single(batch2.Files);
        Assert.Equal(@"C:\Users\admin\Documents\second.txt", batch2.Files[0].Path);
        Assert.Empty(batch2.Registry);
        Assert.Empty(batch2.Network);
        Assert.Null(batch2.ProcessIconsBase64);

        // Full reconnect drain (afterSequence == 0) confirms ACKed events were pruned while re-emitting icons.
        GuestTelemetryBatch reconnectBatch = collector.DrainOrGetSince(0);
        Assert.Single(reconnectBatch.Processes);
        Assert.Single(reconnectBatch.Files);
        Assert.Equal(@"C:\Users\admin\Documents\second.txt", reconnectBatch.Files[0].Path);
        Assert.Empty(reconnectBatch.Registry);
        Assert.Empty(reconnectBatch.Network);
        Assert.NotNull(reconnectBatch.ProcessIconsBase64);
        Assert.True(reconnectBatch.ProcessIconsBase64.ContainsKey(notepadExe));
    }

    [Fact]
    public void GuestAgentIdentityCheckRequiresMatchingVersionAndBinarySha256()
    {
        const string HostSha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        const string StaleSha256 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

        // Matching version + matching SHA-256 (case-insensitive) -> up to date.
        Assert.True(GuestControlClient.IsGuestAgentUpToDate("1.0.0", HostSha256, "1.0.0", HostSha256));
        Assert.True(GuestControlClient.IsGuestAgentUpToDate(" 1.0.0 ", HostSha256.ToUpperInvariant(), "1.0.0", HostSha256));

        // Same version but different binary hash -> stale (triggers hot-update).
        Assert.False(GuestControlClient.IsGuestAgentUpToDate("1.0.0", StaleSha256, "1.0.0", HostSha256));

        // Same version but guest omitted hash while host hash is known -> stale.
        Assert.False(GuestControlClient.IsGuestAgentUpToDate("1.0.0", null, "1.0.0", HostSha256));
        Assert.False(GuestControlClient.IsGuestAgentUpToDate("1.0.0", "   ", "1.0.0", HostSha256));

        // Matching hash but mismatched/missing version -> stale.
        Assert.False(GuestControlClient.IsGuestAgentUpToDate("0.9.0", HostSha256, "1.0.0", HostSha256));
        Assert.False(GuestControlClient.IsGuestAgentUpToDate(null, HostSha256, "1.0.0", HostSha256));

        // When host binary hash is unavailable, matching version alone succeeds.
        Assert.True(GuestControlClient.IsGuestAgentUpToDate("1.0.0", null, "1.0.0", null));
    }

    [Fact]
    public async Task GuestEnvironmentLayoutAndStagingRandomizesAllComponentsWithoutProductFingerprints()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        GuestEnvironmentLayout layoutA = GuestEnvironmentLayoutGenerator.Generate();
        GuestEnvironmentLayout layoutB = GuestEnvironmentLayoutGenerator.Generate();

        // 1. Two generated layouts must produce distinct randomized identities and 3 independent component dirs.
        Assert.NotEqual(layoutA.GuestAgentDirectory, layoutB.GuestAgentDirectory, StringComparer.OrdinalIgnoreCase);
        Assert.NotEqual(layoutA.GuestAgentFileName, layoutB.GuestAgentFileName, StringComparer.OrdinalIgnoreCase);
        Assert.NotEqual(layoutA.GuestAgentExecutablePath, layoutB.GuestAgentExecutablePath, StringComparer.OrdinalIgnoreCase);
        Assert.NotEqual(layoutA.GuestAgentServiceName, layoutB.GuestAgentServiceName, StringComparer.OrdinalIgnoreCase);
        Assert.NotEqual(layoutA.GuestRailTrackerPipeName, layoutB.GuestRailTrackerPipeName, StringComparer.OrdinalIgnoreCase);
        Assert.NotEqual(layoutA.GuestEtwSessionName, layoutB.GuestEtwSessionName, StringComparer.OrdinalIgnoreCase);
        Assert.NotEqual(layoutA.GuestVpnDirectory, layoutB.GuestVpnDirectory, StringComparer.OrdinalIgnoreCase);
        Assert.NotEqual(layoutA.GuestVpnTunnelFileName, layoutB.GuestVpnTunnelFileName, StringComparer.OrdinalIgnoreCase);
        Assert.NotEqual(layoutA.GuestVpnTunnelExecutablePath, layoutB.GuestVpnTunnelExecutablePath, StringComparer.OrdinalIgnoreCase);
        Assert.NotEqual(layoutA.GuestWinFspInstallDirectory, layoutB.GuestWinFspInstallDirectory, StringComparer.OrdinalIgnoreCase);
        Assert.NotEqual(layoutA.GuestComputerName, layoutB.GuestComputerName, StringComparer.OrdinalIgnoreCase);

        string[] forbiddenSubstrings = ["Sandvisor", "wintasksvc", "WinTaskMon", "hev-socks5", "SandvisorVPN"];
        GuestEnvironmentLayout[] layouts = [layoutA, layoutB];
        foreach (GuestEnvironmentLayout layout in layouts)
        {
            Assert.NotEqual(layout.GuestAgentDirectory, layout.GuestVpnDirectory, StringComparer.OrdinalIgnoreCase);
            Assert.NotEqual(layout.GuestAgentDirectory, layout.GuestWinFspInstallDirectory, StringComparer.OrdinalIgnoreCase);
            Assert.NotEqual(layout.GuestVpnDirectory, layout.GuestWinFspInstallDirectory, StringComparer.OrdinalIgnoreCase);

            Assert.StartsWith("DESKTOP-", layout.GuestComputerName, StringComparison.Ordinal);
            Assert.Equal(15, layout.GuestComputerName.Length);
            Assert.All(
                layout.GuestComputerName[8..],
                ch => Assert.True(char.IsAsciiLetterUpper(ch) || char.IsAsciiDigit(ch)));

            string[] nonComputerFields =
            [
                layout.GuestAgentDirectory,
                layout.GuestAgentFileName,
                layout.GuestAgentExecutablePath,
                layout.GuestAgentServiceName,
                layout.GuestAgentDisplayName,
                layout.GuestAgentDescription,
                layout.GuestRailTrackerPipeName,
                layout.GuestEtwSessionName,
                layout.GuestVpnDirectory,
                layout.GuestVpnTunnelFileName,
                layout.GuestVpnTunnelExecutablePath,
                layout.GuestVpnAdapterName,
                layout.GuestWinFspInstallDirectory,
            ];

            foreach (string value in nonComputerFields)
            {
                Assert.False(string.IsNullOrWhiteSpace(value));
                Assert.DoesNotContain("W11", value, StringComparison.OrdinalIgnoreCase);
                foreach (string forbidden in forbiddenSubstrings)
                {
                    Assert.DoesNotContain(forbidden, value, StringComparison.OrdinalIgnoreCase);
                }
            }

            foreach (string forbidden in forbiddenSubstrings)
            {
                Assert.DoesNotContain(forbidden, layout.GuestComputerName, StringComparison.OrdinalIgnoreCase);
            }
        }

        // Old DESKTOP-xxxxW11 fingerprint must not be baked in.
        Assert.False(
            layoutA.GuestComputerName.EndsWith("W11", StringComparison.OrdinalIgnoreCase)
            && layoutB.GuestComputerName.EndsWith("W11", StringComparison.OrdinalIgnoreCase));

        // 2. Stage stub binaries & generate Unattend.xml + prov_*.cmd + SetupComplete.cmd into a temp windowsRoot.
        string hostStagingDir = Path.Combine(_tempRoot, "host-staging");
        string windowsRoot = Path.Combine(_tempRoot, "guest-windows-root");
        Directory.CreateDirectory(hostStagingDir);
        Directory.CreateDirectory(windowsRoot);

        byte[] agentStubBytes = PeTestHelper.BuildMinimalUnsignedPeBytes("stub-guest-agent-pe");
        byte[] wintunStubBytes = "stub-wintun-dll"u8.ToArray();
        byte[] hevStubBytes = PeTestHelper.BuildMinimalUnsignedPeBytes("stub-hev-tunnel-exe");
        byte[] winFspMsiStubBytes = "stub-winfsp-msi"u8.ToArray();

        string hostAgentPath = Path.Combine(hostStagingDir, "Sandvisor.GuestAgent.exe");
        string hostWintunPath = Path.Combine(hostStagingDir, SandvisorConstants.WintunDllFileName);
        string hostHevPath = Path.Combine(hostStagingDir, SandvisorConstants.HevSocks5TunnelFileName);
        string hostWinFspMsiPath = Path.Combine(hostStagingDir, SandvisorConstants.WinFspInstallerFileName);

        await File.WriteAllBytesAsync(hostAgentPath, agentStubBytes, ct);
        await File.WriteAllBytesAsync(hostWintunPath, wintunStubBytes, ct);
        await File.WriteAllBytesAsync(hostHevPath, hevStubBytes, ct);
        await File.WriteAllBytesAsync(hostWinFspMsiPath, winFspMsiStubBytes, ct);

        const string ProvisionScriptGuestPath = @"C:\Windows\Temp\prov_a1b2c3d4e5.cmd";
        string unattendXml = InvokeBuildUnattendXml(
            target: null,
            processorArchitecture: "amd64",
            imageLanguage: "en-US",
            guestUsername: SandvisorConstants.DefaultGuestUsername,
            guestPassword: "TempPassword!2026",
            computerName: layoutA.GuestComputerName,
            provisionScriptGuestPath: ProvisionScriptGuestPath);

        Assert.Contains($"<ComputerName>{layoutA.GuestComputerName}</ComputerName>", unattendXml, StringComparison.Ordinal);
        Assert.Contains(ProvisionScriptGuestPath, unattendXml, StringComparison.Ordinal);
        Assert.DoesNotContain("Provision-System.cmd", unattendXml, StringComparison.OrdinalIgnoreCase);
        foreach (string forbidden in forbiddenSubstrings)
        {
            Assert.DoesNotContain(forbidden, unattendXml, StringComparison.OrdinalIgnoreCase);
        }

        await InvokeStageGuestBinariesAndSetupScriptAsync(
            target: null,
            windowsRoot: windowsRoot,
            guestAgentBinaryPath: hostAgentPath,
            winFspMsiPath: hostWinFspMsiPath,
            guestLayout: layoutA,
            provisionScriptGuestPath: ProvisionScriptGuestPath,
            provisioningOptions: null,
            cancellationToken: ct);

        // Verify GuestAgent staged in its randomized directory/filename.
        string stagedAgentPath = Path.Combine(
            windowsRoot,
            GuestEnvironmentLayoutGenerator.ToRelativeVolumePath(layoutA.GuestAgentExecutablePath));
        Assert.True(File.Exists(stagedAgentPath));
        Assert.Equal(agentStubBytes, await File.ReadAllBytesAsync(stagedAgentPath, ct));

        // Verify VPN tunnel binary (renamed) + wintun.dll staged in the independent randomized VPN directory,
        // and legacy C:\Program Files\Sandvisor is never created.
        string stagedVpnDir = Path.Combine(
            windowsRoot,
            GuestEnvironmentLayoutGenerator.ToRelativeVolumePath(layoutA.GuestVpnDirectory));
        string stagedVpnExePath = Path.Combine(stagedVpnDir, layoutA.GuestVpnTunnelFileName);
        string stagedWintunPath = Path.Combine(stagedVpnDir, SandvisorConstants.WintunDllFileName);
        Assert.True(File.Exists(stagedVpnExePath));
        Assert.Equal(hevStubBytes, await File.ReadAllBytesAsync(stagedVpnExePath, ct));
        Assert.True(File.Exists(stagedWintunPath));
        Assert.Equal(wintunStubBytes, await File.ReadAllBytesAsync(stagedWintunPath, ct));
        Assert.False(File.Exists(Path.Combine(stagedVpnDir, SandvisorConstants.HevSocks5TunnelFileName)));
        Assert.False(Directory.Exists(Path.Combine(windowsRoot, "Program Files", "Sandvisor")));

        // Verify WinFsp MSI staged with randomized temp filename under C:\Windows\Temp\pkg_*.msi.
        string windowsTempDir = Path.Combine(windowsRoot, "Windows", "Temp");
        string stagedMsiPath = Assert.Single(Directory.GetFiles(windowsTempDir, "pkg_*.msi"));
        string stagedMsiGuestPath = $@"C:\Windows\Temp\{Path.GetFileName(stagedMsiPath)}";
        Assert.Equal(winFspMsiStubBytes, await File.ReadAllBytesAsync(stagedMsiPath, ct));

        // Verify randomized Provision script installs WinFsp into randomized INSTALLDIR and registers randomized service args.
        string stagedProvisionPath = Path.Combine(
            windowsRoot,
            GuestEnvironmentLayoutGenerator.ToRelativeVolumePath(ProvisionScriptGuestPath));
        Assert.True(File.Exists(stagedProvisionPath));
        string provisionText = await File.ReadAllTextAsync(stagedProvisionPath, ct);

        string trimmedWinFspDir = layoutA.GuestWinFspInstallDirectory.TrimEnd('\\');
        Assert.Contains($"INSTALLDIR=\"{trimmedWinFspDir}\\\\\"", provisionText, StringComparison.Ordinal);
        Assert.Contains($"sc.exe create {layoutA.GuestAgentServiceName}", provisionText, StringComparison.Ordinal);
        Assert.Contains($"--service-name {layoutA.GuestAgentServiceName}", provisionText, StringComparison.Ordinal);
        Assert.Contains($"--pipe {layoutA.GuestRailTrackerPipeName}", provisionText, StringComparison.Ordinal);
        Assert.Contains($"--etw-session {layoutA.GuestEtwSessionName}", provisionText, StringComparison.Ordinal);
        Assert.Contains($"--vpn-exe \\\"{layoutA.GuestVpnTunnelExecutablePath}\\\"", provisionText, StringComparison.Ordinal);
        Assert.Contains($"--vpn-adapter {layoutA.GuestVpnAdapterName}", provisionText, StringComparison.Ordinal);
        Assert.Contains($"DisplayName= \"{layoutA.GuestAgentDisplayName}\"", provisionText, StringComparison.Ordinal);
        Assert.Contains("DisablePrivacyExperience /t REG_DWORD /d 1", provisionText, StringComparison.Ordinal);
        Assert.Contains("DisableWindowsConsumerFeatures /t REG_DWORD /d 1", provisionText, StringComparison.Ordinal);
        Assert.Contains("DisableGetStarted /t REG_DWORD /d 1", provisionText, StringComparison.Ordinal);
        Assert.Contains(@"CloudExperienceHost\Intent\PersonalDataExport"" /v PDEShown /t REG_DWORD /d 2", provisionText, StringComparison.Ordinal);
        Assert.Contains(@"UserProfileEngagement"" /v ScoobeSystemSettingEnabled /t REG_DWORD /d 0", provisionText, StringComparison.Ordinal);
        foreach (string forbidden in forbiddenSubstrings)
        {
            Assert.DoesNotContain(forbidden, provisionText, StringComparison.OrdinalIgnoreCase);
        }

        // Verify SetupComplete.cmd removes Unattend.xml, temp .msi, temp .cmd, and self-deletes SetupComplete.cmd.
        string setupCompletePath = Path.Combine(windowsRoot, "Windows", "Setup", "Scripts", "SetupComplete.cmd");
        Assert.True(File.Exists(setupCompletePath));
        string setupCompleteText = await File.ReadAllTextAsync(setupCompletePath, ct);

        Assert.Contains($"call \"{ProvisionScriptGuestPath}\"", setupCompleteText, StringComparison.Ordinal);
        Assert.Contains("del /f /q \"C:\\Windows\\Panther\\Unattend.xml\"", setupCompleteText, StringComparison.Ordinal);
        Assert.Contains("del /f /q \"C:\\Windows\\Panther\\Unattend\\Unattend.xml\"", setupCompleteText, StringComparison.Ordinal);
        Assert.Contains($"del /f /q \"{stagedMsiGuestPath}\"", setupCompleteText, StringComparison.Ordinal);
        Assert.Contains($"del /f /q \"{ProvisionScriptGuestPath}\"", setupCompleteText, StringComparison.Ordinal);
        Assert.Contains("del /f /q C:\\Windows\\Setup\\Scripts\\SetupComplete.cmd", setupCompleteText, StringComparison.Ordinal);
        foreach (string forbidden in forbiddenSubstrings)
        {
            Assert.DoesNotContain(forbidden, setupCompleteText, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task GuestControlClientCachesStrippedGuestAgentHashEnforcesSignedPublisherAndPreventsUpgradeLoop()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string realSignedPePath = PeTestHelper.ResolveEmbeddedSignedWindowsPePath();
        string hostBinDir = Path.Combine(_tempRoot, "guest-agent-strip-host");
        Directory.CreateDirectory(hostBinDir);

        string signedHostAgentPath = Path.Combine(hostBinDir, "Sandvisor.GuestAgent.exe");
        File.Copy(realSignedPePath, signedHostAgentPath, overwrite: true);

        byte[] rawSignedBytes = await File.ReadAllBytesAsync(signedHostAgentPath, ct);
        string rawSignedSha256 = Convert.ToHexStringLower(SHA256.HashData(rawSignedBytes));
        byte[] expectedStrippedBytes = PeAuthenticodeStripper.StripToBytes(rawSignedBytes);
        string expectedStrippedSha256 = Convert.ToHexStringLower(SHA256.HashData(expectedStrippedBytes));
        Assert.NotEqual(rawSignedSha256, expectedStrippedSha256, StringComparer.OrdinalIgnoreCase);

        // 1. Default constructor under dotnet test guards against non-Sandvisor.Service.exe hosts.
        var defaultClient = new GuestControlClient();
        Assert.Null(defaultClient.ServiceSignerThumbprint);

        // 2. Signed service client with matching publisher verifies, strips in memory, caches stripped hash,
        //    and recognizes guest reporting the stripped hash as up-to-date (preventing infinite hot-upgrade loop).
        const string ExpectedPublisherThumbprint = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        var signedClient = new GuestControlClient(
            logger: null,
            hostBinaryDirectory: hostBinDir,
            serviceImagePath: @"C:\Program Files\Sandvisor\Sandvisor.Service.exe",
            serviceSignerThumbprint: ExpectedPublisherThumbprint,
            useExplicitSignerThumbprint: true,
            signerThumbprintResolver: _ => ExpectedPublisherThumbprint);

        string? cachedStrippedSha = await signedClient.TryGetCachedHostAgentSha256Async(signedHostAgentPath, ct);
        Assert.Equal(expectedStrippedSha256, cachedStrippedSha, StringComparer.OrdinalIgnoreCase);
        Assert.NotEqual(rawSignedSha256, cachedStrippedSha, StringComparer.OrdinalIgnoreCase);

        (byte[] preparedBytes, string preparedSha256) = await signedClient.PrepareVerifiedGuestAgentPayloadAsync(
            signedHostAgentPath,
            ct);
        Assert.Equal(expectedStrippedSha256, preparedSha256, StringComparer.OrdinalIgnoreCase);
        Assert.Equal(expectedStrippedBytes, preparedBytes);
        (uint certOffset, uint certSize) = PeTestHelper.ReadSecurityDirectory(preparedBytes);
        Assert.Equal(0u, certOffset);
        Assert.Equal(0u, certSize);

        var matchingGuestIdentity = new GuestAgentIdentity(
            Ready: true,
            AgentVersion: GuestControlClient.ExpectedGuestAgentVersion,
            AgentSha256: preparedSha256,
            AgentInstanceId: "inst-1");
        Assert.True(await signedClient.IsIdentityUpToDateAsync(matchingGuestIdentity, ct));

        // 3. Signed service client rejects a GuestAgent binary signed by a different publisher.
        var mismatchedPublisherClient = new GuestControlClient(
            logger: null,
            hostBinaryDirectory: hostBinDir,
            serviceImagePath: @"C:\Program Files\Sandvisor\Sandvisor.Service.exe",
            serviceSignerThumbprint: ExpectedPublisherThumbprint,
            useExplicitSignerThumbprint: true,
            signerThumbprintResolver: _ => "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");

        Assert.Null(await mismatchedPublisherClient.TryGetCachedHostAgentSha256Async(signedHostAgentPath, ct));
        await Assert.ThrowsAsync<InvalidDataException>(
            () => mismatchedPublisherClient.PrepareVerifiedGuestAgentPayloadAsync(signedHostAgentPath, ct));

        // 4. Unsigned dev service client strips cleanly and handles unsigned PE pass-through identically.
        string unsignedHostDir = Path.Combine(_tempRoot, "guest-agent-unsigned-host");
        Directory.CreateDirectory(unsignedHostDir);
        string unsignedAgentPath = Path.Combine(unsignedHostDir, "Sandvisor.GuestAgent.exe");
        await File.WriteAllBytesAsync(unsignedAgentPath, expectedStrippedBytes, ct);

        var unsignedClient = new GuestControlClient(
            logger: null,
            hostBinaryDirectory: unsignedHostDir,
            serviceImagePath: @"C:\Dev\Sandvisor.Service.exe",
            serviceSignerThumbprint: null,
            useExplicitSignerThumbprint: true);

        string? unsignedSha = await unsignedClient.TryGetCachedHostAgentSha256Async(unsignedAgentPath, ct);
        Assert.Equal(expectedStrippedSha256, unsignedSha, StringComparer.OrdinalIgnoreCase);

        (byte[] unsignedPrepared, string unsignedPreparedSha) = await unsignedClient.PrepareVerifiedGuestAgentPayloadAsync(
            unsignedAgentPath,
            ct);
        Assert.Equal(expectedStrippedSha256, unsignedPreparedSha, StringComparer.OrdinalIgnoreCase);
        Assert.Equal(expectedStrippedBytes, unsignedPrepared);
    }

    [Fact]
    public async Task GuestAgentOptionsWinFspDiscoveryAndZeroDefaultRailDiskLog()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. GuestAgentOptions.Parse parses all randomized runtime identity flags.
        GuestAgentOptions parsed = GuestAgentOptions.Parse(
        [
            "--service",
            "--service-name", "SysDispBroker9a1b2c",
            "--pipe", "msipc.sess.0123456789",
            "--etw-session", "SysDiagTrace_abcd1234",
            "--vpn-exe", @"C:\ProgramData\NetRuntime\LinkCore_a1b2c3\netmux123456.exe",
            "--vpn-adapter", "Ethernet5",
        ]);
        Assert.False(parsed.ConsoleMode);
        Assert.Null(parsed.RailExec);
        Assert.Equal("SysDispBroker9a1b2c", parsed.ServiceName);
        Assert.Equal("msipc.sess.0123456789", parsed.RailTrackerPipeName);
        Assert.Equal("SysDiagTrace_abcd1234", parsed.EtwSessionName);
        Assert.Equal(@"C:\ProgramData\NetRuntime\LinkCore_a1b2c3\netmux123456.exe", parsed.VpnTunnelExecutablePath);
        Assert.Equal("Ethernet5", parsed.VpnAdapterName);

        // Services registered by existing templates carry no --user-name after a GuestAgent hot-update,
        // and those templates only ever contain the built-in default account.
        Assert.Equal("admin", parsed.GuestUsername);

        // 2. WinFspNative.ResolveCandidateDllPaths prioritizes 32-bit and 64-bit Registry InstallDir before defaults.
        IReadOnlyList<string> candidates = WinFspNative.ResolveCandidateDllPaths(
            "winfsp-x64.dll",
            registryInstallDir32: @"C:\Program Files (x86)\FsRuntime_112233\",
            registryInstallDir64: @"C:\Program Files\VfsBridge_445566");
        Assert.Equal(
            [
                @"C:\Program Files (x86)\FsRuntime_112233\bin\winfsp-x64.dll",
                @"C:\Program Files\VfsBridge_445566\bin\winfsp-x64.dll",
                @"C:\Program Files (x86)\WinFsp\bin\winfsp-x64.dll",
                @"C:\Program Files\WinFsp\bin\winfsp-x64.dll",
            ],
            candidates);

        // Deduplicates when Registry points at the default path.
        IReadOnlyList<string> dedupedCandidates = WinFspNative.ResolveCandidateDllPaths(
            "winfsp-x64.dll",
            registryInstallDir32: "\"C:\\Program Files (x86)\\WinFsp\\\"",
            registryInstallDir64: null);
        Assert.Equal(
            [
                @"C:\Program Files (x86)\WinFsp\bin\winfsp-x64.dll",
                @"C:\Program Files\WinFsp\bin\winfsp-x64.dll",
            ],
            dedupedCandidates);

        // 3. RailProcessLauncher with DiagnosticLogPath: null writes ZERO default sandvisor-rail-exec.log in %TEMP%.
        string legacyRailLogPath = Path.Combine(Path.GetTempPath(), "sandvisor-rail-exec.log");
        bool existedBefore = File.Exists(legacyRailLogPath);
        DateTime? lastWriteBefore = existedBefore ? File.GetLastWriteTimeUtc(legacyRailLogPath) : null;

        int exitCode = await RailProcessLauncher.RunAsync(
            new RailExecOptions(
                ExecutablePath: Path.Combine(_tempRoot, "missing-no-disk-log.exe"),
                FilePath: null,
                WorkingDirectory: _tempRoot,
                Arguments: null,
                PipeName: $"msipc.sess.nodisk.{Guid.NewGuid():N}",
                GracePeriodSeconds: 0,
                DiagnosticLogPath: null,
                MonitorInteractiveDesktopWindows: false,
                CreateNoWindow: true),
            ct);

        Assert.Equal(1, exitCode);
        if (!existedBefore)
        {
            Assert.False(File.Exists(legacyRailLogPath));
        }
        else
        {
            Assert.Equal(lastWriteBefore, File.GetLastWriteTimeUtc(legacyRailLogPath));
        }

        Assert.Equal(string.Empty, GuestDiagnosticRingBuffer.ReadRailExecLogTail());
    }

    [Fact]
    public void GuestProfileInitializerExtractsUserProfileNamesAndResolvesLocalUserSidsReadOnly()
    {
        // 1. Valid user profile paths (standard, quoted, extended \\?\, forward slashes, and normalized .. segments).
        Assert.Equal("admin", GuestProfileInitializer.TryExtractUserProfileNameFromPath(@"C:\Users\admin\Desktop\tool.exe"));
        Assert.Equal("alice", GuestProfileInitializer.TryExtractUserProfileNameFromPath("\"C:\\Users\\alice\\Downloads\\pkg.msix\""));
        Assert.Equal("admin", GuestProfileInitializer.TryExtractUserProfileNameFromPath(@"\\?\C:\Users\admin\Desktop\a.txt"));
        Assert.Equal("alice", GuestProfileInitializer.TryExtractUserProfileNameFromPath("C:/Users/alice/Downloads/report.pdf"));
        Assert.Equal("admin", GuestProfileInitializer.TryExtractUserProfileNameFromPath(@"C:\Users\Public\..\admin\Desktop\tool.exe"));

        // 2. Built-in non-user folders, traversal into built-in folders, non-Users paths, relative paths, and UNC paths return null.
        Assert.Null(GuestProfileInitializer.TryExtractUserProfileNameFromPath(@"C:\Users\Public\Desktop\a.exe"));
        Assert.Null(GuestProfileInitializer.TryExtractUserProfileNameFromPath(@"C:\Users\Default\NTUSER.DAT"));
        Assert.Null(GuestProfileInitializer.TryExtractUserProfileNameFromPath(@"C:\Users\Default User\Desktop\a.txt"));
        Assert.Null(GuestProfileInitializer.TryExtractUserProfileNameFromPath(@"C:\Users\All Users\Documents\a.txt"));
        Assert.Null(GuestProfileInitializer.TryExtractUserProfileNameFromPath(@"C:\Users\admin\Desktop\..\..\Public\Desktop\a.exe"));
        Assert.Null(GuestProfileInitializer.TryExtractUserProfileNameFromPath(@"C:\Shared\a.exe"));
        Assert.Null(GuestProfileInitializer.TryExtractUserProfileNameFromPath(@"Users\admin\Desktop\a.exe"));
        Assert.Null(GuestProfileInitializer.TryExtractUserProfileNameFromPath(@"\\server\share\Users\admin\Desktop\a.exe"));
        Assert.Null(GuestProfileInitializer.TryExtractUserProfileNameFromPath(string.Empty));
        Assert.Null(GuestProfileInitializer.TryExtractUserProfileNameFromPath(null));

        // 3. Read-only LookupAccountNameW + ConvertSidToStringSidW verification against a real Windows account
        //    (NEVER invoke CreateProfile or EnsureUserProfileInitializedBestEffort on the host machine).
        using WindowsIdentity currentIdentity = WindowsIdentity.GetCurrent();
        string? expectedCurrentSid = currentIdentity.User?.Value;

        string[] candidateAccounts =
        [
            Environment.UserName,
            currentIdentity.Name,
            "Administrator",
            "Guest",
        ];

        string? resolvedAccount = null;
        string? resolvedSid = null;
        int resolvedError = -1;
        for (int i = 0; i < candidateAccounts.Length; i++)
        {
            string account = candidateAccounts[i];
            if (string.IsNullOrWhiteSpace(account))
            {
                continue;
            }

            if (GuestProfileInitializer.TryLookupLocalUserSid(account, out string? sid, out int win32Error))
            {
                resolvedAccount = account;
                resolvedSid = sid;
                resolvedError = win32Error;
                break;
            }
        }

        Assert.NotNull(resolvedAccount);
        Assert.Equal(0, resolvedError);
        Assert.NotNull(resolvedSid);
        Assert.StartsWith("S-1-5-", resolvedSid, StringComparison.Ordinal);

        if (string.Equals(resolvedAccount, Environment.UserName, StringComparison.OrdinalIgnoreCase)
            && !string.IsNullOrWhiteSpace(expectedCurrentSid)
            && expectedCurrentSid.StartsWith("S-1-5-21-", StringComparison.Ordinal))
        {
            Assert.Equal(expectedCurrentSid, resolvedSid, StringComparer.OrdinalIgnoreCase);
        }

        // Well-known non-user group ("Everyone" / localized WorldSid) must be rejected by the SidTypeUser check.
        string worldGroupName = new SecurityIdentifier(WellKnownSidType.WorldSid, domainSid: null)
            .Translate(typeof(NTAccount))
            .Value;
        bool groupLookup = GuestProfileInitializer.TryLookupLocalUserSid(worldGroupName, out string? groupSid, out _);
        Assert.False(groupLookup);
        Assert.Null(groupSid);

        // Non-existent user fails cleanly without throwing and returns a non-zero Win32 error.
        string missingUser = $"sandvisor_missing_user_{Guid.NewGuid():N}";
        bool missingLookup = GuestProfileInitializer.TryLookupLocalUserSid(missingUser, out string? missingSid, out int missingError);
        Assert.False(missingLookup);
        Assert.Null(missingSid);
        Assert.NotEqual(0, missingError);

        // Blank username fails cleanly without invoking native lookup.
        bool blankLookup = GuestProfileInitializer.TryLookupLocalUserSid("   ", out string? blankSid, out int blankError);
        Assert.False(blankLookup);
        Assert.Null(blankSid);
        Assert.Equal(0, blankError);
    }

    [Fact]
    public async Task GuestProfileInitializerEnforcesMaxPathBufferRetriesTransientRpcAndFailsFastOnControlServer()
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(25));
        CancellationToken ct = timeoutCts.Token;

        Assert.Equal(260u, GuestProfileInitializer.MaxProfilePathBufferChars);

        string tempRoot = Path.Combine(Path.GetTempPath(), $"sandvisor-profile-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        GuestProfileInitializer.ClearCacheForTesting();

        try
        {
            // 1. Registry-first fast path: when ProfileList\<SID>\ProfileImagePath + NTUSER.DAT exist
            //    (including an already-disambiguated profile root), skip CreateProfile RPC completely,
            //    create Desktop/Downloads, and satisfy subsequent path checks from dual-key cache in O(1).
            string taintedProfileDir = Path.Combine(tempRoot, "Users", "admin.DESKTOP-DMN4YNR");
            Directory.CreateDirectory(taintedProfileDir);
            await File.WriteAllBytesAsync(Path.Combine(taintedProfileDir, "NTUSER.DAT"), [0x72, 0x65, 0x67, 0x66], ct);

            int lookupCalls = 0;
            int createProfileCalls = 0;
            var fastPathOps = new GuestProfileInitializer.Operations(
                TryLookupLocalUserSid: (string user, out string? sid, out int err) =>
                {
                    lookupCalls++;
                    if (string.Equals(user, "admin", StringComparison.OrdinalIgnoreCase))
                    {
                        sid = "S-1-5-21-100-200-300-1001";
                        err = 0;
                        return true;
                    }

                    sid = null;
                    err = GuestSystemNative.ErrorNoneMapped;
                    return false;
                },
                TryResolveRegisteredProfilePath: _ => taintedProfileDir,
                IsInitializedProfileDirectory: path =>
                    Directory.Exists(path) && File.Exists(Path.Combine(path, "NTUSER.DAT")),
                InvokeCreateProfile: (string _, string _, uint _, out string? created) =>
                {
                    createProfileCalls++;
                    created = null;
                    return 0;
                },
                RemoveShortName: (root, _) => Assert.Fail($"The existing profile '{root}' must stay unchanged."),
                EnsureStandardSubdirectories: (root, _) =>
                {
                    Directory.CreateDirectory(Path.Combine(root, "Desktop"));
                    Directory.CreateDirectory(Path.Combine(root, "Downloads"));
                },
                SleepMilliseconds: _ => { });

            GuestProfileEnsureResult fastResult = GuestProfileInitializer.EnsureUserProfileInitialized("admin", operations: fastPathOps);
            Assert.Equal(GuestProfileEnsureStatus.AlreadyRegistered, fastResult.Status);
            Assert.Equal(taintedProfileDir, fastResult.ProfileRootPath);
            Assert.Equal(1, lookupCalls);
            Assert.Equal(0, createProfileCalls);
            Assert.True(Directory.Exists(Path.Combine(taintedProfileDir, "Desktop")));
            Assert.True(Directory.Exists(Path.Combine(taintedProfileDir, "Downloads")));
            Assert.Equal(taintedProfileDir, GuestProfileInitializer.TryGetResolvedProfilePath("admin", fastPathOps));

            // Subsequent checks targeting a disambiguated path under C:\Users\admin.DESKTOP-DMN4YNR hit dual-key cache.
            string simulatedDisambiguatedDrop = @"C:\Users\admin.DESKTOP-DMN4YNR\Desktop\workbuddy2api-hub";
            GuestProfileInitializer.ClearCacheForTesting();
            int disambiguatedLookups = 0;
            var disambiguatedOps = fastPathOps with
            {
                TryLookupLocalUserSid = (string user, out string? sid, out int err) =>
                {
                    disambiguatedLookups++;
                    if (string.Equals(user, "admin", StringComparison.OrdinalIgnoreCase))
                    {
                        sid = "S-1-5-21-100-200-300-1001";
                        err = 0;
                        return true;
                    }

                    sid = null;
                    err = GuestSystemNative.ErrorNoneMapped;
                    return false;
                },
                TryResolveRegisteredProfilePath = _ => @"C:\Users\admin.DESKTOP-DMN4YNR",
                IsInitializedProfileDirectory = path =>
                    string.Equals(path, @"C:\Users\admin.DESKTOP-DMN4YNR", StringComparison.OrdinalIgnoreCase),
                EnsureStandardSubdirectories = (_, _) => { },
            };
            Assert.Equal(
                GuestProfileEnsureStatus.AlreadyRegistered,
                GuestProfileInitializer.EnsureUserProfileInitialized("admin", operations: disambiguatedOps).Status);
            Assert.Equal(1, disambiguatedLookups);

            GuestProfileEnsureResult cachedPathResult = GuestProfileInitializer.EnsureUserProfileForPath(
                simulatedDisambiguatedDrop,
                operations: disambiguatedOps);
            Assert.Equal(GuestProfileEnsureStatus.AlreadyRegistered, cachedPathResult.Status);
            Assert.Equal(@"C:\Users\admin.DESKTOP-DMN4YNR", cachedPathResult.ProfileRootPath);
            Assert.Equal(1, disambiguatedLookups);

            // 2. Transient ProfSvc RPC errors retry up to MaxCreateProfileAttempts with cchProfilePath == 260u;
            //    a bare directory without NTUSER.DAT does NOT short-circuit CreateProfile. The new folder keeps
            //    its long name only, because Windows would build %TEMP% from the 8.3 alias.
            GuestProfileInitializer.ClearCacheForTesting();
            string bareUnregisteredDir = Path.Combine(tempRoot, "Users", "bare-admin");
            string bareShortNameDir = Path.Combine(tempRoot, "Users", "BARE-A~1");
            Directory.CreateDirectory(bareUnregisteredDir);
            List<uint> observedBufferSizes = [];
            List<int> observedSleeps = [];
            int attemptCount = 0;

            var retryOps = new GuestProfileInitializer.Operations(
                TryLookupLocalUserSid: (string _, out string? sid, out int err) =>
                {
                    sid = "S-1-5-21-100-200-300-1002";
                    err = 0;
                    return true;
                },
                TryResolveRegisteredProfilePath: _ => bareUnregisteredDir,
                IsInitializedProfileDirectory: path =>
                    Directory.Exists(path) && File.Exists(Path.Combine(path, "NTUSER.DAT")),
                InvokeCreateProfile: (string _, string _, uint cch, out string? created) =>
                {
                    observedBufferSizes.Add(cch);
                    attemptCount++;
                    if (attemptCount == 1)
                    {
                        created = null;
                        return GuestSystemNative.HResultRpcServerUnavailable;
                    }

                    if (attemptCount == 2)
                    {
                        created = null;
                        return GuestSystemNative.HResultEptNotRegistered;
                    }

                    created = bareUnregisteredDir;
                    return 0;
                },
                RemoveShortName: GuestProfileInitializer.RemoveShortNameBestEffort,
                EnsureStandardSubdirectories: (root, _) =>
                {
                    Directory.CreateDirectory(Path.Combine(root, "Desktop"));
                    Directory.CreateDirectory(Path.Combine(root, "Downloads"));
                },
                SleepMilliseconds: ms => observedSleeps.Add(ms));

            GuestProfileEnsureResult retryResult = GuestProfileInitializer.EnsureUserProfileInitialized("admin", operations: retryOps);
            Assert.Equal(GuestProfileEnsureStatus.Initialized, retryResult.Status);
            Assert.Equal(bareUnregisteredDir, retryResult.ProfileRootPath);
            Assert.True(Directory.Exists(Path.Combine(bareUnregisteredDir, "Desktop")));
            Assert.False(Directory.Exists(bareShortNameDir));
            Assert.Equal(3, attemptCount);
            Assert.All(observedBufferSizes, size => Assert.Equal(260u, size));
            Assert.Equal([GuestProfileInitializer.CreateProfileRetryDelayMs, GuestProfileInitializer.CreateProfileRetryDelayMs], observedSleeps);

            // 3. Non-transient CreateProfile error (e.g., 0x800706F7) fails immediately without retry or caching.
            GuestProfileInitializer.ClearCacheForTesting();
            int nonTransientCalls = 0;
            const int RpcBadStubData = unchecked((int)0x800706F7);
            var failOps = retryOps with
            {
                TryResolveRegisteredProfilePath = _ => null,
                InvokeCreateProfile = (string _, string _, uint cch, out string? created) =>
                {
                    Assert.Equal(260u, cch);
                    nonTransientCalls++;
                    created = null;
                    return RpcBadStubData;
                },
                SleepMilliseconds = _ => Assert.Fail("Non-transient CreateProfile failures must not retry/sleep."),
            };

            GuestProfileEnsureResult failedResult = GuestProfileInitializer.EnsureUserProfileInitialized("admin", operations: failOps);
            Assert.Equal(GuestProfileEnsureStatus.Failed, failedResult.Status);
            Assert.Equal(RpcBadStubData, failedResult.ErrorCode);
            Assert.Equal(1, nonTransientCalls);
            Assert.False(GuestProfileInitializer.IsProfileCachedInitialized("admin"));

            // 4. ERROR_ALREADY_EXISTS (0x800700B7) resolves ProfileImagePath from registry when pszProfilePath is empty,
            //    and ERROR_NONE_MAPPED (1332) classifies non-user folder names as NotALocalUser (not Failed).
            GuestProfileInitializer.ClearCacheForTesting();
            var alreadyExistsOps = retryOps with
            {
                TryResolveRegisteredProfilePath = _ => @"C:\Users\admin.DESKTOP-EXISTING",
                IsInitializedProfileDirectory = _ => false,
                InvokeCreateProfile = (string _, string _, uint cch, out string? created) =>
                {
                    Assert.Equal(260u, cch);
                    created = null;
                    return GuestSystemNative.HResultAlreadyExists;
                },
                EnsureStandardSubdirectories = (_, _) => { },
            };
            GuestProfileEnsureResult alreadyExistsResult = GuestProfileInitializer.EnsureUserProfileInitialized("admin", operations: alreadyExistsOps);
            Assert.Equal(GuestProfileEnsureStatus.AlreadyRegistered, alreadyExistsResult.Status);
            Assert.Equal(@"C:\Users\admin.DESKTOP-EXISTING", alreadyExistsResult.ProfileRootPath);

            GuestProfileInitializer.ClearCacheForTesting();
            var nonUserOps = failOps with
            {
                TryLookupLocalUserSid = (string _, out string? sid, out int err) =>
                {
                    sid = null;
                    err = GuestSystemNative.ErrorNoneMapped;
                    return false;
                },
            };
            GuestProfileEnsureResult nonUserResult = GuestProfileInitializer.EnsureUserProfileForPath(
                @"C:\Users\CustomMountFolder\data.txt",
                operations: nonUserOps);
            Assert.Equal(GuestProfileEnsureStatus.NotALocalUser, nonUserResult.Status);

            // 5. Real loopback GuestControlServer reports GuestUserProfilePath on Ping and fails-fast on
            //    ReceiveFile / PrepareDirectoryCopy / MountPlan9Share BEFORE creating orphaned directories
            //    when profile initialization returns Failed, while allowing NotALocalUser / AlreadyRegistered.
            string blockedDir = Path.Combine(tempRoot, "blocked-profile");
            string blockedFile = Path.Combine(blockedDir, "Desktop", "drop.txt");
            string allowedDir = Path.Combine(tempRoot, "allowed-custom");
            string allowedFile = Path.Combine(allowedDir, "Desktop", "ok.txt");

            var listener = new TcpListener(IPAddress.Loopback, 0);
            await using var server = new GuestControlServer(
                listener,
                ensureUserProfileForPathOverride: path =>
                    path.StartsWith(blockedDir, StringComparison.OrdinalIgnoreCase)
                        ? new GuestProfileEnsureResult(GuestProfileEnsureStatus.Failed, ErrorCode: RpcBadStubData)
                        : new GuestProfileEnsureResult(GuestProfileEnsureStatus.NotALocalUser),
                resolveGuestUserProfilePathOverride: () => @"C:\Users\admin.DESKTOP-DMN4YNR");
            server.Start();
            int port = Assert.NotNull(server.LocalListenPort);
            using var tcpClient = new TcpClient();
            await tcpClient.ConnectAsync(IPAddress.Loopback, port, ct);
            await using NetworkStream stream = tcpClient.GetStream();

            GuestControlResponse pingResponse = await SendControlRequestAsync(
                stream,
                new GuestControlRequest("req-ping-prof", GuestControlCommands.Ping),
                ct);
            Assert.True(pingResponse.Success);
            Assert.Equal(@"C:\Users\admin.DESKTOP-DMN4YNR", pingResponse.GuestUserProfilePath);

            GuestControlResponse blockedReceive = await SendControlRequestAsync(
                stream,
                new GuestControlRequest(
                    "req-recv-blocked",
                    GuestControlCommands.ReceiveFile,
                    DestinationPath: blockedFile,
                    ContentBase64: Convert.ToBase64String("abc"u8.ToArray()),
                    IsFinalChunk: true,
                    FileOffset: 0),
                ct);
            Assert.False(blockedReceive.Success);
            Assert.Contains("0x800706F7", blockedReceive.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);
            Assert.False(Directory.Exists(blockedDir));

            GuestControlResponse blockedPrep = await SendControlRequestAsync(
                stream,
                new GuestControlRequest(
                    "req-prep-blocked",
                    GuestControlCommands.PrepareDirectoryCopy,
                    DestinationPath: Path.Combine(blockedDir, "Desktop", "folder")),
                ct);
            Assert.False(blockedPrep.Success);
            Assert.False(Directory.Exists(blockedDir));

            GuestControlResponse blockedMount = await SendControlRequestAsync(
                stream,
                new GuestControlRequest(
                    "req-mount-blocked",
                    GuestControlCommands.MountPlan9Share,
                    ShareAccessName: "Incoming",
                    MountPoint: Path.Combine(blockedDir, "Desktop", "mapped")),
                ct);
            Assert.False(blockedMount.Success);
            Assert.False(Directory.Exists(blockedDir));

            GuestControlResponse allowedReceive = await SendControlRequestAsync(
                stream,
                new GuestControlRequest(
                    "req-recv-allowed",
                    GuestControlCommands.ReceiveFile,
                    DestinationPath: allowedFile,
                    ContentBase64: Convert.ToBase64String("ok"u8.ToArray()),
                    IsFinalChunk: true,
                    FileOffset: 0),
                ct);
            Assert.True(allowedReceive.Success);
            Assert.Equal("ok", await File.ReadAllTextAsync(allowedFile, ct));
        }
        finally
        {
            GuestProfileInitializer.ClearCacheForTesting();
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public async Task HvSocketChannelAuthBootstrapsOnceAndEnforcesMutualAuthAcrossControlRdpAndVpn()
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(25));
        CancellationToken ct = timeoutCts.Token;

        var keyStore = new GuestSessionKeyStore(
            enableVolatileRegistryPersistence: false,
            requireAuthenticatedChannelsForVpnAndRdp: true);

        await using var rdpEchoTarget = new LoopbackTcpEchoServer();
        var rdpListener = new TcpListener(IPAddress.Loopback, 0);
        await using var rdpBridge = new GuestRdpBridge(
            rdpListener,
            targetPort: rdpEchoTarget.Port,
            ownsListener: true,
            sessionKeyStore: keyStore);
        rdpBridge.Start();

        var vpnMuxListener = new TcpListener(IPAddress.Loopback, 0);
        await using var vpnService = new GuestVpnTunnelService(
            vpnMuxListener,
            ownsListener: true,
            enforceTunnelProcessPid: false,
            launchTunnelBinary: false,
            sessionKeyStore: keyStore);
        await vpnService.EnableAsync(SandvisorConstants.GuestVpnMtu, ct);

        await using var controlServer = GuestControlServer.CreateForTcpLoopback(
            listenPort: 0,
            sessionKeyStore: keyStore);
        controlServer.Start();

        int controlPort = controlServer.LocalListenPort!.Value;
        int rdpPort = rdpBridge.LocalListenPort!.Value;
        int vpnMuxPort = vpnService.MuxTcpListenPort!.Value;

        // 1. Before bootstrap: Control accepts unauthenticated Ping (reporting AuthProtocolVersion = 1),
        //    while RDP and VPN fail closed because requireAuthenticatedChannelsForVpnAndRdp is enabled.
        using (var prePingClient = new TcpClient { NoDelay = true })
        {
            await prePingClient.ConnectAsync(IPAddress.Loopback, controlPort, ct);
            GuestControlResponse prePing = await SendControlRequestAsync(
                prePingClient.GetStream(),
                new GuestControlRequest("pre-ping", GuestControlCommands.Ping),
                ct);
            Assert.True(prePing.Success);
            Assert.Equal(HvSocketChannelAuth.ProtocolVersion, prePing.AuthProtocolVersion);
        }

        using (var preRdpClient = new TcpClient { NoDelay = true })
        {
            await preRdpClient.ConnectAsync(IPAddress.Loopback, rdpPort, ct);
            bool preRdpRejected;
            try
            {
                await preRdpClient.GetStream().WriteAsync("raw-rdp-before-bootstrap"u8.ToArray(), ct);
                byte[] probe = new byte[16];
                int rdpRead = await preRdpClient.GetStream().ReadAsync(probe, ct);
                preRdpRejected = rdpRead == 0;
            }
            catch (IOException)
            {
                preRdpRejected = true;
            }

            Assert.True(preRdpRejected, "Unauthenticated pre-bootstrap RDP connection must be rejected.");
        }

        // 2. Bootstrap K_vm once over Control -> succeeds and closes the one-shot bootstrap stream.
        byte[] sessionKey = HvSocketChannelAuth.CreateSessionKey();
        byte[] wrongKey = HvSocketChannelAuth.CreateSessionKey();

        using (var bootstrapClient = new TcpClient { NoDelay = true })
        {
            await bootstrapClient.ConnectAsync(IPAddress.Loopback, controlPort, ct);
            NetworkStream bsStream = bootstrapClient.GetStream();
            GuestControlResponse bsResp = await SendControlRequestAsync(
                bsStream,
                new GuestControlRequest(
                    "bootstrap-1",
                    GuestControlCommands.BootstrapSessionKey,
                    SessionKeyBase64: Convert.ToBase64String(sessionKey)),
                ct);
            Assert.True(bsResp.Success, bsResp.ErrorMessage);
            Assert.True(keyStore.IsInitialized);

            // Bootstrap stream must close immediately so no unauthenticated follow-up rides on it.
            GuestControlResponse? trailing = await IpcFraming.ReceiveAsync(
                bsStream,
                SandvisorIpcJsonContext.Default.GuestControlResponse,
                ct);
            Assert.Null(trailing);
        }

        // 3. After bootstrap: unauthenticated Control, wrong-key Control, and cross-channel tag replay all fail.
        using (var unauthControl = new TcpClient { NoDelay = true })
        {
            await unauthControl.ConnectAsync(IPAddress.Loopback, controlPort, ct);
            bool unauthRejected;
            try
            {
                await IpcFraming.SendAsync(
                    unauthControl.GetStream(),
                    new GuestControlRequest("unauth-ping", GuestControlCommands.Ping),
                    SandvisorIpcJsonContext.Default.GuestControlRequest,
                    ct);
                GuestControlResponse? unauthResp = await IpcFraming.ReceiveAsync(
                    unauthControl.GetStream(),
                    SandvisorIpcJsonContext.Default.GuestControlResponse,
                    ct);
                unauthRejected = unauthResp is null;
            }
            catch (IOException)
            {
                unauthRejected = true;
            }

            Assert.True(unauthRejected, "Unauthenticated Control connection after bootstrap must be rejected.");
        }

        using (var wrongKeyControl = new TcpClient { NoDelay = true })
        {
            await wrongKeyControl.ConnectAsync(IPAddress.Loopback, controlPort, ct);
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
                HvSocketChannelAuth.AuthenticateClientAsync(
                    wrongKeyControl.GetStream(),
                    wrongKey,
                    HvSocketAuthChannel.Control,
                    cancellationToken: ct));
        }

        using (var crossChannelControl = new TcpClient { NoDelay = true })
        {
            await crossChannelControl.ConnectAsync(IPAddress.Loopback, controlPort, ct);
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
                HvSocketChannelAuth.AuthenticateClientAsync(
                    crossChannelControl.GetStream(),
                    sessionKey,
                    HvSocketAuthChannel.Vpn,
                    cancellationToken: ct));
        }

        // 4. Authenticated Control succeeds AND rejects a second BootstrapSessionKey (one-shot lockout).
        using (var authControl = new TcpClient { NoDelay = true })
        {
            await authControl.ConnectAsync(IPAddress.Loopback, controlPort, ct);
            NetworkStream stream = authControl.GetStream();
            await HvSocketChannelAuth.AuthenticateClientAsync(
                stream,
                sessionKey,
                HvSocketAuthChannel.Control,
                cancellationToken: ct);

            GuestControlResponse authPing = await SendControlRequestAsync(
                stream,
                new GuestControlRequest("auth-ping", GuestControlCommands.Ping),
                ct);
            Assert.True(authPing.Success);

            GuestControlResponse secondBootstrap = await SendControlRequestAsync(
                stream,
                new GuestControlRequest(
                    "bootstrap-2",
                    GuestControlCommands.BootstrapSessionKey,
                    SessionKeyBase64: Convert.ToBase64String(wrongKey)),
                ct);
            Assert.False(secondBootstrap.Success);
            Assert.Contains("already been bootstrapped", secondBootstrap.ErrorMessage, StringComparison.OrdinalIgnoreCase);
        }

        // 5. Authenticated RDP relays full-duplex bytes cleanly while wrong-key RDP fails.
        using (var badRdp = new TcpClient { NoDelay = true })
        {
            await badRdp.ConnectAsync(IPAddress.Loopback, rdpPort, ct);
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
                HvSocketChannelAuth.AuthenticateClientAsync(
                    badRdp.GetStream(),
                    wrongKey,
                    HvSocketAuthChannel.Rdp,
                    cancellationToken: ct));
        }

        using (var goodRdp = new TcpClient { NoDelay = true })
        {
            await goodRdp.ConnectAsync(IPAddress.Loopback, rdpPort, ct);
            NetworkStream rdpStream = goodRdp.GetStream();
            await HvSocketChannelAuth.AuthenticateClientAsync(
                rdpStream,
                sessionKey,
                HvSocketAuthChannel.Rdp,
                cancellationToken: ct);

            byte[] rdpPayload = "authenticated-rdp-frame"u8.ToArray();
            byte[] rdpEcho = await ExchangeFullDuplexAsync(rdpStream, rdpPayload, ct);
            Assert.Equal(rdpPayload, rdpEcho);
        }

        // 6. Authenticated VPN mux survives an unauthenticated/wrong-key rogue connection attempt without reset.
        using var goodVpnClient = new TcpClient { NoDelay = true };
        await goodVpnClient.ConnectAsync(IPAddress.Loopback, vpnMuxPort, ct);
        NetworkStream goodVpnStream = goodVpnClient.GetStream();
        await HvSocketChannelAuth.AuthenticateClientAsync(
            goodVpnStream,
            sessionKey,
            HvSocketAuthChannel.Vpn,
            cancellationToken: ct);

        await using var hostMux = new VpnTunnelMux(goodVpnStream, ownsTransport: false);
        DateTimeOffset muxDeadline = DateTimeOffset.UtcNow.AddSeconds(5);
        while (!vpnService.IsMuxConnected && DateTimeOffset.UtcNow < muxDeadline)
        {
            await Task.Delay(20, ct);
        }

        Assert.True(vpnService.IsMuxConnected);

        // Rogue unauthenticated connection to VPN mux port must be rejected without disturbing active hostMux!
        using (var rogueVpnClient = new TcpClient { NoDelay = true })
        {
            await rogueVpnClient.ConnectAsync(IPAddress.Loopback, vpnMuxPort, ct);
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
                HvSocketChannelAuth.AuthenticateClientAsync(
                    rogueVpnClient.GetStream(),
                    wrongKey,
                    HvSocketAuthChannel.Vpn,
                    cancellationToken: ct));
        }

        await Task.Delay(100, ct);
        Assert.True(hostMux.IsConnected);
        Assert.True(vpnService.IsMuxConnected);
    }

    [Fact]
    public async Task GuestControlServerHardensRailTrackerUpgradePathAndClipboardPolicySafely()
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(25));
        CancellationToken ct = timeoutCts.Token;

        // 1. A4 RAIL tracker hardening: rejects self PID and PID 4; blocks unowned Update/Exited(TerminateOrphanedElevated)
        //    from another connection; terminates owned elevated process when owner sends Exited.
        string pipeName = $"Sandvisor.Test.RailSec.{Guid.NewGuid():N}";
        await using var defaultServer = GuestControlServer.CreateForTcpLoopback(
            listenPort: 0,
            railTrackerPipeName: pipeName);
        defaultServer.Start();

        string cmdExe = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        using Process ownedTarget = Process.Start(new ProcessStartInfo
        {
            FileName = cmdExe,
            Arguments = "/c ping -n 30 127.0.0.1 >nul",
            UseShellExecute = false,
            CreateNoWindow = true,
        })!;

        try
        {
            using var ownerPipe = new System.IO.Pipes.NamedPipeClientStream(
                ".",
                pipeName,
                System.IO.Pipes.PipeDirection.InOut,
                System.IO.Pipes.PipeOptions.Asynchronous);
            await ownerPipe.ConnectAsync(3000, ct);

            // Reject self PID and System PID 4.
            foreach (int forbiddenPid in new[] { Environment.ProcessId, 4 })
            {
                await IpcFraming.SendAsync(
                    ownerPipe,
                    new RailTrackerMessage(
                        Action: RailTrackerActions.AttachPid,
                        SessionId: "forbidden-pid-sess",
                        ProcessId: forbiddenPid,
                        ActiveProcessCount: 1,
                        GracePeriodSeconds: 0),
                    RailTrackerJsonContext.Default.RailTrackerMessage,
                    ct);
                RailTrackerAck? rejectAck = await IpcFraming.ReceiveAsync(
                    ownerPipe,
                    RailTrackerJsonContext.Default.RailTrackerAck,
                    ct);
                Assert.NotNull(rejectAck);
                Assert.False(rejectAck.Success);
            }

            // Owner attaches valid same-session same-SID child process.
            await IpcFraming.SendAsync(
                ownerPipe,
                new RailTrackerMessage(
                    Action: RailTrackerActions.AttachPid,
                    SessionId: "owner-elev-sess",
                    ProcessId: ownedTarget.Id,
                    ActiveProcessCount: 1,
                    GracePeriodSeconds: 0,
                    TargetPath: cmdExe),
                RailTrackerJsonContext.Default.RailTrackerMessage,
                ct);
            RailTrackerAck? attachAck = await IpcFraming.ReceiveAsync(
                ownerPipe,
                RailTrackerJsonContext.Default.RailTrackerAck,
                ct);
            Assert.NotNull(attachAck);
            Assert.True(attachAck.Success, attachAck.ErrorMessage);

            await IpcFraming.SendAsync(
                ownerPipe,
                new RailTrackerMessage(
                    Action: RailTrackerActions.Start,
                    SessionId: "owner-elev-sess",
                    ProcessId: ownedTarget.Id,
                    ActiveProcessCount: 1,
                    GracePeriodSeconds: 0,
                    TargetPath: cmdExe),
                RailTrackerJsonContext.Default.RailTrackerMessage,
                ct);
            RailTrackerAck? startAck = await IpcFraming.ReceiveAsync(
                ownerPipe,
                RailTrackerJsonContext.Default.RailTrackerAck,
                ct);
            Assert.NotNull(startAck);
            Assert.True(startAck.Success);

            // Second connection tries to hijack (Start/PreLaunch) or spoof Update/Exited(TerminateOrphanedElevated) for owner-elev-sess.
            using (var spoofPipe = new System.IO.Pipes.NamedPipeClientStream(
                ".",
                pipeName,
                System.IO.Pipes.PipeDirection.InOut,
                System.IO.Pipes.PipeOptions.Asynchronous))
            {
                await spoofPipe.ConnectAsync(3000, ct);

                await IpcFraming.SendAsync(
                    spoofPipe,
                    new RailTrackerMessage(
                        Action: RailTrackerActions.Start,
                        SessionId: "owner-elev-sess",
                        ProcessId: ownedTarget.Id,
                        ActiveProcessCount: 1,
                        GracePeriodSeconds: 0),
                    RailTrackerJsonContext.Default.RailTrackerMessage,
                    ct);
                RailTrackerAck? spoofStartAck = await IpcFraming.ReceiveAsync(
                    spoofPipe,
                    RailTrackerJsonContext.Default.RailTrackerAck,
                    ct);
                Assert.NotNull(spoofStartAck);
                Assert.False(spoofStartAck.Success);

                await IpcFraming.SendAsync(
                    spoofPipe,
                    new RailTrackerMessage(
                        Action: RailTrackerActions.Update,
                        SessionId: "owner-elev-sess",
                        ProcessId: ownedTarget.Id,
                        ActiveProcessCount: 0,
                        GracePeriodSeconds: 0),
                    RailTrackerJsonContext.Default.RailTrackerMessage,
                    ct);
                RailTrackerAck? spoofUpdateAck = await IpcFraming.ReceiveAsync(
                    spoofPipe,
                    RailTrackerJsonContext.Default.RailTrackerAck,
                    ct);
                Assert.NotNull(spoofUpdateAck);
                Assert.False(spoofUpdateAck.Success);

                await IpcFraming.SendAsync(
                    spoofPipe,
                    new RailTrackerMessage(
                        Action: RailTrackerActions.Exited,
                        SessionId: "owner-elev-sess",
                        ProcessId: ownedTarget.Id,
                        ActiveProcessCount: 0,
                        GracePeriodSeconds: 0,
                        TerminateOrphanedElevated: true),
                    RailTrackerJsonContext.Default.RailTrackerMessage,
                    ct);
                RailTrackerAck? spoofExitAck = await IpcFraming.ReceiveAsync(
                    spoofPipe,
                    RailTrackerJsonContext.Default.RailTrackerAck,
                    ct);
                Assert.NotNull(spoofExitAck);
                Assert.True(spoofExitAck.Session0ActiveProcessCount >= 1);
            }

            Assert.False(ownedTarget.HasExited);

            // Legitimate owner tears down its own session cleanly.
            await IpcFraming.SendAsync(
                ownerPipe,
                new RailTrackerMessage(
                    Action: RailTrackerActions.Exited,
                    SessionId: "owner-elev-sess",
                    ProcessId: ownedTarget.Id,
                    ActiveProcessCount: 0,
                    GracePeriodSeconds: 0,
                    TerminateOrphanedElevated: true),
                RailTrackerJsonContext.Default.RailTrackerMessage,
                ct);
            RailTrackerAck? ownerExitAck = await IpcFraming.ReceiveAsync(
                ownerPipe,
                RailTrackerJsonContext.Default.RailTrackerAck,
                ct);
            Assert.NotNull(ownerExitAck);
            Assert.True(ownerExitAck.Success);
            Assert.Equal(0, ownerExitAck.Session0ActiveProcessCount);

            await ownedTarget.WaitForExitAsync(ct).WaitAsync(TimeSpan.FromSeconds(5), ct);
            Assert.True(ownedTarget.HasExited);
        }
        finally
        {
            if (!ownedTarget.HasExited)
            {
                ownedTarget.Kill(entireProcessTree: true);
            }
        }

        // 2. A3 UpgradeAgent path restriction: rejects outside-directory and nested-subdirectory staged paths.
        string outsideStaged = Path.Combine(_tempRoot, "outside-agent.next");
        await File.WriteAllBytesAsync(outsideStaged, "payload"u8.ToArray(), ct);
        GuestControlResponse outsideResp = await defaultServer.HandleRequestAsync(
            new GuestControlRequest(
                "upgrade-outside",
                GuestControlCommands.UpgradeAgent,
                FilePath: outsideStaged,
                ExpectedSha256: "0000000000000000000000000000000000000000000000000000000000000000"),
            ct);
        Assert.False(outsideResp.Success);
        Assert.Contains("GuestAgent directory", outsideResp.ErrorMessage, StringComparison.OrdinalIgnoreCase);

        string nestedDir = Path.Combine(_tempRoot, "nested");
        Directory.CreateDirectory(nestedDir);
        string nestedStaged = Path.Combine(nestedDir, "nested-agent.next");
        await File.WriteAllBytesAsync(nestedStaged, "payload"u8.ToArray(), ct);
        await using var scopedUpgradeServer = GuestControlServer.CreateForTcpLoopback(
            listenPort: 0,
            allowedUpgradeDirectory: _tempRoot);
        GuestControlResponse nestedResp = await scopedUpgradeServer.HandleRequestAsync(
            new GuestControlRequest(
                "upgrade-nested",
                GuestControlCommands.UpgradeAgent,
                FilePath: nestedStaged,
                ExpectedSha256: "0000000000000000000000000000000000000000000000000000000000000000"),
            ct);
        Assert.False(nestedResp.Success);
        Assert.Contains("GuestAgent directory", nestedResp.ErrorMessage, StringComparison.OrdinalIgnoreCase);

        // 3. E1 ApplyClipboardPolicyToHive sets and clears SCClipLevel=0 cleanly on an isolated HKCU test root (never HKLM).
        string isolatedHkcuRootPath = $@"Software\SandvisorTest\ClipboardPolicy_{Guid.NewGuid():N}";
        try
        {
            using RegistryKey isolatedRoot = Registry.CurrentUser.CreateSubKey(isolatedHkcuRootPath, writable: true);
            GuestControlServer.ApplyClipboardPolicyToHive(isolatedRoot, restrictGuestToHostClipboard: true);
            using (RegistryKey? tsKey = isolatedRoot.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"))
            {
                Assert.NotNull(tsKey);
                Assert.Equal(0, Convert.ToInt32(tsKey.GetValue("SCClipLevel"), System.Globalization.CultureInfo.InvariantCulture));
            }

            GuestControlServer.ApplyClipboardPolicyToHive(isolatedRoot, restrictGuestToHostClipboard: false);
            using (RegistryKey? tsKeyAfter = isolatedRoot.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"))
            {
                Assert.NotNull(tsKeyAfter);
                Assert.Null(tsKeyAfter.GetValue("SCClipLevel"));
            }
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(isolatedHkcuRootPath, throwOnMissingSubKey: false);
        }
    }

    public ValueTask DisposeAsync()
    {
        if (Directory.Exists(_tempRoot))
        {
            try
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
            catch (IOException)
            {
                // Best-effort temp directory cleanup.
            }
        }

        return ValueTask.CompletedTask;
    }

    [Fact]
    public async Task GuestRdpListenerProbePolicyDwordsAndClipboardChangeDetectionWorkEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. Verify GuestBackgroundOptimizationPolicy enforces TCP-only RDP and 1-hour RemoteApp disconnect timeout.
        Assert.Contains(
            GuestBackgroundOptimizationPolicy.MachinePolicyDwords,
            p => string.Equals(p.SubKeyPath, GuestBackgroundOptimizationPolicy.TerminalServicesPoliciesSubKey, StringComparison.OrdinalIgnoreCase)
                && string.Equals(p.ValueName, "SelectTransport", StringComparison.Ordinal)
                && p.Value == 1);
        Assert.Contains(
            GuestBackgroundOptimizationPolicy.MachinePolicyDwords,
            p => string.Equals(p.SubKeyPath, GuestBackgroundOptimizationPolicy.TerminalServicesPoliciesSubKey, StringComparison.OrdinalIgnoreCase)
                && string.Equals(p.ValueName, "RemoteAppLogoffTimeLimit", StringComparison.Ordinal)
                && p.Value == 3_600_000);
        Assert.Contains(
            GuestBackgroundOptimizationPolicy.MachinePolicyDwords,
            p => string.Equals(p.SubKeyPath, GuestBackgroundOptimizationPolicy.TerminalServerControlSubKey, StringComparison.OrdinalIgnoreCase)
                && string.Equals(p.ValueName, "RemoteAppEmptySessionDisconnectTimeoutBeforeFirstAppLaunch", StringComparison.Ordinal)
                && p.Value == 3_600);

        // 2. Verify GuestRdpBridge.IsPortListening against live kernel TCP listener tables
        //    (IPv4 loopback, dual-stack IPv6 ::, pure IPv6 ::1 exclusion, and closed/invalid ports).
        Assert.False(GuestRdpBridge.IsPortListening(0));
        Assert.False(GuestRdpBridge.IsPortListening(-1));
        Assert.False(GuestRdpBridge.IsPortListening(70_000));

        var ipv4Listener = new TcpListener(IPAddress.Loopback, 0);
        ipv4Listener.Start();
        int ipv4Port = ((IPEndPoint)ipv4Listener.LocalEndpoint).Port;
        try
        {
            Assert.True(GuestRdpBridge.IsPortListening(ipv4Port));
        }
        finally
        {
            ipv4Listener.Stop();
        }

        Assert.False(GuestRdpBridge.IsPortListening(ipv4Port));

        var dualStackListener = new TcpListener(IPAddress.IPv6Any, 0);
        dualStackListener.Server.DualMode = true;
        dualStackListener.Start();
        int dualStackPort = ((IPEndPoint)dualStackListener.LocalEndpoint).Port;
        try
        {
            Assert.True(GuestRdpBridge.IsPortListening(dualStackPort));
        }
        finally
        {
            dualStackListener.Stop();
        }

        Assert.False(GuestRdpBridge.IsPortListening(dualStackPort));

        var ipv6LoopbackListener = new TcpListener(IPAddress.IPv6Loopback, 0);
        ipv6LoopbackListener.Start();
        int ipv6OnlyPort = ((IPEndPoint)ipv6LoopbackListener.LocalEndpoint).Port;
        try
        {
            Assert.False(GuestRdpBridge.IsPortListening(ipv6OnlyPort));
        }
        finally
        {
            ipv6LoopbackListener.Stop();
        }

        // 3. Verify GuestControlServer reports RdpListenerReady through Ping and GuestControlClient parses it.
        bool? simulatedRdpReady = false;
        await using var mountManager = new Plan9MountManager(startWinFspDispatcher: false);
        await using GuestControlServer controlServer = GuestControlServer.CreateForTcpLoopback(
            listenPort: 0,
            mountManager: mountManager,
            ownsMountManager: false);
        controlServer.RdpListenerProbeOverride = () => simulatedRdpReady;
        controlServer.Start();

        int controlPort = controlServer.LocalListenPort!.Value;
        var controlClient = new GuestControlClient(
            logger: null,
            customStreamConnector: async (_, token) =>
            {
                var tcp = new TcpClient { NoDelay = true };
                await tcp.ConnectAsync(IPAddress.Loopback, controlPort, token).ConfigureAwait(false);
                return tcp.GetStream();
            });

        GuestAgentIdentity identityNotReady = await controlClient.PingIdentityAsync(Guid.NewGuid(), ct);
        Assert.True(identityNotReady.Ready);
        Assert.Equal(false, identityNotReady.RdpListenerReady);

        simulatedRdpReady = true;
        GuestAgentIdentity identityReady = await controlClient.PingIdentityAsync(Guid.NewGuid(), ct);
        Assert.True(identityReady.Ready);
        Assert.Equal(true, identityReady.RdpListenerReady);

        simulatedRdpReady = null;
        GuestAgentIdentity identityLegacy = await controlClient.PingIdentityAsync(Guid.NewGuid(), ct);
        Assert.True(identityLegacy.Ready);
        Assert.Null(identityLegacy.RdpListenerReady);

        // 3b. Verify InteractiveSessionDisconnected reporting over Ping and ConfirmInteractiveSessionAsync barrier.
        bool? simulatedInteractive = true;
        int simulatedDisconnectedState = 0; // 0 = false, 1 = true, -1 = null (legacy GuestAgent)
        controlServer.InteractiveSessionProbeOverride = () => simulatedInteractive;
        controlServer.InteractiveSessionDisconnectedProbeOverride = () => Volatile.Read(ref simulatedDisconnectedState) switch
        {
            0 => false,
            1 => true,
            _ => null,
        };

        GuestAgentIdentity activeSessionIdentity = await controlClient.PingIdentityAsync(Guid.NewGuid(), ct);
        Assert.True(activeSessionIdentity.Ready);
        Assert.Equal(true, activeSessionIdentity.HasInteractiveUserSession);
        Assert.Equal(false, activeSessionIdentity.InteractiveSessionDisconnected);

        // When requireDisconnected=false (Template Software Store), an active interactive session passes immediately.
        Assert.True(await GuestSessionPrimer.ConfirmInteractiveSessionAsync(
            controlClient,
            Guid.NewGuid(),
            requireDisconnected: false,
            ct));

        // When requireDisconnected=true (Warm Standby / Template provisioning), ConfirmInteractiveSessionAsync
        // MUST wait until WTS reports WTSDisconnected instead of returning while the session is still WTSActive.
        long confirmStart = Stopwatch.GetTimestamp();
        Task flipDisconnectedTask = Task.Run(async () =>
        {
            await Task.Delay(350, ct).ConfigureAwait(false);
            Volatile.Write(ref simulatedDisconnectedState, 1);
        }, ct);

        bool confirmedDisconnected = await GuestSessionPrimer.ConfirmInteractiveSessionAsync(
            controlClient,
            Guid.NewGuid(),
            requireDisconnected: true,
            ct);
        await flipDisconnectedTask;
        Assert.True(confirmedDisconnected);
        Assert.True(Stopwatch.GetElapsedTime(confirmStart) >= TimeSpan.FromMilliseconds(250));

        // Legacy pre-hot-update GuestAgents returning null InteractiveSessionDisconnected remain compatible.
        Volatile.Write(ref simulatedDisconnectedState, -1);
        Assert.True(await GuestSessionPrimer.ConfirmInteractiveSessionAsync(
            controlClient,
            Guid.NewGuid(),
            requireDisconnected: true,
            ct));

        // 4. Verify ApplyClipboardPolicyToHive returns accurate change booleans on an isolated HKCU test key.
        string tempHiveSubKey = $@"Software\SandvisorTestClipboard_{Guid.NewGuid():N}";
        try
        {
            using RegistryKey testRoot = Registry.CurrentUser.CreateSubKey(tempHiveSubKey, writable: true);
            Assert.True(GuestControlServer.ApplyClipboardPolicyToHive(testRoot, restrictGuestToHostClipboard: true));
            Assert.False(GuestControlServer.ApplyClipboardPolicyToHive(testRoot, restrictGuestToHostClipboard: true));
            Assert.True(GuestControlServer.ApplyClipboardPolicyToHive(testRoot, restrictGuestToHostClipboard: false));
            Assert.False(GuestControlServer.ApplyClipboardPolicyToHive(testRoot, restrictGuestToHostClipboard: false));
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(tempHiveSubKey, throwOnMissingSubKey: false);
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

    private static async Task<byte[]> ExchangeFullDuplexAsync(
        NetworkStream stream,
        byte[] payload,
        CancellationToken cancellationToken)
    {
        Task writeTask = Task.Run(
            async () =>
            {
                await stream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
            },
            cancellationToken);

        byte[] received = new byte[payload.Length];
        int totalRead = 0;
        while (totalRead < received.Length)
        {
            int bytesRead = await stream.ReadAsync(
                received.AsMemory(totalRead, received.Length - totalRead),
                cancellationToken).ConfigureAwait(false);
            Assert.True(bytesRead > 0, "Unexpected EOF before full bidirectional payload was echoed.");
            totalRead += bytesRead;
        }

        await writeTask.ConfigureAwait(false);
        return received;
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

    [Fact]
    public async Task GuestAgentRailExecTracksInteractiveProcessTreeOverLocalNamedPipe()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. Verify CLI parsing for --rail-exec mode and explorer /separate folder wrapping.
        GuestAgentOptions parsed = GuestAgentOptions.Parse(
        [
            "--rail-exec",
            "--workdir", @"C:\Shared\Incoming",
            "--exe", @"C:\Windows\explorer.exe",
            "--args", "\"C:\\Shared\\Incoming\"",
        ]);
        Assert.NotNull(parsed.RailExec);
        Assert.Equal(@"C:\Shared\Incoming", parsed.RailExec.WorkingDirectory);
        Assert.Equal(@"C:\Windows\explorer.exe", parsed.RailExec.ExecutablePath);
        Assert.Equal(
            "/separate,\"C:\\Shared\\Incoming\"",
            GuestProcessStarter.BuildSeparateExplorerArguments(parsed.RailExec.Arguments, parsed.RailExec.WorkingDirectory));

        // 2. Start GuestControlServer with an isolated interactive RAIL tracker named pipe.
        string trackerPipeName = $"Sandvisor.RailTracker.Test.{Guid.NewGuid():N}";
        await using var mountManager = new Plan9MountManager(startWinFspDispatcher: false);
        await using GuestControlServer controlServer = GuestControlServer.CreateForTcpLoopback(
            listenPort: 0,
            mountManager: mountManager,
            ownsMountManager: false,
            railTrackerPipeName: trackerPipeName);

        controlServer.Start();
        Assert.True(controlServer.IsRunning);
        Assert.NotNull(controlServer.LocalListenPort);

        using var controlClient = new TcpClient { NoDelay = true };
        await controlClient.ConnectAsync(IPAddress.Loopback, controlServer.LocalListenPort.Value, ct);
        NetworkStream controlStream = controlClient.GetStream();

        GuestControlResponse beforeStatus = await SendGuestControlDirectAsync(
            controlStream,
            new GuestControlRequest("before-1", GuestControlCommands.GetActiveProcesses),
            ct);
        Assert.True(beforeStatus.Success);
        Assert.Equal(0, beforeStatus.ActiveProcessCount);
        Assert.False(beforeStatus.ProcessTreeExited);

        // 3. Launch a real process tree via RailProcessLauncher (--rail-exec) connected to the named pipe.
        string cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        Task<int> railExecTask = Task.Run(
            () => RailProcessLauncher.RunAsync(
                new RailExecOptions(
                    ExecutablePath: cmdPath,
                    FilePath: null,
                    WorkingDirectory: _tempRoot,
                    Arguments: "/c ping -n 3 127.0.0.1 >nul",
                    PipeName: trackerPipeName,
                    GracePeriodSeconds: 1,
                    MonitorInteractiveDesktopWindows: false,
                    CreateNoWindow: true),
                ct),
            ct);

        // Confirm GuestControlServer observes active interactive RAIL process count >= 1 while running.
        bool observedActive = false;
        DateTimeOffset activeDeadline = DateTimeOffset.UtcNow.AddSeconds(10);
        int pollId = 0;
        while (DateTimeOffset.UtcNow < activeDeadline)
        {
            GuestControlResponse activeStatus = await SendGuestControlDirectAsync(
                controlStream,
                new GuestControlRequest($"active-{++pollId}", GuestControlCommands.GetActiveProcesses),
                ct);
            Assert.True(activeStatus.Success);

            if ((activeStatus.ActiveProcessCount ?? 0) >= 1)
            {
                observedActive = true;
                Assert.False(activeStatus.ProcessTreeExited);
                break;
            }

            await Task.Delay(TimeSpan.FromMilliseconds(100), ct);
        }

        Assert.True(observedActive, "GuestControlServer did not observe active RAIL process via local named pipe.");

        // 4. Wait for RailProcessLauncher to complete after process tree exits, then confirm ProcessTreeExited=true.
        int exitCode = await railExecTask.WaitAsync(TimeSpan.FromSeconds(15), ct);
        Assert.Equal(0, exitCode);

        GuestControlResponse? exitedStatus = null;
        DateTimeOffset exitDeadline = DateTimeOffset.UtcNow.AddSeconds(10);
        while (DateTimeOffset.UtcNow < exitDeadline)
        {
            GuestControlResponse status = await SendGuestControlDirectAsync(
                controlStream,
                new GuestControlRequest($"exit-{++pollId}", GuestControlCommands.GetActiveProcesses),
                ct);
            Assert.True(status.Success);

            if (status.ProcessTreeExited == true)
            {
                exitedStatus = status;
                break;
            }

            await Task.Delay(TimeSpan.FromMilliseconds(150), ct);
        }

        Assert.NotNull(exitedStatus);
        Assert.True(exitedStatus.ProcessTreeExited);
        Assert.Equal(0, exitedStatus.ActiveProcessCount);

        // 5. ReceiveFile creates missing parent directories and grants BUILTIN\Users Modify access on the received file.
        string receivedFilePath = Path.Combine(_tempRoot, "received-drop", "notes.txt");
        byte[] payloadBytes = "sandbox drop payload"u8.ToArray();
        GuestControlResponse receiveResp = await SendGuestControlDirectAsync(
            controlStream,
            new GuestControlRequest(
                RequestId: "recv-1",
                Command: GuestControlCommands.ReceiveFile,
                DestinationPath: receivedFilePath,
                ContentBase64: Convert.ToBase64String(payloadBytes),
                FileOffset: 0,
                IsFinalChunk: true),
            ct);
        Assert.True(receiveResp.Success, receiveResp.ErrorMessage);
        Assert.True(File.Exists(receivedFilePath));
        Assert.Equal("sandbox drop payload", await File.ReadAllTextAsync(receivedFilePath, ct));

        var builtinUsersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, domainSid: null);
        FileSecurity receivedSecurity = new FileInfo(receivedFilePath).GetAccessControl();
        AuthorizationRuleCollection fileRules = receivedSecurity.GetAccessRules(
            includeExplicit: true,
            includeInherited: true,
            typeof(SecurityIdentifier));
        bool hasBuiltinUsersModify = false;
        foreach (FileSystemAccessRule rule in fileRules)
        {
            if (rule.AccessControlType == AccessControlType.Allow
                && builtinUsersSid.Equals(rule.IdentityReference)
                && (rule.FileSystemRights & FileSystemRights.Modify) == FileSystemRights.Modify)
            {
                hasBuiltinUsersModify = true;
                break;
            }
        }

        Assert.True(hasBuiltinUsersModify, "Received file must grant BUILTIN\\Users Modify access.");
    }

    [Fact]
    public async Task GuestControlServerRailTrackerAttachPidTracksProcessTreeUntilExit()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string trackerPipeName = $"Sandvisor.RailAttach.Test.{Guid.NewGuid():N}";

        await using var mountManager = new Plan9MountManager(startWinFspDispatcher: false);
        await using GuestControlServer controlServer = GuestControlServer.CreateForTcpLoopback(
            listenPort: 0,
            mountManager: mountManager,
            ownsMountManager: false,
            railTrackerPipeName: trackerPipeName);

        controlServer.Start();
        Assert.NotNull(controlServer.LocalListenPort);

        using var controlClient = new TcpClient { NoDelay = true };
        await controlClient.ConnectAsync(IPAddress.Loopback, controlServer.LocalListenPort.Value, ct);
        NetworkStream controlStream = controlClient.GetStream();

        string cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        using var targetProcess = Process.Start(new ProcessStartInfo
        {
            FileName = cmdPath,
            Arguments = "/c ping -n 3 127.0.0.1 >nul",
            WorkingDirectory = _tempRoot,
            UseShellExecute = false,
            CreateNoWindow = true,
        });
        Assert.NotNull(targetProcess);

        try
        {
            await using var pipeClient = new NamedPipeClientStream(
                ".",
                trackerPipeName,
                PipeDirection.InOut,
                PipeOptions.Asynchronous,
                TokenImpersonationLevel.Identification);
            await pipeClient.ConnectAsync(2500, ct);

            await IpcFraming.SendAsync(
                pipeClient,
                new RailTrackerMessage(
                    Action: RailTrackerActions.AttachPid,
                    SessionId: "elevated-attach-1",
                    ProcessId: targetProcess.Id,
                    ActiveProcessCount: 1,
                    GracePeriodSeconds: 1),
                RailTrackerJsonContext.Default.RailTrackerMessage,
                ct);

            RailTrackerAck? attachAck = await IpcFraming.ReceiveAsync(
                pipeClient,
                RailTrackerJsonContext.Default.RailTrackerAck,
                ct);
            Assert.NotNull(attachAck);
            Assert.True(attachAck.Success, attachAck.ErrorMessage);

            GuestControlResponse activeStatus = await SendGuestControlDirectAsync(
                controlStream,
                new GuestControlRequest("attach-active-1", GuestControlCommands.GetActiveProcesses),
                ct);
            Assert.True(activeStatus.Success);
            Assert.True((activeStatus.ActiveProcessCount ?? 0) >= 1);
            Assert.False(activeStatus.ProcessTreeExited);

            await targetProcess.WaitForExitAsync(ct).WaitAsync(TimeSpan.FromSeconds(15), ct);

            GuestControlResponse? exitedStatus = null;
            DateTimeOffset exitDeadline = DateTimeOffset.UtcNow.AddSeconds(10);
            int pollId = 0;
            while (DateTimeOffset.UtcNow < exitDeadline)
            {
                GuestControlResponse status = await SendGuestControlDirectAsync(
                    controlStream,
                    new GuestControlRequest($"attach-exit-{++pollId}", GuestControlCommands.GetActiveProcesses),
                    ct);
                Assert.True(status.Success);

                if (status.ProcessTreeExited == true)
                {
                    exitedStatus = status;
                    break;
                }

                await Task.Delay(TimeSpan.FromMilliseconds(150), ct);
            }

            Assert.NotNull(exitedStatus);
            Assert.True(exitedStatus.ProcessTreeExited);
            Assert.Equal(0, exitedStatus.ActiveProcessCount);
        }
        finally
        {
            if (!targetProcess.HasExited)
            {
                targetProcess.Kill(entireProcessTree: true);
            }
        }

        // Verify RailProcessLauncher logs launch failures cleanly when explicit DiagnosticLogPath is set.
        string diagnosticLogPath = Path.Combine(_tempRoot, "rail-exec-test.log");
        int failedExitCode = await RailProcessLauncher.RunAsync(
            new RailExecOptions(
                ExecutablePath: Path.Combine(_tempRoot, "nonexistent-installer.exe"),
                FilePath: null,
                WorkingDirectory: _tempRoot,
                Arguments: null,
                PipeName: trackerPipeName,
                GracePeriodSeconds: 0,
                DiagnosticLogPath: diagnosticLogPath,
                CreateNoWindow: true),
            ct);
        Assert.Equal(1, failedExitCode);
        Assert.True(File.Exists(diagnosticLogPath));
        string logContent = await File.ReadAllTextAsync(diagnosticLogPath, ct);
        Assert.Contains("LaunchTarget failed", logContent, StringComparison.Ordinal);
        Assert.Contains("nonexistent-installer.exe", logContent, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task GuestControlServer_CheckFileSha256_VerifiesExistingMissingAndRejectsAds()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        string existingFile = Path.Combine(_tempRoot, "vpn-component.bin");
        byte[] fileBytes = Enumerable.Range(0, 4096).Select(static i => (byte)((i * 37 + 13) & 0xFF)).ToArray();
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
        GuestControlResponse existingResponse = await SendGuestControlDirectAsync(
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
        GuestControlResponse missingResponse = await SendGuestControlDirectAsync(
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
        GuestControlResponse adsResponse = await SendGuestControlDirectAsync(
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

    private static async Task WaitForGuestConditionAsync(
        Func<bool> predicate,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        DateTimeOffset deadline = DateTimeOffset.UtcNow.Add(timeout);
        while (DateTimeOffset.UtcNow < deadline)
        {
            if (predicate())
            {
                return;
            }

            await Task.Delay(TimeSpan.FromMilliseconds(15), cancellationToken).ConfigureAwait(false);
        }

        Assert.True(predicate(), $"Condition was not satisfied within {timeout.TotalMilliseconds:0}ms.");
    }

    private static async Task<GuestControlResponse> SendGuestControlDirectAsync(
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

    [UnsafeAccessor(UnsafeAccessorKind.Method, Name = "HandleRemoteThreadStart")]
    private static extern void InvokeHandleRemoteThreadStart(
        KernelTelemetryCollector collector,
        int headerPid,
        int targetPid);

    [UnsafeAccessor(UnsafeAccessorKind.Method, Name = "RecordWmiCreatedProcess")]
    private static extern void InvokeRecordWmiCreatedProcess(
        KernelTelemetryCollector collector,
        int clientPid,
        int createdPid,
        string? commandLine);

    [UnsafeAccessor(UnsafeAccessorKind.Method, Name = "RecordScheduledTaskRegisteredOrUpdated")]
    private static extern void InvokeRecordScheduledTaskRegisteredOrUpdated(
        KernelTelemetryCollector collector,
        string taskName,
        int headerPid);

    [UnsafeAccessor(UnsafeAccessorKind.Method, Name = "HandleScheduledTaskProcessStarted")]
    private static extern void InvokeHandleScheduledTaskProcessStarted(
        KernelTelemetryCollector collector,
        string taskName,
        string? actionPath,
        int targetPid);

    [UnsafeAccessor(UnsafeAccessorKind.Method, Name = "HandleShellCoreCommand")]
    private static extern void InvokeHandleShellCoreCommand(
        KernelTelemetryCollector collector,
        int headerPid,
        int targetPid,
        string command);

    [UnsafeAccessor(UnsafeAccessorKind.StaticMethod, Name = "BuildUnattendXml")]
    private static extern string InvokeBuildUnattendXml(
        BaseImageBuilder? target,
        string processorArchitecture,
        string imageLanguage,
        string guestUsername,
        string guestPassword,
        string computerName,
        string provisionScriptGuestPath);

    [UnsafeAccessor(UnsafeAccessorKind.StaticMethod, Name = "StageGuestBinariesAndSetupScriptAsync")]
    private static extern Task InvokeStageGuestBinariesAndSetupScriptAsync(
        BaseImageBuilder? target,
        string windowsRoot,
        string guestAgentBinaryPath,
        string? winFspMsiPath,
        GuestEnvironmentLayout guestLayout,
        string provisionScriptGuestPath,
        TemplateProvisioningOptions? provisioningOptions,
        CancellationToken cancellationToken);

    [Fact]
    public void GuestInteractiveWindowMonitorRecognizesExplorerFoldersMsixAppsAndMinimizedWindowsWhileExcludingShellChrome()
    {
        Assert.True(Sandvisor.GuestAgent.Services.GuestInteractiveWindowMonitor.EvaluateUserApplicationWindow(
            className: "CabinetWClass",
            title: "SandvisorUser",
            processFileName: "explorer.exe",
            exStyle: 0,
            isVisible: true,
            isMinimized: false,
            isCloaked: false,
            width: 960,
            height: 640,
            currentProcessId: 100,
            windowProcessId: 200));

        Assert.True(Sandvisor.GuestAgent.Services.GuestInteractiveWindowMonitor.EvaluateUserApplicationWindow(
            className: "Notepad",
            title: "notes.txt - Notepad",
            processFileName: "Notepad.exe",
            exStyle: 0,
            isVisible: true,
            isMinimized: false,
            isCloaked: false,
            width: 800,
            height: 600,
            currentProcessId: 100,
            windowProcessId: 300));

        Assert.True(Sandvisor.GuestAgent.Services.GuestInteractiveWindowMonitor.EvaluateUserApplicationWindow(
            className: "CabinetWClass",
            title: "Downloads",
            processFileName: "explorer.exe",
            exStyle: 0,
            isVisible: true,
            isMinimized: true,
            isCloaked: true,
            width: 0,
            height: 0,
            currentProcessId: 100,
            windowProcessId: 200));

        Assert.False(Sandvisor.GuestAgent.Services.GuestInteractiveWindowMonitor.EvaluateUserApplicationWindow(
            className: "Progman",
            title: "Program Manager",
            processFileName: "explorer.exe",
            exStyle: 0,
            isVisible: true,
            isMinimized: false,
            isCloaked: false,
            width: 1920,
            height: 1080,
            currentProcessId: 100,
            windowProcessId: 200));

        Assert.False(Sandvisor.GuestAgent.Services.GuestInteractiveWindowMonitor.EvaluateUserApplicationWindow(
            className: "Shell_TrayWnd",
            title: string.Empty,
            processFileName: "explorer.exe",
            exStyle: 0,
            isVisible: true,
            isMinimized: false,
            isCloaked: false,
            width: 1920,
            height: 48,
            currentProcessId: 100,
            windowProcessId: 200));

        Assert.False(Sandvisor.GuestAgent.Services.GuestInteractiveWindowMonitor.EvaluateUserApplicationWindow(
            className: "Windows.UI.Core.CoreWindow",
            title: "Search",
            processFileName: "SearchHost.exe",
            exStyle: 0,
            isVisible: true,
            isMinimized: false,
            isCloaked: false,
            width: 800,
            height: 600,
            currentProcessId: 100,
            windowProcessId: 400));

        // ShellAppRuntime.exe XAML Snap Bar / Snap Assist overlays must never count as user app windows.
        Assert.False(Sandvisor.GuestAgent.Services.GuestInteractiveWindowMonitor.EvaluateUserApplicationWindow(
            className: "XamlExplorerHostIslandWindow",
            title: string.Empty,
            processFileName: "ShellAppRuntime.exe",
            exStyle: 0x002800A8u,
            isVisible: true,
            isMinimized: false,
            isCloaked: false,
            width: 3840,
            height: 540,
            currentProcessId: 100,
            windowProcessId: 500));

        Assert.False(Sandvisor.GuestAgent.Services.GuestInteractiveWindowMonitor.EvaluateUserApplicationWindow(
            className: "XamlExplorerHostIslandWindow",
            title: "Snap Assist",
            processFileName: "ShellAppRuntime.exe",
            exStyle: 0x00200088u,
            isVisible: true,
            isMinimized: false,
            isCloaked: false,
            width: 1920,
            height: 2088,
            currentProcessId: 100,
            windowProcessId: 500));
    }

    [Fact]
    public async Task GuestControlServer_GetRuntimeMetrics_ReportsRealWin32CountersAndFiltersLoopback()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        await using var mountManager = new Plan9MountManager(startWinFspDispatcher: false);
        await using var server = new GuestControlServer(
            acceptClientStreamAsync: static _ => Task.FromResult<Stream?>(null),
            mountManager: mountManager,
            ownsMountManager: false);

        // 1. Ping advertises SupportsRuntimeMetrics = true.
        GuestControlResponse ping = await server.HandleRequestAsync(
            new GuestControlRequest("ping-metrics", GuestControlCommands.Ping),
            ct);
        Assert.True(ping.Success);
        Assert.True(ping.SupportsRuntimeMetrics);

        // 2. Live GetRuntimeMetrics executes real Win32 syscalls (GetSystemTimes, GlobalMemoryStatusEx,
        //    K32GetPerformanceInfo, GetDiskFreeSpaceExW, FSCTL_FILESYSTEM_GET_STATISTICS_EX, GetTcpTable/6).
        GuestControlResponse metricsResp = await server.HandleRequestAsync(
            new GuestControlRequest("metrics-1", GuestControlCommands.GetRuntimeMetrics),
            ct);
        Assert.True(metricsResp.Success, metricsResp.ErrorMessage);
        Assert.NotNull(metricsResp.RuntimeMetrics);

        GuestRuntimeMetricsSnapshot snap = metricsResp.RuntimeMetrics;
        Assert.True(snap.CpuKernelTicks > 0);
        Assert.True(snap.MemoryTotalBytes > 0);
        Assert.True(snap.MemoryUsedBytes <= snap.MemoryTotalBytes);
        Assert.True(snap.TotalOsProcessCount > 0);
        Assert.True(snap.GuestDiskTotalBytes > 0);
        Assert.True(snap.GuestDiskFreeBytes <= snap.GuestDiskTotalBytes);
        Assert.True(snap.DiskReadBytesTotal > 0 || snap.DiskWriteBytesTotal > 0);
        Assert.True(snap.ActiveNetworkConnections >= 0);

        // 3. SkipNetworkConnections (Air-Gapped optimization) returns 0 connections.
        GuestControlResponse airGappedResp = await server.HandleRequestAsync(
            new GuestControlRequest("metrics-2", GuestControlCommands.GetRuntimeMetrics, SkipNetworkConnections: true),
            ct);
        Assert.True(airGappedResp.Success);
        Assert.NotNull(airGappedResp.RuntimeMetrics);
        Assert.Equal(0, airGappedResp.RuntimeMetrics.ActiveNetworkConnections);

        // 4. Loopback address filtering covers IPv4 127.0.0.0/8 (network byte order), IPv6 ::1, and ::ffff:127.0.0.0/104.
        Assert.True(GuestRuntimeMetricsCollector.IsIpv4LoopbackNetworkOrder(0x0100007Fu)); // 127.0.0.1
        Assert.True(GuestRuntimeMetricsCollector.IsIpv4LoopbackNetworkOrder(0x0200007Fu)); // 127.0.0.2
        Assert.False(GuestRuntimeMetricsCollector.IsIpv4LoopbackNetworkOrder(0x7F000008u)); // 8.0.0.127

        unsafe
        {
            byte* ipv6Loopback = stackalloc byte[16];
            ipv6Loopback[15] = 1;
            Assert.True(GuestRuntimeMetricsCollector.IsIpv6OrMappedIpv4Loopback(ipv6Loopback));

            byte* ipv4MappedLoopback = stackalloc byte[16];
            ipv4MappedLoopback[10] = 0xFF;
            ipv4MappedLoopback[11] = 0xFF;
            ipv4MappedLoopback[12] = 127;
            ipv4MappedLoopback[15] = 1;
            Assert.True(GuestRuntimeMetricsCollector.IsIpv6OrMappedIpv4Loopback(ipv4MappedLoopback));

            byte* ipv6External = stackalloc byte[16];
            ipv6External[0] = 0x26;
            ipv6External[1] = 0x06;
            Assert.False(GuestRuntimeMetricsCollector.IsIpv6OrMappedIpv4Loopback(ipv6External));
        }
    }

    [Fact]
    public async Task ReplacedLiveHeaderIsReportedWithTheChangedFieldsAndGenuineProcessIsQuiet()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string imagePath = Path.Combine(Environment.SystemDirectory, "sort.exe");
        PeHeaderIdentity onDisk = PeStaticInspector.InspectFile(imagePath).HeaderIdentity;
        using Process genuine = StartWaitingSort(imagePath);
        using Process replaced = StartWaitingSort(imagePath);
        try
        {
            GuestProcessImageSignatureEvent genuineEvent = await InspectLiveImageAsync(genuine, imagePath, liveHeaderChecker: null, ct);
            Assert.Equal(GuestImageHeaderMatchState.LiveHeaderMatched, genuineEvent.LiveHeaderState);
            Assert.Null(genuineEvent.MismatchedLiveHeader);

            uint newTimeDateStamp = onDisk.TimeDateStamp ^ 0x01020304u;
            OverwriteLiveTimeDateStamp(replaced, newTimeDateStamp);
            GuestProcessImageSignatureEvent replacedEvent = await InspectLiveImageAsync(replaced, imagePath, liveHeaderChecker: null, ct);
            Assert.Equal(GuestImageHeaderMatchState.ToctouMismatch, replacedEvent.LiveHeaderState);
            Assert.Equal(onDisk with { TimeDateStamp = newTimeDateStamp }, replacedEvent.MismatchedLiveHeader);

            // The live values have to reach the host next to the right image of the batch.
            byte[] payload = TelemetryStreamProtocol.EncodePayload(new TelemetryStreamFrame(
                TelemetryStreamFrameKind.Batch,
                TelemetryStreamBatchFlags.None,
                Batch: new GuestTelemetryBatch(1, [], [], [], [], ProcessImageSignatures: [genuineEvent, replacedEvent])));
            IReadOnlyList<GuestProcessImageSignatureEvent>? received =
                TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.Batch, payload).Batch?.ProcessImageSignatures;
            Assert.NotNull(received);
            Assert.Equal(2, received.Count);

            var verifier = new HostAuthenticodeVerifier();
            var table = new ProcessTrustTable();
            Assert.Empty(table.RecordGuestImageSignature(received[0], verifier.VerifyGuestEvent(received[0])));
            SignatureAnomalyDescriptor finding = Assert.Single(
                table.RecordGuestImageSignature(received[1], verifier.VerifyGuestEvent(received[1])));
            Assert.Equal("HostSignature.LiveHeaderToctouMismatch", finding.RuleId);
            Assert.Contains(
                $"TimeDateStamp 0x{onDisk.TimeDateStamp:X8} on disk and 0x{newTimeDateStamp:X8} in memory",
                finding.Detail,
                StringComparison.Ordinal);
            Assert.DoesNotContain("SizeOfImage", finding.Detail, StringComparison.Ordinal);
            Assert.DoesNotContain("CheckSum", finding.Detail, StringComparison.Ordinal);

            // A guest that does not send the live values still gets its finding.
            GuestProcessImageSignatureEvent withoutValues = received[1] with { MismatchedLiveHeader = null };
            Assert.Single(new ProcessTrustTable().RecordGuestImageSignature(withoutValues, verifier.VerifyGuestEvent(withoutValues)));
        }
        finally
        {
            await StopAsync(genuine, ct);
            await StopAsync(replaced, ct);
        }
    }

    [Fact]
    public async Task ImageReplacedBeforeTheStartEventIsFoundByASecondCheck()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string imagePath = Path.Combine(Environment.SystemDirectory, "sort.exe");
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        collector.SetTelemetryEnabled(true);
        using var self = Process.GetCurrentProcess();
        ulong ownStartKey = ApiHookInjector.TryQueryProcessStartKey(self.Handle);
        using Process program = StartWaitingSort(imagePath);
        try
        {
            ulong startKey = ApiHookInjector.TryQueryProcessStartKey(program.Handle);

            // The agent registers a program that it starts at once. The kernel event about the start comes later. Until
            // then the host has to know that the parent is only the one that the program names.
            collector.RegisterTrackedRootProcess(program.Id, imagePath, "sort.exe", suppressLateAttach: true);
            Assert.Equal(GuestImageHeaderMatchState.LiveHeaderMatched, WaitForCheck());
            Assert.Equal((Environment.ProcessId, ownStartKey, true), ReadParent());

            OverwriteLiveTimeDateStamp(program, 0x01020304u);
            collector.RecordProcessStart(program.Id, Environment.ProcessId, imagePath, commandLine: null, processStartKey: startKey);
            Assert.Equal(GuestImageHeaderMatchState.ToctouMismatch, WaitForCheck());
            Assert.Equal((Environment.ProcessId, ownStartKey, false), ReadParent());

            // The start can be reported by more than one source. It is checked again only once.
            collector.RecordProcessStart(program.Id, Environment.ProcessId, imagePath, commandLine: null, processStartKey: startKey);
            Assert.False(SpinWait.SpinUntil(
                () => collector.ImageSignatureWorker!.PendingCompletedCount > 0, TimeSpan.FromMilliseconds(700)));
        }
        finally
        {
            await StopAsync(program, ct);
        }

        (int Pid, ulong StartKey, bool IsStartPending) ReadParent()
        {
            var frame = new TelemetryStreamFrame(
                TelemetryStreamFrameKind.Batch, TelemetryStreamBatchFlags.None, Batch: collector.DrainOrGetSince(0));
            TelemetryProcessRecord record = Assert.Single(
                TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.Batch, TelemetryStreamProtocol.EncodePayload(frame)).Batch!.Processes);
            return (record.ParentProcessId, record.ParentProcessStartKey, record.IsStartPending);
        }

        GuestImageHeaderMatchState WaitForCheck()
        {
            Assert.True(SpinWait.SpinUntil(
                () => collector.ImageSignatureWorker is { PendingCompletedCount: > 0 }, TimeSpan.FromSeconds(20)));
            return Assert.Single(collector.ImageSignatureWorker!.DrainCompletedBatch(maxCount: 10, maxRawCertBytes: 400_000)!).LiveHeaderState;
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task StartEventNamesTheCreatorAlsoOfAProgramThatHasEnded(bool hasEnded)
    {
        // A tracked program names another process as the parent of the one it creates. That one can be over before the
        // kernel event about its start is read.
        const int creatorPid = 900_800;
        CancellationToken ct = TestContext.Current.CancellationToken;
        string imagePath = Path.Combine(Environment.SystemDirectory, "sort.exe");
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        collector.SetTelemetryEnabled(true);
        collector.RegisterTrackedRootProcess(creatorPid, @"C:\Tools\root.exe", "root.exe", suppressLateAttach: true);
        using Process program = StartWaitingSort(imagePath);
        try
        {
            ulong startKey = ApiHookInjector.TryQueryProcessStartKey(program.Handle);
            collector.RegisterTrackedRootProcess(program.Id, imagePath, "sort.exe", suppressLateAttach: true);
            if (hasEnded)
            {
                await StopAsync(program, ct);
                TelemetryProcessRecord early = ReadRecord();
                Assert.Equal((false, true), (early.IsAlive, early.IsStartPending));
            }

            collector.RecordProcessStart(
                program.Id, Environment.ProcessId, imagePath, processStartKey: startKey, creatorProcessId: creatorPid);
            TelemetryProcessRecord confirmed = ReadRecord();
            Assert.Equal((!hasEnded, false), (confirmed.IsAlive, confirmed.IsStartPending));
            Assert.Equal((Environment.ProcessId, creatorPid), (confirmed.ParentProcessId, confirmed.CreatorProcessId));
            Assert.Equal("PpidSpoofed", confirmed.CreationMethod);
        }
        finally
        {
            if (!hasEnded)
            {
                await StopAsync(program, ct);
            }
        }

        TelemetryProcessRecord ReadRecord() =>
            Assert.Single(collector.DrainOrGetSince(0).Processes, record => record.ProcessId == program.Id);
    }

    [Fact]
    public async Task HeaderMismatchThatASecondReadDoesNotConfirmIsNotReported()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string imagePath = Path.Combine(Environment.SystemDirectory, "sort.exe");
        using Process genuine = StartWaitingSort(imagePath);
        using Process exiting = StartWaitingSort(imagePath);
        try
        {
            GuestProcessImageSignatureEvent genuineEvent = await InspectLiveImageAsync(
                genuine,
                imagePath,
                static (_, _, _, _) => GuestImageHeaderMatchState.ToctouMismatch,
                ct);
            Assert.Equal(GuestImageHeaderMatchState.LiveHeaderMatched, genuineEvent.LiveHeaderState);

            // The header really is replaced, but the process ends before it can be read again.
            OverwriteLiveTimeDateStamp(exiting, 0x01020304u);
            GuestImageHeaderMatchState firstRead = GuestImageHeaderMatchState.NotChecked;
            GuestProcessImageSignatureEvent exitedEvent = await InspectLiveImageAsync(
                exiting,
                imagePath,
                (processId, startKey, startedAt, diskHeader) =>
                {
                    firstRead = GuestImageSignatureWorker.CheckLiveProcessPeHeader(processId, startKey, startedAt, diskHeader);
                    exiting.Kill();
                    exiting.WaitForExit();
                    return firstRead;
                },
                ct);
            Assert.Equal(GuestImageHeaderMatchState.ToctouMismatch, firstRead);
            Assert.Equal(GuestImageHeaderMatchState.PostExitOrPplSkipped, exitedEvent.LiveHeaderState);
            Assert.Null(exitedEvent.MismatchedLiveHeader);

            // The unconfirmed mismatch must not leave the file on disk as proof of what was running.
            Assert.True(exitedEvent.StaticFlags.HasFlag(PeStaticAnomalies.InspectionReadFailed));
        }
        finally
        {
            await StopAsync(genuine, ct);
            await StopAsync(exiting, ct);
        }
    }

    [Fact]
    public async Task FileSwappedWhileItIsInspectedIsInspectedAgainAndDecoyLeftInPlaceIsReported()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string imagePath = Path.Combine(_tempRoot, "tool.exe");
        string movedPath = Path.Combine(_tempRoot, "tool.moved.exe");
        string decoyPath = Path.Combine(Environment.SystemDirectory, "where.exe");
        File.Copy(Path.Combine(Environment.SystemDirectory, "sort.exe"), imagePath);
        PeHeaderIdentity running = PeStaticInspector.InspectFile(imagePath).HeaderIdentity;
        PeHeaderIdentity decoy = PeStaticInspector.InspectFile(decoyPath).HeaderIdentity;
        Assert.NotEqual(running, decoy);

        using Process process = StartWaitingSort(imagePath);
        try
        {
            File.Move(imagePath, movedPath);
            File.Copy(decoyPath, imagePath);
            GuestProcessImageSignatureEvent decoyEvent = await InspectLiveImageAsync(process, imagePath, liveHeaderChecker: null, ct);
            Assert.Equal(GuestImageHeaderMatchState.ToctouMismatch, decoyEvent.LiveHeaderState);
            Assert.Equal(running, decoyEvent.MismatchedLiveHeader);
            Assert.Equal(decoy.TimeDateStamp, decoyEvent.TimeDateStamp);

            GuestProcessImageSignatureEvent restoredEvent = await InspectLiveImageAsync(
                process,
                imagePath,
                (processId, startKey, startedAt, diskHeader) =>
                {
                    GuestImageHeaderMatchState state =
                        GuestImageSignatureWorker.CheckLiveProcessPeHeader(processId, startKey, startedAt, diskHeader);
                    if (File.Exists(movedPath))
                    {
                        File.Delete(imagePath);
                        File.Move(movedPath, imagePath);
                    }

                    return state;
                },
                ct);
            Assert.Equal(GuestImageHeaderMatchState.LiveHeaderMatched, restoredEvent.LiveHeaderState);
            Assert.Equal(running.TimeDateStamp, restoredEvent.TimeDateStamp);
            Assert.Equal(new FileInfo(imagePath).Length, restoredEvent.FileSizeBytes);
        }
        finally
        {
            await StopAsync(process, ct);

            // Windows releases the image of an ended process a moment after the exit is signaled.
            Assert.True(SpinWait.SpinUntil(
                () =>
                {
                    try
                    {
                        File.Delete(imagePath);
                        return true;
                    }
                    catch (UnauthorizedAccessException)
                    {
                        return false;
                    }
                },
                TimeSpan.FromSeconds(10)));
        }
    }

    private static Process StartWaitingSort(string imagePath) =>
        Process.Start(new ProcessStartInfo(imagePath)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
        })!;

    private static async Task StopAsync(Process process, CancellationToken cancellationToken)
    {
        process.Kill();
        await process.WaitForExitAsync(cancellationToken);
    }

    private static async Task<GuestProcessImageSignatureEvent> InspectLiveImageAsync(
        Process process,
        string imagePath,
        Func<int, ulong, DateTimeOffset, PeHeaderIdentity, GuestImageHeaderMatchState>? liveHeaderChecker,
        CancellationToken cancellationToken)
    {
        using var completed = new SemaphoreSlim(0);
        using var worker = new GuestImageSignatureWorker(() => completed.Release(), liveHeaderChecker);
        ulong startKey = ApiHookInjector.TryQueryProcessStartKey(process.Handle);
        Assert.True(worker.Enqueue(process.Id, startKey, imagePath, process.StartTime));
        Assert.True(await completed.WaitAsync(TimeSpan.FromSeconds(20), cancellationToken));
        return Assert.Single(worker.DrainCompletedBatch(maxCount: 10, maxRawCertBytes: 400_000)!);
    }

    private static unsafe void OverwriteLiveTimeDateStamp(Process process, uint timeDateStamp)
    {
        const int DosHeaderNewHeaderOffset = 0x3C;
        const int CoffTimeDateStampOffset = 8;

        // The main module is listed only once the loader has run.
        nint imageBase = nint.Zero;
        Assert.True(SpinWait.SpinUntil(
            () =>
            {
                try
                {
                    process.Refresh();
                    imageBase = process.MainModule?.BaseAddress ?? nint.Zero;
                }
                catch (System.ComponentModel.Win32Exception)
                {
                    return false;
                }

                return imageBase != nint.Zero;
            },
            TimeSpan.FromSeconds(10)));

        int newHeaderOffset;
        Assert.True(HookNative.NtReadVirtualMemory(
            process.Handle, imageBase + DosHeaderNewHeaderOffset, &newHeaderOffset, sizeof(int), out _) >= 0);
        nint field = imageBase + newHeaderOffset + CoffTimeDateStampOffset;
        nint page = field;
        nuint size = sizeof(uint);
        Assert.True(HookNative.NtProtectVirtualMemory(
            process.Handle, ref page, ref size, HookNative.PageReadWrite, out uint oldProtect) >= 0);
        Assert.True(HookNative.NtWriteVirtualMemory(process.Handle, field, &timeDateStamp, sizeof(uint), out _) >= 0);
        Assert.True(HookNative.NtProtectVirtualMemory(process.Handle, ref page, ref size, oldProtect, out _) >= 0);
    }
}
