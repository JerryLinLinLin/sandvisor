using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Extensions.Logging;
using MSTSCLib;
using Sandvisor.App.Rail;
using Sandvisor.App.Services;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.GuestAgent.Services;
using Sandvisor.Service.Diagnostics;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed partial class RailHostAndDiagnosticsIntegrationTests : IAsyncDisposable
{
    private const uint DwmwaCloaked = 14u;

    private readonly string _tempRoot;

    public RailHostAndDiagnosticsIntegrationTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorRailDiagTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    [Fact]
    public async Task NativeHiddenRailHostCreatesHiddenCloakedHostAndAcceptsContainerHandledFullScreen()
    {
        string logDir = Path.Combine(_tempRoot, "rail-host-logs");
        using var logger = new RollingDiagnosticLogger(logDir, "rail-worker-test", debugEnabled: true);

        Exception? staException = null;
        nint observedHwnd = nint.Zero;
        bool wasVisible = true;
        int cloakedValue = 0;
        int containerHandledFullScreenBefore = -1;
        int containerHandledFullScreenAfter = 0;
        bool displayConnectionBar = true;
        bool useMultimon = false;
        bool remoteProgramMode = false;
        bool hwndDestroyedAfterDispose = false;

        var staThread = new Thread(() =>
        {
            try
            {
                using var host = new NativeHiddenRailHost(logger, "test-sbx");
                host.Start();

                observedHwnd = host.HostWindowHandle;
                Assert.NotEqual(nint.Zero, observedHwnd);
                Assert.True(IsWindow(observedHwnd));

                wasVisible = IsWindowVisible(observedHwnd);
                int dwmHr = DwmGetWindowAttribute(observedHwnd, DwmwaCloaked, out cloakedValue, sizeof(int));
                Assert.Equal(0, dwmHr);

                IMsRdpClient10? client = host.Client;
                Assert.NotNull(client);

                IMsRdpClientAdvancedSettings8 adv = client.AdvancedSettings9;
                containerHandledFullScreenBefore = adv.ContainerHandledFullScreen & 0xFFFF;
                adv.ContainerHandledFullScreen = 1;
                adv.DisplayConnectionBar = false;
                client.SecuredSettings3.KeyboardHookMode = 0;

                Assert.True(MSTSCLibExtensions.TryGetInterface(client, out IMsRdpClientNonScriptable5? nonScriptable5));
                Assert.NotNull(nonScriptable5);
                nonScriptable5.UseMultimon = true;

                ITSRemoteProgram3 remoteProgram = client.RemoteProgram3;
                remoteProgram.RemoteProgramMode = true;

                containerHandledFullScreenAfter = adv.ContainerHandledFullScreen & 0xFFFF;
                displayConnectionBar = adv.DisplayConnectionBar;
                useMultimon = nonScriptable5.UseMultimon;
                remoteProgramMode = remoteProgram.RemoteProgramMode;

                host.Dispose();
                hwndDestroyedAfterDispose = !IsWindow(observedHwnd);
            }
            catch (Exception ex)
            {
                staException = ex;
            }
        })
        {
            IsBackground = true,
            Name = "Sandvisor.NativeHiddenRailHost.TestSta",
        };
        staThread.SetApartmentState(ApartmentState.STA);
        staThread.Start();

        bool exited = await Task.Run(() => staThread.Join(TimeSpan.FromSeconds(15)), TestContext.Current.CancellationToken);
        Assert.True(exited, "STA thread hosting NativeHiddenRailHost did not complete within timeout.");
        Assert.Null(staException);

        Assert.False(wasVisible, "NativeHiddenRailHost HWND must never be WS_VISIBLE.");
        Assert.NotEqual(0, cloakedValue);
        Assert.Equal(0, containerHandledFullScreenBefore);
        Assert.Equal(0xFFFF, containerHandledFullScreenAfter);
        Assert.False(displayConnectionBar);
        Assert.True(useMultimon);
        Assert.True(remoteProgramMode);
        Assert.True(hwndDestroyedAfterDispose, "NativeHiddenRailHost HWND must be destroyed on Dispose.");

        HostDisplayTopologySnapshot topology = HostDisplayTopology.Capture();
        Assert.NotEmpty(topology.Monitors);
        Assert.True(topology.VirtualWidth > 0 && topology.VirtualHeight > 0);
        Assert.Contains("VirtualDesktop=", topology.FormatSummary(), StringComparison.Ordinal);

        string logContent = ReadSharedText(logger.ActiveLogPath);
        Assert.Contains("Created hidden host HWND=", logContent, StringComparison.Ordinal);
        Assert.Contains("Disposed native hidden RAIL host", logContent, StringComparison.Ordinal);
    }

    [Fact]
    public void RollingDiagnosticLoggerSwitchesStandardToDebugLiveAndEnforcesRotationRetention()
    {
        string logDir = Path.Combine(_tempRoot, "rolling-logs");
        using var logger = new RollingDiagnosticLogger(
            logDir,
            "service",
            debugEnabled: false,
            maxFileBytes: 1024,
            maxRetainedFiles: 3);

        logger.Debug("TestCat", "debug-before-enable");
        logger.Info("TestCat", "info-before-enable");
        logger.Warning("TestCat", "warning-standard-mode");

        string initialText = ReadSharedText(logger.ActiveLogPath);
        Assert.DoesNotContain("debug-before-enable", initialText, StringComparison.Ordinal);
        Assert.DoesNotContain("info-before-enable", initialText, StringComparison.Ordinal);
        Assert.Contains("[WRN]", initialText, StringComparison.Ordinal);
        Assert.Contains("warning-standard-mode", initialText, StringComparison.Ordinal);

        logger.SetDebugEnabled(true);
        for (int i = 0; i < 40; i++)
        {
            logger.Debug("TestCat", $"debug-after-enable-entry-{i:D3}-" + new string('x', 96));
        }

        string[] retainedFiles = Directory.GetFiles(logDir, "service*.log", SearchOption.TopDirectoryOnly);
        Assert.InRange(retainedFiles.Length, 2, 4);

        string combined = string.Join(
            Environment.NewLine,
            retainedFiles.Select(ReadSharedText));
        Assert.Contains("[DBG]", combined, StringComparison.Ordinal);
        Assert.Contains("debug-after-enable-entry-039", combined, StringComparison.Ordinal);
    }

    [Fact]
    public async Task GuestControlServerGetDiagnosticsReturnsRingBufferAndHonorsDebugToggle()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var ringBuffer = new GuestDiagnosticRingBuffer(capacity: 64);
        using ILoggerFactory loggerFactory = LoggerFactory.Create(builder =>
        {
            builder.SetMinimumLevel(LogLevel.Debug);
            builder.AddProvider(ringBuffer);
        });

        ILogger<GuestControlServer> serverLogger = loggerFactory.CreateLogger<GuestControlServer>();
        await using GuestControlServer server = GuestControlServer.CreateForTcpLoopback(
            listenPort: 0,
            logger: serverLogger,
            diagnosticRingBuffer: ringBuffer);
        server.Start();

        int port = server.LocalListenPort!.Value;

        serverLogger.LogDebug("guest-debug-while-standard");
        serverLogger.LogWarning("guest-warning-initial");

        GuestControlResponse first = await SendGuestTcpRequestAsync(
            port,
            new GuestControlRequest(Guid.NewGuid().ToString("N"), GuestControlCommands.GetDiagnostics),
            ct);

        Assert.True(first.Success, first.ErrorMessage);
        Assert.NotNull(first.DiagnosticsLog);
        Assert.Contains("guest-warning-initial", first.DiagnosticsLog, StringComparison.Ordinal);
        Assert.DoesNotContain("guest-debug-while-standard", first.DiagnosticsLog, StringComparison.Ordinal);

        GuestControlResponse toggleResp = await SendGuestTcpRequestAsync(
            port,
            new GuestControlRequest(
                Guid.NewGuid().ToString("N"),
                GuestControlCommands.ConfigureTelemetry,
                DebugLoggingEnabled: true),
            ct);
        Assert.True(toggleResp.Success, toggleResp.ErrorMessage);

        serverLogger.LogDebug("guest-debug-after-toggle");

        GuestControlResponse second = await SendGuestTcpRequestAsync(
            port,
            new GuestControlRequest(Guid.NewGuid().ToString("N"), GuestControlCommands.GetDiagnostics),
            ct);

        Assert.True(second.Success, second.ErrorMessage);
        Assert.NotNull(second.DiagnosticsLog);
        Assert.Contains("guest-debug-after-toggle", second.DiagnosticsLog, StringComparison.Ordinal);
    }

    [Fact]
    public async Task DiagnosticBundleExportIncludesServiceAndLiveClientLogsWithoutPollutingActivity()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string dataRoot = Path.Combine(_tempRoot, "service-data-root");
        string clientLogDir = Path.Combine(_tempRoot, "client-logs");
        Directory.CreateDirectory(dataRoot);
        Directory.CreateDirectory(clientLogDir);

        using var fileLoggerProvider = new RollingFileLoggerProvider(dataRoot);
        using ILoggerFactory loggerFactory = LoggerFactory.Create(builder =>
        {
            builder.SetMinimumLevel(LogLevel.Debug);
            builder.AddProvider(fileLoggerProvider);
        });

        var configStore = new SandvisorConfigStore(dataRoot);
        var vhdxManager = new VhdxManager();
        var baseImageBuilder = new BaseImageBuilder(vhdxManager);
        var hcs = new HcsComputeManager();
        var hcn = new HcnNetworkManager();
        var standby = new WarmStandbyPool(configStore, hcs, hcn, vhdxManager, loggerFactory.CreateLogger<WarmStandbyPool>());
        await using var orchestrator = new SandboxOrchestrator(
            configStore,
            hcs,
            hcn,
            vhdxManager,
            baseImageBuilder,
            standby,
            loggerFactory.CreateLogger<SandboxOrchestrator>(),
            ownsDependencies: true,
            onDebugLogLevelChanged: fileLoggerProvider.SetDebugEnabled);

        await orchestrator.InitializeAsync(ct);
        Assert.False(fileLoggerProvider.IsDebugEnabled);

        ILogger serviceLogger = loggerFactory.CreateLogger("Sandvisor.TestSubsystem");
        serviceLogger.LogWarning("standard-mode-service-warning-marker");
        serviceLogger.LogDebug("standard-mode-service-debug-hidden");

        var caller = new CallerIdentityInfo(Environment.ProcessId, "S-1-5-21-0-0-0-1001", IsElevatedAdmin: true);
        IpcResponse statusResp = await orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
            caller,
            ct);
        Assert.True(statusResp.Success, statusResp.ErrorMessage);
        Assert.NotNull(statusResp.State);

        IpcResponse updateResp = await orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: statusResp.State.Settings with { LogLevel = "debug", EnableWarmStandby = false }),
            caller,
            ct);
        Assert.True(updateResp.Success, updateResp.ErrorMessage);
        Assert.True(fileLoggerProvider.IsDebugEnabled);

        serviceLogger.LogDebug("debug-mode-service-file-only-marker");

        // Keep client log writers actively open to prove live-locked FileShare snapshot works cleanly.
        using var appLog = new RollingDiagnosticLogger(clientLogDir, "app", debugEnabled: true);
        using var workerLog = new RollingDiagnosticLogger(clientLogDir, "rail-worker-eph-123", debugEnabled: true);
        appLog.Info("AppMain", "live-app-log-marker");
        workerLog.Debug("RailEvents", "live-rail-worker-marker");
        string msrdpExPath = Path.Combine(clientLogDir, "msrdpex-eph-123.log");
        await File.WriteAllTextAsync(msrdpExPath, "MsRdpEx native debug line" + Environment.NewLine, ct);

        string zipPath = Path.Combine(_tempRoot, "Sandvisor-Diagnostics-Test.zip");
        IpcResponse exportResp = await orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.ExportDiagnostics, Path: zipPath),
            caller,
            ct);
        Assert.True(exportResp.Success, exportResp.ErrorMessage);
        Assert.True(File.Exists(zipPath));

        await ClientDiagnosticBundleAppender.AppendClientDiagnosticsAsync(zipPath, clientLogDir, ct);

        using var archive = ZipFile.OpenRead(zipPath);
        string serviceLogContent = ReadZipEntryText(archive, "logs/service.log");
        string activityText = ReadZipEntryText(archive, "activity-timeline.txt");
        string displaysText = ReadZipEntryText(archive, "client/displays.txt");
        string appLogContent = ReadZipEntryText(archive, "client/logs/app.log");
        string workerLogContent = ReadZipEntryText(archive, "client/logs/rail-worker-eph-123.log");
        string msrdpExContent = ReadZipEntryText(archive, "client/logs/msrdpex-eph-123.log");

        Assert.Contains("standard-mode-service-warning-marker", serviceLogContent, StringComparison.Ordinal);
        Assert.DoesNotContain("standard-mode-service-debug-hidden", serviceLogContent, StringComparison.Ordinal);
        Assert.Contains("debug-mode-service-file-only-marker", serviceLogContent, StringComparison.Ordinal);
        Assert.DoesNotContain("debug-mode-service-file-only-marker", activityText, StringComparison.Ordinal);
        Assert.Contains("VirtualDesktop=", displaysText, StringComparison.Ordinal);
        Assert.Contains("live-app-log-marker", appLogContent, StringComparison.Ordinal);
        Assert.Contains("live-rail-worker-marker", workerLogContent, StringComparison.Ordinal);
        Assert.Contains("MsRdpEx native debug line", msrdpExContent, StringComparison.Ordinal);
    }

    [Fact]
    public void RailWorkerHostTryParseCommandLineParsesDebugFlag()
    {
        bool parsedStandard = RailWorkerHost.TryParseCommandLine(
            ["--rail-worker", "--sandbox-id", "sbx-1", "--pipe", "pipe-1", "--parent-pid", "42"],
            out RailWorkerOptions standardOptions);
        Assert.True(parsedStandard);
        Assert.False(standardOptions.DebugLoggingEnabled);

        bool parsedDebug = RailWorkerHost.TryParseCommandLine(
            ["--rail-worker", "--sandbox-id", "sbx-2", "--pipe", "pipe-2", "--debug"],
            out RailWorkerOptions debugOptions);
        Assert.True(parsedDebug);
        Assert.True(debugOptions.DebugLoggingEnabled);
        Assert.Equal("sbx-2", debugOptions.SandboxId);
    }

    public ValueTask DisposeAsync()
    {
        try
        {
            if (Directory.Exists(_tempRoot))
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }

        return ValueTask.CompletedTask;
    }

    private static async Task<GuestControlResponse> SendGuestTcpRequestAsync(
        int port,
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port, cancellationToken).ConfigureAwait(false);
        await using NetworkStream stream = client.GetStream();

        await IpcFraming.SendAsync(
            stream,
            request,
            SandvisorIpcJsonContext.Default.GuestControlRequest,
            cancellationToken).ConfigureAwait(false);

        GuestControlResponse? response = await IpcFraming.ReceiveAsync(
            stream,
            SandvisorIpcJsonContext.Default.GuestControlResponse,
            cancellationToken).ConfigureAwait(false);

        return response ?? throw new InvalidOperationException("GuestControlServer returned EOF without response.");
    }

    private static string ReadSharedText(string filePath)
    {
        using var stream = new FileStream(
            filePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete);
        using var reader = new StreamReader(stream, Encoding.UTF8);
        return reader.ReadToEnd();
    }

    private static string ReadZipEntryText(ZipArchive archive, string entryName)
    {
        ZipArchiveEntry? entry = archive.GetEntry(entryName);
        Assert.NotNull(entry);
        using Stream stream = entry.Open();
        using var reader = new StreamReader(stream, Encoding.UTF8);
        return reader.ReadToEnd();
    }

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsWindow(nint hWnd);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsWindowVisible(nint hWnd);

    [LibraryImport("dwmapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int DwmGetWindowAttribute(
        nint hwnd,
        uint dwAttribute,
        out int pvAttribute,
        int cbAttribute);
}
