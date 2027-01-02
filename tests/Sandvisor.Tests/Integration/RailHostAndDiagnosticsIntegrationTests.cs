using System.ComponentModel;
using System.Globalization;
using System.IO.Compression;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Avalonia.Headless.XUnit;
using Microsoft.Extensions.Logging;
using MSTSCLib;
using Sandvisor.App.Interop;
using Sandvisor.App.Localization;
using Sandvisor.App.Rail;
using Sandvisor.App.Services;
using Sandvisor.App.Tray;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.GuestAgent.Services;
using Sandvisor.Service.Diagnostics;
using Sandvisor.Service.Orchestration;
using Xunit;
using BinaryString = MsRdpEx.Interop.BinaryString;

namespace Sandvisor.Tests.Integration;

public sealed partial class RailHostAndDiagnosticsIntegrationTests : IAsyncDisposable
{
    private const string ReviewSandboxId = "sbx-review-lab";

    private sealed record ClientSettingsSnapshot(
        string Server,
        string UserName,
        int DesktopWidth,
        int DesktopHeight,
        int RdpPort,
        int DisableRdpdr,
        bool SmartSizing,
        bool RedirectClipboard,
        uint AudioRedirectionMode,
        bool AudioCaptureRedirectionMode,
        bool RedirectPrinters,
        bool RedirectPorts,
        bool RedirectDrives,
        bool RedirectSmartCards,
        bool RedirectDevices,
        bool RedirectPosDevices,
        bool RedirectDynamicDevices,
        bool RedirectDynamicDrives,
        bool EnableLocationRedirection,
        bool IgnoreServerGeneratedMouseMoves,
        uint DesktopScaleFactor,
        uint DeviceScaleFactor,
        int ContainerHandledFullScreen,
        int KeyboardHookMode,
        bool UseMultimon,
        bool RemoteProgramMode);

    private const uint DwmwaCloak = 13u;
    private const uint DwmwaCloaked = 14u;
    private const uint MonitorDefaultToNull = 0u;
    private const uint WsPopup = 0x80000000u;
    private const uint WsVisible = 0x10000000u;
    private const uint WsExToolWindow = 0x00000080u;
    private const uint WsExTopmost = 0x00000008u;
    private const uint WsExNoActivate = 0x08000000u;
    private const int GwlExStyle = -20;
    private const uint SwpNoSize = 0x0001u;
    private const uint SwpNoMove = 0x0002u;
    private const uint SwpNoActivate = 0x0010u;
    private const uint PmRemove = 0x0001u;
    private const int ErrorClassAlreadyExists = 1410;
    private const string CloakTestWindowClassName = "SandvisorCloakWinEventTestClass";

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
        nint observedMonitor = nint.Zero;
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
                observedMonitor = MonitorFromWindow(observedHwnd, MonitorDefaultToNull);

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
        Assert.NotEqual(
            nint.Zero,
            observedMonitor);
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

        HostMonitorDescriptor primaryMonitor = topology.Monitors[0];
        for (int i = 0; i < topology.Monitors.Count; i++)
        {
            if (topology.Monitors[i].IsPrimary)
            {
                primaryMonitor = topology.Monitors[i];
                break;
            }
        }

        uint expectedPrimaryScale = RailSessionManager.NormalizeDesktopScaleFactorPercent(primaryMonitor.ScalePercent);
        Assert.Equal(expectedPrimaryScale, RailSessionManager.QueryDesktopScaleFactorPercent());

        string logContent = ReadSharedText(logger.ActiveLogPath);
        Assert.Contains("Created hidden host HWND=", logContent, StringComparison.Ordinal);
        Assert.Contains("Disposed native hidden RAIL host", logContent, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ConfigureClientSettingsPreservesRdpdrForRailDvcWhileEnforcingRedirectionIsolation()
    {
        var defaultRailSandbox = new RunningSandboxInfo(
            SandboxId: "rail-default",
            ComputeSystemId: "vm-rail-default",
            Name: "Default RAIL",
            LifecycleMode: LifecycleMode.Ephemeral,
            State: SandboxInstanceState.Running,
            ActiveWindowCount: 0,
            ActiveProcessCount: 0,
            LocalRdpTunnelPort: 54321,
            BorderAccentHex: "#3B82F6",
            GuestUsername: null,
            ProtectedPasswordBase64: null,
            StartedAtUtc: DateTimeOffset.UtcNow,
            UseFullDesktopRdp: false);

        var desktopOptInSandbox = new RunningSandboxInfo(
            SandboxId: "desktop-optin",
            ComputeSystemId: "vm-desktop-optin",
            Name: "Template Editor",
            LifecycleMode: LifecycleMode.Persistent,
            State: SandboxInstanceState.Running,
            ActiveWindowCount: 0,
            ActiveProcessCount: 0,
            LocalRdpTunnelPort: 54322,
            BorderAccentHex: "#10B981",
            GuestUsername: "custom-admin",
            ProtectedPasswordBase64: null,
            StartedAtUtc: DateTimeOffset.UtcNow,
            UseFullDesktopRdp: true);

        var defaultRedirection = new DeviceRedirectionSettings();
        var optInRedirection = new DeviceRedirectionSettings(
            Clipboard: ClipboardMode.HostToGuestOnly,
            RedirectAudioOutput: false,
            RedirectMicrophone: true,
            RedirectPrinters: true,
            RedirectComPorts: true);

        ClientSettingsSnapshot railSnapshot = await CaptureConfiguredClientSettingsAsync(
            defaultRailSandbox,
            defaultRedirection,
            new VirtualDesktopSize(2560, 1440),
            scalePercent: 150u);

        // Regression guard for Windows 11 mstscax.dll: DisableRdpdr must remain 0 even when
        // clipboard, printers, and COM ports are all disabled, otherwise DynVCPluginLoader
        // aborts with E_POINTER (m_spRdpDrConfig == null) and breaks RDPGFX + RAIL.
        Assert.Equal(0, railSnapshot.DisableRdpdr);
        Assert.Equal("127.0.0.1", railSnapshot.Server);
        Assert.Equal(SandvisorConstants.DefaultGuestUsername, railSnapshot.UserName);
        Assert.Equal(2560, railSnapshot.DesktopWidth);
        Assert.Equal(1440, railSnapshot.DesktopHeight);
        Assert.Equal(54321, railSnapshot.RdpPort);
        Assert.False(railSnapshot.SmartSizing);
        Assert.False(railSnapshot.RedirectClipboard);
        Assert.Equal(0u, railSnapshot.AudioRedirectionMode);
        Assert.False(railSnapshot.AudioCaptureRedirectionMode);
        Assert.False(railSnapshot.RedirectPrinters);
        Assert.False(railSnapshot.RedirectPorts);
        Assert.False(railSnapshot.RedirectDrives);
        Assert.False(railSnapshot.RedirectSmartCards);
        Assert.False(railSnapshot.RedirectDevices);
        Assert.False(railSnapshot.RedirectPosDevices);
        Assert.False(railSnapshot.RedirectDynamicDevices);
        Assert.False(railSnapshot.RedirectDynamicDrives);
        Assert.False(railSnapshot.EnableLocationRedirection);
        Assert.True(railSnapshot.IgnoreServerGeneratedMouseMoves);
        Assert.Equal(150u, railSnapshot.DesktopScaleFactor);
        Assert.Equal(140u, railSnapshot.DeviceScaleFactor);
        Assert.Equal(0xFFFF, railSnapshot.ContainerHandledFullScreen);
        Assert.Equal(0, railSnapshot.KeyboardHookMode);
        Assert.True(railSnapshot.UseMultimon);
        Assert.True(railSnapshot.RemoteProgramMode);

        ClientSettingsSnapshot desktopSnapshot = await CaptureConfiguredClientSettingsAsync(
            desktopOptInSandbox,
            optInRedirection,
            new VirtualDesktopSize(1920, 1080),
            scalePercent: 100u);

        Assert.Equal(0, desktopSnapshot.DisableRdpdr);
        Assert.Equal("custom-admin", desktopSnapshot.UserName);
        Assert.Equal(1920, desktopSnapshot.DesktopWidth);
        Assert.Equal(1080, desktopSnapshot.DesktopHeight);
        Assert.Equal(54322, desktopSnapshot.RdpPort);
        Assert.True(desktopSnapshot.SmartSizing);
        Assert.True(desktopSnapshot.RedirectClipboard);
        Assert.Equal(2u, desktopSnapshot.AudioRedirectionMode);
        Assert.True(desktopSnapshot.AudioCaptureRedirectionMode);
        Assert.True(desktopSnapshot.RedirectPrinters);
        Assert.True(desktopSnapshot.RedirectPorts);
        Assert.False(desktopSnapshot.RedirectDrives);
        Assert.False(desktopSnapshot.RedirectSmartCards);
        Assert.False(desktopSnapshot.RedirectDevices);
        Assert.False(desktopSnapshot.RedirectPosDevices);
        Assert.False(desktopSnapshot.RedirectDynamicDevices);
        Assert.False(desktopSnapshot.RedirectDynamicDrives);
        Assert.False(desktopSnapshot.EnableLocationRedirection);
        Assert.True(desktopSnapshot.IgnoreServerGeneratedMouseMoves);
        Assert.Equal(100u, desktopSnapshot.DesktopScaleFactor);
        Assert.Equal(100u, desktopSnapshot.DeviceScaleFactor);
        Assert.Equal(0, desktopSnapshot.ContainerHandledFullScreen);
        Assert.False(desktopSnapshot.UseMultimon);
        Assert.False(desktopSnapshot.RemoteProgramMode);

        // Verify high-DPI discrete DeviceScaleFactor tier (180) and clamping behavior against live mstscax.dll.
        ClientSettingsSnapshot highDpiSnapshot = await CaptureConfiguredClientSettingsAsync(
            defaultRailSandbox,
            defaultRedirection,
            new VirtualDesktopSize(3840, 2160),
            scalePercent: 200u);
        Assert.Equal(200u, highDpiSnapshot.DesktopScaleFactor);
        Assert.Equal(180u, highDpiSnapshot.DeviceScaleFactor);

        ClientSettingsSnapshot clampedLowSnapshot = await CaptureConfiguredClientSettingsAsync(
            defaultRailSandbox,
            defaultRedirection,
            new VirtualDesktopSize(1920, 1080),
            scalePercent: 50u);
        Assert.Equal(100u, clampedLowSnapshot.DesktopScaleFactor);
        Assert.Equal(100u, clampedLowSnapshot.DeviceScaleFactor);

        ClientSettingsSnapshot clampedHighSnapshot = await CaptureConfiguredClientSettingsAsync(
            defaultRailSandbox,
            defaultRedirection,
            new VirtualDesktopSize(3840, 2160),
            scalePercent: 600u);
        Assert.Equal(500u, clampedHighSnapshot.DesktopScaleFactor);
        Assert.Equal(180u, clampedHighSnapshot.DeviceScaleFactor);

        Assert.Equal(100u, RailSessionManager.ResolveDeviceScaleFactorPercent(125u));
        Assert.Equal(100u, RailSessionManager.ResolveDeviceScaleFactorPercent(129u));
        Assert.Equal(140u, RailSessionManager.ResolveDeviceScaleFactorPercent(130u));
        Assert.Equal(140u, RailSessionManager.ResolveDeviceScaleFactorPercent(169u));
        Assert.Equal(180u, RailSessionManager.ResolveDeviceScaleFactorPercent(170u));
        Assert.Equal(180u, RailSessionManager.ResolveDeviceScaleFactorPercent(175u));

        Assert.Equal(339u, RailSessionManager.ComputePhysicalDimensionMillimeters(1920, 150u));
        Assert.InRange(RailSessionManager.ComputePhysicalDimensionMillimeters(640, 500u), 10u, 10000u);
        Assert.InRange(RailSessionManager.ComputePhysicalDimensionMillimeters(8192, 100u), 10u, 10000u);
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

        // Verify recursive exception chain + AggregateException + Win32 native error formatting.
        var rootWin32 = new Win32Exception(5, "access-denied-inner");
        var aggregate = new AggregateException("agg-outer", new InvalidOperationException("middle-wrap", rootWin32));
        logger.Error("TestCat", "wrapped-failure", aggregate);

        // Verify lazy burst deduplication collapses repeated identical entries cleanly.
        for (int i = 0; i < 12; i++)
        {
            logger.Warning("StormCat", "identical-storm-warning");
        }

        logger.Info("TestCat", "post-storm-separator");

        string initialText = ReadSharedText(logger.ActiveLogPath);
        Assert.DoesNotContain("debug-before-enable", initialText, StringComparison.Ordinal);
        Assert.Contains("[INF]", initialText, StringComparison.Ordinal);
        Assert.Contains("info-before-enable", initialText, StringComparison.Ordinal);
        Assert.Contains("[WRN]", initialText, StringComparison.Ordinal);
        Assert.Contains("warning-standard-mode", initialText, StringComparison.Ordinal);
        Assert.Contains("middle-wrap", initialText, StringComparison.Ordinal);
        Assert.Contains("Win32=5", initialText, StringComparison.Ordinal);
        Assert.Contains("access-denied-inner", initialText, StringComparison.Ordinal);
        Assert.Contains("suppressed 11 duplicate entries", initialText, StringComparison.Ordinal);

        logger.SetDebugEnabled(true);
        for (int i = 0; i < 40; i++)
        {
            logger.Debug("TestCat", $"debug-after-enable-entry-{i:D3}-" + new string('x', 96));
        }

        logger.Flush();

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
        serviceLogger.LogWarning(@"standard-mode-service-warning-marker C:\Users\AliceExample\Downloads\sample.exe S-1-5-21-111-222-333-1001");
        serviceLogger.LogDebug("standard-mode-service-debug-hidden");

        var caller = new CallerIdentityInfo(Environment.ProcessId, "S-1-5-21-111-222-333-1001", IsElevatedAdmin: true);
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
        fileLoggerProvider.Flush();

        // Keep client log writers actively open to prove live-locked FileShare snapshot works cleanly.
        using var trayLog = new RollingDiagnosticLogger(clientLogDir, "tray", debugEnabled: true);
        using var uiLog = new RollingDiagnosticLogger(clientLogDir, "ui", debugEnabled: true);
        using var workerLog = new RollingDiagnosticLogger(clientLogDir, "rail-worker-eph-123", debugEnabled: true);
        trayLog.Info("TrayHost", @"live-tray-log-marker C:\Users\AliceExample\Desktop\tool.exe S-1-5-21-111-222-333-1001");
        uiLog.Info("UiMain", "live-ui-log-marker");
        workerLog.Debug("RailEvents", "live-rail-worker-marker");
        trayLog.Flush();
        uiLog.Flush();
        workerLog.Flush();
        string msrdpExPath = Path.Combine(clientLogDir, "msrdpex-eph-123.log");
        await File.WriteAllTextAsync(msrdpExPath, "MsRdpEx native debug line UserName=AliceExample" + Environment.NewLine, ct);

        string zipPath = Path.Combine(_tempRoot, "Sandvisor-Diagnostics-Test.zip");
        IpcResponse exportResp = await orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.ExportDiagnostics, Path: zipPath),
            caller,
            ct);
        Assert.True(exportResp.Success, exportResp.ErrorMessage);
        Assert.False(string.IsNullOrWhiteSpace(exportResp.DiagnosticRedactionKey));
        Assert.True(File.Exists(zipPath));

        await ClientDiagnosticBundleAppender.AppendClientDiagnosticsAsync(
            zipPath,
            clientLogDir,
            redactionKeyBase64: exportResp.DiagnosticRedactionKey,
            cancellationToken: ct);

        using var archive = ZipFile.OpenRead(zipPath);
        string serviceLogContent = ReadZipEntryText(archive, "logs/service.log");
        string environmentText = ReadZipEntryText(archive, "environment.txt");
        string eventLogsText = ReadZipEntryText(archive, "event-logs.txt");
        string redactionNotice = ReadZipEntryText(archive, DiagnosticRedactor.RedactionNoticeFileName);
        string stateJsonText = ReadZipEntryText(archive, "state-redacted.json");
        string activityText = ReadZipEntryText(archive, "activity-timeline.txt");
        string displaysText = ReadZipEntryText(archive, "client/displays.txt");
        string trayLogContent = ReadZipEntryText(archive, "client/logs/tray.log");
        string uiLogContent = ReadZipEntryText(archive, "client/logs/ui.log");
        string workerLogContent = ReadZipEntryText(archive, "client/logs/rail-worker-eph-123.log");
        string msrdpExContent = ReadZipEntryText(archive, "client/logs/msrdpex-eph-123.log");

        Assert.Contains("standard-mode-service-warning-marker", serviceLogContent, StringComparison.Ordinal);
        Assert.DoesNotContain("standard-mode-service-debug-hidden", serviceLogContent, StringComparison.Ordinal);
        Assert.Contains("debug-mode-service-file-only-marker", serviceLogContent, StringComparison.Ordinal);
        Assert.DoesNotContain("debug-mode-service-file-only-marker", activityText, StringComparison.Ordinal);
        Assert.Contains("OSDetail:", environmentText, StringComparison.Ordinal);
        Assert.Contains("Host Services", environmentText, StringComparison.Ordinal);
        Assert.Contains("Windows Event Log Summary", eventLogsText, StringComparison.Ordinal);
        Assert.Contains("automatically redacted", redactionNotice, StringComparison.Ordinal);
        Assert.NotNull(JsonSerializer.Deserialize(stateJsonText, SandvisorStateJsonContext.Default.SandvisorStateDocument));
        Assert.Contains("VirtualDesktop=", displaysText, StringComparison.Ordinal);
        Assert.Contains("live-tray-log-marker", trayLogContent, StringComparison.Ordinal);
        Assert.Contains("live-ui-log-marker", uiLogContent, StringComparison.Ordinal);
        Assert.Contains("live-rail-worker-marker", workerLogContent, StringComparison.Ordinal);
        Assert.Contains("MsRdpEx native debug line", msrdpExContent, StringComparison.Ordinal);

        // Verify cross-process deterministic redaction: Service & Client share the exact same anonymous user & SID tokens.
        Assert.DoesNotContain("AliceExample", serviceLogContent, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("AliceExample", trayLogContent, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("AliceExample", msrdpExContent, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("S-1-5-21-111-222-333-1001", serviceLogContent, StringComparison.Ordinal);
        Assert.DoesNotContain("S-1-5-21-111-222-333-1001", trayLogContent, StringComparison.Ordinal);

        string serviceMarkerLine = serviceLogContent
            .Split('\n')
            .Single(static line => line.Contains("standard-mode-service-warning-marker", StringComparison.Ordinal));
        Match svcUserToken = Regex.Match(serviceMarkerLine, @"<USER-[0-9a-f]{6}>");
        Match trayUserToken = Regex.Match(trayLogContent, @"<USER-[0-9a-f]{6}>");
        Match msrdpUserToken = Regex.Match(msrdpExContent, @"<USER-[0-9a-f]{6}>");
        Assert.True(svcUserToken.Success);
        Assert.Equal(svcUserToken.Value, trayUserToken.Value);
        Assert.Equal(svcUserToken.Value, msrdpUserToken.Value);

        Match svcSidToken = Regex.Match(serviceMarkerLine, @"S-1-5-21-<SID-[0-9a-f]{6}>");
        Match traySidToken = Regex.Match(trayLogContent, @"S-1-5-21-<SID-[0-9a-f]{6}>");
        Assert.True(svcSidToken.Success);
        Assert.Equal(svcSidToken.Value, traySidToken.Value);
    }

    [Fact]
    public void RailWorkerHostTryParseCommandLineParsesDebugAndFullDesktopFlags()
    {
        bool parsedStandard = RailWorkerHost.TryParseCommandLine(
            ["--rail-worker", "--sandbox-id", "sbx-1", "--pipe", "pipe-1", "--parent-pid", "42"],
            out RailWorkerOptions standardOptions);
        Assert.True(parsedStandard);
        Assert.False(standardOptions.DebugLoggingEnabled);
        Assert.False(standardOptions.FullDesktop);

        bool parsedDebugFullDesktop = RailWorkerHost.TryParseCommandLine(
            ["--rail-worker", "--sandbox-id", "sbx-2", "--pipe", "pipe-2", "--debug", "--full-desktop"],
            out RailWorkerOptions debugOptions);
        Assert.True(parsedDebugFullDesktop);
        Assert.True(debugOptions.DebugLoggingEnabled);
        Assert.True(debugOptions.FullDesktop);
        Assert.Equal("sbx-2", debugOptions.SandboxId);
    }

    [Fact]
    public async Task Win32StaDispatcherCoalescesWorkHandlesNestedQuitAndCancelsPostShutdownInvoke()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. Verify GuestSessionPrimeRequest & GuestSessionPrimeBootstrap AOT JSON round-trip with RAIL & hidden-desktop fields.
        var bootstrap = new GuestSessionPrimeBootstrap(
            WorkerProcessId: 9876,
            WorkerCreationTimeUtcTicks: 639_000_000_000_000_000L,
            ErrorMessage: null);
        string bootstrapJson = JsonSerializer.Serialize(bootstrap, SandvisorIpcJsonContext.Default.GuestSessionPrimeBootstrap);
        GuestSessionPrimeBootstrap? roundTrippedBootstrap = JsonSerializer.Deserialize(
            bootstrapJson,
            SandvisorIpcJsonContext.Default.GuestSessionPrimeBootstrap);
        Assert.NotNull(roundTrippedBootstrap);
        Assert.Equal(9876, roundTrippedBootstrap.WorkerProcessId);
        Assert.Equal(639_000_000_000_000_000L, roundTrippedBootstrap.WorkerCreationTimeUtcTicks);

        var primeReq = new GuestSessionPrimeRequest(
            SandboxId: "standby-tpl-1",
            LocalRdpTunnelPort: 54321,
            GuestUsername: "admin",
            ProtectedPasswordBase64: "AQID",
            TimeoutMs: 20_000,
            UseRailMode: true,
            PostLoginSettleMs: 5_000,
            RailReadyDisconnectDelayMs: 350,
            DesktopWidth: 2560,
            DesktopHeight: 1440,
            DesktopScalePercent: 150u,
            DeviceScalePercent: 140u);
        string primeJson = JsonSerializer.Serialize(primeReq, SandvisorIpcJsonContext.Default.GuestSessionPrimeRequest);
        GuestSessionPrimeRequest? roundTripped = JsonSerializer.Deserialize(
            primeJson,
            SandvisorIpcJsonContext.Default.GuestSessionPrimeRequest);
        Assert.NotNull(roundTripped);
        Assert.True(roundTripped.UseRailMode);
        Assert.Equal(5_000, roundTripped.PostLoginSettleMs);
        Assert.Equal(350, roundTripped.RailReadyDisconnectDelayMs);
        Assert.Equal(2560, roundTripped.DesktopWidth);
        Assert.Equal(1440, roundTripped.DesktopHeight);
        Assert.Equal(150u, roundTripped.DesktopScalePercent);
        Assert.Equal(140u, roundTripped.DeviceScalePercent);

        GuestSessionPrimeRequest enriched = GuestSessionPrimeHost.BuildWorkerPrimeRequest(
            new GuestSessionPrimeRequest(
                "standby-tpl-1",
                54321,
                "admin",
                "AQID",
                UseRailMode: true,
                GuestInstalledLanguages: ["en-US"],
                GuestDefaultKeyboardLayout: "00000409"),
            new VirtualDesktopSize(3840, 2160),
            hostScalePercent: 175u,
            hostActiveHkl: new nint(0x08040804),
            hostKeyboardLayouts: [new nint(0x04090409), new nint(0x08040804)]);
        Assert.Equal(3840, enriched.DesktopWidth);
        Assert.Equal(2160, enriched.DesktopHeight);
        Assert.Equal(175u, enriched.DesktopScalePercent);
        Assert.Equal(180u, enriched.DeviceScalePercent);
        Assert.Equal("00000409", enriched.KeyboardLayoutStr);

        // Safe RDP keyboard layout resolution prevents phantom uninstalled CJK HKLs from
        // triggering the Windows 11 Notepad/RichEdit TSF deadlock while preserving non-IME
        // European keyboards and matching CJK guest layouts.
        Assert.Equal(
            "00000407",
            RailSessionManager.ResolveSafeRdpKeyboardLayoutStr(
                hostActiveHkl: new nint(0x08040804),
                hostKeyboardLayouts: [new nint(0x04070407), new nint(0x08040804)],
                guestInstalledLanguages: ["en-US"],
                guestDefaultKeyboardLayout: "00000409"));
        Assert.Equal(
            "00000409",
            RailSessionManager.ResolveSafeRdpKeyboardLayoutStr(
                hostActiveHkl: new nint(0x04110411),
                hostKeyboardLayouts: [new nint(0x04110411)],
                guestInstalledLanguages: ["en-US"],
                guestDefaultKeyboardLayout: "00000409"));
        Assert.Null(
            RailSessionManager.ResolveSafeRdpKeyboardLayoutStr(
                hostActiveHkl: new nint(0x08040804),
                hostKeyboardLayouts: [new nint(0x04090409), new nint(0x08040804)],
                guestInstalledLanguages: ["en-US", "zh-Hans-CN"],
                guestDefaultKeyboardLayout: "00000409"));
        // Simplified Chinese (0x0804) vs Traditional Chinese (0x0404) are separate Windows IME FODs.
        Assert.Equal(
            "00000409",
            RailSessionManager.ResolveSafeRdpKeyboardLayoutStr(
                hostActiveHkl: new nint(0x08040804),
                hostKeyboardLayouts: [new nint(0x04090409), new nint(0x08040804)],
                guestInstalledLanguages: ["zh-TW"],
                guestDefaultKeyboardLayout: "00000404"));
        Assert.Equal(
            "00000409",
            RailSessionManager.ResolveSafeRdpKeyboardLayoutStr(
                hostActiveHkl: new nint(0x04040404),
                hostKeyboardLayouts: [new nint(0x04090409), new nint(0x04040404)],
                guestInstalledLanguages: ["zh-CN"],
                guestDefaultKeyboardLayout: "00000804"));
        Assert.Null(
            RailSessionManager.ResolveSafeRdpKeyboardLayoutStr(
                hostActiveHkl: new nint(0x04040404),
                hostKeyboardLayouts: [new nint(0x04090409), new nint(0x04040404)],
                guestInstalledLanguages: ["en-US", "zh-Hant-TW"],
                guestDefaultKeyboardLayout: "00000409"));
        Assert.Null(
            RailSessionManager.ResolveSafeRdpKeyboardLayoutStr(
                hostActiveHkl: new nint(0x040C040C),
                hostKeyboardLayouts: [new nint(0x040C040C)],
                guestInstalledLanguages: ["en-US"],
                guestDefaultKeyboardLayout: "00000409"));
        Assert.Null(
            RailSessionManager.ResolveSafeRdpKeyboardLayoutStr(
                hostActiveHkl: new nint(0x08040804),
                hostKeyboardLayouts: [new nint(0x08040804)],
                guestInstalledLanguages: null,
                guestDefaultKeyboardLayout: null));

        // Prime disconnect success gate MUST require LoginCompleted + initiated Disconnect + zero error + benign reason.
        Assert.True(GuestSessionPrimeHost.IsCleanPrimeDisconnectOutcome(
            loginCompleted: true,
            disconnectStarted: true,
            errorMessage: null,
            disconnectReason: 1,
            extendedDisconnectReason: 0));
        Assert.False(GuestSessionPrimeHost.IsCleanPrimeDisconnectOutcome(
            loginCompleted: true,
            disconnectStarted: false,
            errorMessage: null,
            disconnectReason: 1,
            extendedDisconnectReason: 0));
        Assert.False(GuestSessionPrimeHost.IsCleanPrimeDisconnectOutcome(
            loginCompleted: true,
            disconnectStarted: true,
            errorMessage: "RDP fatal error 100.",
            disconnectReason: 1,
            extendedDisconnectReason: 0));
        Assert.False(GuestSessionPrimeHost.IsCleanPrimeDisconnectOutcome(
            loginCompleted: true,
            disconnectStarted: true,
            errorMessage: null,
            disconnectReason: 2308,
            extendedDisconnectReason: 0));
        Assert.False(GuestSessionPrimeHost.IsCleanPrimeDisconnectOutcome(
            loginCompleted: true,
            disconnectStarted: true,
            errorMessage: null,
            disconnectReason: null,
            extendedDisconnectReason: null));

        // 2. Verify Win32StaDispatcher on a real STA thread: cross-thread InvokeAsync, burst Post
        //    coalescing, nested modal-loop RequestShutdown deferral to depth 0, and post-shutdown TCS cancel.
        var readyTcs = new TaskCompletionSource<Win32StaDispatcher>(TaskCreationOptions.RunContinuationsAsynchronously);
        int staThreadId = 0;
        int exitCode = -1;
        Exception? staException = null;

        var staThread = new Thread(() =>
        {
            staThreadId = Environment.CurrentManagedThreadId;
            try
            {
                using var dispatcher = new Win32StaDispatcher();
                readyTcs.SetResult(dispatcher);
                exitCode = dispatcher.Run();
            }
            catch (Exception ex)
            {
                staException = ex;
                readyTcs.TrySetException(ex);
            }
        })
        {
            IsBackground = true,
            Name = "Sandvisor.Win32StaDispatcherTest",
        };
        staThread.SetApartmentState(ApartmentState.STA);
        staThread.Start();

        Win32StaDispatcher dispatcher = await readyTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.False(dispatcher.CheckAccess());

        // Cross-thread InvokeAsync<T> runs on the exact STA thread.
        int observedThreadId = await dispatcher.InvokeAsync(() =>
        {
            Assert.True(dispatcher.CheckAccess());
            return Environment.CurrentManagedThreadId;
        }).WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.Equal(staThreadId, observedThreadId);

        // Burst of 200 cross-thread Posts coalesces without losing a single wakeup.
        int executedCount = 0;
        var allExecutedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        for (int i = 0; i < 200; i++)
        {
            dispatcher.Post(() =>
            {
                if (Interlocked.Increment(ref executedCount) == 200)
                {
                    allExecutedTcs.TrySetResult();
                }
            });
        }

        await allExecutedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.Equal(200, Volatile.Read(ref executedCount));

        // A throwing fire-and-forget Post(Action) must not abort DrainQueue or strand queued InvokeAsync callers.
        dispatcher.Post(() => throw new InvalidOperationException("Simulated Post callback failure."));
        int postFailureFollowUp = await dispatcher.InvokeAsync(() => 123).WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.Equal(123, postFailureFollowUp);

        // Nested COM modal loop simulation: RequestShutdown during an active work item must NOT
        // execute onBeforeQuit re-entrantly; it must defer until the outer work item returns.
        bool outerItemFinishedBeforeQuit = false;
        bool beforeQuitRanOnSta = false;
        int outerFinishedFlag = 0;
        Task shutdownTriggerTask = dispatcher.InvokeAsync(() =>
        {
            dispatcher.RequestShutdown(
                exitCode: 42,
                onBeforeQuit: () =>
                {
                    outerItemFinishedBeforeQuit = Volatile.Read(ref outerFinishedFlag) == 1;
                    beforeQuitRanOnSta = dispatcher.CheckAccess();
                });

            // Pump any queued WM_APP_QUIT synchronously (simulating mstscax nested modal loop).
            PumpWin32Messages(TimeSpan.FromMilliseconds(30));
            Volatile.Write(ref outerFinishedFlag, 1);
        });

        await shutdownTriggerTask.WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.True(await Task.Run(() => staThread.Join(TimeSpan.FromSeconds(5)), ct));
        Assert.Null(staException);
        Assert.Equal(42, exitCode);
        Assert.True(outerItemFinishedBeforeQuit, "onBeforeQuit must wait until DrainQueue exits nesting depth 0.");
        Assert.True(beforeQuitRanOnSta, "onBeforeQuit must execute on the owning STA thread.");

        // Subsequent InvokeAsync after shutdown must cancel immediately without hanging.
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => dispatcher.InvokeAsync(() => 1).WaitAsync(TimeSpan.FromSeconds(2), ct));
    }

    [Fact]
    public async Task DiagnosticRedactorPreservesJsonWellKnownSidsSystemProfilesAndHandlesTailSeekLineBoundary()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        var redactor = new DiagnosticRedactor(machineNameOverride: "WORKSTATION-99");

        string sample = """
            {"path":"C:\\Users\\John Doe\\Downloads\\tool.exe","apostrophePath":"C:\\Users\\O'Brien\\Downloads\\run.exe","apostropheRoot":"C:\\Users\\O'Brien","quotedRoot":"C:\\Users\\John Doe","publicPath":"C:\\Users\\Public\\shared.txt","protectedPasswordBase64":"abc\u002Bdef/ghi=","nested":"{\"protectedPasswordBase64\":\"NESTED\u002BSECRET==\",\"userName\":\"DOMAIN\\\\NestedAlice\",\"path\":\"C:\\\\Users\\\\NestedBob\"}","stjNested":"{\u0022protectedPasswordBase64\u0022:\u0022STJ\u002BSECRET==\u0022,\u0022path\u0022:\u0022C:\\\\Users\\\\StjCarol\u0022}","UserName":"AliceJson","apostropheUser":"UserName=\"O'Brien\"","escapedQuoteUser":"a\"b","ComputerName":"WORKSTATION-42","ownerSid":"S-1-5-21-987-654-321-1005","systemSid":"S-1-5-18","adminSid":"S-1-5-32-544","unc":"\\\\corp-filesrv\\drop\\file.bin","pipe":"\\\\.\\pipe\\SandvisorControl","auth":"Authorization: Bearer tok_abc123","url":"https://alice:hunter2@proxy.corp.local/pkg","email":"alice.smith@corp.example.com","host":"WORKSTATION-99","unicodeQual":"WORKSTATION-99\\张三","ntAuth":"SubjectUserName=NT AUTHORITY\\SYSTEM;","builtIn":"Administrator Sandvisor"}
            """;

        string redacted = redactor.RedactText(sample);
        using JsonDocument parsed = JsonDocument.Parse(redacted);
        JsonElement root = parsed.RootElement;

        // Also verify standalone JSON with escaped quotes, nested escaped auth headers, and apostrophe usernames stays valid JSON.
        string escapedQuoteJson = redactor.RedactText(
            "{\"userName\":\"a\\\"b\",\"computerName\":\"c\\\"d\",\"TargetUserName\":\"O'Brien\",\"nestedAuth\":\"{\\\"hdr\\\":\\\"Authorization: Bearer tok_nested999\\\"}\"}");
        using JsonDocument escapedParsed = JsonDocument.Parse(escapedQuoteJson);
        Assert.DoesNotContain("O'Brien", escapedQuoteJson, StringComparison.Ordinal);
        Assert.DoesNotContain("tok_nested999", escapedQuoteJson, StringComparison.Ordinal);
        Assert.DoesNotContain("a\\\"b", escapedQuoteJson, StringComparison.Ordinal);
        Assert.DoesNotContain("c\\\"d", escapedQuoteJson, StringComparison.Ordinal);

        // The chosen sandbox account name gets the same token in settings, guest log lines, and JSON-escaped errors.
        string guestAccountToken = Regex.Match(redactor.RedactText("UserName=Casey.dev-01"), "<USER-[^>]+>").Value;
        Assert.NotEmpty(guestAccountToken);
        foreach (string guestAccountLine in new[]
        {
            "{\"templateGuestUsername\": \"Casey.dev-01\"}",
            "{\"guestUsername\": \"Casey.dev-01\"}",
            "Initialized local user profile for 'Casey.dev-01' at 'D:\\x'.",
            "Failed to resolve local user SID for 'Casey.dev-01' (Win32 error 1332).",
            "CreateProfile failed for user 'Casey.dev-01' (HRESULT=0x80070005).",
            "Guest account 'Casey.dev-01' does not have an elevated administrator token available for --elevated.",
            "{\"error\":\"Failed to sign in as sandbox user \\u0027Casey.dev-01\\u0027 (Win32 error 1326).\"}",
        })
        {
            string redactedLine = redactor.RedactText(guestAccountLine);
            Assert.DoesNotContain("Casey", redactedLine, StringComparison.Ordinal);
            Assert.Contains(guestAccountToken, redactedLine, StringComparison.Ordinal);
        }

        // Verify \uXXXX-escaped non-ASCII usernames/hosts in single-serialized JSON, real double-serialized
        // System.Text.Json nested strings, and unquoted JSON-embedded key=value pairs all redact cleanly,
        // keep valid JSON, and produce the exact same HMAC tokens as plain UTF-8 logs.
        string plainUnicode = redactor.RedactText("C:\\Users\\张三\\Downloads\\Win11.iso UserName=张三 UserName=CORP\\张三 ComputerName=主机-01");
        string innerDoubleSerializedJson = JsonSerializer.Serialize(
            new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["IsoPath"] = @"C:\Users\张三\Downloads\Win11.iso",
                ["IsoRoot"] = @"C:\Users\张三",
                ["UserName"] = "张三",
                ["TargetUserName"] = @"CORP\张三",
                ["ComputerName"] = "主机-01",
            });
        string realDoubleSerializedEnvelope = JsonSerializer.Serialize(
            new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["nested"] = innerDoubleSerializedJson,
                ["unquotedError"] = @"UserName=张三 UserName=CORP\张三 ComputerName=主机-01",
            });

        string escapedUnicodeJson = redactor.RedactText(
            "{\"isoPath\":\"C:\\\\Users\\\\\\u5F20\\u4E09\\\\Downloads\\\\Win11.iso\","
            + "\"isoRoot\":\"C:\\\\Users\\\\\\u5F20\\u4E09\","
            + "\"UserName\":\"\\u5F20\\u4E09\","
            + "\"domainUser\":\"UserName=\\\"CORP\\\\\\u5F20\\u4E09\\\"\","
            + "\"nestedDomainUser\":\"{\\\"UserName\\\":\\\"CORP\\\\\\\\\\u5F20\\u4E09\\\"}\","
            + "\"machineQual\":\"WORKSTATION-99\\\\\\u5F20\\u4E09\","
            + "\"ComputerName\":\"\\u4E3B\\u673A-01\"}");
        string redactedDoubleEnvelope = redactor.RedactText(realDoubleSerializedEnvelope);

        using JsonDocument escapedUnicodeDoc = JsonDocument.Parse(escapedUnicodeJson);
        JsonElement escapedUnicodeRoot = escapedUnicodeDoc.RootElement;
        using JsonDocument doubleEnvelopeDoc = JsonDocument.Parse(redactedDoubleEnvelope);
        string nestedInnerAfterRedaction = doubleEnvelopeDoc.RootElement.GetProperty("nested").GetString()!;
        using JsonDocument nestedInnerDoc = JsonDocument.Parse(nestedInnerAfterRedaction);
        JsonElement nestedInnerRoot = nestedInnerDoc.RootElement;
        string unquotedErrorAfterRedaction = doubleEnvelopeDoc.RootElement.GetProperty("unquotedError").GetString()!;

        Assert.DoesNotContain("\\u5F20", escapedUnicodeJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("\\u4E09", escapedUnicodeJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("\\u4E3B", escapedUnicodeJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("张三", escapedUnicodeJson, StringComparison.Ordinal);
        Assert.DoesNotContain("\\u5F20", redactedDoubleEnvelope, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("\\u4E09", redactedDoubleEnvelope, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("\\u4E3B", redactedDoubleEnvelope, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("张三", redactedDoubleEnvelope, StringComparison.Ordinal);

        Match plainUserToken = Regex.Match(plainUnicode, @"<USER-[0-9a-f]{6}>");
        Match plainHostToken = Regex.Match(plainUnicode, @"ComputerName=(<HOST-[0-9a-f]{6}>)");
        Match plainCorpHostToken = Regex.Match(plainUnicode, @"UserName=(<HOST-[0-9a-f]{6}>)\\<USER-");
        Assert.True(plainUserToken.Success);
        Assert.True(plainHostToken.Success);
        Assert.True(plainCorpHostToken.Success);
        Assert.Equal($@"C:\Users\{plainUserToken.Value}\Downloads\Win11.iso", escapedUnicodeRoot.GetProperty("isoPath").GetString());
        Assert.Equal($@"C:\Users\{plainUserToken.Value}", escapedUnicodeRoot.GetProperty("isoRoot").GetString());
        Assert.Equal(plainUserToken.Value, escapedUnicodeRoot.GetProperty("UserName").GetString());
        Assert.Contains(plainUserToken.Value, escapedUnicodeRoot.GetProperty("domainUser").GetString(), StringComparison.Ordinal);
        Assert.Contains(plainUserToken.Value, escapedUnicodeRoot.GetProperty("nestedDomainUser").GetString(), StringComparison.Ordinal);
        Assert.EndsWith($@"\{plainUserToken.Value}", escapedUnicodeRoot.GetProperty("machineQual").GetString(), StringComparison.Ordinal);
        Assert.Equal(plainHostToken.Groups[1].Value, escapedUnicodeRoot.GetProperty("ComputerName").GetString());

        Assert.Equal($@"C:\Users\{plainUserToken.Value}\Downloads\Win11.iso", nestedInnerRoot.GetProperty("IsoPath").GetString());
        Assert.Equal($@"C:\Users\{plainUserToken.Value}", nestedInnerRoot.GetProperty("IsoRoot").GetString());
        Assert.Equal(plainUserToken.Value, nestedInnerRoot.GetProperty("UserName").GetString());
        Assert.Equal($@"{plainCorpHostToken.Groups[1].Value}\{plainUserToken.Value}", nestedInnerRoot.GetProperty("TargetUserName").GetString());
        Assert.Equal(plainHostToken.Groups[1].Value, nestedInnerRoot.GetProperty("ComputerName").GetString());
        Assert.Equal(
            $@"UserName={plainUserToken.Value} UserName={plainCorpHostToken.Groups[1].Value}\{plainUserToken.Value} ComputerName={plainHostToken.Groups[1].Value}",
            unquotedErrorAfterRedaction);

        // Plain Windows paths with \Uxxxx or \uxxxx subfolder names must never be misparsed as JSON escapes.
        string plainSubfolderRedacted = redactor.RedactText(
            @"C:\Users\Public\U2024_exports\report.txt C:\Users\Public\u2024\report.txt C:\Users\Alice\U1234\app.exe C:\Users\Alice\u1234\app.exe C:\Users\Alice\other.txt");
        Assert.Contains(@"C:\Users\Public\U2024_exports\report.txt", plainSubfolderRedacted, StringComparison.Ordinal);
        Assert.Contains(@"C:\Users\Public\u2024\report.txt", plainSubfolderRedacted, StringComparison.Ordinal);
        Match aliceOtherToken = Regex.Match(plainSubfolderRedacted, @"C:\\Users\\(<USER-[0-9a-f]{6}>)\\other\.txt");
        Assert.True(aliceOtherToken.Success);
        Assert.Contains($@"C:\Users\{aliceOtherToken.Groups[1].Value}\U1234\app.exe", plainSubfolderRedacted, StringComparison.Ordinal);
        Assert.Contains($@"C:\Users\{aliceOtherToken.Groups[1].Value}\u1234\app.exe", plainSubfolderRedacted, StringComparison.Ordinal);

        // System.Text.Json \u0027 single quotes, \u000A/\u002F/\u005C boundaries, NT AUTHORITY\<non-ASCII>,
        // double-serialized machine names after \u0022, forward-slash nested paths, and double-serialized unquoted KV.
        string singleQuotedJson = JsonSerializer.Serialize(
            @"Opened 'C:\Users\Public' and 'C:\Users\Alice' UserName='SYSTEM' UserName='Alice' ComputerName='localhost' ComputerName='MY-HOST'");
        string singleQuotedRedacted = redactor.RedactText(singleQuotedJson);
        string singleQuotedDecoded = JsonSerializer.Deserialize<string>(singleQuotedRedacted)!;
        string myHostBaseline = redactor.RedactText("ComputerName=MY-HOST");
        Match myHostToken = Regex.Match(myHostBaseline, @"<HOST-[0-9a-f]{6}>");
        Assert.True(myHostToken.Success);
        Assert.Equal(
            $@"Opened 'C:\Users\Public' and 'C:\Users\{aliceOtherToken.Groups[1].Value}' UserName='SYSTEM' UserName='{aliceOtherToken.Groups[1].Value}' ComputerName='localhost' ComputerName='{myHostToken.Value}'",
            singleQuotedDecoded);

        string boundaryAndNtAuthRedacted = redactor.RedactText(
            "{\"msg\":\"UserName=Alice\\u000AOtherKey=keepme UserName=Bob\\u002Fpath UserName=Carol\\u005Csub UserName=Alice\\\\u0022,other=1 UserName=NT AUTHORITY\\\\\\u5F20\\u4E09\"}");
        Assert.Contains($"UserName={aliceOtherToken.Groups[1].Value}\\u000AOtherKey=keepme", boundaryAndNtAuthRedacted, StringComparison.Ordinal);
        Assert.Contains("\\u002Fpath", boundaryAndNtAuthRedacted, StringComparison.Ordinal);
        Assert.Contains("\\u005Csub", boundaryAndNtAuthRedacted, StringComparison.Ordinal);
        Assert.Contains($"UserName={aliceOtherToken.Groups[1].Value}\\\\u0022,other=1", boundaryAndNtAuthRedacted, StringComparison.Ordinal);
        Assert.Contains($"UserName=NT AUTHORITY\\\\{plainUserToken.Value}", boundaryAndNtAuthRedacted, StringComparison.Ordinal);

        string doubleSerializedMachineAndSlash = JsonSerializer.Serialize(
            new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["payload"] = JsonSerializer.Serialize(
                    new Dictionary<string, string>(StringComparer.Ordinal)
                    {
                        ["node"] = "WORKSTATION-99",
                        ["owner"] = @"WORKSTATION-99\张三",
                        ["slash"] = "C:/Users/张三/Downloads",
                        ["msg"] = @"UserName=张三 UserName=CORP\张三 ComputerName=主机-01",
                    }),
            });
        string doubleSerializedMachineRedacted = redactor.RedactText(doubleSerializedMachineAndSlash);
        Assert.DoesNotContain("WORKSTATION-99", doubleSerializedMachineRedacted, StringComparison.Ordinal);
        Assert.DoesNotContain("\\u5F20", doubleSerializedMachineRedacted, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("\\u4E3B", doubleSerializedMachineRedacted, StringComparison.OrdinalIgnoreCase);
        using JsonDocument doubleMachineOuter = JsonDocument.Parse(doubleSerializedMachineRedacted);
        using JsonDocument doubleMachineInner = JsonDocument.Parse(doubleMachineOuter.RootElement.GetProperty("payload").GetString()!);
        Assert.StartsWith("<HOST-", doubleMachineInner.RootElement.GetProperty("node").GetString(), StringComparison.Ordinal);
        Assert.EndsWith($@"\{plainUserToken.Value}", doubleMachineInner.RootElement.GetProperty("owner").GetString(), StringComparison.Ordinal);
        Assert.Equal($"C:/Users/{plainUserToken.Value}/Downloads", doubleMachineInner.RootElement.GetProperty("slash").GetString());
        Assert.Equal(
            $@"UserName={plainUserToken.Value} UserName={plainCorpHostToken.Groups[1].Value}\{plainUserToken.Value} ComputerName={plainHostToken.Groups[1].Value}",
            doubleMachineInner.RootElement.GetProperty("msg").GetString());

        // Adversarial JSON edge cases: benign CJK double-serialized text (must NOT be misparsed as UNC),
        // double-serialized & unquoted O'Brien/R&D/dev+ops, \u002F/\u005C/\u000A/\n/\r\n/\t boundaries,
        // \u003E machine names, and double-serialized quoted key=value pairs.
        string obrienBaseline = redactor.RedactText("UserName=O'Brien");
        Match obrienToken = Regex.Match(obrienBaseline, @"<USER-[0-9a-f]{6}>");
        Assert.True(obrienToken.Success);

        Assert.Equal(
            $@"Loaded C:\Users\{obrienToken.Value} ok",
            redactor.RedactText(@"Loaded C:\Users\O'Brien ok"));
        Assert.Contains(
            $@"\{obrienToken.Value} done",
            redactor.RedactText(@"owner=WORKSTATION-99\O'Brien done"),
            StringComparison.Ordinal);

        string adversarialDoubleJson = JsonSerializer.Serialize(
            new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["payload"] = JsonSerializer.Serialize(
                    new Dictionary<string, string>(StringComparer.Ordinal)
                    {
                        ["greeting"] = "Hello 你",
                        ["obrienRoot"] = @"C:\Users\O'Brien",
                        ["obrienSlash"] = "C:/Users/O'Brien/Docs",
                        ["obrienKv"] = "UserName=O'Brien ok",
                        ["rdKv"] = "UserName=R&D UserName=dev+ops",
                        ["multilineKv"] = "UserName=张三\nNextKey=val",
                        ["multilineHost"] = "WORKSTATION-99\nNext",
                        ["quotedNested"] = "UserName=\"张三\" ComputerName=\"主机-01\"",
                    }),
                ["singleMultiline"] = "UserName=张三\nNextKey=val WORKSTATION-99\nNext Path C:\\Users\\Alice\nEnd",
                ["singleNtAuthObrien"] = @"UserName=NT AUTHORITY\O'Brien ok",
                ["xmlHost"] = "<Computer>WORKSTATION-99</Computer>",
            });
        string adversarialRedacted = redactor.RedactText(adversarialDoubleJson);
        Assert.DoesNotContain("WORKSTATION-99", adversarialRedacted, StringComparison.Ordinal);
        Assert.DoesNotContain("O'Brien", adversarialRedacted, StringComparison.Ordinal);
        Assert.DoesNotContain("Brien", adversarialRedacted, StringComparison.Ordinal);
        Assert.DoesNotContain("\\u5F20", adversarialRedacted, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("\\u4E3B", adversarialRedacted, StringComparison.OrdinalIgnoreCase);
        using JsonDocument advOuter = JsonDocument.Parse(adversarialRedacted);
        using JsonDocument advInner = JsonDocument.Parse(advOuter.RootElement.GetProperty("payload").GetString()!);
        Assert.Equal("Hello 你", advInner.RootElement.GetProperty("greeting").GetString());
        Assert.Equal($@"C:\Users\{obrienToken.Value}", advInner.RootElement.GetProperty("obrienRoot").GetString());
        Assert.Equal($"C:/Users/{obrienToken.Value}/Docs", advInner.RootElement.GetProperty("obrienSlash").GetString());
        Assert.Equal($"UserName={obrienToken.Value} ok", advInner.RootElement.GetProperty("obrienKv").GetString());
        Assert.DoesNotContain("R&D", advInner.RootElement.GetProperty("rdKv").GetString(), StringComparison.Ordinal);
        Assert.DoesNotContain("dev+ops", advInner.RootElement.GetProperty("rdKv").GetString(), StringComparison.Ordinal);
        Assert.Equal($"UserName={plainUserToken.Value}\nNextKey=val", advInner.RootElement.GetProperty("multilineKv").GetString());
        Assert.EndsWith("\nNext", advInner.RootElement.GetProperty("multilineHost").GetString(), StringComparison.Ordinal);
        Assert.Equal(
            $"UserName=\"{plainUserToken.Value}\" ComputerName=\"{plainHostToken.Groups[1].Value}\"",
            advInner.RootElement.GetProperty("quotedNested").GetString());
        Assert.Equal(
            $@"UserName=NT AUTHORITY\{obrienToken.Value} ok",
            advOuter.RootElement.GetProperty("singleNtAuthObrien").GetString());
        Assert.DoesNotContain("WORKSTATION-99", advOuter.RootElement.GetProperty("xmlHost").GetString(), StringComparison.Ordinal);
        Assert.Contains($"UserName={plainUserToken.Value}\nNextKey=val", advOuter.RootElement.GetProperty("singleMultiline").GetString(), StringComparison.Ordinal);
        Assert.Contains($@"C:\Users\{aliceOtherToken.Groups[1].Value}" + "\nEnd", advOuter.RootElement.GetProperty("singleMultiline").GetString(), StringComparison.Ordinal);

        string escapedBoundaryPaths = redactor.RedactText(
            "{\"p\":\"C:\\\\Users\\\\Alice\\u002FDocs\",\"q\":\"C:\\\\Users\\\\Alice\\u005CDocs\",\"r\":\"C:\\\\Users\\\\Alice\\u000ANext\"}");
        Assert.DoesNotContain("Alice", escapedBoundaryPaths, StringComparison.Ordinal);
        using JsonDocument escapedBoundaryDoc = JsonDocument.Parse(escapedBoundaryPaths);
        Assert.Equal($"C:\\Users\\{aliceOtherToken.Groups[1].Value}/Docs", escapedBoundaryDoc.RootElement.GetProperty("p").GetString());
        Assert.Equal($"C:\\Users\\{aliceOtherToken.Groups[1].Value}\\Docs", escapedBoundaryDoc.RootElement.GetProperty("q").GetString());
        Assert.Equal($"C:\\Users\\{aliceOtherToken.Groups[1].Value}\nNext", escapedBoundaryDoc.RootElement.GetProperty("r").GetString());

        // Plain-text UNC shares starting with n/r/t and multi-line JSON entries following \n must all redact cleanly.
        string uncSharesRedacted = redactor.RedactText(@"\\fileserver01\notes\a.txt \\fileserver01\temp\a.txt \\fileserver01\reports\a.txt");
        Assert.DoesNotContain("fileserver01", uncSharesRedacted, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(@"\notes\a.txt", uncSharesRedacted, StringComparison.Ordinal);
        Assert.Contains(@"\temp\a.txt", uncSharesRedacted, StringComparison.Ordinal);
        Assert.Contains(@"\reports\a.txt", uncSharesRedacted, StringComparison.Ordinal);

        string multiLineJsonPayload = JsonSerializer.Serialize(
            new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["a"] = "UserName=Alice\nUserName=Bob",
                ["b"] = "UserName=SYSTEM\nUserName=Bob",
                ["c"] = "WORKSTATION-99\nWORKSTATION-99\\Alice",
                ["d"] = "line1\nUserName=Bob\nComputerName=HOST1\nWORKSTATION-99",
            });
        string multiLineJsonRedacted = redactor.RedactText(multiLineJsonPayload);
        Assert.DoesNotContain("Alice", multiLineJsonRedacted, StringComparison.Ordinal);
        Assert.DoesNotContain("Bob", multiLineJsonRedacted, StringComparison.Ordinal);
        Assert.DoesNotContain("HOST1", multiLineJsonRedacted, StringComparison.Ordinal);
        Assert.DoesNotContain("WORKSTATION-99", multiLineJsonRedacted, StringComparison.Ordinal);
        using JsonDocument multiLineDoc = JsonDocument.Parse(multiLineJsonRedacted);
        Assert.Contains("UserName=SYSTEM\nUserName=<USER-", multiLineDoc.RootElement.GetProperty("b").GetString(), StringComparison.Ordinal);
        Assert.Contains("\n<HOST-", multiLineDoc.RootElement.GetProperty("c").GetString(), StringComparison.Ordinal);
        Assert.Contains("\nUserName=<USER-", multiLineDoc.RootElement.GetProperty("d").GetString(), StringComparison.Ordinal);
        Assert.Contains("\nComputerName=<HOST-", multiLineDoc.RootElement.GetProperty("d").GetString(), StringComparison.Ordinal);

        // Verify empty unquoted key-value does not consume the next line across newline, and unquoted apostrophe usernames redact cleanly.
        string multiLineKv = redactor.RedactText("UserName=\nOtherKey=keepme\nUserName=O'Brien");
        Assert.Contains("OtherKey=keepme", multiLineKv, StringComparison.Ordinal);
        Assert.DoesNotContain("O'Brien", multiLineKv, StringComparison.Ordinal);

        Assert.DoesNotContain("John Doe", redacted, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("O'Brien", redacted, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Brien", redacted, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("abc\\u002Bdef", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("NESTED", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("STJ", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("NestedAlice", redacted, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("NestedBob", redacted, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("StjCarol", redacted, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("AliceJson", redacted, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("WORKSTATION-42", redacted, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("张三", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("S-1-5-21-987-654-321-1005", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("corp-filesrv", redacted, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("tok_abc123", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("hunter2", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("alice.smith@corp.example.com", redacted, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("WORKSTATION-99", redacted, StringComparison.OrdinalIgnoreCase);

        // Preserve relative paths/filenames, system profile dirs, well-known SIDs, Win32 pipes, NT AUTHORITY\SYSTEM, and generic words.
        Assert.Contains(@"\Downloads\tool.exe", root.GetProperty("path").GetString(), StringComparison.Ordinal);
        Assert.Contains(@"\Downloads\run.exe", root.GetProperty("apostrophePath").GetString(), StringComparison.Ordinal);
        Assert.StartsWith(@"C:\Users\<USER-", root.GetProperty("apostropheRoot").GetString(), StringComparison.Ordinal);
        Assert.StartsWith(@"C:\Users\<USER-", root.GetProperty("quotedRoot").GetString(), StringComparison.Ordinal);
        Assert.Equal(@"C:\Users\Public\shared.txt", root.GetProperty("publicPath").GetString());
        Assert.Equal("[REDACTED]", root.GetProperty("protectedPasswordBase64").GetString());
        Assert.Contains("[REDACTED]", root.GetProperty("nested").GetString(), StringComparison.Ordinal);
        Assert.Contains("[REDACTED]", root.GetProperty("stjNested").GetString(), StringComparison.Ordinal);
        Assert.Equal("S-1-5-18", root.GetProperty("systemSid").GetString());
        Assert.Equal("S-1-5-32-544", root.GetProperty("adminSid").GetString());
        Assert.Contains(@"\drop\file.bin", root.GetProperty("unc").GetString(), StringComparison.Ordinal);
        Assert.Equal(@"\\.\pipe\SandvisorControl", root.GetProperty("pipe").GetString());
        Assert.Equal(@"SubjectUserName=NT AUTHORITY\SYSTEM;", root.GetProperty("ntAuth").GetString());
        Assert.Equal("Administrator Sandvisor", root.GetProperty("builtIn").GetString());

        // Verify tail-seek skips partial leading line so a split path cannot evade redaction.
        var bigLog = new StringBuilder();
        for (int i = 0; i < 40; i++)
        {
            bigLog.AppendLine(CultureInfo.InvariantCulture, $@"2026-12-18T00:00:{i:D2}.000Z [INF] Opening C:\Users\SecretTailUser\Desktop\item-{i:D2}.txt");
        }

        await using var source = new MemoryStream(Encoding.UTF8.GetBytes(bigLog.ToString()));
        await using var dest = new MemoryStream();
        await redactor.CopyRedactedLogTailAsync(source, dest, maxTailBytes: 420, ct);
        string tailOutput = Encoding.UTF8.GetString(dest.ToArray());

        Assert.Contains("[...truncated first ", tailOutput, StringComparison.Ordinal);
        Assert.DoesNotContain("SecretTailUser", tailOutput, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("item-39.txt", tailOutput, StringComparison.Ordinal);
    }

    [Fact]
    public async Task GuestDiagnosticsPinsStartupEntriesReportsSubsystemsAndReceivesRailExecPipeErrors()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string railPipeName = $"SandvisorRailDiagPipe_{Guid.NewGuid():N}";
        using var ringBuffer = new GuestDiagnosticRingBuffer(capacity: 30, debugEnabled: true, pinnedStartupCapacity: 6);
        using ILoggerFactory loggerFactory = LoggerFactory.Create(builder =>
        {
            builder.SetMinimumLevel(LogLevel.Debug);
            builder.AddProvider(ringBuffer);
        });

        ILogger<GuestControlServer> serverLogger = loggerFactory.CreateLogger<GuestControlServer>();
        await using GuestControlServer server = GuestControlServer.CreateForTcpLoopback(
            listenPort: 0,
            logger: serverLogger,
            railTrackerPipeName: railPipeName,
            diagnosticRingBuffer: ringBuffer);
        server.Start();

        int port = server.LocalListenPort!.Value;

        // Seed early boot entries then flood rolling tail beyond capacity to confirm pinned boot entries survive.
        ringBuffer.Append(LogLevel.Information, "Boot", "pinned-boot-milestone-001");
        for (int i = 0; i < 60; i++)
        {
            ringBuffer.Append(LogLevel.Debug, "Flood", $"rolling-noise-entry-{i:D3}");
        }

        // Launch --rail-exec against a guaranteed-missing executable with DiagnosticLogPath=null (zero guest files).
        string missingExe = Path.Combine(_tempRoot, "does-not-exist-launcher.exe");
        int exitCode = await RailProcessLauncher.RunAsync(
            new RailExecOptions(
                ExecutablePath: missingExe,
                FilePath: null,
                WorkingDirectory: _tempRoot,
                Arguments: null,
                PipeName: railPipeName,
                DiagnosticLogPath: null),
            ct);
        Assert.Equal(1, exitCode);

        GuestControlResponse diag = await SendGuestTcpRequestAsync(
            port,
            new GuestControlRequest(Guid.NewGuid().ToString("N"), GuestControlCommands.GetDiagnostics),
            ct);

        Assert.True(diag.Success, diag.ErrorMessage);
        Assert.NotNull(diag.DiagnosticsLog);
        Assert.Contains("Guest Subsystem Snapshot", diag.DiagnosticsLog, StringComparison.Ordinal);
        Assert.Contains("ETW:", diag.DiagnosticsLog, StringComparison.Ordinal);
        Assert.Contains("GPU-PV:", diag.DiagnosticsLog, StringComparison.Ordinal);
        Assert.Contains("Plan9:", diag.DiagnosticsLog, StringComparison.Ordinal);
        Assert.Contains("pinned-boot-milestone-001", diag.DiagnosticsLog, StringComparison.Ordinal);
        Assert.Contains("rolling-noise-entry-059", diag.DiagnosticsLog, StringComparison.Ordinal);
        Assert.Contains("[RailExec]", diag.DiagnosticsLog, StringComparison.Ordinal);
        Assert.Contains("LaunchTarget failed", diag.DiagnosticsLog, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CliExportDiagnosticsFallsBackToRedactedOfflineBundleWhenServiceUnreachable()
    {
        string requestedZip = Path.Combine(_tempRoot, "cli-diag-export.zip");
        string expectedOfflineZip = Path.Combine(_tempRoot, "cli-diag-export-Offline.zip");

        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        int exitCode = await Sandvisor.Cli.Program.RunAsync(
            ["export-diagnostics", requestedZip],
            pipeName: $"SandvisorNonExistentPipe_{Guid.NewGuid():N}",
            outputWriter: stdout,
            errorWriter: stderr);

        Assert.Equal(0, exitCode);
        Assert.True(File.Exists(expectedOfflineZip), $"Expected offline bundle at '{expectedOfflineZip}'. stdout={stdout} stderr={stderr}");

        using var archive = ZipFile.OpenRead(expectedOfflineZip);
        string bundleMode = ReadZipEntryText(archive, HostDiagnosticsSnapshot.BundleModeEntryName);
        string offlineEnv = ReadZipEntryText(archive, "environment-offline.txt");
        string redaction = ReadZipEntryText(archive, DiagnosticRedactor.RedactionNoticeFileName);
        string eventLogs = ReadZipEntryText(archive, "event-logs.txt");
        string displays = ReadZipEntryText(archive, HostDiagnosticsSnapshot.ClientDisplaysEntryName);

        Assert.Contains("OfflineClientFallback", bundleMode, StringComparison.Ordinal);
        Assert.Contains("ServiceUnreachable", bundleMode, StringComparison.Ordinal);
        Assert.Contains("Host Services", offlineEnv, StringComparison.Ordinal);
        Assert.Contains("SandvisorService:", offlineEnv, StringComparison.Ordinal);
        Assert.Contains("automatically redacted", redaction, StringComparison.Ordinal);
        Assert.Contains("Windows Event Log Summary", eventLogs, StringComparison.Ordinal);
        Assert.Contains("VirtualDesktop=", displays, StringComparison.Ordinal);
    }

    [Fact]
    public void LogPrefixQuotaSelectorPreventsNoisyLogsFromEvictingCoreLogs()
    {
        DateTime baseTime = new(2026, 12, 18, 12, 0, 0, DateTimeKind.Utc);
        var candidates = new List<DiagnosticLogFileCandidate>
        {
            new(@"C:\logs\tray.log", baseTime.AddMinutes(-30)),
            new(@"C:\logs\ui.log", baseTime.AddMinutes(-25)),
            new(@"C:\logs\shellext.log", baseTime.AddMinutes(-20)),
        };

        for (int i = 0; i < 25; i++)
        {
            candidates.Add(new DiagnosticLogFileCandidate($@"C:\logs\msrdpex-{i:D2}.log", baseTime.AddMinutes(i)));
        }

        List<DiagnosticLogFileCandidate> selected = HostDiagnosticsSnapshot.SelectLogsWithPrefixQuotas(
            candidates,
            HostDiagnosticsSnapshot.DefaultClientLogQuotas,
            maxTotalFiles: 10);

        Assert.Equal(10, selected.Count);
        Assert.Contains(selected, c => c.FullPath.EndsWith("tray.log", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(selected, c => c.FullPath.EndsWith("ui.log", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(selected, c => c.FullPath.EndsWith("shellext.log", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void WindowsEventLogXmlSummaryPreservesAdjacentEventIdLevelAndAllDataSiblings()
    {
        // Mimics real .NET Runtime EventId 1026 and SCM multi-Data XML where elements are direct siblings.
        const string EventXml = """
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
              <System>
                <Provider Name=".NET Runtime" />
                <EventID>1026</EventID><Level>2</Level>
                <TimeCreated SystemTime="2026-12-18T17:00:00.000Z" />
                <Computer>TEST-HOST-01</Computer>
              </System>
              <EventData>
                <Data Name="param1">SandvisorService</Data><Data Name="param2">Unexpected crash detail</Data><Data Name="param3">HResult=0x80070005</Data><Data Name="param4">vmcompute</Data>
              </EventData>
            </Event>
            """;

        string summary = WindowsEventLogCollector.FormatEventXmlSummary(EventXml);
        Assert.Contains("[ERR]", summary, StringComparison.Ordinal);
        Assert.Contains("[.NET Runtime]", summary, StringComparison.Ordinal);
        Assert.Contains("EventId=1026", summary, StringComparison.Ordinal);
        Assert.Contains("param1=SandvisorService", summary, StringComparison.Ordinal);
        Assert.Contains("param2=Unexpected crash detail", summary, StringComparison.Ordinal);
        Assert.Contains("param3=HResult=0x80070005", summary, StringComparison.Ordinal);
        Assert.Contains("param4=vmcompute", summary, StringComparison.Ordinal);
    }

    [Fact]
    public async Task PruneExactGuestSandboxLogsDoesNotDeletePrefixOverlappingSandboxes()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string logsDir = Path.Combine(_tempRoot, "guest-prune");
        Directory.CreateDirectory(logsDir);

        string[] devFiles =
        [
            Path.Combine(logsDir, "guest-dev-20261218-100001-001.log"),
            Path.Combine(logsDir, "guest-dev-20261218-100002-001.log"),
            Path.Combine(logsDir, "guest-dev-20261218-100003-001.log"),
        ];
        string dev2File = Path.Combine(logsDir, "guest-dev-2-20261218-090000-001.log");
        string dev2NoDashFile = Path.Combine(logsDir, "guest-dev2-20261218-090000-001.log");

        for (int i = 0; i < devFiles.Length; i++)
        {
            await File.WriteAllTextAsync(devFiles[i], "dev", ct);
            File.SetLastWriteTimeUtc(devFiles[i], new DateTime(2026, 12, 18, 10, 0, i + 1, DateTimeKind.Utc));
        }

        await File.WriteAllTextAsync(dev2File, "dev-2", ct);
        File.SetLastWriteTimeUtc(dev2File, new DateTime(2026, 12, 18, 9, 0, 0, DateTimeKind.Utc));
        await File.WriteAllTextAsync(dev2NoDashFile, "dev2", ct);
        File.SetLastWriteTimeUtc(dev2NoDashFile, new DateTime(2026, 12, 18, 9, 0, 0, DateTimeKind.Utc));

        SandboxRuntimeCoordinator.PruneExactGuestSandboxLogs(logsDir, "dev", maxFilesToKeep: 2);

        Assert.False(File.Exists(devFiles[0]));
        Assert.True(File.Exists(devFiles[1]));
        Assert.True(File.Exists(devFiles[2]));
        Assert.True(File.Exists(dev2File));
        Assert.True(File.Exists(dev2NoDashFile));
    }

    [Fact]
    [Trait("Category", "Ui")]
    public async Task Win32TrayStatusFlyoutRendersSchemeAStatesAndManagesNativeLifecycle()
    {
        Assert.True(Win32GdiPlusVectorRenderer.VerifyAllIconsCompile());

        string previousLanguage = SandvisorLocalizer.ConfiguredLanguage;
        try
        {
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);

            var activeSnapshot = new TrayFlyoutSnapshot(
                IsServiceConnected: true,
                QuickLaunchStatus: TrayQuickLaunchStatus.Ready,
                CanQuickLaunchNew: true,
                IsLaunchingNewSandbox: false,
                ReadyUpdateVersion: null,
                RunningSandboxes:
                [
                    new TrayFlyoutSandboxItem(
                        SandboxId: "sb-office",
                        Name: "日常办公环境",
                        LifecycleMode: LifecycleMode.Persistent,
                        State: SandboxInstanceState.Running,
                        NetworkMode: NetworkIsolationMode.InternetOnly,
                        ActiveWindowCount: 3,
                        CanSaveState: true,
                        HasGpuPv: false,
                        HasPlan9Device: false,
                        HasPendingHardwareRestart: false,
                        AgentHealth: GuestAgentHealth.Healthy),
                    new TrayFlyoutSandboxItem(
                        SandboxId: "sb-sample",
                        Name: "恶意样本分析",
                        LifecycleMode: LifecycleMode.Ephemeral,
                        State: SandboxInstanceState.Running,
                        NetworkMode: NetworkIsolationMode.AirGapped,
                        ActiveWindowCount: 2,
                        CanSaveState: false,
                        HasGpuPv: false,
                        HasPlan9Device: false,
                        HasPendingHardwareRestart: false,
                        AgentHealth: GuestAgentHealth.Healthy),
                    new TrayFlyoutSandboxItem(
                        SandboxId: "sb-finance",
                        Name: "财务客户端",
                        LifecycleMode: LifecycleMode.Persistent,
                        State: SandboxInstanceState.Running,
                        NetworkMode: NetworkIsolationMode.VpnTunnel,
                        ActiveWindowCount: 1,
                        CanSaveState: false,
                        HasGpuPv: true,
                        HasPlan9Device: false,
                        HasPendingHardwareRestart: false,
                        AgentHealth: GuestAgentHealth.Unresponsive),
                ]);

            var updateBusySnapshot = new TrayFlyoutSnapshot(
                IsServiceConnected: true,
                QuickLaunchStatus: TrayQuickLaunchStatus.Ready,
                CanQuickLaunchNew: true,
                IsLaunchingNewSandbox: false,
                ReadyUpdateVersion: "1.4.0",
                RunningSandboxes:
                [
                    activeSnapshot.RunningSandboxes[0] with { LocalBusyKind = TraySandboxBusyKind.SavingState },
                    activeSnapshot.RunningSandboxes[1],
                ]);

            var idleSnapshot = new TrayFlyoutSnapshot(
                IsServiceConnected: true,
                QuickLaunchStatus: TrayQuickLaunchStatus.Ready,
                CanQuickLaunchNew: true,
                IsLaunchingNewSandbox: false,
                ReadyUpdateVersion: null,
                RunningSandboxes: []);

            var offlineSnapshot = new TrayFlyoutSnapshot(
                IsServiceConnected: false,
                QuickLaunchStatus: TrayQuickLaunchStatus.Offline,
                CanQuickLaunchNew: false,
                IsLaunchingNewSandbox: false,
                ReadyUpdateVersion: null,
                RunningSandboxes: []);

            // 1. Default active state (no hover): distilled 304px flyout, calm right-aligned metadata strip, zero inline action zones.
            byte[] lightDefault = Win32TrayStatusFlyout.RenderSnapshotToBgra(
                activeSnapshot,
                isDarkMode: false,
                dpi: 96,
                simulatedHoverRowIndex: -1,
                simulatedHoverActionOffset: -1,
                out int defaultW,
                out int defaultH,
                out IReadOnlyList<Win32TrayStatusFlyout.HitZoneSnapshot> defaultZones);
            Assert.Equal(304, defaultW);
            Assert.InRange(defaultH, 150, 200);
            Assert.Equal(defaultW * defaultH * 4, lightDefault.Length);
            Assert.DoesNotContain(defaultZones, static z => z.Kind == "SandboxAction");
            Assert.Equal(2, defaultZones.Count(static z => z.Kind == "MetaBadge" && z.SandboxId == "sb-office"));
            Assert.Equal(3, defaultZones.Count(static z => z.Kind == "MetaBadge" && z.SandboxId == "sb-sample"));
            Assert.Equal(3, defaultZones.Count(static z => z.Kind == "MetaBadge" && z.SandboxId == "sb-finance"));

            // Verify Light vs Dark theme canvas polarity (center background pixel).
            byte[] darkDefault = Win32TrayStatusFlyout.RenderSnapshotToBgra(
                activeSnapshot,
                isDarkMode: true,
                dpi: 96,
                simulatedHoverRowIndex: -1,
                simulatedHoverActionOffset: -1,
                out int darkW,
                out int darkH,
                out _);
            Assert.Equal(defaultW, darkW);
            Assert.Equal(defaultH, darkH);
            int sampleOffset = ((defaultW * 4) + 150) * 4;
            Assert.True(lightDefault[sampleOffset + 2] > 240, "Light theme background should be white.");
            Assert.True(darkDefault[sampleOffset + 2] < 60, "Dark theme background should be graphite.");

            // 2. Hovered persistent row: exposes 4 enabled actions [OpenNewWindow, Hibernate, Restart, Stop].
            byte[] lightHoverPersistent = Win32TrayStatusFlyout.RenderSnapshotToBgra(
                activeSnapshot,
                isDarkMode: false,
                dpi: 96,
                simulatedHoverRowIndex: 0,
                simulatedHoverActionOffset: 1,
                out int hpW,
                out int hpH,
                out IReadOnlyList<Win32TrayStatusFlyout.HitZoneSnapshot> persistentHoverZones);
            List<Win32TrayStatusFlyout.HitZoneSnapshot> persistentActions = persistentHoverZones
                .Where(static z => z.Kind == "SandboxAction" && z.SandboxId == "sb-office")
                .ToList();
            Assert.Equal(4, persistentActions.Count);
            Assert.Equal(
                [TraySandboxActionKind.OpenNewWindow, TraySandboxActionKind.Hibernate, TraySandboxActionKind.Restart, TraySandboxActionKind.Stop],
                persistentActions.Select(static z => z.ActionKind).ToArray());
            Assert.All(persistentActions, static a =>
            {
                Assert.True(a.Enabled);
                Assert.False(string.IsNullOrWhiteSpace(a.Tooltip));
            });

            // 3. Hovered ephemeral row: exposes strictly 2 actions [OpenNewWindow, Stop] (no Pause/Restart).
            byte[] lightHoverEphemeral = Win32TrayStatusFlyout.RenderSnapshotToBgra(
                activeSnapshot,
                isDarkMode: false,
                dpi: 96,
                simulatedHoverRowIndex: 1,
                simulatedHoverActionOffset: 1,
                out int heW,
                out int heH,
                out IReadOnlyList<Win32TrayStatusFlyout.HitZoneSnapshot> ephemeralHoverZones);
            List<Win32TrayStatusFlyout.HitZoneSnapshot> ephemeralActions = ephemeralHoverZones
                .Where(static z => z.Kind == "SandboxAction" && z.SandboxId == "sb-sample")
                .ToList();
            Assert.Equal(2, ephemeralActions.Count);
            Assert.Equal(
                [TraySandboxActionKind.OpenNewWindow, TraySandboxActionKind.Stop],
                ephemeralActions.Select(static z => z.ActionKind).ToArray());

            // 4. Hovered unresponsive persistent row: OpenNewWindow & Hibernate disabled with reason tooltip; Restart & Force Stop enabled.
            byte[] darkHoverUnresponsive = Win32TrayStatusFlyout.RenderSnapshotToBgra(
                activeSnapshot,
                isDarkMode: true,
                dpi: 96,
                simulatedHoverRowIndex: 2,
                simulatedHoverActionOffset: 3,
                out int huW,
                out int huH,
                out IReadOnlyList<Win32TrayStatusFlyout.HitZoneSnapshot> unresponsiveZones);
            Dictionary<TraySandboxActionKind, Win32TrayStatusFlyout.HitZoneSnapshot> unrespByAction = unresponsiveZones
                .Where(static z => z.Kind == "SandboxAction" && z.SandboxId == "sb-finance")
                .ToDictionary(static z => z.ActionKind);
            Assert.False(unrespByAction[TraySandboxActionKind.OpenNewWindow].Enabled);
            Assert.False(unrespByAction[TraySandboxActionKind.Hibernate].Enabled);
            Assert.True(unrespByAction[TraySandboxActionKind.Restart].Enabled);
            Assert.True(unrespByAction[TraySandboxActionKind.Stop].Enabled);
            Assert.False(string.IsNullOrWhiteSpace(unrespByAction[TraySandboxActionKind.Hibernate].Tooltip));

            // 5. Update + Busy, Idle, Launching, Offline, and 150% DPI scaling checks.
            byte[] lightUpdateBusy = Win32TrayStatusFlyout.RenderSnapshotToBgra(
                updateBusySnapshot,
                isDarkMode: false,
                dpi: 96,
                simulatedHoverRowIndex: -1,
                simulatedHoverActionOffset: -1,
                out int ubW,
                out int ubH,
                out IReadOnlyList<Win32TrayStatusFlyout.HitZoneSnapshot> updateZones);
            Assert.Contains(updateZones, static z => z.Kind == "UpdateBanner");

            byte[] darkUpdateBusy = Win32TrayStatusFlyout.RenderSnapshotToBgra(
                updateBusySnapshot,
                isDarkMode: true,
                dpi: 96,
                simulatedHoverRowIndex: -1,
                simulatedHoverActionOffset: -1,
                out int dubW,
                out int dubH,
                out _);

            byte[] lightIdle = Win32TrayStatusFlyout.RenderSnapshotToBgra(
                idleSnapshot,
                isDarkMode: false,
                dpi: 96,
                simulatedHoverRowIndex: -1,
                simulatedHoverActionOffset: -1,
                out int idleW,
                out int idleH,
                out IReadOnlyList<Win32TrayStatusFlyout.HitZoneSnapshot> idleZones);
            Assert.InRange(idleH, 70, 96);
            Assert.Contains(idleZones, static z => z.Kind == "MetaBadge" && !string.IsNullOrWhiteSpace(z.Tooltip));
            Assert.Contains(idleZones, static z => z.Kind == "FooterQuickLaunch" && z.Enabled);

            byte[] darkIdle = Win32TrayStatusFlyout.RenderSnapshotToBgra(
                idleSnapshot,
                isDarkMode: true,
                dpi: 96,
                simulatedHoverRowIndex: -1,
                simulatedHoverActionOffset: -1,
                out int dIdleW,
                out int dIdleH,
                out _);

            // Launching or no compatible template disables the footer '+' button with clear status tooltip.
            byte[] lightIdleLaunching = Win32TrayStatusFlyout.RenderSnapshotToBgra(
                idleSnapshot with { IsLaunchingNewSandbox = true },
                isDarkMode: false,
                dpi: 96,
                simulatedHoverRowIndex: -1,
                simulatedHoverActionOffset: -1,
                out int ilW,
                out int ilH,
                out IReadOnlyList<Win32TrayStatusFlyout.HitZoneSnapshot> launchingZones);
            Assert.Contains(launchingZones, static z => z.Kind == "FooterQuickLaunch" && !z.Enabled && !string.IsNullOrWhiteSpace(z.Tooltip));

            _ = Win32TrayStatusFlyout.RenderSnapshotToBgra(
                idleSnapshot with { CanQuickLaunchNew = false },
                isDarkMode: false,
                dpi: 96,
                simulatedHoverRowIndex: -1,
                simulatedHoverActionOffset: -1,
                out _,
                out _,
                out IReadOnlyList<Win32TrayStatusFlyout.HitZoneSnapshot> noTemplateZones);
            Assert.Contains(noTemplateZones, static z => z.Kind == "FooterQuickLaunch" && !z.Enabled && !string.IsNullOrWhiteSpace(z.Tooltip));

            _ = Win32TrayStatusFlyout.RenderSnapshotToBgra(
                idleSnapshot with { CanQuickLaunchNew = false, IsOnlyTemplateUpdating = true },
                isDarkMode: false,
                dpi: 96,
                simulatedHoverRowIndex: -1,
                simulatedHoverActionOffset: -1,
                out _,
                out _,
                out IReadOnlyList<Win32TrayStatusFlyout.HitZoneSnapshot> updatingTemplateZones);
            string expectedUpdatingTip = global::Sandvisor.App.Localization.AppStrings.Get("Sandboxes.NewSandboxTemplateUpdatingTooltip");
            Assert.Contains(
                updatingTemplateZones,
                z => z.Kind == "FooterQuickLaunch"
                    && !z.Enabled
                    && string.Equals(z.Tooltip, expectedUpdatingTip, StringComparison.Ordinal));

            _ = Win32TrayStatusFlyout.RenderSnapshotToBgra(
                idleSnapshot with { CanQuickLaunchNew = false, IsOnlyTemplateNotFinalized = true },
                isDarkMode: false,
                dpi: 96,
                simulatedHoverRowIndex: -1,
                simulatedHoverActionOffset: -1,
                out _,
                out _,
                out IReadOnlyList<Win32TrayStatusFlyout.HitZoneSnapshot> notFinalizedZones);
            string expectedNotFinalizedTip = global::Sandvisor.App.Localization.AppStrings.Get("Home.TemplateNotLockedOverlayTitle");
            Assert.Contains(
                notFinalizedZones,
                z => z.Kind == "FooterQuickLaunch"
                    && !z.Enabled
                    && string.Equals(z.Tooltip, expectedNotFinalizedTip, StringComparison.Ordinal));

            _ = Win32TrayStatusFlyout.RenderSnapshotToBgra(
                idleSnapshot with
                {
                    QuickLaunchStatus = TrayQuickLaunchStatus.StandingBy,
                    CanQuickLaunchNew = false,
                    IsHostEnvironmentReady = false,
                },
                isDarkMode: false,
                dpi: 96,
                simulatedHoverRowIndex: -1,
                simulatedHoverActionOffset: -1,
                out _,
                out _,
                out IReadOnlyList<Win32TrayStatusFlyout.HitZoneSnapshot> degradedHostZones);
            string expectedEnvBlockedTip = global::Sandvisor.App.Localization.AppStrings.Get("Home.EnvBlockedTooltip");
            Assert.Contains(
                degradedHostZones,
                z => z.Kind == "FooterQuickLaunch"
                    && !z.Enabled
                    && string.Equals(z.Tooltip, expectedEnvBlockedTip, StringComparison.Ordinal));
            Assert.Contains(
                degradedHostZones,
                z => z.Kind == "MetaBadge"
                    && string.Equals(z.Tooltip, expectedEnvBlockedTip, StringComparison.Ordinal));

            byte[] darkOffline = Win32TrayStatusFlyout.RenderSnapshotToBgra(
                offlineSnapshot,
                isDarkMode: true,
                dpi: 96,
                simulatedHoverRowIndex: -1,
                simulatedHoverActionOffset: -1,
                out int offW,
                out int offH,
                out IReadOnlyList<Win32TrayStatusFlyout.HitZoneSnapshot> offlineZones);
            Assert.InRange(offH, 70, 96);
            Assert.Contains(offlineZones, static z => z.Kind == "FooterQuickLaunch" && !z.Enabled);

            byte[] dpi150Hover = Win32TrayStatusFlyout.RenderSnapshotToBgra(
                activeSnapshot,
                isDarkMode: false,
                dpi: 144,
                simulatedHoverRowIndex: 0,
                simulatedHoverActionOffset: 0,
                out int hiW,
                out int hiH,
                out _);
            Assert.Equal(456, hiW);
            Assert.True(hiH > defaultH);

            // Optional visual review PNG export when SANDVISOR_CAPTURE_SCREENSHOTS is configured.
            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                Directory.CreateDirectory(captureDir);
                WriteBgraPng(Path.Combine(captureDir, "tray-flyout-active-light.png"), lightDefault, defaultW, defaultH);
                WriteBgraPng(Path.Combine(captureDir, "tray-flyout-active-dark.png"), darkDefault, darkW, darkH);
                WriteBgraPng(Path.Combine(captureDir, "tray-flyout-hover-persistent-light.png"), lightHoverPersistent, hpW, hpH);
                WriteBgraPng(Path.Combine(captureDir, "tray-flyout-hover-ephemeral-light.png"), lightHoverEphemeral, heW, heH);
                WriteBgraPng(Path.Combine(captureDir, "tray-flyout-hover-unresponsive-dark.png"), darkHoverUnresponsive, huW, huH);
                WriteBgraPng(Path.Combine(captureDir, "tray-flyout-update-busy-light.png"), lightUpdateBusy, ubW, ubH);
                WriteBgraPng(Path.Combine(captureDir, "tray-flyout-update-busy-dark.png"), darkUpdateBusy, dubW, dubH);
                WriteBgraPng(Path.Combine(captureDir, "tray-flyout-idle-light.png"), lightIdle, idleW, idleH);
                WriteBgraPng(Path.Combine(captureDir, "tray-flyout-idle-dark.png"), darkIdle, dIdleW, dIdleH);
                WriteBgraPng(Path.Combine(captureDir, "tray-flyout-idle-launching-light.png"), lightIdleLaunching, ilW, ilH);
                WriteBgraPng(Path.Combine(captureDir, "tray-flyout-offline-dark.png"), darkOffline, offW, offH);
                WriteBgraPng(Path.Combine(captureDir, "tray-flyout-dpi150-hover-light.png"), dpi150Hover, hiW, hiH);
            }

            // 6. Verify real Win32 hover -> promote-to-pinned -> hide -> dispose lifecycle on STA thread.
            Exception? staException = null;
            bool openedHover = false;
            bool promotedPinned = false;
            bool hiddenCleanly = false;
            int visibilityEvents = 0;

            var staThread = new Thread(() =>
            {
                try
                {
                    using var flyout = new Win32TrayStatusFlyout();
                    flyout.VisibilityChanged += _ => visibilityEvents++;
                    flyout.SetThemePreference("dark");
                    flyout.UpdateSnapshot(activeSnapshot);

                    flyout.ShowHover(1700, 1040, 1724, 1064);
                    openedHover = flyout.IsHoverOpen && !flyout.IsPinned;

                    flyout.PromoteToPinned();
                    promotedPinned = flyout.IsPinned && !flyout.IsHoverOpen;

                    flyout.UpdateSnapshot(updateBusySnapshot);
                    flyout.HideFlyout();
                    hiddenCleanly = !flyout.IsVisible;
                }
                catch (Exception ex)
                {
                    staException = ex;
                }
            })
            {
                IsBackground = true,
                Name = "Sandvisor.Win32TrayStatusFlyout.TestSta",
            };
            staThread.SetApartmentState(ApartmentState.STA);
            staThread.Start();

            bool joined = await Task.Run(() => staThread.Join(TimeSpan.FromSeconds(10)), TestContext.Current.CancellationToken);
            Assert.True(joined, "STA thread hosting Win32TrayStatusFlyout did not complete within timeout.");
            Assert.Null(staException);
            Assert.True(openedHover);
            Assert.True(promotedPinned);
            Assert.True(hiddenCleanly);
            Assert.Equal(2, visibilityEvents);
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(previousLanguage);
        }
    }

    [Fact]
    public void Win32TrayIconHoverDwellEnforcesOneSecondStationaryDelayAndRespectsSystemPolicy()
    {
        // Real Win32 SystemParametersInfoW query enforces the >= 1s floor and sane jitter bounds.
        Win32TrayIcon.HoverDwellPolicy livePolicy = Win32TrayIcon.QuerySystemHoverDwellPolicy();
        Assert.InRange(
            livePolicy.ThresholdMs,
            Win32TrayIcon.MinimumHoverDwellThresholdMs,
            Win32TrayIcon.MaximumHoverDwellThresholdMs);
        Assert.InRange(livePolicy.MaxDeltaX, 1, 12);
        Assert.InRange(livePolicy.MaxDeltaY, 1, 12);

        // Windows default 400ms / 4x4px is raised to the 1000ms floor with +/-2px stationary tolerance.
        Win32TrayIcon.HoverDwellPolicy defaultPolicy = Win32TrayIcon.HoverDwellPolicy.FromSystemParameters(400u, 4u, 4u);
        Assert.Equal(1000L, defaultPolicy.ThresholdMs);
        Assert.Equal(2, defaultPolicy.MaxDeltaX);
        Assert.Equal(2, defaultPolicy.MaxDeltaY);

        // User-configured slower Windows hover times are preserved, while corrupt extreme values are clamped.
        Win32TrayIcon.HoverDwellPolicy slowerPolicy = Win32TrayIcon.HoverDwellPolicy.FromSystemParameters(1600u, 8u, 6u);
        Assert.Equal(1600L, slowerPolicy.ThresholdMs);
        Assert.Equal(4, slowerPolicy.MaxDeltaX);
        Assert.Equal(3, slowerPolicy.MaxDeltaY);

        Win32TrayIcon.HoverDwellPolicy clampedZero = Win32TrayIcon.HoverDwellPolicy.FromSystemParameters(0u, 0u, 0u);
        Assert.Equal(1000L, clampedZero.ThresholdMs);
        Assert.Equal(2, clampedZero.MaxDeltaX);
        Assert.Equal(2, clampedZero.MaxDeltaY);

        Win32TrayIcon.HoverDwellPolicy clampedHuge = Win32TrayIcon.HoverDwellPolicy.FromSystemParameters(uint.MaxValue, 500u, 500u);
        Assert.Equal(Win32TrayIcon.MaximumHoverDwellThresholdMs, clampedHuge.ThresholdMs);
        Assert.Equal(12, clampedHuge.MaxDeltaX);
        Assert.Equal(12, clampedHuge.MaxDeltaY);

        // Stationary hover with minor micro-jitter (+/-2px) must not trigger before 1000ms and fires at 1000ms.
        var tracker = new Win32TrayIcon.HoverDwellTracker();
        tracker.Arm(1700, 1050, nowTickMs: 10_000, defaultPolicy);
        Assert.True(tracker.IsArmed);

        tracker.TrackPointer(1701, 1051, nowTickMs: 10_200);
        Assert.False(tracker.EvaluateTick(1702, 1048, nowTickMs: 10_350));
        tracker.TrackPointer(1698, 1052, nowTickMs: 10_500);
        Assert.False(tracker.EvaluateTick(1700, 1050, nowTickMs: 10_999));
        Assert.True(tracker.EvaluateTick(1701, 1049, nowTickMs: 11_000));

        // Slow pointer creep beyond the fixed stationary box resets the 1000ms timer cleanly.
        tracker.Reset();
        Assert.False(tracker.IsArmed);
        Assert.False(tracker.EvaluateTick(1700, 1050, nowTickMs: 25_000));

        tracker.Arm(1700, 1050, nowTickMs: 20_000, defaultPolicy);
        tracker.TrackPointer(1701, 1050, nowTickMs: 20_300);
        tracker.TrackPointer(1702, 1050, nowTickMs: 20_600);
        Assert.False(tracker.EvaluateTick(1703, 1050, nowTickMs: 20_800)); // >2px from anchor (1700) resets dwell start to 20_800
        Assert.False(tracker.EvaluateTick(1703, 1050, nowTickMs: 21_200));
        Assert.False(tracker.EvaluateTick(1704, 1050, nowTickMs: 21_799));
        Assert.True(tracker.EvaluateTick(1704, 1050, nowTickMs: 21_800));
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

    private static async Task<ClientSettingsSnapshot> CaptureConfiguredClientSettingsAsync(
        RunningSandboxInfo sandbox,
        DeviceRedirectionSettings redirection,
        VirtualDesktopSize desktopSize,
        uint scalePercent)
    {
        Exception? staException = null;
        ClientSettingsSnapshot? snapshot = null;

        var staThread = new Thread(() =>
        {
            try
            {
                using var host = new NativeHiddenRailHost(sandboxId: sandbox.SandboxId);
                host.Start();

                IMsRdpClient10? client = host.Client;
                Assert.NotNull(client);

                RailSessionManager.ConfigureClientSettings(
                    client,
                    sandbox,
                    redirection,
                    password: "test-password",
                    desktopSize,
                    scalePercent);

                IMsRdpClientAdvancedSettings8 adv = client.AdvancedSettings9;
                Assert.True(MSTSCLibExtensions.TryGetInterface(client, out IMsRdpClientNonScriptable5? nonScriptable5));
                Assert.NotNull(nonScriptable5);
                Assert.True(MSTSCLibExtensions.TryGetInterface(client, out IMsRdpExtendedSettings? extended));
                Assert.NotNull(extended);

                object? locationProp = extended.GetProperty(new BinaryString("EnableLocationRedirection"));
                object? ignoreServerMouseProp = extended.GetProperty(new BinaryString("IgnoreServerGeneratedMouseMoves"));
                object? scaleProp = extended.GetProperty(new BinaryString("DesktopScaleFactor"));
                object? deviceScaleProp = extended.GetProperty(new BinaryString("DeviceScaleFactor"));

                snapshot = new ClientSettingsSnapshot(
                    Server: client.Server.ToString(),
                    UserName: client.UserName.ToString(),
                    DesktopWidth: client.DesktopWidth,
                    DesktopHeight: client.DesktopHeight,
                    RdpPort: adv.RDPPort,
                    DisableRdpdr: adv.DisableRdpdr & 0xFFFF,
                    SmartSizing: adv.SmartSizing,
                    RedirectClipboard: adv.RedirectClipboard,
                    AudioRedirectionMode: adv.AudioRedirectionMode,
                    AudioCaptureRedirectionMode: adv.AudioCaptureRedirectionMode,
                    RedirectPrinters: adv.RedirectPrinters,
                    RedirectPorts: adv.RedirectPorts,
                    RedirectDrives: adv.RedirectDrives,
                    RedirectSmartCards: adv.RedirectSmartCards,
                    RedirectDevices: adv.RedirectDevices,
                    RedirectPosDevices: adv.RedirectPOSDevices,
                    RedirectDynamicDevices: nonScriptable5.RedirectDynamicDevices,
                    RedirectDynamicDrives: nonScriptable5.RedirectDynamicDrives,
                    EnableLocationRedirection: Convert.ToBoolean(locationProp, CultureInfo.InvariantCulture),
                    IgnoreServerGeneratedMouseMoves: Convert.ToBoolean(ignoreServerMouseProp, CultureInfo.InvariantCulture),
                    DesktopScaleFactor: Convert.ToUInt32(scaleProp, CultureInfo.InvariantCulture),
                    DeviceScaleFactor: Convert.ToUInt32(deviceScaleProp, CultureInfo.InvariantCulture),
                    ContainerHandledFullScreen: adv.ContainerHandledFullScreen & 0xFFFF,
                    KeyboardHookMode: client.SecuredSettings3.KeyboardHookMode,
                    UseMultimon: nonScriptable5.UseMultimon,
                    RemoteProgramMode: client.RemoteProgram3.RemoteProgramMode);
            }
            catch (Exception ex)
            {
                staException = ex;
            }
        })
        {
            IsBackground = true,
            Name = $"Sandvisor.RailConfigTest.{sandbox.SandboxId}",
        };
        staThread.SetApartmentState(ApartmentState.STA);
        staThread.Start();

        bool exited = await Task.Run(() => staThread.Join(TimeSpan.FromSeconds(15)), TestContext.Current.CancellationToken);
        Assert.True(exited, $"STA thread for '{sandbox.SandboxId}' did not complete within timeout.");
        Assert.Null(staException);
        Assert.NotNull(snapshot);
        return snapshot;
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

    private static void WriteBgraPng(string outputPath, byte[] bgra, int width, int height)
    {
        using var ms = new MemoryStream();
        ms.Write([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);

        byte[] ihdr = new byte[13];
        WriteBigEndianInt32(ihdr, 0, width);
        WriteBigEndianInt32(ihdr, 4, height);
        ihdr[8] = 8; // Bit depth
        ihdr[9] = 6; // RGBA
        WritePngChunk(ms, "IHDR", ihdr);

        byte[] raw = new byte[height * ((width * 4) + 1)];
        for (int y = 0; y < height; y++)
        {
            int dstRow = y * ((width * 4) + 1);
            raw[dstRow] = 0; // Filter None
            int srcRow = y * width * 4;
            for (int x = 0; x < width; x++)
            {
                int s = srcRow + (x * 4);
                int d = dstRow + 1 + (x * 4);
                raw[d] = bgra[s + 2];     // R
                raw[d + 1] = bgra[s + 1]; // G
                raw[d + 2] = bgra[s];     // B
                raw[d + 3] = bgra[s + 3]; // A
            }
        }

        byte[] compressed;
        using (var compStream = new MemoryStream())
        {
            using (var zlib = new ZLibStream(compStream, CompressionLevel.Optimal, leaveOpen: true))
            {
                zlib.Write(raw, 0, raw.Length);
            }

            compressed = compStream.ToArray();
        }

        WritePngChunk(ms, "IDAT", compressed);
        WritePngChunk(ms, "IEND", []);
        File.WriteAllBytes(outputPath, ms.ToArray());
    }

    private static void WritePngChunk(Stream output, string type, byte[] data)
    {
        byte[] lenBuf = new byte[4];
        WriteBigEndianInt32(lenBuf, 0, data.Length);
        output.Write(lenBuf, 0, 4);

        byte[] typeBytes = Encoding.ASCII.GetBytes(type);
        output.Write(typeBytes, 0, 4);
        if (data.Length > 0)
        {
            output.Write(data, 0, data.Length);
        }

        uint crc = ComputeCrc32(typeBytes, data);
        byte[] crcBuf = new byte[4];
        WriteBigEndianInt32(crcBuf, 0, unchecked((int)crc));
        output.Write(crcBuf, 0, 4);
    }

    private static void WriteBigEndianInt32(byte[] buffer, int offset, int value)
    {
        buffer[offset] = (byte)(value >> 24);
        buffer[offset + 1] = (byte)(value >> 16);
        buffer[offset + 2] = (byte)(value >> 8);
        buffer[offset + 3] = (byte)value;
    }

    private static uint ComputeCrc32(byte[] typeBytes, byte[] data)
    {
        uint crc = 0xFFFFFFFFu;
        crc = UpdateCrc32(crc, typeBytes);
        crc = UpdateCrc32(crc, data);
        return crc ^ 0xFFFFFFFFu;
    }

    private static uint UpdateCrc32(uint crc, byte[] bytes)
    {
        for (int i = 0; i < bytes.Length; i++)
        {
            crc ^= bytes[i];
            for (int bit = 0; bit < 8; bit++)
            {
                crc = (crc & 1u) != 0 ? (crc >> 1) ^ 0xEDB88320u : crc >> 1;
            }
        }

        return crc;
    }

    [Fact]
    public async Task SandboxBorderManagerDetectsDwmCloakTransitionsAndTrayBridgeTracksWorkerPidsPerSandbox()
    {
        // 1. Real Win32 + DWM test: toggle DWMWA_CLOAK on a tracked window and verify
        //    SandboxBorderManager's EVENT_OBJECT_CLOAKED/UNCLOAKED hook updates VisibleWindowCountChanged
        //    without any manual RefreshWindow or ShowWindow call.
        Exception? staException = null;
        int initialCount = -1;
        int countAfterUncloak = -1;
        int countAfterRecloak = -1;
        bool observedUncloakEvent = false;
        bool observedRecloakEvent = false;

        var staThread = new Thread(() =>
        {
            nint hwnd = nint.Zero;
            try
            {
                EnsureCloakTestWindowClassRegistered();

                hwnd = CreateWindowExW(
                    WsExToolWindow | WsExNoActivate,
                    CloakTestWindowClassName,
                    "Sandvisor Cloak Test Window",
                    WsPopup | WsVisible,
                    120,
                    120,
                    420,
                    260,
                    nint.Zero,
                    nint.Zero,
                    GetModuleHandleW(null),
                    nint.Zero);
                Assert.NotEqual(nint.Zero, hwnd);

                int cloakOn = 1;
                Assert.Equal(0, DwmSetWindowAttribute(hwnd, DwmwaCloak, ref cloakOn, sizeof(int)));

                using var borderManager = new SandboxBorderManager();
                borderManager.VisibleWindowCountChanged += (sandboxId, count) =>
                {
                    if (!string.Equals(sandboxId, "sbx-cloak", StringComparison.OrdinalIgnoreCase))
                    {
                        return;
                    }

                    if (count == 1)
                    {
                        observedUncloakEvent = true;
                    }
                    else if (count == 0 && observedUncloakEvent)
                    {
                        observedRecloakEvent = true;
                    }
                };

                borderManager.AttachBorder(hwnd, "sbx-cloak", "Cloak Test", "#0066CC");
                PumpWin32Messages(TimeSpan.FromMilliseconds(80));
                initialCount = borderManager.GetVisibleWindowCount("sbx-cloak");

                int cloakOff = 0;
                Assert.Equal(0, DwmSetWindowAttribute(hwnd, DwmwaCloak, ref cloakOff, sizeof(int)));
                WaitForWin32Condition(() => observedUncloakEvent, TimeSpan.FromSeconds(2));
                countAfterUncloak = borderManager.GetVisibleWindowCount("sbx-cloak");

                Assert.Equal(0, DwmSetWindowAttribute(hwnd, DwmwaCloak, ref cloakOn, sizeof(int)));
                WaitForWin32Condition(() => observedRecloakEvent, TimeSpan.FromSeconds(2));
                countAfterRecloak = borderManager.GetVisibleWindowCount("sbx-cloak");
            }
            catch (Exception ex)
            {
                staException = ex;
            }
            finally
            {
                if (hwnd != nint.Zero && IsWindow(hwnd))
                {
                    _ = DestroyWindow(hwnd);
                }
            }
        })
        {
            IsBackground = true,
            Name = "Sandvisor.CloakWinEventTest",
        };
        staThread.SetApartmentState(ApartmentState.STA);
        staThread.Start();

        bool joined = await Task.Run(() => staThread.Join(TimeSpan.FromSeconds(10)), TestContext.Current.CancellationToken);
        Assert.True(joined, "STA cloak test thread timed out.");
        Assert.Null(staException);
        Assert.Equal(0, initialCount);
        Assert.True(observedUncloakEvent, "Expected EVENT_OBJECT_UNCLOAKED to mark tracked window visible.");
        Assert.Equal(1, countAfterUncloak);
        Assert.True(observedRecloakEvent, "Expected EVENT_OBJECT_CLOAKED to hide overlay and drop visible count to 0.");
        Assert.Equal(0, countAfterRecloak);

        // 2. Real Named Pipe TrayHostBridge test: ConnectAndLaunch synchronously returns WorkerProcessIdsBySandbox
        //    so per-sandbox focus isolation works immediately with zero push-event race.
        var userSid = new System.Security.Principal.SecurityIdentifier(ProcessTokenHelper.GetCurrentUserSid());
        string pipeName = TrayHostBridgeServer.BuildRandomPipeName();
        Dictionary<string, int> serverWorkers = new(StringComparer.OrdinalIgnoreCase);
        long serverPidVersion = 0;

        using var bridgeServer = new TrayHostBridgeServer(
            pipeName,
            userSid,
            (request, _) =>
            {
                if (string.Equals(request.Command, TrayBridgeCommands.ConnectAndLaunch, StringComparison.OrdinalIgnoreCase)
                    && request.Sandbox is not null)
                {
                    int fakePid = string.Equals(request.Sandbox.SandboxId, "sbx-alpha", StringComparison.OrdinalIgnoreCase)
                        ? 41001
                        : 41002;
                    serverWorkers[request.Sandbox.SandboxId] = fakePid;
                    long version = Interlocked.Increment(ref serverPidVersion);
                    return Task.FromResult(new TrayBridgeResponse(
                        request.RequestId,
                        Success: true,
                        WorkerProcessIdsBySandbox: new Dictionary<string, int>(serverWorkers, StringComparer.OrdinalIgnoreCase),
                        WorkerProcessIdsVersion: version));
                }

                if (string.Equals(request.Command, TrayBridgeCommands.DisconnectSandbox, StringComparison.OrdinalIgnoreCase)
                    && !string.IsNullOrWhiteSpace(request.SandboxId))
                {
                    serverWorkers.Remove(request.SandboxId);
                    long version = Interlocked.Increment(ref serverPidVersion);
                    return Task.FromResult(new TrayBridgeResponse(
                        request.RequestId,
                        Success: true,
                        WorkerProcessIdsBySandbox: new Dictionary<string, int>(serverWorkers, StringComparer.OrdinalIgnoreCase),
                        WorkerProcessIdsVersion: version));
                }

                if (string.Equals(request.Command, TrayBridgeCommands.GetTrackedWindowCounts, StringComparison.OrdinalIgnoreCase))
                {
                    long version = Interlocked.Increment(ref serverPidVersion);
                    return Task.FromResult(new TrayBridgeResponse(
                        request.RequestId,
                        Success: true,
                        TrackedWindowCounts: new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase),
                        WorkerProcessIdsBySandbox: new Dictionary<string, int>(serverWorkers, StringComparer.OrdinalIgnoreCase),
                        WorkerProcessIdsVersion: version));
                }

                return Task.FromResult(new TrayBridgeResponse(request.RequestId, Success: true));
            });

        using var bridgeClient = new TrayHostBridgeClient(pipeName);
        Assert.True(bridgeClient.TryConnect());
        using var bridgeRail = new TrayBridgeRailController(bridgeClient);

        var sandboxAlpha = new RunningSandboxInfo(
            "sbx-alpha", "vm-alpha", "Alpha", LifecycleMode.Ephemeral, SandboxInstanceState.Running,
            0, 1, 55101, "#0066CC", SandvisorConstants.DefaultGuestUsername, null, DateTimeOffset.UtcNow);
        var sandboxBeta = new RunningSandboxInfo(
            "sbx-beta", "vm-beta", "Beta", LifecycleMode.Ephemeral, SandboxInstanceState.Running,
            0, 1, 55102, "#0F766E", SandvisorConstants.DefaultGuestUsername, null, DateTimeOffset.UtcNow);

        await bridgeRail.ConnectAndLaunchAsync(sandboxAlpha, new DeviceRedirectionSettings(), null, null, null, null, TestContext.Current.CancellationToken);
        Assert.True(bridgeRail.IsWorkerProcessForSandbox("sbx-alpha", 41001));
        Assert.False(bridgeRail.IsWorkerProcessForSandbox("sbx-beta", 41001));

        await bridgeRail.ConnectAndLaunchAsync(sandboxBeta, new DeviceRedirectionSettings(), null, null, null, null, TestContext.Current.CancellationToken);
        Assert.True(bridgeRail.IsWorkerProcessForSandbox("sbx-alpha", 41001));
        Assert.True(bridgeRail.IsWorkerProcessForSandbox("sbx-beta", 41002));
        Assert.False(bridgeRail.IsWorkerProcessForSandbox("sbx-alpha", 41002));

        // Stale lower-version WorkerProcessIdsChanged event arriving out of order must NOT erase sbx-beta.
        await bridgeServer.TryPushEventAsync(
            new TrayBridgeEvent(
                Kind: TrayBridgeEvents.WorkerProcessIdsChanged,
                WorkerProcessIdsBySandbox: new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
                {
                    ["sbx-alpha"] = 41001,
                },
                WorkerProcessIdsVersion: 1),
            TestContext.Current.CancellationToken);
        await Task.Delay(80, TestContext.Current.CancellationToken);
        Assert.True(bridgeRail.IsWorkerProcessForSandbox("sbx-alpha", 41001));
        Assert.True(bridgeRail.IsWorkerProcessForSandbox("sbx-beta", 41002));

        await bridgeRail.DisconnectSandboxAsync("sbx-alpha");
        Assert.False(bridgeRail.IsWorkerProcessForSandbox("sbx-alpha", 41001));
        Assert.True(bridgeRail.IsWorkerProcessForSandbox("sbx-beta", 41002));
    }

    private static void EnsureCloakTestWindowClassRegistered()
    {
        unsafe
        {
            fixed (char* classNamePtr = CloakTestWindowClassName)
            {
                var wc = new CloakTestWndClassExW
                {
                    Size = (uint)sizeof(CloakTestWndClassExW),
                    WndProc = &CloakTestWndProc,
                    Instance = GetModuleHandleW(null),
                    ClassName = classNamePtr,
                };
                ushort atom = RegisterClassExW(in wc);
                if (atom == 0)
                {
                    int err = Marshal.GetLastWin32Error();
                    Assert.Equal(ErrorClassAlreadyExists, err);
                }
            }
        }
    }

    [System.Runtime.InteropServices.UnmanagedCallersOnly(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvStdcall)])]
    private static nint CloakTestWndProc(nint hwnd, uint msg, nuint wParam, nint lParam)
    {
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    private static void PumpWin32Messages(TimeSpan duration)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (sw.Elapsed < duration)
        {
            while (PeekMessageW(out Win32TestMsg msg, nint.Zero, 0, 0, PmRemove))
            {
                _ = TranslateMessage(in msg);
                _ = DispatchMessageW(in msg);
            }

            Thread.Sleep(5);
        }
    }

    private static void WaitForWin32Condition(Func<bool> predicate, TimeSpan timeout)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (!predicate() && sw.Elapsed < timeout)
        {
            while (PeekMessageW(out Win32TestMsg msg, nint.Zero, 0, 0, PmRemove))
            {
                _ = TranslateMessage(in msg);
                _ = DispatchMessageW(in msg);
            }

            if (!predicate())
            {
                Thread.Sleep(5);
            }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct CloakTestWndClassExW
    {
        public uint Size;
        public uint Style;
        public delegate* unmanaged[Stdcall]<nint, uint, nuint, nint, nint> WndProc;
        public int ClassExtra;
        public int WindowExtra;
        public nint Instance;
        public nint Icon;
        public nint Cursor;
        public nint Background;
        public char* MenuName;
        public char* ClassName;
        public nint IconSmall;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Win32TestMsg
    {
        public nint Hwnd;
        public uint Message;
        public nuint WParam;
        public nint LParam;
        public uint Time;
        public int PtX;
        public int PtY;
    }

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsWindow(nint hWnd);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsWindowVisible(nint hWnd);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint MonitorFromWindow(nint hwnd, uint dwFlags);

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint CreateWindowExW(
        uint dwExStyle,
        string lpClassName,
        string lpWindowName,
        uint dwStyle,
        int x,
        int y,
        int nWidth,
        int nHeight,
        nint hWndParent,
        nint hMenu,
        nint hInstance,
        nint lpParam);

    [LibraryImport("user32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial ushort RegisterClassExW(in CloakTestWndClassExW lpwcx);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint DefWindowProcW(nint hWnd, uint msg, nuint wParam, nint lParam);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyWindow(nint hWnd);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool PeekMessageW(out Win32TestMsg lpMsg, nint hWnd, uint wMsgFilterMin, uint wMsgFilterMax, uint wRemoveMsg);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool TranslateMessage(in Win32TestMsg lpMsg);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint DispatchMessageW(in Win32TestMsg lpMsg);

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetModuleHandleW(string? lpModuleName);

    [Fact]
    public async Task RailAntiSpoofingTopmostZOrderAndManualClipboardSyncIntegration()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. F-02: Live Win32 STA test verifying dynamic WS_EX_TOPMOST promotion/demotion AND live
        //    GW_HWNDPREV relative Z-order recovery on repeated HWND_TOPMOST / HWND_TOP raises.
        const uint gwHwndPrev = 3;
        Exception? borderStaException = null;
        bool initialOverlayTopmost = true;
        bool initialOverlayAboveTarget = false;
        bool promotedOverlayTopmost = false;
        bool promotedOverlayAboveTarget = false;
        bool repeatedTopmostOverlayAboveTarget = false;
        bool demotedOverlayTopmost = true;
        bool demotedOverlayAboveTarget = false;
        bool raisedNormalOverlayAboveTarget = false;
        bool topOfNonTopmostBandOverlayAboveTarget = false;

        var borderStaThread = new Thread(() =>
        {
            nint targetHwnd = nint.Zero;
            nint topmostBlockerHwnd = nint.Zero;
            try
            {
                EnsureCloakTestWindowClassRegistered();
                targetHwnd = CreateWindowExW(
                    WsExToolWindow,
                    CloakTestWindowClassName,
                    "Windows Security",
                    WsPopup | WsVisible,
                    160,
                    160,
                    420,
                    260,
                    nint.Zero,
                    nint.Zero,
                    GetModuleHandleW(null),
                    nint.Zero);
                Assert.NotEqual(nint.Zero, targetHwnd);

                // Create a topmost sibling so when targetHwnd is at the very top of the non-topmost band,
                // GW_HWNDPREV points to a WS_EX_TOPMOST window (mirroring Windows Taskbar / Shell_TrayWnd).
                topmostBlockerHwnd = CreateWindowExW(
                    WsExToolWindow | WsExTopmost,
                    CloakTestWindowClassName,
                    "Topmost Reference",
                    WsPopup | WsVisible,
                    620,
                    160,
                    120,
                    80,
                    nint.Zero,
                    nint.Zero,
                    GetModuleHandleW(null),
                    nint.Zero);
                Assert.NotEqual(nint.Zero, topmostBlockerHwnd);

                using var borderManager = new SandboxBorderManager();
                borderManager.AttachBorder(targetHwnd, "sbx-topmost", "Untrusted Box", "#DC2626");
                PumpWin32Messages(TimeSpan.FromMilliseconds(120));

                Assert.True(borderManager.TryGetOverlayHandle(targetHwnd, out nint overlayHwnd));
                Assert.True(IsWindow(overlayHwnd));
                initialOverlayTopmost = ((uint)GetWindowLongPtrW(overlayHwnd, GwlExStyle) & WsExTopmost) != 0;
                initialOverlayAboveTarget = GetWindow(targetHwnd, gwHwndPrev) == overlayHwnd;

                // Promote target window to WS_EX_TOPMOST -> overlay MUST promote and stay directly above target.
                Assert.True(SetWindowPos(targetHwnd, (nint)(-1), 0, 0, 0, 0, SwpNoMove | SwpNoSize | SwpNoActivate));
                WaitForWin32Condition(
                    () => ((uint)GetWindowLongPtrW(overlayHwnd, GwlExStyle) & WsExTopmost) != 0
                        && GetWindow(targetHwnd, gwHwndPrev) == overlayHwnd,
                    TimeSpan.FromSeconds(2));
                promotedOverlayTopmost = ((uint)GetWindowLongPtrW(overlayHwnd, GwlExStyle) & WsExTopmost) != 0;
                promotedOverlayAboveTarget = GetWindow(targetHwnd, gwHwndPrev) == overlayHwnd;

                // Repeat HWND_TOPMOST on target (attempting to jump above its own overlay) -> overlay MUST recover above target.
                Assert.True(SetWindowPos(targetHwnd, (nint)(-1), 0, 0, 0, 0, SwpNoMove | SwpNoSize | SwpNoActivate));
                WaitForWin32Condition(
                    () => GetWindow(targetHwnd, gwHwndPrev) == overlayHwnd,
                    TimeSpan.FromSeconds(2));
                repeatedTopmostOverlayAboveTarget = GetWindow(targetHwnd, gwHwndPrev) == overlayHwnd;

                // Demote target window back to HWND_NOTOPMOST -> overlay MUST demote cleanly and stay directly above target.
                Assert.True(SetWindowPos(targetHwnd, (nint)(-2), 0, 0, 0, 0, SwpNoMove | SwpNoSize | SwpNoActivate));
                WaitForWin32Condition(
                    () => ((uint)GetWindowLongPtrW(overlayHwnd, GwlExStyle) & WsExTopmost) == 0
                        && GetWindow(targetHwnd, gwHwndPrev) == overlayHwnd,
                    TimeSpan.FromSeconds(2));
                demotedOverlayTopmost = ((uint)GetWindowLongPtrW(overlayHwnd, GwlExStyle) & WsExTopmost) != 0;
                demotedOverlayAboveTarget = GetWindow(targetHwnd, gwHwndPrev) == overlayHwnd;

                // Raise normal target window to HWND_TOP -> overlay MUST recover immediately above target.
                Assert.True(SetWindowPos(targetHwnd, nint.Zero, 0, 0, 0, 0, SwpNoMove | SwpNoSize | SwpNoActivate));
                WaitForWin32Condition(
                    () => GetWindow(targetHwnd, gwHwndPrev) == overlayHwnd,
                    TimeSpan.FromSeconds(2));
                raisedNormalOverlayAboveTarget = GetWindow(targetHwnd, gwHwndPrev) == overlayHwnd;

                // Place target directly below topmostBlockerHwnd (very top of non-topmost band, jumping above non-topmost overlay)
                // -> ResolveZOrderAnchor returns HWND_TOP (NOT HWND_NOTOPMOST, which is a Win32 no-op on non-topmost windows).
                Assert.True(SetWindowPos(targetHwnd, topmostBlockerHwnd, 0, 0, 0, 0, SwpNoMove | SwpNoSize | SwpNoActivate));
                WaitForWin32Condition(
                    () => GetWindow(targetHwnd, gwHwndPrev) == overlayHwnd,
                    TimeSpan.FromSeconds(2));
                topOfNonTopmostBandOverlayAboveTarget = GetWindow(targetHwnd, gwHwndPrev) == overlayHwnd;
            }
            catch (Exception ex)
            {
                borderStaException = ex;
            }
            finally
            {
                if (topmostBlockerHwnd != nint.Zero && IsWindow(topmostBlockerHwnd))
                {
                    _ = DestroyWindow(topmostBlockerHwnd);
                }

                if (targetHwnd != nint.Zero && IsWindow(targetHwnd))
                {
                    _ = DestroyWindow(targetHwnd);
                }
            }
        })
        {
            IsBackground = true,
            Name = "Sandvisor.TopmostBorderTestSta",
        };
        borderStaThread.SetApartmentState(ApartmentState.STA);
        borderStaThread.Start();

        Assert.True(await Task.Run(() => borderStaThread.Join(TimeSpan.FromSeconds(10)), ct));
        Assert.Null(borderStaException);
        Assert.False(initialOverlayTopmost, "Initial overlay for a normal window should be non-topmost.");
        Assert.True(initialOverlayAboveTarget, "Initial overlay must sit directly above target window.");
        Assert.True(promotedOverlayTopmost, "Overlay MUST dynamically promote to WS_EX_TOPMOST when target promotes.");
        Assert.True(promotedOverlayAboveTarget, "Promoted overlay MUST sit directly above target window.");
        Assert.True(repeatedTopmostOverlayAboveTarget, "Overlay MUST recover above target after repeated HWND_TOPMOST raise.");
        Assert.False(demotedOverlayTopmost, "Overlay MUST demote back to non-topmost when target demotes.");
        Assert.True(demotedOverlayAboveTarget, "Demoted overlay MUST sit directly above target window.");
        Assert.True(raisedNormalOverlayAboveTarget, "Overlay MUST recover above target after HWND_TOP raise.");
        Assert.True(topOfNonTopmostBandOverlayAboveTarget, "Non-topmost overlay MUST recover above target at very top of non-topmost band.");

        // 2. F-09 & F-05: Live STA NativeHiddenRailHost verification across BOTH RAIL (UseFullDesktopRdp=false)
        //    and Full-Desktop (UseFullDesktopRdp=true): verifies IMsRdpClientNonScriptable7 QI + ManualClipboardSyncEnabled readback.
        Exception? rdpStaException = null;
        bool railManualSyncActive = false;
        bool railManualSyncPropReadback = false;
        bool railNonScriptable7Available = false;
        bool railServerRedirDisabled = false;
        bool desktopServerRedirDisabled = false;
        bool desktopManualSyncActive = false;
        bool desktopManualSyncPropReadback = false;
        bool bidirManualSyncActive = true;
        bool bidirManualSyncPropReadback = true;
        bool disabledRedirectClipboard = true;

        var rdpStaThread = new Thread(() =>
        {
            try
            {
                static RunningSandboxInfo MakeSandbox(bool fullDesktop, DeviceRedirectionSettings redirection) =>
                    new(
                        SandboxId: fullDesktop ? "sbx-rdp-desk" : "sbx-rdp-rail",
                        ComputeSystemId: "vm-rdp-test",
                        Name: "Clipboard Test",
                        LifecycleMode: LifecycleMode.Ephemeral,
                        State: SandboxInstanceState.Running,
                        ActiveWindowCount: 0,
                        ActiveProcessCount: 0,
                        LocalRdpTunnelPort: 33890,
                        BorderAccentHex: "#0066CC",
                        GuestUsername: "admin",
                        ProtectedPasswordBase64: null,
                        StartedAtUtc: DateTimeOffset.UtcNow,
                        UseFullDesktopRdp: fullDesktop,
                        EffectiveRedirection: redirection);

                var testDesktopSize = new VirtualDesktopSize(1920, 1080);

                // (a) RAIL + HostToGuestOnly
                using (var railHost = new NativeHiddenRailHost(sandboxId: "sbx-rdp-rail"))
                {
                    railHost.Start();
                    IMsRdpClient10 client = railHost.Client!;
                    railNonScriptable7Available = client is IMsRdpClientNonScriptable7;
                    var oneWay = new DeviceRedirectionSettings(Clipboard: ClipboardMode.HostToGuestOnly);
                    railManualSyncActive = RailSessionManager.ConfigureClientSettings(
                        client,
                        MakeSandbox(fullDesktop: false, oneWay),
                        oneWay,
                        "test-pass",
                        testDesktopSize,
                        96u);
                    object? propVal = ((IMsRdpExtendedSettings)client).GetProperty(new BinaryString("ManualClipboardSyncEnabled"));
                    railManualSyncPropReadback = propVal is true;
                    object? railCoreObj = ((IMsRdpExtendedSettings)client).GetProperty(new BinaryString("CoreProperties"));
                    if (railCoreObj is not null
                        && MSTSCLibExtensions.TryGetInterface(railCoreObj, out IMsRdpExtendedSettings? railCoreProps)
                        && railCoreProps is not null)
                    {
                        object? redirVal = railCoreProps.GetProperty(new BinaryString("EnableServerRedirectionPduProcessing"));
                        railServerRedirDisabled = redirVal is not null && !Convert.ToBoolean(redirVal, CultureInfo.InvariantCulture);
                    }
                }

                // (b) Full-Desktop + HostToGuestOnly
                using (var deskHost = new NativeHiddenRailHost(sandboxId: "sbx-rdp-desk"))
                {
                    deskHost.Start();
                    IMsRdpClient10 client = deskHost.Client!;
                    var oneWay = new DeviceRedirectionSettings(Clipboard: ClipboardMode.HostToGuestOnly);
                    desktopManualSyncActive = RailSessionManager.ConfigureClientSettings(
                        client,
                        MakeSandbox(fullDesktop: true, oneWay),
                        oneWay,
                        "test-pass",
                        testDesktopSize,
                        96u);
                    object? propVal = ((IMsRdpExtendedSettings)client).GetProperty(new BinaryString("ManualClipboardSyncEnabled"));
                    desktopManualSyncPropReadback = propVal is true;
                    object? deskCoreObj = ((IMsRdpExtendedSettings)client).GetProperty(new BinaryString("CoreProperties"));
                    if (deskCoreObj is not null
                        && MSTSCLibExtensions.TryGetInterface(deskCoreObj, out IMsRdpExtendedSettings? deskCoreProps)
                        && deskCoreProps is not null)
                    {
                        object? redirVal = deskCoreProps.GetProperty(new BinaryString("EnableServerRedirectionPduProcessing"));
                        desktopServerRedirDisabled = redirVal is not null && !Convert.ToBoolean(redirVal, CultureInfo.InvariantCulture);
                    }
                }

                // (c) Bidirectional -> ManualClipboardSyncEnabled explicitly false
                using (var bidirHost = new NativeHiddenRailHost(sandboxId: "sbx-rdp-bidir"))
                {
                    bidirHost.Start();
                    IMsRdpClient10 client = bidirHost.Client!;
                    var bidir = new DeviceRedirectionSettings(Clipboard: ClipboardMode.Bidirectional);
                    bidirManualSyncActive = RailSessionManager.ConfigureClientSettings(
                        client,
                        MakeSandbox(fullDesktop: false, bidir),
                        bidir,
                        "test-pass",
                        testDesktopSize,
                        96u);
                    object? propVal = ((IMsRdpExtendedSettings)client).GetProperty(new BinaryString("ManualClipboardSyncEnabled"));
                    bidirManualSyncPropReadback = propVal is true;
                }

                // (d) Disabled -> RedirectClipboard explicitly false
                using (var disHost = new NativeHiddenRailHost(sandboxId: "sbx-rdp-dis"))
                {
                    disHost.Start();
                    IMsRdpClient10 client = disHost.Client!;
                    var disabled = new DeviceRedirectionSettings(Clipboard: ClipboardMode.Disabled);
                    _ = RailSessionManager.ConfigureClientSettings(
                        client,
                        MakeSandbox(fullDesktop: false, disabled),
                        disabled,
                        "test-pass",
                        testDesktopSize,
                        96u);
                    disabledRedirectClipboard = client.AdvancedSettings9.RedirectClipboard;
                }
            }
            catch (Exception ex)
            {
                rdpStaException = ex;
            }
        })
        {
            IsBackground = true,
            Name = "Sandvisor.ManualClipboardSyncTestSta",
        };
        rdpStaThread.SetApartmentState(ApartmentState.STA);
        rdpStaThread.Start();

        Assert.True(await Task.Run(() => rdpStaThread.Join(TimeSpan.FromSeconds(15)), ct));
        Assert.Null(rdpStaException);
        Assert.True(railNonScriptable7Available, "Windows 11 mstscax.dll must support IMsRdpClientNonScriptable7.");
        Assert.True(railServerRedirDisabled, "RAIL session must disable CoreProperties.EnableServerRedirectionPduProcessing (F-02).");
        Assert.True(desktopServerRedirDisabled, "Full-Desktop session must disable CoreProperties.EnableServerRedirectionPduProcessing (F-02).");
        Assert.True(railManualSyncActive);
        Assert.True(railManualSyncPropReadback);
        Assert.True(desktopManualSyncActive);
        Assert.True(desktopManualSyncPropReadback);
        Assert.False(bidirManualSyncActive);
        Assert.False(bidirManualSyncPropReadback);
        Assert.False(disabledRedirectClipboard);

        // 3. F-10: DiagnosticRedactor EmailUpnRegex must complete in linear time on pathological
        //    64 KiB+ guest log lines (previously quadratic ReDoS ~2.47s at 64 KiB / ~11 min at 1 MiB).
        var redactor = new DiagnosticRedactor();
        string pathologicalLine = string.Concat(Enumerable.Repeat("a.", 32_000)) + "@a";
        var sw = System.Diagnostics.Stopwatch.StartNew();
        string redactedPathological = redactor.RedactText(pathologicalLine);
        sw.Stop();
        Assert.True(
            sw.Elapsed < TimeSpan.FromSeconds(2),
            $"DiagnosticRedactor took {sw.Elapsed.TotalMilliseconds:F0} ms on 64 KiB ReDoS payload.");
        Assert.Equal(pathologicalLine, redactedPathological);

        string legitEmailRedacted = redactor.RedactText("User contact alice.smith@example.com logged in.");
        Assert.DoesNotContain("alice.smith@example.com", legitEmailRedacted, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("<EMAIL-", legitEmailRedacted, StringComparison.Ordinal);

        // Multi-line text > 16 KiB must split on newline boundaries so secrets near the chunk edge are still redacted.
        var boundaryBuilder = new StringBuilder();
        while (boundaryBuilder.Length < 16_370)
        {
            boundaryBuilder.AppendLine("{\"info\":\"padding-log-entry-0123456789abcdef\"}");
        }

        boundaryBuilder.AppendLine("{\"protectedPasswordBase64\":\"BoundarySecretToken987654321=\"}");
        boundaryBuilder.AppendLine("{\"tail\":\"end-of-log\"}");
        string boundaryRedacted = redactor.RedactText(boundaryBuilder.ToString());
        Assert.DoesNotContain("BoundarySecretToken987654321", boundaryRedacted, StringComparison.Ordinal);
        Assert.Contains("[REDACTED]", boundaryRedacted, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Round3And4RailMultiTransportLazyOverlaysAndProgramResultSanitizationWorkEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. R4-08: Live STA NativeHiddenRailHost verifies CoreProperties.UseMultiTransports == false
        //    and CoreProperties.DisableUDPTransport == true across both RAIL and Full-Desktop.
        Exception? rdpStaException = null;
        bool railMultiTransportDisabled = false;
        bool railUdpDisabled = false;
        bool deskMultiTransportDisabled = false;
        bool deskUdpDisabled = false;

        var rdpStaThread = new Thread(() =>
        {
            try
            {
                var testDesktopSize = new VirtualDesktopSize(1920, 1080);
                var redir = new DeviceRedirectionSettings();

                static RunningSandboxInfo MakeBox(bool fullDesktop, DeviceRedirectionSettings r) =>
                    new(
                        SandboxId: fullDesktop ? "sbx-r408-desk" : "sbx-r408-rail",
                        ComputeSystemId: "vm-r408",
                        Name: "R408 Test",
                        LifecycleMode: LifecycleMode.Ephemeral,
                        State: SandboxInstanceState.Running,
                        ActiveWindowCount: 0,
                        ActiveProcessCount: 0,
                        LocalRdpTunnelPort: 33891,
                        BorderAccentHex: "#0066CC",
                        GuestUsername: "admin",
                        ProtectedPasswordBase64: null,
                        StartedAtUtc: DateTimeOffset.UtcNow,
                        UseFullDesktopRdp: fullDesktop,
                        EffectiveRedirection: r);

                using (var railHost = new NativeHiddenRailHost(sandboxId: "sbx-r408-rail"))
                {
                    railHost.Start();
                    IMsRdpClient10 client = railHost.Client!;
                    _ = RailSessionManager.ConfigureClientSettings(client, MakeBox(false, redir), redir, "pw", testDesktopSize, 96u);
                    object? coreObj = ((IMsRdpExtendedSettings)client).GetProperty(new BinaryString("CoreProperties"));
                    Assert.NotNull(coreObj);
                    Assert.True(MSTSCLibExtensions.TryGetInterface(coreObj, out IMsRdpExtendedSettings? coreProps) && coreProps is not null);
                    railMultiTransportDisabled = !Convert.ToBoolean(coreProps.GetProperty(new BinaryString("UseMultiTransports")), CultureInfo.InvariantCulture);
                    railUdpDisabled = Convert.ToBoolean(coreProps.GetProperty(new BinaryString("DisableUDPTransport")), CultureInfo.InvariantCulture);
                }

                using (var deskHost = new NativeHiddenRailHost(sandboxId: "sbx-r408-desk"))
                {
                    deskHost.Start();
                    IMsRdpClient10 client = deskHost.Client!;
                    _ = RailSessionManager.ConfigureClientSettings(client, MakeBox(true, redir), redir, "pw", testDesktopSize, 96u);
                    object? coreObj = ((IMsRdpExtendedSettings)client).GetProperty(new BinaryString("CoreProperties"));
                    Assert.NotNull(coreObj);
                    Assert.True(MSTSCLibExtensions.TryGetInterface(coreObj, out IMsRdpExtendedSettings? coreProps) && coreProps is not null);
                    deskMultiTransportDisabled = !Convert.ToBoolean(coreProps.GetProperty(new BinaryString("UseMultiTransports")), CultureInfo.InvariantCulture);
                    deskUdpDisabled = Convert.ToBoolean(coreProps.GetProperty(new BinaryString("DisableUDPTransport")), CultureInfo.InvariantCulture);
                }
            }
            catch (Exception ex)
            {
                rdpStaException = ex;
            }
        })
        {
            IsBackground = true,
            Name = "Sandvisor.R408RdpTestSta",
        };
        rdpStaThread.SetApartmentState(ApartmentState.STA);
        rdpStaThread.Start();

        Assert.True(await Task.Run(() => rdpStaThread.Join(TimeSpan.FromSeconds(15)), ct));
        Assert.Null(rdpStaException);
        Assert.True(railMultiTransportDisabled, "RAIL session must set CoreProperties.UseMultiTransports = false.");
        Assert.True(railUdpDisabled, "RAIL session must set CoreProperties.DisableUDPTransport = true.");
        Assert.True(deskMultiTransportDisabled, "Full-Desktop session must set CoreProperties.UseMultiTransports = false.");
        Assert.True(deskUdpDisabled, "Full-Desktop session must set CoreProperties.DisableUDPTransport = true.");

        // 2. R3-16a: Live STA SandboxBorderManager lazy overlay allocation:
        //    - Hidden / 0x0 windows allocate 0 native overlay HWNDs.
        //    - Flooding >512 hidden windows never starves or evicts a real visible bordered window.
        //    - Detaching destroys the native overlay HWND cleanly (ActiveOverlayCount returns to 0).
        Exception? lazyStaException = null;
        int overlaysAfterHiddenFlood = -1;
        int overlaysWithVisibleWindow = -1;
        bool visibleStillBorderedAfterFlood = false;
        int overlaysAfterDetach = -1;

        var lazyStaThread = new Thread(() =>
        {
            List<nint> createdHwnds = [];
            nint visibleHwnd = nint.Zero;
            try
            {
                EnsureCloakTestWindowClassRegistered();
                nint hInstance = GetModuleHandleW(null);

                using var borderManager = new SandboxBorderManager();

                // Attach 50 hidden/0x0 windows first -> 0 native overlay HWNDs allocated.
                for (int i = 0; i < 50; i++)
                {
                    nint hiddenHwnd = CreateWindowExW(
                        WsExToolWindow,
                        CloakTestWindowClassName,
                        $"Hidden-{i}",
                        WsPopup, // NOT visible!
                        0, 0, 0, 0,
                        nint.Zero, nint.Zero, hInstance, nint.Zero);
                    Assert.NotEqual(nint.Zero, hiddenHwnd);
                    createdHwnds.Add(hiddenHwnd);
                    borderManager.AttachBorder(hiddenHwnd, "sbx-lazy", "Lazy Box", "#0066CC");
                }

                PumpWin32Messages(TimeSpan.FromMilliseconds(50));
                overlaysAfterHiddenFlood = borderManager.ActiveOverlayCount;

                // Attach a real visible app window -> lazily allocates exactly 1 overlay HWND.
                visibleHwnd = CreateWindowExW(
                    WsExToolWindow,
                    CloakTestWindowClassName,
                    "Real App",
                    WsPopup | WsVisible,
                    120, 120, 360, 240,
                    nint.Zero, nint.Zero, hInstance, nint.Zero);
                Assert.NotEqual(nint.Zero, visibleHwnd);
                borderManager.AttachBorder(visibleHwnd, "sbx-lazy", "Lazy Box", "#0066CC");
                PumpWin32Messages(TimeSpan.FromMilliseconds(80));
                overlaysWithVisibleWindow = borderManager.ActiveOverlayCount;

                // Flood another 500 hidden windows (exceeding MaxTrackedWindowsPerSession=512) ->
                // eviction MUST sacrifice hidden/unbordered windows and keep visibleHwnd bordered.
                for (int i = 0; i < 500; i++)
                {
                    nint floodHwnd = CreateWindowExW(
                        WsExToolWindow,
                        CloakTestWindowClassName,
                        $"Flood-{i}",
                        WsPopup,
                        0, 0, 0, 0,
                        nint.Zero, nint.Zero, hInstance, nint.Zero);
                    Assert.NotEqual(nint.Zero, floodHwnd);
                    createdHwnds.Add(floodHwnd);
                    borderManager.AttachBorder(floodHwnd, "sbx-lazy", "Lazy Box", "#0066CC");
                }

                PumpWin32Messages(TimeSpan.FromMilliseconds(80));
                visibleStillBorderedAfterFlood = borderManager.TryGetOverlayHandle(visibleHwnd, out nint visOverlay)
                    && visOverlay != nint.Zero
                    && IsWindow(visOverlay);

                borderManager.DetachBorder(visibleHwnd);
                PumpWin32Messages(TimeSpan.FromMilliseconds(50));
                overlaysAfterDetach = borderManager.ActiveOverlayCount;
            }
            catch (Exception ex)
            {
                lazyStaException = ex;
            }
            finally
            {
                if (visibleHwnd != nint.Zero && IsWindow(visibleHwnd))
                {
                    _ = DestroyWindow(visibleHwnd);
                }

                for (int i = 0; i < createdHwnds.Count; i++)
                {
                    if (IsWindow(createdHwnds[i]))
                    {
                        _ = DestroyWindow(createdHwnds[i]);
                    }
                }
            }
        })
        {
            IsBackground = true,
            Name = "Sandvisor.R316aLazyOverlaySta",
        };
        lazyStaThread.SetApartmentState(ApartmentState.STA);
        lazyStaThread.Start();

        Assert.True(await Task.Run(() => lazyStaThread.Join(TimeSpan.FromSeconds(15)), ct));
        Assert.Null(lazyStaException);
        Assert.Equal(0, overlaysAfterHiddenFlood);
        Assert.Equal(1, overlaysWithVisibleWindow);
        Assert.True(visibleStillBorderedAfterFlood, "Visible app window overlay must never be evicted by hidden-window flood.");
        Assert.Equal(0, overlaysAfterDetach);

        // 3. R4-06: SanitizeGuestProgramDisplayName strips C0/DEL control chars and caps output at 128 chars.
        string hostileProgram = "\x00\x1b[31mEvil\r\n" + new string('A', 500) + "\x7f";
        string sanitizedProgram = RailSessionManager.SanitizeGuestProgramDisplayName(hostileProgram);
        Assert.Equal(128, sanitizedProgram.Length);
        Assert.DoesNotContain('\x00', sanitizedProgram);
        Assert.DoesNotContain('\x1b', sanitizedProgram);
        Assert.DoesNotContain('\r', sanitizedProgram);
        Assert.DoesNotContain('\n', sanitizedProgram);
        Assert.DoesNotContain('\x7f', sanitizedProgram);
    }

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetWindow(nint hWnd, uint uCmd);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetWindowLongPtrW(nint hWnd, int nIndex);

    [LibraryImport("user32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetWindowPos(
        nint hWnd,
        nint hWndInsertAfter,
        int x,
        int y,
        int cx,
        int cy,
        uint uFlags);

    [LibraryImport("dwmapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int DwmSetWindowAttribute(
        nint hwnd,
        uint dwAttribute,
        ref int pvAttribute,
        int cbAttribute);

    [LibraryImport("dwmapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int DwmGetWindowAttribute(
        nint hwnd,
        uint dwAttribute,
        out int pvAttribute,
        int cbAttribute);

    [Fact]
    public void RailWindowFilteringAndVirtualDesktopSizingExcludeHelperWindowsAndClampToEvenBounds()
    {
        const uint WsExToolWindow = 0x00000080;
        const uint WsExNoActivate = 0x08000000;

        Assert.False(SandboxBorderManager.IsTrackableAppWindow(nint.Zero));

        // Guest-controlled window titles can NEVER suppress borders (F-02 anti-spoofing invariant).
        string[] spoofedTitles =
        [
            "Rdptray",
            "Rdptray (Remote)",
            "Program Manager",
            "Program Manager (Remote)",
            "RAIL_TRAYICON",
            "Default IME",
            "MSCTFIME UI",
            "tzsync.exe",
            @"C:\Windows\System32\OOBEFodSetup.exe (Remote)",
            "rgnupdt.exe",
        ];

        for (int i = 0; i < spoofedTitles.Length; i++)
        {
            Assert.True(SandboxBorderManager.EvaluateTrackableAppWindow(
                spoofedTitles[i],
                exStyle: 0,
                left: 100,
                top: 100,
                right: 900,
                bottom: 700));
        }

        // Zero-size, micro-slivers (< 24x24 DIP), fully offscreen, and tiny WS_EX_NOACTIVATE tooltips (<= 48x48 DIP) are rejected.
        Assert.False(SandboxBorderManager.EvaluateTrackableAppWindow("App (Remote)", 0, 0, 0, 0, 0));
        Assert.False(SandboxBorderManager.EvaluateTrackableAppWindow("App (Remote)", 0, 0, 0, 1, 1));
        Assert.False(SandboxBorderManager.EvaluateTrackableAppWindow("App (Remote)", 0, 0, 0, 20, 20));
        Assert.False(SandboxBorderManager.EvaluateTrackableAppWindow("App (Remote)", 0, -32000, -32000, -31000, -31000));
        Assert.False(SandboxBorderManager.EvaluateTrackableAppWindow("Tooltip", WsExToolWindow | WsExNoActivate, 100, 100, 148, 148));

        // Oversized offscreen-origin window overlapping visible desktop MUST be bordered and clamped (F-02).
        Assert.True(SandboxBorderManager.EvaluateBorderPolicy(
            exStyle: 0,
            left: -31000,
            top: 100,
            right: 800,
            bottom: 600,
            virtualLeft: 0,
            virtualTop: 0,
            virtualRight: 1920,
            virtualBottom: 1080,
            dpi: 96,
            out Win32Rect clamped,
            out bool showBadgeOversized,
            out _));
        Assert.Equal(0, clamped.Left);
        Assert.Equal(100, clamped.Top);
        Assert.Equal(800, clamped.Right);
        Assert.Equal(600, clamped.Bottom);
        Assert.True(showBadgeOversized);

        // Wide thin spoofed phishing bar (1920x40) gets BOTH border AND badge (closes || loophole).
        Assert.True(SandboxBorderManager.EvaluateBorderPolicy(
            exStyle: WsExToolWindow,
            left: 0,
            top: 0,
            right: 1920,
            bottom: 40,
            virtualLeft: 0,
            virtualTop: 0,
            virtualRight: 1920,
            virtualBottom: 1080,
            dpi: 96,
            out _,
            out bool showBadgeStrip,
            out _));
        Assert.True(showBadgeStrip);

        // Narrow WS_EX_NOACTIVATE context menu (180x100) gets perimeter border WITHOUT covering menu text or tripping app-window count.
        Assert.True(SandboxBorderManager.EvaluateBorderPolicy(
            exStyle: WsExToolWindow | WsExNoActivate,
            left: 100,
            top: 100,
            right: 280,
            bottom: 200,
            virtualLeft: 0,
            virtualTop: 0,
            virtualRight: 1920,
            virtualBottom: 1080,
            dpi: 96,
            out _,
            out bool showBadgeMenu,
            out _));
        Assert.False(showBadgeMenu);

        // Untitled credential-prompt-sized tool window (240x150) gets BOTH border AND badge.
        Assert.True(SandboxBorderManager.EvaluateBorderPolicy(
            exStyle: WsExToolWindow,
            left: 100,
            top: 100,
            right: 340,
            bottom: 250,
            virtualLeft: 0,
            virtualTop: 0,
            virtualRight: 1920,
            virtualBottom: 1080,
            dpi: 96,
            out _,
            out bool showBadgeDialog,
            out _));
        Assert.True(showBadgeDialog);

        // Normal application windows are accepted.
        Assert.True(SandboxBorderManager.EvaluateTrackableAppWindow(
            "Find and Replace (Remote)",
            WsExToolWindow,
            200,
            200,
            560,
            380));
        Assert.True(SandboxBorderManager.EvaluateTrackableAppWindow(
            "Sublime Text Setup (Remote)",
            0,
            100,
            100,
            740,
            580));

        // Virtual desktop normalization clamps to [1024..8192] and forces even RDP dimensions.
        Assert.Equal(new VirtualDesktopSize(3070, 1648), RailSessionManager.NormalizeVirtualDesktopSize(3070, 1648));
        Assert.Equal(new VirtualDesktopSize(3070, 1648), RailSessionManager.NormalizeVirtualDesktopSize(3071, 1649));
        Assert.Equal(new VirtualDesktopSize(1024, 1024), RailSessionManager.NormalizeVirtualDesktopSize(800, 600));
        Assert.Equal(new VirtualDesktopSize(8192, 8192), RailSessionManager.NormalizeVirtualDesktopSize(10000, 9000));

        VirtualDesktopSize liveSize = RailSessionManager.QueryVirtualDesktopSize();
        Assert.InRange(liveSize.Width, 1024, 8192);
        Assert.InRange(liveSize.Height, 1024, 8192);
        Assert.Equal(0, liveSize.Width % 2);
        Assert.Equal(0, liveSize.Height % 2);
    }

    [Fact]
    public async Task OutOfProcessRailWireProtocolAndWorkerCommandLineRoundTripOverAuthenticatedPipe()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // Worker AUMID isolates taskbar grouping from Sandvisor.DesktopApp.
        string workerAumid = ProcessAppUserModelId.BuildWorkerAppUserModelId("sbx review/lab");
        Assert.Equal("Sandvisor.RailWorker.sbx_review_lab", workerAumid);
        Assert.NotEqual(ProcessAppUserModelId.DesktopAppId, workerAumid);
        Assert.DoesNotContain(' ', workerAumid);

        string pipeName = OutOfProcessRailController.BuildWorkerPipeName();
        string[] workerArgs =
        [
            RailWorkerHost.WorkerFlag,
            RailWorkerHost.SandboxIdFlag,
            ReviewSandboxId,
            RailWorkerHost.PipeFlag,
            pipeName,
            RailWorkerHost.ParentPidFlag,
            "4242",
        ];

        Assert.True(RailWorkerHost.IsWorkerCommandLine(workerArgs));
        Assert.True(RailWorkerHost.TryParseCommandLine(workerArgs, out RailWorkerOptions parsed));
        Assert.Equal(ReviewSandboxId, parsed.SandboxId);
        Assert.Equal(pipeName, parsed.PipeName);
        Assert.Equal(4242, parsed.ParentProcessId);
        Assert.False(RailWorkerHost.IsWorkerCommandLine(["--attach", ReviewSandboxId]));
        Assert.False(RailWorkerHost.TryParseCommandLine([RailWorkerHost.WorkerFlag], out _));

        // Full-duplex SID-authenticated Named Pipe round-trip using source-generated RailWorkerJsonContext.
        var currentUserSid = new SecurityIdentifier(ProcessTokenHelper.GetCurrentUserSid());
        using NamedPipeServerStream serverPipe = PipeSecurityHelper.CreateAuthenticatedServerPipe(
            pipeName,
            currentUserSid,
            maxNumberOfServerInstances: 1);

        using var clientPipe = new NamedPipeClientStream(
            ".",
            pipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification);

        Task waitConnection = serverPipe.WaitForConnectionAsync(ct);
        await clientPipe.ConnectAsync(5000, ct);
        await waitConnection;

        CallerIdentityInfo caller = PipeSecurityHelper.VerifyClientCaller(serverPipe, currentUserSid);
        Assert.Equal(Environment.ProcessId, caller.ProcessId);

        var sandbox = new RunningSandboxInfo(
            SandboxId: ReviewSandboxId,
            ComputeSystemId: "vm-rail-proto",
            Name: "7-Zip Review Lab",
            LifecycleMode: LifecycleMode.Persistent,
            State: SandboxInstanceState.Running,
            ActiveWindowCount: 0,
            ActiveProcessCount: 1,
            LocalRdpTunnelPort: 54321,
            BorderAccentHex: "#0066CC",
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: "ZW5jcnlwdGVkLXNlY3JldA==",
            StartedAtUtc: DateTimeOffset.UtcNow);

        var initCmd = new RailWorkerCommand(
            CommandId: "cmd-init",
            Kind: RailWorkerCommandKinds.Init,
            Sandbox: sandbox,
            Redirection: new DeviceRedirectionSettings(Clipboard: ClipboardMode.HostToGuestOnly),
            Launch: new GuestLaunchDescriptor(ExecutablePath: @"C:\Setup\sublime_setup.exe"));

        var launchCmd = new RailWorkerCommand(
            CommandId: "cmd-launch",
            Kind: RailWorkerCommandKinds.Launch,
            Launch: new GuestLaunchDescriptor(FilePath: @"C:\Shared\readme.txt"));

        var borderCmd = new RailWorkerCommand(
            CommandId: "cmd-border",
            Kind: RailWorkerCommandKinds.UpdateBorder,
            BorderAccentHex: "#0F766E",
            SandboxLabel: "Updated Lab");

        var disconnectCmd = new RailWorkerCommand(
            CommandId: "cmd-disconnect",
            Kind: RailWorkerCommandKinds.Disconnect);

        await IpcFraming.SendAsync(serverPipe, initCmd, RailWorkerJsonContext.Default.RailWorkerCommand, ct);
        RailWorkerCommand? receivedInit = await IpcFraming.ReceiveAsync(clientPipe, RailWorkerJsonContext.Default.RailWorkerCommand, ct);
        Assert.NotNull(receivedInit);
        Assert.Equal(RailWorkerCommandKinds.Init, receivedInit.Kind);
        Assert.Equal(sandbox.ProtectedPasswordBase64, receivedInit.Sandbox?.ProtectedPasswordBase64);
        Assert.Equal(@"C:\Setup\sublime_setup.exe", receivedInit.Launch?.ExecutablePath);

        await IpcFraming.SendAsync(
            clientPipe,
            new RailWorkerEvent(RailWorkerEventKinds.CommandResult, ReviewSandboxId, CommandId: "cmd-init", Success: true),
            RailWorkerJsonContext.Default.RailWorkerEvent,
            ct);
        await IpcFraming.SendAsync(
            clientPipe,
            new RailWorkerEvent(RailWorkerEventKinds.WindowCountChanged, ReviewSandboxId, WindowCount: 2),
            RailWorkerJsonContext.Default.RailWorkerEvent,
            ct);

        RailWorkerEvent? initAck = await IpcFraming.ReceiveAsync(serverPipe, RailWorkerJsonContext.Default.RailWorkerEvent, ct);
        RailWorkerEvent? countEvt = await IpcFraming.ReceiveAsync(serverPipe, RailWorkerJsonContext.Default.RailWorkerEvent, ct);
        Assert.NotNull(initAck);
        Assert.True(initAck.Success);
        Assert.Equal("cmd-init", initAck.CommandId);
        Assert.NotNull(countEvt);
        Assert.Equal(RailWorkerEventKinds.WindowCountChanged, countEvt.Kind);
        Assert.Equal(2, countEvt.WindowCount);

        await IpcFraming.SendAsync(serverPipe, launchCmd, RailWorkerJsonContext.Default.RailWorkerCommand, ct);
        await IpcFraming.SendAsync(serverPipe, borderCmd, RailWorkerJsonContext.Default.RailWorkerCommand, ct);
        await IpcFraming.SendAsync(serverPipe, disconnectCmd, RailWorkerJsonContext.Default.RailWorkerCommand, ct);

        RailWorkerCommand? receivedLaunch = await IpcFraming.ReceiveAsync(clientPipe, RailWorkerJsonContext.Default.RailWorkerCommand, ct);
        RailWorkerCommand? receivedBorder = await IpcFraming.ReceiveAsync(clientPipe, RailWorkerJsonContext.Default.RailWorkerCommand, ct);
        RailWorkerCommand? receivedDisconnect = await IpcFraming.ReceiveAsync(clientPipe, RailWorkerJsonContext.Default.RailWorkerCommand, ct);

        Assert.Equal(@"C:\Shared\readme.txt", receivedLaunch?.Launch?.FilePath);
        Assert.Equal("#0F766E", receivedBorder?.BorderAccentHex);
        Assert.Equal("Updated Lab", receivedBorder?.SandboxLabel);
        Assert.Equal(RailWorkerCommandKinds.Disconnect, receivedDisconnect?.Kind);
    }

    [AvaloniaFact]
    public void SandboxBorderManagerIgnoresFirstLogonHelperConsolesWithoutBlockingUserApps()
    {
        // Guest-controlled titles can NEVER bypass isolation borders (F-02): logon helper consoles
        // are suppressed inside the guest baseline (GuestBackgroundOptimizationPolicy rev 3) rather
        // than via host title exemptions.
        Assert.True(GuestBackgroundOptimizationPolicy.CurrentBaselineRevision >= 3);
        Assert.True(GuestBackgroundOptimizationPolicy.IsBlockedRunEntry("rgnupdt", @"C:\Windows\System32\rgnupdt.exe"));
        Assert.True(GuestBackgroundOptimizationPolicy.IsBlockedRunEntry("tzsync", @"C:\Windows\System32\tzsync.exe"));

        Assert.Equal("Microsoft YaHei UI", SandboxBorderManager.ResolveFontFaceForLocale("zh-CN"));
        Assert.Equal("Microsoft JhengHei UI", SandboxBorderManager.ResolveFontFaceForLocale("zh-TW"));
        Assert.Equal("Yu Gothic UI", SandboxBorderManager.ResolveFontFaceForLocale("ja-JP"));
        Assert.Equal("Segoe UI", SandboxBorderManager.ResolveFontFaceForLocale("en-US"));

        Assert.True(SandboxBorderManager.EvaluateTrackableAppWindow(
            @"C:\Windows\System32\tzsync.exe",
            exStyle: 0,
            left: 100,
            top: 100,
            right: 900,
            bottom: 600));
        Assert.True(SandboxBorderManager.EvaluateTrackableAppWindow(
            "OOBEFodSetup.exe (Remote)",
            exStyle: 0,
            left: 100,
            top: 100,
            right: 900,
            bottom: 600));
        Assert.True(SandboxBorderManager.EvaluateTrackableAppWindow(
            "rufus-4.15.exe",
            exStyle: 0,
            left: 100,
            top: 100,
            right: 760,
            bottom: 580));
        Assert.True(SandboxBorderManager.EvaluateTrackableAppWindow(
            "Fake Bank - tzsync.exe",
            exStyle: 0,
            left: 100,
            top: 100,
            right: 760,
            bottom: 580));

        // Credential-prompt and tool windows are ALWAYS bordered regardless of title or size >= 24x24 DIP.
        const uint WsExToolWindow = 0x00000080u;
        const uint WsExNoActivate = 0x08000000u;
        Assert.True(SandboxBorderManager.EvaluateTrackableAppWindow(
            string.Empty,
            exStyle: 0,
            left: 100,
            top: 100,
            right: 280,
            bottom: 200));
        Assert.True(SandboxBorderManager.EvaluateTrackableAppWindow(
            string.Empty,
            exStyle: WsExToolWindow,
            left: 100,
            top: 100,
            right: 460,
            bottom: 320));
        Assert.True(SandboxBorderManager.EvaluateTrackableAppWindow(
            string.Empty,
            exStyle: WsExToolWindow,
            left: 100,
            top: 100,
            right: 320,
            bottom: 240));
        Assert.False(SandboxBorderManager.EvaluateTrackableAppWindow(
            string.Empty,
            exStyle: WsExToolWindow | WsExNoActivate,
            left: 100,
            top: 100,
            right: 140,
            bottom: 140));

        // D4: ProcessIconCache rejects forged pixel-bomb PNG headers before decoding while keeping valid icons.
        const string valid1x1PngBase64 =
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
        byte[] forgedBomb =
        [
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
            0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
            0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x80, 0x00,
            0x08, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        using var iconCache = new ProcessIconCache();
        iconCache.IngestIcons(new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [@"C:\Apps\bomb.exe"] = Convert.ToBase64String(forgedBomb),
            [@"C:\Apps\valid.exe"] = valid1x1PngBase64,
        });
        Assert.Null(iconCache.TryGet(@"C:\Apps\bomb.exe"));
        Assert.NotNull(iconCache.TryGet(@"C:\Apps\valid.exe"));
        Assert.Equal(1, iconCache.Count);
    }

    [Fact]
    public async Task SingleInstanceActivationServerBuffersColdStartActivationsUntilHandlerAttaches()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string sid = ProcessTokenHelper.GetCurrentUserSid();
        string pipeName = $"SandvisorColdStartTest_{Guid.NewGuid():N}";

        using var server = new SingleInstanceActivationServer(pipeName, new SecurityIdentifier(sid));

        // Forward two activation payloads BEFORE any handler is attached (simulating cold start).
        Assert.True(SingleInstanceActivationServer.TryForwardToExistingInstance(pipeName, ["--run-ephemeral", @"C:\temp\a.txt"]));
        Assert.True(SingleInstanceActivationServer.TryForwardToExistingInstance(pipeName, ["--run-ephemeral", @"C:\temp\b.txt"]));

        // Give the background listener loop a moment to receive and enqueue both frames.
        await Task.Delay(120, ct);

        List<IReadOnlyList<string>> received = [];
        var allDrained = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        server.AttachHandler(args =>
        {
            lock (received)
            {
                received.Add(args);
                if (received.Count >= 2)
                {
                    allDrained.TrySetResult(true);
                }
            }
        });

        await allDrained.Task.WaitAsync(TimeSpan.FromSeconds(3), ct);

        Assert.Equal(2, received.Count);
        Assert.Equal(@"C:\temp\a.txt", received[0][1]);
        Assert.Equal(@"C:\temp\b.txt", received[1][1]);
    }

    [Fact]
    public void Win32TrayStatusFlyoutRestartingSandboxRendersProposalCSpinningIconAndKeepsStopEnabled()
    {
        string previousLanguage = SandvisorLocalizer.ConfiguredLanguage;
        try
        {
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

            var restartingSnapshot = new TrayFlyoutSnapshot(
                IsServiceConnected: true,
                QuickLaunchStatus: TrayQuickLaunchStatus.Ready,
                CanQuickLaunchNew: true,
                IsLaunchingNewSandbox: false,
                ReadyUpdateVersion: null,
                RunningSandboxes:
                [
                    new TrayFlyoutSandboxItem(
                        SandboxId: "sb-reboot-persist",
                        Name: "7-Zip Review Lab",
                        LifecycleMode: LifecycleMode.Persistent,
                        State: SandboxInstanceState.Restarting,
                        NetworkMode: NetworkIsolationMode.InternetOnly,
                        ActiveWindowCount: 0,
                        CanSaveState: true,
                        HasGpuPv: false,
                        HasPlan9Device: false,
                        HasPendingHardwareRestart: false,
                        AgentHealth: GuestAgentHealth.Unresponsive),
                    new TrayFlyoutSandboxItem(
                        SandboxId: "sb-running-eph",
                        Name: "installer.exe",
                        LifecycleMode: LifecycleMode.Ephemeral,
                        State: SandboxInstanceState.Running,
                        NetworkMode: NetworkIsolationMode.AirGapped,
                        ActiveWindowCount: 1,
                        CanSaveState: false,
                        HasGpuPv: false,
                        HasPlan9Device: false,
                        HasPendingHardwareRestart: false,
                        AgentHealth: GuestAgentHealth.Healthy),
                ]);

            TrayFlyoutSandboxItem restartingItem = restartingSnapshot.RunningSandboxes[0];
            Assert.True(restartingItem.IsRestarting);
            Assert.False(restartingItem.IsBusy);
            Assert.False(restartingItem.IsAgentUnresponsive);
            Assert.False(restartingItem.CanOpenNewWindow);
            Assert.False(restartingItem.CanHibernate);
            Assert.False(restartingItem.CanRestart);
            Assert.True(restartingItem.CanStop);

            byte[] lightIdle = Win32TrayStatusFlyout.RenderSnapshotToBgra(
                restartingSnapshot,
                isDarkMode: false,
                dpi: 96,
                simulatedHoverRowIndex: -1,
                simulatedHoverActionOffset: -1,
                out int lw,
                out int lh,
                out IReadOnlyList<Win32TrayStatusFlyout.HitZoneSnapshot> idleZones);
            byte[] darkIdle = Win32TrayStatusFlyout.RenderSnapshotToBgra(
                restartingSnapshot,
                isDarkMode: true,
                dpi: 96,
                simulatedHoverRowIndex: -1,
                simulatedHoverActionOffset: -1,
                out int dw,
                out int dh,
                out _);
            byte[] lightHover = Win32TrayStatusFlyout.RenderSnapshotToBgra(
                restartingSnapshot,
                isDarkMode: false,
                dpi: 96,
                simulatedHoverRowIndex: 0,
                simulatedHoverActionOffset: 3,
                out int hw,
                out int hh,
                out IReadOnlyList<Win32TrayStatusFlyout.HitZoneSnapshot> hoverZones);

            Assert.Equal(304, lw);
            Assert.Equal(lw, dw);
            Assert.Equal(lh, dh);
            Assert.Equal(lh, hh);

            string expectedRestarting = global::Sandvisor.App.Localization.AppStrings.Get("Sandboxes.StatusRestarting");
            Assert.Contains(
                idleZones,
                z => z.Kind == "SandboxRow"
                    && z.SandboxId == "sb-reboot-persist"
                    && string.Equals(z.Tooltip, expectedRestarting, StringComparison.Ordinal));

            Dictionary<TraySandboxActionKind, Win32TrayStatusFlyout.HitZoneSnapshot> actions = hoverZones
                .Where(static z => z.Kind == "SandboxAction" && z.SandboxId == "sb-reboot-persist")
                .ToDictionary(static z => z.ActionKind);
            Assert.Equal(4, actions.Count);
            Assert.False(actions[TraySandboxActionKind.OpenNewWindow].Enabled);
            Assert.False(actions[TraySandboxActionKind.Hibernate].Enabled);
            Assert.False(actions[TraySandboxActionKind.Restart].Enabled);
            Assert.True(actions[TraySandboxActionKind.Stop].Enabled);
            Assert.Equal(expectedRestarting, actions[TraySandboxActionKind.OpenNewWindow].Tooltip);
            Assert.Equal(expectedRestarting, actions[TraySandboxActionKind.Hibernate].Tooltip);
            Assert.Equal(expectedRestarting, actions[TraySandboxActionKind.Restart].Tooltip);

            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                Directory.CreateDirectory(captureDir);
                WriteBgraPng(Path.Combine(captureDir, "reboot-tray-flyout-light.png"), lightIdle, lw, lh);
                WriteBgraPng(Path.Combine(captureDir, "reboot-tray-flyout-dark.png"), darkIdle, dw, dh);
                WriteBgraPng(Path.Combine(captureDir, "reboot-tray-flyout-hover-light.png"), lightHover, hw, hh);
            }
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(previousLanguage);
        }
    }

    [Fact]
    public async Task FocusGateSharedSectionEnforcesReadOnlyClientMappingMonotonicLeaseAndDisposeSafety()
    {
        string ownerSid = ProcessTokenHelper.GetCurrentUserSid();
        using FocusGateSharedSection server = FocusGateSharedSection.CreateServer(
            ownerSid,
            initialAlwaysKeepInBackground: false,
            initialLeaseExpiryTickCount64: 0,
            forceLocalNamespace: true);
        using FocusGateSharedSection client = FocusGateSharedSection.OpenReadOnly(
            server.SectionName,
            requirePrivilegedOwner: false);

        Assert.False(client.IsFocusGateActive());
        Assert.Equal(FocusGatePolicyFlags.None, client.ReadPolicyFlags());
        Assert.Equal(0L, client.ReadLeaseExpiryTickCount64());

        // Sliding lease activates immediately and monotonically refuses shorter durations.
        server.RefreshLease(TimeSpan.FromSeconds(60));
        Assert.True(client.IsFocusGateActive());
        long expiry60 = client.ReadLeaseExpiryTickCount64();
        Assert.True(unchecked(expiry60 - Environment.TickCount64) > 30_000L);

        server.RefreshLease(TimeSpan.FromSeconds(5));
        Assert.Equal(expiry60, client.ReadLeaseExpiryTickCount64());

        // AlwaysKeepInBackground toggles live across shared memory views.
        server.SetAlwaysKeepInBackground(true);
        Assert.True((client.ReadPolicyFlags() & FocusGatePolicyFlags.AlwaysKeepInBackground) != 0);
        Assert.True(client.IsFocusGateActive());

        server.SetAlwaysKeepInBackground(false);
        Assert.Equal(FocusGatePolicyFlags.None, client.ReadPolicyFlags());

        // Untrusted / malformed section names are rejected before OpenFileMappingW.
        Assert.Throws<ArgumentException>(() => FocusGateSharedSection.OpenReadOnly(@"Global\NotASandvisorSection"));
        Assert.Throws<ArgumentException>(() => FocusGateSharedSection.OpenReadOnly(@"Local\Sandvisor.FocusGate.bad/name"));
        Assert.Throws<ArgumentException>(() => FocusGateSharedSection.OpenReadOnly(@"..\Sandvisor.FocusGate.0123456789abcdef"));

        // Concurrent read + Dispose must never AV or throw ObjectDisposedException from IsFocusGateActive.
        using FocusGateSharedSection raceServer = FocusGateSharedSection.CreateServer(
            ownerSid,
            initialAlwaysKeepInBackground: true,
            initialLeaseExpiryTickCount64: Environment.TickCount64 + 30_000L,
            forceLocalNamespace: true);
        FocusGateSharedSection raceClient = FocusGateSharedSection.OpenReadOnly(
            raceServer.SectionName,
            requirePrivilegedOwner: false);
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var stopCts = new CancellationTokenSource();
        Task readerTask = Task.Run(() =>
        {
            while (!stopCts.IsCancellationRequested)
            {
                _ = raceClient.IsFocusGateActive();
            }
        }, ct);

        await Task.Delay(25, ct);
        raceClient.Dispose();
        await Task.Delay(25, ct);
        await stopCts.CancelAsync();
        await readerTask;
        Assert.False(raceClient.IsFocusGateActive());
    }

    [Fact]
    public async Task RailFocusGatePatchesMstscaxImportsRestoresPageProtectionAndBlocksStealOnRealHwnds()
    {
        string logDir = Path.Combine(_tempRoot, "focus-gate-logs");
        using var logger = new RollingDiagnosticLogger(logDir, "rail-focus-gate-test", debugEnabled: true);

        Exception? staException = null;
        RailFocusGateInstallResult? firstInstall = null;
        RailFocusGateInstallResult? secondInstall = null;
        bool hasAnyRwxPageInMstscax = false;
        bool foregroundUnchangedOnSetForeground = false;
        bool topmostRejectedAndForegroundUnchanged = false;
        bool maximizedFromHiddenNoSteal = false;
        bool maximizedFromNormalNoSteal = false;
        bool maximizedFromNormalMinimizedNoSteal = false;
        bool maximizedFromMaxMinimizedNoSteal = false;
        bool subclassAttached = false;
        bool humanIntentArmedAndCleared = false;
        bool wantsTopmostSyncedWhileInactive = false;
        bool wantsTopmostKeptBehindSuppressedSibling = false;
        string minToMaxDiag = string.Empty;

        string comCtlManifestPath = Path.Combine(_tempRoot, "comctl6-test.manifest");
        await File.WriteAllTextAsync(
            comCtlManifestPath,
            """
            <?xml version="1.0" encoding="utf-8"?>
            <assembly manifestVersion="1.0" xmlns="urn:schemas-microsoft-com:asm.v1">
              <dependency>
                <dependentAssembly>
                  <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*" />
                </dependentAssembly>
              </dependency>
            </assembly>
            """,
            TestContext.Current.CancellationToken);

        var staThread = new Thread(() =>
        {
            nint targetHwnd = nint.Zero;
            nint siblingTopmostHwnd = nint.Zero;
            nint hActCtx = new(-1);
            nint actCookie = nint.Zero;
            bool actCtxActivated = false;
            try
            {
                // Activate ComCtl32 v6 SxS context on the test STA thread (matching Sandvisor.App/app.manifest)
                // so real SetWindowSubclass + RailWindowSubclassProc + WM_WINDOWPOSCHANGING execute end-to-end.
                unsafe
                {
                    fixed (char* manifestPtr = comCtlManifestPath)
                    {
                        var actCtx = new FocusGateTestNative.ActCtxW
                        {
                            CbSize = sizeof(FocusGateTestNative.ActCtxW),
                            LpSource = manifestPtr,
                        };
                        hActCtx = FocusGateTestNative.CreateActCtxW(ref actCtx);
                        if (hActCtx != new nint(-1))
                        {
                            actCtxActivated = FocusGateTestNative.ActivateActCtx(hActCtx, out actCookie);
                        }
                    }
                }
                // 1. Load real inbox Windows 11 mstscax.dll via NativeHiddenRailHost and verify IAT patching + page protection.
                using (var host = new NativeHiddenRailHost(logger, "test-focus-gate"))
                {
                    host.Start();
                    firstInstall = RailFocusGate.InstallOnce(logger);
                    secondInstall = RailFocusGate.InstallOnce(logger);

                    nint mstscaxBase = FocusGateTestNative.GetModuleHandleW("mstscax.dll");
                    Assert.NotEqual(nint.Zero, mstscaxBase);

                    nuint cursor = (nuint)mstscaxBase;
                    for (int region = 0; region < 512; region++)
                    {
                        if (FocusGateTestNative.VirtualQuery(
                                (nint)cursor,
                                out FocusGateTestNative.MemoryBasicInformation mbi,
                                (nuint)Marshal.SizeOf<FocusGateTestNative.MemoryBasicInformation>()) == 0)
                        {
                            break;
                        }

                        if (mbi.AllocationBase != mstscaxBase)
                        {
                            break;
                        }

                        if ((mbi.Protect & 0xFFu) == FocusGateTestNative.PageExecuteReadWrite)
                        {
                            hasAnyRwxPageInMstscax = true;
                            break;
                        }

                        if (mbi.RegionSize == 0)
                        {
                            break;
                        }

                        cursor += mbi.RegionSize;
                    }
                }

                // 2. Drive real Win32 HWND gating operations while Focus Gate is armed.
                RailFocusGate.ClearIntentForTests();
                RailFocusGate.SetTestOverrideForTests(true);

                targetHwnd = FocusGateTestNative.CreateWindowExW(
                    dwExStyle: 0x0800_0000u, // WS_EX_NOACTIVATE initially so creating it never steals user focus
                    lpClassName: "STATIC",
                    lpWindowName: "SandvisorFocusGateTestWindow",
                    dwStyle: 0x00CF_0000u, // WS_OVERLAPPEDWINDOW (initially hidden)
                    x: 40,
                    y: 40,
                    nWidth: 420,
                    nHeight: 300,
                    hWndParent: nint.Zero,
                    hMenu: nint.Zero,
                    hInstance: nint.Zero,
                    lpParam: nint.Zero);
                Assert.NotEqual(nint.Zero, targetHwnd);

                // Remove initial WS_EX_NOACTIVATE so the window behaves like a real RAIL_WINDOW.
                _ = FocusGateTestNative.SetWindowLongPtrW(targetHwnd, GwlExStyle, nint.Zero);
                subclassAttached = RailFocusGate.AttachSubclassForTest(targetHwnd);

                // Verify subclass origin-verified human takeover arming (WM_MOUSEACTIVATE LBUTTONDOWN)
                // and instant clearing on WM_ACTIVATEAPP(FALSE).
                Assert.True(RailFocusGate.ShouldBlockActivation(targetHwnd));
                _ = FocusGateTestNative.SendMessageW(targetHwnd, 0x0021u, nint.Zero, new nint((0x0201 << 16) | 1)); // WM_MOUSEACTIVATE + WM_LBUTTONDOWN
                bool allowedAfterClick = !RailFocusGate.ShouldBlockActivation(targetHwnd);
                _ = FocusGateTestNative.SendMessageW(targetHwnd, 0x001Cu, nint.Zero, nint.Zero); // WM_ACTIVATEAPP(FALSE)
                bool blockedAfterAppDeactivate = RailFocusGate.ShouldBlockActivation(targetHwnd);
                humanIntentArmedAndCleared = allowedAfterClick && blockedAfterAppDeactivate;

                // SetForegroundWindow must be blocked cleanly without changing host foreground.
                nint fgBefore = FocusGateTestNative.GetForegroundWindow();
                int setFgRet = RailFocusGate.ApplyGatedSetForegroundWindowForTest(targetHwnd);
                nint fgAfter = FocusGateTestNative.GetForegroundWindow();
                foregroundUnchangedOnSetForeground = setFgRet != 0 && fgAfter != targetHwnd && fgAfter == fgBefore;

                // SetWindowPos(HWND_TOPMOST, SWP_SHOWWINDOW) must strip TOPMOST, inject SWP_NOACTIVATE, and never steal focus.
                _ = RailFocusGate.ApplyGatedSetWindowPosForTest(
                    targetHwnd,
                    insertAfter: new nint(-1), // HWND_TOPMOST
                    x: 50,
                    y: 50,
                    cx: 420,
                    cy: 300,
                    flags: 0x0040u); // SWP_SHOWWINDOW
                uint exAfterTopmost = unchecked((uint)FocusGateTestNative.GetWindowLongPtrW(targetHwnd, GwlExStyle).ToInt64());
                topmostRejectedAndForegroundUnchanged =
                    (exAfterTopmost & WsExTopmost) == 0
                    && FocusGateTestNative.GetForegroundWindow() != targetHwnd;

                // Round 1 regression guard: WantsTopmost set while gated must clear when demoted while Focus Gate is OFF.
                bool wantedTopmostWhileGated = RailFocusGate.GetWantsTopmostForTest(targetHwnd);
                RailFocusGate.SetTestOverrideForTests(false);
                _ = RailFocusGate.ApplyGatedSetWindowPosForTest(
                    targetHwnd,
                    insertAfter: new nint(-2), // HWND_NOTOPMOST
                    x: 50,
                    y: 50,
                    cx: 420,
                    cy: 300,
                    flags: 0x0013u); // SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE
                bool clearedWhileInactive = !RailFocusGate.GetWantsTopmostForTest(targetHwnd);
                RailFocusGate.SetTestOverrideForTests(true);
                wantsTopmostSyncedWhileInactive = wantedTopmostWhileGated && clearedWhileInactive;

                // Round 2 regression guard: Ordering a topmost RAIL window behind another Focus-Gate-suppressed
                // topmost RAIL sibling must NOT clear WantsTopmost even though the sibling's WS_EX_TOPMOST was stripped.
                siblingTopmostHwnd = FocusGateTestNative.CreateWindowExW(
                    dwExStyle: 0x0800_0000u,
                    lpClassName: "STATIC",
                    lpWindowName: "SandvisorFocusGateSiblingTopmost",
                    dwStyle: 0x00CF_0000u,
                    x: 60,
                    y: 60,
                    nWidth: 200,
                    nHeight: 150,
                    hWndParent: nint.Zero,
                    hMenu: nint.Zero,
                    hInstance: nint.Zero,
                    lpParam: nint.Zero);
                Assert.NotEqual(nint.Zero, siblingTopmostHwnd);
                _ = FocusGateTestNative.SetWindowLongPtrW(siblingTopmostHwnd, GwlExStyle, nint.Zero);
                Assert.True(RailFocusGate.AttachSubclassForTest(siblingTopmostHwnd));
                _ = RailFocusGate.ApplyGatedSetWindowPosForTest(
                    siblingTopmostHwnd,
                    insertAfter: new nint(-1), // HWND_TOPMOST
                    x: 60,
                    y: 60,
                    cx: 200,
                    cy: 150,
                    flags: 0x0013u);
                _ = RailFocusGate.ApplyGatedSetWindowPosForTest(
                    targetHwnd,
                    insertAfter: new nint(-1), // HWND_TOPMOST
                    x: 50,
                    y: 50,
                    cx: 420,
                    cy: 300,
                    flags: 0x0013u);
                _ = RailFocusGate.ApplyGatedSetWindowPosForTest(
                    targetHwnd,
                    insertAfter: siblingTopmostHwnd,
                    x: 50,
                    y: 50,
                    cx: 420,
                    cy: 300,
                    flags: 0x0013u);
                wantsTopmostKeptBehindSuppressedSibling =
                    RailFocusGate.GetWantsTopmostForTest(siblingTopmostHwnd)
                    && RailFocusGate.GetWantsTopmostForTest(targetHwnd);
                _ = RailFocusGate.ApplyGatedSetWindowPosForTest(
                    targetHwnd,
                    insertAfter: new nint(-2), // restore non-topmost for subsequent maximize tests
                    x: 50,
                    y: 50,
                    cx: 420,
                    cy: 300,
                    flags: 0x0013u);

                // 4-transition non-activating SW_SHOWMAXIMIZED verification:
                // Hidden -> Max, Normal -> Max, Normal -> Min -> Max, and Max -> Min (WPF_RESTORETOMAXIMIZED) -> Max.
                _ = FocusGateTestNative.ShowWindow(targetHwnd, 0); // SW_HIDE
                _ = RailFocusGate.ApplyGatedShowWindowForTest(targetHwnd, 3); // SW_SHOWMAXIMIZED
                maximizedFromHiddenNoSteal =
                    FocusGateTestNative.IsZoomed(targetHwnd)
                    && FocusGateTestNative.GetForegroundWindow() != targetHwnd;

                _ = FocusGateTestNative.ShowWindow(targetHwnd, 4); // SW_SHOWNOACTIVATE (normal)
                _ = RailFocusGate.ApplyGatedShowWindowForTest(targetHwnd, 6); // SW_MINIMIZE from Normal (wp.flags=0)
                Assert.True(FocusGateTestNative.IsIconic(targetHwnd));
                _ = RailFocusGate.ApplyGatedShowWindowForTest(targetHwnd, 3); // SW_SHOWMAXIMIZED
                maximizedFromNormalMinimizedNoSteal =
                    FocusGateTestNative.IsZoomed(targetHwnd)
                    && FocusGateTestNative.GetForegroundWindow() != targetHwnd;

                _ = FocusGateTestNative.ShowWindow(targetHwnd, 4); // SW_SHOWNOACTIVATE (normal)
                _ = RailFocusGate.ApplyGatedShowWindowForTest(targetHwnd, 3); // SW_SHOWMAXIMIZED
                maximizedFromNormalNoSteal =
                    FocusGateTestNative.IsZoomed(targetHwnd)
                    && FocusGateTestNative.GetForegroundWindow() != targetHwnd;

                _ = RailFocusGate.ApplyGatedShowWindowForTest(targetHwnd, 6); // SW_MINIMIZE from Maximized (WPF_RESTORETOMAXIMIZED)
                Assert.True(FocusGateTestNative.IsIconic(targetHwnd));
                _ = RailFocusGate.ApplyGatedShowWindowForTest(targetHwnd, 3); // SW_SHOWMAXIMIZED
                bool minMaxZoomed = FocusGateTestNative.IsZoomed(targetHwnd);
                bool minMaxIconic = FocusGateTestNative.IsIconic(targetHwnd);
                nint minMaxFg = FocusGateTestNative.GetForegroundWindow();
                minToMaxDiag = $"zoomed={minMaxZoomed} iconic={minMaxIconic} fgSameAsTarget={minMaxFg == targetHwnd} target=0x{targetHwnd:X} fg=0x{minMaxFg:X}";
                maximizedFromMaxMinimizedNoSteal = minMaxZoomed && minMaxFg != targetHwnd;
            }
            catch (Exception ex)
            {
                staException = ex;
            }
            finally
            {
                RailFocusGate.SetTestOverrideForTests(null);
                RailFocusGate.ClearIntentForTests();
                if (siblingTopmostHwnd != nint.Zero)
                {
                    _ = FocusGateTestNative.DestroyWindow(siblingTopmostHwnd);
                }

                if (targetHwnd != nint.Zero)
                {
                    _ = FocusGateTestNative.DestroyWindow(targetHwnd);
                }

                if (actCtxActivated)
                {
                    _ = FocusGateTestNative.DeactivateActCtx(0u, actCookie);
                }

                if (hActCtx != new nint(-1))
                {
                    FocusGateTestNative.ReleaseActCtx(hActCtx);
                }
            }
        })
        {
            IsBackground = true,
            Name = "Sandvisor.RailFocusGate.TestSta",
        };
        staThread.SetApartmentState(ApartmentState.STA);
        staThread.Start();

        bool exited = await Task.Run(() => staThread.Join(TimeSpan.FromSeconds(15)), TestContext.Current.CancellationToken);
        Assert.True(exited, "STA thread running RailFocusGate integration test did not finish within timeout.");
        Assert.Null(staException);

        Assert.NotNull(firstInstall);
        Assert.True(firstInstall.Value.ModuleFound, "mstscax.dll must be loaded after NativeHiddenRailHost.Start().");
        Assert.Empty(firstInstall.Value.MissingCoreSymbols);
        Assert.True(firstInstall.Value.PatchedSlotCount >= 6);
        Assert.Equal(firstInstall.Value.PatchedSlotCount, secondInstall?.PatchedSlotCount);
        Assert.False(hasAnyRwxPageInMstscax, "IAT patching must never leave PAGE_EXECUTE_READWRITE pages in mstscax.dll.");
        Assert.True(subclassAttached, "ComCtl32 v6 SetWindowSubclass must attach RailWindowSubclassProc cleanly.");
        Assert.True(humanIntentArmedAndCleared, "WM_MOUSEACTIVATE button-down must arm human takeover intent and WM_ACTIVATEAPP(FALSE) must clear it immediately.");
        Assert.True(foregroundUnchangedOnSetForeground, "Gated SetForegroundWindow must not steal host foreground.");
        Assert.True(topmostRejectedAndForegroundUnchanged, "Gated SetWindowPos(HWND_TOPMOST) must reject TOPMOST promotion and preserve foreground.");
        Assert.True(wantsTopmostSyncedWhileInactive, "WantsTopmost must track HWND_NOTOPMOST demotions even while Focus Gate is inactive.");
        Assert.True(wantsTopmostKeptBehindSuppressedSibling, "Ordering a topmost RAIL window behind another Focus-Gate-suppressed topmost RAIL sibling must retain WantsTopmost.");
        Assert.True(maximizedFromHiddenNoSteal, "Hidden -> SW_SHOWMAXIMIZED must set IsZoomed without stealing foreground.");
        Assert.True(maximizedFromNormalNoSteal, "Normal -> SW_SHOWMAXIMIZED must set IsZoomed without stealing foreground.");
        Assert.True(maximizedFromNormalMinimizedNoSteal, "Normal -> Minimized -> SW_SHOWMAXIMIZED must set IsZoomed without stealing foreground.");
        Assert.True(maximizedFromMaxMinimizedNoSteal, $"Maximized -> Minimized -> SW_SHOWMAXIMIZED must set IsZoomed without stealing foreground ({minToMaxDiag}).");
    }

    [Fact]
    public void TrayDaemonHostBackgroundAttachParserHandlesSilentAttachWithoutUiEscalation()
    {
        Assert.True(TrayDaemonHost.TryExtractBackgroundAttachCommand(["--attach", "sbx-bg-1", "--background"], out string? parsed1));
        Assert.Equal("sbx-bg-1", parsed1);

        Assert.True(TrayDaemonHost.TryExtractBackgroundAttachCommand(["--background", "--attach", "eph-99"], out string? parsed2));
        Assert.Equal("eph-99", parsed2);

        // Regular --attach without --background still escalates to UI.
        Assert.False(TrayDaemonHost.TryExtractBackgroundAttachCommand(["--attach", "sbx-bg-1"], out _));
        // Unexpected extra arguments or missing ID must not be misrouted.
        Assert.False(TrayDaemonHost.TryExtractBackgroundAttachCommand(["--attach", "--background"], out _));
        Assert.False(TrayDaemonHost.TryExtractBackgroundAttachCommand(["--attach", "sbx-bg-1", "--background", "--choose"], out _));
        Assert.False(TrayDaemonHost.TryExtractBackgroundAttachCommand(["--background"], out _));
    }

    private static partial class FocusGateTestNative
    {
        public const uint PageExecuteReadWrite = 0x40u;

        [StructLayout(LayoutKind.Sequential)]
        public struct MemoryBasicInformation
        {
            public nint BaseAddress;
            public nint AllocationBase;
            public uint AllocationProtect;
            public ushort PartitionId;
            public nuint RegionSize;
            public uint State;
            public uint Protect;
            public uint Type;
        }

        [StructLayout(LayoutKind.Sequential)]
        public unsafe struct ActCtxW
        {
            public int CbSize;
            public uint DwFlags;
            public char* LpSource;
            public ushort WProcessorArchitecture;
            public ushort WLangId;
            public char* LpAssemblyDirectory;
            public char* LpResourceName;
            public char* LpApplicationName;
            public nint HModule;
        }

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static partial nint CreateActCtxW(ref ActCtxW pActCtx);

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static partial bool ActivateActCtx(nint hActCtx, out nint lpCookie);

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static partial bool DeactivateActCtx(uint dwFlags, nint ulCookie);

        [LibraryImport("kernel32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static partial void ReleaseActCtx(nint hActCtx);

        [LibraryImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static partial nint SendMessageW(nint hWnd, uint msg, nint wParam, nint lParam);

        [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static partial nint GetModuleHandleW(string lpModuleName);

        [LibraryImport("kernel32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static partial nuint VirtualQuery(nint lpAddress, out MemoryBasicInformation lpBuffer, nuint dwLength);

        [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static partial nint CreateWindowExW(
            uint dwExStyle,
            string lpClassName,
            string lpWindowName,
            uint dwStyle,
            int x,
            int y,
            int nWidth,
            int nHeight,
            nint hWndParent,
            nint hMenu,
            nint hInstance,
            nint lpParam);

        [LibraryImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static partial bool DestroyWindow(nint hWnd);

        [LibraryImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static partial nint GetForegroundWindow();

        [LibraryImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static partial bool ShowWindow(nint hWnd, int nCmdShow);

        [LibraryImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static partial bool IsZoomed(nint hWnd);

        [LibraryImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static partial bool IsIconic(nint hWnd);

        [LibraryImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static partial nint GetWindowLongPtrW(nint hWnd, int nIndex);

        [LibraryImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static partial nint SetWindowLongPtrW(nint hWnd, int nIndex, nint dwNewLong);
    }
}
