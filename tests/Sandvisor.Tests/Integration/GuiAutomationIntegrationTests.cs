using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Principal;
using System.Text.Json;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.GuestAgent;
using Sandvisor.GuestAgent.Gui;
using Sandvisor.GuestAgent.Services;
using Sandvisor.Service.Ipc;
using Sandvisor.Service.Orchestration;
using Sandvisor.Tests.Helpers;
using Xunit;
using CliProgram = Sandvisor.Cli.Program;

namespace Sandvisor.Tests.Integration;

public sealed class GuiAutomationIntegrationTests : IAsyncDisposable
{
    private readonly string _tempRoot;

    public GuiAutomationIntegrationTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorGuiTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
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

    [Fact]
    public void GeometryNormalizationKeyParsingAndJpegHeaderValidationEnforceBounds()
    {
        // Multi-monitor virtual desktop with negative left origin (-1920..+1919, height 1080).
        // Windows SendInput maps [0..65535] back via floor(norm * dim / 65536) + origin.
        var virtualScreen = new GuiRect(-1920, 0, 3840, 1080);
        int[] testXs = [-1920, -1, 0, 1919];
        int[] testYs = [0, 540, 1079];
        for (int ix = 0; ix < testXs.Length; ix++)
        {
            for (int iy = 0; iy < testYs.Length; iy++)
            {
                GuiPoint norm = GuestGuiGeometry.NormalizeVirtualDesktopCoordinate(testXs[ix], testYs[iy], virtualScreen);
                Assert.InRange(norm.X, 0, GuestGuiGeometry.MaxVirtualCoordinate);
                Assert.InRange(norm.Y, 0, GuestGuiGeometry.MaxVirtualCoordinate);

                int roundTripX = virtualScreen.X + (int)Math.Floor((norm.X * (double)virtualScreen.Width) / 65536.0);
                int roundTripY = virtualScreen.Y + (int)Math.Floor((norm.Y * (double)virtualScreen.Height) / 65536.0);
                Assert.Equal(testXs[ix], roundTripX);
                Assert.Equal(testYs[iy], roundTripY);
            }
        }

        // Window union rect clamps to virtual screen bounds.
        GuiRect? union = GuestGuiGeometry.ComputeWindowUnionRect(
            [new GuiRect(-2100, -50, 400, 300), new GuiRect(100, 200, 500, 400)],
            virtualScreen);
        Assert.NotNull(union);
        Assert.Equal(-1920, union.Value.X);
        Assert.Equal(0, union.Value.Y);
        Assert.Equal(2520, union.Value.Width);
        Assert.Equal(600, union.Value.Height);

        // Key combo parsing.
        Assert.True(GuestGuiGeometry.TryParseKeyCombo("ctrl+shift+s", out ParsedKeyCombo chord, out _));
        Assert.Equal(2, chord.Modifiers.Count);
        Assert.Equal((ushort)'S', chord.PrimaryKey);

        Assert.True(GuestGuiGeometry.TryParseKeyCombo("alt+f4", out ParsedKeyCombo altF4, out _));
        Assert.Single(altF4.Modifiers);
        Assert.Equal((ushort)0x73, altF4.PrimaryKey);

        Assert.False(GuestGuiGeometry.TryParseKeyCombo("ctrl+unknownkey123", out _, out _));
        Assert.False(GuestGuiGeometry.TryParseKeyCombo("ctrl+ctrl", out _, out _));
        Assert.False(GuestGuiGeometry.TryParseKeyCombo("", out _, out _));

        // WIC PNG & JPEG encoding + header validator bounds.
        byte[] bgra = CreateColorfulBgra(160, 96);
        Assert.False(GuestGuiCaptureEngine.IsMostlyBlackBgra(bgra));
        Assert.True(GuestGuiCaptureEngine.IsMostlyBlackBgra(new byte[160 * 96 * 4]));

        byte[] pngBytes = GuestGuiCaptureEngine.EncodeBgraWithWic(bgra, 160, 96, 80, 48, asJpeg: false, jpegQuality: 85);
        Assert.True(PngHeaderValidator.TryReadValidatedDimensions(pngBytes, out int pngW, out int pngH, maxBytes: 8 * 1024 * 1024, maxDimension: 8192));
        Assert.Equal(80, pngW);
        Assert.Equal(48, pngH);

        byte[] jpegBytes = GuestGuiCaptureEngine.EncodeBgraWithWic(bgra, 160, 96, 80, 48, asJpeg: true, jpegQuality: 85);
        Assert.True(PngHeaderValidator.TryReadValidatedJpegDimensions(jpegBytes, out int jpgW, out int jpgH));
        Assert.Equal(80, jpgW);
        Assert.Equal(48, jpgH);

        // Reject truncated/forged JPEG and pixel-bomb JPEG (>8192px).
        Assert.False(PngHeaderValidator.TryReadValidatedJpegDimensions(jpegBytes.AsSpan(0, 10), out _, out _));
        byte[] forgedBombJpeg =
        [
            0xFF, 0xD8, // SOI
            0xFF, 0xC0, // SOF0
            0x00, 0x11, // length 17
            0x08,       // precision
            0x40, 0x00, // height = 16384 (> 8192)
            0x40, 0x00, // width = 16384 (> 8192)
            0x03, 0x01, 0x11, 0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01,
            0xFF, 0xD9, // EOI
        ];
        Assert.False(PngHeaderValidator.TryReadValidatedJpegDimensions(forgedBombJpeg, out _, out _));

        // Reject malformed JPEG marker bytes (0x00 / 0xD8) and truncated SOF component count.
        byte[] malformedMarkerJpeg = [0xFF, 0xD8, 0xFF, 0x00, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x10, 0x00, 0x10, 0x01, 0x01, 0x11, 0x00, 0xFF, 0xD9];
        Assert.False(PngHeaderValidator.TryReadValidatedJpegDimensions(malformedMarkerJpeg, out _, out _));
    }

    [Fact]
    public void LiveWindows11CsWin32UiaAndSetOfMarksCaptureWorkWithSnapshotRingEviction()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        _ = GuestGuiWindowManager.EnsurePerMonitorV2DpiAwareness();
        GuiRect virtualScreen = GuestGuiWindowManager.GetVirtualScreenRect();
        Assert.True(virtualScreen.Width > 0 && virtualScreen.Height > 0);

        // Real STA COM CUIAutomation8 / IUIAutomation2 initialization via CsWin32.
        using var uiaEngine = new GuestGuiUiaEngine();

        // Take 5 snapshots to verify monotonic IDs and 4-slot ring eviction -> StaleElementRef.
        UiaSnapshotResult first = uiaEngine.TakeSnapshot(targetHwnd: null, maxDepth: 2, maxNodes: 20, ct);
        Assert.Equal("snap-1", first.SnapshotId);

        for (int i = 0; i < 4; i++)
        {
            _ = uiaEngine.TakeSnapshot(targetHwnd: null, maxDepth: 1, maxNodes: 5, ct);
        }

        // snap-1 must now be evicted from the 4-slot ring buffer.
        UiaActionOutcome staleOutcome = uiaEngine.ExecuteElementClick(
            snapshotId: "snap-1",
            elementRef: "e1",
            button: GuiMouseButtons.Left,
            doubleClick: false,
            method: GuiInputMethods.Auto,
            cancellationToken: ct);
        Assert.False(staleOutcome.Success);
        Assert.Equal(IpcErrorCodes.StaleElementRef, staleOutcome.ErrorCode);

        // Set-of-Marks drawing modifies BGRA buffer deterministically and encodes cleanly via WIC.
        byte[] bgra = CreateColorfulBgra(120, 80);
        byte[] before = [.. bgra];
        var fakeElem = new GuiElementNode(
            Ref: "e1",
            ControlType: "Button",
            Name: "Save",
            AutomationId: "btnSave",
            ClassName: "Button",
            Rect: new GuiRect(10, 10, 60, 28),
            Enabled: true,
            Focusable: true);
        GuestGuiCaptureEngine.DrawSetOfMarksAnnotations(bgra, 120, 80, originX: 0, originY: 0, [fakeElem]);
        Assert.NotEqual(before, bgra);

        byte[] annotatedPng = GuestGuiCaptureEngine.EncodeBgraWithWic(bgra, 120, 80, 120, 80, asJpeg: false, jpegQuality: 85);
        Assert.True(PngHeaderValidator.TryReadValidatedDimensions(annotatedPng, out int w, out int h, maxBytes: 8 * 1024 * 1024, maxDimension: 8192));
        Assert.Equal(120, w);
        Assert.Equal(80, h);
    }

    [Fact]
    public async Task GuestControlServerEnforcesKvmAuthLeaseKeepAliveTtlAndPrepareForSaveState()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        var sessionKeyStore = new GuestSessionKeyStore(
            serviceName: $"TestGuiSvc_{Guid.NewGuid():N}",
            enableVolatileRegistryPersistence: false,
            requireAuthenticatedChannelsForVpnAndRdp: true);

        string railPipeName = $"Sandvisor.TestRail.{Guid.NewGuid():N}";
        var listener = new TcpListener(IPAddress.Loopback, 0);
        await using GuestControlServer server = GuestControlServer.CreateForGuiAutomationTests(
            listener,
            sessionDiscoveryOverride: () => new ActiveInteractiveSessionInfo(2u, GuiSessionTypes.Rail),
            helperDispatchOverride: static (req, _) => Task.FromResult(new GuiHelperResponse(
                req.RequestId,
                Success: true,
                Result: new GuiCommandResponse(
                    SandboxId: req.Command.SandboxId,
                    SandboxName: string.Empty,
                    Action: req.Command.Action,
                    SessionState: "active",
                    SessionId: req.SessionId,
                    SessionType: req.SessionType,
                    ElevatedHelper: false))),
            leaseTtlOverride: TimeSpan.FromMilliseconds(450),
            sessionKeyStore: sessionKeyStore,
            railTrackerPipeName: railPipeName);

        server.Start();
        int port = server.LocalListenPort!.Value;

        var vmId = Guid.NewGuid();
        var client = new GuestControlClient(
            logger: null,
            customStreamConnector: async (_, token) =>
            {
                var tcp = new TcpClient { NoDelay = true };
                await tcp.ConnectAsync(IPAddress.Loopback, port, token).ConfigureAwait(false);
                return tcp.GetStream();
            });

        // 1. Ping advertises SupportsGuiAutomation=true.
        GuestAgentIdentity identity = await client.PingIdentityAsync(vmId, ct);
        Assert.True(identity.Ready);
        Assert.True(identity.SupportsGuiAutomation);

        // 2. Unauthenticated GuiCommand and PrepareForSaveState MUST be rejected with AccessDenied.
        GuestControlResponse unauthGui = await client.SendRequestAsync(
            vmId,
            new GuestControlRequest(
                Guid.NewGuid().ToString("N"),
                GuestControlCommands.GuiCommand,
                GuiCommand: new GuiCommandRequest("sbx-1", GuiActions.Status)),
            TimeSpan.FromSeconds(5),
            ct);
        Assert.False(unauthGui.Success);
        Assert.Equal(IpcErrorCodes.AccessDenied, unauthGui.ErrorCode);

        GuestControlResponse unauthSave = await client.SendRequestAsync(
            vmId,
            new GuestControlRequest(Guid.NewGuid().ToString("N"), GuestControlCommands.PrepareForSaveState),
            TimeSpan.FromSeconds(5),
            ct);
        Assert.False(unauthSave.Success);
        Assert.Equal(IpcErrorCodes.AccessDenied, unauthSave.ErrorCode);

        // 3. Bootstrap K_vm; authenticated GuiCommand succeeds and activates RailTracker AutomationKeepAlive.
        byte[]? key = await client.TryBootstrapSessionKeyAsync(vmId, ct);
        Assert.NotNull(key);

        GuestControlResponse authGui = await client.SendGuiCommandAsync(
            vmId,
            new GuiCommandRequest("sbx-1", GuiActions.Status),
            TimeSpan.FromSeconds(5),
            ct);
        Assert.True(authGui.Success, authGui.ErrorMessage);
        Assert.Equal("active", authGui.GuiResult?.SessionState);
        Assert.Equal(GuiSessionTypes.Rail, authGui.GuiResult?.SessionType);

        // Verify RailTrackerAck reports AutomationKeepAlive == true while lease is active.
        RailTrackerAck activeAck = await SendRailTrackerMessageAsync(railPipeName, ct);
        Assert.True(activeAck.Success);
        Assert.True(activeAck.AutomationKeepAlive);

        // Wait past the 450ms sliding lease TTL and verify AutomationKeepAlive flips back to false.
        await Task.Delay(TimeSpan.FromMilliseconds(700), ct);
        RailTrackerAck expiredAck = await SendRailTrackerMessageAsync(railPipeName, ct);
        Assert.True(expiredAck.Success);
        Assert.False(expiredAck.AutomationKeepAlive);

        // 4. PrepareForSaveState succeeds over authenticated channel.
        bool prepared = await client.TryPrepareGuestForSaveStateAsync(vmId, TimeSpan.FromSeconds(5), ct);
        Assert.True(prepared);
    }

    [Fact]
    public async Task MultiSandboxCliToServiceToGuestEndToEndGuardsAndScreenshotWrite()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string dataRoot = Path.Combine(_tempRoot, "data-root");
        Directory.CreateDirectory(dataRoot);
        string pipeName = $"Sandvisor.GuiTest.{Guid.NewGuid():N}";

        byte[] validPng = GuestGuiCaptureEngine.EncodeBgraWithWic(
            CreateColorfulBgra(64, 48),
            64,
            48,
            64,
            48,
            asJpeg: false,
            jpegQuality: 85);
        string validPngBase64 = Convert.ToBase64String(validPng);

        // Two isolated mock VMs: VM-A (Bidirectional clipboard) and VM-B (Disabled clipboard).
        Guid vmAId = Guid.NewGuid();
        Guid vmBId = Guid.NewGuid();
        int waitProbeAttemptsB = 0;
        var dispatchedToVmA = new ConcurrentBag<string>();
        bool emitCorruptPngFromB = false;

        var listenerA = new TcpListener(IPAddress.Loopback, 0);
        var listenerB = new TcpListener(IPAddress.Loopback, 0);
        var keyStoreA = new GuestSessionKeyStore("TestSvcA", false, true);
        var keyStoreB = new GuestSessionKeyStore("TestSvcB", false, true);

        await using GuestControlServer guestA = GuestControlServer.CreateForGuiAutomationTests(
            listenerA,
            sessionDiscoveryOverride: () => new ActiveInteractiveSessionInfo(2u, GuiSessionTypes.Rail),
            helperDispatchOverride: (req, _) =>
            {
                dispatchedToVmA.Add(req.Command.Action);
                return Task.FromResult(BuildTestHelperResponse(req, "Notepad - Sandbox A", validPngBase64, validPng.Length, false));
            },
            sessionKeyStore: keyStoreA);

        await using GuestControlServer guestB = GuestControlServer.CreateForGuiAutomationTests(
            listenerB,
            sessionDiscoveryOverride: () => new ActiveInteractiveSessionInfo(3u, GuiSessionTypes.Rail),
            helperDispatchOverride: (req, _) =>
            {
                if (req.Command.Action == GuiActions.WaitProbe)
                {
                    int attempt = Interlocked.Increment(ref waitProbeAttemptsB);
                    bool matched = attempt >= 2;
                    return Task.FromResult(new GuiHelperResponse(
                        req.RequestId,
                        Success: true,
                        Result: new GuiCommandResponse(
                            SandboxId: req.Command.SandboxId,
                            SandboxName: string.Empty,
                            Action: GuiActions.WaitProbe,
                            SessionState: "active",
                            SessionId: 3,
                            SessionType: GuiSessionTypes.Rail,
                            Matched: matched,
                            MatchedWindow: matched
                                ? new GuiWindowInfo(0x2002, 4321, "target.exe", "TargetReady Dialog", "Window", new GuiRect(10, 10, 400, 300), false, true, 0)
                                : null)));
                }

                return Task.FromResult(BuildTestHelperResponse(req, "Calculator - Sandbox B", validPngBase64, validPng.Length, emitCorruptPngFromB));
            },
            sessionKeyStore: keyStoreB);

        guestA.Start();
        guestB.Start();
        int portA = guestA.LocalListenPort!.Value;
        int portB = guestB.LocalListenPort!.Value;

        var guestControlClient = new GuestControlClient(
            logger: null,
            customStreamConnector: async (vmId, token) =>
            {
                int targetPort = vmId == vmAId ? portA : portB;
                var tcp = new TcpClient { NoDelay = true };
                await tcp.ConnectAsync(IPAddress.Loopback, targetPort, token).ConfigureAwait(false);
                return tcp.GetStream();
            });

        var configStore = new SandvisorConfigStore(dataRoot);
        var vhdxManager = new VhdxManager();
        var baseImageBuilder = new BaseImageBuilder(vhdxManager);
        var hcsComputeManager = new HcsComputeManager();
        var hcnNetworkManager = new HcnNetworkManager();
        var warmStandbyPool = new WarmStandbyPool(configStore, hcsComputeManager, hcnNetworkManager, vhdxManager);

        await using var orchestrator = new SandboxOrchestrator(
            configStore,
            hcsComputeManager,
            hcnNetworkManager,
            vhdxManager,
            baseImageBuilder,
            warmStandbyPool,
            templateProvisioningHook: null,
            ownsDependencies: true,
            hostPrerequisiteProbe: FakeHostPrerequisiteProbe.CreateReady(),
            guestControlClient: guestControlClient);
        await orchestrator.InitializeAsync(ct);

        string ownerSid = ProcessTokenHelper.GetCurrentUserSid();
        await using var rdpA = new LoopbackHvSocketTunnel(static _ => Task.FromResult<Stream>(new MemoryStream()), authorizedUserSid: ownerSid);
        await using var rdpB = new LoopbackHvSocketTunnel(static _ => Task.FromResult<Stream>(new MemoryStream()), authorizedUserSid: ownerSid);
        await using var rdpMaint = new LoopbackHvSocketTunnel(static _ => Task.FromResult<Stream>(new MemoryStream()), authorizedUserSid: ownerSid);

        var templateA = new SoftwareTemplateRecord(
            Id: "tpl-1",
            Name: "Test Template",
            Description: "GUI automation test template",
            BaseImageId: "base-1",
            VhdxPath: Path.Combine(_tempRoot, "tpl.vhdx"),
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: DateTimeOffset.UtcNow,
            UpdatedAtUtc: DateTimeOffset.UtcNow,
            GuestAgentExecutablePath: @"C:\ProgramData\Microsoft\Windows\SysCache\sysdisp.exe");

        var sessionA = new ActiveSandboxSession(
            sandboxId: "sbx-gui-a",
            computeSystemId: "cs-a",
            runtimeVmId: vmAId,
            name: "Sandbox-A",
            templateId: "tpl-1",
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: Path.Combine(_tempRoot, "a.vhdx"),
            vmgsPath: Path.Combine(_tempRoot, "a.vmgs"),
            systemHandle: new SafeHcsSystemHandle(),
            rdpTunnel: rdpA,
            networkEndpoint: null,
            effectiveNetwork: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            borderAccentHex: "#0078D4",
            guestUsername: "sandbox",
            protectedPasswordBase64: string.Empty,
            ownerSid: ownerSid,
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false,
            canSaveVmState: false,
            initialProfileMounts: null,
            initialExtraShares: null,
            initialState: SandboxInstanceState.Running,
            startedAtUtc: DateTimeOffset.UtcNow,
            template: templateA,
            effectiveRedirection: new DeviceRedirectionSettings(Clipboard: ClipboardMode.Bidirectional));

        var sessionB = new ActiveSandboxSession(
            sandboxId: "sbx-gui-b",
            computeSystemId: "cs-b",
            runtimeVmId: vmBId,
            name: "Sandbox-B",
            templateId: "tpl-1",
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: Path.Combine(_tempRoot, "b.vhdx"),
            vmgsPath: Path.Combine(_tempRoot, "b.vmgs"),
            systemHandle: new SafeHcsSystemHandle(),
            rdpTunnel: rdpB,
            networkEndpoint: null,
            effectiveNetwork: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            borderAccentHex: "#10B981",
            guestUsername: "sandbox",
            protectedPasswordBase64: string.Empty,
            ownerSid: ownerSid,
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false,
            canSaveVmState: false,
            initialProfileMounts: null,
            initialExtraShares: null,
            initialState: SandboxInstanceState.Running,
            startedAtUtc: DateTimeOffset.UtcNow,
            effectiveRedirection: new DeviceRedirectionSettings(Clipboard: ClipboardMode.Disabled));

        var maintSession = new ActiveSandboxSession(
            sandboxId: "maint-tpl-1",
            computeSystemId: "cs-maint",
            runtimeVmId: vmBId,
            name: "Template Maintenance",
            templateId: "tpl-1",
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: Path.Combine(_tempRoot, "m.vhdx"),
            vmgsPath: Path.Combine(_tempRoot, "m.vmgs"),
            systemHandle: new SafeHcsSystemHandle(),
            rdpTunnel: rdpMaint,
            networkEndpoint: null,
            effectiveNetwork: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            borderAccentHex: "#FF9F0A",
            guestUsername: "sandbox",
            protectedPasswordBase64: string.Empty,
            ownerSid: ownerSid,
            isTemplateMaintenance: true,
            maintenanceTemplateId: "tpl-1",
            hasPlan9Device: false,
            canSaveVmState: false,
            initialProfileMounts: null,
            initialExtraShares: null,
            initialState: SandboxInstanceState.Running,
            startedAtUtc: DateTimeOffset.UtcNow);

        orchestrator.RegisterRunningSessionForTesting(sessionA);
        orchestrator.RegisterRunningSessionForTesting(sessionB);
        orchestrator.RegisterRunningSessionForTesting(maintSession);

        await using var ipcServer = new NamedPipeIpcServer(orchestrator, pipeName, new SecurityIdentifier(ownerSid));
        ipcServer.Start();

        // 1. Concurrent multi-sandbox GUI commands + non-blocking wait on Sandbox-B.
        Task<(int Code, string Stdout, string Stderr)> winATask = RunCliAsync(pipeName, ["gui", "windows", "sbx-gui-a", "--json"], ct);
        Task<(int Code, string Stdout, string Stderr)> waitBTask = RunCliAsync(pipeName, ["gui", "wait", "sbx-gui-b", "--window-title", "TargetReady", "--timeout", "5", "--json"], ct);
        Task<(int Code, string Stdout, string Stderr)> statusBTask = RunCliAsync(pipeName, ["sandbox", "gui", "status", "sbx-gui-b", "--json"], ct);

        (int Code, string Stdout, string Stderr)[] results = await Task.WhenAll(winATask, waitBTask, statusBTask);
        Assert.Equal(0, results[0].Code);
        Assert.Contains("Notepad - Sandbox A", results[0].Stdout, StringComparison.Ordinal);

        Assert.Equal(0, results[1].Code);
        Assert.Contains("TargetReady Dialog", results[1].Stdout, StringComparison.Ordinal);
        Assert.True(waitProbeAttemptsB >= 2);

        Assert.Equal(0, results[2].Code);
        Assert.Contains("\"sessionType\": \"rail\"", results[2].Stdout, StringComparison.Ordinal);

        // 2. Fail-closed ClipboardPolicyConflict on VM-A (Bidirectional clipboard): blocked BEFORE reaching GuestAgent!
        int beforeCountA = dispatchedToVmA.Count;
        (int pasteBlockedCode, _, string pasteBlockedErr) = await RunCliAsync(
            pipeName,
            ["gui", "type", "sbx-gui-a", "--method", "paste", "--text", "secret", "--json"],
            ct);
        Assert.Equal(CliExitCodes.PreconditionFailed, pasteBlockedCode);
        Assert.Contains(IpcErrorCodes.ClipboardPolicyConflict, pasteBlockedErr, StringComparison.Ordinal);
        Assert.Equal(beforeCountA, dispatchedToVmA.Count);

        // Explicit --allow-clipboard-sync override succeeds on VM-A, and paste without flag succeeds on VM-B (Clipboard=Disabled).
        (int pasteOverrideCode, _, _) = await RunCliAsync(
            pipeName,
            ["gui", "type", "sbx-gui-a", "--method", "paste", "--allow-clipboard-sync", "--text", "ok", "--json"],
            ct);
        Assert.Equal(0, pasteOverrideCode);

        (int pasteDisabledClipCode, _, _) = await RunCliAsync(
            pipeName,
            ["gui", "type", "sbx-gui-b", "--method", "paste", "--text", "ok", "--json"],
            ct);
        Assert.Equal(0, pasteDisabledClipCode);

        // 3. Template maintenance session (maint-*) rejects non-elevated caller (when test runs non-elevated).
        if (!ProcessTokenHelper.IsCurrentProcessElevatedAdmin())
        {
            (int maintCode, _, string maintErr) = await RunCliAsync(
                pipeName,
                ["gui", "status", "maint-tpl-1", "--no-elevate", "--json"],
                ct);
            Assert.Equal(CliExitCodes.AccessDenied, maintCode);
            Assert.Contains(IpcErrorCodes.ElevationRequired, maintErr, StringComparison.Ordinal);
        }

        // 4. Host screenshot atomic file write, --overwrite Conflict guard, sensitive path block, and header validation.
        string shotPath = Path.Combine(_tempRoot, "capture.png");
        (int shotCode, string shotOut, string shotErr) = await RunCliAsync(
            pipeName,
            ["gui", "screenshot", "sbx-gui-b", "-o", shotPath, "--json"],
            ct);
        Assert.Equal(0, shotCode);
        Assert.Equal(string.Empty, shotErr);
        Assert.True(File.Exists(shotPath));
        Assert.Equal(validPng, await File.ReadAllBytesAsync(shotPath, ct));
        using (JsonDocument doc = JsonDocument.Parse(shotOut))
        {
            JsonElement shotEl = doc.RootElement.GetProperty("data").GetProperty("screenshot");
            Assert.Equal(shotPath, shotEl.GetProperty("savedPath").GetString());
            Assert.False(shotEl.TryGetProperty("dataBase64", out _));
        }

        // Re-running without --overwrite MUST exit 6 (Conflict).
        (int conflictCode, _, string conflictErr) = await RunCliAsync(
            pipeName,
            ["gui", "screenshot", "sbx-gui-b", "-o", shotPath, "--json"],
            ct);
        Assert.Equal(CliExitCodes.PreconditionFailed, conflictCode);
        Assert.Contains(IpcErrorCodes.Conflict, conflictErr, StringComparison.Ordinal);

        // Re-running WITH --overwrite succeeds.
        (int overwriteCode, _, _) = await RunCliAsync(
            pipeName,
            ["gui", "screenshot", "sbx-gui-b", "-o", shotPath, "--overwrite", "--json"],
            ct);
        Assert.Equal(0, overwriteCode);

        // Output path pointing to an existing directory MUST exit 6 (Conflict).
        string existingSubDir = Path.Combine(_tempRoot, "existing-dir");
        Directory.CreateDirectory(existingSubDir);
        (int dirCode, _, string dirErr) = await RunCliAsync(
            pipeName,
            ["gui", "screenshot", "sbx-gui-b", "-o", existingSubDir, "--json"],
            ct);
        Assert.Equal(CliExitCodes.PreconditionFailed, dirCode);
        Assert.Contains(IpcErrorCodes.Conflict, dirErr, StringComparison.Ordinal);

        // Output path under C:\Windows, C:\Program Files, or C:\ProgramData MUST be blocked with SensitivePathBlocked.
        foreach (string forbiddenHostPath in new[]
        {
            @"C:\Windows\System32\sandvisor-evil.png",
            @"C:\Program Files\Sandvisor\evil.png",
            @"C:\ProgramData\Microsoft\evil.png",
        })
        {
            (int sysPathCode, _, string sysPathErr) = await RunCliAsync(
                pipeName,
                ["gui", "screenshot", "sbx-gui-b", "-o", forbiddenHostPath, "--json"],
                ct);
            Assert.Equal(CliExitCodes.PreconditionFailed, sysPathCode);
            Assert.Contains(IpcErrorCodes.SensitivePathBlocked, sysPathErr, StringComparison.Ordinal);
        }

        // 5. Guest infrastructure exclusion blocks launching binaries inside volume-relative excluded guest prefixes.
        IReadOnlyList<string> infraPrefixes = GuestEnvironmentLayoutGenerator.GetGuestInfrastructureExclusionPrefixes(
            sessionA.Template,
            sessionA.BaseImage);
        Assert.NotEmpty(infraPrefixes);
        string excludedGuestPath = Path.Combine(@"C:\", infraPrefixes[0].TrimStart('\\'), "sysdisp.exe");
        int beforeExcludedCount = dispatchedToVmA.Count;
        (int excludedLaunchCode, _, string excludedLaunchErr) = await RunCliAsync(
            pipeName,
            ["gui", "launch", "sbx-gui-a", "--exe", excludedGuestPath, "--json"],
            ct);
        Assert.Equal(CliExitCodes.AccessDenied, excludedLaunchCode);
        Assert.Contains(IpcErrorCodes.AccessDenied, excludedLaunchErr, StringComparison.Ordinal);
        Assert.Equal(beforeExcludedCount, dispatchedToVmA.Count);

        // 6. ActiveSandboxSession.CacheSupportsGuiAutomation must never overwrite LastKnownAgentInstanceId.
        sessionA.LastKnownAgentInstanceId = "instance-alpha";
        sessionA.CacheSupportsGuiAutomation("instance-beta", true);
        Assert.Equal("instance-alpha", sessionA.LastKnownAgentInstanceId);
        Assert.Null(sessionA.TryGetCachedSupportsGuiAutomation());
        sessionA.CacheSupportsGuiAutomation("instance-alpha", true);
        Assert.True(sessionA.TryGetCachedSupportsGuiAutomation());

        // Corrupt / malformed PNG from guest MUST be rejected before creating the destination file.
        emitCorruptPngFromB = true;
        string corruptPath = Path.Combine(_tempRoot, "corrupt.png");
        (int corruptCode, _, _) = await RunCliAsync(
            pipeName,
            ["gui", "screenshot", "sbx-gui-b", "-o", corruptPath, "--json"],
            ct);
        Assert.Equal(CliExitCodes.PreconditionFailed, corruptCode);
        Assert.False(File.Exists(corruptPath));
    }

    [Fact]
    public async Task GuestUacClassificationAndEndToEndCliToGuestFlowEnforceSafetyBoundaries()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. Pure UAC classification invariants grounded in real Windows 11 CredUX.Frame / RegularPromptUserControl
        // (Windows.UI.Cred.pri XBF #4/#8/#16/#29) and classic #32770 TaskDialogs.
        var consentRect = new GuiRect(100, 100, 120, 32);

        // Real Windows 11 UAC Yes/No consent prompt: OkButton ("是"/"Yes") + CancelButton ("否"/"No") + RegularPromptUserControl markers.
        UacClassificationResult win11Consent = GuestGuiUacWorkerHost.ClassifyUacDialog(
            windowTitle: "用户帐户控制\0",
            textNodes:
            [
                ("UACTitle", "你要允许此应用对你的设备进行更改吗?"),
                ("ProgramName", "Example Installer"),
                ("PublisherNameLine", "已验证的发布者: Example Corp"),
            ],
            buttons:
            [
                // Title-bar CloseButton appears earlier in tree order; CancelButton ("否") MUST win for Deny.
                new UacButtonCandidate("CloseButton", "关闭", 0, Enabled: true, consentRect, nint.Zero),
                new UacButtonCandidate("OkButton", "是", 0, Enabled: true, consentRect, nint.Zero),
                new UacButtonCandidate("CancelButton", "否", 0, Enabled: true, consentRect, nint.Zero),
            ],
            hasCredentialInput: false);

        Assert.Equal(GuiUacPromptKinds.Consent, win11Consent.PromptKind);
        Assert.True(win11Consent.CanApprove);
        Assert.True(win11Consent.CanDeny);
        Assert.False(win11Consent.RequiresCredentials);
        Assert.Equal("你要允许此应用对你的设备进行更改吗?", win11Consent.Title);
        Assert.Equal("Example Installer", win11Consent.ProgramName);
        Assert.Equal("已验证的发布者: Example Corp", win11Consent.Publisher);
        Assert.Contains("Example Installer", win11Consent.Message, StringComparison.Ordinal);
        Assert.Equal("OkButton", win11Consent.ApproveButton?.AutomationId);
        Assert.Equal("CancelButton", win11Consent.DenyButton?.AutomationId);

        // Classic #32770 TaskDialog (CommandButton_6/7, IDYES=6/IDNO=7) also classifies as Consent.
        UacClassificationResult classicConsent = GuestGuiUacWorkerHost.ClassifyUacDialog(
            windowTitle: "User Account Control",
            textNodes: [("MainInstruction", "Do you want to allow this app?")],
            buttons:
            [
                new UacButtonCandidate("CommandButton_6", "Yes", 6, Enabled: true, consentRect, nint.Zero),
                new UacButtonCandidate("CommandButton_7", "No", 7, Enabled: true, consentRect, nint.Zero),
            ],
            hasCredentialInput: false);

        Assert.Equal(GuiUacPromptKinds.Consent, classicConsent.PromptKind);
        Assert.True(classicConsent.CanApprove);
        Assert.True(classicConsent.CanDeny);
        Assert.Equal("CommandButton_6", classicConsent.ApproveButton?.AutomationId);
        Assert.Equal("CommandButton_7", classicConsent.DenyButton?.AutomationId);

        // Windows Hello / SmartCard / Biometric prompt (OkButton + CancelButton + BioFeedback/CredentialsList, no Edit box)
        // MUST fail closed even if UACTitle/ProgramName also appear.
        UacClassificationResult helloPrompt = GuestGuiUacWorkerHost.ClassifyUacDialog(
            windowTitle: "User Account Control",
            textNodes:
            [
                ("UACTitle", "Do you want to allow this app to make changes to your device?"),
                ("ProgramName", "Setup.exe"),
                ("BioFeedbackText", "Insert your security key"),
            ],
            buttons:
            [
                new UacButtonCandidate("OkButton", "Yes", 0, Enabled: true, consentRect, nint.Zero),
                new UacButtonCandidate("CancelButton", "No", 0, Enabled: true, consentRect, nint.Zero),
            ],
            hasCredentialInput: false);

        Assert.Equal(GuiUacPromptKinds.Credentials, helloPrompt.PromptKind);
        Assert.False(helloPrompt.CanApprove);
        Assert.True(helloPrompt.CanDeny);
        Assert.True(helloPrompt.RequiresCredentials);
        Assert.Null(helloPrompt.ApproveButton);

        // Generic OkButton + CancelButton dialog WITHOUT positive UAC consent markers MUST NEVER set CanApprove=true.
        UacClassificationResult genericOkCancel = GuestGuiUacWorkerHost.ClassifyUacDialog(
            windowTitle: "Windows Security",
            textNodes: [("MainInstruction", "Select a credential")],
            buttons:
            [
                new UacButtonCandidate("OkButton", "OK", 1, Enabled: true, consentRect, nint.Zero),
                new UacButtonCandidate("CancelButton", "Cancel", 2, Enabled: true, consentRect, nint.Zero),
            ],
            hasCredentialInput: false);

        Assert.Equal(GuiUacPromptKinds.Credentials, genericOkCancel.PromptKind);
        Assert.False(genericOkCancel.CanApprove);
        Assert.True(genericOkCancel.RequiresCredentials);

        // Password/Edit credential prompt MUST block approval even with UAC consent markers present.
        UacClassificationResult credPrompt = GuestGuiUacWorkerHost.ClassifyUacDialog(
            windowTitle: "User Account Control",
            textNodes:
            [
                ("UACTitle", "Enter administrator password"),
                ("ProgramName", "Setup.exe"),
            ],
            buttons:
            [
                new UacButtonCandidate("OkButton", "Yes", 0, Enabled: true, consentRect, nint.Zero),
                new UacButtonCandidate("CancelButton", "No", 0, Enabled: true, consentRect, nint.Zero),
            ],
            hasCredentialInput: true);

        Assert.Equal(GuiUacPromptKinds.Credentials, credPrompt.PromptKind);
        Assert.False(credPrompt.CanApprove);
        Assert.True(credPrompt.RequiresCredentials);

        // Admin-blocked UAC prompt (CancelButton only, no enabled OkButton) cannot be approved.
        UacClassificationResult blockedPrompt = GuestGuiUacWorkerHost.ClassifyUacDialog(
            windowTitle: "User Account Control",
            textNodes: [("UACTitle", "This app has been blocked for your protection")],
            buttons:
            [
                new UacButtonCandidate("OkButton", "Yes", 0, Enabled: false, consentRect, nint.Zero),
                new UacButtonCandidate("CancelButton", "Close", 0, Enabled: true, consentRect, nint.Zero),
            ],
            hasCredentialInput: false);

        Assert.Equal(GuiUacPromptKinds.Unknown, blockedPrompt.PromptKind);
        Assert.False(blockedPrompt.CanApprove);
        Assert.True(blockedPrompt.CanDeny);
        Assert.False(blockedPrompt.RequiresCredentials);

        // Verify --gui-uac command-line parsing in GuestAgent.
        GuestAgentOptions uacOpts = GuestAgentOptions.Parse(["--gui-uac", "--pipe", "msipc.guiuac.test", "--parent-pid", "4242"]);
        Assert.NotNull(uacOpts.GuiUacWorker);
        Assert.Equal("msipc.guiuac.test", uacOpts.GuiUacWorker.PipeName);
        Assert.Equal(4242, uacOpts.GuiUacWorker.ParentProcessId);

        // 2. End-to-end CLI -> Service -> HvSocket -> GuestGuiBroker UAC pipeline.
        string dataRoot = Path.Combine(_tempRoot, "uac-data-root");
        Directory.CreateDirectory(dataRoot);
        string pipeName = $"Sandvisor.UacTest.{Guid.NewGuid():N}";
        Guid vmId = Guid.NewGuid();

        IReadOnlyList<int> activeConsentPids = [];
        int helperDispatches = 0;
        bool simulateDesktopLocked = false;
        long? observedApproveHwnd = null;

        var listener = new TcpListener(IPAddress.Loopback, 0);
        var keyStore = new GuestSessionKeyStore("TestUacSvc", false, true);

        await using GuestControlServer guest = GuestControlServer.CreateForGuiAutomationTests(
            listener,
            sessionDiscoveryOverride: () => new ActiveInteractiveSessionInfo(2u, GuiSessionTypes.Rail),
            helperDispatchOverride: (req, _) =>
            {
                Interlocked.Increment(ref helperDispatches);
                if (req.Command.Action == GuiActions.Uac)
                {
                    string op = req.Command.UacOperation ?? string.Empty;
                    if (op == GuiUacOperations.Approve)
                    {
                        observedApproveHwnd = req.Command.Hwnd;
                    }

                    bool isMutation = op is GuiUacOperations.Approve or GuiUacOperations.Deny;
                    return Task.FromResult(new GuiHelperResponse(
                        req.RequestId,
                        Success: true,
                        Result: new GuiCommandResponse(
                            SandboxId: req.Command.SandboxId,
                            SandboxName: string.Empty,
                            Action: GuiActions.Uac,
                            SessionState: "active",
                            SessionId: req.SessionId,
                            SessionType: req.SessionType,
                            ElevatedHelper: true,
                            DesktopName: "Default",
                            UsedMethod: isMutation ? "uia-invoke" : "uia",
                            UacPromptActive: !isMutation,
                            UacPrompt: new GuiUacPromptInfo(
                                Active: true,
                                DesktopName: "Default",
                                Hwnd: 0x2468,
                                Pid: 7777,
                                Title: "User Account Control",
                                PromptKind: GuiUacPromptKinds.Consent,
                                Message: "Allow Setup.exe to make changes?",
                                ProgramName: "Setup.exe",
                                Publisher: "Verified Vendor",
                                ApproveButtonLabel: "Yes",
                                DenyButtonLabel: "No",
                                CanApprove: true,
                                CanDeny: true,
                                RequiresCredentials: false,
                                Dismissed: isMutation ? true : null))));
                }

                if (simulateDesktopLocked && req.Command.Action == GuiActions.Click)
                {
                    return Task.FromResult(new GuiHelperResponse(
                        req.RequestId,
                        Success: false,
                        ErrorCode: IpcErrorCodes.DesktopLocked,
                        ErrorMessage: "Interactive input desktop is 'Winlogon'."));
                }

                return Task.FromResult(new GuiHelperResponse(
                    req.RequestId,
                    Success: true,
                    Result: new GuiCommandResponse(
                        SandboxId: req.Command.SandboxId,
                        SandboxName: string.Empty,
                        Action: req.Command.Action,
                        SessionState: "active",
                        SessionId: req.SessionId,
                        SessionType: req.SessionType,
                        ElevatedHelper: true,
                        DesktopName: "Default")));
            },
            sessionKeyStore: keyStore,
            consentPidDiscoveryOverride: _ => activeConsentPids);

        guest.Start();
        int port = guest.LocalListenPort!.Value;

        var guestControlClient = new GuestControlClient(
            logger: null,
            customStreamConnector: async (_, token) =>
            {
                var tcp = new TcpClient { NoDelay = true };
                await tcp.ConnectAsync(IPAddress.Loopback, port, token).ConfigureAwait(false);
                return tcp.GetStream();
            });

        var configStore = new SandvisorConfigStore(dataRoot);
        var vhdxManager = new VhdxManager();
        var baseImageBuilder = new BaseImageBuilder(vhdxManager);
        var hcsComputeManager = new HcsComputeManager();
        var hcnNetworkManager = new HcnNetworkManager();
        var warmStandbyPool = new WarmStandbyPool(configStore, hcsComputeManager, hcnNetworkManager, vhdxManager);

        await using var orchestrator = new SandboxOrchestrator(
            configStore,
            hcsComputeManager,
            hcnNetworkManager,
            vhdxManager,
            baseImageBuilder,
            warmStandbyPool,
            templateProvisioningHook: null,
            ownsDependencies: true,
            hostPrerequisiteProbe: FakeHostPrerequisiteProbe.CreateReady(),
            guestControlClient: guestControlClient);
        await orchestrator.InitializeAsync(ct);

        string ownerSid = ProcessTokenHelper.GetCurrentUserSid();
        await using var rdp = new LoopbackHvSocketTunnel(static _ => Task.FromResult<Stream>(new MemoryStream()), authorizedUserSid: ownerSid);
        var session = new ActiveSandboxSession(
            sandboxId: "sbx-uac-1",
            computeSystemId: "cs-uac",
            runtimeVmId: vmId,
            name: "UAC-Box",
            templateId: "tpl-1",
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: Path.Combine(_tempRoot, "uac.vhdx"),
            vmgsPath: Path.Combine(_tempRoot, "uac.vmgs"),
            systemHandle: new SafeHcsSystemHandle(),
            rdpTunnel: rdp,
            networkEndpoint: null,
            effectiveNetwork: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            borderAccentHex: "#0078D4",
            guestUsername: "sandbox",
            protectedPasswordBase64: string.Empty,
            ownerSid: ownerSid,
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false,
            canSaveVmState: false,
            initialProfileMounts: null,
            initialExtraShares: null,
            initialState: SandboxInstanceState.Running,
            startedAtUtc: DateTimeOffset.UtcNow);
        orchestrator.RegisterRunningSessionForTesting(session);

        await using var ipcServer = new NamedPipeIpcServer(orchestrator, pipeName, new SecurityIdentifier(ownerSid));
        ipcServer.Start();

        // Fast-path when NO consent.exe exists: zero worker dispatch!
        (int noUacStatusCode, string noUacStatusOut, _) = await RunCliAsync(pipeName, ["gui", "uac", "status", "sbx-uac-1", "--json"], ct);
        Assert.Equal(0, noUacStatusCode);
        Assert.Equal(0, helperDispatches);
        using (JsonDocument doc = JsonDocument.Parse(noUacStatusOut))
        {
            JsonElement data = doc.RootElement.GetProperty("data");
            Assert.False(data.GetProperty("uacPromptActive").GetBoolean());
            Assert.False(data.GetProperty("uacPrompt").GetProperty("active").GetBoolean());
        }

        (int noUacApproveCode, _, string noUacApproveErr) = await RunCliAsync(pipeName, ["gui", "uac", "approve", "sbx-uac-1", "--json"], ct);
        Assert.Equal(CliExitCodes.NotFound, noUacApproveCode);
        Assert.Contains(IpcErrorCodes.NotFound, noUacApproveErr, StringComparison.Ordinal);
        Assert.Equal(0, helperDispatches);

        // Invalid UAC sub-operation rejected at CLI layer with UsageError.
        (int invalidOpCode, _, _) = await RunCliAsync(pipeName, ["gui", "uac", "bogus", "sbx-uac-1", "--json"], ct);
        Assert.Equal(CliExitCodes.UsageError, invalidOpCode);

        // Active verified consent.exe: gui status reports uacPromptActive=true, and DesktopLocked hints gui uac.
        activeConsentPids = [7777];
        (int guiStatusCode, string guiStatusOut, _) = await RunCliAsync(pipeName, ["gui", "status", "sbx-uac-1", "--json"], ct);
        Assert.Equal(0, guiStatusCode);
        using (JsonDocument doc = JsonDocument.Parse(guiStatusOut))
        {
            Assert.True(doc.RootElement.GetProperty("data").GetProperty("uacPromptActive").GetBoolean());
        }

        simulateDesktopLocked = true;
        (int lockedCode, _, string lockedErr) = await RunCliAsync(pipeName, ["gui", "click", "sbx-uac-1", "--x", "10", "--y", "10", "--json"], ct);
        Assert.Equal(CliExitCodes.PreconditionFailed, lockedCode);
        Assert.Contains(IpcErrorCodes.DesktopLocked, lockedErr, StringComparison.Ordinal);
        Assert.Contains("gui uac status", lockedErr, StringComparison.Ordinal);

        // Inspect UAC status, then approve with matching --hwnd 0x2468, then deny.
        (int uacStatusCode, string uacStatusOut, _) = await RunCliAsync(pipeName, ["gui", "uac", "status", "sbx-uac-1", "--json"], ct);
        Assert.Equal(0, uacStatusCode);
        using (JsonDocument doc = JsonDocument.Parse(uacStatusOut))
        {
            JsonElement prompt = doc.RootElement.GetProperty("data").GetProperty("uacPrompt");
            Assert.True(prompt.GetProperty("active").GetBoolean());
            Assert.Equal(0x2468, prompt.GetProperty("hwnd").GetInt64());
            Assert.Equal("Setup.exe", prompt.GetProperty("programName").GetString());
            Assert.True(prompt.GetProperty("canApprove").GetBoolean());
        }

        (int approveCode, string approveOut, _) = await RunCliAsync(pipeName, ["gui", "uac", "approve", "sbx-uac-1", "--hwnd", "0x2468", "--json"], ct);
        Assert.Equal(0, approveCode);
        Assert.Equal(0x2468L, observedApproveHwnd);
        using (JsonDocument doc = JsonDocument.Parse(approveOut))
        {
            JsonElement prompt = doc.RootElement.GetProperty("data").GetProperty("uacPrompt");
            Assert.True(prompt.GetProperty("dismissed").GetBoolean());
        }

        (int denyCode, _, _) = await RunCliAsync(pipeName, ["gui", "uac", "deny", "sbx-uac-1", "--json"], ct);
        Assert.Equal(0, denyCode);
    }

    [Fact]
    public async Task GuestWindowFilterIgnoresRdpInitMarkersAndServiceArmsFocusGateOnGuiAndSettingsSync()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. GuestAgent window filtering excludes rdpinit/rdpshell marker windows while retaining real app windows.
        Assert.True(GuestGuiWindowManager.IsIgnoredNonAppWindow("rdpinit.exe", "TsWindow_GeneralWindowClass", "RemoteApp Marker Window"));
        Assert.True(GuestGuiWindowManager.IsIgnoredNonAppWindow("rdpshell.exe", "RAIL_WINDOW", "RemoteApp"));
        Assert.True(GuestGuiWindowManager.IsIgnoredNonAppWindow("custom.exe", "TsWindow_GeneralWindowClass", string.Empty));
        Assert.True(GuestGuiWindowManager.IsIgnoredNonAppWindow("custom.exe", "SomeClass", "RemoteApp Marker Window"));
        Assert.True(GuestGuiWindowManager.IsIgnoredNonAppWindow("custom.exe", "RAIL_TRAYICON", string.Empty));
        Assert.True(GuestGuiWindowManager.IsIgnoredNonAppWindow("ShellAppRuntime.exe", "StartAndCortanaFocusHoldingTank", string.Empty));
        Assert.True(GuestGuiWindowManager.IsIgnoredNonAppWindow("ShellAppRuntime.exe", "XamlExplorerHostIslandWindow", string.Empty));
        Assert.True(GuestGuiWindowManager.IsIgnoredNonAppWindow("ShellAppRuntime.exe", "XamlExplorerHostIslandWindow", "Snap Assist"));
        Assert.True(GuestGuiWindowManager.IsIgnoredNonAppWindow("explorer.exe", "XamlExplorerHostIslandWindow", "Task Switching"));
        Assert.False(GuestGuiWindowManager.IsIgnoredNonAppWindow("notepad.exe", "Notepad", "Untitled - Notepad"));
        Assert.False(GuestGuiWindowManager.IsIgnoredNonAppWindow("ApplicationFrameHost.exe", "ApplicationFrameWindow", "Calculator"));

        // 2. Service synchronously arms FocusGateSharedSection on every `gui` command and live-syncs per-user policy.
        string dataRoot = Path.Combine(_tempRoot, "focus-gate-service");
        Directory.CreateDirectory(dataRoot);
        string pipeName = $"Sandvisor.GuiFocusGate.{Guid.NewGuid():N}";

        Guid vmId = Guid.NewGuid();
        var listener = new TcpListener(IPAddress.Loopback, 0);
        var keyStore = new GuestSessionKeyStore("TestSvcFocusGate", false, true);
        await using GuestControlServer guest = GuestControlServer.CreateForGuiAutomationTests(
            listener,
            sessionDiscoveryOverride: () => new ActiveInteractiveSessionInfo(2u, GuiSessionTypes.Rail),
            helperDispatchOverride: static (req, _) => Task.FromResult(new GuiHelperResponse(
                req.RequestId,
                Success: true,
                Result: new GuiCommandResponse(
                    SandboxId: req.Command.SandboxId,
                    SandboxName: string.Empty,
                    Action: req.Command.Action,
                    SessionState: "active",
                    SessionId: req.SessionId,
                    SessionType: req.SessionType,
                    ElevatedHelper: false))),
            sessionKeyStore: keyStore);
        guest.Start();
        int guestPort = guest.LocalListenPort!.Value;

        var guestControlClient = new GuestControlClient(
            logger: null,
            customStreamConnector: async (_, token) =>
            {
                var tcp = new TcpClient { NoDelay = true };
                await tcp.ConnectAsync(IPAddress.Loopback, guestPort, token).ConfigureAwait(false);
                return tcp.GetStream();
            });

        var configStore = new SandvisorConfigStore(dataRoot);
        var vhdxManager = new VhdxManager();
        var baseImageBuilder = new BaseImageBuilder(vhdxManager);
        var hcsComputeManager = new HcsComputeManager();
        var hcnNetworkManager = new HcnNetworkManager();
        var warmStandbyPool = new WarmStandbyPool(configStore, hcsComputeManager, hcnNetworkManager, vhdxManager);

        await using var orchestrator = new SandboxOrchestrator(
            configStore,
            hcsComputeManager,
            hcnNetworkManager,
            vhdxManager,
            baseImageBuilder,
            warmStandbyPool,
            templateProvisioningHook: null,
            ownsDependencies: true,
            hostPrerequisiteProbe: FakeHostPrerequisiteProbe.CreateReady(),
            guestControlClient: guestControlClient);
        await orchestrator.InitializeAsync(ct);

        string ownerSid = ProcessTokenHelper.GetCurrentUserSid();
        await using var rdpTunnel = new LoopbackHvSocketTunnel(static _ => Task.FromResult<Stream>(new MemoryStream()), authorizedUserSid: ownerSid);
        var session = new ActiveSandboxSession(
            sandboxId: "sbx-fg-live",
            computeSystemId: "cs-fg-live",
            runtimeVmId: vmId,
            name: "FocusGate-Box",
            templateId: "tpl-1",
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: Path.Combine(_tempRoot, "fg.vhdx"),
            vmgsPath: Path.Combine(_tempRoot, "fg.vmgs"),
            systemHandle: new SafeHcsSystemHandle(),
            rdpTunnel: rdpTunnel,
            networkEndpoint: null,
            effectiveNetwork: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            borderAccentHex: "#0078D4",
            guestUsername: "sandbox",
            protectedPasswordBase64: string.Empty,
            ownerSid: ownerSid,
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false,
            canSaveVmState: false,
            initialProfileMounts: null,
            initialExtraShares: null,
            initialState: SandboxInstanceState.Running,
            startedAtUtc: DateTimeOffset.UtcNow);

        Assert.False(string.IsNullOrWhiteSpace(session.FocusGateSectionName));
        Assert.Equal(session.FocusGateSectionName, session.ToRunningInfo().FocusGateSectionName);

        using FocusGateSharedSection clientView = FocusGateSharedSection.OpenReadOnly(
            session.FocusGateSectionName!,
            requirePrivilegedOwner: false);
        Assert.False(clientView.IsFocusGateActive());
        Assert.Equal(FocusGatePolicyFlags.None, clientView.ReadPolicyFlags());

        orchestrator.RegisterRunningSessionForTesting(session);
        byte[]? kVm = await guestControlClient.TryBootstrapSessionKeyAsync(vmId, ct);
        Assert.NotNull(kVm);

        await using var ipcServer = new NamedPipeIpcServer(
            orchestrator,
            pipeName,
            allowedUserSid: new SecurityIdentifier(ownerSid));
        ipcServer.Start();

        try
        {
            // Any `sandvisor gui` command synchronously arms the 60s Focus Gate sliding lease.
            (int statusExit, _, string statusErr) = await RunCliAsync(pipeName, ["gui", "status", "sbx-fg-live", "--json"], ct);
            Assert.Equal(CliExitCodes.Success, statusExit);
            Assert.True(string.IsNullOrWhiteSpace(statusErr), statusErr);
            Assert.True(clientView.IsFocusGateActive());
            Assert.True(unchecked(clientView.ReadLeaseExpiryTickCount64() - Environment.TickCount64) > 30_000L);

            // Per-user `keep-windows-in-background` setting immediately updates running sessions without admin UAC.
            (int enableExit, _, string enableErr) = await RunCliAsync(pipeName, ["settings", "set", "keep-windows-in-background", "true", "--json"], ct);
            Assert.Equal(CliExitCodes.Success, enableExit);
            Assert.True(string.IsNullOrWhiteSpace(enableErr), enableErr);
            Assert.True((clientView.ReadPolicyFlags() & FocusGatePolicyFlags.AlwaysKeepInBackground) != 0);

            (int disableExit, _, string disableErr) = await RunCliAsync(pipeName, ["settings", "set", "keep-windows-in-background", "false", "--json"], ct);
            Assert.Equal(CliExitCodes.Success, disableExit);
            Assert.True(string.IsNullOrWhiteSpace(disableErr), disableErr);
            Assert.Equal(FocusGatePolicyFlags.None, clientView.ReadPolicyFlags());

            // Round 2 regression guard: Disposing the old session's FocusGateSharedSection during Reboot Phase A
            // must preserve the active lease & policy snapshot so Phase B carries Focus Gate state across guest reboots.
            session.SetAlwaysKeepInBackground(true);
            session.DisposeFocusGateSection();
            Assert.Null(session.FocusGateSectionName);
            (long capturedExpiry, bool capturedAlwaysBg, bool capturedLeaseWasActive) = session.CaptureFocusGateState();
            Assert.NotEqual(0L, capturedExpiry);
            Assert.True(capturedAlwaysBg);
            Assert.True(capturedLeaseWasActive);
        }
        finally
        {
            session.DisposeFocusGateSection();
        }
    }

    private static GuiHelperResponse BuildTestHelperResponse(
        GuiHelperRequest req,
        string windowTitle,
        string validPngBase64,
        int validPngLen,
        bool corruptPng)
    {
        GuiScreenshotInfo? shot = req.Command.Action == GuiActions.Screenshot || req.Command.IncludeScreenshot
            ? new GuiScreenshotInfo(
                Format: GuiImageFormats.Png,
                ImageWidth: 64,
                ImageHeight: 48,
                SourceWidth: 64,
                SourceHeight: 48,
                OriginX: 0,
                OriginY: 0,
                DpiScale: 1.0,
                ByteLength: corruptPng ? 16 : validPngLen,
                DataBase64: corruptPng ? Convert.ToBase64String(new byte[16]) : validPngBase64,
                CaptureMethod: "printwindow")
            : null;

        return new GuiHelperResponse(
            req.RequestId,
            Success: true,
            Result: new GuiCommandResponse(
                SandboxId: req.Command.SandboxId,
                SandboxName: string.Empty,
                Action: req.Command.Action,
                SessionState: "active",
                SessionId: req.SessionId,
                SessionType: req.SessionType,
                ElevatedHelper: false,
                DesktopName: "Default",
                DpiScale: 1.0,
                VirtualScreen: new GuiRect(0, 0, 1920, 1080),
                Windows:
                [
                    new GuiWindowInfo(0x1001, 1234, "app.exe", windowTitle, "Window", new GuiRect(0, 0, 800, 600), false, true, 0),
                ],
                Screenshot: shot));
    }

    private async Task<(int Code, string Stdout, string Stderr)> RunCliAsync(
        string pipeName,
        string[] args,
        CancellationToken ct)
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var env = new CliRuntimeEnvironment(
            pipeName: pipeName,
            stdout: stdout,
            stderr: stderr,
            currentDirectory: _tempRoot,
            userProfileDirectory: _tempRoot);
        int code = await CliProgram.RunAsync(args, env, ct).ConfigureAwait(false);
        return (code, stdout.ToString(), stderr.ToString());
    }

    private static async Task<RailTrackerAck> SendRailTrackerMessageAsync(string pipeName, CancellationToken ct)
    {
        await using var pipe = new System.IO.Pipes.NamedPipeClientStream(
            ".",
            pipeName,
            System.IO.Pipes.PipeDirection.InOut,
            System.IO.Pipes.PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification);
        await pipe.ConnectAsync(3000, ct).ConfigureAwait(false);
        await IpcFraming.SendAsync(
            pipe,
            new RailTrackerMessage(
                Action: RailTrackerActions.Diagnostic,
                SessionId: "test-rail-session",
                ProcessId: Environment.ProcessId),
            RailTrackerJsonContext.Default.RailTrackerMessage,
            ct).ConfigureAwait(false);
        return (await IpcFraming.ReceiveAsync(pipe, RailTrackerJsonContext.Default.RailTrackerAck, ct).ConfigureAwait(false))!;
    }

    private static byte[] CreateColorfulBgra(int width, int height)
    {
        byte[] pixels = new byte[width * height * 4];
        for (int y = 0; y < height; y++)
        {
            for (int x = 0; x < width; x++)
            {
                int idx = (y * width + x) * 4;
                pixels[idx] = (byte)((x * 3) & 0xFF);
                pixels[idx + 1] = (byte)((y * 5) & 0xFF);
                pixels[idx + 2] = 180;
                pixels[idx + 3] = 255;
            }
        }

        return pixels;
    }
}
