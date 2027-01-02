using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Virtualization;
using Sandvisor.GuestAgent.Services;
using Sandvisor.GuestAgent.WinFsp;
using Sandvisor.Service.Orchestration;
using Sandvisor.Tests.Helpers;
using Xunit;

namespace Sandvisor.Tests.Integration;

[SuppressMessage(
    "Naming",
    "CA1707:Identifiers should not contain underscores",
    Justification = "xUnit integration test naming convention.")]
public sealed class GuestOsRebootIntegrationTests : ServiceOrchestratorTestBase
{
    [Fact]
    public void HcsExitStatusParser_ClassifiesExitPayloadsWithStrictPrecedence()
    {
        // 1. Clean guest-initiated OS reboot with StopOnReset = true.
        const string resetJson = """
            {
              "Status": 0,
              "ExitType": "Normal",
              "Attribution": [
                {
                  "WorkerExit": { "Type": "StoppedOnReset", "Detail": "Reset", "Initiator": "Guest" }
                }
              ]
            }
            """;
        HcsVmExitInfo reset = HcsExitStatusParser.Parse(resetJson);
        Assert.Equal(HcsVmExitClassification.GuestReset, reset.Classification);
        Assert.Equal("StoppedOnReset", reset.WorkerExitType);

        // 2. Guest crash takes strict precedence over StoppedOnReset even if both appear.
        const string crashAndResetJson = """
            {
              "Status": 0,
              "ExitType": "Normal",
              "Attribution": [
                { "WorkerExit": { "Type": "StoppedOnReset" } },
                { "GuestCrash": {}, "WorkerExit": { "Type": "GuestCrash", "Detail": "GuestCrash" } }
              ]
            }
            """;
        Assert.Equal(HcsVmExitClassification.GuestCrash, HcsExitStatusParser.Parse(crashAndResetJson).Classification);

        // 3. ForcedExit (client/host terminate) takes strict precedence over everything.
        const string forcedJson = """
            {
              "Status": 0,
              "ExitType": "ForcedExit",
              "Attribution": [
                { "WorkerExit": { "Type": "StoppedOnReset" } }
              ]
            }
            """;
        Assert.Equal(HcsVmExitClassification.ClientStopped, HcsExitStatusParser.Parse(forcedJson).Classification);

        // 4. Clean guest power-off vs abnormal exit vs malformed/empty payload.
        const string powerOffJson = """
            {
              "Status": 0,
              "ExitType": "Normal",
              "Attribution": [
                { "WorkerExit": { "Type": "Stopped", "Detail": "PowerOff" } }
              ]
            }
            """;
        Assert.Equal(HcsVmExitClassification.GuestShutdown, HcsExitStatusParser.Parse(powerOffJson).Classification);

        const string abnormalJson = """{"Status": -2147024891, "ExitType": "UnexpectedExit"}""";
        Assert.Equal(HcsVmExitClassification.Abnormal, HcsExitStatusParser.Parse(abnormalJson).Classification);

        // 5. Both signed negative WorkerExit.ExitCode and unsigned > int.MaxValue Status must deserialize cleanly.
        const string signedAndUnsignedHresultJson = """
            {
              "Status": 2151088390,
              "ExitType": "Normal",
              "Attribution": [
                { "WorkerExit": { "ExitCode": -1073741819, "Type": "StoppedOnReset", "Detail": "Reset" } }
              ]
            }
            """;
        HcsVmExitInfo hresultInfo = HcsExitStatusParser.Parse(signedAndUnsignedHresultJson);
        Assert.Equal(HcsVmExitClassification.GuestReset, hresultInfo.Classification);
        Assert.Equal(unchecked((int)2151088390L), hresultInfo.Status);

        Assert.Equal(HcsVmExitClassification.Unknown, HcsExitStatusParser.Parse(null).Classification);
        Assert.Equal(HcsVmExitClassification.Unknown, HcsExitStatusParser.Parse("{not-json").Classification);
    }

    [Fact]
    public async Task GuestAgent_OsShutdownDrain_EmitsDyingGaspStreamFlagPollFallbackAndSuppressesProcessExit()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        string railPipeName = $"SandvisorTestRailTracker_{Guid.NewGuid():N}";
        await using var mountManager = new Plan9MountManager(startWinFspDispatcher: false);
        using var telemetry = new KernelTelemetryCollector(enableEtwSession: false);
        int flushCalls = 0;

        await using GuestControlServer server = GuestControlServer.CreateForTcpLoopback(
            listenPort: 0,
            mountManager: mountManager,
            ownsMountManager: false,
            railTrackerPipeName: railPipeName,
            telemetryCollector: telemetry,
            ownsTelemetryCollector: false,
            launchProcessesWithoutWindow: true);
        server.OsShutdownDrainStreamTimeoutOverride = TimeSpan.FromMilliseconds(1500);
        server.OsShutdownDrainPollTimeoutOverride = TimeSpan.FromMilliseconds(600);
        server.OsShutdownFlushActionOverride = _ =>
        {
            Interlocked.Increment(ref flushCalls);
            return Task.CompletedTask;
        };
        server.Start();
        Assert.NotNull(server.LocalListenPort);

        // 1. Open an active TelemetryStream with ZERO queued events; triggering OS shutdown drain
        //    must immediately emit a DyingGasp frame carrying TelemetryStreamBatchFlags.OsShutdownPending,
        //    completing promptly when the host sends CreditAck.
        using var streamClient = new TcpClient { NoDelay = true };
        await streamClient.ConnectAsync(IPAddress.Loopback, server.LocalListenPort.Value, ct);
        NetworkStream telemetryWire = streamClient.GetStream();

        // TelemetryStream upgrades the connection in-place to binary TelemetryStreamProtocol frames (no JSON ACK).
        await IpcFraming.SendAsync(
            telemetryWire,
            new GuestControlRequest("stream-1", GuestControlCommands.TelemetryStream),
            SandvisorIpcJsonContext.Default.GuestControlRequest,
            ct);
        await WaitForConditionAsync(() => server.ActiveTelemetryStreamCount >= 1, TimeSpan.FromSeconds(3), ct);

        Task drainTask = server.NotifyOsShutdownAndDrainAsync(ct);

        TelemetryStreamFrame? dyingGasp = null;
        DateTimeOffset streamDeadline = DateTimeOffset.UtcNow.AddSeconds(5);
        while (DateTimeOffset.UtcNow < streamDeadline)
        {
            TelemetryStreamFrame? frame = await TelemetryStreamProtocol.ReadFrameAsync(telemetryWire, ct);
            Assert.NotNull(frame);
            if (frame.Kind == TelemetryStreamFrameKind.DyingGasp)
            {
                dyingGasp = frame;
                break;
            }
        }

        Assert.NotNull(dyingGasp);
        Assert.True((dyingGasp.Flags & TelemetryStreamBatchFlags.OsShutdownPending) != 0);
        Assert.True((dyingGasp.Flags & TelemetryStreamBatchFlags.DyingGasp) != 0);

        await TelemetryStreamProtocol.WriteFrameAsync(
            telemetryWire,
            new TelemetryStreamFrame(
                TelemetryStreamFrameKind.CreditAck,
                CreditAck: new TelemetryStreamCreditAck(
                    AckedSequence: 0L,
                    GrantedCredits: 1,
                    KillSwitchActive: false,
                    ApiHookingEnabled: false)),
            ct);

        await drainTask.WaitAsync(TimeSpan.FromSeconds(3), ct);
        Assert.True(server.IsOsShutdownPending);
        Assert.Equal(1, Volatile.Read(ref flushCalls));

        // 2. Monitoring-OFF / control-plane poll fallback: Ping and GetActiveProcesses report OsShutdownPending = true
        //    and ProcessTreeExited remains suppressed (false).
        using var controlClient = new TcpClient { NoDelay = true };
        await controlClient.ConnectAsync(IPAddress.Loopback, server.LocalListenPort.Value, ct);
        NetworkStream controlWire = controlClient.GetStream();

        GuestControlResponse pingResp = await SendGuestControlAsync(
            controlWire,
            new GuestControlRequest("ping-after-shutdown", GuestControlCommands.Ping),
            ct);
        Assert.True(pingResp.Success);
        Assert.True(pingResp.OsShutdownPending);

        GuestControlResponse procResp = await SendGuestControlAsync(
            controlWire,
            new GuestControlRequest("procs-after-shutdown", GuestControlCommands.GetActiveProcesses),
            ct);
        Assert.True(procResp.Success);
        Assert.True(procResp.OsShutdownPending);
        Assert.False(procResp.ProcessTreeExited);

        // 3. Separate server: RailTrackerActions.OsShutdown marks shutdown pending and blocks Exited;
        //    host-initiated ShutdownGuest sets _hostRequestedShutdown so drain skips waiting & flush.
        int hostStopFlushCalls = 0;
        await using var mountManager2 = new Plan9MountManager(startWinFspDispatcher: false);
        string railPipe2 = $"SandvisorTestRailTracker2_{Guid.NewGuid():N}";
        await using GuestControlServer server2 = GuestControlServer.CreateForTcpLoopback(
            listenPort: 0,
            mountManager: mountManager2,
            ownsMountManager: false,
            shutdownAction: _ => Task.CompletedTask,
            railTrackerPipeName: railPipe2,
            launchProcessesWithoutWindow: true);
        server2.OsShutdownDrainStreamTimeoutOverride = TimeSpan.FromSeconds(5);
        server2.OsShutdownDrainPollTimeoutOverride = TimeSpan.FromSeconds(5);
        server2.OsShutdownFlushActionOverride = _ =>
        {
            Interlocked.Increment(ref hostStopFlushCalls);
            return Task.CompletedTask;
        };
        server2.Start();

        await using (var railClient = new NamedPipeClientStream(".", railPipe2, PipeDirection.InOut, PipeOptions.Asynchronous))
        {
            await railClient.ConnectAsync(3000, ct);
            await SendRailMessageAsync(
                railClient,
                new RailTrackerMessage(RailTrackerActions.Start, "sess-1", ProcessId: 4321, ActiveProcessCount: 1, GracePeriodSeconds: 1),
                ct);
            await SendRailMessageAsync(
                railClient,
                new RailTrackerMessage(RailTrackerActions.OsShutdown, "sess-1", ProcessId: 4321, ActiveProcessCount: 1, GracePeriodSeconds: 1),
                ct);
            await SendRailMessageAsync(
                railClient,
                new RailTrackerMessage(RailTrackerActions.Exited, "sess-1", ProcessId: 4321, ActiveProcessCount: 0, GracePeriodSeconds: 1),
                ct);
        }

        await WaitForConditionAsync(() => server2.IsOsShutdownPending, TimeSpan.FromSeconds(3), ct);

        using var controlClient2 = new TcpClient { NoDelay = true };
        await controlClient2.ConnectAsync(IPAddress.Loopback, server2.LocalListenPort!.Value, ct);
        NetworkStream wire2 = controlClient2.GetStream();

        GuestControlResponse procs2 = await SendGuestControlAsync(
            wire2,
            new GuestControlRequest("procs-rail", GuestControlCommands.GetActiveProcesses),
            ct);
        Assert.True(procs2.Success);
        Assert.True(procs2.OsShutdownPending);
        Assert.False(procs2.ProcessTreeExited);

        GuestControlResponse shutdownResp = await SendGuestControlAsync(
            wire2,
            new GuestControlRequest("host-stop", GuestControlCommands.ShutdownGuest),
            ct);
        Assert.True(shutdownResp.Success);

        var sw = Stopwatch.StartNew();
        await server2.NotifyOsShutdownAndDrainAsync(ct);
        sw.Stop();
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(1), $"Host-initiated shutdown drain unexpectedly waited {sw.Elapsed}.");
        Assert.Equal(0, Volatile.Read(ref hostStopFlushCalls));
    }

    [Fact]
    public async Task DetachedGuestReboot_OrchestratorLifecycle_HandlesRebootGuardsLoopCapAndCancellation()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        BaseImageRecord baseImg = await SeedBaseImageAsync("base-reboot", "Win11 Reboot Base", ct);
        SoftwareTemplateRecord template = await CreateTemplateViaPipeAsync("Reboot Template", baseImg.Id, ct);
        SandboxProfile profile = await CreatePersistentSandboxViaPipeAsync("sbx-reboot-1", "Reboot Persistent", template.Id, ct);

        string ownerSid = ProcessTokenHelper.GetCurrentUserSid();
        var ownerCaller = new CallerIdentityInfo(Environment.ProcessId, ownerSid, IsElevatedAdmin: true);
        var otherUserCaller = new CallerIdentityInfo(99999, "S-1-5-21-111111111-222222222-333333333-1001", IsElevatedAdmin: false);
        var unprivOwnerCaller = new CallerIdentityInfo(Environment.ProcessId, ownerSid, IsElevatedAdmin: false);

        var hcs = new HcsComputeManager();
        using var hcn = new HcnNetworkManager();
        await using var standby = new WarmStandbyPool(ConfigStore, hcs, hcn, VhdxManager);
        using var activityLog = new ActivityLogStore();

        var exitTcsByVmId = new Dictionary<string, TaskCompletionSource<string?>>(StringComparer.OrdinalIgnoreCase);
        var exitTcsLock = new Lock();

        TaskCompletionSource<string?> GetOrCreateExitTcs(string vmId)
        {
            lock (exitTcsLock)
            {
                if (!exitTcsByVmId.TryGetValue(vmId, out TaskCompletionSource<string?>? tcs))
                {
                    tcs = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
                    exitTcsByVmId[vmId] = tcs;
                }

                return tcs;
            }
        }

        var coordinator = new SandboxRuntimeCoordinator(
            ConfigStore,
            hcs,
            hcn,
            VhdxManager,
            standby,
            new GuestControlClient(),
            NullLogger.Instance,
            processPollInterval: TimeSpan.FromMilliseconds(40),
            activityLog: activityLog,
            waitForVmExitAsync: (session, token) => GetOrCreateExitTcs(session.ComputeSystemId).Task.WaitAsync(token));

        int telemetryRebootHooks = 0;
        coordinator.AttachTelemetrySessionLifecycleHooks(
            onSandboxStopped: static _ => { },
            onAgentRestarted: static (_, _) => { },
            onSandboxRebooting: _ => Interlocked.Increment(ref telemetryRebootHooks));

        try
        {
            // 1. VirtualReadOnlyPlan9Server handle handoff + Restarting IPC guards + clean atomic swap.
            string pinnedHostFile = Path.Combine(TempRoot, "pinned-readonly.txt");
            await File.WriteAllTextAsync(pinnedHostFile, "persist-across-reboot", Encoding.UTF8, ct);
            SafeFileHandle pinnedHandle = File.OpenHandle(pinnedHostFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var virtualServer = VirtualReadOnlyPlan9Server.CreateForTcpLoopback(static () => null);
            virtualServer.Start();
            var fi = new FileInfo(pinnedHostFile);
            virtualServer.AddOrAppendFile(
                "sv_files",
                "entry-1",
                "pinned-readonly.txt",
                pinnedHostFile,
                pinnedHandle,
                fi.Length,
                fi.CreationTimeUtc,
                fi.LastWriteTimeUtc,
                fi.LastAccessTimeUtc);

            ActiveSandboxSession initialSession = CreateSyntheticRunningSession(
                sandboxId: profile.Id,
                name: profile.Name,
                templateId: template.Id,
                lifecycleMode: LifecycleMode.Persistent,
                vhdxPath: profile.ActiveVhdxPath,
                network: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
                borderAccentHex: "#0071E3",
                ownerSid: ownerSid,
                isTemplateMaintenance: false,
                maintenanceTemplateId: null,
                hasPlan9Device: true);
            initialSession.VirtualPlan9Server = virtualServer;

            // Verify one-shot OsShutdownGraceWindow (cannot be extended by repeated guest hints in same boot).
            initialSession.OsShutdownGraceDuration = TimeSpan.FromMilliseconds(120);
            Assert.True(initialSession.TryBeginOsShutdownGraceWindow());
            Assert.True(initialSession.IsOsShutdownGraceActive);
            Assert.False(initialSession.TryBeginOsShutdownGraceWindow());
            await Task.Delay(170, ct);
            Assert.False(initialSession.IsOsShutdownGraceActive);

            string oldVmId = initialSession.ComputeSystemId;
            var phaseBStarted = new TaskCompletionSource<IReadOnlyList<DetachedVirtualPlan9Entry>?>(TaskCreationOptions.RunContinuationsAsynchronously);
            var phaseBRelease = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

            coordinator.CustomGuestRebootPhaseBAsync = async (oldSess, detachedEntries, token) =>
            {
                phaseBStarted.TrySetResult(detachedEntries);
                await phaseBRelease.Task.WaitAsync(token).ConfigureAwait(false);

                ActiveSandboxSession replacement = CreateReplacementSession(oldSess);
                if (detachedEntries is { Count: > 0 })
                {
                    var nextVirtual = VirtualReadOnlyPlan9Server.CreateForTcpLoopback(static () => null);
                    nextVirtual.Start();
                    for (int i = 0; i < detachedEntries.Count; i++)
                    {
                        nextVirtual.AddDetachedEntry(detachedEntries[i]);
                    }

                    replacement.VirtualPlan9Server = nextVirtual;
                }

                return replacement;
            };

            coordinator.RegisterRunningSessionInternal(initialSession);
            coordinator.StartSessionWatcherInternal(initialSession);

            const string stoppedOnResetJson = """
                {"Status":0,"ExitType":"Normal","Attribution":[{"WorkerExit":{"Type":"StoppedOnReset","Detail":"Reset"}}]}
                """;
            GetOrCreateExitTcs(oldVmId).TrySetResult(stoppedOnResetJson);

            IReadOnlyList<DetachedVirtualPlan9Entry>? handedOffEntries =
                await phaseBStarted.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

            Assert.NotNull(handedOffEntries);
            DetachedVirtualPlan9Entry entry = Assert.Single(handedOffEntries);
            Assert.False(entry.Handle.IsClosed);
            Assert.False(entry.Handle.IsInvalid);
            Assert.Equal("pinned-readonly.txt", entry.VirtualFileName);
            Assert.Equal(1, Volatile.Read(ref telemetryRebootHooks));

            // While Phase B is running, session reports State == Restarting and rejects mutating/live commands with SandboxRestarting.
            Assert.True(coordinator.TryGetRunningSession(profile.Id, out ActiveSandboxSession? midRebootSession));
            Assert.NotNull(midRebootSession);
            Assert.Equal(SandboxInstanceState.Restarting, midRebootSession.State);
            Assert.False(midRebootSession.CanSaveVmState);

            IpcResponse saveStateBlocked = await coordinator.HandleSaveSandboxStateAsync("save-mid", profile.Id, ownerCaller, ct);
            Assert.False(saveStateBlocked.Success);
            Assert.Equal(IpcErrorCodes.SandboxRestarting, saveStateBlocked.ErrorCode);

            // Unauthorized caller attempting StopSandbox mid-reboot MUST be rejected without canceling Phase B!
            IpcResponse unauthStop = await coordinator.HandleStopSandboxAsync("stop-unauth", profile.Id, otherUserCaller, ct);
            Assert.False(unauthStop.Success);
            Assert.Equal(IpcErrorCodes.ElevationRequired, unauthStop.ErrorCode);
            Assert.False(midRebootSession.IsExternalStopRequested);

            // Release Phase B and verify atomic swap to new ComputeSystemId + Running state.
            phaseBRelease.TrySetResult(true);
            await WaitForConditionAsync(
                () => coordinator.TryGetRunningSession(profile.Id, out ActiveSandboxSession? s)
                    && s is not null
                    && s.State == SandboxInstanceState.Running
                    && !string.Equals(s.ComputeSystemId, oldVmId, StringComparison.OrdinalIgnoreCase),
                TimeSpan.FromSeconds(5),
                ct);

            Assert.True(coordinator.TryGetRunningSession(profile.Id, out ActiveSandboxSession? postRebootSession));
            Assert.NotNull(postRebootSession);
            Assert.Equal(1, postRebootSession.RebootCount);
            Assert.NotNull(postRebootSession.VirtualPlan9Server);
            Assert.Equal(1, postRebootSession.VirtualPlan9Server.ShareCount);
            Assert.Contains(
                activityLog.GetSnapshot(),
                e => string.Equals(e.TitleKey, "Activity.SandboxRebooted", StringComparison.Ordinal));

            // 2. Reboot storm guard (max 3 guest reboots in 5 minutes; 4th triggers clean stop + warning activity).
            coordinator.CustomGuestRebootPhaseBAsync = (oldSess, _, _) => Task.FromResult(CreateReplacementSession(oldSess));

            for (int expectedCount = 2; expectedCount <= 3; expectedCount++)
            {
                Assert.True(coordinator.TryGetRunningSession(profile.Id, out ActiveSandboxSession? cur) && cur is not null);
                string prevId = cur.ComputeSystemId;
                GetOrCreateExitTcs(prevId).TrySetResult(stoppedOnResetJson);
                await WaitForConditionAsync(
                    () => coordinator.TryGetRunningSession(profile.Id, out ActiveSandboxSession? s)
                        && s is not null
                        && s.State == SandboxInstanceState.Running
                        && s.RebootCount == expectedCount
                        && !string.Equals(s.ComputeSystemId, prevId, StringComparison.OrdinalIgnoreCase),
                    TimeSpan.FromSeconds(5),
                    ct);
            }

            // 4th reboot within the 5-minute window must be stopped cleanly with Activity.SandboxRebootLoopStopped.
            Assert.True(coordinator.TryGetRunningSession(profile.Id, out ActiveSandboxSession? thirdSession) && thirdSession is not null);
            GetOrCreateExitTcs(thirdSession.ComputeSystemId).TrySetResult(stoppedOnResetJson);
            await WaitForConditionAsync(() => !coordinator.IsRunning(profile.Id), TimeSpan.FromSeconds(5), ct);
            Assert.Contains(
                activityLog.GetSnapshot(),
                e => string.Equals(e.TitleKey, "Activity.SandboxRebootLoopStopped", StringComparison.Ordinal));

            // 3. Zero-Trust guard: Tampered / ForensicHold session MUST NOT auto-reboot on StoppedOnReset.
            int tamperedPhaseBCalls = 0;
            coordinator.CustomGuestRebootPhaseBAsync = (_, _, _) =>
            {
                Interlocked.Increment(ref tamperedPhaseBCalls);
                throw new InvalidOperationException("Tampered session must never enter reboot Phase B.");
            };

            ActiveSandboxSession tamperedSession = CreateSyntheticRunningSession(
                sandboxId: "sbx-tampered-reboot",
                name: "Tampered Sandbox",
                templateId: template.Id,
                lifecycleMode: LifecycleMode.Ephemeral,
                vhdxPath: Path.Combine(TempRoot, "tampered.vhdx"),
                network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
                borderAccentHex: "#0071E3",
                ownerSid: ownerSid,
                isTemplateMaintenance: false,
                maintenanceTemplateId: null,
                hasPlan9Device: false);
            tamperedSession.AgentHealth = GuestAgentHealth.Tampered;
            _ = tamperedSession.TryActivateForensicHold("Test tamper guard");
            coordinator.RegisterRunningSessionInternal(tamperedSession);
            coordinator.StartSessionWatcherInternal(tamperedSession);

            GetOrCreateExitTcs(tamperedSession.ComputeSystemId).TrySetResult(stoppedOnResetJson);
            await WaitForConditionAsync(() => !coordinator.IsRunning(tamperedSession.SandboxId), TimeSpan.FromSeconds(5), ct);
            Assert.Equal(0, Volatile.Read(ref tamperedPhaseBCalls));

            // 4. Template Maintenance reboot + HasRestartingTemplateMaintenance for unprivileged callers + mid-reboot Stop cancellation.
            var maintPhaseBStarted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var maintPhaseBCanceled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            coordinator.CustomGuestRebootPhaseBAsync = async (_, _, token) =>
            {
                maintPhaseBStarted.TrySetResult(true);
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(30), token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    maintPhaseBCanceled.TrySetResult(true);
                    throw;
                }

                throw new InvalidOperationException("Expected StopSandbox to cancel Phase B.");
            };

            string maintId = SandboxRuntimeCoordinator.GetMaintenanceSandboxId(template.Id);
            ActiveSandboxSession maintSession = CreateSyntheticRunningSession(
                sandboxId: maintId,
                name: template.Name,
                templateId: template.Id,
                lifecycleMode: LifecycleMode.Persistent,
                vhdxPath: template.VhdxPath,
                network: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
                borderAccentHex: "#FF9F0A",
                ownerSid: ownerSid,
                isTemplateMaintenance: true,
                maintenanceTemplateId: template.Id,
                hasPlan9Device: false);
            coordinator.RegisterRunningSessionInternal(maintSession);
            coordinator.StartSessionWatcherInternal(maintSession);

            GetOrCreateExitTcs(maintSession.ComputeSystemId).TrySetResult(stoppedOnResetJson);
            await maintPhaseBStarted.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

            IReadOnlyList<RunningSandboxInfo> unprivVisible = coordinator.GetRunningSandboxesSnapshotForCaller(
                unprivOwnerCaller,
                isAdmin: false,
                out _,
                out bool hasActiveMaint,
                out bool hasRestartingMaint);
            Assert.DoesNotContain(unprivVisible, s => string.Equals(s.SandboxId, maintId, StringComparison.OrdinalIgnoreCase));
            Assert.True(hasActiveMaint);
            Assert.True(hasRestartingMaint);

            // Authorized admin StopSandbox mid-reboot cancels Phase B cleanly without lock deadlock.
            IpcResponse stopMaintResp = await coordinator.HandleStopSandboxAsync("stop-maint-mid-reboot", maintId, ownerCaller, ct);
            Assert.True(stopMaintResp.Success, stopMaintResp.ErrorMessage);
            Assert.True(await maintPhaseBCanceled.Task.WaitAsync(TimeSpan.FromSeconds(5), ct));
            Assert.False(coordinator.IsRunning(maintId));

            // 5. Regression: canceled caller token mid-drain must still finish teardown (zero zombie Restarting session).
            var cancelDrainPhaseBStarted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var cancelDrainPhaseBRelease = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            coordinator.CustomGuestRebootPhaseBAsync = async (_, _, token) =>
            {
                cancelDrainPhaseBStarted.TrySetResult(true);
                await cancelDrainPhaseBRelease.Task.WaitAsync(TimeSpan.FromSeconds(5), CancellationToken.None).ConfigureAwait(false);
                token.ThrowIfCancellationRequested();
                throw new InvalidOperationException("Expected cancellation after drain release.");
            };

            ActiveSandboxSession cancelDrainSession = CreateSyntheticRunningSession(
                sandboxId: "sbx-cancel-drain",
                name: "Cancel Drain Test",
                templateId: template.Id,
                lifecycleMode: LifecycleMode.Ephemeral,
                vhdxPath: Path.Combine(TempRoot, "cancel-drain.vhdx"),
                network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
                borderAccentHex: "#0071E3",
                ownerSid: ownerSid,
                isTemplateMaintenance: false,
                maintenanceTemplateId: null,
                hasPlan9Device: false);
            coordinator.RegisterRunningSessionInternal(cancelDrainSession);
            coordinator.StartSessionWatcherInternal(cancelDrainSession);

            GetOrCreateExitTcs(cancelDrainSession.ComputeSystemId).TrySetResult(stoppedOnResetJson);
            await cancelDrainPhaseBStarted.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

            using var callerCts = new CancellationTokenSource();
            Task<IpcResponse> stopWhileDrainCanceled = coordinator.HandleStopSandboxAsync(
                "stop-cancel-drain",
                cancelDrainSession.SandboxId,
                ownerCaller,
                callerCts.Token);
            await WaitForConditionAsync(() => cancelDrainSession.IsExternalStopRequested, TimeSpan.FromSeconds(3), ct);
            await callerCts.CancelAsync();
            cancelDrainPhaseBRelease.TrySetResult(true);

            IpcResponse stopDrainResp = await stopWhileDrainCanceled.WaitAsync(TimeSpan.FromSeconds(5), ct);
            Assert.True(stopDrainResp.Success, stopDrainResp.ErrorMessage);
            Assert.False(coordinator.IsRunning(cancelDrainSession.SandboxId));
        }
        finally
        {
            await coordinator.StopAllSessionsBestEffortAsync();
        }
    }

    [Fact]
    public async Task StopSandbox_WhileWindowsInItRestarts_DoesNotWaitForTheWatcherForever()
    {
        // The stop holds the sandbox lock and waits for the watcher, and a restart makes the watcher wait for that lock.
        CancellationToken ct = TestContext.Current.CancellationToken;
        string ownerSid = ProcessTokenHelper.GetCurrentUserSid();
        var caller = new CallerIdentityInfo(Environment.ProcessId, ownerSid, IsElevatedAdmin: true);
        var hcs = new HcsComputeManager();
        using var hcn = new HcnNetworkManager();
        await using var standby = new WarmStandbyPool(ConfigStore, hcs, hcn, VhdxManager);
        var vmExit = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var coordinator = new SandboxRuntimeCoordinator(
            ConfigStore,
            hcs,
            hcn,
            VhdxManager,
            standby,
            new GuestControlClient(),
            NullLogger.Instance,
            waitForVmExitAsync: (_, token) => vmExit.Task.WaitAsync(token));
        ActiveSandboxSession session = CreateSyntheticRunningSession(
            sandboxId: "sbx-stop-restart",
            name: "Stop During Restart",
            templateId: "tpl-stop-restart",
            lifecycleMode: LifecycleMode.Ephemeral,
            vhdxPath: Path.Combine(TempRoot, "stop-restart.vhdx"),
            network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            borderAccentHex: "#0071E3",
            ownerSid: ownerSid,
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false);
        coordinator.RegisterRunningSessionInternal(session);
        coordinator.StartSessionWatcherInternal(session);

        // Something else is busy with the sandbox, so first the stop and then the watcher queue up for its lock.
        IDisposable otherWork = await coordinator.AcquireSandboxLockAsync(session.SandboxId, ct);
        Task<IpcResponse> stop = coordinator.HandleStopSandboxAsync("stop", session.SandboxId, caller, ct);
        vmExit.SetResult("""
            {"Status":0,"ExitType":"Normal","Attribution":[{"WorkerExit":{"Type":"StoppedOnReset","Detail":"Reset"}}]}
            """);
        await Task.Delay(TimeSpan.FromMilliseconds(500), ct);
        otherWork.Dispose();

        IpcResponse response = await stop.WaitAsync(TimeSpan.FromSeconds(20), ct);
        Assert.True(response.Success, response.ErrorMessage);
        Assert.False(coordinator.IsRunning(session.SandboxId));
        (await coordinator.AcquireSandboxLockAsync(session.SandboxId, ct).WaitAsync(TimeSpan.FromSeconds(5), ct)).Dispose();
    }

    [Fact]
    public void Cli_MapsSandboxRestarting_ToRetryablePreconditionFailed()
    {
        var resp = new IpcResponse(
            RequestId: "req-1",
            Success: false,
            ErrorMessage: "Sandbox 'sbx-1' is restarting.",
            ErrorCode: IpcErrorCodes.SandboxRestarting);

        CliException ex = CliException.FromIpcResponse(resp, "fallback");
        Assert.Equal(CliExitCodes.PreconditionFailed, ex.Error.ExitCode);
        Assert.Equal(IpcErrorCodes.SandboxRestarting, ex.Error.Code);
        Assert.True(ex.Error.Retryable);
    }

    private static async Task SendRailMessageAsync(
        NamedPipeClientStream pipe,
        RailTrackerMessage message,
        CancellationToken ct)
    {
        await IpcFraming.SendAsync(pipe, message, RailTrackerJsonContext.Default.RailTrackerMessage, ct).ConfigureAwait(false);
        RailTrackerAck? ack = await IpcFraming.ReceiveAsync(pipe, RailTrackerJsonContext.Default.RailTrackerAck, ct).ConfigureAwait(false);
        Assert.NotNull(ack);
        Assert.True(ack.Success, ack.ErrorMessage);
    }

    private static ActiveSandboxSession CreateReplacementSession(ActiveSandboxSession oldSess)
    {
        var tunnel = new LoopbackHvSocketTunnel(
            static _ => Task.FromResult<Stream>(new MemoryStream()),
            authorizedUserSid: oldSess.OwnerSid);
        _ = tunnel.Start();

        return new ActiveSandboxSession(
            sandboxId: oldSess.SandboxId,
            computeSystemId: Guid.NewGuid().ToString("D"),
            runtimeVmId: Guid.Empty,
            name: oldSess.Name,
            templateId: oldSess.TemplateId,
            lifecycleMode: oldSess.LifecycleMode,
            vhdxPath: oldSess.VhdxPath,
            vmgsPath: oldSess.VmgsPath,
            systemHandle: new SafeHcsSystemHandle(),
            rdpTunnel: tunnel,
            networkEndpoint: null,
            effectiveNetwork: oldSess.EffectiveNetwork,
            borderAccentHex: oldSess.BorderAccentHex,
            guestUsername: oldSess.GuestUsername,
            protectedPasswordBase64: oldSess.ProtectedPasswordBase64,
            ownerSid: oldSess.OwnerSid,
            isTemplateMaintenance: oldSess.IsTemplateMaintenance,
            maintenanceTemplateId: oldSess.MaintenanceTemplateId,
            hasPlan9Device: oldSess.HasPlan9Device,
            canSaveVmState: !oldSess.IsTemplateMaintenance && oldSess.LifecycleMode == LifecycleMode.Persistent && !oldSess.HasPlan9Device,
            initialProfileMounts: null,
            initialExtraShares: null,
            initialState: oldSess.IsTemplateMaintenance ? SandboxInstanceState.Maintenance : SandboxInstanceState.Running,
            startedAtUtc: DateTimeOffset.UtcNow,
            initialSessionStartedAtUtc: oldSess.InitialSessionStartedAtUtc,
            rebootCount: oldSess.RebootCount + 1,
            recentGuestRebootTimestamps: oldSess.GetRecentGuestRebootTimestampsSnapshot());
    }
}
