using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO.Compression;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.App.Services;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.GuestAgent.Services;
using Sandvisor.GuestAgent.WinFsp;
using Sandvisor.Service.Ipc;
using Sandvisor.Service.Orchestration;
using Sandvisor.Tests.Helpers;
using Xunit;

namespace Sandvisor.Tests.Integration;

[SuppressMessage(
    "Naming",
    "CA1707:Identifiers should not contain underscores",
    Justification = "xUnit integration test naming convention.")]
public sealed class WarmStandbyPoolIntegrationTests : ServiceOrchestratorTestBase
{
    [Fact]
    public void WarmStandbyPoolConfigurationMatchRejectsCpuAndMemoryMismatchAndAcceptsExactMatch()
    {
        using var dummyHandle = new SafeHcsSystemHandle();
        var candidate = new ActiveVmHandle(
            computeSystemId: "standby-vm-01",
            runtimeVmId: Guid.NewGuid(),
            systemHandle: dummyHandle,
            templateId: "tpl-win11-base",
            templateName: "Windows 11 Base",
            baseImageId: "img-win11",
            guestUsername: SandvisorConstants.DefaultGuestUsername,
            protectedPasswordBase64: string.Empty,
            ephemeralVhdxPath: Path.Combine(TempRoot, "standby.vhdx"),
            vmgsPath: Path.Combine(TempRoot, "standby.vmgs"),
            networkEndpoint: null,
            networkMode: NetworkIsolationMode.InternetOnly,
            seedPlan9Share: null,
            bootedAtUtc: DateTimeOffset.UtcNow,
            guestAgentReady: true,
            gpuMode: GpuMode.Default,
            hasGpuPv: true,
            processorCount: 4,
            memoryLimitMb: 4096);

        // Exact match (including case-insensitive template ID) and unspecified optional bounds succeed.
        Assert.True(WarmStandbyPool.IsStandbyConfigurationMatch(
            candidate,
            "TPL-WIN11-BASE",
            NetworkIsolationMode.InternetOnly,
            GpuMode.Default,
            processorCount: 4,
            memoryLimitMb: 4096));
        Assert.True(WarmStandbyPool.IsStandbyConfigurationMatch(
            candidate,
            "tpl-win11-base",
            NetworkIsolationMode.InternetOnly,
            GpuMode.Default));

        // CPU mismatch or Memory mismatch must reject reuse.
        Assert.False(WarmStandbyPool.IsStandbyConfigurationMatch(
            candidate,
            "tpl-win11-base",
            NetworkIsolationMode.InternetOnly,
            GpuMode.Default,
            processorCount: 8,
            memoryLimitMb: 4096));
        Assert.False(WarmStandbyPool.IsStandbyConfigurationMatch(
            candidate,
            "tpl-win11-base",
            NetworkIsolationMode.InternetOnly,
            GpuMode.Default,
            processorCount: 4,
            memoryLimitMb: 8192));

        // Network, GPU, or Template mismatches must also reject reuse.
        Assert.False(WarmStandbyPool.IsStandbyConfigurationMatch(
            candidate,
            "tpl-win11-base",
            NetworkIsolationMode.AirGapped,
            GpuMode.Default,
            processorCount: 4,
            memoryLimitMb: 4096));
        Assert.False(WarmStandbyPool.IsStandbyConfigurationMatch(
            candidate,
            "tpl-win11-base",
            NetworkIsolationMode.InternetOnly,
            GpuMode.Disabled,
            processorCount: 4,
            memoryLimitMb: 4096));
        Assert.False(WarmStandbyPool.IsStandbyConfigurationMatch(
            candidate,
            "tpl-other",
            NetworkIsolationMode.InternetOnly,
            GpuMode.Default,
            processorCount: 4,
            memoryLimitMb: 4096));
    }

    [Fact]
    public void ResolveTemplateMaintenanceNetworkPreservesMatchingCustomProfileAndFallsBackOnModeMismatch()
    {
        var natCustomProfile = new NetworkProfileConfig(
            Mode: NetworkIsolationMode.StandardNat,
            WhitelistRules:
            [
                new NetworkWhitelistRule("wl-repo", "Internal Package Feed", "10.20.30.0/24", "TCP", "443,8443"),
            ],
            PortMappings:
            [
                new PortMappingRule("TCP", 80, 8080),
            ]);

        SandvisorGlobalSettings matchingNatSettings = new(
            DataRootPath: DataRoot,
            TemplateNetworkMode: NetworkIsolationMode.StandardNat,
            TemplateCustomNetworkProfile: natCustomProfile);
        NetworkProfileConfig resolvedNat = SandboxRuntimeCoordinator.ResolveTemplateMaintenanceNetwork(matchingNatSettings);
        Assert.Same(natCustomProfile, resolvedNat);
        Assert.Equal("10.20.30.0/24", Assert.Single(resolvedNat.WhitelistRules!).RemoteAddressPrefix);

        var bridgeCustomProfile = new NetworkProfileConfig(
            Mode: NetworkIsolationMode.Transparent,
            ExternalAdapterName: "Ethernet0");

        SandvisorGlobalSettings matchingBridgeSettings = new(
            DataRootPath: DataRoot,
            TemplateNetworkMode: NetworkIsolationMode.Transparent,
            TemplateCustomNetworkProfile: bridgeCustomProfile);
        NetworkProfileConfig resolvedBridge = SandboxRuntimeCoordinator.ResolveTemplateMaintenanceNetwork(matchingBridgeSettings);
        Assert.Same(bridgeCustomProfile, resolvedBridge);
        Assert.Equal("Ethernet0", resolvedBridge.ExternalAdapterName);

        // Mode mismatch (Transparent requested while stored custom profile is StandardNat) must fall back cleanly.
        SandvisorGlobalSettings mismatchedModeSettings = new(
            DataRootPath: DataRoot,
            TemplateNetworkMode: NetworkIsolationMode.Transparent,
            TemplateCustomNetworkProfile: natCustomProfile);
        NetworkProfileConfig resolvedMismatch = SandboxRuntimeCoordinator.ResolveTemplateMaintenanceNetwork(mismatchedModeSettings);
        Assert.Equal(NetworkIsolationMode.Transparent, resolvedMismatch.Mode);
        Assert.Null(resolvedMismatch.ExternalAdapterName);
        Assert.Null(resolvedMismatch.WhitelistRules);

        // Non-custom mode (InternetOnly) ignores stale custom profiles.
        SandvisorGlobalSettings nonCustomModeSettings = new(
            DataRootPath: DataRoot,
            TemplateNetworkMode: NetworkIsolationMode.InternetOnly,
            TemplateCustomNetworkProfile: natCustomProfile);
        NetworkProfileConfig resolvedInternetOnly = SandboxRuntimeCoordinator.ResolveTemplateMaintenanceNetwork(nonCustomModeSettings);
        Assert.Equal(NetworkIsolationMode.InternetOnly, resolvedInternetOnly.Mode);
        Assert.Null(resolvedInternetOnly.WhitelistRules);
    }

    [Fact]
    public async Task WarmStandbyPoolAdoptionForegroundDeferralCooldownAndGpuHashCachingWorkEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        ConfigStore.EnsureDirectoryStructure();

        string baseVhdx = Path.Combine(ConfigStore.BaseImagesDirectory, "base-standby-perf.vhdx");
        string tplVhdx = Path.Combine(ConfigStore.TemplatesDirectory, "tpl-standby-perf.vhdx");
        await File.WriteAllBytesAsync(baseVhdx, [1, 2, 3, 4], ct);
        await File.WriteAllBytesAsync(tplVhdx, [5, 6, 7, 8], ct);

        DateTimeOffset now = DateTimeOffset.UtcNow;
        var baseRecord = new BaseImageRecord(
            Id: "base-standby-perf",
            Name: "Win11 Perf Base",
            EditionName: "Windows 11 Pro",
            VhdxPath: baseVhdx,
            VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
            FileSizeBytes: 4,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: now,
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);
        var templateRecord = new SoftwareTemplateRecord(
            Id: "tpl-standby-perf",
            Name: "Perf Template",
            Description: "Warm standby concurrency verification",
            BaseImageId: baseRecord.Id,
            VhdxPath: tplVhdx,
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        await ConfigStore.UpsertBaseImageAsync(baseRecord, ct);
        await ConfigStore.UpsertTemplateAsync(templateRecord, ct);
        SandvisorGlobalSettings settings = await ConfigStore.GetSettingsAsync(ct);
        await ConfigStore.UpdateSettingsAsync(
            settings with
            {
                EnableWarmStandby = true,
                DefaultTemplateId = templateRecord.Id,
                DefaultNetworkMode = NetworkIsolationMode.AirGapped,
                DefaultGpuMode = GpuMode.Disabled,
                DefaultProcessorCount = 4,
                DefaultMemoryLimitMb = 4096,
            },
            ct);

        int bootCount = 0;
        int pauseCount = 0;
        int resumeCount = 0;
        int teardownCount = 0;
        var bootStartedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var allowBootFinishTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        await using var pool = new WarmStandbyPool(
            ConfigStore,
            new HcsComputeManager(),
            new HcnNetworkManager(),
            new VhdxManager())
        {
            PostClaimCooldown = TimeSpan.FromMilliseconds(180),
            RetryBackoffDelays = [],
            CustomPauseVmAsync = (_, _) =>
            {
                Interlocked.Increment(ref pauseCount);
                return Task.CompletedTask;
            },
            CustomResumeVmAsync = (_, _) =>
            {
                Interlocked.Increment(ref resumeCount);
                return Task.CompletedTask;
            },
            CustomTeardownVmAsync = _ =>
            {
                Interlocked.Increment(ref teardownCount);
                return Task.CompletedTask;
            },
        };

        ActiveVmHandle CreateHandle(WarmStandbyPool.ReplenishBootContext ctx, int seq)
        {
            string id = $"vm-{seq}-{Guid.NewGuid():N}";
            string diffPath = Path.Combine(ConfigStore.EphemeralDirectory, $"standby-{seq}.vhdx");
            return new ActiveVmHandle(
                computeSystemId: id,
                runtimeVmId: Guid.NewGuid(),
                systemHandle: new SafeHcsSystemHandle(new nint(seq + 100), ownsHandle: false),
                templateId: ctx.Template.Id,
                templateName: ctx.Template.Name,
                baseImageId: ctx.BaseImage.Id,
                guestUsername: SandvisorConstants.DefaultGuestUsername,
                protectedPasswordBase64: string.Empty,
                ephemeralVhdxPath: diffPath,
                vmgsPath: Path.ChangeExtension(diffPath, ".vmgs"),
                networkEndpoint: null,
                networkMode: ctx.NetworkMode,
                seedPlan9Share: null,
                bootedAtUtc: DateTimeOffset.UtcNow,
                guestAgentReady: true,
                templateVhdxPath: ctx.Template.VhdxPath,
                gpuMode: ctx.GpuMode,
                hasGpuPv: ctx.GpuMode != GpuMode.Disabled,
                processorCount: ctx.ProcessorCount,
                memoryLimitMb: ctx.MemoryLimitMb,
                gpuDriverCacheHash: ctx.GpuMode != GpuMode.Disabled ? "hash-gpu-v1" : null,
                guestAgentInstanceId: $"agent-{seq}",
                guestAgentUpToDate: true);
        }

        pool.CustomReplenishBootAsync = async (ctx, token) =>
        {
            int seq = Interlocked.Increment(ref bootCount);
            if (seq == 1)
            {
                bootStartedTcs.TrySetResult();
                await allowBootFinishTcs.Task.WaitAsync(token);
            }

            return CreateHandle(ctx, seq);
        };

        // 1. Start replenish #1, pause it mid-boot, and verify matching adoption + single-adopter exclusivity
        //    + zero Pause/Resume overhead on direct pre-pause handoff.
        await pool.ReconcileAsync(ct);
        await bootStartedTcs.Task.WaitAsync(TimeSpan.FromSeconds(3), ct);

        Task<ActiveVmHandle?> adopter1Task = pool.TryClaimStandbyAsync(
            templateRecord.Id,
            NetworkIsolationMode.AirGapped,
            GpuMode.Disabled,
            processorCount: 4,
            memoryLimitMb: 4096,
            cancellationToken: ct);

        // Wait briefly for adopter1 to attach, then launch a 2nd concurrent matching caller:
        // it must immediately get null instead of waiting on boot #1.
        await Task.Delay(40, ct);
        ActiveVmHandle? concurrentSecond = await pool.TryClaimStandbyAsync(
            templateRecord.Id,
            NetworkIsolationMode.AirGapped,
            GpuMode.Disabled,
            processorCount: 4,
            memoryLimitMb: 4096,
            cancellationToken: ct);
        Assert.Null(concurrentSecond);
        Assert.False(adopter1Task.IsCompleted);

        allowBootFinishTcs.TrySetResult();
        ActiveVmHandle? adopted1 = await adopter1Task.WaitAsync(TimeSpan.FromSeconds(3), ct);
        Assert.NotNull(adopted1);
        Assert.Equal("agent-1", adopted1.GuestAgentInstanceId);
        Assert.True(adopted1.GuestAgentUpToDate);
        Assert.Equal(1, Volatile.Read(ref bootCount));
        Assert.Equal(0, Volatile.Read(ref pauseCount));
        Assert.Equal(0, Volatile.Read(ref resumeCount));

        // 2. Post-claim cooldown gates NeedsRecovery() and immediate ReconcileAsync(), then auto-replenishes.
        Assert.False(pool.NeedsRecovery());
        await pool.ReconcileAsync(ct);
        Assert.Equal(1, Volatile.Read(ref bootCount));

        await WaitForConditionAsync(
            () => pool.GetStatus().Ready && Volatile.Read(ref bootCount) == 2,
            TimeSpan.FromSeconds(5),
            ct);
        Assert.Equal(1, Volatile.Read(ref pauseCount));

        // Claim the ready standby (#2) -> invokes Resume once, clears standby, arms cooldown again.
        ActiveVmHandle? claimed2 = await pool.TryClaimStandbyAsync(
            templateRecord.Id,
            NetworkIsolationMode.AirGapped,
            GpuMode.Disabled,
            processorCount: 4,
            memoryLimitMb: 4096,
            cancellationToken: ct);
        Assert.NotNull(claimed2);
        Assert.Equal(1, Volatile.Read(ref resumeCount));

        // 3. Foreground cold-boot RAII lease defers replenishment even after cooldown expires;
        //    claiming on miss does NOT spawn a competing replenish; releasing lease triggers replenish #3.
        //    Configure boot #3 delegate BEFORE disposing the cold-boot lease so there is no race.
        var boot3StartedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var boot3FinishTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using (pool.BeginForegroundColdBoot())
        {
            await Task.Delay(260, ct);
            Assert.False(pool.NeedsRecovery());
            await pool.ReconcileAsync(ct);
            ActiveVmHandle? missWhileColdBooting = await pool.TryClaimStandbyAsync(
                templateRecord.Id,
                NetworkIsolationMode.AirGapped,
                GpuMode.Disabled,
                processorCount: 4,
                memoryLimitMb: 4096,
                cancellationToken: ct);
            Assert.Null(missWhileColdBooting);
            Assert.Equal(2, Volatile.Read(ref bootCount));

            pool.CustomReplenishBootAsync = async (ctx, token) =>
            {
                int seq = Interlocked.Increment(ref bootCount);
                if (seq == 3)
                {
                    boot3StartedTcs.TrySetResult();
                    await boot3FinishTcs.Task.WaitAsync(token);
                }

                return CreateHandle(ctx, seq);
            };
        }

        await boot3StartedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

        using var callerCancelCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        Task<ActiveVmHandle?> canceledAdopterTask = pool.TryClaimStandbyAsync(
            templateRecord.Id,
            NetworkIsolationMode.AirGapped,
            GpuMode.Disabled,
            processorCount: 4,
            memoryLimitMb: 4096,
            cancellationToken: callerCancelCts.Token);
        await Task.Delay(40, ct);
        await callerCancelCts.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => canceledAdopterTask);

        // Replenish #3 must still finish cleanly and park in _standby!
        boot3FinishTcs.TrySetResult();
        await WaitForConditionAsync(() => pool.GetStatus().Ready, TimeSpan.FromSeconds(3), ct);
        Assert.Equal(3, Volatile.Read(ref bootCount));

        // 4. InvalidateTemplateAsync wakes a waiting adopter cleanly with null (no hang),
        //    and GPU driver hash caching avoids re-scanning on repeated reconciles/claims.
        int gpuHashCalls = 0;
        pool.GpuDriverHashCacheTtl = TimeSpan.FromSeconds(30);
        pool.CustomGpuDriverHashResolver = _ =>
        {
            Interlocked.Increment(ref gpuHashCalls);
            return "hash-gpu-v1";
        };
        var boot4StartedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var boot4BlockTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        pool.CustomReplenishBootAsync = async (ctx, token) =>
        {
            int seq = Interlocked.Increment(ref bootCount);
            boot4StartedTcs.TrySetResult();
            await boot4BlockTcs.Task.WaitAsync(token);
            return CreateHandle(ctx, seq);
        };

        await ConfigStore.UpdateSettingsAsync(
            (await ConfigStore.GetSettingsAsync(ct)) with { DefaultGpuMode = GpuMode.Default },
            ct);
        await pool.ReconcileAsync(ct);
        await boot4StartedTcs.Task.WaitAsync(TimeSpan.FromSeconds(3), ct);

        Task<ActiveVmHandle?> invalidatedAdopterTask = pool.TryClaimStandbyAsync(
            templateRecord.Id,
            NetworkIsolationMode.AirGapped,
            GpuMode.Default,
            processorCount: 4,
            memoryLimitMb: 4096,
            cancellationToken: ct);
        await Task.Delay(40, ct);

        await pool.InvalidateTemplateAsync(templateRecord.Id, ct);
        ActiveVmHandle? afterInvalidate = await invalidatedAdopterTask.WaitAsync(TimeSpan.FromSeconds(3), ct);
        Assert.Null(afterInvalidate);
        Assert.Equal(1, Volatile.Read(ref gpuHashCalls));
        Assert.True(Volatile.Read(ref teardownCount) >= 1);

        // 5. Regression: attempting to adopt while a failing replenish is mid-teardown must immediately
        //    return null (never attach to a closed slot and hang).
        var teardownStartedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var allowTeardownFinishTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        pool.CustomTeardownVmAsync = async _ =>
        {
            Interlocked.Increment(ref teardownCount);
            teardownStartedTcs.TrySetResult();
            await allowTeardownFinishTcs.Task;
        };
        pool.CustomPauseVmAsync = (_, _) => throw new InvalidOperationException("Simulated pause failure.");
        pool.CustomReplenishBootAsync = (ctx, _) =>
        {
            int seq = Interlocked.Increment(ref bootCount);
            return Task.FromResult(CreateHandle(ctx, seq));
        };

        try
        {
            await ConfigStore.UpdateSettingsAsync(
                (await ConfigStore.GetSettingsAsync(ct)) with { DefaultGpuMode = GpuMode.Disabled },
                ct);
            await pool.ReconcileAsync(ct);
            await teardownStartedTcs.Task.WaitAsync(TimeSpan.FromSeconds(3), ct);

            // Must return null promptly even while teardown is still blocked!
            ActiveVmHandle? duringTeardown = await pool.TryClaimStandbyAsync(
                templateRecord.Id,
                NetworkIsolationMode.AirGapped,
                GpuMode.Disabled,
                processorCount: 4,
                memoryLimitMb: 4096,
                cancellationToken: ct).WaitAsync(TimeSpan.FromSeconds(2), ct);
            Assert.Null(duringTeardown);
        }
        finally
        {
            allowTeardownFinishTcs.TrySetResult();
        }
    }

    [Fact]
    public async Task WarmStandbyPoolDefersDuringModernStandbyPreservesReadyVmAndRecoversAfterResume()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        ConfigStore.EnsureDirectoryStructure();

        string baseVhdx = Path.Combine(ConfigStore.BaseImagesDirectory, "base-standby-power.vhdx");
        string tplVhdx = Path.Combine(ConfigStore.TemplatesDirectory, "tpl-standby-power.vhdx");
        await File.WriteAllBytesAsync(baseVhdx, [1, 2, 3, 4], ct);
        await File.WriteAllBytesAsync(tplVhdx, [5, 6, 7, 8], ct);

        DateTimeOffset now = DateTimeOffset.UtcNow;
        var baseRecord = new BaseImageRecord(
            Id: "base-standby-power",
            Name: "Win11 Power Base",
            EditionName: "Windows 11 Pro",
            VhdxPath: baseVhdx,
            VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
            FileSizeBytes: 4,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: now,
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);
        var templateRecord = new SoftwareTemplateRecord(
            Id: "tpl-standby-power",
            Name: "Power Template",
            Description: "Warm standby Modern Standby sleep/resume verification",
            BaseImageId: baseRecord.Id,
            VhdxPath: tplVhdx,
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        await ConfigStore.UpsertBaseImageAsync(baseRecord, ct);
        await ConfigStore.UpsertTemplateAsync(templateRecord, ct);
        SandvisorGlobalSettings settings = await ConfigStore.GetSettingsAsync(ct);
        await ConfigStore.UpdateSettingsAsync(
            settings with
            {
                EnableWarmStandby = true,
                DefaultTemplateId = templateRecord.Id,
                DefaultNetworkMode = NetworkIsolationMode.AirGapped,
                DefaultGpuMode = GpuMode.Default,
                DefaultProcessorCount = 4,
                DefaultMemoryLimitMb = 4096,
            },
            ct);

        int bootCount = 0;
        int teardownCount = 0;
        int gpuHashCalls = 0;

        ActiveVmHandle CreateHandle(WarmStandbyPool.ReplenishBootContext ctx, int seq)
        {
            string id = $"vm-pwr-{seq}-{Guid.NewGuid():N}";
            string diffPath = Path.Combine(ConfigStore.EphemeralDirectory, $"standby-pwr-{seq}.vhdx");
            return new ActiveVmHandle(
                computeSystemId: id,
                runtimeVmId: Guid.NewGuid(),
                systemHandle: new SafeHcsSystemHandle(new nint(seq + 500), ownsHandle: false),
                templateId: ctx.Template.Id,
                templateName: ctx.Template.Name,
                baseImageId: ctx.BaseImage.Id,
                guestUsername: SandvisorConstants.DefaultGuestUsername,
                protectedPasswordBase64: string.Empty,
                ephemeralVhdxPath: diffPath,
                vmgsPath: Path.ChangeExtension(diffPath, ".vmgs"),
                networkEndpoint: null,
                networkMode: ctx.NetworkMode,
                seedPlan9Share: null,
                bootedAtUtc: DateTimeOffset.UtcNow,
                guestAgentReady: true,
                templateVhdxPath: ctx.Template.VhdxPath,
                gpuMode: ctx.GpuMode,
                hasGpuPv: ctx.GpuMode != GpuMode.Disabled,
                processorCount: ctx.ProcessorCount,
                memoryLimitMb: ctx.MemoryLimitMb,
                gpuDriverCacheHash: ctx.GpuMode != GpuMode.Disabled ? "hash-pwr" : null,
                guestAgentInstanceId: $"agent-pwr-{seq}",
                guestAgentUpToDate: true);
        }

        using SystemPowerMonitor powerMonitor = SystemPowerMonitor.CreateManualForTesting(
            isModernStandbyPlatform: true,
            initialConsoleDisplayOff: true);
        using var hcn = new HcnNetworkManager(wfpSubLayerKey: Guid.NewGuid());
        var vhdx = new VhdxManager();
        var hcs = new HcsComputeManager();
        var pool = new WarmStandbyPool(ConfigStore, hcs, hcn, vhdx)
        {
            PostClaimCooldown = TimeSpan.Zero,
            PostResumeReconcileDelay = TimeSpan.FromMilliseconds(40),
            RetryBackoffDelays = [TimeSpan.FromMilliseconds(20)],
            CustomPauseVmAsync = (_, _) => Task.CompletedTask,
            CustomResumeVmAsync = (_, _) => Task.CompletedTask,
            CustomTeardownVmAsync = _ =>
            {
                Interlocked.Increment(ref teardownCount);
                return Task.CompletedTask;
            },
            CustomGpuDriverHashResolver = _ =>
            {
                Interlocked.Increment(ref gpuHashCalls);
                return "hash-pwr";
            },
            CustomReplenishBootAsync = (ctx, _) =>
            {
                int seq = Interlocked.Increment(ref bootCount);
                return Task.FromResult(CreateHandle(ctx, seq));
            },
        };

        await using var orchestrator = new SandboxOrchestrator(
            ConfigStore,
            hcs,
            hcn,
            vhdx,
            new BaseImageBuilder(vhdx),
            pool,
            templateProvisioningHook: null,
            ownsDependencies: false,
            hostPrerequisiteProbe: FakeHostPrerequisiteProbe.CreateReady(),
            systemPowerMonitor: powerMonitor);

        await orchestrator.InitializeAsync(ct);

        // 1. Service started while already in Modern Standby: StartAsync populates Enabled=true
        //    without launching any standby VM or burning GPU DriverStore scans.
        await pool.StartAsync(ct);
        WarmStandbyStatus whileAsleep = pool.GetStatus();
        Assert.True(whileAsleep.Enabled);
        Assert.False(whileAsleep.Ready);
        Assert.False(whileAsleep.IsPreparing);
        Assert.Null(whileAsleep.LastError);
        Assert.False(pool.NeedsRecovery());
        Assert.Equal(0, Volatile.Read(ref bootCount));
        Assert.Equal(0, Volatile.Read(ref gpuHashCalls));

        // 2. Host wakes up (display Off -> On): debounced reconcile automatically pre-boots standby #1
        //    and computes the GPU driver hash only after wake.
        powerMonitor.SimulateConsoleDisplayStateForTesting(1u);
        await WaitForConditionAsync(
            () => pool.GetStatus().Ready && Volatile.Read(ref bootCount) == 1,
            TimeSpan.FromSeconds(5),
            ct);
        Assert.True(Volatile.Read(ref gpuHashCalls) >= 1);

        // 3. Host re-enters Modern Standby while standby #1 is already paused & ready:
        //    existing standby VM MUST be preserved untouched and remain claimable.
        powerMonitor.SimulateConsoleDisplayStateForTesting(0u);
        await Task.Delay(80, ct);
        Assert.True(pool.GetStatus().Ready);
        Assert.Equal(0, Volatile.Read(ref teardownCount));

        ActiveVmHandle? claimedWhileDisplayOff = await pool.TryClaimStandbyAsync(
            templateRecord.Id,
            NetworkIsolationMode.AirGapped,
            GpuMode.Default,
            processorCount: 4,
            memoryLimitMb: 4096,
            cancellationToken: ct);
        Assert.NotNull(claimedWhileDisplayOff);
        // Post-claim replenishment must stay deferred while still suspended.
        await Task.Delay(80, ct);
        Assert.Equal(1, Volatile.Read(ref bootCount));

        // 4. Wake again, start replenish #2, and suspend mid-boot (non-adopted):
        //    must cancel cleanly with Info DeferredForSystemSleep trace and ZERO Warning failures.
        var boot2StartedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var boot2CanceledTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        pool.CustomReplenishBootAsync = async (ctx, token) =>
        {
            int seq = Interlocked.Increment(ref bootCount);
            if (seq == 2)
            {
                boot2StartedTcs.TrySetResult();
                try
                {
                    await Task.Delay(Timeout.InfiniteTimeSpan, token);
                }
                catch (OperationCanceledException)
                {
                    boot2CanceledTcs.TrySetResult();
                    throw;
                }
            }

            return CreateHandle(ctx, seq);
        };

        powerMonitor.SimulateConsoleDisplayStateForTesting(1u);
        await boot2StartedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

        powerMonitor.SimulateConsoleDisplayStateForTesting(0u);
        await boot2CanceledTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        await WaitForConditionAsync(
            () => orchestrator.ActivityLog.GetSnapshot().Any(entry =>
                entry.Category == ActivityCategory.Standby
                && entry.Severity == ActivitySeverity.Info
                && entry.DiagnosticTrace is not null
                && entry.DiagnosticTrace.Contains("status=DeferredForSystemSleep", StringComparison.Ordinal)),
            TimeSpan.FromSeconds(3),
            ct);
        Assert.False(pool.GetStatus().IsPreparing);
        Assert.Null(pool.GetStatus().LastError);

        IReadOnlyList<ActivityLogEntry> entriesAfterSleepCancel = orchestrator.ActivityLog.GetSnapshot();
        Assert.DoesNotContain(
            entriesAfterSleepCancel,
            entry => entry.Category == ActivityCategory.Standby && entry.Severity == ActivitySeverity.Warning);

        // 5. Wake and start replenish #3 with an attached foreground adopter; suspending mid-boot
        //    must NOT cancel while adopter is attached, and detaching adopter while suspended MUST cancel.
        var boot3StartedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var boot3CanceledTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        pool.CustomReplenishBootAsync = async (ctx, token) =>
        {
            int seq = Interlocked.Increment(ref bootCount);
            if (seq == 3)
            {
                boot3StartedTcs.TrySetResult();
                try
                {
                    await Task.Delay(Timeout.InfiniteTimeSpan, token);
                }
                catch (OperationCanceledException)
                {
                    boot3CanceledTcs.TrySetResult();
                    throw;
                }
            }

            return CreateHandle(ctx, seq);
        };

        powerMonitor.SimulateConsoleDisplayStateForTesting(1u);
        await boot3StartedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

        using var adopterCancelCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        Task<ActiveVmHandle?> adopterTask = pool.TryClaimStandbyAsync(
            templateRecord.Id,
            NetworkIsolationMode.AirGapped,
            GpuMode.Default,
            processorCount: 4,
            memoryLimitMb: 4096,
            cancellationToken: adopterCancelCts.Token);
        await Task.Delay(40, ct);

        powerMonitor.SimulateConsoleDisplayStateForTesting(0u);
        await Task.Delay(80, ct);
        Assert.False(boot3CanceledTcs.Task.IsCompleted);

        // Foreground caller cancels while host is suspended -> orphaned background boot cancels cleanly.
        await adopterCancelCts.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => adopterTask);
        await boot3CanceledTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        await WaitForConditionAsync(() => !pool.GetStatus().IsPreparing, TimeSpan.FromSeconds(3), ct);

        // 6. Exhaust retry budget while awake, then suspend & resume -> must reset failure count and recover.
        int failAttempts = 0;
        pool.CustomReplenishBootAsync = (ctx, _) =>
        {
            int seq = Interlocked.Increment(ref bootCount);
            if (Interlocked.Increment(ref failAttempts) <= 2)
            {
                throw new InvalidOperationException("Simulated transient GuestAgent timeout.");
            }

            return Task.FromResult(CreateHandle(ctx, seq));
        };

        powerMonitor.SimulateConsoleDisplayStateForTesting(1u);
        await WaitForConditionAsync(
            () => Volatile.Read(ref failAttempts) == 2
                && !pool.GetStatus().IsPreparing
                && !string.IsNullOrWhiteSpace(pool.GetStatus().LastError),
            TimeSpan.FromSeconds(5),
            ct);
        Assert.False(pool.GetStatus().Ready);

        // Suspend and wake -> clears exhausted retry budget and boots cleanly to Ready=true.
        powerMonitor.SimulateConsoleDisplayStateForTesting(0u);
        await Task.Delay(50, ct);
        powerMonitor.SimulateConsoleDisplayStateForTesting(1u);
        await WaitForConditionAsync(
            () => pool.GetStatus().Ready && pool.GetStatus().LastError is null,
            TimeSpan.FromSeconds(5),
            ct);

        // 7. Disposing concurrently with power notifications must never throw ObjectDisposedException.
        powerMonitor.SimulateConsoleDisplayStateForTesting(0u);
        powerMonitor.SimulateConsoleDisplayStateForTesting(1u);
        await orchestrator.DisposeAsync();

        // 8. Regression: canceling WaitForGuestAgentReadyAsync while a linked vmExitTask is monitored
        //    must throw OperationCanceledException (not return false and turn sleep deferral into a Warning).
        var guestClient = new GuestControlClient(
            logger: null,
            customStreamConnector: (_, _) => Task.FromException<Stream>(new IOException("Simulated boot in progress.")));
        using var sleepCancelCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        Task linkedVmExitTask = Task.Delay(Timeout.InfiniteTimeSpan, sleepCancelCts.Token);
        Task<bool> waitTask = guestClient.WaitForGuestAgentReadyAsync(
            Guid.NewGuid(),
            TimeSpan.FromSeconds(30),
            linkedVmExitTask,
            sleepCancelCts.Token);
        await Task.Delay(40, ct);
        await sleepCancelCts.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waitTask.WaitAsync(TimeSpan.FromSeconds(3), ct));
    }

    [Fact]
    public async Task WarmStandbyTier3PrimingMultiUserIsolationRamGateAndPostLaunchCooldownWorkEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        const string UserASid = "S-1-5-21-1000000001-2000000002-3000000003-5001";
        const string UserBSid = "S-1-5-21-1000000001-2000000002-3000000003-5002";

        BaseImageRecord baseImage = await SeedBaseImageAsync("base-t3-standby", "Windows 11 Pro", ct);
        string templatePath = Path.Combine(ConfigStore.TemplatesDirectory, "tpl-t3-standby.vhdx");
        VhdxManager.CreateDifferencingVhdx(templatePath, baseImage.VhdxPath);
        VhdxManager.SetReadOnlyLock(templatePath, readOnly: true);

        var templateRecord = new SoftwareTemplateRecord(
            Id: "tpl-t3-standby",
            Name: "Tier3 Standby Template",
            Description: "Tier 3 priming tests",
            BaseImageId: baseImage.Id,
            VhdxPath: templatePath,
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: DateTimeOffset.UtcNow,
            UpdatedAtUtc: DateTimeOffset.UtcNow,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        await ConfigStore.UpsertTemplateAsync(templateRecord, ct);
        SandvisorGlobalSettings existingSettings = await ConfigStore.GetSettingsAsync(ct);
        await ConfigStore.UpdateSettingsAsync(
            existingSettings with
            {
                EnableWarmStandby = true,
                DefaultTemplateId = templateRecord.Id,
                DefaultNetworkMode = NetworkIsolationMode.AirGapped,
                DefaultGpuMode = GpuMode.Disabled,
                DefaultProcessorCount = 4,
                DefaultMemoryLimitMb = 4096,
            },
            ct);

        int bootCount = 0;
        int primeCount = 0;
        int resumeCount = 0;
        int teardownCount = 0;
        long simulatedHostRamBytes = 8L * 1024 * 1024 * 1024; // Start on 8 GiB host (below 12 GiB gate)

        await using var pool = new WarmStandbyPool(
            ConfigStore,
            new HcsComputeManager(),
            new HcnNetworkManager(),
            new VhdxManager())
        {
            PostClaimCooldown = TimeSpan.FromMilliseconds(220),
            RetryBackoffDelays = [],
            TotalHostMemoryBytesOverride = () => Volatile.Read(ref simulatedHostRamBytes),
            CustomPauseVmAsync = (_, _) => Task.CompletedTask,
            CustomResumeVmAsync = (_, _) =>
            {
                Interlocked.Increment(ref resumeCount);
                return Task.CompletedTask;
            },
            CustomTeardownVmAsync = _ =>
            {
                Interlocked.Increment(ref teardownCount);
                return Task.CompletedTask;
            },
        };

        ActiveVmHandle CreateHandle(WarmStandbyPool.ReplenishBootContext ctx, int seq)
        {
            string diffPath = Path.Combine(ConfigStore.EphemeralDirectory, $"t3-standby-{seq}.vhdx");
            return new ActiveVmHandle(
                computeSystemId: $"t3-vm-{seq}",
                runtimeVmId: Guid.NewGuid(),
                systemHandle: new SafeHcsSystemHandle(new nint(seq + 500), ownsHandle: false),
                templateId: ctx.Template.Id,
                templateName: ctx.Template.Name,
                baseImageId: ctx.BaseImage.Id,
                guestUsername: SandvisorConstants.DefaultGuestUsername,
                protectedPasswordBase64: string.Empty,
                ephemeralVhdxPath: diffPath,
                vmgsPath: Path.ChangeExtension(diffPath, ".vmgs"),
                networkEndpoint: null,
                networkMode: ctx.NetworkMode,
                seedPlan9Share: null,
                bootedAtUtc: DateTimeOffset.UtcNow,
                guestAgentReady: true,
                templateVhdxPath: ctx.Template.VhdxPath,
                gpuMode: ctx.GpuMode,
                hasGpuPv: false,
                processorCount: ctx.ProcessorCount,
                memoryLimitMb: ctx.MemoryLimitMb,
                guestAgentInstanceId: $"t3-agent-{seq}",
                guestAgentUpToDate: true,
                configuredClipboardRestricted: false);
        }

        pool.CustomReplenishBootAsync = (ctx, _) =>
        {
            int seq = Interlocked.Increment(ref bootCount);
            return Task.FromResult(CreateHandle(ctx, seq));
        };
        pool.CustomStandbySessionPrimeAsync = (_, _, _) =>
        {
            Interlocked.Increment(ref primeCount);
            return Task.FromResult(true);
        };

        // Observe User A (system SIDs must be ignored).
        pool.ObserveInteractiveUserSid("S-1-5-18");
        pool.ObserveInteractiveUserSid(UserASid);

        // 1. Below 12 GiB RAM gate: Tier 3 priming is skipped; unprimed standby is shareable by User B.
        Assert.False(pool.IsEligibleForStandbySessionPrime());
        await pool.ReconcileAsync(ct);
        await WaitForConditionAsync(() => pool.GetStatus().Ready && Volatile.Read(ref bootCount) == 1, TimeSpan.FromSeconds(3), ct);
        Assert.Equal(0, Volatile.Read(ref primeCount));

        ActiveVmHandle? unprimedClaim = await pool.TryClaimStandbyAsync(
            templateRecord.Id,
            NetworkIsolationMode.AirGapped,
            GpuMode.Disabled,
            processorCount: 4,
            memoryLimitMb: 4096,
            callerSid: UserBSid,
            cancellationToken: ct);
        Assert.NotNull(unprimedClaim);
        Assert.Null(unprimedClaim.PrimedByUserSid);

        // 2. RefreshPostLaunchCooldown defers background replenish for a fresh cooldown window.
        await Task.Delay(120, ct);
        pool.RefreshPostLaunchCooldown();
        await Task.Delay(120, ct);
        Assert.Equal(1, Volatile.Read(ref bootCount));

        // 3. Raise host RAM to 16 GiB: standby #2 runs Tier 3 priming for User A and binds PrimedByUserSid.
        Volatile.Write(ref simulatedHostRamBytes, 16L * 1024 * 1024 * 1024);
        Assert.True(pool.IsEligibleForStandbySessionPrime());
        await WaitForConditionAsync(() => pool.GetStatus().Ready && Volatile.Read(ref bootCount) == 2, TimeSpan.FromSeconds(5), ct);
        Assert.Equal(1, Volatile.Read(ref primeCount));

        // Cross-user isolation: User B MUST NOT receive User A's primed Session 1; User A MUST claim it.
        ActiveVmHandle? userBMiss = await pool.TryClaimStandbyAsync(
            templateRecord.Id,
            NetworkIsolationMode.AirGapped,
            GpuMode.Disabled,
            processorCount: 4,
            memoryLimitMb: 4096,
            callerSid: UserBSid,
            cancellationToken: ct);
        Assert.Null(userBMiss);
        Assert.True(pool.GetStatus().Ready);

        ActiveVmHandle? userAHit = await pool.TryClaimStandbyAsync(
            templateRecord.Id,
            NetworkIsolationMode.AirGapped,
            GpuMode.Disabled,
            processorCount: 4,
            memoryLimitMb: 4096,
            callerSid: UserASid,
            cancellationToken: ct);
        Assert.NotNull(userAHit);
        Assert.Equal(UserASid, userAHit.PrimedByUserSid);

        // 4. Adopter race while Tier 3 priming is actively in flight for User A:
        //    User B is rejected immediately (returns null), while User A adopts directly with zero Resume.
        var primeStartedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var allowPrimeFinishTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        pool.CustomStandbySessionPrimeAsync = async (_, _, token) =>
        {
            Interlocked.Increment(ref primeCount);
            primeStartedTcs.TrySetResult();
            await allowPrimeFinishTcs.Task.WaitAsync(token);
            return true;
        };

        await primeStartedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        int resumesBeforeAdopt = Volatile.Read(ref resumeCount);

        ActiveVmHandle? userBInFlightMiss = await pool.TryClaimStandbyAsync(
            templateRecord.Id,
            NetworkIsolationMode.AirGapped,
            GpuMode.Disabled,
            processorCount: 4,
            memoryLimitMb: 4096,
            callerSid: UserBSid,
            cancellationToken: ct);
        Assert.Null(userBInFlightMiss);

        Task<ActiveVmHandle?> userAAdoptTask = pool.TryClaimStandbyAsync(
            templateRecord.Id,
            NetworkIsolationMode.AirGapped,
            GpuMode.Disabled,
            processorCount: 4,
            memoryLimitMb: 4096,
            callerSid: UserASid,
            cancellationToken: ct);
        await Task.Delay(40, ct);
        allowPrimeFinishTcs.TrySetResult();

        ActiveVmHandle? adoptedHandle = await userAAdoptTask.WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.NotNull(adoptedHandle);
        Assert.Equal(UserASid, adoptedHandle.PrimedByUserSid);
        Assert.Equal(resumesBeforeAdopt, Volatile.Read(ref resumeCount));

        // 5. Failed post-exposure Tier 3 prime taints the VM: it MUST be torn down rather than
        //    clearing PrimingUserSid and parking as a cross-user unprimed standby for User B.
        int teardownsBeforeFailure = Volatile.Read(ref teardownCount);
        var failedPrimeStartedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        pool.CustomStandbySessionPrimeAsync = (_, _, _) =>
        {
            Interlocked.Increment(ref primeCount);
            failedPrimeStartedTcs.TrySetResult();
            return Task.FromResult(false);
        };

        await failedPrimeStartedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        await WaitForConditionAsync(
            () => Volatile.Read(ref teardownCount) > teardownsBeforeFailure
                && !pool.GetStatus().IsPreparing,
            TimeSpan.FromSeconds(5),
            ct);

        Assert.False(pool.GetStatus().Ready);
        ActiveVmHandle? taintedUserBMiss = await pool.TryClaimStandbyAsync(
            templateRecord.Id,
            NetworkIsolationMode.AirGapped,
            GpuMode.Disabled,
            processorCount: 4,
            memoryLimitMb: 4096,
            callerSid: UserBSid,
            cancellationToken: ct);
        Assert.Null(taintedUserBMiss);

        ActiveVmHandle? taintedUserAMiss = await pool.TryClaimStandbyAsync(
            templateRecord.Id,
            NetworkIsolationMode.AirGapped,
            GpuMode.Disabled,
            processorCount: 4,
            memoryLimitMb: 4096,
            callerSid: UserASid,
            cancellationToken: ct);
        Assert.Null(taintedUserAMiss);

        // 6. Post-prime disconnect settle MUST respect the non-abortable floor even when an adopter
        //    is already attached, while still skipping the abortable remainder for fast handoff.
        using var settleCts = new CancellationTokenSource();
        var inFlightWithAdopter = new WarmStandbyPool.InFlightReplenish(
            generation: 1,
            templateId: templateRecord.Id,
            templateVhdxPath: templateRecord.VhdxPath,
            networkMode: NetworkIsolationMode.AirGapped,
            gpuMode: GpuMode.Disabled,
            gpuDriverCacheHash: null,
            processorCount: 4,
            memoryLimitMb: 4096,
            cts: settleCts);
        var adopterReq = new WarmStandbyPool.AdoptionRequest(
            templateRecord.Id,
            NetworkIsolationMode.AirGapped,
            GpuMode.Disabled,
            processorCount: 4,
            memoryLimitMb: 4096,
            expectedGpuDriverCacheHash: null,
            callerSid: UserASid);
        Assert.True(inFlightWithAdopter.TryAttachAdopter(adopterReq));

        long floorStart = Stopwatch.GetTimestamp();
        await WarmStandbyPool.WaitPostPrimeDisconnectSettleAsync(
            inFlightWithAdopter,
            nonAbortableFloor: TimeSpan.FromMilliseconds(200),
            totalSettleDelay: TimeSpan.FromMilliseconds(1500),
            ct);
        TimeSpan floorElapsed = Stopwatch.GetElapsedTime(floorStart);
        Assert.True(floorElapsed >= TimeSpan.FromMilliseconds(170), $"Expected non-abortable floor >=170ms, got {floorElapsed.TotalMilliseconds:F0}ms.");
        Assert.True(floorElapsed < TimeSpan.FromMilliseconds(900), $"Expected abortable remainder skipped (<900ms), got {floorElapsed.TotalMilliseconds:F0}ms.");
    }

    [Fact]
    public async Task WarmStandbyFollowsActiveNonAdminUserSettingsReconcilesOnEditAndHandlesIneligibleConfigsAndUserSwitch()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        const string UserASid = "S-1-5-21-1000000001-2000000002-3000000003-6001";
        const string UserBSid = "S-1-5-21-1000000001-2000000002-3000000003-6002";

        BaseImageRecord baseImage = await SeedBaseImageAsync("base-user-standby", "Windows 11 Pro", ct);
        string templatePath = Path.Combine(ConfigStore.TemplatesDirectory, "tpl-user-standby.vhdx");
        VhdxManager.CreateDifferencingVhdx(templatePath, baseImage.VhdxPath);
        VhdxManager.SetReadOnlyLock(templatePath, readOnly: true);

        var templateRecord = new SoftwareTemplateRecord(
            Id: "tpl-user-standby",
            Name: "Per-User Standby Template",
            Description: "Non-admin per-user standby alignment tests",
            BaseImageId: baseImage.Id,
            VhdxPath: templatePath,
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: DateTimeOffset.UtcNow,
            UpdatedAtUtc: DateTimeOffset.UtcNow,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        await ConfigStore.UpsertTemplateAsync(templateRecord, ct);
        SandvisorGlobalSettings machineDefaults = (await ConfigStore.GetSettingsAsync(ct)) with
        {
            EnableWarmStandby = true,
            DefaultTemplateId = templateRecord.Id,
            DefaultNetworkMode = NetworkIsolationMode.InternetOnly,
            DefaultGpuMode = GpuMode.Disabled,
            DefaultProcessorCount = 4,
            DefaultMemoryLimitMb = 4096,
        };
        await ConfigStore.UpdateSettingsAsync(machineDefaults, ct);

        int bootCount = 0;
        int teardownCount = 0;
        WarmStandbyPool.ReplenishBootContext? lastBootCtx = null;
        string? activeDesktopUserSid = null;

        await using var pool = new WarmStandbyPool(
            ConfigStore,
            new HcsComputeManager(),
            new HcnNetworkManager(),
            new VhdxManager())
        {
            PostClaimCooldown = TimeSpan.Zero,
            RetryBackoffDelays = [],
            TotalHostMemoryBytesOverride = () => 16L * 1024 * 1024 * 1024,
            ActiveSettingsUserSidOverride = () => Volatile.Read(ref activeDesktopUserSid),
            CustomPauseVmAsync = (_, _) => Task.CompletedTask,
            CustomResumeVmAsync = (_, _) => Task.CompletedTask,
            CustomTeardownVmAsync = _ =>
            {
                Interlocked.Increment(ref teardownCount);
                return Task.CompletedTask;
            },
        };

        pool.CustomReplenishBootAsync = (ctx, _) =>
        {
            int seq = Interlocked.Increment(ref bootCount);
            Volatile.Write(ref lastBootCtx, ctx);
            string diffPath = Path.Combine(ConfigStore.EphemeralDirectory, $"user-standby-{seq}.vhdx");
            return Task.FromResult(new ActiveVmHandle(
                computeSystemId: $"user-standby-vm-{seq}",
                runtimeVmId: Guid.NewGuid(),
                systemHandle: new SafeHcsSystemHandle(new nint(seq + 900), ownsHandle: false),
                templateId: ctx.Template.Id,
                templateName: ctx.Template.Name,
                baseImageId: ctx.BaseImage.Id,
                guestUsername: SandvisorConstants.DefaultGuestUsername,
                protectedPasswordBase64: string.Empty,
                ephemeralVhdxPath: diffPath,
                vmgsPath: Path.ChangeExtension(diffPath, ".vmgs"),
                networkEndpoint: null,
                networkMode: ctx.NetworkMode,
                seedPlan9Share: null,
                bootedAtUtc: DateTimeOffset.UtcNow,
                guestAgentReady: true,
                templateVhdxPath: ctx.Template.VhdxPath,
                gpuMode: ctx.GpuMode,
                hasGpuPv: false,
                processorCount: ctx.ProcessorCount,
                memoryLimitMb: ctx.MemoryLimitMb,
                vpnTunnelPrewarmed: ctx.NetworkMode == NetworkIsolationMode.VpnTunnel,
                guestAgentInstanceId: $"user-standby-agent-{seq}",
                guestAgentUpToDate: true,
                configuredClipboardRestricted: false));
        };
        pool.CustomStandbySessionPrimeAsync = (_, _, _) => Task.FromResult(true);

        var hcs = new HcsComputeManager();
        var hcn = new HcnNetworkManager();
        var vhdx = new VhdxManager();
        await using var orchestrator = new SandboxOrchestrator(
            ConfigStore,
            hcs,
            hcn,
            vhdx,
            new BaseImageBuilder(vhdx),
            pool,
            templateProvisioningHook: null,
            ownsDependencies: false,
            hostPrerequisiteProbe: FakeHostPrerequisiteProbe.CreateReady());

        var userACaller = new CallerIdentityInfo(ProcessId: 2001, Sid: UserASid, IsElevatedAdmin: false, SessionId: 1);
        var userBCaller = new CallerIdentityInfo(ProcessId: 2002, Sid: UserBSid, IsElevatedAdmin: false, SessionId: 2);

        // 1. Lock-screen boot (no active desktop user): boots machine-default InternetOnly standby.
        await orchestrator.InitializeAsync(ct);
        await pool.StartAsync(ct);
        await WaitForConditionAsync(() => pool.GetStatus().Ready && Volatile.Read(ref bootCount) == 1, TimeSpan.FromSeconds(5), ct);
        Assert.Equal(NetworkIsolationMode.InternetOnly, Volatile.Read(ref lastBootCtx)?.NetworkMode);

        // 2. Non-admin active User A switches DefaultNetworkMode to VpnTunnel + 2 vCPU:
        //    machine state.Settings stays InternetOnly, while WarmStandby immediately reconciles to VpnTunnel.
        Volatile.Write(ref activeDesktopUserSid, UserASid);
        IpcResponse vpnUpdateResp = await orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: machineDefaults with
                {
                    DefaultNetworkMode = NetworkIsolationMode.VpnTunnel,
                    DefaultProcessorCount = 2,
                }),
            userACaller,
            ct);
        Assert.True(vpnUpdateResp.Success, vpnUpdateResp.ErrorMessage);
        Assert.NotNull(vpnUpdateResp.StandbyStatus);
        Assert.True(vpnUpdateResp.StandbyStatus.IsPreparing || vpnUpdateResp.StandbyStatus.Ready);

        await WaitForConditionAsync(() => pool.GetStatus().Ready && Volatile.Read(ref bootCount) == 2, TimeSpan.FromSeconds(5), ct);
        Assert.Equal(NetworkIsolationMode.VpnTunnel, Volatile.Read(ref lastBootCtx)?.NetworkMode);
        Assert.Equal(2, Volatile.Read(ref lastBootCtx)?.ProcessorCount);
        Assert.Equal(NetworkIsolationMode.InternetOnly, (await ConfigStore.GetStateAsync(ct)).Settings.DefaultNetworkMode);

        // Non-admin still cannot toggle machine-wide EnableWarmStandby.
        IpcResponse toggleStandbyDenied = await orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: machineDefaults with { EnableWarmStandby = false }),
            userACaller,
            ct);
        Assert.False(toggleStandbyDenied.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, toggleStandbyDenied.ErrorCode);

        // 3. Background non-active User B saves AirGapped: must NOT disrupt active User A's VpnTunnel standby.
        int teardownsBeforeUserB = Volatile.Read(ref teardownCount);
        IpcResponse userBUpdateResp = await orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: machineDefaults with { DefaultNetworkMode = NetworkIsolationMode.AirGapped }),
            userBCaller,
            ct);
        Assert.True(userBUpdateResp.Success, userBUpdateResp.ErrorMessage);
        Assert.Equal(2, Volatile.Read(ref bootCount));
        Assert.Equal(teardownsBeforeUserB, Volatile.Read(ref teardownCount));
        Assert.True(pool.GetStatus().Ready);

        // 4. Ineligible user defaults (Transparent, StandardNat + WhitelistRules, SpecificDevice GPU):
        //    must tear down cleanly with zero errors/retries and NeedsRecovery() == false, then resume on eligible config.
        Assert.False(WarmStandbyPool.IsStandbyConfigurationEligible(machineDefaults with { DefaultGpuMode = GpuMode.SpecificDevice }));
        Assert.False(WarmStandbyPool.IsStandbyConfigurationEligible(machineDefaults with { DefaultNetworkMode = NetworkIsolationMode.Transparent }));

        IpcResponse transparentResp = await orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: machineDefaults with { DefaultNetworkMode = NetworkIsolationMode.Transparent }),
            userACaller,
            ct);
        Assert.True(transparentResp.Success, transparentResp.ErrorMessage);
        WarmStandbyStatus transparentStatus = pool.GetStatus();
        Assert.False(transparentStatus.Ready);
        Assert.False(transparentStatus.IsPreparing);
        Assert.Null(transparentStatus.LastError);
        Assert.False(pool.NeedsRecovery());
        Assert.Equal(2, Volatile.Read(ref bootCount));

        IpcResponse natAclResp = await orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: machineDefaults with
                {
                    DefaultNetworkMode = NetworkIsolationMode.StandardNat,
                    DefaultCustomNetworkProfile = new NetworkProfileConfig(
                        NetworkIsolationMode.StandardNat,
                        WhitelistRules: [new NetworkWhitelistRule("rule-1", "Allow HTTPS", "1.1.1.1/32", "TCP", "443")]),
                }),
            userACaller,
            ct);
        Assert.True(natAclResp.Success, natAclResp.ErrorMessage);
        Assert.False(pool.GetStatus().Ready);
        Assert.False(pool.GetStatus().IsPreparing);
        Assert.Equal(2, Volatile.Read(ref bootCount));

        // Clearing WhitelistRules while staying in StandardNat flips eligibility -> reconciles immediately.
        IpcResponse plainNatResp = await orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: machineDefaults with
                {
                    DefaultNetworkMode = NetworkIsolationMode.StandardNat,
                    DefaultCustomNetworkProfile = new NetworkProfileConfig(NetworkIsolationMode.StandardNat),
                }),
            userACaller,
            ct);
        Assert.True(plainNatResp.Success, plainNatResp.ErrorMessage);
        await WaitForConditionAsync(() => pool.GetStatus().Ready && Volatile.Read(ref bootCount) == 3, TimeSpan.FromSeconds(5), ct);
        Assert.Equal(NetworkIsolationMode.StandardNat, Volatile.Read(ref lastBootCtx)?.NetworkMode);

        // 5. Reverting back to machine defaults (deleting UserSettings[UserA]) even from SessionId == 0
        //    must still match active User A and reconcile standby back to InternetOnly.
        var userASession0Caller = new CallerIdentityInfo(ProcessId: 2003, Sid: UserASid, IsElevatedAdmin: false, SessionId: 0);
        IpcResponse revertResp = await orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: machineDefaults),
            userASession0Caller,
            ct);
        Assert.True(revertResp.Success, revertResp.ErrorMessage);
        await WaitForConditionAsync(() => pool.GetStatus().Ready && Volatile.Read(ref bootCount) == 4, TimeSpan.FromSeconds(5), ct);
        Assert.Equal(NetworkIsolationMode.InternetOnly, Volatile.Read(ref lastBootCtx)?.NetworkMode);

        // 6. Lock-screen boot -> User A sign-in & Fast User Switching to User B via GetStatus observation.
        // Pre-save User A's VpnTunnel override and switch to lock screen BEFORE claiming the reverted standby
        // so the post-claim replenish deterministically executes under lock-screen state (boot #5 = InternetOnly, unprimed).
        await ConfigStore.UpdateUserSettingsAsync(
            UserASid,
            machineDefaults with { DefaultNetworkMode = NetworkIsolationMode.VpnTunnel },
            ct);
        Volatile.Write(ref activeDesktopUserSid, null);

        ActiveVmHandle? claimedReverted = await pool.TryClaimStandbyAsync(
            templateRecord.Id,
            NetworkIsolationMode.InternetOnly,
            GpuMode.Disabled,
            processorCount: 4,
            memoryLimitMb: 4096,
            callerSid: UserASid,
            cancellationToken: ct);
        Assert.NotNull(claimedReverted);
        Assert.Equal(NetworkIsolationMode.InternetOnly, claimedReverted.NetworkMode);

        await WaitForConditionAsync(() => pool.GetStatus().Ready && Volatile.Read(ref bootCount) == 5, TimeSpan.FromSeconds(5), ct);
        Assert.Equal(NetworkIsolationMode.InternetOnly, Volatile.Read(ref lastBootCtx)?.NetworkMode);

        // User A signs in and calls GetStatus -> ObserveInteractiveUserSid reconciles to User A's VpnTunnel.
        Volatile.Write(ref activeDesktopUserSid, UserASid);
        IpcResponse userAStatusResp = await orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
            userACaller,
            ct);
        Assert.True(userAStatusResp.Success, userAStatusResp.ErrorMessage);
        await WaitForConditionAsync(() => pool.GetStatus().Ready && Volatile.Read(ref bootCount) == 6, TimeSpan.FromSeconds(5), ct);
        Assert.Equal(NetworkIsolationMode.VpnTunnel, Volatile.Read(ref lastBootCtx)?.NetworkMode);

        // Fast User Switching to User B -> GetStatus reconciles standby to User B's AirGapped and replaces User A's primed VM.
        Volatile.Write(ref activeDesktopUserSid, UserBSid);
        IpcResponse userBStatusResp = await orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
            userBCaller,
            ct);
        Assert.True(userBStatusResp.Success, userBStatusResp.ErrorMessage);
        await WaitForConditionAsync(() => pool.GetStatus().Ready && Volatile.Read(ref bootCount) == 7, TimeSpan.FromSeconds(5), ct);
        Assert.Equal(NetworkIsolationMode.AirGapped, Volatile.Read(ref lastBootCtx)?.NetworkMode);

        // Steady-state repeated GetStatus as User B must NOT trigger redundant reconciles.
        IpcResponse userBSteadyResp = await orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
            userBCaller,
            ct);
        Assert.True(userBSteadyResp.Success, userBSteadyResp.ErrorMessage);
        await Task.Delay(120, ct);
        Assert.Equal(7, Volatile.Read(ref bootCount));

        ActiveVmHandle? claimedByUserB = await pool.TryClaimStandbyAsync(
            templateRecord.Id,
            NetworkIsolationMode.AirGapped,
            GpuMode.Disabled,
            processorCount: 4,
            memoryLimitMb: 4096,
            callerSid: UserBSid,
            cancellationToken: ct);
        Assert.NotNull(claimedByUserB);
        Assert.Equal(NetworkIsolationMode.AirGapped, claimedByUserB.NetworkMode);
        Assert.Equal(UserBSid, claimedByUserB.PrimedByUserSid);
    }

    [Fact]
    public void WarmStandbyPool_IsStandbyConfigurationMatch_IsolatesPrewarmedVpnTunnelFromAirGapped()
    {
        using var dummyHandle = new SafeHcsSystemHandle();
        string vhdxPath = Path.Combine(TempRoot, "standby-vpn.vhdx");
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
    public async Task SharedGuestControlClientRetainsVmSessionKeyOnClaimAndEvictsOnInvalidationOrUnexpectedExit()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        ConfigStore.EnsureDirectoryStructure();

        string baseVhdx = Path.Combine(ConfigStore.BaseImagesDirectory, "base-standby-kvm.vhdx");
        string tplVhdx = Path.Combine(ConfigStore.TemplatesDirectory, "tpl-standby-kvm.vhdx");
        await File.WriteAllBytesAsync(baseVhdx, [1, 2, 3, 4], ct);
        await File.WriteAllBytesAsync(tplVhdx, [5, 6, 7, 8], ct);

        DateTimeOffset now = DateTimeOffset.UtcNow;
        var baseRecord = new BaseImageRecord(
            Id: "base-standby-kvm",
            Name: "Win11 Kvm Base",
            EditionName: "Windows 11 Pro",
            VhdxPath: baseVhdx,
            VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
            FileSizeBytes: 4,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: now,
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);
        var templateRecord = new SoftwareTemplateRecord(
            Id: "tpl-standby-kvm",
            Name: "Kvm Template",
            Description: "Shared GuestControlClient K_vm lifecycle verification",
            BaseImageId: baseRecord.Id,
            VhdxPath: tplVhdx,
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        await ConfigStore.UpsertBaseImageAsync(baseRecord, ct);
        await ConfigStore.UpsertTemplateAsync(templateRecord, ct);
        SandvisorGlobalSettings settings = await ConfigStore.GetSettingsAsync(ct);
        await ConfigStore.UpdateSettingsAsync(
            settings with
            {
                EnableWarmStandby = true,
                DefaultTemplateId = templateRecord.Id,
                DefaultNetworkMode = NetworkIsolationMode.AirGapped,
                DefaultGpuMode = GpuMode.Disabled,
                DefaultProcessorCount = 4,
                DefaultMemoryLimitMb = 4096,
            },
            ct);

        var sharedGuestClient = new GuestControlClient();
        var exitHolders = new ConcurrentDictionary<Guid, TaskCompletionSource<string?>>();
        int seq = 0;

        await using var pool = new WarmStandbyPool(
            ConfigStore,
            new HcsComputeManager(),
            new HcnNetworkManager(),
            new VhdxManager(),
            guestControlClient: sharedGuestClient)
        {
            PostClaimCooldown = TimeSpan.FromMilliseconds(10),
            RetryBackoffDelays = [],
            CustomPauseVmAsync = (_, _) => Task.CompletedTask,
            CustomResumeVmAsync = (_, _) => Task.CompletedTask,
            CustomTeardownVmAsync = _ => Task.CompletedTask,
            CustomWaitForStandbyExitAsync = async (handle, token) =>
            {
                TaskCompletionSource<string?> tcs = exitHolders.GetOrAdd(
                    handle.RuntimeVmId,
                    static _ => new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously));
                return await tcs.Task.WaitAsync(token);
            },
            CustomReplenishBootAsync = (ctx, _) =>
            {
                int current = Interlocked.Increment(ref seq);
                Guid vmId = Guid.NewGuid();
                byte[] sessionKey = new byte[HvSocketChannelAuth.SessionKeyBytes];
                sessionKey[0] = (byte)current;
                sharedGuestClient.RegisterVmSessionKey(vmId, sessionKey);
                exitHolders.TryAdd(vmId, new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously));

                string diffPath = Path.Combine(ConfigStore.EphemeralDirectory, $"standby-kvm-{current}.vhdx");
                var handle = new ActiveVmHandle(
                    computeSystemId: $"standby-kvm-{current}",
                    runtimeVmId: vmId,
                    systemHandle: new SafeHcsSystemHandle(new nint(current + 300), ownsHandle: false),
                    templateId: ctx.Template.Id,
                    templateName: ctx.Template.Name,
                    baseImageId: ctx.BaseImage.Id,
                    guestUsername: SandvisorConstants.DefaultGuestUsername,
                    protectedPasswordBase64: string.Empty,
                    ephemeralVhdxPath: diffPath,
                    vmgsPath: Path.ChangeExtension(diffPath, ".vmgs"),
                    networkEndpoint: null,
                    networkMode: ctx.NetworkMode,
                    seedPlan9Share: null,
                    bootedAtUtc: DateTimeOffset.UtcNow,
                    guestAgentReady: true,
                    templateVhdxPath: ctx.Template.VhdxPath,
                    gpuMode: ctx.GpuMode,
                    hasGpuPv: false,
                    processorCount: ctx.ProcessorCount,
                    memoryLimitMb: ctx.MemoryLimitMb,
                    guestAgentInstanceId: $"agent-kvm-{current}",
                    guestAgentUpToDate: true);
                return Task.FromResult(handle);
            },
        };

        // 1. Parked standby retains K_vm in shared GuestControlClient across park AND claim handoff.
        await pool.ReconcileAsync(ct);
        await WaitForConditionAsync(() => pool.GetStatus().Ready, TimeSpan.FromSeconds(5), ct);

        ActiveVmHandle? claimed = await pool.TryClaimStandbyAsync(
            templateRecord.Id,
            NetworkIsolationMode.AirGapped,
            GpuMode.Disabled,
            processorCount: 4,
            memoryLimitMb: 4096,
            cancellationToken: ct);
        Assert.NotNull(claimed);
        Assert.True(sharedGuestClient.HasVmSessionKey(claimed.RuntimeVmId));

        // 2. Evicting/invalidating a parked standby must purge K_vm even when CustomTeardownVmAsync is set.
        await WaitForConditionAsync(() => pool.GetStatus().Ready && Volatile.Read(ref seq) >= 2, TimeSpan.FromSeconds(5), ct);
        Guid evictedVmId = exitHolders.Keys.First(id => id != claimed.RuntimeVmId);
        Assert.True(sharedGuestClient.HasVmSessionKey(evictedVmId));

        await pool.InvalidateTemplateAsync(templateRecord.Id, ct);
        Assert.False(sharedGuestClient.HasVmSessionKey(evictedVmId));
        Assert.True(sharedGuestClient.HasVmSessionKey(claimed.RuntimeVmId));

        // 3. Unexpected standby VM exit must also purge K_vm cleanly from the shared GuestControlClient.
        await pool.ReconcileAsync(ct);
        await WaitForConditionAsync(() => pool.GetStatus().Ready && Volatile.Read(ref seq) >= 3, TimeSpan.FromSeconds(5), ct);
        Guid crashedVmId = exitHolders.Keys.First(id => id != claimed.RuntimeVmId && id != evictedVmId);
        Assert.True(sharedGuestClient.HasVmSessionKey(crashedVmId));

        exitHolders[crashedVmId].TrySetResult("SimulatedUnexpectedExit");
        await WaitForConditionAsync(() => !sharedGuestClient.HasVmSessionKey(crashedVmId), TimeSpan.FromSeconds(5), ct);
        Assert.False(sharedGuestClient.HasVmSessionKey(crashedVmId));
    }
}
