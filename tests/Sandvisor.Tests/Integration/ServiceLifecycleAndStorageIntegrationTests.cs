using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO.Compression;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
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
using Sandvisor.Service.Hosting;
using Sandvisor.Service.Ipc;
using Sandvisor.Service.Orchestration;
using Sandvisor.Tests.Helpers;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class ServiceLifecycleAndStorageIntegrationTests : ServiceOrchestratorTestBase
{
    private const int ServiceStoppedEventId = 4004;
    private const int ServiceStopTimedOutEventId = 4005;

    private sealed class NeverDisposed : IAsyncDisposable
    {
        public async ValueTask DisposeAsync() => await Task.Delay(Timeout.Infinite);
    }

    private sealed class StoppedWhileStarting(IHostApplicationLifetime lifetime) : IHostedService
    {
        public bool IsStopped { get; private set; }

        public async Task StartAsync(CancellationToken cancellationToken)
        {
            lifetime.StopApplication();
            await Task.Delay(Timeout.Infinite, cancellationToken);
        }

        public Task StopAsync(CancellationToken cancellationToken)
        {
            IsStopped = true;
            return Task.CompletedTask;
        }
    }

    private IHost BuildServiceHost(ServiceStopLimits limits, EventRecorder events)
    {
        return new HostBuilder()
            .ConfigureLogging(logging => logging.AddProvider(events))
            .ConfigureServices(services =>
            {
                services.Configure<HostOptions>(options => options.ShutdownTimeout = limits.HostShutdown);
                services.AddSingleton<NeverDisposed>();
                services.AddSingleton<IHostedService>(provider =>
                {
                    _ = provider.GetRequiredService<NeverDisposed>();
                    return new SandvisorControlHostedService(
                        Orchestrator,
                        IpcServer,
                        new ServiceHostOptions(ConsoleMode: false, DataRoot, PipeName, ShowHelp: false),
                        limits,
                        provider.GetRequiredService<ILogger<SandvisorControlHostedService>>());
                });
            })
            .Build();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ServiceStopWaitsForWorkOnASandboxButNotLongerThanItsLimit(bool isStuck)
    {
        // A stop that a user asked for just before is still running, and its sandbox is no longer in the list.
        CancellationToken ct = TestContext.Current.CancellationToken;
        var limits = new ServiceStopLimits(
            RequestDrain: TimeSpan.FromMilliseconds(200),
            Cleanup: isStuck ? TimeSpan.FromSeconds(1) : TimeSpan.FromSeconds(20),
            HostShutdown: TimeSpan.FromSeconds(30),
            HostDispose: TimeSpan.FromMilliseconds(200));
        using var events = new EventRecorder();
        IHost host = BuildServiceHost(limits, events);
        IHostApplicationLifetime lifetime = host.Services.GetRequiredService<IHostApplicationLifetime>();
        Task run = ServiceHostRunner.RunAsync(host, limits.HostDispose);
        await WaitForConditionAsync(() => lifetime.ApplicationStarted.IsCancellationRequested, TimeSpan.FromSeconds(20), ct);

        IDisposable sandboxWork = await Orchestrator.RuntimeCoordinator.AcquireSandboxLockAsync("sbx-busy", ct);
        try
        {
            lifetime.StopApplication();
            if (!isStuck)
            {
                await Task.Delay(TimeSpan.FromSeconds(1), ct);
                Assert.False(run.IsCompleted);
                sandboxWork.Dispose();
            }

            // No error may leave here, because it would end the service process as a crash.
            await run.WaitAsync(TimeSpan.FromSeconds(15), ct);
            Assert.Equal(isStuck ? 1 : 0, events.Count(ServiceStopTimedOutEventId, LogLevel.Warning));
            Assert.Equal(isStuck ? 0 : 1, events.Count(ServiceStoppedEventId, LogLevel.Information));
        }
        finally
        {
            // The clean-up goes on after the limit. The test folder can only be deleted once it has closed its files.
            sandboxWork.Dispose();
            string activityDatabase = Path.Combine(DataRoot, "activity", "activity.db");
            await WaitForConditionAsync(
                () => !HostEnvironmentService.IsFileInUse(activityDatabase),
                TimeSpan.FromSeconds(15),
                CancellationToken.None);
        }
    }

    [Fact]
    public async Task ServiceStopWhileTheServiceStillStartsCleansUpWithoutAnError()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        IHost host = new HostBuilder()
            .ConfigureServices(static services => services.AddHostedService<StoppedWhileStarting>())
            .Build();
        var service = (StoppedWhileStarting)host.Services.GetRequiredService<IHostedService>();

        await ServiceHostRunner.RunAsync(host, TimeSpan.FromSeconds(5)).WaitAsync(TimeSpan.FromSeconds(15), ct);

        Assert.True(service.IsStopped);
    }

    [Fact]
    public async Task ServiceStopsWhenWindowsAnnouncesAShutdown()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using IHost host = new HostBuilder()
            .ConfigureServices(static services =>
            {
                services.Configure<HostOptions>(static options => options.ShutdownTimeout = TimeSpan.FromMilliseconds(100));
                services.AddSingleton<SandvisorServiceLifetime>();
            })
            .Build();
        SandvisorServiceLifetime lifetime = host.Services.GetRequiredService<SandvisorServiceLifetime>();
        lifetime.AutoLog = false;
        Assert.True(lifetime.AcceptsPreshutdown);

        // Only Windows can send this control, and only to a service that it started.
        MethodInfo onCustomCommand = typeof(ServiceBase).GetMethod("OnCustomCommand", BindingFlags.Instance | BindingFlags.NonPublic)!;
        await Task.Run(() => onCustomCommand.Invoke(lifetime, [0x0F]), ct).WaitAsync(TimeSpan.FromSeconds(10), ct);

        Assert.True(host.Services.GetRequiredService<IHostApplicationLifetime>().ApplicationStopping.IsCancellationRequested);
    }

    [Fact]
    public async Task ServiceStopEndsASoftwareJobBeforeItsVirtualMachine()
    {
        string sid = ProcessTokenHelper.GetCurrentUserSid();
        var hcs = new HcsComputeManager();
        using var hcn = new HcnNetworkManager();
        await using var standby = new WarmStandbyPool(ConfigStore, hcs, hcn, VhdxManager);
        var coordinator = new SandboxRuntimeCoordinator(
            ConfigStore,
            hcs,
            hcn,
            VhdxManager,
            standby,
            new GuestControlClient(),
            NullLogger.Instance);
        coordinator.AttachSoftwareJobGuard(static templateId => templateId == "tpl-job");
        ActiveSandboxSession Register(string sandboxId, string? maintenanceTemplateId)
        {
            ActiveSandboxSession session = CreateSyntheticRunningSession(
                sandboxId,
                sandboxId,
                "tpl-job",
                LifecycleMode.Persistent,
                Path.Combine(TempRoot, $"{sandboxId}.vhdx"),
                new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
                "#0071E3",
                sid,
                isTemplateMaintenance: maintenanceTemplateId is not null,
                maintenanceTemplateId,
                hasPlan9Device: false);
            coordinator.RegisterRunningSessionInternal(session);
            return session;
        }

        ActiveSandboxSession job = Register("maint-job", "tpl-job");
        ActiveSandboxSession sandbox = Register("sbx-plain", maintenanceTemplateId: null);

        await coordinator.StopAllSessionsBestEffortAsync(skipSoftwareJobs: true);
        Assert.True(coordinator.IsRunning(job.SandboxId));
        Assert.False(coordinator.IsRunning(sandbox.SandboxId));

        await coordinator.StopAllSessionsBestEffortAsync();
        Assert.False(coordinator.IsRunning(job.SandboxId));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task LeftoverVmKeepsItsSandboxFromStartingUntilWindowsReleasesTheDisk(bool isVmLeftOver)
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string sid = ProcessTokenHelper.GetCurrentUserSid();
        var caller = new CallerIdentityInfo(Environment.ProcessId, sid, IsElevatedAdmin: true);
        var hcs = new HcsComputeManager();
        using var hcn = new HcnNetworkManager();
        await using var standby = new WarmStandbyPool(ConfigStore, hcs, hcn, VhdxManager);
        var coordinator = new SandboxRuntimeCoordinator(
            ConfigStore,
            hcs,
            hcn,
            VhdxManager,
            standby,
            new GuestControlClient(),
            NullLogger.Instance);
        bool TryReserve() => coordinator.TryReserveVmAdmission(
            "sbx-leftover",
            sid,
            isAdminCaller: true,
            isTemplateMaintenance: false,
            new ResourceQuotaSettings(),
            out _);
        string diskPath = Path.Combine(TempRoot, "leftover.vhdx");
        ActiveSandboxSession session = CreateSyntheticRunningSession(
            "sbx-leftover",
            "Contoso",
            "tpl-leftover",
            LifecycleMode.Ephemeral,
            diskPath,
            new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            "#0071E3",
            sid,
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false);

        // Windows in the sandbox restarted, and its virtual machine did not end in time. Windows does not list it any
        // more, but its process still has the disk open. One that did end may also need a moment to close the disk.
        session.HasReleasedOldRuntimeHandles = true;
        session.IsOldVmLeftOver = isVmLeftOver;
        Assert.True(TryReserve());
        coordinator.RegisterRunningSessionInternal(session);

        await using (new FileStream(diskPath, FileMode.Create, FileAccess.ReadWrite, FileShare.None))
        {
            if (!isVmLeftOver)
            {
                IpcResponse response = await coordinator.HandleStopSandboxAsync("stop", session.SandboxId, caller, ct);
                Assert.True(response.Success, response.ErrorMessage);
                Assert.True(TryReserve());
                return;
            }

            InvalidOperationException error = await Assert.ThrowsAsync<InvalidOperationException>(
                () => coordinator.HandleStopSandboxAsync("stop", session.SandboxId, caller, ct));
            Assert.Equal(SandvisorLocalizer.Format("ServiceErr.SandboxStillUsesMemory", session.Name), error.Message);
            await Task.Delay(TimeSpan.FromSeconds(1), ct);
            Assert.False(TryReserve());
        }

        await WaitForConditionAsync(() => coordinator.ActiveVmAdmissionCount == 0, TimeSpan.FromSeconds(10), ct);
        Assert.False(File.Exists(diskPath));
        Assert.True(TryReserve());
    }

    [Fact]
    public async Task ServiceStartTellsTheUserOnlyWhenAnOldSandboxDiskStaysInUse()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        ConfigStore.EnsureDirectoriesExist();
        string freeDisk = Path.Combine(ConfigStore.EphemeralDirectory, "free.vhdx");
        string stuckDisk = Path.Combine(ConfigStore.EphemeralDirectory, "stuck.vhdx");
        await File.WriteAllBytesAsync(freeDisk, [], ct);
        int CountNotices() => Orchestrator.ActivityLog.GetSnapshot()
            .Count(static entry => entry.TitleKey == "Activity.LeftoverSandboxFiles");

        await Orchestrator.DeleteLeftoverDisksAsync([freeDisk], TimeSpan.Zero, ct);
        Assert.False(File.Exists(freeDisk));
        Assert.Equal(0, CountNotices());

        await using (new FileStream(stuckDisk, FileMode.Create, FileAccess.ReadWrite, FileShare.None))
        {
            await Orchestrator.DeleteLeftoverDisksAsync([stuckDisk], TimeSpan.Zero, ct);
        }

        Assert.Equal(1, CountNotices());
    }

    [Fact]
    public async Task ParentDisksStayReadableForSandboxesWhileOthersStart()
    {
        // A sandbox gets access to its parent disks and starts a moment later. Another one that prepares its folders or
        // saves settings in between must not take that access away. The folder is only secured in an elevated process.
        CancellationToken ct = TestContext.Current.CancellationToken;
        string root = Path.Combine(Path.GetTempPath(), $"sandvisor-parent-access-{Guid.NewGuid():N}");
        var virtualMachines = new SecurityIdentifier("S-1-5-83-0");
        try
        {
            using var store = new SandvisorConfigStore(root);
            SandvisorGlobalSettings settings = (await store.GetStateAsync(ct)).Settings;
            var parentDisk = new FileInfo(Path.Combine(store.BaseImagesDirectory, "parent.vhdx"));
            await File.WriteAllBytesAsync(parentDisk.FullName, [], ct);
            FileSecurity security = parentDisk.GetAccessControl();
            security.AddAccessRule(new FileSystemAccessRule(virtualMachines, FileSystemRights.Read, AccessControlType.Allow));
            parentDisk.SetAccessControl(security);
            Directory.Delete(store.CacheDirectory);

            store.EnsureDirectoriesExist();
            Assert.True(Directory.Exists(store.CacheDirectory));
            await store.UpdateSettingsAsync(settings with { EnableWarmStandby = !settings.EnableWarmStandby }, ct);

            Assert.Contains(
                parentDisk.GetAccessControl().GetAccessRules(true, false, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>(),
                rule => rule.IdentityReference == virtualMachines);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task GetStatusAndUpdateSettingsPersistAcrossNamedPipeCalls()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);

        IpcResponse statusResponse = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
            ct);

        Assert.True(statusResponse.Success, statusResponse.ErrorMessage);
        Assert.True(Client.IsServiceConnected);
        Assert.NotNull(statusResponse.State);
        Assert.Empty(statusResponse.State.BaseImages);
        Assert.Empty(statusResponse.State.Templates);
        Assert.Empty(statusResponse.State.Sandboxes);
        Assert.NotNull(statusResponse.RunningSandboxes);
        Assert.Empty(statusResponse.RunningSandboxes);
        Assert.NotNull(statusResponse.HostGpus);
        Assert.Equal("desktop", statusResponse.State.Settings.DefaultDropLocation);
        Assert.Equal("bottom-right", statusResponse.State.Settings.ToastPosition);
        Assert.Equal("standard", statusResponse.State.Settings.LogLevel);
        Assert.True(statusResponse.State.Settings.EnableAnimations);
        Assert.Equal(4, statusResponse.State.Settings.TemplateProcessorCount);
        Assert.Equal(4096, statusResponse.State.Settings.TemplateMemoryLimitMb);
        Assert.Equal(GpuMode.Disabled, statusResponse.State.Settings.DefaultGpuMode);
        Assert.Equal(NetworkIsolationMode.InternetOnly, statusResponse.State.Settings.TemplateNetworkMode);
        Assert.Equal(ClipboardMode.Disabled, statusResponse.State.Settings.DefaultClipboardMode);
        Assert.Equal(ClipboardMode.Bidirectional, statusResponse.State.Settings.TemplateClipboardMode);
        Assert.Equal(30, statusResponse.State.Settings.ProcessExitGracePeriodSeconds);
        Assert.True(statusResponse.State.Settings.EnableBehaviorMonitoring);
        Assert.False(Orchestrator.ActivityLog.IsDebugEnabled);

        SandvisorGlobalSettings updatedSettings = statusResponse.State.Settings with
        {
            UiLanguage = SandvisorLocalizer.SimplifiedChineseLanguageCode,
            UiTheme = "dark",
            EnableWarmStandby = false,
            DefaultDropLocation = "downloads",
            ToastPosition = "top-right",
            LogLevel = "debug",
            EnableAnimations = false,
            TemplateProcessorCount = 6,
            TemplateMemoryLimitMb = 8192,
            TemplateNetworkMode = NetworkIsolationMode.AirGapped,
            TemplateClipboardMode = ClipboardMode.HostToGuestOnly,
            EnableBehaviorMonitoring = false,
        };

        IpcResponse updateResponse = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.UpdateSettings, Settings: updatedSettings),
            ct);

        Assert.True(updateResponse.Success, updateResponse.ErrorMessage);
        Assert.True(Client.IsServiceConnected);
        Assert.NotNull(updateResponse.State);
        Assert.Equal("zh-CN", updateResponse.State.Settings.UiLanguage);
        Assert.Equal("dark", updateResponse.State.Settings.UiTheme);
        Assert.False(updateResponse.State.Settings.EnableWarmStandby);
        Assert.Equal("downloads", updateResponse.State.Settings.DefaultDropLocation);
        Assert.Equal("top-right", updateResponse.State.Settings.ToastPosition);
        Assert.Equal("debug", updateResponse.State.Settings.LogLevel);
        Assert.False(updateResponse.State.Settings.EnableAnimations);
        Assert.Equal(6, updateResponse.State.Settings.TemplateProcessorCount);
        Assert.Equal(8192, updateResponse.State.Settings.TemplateMemoryLimitMb);
        Assert.Equal(NetworkIsolationMode.AirGapped, updateResponse.State.Settings.TemplateNetworkMode);
        Assert.Equal(ClipboardMode.HostToGuestOnly, updateResponse.State.Settings.TemplateClipboardMode);
        Assert.False(updateResponse.State.Settings.EnableBehaviorMonitoring);
        Assert.True(Orchestrator.ActivityLog.IsDebugEnabled);

        // Verify persistence across both another Named Pipe read and a fresh disk reload.
        IpcResponse reReadResponse = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
            ct);

        Assert.True(reReadResponse.Success, reReadResponse.ErrorMessage);
        Assert.NotNull(reReadResponse.State);
        Assert.Equal("zh-CN", reReadResponse.State.Settings.UiLanguage);
        Assert.Equal("dark", reReadResponse.State.Settings.UiTheme);
        Assert.False(reReadResponse.State.Settings.EnableWarmStandby);
        Assert.Equal("downloads", reReadResponse.State.Settings.DefaultDropLocation);
        Assert.Equal("top-right", reReadResponse.State.Settings.ToastPosition);
        Assert.Equal("debug", reReadResponse.State.Settings.LogLevel);
        Assert.False(reReadResponse.State.Settings.EnableAnimations);
        Assert.Equal(6, reReadResponse.State.Settings.TemplateProcessorCount);
        Assert.Equal(8192, reReadResponse.State.Settings.TemplateMemoryLimitMb);
        Assert.Equal(NetworkIsolationMode.AirGapped, reReadResponse.State.Settings.TemplateNetworkMode);
        Assert.Equal(ClipboardMode.HostToGuestOnly, reReadResponse.State.Settings.TemplateClipboardMode);
        Assert.False(reReadResponse.State.Settings.EnableBehaviorMonitoring);

        SandvisorStateDocument diskState = await ConfigStore.ReloadAsync(ct);
        Assert.Equal("zh-CN", diskState.Settings.UiLanguage);
        Assert.Equal("dark", diskState.Settings.UiTheme);
        Assert.False(diskState.Settings.EnableWarmStandby);
        Assert.Equal("downloads", diskState.Settings.DefaultDropLocation);
        Assert.Equal("top-right", diskState.Settings.ToastPosition);
        Assert.Equal("debug", diskState.Settings.LogLevel);
        Assert.False(diskState.Settings.EnableAnimations);
        Assert.Equal(6, diskState.Settings.TemplateProcessorCount);
        Assert.Equal(8192, diskState.Settings.TemplateMemoryLimitMb);
        Assert.Equal(NetworkIsolationMode.AirGapped, diskState.Settings.TemplateNetworkMode);
        Assert.Equal(ClipboardMode.HostToGuestOnly, diskState.Settings.TemplateClipboardMode);
        Assert.False(diskState.Settings.EnableBehaviorMonitoring);

        // Toggle EnableBehaviorMonitoring back to true and confirm persistence across IPC and disk reload.
        IpcResponse reEnableMonitoringResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.UpdateSettings,
                Settings: diskState.Settings with { EnableBehaviorMonitoring = true }),
            ct);
        Assert.True(reEnableMonitoringResp.Success, reEnableMonitoringResp.ErrorMessage);
        Assert.NotNull(reEnableMonitoringResp.State);
        Assert.True(reEnableMonitoringResp.State.Settings.EnableBehaviorMonitoring);

        SandvisorStateDocument reloadedMonitoringState = await ConfigStore.ReloadAsync(ct);
        Assert.True(reloadedMonitoringState.Settings.EnableBehaviorMonitoring);
    }

    [Fact]
    public async Task NamedPipeStorageLifecycleManagesVhdxChainSnapshotsDeleteMergeCompactionAndGuards()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        // 1. Seed a real dynamic base VHDX and register it in SandvisorConfigStore.
        BaseImageRecord baseImage = await SeedBaseImageAsync("base-win11-pro", "Windows 11 Pro Test Base", ct);

        // 2. Create two templates derived from the base image (auto-sealed read-only on completion).
        SoftwareTemplateRecord template = await CreateTemplateViaPipeAsync("Dev Tools Template", baseImage.Id, ct);
        SoftwareTemplateRecord alternateTemplate = await CreateTemplateViaPipeAsync("Clean Alt Template", baseImage.Id, ct);

        Assert.True(File.Exists(template.VhdxPath));
        Assert.Equal(
            Path.GetFullPath(baseImage.VhdxPath),
            VhdxManager.GetParentPath(template.VhdxPath),
            StringComparer.OrdinalIgnoreCase);

        // 2b. Creating a persistent sandbox against an unsealed draft template must be strictly rejected.
        VhdxManager.SetReadOnlyLock(template.VhdxPath, readOnly: false);
        await ConfigStore.UpsertTemplateAsync(template with { IsSealedReadOnly = false }, ct);

        IpcResponse blockedUnsealedResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandbox,
                Profile: new SandboxProfile(
                    Id: "sbx-unsealed-reject",
                    Name: "Rejected Sandbox",
                    TemplateId: template.Id,
                    LifecycleMode: LifecycleMode.Persistent,
                    ActiveVhdxPath: string.Empty,
                    SavedStateFilePath: null,
                    Resources: new ResourceQuotaSettings(ProcessorCount: 2, MemoryLimitMb: 2048),
                    Gpu: new GpuSettings(GpuMode.Disabled),
                    Network: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
                    Redirection: new DeviceRedirectionSettings(),
                    SharedFolders: [],
                    Snapshots: [],
                    BorderAccentHex: "#0066CC",
                    PinnedOnHome: false,
                    CreatedAtUtc: DateTimeOffset.UtcNow,
                    LastUsedAtUtc: DateTimeOffset.UtcNow),
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(blockedUnsealedResp.Success);
        Assert.Contains("Finalize", blockedUnsealedResp.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        // Re-finalize the unsealed template before creating sandboxes from it.
        template = await SealTemplateViaPipeAsync(template.Id, ct);
        Assert.True(template.IsSealedReadOnly);

        // 3. DeleteBaseImage must refuse deletion while dependent templates exist.
        IpcResponse blockedDeleteBaseResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.DeleteBaseImage,
                BaseImageId: baseImage.Id),
            ct);

        Assert.False(blockedDeleteBaseResp.Success);
        Assert.False(string.IsNullOrWhiteSpace(blockedDeleteBaseResp.ErrorMessage));
        Assert.True(File.Exists(baseImage.VhdxPath));

        // 4. UpsertSandbox over Named Pipe -> verify real 3-level VHDX chain created.
        SandboxProfile sandbox = await CreatePersistentSandboxViaPipeAsync("sbx-persist-01", "Persistent Workspace", template.Id, ct);
        Assert.True(File.Exists(sandbox.ActiveVhdxPath));

        IReadOnlyList<string> threeLevelChain = VhdxManager.ResolveParentChain(sandbox.ActiveVhdxPath);
        Assert.Equal(3, threeLevelChain.Count);
        Assert.Equal(Path.GetFullPath(sandbox.ActiveVhdxPath), threeLevelChain[0], StringComparer.OrdinalIgnoreCase);
        Assert.Equal(Path.GetFullPath(template.VhdxPath), threeLevelChain[1], StringComparer.OrdinalIgnoreCase);
        Assert.Equal(Path.GetFullPath(baseImage.VhdxPath), threeLevelChain[2], StringComparer.OrdinalIgnoreCase);

        // 5. Create two snapshots (snap1 -> snap2 -> active).
        SnapshotRecord snap1 = await CreateSnapshotViaPipeAsync(sandbox.Id, "Clean Baseline", ct);
        Assert.Equal(4, VhdxManager.ResolveParentChain(sandbox.ActiveVhdxPath).Count);

        SnapshotRecord snap2 = await CreateSnapshotViaPipeAsync(sandbox.Id, "After Experiment", ct);
        Assert.Equal(5, VhdxManager.ResolveParentChain(sandbox.ActiveVhdxPath).Count);

        // 6. DeleteSnapshot must refuse deleting snap1 while snap2 depends on it.
        IpcResponse blockedDeleteSnap1 = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteSnapshot,
                SandboxId: sandbox.Id,
                SnapshotId: snap1.Id),
            ct);
        Assert.False(blockedDeleteSnap1.Success);
        Assert.Contains(snap2.Name, blockedDeleteSnap1.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);
        Assert.True(File.Exists(snap1.FrozenVhdxPath));

        // 7. Rollback to snap1 -> active now derives from snap1; snap2 is now an orphaned branch.
        IpcResponse rollbackResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.RollbackSnapshot,
                SandboxId: sandbox.Id,
                SnapshotId: snap1.Id),
            ct);
        Assert.True(rollbackResp.Success, rollbackResp.ErrorMessage);
        Assert.Equal(4, VhdxManager.ResolveParentChain(sandbox.ActiveVhdxPath).Count);

        // 8. DeleteSnapshot on orphaned branch snap2 deletes the file and removes metadata cleanly.
        IpcResponse deleteOrphanSnap2 = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteSnapshot,
                SandboxId: sandbox.Id,
                SnapshotId: snap2.Id),
            ct);
        Assert.True(deleteOrphanSnap2.Success, deleteOrphanSnap2.ErrorMessage);
        Assert.False(File.Exists(snap2.FrozenVhdxPath));
        Assert.NotNull(deleteOrphanSnap2.Sandbox);
        Assert.Single(deleteOrphanSnap2.Sandbox.Snapshots);

        // 9. Switching TemplateId while snap1 still exists must be blocked to avoid corrupting VHDX parent chain.
        IpcResponse blockedSwitchTemplate = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandbox,
                Profile: deleteOrphanSnap2.Sandbox with { TemplateId = alternateTemplate.Id }),
            ct);
        Assert.False(blockedSwitchTemplate.Success);
        Assert.Contains("snapshot", blockedSwitchTemplate.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        // 10. Create another snapshot (snap3 on top of snap1) and delete snap3 (direct parent of active.vhdx,
        //     whose own parent is snap1 in snapshots/) -> verifies virtdisk.dll MergeIntoParent across directories.
        SnapshotRecord snap3 = await CreateSnapshotViaPipeAsync(sandbox.Id, "Nested Snapshot", ct);
        Assert.Equal(5, VhdxManager.ResolveParentChain(sandbox.ActiveVhdxPath).Count);

        IpcResponse deleteNestedDirectParentSnap3 = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteSnapshot,
                SandboxId: sandbox.Id,
                SnapshotId: snap3.Id),
            ct);
        Assert.True(deleteNestedDirectParentSnap3.Success, deleteNestedDirectParentSnap3.ErrorMessage);
        Assert.False(File.Exists(snap3.FrozenVhdxPath));
        IReadOnlyList<string> chainAfterSnap3Merge = VhdxManager.ResolveParentChain(sandbox.ActiveVhdxPath);
        Assert.Equal(4, chainAfterSnap3Merge.Count);
        Assert.Equal(Path.GetFullPath(snap1.FrozenVhdxPath), chainAfterSnap3Merge[1], StringComparer.OrdinalIgnoreCase);

        // 10b. While a virtual machine still uses the disk, no disk operation may cost the sandbox its saved state.
        string keptStatePath = Path.Combine(ConfigStore.SandboxesDirectory, sandbox.Id, "saved-state.vmrs");
        await File.WriteAllBytesAsync(keptStatePath, [1, 2, 3, 4], ct);
        await ConfigStore.UpdateSandboxAsync(sandbox.Id, p => p with { SavedStateFilePath = keptStatePath }, ct);
        using (new FileStream(sandbox.ActiveVhdxPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        {
            foreach (string command in (string[])
                [
                    IpcCommandNames.CreateSnapshot,
                    IpcCommandNames.RollbackSnapshot,
                    IpcCommandNames.DeleteSnapshot,
                    IpcCommandNames.CompactSandboxDisk,
                ])
            {
                IpcResponse refused = await Client.SendAsync(
                    new IpcRequest(
                        Guid.NewGuid().ToString("N"),
                        command,
                        SandboxId: sandbox.Id,
                        SnapshotId: command is IpcCommandNames.RollbackSnapshot or IpcCommandNames.DeleteSnapshot ? snap1.Id : null),
                    ct);
                Assert.False(refused.Success, command);
                Assert.Contains(sandbox.Name, refused.ErrorMessage, StringComparison.Ordinal);
                Assert.True(File.Exists(keptStatePath), command);
                Assert.Equal(keptStatePath, (await ConfigStore.GetSandboxAsync(sandbox.Id, ct))?.SavedStateFilePath);
            }
        }

        // 11. DeleteSnapshot on snap1 (now direct parent of active.vhdx) merges active into snap1 via virtdisk.dll!
        IpcResponse deleteDirectParentSnap1 = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteSnapshot,
                SandboxId: sandbox.Id,
                SnapshotId: snap1.Id),
            ct);
        Assert.True(deleteDirectParentSnap1.Success, deleteDirectParentSnap1.ErrorMessage);
        Assert.False(File.Exists(snap1.FrozenVhdxPath));
        Assert.True(File.Exists(sandbox.ActiveVhdxPath));
        Assert.NotNull(deleteDirectParentSnap1.Sandbox);
        Assert.Empty(deleteDirectParentSnap1.Sandbox.Snapshots);

        IReadOnlyList<string> mergedChain = VhdxManager.ResolveParentChain(sandbox.ActiveVhdxPath);
        Assert.Equal(3, mergedChain.Count);
        Assert.Equal(Path.GetFullPath(sandbox.ActiveVhdxPath), mergedChain[0], StringComparer.OrdinalIgnoreCase);
        Assert.Equal(Path.GetFullPath(template.VhdxPath), mergedChain[1], StringComparer.OrdinalIgnoreCase);
        Assert.Equal(Path.GetFullPath(baseImage.VhdxPath), mergedChain[2], StringComparer.OrdinalIgnoreCase);

        // 12. Now that snapshots are gone, switching TemplateId while stopped safely rebuilds active.vhdx.
        IpcResponse switchTemplateResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandbox,
                Profile: deleteDirectParentSnap1.Sandbox with { TemplateId = alternateTemplate.Id }),
            ct);
        Assert.True(switchTemplateResp.Success, switchTemplateResp.ErrorMessage);
        IReadOnlyList<string> retargetedChain = VhdxManager.ResolveParentChain(sandbox.ActiveVhdxPath);
        Assert.Equal(3, retargetedChain.Count);
        Assert.Equal(Path.GetFullPath(alternateTemplate.VhdxPath), retargetedChain[1], StringComparer.OrdinalIgnoreCase);

        // 12b. CloneTemplate: cloning a finalized template while a persistent sandbox depends on it
        //      creates an independent editable sibling VHDX deriving directly from baseImage.
        IpcResponse cloneResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.CloneTemplate,
                TemplateId: alternateTemplate.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.True(cloneResp.Success, cloneResp.ErrorMessage);
        Assert.NotNull(cloneResp.Template);
        SoftwareTemplateRecord clonedTemplate = cloneResp.Template;
        Assert.False(clonedTemplate.IsSealedReadOnly);
        Assert.Equal($"{alternateTemplate.Name} (Copy)", clonedTemplate.Name);
        Assert.True(File.Exists(clonedTemplate.VhdxPath));
        Assert.Equal(0, (int)(File.GetAttributes(clonedTemplate.VhdxPath) & FileAttributes.ReadOnly));

        IReadOnlyList<string> cloneChain = VhdxManager.ResolveParentChain(clonedTemplate.VhdxPath);
        Assert.Equal(2, cloneChain.Count);
        Assert.Equal(Path.GetFullPath(clonedTemplate.VhdxPath), cloneChain[0], StringComparer.OrdinalIgnoreCase);
        Assert.Equal(Path.GetFullPath(baseImage.VhdxPath), cloneChain[1], StringComparer.OrdinalIgnoreCase);

        // Finalizing the cloned template locks it read-only cleanly while leaving the source template untouched.
        SoftwareTemplateRecord sealedClone = await SealTemplateViaPipeAsync(clonedTemplate.Id, ct);
        Assert.True(sealedClone.IsSealedReadOnly);
        Assert.True((File.GetAttributes(sealedClone.VhdxPath) & FileAttributes.ReadOnly) != 0);

        // 13. CompactSandboxDisk deletes stale SavedStateFilePath before invoking offline VHDX compaction.
        string fakeSavedStatePath = Path.Combine(ConfigStore.SandboxesDirectory, sandbox.Id, "saved-state.vmrs");
        await File.WriteAllBytesAsync(fakeSavedStatePath, [1, 2, 3, 4], ct);
        await ConfigStore.UpdateSandboxAsync(
            sandbox.Id,
            p => p with { SavedStateFilePath = fakeSavedStatePath },
            ct);

        IpcResponse compactResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.CompactSandboxDisk,
                SandboxId: sandbox.Id),
            ct);

        // Stale saved state must always be purged prior to AttachVirtualDisk/CompactVirtualDisk.
        Assert.False(File.Exists(fakeSavedStatePath));
        SandboxProfile? profileAfterCompact = await ConfigStore.GetSandboxAsync(sandbox.Id, ct);
        Assert.NotNull(profileAfterCompact);
        Assert.Null(profileAfterCompact.SavedStateFilePath);

        if (HostEnvironmentService.IsRunningElevated())
        {
            Assert.True(compactResp.Success, compactResp.ErrorMessage);
        }
        else if (!compactResp.Success)
        {
            Assert.Contains("privilege", compactResp.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);
        }

        // 14. Clean up sandbox -> original templates -> verify cloned template remains 100% intact -> clean up clone & base image.
        IpcResponse deleteSandboxResp = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.DeleteSandbox, SandboxId: sandbox.Id),
            ct);
        Assert.True(deleteSandboxResp.Success, deleteSandboxResp.ErrorMessage);
        Assert.False(File.Exists(sandbox.ActiveVhdxPath));

        IpcResponse deleteTpl1 = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.DeleteTemplate, TemplateId: template.Id),
            ct);
        Assert.True(deleteTpl1.Success, deleteTpl1.ErrorMessage);

        IpcResponse deleteTpl2 = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.DeleteTemplate, TemplateId: alternateTemplate.Id),
            ct);
        Assert.True(deleteTpl2.Success, deleteTpl2.ErrorMessage);
        Assert.False(File.Exists(alternateTemplate.VhdxPath));

        // Deleting the source template must leave the independent cloned template intact and readable.
        Assert.True(File.Exists(sealedClone.VhdxPath));
        IReadOnlyList<string> survivingCloneChain = VhdxManager.ResolveParentChain(sealedClone.VhdxPath);
        Assert.Equal(2, survivingCloneChain.Count);
        Assert.Equal(Path.GetFullPath(sealedClone.VhdxPath), survivingCloneChain[0], StringComparer.OrdinalIgnoreCase);
        Assert.Equal(Path.GetFullPath(baseImage.VhdxPath), survivingCloneChain[1], StringComparer.OrdinalIgnoreCase);

        IpcResponse deleteCloneResp = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.DeleteTemplate, TemplateId: sealedClone.Id),
            ct);
        Assert.True(deleteCloneResp.Success, deleteCloneResp.ErrorMessage);
        Assert.False(File.Exists(sealedClone.VhdxPath));

        IpcResponse deleteBaseResp = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.DeleteBaseImage, BaseImageId: baseImage.Id),
            ct);
        Assert.True(deleteBaseResp.Success, deleteBaseResp.ErrorMessage);
        Assert.False(File.Exists(baseImage.VhdxPath));
    }

    [Fact]
    public async Task EnumerateHostAdaptersReturnsPhysicalAdaptersOverNamedPipe()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);

        IpcResponse response = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.EnumerateHostAdapters),
            ct);

        Assert.True(response.Success, response.ErrorMessage);
        Assert.NotNull(response.HostNetworkAdapters);
        foreach (string adapterName in response.HostNetworkAdapters)
        {
            Assert.False(string.IsNullOrWhiteSpace(adapterName));
            Assert.DoesNotContain("Loopback", adapterName, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("vEthernet", adapterName, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task RunningSandboxEnforcesLiveApplyRestartWarningsCallerSidAndTemplateLockGuards()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        BaseImageRecord baseImage = await SeedBaseImageAsync("base-live-01", "Win11 Live Test", ct);
        SoftwareTemplateRecord template1 = await CreateTemplateViaPipeAsync("Primary Template", baseImage.Id, ct);
        SoftwareTemplateRecord template2 = await CreateTemplateViaPipeAsync("Secondary Template", baseImage.Id, ct);
        SoftwareTemplateRecord maintTemplate = await CreateTemplateViaPipeAsync("Maintenance Template", baseImage.Id, ct);
        SandboxProfile sandbox = await CreatePersistentSandboxViaPipeAsync("sbx-live-01", "Live Workspace", template1.Id, ct);

        string currentUserSid = ProcessTokenHelper.GetCurrentUserSid();

        // Register a live running persistent session (no Plan 9, GPU disabled -> CanSaveState=true).
        ActiveSandboxSession persistentSession = CreateSyntheticRunningSession(
            sandboxId: sandbox.Id,
            name: sandbox.Name,
            templateId: template1.Id,
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: sandbox.ActiveVhdxPath,
            network: sandbox.Network,
            borderAccentHex: sandbox.BorderAccentHex,
            ownerSid: currentUserSid,
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false,
            canSaveVmState: HcsComputeManager.CanSaveVmState(sandbox));
        Orchestrator.RegisterRunningSessionForTesting(persistentSession);

        // Register a live running persistent session with Plan 9 attached (CanSaveState=false).
        ActiveSandboxSession persistentPlan9Session = CreateSyntheticRunningSession(
            sandboxId: "sbx-plan9-01",
            name: "Persistent With Plan9",
            templateId: template1.Id,
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: sandbox.ActiveVhdxPath,
            network: sandbox.Network,
            borderAccentHex: sandbox.BorderAccentHex,
            ownerSid: currentUserSid,
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: true,
            canSaveVmState: false);
        Orchestrator.RegisterRunningSessionForTesting(persistentPlan9Session);

        // Register a live running ephemeral session against template2 (not in state.Sandboxes!).
        ActiveSandboxSession ephemeralSession = CreateSyntheticRunningSession(
            sandboxId: "eph-live-01",
            name: "Ephemeral Notepad",
            templateId: template2.Id,
            lifecycleMode: LifecycleMode.Ephemeral,
            vhdxPath: Path.Combine(ConfigStore.EphemeralDirectory, "eph-live-01.vhdx"),
            network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            borderAccentHex: "#2563EB",
            ownerSid: currentUserSid,
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: true,
            canSaveVmState: false);
        Orchestrator.RegisterRunningSessionForTesting(ephemeralSession);

        // Register a live template maintenance session on maintTemplate.
        ActiveSandboxSession maintSession = CreateSyntheticRunningSession(
            sandboxId: SandboxRuntimeCoordinator.GetMaintenanceSandboxId(maintTemplate.Id),
            name: $"{maintTemplate.Name} (Maintenance)",
            templateId: maintTemplate.Id,
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: maintTemplate.VhdxPath,
            network: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            borderAccentHex: "#FF9F0A",
            ownerSid: currentUserSid,
            isTemplateMaintenance: true,
            maintenanceTemplateId: maintTemplate.Id,
            hasPlan9Device: false,
            canSaveVmState: false);
        Orchestrator.RegisterRunningSessionForTesting(maintSession);

        // 0. GetStatus exposes accurate TemplateId and CanSaveState on RunningSandboxInfo across Named Pipe IPC.
        IpcResponse runningStatusResp = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
            ct);
        Assert.True(runningStatusResp.Success, runningStatusResp.ErrorMessage);
        Assert.NotNull(runningStatusResp.RunningSandboxes);

        RunningSandboxInfo persistentRunningInfo = Assert.Single(
            runningStatusResp.RunningSandboxes,
            r => string.Equals(r.SandboxId, sandbox.Id, StringComparison.OrdinalIgnoreCase));
        Assert.Equal(template1.Id, persistentRunningInfo.TemplateId);
        Assert.True(persistentRunningInfo.CanSaveState);

        RunningSandboxInfo plan9RunningInfo = Assert.Single(
            runningStatusResp.RunningSandboxes,
            r => string.Equals(r.SandboxId, persistentPlan9Session.SandboxId, StringComparison.OrdinalIgnoreCase));
        Assert.Equal(template1.Id, plan9RunningInfo.TemplateId);
        Assert.False(plan9RunningInfo.CanSaveState);

        RunningSandboxInfo ephemeralRunningInfo = Assert.Single(
            runningStatusResp.RunningSandboxes,
            r => string.Equals(r.SandboxId, ephemeralSession.SandboxId, StringComparison.OrdinalIgnoreCase));
        Assert.Equal(template2.Id, ephemeralRunningInfo.TemplateId);
        Assert.False(ephemeralRunningInfo.CanSaveState);

        RunningSandboxInfo maintRunningInfo = Assert.Single(
            runningStatusResp.RunningSandboxes,
            r => string.Equals(r.SandboxId, maintSession.SandboxId, StringComparison.OrdinalIgnoreCase));
        Assert.Equal(maintTemplate.Id, maintRunningInfo.TemplateId);
        Assert.Equal(maintTemplate.Id, maintRunningInfo.MaintenanceTemplateId);
        Assert.False(maintRunningInfo.CanSaveState);

        // 1. Live-only update (BorderAccentHex) succeeds with RequiresRestart=false and LiveAppliedChanges=["BorderAccent"].
        IpcResponse liveBorderResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandbox,
                Profile: sandbox with { BorderAccentHex = "#10B981" }),
            ct);

        Assert.True(liveBorderResp.Success, liveBorderResp.ErrorMessage);
        Assert.False(liveBorderResp.RequiresRestart);
        Assert.Null(liveBorderResp.WarningMessage);
        Assert.NotNull(liveBorderResp.LiveAppliedChanges);
        Assert.Contains("BorderAccent", liveBorderResp.LiveAppliedChanges);
        Assert.Equal("#10B981", persistentSession.BorderAccentHex);

        // 2. Updating Resources + Network topology (InternetOnly -> AirGapped) + SharedFolders (!HasPlan9Device)
        //    must persist changes and accurately report RequiresRestart=true with WarningMessage.
        string sharedDocsDir = Path.Combine(TempRoot, "shared-docs");
        Directory.CreateDirectory(sharedDocsDir);
        SandboxProfile mutatedProfile = liveBorderResp.Sandbox! with
        {
            Resources = sandbox.Resources with { MemoryLimitMb = 6144 },
            Network = new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            SharedFolders =
            [
                new SharedFolderRule("sf-1", sharedDocsDir, @"C:\Shared\Docs", ReadOnly: true),
            ],
        };

        IpcResponse restartRequiredResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandbox,
                Profile: mutatedProfile),
            ct);

        Assert.True(restartRequiredResp.Success, restartRequiredResp.ErrorMessage);
        Assert.True(restartRequiredResp.RequiresRestart);
        Assert.NotNull(restartRequiredResp.WarningMessage);
        Assert.Contains("Network", restartRequiredResp.WarningMessage, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("SharedFolders", restartRequiredResp.WarningMessage, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Resources", restartRequiredResp.WarningMessage, StringComparison.OrdinalIgnoreCase);

        // 3. UpdateNetworkAcl switching to AirGapped on a running sandbox saves config and flags RequiresRestart=true.
        IpcResponse aclTopologyResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateNetworkAcl,
                UpdateNetworkAcl: new UpdateNetworkAclRequest(
                    sandbox.Id,
                    new NetworkProfileConfig(NetworkIsolationMode.Transparent, ExternalAdapterName: "Ethernet"))),
            ct);
        Assert.True(aclTopologyResp.Success, aclTopologyResp.ErrorMessage);
        Assert.True(aclTopologyResp.RequiresRestart);
        Assert.False(string.IsNullOrWhiteSpace(aclTopologyResp.WarningMessage));

        // 4. TemplateId change on a running sandbox must be rejected.
        IpcResponse switchRunningTemplateResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandbox,
                Profile: mutatedProfile with { TemplateId = template2.Id },
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(switchRunningTemplateResp.Success);
        Assert.Contains("Stop sandbox", switchRunningTemplateResp.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        // 5. Template lock guards: DeleteTemplate and StartTemplateMaintenance must both detect running
        //    ephemeral session on template2, with maintenance guiding the user to clone the template.
        Assert.Equal("admin", SandvisorConstants.DefaultGuestUsername);

        IpcResponse deleteBusyTemplateResp = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.DeleteTemplate, TemplateId: template2.Id),
            ct);
        Assert.False(deleteBusyTemplateResp.Success);
        Assert.Contains("Ephemeral Notepad", deleteBusyTemplateResp.ErrorMessage ?? string.Empty, StringComparison.Ordinal);

        IpcResponse maintBusyTemplateResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.StartTemplateMaintenance,
                TemplateId: template2.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(maintBusyTemplateResp.Success);
        Assert.Contains("Ephemeral Notepad", maintBusyTemplateResp.ErrorMessage ?? string.Empty, StringComparison.Ordinal);
        Assert.Contains("Clone", maintBusyTemplateResp.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        // 6. Launching or creating a sandbox against a template currently open for in-place editing must be blocked.
        IpcResponse launchDuringMaintResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.LaunchSandbox,
                Launch: new LaunchSandboxRequest(
                    TargetPath: null,
                    Arguments: null,
                    LifecycleMode: LifecycleMode.Ephemeral,
                    TemplateId: maintTemplate.Id),
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(launchDuringMaintResp.Success);
        Assert.Contains("being edited", launchDuringMaintResp.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        // 7. Caller SID enforcement: a different non-admin caller SID must be rejected with ElevationRequired on running sandbox operations.
        var foreignCaller = new CallerIdentityInfo(ProcessId: 0, Sid: "S-1-5-21-1111111111-2222222222-3333333333-1099");

        IpcResponse unauthorizedStop = await Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.StopSandbox, SandboxId: sandbox.Id),
            foreignCaller,
            ct);
        Assert.False(unauthorizedStop.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, unauthorizedStop.ErrorCode);

        IpcResponse unauthorizedRestart = await Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.RestartSandbox, SandboxId: sandbox.Id),
            foreignCaller,
            ct);
        Assert.False(unauthorizedRestart.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, unauthorizedRestart.ErrorCode);

        IpcResponse unauthorizedSave = await Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.SaveSandboxState, SandboxId: sandbox.Id),
            foreignCaller,
            ct);
        Assert.False(unauthorizedSave.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, unauthorizedSave.ErrorCode);

        // 7b. StartTemplateMaintenance re-attaches cleanly to an already-running maintenance session for an
        //     authorized admin caller, while still rejecting a non-admin foreign caller SID.
        IpcResponse reattachMaintResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.StartTemplateMaintenance,
                TemplateId: maintTemplate.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.True(reattachMaintResp.Success, reattachMaintResp.ErrorMessage);
        Assert.NotNull(reattachMaintResp.LaunchedSandbox);
        Assert.Equal(maintSession.SandboxId, reattachMaintResp.LaunchedSandbox.SandboxId);
        Assert.Equal(maintTemplate.Id, reattachMaintResp.LaunchedSandbox.TemplateId);
        Assert.Equal(maintTemplate.Id, reattachMaintResp.LaunchedSandbox.MaintenanceTemplateId);
        Assert.True(reattachMaintResp.LaunchedSandbox.UseFullDesktopRdp);
        Assert.False(reattachMaintResp.LaunchedSandbox.CanSaveState);
        Assert.NotNull(reattachMaintResp.Template);
        Assert.Equal(maintTemplate.Id, reattachMaintResp.Template.Id);

        IpcResponse unauthorizedMaintReattach = await Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.StartTemplateMaintenance,
                TemplateId: maintTemplate.Id),
            foreignCaller,
            ct);
        Assert.False(unauthorizedMaintReattach.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, unauthorizedMaintReattach.ErrorCode);

        // 7c. Changing a running persistent sandbox's persisted LifecycleMode to Ephemeral and requesting RestartSandbox
        //     must reject with SandboxPersistentOnly WITHOUT stopping the running session.
        SandboxProfile currentSandboxProfile = (await ConfigStore.GetSandboxAsync(sandbox.Id, ct))!;
        IpcResponse switchToEphemeralResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandbox,
                Profile: currentSandboxProfile with { LifecycleMode = LifecycleMode.Ephemeral },
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.True(switchToEphemeralResp.Success, switchToEphemeralResp.ErrorMessage);
        Assert.True(switchToEphemeralResp.RequiresRestart);

        IpcResponse restartAfterEphemeralToggle = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.RestartSandbox,
                SandboxId: sandbox.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(restartAfterEphemeralToggle.Success);
        Assert.Equal(
            "Only sandboxes set to Keep data support this action.",
            restartAfterEphemeralToggle.ErrorMessage);

        IpcResponse statusAfterRejectedRestart = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
            ct);
        Assert.True(statusAfterRejectedRestart.Success, statusAfterRejectedRestart.ErrorMessage);
        Assert.Contains(
            statusAfterRejectedRestart.RunningSandboxes!,
            r => string.Equals(r.SandboxId, sandbox.Id, StringComparison.OrdinalIgnoreCase));
        Assert.Equal(SandboxInstanceState.Running, persistentSession.State);

        // Stop synthetic sessions cleanly as the owner SID.
        IpcResponse stopPersistent = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.StopSandbox, SandboxId: sandbox.Id),
            ct);
        Assert.True(stopPersistent.Success, stopPersistent.ErrorMessage);

        IpcResponse stopPersistentPlan9 = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.StopSandbox, SandboxId: persistentPlan9Session.SandboxId),
            ct);
        Assert.True(stopPersistentPlan9.Success, stopPersistentPlan9.ErrorMessage);

        IpcResponse stopEphemeral = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.StopSandbox, SandboxId: ephemeralSession.SandboxId),
            ct);
        Assert.True(stopEphemeral.Success, stopEphemeral.ErrorMessage);

        IpcResponse stopMaint = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.StopSandbox, SandboxId: maintSession.SandboxId),
            ct);
        Assert.True(stopMaint.Success, stopMaint.ErrorMessage);
    }

    [Fact]
    public async Task WatchSessionLifecycleAutoTeardownCompletesWithoutSelfDeadlockAndWaitsForTemplateUnlock()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);

        BaseImageRecord baseImage = await SeedBaseImageAsync("base-watch-01", "Win11 Watch Test", ct);
        string ephemeralVhdxPath = Path.Combine(ConfigStore.EphemeralDirectory, "eph-watch-01.vhdx");
        VhdxManager.CreateDifferencingVhdx(ephemeralVhdxPath, baseImage.VhdxPath);
        Assert.True(File.Exists(ephemeralVhdxPath));

        int probeCount = 0;
        var hcsComputeManager = new HcsComputeManager();
        using var hcnNetworkManager = new HcnNetworkManager();
        await using var warmStandbyPool = new WarmStandbyPool(
            ConfigStore,
            hcsComputeManager,
            hcnNetworkManager,
            VhdxManager);
        var guestControlClient = new GuestControlClient();

        var coordinator = new SandboxRuntimeCoordinator(
            ConfigStore,
            hcsComputeManager,
            hcnNetworkManager,
            VhdxManager,
            warmStandbyPool,
            guestControlClient,
            NullLogger.Instance,
            processPollInterval: TimeSpan.FromMilliseconds(50),
            templateUnlockWaitTimeout: TimeSpan.FromMilliseconds(600),
            probeActiveProcessesAsync: (_, _) =>
            {
                int current = Interlocked.Increment(ref probeCount);
                GuestControlResponse response = current == 1
                    ? new GuestControlResponse("probe-1", Success: true, ActiveProcessCount: 1, ProcessTreeExited: false)
                    : new GuestControlResponse("probe-2", Success: true, ActiveProcessCount: 0, ProcessTreeExited: true);
                return Task.FromResult<GuestControlResponse?>(response);
            });

        ActiveSandboxSession ephemeralSession = CreateSyntheticRunningSession(
            sandboxId: "eph-watch-01",
            name: "Ephemeral Watcher Test",
            templateId: "tpl-watch-01",
            lifecycleMode: LifecycleMode.Ephemeral,
            vhdxPath: ephemeralVhdxPath,
            network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            borderAccentHex: "#0071E3",
            ownerSid: ProcessTokenHelper.GetCurrentUserSid(),
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false);

        coordinator.RegisterRunningSessionInternal(ephemeralSession);
        coordinator.StartSessionWatcherInternal(ephemeralSession);

        Assert.NotNull(ephemeralSession.WatcherTask);
        // Must complete promptly without deadlocking on awaiting itself inside StopWatcherAsync.
        await ephemeralSession.WatcherTask.WaitAsync(TimeSpan.FromSeconds(2), ct);

        Assert.False(coordinator.IsRunning(ephemeralSession.SandboxId));
        Assert.Equal(SandboxInstanceState.Stopped, ephemeralSession.State);
        Assert.True(ephemeralSession.HasLaunchedTargetProcess);
        Assert.False(File.Exists(ephemeralVhdxPath));
        Assert.True(Volatile.Read(ref probeCount) >= 2);

        // Verify WaitForExclusiveVhdxAccessAsync polls until an existing shared read lock releases.
        FileStream? sharedReader = new(baseImage.VhdxPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            Task releaseTask = Task.Run(
                async () =>
                {
                    await Task.Delay(TimeSpan.FromMilliseconds(220), ct).ConfigureAwait(false);
                    await sharedReader.DisposeAsync().ConfigureAwait(false);
                    sharedReader = null;
                },
                ct);

            await coordinator.WaitForExclusiveVhdxAccessAsync(baseImage.VhdxPath, "Clean System", ct);
            await releaseTask;
        }
        finally
        {
            if (sharedReader is not null)
            {
                await sharedReader.DisposeAsync();
            }
        }

        // Verify WaitForExclusiveVhdxAccessAsync throws an actionable IOException when still locked past timeout.
        await using (var persistentLock = new FileStream(baseImage.VhdxPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            using IDisposable enScope = SandvisorLocalizer.BeginScope(SandvisorLocalizer.EnglishLanguageCode);
            IOException lockException = await Assert.ThrowsAsync<IOException>(
                () => coordinator.WaitForExclusiveVhdxAccessAsync(baseImage.VhdxPath, "Clean System", ct));
            Assert.Contains("Clean System", lockException.Message, StringComparison.Ordinal);
            Assert.Contains("still in use", lockException.Message, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task IpcErrorsRespectClientLanguageAndActivityLogExposesStructuredKeys()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        // 1. Request-scoped localization respects ClientLanguage on each Named Pipe IPC call.
        IpcResponse enMissingSandbox = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteSandbox,
                SandboxId: "sbx-missing-01",
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(enMissingSandbox.Success);
        Assert.Equal("Sandbox 'sbx-missing-01' was not found.", enMissingSandbox.ErrorMessage);

        IpcResponse zhMissingSandbox = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteSandbox,
                SandboxId: "sbx-missing-01",
                ClientLanguage: SandvisorLocalizer.SimplifiedChineseLanguageCode),
            ct);
        Assert.False(zhMissingSandbox.Success);
        Assert.Equal("未找到沙盒“sbx-missing-01”。", zhMissingSandbox.ErrorMessage);

        IpcResponse enUnsupported = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                "NoSuchCommand",
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(enUnsupported.Success);
        Assert.Equal("Unsupported service command 'NoSuchCommand'.", enUnsupported.ErrorMessage);

        IpcResponse zhUnsupported = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                "NoSuchCommand",
                ClientLanguage: SandvisorLocalizer.SimplifiedChineseLanguageCode),
            ct);
        Assert.False(zhUnsupported.Success);
        Assert.Equal("不支持的服务指令“NoSuchCommand”。", zhUnsupported.ErrorMessage);

        // 2. GetActivityLog returns structured localization keys and supports incremental AfterActivityId + ClearActivityLog.
        IpcResponse initialLogResp = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetActivityLog),
            ct);
        Assert.True(initialLogResp.Success, initialLogResp.ErrorMessage);
        Assert.NotNull(initialLogResp.ActivityEntries);
        ActivityLogEntry readyEntry = Assert.Single(
            initialLogResp.ActivityEntries,
            e => string.Equals(e.TitleKey, "Activity.ServiceReady", StringComparison.Ordinal));
        Assert.Equal("Activity.ServiceReadyDetail", readyEntry.DetailKey);
        Assert.NotNull(readyEntry.DetailArgs);
        Assert.Equal(2, readyEntry.DetailArgs.Count);

        using (SandvisorLocalizer.BeginScope(SandvisorLocalizer.SimplifiedChineseLanguageCode))
        {
            Assert.Equal(
                "Sandvisor 后台服务已就绪",
                SandvisorLocalizer.FormatOrFallback(readyEntry.TitleKey, readyEntry.TitleArgs, readyEntry.Title));
        }

        long cursorId = initialLogResp.ActivityEntries.Max(static e => e.Id);
        BaseImageRecord baseImage = await SeedBaseImageAsync("base-act-01", "Win11 Activity Base", ct);
        SoftwareTemplateRecord template = await CreateTemplateViaPipeAsync("Activity Template", baseImage.Id, ct);

        IpcResponse incrementalLogResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.GetActivityLog,
                AfterActivityId: cursorId),
            ct);
        Assert.True(incrementalLogResp.Success, incrementalLogResp.ErrorMessage);
        Assert.NotNull(incrementalLogResp.ActivityEntries);
        ActivityLogEntry createdEntry = Assert.Single(
            incrementalLogResp.ActivityEntries,
            e => string.Equals(e.TitleKey, "Activity.TemplateBuildReady", StringComparison.Ordinal));
        Assert.Equal([template.Name], createdEntry.TitleArgs);
        Assert.Equal("TemplateStep.Ready", createdEntry.DetailKey);
        Assert.False(createdEntry.IsInProgress);
        Assert.Equal(ActivitySeverity.Success, createdEntry.Severity);

        IpcResponse clearResp = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.ClearActivityLog),
            ct);
        Assert.True(clearResp.Success, clearResp.ErrorMessage);
        Assert.NotNull(clearResp.ActivityEntries);
        Assert.Empty(clearResp.ActivityEntries);
    }

    [Fact]
    public async Task WatchSessionLifecycleStaysAliveForTemplateMaintenanceUntilVmExitsAndResealsTemplate()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);

        BaseImageRecord baseImage = await SeedBaseImageAsync("base-maint-watch", "Win11 Maint Base", ct);
        string templateVhdxPath = Path.Combine(ConfigStore.TemplatesDirectory, "tpl-maint-watch.vhdx");
        VhdxManager.CreateDifferencingVhdx(templateVhdxPath, baseImage.VhdxPath);
        VhdxManager.SetReadOnlyLock(templateVhdxPath, readOnly: false);

        DateTimeOffset now = DateTimeOffset.UtcNow;
        var template = new SoftwareTemplateRecord(
            Id: "tpl-maint-watch",
            Name: "Maint Watch Template",
            Description: "Maintenance watcher test template",
            BaseImageId: baseImage.Id,
            VhdxPath: templateVhdxPath,
            InstalledSoftware: [],
            IsSealedReadOnly: false,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);
        await ConfigStore.UpsertTemplateAsync(template, ct);

        var vmExitTcs = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var activityLog = new ActivityLogStore();
        var hcsComputeManager = new HcsComputeManager();
        using var hcnNetworkManager = new HcnNetworkManager();
        await using var warmStandbyPool = new WarmStandbyPool(
            ConfigStore,
            hcsComputeManager,
            hcnNetworkManager,
            VhdxManager);

        var coordinator = new SandboxRuntimeCoordinator(
            ConfigStore,
            hcsComputeManager,
            hcnNetworkManager,
            VhdxManager,
            warmStandbyPool,
            new GuestControlClient(),
            NullLogger.Instance,
            processPollInterval: TimeSpan.FromMilliseconds(40),
            activityLog: activityLog,
            waitForVmExitAsync: (_, token) => vmExitTcs.Task.WaitAsync(token),
            templateDiskScan: DiskScan);

        ActiveSandboxSession maintSession = CreateSyntheticRunningSession(
            sandboxId: SandboxRuntimeCoordinator.GetMaintenanceSandboxId(template.Id),
            name: $"{template.Name} (Maintenance)",
            templateId: template.Id,
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: template.VhdxPath,
            network: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            borderAccentHex: "#FF9F0A",
            ownerSid: ProcessTokenHelper.GetCurrentUserSid(),
            isTemplateMaintenance: true,
            maintenanceTemplateId: template.Id,
            hasPlan9Device: false);

        coordinator.RegisterRunningSessionInternal(maintSession);
        coordinator.StartSessionWatcherInternal(maintSession);

        Assert.NotNull(maintSession.WatcherTask);

        // Must NOT exit after the first process poll interval (40ms) — wait >5x poll interval.
        await Task.Delay(TimeSpan.FromMilliseconds(220), ct);
        Assert.False(maintSession.WatcherTask.IsCompleted);
        Assert.True(coordinator.IsRunning(maintSession.SandboxId));

        // Simulate shutting down Windows inside the maintenance desktop VM.
        vmExitTcs.TrySetResult(null);
        await maintSession.WatcherTask.WaitAsync(TimeSpan.FromSeconds(2), ct);

        Assert.False(coordinator.IsRunning(maintSession.SandboxId));
        Assert.Equal(SandboxInstanceState.Stopped, maintSession.State);
        Assert.True((File.GetAttributes(template.VhdxPath) & FileAttributes.ReadOnly) != 0);

        SoftwareTemplateRecord? resealed = await ConfigStore.GetTemplateAsync(template.Id, ct);
        Assert.NotNull(resealed);
        Assert.True(resealed.IsSealedReadOnly);

        IReadOnlyList<ActivityLogEntry> entries = activityLog.GetSnapshot();
        Assert.Contains(entries, e => string.Equals(e.TitleKey, "Activity.MaintenanceStopped", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ExportDiagnosticsCreatesRedactedZipBundleAndDebugLogLevelPopulatesDiagnosticTrace()
    {
        const string SeededSecretBlob = "AQAAANCMnd8BFdERjHoAwE/Cl+sBAAAA_TEST_DPAPI_SECRET_DO_NOT_LEAK==";

        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        Assert.False(Orchestrator.ActivityLog.IsDebugEnabled);

        // 1. Toggle LogLevel to "debug" over Named Pipe and verify IsDebugEnabled tracks settings.
        IpcResponse statusBefore = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
            ct);
        Assert.True(statusBefore.Success, statusBefore.ErrorMessage);
        Assert.NotNull(statusBefore.State);

        IpcResponse enableDebugResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: statusBefore.State.Settings with { LogLevel = "debug" }),
            ct);
        Assert.True(enableDebugResp.Success, enableDebugResp.ErrorMessage);
        Assert.True(Orchestrator.ActivityLog.IsDebugEnabled);

        // Verify toggling back to "standard" disables debug recording, then re-enable "debug".
        IpcResponse disableDebugResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: enableDebugResp.State!.Settings with { LogLevel = "standard" }),
            ct);
        Assert.True(disableDebugResp.Success, disableDebugResp.ErrorMessage);
        Assert.False(Orchestrator.ActivityLog.IsDebugEnabled);
        Assert.Equal(0, Orchestrator.ActivityLog.RecordDebug(ActivityCategory.System, "Suppressed standard entry"));

        IpcResponse reenableDebugResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: disableDebugResp.State!.Settings with { LogLevel = "debug" }),
            ct);
        Assert.True(reenableDebugResp.Success, reenableDebugResp.ErrorMessage);
        Assert.True(Orchestrator.ActivityLog.IsDebugEnabled);

        // 2. Seed a base image with a realistic DPAPI password blob and exercise key operations so DiagnosticTrace is populated.
        BaseImageRecord baseImage = await SeedBaseImageAsync(
            "base-diag-01",
            "Win11 Diagnostics Base",
            ct,
            protectedPasswordBase64: SeededSecretBlob);
        SoftwareTemplateRecord createdTemplate = await CreateTemplateViaPipeAsync("Diag Template", baseImage.Id, ct);
        SoftwareTemplateRecord sealedTemplate = await SealTemplateViaPipeAsync(createdTemplate.Id, ct);

        IpcResponse cloneResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.CloneTemplate,
                TemplateId: sealedTemplate.Id,
                Name: "Diag Template Clone"),
            ct);
        Assert.True(cloneResp.Success, cloneResp.ErrorMessage);

        SandboxProfile sandbox = await CreatePersistentSandboxViaPipeAsync(
            "sbx-diag-01",
            "Diag Workspace",
            sealedTemplate.Id,
            ct);

        IpcResponse networkResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateNetworkAcl,
                UpdateNetworkAcl: new UpdateNetworkAclRequest(
                    sandbox.Id,
                    new NetworkProfileConfig(NetworkIsolationMode.StandardNat))),
            ct);
        Assert.True(networkResp.Success, networkResp.ErrorMessage);

        // 3. Verify ActivityLog entries over Named Pipe carry structured DiagnosticTrace metadata.
        IpcResponse activityResp = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetActivityLog),
            ct);
        Assert.True(activityResp.Success, activityResp.ErrorMessage);
        Assert.NotNull(activityResp.ActivityEntries);

        ActivityLogEntry sealedEntry = Assert.Single(
            activityResp.ActivityEntries,
            e => string.Equals(e.TitleKey, "Activity.TemplateSealed", StringComparison.Ordinal));
        Assert.False(string.IsNullOrWhiteSpace(sealedEntry.DiagnosticTrace));
        Assert.Contains($"templateId={sealedTemplate.Id}", sealedEntry.DiagnosticTrace, StringComparison.Ordinal);
        Assert.Contains("diskSize=", sealedEntry.DiagnosticTrace, StringComparison.Ordinal);

        ActivityLogEntry clonedEntry = Assert.Single(
            activityResp.ActivityEntries,
            e => string.Equals(e.TitleKey, "Activity.TemplateCloned", StringComparison.Ordinal));
        Assert.False(string.IsNullOrWhiteSpace(clonedEntry.DiagnosticTrace));
        Assert.Contains($"sourceTemplateId={sealedTemplate.Id}", clonedEntry.DiagnosticTrace, StringComparison.Ordinal);

        ActivityLogEntry networkEntry = Assert.Single(
            activityResp.ActivityEntries,
            e => string.Equals(e.TitleKey, "Activity.NetworkUpdated", StringComparison.Ordinal));
        Assert.False(string.IsNullOrWhiteSpace(networkEntry.DiagnosticTrace));
        Assert.Contains($"sandboxId={sandbox.Id}", networkEntry.DiagnosticTrace, StringComparison.Ordinal);
        Assert.Contains("network=StandardNat", networkEntry.DiagnosticTrace, StringComparison.Ordinal);

        Assert.Contains(
            activityResp.ActivityEntries,
            e => string.Equals(e.Title, "Settings updated", StringComparison.Ordinal)
                && !string.IsNullOrWhiteSpace(e.DiagnosticTrace)
                && e.DiagnosticTrace.Contains("logLevel=debug", StringComparison.Ordinal));
        Assert.DoesNotContain(
            activityResp.ActivityEntries,
            e => string.Equals(e.Title, "Suppressed standard entry", StringComparison.Ordinal));

        // 4. Seed sample logs under <DataRoot>\logs (including a non-log file that must be excluded).
        string logsDirectory = Path.Combine(DataRoot, "logs");
        Directory.CreateDirectory(logsDirectory);
        await File.WriteAllTextAsync(
            Path.Combine(logsDirectory, "service.log"),
            "2026-12-07T00:00:00Z INFO Sandvisor service started cleanly.\n",
            ct);
        await File.WriteAllBytesAsync(Path.Combine(logsDirectory, "ignored.bin"), [0x01, 0x02, 0x03], ct);

        // 5. Export diagnostics with default path (Path: null) as an elevated admin caller (writes under DataRoot\diagnostics)
        //    and verify non-admin callers receive ElevationRequired.
        var nonAdminCaller = new CallerIdentityInfo(
            ProcessId: 0,
            Sid: ProcessTokenHelper.GetCurrentUserSid(),
            IsElevatedAdmin: false);
        IpcResponse deniedExportResp = await Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.ExportDiagnostics),
            nonAdminCaller,
            ct);
        Assert.False(deniedExportResp.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, deniedExportResp.ErrorCode);

        var elevatedAdminCaller = new CallerIdentityInfo(
            ProcessId: Environment.ProcessId,
            Sid: ProcessTokenHelper.GetCurrentUserSid(),
            IsElevatedAdmin: true);
        IpcResponse defaultExportResp = await Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.ExportDiagnostics),
            elevatedAdminCaller,
            ct);
        Assert.True(defaultExportResp.Success, defaultExportResp.ErrorMessage);
        Assert.False(string.IsNullOrWhiteSpace(defaultExportResp.DiagnosticBundlePath));
        Assert.True(File.Exists(defaultExportResp.DiagnosticBundlePath));
        Assert.StartsWith(
            Path.Combine(DataRoot, "diagnostics"),
            defaultExportResp.DiagnosticBundlePath,
            StringComparison.OrdinalIgnoreCase);
        Assert.EndsWith(".zip", defaultExportResp.DiagnosticBundlePath, StringComparison.OrdinalIgnoreCase);

        // Also verify exporting with a directory path lacking ".zip" appends Sandvisor-Diagnostics-*.zip inside it.
        string customExportDir = Path.Combine(TempRoot, "custom-diag-out");
        IpcResponse dirExportResp = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.ExportDiagnostics, Path: customExportDir),
            ct);
        Assert.True(dirExportResp.Success, dirExportResp.ErrorMessage);
        Assert.False(string.IsNullOrWhiteSpace(dirExportResp.DiagnosticBundlePath));
        Assert.True(File.Exists(dirExportResp.DiagnosticBundlePath));
        Assert.Equal(
            Path.GetFullPath(customExportDir),
            Path.GetDirectoryName(dirExportResp.DiagnosticBundlePath),
            StringComparer.OrdinalIgnoreCase);
        Assert.StartsWith(
            "Sandvisor-Diagnostics-",
            Path.GetFileName(dirExportResp.DiagnosticBundlePath),
            StringComparison.Ordinal);

        // 6. Inspect the generated zip archive contents thoroughly.
        using ZipArchive archive = ZipFile.OpenRead(defaultExportResp.DiagnosticBundlePath);

        string environmentText = await ReadZipEntryTextAsync(archive, "environment.txt", ct);
        Assert.Contains("SandvisorVersion:", environmentText, StringComparison.Ordinal);
        Assert.Contains("OSVersion:", environmentText, StringComparison.Ordinal);
        Assert.Contains("ProcessorCount:", environmentText, StringComparison.Ordinal);
        Assert.Contains("TotalAvailableMemoryBytes:", environmentText, StringComparison.Ordinal);
        Assert.Contains("LogLevel: debug", environmentText, StringComparison.Ordinal);
        Assert.Contains("BaseImageCount: 1", environmentText, StringComparison.Ordinal);
        Assert.Contains("TemplateCount: 2", environmentText, StringComparison.Ordinal);
        Assert.Contains("WarmStandby:", environmentText, StringComparison.Ordinal);
        Assert.Null(createdTemplate.ProtectedPasswordBase64);
        SoftwareTemplateRecord? persistedCreatedTemplate = await ConfigStore.GetTemplateAsync(createdTemplate.Id, ct);
        Assert.NotNull(persistedCreatedTemplate);
        Assert.False(string.IsNullOrWhiteSpace(persistedCreatedTemplate.ProtectedPasswordBase64));
        Assert.DoesNotContain(SeededSecretBlob, environmentText, StringComparison.Ordinal);
        Assert.DoesNotContain(persistedCreatedTemplate.ProtectedPasswordBase64, environmentText, StringComparison.Ordinal);

        string redactedStateJson = await ReadZipEntryTextAsync(archive, "state-redacted.json", ct);
        Assert.Contains("[REDACTED]", redactedStateJson, StringComparison.Ordinal);
        Assert.DoesNotContain(SeededSecretBlob, redactedStateJson, StringComparison.Ordinal);
        Assert.DoesNotContain(persistedCreatedTemplate.ProtectedPasswordBase64, redactedStateJson, StringComparison.Ordinal);

        SandvisorStateDocument? deserializedRedactedState = JsonSerializer.Deserialize(
            redactedStateJson,
            SandvisorStateJsonContext.Default.SandvisorStateDocument);
        Assert.NotNull(deserializedRedactedState);
        BaseImageRecord redactedBaseImage = Assert.Single(deserializedRedactedState.BaseImages);
        Assert.Equal("[REDACTED]", redactedBaseImage.ProtectedPasswordBase64);
        Assert.Equal(2, deserializedRedactedState.Templates.Count);
        Assert.All(
            deserializedRedactedState.Templates,
            t => Assert.Equal("[REDACTED]", t.ProtectedPasswordBase64));

        string timelineText = await ReadZipEntryTextAsync(archive, "activity-timeline.txt", ct);
        Assert.Contains("DiagnosticTrace:", timelineText, StringComparison.Ordinal);
        Assert.Contains($"templateId={sealedTemplate.Id}", timelineText, StringComparison.Ordinal);
        Assert.Contains("network=StandardNat", timelineText, StringComparison.Ordinal);

        string timelineJson = await ReadZipEntryTextAsync(archive, "activity-timeline.json", ct);
        IReadOnlyList<ActivityLogEntry>? deserializedTimeline = JsonSerializer.Deserialize(
            timelineJson,
            SandvisorStateJsonContext.Default.IReadOnlyListActivityLogEntry);
        Assert.NotNull(deserializedTimeline);
        Assert.Contains(deserializedTimeline, e => !string.IsNullOrWhiteSpace(e.DiagnosticTrace));

        string serviceLogText = await ReadZipEntryTextAsync(archive, "logs/service.log", ct);
        Assert.Contains("Sandvisor service started cleanly.", serviceLogText, StringComparison.Ordinal);
        Assert.Null(archive.GetEntry("logs/ignored.bin"));
    }

    [Fact]
    public async Task Round4TemporarySandboxLiveUpdatesScopedShellTrackingAndBaseImageTemplateFlagWorkEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. SandboxDeliveryPlanner.ShouldTrackInteractiveShellChildren enables Mode C for
        //    empty interactive desktop/restart Explorer launches, folders, multi-target batches,
        //    and non-direct-executable documents/packages (.msix, .pdf), while keeping direct executables scoped.
        Assert.True(SandboxDeliveryPlanner.ShouldTrackInteractiveShellChildren(
            targetPaths: [],
            new GuestLaunchDescriptor(ExecutablePath: @"C:\Windows\explorer.exe")));
        Assert.False(SandboxDeliveryPlanner.ShouldTrackInteractiveShellChildren(
            targetPaths: [@"C:\drop\sample.exe"],
            new GuestLaunchDescriptor(ExecutablePath: @"C:\Users\admin\Desktop\sample.exe")));
        Assert.False(SandboxDeliveryPlanner.ShouldTrackInteractiveShellChildren(
            targetPaths: [@"C:\drop\setup.msi"],
            new GuestLaunchDescriptor(FilePath: @"C:\Users\admin\Desktop\setup.msi")));
        Assert.False(SandboxDeliveryPlanner.ShouldTrackInteractiveShellChildren(
            targetPaths: [@"C:\drop\script.ps1"],
            new GuestLaunchDescriptor(FilePath: @"C:\Users\admin\Desktop\script.ps1")));

        Assert.True(SandboxDeliveryPlanner.ShouldTrackInteractiveShellChildren(
            targetPaths: [TempRoot],
            new GuestLaunchDescriptor(
                ExecutablePath: @"C:\Windows\explorer.exe",
                Arguments: "\"C:\\Users\\admin\\Desktop\\Incoming\"")));
        Assert.True(SandboxDeliveryPlanner.ShouldTrackInteractiveShellChildren(
            targetPaths: [@"C:\drop\installer.msix"],
            new GuestLaunchDescriptor(FilePath: @"C:\Users\admin\Desktop\installer.msix")));
        Assert.True(SandboxDeliveryPlanner.ShouldTrackInteractiveShellChildren(
            targetPaths: [@"C:\drop\report.pdf"],
            new GuestLaunchDescriptor(FilePath: @"C:\Users\admin\Desktop\report.pdf")));
        Assert.True(SandboxDeliveryPlanner.ShouldTrackInteractiveShellChildren(
            targetPaths: [@"C:\drop\a.exe", @"C:\drop\b.exe"],
            new GuestLaunchDescriptor(
                ExecutablePath: @"C:\Windows\explorer.exe",
                Arguments: "\"C:\\Users\\admin\\Downloads\"")));

        // 2. BuildBaseImageRequest serializes cleanly as a pure base image build request (no template coupling).
        var buildRequest = new BuildBaseImageRequest(
            IsoPath: @"C:\ISOs\Win11.iso",
            ImageIndex: 1,
            Name: "Windows 11 LTSC");
        string serializedBuildRequest = JsonSerializer.Serialize(
            buildRequest,
            SandvisorIpcJsonContext.Default.BuildBaseImageRequest);
        BuildBaseImageRequest? deserializedBuildRequest = JsonSerializer.Deserialize(
            serializedBuildRequest,
            SandvisorIpcJsonContext.Default.BuildBaseImageRequest);
        Assert.NotNull(deserializedBuildRequest);
        Assert.Equal(buildRequest, deserializedBuildRequest);

        // 3. ActiveSandboxSession.ToRunningInfo() exposes live runtime telemetry/network/Plan9 state,
        //    and UpsertSandbox on a running temporary (ephemeral) sandbox applies BorderAccent and
        //    BehaviorMonitoring live WITHOUT persisting the temporary sandbox into state.Sandboxes.
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        string currentUserSid = ProcessTokenHelper.GetCurrentUserSid();
        string sharedHostDir = Path.Combine(TempRoot, "ephemeral-share");
        Directory.CreateDirectory(sharedHostDir);

        var effectiveNetwork = new NetworkProfileConfig(
            NetworkIsolationMode.InternetOnly,
            WhitelistRules:
            [
                new NetworkWhitelistRule("wl-api", "Allow API", "93.184.216.34/32", "TCP", "443"),
            ]);
        var sharedFolderRule = new SharedFolderRule(
            Id: "sf-docs",
            HostPath: sharedHostDir,
            GuestMountPath: @"C:\Shared\Docs",
            ReadOnly: true,
            UseSingleCopy: false);
        HcsPlan9Share plan9Share = HcsComputeManager.CreatePlan9Share(sharedFolderRule, SandvisorConstants.Plan9Port);

        ActiveSandboxSession ephemeralSession = CreateSyntheticRunningSession(
            sandboxId: "eph-round4-live",
            name: "Temporary Analysis Run",
            templateId: "tpl-ephemeral-origin",
            lifecycleMode: LifecycleMode.Ephemeral,
            vhdxPath: Path.Combine(ConfigStore.EphemeralDirectory, "eph-round4-live.vhdx"),
            network: effectiveNetwork,
            borderAccentHex: "#2563EB",
            ownerSid: currentUserSid,
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: true,
            canSaveVmState: false);
        ephemeralSession.AddProfilePlan9Mount(new ActivePlan9Mount(
            RuleId: sharedFolderRule.Id,
            HostPath: sharedFolderRule.HostPath,
            GuestMountPoint: sharedFolderRule.GuestMountPath,
            ReadOnly: sharedFolderRule.ReadOnly,
            Share: plan9Share));
        Orchestrator.RegisterRunningSessionForTesting(ephemeralSession);

        try
        {
            RunningSandboxInfo directInfo = ephemeralSession.ToRunningInfo();
            Assert.True(directInfo.HasPlan9Device);
            Assert.True(directInfo.IsTelemetryEnabled);
            Assert.NotNull(directInfo.EffectiveNetwork);
            Assert.Equal(NetworkIsolationMode.InternetOnly, directInfo.EffectiveNetwork.Mode);
            Assert.Single(directInfo.EffectiveNetwork.WhitelistRules!);
            Assert.NotNull(directInfo.ActiveSharedFolders);
            SharedFolderRule directFolder = Assert.Single(directInfo.ActiveSharedFolders);
            Assert.Equal(sharedFolderRule.Id, directFolder.Id);
            Assert.Equal(sharedHostDir, directFolder.HostPath);
            Assert.Equal(@"C:\Shared\Docs", directFolder.GuestMountPath);
            Assert.True(directFolder.ReadOnly);

            // Verify the same fields travel cleanly over Named Pipe GetStatus.
            IpcResponse statusBefore = await Client.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
                ct);
            Assert.True(statusBefore.Success, statusBefore.ErrorMessage);
            Assert.DoesNotContain(
                statusBefore.State!.Sandboxes,
                s => string.Equals(s.Id, ephemeralSession.SandboxId, StringComparison.OrdinalIgnoreCase));
            RunningSandboxInfo pipeInfoBefore = Assert.Single(
                statusBefore.RunningSandboxes!,
                r => string.Equals(r.SandboxId, ephemeralSession.SandboxId, StringComparison.OrdinalIgnoreCase));
            Assert.True(pipeInfoBefore.HasPlan9Device);
            Assert.True(pipeInfoBefore.IsTelemetryEnabled);
            Assert.Equal(NetworkIsolationMode.InternetOnly, pipeInfoBefore.EffectiveNetwork?.Mode);
            Assert.Single(pipeInfoBefore.ActiveSharedFolders!);

            // Live-update BorderAccent + BehaviorMonitoring on the unpersisted ephemeral sandbox via UpsertSandbox.
            var transientUpdateProfile = new SandboxProfile(
                Id: ephemeralSession.SandboxId,
                Name: ephemeralSession.Name,
                TemplateId: ephemeralSession.TemplateId,
                LifecycleMode: LifecycleMode.Ephemeral,
                ActiveVhdxPath: string.Empty,
                SavedStateFilePath: null,
                Resources: new ResourceQuotaSettings(),
                Gpu: new GpuSettings(GpuMode.Disabled),
                Network: effectiveNetwork,
                Redirection: new DeviceRedirectionSettings(),
                SharedFolders: [sharedFolderRule],
                Snapshots: [],
                BorderAccentHex: "#F59E0B",
                PinnedOnHome: false,
                CreatedAtUtc: ephemeralSession.StartedAtUtc,
                LastUsedAtUtc: DateTimeOffset.UtcNow,
                EnableBehaviorMonitoring: false);

            IpcResponse liveUpdateResp = await Client.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommandNames.UpsertSandbox,
                    Profile: transientUpdateProfile),
                ct);

            Assert.True(liveUpdateResp.Success, liveUpdateResp.ErrorMessage);
            Assert.False(liveUpdateResp.RequiresRestart);
            Assert.NotNull(liveUpdateResp.LiveAppliedChanges);
            Assert.Contains("BorderAccent", liveUpdateResp.LiveAppliedChanges);
            Assert.Contains("BehaviorMonitoring", liveUpdateResp.LiveAppliedChanges);
            Assert.Equal("#F59E0B", ephemeralSession.BorderAccentHex);
            Assert.False(ephemeralSession.IsTelemetryEnabled);
            Assert.NotNull(liveUpdateResp.Sandbox);
            Assert.Equal("#F59E0B", liveUpdateResp.Sandbox.BorderAccentHex);
            Assert.False(liveUpdateResp.Sandbox.EnableBehaviorMonitoring);

            RunningSandboxInfo updatedInfo = ephemeralSession.ToRunningInfo();
            Assert.Equal("#F59E0B", updatedInfo.BorderAccentHex);
            Assert.False(updatedInfo.IsTelemetryEnabled);

            // Temporary ephemeral sandbox MUST NOT be persisted into state.Sandboxes (memory or disk).
            Assert.DoesNotContain(
                liveUpdateResp.State!.Sandboxes,
                s => string.Equals(s.Id, ephemeralSession.SandboxId, StringComparison.OrdinalIgnoreCase));
            SandvisorStateDocument reloadedState = await ConfigStore.ReloadAsync(ct);
            Assert.DoesNotContain(
                reloadedState.Sandboxes,
                s => string.Equals(s.Id, ephemeralSession.SandboxId, StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            IpcResponse stopResp = await Client.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.StopSandbox, SandboxId: ephemeralSession.SandboxId),
                ct);
            Assert.True(stopResp.Success, stopResp.ErrorMessage);
        }
    }

    [Fact]
    public async Task GuestAgentUnresponsiveTransitionsHealthGuardsLiveOpsFastStopsAndAutoResyncsOnRestart()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        BaseImageRecord baseImage = await SeedBaseImageAsync("base-agent-health", "Win11 Agent Health Base", ct);
        SoftwareTemplateRecord template = await CreateTemplateViaPipeAsync("Agent Health Template", baseImage.Id, ct);
        SandboxProfile sandboxA = await CreatePersistentSandboxViaPipeAsync("sbx-agent-health-a", "Health Crash Box", template.Id, ct);
        SandboxProfile sandboxB = await CreatePersistentSandboxViaPipeAsync("sbx-agent-health-b", "Health Recover Box", template.Id, ct);

        Guid vmIdA = Guid.NewGuid();
        Guid vmIdB = Guid.NewGuid();
        string ownerSid = ProcessTokenHelper.GetCurrentUserSid();
        var caller = new CallerIdentityInfo(Environment.ProcessId, ownerSid);

        var probeResponses = new ConcurrentDictionary<Guid, Func<GuestControlResponse?>>();
        var vmExitSources = new ConcurrentDictionary<Guid, TaskCompletionSource<string?>>();
        var activityLog = new ActivityLogStore();
        var hcsComputeManager = new HcsComputeManager();
        using var hcnNetworkManager = new HcnNetworkManager();
        await using var warmStandbyPool = new WarmStandbyPool(
            ConfigStore,
            hcsComputeManager,
            hcnNetworkManager,
            VhdxManager);
        var guestControlClient = new GuestControlClient();

        var runtimeCoordinator = new SandboxRuntimeCoordinator(
            ConfigStore,
            hcsComputeManager,
            hcnNetworkManager,
            VhdxManager,
            warmStandbyPool,
            guestControlClient,
            NullLogger.Instance,
            processPollInterval: TimeSpan.FromMilliseconds(25),
            probeActiveProcessesAsync: (vmId, _) =>
            {
                GuestControlResponse? response = probeResponses.TryGetValue(vmId, out Func<GuestControlResponse?>? provider)
                    ? provider()
                    : null;
                return Task.FromResult(response);
            },
            activityLog: activityLog,
            waitForVmExitAsync: (session, token) =>
            {
                TaskCompletionSource<string?> exitSource = vmExitSources.GetOrAdd(
                    session.RuntimeVmId,
                    static _ => new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously));
                return exitSource.Task.WaitAsync(token);
            },
            agentUnresponsiveFailureThreshold: 3);

        using var telemetryCoordinator = new SandboxTelemetryCoordinator(
            ConfigStore,
            guestControlClient,
            runtimeCoordinator,
            activityLog: activityLog);

        string dbPathB = SandboxTelemetryDatabase.GetDatabasePath(ConfigStore.DataRootPath, sandboxB.Id);
        int stoppedHookInvocations = 0;
        long? cursorRightAfterReset = null;
        string? agentIdRightAfterReset = null;
        var agentRestartedTcs = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        int postRestartBatchIngested = 0;
        DateTimeOffset t0 = new(2026, 12, 10, 10, 0, 0, TimeSpan.Zero);

        runtimeCoordinator.AttachTelemetrySessionLifecycleHooks(
            sandboxId =>
            {
                Interlocked.Increment(ref stoppedHookInvocations);
                telemetryCoordinator.MarkSandboxStopped(sandboxId);
            },
            (sandboxId, newAgentInstanceId) =>
            {
                telemetryCoordinator.NotifyAgentRestarted(sandboxId, newAgentInstanceId);
                if (string.Equals(sandboxId, sandboxB.Id, StringComparison.OrdinalIgnoreCase))
                {
                    (long? guestSeq, string? storedAgentId) = ReadTelemetryMetaCursor(dbPathB);
                    cursorRightAfterReset = guestSeq;
                    agentIdRightAfterReset = storedAgentId;
                    agentRestartedTcs.TrySetResult(newAgentInstanceId);
                }
            });

        runtimeCoordinator.AttachTelemetryPoller((activeSession, _) =>
        {
            if (activeSession.AgentHealth == GuestAgentHealth.Unresponsive)
            {
                return Task.CompletedTask;
            }

            if (string.Equals(activeSession.SandboxId, sandboxB.Id, StringComparison.OrdinalIgnoreCase)
                && string.Equals(activeSession.LastKnownAgentInstanceId, "inst-2", StringComparison.Ordinal)
                && Interlocked.CompareExchange(ref postRestartBatchIngested, 1, 0) == 0)
            {
                var recoveredBatch = new GuestTelemetryBatch(
                    LastSequence: 1,
                    Processes:
                    [
                        new TelemetryProcessRecord(
                            ProcessId: 5002,
                            ParentProcessId: 400,
                            ImageName: "recovered-app.exe",
                            ImagePath: @"C:\Apps\recovered-app.exe",
                            CommandLine: "recovered-app.exe",
                            StartedAtUtc: t0.AddMinutes(2),
                            ExitedAtUtc: null,
                            ExitCode: null,
                            IsAlive: true,
                            IsTrackedRoot: true,
                            Source: TelemetrySource.LiveKernel,
                            ProcessStartKey: 50020UL),
                    ],
                    Files:
                    [
                        new TelemetryFileEvent(
                            Sequence: 1,
                            TimestampUtc: t0.AddMinutes(2).AddSeconds(1),
                            Action: "Created",
                            Path: @"C:\Users\admin\Desktop\after-restart.txt",
                            ProcessName: "recovered-app.exe",
                            ProcessId: 5002,
                            SizeBytes: 42,
                            Sha256: null,
                            CanExtract: true),
                    ],
                    Registry: [],
                    Network: [],
                    AgentInstanceId: "inst-2");

                telemetryCoordinator.MergeGuestBatch(
                    activeSession.SandboxId,
                    activeSession.Name,
                    recoveredBatch,
                    activeSession.RuntimeVmId);
            }

            return Task.CompletedTask;
        });

        // === Scenario A: Crash/Kill -> Unresponsive -> Guarded Live Ops -> Fast Force Stop ===
        ActiveSandboxSession sessionA = CreateSyntheticRunningSession(
            sandboxId: sandboxA.Id,
            name: sandboxA.Name,
            templateId: template.Id,
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: sandboxA.ActiveVhdxPath,
            network: sandboxA.Network,
            borderAccentHex: sandboxA.BorderAccentHex,
            ownerSid: ownerSid,
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false,
            canSaveVmState: true,
            runtimeVmId: vmIdA);

        try
        {
            telemetryCoordinator.MergeGuestBatch(
                sandboxA.Id,
                sandboxA.Name,
                new GuestTelemetryBatch(
                    LastSequence: 2,
                    Processes:
                    [
                        new TelemetryProcessRecord(
                            ProcessId: 4001,
                            ParentProcessId: 400,
                            ImageName: "crash-target.exe",
                            ImagePath: @"C:\Apps\crash-target.exe",
                            CommandLine: "crash-target.exe",
                            StartedAtUtc: t0,
                            ExitedAtUtc: null,
                            ExitCode: null,
                            IsAlive: true,
                            IsTrackedRoot: true,
                            Source: TelemetrySource.LiveKernel,
                            ProcessStartKey: 40010UL),
                    ],
                    Files: [],
                    Registry: [],
                    Network: [],
                    AgentInstanceId: "inst-1"),
                vmIdA);

            probeResponses[vmIdA] = static () => new GuestControlResponse(
                RequestId: "probe-a-ok",
                Success: true,
                ActiveProcessCount: 1,
                ProcessTreeExited: false,
                AgentInstanceId: "inst-1");

            runtimeCoordinator.RegisterRunningSessionInternal(sessionA);
            runtimeCoordinator.StartSessionWatcherInternal(sessionA);

            await WaitForConditionAsync(
                () => string.Equals(sessionA.LastKnownAgentInstanceId, "inst-1", StringComparison.Ordinal),
                TimeSpan.FromSeconds(5),
                ct);
            Assert.Equal(GuestAgentHealth.Healthy, sessionA.AgentHealth);

            // Switch probe delegate to fail -> 3 consecutive failures transition health to Unresponsive.
            probeResponses[vmIdA] = static () => null;

            await WaitForConditionAsync(
                () => sessionA.AgentHealth == GuestAgentHealth.Unresponsive,
                TimeSpan.FromSeconds(5),
                ct);
            Assert.True(sessionA.ConsecutiveProbeFailures >= 3);

            RunningSandboxInfo unresponsiveRunningInfo = Assert.Single(
                runtimeCoordinator.GetRunningSandboxesSnapshot(),
                info => string.Equals(info.SandboxId, sandboxA.Id, StringComparison.OrdinalIgnoreCase));
            Assert.Equal(GuestAgentHealth.Unresponsive, unresponsiveRunningInfo.AgentHealth);

            IpcResponse unresponsiveSummaryResp = await telemetryCoordinator.HandleGetSandboxTelemetrySummaryAsync(
                Guid.NewGuid().ToString("N"),
                sandboxA.Id,
                caller,
                ct);
            Assert.True(unresponsiveSummaryResp.Success, unresponsiveSummaryResp.ErrorMessage);
            Assert.Equal(GuestAgentHealth.Unresponsive, unresponsiveSummaryResp.TelemetrySummary?.AgentHealth);

            ActivityLogEntry unresponsiveEntry = Assert.Single(
                activityLog.GetSnapshot(),
                e => string.Equals(e.TitleKey, "Activity.GuestAgentUnresponsive", StringComparison.Ordinal)
                    && string.Equals(e.TargetId, sandboxA.Id, StringComparison.OrdinalIgnoreCase));
            Assert.Equal(ActivitySeverity.Warning, unresponsiveEntry.Severity);

            // Guarded live operations must fail cleanly and promptly with ServiceErr.GuestAgentUnresponsive.
            string expectedUnresponsiveError = SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", sandboxA.Name);

            IpcResponse saveStateResp = await runtimeCoordinator
                .HandleSaveSandboxStateAsync(Guid.NewGuid().ToString("N"), sandboxA.Id, caller, ct)
                .WaitAsync(TimeSpan.FromSeconds(2), ct);
            Assert.False(saveStateResp.Success);
            Assert.Equal(expectedUnresponsiveError, saveStateResp.ErrorMessage);

            InvalidOperationException launchInsideEx = await Assert.ThrowsAsync<InvalidOperationException>(
                () => runtimeCoordinator
                    .HandleLaunchSandboxAsync(
                        Guid.NewGuid().ToString("N"),
                        new LaunchSandboxRequest(
                            TargetPath: null,
                            Arguments: null,
                            LifecycleMode: LifecycleMode.Persistent,
                            SandboxId: sandboxA.Id),
                        caller,
                        ct)
                    .WaitAsync(TimeSpan.FromSeconds(2), ct));
            Assert.Equal(expectedUnresponsiveError, launchInsideEx.Message);

            InvalidOperationException toggleTelemetryEx = await Assert.ThrowsAsync<InvalidOperationException>(
                () => runtimeCoordinator
                    .SetRunningSessionTelemetryEnabledAsync(sessionA, enabled: false, ct)
                    .WaitAsync(TimeSpan.FromSeconds(2), ct));
            Assert.Equal(expectedUnresponsiveError, toggleTelemetryEx.Message);

            // Force stop must skip graceful guest shutdown & diagnostics when unresponsive, complete promptly,
            // and invoke MarkSandboxStopped to mark alive SQLite processes exited.
            IpcResponse stopAResp = await runtimeCoordinator
                .HandleStopSandboxAsync(Guid.NewGuid().ToString("N"), sandboxA.Id, caller, ct)
                .WaitAsync(TimeSpan.FromSeconds(3), ct);
            Assert.True(stopAResp.Success, stopAResp.ErrorMessage);
            Assert.False(runtimeCoordinator.IsRunning(sandboxA.Id));
            Assert.Equal(SandboxInstanceState.Stopped, sessionA.State);
            Assert.True(Volatile.Read(ref stoppedHookInvocations) >= 1);

            IpcResponse postStopProcPage = await telemetryCoordinator.HandleQuerySandboxTelemetryPageAsync(
                Guid.NewGuid().ToString("N"),
                new TelemetryPageQueryRequest(sandboxA.Id, TelemetryPageTab.ProcessTree, Page: 1, PageSize: 20),
                caller,
                ct);
            Assert.True(postStopProcPage.Success, postStopProcPage.ErrorMessage);
            TelemetryProcessRecord stoppedProcess = Assert.Single(postStopProcPage.TelemetryPage!.Processes!);
            Assert.Equal(4001, stoppedProcess.ProcessId);
            Assert.False(stoppedProcess.IsAlive);
        }
        finally
        {
            if (runtimeCoordinator.IsRunning(sandboxA.Id))
            {
                _ = await runtimeCoordinator.HandleStopSandboxAsync(
                    Guid.NewGuid().ToString("N"),
                    sandboxA.Id,
                    caller,
                    CancellationToken.None);
            }
        }

        // === Scenario B: Transient Crash + Windows SCM Auto-Restart Recovery ===
        ActiveSandboxSession sessionB = CreateSyntheticRunningSession(
            sandboxId: sandboxB.Id,
            name: sandboxB.Name,
            templateId: template.Id,
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: sandboxB.ActiveVhdxPath,
            network: sandboxB.Network,
            borderAccentHex: sandboxB.BorderAccentHex,
            ownerSid: ownerSid,
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false,
            canSaveVmState: true,
            runtimeVmId: vmIdB);

        try
        {
            telemetryCoordinator.MergeGuestBatch(
                sandboxB.Id,
                sandboxB.Name,
                new GuestTelemetryBatch(
                    LastSequence: 5,
                    Processes:
                    [
                        new TelemetryProcessRecord(
                            ProcessId: 5001,
                            ParentProcessId: 400,
                            ImageName: "pre-crash-app.exe",
                            ImagePath: @"C:\Apps\pre-crash-app.exe",
                            CommandLine: "pre-crash-app.exe",
                            StartedAtUtc: t0,
                            ExitedAtUtc: null,
                            ExitCode: null,
                            IsAlive: true,
                            IsTrackedRoot: true,
                            Source: TelemetrySource.LiveKernel,
                            ProcessStartKey: 50010UL),
                    ],
                    Files:
                    [
                        new TelemetryFileEvent(
                            Sequence: 5,
                            TimestampUtc: t0.AddSeconds(5),
                            Action: "Created",
                            Path: @"C:\Users\admin\Desktop\before-crash.txt",
                            ProcessName: "pre-crash-app.exe",
                            ProcessId: 5001,
                            SizeBytes: 24,
                            Sha256: null,
                            CanExtract: true),
                    ],
                    Registry: [],
                    Network: [],
                    AgentInstanceId: "inst-1"),
                vmIdB);

            (long? initialGuestSeq, string? initialStoredAgentId) = ReadTelemetryMetaCursor(dbPathB);
            Assert.Equal(5L, initialGuestSeq);
            Assert.Equal("inst-1", initialStoredAgentId);

            probeResponses[vmIdB] = static () => new GuestControlResponse(
                RequestId: "probe-b-ok-1",
                Success: true,
                ActiveProcessCount: 1,
                ProcessTreeExited: false,
                AgentInstanceId: "inst-1");

            runtimeCoordinator.RegisterRunningSessionInternal(sessionB);
            runtimeCoordinator.StartSessionWatcherInternal(sessionB);

            await WaitForConditionAsync(
                () => string.Equals(sessionB.LastKnownAgentInstanceId, "inst-1", StringComparison.Ordinal),
                TimeSpan.FromSeconds(5),
                ct);
            Assert.Equal(GuestAgentHealth.Healthy, sessionB.AgentHealth);

            // Fail 3 ticks to enter Unresponsive, then recover with a new AgentInstanceId ("inst-2").
            probeResponses[vmIdB] = static () => null;
            await WaitForConditionAsync(
                () => sessionB.AgentHealth == GuestAgentHealth.Unresponsive,
                TimeSpan.FromSeconds(5),
                ct);

            probeResponses[vmIdB] = static () => new GuestControlResponse(
                RequestId: "probe-b-ok-2",
                Success: true,
                ActiveProcessCount: 1,
                ProcessTreeExited: false,
                AgentInstanceId: "inst-2");

            string? restartedAgentId = await agentRestartedTcs.Task.WaitAsync(TimeSpan.FromSeconds(15), ct);
            Assert.Equal("inst-2", restartedAgentId);
            Assert.Equal(0L, cursorRightAfterReset);
            Assert.Equal("inst-2", agentIdRightAfterReset);

            await WaitForConditionAsync(
                () => sessionB.AgentHealth == GuestAgentHealth.Healthy
                    && Volatile.Read(ref postRestartBatchIngested) == 1
                    && activityLog.GetSnapshot().Any(e =>
                        string.Equals(e.TitleKey, "Activity.GuestAgentRecovered", StringComparison.Ordinal)
                        && string.Equals(e.TargetId, sandboxB.Id, StringComparison.OrdinalIgnoreCase)),
                TimeSpan.FromSeconds(15),
                ct);

            Assert.Equal(GuestAgentHealth.Healthy, sessionB.AgentHealth);
            Assert.Equal("inst-2", sessionB.LastKnownAgentInstanceId);

            ActivityLogEntry recoveredEntry = Assert.Single(
                activityLog.GetSnapshot(),
                e => string.Equals(e.TitleKey, "Activity.GuestAgentRecovered", StringComparison.Ordinal)
                    && string.Equals(e.TargetId, sandboxB.Id, StringComparison.OrdinalIgnoreCase));
            Assert.Equal(ActivitySeverity.Info, recoveredEntry.Severity);
            Assert.Contains("restarted=True", recoveredEntry.DiagnosticTrace ?? string.Empty, StringComparison.Ordinal);
            Assert.Contains("agentInstanceId=inst-2", recoveredEntry.DiagnosticTrace ?? string.Empty, StringComparison.Ordinal);

            // Telemetry polling continued after recovery and accepted Sequence = 1 (< prior 5) from inst-2.
            IpcResponse recoveredSummaryResp = await telemetryCoordinator.HandleGetSandboxTelemetrySummaryAsync(
                Guid.NewGuid().ToString("N"),
                sandboxB.Id,
                caller,
                ct);
            Assert.True(recoveredSummaryResp.Success, recoveredSummaryResp.ErrorMessage);
            Assert.NotNull(recoveredSummaryResp.TelemetrySummary);
            Assert.Equal(GuestAgentHealth.Healthy, recoveredSummaryResp.TelemetrySummary.AgentHealth);
            Assert.Equal(2, recoveredSummaryResp.TelemetrySummary.ProcessCount);
            Assert.Equal(2, recoveredSummaryResp.TelemetrySummary.FileCount);

            IpcResponse recoveredProcPage = await telemetryCoordinator.HandleQuerySandboxTelemetryPageAsync(
                Guid.NewGuid().ToString("N"),
                new TelemetryPageQueryRequest(sandboxB.Id, TelemetryPageTab.ProcessTree, Page: 1, PageSize: 20),
                caller,
                ct);
            Assert.True(recoveredProcPage.Success, recoveredProcPage.ErrorMessage);
            TelemetryProcessRecord preCrashProc = Assert.Single(recoveredProcPage.TelemetryPage!.Processes!, p => p.ProcessId == 5001);
            TelemetryProcessRecord postRestartProc = Assert.Single(recoveredProcPage.TelemetryPage!.Processes!, p => p.ProcessId == 5002);
            Assert.False(preCrashProc.IsAlive);
            Assert.True(postRestartProc.IsAlive);

            IpcResponse recoveredFilesPage = await telemetryCoordinator.HandleQuerySandboxTelemetryPageAsync(
                Guid.NewGuid().ToString("N"),
                new TelemetryPageQueryRequest(sandboxB.Id, TelemetryPageTab.Files, Page: 1, PageSize: 20),
                caller,
                ct);
            Assert.True(recoveredFilesPage.Success, recoveredFilesPage.ErrorMessage);
            Assert.Contains(
                recoveredFilesPage.TelemetryPage!.Files!,
                f => string.Equals(f.Path, @"C:\Users\admin\Desktop\before-crash.txt", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(
                recoveredFilesPage.TelemetryPage!.Files!,
                f => string.Equals(f.Path, @"C:\Users\admin\Desktop\after-restart.txt", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            if (runtimeCoordinator.IsRunning(sandboxB.Id))
            {
                sessionB.AgentHealth = GuestAgentHealth.Unresponsive;
                _ = await runtimeCoordinator.HandleStopSandboxAsync(
                    Guid.NewGuid().ToString("N"),
                    sandboxB.Id,
                    caller,
                    CancellationToken.None);
            }
        }
    }

    [Fact]
    public async Task RenameSandboxTemplateAndBaseImagePropagatesLiveMetadataEnforcesAuthAndPreservesDisks()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        string ownerSid = ProcessTokenHelper.GetCurrentUserSid();
        const string otherUserSid = "S-1-5-21-3623811015-3361044348-30300820-1099";
        var standardOwnerCaller = new CallerIdentityInfo(Environment.ProcessId, ownerSid, IsElevatedAdmin: false);
        var otherStandardCaller = new CallerIdentityInfo(Environment.ProcessId, otherUserSid, IsElevatedAdmin: false);
        var adminCaller = new CallerIdentityInfo(Environment.ProcessId, ownerSid, IsElevatedAdmin: true);

        BaseImageRecord baseImage = await SeedBaseImageAsync("base-rename-01", "Win11 Original Base", ct);
        SoftwareTemplateRecord template = await CreateTemplateViaPipeAsync("Original Template", baseImage.Id, ct);
        SandboxProfile sandbox = await CreatePersistentSandboxViaPipeAsync("sbx-rename-01", "Original Sandbox", template.Id, ct);

        // Seed a hibernated .vmrs file and a SQLite telemetry DB so we verify both survive & sync on rename.
        string savedStateDir = Path.Combine(ConfigStore.SandboxesDirectory, sandbox.Id);
        Directory.CreateDirectory(savedStateDir);
        string savedStatePath = Path.Combine(savedStateDir, "state.vmrs");
        await File.WriteAllTextAsync(savedStatePath, "mock-hibernated-vmrs", ct);
        await ConfigStore.UpsertSandboxAsync(sandbox with { SavedStateFilePath = savedStatePath, OwnerSid = ownerSid }, ct);

        Orchestrator!.TelemetryCoordinator.MergeGuestBatch(
            sandbox.Id,
            sandbox.Name,
            new GuestTelemetryBatch(
                LastSequence: 1,
                Processes: [new TelemetryProcessRecord(4001, 4, "notepad.exe", @"C:\Windows\notepad.exe", "notepad.exe", DateTimeOffset.UtcNow, IsAlive: true)],
                Files: [],
                Registry: [],
                Network: []),
            ownerSid: ownerSid);

        // Seed outdated base image, template, and sandbox to verify outdated rename lockout.
        BaseImageRecord outdatedBase = new(
            Id: "base-rename-outdated",
            Name: "Legacy Base",
            EditionName: "Windows 11 Pro",
            VhdxPath: Path.Combine(ConfigStore.BaseImagesDirectory, "legacy.vhdx"),
            VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
            FileSizeBytes: 1024,
            GuestUsername: "admin",
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: DateTimeOffset.UtcNow,
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.LegacyBaseImageFormatVersion);
        await ConfigStore.UpsertBaseImageAsync(outdatedBase, ct);

        SoftwareTemplateRecord outdatedTpl = new(
            Id: "tpl-rename-outdated",
            Name: "Legacy Template",
            Description: string.Empty,
            BaseImageId: outdatedBase.Id,
            VhdxPath: Path.Combine(ConfigStore.TemplatesDirectory, "legacy.vhdx"),
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: DateTimeOffset.UtcNow,
            UpdatedAtUtc: DateTimeOffset.UtcNow,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion);
        await ConfigStore.UpsertTemplateAsync(outdatedTpl, ct);

        SandboxProfile outdatedSandbox = sandbox with
        {
            Id = "sbx-rename-outdated",
            Name = "Legacy Sandbox",
            TemplateId = outdatedTpl.Id,
            SavedStateFilePath = null,
            OwnerSid = ownerSid,
        };
        await ConfigStore.UpsertSandboxAsync(outdatedSandbox, ct);

        // 1. Base image rename: non-admin rejected; outdated rejected; invalid name rejected; admin succeeds even with dependent template.
        IpcResponse nonAdminImgResp = await Orchestrator.HandleRequestAsync(
            new IpcRequest("r-img-nonadmin", IpcCommandNames.RenameBaseImage, BaseImageId: baseImage.Id, Name: "Unauthorized Base"),
            standardOwnerCaller,
            ct);
        Assert.False(nonAdminImgResp.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, nonAdminImgResp.ErrorCode);

        IpcResponse outdatedImgResp = await Orchestrator.HandleRequestAsync(
            new IpcRequest("r-img-outdated", IpcCommandNames.RenameBaseImage, BaseImageId: outdatedBase.Id, Name: "New Legacy Base"),
            adminCaller,
            ct);
        Assert.False(outdatedImgResp.Success);
        Assert.Equal(IpcErrorCodes.PreconditionFailed, outdatedImgResp.ErrorCode);

        IpcResponse invalidImgResp = await Orchestrator.HandleRequestAsync(
            new IpcRequest("r-img-invalid", IpcCommandNames.RenameBaseImage, BaseImageId: baseImage.Id, Name: "Bad\nName"),
            adminCaller,
            ct);
        Assert.False(invalidImgResp.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, invalidImgResp.ErrorCode);

        IpcResponse renameImgResp = await Orchestrator.HandleRequestAsync(
            new IpcRequest("r-img-ok", IpcCommandNames.RenameBaseImage, BaseImageId: baseImage.Id, Name: "  Win11 24H2 Gold  "),
            adminCaller,
            ct);
        Assert.True(renameImgResp.Success, renameImgResp.ErrorMessage);
        Assert.NotNull(renameImgResp.BaseImage);
        Assert.Equal("Win11 24H2 Gold", renameImgResp.BaseImage.Name);
        Assert.Equal(baseImage.VhdxPath, renameImgResp.BaseImage.VhdxPath);

        // 2. Template rename: non-admin rejected; outdated rejected; admin succeeds even when sealed & depended on by sandbox.
        IpcResponse nonAdminTplResp = await Orchestrator.HandleRequestAsync(
            new IpcRequest("r-tpl-nonadmin", IpcCommandNames.RenameTemplate, TemplateId: template.Id, Name: "Unauthorized Tpl"),
            standardOwnerCaller,
            ct);
        Assert.False(nonAdminTplResp.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, nonAdminTplResp.ErrorCode);

        IpcResponse outdatedTplResp = await Orchestrator.HandleRequestAsync(
            new IpcRequest("r-tpl-outdated", IpcCommandNames.RenameTemplate, TemplateId: outdatedTpl.Id, Name: "New Legacy Tpl"),
            adminCaller,
            ct);
        Assert.False(outdatedTplResp.Success);
        Assert.Equal(IpcErrorCodes.PreconditionFailed, outdatedTplResp.ErrorCode);

        IpcResponse renameTplResp = await Orchestrator.HandleRequestAsync(
            new IpcRequest("r-tpl-ok", IpcCommandNames.RenameTemplate, TemplateId: template.Id, Name: "Office & Dev Suite"),
            adminCaller,
            ct);
        Assert.True(renameTplResp.Success, renameTplResp.ErrorMessage);
        Assert.NotNull(renameTplResp.Template);
        Assert.Equal("Office & Dev Suite", renameTplResp.Template.Name);
        Assert.Equal(template.VhdxPath, renameTplResp.Template.VhdxPath);
        Assert.True(renameTplResp.Template.IsSealedReadOnly);

        // 3. Sandbox rename: other non-admin rejected; outdated rejected; owner succeeds WITHOUT clearing .vmrs, AND updates telemetry DB!
        IpcResponse otherUserSbResp = await Orchestrator.HandleRequestAsync(
            new IpcRequest("r-sb-other", IpcCommandNames.RenameSandbox, SandboxId: sandbox.Id, Name: "Hijacked Box"),
            otherStandardCaller,
            ct);
        Assert.False(otherUserSbResp.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, otherUserSbResp.ErrorCode);

        IpcResponse outdatedSbResp = await Orchestrator.HandleRequestAsync(
            new IpcRequest("r-sb-outdated", IpcCommandNames.RenameSandbox, SandboxId: outdatedSandbox.Id, Name: "Blocked Box"),
            standardOwnerCaller,
            ct);
        Assert.False(outdatedSbResp.Success);
        Assert.Equal(IpcErrorCodes.PreconditionFailed, outdatedSbResp.ErrorCode);

        IpcResponse renameSbResp = await Orchestrator.HandleRequestAsync(
            new IpcRequest("r-sb-ok", IpcCommandNames.RenameSandbox, SandboxId: sandbox.Id, Name: "Finance Review Box"),
            standardOwnerCaller,
            ct);
        Assert.True(renameSbResp.Success, renameSbResp.ErrorMessage);
        Assert.NotNull(renameSbResp.Sandbox);
        Assert.Equal("Finance Review Box", renameSbResp.Sandbox.Name);
        Assert.Equal(savedStatePath, renameSbResp.Sandbox.SavedStateFilePath);
        Assert.True(File.Exists(savedStatePath));

        // Verify persisted state.json and SQLite telemetry DB metadata both hold the new name.
        SandvisorStateDocument reloaded = await ConfigStore.ReloadAsync(ct);
        Assert.Equal("Win11 24H2 Gold", Assert.Single(reloaded.BaseImages, b => b.Id == baseImage.Id).Name);
        Assert.Equal("Office & Dev Suite", Assert.Single(reloaded.Templates, t => t.Id == template.Id).Name);
        SandboxProfile reloadedSandbox = Assert.Single(reloaded.Sandboxes, s => s.Id == sandbox.Id);
        Assert.Equal("Finance Review Box", reloadedSandbox.Name);
        Assert.Equal(savedStatePath, reloadedSandbox.SavedStateFilePath);

        string telemetryDbPath = SandboxTelemetryDatabase.GetDatabasePath(ConfigStore.DataRootPath, sandbox.Id);
        using (var reopenedDb = new SandboxTelemetryDatabase(sandbox.Id, "fallback", telemetryDbPath))
        {
            Assert.Equal("Finance Review Box", reopenedDb.SandboxName);
        }

        // Verify ActivityLog recorded all three rename events cleanly.
        IReadOnlyList<ActivityLogEntry> entries = Orchestrator.ActivityLog.GetSnapshot();
        Assert.Contains(entries, e => e.TitleKey == "Activity.BaseImageRenamed");
        Assert.Contains(entries, e => e.TitleKey == "Activity.TemplateRenamed");
        Assert.Contains(entries, e => e.TitleKey == "Activity.SandboxRenamed");

        // 4. Atomic base-image update must NOT resurrect a deleted record, and reserved maint-* sandbox rename is rejected.
        BaseImageRecord? missingUpdate = await ConfigStore.TryUpdateBaseImageAsync(
            "base-deleted-ghost",
            static current => current with { Name = "Ghost" },
            ct);
        Assert.Null(missingUpdate);
        Assert.DoesNotContain((await ConfigStore.GetStateAsync(ct)).BaseImages, b => b.Id == "base-deleted-ghost");

        IpcResponse reservedMaintResp = await Orchestrator.HandleRequestAsync(
            new IpcRequest("r-sb-maint", IpcCommandNames.RenameSandbox, SandboxId: "maint-tpl-01", Name: "Sneaky"),
            adminCaller,
            ct);
        Assert.False(reservedMaintResp.Success);
        Assert.Equal(IpcErrorCodes.AccessDenied, reservedMaintResp.ErrorCode);
    }

    [Fact]
    public async Task Round3And4OrchestratorLocksQuotasAdmissionDynamicSharesTokenAndTeardownWorkEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        string currentSid = ProcessTokenHelper.GetCurrentUserSid();
        var standardCaller = new CallerIdentityInfo(Environment.ProcessId, currentSid, IsElevatedAdmin: false);
        var adminCaller = new CallerIdentityInfo(Environment.ProcessId, currentSid, IsElevatedAdmin: true);

        // 1. R3-11: Ref-counted KeyedAsyncLock leaves 0 retained entries after 1,000 random unknown sandbox/template IDs
        //    and acquires multi-ID sets in canonical sorted order without deadlock.
        for (int i = 0; i < 1_000; i++)
        {
            string bogusId = $"sbx-ghost-{i:D4}";
            IpcResponse stopResp = await Orchestrator!.HandleRequestAsync(
                new IpcRequest($"r-ghost-{i}", IpcCommandNames.StopSandbox, SandboxId: bogusId),
                standardCaller,
                ct);
            Assert.True(stopResp.Success);
        }

        Assert.Equal(0, Orchestrator!.RuntimeCoordinator.ActiveSandboxLockEntryCount);
        Assert.Equal(0, Orchestrator.RuntimeCoordinator.ActiveTemplateLockEntryCount);

        Task lockOrderA = Task.Run(async () =>
        {
            using IDisposable l = await Orchestrator.RuntimeCoordinator.AcquireSandboxLocksAsync(["sbx-z", "sbx-a", "sbx-z"], ct);
            await Task.Delay(20, ct);
        }, ct);
        Task lockOrderB = Task.Run(async () =>
        {
            using IDisposable l = await Orchestrator.RuntimeCoordinator.AcquireSandboxLocksAsync(["sbx-a", "sbx-z"], ct);
            await Task.Delay(20, ct);
        }, ct);
        await Task.WhenAll(lockOrderA, lockOrderB).WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.Equal(0, Orchestrator.RuntimeCoordinator.ActiveSandboxLockEntryCount);

        // 2. R3-08 & R3-14: Profile field validation, clone/snapshot name validation, snapshot cap BEFORE .vmrs deletion,
        //    and launch target count cap.
        BaseImageRecord baseImg = await SeedBaseImageAsync("base-r3-quota", "Quota Base", ct);
        SoftwareTemplateRecord template = await CreateTemplateViaPipeAsync("Quota Template", baseImg.Id, ct);

        // CloneTemplate rejects invalid non-empty name.
        IpcResponse badCloneResp = await Orchestrator.HandleRequestAsync(
            new IpcRequest("r-bad-clone", IpcCommandNames.CloneTemplate, TemplateId: template.Id, Name: "Evil\nClone"),
            adminCaller,
            ct);
        Assert.False(badCloneResp.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, badCloneResp.ErrorCode);

        SandboxProfile baseProfile = new(
            Id: "sbx-r3-valid",
            Name: "Valid Box",
            TemplateId: template.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: string.Empty,
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(ProcessorCount: 2, MemoryLimitMb: 2048),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: false,
            CreatedAtUtc: DateTimeOffset.UtcNow,
            LastUsedAtUtc: DateTimeOffset.UtcNow);

        // Invalid BorderAccentHex rejected.
        IpcResponse badColorResp = await Orchestrator.HandleRequestAsync(
            new IpcRequest("r-bad-color", IpcCommandNames.UpsertSandbox, Profile: baseProfile with { BorderAccentHex = "not-a-color" }),
            standardCaller,
            ct);
        Assert.False(badColorResp.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, badColorResp.ErrorCode);

        // Oversized Gpu.DeviceInterfacePath rejected.
        IpcResponse badGpuPathResp = await Orchestrator.HandleRequestAsync(
            new IpcRequest("r-bad-gpu", IpcCommandNames.UpsertSandbox, Profile: baseProfile with { Gpu = new GpuSettings(GpuMode.SpecificDevice, new string('g', 600)) }),
            standardCaller,
            ct);
        Assert.False(badGpuPathResp.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, badGpuPathResp.ErrorCode);

        // Out-of-range Resources rejected.
        IpcResponse badMemResp = await Orchestrator.HandleRequestAsync(
            new IpcRequest("r-bad-mem", IpcCommandNames.UpsertSandbox, Profile: baseProfile with { Resources = new ResourceQuotaSettings(ProcessorCount: 2, MemoryLimitMb: 200_000) }),
            standardCaller,
            ct);
        Assert.False(badMemResp.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, badMemResp.ErrorCode);

        IpcResponse badCpuResp = await Orchestrator.HandleRequestAsync(
            new IpcRequest("r-bad-cpu", IpcCommandNames.UpsertSandbox, Profile: baseProfile with { Resources = new ResourceQuotaSettings(ProcessorCount: 512, MemoryLimitMb: 2048) }),
            standardCaller,
            ct);
        Assert.False(badCpuResp.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, badCpuResp.ErrorCode);

        // SharedFolders empty HostPath and >64 count rejected.
        IpcResponse emptyHostPathResp = await Orchestrator.HandleRequestAsync(
            new IpcRequest("r-empty-sf", IpcCommandNames.UpsertSandbox, Profile: baseProfile with { SharedFolders = [new SharedFolderRule("sf-empty", "   ", string.Empty, true)] }),
            standardCaller,
            ct);
        Assert.False(emptyHostPathResp.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, emptyHostPathResp.ErrorCode);

        List<SharedFolderRule> tooManyFolders = [];
        for (int i = 0; i < SandboxStorageCoordinator.MaxSharedFoldersPerSandbox + 1; i++)
        {
            tooManyFolders.Add(new SharedFolderRule($"sf-{i}", Path.Combine(TempRoot, $"f-{i}"), string.Empty, true));
        }

        IpcResponse tooManySfResp = await Orchestrator.HandleRequestAsync(
            new IpcRequest("r-many-sf", IpcCommandNames.UpsertSandbox, Profile: baseProfile with { SharedFolders = tooManyFolders }),
            standardCaller,
            ct);
        Assert.False(tooManySfResp.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, tooManySfResp.ErrorCode);

        // Create valid sandbox, seed 32 snapshots + a live .vmrs saved-state file, then attempt snapshot #33 ->
        // MUST reject with PreconditionFailed WITHOUT deleting the .vmrs file!
        SandboxProfile snapBox = await CreatePersistentSandboxViaPipeAsync("sbx-r3-snaps", "Snap Cap Box", template.Id, ct);
        string savedVmrsPath = Path.Combine(ConfigStore.SandboxesDirectory, snapBox.Id, "saved-state.vmrs");
        await File.WriteAllTextAsync(savedVmrsPath, "preserve-me", ct);
        List<SnapshotRecord> maxSnapshots = [];
        for (int i = 0; i < SandboxStorageCoordinator.MaxSnapshotsPerSandbox; i++)
        {
            maxSnapshots.Add(new SnapshotRecord($"snap-{i:D2}", $"S{i}", Path.Combine(ConfigStore.SnapshotsDirectory, snapBox.Id, $"s{i}.vhdx"), DateTimeOffset.UtcNow));
        }

        await ConfigStore.UpsertSandboxAsync(
            snapBox with { Snapshots = maxSnapshots, SavedStateFilePath = savedVmrsPath, OwnerSid = currentSid },
            ct);

        IpcResponse badSnapNameResp = await Orchestrator.HandleRequestAsync(
            new IpcRequest("r-bad-snapname", IpcCommandNames.CreateSnapshot, SandboxId: snapBox.Id, Name: "Bad\r\nSnap"),
            standardCaller,
            ct);
        Assert.False(badSnapNameResp.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, badSnapNameResp.ErrorCode);
        Assert.True(File.Exists(savedVmrsPath));

        IpcResponse overSnapCapResp = await Orchestrator.HandleRequestAsync(
            new IpcRequest("r-over-snapcap", IpcCommandNames.CreateSnapshot, SandboxId: snapBox.Id, Name: "Snapshot 33"),
            standardCaller,
            ct);
        Assert.False(overSnapCapResp.Success);
        Assert.Equal(IpcErrorCodes.PreconditionFailed, overSnapCapResp.ErrorCode);
        Assert.True(File.Exists(savedVmrsPath), "Snapshot quota rejection must happen BEFORE deleting saved-state.vmrs.");

        // 3. R3-08: Non-admin 64-sandbox profile quota enforced cleanly.
        string quotaUserSid = "S-1-5-21-1000000001-2000000002-3000000003-2099";
        var quotaCaller = new CallerIdentityInfo(Environment.ProcessId, quotaUserSid, IsElevatedAdmin: false);
        for (int i = 0; i < SandboxStorageCoordinator.MaxSandboxesPerNonAdminUser; i++)
        {
            await ConfigStore.UpsertSandboxAsync(
                baseProfile with { Id = $"sbx-q-{i:D2}", Name = $"Q{i}", OwnerSid = quotaUserSid },
                ct);
        }

        IpcResponse overProfileQuotaResp = await Orchestrator.HandleRequestAsync(
            new IpcRequest("r-over-sbcap", IpcCommandNames.UpsertSandbox, Profile: baseProfile with { Id = "sbx-q-over", Name = "Over Cap" }),
            quotaCaller,
            ct);
        Assert.False(overProfileQuotaResp.Success);
        Assert.Equal(IpcErrorCodes.PreconditionFailed, overProfileQuotaResp.ErrorCode);

        // 4. R3-20: LaunchSandbox rejects > 64 targets with InvalidArgument.
        List<string> tooManyTargets = [];
        for (int i = 0; i < SandboxDeliveryPlanner.MaxLaunchTargets + 1; i++)
        {
            tooManyTargets.Add(Path.Combine(TempRoot, $"target-{i:D3}.txt"));
        }

        IpcResponse overTargetsResp = await Orchestrator.HandleRequestAsync(
            new IpcRequest(
                "r-many-targets",
                IpcCommandNames.LaunchSandbox,
                Launch: new LaunchSandboxRequest(
                    TargetPath: tooManyTargets[0],
                    Arguments: null,
                    LifecycleMode: LifecycleMode.Ephemeral,
                    AdditionalTargetPaths: tooManyTargets.GetRange(1, tooManyTargets.Count - 1))),
            standardCaller,
            ct);
        Assert.False(overTargetsResp.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, overTargetsResp.ErrorCode);

        // 5. R4-07: Privilege-stripped Plan 9 token succeeds on verified caller primary token and keeps SIDs intact.
        Assert.True(ProcessTokenHelper.TryOpenVerifiedCallerPrimaryToken(standardCaller, out SafeKernelHandle primaryToken));
        using (primaryToken)
        {
            Assert.True(ProcessTokenHelper.TryCreatePrivilegeStrippedPlan9Token(primaryToken, out SafeKernelHandle strippedToken));
            using (strippedToken)
            {
                Assert.False(strippedToken.IsInvalid);
                Assert.False(strippedToken.IsClosed);
            }
        }

        // 6. R3-14: Concurrent VM admission ledger enforces non-admin 8-running cap & non-overcommit host RAM reserve.
        Orchestrator.RuntimeCoordinator.TotalHostMemoryMbOverride = static () => 8192; // 8 GiB host -> 6 GiB non-overcommit budget
        try
        {
            const string AdmissionUserSid = "S-1-5-21-1000000001-2000000002-3000000003-2900";
            var overcommitRes = new ResourceQuotaSettings(ProcessorCount: 2, MemoryLimitMb: 2048, AllowMemoryOvercommit: true);
            for (int i = 0; i < SandboxRuntimeCoordinator.MaxConcurrentRunningSandboxesPerNonAdminUser; i++)
            {
                Assert.True(Orchestrator.RuntimeCoordinator.TryReserveVmAdmission(
                    $"eph-adm-{i}",
                    AdmissionUserSid,
                    isAdminCaller: false,
                    isTemplateMaintenance: false,
                    overcommitRes,
                    out _));
            }

            // 9th concurrent sandbox for same non-admin user MUST be rejected.
            Assert.False(Orchestrator.RuntimeCoordinator.TryReserveVmAdmission(
                "eph-adm-over",
                AdmissionUserSid,
                isAdminCaller: false,
                isTemplateMaintenance: false,
                overcommitRes,
                out string? concurrencyErr));
            Assert.False(string.IsNullOrWhiteSpace(concurrencyErr));

            // Non-overcommit RAM cap: 4096 MB succeeds (<= 6144 MB budget), second 4096 MB rejected (> 6144 MB budget).
            var pinnedMemRes = new ResourceQuotaSettings(ProcessorCount: 2, MemoryLimitMb: 4096, AllowMemoryOvercommit: false);
            Assert.True(Orchestrator.RuntimeCoordinator.TryReserveVmAdmission(
                "eph-mem-1",
                currentSid,
                isAdminCaller: true,
                isTemplateMaintenance: false,
                pinnedMemRes,
                out _));
            Assert.False(Orchestrator.RuntimeCoordinator.TryReserveVmAdmission(
                "eph-mem-2",
                currentSid,
                isAdminCaller: true,
                isTemplateMaintenance: false,
                pinnedMemRes,
                out string? memErr));
            Assert.False(string.IsNullOrWhiteSpace(memErr));

            for (int i = 0; i < SandboxRuntimeCoordinator.MaxConcurrentRunningSandboxesPerNonAdminUser; i++)
            {
                Orchestrator.RuntimeCoordinator.ReleaseVmAdmission($"eph-adm-{i}");
            }

            Orchestrator.RuntimeCoordinator.ReleaseVmAdmission("eph-mem-1");
            Assert.Equal(0, Orchestrator.RuntimeCoordinator.ActiveVmAdmissionCount);

            // While the last virtual machine of a sandbox still runs, it cannot start again, and its memory counts.
            bool TryReserve(string sandboxId, out string? error) => Orchestrator.RuntimeCoordinator.TryReserveVmAdmission(
                sandboxId,
                currentSid,
                isAdminCaller: true,
                isTemplateMaintenance: false,
                new ResourceQuotaSettings(ProcessorCount: 2, MemoryLimitMb: 4096, AllowMemoryOvercommit: false),
                out error);
            Assert.True(TryReserve("sbx-leftover", out _));
            Orchestrator.RuntimeCoordinator.HoldVmAdmissionForLeftoverVm("sbx-leftover", "Contoso");
            Assert.False(TryReserve("sbx-leftover", out string? leftoverError));
            Assert.Contains("Contoso", leftoverError, StringComparison.Ordinal);
            Assert.False(TryReserve("sbx-other", out _));
            Orchestrator.RuntimeCoordinator.ReleaseVmAdmission("sbx-leftover");
            Assert.True(TryReserve("sbx-leftover", out _));
            Orchestrator.RuntimeCoordinator.ReleaseVmAdmission("sbx-leftover");
        }
        finally
        {
            Orchestrator.RuntimeCoordinator.TotalHostMemoryMbOverride = null;
        }

        // 7. R3-21 & R4-09: CleanupExitedSessionAsync unregisters VM session key, releases admission ledger,
        //    and tears down cleanly even on unexpected VM exit.
        Guid testVmGuid = Guid.NewGuid();
        byte[] testSessionKey = HvSocketChannelAuth.CreateSessionKey();
        Orchestrator.RuntimeCoordinator.GuestControlClient.RegisterVmSessionKey(testVmGuid, testSessionKey);
        Assert.True(Orchestrator.RuntimeCoordinator.GuestControlClient.HasVmSessionKey(testVmGuid));
        Assert.True(Orchestrator.RuntimeCoordinator.TryReserveVmAdmission(
            "eph-teardown-r321",
            currentSid,
            isAdminCaller: false,
            isTemplateMaintenance: false,
            new ResourceQuotaSettings(),
            out _));

        using var dummySystem = new SafeHcsSystemHandle();
        await using var dummyTunnel = new LoopbackHvSocketTunnel(
            static _ => Task.FromResult<Stream>(Stream.Null),
            allowedProcessIds: [Environment.ProcessId]);
        var syntheticSession = new ActiveSandboxSession(
            sandboxId: "eph-teardown-r321",
            computeSystemId: testVmGuid.ToString("D"),
            runtimeVmId: testVmGuid,
            name: "Teardown Box",
            templateId: template.Id,
            lifecycleMode: LifecycleMode.Ephemeral,
            vhdxPath: Path.Combine(TempRoot, "teardown.vhdx"),
            vmgsPath: Path.Combine(TempRoot, "teardown.vmgs"),
            systemHandle: dummySystem,
            rdpTunnel: dummyTunnel,
            networkEndpoint: null,
            effectiveNetwork: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            borderAccentHex: "#0066CC",
            guestUsername: "admin",
            protectedPasswordBase64: string.Empty,
            ownerSid: currentSid,
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false,
            canSaveVmState: false,
            initialProfileMounts: null,
            initialExtraShares: null,
            initialState: SandboxInstanceState.Running,
            startedAtUtc: DateTimeOffset.UtcNow);
        Orchestrator.RuntimeCoordinator.RegisterRunningSessionInternal(syntheticSession);

        await Orchestrator.RuntimeCoordinator.CleanupExitedSessionAsync(syntheticSession, ct);
        Assert.False(Orchestrator.RuntimeCoordinator.IsRunning("eph-teardown-r321"));
        Assert.False(Orchestrator.RuntimeCoordinator.GuestControlClient.HasVmSessionKey(testVmGuid));
        Assert.Equal(0, Orchestrator.RuntimeCoordinator.ActiveSandboxLockEntryCount);
        Assert.Equal(0, Orchestrator.RuntimeCoordinator.ActiveVmAdmissionCount);
    }

    [Fact]
    public async Task GetSandboxRuntimeMetricsMultiSandboxIsolationSingleFlightDeltaMathAuthAndLegacyFallback()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string localRoot = Path.Combine(TempRoot, $"metrics-orch-{Guid.NewGuid():N}");
        Directory.CreateDirectory(localRoot);

        using var store = new SandvisorConfigStore(localRoot);
        var hcs = new HcsComputeManager();
        using var hcn = new HcnNetworkManager();
        var vhdx = new VhdxManager();
        var baseImageBuilder = new BaseImageBuilder(vhdx);
        var adminLeases = new AdminSessionLeaseManager();
        await using var standby = new WarmStandbyPool(store, hcs, hcn, vhdx);

        Guid vmA = Guid.NewGuid();
        Guid vmB = Guid.NewGuid();
        Guid vmLegacy = Guid.NewGuid();
        int callsVmA = 0;
        int callsVmB = 0;
        int callsVmLegacy = 0;
        var vmASampleGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        bool gateVmASample = false;

        int vmASampleSequence = 0;
        GuestRuntimeMetricsSnapshot BuildVmASnapshot()
        {
            int seq = Interlocked.Increment(ref vmASampleSequence);
            return seq switch
            {
                // Baseline sample
                1 => new GuestRuntimeMetricsSnapshot(
                    CpuIdleTicks: 1000,
                    CpuKernelTicks: 2000,
                    CpuUserTicks: 500,
                    MemoryUsedBytes: 2UL * 1024 * 1024 * 1024,
                    MemoryTotalBytes: 4UL * 1024 * 1024 * 1024,
                    TotalOsProcessCount: 82,
                    ActiveNetworkConnections: 9,
                    GuestDiskFreeBytes: 40UL * 1024 * 1024 * 1024,
                    GuestDiskTotalBytes: 64UL * 1024 * 1024 * 1024,
                    DiskReadBytesTotal: 10_000_000,
                    DiskWriteBytesTotal: 2_000_000),
                // Kernel delta = 1000 (includes idle delta = 750 -> busy kernel = 250) + user delta = 250 => 500 / 1250 = 40.0%
                2 => new GuestRuntimeMetricsSnapshot(
                    CpuIdleTicks: 1750,
                    CpuKernelTicks: 3000,
                    CpuUserTicks: 750,
                    MemoryUsedBytes: 2_200_000_000UL,
                    MemoryTotalBytes: 4UL * 1024 * 1024 * 1024,
                    TotalOsProcessCount: 85,
                    ActiveNetworkConnections: 11,
                    GuestDiskFreeBytes: 39UL * 1024 * 1024 * 1024,
                    GuestDiskTotalBytes: 64UL * 1024 * 1024 * 1024,
                    DiskReadBytesTotal: 15_000_000,
                    DiskWriteBytesTotal: 4_000_000),
                // Hostile / buggy guest sample: idleDelta > kernelDelta, used > total, huge process count
                _ => new GuestRuntimeMetricsSnapshot(
                    CpuIdleTicks: 5000,
                    CpuKernelTicks: 3100,
                    CpuUserTicks: 800,
                    MemoryUsedBytes: 99UL * 1024 * 1024 * 1024,
                    MemoryTotalBytes: 4UL * 1024 * 1024 * 1024,
                    TotalOsProcessCount: 500_000,
                    ActiveNetworkConnections: 500_000,
                    GuestDiskFreeBytes: 999UL * 1024 * 1024 * 1024,
                    GuestDiskTotalBytes: 64UL * 1024 * 1024 * 1024,
                    DiskReadBytesTotal: 1,
                    DiskWriteBytesTotal: 1),
            };
        }

        byte[] keyA = HvSocketChannelAuth.CreateSessionKey();
        byte[] keyB = HvSocketChannelAuth.CreateSessionKey();
        byte[] keyLegacy = HvSocketChannelAuth.CreateSessionKey();

        async Task<Stream> ConnectSyntheticGuestAsync(Guid vmGuid, CancellationToken token)
        {
            byte[] key = vmGuid == vmA ? keyA : (vmGuid == vmB ? keyB : keyLegacy);
            (Stream clientStream, Stream serverStream) = CreateInMemoryBidirectionalStreamPair();

            _ = Task.Run(async () =>
            {
                await using Stream s = serverStream;
                bool authed = await HvSocketChannelAuth.AuthenticateServerAsync(
                    s, key, HvSocketAuthChannel.Control, cancellationToken: token);
                if (!authed)
                {
                    return;
                }

                GuestControlRequest? req = await IpcFraming.ReceiveAsync(
                    s, SandvisorIpcJsonContext.Default.GuestControlRequest, token);
                if (req is null)
                {
                    return;
                }

                GuestControlResponse reply;
                if (vmGuid == vmA)
                {
                    Interlocked.Increment(ref callsVmA);
                    if (Volatile.Read(ref gateVmASample))
                    {
                        await vmASampleGate.Task.WaitAsync(token);
                    }

                    reply = new GuestControlResponse(
                        req.RequestId,
                        Success: true,
                        AgentInstanceId: "agent-a-v1",
                        SupportsRuntimeMetrics: true,
                        RuntimeMetrics: BuildVmASnapshot());
                }
                else if (vmGuid == vmB)
                {
                    Interlocked.Increment(ref callsVmB);
                    reply = new GuestControlResponse(
                        req.RequestId,
                        Success: true,
                        AgentInstanceId: "agent-b-v1",
                        SupportsRuntimeMetrics: true,
                        RuntimeMetrics: BuildVmASnapshot());
                }
                else
                {
                    Interlocked.Increment(ref callsVmLegacy);
                    reply = new GuestControlResponse(
                        req.RequestId,
                        Success: false,
                        ErrorMessage: "Unsupported guest control command 'GetRuntimeMetrics'.");
                }

                await IpcFraming.SendAsync(s, reply, SandvisorIpcJsonContext.Default.GuestControlResponse, token);
            }, CancellationToken.None);

            return clientStream;
        }

        var guestClient = new GuestControlClient(logger: null, customStreamConnector: ConnectSyntheticGuestAsync);
        guestClient.RegisterVmSessionKey(vmA, keyA);
        guestClient.RegisterVmSessionKey(vmB, keyB);
        guestClient.RegisterVmSessionKey(vmLegacy, keyLegacy);

        await using var orchestrator = new SandboxOrchestrator(
            store,
            hcs,
            hcn,
            vhdx,
            baseImageBuilder,
            standby,
            templateProvisioningHook: null,
            adminSessionLeaseManager: adminLeases,
            guestControlClient: guestClient);

        string ownerSid = ProcessTokenHelper.GetCurrentUserSid();
        var ownerCaller = new CallerIdentityInfo(Environment.ProcessId, ownerSid, IsElevatedAdmin: false);
        var otherUserCaller = new CallerIdentityInfo(Environment.ProcessId + 99, "S-1-5-21-1000-2000-3000-9999", IsElevatedAdmin: false);
        var adminCaller = new CallerIdentityInfo(Environment.ProcessId, ownerSid, IsElevatedAdmin: true);

        string vhdxA = Path.Combine(localRoot, "sb-a.vhdx");
        await File.WriteAllBytesAsync(vhdxA, new byte[4096], ct);
        string stoppedVhdx = Path.Combine(localRoot, "sb-stopped.vhdx");
        string stoppedVmrs = Path.Combine(localRoot, "sb-stopped.vmrs");
        await File.WriteAllBytesAsync(stoppedVhdx, new byte[8192], ct);
        await File.WriteAllBytesAsync(stoppedVmrs, new byte[16384], ct);

        await store.UpsertSandboxAsync(
            new SandboxProfile(
                Id: "sb-stopped",
                Name: "Stopped Hibernated Box",
                TemplateId: "tpl-1",
                LifecycleMode: LifecycleMode.Persistent,
                ActiveVhdxPath: stoppedVhdx,
                SavedStateFilePath: stoppedVmrs,
                Resources: new ResourceQuotaSettings(ProcessorCount: 6, MemoryLimitMb: 6144),
                Gpu: new GpuSettings(GpuMode.Disabled),
                Network: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
                Redirection: new DeviceRedirectionSettings(),
                SharedFolders: [],
                Snapshots: [],
                BorderAccentHex: "#0066CC",
                PinnedOnHome: false,
                CreatedAtUtc: DateTimeOffset.UtcNow,
                LastUsedAtUtc: DateTimeOffset.UtcNow,
                OwnerSid: ownerSid),
            ct);

        using var hA = new SafeHcsSystemHandle();
        using var hB = new SafeHcsSystemHandle();
        using var hLegacy = new SafeHcsSystemHandle();
        using var hMaint = new SafeHcsSystemHandle();
        await using var tA = new LoopbackHvSocketTunnel(static _ => Task.FromResult<Stream>(Stream.Null), [Environment.ProcessId]);
        await using var tB = new LoopbackHvSocketTunnel(static _ => Task.FromResult<Stream>(Stream.Null), [Environment.ProcessId]);
        await using var tL = new LoopbackHvSocketTunnel(static _ => Task.FromResult<Stream>(Stream.Null), [Environment.ProcessId]);
        await using var tM = new LoopbackHvSocketTunnel(static _ => Task.FromResult<Stream>(Stream.Null), [Environment.ProcessId]);

        DateTimeOffset initialBootUtc = DateTimeOffset.UtcNow.AddMinutes(-30);
        DateTimeOffset currentBootUtc = DateTimeOffset.UtcNow.AddMinutes(-5);
        ActiveSandboxSession CreateSession(string id, Guid vmId, SafeHcsSystemHandle h, LoopbackHvSocketTunnel t, NetworkIsolationMode netMode, string agentId, bool isMaint = false)
        {
            var s = new ActiveSandboxSession(
                sandboxId: id,
                computeSystemId: vmId.ToString("D"),
                runtimeVmId: vmId,
                name: id,
                templateId: "tpl-1",
                lifecycleMode: LifecycleMode.Ephemeral,
                vhdxPath: vhdxA,
                vmgsPath: Path.Combine(localRoot, $"{id}.vmgs"),
                systemHandle: h,
                rdpTunnel: t,
                networkEndpoint: null,
                effectiveNetwork: new NetworkProfileConfig(netMode),
                borderAccentHex: "#0066CC",
                guestUsername: "admin",
                protectedPasswordBase64: string.Empty,
                ownerSid: ownerSid,
                isTemplateMaintenance: isMaint,
                maintenanceTemplateId: isMaint ? "tpl-1" : null,
                hasPlan9Device: false,
                canSaveVmState: false,
                initialProfileMounts: null,
                initialExtraShares: null,
                initialState: SandboxInstanceState.Running,
                startedAtUtc: currentBootUtc,
                initialSessionStartedAtUtc: initialBootUtc);
            s.LastKnownAgentInstanceId = agentId;
            return s;
        }

        ActiveSandboxSession sessionA = CreateSession("sb-a", vmA, hA, tA, NetworkIsolationMode.AirGapped, "agent-a-v1");
        ActiveSandboxSession sessionB = CreateSession("sb-b", vmB, hB, tB, NetworkIsolationMode.InternetOnly, "agent-b-v1");
        ActiveSandboxSession sessionLegacy = CreateSession("sb-legacy", vmLegacy, hLegacy, tL, NetworkIsolationMode.AirGapped, "agent-old-v1");
        ActiveSandboxSession sessionMaint = CreateSession("maint-tpl-1", Guid.NewGuid(), hMaint, tM, NetworkIsolationMode.InternetOnly, "agent-maint-v1", isMaint: true);

        orchestrator.RuntimeCoordinator.RegisterRunningSessionInternal(sessionA);
        orchestrator.RuntimeCoordinator.RegisterRunningSessionInternal(sessionB);
        orchestrator.RuntimeCoordinator.RegisterRunningSessionInternal(sessionLegacy);
        orchestrator.RuntimeCoordinator.RegisterRunningSessionInternal(sessionMaint);

        // 1. Multi-sandbox isolation + single-flight deduplication + caller cancellation isolation.
        Volatile.Write(ref gateVmASample, true);
        using var caller1Cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        Task<IpcResponse> req1 = orchestrator.HandleRequestAsync(
            new IpcRequest("m-1", IpcCommandNames.GetSandboxRuntimeMetrics, SandboxId: "sb-a"),
            ownerCaller,
            caller1Cts.Token);
        Task<IpcResponse> req2 = orchestrator.HandleRequestAsync(
            new IpcRequest("m-2", IpcCommandNames.GetSandboxRuntimeMetrics, SandboxId: "sb-a"),
            ownerCaller,
            ct);

        await Task.Delay(60, ct);
        caller1Cts.Cancel();
        vmASampleGate.TrySetResult(true);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => req1);
        IpcResponse baselineResp = await req2;

        Assert.True(baselineResp.Success, baselineResp.ErrorMessage);
        Assert.NotNull(baselineResp.RuntimeMetrics);
        Assert.Equal(1, Volatile.Read(ref callsVmA));
        Assert.Equal(0, Volatile.Read(ref callsVmB));      // Multi-sandbox O(1): sb-b untouched!
        Assert.Equal(0, Volatile.Read(ref callsVmLegacy)); // Multi-sandbox O(1): sb-legacy untouched!
        Assert.Null(baselineResp.RuntimeMetrics.CpuPercent); // Baseline sample 0
        Assert.Equal(currentBootUtc, baselineResp.RuntimeMetrics.StartedAtUtc); // CurrentBootStartedAtUtc, not pre-reboot InitialSessionStartedAtUtc
        Assert.Equal(82, baselineResp.RuntimeMetrics.TotalOsProcessCount);
        Assert.Equal(0, baselineResp.RuntimeMetrics.ActiveNetworkConnections); // AirGapped forced to 0
        Assert.Equal(4096L, baselineResp.RuntimeMetrics.ActiveVhdxBytes);

        // 2. Second sample (after > 500ms initial-delta bypass) verifies exact kernel-includes-idle CPU formula (40.0%).
        Volatile.Write(ref gateVmASample, false);
        await Task.Delay(550, ct);
        IpcResponse secondResp = await orchestrator.HandleRequestAsync(
            new IpcRequest("m-3", IpcCommandNames.GetSandboxRuntimeMetrics, SandboxId: "sb-a"),
            ownerCaller,
            ct);
        Assert.True(secondResp.Success);
        Assert.NotNull(secondResp.RuntimeMetrics?.CpuPercent);
        Assert.InRange(secondResp.RuntimeMetrics.CpuPercent.Value, 39.5, 40.5);
        Assert.True(secondResp.RuntimeMetrics.DiskReadBytesPerSec > 0);

        // 3. Cached within 1000ms -> zero extra HvSocket RPCs.
        IpcResponse cachedResp = await orchestrator.HandleRequestAsync(
            new IpcRequest("m-4", IpcCommandNames.GetSandboxRuntimeMetrics, SandboxId: "sb-a"),
            ownerCaller,
            ct);
        Assert.True(cachedResp.Success);
        Assert.Equal(2, Volatile.Read(ref callsVmA));

        // 4. Hostile guest values clamped safely (after 1050ms cache expiry).
        await Task.Delay(1050, ct);
        IpcResponse hostileResp = await orchestrator.HandleRequestAsync(
            new IpcRequest("m-5", IpcCommandNames.GetSandboxRuntimeMetrics, SandboxId: "sb-a"),
            ownerCaller,
            ct);
        Assert.True(hostileResp.Success);
        Assert.NotNull(hostileResp.RuntimeMetrics);
        Assert.Equal(0.0, hostileResp.RuntimeMetrics.CpuPercent);
        Assert.Equal(hostileResp.RuntimeMetrics.MemoryTotalBytes, hostileResp.RuntimeMetrics.MemoryUsedBytes);
        Assert.Equal(100_000, hostileResp.RuntimeMetrics.TotalOsProcessCount);
        Assert.Equal(0, hostileResp.RuntimeMetrics.ActiveNetworkConnections);
        Assert.Equal(hostileResp.RuntimeMetrics.GuestDiskTotalBytes, hostileResp.RuntimeMetrics.GuestDiskFreeBytes);

        // 5. Legacy GuestAgent unsupported-command latch skips subsequent HvSocket RPCs until AgentInstanceId changes.
        IpcResponse legacy1 = await orchestrator.HandleRequestAsync(
            new IpcRequest("m-6", IpcCommandNames.GetSandboxRuntimeMetrics, SandboxId: "sb-legacy"),
            ownerCaller,
            ct);
        Assert.True(legacy1.Success);
        Assert.NotNull(legacy1.RuntimeMetrics);
        Assert.False(legacy1.RuntimeMetrics.HasGuestMetrics);
        Assert.False(legacy1.RuntimeMetrics.IsGuestMetricsSupported);
        Assert.Equal(1, Volatile.Read(ref callsVmLegacy));

        await Task.Delay(1050, ct);
        IpcResponse legacy2 = await orchestrator.HandleRequestAsync(
            new IpcRequest("m-7", IpcCommandNames.GetSandboxRuntimeMetrics, SandboxId: "sb-legacy"),
            ownerCaller,
            ct);
        Assert.True(legacy2.Success);
        Assert.False(legacy2.RuntimeMetrics!.IsGuestMetricsSupported);
        Assert.Equal(1, Volatile.Read(ref callsVmLegacy)); // Latched — zero extra RPC!

        // Changing AgentInstanceId (hot-update/restart) resets capability latch.
        sessionLegacy.LastKnownAgentInstanceId = "agent-new-v2";
        Assert.Null(sessionLegacy.TryGetCachedSupportsRuntimeMetrics());

        // 6. Owner-SID & Template Maintenance authorization enforcement.
        IpcResponse unauthorizedRunning = await orchestrator.HandleRequestAsync(
            new IpcRequest("m-8", IpcCommandNames.GetSandboxRuntimeMetrics, SandboxId: "sb-a"),
            otherUserCaller,
            ct);
        Assert.False(unauthorizedRunning.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, unauthorizedRunning.ErrorCode);

        IpcResponse unauthorizedMaint = await orchestrator.HandleRequestAsync(
            new IpcRequest("m-9", IpcCommandNames.GetSandboxRuntimeMetrics, SandboxId: "maint-tpl-1"),
            ownerCaller,
            ct);
        Assert.False(unauthorizedMaint.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, unauthorizedMaint.ErrorCode);

        IpcResponse unauthorizedStopped = await orchestrator.HandleRequestAsync(
            new IpcRequest("m-10", IpcCommandNames.GetSandboxRuntimeMetrics, SandboxId: "sb-stopped"),
            otherUserCaller,
            ct);
        Assert.False(unauthorizedStopped.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, unauthorizedStopped.ErrorCode);

        // 7. Stopped/hibernated sandbox returns real disk + saved state bytes with zero HvSocket RPCs.
        IpcResponse stoppedResp = await orchestrator.HandleRequestAsync(
            new IpcRequest("m-11", IpcCommandNames.GetSandboxRuntimeMetrics, SandboxId: "sb-stopped"),
            ownerCaller,
            ct);
        Assert.True(stoppedResp.Success);
        Assert.NotNull(stoppedResp.RuntimeMetrics);
        Assert.False(stoppedResp.RuntimeMetrics.IsRunning);
        Assert.Equal(8192L, stoppedResp.RuntimeMetrics.ActiveVhdxBytes);
        Assert.Equal(16384L, stoppedResp.RuntimeMetrics.SavedStateBytes);

        // GetStatus populates SavedStateFileSizeBytes on SandboxProfile.
        IpcResponse statusResp = await orchestrator.HandleRequestAsync(
            new IpcRequest("m-12", IpcCommandNames.GetStatus),
            adminCaller,
            ct);
        Assert.True(statusResp.Success);
        SandboxProfile stoppedFromStatus = Assert.Single(statusResp.State!.Sandboxes, s => s.Id == "sb-stopped");
        Assert.Equal(8192L, stoppedFromStatus.FileSizeBytes);
        Assert.Equal(16384L, stoppedFromStatus.SavedStateFileSizeBytes);

        // 8. Slow guest probe exceeding the 1500ms sample budget degrades cleanly to host-only metrics
        //    without throwing OperationCanceledException or logging ActivitySeverity.Error spam.
        vmASampleGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        Volatile.Write(ref gateVmASample, true);
        await Task.Delay(1050, ct);
        IpcResponse degradedResp = await orchestrator.HandleRequestAsync(
            new IpcRequest("m-13", IpcCommandNames.GetSandboxRuntimeMetrics, SandboxId: "sb-a"),
            ownerCaller,
            ct);
        Volatile.Write(ref gateVmASample, false);
        vmASampleGate.TrySetResult(true);

        Assert.True(degradedResp.Success, degradedResp.ErrorMessage);
        Assert.NotNull(degradedResp.RuntimeMetrics);
        Assert.True(degradedResp.RuntimeMetrics.IsRunning);
        Assert.False(degradedResp.RuntimeMetrics.HasGuestMetrics);
        Assert.Equal(4096L, degradedResp.RuntimeMetrics.ActiveVhdxBytes);
    }

    private static (Stream ClientStream, Stream ServerStream) CreateInMemoryBidirectionalStreamPair()
    {
        var c2s = new System.IO.Pipelines.Pipe();
        var s2c = new System.IO.Pipelines.Pipe();
        return (
            new DuplexPipeStream(s2c.Reader.AsStream(), c2s.Writer.AsStream()),
            new DuplexPipeStream(c2s.Reader.AsStream(), s2c.Writer.AsStream()));
    }

    private sealed class DuplexPipeStream(Stream readStream, Stream writeStream) : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() => writeStream.Flush();
        public override Task FlushAsync(CancellationToken cancellationToken) => writeStream.FlushAsync(cancellationToken);
        public override int Read(byte[] buffer, int offset, int count) => readStream.Read(buffer, offset, count);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => readStream.ReadAsync(buffer, cancellationToken);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => writeStream.Write(buffer, offset, count);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => writeStream.WriteAsync(buffer, cancellationToken);
        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                writeStream.Dispose();
                readStream.Dispose();
            }

            base.Dispose(disposing);
        }

        public override async ValueTask DisposeAsync()
        {
            await writeStream.DisposeAsync().ConfigureAwait(false);
            await readStream.DisposeAsync().ConfigureAwait(false);
            await base.DisposeAsync().ConfigureAwait(false);
        }
    }
}
