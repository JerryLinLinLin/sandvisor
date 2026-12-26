using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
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
using Sandvisor.GuestAgent;
using Sandvisor.GuestAgent.Services;
using Sandvisor.GuestAgent.WinFsp;
using Sandvisor.Service.Ipc;
using Sandvisor.Service.Orchestration;
using Sandvisor.Tests.Helpers;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed partial class ServiceOrchestratorIntegrationTests : IAsyncDisposable
{
    private const ulong TestVhdxVirtualSizeBytes = 16UL * 1024 * 1024;
    private const uint TestVhdxBlockSizeBytes = 1 * 1024 * 1024;

    private static readonly string[] s_forbiddenGuestFingerprintTokens =
    [
        "Sandvisor",
        "wintasksvc",
        "WinTaskMon",
        "hev-socks5",
        "SandvisorVPN",
        "Provision-System.cmd",
    ];

    private readonly string _tempRoot;
    private readonly string _dataRoot;
    private readonly string _pipeName;
    private readonly string _originalLanguage;

    private readonly SandvisorConfigStore _configStore;
    private readonly VhdxManager _vhdxManager;
    private readonly SandboxOrchestrator _orchestrator;
    private readonly NamedPipeIpcServer _ipcServer;
    private readonly NamedPipeBackendClient _client;
    private TemplateProvisioningHook? _templateProvisioningHookOverride;

    public ServiceOrchestratorIntegrationTests()
    {
        _originalLanguage = SandvisorLocalizer.ConfiguredLanguage;
        _tempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorServiceTests_{Guid.NewGuid():N}");
        _dataRoot = Path.Combine(_tempRoot, "data-root");
        _pipeName = $"Sandvisor.Test.{Guid.NewGuid():N}";

        Directory.CreateDirectory(_dataRoot);

        _configStore = new SandvisorConfigStore(_dataRoot);
        _vhdxManager = new VhdxManager();
        var baseImageBuilder = new BaseImageBuilder(_vhdxManager);
        var hcsComputeManager = new HcsComputeManager();
        var hcnNetworkManager = new HcnNetworkManager();
        var warmStandbyPool = new WarmStandbyPool(
            _configStore,
            hcsComputeManager,
            hcnNetworkManager,
            _vhdxManager);

        _orchestrator = new SandboxOrchestrator(
            _configStore,
            hcsComputeManager,
            hcnNetworkManager,
            _vhdxManager,
            baseImageBuilder,
            warmStandbyPool,
            templateProvisioningHook: RunTestTemplateProvisioningHookAsync,
            ownsDependencies: true,
            hostPrerequisiteProbe: FakeHostPrerequisiteProbe.CreateReady());

        var currentUserSid = new SecurityIdentifier(PipeSecurityHelper.GetCurrentUserSid());
        _ipcServer = new NamedPipeIpcServer(_orchestrator, _pipeName, allowedUserSid: currentUserSid);
        _client = new NamedPipeBackendClient(
            _pipeName,
            requestAdminElevationAsync: static _ => Task.FromResult(false));
    }

    [Fact]
    public async Task GetStatusAndUpdateSettingsPersistAcrossNamedPipeCalls()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);

        IpcResponse statusResponse = await _client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
            ct);

        Assert.True(statusResponse.Success, statusResponse.ErrorMessage);
        Assert.True(_client.IsServiceConnected);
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
        Assert.False(_orchestrator.ActivityLog.IsDebugEnabled);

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

        IpcResponse updateResponse = await _client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.UpdateSettings, Settings: updatedSettings),
            ct);

        Assert.True(updateResponse.Success, updateResponse.ErrorMessage);
        Assert.True(_client.IsServiceConnected);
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
        Assert.True(_orchestrator.ActivityLog.IsDebugEnabled);

        // Verify persistence across both another Named Pipe read and a fresh disk reload.
        IpcResponse reReadResponse = await _client.SendAsync(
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

        SandvisorStateDocument diskState = await _configStore.ReloadAsync(ct);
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
        IpcResponse reEnableMonitoringResp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.UpdateSettings,
                Settings: diskState.Settings with { EnableBehaviorMonitoring = true }),
            ct);
        Assert.True(reEnableMonitoringResp.Success, reEnableMonitoringResp.ErrorMessage);
        Assert.NotNull(reEnableMonitoringResp.State);
        Assert.True(reEnableMonitoringResp.State.Settings.EnableBehaviorMonitoring);

        SandvisorStateDocument reloadedMonitoringState = await _configStore.ReloadAsync(ct);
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
            _vhdxManager.GetParentPath(template.VhdxPath),
            StringComparer.OrdinalIgnoreCase);

        // 2b. Creating a persistent sandbox against an unsealed draft template must be strictly rejected.
        _vhdxManager.SetReadOnlyLock(template.VhdxPath, readOnly: false);
        await _configStore.UpsertTemplateAsync(template with { IsSealedReadOnly = false }, ct);

        IpcResponse blockedUnsealedResp = await _client.SendAsync(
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
        IpcResponse blockedDeleteBaseResp = await _client.SendAsync(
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

        IReadOnlyList<string> threeLevelChain = _vhdxManager.ResolveParentChain(sandbox.ActiveVhdxPath);
        Assert.Equal(3, threeLevelChain.Count);
        Assert.Equal(Path.GetFullPath(sandbox.ActiveVhdxPath), threeLevelChain[0], StringComparer.OrdinalIgnoreCase);
        Assert.Equal(Path.GetFullPath(template.VhdxPath), threeLevelChain[1], StringComparer.OrdinalIgnoreCase);
        Assert.Equal(Path.GetFullPath(baseImage.VhdxPath), threeLevelChain[2], StringComparer.OrdinalIgnoreCase);

        // 5. Create two snapshots (snap1 -> snap2 -> active).
        SnapshotRecord snap1 = await CreateSnapshotViaPipeAsync(sandbox.Id, "Clean Baseline", ct);
        Assert.Equal(4, _vhdxManager.ResolveParentChain(sandbox.ActiveVhdxPath).Count);

        SnapshotRecord snap2 = await CreateSnapshotViaPipeAsync(sandbox.Id, "After Experiment", ct);
        Assert.Equal(5, _vhdxManager.ResolveParentChain(sandbox.ActiveVhdxPath).Count);

        // 6. DeleteSnapshot must refuse deleting snap1 while snap2 depends on it.
        IpcResponse blockedDeleteSnap1 = await _client.SendAsync(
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
        IpcResponse rollbackResp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.RollbackSnapshot,
                SandboxId: sandbox.Id,
                SnapshotId: snap1.Id),
            ct);
        Assert.True(rollbackResp.Success, rollbackResp.ErrorMessage);
        Assert.Equal(4, _vhdxManager.ResolveParentChain(sandbox.ActiveVhdxPath).Count);

        // 8. DeleteSnapshot on orphaned branch snap2 deletes the file and removes metadata cleanly.
        IpcResponse deleteOrphanSnap2 = await _client.SendAsync(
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
        IpcResponse blockedSwitchTemplate = await _client.SendAsync(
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
        Assert.Equal(5, _vhdxManager.ResolveParentChain(sandbox.ActiveVhdxPath).Count);

        IpcResponse deleteNestedDirectParentSnap3 = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteSnapshot,
                SandboxId: sandbox.Id,
                SnapshotId: snap3.Id),
            ct);
        Assert.True(deleteNestedDirectParentSnap3.Success, deleteNestedDirectParentSnap3.ErrorMessage);
        Assert.False(File.Exists(snap3.FrozenVhdxPath));
        IReadOnlyList<string> chainAfterSnap3Merge = _vhdxManager.ResolveParentChain(sandbox.ActiveVhdxPath);
        Assert.Equal(4, chainAfterSnap3Merge.Count);
        Assert.Equal(Path.GetFullPath(snap1.FrozenVhdxPath), chainAfterSnap3Merge[1], StringComparer.OrdinalIgnoreCase);

        // 11. DeleteSnapshot on snap1 (now direct parent of active.vhdx) merges active into snap1 via virtdisk.dll!
        IpcResponse deleteDirectParentSnap1 = await _client.SendAsync(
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

        IReadOnlyList<string> mergedChain = _vhdxManager.ResolveParentChain(sandbox.ActiveVhdxPath);
        Assert.Equal(3, mergedChain.Count);
        Assert.Equal(Path.GetFullPath(sandbox.ActiveVhdxPath), mergedChain[0], StringComparer.OrdinalIgnoreCase);
        Assert.Equal(Path.GetFullPath(template.VhdxPath), mergedChain[1], StringComparer.OrdinalIgnoreCase);
        Assert.Equal(Path.GetFullPath(baseImage.VhdxPath), mergedChain[2], StringComparer.OrdinalIgnoreCase);

        // 12. Now that snapshots are gone, switching TemplateId while stopped safely rebuilds active.vhdx.
        IpcResponse switchTemplateResp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandbox,
                Profile: deleteDirectParentSnap1.Sandbox with { TemplateId = alternateTemplate.Id }),
            ct);
        Assert.True(switchTemplateResp.Success, switchTemplateResp.ErrorMessage);
        IReadOnlyList<string> retargetedChain = _vhdxManager.ResolveParentChain(sandbox.ActiveVhdxPath);
        Assert.Equal(3, retargetedChain.Count);
        Assert.Equal(Path.GetFullPath(alternateTemplate.VhdxPath), retargetedChain[1], StringComparer.OrdinalIgnoreCase);

        // 12b. CloneTemplate: cloning a finalized template while a persistent sandbox depends on it
        //      creates an independent editable sibling VHDX deriving directly from baseImage.
        IpcResponse cloneResp = await _client.SendAsync(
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

        IReadOnlyList<string> cloneChain = _vhdxManager.ResolveParentChain(clonedTemplate.VhdxPath);
        Assert.Equal(2, cloneChain.Count);
        Assert.Equal(Path.GetFullPath(clonedTemplate.VhdxPath), cloneChain[0], StringComparer.OrdinalIgnoreCase);
        Assert.Equal(Path.GetFullPath(baseImage.VhdxPath), cloneChain[1], StringComparer.OrdinalIgnoreCase);

        // Finalizing the cloned template locks it read-only cleanly while leaving the source template untouched.
        SoftwareTemplateRecord sealedClone = await SealTemplateViaPipeAsync(clonedTemplate.Id, ct);
        Assert.True(sealedClone.IsSealedReadOnly);
        Assert.True((File.GetAttributes(sealedClone.VhdxPath) & FileAttributes.ReadOnly) != 0);

        // 13. CompactSandboxDisk deletes stale SavedStateFilePath before invoking offline VHDX compaction.
        string fakeSavedStatePath = Path.Combine(_configStore.SandboxesDirectory, sandbox.Id, "saved-state.vmrs");
        await File.WriteAllBytesAsync(fakeSavedStatePath, [1, 2, 3, 4], ct);
        await _configStore.UpdateSandboxAsync(
            sandbox.Id,
            p => p with { SavedStateFilePath = fakeSavedStatePath },
            ct);

        IpcResponse compactResp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.CompactSandboxDisk,
                SandboxId: sandbox.Id),
            ct);

        // Stale saved state must always be purged prior to AttachVirtualDisk/CompactVirtualDisk.
        Assert.False(File.Exists(fakeSavedStatePath));
        SandboxProfile? profileAfterCompact = await _configStore.GetSandboxAsync(sandbox.Id, ct);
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
        IpcResponse deleteSandboxResp = await _client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.DeleteSandbox, SandboxId: sandbox.Id),
            ct);
        Assert.True(deleteSandboxResp.Success, deleteSandboxResp.ErrorMessage);
        Assert.False(File.Exists(sandbox.ActiveVhdxPath));

        IpcResponse deleteTpl1 = await _client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.DeleteTemplate, TemplateId: template.Id),
            ct);
        Assert.True(deleteTpl1.Success, deleteTpl1.ErrorMessage);

        IpcResponse deleteTpl2 = await _client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.DeleteTemplate, TemplateId: alternateTemplate.Id),
            ct);
        Assert.True(deleteTpl2.Success, deleteTpl2.ErrorMessage);
        Assert.False(File.Exists(alternateTemplate.VhdxPath));

        // Deleting the source template must leave the independent cloned template intact and readable.
        Assert.True(File.Exists(sealedClone.VhdxPath));
        IReadOnlyList<string> survivingCloneChain = _vhdxManager.ResolveParentChain(sealedClone.VhdxPath);
        Assert.Equal(2, survivingCloneChain.Count);
        Assert.Equal(Path.GetFullPath(sealedClone.VhdxPath), survivingCloneChain[0], StringComparer.OrdinalIgnoreCase);
        Assert.Equal(Path.GetFullPath(baseImage.VhdxPath), survivingCloneChain[1], StringComparer.OrdinalIgnoreCase);

        IpcResponse deleteCloneResp = await _client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.DeleteTemplate, TemplateId: sealedClone.Id),
            ct);
        Assert.True(deleteCloneResp.Success, deleteCloneResp.ErrorMessage);
        Assert.False(File.Exists(sealedClone.VhdxPath));

        IpcResponse deleteBaseResp = await _client.SendAsync(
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

        IpcResponse response = await _client.SendAsync(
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

        string currentUserSid = PipeSecurityHelper.GetCurrentUserSid();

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
        _orchestrator.RegisterRunningSessionForTesting(persistentSession);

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
        _orchestrator.RegisterRunningSessionForTesting(persistentPlan9Session);

        // Register a live running ephemeral session against template2 (not in state.Sandboxes!).
        ActiveSandboxSession ephemeralSession = CreateSyntheticRunningSession(
            sandboxId: "eph-live-01",
            name: "Ephemeral Notepad",
            templateId: template2.Id,
            lifecycleMode: LifecycleMode.Ephemeral,
            vhdxPath: Path.Combine(_configStore.EphemeralDirectory, "eph-live-01.vhdx"),
            network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            borderAccentHex: "#2563EB",
            ownerSid: currentUserSid,
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: true,
            canSaveVmState: false);
        _orchestrator.RegisterRunningSessionForTesting(ephemeralSession);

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
        _orchestrator.RegisterRunningSessionForTesting(maintSession);

        // 0. GetStatus exposes accurate TemplateId and CanSaveState on RunningSandboxInfo across Named Pipe IPC.
        IpcResponse runningStatusResp = await _client.SendAsync(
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
        IpcResponse liveBorderResp = await _client.SendAsync(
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
        string sharedDocsDir = Path.Combine(_tempRoot, "shared-docs");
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

        IpcResponse restartRequiredResp = await _client.SendAsync(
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
        IpcResponse aclTopologyResp = await _client.SendAsync(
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
        IpcResponse switchRunningTemplateResp = await _client.SendAsync(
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

        IpcResponse deleteBusyTemplateResp = await _client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.DeleteTemplate, TemplateId: template2.Id),
            ct);
        Assert.False(deleteBusyTemplateResp.Success);
        Assert.Contains("Ephemeral Notepad", deleteBusyTemplateResp.ErrorMessage ?? string.Empty, StringComparison.Ordinal);

        IpcResponse maintBusyTemplateResp = await _client.SendAsync(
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
        IpcResponse launchDuringMaintResp = await _client.SendAsync(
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
        Assert.Contains("editor", launchDuringMaintResp.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        // 7. Caller SID enforcement: a different non-admin caller SID must be rejected with ElevationRequired on running sandbox operations.
        var foreignCaller = new CallerIdentityInfo(ProcessId: 0, Sid: "S-1-5-21-1111111111-2222222222-3333333333-1099");

        IpcResponse unauthorizedStop = await _orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.StopSandbox, SandboxId: sandbox.Id),
            foreignCaller,
            ct);
        Assert.False(unauthorizedStop.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, unauthorizedStop.ErrorCode);

        IpcResponse unauthorizedRestart = await _orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.RestartSandbox, SandboxId: sandbox.Id),
            foreignCaller,
            ct);
        Assert.False(unauthorizedRestart.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, unauthorizedRestart.ErrorCode);

        IpcResponse unauthorizedSave = await _orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.SaveSandboxState, SandboxId: sandbox.Id),
            foreignCaller,
            ct);
        Assert.False(unauthorizedSave.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, unauthorizedSave.ErrorCode);

        // 7b. StartTemplateMaintenance re-attaches cleanly to an already-running maintenance session for an
        //     authorized admin caller, while still rejecting a non-admin foreign caller SID.
        IpcResponse reattachMaintResp = await _client.SendAsync(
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

        IpcResponse unauthorizedMaintReattach = await _orchestrator.HandleRequestAsync(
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
        SandboxProfile currentSandboxProfile = (await _configStore.GetSandboxAsync(sandbox.Id, ct))!;
        IpcResponse switchToEphemeralResp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandbox,
                Profile: currentSandboxProfile with { LifecycleMode = LifecycleMode.Ephemeral },
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.True(switchToEphemeralResp.Success, switchToEphemeralResp.ErrorMessage);
        Assert.True(switchToEphemeralResp.RequiresRestart);

        IpcResponse restartAfterEphemeralToggle = await _client.SendAsync(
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

        IpcResponse statusAfterRejectedRestart = await _client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
            ct);
        Assert.True(statusAfterRejectedRestart.Success, statusAfterRejectedRestart.ErrorMessage);
        Assert.Contains(
            statusAfterRejectedRestart.RunningSandboxes!,
            r => string.Equals(r.SandboxId, sandbox.Id, StringComparison.OrdinalIgnoreCase));
        Assert.Equal(SandboxInstanceState.Running, persistentSession.State);

        // Stop synthetic sessions cleanly as the owner SID.
        IpcResponse stopPersistent = await _client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.StopSandbox, SandboxId: sandbox.Id),
            ct);
        Assert.True(stopPersistent.Success, stopPersistent.ErrorMessage);

        IpcResponse stopPersistentPlan9 = await _client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.StopSandbox, SandboxId: persistentPlan9Session.SandboxId),
            ct);
        Assert.True(stopPersistentPlan9.Success, stopPersistentPlan9.ErrorMessage);

        IpcResponse stopEphemeral = await _client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.StopSandbox, SandboxId: ephemeralSession.SandboxId),
            ct);
        Assert.True(stopEphemeral.Success, stopEphemeral.ErrorMessage);

        IpcResponse stopMaint = await _client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.StopSandbox, SandboxId: maintSession.SandboxId),
            ct);
        Assert.True(stopMaint.Success, stopMaint.ErrorMessage);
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

        GuestControlResponse beforeStatus = await SendGuestControlAsync(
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
            GuestControlResponse activeStatus = await SendGuestControlAsync(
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
            GuestControlResponse status = await SendGuestControlAsync(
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
        GuestControlResponse receiveResp = await SendGuestControlAsync(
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
    public async Task WatchSessionLifecycleAutoTeardownCompletesWithoutSelfDeadlockAndWaitsForTemplateUnlock()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);

        BaseImageRecord baseImage = await SeedBaseImageAsync("base-watch-01", "Win11 Watch Test", ct);
        string ephemeralVhdxPath = Path.Combine(_configStore.EphemeralDirectory, "eph-watch-01.vhdx");
        _vhdxManager.CreateDifferencingVhdx(ephemeralVhdxPath, baseImage.VhdxPath);
        Assert.True(File.Exists(ephemeralVhdxPath));

        int probeCount = 0;
        var hcsComputeManager = new HcsComputeManager();
        using var hcnNetworkManager = new HcnNetworkManager();
        await using var warmStandbyPool = new WarmStandbyPool(
            _configStore,
            hcsComputeManager,
            hcnNetworkManager,
            _vhdxManager);
        var guestControlClient = new GuestControlClient();

        var coordinator = new SandboxRuntimeCoordinator(
            _configStore,
            hcsComputeManager,
            hcnNetworkManager,
            _vhdxManager,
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
            ownerSid: PipeSecurityHelper.GetCurrentUserSid(),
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
        IpcResponse enMissingSandbox = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteSandbox,
                SandboxId: "sbx-missing-01",
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(enMissingSandbox.Success);
        Assert.Equal("Sandbox 'sbx-missing-01' was not found.", enMissingSandbox.ErrorMessage);

        IpcResponse zhMissingSandbox = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteSandbox,
                SandboxId: "sbx-missing-01",
                ClientLanguage: SandvisorLocalizer.SimplifiedChineseLanguageCode),
            ct);
        Assert.False(zhMissingSandbox.Success);
        Assert.Equal("未找到沙盒“sbx-missing-01”。", zhMissingSandbox.ErrorMessage);

        IpcResponse enUnsupported = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                "NoSuchCommand",
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(enUnsupported.Success);
        Assert.Equal("Unsupported service command 'NoSuchCommand'.", enUnsupported.ErrorMessage);

        IpcResponse zhUnsupported = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                "NoSuchCommand",
                ClientLanguage: SandvisorLocalizer.SimplifiedChineseLanguageCode),
            ct);
        Assert.False(zhUnsupported.Success);
        Assert.Equal("不支持的服务指令“NoSuchCommand”。", zhUnsupported.ErrorMessage);

        // 2. GetActivityLog returns structured localization keys and supports incremental AfterActivityId + ClearActivityLog.
        IpcResponse initialLogResp = await _client.SendAsync(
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

        IpcResponse incrementalLogResp = await _client.SendAsync(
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

        IpcResponse clearResp = await _client.SendAsync(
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
        string templateVhdxPath = Path.Combine(_configStore.TemplatesDirectory, "tpl-maint-watch.vhdx");
        _vhdxManager.CreateDifferencingVhdx(templateVhdxPath, baseImage.VhdxPath);
        _vhdxManager.SetReadOnlyLock(templateVhdxPath, readOnly: false);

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
        await _configStore.UpsertTemplateAsync(template, ct);

        var vmExitTcs = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var activityLog = new ActivityLogStore();
        var hcsComputeManager = new HcsComputeManager();
        using var hcnNetworkManager = new HcnNetworkManager();
        await using var warmStandbyPool = new WarmStandbyPool(
            _configStore,
            hcsComputeManager,
            hcnNetworkManager,
            _vhdxManager);

        var coordinator = new SandboxRuntimeCoordinator(
            _configStore,
            hcsComputeManager,
            hcnNetworkManager,
            _vhdxManager,
            warmStandbyPool,
            new GuestControlClient(),
            NullLogger.Instance,
            processPollInterval: TimeSpan.FromMilliseconds(40),
            activityLog: activityLog,
            waitForVmExitAsync: (_, token) => vmExitTcs.Task.WaitAsync(token));

        ActiveSandboxSession maintSession = CreateSyntheticRunningSession(
            sandboxId: SandboxRuntimeCoordinator.GetMaintenanceSandboxId(template.Id),
            name: $"{template.Name} (Maintenance)",
            templateId: template.Id,
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: template.VhdxPath,
            network: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            borderAccentHex: "#FF9F0A",
            ownerSid: PipeSecurityHelper.GetCurrentUserSid(),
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

        SoftwareTemplateRecord? resealed = await _configStore.GetTemplateAsync(template.Id, ct);
        Assert.NotNull(resealed);
        Assert.True(resealed.IsSealedReadOnly);

        IReadOnlyList<ActivityLogEntry> entries = activityLog.GetSnapshot();
        Assert.Contains(entries, e => string.Equals(e.TitleKey, "Activity.MaintenanceStopped", StringComparison.Ordinal));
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

            GuestControlResponse activeStatus = await SendGuestControlAsync(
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
                GuestControlResponse status = await SendGuestControlAsync(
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
    public async Task MultiPathLaunchPlansDropFolderDeliveryDeduplicatesNamesAndValidatesAdditionalPaths()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        string batchRoot = Path.Combine(_tempRoot, "batch-drop");
        string sourceDirA = Path.Combine(batchRoot, "A");
        string sourceDirB = Path.Combine(batchRoot, "B");
        string folderA = Path.Combine(sourceDirA, "Assets");
        string folderB = Path.Combine(sourceDirB, "Assets");
        Directory.CreateDirectory(folderA);
        Directory.CreateDirectory(folderB);

        string fileA = Path.Combine(sourceDirA, "report.txt");
        string fileB = Path.Combine(sourceDirB, "report.txt");
        await File.WriteAllTextAsync(fileA, "alpha", ct);
        await File.WriteAllTextAsync(fileB, "beta", ct);

        // 1. Named Pipe LaunchSandbox rejects missing paths inside AdditionalTargetPaths before booting any VM.
        string missingPath = Path.Combine(batchRoot, "does-not-exist.txt");
        IpcResponse missingAdditionalResp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.LaunchSandbox,
                Launch: new LaunchSandboxRequest(
                    TargetPath: fileA,
                    Arguments: null,
                    LifecycleMode: LifecycleMode.Ephemeral,
                    AdditionalTargetPaths: [missingPath]),
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(missingAdditionalResp.Success);
        Assert.Contains("does-not-exist.txt", missingAdditionalResp.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        // 2. ResolveGuestDropFolder honors DefaultDropLocation ("downloads" vs "desktop", defaulting to desktop)
        //    under the guest user's profile folder (defaulting to "admin"), supports custom guest usernames,
        //    and safely falls back to "admin" when the username is blank or contains invalid path characters.
        Assert.Equal(
            @"C:\Users\admin\Downloads",
            SandboxRuntimeCoordinator.ResolveGuestDropFolder("downloads"));
        Assert.Equal(
            @"C:\Users\admin\Desktop",
            SandboxRuntimeCoordinator.ResolveGuestDropFolder("desktop"));
        Assert.Equal(
            @"C:\Users\admin\Desktop",
            SandboxRuntimeCoordinator.ResolveGuestDropFolder(null));
        Assert.Equal(
            @"C:\Users\customuser\Desktop",
            SandboxRuntimeCoordinator.ResolveGuestDropFolder("desktop", "customuser"));
        Assert.Equal(
            @"C:\Users\customuser\Downloads",
            SandboxRuntimeCoordinator.ResolveGuestDropFolder("downloads", "  customuser  "));
        Assert.Equal(
            @"C:\Users\admin\Desktop",
            SandboxRuntimeCoordinator.ResolveGuestDropFolder("desktop", ".."));
        Assert.Equal(
            @"C:\Users\admin\Desktop",
            SandboxRuntimeCoordinator.ResolveGuestDropFolder("desktop", "."));
        Assert.Equal(
            @"C:\Users\admin\Downloads",
            SandboxRuntimeCoordinator.ResolveGuestDropFolder("downloads", @"bad\user"));
        Assert.Equal(
            @"C:\Users\admin\Desktop",
            SandboxRuntimeCoordinator.ResolveGuestDropFolder("desktop", "   "));

        // 3. PlanDeliveryAndLaunch stages colliding files and mounts colliding folders into the drop folder,
        //    then launches explorer.exe targeting the drop folder.
        string desktopDrop = SandboxRuntimeCoordinator.ResolveGuestDropFolder("desktop");
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var profile = new SandboxProfile(
            Id: "sbx-batch-plan",
            Name: "Batch Plan",
            TemplateId: "tpl-clean",
            LifecycleMode: LifecycleMode.Ephemeral,
            ActiveVhdxPath: string.Empty,
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0071E3",
            PinnedOnHome: false,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);

        List<SandboxRuntimeCoordinator.PlannedShareMount> plannedMounts = [];
        List<SandboxRuntimeCoordinator.PlannedSingleCopyFile> plannedCopies = [];
        IReadOnlyList<string> mixedBatch = [fileA, fileB, folderA, folderB];

        GuestLaunchDescriptor launchDescriptor = SandboxRuntimeCoordinator.PlanDeliveryAndLaunch(
            profile: profile,
            targetPaths: mixedBatch,
            arguments: null,
            guestDropFolder: desktopDrop,
            fromStandby: false,
            restoringSavedState: false,
            plannedMounts: plannedMounts,
            plannedCopies: plannedCopies);

        Assert.Equal(@"C:\Windows\explorer.exe", launchDescriptor.ExecutablePath);
        Assert.Equal(desktopDrop, launchDescriptor.WorkingDirectory);
        Assert.Equal($"\"{desktopDrop}\"", launchDescriptor.Arguments);
        Assert.Equal("report.txt (+3)", SandboxRuntimeCoordinator.DeriveDisplayName(mixedBatch, "Clean System"));

        Assert.Equal(2, plannedCopies.Count);
        Assert.Equal(Path.Combine(desktopDrop, "report.txt"), plannedCopies[0].GuestDestinationPath);
        Assert.Equal(Path.Combine(desktopDrop, "report (2).txt"), plannedCopies[1].GuestDestinationPath);

        Assert.Equal(2, plannedMounts.Count);
        Assert.All(plannedMounts, m => Assert.True(m.ReadOnly));
        Assert.Equal(Path.Combine(desktopDrop, "Assets"), plannedMounts[0].GuestMountPoint);
        Assert.Equal(Path.Combine(desktopDrop, "Assets (2)"), plannedMounts[1].GuestMountPoint);

        // 4. Restoring from saved state rejects batches containing directories, while allowing file-only batches.
        using (SandvisorLocalizer.BeginScope(SandvisorLocalizer.EnglishLanguageCode))
        {
            InvalidOperationException restoreDirEx = Assert.Throws<InvalidOperationException>(() =>
                SandboxRuntimeCoordinator.PlanDeliveryAndLaunch(
                    profile: profile,
                    targetPaths: mixedBatch,
                    arguments: null,
                    guestDropFolder: desktopDrop,
                    fromStandby: false,
                    restoringSavedState: true,
                    plannedMounts: [],
                    plannedCopies: []));
            Assert.Contains("saved state", restoreDirEx.Message, StringComparison.OrdinalIgnoreCase);
        }

        List<SandboxRuntimeCoordinator.PlannedShareMount> savedStateMounts = [];
        List<SandboxRuntimeCoordinator.PlannedSingleCopyFile> savedStateCopies = [];
        GuestLaunchDescriptor fileOnlyDescriptor = SandboxRuntimeCoordinator.PlanDeliveryAndLaunch(
            profile: profile,
            targetPaths: [fileA, fileB],
            arguments: null,
            guestDropFolder: desktopDrop,
            fromStandby: false,
            restoringSavedState: true,
            plannedMounts: savedStateMounts,
            plannedCopies: savedStateCopies);

        Assert.Empty(savedStateMounts);
        Assert.Equal(2, savedStateCopies.Count);
        Assert.Equal(desktopDrop, fileOnlyDescriptor.WorkingDirectory);

        // 5. Strict per-sandbox copy isolation: EVERY single dropped file (.txt, .exe, .msix, .iso, .zip)
        //    is copied directly into guestDropFolder (e.g. C:\Users\admin\Desktop) and NEVER mounts its host parent
        //    directory via Plan 9, while dropping an explicit directory mounts ONLY that exact directory read-only
        //    inside guestDropFolder, and extra shares default to C:\Shared\<AccessName>.
        string isolatedDir = Path.Combine(batchRoot, "secret-host-folder");
        Directory.CreateDirectory(isolatedDir);
        string[] singleDropFileNames = ["notes.txt", "tool.exe", "pkg.msix", "disc.iso", "archive.zip"];
        foreach (string fileName in singleDropFileNames)
        {
            string hostFile = Path.Combine(isolatedDir, fileName);
            await File.WriteAllTextAsync(hostFile, $"payload:{fileName}", ct);

            List<SandboxRuntimeCoordinator.PlannedShareMount> singleMounts = [];
            List<SandboxRuntimeCoordinator.PlannedSingleCopyFile> singleCopies = [];
            GuestLaunchDescriptor singleDesc = SandboxRuntimeCoordinator.PlanDeliveryAndLaunch(
                profile: profile,
                targetPaths: [hostFile],
                arguments: null,
                guestDropFolder: desktopDrop,
                fromStandby: false,
                restoringSavedState: false,
                plannedMounts: singleMounts,
                plannedCopies: singleCopies);

            Assert.Empty(singleMounts);
            SandboxRuntimeCoordinator.PlannedSingleCopyFile copy = Assert.Single(singleCopies);
            Assert.Equal(hostFile, copy.HostFilePath);
            Assert.Equal(Path.Combine(desktopDrop, fileName), copy.GuestDestinationPath);
            Assert.Equal(desktopDrop, singleDesc.WorkingDirectory);
        }

        List<SandboxRuntimeCoordinator.PlannedShareMount> dirMounts = [];
        List<SandboxRuntimeCoordinator.PlannedSingleCopyFile> dirCopies = [];
        GuestLaunchDescriptor dirDesc = SandboxRuntimeCoordinator.PlanDeliveryAndLaunch(
            profile: profile,
            targetPaths: [folderA],
            arguments: null,
            guestDropFolder: desktopDrop,
            fromStandby: false,
            restoringSavedState: false,
            plannedMounts: dirMounts,
            plannedCopies: dirCopies);

        Assert.Empty(dirCopies);
        SandboxRuntimeCoordinator.PlannedShareMount dirMount = Assert.Single(dirMounts);
        Assert.Equal(folderA, dirMount.Share.Path);
        Assert.Equal("incoming", dirMount.Share.Name);
        Assert.Equal("Incoming", dirMount.Share.AccessName);
        Assert.Equal(Path.Combine(desktopDrop, "Assets"), dirMount.GuestMountPoint);
        Assert.True(dirMount.ReadOnly);
        Assert.NotNull(dirDesc.ExecutablePath);
        Assert.Equal(Path.Combine(desktopDrop, "Assets"), dirDesc.WorkingDirectory);

        var defaultMountRule = new SharedFolderRule("sf-extra", folderA, string.Empty, ReadOnly: true);
        HcsPlan9Share defaultExtraShare = HcsComputeManager.CreatePlan9Share(defaultMountRule, SandvisorConstants.Plan9Port);
        Assert.Equal(
            $@"C:\Shared\{defaultExtraShare.AccessName}",
            SandboxRuntimeCoordinator.ResolveGuestMountPoint(defaultMountRule, defaultExtraShare));
    }

    [Fact]
    public async Task DropEntryAllocationAndDeliveredDropPathsDeduplicateWithoutCollisions()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string tempVhdx = Path.Combine(_tempRoot, "unique-names-test.vhdx");
        await File.WriteAllBytesAsync(tempVhdx, [0], ct);

        ActiveSandboxSession session = CreateSyntheticRunningSession(
            sandboxId: "sbx-unique-drop",
            name: "Unique Drop",
            templateId: "tpl-clean",
            lifecycleMode: LifecycleMode.Ephemeral,
            vhdxPath: tempVhdx,
            network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            borderAccentHex: "#0066CC",
            ownerSid: "S-1-5-21-1-2-3-1000",
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false);

        try
        {
            const string DropFolder = @"C:\Users\admin\Desktop";
            string firstGuestPath = Path.Combine(DropFolder, "setup.exe");
            session.RecordDeliveredDropPath(firstGuestPath);
            session.RecordDeliveredDropPath(Path.Combine(DropFolder, "Assets"));

            IReadOnlyList<string> delivered = session.GetDeliveredDropPathsSnapshot();
            Assert.Contains(firstGuestPath, delivered);
            Assert.Contains(Path.Combine(DropFolder, "Assets"), delivered);

            var usedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < delivered.Count; i++)
            {
                string leaf = Path.GetFileName(delivered[i]);
                if (!string.IsNullOrWhiteSpace(leaf))
                {
                    usedNames.Add(leaf);
                }
            }

            Assert.Equal("SETUP (2).EXE", SandboxRuntimeCoordinator.AllocateUniqueDropEntryName(@"C:\host\SETUP.EXE", isDirectory: false, usedNames));
            Assert.Equal("setup (3).exe", SandboxRuntimeCoordinator.AllocateUniqueDropEntryName(@"C:\host\setup.exe", isDirectory: false, usedNames));
            Assert.Equal("archive.zip", SandboxRuntimeCoordinator.AllocateUniqueDropEntryName(@"C:\host\archive.zip", isDirectory: false, usedNames));
            Assert.Equal("ASSETS (2)", SandboxRuntimeCoordinator.AllocateUniqueDropEntryName(@"C:\host\ASSETS", isDirectory: true, usedNames));
            Assert.Equal("Docs", SandboxRuntimeCoordinator.AllocateUniqueDropEntryName(@"C:\host\Docs", isDirectory: true, usedNames));
        }
        finally
        {
            await session.RdpTunnel.DisposeAsync();
            session.SystemHandle.Dispose();
            session.WatcherCts.Dispose();
            session.SessionLock.Dispose();
        }
    }

    [Fact]
    public async Task ExportDiagnosticsCreatesRedactedZipBundleAndDebugLogLevelPopulatesDiagnosticTrace()
    {
        const string SeededSecretBlob = "AQAAANCMnd8BFdERjHoAwE/Cl+sBAAAA_TEST_DPAPI_SECRET_DO_NOT_LEAK==";

        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        Assert.False(_orchestrator.ActivityLog.IsDebugEnabled);

        // 1. Toggle LogLevel to "debug" over Named Pipe and verify IsDebugEnabled tracks settings.
        IpcResponse statusBefore = await _client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
            ct);
        Assert.True(statusBefore.Success, statusBefore.ErrorMessage);
        Assert.NotNull(statusBefore.State);

        IpcResponse enableDebugResp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: statusBefore.State.Settings with { LogLevel = "debug" }),
            ct);
        Assert.True(enableDebugResp.Success, enableDebugResp.ErrorMessage);
        Assert.True(_orchestrator.ActivityLog.IsDebugEnabled);

        // Verify toggling back to "standard" disables debug recording, then re-enable "debug".
        IpcResponse disableDebugResp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: enableDebugResp.State!.Settings with { LogLevel = "standard" }),
            ct);
        Assert.True(disableDebugResp.Success, disableDebugResp.ErrorMessage);
        Assert.False(_orchestrator.ActivityLog.IsDebugEnabled);
        Assert.Equal(0, _orchestrator.ActivityLog.RecordDebug(ActivityCategory.System, "Suppressed standard entry"));

        IpcResponse reenableDebugResp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: disableDebugResp.State!.Settings with { LogLevel = "debug" }),
            ct);
        Assert.True(reenableDebugResp.Success, reenableDebugResp.ErrorMessage);
        Assert.True(_orchestrator.ActivityLog.IsDebugEnabled);

        // 2. Seed a base image with a realistic DPAPI password blob and exercise key operations so DiagnosticTrace is populated.
        BaseImageRecord baseImage = await SeedBaseImageAsync(
            "base-diag-01",
            "Win11 Diagnostics Base",
            ct,
            protectedPasswordBase64: SeededSecretBlob);
        SoftwareTemplateRecord createdTemplate = await CreateTemplateViaPipeAsync("Diag Template", baseImage.Id, ct);
        SoftwareTemplateRecord sealedTemplate = await SealTemplateViaPipeAsync(createdTemplate.Id, ct);

        IpcResponse cloneResp = await _client.SendAsync(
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

        IpcResponse networkResp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateNetworkAcl,
                UpdateNetworkAcl: new UpdateNetworkAclRequest(
                    sandbox.Id,
                    new NetworkProfileConfig(NetworkIsolationMode.StandardNat))),
            ct);
        Assert.True(networkResp.Success, networkResp.ErrorMessage);

        // 3. Verify ActivityLog entries over Named Pipe carry structured DiagnosticTrace metadata.
        IpcResponse activityResp = await _client.SendAsync(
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
        string logsDirectory = Path.Combine(_dataRoot, "logs");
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
            Sid: PipeSecurityHelper.GetCurrentUserSid(),
            IsElevatedAdmin: false);
        IpcResponse deniedExportResp = await _orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.ExportDiagnostics),
            nonAdminCaller,
            ct);
        Assert.False(deniedExportResp.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, deniedExportResp.ErrorCode);

        var elevatedAdminCaller = new CallerIdentityInfo(
            ProcessId: Environment.ProcessId,
            Sid: PipeSecurityHelper.GetCurrentUserSid(),
            IsElevatedAdmin: true);
        IpcResponse defaultExportResp = await _orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.ExportDiagnostics),
            elevatedAdminCaller,
            ct);
        Assert.True(defaultExportResp.Success, defaultExportResp.ErrorMessage);
        Assert.False(string.IsNullOrWhiteSpace(defaultExportResp.DiagnosticBundlePath));
        Assert.True(File.Exists(defaultExportResp.DiagnosticBundlePath));
        Assert.StartsWith(
            Path.Combine(_dataRoot, "diagnostics"),
            defaultExportResp.DiagnosticBundlePath,
            StringComparison.OrdinalIgnoreCase);
        Assert.EndsWith(".zip", defaultExportResp.DiagnosticBundlePath, StringComparison.OrdinalIgnoreCase);

        // Also verify exporting with a directory path lacking ".zip" appends Sandvisor-Diagnostics-*.zip inside it.
        string customExportDir = Path.Combine(_tempRoot, "custom-diag-out");
        IpcResponse dirExportResp = await _client.SendAsync(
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
        SoftwareTemplateRecord? persistedCreatedTemplate = await _configStore.GetTemplateAsync(createdTemplate.Id, ct);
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
    public async Task OfflineDifferAndTelemetryCoordinatorDiffFilesRealRegistryHivesAndExtractSafeArtifactZip()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        // 1. Stage realistic template and active directory trees with created, modified, unchanged, and noisy files.
        string diffRoot = Path.Combine(_tempRoot, "offline-diff");
        string templateRoot = Path.Combine(diffRoot, "template");
        string activeRoot = Path.Combine(diffRoot, "active");

        string unchangedRelPath = Path.Combine("Program Files", "CommonApp", "readme.txt");
        string modifiedRelPath = Path.Combine("Users", "admin", "Documents", "notes.txt");
        string createdDesktopRelPath = Path.Combine("Users", "admin", "Desktop", "dropped.exe");
        string createdProgramDataRelPath = Path.Combine("ProgramData", "AcmeTool", "settings.ini");

        GuestEnvironmentLayout diffLayout = GuestEnvironmentLayoutGenerator.Generate();
        DateTimeOffset diffNow = DateTimeOffset.UtcNow;
        var diffBaseImage = new BaseImageRecord(
            Id: "base-diff-exclusions",
            Name: "Win11 Pure v2 Diff Base",
            EditionName: "Windows 11 Pro",
            VhdxPath: Path.Combine(diffRoot, "base.vhdx"),
            VirtualSizeBytes: 1024,
            FileSizeBytes: 1024,
            GuestUsername: string.Empty,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: diffNow,
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion,
            Architecture: "amd64",
            ImageLanguage: "en-US");
        var diffTemplate = new SoftwareTemplateRecord(
            Id: "tpl-diff-exclusions",
            Name: "Win11 Randomized Diff Template",
            Description: "Template owning randomized guest infrastructure layout",
            BaseImageId: diffBaseImage.Id,
            VhdxPath: Path.Combine(diffRoot, "template.vhdx"),
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: diffNow,
            UpdatedAtUtc: diffNow,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            GuestAgentExecutablePath: diffLayout.GuestAgentExecutablePath,
            GuestAgentServiceName: diffLayout.GuestAgentServiceName,
            GuestRailTrackerPipeName: diffLayout.GuestRailTrackerPipeName,
            GuestEtwSessionName: diffLayout.GuestEtwSessionName,
            GuestVpnDirectory: diffLayout.GuestVpnDirectory,
            GuestVpnTunnelExecutablePath: diffLayout.GuestVpnTunnelExecutablePath,
            GuestVpnAdapterName: diffLayout.GuestVpnAdapterName,
            GuestWinFspInstallDirectory: diffLayout.GuestWinFspInstallDirectory,
            GuestComputerName: diffLayout.GuestComputerName);
        IReadOnlyList<string> baseOnlyExclusions =
            GuestEnvironmentLayoutGenerator.GetGuestInfrastructureExclusionPrefixes(null, diffBaseImage);
        Assert.Equal([@"ProgramData\Microsoft\Windows\SysCacheHook\"], baseOnlyExclusions);

        string randomizedHookDir = GuestEnvironmentLayoutGenerator.GenerateHookStagingDirectory();
        Assert.True(GuestEnvironmentLayoutGenerator.IsValidHookStagingDirectory(randomizedHookDir));
        (string derivedHookX64, string derivedHookX86) =
            GuestEnvironmentLayoutGenerator.DeriveHookFileNames(randomizedHookDir);
        Assert.EndsWith(".dll", derivedHookX64, StringComparison.OrdinalIgnoreCase);
        Assert.EndsWith(".dll", derivedHookX86, StringComparison.OrdinalIgnoreCase);
        Assert.True(derivedHookX64.Length <= 23 && derivedHookX86.Length <= 23);

        IReadOnlyList<string> infraExclusions =
            GuestEnvironmentLayoutGenerator.GetGuestInfrastructureExclusionPrefixes(
                diffTemplate,
                diffBaseImage,
                randomizedHookDir);
        Assert.Equal(5, infraExclusions.Count);

        string noisyAgentRelPath = GuestEnvironmentLayoutGenerator.ToRelativeVolumePath(diffLayout.GuestAgentExecutablePath);
        string noisyVpnRelPath = GuestEnvironmentLayoutGenerator.ToRelativeVolumePath(diffLayout.GuestVpnTunnelExecutablePath);
        string noisyWinFspRelPath = Path.Combine(
            GuestEnvironmentLayoutGenerator.ToRelativeVolumePath(diffLayout.GuestWinFspInstallDirectory),
            "bin",
            "winfsp-x64.dll");
        string noisyHookRelPath = Path.Combine(
            GuestEnvironmentLayoutGenerator.ToRelativeVolumePath(randomizedHookDir),
            derivedHookX64);
        string noisyLegacyHookRelPath = Path.Combine(
            "ProgramData",
            "Microsoft",
            "Windows",
            "SysCacheHook",
            "Sandvisor.Hook.x64.dll");
        string noisyDefenderRelPath = Path.Combine("ProgramData", "Microsoft", "Windows Defender", "scan.dat");
        string noisyWebCacheRelPath = Path.Combine("Users", "admin", "AppData", "Local", "Microsoft", "Windows", "WebCache", "V01.log");
        string noisyEtlRelPath = Path.Combine("Windows", "Temp", "trace.etl");

        DateTime baselineTimestamp = new(2026, 12, 1, 12, 0, 0, DateTimeKind.Utc);
        await WriteTestFileAsync(Path.Combine(templateRoot, unchangedRelPath), "unchanged baseline content", baselineTimestamp, ct);
        await WriteTestFileAsync(Path.Combine(activeRoot, unchangedRelPath), "unchanged baseline content", baselineTimestamp, ct);

        await WriteTestFileAsync(Path.Combine(templateRoot, modifiedRelPath), "original notes", baselineTimestamp, ct);
        byte[] modifiedBytes = "modified notes with extra payload data"u8.ToArray();
        await WriteTestBytesAsync(Path.Combine(activeRoot, modifiedRelPath), modifiedBytes, baselineTimestamp.AddMinutes(5), ct);

        byte[] droppedExeBytes = "MZ_SIMULATED_PE_ARTIFACT_PAYLOAD"u8.ToArray();
        await WriteTestBytesAsync(Path.Combine(activeRoot, createdDesktopRelPath), droppedExeBytes, baselineTimestamp.AddMinutes(6), ct);

        byte[] settingsBytes = "[agent]\nmode=isolated\n"u8.ToArray();
        await WriteTestBytesAsync(Path.Combine(activeRoot, createdProgramDataRelPath), settingsBytes, baselineTimestamp.AddMinutes(7), ct);

        // Seed noisy files (including randomized GuestAgent, VPN, WinFsp, and Hook staging directories) that must be dynamically excluded.
        await WriteTestFileAsync(Path.Combine(activeRoot, noisyAgentRelPath), "guest helper", baselineTimestamp.AddMinutes(8), ct);
        await WriteTestFileAsync(Path.Combine(activeRoot, noisyVpnRelPath), "vpn tunnel", baselineTimestamp.AddMinutes(8), ct);
        await WriteTestFileAsync(Path.Combine(activeRoot, noisyWinFspRelPath), "winfsp driver", baselineTimestamp.AddMinutes(8), ct);
        await WriteTestFileAsync(Path.Combine(activeRoot, noisyHookRelPath), "randomized hook dll", baselineTimestamp.AddMinutes(8), ct);
        await WriteTestFileAsync(Path.Combine(activeRoot, noisyLegacyHookRelPath), "legacy hook dll", baselineTimestamp.AddMinutes(8), ct);
        await WriteTestFileAsync(Path.Combine(activeRoot, noisyDefenderRelPath), "defender cache", baselineTimestamp.AddMinutes(8), ct);
        await WriteTestFileAsync(Path.Combine(activeRoot, noisyWebCacheRelPath), "webcache", baselineTimestamp.AddMinutes(8), ct);
        await WriteTestFileAsync(Path.Combine(activeRoot, noisyEtlRelPath), "etl trace", baselineTimestamp.AddMinutes(8), ct);

        // 2. Build two real Windows Registry hive files (NTUSER.DAT) via RegLoadAppKeyW (no elevation required!)
        //    to verify real offline registry diffing + persistence flagging.
        string templateNtUserPath = Path.Combine(templateRoot, "Users", "admin", "NTUSER.DAT");
        string activeNtUserPath = Path.Combine(activeRoot, "Users", "admin", "NTUSER.DAT");
        TestHiveWriter.CreateNtUserHive(
            templateNtUserPath,
            runValues: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["LegitApp"] = @"C:\Tools\legit.exe",
            },
            environmentValues: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["TEMP"] = @"C:\Users\admin\AppData\Local\Temp",
            });
        TestHiveWriter.CreateNtUserHive(
            activeNtUserPath,
            runValues: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["LegitApp"] = @"C:\Tools\legit.exe",
                ["DropperPersist"] = @"C:\Users\admin\Desktop\dropped.exe",
            },
            environmentValues: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["TEMP"] = @"C:\Users\admin\AppData\Local\CustomTemp",
            });

        // 3. Run VhdxOfflineDiffer.DiffDirectories with dynamic randomized infrastructure exclusions.
        OfflineDiffResult diff = VhdxOfflineDiffer.DiffDirectories(
            templateRoot,
            activeRoot,
            new DateTimeOffset(baselineTimestamp),
            infraExclusions,
            cancellationToken: ct);

        string expectedDroppedSha256 = Convert.ToHexStringLower(SHA256.HashData(droppedExeBytes));
        string expectedModifiedSha256 = Convert.ToHexStringLower(SHA256.HashData(modifiedBytes));
        string expectedSettingsSha256 = Convert.ToHexStringLower(SHA256.HashData(settingsBytes));

        Assert.Equal(3, diff.Files.Count);

        TelemetryFileEvent droppedEvent = Assert.Single(
            diff.Files,
            f => string.Equals(f.Path, @"C:\Users\admin\Desktop\dropped.exe", StringComparison.OrdinalIgnoreCase));
        Assert.Equal("Created", droppedEvent.Action);
        Assert.Equal(droppedExeBytes.Length, droppedEvent.SizeBytes);
        Assert.Equal(expectedDroppedSha256, droppedEvent.Sha256);
        Assert.True(droppedEvent.CanExtract);
        Assert.Equal(TelemetrySource.DiskDiff, droppedEvent.Source);

        TelemetryFileEvent settingsEvent = Assert.Single(
            diff.Files,
            f => string.Equals(f.Path, @"C:\ProgramData\AcmeTool\settings.ini", StringComparison.OrdinalIgnoreCase));
        Assert.Equal("Created", settingsEvent.Action);
        Assert.Equal(expectedSettingsSha256, settingsEvent.Sha256);

        TelemetryFileEvent modifiedEvent = Assert.Single(
            diff.Files,
            f => string.Equals(f.Path, @"C:\Users\admin\Documents\notes.txt", StringComparison.OrdinalIgnoreCase));
        Assert.Equal("Modified", modifiedEvent.Action);
        Assert.Equal(modifiedBytes.Length, modifiedEvent.SizeBytes);
        Assert.Equal(expectedModifiedSha256, modifiedEvent.Sha256);

        Assert.DoesNotContain(diff.Files, f => f.Path.Contains("readme.txt", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(diff.Files, f => f.Path.Contains(diffLayout.GuestAgentFileName, StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(diff.Files, f => f.Path.Contains(diffLayout.GuestVpnTunnelFileName, StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(diff.Files, f => f.Path.Contains("winfsp-x64.dll", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(diff.Files, f => f.Path.Contains(derivedHookX64, StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(diff.Files, f => f.Path.Contains("SysCacheHook", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(diff.Files, f => f.Path.Contains("Windows Defender", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(diff.Files, f => f.Path.Contains("WebCache", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(diff.Files, f => f.Path.EndsWith(".etl", StringComparison.OrdinalIgnoreCase));

        // 4. Exercise SandboxTelemetryCoordinator merging live kernel telemetry + offline diff + ExtractArtifacts zip!
        BaseImageRecord baseImage = await SeedBaseImageAsync("base-tel-01", "Win11 Telemetry Base", ct);
        SoftwareTemplateRecord template = await CreateTemplateViaPipeAsync("Telemetry Template", baseImage.Id, ct);
        SandboxProfile sandbox = await CreatePersistentSandboxViaPipeAsync(
            "sbx-tel-01",
            "Malware Analysis Box",
            template.Id,
            ct);

        var hcsComputeManager = new HcsComputeManager();
        using var hcnNetworkManager = new HcnNetworkManager();
        await using var warmStandbyPool = new WarmStandbyPool(
            _configStore,
            hcsComputeManager,
            hcnNetworkManager,
            _vhdxManager);
        var guestControlClient = new GuestControlClient();
        var runtimeCoordinator = new SandboxRuntimeCoordinator(
            _configStore,
            hcsComputeManager,
            hcnNetworkManager,
            _vhdxManager,
            warmStandbyPool,
            guestControlClient,
            NullLogger.Instance);
        var telemetryActivityLog = new ActivityLogStore();
        using var telemetryCoordinator = new SandboxTelemetryCoordinator(
            _configStore,
            guestControlClient,
            runtimeCoordinator,
            new VhdxOfflineDiffer(),
            telemetryActivityLog,
            openOfflineVolumeAsync: (_, _) => Task.FromResult<IOfflineVolumeMount>(new DirectoryVolumeMount(activeRoot)));

        DateTimeOffset liveStartUtc = DateTimeOffset.UtcNow.AddSeconds(-30);
        telemetryCoordinator.MergeGuestBatch(
            sandbox.Id,
            sandbox.Name,
            new GuestTelemetryBatch(
                LastSequence: 12,
                Processes:
                [
                    new TelemetryProcessRecord(
                        ProcessId: 4040,
                        ParentProcessId: 1020,
                        ImageName: "dropped.exe",
                        ImagePath: @"C:\Users\admin\Desktop\dropped.exe",
                        CommandLine: "\"C:\\Users\\admin\\Desktop\\dropped.exe\" --silent",
                        StartedAtUtc: liveStartUtc,
                        IsAlive: true,
                        IsTrackedRoot: true),
                ],
                Files:
                [
                    new TelemetryFileEvent(
                        Sequence: 1,
                        TimestampUtc: liveStartUtc.AddSeconds(2),
                        Action: "Created",
                        Path: @"C:\Users\admin\Desktop\dropped.exe",
                        ProcessName: "dropped.exe",
                        ProcessId: 4040,
                        SizeBytes: droppedExeBytes.Length,
                        Sha256: expectedDroppedSha256,
                        CanExtract: true,
                        Source: TelemetrySource.LiveKernel),
                ],
                Registry: [],
                Network:
                [
                    new TelemetryNetworkEvent(
                        Sequence: 2,
                        TimestampUtc: liveStartUtc.AddSeconds(3),
                        Protocol: "TCP",
                        RemoteEndpoint: "93.184.216.34",
                        DomainName: "example.com",
                        RemotePort: 443,
                        ProcessName: "dropped.exe",
                        ProcessId: 4040,
                        IsBlocked: false,
                        BytesSent: 512,
                        Source: TelemetrySource.LiveKernel),
                ]));

        telemetryCoordinator.MergeOfflineArtifacts(sandbox.Id, sandbox.Name, diff);

        var caller = new CallerIdentityInfo(ProcessId: Environment.ProcessId, Sid: PipeSecurityHelper.GetCurrentUserSid());
        IpcResponse telemetryResp = await telemetryCoordinator.HandleGetSandboxTelemetryAsync(
            "tel-1",
            sandbox.Id,
            afterSequence: null,
            caller,
            ct);
        Assert.True(telemetryResp.Success, telemetryResp.ErrorMessage);
        Assert.NotNull(telemetryResp.Telemetry);
        Assert.False(telemetryResp.Telemetry.IsRunning);
        Assert.True(telemetryResp.Telemetry.CanOfflineScan);
        Assert.True(telemetryResp.Telemetry.HasOfflineScan);
        Assert.Single(telemetryResp.Telemetry.Processes);
        Assert.Single(telemetryResp.Telemetry.Network);
        // Offline scan writes ONLY to Artifacts (not to realtime Files or Registry timelines).
        Assert.Single(telemetryResp.Telemetry.Files);
        Assert.Empty(telemetryResp.Telemetry.Registry);

        IpcResponse artifactPageResp = await telemetryCoordinator.HandleQuerySandboxTelemetryPageAsync(
            "art-1",
            new TelemetryPageQueryRequest(sandbox.Id, TelemetryPageTab.Artifacts, Page: 1, PageSize: 50),
            caller,
            ct);
        Assert.True(artifactPageResp.Success, artifactPageResp.ErrorMessage);
        Assert.Equal(3, artifactPageResp.TelemetryPage?.TotalCount);

        string artifactZipPath = Path.Combine(_tempRoot, "extracted-artifacts.zip");
        IpcResponse extractResp = await telemetryCoordinator.HandleExtractArtifactsAsync(
            "ext-1",
            new ExtractArtifactsRequest(
                SandboxId: sandbox.Id,
                GuestPaths: null,
                OutputZipPath: artifactZipPath),
            caller,
            ct);

        Assert.True(extractResp.Success, extractResp.ErrorMessage);
        Assert.Equal(Path.GetFullPath(artifactZipPath), extractResp.ExtractedArtifactPath, StringComparer.OrdinalIgnoreCase);
        Assert.True(File.Exists(artifactZipPath));

        using (ZipArchive zip = ZipFile.OpenRead(artifactZipPath))
        {
            string manifestText = await ReadZipEntryTextAsync(zip, "manifest.txt", ct);
            Assert.Contains(@"C:\Users\admin\Desktop\dropped.exe", manifestText, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(@"C:\Users\admin\Documents\notes.txt", manifestText, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(@"C:\ProgramData\AcmeTool\settings.ini", manifestText, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(expectedDroppedSha256, manifestText, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(expectedModifiedSha256, manifestText, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(expectedSettingsSha256, manifestText, StringComparison.OrdinalIgnoreCase);

            List<ZipArchiveEntry> artifactEntries = [];
            foreach (ZipArchiveEntry entry in zip.Entries)
            {
                if (entry.FullName.StartsWith("files/", StringComparison.Ordinal))
                {
                    artifactEntries.Add(entry);
                }
            }

            Assert.Equal(3, artifactEntries.Count);
            Assert.All(artifactEntries, e => Assert.EndsWith(".artifact", e.FullName, StringComparison.Ordinal));

            ZipArchiveEntry droppedEntry = Assert.Single(
                artifactEntries,
                e => e.FullName.EndsWith("_dropped.exe.artifact", StringComparison.OrdinalIgnoreCase));
            await using Stream droppedStream = droppedEntry.Open();
            using var ms = new MemoryStream();
            await droppedStream.CopyToAsync(ms, ct);
            Assert.Equal(expectedDroppedSha256, Convert.ToHexStringLower(SHA256.HashData(ms.ToArray())));
        }

        // 5. Verify Named Pipe IPC routing for GetSandboxTelemetry, RunOfflineDiskScan guard on running sandbox,
        //    and RunningSandboxInfo.GuestAgentExecutablePath + GuestRailTrackerPipeName propagation.
        string customAgentPath = diffLayout.GuestAgentExecutablePath;
        string customRailPipeName = diffLayout.GuestRailTrackerPipeName;
        ActiveSandboxSession runningSession = CreateSyntheticRunningSession(
            sandboxId: sandbox.Id,
            name: sandbox.Name,
            templateId: template.Id,
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: sandbox.ActiveVhdxPath,
            network: sandbox.Network,
            borderAccentHex: sandbox.BorderAccentHex,
            ownerSid: PipeSecurityHelper.GetCurrentUserSid(),
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false,
            guestAgentExecutablePath: customAgentPath,
            guestRailTrackerPipeName: customRailPipeName);
        _orchestrator.RegisterRunningSessionForTesting(runningSession);

        IpcResponse statusWithAgentPath = await _client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
            ct);
        Assert.True(statusWithAgentPath.Success, statusWithAgentPath.ErrorMessage);
        RunningSandboxInfo runningInfo = Assert.Single(
            statusWithAgentPath.RunningSandboxes!,
            r => string.Equals(r.SandboxId, sandbox.Id, StringComparison.OrdinalIgnoreCase));
        Assert.Equal(customAgentPath, runningInfo.GuestAgentExecutablePath);
        Assert.Equal(customRailPipeName, runningInfo.GuestRailTrackerPipeName);

        IpcResponse pipeTelemetryResp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.GetSandboxTelemetry,
                SandboxId: sandbox.Id),
            ct);
        Assert.True(pipeTelemetryResp.Success, pipeTelemetryResp.ErrorMessage);
        Assert.NotNull(pipeTelemetryResp.Telemetry);
        Assert.True(pipeTelemetryResp.Telemetry.IsRunning);
        Assert.False(pipeTelemetryResp.Telemetry.CanOfflineScan);

        IpcResponse blockedScanEn = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.RunOfflineDiskScan,
                SandboxId: sandbox.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(blockedScanEn.Success);
        Assert.Contains("offline disk scan", blockedScanEn.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse blockedScanZh = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.RunOfflineDiskScan,
                SandboxId: sandbox.Id,
                ClientLanguage: SandvisorLocalizer.SimplifiedChineseLanguageCode),
            ct);
        Assert.False(blockedScanZh.Success);
        Assert.Contains("离线磁盘扫描", blockedScanZh.ErrorMessage ?? string.Empty, StringComparison.Ordinal);

        IpcResponse stopResp = await _client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.StopSandbox, SandboxId: sandbox.Id),
            ct);
        Assert.True(stopResp.Success, stopResp.ErrorMessage);

        IpcResponse dumpStoppedResp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DumpProcessMemory,
                DumpProcessMemory: new DumpProcessMemoryRequest(sandbox.Id, ProcessId: 4040),
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(dumpStoppedResp.Success);
        Assert.Contains("not currently running", dumpStoppedResp.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task OfflineTelemetryVolumeMappingDedupGpuMmioAndJunctionGuardsEnforced()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        // 1. TryMapGuestPathIntoVolume must accept real mounted VHDX \\?\Volume{GUID}\ roots without doubling backslashes.
        const string VolumeGuidRoot = @"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\";
        string? mappedVolumePath = SandboxTelemetryCoordinator.TryMapGuestPathIntoVolume(
            VolumeGuidRoot,
            @"C:\Users\admin\Downloads\dropped.bin");
        Assert.Equal(
            @"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\Users\admin\Downloads\dropped.bin",
            mappedVolumePath);
        Assert.Null(
            SandboxTelemetryCoordinator.TryMapGuestPathIntoVolume(
                VolumeGuidRoot,
                @"C:\Users\..\..\Windows\System32\cmd.exe"));

        // 2. HcsComputeManager.CreateComputeSystemDocument attaches the read-only GPU driver cache VHDX on SCSI LUN 1
        //    with zero Plan 9 HostDriverStore shares and lets HCS manage Gen 2 UEFI MMIO apertures automatically.
        var hcsComputeManager = new HcsComputeManager();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var disabledGpuProfile = new SandboxProfile(
            Id: "sbx-mmio-check",
            Name: "MMIO Check",
            TemplateId: "tpl-mmio",
            LifecycleMode: LifecycleMode.Ephemeral,
            ActiveVhdxPath: Path.Combine(_tempRoot, "standby-mmio.vhdx"),
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(ProcessorCount: 2, MemoryLimitMb: 4096),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0071E3",
            PinnedOnHome: false,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);

        HcsComputeSystemDocument cpuOnlyDoc = hcsComputeManager.CreateComputeSystemDocument(
            disabledGpuProfile,
            disabledGpuProfile.ActiveVhdxPath);
        Assert.NotNull(cpuOnlyDoc.VirtualMachine.Devices.Scsi);
        Assert.False(cpuOnlyDoc.VirtualMachine.Devices.Scsi["0"].Attachments.ContainsKey("1"));
        Assert.Null(cpuOnlyDoc.VirtualMachine.Devices.Plan9);

        // 2b. WarmStandbyPool uses Option C: read-only SCSI LUN 1 driver cache VHDX + PrepareGpuDrivers before pause,
        //     deferred UpdateGpuRuntimeAsync on claim, tracks GpuMode + HasGpuPv + GpuDriverCacheHash on ActiveVmHandle,
        //     and enforces exact GpuMode + GpuDriverCacheHash matching on claim.
        var syntheticHostGpus = new HostGpuDeviceInfo[]
        {
            new(
                Name: "Synthetic Partitionable GPU",
                DeviceInterfacePath: @"\\?\PCI#VEN_10DE&DEV_2684#0000#{064092b3-625e-43bf-9eb5-dc845897dd59}\GPUPARAV",
                DriverStoreFolderPath: @"C:\Windows\System32\DriverStore\FileRepository\nv_dispig.inf_amd64_test"),
        };

        var seedShare = new HcsPlan9Share(
            Name: "standby-seed",
            AccessName: "LocalSeed",
            Path: _tempRoot,
            Port: SandvisorConstants.Plan9Port,
            Flags: (int)(HcsPlan9ShareFlags.ReadOnly | HcsPlan9ShareFlags.AllowSubPaths));

        SandboxProfile gpuStandbyProfile = WarmStandbyPool.BuildStandbyProfile(
            templateId: "tpl-standby-gpu",
            vhdxPath: disabledGpuProfile.ActiveVhdxPath,
            networkConfig: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            processorCount: 4,
            memoryLimitMb: 4096,
            gpuMode: GpuMode.Default);
        Assert.Equal(GpuMode.Default, gpuStandbyProfile.Gpu.Mode);
        HcsGpuConfiguration? standbyGpuConfig = HcsComputeManager.BuildGpuConfiguration(gpuStandbyProfile.Gpu, syntheticHostGpus);
        Assert.NotNull(standbyGpuConfig);
        Assert.Equal("List", standbyGpuConfig.AssignmentMode);

        const string FakeStandbyCachePath = @"C:\ProgramData\Sandvisor\cache\gpu-drivers-abcdef0123456789.vhdx";
        HcsComputeSystemDocument gpuStandbyDoc = hcsComputeManager.CreateComputeSystemDocument(
            profile: gpuStandbyProfile,
            vhdxPath: gpuStandbyProfile.ActiveVhdxPath,
            plan9Shares: [seedShare],
            gpuDriverCacheVhdxPath: FakeStandbyCachePath);
        Assert.True(gpuStandbyDoc.VirtualMachine.Devices.Scsi!["0"].Attachments.TryGetValue("1", out HcsAttachment? standbyLun1));
        Assert.Equal(FakeStandbyCachePath, standbyLun1.Path);
        Assert.True(standbyLun1.ReadOnly);
        Assert.Single(gpuStandbyDoc.VirtualMachine.Devices.Plan9!.Shares!);

        SandboxProfile cpuStandbyProfile = WarmStandbyPool.BuildStandbyProfile(
            templateId: "tpl-standby-gpu",
            vhdxPath: disabledGpuProfile.ActiveVhdxPath,
            networkConfig: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            processorCount: 4,
            memoryLimitMb: 4096,
            gpuMode: GpuMode.Disabled);
        Assert.Equal(GpuMode.Disabled, cpuStandbyProfile.Gpu.Mode);
        Assert.Null(HcsComputeManager.BuildGpuConfiguration(cpuStandbyProfile.Gpu, syntheticHostGpus));

        HcsComputeSystemDocument cpuStandbyDoc = hcsComputeManager.CreateComputeSystemDocument(
            profile: cpuStandbyProfile,
            vhdxPath: cpuStandbyProfile.ActiveVhdxPath,
            plan9Shares: [seedShare],
            gpuDriverCacheVhdxPath: null);
        Assert.False(cpuStandbyDoc.VirtualMachine.Devices.Scsi!["0"].Attachments.ContainsKey("1"));
        Assert.Single(cpuStandbyDoc.VirtualMachine.Devices.Plan9!.Shares!);

        using var standbyDummyHandle = new SafeHcsSystemHandle();
        var gpuStandbyHandle = new ActiveVmHandle(
            computeSystemId: Guid.NewGuid().ToString("D"),
            runtimeVmId: Guid.NewGuid(),
            systemHandle: standbyDummyHandle,
            templateId: "tpl-standby-gpu",
            templateName: "GPU Standby Template",
            baseImageId: "base-standby",
            guestUsername: SandvisorConstants.DefaultGuestUsername,
            protectedPasswordBase64: string.Empty,
            ephemeralVhdxPath: disabledGpuProfile.ActiveVhdxPath,
            vmgsPath: Path.ChangeExtension(disabledGpuProfile.ActiveVhdxPath, ".vmgs"),
            networkEndpoint: null,
            networkMode: NetworkIsolationMode.InternetOnly,
            seedPlan9Share: seedShare,
            bootedAtUtc: now,
            guestAgentReady: true,
            templateVhdxPath: disabledGpuProfile.ActiveVhdxPath,
            gpuMode: GpuMode.Default,
            hasGpuPv: true,
            gpuDriverCacheHash: "abcdef0123456789",
            gpuDriverDiffVhdxPath: FakeStandbyCachePath,
            targetHostGpus: syntheticHostGpus);

        Assert.Equal(GpuMode.Default, gpuStandbyHandle.GpuMode);
        Assert.True(gpuStandbyHandle.HasGpuPv);
        Assert.True(WarmStandbyPool.IsStandbyConfigurationMatch(
            gpuStandbyHandle,
            "tpl-standby-gpu",
            NetworkIsolationMode.InternetOnly,
            GpuMode.Default,
            expectedGpuDriverCacheHash: "abcdef0123456789"));
        Assert.False(WarmStandbyPool.IsStandbyConfigurationMatch(
            gpuStandbyHandle,
            "tpl-standby-gpu",
            NetworkIsolationMode.InternetOnly,
            GpuMode.Default,
            expectedGpuDriverCacheHash: "9999999999999999"));
        Assert.False(WarmStandbyPool.IsStandbyConfigurationMatch(
            gpuStandbyHandle,
            "tpl-standby-gpu",
            NetworkIsolationMode.InternetOnly,
            GpuMode.Disabled));
        Assert.False(WarmStandbyPool.IsStandbyConfigurationMatch(
            gpuStandbyHandle,
            "tpl-standby-gpu",
            NetworkIsolationMode.AirGapped,
            GpuMode.Default,
            expectedGpuDriverCacheHash: "abcdef0123456789"));

        // 2c. BuildWatchLaunchPaths excludes explorer.exe, and collects delivered files, extra & profile mounts, and guestDropFolder.
        List<string> watchPaths = SandboxRuntimeCoordinator.BuildWatchLaunchPaths(
            new GuestLaunchDescriptor(
                ExecutablePath: @"C:\Windows\explorer.exe",
                FilePath: @"C:\Users\admin\Desktop\sample.pdf"),
            [
                new SandboxRuntimeCoordinator.PlannedSingleCopyFile(@"C:\host\sample.pdf", @"C:\Users\admin\Desktop\sample.pdf"),
                new SandboxRuntimeCoordinator.PlannedSingleCopyFile(@"C:\host\tool.exe", @"C:\Users\admin\Downloads\tool.exe"),
            ],
            [
                new SandboxRuntimeCoordinator.PlannedShareMount(
                    RuleId: null,
                    Share: seedShare,
                    GuestMountPoint: @"C:\Users\admin\Desktop\Incoming",
                    ReadOnly: true,
                    AddAtRuntime: false,
                    IsExtraShare: true),
                new SandboxRuntimeCoordinator.PlannedShareMount(
                    RuleId: "sf-profile",
                    Share: seedShare,
                    GuestMountPoint: @"C:\Shared\ProfileDocs",
                    ReadOnly: true,
                    AddAtRuntime: false,
                    IsExtraShare: false),
            ],
            guestDropFolder: @"C:\Users\admin\Desktop");
        Assert.DoesNotContain(watchPaths, p => p.Contains("explorer.exe", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(@"C:\Users\admin\Desktop\sample.pdf", watchPaths);
        Assert.Contains(@"C:\Users\admin\Downloads\tool.exe", watchPaths);
        Assert.Contains(@"C:\Users\admin\Desktop\Incoming", watchPaths);
        Assert.Contains(@"C:\Shared\ProfileDocs", watchPaths);
        Assert.Contains(@"C:\Users\admin\Desktop", watchPaths);
        Assert.Equal(5, watchPaths.Count);

        // 3. MergeGuestBatch deduplicates overlapping and replayed sequence numbers across Files, Registry, and Network.
        BaseImageRecord baseImage = await SeedBaseImageAsync("base-reg-01", "Win11 Regression Base", ct);
        SoftwareTemplateRecord template = await CreateTemplateViaPipeAsync("Regression Template", baseImage.Id, ct);
        SandboxProfile sandbox = await CreatePersistentSandboxViaPipeAsync(
            "sbx-reg-01",
            "Regression Box",
            template.Id,
            ct);

        string activeRoot = Path.Combine(_tempRoot, "junction-active");
        string outsideHostDir = Path.Combine(_tempRoot, "outside-host-secret");
        Directory.CreateDirectory(Path.Combine(activeRoot, "Users", "admin", "Desktop"));
        Directory.CreateDirectory(Path.Combine(activeRoot, "Users", "admin", "Documents"));
        Directory.CreateDirectory(outsideHostDir);

        using var hcnNetworkManager = new HcnNetworkManager();
        await using var warmStandbyPool = new WarmStandbyPool(
            _configStore,
            hcsComputeManager,
            hcnNetworkManager,
            _vhdxManager);
        var guestControlClient = new GuestControlClient();
        var runtimeCoordinator = new SandboxRuntimeCoordinator(
            _configStore,
            hcsComputeManager,
            hcnNetworkManager,
            _vhdxManager,
            warmStandbyPool,
            guestControlClient,
            NullLogger.Instance);
        using var telemetryCoordinator = new SandboxTelemetryCoordinator(
            _configStore,
            guestControlClient,
            runtimeCoordinator,
            new VhdxOfflineDiffer(),
            openOfflineVolumeAsync: (_, _) => Task.FromResult<IOfflineVolumeMount>(new DirectoryVolumeMount(activeRoot)));

        var firstBatch = new GuestTelemetryBatch(
            LastSequence: 10,
            Processes: [],
            Files:
            [
                new TelemetryFileEvent(3, now, "Created", @"C:\Users\admin\Desktop\a.bin", "app.exe", 1001, 10, null, true),
            ],
            Registry:
            [
                new TelemetryRegistryEvent(5, now, "SetValue", @"HKCU\Environment", "A", "1", "app.exe", 1001),
            ],
            Network:
            [
                new TelemetryNetworkEvent(8, now, "TCP", "93.184.216.34", "example.com", 443, "app.exe", 1001),
            ]);

        var overlappingBatch = new GuestTelemetryBatch(
            LastSequence: 12,
            Processes: [],
            Files:
            [
                new TelemetryFileEvent(3, now, "Created", @"C:\Users\admin\Desktop\a.bin", "app.exe", 1001, 10, null, true),
                new TelemetryFileEvent(11, now.AddSeconds(1), "Created", @"C:\Users\admin\Desktop\b.bin", "app.exe", 1001, 20, null, true),
            ],
            Registry:
            [
                new TelemetryRegistryEvent(5, now, "SetValue", @"HKCU\Environment", "A", "1", "app.exe", 1001),
                new TelemetryRegistryEvent(12, now.AddSeconds(1), "SetValue", @"HKCU\Environment", "B", "2", "app.exe", 1001),
            ],
            Network:
            [
                new TelemetryNetworkEvent(8, now, "TCP", "93.184.216.34", "example.com", 443, "app.exe", 1001),
            ]);

        telemetryCoordinator.MergeGuestBatch(sandbox.Id, sandbox.Name, firstBatch);
        telemetryCoordinator.MergeGuestBatch(sandbox.Id, sandbox.Name, overlappingBatch);
        telemetryCoordinator.MergeGuestBatch(sandbox.Id, sandbox.Name, firstBatch);

        var caller = new CallerIdentityInfo(Environment.ProcessId, PipeSecurityHelper.GetCurrentUserSid());
        IpcResponse dedupSnapshotResp = await telemetryCoordinator.HandleGetSandboxTelemetryAsync(
            "dedup-1",
            sandbox.Id,
            afterSequence: null,
            caller,
            ct);
        Assert.True(dedupSnapshotResp.Success, dedupSnapshotResp.ErrorMessage);
        Assert.NotNull(dedupSnapshotResp.Telemetry);
        Assert.Equal(2, dedupSnapshotResp.Telemetry.Files.Count);
        Assert.Equal(2, dedupSnapshotResp.Telemetry.Registry.Count);
        Assert.Single(dedupSnapshotResp.Telemetry.Network);

        // 4. Real NTFS junctions pointing outside the sandbox root must be rejected by both VhdxOfflineDiffer
        //    and SandboxTelemetryCoordinator.HandleExtractArtifactsAsync.
        string legitFilePath = Path.Combine(activeRoot, "Users", "admin", "Desktop", "legit.bin");
        byte[] legitBytes = "LEGIT_SANDBOX_ARTIFACT"u8.ToArray();
        await File.WriteAllBytesAsync(legitFilePath, legitBytes, ct);

        string outsideSecretPath = Path.Combine(outsideHostDir, "host-secret.txt");
        await File.WriteAllTextAsync(outsideSecretPath, "HOST_SECRET_MUST_NOT_BE_EXTRACTED", ct);
        TestHiveWriter.CreateNtUserHive(
            Path.Combine(outsideHostDir, "NTUSER.DAT"),
            runValues: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["HostSecretPersistence"] = @"C:\outside\evil.exe",
            },
            environmentValues: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase));

        string fileJunctionPath = Path.Combine(activeRoot, "Users", "admin", "Documents", "escaped-dir");
        string userJunctionPath = Path.Combine(activeRoot, "Users", "escapeduser");
        CreateNtfsJunction(fileJunctionPath, outsideHostDir);
        CreateNtfsJunction(userJunctionPath, outsideHostDir);

        try
        {
            Assert.False(VhdxOfflineDiffer.ContainsReparsePointInRelativePath(activeRoot, @"Users\admin\Desktop\legit.bin"));
            Assert.True(VhdxOfflineDiffer.ContainsReparsePointInRelativePath(activeRoot, @"Users\admin\Documents\escaped-dir\host-secret.txt"));
            Assert.True(VhdxOfflineDiffer.ContainsReparsePointInRelativePath(activeRoot, @"Users\escapeduser\NTUSER.DAT"));

            OfflineDiffResult junctionDiff = VhdxOfflineDiffer.DiffDirectories(
                templateRootDir: null,
                activeRootDir: activeRoot,
                createdAfterUtc: now.AddMinutes(-5),
                cancellationToken: ct);

            Assert.Contains(
                junctionDiff.Files,
                f => string.Equals(f.Path, @"C:\Users\admin\Desktop\legit.bin", StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(
                junctionDiff.Files,
                f => f.Path.Contains("host-secret.txt", StringComparison.OrdinalIgnoreCase));

            string blockedOnlyZipPath = Path.Combine(_tempRoot, "junction-blocked-only.zip");
            IpcResponse blockedExtractResp = await telemetryCoordinator.HandleExtractArtifactsAsync(
                "junc-1",
                new ExtractArtifactsRequest(
                    SandboxId: sandbox.Id,
                    GuestPaths: [@"C:\Users\admin\Documents\escaped-dir\host-secret.txt"],
                    OutputZipPath: blockedOnlyZipPath),
                caller,
                ct);
            Assert.False(blockedExtractResp.Success);
            Assert.False(File.Exists(blockedOnlyZipPath));

            string mixedZipPath = Path.Combine(_tempRoot, "junction-mixed.zip");
            IpcResponse mixedExtractResp = await telemetryCoordinator.HandleExtractArtifactsAsync(
                "junc-2",
                new ExtractArtifactsRequest(
                    SandboxId: sandbox.Id,
                    GuestPaths:
                    [
                        @"C:\Users\admin\Desktop\legit.bin",
                        @"C:\Users\admin\Documents\escaped-dir\host-secret.txt",
                    ],
                    OutputZipPath: mixedZipPath),
                caller,
                ct);
            Assert.True(mixedExtractResp.Success, mixedExtractResp.ErrorMessage);
            Assert.True(File.Exists(mixedZipPath));

            using ZipArchive mixedZip = ZipFile.OpenRead(mixedZipPath);
            ZipArchiveEntry onlyArtifact = Assert.Single(
                mixedZip.Entries,
                e => e.FullName.StartsWith("files/", StringComparison.Ordinal));
            Assert.EndsWith("_legit.bin.artifact", onlyArtifact.FullName, StringComparison.OrdinalIgnoreCase);

            string mixedManifest = await ReadZipEntryTextAsync(mixedZip, "manifest.txt", ct);
            Assert.Contains("host-secret.txt", mixedManifest, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("Blocked reparse point", mixedManifest, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            TryDeleteJunction(fileJunctionPath);
            TryDeleteJunction(userJunctionPath);
        }
    }

    [Fact]
    public async Task GpuPvResolutionDegradesCleanlyOnZeroGpuHostsAndCoordinatorOwnsTelemetryState()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        var hcsComputeManager = new HcsComputeManager();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        string testVhdxPath = Path.Combine(_tempRoot, "gpu-resolution-test.vhdx");

        var seedShare = new HcsPlan9Share(
            Name: "standby-seed",
            AccessName: "LocalSeed",
            Path: _tempRoot,
            Port: SandvisorConstants.Plan9Port,
            Flags: (int)(HcsPlan9ShareFlags.ReadOnly | HcsPlan9ShareFlags.AllowSubPaths));

        // 1. On a 0-GPU host (empty list or null), GpuMode.Default / SpecificDevice / MirrorAll degrade cleanly
        //    to Disabled with no SCSI LUN 1 driver cache VHDX, zero Plan 9 HostDriverStore shares, and CanSaveVmState=true.
        IReadOnlyList<HostGpuDeviceInfo>?[] zeroGpuInputs = [[], null];
        const string ExplicitGpuPath = @"\\?\PCI#VEN_10DE&DEV_2684#0000#{064092b3-625e-43bf-9eb5-dc845897dd59}\GPUPARAV";
        GpuSettings[] requestedGpuVariants =
        [
            new(GpuMode.Default),
            new(GpuMode.SpecificDevice, DeviceInterfacePath: ExplicitGpuPath),
            new(GpuMode.SpecificDevice, DeviceInterfacePath: null),
            new(GpuMode.MirrorAll),
        ];

        for (int g = 0; g < zeroGpuInputs.Length; g++)
        {
            IReadOnlyList<HostGpuDeviceInfo>? noHostGpus = zeroGpuInputs[g];
            for (int r = 0; r < requestedGpuVariants.Length; r++)
            {
                (GpuSettings effectiveGpu, IReadOnlyList<HostGpuDeviceInfo>? effectiveHostGpus, bool hasGpuPv) =
                    SandboxRuntimeCoordinator.ResolveEffectiveGpuSettings(requestedGpuVariants[r], noHostGpus);

                Assert.Equal(GpuMode.Disabled, effectiveGpu.Mode);
                Assert.Null(effectiveHostGpus);
                Assert.False(hasGpuPv);

                // Warm Standby profile with degraded GPU attaches no SCSI LUN 1 driver cache VHDX.
                SandboxProfile standbyProfile = WarmStandbyPool.BuildStandbyProfile(
                    templateId: "tpl-zero-gpu",
                    vhdxPath: testVhdxPath,
                    networkConfig: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
                    processorCount: 4,
                    memoryLimitMb: 4096,
                    gpuMode: effectiveGpu.Mode) with
                {
                    Gpu = effectiveGpu,
                };

                HcsComputeSystemDocument standbyDoc = hcsComputeManager.CreateComputeSystemDocument(
                    profile: standbyProfile,
                    vhdxPath: testVhdxPath,
                    plan9Shares: [seedShare],
                    gpuDriverCacheVhdxPath: null);
                Assert.False(standbyDoc.VirtualMachine.Devices.Scsi!["0"].Attachments.ContainsKey("1"));
                Assert.Single(standbyDoc.VirtualMachine.Devices.Plan9!.Shares!);

                // Cold Boot persistent profile without Plan 9 folders preserves CanSaveVmState=true when degraded.
                var persistentProfile = new SandboxProfile(
                    Id: "sbx-zero-gpu-persist",
                    Name: "Zero GPU Persistent",
                    TemplateId: "tpl-zero-gpu",
                    LifecycleMode: LifecycleMode.Persistent,
                    ActiveVhdxPath: testVhdxPath,
                    SavedStateFilePath: null,
                    Resources: new ResourceQuotaSettings(ProcessorCount: 2, MemoryLimitMb: 2048),
                    Gpu: requestedGpuVariants[r],
                    Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
                    Redirection: new DeviceRedirectionSettings(),
                    SharedFolders: [],
                    Snapshots: [],
                    BorderAccentHex: "#0071E3",
                    PinnedOnHome: false,
                    CreatedAtUtc: now,
                    LastUsedAtUtc: now);

                SandboxProfile effectivePersistentProfile = persistentProfile with { Gpu = effectiveGpu };
                HcsComputeSystemDocument coldDoc = hcsComputeManager.CreateComputeSystemDocument(
                    profile: effectivePersistentProfile,
                    vhdxPath: testVhdxPath,
                    gpuDriverCacheVhdxPath: null);
                Assert.Null(coldDoc.VirtualMachine.Devices.Plan9);
                Assert.False(coldDoc.VirtualMachine.Devices.Scsi!["0"].Attachments.ContainsKey("1"));
                Assert.True(HcsComputeManager.CanSaveVmState(effectivePersistentProfile));
            }
        }

        // Warm standby ActiveVmHandle tracks requested GpuMode=Default with HasGpuPv=false so claim & reconcile match without churn.
        using var zeroGpuDummyHandle = new SafeHcsSystemHandle();
        var degradedStandbyHandle = new ActiveVmHandle(
            computeSystemId: Guid.NewGuid().ToString("D"),
            runtimeVmId: Guid.NewGuid(),
            systemHandle: zeroGpuDummyHandle,
            templateId: "tpl-zero-gpu",
            templateName: "Zero GPU Template",
            baseImageId: "base-zero-gpu",
            guestUsername: SandvisorConstants.DefaultGuestUsername,
            protectedPasswordBase64: string.Empty,
            ephemeralVhdxPath: testVhdxPath,
            vmgsPath: Path.ChangeExtension(testVhdxPath, ".vmgs"),
            networkEndpoint: null,
            networkMode: NetworkIsolationMode.InternetOnly,
            seedPlan9Share: seedShare,
            bootedAtUtc: now,
            guestAgentReady: true,
            templateVhdxPath: testVhdxPath,
            gpuMode: GpuMode.Default,
            hasGpuPv: false);
        Assert.Equal(GpuMode.Default, degradedStandbyHandle.GpuMode);
        Assert.False(degradedStandbyHandle.HasGpuPv);
        Assert.True(WarmStandbyPool.IsStandbyConfigurationMatch(
            degradedStandbyHandle,
            "tpl-zero-gpu",
            NetworkIsolationMode.InternetOnly,
            GpuMode.Default));
        Assert.False(WarmStandbyPool.IsStandbyConfigurationMatch(
            degradedStandbyHandle,
            "tpl-zero-gpu",
            NetworkIsolationMode.InternetOnly,
            GpuMode.Disabled));

        // 2. When a partitionable host GPU is present, Default and SpecificDevice resolve to AssignmentMode="List"
        //    with the canonical GPUPARAV interface path, while missing SpecificDevice paths degrade cleanly.
        HostGpuDeviceInfo[] syntheticHostGpus =
        [
            new(
                Name: "Synthetic Partitionable GPU",
                DeviceInterfacePath: ExplicitGpuPath,
                DriverStoreFolderPath: @"C:\Windows\System32\DriverStore\FileRepository\nv_dispig.inf_amd64_test"),
        ];

        (GpuSettings defaultGpu, IReadOnlyList<HostGpuDeviceInfo>? defaultHostGpus, bool defaultHasGpuPv) =
            SandboxRuntimeCoordinator.ResolveEffectiveGpuSettings(
                new GpuSettings(GpuMode.Default),
                syntheticHostGpus);
        Assert.Equal(GpuMode.Default, defaultGpu.Mode);
        Assert.NotNull(defaultHostGpus);
        Assert.Single(defaultHostGpus);
        Assert.True(defaultHasGpuPv);

        HcsGpuConfiguration? defaultHcsGpu = HcsComputeManager.BuildGpuConfiguration(defaultGpu, defaultHostGpus);
        Assert.NotNull(defaultHcsGpu);
        Assert.Equal("List", defaultHcsGpu.AssignmentMode);
        Assert.Equal((ushort)0xFFFF, defaultHcsGpu.AssignmentRequest![ExplicitGpuPath]);

        SandboxProfile activeGpuStandbyProfile = WarmStandbyPool.BuildStandbyProfile(
            templateId: "tpl-with-gpu",
            vhdxPath: testVhdxPath,
            networkConfig: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            processorCount: 4,
            memoryLimitMb: 4096,
            gpuMode: defaultGpu.Mode) with
        {
            Gpu = defaultGpu,
        };
        Assert.False(HcsComputeManager.CanSaveVmState(activeGpuStandbyProfile));

        (GpuSettings specificGpu, IReadOnlyList<HostGpuDeviceInfo>? specificHostGpus, bool specificHasGpuPv) =
            SandboxRuntimeCoordinator.ResolveEffectiveGpuSettings(
                new GpuSettings(GpuMode.SpecificDevice, DeviceInterfacePath: ExplicitGpuPath),
                syntheticHostGpus);
        Assert.Equal(GpuMode.SpecificDevice, specificGpu.Mode);
        Assert.Equal(ExplicitGpuPath, specificGpu.DeviceInterfacePath);
        Assert.NotNull(specificHostGpus);
        Assert.Single(specificHostGpus);
        Assert.True(specificHasGpuPv);

        HcsGpuConfiguration? specificHcsGpu = HcsComputeManager.BuildGpuConfiguration(specificGpu, specificHostGpus);
        Assert.NotNull(specificHcsGpu);
        Assert.Equal("List", specificHcsGpu.AssignmentMode);

        // Stale unplugged SpecificDevice path degrades cleanly rather than passing an invalid interface to HCS.
        (GpuSettings staleGpu, IReadOnlyList<HostGpuDeviceInfo>? staleHostGpus, bool staleHasGpuPv) =
            SandboxRuntimeCoordinator.ResolveEffectiveGpuSettings(
                new GpuSettings(GpuMode.SpecificDevice, DeviceInterfacePath: @"\\?\PCI#VEN_9999&DEV_0000#{064092b3-625e-43bf-9eb5-dc845897dd59}\GPUPARAV"),
                syntheticHostGpus);
        Assert.Equal(GpuMode.Disabled, staleGpu.Mode);
        Assert.Null(staleHostGpus);
        Assert.False(staleHasGpuPv);

        (GpuSettings disabledGpu, IReadOnlyList<HostGpuDeviceInfo>? disabledHostGpus, bool disabledHasGpuPv) =
            SandboxRuntimeCoordinator.ResolveEffectiveGpuSettings(
                new GpuSettings(GpuMode.Disabled),
                syntheticHostGpus);
        Assert.Equal(GpuMode.Disabled, disabledGpu.Mode);
        Assert.Null(disabledHostGpus);
        Assert.False(disabledHasGpuPv);

        // 3. Per-sandbox telemetry state lives on ActiveSandboxSession.IsTelemetryEnabled (global toggle is default for new sandboxes only),
        //    and WarmStandbyPool.ReconcileAsync serializes state reads under _gate.
        using var hcnNetworkManager = new HcnNetworkManager();
        await using var warmStandbyPool = new WarmStandbyPool(
            _configStore,
            hcsComputeManager,
            hcnNetworkManager,
            _vhdxManager);
        var guestControlClient = new GuestControlClient();
        var runtimeCoordinator = new SandboxRuntimeCoordinator(
            _configStore,
            hcsComputeManager,
            hcnNetworkManager,
            _vhdxManager,
            warmStandbyPool,
            guestControlClient,
            NullLogger.Instance);

        ActiveSandboxSession syntheticSession = CreateSyntheticRunningSession(
            sandboxId: "sbx-telemetry-toggle",
            name: "Telemetry Toggle Test",
            templateId: "tpl-01",
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: testVhdxPath,
            network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            borderAccentHex: "#0066CC",
            ownerSid: PipeSecurityHelper.GetCurrentUserSid(),
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false);
        Assert.True(syntheticSession.IsTelemetryEnabled);
        syntheticSession.IsTelemetryEnabled = false;
        Assert.False(syntheticSession.IsTelemetryEnabled);

        // Delivered drop paths track multi-file hot-drop files to prevent repeated same-name collisions.
        syntheticSession.RecordDeliveredDropPath(@"C:\Users\admin\Downloads\setup.exe");
        syntheticSession.RecordDeliveredDropPath(@"C:\Users\admin\Downloads\readme.txt");
        IReadOnlyList<string> delivered = syntheticSession.GetDeliveredDropPathsSnapshot();
        Assert.Contains(@"C:\Users\admin\Downloads\setup.exe", delivered);
        Assert.Contains(@"C:\Users\admin\Downloads\readme.txt", delivered);

        // Verify WarmStandbyPool.ReconcileAsync reflects serialized config updates cleanly without GetStatusAsync clobbering.
        SandvisorGlobalSettings initialSettings = await _configStore.GetSettingsAsync(ct);
        await _configStore.UpdateSettingsAsync(initialSettings with { EnableWarmStandby = true }, ct);
        await warmStandbyPool.ReconcileAsync(ct);
        Assert.True(warmStandbyPool.GetStatus().Enabled);

        await _configStore.UpdateSettingsAsync(initialSettings with { EnableWarmStandby = false }, ct);
        await Task.WhenAll(
            warmStandbyPool.ReconcileAsync(ct),
            warmStandbyPool.ReconcileAsync(ct),
            warmStandbyPool.GetStatusAsync(ct));

        WarmStandbyStatus disabledStatus = await warmStandbyPool.GetStatusAsync(ct);
        Assert.False(disabledStatus.Enabled);
        Assert.False(disabledStatus.Ready);
        Assert.False(disabledStatus.IsPreparing);
        Assert.Null(disabledStatus.LastError);
        Assert.False(warmStandbyPool.GetStatus().Enabled);
    }

    [Fact]
    public async Task GpuSessionAttachmentVhdxAndWarmStandbyFailureRecoveryWorkEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        _configStore.EnsureDirectoryStructure();

        // 1. Real virtdisk.dll verification: two concurrent VMs get distinct ephemeral LUN 1 differencing
        //    VHDX files whose parent chains both resolve to the single immutable read-only GPU driver cache VHDX.
        var vhdxManager = new VhdxManager();
        var cacheManager = new GpuDriverCacheManager(_configStore.CacheDirectory, vhdxManager);
        string sharedCacheVhdx = GpuDriverCacheManager.GetCacheVhdxPath(_configStore.CacheDirectory, "0123456789abcdef");

        vhdxManager.CreateDynamicBaseVhdx(sharedCacheVhdx, maxSizeBytes: 64UL * 1024 * 1024);
        vhdxManager.SetReadOnlyLock(sharedCacheVhdx, readOnly: true);

        Guid vm1Guid = Guid.NewGuid();
        Guid vm2Guid = Guid.NewGuid();
        string vm1Lun1Diff = cacheManager.CreateSessionAttachmentVhdx(sharedCacheVhdx, _configStore.EphemeralDirectory, vm1Guid);
        string vm2Lun1Diff = cacheManager.CreateSessionAttachmentVhdx(sharedCacheVhdx, _configStore.EphemeralDirectory, vm2Guid);

        try
        {
            Assert.NotEqual(vm1Lun1Diff, vm2Lun1Diff, StringComparer.OrdinalIgnoreCase);
            Assert.True(File.Exists(vm1Lun1Diff));
            Assert.True(File.Exists(vm2Lun1Diff));
            Assert.StartsWith(
                GpuDriverCacheManager.SessionAttachmentFilePrefix,
                Path.GetFileName(vm1Lun1Diff),
                StringComparison.OrdinalIgnoreCase);
            Assert.StartsWith(
                GpuDriverCacheManager.SessionAttachmentFilePrefix,
                Path.GetFileName(vm2Lun1Diff),
                StringComparison.OrdinalIgnoreCase);

            IReadOnlyList<string> vm1Chain = vhdxManager.ResolveParentChain(vm1Lun1Diff);
            IReadOnlyList<string> vm2Chain = vhdxManager.ResolveParentChain(vm2Lun1Diff);
            Assert.Equal(2, vm1Chain.Count);
            Assert.Equal(2, vm2Chain.Count);
            Assert.Equal(Path.GetFullPath(sharedCacheVhdx), Path.GetFullPath(vm1Chain[1]), StringComparer.OrdinalIgnoreCase);
            Assert.Equal(Path.GetFullPath(sharedCacheVhdx), Path.GetFullPath(vm2Chain[1]), StringComparer.OrdinalIgnoreCase);
        }
        finally
        {
            HostEnvironmentService.TryDeleteDiskBestEffort(vhdxManager, vm1Lun1Diff);
            HostEnvironmentService.TryDeleteDiskBestEffort(vhdxManager, vm2Lun1Diff);
            vhdxManager.SetReadOnlyLock(sharedCacheVhdx, readOnly: false);
            HostEnvironmentService.TryDeleteDiskBestEffort(vhdxManager, sharedCacheVhdx);
        }

        // 2. Real WarmStandbyPool failure tracking & bounded automatic retry:
        //    Seed a compatible sealed template pointing at a non-VHDX file so ReplenishCoreAsync fails
        //    deterministically inside CreateDifferencingVhdx without touching live HCS/HCN host state.
        BaseImageRecord baseImage = await SeedBaseImageAsync("base-standby-fail", "Win11 Standby Fail Base", ct);
        string invalidTemplateVhdx = Path.Combine(_configStore.TemplatesDirectory, "tpl-standby-fail.vhdx");
        await File.WriteAllTextAsync(invalidTemplateVhdx, "not-a-valid-vhdx", ct);

        DateTimeOffset now = DateTimeOffset.UtcNow;
        var failingTemplate = new SoftwareTemplateRecord(
            Id: "tpl-standby-fail",
            Name: "Failing Template",
            Description: "Triggers deterministic standby replenish failure",
            BaseImageId: baseImage.Id,
            VhdxPath: invalidTemplateVhdx,
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        await _configStore.UpsertTemplateAsync(failingTemplate, ct);
        SandvisorGlobalSettings settings = await _configStore.GetSettingsAsync(ct);
        await _configStore.UpdateSettingsAsync(
            settings with
            {
                EnableWarmStandby = true,
                DefaultTemplateId = failingTemplate.Id,
                DefaultNetworkMode = NetworkIsolationMode.AirGapped,
                DefaultGpuMode = GpuMode.Disabled,
            },
            ct);

        var activityLog = new ActivityLogStore();
        await using var warmStandbyPool = new WarmStandbyPool(
            _configStore,
            new HcsComputeManager(),
            new HcnNetworkManager(),
            vhdxManager);
        warmStandbyPool.AttachActivityLog(activityLog);
        warmStandbyPool.RetryBackoffDelays =
        [
            TimeSpan.FromMilliseconds(25),
            TimeSpan.FromMilliseconds(25),
        ];

        await warmStandbyPool.ReconcileAsync(ct);

        // Wait for initial attempt + 2 bounded retries (3 total StandbyFailed records) and verify retries stop.
        DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(5);
        int failedCount = 0;
        while (DateTimeOffset.UtcNow < deadline)
        {
            IReadOnlyList<ActivityLogEntry> entries = activityLog.GetSnapshot();
            failedCount = entries.Count(static e => string.Equals(e.TitleKey, "Activity.StandbyFailed", StringComparison.Ordinal));
            WarmStandbyStatus probe = warmStandbyPool.GetStatus();
            if (failedCount >= 3 && !probe.IsPreparing && !string.IsNullOrWhiteSpace(probe.LastError))
            {
                break;
            }

            await Task.Delay(25, ct);
        }

        // Wait one extra backoff interval to prove retries stay bounded (do not keep spinning).
        await Task.Delay(100, ct);
        int settledFailedCount = activityLog
            .GetSnapshot()
            .Count(static e => string.Equals(e.TitleKey, "Activity.StandbyFailed", StringComparison.Ordinal));
        Assert.Equal(3, settledFailedCount);

        WarmStandbyStatus failedSync = warmStandbyPool.GetStatus();
        WarmStandbyStatus failedAsync = await warmStandbyPool.GetStatusAsync(ct);
        Assert.True(failedSync.Enabled);
        Assert.False(failedSync.Ready);
        Assert.False(failedSync.IsPreparing);
        Assert.False(string.IsNullOrWhiteSpace(failedSync.LastError));
        Assert.True(failedAsync.Enabled);
        Assert.False(failedAsync.Ready);
        Assert.False(failedAsync.IsPreparing);
        Assert.Equal(failedSync.LastError, failedAsync.LastError);
        Assert.True(warmStandbyPool.NeedsRecovery());

        // Invalidating an unrelated template must NOT wipe out the default template's failed status.
        await warmStandbyPool.InvalidateTemplateAsync("tpl-unrelated-template", ct);
        WarmStandbyStatus afterUnrelatedInvalidate = warmStandbyPool.GetStatus();
        Assert.Equal(failedSync.LastError, afterUnrelatedInvalidate.LastError);
        Assert.True(warmStandbyPool.NeedsRecovery());

        // Invalidating the failed template clears LastError cleanly.
        await warmStandbyPool.InvalidateTemplateAsync(failingTemplate.Id, ct);
        WarmStandbyStatus afterMatchingInvalidate = warmStandbyPool.GetStatus();
        Assert.Null(afterMatchingInvalidate.LastError);

        // Re-trigger once so LastError is populated again, then verify disabling WarmStandby clears LastError and NeedsRecovery.
        warmStandbyPool.RetryBackoffDelays = [];
        await warmStandbyPool.ReconcileAsync(ct);
        DateTimeOffset retriggerDeadline = DateTimeOffset.UtcNow.AddSeconds(5);
        while (DateTimeOffset.UtcNow < retriggerDeadline)
        {
            WarmStandbyStatus probe = warmStandbyPool.GetStatus();
            if (!probe.IsPreparing && !string.IsNullOrWhiteSpace(probe.LastError))
            {
                break;
            }

            await Task.Delay(25, ct);
        }

        Assert.False(string.IsNullOrWhiteSpace(warmStandbyPool.GetStatus().LastError));
        await _configStore.UpdateSettingsAsync(settings with { EnableWarmStandby = false }, ct);
        await warmStandbyPool.ReconcileAsync(ct);

        WarmStandbyStatus clearedStatus = await warmStandbyPool.GetStatusAsync(ct);
        Assert.False(clearedStatus.Enabled);
        Assert.False(clearedStatus.Ready);
        Assert.False(clearedStatus.IsPreparing);
        Assert.Null(clearedStatus.LastError);
        Assert.False(warmStandbyPool.NeedsRecovery());
    }

    [Fact]
    public async Task SqliteTelemetryWalPaginationQuotaEvictionIconsAndPerSandboxLiveMonitoringWorkEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        BaseImageRecord baseImage = await SeedBaseImageAsync("base-r3-sqlite", "Win11 R3 Base", ct);
        SoftwareTemplateRecord template = await CreateTemplateViaPipeAsync("R3 Template", baseImage.Id, ct);
        SandboxProfile sandbox = await CreatePersistentSandboxViaPipeAsync(
            "sbx-r3-sqlite",
            "SQLite Telemetry Box",
            template.Id,
            ct);

        // 1. Direct real SQLite WAL persistence, DFS process tree + icons, multi-page LocateItemKey,
        //    artifacts-only offline scan merge, rolling quota eviction, and DB cleanup.
        string dbPath = SandboxTelemetryDatabase.GetDatabasePath(_configStore.DataRootPath, sandbox.Id);
        DateTimeOffset t0 = DateTimeOffset.UtcNow.AddMinutes(-3);
        const string fakePngBase64 =
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";

        List<TelemetryFileEvent> files = new(130);
        for (int i = 1; i <= 130; i++)
        {
            files.Add(new TelemetryFileEvent(
                Sequence: i,
                TimestampUtc: t0.AddSeconds(i),
                Action: i == 120 ? "Created" : "Modified",
                Path: i == 120
                    ? @"C:\Users\admin\Downloads\target_payload.exe"
                    : $@"C:\Users\admin\AppData\Local\Temp\trace-{i:000}.log",
                ProcessName: i == 120 ? "child.exe" : "root.exe",
                ProcessId: i == 120 ? 2002 : 1001,
                SizeBytes: i == 120 ? 4096 : 128 * i,
                Sha256: i == 120 ? "aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222" : null,
                CanExtract: i == 120,
                Source: TelemetrySource.LiveKernel));
        }

        List<TelemetryRegistryEvent> regs = new(60);
        for (int i = 1; i <= 60; i++)
        {
            regs.Add(new TelemetryRegistryEvent(
                Sequence: 200 + i,
                TimestampUtc: t0.AddSeconds(i),
                Action: "SetValue",
                KeyPath: i == 55 ? @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run" : $@"HKCU\Software\Test\K{i:00}",
                ValueName: i == 55 ? "PersistEntry" : $"Val{i:00}",
                ValueData: new string('X', 256),
                ProcessName: "child.exe",
                ProcessId: 2002,
                IsPersistence: i == 55,
                Source: TelemetrySource.LiveKernel));
        }

        List<TelemetryNetworkEvent> nets = new(60);
        for (int i = 1; i <= 60; i++)
        {
            nets.Add(new TelemetryNetworkEvent(
                Sequence: 300 + i,
                TimestampUtc: t0.AddSeconds(i),
                Protocol: "TCP",
                RemoteEndpoint: $"203.0.113.{(i % 200) + 1}",
                DomainName: $"host-{i:00}.example.net",
                RemotePort: (ushort)(i == 52 ? 445 : 443),
                ProcessName: "child.exe",
                ProcessId: 2002,
                IsBlocked: i == 52,
                BytesSent: 512 * i,
                Source: TelemetrySource.LiveKernel));
        }

        var batch = new GuestTelemetryBatch(
            LastSequence: 400,
            Processes:
            [
                new TelemetryProcessRecord(1001, 400, "root.exe", @"C:\Apps\root.exe", "\"C:\\Apps\\root.exe\"", t0, null, null, true, true),
                new TelemetryProcessRecord(2002, 1001, "child.exe", @"C:\Apps\child.exe", "\"C:\\Apps\\child.exe\" /run", t0.AddSeconds(5), null, null, true, false),
            ],
            Files: files,
            Registry: regs,
            Network: nets,
            ProcessIconsBase64: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [@"C:\Apps\root.exe"] = fakePngBase64,
                [@"C:\Apps\child.exe"] = fakePngBase64,
            });

        using (var db = new SandboxTelemetryDatabase(sandbox.Id, sandbox.Name, dbPath))
        {
            db.MergeGuestBatch(sandbox.Name, batch, maxStorageBytes: SandboxTelemetryDatabase.DefaultMaxStorageBytes);

            // Offline scan adds ONLY to artifacts table (zero DiskDiff entries in file_events / registry_events).
            db.MergeOfflineArtifacts(
                sandbox.Name,
                new OfflineDiffResult(
                [
                    new TelemetryFileEvent(
                        Sequence: 0,
                        TimestampUtc: t0.AddMinutes(2),
                        Action: "Created",
                        Path: @"C:\Users\admin\Desktop\offline_found.dll",
                        ProcessName: "DiskDiff",
                        ProcessId: 0,
                        SizeBytes: 8192,
                        Sha256: "bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222cccc3333",
                        CanExtract: true,
                        Source: TelemetrySource.DiskDiff),
                ]),
                DateTimeOffset.UtcNow);
        }

        Assert.True(File.Exists(dbPath));

        // Reopen from disk to prove WAL durability and verify pagination + LocateItemKey + icons + quota eviction.
        using (var reopened = new SandboxTelemetryDatabase(sandbox.Id, sandbox.Name, dbPath))
        {
            TelemetrySummaryResponse summary = reopened.GetSummary(
                sandbox.Name,
                isRunning: false,
                isMonitoringEnabled: true,
                canOfflineScan: true);
            Assert.Equal(2, summary.ProcessCount);
            Assert.Equal(130, summary.FileCount);
            Assert.Equal(60, summary.RegistryCount);
            Assert.Equal(60, summary.NetworkCount);
            Assert.True(summary.HasOfflineScan);
            Assert.True(summary.HasExtractableArtifacts);
            Assert.True(summary.DatabaseSizeBytes > 0);

            // ProcessTree returns DFS depths + cached PNG icons.
            TelemetryPageResponse procPage = reopened.QueryPage(
                new TelemetryPageQueryRequest(sandbox.Id, TelemetryPageTab.ProcessTree, Page: 1, PageSize: 50, IncludeIcons: true));
            Assert.Equal(2, procPage.TotalCount);
            Assert.Equal([0, 1], procPage.ProcessDepths);
            Assert.NotNull(procPage.ProcessIconsBase64);
            Assert.Equal(fakePngBase64, procPage.ProcessIconsBase64[@"C:\Apps\root.exe"]);

            // Artifacts tab contains offline_found.dll with DiskDiff source, while Files tab has ZERO DiskDiff rows.
            TelemetryPageResponse diskArtifacts = reopened.QueryPage(
                new TelemetryPageQueryRequest(sandbox.Id, TelemetryPageTab.Artifacts, Page: 1, PageSize: 50, FilterKey: "DiskDiff"));
            TelemetryArtifactRecord offlineArt = Assert.Single(diskArtifacts.Artifacts!);
            Assert.Equal("offline_found.dll", offlineArt.FileName);
            Assert.True(offlineArt.IsFromDiskScan);
            Assert.Null(offlineArt.ProcessName);

            TelemetryPageResponse filesSearchOffline = reopened.QueryPage(
                new TelemetryPageQueryRequest(sandbox.Id, TelemetryPageTab.Files, Page: 1, PageSize: 50, SearchText: "offline_found.dll"));
            Assert.Equal(0, filesSearchOffline.TotalCount);

            // LocateItemKey jumps straight to Page 3 for File #120 (index 119 -> Page 3, row index 19) and provides process path!
            TelemetryPageResponse locatedFile = reopened.QueryPage(
                new TelemetryPageQueryRequest(
                    sandbox.Id,
                    TelemetryPageTab.Files,
                    Page: 1,
                    PageSize: 50,
                    SortColumn: "Sequence",
                    SortDescending: false,
                    LocateItemKey: "file:120"));
            Assert.Equal(3, locatedFile.Page);
            Assert.Equal(19, locatedFile.LocatedRowIndexOnPage);
            Assert.Equal(120, locatedFile.Files![19].Sequence);
            Assert.NotNull(locatedFile.ProcessImagePathsByPid);
            Assert.Equal(@"C:\Apps\child.exe", locatedFile.ProcessImagePathsByPid[2002]);

            // Rolling quota eviction with tiny quota drops oldest ~15% from file/registry/network while preserving processes!
            reopened.EnforceRollingQuotaNow(maxStorageBytes: 1024);
            TelemetrySummaryResponse postEvict = reopened.GetSummary(sandbox.Name, isRunning: false, isMonitoringEnabled: true, canOfflineScan: true);
            Assert.Equal(2, postEvict.ProcessCount);
            Assert.True(postEvict.FileCount < 130, $"Expected file_events eviction (<130), got {postEvict.FileCount}");
            Assert.True(postEvict.RegistryCount < 60, $"Expected registry_events eviction (<60), got {postEvict.RegistryCount}");
            Assert.True(postEvict.NetworkCount < 60, $"Expected network_events eviction (<60), got {postEvict.NetworkCount}");
        }

        // 2. Named Pipe IPC: GetSandboxTelemetrySummary + QuerySandboxTelemetryPage + per-sandbox live BehaviorMonitoring toggle!
        ActiveSandboxSession runningSession = CreateSyntheticRunningSession(
            sandboxId: sandbox.Id,
            name: sandbox.Name,
            templateId: template.Id,
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: sandbox.ActiveVhdxPath,
            network: sandbox.Network,
            borderAccentHex: sandbox.BorderAccentHex,
            ownerSid: PipeSecurityHelper.GetCurrentUserSid(),
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false);
        _orchestrator.RegisterRunningSessionForTesting(runningSession);

        // Global EnableBehaviorMonitoring toggle MUST NOT overwrite existing running sandbox!
        SandvisorGlobalSettings currentSettings = await _configStore.GetSettingsAsync(ct);
        IpcResponse globalToggleOffResp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.UpdateSettings,
                Settings: currentSettings with { EnableBehaviorMonitoring = false, MaxTelemetryStorageMb = 2048 }),
            ct);
        Assert.True(globalToggleOffResp.Success, globalToggleOffResp.ErrorMessage);
        Assert.Equal(2048, (await _configStore.GetSettingsAsync(ct)).MaxTelemetryStorageMb);
        Assert.True(runningSession.IsTelemetryEnabled);

        // Toggling per-sandbox EnableBehaviorMonitoring = false via SaveSandbox applies LIVE with zero restart!
        IpcResponse liveDisableResp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.SaveSandbox,
                Profile: sandbox with { EnableBehaviorMonitoring = false }),
            ct);
        Assert.True(liveDisableResp.Success, liveDisableResp.ErrorMessage);
        Assert.False(liveDisableResp.RequiresRestart);
        Assert.NotNull(liveDisableResp.LiveAppliedChanges);
        Assert.Contains("BehaviorMonitoring", liveDisableResp.LiveAppliedChanges);
        Assert.False(runningSession.IsTelemetryEnabled);

        IpcResponse pipeSummaryResp = await _client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetSandboxTelemetrySummary, SandboxId: sandbox.Id),
            ct);
        Assert.True(pipeSummaryResp.Success, pipeSummaryResp.ErrorMessage);
        Assert.NotNull(pipeSummaryResp.TelemetrySummary);
        Assert.False(pipeSummaryResp.TelemetrySummary.IsMonitoringEnabled);
        Assert.Equal(2, pipeSummaryResp.TelemetrySummary.ProcessCount);

        IpcResponse pipePageResp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.QuerySandboxTelemetryPage,
                SandboxId: sandbox.Id,
                TelemetryPageQuery: new TelemetryPageQueryRequest(sandbox.Id, TelemetryPageTab.ProcessTree, Page: 1, PageSize: 50)),
            ct);
        Assert.True(pipePageResp.Success, pipePageResp.ErrorMessage);
        Assert.Equal(2, pipePageResp.TelemetryPage?.TotalCount);

        // Deleting the sandbox closes SQLite connections cleanly and removes .db / -wal / -shm files!
        IpcResponse stopResp = await _client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.StopSandbox, SandboxId: sandbox.Id),
            ct);
        Assert.True(stopResp.Success, stopResp.ErrorMessage);

        IpcResponse deleteResp = await _client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.DeleteSandbox, SandboxId: sandbox.Id),
            ct);
        Assert.True(deleteResp.Success, deleteResp.ErrorMessage);
        Assert.False(File.Exists(dbPath));
        Assert.False(File.Exists(dbPath + "-wal"));
        Assert.False(File.Exists(dbPath + "-shm"));
    }

    [Fact]
    public async Task Round4TemporarySandboxLiveUpdatesScopedShellTrackingAndBaseImageTemplateFlagWorkEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. SandboxRuntimeCoordinator.ShouldTrackInteractiveShellChildren enables Mode C for
        //    empty interactive desktop/restart Explorer launches, folders, multi-target batches,
        //    and non-direct-executable documents/packages (.msix, .pdf), while keeping direct executables scoped.
        Assert.True(SandboxRuntimeCoordinator.ShouldTrackInteractiveShellChildren(
            targetPaths: [],
            new GuestLaunchDescriptor(ExecutablePath: @"C:\Windows\explorer.exe")));
        Assert.False(SandboxRuntimeCoordinator.ShouldTrackInteractiveShellChildren(
            targetPaths: [@"C:\drop\sample.exe"],
            new GuestLaunchDescriptor(ExecutablePath: @"C:\Users\admin\Desktop\sample.exe")));
        Assert.False(SandboxRuntimeCoordinator.ShouldTrackInteractiveShellChildren(
            targetPaths: [@"C:\drop\setup.msi"],
            new GuestLaunchDescriptor(FilePath: @"C:\Users\admin\Desktop\setup.msi")));
        Assert.False(SandboxRuntimeCoordinator.ShouldTrackInteractiveShellChildren(
            targetPaths: [@"C:\drop\script.ps1"],
            new GuestLaunchDescriptor(FilePath: @"C:\Users\admin\Desktop\script.ps1")));

        Assert.True(SandboxRuntimeCoordinator.ShouldTrackInteractiveShellChildren(
            targetPaths: [_tempRoot],
            new GuestLaunchDescriptor(
                ExecutablePath: @"C:\Windows\explorer.exe",
                Arguments: "\"C:\\Users\\admin\\Desktop\\Incoming\"")));
        Assert.True(SandboxRuntimeCoordinator.ShouldTrackInteractiveShellChildren(
            targetPaths: [@"C:\drop\installer.msix"],
            new GuestLaunchDescriptor(FilePath: @"C:\Users\admin\Desktop\installer.msix")));
        Assert.True(SandboxRuntimeCoordinator.ShouldTrackInteractiveShellChildren(
            targetPaths: [@"C:\drop\report.pdf"],
            new GuestLaunchDescriptor(FilePath: @"C:\Users\admin\Desktop\report.pdf")));
        Assert.True(SandboxRuntimeCoordinator.ShouldTrackInteractiveShellChildren(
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

        string currentUserSid = PipeSecurityHelper.GetCurrentUserSid();
        string sharedHostDir = Path.Combine(_tempRoot, "ephemeral-share");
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
            vhdxPath: Path.Combine(_configStore.EphemeralDirectory, "eph-round4-live.vhdx"),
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
        _orchestrator.RegisterRunningSessionForTesting(ephemeralSession);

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
            IpcResponse statusBefore = await _client.SendAsync(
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

            IpcResponse liveUpdateResp = await _client.SendAsync(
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
            SandvisorStateDocument reloadedState = await _configStore.ReloadAsync(ct);
            Assert.DoesNotContain(
                reloadedState.Sandboxes,
                s => string.Equals(s.Id, ephemeralSession.SandboxId, StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            IpcResponse stopResp = await _client.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.StopSandbox, SandboxId: ephemeralSession.SandboxId),
                ct);
            Assert.True(stopResp.Success, stopResp.ErrorMessage);
        }
    }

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
            ephemeralVhdxPath: Path.Combine(_tempRoot, "standby.vhdx"),
            vmgsPath: Path.Combine(_tempRoot, "standby.vmgs"),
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
            DataRootPath: _dataRoot,
            TemplateNetworkMode: NetworkIsolationMode.StandardNat,
            TemplateCustomNetworkProfile: natCustomProfile);
        NetworkProfileConfig resolvedNat = SandboxRuntimeCoordinator.ResolveTemplateMaintenanceNetwork(matchingNatSettings);
        Assert.Same(natCustomProfile, resolvedNat);
        Assert.Equal("10.20.30.0/24", Assert.Single(resolvedNat.WhitelistRules!).RemoteAddressPrefix);

        var bridgeCustomProfile = new NetworkProfileConfig(
            Mode: NetworkIsolationMode.Transparent,
            ExternalAdapterName: "Ethernet0");

        SandvisorGlobalSettings matchingBridgeSettings = new(
            DataRootPath: _dataRoot,
            TemplateNetworkMode: NetworkIsolationMode.Transparent,
            TemplateCustomNetworkProfile: bridgeCustomProfile);
        NetworkProfileConfig resolvedBridge = SandboxRuntimeCoordinator.ResolveTemplateMaintenanceNetwork(matchingBridgeSettings);
        Assert.Same(bridgeCustomProfile, resolvedBridge);
        Assert.Equal("Ethernet0", resolvedBridge.ExternalAdapterName);

        // Mode mismatch (Transparent requested while stored custom profile is StandardNat) must fall back cleanly.
        SandvisorGlobalSettings mismatchedModeSettings = new(
            DataRootPath: _dataRoot,
            TemplateNetworkMode: NetworkIsolationMode.Transparent,
            TemplateCustomNetworkProfile: natCustomProfile);
        NetworkProfileConfig resolvedMismatch = SandboxRuntimeCoordinator.ResolveTemplateMaintenanceNetwork(mismatchedModeSettings);
        Assert.Equal(NetworkIsolationMode.Transparent, resolvedMismatch.Mode);
        Assert.Null(resolvedMismatch.ExternalAdapterName);
        Assert.Null(resolvedMismatch.WhitelistRules);

        // Non-custom mode (InternetOnly) ignores stale custom profiles.
        SandvisorGlobalSettings nonCustomModeSettings = new(
            DataRootPath: _dataRoot,
            TemplateNetworkMode: NetworkIsolationMode.InternetOnly,
            TemplateCustomNetworkProfile: natCustomProfile);
        NetworkProfileConfig resolvedInternetOnly = SandboxRuntimeCoordinator.ResolveTemplateMaintenanceNetwork(nonCustomModeSettings);
        Assert.Equal(NetworkIsolationMode.InternetOnly, resolvedInternetOnly.Mode);
        Assert.Null(resolvedInternetOnly.WhitelistRules);
    }

    [Fact]
    public async Task UpsertSandboxInvalidatesHibernatedVmrsOnHardwareOrNetworkChangeButPreservesOnCosmeticEdit()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        BaseImageRecord baseImage = await SeedBaseImageAsync("img-vmrs-edit", "Win11 Vmrs Base", ct);
        SoftwareTemplateRecord template = await CreateTemplateViaPipeAsync("Vmrs Edit Template", baseImage.Id, ct);

        SandboxProfile sandbox = await CreatePersistentSandboxViaPipeAsync("sbx-vmrs-edit", "Hibernated Lab", template.Id, ct);
        string vmrsPath = Path.Combine(Path.GetDirectoryName(sandbox.ActiveVhdxPath)!, "hibernated.vmrs");

        async Task<SandboxProfile> SeedHibernatedStateAsync(SandboxProfile current)
        {
            await File.WriteAllBytesAsync(vmrsPath, [0x56, 0x4D, 0x52, 0x53, 0x01, 0x02], ct);
            SandboxProfile withSavedState = current with { SavedStateFilePath = vmrsPath };
            await _configStore.UpsertSandboxAsync(withSavedState, ct);
            return withSavedState;
        }

        // 1. Cosmetic edit (name + accent color) must preserve the hibernated .vmrs file without warning.
        sandbox = await SeedHibernatedStateAsync(sandbox);
        IpcResponse cosmeticResp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandbox,
                Profile: sandbox with
                {
                    Name = "Hibernated Lab Renamed",
                    BorderAccentHex = "#10B981",
                    SavedStateFilePath = null,
                }),
            ct);
        Assert.True(cosmeticResp.Success, cosmeticResp.ErrorMessage);
        Assert.NotNull(cosmeticResp.Sandbox);
        Assert.Equal(vmrsPath, cosmeticResp.Sandbox.SavedStateFilePath);
        Assert.True(File.Exists(vmrsPath));
        Assert.Null(cosmeticResp.WarningMessage);
        sandbox = cosmeticResp.Sandbox;

        // 2. CPU, Memory, GPU, and Network edits must each delete the .vmrs file, clear SavedStateFilePath, and warn.
        Func<SandboxProfile, SandboxProfile>[] incompatibleEdits =
        [
            p => p with { Resources = p.Resources with { ProcessorCount = p.Resources.ProcessorCount + 2 } },
            p => p with { Resources = p.Resources with { MemoryLimitMb = p.Resources.MemoryLimitMb + 2048 } },
            p => p with { Gpu = new GpuSettings(GpuMode.Default) },
            p => p with
            {
                Network = new NetworkProfileConfig(
                    NetworkIsolationMode.StandardNat,
                    WhitelistRules:
                    [
                        new NetworkWhitelistRule("wl-1", "Local LAN", "10.0.0.0/24", "TCP", "443"),
                    ]),
            },
        ];

        foreach (Func<SandboxProfile, SandboxProfile> mutate in incompatibleEdits)
        {
            sandbox = await SeedHibernatedStateAsync(sandbox);
            Assert.True(File.Exists(vmrsPath));

            IpcResponse editResp = await _client.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommandNames.UpsertSandbox,
                    Profile: mutate(sandbox)),
                ct);

            Assert.True(editResp.Success, editResp.ErrorMessage);
            Assert.NotNull(editResp.Sandbox);
            Assert.False(File.Exists(vmrsPath), "Incompatible hardware/network edit must delete stale .vmrs file.");
            Assert.Null(editResp.Sandbox.SavedStateFilePath);
            Assert.False(string.IsNullOrWhiteSpace(editResp.WarningMessage));

            SandboxProfile? persisted = await _configStore.GetSandboxAsync(sandbox.Id, ct);
            Assert.NotNull(persisted);
            Assert.Null(persisted.SavedStateFilePath);
            sandbox = editResp.Sandbox;
        }
    }

    [Fact]
    public async Task StateJsonMigrationBackupNullHydrationUnknownEnumAndCorruptRecoveryWorkCleanly()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // (a) Legacy schemaVersion: 0 with missing/null nested objects creates state.json.bak-v0,
        //     hydrates safe defaults without NRE, and upgrades atomically to CurrentSchemaVersion.
        string legacyDir = Path.Combine(_tempRoot, "state-legacy-v0");
        Directory.CreateDirectory(legacyDir);
        const string LegacyJson = """
            {
              "schemaVersion": 0,
              "settings": {
                "dataRootPath": "",
                "defaultProcessorCount": 0,
                "defaultMemoryLimitMb": 0,
                "templateProcessorCount": 0,
                "templateMemoryLimitMb": 0
              },
              "templates": [
                {
                  "id": "tpl-legacy",
                  "name": "Legacy Template",
                  "description": "",
                  "baseImageId": "img-legacy",
                  "vhdxPath": "C:\\Sandvisor\\tpl-legacy.vhdx",
                  "installedSoftware": null,
                  "isSealedReadOnly": true,
                  "createdAtUtc": "2025-01-01T00:00:00Z",
                  "updatedAtUtc": "2025-01-01T00:00:00Z"
                }
              ],
              "sandboxes": [
                {
                  "id": "sbx-legacy",
                  "name": "Legacy Sandbox",
                  "templateId": "tpl-legacy",
                  "lifecycleMode": "Persistent",
                  "activeVhdxPath": "C:\\Sandvisor\\sbx-legacy.vhdx",
                  "savedStateFilePath": null,
                  "resources": null,
                  "gpu": null,
                  "network": null,
                  "redirection": null,
                  "sharedFolders": null,
                  "snapshots": null,
                  "borderAccentHex": "",
                  "pinnedOnHome": true,
                  "createdAtUtc": "2025-01-01T00:00:00Z",
                  "lastUsedAtUtc": "2025-01-01T00:00:00Z"
                }
              ]
            }
            """;
        await File.WriteAllTextAsync(Path.Combine(legacyDir, SandvisorConfigStore.StateFileName), LegacyJson, ct);

        using (var legacyStore = new SandvisorConfigStore(legacyDir))
        {
            SandvisorStateDocument migrated = await legacyStore.GetStateAsync(ct);

            string v0BackupPath = Path.Combine(legacyDir, $"{SandvisorConfigStore.StateFileName}.bak-v0");
            Assert.True(File.Exists(v0BackupPath), "Expected state.json.bak-v0 to be created before forward migration.");
            Assert.Equal(LegacyJson, await File.ReadAllTextAsync(v0BackupPath, ct));

            Assert.Equal(SandvisorConfigStore.CurrentSchemaVersion, migrated.SchemaVersion);
            Assert.Equal(Path.GetFullPath(legacyDir), migrated.Settings.DataRootPath);
            Assert.Equal(4, migrated.Settings.DefaultProcessorCount);
            Assert.Equal(4096, migrated.Settings.DefaultMemoryLimitMb);
            Assert.Equal(4, migrated.Settings.TemplateProcessorCount);
            Assert.Equal(4096, migrated.Settings.TemplateMemoryLimitMb);
            Assert.Equal("new", migrated.Settings.HomeTargetMode);
            Assert.Null(migrated.Settings.HomeSelectedSandboxId);
            Assert.NotNull(migrated.BaseImages);
            Assert.Empty(migrated.BaseImages);

            SoftwareTemplateRecord migratedTemplate = Assert.Single(migrated.Templates);
            Assert.NotNull(migratedTemplate.InstalledSoftware);
            Assert.Empty(migratedTemplate.InstalledSoftware);
            Assert.Equal(
                GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion,
                migratedTemplate.TemplateEnvironmentVersion);

            SandboxProfile migratedSandbox = Assert.Single(migrated.Sandboxes);
            Assert.NotNull(migratedSandbox.Resources);
            Assert.NotNull(migratedSandbox.Gpu);
            Assert.NotNull(migratedSandbox.Network);
            Assert.NotNull(migratedSandbox.Redirection);
            Assert.NotNull(migratedSandbox.SharedFolders);
            Assert.NotNull(migratedSandbox.Snapshots);
            Assert.False(string.IsNullOrWhiteSpace(migratedSandbox.BorderAccentHex));

            SandvisorStateDocument persistedReload = await legacyStore.ReloadAsync(ct);
            Assert.Equal(SandvisorConfigStore.CurrentSchemaVersion, persistedReload.SchemaVersion);
        }

        // (b) Future unknown enum string values and additive JSON fields deserialize cleanly to default enum values.
        string futureEnumDir = Path.Combine(_tempRoot, "state-future-enum");
        Directory.CreateDirectory(futureEnumDir);
        const string FutureEnumJson = """
            {
              "schemaVersion": 2,
              "futureTopLevelFlag": true,
              "settings": {
                "dataRootPath": "C:\\SandvisorFuture",
                "defaultNetworkMode": "QuantumMesh",
                "templateNetworkMode": "QuantumMesh",
                "defaultGpuMode": "NeuralLink",
                "networkMode": "QuantumMesh"
              },
              "baseImages": [],
              "templates": [],
              "sandboxes": [
                {
                  "id": "sbx-future",
                  "name": "Future Sandbox",
                  "templateId": "tpl-future",
                  "lifecycleMode": "Immortal",
                  "activeVhdxPath": "C:\\SandvisorFuture\\sbx-future.vhdx",
                  "savedStateFilePath": null,
                  "resources": { "processorCount": 4, "memoryLimitMb": 4096 },
                  "gpu": { "mode": "QuantumGpu" },
                  "network": { "mode": "QuantumMesh" },
                  "redirection": { "clipboard": "Telepathy" },
                  "sharedFolders": [],
                  "snapshots": [],
                  "borderAccentHex": "#0066CC",
                  "pinnedOnHome": false,
                  "createdAtUtc": "2026-01-01T00:00:00Z",
                  "lastUsedAtUtc": "2026-01-01T00:00:00Z"
                }
              ]
            }
            """;
        await File.WriteAllTextAsync(Path.Combine(futureEnumDir, SandvisorConfigStore.StateFileName), FutureEnumJson, ct);

        using (var futureEnumStore = new SandvisorConfigStore(futureEnumDir))
        {
            SandvisorStateDocument loaded = await futureEnumStore.GetStateAsync(ct);
            Assert.Equal(default(NetworkIsolationMode), loaded.Settings.DefaultNetworkMode);
            Assert.Equal(default(NetworkIsolationMode), loaded.Settings.TemplateNetworkMode);
            Assert.Equal(default(GpuMode), loaded.Settings.DefaultGpuMode);
            Assert.Equal("new", loaded.Settings.HomeTargetMode);
            Assert.Null(loaded.Settings.HomeSelectedSandboxId);

            SandboxProfile loadedSandbox = Assert.Single(loaded.Sandboxes);
            Assert.Equal(default(LifecycleMode), loadedSandbox.LifecycleMode);
            Assert.Equal(default(GpuMode), loadedSandbox.Gpu.Mode);
            Assert.Equal(default(NetworkIsolationMode), loadedSandbox.Network.Mode);
            Assert.Equal(default(ClipboardMode), loadedSandbox.Redirection.Clipboard);
        }

        // (c) Corrupt JSON creates a timestamped state.json.bak-* backup and recovers cleanly.
        string corruptDir = Path.Combine(_tempRoot, "state-corrupt");
        Directory.CreateDirectory(corruptDir);
        const string CorruptJson = "{ \"schemaVersion\": 1, \"settings\": [CORRUPT_JSON!!!";
        await File.WriteAllTextAsync(Path.Combine(corruptDir, SandvisorConfigStore.StateFileName), CorruptJson, ct);

        using (var corruptStore = new SandvisorConfigStore(corruptDir))
        {
            SandvisorStateDocument recovered = await corruptStore.GetStateAsync(ct);
            Assert.Equal(SandvisorConfigStore.CurrentSchemaVersion, recovered.SchemaVersion);
            Assert.Equal(Path.GetFullPath(corruptDir), recovered.Settings.DataRootPath);
            Assert.Empty(recovered.Sandboxes);

            string[] backups = Directory.GetFiles(corruptDir, $"{SandvisorConfigStore.StateFileName}.bak-*");
            string corruptBackupPath = Assert.Single(backups);
            Assert.Equal(CorruptJson, await File.ReadAllTextAsync(corruptBackupPath, ct));

            SandvisorStateDocument reloaded = await corruptStore.ReloadAsync(ct);
            Assert.Equal(SandvisorConfigStore.CurrentSchemaVersion, reloaded.SchemaVersion);
            Assert.Single(Directory.GetFiles(corruptDir, $"{SandvisorConfigStore.StateFileName}.bak-*"));
        }

        // (d) HomeTargetMode and HomeSelectedSandboxId persist and normalize cleanly across reloads,
        //     with HomeSelectedSandboxId isolated strictly inside per-user UserSettings (null on machine Settings).
        string homeTargetDir = Path.Combine(_tempRoot, "state-home-target");
        Directory.CreateDirectory(homeTargetDir);
        const string TestHomeUserSid = "S-1-5-21-1000000001-2000000002-3000000003-1055";
        using (var homeStore = new SandvisorConfigStore(homeTargetDir))
        {
            SandvisorGlobalSettings initial = await homeStore.GetSettingsAsync(ct);
            Assert.Equal("new", initial.HomeTargetMode);
            Assert.Null(initial.HomeSelectedSandboxId);

            _ = await homeStore.UpdateAdminSettingsAsync(
                TestHomeUserSid,
                initial with
                {
                    HomeTargetMode = "EXISTING",
                    HomeSelectedSandboxId = "  sbx-home-selected  ",
                },
                ct);

            SandvisorStateDocument reloadedExisting = await homeStore.ReloadAsync(ct);
            Assert.Equal("existing", reloadedExisting.Settings.HomeTargetMode);
            Assert.Null(reloadedExisting.Settings.HomeSelectedSandboxId);
            Assert.Equal("sbx-home-selected", reloadedExisting.GetEffectiveSettingsForUser(TestHomeUserSid).HomeSelectedSandboxId);

            _ = await homeStore.UpdateAdminSettingsAsync(
                TestHomeUserSid,
                reloadedExisting.Settings with
                {
                    HomeTargetMode = "invalid-mode",
                    HomeSelectedSandboxId = "   ",
                },
                ct);

            SandvisorStateDocument reloadedNormalized = await homeStore.ReloadAsync(ct);
            Assert.Equal("new", reloadedNormalized.Settings.HomeTargetMode);
            Assert.Null(reloadedNormalized.Settings.HomeSelectedSandboxId);
            Assert.Null(reloadedNormalized.GetEffectiveSettingsForUser(TestHomeUserSid).HomeSelectedSandboxId);
            Assert.True(reloadedNormalized.Settings.ModernContextMenuInstalled);
        }

        // (e) Pre-PR-B state.json with classicContextMenuInstalled: true and modernContextMenuInstalled: false
        //     promotes ModernContextMenuInstalled to true and persists the migrated state cleanly; explicit opt-out
        //     (classic: false, modern: false) stays false.
        string classicUpgradeDir = Path.Combine(_tempRoot, "state-classic-menu-upgrade");
        Directory.CreateDirectory(classicUpgradeDir);
        const string ClassicEnabledJson = """
            {
              "schemaVersion": 3,
              "settings": {
                "dataRootPath": "C:\\SandvisorClassicUpgrade",
                "classicContextMenuInstalled": true,
                "modernContextMenuInstalled": false
              },
              "baseImages": [],
              "templates": [],
              "sandboxes": []
            }
            """;
        string classicUpgradePath = Path.Combine(classicUpgradeDir, SandvisorConfigStore.StateFileName);
        await File.WriteAllTextAsync(classicUpgradePath, ClassicEnabledJson, ct);

        using (var classicUpgradeStore = new SandvisorConfigStore(classicUpgradeDir))
        {
            SandvisorStateDocument promoted = await classicUpgradeStore.GetStateAsync(ct);
            Assert.True(promoted.Settings.ModernContextMenuInstalled);

            string persistedJson = await File.ReadAllTextAsync(classicUpgradePath, ct);
            Assert.DoesNotContain("classicContextMenuInstalled", persistedJson, StringComparison.OrdinalIgnoreCase);

            // Disabling after migration must stick across reloads.
            await classicUpgradeStore.SaveStateAsync(
                promoted with { Settings = promoted.Settings with { ModernContextMenuInstalled = false } },
                ct);
            SandvisorStateDocument afterDisable = await classicUpgradeStore.ReloadAsync(ct);
            Assert.False(afterDisable.Settings.ModernContextMenuInstalled);
        }

        string classicOptOutDir = Path.Combine(_tempRoot, "state-classic-menu-optout");
        Directory.CreateDirectory(classicOptOutDir);
        const string ClassicDisabledJson = """
            {
              "schemaVersion": 3,
              "settings": {
                "dataRootPath": "C:\\SandvisorClassicOptOut",
                "classicContextMenuInstalled": false,
                "modernContextMenuInstalled": false
              },
              "baseImages": [],
              "templates": [],
              "sandboxes": []
            }
            """;
        await File.WriteAllTextAsync(
            Path.Combine(classicOptOutDir, SandvisorConfigStore.StateFileName),
            ClassicDisabledJson,
            ct);

        using (var classicOptOutStore = new SandvisorConfigStore(classicOptOutDir))
        {
            SandvisorStateDocument optOut = await classicOptOutStore.GetStateAsync(ct);
            Assert.False(optOut.Settings.ModernContextMenuInstalled);
        }
    }

    [Fact]
    public async Task GpuPvV2MigrationInterfaceCanonicalizationCopyToVmValidationAndHibernateGuardsWork()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. SchemaVersion 3 -> 4 forward migration resets implicit Default GPU to Disabled, preserves SpecificDevice,
        //    converts retired MirrorAll -> Default, ignores legacy templateGpuMode/enableHostDriverStore, and handles gpu:null safely.
        string v3Dir = Path.Combine(_tempRoot, "state-v3-to-v4-gpu-migration");
        Directory.CreateDirectory(v3Dir);
        const string ExplicitDevice = @"\\?\PCI#VEN_10DE&DEV_2684#0000#{064092b3-625e-43bf-9eb5-dc845897dd59}\GPUPARAV";
        string v3Json = $$"""
            {
              "schemaVersion": 3,
              "settings": {
                "dataRootPath": "C:\\SandvisorV3",
                "defaultGpuMode": "Default",
                "templateGpuMode": "Default"
              },
              "baseImages": [],
              "templates": [],
              "sandboxes": [
                {
                  "id": "sbx-default",
                  "name": "Implicit Default",
                  "templateId": "tpl-1",
                  "lifecycleMode": "Persistent",
                  "activeVhdxPath": "C:\\SandvisorV3\\sbx-default.vhdx",
                  "resources": { "processorCount": 4, "memoryLimitMb": 4096 },
                  "gpu": { "mode": "Default", "enableHostDriverStore": true },
                  "network": { "mode": "InternetOnly" },
                  "redirection": {},
                  "sharedFolders": [],
                  "snapshots": [],
                  "borderAccentHex": "#0066CC",
                  "pinnedOnHome": false,
                  "createdAtUtc": "2026-01-01T00:00:00Z",
                  "lastUsedAtUtc": "2026-01-01T00:00:00Z"
                },
                {
                  "id": "sbx-specific",
                  "name": "Explicit GPU",
                  "templateId": "tpl-1",
                  "lifecycleMode": "Persistent",
                  "activeVhdxPath": "C:\\SandvisorV3\\sbx-specific.vhdx",
                  "resources": { "processorCount": 4, "memoryLimitMb": 4096 },
                  "gpu": { "mode": "SpecificDevice", "deviceInterfacePath": "{{ExplicitDevice.Replace("\\", "\\\\")}}", "enableHostDriverStore": true },
                  "network": { "mode": "InternetOnly" },
                  "redirection": {},
                  "sharedFolders": [],
                  "snapshots": [],
                  "borderAccentHex": "#0066CC",
                  "pinnedOnHome": false,
                  "createdAtUtc": "2026-01-01T00:00:00Z",
                  "lastUsedAtUtc": "2026-01-01T00:00:00Z"
                },
                {
                  "id": "sbx-mirror",
                  "name": "Legacy Mirror",
                  "templateId": "tpl-1",
                  "lifecycleMode": "Persistent",
                  "activeVhdxPath": "C:\\SandvisorV3\\sbx-mirror.vhdx",
                  "resources": { "processorCount": 4, "memoryLimitMb": 4096 },
                  "gpu": { "mode": "MirrorAll", "enableHostDriverStore": true },
                  "network": { "mode": "InternetOnly" },
                  "redirection": {},
                  "sharedFolders": [],
                  "snapshots": [],
                  "borderAccentHex": "#0066CC",
                  "pinnedOnHome": false,
                  "createdAtUtc": "2026-01-01T00:00:00Z",
                  "lastUsedAtUtc": "2026-01-01T00:00:00Z"
                },
                {
                  "id": "sbx-null-gpu",
                  "name": "Null GPU",
                  "templateId": "tpl-1",
                  "lifecycleMode": "Persistent",
                  "activeVhdxPath": "C:\\SandvisorV3\\sbx-null-gpu.vhdx",
                  "resources": { "processorCount": 4, "memoryLimitMb": 4096 },
                  "gpu": null,
                  "network": { "mode": "InternetOnly" },
                  "redirection": {},
                  "sharedFolders": [],
                  "snapshots": [],
                  "borderAccentHex": "#0066CC",
                  "pinnedOnHome": false,
                  "createdAtUtc": "2026-01-01T00:00:00Z",
                  "lastUsedAtUtc": "2026-01-01T00:00:00Z"
                }
              ]
            }
            """;
        await File.WriteAllTextAsync(Path.Combine(v3Dir, SandvisorConfigStore.StateFileName), v3Json, ct);

        using (var v3Store = new SandvisorConfigStore(v3Dir))
        {
            SandvisorStateDocument migrated = await v3Store.GetStateAsync(ct);
            Assert.Equal(5, migrated.SchemaVersion);
            Assert.True(File.Exists(Path.Combine(v3Dir, "state.json.bak-v3")));
            Assert.Equal(GpuMode.Disabled, migrated.Settings.DefaultGpuMode);

            Assert.Equal(GpuMode.Disabled, migrated.Sandboxes.Single(s => s.Id == "sbx-default").Gpu.Mode);
            SandboxProfile specific = migrated.Sandboxes.Single(s => s.Id == "sbx-specific");
            Assert.Equal(GpuMode.SpecificDevice, specific.Gpu.Mode);
            Assert.Equal(ExplicitDevice, specific.Gpu.DeviceInterfacePath);
            SandboxProfile mirror = migrated.Sandboxes.Single(s => s.Id == "sbx-mirror");
            Assert.Equal(GpuMode.Default, mirror.Gpu.Mode);
            Assert.Null(mirror.Gpu.DeviceInterfacePath);
            Assert.Equal(GpuMode.Disabled, migrated.Sandboxes.Single(s => s.Id == "sbx-null-gpu").Gpu.Mode);

            // Re-enabling GPU after v4 migration must persist intact across reloads.
            await v3Store.UpdateSandboxAsync("sbx-default", p => p with { Gpu = new GpuSettings(GpuMode.Default) }, ct);
            SandvisorStateDocument reloaded = await v3Store.ReloadAsync(ct);
            Assert.Equal(GpuMode.Default, reloaded.Sandboxes.Single(s => s.Id == "sbx-default").Gpu.Mode);
        }

        // 2. GPUPARAV interface canonicalization preserves prefix casing and uppercases GPUPARAV; rejects non-GPUPARAV paths.
        Assert.Equal(
            @"\\?\PCI#Ven_8086&Dev_E20C#{064092b3-625e-43bf-9eb5-dc845897dd59}\GPUPARAV",
            GpuDiscovery.NormalizeGpuParavInterfacePath(@"\\?\PCI#Ven_8086&Dev_E20C#{064092b3-625e-43bf-9eb5-dc845897dd59}\gpuparav"));
        Assert.Null(GpuDiscovery.NormalizeGpuParavInterfacePath(@"\\?\PCI#VEN_8086&DEV_E20C#{064092b3-625e-43bf-9eb5-dc845897dd59}"));

        // 3. CopyToVm parser accepts 1-string REG_SZ and 2-string REG_MULTI_SZ while rejecting traversal/rooted/invalid targets.
        string[] validMultiSz = [@"Sub\vulkan-1-64.dll", "vulkan-1.dll"];
        string[] escapeMultiSz = ["ok.dll", @"..\escape.dll"];
        Assert.True(GpuDiscovery.TryParseCopyToVmRegistryValue("ControlLib.dll", out string src1, out string dst1));
        Assert.Equal("ControlLib.dll", src1);
        Assert.Equal("ControlLib.dll", dst1);
        Assert.True(GpuDiscovery.TryParseCopyToVmRegistryValue(validMultiSz, out string src2, out string dst2));
        Assert.Equal(@"Sub\vulkan-1-64.dll", src2);
        Assert.Equal("vulkan-1.dll", dst2);
        Assert.False(GpuDiscovery.TryParseCopyToVmRegistryValue(@"..\evil.dll", out _, out _));
        Assert.False(GpuDiscovery.TryParseCopyToVmRegistryValue(@"C:\Windows\System32\evil.dll", out _, out _));
        Assert.False(GpuDiscovery.TryParseCopyToVmRegistryValue(escapeMultiSz, out _, out _));

        // 4. DriverStore file exclusions and diskpart Basic Data partition parser (skipping 16 MB MSR Partition 1).
        Assert.True(GpuDriverCacheManager.IsExcludedDriverStoreFile("libigd12umd64.so"));
        Assert.True(GpuDriverCacheManager.IsExcludedDriverStoreFile("libopencl-clang2.so.14"));
        Assert.True(GpuDriverCacheManager.IsExcludedDriverStoreFile("dxg_on_android.cab"));
        Assert.True(GpuDriverCacheManager.IsExcludedDriverStoreFile("atikmdag_dce.log"));
        Assert.False(GpuDriverCacheManager.IsExcludedDriverStoreFile("igd12umd64.dll"));
        Assert.Equal(nint.Size == 8 ? 140 : 96, DismImageInspector.NativeImageInfoSize);
        Assert.Equal(12, DiskVolumeDiscovery.NativeStorageDeviceNumberSize);
        Assert.True(BaseImageBuilder.IsEditionSupportedForRail(null, "Windows 11 专业版"));
        Assert.True(BaseImageBuilder.IsEditionSupportedForRail(null, "Windows 11 專業版"));
        Assert.True(BaseImageBuilder.IsEditionSupportedForRail(null, "Windows 11 专业工作站版"));
        Assert.True(BaseImageBuilder.IsEditionSupportedForRail(null, "Windows 11 專業工作站版"));
        Assert.False(BaseImageBuilder.IsEditionSupportedForRail(null, "Windows 11 家庭版"));
        Assert.False(BaseImageBuilder.IsEditionSupportedForRail(null, "Windows 11 家用版"));

        // 5. Running GPU-OFF persistent sandbox edited to GPU-ON latches HasPendingHardwareRestart and blocks Hibernate
        //    with distinct localized errors (preventing orphaned .vmrs files).
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);
        string currentUserSid = PipeSecurityHelper.GetCurrentUserSid();
        BaseImageRecord baseImage = await SeedBaseImageAsync("base-gpu-hib", "GPU Hib Base", ct);
        SoftwareTemplateRecord template = await CreateTemplateViaPipeAsync("GPU Hib Template", baseImage.Id, ct);
        SandboxProfile sandbox = await CreatePersistentSandboxViaPipeAsync("sbx-gpu-hib", "GPU Hib Workspace", template.Id, ct);
        ActiveSandboxSession runningSession = CreateSyntheticRunningSession(
            sandboxId: sandbox.Id,
            name: sandbox.Name,
            templateId: template.Id,
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: sandbox.ActiveVhdxPath,
            network: sandbox.Network,
            borderAccentHex: sandbox.BorderAccentHex,
            ownerSid: currentUserSid,
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false,
            canSaveVmState: true);
        _orchestrator.RegisterRunningSessionForTesting(runningSession);

        Assert.True(runningSession.CanSaveVmState);
        Assert.False(runningSession.HasPendingHardwareRestart);

        // Editing GPU while running latches HasPendingHardwareRestart and disables CanSaveVmState immediately.
        IpcResponse gpuEditResp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandbox,
                Profile: sandbox with { Gpu = new GpuSettings(GpuMode.Default) }),
            ct);
        Assert.True(gpuEditResp.Success, gpuEditResp.ErrorMessage);
        Assert.True(gpuEditResp.RequiresRestart);
        Assert.True(runningSession.HasPendingHardwareRestart);
        Assert.False(runningSession.CanSaveVmState);
        Assert.True(runningSession.ToRunningInfo().HasPendingHardwareRestart);

        IpcResponse saveBlockedResp = await _client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.SaveSandboxState, SandboxId: sandbox.Id),
            ct);
        Assert.False(saveBlockedResp.Success);
        Assert.Equal(SandvisorLocalizer.Get("ServiceErr.SandboxCannotSaveStateGpu"), saveBlockedResp.ErrorMessage);

        // Editing CPU on a second GPU-OFF running session blocks Hibernate with PendingRestart error.
        SandboxProfile cpuSandbox = await CreatePersistentSandboxViaPipeAsync("sbx-cpu-hib", "CPU Hib Workspace", template.Id, ct);
        ActiveSandboxSession cpuSession = CreateSyntheticRunningSession(
            sandboxId: cpuSandbox.Id,
            name: cpuSandbox.Name,
            templateId: template.Id,
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: cpuSandbox.ActiveVhdxPath,
            network: cpuSandbox.Network,
            borderAccentHex: cpuSandbox.BorderAccentHex,
            ownerSid: currentUserSid,
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false,
            canSaveVmState: true);
        _orchestrator.RegisterRunningSessionForTesting(cpuSession);

        IpcResponse cpuEditResp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandbox,
                Profile: cpuSandbox with { Resources = cpuSandbox.Resources with { ProcessorCount = cpuSandbox.Resources.ProcessorCount + 2 } }),
            ct);
        Assert.True(cpuEditResp.Success, cpuEditResp.ErrorMessage);
        Assert.True(cpuSession.HasPendingHardwareRestart);
        Assert.False(cpuSession.CanSaveVmState);

        IpcResponse cpuSaveResp = await _client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.SaveSandboxState, SandboxId: cpuSandbox.Id),
            ct);
        Assert.False(cpuSaveResp.Success);
        Assert.Equal(SandvisorLocalizer.Get("ServiceErr.SandboxCannotSaveStatePendingRestart"), cpuSaveResp.ErrorMessage);
    }

    [Fact]
    public async Task ConfigStoreMigratesLegacyV1StateToV2AndMarksLegacyBaseImagesOutdated()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string legacyDir = Path.Combine(_tempRoot, "state-legacy-v1-to-v2");
        Directory.CreateDirectory(legacyDir);

        const string LegacyV1Json = """
            {
              "schemaVersion": 1,
              "settings": {
                "dataRootPath": "C:\\LegacySandvisor",
                "defaultTemplateId": "tpl-legacy-v1"
              },
              "baseImages": [
                {
                  "id": "base-legacy-v1",
                  "name": "Windows 11 Pro (Legacy v1)",
                  "editionName": "Windows 11 Pro",
                  "vhdxPath": "C:\\LegacySandvisor\\base-images\\base-legacy-v1.vhdx",
                  "virtualSizeBytes": 16777216,
                  "fileSizeBytes": 4194304,
                  "guestUsername": "admin",
                  "protectedPasswordBase64": "",
                  "createdAtUtc": "2026-01-01T00:00:00Z",
                  "guestAgentExecutablePath": "C:\\ProgramData\\Microsoft\\Windows\\SvcHost\\wintasksvc-abcd.exe",
                  "guestAgentServiceName": "WinTaskMonabcd"
                }
              ],
              "templates": [
                {
                  "id": "tpl-legacy-v1",
                  "name": "Legacy v1 Template",
                  "description": "Derived from legacy v1 base image",
                  "baseImageId": "base-legacy-v1",
                  "vhdxPath": "C:\\LegacySandvisor\\templates\\tpl-legacy-v1.vhdx",
                  "installedSoftware": [],
                  "isSealedReadOnly": true,
                  "createdAtUtc": "2026-01-02T00:00:00Z",
                  "updatedAtUtc": "2026-01-02T00:00:00Z"
                }
              ],
              "sandboxes": [
                {
                  "id": "sbx-legacy-v1",
                  "name": "Legacy v1 Sandbox",
                  "templateId": "tpl-legacy-v1",
                  "lifecycleMode": "Persistent",
                  "activeVhdxPath": "C:\\LegacySandvisor\\sandboxes\\sbx-legacy-v1\\active.vhdx",
                  "savedStateFilePath": null,
                  "resources": { "processorCount": 4, "memoryLimitMb": 4096 },
                  "gpu": { "mode": "Disabled" },
                  "network": { "mode": "AirGapped" },
                  "redirection": { "clipboard": "Disabled" },
                  "sharedFolders": [],
                  "snapshots": [],
                  "borderAccentHex": "#0066CC",
                  "pinnedOnHome": true,
                  "createdAtUtc": "2026-01-03T00:00:00Z",
                  "lastUsedAtUtc": "2026-01-03T00:00:00Z"
                }
              ]
            }
            """;

        string stateFilePath = Path.Combine(legacyDir, SandvisorConfigStore.StateFileName);
        await File.WriteAllTextAsync(stateFilePath, LegacyV1Json, ct);

        using var store = new SandvisorConfigStore(legacyDir);
        SandvisorStateDocument migrated = await store.GetStateAsync(ct);

        string v1BackupPath = Path.Combine(legacyDir, $"{SandvisorConfigStore.StateFileName}.bak-v1");
        Assert.True(File.Exists(v1BackupPath), "Expected state.json.bak-v1 backup before v1 -> v2 migration.");
        Assert.Equal(LegacyV1Json, await File.ReadAllTextAsync(v1BackupPath, ct));

        Assert.Equal(SandvisorConfigStore.CurrentSchemaVersion, migrated.SchemaVersion);

        BaseImageRecord legacyBase = Assert.Single(migrated.BaseImages);
        Assert.Equal(GuestEnvironmentCompatibility.LegacyBaseImageFormatVersion, legacyBase.GuestEnvironmentVersion);
        Assert.True(GuestEnvironmentCompatibility.IsBaseImageOutdated(legacyBase));

        SoftwareTemplateRecord legacyTemplate = Assert.Single(migrated.Templates);
        Assert.Equal(GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion, legacyTemplate.TemplateEnvironmentVersion);
        Assert.True(GuestEnvironmentCompatibility.IsTemplateOutdated(migrated, legacyTemplate));

        SandboxProfile legacySandbox = Assert.Single(migrated.Sandboxes);
        Assert.True(GuestEnvironmentCompatibility.IsSandboxOutdated(migrated, legacySandbox));

        Assert.False(GuestEnvironmentCompatibility.HasAnyCompatibleBaseImage(migrated));
        Assert.False(GuestEnvironmentCompatibility.HasAnyCompatibleTemplate(migrated));
        Assert.False(GuestEnvironmentCompatibility.HasAnyCompatibleSealedTemplate(migrated));
        Assert.False(GuestEnvironmentCompatibility.HasOutdatedTemplatesWithoutCompatible(migrated));

        SandvisorStateDocument reloaded = await store.ReloadAsync(ct);
        Assert.Equal(SandvisorConfigStore.CurrentSchemaVersion, reloaded.SchemaVersion);
        Assert.Equal(
            GuestEnvironmentCompatibility.LegacyBaseImageFormatVersion,
            Assert.Single(reloaded.BaseImages).GuestEnvironmentVersion);
        Assert.Equal(
            GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion,
            Assert.Single(reloaded.Templates).TemplateEnvironmentVersion);
    }

    [Fact]
    public async Task ServiceRejectsMutatingAndLaunchCommandsOnOutdatedResourcesAndCascadeDeletesOutdatedChains()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        DateTimeOffset now = DateTimeOffset.UtcNow;

        // 1. Seed an outdated v1 chain: BaseImage v1 -> (Template A sealed -> Sandbox A + Snapshot A + Telemetry,
        //    Template B draft -> Sandbox B + Telemetry) AND a compatible v2 chain (BaseImage v2 -> Template v2 -> Sandbox v2).
        BaseImageRecord outdatedBase = await SeedBaseImageAsync(
            "base-outdated-v1",
            "Legacy Win11 v1 Base",
            ct,
            guestEnvironmentVersion: GuestEnvironmentCompatibility.LegacyBaseImageFormatVersion);

        string outdatedTplAVhdx = Path.Combine(_configStore.TemplatesDirectory, "tpl-outdated-a.vhdx");
        _vhdxManager.CreateDifferencingVhdx(outdatedTplAVhdx, outdatedBase.VhdxPath);
        _vhdxManager.SetReadOnlyLock(outdatedTplAVhdx, readOnly: true);
        string outdatedTplAVmgs = Path.ChangeExtension(outdatedTplAVhdx, ".vmgs");
        await File.WriteAllBytesAsync(outdatedTplAVmgs, [0x01, 0x02], ct);

        var outdatedTplA = new SoftwareTemplateRecord(
            Id: "tpl-outdated-a",
            Name: "Outdated Sealed Template A",
            Description: "Legacy sealed template",
            BaseImageId: outdatedBase.Id,
            VhdxPath: outdatedTplAVhdx,
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion);
        await _configStore.UpsertTemplateAsync(outdatedTplA, ct);

        string outdatedTplBVhdx = Path.Combine(_configStore.TemplatesDirectory, "tpl-outdated-b.vhdx");
        _vhdxManager.CreateDifferencingVhdx(outdatedTplBVhdx, outdatedBase.VhdxPath);
        _vhdxManager.SetReadOnlyLock(outdatedTplBVhdx, readOnly: false);
        string outdatedTplBVmgs = Path.ChangeExtension(outdatedTplBVhdx, ".vmgs");
        await File.WriteAllBytesAsync(outdatedTplBVmgs, [0x03, 0x04], ct);

        var outdatedTplB = new SoftwareTemplateRecord(
            Id: "tpl-outdated-b",
            Name: "Outdated Draft Template B",
            Description: "Legacy unsealed template",
            BaseImageId: outdatedBase.Id,
            VhdxPath: outdatedTplBVhdx,
            InstalledSoftware: [],
            IsSealedReadOnly: false,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion);
        await _configStore.UpsertTemplateAsync(outdatedTplB, ct);

        string outdatedSbxADir = Path.Combine(_configStore.SandboxesDirectory, "sbx-outdated-a");
        string outdatedSbxAVhdx = Path.Combine(outdatedSbxADir, "active.vhdx");
        _vhdxManager.CreateDifferencingVhdx(outdatedSbxAVhdx, outdatedTplAVhdx);
        string outdatedSnapAVhdx = Path.Combine(_configStore.SnapshotsDirectory, "sbx-outdated-a", "snap-outdated-a.vhdx");
        _vhdxManager.CreateSnapshot(outdatedSbxAVhdx, outdatedSnapAVhdx, outdatedSbxAVhdx);
        string outdatedSbxAVmgs = Path.ChangeExtension(outdatedSbxAVhdx, ".vmgs");
        string outdatedSbxAVmrs = Path.Combine(outdatedSbxADir, "saved.vmrs");
        await File.WriteAllBytesAsync(outdatedSbxAVmgs, [0x05, 0x06], ct);
        await File.WriteAllBytesAsync(outdatedSbxAVmrs, [0x07, 0x08], ct);

        var outdatedSnapA = new SnapshotRecord(
            Id: "snap-outdated-a",
            Name: "Legacy Snapshot A",
            FrozenVhdxPath: outdatedSnapAVhdx,
            CreatedAtUtc: now);

        var outdatedSandboxA = new SandboxProfile(
            Id: "sbx-outdated-a",
            Name: "Outdated Sandbox A",
            TemplateId: outdatedTplA.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: outdatedSbxAVhdx,
            SavedStateFilePath: outdatedSbxAVmrs,
            Resources: new ResourceQuotaSettings(ProcessorCount: 2, MemoryLimitMb: 2048),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [outdatedSnapA],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: false,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);
        await _configStore.UpsertSandboxAsync(outdatedSandboxA, ct);

        string outdatedSbxBVhdx = Path.Combine(_configStore.SandboxesDirectory, "sbx-outdated-b", "active.vhdx");
        _vhdxManager.CreateDifferencingVhdx(outdatedSbxBVhdx, outdatedTplBVhdx);
        var outdatedSandboxB = new SandboxProfile(
            Id: "sbx-outdated-b",
            Name: "Outdated Sandbox B",
            TemplateId: outdatedTplB.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: outdatedSbxBVhdx,
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(ProcessorCount: 2, MemoryLimitMb: 2048),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: false,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);
        await _configStore.UpsertSandboxAsync(outdatedSandboxB, ct);

        // Seed real SQLite telemetry databases for both outdated sandboxes.
        _orchestrator.TelemetryCoordinator.MergeGuestBatch(
            outdatedSandboxA.Id,
            outdatedSandboxA.Name,
            new GuestTelemetryBatch(
                LastSequence: 1,
                Processes:
                [
                    new TelemetryProcessRecord(
                        ProcessId: 709_001,
                        ParentProcessId: 701_001,
                        ImageName: "legacy-sample.exe",
                        ImagePath: @"C:\Users\Public\Desktop\legacy-sample.exe",
                        CommandLine: "\"C:\\Users\\Public\\Desktop\\legacy-sample.exe\"",
                        StartedAtUtc: now.AddMinutes(-2),
                        IsAlive: false,
                        IsTrackedRoot: true),
                ],
                Files: [],
                Registry: [],
                Network: []));

        _orchestrator.TelemetryCoordinator.MergeGuestBatch(
            outdatedSandboxB.Id,
            outdatedSandboxB.Name,
            new GuestTelemetryBatch(
                LastSequence: 1,
                Processes:
                [
                    new TelemetryProcessRecord(
                        ProcessId: 709_002,
                        ParentProcessId: 701_001,
                        ImageName: "legacy-b.exe",
                        ImagePath: @"C:\Users\Public\Desktop\legacy-b.exe",
                        CommandLine: null,
                        StartedAtUtc: now.AddMinutes(-1),
                        IsAlive: false,
                        IsTrackedRoot: true),
                ],
                Files: [],
                Registry: [],
                Network: []));

        string outdatedDbPathA = SandboxTelemetryDatabase.GetDatabasePath(_configStore.DataRootPath, outdatedSandboxA.Id);
        string outdatedDbPathB = SandboxTelemetryDatabase.GetDatabasePath(_configStore.DataRootPath, outdatedSandboxB.Id);
        Assert.True(File.Exists(outdatedDbPathA));
        Assert.True(File.Exists(outdatedDbPathB));

        // Seed compatible v2 chain via Named Pipe.
        BaseImageRecord compatBase = await SeedBaseImageAsync(
            "base-compat-v2",
            "Compatible Win11 v2 Base",
            ct,
            guestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);
        SoftwareTemplateRecord compatTpl = await CreateTemplateViaPipeAsync("Compatible v2 Template", compatBase.Id, ct);
        SandboxProfile compatSandbox = await CreatePersistentSandboxViaPipeAsync("sbx-compat-v2", "Compatible v2 Sandbox", compatTpl.Id, ct);

        // Point DefaultTemplateId at the outdated template to verify WarmStandbyPool skips it.
        SandvisorGlobalSettings currentSettings = await _configStore.GetSettingsAsync(ct);
        await _configStore.UpdateSettingsAsync(currentSettings with { DefaultTemplateId = outdatedTplA.Id }, ct);

        // 2. Service rejects all mutating and launch commands targeting outdated resources.
        IpcResponse createFromOutdatedBase = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.CreateTemplate,
                CreateTemplate: new CreateTemplateRequest("Blocked Draft", "Should fail", outdatedBase.Id),
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(createFromOutdatedBase.Success);
        Assert.Contains("no longer supported", createFromOutdatedBase.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse cloneOutdatedTpl = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.CloneTemplate,
                TemplateId: outdatedTplA.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(cloneOutdatedTpl.Success);
        Assert.Contains("outdated", cloneOutdatedTpl.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse sealOutdatedTpl = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.SealTemplate,
                TemplateId: outdatedTplB.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(sealOutdatedTpl.Success);
        Assert.Contains("outdated", sealOutdatedTpl.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse maintOutdatedTpl = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.StartTemplateMaintenance,
                TemplateId: outdatedTplA.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(maintOutdatedTpl.Success);
        Assert.Contains("outdated", maintOutdatedTpl.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse editOutdatedSbx = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandbox,
                Profile: outdatedSandboxA with { Name = "Attempted Rename" },
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(editOutdatedSbx.Success);
        Assert.Contains("outdated", editOutdatedSbx.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse createFromOutdatedTpl = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandbox,
                Profile: outdatedSandboxA with { Id = "sbx-new-from-outdated", ActiveVhdxPath = string.Empty, Snapshots = [] },
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(createFromOutdatedTpl.Success);
        Assert.Contains("outdated", createFromOutdatedTpl.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse launchOutdatedSbx = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.LaunchSandbox,
                Launch: new LaunchSandboxRequest(
                    TargetPath: null,
                    Arguments: null,
                    LifecycleMode: LifecycleMode.Persistent,
                    SandboxId: outdatedSandboxA.Id),
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(launchOutdatedSbx.Success);
        Assert.Contains("outdated", launchOutdatedSbx.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse launchOutdatedTpl = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.LaunchSandbox,
                Launch: new LaunchSandboxRequest(
                    TargetPath: null,
                    Arguments: null,
                    LifecycleMode: LifecycleMode.Ephemeral,
                    TemplateId: outdatedTplA.Id),
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(launchOutdatedTpl.Success);
        Assert.Contains("outdated", launchOutdatedTpl.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse saveStateOutdated = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.SaveSandboxState,
                SandboxId: outdatedSandboxA.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(saveStateOutdated.Success);
        Assert.Contains("outdated", saveStateOutdated.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse createSnapOutdated = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.CreateSnapshot,
                SandboxId: outdatedSandboxA.Id,
                Name: "Blocked Snapshot",
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(createSnapOutdated.Success);
        Assert.Contains("outdated", createSnapOutdated.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse rollbackSnapOutdated = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.RollbackSnapshot,
                SandboxId: outdatedSandboxA.Id,
                SnapshotId: outdatedSnapA.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(rollbackSnapOutdated.Success);
        Assert.Contains("outdated", rollbackSnapOutdated.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse deleteSnapOutdated = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteSnapshot,
                SandboxId: outdatedSandboxA.Id,
                SnapshotId: outdatedSnapA.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(deleteSnapOutdated.Success);
        Assert.Contains("outdated", deleteSnapOutdated.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse compactOutdated = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.CompactSandboxDisk,
                SandboxId: outdatedSandboxA.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(compactOutdated.Success);
        Assert.Contains("outdated", compactOutdated.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse updateNetOutdated = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateNetworkAcl,
                UpdateNetworkAcl: new UpdateNetworkAclRequest(
                    outdatedSandboxA.Id,
                    new NetworkProfileConfig(NetworkIsolationMode.InternetOnly)),
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(updateNetOutdated.Success);
        Assert.Contains("outdated", updateNetOutdated.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        // 3. WarmStandbyPool skips outdated DefaultTemplateId and picks the compatible v2 sealed template,
        //    and returns (null, null) when no compatible sealed template exists.
        SandvisorStateDocument mixedState = await _configStore.GetStateAsync(ct);
        (SoftwareTemplateRecord? resolvedTpl, BaseImageRecord? resolvedBase) =
            WarmStandbyPool.ResolveDefaultStandbyTarget(mixedState);
        Assert.NotNull(resolvedTpl);
        Assert.NotNull(resolvedBase);
        Assert.Equal(compatTpl.Id, resolvedTpl.Id);
        Assert.Equal(compatBase.Id, resolvedBase.Id);

        SandvisorStateDocument outdatedOnlyState = mixedState with
        {
            BaseImages = [outdatedBase],
            Templates = [outdatedTplA, outdatedTplB],
            Sandboxes = [outdatedSandboxA, outdatedSandboxB],
        };
        (SoftwareTemplateRecord? noneTpl, BaseImageRecord? noneBase) =
            WarmStandbyPool.ResolveDefaultStandbyTarget(outdatedOnlyState);
        Assert.Null(noneTpl);
        Assert.Null(noneBase);

        // 4. Read-only Behavior Inspector telemetry summary STILL succeeds on the outdated sandbox.
        IpcResponse summaryResp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.GetSandboxTelemetrySummary,
                SandboxId: outdatedSandboxA.Id),
            ct);
        Assert.True(summaryResp.Success, summaryResp.ErrorMessage);
        Assert.NotNull(summaryResp.TelemetrySummary);
        Assert.Equal(1, summaryResp.TelemetrySummary.ProcessCount);

        // 5. Cascade delete MUST reject while a dependent outdated sandbox is running.
        ActiveSandboxSession runningOutdatedSession = CreateSyntheticRunningSession(
            sandboxId: outdatedSandboxA.Id,
            name: outdatedSandboxA.Name,
            templateId: outdatedTplA.Id,
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: outdatedSandboxA.ActiveVhdxPath,
            network: outdatedSandboxA.Network,
            borderAccentHex: outdatedSandboxA.BorderAccentHex,
            ownerSid: PipeSecurityHelper.GetCurrentUserSid(),
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false);
        _orchestrator.RegisterRunningSessionForTesting(runningOutdatedSession);

        IpcResponse blockedCascadeTpl = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteTemplate,
                TemplateId: outdatedTplA.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(blockedCascadeTpl.Success);
        Assert.Contains(outdatedSandboxA.Name, blockedCascadeTpl.ErrorMessage ?? string.Empty, StringComparison.Ordinal);

        IpcResponse blockedCascadeBase = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteBaseImage,
                BaseImageId: outdatedBase.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(blockedCascadeBase.Success);
        Assert.Contains(outdatedSandboxA.Name, blockedCascadeBase.ErrorMessage ?? string.Empty, StringComparison.Ordinal);

        Assert.True(File.Exists(outdatedTplAVhdx));
        Assert.True(File.Exists(outdatedSbxAVhdx));

        IpcResponse stopRunningOutdated = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.StopSandbox,
                SandboxId: outdatedSandboxA.Id),
            ct);
        Assert.True(stopRunningOutdated.Success, stopRunningOutdated.ErrorMessage);

        // 6. One-click Cascade Delete on outdated Template A removes Template A + dependent Sandbox A
        //    (disks, snapshots, saved state, telemetry DB, state) while leaving Template B, Base v1, and v2 chain intact.
        IpcResponse cascadeDeleteTplA = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteTemplate,
                TemplateId: outdatedTplA.Id),
            ct);
        Assert.True(cascadeDeleteTplA.Success, cascadeDeleteTplA.ErrorMessage);
        Assert.NotNull(cascadeDeleteTplA.State);

        Assert.DoesNotContain(cascadeDeleteTplA.State.Templates, t => t.Id == outdatedTplA.Id);
        Assert.DoesNotContain(cascadeDeleteTplA.State.Sandboxes, s => s.Id == outdatedSandboxA.Id);
        Assert.False(File.Exists(outdatedTplAVhdx));
        Assert.False(File.Exists(outdatedTplAVmgs));
        Assert.False(File.Exists(outdatedSbxAVhdx));
        Assert.False(File.Exists(outdatedSbxAVmgs));
        Assert.False(File.Exists(outdatedSbxAVmrs));
        Assert.False(File.Exists(outdatedSnapAVhdx));
        Assert.False(File.Exists(outdatedDbPathA));

        Assert.Contains(cascadeDeleteTplA.State.BaseImages, b => b.Id == outdatedBase.Id);
        Assert.Contains(cascadeDeleteTplA.State.Templates, t => t.Id == outdatedTplB.Id);
        Assert.Contains(cascadeDeleteTplA.State.Sandboxes, s => s.Id == outdatedSandboxB.Id);
        Assert.Contains(cascadeDeleteTplA.State.BaseImages, b => b.Id == compatBase.Id);
        Assert.Contains(cascadeDeleteTplA.State.Templates, t => t.Id == compatTpl.Id);
        Assert.Contains(cascadeDeleteTplA.State.Sandboxes, s => s.Id == compatSandbox.Id);

        // 7. One-click Cascade Delete on outdated BaseImage removes remaining outdated Template B + Sandbox B + BaseImage,
        //    while preserving the entire compatible v2 chain untouched.
        IpcResponse cascadeDeleteBase = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteBaseImage,
                BaseImageId: outdatedBase.Id),
            ct);
        Assert.True(cascadeDeleteBase.Success, cascadeDeleteBase.ErrorMessage);
        Assert.NotNull(cascadeDeleteBase.State);

        Assert.DoesNotContain(cascadeDeleteBase.State.BaseImages, b => b.Id == outdatedBase.Id);
        Assert.DoesNotContain(cascadeDeleteBase.State.Templates, t => t.Id == outdatedTplB.Id);
        Assert.DoesNotContain(cascadeDeleteBase.State.Sandboxes, s => s.Id == outdatedSandboxB.Id);
        Assert.False(File.Exists(outdatedBase.VhdxPath));
        Assert.False(File.Exists(outdatedTplBVhdx));
        Assert.False(File.Exists(outdatedTplBVmgs));
        Assert.False(File.Exists(outdatedSbxBVhdx));
        Assert.False(File.Exists(outdatedDbPathB));

        Assert.Single(cascadeDeleteBase.State.BaseImages, b => b.Id == compatBase.Id);
        Assert.Single(cascadeDeleteBase.State.Templates, t => t.Id == compatTpl.Id);
        Assert.Single(cascadeDeleteBase.State.Sandboxes, s => s.Id == compatSandbox.Id);
        Assert.True(File.Exists(compatBase.VhdxPath));
        Assert.True(File.Exists(compatTpl.VhdxPath));
        Assert.True(File.Exists(compatSandbox.ActiveVhdxPath));
    }

    [Fact]
    public async Task StageTemplateGuestEnvironmentProducesDistinctRandomizedLayoutsCredentialsAndUnattendPerTemplate()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        string hostStagingDir = Path.Combine(_tempRoot, "tpl-stage-host");
        string windowsRootA = Path.Combine(_tempRoot, "tpl-stage-root-a");
        string windowsRootB = Path.Combine(_tempRoot, "tpl-stage-root-b");
        Directory.CreateDirectory(hostStagingDir);
        Directory.CreateDirectory(windowsRootA);
        Directory.CreateDirectory(windowsRootB);

        byte[] agentStubBytes = PeTestHelper.BuildMinimalUnsignedPeBytes("stub-template-guest-agent-pe");
        byte[] wintunStubBytes = "stub-template-wintun-dll"u8.ToArray();
        byte[] hevStubBytes = PeTestHelper.BuildMinimalUnsignedPeBytes("stub-template-hev-tunnel-exe");
        byte[] winFspMsiStubBytes = "stub-template-winfsp-msi"u8.ToArray();

        string hostAgentPath = Path.Combine(hostStagingDir, "Sandvisor.GuestAgent.exe");
        string hostWintunPath = Path.Combine(hostStagingDir, SandvisorConstants.WintunDllFileName);
        string hostHevPath = Path.Combine(hostStagingDir, SandvisorConstants.HevSocks5TunnelFileName);
        string hostWinFspMsiPath = Path.Combine(hostStagingDir, SandvisorConstants.WinFspInstallerFileName);

        await File.WriteAllBytesAsync(hostAgentPath, agentStubBytes, ct);
        await File.WriteAllBytesAsync(hostWintunPath, wintunStubBytes, ct);
        await File.WriteAllBytesAsync(hostHevPath, hevStubBytes, ct);
        await File.WriteAllBytesAsync(hostWinFspMsiPath, winFspMsiStubBytes, ct);

        StagedTemplateGuestEnvironment stagedA = await InvokeStageTemplateGuestEnvironmentToRootAsync(
            target: null,
            windowsRoot: windowsRootA,
            guestAgentBinaryPath: hostAgentPath,
            winFspMsiPath: hostWinFspMsiPath,
            processorArchitecture: "amd64",
            imageLanguage: "en-US",
            cancellationToken: ct);

        StagedTemplateGuestEnvironment stagedB = await InvokeStageTemplateGuestEnvironmentToRootAsync(
            target: null,
            windowsRoot: windowsRootB,
            guestAgentBinaryPath: hostAgentPath,
            winFspMsiPath: hostWinFspMsiPath,
            processorArchitecture: "amd64",
            imageLanguage: "zh-CN",
            cancellationToken: ct);

        GuestEnvironmentLayout layoutA = stagedA.Layout;
        GuestEnvironmentLayout layoutB = stagedB.Layout;

        // 1. Both templates receive distinct randomized paths, service/pipe/ETW identities, computer names, and credentials.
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

        Assert.Equal(SandvisorConstants.DefaultGuestUsername, stagedA.GuestUsername);
        Assert.Equal(SandvisorConstants.DefaultGuestUsername, stagedB.GuestUsername);
        Assert.False(string.IsNullOrWhiteSpace(stagedA.ProtectedPasswordBase64));
        Assert.False(string.IsNullOrWhiteSpace(stagedB.ProtectedPasswordBase64));
        Assert.NotEqual(stagedA.ProtectedPasswordBase64, stagedB.ProtectedPasswordBase64, StringComparer.Ordinal);

        string plainPasswordA = BaseImageBuilder.UnprotectPassword(stagedA.ProtectedPasswordBase64);
        string plainPasswordB = BaseImageBuilder.UnprotectPassword(stagedB.ProtectedPasswordBase64);
        Assert.Equal(24, plainPasswordA.Length);
        Assert.Equal(24, plainPasswordB.Length);
        Assert.NotEqual(plainPasswordA, plainPasswordB, StringComparer.Ordinal);

        // 2. Verify staged binaries, randomized WinFsp INSTALLDIR escaping, valid Unattend.xml, SetupComplete.cmd,
        //    and zero product-name leaks across both template roots.
        (string Root, StagedTemplateGuestEnvironment Staged, string PlainPassword, string ExpectedLanguage)[] stagedRoots =
        [
            (windowsRootA, stagedA, plainPasswordA, "en-US"),
            (windowsRootB, stagedB, plainPasswordB, "zh-CN"),
        ];

        XNamespace unattendNs = "urn:schemas-microsoft-com:unattend";

        foreach ((string root, StagedTemplateGuestEnvironment staged, string plainPassword, string expectedLanguage) in stagedRoots)
        {
            GuestEnvironmentLayout layout = staged.Layout;

            Assert.StartsWith("DESKTOP-", layout.GuestComputerName, StringComparison.Ordinal);
            Assert.Equal(15, layout.GuestComputerName.Length);
            Assert.All(
                layout.GuestComputerName[8..],
                ch => Assert.True(char.IsAsciiLetterUpper(ch) || char.IsAsciiDigit(ch)));
            Assert.False(string.IsNullOrWhiteSpace(layout.GuestVpnAdapterName));

            string stagedAgentPath = Path.Combine(
                root,
                GuestEnvironmentLayoutGenerator.ToRelativeVolumePath(layout.GuestAgentExecutablePath));
            Assert.True(File.Exists(stagedAgentPath));
            Assert.Equal(agentStubBytes, await File.ReadAllBytesAsync(stagedAgentPath, ct));

            string stagedVpnDir = Path.Combine(
                root,
                GuestEnvironmentLayoutGenerator.ToRelativeVolumePath(layout.GuestVpnDirectory));
            string stagedVpnExePath = Path.Combine(stagedVpnDir, layout.GuestVpnTunnelFileName);
            string stagedWintunPath = Path.Combine(stagedVpnDir, SandvisorConstants.WintunDllFileName);
            Assert.True(File.Exists(stagedVpnExePath));
            Assert.Equal(hevStubBytes, await File.ReadAllBytesAsync(stagedVpnExePath, ct));
            Assert.True(File.Exists(stagedWintunPath));
            Assert.Equal(wintunStubBytes, await File.ReadAllBytesAsync(stagedWintunPath, ct));
            Assert.False(File.Exists(Path.Combine(stagedVpnDir, SandvisorConstants.HevSocks5TunnelFileName)));

            string windowsTempDir = Path.Combine(root, "Windows", "Temp");
            string stagedMsiPath = Assert.Single(Directory.GetFiles(windowsTempDir, "pkg_*.msi"));
            string stagedMsiGuestPath = $@"C:\Windows\Temp\{Path.GetFileName(stagedMsiPath)}";
            Assert.Equal(winFspMsiStubBytes, await File.ReadAllBytesAsync(stagedMsiPath, ct));

            string stagedProvisionPath = Assert.Single(Directory.GetFiles(windowsTempDir, "prov_*.cmd"));
            string provisionGuestPath = $@"C:\Windows\Temp\{Path.GetFileName(stagedProvisionPath)}";
            string provisionText = await File.ReadAllTextAsync(stagedProvisionPath, ct);

            string trimmedWinFspDir = layout.GuestWinFspInstallDirectory.TrimEnd('\\');
            Assert.Contains($"INSTALLDIR=\"{trimmedWinFspDir}\\\\\"", provisionText, StringComparison.Ordinal);
            Assert.Contains($"sc.exe create {layout.GuestAgentServiceName}", provisionText, StringComparison.Ordinal);
            Assert.Contains($"--service-name {layout.GuestAgentServiceName}", provisionText, StringComparison.Ordinal);
            Assert.Contains($"--pipe {layout.GuestRailTrackerPipeName}", provisionText, StringComparison.Ordinal);
            Assert.Contains($"--etw-session {layout.GuestEtwSessionName}", provisionText, StringComparison.Ordinal);
            Assert.Contains($"--vpn-exe \\\"{layout.GuestVpnTunnelExecutablePath}\\\"", provisionText, StringComparison.Ordinal);
            Assert.Contains($"--vpn-adapter {layout.GuestVpnAdapterName}", provisionText, StringComparison.Ordinal);

            string unattendPath = Path.Combine(root, "Windows", "Panther", "Unattend.xml");
            Assert.True(File.Exists(unattendPath));
            string unattendXml = await File.ReadAllTextAsync(unattendPath, ct);
            XDocument parsedUnattend = XDocument.Parse(unattendXml);

            Assert.Equal(
                layout.GuestComputerName,
                parsedUnattend.Descendants(unattendNs + "ComputerName").Single().Value);
            Assert.Equal(
                expectedLanguage,
                parsedUnattend.Descendants(unattendNs + "UILanguage").Single().Value);
            Assert.Equal(
                staged.GuestUsername,
                parsedUnattend.Descendants(unattendNs + "LocalAccount").Single().Element(unattendNs + "Name")?.Value);
            Assert.Equal(
                plainPassword,
                parsedUnattend.Descendants(unattendNs + "Password").Single().Element(unattendNs + "Value")?.Value);
            Assert.Contains(
                provisionGuestPath,
                parsedUnattend.Descendants(unattendNs + "RunSynchronousCommand").Single().Element(unattendNs + "Path")?.Value ?? string.Empty,
                StringComparison.Ordinal);

            string setupCompletePath = Path.Combine(root, "Windows", "Setup", "Scripts", "SetupComplete.cmd");
            Assert.True(File.Exists(setupCompletePath));
            string setupCompleteText = await File.ReadAllTextAsync(setupCompletePath, ct);

            Assert.Contains($"call \"{provisionGuestPath}\"", setupCompleteText, StringComparison.Ordinal);
            Assert.Contains("del /f /q \"C:\\Windows\\Panther\\Unattend.xml\"", setupCompleteText, StringComparison.Ordinal);
            int deleteMsiIndex = setupCompleteText.IndexOf(
                $"del /f /q \"{stagedMsiGuestPath}\"",
                StringComparison.Ordinal);
            int deleteProvisionIndex = setupCompleteText.IndexOf(
                $"del /f /q \"{provisionGuestPath}\"",
                StringComparison.Ordinal);
            int startAgentIndex = setupCompleteText.IndexOf(
                $"sc.exe start {layout.GuestAgentServiceName}",
                StringComparison.Ordinal);
            Assert.True(deleteMsiIndex >= 0);
            Assert.True(deleteProvisionIndex >= 0);
            Assert.True(startAgentIndex > deleteMsiIndex);
            Assert.True(startAgentIndex > deleteProvisionIndex);
            Assert.Contains("del /f /q C:\\Windows\\Setup\\Scripts\\SetupComplete.cmd", setupCompleteText, StringComparison.Ordinal);

            foreach (string forbidden in s_forbiddenGuestFingerprintTokens)
            {
                Assert.DoesNotContain(forbidden, unattendXml, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain(forbidden, provisionText, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain(forbidden, setupCompleteText, StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    [Fact]
    public async Task TemplateOnlyOutdatedLifecycleAllowsNewTemplateOnCompatibleBaseAndCascadeDeletesOutdatedTemplate()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        DateTimeOffset now = DateTimeOffset.UtcNow;

        // 1. Seed a compatible pure v2 BaseImage + outdated v1 templates (sealed + draft) + derived sandbox on that v2 base.
        BaseImageRecord compatBase = await SeedBaseImageAsync(
            "base-pure-v2-reusable",
            "Windows 11 Pro Pure v2 Base",
            ct,
            guestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);

        string outdatedSealedVhdx = Path.Combine(_configStore.TemplatesDirectory, "tpl-v1-on-v2-sealed.vhdx");
        _vhdxManager.CreateDifferencingVhdx(outdatedSealedVhdx, compatBase.VhdxPath);
        _vhdxManager.SetReadOnlyLock(outdatedSealedVhdx, readOnly: true);
        string outdatedSealedVmgs = Path.ChangeExtension(outdatedSealedVhdx, ".vmgs");
        await File.WriteAllBytesAsync(outdatedSealedVmgs, [0x11, 0x22], ct);

        var outdatedSealedTpl = new SoftwareTemplateRecord(
            Id: "tpl-v1-on-v2-sealed",
            Name: "Outdated v1 Sealed Template",
            Description: "Template requiring guest-layer recreation while base image stays valid",
            BaseImageId: compatBase.Id,
            VhdxPath: outdatedSealedVhdx,
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion);
        await _configStore.UpsertTemplateAsync(outdatedSealedTpl, ct);

        string outdatedDraftVhdx = Path.Combine(_configStore.TemplatesDirectory, "tpl-v1-on-v2-draft.vhdx");
        _vhdxManager.CreateDifferencingVhdx(outdatedDraftVhdx, compatBase.VhdxPath);
        _vhdxManager.SetReadOnlyLock(outdatedDraftVhdx, readOnly: false);

        var outdatedDraftTpl = new SoftwareTemplateRecord(
            Id: "tpl-v1-on-v2-draft",
            Name: "Outdated v1 Draft Template",
            Description: "Draft template with legacy template environment version",
            BaseImageId: compatBase.Id,
            VhdxPath: outdatedDraftVhdx,
            InstalledSoftware: [],
            IsSealedReadOnly: false,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion);
        await _configStore.UpsertTemplateAsync(outdatedDraftTpl, ct);

        string derivedSbxDir = Path.Combine(_configStore.SandboxesDirectory, "sbx-v1-tpl-derived");
        string derivedSbxVhdx = Path.Combine(derivedSbxDir, "active.vhdx");
        _vhdxManager.CreateDifferencingVhdx(derivedSbxVhdx, outdatedSealedVhdx);
        string derivedSnapVhdx = Path.Combine(_configStore.SnapshotsDirectory, "sbx-v1-tpl-derived", "snap-v1-tpl.vhdx");
        _vhdxManager.CreateSnapshot(derivedSbxVhdx, derivedSnapVhdx, derivedSbxVhdx);
        string derivedSbxVmgs = Path.ChangeExtension(derivedSbxVhdx, ".vmgs");
        string derivedSbxVmrs = Path.Combine(derivedSbxDir, "saved.vmrs");
        await File.WriteAllBytesAsync(derivedSbxVmgs, [0x33, 0x44], ct);
        await File.WriteAllBytesAsync(derivedSbxVmrs, [0x55, 0x66], ct);

        var derivedSandbox = new SandboxProfile(
            Id: "sbx-v1-tpl-derived",
            Name: "Derived Sandbox On Outdated Template",
            TemplateId: outdatedSealedTpl.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: derivedSbxVhdx,
            SavedStateFilePath: derivedSbxVmrs,
            Resources: new ResourceQuotaSettings(ProcessorCount: 2, MemoryLimitMb: 2048),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [new SnapshotRecord("snap-v1-tpl", "Legacy Snap", derivedSnapVhdx, now)],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: false,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);
        await _configStore.UpsertSandboxAsync(derivedSandbox, ct);

        _orchestrator.TelemetryCoordinator.MergeGuestBatch(
            derivedSandbox.Id,
            derivedSandbox.Name,
            new GuestTelemetryBatch(
                LastSequence: 1,
                Processes:
                [
                    new TelemetryProcessRecord(
                        ProcessId: 710_001,
                        ParentProcessId: 701_001,
                        ImageName: "tpl-legacy-sample.exe",
                        ImagePath: @"C:\Users\Public\Desktop\tpl-legacy-sample.exe",
                        CommandLine: null,
                        StartedAtUtc: now.AddMinutes(-1),
                        IsAlive: false,
                        IsTrackedRoot: true),
                ],
                Files: [],
                Registry: [],
                Network: []));
        string derivedDbPath = SandboxTelemetryDatabase.GetDatabasePath(_configStore.DataRootPath, derivedSandbox.Id);
        Assert.True(File.Exists(derivedDbPath));

        // 2. Verify dual-layer compatibility policy: base image is valid, v1 templates and derived sandbox are outdated.
        SandvisorStateDocument initialState = await _configStore.GetStateAsync(ct);
        Assert.False(GuestEnvironmentCompatibility.IsBaseImageOutdated(compatBase));
        Assert.True(GuestEnvironmentCompatibility.IsTemplateOutdated(initialState, outdatedSealedTpl));
        Assert.True(GuestEnvironmentCompatibility.IsTemplateOutdated(initialState, outdatedDraftTpl));
        Assert.True(GuestEnvironmentCompatibility.IsSandboxOutdated(initialState, derivedSandbox));
        Assert.True(GuestEnvironmentCompatibility.HasAnyCompatibleBaseImage(initialState));
        Assert.False(GuestEnvironmentCompatibility.HasAnyCompatibleTemplate(initialState));
        Assert.False(GuestEnvironmentCompatibility.HasAnyCompatibleSealedTemplate(initialState));
        Assert.True(GuestEnvironmentCompatibility.HasOutdatedTemplatesWithoutCompatible(initialState));

        // 3. Mutating and launch commands on outdated v1 templates and derived sandbox are rejected cleanly.
        IpcResponse cloneBlocked = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.CloneTemplate,
                TemplateId: outdatedSealedTpl.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(cloneBlocked.Success);
        Assert.Contains("outdated", cloneBlocked.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse maintBlocked = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.StartTemplateMaintenance,
                TemplateId: outdatedSealedTpl.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(maintBlocked.Success);
        Assert.Contains("outdated", maintBlocked.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse sealBlocked = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.SealTemplate,
                TemplateId: outdatedDraftTpl.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(sealBlocked.Success);
        Assert.Contains("outdated", sealBlocked.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse launchSandboxBlocked = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.LaunchSandbox,
                Launch: new LaunchSandboxRequest(
                    TargetPath: null,
                    Arguments: null,
                    LifecycleMode: LifecycleMode.Persistent,
                    SandboxId: derivedSandbox.Id),
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(launchSandboxBlocked.Success);
        Assert.Contains("outdated", launchSandboxBlocked.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse launchTemplateBlocked = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.LaunchSandbox,
                Launch: new LaunchSandboxRequest(
                    TargetPath: null,
                    Arguments: null,
                    LifecycleMode: LifecycleMode.Ephemeral,
                    TemplateId: outdatedSealedTpl.Id),
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(launchTemplateBlocked.Success);
        Assert.Contains("outdated", launchTemplateBlocked.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse upsertSandboxBlocked = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandbox,
                Profile: derivedSandbox with { Name = "Attempted Edit" },
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(upsertSandboxBlocked.Success);
        Assert.Contains("outdated", upsertSandboxBlocked.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        // Read-only telemetry review still succeeds on the outdated sandbox.
        IpcResponse telemetrySummaryResp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.GetSandboxTelemetrySummary,
                SandboxId: derivedSandbox.Id),
            ct);
        Assert.True(telemetrySummaryResp.Success, telemetrySummaryResp.ErrorMessage);
        Assert.Equal(1, telemetrySummaryResp.TelemetrySummary?.ProcessCount);

        // 4. Creating a brand-new v2 template on the SAME compatible v2 base image SUCCEEDS without re-importing the ISO
        //    and auto-seals immediately so it is ready to launch.
        SoftwareTemplateRecord freshV2Sealed = await CreateTemplateViaPipeAsync("Fresh v2 Template", compatBase.Id, ct);
        Assert.True(freshV2Sealed.IsSealedReadOnly);
        Assert.Equal(GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion, freshV2Sealed.TemplateEnvironmentVersion);

        SandvisorStateDocument stateAfterNewSeal = await _configStore.GetStateAsync(ct);
        Assert.True(GuestEnvironmentCompatibility.HasAnyCompatibleTemplate(stateAfterNewSeal));
        Assert.True(GuestEnvironmentCompatibility.HasAnyCompatibleSealedTemplate(stateAfterNewSeal));
        Assert.False(GuestEnvironmentCompatibility.HasOutdatedTemplatesWithoutCompatible(stateAfterNewSeal));
        Assert.False(GuestEnvironmentCompatibility.IsTemplateOutdated(stateAfterNewSeal, freshV2Sealed));

        // 5. One-click cascade DeleteTemplate removes the outdated v1 template + dependent sandbox + telemetry DB,
        //    while preserving the compatible v2 base image and newly created v2 template intact.
        IpcResponse cascadeDeleteSealed = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteTemplate,
                TemplateId: outdatedSealedTpl.Id),
            ct);
        Assert.True(cascadeDeleteSealed.Success, cascadeDeleteSealed.ErrorMessage);
        Assert.NotNull(cascadeDeleteSealed.State);

        Assert.DoesNotContain(cascadeDeleteSealed.State.Templates, t => t.Id == outdatedSealedTpl.Id);
        Assert.DoesNotContain(cascadeDeleteSealed.State.Sandboxes, s => s.Id == derivedSandbox.Id);
        Assert.False(File.Exists(outdatedSealedVhdx));
        Assert.False(File.Exists(outdatedSealedVmgs));
        Assert.False(File.Exists(derivedSbxVhdx));
        Assert.False(File.Exists(derivedSnapVhdx));
        Assert.False(File.Exists(derivedSbxVmgs));
        Assert.False(File.Exists(derivedSbxVmrs));
        Assert.False(File.Exists(derivedDbPath));

        Assert.Contains(cascadeDeleteSealed.State.BaseImages, b => b.Id == compatBase.Id);
        Assert.Contains(cascadeDeleteSealed.State.Templates, t => t.Id == freshV2Sealed.Id);
        Assert.True(File.Exists(compatBase.VhdxPath));
        Assert.True(File.Exists(freshV2Sealed.VhdxPath));

        IpcResponse deleteDraftResp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteTemplate,
                TemplateId: outdatedDraftTpl.Id),
            ct);
        Assert.True(deleteDraftResp.Success, deleteDraftResp.ErrorMessage);
        Assert.NotNull(deleteDraftResp.State);
        Assert.False(File.Exists(outdatedDraftVhdx));
        Assert.Single(deleteDraftResp.State.BaseImages, b => b.Id == compatBase.Id);
        Assert.Single(deleteDraftResp.State.Templates, t => t.Id == freshV2Sealed.Id);
    }

    [Fact]
    public async Task AsyncTemplateBuildLifecycleEnforcesConcurrencyBaseDeleteGuardCancelCleanupCloneAndRedaction()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        BaseImageRecord baseImage = await SeedBaseImageAsync(
            "base-async-build",
            "Windows 11 Pro Async Base",
            ct,
            guestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);

        // 1. Gate an in-flight template build via TemplateProvisioningHook to test GetStatus progress,
        //    single-build concurrency guard, BaseImage delete guard, and CancelTemplateBuild disk cleanup.
        var hookEnteredTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var allowContinueTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        string? capturedCanceledVhdxPath = null;

        Volatile.Write(
            ref _templateProvisioningHookOverride,
            async (_, templateVhdxPath, reportStep, buildCt) =>
            {
                Volatile.Write(ref capturedCanceledVhdxPath, templateVhdxPath);
                reportStep("TemplateStep.StagingGuest", 35, null, false);
                hookEnteredTcs.TrySetResult();
                await allowContinueTcs.Task.WaitAsync(buildCt).ConfigureAwait(false);
                GuestEnvironmentLayout layout = GuestEnvironmentLayoutGenerator.Generate();
                string protectedPwd = BaseImageBuilder.ProtectPassword($"GatedPass!{Guid.NewGuid():N}"[..20]);
                return new StagedTemplateGuestEnvironment(layout, SandvisorConstants.DefaultGuestUsername, protectedPwd);
            });

        try
        {
            IpcResponse startResp = await _client.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommandNames.CreateTemplate,
                    CreateTemplate: new CreateTemplateRequest(
                        Name: "Canceled Draft Template",
                        Description: "Gated build to verify cancel cleanup",
                        BaseImageId: baseImage.Id),
                    ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
                ct);
            Assert.True(startResp.Success, startResp.ErrorMessage);
            Assert.NotNull(startResp.TemplateBuildProgress);
            Assert.False(startResp.TemplateBuildProgress.IsCompleted);
            Assert.Equal("Canceled Draft Template", startResp.TemplateBuildProgress.TargetName);

            await hookEnteredTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
            string? canceledVhdxPath = Volatile.Read(ref capturedCanceledVhdxPath);
            Assert.NotNull(canceledVhdxPath);
            Assert.False(string.IsNullOrWhiteSpace(canceledVhdxPath));
            Assert.True(File.Exists(canceledVhdxPath));

            // GetStatus surfaces live TemplateBuildProgress while build is in progress.
            IpcResponse statusWhileBuilding = await _client.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
                ct);
            Assert.True(statusWhileBuilding.Success, statusWhileBuilding.ErrorMessage);
            Assert.NotNull(statusWhileBuilding.TemplateBuildProgress);
            Assert.False(statusWhileBuilding.TemplateBuildProgress.IsCompleted);
            Assert.Equal("Canceled Draft Template", statusWhileBuilding.TemplateBuildProgress.TargetName);
            Assert.Equal(
                startResp.TemplateBuildProgress.OperationId,
                statusWhileBuilding.TemplateBuildProgress.OperationId);

            // Second concurrent CreateTemplate is rejected with ServiceErr.TemplateBuildAlreadyRunning.
            IpcResponse concurrentResp = await _client.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommandNames.CreateTemplate,
                    CreateTemplate: new CreateTemplateRequest(
                        Name: "Concurrent Second Template",
                        Description: "Should be rejected",
                        BaseImageId: baseImage.Id),
                    ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
                ct);
            Assert.False(concurrentResp.Success);
            using (SandvisorLocalizer.BeginScope(SandvisorLocalizer.EnglishLanguageCode))
            {
                Assert.Equal(
                    SandvisorLocalizer.Get("ServiceErr.TemplateBuildAlreadyRunning"),
                    concurrentResp.ErrorMessage);
            }

            Assert.NotNull(concurrentResp.TemplateBuildProgress);

            // DeleteBaseImage on the active base image is rejected with ServiceErr.BaseImageInUseByTemplateBuild.
            IpcResponse deleteActiveBaseResp = await _client.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommandNames.DeleteBaseImage,
                    BaseImageId: baseImage.Id,
                    ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
                ct);
            Assert.False(deleteActiveBaseResp.Success);
            using (SandvisorLocalizer.BeginScope(SandvisorLocalizer.EnglishLanguageCode))
            {
                Assert.Equal(
                    SandvisorLocalizer.Format("ServiceErr.BaseImageInUseByTemplateBuild", baseImage.Name),
                    deleteActiveBaseResp.ErrorMessage);
            }

            Assert.True(File.Exists(baseImage.VhdxPath));

            // CancelTemplateBuild aborts cleanly, deletes partial tpl-*.vhdx, persists nothing, and marks completed with error.
            IpcResponse cancelResp = await _client.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommandNames.CancelTemplateBuild,
                    ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
                ct);
            Assert.True(cancelResp.Success, cancelResp.ErrorMessage);
            Assert.NotNull(cancelResp.TemplateBuildProgress);
            Assert.NotNull(cancelResp.State);
            Assert.True(cancelResp.TemplateBuildProgress.IsCompleted);
            Assert.Equal("BuildStep.Canceled", cancelResp.TemplateBuildProgress.StageKey);
            Assert.False(string.IsNullOrWhiteSpace(cancelResp.TemplateBuildProgress.ErrorMessage));
            Assert.False(File.Exists(canceledVhdxPath));
            Assert.Empty(cancelResp.State.Templates);

            SandvisorStateDocument reloadedAfterCancel = await _configStore.ReloadAsync(ct);
            Assert.Empty(reloadedAfterCancel.Templates);
        }
        finally
        {
            allowContinueTcs.TrySetCanceled(ct);
            Volatile.Write(ref _templateProvisioningHookOverride, null);
        }

        // 2. Completed manual CreateTemplate auto-seals read-only with v2 TemplateEnvironmentVersion
        //    and populated randomized Guest* layout + DPAPI credentials.
        SoftwareTemplateRecord sealedTemplate = await CreateTemplateViaPipeAsync(
            "Provisioned Ready Template",
            baseImage.Id,
            ct);

        Assert.True(sealedTemplate.IsSealedReadOnly);
        Assert.Equal(GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion, sealedTemplate.TemplateEnvironmentVersion);
        Assert.Equal(SandvisorConstants.DefaultGuestUsername, sealedTemplate.GuestUsername);
        Assert.Null(sealedTemplate.ProtectedPasswordBase64);
        Assert.False(string.IsNullOrWhiteSpace(sealedTemplate.GuestAgentExecutablePath));
        Assert.False(string.IsNullOrWhiteSpace(sealedTemplate.GuestAgentServiceName));
        Assert.False(string.IsNullOrWhiteSpace(sealedTemplate.GuestRailTrackerPipeName));
        Assert.False(string.IsNullOrWhiteSpace(sealedTemplate.GuestEtwSessionName));
        Assert.False(string.IsNullOrWhiteSpace(sealedTemplate.GuestVpnDirectory));
        Assert.False(string.IsNullOrWhiteSpace(sealedTemplate.GuestVpnTunnelExecutablePath));
        Assert.False(string.IsNullOrWhiteSpace(sealedTemplate.GuestVpnAdapterName));
        Assert.False(string.IsNullOrWhiteSpace(sealedTemplate.GuestWinFspInstallDirectory));
        Assert.False(string.IsNullOrWhiteSpace(sealedTemplate.GuestComputerName));
        Assert.True(File.Exists(sealedTemplate.VhdxPath));
        Assert.True((File.GetAttributes(sealedTemplate.VhdxPath) & FileAttributes.ReadOnly) != 0);

        SoftwareTemplateRecord? storedSealed = await _configStore.GetTemplateAsync(sealedTemplate.Id, ct);
        Assert.NotNull(storedSealed);
        Assert.False(string.IsNullOrWhiteSpace(storedSealed.ProtectedPasswordBase64));
        Assert.False(string.IsNullOrWhiteSpace(BaseImageBuilder.UnprotectPassword(storedSealed.ProtectedPasswordBase64)));

        // 3. CloneTemplate -> verify clone preserves TemplateEnvironmentVersion and all Guest* layout + credentials on disk
        //    while redacting ProtectedPasswordBase64 over IPC.
        IpcResponse cloneResp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.CloneTemplate,
                TemplateId: sealedTemplate.Id,
                Name: "Provisioned Cloned Template"),
            ct);
        Assert.True(cloneResp.Success, cloneResp.ErrorMessage);
        Assert.NotNull(cloneResp.Template);
        SoftwareTemplateRecord clonedTemplate = cloneResp.Template;

        Assert.False(clonedTemplate.IsSealedReadOnly);
        Assert.Equal(sealedTemplate.TemplateEnvironmentVersion, clonedTemplate.TemplateEnvironmentVersion);
        Assert.Equal(sealedTemplate.GuestUsername, clonedTemplate.GuestUsername);
        Assert.Null(clonedTemplate.ProtectedPasswordBase64);
        Assert.Equal(sealedTemplate.GuestAgentExecutablePath, clonedTemplate.GuestAgentExecutablePath);
        Assert.Equal(sealedTemplate.GuestAgentServiceName, clonedTemplate.GuestAgentServiceName);
        Assert.Equal(sealedTemplate.GuestRailTrackerPipeName, clonedTemplate.GuestRailTrackerPipeName);
        Assert.Equal(sealedTemplate.GuestEtwSessionName, clonedTemplate.GuestEtwSessionName);
        Assert.Equal(sealedTemplate.GuestVpnDirectory, clonedTemplate.GuestVpnDirectory);
        Assert.Equal(sealedTemplate.GuestVpnTunnelExecutablePath, clonedTemplate.GuestVpnTunnelExecutablePath);
        Assert.Equal(sealedTemplate.GuestVpnAdapterName, clonedTemplate.GuestVpnAdapterName);
        Assert.Equal(sealedTemplate.GuestWinFspInstallDirectory, clonedTemplate.GuestWinFspInstallDirectory);
        Assert.Equal(sealedTemplate.GuestComputerName, clonedTemplate.GuestComputerName);

        SoftwareTemplateRecord? storedCloned = await _configStore.GetTemplateAsync(clonedTemplate.Id, ct);
        Assert.NotNull(storedCloned);
        Assert.Equal(storedSealed.ProtectedPasswordBase64, storedCloned.ProtectedPasswordBase64);

        // 4. ExportDiagnostics redacts ProtectedPasswordBase64 on SoftwareTemplateRecord as well as BaseImageRecord
        //    without mutating persisted state.json.
        string redactedExportPath = Path.Combine(_tempRoot, "template-redacted-diag.zip");
        IpcResponse exportResp = await _client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.ExportDiagnostics, Path: redactedExportPath),
            ct);
        Assert.True(exportResp.Success, exportResp.ErrorMessage);
        Assert.NotNull(exportResp.DiagnosticBundlePath);
        Assert.False(string.IsNullOrWhiteSpace(exportResp.DiagnosticBundlePath));

        using (ZipArchive archive = ZipFile.OpenRead(exportResp.DiagnosticBundlePath))
        {
            string redactedStateJson = await ReadZipEntryTextAsync(archive, "state-redacted.json", ct);
            Assert.DoesNotContain(storedSealed.ProtectedPasswordBase64, redactedStateJson, StringComparison.Ordinal);

            SandvisorStateDocument? redactedState = JsonSerializer.Deserialize(
                redactedStateJson,
                SandvisorStateJsonContext.Default.SandvisorStateDocument);
            Assert.NotNull(redactedState);
            Assert.Equal("[REDACTED]", Assert.Single(redactedState.BaseImages).ProtectedPasswordBase64);
            Assert.Equal(2, redactedState.Templates.Count);
            Assert.All(redactedState.Templates, t => Assert.Equal("[REDACTED]", t.ProtectedPasswordBase64));
        }

        SandvisorStateDocument persistedState = await _configStore.ReloadAsync(ct);
        SoftwareTemplateRecord persistedSealed = Assert.Single(persistedState.Templates, t => t.Id == sealedTemplate.Id);
        Assert.Equal(storedSealed.ProtectedPasswordBase64, persistedSealed.ProtectedPasswordBase64);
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
        string ownerSid = PipeSecurityHelper.GetCurrentUserSid();
        var caller = new CallerIdentityInfo(Environment.ProcessId, ownerSid);

        var probeResponses = new ConcurrentDictionary<Guid, Func<GuestControlResponse?>>();
        var vmExitSources = new ConcurrentDictionary<Guid, TaskCompletionSource<string?>>();
        var activityLog = new ActivityLogStore();
        var hcsComputeManager = new HcsComputeManager();
        using var hcnNetworkManager = new HcnNetworkManager();
        await using var warmStandbyPool = new WarmStandbyPool(
            _configStore,
            hcsComputeManager,
            hcnNetworkManager,
            _vhdxManager);
        var guestControlClient = new GuestControlClient();

        var runtimeCoordinator = new SandboxRuntimeCoordinator(
            _configStore,
            hcsComputeManager,
            hcnNetworkManager,
            _vhdxManager,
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
            _configStore,
            guestControlClient,
            runtimeCoordinator,
            activityLog: activityLog);

        string dbPathB = SandboxTelemetryDatabase.GetDatabasePath(_configStore.DataRootPath, sandboxB.Id);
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
    public async Task AsyncCreateTemplateAutoSealsSetsDefaultAndFiresStandbyHook()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        BaseImageRecord baseImage = await SeedBaseImageAsync("base-autoseal-01", "Win11 AutoSeal Base", ct);

        SandvisorGlobalSettings initialSettings = await _configStore.GetSettingsAsync(ct);
        await _configStore.UpdateSettingsAsync(initialSettings with { DefaultTemplateId = null }, ct);
        Assert.Null((await _configStore.GetStateAsync(ct)).Settings.DefaultTemplateId);

        var sealedCallbacks = new ConcurrentQueue<SoftwareTemplateRecord>();
        TaskCompletionSource<SoftwareTemplateRecord> nextSealTcs =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        using var allowFirstCallbackExit = new ManualResetEventSlim(initialState: false);
        int callbackCount = 0;

        await using var provisioningService = new TemplateProvisioningService(
            _configStore,
            _vhdxManager,
            new BaseImageBuilder(_vhdxManager),
            new HcsComputeManager(),
            new GuestControlClient(),
            NullLogger.Instance,
            orchestratorToken: ct,
            activityLog: new ActivityLogStore(),
            provisioningHook: RunTestTemplateProvisioningHookAsync,
            onTemplateSealed: sealedTemplate =>
            {
                sealedCallbacks.Enqueue(sealedTemplate);
                Volatile.Read(ref nextSealTcs).TrySetResult(sealedTemplate);
                if (Interlocked.Increment(ref callbackCount) == 1)
                {
                    allowFirstCallbackExit.Wait(ct);
                }
            });

        async Task<SoftwareTemplateRecord> WaitForTemplateCompletionAsync(string name, string operationId)
        {
            DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(15);
            while (DateTimeOffset.UtcNow < deadline)
            {
                IpcResponse progressResp = await provisioningService.HandleGetTemplateBuildProgressAsync(
                    Guid.NewGuid().ToString("N"),
                    ct);
                Assert.True(progressResp.Success, progressResp.ErrorMessage);

                BuildProgressInfo? progress = progressResp.TemplateBuildProgress;
                if (progress is { IsCompleted: true }
                    && string.Equals(progress.OperationId, operationId, StringComparison.Ordinal))
                {
                    Assert.True(
                        string.IsNullOrWhiteSpace(progress.ErrorMessage),
                        $"Async template build failed: {progress.ErrorMessage}");
                    Assert.NotNull(progressResp.Template);
                    return progressResp.Template;
                }

                await Task.Delay(TimeSpan.FromMilliseconds(20), ct);
            }

            Assert.Fail($"Timed out waiting for async template '{name}' build to complete.");
            throw new UnreachableException();
        }

        // 1. First template auto-seals read-only, sets DefaultTemplateId from null, and invokes onTemplateSealed
        //    BEFORE publishing IsCompleted=true and releasing active-build ownership atomically.
        SoftwareTemplateRecord firstTemplate;
        SoftwareTemplateRecord firstCallbackTemplate;
        try
        {
            IpcResponse firstStartResp = await provisioningService.HandleCreateTemplateAsync(
                Guid.NewGuid().ToString("N"),
                new CreateTemplateRequest("Auto-Sealed First", "Auto-seal integration test", baseImage.Id),
                ct);
            Assert.True(firstStartResp.Success, firstStartResp.ErrorMessage);
            Assert.NotNull(firstStartResp.TemplateBuildProgress);
            string firstOpId = firstStartResp.TemplateBuildProgress.OperationId;

            firstCallbackTemplate = await nextSealTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

            // While post-seal callback/cleanup is still running, progress must NOT report IsCompleted=true yet.
            IpcResponse midCallbackProgress = await provisioningService.HandleGetTemplateBuildProgressAsync(
                Guid.NewGuid().ToString("N"),
                ct);
            Assert.True(midCallbackProgress.Success, midCallbackProgress.ErrorMessage);
            Assert.NotNull(midCallbackProgress.TemplateBuildProgress);
            Assert.Equal(firstOpId, midCallbackProgress.TemplateBuildProgress.OperationId);
            Assert.False(midCallbackProgress.TemplateBuildProgress.IsCompleted);
            Assert.True(provisioningService.IsBuildRunning);
            Assert.True(provisioningService.IsBuildingOnBaseImage(baseImage.Id));

            allowFirstCallbackExit.Set();
            firstTemplate = await WaitForTemplateCompletionAsync("Auto-Sealed First", firstOpId);
        }
        finally
        {
            allowFirstCallbackExit.Set();
        }

        // The instant IsCompleted=true is observed, active-build ownership must already be released
        // so an immediate back-to-back CreateTemplate cannot race ServiceErr.TemplateBuildAlreadyRunning.
        Assert.False(provisioningService.IsBuildRunning);
        Assert.False(provisioningService.IsBuildingOnBaseImage(baseImage.Id));

        // 2. Immediately start second template right after first completion; also auto-seals and keeps DefaultTemplateId pinned.
        var secondSealTcs = new TaskCompletionSource<SoftwareTemplateRecord>(TaskCreationOptions.RunContinuationsAsynchronously);
        Volatile.Write(ref nextSealTcs, secondSealTcs);

        IpcResponse secondStartResp = await provisioningService.HandleCreateTemplateAsync(
            Guid.NewGuid().ToString("N"),
            new CreateTemplateRequest("Auto-Sealed Second", "Auto-seal integration test", baseImage.Id),
            ct);
        Assert.True(secondStartResp.Success, secondStartResp.ErrorMessage);
        Assert.NotNull(secondStartResp.TemplateBuildProgress);
        SoftwareTemplateRecord secondTemplate = await WaitForTemplateCompletionAsync(
            "Auto-Sealed Second",
            secondStartResp.TemplateBuildProgress.OperationId);
        SoftwareTemplateRecord secondCallbackTemplate = await secondSealTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

        Assert.False(provisioningService.IsBuildRunning);
        Assert.False(provisioningService.IsBuildingOnBaseImage(baseImage.Id));

        Assert.True(firstTemplate.IsSealedReadOnly);
        Assert.True(File.Exists(firstTemplate.VhdxPath));
        Assert.True((File.GetAttributes(firstTemplate.VhdxPath) & FileAttributes.ReadOnly) != 0);
        Assert.Equal(firstTemplate.Id, firstCallbackTemplate.Id);
        Assert.True(firstCallbackTemplate.IsSealedReadOnly);

        Assert.True(secondTemplate.IsSealedReadOnly);
        Assert.True((File.GetAttributes(secondTemplate.VhdxPath) & FileAttributes.ReadOnly) != 0);
        Assert.Equal(secondTemplate.Id, secondCallbackTemplate.Id);
        Assert.Equal(2, sealedCallbacks.Count);

        SandvisorStateDocument stateAfterSecond = await _configStore.ReloadAsync(ct);
        Assert.Equal(firstTemplate.Id, stateAfterSecond.Settings.DefaultTemplateId);

        // 3. BaseImageProvisioningService also releases active-build ownership atomically on terminal completion
        //    so a caller polling GetBuildProgress can immediately issue another build without Conflict.
        string dummyIsoPath = Path.Combine(_tempRoot, "invalid-test.iso");
        await File.WriteAllBytesAsync(dummyIsoPath, [0x00, 0x01, 0x02, 0x03], ct);
        var currentCaller = new CallerIdentityInfo(
            ProcessId: Environment.ProcessId,
            Sid: PipeSecurityHelper.GetCurrentUserSid(),
            IsElevatedAdmin: true);

        await using var baseProvisioningService = new BaseImageProvisioningService(
            _configStore,
            _vhdxManager,
            new BaseImageBuilder(_vhdxManager),
            NullLogger.Instance,
            orchestratorToken: ct,
            activityLog: new ActivityLogStore());

        IpcResponse firstBaseStart = await baseProvisioningService.HandleBuildBaseImageAsync(
            Guid.NewGuid().ToString("N"),
            new BuildBaseImageRequest(dummyIsoPath, ImageIndex: 1, Name: "First Base Attempt"),
            currentCaller,
            ct);
        Assert.True(firstBaseStart.Success, firstBaseStart.ErrorMessage);
        Assert.NotNull(firstBaseStart.BuildProgress);
        string firstBaseOpId = firstBaseStart.BuildProgress.OperationId;

        DateTimeOffset baseDeadline = DateTimeOffset.UtcNow.AddSeconds(15);
        BuildProgressInfo? completedBaseProgress = null;
        while (DateTimeOffset.UtcNow < baseDeadline)
        {
            IpcResponse baseProgressResp = await baseProvisioningService.HandleGetBuildProgressAsync(
                Guid.NewGuid().ToString("N"),
                ct);
            Assert.True(baseProgressResp.Success, baseProgressResp.ErrorMessage);
            if (baseProgressResp.BuildProgress is { IsCompleted: true } progress
                && string.Equals(progress.OperationId, firstBaseOpId, StringComparison.Ordinal))
            {
                completedBaseProgress = progress;
                break;
            }

            await Task.Delay(TimeSpan.FromMilliseconds(20), ct);
        }

        Assert.NotNull(completedBaseProgress);
        Assert.False(string.IsNullOrWhiteSpace(completedBaseProgress.ErrorMessage));

        // Immediate follow-up HandleBuildBaseImageAsync must never fail with ServiceErr.IsoBuildAlreadyRunning.
        IpcResponse secondBaseStart = await baseProvisioningService.HandleBuildBaseImageAsync(
            Guid.NewGuid().ToString("N"),
            new BuildBaseImageRequest(dummyIsoPath, ImageIndex: 1, Name: "Second Base Attempt"),
            currentCaller,
            ct);
        Assert.True(secondBaseStart.Success, secondBaseStart.ErrorMessage);
        Assert.NotEqual(IpcErrorCodes.Conflict, secondBaseStart.ErrorCode);
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            _client.Dispose();
            await _ipcServer.DisposeAsync().ConfigureAwait(false);
            await _orchestrator.DisposeAsync().ConfigureAwait(false);
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(_originalLanguage);
            CleanupDirectory(_tempRoot);
        }
    }

    private async Task StartServiceStackAsync(CancellationToken cancellationToken)
    {
        await _orchestrator.InitializeAsync(cancellationToken).ConfigureAwait(false);
        _ipcServer.Start();
        Assert.True(_ipcServer.IsRunning);

        // Grant an admin session lease to the current test host process so admin-tier IPC tests
        // run deterministically even when dotnet test is executed from a non-elevated shell.
        var elevatedGrantor = new CallerIdentityInfo(
            ProcessId: Environment.ProcessId,
            Sid: PipeSecurityHelper.GetCurrentUserSid(),
            IsElevatedAdmin: true);
        IpcResponse grantResp = await _orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.GrantAdminSession,
                TargetProcessId: Environment.ProcessId),
            elevatedGrantor,
            cancellationToken).ConfigureAwait(false);
        Assert.True(grantResp.Success, grantResp.ErrorMessage);
    }

    private async Task DisableWarmStandbyAsync(CancellationToken cancellationToken)
    {
        IpcResponse initialStatus = await _client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
            cancellationToken);
        Assert.True(initialStatus.Success, initialStatus.ErrorMessage);
        Assert.NotNull(initialStatus.State);

        IpcResponse disableResp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.UpdateSettings,
                Settings: initialStatus.State.Settings with { EnableWarmStandby = false }),
            cancellationToken);
        Assert.True(disableResp.Success, disableResp.ErrorMessage);
    }

    private async Task<BaseImageRecord> SeedBaseImageAsync(
        string id,
        string name,
        CancellationToken cancellationToken,
        string protectedPasswordBase64 = "",
        int guestEnvironmentVersion = GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion,
        GuestEnvironmentLayout? layout = null)
    {
        string baseVhdxPath = Path.Combine(_configStore.BaseImagesDirectory, $"{id}.vhdx");
        _vhdxManager.CreateDynamicBaseVhdx(baseVhdxPath, TestVhdxVirtualSizeBytes, TestVhdxBlockSizeBytes);

        bool isPureV2 = guestEnvironmentVersion >= GuestEnvironmentCompatibility.MinimumSupportedBaseImageFormatVersion
            && layout is null;

        var baseImage = new BaseImageRecord(
            Id: id,
            Name: name,
            EditionName: "Windows 11 Pro",
            VhdxPath: baseVhdxPath,
            VirtualSizeBytes: (long)TestVhdxVirtualSizeBytes,
            FileSizeBytes: new FileInfo(baseVhdxPath).Length,
            GuestUsername: isPureV2 ? string.Empty : SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: protectedPasswordBase64,
            CreatedAtUtc: DateTimeOffset.UtcNow,
            GuestAgentExecutablePath: layout?.GuestAgentExecutablePath,
            GuestAgentServiceName: layout?.GuestAgentServiceName,
            GuestEnvironmentVersion: guestEnvironmentVersion,
            GuestRailTrackerPipeName: layout?.GuestRailTrackerPipeName,
            GuestEtwSessionName: layout?.GuestEtwSessionName,
            GuestVpnDirectory: layout?.GuestVpnDirectory,
            GuestVpnTunnelExecutablePath: layout?.GuestVpnTunnelExecutablePath,
            GuestVpnAdapterName: layout?.GuestVpnAdapterName,
            GuestWinFspInstallDirectory: layout?.GuestWinFspInstallDirectory,
            GuestComputerName: layout?.GuestComputerName,
            Architecture: isPureV2 ? "amd64" : null,
            ImageLanguage: isPureV2 ? "en-US" : null);

        await _configStore.UpsertBaseImageAsync(baseImage, cancellationToken);
        return baseImage;
    }

    private async Task<SoftwareTemplateRecord> CreateTemplateViaPipeAsync(
        string name,
        string baseImageId,
        CancellationToken cancellationToken)
    {
        IpcResponse startResp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.CreateTemplate,
                CreateTemplate: new CreateTemplateRequest(
                    Name: name,
                    Description: "Integration test template",
                    BaseImageId: baseImageId)),
            cancellationToken);
        Assert.True(startResp.Success, startResp.ErrorMessage);
        Assert.NotNull(startResp.TemplateBuildProgress);

        string operationId = startResp.TemplateBuildProgress.OperationId;
        DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(15);

        while (DateTimeOffset.UtcNow < deadline)
        {
            IpcResponse progressResp = await _client.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommandNames.GetTemplateBuildProgress),
                cancellationToken);
            Assert.True(progressResp.Success, progressResp.ErrorMessage);

            BuildProgressInfo? progress = progressResp.TemplateBuildProgress;
            if (progress is { IsCompleted: true }
                && string.Equals(progress.OperationId, operationId, StringComparison.Ordinal))
            {
                Assert.True(
                    string.IsNullOrWhiteSpace(progress.ErrorMessage),
                    $"Async template creation failed: {progress.ErrorMessage}");
                Assert.NotNull(progressResp.Template);
                Assert.True(progressResp.Template.IsSealedReadOnly);
                Assert.True((File.GetAttributes(progressResp.Template.VhdxPath) & FileAttributes.ReadOnly) != 0);
                return progressResp.Template;
            }

            await Task.Delay(TimeSpan.FromMilliseconds(25), cancellationToken);
        }

        Assert.Fail($"Timed out waiting for async template '{name}' build to complete.");
        throw new UnreachableException();
    }

    private Task<StagedTemplateGuestEnvironment> RunTestTemplateProvisioningHookAsync(
        BaseImageRecord baseImage,
        string templateVhdxPath,
        Action<string, int, IReadOnlyList<string>?, bool> reportStep,
        CancellationToken cancellationToken)
    {
        TemplateProvisioningHook? overrideHook = Volatile.Read(ref _templateProvisioningHookOverride);
        if (overrideHook is not null)
        {
            return overrideHook(baseImage, templateVhdxPath, reportStep, cancellationToken);
        }

        cancellationToken.ThrowIfCancellationRequested();
        reportStep("TemplateStep.StagingGuest", 40, null, false);
        GuestEnvironmentLayout layout = GuestEnvironmentLayoutGenerator.Generate();
        string protectedPassword = BaseImageBuilder.ProtectPassword(
            $"TplPass!{Guid.NewGuid():N}"[..20]);
        reportStep("TemplateStep.StagingGuestDone", 60, null, true);
        reportStep("TemplateStep.SpecializingWindowsDone", 90, null, true);

        return Task.FromResult(new StagedTemplateGuestEnvironment(
            layout,
            SandvisorConstants.DefaultGuestUsername,
            protectedPassword));
    }

    private async Task<SoftwareTemplateRecord> SealTemplateViaPipeAsync(
        string templateId,
        CancellationToken cancellationToken)
    {
        IpcResponse resp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.SealTemplate,
                TemplateId: templateId),
            cancellationToken);
        Assert.True(resp.Success, resp.ErrorMessage);
        Assert.NotNull(resp.Template);
        return resp.Template;
    }

    private async Task<SandboxProfile> CreatePersistentSandboxViaPipeAsync(
        string id,
        string name,
        string templateId,
        CancellationToken cancellationToken)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var request = new SandboxProfile(
            Id: id,
            Name: name,
            TemplateId: templateId,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: string.Empty,
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(ProcessorCount: 2, MemoryLimitMb: 2048),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0071E3",
            PinnedOnHome: true,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);

        IpcResponse resp = await _client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.UpsertSandbox, Profile: request),
            cancellationToken);
        Assert.True(resp.Success, resp.ErrorMessage);
        Assert.NotNull(resp.Sandbox);
        return resp.Sandbox;
    }

    private async Task<SnapshotRecord> CreateSnapshotViaPipeAsync(
        string sandboxId,
        string name,
        CancellationToken cancellationToken)
    {
        IpcResponse resp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.CreateSnapshot,
                SandboxId: sandboxId,
                Name: name),
            cancellationToken);
        Assert.True(resp.Success, resp.ErrorMessage);
        Assert.NotNull(resp.Snapshot);
        return resp.Snapshot;
    }

    private static ActiveSandboxSession CreateSyntheticRunningSession(
        string sandboxId,
        string name,
        string templateId,
        LifecycleMode lifecycleMode,
        string vhdxPath,
        NetworkProfileConfig network,
        string borderAccentHex,
        string ownerSid,
        bool isTemplateMaintenance,
        string? maintenanceTemplateId,
        bool hasPlan9Device,
        bool? canSaveVmState = null,
        string? guestAgentExecutablePath = null,
        string? guestRailTrackerPipeName = null,
        Guid? runtimeVmId = null)
    {
        var tunnel = new LoopbackHvSocketTunnel(
            static _ => Task.FromResult<Stream>(new MemoryStream()),
            authorizedUserSid: ownerSid);
        _ = tunnel.Start();

        bool effectiveCanSaveVmState = canSaveVmState
            ?? (!isTemplateMaintenance && lifecycleMode == LifecycleMode.Persistent && !hasPlan9Device);

        return new ActiveSandboxSession(
            sandboxId: sandboxId,
            computeSystemId: Guid.NewGuid().ToString("D"),
            runtimeVmId: runtimeVmId ?? Guid.Empty,
            name: name,
            templateId: templateId,
            lifecycleMode: lifecycleMode,
            vhdxPath: vhdxPath,
            vmgsPath: Path.ChangeExtension(vhdxPath, ".vmgs"),
            systemHandle: new SafeHcsSystemHandle(),
            rdpTunnel: tunnel,
            networkEndpoint: null,
            effectiveNetwork: network,
            borderAccentHex: borderAccentHex,
            guestUsername: SandvisorConstants.DefaultGuestUsername,
            protectedPasswordBase64: string.Empty,
            ownerSid: ownerSid,
            isTemplateMaintenance: isTemplateMaintenance,
            maintenanceTemplateId: maintenanceTemplateId,
            hasPlan9Device: hasPlan9Device,
            canSaveVmState: effectiveCanSaveVmState,
            initialProfileMounts: null,
            initialExtraShares: null,
            initialState: isTemplateMaintenance ? SandboxInstanceState.Maintenance : SandboxInstanceState.Running,
            startedAtUtc: DateTimeOffset.UtcNow,
            guestAgentExecutablePath: guestAgentExecutablePath,
            guestRailTrackerPipeName: guestRailTrackerPipeName);
    }

    private static async Task WaitForConditionAsync(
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

    private static (long? LastGuestSequence, string? LastAgentInstanceId) ReadTelemetryMetaCursor(string dbPath)
    {
        var builder = new SqliteConnectionStringBuilder
        {
            DataSource = dbPath,
            Mode = SqliteOpenMode.ReadOnly,
            Pooling = false,
        };

        using var conn = new SqliteConnection(builder.ToString());
        conn.Open();

        long? lastGuestSequence = null;
        string? lastAgentInstanceId = null;

        using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT key, value FROM meta WHERE key IN ('last_guest_sequence', 'last_agent_instance_id');";
        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            string key = reader.GetString(0);
            string value = reader.GetString(1);
            if (string.Equals(key, "last_guest_sequence", StringComparison.Ordinal)
                && long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsedSeq))
            {
                lastGuestSequence = parsedSeq;
            }
            else if (string.Equals(key, "last_agent_instance_id", StringComparison.Ordinal))
            {
                lastAgentInstanceId = value;
            }
        }

        return (lastGuestSequence, lastAgentInstanceId);
    }

    private static async Task<GuestControlResponse> SendGuestControlAsync(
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

    private static async Task<string> ReadZipEntryTextAsync(
        ZipArchive archive,
        string entryName,
        CancellationToken cancellationToken)
    {
        ZipArchiveEntry? entry = archive.GetEntry(entryName);
        Assert.NotNull(entry);
        await using Stream stream = entry.Open();
        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        return await reader.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
    }

    private static async Task WriteTestFileAsync(
        string fullPath,
        string content,
        DateTime lastWriteUtc,
        CancellationToken cancellationToken)
    {
        await WriteTestBytesAsync(fullPath, Encoding.UTF8.GetBytes(content), lastWriteUtc, cancellationToken)
            .ConfigureAwait(false);
    }

    private static async Task WriteTestBytesAsync(
        string fullPath,
        byte[] content,
        DateTime lastWriteUtc,
        CancellationToken cancellationToken)
    {
        string? directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }

        await File.WriteAllBytesAsync(fullPath, content, cancellationToken).ConfigureAwait(false);
        File.SetLastWriteTimeUtc(fullPath, lastWriteUtc);
    }

    private sealed class DirectoryVolumeMount(string volumeRootPath) : IOfflineVolumeMount
    {
        public string VolumeRootPath { get; } = volumeRootPath;

        public void Dispose()
        {
        }
    }

    private static partial class TestHiveWriter
    {
        private const uint KeyAllAccess = 0x000F003Fu;
        private const uint RegProcessAppKey = 0x00000001u;
        private const uint RegSz = 1u;

        public static void CreateNtUserHive(
            string hivePath,
            Dictionary<string, string> runValues,
            Dictionary<string, string> environmentValues)
        {
            CreateCustomHive(
                hivePath,
                [
                    (@"Software\Microsoft\Windows\CurrentVersion\Run", runValues),
                    ("Environment", environmentValues),
                ]);
        }

        public static void CreateCustomHive(
            string hivePath,
            IReadOnlyList<(string SubKeyPath, Dictionary<string, string> Values)> keys)
        {
            string? directory = Path.GetDirectoryName(hivePath);
            if (!string.IsNullOrWhiteSpace(directory))
            {
                Directory.CreateDirectory(directory);
            }

            if (File.Exists(hivePath))
            {
                File.Delete(hivePath);
            }

            int rc = RegLoadAppKeyW(hivePath, out nint rootKey, KeyAllAccess, RegProcessAppKey, reserved: 0);
            Assert.Equal(0, rc);

            try
            {
                for (int i = 0; i < keys.Count; i++)
                {
                    WriteStringValues(rootKey, keys[i].SubKeyPath, keys[i].Values);
                }

                _ = RegFlushKey(rootKey);
            }
            finally
            {
                _ = RegCloseKey(rootKey);
            }
        }

        private static unsafe void WriteStringValues(
            nint rootKey,
            string subKeyPath,
            Dictionary<string, string> values)
        {
            int rc = RegCreateKeyExW(
                rootKey,
                subKeyPath,
                reserved: 0,
                lpClass: null,
                dwOptions: 0,
                KeyAllAccess,
                lpSecurityAttributes: nint.Zero,
                out nint subKey,
                out _);
            Assert.Equal(0, rc);

            try
            {
                foreach (KeyValuePair<string, string> pair in values)
                {
                    byte[] utf16Bytes = Encoding.Unicode.GetBytes(pair.Value + '\0');
                    fixed (byte* ptr = utf16Bytes)
                    {
                        int setRc = RegSetValueExW(
                            subKey,
                            pair.Key,
                            reserved: 0,
                            RegSz,
                            ptr,
                            (uint)utf16Bytes.Length);
                        Assert.Equal(0, setRc);
                    }
                }

                _ = RegFlushKey(subKey);
            }
            finally
            {
                _ = RegCloseKey(subKey);
            }
        }

        [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static partial int RegLoadAppKeyW(
            string lpFile,
            out nint phkResult,
            uint samDesired,
            uint dwOptions,
            uint reserved);

        [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static partial int RegCreateKeyExW(
            nint hKey,
            string lpSubKey,
            uint reserved,
            string? lpClass,
            uint dwOptions,
            uint samDesired,
            nint lpSecurityAttributes,
            out nint phkResult,
            out uint lpdwDisposition);

        [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static unsafe partial int RegSetValueExW(
            nint hKey,
            string lpValueName,
            uint reserved,
            uint dwType,
            byte* lpData,
            uint cbData);

        [LibraryImport("advapi32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static partial int RegFlushKey(nint hKey);

        [LibraryImport("advapi32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static partial int RegCloseKey(nint hKey);
    }

    private sealed class FakeHostRemediationExecutor : IHostRemediationExecutor
    {
        public Func<Action<double>, CancellationToken, Task<HostProcessExecutionResult>>? DismHandler { get; set; }

        public Func<CancellationToken, Task<HostProcessExecutionResult>>? BcdeditHandler { get; set; }

        public Action<string, uint>? ServiceStartTypeHandler { get; set; }

        public Func<string, bool>? ServiceStartHandler { get; set; }

        public Action<string?>? SystemRestartHandler { get; set; }

        public List<(string ServiceName, uint StartType)> ConfiguredServices { get; } = [];

        public List<string> StartedServices { get; } = [];

        public int RestartCallCount { get; private set; }

        public Task<HostProcessExecutionResult> RunDismEnableVirtualMachinePlatformAsync(
            Action<double> onPercentUpdate,
            CancellationToken timeoutToken)
        {
            if (DismHandler is not null)
            {
                return DismHandler(onPercentUpdate, timeoutToken);
            }

            onPercentUpdate(100);
            return Task.FromResult(new HostProcessExecutionResult(0, string.Empty, string.Empty));
        }

        public Task<HostProcessExecutionResult> RunBcdeditEnableHypervisorAsync(CancellationToken timeoutToken)
        {
            if (BcdeditHandler is not null)
            {
                return BcdeditHandler(timeoutToken);
            }

            return Task.FromResult(new HostProcessExecutionResult(0, string.Empty, string.Empty));
        }

        public void SetServiceStartType(string serviceName, uint startType)
        {
            ConfiguredServices.Add((serviceName, startType));
            ServiceStartTypeHandler?.Invoke(serviceName, startType);
        }

        public bool TryStartServiceBestEffort(string serviceName)
        {
            StartedServices.Add(serviceName);
            return ServiceStartHandler?.Invoke(serviceName) ?? true;
        }

        public void InitiatePlannedSystemRestart(string? message)
        {
            RestartCallCount++;
            SystemRestartHandler?.Invoke(message);
        }
    }

    [Fact]
    public async Task DegradedOrchestratorStartsCleanlyBlocksVirtualizationAndAllowsSettingsAndDiagnostics()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string degradedRoot = Path.Combine(_tempRoot, "degraded-orchestrator");
        Directory.CreateDirectory(degradedRoot);

        var configStore = new SandvisorConfigStore(degradedRoot);
        var vhdxManager = new VhdxManager();
        var baseImageBuilder = new BaseImageBuilder(vhdxManager);
        var hcs = new HcsComputeManager();
        var hcn = new HcnNetworkManager();
        var standby = new WarmStandbyPool(configStore, hcs, hcn, vhdxManager);
        FakeHostPrerequisiteProbe probe = FakeHostPrerequisiteProbe.CreateWin11HomeNoVmp();
        var executor = new FakeHostRemediationExecutor();

        await using var orchestrator = new SandboxOrchestrator(
            configStore,
            hcs,
            hcn,
            vhdxManager,
            baseImageBuilder,
            standby,
            templateProvisioningHook: null,
            ownsDependencies: true,
            hostPrerequisiteProbe: probe,
            hostRemediationExecutor: executor);

        await orchestrator.InitializeAsync(ct);

        Assert.False(orchestrator.IsHostEnvironmentReady);
        Assert.True(orchestrator.IsHostOsSupported);
        Assert.False(orchestrator.IsHostRebootPending);
        Assert.False(standby.GetStatus().Ready);
        Assert.False(standby.GetStatus().IsPreparing);

        var adminCaller = new CallerIdentityInfo(Environment.ProcessId, PipeSecurityHelper.GetCurrentUserSid(), IsElevatedAdmin: true);
        var standardCaller = new CallerIdentityInfo(Environment.ProcessId, PipeSecurityHelper.GetCurrentUserSid(), IsElevatedAdmin: false);

        // 1. GetStatus exposes degraded flags and prerequisite report cleanly.
        IpcResponse status = await orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
            adminCaller,
            ct);
        Assert.True(status.Success, status.ErrorMessage);
        Assert.False(status.IsHostEnvironmentReady);
        Assert.True(status.IsHostOsSupported);
        Assert.False(status.IsHostRebootPending);
        Assert.NotNull(status.HostPrerequisites);
        Assert.True(status.HostPrerequisites.CanAutoRemediate);

        // 2. Virtualization commands return HostEnvironmentNotReady cleanly.
        string[] blockedCommands =
        [
            IpcCommandNames.InspectIso,
            IpcCommandNames.BuildBaseImage,
            IpcCommandNames.CreateTemplate,
            IpcCommandNames.UpsertSandbox,
            IpcCommandNames.LaunchSandbox,
            IpcCommandNames.RunOfflineDiskScan,
        ];
        for (int i = 0; i < blockedCommands.Length; i++)
        {
            IpcResponse blocked = await orchestrator.HandleRequestAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), blockedCommands[i]),
                adminCaller,
                ct);
            Assert.False(blocked.Success);
            Assert.Equal(IpcErrorCodes.HostEnvironmentNotReady, blocked.ErrorCode);
        }

        // 3. UpdateSettings works without waking WarmStandbyPool.
        IpcResponse updateSettings = await orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: status.State!.Settings with { UiTheme = "dark", EnableWarmStandby = true }),
            adminCaller,
            ct);
        Assert.True(updateSettings.Success, updateSettings.ErrorMessage);
        Assert.False(standby.GetStatus().IsPreparing);

        // 4. ExportDiagnostics succeeds and skips HCS/HCN cleanly while recording Host Prerequisites.
        string diagZip = Path.Combine(_tempRoot, "degraded-diag.zip");
        IpcResponse diagResp = await orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.ExportDiagnostics, Path: diagZip),
            adminCaller,
            ct);
        Assert.True(diagResp.Success, diagResp.ErrorMessage);
        Assert.True(File.Exists(diagZip));
        using (ZipArchive zip = ZipFile.OpenRead(diagZip))
        {
            ZipArchiveEntry? envEntry = zip.GetEntry("environment.txt");
            Assert.NotNull(envEntry);
            using var reader = new StreamReader(envEntry.Open());
            string envText = await reader.ReadToEndAsync(ct);
            Assert.Contains("Host Prerequisites", envText, StringComparison.Ordinal);
            Assert.Contains("IsRuntimeReady: False", envText, StringComparison.Ordinal);
        }

        // 5. Non-admin callers are strictly rejected on RemediateHostPrerequisites and RequestSystemRestart.
        IpcResponse nonAdminRemediate = await orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.RemediateHostPrerequisites),
            standardCaller,
            ct);
        Assert.False(nonAdminRemediate.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, nonAdminRemediate.ErrorCode);

        IpcResponse nonAdminRestart = await orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.RequestSystemRestart),
            standardCaller,
            ct);
        Assert.False(nonAdminRestart.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, nonAdminRestart.ErrorCode);

        // 6. Restart is refused when no reboot is pending.
        IpcResponse restartBeforePending = await orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.RequestSystemRestart),
            adminCaller,
            ct);
        Assert.False(restartBeforePending.Success);
        Assert.Equal(0, executor.RestartCallCount);
    }

    [Fact]
    public async Task HostRemediationHandlesDismChunkProgressRebootMarkerErrorsHotRecoveryAndIpcJsonRoundTrip()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. Verify \r chunk reader parses real DISM progress percentages incrementally.
        List<double> parsedPercents = [];
        using (var dismReader = new StringReader("Enabling feature(s)\r[=== 20.0% ]\r[========= 65.5% ]\r[============= 100.0% ]\n"))
        {
            await HostPrerequisiteRemediationService.ReadDismOutputAsync(
                dismReader,
                pct => parsedPercents.Add(pct),
                ct);
        }

        Assert.Equal([20.0, 65.5, 100.0], parsedPercents);

        var adminCaller = new CallerIdentityInfo(Environment.ProcessId, PipeSecurityHelper.GetCurrentUserSid(), IsElevatedAdmin: true);

        // 2. VMP enable returning 3010 writes boot-session reboot marker, blocks concurrent start, and permits planned restart.
        string rebootRoot = Path.Combine(_tempRoot, "remediation-reboot");
        Directory.CreateDirectory(rebootRoot);
        var dismGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        FakeHostPrerequisiteProbe rebootProbe = FakeHostPrerequisiteProbe.CreateWin11HomeNoVmp();
        var rebootExecutor = new FakeHostRemediationExecutor
        {
            DismHandler = async (onPercent, _) =>
            {
                onPercent(45.0);
                await dismGate.Task.ConfigureAwait(false);
                onPercent(100.0);
                return new HostProcessExecutionResult(3010, "The operation completed successfully.", string.Empty);
            },
        };

        await using (var orch = new SandboxOrchestrator(
            new SandvisorConfigStore(rebootRoot),
            new HcsComputeManager(),
            new HcnNetworkManager(),
            new VhdxManager(),
            new BaseImageBuilder(new VhdxManager()),
            new WarmStandbyPool(new SandvisorConfigStore(rebootRoot), new HcsComputeManager(), new HcnNetworkManager(), new VhdxManager()),
            templateProvisioningHook: null,
            ownsDependencies: true,
            hostPrerequisiteProbe: rebootProbe,
            hostRemediationExecutor: rebootExecutor))
        {
            await orch.InitializeAsync(ct);

            IpcResponse startResp = await orch.HandleRequestAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.RemediateHostPrerequisites),
                adminCaller,
                ct);
            Assert.True(startResp.Success, startResp.ErrorMessage);
            Assert.True(startResp.IsHostRemediationInProgress);
            Assert.NotNull(startResp.HostRemediationProgress);

            // Second concurrent invocation must be rejected single-flight.
            IpcResponse secondResp = await orch.HandleRequestAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.RemediateHostPrerequisites),
                adminCaller,
                ct);
            Assert.False(secondResp.Success);

            // RequestSystemRestart must ALSO be blocked while remediation is in progress.
            HostPrerequisiteEvaluator.WriteRebootPendingMarker(rebootRoot, "test-in-flight", probe: rebootProbe);
            IpcResponse restartWhileRunning = await orch.HandleRequestAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.RequestSystemRestart),
                adminCaller,
                ct);
            Assert.False(restartWhileRunning.Success);
            Assert.Equal(0, rebootExecutor.RestartCallCount);
            HostPrerequisiteEvaluator.ClearRebootPendingMarkerBestEffort(rebootRoot);

            dismGate.TrySetResult();

            HostRemediationProgress? completedProgress = null;
            for (int attempt = 0; attempt < 50; attempt++)
            {
                IpcResponse poll = await orch.HandleRequestAsync(
                    new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetHostRemediationProgress),
                    adminCaller,
                    ct);
                if (poll.HostRemediationProgress is { IsCompleted: true } done)
                {
                    completedProgress = done;
                    break;
                }

                await Task.Delay(25, ct);
            }

            Assert.NotNull(completedProgress);
            Assert.True(completedProgress.Succeeded);
            Assert.True(completedProgress.RequiresReboot);
            Assert.False(completedProgress.RecoveredWithoutReboot);
            Assert.True(orch.IsHostRebootPending);
            Assert.True(File.Exists(HostPrerequisiteEvaluator.GetRebootPendingMarkerPath(rebootRoot)));

            // Now RequestSystemRestart must succeed and call executor once (no real OS restart!).
            IpcResponse restartResp = await orch.HandleRequestAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.RequestSystemRestart),
                adminCaller,
                ct);
            Assert.True(restartResp.Success, restartResp.ErrorMessage);
            Assert.Equal(1, rebootExecutor.RestartCallCount);

            // Verify source-generated JSON round-trip of IpcResponse with HostPrerequisites & HostRemediationProgress.
            string json = JsonSerializer.Serialize(startResp, SandvisorIpcJsonContext.Default.IpcResponse);
            IpcResponse? roundTripped = JsonSerializer.Deserialize(json, SandvisorIpcJsonContext.Default.IpcResponse);
            Assert.NotNull(roundTripped);
            Assert.Equal(startResp.HostRemediationProgress.OperationId, roundTripped.HostRemediationProgress?.OperationId);
            Assert.Equal(startResp.HostPrerequisites?.OsEditionKey, roundTripped.HostPrerequisites?.OsEditionKey);
        }

        // 3. Service-only disabled remediation recovers hot WITHOUT requiring a reboot.
        string hotRoot = Path.Combine(_tempRoot, "remediation-hot");
        Directory.CreateDirectory(hotRoot);
        FakeHostPrerequisiteProbe hotProbe = FakeHostPrerequisiteProbe.CreateWin11ServicesDisabled();
        var hotExecutor = new FakeHostRemediationExecutor
        {
            ServiceStartTypeHandler = (svc, startType) => hotProbe.ServiceStartTypes[svc] = startType,
        };

        await using (var hotOrch = new SandboxOrchestrator(
            new SandvisorConfigStore(hotRoot),
            new HcsComputeManager(),
            new HcnNetworkManager(),
            new VhdxManager(),
            new BaseImageBuilder(new VhdxManager()),
            new WarmStandbyPool(new SandvisorConfigStore(hotRoot), new HcsComputeManager(), new HcnNetworkManager(), new VhdxManager()),
            templateProvisioningHook: null,
            ownsDependencies: true,
            hostPrerequisiteProbe: hotProbe,
            hostRemediationExecutor: hotExecutor))
        {
            await hotOrch.InitializeAsync(ct);
            Assert.False(hotOrch.IsHostEnvironmentReady);

            IpcResponse hotStart = await hotOrch.HandleRequestAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.RemediateHostPrerequisites),
                adminCaller,
                ct);
            Assert.True(hotStart.Success, hotStart.ErrorMessage);

            HostRemediationProgress? hotDone = null;
            for (int attempt = 0; attempt < 50; attempt++)
            {
                IpcResponse poll = await hotOrch.HandleRequestAsync(
                    new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetHostRemediationProgress),
                    adminCaller,
                    ct);
                if (poll.HostRemediationProgress is { IsCompleted: true } done)
                {
                    hotDone = done;
                    break;
                }

                await Task.Delay(25, ct);
            }

            Assert.NotNull(hotDone);
            Assert.True(hotDone.Succeeded);
            Assert.False(hotDone.RequiresReboot);
            Assert.True(hotDone.RecoveredWithoutReboot);
            Assert.True(hotOrch.IsHostEnvironmentReady);
            Assert.Contains(hotExecutor.ConfiguredServices, s => s.ServiceName == "vmcompute" && s.StartType == Advapi32ServiceConfig.ServiceDemandStart);
            Assert.Contains(hotExecutor.ConfiguredServices, s => s.ServiceName == "hns" && s.StartType == Advapi32ServiceConfig.ServiceDemandStart);
        }

        // 4. DISM error codes 3017, 0x800f081f, and 0x800f0806 surface explicit mapped error codes and messages.
        int[] errorExitCodes = [3017, unchecked((int)0x800F081F), unchecked((int)0x800F0806)];
        string[] expectedCodes = ["DISM_3017", "DISM_0x800F081F", "DISM_0x800F0806"];
        for (int idx = 0; idx < errorExitCodes.Length; idx++)
        {
            int code = errorExitCodes[idx];
            string errRoot = Path.Combine(_tempRoot, $"remediation-err-{idx}");
            Directory.CreateDirectory(errRoot);
            var errService = new HostPrerequisiteRemediationService(
                errRoot,
                new ActivityLogStore(),
                probe: FakeHostPrerequisiteProbe.CreateWin11HomeNoVmp(),
                executor: new FakeHostRemediationExecutor
                {
                    DismHandler = (_, _) => Task.FromResult(new HostProcessExecutionResult(code, string.Empty, "error")),
                });

            try
            {
                HostRemediationStartResult started = errService.StartRemediation(HostRemediationActions.EnableVirtualMachinePlatform);
                Assert.True(started.Started);

                HostRemediationProgress? failed = null;
                for (int attempt = 0; attempt < 50; attempt++)
                {
                    HostRemediationProgress? p = errService.GetLatestProgress();
                    if (p is { IsCompleted: true })
                    {
                        failed = p;
                        break;
                    }

                    await Task.Delay(20, ct);
                }

                Assert.NotNull(failed);
                Assert.False(failed.Succeeded);
                Assert.Equal(expectedCodes[idx], failed.ErrorCode);
                Assert.False(string.IsNullOrWhiteSpace(failed.ErrorMessage));
            }
            finally
            {
                await errService.DisposeAsync();
            }
        }
    }

    [Fact]
    public async Task HostRemediationHandlesDetachedDismTimeoutBfeServiceStartAndDisposeSafety()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. Detached DISM timeout keeps IsRemediationInProgress == true and blocks retries + restarts until child exits;
        //    once detached dism.exe exits with 3010, it writes the reboot marker and refreshes cached host readiness.
        string timeoutRoot = Path.Combine(_tempRoot, "remediation-detached-timeout");
        Directory.CreateDirectory(timeoutRoot);
        var detachedExitTcs = new TaskCompletionSource<int?>(TaskCreationOptions.RunContinuationsAsynchronously);
        HostPrerequisiteReport? latestTimeoutReport = null;
        int timeoutReportUpdates = 0;
        var timeoutExecutor = new FakeHostRemediationExecutor
        {
            DismHandler = (_, _) => Task.FromResult(
                new HostProcessExecutionResult(
                    ExitCode: -1,
                    StandardOutput: string.Empty,
                    StandardError: string.Empty,
                    TimedOut: true,
                    DetachedExitTask: detachedExitTcs.Task)),
        };

        await using (var timeoutService = new HostPrerequisiteRemediationService(
            timeoutRoot,
            new ActivityLogStore(),
            probe: FakeHostPrerequisiteProbe.CreateWin11HomeNoVmp(),
            executor: timeoutExecutor,
            onReportUpdated: (report, _) =>
            {
                latestTimeoutReport = report;
                Interlocked.Increment(ref timeoutReportUpdates);
                return Task.CompletedTask;
            }))
        {
            HostRemediationStartResult started = timeoutService.StartRemediation(
                HostRemediationActions.EnableVirtualMachinePlatform);
            Assert.True(started.Started);

            HostRemediationProgress? timedOutProgress = null;
            for (int attempt = 0; attempt < 50; attempt++)
            {
                HostRemediationProgress? p = timeoutService.GetLatestProgress();
                if (p is { IsCompleted: true })
                {
                    timedOutProgress = p;
                    break;
                }

                await Task.Delay(20, ct);
            }

            Assert.NotNull(timedOutProgress);
            Assert.False(timedOutProgress.Succeeded);
            Assert.Equal("DISM_TIMEOUT", timedOutProgress.ErrorCode);

            // Detached child is still running: IsRemediationInProgress stays true and blocks retry + restart!
            Assert.True(timeoutService.IsRemediationInProgress);
            HostRemediationStartResult retryWhileDetached = timeoutService.StartRemediation(
                HostRemediationActions.EnableVirtualMachinePlatform);
            Assert.False(retryWhileDetached.Started);

            HostRestartResult restartWhileDetached = timeoutService.RequestSystemRestart(isHostRebootPending: true);
            Assert.False(restartWhileDetached.Succeeded);
            Assert.Equal(0, timeoutExecutor.RestartCallCount);

            int updatesBeforeExit = Volatile.Read(ref timeoutReportUpdates);

            // Once detached child exits with 3010, marker is written, report refreshes with IsRebootPending=true,
            // and run gate / IsRemediationInProgress release cleanly.
            detachedExitTcs.TrySetResult(3010);
            for (int attempt = 0; attempt < 50 && timeoutService.IsRemediationInProgress; attempt++)
            {
                await Task.Delay(20, ct);
            }

            Assert.False(timeoutService.IsRemediationInProgress);
            Assert.True(Volatile.Read(ref timeoutReportUpdates) > updatesBeforeExit);
            Assert.True(File.Exists(HostPrerequisiteEvaluator.GetRebootPendingMarkerPath(timeoutRoot)));
            Assert.NotNull(latestTimeoutReport);
            Assert.True(latestTimeoutReport.IsRebootPending);

            HostRestartResult restartAfterExit = timeoutService.RequestSystemRestart(isHostRebootPending: true);
            Assert.True(restartAfterExit.Succeeded, restartAfterExit.ErrorMessage);
            Assert.Equal(1, timeoutExecutor.RestartCallCount);
        }

        // 2. Service-only BFE remediation sets SERVICE_AUTO_START AND best-effort starts BFE so NatAndFirewall passes.
        string bfeRoot = Path.Combine(_tempRoot, "remediation-bfe-start");
        Directory.CreateDirectory(bfeRoot);
        FakeHostPrerequisiteProbe bfeProbe = FakeHostPrerequisiteProbe.CreateReady();
        bfeProbe.ServiceStartTypes["BFE"] = Advapi32ServiceConfig.ServiceDisabled;
        bfeProbe.ServiceStates["BFE"] = Advapi32ServiceConfig.ServiceStopped;

        var bfeExecutor = new FakeHostRemediationExecutor
        {
            ServiceStartTypeHandler = (svc, startType) => bfeProbe.ServiceStartTypes[svc] = startType,
            ServiceStartHandler = svc =>
            {
                bfeProbe.ServiceStates[svc] = Advapi32ServiceConfig.ServiceRunning;
                return true;
            },
        };

        HostPrerequisiteReport? refreshedAfterBfe = null;
        await using (var bfeService = new HostPrerequisiteRemediationService(
            bfeRoot,
            new ActivityLogStore(),
            probe: bfeProbe,
            executor: bfeExecutor,
            onReportUpdated: (report, _) =>
            {
                refreshedAfterBfe = report;
                return Task.CompletedTask;
            }))
        {
            HostRemediationStartResult started = bfeService.StartRemediation(HostRemediationActions.EnableBfeService);
            Assert.True(started.Started);

            HostRemediationProgress? done = null;
            for (int attempt = 0; attempt < 50; attempt++)
            {
                HostRemediationProgress? p = bfeService.GetLatestProgress();
                if (p is { IsCompleted: true })
                {
                    done = p;
                    break;
                }

                await Task.Delay(20, ct);
            }

            Assert.NotNull(done);
            Assert.True(done.Succeeded);
            Assert.False(done.RequiresReboot);
            Assert.Contains("BFE", bfeExecutor.StartedServices);
            Assert.NotNull(refreshedAfterBfe);
            HostPrerequisiteItem natItem = Assert.Single(
                refreshedAfterBfe.Items,
                i => i.Id == PrerequisiteCheckId.NatAndFirewall);
            Assert.Equal(PrerequisiteStatus.Passed, natItem.Status);
        }

        // 3. Disposing while a remediation is finishing never throws ObjectDisposedException and rejects new starts.
        string disposeRoot = Path.Combine(_tempRoot, "remediation-dispose-race");
        Directory.CreateDirectory(disposeRoot);
        var disposeGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var disposeService = new HostPrerequisiteRemediationService(
            disposeRoot,
            new ActivityLogStore(),
            probe: FakeHostPrerequisiteProbe.CreateWin11HomeNoVmp(),
            executor: new FakeHostRemediationExecutor
            {
                DismHandler = async (_, _) =>
                {
                    await disposeGate.Task.ConfigureAwait(false);
                    return new HostProcessExecutionResult(0, string.Empty, string.Empty);
                },
            });

        HostRemediationStartResult beforeDispose = disposeService.StartRemediation(
            HostRemediationActions.EnableVirtualMachinePlatform);
        Assert.True(beforeDispose.Started);

        ValueTask disposeTask = disposeService.DisposeAsync();
        Assert.Throws<ObjectDisposedException>(
            () => disposeService.StartRemediation(HostRemediationActions.EnableVirtualMachinePlatform));
        disposeGate.TrySetResult();
        await disposeTask;

        // 4. Partial failure after DISM 3010 or bcdedit succeeds preserves the committed reboot marker
        //    and propagates RequiresReboot == true + UpdatedReport.IsRebootPending == true on the failure progress.
        string partialRoot = Path.Combine(_tempRoot, "remediation-partial-reboot-fail");
        Directory.CreateDirectory(partialRoot);
        HostPrerequisiteReport? partialRefreshed = null;
        var partialExecutor = new FakeHostRemediationExecutor
        {
            DismHandler = (_, _) => Task.FromResult(new HostProcessExecutionResult(3010, string.Empty, string.Empty)),
            BcdeditHandler = _ => Task.FromResult(new HostProcessExecutionResult(0, string.Empty, string.Empty)),
            ServiceStartTypeHandler = (svc, _) => throw new System.ComponentModel.Win32Exception(5, $"Access denied configuring {svc}"),
        };

        await using (var partialService = new HostPrerequisiteRemediationService(
            partialRoot,
            new ActivityLogStore(),
            probe: FakeHostPrerequisiteProbe.CreateWin11HomeNoVmp(),
            executor: partialExecutor,
            onReportUpdated: (report, _) =>
            {
                partialRefreshed = report;
                return Task.CompletedTask;
            }))
        {
            HostRemediationStartResult started = partialService.StartRemediation(
                HostRemediationActions.EnableVirtualMachinePlatform
                | HostRemediationActions.EnableHypervisorAutoLaunch
                | HostRemediationActions.EnableVmComputeService);
            Assert.True(started.Started);

            HostRemediationProgress? failed = null;
            for (int attempt = 0; attempt < 50; attempt++)
            {
                HostRemediationProgress? p = partialService.GetLatestProgress();
                if (p is { IsCompleted: true })
                {
                    failed = p;
                    break;
                }

                await Task.Delay(20, ct);
            }

            Assert.NotNull(failed);
            Assert.False(failed.Succeeded);
            Assert.True(failed.RequiresReboot);
            Assert.Equal("SCM_CONFIG_FAILED", failed.ErrorCode);
            Assert.True(File.Exists(HostPrerequisiteEvaluator.GetRebootPendingMarkerPath(partialRoot)));
            Assert.NotNull(failed.UpdatedReport);
            Assert.True(failed.UpdatedReport.IsRebootPending);
            Assert.NotNull(partialRefreshed);
            Assert.True(partialRefreshed.IsRebootPending);
        }
    }

    private static void CreateNtfsJunction(string junctionPath, string targetDirectory)
    {
        using Process? process = Process.Start(new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe"),
            Arguments = $"/c mklink /J \"{junctionPath}\" \"{targetDirectory}\"",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        });
        Assert.NotNull(process);
        process.WaitForExit(10_000);
        Assert.Equal(0, process.ExitCode);
    }

    private static void TryDeleteJunction(string junctionPath)
    {
        try
        {
            if (Directory.Exists(junctionPath))
            {
                Directory.Delete(junctionPath, recursive: false);
            }
        }
        catch (IOException)
        {
            // Best-effort junction cleanup.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort junction cleanup.
        }
    }

    private static void CleanupDirectory(string directoryPath)
    {
        if (!Directory.Exists(directoryPath))
        {
            return;
        }

        try
        {
            foreach (string file in Directory.EnumerateFiles(directoryPath, "*", SearchOption.AllDirectories))
            {
                FileAttributes attributes = File.GetAttributes(file);
                if ((attributes & FileAttributes.ReadOnly) != 0)
                {
                    File.SetAttributes(file, attributes & ~FileAttributes.ReadOnly);
                }
            }

            Directory.Delete(directoryPath, recursive: true);
        }
        catch (IOException)
        {
            // Best-effort cleanup.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort cleanup.
        }
    }

    [Fact]
    public async Task GuestControlDirectoryCopyAndFileMappingServiceGuardsEnforceRoute1ProgressAndCancellation()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);

        // 1. UpdateSettings clamps HomeFileDeliveryMode.MapReadWrite -> Auto (never persisted as default).
        IpcResponse getInitial = await _client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
            ct);
        Assert.True(getInitial.Success, getInitial.ErrorMessage);
        Assert.NotNull(getInitial.State);

        IpcResponse updateRwHomeResp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.UpdateSettings,
                Settings: getInitial.State.Settings with { HomeFileDeliveryMode = FileDeliveryMode.MapReadWrite }),
            ct);
        Assert.True(updateRwHomeResp.Success, updateRwHomeResp.ErrorMessage);
        Assert.Equal(FileDeliveryMode.Auto, updateRwHomeResp.State?.Settings.HomeFileDeliveryMode);

        IpcResponse updateRoHomeResp = await _client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.UpdateSettings,
                Settings: updateRwHomeResp.State!.Settings with { HomeFileDeliveryMode = FileDeliveryMode.MapReadOnly }),
            ct);
        Assert.True(updateRoHomeResp.Success, updateRoHomeResp.ErrorMessage);
        Assert.Equal(FileDeliveryMode.MapReadOnly, updateRoHomeResp.State?.Settings.HomeFileDeliveryMode);

        // 2. UpsertSandbox enforces Route 1 (rejects single-file RW) and HostPathMappingPolicy,
        //    while accepting single-file RO shares.
        BaseImageRecord baseImage = await SeedBaseImageAsync("base-map-01", "Win11 Map Base", ct);
        SoftwareTemplateRecord template = await CreateTemplateViaPipeAsync("Map Template", baseImage.Id, ct);

        string safeDir = Path.Combine(_tempRoot, "safe-map-targets");
        string safeFile = Path.Combine(safeDir, "script.ps1");
        Directory.CreateDirectory(safeDir);
        await File.WriteAllTextAsync(safeFile, "Write-Host 'hello'", ct);

        var singleFileRwProfile = new SandboxProfile(
            Id: "sbx-file-rw-reject",
            Name: "File RW Reject",
            TemplateId: template.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: string.Empty,
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [new SharedFolderRule("sf-file-rw", safeFile, @"C:\Shared\script.ps1", ReadOnly: false, UseSingleCopy: false, IsFile: true)],
            Snapshots: [],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: false,
            CreatedAtUtc: DateTimeOffset.UtcNow,
            LastUsedAtUtc: DateTimeOffset.UtcNow);

        IpcResponse rwRejectResp = await _client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.SaveSandbox, Profile: singleFileRwProfile),
            ct);
        Assert.False(rwRejectResp.Success);
        Assert.Equal(IpcErrorCodes.SingleFileReadWriteUnsupported, rwRejectResp.ErrorCode);

        SandboxProfile singleFileRoProfile = singleFileRwProfile with
        {
            Id = "sbx-file-ro-ok",
            Name = "File RO Allowed",
            SharedFolders = [new SharedFolderRule("sf-file-ro", safeFile, @"C:\Shared\script.ps1", ReadOnly: true, UseSingleCopy: false, IsFile: true)],
        };
        IpcResponse roAcceptResp = await _client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.SaveSandbox, Profile: singleFileRoProfile),
            ct);
        Assert.True(roAcceptResp.Success, roAcceptResp.ErrorMessage);
        SharedFolderRule persistedRule = Assert.Single(roAcceptResp.Sandbox!.SharedFolders);
        Assert.True(persistedRule.IsFile);
        Assert.True(persistedRule.ReadOnly);

        // CancelLaunchOperation is idempotent when the operation already completed; UnmountSessionShare fails cleanly when absent.
        IpcResponse cancelMissing = await _client.CancelLaunchOperationAsync("op-does-not-exist", ct);
        Assert.True(cancelMissing.Success, cancelMissing.ErrorMessage);

        IpcResponse unmountMissing = await _client.UnmountSessionShareAsync("sbx-file-ro-ok", "share-missing", ct);
        Assert.False(unmountMissing.Success);

        // 3. Real GuestControlServer + GuestControlClient streaming directory copy over authenticated loopback:
        //    nested tree, empty directory preserved, timestamp alignment, copied-in baseline callback, progress, and cancel cleanup.
        byte[] sessionKey = RandomNumberGenerator.GetBytes(HvSocketChannelAuth.SessionKeyBytes);
        var keyStore = new GuestSessionKeyStore(enableVolatileRegistryPersistence: false);
        Assert.True(keyStore.TryInitializeKey(sessionKey));

        await using GuestControlServer guestServer = GuestControlServer.CreateForTcpLoopback(
            listenPort: 0,
            sessionKeyStore: keyStore);
        guestServer.Start();
        Assert.NotNull(guestServer.LocalListenPort);
        int serverPort = guestServer.LocalListenPort.Value;
        Assert.True(serverPort > 0);

        Guid fakeVmId = Guid.NewGuid();
        var controlClient = new GuestControlClient(
            NullLogger.Instance,
            customStreamConnector: async (_, token) =>
            {
                var tcp = new TcpClient { NoDelay = true };
                await tcp.ConnectAsync(IPAddress.Loopback, serverPort, token).ConfigureAwait(false);
                return tcp.GetStream();
            });
        controlClient.RegisterVmSessionKey(fakeVmId, sessionKey);

        string sourceTree = Path.Combine(_tempRoot, "copy-source-tree");
        string nestedDir = Path.Combine(sourceTree, "sub", "nested");
        string emptyDir = Path.Combine(sourceTree, "empty-folder");
        Directory.CreateDirectory(nestedDir);
        Directory.CreateDirectory(emptyDir);

        string fileA = Path.Combine(sourceTree, "alpha.txt");
        string fileB = Path.Combine(nestedDir, "beta.bin");
        byte[] bytesA = "alpha-content-12345"u8.ToArray();
        byte[] bytesB = new byte[4096];
        RandomNumberGenerator.Fill(bytesB);
        DateTime fixedTimestamp = new(2026, 7, 1, 8, 30, 0, DateTimeKind.Utc);
        await File.WriteAllBytesAsync(fileA, bytesA, ct);
        await File.WriteAllBytesAsync(fileB, bytesB, ct);
        File.SetLastWriteTimeUtc(fileA, fixedTimestamp);
        File.SetLastWriteTimeUtc(fileB, fixedTimestamp);

        string guestDestRoot = Path.Combine(_tempRoot, "guest-dest", "copy-source-tree");
        var currentCaller = new CallerIdentityInfo(
            ProcessId: Environment.ProcessId,
            Sid: PipeSecurityHelper.GetCurrentUserSid(),
            IsElevatedAdmin: false);

        List<(int Done, int Total, long Bytes, long TotalBytes)> progressEvents = [];
        List<CopiedInBaselineFile> copiedBaseline = [];

        await controlClient.SendDirectoryAsync(
            fakeVmId,
            sourceTree,
            guestDestRoot,
            "Copy Box",
            currentCaller,
            dataRootPath: _dataRoot,
            onProgress: (done, total, bytes, totalBytes) => progressEvents.Add((done, total, bytes, totalBytes)),
            onFileCopied: baseline => copiedBaseline.Add(baseline),
            cancellationToken: ct);

        Assert.True(Directory.Exists(Path.Combine(guestDestRoot, "empty-folder")));
        Assert.Equal(bytesA, await File.ReadAllBytesAsync(Path.Combine(guestDestRoot, "alpha.txt"), ct));
        Assert.Equal(bytesB, await File.ReadAllBytesAsync(Path.Combine(guestDestRoot, "sub", "nested", "beta.bin"), ct));
        Assert.Equal(fixedTimestamp, File.GetLastWriteTimeUtc(Path.Combine(guestDestRoot, "alpha.txt")));
        Assert.Equal(2, copiedBaseline.Count);
        Assert.NotEmpty(progressEvents);
        Assert.Equal(2, progressEvents[^1].Done);
        Assert.Equal(2, progressEvents[^1].Total);

        // Mid-copy cancellation cleans up the partial destination directory via CleanupPartialPath.
        string cancelDestRoot = Path.Combine(_tempRoot, "guest-dest", "canceled-copy");
        using var cancelCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => controlClient.SendDirectoryAsync(
            fakeVmId,
            sourceTree,
            cancelDestRoot,
            "Copy Box",
            currentCaller,
            dataRootPath: _dataRoot,
            onProgress: (done, _, _, _) =>
            {
                if (done >= 1)
                {
                    cancelCts.Cancel();
                }
            },
            cancellationToken: cancelCts.Token));

        Assert.False(Directory.Exists(cancelDestRoot));
    }

    [Fact]
    public async Task CopyBatchProgressStreamsMultiChunkSingleFileAndHidesOutsideActiveTransfer()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        byte[] sessionKey = RandomNumberGenerator.GetBytes(HvSocketChannelAuth.SessionKeyBytes);
        var keyStore = new GuestSessionKeyStore(enableVolatileRegistryPersistence: false);
        Assert.True(keyStore.TryInitializeKey(sessionKey));

        await using GuestControlServer guestServer = GuestControlServer.CreateForTcpLoopback(
            listenPort: 0,
            sessionKeyStore: keyStore);
        guestServer.Start();
        int serverPort = Assert.NotNull(guestServer.LocalListenPort);

        Guid fakeVmId = Guid.NewGuid();
        var controlClient = new GuestControlClient(
            NullLogger.Instance,
            customStreamConnector: async (_, token) =>
            {
                var tcp = new TcpClient { NoDelay = true };
                await tcp.ConnectAsync(IPAddress.Loopback, serverPort, token).ConfigureAwait(false);
                return tcp.GetStream();
            });
        controlClient.RegisterVmSessionKey(fakeVmId, sessionKey);

        var hcsComputeManager = new HcsComputeManager();
        using var hcnNetworkManager = new HcnNetworkManager();
        await using var warmStandbyPool = new WarmStandbyPool(
            _configStore,
            hcsComputeManager,
            hcnNetworkManager,
            _vhdxManager);
        var runtimeCoordinator = new SandboxRuntimeCoordinator(
            _configStore,
            hcsComputeManager,
            hcnNetworkManager,
            _vhdxManager,
            warmStandbyPool,
            controlClient,
            NullLogger.Instance);

        string sourceRoot = Path.Combine(_tempRoot, "single-file-copy-progress");
        Directory.CreateDirectory(sourceRoot);

        // 2.5 MB file spans 3 x 1 MB FileTransferChunkBytes chunks so real-time chunk callbacks fire mid-transfer.
        const int LargeFileLength = (2 * 1024 * 1024) + (512 * 1024);
        string largeFile = Path.Combine(sourceRoot, "installer.bin");
        byte[] largePayload = new byte[LargeFileLength];
        RandomNumberGenerator.Fill(largePayload);
        await File.WriteAllBytesAsync(largeFile, largePayload, ct);

        const int SecondFileLength = 1280 * 1024;
        string secondFile = Path.Combine(sourceRoot, "archive.bin");
        byte[] secondPayload = new byte[SecondFileLength];
        RandomNumberGenerator.Fill(secondPayload);
        await File.WriteAllBytesAsync(secondFile, secondPayload, ct);

        var caller = new CallerIdentityInfo(
            ProcessId: Environment.ProcessId,
            Sid: PipeSecurityHelper.GetCurrentUserSid(),
            IsElevatedAdmin: false);

        // 1. Direct SendFileAsync streams real-time chunk-by-chunk progress (0 -> 1 MB -> 2 MB -> 2.5 MB).
        string directDest = Path.Combine(_tempRoot, "guest-dest", "direct-installer.bin");
        List<(long Copied, long Total)> singleFileProgress = [];
        await controlClient.SendFileAsync(
            fakeVmId,
            largeFile,
            directDest,
            caller: caller,
            dataRootPath: _dataRoot,
            onProgress: (copied, total) => singleFileProgress.Add((copied, total)),
            cancellationToken: ct);

        Assert.Equal(largePayload, await File.ReadAllBytesAsync(directDest, ct));
        Assert.Contains(singleFileProgress, p => p.Copied > 0 && p.Copied < LargeFileLength && p.Total == LargeFileLength);
        Assert.Equal((LargeFileLength, LargeFileLength), singleFileProgress[^1]);
        for (int i = 1; i < singleFileProgress.Count; i++)
        {
            Assert.True(singleFileProgress[i].Copied >= singleFileProgress[i - 1].Copied);
        }

        // 2. Registered TrackedCopyOperation is NOT exposed in GetActiveCopyOperationsForCaller before transfer begins
        //    (no premature 0/0 bar during VM boot), updates accurately mid-batch, and immediately disappears after
        //    DeliverCopyBatchAsync exits (even before CompleteAndUnregisterTrackedCopyOperation runs).
        using var opCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        (string trackingKey, SandboxRuntimeCoordinator.TrackedCopyOperation trackedOp) =
            runtimeCoordinator.RegisterTrackedCopyOperation(
                requestedOperationId: "op-live-batch-1",
                sandboxId: "sbx-copy-test",
                ownerSid: caller.Sid,
                targetName: "2 items",
                cts: opCts);

        try
        {
            // Before transfer starts (simulating VM Preparing): hidden from GetStatus, no bogus 0/0 snapshot.
            Assert.Null(runtimeCoordinator.GetActiveCopyOperationsForCaller(caller, isAdmin: false));
            Assert.Null(runtimeCoordinator.CurrentLaunchPhase);

            string batchDest1 = Path.Combine(_tempRoot, "guest-dest", "batch-1.bin");
            string batchDest2 = Path.Combine(_tempRoot, "guest-dest", "batch-2.bin");
            List<CopiedInBaselineFile> baselines = [];
            CopyProgressInfo? midBatchSnapshot = null;

            await runtimeCoordinator.DeliverCopyBatchAsync(
                runtimeVmId: fakeVmId,
                sandboxDisplayName: "Copy Box",
                looseCopies:
                [
                    new SandboxRuntimeCoordinator.PlannedSingleCopyFile(largeFile, batchDest1),
                    new SandboxRuntimeCoordinator.PlannedSingleCopyFile(secondFile, batchDest2),
                ],
                directoryCopies: [],
                caller: caller,
                callerUserProfilePath: null,
                copiedBaselineFiles: baselines,
                trackedCopyOp: trackedOp,
                onDestinationDelivered: deliveredPath =>
                {
                    if (string.Equals(deliveredPath, batchDest1, StringComparison.OrdinalIgnoreCase))
                    {
                        IReadOnlyList<CopyProgressInfo>? active =
                            runtimeCoordinator.GetActiveCopyOperationsForCaller(caller, isAdmin: false);
                        midBatchSnapshot = active is { Count: 1 } ? active[0] : null;
                    }
                },
                cancellationToken: ct);

            // Mid-batch after file 1 of 2: TotalBytes must reflect BOTH files (not jump to 100%).
            Assert.NotNull(midBatchSnapshot);
            Assert.Equal("op-live-batch-1", midBatchSnapshot.OperationId);
            Assert.Equal(1, midBatchSnapshot.FilesCompleted);
            Assert.Equal(2, midBatchSnapshot.TotalFiles);
            Assert.Equal(LargeFileLength, midBatchSnapshot.BytesCopied);
            Assert.Equal(LargeFileLength + SecondFileLength, midBatchSnapshot.TotalBytes);

            // Immediately after DeliverCopyBatchAsync returns (before unregister, simulating post-copy VPN/session work):
            // copy progress MUST no longer be reported as active.
            Assert.Null(runtimeCoordinator.GetActiveCopyOperationsForCaller(caller, isAdmin: false));
            Assert.Null(runtimeCoordinator.CurrentLaunchPhase);
            Assert.Equal(2, baselines.Count);

            // Multi-directory batch accumulates files & bytes monotonically across directories instead of resetting.
            string dirA = Path.Combine(sourceRoot, "dir-a");
            string dirB = Path.Combine(sourceRoot, "dir-b");
            Directory.CreateDirectory(dirA);
            Directory.CreateDirectory(dirB);
            byte[] dirBytesA = new byte[8192];
            byte[] dirBytesB = new byte[12288];
            RandomNumberGenerator.Fill(dirBytesA);
            RandomNumberGenerator.Fill(dirBytesB);
            await File.WriteAllBytesAsync(Path.Combine(dirA, "a.bin"), dirBytesA, ct);
            await File.WriteAllBytesAsync(Path.Combine(dirB, "b.bin"), dirBytesB, ct);

            string destDirA = Path.Combine(_tempRoot, "guest-dest", "dir-a");
            string destDirB = Path.Combine(_tempRoot, "guest-dest", "dir-b");
            CopyProgressInfo? afterFirstDir = null;
            CopyProgressInfo? afterSecondDir = null;
            await runtimeCoordinator.DeliverCopyBatchAsync(
                runtimeVmId: fakeVmId,
                sandboxDisplayName: "Copy Box",
                looseCopies: [],
                directoryCopies:
                [
                    new SandboxRuntimeCoordinator.PlannedDirectoryCopy(dirA, destDirA),
                    new SandboxRuntimeCoordinator.PlannedDirectoryCopy(dirB, destDirB),
                ],
                caller: caller,
                callerUserProfilePath: null,
                copiedBaselineFiles: baselines,
                trackedCopyOp: trackedOp,
                onDestinationDelivered: deliveredPath =>
                {
                    IReadOnlyList<CopyProgressInfo>? active =
                        runtimeCoordinator.GetActiveCopyOperationsForCaller(caller, isAdmin: false);
                    if (string.Equals(deliveredPath, destDirA, StringComparison.OrdinalIgnoreCase))
                    {
                        afterFirstDir = active is { Count: 1 } ? active[0] : null;
                    }
                    else if (string.Equals(deliveredPath, destDirB, StringComparison.OrdinalIgnoreCase))
                    {
                        afterSecondDir = active is { Count: 1 } ? active[0] : null;
                    }
                },
                cancellationToken: ct);

            Assert.NotNull(afterFirstDir);
            Assert.NotNull(afterSecondDir);
            Assert.Equal(1, afterFirstDir.FilesCompleted);
            Assert.Equal(dirBytesA.Length, afterFirstDir.BytesCopied);
            Assert.Equal(2, afterSecondDir.FilesCompleted);
            Assert.Equal(2, afterSecondDir.TotalFiles);
            Assert.Equal(dirBytesA.Length + dirBytesB.Length, afterSecondDir.BytesCopied);
            Assert.Equal(dirBytesA.Length + dirBytesB.Length, afterSecondDir.TotalBytes);
            Assert.Null(runtimeCoordinator.GetActiveCopyOperationsForCaller(caller, isAdmin: false));
        }
        finally
        {
            runtimeCoordinator.CompleteAndUnregisterTrackedCopyOperation(trackingKey, trackedOp);
        }

        // 3. Cancellation still works during Preparing (before BeginTransfer), while GetActiveCopyOperationsForCaller stays null.
        using var cancelOpCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        (string cancelKey, SandboxRuntimeCoordinator.TrackedCopyOperation cancelOp) =
            runtimeCoordinator.RegisterTrackedCopyOperation(
                requestedOperationId: "op-cancel-preparing",
                sandboxId: "sbx-copy-test",
                ownerSid: caller.Sid,
                targetName: "installer.bin",
                cts: cancelOpCts);
        try
        {
            Assert.Null(runtimeCoordinator.GetActiveCopyOperationsForCaller(caller, isAdmin: false));
            IpcResponse cancelResponse = await runtimeCoordinator.HandleCancelLaunchOperationAsync(
                "req-cancel-1",
                "op-cancel-preparing",
                caller);
            Assert.True(cancelResponse.Success);
            Assert.True(cancelOpCts.IsCancellationRequested);
        }
        finally
        {
            runtimeCoordinator.CompleteAndUnregisterTrackedCopyOperation(cancelKey, cancelOp);
        }
    }

    [Fact]
    public async Task GuestUserProfilePathValidationRebasingAndLoopbackPropagationWorkEndToEnd()
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(25));
        CancellationToken ct = timeoutCts.Token;

        // 1. Host security validation accepts legitimate standard and ProfSvc-disambiguated profile paths,
        //    and rejects injection, traversal, UNC, ADS, built-in folders, wrong users, and overlong paths.
        Assert.Equal(@"C:\Users\admin", SandboxRuntimeCoordinator.TryValidateGuestUserProfilePath(@"C:\Users\admin", "admin"));
        Assert.Equal(@"C:\Users\admin", SandboxRuntimeCoordinator.TryValidateGuestUserProfilePath(@"C:\Users\admin\", "admin"));
        Assert.Equal(
            @"C:\Users\admin.DESKTOP-DMN4YNR",
            SandboxRuntimeCoordinator.TryValidateGuestUserProfilePath(@"C:\Users\admin.DESKTOP-DMN4YNR", "admin"));
        Assert.Equal(
            @"C:\Users\admin.DESKTOP-DMN4YNR.000",
            SandboxRuntimeCoordinator.TryValidateGuestUserProfilePath(@"C:\Users\admin.DESKTOP-DMN4YNR.000", "admin"));
        Assert.Equal(
            @"D:\Users\admin.WORKSTATION_01",
            SandboxRuntimeCoordinator.TryValidateGuestUserProfilePath(@"D:\Users\admin.WORKSTATION_01", "admin"));

        string[] rejectedProfilePaths =
        [
            string.Empty,
            "   ",
            @"\\server\Users\admin",
            @"C:\Users\admin\Desktop",
            @"C:\Windows\System32",
            @"C:\Users\Public",
            @"C:\Users\Default",
            @"C:\Users\Default User",
            @"C:\Users\All Users",
            @"C:\Users\desktop.ini",
            @"C:\Users\otheruser",
            @"C:\Users\admin2",
            @"C:\Users\admin.",
            @"C:\Users\admin..DESKTOP",
            @"C:\Users\admin.DESKTOP-1.",
            @"C:\Users\admin.DESKTOP-1 bar",
            "C:\\Users\\admin\" /c calc",
            @"C:\Users\admin:ads",
            "C:\\Users\\admin\r\n",
            @"C:\Users\admin/Desktop",
            @"C:\Users\admin." + new string('A', 260),
        ];
        for (int i = 0; i < rejectedProfilePaths.Length; i++)
        {
            Assert.Null(SandboxRuntimeCoordinator.TryValidateGuestUserProfilePath(rejectedProfilePaths[i], "admin"));
        }

        // 2. ResolveGuestDropFolder honors validated disambiguated profile paths and falls back cleanly when invalid.
        Assert.Equal(
            @"C:\Users\admin.DESKTOP-DMN4YNR\Desktop",
            SandboxRuntimeCoordinator.ResolveGuestDropFolder("desktop", "admin", @"C:\Users\admin.DESKTOP-DMN4YNR"));
        Assert.Equal(
            @"C:\Users\admin.DESKTOP-DMN4YNR\Downloads",
            SandboxRuntimeCoordinator.ResolveGuestDropFolder("downloads", "admin", @"C:\Users\admin.DESKTOP-DMN4YNR"));
        Assert.Equal(
            @"C:\Users\admin\Desktop",
            SandboxRuntimeCoordinator.ResolveGuestDropFolder("desktop", "admin", @"C:\Users\otheruser"));

        // 3. RebasePlannedDeliveryAndLaunch updates drop-folder targets and Explorer folder Arguments,
        //    preserves HCS Share objects, enforces strict path boundaries, and never mutates custom .exe CLI args.
        const string OldDrop = @"C:\Users\admin\Desktop";
        const string NewDrop = @"C:\Users\admin.DESKTOP-DMN4YNR\Desktop";

        var originalShare = new HcsPlan9Share("incoming", "Incoming", @"C:\Host\workbuddy2api-hub", SandvisorConstants.Plan9Port, 1);
        List<SandboxRuntimeCoordinator.PlannedShareMount> plannedMounts =
        [
            new SandboxRuntimeCoordinator.PlannedShareMount(
                RuleId: null,
                Share: originalShare,
                GuestMountPoint: $@"{OldDrop}\workbuddy2api-hub",
                ReadOnly: true,
                AddAtRuntime: true,
                IsExtraShare: true),
            new SandboxRuntimeCoordinator.PlannedShareMount(
                RuleId: "sf-1",
                Share: new HcsPlan9Share("sf-1", "Docs", @"C:\Host\Docs", SandvisorConstants.Plan9Port, 1),
                GuestMountPoint: @"C:\Shared\Docs",
                ReadOnly: true,
                AddAtRuntime: true,
                IsExtraShare: false),
            new SandboxRuntimeCoordinator.PlannedShareMount(
                RuleId: "sf-explicit-desktop",
                Share: new HcsPlan9Share("sf-explicit-desktop", "ExplicitWork", @"C:\Host\ExplicitWork", SandvisorConstants.Plan9Port, 1),
                GuestMountPoint: $@"{OldDrop}\ExplicitWork",
                ReadOnly: true,
                AddAtRuntime: true,
                IsExtraShare: false),
        ];
        List<SandboxRuntimeCoordinator.PlannedSingleCopyFile> plannedCopies =
        [
            new SandboxRuntimeCoordinator.PlannedSingleCopyFile(@"C:\Host\a.txt", $@"{OldDrop}\a.txt"),
            new SandboxRuntimeCoordinator.PlannedSingleCopyFile(@"C:\Host\sibling.txt", @"C:\Users\admin\Desktop2\sibling.txt"),
            new SandboxRuntimeCoordinator.PlannedSingleCopyFile(@"C:\Host\explicit.txt", $@"{OldDrop}\PinnedCopy\explicit.txt", HasExplicitGuestPath: true),
        ];
        List<SandboxRuntimeCoordinator.PlannedDirectoryCopy> plannedDirCopies =
        [
            new SandboxRuntimeCoordinator.PlannedDirectoryCopy(@"C:\Host\Proj", $@"{OldDrop}\Proj"),
            new SandboxRuntimeCoordinator.PlannedDirectoryCopy(@"C:\Host\PinnedDir", $@"{OldDrop}\PinnedDir", HasExplicitGuestPath: true),
        ];
        List<SandboxRuntimeCoordinator.PlannedVirtualFileMount> plannedVirtualMounts =
        [
            new SandboxRuntimeCoordinator.PlannedVirtualFileMount(
                ShareId: "vmap-1",
                ShareAccessName: SandboxRuntimeCoordinator.AggregatedMappedFilesShareAccessName,
                VirtualFileName: "spec.pdf",
                HostFilePath: @"C:\Host\spec.pdf",
                GuestMountPoint: $@"{OldDrop}\Mapped Files",
                IsProfileRule: false),
            new SandboxRuntimeCoordinator.PlannedVirtualFileMount(
                ShareId: "vmap-2",
                ShareAccessName: "vfile-abc",
                VirtualFileName: "single.pdf",
                HostFilePath: @"C:\Host\single.pdf",
                GuestMountPoint: @"C:\Shared\Mapped\abc",
                IsProfileRule: false),
            new SandboxRuntimeCoordinator.PlannedVirtualFileMount(
                ShareId: "vprof-explicit",
                ShareAccessName: "vprof-1234",
                VirtualFileName: "pinned.pdf",
                HostFilePath: @"C:\Host\pinned.pdf",
                GuestMountPoint: $@"{OldDrop}\PinnedRule",
                IsProfileRule: true),
        ];

        var explorerDescriptor = new GuestLaunchDescriptor(
            ExecutablePath: @"C:\Windows\explorer.exe",
            FilePath: null,
            WorkingDirectory: $@"{OldDrop}\workbuddy2api-hub",
            Arguments: $"\"{OldDrop}\\workbuddy2api-hub\"");

        GuestLaunchDescriptor rebasedExplorer = SandboxRuntimeCoordinator.RebasePlannedDeliveryAndLaunch(
            OldDrop,
            NewDrop,
            plannedMounts,
            plannedCopies,
            plannedDirCopies,
            plannedVirtualMounts,
            explorerDescriptor);

        Assert.Equal($@"{NewDrop}\workbuddy2api-hub", plannedMounts[0].GuestMountPoint);
        Assert.Same(originalShare, plannedMounts[0].Share);
        Assert.Equal(@"C:\Shared\Docs", plannedMounts[1].GuestMountPoint);
        Assert.Equal($@"{OldDrop}\ExplicitWork", plannedMounts[2].GuestMountPoint);
        Assert.Equal($@"{NewDrop}\a.txt", plannedCopies[0].GuestDestinationPath);
        Assert.Equal(@"C:\Users\admin\Desktop2\sibling.txt", plannedCopies[1].GuestDestinationPath);
        Assert.Equal($@"{OldDrop}\PinnedCopy\explicit.txt", plannedCopies[2].GuestDestinationPath);
        Assert.Equal($@"{NewDrop}\Proj", plannedDirCopies[0].GuestDestinationRoot);
        Assert.Equal($@"{OldDrop}\PinnedDir", plannedDirCopies[1].GuestDestinationRoot);
        Assert.Equal($@"{NewDrop}\Mapped Files", plannedVirtualMounts[0].GuestMountPoint);
        Assert.Equal(@"C:\Shared\Mapped\abc", plannedVirtualMounts[1].GuestMountPoint);
        Assert.Equal($@"{OldDrop}\PinnedRule", plannedVirtualMounts[2].GuestMountPoint);
        Assert.Equal(@"C:\Windows\explorer.exe", rebasedExplorer.ExecutablePath);
        Assert.Equal($@"{NewDrop}\workbuddy2api-hub", rebasedExplorer.WorkingDirectory);
        Assert.Equal($"\"{NewDrop}\\workbuddy2api-hub\"", rebasedExplorer.Arguments);

        var exeDescriptor = new GuestLaunchDescriptor(
            ExecutablePath: $@"{OldDrop}\tool.exe",
            FilePath: null,
            WorkingDirectory: OldDrop,
            Arguments: $"--config \"{OldDrop}\\custom.ini\"");
        GuestLaunchDescriptor rebasedExe = SandboxRuntimeCoordinator.RebasePlannedDeliveryAndLaunch(
            OldDrop,
            NewDrop,
            [],
            [],
            [],
            [],
            exeDescriptor);
        Assert.Equal($@"{NewDrop}\tool.exe", rebasedExe.ExecutablePath);
        Assert.Equal(NewDrop, rebasedExe.WorkingDirectory);
        Assert.Equal(exeDescriptor.Arguments, rebasedExe.Arguments);

        // 4. Real loopback GuestControlClient <-> GuestControlServer propagates GuestUserProfilePath
        //    through PingIdentityAsync and TryEnsureGuestAgentUpToDateAsync (and handles null cleanly).
        var listener = new TcpListener(IPAddress.Loopback, 0);
        await using var server = new GuestControlServer(
            listener,
            ensureUserProfileForPathOverride: null,
            resolveGuestUserProfilePathOverride: () => @"C:\Users\admin.DESKTOP-DMN4YNR");
        server.Start();
        int port = Assert.NotNull(server.LocalListenPort);

        var client = new GuestControlClient(
            logger: null,
            customStreamConnector: async (_, token) =>
            {
                var tcp = new TcpClient();
                await tcp.ConnectAsync(IPAddress.Loopback, port, token).ConfigureAwait(false);
                return tcp.GetStream();
            });

        Guid vmGuid = Guid.NewGuid();
        GuestAgentIdentity identity = await client.PingIdentityAsync(vmGuid, ct);
        Assert.True(identity.Ready);
        Assert.Equal(@"C:\Users\admin.DESKTOP-DMN4YNR", identity.GuestUserProfilePath);

        GuestAgentUpgradeResult upgradeResult = await client.TryEnsureGuestAgentUpToDateAsync(
            vmGuid,
            template: null,
            cancellationToken: ct);
        Assert.Equal(@"C:\Users\admin.DESKTOP-DMN4YNR", upgradeResult.GuestUserProfilePath);

        var legacyListener = new TcpListener(IPAddress.Loopback, 0);
        await using var legacyServer = new GuestControlServer(
            legacyListener,
            ensureUserProfileForPathOverride: null,
            resolveGuestUserProfilePathOverride: () => null);
        legacyServer.Start();
        int legacyPort = Assert.NotNull(legacyServer.LocalListenPort);

        var legacyClient = new GuestControlClient(
            logger: null,
            customStreamConnector: async (_, token) =>
            {
                var tcp = new TcpClient();
                await tcp.ConnectAsync(IPAddress.Loopback, legacyPort, token).ConfigureAwait(false);
                return tcp.GetStream();
            });
        GuestAgentIdentity legacyIdentity = await legacyClient.PingIdentityAsync(Guid.NewGuid(), ct);
        Assert.True(legacyIdentity.Ready);
        Assert.Null(legacyIdentity.GuestUserProfilePath);
    }

    [Fact]
    public void HcsComputeDocumentUsesReadOnlyCachedForNormalBootAndOmitsCachingModeOnSavedStateRestore()
    {
        var hcs = new HcsComputeManager();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var profile = new SandboxProfile(
            Id: "sbx-hcs-cache",
            Name: "HCS Cache Box",
            TemplateId: "tpl-01",
            LifecycleMode: LifecycleMode.Ephemeral,
            ActiveVhdxPath: Path.Combine(_tempRoot, "active.vhdx"),
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(),
            Gpu: new GpuSettings(GpuMode.Default),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0071E3",
            PinnedOnHome: false,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);

        string gpuCachePath = Path.Combine(_tempRoot, "gpu-lun1.vhdx");
        string normalJson = hcs.BuildComputeSystemDocument(
            profile: profile,
            vhdxPath: profile.ActiveVhdxPath,
            gpuDriverCacheVhdxPath: gpuCachePath);

        using (JsonDocument doc = JsonDocument.Parse(normalJson))
        {
            JsonElement attachments = doc.RootElement
                .GetProperty("VirtualMachine")
                .GetProperty("Devices")
                .GetProperty("Scsi")
                .GetProperty("0")
                .GetProperty("Attachments");

            Assert.Equal(
                HcsComputeManager.ReadOnlyCachedMode,
                attachments.GetProperty("0").GetProperty("CachingMode").GetString());
            Assert.Equal(
                HcsComputeManager.ReadOnlyCachedMode,
                attachments.GetProperty("1").GetProperty("CachingMode").GetString());
        }

        string savedStatePath = Path.Combine(_tempRoot, "active.vmrs");
        string restoreJson = hcs.BuildComputeSystemDocument(
            profile: profile with { LifecycleMode = LifecycleMode.Persistent, SavedStateFilePath = savedStatePath },
            vhdxPath: profile.ActiveVhdxPath,
            gpuDriverCacheVhdxPath: null,
            restoreSaveStatePath: savedStatePath);

        using (JsonDocument doc = JsonDocument.Parse(restoreJson))
        {
            JsonElement lun0 = doc.RootElement
                .GetProperty("VirtualMachine")
                .GetProperty("Devices")
                .GetProperty("Scsi")
                .GetProperty("0")
                .GetProperty("Attachments")
                .GetProperty("0");

            Assert.False(lun0.TryGetProperty("CachingMode", out _));
        }
    }

    [Fact]
    public async Task WarmStandbyPoolAdoptionForegroundDeferralCooldownAndGpuHashCachingWorkEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        _configStore.EnsureDirectoryStructure();

        string baseVhdx = Path.Combine(_configStore.BaseImagesDirectory, "base-standby-perf.vhdx");
        string tplVhdx = Path.Combine(_configStore.TemplatesDirectory, "tpl-standby-perf.vhdx");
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

        await _configStore.UpsertBaseImageAsync(baseRecord, ct);
        await _configStore.UpsertTemplateAsync(templateRecord, ct);
        SandvisorGlobalSettings settings = await _configStore.GetSettingsAsync(ct);
        await _configStore.UpdateSettingsAsync(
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
            _configStore,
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
            string diffPath = Path.Combine(_configStore.EphemeralDirectory, $"standby-{seq}.vhdx");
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

        await _configStore.UpdateSettingsAsync(
            (await _configStore.GetSettingsAsync(ct)) with { DefaultGpuMode = GpuMode.Default },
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
            await _configStore.UpdateSettingsAsync(
                (await _configStore.GetSettingsAsync(ct)) with { DefaultGpuMode = GpuMode.Disabled },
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
    public async Task TemplateStagingDisablesHighIoBackgroundTasksAndLastAccessWithoutBumpingCompatibilityVersion()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string fakeWindowsRoot = Path.Combine(_tempRoot, "fake-win-root");
        Directory.CreateDirectory(Path.Combine(fakeWindowsRoot, "Windows", "System32"));
        string fakeGuestAgent = Path.Combine(_tempRoot, "Sandvisor.GuestAgent.exe");
        File.Copy(Path.Combine(Environment.SystemDirectory, "whoami.exe"), fakeGuestAgent, overwrite: true);

        StagedTemplateGuestEnvironment staged = await InvokeStageTemplateGuestEnvironmentToRootAsync(
            null,
            fakeWindowsRoot,
            fakeGuestAgent,
            winFspMsiPath: null,
            processorArchitecture: "amd64",
            imageLanguage: "en-US",
            cancellationToken: ct);

        string provisionScriptPath = Assert.Single(
            Directory.EnumerateFiles(Path.Combine(fakeWindowsRoot, "Windows", "Temp"), "*.cmd"));
        string script = await File.ReadAllTextAsync(provisionScriptPath, ct);

        Assert.Contains("DODownloadMode /t REG_DWORD /d 99", script, StringComparison.Ordinal);
        Assert.Contains("ManagePreviewBuildsPolicyValue /t REG_DWORD /d 0", script, StringComparison.Ordinal);
        Assert.Contains("AllowTelemetry /t REG_DWORD /d 0", script, StringComparison.Ordinal);
        Assert.Contains("AutoDownload /t REG_DWORD /d 2", script, StringComparison.Ordinal);
        Assert.Contains("AllowNewsAndInterests /t REG_DWORD /d 0", script, StringComparison.Ordinal);
        Assert.Contains("ComponentUpdatesEnabled /t REG_DWORD /d 0", script, StringComparison.Ordinal);
        Assert.Contains("Microsoft365CopilotChatIconEnabled /t REG_DWORD /d 0", script, StringComparison.Ordinal);
        Assert.Contains("sc.exe config DiagTrack start= disabled", script, StringComparison.Ordinal);
        Assert.Contains("sc.exe config WerSvc start= disabled", script, StringComparison.Ordinal);
        Assert.Contains("sc.exe config MicrosoftEdgeElevationService start= disabled", script, StringComparison.Ordinal);
        Assert.Contains("sc.exe config InventorySvc start= disabled", script, StringComparison.Ordinal);
        Assert.Contains("sc.exe config DPS start= disabled", script, StringComparison.Ordinal);
        Assert.Contains("sc.exe config CDPSvc start= disabled", script, StringComparison.Ordinal);
        Assert.Contains(@"SYSTEM\CurrentControlSet\Services\CDPUserSvc", script, StringComparison.Ordinal);
        Assert.Contains("UserServiceFlags /t REG_DWORD /d 0", script, StringComparison.Ordinal);
        Assert.Contains(@"Control\WMI\Autologger\AutoLogger-Diagtrack-Listener", script, StringComparison.Ordinal);
        Assert.Contains(@"ContentDeliveryManager", script, StringComparison.Ordinal);
        Assert.Contains(@"\Microsoft\Windows\Defrag\ScheduledDefrag", script, StringComparison.Ordinal);
        Assert.Contains(@"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser", script, StringComparison.Ordinal);
        Assert.Contains(@"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser Exp", script, StringComparison.Ordinal);
        Assert.Contains(@"\Microsoft\Windows\InstallService\ScanForUpdates", script, StringComparison.Ordinal);
        Assert.Contains(@"\Microsoft\Windows\DiskCleanup\SilentCleanup", script, StringComparison.Ordinal);
        Assert.Contains(@"\Microsoft\Windows\Servicing\StartComponentCleanup", script, StringComparison.Ordinal);
        Assert.Contains("fsutil.exe behavior set disablelastaccess 1", script, StringComparison.Ordinal);
        Assert.Contains(
            $"\"{staged.Layout.GuestAgentExecutablePath}\" --init-policy --service-name {staged.Layout.GuestAgentServiceName}",
            script,
            StringComparison.Ordinal);
        Assert.DoesNotContain("Sandvisor", script, StringComparison.OrdinalIgnoreCase);

        Assert.Equal(2, GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);
        Assert.Equal(2, GuestEnvironmentCompatibility.MinimumSupportedBaseImageFormatVersion);
        Assert.Equal(2, GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);
        Assert.Equal(2, GuestEnvironmentCompatibility.MinimumSupportedTemplateEnvironmentVersion);
        Assert.False(string.IsNullOrWhiteSpace(staged.Layout.GuestAgentExecutablePath));
    }

    [Fact]
    public async Task WarmStandbyPoolDefersDuringModernStandbyPreservesReadyVmAndRecoversAfterResume()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        _configStore.EnsureDirectoryStructure();

        string baseVhdx = Path.Combine(_configStore.BaseImagesDirectory, "base-standby-power.vhdx");
        string tplVhdx = Path.Combine(_configStore.TemplatesDirectory, "tpl-standby-power.vhdx");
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

        await _configStore.UpsertBaseImageAsync(baseRecord, ct);
        await _configStore.UpsertTemplateAsync(templateRecord, ct);
        SandvisorGlobalSettings settings = await _configStore.GetSettingsAsync(ct);
        await _configStore.UpdateSettingsAsync(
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
            string diffPath = Path.Combine(_configStore.EphemeralDirectory, $"standby-pwr-{seq}.vhdx");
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
        var pool = new WarmStandbyPool(_configStore, hcs, hcn, vhdx)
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
            _configStore,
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
    public async Task RenameSandboxTemplateAndBaseImagePropagatesLiveMetadataEnforcesAuthAndPreservesDisks()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        string ownerSid = PipeSecurityHelper.GetCurrentUserSid();
        const string otherUserSid = "S-1-5-21-3623811015-3361044348-30300820-1099";
        var standardOwnerCaller = new CallerIdentityInfo(Environment.ProcessId, ownerSid, IsElevatedAdmin: false);
        var otherStandardCaller = new CallerIdentityInfo(Environment.ProcessId, otherUserSid, IsElevatedAdmin: false);
        var adminCaller = new CallerIdentityInfo(Environment.ProcessId, ownerSid, IsElevatedAdmin: true);

        BaseImageRecord baseImage = await SeedBaseImageAsync("base-rename-01", "Win11 Original Base", ct);
        SoftwareTemplateRecord template = await CreateTemplateViaPipeAsync("Original Template", baseImage.Id, ct);
        SandboxProfile sandbox = await CreatePersistentSandboxViaPipeAsync("sbx-rename-01", "Original Sandbox", template.Id, ct);

        // Seed a hibernated .vmrs file and a SQLite telemetry DB so we verify both survive & sync on rename.
        string savedStateDir = Path.Combine(_configStore.SandboxesDirectory, sandbox.Id);
        Directory.CreateDirectory(savedStateDir);
        string savedStatePath = Path.Combine(savedStateDir, "state.vmrs");
        await File.WriteAllTextAsync(savedStatePath, "mock-hibernated-vmrs", ct);
        await _configStore.UpsertSandboxAsync(sandbox with { SavedStateFilePath = savedStatePath, OwnerSid = ownerSid }, ct);

        _orchestrator!.TelemetryCoordinator.MergeGuestBatch(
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
            VhdxPath: Path.Combine(_configStore.BaseImagesDirectory, "legacy.vhdx"),
            VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
            FileSizeBytes: 1024,
            GuestUsername: "admin",
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: DateTimeOffset.UtcNow,
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.LegacyBaseImageFormatVersion);
        await _configStore.UpsertBaseImageAsync(outdatedBase, ct);

        SoftwareTemplateRecord outdatedTpl = new(
            Id: "tpl-rename-outdated",
            Name: "Legacy Template",
            Description: string.Empty,
            BaseImageId: outdatedBase.Id,
            VhdxPath: Path.Combine(_configStore.TemplatesDirectory, "legacy.vhdx"),
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: DateTimeOffset.UtcNow,
            UpdatedAtUtc: DateTimeOffset.UtcNow,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion);
        await _configStore.UpsertTemplateAsync(outdatedTpl, ct);

        SandboxProfile outdatedSandbox = sandbox with
        {
            Id = "sbx-rename-outdated",
            Name = "Legacy Sandbox",
            TemplateId = outdatedTpl.Id,
            SavedStateFilePath = null,
            OwnerSid = ownerSid,
        };
        await _configStore.UpsertSandboxAsync(outdatedSandbox, ct);

        // 1. Base image rename: non-admin rejected; outdated rejected; invalid name rejected; admin succeeds even with dependent template.
        IpcResponse nonAdminImgResp = await _orchestrator.HandleRequestAsync(
            new IpcRequest("r-img-nonadmin", IpcCommandNames.RenameBaseImage, BaseImageId: baseImage.Id, Name: "Unauthorized Base"),
            standardOwnerCaller,
            ct);
        Assert.False(nonAdminImgResp.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, nonAdminImgResp.ErrorCode);

        IpcResponse outdatedImgResp = await _orchestrator.HandleRequestAsync(
            new IpcRequest("r-img-outdated", IpcCommandNames.RenameBaseImage, BaseImageId: outdatedBase.Id, Name: "New Legacy Base"),
            adminCaller,
            ct);
        Assert.False(outdatedImgResp.Success);
        Assert.Equal(IpcErrorCodes.PreconditionFailed, outdatedImgResp.ErrorCode);

        IpcResponse invalidImgResp = await _orchestrator.HandleRequestAsync(
            new IpcRequest("r-img-invalid", IpcCommandNames.RenameBaseImage, BaseImageId: baseImage.Id, Name: "Bad\nName"),
            adminCaller,
            ct);
        Assert.False(invalidImgResp.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, invalidImgResp.ErrorCode);

        IpcResponse renameImgResp = await _orchestrator.HandleRequestAsync(
            new IpcRequest("r-img-ok", IpcCommandNames.RenameBaseImage, BaseImageId: baseImage.Id, Name: "  Win11 24H2 Gold  "),
            adminCaller,
            ct);
        Assert.True(renameImgResp.Success, renameImgResp.ErrorMessage);
        Assert.NotNull(renameImgResp.BaseImage);
        Assert.Equal("Win11 24H2 Gold", renameImgResp.BaseImage.Name);
        Assert.Equal(baseImage.VhdxPath, renameImgResp.BaseImage.VhdxPath);

        // 2. Template rename: non-admin rejected; outdated rejected; admin succeeds even when sealed & depended on by sandbox.
        IpcResponse nonAdminTplResp = await _orchestrator.HandleRequestAsync(
            new IpcRequest("r-tpl-nonadmin", IpcCommandNames.RenameTemplate, TemplateId: template.Id, Name: "Unauthorized Tpl"),
            standardOwnerCaller,
            ct);
        Assert.False(nonAdminTplResp.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, nonAdminTplResp.ErrorCode);

        IpcResponse outdatedTplResp = await _orchestrator.HandleRequestAsync(
            new IpcRequest("r-tpl-outdated", IpcCommandNames.RenameTemplate, TemplateId: outdatedTpl.Id, Name: "New Legacy Tpl"),
            adminCaller,
            ct);
        Assert.False(outdatedTplResp.Success);
        Assert.Equal(IpcErrorCodes.PreconditionFailed, outdatedTplResp.ErrorCode);

        IpcResponse renameTplResp = await _orchestrator.HandleRequestAsync(
            new IpcRequest("r-tpl-ok", IpcCommandNames.RenameTemplate, TemplateId: template.Id, Name: "Office & Dev Suite"),
            adminCaller,
            ct);
        Assert.True(renameTplResp.Success, renameTplResp.ErrorMessage);
        Assert.NotNull(renameTplResp.Template);
        Assert.Equal("Office & Dev Suite", renameTplResp.Template.Name);
        Assert.Equal(template.VhdxPath, renameTplResp.Template.VhdxPath);
        Assert.True(renameTplResp.Template.IsSealedReadOnly);

        // 3. Sandbox rename: other non-admin rejected; outdated rejected; owner succeeds WITHOUT clearing .vmrs, AND updates telemetry DB!
        IpcResponse otherUserSbResp = await _orchestrator.HandleRequestAsync(
            new IpcRequest("r-sb-other", IpcCommandNames.RenameSandbox, SandboxId: sandbox.Id, Name: "Hijacked Box"),
            otherStandardCaller,
            ct);
        Assert.False(otherUserSbResp.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, otherUserSbResp.ErrorCode);

        IpcResponse outdatedSbResp = await _orchestrator.HandleRequestAsync(
            new IpcRequest("r-sb-outdated", IpcCommandNames.RenameSandbox, SandboxId: outdatedSandbox.Id, Name: "Blocked Box"),
            standardOwnerCaller,
            ct);
        Assert.False(outdatedSbResp.Success);
        Assert.Equal(IpcErrorCodes.PreconditionFailed, outdatedSbResp.ErrorCode);

        IpcResponse renameSbResp = await _orchestrator.HandleRequestAsync(
            new IpcRequest("r-sb-ok", IpcCommandNames.RenameSandbox, SandboxId: sandbox.Id, Name: "Finance Review Box"),
            standardOwnerCaller,
            ct);
        Assert.True(renameSbResp.Success, renameSbResp.ErrorMessage);
        Assert.NotNull(renameSbResp.Sandbox);
        Assert.Equal("Finance Review Box", renameSbResp.Sandbox.Name);
        Assert.Equal(savedStatePath, renameSbResp.Sandbox.SavedStateFilePath);
        Assert.True(File.Exists(savedStatePath));

        // Verify persisted state.json and SQLite telemetry DB metadata both hold the new name.
        SandvisorStateDocument reloaded = await _configStore.ReloadAsync(ct);
        Assert.Equal("Win11 24H2 Gold", Assert.Single(reloaded.BaseImages, b => b.Id == baseImage.Id).Name);
        Assert.Equal("Office & Dev Suite", Assert.Single(reloaded.Templates, t => t.Id == template.Id).Name);
        SandboxProfile reloadedSandbox = Assert.Single(reloaded.Sandboxes, s => s.Id == sandbox.Id);
        Assert.Equal("Finance Review Box", reloadedSandbox.Name);
        Assert.Equal(savedStatePath, reloadedSandbox.SavedStateFilePath);

        string telemetryDbPath = SandboxTelemetryDatabase.GetDatabasePath(_configStore.DataRootPath, sandbox.Id);
        using (var reopenedDb = new SandboxTelemetryDatabase(sandbox.Id, "fallback", telemetryDbPath))
        {
            Assert.Equal("Finance Review Box", reopenedDb.SandboxName);
        }

        // Verify ActivityLog recorded all three rename events cleanly.
        IReadOnlyList<ActivityLogEntry> entries = _orchestrator.ActivityLog.GetSnapshot();
        Assert.Contains(entries, e => e.TitleKey == "Activity.BaseImageRenamed");
        Assert.Contains(entries, e => e.TitleKey == "Activity.TemplateRenamed");
        Assert.Contains(entries, e => e.TitleKey == "Activity.SandboxRenamed");

        // 4. Atomic base-image update must NOT resurrect a deleted record, and reserved maint-* sandbox rename is rejected.
        BaseImageRecord? missingUpdate = await _configStore.TryUpdateBaseImageAsync(
            "base-deleted-ghost",
            static current => current with { Name = "Ghost" },
            ct);
        Assert.Null(missingUpdate);
        Assert.DoesNotContain((await _configStore.GetStateAsync(ct)).BaseImages, b => b.Id == "base-deleted-ghost");

        IpcResponse reservedMaintResp = await _orchestrator.HandleRequestAsync(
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

        string currentSid = PipeSecurityHelper.GetCurrentUserSid();
        var standardCaller = new CallerIdentityInfo(Environment.ProcessId, currentSid, IsElevatedAdmin: false);
        var adminCaller = new CallerIdentityInfo(Environment.ProcessId, currentSid, IsElevatedAdmin: true);

        // 1. R3-11: Ref-counted KeyedAsyncLock leaves 0 retained entries after 1,000 random unknown sandbox/template IDs
        //    and acquires multi-ID sets in canonical sorted order without deadlock.
        for (int i = 0; i < 1_000; i++)
        {
            string bogusId = $"sbx-ghost-{i:D4}";
            IpcResponse stopResp = await _orchestrator!.HandleRequestAsync(
                new IpcRequest($"r-ghost-{i}", IpcCommandNames.StopSandbox, SandboxId: bogusId),
                standardCaller,
                ct);
            Assert.True(stopResp.Success);
        }

        Assert.Equal(0, _orchestrator!.RuntimeCoordinator.ActiveSandboxLockEntryCount);
        Assert.Equal(0, _orchestrator.RuntimeCoordinator.ActiveTemplateLockEntryCount);

        Task lockOrderA = Task.Run(async () =>
        {
            using IDisposable l = await _orchestrator.RuntimeCoordinator.AcquireSandboxLocksAsync(["sbx-z", "sbx-a", "sbx-z"], ct);
            await Task.Delay(20, ct);
        }, ct);
        Task lockOrderB = Task.Run(async () =>
        {
            using IDisposable l = await _orchestrator.RuntimeCoordinator.AcquireSandboxLocksAsync(["sbx-a", "sbx-z"], ct);
            await Task.Delay(20, ct);
        }, ct);
        await Task.WhenAll(lockOrderA, lockOrderB).WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.Equal(0, _orchestrator.RuntimeCoordinator.ActiveSandboxLockEntryCount);

        // 2. R3-08 & R3-14: Profile field validation, clone/snapshot name validation, snapshot cap BEFORE .vmrs deletion,
        //    and launch target count cap.
        BaseImageRecord baseImg = await SeedBaseImageAsync("base-r3-quota", "Quota Base", ct);
        SoftwareTemplateRecord template = await CreateTemplateViaPipeAsync("Quota Template", baseImg.Id, ct);

        // CloneTemplate rejects invalid non-empty name.
        IpcResponse badCloneResp = await _orchestrator.HandleRequestAsync(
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
        IpcResponse badColorResp = await _orchestrator.HandleRequestAsync(
            new IpcRequest("r-bad-color", IpcCommandNames.UpsertSandbox, Profile: baseProfile with { BorderAccentHex = "not-a-color" }),
            standardCaller,
            ct);
        Assert.False(badColorResp.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, badColorResp.ErrorCode);

        // Oversized Gpu.DeviceInterfacePath rejected.
        IpcResponse badGpuPathResp = await _orchestrator.HandleRequestAsync(
            new IpcRequest("r-bad-gpu", IpcCommandNames.UpsertSandbox, Profile: baseProfile with { Gpu = new GpuSettings(GpuMode.SpecificDevice, new string('g', 600)) }),
            standardCaller,
            ct);
        Assert.False(badGpuPathResp.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, badGpuPathResp.ErrorCode);

        // Out-of-range Resources rejected.
        IpcResponse badMemResp = await _orchestrator.HandleRequestAsync(
            new IpcRequest("r-bad-mem", IpcCommandNames.UpsertSandbox, Profile: baseProfile with { Resources = new ResourceQuotaSettings(ProcessorCount: 2, MemoryLimitMb: 200_000) }),
            standardCaller,
            ct);
        Assert.False(badMemResp.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, badMemResp.ErrorCode);

        IpcResponse badCpuResp = await _orchestrator.HandleRequestAsync(
            new IpcRequest("r-bad-cpu", IpcCommandNames.UpsertSandbox, Profile: baseProfile with { Resources = new ResourceQuotaSettings(ProcessorCount: 512, MemoryLimitMb: 2048) }),
            standardCaller,
            ct);
        Assert.False(badCpuResp.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, badCpuResp.ErrorCode);

        // SharedFolders empty HostPath and >64 count rejected.
        IpcResponse emptyHostPathResp = await _orchestrator.HandleRequestAsync(
            new IpcRequest("r-empty-sf", IpcCommandNames.UpsertSandbox, Profile: baseProfile with { SharedFolders = [new SharedFolderRule("sf-empty", "   ", string.Empty, true)] }),
            standardCaller,
            ct);
        Assert.False(emptyHostPathResp.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, emptyHostPathResp.ErrorCode);

        List<SharedFolderRule> tooManyFolders = [];
        for (int i = 0; i < SandboxStorageCoordinator.MaxSharedFoldersPerSandbox + 1; i++)
        {
            tooManyFolders.Add(new SharedFolderRule($"sf-{i}", Path.Combine(_tempRoot, $"f-{i}"), string.Empty, true));
        }

        IpcResponse tooManySfResp = await _orchestrator.HandleRequestAsync(
            new IpcRequest("r-many-sf", IpcCommandNames.UpsertSandbox, Profile: baseProfile with { SharedFolders = tooManyFolders }),
            standardCaller,
            ct);
        Assert.False(tooManySfResp.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, tooManySfResp.ErrorCode);

        // Create valid sandbox, seed 32 snapshots + a live .vmrs saved-state file, then attempt snapshot #33 ->
        // MUST reject with PreconditionFailed WITHOUT deleting the .vmrs file!
        SandboxProfile snapBox = await CreatePersistentSandboxViaPipeAsync("sbx-r3-snaps", "Snap Cap Box", template.Id, ct);
        string savedVmrsPath = Path.Combine(_configStore.SandboxesDirectory, snapBox.Id, "saved-state.vmrs");
        await File.WriteAllTextAsync(savedVmrsPath, "preserve-me", ct);
        List<SnapshotRecord> maxSnapshots = [];
        for (int i = 0; i < SandboxStorageCoordinator.MaxSnapshotsPerSandbox; i++)
        {
            maxSnapshots.Add(new SnapshotRecord($"snap-{i:D2}", $"S{i}", Path.Combine(_configStore.SnapshotsDirectory, snapBox.Id, $"s{i}.vhdx"), DateTimeOffset.UtcNow));
        }

        await _configStore.UpsertSandboxAsync(
            snapBox with { Snapshots = maxSnapshots, SavedStateFilePath = savedVmrsPath, OwnerSid = currentSid },
            ct);

        IpcResponse badSnapNameResp = await _orchestrator.HandleRequestAsync(
            new IpcRequest("r-bad-snapname", IpcCommandNames.CreateSnapshot, SandboxId: snapBox.Id, Name: "Bad\r\nSnap"),
            standardCaller,
            ct);
        Assert.False(badSnapNameResp.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, badSnapNameResp.ErrorCode);
        Assert.True(File.Exists(savedVmrsPath));

        IpcResponse overSnapCapResp = await _orchestrator.HandleRequestAsync(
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
            await _configStore.UpsertSandboxAsync(
                baseProfile with { Id = $"sbx-q-{i:D2}", Name = $"Q{i}", OwnerSid = quotaUserSid },
                ct);
        }

        IpcResponse overProfileQuotaResp = await _orchestrator.HandleRequestAsync(
            new IpcRequest("r-over-sbcap", IpcCommandNames.UpsertSandbox, Profile: baseProfile with { Id = "sbx-q-over", Name = "Over Cap" }),
            quotaCaller,
            ct);
        Assert.False(overProfileQuotaResp.Success);
        Assert.Equal(IpcErrorCodes.PreconditionFailed, overProfileQuotaResp.ErrorCode);

        // 4. R3-20: LaunchSandbox rejects > 64 targets with InvalidArgument.
        List<string> tooManyTargets = [];
        for (int i = 0; i < SandboxRuntimeCoordinator.MaxLaunchTargets + 1; i++)
        {
            tooManyTargets.Add(Path.Combine(_tempRoot, $"target-{i:D3}.txt"));
        }

        IpcResponse overTargetsResp = await _orchestrator.HandleRequestAsync(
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
        Assert.True(PipeSecurityHelper.TryOpenVerifiedCallerPrimaryToken(standardCaller, out SafeKernelHandle primaryToken));
        using (primaryToken)
        {
            Assert.True(PipeSecurityHelper.TryCreatePrivilegeStrippedPlan9Token(primaryToken, out SafeKernelHandle strippedToken));
            using (strippedToken)
            {
                Assert.False(strippedToken.IsInvalid);
                Assert.False(strippedToken.IsClosed);
            }
        }

        // 6. R3-14: Concurrent VM admission ledger enforces non-admin 8-running cap & non-overcommit host RAM reserve.
        _orchestrator.RuntimeCoordinator.TotalHostMemoryMbOverride = static () => 8192; // 8 GiB host -> 6 GiB non-overcommit budget
        try
        {
            const string AdmissionUserSid = "S-1-5-21-1000000001-2000000002-3000000003-2900";
            var overcommitRes = new ResourceQuotaSettings(ProcessorCount: 2, MemoryLimitMb: 2048, AllowMemoryOvercommit: true);
            for (int i = 0; i < SandboxRuntimeCoordinator.MaxConcurrentRunningSandboxesPerNonAdminUser; i++)
            {
                Assert.True(_orchestrator.RuntimeCoordinator.TryReserveVmAdmission(
                    $"eph-adm-{i}",
                    AdmissionUserSid,
                    isAdminCaller: false,
                    isTemplateMaintenance: false,
                    overcommitRes,
                    out _));
            }

            // 9th concurrent sandbox for same non-admin user MUST be rejected.
            Assert.False(_orchestrator.RuntimeCoordinator.TryReserveVmAdmission(
                "eph-adm-over",
                AdmissionUserSid,
                isAdminCaller: false,
                isTemplateMaintenance: false,
                overcommitRes,
                out string? concurrencyErr));
            Assert.False(string.IsNullOrWhiteSpace(concurrencyErr));

            // Non-overcommit RAM cap: 4096 MB succeeds (<= 6144 MB budget), second 4096 MB rejected (> 6144 MB budget).
            var pinnedMemRes = new ResourceQuotaSettings(ProcessorCount: 2, MemoryLimitMb: 4096, AllowMemoryOvercommit: false);
            Assert.True(_orchestrator.RuntimeCoordinator.TryReserveVmAdmission(
                "eph-mem-1",
                currentSid,
                isAdminCaller: true,
                isTemplateMaintenance: false,
                pinnedMemRes,
                out _));
            Assert.False(_orchestrator.RuntimeCoordinator.TryReserveVmAdmission(
                "eph-mem-2",
                currentSid,
                isAdminCaller: true,
                isTemplateMaintenance: false,
                pinnedMemRes,
                out string? memErr));
            Assert.False(string.IsNullOrWhiteSpace(memErr));

            for (int i = 0; i < SandboxRuntimeCoordinator.MaxConcurrentRunningSandboxesPerNonAdminUser; i++)
            {
                _orchestrator.RuntimeCoordinator.ReleaseVmAdmission($"eph-adm-{i}");
            }

            _orchestrator.RuntimeCoordinator.ReleaseVmAdmission("eph-mem-1");
            Assert.Equal(0, _orchestrator.RuntimeCoordinator.ActiveVmAdmissionCount);
        }
        finally
        {
            _orchestrator.RuntimeCoordinator.TotalHostMemoryMbOverride = null;
        }

        // 7. R3-21 & R4-09: CleanupExitedSessionAsync unregisters VM session key, releases admission ledger,
        //    and tears down cleanly even on unexpected VM exit.
        Guid testVmGuid = Guid.NewGuid();
        byte[] testSessionKey = HvSocketChannelAuth.CreateSessionKey();
        _orchestrator.RuntimeCoordinator.GuestControlClient.RegisterVmSessionKey(testVmGuid, testSessionKey);
        Assert.True(_orchestrator.RuntimeCoordinator.GuestControlClient.HasVmSessionKey(testVmGuid));
        Assert.True(_orchestrator.RuntimeCoordinator.TryReserveVmAdmission(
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
            vhdxPath: Path.Combine(_tempRoot, "teardown.vhdx"),
            vmgsPath: Path.Combine(_tempRoot, "teardown.vmgs"),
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
        _orchestrator.RuntimeCoordinator.RegisterRunningSessionInternal(syntheticSession);

        await _orchestrator.RuntimeCoordinator.CleanupExitedSessionAsync(syntheticSession, ct);
        Assert.False(_orchestrator.RuntimeCoordinator.IsRunning("eph-teardown-r321"));
        Assert.False(_orchestrator.RuntimeCoordinator.GuestControlClient.HasVmSessionKey(testVmGuid));
        Assert.Equal(0, _orchestrator.RuntimeCoordinator.ActiveSandboxLockEntryCount);
        Assert.Equal(0, _orchestrator.RuntimeCoordinator.ActiveVmAdmissionCount);
    }

    [Fact]
    public async Task WarmStandbyTier3PrimingMultiUserIsolationRamGateAndPostLaunchCooldownWorkEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        const string UserASid = "S-1-5-21-1000000001-2000000002-3000000003-5001";
        const string UserBSid = "S-1-5-21-1000000001-2000000002-3000000003-5002";

        BaseImageRecord baseImage = await SeedBaseImageAsync("base-t3-standby", "Windows 11 Pro", ct);
        string templatePath = Path.Combine(_configStore.TemplatesDirectory, "tpl-t3-standby.vhdx");
        _vhdxManager.CreateDifferencingVhdx(templatePath, baseImage.VhdxPath);
        _vhdxManager.SetReadOnlyLock(templatePath, readOnly: true);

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

        await _configStore.UpsertTemplateAsync(templateRecord, ct);
        SandvisorGlobalSettings existingSettings = await _configStore.GetSettingsAsync(ct);
        await _configStore.UpdateSettingsAsync(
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
            _configStore,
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
            string diffPath = Path.Combine(_configStore.EphemeralDirectory, $"t3-standby-{seq}.vhdx");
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
        string templatePath = Path.Combine(_configStore.TemplatesDirectory, "tpl-user-standby.vhdx");
        _vhdxManager.CreateDifferencingVhdx(templatePath, baseImage.VhdxPath);
        _vhdxManager.SetReadOnlyLock(templatePath, readOnly: true);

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

        await _configStore.UpsertTemplateAsync(templateRecord, ct);
        SandvisorGlobalSettings machineDefaults = (await _configStore.GetSettingsAsync(ct)) with
        {
            EnableWarmStandby = true,
            DefaultTemplateId = templateRecord.Id,
            DefaultNetworkMode = NetworkIsolationMode.InternetOnly,
            DefaultGpuMode = GpuMode.Disabled,
            DefaultProcessorCount = 4,
            DefaultMemoryLimitMb = 4096,
        };
        await _configStore.UpdateSettingsAsync(machineDefaults, ct);

        int bootCount = 0;
        int teardownCount = 0;
        WarmStandbyPool.ReplenishBootContext? lastBootCtx = null;
        string? activeDesktopUserSid = null;

        await using var pool = new WarmStandbyPool(
            _configStore,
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
            string diffPath = Path.Combine(_configStore.EphemeralDirectory, $"user-standby-{seq}.vhdx");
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
            _configStore,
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
        Assert.Equal(NetworkIsolationMode.InternetOnly, (await _configStore.GetStateAsync(ct)).Settings.DefaultNetworkMode);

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
        await _configStore.UpdateUserSettingsAsync(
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

    [UnsafeAccessor(UnsafeAccessorKind.StaticMethod, Name = "StageTemplateGuestEnvironmentToRootAsync")]
    private static extern Task<StagedTemplateGuestEnvironment> InvokeStageTemplateGuestEnvironmentToRootAsync(
        BaseImageBuilder? target,
        string windowsRoot,
        string guestAgentBinaryPath,
        string? winFspMsiPath,
        string? processorArchitecture,
        string? imageLanguage,
        CancellationToken cancellationToken);
}
