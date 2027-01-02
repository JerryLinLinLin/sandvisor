using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Security.Principal;
using System.Text;
using Microsoft.Data.Sqlite;
using Sandvisor.App.Services;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.Service.Ipc;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Helpers;

public abstract class ServiceOrchestratorTestBase : IAsyncDisposable
{
    protected const ulong TestVhdxVirtualSizeBytes = 16UL * 1024 * 1024;
    protected const uint TestVhdxBlockSizeBytes = 1 * 1024 * 1024;

    protected static readonly string[] ForbiddenGuestFingerprintTokens =
    [
        "Sandvisor",
        "wintasksvc",
        "WinTaskMon",
        "hev-socks5",
        "SandvisorVPN",
        "Provision-System.cmd",
    ];

    private sealed class ServiceStackState(
        SandvisorConfigStore configStore,
        VhdxManager vhdxManager,
        SandboxOrchestrator orchestrator,
        NamedPipeIpcServer ipcServer,
        NamedPipeBackendClient client)
    {
        public SandvisorConfigStore ConfigStore { get; } = configStore;

        public VhdxManager VhdxManager { get; } = vhdxManager;

        public SandboxOrchestrator Orchestrator { get; } = orchestrator;

        public NamedPipeIpcServer IpcServer { get; } = ipcServer;

        public NamedPipeBackendClient Client { get; } = client;
    }

    private readonly string _originalLanguage;
    private ServiceStackState? _stack;
    private TemplateProvisioningHook? _templateProvisioningHookOverride;

    protected ServiceOrchestratorTestBase()
    {
        _originalLanguage = SandvisorLocalizer.ConfiguredLanguage;
        TempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorServiceTests_{Guid.NewGuid():N}");
        DataRoot = Path.Combine(TempRoot, "data-root");
        PipeName = $"Sandvisor.Test.{Guid.NewGuid():N}";
        Directory.CreateDirectory(DataRoot);
    }

    protected string TempRoot { get; }

    protected string DataRoot { get; }

    protected string PipeName { get; }

    protected SandvisorConfigStore ConfigStore => EnsureServiceStack().ConfigStore;

    protected VhdxManager VhdxManager => EnsureServiceStack().VhdxManager;

    protected SandboxOrchestrator Orchestrator => EnsureServiceStack().Orchestrator;

    protected NamedPipeIpcServer IpcServer => EnsureServiceStack().IpcServer;

    protected NamedPipeBackendClient Client => EnsureServiceStack().Client;

    private protected TemplateProvisioningHook? TemplateProvisioningHookOverride
    {
        get => Volatile.Read(ref _templateProvisioningHookOverride);
        set => Volatile.Write(ref _templateProvisioningHookOverride, value);
    }

    /// <summary>
    /// Stands in for reading a template disk. The disks in these tests are empty, so the check fails at once by default.
    /// The real one attaches the disk when the tests run as administrator, and then waits for a volume that never appears.
    /// Set it before the service stack is first used.
    /// </summary>
    private protected TemplateDiskScan DiskScan { get; set; } = static (_, _, _, _) =>
        Task.FromException<IReadOnlyList<TemplateSoftwareEntry>>(new IOException("The test disk is empty."));

    public async ValueTask DisposeAsync()
    {
        try
        {
            if (_stack is not null)
            {
                _stack.Client.Dispose();
                await _stack.IpcServer.DisposeAsync().ConfigureAwait(false);
                await _stack.Orchestrator.DisposeAsync().ConfigureAwait(false);
            }
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(_originalLanguage);
            TestFsHelpers.CleanupDirectory(TempRoot);
        }

        GC.SuppressFinalize(this);
    }

    protected async Task StartServiceStackAsync(CancellationToken cancellationToken)
    {
        ServiceStackState stack = EnsureServiceStack();
        await stack.Orchestrator.InitializeAsync(cancellationToken).ConfigureAwait(false);
        stack.IpcServer.Start();
        Assert.True(stack.IpcServer.IsRunning);

        // Grant an admin session lease to the current test host process so admin-tier IPC tests
        // run deterministically even when dotnet test is executed from a non-elevated shell.
        var elevatedGrantor = new CallerIdentityInfo(
            ProcessId: Environment.ProcessId,
            Sid: ProcessTokenHelper.GetCurrentUserSid(),
            IsElevatedAdmin: true);
        IpcResponse grantResp = await stack.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.GrantAdminSession,
                TargetProcessId: Environment.ProcessId),
            elevatedGrantor,
            cancellationToken).ConfigureAwait(false);
        Assert.True(grantResp.Success, grantResp.ErrorMessage);
    }

    protected async Task DisableWarmStandbyAsync(CancellationToken cancellationToken)
    {
        IpcResponse initialStatus = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
            cancellationToken);
        Assert.True(initialStatus.Success, initialStatus.ErrorMessage);
        Assert.NotNull(initialStatus.State);

        IpcResponse disableResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.UpdateSettings,
                Settings: initialStatus.State.Settings with { EnableWarmStandby = false }),
            cancellationToken);
        Assert.True(disableResp.Success, disableResp.ErrorMessage);
    }

    protected async Task<BaseImageRecord> SeedBaseImageAsync(
        string id,
        string name,
        CancellationToken cancellationToken,
        string protectedPasswordBase64 = "",
        int guestEnvironmentVersion = GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion,
        GuestEnvironmentLayout? layout = null)
    {
        string baseVhdxPath = Path.Combine(ConfigStore.BaseImagesDirectory, $"{id}.vhdx");
        VhdxManager.CreateDynamicBaseVhdx(baseVhdxPath, TestVhdxVirtualSizeBytes, TestVhdxBlockSizeBytes);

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

        await ConfigStore.UpsertBaseImageAsync(baseImage, cancellationToken);
        return baseImage;
    }

    protected async Task<SoftwareTemplateRecord> CreateTemplateViaPipeAsync(
        string name,
        string baseImageId,
        CancellationToken cancellationToken)
    {
        IpcResponse startResp = await Client.SendAsync(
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
            IpcResponse progressResp = await Client.SendAsync(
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

    protected async Task<SoftwareTemplateRecord> SealTemplateViaPipeAsync(
        string templateId,
        CancellationToken cancellationToken)
    {
        IpcResponse resp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.SealTemplate,
                TemplateId: templateId),
            cancellationToken);
        Assert.True(resp.Success, resp.ErrorMessage);
        Assert.NotNull(resp.Template);
        return resp.Template;
    }

    protected async Task<SandboxProfile> CreatePersistentSandboxViaPipeAsync(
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

        IpcResponse resp = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.UpsertSandbox, Profile: request),
            cancellationToken);
        Assert.True(resp.Success, resp.ErrorMessage);
        Assert.NotNull(resp.Sandbox);
        return resp.Sandbox;
    }

    protected async Task<SnapshotRecord> CreateSnapshotViaPipeAsync(
        string sandboxId,
        string name,
        CancellationToken cancellationToken)
    {
        IpcResponse resp = await Client.SendAsync(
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

    private protected static ActiveSandboxSession CreateSyntheticRunningSession(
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
        Guid? runtimeVmId = null,
        string protectedPasswordBase64 = "")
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
            protectedPasswordBase64: protectedPasswordBase64,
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

    protected static async Task WaitForConditionAsync(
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

    protected static (long? LastGuestSequence, string? LastAgentInstanceId) ReadTelemetryMetaCursor(string dbPath)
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

    protected static async Task<GuestControlResponse> SendGuestControlAsync(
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

    protected static async Task<string> ReadZipEntryTextAsync(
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

    protected static async Task WriteTestFileAsync(
        string fullPath,
        string content,
        DateTime lastWriteUtc,
        CancellationToken cancellationToken)
    {
        await WriteTestBytesAsync(fullPath, Encoding.UTF8.GetBytes(content), lastWriteUtc, cancellationToken)
            .ConfigureAwait(false);
    }

    protected static async Task WriteTestBytesAsync(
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

    protected static void CreateNtfsJunction(string junctionPath, string targetDirectory) =>
        TestFsHelpers.CreateNtfsJunction(junctionPath, targetDirectory);

    protected static void TryDeleteJunction(string junctionPath) =>
        TestFsHelpers.TryDeleteJunction(junctionPath);

    protected static void CleanupDirectory(string directoryPath) =>
        TestFsHelpers.CleanupDirectory(directoryPath);

    private ServiceStackState EnsureServiceStack()
    {
        if (_stack is not null)
        {
            return _stack;
        }

        var configStore = new SandvisorConfigStore(DataRoot);
        var vhdxManager = new VhdxManager();
        var baseImageBuilder = new BaseImageBuilder(vhdxManager);
        var hcsComputeManager = new HcsComputeManager();
        var hcnNetworkManager = new HcnNetworkManager();
        var warmStandbyPool = new WarmStandbyPool(
            configStore,
            hcsComputeManager,
            hcnNetworkManager,
            vhdxManager);

        var orchestrator = new SandboxOrchestrator(
            configStore,
            hcsComputeManager,
            hcnNetworkManager,
            vhdxManager,
            baseImageBuilder,
            warmStandbyPool,
            templateProvisioningHook: RunTestTemplateProvisioningHookAsync,
            ownsDependencies: true,
            hostPrerequisiteProbe: FakeHostPrerequisiteProbe.CreateReady(),
            templateDiskScan: DiskScan);

        var currentUserSid = new SecurityIdentifier(ProcessTokenHelper.GetCurrentUserSid());
        var ipcServer = new NamedPipeIpcServer(orchestrator, PipeName, allowedUserSid: currentUserSid);
        var client = new NamedPipeBackendClient(
            PipeName,
            requestAdminElevationAsync: static _ => Task.FromResult(false));

        _stack = new ServiceStackState(configStore, vhdxManager, orchestrator, ipcServer, client);
        return _stack;
    }

    private protected Task<StagedTemplateGuestEnvironment> RunTestTemplateProvisioningHookAsync(
        BaseImageRecord baseImage,
        string templateVhdxPath,
        TemplateProvisioningOptions provisioningOptions,
        Action<string, int, IReadOnlyList<string>?, bool> reportStep,
        CancellationToken cancellationToken)
    {
        TemplateProvisioningHook? overrideHook = Volatile.Read(ref _templateProvisioningHookOverride);
        if (overrideHook is not null)
        {
            return overrideHook(baseImage, templateVhdxPath, provisioningOptions, reportStep, cancellationToken);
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
            provisioningOptions.GuestUsername,
            protectedPassword));
    }
}

internal sealed class FakeHostRemediationExecutor : IHostRemediationExecutor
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
