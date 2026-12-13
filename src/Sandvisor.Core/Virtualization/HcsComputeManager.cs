using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Principal;
using System.Text.Json;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Virtualization;

public sealed class HcsComputeManager
{
    private sealed class VmDeviceAttachmentState
    {
        private int _hasPlan9Device;
        private int _activePlan9ShareCount;

        public VmDeviceAttachmentState(bool hasGpuPv, bool hasPlan9Device, int initialPlan9ShareCount)
        {
            HasGpuPv = hasGpuPv;
            _hasPlan9Device = hasPlan9Device ? 1 : 0;
            _activePlan9ShareCount = initialPlan9ShareCount;
        }

        public bool HasGpuPv { get; }

        public bool HasPlan9Attached =>
            Volatile.Read(ref _hasPlan9Device) != 0 || Volatile.Read(ref _activePlan9ShareCount) > 0;

        public void RecordPlan9ShareAdded()
        {
            Volatile.Write(ref _hasPlan9Device, 1);
            Interlocked.Increment(ref _activePlan9ShareCount);
        }

        public void RecordPlan9ShareRemoved()
        {
            int current = Volatile.Read(ref _activePlan9ShareCount);
            while (current > 0)
            {
                int previous = Interlocked.CompareExchange(ref _activePlan9ShareCount, current - 1, current);
                if (previous == current)
                {
                    break;
                }

                current = previous;
            }
        }
    }

    public const string SandvisorOwner = "Sandvisor";
    public const string Plan9SharesResourcePath = "VirtualMachine/Devices/Plan9/Shares";
    public const string GpuResourcePath = "VirtualMachine/ComputeTopology/Gpu";

    private const ushort GpuPvAutoPartitionId = 0xFFFF;
    private const ulong MinimumMemoryMb = 512;
    private const ulong GpuPvLowMmioGapMb = 1024;
    private const ulong GpuPvHighMmioBaseMb = 64424;
    private const ulong GpuPvHighMmioGapMb = 33280;
    private const uint DefaultVideoHorizontalResolution = 1920;
    private const uint DefaultVideoVerticalResolution = 1080;

    private static readonly SchemaVersion s_hcsSchemaVersion = new(2, 5);
    private static readonly string[] s_defaultPropertyTypes = ["Memory"];
    private static readonly string[] s_virtualMachineTypes = ["VirtualMachine"];

    private readonly ConcurrentDictionary<string, VmDeviceAttachmentState> _vmStates =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly string _ownerName;

    public HcsComputeManager(string ownerName = SandvisorOwner)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ownerName);
        _ownerName = ownerName;
    }

    public string BuildComputeSystemDocument(
        SandboxProfile profile,
        string vhdxPath,
        string? vmgsPath = null,
        string? guestOwnerSid = null,
        Guid? endpointId = null,
        IReadOnlyList<HcsPlan9Share>? plan9Shares = null,
        IReadOnlyList<HostGpuDeviceInfo>? hostGpus = null,
        string? restoreSaveStatePath = null,
        string? templateSystemId = null,
        bool reserveGpuMmioSpace = false)
    {
        HcsComputeSystemDocument document = CreateComputeSystemDocument(
            profile,
            vhdxPath,
            vmgsPath,
            guestOwnerSid,
            endpointId,
            plan9Shares,
            hostGpus,
            restoreSaveStatePath,
            templateSystemId,
            reserveGpuMmioSpace);

        return JsonSerializer.Serialize(document, HcsJsonContext.Default.HcsComputeSystemDocument);
    }

    public HcsComputeSystemDocument CreateComputeSystemDocument(
        SandboxProfile profile,
        string vhdxPath,
        string? vmgsPath = null,
        string? guestOwnerSid = null,
        Guid? endpointId = null,
        IReadOnlyList<HcsPlan9Share>? plan9Shares = null,
        IReadOnlyList<HostGpuDeviceInfo>? hostGpus = null,
        string? restoreSaveStatePath = null,
        string? templateSystemId = null,
        bool reserveGpuMmioSpace = false)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentException.ThrowIfNullOrWhiteSpace(vhdxPath);

        HcsGpuConfiguration? gpuConfiguration = BuildGpuConfiguration(profile.Gpu, hostGpus);
        bool hasGpuPv = gpuConfiguration is not null;
        bool allocateGpuMmio = hasGpuPv || reserveGpuMmioSpace;

        ulong memoryMb = profile.Resources.MemoryLimitMb > 0
            ? Math.Max(MinimumMemoryMb, (ulong)profile.Resources.MemoryLimitMb)
            : MinimumMemoryMb;

        var memory = new HcsMemory(
            SizeInMB: memoryMb,
            Backing: profile.Resources.AllowMemoryOvercommit ? "Virtual" : "Physical",
            AllowOvercommit: profile.Resources.AllowMemoryOvercommit,
            EnableDeferredCommit: profile.Resources.AllowMemoryOvercommit,
            EnableColdDiscardHint: profile.Resources.EnableColdDiscardHint,
            LowMmioGapInMB: allocateGpuMmio ? GpuPvLowMmioGapMb : null,
            HighMmioBaseInMB: allocateGpuMmio ? GpuPvHighMmioBaseMb : null,
            HighMmioGapInMB: allocateGpuMmio ? GpuPvHighMmioGapMb : null);

        uint processorCount = (uint)Math.Clamp(profile.Resources.ProcessorCount, 1, Environment.ProcessorCount);
        var processor = new HcsProcessor(
            Count: processorCount,
            ExposeVirtualizationExtensions: false);

        var scsi = new Dictionary<string, HcsScsi>(StringComparer.Ordinal)
        {
            ["0"] = new HcsScsi(
                Attachments: new Dictionary<string, HcsAttachment>(StringComparer.Ordinal)
                {
                    ["0"] = new HcsAttachment(
                        Type: "VirtualDisk",
                        Path: vhdxPath,
                        ReadOnly: false),
                }),
        };

        Dictionary<string, HcsNetworkAdapter>? networkAdapters = null;
        if (profile.Network.Mode != NetworkIsolationMode.AirGapped
            && endpointId.HasValue
            && endpointId.Value != Guid.Empty)
        {
            networkAdapters = new Dictionary<string, HcsNetworkAdapter>(StringComparer.Ordinal)
            {
                ["0"] = new HcsNetworkAdapter(EndpointId: endpointId.Value),
            };
        }

        string hvSocketSddl = BuildHvSocketSecurityDescriptor(guestOwnerSid);
        var hvSocket = new HcsHvSocket(
            HvSocketConfig: new HcsHvSocketSystemConfig(
                DefaultBindSecurityDescriptor: hvSocketSddl,
                DefaultConnectSecurityDescriptor: hvSocketSddl,
                ServiceTable: new Dictionary<string, HcsHvSocketServiceConfig>(StringComparer.OrdinalIgnoreCase)
                {
                    [SandvisorConstants.ControlChannelServiceId.ToString("D")] = new HcsHvSocketServiceConfig(
                        BindSecurityDescriptor: hvSocketSddl,
                        ConnectSecurityDescriptor: hvSocketSddl,
                        AllowWildcardBinds: true),
                    [SandvisorConstants.RdpTunnelServiceId.ToString("D")] = new HcsHvSocketServiceConfig(
                        BindSecurityDescriptor: hvSocketSddl,
                        ConnectSecurityDescriptor: hvSocketSddl,
                        AllowWildcardBinds: true),
                }));

        HcsPlan9? plan9 = BuildPlan9Device(profile, plan9Shares, hostGpus, hasGpuPv);

        HcsGuestState? guestState = !string.IsNullOrWhiteSpace(vmgsPath)
            ? new HcsGuestState(GuestStateFilePath: vmgsPath)
            : null;

        HcsRestoreState? restoreState = !string.IsNullOrWhiteSpace(restoreSaveStatePath)
            || !string.IsNullOrWhiteSpace(templateSystemId)
            ? new HcsRestoreState(
                SaveStateFilePath: string.IsNullOrWhiteSpace(restoreSaveStatePath) ? null : restoreSaveStatePath,
                TemplateSystemId: string.IsNullOrWhiteSpace(templateSystemId) ? null : templateSystemId)
            : null;

        var uefi = new HcsUefi(
            EnableDebugger: false,
            ApplySecureBootTemplate: null,
            SecureBootTemplateId: null,
            BootThis: null);

        var devices = new HcsDevices(
            Scsi: scsi,
            NetworkAdapters: networkAdapters,
            VideoMonitor: new HcsVideoMonitor(DefaultVideoHorizontalResolution, DefaultVideoVerticalResolution),
            Keyboard: new HcsKeyboard(),
            Mouse: new HcsMouse(),
            EnhancedModeVideo: null,
            HvSocket: hvSocket,
            Plan9: plan9,
            ComPorts: null);

        var virtualMachine = new HcsVirtualMachine(
            StopOnReset: false,
            Chipset: new HcsChipset(uefi),
            // Windows HCS requires GPU-PV to be attached via HcsModifyComputeSystem("VirtualMachine/ComputeTopology/Gpu", "Update")
            // after HcsStartComputeSystem rather than inside the initial HcsCreateComputeSystem document.
            ComputeTopology: new HcsComputeTopology(memory, processor, Gpu: null),
            Devices: devices,
            GuestState: guestState,
            RestoreState: restoreState);

        return new HcsComputeSystemDocument(
            Owner: _ownerName,
            SchemaVersion: s_hcsSchemaVersion,
            ShouldTerminateOnLastHandleClosed: false,
            VirtualMachine: virtualMachine);
    }

    public static string BuildHvSocketSecurityDescriptor(string? guestOwnerSid)
    {
        const string BaseSddl = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;S-1-5-83-0)";
        if (string.IsNullOrWhiteSpace(guestOwnerSid))
        {
            return BaseSddl;
        }

        var sid = new SecurityIdentifier(guestOwnerSid.Trim());
        if (sid.IsWellKnown(WellKnownSidType.LocalSystemSid)
            || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid))
        {
            return BaseSddl;
        }

        return $"{BaseSddl}(A;;FA;;;{sid.Value})";
    }

    public static HcsPlan9Share CreatePlan9Share(
        SharedFolderRule rule,
        uint port = SandvisorConstants.Plan9Port)
    {
        ArgumentNullException.ThrowIfNull(rule);
        ArgumentException.ThrowIfNullOrWhiteSpace(rule.HostPath);

        string shareName = string.IsNullOrWhiteSpace(rule.Id)
            ? $"share-{Guid.NewGuid().ToString("N")}"
            : SanitizeShareIdentifier(rule.Id);

        string accessName = string.IsNullOrWhiteSpace(rule.GuestMountPath)
            ? shareName
            : SanitizeAccessName(rule.GuestMountPath);

        HcsPlan9ShareFlags flags = HcsPlan9ShareFlags.AllowSubPaths;
        if (rule.ReadOnly)
        {
            flags |= HcsPlan9ShareFlags.ReadOnly;
        }

        return new HcsPlan9Share(
            Name: shareName,
            AccessName: accessName,
            Path: rule.HostPath,
            Port: port,
            Flags: (int)flags);
    }

    public static bool CanSaveVmState(
        SandboxProfile profile,
        IReadOnlyList<HcsPlan9Share>? extraPlan9Shares = null)
    {
        ArgumentNullException.ThrowIfNull(profile);

        if (profile.Gpu.Mode != GpuMode.Disabled)
        {
            return false;
        }

        if (extraPlan9Shares is { Count: > 0 })
        {
            return false;
        }

        if (profile.SharedFolders is { Count: > 0 })
        {
            foreach (SharedFolderRule folder in profile.SharedFolders)
            {
                if (!folder.UseSingleCopy)
                {
                    return false;
                }
            }
        }

        return true;
    }

    public async Task<SafeHcsSystemHandle> CreateAndStartVmAsync(
        string computeSystemId,
        SandboxProfile profile,
        string vhdxPath,
        string? vmgsPath = null,
        string? guestOwnerSid = null,
        Guid? endpointId = null,
        IReadOnlyList<HcsPlan9Share>? plan9Shares = null,
        IReadOnlyList<HostGpuDeviceInfo>? hostGpus = null,
        string? restoreSaveStatePath = null,
        string? templateSystemId = null,
        bool reserveGpuMmioSpace = false,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(computeSystemId);
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentException.ThrowIfNullOrWhiteSpace(vhdxPath);
        cancellationToken.ThrowIfCancellationRequested();

        if (!string.IsNullOrWhiteSpace(vmgsPath) && !File.Exists(vmgsPath))
        {
            string? vmgsDir = Path.GetDirectoryName(vmgsPath);
            if (!string.IsNullOrWhiteSpace(vmgsDir))
            {
                Directory.CreateDirectory(vmgsDir);
            }

            ComputeCore.CreateEmptyGuestStateFile(vmgsPath);
        }

        ComputeCore.GrantVmAccess(computeSystemId, vhdxPath);

        if (!string.IsNullOrWhiteSpace(vmgsPath))
        {
            ComputeCore.GrantVmAccess(computeSystemId, vmgsPath);
        }

        if (!string.IsNullOrWhiteSpace(restoreSaveStatePath) && File.Exists(restoreSaveStatePath))
        {
            ComputeCore.GrantVmAccess(computeSystemId, restoreSaveStatePath);
        }

        HcsComputeSystemDocument document = CreateComputeSystemDocument(
            profile,
            vhdxPath,
            vmgsPath,
            guestOwnerSid,
            endpointId,
            plan9Shares,
            hostGpus,
            restoreSaveStatePath,
            templateSystemId,
            reserveGpuMmioSpace);

        string configurationJson = JsonSerializer.Serialize(document, HcsJsonContext.Default.HcsComputeSystemDocument);

        HcsGpuConfiguration? gpuConfiguration = BuildGpuConfiguration(profile.Gpu, hostGpus);
        bool hasGpuPv = gpuConfiguration is not null;
        int initialPlan9Count = document.VirtualMachine.Devices.Plan9?.Shares?.Count ?? 0;
        bool hasPlan9Device = document.VirtualMachine.Devices.Plan9 is not null;
        _vmStates[computeSystemId] = new VmDeviceAttachmentState(hasGpuPv, hasPlan9Device, initialPlan9Count);

        SafeHcsSystemHandle systemHandle;
        try
        {
            systemHandle = await ComputeCore.CreateComputeSystemAsync(
                computeSystemId,
                configurationJson,
                cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            _vmStates.TryRemove(computeSystemId, out _);
            throw;
        }

        try
        {
            await ComputeCore.StartComputeSystemAsync(
                systemHandle,
                optionsJson: null,
                cancellationToken).ConfigureAwait(false);

            if (gpuConfiguration is not null)
            {
                await UpdateGpuRuntimeAsync(
                    systemHandle,
                    gpuConfiguration,
                    computeSystemId,
                    cancellationToken).ConfigureAwait(false);
            }

            return systemHandle;
        }
        catch
        {
            try
            {
                await ComputeCore.TerminateComputeSystemAsync(
                    systemHandle,
                    optionsJson: null,
                    CancellationToken.None).ConfigureAwait(false);
            }
            catch (HcsOperationException)
            {
                // Best-effort cleanup when a newly created compute system fails to start.
            }

            _vmStates.TryRemove(computeSystemId, out _);
            systemHandle.Dispose();
            throw;
        }
    }

    [SuppressMessage(
        "Performance",
        "CA1822:Mark members as static",
        Justification = "Exposed as instance method on HcsComputeManager for consistent DI usage.")]
    public SafeHcsSystemHandle OpenVm(string computeSystemId)
    {
        return ComputeCore.OpenComputeSystem(computeSystemId);
    }

    public async Task ShutdownVmAsync(
        SafeHcsSystemHandle computeSystem,
        string? computeSystemId = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(computeSystem);

        try
        {
            await ComputeCore.ShutDownComputeSystemAsync(
                computeSystem,
                optionsJson: null,
                cancellationToken).ConfigureAwait(false);
        }
        catch (HcsOperationException ex) when (ex.HResult is ComputeCore.HcsErrorSystemAlreadyStopped or ComputeCore.HcsErrorTerminated)
        {
            // Compute system already stopped.
        }
        finally
        {
            if (!string.IsNullOrWhiteSpace(computeSystemId))
            {
                _vmStates.TryRemove(computeSystemId, out _);
            }
        }
    }

    public async Task TerminateVmAsync(
        SafeHcsSystemHandle computeSystem,
        string? computeSystemId = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(computeSystem);

        try
        {
            await ComputeCore.TerminateComputeSystemAsync(
                computeSystem,
                optionsJson: null,
                cancellationToken).ConfigureAwait(false);
        }
        catch (HcsOperationException ex) when (ex.HResult is ComputeCore.HcsErrorSystemAlreadyStopped or ComputeCore.HcsErrorTerminated)
        {
            // Compute system already terminated.
        }
        finally
        {
            if (!string.IsNullOrWhiteSpace(computeSystemId))
            {
                _vmStates.TryRemove(computeSystemId, out _);
            }
        }
    }

    [SuppressMessage(
        "Performance",
        "CA1822:Mark members as static",
        Justification = "Exposed as instance method on HcsComputeManager for consistent DI usage.")]
    public async Task PauseVmAsync(
        SafeHcsSystemHandle computeSystem,
        string suspensionLevel = "Suspend",
        string? reason = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(computeSystem);
        ArgumentException.ThrowIfNullOrWhiteSpace(suspensionLevel);

        HcsPauseNotification? notification = !string.IsNullOrWhiteSpace(reason)
            ? new HcsPauseNotification(reason)
            : null;

        var options = new HcsPauseOptions(suspensionLevel, notification);
        string optionsJson = JsonSerializer.Serialize(options, HcsJsonContext.Default.HcsPauseOptions);

        await ComputeCore.PauseComputeSystemAsync(computeSystem, optionsJson, cancellationToken)
            .ConfigureAwait(false);
    }

    [SuppressMessage(
        "Performance",
        "CA1822:Mark members as static",
        Justification = "Exposed as instance method on HcsComputeManager for consistent DI usage.")]
    public async Task ResumeVmAsync(
        SafeHcsSystemHandle computeSystem,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(computeSystem);

        await ComputeCore.ResumeComputeSystemAsync(computeSystem, optionsJson: null, cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task SaveVmStateAsync(
        SafeHcsSystemHandle computeSystem,
        string computeSystemId,
        string saveStateFilePath,
        SandboxProfile? profile = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(computeSystem);
        ArgumentException.ThrowIfNullOrWhiteSpace(computeSystemId);
        ArgumentException.ThrowIfNullOrWhiteSpace(saveStateFilePath);

        ValidateSaveStateEligibility(computeSystemId, profile);

        string? saveDir = Path.GetDirectoryName(saveStateFilePath);
        if (!string.IsNullOrWhiteSpace(saveDir))
        {
            Directory.CreateDirectory(saveDir);
        }

        if (!File.Exists(saveStateFilePath))
        {
            ComputeCore.CreateEmptyRuntimeStateFile(saveStateFilePath);
        }

        ComputeCore.GrantVmAccess(computeSystemId, saveStateFilePath);

        // HCS requires the compute system to be paused before HcsSaveComputeSystem can persist memory state.
        try
        {
            await PauseVmAsync(computeSystem, suspensionLevel: "Suspend", reason: "Save", cancellationToken)
                .ConfigureAwait(false);
        }
        catch (HcsOperationException ex) when (ex.HResult == ComputeCore.HcsErrorInvalidState)
        {
            // Compute system may already be paused by the caller.
        }

        var saveOptions = new HcsSaveOptions(
            SaveType: "ToFile",
            SaveStateFilePath: saveStateFilePath);

        string optionsJson = JsonSerializer.Serialize(saveOptions, HcsJsonContext.Default.HcsSaveOptions);
        await ComputeCore.SaveComputeSystemAsync(computeSystem, optionsJson, cancellationToken)
            .ConfigureAwait(false);

        _vmStates.TryRemove(computeSystemId, out _);
    }

    [SuppressMessage(
        "Performance",
        "CA1822:Mark members as static",
        Justification = "Exposed as instance method on HcsComputeManager for consistent DI usage.")]
    public async Task<HcsSystemProperties> QueryPropertiesAsync(
        SafeHcsSystemHandle computeSystem,
        IReadOnlyList<string>? propertyTypes = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(computeSystem);

        var query = new HcsPropertyQuery(propertyTypes ?? s_defaultPropertyTypes);
        string queryJson = JsonSerializer.Serialize(query, HcsJsonContext.Default.HcsPropertyQuery);

        string responseJson = await ComputeCore.GetComputeSystemPropertiesAsync(
            computeSystem,
            queryJson,
            cancellationToken).ConfigureAwait(false);

        HcsSystemProperties? properties = JsonSerializer.Deserialize(
            responseJson,
            HcsJsonContext.Default.HcsSystemProperties);

        return properties ?? throw new InvalidOperationException(
            $"HcsGetComputeSystemProperties returned an empty or invalid properties document: '{responseJson}'.");
    }

    public async Task<IReadOnlyList<HcsComputeSystemSummary>> EnumerateSandvisorVmsAsync(
        CancellationToken cancellationToken = default)
    {
        var query = new HcsSystemQuery(
            Owners: [_ownerName],
            Types: s_virtualMachineTypes);

        string queryJson = JsonSerializer.Serialize(query, HcsJsonContext.Default.HcsSystemQuery);
        string responseJson = await ComputeCore.EnumerateComputeSystemsAsync(queryJson, cancellationToken)
            .ConfigureAwait(false);

        if (string.IsNullOrWhiteSpace(responseJson))
        {
            return [];
        }

        HcsComputeSystemSummary[]? summaries = JsonSerializer.Deserialize(
            responseJson,
            HcsJsonContext.Default.HcsComputeSystemSummaryArray);

        return summaries ?? [];
    }

    public async Task AddPlan9ShareRuntimeAsync(
        SafeHcsSystemHandle computeSystem,
        HcsPlan9Share share,
        string? computeSystemId = null,
        nint identityToken = 0,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(computeSystem);
        ArgumentNullException.ThrowIfNull(share);

        HcsPlan9Share effectiveShare = identityToken != nint.Zero
            ? share with { Flags = share.Flags | (int)HcsPlan9ShareFlags.UseShareRootIdentity }
            : share;

        var request = new HcsModifyPlan9Request(
            ResourcePath: Plan9SharesResourcePath,
            RequestType: "Add",
            Settings: effectiveShare);

        string requestJson = JsonSerializer.Serialize(request, HcsJsonContext.Default.HcsModifyPlan9Request);
        await ComputeCore.ModifyComputeSystemAsync(
            computeSystem,
            requestJson,
            identityToken: identityToken,
            cancellationToken).ConfigureAwait(false);

        if (!string.IsNullOrWhiteSpace(computeSystemId)
            && _vmStates.TryGetValue(computeSystemId, out VmDeviceAttachmentState? state))
        {
            state.RecordPlan9ShareAdded();
        }
    }

    public async Task RemovePlan9ShareRuntimeAsync(
        SafeHcsSystemHandle computeSystem,
        HcsPlan9Share share,
        string? computeSystemId = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(computeSystem);
        ArgumentNullException.ThrowIfNull(share);

        var request = new HcsModifyPlan9Request(
            ResourcePath: Plan9SharesResourcePath,
            RequestType: "Remove",
            Settings: share);

        string requestJson = JsonSerializer.Serialize(request, HcsJsonContext.Default.HcsModifyPlan9Request);
        await ComputeCore.ModifyComputeSystemAsync(
            computeSystem,
            requestJson,
            identityToken: nint.Zero,
            cancellationToken).ConfigureAwait(false);

        if (!string.IsNullOrWhiteSpace(computeSystemId)
            && _vmStates.TryGetValue(computeSystemId, out VmDeviceAttachmentState? state))
        {
            state.RecordPlan9ShareRemoved();
        }
    }

    [SuppressMessage(
        "Performance",
        "CA1822:Mark members as static",
        Justification = "Exposed as instance method on HcsComputeManager for consistent DI usage.")]
    public async Task UpdateGpuRuntimeAsync(
        SafeHcsSystemHandle computeSystem,
        HcsGpuConfiguration gpuConfiguration,
        string? computeSystemId = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(computeSystem);
        ArgumentNullException.ThrowIfNull(gpuConfiguration);
        _ = computeSystemId;

        var request = new HcsModifyGpuRequest(
            ResourcePath: GpuResourcePath,
            RequestType: "Update",
            Settings: gpuConfiguration);

        string requestJson = JsonSerializer.Serialize(request, HcsJsonContext.Default.HcsModifyGpuRequest);
        await ComputeCore.ModifyComputeSystemAsync(
            computeSystem,
            requestJson,
            identityToken: nint.Zero,
            cancellationToken).ConfigureAwait(false);
    }

    public async Task<string?> WaitForExitAsync(
        SafeHcsSystemHandle computeSystem,
        string? computeSystemId = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(computeSystem);

        try
        {
            return await ComputeCore.WaitForComputeSystemExitAsync(computeSystem, cancellationToken)
                .ConfigureAwait(false);
        }
        finally
        {
            if (!string.IsNullOrWhiteSpace(computeSystemId))
            {
                _vmStates.TryRemove(computeSystemId, out _);
            }
        }
    }

    private void ValidateSaveStateEligibility(string computeSystemId, SandboxProfile? profile)
    {
        bool hasGpuPv = profile is not null && profile.Gpu.Mode != GpuMode.Disabled;
        bool hasPlan9 = profile?.SharedFolders is { Count: > 0 } folders
            && HasAnyPlan9Folder(folders);

        if (_vmStates.TryGetValue(computeSystemId, out VmDeviceAttachmentState? trackedState))
        {
            hasGpuPv |= trackedState.HasGpuPv;
            hasPlan9 |= trackedState.HasPlan9Attached;
        }

        if (hasGpuPv)
        {
            throw new InvalidOperationException(
                "Cannot save VM memory state because GPU-PV is attached to this sandbox. Windows HCS does not support HcsSaveComputeSystem when GPU-PV devices are present; disable GPU-PV or use Warm Standby instead.");
        }

        if (hasPlan9)
        {
            throw new InvalidOperationException(
                "Cannot save VM memory state because Plan 9 shared folders are attached to this sandbox. Windows HCS does not support HcsSaveComputeSystem when Plan 9 devices are present; switch shared folders to single-copy mode instead.");
        }
    }

    private static bool HasAnyPlan9Folder(IReadOnlyList<SharedFolderRule> folders)
    {
        foreach (SharedFolderRule folder in folders)
        {
            if (!folder.UseSingleCopy)
            {
                return true;
            }
        }

        return false;
    }

    public static HcsGpuConfiguration? BuildGpuConfiguration(
        GpuSettings gpuSettings,
        IReadOnlyList<HostGpuDeviceInfo>? hostGpus)
    {
        return gpuSettings.Mode switch
        {
            GpuMode.Disabled => null,
            GpuMode.Default => new HcsGpuConfiguration(
                AssignmentMode: "Default",
                AssignmentRequest: null,
                AllowVendorExtension: true),
            GpuMode.MirrorAll => new HcsGpuConfiguration(
                AssignmentMode: "Mirror",
                AssignmentRequest: null,
                AllowVendorExtension: true),
            GpuMode.SpecificDevice => BuildSpecificDeviceGpuConfiguration(gpuSettings, hostGpus),
            _ => throw new ArgumentOutOfRangeException(
                nameof(gpuSettings),
                gpuSettings.Mode,
                "Unsupported GPU assignment mode."),
        };
    }

    private static HcsGpuConfiguration BuildSpecificDeviceGpuConfiguration(
        GpuSettings gpuSettings,
        IReadOnlyList<HostGpuDeviceInfo>? hostGpus)
    {
        string? interfacePath = !string.IsNullOrWhiteSpace(gpuSettings.DeviceInterfacePath)
            ? gpuSettings.DeviceInterfacePath.Trim()
            : hostGpus is { Count: > 0 } ? hostGpus[0].DeviceInterfacePath : null;

        if (string.IsNullOrWhiteSpace(interfacePath))
        {
            throw new InvalidOperationException(
                "GpuMode.SpecificDevice requires a valid DeviceInterfacePath or at least one discovered partitionable host GPU.");
        }

        return new HcsGpuConfiguration(
            AssignmentMode: "List",
            AssignmentRequest: new Dictionary<string, ushort>(StringComparer.Ordinal)
            {
                [interfacePath] = GpuPvAutoPartitionId,
            },
            AllowVendorExtension: true);
    }

    public static IReadOnlyList<HcsPlan9Share> BuildGpuDriverStoreShares(
        IReadOnlyList<HostGpuDeviceInfo>? hostGpus,
        GpuSettings? gpuSettings = null)
    {
        if (gpuSettings is not null
            && (gpuSettings.Mode == GpuMode.Disabled || !gpuSettings.EnableHostDriverStore))
        {
            return [];
        }

        const int ReadOnlyShareFlags = (int)(HcsPlan9ShareFlags.ReadOnly | HcsPlan9ShareFlags.AllowSubPaths);
        var shares = new List<HcsPlan9Share>();
        var addedDriverFolders = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenAccessNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (hostGpus is { Count: > 0 })
        {
            int driverIndex = 0;
            foreach (HostGpuDeviceInfo gpu in hostGpus)
            {
                if (gpuSettings is not null
                    && gpuSettings.Mode == GpuMode.SpecificDevice
                    && !string.IsNullOrWhiteSpace(gpuSettings.DeviceInterfacePath)
                    && !string.Equals(
                        gpu.DeviceInterfacePath,
                        gpuSettings.DeviceInterfacePath,
                        StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (string.IsNullOrWhiteSpace(gpu.DriverStoreFolderPath)
                    || !addedDriverFolders.Add(gpu.DriverStoreFolderPath))
                {
                    continue;
                }

                string folderName = Path.GetFileName(Path.TrimEndingDirectorySeparator(gpu.DriverStoreFolderPath));
                string shareName = string.Create(CultureInfo.InvariantCulture, $"HostDriverStore-{driverIndex}");
                string accessName = string.IsNullOrWhiteSpace(folderName)
                    ? shareName
                    : $"HostDriverStore/{folderName}";
                driverIndex++;

                if (seenNames.Contains(shareName) || seenAccessNames.Contains(accessName))
                {
                    continue;
                }

                seenNames.Add(shareName);
                seenAccessNames.Add(accessName);
                shares.Add(
                    new HcsPlan9Share(
                        Name: shareName,
                        AccessName: accessName,
                        Path: gpu.DriverStoreFolderPath,
                        Port: SandvisorConstants.Plan9Port,
                        Flags: ReadOnlyShareFlags));
            }
        }

        if (shares.Count == 0)
        {
            string repositoryPath = GpuDiscovery.GetHostDriverStoreFileRepositoryPath();
            shares.Add(
                new HcsPlan9Share(
                    Name: "HostDriverStore",
                    AccessName: "HostDriverStore",
                    Path: repositoryPath,
                    Port: SandvisorConstants.Plan9Port,
                    Flags: ReadOnlyShareFlags));
        }

        return shares;
    }

    private static HcsPlan9? BuildPlan9Device(
        SandboxProfile profile,
        IReadOnlyList<HcsPlan9Share>? explicitShares,
        IReadOnlyList<HostGpuDeviceInfo>? hostGpus,
        bool hasGpuPv)
    {
        var shares = new List<HcsPlan9Share>();
        var seenNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenAccessNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void TryAddShare(HcsPlan9Share share)
        {
            if (string.IsNullOrWhiteSpace(share.Name) || string.IsNullOrWhiteSpace(share.AccessName))
            {
                return;
            }

            if (seenNames.Contains(share.Name) || seenAccessNames.Contains(share.AccessName))
            {
                return;
            }

            seenNames.Add(share.Name);
            seenAccessNames.Add(share.AccessName);
            shares.Add(share);
        }

        // User-configured profile.SharedFolders must never be embedded in the initial HCS document;
        // they are attached at runtime via AddPlan9ShareRuntimeAsync using a verified caller identity token.
        if (explicitShares is { Count: > 0 })
        {
            foreach (HcsPlan9Share share in explicitShares)
            {
                TryAddShare(share);
            }
        }

        if (hasGpuPv && profile.Gpu.EnableHostDriverStore)
        {
            IReadOnlyList<HcsPlan9Share> driverShares = BuildGpuDriverStoreShares(hostGpus, profile.Gpu);
            for (int i = 0; i < driverShares.Count; i++)
            {
                TryAddShare(driverShares[i]);
            }
        }

        return shares.Count > 0 ? new HcsPlan9(shares) : null;
    }

    private static string SanitizeShareIdentifier(string rawId)
    {
        string trimmed = rawId.Trim();
        return trimmed.Length > 0 ? trimmed : $"share-{Guid.NewGuid().ToString("N")}";
    }

    private static string SanitizeAccessName(string guestMountPath)
    {
        string normalized = guestMountPath.Trim().Replace('\\', '/').Trim('/');
        if (normalized.Length >= 2 && normalized[1] == ':')
        {
            normalized = normalized[2..].TrimStart('/');
        }

        return normalized.Length > 0 ? normalized : "Share";
    }
}
