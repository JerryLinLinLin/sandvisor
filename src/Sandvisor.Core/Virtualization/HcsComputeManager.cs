using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Principal;
using System.Text.Json;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Virtualization;

public sealed class HcsComputeManager
{
    private sealed class VmDeviceAttachmentState
    {
        private int _hasGpuPv;
        private int _hasPlan9Device;
        private int _activePlan9ShareCount;

        public VmDeviceAttachmentState(bool hasGpuPv, bool hasPlan9Device, int initialPlan9ShareCount)
        {
            _hasGpuPv = hasGpuPv ? 1 : 0;
            _hasPlan9Device = hasPlan9Device ? 1 : 0;
            _activePlan9ShareCount = initialPlan9ShareCount;
        }

        public bool HasGpuPv => Volatile.Read(ref _hasGpuPv) != 0;

        public bool HasPlan9Attached =>
            Volatile.Read(ref _hasPlan9Device) != 0 || Volatile.Read(ref _activePlan9ShareCount) > 0;

        public void RecordGpuPvState(bool attached)
        {
            Volatile.Write(ref _hasGpuPv, attached ? 1 : 0);
        }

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
    public const string ReadOnlyCachedMode = "ReadOnlyCached";

    private const ushort GpuPvAutoPartitionId = 0xFFFF;
    private const ulong MinimumMemoryMb = 512;
    private const uint DefaultVideoHorizontalResolution = 1920;
    private const uint DefaultVideoVerticalResolution = 1080;

    // Windows usually needs about a second to end a virtual machine, and needed half a minute on a busy PC. Now and
    // then it never does. A stop has to answer before the 60 seconds are over that the command line waits.
    private static readonly TimeSpan s_terminateTimeout = TimeSpan.FromSeconds(35);
    private static readonly TimeSpan s_leftoverVmFirstRetryDelay = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan s_leftoverVmMaxRetryDelay = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan s_closeHandleTimeout = TimeSpan.FromSeconds(15);

    private static readonly SchemaVersion s_hcsSchemaVersion = new(2, 5);
    private static readonly string[] s_defaultPropertyTypes = ["Memory"];
    private static readonly string[] s_virtualMachineTypes = ["VirtualMachine"];

    private readonly ConcurrentDictionary<string, VmDeviceAttachmentState> _vmStates =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, Task> _leftoverVms = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, bool> _vmsThatTimedOut = new(StringComparer.OrdinalIgnoreCase);
    private readonly string _ownerName;
    private readonly IDiagnosticSink? _diagnosticSink;

    public HcsComputeManager(
        string ownerName = SandvisorOwner,
        IDiagnosticSink? diagnosticSink = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ownerName);
        _ownerName = ownerName;
        _diagnosticSink = diagnosticSink;
    }

    public string BuildComputeSystemDocument(
        SandboxProfile profile,
        string vhdxPath,
        string? vmgsPath = null,
        string? guestOwnerSid = null,
        Guid? endpointId = null,
        IReadOnlyList<HcsPlan9Share>? plan9Shares = null,
        string? gpuDriverCacheVhdxPath = null,
        string? restoreSaveStatePath = null,
        string? templateSystemId = null,
        bool stopOnReset = false)
    {
        HcsComputeSystemDocument document = CreateComputeSystemDocument(
            profile,
            vhdxPath,
            vmgsPath,
            guestOwnerSid,
            endpointId,
            plan9Shares,
            gpuDriverCacheVhdxPath,
            restoreSaveStatePath,
            templateSystemId,
            stopOnReset);

        return JsonSerializer.Serialize(document, HcsJsonContext.Default.HcsComputeSystemDocument);
    }

    public HcsComputeSystemDocument CreateComputeSystemDocument(
        SandboxProfile profile,
        string vhdxPath,
        string? vmgsPath = null,
        string? guestOwnerSid = null,
        Guid? endpointId = null,
        IReadOnlyList<HcsPlan9Share>? plan9Shares = null,
        string? gpuDriverCacheVhdxPath = null,
        string? restoreSaveStatePath = null,
        string? templateSystemId = null,
        bool stopOnReset = false)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentException.ThrowIfNullOrWhiteSpace(vhdxPath);

        const ulong maxMemoryMb = 65536UL;
        ulong memoryMb = profile.Resources.MemoryLimitMb > 0
            ? Math.Clamp((ulong)profile.Resources.MemoryLimitMb, MinimumMemoryMb, maxMemoryMb)
            : MinimumMemoryMb;

        // Omit legacy v2.0 Backing and manual MMIO overrides: on Gen 2 UEFI VMs, HCS automatically
        // configures Virtual/Physical backing from AllowOvercommit and reserves 16 GiB high MMIO @ 48 GiB
        // (2x GPU-PV's 8 GiB GuestIoSpaceSizeInMb requirement) without colliding with 36-bit PA or >=64 GiB VMs.
        var memory = new HcsMemory(
            SizeInMB: memoryMb,
            AllowOvercommit: profile.Resources.AllowMemoryOvercommit,
            EnableDeferredCommit: profile.Resources.AllowMemoryOvercommit,
            EnableColdDiscardHint: profile.Resources.EnableColdDiscardHint);

        uint processorCount = (uint)Math.Clamp(profile.Resources.ProcessorCount, 1, Environment.ProcessorCount);
        var processor = new HcsProcessor(
            Count: processorCount,
            ExposeVirtualizationExtensions: false);

        // Enable host OS page-cache sharing for immutable read-only parent VHDXs (BaseImage,
        // Software Template, and GPU driver cache) while keeping writable differencing disks
        // uncached for crash consistency. Omit CachingMode when restoring a hibernated .vmrs
        // saved state so legacy states saved under default Uncached remain restorable.
        string? attachmentCachingMode = string.IsNullOrWhiteSpace(restoreSaveStatePath)
            ? ReadOnlyCachedMode
            : null;

        var scsiAttachments = new Dictionary<string, HcsAttachment>(StringComparer.Ordinal)
        {
            ["0"] = new HcsAttachment(
                Type: "VirtualDisk",
                Path: vhdxPath,
                ReadOnly: false,
                CachingMode: attachmentCachingMode),
        };

        if (!string.IsNullOrWhiteSpace(gpuDriverCacheVhdxPath))
        {
            scsiAttachments["1"] = new HcsAttachment(
                Type: "VirtualDisk",
                Path: gpuDriverCacheVhdxPath,
                ReadOnly: true,
                CachingMode: attachmentCachingMode);
        }

        var scsi = new Dictionary<string, HcsScsi>(StringComparer.Ordinal)
        {
            ["0"] = new HcsScsi(Attachments: scsiAttachments),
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

        // Host-to-guest HvSocket channels are strictly host-service owned (LocalSystem / Administrators).
        // Unlisted built-in Hyper-V/Plan9 services retain S-1-5-83-0 for vmwp.exe, but never grant
        // access to unprivileged host user SIDs.
        _ = guestOwnerSid;
        string defaultHvSocketSddl = BuildDefaultHvSocketSecurityDescriptor();
        string serviceHvSocketSddl = BuildHvSocketSecurityDescriptor();
        var hvSocket = new HcsHvSocket(
            HvSocketConfig: new HcsHvSocketSystemConfig(
                DefaultBindSecurityDescriptor: defaultHvSocketSddl,
                DefaultConnectSecurityDescriptor: defaultHvSocketSddl,
                ServiceTable: new Dictionary<string, HcsHvSocketServiceConfig>(StringComparer.OrdinalIgnoreCase)
                {
                    [SandvisorConstants.ControlChannelServiceId.ToString("D")] = new HcsHvSocketServiceConfig(
                        BindSecurityDescriptor: serviceHvSocketSddl,
                        ConnectSecurityDescriptor: serviceHvSocketSddl,
                        AllowWildcardBinds: false),
                    [SandvisorConstants.RdpTunnelServiceId.ToString("D")] = new HcsHvSocketServiceConfig(
                        BindSecurityDescriptor: serviceHvSocketSddl,
                        ConnectSecurityDescriptor: serviceHvSocketSddl,
                        AllowWildcardBinds: false),
                    [SandvisorConstants.VpnTunnelServiceId.ToString("D")] = new HcsHvSocketServiceConfig(
                        BindSecurityDescriptor: serviceHvSocketSddl,
                        ConnectSecurityDescriptor: serviceHvSocketSddl,
                        AllowWildcardBinds: false),
                    [SandvisorConstants.VirtualPlan9ServiceId.ToString("D")] = new HcsHvSocketServiceConfig(
                        BindSecurityDescriptor: serviceHvSocketSddl,
                        ConnectSecurityDescriptor: serviceHvSocketSddl,
                        AllowWildcardBinds: false),
                }));

        HcsPlan9? plan9 = BuildPlan9Device(plan9Shares);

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
            StopOnReset: stopOnReset,
            Chipset: new HcsChipset(uefi),
            ComputeTopology: new HcsComputeTopology(memory, processor),
            Devices: devices,
            GuestState: guestState,
            RestoreState: restoreState);

        return new HcsComputeSystemDocument(
            Owner: _ownerName,
            SchemaVersion: s_hcsSchemaVersion,
            ShouldTerminateOnLastHandleClosed: false,
            VirtualMachine: virtualMachine);
    }

    public static string BuildHvSocketSecurityDescriptor()
    {
        return "D:P(A;;FA;;;SY)(A;;FA;;;BA)";
    }

    public static string BuildDefaultHvSocketSecurityDescriptor()
    {
        return "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;S-1-5-83-0)";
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
        IReadOnlyList<HcsPlan9Share>? extraPlan9Shares = null,
        bool hasActiveVirtualPlan9Mounts = false)
    {
        ArgumentNullException.ThrowIfNull(profile);

        if (profile.Gpu.Mode != GpuMode.Disabled)
        {
            return false;
        }

        if (extraPlan9Shares is { Count: > 0 } || hasActiveVirtualPlan9Mounts)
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

    /// <summary>
    /// Creates and starts an HCS VM. GPU-PV is intentionally NOT attached here: callers attach
    /// GPU-PV via <see cref="UpdateGpuRuntimeAsync"/> after <c>GuestAgent</c> mounts the read-only
    /// SCSI LUN 1 driver cache volume onto <c>C:\Windows\System32\HostDriverStore\</c> and syncs
    /// <c>CopyToVm*</c> files, preventing early-boot PnP Code 43 races.
    /// </summary>
    public async Task<SafeHcsSystemHandle> CreateAndStartVmAsync(
        string computeSystemId,
        SandboxProfile profile,
        string vhdxPath,
        string? vmgsPath = null,
        string? guestOwnerSid = null,
        Guid? endpointId = null,
        IReadOnlyList<HcsPlan9Share>? plan9Shares = null,
        string? gpuDriverCacheVhdxPath = null,
        string? restoreSaveStatePath = null,
        string? templateSystemId = null,
        bool stopOnReset = false,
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

        // Callers pass a per-VM ephemeral differencing VHDX backed by the immutable shared read-only
        // cache\gpu-drivers-<hash>.vhdx parent (which already holds S-1-5-83-0 read access), so each
        // VM gets per-VM access to its own LUN 1 leaf while vhdmp.sys shares the parent chain concurrently.
        if (!string.IsNullOrWhiteSpace(gpuDriverCacheVhdxPath))
        {
            ComputeCore.GrantVmAccess(computeSystemId, gpuDriverCacheVhdxPath);
        }
        HcsComputeSystemDocument document = CreateComputeSystemDocument(
            profile,
            vhdxPath,
            vmgsPath,
            guestOwnerSid,
            endpointId,
            plan9Shares,
            gpuDriverCacheVhdxPath,
            restoreSaveStatePath,
            templateSystemId,
            stopOnReset);

        string configurationJson = JsonSerializer.Serialize(document, HcsJsonContext.Default.HcsComputeSystemDocument);

        if (_diagnosticSink?.IsEnabled(DiagnosticLogSeverity.Debug) == true)
        {
            _diagnosticSink.LogDebug(
                "HcsComputeManager",
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"CreateAndStartVm '{computeSystemId}' configJson={DiagnosticExceptionFormatter.TruncateSingleLine(configurationJson, 4096)}"));
        }

        int initialPlan9Count = document.VirtualMachine.Devices.Plan9?.Shares?.Count ?? 0;
        bool hasPlan9Device = document.VirtualMachine.Devices.Plan9 is not null;
        _vmStates[computeSystemId] = new VmDeviceAttachmentState(hasGpuPv: false, hasPlan9Device, initialPlan9Count);

        SafeHcsSystemHandle systemHandle;
        try
        {
            systemHandle = await ComputeCore.CreateComputeSystemAsync(
                computeSystemId,
                configurationJson,
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _diagnosticSink?.LogWarning("HcsComputeManager", $"HcsCreateComputeSystem failed for '{computeSystemId}'.", ex);
            _vmStates.TryRemove(computeSystemId, out _);
            throw;
        }

        try
        {
            await ComputeCore.StartComputeSystemAsync(
                systemHandle,
                optionsJson: null,
                cancellationToken).ConfigureAwait(false);

            return systemHandle;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _diagnosticSink?.LogWarning("HcsComputeManager", $"HcsStartComputeSystem failed for '{computeSystemId}'.", ex);
            try
            {
                await TerminateVmAsync(systemHandle, computeSystemId, CancellationToken.None).ConfigureAwait(false);
            }
            catch (HcsOperationException)
            {
                // Best-effort cleanup when a newly created compute system fails to start.
            }

            _vmStates.TryRemove(computeSystemId, out _);

            // Closing the handle can block for as long as the machine hangs.
            _ = await Task.WhenAny(
                Task.Run(systemHandle.Dispose, CancellationToken.None),
                Task.Delay(s_closeHandleTimeout, CancellationToken.None)).ConfigureAwait(false);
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

    /// <summary>
    /// Ends a virtual machine. When Windows does not do it in time, this throws and keeps trying in the background:
    /// the caller usually forgets the machine then, and it would use its memory until the service starts again.
    /// </summary>
    public async Task TerminateVmAsync(
        SafeHcsSystemHandle computeSystem,
        string computeSystemId,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(computeSystem);
        ArgumentException.ThrowIfNullOrWhiteSpace(computeSystemId);

        try
        {
            await TerminateVmOnceAsync(computeSystem, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HcsOperationException or OperationCanceledException)
        {
            if (ex.HResult == ComputeCore.HcsErrorOperationTimeout)
            {
                _vmsThatTimedOut[computeSystemId] = true;
            }

            _ = _leftoverVms.GetOrAdd(
                computeSystemId,
                static (id, manager) => Task.Run(() => manager.EndLeftoverVmAsync(id)),
                this);
            throw;
        }
        finally
        {
            _vmStates.TryRemove(computeSystemId, out _);
        }
    }

    /// <summary>
    /// Completes when a virtual machine that <see cref="TerminateVmAsync"/> could not end has ended.
    /// </summary>
    public Task WaitForLeftoverVmAsync(string computeSystemId)
    {
        return _leftoverVms.TryGetValue(computeSystemId, out Task? ending) ? ending : Task.CompletedTask;
    }

    /// <summary>
    /// Tells whether <see cref="TerminateVmAsync"/> once gave up on a virtual machine because it did not end in time.
    /// This stays true when the machine ends later, and when Windows only stops listing it. Other errors do not count:
    /// a machine that is already gone can cause them too.
    /// </summary>
    public bool HasVmTimedOut(string computeSystemId)
    {
        return _vmsThatTimedOut.ContainsKey(computeSystemId);
    }

    private static async Task TerminateVmOnceAsync(SafeHcsSystemHandle computeSystem, CancellationToken cancellationToken)
    {
        try
        {
            // The limit has to cover the native call as well, which could block before there is anything to wait for.
            Task ending = Task.Run(
                () => ComputeCore.TerminateComputeSystemAsync(computeSystem, optionsJson: null, CancellationToken.None),
                CancellationToken.None);

            // An error that arrives after the limit has no one left to handle it.
            _ = ending.ContinueWith(
                static task => _ = task.Exception,
                CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
            await ending.WaitAsync(s_terminateTimeout, cancellationToken).ConfigureAwait(false);
        }
        catch (HcsOperationException ex) when (ex.HResult is ComputeCore.HcsErrorSystemAlreadyStopped
            or ComputeCore.HcsErrorTerminated
            or ComputeCore.HcsErrorSystemNotFound)
        {
            // Compute system already terminated.
        }
        catch (TimeoutException)
        {
            throw new HcsOperationException(
                nameof(ComputeCore.TerminateComputeSystemAsync),
                ComputeCore.HcsErrorOperationTimeout,
                resultDocument: null);
        }
    }

    private async Task EndLeftoverVmAsync(string computeSystemId)
    {
        string outcome = "ended late";
        for (TimeSpan delay = s_leftoverVmFirstRetryDelay; ; delay = delay < s_leftoverVmMaxRetryDelay ? delay * 2 : delay)
        {
            await Task.Delay(delay).ConfigureAwait(false);
            try
            {
                SafeHcsSystemHandle handle = OpenVm(computeSystemId);
                try
                {
                    await TerminateVmOnceAsync(handle, CancellationToken.None).ConfigureAwait(false);
                }
                finally
                {
                    _ = Task.Run(handle.Dispose);
                }

                break;
            }
            catch (HcsOperationException ex) when (ex.HResult == ComputeCore.HcsErrorSystemNotFound)
            {
                // Windows also forgets virtual machines whose process hangs and still has the disks open.
                outcome = "is no longer listed by Windows";
                break;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                _diagnosticSink?.LogWarning("HcsComputeManager", $"VM '{computeSystemId}' still did not end.", ex);
            }
        }

        _leftoverVms.TryRemove(computeSystemId, out _);
        _diagnosticSink?.LogWarning("HcsComputeManager", $"VM '{computeSystemId}' {outcome}.");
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

    public async Task UpdateGpuRuntimeAsync(
        SafeHcsSystemHandle computeSystem,
        HcsGpuConfiguration gpuConfiguration,
        string? computeSystemId = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(computeSystem);
        ArgumentNullException.ThrowIfNull(gpuConfiguration);

        var request = new HcsModifyGpuRequest(
            ResourcePath: GpuResourcePath,
            RequestType: "Update",
            Settings: gpuConfiguration);

        string requestJson = JsonSerializer.Serialize(request, HcsJsonContext.Default.HcsModifyGpuRequest);
        if (_diagnosticSink?.IsEnabled(DiagnosticLogSeverity.Debug) == true)
        {
            _diagnosticSink.LogDebug(
                "HcsComputeManager",
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"UpdateGpuRuntime '{computeSystemId ?? "unknown"}' requestJson={DiagnosticExceptionFormatter.TruncateSingleLine(requestJson, 2048)}"));
        }

        await ComputeCore.ModifyComputeSystemAsync(
            computeSystem,
            requestJson,
            identityToken: nint.Zero,
            cancellationToken).ConfigureAwait(false);

        if (!string.IsNullOrWhiteSpace(computeSystemId)
            && _vmStates.TryGetValue(computeSystemId, out VmDeviceAttachmentState? state))
        {
            bool attached = !string.Equals(gpuConfiguration.AssignmentMode, "Disabled", StringComparison.OrdinalIgnoreCase);
            state.RecordGpuPvState(attached);
        }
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

    /// <summary>
    /// Resolves the live target GPU(s) for <paramref name="gpuSettings"/> strictly from
    /// <paramref name="hostGpus"/>, returning the exact canonical <c>GPUPARAV</c> interface paths.
    /// </summary>
    public static IReadOnlyList<HostGpuDeviceInfo> ResolveTargetHostGpus(
        GpuSettings gpuSettings,
        IReadOnlyList<HostGpuDeviceInfo>? hostGpus)
    {
        ArgumentNullException.ThrowIfNull(gpuSettings);

        if (gpuSettings.Mode == GpuMode.Disabled || hostGpus is null or { Count: 0 })
        {
            return [];
        }

        if (gpuSettings.Mode == GpuMode.SpecificDevice)
        {
            if (string.IsNullOrWhiteSpace(gpuSettings.DeviceInterfacePath))
            {
                return [hostGpus[0]];
            }

            HostGpuDeviceInfo? matched = GpuDiscovery.FindGpuByInterfacePath(
                gpuSettings.DeviceInterfacePath,
                hostGpus);
            return matched is not null ? [matched] : [];
        }

        // GpuMode.Default (and legacy GpuMode.MirrorAll normalized to Default) binds the primary partitionable GPU.
        return [hostGpus[0]];
    }

    /// <summary>
    /// Builds an HCS <see cref="HcsGpuConfiguration"/> using explicit <c>AssignmentMode="List"</c>
    /// with exact live canonical <c>GPUPARAV</c> interface paths. Never emits <c>AssignmentMode="Default"</c>,
    /// because <c>vmcompute.exe</c> skips non-POST adapters and silently returns <c>S_OK</c> with zero vGPUs
    /// whenever a virtual display adapter, RDP session, or driver restart clears <c>dxgkrnl!g_pPostAdapter</c>.
    /// </summary>
    public static HcsGpuConfiguration? BuildGpuConfiguration(
        GpuSettings gpuSettings,
        IReadOnlyList<HostGpuDeviceInfo>? hostGpus)
    {
        ArgumentNullException.ThrowIfNull(gpuSettings);

        if (gpuSettings.Mode == GpuMode.Disabled)
        {
            return null;
        }

        IReadOnlyList<HostGpuDeviceInfo> resolved = ResolveTargetHostGpus(gpuSettings, hostGpus);
        if (resolved.Count == 0)
        {
            return null;
        }

        var assignmentRequest = new Dictionary<string, ushort>(StringComparer.Ordinal);
        for (int i = 0; i < resolved.Count; i++)
        {
            string? canonicalPath = GpuDiscovery.NormalizeGpuParavInterfacePath(resolved[i].DeviceInterfacePath);
            if (!string.IsNullOrEmpty(canonicalPath))
            {
                assignmentRequest[canonicalPath] = GpuPvAutoPartitionId;
            }
        }

        if (assignmentRequest.Count == 0)
        {
            return null;
        }

        return new HcsGpuConfiguration(
            AssignmentMode: "List",
            AssignmentRequest: assignmentRequest,
            AllowVendorExtension: true);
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
                "Cannot save VM memory state because GPU acceleration is active for this sandbox. Disable GPU acceleration or shut down the sandbox instead.");
        }

        if (hasPlan9)
        {
            throw new InvalidOperationException(
                "Cannot save VM memory state because live shared folders are attached to this sandbox. Switch shared folders to copy-once mode instead.");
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

    private static HcsPlan9? BuildPlan9Device(IReadOnlyList<HcsPlan9Share>? explicitShares)
    {
        if (explicitShares is null or { Count: 0 })
        {
            return null;
        }

        var shares = new List<HcsPlan9Share>(explicitShares.Count);
        var seenNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenAccessNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < explicitShares.Count; i++)
        {
            HcsPlan9Share share = explicitShares[i];
            if (string.IsNullOrWhiteSpace(share.Name) || string.IsNullOrWhiteSpace(share.AccessName))
            {
                continue;
            }

            if (seenNames.Contains(share.Name) || seenAccessNames.Contains(share.AccessName))
            {
                continue;
            }

            seenNames.Add(share.Name);
            seenAccessNames.Add(share.AccessName);
            shares.Add(share);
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
