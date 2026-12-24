using System.Collections.Frozen;
using System.Globalization;
using System.IO.Compression;
using System.IO.Pipes;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Headless;
using Avalonia.Headless.XUnit;
using Avalonia.Input;
using Avalonia.Input.Raw;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Microsoft.Data.Sqlite;
using Microsoft.Win32;
using Sandvisor.App;
using Sandvisor.App.Controls;
using Sandvisor.App.Localization;
using Sandvisor.App.Rail;
using Sandvisor.App.Services;
using Sandvisor.App.Tray;
using Sandvisor.App.ViewModels;
using Sandvisor.App.Views;
using Sandvisor.Service.Ipc;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Software;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Skills;
using Sandvisor.Core.Storage;
using Sandvisor.GuestAgent.Services;
using Sandvisor.Tests.Helpers;
using Sandvisor.UI.Controls;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed partial class AvaloniaHeadlessUiIntegrationTests : IDisposable
{
    [JsonSourceGenerationOptions]
    [JsonSerializable(typeof(Dictionary<string, string>))]
    private sealed partial class UiTestLocaleJsonContext : JsonSerializerContext;
    private sealed class CallbackShellLanguagePreferenceService(Action<string?> onSync) : IShellLanguagePreferenceService
    {
        public void SyncLanguage(string? configuredLanguageCode) => onSync(configuredLanguageCode);
    }

    private sealed class RecordingBackendClient : ISandvisorBackendClient
    {
        private SandvisorStateDocument _state;
        private readonly List<RunningSandboxInfo> _running = [];
        private readonly Dictionary<string, SandboxTelemetrySnapshot> _telemetryBySandboxId = new(StringComparer.OrdinalIgnoreCase);
        private CreateTemplateRequest? _pendingAsyncTemplateRequest;

        public event Action<bool>? ConnectionStateChanged;

        public RecordingBackendClient(SandvisorStateDocument initialState, IEnumerable<RunningSandboxInfo>? initialRunning = null)
        {
            _state = initialState;
            if (initialRunning is not null)
            {
                _running.AddRange(initialRunning);
            }
        }

        public void SetTelemetry(string sandboxId, SandboxTelemetrySnapshot snapshot)
        {
            _telemetryBySandboxId[sandboxId] = snapshot;
        }

        private bool _isServiceConnected = true;

        public bool IsServiceConnected
        {
            get => _isServiceConnected;
            set
            {
                _isServiceConnected = value;
                ConnectionStateChanged?.Invoke(value);
            }
        }

        public bool ReturnRequiresRestartOnUpsert { get; set; }

        public IReadOnlyList<IsoEditionInfo>? CustomIsoEditions { get; set; }

        public IReadOnlyList<ActivityLogEntry>? CustomActivityEntries { get; set; }

        public IReadOnlyList<HostVpnAdapterInfo> HostVpnAdapters { get; set; } = [];

        public string? LaunchWarningMessage { get; set; }

        public Queue<BuildProgressInfo> BuildProgressSequence { get; } = new();

        public Queue<BuildProgressInfo> TemplateBuildProgressSequence { get; } = new();

        public List<IpcRequest> SentRequests { get; } = [];

        public SandvisorStateDocument CurrentState => _state;

        public IReadOnlyList<SandboxProfile> PersistedSandboxes => _state.Sandboxes;

        public IReadOnlyList<RunningSandboxInfo> RunningSandboxes => _running;

        public Func<IpcRequest, CancellationToken, Task<IpcResponse?>>? CustomHandler { get; set; }

        public bool HasAdminAccess { get; set; }

        public bool HasOtherUsersResources { get; set; }

        public bool IsHostEnvironmentReady { get; set; } = true;

        public bool IsHostOsSupported { get; set; } = true;

        public bool IsHostRebootPending { get; set; }

        public bool IsHostRemediationInProgress { get; set; }

        public HostPrerequisiteReport? HostPrerequisites { get; set; }

        public HostRemediationProgress? HostRemediationProgress { get; set; }

        public Queue<HostRemediationProgress> HostRemediationSequence { get; } = new();

        public bool ApproveAdminElevation { get; set; } = true;

        public int AdminSessionRequestCount { get; private set; }

        public int AdminSessionRevokeCount { get; private set; }

        public Func<CancellationToken, Task<bool>>? AdminSessionRequestHandler { get; set; }

        public void UpdateState(Func<SandvisorStateDocument, SandvisorStateDocument> updater)
        {
            _state = updater(_state);
        }

        public void SetRunningSandboxes(IEnumerable<RunningSandboxInfo> running)
        {
            _running.Clear();
            _running.AddRange(running);
        }

        public async Task<bool> RequestAdminSessionAsync(CancellationToken cancellationToken = default)
        {
            AdminSessionRequestCount++;
            bool granted = AdminSessionRequestHandler is not null
                ? await AdminSessionRequestHandler(cancellationToken)
                : ApproveAdminElevation;
            if (granted)
            {
                HasAdminAccess = true;
            }

            return granted;
        }

        public async Task RevokeAdminSessionAsync(CancellationToken cancellationToken = default)
        {
            AdminSessionRevokeCount++;
            HasAdminAccess = false;
            _ = await SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.RevokeAdminSession),
                cancellationToken);
        }

        public async Task<IReadOnlyList<HostVpnAdapterInfo>> EnumerateHostVpnAdaptersAsync(
            CancellationToken cancellationToken = default)
        {
            IpcResponse response = await SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.EnumerateHostVpnAdapters),
                cancellationToken);
            return response.Success && response.HostVpnAdapters is not null
                ? response.HostVpnAdapters
                : [];
        }

        public async Task<IpcResponse> SendAsync(IpcRequest request, CancellationToken cancellationToken = default)
        {
            SentRequests.Add(request);

            if (CustomHandler is not null)
            {
                IpcResponse? custom = await CustomHandler(request, cancellationToken);
                if (custom is not null)
                {
                    return custom;
                }
            }

            IpcResponse response = request.Command switch
            {
                IpcCommands.GetStatus => HandleGetStatus(request),

                IpcCommands.EnumerateHostAdapters => new IpcResponse(
                    request.RequestId,
                    Success: true,
                    HostNetworkAdapters: ["Ethernet", "Wi-Fi"]),

                IpcCommands.EnumerateHostVpnAdapters => new IpcResponse(
                    request.RequestId,
                    Success: true,
                    HostVpnAdapters: HostVpnAdapters),

                IpcCommands.GetActivityLog => new IpcResponse(
                    request.RequestId,
                    Success: true,
                    ActivityEntries: CustomActivityEntries ??
                    [
                        new ActivityLogEntry(
                            1,
                            DateTimeOffset.UtcNow.AddSeconds(-30),
                            ActivityCategory.System,
                            ActivitySeverity.Success,
                            "Sandvisor service ready",
                            "Templates: 2, Sandboxes: 1",
                            TitleKey: "Activity.ServiceReady",
                            DetailKey: "Activity.ServiceReadyDetail",
                            DetailArgs: ["2", "1"]),
                        new ActivityLogEntry(
                            2,
                            DateTimeOffset.UtcNow.AddSeconds(-10),
                            ActivityCategory.Standby,
                            ActivitySeverity.Success,
                            "Warm standby ready (Clean System)",
                            "Network: Internet only",
                            TitleKey: "Activity.StandbyReady",
                            TitleArgs: ["Clean System"],
                            DetailKey: "Activity.StandbyReadyDetail",
                            DetailArgs: ["Enum.Network.InternetOnly"],
                            DiagnosticTrace: "ComputeSystemId: standby-test\nHvSocketPort: 50001\nPreBootLatencyMs: 412"),
                    ]),

                IpcCommands.ClearActivityLog => new IpcResponse(
                    request.RequestId,
                    Success: true,
                    ActivityEntries: []),

                IpcCommands.ExportDiagnostics => new IpcResponse(
                    request.RequestId,
                    Success: true,
                    DiagnosticBundlePath: request.Path ?? @"C:\Users\Test\Desktop\Sandvisor-Diagnostics.zip"),

                IpcCommands.GetSandboxTelemetry => HandleGetSandboxTelemetry(request),

                IpcCommands.GetSandboxTelemetrySummary => HandleGetSandboxTelemetrySummary(request),

                IpcCommands.QuerySandboxTelemetryPage => HandleQuerySandboxTelemetryPage(request),

                IpcCommands.RunOfflineDiskScan => HandleRunOfflineDiskScan(request),

                IpcCommands.ExtractArtifacts => new IpcResponse(
                    request.RequestId,
                    Success: true,
                    ExtractedArtifactPath: request.ExtractArtifacts?.OutputZipPath ?? @"C:\Users\Test\Desktop\Sandvisor-Artifacts.zip"),

                IpcCommands.DumpProcessMemory => new IpcResponse(
                    request.RequestId,
                    Success: true,
                    MemoryDumpPath: request.DumpProcessMemory?.OutputFilePath ?? @"C:\Users\Test\Desktop\Sandvisor-Dump.dmp"),

                IpcCommands.InspectIso => new IpcResponse(
                    request.RequestId,
                    Success: true,
                    IsoEditions: CustomIsoEditions ??
                    [
                        new IsoEditionInfo(1, "Windows 11 Home", 15L * 1024 * 1024 * 1024, IsSupportedForRail: false),
                        new IsoEditionInfo(6, "Windows 11 Pro", 16L * 1024 * 1024 * 1024, IsSupportedForRail: true),
                        new IsoEditionInfo(7, "Windows 11 Enterprise", 16L * 1024 * 1024 * 1024, IsSupportedForRail: true),
                    ]),

                IpcCommands.BuildBaseImage when request.BuildBaseImage is not null => HandleBuildBaseImage(request),

                IpcCommands.GetBuildProgress => HandleGetBuildProgress(request),

                IpcCommands.CreateTemplate when request.CreateTemplate is not null => HandleCreateTemplate(request),

                IpcCommands.GetTemplateBuildProgress => HandleGetTemplateBuildProgress(request),

                IpcCommands.CancelTemplateBuild => HandleCancelTemplateBuild(request),

                IpcCommands.CloneTemplate when !string.IsNullOrWhiteSpace(request.TemplateId) => HandleCloneTemplate(request),

                IpcCommands.RenameTemplate when !string.IsNullOrWhiteSpace(request.TemplateId) => HandleRenameTemplate(request),

                IpcCommands.RenameBaseImage when !string.IsNullOrWhiteSpace(request.BaseImageId) => HandleRenameBaseImage(request),

                IpcCommands.StartTemplateMaintenance when !string.IsNullOrWhiteSpace(request.TemplateId) => HandleStartTemplateMaintenance(request),

                IpcCommands.SaveSandbox when request.Profile is not null => HandleSaveSandbox(request),

                IpcCommands.RenameSandbox when !string.IsNullOrWhiteSpace(request.SandboxId) => HandleRenameSandbox(request),

                IpcCommands.LaunchSandbox when request.Launch is not null => HandleLaunchSandbox(request),

                IpcCommands.RestartSandbox when !string.IsNullOrWhiteSpace(request.SandboxId) => new IpcResponse(
                    request.RequestId,
                    Success: true,
                    State: _state,
                    LaunchedSandbox: new RunningSandboxInfo(
                        SandboxId: request.SandboxId,
                        ComputeSystemId: Guid.NewGuid().ToString("D"),
                        Name: _state.Sandboxes.FirstOrDefault(s => s.Id == request.SandboxId)?.Name ?? "Sandbox",
                        LifecycleMode: LifecycleMode.Persistent,
                        State: SandboxInstanceState.Running,
                        ActiveWindowCount: 1,
                        ActiveProcessCount: 1,
                        LocalRdpTunnelPort: 54321,
                        BorderAccentHex: "#0066CC",
                        GuestUsername: SandvisorConstants.DefaultGuestUsername,
                        ProtectedPasswordBase64: null,
                        StartedAtUtc: DateTimeOffset.UtcNow,
                        LaunchCommand: new GuestLaunchDescriptor(ExecutablePath: @"C:\Windows\explorer.exe"))),

                IpcCommands.UpdateSettings when request.Settings is not null => HandleUpdateSettings(request),

                IpcCommands.GetHostPrerequisites => new IpcResponse(
                    request.RequestId,
                    Success: true,
                    IsHostEnvironmentReady: IsHostEnvironmentReady,
                    IsHostOsSupported: IsHostOsSupported,
                    IsHostRebootPending: IsHostRebootPending,
                    IsHostRemediationInProgress: IsHostRemediationInProgress,
                    HostPrerequisites: HostPrerequisites,
                    HostRemediationProgress: HostRemediationProgress),

                IpcCommands.RemediateHostPrerequisites => HandleRemediateHostPrerequisites(request),

                IpcCommands.GetHostRemediationProgress => HandleGetHostRemediationProgress(request),

                IpcCommands.RequestSystemRestart => new IpcResponse(
                    request.RequestId,
                    Success: IsHostRebootPending,
                    ErrorMessage: IsHostRebootPending ? null : "No pending restart.",
                    IsHostEnvironmentReady: IsHostEnvironmentReady,
                    IsHostOsSupported: IsHostOsSupported,
                    IsHostRebootPending: IsHostRebootPending),

                IpcCommands.RevokeAdminSession => HandleRevokeAdminSession(request),

                IpcCommands.CancelLaunchOperation => HandleCancelLaunchOperation(request),

                IpcCommands.UnmountSessionShare => HandleUnmountSessionShare(request),

                _ => new IpcResponse(request.RequestId, Success: true, State: _state),
            };

            return response;
        }

        private IpcResponse HandleRevokeAdminSession(IpcRequest request)
        {
            HasAdminAccess = false;
            return new IpcResponse(
                request.RequestId,
                Success: true,
                HasAdminAccess: false,
                HasOtherUsersResources: HasOtherUsersResources);
        }

        public IReadOnlyList<HostGpuDeviceInfo> HostGpus { get; set; } =
        [
            new HostGpuDeviceInfo("NVIDIA GeForce RTX 4080", @"\\?\PCI#VEN_10DE", null),
        ];

        public IReadOnlyList<CopyProgressInfo>? ActiveCopyOperations { get; set; }

        public string? ActiveLaunchPhase { get; set; }

        private IpcResponse HandleCancelLaunchOperation(IpcRequest request)
        {
            return new IpcResponse(request.RequestId, Success: true);
        }

        private IpcResponse HandleUnmountSessionShare(IpcRequest request)
        {
            if (!string.IsNullOrWhiteSpace(request.SandboxId) && !string.IsNullOrWhiteSpace(request.ShareId))
            {
                int idx = _running.FindIndex(r => string.Equals(r.SandboxId, request.SandboxId, StringComparison.OrdinalIgnoreCase));
                if (idx >= 0 && _running[idx].ActiveSessionMounts is { Count: > 0 } mounts)
                {
                    List<SessionMountInfo> remaining = mounts
                        .Where(m => !string.Equals(m.ShareId, request.ShareId, StringComparison.OrdinalIgnoreCase))
                        .ToList();
                    _running[idx] = _running[idx] with
                    {
                        ActiveSessionMounts = remaining.Count > 0 ? remaining : null,
                    };
                }
            }

            return new IpcResponse(request.RequestId, Success: true, State: _state, RunningSandboxes: [.. _running]);
        }

        private IpcResponse HandleRemediateHostPrerequisites(IpcRequest request)
        {
            IsHostRemediationInProgress = true;
            HostRemediationProgress initial = HostRemediationSequence.Count > 0
                ? HostRemediationSequence.Dequeue()
                : HostRemediationProgress ?? new HostRemediationProgress(
                    OperationId: "env-op-1",
                    IsRunning: true,
                    IsCompleted: false,
                    Succeeded: false,
                    RequiresReboot: false,
                    RecoveredWithoutReboot: false,
                    PercentComplete: 25,
                    Stage: SandvisorLocalizer.Get("RemediationStep.EnablingVmp"),
                    StageKey: "RemediationStep.EnablingVmp",
                    CompletedSteps:
                    [
                        new BuildStepProgress("RemediationStep.AdminAuthorized", SandvisorLocalizer.Get("RemediationStep.AdminAuthorized")),
                    ]);
            HostRemediationProgress = initial;
            if (initial.IsCompleted)
            {
                IsHostRemediationInProgress = false;
                IsHostRebootPending = initial.RequiresReboot;
                if (initial.UpdatedReport is not null)
                {
                    HostPrerequisites = initial.UpdatedReport;
                    IsHostEnvironmentReady = initial.UpdatedReport.IsRuntimeReady;
                }
            }

            return new IpcResponse(
                request.RequestId,
                Success: true,
                IsHostEnvironmentReady: IsHostEnvironmentReady,
                IsHostOsSupported: IsHostOsSupported,
                IsHostRebootPending: IsHostRebootPending,
                IsHostRemediationInProgress: IsHostRemediationInProgress,
                HostPrerequisites: HostPrerequisites,
                HostRemediationProgress: initial);
        }

        private IpcResponse HandleGetHostRemediationProgress(IpcRequest request)
        {
            if (HostRemediationSequence.Count > 0)
            {
                HostRemediationProgress = HostRemediationSequence.Dequeue();
            }

            if (HostRemediationProgress is { IsCompleted: true } done)
            {
                IsHostRemediationInProgress = false;
                IsHostRebootPending = done.RequiresReboot;
                if (done.UpdatedReport is not null)
                {
                    HostPrerequisites = done.UpdatedReport;
                    IsHostEnvironmentReady = done.UpdatedReport.IsRuntimeReady;
                }
            }

            return new IpcResponse(
                request.RequestId,
                Success: true,
                IsHostEnvironmentReady: IsHostEnvironmentReady,
                IsHostOsSupported: IsHostOsSupported,
                IsHostRebootPending: IsHostRebootPending,
                IsHostRemediationInProgress: IsHostRemediationInProgress,
                HostPrerequisites: HostPrerequisites,
                HostRemediationProgress: HostRemediationProgress);
        }

        private IpcResponse HandleGetStatus(IpcRequest request)
        {
            bool hasCompatibleBaseImage = GuestEnvironmentCompatibility.HasAnyCompatibleBaseImage(_state);
            bool standbyEligible = IsHostEnvironmentReady
                && hasCompatibleBaseImage
                && !GuestEnvironmentCompatibility.HasOutdatedTemplatesWithoutCompatible(_state);
            return new IpcResponse(
                request.RequestId,
                Success: true,
                State: _state,
                RunningSandboxes: [.. _running],
                StandbyStatus: new WarmStandbyStatus(
                    Enabled: _state.Settings.EnableWarmStandby,
                    Ready: standbyEligible,
                    TemplateId: _state.Settings.DefaultTemplateId,
                    TemplateName: "Clean System",
                    ComputeSystemId: standbyEligible ? "standby-test" : null,
                    EstimatedMemoryMb: standbyEligible ? 128 : 0),
                HostGpus: HostGpus,
                ActiveLaunchPhase: ActiveLaunchPhase,
                HasAdminAccess: HasAdminAccess,
                HasOtherUsersResources: HasOtherUsersResources,
                ActiveCopyOperations: ActiveCopyOperations,
                IsHostEnvironmentReady: IsHostEnvironmentReady,
                IsHostOsSupported: IsHostOsSupported,
                IsHostRebootPending: IsHostRebootPending,
                IsHostRemediationInProgress: IsHostRemediationInProgress,
                HostPrerequisites: HostPrerequisites,
                HostRemediationProgress: HostRemediationProgress);
        }

        private IpcResponse HandleSaveSandbox(IpcRequest request)
        {
            SandboxProfile incoming = request.Profile!;
            List<SandboxProfile> updated = [.. _state.Sandboxes];
            int idx = updated.FindIndex(s => string.Equals(s.Id, incoming.Id, StringComparison.OrdinalIgnoreCase));
            int runningIdx = _running.FindIndex(r => string.Equals(r.SandboxId, incoming.Id, StringComparison.OrdinalIgnoreCase));

            // Running temporary ephemeral sandbox (absent from _state.Sandboxes): apply live changes in _running WITHOUT persisting!
            if (idx < 0 && runningIdx >= 0)
            {
                RunningSandboxInfo currentRunning = _running[runningIdx];
                string nextBorder = string.IsNullOrWhiteSpace(incoming.BorderAccentHex)
                    ? currentRunning.BorderAccentHex
                    : incoming.BorderAccentHex.Trim();
                bool nextTelemetry = incoming.EnableBehaviorMonitoring ?? currentRunning.IsTelemetryEnabled;
                NetworkProfileConfig currentNet = currentRunning.EffectiveNetwork
                    ?? new NetworkProfileConfig(currentRunning.NetworkMode);
                NetworkProfileConfig nextNet = currentNet;
                if (currentNet.Mode is NetworkIsolationMode.InternetOnly or NetworkIsolationMode.StandardNat
                    && incoming.Network is { Mode: NetworkIsolationMode.InternetOnly or NetworkIsolationMode.StandardNat } incomingNet)
                {
                    nextNet = incomingNet;
                }
                else if (currentNet.Mode is NetworkIsolationMode.AirGapped or NetworkIsolationMode.VpnTunnel
                    && incoming.Network is { Mode: NetworkIsolationMode.AirGapped or NetworkIsolationMode.VpnTunnel } incomingVpnNet)
                {
                    nextNet = incomingVpnNet;
                }

                IReadOnlyList<SharedFolderRule> currentShares = currentRunning.ActiveSharedFolders ?? [];
                IReadOnlyList<SharedFolderRule> nextShares = currentRunning.HasPlan9Device
                    ? (incoming.SharedFolders ?? [])
                    : currentShares;

                List<string> tempLiveChanges = [];
                if (!string.Equals(currentRunning.BorderAccentHex, nextBorder, StringComparison.OrdinalIgnoreCase))
                {
                    tempLiveChanges.Add("BorderAccent");
                }

                if (currentRunning.IsTelemetryEnabled != nextTelemetry)
                {
                    tempLiveChanges.Add("BehaviorMonitoring");
                }

                if (!SandboxesViewModel.AreNetworksEquivalent(currentNet, nextNet))
                {
                    tempLiveChanges.Add(
                        currentNet.Mode is NetworkIsolationMode.AirGapped or NetworkIsolationMode.VpnTunnel
                            ? "VpnTunnel"
                            : "NetworkAcl");
                }

                if (currentRunning.HasPlan9Device && !currentShares.SequenceEqual(nextShares))
                {
                    tempLiveChanges.Add("SharedFolders");
                }

                RunningSandboxInfo nextRunning = currentRunning with
                {
                    BorderAccentHex = nextBorder,
                    IsTelemetryEnabled = nextTelemetry,
                    EffectiveNetwork = nextNet,
                    NetworkMode = nextNet.Mode,
                    ActiveSharedFolders = nextShares,
                };
                _running[runningIdx] = nextRunning;

                if (_telemetryBySandboxId.TryGetValue(incoming.Id, out SandboxTelemetrySnapshot? existingSnap))
                {
                    _telemetryBySandboxId[incoming.Id] = existingSnap with { IsMonitoringEnabled = nextTelemetry };
                }

                SandboxProfile transientProfile = SandboxesViewModel.CreateTransientDisplayProfile(nextRunning, _state.Settings);
                return new IpcResponse(
                    request.RequestId,
                    Success: true,
                    State: _state,
                    Sandbox: transientProfile,
                    RequiresRestart: false,
                    LiveAppliedChanges: tempLiveChanges.Count > 0 ? tempLiveChanges : null);
            }

            SandboxProfile? previous = idx >= 0 ? updated[idx] : null;
            if (idx >= 0)
            {
                updated[idx] = incoming;
            }
            else
            {
                updated.Add(incoming);
            }

            _state = _state with { Sandboxes = updated };

            bool isRunning = runningIdx >= 0;
            List<string>? liveChanges = null;
            if (ReturnRequiresRestartOnUpsert)
            {
                liveChanges = ["Network ACL"];
            }
            else if (isRunning
                && previous is not null
                && (previous.EnableBehaviorMonitoring ?? _state.Settings.EnableBehaviorMonitoring)
                    != (incoming.EnableBehaviorMonitoring ?? _state.Settings.EnableBehaviorMonitoring))
            {
                liveChanges = ["BehaviorMonitoring"];
            }

            return new IpcResponse(
                request.RequestId,
                Success: true,
                State: _state,
                Sandbox: incoming,
                RequiresRestart: ReturnRequiresRestartOnUpsert,
                WarningMessage: ReturnRequiresRestartOnUpsert
                    ? "CPU and memory changes will apply after restarting."
                    : null,
                LiveAppliedChanges: liveChanges);
        }

        private IpcResponse HandleLaunchSandbox(IpcRequest request)
        {
            LaunchSandboxRequest launch = request.Launch!;
            string sandboxId = launch.SandboxId ?? $"eph-{Guid.NewGuid().ToString("N")[..8]}";
            string targetFile = launch.TargetPath ?? @"C:\Windows\explorer.exe";
            var launched = new RunningSandboxInfo(
                SandboxId: sandboxId,
                ComputeSystemId: Guid.NewGuid().ToString("D"),
                Name: Path.GetFileName(targetFile),
                LifecycleMode: launch.LifecycleMode,
                State: SandboxInstanceState.Running,
                ActiveWindowCount: 1,
                ActiveProcessCount: 1,
                LocalRdpTunnelPort: 54320,
                BorderAccentHex: "#0066CC",
                GuestUsername: SandvisorConstants.DefaultGuestUsername,
                ProtectedPasswordBase64: null,
                StartedAtUtc: DateTimeOffset.UtcNow,
                LaunchCommand: new GuestLaunchDescriptor(
                    ExecutablePath: targetFile,
                    WorkingDirectory: Path.GetDirectoryName(targetFile)),
                NetworkMode: launch.CustomNetworkProfile?.Mode ?? launch.NetworkOverride ?? NetworkIsolationMode.InternetOnly,
                TemplateId: launch.TemplateId,
                CanSaveState: launch.LifecycleMode == LifecycleMode.Persistent);

            _running.RemoveAll(r => string.Equals(r.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase));
            _running.Add(launched);

            return new IpcResponse(
                request.RequestId,
                Success: true,
                LaunchedSandbox: launched,
                WarningMessage: LaunchWarningMessage);
        }

        private IpcResponse HandleUpdateSettings(IpcRequest request)
        {
            _state = _state with { Settings = request.Settings! };
            ConnectionStateChanged?.Invoke(true);
            return new IpcResponse(request.RequestId, Success: true, State: _state);
        }

        private IpcResponse HandleGetSandboxTelemetry(IpcRequest request)
        {
            return new IpcResponse(request.RequestId, Success: true, Telemetry: ResolveSnapshot(request.SandboxId ?? string.Empty));
        }

        private IpcResponse HandleGetSandboxTelemetrySummary(IpcRequest request)
        {
            SandboxTelemetrySnapshot snap = ResolveSnapshot(request.SandboxId ?? string.Empty);
            return new IpcResponse(request.RequestId, Success: true, TelemetrySummary: BuildSummary(snap));
        }

        private IpcResponse HandleQuerySandboxTelemetryPage(IpcRequest request)
        {
            TelemetryPageQueryRequest query = request.TelemetryPageQuery
                ?? new TelemetryPageQueryRequest(request.SandboxId ?? string.Empty, TelemetryPageTab.ProcessTree);
            SandboxTelemetrySnapshot snap = ResolveSnapshot(query.SandboxId);
            return new IpcResponse(request.RequestId, Success: true, TelemetryPage: ExecutePageQuery(snap, query));
        }

        private SandboxTelemetrySnapshot ResolveSnapshot(string sandboxId)
        {
            if (_telemetryBySandboxId.TryGetValue(sandboxId, out SandboxTelemetrySnapshot? existing))
            {
                return existing;
            }

            SandboxProfile? profile = _state.Sandboxes.FirstOrDefault(
                s => string.Equals(s.Id, sandboxId, StringComparison.OrdinalIgnoreCase));
            RunningSandboxInfo? running = _running.FirstOrDefault(
                r => string.Equals(r.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase));

            return new SandboxTelemetrySnapshot(
                SandboxId: sandboxId,
                SandboxName: profile?.Name ?? running?.Name ?? sandboxId,
                IsRunning: running is not null,
                CanOfflineScan: !string.IsNullOrWhiteSpace(profile?.ActiveVhdxPath),
                HasOfflineScan: false,
                LastOfflineScanUtc: null,
                Processes: [],
                Files: [],
                Registry: [],
                Network: [],
                LastSequence: 0,
                IsMonitoringEnabled: profile?.EnableBehaviorMonitoring
                    ?? running?.IsTelemetryEnabled
                    ?? _state.Settings.EnableBehaviorMonitoring);
        }

        private TelemetrySummaryResponse BuildSummary(SandboxTelemetrySnapshot snap)
        {
            SandboxProfile? profile = _state.Sandboxes.FirstOrDefault(
                s => string.Equals(s.Id, snap.SandboxId, StringComparison.OrdinalIgnoreCase));
            RunningSandboxInfo? running = _running.FirstOrDefault(
                r => string.Equals(r.SandboxId, snap.SandboxId, StringComparison.OrdinalIgnoreCase));
            bool isMonitoringEnabled = profile?.EnableBehaviorMonitoring
                ?? running?.IsTelemetryEnabled
                ?? _state.Settings.EnableBehaviorMonitoring;

            List<TelemetryArtifactRecord> artifacts = BuildTestArtifacts(snap);
            bool hasExtractable = artifacts.Any(static a => a.CanExtract);

            List<TelemetryProcessRecord> graphProcs = snap.Processes.Take(12).ToList();

            List<TelemetryFileEvent> graphFiles = [.. snap.Files];
            graphFiles.Sort(static (a, b) =>
            {
                int extCmp = b.CanExtract.CompareTo(a.CanExtract);
                if (extCmp != 0)
                {
                    return extCmp;
                }

                bool aDel = string.Equals(a.Action, "Deleted", StringComparison.OrdinalIgnoreCase);
                bool bDel = string.Equals(b.Action, "Deleted", StringComparison.OrdinalIgnoreCase);
                int delCmp = bDel.CompareTo(aDel);
                return delCmp != 0 ? delCmp : a.Sequence.CompareTo(b.Sequence);
            });
            graphFiles = graphFiles.Take(5).ToList();

            List<TelemetryRegistryEvent> graphReg = [.. snap.Registry];
            graphReg.Sort(static (a, b) =>
            {
                int pCmp = b.IsPersistence.CompareTo(a.IsPersistence);
                return pCmp != 0 ? pCmp : a.Sequence.CompareTo(b.Sequence);
            });
            graphReg = graphReg.Take(4).ToList();

            List<TelemetryNetworkEvent> graphNet = [.. snap.Network];
            graphNet.Sort(static (a, b) =>
            {
                int bCmp = b.IsBlocked.CompareTo(a.IsBlocked);
                return bCmp != 0 ? bCmp : a.Sequence.CompareTo(b.Sequence);
            });
            graphNet = graphNet.Take(5).ToList();

            Dictionary<int, string> imagePathsByPid = [];
            for (int i = 0; i < snap.Processes.Count; i++)
            {
                TelemetryProcessRecord proc = snap.Processes[i];
                if (proc.ProcessId > 0 && !string.IsNullOrWhiteSpace(proc.ImagePath))
                {
                    imagePathsByPid[proc.ProcessId] = proc.ImagePath.Trim();
                }
            }

            return new TelemetrySummaryResponse(
                SandboxId: snap.SandboxId,
                SandboxName: snap.SandboxName,
                IsRunning: snap.IsRunning,
                IsMonitoringEnabled: isMonitoringEnabled,
                CanOfflineScan: snap.CanOfflineScan,
                HasOfflineScan: snap.HasOfflineScan,
                LastOfflineScanUtc: snap.LastOfflineScanUtc,
                LastSequence: snap.LastSequence,
                DatabaseSizeBytes: snap.DatabaseSizeBytes > 0 ? snap.DatabaseSizeBytes : 65536,
                ProcessCount: snap.Processes.Count,
                ArtifactCount: artifacts.Count,
                FileCount: snap.Files.Count,
                RegistryCount: snap.Registry.Count,
                NetworkCount: snap.Network.Count,
                HasExtractableArtifacts: hasExtractable,
                GraphProcesses: graphProcs,
                GraphFiles: graphFiles,
                GraphRegistry: graphReg,
                GraphNetwork: graphNet,
                GraphProcessImagePathsByPid: imagePathsByPid.Count > 0 ? imagePathsByPid : null,
                ProcessIconsBase64: snap.ProcessIconsBase64,
                AgentHealth: running?.AgentHealth ?? snap.AgentHealth);
        }

        private enum FilterBoolDomain
        {
            ProcessStatus = 0,
            ArtifactSource = 1,
            BooleanFlag = 2,
            PersistenceFlag = 3,
            NetworkStatus = 4,
        }

        private static TelemetryPageResponse ExecutePageQuery(SandboxTelemetrySnapshot snap, TelemetryPageQueryRequest query)
        {
            int maxPageSize = query.Tab == TelemetryPageTab.ProcessTree ? 500 : 200;
            int pageSize = Math.Clamp(query.PageSize <= 0 ? 50 : query.PageSize, 1, maxPageSize);
            string search = query.SearchText?.Trim() ?? string.Empty;
            string filter = string.IsNullOrWhiteSpace(query.FilterKey) ? "All" : query.FilterKey.Trim();
            string? sortCol = string.IsNullOrWhiteSpace(query.SortColumn) ? null : query.SortColumn.Trim();
            bool desc = query.SortDescending;
            bool hasFilterGroup = HasActiveFilterGroup(query.FilterGroup);

            Dictionary<int, string> imagePathsByPid = [];
            for (int i = 0; i < snap.Processes.Count; i++)
            {
                TelemetryProcessRecord proc = snap.Processes[i];
                if (proc.ProcessId > 0 && !string.IsNullOrWhiteSpace(proc.ImagePath))
                {
                    imagePathsByPid[proc.ProcessId] = proc.ImagePath.Trim();
                }
            }

            switch (query.Tab)
            {
                case TelemetryPageTab.ProcessTree:
                {
                    List<(TelemetryProcessRecord Proc, int Depth)> rows;
                    if (string.IsNullOrEmpty(sortCol) && string.IsNullOrEmpty(search) && filter == "All" && !hasFilterGroup)
                    {
                        rows = BuildIndentedProcesses(snap.Processes);
                    }
                    else
                    {
                        rows = [];
                        for (int i = 0; i < snap.Processes.Count; i++)
                        {
                            TelemetryProcessRecord p = snap.Processes[i];
                            bool matchesFilter = filter switch
                            {
                                "Alive" => p.IsAlive,
                                "Exited" => !p.IsAlive,
                                _ => true,
                            };
                            bool matchesQuery = string.IsNullOrEmpty(search)
                                || p.ImageName.Contains(search, StringComparison.OrdinalIgnoreCase)
                                || p.ProcessId.ToString(CultureInfo.InvariantCulture).Contains(search, StringComparison.OrdinalIgnoreCase)
                                || p.ParentProcessId.ToString(CultureInfo.InvariantCulture).Contains(search, StringComparison.OrdinalIgnoreCase)
                                || (p.CommandLine?.Contains(search, StringComparison.OrdinalIgnoreCase) ?? false)
                                || (p.ImagePath?.Contains(search, StringComparison.OrdinalIgnoreCase) ?? false);
                            bool matchesGroup = EvaluateFilterGroup(p, query.FilterGroup, MatchesProcessCondition);
                            if (matchesFilter && matchesQuery && matchesGroup)
                            {
                                rows.Add((p, 0));
                            }
                        }

                        if (!string.IsNullOrEmpty(sortCol))
                        {
                            int dir = desc ? -1 : 1;
                            rows.Sort((a, b) =>
                            {
                                int cmp = sortCol.ToUpperInvariant() switch
                                {
                                    "PID" => a.Proc.ProcessId.CompareTo(b.Proc.ProcessId),
                                    "IMAGENAME" => StringComparer.OrdinalIgnoreCase.Compare(a.Proc.ImageName, b.Proc.ImageName),
                                    "PARENTPID" => a.Proc.ParentProcessId.CompareTo(b.Proc.ParentProcessId),
                                    "STATUS" => b.Proc.IsAlive.CompareTo(a.Proc.IsAlive),
                                    _ => a.Proc.StartedAtUtc.CompareTo(b.Proc.StartedAtUtc),
                                };
                                return (cmp == 0 ? a.Proc.ProcessId.CompareTo(b.Proc.ProcessId) : cmp) * dir;
                            });
                        }
                    }

                    int? locateIdx = null;
                    if (!string.IsNullOrWhiteSpace(query.LocateItemKey)
                        && query.LocateItemKey.StartsWith("proc:", StringComparison.OrdinalIgnoreCase))
                    {
                        ReadOnlySpan<char> payload = query.LocateItemKey.AsSpan(5).Trim();
                        int found = -1;
                        if (payload.StartsWith("k:", StringComparison.OrdinalIgnoreCase)
                            && ulong.TryParse(payload[2..], NumberStyles.Integer, CultureInfo.InvariantCulture, out ulong targetStartKey))
                        {
                            found = rows.FindIndex(r => r.Proc.ProcessStartKey == targetStartKey);
                        }
                        else
                        {
                            int colonIdx = payload.IndexOf(':');
                            if (colonIdx > 0
                                && int.TryParse(payload[..colonIdx], NumberStyles.Integer, CultureInfo.InvariantCulture, out int pidWithTicks)
                                && long.TryParse(payload[(colonIdx + 1)..], NumberStyles.Integer, CultureInfo.InvariantCulture, out long ticks))
                            {
                                found = rows.FindIndex(r => r.Proc.ProcessId == pidWithTicks && r.Proc.StartedAtUtc.UtcTicks == ticks);
                            }
                            else if (int.TryParse(payload, NumberStyles.Integer, CultureInfo.InvariantCulture, out int targetPid))
                            {
                                found = rows.FindIndex(r => r.Proc.ProcessId == targetPid);
                            }
                        }

                        if (found >= 0)
                        {
                            locateIdx = found;
                        }
                    }

                    (int page, int totalPages, int skip, int take, int? rowOnPage) = ComputeSlice(rows.Count, query.Page, pageSize, locateIdx);
                    List<TelemetryProcessRecord> slicedProcs = new(take);
                    List<int> slicedDepths = new(take);
                    for (int i = 0; i < take; i++)
                    {
                        slicedProcs.Add(rows[skip + i].Proc);
                        slicedDepths.Add(rows[skip + i].Depth);
                    }

                    return new TelemetryPageResponse(
                        snap.SandboxId,
                        TelemetryPageTab.ProcessTree,
                        page,
                        pageSize,
                        rows.Count,
                        totalPages,
                        snap.LastSequence,
                        rowOnPage,
                        Processes: slicedProcs,
                        ProcessDepths: slicedDepths,
                        ProcessImagePathsByPid: imagePathsByPid,
                        ProcessIconsBase64: query.IncludeIcons ? snap.ProcessIconsBase64 : null);
                }

                case TelemetryPageTab.Artifacts:
                {
                    List<TelemetryArtifactRecord> all = BuildTestArtifacts(snap);
                    List<TelemetryArtifactRecord> rows = [];
                    for (int i = 0; i < all.Count; i++)
                    {
                        TelemetryArtifactRecord a = all[i];
                        bool matchesFilter = filter switch
                        {
                            "Extractable" => a.CanExtract,
                            "DiskDiff" => a.IsFromDiskScan,
                            _ => true,
                        };
                        string procDisplay = InspectorViewModel.FormatSourceProcess(a.ProcessName, a.ProcessId, a.Source);
                        bool matchesQuery = string.IsNullOrEmpty(search)
                            || a.FileName.Contains(search, StringComparison.OrdinalIgnoreCase)
                            || a.NormalizedPath.Contains(search, StringComparison.OrdinalIgnoreCase)
                            || procDisplay.Contains(search, StringComparison.OrdinalIgnoreCase)
                            || (a.Sha256?.Contains(search, StringComparison.OrdinalIgnoreCase) ?? false);
                        bool matchesGroup = EvaluateFilterGroup(a, query.FilterGroup, MatchesArtifactCondition);
                        if (matchesFilter && matchesQuery && matchesGroup)
                        {
                            rows.Add(a);
                        }
                    }

                    int dir = desc ? -1 : 1;
                    rows.Sort((a, b) =>
                    {
                        int cmp = (sortCol ?? "NAME").ToUpperInvariant() switch
                        {
                            "PATH" => StringComparer.OrdinalIgnoreCase.Compare(a.NormalizedPath, b.NormalizedPath),
                            "PROCESS" => StringComparer.OrdinalIgnoreCase.Compare(
                                InspectorViewModel.FormatSourceProcess(a.ProcessName, a.ProcessId, a.Source),
                                InspectorViewModel.FormatSourceProcess(b.ProcessName, b.ProcessId, b.Source)),
                            "SIZE" => a.SizeBytes.CompareTo(b.SizeBytes),
                            "LASTWRITE" => a.LastWriteUtc.CompareTo(b.LastWriteUtc),
                            "ACTION" => a.CanExtract.CompareTo(b.CanExtract),
                            _ => StringComparer.OrdinalIgnoreCase.Compare(a.FileName, b.FileName),
                        };
                        if (cmp == 0)
                        {
                            cmp = StringComparer.OrdinalIgnoreCase.Compare(a.FileName, b.FileName);
                        }

                        return cmp * dir;
                    });

                    int? locateIdx = null;
                    if (!string.IsNullOrWhiteSpace(query.LocateItemKey))
                    {
                        int found = rows.FindIndex(r => string.Equals(r.ItemKey, query.LocateItemKey, StringComparison.Ordinal));
                        if (found >= 0)
                        {
                            locateIdx = found;
                        }
                    }

                    (int page, int totalPages, int skip, int take, int? rowOnPage) = ComputeSlice(rows.Count, query.Page, pageSize, locateIdx);
                    return new TelemetryPageResponse(
                        snap.SandboxId,
                        TelemetryPageTab.Artifacts,
                        page,
                        pageSize,
                        rows.Count,
                        totalPages,
                        snap.LastSequence,
                        rowOnPage,
                        Artifacts: rows.GetRange(skip, take),
                        ProcessImagePathsByPid: imagePathsByPid);
                }

                case TelemetryPageTab.Files:
                {
                    List<TelemetryFileEvent> rows = [];
                    for (int i = 0; i < snap.Files.Count; i++)
                    {
                        TelemetryFileEvent ev = snap.Files[i];
                        bool matchesFilter = filter switch
                        {
                            "Created" => string.Equals(ev.Action, "Created", StringComparison.OrdinalIgnoreCase),
                            "Modified" => string.Equals(ev.Action, "Modified", StringComparison.OrdinalIgnoreCase),
                            "Deleted" => string.Equals(ev.Action, "Deleted", StringComparison.OrdinalIgnoreCase),
                            "Extractable" => ev.CanExtract,
                            _ => true,
                        };
                        string procDisplay = InspectorViewModel.FormatSourceProcess(ev.ProcessName, ev.ProcessId, ev.Source);
                        bool matchesQuery = string.IsNullOrEmpty(search)
                            || ev.Path.Contains(search, StringComparison.OrdinalIgnoreCase)
                            || ev.Action.Contains(search, StringComparison.OrdinalIgnoreCase)
                            || InspectorViewModel.FormatFileAction(ev.Action).Contains(search, StringComparison.OrdinalIgnoreCase)
                            || procDisplay.Contains(search, StringComparison.OrdinalIgnoreCase)
                            || (ev.Sha256?.Contains(search, StringComparison.OrdinalIgnoreCase) ?? false);
                        bool matchesGroup = EvaluateFilterGroup(ev, query.FilterGroup, MatchesFileCondition);
                        if (matchesFilter && matchesQuery && matchesGroup)
                        {
                            rows.Add(ev);
                        }
                    }

                    int dir = desc ? -1 : 1;
                    rows.Sort((a, b) =>
                    {
                        int cmp = (sortCol ?? "SEQUENCE").ToUpperInvariant() switch
                        {
                            "TIMESTAMP" => a.TimestampUtc.CompareTo(b.TimestampUtc),
                            "ACTION" => StringComparer.OrdinalIgnoreCase.Compare(a.Action, b.Action),
                            "PATH" => StringComparer.OrdinalIgnoreCase.Compare(a.Path, b.Path),
                            "PROCESS" => StringComparer.OrdinalIgnoreCase.Compare(
                                InspectorViewModel.FormatSourceProcess(a.ProcessName, a.ProcessId, a.Source),
                                InspectorViewModel.FormatSourceProcess(b.ProcessName, b.ProcessId, b.Source)),
                            "SIZE" => a.SizeBytes.CompareTo(b.SizeBytes),
                            _ => a.Sequence.CompareTo(b.Sequence),
                        };
                        return (cmp == 0 ? a.Sequence.CompareTo(b.Sequence) : cmp) * dir;
                    });

                    int? locateIdx = null;
                    if (!string.IsNullOrWhiteSpace(query.LocateItemKey)
                        && query.LocateItemKey.StartsWith("file:", StringComparison.Ordinal)
                        && long.TryParse(query.LocateItemKey.AsSpan(5), NumberStyles.Integer, CultureInfo.InvariantCulture, out long targetSeq))
                    {
                        int found = rows.FindIndex(r => r.Sequence == targetSeq);
                        if (found >= 0)
                        {
                            locateIdx = found;
                        }
                    }

                    (int page, int totalPages, int skip, int take, int? rowOnPage) = ComputeSlice(rows.Count, query.Page, pageSize, locateIdx);
                    return new TelemetryPageResponse(
                        snap.SandboxId,
                        TelemetryPageTab.Files,
                        page,
                        pageSize,
                        rows.Count,
                        totalPages,
                        snap.LastSequence,
                        rowOnPage,
                        Files: rows.GetRange(skip, take),
                        ProcessImagePathsByPid: imagePathsByPid);
                }

                case TelemetryPageTab.Registry:
                {
                    List<TelemetryRegistryEvent> rows = [];
                    for (int i = 0; i < snap.Registry.Count; i++)
                    {
                        TelemetryRegistryEvent ev = snap.Registry[i];
                        bool matchesFilter = filter switch
                        {
                            "Persistence" => ev.IsPersistence,
                            "SetValue" => string.Equals(ev.Action, "SetValue", StringComparison.OrdinalIgnoreCase),
                            "CreateKey" => string.Equals(ev.Action, "CreateKey", StringComparison.OrdinalIgnoreCase),
                            "Delete" => ev.Action.Contains("Delete", StringComparison.OrdinalIgnoreCase),
                            _ => true,
                        };
                        string procDisplay = InspectorViewModel.FormatSourceProcess(ev.ProcessName, ev.ProcessId, ev.Source);
                        bool matchesQuery = string.IsNullOrEmpty(search)
                            || ev.KeyPath.Contains(search, StringComparison.OrdinalIgnoreCase)
                            || ev.Action.Contains(search, StringComparison.OrdinalIgnoreCase)
                            || (ev.ValueName?.Contains(search, StringComparison.OrdinalIgnoreCase) ?? false)
                            || (ev.ValueData?.Contains(search, StringComparison.OrdinalIgnoreCase) ?? false)
                            || procDisplay.Contains(search, StringComparison.OrdinalIgnoreCase);
                        bool matchesGroup = EvaluateFilterGroup(ev, query.FilterGroup, MatchesRegistryCondition);
                        if (matchesFilter && matchesQuery && matchesGroup)
                        {
                            rows.Add(ev);
                        }
                    }

                    int dir = desc ? -1 : 1;
                    rows.Sort((a, b) =>
                    {
                        int cmp = (sortCol ?? "SEQUENCE").ToUpperInvariant() switch
                        {
                            "TIMESTAMP" => a.TimestampUtc.CompareTo(b.TimestampUtc),
                            "ACTION" => StringComparer.OrdinalIgnoreCase.Compare(a.Action, b.Action),
                            "KEYPATH" => StringComparer.OrdinalIgnoreCase.Compare(a.KeyPath, b.KeyPath),
                            "PROCESS" => StringComparer.OrdinalIgnoreCase.Compare(
                                InspectorViewModel.FormatSourceProcess(a.ProcessName, a.ProcessId, a.Source),
                                InspectorViewModel.FormatSourceProcess(b.ProcessName, b.ProcessId, b.Source)),
                            _ => a.Sequence.CompareTo(b.Sequence),
                        };
                        return (cmp == 0 ? a.Sequence.CompareTo(b.Sequence) : cmp) * dir;
                    });

                    int? locateIdx = null;
                    if (!string.IsNullOrWhiteSpace(query.LocateItemKey)
                        && query.LocateItemKey.StartsWith("reg:", StringComparison.Ordinal)
                        && long.TryParse(query.LocateItemKey.AsSpan(4), NumberStyles.Integer, CultureInfo.InvariantCulture, out long targetSeq))
                    {
                        int found = rows.FindIndex(r => r.Sequence == targetSeq);
                        if (found >= 0)
                        {
                            locateIdx = found;
                        }
                    }

                    (int page, int totalPages, int skip, int take, int? rowOnPage) = ComputeSlice(rows.Count, query.Page, pageSize, locateIdx);
                    return new TelemetryPageResponse(
                        snap.SandboxId,
                        TelemetryPageTab.Registry,
                        page,
                        pageSize,
                        rows.Count,
                        totalPages,
                        snap.LastSequence,
                        rowOnPage,
                        Registry: rows.GetRange(skip, take),
                        ProcessImagePathsByPid: imagePathsByPid);
                }

                default:
                {
                    List<TelemetryNetworkEvent> rows = [];
                    for (int i = 0; i < snap.Network.Count; i++)
                    {
                        TelemetryNetworkEvent ev = snap.Network[i];
                        bool matchesFilter = filter switch
                        {
                            "Blocked" => ev.IsBlocked,
                            "Allowed" => !ev.IsBlocked,
                            "TCP" => string.Equals(ev.Protocol, "TCP", StringComparison.OrdinalIgnoreCase),
                            "UDP" => string.Equals(ev.Protocol, "UDP", StringComparison.OrdinalIgnoreCase),
                            "DNS" => string.Equals(ev.Protocol, "DNS", StringComparison.OrdinalIgnoreCase),
                            _ => true,
                        };
                        string procDisplay = InspectorViewModel.FormatSourceProcess(ev.ProcessName, ev.ProcessId, ev.Source);
                        bool matchesQuery = string.IsNullOrEmpty(search)
                            || ev.RemoteEndpoint.Contains(search, StringComparison.OrdinalIgnoreCase)
                            || (ev.DomainName?.Contains(search, StringComparison.OrdinalIgnoreCase) ?? false)
                            || ev.Protocol.Contains(search, StringComparison.OrdinalIgnoreCase)
                            || ev.RemotePort.ToString(CultureInfo.InvariantCulture).Contains(search, StringComparison.OrdinalIgnoreCase)
                            || procDisplay.Contains(search, StringComparison.OrdinalIgnoreCase);
                        bool matchesGroup = EvaluateFilterGroup(ev, query.FilterGroup, MatchesNetworkCondition);
                        if (matchesFilter && matchesQuery && matchesGroup)
                        {
                            rows.Add(ev);
                        }
                    }

                    int dir = desc ? -1 : 1;
                    rows.Sort((a, b) =>
                    {
                        int cmp = (sortCol ?? "SEQUENCE").ToUpperInvariant() switch
                        {
                            "TIMESTAMP" => a.TimestampUtc.CompareTo(b.TimestampUtc),
                            "PROTOCOL" => StringComparer.OrdinalIgnoreCase.Compare(a.Protocol, b.Protocol),
                            "DESTINATION" => StringComparer.OrdinalIgnoreCase.Compare(
                                InspectorViewModel.FormatNetworkDestination(a),
                                InspectorViewModel.FormatNetworkDestination(b)),
                            "PROCESS" => StringComparer.OrdinalIgnoreCase.Compare(
                                InspectorViewModel.FormatSourceProcess(a.ProcessName, a.ProcessId, a.Source),
                                InspectorViewModel.FormatSourceProcess(b.ProcessName, b.ProcessId, b.Source)),
                            "STATUS" => a.IsBlocked.CompareTo(b.IsBlocked),
                            _ => a.Sequence.CompareTo(b.Sequence),
                        };
                        return (cmp == 0 ? a.Sequence.CompareTo(b.Sequence) : cmp) * dir;
                    });

                    int? locateIdx = null;
                    if (!string.IsNullOrWhiteSpace(query.LocateItemKey)
                        && query.LocateItemKey.StartsWith("net:", StringComparison.Ordinal)
                        && long.TryParse(query.LocateItemKey.AsSpan(4), NumberStyles.Integer, CultureInfo.InvariantCulture, out long targetSeq))
                    {
                        int found = rows.FindIndex(r => r.Sequence == targetSeq);
                        if (found >= 0)
                        {
                            locateIdx = found;
                        }
                    }

                    (int page, int totalPages, int skip, int take, int? rowOnPage) = ComputeSlice(rows.Count, query.Page, pageSize, locateIdx);
                    return new TelemetryPageResponse(
                        snap.SandboxId,
                        TelemetryPageTab.Network,
                        page,
                        pageSize,
                        rows.Count,
                        totalPages,
                        snap.LastSequence,
                        rowOnPage,
                        Network: rows.GetRange(skip, take),
                        ProcessImagePathsByPid: imagePathsByPid);
                }
            }
        }

        private static bool HasActiveFilterGroup(TelemetryFilterGroup? group)
        {
            if (group?.Conditions is null || group.Conditions.Count == 0)
            {
                return false;
            }

            for (int i = 0; i < group.Conditions.Count; i++)
            {
                TelemetryFilterCondition? c = group.Conditions[i];
                if (c is not null && !string.IsNullOrWhiteSpace(c.Field) && !string.IsNullOrWhiteSpace(c.Value))
                {
                    return true;
                }
            }

            return false;
        }

        private static bool EvaluateFilterGroup<TRow>(
            TRow row,
            TelemetryFilterGroup? group,
            Func<TRow, string, TelemetryFilterOperator, string, bool> predicate)
        {
            if (group?.Conditions is null || group.Conditions.Count == 0)
            {
                return true;
            }

            bool isOr = group.Logic == TelemetryFilterLogic.Or;
            bool sawCondition = false;

            for (int i = 0; i < group.Conditions.Count; i++)
            {
                TelemetryFilterCondition? c = group.Conditions[i];
                if (c is null)
                {
                    continue;
                }

                string field = c.Field?.Trim() ?? string.Empty;
                string value = c.Value?.Trim() ?? string.Empty;
                if (field.Length == 0 || value.Length == 0)
                {
                    continue;
                }

                sawCondition = true;
                bool matched = predicate(row, field, c.Operator, value);
                if (isOr && matched)
                {
                    return true;
                }

                if (!isOr && !matched)
                {
                    return false;
                }
            }

            return !sawCondition || !isOr;
        }

        private static bool MatchesProcessCondition(TelemetryProcessRecord p, string field, TelemetryFilterOperator op, string value)
        {
            return field.ToLowerInvariant() switch
            {
                "pid" => EvaluateNumericFilter(p.ProcessId, op, value, isByteSize: false),
                "ppid" => EvaluateNumericFilter(p.ParentProcessId, op, value, isByteSize: false),
                "name" or "imagename" => EvaluateTextFilter(p.ImageName, op, value),
                "path" or "imagepath" => EvaluateTextFilter(p.ImagePath, op, value),
                "commandline" => EvaluateTextFilter(p.CommandLine, op, value),
                "status" => EvaluateBoolEnumFilter(p.IsAlive, FilterBoolDomain.ProcessStatus, op, value),
                "method" or "creationmethod" => EvaluateTextFilter(p.CreationMethod, op, value),
                _ => false,
            };
        }

        private static bool MatchesArtifactCondition(TelemetryArtifactRecord a, string field, TelemetryFilterOperator op, string value)
        {
            return field.ToLowerInvariant() switch
            {
                "name" or "filename" => EvaluateTextFilter(a.FileName, op, value),
                "path" => EvaluateTextFilter(a.NormalizedPath, op, value),
                "process" => EvaluateTextFilter(a.ProcessName, op, value),
                "pid" => EvaluateNumericFilter(a.ProcessId, op, value, isByteSize: false),
                "size" => EvaluateNumericFilter(a.SizeBytes, op, value, isByteSize: true),
                "action" => EvaluateTextFilter(a.InitialAction, op, value),
                "source" => EvaluateBoolEnumFilter(a.IsFromDiskScan, FilterBoolDomain.ArtifactSource, op, value),
                "extractable" => EvaluateBoolEnumFilter(a.CanExtract, FilterBoolDomain.BooleanFlag, op, value),
                _ => false,
            };
        }

        private static bool MatchesFileCondition(TelemetryFileEvent ev, string field, TelemetryFilterOperator op, string value)
        {
            return field.ToLowerInvariant() switch
            {
                "seq" or "sequence" => EvaluateNumericFilter(ev.Sequence, op, value, isByteSize: false),
                "action" => EvaluateTextFilter(ev.Action, op, value),
                "path" => EvaluateTextFilter(ev.Path, op, value),
                "process" => EvaluateTextFilter(ev.ProcessName, op, value),
                "pid" => EvaluateNumericFilter(ev.ProcessId, op, value, isByteSize: false),
                "size" => EvaluateNumericFilter(ev.SizeBytes, op, value, isByteSize: true),
                "extractable" => EvaluateBoolEnumFilter(ev.CanExtract, FilterBoolDomain.BooleanFlag, op, value),
                _ => false,
            };
        }

        private static bool MatchesRegistryCondition(TelemetryRegistryEvent ev, string field, TelemetryFilterOperator op, string value)
        {
            return field.ToLowerInvariant() switch
            {
                "seq" or "sequence" => EvaluateNumericFilter(ev.Sequence, op, value, isByteSize: false),
                "action" => EvaluateTextFilter(ev.Action, op, value),
                "key" or "keypath" => EvaluateTextFilter(ev.KeyPath, op, value),
                "valuename" => EvaluateTextFilter(ev.ValueName, op, value),
                "valuedata" => EvaluateTextFilter(ev.ValueData, op, value),
                "process" => EvaluateTextFilter(ev.ProcessName, op, value),
                "pid" => EvaluateNumericFilter(ev.ProcessId, op, value, isByteSize: false),
                "persistence" => EvaluateBoolEnumFilter(ev.IsPersistence, FilterBoolDomain.PersistenceFlag, op, value),
                _ => false,
            };
        }

        private static bool MatchesNetworkCondition(TelemetryNetworkEvent ev, string field, TelemetryFilterOperator op, string value)
        {
            return field.ToLowerInvariant() switch
            {
                "seq" or "sequence" => EvaluateNumericFilter(ev.Sequence, op, value, isByteSize: false),
                "protocol" => EvaluateTextFilter(ev.Protocol, op, value),
                "destination" or "endpoint" => EvaluateNetworkDestinationFilter(ev, op, value),
                "port" => EvaluateNumericFilter(ev.RemotePort, op, value, isByteSize: false),
                "process" => EvaluateTextFilter(ev.ProcessName, op, value),
                "pid" => EvaluateNumericFilter(ev.ProcessId, op, value, isByteSize: false),
                "status" => EvaluateBoolEnumFilter(ev.IsBlocked, FilterBoolDomain.NetworkStatus, op, value),
                _ => false,
            };
        }

        private static bool EvaluateTextFilter(string? raw, TelemetryFilterOperator op, string value)
        {
            string text = raw ?? string.Empty;
            return op switch
            {
                TelemetryFilterOperator.Equals => string.Equals(text, value, StringComparison.OrdinalIgnoreCase),
                TelemetryFilterOperator.NotEquals => !string.Equals(text, value, StringComparison.OrdinalIgnoreCase),
                TelemetryFilterOperator.Contains => text.Contains(value, StringComparison.OrdinalIgnoreCase),
                TelemetryFilterOperator.NotContains => !text.Contains(value, StringComparison.OrdinalIgnoreCase),
                TelemetryFilterOperator.StartsWith => text.StartsWith(value, StringComparison.OrdinalIgnoreCase),
                TelemetryFilterOperator.GreaterThan => StringComparer.OrdinalIgnoreCase.Compare(text, value) > 0,
                TelemetryFilterOperator.LessThan => StringComparer.OrdinalIgnoreCase.Compare(text, value) < 0,
                _ => false,
            };
        }

        private static bool EvaluateNetworkDestinationFilter(TelemetryNetworkEvent ev, TelemetryFilterOperator op, string value)
        {
            string domain = ev.DomainName ?? string.Empty;
            string endpoint = ev.RemoteEndpoint ?? string.Empty;
            string combined = $"{domain} {endpoint}".Trim();
            return op switch
            {
                TelemetryFilterOperator.Equals =>
                    string.Equals(domain, value, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(endpoint, value, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(combined, value, StringComparison.OrdinalIgnoreCase),
                TelemetryFilterOperator.NotEquals =>
                    !string.Equals(domain, value, StringComparison.OrdinalIgnoreCase)
                    && !string.Equals(endpoint, value, StringComparison.OrdinalIgnoreCase)
                    && !string.Equals(combined, value, StringComparison.OrdinalIgnoreCase),
                TelemetryFilterOperator.Contains => combined.Contains(value, StringComparison.OrdinalIgnoreCase),
                TelemetryFilterOperator.NotContains => !combined.Contains(value, StringComparison.OrdinalIgnoreCase),
                TelemetryFilterOperator.StartsWith =>
                    domain.StartsWith(value, StringComparison.OrdinalIgnoreCase)
                    || endpoint.StartsWith(value, StringComparison.OrdinalIgnoreCase),
                TelemetryFilterOperator.GreaterThan => StringComparer.OrdinalIgnoreCase.Compare(combined, value) > 0,
                TelemetryFilterOperator.LessThan => StringComparer.OrdinalIgnoreCase.Compare(combined, value) < 0,
                _ => false,
            };
        }

        private static bool EvaluateNumericFilter(long actual, TelemetryFilterOperator op, string value, bool isByteSize)
        {
            if (op is TelemetryFilterOperator.Contains or TelemetryFilterOperator.NotContains or TelemetryFilterOperator.StartsWith)
            {
                string actualText = actual.ToString(CultureInfo.InvariantCulture);
                return op switch
                {
                    TelemetryFilterOperator.Contains => actualText.Contains(value, StringComparison.Ordinal),
                    TelemetryFilterOperator.NotContains => !actualText.Contains(value, StringComparison.Ordinal),
                    TelemetryFilterOperator.StartsWith => actualText.StartsWith(value, StringComparison.Ordinal),
                    _ => false,
                };
            }

            bool parsed = isByteSize
                ? TryParseFilterByteSize(value, out long target)
                : long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out target);

            if (!parsed)
            {
                return op == TelemetryFilterOperator.NotEquals;
            }

            return op switch
            {
                TelemetryFilterOperator.Equals => actual == target,
                TelemetryFilterOperator.NotEquals => actual != target,
                TelemetryFilterOperator.GreaterThan => actual > target,
                TelemetryFilterOperator.LessThan => actual < target,
                _ => false,
            };
        }

        private static bool TryParseFilterByteSize(string rawValue, out long bytes)
        {
            bytes = 0;
            if (string.IsNullOrWhiteSpace(rawValue))
            {
                return false;
            }

            string trimmed = rawValue.Trim();
            if (long.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out long exactBytes))
            {
                bytes = exactBytes;
                return true;
            }

            double multiplier = 1.0;
            ReadOnlySpan<char> numericSpan = trimmed.AsSpan();
            if (trimmed.EndsWith("GB", StringComparison.OrdinalIgnoreCase))
            {
                multiplier = 1024.0 * 1024.0 * 1024.0;
                numericSpan = numericSpan[..^2].Trim();
            }
            else if (trimmed.EndsWith("MB", StringComparison.OrdinalIgnoreCase))
            {
                multiplier = 1024.0 * 1024.0;
                numericSpan = numericSpan[..^2].Trim();
            }
            else if (trimmed.EndsWith("KB", StringComparison.OrdinalIgnoreCase))
            {
                multiplier = 1024.0;
                numericSpan = numericSpan[..^2].Trim();
            }
            else if (trimmed.EndsWith("B", StringComparison.OrdinalIgnoreCase))
            {
                numericSpan = numericSpan[..^1].Trim();
            }
            else if (trimmed.EndsWith("G", StringComparison.OrdinalIgnoreCase))
            {
                multiplier = 1024.0 * 1024.0 * 1024.0;
                numericSpan = numericSpan[..^1].Trim();
            }
            else if (trimmed.EndsWith("M", StringComparison.OrdinalIgnoreCase))
            {
                multiplier = 1024.0 * 1024.0;
                numericSpan = numericSpan[..^1].Trim();
            }
            else if (trimmed.EndsWith("K", StringComparison.OrdinalIgnoreCase))
            {
                multiplier = 1024.0;
                numericSpan = numericSpan[..^1].Trim();
            }

            if (numericSpan.IsEmpty
                || !double.TryParse(numericSpan, NumberStyles.Float, CultureInfo.InvariantCulture, out double parsed)
                || !double.IsFinite(parsed))
            {
                return false;
            }

            double scaled = Math.Round(parsed * multiplier, MidpointRounding.AwayFromZero);
            if (scaled < long.MinValue || scaled > long.MaxValue)
            {
                return false;
            }

            bytes = (long)scaled;
            return true;
        }

        private static bool EvaluateBoolEnumFilter(bool actualFlag, FilterBoolDomain domain, TelemetryFilterOperator op, string value)
        {
            if (!TryParseBoolDomain(domain, value, out int target))
            {
                return op is TelemetryFilterOperator.NotEquals or TelemetryFilterOperator.NotContains;
            }

            int actual = actualFlag ? 1 : 0;
            return op switch
            {
                TelemetryFilterOperator.Equals
                    or TelemetryFilterOperator.Contains
                    or TelemetryFilterOperator.StartsWith => actual == target,
                TelemetryFilterOperator.NotEquals
                    or TelemetryFilterOperator.NotContains => actual != target,
                TelemetryFilterOperator.GreaterThan => actual > target,
                TelemetryFilterOperator.LessThan => actual < target,
                _ => false,
            };
        }

        private static bool TryParseBoolDomain(FilterBoolDomain domain, string rawValue, out int intValue)
        {
            intValue = 0;
            string normalized = rawValue.Trim().ToLowerInvariant();
            if (normalized.Length == 0)
            {
                return false;
            }

            switch (domain)
            {
                case FilterBoolDomain.ProcessStatus:
                    if (normalized is "alive" or "running" or "active" or "true" or "1")
                    {
                        intValue = 1;
                        return true;
                    }

                    if (normalized is "exited" or "stopped" or "terminated" or "dead" or "false" or "0")
                    {
                        intValue = 0;
                        return true;
                    }

                    return false;

                case FilterBoolDomain.ArtifactSource:
                    if (normalized is "diskdiff" or "diskscan" or "disk scan" or "offline" or "true" or "1")
                    {
                        intValue = 1;
                        return true;
                    }

                    if (normalized is "live" or "livekernel" or "realtime" or "false" or "0")
                    {
                        intValue = 0;
                        return true;
                    }

                    return false;

                case FilterBoolDomain.BooleanFlag:
                    if (normalized is "true" or "1" or "yes" or "extractable")
                    {
                        intValue = 1;
                        return true;
                    }

                    if (normalized is "false" or "0" or "no")
                    {
                        intValue = 0;
                        return true;
                    }

                    return false;

                case FilterBoolDomain.PersistenceFlag:
                    if (normalized is "true" or "1" or "yes" or "persistence" or "autorun")
                    {
                        intValue = 1;
                        return true;
                    }

                    if (normalized is "false" or "0" or "no")
                    {
                        intValue = 0;
                        return true;
                    }

                    return false;

                case FilterBoolDomain.NetworkStatus:
                    if (normalized is "blocked" or "denied" or "drop" or "dropped" or "true" or "1")
                    {
                        intValue = 1;
                        return true;
                    }

                    if (normalized is "allowed" or "permitted" or "pass" or "false" or "0")
                    {
                        intValue = 0;
                        return true;
                    }

                    return false;

                default:
                    return false;
            }
        }

        private static (int Page, int TotalPages, int Skip, int Take, int? RowOnPage) ComputeSlice(
            int totalCount,
            int requestedPage,
            int pageSize,
            int? locatedGlobalIndex)
        {
            int totalPages = Math.Max(1, (totalCount + pageSize - 1) / pageSize);
            int page = locatedGlobalIndex.HasValue
                ? (locatedGlobalIndex.Value / pageSize) + 1
                : Math.Clamp(requestedPage, 1, totalPages);
            int skip = (page - 1) * pageSize;
            int take = Math.Min(pageSize, Math.Max(0, totalCount - skip));
            int? rowOnPage = locatedGlobalIndex.HasValue ? locatedGlobalIndex.Value % pageSize : null;
            return (page, totalPages, skip, take, rowOnPage);
        }

        private static List<(TelemetryProcessRecord Proc, int Depth)> BuildIndentedProcesses(IReadOnlyList<TelemetryProcessRecord> processes)
        {
            Dictionary<string, TelemetryProcessRecord> byKey = new(processes.Count, StringComparer.Ordinal);
            Dictionary<ulong, string> keyByStartKey = new(processes.Count);
            Dictionary<int, string> keyByPid = new(processes.Count);
            for (int i = 0; i < processes.Count; i++)
            {
                TelemetryProcessRecord p = processes[i];
                string key = InspectorViewModel.GetProcessItemKey(p);
                byKey[key] = p;
                if (p.ProcessStartKey != 0)
                {
                    keyByStartKey[p.ProcessStartKey] = key;
                }

                if (p.ProcessId > 0)
                {
                    keyByPid[p.ProcessId] = key;
                }
            }

            Dictionary<string, List<TelemetryProcessRecord>> children = new(StringComparer.Ordinal);
            List<TelemetryProcessRecord> roots = [];

            for (int i = 0; i < processes.Count; i++)
            {
                TelemetryProcessRecord p = processes[i];
                string selfKey = InspectorViewModel.GetProcessItemKey(p);
                string? parentKey = null;
                if (p.ParentProcessStartKey != 0
                    && p.ParentProcessStartKey != p.ProcessStartKey
                    && keyByStartKey.TryGetValue(p.ParentProcessStartKey, out string? pskParent))
                {
                    parentKey = pskParent;
                }
                else if (p.ParentProcessId > 0
                    && p.ParentProcessId != p.ProcessId
                    && keyByPid.TryGetValue(p.ParentProcessId, out string? pidParent))
                {
                    parentKey = pidParent;
                }

                if (parentKey is not null
                    && !string.Equals(parentKey, selfKey, StringComparison.Ordinal)
                    && byKey.ContainsKey(parentKey))
                {
                    if (!children.TryGetValue(parentKey, out List<TelemetryProcessRecord>? kids))
                    {
                        kids = [];
                        children[parentKey] = kids;
                    }

                    kids.Add(p);
                }
                else
                {
                    roots.Add(p);
                }
            }

            static int Cmp(TelemetryProcessRecord a, TelemetryProcessRecord b)
            {
                int r = b.IsTrackedRoot.CompareTo(a.IsTrackedRoot);
                if (r != 0)
                {
                    return r;
                }

                int t = a.StartedAtUtc.CompareTo(b.StartedAtUtc);
                return t != 0 ? t : a.ProcessId.CompareTo(b.ProcessId);
            }

            roots.Sort(Cmp);
            foreach (List<TelemetryProcessRecord> kids in children.Values)
            {
                kids.Sort(Cmp);
            }

            List<(TelemetryProcessRecord, int)> result = new(processes.Count);
            HashSet<string> visited = new(StringComparer.Ordinal);
            void Visit(TelemetryProcessRecord node, int depth)
            {
                string key = InspectorViewModel.GetProcessItemKey(node);
                if (!visited.Add(key))
                {
                    return;
                }

                result.Add((node, depth));
                if (children.TryGetValue(key, out List<TelemetryProcessRecord>? kids))
                {
                    for (int i = 0; i < kids.Count; i++)
                    {
                        Visit(kids[i], depth + 1);
                    }
                }
            }

            for (int i = 0; i < roots.Count; i++)
            {
                Visit(roots[i], 0);
            }

            return result;
        }

        private static List<TelemetryArtifactRecord> BuildTestArtifacts(SandboxTelemetrySnapshot snap)
        {
            Dictionary<string, TelemetryArtifactRecord> byPath = new(StringComparer.OrdinalIgnoreCase);
            List<TelemetryFileEvent> ordered = [.. snap.Files];
            ordered.Sort(static (a, b) => a.Sequence.CompareTo(b.Sequence));

            for (int i = 0; i < ordered.Count; i++)
            {
                TelemetryFileEvent ev = ordered[i];
                if (string.IsNullOrWhiteSpace(ev.Path) || ev.Path.Length < 4 || ev.Path[1] != ':')
                {
                    continue;
                }

                string normalized = char.ToUpperInvariant(ev.Path[0]) + ev.Path[1..].Trim().Replace('/', '\\');
                string action = ev.Action.Trim().ToUpperInvariant();
                if (action is "DELETED" or "DELETE")
                {
                    byPath.Remove(normalized);
                    continue;
                }

                if (action is not ("CREATED" or "CREATE" or "MODIFIED" or "MODIFY" or "WRITE" or "RENAMED" or "RENAME"))
                {
                    continue;
                }

                bool genericDiskDiff = ev.Source == TelemetrySource.DiskDiff && ev.ProcessId <= 0;
                string? incomingProc = genericDiskDiff && string.Equals(ev.ProcessName, "DiskDiff", StringComparison.OrdinalIgnoreCase)
                    ? null
                    : ev.ProcessName;

                if (byPath.TryGetValue(normalized, out TelemetryArtifactRecord? existing))
                {
                    bool hasAttr = existing.ProcessId > 0 || !string.IsNullOrWhiteSpace(existing.ProcessName);
                    string? nextProcName = (!genericDiskDiff || !hasAttr) && (!string.IsNullOrWhiteSpace(incomingProc) || ev.ProcessId > 0)
                        ? incomingProc
                        : existing.ProcessName;
                    int nextProcId = (!genericDiskDiff || !hasAttr) && (!string.IsNullOrWhiteSpace(incomingProc) || ev.ProcessId > 0)
                        ? ev.ProcessId
                        : existing.ProcessId;
                    string? nextSha = !string.IsNullOrWhiteSpace(ev.Sha256)
                        ? ev.Sha256
                        : (ev.Source != TelemetrySource.DiskDiff && action is "MODIFIED" or "MODIFY" or "WRITE" or "CREATED" or "CREATE"
                            ? null
                            : existing.Sha256);

                    byPath[normalized] = existing with
                    {
                        LatestSequence = Math.Max(existing.LatestSequence, ev.Sequence),
                        LastWriteUtc = ev.TimestampUtc >= existing.LastWriteUtc ? ev.TimestampUtc : existing.LastWriteUtc,
                        SizeBytes = ev.SizeBytes > 0 ? ev.SizeBytes : existing.SizeBytes,
                        Sha256 = nextSha,
                        ProcessName = nextProcName,
                        ProcessId = nextProcId,
                        CanExtract = existing.CanExtract || ev.CanExtract,
                        Source = ev.Source,
                        IsFromDiskScan = existing.IsFromDiskScan || ev.Source == TelemetrySource.DiskDiff,
                    };
                }
                else
                {
                    string fileName = Path.GetFileName(normalized);
                    if (string.IsNullOrWhiteSpace(fileName))
                    {
                        continue;
                    }

                    string initialAction = action switch
                    {
                        "CREATED" or "CREATE" => "Created",
                        "RENAMED" or "RENAME" => "Renamed",
                        _ => "Modified",
                    };
                    byPath[normalized] = new TelemetryArtifactRecord(
                        ItemKey: $"artifact:{normalized.ToUpperInvariant()}",
                        FileName: fileName,
                        NormalizedPath: normalized,
                        InitialAction: initialAction,
                        FirstSequence: ev.Sequence,
                        LatestSequence: ev.Sequence,
                        LastWriteUtc: ev.TimestampUtc,
                        SizeBytes: ev.SizeBytes,
                        Sha256: string.IsNullOrWhiteSpace(ev.Sha256) ? null : ev.Sha256,
                        ProcessName: incomingProc,
                        ProcessId: ev.ProcessId,
                        CanExtract: ev.CanExtract,
                        Source: ev.Source,
                        IsFromDiskScan: ev.Source == TelemetrySource.DiskDiff);
                }
            }

            if (snap.OfflineArtifacts is { Count: > 0 } offline)
            {
                for (int i = 0; i < offline.Count; i++)
                {
                    TelemetryArtifactRecord art = offline[i];
                    if (!byPath.ContainsKey(art.NormalizedPath))
                    {
                        byPath[art.NormalizedPath] = art;
                    }
                }
            }

            return [.. byPath.Values];
        }

        private IpcResponse HandleRunOfflineDiskScan(IpcRequest request)
        {
            string sandboxId = request.SandboxId ?? string.Empty;
            DateTimeOffset now = DateTimeOffset.UtcNow;
            SandboxTelemetrySnapshot baseSnapshot = ResolveSnapshot(sandboxId);

            long nextSeq = baseSnapshot.LastSequence + 1;
            const string droppedPath = @"C:\Users\admin\AppData\Roaming\OfflineDrop\dropped_agent.bin";
            List<TelemetryArtifactRecord> offlineArtifacts =
            [
                .. (baseSnapshot.OfflineArtifacts ?? []),
                new TelemetryArtifactRecord(
                    ItemKey: $"artifact:{droppedPath.ToUpperInvariant()}",
                    FileName: "dropped_agent.bin",
                    NormalizedPath: droppedPath,
                    InitialAction: "Created",
                    FirstSequence: 0,
                    LatestSequence: 0,
                    LastWriteUtc: now,
                    SizeBytes: 65536,
                    Sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                    ProcessName: null,
                    ProcessId: 0,
                    CanExtract: true,
                    Source: TelemetrySource.DiskDiff,
                    IsFromDiskScan: true),
            ];

            SandboxTelemetrySnapshot updated = baseSnapshot with
            {
                HasOfflineScan = true,
                LastOfflineScanUtc = now,
                OfflineArtifacts = offlineArtifacts,
                LastSequence = nextSeq,
            };
            _telemetryBySandboxId[sandboxId] = updated;
            return new IpcResponse(
                request.RequestId,
                Success: true,
                Telemetry: updated,
                TelemetrySummary: BuildSummary(updated));
        }

        private IpcResponse HandleBuildBaseImage(IpcRequest request)
        {
            BuildProgressInfo progress = BuildProgressSequence.Count > 0
                ? BuildProgressSequence.Dequeue()
                : new BuildProgressInfo(
                    OperationId: "op-build-1",
                    Stage: "Base image is ready",
                    PercentComplete: 100,
                    IsCompleted: true,
                    StageKey: "BuildStep.BaseImageReady");

            BaseImageRecord? builtImage = null;
            if (progress.IsCompleted && string.IsNullOrWhiteSpace(progress.ErrorMessage))
            {
                builtImage = AppendBuiltBaseImage(request.BuildBaseImage!.Name);
            }

            return new IpcResponse(
                request.RequestId,
                Success: true,
                BuildProgress: progress,
                BaseImage: builtImage,
                State: _state);
        }

        private IpcResponse HandleGetBuildProgress(IpcRequest request)
        {
            BuildProgressInfo progress = BuildProgressSequence.Count > 0
                ? BuildProgressSequence.Dequeue()
                : new BuildProgressInfo(
                    OperationId: request.Name ?? "op-build-1",
                    Stage: "Base image is ready",
                    PercentComplete: 100,
                    IsCompleted: true,
                    StageKey: "BuildStep.BaseImageReady");

            BaseImageRecord? builtImage = null;
            if (progress.IsCompleted && string.IsNullOrWhiteSpace(progress.ErrorMessage) && _state.BaseImages.Count == 0)
            {
                builtImage = AppendBuiltBaseImage("Windows 11");
            }

            return new IpcResponse(
                request.RequestId,
                Success: true,
                BuildProgress: progress,
                BaseImage: builtImage,
                State: _state);
        }

        private IpcResponse HandleCreateTemplate(IpcRequest request)
        {
            CreateTemplateRequest req = request.CreateTemplate!;
            if (TemplateBuildProgressSequence.Count > 0)
            {
                BuildProgressInfo progress = TemplateBuildProgressSequence.Dequeue();
                if (progress.IsCompleted && string.IsNullOrWhiteSpace(progress.ErrorMessage))
                {
                    SoftwareTemplateRecord completedTemplate = AppendCreatedTemplate(req);
                    _pendingAsyncTemplateRequest = null;
                    return new IpcResponse(
                        request.RequestId,
                        Success: true,
                        State: _state,
                        Template: completedTemplate,
                        TemplateBuildProgress: progress);
                }

                _pendingAsyncTemplateRequest = req;
                return new IpcResponse(
                    request.RequestId,
                    Success: true,
                    State: _state,
                    TemplateBuildProgress: progress);
            }

            SoftwareTemplateRecord created = AppendCreatedTemplate(req);
            return new IpcResponse(request.RequestId, Success: true, State: _state, Template: created);
        }

        private IpcResponse HandleGetTemplateBuildProgress(IpcRequest request)
        {
            BuildProgressInfo progress = TemplateBuildProgressSequence.Count > 0
                ? TemplateBuildProgressSequence.Dequeue()
                : new BuildProgressInfo(
                    OperationId: request.Name ?? "op-tpl-1",
                    Stage: "Template is ready",
                    PercentComplete: 100,
                    IsCompleted: true,
                    StageKey: "TemplateStep.Ready",
                    TargetName: _pendingAsyncTemplateRequest?.Name);

            SoftwareTemplateRecord? created = null;
            if (progress.IsCompleted
                && string.IsNullOrWhiteSpace(progress.ErrorMessage)
                && !string.Equals(progress.StageKey, "BuildStep.Canceled", StringComparison.OrdinalIgnoreCase)
                && !string.Equals(progress.StageKey, "BuildStep.TemplateCanceled", StringComparison.OrdinalIgnoreCase)
                && _pendingAsyncTemplateRequest is not null)
            {
                created = AppendCreatedTemplate(_pendingAsyncTemplateRequest);
                _pendingAsyncTemplateRequest = null;
            }

            return new IpcResponse(
                request.RequestId,
                Success: true,
                State: _state,
                Template: created,
                TemplateBuildProgress: progress);
        }

        private IpcResponse HandleCancelTemplateBuild(IpcRequest request)
        {
            string? targetName = _pendingAsyncTemplateRequest?.Name;
            _pendingAsyncTemplateRequest = null;
            TemplateBuildProgressSequence.Clear();
            return new IpcResponse(
                request.RequestId,
                Success: true,
                State: _state,
                TemplateBuildProgress: new BuildProgressInfo(
                    OperationId: request.Name ?? "op-tpl-cancel",
                    Stage: "Base image build was canceled",
                    PercentComplete: 0,
                    IsCompleted: true,
                    StageKey: "BuildStep.Canceled",
                    TargetName: targetName));
        }

        private SoftwareTemplateRecord AppendCreatedTemplate(CreateTemplateRequest req)
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            var created = new SoftwareTemplateRecord(
                Id: $"tpl-{Guid.NewGuid().ToString("N")[..8]}",
                Name: req.Name,
                Description: req.Description,
                BaseImageId: req.BaseImageId,
                VhdxPath: $@"C:\ProgramData\Sandvisor\templates\{req.Name}.vhdx",
                InstalledSoftware: [],
                IsSealedReadOnly: false,
                CreatedAtUtc: now,
                UpdatedAtUtc: now,
                TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

            List<SoftwareTemplateRecord> updated = [.. _state.Templates, created];
            _state = _state with { Templates = updated };
            return created;
        }

        private IpcResponse HandleCloneTemplate(IpcRequest request)
        {
            SoftwareTemplateRecord? source = _state.Templates.FirstOrDefault(
                t => string.Equals(t.Id, request.TemplateId, StringComparison.OrdinalIgnoreCase));
            if (source is null)
            {
                return new IpcResponse(request.RequestId, Success: false, ErrorMessage: "Template not found.");
            }

            DateTimeOffset now = DateTimeOffset.UtcNow;
            var cloned = new SoftwareTemplateRecord(
                Id: $"tpl-clone-{Guid.NewGuid().ToString("N")[..8]}",
                Name: $"{source.Name} (Copy)",
                Description: source.Description,
                BaseImageId: source.BaseImageId,
                VhdxPath: $@"C:\ProgramData\Sandvisor\templates\{source.Id}-clone.vhdx",
                InstalledSoftware: [.. source.InstalledSoftware],
                IsSealedReadOnly: false,
                CreatedAtUtc: now,
                UpdatedAtUtc: now,
                TemplateEnvironmentVersion: source.TemplateEnvironmentVersion);

            _state = _state with { Templates = [.. _state.Templates, cloned] };
            return new IpcResponse(request.RequestId, Success: true, State: _state, Template: cloned);
        }

        private IpcResponse HandleRenameTemplate(IpcRequest request)
        {
            if (!ResourceNameValidator.TryNormalize(request.Name, out string normalizedName))
            {
                return new IpcResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: "Invalid template name.",
                    ErrorCode: IpcErrorCodes.InvalidArgument);
            }

            List<SoftwareTemplateRecord> updated = [.. _state.Templates];
            int idx = updated.FindIndex(t => string.Equals(t.Id, request.TemplateId, StringComparison.OrdinalIgnoreCase));
            if (idx < 0)
            {
                return new IpcResponse(request.RequestId, Success: false, ErrorMessage: "Template not found.", ErrorCode: IpcErrorCodes.NotFound);
            }

            SoftwareTemplateRecord renamed = updated[idx] with
            {
                Name = normalizedName,
                UpdatedAtUtc = DateTimeOffset.UtcNow,
            };
            updated[idx] = renamed;
            _state = _state with { Templates = updated };

            string maintId = $"maint-{renamed.Id}";
            int maintIdx = _running.FindIndex(r => string.Equals(r.SandboxId, maintId, StringComparison.OrdinalIgnoreCase));
            if (maintIdx >= 0)
            {
                _running[maintIdx] = _running[maintIdx] with { Name = $"{normalizedName} (Editor)" };
            }

            return new IpcResponse(request.RequestId, Success: true, State: _state, Template: renamed);
        }

        private IpcResponse HandleRenameBaseImage(IpcRequest request)
        {
            if (!ResourceNameValidator.TryNormalize(request.Name, out string normalizedName))
            {
                return new IpcResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: "Invalid base image name.",
                    ErrorCode: IpcErrorCodes.InvalidArgument);
            }

            List<BaseImageRecord> updated = [.. _state.BaseImages];
            int idx = updated.FindIndex(b => string.Equals(b.Id, request.BaseImageId, StringComparison.OrdinalIgnoreCase));
            if (idx < 0)
            {
                return new IpcResponse(request.RequestId, Success: false, ErrorMessage: "Base image not found.", ErrorCode: IpcErrorCodes.NotFound);
            }

            BaseImageRecord renamed = updated[idx] with { Name = normalizedName };
            updated[idx] = renamed;
            _state = _state with { BaseImages = updated };
            return new IpcResponse(request.RequestId, Success: true, State: _state, BaseImage: renamed);
        }

        private IpcResponse HandleRenameSandbox(IpcRequest request)
        {
            if (!ResourceNameValidator.TryNormalize(request.Name, out string normalizedName))
            {
                return new IpcResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: "Invalid sandbox name.",
                    ErrorCode: IpcErrorCodes.InvalidArgument);
            }

            List<SandboxProfile> updated = [.. _state.Sandboxes];
            int idx = updated.FindIndex(s => string.Equals(s.Id, request.SandboxId, StringComparison.OrdinalIgnoreCase));
            int runIdx = _running.FindIndex(r => string.Equals(r.SandboxId, request.SandboxId, StringComparison.OrdinalIgnoreCase));
            if (idx < 0 && runIdx < 0)
            {
                return new IpcResponse(request.RequestId, Success: false, ErrorMessage: "Sandbox not found.", ErrorCode: IpcErrorCodes.NotFound);
            }

            SandboxProfile resultProfile;
            if (idx >= 0)
            {
                resultProfile = updated[idx] with { Name = normalizedName };
                updated[idx] = resultProfile;
                _state = _state with { Sandboxes = updated };
            }
            else
            {
                resultProfile = SandboxesViewModel.CreateTransientDisplayProfile(_running[runIdx], _state.Settings) with
                {
                    Name = normalizedName,
                };
            }

            if (runIdx >= 0)
            {
                _running[runIdx] = _running[runIdx] with { Name = normalizedName };
            }

            return new IpcResponse(
                request.RequestId,
                Success: true,
                State: _state,
                Sandbox: resultProfile,
                LiveAppliedChanges: runIdx >= 0 ? ["Name"] : null);
        }

        private IpcResponse HandleStartTemplateMaintenance(IpcRequest request)
        {
            SoftwareTemplateRecord? tpl = _state.Templates.FirstOrDefault(
                t => string.Equals(t.Id, request.TemplateId, StringComparison.OrdinalIgnoreCase));
            if (tpl is null)
            {
                return new IpcResponse(request.RequestId, Success: false, ErrorMessage: "Template not found.");
            }

            var launched = new RunningSandboxInfo(
                SandboxId: $"maint-{tpl.Id}",
                ComputeSystemId: Guid.NewGuid().ToString("D"),
                Name: tpl.Name,
                LifecycleMode: LifecycleMode.Persistent,
                State: SandboxInstanceState.Maintenance,
                ActiveWindowCount: 1,
                ActiveProcessCount: 1,
                LocalRdpTunnelPort: 54322,
                BorderAccentHex: "#0066CC",
                GuestUsername: SandvisorConstants.DefaultGuestUsername,
                ProtectedPasswordBase64: null,
                StartedAtUtc: DateTimeOffset.UtcNow,
                UseFullDesktopRdp: true,
                NetworkMode: _state.Settings.TemplateNetworkMode,
                MaintenanceTemplateId: tpl.Id,
                TemplateId: tpl.Id);

            _running.RemoveAll(r => string.Equals(r.SandboxId, launched.SandboxId, StringComparison.OrdinalIgnoreCase));
            _running.Add(launched);

            return new IpcResponse(request.RequestId, Success: true, State: _state, LaunchedSandbox: launched);
        }

        private BaseImageRecord AppendBuiltBaseImage(string imageName)
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            string imageId = _state.BaseImages.Any(b => string.Equals(b.Id, "base-win11-built", StringComparison.OrdinalIgnoreCase))
                ? $"base-win11-built-{_state.BaseImages.Count + 1}"
                : "base-win11-built";
            var baseImage = new BaseImageRecord(
                Id: imageId,
                Name: imageName,
                EditionName: "Windows 11 Pro",
                VhdxPath: $@"C:\ProgramData\Sandvisor\base-images\{imageId}.vhdx",
                VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
                FileSizeBytes: 15L * 1024 * 1024 * 1024,
                GuestUsername: SandvisorConstants.DefaultGuestUsername,
                ProtectedPasswordBase64: string.Empty,
                CreatedAtUtc: now,
                GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);

            _state = _state with
            {
                BaseImages = [.. _state.BaseImages, baseImage],
            };
            return baseImage;
        }
    }

    private sealed record RailLaunchCall(
        string SandboxId,
        string? GuestExecutablePath,
        string? GuestFilePath,
        string? GuestWorkingDirectory,
        string? Arguments,
        DeviceRedirectionSettings? Redirection = null);

    private sealed class RecordingRailSessionController : IRailSessionController
    {
        private readonly Dictionary<string, int> _trackedWindows = new(StringComparer.OrdinalIgnoreCase);

        public event Action<string, int>? WindowCountChanged;

        public event Action<string, string>? SessionError;

        public event Action<string, int, int>? SessionDisconnected;

        public bool AutoEmitWindowReadyOnLaunch { get; set; } = true;

        public Action<RunningSandboxInfo>? OnConnectAndLaunch { get; set; }

        public List<RailLaunchCall> LaunchCalls { get; } = [];

        public List<(string SandboxId, string AccentHex, string? Label)> BorderColorUpdates { get; } = [];

        public Task ConnectAndLaunchAsync(
            RunningSandboxInfo sandbox,
            DeviceRedirectionSettings redirection,
            string? guestExecutablePath,
            string? guestFilePath,
            string? guestWorkingDirectory,
            string? arguments,
            CancellationToken cancellationToken = default)
        {
            LaunchCalls.Add(new RailLaunchCall(
                sandbox.SandboxId,
                guestExecutablePath,
                guestFilePath,
                guestWorkingDirectory,
                arguments,
                redirection));
            OnConnectAndLaunch?.Invoke(sandbox);
            if (AutoEmitWindowReadyOnLaunch)
            {
                int nextCount = GetTrackedWindowCount(sandbox.SandboxId) + 1;
                _trackedWindows[sandbox.SandboxId] = nextCount;
                WindowCountChanged?.Invoke(sandbox.SandboxId, nextCount);
            }

            return Task.CompletedTask;
        }

        public Task DisconnectSandboxAsync(string sandboxId)
        {
            _trackedWindows.Remove(sandboxId);
            return Task.CompletedTask;
        }

        public void UpdateBorderColor(string sandboxId, string accentColorHex, string? sandboxLabel = null)
        {
            BorderColorUpdates.Add((sandboxId, accentColorHex, sandboxLabel));
        }

        public int GetTrackedWindowCount(string sandboxId)
        {
            return _trackedWindows.TryGetValue(sandboxId, out int count) ? count : 0;
        }

        public void EmitWindowCount(string sandboxId, int count)
        {
            _trackedWindows[sandboxId] = count;
            WindowCountChanged?.Invoke(sandboxId, count);
        }

        public void EmitSessionDisconnected(string sandboxId, int disconnectReason = 0, int extendedDisconnectReason = 0)
        {
            _trackedWindows.Remove(sandboxId);
            SessionDisconnected?.Invoke(sandboxId, disconnectReason, extendedDisconnectReason);
        }

        public void EmitSessionError(string sandboxId, string message)
        {
            SessionError?.Invoke(sandboxId, message);
        }

        public void Dispose()
        {
            _ = WindowCountChanged;
            _ = SessionError;
            _ = SessionDisconnected;
        }
    }

    private sealed record RecordedNativeNotification(
        string Title,
        string Message,
        NativeNotificationSeverity Severity,
        string? SandboxIdToOpen,
        string? Tag = null,
        string? Group = null);

    private sealed record RecordedProgressNotification(
        string Tag,
        string Group,
        string Title,
        string TargetLabel,
        string StatusText,
        double ProgressValue,
        string? ValueStringOverride,
        bool IsIndeterminate,
        uint SequenceNumber,
        bool IsInitial);

    private sealed class RecordingNativeNotificationService : INativeNotificationService
    {
        public bool IsMainWindowFocused { get; set; }

        public string? FocusedRailSandboxId { get; set; }

        public bool IsRailWindowFocusedForSandbox(string sandboxId) =>
            !string.IsNullOrWhiteSpace(FocusedRailSandboxId)
            && string.Equals(FocusedRailSandboxId, sandboxId, StringComparison.OrdinalIgnoreCase);

        public List<RecordedNativeNotification> Notifications { get; } = [];

        public List<RecordedProgressNotification> ProgressUpdates { get; } = [];

        public List<(string Tag, string Group)> RemovedNotifications { get; } = [];

        public void Show(
            string title,
            string message,
            NativeNotificationSeverity severity = NativeNotificationSeverity.Info,
            string? sandboxIdToOpen = null,
            string? tag = null,
            string? group = null)
        {
            Notifications.Add(new RecordedNativeNotification(title, message, severity, sandboxIdToOpen, tag, group));
        }

        public void ShowProgress(
            string tag,
            string group,
            string title,
            string targetLabel,
            string statusText,
            double progressValue,
            string? valueStringOverride = null,
            bool isIndeterminate = false,
            string? sandboxIdToOpen = null,
            string? cancelActionArguments = null,
            string? cancelActionLabel = null)
        {
            _ = cancelActionArguments;
            _ = cancelActionLabel;
            ProgressUpdates.Add(new RecordedProgressNotification(
                tag,
                group,
                title,
                targetLabel,
                statusText,
                progressValue,
                valueStringOverride,
                isIndeterminate,
                SequenceNumber: 1,
                IsInitial: true));
        }

        public void UpdateProgress(
            string tag,
            string group,
            uint sequenceNumber,
            string statusText,
            double progressValue,
            string? valueStringOverride = null,
            bool isIndeterminate = false)
        {
            ProgressUpdates.Add(new RecordedProgressNotification(
                tag,
                group,
                Title: string.Empty,
                TargetLabel: string.Empty,
                statusText,
                progressValue,
                valueStringOverride,
                isIndeterminate,
                sequenceNumber,
                IsInitial: false));
        }

        public void Remove(string tag, string group)
        {
            RemovedNotifications.Add((tag, group));
        }

        public void ClearAll()
        {
            Notifications.Clear();
            ProgressUpdates.Clear();
            RemovedNotifications.Clear();
        }
    }

    private const string ReviewSandboxId = "sbx-review-lab";
    private const string TriageSandboxId = "sbx-malware-triage";
    private const string DevSandboxId = "sbx-dev-workspace";
    private const string CleanTemplateId = "tpl-clean-system";
    private const string DevTemplateId = "tpl-dev-tools";

    private readonly string _originalLanguage;

    public AvaloniaHeadlessUiIntegrationTests()
    {
        _originalLanguage = SandvisorLocalizer.ConfiguredLanguage;
    }

    [AvaloniaFact]
    public async Task MainWindowNavigatesAllFourSectionsDeduplicatesTemplatesAndOpensIntegratedNetworkTab()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        var backend = new RecordingBackendClient(CreateSeedState("en-US"), CreateSeedRunning());
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // Default landing view is Home with side-by-side drop composer and real-only template options
            // (zero phantom null-ID or rewritten "Default Template" entries).
            Assert.Equal(NavigationSection.Home, viewModel.CurrentSection);
            Assert.True(viewModel.IsHomeSelected);
            Assert.Equal(2, viewModel.TemplateOptions.Count);
            Assert.All(viewModel.TemplateOptions, static t => Assert.False(string.IsNullOrWhiteSpace(t.TemplateId)));
            Assert.DoesNotContain(
                viewModel.TemplateOptions,
                t => string.Equals(t.DisplayName, Loc.Instance.HomeEnvCleanSystem, StringComparison.OrdinalIgnoreCase));
            Assert.Equal(
                ["Clean System", "Dev Toolchain"],
                viewModel.TemplateOptions.Select(static t => t.DisplayName).ToArray());

            // Startup lazily mounts ONLY HomeView; unvisited views & OnboardingView are absent from the visual tree.
            HomeView homeView = FindSingleDescendant<HomeView>(window);
            Assert.Empty(window.GetVisualDescendants().OfType<SandboxesView>());
            Assert.Empty(window.GetVisualDescendants().OfType<InspectorView>());
            Assert.Empty(window.GetVisualDescendants().OfType<BaseImagesView>());
            Assert.Empty(window.GetVisualDescendants().OfType<TemplatesView>());
            Assert.Empty(window.GetVisualDescendants().OfType<ActivityView>());
            Assert.Empty(window.GetVisualDescendants().OfType<SettingsView>());
            Assert.Empty(window.GetVisualDescendants().OfType<OnboardingView>());

            Border? heroDropZone = homeView.FindControl<Border>("HeroDropZone");
            Assert.NotNull(heroDropZone);
            Assert.True(heroDropZone.IsVisible);
            Assert.True(DragDrop.GetAllowDrop(heroDropZone));
            Assert.True(heroDropZone.Bounds.Width > 0 && heroDropZone.Bounds.Height > 0);
            double newModeComposerHeight = heroDropZone.Bounds.Height;

            // Switch Home composer target to Existing and verify drop well heading updates AND height stays fixed.
            viewModel.SetTargetExistingCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.IsTargetExisting);
            Assert.Contains("7-Zip Review Lab", viewModel.HomeDropHeading, StringComparison.Ordinal);
            Assert.True(viewModel.HasSelectedExistingSummary);
            Assert.True(Math.Abs(heroDropZone.Bounds.Height - newModeComposerHeight) <= 2.0);

            viewModel.SetTargetNewCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(Loc.Instance.HomeDropTitle, viewModel.HomeDropHeading);

            // Clicking Custom network on Home opens real configuration dialog and applies custom NAT/Bridge config.
            await viewModel.SetNetworkCustomCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.True(viewModel.IsCustomNetworkDialogOpen);
            viewModel.CustomNetworkDialog.NetworkEditor.SelectModeCommand.Execute("Transparent");
            viewModel.CustomNetworkDialog.ApplyCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.IsCustomNetworkDialogOpen);
            Assert.True(viewModel.IsNetworkCustom);
            Assert.Equal(NetworkIsolationMode.Transparent, viewModel.SelectedNetworkMode);

            // Verify all 7 top-level views lazy-mount cleanly, display exclusively, and heavy Inspector/Activity views unmount on leave.
            (NavigationSection Section, Action Navigate, Func<UserControl> ResolveView)[] transitions =
            [
                (NavigationSection.Home, () => viewModel.NavigateHomeCommand.Execute(null), () => FindSingleDescendant<HomeView>(window)),
                (NavigationSection.Sandboxes, () => viewModel.NavigateSandboxesCommand.Execute(null), () => FindSingleDescendant<SandboxesView>(window)),
                (NavigationSection.Inspector, () => viewModel.NavigateInspectorCommand.Execute(null), () => FindSingleDescendant<InspectorView>(window)),
                (NavigationSection.BaseImages, () => viewModel.NavigateBaseImagesCommand.Execute(null), () => FindSingleDescendant<BaseImagesView>(window)),
                (NavigationSection.Templates, () => viewModel.NavigateTemplatesCommand.Execute(null), () => FindSingleDescendant<TemplatesView>(window)),
                (NavigationSection.Activity, () => viewModel.NavigateActivityCommand.Execute(null), () => FindSingleDescendant<ActivityView>(window)),
                (NavigationSection.Settings, () => viewModel.NavigateSettingsCommand.Execute(null), () => FindSingleDescendant<SettingsView>(window)),
                (NavigationSection.Home, () => viewModel.NavigateHomeCommand.Execute(null), () => FindSingleDescendant<HomeView>(window)),
            ];

            for (int i = 0; i < transitions.Length; i++)
            {
                (NavigationSection expectedSection, Action navigate, Func<UserControl> resolveView) = transitions[i];
                navigate();
                PumpUi(window);

                Assert.Equal(expectedSection, viewModel.CurrentSection);
                UserControl activeView = resolveView();
                Assert.True(activeView.IsVisible);
                Assert.True(activeView.Bounds.Width > 0 && activeView.Bounds.Height > 0);

                if (expectedSection != NavigationSection.Inspector)
                {
                    Assert.Empty(window.GetVisualDescendants().OfType<InspectorView>());
                }

                if (expectedSection != NavigationSection.Activity)
                {
                    Assert.Empty(window.GetVisualDescendants().OfType<ActivityView>());
                }
            }

            // Integrated Network tab inside Sandboxes enumerates physical adapters when switched to Transparent.
            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectTabNetworkCommand.Execute(null);
            await viewModel.Sandboxes.NetworkEditor.RefreshPhysicalAdaptersCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.True(viewModel.Sandboxes.IsTabNetwork);
            Assert.Contains(backend.SentRequests, req => req.Command == IpcCommands.EnumerateHostAdapters);
            Assert.Contains(viewModel.Sandboxes.NetworkEditor.HostAdapters, a => string.Equals(a.AdapterName, "Ethernet", StringComparison.Ordinal));
        }
        finally
        {
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task LiveLanguageAndThemeSwitchingUpdateVisualTreeAndPersistSettings()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        var backend = new RecordingBackendClient(CreateSeedState("en-US"));
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            string englishHome = Loc.Instance.NavHome;
            string englishDropTitle = Loc.Instance.HomeDropTitle;

            TextBlock dropTitleBlock = window
                .GetVisualDescendants()
                .OfType<TextBlock>()
                .First(tb => string.Equals(tb.Text, englishDropTitle, StringComparison.Ordinal));

            // Language selector is built dynamically from Auto + SupportedLanguages using native endonyms.
            Assert.Equal(SandvisorLocalizer.SupportedLanguages.Count + 1, viewModel.Settings.LanguageOptions.Count);
            Assert.Equal(SandvisorLocalizer.AutoLanguageCode, viewModel.Settings.LanguageOptions[0].Code);
            Assert.Equal("Follow system", viewModel.Settings.LanguageOptions[0].Label);
            Assert.Equal("English", viewModel.Settings.LanguageOptions.Single(o => o.Code == SandvisorLocalizer.EnglishLanguageCode).Label);
            Assert.Equal("简体中文", viewModel.Settings.LanguageOptions.Single(o => o.Code == SandvisorLocalizer.SimplifiedChineseLanguageCode).Label);

            // Switch live to zh-CN via Settings display language selector — triggers real-time auto-save immediately!
            viewModel.Settings.SelectedLanguageOption = viewModel.Settings.LanguageOptions
                .First(o => string.Equals(o.Code, SandvisorLocalizer.SimplifiedChineseLanguageCode, StringComparison.OrdinalIgnoreCase));
            PumpUi(window);

            Assert.Equal(SandvisorLocalizer.SimplifiedChineseLanguageCode, SandvisorLocalizer.EffectiveLanguage);
            Assert.Equal("跟随系统", viewModel.Settings.LanguageOptions[0].Label);
            Assert.Equal("English", viewModel.Settings.LanguageOptions.Single(o => o.Code == SandvisorLocalizer.EnglishLanguageCode).Label);
            Assert.Equal("简体中文", viewModel.Settings.LanguageOptions.Single(o => o.Code == SandvisorLocalizer.SimplifiedChineseLanguageCode).Label);
            Assert.NotEqual(englishHome, Loc.Instance.NavHome);
            Assert.NotEqual(englishDropTitle, Loc.Instance.HomeDropTitle);
            Assert.Equal(Loc.Instance.HomeDropTitle, dropTitleBlock.Text);

            // Structured Activity timeline entries re-translate live on language switch (fetched on demand when Activity loads).
            await viewModel.Activity.RefreshFromServiceAsync();
            Assert.Contains(
                viewModel.Activity.VisibleEntries,
                e => string.Equals(e.Title, SandvisorLocalizer.Get("Activity.ServiceReady"), StringComparison.Ordinal));

            // Switch to Dark theme — real-time auto-save persists both changes without any Save button!
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            List<IpcRequest> updateRequests = backend.SentRequests
                .Where(r => r.Command == IpcCommands.UpdateSettings)
                .ToList();
            Assert.NotEmpty(updateRequests);
            IpcRequest lastSaveReq = updateRequests[^1];
            Assert.NotNull(lastSaveReq.Settings);
            Assert.Equal("dark", lastSaveReq.Settings.UiTheme);
            Assert.Equal(SandvisorLocalizer.SimplifiedChineseLanguageCode, lastSaveReq.Settings.UiLanguage);

            // Switch back to English + Light cleanly and verify debounced slider auto-save persists cleanly.
            viewModel.Settings.SelectedLanguageOption = viewModel.Settings.LanguageOptions
                .First(o => string.Equals(o.Code, SandvisorLocalizer.EnglishLanguageCode, StringComparison.OrdinalIgnoreCase));
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            viewModel.Settings.ProcessExitGracePeriodSeconds = 60;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            Assert.Equal(SandvisorLocalizer.EnglishLanguageCode, SandvisorLocalizer.EffectiveLanguage);
            Assert.Equal(englishDropTitle, dropTitleBlock.Text);
            SandvisorGlobalSettings finalPersisted = backend.SentRequests.Last(r => r.Command == IpcCommands.UpdateSettings).Settings!;
            Assert.Equal("light", finalPersisted.UiTheme);
            Assert.Equal(60, finalPersisted.ProcessExitGracePeriodSeconds);

            // Settings view must have zero explicit Save button (real-time auto-save only).
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);
            SettingsView settingsView = FindSingleDescendant<SettingsView>(window);
            Assert.DoesNotContain(
                settingsView.GetVisualDescendants().OfType<Button>(),
                b => string.Equals(b.Content as string, Loc.Instance.SettingsSave, StringComparison.Ordinal));
        }
        finally
        {
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task DroppingHostInstalledAppOpensModalDialogOnBothHomeDropWellAndSandboxRow()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        var backend = new RecordingBackendClient(CreateSeedState("en-US"));
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            HomeView homeView = FindSingleDescendant<HomeView>(window);
            Border? heroDropZone = homeView.FindControl<Border>("HeroDropZone");
            Assert.NotNull(heroDropZone);

            const string HostNotepadPath = @"C:\Windows\System32\notepad.exe";
            SimulateHeadlessDrop(window, heroDropZone, HostNotepadPath);
            PumpUi(window);

            // F-05 opens clean Modal Dialog and blocks automatic launch.
            Assert.True(viewModel.HasActiveDialog);
            Assert.NotNull(viewModel.ActiveDialog);
            Assert.Equal(ModalDialogKind.HostInstalledWarning, viewModel.ActiveDialog.Kind);
            Assert.True(viewModel.HasHostInstallWarning);
            Assert.DoesNotContain(backend.SentRequests, req => req.Command == IpcCommands.LaunchSandbox);

            // Confirm "Run anyway" (Secondary button) dispatches forced launch & forwards LaunchCommand to RAIL.
            await viewModel.ActiveDialog.ExecuteSecondaryCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.False(viewModel.HasActiveDialog);
            IpcRequest firstLaunch = Assert.Single(backend.SentRequests, req => req.Command == IpcCommands.LaunchSandbox);
            Assert.NotNull(firstLaunch.Launch);
            Assert.True(firstLaunch.Launch.ForceHostInstalledRun);
            Assert.Equal(HostNotepadPath, firstLaunch.Launch.TargetPath, StringComparer.OrdinalIgnoreCase);
            RailLaunchCall railCall = Assert.Single(rail.LaunchCalls);
            Assert.Equal(HostNotepadPath, railCall.GuestExecutablePath, StringComparer.OrdinalIgnoreCase);

            // Dropping a host-installed executable onto an EXISTING sandbox row MUST ALSO trigger the F-05 modal dialog.
            Border sandboxRow = homeView
                .GetVisualDescendants()
                .OfType<Border>()
                .Single(border =>
                    border.Classes.Contains("SandboxRow")
                    && border.DataContext is HomeSandboxRowViewModel row
                    && string.Equals(row.SandboxId, DevSandboxId, StringComparison.OrdinalIgnoreCase));

            SimulateHeadlessDrop(window, sandboxRow, HostNotepadPath);
            PumpUi(window);

            Assert.True(viewModel.HasActiveDialog);
            Assert.Equal(ModalDialogKind.HostInstalledWarning, viewModel.ActiveDialog!.Kind);

            await viewModel.ActiveDialog.ExecuteSecondaryCommand.ExecuteAsync(null);
            PumpUi(window);

            List<IpcRequest> allLaunches = backend.SentRequests.Where(r => r.Command == IpcCommands.LaunchSandbox).ToList();
            Assert.Equal(2, allLaunches.Count);
            Assert.Equal(DevSandboxId, allLaunches[1].Launch!.SandboxId);
            Assert.True(allLaunches[1].Launch!.ForceHostInstalledRun);
        }
        finally
        {
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task NewSandboxWizardCreatesAndLaunchesConfiguredSandbox()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        var backend = new RecordingBackendClient(CreateSeedState("en-US"));
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            viewModel.OpenNewSandboxWizardCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.IsWizardOpen);
            Assert.True(viewModel.NewSandboxWizard.IsStep1);

            viewModel.NewSandboxWizard.Name = "7-Zip Testing";
            viewModel.NewSandboxWizard.SelectKeepDataCommand.Execute(null);
            viewModel.NewSandboxWizard.NextStepCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.NewSandboxWizard.IsStep2);
            viewModel.NewSandboxWizard.NetworkEditor.SelectModeCommand.Execute("StandardNat");
            viewModel.NewSandboxWizard.NextStepCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.NewSandboxWizard.IsStep3);
            viewModel.NewSandboxWizard.SelectBalancedProfileCommand.Execute(null);
            WizardHardwareSpec expectedSpec = viewModel.NewSandboxWizard.BalancedSpec;
            await viewModel.NewSandboxWizard.CreateAndLaunchCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.False(viewModel.IsWizardOpen);
            Assert.Equal(NavigationSection.Sandboxes, viewModel.CurrentSection);

            IpcRequest saveReq = Assert.Single(backend.SentRequests, r => r.Command == IpcCommands.SaveSandbox);
            Assert.NotNull(saveReq.Profile);
            Assert.Equal("7-Zip Testing", saveReq.Profile.Name);
            Assert.Equal(LifecycleMode.Persistent, saveReq.Profile.LifecycleMode);
            Assert.Equal(NetworkIsolationMode.StandardNat, saveReq.Profile.Network.Mode);
            Assert.Equal(expectedSpec.ProcessorCount, saveReq.Profile.Resources.ProcessorCount);
            Assert.Equal(expectedSpec.MemoryGb * 1024, saveReq.Profile.Resources.MemoryLimitMb);
            Assert.Equal(GpuMode.Disabled, saveReq.Profile.Gpu.Mode);
            Assert.Contains(backend.SentRequests, r => r.Command == IpcCommands.LaunchSandbox);
        }
        finally
        {
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task FourSecondBackgroundRefreshPreservesPendingSandboxEditsAndAutoSaveShowsInlineRestartBanner()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        var backend = new RecordingBackendClient(CreateSeedState("en-US"), CreateSeedRunning())
        {
            ReturnRequiresRestartOnUpsert = true,
        };
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            viewModel.NavigateSandboxesCommand.Execute(null);
            PumpUi(window);

            SandboxesViewModel sb = viewModel.Sandboxes;
            Assert.NotNull(sb.SelectedSandboxItem);

            // Debounced edits (compute sliders) MUST survive 4s background polling while debounce timer is pending.
            sb.EditProcessorCount = 8;
            sb.EditMemoryLimitMb = 8192;

            await viewModel.RefreshStateAsync();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            Assert.Equal(8, sb.EditProcessorCount);
            Assert.Equal(8192, sb.EditMemoryLimitMb);

            // Immediate edits across Network & Folders auto-save right away and coalesce with pending edits.
            sb.NetworkEditor.SelectedMode = NetworkIsolationMode.StandardNat;
            sb.NetworkEditor.NewRuleDescription = "Local Proxy";
            sb.NetworkEditor.NewRuleRemotePrefix = "192.168.1.10/32";
            sb.NetworkEditor.NewRuleRemotePorts = "7890";
            sb.NetworkEditor.AddWhitelistRuleCommand.Execute(null);

            sb.NewShareHostPath = @"D:\Projects\Samples";
            Assert.Equal(@"C:\Shared\Samples", sb.NewShareGuestMountPath);
            sb.AddSharedFolderCommand.Execute(null);

            await sb.WaitForPendingSaveAsync();
            PumpUi(window);

            Assert.Equal(NetworkIsolationMode.StandardNat, sb.NetworkEditor.SelectedMode);
            Assert.Contains(sb.NetworkEditor.WhitelistRules, r => r.Description == "Local Proxy");
            Assert.Contains(sb.EditSharedFolders, f => f.GuestMountPath == @"C:\Shared\Samples");
            Assert.Equal(8, sb.EditProcessorCount);
            Assert.Equal(8192, sb.EditMemoryLimitMb);

            // Auto-save with RequiresRestart shows non-blocking inline banner (NO modal popup!) and updates border color.
            Assert.False(viewModel.HasActiveDialog);
            Assert.True(sb.HasPendingRestartNotice);
            Assert.True(sb.CanRestartSelectedNow);
            Assert.Contains(rail.BorderColorUpdates, u => string.Equals(u.SandboxId, ReviewSandboxId, StringComparison.OrdinalIgnoreCase));

            // Clicking inline "Restart now" dispatches RestartSandbox IPC and clears the banner.
            await sb.RestartSelectedNowCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Contains(backend.SentRequests, r => r.Command == IpcCommands.RestartSandbox);
            Assert.False(sb.HasPendingRestartNotice);
        }
        finally
        {
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task HeadlessSkiaRendersAllFourViewsAndWizardInLightAndDarkWithoutErrors()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        string? outputDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        var backend = new RecordingBackendClient(CreateSeedState("en-US"), CreateSeedRunning());
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            (string ThemeTag, Action ApplyTheme)[] themes =
            [
                ("light", () => viewModel.Settings.SetThemeLightCommand.Execute(null)),
                ("dark", () => viewModel.Settings.SetThemeDarkCommand.Execute(null)),
            ];

            foreach ((string themeTag, Action applyTheme) in themes)
            {
                applyTheme();
                PumpUi(window);

                viewModel.NavigateHomeCommand.Execute(null);
                CaptureIfRequested(window, outputDir, $"home-{themeTag}.png");

                viewModel.NavigateSandboxesCommand.Execute(null);
                viewModel.Sandboxes.SelectTabNetworkCommand.Execute(null);
                CaptureIfRequested(window, outputDir, $"sandboxes-network-{themeTag}.png");

                viewModel.NavigateBaseImagesCommand.Execute(null);
                CaptureIfRequested(window, outputDir, $"base-images-{themeTag}.png");

                viewModel.NavigateTemplatesCommand.Execute(null);
                CaptureIfRequested(window, outputDir, $"templates-{themeTag}.png");

                viewModel.NavigateActivityCommand.Execute(null);
                CaptureIfRequested(window, outputDir, $"activity-{themeTag}.png");

                viewModel.NavigateSettingsCommand.Execute(null);
                CaptureIfRequested(window, outputDir, $"settings-{themeTag}.png");

                viewModel.NavigateHomeCommand.Execute(null);
                viewModel.OpenNewSandboxWizardCommand.Execute(null);
                CaptureIfRequested(window, outputDir, $"wizard-{themeTag}.png");
                viewModel.NewSandboxWizard.CancelCommand.Execute(null);
                PumpUi(window);
            }

            viewModel.Settings.SetThemeLightCommand.Execute(null);
            PumpUi(window);
        }
        finally
        {
            window.Close();
        }
    }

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
            out SandboxBorderManager.Rect clamped,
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
    public void GuestInteractiveWindowMonitorRecognizesExplorerFoldersMsixAppsAndMinimizedWindowsWhileExcludingShellChrome()
    {
        Assert.True(Sandvisor.GuestAgent.Services.GuestInteractiveWindowMonitor.EvaluateUserApplicationWindow(
            className: "CabinetWClass",
            title: "SandvisorUser",
            processFileName: "explorer.exe",
            exStyle: 0,
            isVisible: true,
            isMinimized: false,
            isCloaked: false,
            width: 960,
            height: 640,
            currentProcessId: 100,
            windowProcessId: 200));

        Assert.True(Sandvisor.GuestAgent.Services.GuestInteractiveWindowMonitor.EvaluateUserApplicationWindow(
            className: "Notepad",
            title: "notes.txt - Notepad",
            processFileName: "Notepad.exe",
            exStyle: 0,
            isVisible: true,
            isMinimized: false,
            isCloaked: false,
            width: 800,
            height: 600,
            currentProcessId: 100,
            windowProcessId: 300));

        Assert.True(Sandvisor.GuestAgent.Services.GuestInteractiveWindowMonitor.EvaluateUserApplicationWindow(
            className: "CabinetWClass",
            title: "Downloads",
            processFileName: "explorer.exe",
            exStyle: 0,
            isVisible: true,
            isMinimized: true,
            isCloaked: true,
            width: 0,
            height: 0,
            currentProcessId: 100,
            windowProcessId: 200));

        Assert.False(Sandvisor.GuestAgent.Services.GuestInteractiveWindowMonitor.EvaluateUserApplicationWindow(
            className: "Progman",
            title: "Program Manager",
            processFileName: "explorer.exe",
            exStyle: 0,
            isVisible: true,
            isMinimized: false,
            isCloaked: false,
            width: 1920,
            height: 1080,
            currentProcessId: 100,
            windowProcessId: 200));

        Assert.False(Sandvisor.GuestAgent.Services.GuestInteractiveWindowMonitor.EvaluateUserApplicationWindow(
            className: "Shell_TrayWnd",
            title: string.Empty,
            processFileName: "explorer.exe",
            exStyle: 0,
            isVisible: true,
            isMinimized: false,
            isCloaked: false,
            width: 1920,
            height: 48,
            currentProcessId: 100,
            windowProcessId: 200));

        Assert.False(Sandvisor.GuestAgent.Services.GuestInteractiveWindowMonitor.EvaluateUserApplicationWindow(
            className: "Windows.UI.Core.CoreWindow",
            title: "Search",
            processFileName: "SearchHost.exe",
            exStyle: 0,
            isVisible: true,
            isMinimized: false,
            isCloaked: false,
            width: 800,
            height: 600,
            currentProcessId: 100,
            windowProcessId: 400));
    }

    [AvaloniaFact]
    public async Task EphemeralRunningSandboxSynchronizesBetweenHomeSandboxesAndActivityTimeline()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        var backend = new RecordingBackendClient(CreateSeedState("en-US"));
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // Launch an ephemeral sandbox via Home drop well.
            string tempFile = Path.Combine(Path.GetTempPath(), $"sv-test-{Guid.NewGuid():N}.txt");
            await File.WriteAllTextAsync(tempFile, "hello");
            try
            {
                await viewModel.HandleDroppedPathAsync(tempFile);
                PumpUi(window);

                // The running ephemeral sandbox must appear on Home, Home Existing dropdown, AND Sandboxes page.
                Assert.Contains(viewModel.HomeSandboxes, r => r.LifecycleMode == LifecycleMode.Ephemeral && r.IsRunning);
                Assert.Contains(viewModel.ExistingSandboxes, s => s.IsTemporaryEphemeral && s.IsRunning);
                Assert.Contains(viewModel.Sandboxes.Sandboxes, s => s.IsTemporaryEphemeral && s.IsRunning);

                // Activity timeline fetches service + client events on demand when navigated to Activity.
                viewModel.NavigateActivityCommand.Execute(null);
                await viewModel.Activity.RefreshFromServiceAsync();
                PumpUi(window);
                Assert.True(viewModel.Activity.HasEntries);
                Assert.Contains(viewModel.Activity.VisibleEntries, e => e.Title.Contains("Sandvisor service ready", StringComparison.Ordinal));
            }
            finally
            {
                File.Delete(tempFile);
            }
        }
        finally
        {
            window.Close();
        }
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
        var currentUserSid = new SecurityIdentifier(PipeSecurityHelper.GetCurrentUserSid());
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
    public async Task FirstRunOnboardingWizardProgressesThroughBuildChecklistTemplateGuideAndSkipPersistence()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        // Fresh install: zero base images and OnboardingCompleted == false.
        SandvisorStateDocument freshState = new(
            SchemaVersion: 1,
            Settings: new SandvisorGlobalSettings(
                DataRootPath: SandvisorConstants.DefaultDataRoot,
                UiLanguage: "en-US",
                UiTheme: "light",
                OnboardingCompleted: false),
            BaseImages: [],
            Templates: [],
            Sandboxes: []);

        var backend = new RecordingBackendClient(freshState);
        backend.BuildProgressSequence.Enqueue(new BuildProgressInfo(
            OperationId: "op-ob-1",
            Stage: "Reading Windows 11 ISO and checking editions",
            PercentComplete: 15,
            IsCompleted: false,
            StageKey: "BuildStep.MountIso",
            CompletedSteps: []));
        backend.BuildProgressSequence.Enqueue(new BuildProgressInfo(
            OperationId: "op-ob-1",
            Stage: "Installing Windows 11 Pro system files (48%)",
            PercentComplete: 48,
            IsCompleted: false,
            StageKey: "BuildStep.ApplyImage",
            StageArgs: ["Windows 11 Pro", "48"],
            CompletedSteps:
            [
                new BuildStepProgress("BuildStep.MountIsoDone", "Verified Windows 11 ISO"),
            ]));
        backend.BuildProgressSequence.Enqueue(new BuildProgressInfo(
            OperationId: "op-ob-1",
            Stage: "Base image is ready",
            PercentComplete: 100,
            IsCompleted: true,
            StageKey: "BuildStep.BaseImageReady",
            CompletedSteps:
            [
                new BuildStepProgress("BuildStep.MountIsoDone", "Verified Windows 11 ISO"),
                new BuildStepProgress("BuildStep.ApplyImageDone", "Installed Windows 11 Pro system files", ["Windows 11 Pro"]),
                new BuildStepProgress("BuildStep.ConfigureBootDone", "Configured startup and isolation services"),
                new BuildStepProgress("BuildStep.SealBaseImageDone", "Finalized base image"),
            ]));

        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        viewModel.Onboarding.BuildPollInterval = TimeSpan.FromMilliseconds(20);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // First-run triggers full-canvas Onboarding inside exact same MainWindow (workspace hidden).
            Assert.True(viewModel.IsOnboardingActive);
            Assert.False(viewModel.IsWorkspaceVisible);
            Assert.Equal(OnboardingStep.SelectIso, viewModel.Onboarding.CurrentStep);

            OnboardingView onboardingView = FindSingleDescendant<OnboardingView>(window);
            Assert.True(onboardingView.IsVisible);

            // Step 1a exposes the official Microsoft Windows 11 download link directly beneath the subtitle.
            Button? downloadLinkButton = onboardingView.FindControl<Button>("DownloadFromMicrosoftLinkButton");
            Assert.NotNull(downloadLinkButton);
            Assert.True(downloadLinkButton.IsVisible);
            Assert.True(downloadLinkButton.IsEnabled);
            Assert.Equal(OnboardingViewModel.MicrosoftWindows11DownloadUrl, ToolTip.GetTip(downloadLinkButton));

            TextBlock downloadLinkText = Assert.Single(downloadLinkButton.GetVisualDescendants().OfType<TextBlock>());
            SvgIcon downloadLinkIcon = Assert.Single(downloadLinkButton.GetVisualDescendants().OfType<SvgIcon>());
            Assert.Equal(Loc.Instance.OnboardingDownloadFromMicrosoft, downloadLinkText.Text);
            Assert.Equal(IconKind.ExternalLink, downloadLinkIcon.Kind);

            string? openedDownloadUrl = null;
            viewModel.Onboarding.OpenExternalUrlOverride = url => openedDownloadUrl = url;
            Assert.NotNull(downloadLinkButton.Command);
            downloadLinkButton.Command.Execute(downloadLinkButton.CommandParameter);
            Assert.Equal(OnboardingViewModel.MicrosoftWindows11DownloadUrl, openedDownloadUrl);

            // Hover + ToolTip regression: underline & accent styling stay scoped to the link label
            // and never bleed into the button's hosted ToolTip popup TextBlock.
            Point? linkOrigin = downloadLinkButton.TranslatePoint(new Point(10, 10), window);
            Assert.NotNull(linkOrigin);
            try
            {
                window.MouseMove(linkOrigin.Value);
                ToolTip.SetIsOpen(downloadLinkButton, true);
                PumpUi(window);

                Assert.True(downloadLinkButton.IsPointerOver);
                Assert.Equal(TextDecorations.Underline, downloadLinkText.TextDecorations);

                AvaloniaProperty? toolTipProperty = AvaloniaPropertyRegistry.Instance.FindRegistered(typeof(ToolTip), "ToolTip");
                Assert.NotNull(toolTipProperty);
                ToolTip? openToolTip = downloadLinkButton.GetValue(toolTipProperty) as ToolTip;
                Assert.NotNull(openToolTip);
                openToolTip.UpdateLayout();

                TextBlock tipTextBlock = Assert.Single(openToolTip.GetVisualDescendants().OfType<TextBlock>());
                Assert.Equal(OnboardingViewModel.MicrosoftWindows11DownloadUrl, tipTextBlock.Text);
                Assert.Null(tipTextBlock.TextDecorations);
                Assert.Equal(
                    Assert.IsType<SolidColorBrush>(window.FindResource("TooltipFgBrush")).Color,
                    Assert.IsType<SolidColorBrush>(tipTextBlock.Foreground).Color);
            }
            finally
            {
                ToolTip.SetIsOpen(downloadLinkButton, false);
                window.MouseMove(new Point(1, 1));
                PumpUi(window);
            }

            string? onboardingScreenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            if (!string.IsNullOrWhiteSpace(onboardingScreenshotDir))
            {
                double originalWidth = window.Width;
                double originalHeight = window.Height;

                CaptureIfRequested(window, onboardingScreenshotDir, "oobe-step1-select-iso-en-light.png");

                viewModel.Onboarding.ToggleThemeCommand.Execute(null);
                PumpUi(window);
                CaptureIfRequested(window, onboardingScreenshotDir, "oobe-step1-select-iso-en-dark.png");

                window.Width = 820;
                window.Height = 560;
                PumpUi(window);
                CaptureIfRequested(window, onboardingScreenshotDir, "oobe-step1-select-iso-compact-dark.png", minWidth: 800, minHeight: 540);

                window.Width = originalWidth;
                window.Height = originalHeight;
                viewModel.Onboarding.ToggleThemeCommand.Execute(null);
                PumpUi(window);
            }

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);
            Assert.Equal(Loc.Instance.OnboardingDownloadFromMicrosoft, downloadLinkText.Text);
            CaptureIfRequested(window, onboardingScreenshotDir, "oobe-step1-select-iso-zh-light.png");
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            PumpUi(window);
            Assert.Equal(Loc.Instance.OnboardingDownloadFromMicrosoft, downloadLinkText.Text);

            // Step 1a -> Step 1b: Inspect ISO shows ONLY RAIL-supported editions (Pro & Enterprise, excluding Home) and auto-selects first.
            await viewModel.Onboarding.InspectIsoAsync(@"D:\ISOs\Win11_25H2_x64.iso");
            PumpUi(window);

            Assert.Equal(OnboardingStep.PickEdition, viewModel.Onboarding.CurrentStep);
            Assert.Equal(2, viewModel.Onboarding.IsoEditions.Count);
            Assert.All(viewModel.Onboarding.IsoEditions, e => Assert.True(e.IsSupportedForRail));
            Assert.NotNull(viewModel.Onboarding.SelectedEdition);
            Assert.Equal(6, viewModel.Onboarding.SelectedEdition.ImageIndex);
            Assert.True(viewModel.Onboarding.CanStartBuild);

            // Verify progressive checklist invariant directly: ONLY completed steps + ONE active step (never future steps!).
            viewModel.Onboarding.ApplyBuildProgress(new BuildProgressInfo(
                OperationId: "op-check",
                Stage: "Applying Windows 11 Pro system image (48%)",
                PercentComplete: 48,
                IsCompleted: false,
                StageKey: "BuildStep.ApplyImage",
                StageArgs: ["Windows 11 Pro", "48"],
                CompletedSteps:
                [
                    new BuildStepProgress("BuildStep.MountIsoDone", "Mounted Windows 11 ISO and verified image"),
                ]));
            Assert.Equal(2, viewModel.Onboarding.BuildSteps.Count);
            Assert.True(viewModel.Onboarding.BuildSteps[0].IsCompleted);
            Assert.True(viewModel.Onboarding.BuildSteps[1].IsActive);

            // Verify live language switch dynamically re-translates progressive build steps.
            string englishDoneStep = viewModel.Onboarding.BuildSteps[0].DisplayText;
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);
            Assert.NotEqual(englishDoneStep, viewModel.Onboarding.BuildSteps[0].DisplayText);
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            PumpUi(window);

            // Step 1b -> Step 2 (Pure Base Image Build ONLY) -> automatic advance to Step 3a (TemplateGuide) when complete.
            await viewModel.Onboarding.StartBuildCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Equal(OnboardingStep.TemplateGuide, viewModel.Onboarding.CurrentStep);
            Assert.True(viewModel.Onboarding.IsSeg1Done);
            Assert.True(viewModel.Onboarding.IsSeg2Done);
            Assert.True(viewModel.Onboarding.IsSeg3Active);
            Assert.True(viewModel.Onboarding.ShowSkipButton);
            Assert.Single(viewModel.Library.BaseImages);
            Assert.Empty(viewModel.Library.Templates);
            Assert.Equal(Loc.Instance.OnboardingCreateDefaultTemplateButton, viewModel.Onboarding.TemplateStepContinueLabel);
            CaptureIfRequested(window, onboardingScreenshotDir, "oobe-step3-choice-default-light.png");

            // Capture Custom Template selected state in Dark mode before starting build.
            viewModel.Onboarding.SelectCustomTemplateChoiceCommand.Execute(null);
            viewModel.Onboarding.CustomTemplateName = "Office Review";
            viewModel.Onboarding.CustomTemplateDescription = "PDF & Office tools";
            viewModel.Onboarding.ToggleThemeCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, onboardingScreenshotDir, "oobe-step3-choice-custom-dark.png");
            viewModel.Onboarding.ToggleThemeCommand.Execute(null);
            PumpUi(window);

            // Step 3a -> Step 3b (Dedicated Template Build view): create custom template, verify cancel returns to Step 3a,
            // then run to completion and advance to Step 4 (Ready) with Skip hidden.
            backend.TemplateBuildProgressSequence.Enqueue(new BuildProgressInfo(
                OperationId: "op-ob-tpl-cancel",
                Stage: "Staging sandbox guest components",
                PercentComplete: 35,
                IsCompleted: false,
                StageKey: "TemplateStep.StagingGuest",
                CompletedSteps:
                [
                    new BuildStepProgress("TemplateStep.CreatingDiskDone", "Created template disk"),
                ],
                TargetName: "Office Review"));
            backend.TemplateBuildProgressSequence.Enqueue(new BuildProgressInfo(
                OperationId: "op-ob-tpl-cancel",
                Stage: "Completing first-boot Windows setup (this may take a few minutes)",
                PercentComplete: 62,
                IsCompleted: false,
                StageKey: "TemplateStep.SpecializingWindows",
                CompletedSteps:
                [
                    new BuildStepProgress("TemplateStep.CreatingDiskDone", "Created template disk"),
                    new BuildStepProgress("TemplateStep.StagingGuestDone", "Staged sandbox guest components"),
                ],
                TargetName: "Office Review"));

            Assert.Equal(Loc.Instance.OnboardingCreateTemplateButton, viewModel.Onboarding.TemplateStepContinueLabel);

            viewModel.Onboarding.BuildPollInterval = TimeSpan.FromSeconds(10);
            Task cancelableBuildTask = viewModel.Onboarding.ContinueFromTemplateStepCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Equal(OnboardingStep.BuildingTemplate, viewModel.Onboarding.CurrentStep);
            Assert.True(viewModel.Onboarding.IsSeg3Active);
            Assert.True(viewModel.Onboarding.IsCreatingTemplate);
            Assert.True(viewModel.Onboarding.CanCancelTemplateBuild);
            CaptureIfRequested(window, onboardingScreenshotDir, "oobe-step3-building-light.png");

            await viewModel.Onboarding.CancelTemplateBuildCommand.ExecuteAsync(null);
            await cancelableBuildTask;
            PumpUi(window);

            Assert.Equal(OnboardingStep.TemplateGuide, viewModel.Onboarding.CurrentStep);
            Assert.False(viewModel.Onboarding.IsCreatingTemplate);
            Assert.Contains(backend.SentRequests, r => r.Command == IpcCommands.CancelTemplateBuild);

            // Re-run Step 3a -> Step 3b to completion (using Default Template choice).
            viewModel.Onboarding.BuildPollInterval = TimeSpan.FromMilliseconds(20);
            viewModel.Onboarding.SelectCleanTemplateChoiceCommand.Execute(null);
            backend.TemplateBuildProgressSequence.Enqueue(new BuildProgressInfo(
                OperationId: "op-ob-tpl-1",
                Stage: "Staging sandbox guest components",
                PercentComplete: 55,
                IsCompleted: false,
                StageKey: "TemplateStep.StagingGuest",
                CompletedSteps:
                [
                    new BuildStepProgress("TemplateStep.CreatingDiskDone", "Created template disk"),
                ],
                TargetName: "Default Template"));
            backend.TemplateBuildProgressSequence.Enqueue(new BuildProgressInfo(
                OperationId: "op-ob-tpl-1",
                Stage: "Template is ready",
                PercentComplete: 100,
                IsCompleted: true,
                StageKey: "TemplateStep.Ready",
                CompletedSteps:
                [
                    new BuildStepProgress("TemplateStep.CreatingDiskDone", "Created template disk"),
                    new BuildStepProgress("TemplateStep.StagingGuestDone", "Staged sandbox guest components"),
                    new BuildStepProgress("TemplateStep.SpecializingWindowsDone", "Completed first-boot Windows setup"),
                ],
                TargetName: "Default Template"));

            await viewModel.Onboarding.ContinueFromTemplateStepCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Equal(OnboardingStep.Ready, viewModel.Onboarding.CurrentStep);
            Assert.True(viewModel.Onboarding.IsSeg3Done);
            Assert.False(viewModel.Onboarding.ShowSkipButton);
            Assert.Equal("Default Template", viewModel.Onboarding.SummaryDefaultTemplateName);
            Assert.Contains(backend.SentRequests, r => r.Command == IpcCommands.CreateTemplate && r.CreateTemplate?.Name == "Default Template");
            Assert.Contains(backend.SentRequests, r => r.Command == IpcCommands.GetTemplateBuildProgress && r.Name == "op-ob-tpl-1");
            CaptureIfRequested(window, onboardingScreenshotDir, "oobe-step4-ready-light.png");
            viewModel.Onboarding.ToggleThemeCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, onboardingScreenshotDir, "oobe-step4-ready-dark.png");
            viewModel.Onboarding.ToggleThemeCommand.Execute(null);
            PumpUi(window);

            // Step 4 -> Finish seamlessly switches to Home (Target: New) and persists OnboardingCompleted = true.
            await viewModel.Onboarding.FinishOnboardingCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.False(viewModel.IsOnboardingActive);
            Assert.True(viewModel.IsWorkspaceVisible);
            Assert.Equal(NavigationSection.Home, viewModel.CurrentSection);
            Assert.Equal(HomeTargetMode.NewSandbox, viewModel.TargetMode);
            Assert.Contains(
                backend.SentRequests,
                r => r.Command == IpcCommands.UpdateSettings && r.Settings?.OnboardingCompleted == true);
        }
        finally
        {
            window.Close();
        }

        // Verify localized Default Template naming collision resolution.
        using (SandvisorLocalizer.BeginScope(SandvisorLocalizer.EnglishLanguageCode))
        {
            Assert.Equal("Default Template", OnboardingViewModel.ResolveDefaultTemplateName(["Custom Tools"], "Windows 11 Pro"));
            Assert.Equal(
                "Default Template (Windows 11 Pro)",
                OnboardingViewModel.ResolveDefaultTemplateName(["Default Template"], "Windows 11 Pro"));
        }

        using (SandvisorLocalizer.BeginScope(SandvisorLocalizer.SimplifiedChineseLanguageCode))
        {
            Assert.Equal("默认模板", OnboardingViewModel.ResolveDefaultTemplateName(["Custom Tools"], "Windows 11 Pro"));
            Assert.Equal(
                "默认模板 (Windows 11 Pro)",
                OnboardingViewModel.ResolveDefaultTemplateName(["默认模板"], "Windows 11 Pro"));
        }

        // Verify Skip persists OnboardingCompleted = true and never re-enters onboarding on subsequent refreshes.
        var skipBackend = new RecordingBackendClient(freshState);
        using var skipRail = new RecordingRailSessionController();
        using var skipVm = new MainViewModel(skipBackend, skipRail);

        await skipVm.RefreshStateAsync();
        Assert.True(skipVm.IsOnboardingActive);

        await skipVm.Onboarding.SkipOnboardingCommand.ExecuteAsync(null);
        Assert.False(skipVm.IsOnboardingActive);
        Assert.Equal(NavigationSection.Home, skipVm.CurrentSection);
        Assert.Contains(
            skipBackend.SentRequests,
            r => r.Command == IpcCommands.UpdateSettings && r.Settings?.OnboardingCompleted == true);

        await skipVm.RefreshStateAsync();
        Assert.False(skipVm.IsOnboardingActive);

        // Verify Skip during Step 2 (pure Base Image build) routes directly to BaseImages with ONLY base-image progress
        // and Home shows BuildingBaseImage overlay.
        BuildProgressInfo? liveBaseBuild = new(
            OperationId: "op-skip-base",
            Stage: "Installing Windows 11 Pro system files (54%)",
            PercentComplete: 54,
            IsCompleted: false,
            StageKey: "BuildStep.ApplyImage",
            StageArgs: ["Windows 11 Pro", "54"],
            CompletedSteps:
            [
                new BuildStepProgress("BuildStep.MountIsoDone", "Verified Windows 11 ISO"),
            ]);
        var skipBaseBackend = new RecordingBackendClient(freshState);
        skipBaseBackend.CustomHandler = (req, _) => req.Command == IpcCommands.GetStatus
            ? Task.FromResult<IpcResponse?>(new IpcResponse(req.RequestId, Success: true, State: skipBaseBackend.CurrentState, BuildProgress: liveBaseBuild))
            : Task.FromResult<IpcResponse?>(null);
        using var skipBaseRail = new RecordingRailSessionController();
        var skipBaseVm = new MainViewModel(skipBaseBackend, skipBaseRail);
        skipBaseVm.Onboarding.BuildPollInterval = TimeSpan.FromSeconds(10);
        skipBaseVm.Library.BaseImageBuildPollInterval = TimeSpan.FromSeconds(10);
        var skipBaseWindow = new MainWindow(skipBaseVm, ownsViewModel: true, enableBackgroundPolling: false);
        try
        {
            string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            skipBaseWindow.Show();
            await skipBaseVm.RefreshStateAsync();
            PumpUi(skipBaseWindow);
            Assert.True(skipBaseVm.IsOnboardingActive);
            Assert.Equal(OnboardingStep.Building, skipBaseVm.Onboarding.CurrentStep);
            CaptureIfRequested(skipBaseWindow, screenshotDir, "oobe-step2-base-light.png");

            await skipBaseVm.Onboarding.SkipOnboardingCommand.ExecuteAsync(null);
            PumpUi(skipBaseWindow);
            Assert.False(skipBaseVm.IsOnboardingActive);
            Assert.Equal(NavigationSection.BaseImages, skipBaseVm.CurrentSection);
            Assert.True(skipBaseVm.Library.IsBuilding);
            Assert.False(skipBaseVm.Library.IsTemplateBuilding);
            Assert.Equal(54, skipBaseVm.Library.BuildProgressPercent);
            Assert.Equal(Loc.Instance.HomeBuildingBaseImageOverlayTitle, skipBaseVm.HomeOutdatedOverlayTitle);
            Assert.True(skipBaseVm.ShowHomeOverlayBuildingIcon);
            Assert.False(skipBaseVm.ShowHomeOverlayNoBaseImageIcon);
            CaptureIfRequested(skipBaseWindow, screenshotDir, "oobe-skip-step2-baseimages-light.png");

            skipBaseVm.NavigateHomeCommand.Execute(null);
            PumpUi(skipBaseWindow);
            CaptureIfRequested(skipBaseWindow, screenshotDir, "oobe-skip-step2-home-light.png");
        }
        finally
        {
            skipBaseWindow.AllowExit = true;
            skipBaseWindow.Close();
        }

        // Verify mid-OOBE restart recovery (compatible base image exists, 0 templates, OnboardingCompleted == false):
        // automatically resumes at Step 3a (TemplateGuide), and if a template build is running, resumes at Step 3b
        // (BuildingTemplate); Skip during Step 3b routes directly to Templates (never BaseImages!).
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var builtBase = new BaseImageRecord(
            Id: "base-ready-1",
            Name: "Windows 11",
            EditionName: "Windows 11 Pro",
            VhdxPath: @"C:\ProgramData\Sandvisor\base-images\base-ready-1.vhdx",
            VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
            FileSizeBytes: 15L * 1024 * 1024 * 1024,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: now,
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);
        SandvisorStateDocument baseReadyNoTemplateState = freshState with
        {
            BaseImages = [builtBase],
            Templates = [],
        };

        var resumeGuideBackend = new RecordingBackendClient(baseReadyNoTemplateState);
        using var resumeGuideRail = new RecordingRailSessionController();
        using var resumeGuideVm = new MainViewModel(resumeGuideBackend, resumeGuideRail);
        await resumeGuideVm.RefreshStateAsync();
        Assert.True(resumeGuideVm.IsOnboardingActive);
        Assert.Equal(OnboardingStep.TemplateGuide, resumeGuideVm.Onboarding.CurrentStep);

        BuildProgressInfo liveTemplateBuild = new(
            OperationId: "op-skip-tpl",
            Stage: "Completing first-boot Windows setup (this may take a few minutes)",
            PercentComplete: 68,
            IsCompleted: false,
            StageKey: "TemplateStep.SpecializingWindows",
            CompletedSteps:
            [
                new BuildStepProgress("TemplateStep.CreatingDiskDone", "Created template disk"),
                new BuildStepProgress("TemplateStep.StagingGuestDone", "Staged sandbox guest components"),
            ],
            TargetName: "Default Template");
        var skipTplBackend = new RecordingBackendClient(baseReadyNoTemplateState);
        skipTplBackend.CustomHandler = (req, _) => req.Command == IpcCommands.GetStatus
            ? Task.FromResult<IpcResponse?>(new IpcResponse(req.RequestId, Success: true, State: skipTplBackend.CurrentState, TemplateBuildProgress: liveTemplateBuild))
            : Task.FromResult<IpcResponse?>(null);
        using var skipTplRail = new RecordingRailSessionController();
        var skipTplVm = new MainViewModel(skipTplBackend, skipTplRail);
        skipTplVm.Onboarding.BuildPollInterval = TimeSpan.FromSeconds(10);
        skipTplVm.Library.TemplateBuildPollInterval = TimeSpan.FromSeconds(10);
        var skipTplWindow = new MainWindow(skipTplVm, ownsViewModel: true, enableBackgroundPolling: false);
        try
        {
            string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            skipTplWindow.Show();
            await skipTplVm.RefreshStateAsync();
            PumpUi(skipTplWindow);
            Assert.True(skipTplVm.IsOnboardingActive);
            Assert.Equal(OnboardingStep.BuildingTemplate, skipTplVm.Onboarding.CurrentStep);
            Assert.True(skipTplVm.Onboarding.IsCreatingTemplate);

            // Capture Dark-mode Step 3b before skipping.
            skipTplVm.Onboarding.ToggleThemeCommand.Execute(null);
            PumpUi(skipTplWindow);
            CaptureIfRequested(skipTplWindow, screenshotDir, "oobe-step3-building-dark.png");
            skipTplVm.Onboarding.ToggleThemeCommand.Execute(null);
            PumpUi(skipTplWindow);

            await skipTplVm.Onboarding.SkipOnboardingCommand.ExecuteAsync(null);
            PumpUi(skipTplWindow);
            Assert.False(skipTplVm.IsOnboardingActive);
            Assert.Equal(NavigationSection.Templates, skipTplVm.CurrentSection);
            Assert.True(skipTplVm.Library.IsTemplateBuilding);
            Assert.False(skipTplVm.Library.IsBuilding);
            Assert.False(skipTplVm.Library.HasBuildProgress);
            Assert.Equal(68, skipTplVm.Library.TemplateBuildProgressPercent);
            Assert.Equal("Default Template", skipTplVm.Library.TemplateBuildTargetName);
            Assert.Equal(Loc.Instance.HomeBuildingTemplateOverlayTitle, skipTplVm.HomeOutdatedOverlayTitle);
            Assert.True(skipTplVm.ShowHomeOverlayBuildingIcon);
            CaptureIfRequested(skipTplWindow, screenshotDir, "oobe-skip-step3-templates-light.png");

            // Also verify BaseImages page has NO template progress mixed in after Step 3 skip.
            skipTplVm.NavigateBaseImagesCommand.Execute(null);
            PumpUi(skipTplWindow);
            CaptureIfRequested(skipTplWindow, screenshotDir, "oobe-skip-step3-baseimages-clean-light.png");

            // Capture Dark-mode Templates page and Home overlay for complete Light/Dark visual proof.
            skipTplVm.NavigateTemplatesCommand.Execute(null);
            skipTplVm.ToggleThemeCommand.Execute(null);
            PumpUi(skipTplWindow);
            CaptureIfRequested(skipTplWindow, screenshotDir, "oobe-skip-step3-templates-dark.png");

            skipTplVm.NavigateHomeCommand.Execute(null);
            PumpUi(skipTplWindow);
            CaptureIfRequested(skipTplWindow, screenshotDir, "oobe-skip-step3-home-dark.png");
        }
        finally
        {
            skipTplWindow.AllowExit = true;
            skipTplWindow.Close();
        }

        // Regression tests for async race conditions verified during independent review:
        // (a) Cancel racing with clean TemplateStep.Ready completion transitions to Ready (not falsely canceled).
        var cancelReadyRaceBackend = new RecordingBackendClient(baseReadyNoTemplateState);
        var readyTemplate = new SoftwareTemplateRecord(
            Id: "tpl-race-ready",
            Name: "Default Template",
            Description: string.Empty,
            BaseImageId: builtBase.Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-race-ready.vhdx",
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);
        cancelReadyRaceBackend.CustomHandler = (req, _) =>
        {
            if (req.Command == IpcCommands.CreateTemplate)
            {
                return Task.FromResult<IpcResponse?>(new IpcResponse(
                    req.RequestId,
                    Success: true,
                    State: cancelReadyRaceBackend.CurrentState,
                    TemplateBuildProgress: new BuildProgressInfo(
                        OperationId: "op-race-ready",
                        Stage: "Finalizing template configuration",
                        PercentComplete: 95,
                        IsCompleted: false,
                        StageKey: "TemplateStep.Finalizing",
                        TargetName: "Default Template")));
            }

            if (req.Command == IpcCommands.CancelTemplateBuild)
            {
                cancelReadyRaceBackend.UpdateState(s => s with { Templates = [readyTemplate] });
                return Task.FromResult<IpcResponse?>(new IpcResponse(
                    req.RequestId,
                    Success: true,
                    State: cancelReadyRaceBackend.CurrentState,
                    Template: readyTemplate,
                    TemplateBuildProgress: new BuildProgressInfo(
                        OperationId: "op-race-ready",
                        Stage: "Template is ready",
                        PercentComplete: 100,
                        IsCompleted: true,
                        StageKey: "TemplateStep.Ready",
                        TargetName: "Default Template")));
            }

            return Task.FromResult<IpcResponse?>(null);
        };
        using var cancelReadyRaceRail = new RecordingRailSessionController();
        using var cancelReadyRaceVm = new MainViewModel(cancelReadyRaceBackend, cancelReadyRaceRail);
        cancelReadyRaceVm.Onboarding.BuildPollInterval = TimeSpan.FromSeconds(10);
        await cancelReadyRaceVm.RefreshStateAsync();
        Assert.Equal(OnboardingStep.TemplateGuide, cancelReadyRaceVm.Onboarding.CurrentStep);

        Task raceCreateTask = cancelReadyRaceVm.Onboarding.ContinueFromTemplateStepCommand.ExecuteAsync(null);
        Assert.Equal(OnboardingStep.BuildingTemplate, cancelReadyRaceVm.Onboarding.CurrentStep);
        await cancelReadyRaceVm.Onboarding.CancelTemplateBuildCommand.ExecuteAsync(null);
        await raceCreateTask;
        Assert.Equal(OnboardingStep.Ready, cancelReadyRaceVm.Onboarding.CurrentStep);
        Assert.Equal("Default Template", cancelReadyRaceVm.Onboarding.SummaryDefaultTemplateName);

        // (b) Clicking Skip while CreateTemplate IPC is in flight must not start an orphaned OOBE poll loop.
        var inFlightCreateTcs = new TaskCompletionSource<IpcResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
        var inFlightSkipBackend = new RecordingBackendClient(baseReadyNoTemplateState);
        inFlightSkipBackend.CustomHandler = (req, _) => req.Command == IpcCommands.CreateTemplate
            ? inFlightCreateTcs.Task.ContinueWith<IpcResponse?>(t => t.Result, TaskScheduler.Default)
            : Task.FromResult<IpcResponse?>(null);
        using var inFlightSkipRail = new RecordingRailSessionController();
        using var inFlightSkipVm = new MainViewModel(inFlightSkipBackend, inFlightSkipRail);
        inFlightSkipVm.Onboarding.BuildPollInterval = TimeSpan.FromMilliseconds(20);
        await inFlightSkipVm.RefreshStateAsync();
        Assert.Equal(OnboardingStep.TemplateGuide, inFlightSkipVm.Onboarding.CurrentStep);

        Task pendingCreateTask = inFlightSkipVm.Onboarding.ContinueFromTemplateStepCommand.ExecuteAsync(null);
        Assert.Equal(OnboardingStep.BuildingTemplate, inFlightSkipVm.Onboarding.CurrentStep);

        await inFlightSkipVm.Onboarding.SkipOnboardingCommand.ExecuteAsync(null);
        Assert.False(inFlightSkipVm.IsOnboardingActive);
        Assert.Equal(NavigationSection.Templates, inFlightSkipVm.CurrentSection);

        inFlightCreateTcs.SetResult(new IpcResponse(
            "req-inflight",
            Success: true,
            State: inFlightSkipBackend.CurrentState,
            TemplateBuildProgress: new BuildProgressInfo(
                OperationId: "op-inflight-skip",
                Stage: "Staging sandbox guest components",
                PercentComplete: 40,
                IsCompleted: false,
                StageKey: "TemplateStep.StagingGuest",
                TargetName: "Default Template")));
        await pendingCreateTask;
        await Task.Delay(60);
        Assert.False(inFlightSkipVm.Onboarding.IsCreatingTemplate);
        Assert.DoesNotContain(inFlightSkipBackend.SentRequests, r => r.Command == IpcCommands.GetTemplateBuildProgress);

        // (c) LibraryViewModel.SyncLiveBuildProgress ignores stale completed op-1 and null progress while op-2 starts/runs.
        var inFlightLibraryBuildTcs = new TaskCompletionSource<IpcResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
        var libraryRaceBackend = new RecordingBackendClient(freshState with { Settings = freshState.Settings with { OnboardingCompleted = true } });
        libraryRaceBackend.CustomHandler = (req, _) => req.Command == IpcCommands.BuildBaseImage
            ? inFlightLibraryBuildTcs.Task.ContinueWith<IpcResponse?>(t => t.Result, TaskScheduler.Default)
            : Task.FromResult<IpcResponse?>(null);
        using var libraryRaceRail = new RecordingRailSessionController();
        using var libraryRaceVm = new MainViewModel(libraryRaceBackend, libraryRaceRail);
        libraryRaceVm.Library.BaseImageBuildPollInterval = TimeSpan.FromSeconds(10);
        libraryRaceVm.Library.IsoPath = @"C:\ISOs\Win11.iso";
        await libraryRaceVm.Library.InspectIsoCommand.ExecuteAsync(null);

        Task libraryBuildTask = libraryRaceVm.Library.BuildEditionCommand.ExecuteAsync(libraryRaceVm.Library.IsoEditions[0]);
        Assert.True(libraryRaceVm.Library.IsBuilding);

        // Refresh landing with null or stale completed progress while BuildBaseImage IPC is in flight must not clear IsBuilding.
        libraryRaceVm.Library.SyncLiveBuildProgress(null);
        libraryRaceVm.Library.SyncLiveBuildProgress(new BuildProgressInfo(
            OperationId: "op-old-1",
            Stage: "Base image is ready",
            PercentComplete: 100,
            IsCompleted: true,
            StageKey: "BuildStep.BaseImageReady"));
        Assert.True(libraryRaceVm.Library.IsBuilding);

        inFlightLibraryBuildTcs.SetResult(new IpcResponse(
            "req-lib-build",
            Success: true,
            State: libraryRaceBackend.CurrentState,
            BuildProgress: new BuildProgressInfo(
                OperationId: "op-new-2",
                Stage: "Installing Windows 11 Pro system files (22%)",
                PercentComplete: 22,
                IsCompleted: false,
                StageKey: "BuildStep.ApplyImage",
                StageArgs: ["Windows 11 Pro", "22"])));
        await Task.Delay(30);
        Assert.True(libraryRaceVm.Library.IsBuilding);
        Assert.Equal(22, libraryRaceVm.Library.BuildProgressPercent);

        // Stale completed op-old-1 arriving while op-new-2 is active must not cancel or clear op-new-2.
        libraryRaceVm.Library.SyncLiveBuildProgress(new BuildProgressInfo(
            OperationId: "op-old-1",
            Stage: "Base image is ready",
            PercentComplete: 100,
            IsCompleted: true,
            StageKey: "BuildStep.BaseImageReady"));
        Assert.True(libraryRaceVm.Library.IsBuilding);
        Assert.Equal(22, libraryRaceVm.Library.BuildProgressPercent);

        // Matching completion for op-new-2 clears cleanly.
        libraryRaceVm.Library.SyncLiveBuildProgress(new BuildProgressInfo(
            OperationId: "op-new-2",
            Stage: "Base image is ready",
            PercentComplete: 100,
            IsCompleted: true,
            StageKey: "BuildStep.BaseImageReady"));
        await libraryBuildTask;
        Assert.False(libraryRaceVm.Library.IsBuilding);
    }

    [AvaloniaFact]
    public async Task ContextMenuRunFlagsSkipOnboardingAndLaunchWithRequestedLifecycleMode()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        SandvisorStateDocument freshState = new(
            SchemaVersion: 1,
            Settings: new SandvisorGlobalSettings(
                DataRootPath: SandvisorConstants.DefaultDataRoot,
                UiLanguage: "en-US",
                UiTheme: "light",
                OnboardingCompleted: false),
            BaseImages: [],
            Templates: [],
            Sandboxes: []);

        var backend = new RecordingBackendClient(freshState);
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);

        string tempFile = Path.Combine(Path.GetTempPath(), $"sv-ctx-{Guid.NewGuid():N}.txt");
        await File.WriteAllTextAsync(tempFile, "test");
        try
        {
            viewModel.NotifyStartupActivationArgs(["--run-persistent", tempFile]);
            await viewModel.RefreshStateAsync();
            Assert.False(viewModel.IsOnboardingActive);

            await viewModel.HandleStartupArgumentsAsync(["--run-persistent", tempFile]);

            IpcRequest launchReq = Assert.Single(backend.SentRequests, r => r.Command == IpcCommands.LaunchSandbox);
            Assert.NotNull(launchReq.Launch);
            Assert.Equal(LifecycleMode.Persistent, launchReq.Launch.LifecycleMode);
            Assert.Equal(tempFile, launchReq.Launch.TargetPath, StringComparer.OrdinalIgnoreCase);
        }
        finally
        {
            File.Delete(tempFile);
        }
    }

    [AvaloniaFact]
    public async Task UxV130HomePureLaunchViewMaintenanceExclusionTemplateFilterAndLiveSidebarStatus()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        DateTimeOffset now = DateTimeOffset.UtcNow;
        SandvisorStateDocument baseSeed = CreateSeedState("zh-CN");
        var draftTemplate = new SoftwareTemplateRecord(
            Id: "tpl-draft-01",
            Name: "未锁定开发模板",
            Description: "Draft template",
            BaseImageId: baseSeed.BaseImages[0].Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-draft-01.vhdx",
            InstalledSoftware: [],
            IsSealedReadOnly: false,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        SoftwareTemplateRecord devTemplate = baseSeed.Templates[1];
        SandvisorStateDocument state = baseSeed with
        {
            Templates = [baseSeed.Templates[0], devTemplate, draftTemplate],
        };

        RunningSandboxInfo runningReview = CreateSeedRunning()[0];
        var runningMaintenance = new RunningSandboxInfo(
            SandboxId: $"maint-{devTemplate.Id}",
            ComputeSystemId: "vm-maint-01",
            Name: $"{devTemplate.Name} (Editor)",
            LifecycleMode: LifecycleMode.Persistent,
            State: SandboxInstanceState.Maintenance,
            ActiveWindowCount: 1,
            ActiveProcessCount: 1,
            LocalRdpTunnelPort: 53399,
            BorderAccentHex: "#FF9F0A",
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            StartedAtUtc: now,
            UseFullDesktopRdp: true,
            NetworkMode: NetworkIsolationMode.InternetOnly,
            MaintenanceTemplateId: devTemplate.Id);

        var launchGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        bool gateNextLaunch = true;
        var backend = new RecordingBackendClient(state, [runningReview, runningMaintenance])
        {
            CustomHandler = async (request, ct) =>
            {
                if (request.Command == IpcCommands.LaunchSandbox && gateNextLaunch)
                {
                    gateNextLaunch = false;
                    await launchGate.Task.WaitAsync(ct);
                    return new IpcResponse(request.RequestId, true, LaunchedSandbox: runningReview);
                }

                return null;
            },
        };
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail)
        {
            HomeLaunchResetDelayMs = 0,
            ActivationBatchDelayMs = 25,
        };

        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 1. Home must exclude Template Maintenance sessions from HomeSandboxes.
            Assert.DoesNotContain(viewModel.HomeSandboxes, r => r.SandboxId == runningMaintenance.SandboxId);
            Assert.Contains(viewModel.HomeSandboxes, r => r.SandboxId == runningReview.SandboxId);

            // 2. All sandbox template pickers must strictly exclude unsealed draft templates.
            Assert.DoesNotContain(viewModel.TemplateOptions, o => o.TemplateId == draftTemplate.Id);
            Assert.DoesNotContain(viewModel.Sandboxes.TemplateOptions, o => o.TemplateId == draftTemplate.Id);
            Assert.DoesNotContain(viewModel.Settings.TemplateOptions, o => o.TemplateId == draftTemplate.Id);

            // 3. Clean 3-column Templates view: no revision badges, no top hint banner, Clone workflow verified.
            TemplateItemViewModel cleanRow = Assert.Single(viewModel.Library.Templates, t => t.Id == CleanTemplateId);
            Assert.Equal(2, cleanRow.DependentSandboxCount);
            Assert.Equal(1, cleanRow.RunningSandboxCount);
            Assert.False(cleanRow.CanEdit);
            Assert.True(cleanRow.CanOpenSoftwareModal);
            Assert.False(cleanRow.CanDelete);
            Assert.True(cleanRow.CanClone);
            Assert.False(cleanRow.CanSeal);
            Assert.Equal(cleanRow.BaseImageName, cleanRow.SubtitleText);
            Assert.Equal(Loc.Instance.SoftwareStoreViewInventoryOrCloneTooltip, cleanRow.EditTooltip);
            Assert.Equal(Loc.Instance.LibraryTemplateDeleteBlockedTooltip, cleanRow.DeleteTooltip);

            TemplateItemViewModel draftRow = Assert.Single(viewModel.Library.Templates, t => t.Id == draftTemplate.Id);
            Assert.True(draftRow.IsDraft);
            Assert.True(draftRow.CanSeal);
            Assert.True(draftRow.CanEdit);
            Assert.True(draftRow.CanDelete);
            Assert.False(draftRow.CanClone);
            Assert.True(draftRow.IsDotWarn);
            Assert.DoesNotContain('·', draftRow.SubtitleText);

            TemplateItemViewModel editingRow = Assert.Single(viewModel.Library.Templates, t => t.Id == devTemplate.Id);
            Assert.True(editingRow.IsMaintenanceOpen);
            Assert.True(editingRow.IsPulsing);
            Assert.True(editingRow.CanSeal);
            Assert.False(editingRow.CanClone);

            // 4. Adaptive top-bar status pill reflects active operation and jumps to Templates.
            Assert.True(viewModel.IsSidebarStatusBusy);
            Assert.True(viewModel.IsTopBarStatusBusyPill);
            Assert.Equal(Loc.Instance.SidebarBusyEditingTemplate, viewModel.StandbyStatusText);
            Button? topBarBusyButton = window.FindControl<Button>("TopBarStatusBusyButton");
            Assert.NotNull(topBarBusyButton);
            Assert.True(topBarBusyButton.IsVisible);
            List<TextBlock> visibleTopBarTextBlocks = topBarBusyButton
                .GetVisualDescendants()
                .OfType<TextBlock>()
                .Where(tb => tb.IsVisible)
                .ToList();
            Assert.Single(visibleTopBarTextBlocks);
            Assert.Equal(Loc.Instance.SidebarBusyEditingTemplate, visibleTopBarTextBlocks[0].Text);

            viewModel.JumpToActiveSidebarOperationCommand.Execute(null);
            Assert.Equal(NavigationSection.Templates, viewModel.CurrentSection);
            PumpUi(window);

            // Templates view has NO top hint subtitle banner — only the header row, collapsible create panel, and 3-column table.
            TemplatesView templatesView = FindSingleDescendant<TemplatesView>(window);
            Assert.Contains(
                templatesView.GetVisualDescendants().OfType<TextBlock>(),
                tb => string.Equals(tb.Text, Loc.Instance.LibraryColName, StringComparison.Ordinal));
            Assert.Contains(
                templatesView.GetVisualDescendants().OfType<TextBlock>(),
                tb => string.Equals(tb.Text, Loc.Instance.LibraryColStatus, StringComparison.Ordinal));
            Assert.Contains(
                templatesView.GetVisualDescendants().OfType<TextBlock>(),
                tb => string.Equals(tb.Text, Loc.Instance.LibraryColActions, StringComparison.Ordinal));

            CaptureIfRequested(window, screenshotDir, "v132-templates-light.png");

            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "v132-templates-dark.png");

            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            // Clone sealed template sends IpcCommands.CloneTemplate and adds cloned draft to Templates.
            await viewModel.Library.CloneTemplateCommand.ExecuteAsync(cleanRow);
            PumpUi(window);
            IpcRequest cloneReq = Assert.Single(backend.SentRequests, r => r.Command == IpcCommands.CloneTemplate);
            Assert.Equal(CleanTemplateId, cloneReq.TemplateId);
            Assert.Contains(viewModel.Library.Templates, t => t.Id.StartsWith("tpl-clone-", StringComparison.OrdinalIgnoreCase));

            // 5. Activity category icon mapping across all 6 categories + icon-led Activity screenshot.
            (ActivityCategory Category, IconKind ExpectedIcon)[] expectedIcons =
            [
                (ActivityCategory.Image, IconKind.Disc),
                (ActivityCategory.Sandbox, IconKind.Box),
                (ActivityCategory.Template, IconKind.Layers),
                (ActivityCategory.Network, IconKind.Globe),
                (ActivityCategory.Standby, IconKind.Zap),
                (ActivityCategory.System, IconKind.Settings),
            ];
            foreach ((ActivityCategory category, IconKind expectedIcon) in expectedIcons)
            {
                var item = new ActivityTimelineItemViewModel(
                    sortKey: 1,
                    timestampUtc: now,
                    category: category,
                    severity: ActivitySeverity.Info,
                    title: "Test",
                    detail: null,
                    targetId: null,
                    isInProgress: false);
                Assert.Equal(expectedIcon, item.CategoryIcon);
            }

            viewModel.NavigateActivityCommand.Execute(null);
            await viewModel.Activity.RefreshFromServiceAsync();
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "v132-activity-light.png");

            // 5b. Base Images 3-column table, dependent template delete guard, and Import ISO modal toggle.
            viewModel.NavigateBaseImagesCommand.Execute(null);
            PumpUi(window);
            BaseImageItemViewModel seedImage = Assert.Single(viewModel.Library.BaseImages);
            Assert.Equal("4", seedImage.DependentTemplateCountText);
            Assert.True(seedImage.HasDependentTemplates);
            Assert.False(seedImage.CanDelete);
            Assert.Equal(seedImage.EditionName, seedImage.SubtitleText);
            Assert.False(viewModel.Library.IsImportIsoOpen);
            CaptureIfRequested(window, screenshotDir, "v133-base-images-light.png");

            viewModel.Library.ToggleImportIsoPanelCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Library.IsImportIsoOpen);
            viewModel.Library.CloseImportIsoPanelCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.Library.IsImportIsoOpen);

            // Responsive maximized viewport check (1920x1080) across Base Images, Sandboxes, and Home.
            window.Width = 1920;
            window.Height = 1080;
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "v133-base-images-maximized.png");

            viewModel.NavigateSandboxesCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "v133-sandboxes-maximized.png");

            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "v133-home-maximized.png");

            window.Width = 1160;
            window.Height = 700;
            PumpUi(window);

            // 6. Settings DefaultDropLocation (desktop <-> downloads) real-time auto-save + screenshot.
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Settings.IsDropLocationDesktop);
            Assert.False(viewModel.Settings.IsDropLocationDownloads);

            viewModel.Settings.SetDropLocationDownloadsCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.True(viewModel.Settings.IsDropLocationDownloads);
            Assert.Equal(
                "downloads",
                backend.SentRequests.Last(r => r.Command == IpcCommands.UpdateSettings).Settings?.DefaultDropLocation);

            viewModel.Settings.SetDropLocationDesktopCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.True(viewModel.Settings.IsDropLocationDesktop);
            Assert.Equal(
                "desktop",
                backend.SentRequests.Last(r => r.Command == IpcCommands.UpdateSettings).Settings?.DefaultDropLocation);
            CaptureIfRequested(window, screenshotDir, "v132-settings-light.png");

            // 7. Home view + dimmed stopping row + pure-status launch view.
            viewModel.NavigateHomeCommand.Execute(null);
            viewModel.Sandboxes.SetSandboxBusy(runningReview.SandboxId, SandboxBusyAction.Stopping);
            PumpUi(window);
            HomeSandboxRowViewModel reviewHomeRow = Assert.Single(viewModel.HomeSandboxes, r => r.SandboxId == runningReview.SandboxId);
            Assert.True(reviewHomeRow.IsDimmed);
            Assert.True(reviewHomeRow.IsBusy);
            viewModel.Sandboxes.SetSandboxBusy(runningReview.SandboxId, SandboxBusyAction.None);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "v132-home-light.png");

            string tempFile = Path.Combine(Path.GetTempPath(), $"sandvisor-v132-{Guid.NewGuid():N}.txt");
            await File.WriteAllTextAsync(tempFile, "v1.3.2 launch test");
            try
            {
                Task launchTask = viewModel.HandleDroppedPathAsync(tempFile);
                PumpUi(window);

                Assert.True(viewModel.IsHomeLaunching);
                Assert.False(viewModel.IsHomeIdle);
                Assert.Single(viewModel.HomeLaunchSteps);
                Assert.True(viewModel.HomeLaunchSteps[0].IsActive);
                Assert.Equal(Loc.Instance.SidebarBusyLaunching, viewModel.StandbyStatusText);

                launchGate.SetResult(true);
                await launchTask;
                PumpUi(window);

                Assert.False(viewModel.IsHomeLaunching);
                Assert.True(viewModel.IsHomeIdle);
                Assert.Empty(viewModel.HomeLaunchSteps);
            }
            finally
            {
                File.Delete(tempFile);
            }

            // 8. Multi-file Explorer context menu batching: 3 concurrent --run-ephemeral invocations coalesce into ONE LaunchSandbox IPC request.
            string batchFile1 = Path.Combine(Path.GetTempPath(), $"sv-batch-1-{Guid.NewGuid():N}.txt");
            string batchFile2 = Path.Combine(Path.GetTempPath(), $"sv-batch-2-{Guid.NewGuid():N}.txt");
            string batchFile3 = Path.Combine(Path.GetTempPath(), $"sv-batch-3-{Guid.NewGuid():N}.txt");
            await File.WriteAllTextAsync(batchFile1, "1");
            await File.WriteAllTextAsync(batchFile2, "2");
            await File.WriteAllTextAsync(batchFile3, "3");
            try
            {
                int launchesBefore = backend.SentRequests.Count(r => r.Command == IpcCommands.LaunchSandbox);
                await Task.WhenAll(
                    viewModel.HandleStartupArgumentsAsync(["--run-ephemeral", batchFile1]),
                    viewModel.HandleStartupArgumentsAsync(["--run-ephemeral", batchFile2]),
                    viewModel.HandleStartupArgumentsAsync(["--run-ephemeral", batchFile3]));

                List<IpcRequest> batchLaunches = backend.SentRequests
                    .Where(r => r.Command == IpcCommands.LaunchSandbox)
                    .Skip(launchesBefore)
                    .ToList();
                IpcRequest coalesced = Assert.Single(batchLaunches);
                Assert.NotNull(coalesced.Launch);
                Assert.Equal(LifecycleMode.Ephemeral, coalesced.Launch.LifecycleMode);
                Assert.Equal(batchFile1, coalesced.Launch.TargetPath, StringComparer.OrdinalIgnoreCase);
                Assert.NotNull(coalesced.Launch.AdditionalTargetPaths);
                Assert.Equal(2, coalesced.Launch.AdditionalTargetPaths.Count);
                Assert.Contains(coalesced.Launch.AdditionalTargetPaths, p => string.Equals(p, batchFile2, StringComparison.OrdinalIgnoreCase));
                Assert.Contains(coalesced.Launch.AdditionalTargetPaths, p => string.Equals(p, batchFile3, StringComparison.OrdinalIgnoreCase));
            }
            finally
            {
                File.Delete(batchFile1);
                File.Delete(batchFile2);
                File.Delete(batchFile3);
            }
        }
        finally
        {
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task V134WizardDynamicProfilesModalsStateLocksSettingsCustomNetworkAndScreenshots()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        // 1. Dynamic hardware profile math across representative host specifications (CPU/RAM only; GPU is opt-in).
        var (light8, bal8, perf8) = NewSandboxWizardViewModel.ComputeDynamicProfiles(hostCores: 8, hostRamGb: 16);
        Assert.Equal(new WizardHardwareSpec(2, 2), light8);
        Assert.Equal(new WizardHardwareSpec(4, 4), bal8);
        Assert.Equal(new WizardHardwareSpec(6, 8), perf8);

        var (light16, bal16, perf16) = NewSandboxWizardViewModel.ComputeDynamicProfiles(hostCores: 16, hostRamGb: 32);
        Assert.Equal(new WizardHardwareSpec(4, 4), light16);
        Assert.Equal(new WizardHardwareSpec(8, 8), bal16);
        Assert.Equal(new WizardHardwareSpec(12, 16), perf16);

        var (light32, bal32, perf32) = NewSandboxWizardViewModel.ComputeDynamicProfiles(hostCores: 32, hostRamGb: 64);
        Assert.Equal(new WizardHardwareSpec(4, 4), light32);
        Assert.Equal(new WizardHardwareSpec(8, 8), bal32);
        Assert.Equal(new WizardHardwareSpec(16, 16), perf32);

        // 2. Seed state with custom defaults so Home initial default sync is verified end-to-end.
        DateTimeOffset now = DateTimeOffset.UtcNow;
        SandvisorStateDocument baseSeed = CreateSeedState("zh-CN");
        var customNetDefault = new NetworkProfileConfig(
            Mode: NetworkIsolationMode.StandardNat,
            WhitelistRules: [new NetworkWhitelistRule("wl-def", "Default LAN", "10.0.0.0/24", "ANY", "443")]);

        var standaloneDraft = new SoftwareTemplateRecord(
            Id: "tpl-reopen-test",
            Name: "办公软件模板",
            Description: "Standalone template under edit",
            BaseImageId: baseSeed.BaseImages[0].Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-reopen-test.vhdx",
            InstalledSoftware: [],
            IsSealedReadOnly: false,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        SandvisorStateDocument state = baseSeed with
        {
            Templates = [baseSeed.Templates[0], baseSeed.Templates[1], standaloneDraft],
            Settings = baseSeed.Settings with
            {
                DefaultLifecycleMode = LifecycleMode.Persistent,
                DefaultNetworkMode = NetworkIsolationMode.StandardNat,
                DefaultCustomNetworkProfile = customNetDefault,
                DefaultTemplateId = DevTemplateId,
            },
        };

        var runningReviewNoSave = CreateSeedRunning()[0] with { CanSaveState = false };
        var runningTriage = CreateSeedRunning()[1];
        var runningTransientEphemeral = new RunningSandboxInfo(
            SandboxId: "eph-temp-99",
            ComputeSystemId: "vm-eph-99",
            Name: "sample.exe",
            LifecycleMode: LifecycleMode.Ephemeral,
            State: SandboxInstanceState.Running,
            ActiveWindowCount: 1,
            ActiveProcessCount: 1,
            LocalRdpTunnelPort: 54099,
            BorderAccentHex: "#0066CC",
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: null,
            StartedAtUtc: now,
            NetworkMode: NetworkIsolationMode.InternetOnly,
            TemplateId: DevTemplateId,
            CanSaveState: false);
        var runningStandaloneMaint = new RunningSandboxInfo(
            SandboxId: $"maint-{standaloneDraft.Id}",
            ComputeSystemId: "vm-maint-standalone",
            Name: $"{standaloneDraft.Name} (Editor)",
            LifecycleMode: LifecycleMode.Persistent,
            State: SandboxInstanceState.Maintenance,
            ActiveWindowCount: 1,
            ActiveProcessCount: 1,
            LocalRdpTunnelPort: 54088,
            BorderAccentHex: "#FF9F0A",
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: null,
            StartedAtUtc: now,
            UseFullDesktopRdp: true,
            MaintenanceTemplateId: standaloneDraft.Id);

        bool failNextSettingsUpdate = false;
        var backend = new RecordingBackendClient(
            state,
            [runningReviewNoSave, runningTriage, runningTransientEphemeral, runningStandaloneMaint])
        {
            CustomHandler = (request, _) =>
            {
                if (request.Command == IpcCommands.UpdateSettings && failNextSettingsUpdate)
                {
                    failNextSettingsUpdate = false;
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        request.RequestId,
                        Success: false,
                        ErrorMessage: "Simulated settings rejection"));
                }

                return Task.FromResult<IpcResponse?>(null);
            },
        };
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        int restoreWindowRequests = 0;
        viewModel.RequestRestoreWindow += () => restoreWindowRequests++;

        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 3. Home honors Settings defaults on initial refresh.
            Assert.Equal(LifecycleMode.Persistent, viewModel.SelectedLifecycleMode);
            Assert.Equal(NetworkIsolationMode.StandardNat, viewModel.SelectedNetworkMode);
            Assert.Equal(DevTemplateId, viewModel.SelectedTemplateId);
            Assert.Equal(Loc.Instance.HomeCustomNetSummaryNat, viewModel.HomeCustomNetworkButtonLabel);

            // Live Home overrides sync to Settings and persist, so subsequent refresh preserves them.
            viewModel.SetLifecycleEphemeralCommand.Execute(null);
            viewModel.SetNetworkOfflineCommand.Execute(null);
            await viewModel.WaitForPendingHomePreferencesSaveAsync();
            await viewModel.RefreshStateAsync();
            Assert.Equal(LifecycleMode.Ephemeral, viewModel.SelectedLifecycleMode);
            Assert.Equal(NetworkIsolationMode.AirGapped, viewModel.SelectedNetworkMode);
            Assert.Equal(LifecycleMode.Ephemeral, viewModel.Settings.DefaultLifecycleMode);
            Assert.Equal(NetworkIsolationMode.AirGapped, viewModel.Settings.DefaultNetworkMode);

            // 4. Template Edit Re-attach: CanEdit == true while IsMaintenanceOpen == true when DependentSandboxCount == 0.
            TemplateItemViewModel maintRow = Assert.Single(viewModel.Library.Templates, t => t.Id == standaloneDraft.Id);
            Assert.True(maintRow.IsMaintenanceOpen);
            Assert.Equal(0, maintRow.DependentSandboxCount);
            Assert.True(maintRow.CanEdit);
            Assert.Equal(Loc.Instance.LibraryTemplateReopenEditorTooltip, maintRow.EditTooltip);

            // 5. Temporary ephemeral sandbox is counted on Templates (both dependent & running) and preserves TemplateId.
            TemplateItemViewModel devRow = Assert.Single(viewModel.Library.Templates, t => t.Id == DevTemplateId);
            Assert.Equal(2, devRow.DependentSandboxCount); // devSandbox + runningTransientEphemeral
            Assert.Equal(1, devRow.RunningSandboxCount);
            Assert.False(devRow.CanEdit);
            Assert.False(devRow.CanDelete);

            SandboxListItemViewModel transientItem = Assert.Single(
                viewModel.Sandboxes.Sandboxes,
                s => string.Equals(s.Id, runningTransientEphemeral.SandboxId, StringComparison.OrdinalIgnoreCase));
            Assert.Equal(DevTemplateId, transientItem.Profile.TemplateId);

            // 6. SyncLiveBuildProgress sets IsBuilding while active, and resets cleanly when completed/null.
            viewModel.Library.SyncLiveBuildProgress(new BuildProgressInfo(
                OperationId: "op-live",
                Stage: "Applying image",
                PercentComplete: 42,
                IsCompleted: false,
                StageKey: "BuildStep.ApplyImage",
                StageArgs: ["Windows 11 Pro", "42"]));
            Assert.True(viewModel.Library.IsBuilding);
            Assert.False(viewModel.Library.CanInspectIso);
            Assert.True(viewModel.Library.HasBuildSteps);

            viewModel.Library.SyncLiveBuildProgress(new BuildProgressInfo(
                OperationId: "op-live",
                Stage: "Done",
                PercentComplete: 100,
                IsCompleted: true));
            Assert.False(viewModel.Library.IsBuilding);
            Assert.True(viewModel.Library.CanInspectIso);
            Assert.Equal(string.Empty, viewModel.Library.BuildProgressStage);
            Assert.Empty(viewModel.Library.BuildSteps);

            // 7. Sandboxes guards: CanSaveState == false blocks Hibernate; running blocks Snapshot/Compact.
            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectSandboxById(ReviewSandboxId);
            PumpUi(window);
            Assert.True(viewModel.Sandboxes.IsSelectedSandboxRunning);
            Assert.False(viewModel.Sandboxes.CanHibernateSelected);
            Assert.Equal(Loc.Instance.SandboxesHibernateUnavailableTooltip, viewModel.Sandboxes.HibernateTooltip);
            Assert.False(viewModel.Sandboxes.CanSnapshotSelected);
            Assert.False(viewModel.Sandboxes.CanCompactSelected);

            // Stopped persistent sandbox allows Snapshot & Compact.
            viewModel.Sandboxes.SelectSandboxById(DevSandboxId);
            PumpUi(window);
            Assert.False(viewModel.Sandboxes.IsSelectedSandboxRunning);
            Assert.True(viewModel.Sandboxes.CanSnapshotSelected);
            Assert.True(viewModel.Sandboxes.CanCompactSelected);

            // Ephemeral sandbox RequiresRestart shows quiet inline notice and MUST NOT offer "Restart now" or pop a modal.
            backend.ReturnRequiresRestartOnUpsert = true;
            viewModel.Sandboxes.SelectSandboxById(TriageSandboxId);
            viewModel.Sandboxes.EditRedirectAudioOutput = !viewModel.Sandboxes.EditRedirectAudioOutput;
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.False(viewModel.HasActiveDialog);
            Assert.True(viewModel.Sandboxes.HasPendingRestartNotice);
            Assert.False(viewModel.Sandboxes.CanRestartSelectedNow);
            backend.ReturnRequiresRestartOnUpsert = false;
            PumpUi(window);

            // Capture Sandboxes Folders & Devices tab showing rounded CheckBoxes.
            viewModel.Sandboxes.SelectSandboxById(ReviewSandboxId);
            viewModel.Sandboxes.SelectTabFoldersCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "v134-sandboxes-checkboxes.png");

            // 8. Wizard Step 3 screenshot: 3 dynamic cards + key-value summary list.
            viewModel.NavigateHomeCommand.Execute(null);
            viewModel.OpenNewSandboxWizardCommand.Execute(null);
            viewModel.NewSandboxWizard.Name = "安全分析沙盒";
            viewModel.NewSandboxWizard.NextStepCommand.Execute(null);
            viewModel.NewSandboxWizard.NextStepCommand.Execute(null);
            Assert.True(viewModel.NewSandboxWizard.IsStep3);
            Assert.True(viewModel.NewSandboxWizard.IsBalancedProfile);
            viewModel.NewSandboxWizard.SelectPerformanceProfileCommand.Execute(null);
            Assert.True(viewModel.NewSandboxWizard.IsPerformanceProfile);
            Assert.Equal("安全分析沙盒", viewModel.NewSandboxWizard.SummaryName);
            Assert.Contains(
                viewModel.NewSandboxWizard.PerformanceSpec.ProcessorCount.ToString(System.Globalization.CultureInfo.InvariantCulture),
                viewModel.NewSandboxWizard.SummaryResources,
                StringComparison.Ordinal);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "v134-wizard-step3.png");
            viewModel.NewSandboxWizard.CancelCommand.Execute(null);
            PumpUi(window);

            // 9. Create Template modal dialog overlay + screenshot.
            viewModel.NavigateTemplatesCommand.Execute(null);
            viewModel.Library.ToggleCreateTemplatePanelCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Library.IsCreateTemplateOpen);
            Border? createTplBackdrop = window.FindControl<Border>("CreateTemplateBackdrop");
            Assert.NotNull(createTplBackdrop);
            Assert.True(createTplBackdrop.IsVisible);
            CaptureIfRequested(window, screenshotDir, "v134-create-tpl-modal.png");
            viewModel.Library.CloseCreateTemplatePanelCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.Library.IsCreateTemplateOpen);

            // 10. Import ISO modal dialog overlay + inspect editions + screenshot + closes when build starts.
            viewModel.NavigateBaseImagesCommand.Execute(null);
            viewModel.Library.ToggleImportIsoPanelCommand.Execute(null);
            viewModel.Library.IsoPath = @"D:\ISOs\Win11_25H2_x64.iso";
            await viewModel.Library.InspectIsoCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.True(viewModel.Library.IsImportIsoOpen);
            Assert.True(viewModel.Library.HasEditions);
            Border? importIsoBackdrop = window.FindControl<Border>("ImportIsoBackdrop");
            Assert.NotNull(importIsoBackdrop);
            Assert.True(importIsoBackdrop.IsVisible);
            CaptureIfRequested(window, screenshotDir, "v134-import-iso-modal.png");

            IsoEditionItemViewModel proEdition = viewModel.Library.IsoEditions.First(e => e.IsSupportedForRail);
            await viewModel.Library.BuildEditionCommand.ExecuteAsync(proEdition);
            PumpUi(window);
            Assert.False(viewModel.Library.IsImportIsoOpen);

            // 11. Settings Custom Network dialog + auto-save + failure revert.
            viewModel.NavigateSettingsCommand.Execute(null);
            await viewModel.Settings.SetDefaultNetworkCustomCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.True(viewModel.IsCustomNetworkDialogOpen);
            Assert.Contains(
                viewModel.CustomNetworkDialog.NetworkEditor.WhitelistRules,
                r => string.Equals(r.RemoteAddressPrefix, "10.0.0.0/24", StringComparison.Ordinal));

            viewModel.CustomNetworkDialog.NetworkEditor.SelectModeCommand.Execute("Transparent");
            viewModel.CustomNetworkDialog.ApplyCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            Assert.False(viewModel.IsCustomNetworkDialogOpen);
            Assert.Equal(NetworkIsolationMode.Transparent, viewModel.Settings.DefaultNetworkMode);
            Assert.Equal(NetworkIsolationMode.Transparent, viewModel.Settings.DefaultCustomNetworkProfile?.Mode);
            SandvisorGlobalSettings persistedNet = backend.SentRequests.Last(r => r.Command == IpcCommands.UpdateSettings).Settings!;
            Assert.Equal(NetworkIsolationMode.Transparent, persistedNet.DefaultNetworkMode);
            Assert.Equal(NetworkIsolationMode.Transparent, persistedNet.DefaultCustomNetworkProfile?.Mode);

            // Failure during auto-save MUST revert Settings (and synced Home) properties cleanly back to last persisted state.
            Assert.Equal(LifecycleMode.Ephemeral, viewModel.Settings.DefaultLifecycleMode);
            failNextSettingsUpdate = true;
            viewModel.Settings.SetDefaultLifecyclePersistentCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.Equal(LifecycleMode.Ephemeral, viewModel.Settings.DefaultLifecycleMode);
            Assert.Equal(LifecycleMode.Ephemeral, viewModel.SelectedLifecycleMode);
            Assert.True(viewModel.HasActiveDialog);
            Assert.True(restoreWindowRequests > 0);
            viewModel.ActiveDialog!.ExecutePrimaryCommand.Execute(null);
            PumpUi(window);

            // 12. Tray restore keeps Normal WindowState and saved dimensions.
            window.HideToTrayOnClose = true;
            window.Width = 1160;
            window.Height = 700;
            PumpUi(window);
            window.Close(); // Hides to tray instead of closing.
            Assert.False(window.IsVisible);
            window.RestoreFromTray();
            PumpUi(window);
            Assert.True(window.IsVisible);
            Assert.Equal(WindowState.Normal, window.WindowState);
            Assert.Equal(1160, window.Width);
            Assert.Equal(700, window.Height);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task V136RealtimeSandboxesActivityDrawerDiagnosticsToastsSidebarTargetAndSupportedIsoOnly()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        DateTimeOffset now = DateTimeOffset.UtcNow;
        SandvisorStateDocument seed = CreateSeedState("zh-CN");
        var slowSaveGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        bool gateNextSandboxSave = false;

        var backend = new RecordingBackendClient(seed, CreateSeedRunning())
        {
            CustomHandler = async (request, ct) =>
            {
                if (request.Command == IpcCommands.SaveSandbox && gateNextSandboxSave)
                {
                    gateNextSandboxSave = false;
                    await slowSaveGate.Task.WaitAsync(ct);
                }

                return null;
            },
        };

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 1. Adaptive top-bar status trigger: icon-only when idle ready; offline pill when disconnected; busy pill when active.
            Button? topBarIconBtn = window.FindControl<Button>("TopBarStatusIconButton");
            Button? topBarBusyBtn = window.FindControl<Button>("TopBarStatusBusyButton");
            Button? topBarOfflineBtn = window.FindControl<Button>("TopBarStatusOfflineButton");
            Assert.NotNull(topBarIconBtn);
            Assert.NotNull(topBarBusyBtn);
            Assert.NotNull(topBarOfflineBtn);

            Assert.False(viewModel.HasSidebarJumpTarget);
            Assert.True(viewModel.HasNoSidebarJumpTarget);
            Assert.True(topBarIconBtn.IsVisible);
            Assert.False(topBarBusyBtn.IsVisible);
            Assert.False(topBarOfflineBtn.IsVisible);

            // Offline -> expands offline pill while HasSidebarJumpTarget remains false.
            backend.IsServiceConnected = false;
            PumpUi(window);
            Assert.False(viewModel.HasSidebarJumpTarget);
            Assert.False(topBarIconBtn.IsVisible);
            Assert.True(topBarOfflineBtn.IsVisible);
            backend.IsServiceConnected = true;
            PumpUi(window);

            // Active operation -> expands busy pill with clickable jump target inside popover.
            viewModel.Sandboxes.SetSandboxBusy(ReviewSandboxId, SandboxBusyAction.Starting);
            PumpUi(window);
            Assert.True(viewModel.HasSidebarJumpTarget);
            Assert.True(topBarBusyBtn.IsVisible);
            Assert.False(topBarIconBtn.IsVisible);
            viewModel.Sandboxes.SetSandboxBusy(ReviewSandboxId, SandboxBusyAction.None);
            PumpUi(window);
            Assert.False(viewModel.HasSidebarJumpTarget);
            Assert.True(topBarIconBtn.IsVisible);

            // 2. Toast default position = bottom-right + live 4-corner updates + persistence.
            Assert.Equal("bottom-right", viewModel.Settings.SelectedToastPosition);
            Assert.Equal(HorizontalAlignment.Right, viewModel.ToastHorizontalAlignment);
            Assert.Equal(VerticalAlignment.Bottom, viewModel.ToastVerticalAlignment);
            Assert.Equal(new Thickness(0, 0, 20, 20), viewModel.ToastMargin);

            viewModel.Settings.SelectedToastPositionOption = viewModel.Settings.ToastPositionOptions.Single(o => o.Value == "top-left");
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.Equal(HorizontalAlignment.Left, viewModel.ToastHorizontalAlignment);
            Assert.Equal(VerticalAlignment.Top, viewModel.ToastVerticalAlignment);
            Assert.Equal(new Thickness(20, 58, 0, 0), viewModel.ToastMargin);
            Assert.Equal("top-left", backend.SentRequests.Last(r => r.Command == IpcCommands.UpdateSettings).Settings?.ToastPosition);

            viewModel.Settings.SelectedToastPositionOption = viewModel.Settings.ToastPositionOptions.Single(o => o.Value == "bottom-left");
            PumpUi(window);
            Assert.Equal(HorizontalAlignment.Left, viewModel.ToastHorizontalAlignment);
            Assert.Equal(VerticalAlignment.Bottom, viewModel.ToastVerticalAlignment);

            viewModel.Settings.SelectedToastPositionOption = viewModel.Settings.ToastPositionOptions.Single(o => o.Value == "top-right");
            PumpUi(window);
            Assert.Equal(HorizontalAlignment.Right, viewModel.ToastHorizontalAlignment);
            Assert.Equal(VerticalAlignment.Top, viewModel.ToastVerticalAlignment);

            viewModel.Settings.SelectedToastPositionOption = viewModel.Settings.ToastPositionOptions.Single(o => o.Value == "bottom-right");
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            // 3. Real-time Sandboxes: ZERO Save / Apply Network buttons, immediate + debounced auto-save, dim+spinner overlay, inline restart banner, template confirmation guard.
            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectSandboxById(ReviewSandboxId);
            PumpUi(window);

            SandboxesView sandboxesView = FindSingleDescendant<SandboxesView>(window);
            Assert.DoesNotContain(
                sandboxesView.GetVisualDescendants().OfType<Button>(),
                b => string.Equals(b.Content as string, Loc.Instance.SandboxesSaveChanges, StringComparison.Ordinal));
            Assert.DoesNotContain(
                sandboxesView.GetVisualDescendants().OfType<Button>(),
                b => string.Equals(b.Content as string, Loc.Instance.NetworkApplyPolicy, StringComparison.Ordinal));

            // Running sandbox disables template selector with clear tooltip.
            Assert.False(viewModel.Sandboxes.CanEditSelectedTemplate);
            Assert.Equal(Loc.Instance.SandboxesTemplateStopFirstTooltip, viewModel.Sandboxes.TemplateSelectorTooltip);

            // Slow async save displays dim + spinner overlay, then clears cleanly and shows inline restart banner.
            backend.ReturnRequiresRestartOnUpsert = true;
            gateNextSandboxSave = true;
            int saveCountBefore = backend.SentRequests.Count(r => r.Command == IpcCommands.SaveSandbox);
            viewModel.Sandboxes.EditPinnedOnHome = !viewModel.Sandboxes.EditPinnedOnHome;
            PumpUi(window);
            Assert.True(viewModel.Sandboxes.IsApplyingSettings);
            Assert.False(string.IsNullOrWhiteSpace(viewModel.Sandboxes.ApplyingSettingsText));

            slowSaveGate.SetResult(true);
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);

            Assert.False(viewModel.Sandboxes.IsApplyingSettings);
            Assert.Equal(saveCountBefore + 1, backend.SentRequests.Count(r => r.Command == IpcCommands.SaveSandbox));
            Assert.True(viewModel.Sandboxes.HasPendingRestartNotice);
            Assert.True(viewModel.Sandboxes.CanRestartSelectedNow);
            Assert.False(viewModel.HasActiveDialog);
            CaptureIfRequested(window, screenshotDir, "v136-sandboxes-realtime.png");
            backend.ReturnRequiresRestartOnUpsert = false;

            // Debounced slider auto-save on stopped persistent sandbox with 0 snapshots (DevSandboxId).
            viewModel.Sandboxes.SelectSandboxById(DevSandboxId);
            PumpUi(window);
            Assert.False(viewModel.Sandboxes.HasPendingRestartNotice);
            Assert.True(viewModel.Sandboxes.CanEditSelectedTemplate);

            viewModel.Sandboxes.AutoSaveDebounceDelayMs = 40;
            int sliderSavesBefore = backend.SentRequests.Count(r => r.Command == IpcCommands.SaveSandbox);
            viewModel.Sandboxes.EditProcessorCount = 6;
            viewModel.Sandboxes.EditMemoryLimitMb = 6144;
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);
            IpcRequest sliderSave = backend.SentRequests.Last(r => r.Command == IpcCommands.SaveSandbox);
            Assert.True(backend.SentRequests.Count(r => r.Command == IpcCommands.SaveSandbox) > sliderSavesBefore);
            Assert.Equal(6, sliderSave.Profile?.Resources.ProcessorCount);
            Assert.Equal(6144, sliderSave.Profile?.Resources.MemoryLimitMb);

            // Destructive Template Switch Confirmation Guard: Cancel reverts, Confirm sends SaveSandbox.
            TemplateOptionItem originalTpl = viewModel.Sandboxes.EditSelectedTemplate!;
            TemplateOptionItem otherTpl = viewModel.Sandboxes.TemplateOptions.First(t => !string.Equals(t.TemplateId, originalTpl.TemplateId, StringComparison.OrdinalIgnoreCase));
            int tplSavesBefore = backend.SentRequests.Count(r => r.Command == IpcCommands.SaveSandbox);

            viewModel.Sandboxes.EditSelectedTemplate = otherTpl;
            PumpUi(window);
            Assert.True(viewModel.HasActiveDialog);
            Assert.Equal(Loc.Instance.DialogSwitchTemplateTitle, viewModel.ActiveDialog!.Title);

            // Cancel reverts cleanly without IPC.
            viewModel.ActiveDialog.ExecuteCancelCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.HasActiveDialog);
            Assert.Equal(originalTpl.TemplateId, viewModel.Sandboxes.EditSelectedTemplate?.TemplateId);
            Assert.Equal(tplSavesBefore, backend.SentRequests.Count(r => r.Command == IpcCommands.SaveSandbox));

            // Confirm applies template switch.
            viewModel.Sandboxes.EditSelectedTemplate = otherTpl;
            PumpUi(window);
            Assert.True(viewModel.HasActiveDialog);
            await viewModel.ActiveDialog!.ExecutePrimaryCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.False(viewModel.HasActiveDialog);
            Assert.Equal(otherTpl.TemplateId, backend.SentRequests.Last(r => r.Command == IpcCommands.SaveSandbox).Profile?.TemplateId);

            // 4. Activity right-side 1/3 detail drawer + DiagnosticTrace + Escape close + screenshot.
            viewModel.Notifications.Clear();
            viewModel.NavigateActivityCommand.Execute(null);
            await viewModel.Activity.RefreshFromServiceAsync();
            PumpUi(window);

            ActivityTimelineItemViewModel traceEntry = viewModel.Activity.VisibleEntries.First(e => e.HasDiagnosticTrace);
            viewModel.Activity.SelectEntryCommand.Execute(traceEntry);
            PumpUi(window);

            Assert.True(viewModel.Activity.HasSelectedEntry);
            Assert.Same(traceEntry, viewModel.Activity.SelectedEntry);
            Assert.True(traceEntry.IsSelected);
            Assert.Contains("ComputeSystemId: standby-test", viewModel.Activity.FormatSelectedDetailForClipboard(), StringComparison.Ordinal);

            ActivityView activityView = FindSingleDescendant<ActivityView>(window);
            Border? drawer = activityView.FindControl<Border>("ActivityDetailDrawer");
            Assert.NotNull(drawer);
            Assert.True(drawer.IsVisible);
            CaptureIfRequested(window, screenshotDir, "v136-activity-drawer.png");

            // CopySelectedDetailCommand triggers toast.
            await viewModel.Activity.CopySelectedDetailCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.Contains(viewModel.Notifications, n => string.Equals(n.Body, Loc.Instance.ActivityDetailCopiedToast, StringComparison.Ordinal));

            // Escape closes detail drawer.
            window.KeyPressQwerty(PhysicalKey.Escape, RawInputModifiers.None);
            PumpUi(window);
            Assert.False(viewModel.Activity.HasSelectedEntry);
            Assert.False(drawer.IsVisible);

            // 5. Settings bottom sections: LogLevel, ExportDiagnostics, About version, Animations toggle + screenshot.
            viewModel.Notifications.Clear();
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.Settings.IsLogLevelStandard);
            Assert.True(viewModel.Settings.EnableAnimations);
            Assert.True(viewModel.EnableAnimations);
            Assert.DoesNotContain("NoAnimations", window.Classes);
            Assert.StartsWith("v", viewModel.Settings.AppVersionDisplay, StringComparison.Ordinal);

            viewModel.Settings.SetLogLevelDebugCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            Assert.True(viewModel.Settings.IsLogLevelDebug);
            Assert.Equal("debug", backend.SentRequests.Last(r => r.Command == IpcCommands.UpdateSettings).Settings?.LogLevel);

            await viewModel.Settings.ExportDiagnosticsCommand.ExecuteAsync(null);
            PumpUi(window);
            IpcRequest exportReq = Assert.Single(backend.SentRequests, r => r.Command == IpcCommands.ExportDiagnostics);
            Assert.NotNull(exportReq.Path);
            Assert.EndsWith(".zip", exportReq.Path, StringComparison.OrdinalIgnoreCase);

            viewModel.Settings.EnableAnimations = false;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.False(viewModel.EnableAnimations);
            Assert.Contains("NoAnimations", window.Classes);
            Assert.False(backend.SentRequests.Last(r => r.Command == IpcCommands.UpdateSettings).Settings?.EnableAnimations);

            viewModel.Settings.EnableAnimations = true;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.DoesNotContain("NoAnimations", window.Classes);

            // Scroll Settings to bottom to capture clean Logging & Diagnostics + About.
            viewModel.Notifications.Clear();
            ScrollViewer? settingsScroll = FindSingleDescendant<SettingsView>(window).FindControl<ScrollViewer>("SettingsScrollViewer");
            Assert.NotNull(settingsScroll);
            settingsScroll.Offset = new Vector(0, 1200);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "v136-settings-bottom.png");

            // 6. Base Images build card has NO redundant "%" TextBlock, and Home-only ISO shows error dialog.
            viewModel.NavigateBaseImagesCommand.Execute(null);
            viewModel.Library.SyncLiveBuildProgress(new BuildProgressInfo(
                OperationId: "op-no-pct",
                Stage: "Finalizing base image",
                PercentComplete: 72,
                IsCompleted: false,
                StageKey: "BuildStep.SealBaseImage",
                CompletedSteps:
                [
                    new BuildStepProgress("BuildStep.MountIsoDone", "Verified Windows 11 ISO"),
                ]));
            PumpUi(window);
            BaseImagesView baseImagesView = FindSingleDescendant<BaseImagesView>(window);
            Assert.DoesNotContain(
                baseImagesView.GetVisualDescendants().OfType<TextBlock>(),
                tb => tb.IsEffectivelyVisible && string.Equals(tb.Text?.Trim(), "72%", StringComparison.Ordinal));
            viewModel.Library.SyncLiveBuildProgress(null);

            backend.CustomIsoEditions =
            [
                new IsoEditionInfo(1, "Windows 11 Home", 15L * 1024 * 1024 * 1024, IsSupportedForRail: false),
            ];
            viewModel.Library.IsoPath = @"D:\ISOs\Win11_HomeOnly.iso";
            await viewModel.Library.InspectIsoCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.Empty(viewModel.Library.IsoEditions);
            Assert.True(viewModel.HasActiveDialog);
            Assert.Equal(Loc.Instance.LibraryIsoNoSupportedEditions, viewModel.ActiveDialog!.Message);
            viewModel.ActiveDialog.ExecutePrimaryCommand.Execute(null);
            PumpUi(window);

            // 7. Onboarding Home-only ISO stays on Step 1a, and Step 2 build card has NO redundant percentage text.
            viewModel.IsOnboardingActive = true;
            viewModel.Onboarding.CurrentStep = OnboardingStep.SelectIso;
            await viewModel.Onboarding.InspectIsoAsync(@"D:\ISOs\Win11_HomeOnly.iso");
            PumpUi(window);
            Assert.Equal(OnboardingStep.SelectIso, viewModel.Onboarding.CurrentStep);
            Assert.Empty(viewModel.Onboarding.IsoEditions);
            Assert.True(viewModel.HasActiveDialog);
            Assert.Equal(Loc.Instance.LibraryIsoNoSupportedEditions, viewModel.ActiveDialog!.Message);
            viewModel.ActiveDialog.ExecutePrimaryCommand.Execute(null);
            PumpUi(window);

            viewModel.Onboarding.ImageName = "Windows 11 Pro";
            viewModel.Onboarding.CurrentStep = OnboardingStep.Building;
            viewModel.Onboarding.ApplyBuildProgress(new BuildProgressInfo(
                OperationId: "op-ob-nopct",
                Stage: SandvisorLocalizer.Get("BuildStep.SealBaseImage"),
                PercentComplete: 78,
                IsCompleted: false,
                StageKey: "BuildStep.SealBaseImage",
                CompletedSteps:
                [
                    new BuildStepProgress("BuildStep.MountIsoDone", SandvisorLocalizer.Get("BuildStep.MountIsoDone")),
                    new BuildStepProgress("BuildStep.ApplyImageDone", SandvisorLocalizer.Format("BuildStep.ApplyImageDone", "Windows 11 Pro"), ["Windows 11 Pro"]),
                    new BuildStepProgress("BuildStep.ConfigureBootDone", SandvisorLocalizer.Get("BuildStep.ConfigureBootDone")),
                ]));
            PumpUi(window);

            OnboardingView onboardingView = FindSingleDescendant<OnboardingView>(window);
            Assert.DoesNotContain(
                onboardingView.GetVisualDescendants().OfType<TextBlock>(),
                tb => tb.IsEffectivelyVisible && string.Equals(tb.Text?.Trim(), "78%", StringComparison.Ordinal));
            CaptureIfRequested(window, screenshotDir, "v136-onboarding-no-pct.png");
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }

        // 8. Missing base image exposes sidebar jump target to Base Images.
        SandvisorStateDocument noImageState = seed with
        {
            BaseImages = [],
            Templates = [],
            Sandboxes = [],
            Settings = seed.Settings with { OnboardingCompleted = true },
        };
        var noImageBackend = new RecordingBackendClient(noImageState);
        using var noImageRail = new RecordingRailSessionController();
        using var noImageVm = new MainViewModel(noImageBackend, noImageRail);
        await noImageVm.RefreshStateAsync();
        Assert.True(noImageVm.HasSidebarJumpTarget);
        Assert.False(noImageVm.HasNoSidebarJumpTarget);
        noImageVm.JumpToActiveSidebarOperationCommand.Execute(null);
        Assert.Equal(NavigationSection.BaseImages, noImageVm.CurrentSection);
    }

    [AvaloniaFact]
    public async Task V140InspectorBehaviorGraphTablesPaginationSandboxStatusAndTemplateDefaults()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        SandvisorStateDocument seed = CreateSeedState("zh-CN");
        var backend = new RecordingBackendClient(seed, CreateSeedRunning());
        SandboxTelemetrySnapshot reviewSnapshot = CreateRichTelemetrySnapshot(ReviewSandboxId, "7-Zip Review Lab", isRunning: true);
        backend.SetTelemetry(ReviewSandboxId, reviewSnapshot);
        backend.SetTelemetry(DevSandboxId, CreateStoppedTelemetrySnapshot(DevSandboxId, "Dev Workspace"));

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 1. Settings -> Template Editor Defaults real-time auto-save + custom network dialog + screenshot.
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);

            SettingsView settingsView = FindSingleDescendant<SettingsView>(window);
            InfoTip templateDefaultsTip = Assert.Single(
                settingsView.GetVisualDescendants().OfType<InfoTip>(),
                tip => string.Equals(tip.Tip, Loc.Instance.TipSettingsTemplateDefaults, StringComparison.Ordinal));
            Assert.True(templateDefaultsTip.IsVisible);
            Assert.False(string.IsNullOrWhiteSpace(templateDefaultsTip.Tip));

            Assert.Equal("v1.0.0-beta.1", SettingsViewModel.FormatVersionDisplay("1.0.0-beta.1+abc123", new Version(1, 0, 0, 0)));
            Assert.Equal("v1.2.3", SettingsViewModel.FormatVersionDisplay("v1.2.3+deadbeef", new Version(1, 2, 3, 0)));
            Assert.Equal("v2.0.1", SettingsViewModel.FormatVersionDisplay(null, new Version(2, 0, 1, 0)));

            Assert.Equal(4, viewModel.Settings.TemplateCpuOption?.Value);
            Assert.Equal(4, viewModel.Settings.TemplateMemoryGbOption?.Value);
            Assert.Equal(NetworkIsolationMode.InternetOnly, viewModel.Settings.TemplateNetworkMode);
            Assert.Equal(Loc.Instance.HomePrefCustomNet, viewModel.Settings.TemplateCustomNetworkButtonLabel);
            Assert.Null(viewModel.Settings.TemplateCustomNetworkButtonTooltip);
            Assert.Equal(ClipboardMode.Bidirectional, viewModel.Settings.SelectedTemplateClipboard?.Value);

            viewModel.Settings.TemplateCpuOption = viewModel.Settings.CpuOptions.Single(c => c.Value == 8);
            viewModel.Settings.TemplateMemoryGbOption = viewModel.Settings.MemoryGbOptions.Single(m => m.Value == 8);
            viewModel.Settings.SelectedTemplateClipboard = viewModel.Settings.ClipboardOptions.Single(c => c.Value == ClipboardMode.HostToGuestOnly);

            await viewModel.Settings.SetTemplateNetworkCustomCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.True(viewModel.IsCustomNetworkDialogOpen);

            viewModel.CustomNetworkDialog.NetworkEditor.SelectModeCommand.Execute("StandardNat");
            viewModel.CustomNetworkDialog.NetworkEditor.NewRuleRemotePrefix = "10.20.30.0/24";
            viewModel.CustomNetworkDialog.NetworkEditor.NewRuleRemotePorts = "443,8443";
            viewModel.CustomNetworkDialog.NetworkEditor.AddWhitelistRuleCommand.Execute(null);
            viewModel.CustomNetworkDialog.ApplyCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            Assert.False(viewModel.IsCustomNetworkDialogOpen);
            Assert.Equal(NetworkIsolationMode.StandardNat, viewModel.Settings.TemplateNetworkMode);
            Assert.NotNull(viewModel.Settings.TemplateCustomNetworkProfile);
            Assert.Equal(NetworkIsolationMode.StandardNat, viewModel.Settings.TemplateCustomNetworkProfile.Mode);
            NetworkWhitelistRule templateVmRule = Assert.Single(viewModel.Settings.TemplateCustomNetworkProfile.WhitelistRules!);
            Assert.Equal("10.20.30.0/24", templateVmRule.RemoteAddressPrefix);
            Assert.Equal("443,8443", templateVmRule.RemotePorts);
            Assert.Equal(
                Loc.Instance.HomeCustomNetSummaryNat,
                viewModel.Settings.TemplateCustomNetworkButtonLabel);
            Assert.Equal(
                Loc.Instance.NetworkModeStandardNatTitle,
                viewModel.Settings.TemplateCustomNetworkButtonTooltip);

            SandvisorGlobalSettings savedTplSettings = backend.SentRequests.Last(r => r.Command == IpcCommands.UpdateSettings).Settings!;
            Assert.Equal(Math.Min(8, Environment.ProcessorCount), savedTplSettings.TemplateProcessorCount);
            Assert.Equal(8192, savedTplSettings.TemplateMemoryLimitMb);
            Assert.Equal(NetworkIsolationMode.StandardNat, savedTplSettings.TemplateNetworkMode);
            Assert.NotNull(savedTplSettings.TemplateCustomNetworkProfile);
            Assert.Equal(NetworkIsolationMode.StandardNat, savedTplSettings.TemplateCustomNetworkProfile.Mode);
            NetworkWhitelistRule persistedTplRule = Assert.Single(savedTplSettings.TemplateCustomNetworkProfile.WhitelistRules!);
            Assert.Equal("10.20.30.0/24", persistedTplRule.RemoteAddressPrefix);
            Assert.Equal("443,8443", persistedTplRule.RemotePorts);
            Assert.Equal(ClipboardMode.HostToGuestOnly, savedTplSettings.TemplateClipboardMode);

            ScrollViewer? settingsScroll = FindSingleDescendant<SettingsView>(window).FindControl<ScrollViewer>("SettingsScrollViewer");
            Assert.NotNull(settingsScroll);
            settingsScroll.Offset = new Vector(0, 620);
            PumpUi(window);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "v140-settings-tpl-defaults.png");

            // 2. Sandboxes -> FIRST Tab Status (KPIs, indented Process Tree, OpenSelectedInInspectorCommand) + screenshot.
            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectSandboxById(ReviewSandboxId);
            await viewModel.Sandboxes.RefreshSelectedTelemetryAsync();
            PumpUi(window);

            Assert.Equal(SandboxDetailTab.Status, viewModel.Sandboxes.SelectedDetailTab);
            Assert.True(viewModel.Sandboxes.IsTabStatus);
            Assert.Equal(6, viewModel.Sandboxes.StatusProcessCount);
            Assert.Equal(62, viewModel.Sandboxes.StatusFileCount);
            Assert.Equal(12, viewModel.Sandboxes.StatusRegistryCount);
            Assert.Equal(10, viewModel.Sandboxes.StatusNetworkCount);
            Assert.Equal(6, viewModel.Sandboxes.StatusProcessTree.Count);
            Assert.Equal(0, viewModel.Sandboxes.StatusProcessTree[0].Depth);
            Assert.Contains(viewModel.Sandboxes.StatusProcessTree, r => r.Depth >= 2);

            // Identical freshly-allocated telemetry poll must not clear/rebuild StatusProcessTree.
            StatusProcessTreeRowItem statusRootBeforePoll = viewModel.Sandboxes.StatusProcessTree[0];
            backend.SetTelemetry(
                ReviewSandboxId,
                reviewSnapshot with
                {
                    Processes = [.. reviewSnapshot.Processes],
                    Files = [.. reviewSnapshot.Files],
                    Registry = [.. reviewSnapshot.Registry],
                    Network = [.. reviewSnapshot.Network],
                });
            await viewModel.Sandboxes.RefreshSelectedTelemetryAsync();
            PumpUi(window);
            Assert.Same(statusRootBeforePoll, viewModel.Sandboxes.StatusProcessTree[0]);

            SandboxesView sandboxesView = FindSingleDescendant<SandboxesView>(window);
            List<string> sandboxTabLabels = sandboxesView
                .GetVisualDescendants()
                .OfType<Button>()
                .Where(b => b.Classes.Contains("TabBtn"))
                .Select(b => b.Content?.ToString() ?? string.Empty)
                .ToList();
            Assert.Equal(6, sandboxTabLabels.Count);
            Assert.Equal(Loc.Instance.SandboxesTabStatus, sandboxTabLabels[0]);

            AssertNoJargonInVisibleText(sandboxesView);
            CaptureIfRequested(window, screenshotDir, "v140-sandbox-status.png");

            // Clicking "Open in Inspector ->" navigates to Inspector with same sandbox pre-selected.
            viewModel.Sandboxes.OpenSelectedInInspectorCommand.Execute(null);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);

            Assert.Equal(NavigationSection.Inspector, viewModel.CurrentSection);
            Assert.True(viewModel.IsInspectorSelected);
            Assert.Equal(ReviewSandboxId, viewModel.Inspector.SelectedSandbox?.SandboxId);

            // 3. Inspector exact 6-tab order (Graph, ProcessTree, Artifacts, Files, Registry, Network) + plain sandbox dropdown names.
            InspectorView inspectorView = FindSingleDescendant<InspectorView>(window);
            List<string> inspectorTabLabels = inspectorView
                .GetVisualDescendants()
                .OfType<Button>()
                .Where(b => b.Classes.Contains("TabBtn"))
                .Select(b => b.Content?.ToString() ?? string.Empty)
                .ToList();
            Assert.Equal(
                [
                    Loc.Instance.InspectorTabGraph,
                    Loc.Instance.InspectorTabProcessTree,
                    Loc.Instance.InspectorTabArtifacts,
                    Loc.Instance.InspectorTabFiles,
                    Loc.Instance.InspectorTabRegistry,
                    Loc.Instance.InspectorTabNetwork,
                ],
                inspectorTabLabels);

            Assert.All(viewModel.Inspector.Sandboxes, s =>
            {
                Assert.DoesNotContain("Live", s.Name, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("Offline", s.Name, StringComparison.OrdinalIgnoreCase);
            });

            // 4. Graph Tab: nodes + edges, filter chips, reset layout, poll stability, animation timer lifecycle, node selection -> detail drawer + DumpProcessMemory + Light/Dark screenshots.
            Assert.True(viewModel.Inspector.IsTabGraph);
            Assert.True(viewModel.Inspector.HasGraphNodes);
            Assert.NotEmpty(viewModel.Inspector.GraphModel.Edges);

            // Identical ApplySnapshot poll (new instance with same content) must not replace GraphModel reference.
            BehaviorGraphModel graphBeforePoll = viewModel.Inspector.GraphModel;
            backend.SetTelemetry(
                ReviewSandboxId,
                reviewSnapshot with
                {
                    Processes = [.. reviewSnapshot.Processes],
                    Files = [.. reviewSnapshot.Files],
                    Registry = [.. reviewSnapshot.Registry],
                    Network = [.. reviewSnapshot.Network],
                });
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);
            Assert.Same(graphBeforePoll, viewModel.Inspector.GraphModel);

            // Switching Inspector tab Graph -> Files -> Graph stops and restarts animation timer cleanly when EnableAnimations == true.
            BehaviorGraphCanvas? graphCanvas = inspectorView.FindControl<BehaviorGraphCanvas>("BehaviorGraphControl");
            Assert.NotNull(graphCanvas);
            Assert.True(viewModel.Inspector.IsAnimationEnabled);
            Assert.True(graphCanvas.IsAnimationTimerRunning);

            viewModel.Inspector.SelectTabFilesCommand.Execute(null);
            PumpUi(window);
            Assert.False(graphCanvas.IsAnimationTimerRunning);

            viewModel.Inspector.SelectTabGraphCommand.Execute(null);
            PumpUi(window);
            Assert.True(graphCanvas.IsAnimationTimerRunning);

            int fullNodeCount = viewModel.Inspector.GraphModel.Nodes.Count;
            viewModel.Inspector.ToggleGraphFilesCommand.Execute(null);
            Assert.True(viewModel.Inspector.GraphModel.Nodes.Count < fullNodeCount);
            viewModel.Inspector.ToggleGraphFilesCommand.Execute(null);
            Assert.Equal(fullNodeCount, viewModel.Inspector.GraphModel.Nodes.Count);

            int resetVersionBefore = viewModel.Inspector.GraphLayoutResetVersion;
            viewModel.Inspector.ResetGraphLayoutCommand.Execute(null);
            Assert.Equal(resetVersionBefore + 1, viewModel.Inspector.GraphLayoutResetVersion);

            // Select an alive process node -> opens right-side 348px Detail Drawer with DumpProcessMemory action.
            BehaviorGraphNode procNode = viewModel.Inspector.GraphModel.Nodes.First(
                n => n.Kind == BehaviorGraphNodeKind.Process && n.Payload is TelemetryProcessRecord { IsAlive: true, ProcessId: 3180 });
            viewModel.Inspector.SelectGraphNode(procNode);
            PumpUi(window);

            Assert.True(viewModel.Inspector.HasDetailDrawer);
            Assert.True(viewModel.Inspector.SelectedDetail!.CanDumpMemory);
            Border? detailDrawer = inspectorView.FindControl<Border>("InspectorDetailDrawer");
            Assert.NotNull(detailDrawer);
            Assert.True(detailDrawer.IsVisible);
            Assert.Equal(348, detailDrawer.Width);

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "v140-inspector-graph-light.png");

            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "v140-inspector-graph-dark.png");

            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            // Live language switch + RefreshLocalizedText() updates GraphModel node sublabels, and en-US Top Bar has zero clipping with 348px Detail Drawer open at 1160x700 and 820x560.
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            viewModel.Inspector.RefreshLocalizedText();
            PumpUi(window);

            Assert.Contains(
                viewModel.Inspector.GraphModel.Nodes,
                n => n.Kind == BehaviorGraphNodeKind.File && string.Equals(n.SubLabel, "Created", StringComparison.Ordinal));
            Assert.Contains(
                viewModel.Inspector.GraphModel.Nodes,
                n => n.Kind == BehaviorGraphNodeKind.Registry && string.Equals(n.SubLabel, "Persistence", StringComparison.Ordinal));

            Button? offlineScanBtn = inspectorView.FindControl<Button>("OfflineScanButton");
            Button? exportAllBtn = inspectorView.FindControl<Button>("ExportAllArtifactsButton");
            Assert.NotNull(offlineScanBtn);
            Assert.NotNull(exportAllBtn);

            Point? exportLeft1160 = exportAllBtn.TranslatePoint(new Point(0, 0), inspectorView);
            Point? exportRight1160 = exportAllBtn.TranslatePoint(new Point(exportAllBtn.Bounds.Width, 0), inspectorView);
            Point? scanRight1160 = offlineScanBtn.TranslatePoint(new Point(offlineScanBtn.Bounds.Width, 0), inspectorView);
            Assert.NotNull(exportLeft1160);
            Assert.NotNull(exportRight1160);
            Assert.NotNull(scanRight1160);
            Assert.True(exportAllBtn.Bounds.Width > 100);
            Assert.True(scanRight1160.Value.X <= exportLeft1160.Value.X + 0.5);
            Assert.True(
                exportRight1160.Value.X <= inspectorView.Bounds.Width + 0.5,
                $"ExportAllArtifactsButton clipped at 1160x700: right={exportRight1160.Value.X:F1}, viewWidth={inspectorView.Bounds.Width:F1}");

            window.Width = 820;
            window.Height = 560;
            PumpUi(window);

            Point? exportLeft820 = exportAllBtn.TranslatePoint(new Point(0, 0), inspectorView);
            Point? exportRight820 = exportAllBtn.TranslatePoint(new Point(exportAllBtn.Bounds.Width, 0), inspectorView);
            Point? scanRight820 = offlineScanBtn.TranslatePoint(new Point(offlineScanBtn.Bounds.Width, 0), inspectorView);
            Assert.NotNull(exportLeft820);
            Assert.NotNull(exportRight820);
            Assert.NotNull(scanRight820);
            Assert.True(scanRight820.Value.X <= exportLeft820.Value.X + 0.5);
            Assert.True(
                exportRight820.Value.X <= inspectorView.Bounds.Width + 0.5,
                $"ExportAllArtifactsButton clipped at 820x560: right={exportRight820.Value.X:F1}, viewWidth={inspectorView.Bounds.Width:F1}");

            window.Width = 1160;
            window.Height = 700;
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            viewModel.Inspector.RefreshLocalizedText();
            PumpUi(window);

            Assert.Contains(
                viewModel.Inspector.GraphModel.Nodes,
                n => n.Kind == BehaviorGraphNodeKind.File && string.Equals(n.SubLabel, "新建", StringComparison.Ordinal));

            // DumpProcessMemory sends IPC with target PID and pops Toast.
            await viewModel.Inspector.DumpProcessMemoryCommand.ExecuteAsync(null);
            PumpUi(window);
            IpcRequest dumpReq = Assert.Single(backend.SentRequests, r => r.Command == IpcCommands.DumpProcessMemory);
            Assert.Equal(ReviewSandboxId, dumpReq.DumpProcessMemory?.SandboxId);
            Assert.Equal(3180, dumpReq.DumpProcessMemory?.ProcessId);
            Assert.EndsWith(".dmp", dumpReq.DumpProcessMemory?.OutputFilePath, StringComparison.OrdinalIgnoreCase);

            // 5. Process Tree Tab: ALL 5 columns sortable + search + filter.
            viewModel.Inspector.CloseDetailDrawerCommand.Execute(null);
            viewModel.Inspector.SelectTabProcessTreeCommand.Execute(null);
            PumpUi(window);

            foreach (string col in new[] { "Pid", "ImageName", "ParentPid", "Status", "StartedAt" })
            {
                viewModel.Inspector.SortProcessesByCommand.Execute(col);
                Assert.False(viewModel.Inspector.ProcessSortDescending);
                viewModel.Inspector.SortProcessesByCommand.Execute(col);
                Assert.True(viewModel.Inspector.ProcessSortDescending);
            }

            Assert.Contains("↓", viewModel.Inspector.ProcHeaderStarted, StringComparison.Ordinal);

            viewModel.Inspector.ApplyFilterPresetCommand.Execute(
                viewModel.Inspector.ActiveTabPresets.Single(p => p.Key == "Exited"));
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.True(viewModel.Inspector.HasActiveTabFilters);
            Assert.NotEmpty(viewModel.Inspector.PagedProcesses);
            Assert.All(viewModel.Inspector.PagedProcesses, r => Assert.False(r.IsAlive));
            viewModel.Inspector.ClearTabFilters(InspectorTab.ProcessTree);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.False(viewModel.Inspector.HasActiveTabFilters);
            viewModel.Inspector.ProcessSearchText = "powershell";
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.Equal(2, viewModel.Inspector.PagedProcesses.Count);
            viewModel.Inspector.ProcessSearchText = "certutil";
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.Single(viewModel.Inspector.PagedProcesses);
            viewModel.Inspector.ProcessSearchText = string.Empty;
            await viewModel.Inspector.WaitForPendingPageQueryAsync();

            // 6. Files Tab: "Created" -> "新建", 50/page pagination (Page 1 -> Page 2), ALL 7 columns sortable, search + filter, Extract single & all + screenshot.
            viewModel.Inspector.SelectTabFilesCommand.Execute(null);
            PumpUi(window);

            Assert.Equal(50, viewModel.Inspector.PagedFiles.Count);
            Assert.Equal(1, viewModel.Inspector.ActivePage);
            Assert.Equal(2, viewModel.Inspector.ActiveTotalPages);
            Assert.Equal(62, viewModel.Inspector.ActiveTotalCount);
            Assert.False(viewModel.Inspector.CanGoPreviousPage);
            Assert.True(viewModel.Inspector.CanGoNextPage);
            Assert.Contains(viewModel.Inspector.PagedFiles, f => string.Equals(f.ActionDisplay, "新建", StringComparison.Ordinal));
            Assert.DoesNotContain(viewModel.Inspector.PagedFiles, f => f.ActionDisplay.Contains("释放", StringComparison.Ordinal));

            viewModel.Inspector.NextPageCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(2, viewModel.Inspector.ActivePage);
            Assert.Equal(12, viewModel.Inspector.PagedFiles.Count);
            Assert.True(viewModel.Inspector.CanGoPreviousPage);
            Assert.False(viewModel.Inspector.CanGoNextPage);

            viewModel.Inspector.PreviousPageCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(1, viewModel.Inspector.ActivePage);
            Assert.Equal(50, viewModel.Inspector.PagedFiles.Count);

            foreach (string col in new[] { "Timestamp", "Action", "Path", "Process", "Size", "Sequence" })
            {
                viewModel.Inspector.SortFilesByCommand.Execute(col);
                Assert.False(viewModel.Inspector.FileSortDescending);
                viewModel.Inspector.SortFilesByCommand.Execute(col);
                Assert.True(viewModel.Inspector.FileSortDescending);
            }

            // Reset to Sequence asc, select extractable file row -> detail drawer + ExtractSingleArtifact + ExtractAllArtifacts + screenshot.
            viewModel.Inspector.SortFilesByCommand.Execute("Sequence");
            Assert.False(viewModel.Inspector.FileSortDescending);
            InspectorFileRow extractableRow = viewModel.Inspector.PagedFiles.First(f => f.CanExtract);
            viewModel.Inspector.SelectFileRowCommand.Execute(extractableRow);
            PumpUi(window);
            Assert.True(viewModel.Inspector.HasDetailDrawer);
            Assert.True(viewModel.Inspector.SelectedDetail!.CanExtractArtifact);

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "v140-inspector-files.png");

            await viewModel.Inspector.ExtractSingleArtifactCommand.ExecuteAsync(null);
            await viewModel.Inspector.ExtractAllArtifactsCommand.ExecuteAsync(null);
            PumpUi(window);

            List<IpcRequest> extractReqs = backend.SentRequests.Where(r => r.Command == IpcCommands.ExtractArtifacts).ToList();
            Assert.Equal(2, extractReqs.Count);
            Assert.Single(extractReqs[0].ExtractArtifacts!.GuestPaths!);
            Assert.Equal(extractableRow.Path, extractReqs[0].ExtractArtifacts!.GuestPaths![0]);
            Assert.Null(extractReqs[1].ExtractArtifacts!.GuestPaths);

            // Search + filter on Files.
            viewModel.Inspector.ApplyFilterPresetCommand.Execute(
                viewModel.Inspector.ActiveTabPresets.Single(p => p.Key == "Extractable"));
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.True(viewModel.Inspector.HasActiveTabFilters);
            Assert.NotEmpty(viewModel.Inspector.PagedFiles);
            Assert.All(viewModel.Inspector.PagedFiles, f => Assert.True(f.CanExtract));
            viewModel.Inspector.ClearTabFilters(InspectorTab.Files);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.False(viewModel.Inspector.HasActiveTabFilters);
            viewModel.Inspector.FileSearchText = "updater.dll";
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.NotEmpty(viewModel.Inspector.PagedFiles);
            viewModel.Inspector.FileSearchText = string.Empty;
            await viewModel.Inspector.WaitForPendingPageQueryAsync();

            // Escape closes Inspector detail drawer cleanly.
            window.KeyPressQwerty(PhysicalKey.Escape, RawInputModifiers.None);
            PumpUi(window);
            Assert.False(viewModel.Inspector.HasDetailDrawer);

            // 7. Registry Tab: ALL 5 columns sortable + persistence filter + search.
            viewModel.Inspector.SelectTabRegistryCommand.Execute(null);
            PumpUi(window);
            foreach (string col in new[] { "Timestamp", "Action", "KeyPath", "Process", "Sequence" })
            {
                viewModel.Inspector.SortRegistryByCommand.Execute(col);
                Assert.False(viewModel.Inspector.RegistrySortDescending);
                viewModel.Inspector.SortRegistryByCommand.Execute(col);
                Assert.True(viewModel.Inspector.RegistrySortDescending);
            }

            viewModel.Inspector.ApplyFilterPresetCommand.Execute(
                viewModel.Inspector.ActiveTabPresets.Single(p => p.Key == "Persistence"));
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.True(viewModel.Inspector.HasActiveTabFilters);
            Assert.NotEmpty(viewModel.Inspector.PagedRegistry);
            Assert.All(viewModel.Inspector.PagedRegistry, r => Assert.True(r.IsPersistence));
            viewModel.Inspector.ClearTabFilters(InspectorTab.Registry);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.False(viewModel.Inspector.HasActiveTabFilters);

            // 8. Network Tab: ALL 6 columns sortable + blocked filter + search.
            viewModel.Inspector.SelectTabNetworkCommand.Execute(null);
            PumpUi(window);
            foreach (string col in new[] { "Timestamp", "Protocol", "Destination", "Process", "Status", "Sequence" })
            {
                viewModel.Inspector.SortNetworkByCommand.Execute(col);
                Assert.False(viewModel.Inspector.NetworkSortDescending);
                viewModel.Inspector.SortNetworkByCommand.Execute(col);
                Assert.True(viewModel.Inspector.NetworkSortDescending);
            }

            viewModel.Inspector.ApplyFilterPresetCommand.Execute(
                viewModel.Inspector.ActiveTabPresets.Single(p => p.Key == "Blocked"));
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.True(viewModel.Inspector.HasActiveTabFilters);
            Assert.NotEmpty(viewModel.Inspector.PagedNetwork);
            Assert.All(viewModel.Inspector.PagedNetwork, n => Assert.True(n.IsBlocked));
            viewModel.Inspector.ClearTabFilters(InspectorTab.Network);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.False(viewModel.Inspector.HasActiveTabFilters);

            // 9. Offline scan disabled while running (with clear tooltip), enabled on stopped sandbox -> RunOfflineDiskScan IPC.
            Assert.False(viewModel.Inspector.CanRunOfflineScan);
            Assert.Equal(Loc.Instance.InspectorOfflineScanStopFirstTooltip, viewModel.Inspector.OfflineScanTooltip);

            viewModel.Inspector.SelectSandboxById(DevSandboxId);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);

            Assert.False(viewModel.Inspector.IsSelectedRunning);
            Assert.True(viewModel.Inspector.CanRunOfflineScan);

            await viewModel.Inspector.OfflineScanCommand.ExecuteAsync(null);
            PumpUi(window);

            IpcRequest scanReq = Assert.Single(backend.SentRequests, r => r.Command == IpcCommands.RunOfflineDiskScan);
            Assert.Equal(DevSandboxId, scanReq.SandboxId);
            Assert.True(viewModel.Inspector.HasExtractableFiles);

            // Verify zero engineering jargon anywhere in InspectorView visible text.
            AssertNoJargonInVisibleText(inspectorView);

            // 10. Template Maintenance session resolves TemplateClipboardMode from settings (e.g. Disabled).
            viewModel.NavigateSettingsCommand.Execute(null);
            viewModel.Settings.SelectedTemplateClipboard = viewModel.Settings.ClipboardOptions.Single(c => c.Value == ClipboardMode.Disabled);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            TemplateItemViewModel devTpl = viewModel.Library.Templates.Single(t => t.Id == DevTemplateId);
            await viewModel.Library.CloneTemplateCommand.ExecuteAsync(devTpl);
            PumpUi(window);

            TemplateItemViewModel clonedEditableTpl = viewModel.Library.Templates.First(t => t.CanEdit);
            await viewModel.Library.StartMaintenanceCommand.ExecuteAsync(clonedEditableTpl);
            PumpUi(window);

            RailLaunchCall maintLaunch = rail.LaunchCalls.Last();
            Assert.Equal($"maint-{clonedEditableTpl.Id}", maintLaunch.SandboxId);
            Assert.NotNull(maintLaunch.Redirection);
            Assert.Equal(ClipboardMode.Disabled, maintLaunch.Redirection.Clipboard);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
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

    [AvaloniaFact]
    public async Task V142ArtifactsTabInfiniteGraphViewportSettingsBehaviorToggleAndScreenshots()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        DateTimeOffset t0 = DateTimeOffset.UtcNow.AddMinutes(-2);
        SandvisorStateDocument seed = CreateSeedState("zh-CN");
        var backend = new RecordingBackendClient(seed, CreateSeedRunning());

        // Build snapshot specifically exercising Artifacts deduplication, transient .tmp exclusion, DiskDiff source, and >50 items pagination.
        SandboxTelemetrySnapshot baseSnap = CreateRichTelemetrySnapshot(ReviewSandboxId, "7-Zip Review Lab", isRunning: true);
        List<TelemetryFileEvent> artifactFiles = [];
        long seq = 1;

        // 1. Create + Modify same path (different casing) -> MUST merge into 1 row preserving "Created" + latest size/SHA-256/timestamp.
        artifactFiles.Add(new TelemetryFileEvent(
            seq++, t0.AddSeconds(1), "Created",
            @"C:\Users\admin\AppData\Roaming\AppCache\alpha_drop.dll",
            "installer.exe", 2048, 1024, null, CanExtract: true, TelemetrySource.LiveKernel));
        artifactFiles.Add(new TelemetryFileEvent(
            seq++, t0.AddSeconds(5), "Modified",
            @"C:\Users\admin\AppData\Roaming\AppCache\ALPHA_DROP.DLL",
            "installer.exe", 2048, 81920,
            "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce",
            CanExtract: true, TelemetrySource.LiveKernel));

        // 2. Create + Delete of transient .tmp -> MUST be excluded from Artifacts, STILL visible in Files tab!
        artifactFiles.Add(new TelemetryFileEvent(
            seq++, t0.AddSeconds(2), "Created",
            @"C:\Users\admin\AppData\Local\Temp\scratch_ephemeral.tmp",
            "installer.exe", 2048, 512, null, CanExtract: true, TelemetrySource.LiveKernel));
        artifactFiles.Add(new TelemetryFileEvent(
            seq++, t0.AddSeconds(4), "Deleted",
            @"C:\Users\admin\AppData\Local\Temp\scratch_ephemeral.tmp",
            "installer.exe", 2048, 0, null, CanExtract: false, TelemetrySource.LiveKernel));

        // 3. DiskDiff artifact for source filter testing.
        artifactFiles.Add(new TelemetryFileEvent(
            seq++, t0.AddSeconds(6), "Created",
            @"C:\Users\admin\AppData\Roaming\OfflineDrop\disk_forensic.bin",
            "DiskDiff", 0, 65536,
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            CanExtract: true, TelemetrySource.DiskDiff));

        // 4. Non-concrete device path -> ignored by Artifacts inventory.
        artifactFiles.Add(new TelemetryFileEvent(
            seq++, t0.AddSeconds(7), "Created",
            @"\Device\HarddiskVolume3\Windows\Temp\internal.dat",
            "installer.exe", 2048, 256, null, CanExtract: false, TelemetrySource.LiveKernel));

        // 5. 54 more surviving concrete artifacts (total surviving = 56 -> Page 1: 50, Page 2: 6).
        for (int i = 1; i <= 54; i++)
        {
            bool extractable = i <= 40;
            artifactFiles.Add(new TelemetryFileEvent(
                seq++, t0.AddSeconds(10 + i),
                i % 3 == 0 ? "Modified" : "Created",
                $@"C:\Users\admin\AppData\Local\Temp\payload_{i:000}.dat",
                i % 2 == 0 ? "powershell.exe" : "7z2409-x64.exe",
                i % 2 == 0 ? 3180 : 2048,
                2048L * i,
                extractable ? $"a1b2c3d4e5f60718293a4b5c6d7e8f90{i:x32}"[..64] : null,
                CanExtract: extractable,
                Source: TelemetrySource.LiveKernel));
        }

        SandboxTelemetrySnapshot richV142 = baseSnap with
        {
            Files = artifactFiles,
            LastSequence = seq + 100,
        };
        backend.SetTelemetry(ReviewSandboxId, richV142);
        backend.SetTelemetry(DevSandboxId, CreateStoppedTelemetrySnapshot(DevSandboxId, "Dev Workspace"));

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            viewModel.NavigateInspectorCommand.Execute(null);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);

            InspectorView inspectorView = FindSingleDescendant<InspectorView>(window);
            BehaviorGraphCanvas? graphCanvas = inspectorView.FindControl<BehaviorGraphCanvas>("BehaviorGraphControl");
            Assert.NotNull(graphCanvas);

            // 1. Capture Light & Dark Graph screenshots (showing zoom chip + infinite dot-grid canvas).
            viewModel.Notifications.Clear();
            Assert.Equal("100%", viewModel.Inspector.ZoomDisplayText);
            Assert.Equal(1.0, graphCanvas.ZoomScale, precision: 3);
            Assert.Equal(default, graphCanvas.PanOffset);
            CaptureIfRequested(window, screenshotDir, "v142-inspector-graph-light.png");

            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "v142-inspector-graph-dark.png");

            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            // 2. Infinite Graph Viewport: empty-canvas pan updates PanOffset, wheel zoom updates ZoomScale, ResetLayout resets both!
            Point? canvasOrigin = graphCanvas.TranslatePoint(new Point(0, 0), window);
            Assert.NotNull(canvasOrigin);
            Point emptyLocal = new(24, graphCanvas.Bounds.Height - 24);
            Point dragStart = canvasOrigin.Value + emptyLocal;
            Point dragEnd = dragStart + new Point(110, -65);

            window.MouseDown(dragStart, MouseButton.Left, RawInputModifiers.None);
            window.MouseMove(dragEnd, RawInputModifiers.None);
            window.MouseUp(dragEnd, MouseButton.Left, RawInputModifiers.None);
            PumpUi(window);

            Assert.InRange(graphCanvas.PanOffset.X, 105.0, 115.0);
            Assert.InRange(graphCanvas.PanOffset.Y, -70.0, -60.0);

            Point zoomPoint = canvasOrigin.Value + new Point(graphCanvas.Bounds.Width * 0.5, graphCanvas.Bounds.Height * 0.5);
            window.MouseWheel(zoomPoint, new Vector(0, 2), RawInputModifiers.None);
            PumpUi(window);

            Assert.True(graphCanvas.ZoomScale > 1.05, $"Expected zoom > 1.05 after wheel up, got {graphCanvas.ZoomScale:F3}");
            Assert.NotEqual("100%", viewModel.Inspector.ZoomDisplayText);

            // Verify WorldToScreen / ScreenToWorld round-trip identity under pan + zoom.
            Point sampleWorld = new(240, 180);
            Point roundTripped = graphCanvas.ScreenToWorld(graphCanvas.WorldToScreen(sampleWorld));
            Assert.InRange(roundTripped.X, sampleWorld.X - 0.01, sampleWorld.X + 0.01);
            Assert.InRange(roundTripped.Y, sampleWorld.Y - 0.01, sampleWorld.Y + 0.01);

            viewModel.Inspector.ResetGraphLayoutCommand.Execute(null);
            PumpUi(window);

            Assert.Equal(default, graphCanvas.PanOffset);
            Assert.Equal(1.0, graphCanvas.ZoomScale, precision: 3);
            Assert.Equal("100%", viewModel.Inspector.ZoomDisplayText);

            // 3. Dedicated Artifacts (衍生物) Tab: deduplication, transient .tmp exclusion, Name asc default sort, ALL 6 cols sortable, search, filter, 50/page pagination, single-row extract + screenshot.
            viewModel.Inspector.SelectTabArtifactsCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.Inspector.IsTabArtifacts);
            Assert.Equal(ArtifactSortColumn.Name, viewModel.Inspector.ArtifactSortColumn);
            Assert.False(viewModel.Inspector.ArtifactSortDescending);
            Assert.Equal(56, viewModel.Inspector.ActiveTotalCount);
            Assert.Equal(50, viewModel.Inspector.PagedArtifacts.Count);
            Assert.Equal(1, viewModel.Inspector.ActivePage);
            Assert.Equal(2, viewModel.Inspector.ActiveTotalPages);
            Assert.True(viewModel.Inspector.CanGoNextPage);

            // First item by Name asc must be alpha_drop.dll, deduplicated from Create + Modify preserving "Created" + merged 81920 bytes & SHA-256!
            InspectorArtifactRow firstArtifact = viewModel.Inspector.PagedArtifacts[0];
            Assert.Equal("alpha_drop.dll", firstArtifact.FileName);
            Assert.Equal("Created", firstArtifact.InitialAction);
            Assert.Equal(81920, firstArtifact.SizeBytes);
            Assert.Equal("4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce", firstArtifact.Sha256);

            // Transient .tmp must NOT exist in Artifacts across either page, while remaining visible in Files tab!
            Assert.DoesNotContain(viewModel.Inspector.PagedArtifacts, a => a.FileName.Contains("scratch_ephemeral", StringComparison.OrdinalIgnoreCase));
            viewModel.Inspector.NextPageCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(2, viewModel.Inspector.ActivePage);
            Assert.Equal(6, viewModel.Inspector.PagedArtifacts.Count);
            Assert.DoesNotContain(viewModel.Inspector.PagedArtifacts, a => a.FileName.Contains("scratch_ephemeral", StringComparison.OrdinalIgnoreCase));
            viewModel.Inspector.PreviousPageCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(1, viewModel.Inspector.ActivePage);

            // Select first artifact row -> opens right-side Detail Drawer showing SHA-256 and Extract button; capture screenshot!
            viewModel.Inspector.SelectArtifactRowCommand.Execute(firstArtifact);
            PumpUi(window);
            Assert.True(viewModel.Inspector.HasDetailDrawer);
            Assert.Equal("alpha_drop.dll", viewModel.Inspector.SelectedDetail!.Title);
            Assert.Contains("4e07408562bedb8b", viewModel.Inspector.SelectedDetail.MonospaceText, StringComparison.Ordinal);
            Assert.True(viewModel.Inspector.SelectedDetail.CanExtractArtifact);

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "v142-inspector-artifacts.png");

            // Inline single-row extract button dispatches ExtractArtifacts for that exact artifact path.
            int extractCountBefore = backend.SentRequests.Count(r => r.Command == IpcCommands.ExtractArtifacts);
            await viewModel.Inspector.ExtractSingleArtifactRowCommand.ExecuteAsync(firstArtifact);
            PumpUi(window);
            List<IpcRequest> newExtracts = backend.SentRequests
                .Where(r => r.Command == IpcCommands.ExtractArtifacts)
                .Skip(extractCountBefore)
                .ToList();
            IpcRequest rowExtract = Assert.Single(newExtracts);
            Assert.Equal(firstArtifact.Path, Assert.Single(rowExtract.ExtractArtifacts!.GuestPaths!));

            // ALL 6 Artifacts columns sortable (Name, Path, Process, Size, LastWrite, Action).
            foreach (string col in new[] { "Path", "Process", "Size", "LastWrite", "Action", "Name" })
            {
                viewModel.Inspector.SortArtifactsByCommand.Execute(col);
                Assert.False(viewModel.Inspector.ArtifactSortDescending);
                viewModel.Inspector.SortArtifactsByCommand.Execute(col);
                Assert.True(viewModel.Inspector.ArtifactSortDescending);
            }

            // Filter presets: DiskScan & Extractable + Search box.
            viewModel.Inspector.ApplyFilterPresetCommand.Execute(
                viewModel.Inspector.ActiveTabPresets.Single(p => p.Key == "DiskScan"));
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.True(viewModel.Inspector.HasActiveTabFilters);
            Assert.Single(viewModel.Inspector.PagedArtifacts);
            Assert.Equal("disk_forensic.bin", viewModel.Inspector.PagedArtifacts[0].FileName);

            viewModel.Inspector.ApplyFilterPresetCommand.Execute(
                viewModel.Inspector.ActiveTabPresets.Single(p => p.Key == "Extractable"));
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.True(viewModel.Inspector.HasActiveTabFilters);
            Assert.NotEmpty(viewModel.Inspector.PagedArtifacts);
            Assert.All(viewModel.Inspector.PagedArtifacts, a => Assert.True(a.CanExtract));

            viewModel.Inspector.ClearTabFilters(InspectorTab.Artifacts);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.False(viewModel.Inspector.HasActiveTabFilters);
            viewModel.Inspector.ArtifactSearchText = "alpha_drop";
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.Single(viewModel.Inspector.PagedArtifacts);
            viewModel.Inspector.ArtifactSearchText = string.Empty;
            await viewModel.Inspector.WaitForPendingPageQueryAsync();

            // Verify transient .tmp is STILL visible in chronological Files tab.
            viewModel.Inspector.SelectTabFilesCommand.Execute(null);
            viewModel.Inspector.FileSearchText = "scratch_ephemeral.tmp";
            Assert.Equal(2, viewModel.Inspector.PagedFiles.Count);
            viewModel.Inspector.FileSearchText = string.Empty;
            viewModel.Inspector.CloseDetailDrawerCommand.Execute(null);

            // 4. Settings -> Behavior Analysis section (default toggle + storage quota) + per-sandbox monitoring toggle + Inspector disabled banner!
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.Settings.EnableBehaviorMonitoring);
            Assert.Equal(1024, viewModel.Settings.SelectedMaxTelemetryStorage?.ValueMb);
            ScrollViewer? settingsScroll = FindSingleDescendant<SettingsView>(window).FindControl<ScrollViewer>("SettingsScrollViewer");
            Assert.NotNull(settingsScroll);
            settingsScroll.Offset = new Vector(0, 760);
            PumpUi(window);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "v142-settings-behavior.png");

            // Toggle OFF global default -> persists EnableBehaviorMonitoring = false (default for new sandboxes).
            viewModel.Settings.EnableBehaviorMonitoring = false;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            Assert.False(backend.SentRequests.Last(r => r.Command == IpcCommands.UpdateSettings).Settings?.EnableBehaviorMonitoring);

            // Inspector displays calm hairline disabled banner on stopped DevSandbox (which inherits global false), while keeping Offline scan usable.
            viewModel.NavigateInspectorCommand.Execute(null);
            viewModel.Inspector.SelectSandboxById(DevSandboxId);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);

            inspectorView = FindSingleDescendant<InspectorView>(window);
            Assert.False(viewModel.Inspector.IsMonitoringEnabled);
            Assert.True(viewModel.Inspector.IsMonitoringDisabled);
            Border? disabledBanner = inspectorView.FindControl<Border>("MonitoringDisabledBanner");
            Assert.NotNull(disabledBanner);
            Assert.True(disabledBanner.IsVisible);
            Assert.True(viewModel.Inspector.CanRunOfflineScan);
            AssertNoJargonInVisibleText(inspectorView);

            // Clicking banner link navigates directly to Sandboxes -> General tab for this sandbox!
            viewModel.Inspector.OpenSelectedSandboxSettingsCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.Sandboxes, viewModel.CurrentSection);
            Assert.Equal(SandboxDetailTab.General, viewModel.Sandboxes.SelectedDetailTab);

            // Re-enable cleanly on that sandbox -> remounted InspectorView hides the banner.
            viewModel.Sandboxes.EditEnableBehaviorMonitoring = true;
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            viewModel.NavigateInspectorCommand.Execute(null);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);
            InspectorView remountedInspectorView = FindSingleDescendant<InspectorView>(window);
            Border? remountedBanner = remountedInspectorView.FindControl<Border>("MonitoringDisabledBanner");
            Assert.NotNull(remountedBanner);
            Assert.True(viewModel.Inspector.IsMonitoringEnabled);
            Assert.False(remountedBanner.IsVisible);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task LaunchReadinessWaitResolvesImmediatelyOnWindowCountAndCleanlyOnWindowlessProcess()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        var backend = new RecordingBackendClient(CreateSeedState("en-US"));
        using var rail = new RecordingRailSessionController
        {
            AutoEmitWindowReadyOnLaunch = false,
        };
        using var viewModel = new MainViewModel(backend, rail)
        {
            HomeLaunchResetDelayMs = 0,
            LaunchReadinessTimeout = TimeSpan.FromSeconds(10),
            WindowlessProcessGrace = TimeSpan.FromSeconds(5),
            LaunchReadinessPollInterval = TimeSpan.FromMilliseconds(40),
        };

        await viewModel.RefreshStateAsync();

        string tempFile = Path.Combine(Path.GetTempPath(), $"sv-ready-{Guid.NewGuid():N}.txt");
        await File.WriteAllTextAsync(tempFile, "readiness");
        try
        {
            // Case 1: GUI window readiness — stays in Launching step until WindowCountChanged(1) fires, then resolves immediately!
            Task guiLaunchTask = viewModel.HandleDroppedPathAsync(tempFile);

            // Wait until ConnectAndLaunchAsync has fired (rail.LaunchCalls populated).
            DateTime deadline = DateTime.UtcNow.AddSeconds(2);
            while (rail.LaunchCalls.Count == 0 && DateTime.UtcNow < deadline)
            {
                await Task.Delay(10);
            }

            Assert.Single(rail.LaunchCalls);
            Assert.True(viewModel.IsHomeLaunching);
            Assert.False(guiLaunchTask.IsCompleted);
            Assert.Contains(viewModel.HomeLaunchSteps, s => s.MessageKey == "Home.LaunchStepLaunching" && !s.IsCompleted);

            string guiSandboxId = rail.LaunchCalls[0].SandboxId;
            var swGui = System.Diagnostics.Stopwatch.StartNew();
            rail.EmitWindowCount(guiSandboxId, 1);
            await guiLaunchTask.WaitAsync(TimeSpan.FromSeconds(2));
            swGui.Stop();

            Assert.True(swGui.Elapsed < TimeSpan.FromSeconds(1), $"Expected immediate resolve on WindowCountChanged(1), took {swGui.ElapsedMilliseconds}ms");
            Assert.False(viewModel.IsHomeLaunching);

            // Case 2: Windowless CLI / silent app fallback — no window ever arrives, resolves cleanly after WindowlessProcessGrace (120ms) without stalling for 10s timeout!
            viewModel.LaunchReadinessTimeout = TimeSpan.FromSeconds(10);
            viewModel.WindowlessProcessGrace = TimeSpan.FromMilliseconds(120);
            viewModel.LaunchReadinessPollInterval = TimeSpan.FromMilliseconds(30);

            var swWindowless = System.Diagnostics.Stopwatch.StartNew();
            await viewModel.HandleDroppedPathAsync(tempFile).WaitAsync(TimeSpan.FromSeconds(3));
            swWindowless.Stop();

            Assert.Equal(2, rail.LaunchCalls.Count);
            Assert.True(swWindowless.Elapsed < TimeSpan.FromSeconds(2), $"Windowless fallback should resolve cleanly near 120ms grace, took {swWindowless.ElapsedMilliseconds}ms");
            Assert.False(viewModel.IsHomeLaunching);

            // Case 3: SessionDisconnected early exit resolves immediately without stalling and suppresses launch success toast!
            viewModel.Notifications.Clear();
            viewModel.WindowlessProcessGrace = TimeSpan.FromSeconds(8);
            Task disconnectLaunchTask = viewModel.HandleDroppedPathAsync(tempFile);
            deadline = DateTime.UtcNow.AddSeconds(2);
            while (rail.LaunchCalls.Count < 3 && DateTime.UtcNow < deadline)
            {
                await Task.Delay(10);
            }

            Assert.Equal(3, rail.LaunchCalls.Count);
            Assert.False(disconnectLaunchTask.IsCompleted);

            var swDisconnect = System.Diagnostics.Stopwatch.StartNew();
            rail.EmitSessionDisconnected(rail.LaunchCalls[2].SandboxId);
            await disconnectLaunchTask.WaitAsync(TimeSpan.FromSeconds(2));
            swDisconnect.Stop();

            Assert.True(swDisconnect.Elapsed < TimeSpan.FromSeconds(1), $"Disconnect early exit should resolve immediately, took {swDisconnect.ElapsedMilliseconds}ms");
            Assert.False(viewModel.IsHomeLaunching);
            Assert.DoesNotContain(viewModel.Notifications, n => !n.IsError);

            // Case 4: Unexpected RDP disconnect codes (e.g., 303 RDP_GFX OOM, 2308 drop, ext 6 / 0x1108)
            // surface an error toast when the sandbox is still running, while normal codes stay quiet.
            Assert.False(RailSessionManager.IsUnexpectedDisconnectReason(0, 0));
            Assert.False(RailSessionManager.IsUnexpectedDisconnectReason(1, 0));
            Assert.False(RailSessionManager.IsUnexpectedDisconnectReason(2, 0));
            Assert.False(RailSessionManager.IsUnexpectedDisconnectReason(3, 12));
            Assert.True(RailSessionManager.IsUnexpectedDisconnectReason(303, 0));
            Assert.True(RailSessionManager.IsUnexpectedDisconnectReason(2308, 0));
            Assert.True(RailSessionManager.IsUnexpectedDisconnectReason(3, 0));
            Assert.True(RailSessionManager.IsUnexpectedDisconnectReason(0, 6));
            Assert.True(RailSessionManager.IsUnexpectedDisconnectReason(2, 0x1108));

            viewModel.Notifications.Clear();
            string runningSandboxId = rail.LaunchCalls[2].SandboxId;
            rail.EmitSessionDisconnected(runningSandboxId, disconnectReason: 303, extendedDisconnectReason: 0);
            deadline = DateTime.UtcNow.AddSeconds(2);
            while (!viewModel.Notifications.Any(n => n.IsError) && DateTime.UtcNow < deadline)
            {
                Avalonia.Threading.Dispatcher.UIThread.RunJobs();
                await Task.Delay(20);
            }

            Assert.Contains(viewModel.Notifications, n => n.IsError && n.Body.Contains("303", StringComparison.Ordinal));
        }
        finally
        {
            File.Delete(tempFile);
        }
    }

    [AvaloniaFact]
    public async Task LaunchReadinessHandlesSecondDropEarlySessionFailureAndStaleExitedProcesses()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        SandvisorStateDocument seed = CreateSeedState("en-US");
        List<RunningSandboxInfo> initialRunning = CreateSeedRunning();
        bool forceZeroActiveProcessForDev = false;

        var backend = new RecordingBackendClient(seed, initialRunning)
        {
            CustomHandler = (request, _) =>
            {
                if (!forceZeroActiveProcessForDev)
                {
                    return Task.FromResult<IpcResponse?>(null);
                }

                if (request.Command == IpcCommands.LaunchSandbox
                    && string.Equals(request.Launch?.SandboxId, DevSandboxId, StringComparison.OrdinalIgnoreCase))
                {
                    string target = request.Launch!.TargetPath ?? @"C:\Windows\explorer.exe";
                    var launched = new RunningSandboxInfo(
                        SandboxId: DevSandboxId,
                        ComputeSystemId: "vm-dev-stale-test",
                        Name: "Dev Workspace",
                        LifecycleMode: LifecycleMode.Persistent,
                        State: SandboxInstanceState.Running,
                        ActiveWindowCount: 0,
                        ActiveProcessCount: 0,
                        LocalRdpTunnelPort: 54325,
                        BorderAccentHex: "#4338CA",
                        GuestUsername: SandvisorConstants.DefaultGuestUsername,
                        ProtectedPasswordBase64: null,
                        StartedAtUtc: DateTimeOffset.UtcNow,
                        LaunchCommand: new GuestLaunchDescriptor(ExecutablePath: target));
                    return Task.FromResult<IpcResponse?>(new IpcResponse(request.RequestId, true, LaunchedSandbox: launched));
                }

                if (request.Command == IpcCommands.GetStatus)
                {
                    var runningDev = new RunningSandboxInfo(
                        SandboxId: DevSandboxId,
                        ComputeSystemId: "vm-dev-stale-test",
                        Name: "Dev Workspace",
                        LifecycleMode: LifecycleMode.Persistent,
                        State: SandboxInstanceState.Running,
                        ActiveWindowCount: 0,
                        ActiveProcessCount: 0,
                        LocalRdpTunnelPort: 54325,
                        BorderAccentHex: "#4338CA",
                        GuestUsername: SandvisorConstants.DefaultGuestUsername,
                        ProtectedPasswordBase64: null,
                        StartedAtUtc: DateTimeOffset.UtcNow);
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        request.RequestId,
                        Success: true,
                        State: seed,
                        RunningSandboxes: [.. initialRunning, runningDev]));
                }

                return Task.FromResult<IpcResponse?>(null);
            },
        };

        using var rail = new RecordingRailSessionController
        {
            AutoEmitWindowReadyOnLaunch = false,
        };
        using var viewModel = new MainViewModel(backend, rail)
        {
            HomeLaunchResetDelayMs = 0,
            LaunchReadinessTimeout = TimeSpan.FromSeconds(10),
            WindowlessProcessGrace = TimeSpan.FromSeconds(5),
            LaunchReadinessPollInterval = TimeSpan.FromMilliseconds(30),
        };

        await viewModel.RefreshStateAsync();

        string tempFile = Path.Combine(Path.GetTempPath(), $"sv-audit-ready-{Guid.NewGuid():N}.txt");
        await File.WriteAllTextAsync(tempFile, "audit readiness");
        try
        {
            // 1. 2nd drop into an already-running sandbox with baselineWindowCount == 1 must wait for count > 1!
            rail.EmitWindowCount(ReviewSandboxId, 1);
            viewModel.Notifications.Clear();

            Task secondDropTask = viewModel.HandleDroppedPathAsync(tempFile, targetSandboxId: ReviewSandboxId);
            DateTime deadline = DateTime.UtcNow.AddSeconds(2);
            while (rail.LaunchCalls.Count == 0 && DateTime.UtcNow < deadline)
            {
                await Task.Delay(10);
            }

            Assert.Single(rail.LaunchCalls);
            Assert.True(viewModel.IsHomeLaunching);
            Assert.False(secondDropTask.IsCompleted);

            await Task.Delay(120);
            Assert.False(secondDropTask.IsCompleted);

            var swSecond = System.Diagnostics.Stopwatch.StartNew();
            rail.EmitWindowCount(ReviewSandboxId, 2);
            await secondDropTask.WaitAsync(TimeSpan.FromSeconds(2));
            swSecond.Stop();

            Assert.True(swSecond.Elapsed < TimeSpan.FromSeconds(1), $"Expected immediate resolve on WindowCountChanged(2), took {swSecond.ElapsedMilliseconds}ms");
            Assert.False(viewModel.IsHomeLaunching);
            Assert.Contains(viewModel.Notifications, n => !n.IsError);

            // 2. Synchronous SessionError emitted during ConnectAndLaunchAsync is caught before wait starts and suppresses success toast!
            viewModel.Notifications.Clear();
            rail.OnConnectAndLaunch = sb => rail.EmitSessionError(sb.SandboxId, "Early RAIL init failure");
            try
            {
                var swEarlyError = System.Diagnostics.Stopwatch.StartNew();
                await viewModel.HandleDroppedPathAsync(tempFile).WaitAsync(TimeSpan.FromSeconds(2));
                swEarlyError.Stop();

                Assert.True(swEarlyError.Elapsed < TimeSpan.FromSeconds(1), $"Early SessionError should resolve immediately, took {swEarlyError.ElapsedMilliseconds}ms");
                Assert.False(viewModel.IsHomeLaunching);
                Assert.Contains(viewModel.Notifications, n => n.IsError && n.Body.Contains("Early RAIL init failure", StringComparison.Ordinal));
                Assert.DoesNotContain(viewModel.Notifications, n => !n.IsError);
            }
            finally
            {
                rail.OnConnectAndLaunch = null;
            }

            // 3. Stale exited processes in a persistent sandbox must NOT prematurely trigger WindowlessProcessGrace!
            DateTimeOffset historical = DateTimeOffset.UtcNow.AddMinutes(-15);
            backend.SetTelemetry(
                DevSandboxId,
                new SandboxTelemetrySnapshot(
                    SandboxId: DevSandboxId,
                    SandboxName: "Dev Workspace",
                    IsRunning: true,
                    CanOfflineScan: true,
                    HasOfflineScan: false,
                    LastOfflineScanUtc: null,
                    Processes:
                    [
                        new TelemetryProcessRecord(
                            ProcessId: 4100,
                            ParentProcessId: 1000,
                            ImageName: "old_run.exe",
                            ImagePath: @"C:\Tools\old_run.exe",
                            CommandLine: null,
                            StartedAtUtc: historical,
                            ExitedAtUtc: historical.AddSeconds(20),
                            ExitCode: 0,
                            IsAlive: false),
                    ],
                    Files: [],
                    Registry: [],
                    Network: [],
                    LastSequence: 1));

            forceZeroActiveProcessForDev = true;
            viewModel.WindowlessProcessGrace = TimeSpan.FromMilliseconds(100);
            viewModel.LaunchReadinessPollInterval = TimeSpan.FromMilliseconds(25);
            viewModel.Notifications.Clear();

            Task stalePersistTask = viewModel.HandleDroppedPathAsync(tempFile, targetSandboxId: DevSandboxId);
            deadline = DateTime.UtcNow.AddSeconds(2);
            while (rail.LaunchCalls.Count < 3 && DateTime.UtcNow < deadline)
            {
                await Task.Delay(10);
            }

            // Wait > 3x WindowlessProcessGrace (350ms vs 100ms) — stale exited process must NOT trigger grace completion.
            await Task.Delay(350);
            Assert.False(stalePersistTask.IsCompleted);
            Assert.True(viewModel.IsHomeLaunching);

            var swPersistWindow = System.Diagnostics.Stopwatch.StartNew();
            rail.EmitWindowCount(DevSandboxId, 1);
            await stalePersistTask.WaitAsync(TimeSpan.FromSeconds(2));
            swPersistWindow.Stop();

            Assert.True(swPersistWindow.Elapsed < TimeSpan.FromSeconds(1));
            Assert.False(viewModel.IsHomeLaunching);
            Assert.Contains(viewModel.Notifications, n => !n.IsError);
        }
        finally
        {
            File.Delete(tempFile);
        }
    }

    [AvaloniaFact]
    public async Task InspectorAuditRegressionsDiskScanLocalizationArtifactStateAndGraphViewportStability()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);

        DateTimeOffset t0 = DateTimeOffset.UtcNow.AddMinutes(-2);
        SandvisorStateDocument seed = CreateSeedState("zh-CN");
        var extractGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        bool gateNextExtract = false;

        var backend = new RecordingBackendClient(seed, CreateSeedRunning())
        {
            CustomHandler = async (request, ct) =>
            {
                if (request.Command == IpcCommands.ExtractArtifacts && gateNextExtract)
                {
                    gateNextExtract = false;
                    await extractGate.Task.WaitAsync(ct);
                }

                return null;
            },
        };

        SandboxTelemetrySnapshot initialSnap = CreateRichTelemetrySnapshot(ReviewSandboxId, "7-Zip Review Lab", isRunning: true);
        List<TelemetryFileEvent> files =
        [
            // 1. Live created file with PID > 0 followed by generic DiskDiff event -> MUST keep real process attribution.
            new(1, t0.AddSeconds(1), "Created", @"C:\Users\admin\Downloads\keep_pid.bin",
                "installer.exe", 2048, 4096, "1111111111111111111111111111111111111111111111111111111111111111",
                CanExtract: true, Source: TelemetrySource.LiveKernel),
            new(2, t0.AddSeconds(2), "Modified", @"C:\Users\admin\Downloads\keep_pid.bin",
                "DiskDiff", 0, 4096, "1111111111111111111111111111111111111111111111111111111111111111",
                CanExtract: true, Source: TelemetrySource.DiskDiff),

            // 2. Live created file with ProcessName only (ProcessId == 0) followed by generic DiskDiff -> MUST keep real process name.
            new(3, t0.AddSeconds(3), "Created", @"C:\Users\admin\Downloads\keep_name_only.bin",
                "custom_agent.exe", 0, 2048, null,
                CanExtract: true, Source: TelemetrySource.LiveKernel),
            new(4, t0.AddSeconds(4), "Modified", @"C:\Users\admin\Downloads\keep_name_only.bin",
                "DiskDiff", 0, 2048, null,
                CanExtract: true, Source: TelemetrySource.DiskDiff),

            // 3. Pure DiskDiff file with raw "DiskDiff" processName -> MUST display localized Disk scan label and not store literal "DiskDiff".
            new(5, t0.AddSeconds(5), "Created", @"C:\Users\admin\AppData\Roaming\offline_only.bin",
                "DiskDiff", 0, 8192, "2222222222222222222222222222222222222222222222222222222222222222",
                CanExtract: true, Source: TelemetrySource.DiskDiff),

            // 4. Created with SHA-256 then live Modified without SHA-256 -> MUST clear stale SHA-256.
            new(6, t0.AddSeconds(6), "Created", @"C:\Users\admin\Downloads\mutated.txt",
                "notepad.exe", 3180, 128, "3333333333333333333333333333333333333333333333333333333333333333",
                CanExtract: true, Source: TelemetrySource.LiveKernel),
            new(7, t0.AddSeconds(7), "Modified", @"C:\Users\admin\Downloads\mutated.txt",
                "notepad.exe", 3180, 256, null,
                CanExtract: true, Source: TelemetrySource.LiveKernel),

            // 5. Non-extractable artifact for inline button disable check.
            new(8, t0.AddSeconds(8), "Created", @"C:\Users\admin\Downloads\locked_item.dat",
                "installer.exe", 2048, 512, null,
                CanExtract: false, Source: TelemetrySource.LiveKernel),
        ];

        List<TelemetryRegistryEvent> registry =
        [
            .. initialSnap.Registry,
            new(90, t0.AddSeconds(9), "SetValue", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "OfflineEntry", @"C:\Users\admin\AppData\Roaming\offline_only.bin",
                "DiskDiff", 0, IsPersistence: true, Source: TelemetrySource.DiskDiff),
        ];

        SandboxTelemetrySnapshot auditSnap = initialSnap with
        {
            Files = files,
            Registry = registry,
            LastSequence = 100,
        };
        backend.SetTelemetry(ReviewSandboxId, auditSnap);

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            viewModel.NavigateInspectorCommand.Execute(null);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);

            InspectorView inspectorView = FindSingleDescendant<InspectorView>(window);
            BehaviorGraphCanvas? graphCanvas = inspectorView.FindControl<BehaviorGraphCanvas>("BehaviorGraphControl");
            Assert.NotNull(graphCanvas);

            // --- Finding 6: Opening & closing Detail Drawer while zoomed/panned must NOT re-layout or shift BasePositions ---
            Point? canvasOrigin = graphCanvas.TranslatePoint(new Point(0, 0), window);
            Assert.NotNull(canvasOrigin);
            Point zoomPoint = canvasOrigin.Value + new Point(graphCanvas.Bounds.Width * 0.5, graphCanvas.Bounds.Height * 0.5);
            window.MouseWheel(zoomPoint, new Vector(0, 2), RawInputModifiers.None);
            PumpUi(window);

            Dictionary<string, Point> baselinePositions = viewModel.Inspector.GraphModel.Nodes
                .ToDictionary(static n => n.Id, static n => n.BasePosition, StringComparer.Ordinal);
            double widthBeforeDrawer = graphCanvas.Bounds.Width;
            Assert.True(widthBeforeDrawer > 500);

            BehaviorGraphNode firstProcNode = viewModel.Inspector.GraphModel.Nodes.First(n => n.Kind == BehaviorGraphNodeKind.Process);
            viewModel.Inspector.SelectGraphNode(firstProcNode);
            PumpUi(window);

            Assert.True(viewModel.Inspector.HasDetailDrawer);
            Assert.True(graphCanvas.Bounds.Width < widthBeforeDrawer - 200.0);
            foreach (BehaviorGraphNode node in viewModel.Inspector.GraphModel.Nodes)
            {
                Assert.Equal(baselinePositions[node.Id], node.BasePosition);
            }

            viewModel.Inspector.CloseDetailDrawerCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            foreach (BehaviorGraphNode node in viewModel.Inspector.GraphModel.Nodes)
            {
                Assert.Equal(baselinePositions[node.Id], node.BasePosition);
            }

            // --- Finding 9: Wheel zoom during an active pan preserves pan offset on subsequent pointer move ---
            viewModel.Inspector.ResetGraphLayoutCommand.Execute(null);
            PumpUi(window);

            Point emptyLocal = new(24, graphCanvas.Bounds.Height - 24);
            Point panStart = canvasOrigin.Value + emptyLocal;
            Point panMid = panStart + new Point(80, -40);
            Point panEnd = panMid + new Point(22, -14);

            window.MouseDown(panStart, MouseButton.Left, RawInputModifiers.None);
            window.MouseMove(panMid, RawInputModifiers.None);
            PumpUi(window);

            // Zoom while left button is still held down (active pan).
            window.MouseWheel(panMid, new Vector(0, 2), RawInputModifiers.None);
            PumpUi(window);
            Vector panRightAfterWheel = graphCanvas.PanOffset;

            // Continue dragging after wheel zoom — must move smoothly from panRightAfterWheel with zero snap-back!
            window.MouseMove(panEnd, RawInputModifiers.None);
            PumpUi(window);

            Assert.InRange(graphCanvas.PanOffset.X, panRightAfterWheel.X + 21.0, panRightAfterWheel.X + 23.0);
            Assert.InRange(graphCanvas.PanOffset.Y, panRightAfterWheel.Y - 15.0, panRightAfterWheel.Y - 13.0);

            window.MouseUp(panEnd, MouseButton.Left, RawInputModifiers.None);
            PumpUi(window);

            // --- Finding 1 & Finding 8: DiskDiff localized display, live language refresh, search, non-overwrite, and stale Sha256 clear ---
            viewModel.Inspector.SelectTabArtifactsCommand.Execute(null);
            PumpUi(window);

            InspectorArtifactRow keepPidRow = Assert.Single(viewModel.Inspector.PagedArtifacts, a => a.FileName == "keep_pid.bin");
            Assert.Equal("installer.exe (2048)", keepPidRow.ProcessDisplay);

            InspectorArtifactRow keepNameRow = Assert.Single(viewModel.Inspector.PagedArtifacts, a => a.FileName == "keep_name_only.bin");
            Assert.Equal("custom_agent.exe", keepNameRow.ProcessDisplay);

            InspectorArtifactRow diskScanRow = Assert.Single(viewModel.Inspector.PagedArtifacts, a => a.FileName == "offline_only.bin");
            Assert.Null(diskScanRow.Item.ProcessName);
            Assert.Equal("磁盘取证", diskScanRow.ProcessDisplay);

            InspectorArtifactRow mutatedRow = Assert.Single(viewModel.Inspector.PagedArtifacts, a => a.FileName == "mutated.txt");
            Assert.Null(mutatedRow.Sha256);

            // Detail drawer for DiskDiff artifact also displays localized label, never "DiskDiff".
            viewModel.Inspector.SelectArtifactRowCommand.Execute(diskScanRow);
            PumpUi(window);
            Assert.Contains(
                viewModel.Inspector.SelectedDetail!.Metadata,
                f => string.Equals(f.Value, "磁盘取证", StringComparison.Ordinal));
            AssertNoJargonInVisibleText(inspectorView);

            // Live language switch updates ProcessDisplay on existing Artifact, File, and Registry rows!
            bool artifactProcessNotified = false;
            diskScanRow.PropertyChanged += (_, args) =>
            {
                if (args.PropertyName == nameof(InspectorArtifactRow.ProcessDisplay))
                {
                    artifactProcessNotified = true;
                }
            };

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            PumpUi(window);
            Assert.True(artifactProcessNotified);
            Assert.Equal("Disk scan", diskScanRow.ProcessDisplay);
            Assert.Contains(
                viewModel.Inspector.SelectedDetail!.Metadata,
                f => string.Equals(f.Value, "Disk scan", StringComparison.Ordinal));

            // Searching localized Disk scan label finds DiskDiff rows in Artifacts, Files, and Registry.
            viewModel.Inspector.ArtifactSearchText = "Disk scan";
            Assert.Single(viewModel.Inspector.PagedArtifacts, a => a.FileName == "offline_only.bin");
            viewModel.Inspector.ArtifactSearchText = string.Empty;

            viewModel.Inspector.SelectTabFilesCommand.Execute(null);
            PumpUi(window);
            Assert.Contains(viewModel.Inspector.PagedFiles, f => f.Path.EndsWith("offline_only.bin", StringComparison.OrdinalIgnoreCase) && f.ProcessDisplay == "Disk scan");
            viewModel.Inspector.FileSearchText = "Disk scan";
            Assert.Contains(viewModel.Inspector.PagedFiles, f => f.Path.EndsWith("offline_only.bin", StringComparison.OrdinalIgnoreCase));
            viewModel.Inspector.FileSearchText = string.Empty;

            viewModel.Inspector.SelectTabRegistryCommand.Execute(null);
            PumpUi(window);
            Assert.Contains(viewModel.Inspector.PagedRegistry, r => r.Record.ValueName == "OfflineEntry" && r.ProcessDisplay == "Disk scan");
            viewModel.Inspector.RegistrySearchText = "Disk scan";
            Assert.Single(viewModel.Inspector.PagedRegistry);
            viewModel.Inspector.RegistrySearchText = string.Empty;

            // Verify live language switch raises PropertyChanged(ProcessDisplay) on currently paged File & Registry rows.
            InspectorFileRow currentDiskFileRow = Assert.Single(viewModel.Inspector.PagedFiles, f => f.Path.EndsWith("offline_only.bin", StringComparison.OrdinalIgnoreCase));
            InspectorRegistryRow currentDiskRegRow = Assert.Single(viewModel.Inspector.PagedRegistry, r => r.Record.ValueName == "OfflineEntry");
            bool fileProcessNotified = false;
            bool regProcessNotified = false;
            currentDiskFileRow.PropertyChanged += (_, args) =>
            {
                if (args.PropertyName == nameof(InspectorFileRow.ProcessDisplay))
                {
                    fileProcessNotified = true;
                }
            };
            currentDiskRegRow.PropertyChanged += (_, args) =>
            {
                if (args.PropertyName == nameof(InspectorRegistryRow.ProcessDisplay))
                {
                    regProcessNotified = true;
                }
            };

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);
            Assert.True(fileProcessNotified);
            Assert.True(regProcessNotified);
            Assert.Equal("磁盘取证", currentDiskFileRow.ProcessDisplay);
            Assert.Equal("磁盘取证", currentDiskRegRow.ProcessDisplay);

            // --- Finding 11: Inline Artifacts Extract button disables while IsExtracting == true ---
            viewModel.Inspector.SelectTabArtifactsCommand.Execute(null);
            PumpUi(window);

            InspectorArtifactRow extractableRow = Assert.Single(viewModel.Inspector.PagedArtifacts, a => a.FileName == "keep_pid.bin");
            InspectorArtifactRow nonExtractableRow = Assert.Single(viewModel.Inspector.PagedArtifacts, a => a.FileName == "locked_item.dat");
            Assert.True(viewModel.Inspector.ExtractSingleArtifactRowCommand.CanExecute(extractableRow));
            Assert.False(viewModel.Inspector.ExtractSingleArtifactRowCommand.CanExecute(nonExtractableRow));

            Button extractableBtn = inspectorView
                .GetVisualDescendants()
                .OfType<Button>()
                .Single(b => ReferenceEquals(b.CommandParameter, extractableRow));
            Button nonExtractableBtn = inspectorView
                .GetVisualDescendants()
                .OfType<Button>()
                .Single(b => ReferenceEquals(b.CommandParameter, nonExtractableRow));

            Assert.True(extractableBtn.IsEffectivelyEnabled);
            Assert.False(nonExtractableBtn.IsEffectivelyEnabled);

            gateNextExtract = true;
            Task extractTask = viewModel.Inspector.ExtractAllArtifactsCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.True(viewModel.Inspector.IsExtracting);
            Assert.False(viewModel.Inspector.ExtractSingleArtifactRowCommand.CanExecute(extractableRow));
            Assert.False(extractableBtn.IsEffectivelyEnabled);

            extractGate.SetResult(true);
            await extractTask;
            PumpUi(window);

            Assert.False(viewModel.Inspector.IsExtracting);
            Assert.True(viewModel.Inspector.ExtractSingleArtifactRowCommand.CanExecute(extractableRow));
            Assert.True(extractableBtn.IsEffectivelyEnabled);
            Assert.False(nonExtractableBtn.IsEffectivelyEnabled);

            // --- Finding 7: Deleting an open artifact closes the Detail Drawer ---
            viewModel.Inspector.SelectArtifactRowCommand.Execute(extractableRow);
            PumpUi(window);
            Assert.True(viewModel.Inspector.HasDetailDrawer);
            Assert.Equal(extractableRow.ItemKey, viewModel.Inspector.SelectedDetail!.ItemKey);

            SandboxTelemetrySnapshot afterDeleteSnap = auditSnap with
            {
                Files =
                [
                    .. auditSnap.Files,
                    new TelemetryFileEvent(
                        Sequence: 101,
                        TimestampUtc: t0.AddSeconds(20),
                        Action: "Deleted",
                        Path: extractableRow.Path,
                        ProcessName: "installer.exe",
                        ProcessId: 2048,
                        SizeBytes: 0,
                        Sha256: null,
                        CanExtract: false,
                        Source: TelemetrySource.LiveKernel),
                ],
                LastSequence = 101,
            };
            backend.SetTelemetry(ReviewSandboxId, afterDeleteSnap);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);

            Assert.False(viewModel.Inspector.HasDetailDrawer);
            Assert.Null(viewModel.Inspector.SelectedDetail);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    private static void AssertNoJargonInVisibleText(Visual root)
    {
        string[] forbidden = ["ETW", "VHDX", "WFP", "Plan 9", "DiskDiff"];
        foreach (TextBlock tb in root.GetVisualDescendants().OfType<TextBlock>())
        {
            string? text = tb.Text;
            if (string.IsNullOrWhiteSpace(text))
            {
                continue;
            }

            for (int i = 0; i < forbidden.Length; i++)
            {
                Assert.DoesNotContain(forbidden[i], text, StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    private static SandboxTelemetrySnapshot CreateRichTelemetrySnapshot(string sandboxId, string name, bool isRunning)
    {
        DateTimeOffset t0 = DateTimeOffset.UtcNow.AddMinutes(-3);

        List<TelemetryProcessRecord> processes =
        [
            new(1024, 0, "explorer.exe", @"C:\Windows\explorer.exe", @"C:\Windows\explorer.exe", t0, IsAlive: true, IsTrackedRoot: true),
            new(2048, 1024, "7z2409-x64.exe", @"C:\Users\admin\Downloads\7z2409-x64.exe", "\"C:\\Users\\admin\\Downloads\\7z2409-x64.exe\" /S", t0.AddSeconds(4), IsAlive: true, IsTrackedRoot: true),
            new(3012, 2048, "cmd.exe", @"C:\Windows\System32\cmd.exe", "cmd.exe /c powershell -NoProfile -File C:\\Users\\admin\\AppData\\Local\\Temp\\stage.ps1", t0.AddSeconds(9), IsAlive: true),
            new(3180, 3012, "powershell.exe", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -NoProfile -ExecutionPolicy Bypass -File stage.ps1", t0.AddSeconds(11), IsAlive: true),
            new(3450, 3012, "conhost.exe", @"C:\Windows\System32\conhost.exe", @"\??\C:\Windows\system32\conhost.exe 0x4", t0.AddSeconds(12), IsAlive: true),
            new(3600, 3180, "certutil.exe", @"C:\Windows\System32\certutil.exe", "certutil.exe -decode payload.b64 updater.dll", t0.AddSeconds(15), ExitedAtUtc: t0.AddSeconds(19), ExitCode: 0, IsAlive: false),
        ];

        List<TelemetryFileEvent> files = new(62);
        long seq = 1;
        files.Add(new(seq++, t0.AddSeconds(12), "Created", @"C:\Users\admin\AppData\Local\Temp\stage.ps1", "7z2409-x64.exe", 2048, 4210, "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", CanExtract: true));
        files.Add(new(seq++, t0.AddSeconds(16), "Created", @"C:\Users\admin\AppData\Roaming\AppCache\updater.dll", "certutil.exe", 3600, 184320, "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce", CanExtract: true));
        files.Add(new(seq++, t0.AddSeconds(18), "Modified", @"C:\Users\admin\Documents\notes.txt", "powershell.exe", 3180, 1280, null, CanExtract: false));
        files.Add(new(seq++, t0.AddSeconds(20), "Deleted", @"C:\Users\admin\AppData\Local\Temp\payload.b64", "powershell.exe", 3180, 0, null, CanExtract: false));

        for (int i = 0; i < 58; i++)
        {
            string action = (i % 4) switch
            {
                0 => "Created",
                1 => "Modified",
                2 => "Deleted",
                _ => "Renamed",
            };
            bool extractable = action == "Created" && i < 12;
            files.Add(new TelemetryFileEvent(
                Sequence: seq++,
                TimestampUtc: t0.AddSeconds(22 + i),
                Action: action,
                Path: $@"C:\Users\admin\AppData\Local\Temp\artifact_{i + 1:000}.dat",
                ProcessName: i % 2 == 0 ? "powershell.exe" : "7z2409-x64.exe",
                ProcessId: i % 2 == 0 ? 3180 : 2048,
                SizeBytes: action == "Deleted" ? 0 : 1024L * (i + 2),
                Sha256: extractable ? $"a1b2c3d4e5f60718293a4b5c6d7e8f90{i:x32}"[..64] : null,
                CanExtract: extractable));
        }

        List<TelemetryRegistryEvent> registry =
        [
            new(seq++, t0.AddSeconds(17), "SetValue", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "ReviewUpdater", @"C:\Users\admin\AppData\Roaming\AppCache\updater.dll", "powershell.exe", 3180, IsPersistence: true),
            new(seq++, t0.AddSeconds(19), "SetValue", @"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce", "StageTask", @"cmd.exe /c stage.ps1", "cmd.exe", 3012, IsPersistence: true),
            new(seq++, t0.AddSeconds(21), "CreateKey", @"HKCU\Software\7-Zip\Options", null, null, "7z2409-x64.exe", 2048, IsPersistence: false),
        ];

        for (int i = 0; i < 9; i++)
        {
            registry.Add(new TelemetryRegistryEvent(
                Sequence: seq++,
                TimestampUtc: t0.AddSeconds(25 + i),
                Action: i % 3 == 0 ? "DeleteValue" : "SetValue",
                KeyPath: $@"HKCU\Software\AppReview\Config\Item{i + 1}",
                ValueName: $"Setting{i + 1}",
                ValueData: $"Value_{i + 1}",
                ProcessName: "7z2409-x64.exe",
                ProcessId: 2048,
                IsPersistence: false));
        }

        List<TelemetryNetworkEvent> network =
        [
            new(seq++, t0.AddSeconds(13), "DNS", "1.1.1.1", "api.github.com", 53, "powershell.exe", 3180, IsBlocked: false, BytesSent: 92),
            new(seq++, t0.AddSeconds(14), "TCP", "140.82.121.6", "api.github.com", 443, "powershell.exe", 3180, IsBlocked: false, BytesSent: 18420),
            new(seq++, t0.AddSeconds(16), "TCP", "192.168.1.1", null, 445, "powershell.exe", 3180, IsBlocked: true, BytesSent: 0),
            new(seq++, t0.AddSeconds(18), "TCP", "10.0.0.5", null, 3389, "cmd.exe", 3012, IsBlocked: true, BytesSent: 0),
            new(seq++, t0.AddSeconds(20), "UDP", "172.217.16.14", "update.googleapis.com", 443, "7z2409-x64.exe", 2048, IsBlocked: false, BytesSent: 2048),
            new(seq++, t0.AddSeconds(22), "TCP", "104.18.32.7", "cdn.example.org", 443, "7z2409-x64.exe", 2048, IsBlocked: false, BytesSent: 4096),
            new(seq++, t0.AddSeconds(24), "DNS", "8.8.8.8", "telemetry.example.net", 53, "powershell.exe", 3180, IsBlocked: false, BytesSent: 74),
            new(seq++, t0.AddSeconds(26), "TCP", "192.168.1.50", null, 8080, "powershell.exe", 3180, IsBlocked: true, BytesSent: 0),
            new(seq++, t0.AddSeconds(28), "TCP", "52.96.165.130", "login.microsoftonline.com", 443, "explorer.exe", 1024, IsBlocked: false, BytesSent: 3120),
            new(seq++, t0.AddSeconds(30), "UDP", "162.159.200.1", "time.cloudflare.com", 123, "explorer.exe", 1024, IsBlocked: false, BytesSent: 48),
        ];

        return new SandboxTelemetrySnapshot(
            SandboxId: sandboxId,
            SandboxName: name,
            IsRunning: isRunning,
            CanOfflineScan: true,
            HasOfflineScan: false,
            LastOfflineScanUtc: null,
            Processes: processes,
            Files: files,
            Registry: registry,
            Network: network,
            LastSequence: seq - 1);
    }

    private static SandboxTelemetrySnapshot CreateStoppedTelemetrySnapshot(string sandboxId, string name)
    {
        return new SandboxTelemetrySnapshot(
            SandboxId: sandboxId,
            SandboxName: name,
            IsRunning: false,
            CanOfflineScan: true,
            HasOfflineScan: false,
            LastOfflineScanUtc: null,
            Processes: [],
            Files: [],
            Registry: [],
            Network: [],
            LastSequence: 0);
    }

    [Fact]
    public async Task NamedPipeBackendClientRejectsSaveAndDeleteSandboxWhenServiceIsOffline()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        using var client = new NamedPipeBackendClient(
            pipeName: $"SandvisorNonExistentPipe_{Guid.NewGuid():N}");

        DateTimeOffset now = DateTimeOffset.UtcNow;
        var profile = new SandboxProfile(
            Id: "sbx-offline-test",
            Name: "Offline Test",
            TemplateId: string.Empty,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: string.Empty,
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: false,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);

        IpcResponse statusResp = await client.SendAsync(
            new IpcRequest("req-status", IpcCommands.GetStatus),
            ct);
        Assert.False(statusResp.Success);
        Assert.False(client.IsServiceConnected);
        Assert.Equal(Loc.Instance.ServiceOfflineOperationBlocked, statusResp.ErrorMessage);

        IpcResponse settingsResp = await client.SendAsync(
            new IpcRequest("req-settings", IpcCommands.UpdateSettings, Settings: new SandvisorGlobalSettings(SandvisorConstants.DefaultDataRoot)),
            ct);
        Assert.False(settingsResp.Success);
        Assert.Equal(Loc.Instance.ServiceOfflineOperationBlocked, settingsResp.ErrorMessage);

        IpcResponse saveResp = await client.SendAsync(
            new IpcRequest("req-save", IpcCommands.SaveSandbox, Profile: profile),
            ct);
        Assert.False(saveResp.Success);
        Assert.Equal(Loc.Instance.ServiceOfflineOperationBlocked, saveResp.ErrorMessage);

        IpcResponse deleteResp = await client.SendAsync(
            new IpcRequest("req-del", IpcCommands.DeleteSandbox, SandboxId: profile.Id),
            ct);
        Assert.False(deleteResp.Success);
        Assert.Equal(Loc.Instance.ServiceOfflineOperationBlocked, deleteResp.ErrorMessage);
    }

    [Fact]
    public async Task SingleInstanceActivationServerBuffersColdStartActivationsUntilHandlerAttaches()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string sid = PipeSecurityHelper.GetCurrentUserSid();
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

    [AvaloniaFact]
    public async Task ChooseActivationForwardsOverPipeAndRestoresMinimizedMaximizedWindow()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string sid = PipeSecurityHelper.GetCurrentUserSid();
        string pipeName = $"SandvisorChooseFocusTest_{Guid.NewGuid():N}";

        // Pure --tray invocations skip foreground transfer; interactive --choose / empty invocations do not.
        Assert.True(TrayDaemonHost.IsPureTrayFlagOnly(["--tray"]));
        Assert.False(TrayDaemonHost.IsPureTrayFlagOnly([]));
        Assert.False(TrayDaemonHost.IsPureTrayFlagOnly(["--choose", @"C:\temp\sample.exe"]));

        using var server = new SingleInstanceActivationServer(pipeName, new SecurityIdentifier(sid));
        var receivedTcs = new TaskCompletionSource<IReadOnlyList<string>>(TaskCreationOptions.RunContinuationsAsynchronously);
        server.AttachHandler(args => receivedTcs.TrySetResult(args));

        Assert.True(SingleInstanceActivationServer.TryForwardToExistingInstance(pipeName, ["--choose", @"C:\temp\sample.exe"]));
        IReadOnlyList<string> forwarded = await receivedTcs.Task.WaitAsync(TimeSpan.FromSeconds(3), ct);
        Assert.Equal(["--choose", @"C:\temp\sample.exe"], forwarded);

        // Minimizing a maximized MainWindow and restoring it preserves Maximized state and invokes BringToForeground cleanly.
        var backend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.EnglishLanguageCode));
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, startupArgs: null, ownsViewModel: false, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await window.InitializeAsync();
            PumpUi(window);

            window.WindowState = WindowState.Maximized;
            PumpUi(window);
            window.WindowState = WindowState.Minimized;
            PumpUi(window);

            window.RestoreFromTray();
            PumpUi(window);
            Assert.True(window.IsVisible);
            Assert.Equal(WindowState.Maximized, window.WindowState);

            window.BringToForeground();
            PumpUi(window);
            Assert.True(window.IsVisible);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task Round2InspectorNavigationSettingsAndCopyStepEndToEnd()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        DateTimeOffset now = DateTimeOffset.UtcNow;
        SandvisorStateDocument seedState = CreateSeedState(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        List<RunningSandboxInfo> seedRunning = CreateSeedRunning();

        // Build rich multi-page telemetry (>120 rows) so Graph -> "查看详情" jumps across pages (Page 3!).
        var processes = new List<TelemetryProcessRecord>
        {
            new(1001, 400, "rufus-4.15.exe", @"C:\SandvisorIncoming\rufus-4.15.exe", "\"C:\\SandvisorIncoming\\rufus-4.15.exe\"", now.AddMinutes(-3), null, null, true, true, TelemetrySource.LiveKernel),
            new(2042, 1001, "AppInstaller.exe", @"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.24.0.0_x64__8wekyb3d8bbwe\AppInstaller.exe", "\"AppInstaller.exe\" \"C:\\SandvisorIncoming\\pkg.msix\"", now.AddMinutes(-2), null, null, true, false, TelemetrySource.LiveKernel),
        };
        for (int p = 3; p <= 60; p++)
        {
            processes.Add(new TelemetryProcessRecord(
                3000 + p,
                1001,
                $"worker-{p:00}.exe",
                $@"C:\SandvisorIncoming\workers\worker-{p:00}.exe",
                null,
                now.AddSeconds(-120 + p),
                now.AddSeconds(-60 + p),
                0,
                false,
                false,
                TelemetrySource.LiveKernel));
        }

        // Put target extractable file on Page 3 (Sequence 118, index 117 when sorted asc by Sequence -> Page 3, row 17).
        var files = new List<TelemetryFileEvent>(125);
        for (int i = 1; i <= 125; i++)
        {
            bool isTarget = i == 118;
            files.Add(new TelemetryFileEvent(
                Sequence: i,
                TimestampUtc: now.AddSeconds(-130 + i),
                ProcessId: isTarget ? 2042 : 1001,
                ProcessName: isTarget ? "AppInstaller.exe" : "rufus-4.15.exe",
                Action: isTarget ? "Created" : "Modified",
                Path: isTarget
                    ? @"C:\Users\admin\AppData\Local\SandvisorDrop\installed-payload.bin"
                    : $@"C:\Users\admin\AppData\Local\Temp\stage-{i:000}.tmp",
                SizeBytes: isTarget ? 2_457_600 : 1024 * i,
                Sha256: isTarget ? "a1b2c3d4e5f60718293a4b5c6d7e8f901234567890abcdef1234567890abcdef" : null,
                CanExtract: isTarget,
                Source: TelemetrySource.LiveKernel));
        }

        // Put a very long persistence Registry key on Page 3 (Sequence 112) to test both truncation/no-overflow AND Page 3 jump!
        var registry = new List<TelemetryRegistryEvent>(120);
        for (int i = 1; i <= 120; i++)
        {
            bool isPersistenceTarget = i == 112;
            registry.Add(new TelemetryRegistryEvent(
                Sequence: i,
                TimestampUtc: now.AddSeconds(-125 + i),
                ProcessId: 2042,
                ProcessName: "AppInstaller.exe",
                Action: "SetValue",
                KeyPath: isPersistenceTarget
                    ? @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\VeryLongSandvisorPersistenceEntryNameThatMustNeverOverflowIntoSourceProcessColumn"
                    : $@"HKCU\Software\SandvisorTest\SubKey\Section_{i:000}\VeryLongRegistryPathSegmentForTruncationVerification",
                ValueName: isPersistenceTarget ? "SandvisorAutoStartPayload" : $"SettingValue_{i:000}",
                ValueData: @"C:\Users\admin\AppData\Local\SandvisorDrop\installed-payload.bin --silent",
                IsPersistence: isPersistenceTarget,
                Source: TelemetrySource.LiveKernel));
        }

        // Put a blocked network event on Page 2 (Sequence 58).
        var network = new List<TelemetryNetworkEvent>(65);
        for (int i = 1; i <= 65; i++)
        {
            bool isBlockedTarget = i == 58;
            network.Add(new TelemetryNetworkEvent(
                Sequence: i,
                TimestampUtc: now.AddSeconds(-70 + i),
                ProcessId: 2042,
                ProcessName: "AppInstaller.exe",
                Protocol: "TCP",
                RemoteEndpoint: isBlockedTarget ? "192.168.1.50" : $"203.0.113.{(i % 200) + 1}",
                RemotePort: (ushort)(isBlockedTarget ? 445 : 443),
                DomainName: isBlockedTarget ? "lan-nas.internal.local" : $"cdn-{i:00}.example.net",
                BytesSent: 512 * i,
                IsBlocked: isBlockedTarget,
                Source: TelemetrySource.LiveKernel));
        }

        var richTelemetry = new SandboxTelemetrySnapshot(
            SandboxId: ReviewSandboxId,
            SandboxName: "7-Zip Review Lab",
            IsRunning: true,
            CanOfflineScan: true,
            HasOfflineScan: false,
            LastOfflineScanUtc: null,
            Processes: processes,
            Files: files,
            Registry: registry,
            Network: network,
            LastSequence: 500);

        // Start with 0 sandboxes first to verify Inspector empty state, then switch to populated state!
        SandvisorStateDocument emptySandboxState = seedState with { Sandboxes = [] };
        var backend = new RecordingBackendClient(emptySandboxState, []);
        var rail = new RecordingRailSessionController();
        string? activeLaunchPhase = null;
        bool usePopulatedState = false;
        TaskCompletionSource<bool>? launchGate = null;

        backend.CustomHandler = async (req, _) =>
        {
            if (req.Command == IpcCommands.GetStatus && (activeLaunchPhase is not null || usePopulatedState))
            {
                return new IpcResponse(
                    req.RequestId,
                    Success: true,
                    State: seedState,
                    RunningSandboxes: seedRunning,
                    StandbyStatus: new WarmStandbyStatus(true, true, CleanTemplateId, "Clean System", "standby-test", 128),
                    HostGpus: [new HostGpuDeviceInfo("NVIDIA GeForce RTX 4080", @"\\?\PCI#VEN_10DE", null)],
                    ActiveLaunchPhase: activeLaunchPhase);
            }

            if (req.Command == IpcCommands.UpdateSettings && req.Settings is not null && usePopulatedState)
            {
                seedState = seedState with { Settings = req.Settings };
                return new IpcResponse(
                    req.RequestId,
                    Success: true,
                    State: seedState,
                    RunningSandboxes: seedRunning,
                    StandbyStatus: new WarmStandbyStatus(true, true, CleanTemplateId, "Clean System", "standby-test", 128));
            }

            if (req.Command == IpcCommands.LaunchSandbox && launchGate is not null)
            {
                await launchGate.Task;
                return new IpcResponse(
                    req.RequestId,
                    Success: true,
                    LaunchedSandbox: seedRunning[0]);
            }

            return null;
        };
        backend.SetTelemetry(ReviewSandboxId, richTelemetry);

        using var viewModel = new MainViewModel(backend, rail)
        {
            HomeLaunchResetDelayMs = 0,
            LaunchReadinessTimeout = TimeSpan.FromMilliseconds(250),
            WindowlessProcessGrace = TimeSpan.FromMilliseconds(50),
            LaunchReadinessPollInterval = TimeSpan.FromMilliseconds(25),
        };
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false)
        {
            Width = 1160,
            Height = 700,
        };

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 1. Sidebar nav order MUST be: Home, Sandboxes, Templates, Base Images, Inspector, Activity.
            List<Button> navButtons = window.GetVisualDescendants()
                .OfType<Button>()
                .Where(b => b.Classes.Contains("NavBtn"))
                .ToList();
            Assert.True(navButtons.Count >= 6);
            string[] expectedNavOrder =
            [
                Loc.Instance.NavHome,
                Loc.Instance.NavSandboxes,
                Loc.Instance.NavTemplates,
                Loc.Instance.NavBaseImages,
                Loc.Instance.NavInspector,
                Loc.Instance.NavActivity,
            ];
            for (int i = 0; i < expectedNavOrder.Length; i++)
            {
                string? label = navButtons[i].GetVisualDescendants().OfType<TextBlock>().FirstOrDefault()?.Text;
                Assert.Equal(expectedNavOrder[i], label);
            }

            // 2. Defaults & tooltip copy checks: Clipboard Disabled for new sandboxes, Bidirectional for templates,
            //    GracePeriod = 30s (10..300), and tooltips say "所有程序退出" / "all programs exit".
            Assert.Equal(ClipboardMode.Disabled, viewModel.Settings.SelectedDefaultClipboard?.Value);
            Assert.Equal(ClipboardMode.Bidirectional, viewModel.Settings.SelectedTemplateClipboard?.Value);
            Assert.Equal(30, (int)Math.Round(viewModel.Settings.ProcessExitGracePeriodSeconds));
            Assert.Equal("30 秒", viewModel.Settings.GracePeriodDisplay);
            Assert.Equal("10 秒", SettingsViewModel.FormatGracePeriodDisplay(5));
            Assert.Equal("1 分钟", SettingsViewModel.FormatGracePeriodDisplay(60));
            Assert.Equal("1 分 30 秒", SettingsViewModel.FormatGracePeriodDisplay(90));
            Assert.Equal("5 分钟", SettingsViewModel.FormatGracePeriodDisplay(420));
            Assert.Contains("所有程序退出", SandvisorLocalizer.Get("Tip.HomeLifecycle"), StringComparison.Ordinal);
            Assert.Contains("所有程序退出", SandvisorLocalizer.Get("Tip.SettingsGracePeriod"), StringComparison.Ordinal);
            using (SandvisorLocalizer.BeginScope(SandvisorLocalizer.EnglishLanguageCode))
            {
                Assert.Contains("all programs exit", SandvisorLocalizer.Get("Tip.HomeLifecycle"), StringComparison.Ordinal);
                Assert.Contains("all programs exit", SandvisorLocalizer.Get("Tip.SettingsGracePeriod"), StringComparison.Ordinal);
                Assert.Equal("1m 30s", SettingsViewModel.FormatGracePeriodDisplay(90));
                Assert.Equal("5 min", SettingsViewModel.FormatGracePeriodDisplay(300));
            }

            viewModel.OpenNewSandboxWizardCommand.Execute(null);
            Assert.Equal(ClipboardMode.Disabled, viewModel.NewSandboxWizard.SelectedClipboard?.Value);
            viewModel.NewSandboxWizard.CancelCommand.Execute(null);

            // 3. Templates omits redundant explanatory header prose; Base Images retains its header description.
            viewModel.NavigateTemplatesCommand.Execute(null);
            PumpUi(window);
            TemplatesView templatesView = FindSingleDescendant<TemplatesView>(window);
            Assert.NotNull(templatesView.FindControl<Button>("NewTemplateButton"));
            CaptureIfRequested(window, screenshotDir, "r2-templates-light.png");

            viewModel.NavigateBaseImagesCommand.Execute(null);
            PumpUi(window);
            BaseImagesView baseImagesView = FindSingleDescendant<BaseImagesView>(window);
            Assert.Contains(
                baseImagesView.GetVisualDescendants().OfType<TextBlock>(),
                tb => string.Equals(tb.Text, Loc.Instance.LibraryBaseImagesHeaderDesc, StringComparison.Ordinal));
            CaptureIfRequested(window, screenshotDir, "r2-base-images-light.png");

            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "r2-settings-light.png");
            ScrollViewer? stageScroll = window.GetVisualDescendants()
                .OfType<ScrollViewer>()
                .FirstOrDefault(sv => sv.IsVisible && sv.Extent.Height > sv.Viewport.Height);
            if (stageScroll is not null)
            {
                stageScroll.Offset = new Vector(0, 420);
                PumpUi(window);
                CaptureIfRequested(window, screenshotDir, "r2-settings-defaults-light.png");
                stageScroll.Offset = new Vector(0, 0);
            }

            // 4. Behavior Inspector Empty State when 0 sandboxes exist.
            viewModel.NavigateInspectorCommand.Execute(null);
            PumpUi(window);
            InspectorView inspectorView = FindSingleDescendant<InspectorView>(window);
            ComboBox sandboxCombo = inspectorView.FindControl<ComboBox>("InspectorSandboxComboBox")!;
            StackPanel emptyState = inspectorView.FindControl<StackPanel>("InspectorEmptySandboxesState")!;
            Grid activeWorkspace = inspectorView.FindControl<Grid>("InspectorActiveWorkspace")!;

            Assert.False(viewModel.Inspector.HasSandboxes);
            Assert.True(viewModel.Inspector.HasNoSandboxes);
            Assert.False(sandboxCombo.IsEnabled);
            Assert.True(emptyState.IsVisible);
            Assert.False(activeWorkspace.IsVisible);
            CaptureIfRequested(window, screenshotDir, "r2-inspector-empty-light.png");

            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "r2-inspector-empty-dark.png");

            viewModel.Settings.SetThemeLightCommand.Execute(null);
            PumpUi(window);
            viewModel.Inspector.GoToHomeCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.Home, viewModel.CurrentSection);

            // 5. Home Drop Copying step transitions LIVE when backend reports ActiveLaunchPhase = "Copying".
            activeLaunchPhase = "Copying";
            launchGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            string tempDropFile = Path.Combine(Path.GetTempPath(), $"sv-r2-copy-{Guid.NewGuid():N}.exe");
            await File.WriteAllTextAsync(tempDropFile, "copy-phase-test");
            try
            {
                Task launchTask = viewModel.HandleDroppedPathAsync(tempDropFile);
                DateTime waitDeadline = DateTime.UtcNow.AddSeconds(3);
                while (!viewModel.HomeLaunchSteps.Any(s => s.MessageKey == "Home.LaunchStepCopying")
                    && DateTime.UtcNow < waitDeadline)
                {
                    await Task.Delay(25);
                    PumpUi(window);
                }

                Assert.True(viewModel.IsHomeLaunching);
                Assert.Equal(2, viewModel.HomeLaunchSteps.Count);
                Assert.True(viewModel.HomeLaunchSteps[0].IsCompleted);
                Assert.Equal("Home.LaunchStepCopying", viewModel.HomeLaunchSteps[1].MessageKey);
                Assert.True(viewModel.HomeLaunchSteps[1].IsActive);
                CaptureIfRequested(window, screenshotDir, "r2-home-copying-light.png");

                activeLaunchPhase = null;
                launchGate.SetResult(true);
                await launchTask;
                PumpUi(window);
            }
            finally
            {
                launchGate = null;
                activeLaunchPhase = null;
                if (File.Exists(tempDropFile))
                {
                    File.Delete(tempDropFile);
                }
            }

            // 6. Populate sandboxes -> Inspector Graph node -> "查看详情" cross-tab / cross-page jump + Process path + Resizable columns!
            viewModel.Notifications.Clear();
            usePopulatedState = true;
            await viewModel.RefreshStateAsync();
            viewModel.NavigateInspectorCommand.Execute(null);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);

            inspectorView = FindSingleDescendant<InspectorView>(window);
            sandboxCombo = inspectorView.FindControl<ComboBox>("InspectorSandboxComboBox")!;
            emptyState = inspectorView.FindControl<StackPanel>("InspectorEmptySandboxesState")!;
            activeWorkspace = inspectorView.FindControl<Grid>("InspectorActiveWorkspace")!;

            Assert.True(viewModel.Inspector.HasSandboxes);
            Assert.True(sandboxCombo.IsEnabled);
            Assert.False(emptyState.IsVisible);
            Assert.True(activeWorkspace.IsVisible);

            // Select the Page-3 File graph node (file:118) while on Graph tab -> "查看详情" visible at top of drawer.
            BehaviorGraphNode fileNode = Assert.Single(viewModel.Inspector.GraphModel.Nodes, n => n.Id == "file:118");
            viewModel.Inspector.SelectGraphNode(fileNode);
            PumpUi(window);

            Assert.True(viewModel.Inspector.CanJumpToSelectedDetailTable);
            Button jumpBtn = inspectorView.FindControl<Button>("JumpToDetailTableButton")!;
            Assert.True(jumpBtn.IsVisible);
            Assert.Contains(
                viewModel.Inspector.SelectedDetail!.Metadata,
                m => m.Label == Loc.Instance.InspectorDetailProcessPathLabel
                    && m.Value.EndsWith("AppInstaller.exe", StringComparison.OrdinalIgnoreCase));
            CaptureIfRequested(window, screenshotDir, "r2-inspector-graph-jump-light.png");

            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "r2-inspector-graph-jump-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            PumpUi(window);

            // Set stale filter + search on Files tab before jumping -> jump clears them, closes Graph drawer, highlights Page 3 row WITHOUT opening Files drawer!
            viewModel.Inspector.FileSearchText = "nonexistent-filter-text";
            viewModel.Inspector.SetTabFilterGroup(
                InspectorTab.Files,
                new TelemetryFilterGroup(
                    TelemetryFilterLogic.And,
                    [new TelemetryFilterCondition("Action", TelemetryFilterOperator.Equals, "Deleted")]));
            Assert.True(viewModel.Inspector.HasActiveFilterForTab(InspectorTab.Files));
            await viewModel.Inspector.ViewSelectedDetailInTableCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Equal(InspectorTab.Files, viewModel.Inspector.SelectedTab);
            Assert.Equal(string.Empty, viewModel.Inspector.FileSearchText);
            Assert.False(viewModel.Inspector.HasActiveTabFilters);
            Assert.Null(viewModel.Inspector.GetTabFilterGroup(InspectorTab.Files));
            Assert.Equal(3, viewModel.Inspector.ActivePage);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            Assert.False(viewModel.Inspector.CanJumpToSelectedDetailTable);
            InspectorFileRow jumpedFileRow = Assert.Single(viewModel.Inspector.PagedFiles, r => r.Sequence == 118);
            Assert.True(jumpedFileRow.IsSelected);
            CaptureIfRequested(window, screenshotDir, "r2-inspector-files-light.png");

            // Jump from Graph persistence Registry node (reg:112) -> lands on Registry tab Page 3 highlighted without drawer; clicking row opens drawer with Process Path!
            viewModel.Inspector.SelectTabGraphCommand.Execute(null);
            BehaviorGraphNode regNode = Assert.Single(viewModel.Inspector.GraphModel.Nodes, n => n.Id == "reg:112");
            viewModel.Inspector.SelectGraphNode(regNode);
            PumpUi(window);
            Assert.True(viewModel.Inspector.CanJumpToSelectedDetailTable);
            await viewModel.Inspector.ViewSelectedDetailInTableCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Equal(InspectorTab.Registry, viewModel.Inspector.SelectedTab);
            Assert.Equal(3, viewModel.Inspector.ActivePage);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            InspectorRegistryRow jumpedRegRow = Assert.Single(viewModel.Inspector.PagedRegistry, r => r.Sequence == 112);
            Assert.True(jumpedRegRow.IsSelected);
            viewModel.Inspector.SelectRegistryRowCommand.Execute(jumpedRegRow);
            PumpUi(window);
            Assert.Contains(
                viewModel.Inspector.SelectedDetail!.Metadata,
                m => m.Label == Loc.Instance.InspectorDetailProcessPathLabel
                    && m.Value.EndsWith("AppInstaller.exe", StringComparison.OrdinalIgnoreCase));

            // Verify Registry column resize & MinWidth clamping + ResetToAutoFit.
            double origKeyWidth = viewModel.Inspector.RegistryColumns.Col3;
            viewModel.Inspector.ResizeTableColumn(InspectorTab.Registry, 3, 140.0);
            Assert.True(viewModel.Inspector.RegistryColumns.HasUserResized);
            Assert.Equal(Math.Round(origKeyWidth + 140.0, 1), viewModel.Inspector.RegistryColumns.Col3);
            viewModel.Inspector.ResizeTableColumn(InspectorTab.Registry, 0, -500.0);
            Assert.Equal(viewModel.Inspector.RegistryColumns.GetMinWidth(0), viewModel.Inspector.RegistryColumns.Col0);
            viewModel.Inspector.ResetTableColumns(InspectorTab.Registry);
            Assert.False(viewModel.Inspector.RegistryColumns.HasUserResized);
            PumpUi(window);

            CaptureIfRequested(window, screenshotDir, "r2-inspector-registry-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "r2-inspector-registry-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            PumpUi(window);

            // Jump from Graph blocked Network node (net:58) -> lands on Network tab Page 2 highlighted without drawer; clicking row opens drawer with Process Path!
            viewModel.Inspector.SelectTabGraphCommand.Execute(null);
            BehaviorGraphNode netNode = Assert.Single(viewModel.Inspector.GraphModel.Nodes, n => n.Id == "net:58");
            viewModel.Inspector.SelectGraphNode(netNode);
            await viewModel.Inspector.ViewSelectedDetailInTableCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Equal(InspectorTab.Network, viewModel.Inspector.SelectedTab);
            Assert.Equal(2, viewModel.Inspector.ActivePage);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            InspectorNetworkRow jumpedNetRow = Assert.Single(viewModel.Inspector.PagedNetwork, r => r.Sequence == 58);
            Assert.True(jumpedNetRow.IsSelected);
            viewModel.Inspector.SelectNetworkRowCommand.Execute(jumpedNetRow);
            PumpUi(window);
            Assert.Contains(
                viewModel.Inspector.SelectedDetail!.Metadata,
                m => m.Label == Loc.Instance.InspectorDetailProcessPathLabel
                    && m.Value.EndsWith("AppInstaller.exe", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task Round3InspectorDrawersProcessIconsPerSandboxMonitoringStorageQuotaAndPlaceholdersEndToEnd()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        DateTimeOffset now = DateTimeOffset.UtcNow;
        SandvisorStateDocument seed = CreateSeedState(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        List<RunningSandboxInfo> seedRunning = CreateSeedRunning();

        // Extract REAL Windows EXE icons via ProcessIconExtractor so Process Tree displays authentic app icons!
        string explorerPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
        string notepadPath = Path.Combine(Environment.SystemDirectory, "notepad.exe");
        string? explorerIcon = ProcessIconExtractor.TryExtractIconPngBase64(explorerPath);
        string? notepadIcon = ProcessIconExtractor.TryExtractIconPngBase64(notepadPath);
        Assert.False(string.IsNullOrWhiteSpace(explorerIcon));
        Assert.False(string.IsNullOrWhiteSpace(notepadIcon));

        Dictionary<string, string> iconMap = new(StringComparer.OrdinalIgnoreCase)
        {
            [@"C:\Windows\explorer.exe"] = explorerIcon!,
            [@"C:\Windows\System32\notepad.exe"] = notepadIcon!,
        };

        List<TelemetryFileEvent> files = new(115);
        for (int i = 1; i <= 115; i++)
        {
            bool isTarget = i == 108;
            files.Add(new TelemetryFileEvent(
                Sequence: i,
                TimestampUtc: now.AddSeconds(-120 + i),
                Action: isTarget ? "Created" : "Modified",
                Path: isTarget
                    ? @"C:\Users\admin\Downloads\dropped_tool.exe"
                    : $@"C:\Users\admin\AppData\Local\Temp\chunk-{i:000}.dat",
                ProcessName: isTarget ? "notepad.exe" : "explorer.exe",
                ProcessId: isTarget ? 2100 : 1100,
                SizeBytes: isTarget ? 131072 : 512 * i,
                Sha256: isTarget ? "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567" : null,
                CanExtract: isTarget,
                Source: TelemetrySource.LiveKernel));
        }

        var r3Snapshot = new SandboxTelemetrySnapshot(
            SandboxId: ReviewSandboxId,
            SandboxName: "7-Zip Review Lab",
            IsRunning: true,
            CanOfflineScan: true,
            HasOfflineScan: false,
            LastOfflineScanUtc: null,
            Processes:
            [
                new(1100, 400, "explorer.exe", @"C:\Windows\explorer.exe", "\"C:\\Windows\\explorer.exe\"", now.AddMinutes(-3), null, null, true, true),
                new(2100, 1100, "notepad.exe", @"C:\Windows\System32\notepad.exe", "\"C:\\Windows\\System32\\notepad.exe\" notes.txt", now.AddMinutes(-2), null, null, true, false),
                new(2200, 2100, "custom-helper.exe", @"C:\Tools\custom-helper.exe", "--check", now.AddMinutes(-1), now.AddSeconds(-20), 0, false, false),
            ],
            Files: files,
            Registry:
            [
                new(201, now.AddSeconds(-30), "SetValue", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "ToolEntry", @"C:\Users\admin\Downloads\dropped_tool.exe", "notepad.exe", 2100, IsPersistence: true),
            ],
            Network:
            [
                new(301, now.AddSeconds(-15), "TCP", "192.168.1.50", "nas.local", 445, "notepad.exe", 2100, IsBlocked: true, BytesSent: 1024),
            ],
            LastSequence: 301,
            ProcessIconsBase64: iconMap);

        var backend = new RecordingBackendClient(seed, seedRunning);
        backend.SetTelemetry(ReviewSandboxId, r3Snapshot);
        backend.SetTelemetry(DevSandboxId, CreateStoppedTelemetrySnapshot(DevSandboxId, "Dev Workspace"));

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 1. Process Tree renders real decoded PNG icons for explorer.exe / notepad.exe and clean fallback for custom-helper.exe!
            viewModel.NavigateInspectorCommand.Execute(null);
            await viewModel.Inspector.RefreshTelemetryAsync();
            viewModel.Inspector.SelectTabProcessTreeCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            Assert.Equal(3, viewModel.Inspector.PagedProcesses.Count);
            Assert.True(viewModel.Inspector.PagedProcesses[0].HasIcon);
            Assert.True(viewModel.Inspector.PagedProcesses[1].HasIcon);
            Assert.False(viewModel.Inspector.PagedProcesses[2].HasIcon);
            Assert.True(viewModel.Inspector.PagedProcesses[2].HasNoIcon);

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "r3-inspector-processtree-icons-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "r3-inspector-processtree-icons-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            PumpUi(window);

            // 2. Per-tab independent detail drawers: opening a drawer on Files -> switching to Registry closes drawer -> switching back to Files keeps drawer CLOSED!
            viewModel.Inspector.SelectTabFilesCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            viewModel.Inspector.SelectFileRowCommand.Execute(viewModel.Inspector.PagedFiles[0]);
            PumpUi(window);
            Assert.True(viewModel.Inspector.HasDetailDrawer);

            viewModel.Inspector.SelectTabRegistryCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            Assert.Null(viewModel.Inspector.SelectedDetail);

            viewModel.Inspector.SelectTabFilesCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            Assert.Null(viewModel.Inspector.SelectedDetail);

            // 3. Graph "查看详情" closes Graph drawer, lands on Page 3 with target row highlighted (IsSelected=true) and target drawer CLOSED!
            viewModel.Inspector.SelectTabGraphCommand.Execute(null);
            PumpUi(window);
            BehaviorGraphNode targetFileNode = Assert.Single(viewModel.Inspector.GraphModel.Nodes, n => n.Id == "file:108");
            viewModel.Inspector.SelectGraphNode(targetFileNode);
            PumpUi(window);
            Assert.True(viewModel.Inspector.HasDetailDrawer);
            Assert.True(viewModel.Inspector.CanJumpToSelectedDetailTable);

            await viewModel.Inspector.ViewSelectedDetailInTableCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.Equal(InspectorTab.Files, viewModel.Inspector.SelectedTab);
            Assert.Equal(3, viewModel.Inspector.ActivePage);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            Assert.Null(viewModel.Inspector.SelectedGraphNodeId);
            InspectorFileRow highlighted = Assert.Single(viewModel.Inspector.PagedFiles, f => f.Sequence == 108);
            Assert.True(highlighted.IsSelected);
            CaptureIfRequested(window, screenshotDir, "r3-inspector-graph-jump-highlight-light.png");

            // 4. Offline scan on stopped DevSandbox adds ONLY to Artifacts (ZERO rows in Files or Registry)!
            viewModel.Inspector.SelectSandboxById(DevSandboxId);
            await viewModel.Inspector.RefreshTelemetryAsync();
            await viewModel.Inspector.OfflineScanCommand.ExecuteAsync(null);
            viewModel.Inspector.SelectTabArtifactsCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.Single(viewModel.Inspector.PagedArtifacts, a => a.FileName == "dropped_agent.bin" && a.IsFromDiskScan);

            viewModel.Inspector.SelectTabFilesCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.Empty(viewModel.Inspector.PagedFiles);
            viewModel.Inspector.SelectTabRegistryCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.Empty(viewModel.Inspector.PagedRegistry);

            // 5. Sandboxes -> General tab real-time Behavior Monitoring toggle + Status Process Tree icons!
            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectSandboxById(ReviewSandboxId);
            await viewModel.Sandboxes.RefreshSelectedTelemetryAsync();
            PumpUi(window);
            Assert.True(viewModel.Sandboxes.StatusProcessTree[0].HasIcon);

            viewModel.Sandboxes.SelectTabGeneralCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Sandboxes.EditEnableBehaviorMonitoring);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "r3-sandboxes-general-monitoring-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "r3-sandboxes-general-monitoring-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            PumpUi(window);

            viewModel.Sandboxes.EditEnableBehaviorMonitoring = false;
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.False(backend.SentRequests.Last(r => r.Command == IpcCommands.SaveSandbox).Profile?.EnableBehaviorMonitoring);

            // Inspector reflects disabled state for ReviewSandbox and banner link jumps back to Sandboxes -> General!
            viewModel.NavigateInspectorCommand.Execute(null);
            viewModel.Inspector.SelectSandboxById(ReviewSandboxId);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);
            Assert.True(viewModel.Inspector.ShowMonitoringDisabledBanner);
            viewModel.Inspector.OpenSelectedSandboxSettingsCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.Sandboxes, viewModel.CurrentSection);
            Assert.Equal(SandboxDetailTab.General, viewModel.Sandboxes.SelectedDetailTab);

            // 6. Settings -> Behavior Analysis Max Trace Storage quota (default 1 GB -> change to 2 GB -> persisted)!
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(1024, viewModel.Settings.SelectedMaxTelemetryStorage?.ValueMb);
            viewModel.Settings.SelectedMaxTelemetryStorage = viewModel.Settings.TelemetryStorageQuotaOptions.Single(o => o.ValueMb == 2048);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.Equal(2048, backend.SentRequests.Last(r => r.Command == IpcCommands.UpdateSettings).Settings?.MaxTelemetryStorageMb);

            ScrollViewer? settingsScroll = FindSingleDescendant<SettingsView>(window).FindControl<ScrollViewer>("SettingsScrollViewer");
            if (settingsScroll is not null)
            {
                settingsScroll.Offset = new Vector(0, 820);
                PumpUi(window);
            }

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "r3-settings-storage-quota-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "r3-settings-storage-quota-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            PumpUi(window);

            // 7. Dynamic grey default-naming placeholders across ALL 5 creation forms!
            // 7a. New Sandbox Wizard Step 1 (Name starts empty, placeholder shows "沙盒 4").
            viewModel.OpenNewSandboxWizardCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(string.Empty, viewModel.NewSandboxWizard.Name);
            Assert.Equal($"{Loc.Instance.SandboxesNewDefaultName} 4", viewModel.NewSandboxWizard.DefaultNamePlaceholder);
            Assert.Equal(viewModel.NewSandboxWizard.DefaultNamePlaceholder, viewModel.NewSandboxWizard.SummaryName);
            CaptureIfRequested(window, screenshotDir, "r3-wizard-placeholder-light.png");
            viewModel.NewSandboxWizard.CancelCommand.Execute(null);
            PumpUi(window);

            // 7b. Create Template modal (Name starts empty, placeholder shows "模板 3").
            viewModel.NavigateTemplatesCommand.Execute(null);
            viewModel.Library.ToggleCreateTemplatePanelCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(string.Empty, viewModel.Library.NewTemplateName);
            Assert.Equal("模板 3", viewModel.Library.NewTemplateNamePlaceholder);
            CaptureIfRequested(window, screenshotDir, "r3-create-template-placeholder-light.png");
            viewModel.Library.CloseCreateTemplatePanelCommand.Execute(null);
            PumpUi(window);

            // 7c. Import ISO modal (NewImageName starts empty; after inspect, placeholder shows "Windows 11" while input stays empty!).
            viewModel.NavigateBaseImagesCommand.Execute(null);
            viewModel.Library.ToggleImportIsoPanelCommand.Execute(null);
            viewModel.Library.IsoPath = @"C:\ISOs\Win11_24H2.iso";
            await viewModel.Library.InspectIsoCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.Equal(string.Empty, viewModel.Library.NewImageName);
            Assert.Equal("Windows 11", viewModel.Library.NewImageNamePlaceholder);
            CaptureIfRequested(window, screenshotDir, "r3-import-iso-placeholder-light.png");
            viewModel.Library.CloseImportIsoPanelCommand.Execute(null);
            PumpUi(window);

            // 7d. Sandboxes Snapshots tab dynamic placeholder ("快照 yyyy-MM-dd HH:mm").
            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectTabSnapshotsCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(string.Empty, viewModel.Sandboxes.NewSnapshotName);
            Assert.StartsWith("快照 ", viewModel.Sandboxes.SnapshotNamePlaceholder, StringComparison.Ordinal);

            // 7e. Onboarding Step 1 & Step 3 dynamic placeholders.
            await viewModel.Onboarding.InspectIsoAsync(@"C:\ISOs\Win11_24H2.iso");
            Assert.Equal(string.Empty, viewModel.Onboarding.ImageName);
            Assert.Equal("Windows 11", viewModel.Onboarding.DefaultImageNamePlaceholder);
            Assert.Equal("Windows 11", viewModel.Onboarding.EffectiveImageName);
            Assert.StartsWith("模板 ", viewModel.Onboarding.DefaultCustomTemplateNamePlaceholder, StringComparison.Ordinal);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task Round4SandboxesTempLiveCollapsibleRailTrueTreeMultiFilterAndGraphPhysicsEndToEnd()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        const string TempRufusId = "eph-rufus-live";
        const string TempLongName = "rufus-4.13p-portable-signed-installer-x64.exe";
        const string TempAirGappedId = "eph-offline-sample";

        DateTimeOffset now = DateTimeOffset.UtcNow;
        SandvisorStateDocument baseSeed = CreateSeedState(SandvisorLocalizer.SimplifiedChineseLanguageCode);

        // Configure persistent sandboxes so ALL left-rail badges & network icons
        // (Hourglass, Moon, Sliders, Ban, Globe, Network) render simultaneously!
        SandboxProfile reviewHibernated = baseSeed.Sandboxes[0] with
        {
            SavedStateFilePath = @"C:\ProgramData\Sandvisor\sandboxes\sbx-review-lab\state.vmrs",
            Network = new NetworkProfileConfig(NetworkIsolationMode.StandardNat),
        };
        SandboxProfile triageAirGapped = baseSeed.Sandboxes[1] with
        {
            Network = new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
        };
        SandboxProfile devTransparent = baseSeed.Sandboxes[2] with
        {
            SavedStateFilePath = null,
            Network = new NetworkProfileConfig(NetworkIsolationMode.Transparent),
        };

        SandvisorStateDocument seedState = baseSeed with
        {
            Sandboxes = [reviewHibernated, triageAirGapped, devTransparent],
        };

        // Running sandboxes: persistent AirGapped + temporary AirGapped + temporary InternetOnly (Plan 9 enabled).
        // SandboxesViewModel inserts temporary items at index 0 in order, placing tempRufus cleanly at the top!
        List<RunningSandboxInfo> seedRunning =
        [
            new RunningSandboxInfo(
                SandboxId: TriageSandboxId,
                ComputeSystemId: "vm-r4-triage",
                Name: triageAirGapped.Name,
                LifecycleMode: LifecycleMode.Ephemeral,
                State: SandboxInstanceState.Running,
                ActiveWindowCount: 1,
                ActiveProcessCount: 1,
                LocalRdpTunnelPort: 54101,
                BorderAccentHex: "#0F766E",
                GuestUsername: SandvisorConstants.DefaultGuestUsername,
                ProtectedPasswordBase64: null,
                StartedAtUtc: now.AddMinutes(-5),
                NetworkMode: NetworkIsolationMode.AirGapped,
                TemplateId: CleanTemplateId,
                CanSaveState: false,
                HasPlan9Device: false,
                IsTelemetryEnabled: true,
                EffectiveNetwork: new NetworkProfileConfig(NetworkIsolationMode.AirGapped)),
            new RunningSandboxInfo(
                SandboxId: TempAirGappedId,
                ComputeSystemId: "vm-r4-temp-offline",
                Name: "offline-sample-checker.exe",
                LifecycleMode: LifecycleMode.Ephemeral,
                State: SandboxInstanceState.Running,
                ActiveWindowCount: 1,
                ActiveProcessCount: 1,
                LocalRdpTunnelPort: 54102,
                BorderAccentHex: "#D97706",
                GuestUsername: SandvisorConstants.DefaultGuestUsername,
                ProtectedPasswordBase64: null,
                StartedAtUtc: now.AddMinutes(-4),
                NetworkMode: NetworkIsolationMode.AirGapped,
                TemplateId: CleanTemplateId,
                CanSaveState: false,
                HasPlan9Device: false,
                IsTelemetryEnabled: true,
                EffectiveNetwork: new NetworkProfileConfig(NetworkIsolationMode.AirGapped)),
            new RunningSandboxInfo(
                SandboxId: TempRufusId,
                ComputeSystemId: "vm-r4-temp-rufus",
                Name: TempLongName,
                LifecycleMode: LifecycleMode.Ephemeral,
                State: SandboxInstanceState.Running,
                ActiveWindowCount: 2,
                ActiveProcessCount: 4,
                LocalRdpTunnelPort: 54103,
                BorderAccentHex: "#0066CC",
                GuestUsername: SandvisorConstants.DefaultGuestUsername,
                ProtectedPasswordBase64: null,
                StartedAtUtc: now.AddMinutes(-3),
                NetworkMode: NetworkIsolationMode.InternetOnly,
                TemplateId: CleanTemplateId,
                CanSaveState: false,
                HasPlan9Device: true,
                IsTelemetryEnabled: true,
                EffectiveNetwork: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
                ActiveSharedFolders: []),
        ];

        // Extract REAL Windows icons so Process Tree renders authentic decoded app icons.
        string explorerPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
        string cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        string notepadPath = Path.Combine(Environment.SystemDirectory, "notepad.exe");
        string? explorerIcon = ProcessIconExtractor.TryExtractIconPngBase64(explorerPath);
        string? cmdIcon = ProcessIconExtractor.TryExtractIconPngBase64(cmdPath);
        string? notepadIcon = ProcessIconExtractor.TryExtractIconPngBase64(notepadPath);
        Assert.False(string.IsNullOrWhiteSpace(explorerIcon));
        Assert.False(string.IsNullOrWhiteSpace(cmdIcon));
        Assert.False(string.IsNullOrWhiteSpace(notepadIcon));

        Dictionary<string, string> iconMap = new(StringComparer.OrdinalIgnoreCase)
        {
            [$@"C:\Users\admin\Downloads\{TempLongName}"] = explorerIcon!,
            [@"C:\Windows\System32\cmd.exe"] = cmdIcon!,
            [@"C:\Windows\System32\notepad.exe"] = notepadIcon!,
        };

        // Build rich 4-level hierarchical telemetry with RemoteThread & WMI provenance + filterable Files/Registry/Network/Artifacts.
        var r4Snapshot = new SandboxTelemetrySnapshot(
            SandboxId: TempRufusId,
            SandboxName: TempLongName,
            IsRunning: true,
            CanOfflineScan: false,
            HasOfflineScan: false,
            LastOfflineScanUtc: null,
            Processes:
            [
                new TelemetryProcessRecord(
                    ProcessId: 1100,
                    ParentProcessId: 400,
                    ImageName: TempLongName,
                    ImagePath: $@"C:\Users\admin\Downloads\{TempLongName}",
                    CommandLine: $"\"C:\\Users\\admin\\Downloads\\{TempLongName}\"",
                    StartedAtUtc: now.AddMinutes(-3),
                    IsAlive: true,
                    IsTrackedRoot: true,
                    ProcessStartKey: 10001UL,
                    ParentProcessStartKey: 0UL),
                new TelemetryProcessRecord(
                    ProcessId: 2100,
                    ParentProcessId: 1100,
                    ImageName: "cmd.exe",
                    ImagePath: @"C:\Windows\System32\cmd.exe",
                    CommandLine: "cmd.exe /c powershell -NoProfile -File stage.ps1",
                    StartedAtUtc: now.AddMinutes(-2).AddSeconds(-40),
                    IsAlive: true,
                    ProcessStartKey: 10002UL,
                    ParentProcessStartKey: 10001UL),
                new TelemetryProcessRecord(
                    ProcessId: 3100,
                    ParentProcessId: 2100,
                    ImageName: "powershell.exe",
                    ImagePath: @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    CommandLine: "powershell.exe -NoProfile -ExecutionPolicy Bypass -File stage.ps1",
                    StartedAtUtc: now.AddMinutes(-2).AddSeconds(-20),
                    IsAlive: true,
                    ProcessStartKey: 10003UL,
                    ParentProcessStartKey: 10002UL),
                new TelemetryProcessRecord(
                    ProcessId: 4100,
                    ParentProcessId: 3100,
                    ImageName: "notepad.exe",
                    ImagePath: @"C:\Windows\System32\notepad.exe",
                    CommandLine: @"C:\Windows\System32\notepad.exe",
                    StartedAtUtc: now.AddMinutes(-2),
                    IsAlive: true,
                    ProcessStartKey: 10004UL,
                    ParentProcessStartKey: 10003UL,
                    CreatorProcessId: 3100,
                    CreationMethod: "RemoteThread"),
                new TelemetryProcessRecord(
                    ProcessId: 4200,
                    ParentProcessId: 3100,
                    ImageName: "wmiprvse-child.exe",
                    ImagePath: @"C:\Tools\wmiprvse-child.exe",
                    CommandLine: "wmiprvse-child.exe --probe",
                    StartedAtUtc: now.AddMinutes(-1).AddSeconds(-50),
                    ExitedAtUtc: now.AddMinutes(-1).AddSeconds(-10),
                    ExitCode: 0,
                    IsAlive: false,
                    ProcessStartKey: 10005UL,
                    ParentProcessStartKey: 10003UL,
                    CreatorProcessId: 3100,
                    CreationMethod: "Wmi"),
                new TelemetryProcessRecord(
                    ProcessId: 2200,
                    ParentProcessId: 1100,
                    ImageName: "certutil.exe",
                    ImagePath: @"C:\Windows\System32\certutil.exe",
                    CommandLine: "certutil.exe -hashfile stage_payload.dll SHA256",
                    StartedAtUtc: now.AddMinutes(-1).AddSeconds(-30),
                    ExitedAtUtc: now.AddMinutes(-1),
                    ExitCode: 0,
                    IsAlive: false,
                    ProcessStartKey: 10006UL,
                    ParentProcessStartKey: 10001UL),
            ],
            Files:
            [
                new TelemetryFileEvent(
                    Sequence: 1,
                    TimestampUtc: now.AddSeconds(-60),
                    Action: "Created",
                    Path: @"C:\Users\admin\AppData\Roaming\RufusCache\stage_payload.dll",
                    ProcessName: "powershell.exe",
                    ProcessId: 3100,
                    SizeBytes: 184320,
                    Sha256: "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce",
                    CanExtract: true),
                new TelemetryFileEvent(
                    Sequence: 2,
                    TimestampUtc: now.AddSeconds(-55),
                    Action: "Created",
                    Path: @"C:\Users\admin\AppData\Local\Temp\drop_config.json",
                    ProcessName: "cmd.exe",
                    ProcessId: 2100,
                    SizeBytes: 4096,
                    Sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
                    CanExtract: true),
                new TelemetryFileEvent(
                    Sequence: 3,
                    TimestampUtc: now.AddSeconds(-50),
                    Action: "Created",
                    Path: @"C:\ProgramData\PublicLogs\install.log",
                    ProcessName: TempLongName,
                    ProcessId: 1100,
                    SizeBytes: 2048,
                    Sha256: "b1d5781111d84f7b3fe45a0852e59758cd7a87e5a07f8d38e8305b4d3e3f9a10",
                    CanExtract: true),
                new TelemetryFileEvent(
                    Sequence: 4,
                    TimestampUtc: now.AddSeconds(-45),
                    Action: "Modified",
                    Path: @"C:\Users\admin\AppData\Local\Temp\cache_index.db",
                    ProcessName: "notepad.exe",
                    ProcessId: 4100,
                    SizeBytes: 16384,
                    Sha256: null,
                    CanExtract: false),
                new TelemetryFileEvent(
                    Sequence: 5,
                    TimestampUtc: now.AddSeconds(-40),
                    Action: "Deleted",
                    Path: @"C:\Users\admin\Desktop\temp_unpack.tmp",
                    ProcessName: "cmd.exe",
                    ProcessId: 2100,
                    SizeBytes: 0,
                    Sha256: null,
                    CanExtract: false),
                new TelemetryFileEvent(
                    Sequence: 6,
                    TimestampUtc: now.AddSeconds(-35),
                    Action: "Renamed",
                    Path: @"C:\Users\admin\Documents\readme_copy.txt",
                    ProcessName: "notepad.exe",
                    ProcessId: 4100,
                    SizeBytes: 1024,
                    Sha256: null,
                    CanExtract: false),
            ],
            Registry:
            [
                new TelemetryRegistryEvent(
                    Sequence: 10,
                    TimestampUtc: now.AddSeconds(-30),
                    Action: "SetValue",
                    KeyPath: @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    ValueName: "RufusHelper",
                    ValueData: @"C:\Users\admin\AppData\Roaming\RufusCache\stage_payload.dll",
                    ProcessName: "powershell.exe",
                    ProcessId: 3100,
                    IsPersistence: true),
                new TelemetryRegistryEvent(
                    Sequence: 11,
                    TimestampUtc: now.AddSeconds(-25),
                    Action: "CreateKey",
                    KeyPath: @"HKCU\Software\RufusPortable\State",
                    ValueName: null,
                    ValueData: null,
                    ProcessName: TempLongName,
                    ProcessId: 1100,
                    IsPersistence: false),
            ],
            Network:
            [
                new TelemetryNetworkEvent(
                    Sequence: 20,
                    TimestampUtc: now.AddSeconds(-20),
                    Protocol: "DNS",
                    RemoteEndpoint: "1.1.1.1",
                    DomainName: "rufus.ie",
                    RemotePort: 53,
                    ProcessName: TempLongName,
                    ProcessId: 1100,
                    IsBlocked: false,
                    BytesSent: 92),
                new TelemetryNetworkEvent(
                    Sequence: 21,
                    TimestampUtc: now.AddSeconds(-15),
                    Protocol: "TCP",
                    RemoteEndpoint: "192.168.1.50",
                    DomainName: "nas.local",
                    RemotePort: 445,
                    ProcessName: "notepad.exe",
                    ProcessId: 4100,
                    IsBlocked: true,
                    BytesSent: 0),
                new TelemetryNetworkEvent(
                    Sequence: 22,
                    TimestampUtc: now.AddSeconds(-10),
                    Protocol: "TCP",
                    RemoteEndpoint: "104.21.44.8",
                    DomainName: "cdn.rufus.ie",
                    RemotePort: 443,
                    ProcessName: "powershell.exe",
                    ProcessId: 3100,
                    IsBlocked: false,
                    BytesSent: 14336),
            ],
            LastSequence: 22,
            ProcessIconsBase64: iconMap);

        var backend = new RecordingBackendClient(seedState, seedRunning)
        {
            HostVpnAdapters =
            [
                new HostVpnAdapterInfo(
                    Id: "{11111111-1111-1111-1111-111111111111}",
                    Name: "wg0",
                    Description: "WireGuard Tunnel",
                    IsUp: true,
                    IsLikelyVpn: true,
                    HasDefaultRoute: true,
                    Ipv4Address: "10.66.0.2"),
                new HostVpnAdapterInfo(
                    Id: "{22222222-2222-2222-2222-222222222222}",
                    Name: "Meta",
                    Description: "Clash Meta TUN",
                    IsUp: false,
                    IsLikelyVpn: true,
                    HasDefaultRoute: false),
            ],
        };
        backend.SetTelemetry(TempRufusId, r4Snapshot);

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // =========================================================================
            // 1. SandboxesView Collapsible Left Rail & Temporary Auto-Clean Live Edits
            // =========================================================================
            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectSandboxById(TempRufusId);
            PumpUi(window);

            SandboxesView sandboxesView = FindSingleDescendant<SandboxesView>(window);

            // Both MainWindow nav rail and SandboxesView left rail carry CollapsibleRail class.
            Border mainNavRail = window
                .GetVisualDescendants()
                .OfType<Border>()
                .First(b => b.Classes.Contains("CollapsibleRail") && !b.Classes.Contains("SandboxListRail"));
            Assert.Contains("CollapsibleRail", mainNavRail.Classes);

            Border? sandboxListRail = sandboxesView.FindControl<Border>("SandboxListRail");
            Assert.NotNull(sandboxListRail);
            Assert.Contains("CollapsibleRail", sandboxListRail.Classes);

            // All 6 left-rail icons (Hourglass, Moon, Sliders, Ban, Globe, Network) render visibly with ZERO "—" chains!
            List<IconKind> visibleRailIcons = sandboxListRail
                .GetVisualDescendants()
                .OfType<SvgIcon>()
                .Where(icon => icon.IsEffectivelyVisible)
                .Select(icon => icon.Kind)
                .ToList();
            foreach (IconKind expectedIcon in new[]
            {
                IconKind.Hourglass,
                IconKind.Moon,
                IconKind.Sliders,
                IconKind.Ban,
                IconKind.Globe,
                IconKind.Network,
            })
            {
                Assert.Contains(expectedIcon, visibleRailIcons);
            }

            List<TextBlock> visibleRailTexts = sandboxListRail
                .GetVisualDescendants()
                .OfType<TextBlock>()
                .Where(tb => tb.IsEffectivelyVisible && !string.IsNullOrWhiteSpace(tb.Text))
                .ToList();
            Assert.Contains(visibleRailTexts, tb => string.Equals(tb.Text, TempLongName, StringComparison.Ordinal));
            Assert.DoesNotContain(visibleRailTexts, tb => tb.Text!.Contains('—'));

            // Resizing SandboxListWidth clamps cleanly to 185..400, and ToggleSandboxList collapses to 52 and expands back.
            Assert.NotNull(sandboxesView.FindControl<Thumb>("SandboxListResizeThumb"));
            Assert.Equal(SandboxesViewModel.DefaultSandboxListWidth, viewModel.Sandboxes.SandboxListWidth);
            viewModel.Sandboxes.ResizeSandboxList(-500);
            Assert.Equal(SandboxesViewModel.MinSandboxListWidth, viewModel.Sandboxes.SandboxListWidth);
            viewModel.Sandboxes.ResizeSandboxList(800);
            Assert.Equal(SandboxesViewModel.MaxSandboxListWidth, viewModel.Sandboxes.SandboxListWidth);
            viewModel.Sandboxes.ResetSandboxListWidth();
            Assert.Equal(SandboxesViewModel.DefaultSandboxListWidth, viewModel.Sandboxes.SandboxListWidth);

            viewModel.Sandboxes.ToggleSandboxListCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Sandboxes.IsSandboxListCollapsed);
            Assert.Equal(SandboxesViewModel.CollapsedSandboxListWidth, viewModel.Sandboxes.SandboxListWidth);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "r4-sandboxes-collapsed-light.png");

            viewModel.Sandboxes.ToggleSandboxListCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.Sandboxes.IsSandboxListCollapsed);
            Assert.Equal(SandboxesViewModel.DefaultSandboxListWidth, viewModel.Sandboxes.SandboxListWidth);

            // Temporary Auto-Clean Sandbox: clean status text ("运行中", no "自动清理" clutter).
            Assert.True(viewModel.Sandboxes.IsSelectedSandboxTemporary);
            Assert.Equal("运行中", viewModel.Sandboxes.SelectedStatusText);
            Assert.DoesNotContain("自动清理", viewModel.Sandboxes.SelectedStatusText, StringComparison.Ordinal);

            // General tab: Template/Lifecycle/PinOnHome disabled; Header inline title, BorderAccent & BehaviorMonitoring live-editable!
            viewModel.Sandboxes.SelectTabGeneralCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.Sandboxes.CanEditPersistentOnlyFields);
            Assert.False(viewModel.Sandboxes.CanEditSelectedTemplate);
            Assert.True(viewModel.Sandboxes.CanRenameSelected);

            InlineEditableTitle? headerTitle = sandboxesView.FindControl<InlineEditableTitle>("SelectedSandboxHeaderTitle");
            ComboBox? templateCombo = sandboxesView.FindControl<ComboBox>("SandboxTemplateComboBox");
            ToggleButton? monitoringToggle = sandboxesView.FindControl<ToggleButton>("SandboxBehaviorMonitoringToggle");
            Assert.NotNull(headerTitle);
            Assert.NotNull(templateCombo);
            Assert.NotNull(monitoringToggle);
            Assert.True(headerTitle.IsEditable);
            Assert.False(templateCombo.IsEnabled);
            Assert.True(monitoringToggle.IsEnabled);
            Assert.DoesNotContain(
                sandboxesView.GetVisualDescendants().OfType<TextBox>(),
                static tb => tb.IsEffectivelyVisible && tb.Classes.Contains("Field"));

            List<Button> visibleLifecycleButtons = sandboxesView
                .GetVisualDescendants()
                .OfType<Button>()
                .Where(b => b.IsEffectivelyVisible && b.Classes.Contains("SegBtn"))
                .ToList();
            Assert.NotEmpty(visibleLifecycleButtons);
            Assert.All(visibleLifecycleButtons, b => Assert.False(b.IsEnabled));

            ToggleButton pinOnHomeToggle = sandboxesView
                .GetVisualDescendants()
                .OfType<ToggleButton>()
                .Single(tb => tb.IsEffectivelyVisible && tb.Classes.Contains("FlatToggle") && !ReferenceEquals(tb, monitoringToggle));
            Assert.False(pinOnHomeToggle.IsEnabled);

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "r4-sandboxes-temp-general-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "r4-sandboxes-temp-general-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            int persistedCountBefore = backend.PersistedSandboxes.Count;
            viewModel.Sandboxes.SelectBorderSwatchCommand.Execute("#0F766E");
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            viewModel.Sandboxes.EditEnableBehaviorMonitoring = false;
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);

            Assert.Equal(persistedCountBefore, backend.PersistedSandboxes.Count);
            Assert.DoesNotContain(backend.PersistedSandboxes, s => string.Equals(s.Id, TempRufusId, StringComparison.OrdinalIgnoreCase));
            RunningSandboxInfo liveTempAfterGeneral = Assert.Single(backend.RunningSandboxes, r => r.SandboxId == TempRufusId);
            Assert.Equal("#0F766E", liveTempAfterGeneral.BorderAccentHex);
            Assert.False(liveTempAfterGeneral.IsTelemetryEnabled);
            Assert.Contains(backend.SentRequests, r => r.Command == IpcCommands.SaveSandbox && r.Profile?.Id == TempRufusId);
            Assert.Contains(rail.BorderColorUpdates, u => u.SandboxId == TempRufusId && u.AccentHex == "#0F766E");

            // Re-enable monitoring live so Inspector shows active live telemetry below.
            viewModel.Sandboxes.EditEnableBehaviorMonitoring = true;
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.True(backend.RunningSandboxes.Single(r => r.SandboxId == TempRufusId).IsTelemetryEnabled);

            static Button FindNetworkModeCard(SandboxesView view, string modeParameter)
            {
                return Assert.Single(
                    view.GetVisualDescendants().OfType<Button>(),
                    b => b.IsEffectivelyVisible
                        && b.Classes.Contains("ChoiceCard")
                        && string.Equals(b.CommandParameter as string, modeParameter, StringComparison.Ordinal));
            }

            static void AssertTopLevelHintWithoutInlineBanner(SandboxesView view)
            {
                Assert.Single(
                    view.GetVisualDescendants().OfType<TextBlock>(),
                    tb => tb.IsEffectivelyVisible
                        && string.Equals(tb.Text, Loc.Instance.SandboxesTemporaryReadOnlyHint, StringComparison.Ordinal));
                Assert.DoesNotContain(
                    view.GetVisualDescendants().OfType<Border>(),
                    b => b.IsEffectivelyVisible && b.Classes.Contains("SubtleNoticeBanner"));
            }

            // Network tab on InternetOnly temp sandbox: InternetOnly <-> StandardNat live; AirGapped/Transparent/VpnTunnel/Ports disabled; no duplicate inline banner!
            viewModel.Sandboxes.SelectTabNetworkCommand.Execute(null);
            await viewModel.Sandboxes.RefreshHostVpnAdaptersAsync(TestContext.Current.CancellationToken);
            PumpUi(window);
            AssertTopLevelHintWithoutInlineBanner(sandboxesView);
            Assert.True(viewModel.Sandboxes.CanEditTemporaryNetworkLive);
            Assert.Equal(1.0, viewModel.Sandboxes.NetworkTabOpacity);
            Assert.True(viewModel.Sandboxes.NetworkEditor.CanSelectInternetOnly);
            Assert.True(viewModel.Sandboxes.NetworkEditor.CanSelectStandardNat);
            Assert.False(viewModel.Sandboxes.NetworkEditor.CanSelectAirGapped);
            Assert.False(viewModel.Sandboxes.NetworkEditor.CanSelectTransparent);
            Assert.False(viewModel.Sandboxes.NetworkEditor.CanSelectVpnTunnel);
            Assert.False(viewModel.Sandboxes.NetworkEditor.CanEditPortForwarding);
            Assert.True(FindNetworkModeCard(sandboxesView, "InternetOnly").IsEnabled);
            Assert.True(FindNetworkModeCard(sandboxesView, "StandardNat").IsEnabled);
            Assert.False(FindNetworkModeCard(sandboxesView, "AirGapped").IsEnabled);
            Assert.False(FindNetworkModeCard(sandboxesView, "Transparent").IsEnabled);
            Assert.False(FindNetworkModeCard(sandboxesView, "VpnTunnel").IsEnabled);

            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("AirGapped");
            Assert.Equal(NetworkIsolationMode.InternetOnly, viewModel.Sandboxes.NetworkEditor.SelectedMode);
            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("Transparent");
            Assert.Equal(NetworkIsolationMode.InternetOnly, viewModel.Sandboxes.NetworkEditor.SelectedMode);
            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("VpnTunnel");
            Assert.Equal(NetworkIsolationMode.InternetOnly, viewModel.Sandboxes.NetworkEditor.SelectedMode);

            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("StandardNat");
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.Equal(NetworkIsolationMode.StandardNat, viewModel.Sandboxes.NetworkEditor.SelectedMode);
            Assert.Equal(NetworkIsolationMode.StandardNat, backend.RunningSandboxes.Single(r => r.SandboxId == TempRufusId).NetworkMode);
            Assert.DoesNotContain(backend.PersistedSandboxes, s => s.Id == TempRufusId);

            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("InternetOnly");
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.Equal(NetworkIsolationMode.InternetOnly, viewModel.Sandboxes.NetworkEditor.SelectedMode);

            // AirGapped / VpnTunnel temp sandbox: live AirGapped <-> VpnTunnel + live VPN adapter switching, no inline banner!
            viewModel.Sandboxes.SelectSandboxById(TempAirGappedId);
            PumpUi(window);
            Assert.True(viewModel.Sandboxes.IsSelectedSandboxTemporary);
            Assert.True(viewModel.Sandboxes.CanEditTemporaryNetworkLive);
            Assert.Equal(1.0, viewModel.Sandboxes.NetworkTabOpacity);
            AssertTopLevelHintWithoutInlineBanner(sandboxesView);
            Assert.True(viewModel.Sandboxes.NetworkEditor.CanSelectAirGapped);
            Assert.True(viewModel.Sandboxes.NetworkEditor.CanSelectVpnTunnel);
            Assert.False(viewModel.Sandboxes.NetworkEditor.CanSelectInternetOnly);
            Assert.False(viewModel.Sandboxes.NetworkEditor.CanSelectStandardNat);
            Assert.False(viewModel.Sandboxes.NetworkEditor.CanSelectTransparent);
            Assert.True(FindNetworkModeCard(sandboxesView, "AirGapped").IsEnabled);
            Assert.True(FindNetworkModeCard(sandboxesView, "VpnTunnel").IsEnabled);
            Assert.False(FindNetworkModeCard(sandboxesView, "InternetOnly").IsEnabled);
            Assert.False(FindNetworkModeCard(sandboxesView, "StandardNat").IsEnabled);
            Assert.False(FindNetworkModeCard(sandboxesView, "Transparent").IsEnabled);

            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("InternetOnly");
            Assert.Equal(NetworkIsolationMode.AirGapped, viewModel.Sandboxes.NetworkEditor.SelectedMode);
            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("StandardNat");
            Assert.Equal(NetworkIsolationMode.AirGapped, viewModel.Sandboxes.NetworkEditor.SelectedMode);
            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("Transparent");
            Assert.Equal(NetworkIsolationMode.AirGapped, viewModel.Sandboxes.NetworkEditor.SelectedMode);

            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("VpnTunnel");
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.Equal(NetworkIsolationMode.VpnTunnel, viewModel.Sandboxes.NetworkEditor.SelectedMode);
            RunningSandboxInfo liveTempVpn = Assert.Single(backend.RunningSandboxes, r => r.SandboxId == TempAirGappedId);
            Assert.Equal(NetworkIsolationMode.VpnTunnel, liveTempVpn.NetworkMode);
            Assert.Equal("{11111111-1111-1111-1111-111111111111}", liveTempVpn.EffectiveNetwork?.VpnAdapterId);
            Assert.Equal("wg0", liveTempVpn.EffectiveNetwork?.VpnAdapterName);
            Assert.DoesNotContain(backend.PersistedSandboxes, s => s.Id == TempAirGappedId);

            VpnAdapterOptionItem tempMetaAdapter = Assert.Single(viewModel.Sandboxes.NetworkEditor.HostVpnAdapters, a => a.Name == "Meta");
            viewModel.Sandboxes.NetworkEditor.SelectedVpnAdapter = tempMetaAdapter;
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);
            RunningSandboxInfo liveTempVpnSwitched = Assert.Single(backend.RunningSandboxes, r => r.SandboxId == TempAirGappedId);
            Assert.Equal(NetworkIsolationMode.VpnTunnel, liveTempVpnSwitched.NetworkMode);
            Assert.Equal("{22222222-2222-2222-2222-222222222222}", liveTempVpnSwitched.EffectiveNetwork?.VpnAdapterId);
            Assert.Equal("Meta", liveTempVpnSwitched.EffectiveNetwork?.VpnAdapterName);
            Assert.DoesNotContain(backend.PersistedSandboxes, s => s.Id == TempAirGappedId);

            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("AirGapped");
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.Equal(NetworkIsolationMode.AirGapped, viewModel.Sandboxes.NetworkEditor.SelectedMode);
            Assert.Equal(NetworkIsolationMode.AirGapped, backend.RunningSandboxes.Single(r => r.SandboxId == TempAirGappedId).NetworkMode);

            // Folders & Devices tab on temp sandboxes: no duplicate inline banner; Plan 9 disabled temp sandbox stays dimmed.
            viewModel.Sandboxes.SelectTabFoldersCommand.Execute(null);
            PumpUi(window);
            AssertTopLevelHintWithoutInlineBanner(sandboxesView);
            Assert.False(viewModel.Sandboxes.CanEditTemporarySharesLive);
            Assert.True(viewModel.Sandboxes.FoldersTabOpacity < 1.0);

            viewModel.Sandboxes.SelectSandboxById(TempRufusId);
            PumpUi(window);
            AssertTopLevelHintWithoutInlineBanner(sandboxesView);
            Assert.True(viewModel.Sandboxes.CanEditTemporarySharesLive);
            Assert.Equal(1.0, viewModel.Sandboxes.FoldersTabOpacity);

            // Compute tab on temp sandbox: dimmed & non-interactive with only top-level hint (no inline banner) + Light screenshot.
            viewModel.Sandboxes.SelectTabComputeCommand.Execute(null);
            PumpUi(window);
            AssertTopLevelHintWithoutInlineBanner(sandboxesView);
            Assert.True(viewModel.Sandboxes.ComputeTabOpacity < 1.0);
            Assert.False(viewModel.Sandboxes.CanEditPersistentOnlyFields);
            StackPanel dimmedComputePanel = Assert.Single(
                sandboxesView.GetVisualDescendants().OfType<StackPanel>(),
                sp => sp.IsEffectivelyVisible && sp.Opacity < 1.0 && !sp.IsHitTestVisible);
            Assert.Equal(viewModel.Sandboxes.ComputeTabOpacity, dimmedComputePanel.Opacity);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "r4-sandboxes-temp-compute-light.png");

            // Snapshots tab on temp sandbox: centered unavailable empty-state card visible!
            viewModel.Sandboxes.SelectTabSnapshotsCommand.Execute(null);
            PumpUi(window);
            AssertTopLevelHintWithoutInlineBanner(sandboxesView);
            Assert.Contains(
                sandboxesView.GetVisualDescendants().OfType<TextBlock>(),
                tb => tb.IsEffectivelyVisible && string.Equals(tb.Text, Loc.Instance.SandboxesTempSnapshotsUnavailableTitle, StringComparison.Ordinal));

            // =========================================================================
            // 2. ISO Import Default Naming (Pure Base Image Build Across Library & OOBE)
            // =========================================================================
            backend.CustomIsoEditions =
            [
                new IsoEditionInfo(1, "Windows 11 Education", 16L * 1024 * 1024 * 1024, IsSupportedForRail: true),
                new IsoEditionInfo(2, "Windows 11 Pro", 16L * 1024 * 1024 * 1024, IsSupportedForRail: true),
            ];

            viewModel.NavigateBaseImagesCommand.Execute(null);
            viewModel.Library.ToggleImportIsoPanelCommand.Execute(null);
            viewModel.Library.IsoPath = @"C:\ISOs\Win11_24H2_EduPro.iso";
            await viewModel.Library.InspectIsoCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Equal(2, viewModel.Library.IsoEditions.Count);
            Assert.Equal("Windows 11 Education", viewModel.Library.IsoEditions[0].ImageName);
            Assert.Equal("Windows 11 Pro", viewModel.Library.IsoEditions[1].ImageName);
            Assert.DoesNotContain("Education", viewModel.Library.NewImageNamePlaceholder, StringComparison.OrdinalIgnoreCase);
            Assert.Equal("Windows 11", viewModel.Library.NewImageNamePlaceholder);

            await viewModel.Library.BuildEditionCommand.ExecuteAsync(viewModel.Library.IsoEditions[1]);
            PumpUi(window);

            IpcRequest libraryBuildReq = backend.SentRequests.Last(r => r.Command == IpcCommands.BuildBaseImage);
            Assert.NotNull(libraryBuildReq.BuildBaseImage);
            Assert.Equal("Windows 11", libraryBuildReq.BuildBaseImage.Name);

            // Second inspect after "Windows 11" exists must increment cleanly to "Windows 11 (2)".
            viewModel.Library.ToggleImportIsoPanelCommand.Execute(null);
            viewModel.Library.IsoPath = @"C:\ISOs\Win11_24H2_EduPro.iso";
            await viewModel.Library.InspectIsoCommand.ExecuteAsync(null);
            Assert.Equal("Windows 11 (2)", viewModel.Library.NewImageNamePlaceholder);
            viewModel.Library.CloseImportIsoPanelCommand.Execute(null);
            PumpUi(window);

            // OnboardingViewModel Step 2 also sends a pure BuildBaseImage request without creating templates inline.
            int templateCountBeforeOnboardingBuild = viewModel.Library.Templates.Count;
            await viewModel.Onboarding.InspectIsoAsync(@"C:\ISOs\Win11_24H2_EduPro.iso");
            Assert.DoesNotContain("Education", viewModel.Onboarding.DefaultImageNamePlaceholder, StringComparison.OrdinalIgnoreCase);
            await viewModel.Onboarding.StartBuildCommand.ExecuteAsync(null);
            PumpUi(window);

            IpcRequest onboardingBuildReq = backend.SentRequests.Last(r => r.Command == IpcCommands.BuildBaseImage);
            Assert.NotNull(onboardingBuildReq.BuildBaseImage);
            Assert.Equal("Windows 11", onboardingBuildReq.BuildBaseImage.Name);
            Assert.Equal(templateCountBeforeOnboardingBuild, viewModel.Library.Templates.Count);

            // =========================================================================
            // 3. Inspector True Process Tree (Guides, Provenance, Collapse/Expand)
            // =========================================================================
            viewModel.NavigateInspectorCommand.Execute(null);
            viewModel.Inspector.SelectSandboxById(TempRufusId);
            await viewModel.Inspector.RefreshTelemetryAsync();
            viewModel.Inspector.SelectTabProcessTreeCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            InspectorView inspectorView = FindSingleDescendant<InspectorView>(window);
            Assert.Equal(6, viewModel.Inspector.PagedProcesses.Count);
            Assert.Equal([0, 1, 2, 3, 3, 1], viewModel.Inspector.PagedProcesses.Select(r => r.Depth).ToArray());
            Assert.True(viewModel.Inspector.PagedProcesses[0].HasChildren);
            Assert.True(viewModel.Inspector.PagedProcesses[1].HasChildren);
            Assert.True(viewModel.Inspector.PagedProcesses[2].HasChildren);
            Assert.False(viewModel.Inspector.PagedProcesses[3].HasChildren);
            Assert.True(viewModel.Inspector.PagedProcesses[0].HasIcon);
            Assert.True(viewModel.Inspector.PagedProcesses[1].HasIcon);
            Assert.True(viewModel.Inspector.PagedProcesses[3].HasIcon);

            // ProcessTreeGuideControl present in visual tree at depth 3.
            List<ProcessTreeGuideControl> guideControls = inspectorView
                .GetVisualDescendants()
                .OfType<ProcessTreeGuideControl>()
                .Where(g => g.IsEffectivelyVisible)
                .ToList();
            Assert.NotEmpty(guideControls);
            Assert.Contains(guideControls, g => g.Depth == 3);

            // CreationMethod provenance tags ("远程线程" / "WMI") rendered visibly.
            InspectorProcessRow remoteThreadRow = Assert.Single(viewModel.Inspector.PagedProcesses, r => r.ProcessId == 4100);
            InspectorProcessRow wmiRow = Assert.Single(viewModel.Inspector.PagedProcesses, r => r.ProcessId == 4200);
            Assert.Equal("远程线程", remoteThreadRow.ProvenanceLabel);
            Assert.True(remoteThreadRow.IsProvenanceDanger);
            Assert.Equal("WMI", wmiRow.ProvenanceLabel);
            Assert.True(wmiRow.IsProvenanceWarn);
            Assert.Contains(
                inspectorView.GetVisualDescendants().OfType<TextBlock>(),
                tb => tb.IsEffectivelyVisible && string.Equals(tb.Text, "远程线程", StringComparison.Ordinal));
            Assert.Contains(
                inspectorView.GetVisualDescendants().OfType<TextBlock>(),
                tb => tb.IsEffectivelyVisible && string.Equals(tb.Text, "WMI", StringComparison.Ordinal));

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "r4-inspector-truetree-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "r4-inspector-truetree-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            // Collapse cmd.exe (PID 2100) -> 3 descendants hidden & badge shows +3.
            InspectorProcessRow cmdRow = Assert.Single(viewModel.Inspector.PagedProcesses, r => r.ProcessId == 2100);
            viewModel.Inspector.ToggleProcessNodeExpandCommand.Execute(cmdRow);
            PumpUi(window);

            Assert.Equal(3, viewModel.Inspector.PagedProcesses.Count);
            Assert.DoesNotContain(viewModel.Inspector.PagedProcesses, r => r.ProcessId is 3100 or 4100 or 4200);
            InspectorProcessRow collapsedCmd = Assert.Single(viewModel.Inspector.PagedProcesses, r => r.ProcessId == 2100);
            Assert.True(collapsedCmd.IsCollapsed);
            Assert.Equal(3, collapsedCmd.HiddenDescendantCount);
            Assert.True(collapsedCmd.HasCollapsedDescendants);
            Assert.Equal("+3", collapsedCmd.CollapsedCountBadgeText);

            // Expand back -> all 6 rows restored.
            viewModel.Inspector.ToggleProcessNodeExpandCommand.Execute(collapsedCmd);
            PumpUi(window);
            Assert.Equal(6, viewModel.Inspector.PagedProcesses.Count);

            // CollapseAllProcesses / ExpandAllProcesses commands.
            Assert.True(viewModel.Inspector.CanCollapseAllProcesses);
            viewModel.Inspector.CollapseAllProcessesCommand.Execute(null);
            PumpUi(window);
            Assert.Single(viewModel.Inspector.PagedProcesses);
            Assert.Equal(5, viewModel.Inspector.PagedProcesses[0].HiddenDescendantCount);
            Assert.True(viewModel.Inspector.CanExpandAllProcesses);

            viewModel.Inspector.ExpandAllProcessesCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(6, viewModel.Inspector.PagedProcesses.Count);
            Assert.False(viewModel.Inspector.CanExpandAllProcesses);

            // =========================================================================
            // 4. Inspector Single-Column Popover & Global Multi-Condition Filtering
            // =========================================================================
            viewModel.Inspector.SelectTabFilesCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.Equal(6, viewModel.Inspector.PagedFiles.Count);

            // Open single-column header filter popover on Files -> Action and check "Created".
            Button actionFilterBtn = inspectorView
                .GetVisualDescendants()
                .OfType<Button>()
                .Single(b => string.Equals(b.Tag as string, "File:Action", StringComparison.Ordinal));
            Popup? columnFilterPopover = inspectorView.FindControl<Popup>("ColumnFilterPopover");
            Assert.NotNull(columnFilterPopover);
            columnFilterPopover.PlacementTarget = actionFilterBtn;

            viewModel.Inspector.OpenColumnFilter(InspectorTab.Files, "Action");
            Assert.True(viewModel.Inspector.IsColumnFilterPopoverOpen);
            InspectorColumnPopoverCheckItem createdOption = Assert.Single(
                viewModel.Inspector.ColumnFilterEnumItems,
                opt => string.Equals(opt.Value, "Created", StringComparison.OrdinalIgnoreCase));
            createdOption.IsChecked = true;
            PumpUi(window);

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "r4-inspector-col-popover-light.png");

            // Apply single-column filter -> IsFileColActionFiltered == true, ActiveTabFilterCount == 1, chips bar visible!
            viewModel.Inspector.ApplyColumnFilterCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            Assert.False(viewModel.Inspector.IsColumnFilterPopoverOpen);
            Assert.True(viewModel.Inspector.IsFileColActionFiltered);
            Assert.True(viewModel.Inspector.HasActiveTabFilters);
            Assert.Equal(1, viewModel.Inspector.ActiveTabFilterCount);
            Assert.Equal(3, viewModel.Inspector.PagedFiles.Count);
            Assert.All(viewModel.Inspector.PagedFiles, f => Assert.Equal("Created", f.RawAction));
            CaptureIfRequested(window, screenshotDir, "r4-inspector-filter-chips-light.png");

            // Open Global Multi-Condition Filter Dialog, add second condition (Path Contains AppData), capture Light & Dark!
            viewModel.Inspector.OpenGlobalFilterDialogCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Inspector.IsFilterDialogOpen);
            Assert.Single(viewModel.Inspector.DraftFilterRules);

            viewModel.Inspector.AddDraftFilterRuleCommand.Execute(null);
            Assert.Equal(2, viewModel.Inspector.DraftFilterRules.Count);
            InspectorFilterRuleRow secondRule = viewModel.Inspector.DraftFilterRules[1];
            secondRule.SelectedField = secondRule.AvailableFields.Single(
                f => string.Equals(f.FieldKey, "Path", StringComparison.OrdinalIgnoreCase));
            secondRule.SelectedOperator = secondRule.AvailableOperators.Single(
                o => o.Operator == TelemetryFilterOperator.Contains);
            secondRule.ValueText = "AppData";
            PumpUi(window);

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "r4-inspector-filter-dialog-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "r4-inspector-filter-dialog-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            // Apply AND filter -> strictly matches BOTH Action == Created AND Path Contains AppData (2 rows).
            viewModel.Inspector.ApplyGlobalFilterDialogCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            Assert.False(viewModel.Inspector.IsFilterDialogOpen);
            Assert.Equal(2, viewModel.Inspector.ActiveTabFilterCount);
            Assert.True(viewModel.Inspector.IsActiveTabFilterLogicAnd);
            Assert.True(viewModel.Inspector.IsFileColActionFiltered);
            Assert.True(viewModel.Inspector.IsFileColPathFiltered);
            Assert.Equal(2, viewModel.Inspector.PagedFiles.Count);
            Assert.All(viewModel.Inspector.PagedFiles, f =>
            {
                Assert.Equal("Created", f.RawAction);
                Assert.Contains("AppData", f.Path, StringComparison.OrdinalIgnoreCase);
            });

            // Toggle AND -> OR -> results broaden from 2 to 4 rows!
            viewModel.Inspector.ToggleActiveTabFilterLogicCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            Assert.True(viewModel.Inspector.IsActiveTabFilterLogicOr);
            Assert.Equal(4, viewModel.Inspector.PagedFiles.Count);
            Assert.All(viewModel.Inspector.PagedFiles, f => Assert.True(
                string.Equals(f.RawAction, "Created", StringComparison.OrdinalIgnoreCase)
                || f.Path.Contains("AppData", StringComparison.OrdinalIgnoreCase)));

            // Remove first chip (Action = Created) -> leaves Path Contains AppData (3 rows).
            viewModel.Inspector.RemoveFilterChipCommand.Execute(viewModel.Inspector.ActiveTabFilterChips[0]);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            Assert.Equal(1, viewModel.Inspector.ActiveTabFilterCount);
            Assert.False(viewModel.Inspector.IsFileColActionFiltered);
            Assert.True(viewModel.Inspector.IsFileColPathFiltered);
            Assert.Equal(3, viewModel.Inspector.PagedFiles.Count);
            Assert.All(viewModel.Inspector.PagedFiles, f => Assert.Contains("AppData", f.Path, StringComparison.OrdinalIgnoreCase));

            // Clear all active tab filters -> restores all 6 rows cleanly.
            viewModel.Inspector.ClearActiveTabFiltersCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            Assert.False(viewModel.Inspector.HasActiveTabFilters);
            Assert.Equal(0, viewModel.Inspector.ActiveTabFilterCount);
            Assert.Equal(6, viewModel.Inspector.PagedFiles.Count);

            // =========================================================================
            // 5. VT-Graph Real-Time Collision Push-Away Physics
            // =========================================================================
            viewModel.Inspector.SelectTabGraphCommand.Execute(null);
            PumpUi(window);

            BehaviorGraphCanvas? graphCanvas = inspectorView.FindControl<BehaviorGraphCanvas>("BehaviorGraphControl");
            Assert.NotNull(graphCanvas);
            Assert.True(graphCanvas.IsEffectivelyVisible);
            Assert.NotNull(graphCanvas.Graph);
            Assert.True(graphCanvas.Graph.Nodes.Count >= 4);

            // Select root process node (centered) and another node clear of top overlay bars and right detail drawer.
            BehaviorGraphNode nodeA = graphCanvas.Graph.Nodes.First(n => n.Kind == BehaviorGraphNodeKind.Process && n.IsRoot);
            BehaviorGraphNode nodeB = graphCanvas.Graph.Nodes.FirstOrDefault(
                    n => !ReferenceEquals(n, nodeA)
                        && n.CurrentPosition.Y > 80.0
                        && n.CurrentPosition.X < Math.Max(200.0, graphCanvas.Bounds.Width - 360.0))
                ?? graphCanvas.Graph.Nodes.First(n => !ReferenceEquals(n, nodeA) && n.CurrentPosition.Y > 80.0);

            Point nodeBOrigBase = nodeB.BasePosition;
            Point? canvasOrigin = graphCanvas.TranslatePoint(new Point(0, 0), window);
            Assert.NotNull(canvasOrigin);

            Point startScreen = canvasOrigin.Value + graphCanvas.WorldToScreen(nodeA.CurrentPosition);
            Point targetScreen = canvasOrigin.Value + graphCanvas.WorldToScreen(nodeBOrigBase);

            window.MouseDown(startScreen, MouseButton.Left, RawInputModifiers.None);
            PumpUi(window);
            Assert.False(viewModel.Inspector.HasDetailDrawer);

            // Drag nodeA directly onto nodeB's original coordinates so elliptical collision physics pushes nodeB away!
            for (int step = 1; step <= 16; step++)
            {
                double t = Math.Min(1.0, step / 4.0);
                double jitterX = step > 4 ? (step % 2 == 0 ? 0.5 : -0.5) : 0.0;
                Point movePt = new(
                    startScreen.X + ((targetScreen.X - startScreen.X) * t) + jitterX,
                    startScreen.Y + ((targetScreen.Y - startScreen.Y) * t));
                window.MouseMove(movePt, RawInputModifiers.None);
                PumpUi(window);
            }

            window.MouseUp(targetScreen, MouseButton.Left, RawInputModifiers.None);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            for (int settle = 0; settle < 8; settle++)
            {
                Thread.Sleep(20);
                PumpUi(window);
            }

            double pushedDx = nodeB.BasePosition.X - nodeBOrigBase.X;
            double pushedDy = nodeB.BasePosition.Y - nodeBOrigBase.Y;
            double pushedDist = Math.Sqrt((pushedDx * pushedDx) + (pushedDy * pushedDy));
            Assert.True(
                pushedDist >= 30.0,
                $"Expected VT-Graph physics to push {nodeB.Id} away from {nodeBOrigBase}, moved only {pushedDist:F1}px to {nodeB.BasePosition}.");

            double sepDx = nodeB.BasePosition.X - nodeA.BasePosition.X;
            double sepDy = nodeB.BasePosition.Y - nodeA.BasePosition.Y;
            double finalSeparation = Math.Sqrt((sepDx * sepDx) + (sepDy * sepDy));
            Assert.True(
                finalSeparation >= 60.0,
                $"Expected {nodeA.Id} and {nodeB.Id} to separate without overlap (>= 60px), got {finalSeparation:F1}px.");

            // =========================================================================
            // 6. PID-Reuse Identity Preservation (Graph, Selection, Table Locate)
            // =========================================================================
            DateTimeOffset reuseBase = DateTimeOffset.UtcNow.AddMinutes(-2);
            backend.SetTelemetry(ReviewSandboxId, new SandboxTelemetrySnapshot(
                SandboxId: ReviewSandboxId,
                SandboxName: "7-Zip Review Lab",
                IsRunning: true,
                CanOfflineScan: false,
                HasOfflineScan: false,
                LastOfflineScanUtc: null,
                Processes:
                [
                    new TelemetryProcessRecord(
                        ProcessId: 5000,
                        ParentProcessId: 0,
                        ImageName: "launcher.exe",
                        ImagePath: @"C:\Tools\launcher.exe",
                        CommandLine: "launcher.exe",
                        StartedAtUtc: reuseBase,
                        ExitedAtUtc: null,
                        ExitCode: null,
                        IsAlive: true,
                        IsTrackedRoot: true,
                        ProcessStartKey: 7000,
                        ParentProcessStartKey: 0),
                    new TelemetryProcessRecord(
                        ProcessId: 5555,
                        ParentProcessId: 5000,
                        ImageName: "worker_old.exe",
                        ImagePath: @"C:\Tools\worker_old.exe",
                        CommandLine: "worker_old.exe",
                        StartedAtUtc: reuseBase.AddSeconds(2),
                        ExitedAtUtc: reuseBase.AddSeconds(5),
                        ExitCode: 0,
                        IsAlive: false,
                        IsTrackedRoot: false,
                        ProcessStartKey: 7001,
                        ParentProcessStartKey: 7000),
                    new TelemetryProcessRecord(
                        ProcessId: 5555,
                        ParentProcessId: 5000,
                        ImageName: "worker_new.exe",
                        ImagePath: @"C:\Tools\worker_new.exe",
                        CommandLine: "worker_new.exe",
                        StartedAtUtc: reuseBase.AddSeconds(10),
                        ExitedAtUtc: null,
                        ExitCode: null,
                        IsAlive: true,
                        IsTrackedRoot: false,
                        ProcessStartKey: 7002,
                        ParentProcessStartKey: 7000),
                    new TelemetryProcessRecord(
                        ProcessId: 5600,
                        ParentProcessId: 5555,
                        ImageName: "payload.exe",
                        ImagePath: @"C:\Tools\payload.exe",
                        CommandLine: "payload.exe",
                        StartedAtUtc: reuseBase.AddSeconds(12),
                        ExitedAtUtc: null,
                        ExitCode: null,
                        IsAlive: true,
                        IsTrackedRoot: false,
                        ProcessStartKey: 7003,
                        ParentProcessStartKey: 7002),
                ],
                Files: [],
                Registry: [],
                Network: [],
                LastSequence: 10,
                ProcessIconsBase64: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)));

            viewModel.Inspector.SelectSandboxById(ReviewSandboxId);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);

            Assert.NotNull(viewModel.Inspector.GraphModel);
            BehaviorGraphNode oldIncarnationNode = Assert.Single(
                viewModel.Inspector.GraphModel.Nodes,
                n => string.Equals(n.Id, "proc:k:7001", StringComparison.Ordinal));
            BehaviorGraphNode newIncarnationNode = Assert.Single(
                viewModel.Inspector.GraphModel.Nodes,
                n => string.Equals(n.Id, "proc:k:7002", StringComparison.Ordinal));
            Assert.Equal("worker_old.exe", oldIncarnationNode.Label);
            Assert.Equal("worker_new.exe", newIncarnationNode.Label);
            Assert.Contains(
                viewModel.Inspector.GraphModel.Edges,
                e => string.Equals(e.SourceId, "proc:k:7002", StringComparison.Ordinal)
                    && string.Equals(e.TargetId, "proc:k:7003", StringComparison.Ordinal));

            // Select the second PID-5555 incarnation on Graph and locate it in ProcessTree.
            viewModel.Inspector.SelectGraphNode(newIncarnationNode);
            PumpUi(window);
            Assert.NotNull(viewModel.Inspector.SelectedDetail);
            Assert.Equal("proc:k:7002", viewModel.Inspector.SelectedDetail.ItemKey);

            await viewModel.Inspector.ViewSelectedDetailInTableCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Equal(InspectorTab.ProcessTree, viewModel.Inspector.SelectedTab);
            Assert.Null(viewModel.Inspector.SelectedDetail);
            InspectorProcessRow selectedOld = Assert.Single(viewModel.Inspector.PagedProcesses, r => r.NodeKey == "proc:k:7001");
            InspectorProcessRow selectedNew = Assert.Single(viewModel.Inspector.PagedProcesses, r => r.NodeKey == "proc:k:7002");
            Assert.False(selectedOld.IsSelected);
            Assert.True(selectedNew.IsSelected);

            AssertNoJargonInVisibleText(inspectorView);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task NetworkIconsHomeAndSandboxesListMatchAllFiveModes()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        (string SandboxId, string Name, NetworkIsolationMode Mode, IconKind ExpectedIcon, string ExpectedEnTooltip, string ExpectedZhTooltip)[] expectedModes =
        [
            ("sbx-net-airgapped", "Offline Lab", NetworkIsolationMode.AirGapped, IconKind.Ban, "Offline", "断网"),
            ("sbx-net-internet", "Internet Lab", NetworkIsolationMode.InternetOnly, IconKind.Globe, "Internet Only", "仅外网"),
            ("sbx-net-nat", "Custom NAT Lab", NetworkIsolationMode.StandardNat, IconKind.Sliders, "Custom NAT", "自定义 NAT"),
            ("sbx-net-bridge", "LAN Bridge Lab", NetworkIsolationMode.Transparent, IconKind.Network, "Local Network Bridge", "局域网桥接"),
            ("sbx-net-vpn", "VPN Tunnel Lab", NetworkIsolationMode.VpnTunnel, IconKind.Lock, "VPN Tunnel", "VPN 隧道"),
        ];

        DateTimeOffset now = DateTimeOffset.UtcNow;
        SandvisorStateDocument baseSeed = CreateSeedState(SandvisorLocalizer.EnglishLanguageCode);
        List<SandboxProfile> fiveModeSandboxes = [];
        foreach ((string sandboxId, string name, NetworkIsolationMode mode, _, _, _) in expectedModes)
        {
            fiveModeSandboxes.Add(new SandboxProfile(
                Id: sandboxId,
                Name: name,
                TemplateId: CleanTemplateId,
                LifecycleMode: LifecycleMode.Persistent,
                ActiveVhdxPath: $@"C:\ProgramData\Sandvisor\sandboxes\{sandboxId}\active.vhdx",
                SavedStateFilePath: null,
                Resources: new ResourceQuotaSettings(ProcessorCount: 4, MemoryLimitMb: 4096),
                Gpu: new GpuSettings(GpuMode.Default),
                Network: new NetworkProfileConfig(mode),
                Redirection: new DeviceRedirectionSettings(),
                SharedFolders: [],
                Snapshots: [],
                BorderAccentHex: "#0066CC",
                PinnedOnHome: true,
                CreatedAtUtc: now,
                LastUsedAtUtc: now));
        }

        SandvisorStateDocument seedState = baseSeed with { Sandboxes = fiveModeSandboxes };
        var backend = new RecordingBackendClient(seedState);
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            static void AssertRenderedIconsAndTooltips(
                MainWindow hostWindow,
                MainViewModel vm,
                (string SandboxId, string Name, NetworkIsolationMode Mode, IconKind ExpectedIcon, string ExpectedEnTooltip, string ExpectedZhTooltip)[] modes,
                bool expectChinese)
            {
                vm.NavigateHomeCommand.Execute(null);
                PumpUi(hostWindow);

                HomeView homeView = FindSingleDescendant<HomeView>(hostWindow);
                List<Border> homeRows = homeView
                    .GetVisualDescendants()
                    .OfType<Border>()
                    .Where(b => b.IsEffectivelyVisible && b.Classes.Contains("SandboxRow"))
                    .ToList();
                Assert.Equal(modes.Length, homeRows.Count);

                foreach ((string sandboxId, _, _, IconKind expectedIcon, string expectedEnTooltip, string expectedZhTooltip) in modes)
                {
                    string expectedTooltip = expectChinese ? expectedZhTooltip : expectedEnTooltip;
                    HomeSandboxRowViewModel homeVm = Assert.Single(vm.HomeSandboxes, r => r.SandboxId == sandboxId);
                    Assert.Equal(expectedIcon, homeVm.NetworkIcon);
                    Assert.Equal(expectedTooltip, homeVm.NetworkTooltip);

                    Border row = Assert.Single(homeRows, r => ReferenceEquals(r.DataContext, homeVm));
                    Border iconHost = Assert.Single(
                        row.GetVisualDescendants().OfType<Border>(),
                        b => b.IsEffectivelyVisible
                            && string.Equals(ToolTip.GetTip(b) as string, expectedTooltip, StringComparison.Ordinal));
                    SvgIcon renderedIcon = Assert.Single(
                        iconHost.GetVisualDescendants().OfType<SvgIcon>(),
                        icon => icon.IsEffectivelyVisible);
                    Assert.Equal(expectedIcon, renderedIcon.Kind);
                }

                vm.NavigateSandboxesCommand.Execute(null);
                PumpUi(hostWindow);

                SandboxesView sandboxesView = FindSingleDescendant<SandboxesView>(hostWindow);
                Border? sandboxListRail = sandboxesView.FindControl<Border>("SandboxListRail");
                Assert.NotNull(sandboxListRail);

                List<Button> listButtons = sandboxListRail
                    .GetVisualDescendants()
                    .OfType<Button>()
                    .Where(b => b.IsEffectivelyVisible && b.Classes.Contains("SbListItem"))
                    .ToList();
                Assert.Equal(modes.Length, listButtons.Count);

                foreach ((string sandboxId, _, _, IconKind expectedIcon, string expectedEnTooltip, string expectedZhTooltip) in modes)
                {
                    string expectedTooltip = expectChinese ? expectedZhTooltip : expectedEnTooltip;
                    SandboxListItemViewModel listVm = Assert.Single(vm.Sandboxes.Sandboxes, s => s.Id == sandboxId);
                    Assert.Equal(expectedIcon, listVm.NetworkIcon);
                    Assert.Equal(expectedTooltip, listVm.NetworkTooltip);

                    Button rowBtn = Assert.Single(listButtons, b => ReferenceEquals(b.DataContext, listVm));
                    Border iconHost = Assert.Single(
                        rowBtn.GetVisualDescendants().OfType<Border>(),
                        b => b.IsEffectivelyVisible
                            && string.Equals(ToolTip.GetTip(b) as string, expectedTooltip, StringComparison.Ordinal));
                    SvgIcon renderedIcon = Assert.Single(
                        iconHost.GetVisualDescendants().OfType<SvgIcon>(),
                        icon => icon.IsEffectivelyVisible);
                    Assert.Equal(expectedIcon, renderedIcon.Kind);
                }
            }

            AssertRenderedIconsAndTooltips(window, viewModel, expectedModes, expectChinese: false);

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);
            AssertRenderedIconsAndTooltips(window, viewModel, expectedModes, expectChinese: true);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task SettingsAboutLicensesButtonOpensAndClosesEmbeddedNoticesModal()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        var backend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.EnglishLanguageCode));
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);

            SettingsView settingsView = FindSingleDescendant<SettingsView>(window);
            Button? viewLicensesBtn = settingsView.FindControl<Button>("ViewLicensesButton");
            Assert.NotNull(viewLicensesBtn);
            Assert.True(viewLicensesBtn.IsEffectivelyVisible);
            Assert.NotNull(viewLicensesBtn.Command);

            Border? licensesBackdrop = window.FindControl<Border>("LicensesBackdrop");
            Assert.NotNull(licensesBackdrop);
            Assert.False(viewModel.IsLicensesDialogOpen);
            Assert.False(licensesBackdrop.IsEffectivelyVisible);

            viewLicensesBtn.Command.Execute(viewLicensesBtn.CommandParameter);
            PumpUi(window);

            Assert.True(viewModel.IsLicensesDialogOpen);
            Assert.True(licensesBackdrop.IsEffectivelyVisible);

            SelectableTextBlock noticesBlock = FindSingleDescendant<SelectableTextBlock>(licensesBackdrop);
            Assert.Equal("ThirdPartyLicensesTextBlock", noticesBlock.Name);
            Assert.True(noticesBlock.IsEffectivelyVisible);

            string notices = noticesBlock.Text ?? string.Empty;
            Assert.NotEqual(Loc.Instance.SettingsLicensesUnavailable, notices);
            Assert.Contains("WinFsp", notices, StringComparison.Ordinal);
            Assert.Contains("Wintun", notices, StringComparison.Ordinal);
            Assert.Contains("HevSocks5Tunnel", notices, StringComparison.Ordinal);
            Assert.Contains("lwIP", notices, StringComparison.Ordinal);
            Assert.Contains("Avalonia", notices, StringComparison.Ordinal);

            window.KeyPressQwerty(PhysicalKey.Escape, RawInputModifiers.None);
            PumpUi(window);

            Assert.False(viewModel.IsLicensesDialogOpen);
            Assert.False(licensesBackdrop.IsEffectivelyVisible);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task VpnTunnelNetworkUiSandboxesTabAndCustomNetworkDialogWorkEndToEnd()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        var onlineWg0 = new HostVpnAdapterInfo(
            Id: "{11111111-1111-1111-1111-111111111111}",
            Name: "wg0",
            Description: "WireGuard Tunnel",
            IsUp: true,
            IsLikelyVpn: true,
            HasDefaultRoute: true,
            Ipv4Address: "10.66.0.2");
        var offlineMeta = new HostVpnAdapterInfo(
            Id: "{22222222-2222-2222-2222-222222222222}",
            Name: "Meta",
            Description: "Clash Meta TUN",
            IsUp: false,
            IsLikelyVpn: true,
            HasDefaultRoute: false);

        var backend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.EnglishLanguageCode))
        {
            HostVpnAdapters = [onlineWg0, offlineMeta],
        };
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 1. SandboxesView Network tab (`SandboxNetworkEditor`): unified 5-mode order & per-mode sub-options.
            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectSandboxById(ReviewSandboxId);
            viewModel.Sandboxes.SelectTabNetworkCommand.Execute(null);
            await viewModel.Sandboxes.RefreshHostAdaptersAsync(TestContext.Current.CancellationToken);
            await viewModel.Sandboxes.RefreshHostVpnAdaptersAsync(TestContext.Current.CancellationToken);
            PumpUi(window);

            Assert.Contains(backend.SentRequests, r => r.Command == IpcCommands.EnumerateHostVpnAdapters);

            SandboxesView sandboxesView = FindSingleDescendant<SandboxesView>(window);
            NetworkConfigEditor? sandboxNetworkEditor = sandboxesView.FindControl<NetworkConfigEditor>("SandboxNetworkEditor");
            Assert.NotNull(sandboxNetworkEditor);
            Assert.Equal(
                ["AirGapped", "InternetOnly", "VpnTunnel", "Transparent", "StandardNat"],
                GetVisibleNetworkModeOrder(sandboxNetworkEditor));

            ComboBox? vpnCombo = sandboxNetworkEditor.FindControl<ComboBox>("VpnAdapterComboBox");
            TextBlock? vpnStatusText = sandboxNetworkEditor.FindControl<TextBlock>("VpnAdapterStatusText");
            ComboBox? physicalCombo = sandboxNetworkEditor.FindControl<ComboBox>("PhysicalAdapterComboBox");
            Assert.NotNull(vpnCombo);
            Assert.NotNull(vpnStatusText);
            Assert.NotNull(physicalCombo);

            // Seed sandbox starts in InternetOnly: NAT rules, VPN picker, and physical adapter picker are all hidden.
            Assert.True(viewModel.Sandboxes.NetworkEditor.IsInternetOnlySelected);
            Assert.False(viewModel.Sandboxes.NetworkEditor.IsStandardNatSelected);
            Assert.False(vpnCombo.IsEffectivelyVisible);
            Assert.False(vpnStatusText.IsEffectivelyVisible);
            Assert.False(physicalCombo.IsEffectivelyVisible);
            AssertNatRuleSectionsVisibility(sandboxNetworkEditor, expectedVisible: false);

            // StandardNat reveals Whitelist Rules + Port Forwarding while keeping adapter pickers hidden.
            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("StandardNat");
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.True(viewModel.Sandboxes.NetworkEditor.IsStandardNatSelected);
            Assert.False(vpnCombo.IsEffectivelyVisible);
            Assert.False(physicalCombo.IsEffectivelyVisible);
            AssertNatRuleSectionsVisibility(sandboxNetworkEditor, expectedVisible: true);

            // Transparent reveals PhysicalAdapterComboBox while hiding VPN picker and NAT rules.
            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("Transparent");
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.True(viewModel.Sandboxes.NetworkEditor.IsTransparentSelected);
            Assert.True(physicalCombo.IsEffectivelyVisible);
            Assert.False(vpnCombo.IsEffectivelyVisible);
            AssertNatRuleSectionsVisibility(sandboxNetworkEditor, expectedVisible: false);

            // VpnTunnel reveals VpnAdapterComboBox + VpnAdapterStatusText while hiding physical picker and NAT rules.
            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("VpnTunnel");
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);

            Assert.True(viewModel.Sandboxes.NetworkEditor.IsVpnTunnelSelected);
            Assert.True(vpnCombo.IsEffectivelyVisible);
            Assert.True(vpnStatusText.IsEffectivelyVisible);
            Assert.False(physicalCombo.IsEffectivelyVisible);
            Assert.Equal(2, viewModel.Sandboxes.NetworkEditor.HostVpnAdapters.Count);
            AssertNatRuleSectionsVisibility(sandboxNetworkEditor, expectedVisible: false);

            StackPanel statusPanel = Assert.IsType<StackPanel>(vpnStatusText.Parent);
            Avalonia.Controls.Shapes.Ellipse statusDot = Assert.Single(
                statusPanel.Children.OfType<Avalonia.Controls.Shapes.Ellipse>());

            // Default selection picks online wg0 -> green status dot + EN connected IP status.
            Assert.Equal(onlineWg0.Id, viewModel.Sandboxes.NetworkEditor.SelectedVpnAdapter?.Id);
            Assert.True(viewModel.Sandboxes.NetworkEditor.IsSelectedVpnAdapterUp);
            Assert.False(viewModel.Sandboxes.NetworkEditor.IsSelectedVpnAdapterOffline);
            Assert.Contains("On", statusDot.Classes);
            Assert.DoesNotContain("Warn", statusDot.Classes);
            Assert.Equal("Connected — 10.66.0.2", vpnStatusText.Text);

            SandboxProfile savedVpnProfile = Assert.Single(backend.PersistedSandboxes, s => s.Id == ReviewSandboxId);
            Assert.Equal(NetworkIsolationMode.VpnTunnel, savedVpnProfile.Network.Mode);
            Assert.Equal(onlineWg0.Id, savedVpnProfile.Network.VpnAdapterId);
            Assert.Equal("wg0", savedVpnProfile.Network.VpnAdapterName);

            // Switch to offline Meta -> warning dot + EN disconnected status.
            VpnAdapterOptionItem metaOption = Assert.Single(viewModel.Sandboxes.NetworkEditor.HostVpnAdapters, a => a.Id == offlineMeta.Id);
            viewModel.Sandboxes.NetworkEditor.SelectedVpnAdapter = metaOption;
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);

            Assert.False(viewModel.Sandboxes.NetworkEditor.IsSelectedVpnAdapterUp);
            Assert.True(viewModel.Sandboxes.NetworkEditor.IsSelectedVpnAdapterOffline);
            Assert.DoesNotContain("On", statusDot.Classes);
            Assert.Contains("Warn", statusDot.Classes);
            Assert.Equal("Disconnected — sandbox traffic blocked", vpnStatusText.Text);

            // Live switch to ZH updates offline & online VPN status text cleanly.
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);

            Assert.Equal("未连接 — 沙盒网络已自动阻断", vpnStatusText.Text);
            Assert.Contains("Warn", statusDot.Classes);

            VpnAdapterOptionItem wg0Option = Assert.Single(viewModel.Sandboxes.NetworkEditor.HostVpnAdapters, a => a.Id == onlineWg0.Id);
            viewModel.Sandboxes.NetworkEditor.SelectedVpnAdapter = wg0Option;
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);

            Assert.Equal("已连接 — 10.66.0.2", vpnStatusText.Text);
            Assert.Contains("On", statusDot.Classes);
            Assert.DoesNotContain("Warn", statusDot.Classes);

            // Switching back to InternetOnly hides NAT rules and adapter pickers cleanly.
            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("InternetOnly");
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.True(viewModel.Sandboxes.NetworkEditor.IsInternetOnlySelected);
            Assert.False(vpnCombo.IsEffectivelyVisible);
            Assert.False(physicalCombo.IsEffectivelyVisible);
            AssertNatRuleSectionsVisibility(sandboxNetworkEditor, expectedVisible: false);

            // 2. Home -> CustomNetworkDialog (`CustomDialogNetworkEditor`): defaults to VpnTunnel, 3-mode order, VPN & multi-rule Custom NAT.
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);
            Assert.Equal("Custom", viewModel.HomeCustomNetworkButtonLabel);
            Assert.Null(viewModel.HomeCustomNetworkButtonTooltip);

            await viewModel.SetNetworkCustomCommand.ExecuteAsync(null);
            PumpUi(window);

            Border? customNetBackdrop = window.FindControl<Border>("CustomNetworkBackdrop");
            Assert.NotNull(customNetBackdrop);
            NetworkConfigEditor customDialogEditor = FindSingleDescendant<NetworkConfigEditor>(customNetBackdrop);
            Assert.Equal("CustomDialogNetworkEditor", customDialogEditor.Name);
            Assert.True(viewModel.IsCustomNetworkDialogOpen);
            Assert.True(customNetBackdrop.IsEffectivelyVisible);

            Button? dialogOfflineCard = customDialogEditor.FindControl<Button>("NetworkModeOfflineCard");
            Button? dialogInternetCard = customDialogEditor.FindControl<Button>("NetworkModeInternetCard");
            ComboBox? dialogVpnCombo = customDialogEditor.FindControl<ComboBox>("VpnAdapterComboBox");
            TextBlock? dialogVpnStatusText = customDialogEditor.FindControl<TextBlock>("VpnAdapterStatusText");
            ComboBox? dialogPhysicalCombo = customDialogEditor.FindControl<ComboBox>("PhysicalAdapterComboBox");
            Assert.NotNull(dialogOfflineCard);
            Assert.NotNull(dialogInternetCard);
            Assert.NotNull(dialogVpnCombo);
            Assert.NotNull(dialogVpnStatusText);
            Assert.NotNull(dialogPhysicalCombo);

            // With no prior custom profile, CustomNetworkDialog defaults to VpnTunnel and exposes 3 custom modes in exact order.
            Assert.False(dialogOfflineCard.IsEffectivelyVisible);
            Assert.False(dialogInternetCard.IsEffectivelyVisible);
            Assert.Equal(
                ["VpnTunnel", "Transparent", "StandardNat"],
                GetVisibleNetworkModeOrder(customDialogEditor));
            Assert.True(viewModel.CustomNetworkDialog.NetworkEditor.IsVpnTunnelSelected);
            Assert.True(dialogVpnCombo.IsEffectivelyVisible);
            Assert.True(dialogVpnStatusText.IsEffectivelyVisible);
            Assert.False(dialogPhysicalCombo.IsEffectivelyVisible);
            AssertNatRuleSectionsVisibility(customDialogEditor, expectedVisible: false);
            Assert.Equal(2, viewModel.CustomNetworkDialog.NetworkEditor.HostVpnAdapters.Count);

            VpnAdapterOptionItem dialogWg0 = Assert.Single(viewModel.CustomNetworkDialog.NetworkEditor.HostVpnAdapters, a => a.Id == onlineWg0.Id);
            viewModel.CustomNetworkDialog.NetworkEditor.SelectedVpnAdapter = dialogWg0;
            PumpUi(window);
            Assert.True(viewModel.CustomNetworkDialog.NetworkEditor.IsSelectedVpnAdapterUp);
            Assert.Equal("Connected — 10.66.0.2", viewModel.CustomNetworkDialog.NetworkEditor.SelectedVpnAdapterStatusText);

            viewModel.CustomNetworkDialog.ApplyCommand.Execute(null);
            await viewModel.WaitForPendingHomePreferencesSaveAsync();
            PumpUi(window);

            Assert.False(viewModel.IsCustomNetworkDialogOpen);
            Assert.False(customNetBackdrop.IsEffectivelyVisible);
            Assert.Equal(NetworkIsolationMode.VpnTunnel, viewModel.SelectedNetworkMode);
            Assert.True(viewModel.IsNetworkCustom);
            Assert.Equal(Loc.Instance.HomeCustomNetShortVpn, viewModel.HomeCustomNetworkButtonLabel);
            Assert.Equal("VPN", viewModel.HomeCustomNetworkButtonLabel);
            Assert.NotNull(viewModel.HomeCustomNetworkButtonTooltip);
            Assert.Contains("VPN Tunnel", viewModel.HomeCustomNetworkButtonTooltip, StringComparison.Ordinal);
            Assert.Contains("wg0", viewModel.HomeCustomNetworkButtonTooltip, StringComparison.Ordinal);

            HomeView homeView = FindSingleDescendant<HomeView>(window);
            Button homeCustomNetButton = Assert.Single(
                homeView.GetVisualDescendants().OfType<Button>(),
                static b => b.IsEffectivelyVisible
                    && string.Equals(b.Content as string, "VPN", StringComparison.Ordinal));
            Assert.Equal(viewModel.HomeCustomNetworkButtonTooltip, ToolTip.GetTip(homeCustomNetButton) as string);

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);
            Assert.Equal(Loc.Instance.HomeCustomNetShortVpn, viewModel.HomeCustomNetworkButtonLabel);
            Assert.Equal("VPN", viewModel.HomeCustomNetworkButtonLabel);
            Assert.NotNull(viewModel.HomeCustomNetworkButtonTooltip);
            Assert.Contains("VPN 隧道", viewModel.HomeCustomNetworkButtonTooltip, StringComparison.Ordinal);
            Assert.Contains("wg0", viewModel.HomeCustomNetworkButtonTooltip, StringComparison.Ordinal);

            // Re-open CustomNetworkDialog -> verify Bridge short label & tooltip, then multi-rule Whitelist + Port Forwarding under Custom NAT.
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            await viewModel.SetNetworkCustomCommand.ExecuteAsync(null);
            PumpUi(window);

            customDialogEditor = FindSingleDescendant<NetworkConfigEditor>(customNetBackdrop);
            dialogVpnCombo = customDialogEditor.FindControl<ComboBox>("VpnAdapterComboBox")!;
            dialogPhysicalCombo = customDialogEditor.FindControl<ComboBox>("PhysicalAdapterComboBox")!;

            NetworkConfigEditorViewModel dialogEditorVm = viewModel.CustomNetworkDialog.NetworkEditor;
            dialogEditorVm.SelectModeCommand.Execute("Transparent");
            PumpUi(window);
            Assert.True(dialogPhysicalCombo.IsEffectivelyVisible);
            Assert.False(dialogVpnCombo.IsEffectivelyVisible);
            AssertNatRuleSectionsVisibility(customDialogEditor, expectedVisible: false);

            viewModel.CustomNetworkDialog.ApplyCommand.Execute(null);
            await viewModel.WaitForPendingHomePreferencesSaveAsync();
            PumpUi(window);
            Assert.Equal(NetworkIsolationMode.Transparent, viewModel.SelectedNetworkMode);
            Assert.Equal(Loc.Instance.HomeCustomNetSummaryBridge, viewModel.HomeCustomNetworkButtonLabel);
            Assert.Equal("Bridge", viewModel.HomeCustomNetworkButtonLabel);
            Assert.NotNull(viewModel.HomeCustomNetworkButtonTooltip);
            Assert.Contains("Local Network Bridge", viewModel.HomeCustomNetworkButtonTooltip, StringComparison.Ordinal);

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);
            Assert.Equal("桥接", viewModel.HomeCustomNetworkButtonLabel);
            Assert.NotNull(viewModel.HomeCustomNetworkButtonTooltip);
            Assert.Contains("局域网桥接", viewModel.HomeCustomNetworkButtonTooltip, StringComparison.Ordinal);

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            await viewModel.SetNetworkCustomCommand.ExecuteAsync(null);
            PumpUi(window);

            customDialogEditor = FindSingleDescendant<NetworkConfigEditor>(customNetBackdrop);
            dialogVpnCombo = customDialogEditor.FindControl<ComboBox>("VpnAdapterComboBox")!;
            dialogPhysicalCombo = customDialogEditor.FindControl<ComboBox>("PhysicalAdapterComboBox")!;

            dialogEditorVm.SelectModeCommand.Execute("StandardNat");
            PumpUi(window);
            Assert.False(dialogPhysicalCombo.IsEffectivelyVisible);
            Assert.False(dialogVpnCombo.IsEffectivelyVisible);
            AssertNatRuleSectionsVisibility(customDialogEditor, expectedVisible: true);

            dialogEditorVm.NewRuleDescription = "Corp API";
            dialogEditorVm.NewRuleRemotePrefix = "10.10.0.0/16";
            dialogEditorVm.SelectedNewRuleProtocol = dialogEditorVm.ProtocolOptions.Single(p => p.Value == "TCP");
            dialogEditorVm.NewRuleRemotePorts = "443";
            dialogEditorVm.AddWhitelistRuleCommand.Execute(null);

            dialogEditorVm.NewRuleDescription = "Internal DNS";
            dialogEditorVm.NewRuleRemotePrefix = "10.10.0.53/32";
            dialogEditorVm.SelectedNewRuleProtocol = dialogEditorVm.ProtocolOptions.Single(p => p.Value == "UDP");
            dialogEditorVm.NewRuleRemotePorts = "53";
            dialogEditorVm.AddWhitelistRuleCommand.Execute(null);

            dialogEditorVm.NewPortProtocol = "TCP";
            dialogEditorVm.NewInternalPortText = "8080";
            dialogEditorVm.NewExternalPortText = "18080";
            dialogEditorVm.AddPortMappingCommand.Execute(null);

            dialogEditorVm.NewPortProtocol = "UDP";
            dialogEditorVm.NewInternalPortText = "5353";
            dialogEditorVm.NewExternalPortText = "15353";
            dialogEditorVm.AddPortMappingCommand.Execute(null);

            viewModel.CustomNetworkDialog.ApplyCommand.Execute(null);
            await viewModel.WaitForPendingHomePreferencesSaveAsync();
            PumpUi(window);

            Assert.False(viewModel.IsCustomNetworkDialogOpen);
            Assert.Equal(NetworkIsolationMode.StandardNat, viewModel.SelectedNetworkMode);
            Assert.Equal(Loc.Instance.HomeCustomNetSummaryNat, viewModel.HomeCustomNetworkButtonLabel);
            Assert.Equal("NAT", viewModel.HomeCustomNetworkButtonLabel);
            Assert.Equal(Loc.Instance.NetworkModeStandardNatTitle, viewModel.HomeCustomNetworkButtonTooltip);

            // Re-opening restores the full multi-rule Custom NAT profile cleanly.
            await viewModel.SetNetworkCustomCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.Equal(NetworkIsolationMode.StandardNat, dialogEditorVm.SelectedMode);
            Assert.Equal(2, dialogEditorVm.WhitelistRules.Count);
            Assert.Contains(dialogEditorVm.WhitelistRules, r => r.Description == "Corp API" && r.RemoteAddressPrefix == "10.10.0.0/16" && r.RemotePorts == "443");
            Assert.Contains(dialogEditorVm.WhitelistRules, r => r.Description == "Internal DNS" && r.RemoteAddressPrefix == "10.10.0.53/32" && r.RemotePorts == "53");
            Assert.Equal(2, dialogEditorVm.PortMappings.Count);
            Assert.Contains(dialogEditorVm.PortMappings, m => m.Rule is { Protocol: "TCP", InternalPort: 8080, ExternalPort: 18080 });
            Assert.Contains(dialogEditorVm.PortMappings, m => m.Rule is { Protocol: "UDP", InternalPort: 5353, ExternalPort: 15353 });
            // Verify inline invalid-rule validation rejects wildcards (0.0.0.0/0) with localized error text,
            // and capture Light & Dark UI states when SANDVISOR_CAPTURE_SCREENSHOTS is set.
            dialogEditorVm.NewRuleDescription = "Wildcard Reject";
            dialogEditorVm.NewRuleRemotePrefix = "0.0.0.0/0";
            dialogEditorVm.SelectedNewRuleProtocol = dialogEditorVm.ProtocolOptions.Single(p => p.Value == "TCP");
            dialogEditorVm.NewRuleRemotePorts = "443";
            dialogEditorVm.AddWhitelistRuleCommand.Execute(null);
            PumpUi(window);
            Assert.True(dialogEditorVm.HasWhitelistValidationError);
            Assert.Equal(Loc.Instance.NetworkInvalidWhitelistRule, dialogEditorVm.WhitelistValidationError);
            Assert.Equal(2, dialogEditorVm.WhitelistRules.Count);

            string? netValidationCaptureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            CaptureIfRequested(window, netValidationCaptureDir, "network-config-editor-validation-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, netValidationCaptureDir, "network-config-editor-validation-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            PumpUi(window);

            // Editing input clears the inline validation error cleanly.
            dialogEditorVm.NewRuleRemotePrefix = "10.30.0.0/24";
            PumpUi(window);
            Assert.False(dialogEditorVm.HasWhitelistValidationError);

            viewModel.CustomNetworkDialog.CancelCommand.Execute(null);
            PumpUi(window);

            // Switching back to non-custom restores "Custom" / "自定义" and clears custom tooltip.
            viewModel.SetNetworkInternetOnlyCommand.Execute(null);
            await viewModel.WaitForPendingHomePreferencesSaveAsync();
            PumpUi(window);
            Assert.Equal("Custom", viewModel.HomeCustomNetworkButtonLabel);
            Assert.Null(viewModel.HomeCustomNetworkButtonTooltip);

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);
            Assert.Equal("自定义", viewModel.HomeCustomNetworkButtonLabel);
            Assert.Null(viewModel.HomeCustomNetworkButtonTooltip);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task UnifiedWizardNetworkEditorPersistsAllModesAndLaunchSurfacesVpnStartupWarningToast()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        var onlineWg0 = new HostVpnAdapterInfo(
            Id: "{11111111-1111-1111-1111-111111111111}",
            Name: "wg0",
            Description: "WireGuard Tunnel",
            IsUp: true,
            IsLikelyVpn: true,
            HasDefaultRoute: true,
            Ipv4Address: "10.66.0.2");
        var offlineMeta = new HostVpnAdapterInfo(
            Id: "{22222222-2222-2222-2222-222222222222}",
            Name: "Meta",
            Description: "Clash Meta TUN",
            IsUp: false,
            IsLikelyVpn: true,
            HasDefaultRoute: false);

        var backend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.EnglishLanguageCode))
        {
            HostVpnAdapters = [onlineWg0, offlineMeta],
        };
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // Wizard view is lazy-mounted ONLY once opened.
            Assert.Empty(window.GetVisualDescendants().OfType<NewSandboxWizardView>());

            // 1. Wizard Step 2 (`WizardNetworkEditor`): unified 5-mode order, sub-options visibility, and StandardNat persistence.
            viewModel.OpenNewSandboxWizardCommand.Execute(null);
            await viewModel.NewSandboxWizard.RefreshAdaptersAsync();
            PumpUi(window);

            NewSandboxWizardView wizardView = FindSingleDescendant<NewSandboxWizardView>(window);
            NetworkConfigEditor? wizardNetworkEditor = wizardView.FindControl<NetworkConfigEditor>("WizardNetworkEditor");
            Assert.NotNull(wizardNetworkEditor);

            ComboBox? wizardVpnCombo = wizardNetworkEditor.FindControl<ComboBox>("VpnAdapterComboBox");
            TextBlock? wizardVpnStatusText = wizardNetworkEditor.FindControl<TextBlock>("VpnAdapterStatusText");
            ComboBox? wizardPhysicalCombo = wizardNetworkEditor.FindControl<ComboBox>("PhysicalAdapterComboBox");
            Assert.NotNull(wizardVpnCombo);
            Assert.NotNull(wizardVpnStatusText);
            Assert.NotNull(wizardPhysicalCombo);

            viewModel.NewSandboxWizard.Name = "Wizard Custom NAT Lab";
            viewModel.NewSandboxWizard.NextStepCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.NewSandboxWizard.IsStep2);
            Assert.Equal(
                ["AirGapped", "InternetOnly", "VpnTunnel", "Transparent", "StandardNat"],
                GetVisibleNetworkModeOrder(wizardNetworkEditor));

            // Default InternetOnly hides NAT rules and adapter pickers.
            NetworkConfigEditorViewModel wizardNetVm = viewModel.NewSandboxWizard.NetworkEditor;
            Assert.True(wizardNetVm.IsInternetOnlySelected);
            Assert.False(wizardVpnCombo.IsEffectivelyVisible);
            Assert.False(wizardVpnStatusText.IsEffectivelyVisible);
            Assert.False(wizardPhysicalCombo.IsEffectivelyVisible);
            AssertNatRuleSectionsVisibility(wizardNetworkEditor, expectedVisible: false);

            // StandardNat reveals Whitelist Rules + Port Forwarding and persists both on submit.
            wizardNetVm.SelectModeCommand.Execute("StandardNat");
            PumpUi(window);
            Assert.True(wizardNetVm.IsStandardNatSelected);
            Assert.False(wizardVpnCombo.IsEffectivelyVisible);
            Assert.False(wizardPhysicalCombo.IsEffectivelyVisible);
            AssertNatRuleSectionsVisibility(wizardNetworkEditor, expectedVisible: true);

            wizardNetVm.NewRuleDescription = "Artifact Mirror";
            wizardNetVm.NewRuleRemotePrefix = "10.42.0.0/24";
            wizardNetVm.SelectedNewRuleProtocol = wizardNetVm.ProtocolOptions.Single(p => p.Value == "TCP");
            wizardNetVm.NewRuleRemotePorts = "443,8443";
            wizardNetVm.AddWhitelistRuleCommand.Execute(null);

            wizardNetVm.NewPortProtocol = "TCP";
            wizardNetVm.NewInternalPortText = "3000";
            wizardNetVm.NewExternalPortText = "13000";
            wizardNetVm.AddPortMappingCommand.Execute(null);

            viewModel.NewSandboxWizard.NextStepCommand.Execute(null);
            await viewModel.NewSandboxWizard.CreateOnlyCommand.ExecuteAsync(null);
            PumpUi(window);

            SandboxProfile savedNatProfile = Assert.Single(backend.PersistedSandboxes, s => s.Name == "Wizard Custom NAT Lab");
            Assert.Equal(NetworkIsolationMode.StandardNat, savedNatProfile.Network.Mode);
            NetworkWhitelistRule savedNatRule = Assert.Single(savedNatProfile.Network.WhitelistRules!);
            Assert.Equal("Artifact Mirror", savedNatRule.Description);
            Assert.Equal("10.42.0.0/24", savedNatRule.RemoteAddressPrefix);
            Assert.Equal("TCP", savedNatRule.Protocol);
            Assert.Equal("443,8443", savedNatRule.RemotePorts);
            PortMappingRule savedNatPort = Assert.Single(savedNatProfile.Network.PortMappings!);
            Assert.Equal(new PortMappingRule("TCP", 3000, 13000), savedNatPort);

            // 2. Wizard Step 2: Transparent reveals PhysicalAdapterComboBox and persists ExternalAdapterName.
            viewModel.OpenNewSandboxWizardCommand.Execute(null);
            await viewModel.NewSandboxWizard.RefreshAdaptersAsync();
            PumpUi(window);
            wizardView = FindSingleDescendant<NewSandboxWizardView>(window);
            wizardNetworkEditor = wizardView.FindControl<NetworkConfigEditor>("WizardNetworkEditor")!;
            wizardVpnCombo = wizardNetworkEditor.FindControl<ComboBox>("VpnAdapterComboBox")!;
            wizardVpnStatusText = wizardNetworkEditor.FindControl<TextBlock>("VpnAdapterStatusText")!;
            wizardPhysicalCombo = wizardNetworkEditor.FindControl<ComboBox>("PhysicalAdapterComboBox")!;

            viewModel.NewSandboxWizard.Name = "Wizard Bridge Lab";
            viewModel.NewSandboxWizard.NextStepCommand.Execute(null);
            wizardNetVm.SelectModeCommand.Execute("Transparent");
            PumpUi(window);

            Assert.True(wizardNetVm.IsTransparentSelected);
            Assert.True(wizardPhysicalCombo.IsEffectivelyVisible);
            Assert.False(wizardVpnCombo.IsEffectivelyVisible);
            AssertNatRuleSectionsVisibility(wizardNetworkEditor, expectedVisible: false);

            AdapterOptionItem ethernetOption = Assert.Single(
                wizardNetVm.HostAdapters,
                a => string.Equals(a.AdapterName, "Ethernet", StringComparison.Ordinal));
            wizardNetVm.SelectedPhysicalAdapter = ethernetOption;

            viewModel.NewSandboxWizard.NextStepCommand.Execute(null);
            await viewModel.NewSandboxWizard.CreateOnlyCommand.ExecuteAsync(null);
            PumpUi(window);

            SandboxProfile savedBridgeProfile = Assert.Single(backend.PersistedSandboxes, s => s.Name == "Wizard Bridge Lab");
            Assert.Equal(NetworkIsolationMode.Transparent, savedBridgeProfile.Network.Mode);
            Assert.Equal("Ethernet", savedBridgeProfile.Network.ExternalAdapterName);

            // 3. Wizard Step 2: VpnTunnel reveals VpnAdapterComboBox + VpnAdapterStatusText and persists VpnAdapterId/Name.
            viewModel.OpenNewSandboxWizardCommand.Execute(null);
            await viewModel.NewSandboxWizard.RefreshAdaptersAsync();
            PumpUi(window);
            wizardView = FindSingleDescendant<NewSandboxWizardView>(window);
            wizardNetworkEditor = wizardView.FindControl<NetworkConfigEditor>("WizardNetworkEditor")!;
            wizardVpnCombo = wizardNetworkEditor.FindControl<ComboBox>("VpnAdapterComboBox")!;
            wizardVpnStatusText = wizardNetworkEditor.FindControl<TextBlock>("VpnAdapterStatusText")!;
            wizardPhysicalCombo = wizardNetworkEditor.FindControl<ComboBox>("PhysicalAdapterComboBox")!;

            viewModel.NewSandboxWizard.Name = "Wizard VPN Lab";
            viewModel.NewSandboxWizard.NextStepCommand.Execute(null);
            wizardNetVm.SelectModeCommand.Execute("VpnTunnel");
            PumpUi(window);

            Assert.True(wizardNetVm.IsVpnTunnelSelected);
            Assert.True(wizardVpnCombo.IsEffectivelyVisible);
            Assert.True(wizardVpnStatusText.IsEffectivelyVisible);
            Assert.False(wizardPhysicalCombo.IsEffectivelyVisible);
            AssertNatRuleSectionsVisibility(wizardNetworkEditor, expectedVisible: false);
            Assert.Equal("Connected — 10.66.0.2", wizardVpnStatusText.Text);

            VpnAdapterOptionItem wizardWg0 = Assert.Single(wizardNetVm.HostVpnAdapters, a => a.Id == onlineWg0.Id);
            wizardNetVm.SelectedVpnAdapter = wizardWg0;

            viewModel.NewSandboxWizard.NextStepCommand.Execute(null);
            await viewModel.NewSandboxWizard.CreateOnlyCommand.ExecuteAsync(null);
            PumpUi(window);

            SandboxProfile savedVpnProfile = Assert.Single(backend.PersistedSandboxes, s => s.Name == "Wizard VPN Lab");
            Assert.Equal(NetworkIsolationMode.VpnTunnel, savedVpnProfile.Network.Mode);
            Assert.Equal(onlineWg0.Id, savedVpnProfile.Network.VpnAdapterId);
            Assert.Equal("wg0", savedVpnProfile.Network.VpnAdapterName);

            // 4. LaunchSandbox WarningMessage surfaces a Warning toast; null WarningMessage emits no warning toast.
            const string ExpectedVpnWarning = "VPN \"wg0\" is unavailable — sandbox network is blocked until it reconnects.";
            backend.LaunchWarningMessage = ExpectedVpnWarning;
            viewModel.Notifications.Clear();

            viewModel.Sandboxes.SelectSandboxById(savedVpnProfile.Id);
            await viewModel.Sandboxes.LaunchSelectedCommand.ExecuteAsync(null);
            PumpUi(window);

            NotificationToastItem warningToast = Assert.Single(
                viewModel.Notifications,
                t => t.Severity == ToastSeverity.Warning);
            Assert.True(warningToast.IsWarning);
            Assert.Equal(Loc.Instance.NetworkVpnWarningTitle, warningToast.Title);
            Assert.Equal(ExpectedVpnWarning, warningToast.Body);

            backend.LaunchWarningMessage = null;
            viewModel.Notifications.Clear();

            await viewModel.Sandboxes.LaunchSelectedCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.DoesNotContain(viewModel.Notifications, t => t.Severity == ToastSeverity.Warning);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task OutdatedResourcesLockOutAllActionsExceptDeleteAcrossViewsWhileInspectorStaysReadOnly()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        DateTimeOffset now = DateTimeOffset.UtcNow;

        var compatBaseImage = new BaseImageRecord(
            Id: "base-win11-v2",
            Name: "Windows 11 Pro (v2)",
            EditionName: "Windows 11 Pro",
            VhdxPath: @"C:\ProgramData\Sandvisor\base-images\base-win11-v2.vhdx",
            VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
            FileSizeBytes: 15L * 1024 * 1024 * 1024,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: now,
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);

        var outdatedBaseImage = new BaseImageRecord(
            Id: "base-win11-v1",
            Name: "Windows 11 Pro (Legacy v1)",
            EditionName: "Windows 11 Pro",
            VhdxPath: @"C:\ProgramData\Sandvisor\base-images\base-win11-v1.vhdx",
            VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
            FileSizeBytes: 14L * 1024 * 1024 * 1024,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: now.AddDays(-14),
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.LegacyBaseImageFormatVersion);

        var compatTemplate = new SoftwareTemplateRecord(
            Id: "tpl-v2-dev",
            Name: "Modern Dev Toolchain",
            Description: "Compatible v2 sealed template",
            BaseImageId: compatBaseImage.Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-v2-dev.vhdx",
            InstalledSoftware: ["Git", "VS Code"],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        var outdatedTemplate = new SoftwareTemplateRecord(
            Id: "tpl-v1-legacy",
            Name: "Legacy Office Template",
            Description: "Outdated v1 sealed template",
            BaseImageId: outdatedBaseImage.Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-v1-legacy.vhdx",
            InstalledSoftware: ["LibreOffice"],
            IsSealedReadOnly: true,
            CreatedAtUtc: now.AddDays(-13),
            UpdatedAtUtc: now.AddDays(-13),
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion);

        var compatSandbox = new SandboxProfile(
            Id: "sbx-v2-lab",
            Name: "Modern Persistent Lab",
            TemplateId: compatTemplate.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: @"C:\ProgramData\Sandvisor\sandboxes\sbx-v2-lab\active.vhdx",
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(ProcessorCount: 4, MemoryLimitMb: 4096),
            Gpu: new GpuSettings(GpuMode.Default),
            Network: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: true,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);

        var outdatedSandbox = new SandboxProfile(
            Id: "sbx-v1-legacy",
            Name: "Legacy Analysis Lab",
            TemplateId: outdatedTemplate.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: @"C:\ProgramData\Sandvisor\sandboxes\sbx-v1-legacy\active.vhdx",
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(ProcessorCount: 4, MemoryLimitMb: 4096),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots:
            [
                new SnapshotRecord(
                    "snap-legacy-1",
                    "Before sample detonation",
                    @"C:\ProgramData\Sandvisor\sandboxes\sbx-v1-legacy\snap-1.vhdx",
                    now.AddDays(-10)),
            ],
            BorderAccentHex: "#0F766E",
            PinnedOnHome: true,
            CreatedAtUtc: now.AddDays(-12),
            LastUsedAtUtc: now.AddDays(-9));

        var mixedState = new SandvisorStateDocument(
            SchemaVersion: 1,
            Settings: new SandvisorGlobalSettings(
                DataRootPath: SandvisorConstants.DefaultDataRoot,
                EnableWarmStandby: true,
                DefaultTemplateId: compatTemplate.Id,
                UiLanguage: SandvisorLocalizer.EnglishLanguageCode,
                UiTheme: "light",
                OnboardingCompleted: true),
            BaseImages: [compatBaseImage, outdatedBaseImage],
            Templates: [compatTemplate, outdatedTemplate],
            Sandboxes: [compatSandbox, outdatedSandbox]);

        var backend = new RecordingBackendClient(mixedState);
        backend.SetTelemetry(
            outdatedSandbox.Id,
            new SandboxTelemetrySnapshot(
                SandboxId: outdatedSandbox.Id,
                SandboxName: outdatedSandbox.Name,
                IsRunning: false,
                CanOfflineScan: true,
                HasOfflineScan: false,
                LastOfflineScanUtc: null,
                Processes:
                [
                    new TelemetryProcessRecord(
                        ProcessId: 4204,
                        ParentProcessId: 1024,
                        ImageName: "legacy-sample.exe",
                        ImagePath: @"C:\Users\admin\Desktop\legacy-sample.exe",
                        CommandLine: "\"C:\\Users\\admin\\Desktop\\legacy-sample.exe\" --inspect",
                        StartedAtUtc: now.AddDays(-9),
                        ExitedAtUtc: now.AddDays(-9).AddMinutes(2),
                        ExitCode: 0,
                        IsAlive: false,
                        IsTrackedRoot: true),
                ],
                Files:
                [
                    new TelemetryFileEvent(
                        Sequence: 10,
                        TimestampUtc: now.AddDays(-9).AddSeconds(30),
                        Action: "Created",
                        Path: @"C:\Users\admin\AppData\Local\Temp\legacy-artifact.bin",
                        ProcessName: "legacy-sample.exe",
                        ProcessId: 4204,
                        SizeBytes: 2048,
                        CanExtract: true),
                ],
                Registry: [],
                Network: [],
                LastSequence: 10));

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 1. Base Images: outdated v1 image is warning-marked and cascade-deletable even with dependents;
            //    compatible v2 image stays ready and delete-protected by its dependent template.
            viewModel.NavigateBaseImagesCommand.Execute(null);
            PumpUi(window);

            BaseImageItemViewModel outdatedImgItem = Assert.Single(viewModel.Library.BaseImages, b => b.Id == outdatedBaseImage.Id);
            Assert.True(outdatedImgItem.IsOutdated);
            Assert.True(outdatedImgItem.IsDotWarn);
            Assert.False(outdatedImgItem.IsDotOn);
            Assert.Equal(1, outdatedImgItem.DependentTemplateCount);
            Assert.True(outdatedImgItem.CanDelete);

            viewModel.Library.RequestDeleteBaseImageCommand.Execute(outdatedImgItem);
            PumpUi(window);
            Assert.True(viewModel.HasActiveDialog);
            Assert.NotNull(viewModel.ActiveDialog);
            Assert.Equal(ModalDialogKind.Confirm, viewModel.ActiveDialog.Kind);
            Assert.Contains(outdatedTemplate.Name, viewModel.ActiveDialog.Message, StringComparison.Ordinal);
            Assert.Contains(outdatedSandbox.Name, viewModel.ActiveDialog.Message, StringComparison.Ordinal);
            viewModel.ActiveDialog.ExecuteCancelCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.HasActiveDialog);

            BaseImageItemViewModel compatImgItem = Assert.Single(viewModel.Library.BaseImages, b => b.Id == compatBaseImage.Id);
            Assert.False(compatImgItem.IsOutdated);
            Assert.True(compatImgItem.IsDotOn);
            Assert.False(compatImgItem.IsDotWarn);
            Assert.False(compatImgItem.CanDelete);

            // 2. Templates: outdated template disables Edit/Clone/Seal while allowing cascade delete;
            //    CompatibleBaseImages contains ONLY the compatible v2 base image.
            viewModel.NavigateTemplatesCommand.Execute(null);
            PumpUi(window);

            TemplateItemViewModel outdatedTplItem = Assert.Single(viewModel.Library.Templates, t => t.Id == outdatedTemplate.Id);
            Assert.True(outdatedTplItem.IsOutdated);
            Assert.True(outdatedTplItem.IsDotWarn);
            Assert.False(outdatedTplItem.IsDotOn);
            Assert.False(outdatedTplItem.CanEdit);
            Assert.False(outdatedTplItem.CanClone);
            Assert.False(outdatedTplItem.CanSeal);
            Assert.True(outdatedTplItem.CanDelete);

            BaseImageItemViewModel onlyCompatibleBase = Assert.Single(viewModel.Library.CompatibleBaseImages);
            Assert.Equal(compatBaseImage.Id, onlyCompatibleBase.Id);

            viewModel.Library.RequestDeleteTemplateCommand.Execute(outdatedTplItem);
            PumpUi(window);
            Assert.True(viewModel.HasActiveDialog);
            Assert.NotNull(viewModel.ActiveDialog);
            Assert.Equal(ModalDialogKind.Confirm, viewModel.ActiveDialog.Kind);
            Assert.Contains(outdatedSandbox.Name, viewModel.ActiveDialog.Message, StringComparison.Ordinal);
            viewModel.ActiveDialog.ExecuteCancelCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.HasActiveDialog);

            // 3. Sandboxes: left rail shows icon-only warning (no text badge); detail view locks out all actions
            //    and edits/auto-save while keeping Delete enabled.
            viewModel.NavigateSandboxesCommand.Execute(null);
            PumpUi(window);

            SandboxListItemViewModel outdatedSbItem = Assert.Single(viewModel.Sandboxes.Sandboxes, s => s.Id == outdatedSandbox.Id);
            Assert.True(outdatedSbItem.IsOutdated);
            Assert.True(outdatedSbItem.IsDotWarn);
            Assert.False(outdatedSbItem.IsDotOn);
            Assert.False(outdatedSbItem.IsDotOff);

            SandboxesView sandboxesView = FindSingleDescendant<SandboxesView>(window);
            Button outdatedRailButton = Assert.Single(
                sandboxesView.GetVisualDescendants().OfType<Button>(),
                b => b.Classes.Contains("SbListItem")
                    && !b.Classes.Contains("Collapsed")
                    && ReferenceEquals(b.DataContext, outdatedSbItem));
            Assert.Contains(
                outdatedRailButton.GetVisualDescendants().OfType<SvgIcon>(),
                static icon => icon.IsEffectivelyVisible && icon.Kind == IconKind.AlertTriangle);
            List<string> visibleRailTexts = outdatedRailButton.GetVisualDescendants()
                .OfType<TextBlock>()
                .Where(static tb => tb.IsEffectivelyVisible && !string.IsNullOrWhiteSpace(tb.Text))
                .Select(static tb => tb.Text!.Trim())
                .ToList();
            string singleRailText = Assert.Single(visibleRailTexts);
            Assert.Equal(outdatedSandbox.Name, singleRailText);
            Assert.DoesNotContain(Loc.Instance.SandboxesStatusOutdated, visibleRailTexts, StringComparer.Ordinal);

            viewModel.Sandboxes.SelectSandboxById(outdatedSandbox.Id);
            PumpUi(window);

            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            CaptureIfRequested(window, captureDir, "outdated-sandboxes-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            CaptureIfRequested(window, captureDir, "outdated-sandboxes-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.Sandboxes.IsSelectedSandboxOutdated);
            Assert.False(viewModel.Sandboxes.IsSelectedSandboxNotOutdated);
            Assert.True(viewModel.Sandboxes.ShowSelectedOutdatedBanner);
            Assert.False(viewModel.Sandboxes.CanLaunchSelected);
            Assert.False(viewModel.Sandboxes.CanStopSelected);
            Assert.False(viewModel.Sandboxes.CanHibernateSelected);
            Assert.False(viewModel.Sandboxes.CanSnapshotSelected);
            Assert.False(viewModel.Sandboxes.CanCompactSelected);
            Assert.True(viewModel.Sandboxes.CanDeleteSelected);

            int saveCountBefore = backend.SentRequests.Count(r => r.Command == IpcCommands.SaveSandbox);
            int renameCountBefore = backend.SentRequests.Count(r => r.Command == IpcCommands.RenameSandbox);
            int launchCountBefore = backend.SentRequests.Count(r => r.Command == IpcCommands.LaunchSandbox);
            Assert.False(viewModel.Sandboxes.CanRenameSelected);
            bool outdatedRenamed = await viewModel.Sandboxes.RenameSelectedSandboxAsync("Blocked Outdated Rename");
            Assert.False(outdatedRenamed);
            viewModel.Sandboxes.NewShareHostPath = @"D:\BlockedOutdatedShare";
            viewModel.Sandboxes.AddSharedFolderCommand.Execute(null);
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            await viewModel.Sandboxes.LaunchSelectedCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Equal(saveCountBefore, backend.SentRequests.Count(r => r.Command == IpcCommands.SaveSandbox));
            Assert.Equal(renameCountBefore, backend.SentRequests.Count(r => r.Command == IpcCommands.RenameSandbox));
            Assert.Equal(launchCountBefore, backend.SentRequests.Count(r => r.Command == IpcCommands.LaunchSandbox));
            Assert.Empty(viewModel.Sandboxes.EditSharedFolders);

            // Compatible persistent sandbox stays fully actionable as a positive control.
            viewModel.Sandboxes.SelectSandboxById(compatSandbox.Id);
            PumpUi(window);
            Assert.False(viewModel.Sandboxes.IsSelectedSandboxOutdated);
            Assert.True(viewModel.Sandboxes.IsSelectedSandboxNotOutdated);
            Assert.True(viewModel.Sandboxes.CanLaunchSelected);
            Assert.True(viewModel.Sandboxes.CanSnapshotSelected);
            Assert.True(viewModel.Sandboxes.CanCompactSelected);

            viewModel.NavigateTemplatesCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "outdated-templates-light.png");
            viewModel.NavigateBaseImagesCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "outdated-images-light.png");

            // 4. Home: composer dropdowns exclude outdated template/sandbox; HomeSandboxes row locks open/launch;
            //    overlay stays hidden because a compatible v2 base image exists.
            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "outdated-home-mixed-light.png");

            Assert.DoesNotContain(
                viewModel.TemplateOptions,
                t => string.Equals(t.TemplateId, outdatedTemplate.Id, StringComparison.OrdinalIgnoreCase));
            Assert.Contains(
                viewModel.TemplateOptions,
                t => string.Equals(t.TemplateId, compatTemplate.Id, StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(
                viewModel.ExistingSandboxes,
                s => string.Equals(s.Id, outdatedSandbox.Id, StringComparison.OrdinalIgnoreCase));
            Assert.Contains(
                viewModel.ExistingSandboxes,
                s => string.Equals(s.Id, compatSandbox.Id, StringComparison.OrdinalIgnoreCase));

            HomeSandboxRowViewModel outdatedHomeRow = Assert.Single(viewModel.HomeSandboxes, r => r.SandboxId == outdatedSandbox.Id);
            Assert.True(outdatedHomeRow.IsOutdated);
            Assert.True(outdatedHomeRow.IsDotWarn);
            Assert.False(outdatedHomeRow.CanOpenFile);
            Assert.False(outdatedHomeRow.CanLaunch);
            Assert.False(viewModel.ShowHomeOutdatedComposerOverlay);
            Assert.True(viewModel.IsHomeComposerEnabled);

            // 5. NewSandboxWizard & Settings: template dropdowns exclude outdated templates.
            viewModel.OpenNewSandboxWizardCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.IsWizardOpen);
            Assert.DoesNotContain(
                viewModel.NewSandboxWizard.TemplateOptions,
                t => string.Equals(t.TemplateId, outdatedTemplate.Id, StringComparison.OrdinalIgnoreCase));
            Assert.Contains(
                viewModel.NewSandboxWizard.TemplateOptions,
                t => string.Equals(t.TemplateId, compatTemplate.Id, StringComparison.OrdinalIgnoreCase));
            viewModel.NewSandboxWizard.CancelCommand.Execute(null);
            PumpUi(window);

            Assert.DoesNotContain(
                viewModel.Settings.TemplateOptions,
                t => string.Equals(t.TemplateId, outdatedTemplate.Id, StringComparison.OrdinalIgnoreCase));
            Assert.Contains(
                viewModel.Settings.TemplateOptions,
                t => string.Equals(t.TemplateId, compatTemplate.Id, StringComparison.OrdinalIgnoreCase));

            // 6. Inspector: outdated sandbox remains selectable and browsable read-only with zero lockout.
            viewModel.NavigateInspectorCommand.Execute(null);
            PumpUi(window);

            InspectorSandboxOption outdatedInspectorOption = Assert.Single(
                viewModel.Inspector.Sandboxes,
                s => string.Equals(s.SandboxId, outdatedSandbox.Id, StringComparison.OrdinalIgnoreCase));
            viewModel.Inspector.SelectedSandbox = outdatedInspectorOption;
            await viewModel.Inspector.RefreshTelemetryAsync();
            viewModel.Inspector.SelectTabProcessTreeCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            Assert.Equal(outdatedSandbox.Id, viewModel.Inspector.SelectedSandbox?.SandboxId);
            Assert.Contains(
                viewModel.Inspector.PagedProcesses,
                static p => string.Equals(p.Record.ImageName, "legacy-sample.exe", StringComparison.Ordinal));
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task AllBaseImagesOutdatedShowsLockedHomeComposerAndClickableSidebarWarningWithoutForcingOnboarding()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        DateTimeOffset now = DateTimeOffset.UtcNow;

        var outdatedBaseImage = new BaseImageRecord(
            Id: "base-win11-v1-only",
            Name: "Windows 11 Pro (Legacy v1)",
            EditionName: "Windows 11 Pro",
            VhdxPath: @"C:\ProgramData\Sandvisor\base-images\base-win11-v1-only.vhdx",
            VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
            FileSizeBytes: 14L * 1024 * 1024 * 1024,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: now.AddDays(-20),
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.LegacyBaseImageFormatVersion);

        var outdatedTemplate = new SoftwareTemplateRecord(
            Id: "tpl-v1-only",
            Name: "Legacy Clean System",
            Description: "Outdated v1 sealed template",
            BaseImageId: outdatedBaseImage.Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-v1-only.vhdx",
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: now.AddDays(-20),
            UpdatedAtUtc: now.AddDays(-20),
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion);

        var outdatedSandbox = new SandboxProfile(
            Id: "sbx-v1-only",
            Name: "Legacy Work Sandbox",
            TemplateId: outdatedTemplate.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: @"C:\ProgramData\Sandvisor\sandboxes\sbx-v1-only\active.vhdx",
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(ProcessorCount: 4, MemoryLimitMb: 4096),
            Gpu: new GpuSettings(GpuMode.Default),
            Network: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: true,
            CreatedAtUtc: now.AddDays(-18),
            LastUsedAtUtc: now.AddDays(-10));

        var allOutdatedState = new SandvisorStateDocument(
            SchemaVersion: 1,
            Settings: new SandvisorGlobalSettings(
                DataRootPath: SandvisorConstants.DefaultDataRoot,
                EnableWarmStandby: true,
                DefaultTemplateId: outdatedTemplate.Id,
                UiLanguage: SandvisorLocalizer.EnglishLanguageCode,
                UiTheme: "light",
                OnboardingCompleted: false),
            BaseImages: [outdatedBaseImage],
            Templates: [outdatedTemplate],
            Sandboxes: [outdatedSandbox]);

        var backend = new RecordingBackendClient(allOutdatedState);
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // Stays inside workspace (does NOT force onboarding) so the user can clean up outdated resources.
            Assert.False(viewModel.IsOnboardingActive);
            Assert.True(viewModel.IsWorkspaceVisible);

            // Home composer shows the centered outdated overlay and disables composer controls.
            Assert.True(viewModel.HasAllBaseImagesOutdated);
            Assert.False(viewModel.HasAllTemplatesOutdated);
            Assert.True(viewModel.IsHomeComposerLockedOutdated);
            Assert.True(viewModel.ShowHomeOutdatedComposerOverlay);
            Assert.False(viewModel.IsHomeComposerEnabled);
            Assert.Equal("Import a Windows 11 ISO and remove outdated images.", viewModel.HomeOutdatedOverlaySubtitle);
            HomeView homeView = FindSingleDescendant<HomeView>(window);
            Border? outdatedOverlay = homeView.FindControl<Border>("HomeOutdatedComposerOverlay");
            Assert.NotNull(outdatedOverlay);
            Assert.True(outdatedOverlay.IsEffectivelyVisible);

            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            CaptureIfRequested(window, captureDir, "outdated-home-all-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, captureDir, "outdated-home-all-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            PumpUi(window);

            // Live language switch updates Home outdated overlay copy cleanly.
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);
            Assert.Equal("请重新导入 Windows ISO 并清理旧镜像。", viewModel.HomeOutdatedOverlaySubtitle);
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            PumpUi(window);
            Assert.Equal("Import a Windows 11 ISO and remove outdated images.", viewModel.HomeOutdatedOverlaySubtitle);

            viewModel.NavigateFromHomeOutdatedOverlayCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.BaseImages, viewModel.CurrentSection);
            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);

            // Adaptive top-bar status displays amber warning pill + jump target to Base Images.
            Assert.True(viewModel.IsStandbyDotWarn);
            Assert.True(viewModel.IsTopBarStatusWarnPill);
            Assert.True(viewModel.HasSidebarJumpTarget);
            Assert.False(viewModel.HasNoSidebarJumpTarget);
            Assert.Equal(Loc.Instance.StandbyBaseImageOutdated, viewModel.StandbyStatusText);

            Button? topBarWarnButton = window.FindControl<Button>("TopBarStatusWarnButton");
            Assert.NotNull(topBarWarnButton);
            Assert.True(topBarWarnButton.IsEffectivelyVisible);

            viewModel.JumpToActiveSidebarOperationCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.BaseImages, viewModel.CurrentSection);

            // Creation gates are blocked across Templates and Sandboxes until a compatible v2 base image is imported.
            Assert.True(viewModel.Library.HasNoCompatibleBaseImages);
            Assert.False(viewModel.Library.HasCompatibleBaseImages);
            Assert.False(viewModel.Library.CanCreateTemplate);
            Assert.False(viewModel.Sandboxes.CanCreateNewSandbox);

            viewModel.Library.ToggleCreateTemplatePanelCommand.Execute(null);
            viewModel.OpenNewSandboxWizardCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.Library.IsCreateTemplateOpen);
            Assert.False(viewModel.IsWizardOpen);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task AsyncTemplateCreationShowsProgressCardSidebarJumpCancelAndCompletionFlow()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        DateTimeOffset now = DateTimeOffset.UtcNow;

        var baseImage = new BaseImageRecord(
            Id: "base-win11-v2-async",
            Name: "Windows 11 Pro (26300)",
            EditionName: "Windows 11 Pro",
            VhdxPath: @"C:\ProgramData\Sandvisor\base-images\base-win11-v2-async.vhdx",
            VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
            FileSizeBytes: 15L * 1024 * 1024 * 1024,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: now,
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);

        var sealedTemplate = new SoftwareTemplateRecord(
            Id: CleanTemplateId,
            Name: "Default Template",
            Description: "Clean Windows 11 Pro base layer",
            BaseImageId: baseImage.Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-clean-system.vhdx",
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        var existingDraft = new SoftwareTemplateRecord(
            Id: "tpl-draft-office",
            Name: "Office Review",
            Description: "Draft software template",
            BaseImageId: baseImage.Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-draft-office.vhdx",
            InstalledSoftware: ["LibreOffice"],
            IsSealedReadOnly: false,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        var initialState = new SandvisorStateDocument(
            SchemaVersion: 1,
            Settings: new SandvisorGlobalSettings(
                DataRootPath: SandvisorConstants.DefaultDataRoot,
                EnableWarmStandby: true,
                DefaultTemplateId: sealedTemplate.Id,
                UiLanguage: SandvisorLocalizer.EnglishLanguageCode,
                UiTheme: "light",
                OnboardingCompleted: true),
            BaseImages: [baseImage],
            Templates: [sealedTemplate, existingDraft],
            Sandboxes: []);

        var cancelPollGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var completePollGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        int createCallCount = 0;
        int completePollCount = 0;

        var backend = new RecordingBackendClient(initialState);
        backend.CustomHandler = async (request, ct) =>
        {
            if (request.Command == IpcCommands.CreateTemplate && request.CreateTemplate is not null)
            {
                createCallCount++;
                string targetName = request.CreateTemplate.Name;
                if (createCallCount == 1)
                {
                    return new IpcResponse(
                        request.RequestId,
                        Success: true,
                        State: backend.CurrentState,
                        TemplateBuildProgress: new BuildProgressInfo(
                            OperationId: "op-tpl-cancel-1",
                            Stage: "Completing first-boot Windows setup (this may take a few minutes)",
                            PercentComplete: 45,
                            IsCompleted: false,
                            StageKey: "TemplateStep.SpecializingWindows",
                            CompletedSteps:
                            [
                                new BuildStepProgress("TemplateStep.CreatingDiskDone", "Created template disk"),
                                new BuildStepProgress("TemplateStep.StagingGuestDone", "Staged sandbox guest components"),
                            ],
                            TargetName: targetName));
                }

                return new IpcResponse(
                    request.RequestId,
                    Success: true,
                    State: backend.CurrentState,
                    TemplateBuildProgress: new BuildProgressInfo(
                        OperationId: "op-tpl-complete-2",
                        Stage: "Staging sandbox guest components",
                        PercentComplete: 35,
                        IsCompleted: false,
                        StageKey: "TemplateStep.StagingGuest",
                        CompletedSteps:
                        [
                            new BuildStepProgress("TemplateStep.CreatingDiskDone", "Created template disk"),
                        ],
                        TargetName: targetName));
            }

            if (request.Command == IpcCommands.GetTemplateBuildProgress)
            {
                if (string.Equals(request.Name, "op-tpl-cancel-1", StringComparison.Ordinal))
                {
                    await cancelPollGate.Task.WaitAsync(ct);
                    return new IpcResponse(
                        request.RequestId,
                        Success: true,
                        State: backend.CurrentState,
                        TemplateBuildProgress: new BuildProgressInfo(
                            OperationId: "op-tpl-cancel-1",
                            Stage: "Completing first-boot Windows setup (this may take a few minutes)",
                            PercentComplete: 45,
                            IsCompleted: false,
                            StageKey: "TemplateStep.SpecializingWindows",
                            CompletedSteps:
                            [
                                new BuildStepProgress("TemplateStep.CreatingDiskDone", "Created template disk"),
                                new BuildStepProgress("TemplateStep.StagingGuestDone", "Staged sandbox guest components"),
                            ],
                            TargetName: "Dev Toolchain"));
                }

                if (string.Equals(request.Name, "op-tpl-complete-2", StringComparison.Ordinal))
                {
                    completePollCount++;
                    if (completePollCount == 1)
                    {
                        return new IpcResponse(
                            request.RequestId,
                            Success: true,
                            State: backend.CurrentState,
                            TemplateBuildProgress: new BuildProgressInfo(
                                OperationId: "op-tpl-complete-2",
                                Stage: "Completing first-boot Windows setup (this may take a few minutes)",
                                PercentComplete: 75,
                                IsCompleted: false,
                                StageKey: "TemplateStep.SpecializingWindows",
                                CompletedSteps:
                                [
                                    new BuildStepProgress("TemplateStep.CreatingDiskDone", "Created template disk"),
                                    new BuildStepProgress("TemplateStep.StagingGuestDone", "Staged sandbox guest components"),
                                ],
                                TargetName: "Dev Toolchain"));
                    }

                    await completePollGate.Task.WaitAsync(ct);

                    DateTimeOffset createdAt = DateTimeOffset.UtcNow;
                    var createdDraft = new SoftwareTemplateRecord(
                        Id: "tpl-dev-created",
                        Name: "Dev Toolchain",
                        Description: "Git and VS Code",
                        BaseImageId: baseImage.Id,
                        VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-dev-created.vhdx",
                        InstalledSoftware: [],
                        IsSealedReadOnly: false,
                        CreatedAtUtc: createdAt,
                        UpdatedAtUtc: createdAt,
                        TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

                    backend.UpdateState(s => s.Templates.Any(t => string.Equals(t.Id, createdDraft.Id, StringComparison.OrdinalIgnoreCase))
                        ? s
                        : s with { Templates = [.. s.Templates, createdDraft] });

                    return new IpcResponse(
                        request.RequestId,
                        Success: true,
                        State: backend.CurrentState,
                        Template: createdDraft,
                        TemplateBuildProgress: new BuildProgressInfo(
                            OperationId: "op-tpl-complete-2",
                            Stage: "Template is ready",
                            PercentComplete: 100,
                            IsCompleted: true,
                            StageKey: "TemplateStep.Ready",
                            CompletedSteps:
                            [
                                new BuildStepProgress("TemplateStep.CreatingDiskDone", "Created template disk"),
                                new BuildStepProgress("TemplateStep.StagingGuestDone", "Staged sandbox guest components"),
                                new BuildStepProgress("TemplateStep.SpecializingWindowsDone", "Completed first-boot Windows setup"),
                            ],
                            TargetName: createdDraft.Name,
                            TargetId: createdDraft.Id));
                }
            }

            if (request.Command == IpcCommands.CancelTemplateBuild)
            {
                return new IpcResponse(
                    request.RequestId,
                    Success: true,
                    State: backend.CurrentState,
                    TemplateBuildProgress: new BuildProgressInfo(
                        OperationId: request.Name ?? "op-tpl-cancel-1",
                        Stage: "Base image build was canceled",
                        PercentComplete: 0,
                        IsCompleted: true,
                        StageKey: "BuildStep.Canceled",
                        TargetName: "Dev Toolchain"));
            }

            return null;
        };

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Library.TemplateBuildPollInterval = TimeSpan.FromMilliseconds(20);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            viewModel.NavigateTemplatesCommand.Execute(null);
            PumpUi(window);

            // 1. Open Create Template modal and submit async build -> modal closes immediately, progress card appears.
            viewModel.Library.ToggleCreateTemplatePanelCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Library.IsCreateTemplateOpen);

            viewModel.Library.NewTemplateName = "Dev Toolchain";
            viewModel.Library.NewTemplateDescription = "Git and VS Code";
            await viewModel.Library.CreateTemplateCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.False(viewModel.Library.IsCreateTemplateOpen);
            Assert.True(viewModel.Library.HasTemplateBuildProgress);
            Assert.True(viewModel.Library.IsTemplateBuilding);
            Assert.False(viewModel.Library.CanCreateTemplate);
            Assert.True(viewModel.Library.CanCancelTemplateBuild);
            Assert.Equal(45, viewModel.Library.TemplateBuildProgressPercent);
            Assert.True(viewModel.Library.HasTemplateBuildSteps);
            Assert.Equal(3, viewModel.Library.TemplateBuildSteps.Count);
            Assert.True(viewModel.Library.TemplateBuildSteps[0].IsCompleted);
            Assert.True(viewModel.Library.TemplateBuildSteps[1].IsCompleted);
            Assert.True(viewModel.Library.TemplateBuildSteps[2].IsActive);
            Assert.Equal("Creating template \"Dev Toolchain\"", viewModel.Library.TemplateBuildProgressTitle);

            TemplatesView templatesView = FindSingleDescendant<TemplatesView>(window);
            Border? progressCard = templatesView.FindControl<Border>("TemplateBuildProgressCard");
            Button? newTemplateButton = templatesView.FindControl<Button>("NewTemplateButton");
            Button? cancelButton = templatesView.FindControl<Button>("CancelTemplateBuildButton");
            Assert.NotNull(progressCard);
            Assert.NotNull(newTemplateButton);
            Assert.NotNull(cancelButton);
            Assert.True(progressCard.IsEffectivelyVisible);
            Assert.False(newTemplateButton.IsEnabled);
            Assert.True(cancelButton.IsEffectivelyVisible);
            Assert.True(cancelButton.IsEnabled);

            // Capture visual proof screenshots (Light + Dark) of Templates with active progress card + Draft/Sealed rows.
            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, captureDir, "template-build-progress-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, captureDir, "template-build-progress-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            PumpUi(window);

            // 2. Adaptive top-bar status displays busy spinner pill "Creating template…" and jumps directly to Templates.
            Assert.True(viewModel.IsSidebarStatusBusy);
            Assert.True(viewModel.IsTopBarStatusBusyPill);
            Assert.True(viewModel.IsStandbyDotBlue);
            Assert.False(viewModel.IsStandbyDotWarn);
            Assert.True(viewModel.HasSidebarJumpTarget);
            Assert.Equal("Creating template…", viewModel.StandbyStatusText);

            Button? topBarBusyButton = window.FindControl<Button>("TopBarStatusBusyButton");
            Assert.NotNull(topBarBusyButton);
            Assert.True(topBarBusyButton.IsEffectivelyVisible);
            Assert.Contains(
                topBarBusyButton.GetVisualDescendants().OfType<Avalonia.Controls.Shapes.Arc>(),
                static a => a.IsEffectivelyVisible && a.Classes.Contains("OnboardingSpinner"));

            // Live language switch updates TemplateBuildProgressTitle, step checklist, and sidebar status cleanly.
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);
            Assert.Equal("正在创建模板“Dev Toolchain”", viewModel.Library.TemplateBuildProgressTitle);
            Assert.Equal("正在创建模板…", viewModel.StandbyStatusText);
            Assert.Equal("已创建模板磁盘", viewModel.Library.TemplateBuildSteps[0].DisplayText);

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            PumpUi(window);
            Assert.Equal("Creating template \"Dev Toolchain\"", viewModel.Library.TemplateBuildProgressTitle);
            Assert.Equal("Creating template…", viewModel.StandbyStatusText);

            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.Home, viewModel.CurrentSection);
            viewModel.JumpToActiveSidebarOperationCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.Templates, viewModel.CurrentSection);

            // 3. Cancel active build -> sends CancelTemplateBuild IPC, dismisses card, restores creation gate.
            viewModel.Notifications.Clear();
            await viewModel.Library.CancelTemplateBuildCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Contains(
                backend.SentRequests,
                r => r.Command == IpcCommands.CancelTemplateBuild && r.Name == "op-tpl-cancel-1");
            Assert.False(viewModel.Library.IsTemplateBuilding);
            Assert.False(viewModel.Library.HasTemplateBuildProgress);
            Assert.False(progressCard.IsEffectivelyVisible);
            Assert.True(viewModel.Library.CanCreateTemplate);
            Assert.True(newTemplateButton.IsEnabled);
            Assert.DoesNotContain(
                viewModel.Library.Templates,
                t => string.Equals(t.Name, "Dev Toolchain", StringComparison.Ordinal));
            Assert.Contains(
                viewModel.Notifications,
                n => !n.IsError && string.Equals(n.Body, Loc.Instance.LibraryTemplateBuildCanceledToast, StringComparison.Ordinal));

            // 4. Start second async build -> polls progress (35% -> 75% -> 100% completed), dismisses card, adds Draft row.
            viewModel.Notifications.Clear();
            viewModel.Library.ToggleCreateTemplatePanelCommand.Execute(null);
            viewModel.Library.NewTemplateName = "Dev Toolchain";
            viewModel.Library.NewTemplateDescription = "Git and VS Code";
            await viewModel.Library.CreateTemplateCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.False(viewModel.Library.IsCreateTemplateOpen);
            Assert.True(viewModel.Library.IsTemplateBuilding);
            Assert.InRange(viewModel.Library.TemplateBuildProgressPercent, 35, 75);

            DateTime pollDeadline = DateTime.UtcNow.AddSeconds(3);
            while (viewModel.Library.TemplateBuildProgressPercent < 75 && DateTime.UtcNow < pollDeadline)
            {
                await Task.Delay(15);
                PumpUi(window);
            }

            Assert.Equal(75, viewModel.Library.TemplateBuildProgressPercent);
            Assert.Contains(
                backend.SentRequests,
                r => r.Command == IpcCommands.GetTemplateBuildProgress && r.Name == "op-tpl-complete-2");

            completePollGate.TrySetResult(true);
            DateTime completeDeadline = DateTime.UtcNow.AddSeconds(3);
            while ((viewModel.Library.IsTemplateBuilding
                    || viewModel.Library.Templates.All(t => !string.Equals(t.Id, "tpl-dev-created", StringComparison.OrdinalIgnoreCase)))
                && DateTime.UtcNow < completeDeadline)
            {
                await Task.Delay(15);
                PumpUi(window);
            }

            PumpUi(window);

            Assert.False(viewModel.Library.IsTemplateBuilding);
            Assert.False(viewModel.Library.HasTemplateBuildProgress);
            Assert.False(progressCard.IsEffectivelyVisible);
            Assert.True(viewModel.Library.CanCreateTemplate);
            Assert.True(newTemplateButton.IsEnabled);

            TemplateItemViewModel createdRow = Assert.Single(
                viewModel.Library.Templates,
                t => string.Equals(t.Id, "tpl-dev-created", StringComparison.OrdinalIgnoreCase));
            Assert.Equal("Dev Toolchain", createdRow.Name);
            Assert.False(createdRow.IsSealedReadOnly);
            Assert.True(createdRow.IsDraft);
            Assert.False(createdRow.IsOutdated);
            Assert.True(createdRow.CanEdit);
            Assert.True(createdRow.CanSeal);
            Assert.True(createdRow.CanDelete);
            Assert.Contains(
                viewModel.Notifications,
                n => !n.IsError
                    && string.Equals(
                        n.Body,
                        Loc.FormatApp("Library.TemplateBuildReadyDraftToastFormat", "Dev Toolchain"),
                        StringComparison.Ordinal));
        }
        finally
        {
            cancelPollGate.TrySetCanceled();
            completePollGate.TrySetCanceled();
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task TemplateOnlyOutdatedLocksHomeWithCrispCopyPromotesNewTemplateCtaAndKeepsBaseImageAndInspectorNormal()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        DateTimeOffset now = DateTimeOffset.UtcNow;

        var compatBaseImage = new BaseImageRecord(
            Id: "base-win11-v2-compat",
            Name: "Windows 11 Pro (26300)",
            EditionName: "Windows 11 Pro",
            VhdxPath: @"C:\ProgramData\Sandvisor\base-images\base-win11-v2-compat.vhdx",
            VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
            FileSizeBytes: 15L * 1024 * 1024 * 1024,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: now.AddDays(-10),
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);

        var outdatedTemplate = new SoftwareTemplateRecord(
            Id: "tpl-v1-on-v2-base",
            Name: "Legacy Office Template",
            Description: "Outdated v1 template on compatible v2 base image",
            BaseImageId: compatBaseImage.Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-v1-on-v2-base.vhdx",
            InstalledSoftware: ["LibreOffice"],
            IsSealedReadOnly: true,
            CreatedAtUtc: now.AddDays(-9),
            UpdatedAtUtc: now.AddDays(-9),
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion);

        var outdatedSandbox = new SandboxProfile(
            Id: "sbx-v1-tpl-outdated",
            Name: "Legacy Review Lab",
            TemplateId: outdatedTemplate.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: @"C:\ProgramData\Sandvisor\sandboxes\sbx-v1-tpl-outdated\active.vhdx",
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(ProcessorCount: 4, MemoryLimitMb: 4096),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: true,
            CreatedAtUtc: now.AddDays(-8),
            LastUsedAtUtc: now.AddDays(-7));

        var templateOnlyOutdatedState = new SandvisorStateDocument(
            SchemaVersion: 1,
            Settings: new SandvisorGlobalSettings(
                DataRootPath: SandvisorConstants.DefaultDataRoot,
                EnableWarmStandby: true,
                DefaultTemplateId: outdatedTemplate.Id,
                UiLanguage: SandvisorLocalizer.EnglishLanguageCode,
                UiTheme: "light",
                OnboardingCompleted: true),
            BaseImages: [compatBaseImage],
            Templates: [outdatedTemplate],
            Sandboxes: [outdatedSandbox]);

        var backend = new RecordingBackendClient(templateOnlyOutdatedState);
        backend.SetTelemetry(
            outdatedSandbox.Id,
            new SandboxTelemetrySnapshot(
                SandboxId: outdatedSandbox.Id,
                SandboxName: outdatedSandbox.Name,
                IsRunning: false,
                CanOfflineScan: true,
                HasOfflineScan: false,
                LastOfflineScanUtc: null,
                Processes:
                [
                    new TelemetryProcessRecord(
                        ProcessId: 5120,
                        ParentProcessId: 1024,
                        ImageName: "legacy-review.exe",
                        ImagePath: @"C:\Users\admin\Desktop\legacy-review.exe",
                        CommandLine: "\"C:\\Users\\admin\\Desktop\\legacy-review.exe\" --audit",
                        StartedAtUtc: now.AddDays(-7),
                        ExitedAtUtc: now.AddDays(-7).AddMinutes(1),
                        ExitCode: 0,
                        IsAlive: false,
                        IsTrackedRoot: true),
                ],
                Files:
                [
                    new TelemetryFileEvent(
                        Sequence: 12,
                        TimestampUtc: now.AddDays(-7).AddSeconds(20),
                        Action: "Created",
                        Path: @"C:\Users\admin\AppData\Local\Temp\review-drop.bin",
                        ProcessName: "legacy-review.exe",
                        ProcessId: 5120,
                        SizeBytes: 1024,
                        CanExtract: true),
                ],
                Registry: [],
                Network: [],
                LastSequence: 12));

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

            // 1. Base Images: compatible v2 base image stays healthy (green dot, normal delete protection).
            viewModel.NavigateBaseImagesCommand.Execute(null);
            PumpUi(window);

            BaseImageItemViewModel baseImgItem = Assert.Single(
                viewModel.Library.BaseImages,
                b => string.Equals(b.Id, compatBaseImage.Id, StringComparison.OrdinalIgnoreCase));
            Assert.False(baseImgItem.IsOutdated);
            Assert.True(baseImgItem.IsDotOn);
            Assert.False(baseImgItem.IsDotWarn);
            Assert.True(baseImgItem.IsSubtitleNormal);
            Assert.False(baseImgItem.IsSubtitleWarn);
            Assert.Equal(1, baseImgItem.DependentTemplateCount);
            Assert.False(baseImgItem.CanDelete);
            Assert.Equal(Loc.Instance.LibraryDeleteBaseImageBlockedTooltip, baseImgItem.DeleteTooltip);
            Assert.True(viewModel.Library.HasCompatibleBaseImages);
            Assert.False(viewModel.Library.HasNoCompatibleBaseImages);

            // 2. Templates: outdated v1 template is delete-only; NewTemplateButton promotes to BtnPrimary CTA.
            viewModel.NavigateTemplatesCommand.Execute(null);
            PumpUi(window);

            TemplateItemViewModel outdatedTplItem = Assert.Single(
                viewModel.Library.Templates,
                t => string.Equals(t.Id, outdatedTemplate.Id, StringComparison.OrdinalIgnoreCase));
            Assert.True(outdatedTplItem.IsOutdated);
            Assert.True(outdatedTplItem.IsDotWarn);
            Assert.False(outdatedTplItem.IsDotOn);
            Assert.True(outdatedTplItem.IsSubtitleWarn);
            Assert.False(outdatedTplItem.CanEdit);
            Assert.False(outdatedTplItem.CanClone);
            Assert.False(outdatedTplItem.CanSeal);
            Assert.True(outdatedTplItem.CanDelete);

            Assert.True(viewModel.Library.CanCreateTemplate);
            Assert.False(viewModel.Library.HasCompatibleTemplates);
            Assert.True(viewModel.Library.IsNewTemplatePrimaryCta);
            Assert.False(viewModel.Library.IsNewTemplateSecondaryCta);

            TemplatesView templatesView = FindSingleDescendant<TemplatesView>(window);
            Button? newTemplateButton = templatesView.FindControl<Button>("NewTemplateButton");
            Assert.NotNull(newTemplateButton);
            Assert.True(newTemplateButton.IsEffectivelyVisible);
            Assert.True(newTemplateButton.IsEnabled);
            Assert.Contains("BtnPrimary", newTemplateButton.Classes);
            Assert.DoesNotContain("BtnSecondary", newTemplateButton.Classes);

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, captureDir, "outdated-templates-only-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, captureDir, "outdated-templates-only-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            PumpUi(window);

            // 3. Home: locked overlay with template-only crisp copy (EN + ZH) and CTA jumping to Templates (NOT BaseImages).
            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);

            Assert.False(viewModel.IsOnboardingActive);
            Assert.True(viewModel.IsWorkspaceVisible);
            Assert.False(viewModel.HasAllBaseImagesOutdated);
            Assert.True(viewModel.HasAllTemplatesOutdated);
            Assert.True(viewModel.IsHomeComposerLockedOutdated);
            Assert.True(viewModel.ShowHomeOutdatedComposerOverlay);
            Assert.False(viewModel.IsHomeComposerEnabled);
            Assert.Equal(Loc.Instance.HomeOutdatedTemplatesOverlayTitle, viewModel.HomeOutdatedOverlayTitle);
            Assert.Equal("Create a new template and remove outdated ones.", viewModel.HomeOutdatedOverlaySubtitle);
            Assert.Equal(Loc.Instance.HomeOutdatedTemplatesOverlayAction, viewModel.HomeOutdatedOverlayActionText);

            HomeView homeView = FindSingleDescendant<HomeView>(window);
            Border? outdatedOverlay = homeView.FindControl<Border>("HomeOutdatedComposerOverlay");
            Assert.NotNull(outdatedOverlay);
            Assert.True(outdatedOverlay.IsEffectivelyVisible);

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, captureDir, "outdated-home-templates-only-en-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, captureDir, "outdated-home-templates-only-en-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            PumpUi(window);

            // Live language switch EN -> ZH -> EN updates overlay subtitle and sidebar warning text cleanly.
            viewModel.Settings.SelectedLanguageOption = Assert.Single(
                viewModel.Settings.LanguageOptions,
                static l => string.Equals(l.Code, SandvisorLocalizer.SimplifiedChineseLanguageCode, StringComparison.Ordinal));
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            PumpUi(window);
            Assert.Equal("请新建软件模板并清理过旧模板。", viewModel.HomeOutdatedOverlaySubtitle);
            Assert.Equal("软件模板需更新", viewModel.StandbyStatusText);

            CaptureIfRequested(window, captureDir, "outdated-home-templates-only-zh-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, captureDir, "outdated-home-templates-only-zh-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Settings.SelectedLanguageOption = Assert.Single(
                viewModel.Settings.LanguageOptions,
                static l => string.Equals(l.Code, SandvisorLocalizer.EnglishLanguageCode, StringComparison.Ordinal));
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            PumpUi(window);
            Assert.Equal("Create a new template and remove outdated ones.", viewModel.HomeOutdatedOverlaySubtitle);
            Assert.Equal("Templates outdated", viewModel.StandbyStatusText);

            viewModel.NavigateFromHomeOutdatedOverlayCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.Templates, viewModel.CurrentSection);

            // 4. Sidebar status shows amber "Templates outdated" and clicking jumps to Templates.
            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);

            Assert.False(viewModel.IsSidebarStatusBusy);
            Assert.True(viewModel.IsStandbyDotWarn);
            Assert.False(viewModel.IsStandbyDotOn);
            Assert.False(viewModel.IsStandbyDotBlue);
            Assert.True(viewModel.HasSidebarJumpTarget);
            Assert.False(viewModel.HasNoSidebarJumpTarget);
            Assert.Equal(Loc.Instance.StandbyTemplatesOutdated, viewModel.StandbyStatusText);
            Assert.Equal("Templates outdated", viewModel.StandbyStatusText);

            Button? topBarWarnButton = window.FindControl<Button>("TopBarStatusWarnButton");
            Assert.NotNull(topBarWarnButton);
            Assert.True(topBarWarnButton.IsEffectivelyVisible);
            Assert.Contains(
                topBarWarnButton.GetVisualDescendants().OfType<SvgIcon>(),
                static icon => icon.IsEffectivelyVisible && icon.Kind == IconKind.AlertTriangle);

            viewModel.JumpToActiveSidebarOperationCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.Templates, viewModel.CurrentSection);

            // 5. Inspector: outdated sandbox remains browsable read-only with normal telemetry and zero extra outdated text.
            viewModel.NavigateInspectorCommand.Execute(null);
            PumpUi(window);

            InspectorSandboxOption outdatedInspectorOption = Assert.Single(
                viewModel.Inspector.Sandboxes,
                s => string.Equals(s.SandboxId, outdatedSandbox.Id, StringComparison.OrdinalIgnoreCase));
            viewModel.Inspector.SelectedSandbox = outdatedInspectorOption;
            await viewModel.Inspector.RefreshTelemetryAsync();
            viewModel.Inspector.SelectTabProcessTreeCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            Assert.Equal(outdatedSandbox.Id, viewModel.Inspector.SelectedSandbox?.SandboxId);
            Assert.Contains(
                viewModel.Inspector.PagedProcesses,
                static p => string.Equals(p.Record.ImageName, "legacy-review.exe", StringComparison.Ordinal));

            InspectorView inspectorView = FindSingleDescendant<InspectorView>(window);
            List<string> visibleInspectorTexts = inspectorView.GetVisualDescendants()
                .OfType<TextBlock>()
                .Where(static tb => tb.IsEffectivelyVisible && !string.IsNullOrWhiteSpace(tb.Text))
                .Select(static tb => tb.Text!.Trim())
                .ToList();
            Assert.DoesNotContain(
                visibleInspectorTexts,
                static t => t.Contains("outdated", StringComparison.OrdinalIgnoreCase)
                    || t.Contains("版本过旧", StringComparison.Ordinal));
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task HomeAndSettingsBidirectionalSyncAndRestartPersistenceRestoreTargetAndFallbackOnMissingOrOutdatedSandbox()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        var onlineWg0 = new HostVpnAdapterInfo(
            Id: "{11111111-1111-1111-1111-111111111111}",
            Name: "wg0",
            Description: "WireGuard Tunnel",
            IsUp: true,
            IsLikelyVpn: true,
            HasDefaultRoute: true,
            Ipv4Address: "10.66.0.2");

        var backend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.EnglishLanguageCode))
        {
            HostVpnAdapters = [onlineWg0],
        };

        // 1. Home edits immediately sync to Settings and persist all Home defaults + target selection.
        using (var rail1 = new RecordingRailSessionController())
        using (var viewModel1 = new MainViewModel(backend, rail1))
        {
            var window1 = new MainWindow(viewModel1, ownsViewModel: false, enableBackgroundPolling: false);
            window1.Show();
            try
            {
                await viewModel1.RefreshStateAsync();
                PumpUi(window1);

                viewModel1.SetLifecyclePersistentCommand.Execute(null);

                await viewModel1.SetNetworkCustomCommand.ExecuteAsync(null);
                PumpUi(window1);
                VpnAdapterOptionItem wg0Option = Assert.Single(
                    viewModel1.CustomNetworkDialog.NetworkEditor.HostVpnAdapters,
                    a => string.Equals(a.Id, onlineWg0.Id, StringComparison.OrdinalIgnoreCase));
                viewModel1.CustomNetworkDialog.NetworkEditor.SelectedVpnAdapter = wg0Option;
                viewModel1.CustomNetworkDialog.ApplyCommand.Execute(null);

                viewModel1.SelectedTemplateOption = Assert.Single(
                    viewModel1.TemplateOptions,
                    static t => string.Equals(t.TemplateId, DevTemplateId, StringComparison.OrdinalIgnoreCase));

                viewModel1.SetTargetExistingCommand.Execute(null);
                viewModel1.SelectedExistingSandbox = Assert.Single(
                    viewModel1.ExistingSandboxes,
                    static s => string.Equals(s.Id, DevSandboxId, StringComparison.OrdinalIgnoreCase));

                await viewModel1.WaitForPendingHomePreferencesSaveAsync();
                PumpUi(window1);

                // SettingsViewModel updated live without refresh/restart.
                Assert.Equal(LifecycleMode.Persistent, viewModel1.Settings.DefaultLifecycleMode);
                Assert.Equal(NetworkIsolationMode.VpnTunnel, viewModel1.Settings.DefaultNetworkMode);
                Assert.Equal(NetworkIsolationMode.VpnTunnel, viewModel1.Settings.DefaultCustomNetworkProfile?.Mode);
                Assert.Equal("wg0", viewModel1.Settings.DefaultCustomNetworkProfile?.VpnAdapterName);
                Assert.Equal("VPN", viewModel1.Settings.DefaultCustomNetworkButtonLabel);
                Assert.NotNull(viewModel1.Settings.DefaultCustomNetworkButtonTooltip);
                Assert.Contains("wg0", viewModel1.Settings.DefaultCustomNetworkButtonTooltip, StringComparison.Ordinal);
                Assert.Equal(DevTemplateId, viewModel1.Settings.DefaultTemplateOption?.TemplateId);

                // Backend UpdateSettings persisted every Home preference field.
                IpcRequest lastUpdate = backend.SentRequests.Last(static r => r.Command == IpcCommands.UpdateSettings);
                Assert.NotNull(lastUpdate.Settings);
                SandvisorGlobalSettings persisted = lastUpdate.Settings;
                Assert.Equal(LifecycleMode.Persistent, persisted.DefaultLifecycleMode);
                Assert.Equal(NetworkIsolationMode.VpnTunnel, persisted.DefaultNetworkMode);
                Assert.Equal(NetworkIsolationMode.VpnTunnel, persisted.DefaultCustomNetworkProfile?.Mode);
                Assert.Equal("wg0", persisted.DefaultCustomNetworkProfile?.VpnAdapterName);
                Assert.Equal(DevTemplateId, persisted.DefaultTemplateId);
                Assert.Equal("existing", persisted.HomeTargetMode);
                Assert.Equal(DevSandboxId, persisted.HomeSelectedSandboxId);
            }
            finally
            {
                window1.AllowExit = true;
                window1.Close();
            }
        }

        // 2. Brand-new MainViewModel against same persisted state (simulated app restart) restores Home selections,
        //    and Settings -> Home edits sync bidirectionally in real time WITHOUT restarting.
        using (var rail2 = new RecordingRailSessionController())
        using (var viewModel2 = new MainViewModel(backend, rail2))
        {
            var window2 = new MainWindow(viewModel2, ownsViewModel: false, enableBackgroundPolling: false);
            window2.Show();
            try
            {
                await viewModel2.RefreshStateAsync();
                PumpUi(window2);

                Assert.Equal(LifecycleMode.Persistent, viewModel2.SelectedLifecycleMode);
                Assert.Equal(NetworkIsolationMode.VpnTunnel, viewModel2.SelectedNetworkMode);
                Assert.True(viewModel2.IsNetworkCustom);
                Assert.Equal("VPN", viewModel2.HomeCustomNetworkButtonLabel);
                Assert.NotNull(viewModel2.HomeCustomNetworkButtonTooltip);
                Assert.Contains("wg0", viewModel2.HomeCustomNetworkButtonTooltip, StringComparison.Ordinal);
                Assert.Equal(DevTemplateId, viewModel2.SelectedTemplateId);
                Assert.Equal(HomeTargetMode.ExistingSandbox, viewModel2.TargetMode);
                Assert.Equal(DevSandboxId, viewModel2.SelectedExistingSandbox?.Id);

                // Settings -> Home live sync: AirGapped immediately clears custom button label on Home.
                viewModel2.Settings.SetDefaultNetworkOfflineCommand.Execute(null);
                await viewModel2.Settings.WaitForPendingSaveAsync();
                PumpUi(window2);

                Assert.Equal(NetworkIsolationMode.AirGapped, viewModel2.SelectedNetworkMode);
                Assert.True(viewModel2.IsNetworkOffline);
                Assert.Equal("Custom", viewModel2.HomeCustomNetworkButtonLabel);
                Assert.Null(viewModel2.HomeCustomNetworkButtonTooltip);

                // Settings -> Home live sync: Custom StandardNat immediately updates Home button to "NAT".
                await viewModel2.Settings.SetDefaultNetworkCustomCommand.ExecuteAsync(null);
                PumpUi(window2);
                Assert.True(viewModel2.IsCustomNetworkDialogOpen);
                viewModel2.CustomNetworkDialog.NetworkEditor.SelectModeCommand.Execute("StandardNat");
                viewModel2.CustomNetworkDialog.ApplyCommand.Execute(null);
                await viewModel2.Settings.WaitForPendingSaveAsync();
                PumpUi(window2);

                Assert.Equal(NetworkIsolationMode.StandardNat, viewModel2.SelectedNetworkMode);
                Assert.True(viewModel2.IsNetworkCustom);
                Assert.Equal("NAT", viewModel2.HomeCustomNetworkButtonLabel);
                Assert.Equal(Loc.Instance.NetworkModeStandardNatTitle, viewModel2.HomeCustomNetworkButtonTooltip);

                // Settings -> Home live sync: Lifecycle and Template update Home immediately too.
                viewModel2.Settings.SetDefaultLifecycleEphemeralCommand.Execute(null);
                viewModel2.Settings.DefaultTemplateOption = Assert.Single(
                    viewModel2.Settings.TemplateOptions,
                    static t => string.Equals(t.TemplateId, CleanTemplateId, StringComparison.OrdinalIgnoreCase));
                await viewModel2.Settings.WaitForPendingSaveAsync();
                PumpUi(window2);

                Assert.Equal(LifecycleMode.Ephemeral, viewModel2.SelectedLifecycleMode);
                Assert.Equal(CleanTemplateId, viewModel2.SelectedTemplateId);
            }
            finally
            {
                window2.AllowExit = true;
                window2.Close();
            }
        }

        // 3. Restart fallback: deleted HomeSelectedSandboxId gracefully falls back to NewSandbox.
        backend.UpdateState(static s => s with
        {
            Settings = s.Settings with
            {
                HomeTargetMode = "existing",
                HomeSelectedSandboxId = "sbx-deleted-missing",
            },
        });

        using (var rail3 = new RecordingRailSessionController())
        using (var viewModel3 = new MainViewModel(backend, rail3))
        {
            var window3 = new MainWindow(viewModel3, ownsViewModel: false, enableBackgroundPolling: false);
            window3.Show();
            try
            {
                await viewModel3.RefreshStateAsync();
                PumpUi(window3);

                Assert.Equal(HomeTargetMode.NewSandbox, viewModel3.TargetMode);
                Assert.True(viewModel3.IsTargetNew);
            }
            finally
            {
                window3.AllowExit = true;
                window3.Close();
            }
        }

        // 4. Restart fallback: outdated HomeSelectedSandboxId is excluded from ExistingSandboxes and falls back to NewSandbox.
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var outdatedTemplate = new SoftwareTemplateRecord(
            Id: "tpl-v1-outdated-home-fallback",
            Name: "Legacy Home Fallback Template",
            Description: "Outdated v1 template",
            BaseImageId: backend.CurrentState.BaseImages[0].Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-v1-outdated-home-fallback.vhdx",
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: now.AddDays(-5),
            UpdatedAtUtc: now.AddDays(-5),
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion);

        var outdatedSandbox = new SandboxProfile(
            Id: "sbx-outdated-home-target",
            Name: "Outdated Target Lab",
            TemplateId: outdatedTemplate.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: @"C:\ProgramData\Sandvisor\sandboxes\sbx-outdated-home-target\active.vhdx",
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(ProcessorCount: 4, MemoryLimitMb: 4096),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: true,
            CreatedAtUtc: now.AddDays(-4),
            LastUsedAtUtc: now.AddDays(-3));

        backend.UpdateState(s => s with
        {
            Templates = [.. s.Templates, outdatedTemplate],
            Sandboxes = [.. s.Sandboxes, outdatedSandbox],
            Settings = s.Settings with
            {
                HomeTargetMode = "existing",
                HomeSelectedSandboxId = outdatedSandbox.Id,
            },
        });

        using (var rail4 = new RecordingRailSessionController())
        using (var viewModel4 = new MainViewModel(backend, rail4))
        {
            var window4 = new MainWindow(viewModel4, ownsViewModel: false, enableBackgroundPolling: false);
            window4.Show();
            try
            {
                await viewModel4.RefreshStateAsync();
                PumpUi(window4);

                Assert.DoesNotContain(
                    viewModel4.ExistingSandboxes,
                    s => string.Equals(s.Id, outdatedSandbox.Id, StringComparison.OrdinalIgnoreCase));
                Assert.Equal(HomeTargetMode.NewSandbox, viewModel4.TargetMode);
                Assert.True(viewModel4.IsTargetNew);
            }
            finally
            {
                window4.AllowExit = true;
                window4.Close();
            }
        }
    }

    [AvaloniaFact]
    public async Task HomeVpnLaunchShowsFourStepChecklistWithVpnStepWhileNonVpnOmitsIt()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        var onlineWg0 = new HostVpnAdapterInfo(
            Id: "{11111111-1111-1111-1111-111111111111}",
            Name: "wg0",
            Description: "WireGuard Tunnel",
            IsUp: true,
            IsLikelyVpn: true,
            HasDefaultRoute: true,
            Ipv4Address: "10.66.0.2");

        var backend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.EnglishLanguageCode))
        {
            HostVpnAdapters = [onlineWg0],
        };

        string? activeLaunchPhase = null;
        TaskCompletionSource<bool>? launchGate = null;
        backend.CustomHandler = async (req, token) =>
        {
            if (req.Command == IpcCommands.GetStatus && activeLaunchPhase is not null)
            {
                return new IpcResponse(
                    req.RequestId,
                    Success: true,
                    State: backend.CurrentState,
                    RunningSandboxes: [.. backend.RunningSandboxes],
                    StandbyStatus: new WarmStandbyStatus(true, true, CleanTemplateId, "Clean System", "standby-test", 128),
                    HostGpus: [new HostGpuDeviceInfo("NVIDIA GeForce RTX 4080", @"\\?\PCI#VEN_10DE", null)],
                    ActiveLaunchPhase: activeLaunchPhase);
            }

            if (req.Command == IpcCommands.LaunchSandbox && launchGate is not null)
            {
                await launchGate.Task.WaitAsync(token);
                return null;
            }

            return null;
        };

        using var rail = new RecordingRailSessionController
        {
            AutoEmitWindowReadyOnLaunch = false,
        };
        using var viewModel = new MainViewModel(backend, rail)
        {
            HomeLaunchResetDelayMs = 0,
            LaunchReadinessTimeout = TimeSpan.FromSeconds(15),
            WindowlessProcessGrace = TimeSpan.FromSeconds(10),
            LaunchReadinessPollInterval = TimeSpan.FromMilliseconds(25),
        };

        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false)
        {
            Width = 1160,
            Height = 700,
        };
        window.Show();

        string tempFile = Path.Combine(Path.GetTempPath(), $"sv-r9-vpn-launch-{Guid.NewGuid():N}.exe");
        await File.WriteAllTextAsync(tempFile, "vpn-launch-step-test", ct);
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // Configure Home for VPN Tunnel (wg0).
            await viewModel.SetNetworkCustomCommand.ExecuteAsync(null);
            PumpUi(window);
            VpnAdapterOptionItem wg0Option = Assert.Single(
                viewModel.CustomNetworkDialog.NetworkEditor.HostVpnAdapters,
                a => string.Equals(a.Id, onlineWg0.Id, StringComparison.OrdinalIgnoreCase));
            viewModel.CustomNetworkDialog.NetworkEditor.SelectedVpnAdapter = wg0Option;
            viewModel.CustomNetworkDialog.ApplyCommand.Execute(null);
            await viewModel.WaitForPendingHomePreferencesSaveAsync();
            PumpUi(window);
            Assert.Equal(NetworkIsolationMode.VpnTunnel, viewModel.SelectedNetworkMode);

            // 1. VPN Tunnel launch transitions Copying -> ConfiguringVpn -> Launching (4 steps).
            activeLaunchPhase = "Copying";
            launchGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

            Task vpnLaunchTask = viewModel.HandleDroppedPathAsync(tempFile, cancellationToken: ct);

            DateTime deadline = DateTime.UtcNow.AddSeconds(4);
            while (!viewModel.HomeLaunchSteps.Any(static s => string.Equals(s.MessageKey, "Home.LaunchStepCopying", StringComparison.Ordinal))
                && DateTime.UtcNow < deadline)
            {
                await Task.Delay(25, ct);
                PumpUi(window);
            }

            Assert.True(viewModel.IsHomeLaunching);
            Assert.Equal(2, viewModel.HomeLaunchSteps.Count);
            Assert.Equal("Home.LaunchStepPreparing", viewModel.HomeLaunchSteps[0].MessageKey);
            Assert.True(viewModel.HomeLaunchSteps[0].IsCompleted);
            Assert.Equal("Home.LaunchStepCopying", viewModel.HomeLaunchSteps[1].MessageKey);
            Assert.True(viewModel.HomeLaunchSteps[1].IsActive);

            activeLaunchPhase = "ConfiguringVpn";
            deadline = DateTime.UtcNow.AddSeconds(4);
            while (!viewModel.HomeLaunchSteps.Any(static s => string.Equals(s.MessageKey, "Home.LaunchStepVpn", StringComparison.Ordinal))
                && DateTime.UtcNow < deadline)
            {
                await Task.Delay(25, ct);
                PumpUi(window);
            }

            Assert.Equal(3, viewModel.HomeLaunchSteps.Count);
            Assert.True(viewModel.HomeLaunchSteps[0].IsCompleted);
            Assert.True(viewModel.HomeLaunchSteps[1].IsCompleted);
            Assert.Equal("Home.LaunchStepVpn", viewModel.HomeLaunchSteps[2].MessageKey);
            Assert.True(viewModel.HomeLaunchSteps[2].IsActive);

            // Verify live localized VPN step copy across all 4 supported languages.
            Assert.Equal("Setting up VPN connection", viewModel.HomeLaunchSteps[2].DisplayText);
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);
            Assert.Equal("正在建立 VPN 连接", viewModel.HomeLaunchSteps[2].DisplayText);
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.TraditionalChineseLanguageCode);
            PumpUi(window);
            Assert.Equal("正在建立 VPN 連線", viewModel.HomeLaunchSteps[2].DisplayText);
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.JapaneseLanguageCode);
            PumpUi(window);
            Assert.Equal("VPN 接続を構成中", viewModel.HomeLaunchSteps[2].DisplayText);
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            PumpUi(window);

            activeLaunchPhase = null;
            launchGate.SetResult(true);

            deadline = DateTime.UtcNow.AddSeconds(4);
            while ((rail.LaunchCalls.Count < 1
                    || !viewModel.HomeLaunchSteps.Any(static s => string.Equals(s.MessageKey, "Home.LaunchStepLaunching", StringComparison.Ordinal)))
                && DateTime.UtcNow < deadline)
            {
                await Task.Delay(25, ct);
                PumpUi(window);
            }

            Assert.Single(rail.LaunchCalls);
            Assert.Equal(4, viewModel.HomeLaunchSteps.Count);
            Assert.Equal("Home.LaunchStepPreparing", viewModel.HomeLaunchSteps[0].MessageKey);
            Assert.True(viewModel.HomeLaunchSteps[0].IsCompleted);
            Assert.Equal("Home.LaunchStepCopying", viewModel.HomeLaunchSteps[1].MessageKey);
            Assert.True(viewModel.HomeLaunchSteps[1].IsCompleted);
            Assert.Equal("Home.LaunchStepVpn", viewModel.HomeLaunchSteps[2].MessageKey);
            Assert.True(viewModel.HomeLaunchSteps[2].IsCompleted);
            Assert.Equal("Home.LaunchStepLaunching", viewModel.HomeLaunchSteps[3].MessageKey);
            Assert.True(viewModel.HomeLaunchSteps[3].IsActive);

            HomeView homeView = FindSingleDescendant<HomeView>(window);
            Border? launchPanel = homeView.FindControl<Border>("HomeLaunchStatusPanel");
            Assert.NotNull(launchPanel);
            Assert.True(launchPanel.IsEffectivelyVisible);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "r9-home-vpn-launch-steps-light.png");

            rail.EmitWindowCount(rail.LaunchCalls[0].SandboxId, 1);
            await vpnLaunchTask.WaitAsync(TimeSpan.FromSeconds(3), ct);
            PumpUi(window);
            Assert.False(viewModel.IsHomeLaunching);
            Assert.Empty(viewModel.HomeLaunchSteps);

            // 2. Non-VPN (InternetOnly) launch of the same file omits Home.LaunchStepVpn (3 steps only).
            launchGate = null;
            activeLaunchPhase = null;
            viewModel.SetNetworkInternetOnlyCommand.Execute(null);
            await viewModel.WaitForPendingHomePreferencesSaveAsync();
            PumpUi(window);

            Task internetLaunchTask = viewModel.HandleDroppedPathAsync(tempFile, cancellationToken: ct);

            deadline = DateTime.UtcNow.AddSeconds(4);
            while ((rail.LaunchCalls.Count < 2
                    || !viewModel.HomeLaunchSteps.Any(static s => string.Equals(s.MessageKey, "Home.LaunchStepLaunching", StringComparison.Ordinal)))
                && DateTime.UtcNow < deadline)
            {
                await Task.Delay(25, ct);
                PumpUi(window);
            }

            Assert.Equal(2, rail.LaunchCalls.Count);
            Assert.Equal(3, viewModel.HomeLaunchSteps.Count);
            Assert.Equal("Home.LaunchStepPreparing", viewModel.HomeLaunchSteps[0].MessageKey);
            Assert.Equal("Home.LaunchStepCopying", viewModel.HomeLaunchSteps[1].MessageKey);
            Assert.Equal("Home.LaunchStepLaunching", viewModel.HomeLaunchSteps[2].MessageKey);
            Assert.DoesNotContain(
                viewModel.HomeLaunchSteps,
                static s => string.Equals(s.MessageKey, "Home.LaunchStepVpn", StringComparison.Ordinal));

            rail.EmitWindowCount(rail.LaunchCalls[1].SandboxId, 1);
            await internetLaunchTask.WaitAsync(TimeSpan.FromSeconds(3), ct);
            PumpUi(window);
            Assert.False(viewModel.IsHomeLaunching);
        }
        finally
        {
            activeLaunchPhase = null;
            launchGate?.TrySetResult(true);
            window.AllowExit = true;
            window.Close();
            if (File.Exists(tempFile))
            {
                File.Delete(tempFile);
            }
        }
    }

    [AvaloniaFact]
    public async Task FourLanguageUiSwitchingUpdatesDynamicCjkFontsHeadingsAndShortVpnLabelWithScreenshots()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        // 1. Dynamic CJK font resolution prioritizes locale-native UI font per language.
        Avalonia.Media.FontFamily twFont = Sandvisor.App.App.ResolveFontFamilyForLanguage(SandvisorLocalizer.TraditionalChineseLanguageCode);
        Avalonia.Media.FontFamily jaFont = Sandvisor.App.App.ResolveFontFamilyForLanguage(SandvisorLocalizer.JapaneseLanguageCode);
        Avalonia.Media.FontFamily cnFont = Sandvisor.App.App.ResolveFontFamilyForLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        Avalonia.Media.FontFamily enFont = Sandvisor.App.App.ResolveFontFamilyForLanguage(SandvisorLocalizer.EnglishLanguageCode);

        Assert.Equal("Microsoft JhengHei UI", twFont.FamilyNames[1]);
        Assert.Equal("Yu Gothic UI", jaFont.FamilyNames[1]);
        Assert.Equal("Microsoft YaHei UI", cnFont.FamilyNames[1]);
        Assert.Equal("Microsoft YaHei UI", enFont.FamilyNames[1]);

        var onlineWg0 = new HostVpnAdapterInfo(
            Id: "{11111111-1111-1111-1111-111111111111}",
            Name: "wg0",
            Description: "WireGuard Tunnel",
            IsUp: true,
            IsLikelyVpn: true,
            HasDefaultRoute: true,
            Ipv4Address: "10.66.0.2");

        var backend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.EnglishLanguageCode))
        {
            HostVpnAdapters = [onlineWg0],
        };
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false)
        {
            Width = 1160,
            Height = 700,
        };
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // Settings exposes Auto + all 4 languages with native endonyms.
            Assert.Equal(5, viewModel.Settings.LanguageOptions.Count);
            Assert.Equal("English", viewModel.Settings.LanguageOptions.Single(static o => o.Code == SandvisorLocalizer.EnglishLanguageCode).Label);
            Assert.Equal("简体中文", viewModel.Settings.LanguageOptions.Single(static o => o.Code == SandvisorLocalizer.SimplifiedChineseLanguageCode).Label);
            Assert.Equal("繁體中文", viewModel.Settings.LanguageOptions.Single(static o => o.Code == SandvisorLocalizer.TraditionalChineseLanguageCode).Label);
            Assert.Equal("日本語", viewModel.Settings.LanguageOptions.Single(static o => o.Code == SandvisorLocalizer.JapaneseLanguageCode).Label);

            // Select VPN Tunnel (wg0) on Home so the short "VPN" segmented button renders across all 4 locales.
            await viewModel.SetNetworkCustomCommand.ExecuteAsync(null);
            PumpUi(window);
            VpnAdapterOptionItem wg0Option = Assert.Single(
                viewModel.CustomNetworkDialog.NetworkEditor.HostVpnAdapters,
                a => string.Equals(a.Id, onlineWg0.Id, StringComparison.OrdinalIgnoreCase));
            viewModel.CustomNetworkDialog.NetworkEditor.SelectedVpnAdapter = wg0Option;
            viewModel.CustomNetworkDialog.ApplyCommand.Execute(null);
            await viewModel.WaitForPendingHomePreferencesSaveAsync();
            viewModel.Notifications.Clear();
            PumpUi(window);

            HomeView homeView = FindSingleDescendant<HomeView>(window);

            void AssertHomeLocaleState(string expectedLangCode, string expectedHomeHeading, string expectedVpnTitle, Avalonia.Media.FontFamily expectedFont)
            {
                Assert.Equal(expectedLangCode, SandvisorLocalizer.EffectiveLanguage);
                Assert.Equal(expectedHomeHeading, Loc.Instance.NavHome);
                Assert.Equal(expectedHomeHeading, viewModel.CurrentPageTitle);
                Assert.Contains(
                    window.GetVisualDescendants().OfType<TextBlock>(),
                    tb => tb.IsEffectivelyVisible && string.Equals(tb.Text, expectedHomeHeading, StringComparison.Ordinal));

                Assert.Equal("VPN", viewModel.HomeCustomNetworkButtonLabel);
                Assert.NotNull(viewModel.HomeCustomNetworkButtonTooltip);
                Assert.Contains(expectedVpnTitle, viewModel.HomeCustomNetworkButtonTooltip, StringComparison.Ordinal);
                Assert.Contains("wg0", viewModel.HomeCustomNetworkButtonTooltip, StringComparison.Ordinal);

                Button vpnButton = Assert.Single(
                    homeView.GetVisualDescendants().OfType<Button>(),
                    static b => b.IsEffectivelyVisible
                        && string.Equals(b.Content as string, "VPN", StringComparison.Ordinal));
                Assert.True(vpnButton.Bounds.Width > 0 && vpnButton.Bounds.Height > 0);
                Assert.Equal(viewModel.HomeCustomNetworkButtonTooltip, ToolTip.GetTip(vpnButton) as string);

                Avalonia.Media.FontFamily activeFont = Assert.IsType<Avalonia.Media.FontFamily>(Application.Current?.Resources["AppFontFamily"]);
                Assert.Equal(expectedFont, activeFont);
            }

            // en-US (Light)
            AssertHomeLocaleState(SandvisorLocalizer.EnglishLanguageCode, "Home", "VPN Tunnel", enFont);

            // zh-CN (Dark — visual proof matching dark-mode Home VPN short button)
            viewModel.Settings.SelectedLanguageOption = Assert.Single(
                viewModel.Settings.LanguageOptions,
                static o => string.Equals(o.Code, SandvisorLocalizer.SimplifiedChineseLanguageCode, StringComparison.Ordinal));
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            PumpUi(window);
            AssertHomeLocaleState(SandvisorLocalizer.SimplifiedChineseLanguageCode, "主页", "VPN 隧道", cnFont);
            CaptureIfRequested(window, screenshotDir, "r9-home-vpn-short-zh-cn-dark.png");

            // zh-TW (Light)
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            viewModel.Settings.SelectedLanguageOption = Assert.Single(
                viewModel.Settings.LanguageOptions,
                static o => string.Equals(o.Code, SandvisorLocalizer.TraditionalChineseLanguageCode, StringComparison.Ordinal));
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            PumpUi(window);
            AssertHomeLocaleState(SandvisorLocalizer.TraditionalChineseLanguageCode, "首頁", "VPN 通道", twFont);
            CaptureIfRequested(window, screenshotDir, "r9-home-vpn-short-zh-tw-light.png");

            // ja-JP (Light)
            viewModel.Settings.SelectedLanguageOption = Assert.Single(
                viewModel.Settings.LanguageOptions,
                static o => string.Equals(o.Code, SandvisorLocalizer.JapaneseLanguageCode, StringComparison.Ordinal));
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            PumpUi(window);
            AssertHomeLocaleState(SandvisorLocalizer.JapaneseLanguageCode, "ホーム", "VPN トンネル", jaFont);
            CaptureIfRequested(window, screenshotDir, "r9-home-vpn-short-ja-jp-light.png");
        }
        finally
        {
            Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task Round10RealOnlyTemplateDropdownAndHomeNoTemplateDisabledOverlayWorkEndToEnd()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        DateTimeOffset now = DateTimeOffset.UtcNow;
        var baseImage = new BaseImageRecord(
            Id: "base-win11-r10",
            Name: "Windows 11 Pro (26300)",
            EditionName: "Windows 11 Pro",
            VhdxPath: @"C:\ProgramData\Sandvisor\base-images\base-win11-r10.vhdx",
            VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
            FileSizeBytes: 15L * 1024 * 1024 * 1024,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: now,
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);

        var devWorkstationTemplate = new SoftwareTemplateRecord(
            Id: "tpl-dev-workstation",
            Name: "Dev Workstation",
            Description: "Sealed developer environment",
            BaseImageId: baseImage.Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-dev-workstation.vhdx",
            InstalledSoftware: ["Visual Studio Code"],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        var reverseLabTemplate = new SoftwareTemplateRecord(
            Id: "tpl-reverse-lab",
            Name: "Reverse Lab",
            Description: "Sealed analysis environment",
            BaseImageId: baseImage.Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-reverse-lab.vhdx",
            InstalledSoftware: ["Rizin"],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        var unsealedDraftTemplate = new SoftwareTemplateRecord(
            Id: "tpl-draft-unsealed",
            Name: "Draft Workspace",
            Description: "Not sealed yet",
            BaseImageId: baseImage.Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-draft-unsealed.vhdx",
            InstalledSoftware: [],
            IsSealedReadOnly: false,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        var settings = new SandvisorGlobalSettings(
            DataRootPath: SandvisorConstants.DefaultDataRoot,
            EnableWarmStandby: true,
            DefaultTemplateId: devWorkstationTemplate.Id,
            UiLanguage: SandvisorLocalizer.EnglishLanguageCode,
            UiTheme: "light",
            OnboardingCompleted: true);

        SandvisorStateDocument customTemplatesState = new(
            SchemaVersion: 1,
            Settings: settings,
            BaseImages: [baseImage],
            Templates: [devWorkstationTemplate, reverseLabTemplate],
            Sandboxes: []);

        BuildProgressInfo? activeTemplateBuildProgress = null;
        var backend = new RecordingBackendClient(customTemplatesState);
        backend.CustomHandler = (request, _) =>
        {
            if (activeTemplateBuildProgress is not null)
            {
                if (request.Command == IpcCommands.GetStatus)
                {
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        request.RequestId,
                        Success: true,
                        State: backend.CurrentState,
                        RunningSandboxes: [.. backend.RunningSandboxes],
                        StandbyStatus: new WarmStandbyStatus(
                            Enabled: backend.CurrentState.Settings.EnableWarmStandby,
                            Ready: false,
                            TemplateId: null,
                            TemplateName: null,
                            ComputeSystemId: null,
                            EstimatedMemoryMb: 0),
                        TemplateBuildProgress: activeTemplateBuildProgress));
                }

                if (request.Command == IpcCommands.GetTemplateBuildProgress)
                {
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        request.RequestId,
                        Success: true,
                        State: backend.CurrentState,
                        TemplateBuildProgress: activeTemplateBuildProgress));
                }
            }

            return Task.FromResult<IpcResponse?>(null);
        };

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            static void AssertRealTwoTemplatesOnly(IReadOnlyList<TemplateOptionItem> options)
            {
                Assert.Equal(2, options.Count);
                Assert.All(options, static o => Assert.False(string.IsNullOrWhiteSpace(o.TemplateId)));
                Assert.DoesNotContain(
                    options,
                    o => string.Equals(o.DisplayName, Loc.Instance.HomeEnvCleanSystem, StringComparison.OrdinalIgnoreCase));
                Assert.Equal(
                    ["Dev Workstation", "Reverse Lab"],
                    options.Select(static o => o.DisplayName).ToArray());
                Assert.Equal(
                    ["tpl-dev-workstation", "tpl-reverse-lab"],
                    options.Select(static o => o.TemplateId!).ToArray());
            }

            // 1. All four template pickers expose ONLY the 2 real custom-named sealed templates (zero phantom null-ID entries).
            Assert.False(viewModel.IsHomeComposerLocked);
            Assert.False(viewModel.ShowHomeOutdatedComposerOverlay);
            Assert.True(viewModel.IsHomeComposerEnabled);
            Assert.Equal(1.0, viewModel.HomeComposerOpacity);

            AssertRealTwoTemplatesOnly(viewModel.TemplateOptions);
            AssertRealTwoTemplatesOnly(viewModel.Settings.TemplateOptions);
            AssertRealTwoTemplatesOnly(viewModel.Sandboxes.TemplateOptions);

            viewModel.OpenNewSandboxWizardCommand.Execute(null);
            PumpUi(window);
            AssertRealTwoTemplatesOnly(viewModel.NewSandboxWizard.TemplateOptions);
            viewModel.NewSandboxWizard.CancelCommand.Execute(null);
            PumpUi(window);

            // 2. Compatible base image + 0 sealed templates (only an unsealed draft) locks Home with NoTemplate overlay.
            backend.UpdateState(state => state with
            {
                Settings = state.Settings with { DefaultTemplateId = null },
                Templates = [unsealedDraftTemplate],
            });
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            Assert.Empty(viewModel.TemplateOptions);
            Assert.Empty(viewModel.Settings.TemplateOptions);
            Assert.Empty(viewModel.Sandboxes.TemplateOptions);
            Assert.Null(viewModel.SelectedTemplateOption);
            Assert.True(viewModel.HasNoTemplateOptions);
            Assert.False(viewModel.HasTemplateOptions);
            Assert.True(viewModel.IsHomeComposerLocked);
            Assert.True(viewModel.ShowHomeOutdatedComposerOverlay);
            Assert.False(viewModel.IsHomeComposerEnabled);
            Assert.True(viewModel.HomeComposerOpacity < 0.5);
            Assert.Equal(Loc.Instance.HomeNoTemplateOverlayTitle, viewModel.HomeOutdatedOverlayTitle);
            Assert.True(viewModel.ShowHomeOverlayNoTemplateIcon);
            Assert.False(viewModel.ShowHomeOverlayBuildingIcon);
            Assert.False(viewModel.ShowHomeOverlayNoBaseImageIcon);
            Assert.False(viewModel.ShowHomeOverlayOutdatedIcon);

            HomeView homeView = FindSingleDescendant<HomeView>(window);
            Border? overlayBorder = homeView.FindControl<Border>("HomeOutdatedComposerOverlay");
            Assert.NotNull(overlayBorder);
            Assert.True(overlayBorder.IsVisible);

            viewModel.NavigateFromHomeOutdatedOverlayCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.Templates, viewModel.CurrentSection);

            // 3. Active TemplateBuildProgress with 0 sealed templates flips Home overlay to Building state.
            viewModel.NavigateHomeCommand.Execute(null);
            activeTemplateBuildProgress = new BuildProgressInfo(
                OperationId: "op-r10-tpl-build",
                Stage: "Provisioning software template",
                PercentComplete: 45,
                IsCompleted: false,
                StageKey: "TemplateStep.Provisioning",
                TargetName: "Reverse Lab");
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            Assert.True(viewModel.Library.IsTemplateBuilding);
            Assert.True(viewModel.IsHomeComposerLocked);
            Assert.True(viewModel.ShowHomeOutdatedComposerOverlay);
            Assert.False(viewModel.IsHomeComposerEnabled);
            Assert.True(viewModel.ShowHomeOverlayBuildingIcon);
            Assert.False(viewModel.ShowHomeOverlayNoTemplateIcon);
            Assert.False(viewModel.ShowHomeOverlayNoBaseImageIcon);
            Assert.Equal(Loc.Instance.HomeBuildingTemplateOverlayTitle, viewModel.HomeOutdatedOverlayTitle);

            // 4. 0 base images with active BuildProgress shows BuildingBaseImage overlay and navigates to BaseImages.
            activeTemplateBuildProgress = null;
            backend.UpdateState(state => state with
            {
                BaseImages = [],
                Templates = [],
            });
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            viewModel.Library.BaseImageBuildPollInterval = TimeSpan.FromSeconds(10);
            viewModel.Library.SyncLiveBuildProgress(new BuildProgressInfo(
                OperationId: "op-r10-base-build",
                Stage: "Installing Windows 11 Pro system files (38%)",
                PercentComplete: 38,
                IsCompleted: false,
                StageKey: "BuildStep.ApplyImage",
                StageArgs: ["Windows 11 Pro", "38"]));
            PumpUi(window);

            Assert.True(viewModel.Library.IsBuilding);
            Assert.True(viewModel.IsHomeComposerLocked);
            Assert.True(viewModel.ShowHomeOutdatedComposerOverlay);
            Assert.True(viewModel.ShowHomeOverlayBuildingIcon);
            Assert.False(viewModel.ShowHomeOverlayNoBaseImageIcon);
            Assert.Equal(Loc.Instance.HomeBuildingBaseImageOverlayTitle, viewModel.HomeOutdatedOverlayTitle);
            Assert.Equal(Loc.Instance.HomeBuildingBaseImageOverlayAction, viewModel.HomeOutdatedOverlayActionText);

            viewModel.NavigateFromHomeOutdatedOverlayCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.BaseImages, viewModel.CurrentSection);

            // 5. 0 base images (with build cleared) shows NoBaseImage overlay and navigates to BaseImages.
            viewModel.NavigateHomeCommand.Execute(null);
            viewModel.Library.SyncLiveBuildProgress(null);
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            Assert.False(viewModel.Library.IsBuilding);
            Assert.False(viewModel.Library.IsTemplateBuilding);
            Assert.True(viewModel.IsHomeComposerLocked);
            Assert.True(viewModel.ShowHomeOutdatedComposerOverlay);
            Assert.False(viewModel.IsHomeComposerEnabled);
            Assert.True(viewModel.ShowHomeOverlayNoBaseImageIcon);
            Assert.False(viewModel.ShowHomeOverlayBuildingIcon);
            Assert.False(viewModel.ShowHomeOverlayNoTemplateIcon);
            Assert.Equal(Loc.Instance.HomeNoBaseImageOverlayTitle, viewModel.HomeOutdatedOverlayTitle);

            viewModel.NavigateFromHomeOutdatedOverlayCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.BaseImages, viewModel.CurrentSection);
        }
        finally
        {
            activeTemplateBuildProgress = null;
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task Round10BackgroundContextMenuSilentTrayAndNativeNotificationsWorkEndToEnd()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        // 1. Silent-in-tray startup classification for background Explorer context-menu flags vs --choose / --toast-activated.
        Assert.True(Sandvisor.App.App.ShouldStartSilentlyInTray(["--run-ephemeral", @"C:\temp\rufus.exe"]));
        Assert.True(Sandvisor.App.App.ShouldStartSilentlyInTray(["--run-ephemeral", @"C:\temp\rufus.exe", @"C:\temp\notes.pdf"]));
        Assert.True(Sandvisor.App.App.ShouldStartSilentlyInTray(["--run-persistent", @"C:\temp\rufus.exe"]));
        Assert.False(Sandvisor.App.App.ShouldStartSilentlyInTray(["--choose", @"C:\temp\rufus.exe"]));
        Assert.False(Sandvisor.App.App.ShouldStartSilentlyInTray([WindowsToastIdentity.ToastActivatedArgument]));
        Assert.False(Sandvisor.App.App.ShouldStartSilentlyInTray(["--tray", WindowsToastIdentity.ToastActivatedArgument]));

        string tempDir = Path.Combine(Path.GetTempPath(), $"SandvisorR10Notify_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string file1 = Path.Combine(tempDir, "rufus.exe");
        string file2 = Path.Combine(tempDir, "notes.pdf");
        await File.WriteAllTextAsync(file1, "exe-stub");
        await File.WriteAllTextAsync(file2, "pdf-stub");

        try
        {
            var backend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.EnglishLanguageCode));
            using var rail = new RecordingRailSessionController();
            var nativeNotifications = new RecordingNativeNotificationService
            {
                IsMainWindowFocused = false,
            };

            using var viewModel = new MainViewModel(backend, rail, nativeNotifications)
            {
                HomeLaunchResetDelayMs = 0,
                ActivationBatchDelayMs = 15,
                LaunchReadinessTimeout = TimeSpan.FromMilliseconds(250),
                WindowlessProcessGrace = TimeSpan.FromMilliseconds(50),
                LaunchReadinessPollInterval = TimeSpan.FromMilliseconds(25),
            };

            await viewModel.RefreshStateAsync();

            // 2. Multi-file --run-ephemeral sends ONE batched LaunchSandboxRequest, shows a live progress toast,
            // advances in place with monotonic sequence numbers, and replaces the same tag/group upon completion.
            await viewModel.HandleStartupArgumentsAsync(["--run-ephemeral", file1, file2]);

            IpcRequest batchedLaunchReq = Assert.Single(
                backend.SentRequests,
                static r => r.Command == IpcCommands.LaunchSandbox);
            Assert.NotNull(batchedLaunchReq.Launch);
            Assert.Equal(LifecycleMode.Ephemeral, batchedLaunchReq.Launch.LifecycleMode);
            Assert.Equal(file1, batchedLaunchReq.Launch.TargetPath, StringComparer.OrdinalIgnoreCase);
            Assert.NotNull(batchedLaunchReq.Launch.AdditionalTargetPaths);
            string additionalPath = Assert.Single(batchedLaunchReq.Launch.AdditionalTargetPaths);
            Assert.Equal(file2, additionalPath, StringComparer.OrdinalIgnoreCase);

            string expectedMultiLabel = Loc.FormatApp("Notify.MultiTargetFormat", "rufus.exe", 2);
            Assert.True(nativeNotifications.ProgressUpdates.Count >= 2);

            RecordedProgressNotification initialProgress = nativeNotifications.ProgressUpdates[0];
            Assert.True(initialProgress.IsInitial);
            Assert.Equal(1u, initialProgress.SequenceNumber);
            Assert.Equal(Loc.Instance.NotifyStartingTitle, initialProgress.Title);
            Assert.Equal(expectedMultiLabel, initialProgress.TargetLabel);
            Assert.Equal(Loc.Instance.HomeLaunchStepPreparing, initialProgress.StatusText);
            Assert.Contains("rufus.exe", initialProgress.TargetLabel, StringComparison.Ordinal);
            Assert.DoesNotContain(tempDir, initialProgress.TargetLabel, StringComparison.OrdinalIgnoreCase);
            Assert.False(string.IsNullOrWhiteSpace(initialProgress.Tag));
            Assert.False(string.IsNullOrWhiteSpace(initialProgress.Group));

            RecordedProgressNotification lastProgress = nativeNotifications.ProgressUpdates[^1];
            Assert.False(lastProgress.IsInitial);
            Assert.Equal(initialProgress.Tag, lastProgress.Tag);
            Assert.Equal(initialProgress.Group, lastProgress.Group);
            Assert.True(lastProgress.SequenceNumber > initialProgress.SequenceNumber);
            Assert.True(lastProgress.ProgressValue > initialProgress.ProgressValue);
            Assert.Equal(Loc.Instance.HomeLaunchStepLaunching, lastProgress.StatusText);

            RecordedNativeNotification startedNotif = Assert.Single(nativeNotifications.Notifications);
            Assert.Equal(NativeNotificationSeverity.Info, startedNotif.Severity);
            Assert.Equal(Loc.Instance.NotifyStartedTitle, startedNotif.Title);
            Assert.Equal(expectedMultiLabel, startedNotif.Message);
            Assert.Equal(initialProgress.Tag, startedNotif.Tag);
            Assert.Equal(initialProgress.Group, startedNotif.Group);
            Assert.False(string.IsNullOrWhiteSpace(startedNotif.SandboxIdToOpen));

            // 3. Background launch returning a WarningMessage replaces the progress toast with a merged Warning completion.
            nativeNotifications.ClearAll();
            backend.LaunchWarningMessage = "VPN adapter offline; isolated in Air-Gapped mode.";
            await viewModel.HandleStartupArgumentsAsync(["--run-persistent", file1]);
            backend.LaunchWarningMessage = null;

            Assert.True(nativeNotifications.ProgressUpdates.Count >= 2);
            Assert.Equal("rufus.exe", nativeNotifications.ProgressUpdates[0].TargetLabel);

            RecordedNativeNotification warningCompletion = Assert.Single(nativeNotifications.Notifications);
            Assert.Equal(NativeNotificationSeverity.Warning, warningCompletion.Severity);
            Assert.Equal(Loc.Instance.NotifyStartedTitle, warningCompletion.Title);
            Assert.Equal(nativeNotifications.ProgressUpdates[0].Tag, warningCompletion.Tag);
            Assert.Equal(nativeNotifications.ProgressUpdates[0].Group, warningCompletion.Group);
            Assert.Contains("rufus.exe", warningCompletion.Message, StringComparison.Ordinal);
            Assert.Contains("VPN adapter offline; isolated in Air-Gapped mode.", warningCompletion.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(tempDir, warningCompletion.Message, StringComparison.OrdinalIgnoreCase);
            Assert.False(string.IsNullOrWhiteSpace(warningCompletion.SandboxIdToOpen));

            // 4. Failing background launch replaces the progress toast in place with an Error notification.
            nativeNotifications.ClearAll();
            backend.CustomHandler = (req, _) =>
            {
                if (req.Command == IpcCommands.LaunchSandbox)
                {
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        req.RequestId,
                        Success: false,
                        ErrorMessage: "Guest compute system failed to start."));
                }

                return Task.FromResult<IpcResponse?>(null);
            };

            await viewModel.HandleStartupArgumentsAsync(["--run-ephemeral", file1]);

            RecordedProgressNotification failedLaunchProgress = Assert.Single(nativeNotifications.ProgressUpdates);
            Assert.True(failedLaunchProgress.IsInitial);
            RecordedNativeNotification failureNotif = Assert.Single(nativeNotifications.Notifications);
            Assert.Equal(NativeNotificationSeverity.Error, failureNotif.Severity);
            Assert.Equal(Loc.Instance.NotifyFailedTitle, failureNotif.Title);
            Assert.Equal("Guest compute system failed to start.", failureNotif.Message);
            Assert.Equal(failedLaunchProgress.Tag, failureNotif.Tag);
            Assert.Equal(failedLaunchProgress.Group, failureNotif.Group);

            // 5. When main window is focused by the user, ZERO native notifications or progress toasts are emitted.
            backend.CustomHandler = null;
            nativeNotifications.ClearAll();
            nativeNotifications.IsMainWindowFocused = true;

            await viewModel.HandleStartupArgumentsAsync(["--run-ephemeral", file1]);

            Assert.Empty(nativeNotifications.ProgressUpdates);
            Assert.Empty(nativeNotifications.Notifications);
            Assert.Empty(nativeNotifications.RemovedNotifications);

            // 6. If the user focuses the main window before a background launch finishes, the progress toast is removed cleanly.
            nativeNotifications.ClearAll();
            nativeNotifications.IsMainWindowFocused = false;
            backend.CustomHandler = (req, _) =>
            {
                if (req.Command == IpcCommands.LaunchSandbox)
                {
                    nativeNotifications.IsMainWindowFocused = true;
                }

                return Task.FromResult<IpcResponse?>(null);
            };

            await viewModel.HandleStartupArgumentsAsync(["--run-ephemeral", file1]);

            Assert.NotEmpty(nativeNotifications.ProgressUpdates);
            Assert.Empty(nativeNotifications.Notifications);
            (string removedTag, string removedGroup) = Assert.Single(nativeNotifications.RemovedNotifications);
            Assert.Equal(nativeNotifications.ProgressUpdates[0].Tag, removedTag);
            Assert.Equal(nativeNotifications.ProgressUpdates[0].Group, removedGroup);

            // 7. Foreground launch where the newly spawned RAIL window takes foreground focus must NOT pop
            // a redundant native completion toast and must still display the in-app completion + warning toasts.
            backend.CustomHandler = null;
            nativeNotifications.ClearAll();
            viewModel.Notifications.Clear();
            nativeNotifications.IsMainWindowFocused = true;
            nativeNotifications.FocusedRailSandboxId = null;
            backend.LaunchWarningMessage = "VPN adapter offline; isolated in Air-Gapped mode.";

            void OnRailWindowCreated(string sandboxId, int count)
            {
                if (count > 0)
                {
                    nativeNotifications.IsMainWindowFocused = false;
                    nativeNotifications.FocusedRailSandboxId = sandboxId;
                }
            }

            rail.WindowCountChanged += OnRailWindowCreated;
            try
            {
                await viewModel.HandleDroppedPathsAsync([file1]);
            }
            finally
            {
                rail.WindowCountChanged -= OnRailWindowCreated;
                backend.LaunchWarningMessage = null;
                nativeNotifications.FocusedRailSandboxId = null;
            }

            Assert.Empty(nativeNotifications.ProgressUpdates);
            Assert.Empty(nativeNotifications.Notifications);
            Assert.Empty(nativeNotifications.RemovedNotifications);
            Assert.Contains(
                viewModel.Notifications,
                static n => n.Severity == ToastSeverity.Warning
                    && n.Body.Contains("VPN adapter offline; isolated in Air-Gapped mode.", StringComparison.Ordinal));
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                try
                {
                    Directory.Delete(tempDir, recursive: true);
                }
                catch (IOException)
                {
                    // Best-effort cleanup of temp launch files.
                }
            }
        }
    }

    [AvaloniaFact]
    public async Task Round10GuestAgentUnresponsiveUiUpdatesHomeSandboxesInspectorAndNotifiesOnce()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        DateTimeOffset now = DateTimeOffset.UtcNow;
        const string tempEphemeralId = "eph-temp-unresponsive";

        SandvisorStateDocument seedState = CreateSeedState(SandvisorLocalizer.EnglishLanguageCode);
        // Disable monitoring on ReviewSandboxId so we also verify ShowAgentUnresponsiveBanner suppresses ShowMonitoringDisabledBanner.
        List<SandboxProfile> updatedProfiles = [.. seedState.Sandboxes];
        int reviewIdx = updatedProfiles.FindIndex(static s => string.Equals(s.Id, ReviewSandboxId, StringComparison.OrdinalIgnoreCase));
        Assert.True(reviewIdx >= 0);
        updatedProfiles[reviewIdx] = updatedProfiles[reviewIdx] with { EnableBehaviorMonitoring = false };
        seedState = seedState with { Sandboxes = updatedProfiles };

        var unresponsivePersistent = new RunningSandboxInfo(
            SandboxId: ReviewSandboxId,
            ComputeSystemId: "vm-review-unresponsive",
            Name: "7-Zip Review Lab",
            LifecycleMode: LifecycleMode.Persistent,
            State: SandboxInstanceState.Running,
            ActiveWindowCount: 1,
            ActiveProcessCount: 1,
            LocalRdpTunnelPort: 54011,
            BorderAccentHex: "#0066CC",
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: null,
            StartedAtUtc: now,
            NetworkMode: NetworkIsolationMode.InternetOnly,
            TemplateId: CleanTemplateId,
            CanSaveState: true,
            HasPlan9Device: true,
            IsTelemetryEnabled: false,
            AgentHealth: GuestAgentHealth.Unresponsive);

        var unresponsiveTemporary = new RunningSandboxInfo(
            SandboxId: tempEphemeralId,
            ComputeSystemId: "vm-temp-unresponsive",
            Name: "rufus-4.15.exe",
            LifecycleMode: LifecycleMode.Ephemeral,
            State: SandboxInstanceState.Running,
            ActiveWindowCount: 1,
            ActiveProcessCount: 1,
            LocalRdpTunnelPort: 54012,
            BorderAccentHex: "#0F766E",
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: null,
            StartedAtUtc: now,
            NetworkMode: NetworkIsolationMode.InternetOnly,
            TemplateId: CleanTemplateId,
            CanSaveState: false,
            HasPlan9Device: true,
            IsTelemetryEnabled: true,
            AgentHealth: GuestAgentHealth.Unresponsive);

        var initialProcess = new TelemetryProcessRecord(
            ProcessId: 1001,
            ParentProcessId: 400,
            ImageName: "7zFM.exe",
            ImagePath: @"C:\Program Files\7-Zip\7zFM.exe",
            CommandLine: "\"C:\\Program Files\\7-Zip\\7zFM.exe\"",
            StartedAtUtc: now.AddMinutes(-2),
            ExitedAtUtc: null,
            ExitCode: null,
            IsAlive: true,
            IsTrackedRoot: true,
            Source: TelemetrySource.LiveKernel,
            ProcessStartKey: 1001001);

        var initialExtractableFile = new TelemetryFileEvent(
            Sequence: 1,
            TimestampUtc: now.AddMinutes(-1),
            ProcessId: 1001,
            ProcessName: "7zFM.exe",
            Action: "Created",
            Path: @"C:\Users\admin\Desktop\extracted-sample.bin",
            SizeBytes: 8192,
            Sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            CanExtract: true,
            Source: TelemetrySource.LiveKernel);

        var initialTelemetry = new SandboxTelemetrySnapshot(
            SandboxId: ReviewSandboxId,
            SandboxName: "7-Zip Review Lab",
            IsRunning: true,
            CanOfflineScan: true,
            HasOfflineScan: false,
            LastOfflineScanUtc: null,
            Processes: [initialProcess],
            Files: [initialExtractableFile],
            Registry: [],
            Network: [],
            LastSequence: 10,
            IsMonitoringEnabled: false,
            AgentHealth: GuestAgentHealth.Unresponsive);

        var backend = new RecordingBackendClient(seedState, [unresponsivePersistent, unresponsiveTemporary]);
        backend.SetTelemetry(ReviewSandboxId, initialTelemetry);

        using var rail = new RecordingRailSessionController();
        var nativeNotifications = new RecordingNativeNotificationService
        {
            IsMainWindowFocused = false,
        };
        using var viewModel = new MainViewModel(backend, rail, nativeNotifications);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 1. One-shot native warning notifications emitted when main window is hidden, never duplicated on next poll.
            Assert.Equal(2, nativeNotifications.Notifications.Count);
            RecordedNativeNotification persistentNotif = Assert.Single(
                nativeNotifications.Notifications,
                static n => string.Equals(n.SandboxIdToOpen, ReviewSandboxId, StringComparison.OrdinalIgnoreCase));
            Assert.Equal(NativeNotificationSeverity.Warning, persistentNotif.Severity);
            Assert.Equal(Loc.FormatApp("Notify.AgentUnresponsiveTitle", "7-Zip Review Lab"), persistentNotif.Title);
            Assert.Equal(Loc.Instance.NotifyAgentUnresponsiveBody, persistentNotif.Message);

            RecordedNativeNotification tempNotif = Assert.Single(
                nativeNotifications.Notifications,
                static n => string.Equals(n.SandboxIdToOpen, tempEphemeralId, StringComparison.OrdinalIgnoreCase));
            Assert.Equal(NativeNotificationSeverity.Warning, tempNotif.Severity);
            Assert.Equal(Loc.FormatApp("Notify.AgentUnresponsiveTitle", "rufus-4.15.exe"), tempNotif.Title);

            await viewModel.RefreshStateAsync();
            PumpUi(window);
            Assert.Equal(2, nativeNotifications.Notifications.Count);

            // 2. Home rows reflect unresponsive state cleanly for both persistent and temporary ephemeral sandboxes.
            foreach (string id in new[] { ReviewSandboxId, tempEphemeralId })
            {
                HomeSandboxRowViewModel row = Assert.Single(
                    viewModel.HomeSandboxes,
                    r => string.Equals(r.SandboxId, id, StringComparison.OrdinalIgnoreCase));
                Assert.True(row.IsAgentUnresponsive);
                Assert.True(row.IsDotWarn);
                Assert.False(row.IsDotOn);
                Assert.True(row.ShowAgentOfflineIcon);
                Assert.False(row.CanOpenFile);
                Assert.Equal(Loc.Instance.AgentForceStopTooltip, row.StopTooltip);
            }

            // 3. Sandboxes view: persistent shows Restart + Force Stop; temporary hides Restart; live agent actions disabled.
            viewModel.NavigateSandboxesCommand.Execute(null);
            PumpUi(window);

            viewModel.Sandboxes.SelectSandboxById(ReviewSandboxId);
            PumpUi(window);
            Assert.True(viewModel.Sandboxes.IsSelectedSandboxAgentUnresponsive);
            Assert.True(viewModel.Sandboxes.ShowSelectedAgentUnresponsiveBanner);
            Assert.True(viewModel.Sandboxes.ShowAgentRestartButton);
            Assert.False(viewModel.Sandboxes.CanHibernateSelected);
            Assert.False(viewModel.Sandboxes.CanToggleBehaviorMonitoring);
            Assert.False(viewModel.Sandboxes.CanEditLiveShares);
            Assert.False(viewModel.Sandboxes.CanLaunchSelected);
            Assert.True(viewModel.Sandboxes.CanStopSelected);
            Assert.Equal(Loc.Instance.AgentForceStopTooltip, viewModel.Sandboxes.StopTooltip);

            SandboxesView sandboxesView = FindSingleDescendant<SandboxesView>(window);
            Border? sandboxBanner = sandboxesView.FindControl<Border>("AgentUnresponsiveBanner");
            Assert.NotNull(sandboxBanner);
            Assert.True(sandboxBanner.IsVisible);

            viewModel.Sandboxes.SelectSandboxById(tempEphemeralId);
            PumpUi(window);
            Assert.True(viewModel.Sandboxes.IsSelectedSandboxTemporary);
            Assert.True(viewModel.Sandboxes.ShowSelectedAgentUnresponsiveBanner);
            Assert.False(viewModel.Sandboxes.ShowAgentRestartButton);
            Assert.Equal(Loc.Instance.AgentBannerTemporaryDesc, viewModel.Sandboxes.SelectedAgentUnresponsiveBannerDesc);
            Assert.False(viewModel.Sandboxes.CanHibernateSelected);
            Assert.False(viewModel.Sandboxes.CanToggleBehaviorMonitoring);
            Assert.False(viewModel.Sandboxes.CanEditLiveShares);
            Assert.Equal(Loc.Instance.AgentForceStopTooltip, viewModel.Sandboxes.StopTooltip);

            // 4. Inspector view: shows AgentUnresponsiveBanner (suppressing MonitoringDisabledBanner), disables live extract/dump,
            //    keeps historical rows visible, and reloads the active table page when restarted/healthy with a new process.
            viewModel.NavigateInspectorCommand.Execute(null);
            viewModel.Inspector.SelectedSandbox = Assert.Single(
                viewModel.Inspector.Sandboxes,
                static s => string.Equals(s.SandboxId, ReviewSandboxId, StringComparison.OrdinalIgnoreCase));
            viewModel.Inspector.SelectTabProcessTreeCommand.Execute(null);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);

            Assert.True(viewModel.Inspector.IsSelectedAgentUnresponsive);
            Assert.True(viewModel.Inspector.ShowAgentUnresponsiveBanner);
            Assert.False(viewModel.Inspector.ShowMonitoringDisabledBanner);
            Assert.True(viewModel.Inspector.HasExtractableFiles);
            Assert.False(viewModel.Inspector.CanExtractAllArtifacts);
            Assert.Single(viewModel.Inspector.PagedProcesses);

            viewModel.Inspector.SelectProcessRowCommand.Execute(viewModel.Inspector.PagedProcesses[0]);
            PumpUi(window);
            Assert.NotNull(viewModel.Inspector.SelectedDetail);
            Assert.True(viewModel.Inspector.SelectedDetail.CanDumpMemory);
            Assert.False(viewModel.Inspector.CanDumpSelectedProcess);

            // Flip persistent sandbox to restarted & healthy with a second process (keeping LastSequence identical to verify summary-diff reload!).
            RunningSandboxInfo restartedHealthy = unresponsivePersistent with
            {
                ComputeSystemId = "vm-review-restarted",
                AgentHealth = GuestAgentHealth.Healthy,
                IsTelemetryEnabled = true,
            };
            backend.SetRunningSandboxes([restartedHealthy, unresponsiveTemporary]);

            var restartedChildProcess = new TelemetryProcessRecord(
                ProcessId: 2048,
                ParentProcessId: 1001,
                ImageName: "7zG.exe",
                ImagePath: @"C:\Program Files\7-Zip\7zG.exe",
                CommandLine: "\"C:\\Program Files\\7-Zip\\7zG.exe\" x archive.7z",
                StartedAtUtc: now.AddSeconds(-5),
                ExitedAtUtc: null,
                ExitCode: null,
                IsAlive: true,
                IsTrackedRoot: false,
                Source: TelemetrySource.LiveKernel,
                ProcessStartKey: 2048002);

            backend.SetTelemetry(
                ReviewSandboxId,
                initialTelemetry with
                {
                    Processes = [initialProcess, restartedChildProcess],
                    IsMonitoringEnabled = true,
                    AgentHealth = GuestAgentHealth.Healthy,
                });

            int pageQueriesBeforeReload = backend.SentRequests.Count(
                static r => r.Command == IpcCommands.QuerySandboxTelemetryPage);

            await viewModel.RefreshStateAsync();
            PumpUi(window);

            int pageQueriesAfterReload = backend.SentRequests.Count(
                static r => r.Command == IpcCommands.QuerySandboxTelemetryPage);

            Assert.True(pageQueriesAfterReload > pageQueriesBeforeReload);
            Assert.False(viewModel.Inspector.IsSelectedAgentUnresponsive);
            Assert.False(viewModel.Inspector.ShowAgentUnresponsiveBanner);
            Assert.True(viewModel.Inspector.CanExtractAllArtifacts);
            Assert.True(viewModel.Inspector.CanDumpSelectedProcess);
            Assert.Equal(2, viewModel.Inspector.PagedProcesses.Count);
            Assert.Contains(viewModel.Inspector.PagedProcesses, static p => p.ProcessId == 2048);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task HostSecurityUacLeaseRetryTrayRevokeAndMultiUserAdminViewWorkCleanly()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        // 1. Real NamedPipeBackendClient transparent UAC lease retry, cancel handling, concurrent serialization, and revoke.
        string pipeName = $"Sandvisor.SecurityRetry.{Guid.NewGuid():N}";
        var currentUserSid = new SecurityIdentifier(PipeSecurityHelper.GetCurrentUserSid());
        using var serverCts = CancellationTokenSource.CreateLinkedTokenSource(ct);

        bool adminLeaseGranted = false;
        List<IpcRequest> pipeRequests = [];
        object pipeSync = new();
        TaskCompletionSource<bool>? bothConcurrentReceived = null;

        Task pipeServerTask = Task.Run(async () =>
        {
            while (!serverCts.IsCancellationRequested)
            {
                using NamedPipeServerStream serverPipe = PipeSecurityHelper.CreateAuthenticatedServerPipe(
                    pipeName,
                    allowedUserSid: currentUserSid);
                try
                {
                    await serverPipe.WaitForConnectionAsync(serverCts.Token);

                    IpcRequest? req = await IpcFraming.ReceiveAsync(
                        serverPipe,
                        SandvisorIpcJsonContext.Default.IpcRequest,
                        serverCts.Token);
                    if (req is null)
                    {
                        continue;
                    }

                    // Verify client connected with Impersonation level so service-side RunAsClient works
                    // (Windows requires at least one read before ImpersonateNamedPipeClient).
                    bool impersonationSucceeded = false;
                    serverPipe.RunAsClient(() => impersonationSucceeded = true);
                    Assert.True(impersonationSucceeded);

                    IpcResponse resp;
                    lock (pipeSync)
                    {
                        pipeRequests.Add(req);
                        if (string.Equals(req.Command, IpcCommands.RevokeAdminSession, StringComparison.Ordinal))
                        {
                            adminLeaseGranted = false;
                            resp = new IpcResponse(req.RequestId, Success: true, HasAdminAccess: false);
                        }
                        else if (!adminLeaseGranted)
                        {
                            resp = new IpcResponse(
                                req.RequestId,
                                Success: false,
                                ErrorMessage: "Administrator elevation required.",
                                ErrorCode: IpcErrorCodes.ElevationRequired,
                                HasAdminAccess: false);
                        }
                        else
                        {
                            resp = new IpcResponse(req.RequestId, Success: true, HasAdminAccess: true);
                        }

                        if (bothConcurrentReceived is not null
                            && pipeRequests.Any(static r => r.RequestId == "req-concurrent-a")
                            && pipeRequests.Any(static r => r.RequestId == "req-concurrent-b"))
                        {
                            bothConcurrentReceived.TrySetResult(true);
                        }
                    }

                    await IpcFraming.SendAsync(serverPipe, resp, SandvisorIpcJsonContext.Default.IpcResponse, serverCts.Token);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }, ct);

        try
        {
            int elevationCalls = 0;
            bool approveNextElevation = false;
            TaskCompletionSource<bool>? elevationGateRelease = null;

            using var pipeClient = new NamedPipeBackendClient(
                pipeName,
                requestAdminElevationAsync: async token =>
                {
                    Interlocked.Increment(ref elevationCalls);
                    TaskCompletionSource<bool>? gate = elevationGateRelease;
                    if (gate is not null)
                    {
                        await gate.Task.WaitAsync(token);
                    }

                    bool approved = approveNextElevation;
                    if (approved)
                    {
                        lock (pipeSync)
                        {
                            adminLeaseGranted = true;
                        }
                    }

                    return approved;
                });

            SandvisorGlobalSettings toggledSettings = new SandvisorGlobalSettings(SandvisorConstants.DefaultDataRoot) with
            {
                EnableWarmStandby = false,
            };

            // 1a. Cancelled UAC returns ElevationRequired cleanly without retrying.
            IpcResponse cancelledResp = await pipeClient.SendAsync(
                new IpcRequest("req-uac-cancel", IpcCommands.UpdateSettings, Settings: toggledSettings),
                ct);
            Assert.False(cancelledResp.Success);
            Assert.Equal(IpcErrorCodes.ElevationRequired, cancelledResp.ErrorCode);
            Assert.Equal(1, Volatile.Read(ref elevationCalls));
            lock (pipeSync)
            {
                Assert.Single(pipeRequests, static r => r.RequestId == "req-uac-cancel");
            }

            // 1b. Approved UAC retries the EXACT same request once and succeeds.
            approveNextElevation = true;
            IpcResponse retriedResp = await pipeClient.SendAsync(
                new IpcRequest("req-uac-retry", IpcCommands.UpdateSettings, Settings: toggledSettings),
                ct);
            Assert.True(retriedResp.Success);
            Assert.True(retriedResp.HasAdminAccess);
            Assert.Equal(2, Volatile.Read(ref elevationCalls));
            lock (pipeSync)
            {
                List<IpcRequest> matching = pipeRequests.Where(static r => r.RequestId == "req-uac-retry").ToList();
                Assert.Equal(2, matching.Count);
                Assert.All(matching, static r =>
                {
                    Assert.Equal(IpcCommands.UpdateSettings, r.Command);
                    Assert.NotNull(r.Settings);
                    Assert.False(r.Settings.EnableWarmStandby);
                });
            }

            // 1c. RevokeAdminSession clears server lease.
            await pipeClient.RevokeAdminSessionAsync(ct);
            lock (pipeSync)
            {
                Assert.False(adminLeaseGranted);
                Assert.Contains(pipeRequests, static r => r.Command == IpcCommands.RevokeAdminSession);
            }

            // 1d. Concurrent ElevationRequired calls serialize behind _elevationGate so only ONE UAC prompt fires.
            int elevationBeforeConcurrent = Volatile.Read(ref elevationCalls);
            bothConcurrentReceived = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            elevationGateRelease = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            Task<IpcResponse> concurrentA = pipeClient.SendAsync(
                new IpcRequest("req-concurrent-a", IpcCommands.UpdateSettings, Settings: toggledSettings),
                ct);
            Task<IpcResponse> concurrentB = pipeClient.SendAsync(
                new IpcRequest("req-concurrent-b", IpcCommands.UpdateSettings, Settings: toggledSettings),
                ct);
            await bothConcurrentReceived.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
            elevationGateRelease.TrySetResult(true);
            IpcResponse[] concurrentResults = await Task.WhenAll(concurrentA, concurrentB);
            elevationGateRelease = null;
            bothConcurrentReceived = null;

            Assert.All(concurrentResults, static r => Assert.True(r.Success));
            Assert.Equal(elevationBeforeConcurrent + 1, Volatile.Read(ref elevationCalls));
        }
        finally
        {
            await serverCts.CancelAsync();
            try
            {
                await pipeServerTask;
            }
            catch (OperationCanceledException)
            {
            }
        }

        // 2-4. Headless UI verification for graceful UAC cancel revert, Settings OpenDataFolder removal,
        //      Multi-user Admin View shield button, and Hide-to-Tray admin lease revocation.
        DateTimeOffset now = DateTimeOffset.UtcNow;
        SandvisorStateDocument seedState = CreateSeedState(SandvisorLocalizer.EnglishLanguageCode);
        var otherUserSandbox = new SandboxProfile(
            Id: "sbx-other-user",
            Name: "Colleague Sandbox",
            TemplateId: "tpl-clean",
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: @"C:\ProgramData\Sandvisor\Sandboxes\sbx-other-user\disk.vhdx",
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#10B981",
            PinnedOnHome: false,
            CreatedAtUtc: now,
            LastUsedAtUtc: now,
            OwnerSid: "S-1-5-21-9999-8888-7777-1002");

        var backend = new RecordingBackendClient(seedState)
        {
            HasAdminAccess = false,
            HasOtherUsersResources = false,
        };
        backend.AdminSessionRequestHandler = _ =>
        {
            backend.UpdateState(s => s.Sandboxes.Any(x => x.Id == otherUserSandbox.Id)
                ? s
                : s with { Sandboxes = [.. s.Sandboxes, otherUserSandbox] });
            return Task.FromResult(true);
        };

        var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false)
        {
            HideToTrayOnClose = true,
        };

        try
        {
            window.Show();
            await window.InitializeAsync();
            PumpUi(window);

            // 2. UAC cancel on EnableWarmStandby reverts cleanly with calm toast and NO error modal dialog.
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.Settings.EnableWarmStandby);
            backend.CustomHandler = (req, _) =>
            {
                if (req.Command == IpcCommands.UpdateSettings)
                {
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        req.RequestId,
                        Success: false,
                        ErrorMessage: "Administrator elevation required.",
                        ErrorCode: IpcErrorCodes.ElevationRequired));
                }

                return Task.FromResult<IpcResponse?>(null);
            };

            viewModel.Settings.EnableWarmStandby = false;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            Assert.True(viewModel.Settings.EnableWarmStandby);
            Assert.False(viewModel.HasActiveDialog);
            Assert.Contains(
                viewModel.Notifications,
                static t => !t.IsError && string.Equals(t.Body, Loc.Instance.CommonElevationCancelled, StringComparison.Ordinal));
            backend.CustomHandler = null;

            // 4. OpenDataFolder command & button are removed from SettingsView while ExportDiagnostics remains intact.
            Assert.Null(typeof(SettingsViewModel).GetProperty("OpenDataFolderCommand"));
            SettingsView settingsView = Assert.Single(window.GetVisualDescendants().OfType<SettingsView>());
            List<Button> settingsButtons = settingsView.GetVisualDescendants().OfType<Button>().ToList();

            Assert.DoesNotContain(
                settingsButtons,
                static b => b.GetVisualDescendants().OfType<SvgIcon>().Any(static icon => icon.Kind == IconKind.Folder));

            Button exportDiagnosticsBtn = Assert.Single(
                settingsButtons,
                b => ReferenceEquals(b.Command, viewModel.Settings.ExportDiagnosticsCommand));
            Assert.True(exportDiagnosticsBtn.IsEffectivelyVisible);
            Assert.True(exportDiagnosticsBtn.IsEnabled);

            Button changeFolderBtn = Assert.Single(
                settingsButtons,
                static b => string.Equals(b.Content as string, Loc.Instance.SettingsChangeFolderTooltip, StringComparison.Ordinal));
            Assert.True(changeFolderBtn.IsEffectivelyVisible);

            // 3. Multi-user Admin View shield button visibility, elevation acquisition, and Hide-to-Tray lease revocation.
            viewModel.NavigateSandboxesCommand.Execute(null);
            PumpUi(window);

            SandboxesView sandboxesView = Assert.Single(window.GetVisualDescendants().OfType<SandboxesView>());
            Button? adminViewBtn = sandboxesView.FindControl<Button>("AdminViewButton");
            Assert.NotNull(adminViewBtn);

            // Single-user machine (HasOtherUsersResources == false): shield button is hidden.
            Assert.False(viewModel.ShowAdminViewButton);
            Assert.False(viewModel.Sandboxes.ShowAdminViewButton);
            Assert.False(adminViewBtn.IsEffectivelyVisible);

            // Multi-user machine without admin lease: shield button appears with localized tooltip.
            backend.HasOtherUsersResources = true;
            backend.HasAdminAccess = false;
            await viewModel.RefreshStateAsync(ct);
            PumpUi(window);

            Assert.True(viewModel.ShowAdminViewButton);
            Assert.True(viewModel.Sandboxes.ShowAdminViewButton);
            Assert.True(adminViewBtn.IsEffectivelyVisible);
            Assert.Equal(Loc.Instance.SandboxesAdminViewTooltip, ToolTip.GetTip(adminViewBtn));

            // Clicking shield acquires Admin lease, reveals other users' sandboxes, and hides shield button.
            await viewModel.Sandboxes.RequestAdminViewCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Equal(1, backend.AdminSessionRequestCount);
            Assert.True(viewModel.HasAdminAccess);
            Assert.False(viewModel.ShowAdminViewButton);
            Assert.False(viewModel.Sandboxes.ShowAdminViewButton);
            Assert.False(adminViewBtn.IsEffectivelyVisible);
            Assert.Contains(viewModel.Sandboxes.Sandboxes, s => s.Id == otherUserSandbox.Id);

            // Direct OnHiddenToTrayAsync revokes Admin lease and resets HasAdminAccess = false.
            await viewModel.OnHiddenToTrayAsync();
            PumpUi(window);

            Assert.Equal(1, backend.AdminSessionRevokeCount);
            Assert.Contains(backend.SentRequests, static r => r.Command == IpcCommands.RevokeAdminSession);
            Assert.False(viewModel.HasAdminAccess);
            Assert.True(viewModel.ShowAdminViewButton);
            Assert.True(adminViewBtn.IsEffectivelyVisible);

            // Window hide-to-tray (Close with HideToTrayOnClose=true) also revokes Admin lease, and RestoreFromTray refreshes state.
            await viewModel.RequestAdminViewCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.True(viewModel.HasAdminAccess);

            int statusCallsBeforeHide = backend.SentRequests.Count(static r => r.Command == IpcCommands.GetStatus);
            window.Close();
            PumpUi(window);

            Assert.False(window.IsVisible);
            Assert.Equal(2, backend.AdminSessionRevokeCount);
            Assert.False(viewModel.HasAdminAccess);

            window.RestoreFromTray();
            PumpUi(window);

            Assert.True(window.IsVisible);
            Assert.True(backend.SentRequests.Count(static r => r.Command == IpcCommands.GetStatus) > statusCallsBeforeHide);
            Assert.False(viewModel.HasAdminAccess);
            Assert.True(adminViewBtn.IsEffectivelyVisible);

            // 5. Server-populated FileSizeBytes renders exact formatted disk sizes across Home, Templates, and Snapshots
            //    even when local VHDX paths are unreadable/non-existent (Admin-only ProgramData).
            const long templateBytes = 3L * 1024 * 1024 * 1024;
            const long sandboxBytes = 1536L * 1024 * 1024;
            const long snapshotBytes = 512L * 1024 * 1024;
            var adminOnlySnapshot = new SnapshotRecord(
                Id: "snap-admin-only",
                Name: "Clean Checkpoint",
                FrozenVhdxPath: @"Z:\NonExistentAdminOnly\snapshots\snap-admin-only.vhdx",
                CreatedAtUtc: now,
                FileSizeBytes: snapshotBytes);

            backend.UpdateState(s => s with
            {
                Templates = s.Templates
                    .Select(t => string.Equals(t.Id, CleanTemplateId, StringComparison.OrdinalIgnoreCase)
                        ? t with
                        {
                            VhdxPath = @"Z:\NonExistentAdminOnly\templates\clean.vhdx",
                            FileSizeBytes = templateBytes,
                        }
                        : t)
                    .ToList(),
                Sandboxes = s.Sandboxes
                    .Select(sb => string.Equals(sb.Id, ReviewSandboxId, StringComparison.OrdinalIgnoreCase)
                        ? sb with
                        {
                            ActiveVhdxPath = @"Z:\NonExistentAdminOnly\sandboxes\review.vhdx",
                            FileSizeBytes = sandboxBytes,
                            Snapshots = [adminOnlySnapshot],
                        }
                        : sb)
                    .ToList(),
            });

            await viewModel.RefreshStateAsync(ct);
            PumpUi(window);

            string expectedTemplateSize = HomeSandboxRowViewModel.FormatDiskBytes(templateBytes);
            string expectedSandboxSize = HomeSandboxRowViewModel.FormatDiskBytes(sandboxBytes);
            string expectedSnapshotSize = HomeSandboxRowViewModel.FormatDiskBytes(snapshotBytes);

            viewModel.NavigateTemplatesCommand.Execute(null);
            PumpUi(window);
            TemplateItemViewModel cleanTemplateRow = Assert.Single(
                viewModel.Library.Templates,
                static t => string.Equals(t.Id, CleanTemplateId, StringComparison.OrdinalIgnoreCase));
            Assert.Equal(templateBytes, cleanTemplateRow.DiskSizeBytes);
            Assert.Equal(expectedTemplateSize, cleanTemplateRow.DiskSizeText);
            Assert.NotEqual("—", cleanTemplateRow.DiskSizeText);
            TemplatesView templatesView = Assert.Single(window.GetVisualDescendants().OfType<TemplatesView>());
            Assert.Contains(
                templatesView.GetVisualDescendants().OfType<TextBlock>(),
                tb => tb.IsEffectivelyVisible && string.Equals(tb.Text, expectedTemplateSize, StringComparison.Ordinal));

            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);
            HomeSandboxRowViewModel reviewHomeRow = Assert.Single(
                viewModel.HomeSandboxes,
                static r => string.Equals(r.SandboxId, ReviewSandboxId, StringComparison.OrdinalIgnoreCase));
            Assert.True(reviewHomeRow.HasDiskSize);
            Assert.Equal(sandboxBytes, reviewHomeRow.DiskSizeBytes);
            Assert.Equal(expectedSandboxSize, reviewHomeRow.DiskSizeText);
            HomeView homeView = Assert.Single(window.GetVisualDescendants().OfType<HomeView>());
            Assert.Contains(
                homeView.GetVisualDescendants().OfType<TextBlock>(),
                tb => tb.IsEffectivelyVisible && string.Equals(tb.Text, expectedSandboxSize, StringComparison.Ordinal));

            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectSandboxById(ReviewSandboxId);
            viewModel.Sandboxes.SelectTabSnapshotsCommand.Execute(null);
            PumpUi(window);
            SnapshotItemViewModel renderedSnapshot = Assert.Single(
                viewModel.Sandboxes.EditSnapshots,
                static s => string.Equals(s.Id, "snap-admin-only", StringComparison.OrdinalIgnoreCase));
            Assert.Equal(snapshotBytes, renderedSnapshot.FileSizeBytes);
            Assert.Contains(expectedSnapshotSize, renderedSnapshot.SubtitleText, StringComparison.Ordinal);
            Assert.Contains(
                sandboxesView.GetVisualDescendants().OfType<TextBlock>(),
                tb => tb.IsEffectivelyVisible && string.Equals(tb.Text, renderedSnapshot.SubtitleText, StringComparison.Ordinal));

            // 6. UAC cancel on ActivityViewModel.ClearAsync, LibraryViewModel, and OnboardingViewModel
            //    keeps existing state intact and shows calm info toast without a modal error dialog.
            await viewModel.Activity.RefreshFromServiceAsync(ct);
            viewModel.Activity.RecordClientEvent(ActivityCategory.Sandbox, ActivitySeverity.Info, "Local client entry");
            int entryCountBeforeClear = viewModel.Activity.VisibleEntries.Count;
            Assert.True(entryCountBeforeClear >= 3);

            viewModel.Notifications.Clear();
            backend.CustomHandler = (req, _) =>
            {
                if (req.Command is IpcCommands.ClearActivityLog or IpcCommands.InspectIso)
                {
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        req.RequestId,
                        Success: false,
                        ErrorMessage: "Administrator elevation required.",
                        ErrorCode: IpcErrorCodes.ElevationRequired));
                }

                return Task.FromResult<IpcResponse?>(null);
            };

            await viewModel.Activity.ClearCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Equal(entryCountBeforeClear, viewModel.Activity.VisibleEntries.Count);
            Assert.Contains(
                viewModel.Activity.VisibleEntries,
                static e => string.Equals(e.Title, "Local client entry", StringComparison.Ordinal));
            Assert.False(viewModel.HasActiveDialog);
            Assert.Contains(
                viewModel.Notifications,
                static t => !t.IsError && string.Equals(t.Body, Loc.Instance.CommonElevationCancelled, StringComparison.Ordinal));

            viewModel.Notifications.Clear();
            viewModel.Library.IsoPath = @"C:\temp\win11-test.iso";
            await viewModel.Library.InspectIsoCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.False(viewModel.Library.IsInspecting);
            Assert.False(viewModel.HasActiveDialog);
            Assert.Contains(
                viewModel.Notifications,
                static t => !t.IsError && string.Equals(t.Body, Loc.Instance.CommonElevationCancelled, StringComparison.Ordinal));

            viewModel.Notifications.Clear();
            await viewModel.Onboarding.InspectIsoAsync(@"C:\temp\win11-test.iso", ct);
            PumpUi(window);

            Assert.False(viewModel.Onboarding.IsInspecting);
            Assert.False(viewModel.HasActiveDialog);
            Assert.Contains(
                viewModel.Notifications,
                static t => !t.IsError && string.Equals(t.Body, Loc.Instance.CommonElevationCancelled, StringComparison.Ordinal));
            backend.CustomHandler = null;

            // 7. Non-admin setting edit preserves non-preset admin fields (e.g. TemplateProcessorCount == 12)
            //    and null DefaultTemplateId untouched in UpdateSettings without phantom admin diffs.
            backend.UpdateState(s => s with
            {
                Settings = s.Settings with
                {
                    TemplateProcessorCount = 12,
                    TemplateMemoryLimitMb = 12288,
                    MaxTelemetryStorageMb = 1500,
                    DefaultTemplateId = null,
                    EnableAnimations = true,
                },
            });

            await viewModel.RefreshStateAsync(ct);
            PumpUi(window);

            viewModel.Settings.EnableAnimations = false;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            SandvisorGlobalSettings persistedNonAdmin = backend.SentRequests
                .Last(static r => r.Command == IpcCommands.UpdateSettings)
                .Settings!;
            Assert.False(persistedNonAdmin.EnableAnimations);
            Assert.Equal(12, persistedNonAdmin.TemplateProcessorCount);
            Assert.Equal(12288, persistedNonAdmin.TemplateMemoryLimitMb);
            Assert.Equal(1500, persistedNonAdmin.MaxTelemetryStorageMb);
            Assert.Null(persistedNonAdmin.DefaultTemplateId);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    private static string[] GetVisibleNetworkModeOrder(NetworkConfigEditor editor)
    {
        return editor.GetVisualDescendants()
            .OfType<Button>()
            .Where(static b => b.IsEffectivelyVisible && b.Classes.Contains("ChoiceCard"))
            .Select(static b => (string)b.CommandParameter!)
            .ToArray();
    }

    private static void AssertNatRuleSectionsVisibility(NetworkConfigEditor editor, bool expectedVisible)
    {
        bool whitelistVisible = editor.GetVisualDescendants()
            .OfType<TextBlock>()
            .Any(static tb => tb.IsEffectivelyVisible
                && string.Equals(tb.Text, Loc.Instance.NetworkWhitelistSectionTitle, StringComparison.Ordinal));
        bool portForwardingVisible = editor.GetVisualDescendants()
            .OfType<TextBlock>()
            .Any(static tb => tb.IsEffectivelyVisible
                && string.Equals(tb.Text, Loc.Instance.NetworkPortMappingsSectionTitle, StringComparison.Ordinal));

        Assert.Equal(expectedVisible, whitelistVisible);
        Assert.Equal(expectedVisible, portForwardingVisible);
    }

    private sealed class FakeModernContextMenuService : IModernContextMenuService
    {
        private readonly Lock _sync = new();

        public FakeModernContextMenuService(bool canRegister, bool installed = false)
        {
            CanRegister = canRegister;
            Installed = installed;
        }

        public bool CanRegister { get; set; }

        public bool Installed { get; set; }

        public ContextMenuOperationResult NextInstallResult { get; set; } = new(Success: true);

        public ContextMenuOperationResult NextUninstallResult { get; set; } = new(Success: true);

        public Action? OnInstallEntered { get; set; }

        public int InstallCallCount { get; private set; }

        public int UninstallCallCount { get; private set; }

        public int LegacyCleanupCallCount { get; private set; }

        public string? LastInstallDirectory { get; private set; }

        public bool? LastUninstallAllUsers { get; private set; }

        public int LastInstallThreadId { get; private set; }

        public int LastUninstallThreadId { get; private set; }

        public bool CanRegisterInDirectory(string installDirectory)
        {
            lock (_sync)
            {
                return CanRegister;
            }
        }

        public bool IsInstalled(string installDirectory)
        {
            lock (_sync)
            {
                return Installed;
            }
        }

        public ContextMenuOperationResult Install(string installDirectory)
        {
            OnInstallEntered?.Invoke();

            lock (_sync)
            {
                InstallCallCount++;
                LastInstallDirectory = installDirectory;
                LastInstallThreadId = Environment.CurrentManagedThreadId;
                if (NextInstallResult.Success)
                {
                    Installed = true;
                }

                return NextInstallResult;
            }
        }

        public ContextMenuOperationResult Uninstall(bool allUsers = false)
        {
            lock (_sync)
            {
                UninstallCallCount++;
                LastUninstallAllUsers = allUsers;
                LastUninstallThreadId = Environment.CurrentManagedThreadId;
                if (NextUninstallResult.Success)
                {
                    Installed = false;
                }

                return NextUninstallResult;
            }
        }

        public void RemoveLegacyClassicContextMenuKeys()
        {
            lock (_sync)
            {
                LegacyCleanupCallCount++;
            }
        }
    }

    [AvaloniaFact]
    public async Task SettingsExplorerContextMenuToggleReflectsAvailabilityPersistsModernSettingAndRevertsOnFailure()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        // 1. Unsigned local build: toggle is disabled with clear tooltip & subtitle across all 4 locales.
        var unsignedBackend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.EnglishLanguageCode));
        using var unsignedRail = new RecordingRailSessionController();
        var unsignedService = new FakeModernContextMenuService(canRegister: false, installed: false);
        using var unsignedVm = new MainViewModel(unsignedBackend, unsignedRail, contextMenuService: unsignedService);
        var unsignedWindow = new MainWindow(unsignedVm, ownsViewModel: false, enableBackgroundPolling: false);
        unsignedWindow.Show();
        try
        {
            await unsignedVm.RefreshStateAsync();
            await unsignedVm.WaitForStartupContextMenuCheckAsync();
            unsignedVm.NavigateSettingsCommand.Execute(null);
            PumpUi(unsignedWindow);

            SettingsView settingsView = FindSingleDescendant<SettingsView>(unsignedWindow);
            ToggleButton? toggle = settingsView.FindControl<ToggleButton>("ExplorerContextMenuToggle");
            TextBlock? subtitle = settingsView.FindControl<TextBlock>("ExplorerContextMenuSubtitle");

            Assert.NotNull(toggle);
            Assert.NotNull(subtitle);
            Assert.False(unsignedVm.Settings.IsContextMenuAvailable);
            Assert.False(unsignedVm.Settings.IsContextMenuInstalled);
            Assert.False(toggle.IsEnabled);
            Assert.Equal(false, toggle.IsChecked);
            Assert.True(ToolTip.GetShowOnDisabled(toggle));
            Assert.Equal("Requires a signed release build", ToolTip.GetTip(toggle));
            Assert.Equal("Requires a signed release build", subtitle.Text);
            Assert.Single(
                settingsView.GetVisualDescendants().OfType<TextBlock>(),
                static tb => string.Equals(tb.Text, "Explorer context menu", StringComparison.Ordinal));
            Assert.Equal(1, unsignedService.LegacyCleanupCallCount);
            Assert.Equal(0, unsignedService.InstallCallCount);

            (string Code, string ExpectedTitle, string ExpectedUnavailable)[] expectedLocales =
            [
                (SandvisorLocalizer.EnglishLanguageCode, "Explorer context menu", "Requires a signed release build"),
                (SandvisorLocalizer.SimplifiedChineseLanguageCode, "资源管理器右键菜单", "仅正式签名版支持注册 Win11 右键菜单"),
                (SandvisorLocalizer.TraditionalChineseLanguageCode, "檔案總管右鍵選單", "僅正式簽名版支援註冊 Win11 右鍵選單"),
                (SandvisorLocalizer.JapaneseLanguageCode, "エクスプローラーの右クリックメニュー", "署名済みリリースビルドでのみ利用できます"),
            ];

            foreach ((string code, string expectedTitle, string expectedUnavailable) in expectedLocales)
            {
                SandvisorLocalizer.SetLanguage(code);
                PumpUi(unsignedWindow);

                Assert.Equal(expectedTitle, Loc.Instance.SettingsExplorerMenuLabel);
                Assert.Equal(expectedUnavailable, subtitle.Text);
                Assert.Equal(expectedUnavailable, ToolTip.GetTip(toggle));
                Assert.DoesNotContain('·', Loc.Instance.SettingsExplorerMenuLabel);
                Assert.DoesNotContain('·', subtitle.Text ?? string.Empty);
                Assert.DoesNotContain("Classic", Loc.Instance.SettingsExplorerMenuLabel, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("旧版", Loc.Instance.SettingsExplorerMenuLabel, StringComparison.Ordinal);
            }
        }
        finally
        {
            unsignedWindow.AllowExit = true;
            unsignedWindow.Close();
        }

        // 2. Signed release build: toggle runs Install/Uninstall off UI thread, persists ModernContextMenuInstalled,
        //    and reverts cleanly with error dialog on failure.
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        SandvisorStateDocument signedSeed = CreateSeedState(SandvisorLocalizer.EnglishLanguageCode);
        var signedBackend = new RecordingBackendClient(signedSeed with
        {
            Settings = signedSeed.Settings with { ModernContextMenuInstalled = false },
        });
        using var signedRail = new RecordingRailSessionController();
        var signedService = new FakeModernContextMenuService(canRegister: true, installed: false);
        using var signedVm = new MainViewModel(signedBackend, signedRail, contextMenuService: signedService);
        var signedWindow = new MainWindow(signedVm, ownsViewModel: false, enableBackgroundPolling: false);
        signedWindow.Show();
        try
        {
            await signedVm.RefreshStateAsync();
            await signedVm.WaitForStartupContextMenuCheckAsync();
            signedVm.NavigateSettingsCommand.Execute(null);
            PumpUi(signedWindow);

            SettingsView settingsView = FindSingleDescendant<SettingsView>(signedWindow);
            ToggleButton toggle = Assert.IsType<ToggleButton>(settingsView.FindControl<ToggleButton>("ExplorerContextMenuToggle"));
            TextBlock subtitle = Assert.IsType<TextBlock>(settingsView.FindControl<TextBlock>("ExplorerContextMenuSubtitle"));

            Assert.True(signedVm.Settings.IsContextMenuAvailable);
            Assert.True(toggle.IsEnabled);
            Assert.Equal(false, toggle.IsChecked);
            Assert.Null(ToolTip.GetTip(toggle));
            Assert.Equal(Loc.Instance.SettingsContextMenuDisabledSub, subtitle.Text);

            int uiThreadId = Environment.CurrentManagedThreadId;

            // Enable via the bound ToggleButton.
            toggle.IsChecked = true;
            PumpUi(signedWindow);
            await signedVm.Settings.WaitForPendingSaveAsync();
            PumpUi(signedWindow);

            Assert.Equal(1, signedService.InstallCallCount);
            Assert.Equal(AppContext.BaseDirectory, signedService.LastInstallDirectory);
            Assert.NotEqual(uiThreadId, signedService.LastInstallThreadId);
            Assert.True(signedVm.Settings.IsContextMenuInstalled);
            Assert.Equal(true, toggle.IsChecked);
            Assert.True(toggle.IsEnabled);
            Assert.Equal(Loc.Instance.SettingsContextMenuEnabledSub, subtitle.Text);
            Assert.Contains(
                signedVm.Notifications,
                n => string.Equals(n.Body, Loc.Instance.SettingsContextMenuEnabledStatus, StringComparison.Ordinal));
            SandvisorGlobalSettings persistedAfterEnable = signedBackend.SentRequests
                .Last(static r => r.Command == IpcCommands.UpdateSettings)
                .Settings!;
            Assert.True(persistedAfterEnable.ModernContextMenuInstalled);

            // Uninstall failure reverts toggle, shows clear error dialog, and does not persist false.
            int updateCountBeforeFailure = signedBackend.SentRequests.Count(static r => r.Command == IpcCommands.UpdateSettings);
            signedService.NextUninstallResult = new ContextMenuOperationResult(Success: false, ErrorMessage: "Package busy");
            toggle.IsChecked = false;
            PumpUi(signedWindow);
            await signedVm.Settings.WaitForPendingContextMenuOperationAsync();
            PumpUi(signedWindow);

            Assert.Equal(1, signedService.UninstallCallCount);
            Assert.Equal(false, signedService.LastUninstallAllUsers);
            Assert.NotEqual(uiThreadId, signedService.LastUninstallThreadId);
            Assert.True(signedVm.Settings.IsContextMenuInstalled);
            Assert.Equal(true, toggle.IsChecked);
            Assert.True(signedVm.HasActiveDialog);
            Assert.Equal("Package busy", signedVm.ActiveDialog?.Message);
            Assert.Equal(
                updateCountBeforeFailure,
                signedBackend.SentRequests.Count(static r => r.Command == IpcCommands.UpdateSettings));

            signedVm.ActiveDialog!.ExecutePrimaryCommand.Execute(null);
            PumpUi(signedWindow);
            Assert.False(signedVm.HasActiveDialog);

            // Successful disable persists ModernContextMenuInstalled = false.
            signedService.NextUninstallResult = new ContextMenuOperationResult(Success: true);
            toggle.IsChecked = false;
            PumpUi(signedWindow);
            await signedVm.Settings.WaitForPendingSaveAsync();
            PumpUi(signedWindow);

            Assert.Equal(2, signedService.UninstallCallCount);
            Assert.Equal(false, signedService.LastUninstallAllUsers);
            Assert.False(signedVm.Settings.IsContextMenuInstalled);
            Assert.Equal(false, toggle.IsChecked);
            Assert.Equal(Loc.Instance.SettingsContextMenuDisabledSub, subtitle.Text);
            SandvisorGlobalSettings persistedAfterDisable = signedBackend.SentRequests
                .Last(static r => r.Command == IpcCommands.UpdateSettings)
                .Settings!;
            Assert.False(persistedAfterDisable.ModernContextMenuInstalled);
        }
        finally
        {
            signedWindow.AllowExit = true;
            signedWindow.Close();
        }
    }

    [AvaloniaFact]
    public async Task StartupContextMenuSelfCheckRegistersForCurrentUserWhenEnabledAndSkipsWhenDisabledOrUnsigned()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        // 1. Signed build + ModernContextMenuInstalled == true + not yet installed -> auto-registers once & refreshes Settings.
        SandvisorStateDocument seed = CreateSeedState(SandvisorLocalizer.EnglishLanguageCode);
        SandvisorStateDocument enabledState = seed with
        {
            Settings = seed.Settings with { ModernContextMenuInstalled = true },
        };
        var autoBackend = new RecordingBackendClient(enabledState);
        using var autoRail = new RecordingRailSessionController();
        var autoService = new FakeModernContextMenuService(canRegister: true, installed: false);
        using var autoVm = new MainViewModel(autoBackend, autoRail, contextMenuService: autoService);

        Assert.True(autoVm.Settings.IsContextMenuAvailable);
        Assert.False(autoVm.Settings.IsContextMenuInstalled);

        await autoVm.RefreshStateAsync();
        await autoVm.WaitForStartupContextMenuCheckAsync();

        Assert.Equal(1, autoService.LegacyCleanupCallCount);
        Assert.Equal(1, autoService.InstallCallCount);
        Assert.Equal(AppContext.BaseDirectory, autoService.LastInstallDirectory);
        Assert.True(autoVm.Settings.IsContextMenuInstalled);
        Assert.Equal(Loc.Instance.SettingsContextMenuEnabledSub, autoVm.Settings.ContextMenuSubtitle);

        // Subsequent poll ticks must NOT re-run the once-per-launch self-check.
        await autoVm.RefreshStateAsync();
        await autoVm.WaitForStartupContextMenuCheckAsync();
        Assert.Equal(1, autoService.LegacyCleanupCallCount);
        Assert.Equal(1, autoService.InstallCallCount);

        // 2. Signed build + ModernContextMenuInstalled == false -> cleans legacy keys only, does NOT auto-install.
        SandvisorStateDocument disabledState = seed with
        {
            Settings = seed.Settings with { ModernContextMenuInstalled = false },
        };
        var optOutBackend = new RecordingBackendClient(disabledState);
        using var optOutRail = new RecordingRailSessionController();
        var optOutService = new FakeModernContextMenuService(canRegister: true, installed: false);
        using var optOutVm = new MainViewModel(optOutBackend, optOutRail, contextMenuService: optOutService);

        await optOutVm.RefreshStateAsync();
        await optOutVm.WaitForStartupContextMenuCheckAsync();

        Assert.Equal(1, optOutService.LegacyCleanupCallCount);
        Assert.Equal(0, optOutService.InstallCallCount);
        Assert.False(optOutVm.Settings.IsContextMenuInstalled);

        // 3. Unsigned local build + ModernContextMenuInstalled == true -> cleans legacy keys only, skips Install cleanly.
        var unsignedBackend = new RecordingBackendClient(enabledState);
        using var unsignedRail = new RecordingRailSessionController();
        var unsignedService = new FakeModernContextMenuService(canRegister: false, installed: false);
        using var unsignedVm = new MainViewModel(unsignedBackend, unsignedRail, contextMenuService: unsignedService);

        await unsignedVm.RefreshStateAsync();
        await unsignedVm.WaitForStartupContextMenuCheckAsync();

        Assert.Equal(1, unsignedService.LegacyCleanupCallCount);
        Assert.Equal(0, unsignedService.InstallCallCount);
        Assert.False(unsignedVm.Settings.IsContextMenuAvailable);
        Assert.False(unsignedVm.Settings.IsContextMenuInstalled);

        // 4. WaitForPendingSaveAsync() on the UI thread completes cleanly without deadlocking while
        //    RunStartupContextMenuSelfCheckAsync is actively executing Install off the UI thread.
        using var installEntered = new ManualResetEventSlim(initialState: false);
        using var releaseInstall = new ManualResetEventSlim(initialState: false);
        var concurrentBackend = new RecordingBackendClient(enabledState);
        using var concurrentRail = new RecordingRailSessionController();
        var concurrentService = new FakeModernContextMenuService(canRegister: true, installed: false)
        {
            OnInstallEntered = () =>
            {
                installEntered.Set();
                _ = releaseInstall.Wait(TimeSpan.FromSeconds(5));
            },
        };
        using var concurrentVm = new MainViewModel(concurrentBackend, concurrentRail, contextMenuService: concurrentService);
        var concurrentWindow = new MainWindow(concurrentVm, ownsViewModel: false, enableBackgroundPolling: false);
        concurrentWindow.Show();
        try
        {
            await concurrentVm.RefreshStateAsync();
            Assert.True(installEntered.Wait(TimeSpan.FromSeconds(5)), "Expected startup self-check to enter Install.");

            Task releaseTask = Task.Run(async () =>
            {
                await Task.Delay(50);
                releaseInstall.Set();
            });

            Task waitTask = concurrentVm.Settings.WaitForPendingSaveAsync();
            Task completed = await Task.WhenAny(waitTask, Task.Delay(TimeSpan.FromSeconds(5)));
            Assert.Same(waitTask, completed);
            await waitTask;
            await releaseTask;
            PumpUi(concurrentWindow);

            Assert.Equal(1, concurrentService.InstallCallCount);
            Assert.True(concurrentVm.Settings.IsContextMenuInstalled);
        }
        finally
        {
            releaseInstall.Set();
            concurrentWindow.AllowExit = true;
            concurrentWindow.Close();
        }
    }

    [AvaloniaFact]
    public async Task BehaviorGraphDragDoesNotOpenDrawerAndLongSandboxTitlesTruncateResponsivelyWithoutOverflow()
    {
        const string UltraLongSandboxId = "sbx-ultra-long-title";
        const string UltraLongSandboxName = "UltraLongEnterpriseInstaller_sublime_text_build_4215_x64_setup_production_candidate_2026.exe";

        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        DateTimeOffset now = DateTimeOffset.UtcNow;
        SandvisorStateDocument seed = CreateSeedState("en-US");
        SandboxProfile templateBase = seed.Sandboxes[0];
        var ultraLongSandbox = templateBase with
        {
            Id = UltraLongSandboxId,
            Name = UltraLongSandboxName,
            LifecycleMode = LifecycleMode.Persistent,
            PinnedOnHome = true,
            LastUsedAtUtc = now.AddSeconds(5),
        };
        SandvisorStateDocument stateWithLongTitle = seed with
        {
            Sandboxes = [ultraLongSandbox, .. seed.Sandboxes],
        };

        List<RunningSandboxInfo> running = CreateSeedRunning();
        running.Insert(0, new RunningSandboxInfo(
            UltraLongSandboxId,
            "vm-ultra-long",
            UltraLongSandboxName,
            LifecycleMode.Persistent,
            SandboxInstanceState.Running,
            ActiveWindowCount: 3,
            ActiveProcessCount: 5,
            LocalRdpTunnelPort: 54099,
            BorderAccentHex: "#0066CC",
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: null,
            StartedAtUtc: now));

        var backend = new RecordingBackendClient(stateWithLongTitle, running);
        backend.SetTelemetry(
            UltraLongSandboxId,
            CreateRichTelemetrySnapshot(UltraLongSandboxId, UltraLongSandboxName, isRunning: true));
        backend.SetTelemetry(
            ReviewSandboxId,
            CreateRichTelemetrySnapshot(ReviewSandboxId, "7-Zip Review Lab", isRunning: true));

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // =========================================================================
            // 1. BehaviorGraphCanvas: Dragging a node MUST NOT open the detail drawer;
            //    genuine click (<= 4px jitter) MUST open the detail drawer.
            // =========================================================================
            viewModel.NavigateInspectorCommand.Execute(null);
            await viewModel.Inspector.RefreshTelemetryAsync();
            viewModel.Inspector.SelectTabGraphCommand.Execute(null);
            PumpUi(window);

            InspectorView inspectorView = FindSingleDescendant<InspectorView>(window);
            BehaviorGraphCanvas? graphCanvas = inspectorView.FindControl<BehaviorGraphCanvas>("BehaviorGraphControl");
            Assert.NotNull(graphCanvas);
            Assert.NotNull(graphCanvas.Graph);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            Assert.Null(viewModel.Inspector.SelectedDetail);
            Assert.Null(graphCanvas.SelectedNodeId);

            BehaviorGraphNode targetNode = graphCanvas.Graph.Nodes.First(
                n => n.Kind == BehaviorGraphNodeKind.Process && n.IsRoot);
            Point? canvasOrigin = graphCanvas.TranslatePoint(new Point(0, 0), window);
            Assert.NotNull(canvasOrigin);

            Point initialBase = targetNode.BasePosition;
            Point dragStartScreen = canvasOrigin.Value + graphCanvas.WorldToScreen(targetNode.CurrentPosition);
            Point dragEndScreen = dragStartScreen + new Point(32, 18);

            // Real pointer drag: press -> move (+32, +18) -> release.
            window.MouseDown(dragStartScreen, MouseButton.Left, RawInputModifiers.None);
            PumpUi(window);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            Assert.Null(viewModel.Inspector.SelectedDetail);
            Assert.Null(graphCanvas.SelectedNodeId);

            window.MouseMove(dragEndScreen, RawInputModifiers.None);
            PumpUi(window);
            Assert.True(targetNode.HasUserPosition);
            Assert.InRange(targetNode.BasePosition.X, initialBase.X + 25.0, initialBase.X + 39.0);
            Assert.InRange(targetNode.BasePosition.Y, initialBase.Y + 11.0, initialBase.Y + 25.0);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            Assert.Null(viewModel.Inspector.SelectedDetail);

            window.MouseUp(dragEndScreen, MouseButton.Left, RawInputModifiers.None);
            PumpUi(window);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            Assert.Null(viewModel.Inspector.SelectedDetail);
            Assert.Null(graphCanvas.SelectedNodeId);

            // Genuine click with small hand jitter (+1, +1) inside the 4px drag threshold opens drawer on release.
            Point clickStartScreen = canvasOrigin.Value + graphCanvas.WorldToScreen(targetNode.CurrentPosition);
            Point clickReleaseScreen = clickStartScreen + new Point(1, 1);

            window.MouseDown(clickStartScreen, MouseButton.Left, RawInputModifiers.None);
            PumpUi(window);
            Assert.False(viewModel.Inspector.HasDetailDrawer);

            window.MouseMove(clickReleaseScreen, RawInputModifiers.None);
            PumpUi(window);
            Assert.False(viewModel.Inspector.HasDetailDrawer);

            window.MouseUp(clickReleaseScreen, MouseButton.Left, RawInputModifiers.None);
            PumpUi(window);
            Assert.True(viewModel.Inspector.HasDetailDrawer);
            Assert.NotNull(viewModel.Inspector.SelectedDetail);
            Assert.Equal(targetNode.Id, graphCanvas.SelectedNodeId);

            // Dragging another node while the drawer is open leaves the drawer untouched on targetNode.
            BehaviorGraphNode? secondaryNode = graphCanvas.Graph.Nodes.FirstOrDefault(
                n => !ReferenceEquals(n, targetNode)
                    && n.CurrentPosition.Y > 90.0
                    && n.CurrentPosition.X > 40.0
                    && n.CurrentPosition.X < graphCanvas.Bounds.Width - 60.0);
            Assert.NotNull(secondaryNode);
            Point secondaryInitialBase = secondaryNode.BasePosition;
            Point secondaryStart = canvasOrigin.Value + graphCanvas.WorldToScreen(secondaryNode.CurrentPosition);
            Point secondaryEnd = secondaryStart + new Point(26, 14);
            window.MouseDown(secondaryStart, MouseButton.Left, RawInputModifiers.None);
            window.MouseMove(secondaryEnd, RawInputModifiers.None);
            window.MouseUp(secondaryEnd, MouseButton.Left, RawInputModifiers.None);
            PumpUi(window);
            Assert.True(secondaryNode.HasUserPosition);
            Assert.True(
                Math.Abs(secondaryNode.BasePosition.X - secondaryInitialBase.X) > 10.0
                || Math.Abs(secondaryNode.BasePosition.Y - secondaryInitialBase.Y) > 5.0,
                $"Expected secondary node to move during drag (before={secondaryInitialBase}, after={secondaryNode.BasePosition}).");
            Assert.True(viewModel.Inspector.HasDetailDrawer);
            Assert.Equal(targetNode.Id, graphCanvas.SelectedNodeId);

            // =========================================================================
            // 2. Responsive Long-Title Truncation & Zero-Overflow Bounds Verification
            // =========================================================================
            viewModel.NavigateSandboxesCommand.Execute(null);
            SandboxListItemViewModel longItem = Assert.Single(
                viewModel.Sandboxes.Sandboxes,
                s => s.Id == UltraLongSandboxId);
            SandboxListItemViewModel shortItem = Assert.Single(
                viewModel.Sandboxes.Sandboxes,
                s => s.Id == DevSandboxId);

            viewModel.Sandboxes.SelectedSandboxItem = longItem;
            PumpUi(window);

            SandboxesView sandboxesView = FindSingleDescendant<SandboxesView>(window);
            InlineEditableTitle? headerTitle = sandboxesView.FindControl<InlineEditableTitle>("SelectedSandboxHeaderTitle");
            Panel? headerStatusPanel = sandboxesView.FindControl<Panel>("SelectedSandboxHeaderStatusPanel");
            TextBlock? headerStatusNormal = sandboxesView.FindControl<TextBlock>("SelectedSandboxHeaderStatusNormal");
            StackPanel? headerActions = sandboxesView.FindControl<StackPanel>("SelectedSandboxHeaderActions");
            Assert.NotNull(headerTitle);
            Assert.NotNull(headerStatusPanel);
            Assert.NotNull(headerStatusNormal);
            Assert.NotNull(headerActions);
            Assert.Equal(Avalonia.Media.TextTrimming.CharacterEllipsis, headerTitle.TextTrimming);
            Assert.True(headerStatusNormal.IsVisible);

            static void AssertSandboxesHeaderZeroOverflow(
                SandboxesView view,
                InlineEditableTitle title,
                Panel statusPanel,
                StackPanel actions,
                double minTitleWidth,
                string viewportLabel)
            {
                Point? titleRight = title.TranslatePoint(new Point(title.Bounds.Width, 0), view);
                Point? statusLeft = statusPanel.TranslatePoint(new Point(0, 0), view);
                Point? statusRight = statusPanel.TranslatePoint(new Point(statusPanel.Bounds.Width, 0), view);
                Point? actionsLeft = actions.TranslatePoint(new Point(0, 0), view);
                Point? actionsRight = actions.TranslatePoint(new Point(actions.Bounds.Width, 0), view);

                Assert.NotNull(titleRight);
                Assert.NotNull(statusLeft);
                Assert.NotNull(statusRight);
                Assert.NotNull(actionsLeft);
                Assert.NotNull(actionsRight);

                Assert.True(
                    title.Bounds.Width >= minTitleWidth,
                    $"[{viewportLabel}] Expected visible header title width >= {minTitleWidth}, got {title.Bounds.Width:F1} (titleRight={titleRight.Value.X:F1}, statusLeft={statusLeft.Value.X:F1}, statusRight={statusRight.Value.X:F1}, actionsLeft={actionsLeft.Value.X:F1}, actionsRight={actionsRight.Value.X:F1}, viewWidth={view.Bounds.Width:F1}).");
                Assert.True(
                    titleRight.Value.X <= statusLeft.Value.X + 0.5,
                    $"[{viewportLabel}] Header title ({titleRight.Value.X:F1}) overlapped status panel ({statusLeft.Value.X:F1}).");
                Assert.True(
                    titleRight.Value.X <= actionsLeft.Value.X + 0.5,
                    $"[{viewportLabel}] Header title ({titleRight.Value.X:F1}) overlapped actions ({actionsLeft.Value.X:F1}).");
                Assert.True(
                    statusRight.Value.X <= actionsLeft.Value.X + 0.5,
                    $"[{viewportLabel}] Header status ({statusRight.Value.X:F1}) overlapped actions ({actionsLeft.Value.X:F1}).");
                Assert.True(
                    actionsRight.Value.X <= view.Bounds.Width + 0.5,
                    $"[{viewportLabel}] Header actions ({actionsRight.Value.X:F1}) clipped past SandboxesView width ({view.Bounds.Width:F1}).");
            }

            // 2a. SandboxesView at 1160x700 with ultra-long title.
            AssertSandboxesHeaderZeroOverflow(sandboxesView, headerTitle, headerStatusPanel, headerActions, minTitleWidth: 80.0, "1160x700");
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "ui-fix-sandboxes-long-title.png");

            // 2b. Short title hugs status text tightly (does NOT push status to the far right edge).
            viewModel.Sandboxes.SelectedSandboxItem = shortItem;
            PumpUi(window);
            Point? shortTitleRight = headerTitle.TranslatePoint(new Point(headerTitle.Bounds.Width, 0), sandboxesView);
            Point? shortStatusLeft = headerStatusPanel.TranslatePoint(new Point(0, 0), sandboxesView);
            Assert.NotNull(shortTitleRight);
            Assert.NotNull(shortStatusLeft);
            double shortGap = shortStatusLeft.Value.X - shortTitleRight.Value.X;
            Assert.InRange(shortGap, 4.0, 18.0);

            // 2c. SandboxesView at compact 820x560 with ultra-long title:
            //     first verify zero overlap even with both rails expanded, then collapse the list rail
            //     (the intended compact-width workspace mode) and verify crisp truncated title + zero clipping.
            viewModel.Sandboxes.SelectedSandboxItem = longItem;
            window.Width = 820;
            window.Height = 560;
            PumpUi(window);

            AssertSandboxesHeaderZeroOverflow(sandboxesView, headerTitle, headerStatusPanel, headerActions, minTitleWidth: 0.0, "820x560-expanded-rails");

            // Also verify wide status text ("Running, agent unresponsive") never overlaps action buttons at 820x560 or 920x600.
            RunningSandboxInfo originalLongRunning = running[0];
            backend.SetRunningSandboxes([originalLongRunning with { AgentHealth = GuestAgentHealth.Unresponsive }, .. running.Skip(1)]);
            await viewModel.RefreshStateAsync();
            PumpUi(window);
            AssertSandboxesHeaderZeroOverflow(sandboxesView, headerTitle, headerStatusPanel, headerActions, minTitleWidth: 0.0, "820x560-unresponsive-status");

            window.Width = 920;
            window.Height = 600;
            PumpUi(window);
            AssertSandboxesHeaderZeroOverflow(sandboxesView, headerTitle, headerStatusPanel, headerActions, minTitleWidth: 0.0, "920x600-unresponsive-status");

            backend.SetRunningSandboxes(running);
            await viewModel.RefreshStateAsync();
            window.Width = 820;
            window.Height = 560;
            PumpUi(window);

            viewModel.Sandboxes.ToggleSandboxListCommand.Execute(null);
            PumpUi(window);
            Thread.Sleep(240);
            AvaloniaHeadlessPlatform.ForceRenderTimerTick(2);
            PumpUi(window);

            AssertSandboxesHeaderZeroOverflow(sandboxesView, headerTitle, headerStatusPanel, headerActions, minTitleWidth: 120.0, "820x560-compact");
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "ui-fix-sandboxes-compact-820.png", minWidth: 780, minHeight: 500);

            viewModel.Sandboxes.ToggleSandboxListCommand.Execute(null);
            PumpUi(window);
            Thread.Sleep(240);
            AvaloniaHeadlessPlatform.ForceRenderTimerTick(2);
            PumpUi(window);

            // 2d. HomeView at 1160x700 with ultra-long sandbox row.
            window.Width = 1160;
            window.Height = 700;
            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);

            HomeView homeView = FindSingleDescendant<HomeView>(window);
            Border longHomeRow = Assert.Single(
                homeView.GetVisualDescendants().OfType<Border>(),
                b => b.IsEffectivelyVisible
                    && b.Classes.Contains("SandboxRow")
                    && b.DataContext is HomeSandboxRowViewModel rowVm
                    && string.Equals(rowVm.SandboxId, UltraLongSandboxId, StringComparison.Ordinal));

            Grid rowGrid = Assert.IsType<Grid>(longHomeRow.Child);
            TextBlock rowTitle = Assert.Single(
                longHomeRow.GetVisualDescendants().OfType<TextBlock>(),
                tb => tb.Classes.Contains("RowName"));
            Panel rowRightPanel = Assert.Single(
                rowGrid.Children.OfType<Panel>(),
                p => Grid.GetColumn(p) == 1);

            Assert.Equal(Avalonia.Media.TextTrimming.CharacterEllipsis, rowTitle.TextTrimming);

            Point? rowTitleRight = rowTitle.TranslatePoint(new Point(rowTitle.Bounds.Width, 0), longHomeRow);
            Point? rowRightLeft = rowRightPanel.TranslatePoint(new Point(0, 0), longHomeRow);
            Point? rowRightEnd = rowRightPanel.TranslatePoint(new Point(rowRightPanel.Bounds.Width, 0), longHomeRow);
            Assert.NotNull(rowTitleRight);
            Assert.NotNull(rowRightLeft);
            Assert.NotNull(rowRightEnd);

            Assert.True(
                rowTitle.Bounds.Width >= 100.0,
                $"Expected HomeView row title width >= 100, got {rowTitle.Bounds.Width:F1}.");
            Assert.True(
                rowTitleRight.Value.X <= rowRightLeft.Value.X + 0.5,
                $"HomeView row title ({rowTitleRight.Value.X:F1}) overlapped right actions panel ({rowRightLeft.Value.X:F1}).");
            Assert.True(
                rowRightEnd.Value.X <= longHomeRow.Bounds.Width + 0.5,
                $"HomeView row actions ({rowRightEnd.Value.X:F1}) clipped past row width ({longHomeRow.Bounds.Width:F1}).");

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "ui-fix-home-long-title.png");

            // 2e. HomeView at compact 820x560 forces active ellipsis truncation without overlapping right actions.
            window.Width = 820;
            window.Height = 560;
            PumpUi(window);

            Point? compactRowTitleRight = rowTitle.TranslatePoint(new Point(rowTitle.Bounds.Width, 0), longHomeRow);
            Point? compactRowRightLeft = rowRightPanel.TranslatePoint(new Point(0, 0), longHomeRow);
            Point? compactRowRightEnd = rowRightPanel.TranslatePoint(new Point(rowRightPanel.Bounds.Width, 0), longHomeRow);
            Assert.NotNull(compactRowTitleRight);
            Assert.NotNull(compactRowRightLeft);
            Assert.NotNull(compactRowRightEnd);

            Assert.True(
                rowTitle.Bounds.Width >= 100.0 && rowTitle.Bounds.Width < 460.0,
                $"Expected compact HomeView row title to actively truncate within [100, 460), got {rowTitle.Bounds.Width:F1}.");
            Assert.True(
                compactRowTitleRight.Value.X <= compactRowRightLeft.Value.X - 10.0,
                $"Compact HomeView row title ({compactRowTitleRight.Value.X:F1}) did not leave breathing margin before right panel ({compactRowRightLeft.Value.X:F1}).");
            Assert.True(
                compactRowRightEnd.Value.X <= longHomeRow.Bounds.Width + 0.5,
                $"Compact HomeView row actions ({compactRowRightEnd.Value.X:F1}) clipped past row width ({longHomeRow.Bounds.Width:F1}).");
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task PerformanceOptimizationsGateAnimationsAdaptivePollingLazyUnmountPipePoolingAndTrayBridge()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        // 1. Animation gating + Adaptive polling + On-demand Activity + Heavy view unmount/reload.
        SandvisorStateDocument seed = CreateSeedState("en-US");
        var backend = new RecordingBackendClient(seed);
        backend.SetTelemetry(ReviewSandboxId, CreateRichTelemetrySnapshot(ReviewSandboxId, "7-Zip Review Lab", isRunning: false));

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: true)
        {
            HideToTrayOnClose = true,
        };
        window.Show();
        try
        {
            await window.InitializeAsync();
            PumpUi(window);

            // While on Home, RefreshStateAsync must NOT poll GetActivityLog.
            Assert.DoesNotContain(backend.SentRequests, static r => r.Command == IpcCommands.GetActivityLog);

            // Hidden StatusPulseRing controls must NOT carry ActiveAnim when idle.
            List<Avalonia.Controls.Shapes.Ellipse> pulseRings = window
                .GetVisualDescendants()
                .OfType<Avalonia.Controls.Shapes.Ellipse>()
                .Where(static e => e.Classes.Contains("StatusPulseRing"))
                .ToList();
            Assert.NotEmpty(pulseRings);
            Assert.All(pulseRings, static ring => Assert.DoesNotContain(EffectiveVisibilityAnimation.ActiveClassName, ring.Classes));

            // Foreground focused window polls at 4s; hiding to tray with 0 running sandboxes stops polling completely.
            Assert.True(window.IsPollingTimerEnabled);
            Assert.Equal(TimeSpan.FromSeconds(4), window.CurrentPollingInterval);

            window.Close(); // HideToTrayOnClose = true -> Hide()
            PumpUi(window);
            Assert.False(window.IsVisible);
            Assert.False(window.IsPollingTimerEnabled);

            // With a running sandbox while hidden, BackgroundWorkStateChanged AUTOMATICALLY re-arms 12s background polling!
            backend.SetRunningSandboxes(
            [
                new RunningSandboxInfo(
                    ReviewSandboxId,
                    "vm-review",
                    "7-Zip Review Lab",
                    LifecycleMode.Persistent,
                    SandboxInstanceState.Running,
                    ActiveWindowCount: 1,
                    ActiveProcessCount: 1,
                    LocalRdpTunnelPort: 54001,
                    BorderAccentHex: "#0066CC",
                    GuestUsername: SandvisorConstants.DefaultGuestUsername,
                    ProtectedPasswordBase64: null,
                    StartedAtUtc: DateTimeOffset.UtcNow),
            ]);
            await viewModel.RefreshStateAsync(isBackgroundOnly: true, ct);
            PumpUi(window);
            Assert.True(window.IsPollingTimerEnabled);
            Assert.Equal(TimeSpan.FromSeconds(12), window.CurrentPollingInterval);

            // Restoring window returns to 4s foreground cadence.
            window.RestoreFromTray();
            PumpUi(window);
            Assert.True(window.IsVisible);
            Assert.Equal(TimeSpan.FromSeconds(4), window.CurrentPollingInterval);

            // Entering Inspector mounts InspectorView and loads telemetry; leaving unmounts it and clears transient data.
            viewModel.NavigateInspectorCommand.Execute(null);
            await viewModel.Inspector.RefreshTelemetryAsync(ct);
            PumpUi(window);
            Assert.Single(window.GetVisualDescendants().OfType<InspectorView>());
            Assert.True(viewModel.Inspector.HasGraphNodes);

            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);
            Assert.Empty(window.GetVisualDescendants().OfType<InspectorView>());
            Assert.False(viewModel.Inspector.HasGraphNodes);
            Assert.Empty(viewModel.Inspector.PagedProcesses);

            // Entering Activity mounts virtualized ListBox and fetches Activity log; leaving unmounts ActivityView & releases entries.
            viewModel.NavigateActivityCommand.Execute(null);
            await viewModel.Activity.RefreshFromServiceAsync(ct);
            PumpUi(window);
            ActivityView activityView = FindSingleDescendant<ActivityView>(window);
            Assert.NotNull(activityView.FindControl<ListBox>("ActivityListBox"));
            Assert.True(viewModel.Activity.HasEntries);

            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);
            Assert.Empty(window.GetVisualDescendants().OfType<ActivityView>());
            Assert.Empty(viewModel.Activity.VisibleEntries);

            // Client-recorded activity events reappear on return to Activity even when the service returns 0 entries.
            viewModel.Activity.RecordClientEvent(ActivityCategory.Sandbox, ActivitySeverity.Warning, "Client-only event");
            viewModel.Activity.ReleaseViewItems();
            Assert.Empty(viewModel.Activity.VisibleEntries);
            backend.CustomHandler = (req, _) => req.Command == IpcCommands.GetActivityLog
                ? Task.FromResult<IpcResponse?>(new IpcResponse(req.RequestId, Success: true, ActivityEntries: []))
                : Task.FromResult<IpcResponse?>(null);
            await viewModel.Activity.RefreshFromServiceAsync(ct);
            Assert.Contains(viewModel.Activity.VisibleEntries, static e => string.Equals(e.Title, "Client-only event", StringComparison.Ordinal));
            backend.CustomHandler = null;
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }

        // 2. NamedPipeBackendClient reuses a single persistent NamedPipeServerStream across sequential calls.
        string ipcPipeName = $"Sandvisor.PerfPoolTest.{Guid.NewGuid():N}";
        int acceptedConnections = 0;
        int handledRequests = 0;
        var currentUserSid = new SecurityIdentifier(PipeSecurityHelper.GetCurrentUserSid());
        await using var ipcServer = new NamedPipeIpcServer(
            (req, _, _) =>
            {
                Interlocked.Increment(ref handledRequests);
                return Task.FromResult(new IpcResponse(req.RequestId, Success: true));
            },
            ipcPipeName,
            currentUserSid,
            logger: null,
            serviceImagePath: null,
            serviceSignerThumbprint: null,
            useExplicitSignerThumbprint: true);
        ipcServer.Start();

        using (var pooledClient = new NamedPipeBackendClient(ipcPipeName))
        {
            for (int i = 0; i < 4; i++)
            {
                IpcResponse resp = await pooledClient.SendAsync(
                    new IpcRequest($"pool-{i}", IpcCommands.GetStatus),
                    ct);
                Assert.True(resp.Success, resp.ErrorMessage);
                if (i == 0)
                {
                    acceptedConnections = ipcServer.ActiveClientCount;
                }
            }

            Assert.Equal(4, Volatile.Read(ref handledRequests));
            Assert.Equal(1, acceptedConnections);
            Assert.Equal(1, ipcServer.ActiveClientCount);

            pooledClient.CloseIdleConnections();
        }

        // 3. Real SID-authenticated duplex TrayHostBridgeServer <-> TrayHostBridgeClient + TrayBridgeRailController round-trip
        //    (including PID-binding security rejection, FIFO ordered notification delivery, and TrayDaemonHost localization keys).
        string bridgePipeName = TrayHostBridgeServer.BuildRandomPipeName();
        TrayUiWindowState? storedState = null;
        string? disconnectedSandboxId = null;
        List<string> orderedNotifications = [];
        int allowedClientPid = -1; // Initially reject our own PID to prove unauthorized same-user PIDs are blocked.

        using var bridgeServer = new TrayHostBridgeServer(
            bridgePipeName,
            currentUserSid,
            (req, _) =>
            {
                switch (req.Command)
                {
                    case TrayBridgeCommands.GetTrackedWindowCounts:
                        return Task.FromResult(new TrayBridgeResponse(
                            req.RequestId,
                            Success: true,
                            TrackedWindowCounts: new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase) { ["sbx-live"] = 2 }));

                    case TrayBridgeCommands.DisconnectSandbox:
                        disconnectedSandboxId = req.SandboxId;
                        return Task.FromResult(new TrayBridgeResponse(req.RequestId, Success: true));

                    case TrayBridgeCommands.ShowProgressNotification:
                    case TrayBridgeCommands.UpdateProgressNotification:
                    case TrayBridgeCommands.ShowNotification:
                    case TrayBridgeCommands.RemoveNotification:
                        lock (orderedNotifications)
                        {
                            orderedNotifications.Add(req.Command);
                        }

                        return Task.FromResult(new TrayBridgeResponse(req.RequestId, Success: true));

                    case TrayBridgeCommands.SaveUiWindowState:
                        storedState = req.WindowState;
                        return Task.FromResult(new TrayBridgeResponse(req.RequestId, Success: true));

                    case TrayBridgeCommands.GetSavedUiWindowState:
                        return Task.FromResult(new TrayBridgeResponse(req.RequestId, Success: true, WindowState: storedState));

                    default:
                        return Task.FromResult(new TrayBridgeResponse(req.RequestId, Success: true));
                }
            },
            expectedClientPidProvider: () =>
            {
                int pid = Volatile.Read(ref allowedClientPid);
                return pid > 0 ? pid : null;
            },
            enforceAuthenticodeGate: false);

        // Unauthorized PID must be rejected by TrayHostBridgeServer (server closes pipe without dispatching).
        using (var rejectedClient = new TrayHostBridgeClient(bridgePipeName))
        {
            if (rejectedClient.TryConnect())
            {
                TrayBridgeResponse rejectedResp = await rejectedClient.SendRequestAsync(
                    new TrayBridgeRequest("unauth-1", TrayBridgeCommands.GetTrackedWindowCounts),
                    ct);
                Assert.False(rejectedResp.Success);
            }
        }

        // Now authorize the current process PID and verify full round-trip + FIFO notification ordering.
        Volatile.Write(ref allowedClientPid, Environment.ProcessId);
        using var bridgeClient = new TrayHostBridgeClient(bridgePipeName);
        Assert.True(bridgeClient.TryConnect());
        using var bridgeRail = new TrayBridgeRailController(bridgeClient);

        await bridgeRail.SyncInitialWindowCountsAsync(ct);
        Assert.Equal(2, bridgeRail.GetTrackedWindowCount("sbx-live"));

        var windowCountEventTcs = new TaskCompletionSource<(string Id, int Count)>(TaskCreationOptions.RunContinuationsAsynchronously);
        bridgeRail.WindowCountChanged += (id, count) => windowCountEventTcs.TrySetResult((id, count));
        Assert.True(await bridgeServer.TryPushEventAsync(
            new TrayBridgeEvent(TrayBridgeEvents.WindowCountChanged, SandboxId: "sbx-live", WindowCount: 3),
            ct));
        (string evId, int evCount) = await windowCountEventTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.Equal("sbx-live", evId);
        Assert.Equal(3, evCount);
        Assert.Equal(3, bridgeRail.GetTrackedWindowCount("sbx-live"));

        Task<TrayBridgeResponse> n1 = bridgeClient.SendRequestAsync(new TrayBridgeRequest("n1", TrayBridgeCommands.ShowProgressNotification, NotificationTag: "t1", NotificationGroup: "g1"), ct);
        Task<TrayBridgeResponse> n2 = bridgeClient.SendRequestAsync(new TrayBridgeRequest("n2", TrayBridgeCommands.UpdateProgressNotification, NotificationTag: "t1", NotificationGroup: "g1"), ct);
        Task<TrayBridgeResponse> n3 = bridgeClient.SendRequestAsync(new TrayBridgeRequest("n3", TrayBridgeCommands.RemoveNotification, NotificationTag: "t1", NotificationGroup: "g1"), ct);
        await Task.WhenAll(n1, n2, n3);
        Assert.Equal(
            [TrayBridgeCommands.ShowProgressNotification, TrayBridgeCommands.UpdateProgressNotification, TrayBridgeCommands.RemoveNotification],
            orderedNotifications);

        // Verify all localization keys referenced by TrayDaemonHost resolve cleanly (never return raw keys).
        Assert.True(AppStrings.HasKey("Home.LaunchStepPreparing"));
        Assert.True(AppStrings.HasKey("Home.LaunchStepLaunching"));
        Assert.True(AppStrings.HasKey("Notify.StartingTitle"));
        Assert.True(AppStrings.HasKey("Notify.StartedTitle"));
        Assert.True(AppStrings.HasKey("Notify.FailedTitle"));
        Assert.True(AppStrings.HasKey("Network.VpnWarningTitle"));
        Assert.True(SandvisorLocalizer.HasKey("Common.Error"));

        var savedSnapshot = new TrayUiWindowState(1280, 760, 120, 80, IsMaximized: false, ActiveSection: nameof(NavigationSection.Sandboxes));
        TrayBridgeResponse saveResp = await bridgeClient.SendRequestAsync(
            new TrayBridgeRequest("save-1", TrayBridgeCommands.SaveUiWindowState, WindowState: savedSnapshot),
            ct);
        Assert.True(saveResp.Success);

        TrayBridgeResponse loadResp = await bridgeClient.SendRequestAsync(
            new TrayBridgeRequest("load-1", TrayBridgeCommands.GetSavedUiWindowState),
            ct);
        Assert.True(loadResp.Success);
        Assert.Equal(savedSnapshot, loadResp.WindowState);

        await bridgeRail.DisconnectSandboxAsync("sbx-live");
        Assert.Equal("sbx-live", disconnectedSandboxId);
        Assert.Equal(0, bridgeRail.GetTrackedWindowCount("sbx-live"));
    }

    [AvaloniaFact]
    public async Task MainWindowMicaSidebarAndFluentNavIndicatorWorkAcrossThemes()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        SandvisorStateDocument seed = CreateSeedState("en-US");
        seed = seed with
        {
            Settings = seed.Settings with
            {
                EnableAnimations = false,
            },
        };
        var backend = new RecordingBackendClient(seed);
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await window.InitializeAsync();
            PumpUi(window);

            // 1. Window configures Windows 11 Mica backdrop with transparent background and RailBgBrush fallback.
            Assert.Contains(WindowTransparencyLevel.Mica, window.TransparencyLevelHint);
            Assert.Equal(Brushes.Transparent, window.Background);
            Assert.NotNull(window.TransparencyBackgroundFallback);

            // 2. Left sidebar rail enables grayscale text antialiasing and solid fallback when headless ActualTransparencyLevel == None.
            Border sidebarRail = window
                .GetVisualDescendants()
                .OfType<Border>()
                .Single(static b => b.Classes.Contains("MicaSidebarRail"));
            Assert.Equal(TextRenderingMode.Antialias, TextOptions.GetTextRenderingMode(sidebarRail));
            Assert.Equal(WindowTransparencyLevel.None, window.ActualTransparencyLevel);
            SolidColorBrush lightRailBg = Assert.IsType<SolidColorBrush>(sidebarRail.Background);
            Assert.Equal(Color.Parse("#F3F5F8"), lightRailBg.Color);

            // 3. Fluent NavBtn renders left 3x16 PART_SelectionIndicator on active item with neutral translucent gray fill.
            static Border FindNavIndicator(Button navBtn)
            {
                return navBtn
                    .GetVisualDescendants()
                    .OfType<Border>()
                    .Single(static b => string.Equals(b.Name, "PART_SelectionIndicator", StringComparison.Ordinal));
            }

            List<Button> navButtons = sidebarRail
                .GetVisualDescendants()
                .OfType<Button>()
                .Where(static b => b.Classes.Contains("NavBtn"))
                .ToList();
            Assert.True(navButtons.Count >= 7, $"Expected at least 7 sidebar NavBtn controls, found {navButtons.Count}.");

            Button activeHome = Assert.Single(navButtons, static b => b.Classes.Contains("Active"));
            Assert.Equal(35.0, activeHome.Height);
            Assert.Equal(new CornerRadius(7), activeHome.CornerRadius);
            Assert.Equal(1.0, FindNavIndicator(activeHome).Opacity);
            Assert.All(
                navButtons.Where(b => !ReferenceEquals(b, activeHome)),
                btn => Assert.Equal(0.0, FindNavIndicator(btn).Opacity));

            // 4. Switching navigation section moves the Fluent left pill indicator cleanly.
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);
            Button activeSettings = Assert.Single(navButtons, static b => b.Classes.Contains("Active"));
            Assert.NotSame(activeHome, activeSettings);
            Assert.Equal(0.0, FindNavIndicator(activeHome).Opacity);
            Assert.Equal(1.0, FindNavIndicator(activeSettings).Opacity);

            // 5. Light and Dark theme switching updates Sandvisor.UI Mica rail tokens cleanly.
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);
            SolidColorBrush lightSelectedBg = Assert.IsType<SolidColorBrush>(activeSettings.Background);
            Assert.Equal(Color.Parse("#0C000000"), lightSelectedBg.Color);

            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            SolidColorBrush darkSelectedBg = Assert.IsType<SolidColorBrush>(activeSettings.Background);
            Assert.Equal(Color.Parse("#12FFFFFF"), darkSelectedBg.Color);
            SolidColorBrush darkRailBg = Assert.IsType<SolidColorBrush>(sidebarRail.Background);
            Assert.Equal(Color.Parse("#141517"), darkRailBg.Color);

            // 6. Settings Sidebar Mica toggle defaults ON and updates MainWindow.TransparencyLevelHint live without restart.
            Assert.True(viewModel.Settings.EnableSidebarMica);
            Assert.Contains(WindowTransparencyLevel.Mica, window.TransparencyLevelHint);

            viewModel.Settings.EnableSidebarMica = false;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.Equal([WindowTransparencyLevel.None], window.TransparencyLevelHint);
            Assert.False(backend.CurrentState.Settings.EnableSidebarMica);

            viewModel.Settings.EnableSidebarMica = true;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.Contains(WindowTransparencyLevel.Mica, window.TransparencyLevelHint);
            Assert.True(backend.CurrentState.Settings.EnableSidebarMica);

            // 7. Unified Soft Recessed SegTrack/SegBtn + 29px SelectField/Field + 32x18 FlatToggle across Home and Settings.
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);
            HomeView homeView = FindSingleDescendant<HomeView>(window);
            Border segTrack = homeView
                .GetVisualDescendants()
                .OfType<Border>()
                .First(static b => b.IsEffectivelyVisible && b.Classes.Contains("SegTrack"));
            Assert.Equal(new CornerRadius(7), segTrack.CornerRadius);
            Assert.Equal(new Thickness(1), segTrack.BorderThickness);
            Assert.Equal(new Thickness(2), segTrack.Padding);
            SolidColorBrush lightTrackBg = Assert.IsType<SolidColorBrush>(segTrack.Background);
            SolidColorBrush lightTrackBorder = Assert.IsType<SolidColorBrush>(segTrack.BorderBrush);
            Assert.Equal(Color.Parse("#EBEEF3"), lightTrackBg.Color);
            Assert.Equal(lightTrackBg.Color, lightTrackBorder.Color);

            List<Button> lifecycleSegButtons = homeView
                .GetVisualDescendants()
                .OfType<Border>()
                .Where(static b => b.IsEffectivelyVisible && b.Classes.Contains("SegTrack"))
                .Skip(1)
                .First()
                .GetVisualDescendants()
                .OfType<Button>()
                .Where(static b => b.Classes.Contains("SegBtn"))
                .ToList();
            Assert.Equal(2, lifecycleSegButtons.Count);
            Button activeSegBtn = Assert.Single(lifecycleSegButtons, static b => b.Classes.Contains("Active"));
            Button inactiveSegBtn = Assert.Single(lifecycleSegButtons, static b => !b.Classes.Contains("Active"));
            Assert.Equal(FontWeight.Medium, activeSegBtn.FontWeight);
            Assert.Equal(FontWeight.Normal, inactiveSegBtn.FontWeight);
            Assert.Equal(new Thickness(0), activeSegBtn.BorderThickness);
            Assert.Equal(Color.Parse("#FFFFFF"), Assert.IsType<SolidColorBrush>(activeSegBtn.Background).Color);
            Assert.Equal(Color.Parse("#111827"), Assert.IsType<SolidColorBrush>(activeSegBtn.Foreground).Color);
            Border activeSegBorder = activeSegBtn.GetVisualDescendants().OfType<Border>().First(static b => b.Name == "PART_Border");
            Border inactiveSegBorder = inactiveSegBtn.GetVisualDescendants().OfType<Border>().First(static b => b.Name == "PART_Border");
            Assert.NotEqual(default, activeSegBorder.BoxShadow);
            Assert.Equal(default, inactiveSegBorder.BoxShadow);

            // Toggling active segment cleanly moves elevated thumb styling and shadow without stale state.
            viewModel.SetLifecyclePersistentCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(default, activeSegBorder.BoxShadow);
            Assert.NotEqual(default, inactiveSegBorder.BoxShadow);
            Assert.Equal(FontWeight.Normal, activeSegBtn.FontWeight);
            Assert.Equal(FontWeight.Medium, inactiveSegBtn.FontWeight);
            viewModel.SetLifecycleEphemeralCommand.Execute(null);
            PumpUi(window);

            // Dark theme updates Soft Recessed well and lifted graphite thumb tokens reactively.
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            Assert.Equal(Color.Parse("#121316"), Assert.IsType<SolidColorBrush>(segTrack.Background).Color);
            Assert.Equal(Color.Parse("#26282F"), Assert.IsType<SolidColorBrush>(segTrack.BorderBrush).Color);
            Assert.Equal(Color.Parse("#2C2F37"), Assert.IsType<SolidColorBrush>(activeSegBtn.Background).Color);
            Assert.Equal(Color.Parse("#F3F4F6"), Assert.IsType<SolidColorBrush>(activeSegBtn.Foreground).Color);
            Assert.NotEqual(default, activeSegBorder.BoxShadow);

            ComboBox homeClipboardCombo = Assert.IsType<ComboBox>(homeView.FindControl<ComboBox>("HomeClipboardComboBox"));
            Assert.Equal(29.0, homeClipboardCombo.Height);
            ToggleButton homeGpuToggle = Assert.IsType<ToggleButton>(homeView.FindControl<ToggleButton>("HomeGpuToggle"));
            Assert.Equal(32.0, homeGpuToggle.Width);
            Assert.Equal(18.0, homeGpuToggle.Height);

            // 8. Home quick overrides (Clipboard, GPU, Behavior monitoring) sync cleanly & forward to LaunchSandboxRequest.
            Assert.False(viewModel.HomeGpuEnabled);
            viewModel.SelectedHomeClipboardOption = viewModel.HomeClipboardOptions
                .Single(static o => o.Value == ClipboardMode.Bidirectional);
            viewModel.HomeGpuEnabled = true;
            viewModel.HomeBehaviorMonitoringEnabled = false;
            await viewModel.Settings.WaitForPendingSaveAsync();
            Assert.Equal(ClipboardMode.Bidirectional, backend.CurrentState.Settings.DefaultClipboardMode);
            Assert.Equal(GpuMode.Default, backend.CurrentState.Settings.DefaultGpuMode);
            // Global admin-protected EnableBehaviorMonitoring remains untouched when toggled on Home.
            Assert.True(backend.CurrentState.Settings.EnableBehaviorMonitoring);

            // Editing an unrelated default in Settings must NOT clobber Home's per-launch Behavior monitoring override.
            viewModel.Settings.DefaultLifecycleMode = LifecycleMode.Persistent;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.False(viewModel.HomeBehaviorMonitoringEnabled);
            viewModel.Settings.DefaultLifecycleMode = LifecycleMode.Ephemeral;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            // Verify EnableSidebarMica is a non-admin preference and defaults to true on legacy state.json payloads.
            SandvisorGlobalSettings baselineSettings = new(SandvisorConstants.DefaultDataRoot);
            Assert.False(Sandvisor.Service.Orchestration.SandboxOrchestrator.HasAdminSettingChanged(
                baselineSettings,
                baselineSettings with { EnableSidebarMica = false }));
            SandvisorGlobalSettings? legacyDeserialized = JsonSerializer.Deserialize(
                """{"dataRootPath":"C:\\ProgramData\\Sandvisor","uiTheme":"light"}""",
                SandvisorStateJsonContext.Default.SandvisorGlobalSettings);
            Assert.NotNull(legacyDeserialized);
            Assert.True(legacyDeserialized.EnableSidebarMica);

            string samplePath = Path.Combine(Path.GetTempPath(), $"sandvisor-override-launch-{Guid.NewGuid():N}.txt");
            await File.WriteAllTextAsync(samplePath, "hello");
            try
            {
                await viewModel.HandleDroppedPathsAsync([samplePath]);
            }
            finally
            {
                File.Delete(samplePath);
            }

            IpcRequest launchIpc = backend.SentRequests.Last(static r => r.Command == IpcCommands.LaunchSandbox);
            Assert.NotNull(launchIpc.Launch);
            Assert.Equal(ClipboardMode.Bidirectional, launchIpc.Launch.ClipboardOverride);
            Assert.Equal(GpuMode.Default, launchIpc.Launch.GpuModeOverride);
            Assert.False(launchIpc.Launch.BehaviorMonitoringOverride);

            // 9. Proposal C Top-Bar adaptive status icon & compact dropdown popover navigate to Activity and close on onboarding.
            Assert.True(viewModel.IsTopBarStatusIconOnly);
            Assert.False(viewModel.IsStatusPopoverOpen);
            viewModel.ToggleStatusPopoverCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.IsStatusPopoverOpen);
            Panel popoverOverlay = Assert.IsType<Panel>(window.FindControl<Panel>("TopBarStatusPopoverOverlay"));
            Assert.True(popoverOverlay.IsVisible);

            // Capture live popover state if screenshot capture is active.
            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "topbar-popover-home-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "topbar-popover-home-dark.png");
            }

            viewModel.IsOnboardingActive = true;
            PumpUi(window);
            Assert.False(viewModel.IsStatusPopoverOpen);
            viewModel.IsOnboardingActive = false;
            PumpUi(window);

            viewModel.ToggleStatusPopoverCommand.Execute(null);
            PumpUi(window);
            viewModel.OpenActivityFromStatusPopoverCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.IsStatusPopoverOpen);
            Assert.Equal(NavigationSection.Activity, viewModel.CurrentSection);
        }
        finally
        {
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task SettingsSearchAboutAndHomePairedTogglesWorkEndToEnd()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);

        var backend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.SimplifiedChineseLanguageCode));
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);

            // 1. Home drop card right pane pairs Behavior monitoring & GPU toggles on the same horizontal row.
            HomeView homeView = FindSingleDescendant<HomeView>(window);
            Grid quickTogglesRow = Assert.IsType<Grid>(homeView.FindControl<Grid>("HomeQuickTogglesRow"));
            ToggleButton monitoringToggle = Assert.IsType<ToggleButton>(homeView.FindControl<ToggleButton>("HomeBehaviorMonitoringToggle"));
            ToggleButton gpuToggle = Assert.IsType<ToggleButton>(homeView.FindControl<ToggleButton>("HomeGpuToggle"));
            Assert.True(quickTogglesRow.IsEffectivelyVisible);
            Assert.True(monitoringToggle.IsEffectivelyVisible);
            Assert.True(gpuToggle.IsEffectivelyVisible);

            Point? monOrigin = monitoringToggle.TranslatePoint(new Point(0, 0), homeView);
            Point? gpuOrigin = gpuToggle.TranslatePoint(new Point(0, 0), homeView);
            Assert.NotNull(monOrigin);
            Assert.NotNull(gpuOrigin);
            Assert.True(Math.Abs(monOrigin.Value.Y - gpuOrigin.Value.Y) <= 1.0, "Paired toggles should sit on the same horizontal row.");
            Assert.True(gpuOrigin.Value.X > monOrigin.Value.X + 40.0, "GPU toggle should sit to the right of Behavior monitoring toggle.");

            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(window, captureDir, "ui-home-1160-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-home-1160-zh-dark.png");

                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-home-1160-en-light.png");

                window.Width = 1920;
                window.Height = 1080;
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-home-1920-en-light.png");

                window.Width = 1160;
                window.Height = 700;
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
                PumpUi(window);
            }

            // 2. Settings sticky search bar filters live across sections/languages and keeps header pinned while scrolling.
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);

            SettingsView settingsView = FindSingleDescendant<SettingsView>(window);
            Border searchHeader = Assert.IsType<Border>(settingsView.FindControl<Border>("SettingsSearchHeader"));
            ScrollViewer settingsScroll = Assert.IsType<ScrollViewer>(settingsView.FindControl<ScrollViewer>("SettingsScrollViewer"));
            TextBox searchInput = Assert.IsType<TextBox>(settingsView.FindControl<TextBox>("SettingsSearchTextBox"));
            StackPanel emptyState = Assert.IsType<StackPanel>(settingsView.FindControl<StackPanel>("SettingsSearchEmptyState"));

            Assert.True(searchHeader.IsEffectivelyVisible);
            Assert.False(emptyState.IsEffectivelyVisible);
            Assert.False(viewModel.Settings.HasSearchQuery);
            Assert.Equal(32, viewModel.Settings.Search.MatchCount);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(window, captureDir, "ui-settings-top-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-settings-top-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
            }

            // Measure relative to settingsView (not window) so MainWindow's 150ms page-entrance TranslateTransform.Y
            // animation on settingsView cannot race with scroll-pinning verification when screenshot capture is off.
            Point? headerBeforeScroll = searchHeader.TranslatePoint(new Point(0, 0), settingsView);
            settingsScroll.Offset = new Vector(0, 1400);
            PumpUi(window);
            Point? headerAfterScroll = searchHeader.TranslatePoint(new Point(0, 0), settingsView);
            Assert.NotNull(headerBeforeScroll);
            Assert.NotNull(headerAfterScroll);
            Assert.True(settingsScroll.Offset.Y > 0.0, "Settings ScrollViewer should scroll before verifying header pinning.");
            Assert.Equal(headerBeforeScroll.Value.Y, headerAfterScroll.Value.Y, precision: 1);

            // 3. About section shows GitHub author credit and ExternalLink repository button opening the exact repo URL.
            TextBlock authorText = Assert.IsType<TextBlock>(settingsView.FindControl<TextBlock>("AboutAuthorText"));
            Button repoButton = Assert.IsType<Button>(settingsView.FindControl<Button>("OpenProjectRepoButton"));
            Assert.Equal(SettingsViewModel.AppAuthorDisplay, authorText.Text);
            Assert.True(repoButton.IsEffectivelyVisible);
            Assert.NotNull(repoButton.Command);

            string? openedUrl = null;
            viewModel.Settings.OpenExternalUrlOverride = url => openedUrl = url;
            repoButton.Command.Execute(repoButton.CommandParameter);
            Assert.Equal(SettingsViewModel.ProjectRepositoryUrl, openedUrl);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(window, captureDir, "ui-settings-about-bottom-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-settings-about-bottom-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
            }

            // Cross-language search ("network" in Chinese UI matches Default Network and Template Network).
            viewModel.Settings.SearchQuery = "network";
            PumpUi(window);
            Assert.True(viewModel.Settings.HasSearchQuery);
            Assert.True(viewModel.Settings.Search.ShowSectionSandboxDefaults);
            Assert.True(viewModel.Settings.Search.ShowDefaultNetwork);
            Assert.True(viewModel.Settings.Search.ShowSectionTemplateDefaults);
            Assert.True(viewModel.Settings.Search.ShowTemplateNetwork);
            Assert.False(viewModel.Settings.Search.ShowSectionGeneral);
            Assert.True(viewModel.Settings.Search.IsSandboxDefaultsFirstVisible);
            Assert.Equal(0.0, settingsScroll.Offset.Y, precision: 1);

            // Cross-language search ("GPU" in Chinese UI matches Default GPU).
            viewModel.Settings.SearchQuery = "GPU";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowSectionSandboxDefaults);
            Assert.True(viewModel.Settings.Search.ShowDefaultGpu);
            Assert.False(viewModel.Settings.Search.ShowSectionTemplateDefaults);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(window, captureDir, "ui-settings-search-gpu-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-settings-search-gpu-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
            }

            // Multi-term search narrows to Template Network only.
            viewModel.Settings.SearchQuery = "模板 网络";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.False(viewModel.Settings.Search.ShowSectionSandboxDefaults);
            Assert.True(viewModel.Settings.Search.ShowSectionTemplateDefaults);
            Assert.True(viewModel.Settings.Search.ShowTemplateNetwork);
            Assert.True(viewModel.Settings.Search.IsTemplateDefaultsFirstVisible);

            // Live language switch refreshes match summary text cleanly.
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            PumpUi(window);
            Assert.Equal("1 result", viewModel.Settings.Search.MatchSummaryText);

            // Author username matches About section.
            viewModel.Settings.SearchQuery = SettingsViewModel.GitHubUsername;
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowSectionAbout);
            Assert.True(viewModel.Settings.Search.IsAboutFirstVisible);

            // Non-matching query displays empty state and ClearSearch restores all 31 rows.
            viewModel.Settings.SearchQuery = "nonexistent-setting-xyz";
            PumpUi(window);
            Assert.True(viewModel.Settings.Search.HasNoMatches);
            Assert.True(emptyState.IsEffectivelyVisible);

            viewModel.Settings.ClearSearchCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.Settings.HasSearchQuery);
            Assert.False(emptyState.IsEffectivelyVisible);
            Assert.Equal(32, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.IsGeneralFirstVisible);

            // Ctrl+F focuses the search input cleanly.
            searchInput.Text = string.Empty;
            window.RaiseEvent(new KeyEventArgs
            {
                RoutedEvent = InputElement.KeyDownEvent,
                Key = Key.F,
                KeyModifiers = KeyModifiers.Control,
            });
            PumpUi(window);
            Assert.True(searchInput.IsFocused);
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public void SetupCompleteScreenShowsSandvisorIconWithBottomRightCheckBadge()
    {
        Assembly setupAssembly = SetupAndCliSecurityIntegrationTests.LoadSetupAssembly();
        Type optionsType = setupAssembly.GetType("Sandvisor.Setup.Engine.SetupOptions", throwOnError: true)!;
        Type vmType = setupAssembly.GetType("Sandvisor.Setup.ViewModels.SetupViewModel", throwOnError: true)!;
        Type screenEnum = setupAssembly.GetType("Sandvisor.Setup.ViewModels.SetupScreen", throwOnError: true)!;
        Type opModeEnum = setupAssembly.GetType("Sandvisor.Setup.ViewModels.SetupOperationMode", throwOnError: true)!;
        Type windowType = setupAssembly.GetType("Sandvisor.Setup.MainWindow", throwOnError: true)!;

        string[] setupArgs = ["--lang", "zh-CN", "--theme", "light"];
        object options = optionsType.GetMethod("Parse", BindingFlags.Public | BindingFlags.Static)!
            .Invoke(null, [setupArgs])!;
        object vm = Activator.CreateInstance(
            vmType,
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public,
            binder: null,
            args: [options],
            culture: null)!;

        Window setupWindow = (Window)Activator.CreateInstance(
            windowType,
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public,
            binder: null,
            args: [vm],
            culture: null)!;
        setupWindow.Styles.Add(new global::Avalonia.Markup.Xaml.Styling.StyleInclude(new Uri("avares://Sandvisor.Setup/App.axaml"))
        {
            Source = new Uri("avares://Sandvisor.Setup/Styles/SetupTheme.axaml"),
        });

        setupWindow.Show();
        try
        {
            PropertyInfo currentScreenProp = vmType.GetProperty("CurrentScreen")!;
            PropertyInfo opModeProp = vmType.GetProperty("OperationMode")!;
            object installMode = Enum.Parse(opModeEnum, "Install");
            object uninstallMode = Enum.Parse(opModeEnum, "Uninstall");
            object completeScreen = Enum.Parse(screenEnum, "Complete");

            opModeProp.SetValue(vm, installMode);
            currentScreenProp.SetValue(vm, completeScreen);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            setupWindow.RequestedThemeVariant = global::Avalonia.Styling.ThemeVariant.Light;
            PumpUi(setupWindow);

            Panel badgeHost = Assert.IsType<Panel>(setupWindow.FindControl<Panel>("InstallCompleteBadgeHost"));
            Border checkBadge = Assert.IsType<Border>(setupWindow.FindControl<Border>("InstallCompleteCheckBadge"));
            Assert.True(badgeHost.IsEffectivelyVisible);
            Assert.True(checkBadge.IsEffectivelyVisible);

            Point? hostOrigin = badgeHost.TranslatePoint(new Point(0, 0), setupWindow);
            Point? badgeOrigin = checkBadge.TranslatePoint(new Point(0, 0), setupWindow);
            Assert.NotNull(hostOrigin);
            Assert.NotNull(badgeOrigin);
            Assert.True(badgeOrigin.Value.X > hostOrigin.Value.X + 20.0, "Check badge should sit at the right edge of the Sandvisor icon.");
            Assert.True(badgeOrigin.Value.Y > hostOrigin.Value.Y + 20.0, "Check badge should sit at the bottom edge of the Sandvisor icon.");

            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(setupWindow, captureDir, "ui-setup-complete-light.png", minWidth: 500, minHeight: 400);

                setupWindow.RequestedThemeVariant = global::Avalonia.Styling.ThemeVariant.Dark;
                PumpUi(setupWindow);
                CaptureIfRequested(setupWindow, captureDir, "ui-setup-complete-dark.png", minWidth: 500, minHeight: 400);
                setupWindow.RequestedThemeVariant = global::Avalonia.Styling.ThemeVariant.Light;
                PumpUi(setupWindow);
            }

            // Uninstall complete keeps neutral slate check instead of install brand badge.
            opModeProp.SetValue(vm, uninstallMode);
            PumpUi(setupWindow);
            Assert.False(badgeHost.IsEffectivelyVisible);
        }
        finally
        {
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            setupWindow.Close();
        }
    }

    [AvaloniaFact]
    public void SetupInstallUninstallAndUpdateWindowsUseWin11RoundedCornersWithoutInnerSquareBorder()
    {
        Assembly setupAssembly = SetupAndCliSecurityIntegrationTests.LoadSetupAssembly();
        Type optionsType = setupAssembly.GetType("Sandvisor.Setup.Engine.SetupOptions", throwOnError: true)!;
        Type setupVmType = setupAssembly.GetType("Sandvisor.Setup.ViewModels.SetupViewModel", throwOnError: true)!;
        Type screenEnum = setupAssembly.GetType("Sandvisor.Setup.ViewModels.SetupScreen", throwOnError: true)!;
        Type opModeEnum = setupAssembly.GetType("Sandvisor.Setup.ViewModels.SetupOperationMode", throwOnError: true)!;
        Type setupWindowType = setupAssembly.GetType("Sandvisor.Setup.MainWindow", throwOnError: true)!;
        Type updateVmType = setupAssembly.GetType("Sandvisor.Setup.ViewModels.UpdateProgressViewModel", throwOnError: true)!;
        Type updateWindowType = setupAssembly.GetType("Sandvisor.Setup.Views.UpdateProgressWindow", throwOnError: true)!;

        string[] setupArgs = ["--lang", "zh-CN", "--theme", "light"];
        object setupOptions = optionsType.GetMethod("Parse", BindingFlags.Public | BindingFlags.Static)!
            .Invoke(null, [setupArgs])!;
        object setupVm = Activator.CreateInstance(
            setupVmType,
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public,
            binder: null,
            args: [setupOptions],
            culture: null)!;

        Window setupWindow = (Window)Activator.CreateInstance(
            setupWindowType,
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public,
            binder: null,
            args: [setupVm],
            culture: null)!;
        setupWindow.Styles.Add(new global::Avalonia.Markup.Xaml.Styling.StyleInclude(new Uri("avares://Sandvisor.Setup/App.axaml"))
        {
            Source = new Uri("avares://Sandvisor.Setup/Styles/SetupTheme.axaml"),
        });

        string[] updateArgs = ["--update", "--lang", "zh-CN", "--theme", "light"];
        object updateOptions = optionsType.GetMethod("Parse", BindingFlags.Public | BindingFlags.Static)!
            .Invoke(null, [updateArgs])!;
        object updateVm = Activator.CreateInstance(
            updateVmType,
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public,
            binder: null,
            args: [updateOptions],
            culture: null)!;

        // Prevent UpdateProgressWindow.OnWindowOpened from running a real upgrade workflow during headless rendering.
        FieldInfo startedField = updateVmType.GetField("_started", BindingFlags.Instance | BindingFlags.NonPublic)!;
        startedField.SetValue(updateVm, true);
        updateVmType.GetProperty("ProgressPercent")!.SetValue(updateVm, 62);

        Window updateWindow = (Window)Activator.CreateInstance(
            updateWindowType,
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public,
            binder: null,
            args: [updateVm],
            culture: null)!;
        updateWindow.Styles.Add(new global::Avalonia.Markup.Xaml.Styling.StyleInclude(new Uri("avares://Sandvisor.Setup/App.axaml"))
        {
            Source = new Uri("avares://Sandvisor.Setup/Styles/SetupTheme.axaml"),
        });

        setupWindow.Show();
        updateWindow.Show();
        try
        {
            // Fixed-size BorderOnly windows lose both WS_CAPTION and WS_THICKFRAME on Win32,
            // so both Setup windows must explicitly request DWMWCP_ROUND and extended DWM chrome
            // without a 1px inner square Border fighting the native Windows 11 rounded border.
            Assert.False(setupWindow.CanResize);
            Assert.Equal(WindowDecorations.BorderOnly, setupWindow.WindowDecorations);
            Assert.True(setupWindow.ExtendClientAreaToDecorationsHint);
            Assert.Equal(44d, setupWindow.ExtendClientAreaTitleBarHeightHint);
            Assert.Equal(
                Win32Properties.WindowCornerPreference.Round,
                Win32Properties.GetWindowCornerPreference(setupWindow));
            Border setupRootBorder = Assert.IsType<Border>(setupWindow.Content);
            Assert.Equal(default, setupRootBorder.BorderThickness);

            Assert.False(updateWindow.CanResize);
            Assert.Equal(WindowDecorations.BorderOnly, updateWindow.WindowDecorations);
            Assert.True(updateWindow.ExtendClientAreaToDecorationsHint);
            Assert.Equal(40d, updateWindow.ExtendClientAreaTitleBarHeightHint);
            Assert.Equal(
                Win32Properties.WindowCornerPreference.Round,
                Win32Properties.GetWindowCornerPreference(updateWindow));
            Border updateRootBorder = Assert.IsType<Border>(updateWindow.Content);
            Assert.Equal(default, updateRootBorder.BorderThickness);

            PropertyInfo currentScreenProp = setupVmType.GetProperty("CurrentScreen")!;
            PropertyInfo opModeProp = setupVmType.GetProperty("OperationMode")!;
            object readyScreen = Enum.Parse(screenEnum, "Ready");
            object uninstallConfirmScreen = Enum.Parse(screenEnum, "UninstallConfirm");
            object installMode = Enum.Parse(opModeEnum, "Install");
            object uninstallMode = Enum.Parse(opModeEnum, "Uninstall");

            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                // Install Ready (Light & Dark)
                opModeProp.SetValue(setupVm, installMode);
                currentScreenProp.SetValue(setupVm, readyScreen);
                setupWindow.RequestedThemeVariant = global::Avalonia.Styling.ThemeVariant.Light;
                PumpUi(setupWindow);
                CaptureIfRequested(setupWindow, captureDir, "ui-setup-install-ready-light.png", minWidth: 500, minHeight: 400);

                setupWindow.RequestedThemeVariant = global::Avalonia.Styling.ThemeVariant.Dark;
                PumpUi(setupWindow);
                CaptureIfRequested(setupWindow, captureDir, "ui-setup-install-ready-dark.png", minWidth: 500, minHeight: 400);

                // Uninstall Confirm (Light & Dark)
                opModeProp.SetValue(setupVm, uninstallMode);
                currentScreenProp.SetValue(setupVm, uninstallConfirmScreen);
                setupWindow.RequestedThemeVariant = global::Avalonia.Styling.ThemeVariant.Light;
                PumpUi(setupWindow);
                CaptureIfRequested(setupWindow, captureDir, "ui-setup-uninstall-confirm-light.png", minWidth: 500, minHeight: 400);

                setupWindow.RequestedThemeVariant = global::Avalonia.Styling.ThemeVariant.Dark;
                PumpUi(setupWindow);
                CaptureIfRequested(setupWindow, captureDir, "ui-setup-uninstall-confirm-dark.png", minWidth: 500, minHeight: 400);

                // Update Progress (Light & Dark)
                updateWindow.RequestedThemeVariant = global::Avalonia.Styling.ThemeVariant.Light;
                PumpUi(updateWindow);
                CaptureIfRequested(updateWindow, captureDir, "ui-setup-update-progress-light.png", minWidth: 400, minHeight: 100);

                updateWindow.RequestedThemeVariant = global::Avalonia.Styling.ThemeVariant.Dark;
                PumpUi(updateWindow);
                CaptureIfRequested(updateWindow, captureDir, "ui-setup-update-progress-dark.png", minWidth: 400, minHeight: 100);
            }
        }
        finally
        {
            updateVmType.GetProperty("IsCompleted")!.SetValue(updateVm, true);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            updateWindow.Close();
            setupWindow.Close();
        }
    }

    [Fact]
    public void EmbeddedAppAndCoreLocaleCatalogsHaveCompleteKeyParityBetweenEnglishAndChinese()
    {
        AssertLocaleParity(typeof(Loc).Assembly, "AppLocales", forbidMiddot: true);
        AssertLocaleParity(typeof(SandvisorLocalizer).Assembly, "Locales", forbidMiddot: false);
    }

    private static void AssertLocaleParity(Assembly assembly, string scopeName, bool forbidMiddot)
    {
        FrozenDictionary<string, FrozenDictionary<string, string>> catalogs =
            LocaleCatalogLoader.LoadEmbeddedJsonLocales(
                assembly,
                scopeName,
                UiTestLocaleJsonContext.Default.DictionaryStringString);

        Assert.True(catalogs.Count >= 2, $"{scopeName}: expected at least 2 embedded locale catalogs.");
        Assert.True(catalogs.TryGetValue(SandvisorLocalizer.EnglishLanguageCode, out FrozenDictionary<string, string>? en));
        Assert.NotEmpty(en);

        foreach (KeyValuePair<string, FrozenDictionary<string, string>> entry in catalogs)
        {
            string localeCode = entry.Key;
            FrozenDictionary<string, string> localized = entry.Value;
            Assert.NotEmpty(localized);

            List<string> missingInLocale = en.Keys.Except(localized.Keys, StringComparer.Ordinal).OrderBy(static k => k, StringComparer.Ordinal).ToList();
            List<string> missingInEn = localized.Keys.Except(en.Keys, StringComparer.Ordinal).OrderBy(static k => k, StringComparer.Ordinal).ToList();

            Assert.True(missingInLocale.Count == 0, $"{scopeName}: missing in {localeCode}.json -> {string.Join(", ", missingInLocale)}");
            Assert.True(missingInEn.Count == 0, $"{scopeName}: missing in en-US.json -> {string.Join(", ", missingInEn)}");

            foreach (KeyValuePair<string, string> pair in en)
            {
                string enPlaceholders = ExtractPlaceholderSignature(pair.Value);
                string localizedPlaceholders = ExtractPlaceholderSignature(localized[pair.Key]);
                Assert.True(
                    string.Equals(enPlaceholders, localizedPlaceholders, StringComparison.Ordinal),
                    $"{scopeName} ({localeCode}): placeholder mismatch for '{pair.Key}' (en-US=[{enPlaceholders}], {localeCode}=[{localizedPlaceholders}]).");
            }

            if (forbidMiddot)
            {
                Assert.DoesNotContain(localized.Values, static v => v.Contains('·'));
            }
        }
    }

    private static string ExtractPlaceholderSignature(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return string.Empty;
        }

        MatchCollection matches = UiPlaceholderRegex().Matches(text);
        if (matches.Count == 0)
        {
            return string.Empty;
        }

        var indices = new HashSet<int>();
        for (int i = 0; i < matches.Count; i++)
        {
            if (int.TryParse(matches[i].Groups[1].Value, out int index))
            {
                indices.Add(index);
            }
        }

        List<int> sorted = [.. indices];
        sorted.Sort();
        return string.Join(',', sorted);
    }

    [GeneratedRegex(@"\{(\d+)(?:,[^}]+)?(?::[^}]+)?\}")]
    private static partial Regex UiPlaceholderRegex();

    public void Dispose()
    {
        SandvisorLocalizer.SetLanguage(_originalLanguage);
    }

    private static void CaptureIfRequested(
        Window window,
        string? outputDir,
        string fileName,
        int minWidth = 900,
        int minHeight = 600)
    {
        PumpUi(window);
        if (!string.IsNullOrWhiteSpace(outputDir))
        {
            // Allow 110-160ms GPU entrance/brush transitions to finish on wall-clock render ticks before snapshotting.
            Thread.Sleep(220);
            AvaloniaHeadlessPlatform.ForceRenderTimerTick(2);
            PumpUi(window);
        }

        using WriteableBitmap? frame = window.CaptureRenderedFrame();
        Assert.NotNull(frame);
        Assert.True(frame.PixelSize.Width >= minWidth && frame.PixelSize.Height >= minHeight);

        if (!string.IsNullOrWhiteSpace(outputDir))
        {
            Directory.CreateDirectory(outputDir);
            frame.Save(Path.Combine(outputDir, fileName), PngBitmapEncoderOptions.Default);
        }
    }

    [AvaloniaFact]
    public async Task GpuAccelerationUiAdaptsToZeroOneTwoGpusAndWizardOptInDefaultOff()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        SandvisorStateDocument seed = CreateSeedState("en-US");
        List<RunningSandboxInfo> running =
        [
            new(
                SandboxId: ReviewSandboxId,
                ComputeSystemId: "vm-gpu-running",
                Name: "7-Zip Review Lab",
                LifecycleMode: LifecycleMode.Persistent,
                State: SandboxInstanceState.Running,
                ActiveWindowCount: 1,
                ActiveProcessCount: 1,
                LocalRdpTunnelPort: 55101,
                BorderAccentHex: "#0066CC",
                GuestUsername: "admin",
                ProtectedPasswordBase64: null,
                StartedAtUtc: DateTimeOffset.UtcNow,
                TemplateId: CleanTemplateId,
                CanSaveState: false,
                HasPlan9Device: false,
                HasGpuPv: true,
                HasPendingHardwareRestart: false),
        ];

        var backend = new RecordingBackendClient(seed, running)
        {
            HostGpus = [],
        };
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Sandboxes.AutoSaveDebounceDelayMs = 10;
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await window.InitializeAsync();
            PumpUi(window);

            // 1. 0-GPU host: toggles disabled cleanly across Home, Settings, Wizard, and Sandboxes (when GPU is OFF).
            Assert.False(viewModel.HasHostGpus);
            Assert.False(viewModel.CanToggleHomeGpu);
            Assert.False(viewModel.Settings.CanToggleDefaultGpu);
            Assert.False(viewModel.Sandboxes.HasHostGpus);

            // Running GPU-PV sandbox shows specific GPU Hibernate unavailable tooltip.
            viewModel.Sandboxes.SelectSandboxById(ReviewSandboxId);
            PumpUi(window);
            Assert.Equal(Loc.Instance.SandboxesHibernateUnavailableGpuTooltip, viewModel.Sandboxes.HibernateTooltip);

            // 0-GPU escape hatch: a previously GPU-ON sandbox can still be toggled OFF even on a 0-GPU host.
            Assert.True(viewModel.Sandboxes.EditGpuEnabled);
            Assert.True(viewModel.Sandboxes.CanToggleGpu);
            CaptureIfRequested(window, captureDir, "gpu-home-0gpu-light.png");

            // 2. 1-GPU host: single toggle + GPU name shown, no Graphics device dropdown.
            const string Gpu1Path = @"\\?\PCI#VEN_8086&DEV_E20C#{064092b3-625e-43bf-9eb5-dc845897dd59}\GPUPARAV";
            const string Gpu2Path = @"\\?\PCI#VEN_10DE&DEV_2704#{064092b3-625e-43bf-9eb5-dc845897dd59}\GPUPARAV";
            backend.HostGpus = [new HostGpuDeviceInfo("Intel(R) Arc(TM) B570 Graphics", Gpu1Path, null)];
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            Assert.True(viewModel.HasHostGpus);
            Assert.True(viewModel.Settings.CanToggleDefaultGpu);
            Assert.True(viewModel.Sandboxes.HasSingleHostGpu);
            Assert.False(viewModel.Sandboxes.HasMultipleHostGpus);
            Assert.True(viewModel.Sandboxes.ShowSingleHostGpuName);
            Assert.Equal("Intel(R) Arc(TM) B570 Graphics", viewModel.Sandboxes.SingleHostGpuName);
            Assert.False(viewModel.Sandboxes.ShowGpuDevicePicker);
            CaptureIfRequested(window, captureDir, "gpu-home-default-off-light.png");

            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectedDetailTab = SandboxDetailTab.Compute;
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "gpu-sandboxes-1gpu-light.png");

            // 3. 2-GPU host: single Graphics device dropdown shows Auto + 2 GPUs; polling does not reset list.
            backend.HostGpus =
            [
                new HostGpuDeviceInfo("Intel(R) Arc(TM) B570 Graphics", Gpu1Path, null),
                new HostGpuDeviceInfo("NVIDIA GeForce RTX 4080", Gpu2Path, null),
            ];
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            Assert.True(viewModel.Sandboxes.HasMultipleHostGpus);
            Assert.True(viewModel.Sandboxes.ShowGpuDevicePicker);
            Assert.Equal(3, viewModel.Sandboxes.GpuDeviceOptions.Count);
            Assert.True(viewModel.Sandboxes.GpuDeviceOptions[0].IsAuto);
            Assert.Equal("NVIDIA GeForce RTX 4080", viewModel.Sandboxes.GpuDeviceOptions[2].DisplayName);
            CaptureIfRequested(window, captureDir, "gpu-sandboxes-2gpu-light.png");

            // Capture Settings GPU row (single Default GPU toggle, Template GPU row removed).
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);
            ScrollViewer? settingsScroller = window.GetVisualDescendants()
                .OfType<ScrollViewer>()
                .FirstOrDefault(static sv => sv.IsEffectivelyVisible && sv.Extent.Height > sv.Viewport.Height);
            if (settingsScroller is not null)
            {
                settingsScroller.Offset = new Vector(0, settingsScroller.Extent.Height * 0.28);
                PumpUi(window);
            }

            CaptureIfRequested(window, captureDir, "gpu-settings-light.png");

            // 4. Wizard Step 3 defaults GPU OFF and lets user opt in explicitly.
            viewModel.OpenNewSandboxWizardCommand.Execute(null);
            viewModel.NewSandboxWizard.NextStepCommand.Execute(null);
            viewModel.NewSandboxWizard.NextStepCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.NewSandboxWizard.HasHostGpus);
            Assert.False(viewModel.NewSandboxWizard.EnableGpu);
            Assert.DoesNotContain("GPU", viewModel.NewSandboxWizard.SummaryResources, StringComparison.OrdinalIgnoreCase);
            CaptureIfRequested(window, captureDir, "gpu-wizard-step3-light.png");

            viewModel.NewSandboxWizard.EnableGpu = true;
            PumpUi(window);
            Assert.Contains("GPU", viewModel.NewSandboxWizard.SummaryResources, StringComparison.OrdinalIgnoreCase);
            CaptureIfRequested(window, captureDir, "gpu-wizard-step3-on-light.png");

            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "gpu-wizard-step3-dark.png");
            viewModel.NewSandboxWizard.CancelCommand.Execute(null);
            viewModel.NavigateSandboxesCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "gpu-sandboxes-2gpu-dark.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
        }
        finally
        {
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task TopBarStatusAndPopoverDistinguishWarmStandbyPreparingFailedIdleAndReadyStates()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);

        SandvisorStateDocument seedState = CreateSeedState(SandvisorLocalizer.EnglishLanguageCode);
        WarmStandbyStatus currentStandby = new(
            Enabled: true,
            Ready: false,
            TemplateId: null,
            TemplateName: null,
            ComputeSystemId: null,
            EstimatedMemoryMb: 0,
            IsPreparing: true,
            LastError: null);

        var backend = new RecordingBackendClient(seedState, CreateSeedRunning());
        backend.CustomHandler = (request, _) =>
        {
            if (request.Command == IpcCommands.GetStatus)
            {
                return Task.FromResult<IpcResponse?>(new IpcResponse(
                    request.RequestId,
                    Success: true,
                    State: backend.CurrentState,
                    RunningSandboxes: [.. backend.RunningSandboxes],
                    StandbyStatus: currentStandby,
                    HostGpus: backend.HostGpus,
                    HasAdminAccess: backend.HasAdminAccess,
                    HasOtherUsersResources: backend.HasOtherUsersResources));
            }

            return Task.FromResult<IpcResponse?>(null);
        };

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

            // 1. Preparing state (Enabled=true, Ready=false, IsPreparing=true) -> blue spinner pill.
            Assert.True(viewModel.IsSidebarStatusBusy);
            Assert.True(viewModel.IsTopBarStatusBusyPill);
            Assert.False(viewModel.IsTopBarStatusWarnPill);
            Assert.False(viewModel.IsStandbyDotWarn);
            Assert.Equal(Loc.Instance.StandbyPreparing, viewModel.StandbyStatusText);
            Assert.Equal(Loc.Instance.StandbyPreparing, viewModel.StatusPopoverQuickLaunchValue);

            Button? busyButton = window.FindControl<Button>("TopBarStatusBusyButton");
            Button? warnButton = window.FindControl<Button>("TopBarStatusWarnButton");
            Assert.NotNull(busyButton);
            Assert.NotNull(warnButton);
            Assert.True(busyButton.IsEffectivelyVisible);
            Assert.False(warnButton.IsEffectivelyVisible);

            viewModel.ToggleStatusPopoverCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "standby-preparing-popover-light.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "standby-preparing-popover-dark.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);

            // 2. Failed state (Enabled=true, Ready=false, IsPreparing=false, LastError!=null) -> amber warning pill & card.
            currentStandby = new WarmStandbyStatus(
                Enabled: true,
                Ready: false,
                TemplateId: null,
                TemplateName: null,
                ComputeSystemId: null,
                EstimatedMemoryMb: 0,
                IsPreparing: false,
                LastError: "HCS operation 'HcsStartComputeSystem' failed with HRESULT 0x80070005: Access is denied.");

            await viewModel.RefreshStateAsync();
            PumpUi(window);

            Assert.False(viewModel.IsSidebarStatusBusy);
            Assert.False(viewModel.IsTopBarStatusBusyPill);
            Assert.True(viewModel.HasWarmStandbyFailure);
            Assert.True(viewModel.IsStandbyDotWarn);
            Assert.True(viewModel.IsTopBarStatusWarnPill);
            Assert.True(viewModel.HasStatusPopoverWarningCard);
            Assert.False(busyButton.IsEffectivelyVisible);
            Assert.True(warnButton.IsEffectivelyVisible);
            Assert.Equal(Loc.Instance.StandbyFailed, viewModel.StandbyStatusText);
            Assert.Equal(Loc.Instance.StandbyFailedShort, viewModel.StatusPopoverQuickLaunchValue);
            Assert.Equal(Loc.Instance.StandbyFailedTooltip, viewModel.StatusPopoverWarningMessage);

            // Onboarding summary mirrors Failed state accurately when synced during onboarding.
            viewModel.Onboarding.SyncFromState(seedState, currentStandby);
            Assert.False(viewModel.Onboarding.IsStandbyDotBlue);
            Assert.True(viewModel.Onboarding.IsStandbyDotWarn);
            Assert.False(viewModel.Onboarding.IsStandbyDotOn);
            Assert.Equal(Loc.Instance.StandbyFailed, viewModel.Onboarding.SummaryStandbyText);

            CaptureIfRequested(window, captureDir, "standby-failed-popover-light.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "standby-failed-popover-dark.png");

            // Live zh-CN switch refreshes failed pill, popover row, and warning card immediately.
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);
            Assert.Equal("快速启动准备失败", viewModel.StandbyStatusText);
            Assert.Equal("准备失败", viewModel.StatusPopoverQuickLaunchValue);
            Assert.Equal("后台快速启动准备失败，请在活动日志中查看详情。", viewModel.StatusPopoverWarningMessage);
            CaptureIfRequested(window, captureDir, "standby-failed-popover-zh-dark.png");

            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "standby-failed-popover-zh-light.png");

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            PumpUi(window);

            // 3. Idle state (Enabled=true, Ready=false, IsPreparing=false, LastError=null) -> calm icon-only, NOT Preparing.
            currentStandby = new WarmStandbyStatus(
                Enabled: true,
                Ready: false,
                TemplateId: null,
                TemplateName: null,
                ComputeSystemId: null,
                EstimatedMemoryMb: 0,
                IsPreparing: false,
                LastError: null);

            await viewModel.RefreshStateAsync();
            PumpUi(window);

            Assert.False(viewModel.IsSidebarStatusBusy);
            Assert.False(viewModel.HasWarmStandbyFailure);
            Assert.False(viewModel.IsStandbyDotWarn);
            Assert.True(viewModel.IsTopBarStatusIconOnly);
            Assert.Equal(Loc.Instance.StandbyStandingBy, viewModel.StandbyStatusText);
            Assert.Equal(Loc.Instance.StandbyStandingBy, viewModel.StatusPopoverQuickLaunchValue);
            viewModel.Onboarding.SyncFromState(seedState, currentStandby);
            Assert.False(viewModel.Onboarding.IsStandbyDotBlue);
            Assert.False(viewModel.Onboarding.IsStandbyDotWarn);
            Assert.True(viewModel.Onboarding.IsStandbyDotOff);

            // 4. Ready state (Enabled=true, Ready=true) -> green dot, icon-only top bar, Ready popover value.
            currentStandby = new WarmStandbyStatus(
                Enabled: true,
                Ready: true,
                TemplateId: CleanTemplateId,
                TemplateName: "Clean System",
                ComputeSystemId: "standby-ready-vm",
                EstimatedMemoryMb: 128,
                IsPreparing: false,
                LastError: null);

            await viewModel.RefreshStateAsync();
            PumpUi(window);

            Assert.False(viewModel.IsSidebarStatusBusy);
            Assert.False(viewModel.IsStandbyDotWarn);
            Assert.True(viewModel.IsStandbyDotOn);
            Assert.True(viewModel.IsTopBarStatusIconOnly);
            Assert.Equal(Loc.Instance.StatusPopoverReady, viewModel.StatusPopoverQuickLaunchValue);
            viewModel.Onboarding.SyncFromState(seedState, currentStandby);
            Assert.True(viewModel.Onboarding.IsStandbyDotOn);

            CaptureIfRequested(window, captureDir, "standby-ready-popover-light.png");
            viewModel.CloseStatusPopoverCommand.Execute(null);
            PumpUi(window);
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task FileMappingHomeLaunchOptionsSandboxesAndCopyProgressEndToEnd()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorFileMappingUi_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        string sampleFolder = Path.Combine(tempRoot, "ProjectWorkspace");
        string sampleFile = Path.Combine(tempRoot, "Invoice.pdf");
        string sampleExe = Path.Combine(tempRoot, "SampleTool.exe");
        string savedStateStub = Path.Combine(tempRoot, "saved-state.vmrs");
        Directory.CreateDirectory(sampleFolder);
        File.WriteAllText(sampleFile, "pdf-stub");
        string sourceExe = Path.Combine(AppContext.BaseDirectory, "Sandvisor.App.exe");
        if (File.Exists(sourceExe))
        {
            File.Copy(sourceExe, sampleExe, overwrite: true);
        }
        else
        {
            File.Copy(Path.Combine(Environment.SystemDirectory, "cmd.exe"), sampleExe, overwrite: true);
        }

        File.WriteAllBytes(savedStateStub, [0x56, 0x4D, 0x52, 0x53]);

        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        try
        {
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            SandvisorStateDocument seedState = CreateSeedState(SandvisorLocalizer.EnglishLanguageCode);

            // Give Dev Workspace a SavedState file so we can verify gray dot + Moon + SavedState conflict notice.
            List<SandboxProfile> updatedSandboxes = [.. seedState.Sandboxes];
            int devIdx = updatedSandboxes.FindIndex(s => s.Id == DevSandboxId);
            Assert.True(devIdx >= 0);
            updatedSandboxes[devIdx] = updatedSandboxes[devIdx] with { SavedStateFilePath = savedStateStub };
            seedState = seedState with { Sandboxes = updatedSandboxes };

            DateTimeOffset now = DateTimeOffset.UtcNow;
            List<RunningSandboxInfo> seedRunning =
            [
                new RunningSandboxInfo(
                    ReviewSandboxId,
                    "vm-review",
                    "7-Zip Review Lab",
                    LifecycleMode.Persistent,
                    SandboxInstanceState.Running,
                    ActiveWindowCount: 2,
                    ActiveProcessCount: 2,
                    LocalRdpTunnelPort: 54001,
                    BorderAccentHex: "#0066CC",
                    GuestUsername: SandvisorConstants.DefaultGuestUsername,
                    ProtectedPasswordBase64: null,
                    StartedAtUtc: now,
                    HasPlan9Device: true,
                    ActiveSessionMounts:
                    [
                        new SessionMountInfo(
                            ShareId: "s-rw-folder",
                            HostPath: sampleFolder,
                            GuestMountPath: @"C:\Shared\ProjectWorkspace",
                            ReadOnly: false,
                            IsFile: false,
                            MountedAtUtc: now),
                    ]),
                new RunningSandboxInfo(
                    "temp-filemap-noplan9",
                    "vm-temp-filemap",
                    "Disposable File Reader",
                    LifecycleMode.Ephemeral,
                    SandboxInstanceState.Running,
                    ActiveWindowCount: 1,
                    ActiveProcessCount: 1,
                    LocalRdpTunnelPort: 54009,
                    BorderAccentHex: "#0F766E",
                    GuestUsername: SandvisorConstants.DefaultGuestUsername,
                    ProtectedPasswordBase64: null,
                    StartedAtUtc: now,
                    HasPlan9Device: false,
                    ActiveSessionMounts:
                    [
                        new SessionMountInfo(
                            ShareId: "vmap-file-1",
                            HostPath: sampleFile,
                            GuestMountPath: @"C:\Shared\Mapped Files\Invoice.pdf",
                            ReadOnly: true,
                            IsFile: true,
                            MountedAtUtc: now),
                        new SessionMountInfo(
                            ShareId: "s-rw-temp",
                            HostPath: sampleFolder,
                            GuestMountPath: @"C:\Shared\ProjectWorkspace",
                            ReadOnly: false,
                            IsFile: false,
                            MountedAtUtc: now),
                    ]),
            ];

            var backend = new RecordingBackendClient(seedState, seedRunning);
            using var rail = new RecordingRailSessionController();
            var notifications = new RecordingNativeNotificationService();
            using var viewModel = new MainViewModel(
                backend,
                rail,
                nativeNotifications: notifications)
            {
                HomeLaunchResetDelayMs = 0,
            };

            var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false)
            {
                Width = 1160,
                Height = 760,
            };

            try
            {
                window.Show();
                await window.InitializeAsync();
                PumpUi(window);

                // 1. Home view: Icon-led File access dropdown synced with SelectedHomeFileDeliveryMode
                //    + amber FolderPen RW indicator ONLY on RW-mounted sandbox.
                Assert.True(viewModel.IsHomeDeliveryAuto);
                Assert.Equal(FileDeliveryMode.Auto, viewModel.SelectedHomeFileDeliveryOption?.Mode);
                HomeSandboxRowViewModel reviewRow = Assert.Single(viewModel.HomeSandboxes, r => r.SandboxId == ReviewSandboxId);
                Assert.True(reviewRow.ShowReadWriteShareIcon);
                HomeSandboxRowViewModel devRow = Assert.Single(viewModel.HomeSandboxes, r => r.SandboxId == DevSandboxId);
                Assert.False(devRow.ShowReadWriteShareIcon);

                CaptureIfRequested(window, captureDir, "file-mapping-home-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "file-mapping-home-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);

                // Compact 820x560 layout check (zero clipping) + Japanese locale check.
                window.Width = 820;
                window.Height = 560;
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "file-mapping-home-compact-light.png", minWidth: 780, minHeight: 520);
                window.Width = 1160;
                window.Height = 760;
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.JapaneseLanguageCode);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "file-mapping-home-ja-light.png");
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "file-mapping-home-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "file-mapping-home-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
                PumpUi(window);

                // 2. Ironclad Home one-shot Read-Write rule: switching Target while MapReadWrite is armed
                //    MUST NOT disarm MapReadWrite or clobber persisted delivery mode; dropping a folder
                //    MUST open LaunchOptionsDialog (NOT launch directly) AND immediately reset Home to Auto!
                viewModel.SelectedHomeFileDeliveryOption = Assert.Single(
                    viewModel.HomeFileDeliveryOptions,
                    o => o.Mode == FileDeliveryMode.MapReadWrite);
                Assert.True(viewModel.IsHomeDeliveryMapRw);
                viewModel.SetTargetExistingCommand.Execute(null);
                PumpUi(window);
                Assert.True(viewModel.IsHomeDeliveryMapRw);
                viewModel.SetTargetNewCommand.Execute(null);
                PumpUi(window);
                Assert.True(viewModel.IsHomeDeliveryMapRw);

                int launchesBeforeRwDrop = backend.SentRequests.Count(r => r.Command == IpcCommands.LaunchSandbox);
                await viewModel.HandleDroppedPathsAsync([sampleFolder]);
                PumpUi(window);

                Assert.True(viewModel.IsLaunchOptionsOpen);
                Assert.True(viewModel.IsHomeDeliveryAuto);
                Assert.Equal(FileDeliveryMode.Auto, viewModel.SelectedHomeFileDeliveryOption?.Mode);
                Assert.Equal(launchesBeforeRwDrop, backend.SentRequests.Count(r => r.Command == IpcCommands.LaunchSandbox));
                Assert.True(viewModel.LaunchOptions.HasEffectiveReadWrite);
                Assert.True(viewModel.LaunchOptions.ShowRwWarningBanner);
                Assert.True(viewModel.LaunchOptions.IsConfirmWarning);
                Assert.True(viewModel.LaunchOptions.HasHeaderShellIcon);
                Assert.NotNull(viewModel.LaunchOptions.HeaderShellIcon);
                Assert.True(viewModel.LaunchOptions.HeaderShellIcon.PixelSize.Width >= 16);
                Assert.True(viewModel.LaunchOptions.HeaderShellIcon.PixelSize.Height >= 16);

                CaptureIfRequested(window, captureDir, "file-mapping-launch-options-rw-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "file-mapping-launch-options-rw-dark.png");

                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "file-mapping-launch-options-rw-zh-light.png");
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
                PumpUi(window);

                viewModel.LaunchOptions.CancelCommand.Execute(null);
                PumpUi(window);
                Assert.False(viewModel.IsLaunchOptionsOpen);

                // 3. Route 1 single-file LaunchOptionsDialog: only Copy and Read-Only focus tiles visible (NO RW!),
                //    with single-file explanation surfaced via File handling InfoTip and real Windows Explorer icon.
                viewModel.OpenLaunchOptionsDialog([sampleExe], deliveryOverride: FileDeliveryMode.Auto);
                PumpUi(window);
                Assert.True(viewModel.IsLaunchOptionsOpen);
                Assert.True(viewModel.LaunchOptions.IsFilesOnly);
                Assert.Equal("SampleTool.exe", viewModel.LaunchOptions.HeaderTitle);
                Assert.True(viewModel.LaunchOptions.HasHeaderShellIcon);
                Assert.NotNull(viewModel.LaunchOptions.HeaderShellIcon);
                Assert.True(viewModel.LaunchOptions.HeaderShellIcon.PixelSize.Width >= 16);
                CaptureIfRequested(window, captureDir, "file-mapping-launch-options-exe-light.png");
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "file-mapping-launch-options-exe-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
                PumpUi(window);
                viewModel.LaunchOptions.CancelCommand.Execute(null);
                PumpUi(window);

                // Verify HostShellIconCache rejects UNC and non-existent paths, recognizes drive roots,
                // normalizes forward-slash local paths, and never poisons shared cache keys on failure.
                using (var iconCacheCheck = new HostShellIconCache())
                {
                    Assert.Null(iconCacheCheck.TryGetOrExtract(@"\\untrusted-host\share\payload.exe", isDirectory: false));
                    Assert.Null(iconCacheCheck.TryGetOrExtract(Path.Combine(tempRoot, "does-not-exist.exe"), isDirectory: false));
                    Assert.True(HostShellIconCache.IsDriveRootPath(@"C:\"));
                    Assert.True(HostShellIconCache.IsDriveRootPath("D:/"));
                    Assert.False(HostShellIconCache.IsDriveRootPath(sampleFolder));

                    Bitmap? forwardSlashFileIcon = iconCacheCheck.TryGetOrExtract(sampleFile.Replace('\\', '/'), isDirectory: false);
                    Assert.NotNull(forwardSlashFileIcon);
                    Bitmap? driveRootIcon = iconCacheCheck.TryGetOrExtract(Path.GetPathRoot(sampleFolder)!, isDirectory: true);
                    Bitmap? standardFolderIcon = iconCacheCheck.TryGetOrExtract(sampleFolder, isDirectory: true);
                    Assert.NotNull(driveRootIcon);
                    Assert.NotNull(standardFolderIcon);
                    Assert.NotSame(driveRootIcon, standardFolderIcon);
                }

                viewModel.OpenLaunchOptionsDialog([sampleFile], deliveryOverride: FileDeliveryMode.Auto);
                PumpUi(window);
                Assert.True(viewModel.IsLaunchOptionsOpen);
                Assert.True(viewModel.LaunchOptions.IsFilesOnly);
                Assert.True(viewModel.LaunchOptions.ShowDeliveryTiles);
                Assert.False(viewModel.LaunchOptions.ShowReadWriteDeliveryOption);
                Assert.Equal(2, viewModel.LaunchOptions.DeliveryModeOptions.Count);
                Assert.Equal("Invoice.pdf", viewModel.LaunchOptions.HeaderTitle);
                Assert.True(viewModel.LaunchOptions.HasHeaderShellIcon);
                Assert.Equal(LaunchNetworkOptionKind.InternetOnly, viewModel.LaunchOptions.SelectedNetworkOption?.Kind);
                Assert.Contains(Loc.Instance.LaunchOptionsSingleFileRwNotice, viewModel.LaunchOptions.DeliverySectionInfoTip, StringComparison.Ordinal);
                CaptureIfRequested(window, captureDir, "file-mapping-launch-options-file-light.png");
                viewModel.LaunchOptions.CancelCommand.Execute(null);
                PumpUi(window);

                // 4. Mixed selection + per-item Explorer shell icons + SavedState conflict + Switch to isolated copy + Sensitive path block.
                viewModel.OpenLaunchOptionsDialog([sampleExe, sampleFile, sampleFolder], deliveryOverride: FileDeliveryMode.Auto);
                PumpUi(window);
                Assert.True(viewModel.LaunchOptions.IsMixedSelection);
                Assert.False(viewModel.LaunchOptions.ShowDeliveryTiles);
                Assert.True(viewModel.LaunchOptions.ShowPerItemList);
                Assert.False(viewModel.LaunchOptions.HasHeaderShellIcon);
                Assert.All(viewModel.LaunchOptions.Items, i => Assert.True(i.HasShellIcon));
                Assert.Equal(4, viewModel.LaunchOptions.DeliveryModeOptions.Count);
                viewModel.LaunchOptions.SetDeliveryMapRwCommand.Execute(null);
                PumpUi(window);
                Assert.Equal(FileDeliveryMode.MapReadWrite, viewModel.LaunchOptions.SelectedDeliveryOption?.Mode);
                Assert.Contains(Loc.Instance.LaunchOptionsMixedFilesClampedNotice, viewModel.LaunchOptions.DeliverySectionInfoTip, StringComparison.Ordinal);
                LaunchTargetItemViewModel mixedFileItem = Assert.Single(
                    viewModel.LaunchOptions.Items,
                    i => string.Equals(i.DisplayName, "Invoice.pdf", StringComparison.OrdinalIgnoreCase));
                Assert.Equal(FileDeliveryMode.MapReadOnly, mixedFileItem.EffectiveMode);

                // Custom per-item override (file -> Copy while folder stays RW) must NOT falsely highlight Auto
                // and must clear Apply All selection (showing Custom placeholder) and mixed-clamped detail.
                DeliveryChoiceOption copyChoice = Assert.Single(mixedFileItem.AvailableOptions, o => o.Mode == FileDeliveryMode.Copy);
                mixedFileItem.SelectedOption = copyChoice;
                PumpUi(window);
                Assert.Null(viewModel.LaunchOptions.SelectedDeliveryMode);
                Assert.Null(viewModel.LaunchOptions.SelectedDeliveryOption);
                Assert.True(viewModel.LaunchOptions.ShowCustomDeliveryPlaceholder);
                Assert.False(viewModel.LaunchOptions.IsDeliveryAuto);
                Assert.All(viewModel.LaunchOptions.DeliveryModeOptions, o => Assert.False(o.IsSelected));
                Assert.Contains(Loc.Instance.LaunchOptionsMixedFilesClampedNotice, viewModel.LaunchOptions.DeliverySectionInfoTip, StringComparison.Ordinal);
                LaunchTargetItemViewModel mixedExeItem = Assert.Single(
                    viewModel.LaunchOptions.Items,
                    i => string.Equals(i.DisplayName, "SampleTool.exe", StringComparison.OrdinalIgnoreCase));
                mixedExeItem.SelectedOption = Assert.Single(mixedExeItem.AvailableOptions, o => o.Mode == FileDeliveryMode.Copy);
                PumpUi(window);
                Assert.DoesNotContain(Loc.Instance.LaunchOptionsMixedFilesClampedNotice, viewModel.LaunchOptions.DeliverySectionInfoTip, StringComparison.Ordinal);
                viewModel.LaunchOptions.SetDeliveryMapRwCommand.Execute(null);
                PumpUi(window);

                // Select SavedState sandbox (Dev Workspace) -> shows SavedState conflict banner & Switch to isolated copy!
                viewModel.LaunchOptions.SetTargetExistingCommand.Execute(null);
                SandboxListItemViewModel savedStateOpt = Assert.Single(
                    viewModel.LaunchOptions.ExistingSandboxes,
                    s => s.Id == DevSandboxId);
                Assert.True(savedStateOpt.HasSavedState);
                viewModel.LaunchOptions.SelectedExistingSandbox = savedStateOpt;
                PumpUi(window);
                Assert.True(viewModel.LaunchOptions.RequiresDiscardSavedState);
                Assert.True(viewModel.LaunchOptions.ShowSavedStateMapNotice);
                CaptureIfRequested(window, captureDir, "file-mapping-launch-options-mixed-savedstate-light.png");

                // Select running Ephemeral sandbox without Plan 9 -> MUST block folder mapping instead of offering Restart!
                SandboxListItemViewModel ephemeralNoPlan9Opt = Assert.Single(
                    viewModel.LaunchOptions.ExistingSandboxes,
                    s => s.Id == "temp-filemap-noplan9");
                viewModel.LaunchOptions.SelectedExistingSandbox = ephemeralNoPlan9Opt;
                PumpUi(window);
                Assert.False(viewModel.LaunchOptions.RequiresRestartForPlan9);
                Assert.True(viewModel.LaunchOptions.IsEphemeralPlan9Blocked);
                Assert.True(viewModel.LaunchOptions.ShowEphemeralPlan9BlockedNotice);
                Assert.False(viewModel.LaunchOptions.CanConfirm);

                viewModel.LaunchOptions.SwitchAllToCopyCommand.Execute(null);
                PumpUi(window);
                Assert.False(viewModel.LaunchOptions.IsEphemeralPlan9Blocked);
                Assert.True(viewModel.LaunchOptions.CanConfirm);
                Assert.False(viewModel.LaunchOptions.RequiresDiscardSavedState);
                Assert.False(viewModel.LaunchOptions.HasEffectiveReadWrite);
                Assert.All(viewModel.LaunchOptions.Items, i => Assert.Equal(FileDeliveryMode.Copy, i.EffectiveMode));
                viewModel.LaunchOptions.CancelCommand.Execute(null);
                PumpUi(window);

                // Sensitive path hard block disables confirm button (and hides Switch to copy for C:\Windows
                // because Windows system folders are blocked under Copy as well).
                string windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                viewModel.OpenLaunchOptionsDialog([windowsDir], deliveryOverride: FileDeliveryMode.MapReadOnly);
                PumpUi(window);
                Assert.True(viewModel.LaunchOptions.HasBlockedItems);
                Assert.False(viewModel.LaunchOptions.CanResolveBlockedBySwitchingToCopy);
                Assert.False(viewModel.LaunchOptions.CanConfirm);
                CaptureIfRequested(window, captureDir, "file-mapping-launch-options-blocked-light.png");
                viewModel.LaunchOptions.CancelCommand.Execute(null);
                PumpUi(window);

                // 5. Direct Sandbox Row drop always resolves delivery as Auto regardless of Home File access toggle.
                viewModel.SetHomeDeliveryCopyCommand.Execute(null);
                Assert.True(viewModel.IsHomeDeliveryCopy);
                await viewModel.HandleDroppedPathsAsync([sampleFolder], targetSandboxId: ReviewSandboxId);
                PumpUi(window);
                IpcRequest rowDropLaunch = backend.SentRequests.Last(r => r.Command == IpcCommands.LaunchSandbox);
                Assert.Equal(ReviewSandboxId, rowDropLaunch.Launch?.SandboxId);
                Assert.Equal(FileDeliveryMode.Auto, rowDropLaunch.Launch?.DeliveryMode);
                viewModel.SetHomeDeliveryAutoCommand.Execute(null);

                // 6. Live copy progress bar + Cancel + Continue in background + Top-Bar Status Popover!
                var copyGate = new TaskCompletionSource<IpcResponse?>(TaskCreationOptions.RunContinuationsAsynchronously);
                string? capturedCopyOpId = null;
                backend.CustomHandler = (req, _) =>
                {
                    if (req.Command == IpcCommands.LaunchSandbox && req.Launch is not null)
                    {
                        capturedCopyOpId = req.Launch.OperationId;
                        backend.ActiveLaunchPhase = "Copying";
                        backend.ActiveCopyOperations =
                        [
                            new CopyProgressInfo(
                                OperationId: capturedCopyOpId ?? "op-copy-1",
                                SandboxId: ReviewSandboxId,
                                TargetName: "ProjectWorkspace",
                                FilesCompleted: 42,
                                TotalFiles: 120,
                                BytesCopied: 180L * 1024 * 1024,
                                TotalBytes: 420L * 1024 * 1024),
                        ];
                        return copyGate.Task;
                    }

                    if (req.Command == IpcCommands.CancelLaunchOperation)
                    {
                        copyGate.TrySetResult(new IpcResponse(
                            req.RequestId,
                            Success: false,
                            ErrorMessage: "Copy canceled.",
                            ErrorCode: IpcErrorCodes.OperationCanceled));
                        return Task.FromResult<IpcResponse?>(new IpcResponse(req.RequestId, Success: true));
                    }

                    return Task.FromResult<IpcResponse?>(null);
                };

                viewModel.SetHomeDeliveryCopyCommand.Execute(null);
                Task copyLaunchTask = viewModel.HandleDroppedPathsAsync([sampleFolder]);

                DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(5);
                while (!viewModel.IsHomeCopyProgressActive && DateTimeOffset.UtcNow < deadline)
                {
                    PumpUi(window);
                    await Task.Delay(30);
                }

                PumpUi(window);
                Assert.True(viewModel.IsHomeLaunching);
                Assert.True(viewModel.IsHomeCopyProgressActive);
                Assert.True(viewModel.HomeCopyProgressPercent > 30 && viewModel.HomeCopyProgressPercent < 60);
                Assert.False(string.IsNullOrWhiteSpace(viewModel.HomeCopyProgressSummaryText));
                CaptureIfRequested(window, captureDir, "file-mapping-copy-progress-light.png");

                // Continue in background -> Home reveals sandbox list (composer cleanly dimmed while single-flight copy runs),
                // Top-Bar Status Popover retains progress + Cancel!
                viewModel.ContinueLaunchInBackgroundCommand.Execute(null);
                viewModel.ToggleStatusPopoverCommand.Execute(null);
                PumpUi(window);
                Assert.True(viewModel.IsHomeLaunchBackgrounded);
                Assert.False(viewModel.IsHomeComposerEnabled);
                Assert.True(viewModel.HomeComposerOpacity < 1.0);
                Assert.True(viewModel.IsStatusPopoverOpen);
                Assert.True(viewModel.HasStatusPopoverActiveProgress);
                Assert.Equal("42/120, 180.0 MB / 420.0 MB", viewModel.StatusPopoverActiveTaskSubtitle);
                Assert.Equal(viewModel.HomeCopyProgressSummaryText, viewModel.StatusPopoverActiveTaskTooltip);
                CaptureIfRequested(window, captureDir, "file-mapping-copy-popover-light.png");

                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "file-mapping-copy-popover-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);

                // Cancel from Status Popover sends CancelLaunchOperation and resolves cleanly.
                await viewModel.CancelStatusPopoverTaskCommand.ExecuteAsync(null);
                await copyLaunchTask;
                backend.CustomHandler = null;
                backend.ActiveCopyOperations = null;
                backend.ActiveLaunchPhase = null;
                viewModel.SetHomeDeliveryAutoCommand.Execute(null);
                viewModel.CloseStatusPopoverCommand.Execute(null);
                PumpUi(window);
                Assert.Contains(backend.SentRequests, r => r.Command == IpcCommands.CancelLaunchOperation);
                Assert.False(viewModel.IsHomeLaunching);

                // 7. SandboxesView Folders & Devices: Temporary session mounts ALWAYS active even when HasPlan9Device == false!
                viewModel.CurrentSection = NavigationSection.Sandboxes;
                viewModel.Sandboxes.SelectSandboxById("temp-filemap-noplan9");
                viewModel.Sandboxes.SelectTabFoldersCommand.Execute(null);
                PumpUi(window);

                Assert.False(viewModel.Sandboxes.CanEditTemporarySharesLive);
                Assert.True(viewModel.Sandboxes.ShowSessionMountsSection);
                Assert.True(viewModel.Sandboxes.CanManageSessionMounts);
                Assert.Equal(2, viewModel.Sandboxes.ActiveSessionMounts.Count);

                CaptureIfRequested(window, captureDir, "file-mapping-sandboxes-mounts-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "file-mapping-sandboxes-mounts-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);

                // RO session mount unmounts in 1 click; RW session mount uses two-step confirmation!
                SessionMountItemViewModel roMount = Assert.Single(viewModel.Sandboxes.ActiveSessionMounts, m => m.IsReadOnly);
                SessionMountItemViewModel rwMount = Assert.Single(viewModel.Sandboxes.ActiveSessionMounts, m => m.IsReadWrite);

                await viewModel.Sandboxes.UnmountSessionMountCommand.ExecuteAsync(rwMount);
                PumpUi(window);
                Assert.True(rwMount.IsConfirmingRwUnmount);
                Assert.DoesNotContain(backend.SentRequests, r => r.Command == IpcCommands.UnmountSessionShare && r.ShareId == rwMount.ShareId);
                CaptureIfRequested(window, captureDir, "file-mapping-sandboxes-mounts-rw-confirm-light.png");

                await viewModel.Sandboxes.UnmountSessionMountCommand.ExecuteAsync(rwMount);
                PumpUi(window);
                Assert.Contains(backend.SentRequests, r => r.Command == IpcCommands.UnmountSessionShare && r.ShareId == rwMount.ShareId);

                await viewModel.Sandboxes.UnmountSessionMountCommand.ExecuteAsync(roMount);
                PumpUi(window);
                Assert.Contains(backend.SentRequests, r => r.Command == IpcCommands.UnmountSessionShare && r.ShareId == roMount.ShareId);

                // Route 1 in SandboxesView SharedFolders editor: selecting a file locks ReadOnly = true
                // and surfaces the explanation on the disabled Read-only checkbox tooltip!
                viewModel.Sandboxes.SelectSandboxById(ReviewSandboxId);
                PumpUi(window);
                viewModel.Sandboxes.NewShareReadOnly = false;
                viewModel.Sandboxes.NewShareHostPath = sampleFile;
                PumpUi(window);
                Assert.True(viewModel.Sandboxes.NewShareIsFile);
                Assert.True(viewModel.Sandboxes.NewShareReadOnly);
                Assert.False(viewModel.Sandboxes.CanToggleNewShareReadOnly);
                Assert.Equal(Loc.Instance.SandboxesSingleFileReadOnlyHint, viewModel.Sandboxes.SingleFileReadOnlyTooltip);

                // 8. ToastXmlBuilder Cancel action & TrayDaemonHost flag parsing (--map-ro / --copy-ephemeral).
                string cancelXml = ToastXmlBuilder.BuildProgressToastXml(
                    title: "Copying to Sandbox",
                    sandboxIdToOpen: ReviewSandboxId,
                    cancelActionLabel: "Cancel",
                    cancelOperationId: "op-toast-99");
                Assert.Contains("action=cancel-op&amp;opId=op-toast-99", cancelXml, StringComparison.Ordinal);

                ToastActivationPayload parsedCancel = ToastXmlBuilder.ParseActivationArguments("action=cancel-op&opId=op-toast-99");
                Assert.Equal(ToastXmlBuilder.ActionCancelOp, parsedCancel.Action);
                Assert.Equal("op-toast-99", parsedCancel.OperationId);

                Assert.True(TrayDaemonHost.TryExtractBackgroundRunCommand(
                    ["--map-ro", sampleFile],
                    out LifecycleMode mapRoLifecycle,
                    out FileDeliveryMode mapRoDelivery,
                    out List<string> mapRoPaths));
                Assert.Equal(LifecycleMode.Ephemeral, mapRoLifecycle);
                Assert.Equal(FileDeliveryMode.MapReadOnly, mapRoDelivery);
                Assert.Equal([sampleFile], mapRoPaths);

                Assert.True(TrayDaemonHost.TryExtractBackgroundRunCommand(
                    ["--copy-ephemeral", sampleFolder],
                    out LifecycleMode copyLifecycle,
                    out FileDeliveryMode copyDelivery,
                    out List<string> copyPaths));
                Assert.Equal(LifecycleMode.Ephemeral, copyLifecycle);
                Assert.Equal(FileDeliveryMode.Copy, copyDelivery);
                Assert.Equal([sampleFolder], copyPaths);
            }
            finally
            {
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                window.Close();
                viewModel.Dispose();
            }
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                try
                {
                    Directory.Delete(tempRoot, recursive: true);
                }
                catch (IOException)
                {
                }
            }
        }
    }

    [AvaloniaFact]
    public async Task HomeSingleFileCopyProgressUpdatesLiveAndDisappearsWhenCopyStepEnds()
    {
        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        string tempRoot = Path.Combine(Path.GetTempPath(), $"sandvisor-copy-progress-ui-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        try
        {
            string sampleFile = Path.Combine(tempRoot, "SetupBundle.exe");
            await File.WriteAllBytesAsync(sampleFile, new byte[2048]);

            SandvisorStateDocument seedState = CreateSeedState("zh-CN");
            List<RunningSandboxInfo> seedRunning = CreateSeedRunning();
            var backend = new RecordingBackendClient(seedState, seedRunning);
            using var rail = new RecordingRailSessionController { AutoEmitWindowReadyOnLaunch = false };
            var notifications = new RecordingNativeNotificationService();
            using var viewModel = new MainViewModel(
                backend,
                rail,
                nativeNotifications: notifications)
            {
                HomeLaunchResetDelayMs = 0,
            };

            var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false)
            {
                Width = 1160,
                Height = 720,
            };

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.Show();
            try
            {
                await window.InitializeAsync();
                PumpUi(window);

                var launchGate = new TaskCompletionSource<IpcResponse?>(TaskCreationOptions.RunContinuationsAsynchronously);
                var statusPollCount = 0;
                string? capturedOpId = null;
                string? capturedRequestId = null;
                var railConnectedTcs = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
                rail.OnConnectAndLaunch = launched => railConnectedTcs.TrySetResult(launched.SandboxId);

                backend.CustomHandler = (req, _) =>
                {
                    if (req.Command == IpcCommands.LaunchSandbox && req.Launch is not null)
                    {
                        capturedOpId = req.Launch.OperationId;
                        capturedRequestId = req.RequestId;
                        return launchGate.Task;
                    }

                    if (req.Command == IpcCommands.GetStatus)
                    {
                        Interlocked.Increment(ref statusPollCount);
                    }

                    return Task.FromResult<IpcResponse?>(null);
                };

                Task launchTask = viewModel.HandleDroppedPathsAsync([sampleFile]);

                // 1. Preparing phase (no active copy operation yet): copy progress bar must stay hidden (no fake 0/0).
                DateTimeOffset prepDeadline = DateTimeOffset.UtcNow.AddSeconds(5);
                while (Volatile.Read(ref statusPollCount) < 1 && DateTimeOffset.UtcNow < prepDeadline)
                {
                    PumpUi(window);
                    await Task.Delay(25);
                }

                PumpUi(window);
                Assert.True(viewModel.IsHomeLaunching);
                Assert.False(viewModel.IsHomeCopyProgressActive);
                StackPanel copyProgressBlock = window.GetVisualDescendants()
                    .OfType<StackPanel>()
                    .Single(p => p.Name == "HomeCopyProgressBlock");
                Assert.False(copyProgressBlock.IsEffectivelyVisible);
                Assert.Single(viewModel.HomeLaunchSteps);
                Assert.Equal("Home.LaunchStepPreparing", viewModel.HomeLaunchSteps[0].MessageKey);
                Assert.True(viewModel.HomeLaunchSteps[0].IsActive);

                // 2. Active single-file copy: progress bar appears and updates MB + percentage in real time.
                Assert.False(string.IsNullOrWhiteSpace(capturedOpId));
                const long TotalFileBytes = 500L * 1024 * 1024;
                backend.ActiveLaunchPhase = "Copying";
                backend.ActiveCopyOperations =
                [
                    new CopyProgressInfo(
                        OperationId: capturedOpId!,
                        SandboxId: "sbx-live-copy",
                        TargetName: "SetupBundle.exe",
                        FilesCompleted: 0,
                        TotalFiles: 1,
                        BytesCopied: 120L * 1024 * 1024,
                        TotalBytes: TotalFileBytes),
                ];

                DateTimeOffset copyDeadline = DateTimeOffset.UtcNow.AddSeconds(5);
                while (!viewModel.IsHomeCopyProgressActive && DateTimeOffset.UtcNow < copyDeadline)
                {
                    PumpUi(window);
                    await Task.Delay(25);
                }

                PumpUi(window);
                Assert.True(viewModel.IsHomeCopyProgressActive);
                Assert.True(copyProgressBlock.IsEffectivelyVisible);
                Assert.False(viewModel.IsHomeCopyIndeterminate);
                Assert.Equal("24%", viewModel.HomeCopyProgressPercentText);
                Assert.Contains(CopyProgressFormatter.FormatByteCount(120L * 1024 * 1024), viewModel.HomeCopyProgressSummaryText, StringComparison.Ordinal);
                Assert.Contains(CopyProgressFormatter.FormatByteCount(TotalFileBytes), viewModel.HomeCopyProgressSummaryText, StringComparison.Ordinal);

                // Advance copied MB live (simulating real-time chunk updates from SendFileAsync).
                backend.ActiveCopyOperations =
                [
                    new CopyProgressInfo(
                        OperationId: capturedOpId!,
                        SandboxId: "sbx-live-copy",
                        TargetName: "SetupBundle.exe",
                        FilesCompleted: 0,
                        TotalFiles: 1,
                        BytesCopied: 360L * 1024 * 1024,
                        TotalBytes: TotalFileBytes),
                ];

                DateTimeOffset updateDeadline = DateTimeOffset.UtcNow.AddSeconds(5);
                while (viewModel.HomeCopyProgressPercent < 70 && DateTimeOffset.UtcNow < updateDeadline)
                {
                    PumpUi(window);
                    await Task.Delay(25);
                }

                PumpUi(window);
                Assert.True(viewModel.IsHomeCopyProgressActive);
                Assert.Equal("72%", viewModel.HomeCopyProgressPercentText);
                Assert.Contains(CopyProgressFormatter.FormatByteCount(360L * 1024 * 1024), viewModel.HomeCopyProgressSummaryText, StringComparison.Ordinal);

                CaptureIfRequested(window, captureDir, "copy-progress-live-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "copy-progress-live-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);

                // 3. Direct non-VPN transition: LaunchSandbox returns WHILE IsHomeCopyProgressActive is still true!
                //    AdvanceHomeLaunchToAttaching must immediately hide HomeCopyProgressBlock, Cancel/Background buttons,
                //    and Status Popover copy progress as soon as the copy step ends and Launching begins.
                var launchedSandbox = new RunningSandboxInfo(
                    SandboxId: "sbx-live-copy",
                    ComputeSystemId: "vm-live-copy",
                    Name: "SetupBundle.exe",
                    LifecycleMode: LifecycleMode.Ephemeral,
                    State: SandboxInstanceState.Running,
                    ActiveWindowCount: 0,
                    ActiveProcessCount: 0,
                    LocalRdpTunnelPort: 54019,
                    BorderAccentHex: "#0066CC",
                    GuestUsername: SandvisorConstants.DefaultGuestUsername,
                    ProtectedPasswordBase64: null,
                    StartedAtUtc: DateTimeOffset.UtcNow,
                    NetworkMode: NetworkIsolationMode.InternetOnly,
                    LaunchCommand: new GuestLaunchDescriptor(
                        ExecutablePath: @"C:\Users\sandbox\Downloads\SetupBundle.exe",
                        FilePath: null,
                        WorkingDirectory: @"C:\Users\sandbox\Downloads",
                        Arguments: null));

                backend.SetRunningSandboxes([.. seedRunning, launchedSandbox]);
                launchGate.TrySetResult(new IpcResponse(
                    capturedRequestId ?? "req-copy-launch",
                    Success: true,
                    LaunchedSandbox: launchedSandbox));

                string connectedSandboxId = await railConnectedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
                Assert.Equal("sbx-live-copy", connectedSandboxId);
                PumpUi(window);

                Assert.True(viewModel.IsHomeLaunching);
                Assert.False(viewModel.IsHomeCopyProgressActive);
                Assert.False(copyProgressBlock.IsEffectivelyVisible);
                Assert.Equal(string.Empty, viewModel.HomeCopyProgressSummaryText);
                Assert.False(viewModel.CanCancelHomeLaunch);
                Assert.False(viewModel.HasStatusPopoverActiveProgress);
                Assert.False(viewModel.HasStatusPopoverActiveTaskSubtitle);
                Assert.False(viewModel.CanCancelStatusPopoverTask);
                Button cancelButton = window.GetVisualDescendants()
                    .OfType<Button>()
                    .Single(b => b.Name == "HomeCancelLaunchButton");
                Assert.False(cancelButton.IsEffectivelyVisible);
                Assert.True(viewModel.HomeLaunchSteps.Single(s => s.MessageKey == "Home.LaunchStepCopying").IsCompleted);
                Assert.True(viewModel.HomeLaunchSteps.Single(s => s.MessageKey == "Home.LaunchStepLaunching").IsActive);

                CaptureIfRequested(window, captureDir, "copy-progress-postcopy-launching-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "copy-progress-postcopy-launching-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);

                // 4. RAIL window becomes ready -> launch completes and Home composer restores cleanly.
                rail.EmitWindowCount("sbx-live-copy", 1);
                await launchTask.WaitAsync(TimeSpan.FromSeconds(5));
                PumpUi(window);

                Assert.False(viewModel.IsHomeLaunching);
                Assert.True(viewModel.IsHomeIdle);
                Assert.False(viewModel.IsHomeCopyProgressActive);
                Assert.Empty(viewModel.HomeLaunchSteps);

                // 5. Mid-launch transition: copy ends while ConfiguringVpn continues -> bar disappears immediately!
                backend.ActiveCopyOperations = null;
                backend.ActiveLaunchPhase = null;
                var vpnLaunchGate = new TaskCompletionSource<IpcResponse?>(TaskCreationOptions.RunContinuationsAsynchronously);
                string? vpnOpId = null;
                string? vpnReqId = null;
                rail.AutoEmitWindowReadyOnLaunch = true;
                backend.CustomHandler = (req, _) =>
                {
                    if (req.Command == IpcCommands.LaunchSandbox && req.Launch is not null)
                    {
                        vpnOpId = req.Launch.OperationId;
                        vpnReqId = req.RequestId;
                        backend.ActiveLaunchPhase = "Copying";
                        backend.ActiveCopyOperations =
                        [
                            new CopyProgressInfo(
                                OperationId: vpnOpId!,
                                SandboxId: "sbx-vpn-copy",
                                TargetName: "SetupBundle.exe",
                                FilesCompleted: 0,
                                TotalFiles: 1,
                                BytesCopied: 200L * 1024 * 1024,
                                TotalBytes: TotalFileBytes),
                        ];
                        return vpnLaunchGate.Task;
                    }

                    return Task.FromResult<IpcResponse?>(null);
                };

                Task vpnLaunchTask = viewModel.HandleDroppedPathsAsync([sampleFile]);
                DateTimeOffset vpnCopyDeadline = DateTimeOffset.UtcNow.AddSeconds(5);
                while (!viewModel.IsHomeCopyProgressActive && DateTimeOffset.UtcNow < vpnCopyDeadline)
                {
                    PumpUi(window);
                    await Task.Delay(25);
                }

                Assert.True(viewModel.IsHomeCopyProgressActive);

                // Backend finishes copy phase while VPN tunnel setup continues.
                backend.ActiveCopyOperations = null;
                backend.ActiveLaunchPhase = "ConfiguringVpn";

                DateTimeOffset vpnPhaseDeadline = DateTimeOffset.UtcNow.AddSeconds(5);
                while ((viewModel.IsHomeCopyProgressActive
                        || !viewModel.HomeLaunchSteps.Any(s => s.MessageKey == "Home.LaunchStepVpn"))
                    && DateTimeOffset.UtcNow < vpnPhaseDeadline)
                {
                    PumpUi(window);
                    await Task.Delay(25);
                }

                PumpUi(window);
                Assert.False(viewModel.IsHomeCopyProgressActive);
                Assert.False(copyProgressBlock.IsEffectivelyVisible);
                Assert.True(viewModel.HomeLaunchSteps.Single(s => s.MessageKey == "Home.LaunchStepCopying").IsCompleted);
                Assert.True(viewModel.HomeLaunchSteps.Single(s => s.MessageKey == "Home.LaunchStepVpn").IsActive);

                vpnLaunchGate.TrySetResult(new IpcResponse(
                    vpnReqId ?? "req-vpn-launch",
                    Success: true,
                    LaunchedSandbox: launchedSandbox with
                    {
                        SandboxId = "sbx-vpn-copy",
                        ComputeSystemId = "vm-vpn-copy",
                        NetworkMode = NetworkIsolationMode.VpnTunnel,
                    }));
                await vpnLaunchTask.WaitAsync(TimeSpan.FromSeconds(5));
                PumpUi(window);
                Assert.False(viewModel.IsHomeLaunching);
            }
            finally
            {
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                window.Close();
                viewModel.Dispose();
            }
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                try
                {
                    Directory.Delete(tempRoot, recursive: true);
                }
                catch (IOException)
                {
                }
            }
        }
    }

    [AvaloniaFact]
    public async Task OnboardingStep0FlowDegradedHomeUnsupportedOsAndAmberSetupRenderAndBehaveCorrectly()
    {
        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);

        HostPrerequisiteReport win11HomeUnready = HostPrerequisiteEvaluator.Evaluate(
            probe: FakeHostPrerequisiteProbe.CreateWin11HomeNoVmp());
        HostPrerequisiteReport biosDisabledReport = HostPrerequisiteEvaluator.Evaluate(
            probe: FakeHostPrerequisiteProbe.CreateBiosDisabled());
        HostPrerequisiteReport readyReport = HostPrerequisiteEvaluator.Evaluate(
            probe: FakeHostPrerequisiteProbe.CreateReady());

        FakeHostPrerequisiteProbe rebootPendingProbe = FakeHostPrerequisiteProbe.CreateWin11HomeNoVmp();
        rebootPendingProbe.VirtualMachinePlatformEnablePending = true;
        HostPrerequisiteReport rebootPendingReport = HostPrerequisiteEvaluator.Evaluate(probe: rebootPendingProbe);

        // 1. Fresh install on Windows 11 Home without VMP -> enters 4-step Onboarding at Step 0 (Auto-Fix).
        var freshEmptyState = new SandvisorStateDocument(
            SchemaVersion: 1,
            Settings: new SandvisorGlobalSettings(
                DataRootPath: @"C:\ProgramData\Sandvisor",
                UiLanguage: "zh-CN",
                UiTheme: "light",
                OnboardingCompleted: false),
            BaseImages: [],
            Templates: [],
            Sandboxes: []);

        var backend = new RecordingBackendClient(freshEmptyState)
        {
            IsHostEnvironmentReady = false,
            IsHostOsSupported = true,
            IsHostRebootPending = false,
            HostPrerequisites = win11HomeUnready,
        };
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        viewModel.Onboarding.EnvRemediationPollInterval = TimeSpan.FromMilliseconds(20);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            Assert.True(viewModel.IsOnboardingActive);
            Assert.True(viewModel.Onboarding.ShowEnvironmentStep);
            Assert.True(viewModel.Onboarding.ShowStepper);
            Assert.Equal(OnboardingStep.EnvironmentSetup, viewModel.Onboarding.CurrentStep);
            Assert.Equal(EnvSetupSubState.AutoFix, viewModel.Onboarding.EnvSubState);
            Assert.True(viewModel.Onboarding.IsEnvOsPassed);
            Assert.True(viewModel.Onboarding.IsEnvVirtPassed);
            Assert.True(viewModel.Onboarding.IsEnvVmpWarn);
            Assert.Equal("家庭版 26100", viewModel.Onboarding.EnvOsValueText);
            Assert.True(viewModel.Onboarding.ShowSkipButton);

            CaptureIfRequested(window, captureDir, "pr1-onboarding-step0-autofix-light.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "pr1-onboarding-step0-autofix-dark.png");

            // Compact width + English check.
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.Width = 820;
            window.Height = 560;
            PumpUi(window);
            Assert.Equal("Home 26100", viewModel.Onboarding.EnvOsValueText);
            CaptureIfRequested(window, captureDir, "pr1-onboarding-step0-autofix-compact-en-light.png", minWidth: 800, minHeight: 540);

            // Restore 1160x700 zh-CN for remaining captures.
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            window.Width = 1160;
            window.Height = 700;
            PumpUi(window);

            // 2. Enabling progressive checklist (ONLY completed + active items, zero future bullets, skip hidden).
            var enablingInProgress = new HostRemediationProgress(
                OperationId: "env-op-ui-1",
                IsRunning: true,
                IsCompleted: false,
                Succeeded: false,
                RequiresReboot: false,
                RecoveredWithoutReboot: false,
                PercentComplete: 42,
                Stage: SandvisorLocalizer.Format("RemediationStep.EnablingVmpPercent", "42"),
                StageKey: "RemediationStep.EnablingVmpPercent",
                StageArgs: ["42"],
                CompletedSteps:
                [
                    new BuildStepProgress("RemediationStep.AdminAuthorized", SandvisorLocalizer.Get("RemediationStep.AdminAuthorized")),
                ]);

            viewModel.Onboarding.EnvSubState = EnvSetupSubState.Enabling;
            viewModel.Onboarding.IsRemediatingEnvironment = true;
            viewModel.Onboarding.ApplyEnvRemediationProgress(enablingInProgress);
            PumpUi(window);

            Assert.False(viewModel.Onboarding.ShowSkipButton);
            Assert.Equal(2, viewModel.Onboarding.EnvRemediationSteps.Count);
            Assert.True(viewModel.Onboarding.EnvRemediationSteps[0].IsCompleted);
            Assert.True(viewModel.Onboarding.EnvRemediationSteps[1].IsActive);
            CaptureIfRequested(window, captureDir, "pr1-onboarding-step0-enabling-light.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "pr1-onboarding-step0-enabling-dark.png");

            // 3. Reboot Required centered hero + secondary confirmation modal before RequestSystemRestart.
            backend.IsHostRebootPending = true;
            backend.HostPrerequisites = rebootPendingReport;
            viewModel.Onboarding.IsRemediatingEnvironment = false;
            viewModel.Onboarding.EnvSubState = EnvSetupSubState.RebootRequired;
            PumpUi(window);

            Assert.False(viewModel.Onboarding.ShowSkipButton);
            CaptureIfRequested(window, captureDir, "pr1-onboarding-step0-reboot-dark.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "pr1-onboarding-step0-reboot-light.png");

            // Clicking Restart now opens secondary confirmation dialog (does NOT send RequestSystemRestart yet).
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            viewModel.Onboarding.RequestRestartCommand.Execute(null);
            PumpUi(window);
            Assert.NotNull(viewModel.ActiveDialog);
            Assert.DoesNotContain(backend.SentRequests, r => r.Command == IpcCommands.RequestSystemRestart);
            CaptureIfRequested(window, captureDir, "pr1-onboarding-step0-reboot-confirm-dark.png");

            // Confirming secondary modal sends RequestSystemRestart.
            await viewModel.ActiveDialog.ExecutePrimaryCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.Contains(backend.SentRequests, r => r.Command == IpcCommands.RequestSystemRestart);
            Assert.Null(viewModel.ActiveDialog);

            // 4. Manual BIOS guide (3 crisp numbered steps + Re-check + bottom-right Skip).
            viewModel.Notifications.Clear();
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            backend.IsHostRebootPending = false;
            backend.HostPrerequisites = biosDisabledReport;
            viewModel.Onboarding.SyncHostEnvironment(biosDisabledReport, null, isRemediationInProgress: false);
            PumpUi(window);

            Assert.Equal(EnvSetupSubState.ManualBios, viewModel.Onboarding.EnvSubState);
            Assert.True(viewModel.Onboarding.ShowSkipButton);
            CaptureIfRequested(window, captureDir, "pr1-onboarding-step0-bios-light.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "pr1-onboarding-step0-bios-dark.png");

            // 5. Clicking Skip on Step 0 dismisses for session ONLY — NEVER persists OnboardingCompleted = true!
            backend.SentRequests.Clear();
            await viewModel.Onboarding.SkipOnboardingCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.False(viewModel.IsOnboardingActive);
            Assert.DoesNotContain(backend.SentRequests, r => r.Command == IpcCommands.UpdateSettings);
            Assert.False(backend.CurrentState.Settings.OnboardingCompleted);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }

        // 6. HomeView Degraded State (reuses HomeOutdatedComposerOverlay + TopBarStatusWarnButton, blocks sandbox row Play)
        //    and Environment-Only re-entry mode (hides stepper, returns straight to Home on hot recovery).
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
        SandvisorStateDocument seededState = CreateSeedState("zh-CN");
        var degradedBackend = new RecordingBackendClient(seededState, [])
        {
            IsHostEnvironmentReady = false,
            IsHostOsSupported = true,
            IsHostRebootPending = false,
            HostPrerequisites = win11HomeUnready,
        };
        using var degradedRail = new RecordingRailSessionController();
        var degradedVm = new MainViewModel(degradedBackend, degradedRail);
        var degradedWindow = new MainWindow(degradedVm, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            degradedWindow.Show();
            await degradedVm.RefreshStateAsync();
            PumpUi(degradedWindow);

            // Already-onboarded user lands on HomeView with degraded overlay and amber topbar pill.
            Assert.False(degradedVm.IsOnboardingActive);
            Assert.True(degradedVm.IsHostEnvironmentDegraded);
            Assert.True(degradedVm.ShowHomeOutdatedComposerOverlay);
            Assert.True(degradedVm.ShowHomeOverlayOutdatedIcon);
            Assert.True(degradedVm.IsTopBarStatusWarnPill);
            Assert.Equal(Loc.Instance.HomeEnvNotReadyTitle, degradedVm.HomeOutdatedOverlayTitle);
            Assert.Equal(Loc.Instance.StandbyEnvNotReady, degradedVm.StandbyStatusText);
            Assert.NotEmpty(degradedVm.HomeSandboxes);
            Assert.All(degradedVm.HomeSandboxes, row => Assert.False(row.CanLaunch));
            Assert.False(degradedVm.Sandboxes.CanLaunchSelected);

            CaptureIfRequested(degradedWindow, captureDir, "pr1-home-degraded-light.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(degradedWindow);
            CaptureIfRequested(degradedWindow, captureDir, "pr1-home-degraded-dark.png");

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            degradedWindow.Width = 820;
            degradedWindow.Height = 560;
            PumpUi(degradedWindow);
            CaptureIfRequested(degradedWindow, captureDir, "pr1-home-degraded-compact-en-light.png", minWidth: 800, minHeight: 540);

            // Clicking Home overlay primary action enters Environment-Only mode (stepper hidden).
            degradedVm.NavigateFromHomeOutdatedOverlayCommand.Execute(null);
            PumpUi(degradedWindow);
            Assert.True(degradedVm.IsOnboardingActive);
            Assert.True(degradedVm.Onboarding.IsEnvironmentOnlyMode);
            Assert.False(degradedVm.Onboarding.ShowStepper);
            Assert.Equal(OnboardingStep.EnvironmentSetup, degradedVm.Onboarding.CurrentStep);

            // Hot recovery on re-check returns straight to Home (not ISO import!).
            degradedBackend.IsHostEnvironmentReady = true;
            degradedBackend.HostPrerequisites = readyReport;
            await degradedVm.Onboarding.RecheckEnvironmentCommand.ExecuteAsync(null);
            PumpUi(degradedWindow);
            Assert.False(degradedVm.IsOnboardingActive);
            Assert.Equal(NavigationSection.Home, degradedVm.CurrentSection);
            Assert.False(degradedVm.ShowHomeOutdatedComposerOverlay);
        }
        finally
        {
            degradedWindow.AllowExit = true;
            degradedWindow.Close();
        }

        // 7. UnsupportedOsWindow for Windows 10 Build 19045 (Light & Dark).
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
        HostPrerequisiteItem win10Check = HostPrerequisiteEvaluator.CheckWindowsVersion(FakeHostPrerequisiteProbe.CreateWin10(19045));
        var unsupportedWindow = new UnsupportedOsWindow(win10Check);
        try
        {
            unsupportedWindow.Show();
            PumpUi(unsupportedWindow);
            Assert.Contains("19045", unsupportedWindow.ViewModel.CurrentSystemDisplay, StringComparison.Ordinal);
            CaptureIfRequested(unsupportedWindow, captureDir, "pr1-win10-unsupported-light.png", minWidth: 500, minHeight: 380);

            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            unsupportedWindow.ViewModel.IsDarkTheme = true;
            PumpUi(unsupportedWindow);
            CaptureIfRequested(unsupportedWindow, captureDir, "pr1-win10-unsupported-dark.png", minWidth: 500, minHeight: 380);
        }
        finally
        {
            unsupportedWindow.Close();
        }

        // 8. Sandvisor.Setup non-blocking amber Ready screen (Win11 Home without VMP).
        Assembly setupAssembly = SetupAndCliSecurityIntegrationTests.LoadSetupAssembly();
        Type optionsType = setupAssembly.GetType("Sandvisor.Setup.Engine.SetupOptions", throwOnError: true)!;
        Type setupVmType = setupAssembly.GetType("Sandvisor.Setup.ViewModels.SetupViewModel", throwOnError: true)!;
        Type setupWindowType = setupAssembly.GetType("Sandvisor.Setup.MainWindow", throwOnError: true)!;

        string[] setupArgs = ["--lang", "zh-CN", "--theme", "light"];
        object setupOptions = optionsType.GetMethod("Parse", BindingFlags.Public | BindingFlags.Static)!
            .Invoke(null, [setupArgs])!;
        object setupVm = Activator.CreateInstance(
            setupVmType,
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public,
            binder: null,
            args: [setupOptions, FakeHostPrerequisiteProbe.CreateWin11HomeNoVmp()],
            culture: null)!;
        Window setupWindow = (Window)Activator.CreateInstance(
            setupWindowType,
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public,
            binder: null,
            args: [setupVm],
            culture: null)!;
        setupWindow.Styles.Add(new global::Avalonia.Markup.Xaml.Styling.StyleInclude(new Uri("avares://Sandvisor.Setup/App.axaml"))
        {
            Source = new Uri("avares://Sandvisor.Setup/Styles/SetupTheme.axaml"),
        });

        setupWindow.Show();
        try
        {
            Assert.True((bool)setupVmType.GetProperty("CanInstall")!.GetValue(setupVm)!);
            Assert.True((bool)setupVmType.GetProperty("IsPrerequisiteWarning")!.GetValue(setupVm)!);
            Assert.False((bool)setupVmType.GetProperty("IsPrerequisiteBlocked")!.GetValue(setupVm)!);

            // Windows 10 is still blocked cleanly in interactive Setup GUI.
            object win10SetupVm = Activator.CreateInstance(
                setupVmType,
                BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public,
                binder: null,
                args: [setupOptions, FakeHostPrerequisiteProbe.CreateWin10()],
                culture: null)!;
            Assert.False((bool)setupVmType.GetProperty("CanInstall")!.GetValue(win10SetupVm)!);
            Assert.True((bool)setupVmType.GetProperty("IsPrerequisiteBlocked")!.GetValue(win10SetupVm)!);

            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            setupWindow.RequestedThemeVariant = global::Avalonia.Styling.ThemeVariant.Light;
            PumpUi(setupWindow);
            CaptureIfRequested(setupWindow, captureDir, "pr1-setup-ready-amber-light.png", minWidth: 500, minHeight: 400);

            setupWindow.RequestedThemeVariant = global::Avalonia.Styling.ThemeVariant.Dark;
            PumpUi(setupWindow);
            CaptureIfRequested(setupWindow, captureDir, "pr1-setup-ready-amber-dark.png", minWidth: 500, minHeight: 400);
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            setupWindow.Close();
        }
    }

    [AvaloniaFact]
    public async Task OnboardingEnvRemediationSyncRacesStatusPopoverAndEditionFormattingWorkCleanly()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);

        // 1. FormatHostOsSummary maps ProWorkstation, CoreCountrySpecific, ProEducation, and IoTEnterprise cleanly.
        HostPrerequisiteReport EvalWithEdition(string editionId, string productName)
        {
            FakeHostPrerequisiteProbe p = FakeHostPrerequisiteProbe.CreateReady();
            p.EditionId = editionId;
            p.ProductName = productName;
            p.OsBuildNumber = 26100;
            return HostPrerequisiteEvaluator.Evaluate(dataRootPath: null, probe: p);
        }

        Assert.Equal("Pro for Workstations 26100", OnboardingViewModel.FormatHostOsSummary(EvalWithEdition("ProfessionalWorkstation", "Windows 11 Pro for Workstations")));
        Assert.Equal("Home 26100", OnboardingViewModel.FormatHostOsSummary(EvalWithEdition("CoreCountrySpecific", "Windows 10 Home China")));
        Assert.Equal("Pro Education 26100", OnboardingViewModel.FormatHostOsSummary(EvalWithEdition("ProfessionalEducation", "Windows 11 Pro Education")));
        Assert.Equal("IoT Enterprise 26100", OnboardingViewModel.FormatHostOsSummary(EvalWithEdition("IoTEnterprise", "Windows 11 IoT Enterprise")));

        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        Assert.Equal("专业工作站版 26100", OnboardingViewModel.FormatHostOsSummary(EvalWithEdition("ProfessionalWorkstation", "Windows 11 Pro for Workstations")));
        Assert.Equal("家庭版 26100", OnboardingViewModel.FormatHostOsSummary(EvalWithEdition("CoreCountrySpecific", "Windows 10 Home China")));
        Assert.Equal("专业教育版 26100", OnboardingViewModel.FormatHostOsSummary(EvalWithEdition("ProfessionalEducation", "Windows 11 Pro Education")));
        Assert.Equal("IoT 企业版 26100", OnboardingViewModel.FormatHostOsSummary(EvalWithEdition("IoTEnterprise", "Windows 11 IoT Enterprise")));

        // 2. SyncHostEnvironment arriving during UAC wait or active 500ms polling must NOT clobber remediation state
        //    or dismiss Environment-Only before the hot-recovery toast is displayed.
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        HostPrerequisiteReport unreadyReport = HostPrerequisiteEvaluator.Evaluate(
            dataRootPath: null,
            probe: FakeHostPrerequisiteProbe.CreateWin11ServicesDisabled());
        HostPrerequisiteReport readyReport = HostPrerequisiteEvaluator.Evaluate(
            dataRootPath: null,
            probe: FakeHostPrerequisiteProbe.CreateReady());

        SandvisorStateDocument seededState = CreateSeedState("en-US");
        var uacGate = new TaskCompletionSource<IpcResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
        int pollCount = 0;

        var backend = new RecordingBackendClient(seededState, [])
        {
            IsHostEnvironmentReady = false,
            IsHostOsSupported = true,
            IsHostRebootPending = false,
            IsHostRemediationInProgress = false,
            HostPrerequisites = unreadyReport,
        };
        backend.CustomHandler = async (req, _) =>
        {
            if (req.Command == IpcCommands.RemediateHostPrerequisites)
            {
                return await uacGate.Task;
            }

            if (req.Command == IpcCommands.GetHostRemediationProgress)
            {
                pollCount++;
                if (pollCount == 1)
                {
                    return new IpcResponse(
                        req.RequestId,
                        Success: true,
                        IsHostEnvironmentReady: false,
                        IsHostOsSupported: true,
                        IsHostRemediationInProgress: true,
                        HostPrerequisites: unreadyReport,
                        HostRemediationProgress: new HostRemediationProgress(
                            OperationId: "op-new",
                            IsRunning: true,
                            IsCompleted: false,
                            Succeeded: false,
                            RequiresReboot: false,
                            RecoveredWithoutReboot: false,
                            PercentComplete: 55,
                            Stage: "Configuring services",
                            StageKey: "RemediationStep.ConfiguringServices"));
                }

                backend.IsHostEnvironmentReady = true;
                backend.IsHostRemediationInProgress = false;
                backend.HostPrerequisites = readyReport;
                return new IpcResponse(
                    req.RequestId,
                    Success: true,
                    IsHostEnvironmentReady: true,
                    IsHostOsSupported: true,
                    IsHostRemediationInProgress: false,
                    HostPrerequisites: readyReport,
                    HostRemediationProgress: new HostRemediationProgress(
                        OperationId: "op-new",
                        IsRunning: false,
                        IsCompleted: true,
                        Succeeded: true,
                        RequiresReboot: false,
                        RecoveredWithoutReboot: true,
                        PercentComplete: 100,
                        Stage: "Ready",
                        StageKey: "RemediationStep.Ready",
                        UpdatedReport: readyReport));
            }

            return null;
        };

        using var rail = new RecordingRailSessionController();
        var vm = new MainViewModel(backend, rail);
        var window = new MainWindow(vm, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await vm.RefreshStateAsync();
            PumpUi(window);

            // Enter Environment-Only mode from degraded Home.
            vm.NavigateFromHomeOutdatedOverlayCommand.Execute(null);
            PumpUi(window);
            Assert.True(vm.IsOnboardingActive);
            Assert.True(vm.Onboarding.IsEnvironmentOnlyMode);

            // Start remediation (paused on UAC prompt).
            Task enableTask = vm.Onboarding.EnableEnvironmentCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.True(vm.Onboarding.IsRemediatingEnvironment);

            // Periodic 4s GetStatus arrives with isRemediationInProgress=false and a stale prior completed op.
            var staleCompletedOp = new HostRemediationProgress(
                OperationId: "op-stale-previous",
                IsRunning: false,
                IsCompleted: true,
                Succeeded: false,
                RequiresReboot: false,
                RecoveredWithoutReboot: false,
                PercentComplete: 0,
                Stage: "Failed",
                ErrorMessage: "Stale prior error");
            vm.Onboarding.SyncHostEnvironment(unreadyReport, staleCompletedOp, isRemediationInProgress: false);
            PumpUi(window);

            // Must NOT clobber UAC wait or inject stale error.
            Assert.True(vm.Onboarding.IsRemediatingEnvironment);
            Assert.Equal(string.Empty, vm.Onboarding.EnvRemediationErrorMessage);
            Assert.True(vm.IsOnboardingActive);

            // Release UAC gate with running op-new; poller runs and completes hot recovery.
            uacGate.TrySetResult(new IpcResponse(
                "uac-ok",
                Success: true,
                IsHostEnvironmentReady: false,
                IsHostOsSupported: true,
                IsHostRemediationInProgress: true,
                HostPrerequisites: unreadyReport,
                HostRemediationProgress: new HostRemediationProgress(
                    OperationId: "op-new",
                    IsRunning: true,
                    IsCompleted: false,
                    Succeeded: false,
                    RequiresReboot: false,
                    RecoveredWithoutReboot: false,
                    PercentComplete: 25,
                    Stage: "Configuring services",
                    StageKey: "RemediationStep.ConfiguringServices")));

            // Simulate a 4s GetStatus arriving mid-poll with readyReport & isRemediationInProgress=false.
            await Task.Delay(150);
            vm.Onboarding.SyncHostEnvironment(readyReport, null, isRemediationInProgress: false);
            PumpUi(window);
            // Still owned by the active 500ms poller until poller handles completion + toast!
            Assert.True(vm.IsOnboardingActive);

            await enableTask.WaitAsync(TimeSpan.FromSeconds(5));
            PumpUi(window);

            // After poller completes, toast was shown AND Environment-Only dismissed back to Home.
            Assert.False(vm.IsOnboardingActive);
            Assert.Equal(NavigationSection.Home, vm.CurrentSection);
            Assert.Contains(
                vm.Notifications,
                n => string.Equals(n.Title, Loc.Instance.EnvSetupHotRecoveredToastTitle, StringComparison.Ordinal));

            // 3. TopBarStatusPopoverOverlay wires active host remediation progress & View details jump.
            backend.CustomHandler = null;
            backend.IsHostEnvironmentReady = false;
            backend.IsHostRemediationInProgress = true;
            backend.HostPrerequisites = unreadyReport;
            backend.HostRemediationProgress = new HostRemediationProgress(
                OperationId: "op-popover",
                IsRunning: true,
                IsCompleted: false,
                Succeeded: false,
                RequiresReboot: false,
                RecoveredWithoutReboot: false,
                PercentComplete: 42,
                Stage: "Enabling Virtual Machine Platform (42%)",
                StageKey: "RemediationStep.EnablingVmpPercent",
                StageArgs: ["42"]);

            await vm.RefreshStateAsync();
            PumpUi(window);

            // While not on Step 0 (so _envRemediationPollCts is null) with _activeEnvRemediationOpId == "op-popover",
            // a stale completed snapshot with a DIFFERENT OperationId must NOT complete or inject an error.
            vm.Onboarding.CurrentStep = OnboardingStep.SelectIso;
            vm.Onboarding.SyncHostEnvironment(unreadyReport, backend.HostRemediationProgress, isRemediationInProgress: true);
            vm.Onboarding.SyncHostEnvironment(
                unreadyReport,
                new HostRemediationProgress(
                    OperationId: "op-older-mismatched",
                    IsRunning: false,
                    IsCompleted: true,
                    Succeeded: false,
                    RequiresReboot: false,
                    RecoveredWithoutReboot: false,
                    PercentComplete: 0,
                    Stage: "Failed",
                    ErrorMessage: "Mismatched stale failure"),
                isRemediationInProgress: false);
            PumpUi(window);
            Assert.Equal(string.Empty, vm.Onboarding.EnvRemediationErrorMessage);
            Assert.True(vm.Onboarding.IsRemediatingEnvironment);

            Assert.True(vm.IsTopBarStatusBusyPill);
            Assert.True(vm.HasStatusPopoverActiveTask);
            Assert.Equal(Loc.Instance.StandbyEnvConfiguring, vm.StatusPopoverActiveTaskTitle);
            Assert.True(vm.HasStatusPopoverActiveProgress);
            Assert.Equal(42, vm.StatusPopoverActiveProgressPercent);
            Assert.Equal("42%", vm.StatusPopoverActiveProgressText);

            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            vm.Notifications.Clear();
            vm.IsStatusPopoverOpen = true;
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "pr1-topbar-popover-remediation-light.png");

            vm.JumpToActiveSidebarOperationCommand.Execute(null);
            PumpUi(window);
            Assert.False(vm.IsStatusPopoverOpen);
            Assert.True(vm.IsOnboardingActive);
            Assert.Equal(OnboardingStep.EnvironmentSetup, vm.Onboarding.CurrentStep);
            Assert.Equal(EnvSetupSubState.Enabling, vm.Onboarding.EnvSubState);

            // Return to Home to test connection-drop property notifications while degraded.
            vm.IsOnboardingActive = false;
            vm.CurrentSection = NavigationSection.Home;
            PumpUi(window);
            Assert.True(vm.IsHostEnvironmentDegraded);
            Assert.True(vm.ShowHomeOutdatedComposerOverlay);
            Assert.False(vm.IsHomeComposerEnabled);

            HashSet<string> notifiedProps = new(StringComparer.Ordinal);
            vm.PropertyChanged += (_, args) =>
            {
                if (!string.IsNullOrWhiteSpace(args.PropertyName))
                {
                    notifiedProps.Add(args.PropertyName);
                }
            };

            backend.IsServiceConnected = false;
            PumpUi(window);

            Assert.False(vm.IsHostEnvironmentDegraded);
            Assert.False(vm.ShowHomeOutdatedComposerOverlay);
            Assert.True(vm.IsHomeComposerEnabled);
            Assert.Contains(nameof(MainViewModel.IsHostEnvironmentDegraded), notifiedProps);
            Assert.Contains(nameof(MainViewModel.ShowHomeOutdatedComposerOverlay), notifiedProps);
            Assert.Contains(nameof(MainViewModel.IsHomeComposerEnabled), notifiedProps);
            Assert.Contains(nameof(MainViewModel.HomeOutdatedOverlayTitle), notifiedProps);

            // 4. Detached DISM timeout drain (IsHostRemediationInProgress=true, progress IsCompleted=true & Succeeded=false):
            //    no stuck 0% popover progress bar, no Enabling oscillation loop, and no forced Enabling on UI reopen.
            backend.IsServiceConnected = true;
            var detachedTimeoutProgress = new HostRemediationProgress(
                OperationId: "op-detached-timeout",
                IsRunning: false,
                IsCompleted: true,
                Succeeded: false,
                RequiresReboot: false,
                RecoveredWithoutReboot: false,
                PercentComplete: 0,
                Stage: "Failed",
                ErrorMessage: "Enabling Virtual Machine Platform timed out.",
                ErrorCode: "DISM_TIMEOUT");
            backend.IsHostEnvironmentReady = false;
            backend.IsHostRemediationInProgress = true;
            backend.HostPrerequisites = unreadyReport;
            backend.HostRemediationProgress = detachedTimeoutProgress;

            await vm.RefreshStateAsync();
            PumpUi(window);

            Assert.True(vm.HasStatusPopoverActiveTask);
            Assert.False(vm.HasStatusPopoverActiveProgress);

            vm.Onboarding.EnterEnvironmentSetup(
                isEnvironmentOnlyMode: true,
                report: unreadyReport,
                remediationProgress: detachedTimeoutProgress,
                isRemediationInProgress: true);
            vm.IsOnboardingActive = true;
            PumpUi(window);

            Assert.Equal(EnvSetupSubState.AutoFix, vm.Onboarding.EnvSubState);
            Assert.False(vm.Onboarding.IsRemediatingEnvironment);
            Assert.Equal("Enabling Virtual Machine Platform timed out.", vm.Onboarding.EnvRemediationErrorMessage);

            // Repeating 4s GetStatus sync during detached drain must stay on AutoFix (zero Enabling oscillation).
            vm.Onboarding.SyncHostEnvironment(unreadyReport, detachedTimeoutProgress, isRemediationInProgress: true);
            PumpUi(window);
            Assert.Equal(EnvSetupSubState.AutoFix, vm.Onboarding.EnvSubState);
            Assert.False(vm.Onboarding.IsRemediatingEnvironment);

            // Fresh UI reopen during detached drain must NOT force-enter Enabling.
            using var reopenRail = new RecordingRailSessionController();
            var reopenVm = new MainViewModel(backend, reopenRail);
            await reopenVm.RefreshStateAsync();
            Assert.False(reopenVm.IsOnboardingActive);
            Assert.False(reopenVm.HasStatusPopoverActiveProgress);
            reopenVm.Dispose();

            // 5. Partial failure after committed reboot change surfaces EnvRebootErrorWell on EnvStepRebootPanel,
            //    while a clean reboot-required result hides EnvRebootErrorWell.
            FakeHostPrerequisiteProbe rebootProbe = FakeHostPrerequisiteProbe.CreateWin11HomeNoVmp();
            rebootProbe.VirtualMachinePlatformEnablePending = true;
            HostPrerequisiteReport rebootPendingReport = HostPrerequisiteEvaluator.Evaluate(
                dataRootPath: null,
                probe: rebootProbe);
            var partialFailProgress = new HostRemediationProgress(
                OperationId: "op-partial-reboot",
                IsRunning: false,
                IsCompleted: true,
                Succeeded: false,
                RequiresReboot: true,
                RecoveredWithoutReboot: false,
                PercentComplete: 0,
                Stage: "Failed",
                ErrorMessage: "Failed to configure vmcompute.",
                ErrorCode: "SCM_CONFIG_FAILED",
                UpdatedReport: rebootPendingReport);

            backend.IsHostRemediationInProgress = false;
            backend.IsHostRebootPending = true;
            backend.HostPrerequisites = rebootPendingReport;
            backend.HostRemediationProgress = partialFailProgress;
            vm.Onboarding.IsRemediatingEnvironment = true;
            vm.Onboarding.SyncHostEnvironment(rebootPendingReport, partialFailProgress, isRemediationInProgress: false);
            await Task.Delay(50);
            PumpUi(window);

            Assert.Equal(EnvSetupSubState.RebootRequired, vm.Onboarding.EnvSubState);
            Assert.True(vm.Onboarding.HasEnvRemediationError);
            Assert.Equal("Failed to configure vmcompute.", vm.Onboarding.EnvRemediationErrorMessage);
            Border rebootErrorWell = window
                .GetVisualDescendants()
                .OfType<Border>()
                .Single(b => string.Equals(b.Name, "EnvRebootErrorWell", StringComparison.Ordinal));
            Assert.True(rebootErrorWell.IsVisible);

            // Clean reboot-required success hides EnvRebootErrorWell cleanly.
            var cleanRebootProgress = new HostRemediationProgress(
                OperationId: "op-clean-reboot",
                IsRunning: false,
                IsCompleted: true,
                Succeeded: true,
                RequiresReboot: true,
                RecoveredWithoutReboot: false,
                PercentComplete: 100,
                Stage: "Restart required",
                UpdatedReport: rebootPendingReport);
            vm.Onboarding.IsRemediatingEnvironment = true;
            vm.Onboarding.SyncHostEnvironment(rebootPendingReport, cleanRebootProgress, isRemediationInProgress: false);
            await Task.Delay(50);
            PumpUi(window);
            Assert.Equal(EnvSetupSubState.RebootRequired, vm.Onboarding.EnvSubState);
            Assert.False(vm.Onboarding.HasEnvRemediationError);
            Assert.False(rebootErrorWell.IsVisible);

            // 6. PollHostRemediationProgressAsync adopts a live superseded OperationId and also exits cleanly
            //    when a mismatched non-running snapshot arrives with IsHostRemediationInProgress == false.
            int supersedeStep = 0;
            backend.IsHostEnvironmentReady = false;
            backend.IsHostRebootPending = false;
            backend.IsHostRemediationInProgress = true;
            backend.HostPrerequisites = unreadyReport;
            backend.CustomHandler = (req, _) =>
            {
                if (req.Command == IpcCommands.RemediateHostPrerequisites)
                {
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        req.RequestId,
                        Success: true,
                        IsHostEnvironmentReady: false,
                        IsHostOsSupported: true,
                        IsHostRemediationInProgress: true,
                        HostPrerequisites: unreadyReport,
                        HostRemediationProgress: new HostRemediationProgress(
                            OperationId: "op-orig",
                            IsRunning: true,
                            IsCompleted: false,
                            Succeeded: false,
                            RequiresReboot: false,
                            RecoveredWithoutReboot: false,
                            PercentComplete: 15,
                            Stage: "Starting")));
                }

                if (req.Command == IpcCommands.GetHostRemediationProgress)
                {
                    supersedeStep++;
                    if (supersedeStep == 1)
                    {
                        return Task.FromResult<IpcResponse?>(new IpcResponse(
                            req.RequestId,
                            Success: true,
                            IsHostEnvironmentReady: false,
                            IsHostOsSupported: true,
                            IsHostRemediationInProgress: true,
                            HostPrerequisites: unreadyReport,
                            HostRemediationProgress: new HostRemediationProgress(
                                OperationId: "op-superseded",
                                IsRunning: true,
                                IsCompleted: false,
                                Succeeded: false,
                                RequiresReboot: false,
                                RecoveredWithoutReboot: false,
                                PercentComplete: 60,
                                Stage: "Configuring services")));
                    }

                    backend.IsHostEnvironmentReady = true;
                    backend.IsHostRemediationInProgress = false;
                    backend.HostPrerequisites = readyReport;
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        req.RequestId,
                        Success: true,
                        IsHostEnvironmentReady: true,
                        IsHostOsSupported: true,
                        IsHostRemediationInProgress: false,
                        HostPrerequisites: readyReport,
                        HostRemediationProgress: new HostRemediationProgress(
                            OperationId: "op-superseded",
                            IsRunning: false,
                            IsCompleted: true,
                            Succeeded: true,
                            RequiresReboot: false,
                            RecoveredWithoutReboot: true,
                            PercentComplete: 100,
                            Stage: "Ready",
                            UpdatedReport: readyReport)));
                }

                return Task.FromResult<IpcResponse?>(null);
            };

            vm.Onboarding.EnterEnvironmentSetup(
                isEnvironmentOnlyMode: true,
                report: unreadyReport,
                remediationProgress: null,
                isRemediationInProgress: false);
            vm.IsOnboardingActive = true;
            PumpUi(window);

            await vm.Onboarding.EnableEnvironmentCommand.ExecuteAsync(null).WaitAsync(TimeSpan.FromSeconds(5));
            PumpUi(window);
            Assert.False(vm.Onboarding.IsRemediatingEnvironment);
            Assert.False(vm.IsOnboardingActive);
            Assert.Equal(100, vm.Onboarding.EnvRemediationPercent);

            // Mismatched non-running snapshot with IsHostRemediationInProgress == false exits polling cleanly.
            backend.IsHostEnvironmentReady = false;
            backend.IsHostRemediationInProgress = false;
            backend.HostPrerequisites = unreadyReport;
            backend.CustomHandler = (req, _) =>
            {
                if (req.Command == IpcCommands.RemediateHostPrerequisites)
                {
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        req.RequestId,
                        Success: true,
                        IsHostEnvironmentReady: false,
                        IsHostOsSupported: true,
                        IsHostRemediationInProgress: true,
                        HostPrerequisites: unreadyReport,
                        HostRemediationProgress: new HostRemediationProgress(
                            OperationId: "op-orig-2",
                            IsRunning: true,
                            IsCompleted: false,
                            Succeeded: false,
                            RequiresReboot: false,
                            RecoveredWithoutReboot: false,
                            PercentComplete: 20,
                            Stage: "Starting")));
                }

                if (req.Command == IpcCommands.GetHostRemediationProgress)
                {
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        req.RequestId,
                        Success: true,
                        IsHostEnvironmentReady: false,
                        IsHostOsSupported: true,
                        IsHostRemediationInProgress: false,
                        HostPrerequisites: unreadyReport,
                        HostRemediationProgress: new HostRemediationProgress(
                            OperationId: "op-different-finished",
                            IsRunning: false,
                            IsCompleted: true,
                            Succeeded: true,
                            RequiresReboot: false,
                            RecoveredWithoutReboot: false,
                            PercentComplete: 100,
                            Stage: "Done")));
                }

                return Task.FromResult<IpcResponse?>(null);
            };

            vm.Onboarding.EnterEnvironmentSetup(
                isEnvironmentOnlyMode: true,
                report: unreadyReport,
                remediationProgress: null,
                isRemediationInProgress: false);
            vm.IsOnboardingActive = true;
            PumpUi(window);

            await vm.Onboarding.EnableEnvironmentCommand.ExecuteAsync(null).WaitAsync(TimeSpan.FromSeconds(5));
            PumpUi(window);
            Assert.False(vm.Onboarding.IsRemediatingEnvironment);
            Assert.Equal(EnvSetupSubState.AutoFix, vm.Onboarding.EnvSubState);
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.AllowExit = true;
            window.Close();
        }
    }

    private sealed class RecordingAutoStartService : IAutoStartService
    {
        public bool Enabled { get; set; }

        public int SetCallCount { get; private set; }

        public string? LastInstallDirectory { get; private set; }

        public bool IsEnabled() => Enabled;

        public void SetEnabled(bool enabled, string installDirectory)
        {
            Enabled = enabled;
            LastInstallDirectory = installDirectory;
            SetCallCount++;
        }
    }

    [AvaloniaFact]
    public async Task SettingsAutoStartToggleAndAboutPrivacyPolicyRenderCleanlyAtCompactWidthsAcrossLocales()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);

        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        var backend = new RecordingBackendClient(CreateSeedState("en-US"), CreateSeedRunning());
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var autoStart = new RecordingAutoStartService { Enabled = false };
        viewModel.Settings.SetAutoStartServiceForTesting(autoStart);

        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false)
        {
            Width = 1160,
            Height = 700,
        };

        try
        {
            window.Show();
            await window.InitializeAsync();
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);

            SettingsView settingsView = FindSingleDescendant<SettingsView>(window);
            ScrollViewer settingsScroll = Assert.IsType<ScrollViewer>(settingsView.FindControl<ScrollViewer>("SettingsScrollViewer"));
            ToggleButton autoStartToggle = Assert.IsType<ToggleButton>(settingsView.FindControl<ToggleButton>("AutoStartToggle"));
            Button privacyButton = Assert.IsType<Button>(settingsView.FindControl<Button>("PrivacyPolicyButton"));

            // 1. Per-user sign-in toggle updates IAutoStartService directly without UpdateSettings IPC.
            Assert.True(autoStartToggle.IsEffectivelyVisible);
            Assert.False(viewModel.Settings.EnableAutoStart);
            int ipcCountBefore = backend.SentRequests.Count;

            viewModel.Settings.EnableAutoStart = true;
            PumpUi(window);
            Assert.True(autoStart.Enabled);
            Assert.Equal(1, autoStart.SetCallCount);
            Assert.False(string.IsNullOrWhiteSpace(autoStart.LastInstallDirectory));
            Assert.Equal(ipcCountBefore, backend.SentRequests.Count);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                viewModel.Notifications.Clear();
                settingsScroll.Offset = new Vector(0, 0);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "pr2-settings-general-en-light.png");

                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "pr2-settings-general-en-dark.png");

                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
            }

            viewModel.Settings.EnableAutoStart = false;
            PumpUi(window);
            Assert.False(autoStart.Enabled);
            Assert.Equal(2, autoStart.SetCallCount);

            // 2. Settings search indexes both Auto-Start and Privacy Policy across languages.
            viewModel.Settings.SearchQuery = "autostart";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowSectionGeneral);
            Assert.True(viewModel.Settings.Search.ShowAutoStart);

            viewModel.Settings.SearchQuery = "privacy";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowSectionAbout);

            viewModel.Settings.SearchQuery = "プライバシー";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowSectionAbout);

            viewModel.Settings.ClearSearchCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(32, viewModel.Settings.Search.MatchCount);

            // 3. Privacy Policy button opens exact Policy 10.5.1 repository PRIVACY.md URL.
            string? openedUrl = null;
            viewModel.Settings.OpenExternalUrlOverride = url => openedUrl = url;
            Assert.NotNull(privacyButton.Command);
            privacyButton.Command.Execute(privacyButton.CommandParameter);
            Assert.Equal("https://github.com/JerryLinLinLin/sandvisor/blob/main/PRIVACY.md", openedUrl);

            // 4. Compact 820x560 layout & visual screenshot check in en-US and ja-JP (Light + Dark).
            window.Width = 820;
            window.Height = 560;
            PumpUi(window);
            settingsScroll.Offset = new Vector(0, 10000);
            PumpUi(window);
            Assert.True(privacyButton.IsEffectivelyVisible);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                viewModel.Notifications.Clear();
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "pr2-settings-about-compact-en-light.png", minWidth: 800, minHeight: 540);
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "pr2-settings-about-compact-en-dark.png", minWidth: 800, minHeight: 540);
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);

                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.JapaneseLanguageCode);
                PumpUi(window);
                settingsScroll.Offset = new Vector(0, 10000);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "pr2-settings-about-compact-ja-light.png", minWidth: 800, minHeight: 540);

                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "pr2-settings-about-compact-ja-dark.png", minWidth: 800, minHeight: 540);

                window.Width = 1160;
                window.Height = 700;
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
                settingsScroll.Offset = new Vector(0, 10000);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "pr2-settings-about-default-ja-light.png");
            }
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task SettingsViewModelShellLanguageSyncCoversLoadImmediateSwitchPersistRollbackAndOfflineProtection()
    {
        string testRegRoot = $@"Software\SandvisorTest_{Guid.NewGuid():N}";
        string testRegPath = $@"{testRegRoot}\ShellLanguageUiSync";
        var recordedLanguages = new List<string?>();
        var recordingService = new CallbackShellLanguagePreferenceService(code =>
        {
            recordedLanguages.Add(code);
            ShellLanguageRegistryHelper.WriteConfiguredLanguage(code, Registry.CurrentUser, testRegPath);
        });

        string originalLanguage = SandvisorLocalizer.ConfiguredLanguage;
        try
        {
            // Seed a pre-existing persisted HKCU preference to verify offline reverts never clobber it.
            ShellLanguageRegistryHelper.WriteConfiguredLanguage("zh-CN", Registry.CurrentUser, testRegPath);

            // 1. Offline start (_hasSyncedSettings == false): failed UpdateSettings + revert must not write "auto".
            var offlineBackend = new RecordingBackendClient(CreateSeedState("zh-TW"))
            {
                IsServiceConnected = false,
                CustomHandler = (request, _) =>
                {
                    if (string.Equals(request.Command, IpcCommands.UpdateSettings, StringComparison.Ordinal))
                    {
                        return Task.FromResult<IpcResponse?>(new IpcResponse(
                            request.RequestId,
                            Success: false,
                            ErrorMessage: "Service offline"));
                    }

                    return Task.FromResult<IpcResponse?>(null);
                },
            };

            using var offlineRail = new RecordingRailSessionController();
            using var offlineVm = new MainViewModel(offlineBackend, offlineRail, shellLanguageService: recordingService);
            offlineVm.Settings.SelectedLanguageOption = Assert.Single(
                offlineVm.Settings.LanguageOptions,
                static o => string.Equals(o.Code, SandvisorLocalizer.JapaneseLanguageCode, StringComparison.Ordinal));
            await offlineVm.Settings.WaitForPendingSaveAsync();
            Dispatcher.UIThread.RunJobs();

            Assert.Empty(recordedLanguages);
            Assert.Equal("zh-CN", ShellLanguageRegistryHelper.TryReadConfiguredLanguage(Registry.CurrentUser, testRegPath));

            // Tray bridge payloads built from an unsynced UI must not push default "auto" preferences.
            Assert.Null(global::Sandvisor.App.App.TryBuildSyncPreferencesRequest(offlineVm));
            var dummyWindowState = new TrayUiWindowState(Width: 1160, Height: 700, PositionX: 100, PositionY: 100, IsMaximized: false, ActiveSection: "Settings");
            TrayBridgeRequest offlineSaveWindowReq = global::Sandvisor.App.App.BuildSaveWindowStateRequest(offlineVm, dummyWindowState);
            Assert.Equal(TrayBridgeCommands.SaveUiWindowState, offlineSaveWindowReq.Command);
            Assert.True(offlineSaveWindowReq.IsClosingToTray);
            Assert.Equal(dummyWindowState, offlineSaveWindowReq.WindowState);
            Assert.Null(offlineSaveWindowReq.UiLanguage);
            Assert.Null(offlineSaveWindowReq.UiTheme);
            Assert.Null(offlineSaveWindowReq.DebugLoggingEnabled);
            Assert.Null(offlineSaveWindowReq.GracePeriodSeconds);

            // 2. Connected start: UpdateFromState syncs persisted UiLanguage ("zh-TW") immediately
            //    and updates SandvisorLocalizer BEFORE raising ThemeModeChanged / DebugLoggingChanged.
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.AutoLanguageCode);
            var languagesObservedOnPreferenceEvents = new List<string>();
            TaskCompletionSource<bool>? gateUpdateSettings = null;
            bool failNextUpdateSettings = false;
            var backend = new RecordingBackendClient(CreateSeedState("zh-TW"))
            {
                CustomHandler = async (request, ct) =>
                {
                    if (string.Equals(request.Command, IpcCommands.UpdateSettings, StringComparison.Ordinal))
                    {
                        if (gateUpdateSettings is not null)
                        {
                            _ = await gateUpdateSettings.Task.WaitAsync(ct);
                        }

                        if (failNextUpdateSettings)
                        {
                            return new IpcResponse(request.RequestId, Success: false, ErrorMessage: "Simulated save failure");
                        }
                    }

                    return null;
                },
            };

            using var rail = new RecordingRailSessionController();
            using var viewModel = new MainViewModel(backend, rail, shellLanguageService: recordingService);
            viewModel.Settings.ThemeModeChanged += () => languagesObservedOnPreferenceEvents.Add(SandvisorLocalizer.ConfiguredLanguage);
            viewModel.Settings.DebugLoggingChanged += _ => languagesObservedOnPreferenceEvents.Add(SandvisorLocalizer.ConfiguredLanguage);
            await viewModel.RefreshStateAsync();
            Dispatcher.UIThread.RunJobs();

            Assert.Equal("zh-TW", Assert.Single(recordedLanguages));
            Assert.Equal("zh-TW", ShellLanguageRegistryHelper.TryReadConfiguredLanguage(Registry.CurrentUser, testRegPath));
            Assert.NotEmpty(languagesObservedOnPreferenceEvents);
            Assert.All(languagesObservedOnPreferenceEvents, static lang => Assert.Equal("zh-TW", lang));

            TrayBridgeRequest? syncedPrefReq = global::Sandvisor.App.App.TryBuildSyncPreferencesRequest(viewModel);
            Assert.NotNull(syncedPrefReq);
            Assert.Equal("zh-TW", syncedPrefReq.UiLanguage);
            TrayBridgeRequest syncedSaveWindowReq = global::Sandvisor.App.App.BuildSaveWindowStateRequest(viewModel, dummyWindowState);
            Assert.Equal("zh-TW", syncedSaveWindowReq.UiLanguage);

            // 3. Language switch syncs immediately BEFORE UpdateSettings IPC finishes, and re-syncs after commit.
            recordedLanguages.Clear();
            gateUpdateSettings = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            viewModel.Settings.SelectedLanguageOption = Assert.Single(
                viewModel.Settings.LanguageOptions,
                static o => string.Equals(o.Code, SandvisorLocalizer.JapaneseLanguageCode, StringComparison.Ordinal));

            Assert.Equal(["ja-JP"], recordedLanguages);
            Assert.Equal("ja-JP", ShellLanguageRegistryHelper.TryReadConfiguredLanguage(Registry.CurrentUser, testRegPath));

            // Simulate a concurrent stale TrayDaemonHost GetStatus clobbering HKCU while IPC is in flight.
            ShellLanguageRegistryHelper.WriteConfiguredLanguage("zh-TW", Registry.CurrentUser, testRegPath);
            gateUpdateSettings.TrySetResult(true);
            await viewModel.Settings.WaitForPendingSaveAsync();
            Dispatcher.UIThread.RunJobs();

            // Post-commit sync heals the clobbered HKCU value back to "ja-JP".
            Assert.Equal("ja-JP", ShellLanguageRegistryHelper.TryReadConfiguredLanguage(Registry.CurrentUser, testRegPath));
            Assert.Equal(2, recordedLanguages.Count);
            Assert.All(recordedLanguages, static code => Assert.Equal("ja-JP", code));

            // 4. Failed UpdateSettings IPC after connected sync rolls HKCU back to last persisted language ("ja-JP")
            //    and preference events fired during revert already see "ja-JP" (never the failed "en-US").
            gateUpdateSettings = null;
            failNextUpdateSettings = true;
            recordedLanguages.Clear();
            languagesObservedOnPreferenceEvents.Clear();
            viewModel.Settings.SelectedLanguageOption = Assert.Single(
                viewModel.Settings.LanguageOptions,
                static o => string.Equals(o.Code, SandvisorLocalizer.EnglishLanguageCode, StringComparison.Ordinal));
            await viewModel.Settings.WaitForPendingSaveAsync();
            Dispatcher.UIThread.RunJobs();

            Assert.Equal(["en-US", "ja-JP"], recordedLanguages);
            Assert.Equal("ja-JP", ShellLanguageRegistryHelper.TryReadConfiguredLanguage(Registry.CurrentUser, testRegPath));
            Assert.NotEmpty(languagesObservedOnPreferenceEvents);
            Assert.All(languagesObservedOnPreferenceEvents, static lang => Assert.Equal("ja-JP", lang));

            // 5. Switching to "auto" writes literal "auto" (not resolved EffectiveLanguage).
            failNextUpdateSettings = false;
            recordedLanguages.Clear();
            viewModel.Settings.SelectedLanguageOption = Assert.Single(
                viewModel.Settings.LanguageOptions,
                static o => string.Equals(o.Code, SandvisorLocalizer.AutoLanguageCode, StringComparison.Ordinal));
            await viewModel.Settings.WaitForPendingSaveAsync();
            Dispatcher.UIThread.RunJobs();

            Assert.Equal(SandvisorLocalizer.AutoLanguageCode, ShellLanguageRegistryHelper.TryReadConfiguredLanguage(Registry.CurrentUser, testRegPath));
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(originalLanguage);
            Registry.CurrentUser.DeleteSubKeyTree(testRegRoot, throwOnMissingSubKey: false);
        }
    }

    [AvaloniaFact]
    public async Task LaunchNotificationReadinessFocusSettlePerSandboxIsolationAndConcurrentLaunchesWorkCleanly()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        string tempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorLaunchTiming_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        string appFile = Path.Combine(tempRoot, "installer.exe");
        string folderDir = Path.Combine(tempRoot, "ProjectFolder");
        Directory.CreateDirectory(folderDir);
        await File.WriteAllTextAsync(appFile, "installer-stub");

        try
        {
            var backend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.EnglishLanguageCode));
            using var rail = new RecordingRailSessionController
            {
                AutoEmitWindowReadyOnLaunch = false,
            };
            var nativeNotifications = new RecordingNativeNotificationService
            {
                IsMainWindowFocused = false,
            };

            // 1. Direct shared RailLaunchReadinessWaiter: WindowReady vs WindowlessReady vs SessionFailed vs FocusSettle.
            using (RailLaunchReadinessScope scope = RailLaunchReadinessWaiter.Begin(rail, "sbx-waiter-1", shouldWaitForReady: true))
            {
                rail.EmitSessionError("sbx-waiter-1", "Simulated early RAIL error");
                RailLaunchReadinessResult failedResult = await scope.WaitAsync(
                    backend,
                    DateTimeOffset.UtcNow,
                    readinessTimeout: TimeSpan.FromSeconds(5),
                    windowlessProcessGrace: TimeSpan.FromSeconds(2),
                    pollInterval: TimeSpan.FromMilliseconds(20));
                Assert.Equal(RailLaunchReadinessKind.SessionFailed, failedResult.Kind);
                Assert.Equal("Simulated early RAIL error", failedResult.ErrorMessage);
                Assert.False(failedResult.IsReady);
            }

            nativeNotifications.FocusedRailSandboxId = string.Empty;
            _ = Task.Run(async () =>
            {
                await Task.Delay(35);
                nativeNotifications.FocusedRailSandboxId = "sbx-settle";
            });
            bool settledFocused = await RailLaunchReadinessWaiter.WaitForSandboxFocusSettleAsync(
                nativeNotifications,
                "sbx-settle",
                allowSettleDelay: true,
                settleTimeout: TimeSpan.FromMilliseconds(1000),
                pollInterval: TimeSpan.FromMilliseconds(15));
            Assert.True(settledFocused);

            nativeNotifications.FocusedRailSandboxId = "sbx-other";
            bool wrongSandboxFocused = await RailLaunchReadinessWaiter.WaitForSandboxFocusSettleAsync(
                nativeNotifications,
                "sbx-settle",
                allowSettleDelay: false);
            Assert.False(wrongSandboxFocused);

            // 2. Background --ui launch where a native progress toast WAS shown and THIS sandbox's window
            //    (e.g., UAC consent prompt or foreground app) immediately takes focus:
            //    progress toast MUST be replaced in-place with "Started in sandbox" (never removed/stuck at 90%),
            //    and completes immediately without waiting for HomeLaunchResetDelayMs (1500ms).
            nativeNotifications.ClearAll();
            nativeNotifications.IsMainWindowFocused = false;
            nativeNotifications.FocusedRailSandboxId = string.Empty;

            using var viewModel = new MainViewModel(backend, rail, nativeNotifications)
            {
                HomeLaunchResetDelayMs = 1500,
                ActivationBatchDelayMs = 0,
                LaunchReadinessTimeout = TimeSpan.FromSeconds(5),
                WindowlessProcessGrace = TimeSpan.FromSeconds(2),
                LaunchReadinessPollInterval = TimeSpan.FromMilliseconds(25),
                RailFocusSettleTimeout = TimeSpan.FromMilliseconds(800),
            };
            await viewModel.RefreshStateAsync();

            Task singleBgLaunch = viewModel.HandleStartupArgumentsAsync(["--run-ephemeral", appFile]);
            DateTime deadline = DateTime.UtcNow.AddSeconds(2);
            while (rail.LaunchCalls.Count == 0 && DateTime.UtcNow < deadline)
            {
                await Task.Delay(10);
            }

            string bgSandboxId = Assert.Single(rail.LaunchCalls).SandboxId;
            var swBg = System.Diagnostics.Stopwatch.StartNew();
            nativeNotifications.FocusedRailSandboxId = bgSandboxId;
            rail.EmitWindowCount(bgSandboxId, 1);
            await singleBgLaunch.WaitAsync(TimeSpan.FromSeconds(3));
            swBg.Stop();

            Assert.True(swBg.Elapsed < TimeSpan.FromMilliseconds(1000), $"Expected background completion without 1500ms UI hold, took {swBg.ElapsedMilliseconds}ms.");
            Assert.NotEmpty(nativeNotifications.ProgressUpdates);
            RecordedNativeNotification bgCompleted = Assert.Single(nativeNotifications.Notifications);
            Assert.Equal(Loc.Instance.NotifyStartedTitle, bgCompleted.Title);
            Assert.Equal("installer.exe", bgCompleted.Message);
            Assert.Equal(bgSandboxId, bgCompleted.SandboxIdToOpen);
            Assert.Equal(nativeNotifications.ProgressUpdates[0].Tag, bgCompleted.Tag);
            Assert.Equal(nativeNotifications.ProgressUpdates[0].Group, bgCompleted.Group);
            Assert.Empty(nativeNotifications.RemovedNotifications);

            // 3. Foreground Home launch (NO native progress toast shown):
            //    - 3a: THIS sandbox takes foreground focus 35ms after WindowReady -> suppressed via focus settle (no native toast).
            //    - 3b: A DIFFERENT sandbox holds focus when THIS sandbox finishes -> still emits "Started in sandbox".
            nativeNotifications.ClearAll();
            rail.LaunchCalls.Clear();
            nativeNotifications.IsMainWindowFocused = true;
            nativeNotifications.FocusedRailSandboxId = string.Empty;
            viewModel.HomeLaunchResetDelayMs = 0;

            Task fgLaunchFocused = viewModel.HandleDroppedPathsAsync([appFile]);
            deadline = DateTime.UtcNow.AddSeconds(2);
            while (rail.LaunchCalls.Count == 0 && DateTime.UtcNow < deadline)
            {
                await Task.Delay(10);
            }

            string fgSandboxId = Assert.Single(rail.LaunchCalls).SandboxId;
            nativeNotifications.IsMainWindowFocused = false;
            rail.EmitWindowCount(fgSandboxId, 1);
            _ = Task.Run(async () =>
            {
                await Task.Delay(35);
                nativeNotifications.FocusedRailSandboxId = fgSandboxId;
            });
            await fgLaunchFocused.WaitAsync(TimeSpan.FromSeconds(3));

            Assert.Empty(nativeNotifications.ProgressUpdates);
            Assert.Empty(nativeNotifications.Notifications);
            Assert.Empty(nativeNotifications.RemovedNotifications);

            nativeNotifications.ClearAll();
            rail.LaunchCalls.Clear();
            nativeNotifications.IsMainWindowFocused = true;
            nativeNotifications.FocusedRailSandboxId = string.Empty;

            Task fgLaunchOtherFocused = viewModel.HandleDroppedPathsAsync([appFile]);
            deadline = DateTime.UtcNow.AddSeconds(2);
            while (rail.LaunchCalls.Count == 0 && DateTime.UtcNow < deadline)
            {
                await Task.Delay(10);
            }

            string fgOtherSandboxId = Assert.Single(rail.LaunchCalls).SandboxId;
            nativeNotifications.IsMainWindowFocused = false;
            nativeNotifications.FocusedRailSandboxId = "sbx-other-running";
            rail.EmitWindowCount(fgOtherSandboxId, 1);
            await fgLaunchOtherFocused.WaitAsync(TimeSpan.FromSeconds(3));

            Assert.Empty(nativeNotifications.ProgressUpdates);
            RecordedNativeNotification fgOtherCompleted = Assert.Single(nativeNotifications.Notifications);
            Assert.Equal(Loc.Instance.NotifyStartedTitle, fgOtherCompleted.Title);
            Assert.Equal("installer.exe", fgOtherCompleted.Message);
            Assert.Equal(fgOtherSandboxId, fgOtherCompleted.SandboxIdToOpen);

            // 4. Concurrent multi-sandbox launches (Slow App A + Fast Folder B, both with progress toasts):
            //    - Launch B finishes first while taking foreground focus (FocusedRailSandboxId = sandboxB):
            //      replaces Launch B's progress toast in-place with "Started in sandbox" and does NOT clear Launch A's Home progress!
            //    - Launch A finishes later while Sandbox B is STILL focused:
            //      replaces Launch A's progress toast in-place with "Started in sandbox" using Launch A's own tag!
            nativeNotifications.ClearAll();
            rail.LaunchCalls.Clear();
            nativeNotifications.IsMainWindowFocused = false;
            nativeNotifications.FocusedRailSandboxId = string.Empty;
            viewModel.HomeLaunchResetDelayMs = 1500;

            var appLaunchGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var concurrentRunningLock = new Lock();
            List<RunningSandboxInfo> concurrentRunningSandboxes = [];
            string? sandboxAId = null;
            string? sandboxBId = null;
            int launchCounter = 0;
            int simulateConcurrentVpnPhase = 0;

            backend.CustomHandler = async (req, ct) =>
            {
                if (req.Command == IpcCommands.LaunchSandbox && req.Launch is not null)
                {
                    bool isAppLaunch = string.Equals(req.Launch.TargetPath, appFile, StringComparison.OrdinalIgnoreCase);
                    if (isAppLaunch)
                    {
                        await appLaunchGate.Task.WaitAsync(ct);
                    }
                    else
                    {
                        Volatile.Write(ref simulateConcurrentVpnPhase, 1);
                        await Task.Delay(350, ct);
                        Volatile.Write(ref simulateConcurrentVpnPhase, 0);
                    }

                    int seq = Interlocked.Increment(ref launchCounter);
                    string sbxId = isAppLaunch ? $"eph-app-{seq}" : $"eph-folder-{seq}";
                    if (isAppLaunch)
                    {
                        sandboxAId = sbxId;
                    }
                    else
                    {
                        sandboxBId = sbxId;
                    }

                    var launchedInfo = new RunningSandboxInfo(
                        sbxId,
                        $"vm-{sbxId}",
                        isAppLaunch ? "installer.exe" : "ProjectFolder",
                        LifecycleMode.Ephemeral,
                        SandboxInstanceState.Running,
                        ActiveWindowCount: 0,
                        ActiveProcessCount: 1,
                        LocalRdpTunnelPort: 56000 + seq,
                        BorderAccentHex: "#0066CC",
                        GuestUsername: SandvisorConstants.DefaultGuestUsername,
                        ProtectedPasswordBase64: null,
                        StartedAtUtc: DateTimeOffset.UtcNow,
                        LaunchCommand: new GuestLaunchDescriptor(
                            ExecutablePath: null,
                            FilePath: isAppLaunch ? @"C:\Sandbox\Files\installer.exe" : @"C:\Sandbox\Shared\ProjectFolder",
                            WorkingDirectory: null,
                            Arguments: null));

                    lock (concurrentRunningLock)
                    {
                        concurrentRunningSandboxes.Add(launchedInfo);
                    }

                    return new IpcResponse(req.RequestId, Success: true, LaunchedSandbox: launchedInfo);
                }

                if (req.Command == IpcCommands.GetStatus)
                {
                    List<RunningSandboxInfo> runningSnapshot;
                    lock (concurrentRunningLock)
                    {
                        runningSnapshot = [.. concurrentRunningSandboxes];
                    }

                    // Simulate global ActiveLaunchPhase == ConfiguringVpn while a sibling launch is concurrently running.
                    return new IpcResponse(
                        req.RequestId,
                        Success: true,
                        State: CreateSeedState(SandvisorLocalizer.EnglishLanguageCode),
                        RunningSandboxes: runningSnapshot,
                        ActiveLaunchPhase: Volatile.Read(ref simulateConcurrentVpnPhase) != 0 ? "ConfiguringVpn" : null);
                }

                return null;
            };

            Task launchATask = viewModel.HandleStartupArgumentsAsync(["--run-ephemeral", appFile]);
            deadline = DateTime.UtcNow.AddSeconds(2);
            while (!viewModel.IsHomeLaunching && DateTime.UtcNow < deadline)
            {
                await Task.Delay(10);
            }

            Assert.True(viewModel.IsHomeLaunching);

            // Start concurrent Folder B while App A is still gated inside LaunchSandbox.
            Task launchBTask = viewModel.HandleStartupArgumentsAsync(["--map-ro", folderDir]);
            deadline = DateTime.UtcNow.AddSeconds(2);
            while (sandboxBId is null || rail.LaunchCalls.Count == 0)
            {
                Assert.True(DateTime.UtcNow < deadline, "Timed out waiting for concurrent Folder B to reach RAIL attach.");
                await Task.Delay(10);
            }

            // Folder B opens its Explorer window and takes foreground focus.
            nativeNotifications.FocusedRailSandboxId = sandboxBId;
            rail.EmitWindowCount(sandboxBId, 1);
            await launchBTask.WaitAsync(TimeSpan.FromSeconds(2));

            // Launch B finished while Launch A is still active: Home launching card must remain active for Launch A,
            // and Launch B's progress toast transitions in-place to "Started in sandbox".
            Assert.True(viewModel.IsHomeLaunching);
            RecordedNativeNotification folderCompleted = Assert.Single(nativeNotifications.Notifications);
            Assert.Equal(Loc.Instance.NotifyStartedTitle, folderCompleted.Title);
            Assert.Equal("ProjectFolder", folderCompleted.Message);
            Assert.Equal(sandboxBId, folderCompleted.SandboxIdToOpen);
            Assert.Empty(nativeNotifications.RemovedNotifications);

            // Non-VPN Launch A must never have been tricked into ConfiguringVpn by global ActiveLaunchPhase.
            Assert.DoesNotContain(
                nativeNotifications.ProgressUpdates,
                p => string.Equals(p.StatusText, Loc.Instance.HomeLaunchStepVpn, StringComparison.Ordinal));

            // Now let App A complete while Sandbox B STILL holds foreground focus.
            appLaunchGate.TrySetResult();
            deadline = DateTime.UtcNow.AddSeconds(2);
            while (sandboxAId is null || rail.LaunchCalls.Count < 2)
            {
                Assert.True(DateTime.UtcNow < deadline, "Timed out waiting for App A to reach RAIL attach.");
                await Task.Delay(10);
            }

            rail.EmitWindowCount(sandboxAId, 1);
            await launchATask.WaitAsync(TimeSpan.FromSeconds(2));

            Assert.False(viewModel.IsHomeLaunching);
            Assert.Equal(2, nativeNotifications.Notifications.Count);
            RecordedNativeNotification appCompleted = nativeNotifications.Notifications[1];
            Assert.Equal(Loc.Instance.NotifyStartedTitle, appCompleted.Title);
            Assert.Equal("installer.exe", appCompleted.Message);
            Assert.Equal(sandboxAId, appCompleted.SandboxIdToOpen);
            Assert.NotEqual(folderCompleted.Tag, appCompleted.Tag);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [AvaloniaFact]
    public async Task StatusIconSchemeBUnifiesActivityFeedAndDrawerHeadersAcrossStatesAndThemes()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        SandvisorStateDocument seed = CreateSeedState("zh-CN");
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var backend = new RecordingBackendClient(seed, CreateSeedRunning())
        {
            CustomActivityEntries =
            [
                new ActivityLogEntry(
                    10,
                    now.AddSeconds(-2),
                    ActivityCategory.Template,
                    ActivitySeverity.InProgress,
                    "正在创建模板 模板 3（55%）",
                    "正在执行首次系统初始化（可能需要几分钟）",
                    TargetId: "tpl-3",
                    IsInProgress: true),
                new ActivityLogEntry(
                    9,
                    now.AddSeconds(-12),
                    ActivityCategory.Network,
                    ActivitySeverity.Warning,
                    "VPN 隧道连接已断开",
                    "已自动阻断沙盒外网流量以防泄露",
                    TargetId: ReviewSandboxId),
                new ActivityLogEntry(
                    8,
                    now.AddSeconds(-24),
                    ActivityCategory.Standby,
                    ActivitySeverity.Error,
                    "快速启动准备失败",
                    "无法创建差分磁盘，请检查数据目录可用空间",
                    TargetId: "standby-pool",
                    DiagnosticTrace: "HRESULT: 0x80070070\nInsufficient disk space on target volume"),
                new ActivityLogEntry(
                    7,
                    now.AddSeconds(-40),
                    ActivityCategory.Image,
                    ActivitySeverity.Success,
                    "Windows 11 (3) 已就绪",
                    "系统镜像已准备就绪",
                    TargetId: "base-win11"),
                new ActivityLogEntry(
                    6,
                    now.AddSeconds(-55),
                    ActivityCategory.Standby,
                    ActivitySeverity.Success,
                    "快速启动就绪",
                    "仅外网，已暂停省内存",
                    TargetId: "standby-pool"),
                new ActivityLogEntry(
                    5,
                    now.AddSeconds(-70),
                    ActivityCategory.Sandbox,
                    ActivitySeverity.Info,
                    "已停止 Argus_0.9.1_x64-setup.exe",
                    "临时数据已清除",
                    TargetId: TriageSandboxId),
            ],
        };
        backend.SetTelemetry(ReviewSandboxId, CreateRichTelemetrySnapshot(ReviewSandboxId, "7-Zip Review Lab", isRunning: true));

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            viewModel.NavigateActivityCommand.Execute(null);
            await viewModel.Activity.RefreshFromServiceAsync();
            PumpUi(window);

            ActivityView activityView = FindSingleDescendant<ActivityView>(window);
            ListBox activityListBox = Assert.IsType<ListBox>(activityView.FindControl<ListBox>("ActivityListBox"));

            // 1. Standalone status dots before titles are completely removed from Activity rows.
            Assert.DoesNotContain(
                activityListBox.GetVisualDescendants().OfType<Avalonia.Controls.Shapes.Ellipse>(),
                static e => e.Classes.Contains("StatusDot") || e.Classes.Contains("StatusPulseRing"));

            List<Border> rows = activityListBox
                .GetVisualDescendants()
                .OfType<Border>()
                .Where(static b => b.Classes.Contains("ActivityRow"))
                .ToList();
            Assert.Equal(6, rows.Count);

            // 2. Every row title aligns on the exact same vertical X axis (including Active vs Neutral).
            List<double> titleXPositions = rows
                .Select(row =>
                {
                    ActivityTimelineItemViewModel item = Assert.IsType<ActivityTimelineItemViewModel>(row.DataContext);
                    TextBlock titleTb = row.GetVisualDescendants().OfType<TextBlock>()
                        .First(tb => string.Equals(tb.Text, item.Title, StringComparison.Ordinal));
                    Point? origin = titleTb.TranslatePoint(new Point(0, 0), activityListBox);
                    Assert.NotNull(origin);
                    return origin.Value.X;
                })
                .ToList();
            double expectedTitleX = titleXPositions[0];
            Assert.All(titleXPositions, x => Assert.InRange(Math.Abs(x - expectedTitleX), 0, 0.5));

            // 3. Verify Scheme B StatusIcon template parts across Active, Warning, Error, Success (neutral), and Info (neutral).
            static void AssertStatusIconVisuals(
                StatusIcon statusIcon,
                IconKind expectedKind,
                StatusIconState expectedState,
                bool expectOrbitVisible,
                bool expectHaloVisible,
                double expectedIconSize,
                bool expectOrbitAnimActive)
            {
                Assert.Equal(expectedKind, statusIcon.Kind);
                Assert.Equal(expectedState, statusIcon.State);

                Panel orbit = statusIcon.GetVisualDescendants().OfType<Panel>().Single(static p => p.Name == "PART_Orbit");
                Border halo = statusIcon.GetVisualDescendants().OfType<Border>().Single(static b => b.Name == "PART_Halo");
                SvgIcon glyph = statusIcon.GetVisualDescendants().OfType<SvgIcon>().Single(static s => s.Name == "PART_Icon");
                Avalonia.Controls.Shapes.Arc orbitArc = statusIcon.GetVisualDescendants().OfType<Avalonia.Controls.Shapes.Arc>().Single(static a => a.Name == "PART_OrbitArc");

                Assert.Equal(expectOrbitVisible, orbit.IsVisible);
                Assert.Equal(expectHaloVisible, halo.IsVisible);
                Assert.Equal(expectedIconSize, glyph.IconSize);
                Assert.Equal(expectOrbitAnimActive, orbitArc.Classes.Contains(EffectiveVisibilityAnimation.ActiveClassName));
            }

            List<StatusIcon> rowIcons = rows
                .Select(r => r.GetVisualDescendants().OfType<StatusIcon>().Single())
                .ToList();
            AssertStatusIconVisuals(rowIcons[0], IconKind.Layers, StatusIconState.Active, true, false, 13, true);
            AssertStatusIconVisuals(rowIcons[1], IconKind.Globe, StatusIconState.Warning, false, true, 15, false);
            AssertStatusIconVisuals(rowIcons[2], IconKind.Zap, StatusIconState.Error, false, true, 15, false);
            AssertStatusIconVisuals(rowIcons[3], IconKind.Disc, StatusIconState.Neutral, false, false, 17, false);
            AssertStatusIconVisuals(rowIcons[4], IconKind.Zap, StatusIconState.Neutral, false, false, 17, false);
            AssertStatusIconVisuals(rowIcons[5], IconKind.Box, StatusIconState.Neutral, false, false, 17, false);

            // 4. Activity detail drawer header StatusIcon syncs live with selection across Active -> Warning -> Error -> Neutral.
            Border activityDrawer = Assert.IsType<Border>(activityView.FindControl<Border>("ActivityDetailDrawer"));
            viewModel.Activity.SelectEntryCommand.Execute(viewModel.Activity.VisibleEntries[0]);
            PumpUi(window);
            Assert.True(activityDrawer.IsVisible);
            StatusIcon activityDrawerIcon = activityDrawer.GetVisualDescendants().OfType<StatusIcon>().Single();
            AssertStatusIconVisuals(activityDrawerIcon, IconKind.Layers, StatusIconState.Active, true, false, 13, true);

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "status-icon-activity-active-light.png");

            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "status-icon-activity-active-dark.png");

            // Switching selection to Warning updates drawer header icon & clears ActiveAnim on hidden orbit arc.
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            viewModel.Activity.SelectEntryCommand.Execute(viewModel.Activity.VisibleEntries[1]);
            PumpUi(window);
            AssertStatusIconVisuals(activityDrawerIcon, IconKind.Globe, StatusIconState.Warning, false, true, 15, false);
            CaptureIfRequested(window, screenshotDir, "status-icon-activity-warn-light.png");

            // Selecting Error entry shows soft red halo in drawer header and renders cleanly at compact 820x560.
            window.Width = 820;
            window.Height = 560;
            viewModel.Activity.SelectEntryCommand.Execute(viewModel.Activity.VisibleEntries[2]);
            PumpUi(window);
            AssertStatusIconVisuals(activityDrawerIcon, IconKind.Zap, StatusIconState.Error, false, true, 15, false);
            CaptureIfRequested(window, screenshotDir, "status-icon-activity-error-compact-light.png", minWidth: 820, minHeight: 560);

            // Restoring default size & testing Success (neutral) + Escape close clears animations.
            window.Width = 1160;
            window.Height = 700;
            viewModel.Activity.SelectEntryCommand.Execute(viewModel.Activity.VisibleEntries[3]);
            PumpUi(window);
            AssertStatusIconVisuals(activityDrawerIcon, IconKind.Disc, StatusIconState.Neutral, false, false, 17, false);

            viewModel.Activity.SelectEntryCommand.Execute(viewModel.Activity.VisibleEntries[0]);
            PumpUi(window);
            AssertStatusIconVisuals(activityDrawerIcon, IconKind.Layers, StatusIconState.Active, true, false, 13, true);
            window.KeyPressQwerty(PhysicalKey.Escape, RawInputModifiers.None);
            PumpUi(window);
            Assert.False(activityDrawer.IsVisible);
            Avalonia.Controls.Shapes.Arc hiddenDrawerOrbitArc = activityDrawerIcon
                .GetVisualDescendants()
                .OfType<Avalonia.Controls.Shapes.Arc>()
                .Single(static a => a.Name == "PART_OrbitArc");
            Assert.DoesNotContain(EffectiveVisibilityAnimation.ActiveClassName, hiddenDrawerOrbitArc.Classes);

            // 5. Inspector detail drawer header StatusIcon syncs across Process (Active), Persistence Registry (Warning),
            //    Blocked Network (Error), and Artifact (Neutral) in Light & Dark themes.
            viewModel.NavigateInspectorCommand.Execute(null);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);

            InspectorView inspectorView = FindSingleDescendant<InspectorView>(window);
            Border inspectorDrawer = Assert.IsType<Border>(inspectorView.FindControl<Border>("InspectorDetailDrawer"));
            StatusIcon inspectorDrawerIcon = inspectorDrawer.GetVisualDescendants().OfType<StatusIcon>().Single();

            BehaviorGraphNode aliveProcNode = viewModel.Inspector.GraphModel.Nodes.First(
                static n => n.Kind == BehaviorGraphNodeKind.Process && n.Payload is TelemetryProcessRecord { IsAlive: true });
            viewModel.Inspector.SelectGraphNode(aliveProcNode);
            PumpUi(window);
            Assert.True(inspectorDrawer.IsVisible);
            AssertStatusIconVisuals(inspectorDrawerIcon, IconKind.Activity, StatusIconState.Active, true, false, 13, true);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "status-icon-inspector-active-light.png");

            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "status-icon-inspector-active-dark.png");

            BehaviorGraphNode persistenceRegNode = viewModel.Inspector.GraphModel.Nodes.First(
                static n => n.Kind == BehaviorGraphNodeKind.Registry && n.Payload is TelemetryRegistryEvent { IsPersistence: true });
            viewModel.Inspector.SelectGraphNode(persistenceRegNode);
            PumpUi(window);
            AssertStatusIconVisuals(inspectorDrawerIcon, IconKind.Lock, StatusIconState.Warning, false, true, 15, false);
            CaptureIfRequested(window, screenshotDir, "status-icon-inspector-warn-dark.png");

            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            BehaviorGraphNode blockedNetNode = viewModel.Inspector.GraphModel.Nodes.First(
                static n => n.Kind == BehaviorGraphNodeKind.Network && n.Payload is TelemetryNetworkEvent { IsBlocked: true });
            viewModel.Inspector.SelectGraphNode(blockedNetNode);
            PumpUi(window);
            AssertStatusIconVisuals(inspectorDrawerIcon, IconKind.Globe, StatusIconState.Error, false, true, 15, false);
            CaptureIfRequested(window, screenshotDir, "status-icon-inspector-error-light.png");

            BehaviorGraphNode createdFileNode = viewModel.Inspector.GraphModel.Nodes.First(
                static n => n.Kind == BehaviorGraphNodeKind.File
                    && n.Payload is TelemetryFileEvent f
                    && !string.Equals(f.Action, "Deleted", StringComparison.OrdinalIgnoreCase));
            viewModel.Inspector.SelectGraphNode(createdFileNode);
            PumpUi(window);
            AssertStatusIconVisuals(inspectorDrawerIcon, IconKind.File, StatusIconState.Neutral, false, false, 17, false);
        }
        finally
        {
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task InlineRenameSandboxesTemplatesAndBaseImagesHoverEditCommitSyncAndVisualCapture()
    {
        SandvisorStateDocument seedState = CreateSeedState("en-US");
        List<RunningSandboxInfo> seedRunning = CreateSeedRunning();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        const string tempSandboxId = "ephemeral-inline-01";
        seedRunning.Insert(
            0,
            new RunningSandboxInfo(
                SandboxId: tempSandboxId,
                ComputeSystemId: "vm-ephemeral-inline-01",
                Name: "installer.exe",
                LifecycleMode: LifecycleMode.Ephemeral,
                State: SandboxInstanceState.Running,
                ActiveWindowCount: 1,
                ActiveProcessCount: 2,
                LocalRdpTunnelPort: 54099,
                BorderAccentHex: "#0066CC",
                GuestUsername: SandvisorConstants.DefaultGuestUsername,
                ProtectedPasswordBase64: null,
                StartedAtUtc: now,
                TemplateId: CleanTemplateId,
                HasPlan9Device: true));

        var backend = new RecordingBackendClient(seedState, seedRunning);
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

            // =========================================================================
            // 1. SandboxesView Detail Header: Hover -> Instant Leave -> Edit -> Validate -> Commit
            // =========================================================================
            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectSandboxById(ReviewSandboxId);
            PumpUi(window);

            SandboxesView sandboxesView = FindSingleDescendant<SandboxesView>(window);
            InlineEditableTitle? sbTitle = sandboxesView.FindControl<InlineEditableTitle>("SelectedSandboxHeaderTitle");
            Assert.NotNull(sbTitle);
            Assert.True(sbTitle.IsEditable);
            Assert.False(sbTitle.IsEditing);

            Border? displayChrome = sbTitle.GetVisualDescendants().OfType<Border>().FirstOrDefault(b => b.Name == "PART_DisplayChrome");
            SvgIcon? editCue = sbTitle.GetVisualDescendants().OfType<SvgIcon>().FirstOrDefault(i => i.Name == "PART_EditCueIcon");
            Button? confirmBtn = sbTitle.GetVisualDescendants().OfType<Button>().FirstOrDefault(b => b.Name == "PART_ConfirmButton");
            Assert.NotNull(displayChrome);
            Assert.NotNull(editCue);
            Assert.NotNull(confirmBtn);

            // Variant B without cancel X button: strictly one Button inside InlineEditableTitle template.
            Assert.Single(sbTitle.GetVisualDescendants().OfType<Button>());
            Assert.False(editCue.IsVisible);

            // Hover enters display chrome -> frame + edit cue appear immediately.
            Point? chromeCenter = displayChrome.TranslatePoint(
                new Point(displayChrome.Bounds.Width / 2.0, displayChrome.Bounds.Height / 2.0),
                window);
            Assert.NotNull(chromeCenter);
            window.MouseMove(chromeCenter.Value);
            PumpUi(window);
            Assert.True(editCue.IsVisible);
            Assert.Contains(":display-hover", sbTitle.Classes);

            CaptureIfRequested(window, captureDir, "inline-rename-sandbox-hover-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "inline-rename-sandbox-hover-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            PumpUi(window);

            // Pointer moves away -> frame + cue vanish immediately.
            window.MouseMove(new Point(4, 4));
            PumpUi(window);
            Assert.False(editCue.IsVisible);
            Assert.DoesNotContain(":display-hover", sbTitle.Classes);

            // Click enters edit mode; empty input sets :error without firing IPC; Escape cancels cleanly.
            Assert.True(sbTitle.BeginEdit());
            PumpUi(window);
            Assert.True(sbTitle.IsEditing);

            sbTitle.EditorText = "   ";
            bool emptyCommit = await sbTitle.CommitEditAsync();
            PumpUi(window);
            Assert.False(emptyCommit);
            Assert.True(sbTitle.IsEditing);
            Assert.Contains(":error", sbTitle.Classes);
            Assert.DoesNotContain(backend.SentRequests, r => r.Command == IpcCommands.RenameSandbox);

            sbTitle.CancelEdit();
            PumpUi(window);
            Assert.False(sbTitle.IsEditing);
            Assert.Equal("7-Zip Review Lab", sbTitle.Text);

            // Re-enter edit mode: verify SelectAll contrast (SelectionForegroundBrush == InkBrush),
            // status label hides while actions stay visible at 1160x700, and 4s polling does NOT clobber EditorText.
            Assert.True(sbTitle.BeginEdit());
            PumpUi(window);

            TextBox? sbEditor = sbTitle.GetVisualDescendants().OfType<TextBox>().FirstOrDefault(tb => tb.Name == "PART_Editor");
            Panel? sbStatusPanel = sandboxesView.FindControl<Panel>("SelectedSandboxHeaderStatusPanel");
            StackPanel? sbHeaderActions = sandboxesView.FindControl<StackPanel>("SelectedSandboxHeaderActions");
            Grid? sbHeaderGrid = sandboxesView.FindControl<Grid>("SelectedSandboxHeaderGrid");
            Assert.NotNull(sbEditor);
            Assert.NotNull(sbStatusPanel);
            Assert.NotNull(sbHeaderActions);
            Assert.NotNull(sbHeaderGrid);
            Assert.False(sbStatusPanel.IsVisible);
            Assert.True(sbHeaderActions.IsVisible);
            Assert.Equal(
                Assert.IsType<SolidColorBrush>(sbEditor.Foreground).Color,
                Assert.IsType<SolidColorBrush>(sbEditor.SelectionForegroundBrush).Color);
            CaptureIfRequested(window, captureDir, "inline-rename-sandbox-edit-selected-light.png");

            sbTitle.EditorText = "Finance Audit Sandbox";
            PumpUi(window);
            Assert.Contains(":dirty", sbTitle.Classes);

            CaptureIfRequested(window, captureDir, "inline-rename-sandbox-edit-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "inline-rename-sandbox-edit-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            PumpUi(window);

            await viewModel.RefreshStateAsync();
            PumpUi(window);
            Assert.True(sbTitle.IsEditing);
            Assert.Equal("Finance Audit Sandbox", sbTitle.EditorText);

            // Compact 820x560 edit-mode visual check (actions temporarily step aside, zero clipping on editor + confirm button).
            window.Width = 820;
            window.Height = 560;
            PumpUi(window);
            Assert.False(sbStatusPanel.IsVisible);
            Assert.False(sbHeaderActions.IsVisible);
            Border? sbInputChrome = sbTitle.GetVisualDescendants().OfType<Border>().FirstOrDefault(b => b.Name == "PART_InputChrome");
            Button? sbConfirmBtn = sbTitle.GetVisualDescendants().OfType<Button>().FirstOrDefault(b => b.Name == "PART_ConfirmButton");
            Assert.NotNull(sbInputChrome);
            Assert.NotNull(sbConfirmBtn);
            Assert.True(sbInputChrome.Bounds.Width >= 120.0, $"Expected unclipped compact edit box width >= 120, got {sbInputChrome.Bounds.Width:F1}");
            Point? confirmRight = sbConfirmBtn.TranslatePoint(new Point(sbConfirmBtn.Bounds.Width, 0), sbHeaderGrid);
            Assert.NotNull(confirmRight);
            Assert.True(
                confirmRight.Value.X <= sbHeaderGrid.Bounds.Width + 0.5,
                $"Confirm button clipped past compact header grid ({confirmRight.Value.X:F1} > {sbHeaderGrid.Bounds.Width:F1}).");
            CaptureIfRequested(window, captureDir, "inline-rename-compact-820-edit-light.png", minWidth: 820, minHeight: 560);
            window.Width = 1160;
            window.Height = 700;
            PumpUi(window);
            Assert.True(sbHeaderActions.IsVisible);

            // Commit persistent running sandbox rename -> propagates to Detail, Left Rail, Home, Inspector, and RAIL border!
            bool sbCommitted = await sbTitle.CommitEditAsync();
            PumpUi(window);
            Assert.True(sbCommitted);
            Assert.False(sbTitle.IsEditing);
            Assert.True(sbStatusPanel.IsVisible);
            Assert.True(sbHeaderActions.IsVisible);
            Assert.Equal("Finance Audit Sandbox", sbTitle.Text);
            Assert.Equal("Finance Audit Sandbox", viewModel.Sandboxes.SelectedSandboxItem!.Name);
            Assert.Contains(viewModel.HomeSandboxes, r => r.SandboxId == ReviewSandboxId && r.Name == "Finance Audit Sandbox");
            Assert.Contains(viewModel.ExistingSandboxes, r => r.Id == ReviewSandboxId && r.Name == "Finance Audit Sandbox");
            Assert.Contains(viewModel.Inspector.Sandboxes, r => r.SandboxId == ReviewSandboxId && r.Name == "Finance Audit Sandbox");
            Assert.Contains(rail.BorderColorUpdates, u => u.SandboxId == ReviewSandboxId && u.Label == "Finance Audit Sandbox");

            // =========================================================================
            // 2. Temporary Running Ephemeral Sandbox Rename
            // =========================================================================
            viewModel.Sandboxes.SelectSandboxById(tempSandboxId);
            PumpUi(window);
            Assert.True(viewModel.Sandboxes.IsSelectedSandboxTemporary);
            Assert.True(viewModel.Sandboxes.CanRenameSelected);
            Assert.True(sbTitle.IsEditable);

            Assert.True(sbTitle.BeginEdit());
            sbTitle.EditorText = "Installer Quick Check";
            bool tempCommitted = await sbTitle.CommitEditAsync();
            PumpUi(window);
            Assert.True(tempCommitted);
            Assert.Equal("Installer Quick Check", viewModel.Sandboxes.SelectedSandboxItem!.Name);
            Assert.Contains(viewModel.HomeSandboxes, r => r.SandboxId == tempSandboxId && r.Name == "Installer Quick Check");
            Assert.Contains(rail.BorderColorUpdates, u => u.SandboxId == tempSandboxId && u.Label == "Installer Quick Check");

            // =========================================================================
            // 3. Software Template Inline Rename (even while sealed & used by sandboxes)
            // =========================================================================
            viewModel.NavigateTemplatesCommand.Execute(null);
            PumpUi(window);

            TemplatesView templatesView = FindSingleDescendant<TemplatesView>(window);
            List<InlineEditableTitle> templateTitles = [.. templatesView.GetVisualDescendants().OfType<InlineEditableTitle>()];
            Assert.Equal(2, templateTitles.Count);
            InlineEditableTitle cleanTplTitle = templateTitles[0];
            Assert.True(cleanTplTitle.IsEditable);

            Border? tplDisplay = cleanTplTitle.GetVisualDescendants().OfType<Border>().FirstOrDefault(b => b.Name == "PART_DisplayChrome");
            Assert.NotNull(tplDisplay);
            Point? tplCenter = tplDisplay.TranslatePoint(
                new Point(tplDisplay.Bounds.Width / 2.0, tplDisplay.Bounds.Height / 2.0),
                window);
            Assert.NotNull(tplCenter);
            viewModel.Notifications.Clear();
            window.MouseMove(tplCenter.Value);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "inline-rename-template-hover-light.png");

            Assert.True(cleanTplTitle.BeginEdit());
            cleanTplTitle.EditorText = "Clean Office Base";
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "inline-rename-template-edit-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "inline-rename-template-edit-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            PumpUi(window);

            bool tplCommitted = await cleanTplTitle.CommitEditAsync();
            PumpUi(window);
            Assert.True(tplCommitted);
            Assert.Equal("Clean Office Base", cleanTplTitle.Text);
            Assert.Contains(viewModel.TemplateOptions, o => o.TemplateId == CleanTemplateId && o.DisplayName == "Clean Office Base");
            Assert.Contains(viewModel.Settings.TemplateOptions, o => o.TemplateId == CleanTemplateId && o.DisplayName == "Clean Office Base");
            Assert.Contains(viewModel.Sandboxes.TemplateOptions, o => o.TemplateId == CleanTemplateId && o.DisplayName == "Clean Office Base");

            // ReconcileInPlace updates Name + software count/tooltip in place and converges cleanly.
            TemplateOptionItem existingOpt = Assert.Single(viewModel.TemplateOptions, o => o.TemplateId == CleanTemplateId);
            List<TemplateOptionItem> updatedDesired =
            [
                .. viewModel.TemplateOptions.Select(o => o.TemplateId == CleanTemplateId
                    ? new TemplateOptionItem(o.TemplateId, "Clean Office Base", installedSoftwareCount: 3, softwareSummaryTooltip: "VS Code, Git, 7-Zip")
                    : new TemplateOptionItem(o.TemplateId, o.Name, o.InstalledSoftwareCount, o.SoftwareSummaryTooltip)),
            ];
            Assert.True(TemplateOptionItem.ReconcileInPlace(viewModel.TemplateOptions, updatedDesired));
            Assert.Same(existingOpt, Assert.Single(viewModel.TemplateOptions, o => o.TemplateId == CleanTemplateId));
            Assert.Equal(3, existingOpt.InstalledSoftwareCount);
            Assert.Equal("VS Code, Git, 7-Zip", existingOpt.TooltipText);
            Assert.False(TemplateOptionItem.ReconcileInPlace(viewModel.TemplateOptions, updatedDesired));

            // Busy template disables inline rename cleanly.
            TemplateItemViewModel cleanTplVm = Assert.Single(viewModel.Library.Templates, t => t.Id == CleanTemplateId);
            cleanTplVm.BusyAction = TemplateBusyAction.Cloning;
            PumpUi(window);
            Assert.False(cleanTplTitle.IsEditable);
            Assert.False(cleanTplTitle.BeginEdit());
            cleanTplVm.BusyAction = TemplateBusyAction.None;
            PumpUi(window);

            // =========================================================================
            // 4. Base OS Image Inline Rename -> Live Propagation to Templates Subtitles
            // =========================================================================
            viewModel.NavigateBaseImagesCommand.Execute(null);
            PumpUi(window);

            BaseImagesView baseImagesView = FindSingleDescendant<BaseImagesView>(window);
            InlineEditableTitle imgTitle = Assert.Single(baseImagesView.GetVisualDescendants().OfType<InlineEditableTitle>());
            Assert.True(imgTitle.IsEditable);

            viewModel.Notifications.Clear();
            Assert.True(imgTitle.BeginEdit());
            imgTitle.EditorText = "Windows 11 24H2 Corporate";
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "inline-rename-baseimage-edit-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "inline-rename-baseimage-edit-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            PumpUi(window);

            bool imgCommitted = await imgTitle.CommitEditAsync();
            PumpUi(window);
            Assert.True(imgCommitted);
            Assert.Equal("Windows 11 24H2 Corporate", imgTitle.Text);
            Assert.Equal("Windows 11 24H2 Corporate", cleanTplVm.BaseImageName);
            Assert.Equal("Windows 11 24H2 Corporate", cleanTplVm.SubtitleText);
            Assert.Contains(viewModel.Library.CompatibleBaseImages, b => b.Id == "base-win11" && b.Name == "Windows 11 24H2 Corporate");

            // =========================================================================
            // 5. Race & Lifecycle Regressions: Stale 4s Poll + Auto-Save, Entity Switch Mid-Save,
            //    Faulted CommitTask, and Dispose During In-Flight Rename
            // =========================================================================
            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectSandboxById(ReviewSandboxId);
            PumpUi(window);

            // 5a. Stale 4s poll while debounced auto-save is pending must NOT revert a committed rename.
            SandvisorStateDocument staleSnapshotBeforeRename = backend.CurrentState;
            viewModel.Sandboxes.AutoSaveDebounceDelayMs = 60;
            viewModel.Sandboxes.EditProcessorCount = 6;
            bool secondRename = await viewModel.Sandboxes.RenameSelectedSandboxAsync("Audit Final");
            Assert.True(secondRename);
            viewModel.Sandboxes.UpdateFromState(staleSnapshotBeforeRename, backend.RunningSandboxes, []);
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            IpcRequest lastSaveSandbox = backend.SentRequests.Last(r => r.Command == IpcCommands.SaveSandbox);
            Assert.NotNull(lastSaveSandbox.Profile);
            Assert.Equal("Audit Final", lastSaveSandbox.Profile.Name);

            // 5b. InlineEditableTitle: EntityKey change mid-save immediately resets edit/saving state,
            //     late completion does not clobber the new entity, and faulted CommitTask reverts cleanly.
            var midSaveTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var standaloneTitle = new InlineEditableTitle
            {
                EntityKey = "sbx-a",
                Text = "Alpha",
                IsEditable = true,
            };
            standaloneTitle.RenameRequested += (_, args) => args.CommitTask = midSaveTcs.Task;
            window.Content = standaloneTitle;
            PumpUi(window);

            Assert.True(standaloneTitle.BeginEdit());
            standaloneTitle.EditorText = "Alpha Renamed";
            Task<bool> inFlightCommit = standaloneTitle.CommitEditAsync();
            PumpUi(window);
            Assert.True(standaloneTitle.IsSaving);
            Assert.True(standaloneTitle.IsEditing);

            standaloneTitle.EntityKey = "sbx-b";
            standaloneTitle.Text = "Beta";
            PumpUi(window);
            Assert.False(standaloneTitle.IsSaving);
            Assert.False(standaloneTitle.IsEditing);

            Assert.True(standaloneTitle.BeginEdit());
            standaloneTitle.EditorText = "Beta Draft";
            midSaveTcs.SetResult(true);
            Assert.True(await inFlightCommit);
            PumpUi(window);
            Assert.True(standaloneTitle.IsEditing);
            Assert.Equal("Beta Draft", standaloneTitle.EditorText);

            var faultTitle = new InlineEditableTitle
            {
                EntityKey = "sbx-fault",
                Text = "Stable Name",
                IsEditable = true,
            };
            faultTitle.RenameRequested += (_, args) =>
                args.CommitTask = Task.FromException<bool>(new InvalidOperationException("Simulated pipe disconnect"));
            window.Content = faultTitle;
            PumpUi(window);
            Assert.True(faultTitle.BeginEdit());
            faultTitle.EditorText = "Will Fail";
            Assert.False(await faultTitle.CommitEditAsync());
            PumpUi(window);
            Assert.False(faultTitle.IsEditing);
            Assert.False(faultTitle.IsSaving);
            Assert.Equal("Stable Name", faultTitle.Text);

            // 5c. Disposing SandboxesViewModel while RenameSelectedSandboxAsync is in flight must not throw ObjectDisposedException.
            var disposeGate = new TaskCompletionSource<IpcResponse?>(TaskCreationOptions.RunContinuationsAsynchronously);
            var gatedBackend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.EnglishLanguageCode))
            {
                CustomHandler = (req, _) => req.Command == IpcCommands.RenameSandbox
                    ? disposeGate.Task
                    : Task.FromResult<IpcResponse?>(null),
            };
            using var gatedRail = new RecordingRailSessionController();
            var disposableVm = new MainViewModel(gatedBackend, gatedRail);
            await disposableVm.RefreshStateAsync();
            disposableVm.Sandboxes.SelectSandboxById(ReviewSandboxId);
            Task<bool> renameDuringDispose = disposableVm.Sandboxes.RenameSelectedSandboxAsync("Disposed Mid-Flight");
            disposableVm.Dispose();
            disposeGate.SetResult(new IpcResponse("r-dispose", Success: true));
            bool disposeResult = await renameDuringDispose;
            Assert.True(disposeResult);
        }
        finally
        {
            window.Close();
        }
    }

    private static SandvisorStateDocument CreateSeedState(string uiLanguage)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;

        var baseImage = new BaseImageRecord(
            Id: "base-win11",
            Name: "Windows 11 Pro (26300)",
            EditionName: "Windows 11 Pro",
            VhdxPath: @"C:\ProgramData\Sandvisor\base-images\base-win11.vhdx",
            VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
            FileSizeBytes: 15L * 1024 * 1024 * 1024,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: now,
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);

        var cleanTemplate = new SoftwareTemplateRecord(
            Id: CleanTemplateId,
            Name: "Clean System",
            Description: "Clean Windows 11 Pro base layer",
            BaseImageId: baseImage.Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-clean-system.vhdx",
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        var devTemplate = new SoftwareTemplateRecord(
            Id: DevTemplateId,
            Name: "Dev Toolchain",
            Description: "Sealed developer tools template",
            BaseImageId: baseImage.Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-dev-tools.vhdx",
            InstalledSoftware: ["Visual Studio Code", "Git"],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        var reviewSandbox = new SandboxProfile(
            Id: ReviewSandboxId,
            Name: "7-Zip Review Lab",
            TemplateId: cleanTemplate.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: @"C:\ProgramData\Sandvisor\sandboxes\sbx-review-lab\active.vhdx",
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(ProcessorCount: 4, MemoryLimitMb: 4096),
            Gpu: new GpuSettings(GpuMode.Default),
            Network: new NetworkProfileConfig(
                NetworkIsolationMode.InternetOnly,
                WhitelistRules:
                [
                    new NetworkWhitelistRule("wl-proxy", "Local Proxy", "192.168.1.10/32", "TCP", "7890"),
                ]),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders:
            [
                new SharedFolderRule("sf-1", @"C:\Samples\Incoming", @"C:\Shared\Samples", ReadOnly: true),
            ],
            Snapshots:
            [
                new SnapshotRecord("snap-1", "After 7-Zip 24.09 install", @"C:\ProgramData\Sandvisor\snap-1.vhdx", now),
            ],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: true,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);

        var triageSandbox = new SandboxProfile(
            Id: TriageSandboxId,
            Name: "Malware Triage",
            TemplateId: cleanTemplate.Id,
            LifecycleMode: LifecycleMode.Ephemeral,
            ActiveVhdxPath: @"C:\ProgramData\Sandvisor\sandboxes\sbx-malware-triage\active.vhdx",
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(ProcessorCount: 2, MemoryLimitMb: 2048),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(Clipboard: ClipboardMode.Disabled),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0F766E",
            PinnedOnHome: true,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);

        var devSandbox = new SandboxProfile(
            Id: DevSandboxId,
            Name: "Dev Workspace",
            TemplateId: devTemplate.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: @"C:\ProgramData\Sandvisor\sandboxes\sbx-dev-workspace\active.vhdx",
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(ProcessorCount: 4, MemoryLimitMb: 4096),
            Gpu: new GpuSettings(GpuMode.Default),
            Network: new NetworkProfileConfig(NetworkIsolationMode.StandardNat),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#4338CA",
            PinnedOnHome: true,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);

        var settings = new SandvisorGlobalSettings(
            DataRootPath: SandvisorConstants.DefaultDataRoot,
            EnableWarmStandby: true,
            DefaultTemplateId: cleanTemplate.Id,
            UiLanguage: uiLanguage,
            UiTheme: "light");

        // Seed a realistic 3rd editable template with installed apps & real extracted icon PNGs for Software Store UI verification.
        return new SandvisorStateDocument(
            SchemaVersion: 1,
            Settings: settings,
            BaseImages: [baseImage],
            Templates: [cleanTemplate, devTemplate],
            Sandboxes: [reviewSandbox, triageSandbox, devSandbox]);
    }

    [AvaloniaFact]
    public async Task TemplateSoftwareStoreModalEnforcesFixedHeightHeaderAndRendersAllStatesInLightAndDark()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        DateTimeOffset now = DateTimeOffset.UtcNow;
        byte[] samplePng = Convert.FromBase64String(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==");
        string samplePngBase64 = Convert.ToBase64String(samplePng);

        SandvisorStateDocument baseSeed = CreateSeedState("zh-CN");
        var editableTemplate = new SoftwareTemplateRecord(
            Id: "tpl-store-edit",
            Name: "通用开发模板",
            Description: "Editable template with pre-installed software",
            BaseImageId: baseSeed.BaseImages[0].Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-store-edit.vhdx",
            InstalledSoftware: ["Google Chrome", "VS Code", "Git", "7-Zip", "内部测试客户端"],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion,
            SoftwareInventory:
            [
                new TemplateSoftwareEntry("Google Chrome", "Google.Chrome", "134.0.1", "Google LLC", "browser", TemplateSoftwareSource.Store, IconKey: "google-chrome"),
                new TemplateSoftwareEntry("VS Code", "Microsoft.VisualStudioCode", "1.98.0", "Microsoft", "dev", TemplateSoftwareSource.Store, IconKey: "vscode"),
                new TemplateSoftwareEntry("Git", "Git.Git", "2.48.0", "Git", "dev", TemplateSoftwareSource.Store, IconKey: "git"),
                new TemplateSoftwareEntry("7-Zip", "7zip.7zip", "24.09", "Igor Pavlov", "util", TemplateSoftwareSource.Store, IconKey: "7zip"),
                new TemplateSoftwareEntry("内部测试客户端", null, "2.3.1", "Internal Corp", null, TemplateSoftwareSource.Manual, IconKey: "guest-internal1", NeedsLightBackdrop: true),
                new TemplateSoftwareEntry("Microsoft Edge", "Microsoft.Edge", "135.0.0", "Microsoft", "builtin", TemplateSoftwareSource.Manual),
            ],
            SoftwareInventoryScannedAtUtc: now);

        // Give devTemplate (which has dependent sandbox devSandbox -> read-only!) an inventory too.
        SoftwareTemplateRecord readOnlyDevTemplate = baseSeed.Templates[1] with
        {
            SoftwareInventory =
            [
                new TemplateSoftwareEntry("VS Code", "Microsoft.VisualStudioCode", "1.98.0", "Microsoft", "dev", TemplateSoftwareSource.Store, IconKey: "vscode"),
                new TemplateSoftwareEntry("Python 3.12", "Python.Python.3.12", "3.12.7", "Python", "dev", TemplateSoftwareSource.Store, IconKey: "python"),
            ],
            SoftwareInventoryScannedAtUtc = now,
        };

        SandvisorStateDocument state = baseSeed with
        {
            Templates = [baseSeed.Templates[0], readOnlyDevTemplate, editableTemplate],
        };

        var backend = new RecordingBackendClient(state, CreateSeedRunning())
        {
            CustomHandler = (req, _) =>
            {
                if (string.Equals(req.Command, IpcCommands.GetTemplateSoftwareIcons, StringComparison.OrdinalIgnoreCase))
                {
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        req.RequestId,
                        Success: true,
                        TemplateSoftwareIcons: new TemplateSoftwareIconsResponse(
                            req.TemplateId ?? string.Empty,
                            [
                                new TemplateSoftwareIconEntry("guest-internal1", samplePngBase64, NeedsLightBackdrop: true),
                                new TemplateSoftwareIconEntry("google-chrome", samplePngBase64, NeedsLightBackdrop: false),
                            ])));
                }

                return Task.FromResult<IpcResponse?>(null);
            },
        };

        string isolatedCacheDir = Path.Combine(Path.GetTempPath(), $"SandvisorUiCatalogTest_{Guid.NewGuid():N}");
        Directory.CreateDirectory(isolatedCacheDir);
        using var isolatedIndex = new WingetIndexReader(
            cacheDirectory: Path.Combine(isolatedCacheDir, "winget-index"),
            requireMicrosoftSignature: false);
        var isolatedFeed = new CatalogFeedClient(cacheDirectory: Path.Combine(isolatedCacheDir, "store-catalog"));
        using var isolatedCatalog = new SoftwareCatalogService(
            backend,
            isolatedFeed,
            isolatedIndex,
            disableNetworkForTesting: true);

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail, softwareCatalog: isolatedCatalog);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false)
        {
            Width = 1160,
            Height = 700,
        };

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            viewModel.CurrentSection = NavigationSection.Templates;
            PumpUi(window);

            // 1. Verify TemplatesView micro-icon strip & CreateTemplate checkbox default UNCHECKED!
            TemplateItemViewModel editRow = Assert.Single(viewModel.Library.Templates, t => t.Id == editableTemplate.Id);
            Assert.True(editRow.HasSoftwarePreviewIcons);
            Assert.Equal(4, editRow.SoftwarePreviewIcons.Count);
            Assert.True(editRow.HasSoftwareOverflow);
            Assert.Equal("+1", editRow.SoftwareOverflowText);
            Assert.True(editRow.CanOpenSoftwareModal);

            CaptureIfRequested(window, captureDir, "templates-with-micro-icons-light.png");

            viewModel.Library.ToggleCreateTemplatePanelCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.Library.OpenStoreAfterCreateTemplate);
            CaptureIfRequested(window, captureDir, "create-template-modal-unchecked-light.png");
            viewModel.Library.CloseCreateTemplatePanelCommand.Execute(null);
            PumpUi(window);

            // 2. Open Software Store modal on editable template & assert STRICT FIXED HEIGHT & HEADER across ALL modes!
            viewModel.OpenTemplateSoftwareModal(editableTemplate.Id, preferInventoryTab: false);
            PumpUi(window);

            Assert.True(viewModel.IsTemplateSoftwareModalOpen);
            Assert.Equal(TemplateSoftwareModalMode.Store, viewModel.TemplateSoftwareModal.Mode);

            Border modalCard = window.GetVisualDescendants().OfType<Border>().Single(b => b.Name == "TemplateSoftwareModalCard");
            Border modalHeader = window.GetVisualDescendants().OfType<Border>().Single(b => b.Name == "TemplateSoftwareModalHeader");
            Border modalFooter = window.GetVisualDescendants().OfType<Border>().Single(b => b.Name == "TemplateSoftwareModalFooter");
            Border selectionDock = window.GetVisualDescendants().OfType<Border>().Single(b => b.Name == "StoreSelectionDock");

            double storeCardHeight = modalCard.Bounds.Height;
            double storeHeaderHeight = modalHeader.Bounds.Height;

            Assert.InRange(storeHeaderHeight, 55.5, 56.5);
            Assert.InRange(storeCardHeight, 659.0, 661.0); // MaxHeight=660 strictly filled at 1160x700!

            // Variant C: zero redundant disabled footer or floating dock when browsing with 0 selected.
            Assert.False(modalFooter.IsVisible);
            Assert.False(selectionDock.IsVisible);
            Assert.False(viewModel.TemplateSoftwareModal.ShowModalFooter);
            Assert.False(viewModel.TemplateSoftwareModal.ShowSelectionDock);

            // Verify Tier 3 -> Tier 1 fallback on Store tab: Google Chrome is installed in this template and has
            // a guest-extracted icon even with remote catalog network disabled.
            StoreAppCardViewModel chromeCard = Assert.Single(viewModel.TemplateSoftwareModal.FilteredCuratedApps, c => c.WingetId == "Google.Chrome");
            Assert.True(chromeCard.IsInstalled);
            Assert.True(chromeCard.ShowInstalledCheck);
            Assert.False(chromeCard.ShowInstallAction);
            Assert.Equal("134.0.1", chromeCard.VersionText);
            Assert.NotNull(chromeCard.IconBitmap);

            // Capture idle Store state (0 selected -> clean full-height browsing canvas, zero floating dock).
            viewModel.TemplateSoftwareModal.SetAvailableUpdateForTesting("Microsoft.VisualStudioCode", "1.99.2");
            StoreAppCardViewModel vscodeCard = Assert.Single(viewModel.TemplateSoftwareModal.FilteredCuratedApps, c => c.WingetId == "Microsoft.VisualStudioCode");
            Assert.True(vscodeCard.ShowUpdateAction);
            Assert.False(vscodeCard.ShowInstalledCheck);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "software-store-modal-store-idle-light.png");

            // Select two curated apps via single Install button -> adaptive floating dock appears with micro-icon previews.
            viewModel.TemplateSoftwareModal.ToggleStoreCardSelectionCommand.Execute(viewModel.TemplateSoftwareModal.FilteredCuratedApps[1]);
            viewModel.TemplateSoftwareModal.ToggleStoreCardSelectionCommand.Execute(viewModel.TemplateSoftwareModal.FilteredCuratedApps[2]);
            PumpUi(window);
            Assert.True(selectionDock.IsVisible);
            Assert.False(modalFooter.IsVisible);
            Assert.Equal(2, viewModel.TemplateSoftwareModal.SelectedPreviewIcons.Count);
            CaptureIfRequested(window, captureDir, "software-store-modal-store-selected-light.png");

            // Community search row rendering: verify both Tier-2/Tier-1 real icon and Lucide Package placeholder states.
            viewModel.TemplateSoftwareModal.SearchQuery = "WinMerge";
            await Task.Delay(350);
            PumpUi(window);
            viewModel.TemplateSoftwareModal.CommunityResults.Add(new CommunityPackageItemViewModel(
                new WingetCommunityPackage("WinMerge.WinMerge", "WinMerge", "2.16.44", "winmerge", "Thingamahoochie"))
            {
                IconBitmap = chromeCard.IconBitmap,
                NeedsLightBackdrop = false,
            });
            viewModel.TemplateSoftwareModal.CommunityResults.Add(new CommunityPackageItemViewModel(
                new WingetCommunityPackage("Acme.UncachedCli", "Acme CLI Tool", "1.4.2", "acme", "Acme Corp")));
            PumpUi(window);
            Assert.True(viewModel.TemplateSoftwareModal.ShowCommunitySection);
            Assert.False(viewModel.TemplateSoftwareModal.ShowStoreEmptyState);
            Assert.True(viewModel.TemplateSoftwareModal.CommunityResults[0].HasIconBitmap);
            Assert.False(viewModel.TemplateSoftwareModal.CommunityResults[0].ShowPackagePlaceholder);
            Assert.False(viewModel.TemplateSoftwareModal.CommunityResults[1].HasIconBitmap);
            Assert.True(viewModel.TemplateSoftwareModal.CommunityResults[1].ShowPackagePlaceholder);
            CaptureIfRequested(window, captureDir, "software-store-modal-community-search-light.png");
            viewModel.TemplateSoftwareModal.CommunityResults.Clear();
            viewModel.TemplateSoftwareModal.SearchQuery = string.Empty;
            PumpUi(window);

            // Direct WinGet ID selection toggles cleanly without flipping ShowStoreEmptyState.
            viewModel.TemplateSoftwareModal.SearchQuery = "Contoso.UnindexedTool";
            PumpUi(window);
            Assert.True(viewModel.TemplateSoftwareModal.CanDirectInstallWingetId);
            Assert.True(viewModel.TemplateSoftwareModal.ShowDirectWingetInstallAction);
            Assert.False(viewModel.TemplateSoftwareModal.ShowStoreEmptyState);
            viewModel.TemplateSoftwareModal.ToggleDirectWingetIdCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.TemplateSoftwareModal.CanDirectInstallWingetId);
            Assert.True(viewModel.TemplateSoftwareModal.ShowDirectWingetSelectedAction);
            Assert.False(viewModel.TemplateSoftwareModal.ShowStoreEmptyState);
            viewModel.TemplateSoftwareModal.ToggleDirectWingetIdCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.TemplateSoftwareModal.ShowDirectWingetInstallAction);
            Assert.False(viewModel.TemplateSoftwareModal.ShowStoreEmptyState);
            viewModel.TemplateSoftwareModal.SearchQuery = string.Empty;
            PumpUi(window);

            // Empty search state must keep IDENTICAL modal outer height and header height!
            viewModel.TemplateSoftwareModal.SearchQuery = "zzzz-nonexistent-package-xyz";
            PumpUi(window);
            Assert.True(Math.Abs(modalCard.Bounds.Height - storeCardHeight) < 0.5, $"Empty search changed modal height: {modalCard.Bounds.Height} vs {storeCardHeight}");
            Assert.True(Math.Abs(modalHeader.Bounds.Height - 56.0) < 0.5);
            viewModel.TemplateSoftwareModal.SearchQuery = string.Empty;
            PumpUi(window);

            // Switch to Inventory tab -> sealed editable template hides redundant empty footer while keeping exact modal height!
            viewModel.TemplateSoftwareModal.SelectInventoryTabCommand.Execute(null);
            PumpUi(window);
            Assert.True(Math.Abs(modalCard.Bounds.Height - storeCardHeight) < 0.5, $"Inventory tab changed modal height: {modalCard.Bounds.Height} vs {storeCardHeight}");
            Assert.True(Math.Abs(modalHeader.Bounds.Height - 56.0) < 0.5);
            Assert.False(modalFooter.IsVisible);
            Assert.True(viewModel.TemplateSoftwareModal.HasUpdatableApps);
            viewModel.TemplateSoftwareModal.SetInventoryFilterManualCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.TemplateSoftwareModal.HasUpdatableApps);
            viewModel.TemplateSoftwareModal.SetInventoryFilterAllCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "software-store-modal-inventory-light.png");

            // Switch to Queue mode -> assert IDENTICAL modal height, 56px footer, and zero redundant queued/default-install copy!
            var runningJob = new TemplateSoftwareJobState(
                OperationId: "swjob-ui-test",
                TemplateId: editableTemplate.Id,
                TemplateName: editableTemplate.Name,
                Phase: TemplateSoftwareJobPhase.RunningQueue,
                IsRunning: true,
                IsCompleted: false,
                AutoSeal: true,
                OpenRdpAfter: false,
                PendingReboot: false,
                WinGetReady: true,
                Items:
                [
                    new TemplateSoftwareJobItemState("Mozilla.Firefox", "Firefox", TemplateSoftwareOperationKind.Install, TemplateSoftwareJobItemStatus.Succeeded, 100, InstalledVersion: "136.0.2", Detail: "已完成", IconKey: "firefox"),
                    new TemplateSoftwareJobItemState("Microsoft.VisualStudioCode", "VS Code", TemplateSoftwareOperationKind.Upgrade, TemplateSoftwareJobItemStatus.Installing, 45, Detail: "正在下载并安装", IconKey: "vscode"),
                    new TemplateSoftwareJobItemState("Python.Python.3.12", "Python 3.12", TemplateSoftwareOperationKind.Install, TemplateSoftwareJobItemStatus.Queued, 0, Detail: "等待安装", IconKey: "python"),
                    new TemplateSoftwareJobItemState("WiresharkFoundation.Wireshark", "Wireshark", TemplateSoftwareOperationKind.Install, TemplateSoftwareJobItemStatus.Failed, 0, Detail: "Npcap 驱动需要手动确认", IconKey: "wireshark"),
                ],
                LogTail: "[WinGet] Ready (v1.10.340)\n[Firefox] Installed successfully.");
            viewModel.TemplateSoftwareModal.ApplyJobStateForTesting(runningJob, switchToQueueIfRunning: true);
            PumpUi(window);
            Assert.Equal(TemplateSoftwareModalMode.Queue, viewModel.TemplateSoftwareModal.Mode);
            Assert.True(modalFooter.IsVisible);
            Assert.InRange(modalFooter.Bounds.Height, 55.5, 56.5);
            Assert.True(Math.Abs(modalCard.Bounds.Height - storeCardHeight) < 0.5, $"Queue mode changed modal height: {modalCard.Bounds.Height} vs {storeCardHeight}");
            Assert.True(Math.Abs(modalHeader.Bounds.Height - 56.0) < 0.5);
            Assert.False(viewModel.TemplateSoftwareModal.QueueItems[0].ShowKindLabel);
            Assert.Equal("136.0.2", viewModel.TemplateSoftwareModal.QueueItems[0].DisplayDetailText);
            Assert.True(viewModel.TemplateSoftwareModal.QueueItems[1].ShowKindLabel);
            Assert.False(viewModel.TemplateSoftwareModal.QueueItems[2].ShowDetailText);
            CaptureIfRequested(window, captureDir, "software-store-modal-queue-light.png");

            // Returning to Store while a job is active shows View Progress, hides Editor Desktop, and clears selection on queued cards.
            viewModel.TemplateSoftwareModal.OpenStoreToAppendMoreCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.TemplateSoftwareModal.ShowReturnToQueueButton);
            Assert.False(viewModel.TemplateSoftwareModal.CanOpenEditorDesktop);
            StoreAppCardViewModel queuedPythonCard = Assert.Single(viewModel.TemplateSoftwareModal.FilteredCuratedApps, c => c.WingetId == "Python.Python.3.12");
            Assert.True(queuedPythonCard.IsQueuedInActiveJob);
            Assert.False(queuedPythonCard.IsSelected);

            // SyncFromState with a newly installed community/direct ID prunes it from selection dock & updates CommunityResults;
            // SyncFromState when active job clears resets IsQueuedInActiveJob cleanly.
            viewModel.TemplateSoftwareModal.ClearSelectionCommand.Execute(null);
            viewModel.TemplateSoftwareModal.SearchQuery = "Contoso.JustInstalled";
            PumpUi(window);
            viewModel.TemplateSoftwareModal.ToggleDirectWingetIdCommand.Execute(null);
            Assert.True(viewModel.TemplateSoftwareModal.HasSelection);
            SoftwareTemplateRecord updatedEditable = editableTemplate with
            {
                SoftwareInventory =
                [
                    .. editableTemplate.SoftwareInventory!,
                    new TemplateSoftwareEntry("Contoso Tool", "Contoso.JustInstalled", "1.0.0", "Contoso", null, TemplateSoftwareSource.Store),
                ],
                SoftwareInventoryScannedAtUtc = now.AddSeconds(5),
            };
            viewModel.TemplateSoftwareModal.SyncFromState(
                state with { Templates = [baseSeed.Templates[0], readOnlyDevTemplate, updatedEditable] },
                runningSandboxes: [],
                latestJob: null);
            PumpUi(window);
            Assert.False(queuedPythonCard.IsQueuedInActiveJob);
            Assert.False(viewModel.TemplateSoftwareModal.HasSelection);
            Assert.Empty(viewModel.TemplateSoftwareModal.SelectedPreviewIcons);
            Assert.False(viewModel.TemplateSoftwareModal.CanDirectInstallWingetId);
            viewModel.TemplateSoftwareModal.SearchQuery = string.Empty;
            viewModel.TemplateSoftwareModal.SyncFromState(state, runningSandboxes: [], latestJob: null);
            viewModel.TemplateSoftwareModal.ApplyJobStateForTesting(runningJob, switchToQueueIfRunning: true);
            PumpUi(window);

            // Switch to Finished mode -> header center MUST be empty (zero duplicate FinishedTitle) and subtitle omits zero counts across locales!
            var finishedJob = runningJob with
            {
                Phase = TemplateSoftwareJobPhase.Completed,
                IsRunning = false,
                IsCompleted = true,
                AutoSealed = true,
                Items =
                [
                    runningJob.Items[0],
                    runningJob.Items[1] with { Status = TemplateSoftwareJobItemStatus.Succeeded, PercentComplete = 100, InstalledVersion = "1.99.2", Detail = "已完成" },
                    runningJob.Items[2] with { Status = TemplateSoftwareJobItemStatus.Succeeded, PercentComplete = 100, InstalledVersion = "3.12.10", Detail = "已完成" },
                ],
            };
            viewModel.TemplateSoftwareModal.ApplyJobStateForTesting(finishedJob, switchToQueueIfRunning: true);
            PumpUi(window);
            Assert.Equal(TemplateSoftwareModalMode.Finished, viewModel.TemplateSoftwareModal.Mode);
            Assert.False(viewModel.TemplateSoftwareModal.ShowHeaderStatusText);
            Assert.True(string.IsNullOrEmpty(viewModel.TemplateSoftwareModal.HeaderStatusText));
            Assert.False(viewModel.TemplateSoftwareModal.ShowFinalizeButtonInInventory);
            Assert.DoesNotContain("0", viewModel.TemplateSoftwareModal.FinishedSubtitle, StringComparison.Ordinal);
            using (SandvisorLocalizer.BeginScope(SandvisorLocalizer.EnglishLanguageCode))
            {
                Assert.Equal(
                    "3 installed or updated. Template finalized and locked.",
                    TemplateSoftwareModalViewModel.FormatFinishedSummary(3, 0, 0, autoSealed: true));
            }

            using (SandvisorLocalizer.BeginScope(SandvisorLocalizer.JapaneseLanguageCode))
            {
                Assert.Equal(
                    "3 件完了。テンプレートは自動的に確定・ロックされました。",
                    TemplateSoftwareModalViewModel.FormatFinishedSummary(3, 0, 0, autoSealed: true));
            }

            Assert.True(modalFooter.IsVisible);
            Assert.True(Math.Abs(modalCard.Bounds.Height - storeCardHeight) < 0.5, $"Finished mode changed modal height: {modalCard.Bounds.Height} vs {storeCardHeight}");
            Assert.True(Math.Abs(modalHeader.Bounds.Height - 56.0) < 0.5);
            CaptureIfRequested(window, captureDir, "software-store-modal-finished-light.png");

            // Switch to Dark Theme & capture Dark Store (idle & selected), Dark Inventory, Dark Queue, Dark Finished, Dark Read-Only, and Dark Templates!
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "software-store-modal-finished-dark.png");

            viewModel.TemplateSoftwareModal.SelectStoreTabCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.TemplateSoftwareModal.CanOpenEditorDesktop);
            CaptureIfRequested(window, captureDir, "software-store-modal-store-dark.png");

            viewModel.TemplateSoftwareModal.SelectInventoryTabCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.TemplateSoftwareModal.CanOpenEditorDesktop);
            CaptureIfRequested(window, captureDir, "software-store-modal-inventory-dark.png");

            // Open Read-Only template (used by Dev Workspace) -> compact header lock indicator + Clone & Edit footer + identical fixed height!
            viewModel.OpenTemplateSoftwareModal(readOnlyDevTemplate.Id, preferInventoryTab: true);
            PumpUi(window);
            Assert.True(viewModel.TemplateSoftwareModal.IsReadOnlyTemplate);
            Assert.True(viewModel.TemplateSoftwareModal.ShowReadOnlyIndicator);
            Assert.True(modalFooter.IsVisible);
            Assert.Equal(TemplateSoftwareModalMode.Inventory, viewModel.TemplateSoftwareModal.Mode);
            Assert.True(Math.Abs(modalCard.Bounds.Height - storeCardHeight) < 0.5, $"Read-only mode changed modal height: {modalCard.Bounds.Height} vs {storeCardHeight}");
            Assert.True(Math.Abs(modalHeader.Bounds.Height - 56.0) < 0.5);
            CaptureIfRequested(window, captureDir, "software-store-modal-readonly-dark.png");

            viewModel.CloseTemplateSoftwareModal();
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "templates-with-micro-icons-dark.png");

            // Compact 820x560 viewport check -> stays strictly consistent at 520px across Store (with dock) & Inventory!
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.Width = 820;
            window.Height = 560;
            viewModel.OpenTemplateSoftwareModal(editableTemplate.Id, preferInventoryTab: false);
            PumpUi(window);
            viewModel.TemplateSoftwareModal.ToggleStoreCardSelectionCommand.Execute(viewModel.TemplateSoftwareModal.FilteredCuratedApps[1]);
            viewModel.TemplateSoftwareModal.ToggleStoreCardSelectionCommand.Execute(viewModel.TemplateSoftwareModal.FilteredCuratedApps[2]);
            PumpUi(window);
            modalCard = window.GetVisualDescendants().OfType<Border>().Single(b => b.Name == "TemplateSoftwareModalCard");
            modalHeader = window.GetVisualDescendants().OfType<Border>().Single(b => b.Name == "TemplateSoftwareModalHeader");
            double compactStoreHeight = modalCard.Bounds.Height;
            Assert.InRange(compactStoreHeight, 519.0, 521.0);
            Assert.InRange(modalHeader.Bounds.Height, 55.5, 56.5);
            CaptureIfRequested(window, captureDir, "software-store-modal-compact-820x560-light.png", minWidth: 800, minHeight: 540);

            viewModel.TemplateSoftwareModal.SelectInventoryTabCommand.Execute(null);
            PumpUi(window);
            Assert.True(Math.Abs(modalCard.Bounds.Height - compactStoreHeight) < 0.5);

            // Verify --open-software-job toast activation opens directly to Finished summary when job is completed!
            viewModel.CloseTemplateSoftwareModal();
            PumpUi(window);
            var failedCompletedJob = new TemplateSoftwareJobState(
                OperationId: "swjob-ui-toast-fail",
                TemplateId: editableTemplate.Id,
                TemplateName: editableTemplate.Name,
                Phase: TemplateSoftwareJobPhase.CompletedWithErrors,
                IsRunning: false,
                IsCompleted: true,
                AutoSeal: true,
                OpenRdpAfter: false,
                PendingReboot: false,
                WinGetReady: true,
                Items:
                [
                    new TemplateSoftwareJobItemState("Broken.Pkg", "Broken Pkg", TemplateSoftwareOperationKind.Install, TemplateSoftwareJobItemStatus.Failed, 0, ErrorCode: "DownloadFailed", Detail: "Download failed"),
                ],
                LogTail: "[Broken Pkg] HTTP 503");
            viewModel.TemplateSoftwareModal.OpenForTemplate(
                editableTemplate,
                state.Settings,
                dependentSandboxCount: 0,
                isMaintenanceOpen: false,
                activeOrLatestJob: failedCompletedJob,
                preferInventoryTab: false,
                showCompletedJobSummary: true);
            PumpUi(window);
            Assert.Equal(TemplateSoftwareModalMode.Finished, viewModel.TemplateSoftwareModal.Mode);
            Assert.Single(viewModel.TemplateSoftwareModal.FailedSummaryItems);

            // Verify legacy upgraded template (SoftwareInventory == null, InstalledSoftware non-empty) populates Inventory rows matching tab badge count!
            SoftwareTemplateRecord legacyTemplate = editableTemplate with
            {
                Id = "tpl-legacy-names",
                Name = "Legacy Template",
                SoftwareInventory = null,
                InstalledSoftware = ["Custom Legacy App 1", "Custom Legacy App 2"],
            };
            viewModel.TemplateSoftwareModal.OpenForTemplate(
                legacyTemplate,
                state.Settings,
                dependentSandboxCount: 0,
                isMaintenanceOpen: false,
                activeOrLatestJob: null,
                preferInventoryTab: true);
            PumpUi(window);
            Assert.Equal(2, viewModel.TemplateSoftwareModal.InstalledUserAppCount);
            Assert.Equal(2, viewModel.TemplateSoftwareModal.FilteredInventoryApps.Count);

            // Reopen editable template at maximized-like 1920x1080 viewport -> stays strictly fixed at 660px!
            window.Width = 1920;
            window.Height = 1080;
            viewModel.OpenTemplateSoftwareModal(editableTemplate.Id, preferInventoryTab: false);
            PumpUi(window);
            modalCard = window.GetVisualDescendants().OfType<Border>().Single(b => b.Name == "TemplateSoftwareModalCard");
            modalHeader = window.GetVisualDescendants().OfType<Border>().Single(b => b.Name == "TemplateSoftwareModalHeader");
            Assert.InRange(modalCard.Bounds.Height, 659.0, 661.0);
            Assert.InRange(modalHeader.Bounds.Height, 55.5, 56.5);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
            try
            {
                if (Directory.Exists(isolatedCacheDir))
                {
                    Directory.Delete(isolatedCacheDir, recursive: true);
                }
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }

    [AvaloniaFact]
    public async Task SoftwareCatalogServiceEnforcesThreeTierIconPrecedenceHashRotationAndLearnedPersistence()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        SQLitePCL.Batteries_V2.Init();

        string tempDir = Path.Combine(Path.GetTempPath(), $"SandvisorThreeTierIconTest_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        // Two distinct valid 1x1 RGBA PNGs (different pixel colors -> different SHA-256 hashes).
        byte[] pngA = Convert.FromBase64String(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==");
        byte[] pngB = Convert.FromBase64String(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==");
        string shaA = Convert.ToHexStringLower(SHA256.HashData(pngA));
        string shaB = Convert.ToHexStringLower(SHA256.HashData(pngB));
        Assert.NotEqual(shaA, shaB);

        static byte[] BuildManifestBytes(string chromeSha)
        {
            var manifest = new SoftwareCatalogManifest(
                SchemaVersion: 1,
                UpdatedAtUtc: DateTimeOffset.UtcNow,
                Entries:
                [
                    new SoftwareCatalogEntry(
                        WingetId: "Google.Chrome",
                        DisplayName: "Google Chrome",
                        Category: CuratedSoftwareCatalogDefaults.CategoryIds.Browser,
                        Summary: new SoftwareCatalogLocalizedText("Web browser"),
                        IconKey: "google-chrome",
                        IconRelativePath: "icons/google-chrome.png",
                        IconSha256: chromeSha,
                        NeedsLightBackdrop: false,
                        LatestVersion: "135.0.1"),
                ],
                Combos: []);
            return JsonSerializer.SerializeToUtf8Bytes(manifest, SandvisorCatalogJsonContext.Default.SoftwareCatalogManifest);
        }

        // Build tiny synthetic source2.msix for real debounced community search verification.
        string idxDbPath = Path.Combine(tempDir, "index.db");
        using (var conn = new SqliteConnection($"Data Source={idxDbPath};Pooling=false"))
        {
            conn.Open();
            using SqliteCommand cmd = conn.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE packages (id TEXT NOT NULL, name TEXT NOT NULL, latest_version TEXT, moniker TEXT, publisher TEXT);
                INSERT INTO packages VALUES ('WinMerge.WinMerge', 'WinMerge', '2.16.44', 'winmerge', 'Thingamahoochie');
                INSERT INTO packages VALUES ('Acme.UncachedTool', 'WinMerge Companion Uncached', '1.0.0', 'acmetool', 'Acme');
                """;
            cmd.ExecuteNonQuery();
        }

        string msixPath = Path.Combine(tempDir, "source2.msix");
        using (var zip = ZipFile.Open(msixPath, ZipArchiveMode.Create))
        {
            zip.CreateEntryFromFile(idxDbPath, "Public/index.db");
        }

        byte[] msixBytes = await File.ReadAllBytesAsync(msixPath, ct);

        await using var server = new TemplateSoftwareStoreIntegrationTests.LoopbackHttpFileServer(
            new Dictionary<string, (byte[] Body, string ContentType, string? ETag)>(StringComparer.OrdinalIgnoreCase)
            {
                ["/catalog/v1/manifest.json"] = (BuildManifestBytes(shaA), "application/json", "\"v1\""),
                ["/catalog/v1/icons/google-chrome.png"] = (pngA, "image/png", null),
                ["/cache/source2.msix"] = (msixBytes, "application/octet-stream", "\"idx1\""),
            });
        server.Start();

        try
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            var templateA = new SoftwareTemplateRecord(
                Id: "tpl-a",
                Name: "Template A",
                Description: string.Empty,
                BaseImageId: "base-1",
                VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-a.vhdx",
                InstalledSoftware: ["Google Chrome", "WinMerge"],
                IsSealedReadOnly: true,
                CreatedAtUtc: now,
                UpdatedAtUtc: now,
                TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion,
                SoftwareInventory:
                [
                    new TemplateSoftwareEntry("Google Chrome", "Google.Chrome", "135.0.1", "Google", "browser", TemplateSoftwareSource.Store, IconKey: "google-chrome"),
                    new TemplateSoftwareEntry("WinMerge", "WinMerge.WinMerge", "2.16.44", "Thingamahoochie", null, TemplateSoftwareSource.Store, IconKey: "winmerge-winmerge"),
                ],
                SoftwareInventoryScannedAtUtc: now);

            SandvisorStateDocument seed = CreateSeedState("en-US") with { Templates = [templateA] };
            int ipcIconFetches = 0;
            var backend = new RecordingBackendClient(seed, [])
            {
                CustomHandler = (req, _) =>
                {
                    if (string.Equals(req.Command, IpcCommands.GetTemplateSoftwareIcons, StringComparison.OrdinalIgnoreCase))
                    {
                        Interlocked.Increment(ref ipcIconFetches);
                        return Task.FromResult<IpcResponse?>(new IpcResponse(
                            req.RequestId,
                            Success: true,
                            TemplateSoftwareIcons: new TemplateSoftwareIconsResponse(
                                req.TemplateId ?? string.Empty,
                                [
                                    new TemplateSoftwareIconEntry("google-chrome", Convert.ToBase64String(pngB), NeedsLightBackdrop: true),
                                    new TemplateSoftwareIconEntry("winmerge-winmerge", Convert.ToBase64String(pngB), NeedsLightBackdrop: true),
                                ])));
                    }

                    return Task.FromResult<IpcResponse?>(null);
                },
            };

            string catalogCacheDir = Path.Combine(tempDir, "catalog-cache");
            string indexCacheDir = Path.Combine(tempDir, "index-cache");
            var feedClient = new CatalogFeedClient(
                catalogBaseUrl: $"{server.BaseUrl}catalog/v1/",
                cacheDirectory: catalogCacheDir,
                allowInsecureLoopbackForTesting: true);
            using var indexReader = new WingetIndexReader(
                sourceMsixUrl: $"{server.BaseUrl}cache/source2.msix",
                cacheDirectory: indexCacheDir,
                requireMicrosoftSignature: false,
                allowInsecureLoopbackForTesting: true);

            using (var catalog = new SoftwareCatalogService(backend, feedClient, indexReader, disableNetworkForTesting: false))
            {
                // 1. Fetch manifest v1 + Tier 3 store icon A.
                var iconUpdatedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                catalog.IconsUpdated += () => iconUpdatedTcs.TrySetResult();

                await catalog.RefreshCatalogAsync(forceRefresh: true, ct);
                await iconUpdatedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

                Bitmap? storeBmpA = catalog.TryGetStoreIcon("google-chrome");
                Assert.NotNull(storeBmpA);

                // 2. Rotate manifest icon SHA-256 to pngB -> store bitmap must atomically swap without prematurely disposing bmpA!
                server.SetRoute("/catalog/v1/manifest.json", (BuildManifestBytes(shaB), "application/json", "\"v2\""));
                server.SetRoute("/catalog/v1/icons/google-chrome.png", (pngB, "image/png", null));

                var rotatedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                catalog.IconsUpdated += () => rotatedTcs.TrySetResult();
                await catalog.RefreshCatalogAsync(forceRefresh: true, ct);
                await rotatedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

                Bitmap? storeBmpB = catalog.TryGetStoreIcon("google-chrome");
                Assert.NotNull(storeBmpB);
                Assert.False(ReferenceEquals(storeBmpA, storeBmpB));
                Assert.Equal(1, storeBmpA.PixelSize.Width); // Deferred disposal: still valid until service Dispose().

                // 3. Load Template A icons -> learns non-curated WinMerge.WinMerge into Tier 2, MUST NOT learn curated Google.Chrome!
                var learnedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                catalog.IconsUpdated += () => learnedTcs.TrySetResult();
                catalog.EnsureTemplateIconsLoaded(templateA);
                await learnedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

                Assert.Null(catalog.TryGetLearnedCommunityIcon("Google.Chrome", out _));
                Bitmap? learnedWinMerge = catalog.TryGetLearnedCommunityIcon("WinMerge.WinMerge", out bool learnedLight);
                Assert.NotNull(learnedWinMerge);
                Assert.True(learnedLight);

                // Strict Tier 3 > Tier 1 precedence for curated app: even though Template A had guest pngB with lightPlate=true,
                // Tier 3 store entry has NeedsLightBackdrop=false and wins!
                Bitmap? resolvedChrome = catalog.TryGetTemplateEntryIcon(templateA.Id, templateA.SoftwareInventory![0], out bool chromeLight);
                Assert.Same(storeBmpB, resolvedChrome);
                Assert.False(chromeLight);

                // 4. Cross-template fallback: Template B (no IPC fetch) resolves WinMerge via Tier 2 learned cache!
                Bitmap? crossTemplateWinMerge = catalog.TryGetTemplateEntryIcon(
                    "tpl-b-other",
                    templateA.SoftwareInventory[1],
                    out bool crossLight);
                Assert.Same(learnedWinMerge, crossTemplateWinMerge);
                Assert.True(crossLight);

                // 5. Real debounced community search binds learned Tier 2 icon to WinMerge and Package placeholder to Acme.UncachedTool!
                using var modalVm = new TemplateSoftwareModalViewModel(
                    backend,
                    catalog,
                    refreshStateAsync: static () => Task.CompletedTask,
                    openEditorDesktopAsync: static _ => Task.CompletedTask,
                    cloneTemplateForEditAsync: static _ => Task.FromResult<SoftwareTemplateRecord?>(null),
                    sealTemplateAsync: static (_, _) => Task.CompletedTask,
                    showToast: static (_, _, _) => { },
                    showErrorDialog: static _ => { },
                    closeModal: static () => { });
                modalVm.OpenForTemplate(
                    templateA with { Id = "tpl-b-other", SoftwareInventory = [] },
                    seed.Settings,
                    dependentSandboxCount: 0,
                    isMaintenanceOpen: false,
                    activeOrLatestJob: null);
                modalVm.SearchQuery = "WinMerge";
                DateTimeOffset searchDeadline = DateTimeOffset.UtcNow.AddSeconds(5);
                while (modalVm.CommunityResults.Count < 2 && DateTimeOffset.UtcNow < searchDeadline)
                {
                    Dispatcher.UIThread.RunJobs();
                    await Task.Delay(40, ct);
                }

                CommunityPackageItemViewModel winMergeRow = Assert.Single(modalVm.CommunityResults, r => r.WingetId == "WinMerge.WinMerge");
                CommunityPackageItemViewModel uncachedRow = Assert.Single(modalVm.CommunityResults, r => r.WingetId == "Acme.UncachedTool");
                Assert.True(winMergeRow.HasIconBitmap);
                Assert.False(winMergeRow.ShowPackagePlaceholder);
                Assert.True(winMergeRow.NeedsLightBackdrop);
                Assert.False(uncachedRow.HasIconBitmap);
                Assert.True(uncachedRow.ShowPackagePlaceholder);
            }

            // 6. Simulate app restart: new SoftwareCatalogService instance immediately loads Tier 2 learned icon from disk with ZERO IPC!
            int ipcBeforeRestart = Volatile.Read(ref ipcIconFetches);
            var feedClientRestart = new CatalogFeedClient(
                catalogBaseUrl: $"{server.BaseUrl}catalog/v1/",
                cacheDirectory: catalogCacheDir,
                allowInsecureLoopbackForTesting: true);
            using var indexReaderRestart = new WingetIndexReader(
                sourceMsixUrl: $"{server.BaseUrl}cache/source2.msix",
                cacheDirectory: indexCacheDir,
                requireMicrosoftSignature: false,
                allowInsecureLoopbackForTesting: true);
            using var catalogAfterRestart = new SoftwareCatalogService(backend, feedClientRestart, indexReaderRestart, disableNetworkForTesting: true);

            Bitmap? persistedLearned = catalogAfterRestart.TryGetLearnedCommunityIcon("WinMerge.WinMerge", out bool persistedLight);
            Assert.NotNull(persistedLearned);
            Assert.True(persistedLight);
            Assert.Null(catalogAfterRestart.TryGetLearnedCommunityIcon("Google.Chrome", out _));
            Assert.Equal(ipcBeforeRestart, Volatile.Read(ref ipcIconFetches));
        }
        finally
        {
            try
            {
                if (Directory.Exists(tempDir))
                {
                    Directory.Delete(tempDir, recursive: true);
                }
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }

    [AvaloniaFact]
    public async Task SettingsIntegrationsAgentSkillModalEndToEnd()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), $"sandvisor-ui-skills-{Guid.NewGuid():N}");
        string userProfile = Path.Combine(tempRoot, "profile");
        string appData = Path.Combine(userProfile, "AppData", "Roaming");
        string projectDir = Path.Combine(tempRoot, "demo-project");
        Directory.CreateDirectory(userProfile);
        Directory.CreateDirectory(appData);
        Directory.CreateDirectory(projectDir);

        // Seed detected directories & skill states strictly inside isolated temp directories (never touches host profile).
        const string currentVersion = "1.5.0";
        var skillEnv = new AgentSkillEnvironment(
            userProfileDirectory: userProfile,
            appDataDirectory: appData,
            getEnvironmentVariable: static _ => null,
            skillVersion: currentVersion);
        EmbeddedSkillPackage currentSkill = SkillCatalog.GetSkill(null, currentVersion);
        EmbeddedSkillPackage oldSkill = SkillCatalog.GetSkill(null, "1.4.0");

        static void SeedGlobalSkill(AgentSkillEnvironment env, string harnessId, EmbeddedSkillPackage skill)
        {
            HarnessDefinition def = HarnessRegistry.All.Single(h => h.Id == harnessId);
            IReadOnlyList<SkillInstallTarget> targets = SkillInstaller.DeduplicateTargets(
                [def],
                SkillInstallScope.Global,
                env,
                projectRoot: null,
                skill.Name);
            SkillInstaller.InstallToTarget(targets[0], skill, force: true, dryRun: false, writeManifest: true);
        }

        // Installed up-to-date: claude, cursor; outdated: antigravity; modified: openclaw; detected not installed: codex, devin.
        SeedGlobalSkill(skillEnv, "claude", currentSkill);
        SeedGlobalSkill(skillEnv, "cursor", currentSkill);
        SeedGlobalSkill(skillEnv, "antigravity", oldSkill);
        SeedGlobalSkill(skillEnv, "openclaw", currentSkill);
        string openClawSkillMd = Path.Combine(userProfile, ".openclaw", "skills", "sandvisor", "SKILL.md");
        await File.AppendAllTextAsync(openClawSkillMd, "\n# local user tweak\n");
        Directory.CreateDirectory(Path.Combine(userProfile, ".codex"));
        Directory.CreateDirectory(Path.Combine(appData, "devin"));

        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);

        var backend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.SimplifiedChineseLanguageCode));
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(
            backend,
            rail,
            agentSkillEnvironmentFactory: () => skillEnv);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);

            // 1. Navigate to Settings and verify Integrations section + mini LobeHub badges + Update all button.
            viewModel.NavigateSettingsCommand.Execute(null);
            await viewModel.Settings.RefreshAgentSkillSummaryAsync();
            PumpUi(window);

            SettingsView settingsView = FindSingleDescendant<SettingsView>(window);
            Border agentSkillRow = Assert.IsType<Border>(settingsView.FindControl<Border>("AgentSkillSettingsRow"));
            ToggleButton explorerToggle = Assert.IsType<ToggleButton>(settingsView.FindControl<ToggleButton>("ExplorerContextMenuToggle"));
            Assert.True(agentSkillRow.IsEffectivelyVisible);
            Assert.True(explorerToggle.IsEffectivelyVisible);

            Assert.Equal(4, viewModel.Settings.InstalledAgentBadges.Count);
            Assert.True(viewModel.Settings.HasInstalledAgentBadges);
            Assert.False(viewModel.Settings.HasExtraInstalledAgentBadges);
            Assert.True(viewModel.Settings.HasOutdatedAgentSkills);
            Assert.True(viewModel.Settings.IsAgentSkillDotWarn);
            Assert.False(viewModel.Settings.IsAgentSkillDotOn);
            Assert.Contains("4", viewModel.Settings.AgentSkillSummaryText, StringComparison.Ordinal);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(window, captureDir, "agent-skill-01-settings-row-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "agent-skill-01-settings-row-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "agent-skill-01-settings-row-en-light.png");

                window.Width = 820;
                window.Height = 560;
                ScrollViewer settingsScroll = Assert.IsType<ScrollViewer>(settingsView.FindControl<ScrollViewer>("SettingsScrollViewer"));
                settingsScroll.Offset = new Vector(0, 220);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "agent-skill-01-settings-row-compact-en-light.png", minWidth: 800, minHeight: 540);
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "agent-skill-01-settings-row-compact-en-dark.png", minWidth: 800, minHeight: 540);

                settingsScroll.Offset = new Vector(0, 0);
                window.Width = 1160;
                window.Height = 700;
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
                PumpUi(window);
            }

            // 2. Settings search indexes Integrations, harness names, and Windsurf -> Devin successor keyword.
            viewModel.Settings.SearchQuery = "windsurf";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowSectionIntegrations);
            Assert.True(viewModel.Settings.Search.ShowAgentSkills);
            Assert.True(viewModel.Settings.Search.IsIntegrationsFirstVisible);

            viewModel.Settings.SearchQuery = "claude";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowAgentSkills);

            viewModel.Settings.ClearSearchCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(32, viewModel.Settings.Search.MatchCount);

            // 3. Direct "Update all (1)" updates outdated Antigravity in place and shows a properly formatted Status Toast.
            await viewModel.Settings.UpdateAllAgentSkillsCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.False(viewModel.Settings.HasOutdatedAgentSkills);
            Assert.Single(viewModel.Notifications);
            Assert.Contains("Google Antigravity", viewModel.Notifications[0].Body, StringComparison.Ordinal);
            Assert.Contains("v1.5.0", viewModel.Notifications[0].Body, StringComparison.Ordinal);
            viewModel.Notifications.Clear();
            PumpUi(window);

            // 4. Open "Install to…" modal and verify detected/undetected groups, search, overwrite guard, and apply.
            viewModel.Settings.OpenAgentSkillModalCommand.Execute(null);
            await viewModel.AgentSkillModal.OpenAsync();
            PumpUi(window);

            Assert.True(viewModel.IsAgentSkillModalOpen);
            AgentSkillModalView modalView = FindSingleDescendant<AgentSkillModalView>(window);
            // 7 detected (claude, cursor, antigravity, gemini via shared ~/.gemini, openclaw, codex, devin) + 7 undetected.
            Assert.Equal(7, viewModel.AgentSkillModal.DetectedItems.Count);
            Assert.Equal(7, viewModel.AgentSkillModal.OtherItems.Count);
            Assert.False(viewModel.AgentSkillModal.IsOtherListVisible);
            Assert.True(viewModel.AgentSkillModal.ShowForceOverwriteOption);
            Assert.False(viewModel.AgentSkillModal.ForceOverwriteModified);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(window, captureDir, "agent-skill-02-modal-global-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "agent-skill-02-modal-global-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "agent-skill-02-modal-global-en-light.png");
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
                PumpUi(window);
            }

            // Expand all undetected tools so all 14 LobeHub Color + Lucide icons render and are verified.
            viewModel.AgentSkillModal.ToggleShowUndetectedCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.AgentSkillModal.IsOtherListVisible);
            var renderedHarnessIcons = modalView.GetVisualDescendants().OfType<AgentHarnessIcon>().ToList();
            Assert.Equal(14, renderedHarnessIcons.Count);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                ScrollViewer modalScroll = Assert.IsType<ScrollViewer>(modalView.FindControl<ScrollViewer>("AgentSkillListScrollViewer"));
                modalScroll.Offset = new Vector(0, 460);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "agent-skill-03-modal-all-icons-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "agent-skill-03-modal-all-icons-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                modalScroll.Offset = new Vector(0, 0);
                PumpUi(window);
            }

            // Search "windsurf" finds Devin via search keywords.
            viewModel.AgentSkillModal.SearchQuery = "windsurf";
            PumpUi(window);
            Assert.Single(viewModel.AgentSkillModal.DetectedItems);
            Assert.Equal("devin", viewModel.AgentSkillModal.DetectedItems[0].HarnessId);
            Assert.Empty(viewModel.AgentSkillModal.OtherItems);

            viewModel.AgentSkillModal.ClearSearchCommand.Execute(null);
            PumpUi(window);

            // Verify harness CheckBoxes are non-focusable (prevents Tab+Space desync) and row Border toggles cleanly via Space.
            Border codexRowBorder = modalView.GetVisualDescendants()
                .OfType<Border>()
                .First(b => b.Classes.Contains("AgentSkillHarnessRow")
                    && b.DataContext is AgentSkillHarnessItemViewModel h
                    && h.HarnessId == "codex");
            CheckBox codexCheckBox = codexRowBorder.GetVisualDescendants().OfType<CheckBox>().Single();
            Assert.False(codexCheckBox.Focusable);
            Assert.True(codexRowBorder.Focusable);

            // Check Codex via Space key on row border, check Devin via command, opt into overwriting modified OpenClaw, and Apply.
            AgentSkillHarnessItemViewModel codexItem = viewModel.AgentSkillModal.DetectedItems.Single(i => i.HarnessId == "codex");
            AgentSkillHarnessItemViewModel devinItem = viewModel.AgentSkillModal.DetectedItems.Single(i => i.HarnessId == "devin");
            AgentSkillHarnessItemViewModel openClawItem = viewModel.AgentSkillModal.DetectedItems.Single(i => i.HarnessId == "openclaw");
            codexRowBorder.RaiseEvent(new KeyEventArgs
            {
                RoutedEvent = InputElement.KeyDownEvent,
                Key = Key.Space,
            });
            Assert.True(codexItem.IsSelected);

            // Re-invoking OpenAgentSkillModal while already open must NOT wipe unsaved selections.
            viewModel.Settings.OpenAgentSkillModalCommand.Execute(null);
            PumpUi(window);
            Assert.True(codexItem.IsSelected);

            // Unchecking the only modified harness hides the overwrite guard and automatically disarms ForceOverwriteModified.
            viewModel.AgentSkillModal.ForceOverwriteModified = true;
            viewModel.AgentSkillModal.ToggleHarnessCommand.Execute(openClawItem);
            PumpUi(window);
            Assert.False(viewModel.AgentSkillModal.ShowForceOverwriteOption);
            Assert.False(viewModel.AgentSkillModal.ForceOverwriteModified);
            viewModel.AgentSkillModal.ToggleHarnessCommand.Execute(openClawItem);
            PumpUi(window);
            Assert.True(viewModel.AgentSkillModal.ShowForceOverwriteOption);
            Assert.False(viewModel.AgentSkillModal.ForceOverwriteModified);

            viewModel.AgentSkillModal.ToggleHarnessCommand.Execute(devinItem);
            viewModel.AgentSkillModal.ForceOverwriteModified = true;
            PumpUi(window);
            Assert.True(viewModel.AgentSkillModal.CanApply);

            await viewModel.AgentSkillModal.ApplyCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.False(viewModel.IsAgentSkillModalOpen);
            Assert.True(File.Exists(Path.Combine(userProfile, ".codex", "skills", "sandvisor", "SKILL.md")));
            Assert.True(File.Exists(Path.Combine(appData, "devin", "skills", "sandvisor", "SKILL.md")));
            Assert.DoesNotContain("local user tweak", await File.ReadAllTextAsync(openClawSkillMd), StringComparison.Ordinal);

            // Settings row now reflects 6 installed tools: 4 mini badges + "+2" overflow + green On status dot + Status Toast.
            Assert.Equal(4, viewModel.Settings.InstalledAgentBadges.Count);
            Assert.True(viewModel.Settings.HasExtraInstalledAgentBadges);
            Assert.Equal("+2", viewModel.Settings.ExtraInstalledAgentBadgesText);
            Assert.True(viewModel.Settings.IsAgentSkillDotOn);
            Assert.False(viewModel.Settings.IsAgentSkillDotWarn);
            Assert.Single(viewModel.Notifications);
            Assert.Contains("OpenAI Codex", viewModel.Notifications[0].Body, StringComparison.Ordinal);
            Assert.Contains("Devin", viewModel.Notifications[0].Body, StringComparison.Ordinal);
            Assert.Contains("OpenClaw", viewModel.Notifications[0].Body, StringComparison.Ordinal);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(window, captureDir, "agent-skill-04-settings-applied-toast-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "agent-skill-04-settings-applied-toast-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
            }

            // 5. Re-open modal in Project scope: verify non-sticky ShowUndetected on scope switch, hover InfoTip, invalid path rejection, shared-path sync & deduped write.
            viewModel.Notifications.Clear();
            viewModel.Settings.OpenAgentSkillModalCommand.Execute(null);
            await viewModel.AgentSkillModal.OpenAsync();
            await viewModel.AgentSkillModal.SetProjectScopeCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.True(viewModel.AgentSkillModal.IsOtherListVisible);
            Assert.False(viewModel.AgentSkillModal.ShowUndetected);

            // Returning to Global scope keeps undetected tools collapsed (non-sticky).
            await viewModel.AgentSkillModal.SetGlobalScopeCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.False(viewModel.AgentSkillModal.ShowUndetected);
            Assert.False(viewModel.AgentSkillModal.IsOtherListVisible);

            await viewModel.AgentSkillModal.SetProjectScopeCommand.ExecuteAsync(null);
            PumpUi(window);

            modalView = FindSingleDescendant<AgentSkillModalView>(window);
            InfoTip sharedPathTip = Assert.IsType<InfoTip>(modalView.FindControl<InfoTip>("AgentSkillProjectScopeInfoTip"));
            Assert.True(sharedPathTip.IsEffectivelyVisible);
            Assert.False(viewModel.AgentSkillModal.CanApply);

            // Reject unsafe system folder cleanly without mutating ProjectDirectory.
            await viewModel.AgentSkillModal.SetProjectDirectoryAsync(@"C:\Windows");
            PumpUi(window);
            Assert.False(viewModel.AgentSkillModal.HasProjectDirectory);
            Assert.NotEmpty(viewModel.Notifications);
            viewModel.Notifications.Clear();

            // Select safe isolated project folder and toggle Antigravity -> Codex, OpenClaw, Universal all sync & highlight.
            await viewModel.AgentSkillModal.SetProjectDirectoryAsync(projectDir);
            PumpUi(window);
            Assert.True(viewModel.AgentSkillModal.HasProjectDirectory);
            Assert.Equal(14, viewModel.AgentSkillModal.OtherItems.Count);
            Assert.True(viewModel.AgentSkillModal.IsOtherListVisible);

            AgentSkillHarnessItemViewModel projAgy = viewModel.AgentSkillModal.OtherItems.Single(i => i.HarnessId == "antigravity");
            AgentSkillHarnessItemViewModel projCodex = viewModel.AgentSkillModal.OtherItems.Single(i => i.HarnessId == "codex");
            AgentSkillHarnessItemViewModel projOpenClaw = viewModel.AgentSkillModal.OtherItems.Single(i => i.HarnessId == "openclaw");
            AgentSkillHarnessItemViewModel projUniversal = viewModel.AgentSkillModal.OtherItems.Single(i => i.HarnessId == "universal");

            viewModel.AgentSkillModal.ToggleHarnessCommand.Execute(projAgy);
            PumpUi(window);

            Assert.True(projAgy.IsSelected);
            Assert.True(projCodex.IsSelected);
            Assert.True(projOpenClaw.IsSelected);
            Assert.True(projUniversal.IsSelected);
            Assert.True(projAgy.IsSharedHighlighted);
            Assert.True(projCodex.IsSharedHighlighted);
            Assert.True(projOpenClaw.IsSharedHighlighted);
            Assert.True(projUniversal.IsSharedHighlighted);
            Assert.Contains("1", viewModel.AgentSkillModal.DeltaSummaryText, StringComparison.Ordinal);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(window, captureDir, "agent-skill-05-modal-project-scope-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "agent-skill-05-modal-project-scope-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
            }

            await viewModel.AgentSkillModal.ApplyCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.False(viewModel.IsAgentSkillModalOpen);
            Assert.True(File.Exists(Path.Combine(projectDir, ".agents", "skills", "sandvisor", "SKILL.md")));

            // 6. Escape closes modal cleanly.
            viewModel.Settings.OpenAgentSkillModalCommand.Execute(null);
            await viewModel.AgentSkillModal.OpenAsync();
            PumpUi(window);
            Assert.True(viewModel.IsAgentSkillModalOpen);

            window.RaiseEvent(new KeyEventArgs
            {
                RoutedEvent = InputElement.KeyDownEvent,
                Key = Key.Escape,
            });
            PumpUi(window);
            Assert.False(viewModel.IsAgentSkillModalOpen);
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.AllowExit = true;
            window.Close();
            try
            {
                if (Directory.Exists(tempRoot))
                {
                    Directory.Delete(tempRoot, recursive: true);
                }
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }

    private static List<RunningSandboxInfo> CreateSeedRunning()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        return
        [
            new RunningSandboxInfo(
                ReviewSandboxId,
                "vm-review",
                "7-Zip Review Lab",
                LifecycleMode.Persistent,
                SandboxInstanceState.Running,
                ActiveWindowCount: 2,
                ActiveProcessCount: 2,
                LocalRdpTunnelPort: 54001,
                BorderAccentHex: "#0066CC",
                GuestUsername: SandvisorConstants.DefaultGuestUsername,
                ProtectedPasswordBase64: null,
                StartedAtUtc: now),
            new RunningSandboxInfo(
                TriageSandboxId,
                "vm-triage",
                "Malware Triage",
                LifecycleMode.Ephemeral,
                SandboxInstanceState.Running,
                ActiveWindowCount: 1,
                ActiveProcessCount: 1,
                LocalRdpTunnelPort: 54002,
                BorderAccentHex: "#0F766E",
                GuestUsername: SandvisorConstants.DefaultGuestUsername,
                ProtectedPasswordBase64: null,
                StartedAtUtc: now),
        ];
    }

    private static void SimulateHeadlessDrop(Window window, Control targetControl, string localPath)
    {
        Point? targetCenter = targetControl.TranslatePoint(
            new Point(targetControl.Bounds.Width / 2.0, targetControl.Bounds.Height / 2.0),
            window);

        Assert.NotNull(targetCenter);

        var dataTransfer = new DataTransfer();
        dataTransfer.Add(DataTransferItem.CreateText(localPath));

        window.DragDrop(
            targetCenter.Value,
            RawDragEventType.DragEnter,
            dataTransfer,
            DragDropEffects.Copy,
            RawInputModifiers.None);

        window.DragDrop(
            targetCenter.Value,
            RawDragEventType.DragOver,
            dataTransfer,
            DragDropEffects.Copy,
            RawInputModifiers.None);

        window.DragDrop(
            targetCenter.Value,
            RawDragEventType.Drop,
            dataTransfer,
            DragDropEffects.Copy,
            RawInputModifiers.None);
    }

    private static TControl FindSingleDescendant<TControl>(Visual root)
        where TControl : Visual
    {
        return root.GetVisualDescendants().OfType<TControl>().Single();
    }

    private static void PumpUi(Window window)
    {
        window.UpdateLayout();
        Dispatcher.UIThread.RunJobs();
        window.UpdateLayout();
        Dispatcher.UIThread.RunJobs();
    }
}
