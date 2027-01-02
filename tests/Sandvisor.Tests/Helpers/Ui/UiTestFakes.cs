using System.Collections.Frozen;
using System.Globalization;
using Sandvisor.App.Services;
using Sandvisor.App.ViewModels;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Updates;

namespace Sandvisor.Tests.Helpers.Ui;

internal sealed class CallbackShellLanguagePreferenceService(Action<string?> onSync) : IShellLanguagePreferenceService
{
    public void SyncLanguage(string? configuredLanguageCode) => onSync(configuredLanguageCode);
}

internal sealed class RecordingBackendClient : ISandvisorBackendClient
{
    private SandvisorStateDocument _state;
    private readonly List<RunningSandboxInfo> _running = [];
    private readonly Dictionary<string, SandboxTelemetrySnapshot> _telemetryBySandboxId = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, SandboxRuntimeMetrics> _runtimeMetricsBySandboxId = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DetectionAnalysisResponse> _analysisBySandboxId = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DetectionReportResponse> _reportBySandboxId = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, SandboxTimelineResponse> _timelineBySandboxId = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, IReadOnlyList<UnifiedBehaviorEventDto>> _unifiedBySandboxId = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<(string SandboxId, long UnifiedSeq), IReadOnlyList<UnifiedBehaviorEvidenceRef>> _unifiedEvidenceByKey = [];
    private readonly Dictionary<string, string?> _forensicHoldReasonBySandboxId = new(StringComparer.OrdinalIgnoreCase);
    private CreateTemplateRequest? _pendingAsyncTemplateRequest;

    public List<RulePackInfo> RulePacks { get; set; } =
    [
        new("community", "Community Rules", AstaRuleLayer.Generic, IsBuiltIn: true, IsEnabled: true, RuleCount: 162, GraphRuleCount: 6, Description: "Community baseline signatures", Version: "1.0.0", PreviewJson: "{\"id\":\"community\"}"),
        new("system", "System Rules", AstaRuleLayer.Generic, IsBuiltIn: true, IsEnabled: true, RuleCount: 120, GraphRuleCount: 4, Description: "System behavior heuristics", Version: "1.0.0", PreviewJson: "{\"id\":\"system\"}"),
        new("monitoring", "Monitoring Rules", AstaRuleLayer.Generic, IsBuiltIn: true, IsEnabled: true, RuleCount: 38, GraphRuleCount: 2, Description: "Monitoring & tamper patterns", Version: "1.0.0", PreviewJson: "{\"id\":\"monitoring\"}"),
        new("hooks", "Deep API Hook Rules", AstaRuleLayer.ApiHook, IsBuiltIn: true, IsEnabled: true, RuleCount: 41, GraphRuleCount: 3, Description: "In-process API hook signatures", Version: "1.0.0", PreviewJson: "{\"id\":\"hooks\"}"),
        new("specific", "Specific Threat Rules", AstaRuleLayer.Specific, IsBuiltIn: true, IsEnabled: true, RuleCount: 28, GraphRuleCount: 5, Description: "High-precision family rules", Version: "1.0.0", PreviewJson: "{\"id\":\"specific\"}"),
    ];

    public List<ModelProfileSummaryDto> ModelProfiles { get; set; } =
    [
        new(
            ProfileId: "builtin-offline",
            DisplayName: "Built-in Offline Baseline",
            Role: ModelRoleKind.LiveDecision,
            Protocol: ModelProtocolKind.BuiltinOffline,
            BaseUrl: "builtin://offline",
            ModelId: "builtin-offline",
            HasApiKey: false,
            MaskedApiKey: null,
            AllowPrivateLanGateway: false,
            TimeoutSeconds: 0,
            MaxTokens: 0,
            IsBuiltIn: true),
    ];

    public UserAiPreferencesDto UserAiPreferences { get; set; } =
        new(null, null, StrictRedaction: false);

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

    public void SetRuntimeMetrics(string sandboxId, SandboxRuntimeMetrics metrics)
    {
        _runtimeMetricsBySandboxId[sandboxId] = metrics;
    }

    public void SetDetectionAnalysis(string sandboxId, DetectionAnalysisResponse analysis)
    {
        _analysisBySandboxId[sandboxId] = analysis;
    }

    private bool HasProcessDetectionOrAnomaly(string sandboxId, SandboxTelemetrySnapshot snap, TelemetryProcessRecord p)
    {
        if (p.StaticProfile is { } sp
            && (sp.SignatureAnomalies & HostAuthenticodeAnomalyMasks.SecuritySignificantMaskValue) != 0u)
        {
            return true;
        }

        if (_analysisBySandboxId.TryGetValue(sandboxId, out DetectionAnalysisResponse? analysis)
            && analysis.Findings is { Count: > 0 } findings)
        {
            int bootSeq = Math.Max(1, p.BootSeq);
            for (int i = 0; i < findings.Count; i++)
            {
                DetectionFindingDto f = findings[i];
                if (f.Severity > TelemetrySignalSeverity.Info
                    && Math.Max(1, f.BootSeq) == bootSeq
                    && f.LeadPid > 0
                    && f.LeadPid == p.ProcessId)
                {
                    return true;
                }
            }

            return false;
        }

        return (snap.SecuritySignals ?? []).Any(s =>
            s.Severity > TelemetrySignalSeverity.Info
            && !string.Equals(s.SignalCode, "GoTlsCaptured", StringComparison.OrdinalIgnoreCase)
            && ((p.ProcessStartKey != 0 && s.ProcessStartKey != 0 && s.ProcessStartKey == p.ProcessStartKey)
                || ((p.ProcessStartKey == 0 || s.ProcessStartKey == 0) && s.ProcessId == p.ProcessId)));
    }

    public void SetDetectionReport(string sandboxId, DetectionReportResponse report)
    {
        _reportBySandboxId[sandboxId] = report;
    }

    public void SetTimeline(string sandboxId, SandboxTimelineResponse timeline)
    {
        _timelineBySandboxId[sandboxId] = timeline;
    }

    public void SetUnifiedEvents(string sandboxId, IReadOnlyList<UnifiedBehaviorEventDto> events)
    {
        _unifiedBySandboxId[sandboxId] = events;
    }

    public void SetUnifiedEvidence(string sandboxId, long unifiedSeq, IReadOnlyList<UnifiedBehaviorEvidenceRef> records)
    {
        _unifiedEvidenceByKey[(sandboxId.ToUpperInvariant(), unifiedSeq)] = records;
    }

    public void SetForensicHold(string sandboxId, string? reason)
    {
        if (string.IsNullOrWhiteSpace(reason))
        {
            _forensicHoldReasonBySandboxId.Remove(sandboxId);
        }
        else
        {
            _forensicHoldReasonBySandboxId[sandboxId] = reason;
        }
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

    public string? DiskScanWarningMessage { get; set; }

    public Queue<BuildProgressInfo> BuildProgressSequence { get; } = new();

    public Queue<BuildProgressInfo> TemplateBuildProgressSequence { get; } = new();

    public List<IpcRequest> SentRequests { get; } = [];

    public SandvisorStateDocument CurrentState => _state;

    public IReadOnlyList<SandboxProfile> PersistedSandboxes => _state.Sandboxes;

    public IReadOnlyList<RunningSandboxInfo> RunningSandboxes => _running;

    public Func<IpcRequest, CancellationToken, Task<IpcResponse?>>? CustomHandler { get; set; }

    public bool HasAdminAccess { get; set; }

    public bool? HasActiveTemplateMaintenance { get; set; }

    public IReadOnlyList<string>? EditingTemplateIds { get; set; }

    public bool? HasRestartingTemplateMaintenance { get; set; }

    public bool HasOtherUsersResources { get; set; }

    public bool HasOtherUsersRunningSandboxes { get; set; }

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

            IpcCommands.GetSandboxRuntimeMetrics => HandleGetSandboxRuntimeMetrics(request),

            IpcCommands.GetTelemetryOverview => HandleGetTelemetryOverview(request),

            IpcCommands.QuerySandboxTelemetryPage => HandleQuerySandboxTelemetryPage(request),

            IpcCommands.QueryUnifiedBehaviorPage => HandleQueryUnifiedBehaviorPage(request),

            IpcCommands.GetUnifiedBehaviorEvidence => HandleGetUnifiedBehaviorEvidence(request),

            IpcCommands.GetProcessIcons => HandleGetProcessIcons(request),

            IpcCommands.QuerySandboxTimeline => HandleQuerySandboxTimeline(request),

            IpcCommands.GetDetectionAnalysis => HandleGetDetectionAnalysis(request),

            IpcCommands.GetDetectionReport => HandleGetDetectionReport(request),

            IpcCommands.GenerateReport => HandleGenerateReport(request),

            IpcCommands.ListRulePacks => new IpcResponse(
                request.RequestId,
                Success: true,
                RulePacks: new ListRulePacksResponse([.. RulePacks], MaxCustomPacks: 4, MaxTotalCustomGraphRules: 64)),

            IpcCommands.GetRulePackPreview => HandleGetRulePackPreview(request),

            IpcCommands.ToggleRulePack => HandleToggleRulePack(request),

            IpcCommands.ImportCustomRulePack => HandleImportCustomRulePack(request),

            IpcCommands.DeleteCustomRulePack => HandleDeleteCustomRulePack(request),

            IpcCommands.ListModelProfiles => new IpcResponse(
                request.RequestId,
                Success: true,
                ModelProfiles: new ListModelProfilesResponse([.. ModelProfiles])),

            IpcCommands.SaveModelProfile => HandleSaveModelProfile(request),

            IpcCommands.DeleteModelProfile => HandleDeleteModelProfile(request),

            IpcCommands.TestModelConnection => new IpcResponse(
                request.RequestId,
                Success: true,
                ModelConnectionTest: new TestModelConnectionResponse(
                    Success: true,
                    LatencyMs: 24,
                    DiagnosticMessage: "OK",
                    HttpStatusCode: 200)),

            IpcCommands.GetUserAiPreferences => new IpcResponse(
                request.RequestId,
                Success: true,
                UserAiPreferences: UserAiPreferences),

            IpcCommands.SaveUserAiPreferences => HandleSaveUserAiPreferences(request),

            IpcCommands.RunOfflineDiskScan => HandleRunOfflineDiskScan(request),

            IpcCommands.EndSandboxAnalysis => HandleEndSandboxAnalysis(request),

            IpcCommands.StopSandbox => HandleStopSandbox(request),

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

            IpcCommands.DeleteSandbox when !string.IsNullOrWhiteSpace(request.SandboxId) => HandleDeleteSandbox(request),

            IpcCommands.DeleteSandboxTelemetry => HandleDeleteSandboxTelemetry(request),

            IpcCommands.RenameSandboxTelemetry => HandleRenameSandboxTelemetry(request),

            IpcCommands.ExportBehaviorReport => HandleExportBehaviorReport(request),

            IpcCommands.SaveSandbox when request.Profile is not null => HandleSaveSandbox(request),

            IpcCommands.RenameSandbox when !string.IsNullOrWhiteSpace(request.SandboxId) => HandleRenameSandbox(request),

            IpcCommands.UpsertSandboxApp when request.AppEntry is not null => HandleUpsertSandboxApp(request),

            IpcCommands.DeleteSandboxApp when !string.IsNullOrWhiteSpace(request.AppId) => HandleDeleteSandboxApp(request),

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
            HasActiveTemplateMaintenance: HasActiveTemplateMaintenance ?? _running.Any(static r => r.IsTemplateMaintenance),
            EditingTemplateIds: EditingTemplateIds
                ?? [.. _running.Where(static r => r.IsTemplateMaintenance).Select(static r => r.MaintenanceTemplateId!)],
            HasRestartingTemplateMaintenance: HasRestartingTemplateMaintenance ?? _running.Any(static r => r.IsTemplateMaintenance && r.State == SandboxInstanceState.Restarting),
            HasOtherUsersResources: HasOtherUsersResources,
            HasOtherUsersRunningSandboxes: HasOtherUsersRunningSandboxes,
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

    private IpcResponse HandleUpsertSandboxApp(IpcRequest request)
    {
        SandboxAppEntry raw = request.AppEntry!;
        string id = string.IsNullOrWhiteSpace(raw.Id)
            ? $"app-{Guid.NewGuid().ToString("N")[..12]}"
            : raw.Id.Trim();
        SandboxAppEntry entry = raw with { Id = id };
        List<SandboxAppEntry> apps = [.. _state.Apps ?? []];
        int idx = apps.FindIndex(a => string.Equals(a.Id, entry.Id, StringComparison.OrdinalIgnoreCase));
        if (idx >= 0)
        {
            apps[idx] = entry;
        }
        else
        {
            apps.Add(entry);
        }

        _state = _state with { Apps = apps };
        return new IpcResponse(request.RequestId, Success: true, State: _state, AppEntry: entry);
    }

    private IpcResponse HandleDeleteSandboxApp(IpcRequest request)
    {
        string appId = request.AppId!;
        List<SandboxAppEntry> apps = [.. _state.Apps ?? []];
        apps.RemoveAll(a => string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase));
        _state = _state with { Apps = apps };
        return new IpcResponse(request.RequestId, Success: true, State: _state);
    }

    private IpcResponse HandleLaunchSandbox(IpcRequest request)
    {
        LaunchSandboxRequest launch = request.Launch!;
        bool isExistingSandbox = !string.IsNullOrWhiteSpace(launch.SandboxId);
        string sandboxId = isExistingSandbox
            ? launch.SandboxId!
            : (launch.LifecycleMode == LifecycleMode.Persistent
                ? $"sb-{Guid.NewGuid().ToString("N")[..8]}"
                : $"eph-{Guid.NewGuid().ToString("N")[..8]}");
        string targetFile = launch.TargetPath ?? launch.GuestAppLaunch?.ExecutablePath ?? launch.GuestAppLaunch?.FilePath ?? @"C:\Windows\explorer.exe";
        string resolvedName = !string.IsNullOrWhiteSpace(launch.CustomSandboxName)
            ? launch.CustomSandboxName!
            : !string.IsNullOrWhiteSpace(launch.AppDisplayName)
                ? launch.AppDisplayName!
                : _state.Sandboxes.FirstOrDefault(s => string.Equals(s.Id, sandboxId, StringComparison.OrdinalIgnoreCase))?.Name
                    ?? Path.GetFileName(targetFile);

        if (!isExistingSandbox && launch.LifecycleMode == LifecycleMode.Persistent)
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            var newProfile = new SandboxProfile(
                Id: sandboxId,
                Name: resolvedName,
                TemplateId: launch.TemplateId ?? (_state.Templates.Count > 0 ? _state.Templates[0].Id : "tpl-default"),
                LifecycleMode: LifecycleMode.Persistent,
                ActiveVhdxPath: Path.Combine(_state.Settings.DataRootPath, "sandboxes", sandboxId, "diff.vhdx"),
                SavedStateFilePath: null,
                Resources: new ResourceQuotaSettings(),
                Gpu: new GpuSettings(launch.GpuModeOverride ?? GpuMode.Disabled, launch.GpuDeviceInterfacePathOverride),
                Network: launch.CustomNetworkProfile ?? new NetworkProfileConfig(launch.NetworkOverride ?? _state.Settings.DefaultNetworkMode),
                Redirection: new DeviceRedirectionSettings(Clipboard: launch.ClipboardOverride ?? _state.Settings.DefaultClipboardMode),
                SharedFolders: [],
                Snapshots: [],
                BorderAccentHex: launch.BorderAccentHexOverride ?? "#0066CC",
                PinnedOnHome: false,
                CreatedAtUtc: now,
                LastUsedAtUtc: now,
                EnableBehaviorMonitoring: launch.BehaviorMonitoringOverride,
                LaunchedAppId: launch.AppId);
            _state = _state with { Sandboxes = [.. _state.Sandboxes, newProfile] };
        }

        RunningSandboxInfo? existingRunning = _running.FirstOrDefault(
            r => string.Equals(r.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase));
        List<string>? activeAppIds = existingRunning?.ActiveAppIds is { Count: > 0 } prevApps ? [.. prevApps] : null;
        if (!string.IsNullOrWhiteSpace(launch.AppId))
        {
            activeAppIds ??= [];
            if (!activeAppIds.Contains(launch.AppId, StringComparer.OrdinalIgnoreCase))
            {
                activeAppIds.Add(launch.AppId);
            }
        }

        var launched = new RunningSandboxInfo(
            SandboxId: sandboxId,
            ComputeSystemId: existingRunning?.ComputeSystemId ?? Guid.NewGuid().ToString("D"),
            Name: resolvedName,
            LifecycleMode: launch.LifecycleMode,
            State: SandboxInstanceState.Running,
            ActiveWindowCount: 1,
            ActiveProcessCount: 1,
            LocalRdpTunnelPort: 54320,
            BorderAccentHex: launch.BorderAccentHexOverride ?? existingRunning?.BorderAccentHex ?? "#0066CC",
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: null,
            StartedAtUtc: existingRunning?.StartedAtUtc ?? DateTimeOffset.UtcNow,
            LaunchCommand: launch.GuestAppLaunch ?? new GuestLaunchDescriptor(
                ExecutablePath: targetFile,
                WorkingDirectory: Path.GetDirectoryName(targetFile)),
            NetworkMode: launch.CustomNetworkProfile?.Mode ?? launch.NetworkOverride ?? NetworkIsolationMode.InternetOnly,
            TemplateId: launch.TemplateId ?? existingRunning?.TemplateId,
            CanSaveState: launch.LifecycleMode == LifecycleMode.Persistent,
            IsTelemetryEnabled: launch.BehaviorMonitoringOverride ?? true,
            LaunchedAppId: existingRunning?.LaunchedAppId ?? launch.AppId,
            ActiveAppIds: activeAppIds);

        _running.RemoveAll(r => string.Equals(r.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase));
        _running.Add(launched);

        return new IpcResponse(
            request.RequestId,
            Success: true,
            State: _state,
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

    private IpcResponse HandleGetSandboxRuntimeMetrics(IpcRequest request)
    {
        string sandboxId = request.SandboxId ?? string.Empty;
        if (_runtimeMetricsBySandboxId.TryGetValue(sandboxId, out SandboxRuntimeMetrics? configured))
        {
            return new IpcResponse(request.RequestId, Success: true, RuntimeMetrics: configured);
        }

        RunningSandboxInfo? running = _running.FirstOrDefault(r =>
            string.Equals(r.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase));
        SandboxProfile? profile = _state.Sandboxes.FirstOrDefault(s =>
            string.Equals(s.Id, sandboxId, StringComparison.OrdinalIgnoreCase));

        int cores = profile?.Resources.ProcessorCount ?? _state.Settings.DefaultProcessorCount;
        int memMb = profile?.Resources.MemoryLimitMb ?? _state.Settings.DefaultMemoryLimitMb;
        long activeDisk = profile?.FileSizeBytes ?? (running is not null ? 1_480_000_000L : 0L);
        long snapshotsBytes = profile?.Snapshots.Sum(s => s.FileSizeBytes ?? 0L) ?? 0L;
        long savedStateBytes = profile?.SavedStateFileSizeBytes ?? 0L;

        bool isRunning = running is not null;
        var metrics = new SandboxRuntimeMetrics(
            SandboxId: sandboxId,
            IsRunning: isRunning,
            SampledAtUtc: DateTimeOffset.UtcNow,
            StartedAtUtc: running?.StartedAtUtc,
            ProcessorCount: Math.Max(1, cores),
            MemoryLimitMb: Math.Max(512, memMb),
            CpuPercent: isRunning ? 18.0 : null,
            MemoryUsedBytes: isRunning ? (ulong)Math.Max(512, memMb) * 1024UL * 1024UL * 45UL / 100UL : null,
            MemoryTotalBytes: isRunning ? (ulong)Math.Max(512, memMb) * 1024UL * 1024UL : null,
            ActiveProcessCount: running?.ActiveProcessCount ?? 0,
            TotalOsProcessCount: isRunning ? 74 : null,
            ActiveWindowCount: running?.ActiveWindowCount ?? 0,
            ActiveNetworkConnections: isRunning ? (running!.NetworkMode == NetworkIsolationMode.AirGapped ? 0 : 12) : null,
            NetworkRxBytesPerSec: isRunning ? (running!.NetworkMode == NetworkIsolationMode.AirGapped ? 0.0 : 1_250_000.0) : null,
            NetworkTxBytesPerSec: isRunning ? (running!.NetworkMode == NetworkIsolationMode.AirGapped ? 0.0 : 86_000.0) : null,
            NetworkTotalRxBytes: isRunning ? 128_000_000UL : null,
            NetworkTotalTxBytes: isRunning ? 14_000_000UL : null,
            DiskReadBytesPerSec: isRunning ? 1_800_000.0 : null,
            DiskWriteBytesPerSec: isRunning ? 620_000.0 : null,
            ActiveVhdxBytes: activeDisk,
            SnapshotsTotalBytes: snapshotsBytes,
            SavedStateBytes: savedStateBytes,
            GuestDiskFreeBytes: isRunning ? 41_200_000_000UL : null,
            GuestDiskTotalBytes: isRunning ? 64_000_000_000UL : null,
            HasGuestMetrics: isRunning,
            IsGuestMetricsSupported: true);

        return new IpcResponse(request.RequestId, Success: true, RuntimeMetrics: metrics);
    }

    private IpcResponse HandleGetTelemetryOverview(IpcRequest request)
    {
        var items = new List<TelemetrySandboxOverviewItem>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (RunningSandboxInfo r in _running)
        {
            if (r.State == SandboxInstanceState.Maintenance || !seen.Add(r.SandboxId))
            {
                continue;
            }

            items.Add(BuildOverviewItem(r.SandboxId, r.IsTelemetryEnabled, isRunning: true));
        }

        foreach (SandboxProfile p in _state.Sandboxes)
        {
            if (!seen.Add(p.Id))
            {
                continue;
            }

            bool monitoringEnabled = p.EnableBehaviorMonitoring ?? _state.Settings.EnableBehaviorMonitoring;
            items.Add(BuildOverviewItem(p.Id, monitoringEnabled, isRunning: false));
        }

        foreach (KeyValuePair<string, SandboxTelemetrySnapshot> kvp in _telemetryBySandboxId)
        {
            if (kvp.Value.IsArchived && seen.Add(kvp.Key))
            {
                items.Add(BuildOverviewItem(kvp.Key, kvp.Value.IsMonitoringEnabled, isRunning: false));
            }
        }

        return new IpcResponse(
            request.RequestId,
            Success: true,
            TelemetryOverview: new TelemetryOverviewResponse(items));
    }

    private TelemetrySandboxOverviewItem BuildOverviewItem(string sandboxId, bool defaultMonitoringEnabled, bool isRunning)
    {
        SandboxTelemetrySnapshot snap = ResolveSnapshot(sandboxId);
        List<TelemetryArtifactRecord> artifacts = BuildTestArtifacts(snap);
        int extractableCount = artifacts.Count(static a => a.CanExtract);
        int persistenceCount = snap.Registry.Count(static r => r.IsPersistence);
        int blockedCount = snap.Network.Count(static n => n.IsBlocked);

        DateTimeOffset? lastEvent = null;
        foreach (TelemetryProcessRecord p in snap.Processes)
        {
            if (!lastEvent.HasValue || p.StartedAtUtc > lastEvent.Value)
            {
                lastEvent = p.StartedAtUtc;
            }
        }

        foreach (TelemetryFileEvent f in snap.Files)
        {
            if (!lastEvent.HasValue || f.TimestampUtc > lastEvent.Value)
            {
                lastEvent = f.TimestampUtc;
            }
        }

        foreach (TelemetryRegistryEvent r in snap.Registry)
        {
            if (!lastEvent.HasValue || r.TimestampUtc > lastEvent.Value)
            {
                lastEvent = r.TimestampUtc;
            }
        }

        foreach (TelemetryNetworkEvent n in snap.Network)
        {
            if (!lastEvent.HasValue || n.TimestampUtc > lastEvent.Value)
            {
                lastEvent = n.TimestampUtc;
            }
        }

        string? primaryIcon = snap.ProcessIconsBase64 is { Count: > 0 }
            ? snap.ProcessIconsBase64.Values.FirstOrDefault(static v => !string.IsNullOrWhiteSpace(v))
            : null;

        bool isArchived = !isRunning && snap.IsArchived;
        RunningSandboxInfo? running = _running.FirstOrDefault(
            r => string.Equals(r.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase));
        long storageBytes = snap.DatabaseSizeBytes > 0
            ? snap.DatabaseSizeBytes
            : (_telemetryBySandboxId.ContainsKey(sandboxId) ? 512 * 1024 : 0);
        _analysisBySandboxId.TryGetValue(sandboxId, out DetectionAnalysisResponse? analysis);
        _forensicHoldReasonBySandboxId.TryGetValue(sandboxId, out string? forensicHoldReason);

        return new TelemetrySandboxOverviewItem(
            SandboxId: sandboxId,
            IsMonitoringEnabled: _telemetryBySandboxId.ContainsKey(sandboxId) ? snap.IsMonitoringEnabled : defaultMonitoringEnabled,
            ProcessCount: snap.Processes.Count,
            ArtifactCount: artifacts.Count,
            ExtractableArtifactCount: extractableCount,
            PersistenceCount: persistenceCount,
            BlockedNetworkCount: blockedCount,
            LastEventUtc: lastEvent,
            PrimaryProcessIconBase64: primaryIcon,
            SafetyScore: analysis is { HasData: true } ? analysis.CurrentSafetyScore : null,
            Verdict: analysis is { HasData: true } ? analysis.Verdict.ToString() : null,
            DetectionAlertCount: analysis?.Findings.Count(static f => f.Severity > TelemetrySignalSeverity.Info) ?? 0,
            IsForensicHoldActive: !string.IsNullOrWhiteSpace(forensicHoldReason),
            SandboxName: snap.SandboxName,
            IsArchived: isArchived,
            LifecycleMode: running?.LifecycleMode
                ?? (sandboxId.StartsWith("eph-", StringComparison.OrdinalIgnoreCase)
                    ? LifecycleMode.Ephemeral
                    : LifecycleMode.Persistent),
            HasDisk: snap.HasDisk,
            StorageSizeBytes: storageBytes,
            ArchivedAtUtc: snap.ArchivedAtUtc);
    }

    private IpcResponse HandleDeleteSandbox(IpcRequest request)
    {
        string id = request.SandboxId!;
        SandboxProfile? profile = _state.Sandboxes.FirstOrDefault(s => string.Equals(s.Id, id, StringComparison.OrdinalIgnoreCase));
        if (profile is not null)
        {
            _state = _state with
            {
                Sandboxes = _state.Sandboxes.Where(s => !string.Equals(s.Id, id, StringComparison.OrdinalIgnoreCase)).ToList(),
            };
        }

        if (request.KeepTelemetry == true)
        {
            if (_telemetryBySandboxId.TryGetValue(id, out SandboxTelemetrySnapshot? existing))
            {
                _telemetryBySandboxId[id] = existing with
                {
                    IsRunning = false,
                    IsArchived = true,
                    HasDisk = false,
                    CanOfflineScan = false,
                    ArchivedAtUtc = DateTimeOffset.UtcNow,
                };
            }
        }
        else
        {
            _telemetryBySandboxId.Remove(id);
        }

        return new IpcResponse(request.RequestId, Success: true, State: _state);
    }

    private IpcResponse HandleDeleteSandboxTelemetry(IpcRequest request)
    {
        IReadOnlyList<string> ids = request.DeleteTelemetry?.SandboxIds ?? [];
        var deleted = new List<string>();
        var cleared = new List<string>();
        var skipped = new List<string>();
        long freedBytes = 0;

        for (int i = 0; i < ids.Count; i++)
        {
            string id = ids[i];
            if (_running.Any(r => string.Equals(r.SandboxId, id, StringComparison.OrdinalIgnoreCase)))
            {
                skipped.Add(id);
                continue;
            }

            if (_telemetryBySandboxId.TryGetValue(id, out SandboxTelemetrySnapshot? snap))
            {
                freedBytes += snap.DatabaseSizeBytes > 0 ? snap.DatabaseSizeBytes : 512 * 1024;
                _telemetryBySandboxId.Remove(id);
            }

            bool isExistingPersistent = _state.Sandboxes.Any(s => string.Equals(s.Id, id, StringComparison.OrdinalIgnoreCase));
            if (isExistingPersistent)
            {
                cleared.Add(id);
            }
            else
            {
                deleted.Add(id);
            }
        }

        return new IpcResponse(
            request.RequestId,
            Success: true,
            DeleteTelemetryResult: new DeleteTelemetryResult(deleted, cleared, skipped, freedBytes));
    }

    private IpcResponse HandleRenameSandboxTelemetry(IpcRequest request)
    {
        RenameTelemetryRequest? req = request.RenameTelemetry;
        if (req is null || string.IsNullOrWhiteSpace(req.SandboxId) || string.IsNullOrWhiteSpace(req.Name))
        {
            return new IpcResponse(request.RequestId, Success: false, ErrorMessage: "Invalid rename payload.");
        }

        if (_telemetryBySandboxId.TryGetValue(req.SandboxId, out SandboxTelemetrySnapshot? existing))
        {
            _telemetryBySandboxId[req.SandboxId] = existing with { SandboxName = req.Name.Trim() };
            return new IpcResponse(request.RequestId, Success: true);
        }

        return new IpcResponse(request.RequestId, Success: false, ErrorMessage: "Record not found.", ErrorCode: IpcErrorCodes.NotFound);
    }

    private static IpcResponse HandleExportBehaviorReport(IpcRequest request)
    {
        string path = request.ExportBehaviorReport?.OutputPath ?? @"C:\Users\Test\Desktop\Sandvisor-Report.html";
        return new IpcResponse(request.RequestId, Success: true, ExportedReportPath: path);
    }

    private IpcResponse HandleQuerySandboxTelemetryPage(IpcRequest request)
    {
        TelemetryPageQueryRequest query = request.TelemetryPageQuery
            ?? new TelemetryPageQueryRequest(request.SandboxId ?? string.Empty, TelemetryPageTab.ProcessTree);
        SandboxTelemetrySnapshot snap = ResolveSnapshot(query.SandboxId);
        return new IpcResponse(request.RequestId, Success: true, TelemetryPage: ExecutePageQuery(snap, query));
    }

    private IpcResponse HandleQueryUnifiedBehaviorPage(IpcRequest request)
    {
        UnifiedBehaviorPageRequest req = request.UnifiedBehaviorPageQuery
            ?? new UnifiedBehaviorPageRequest(request.SandboxId ?? string.Empty, UnifiedBehaviorDomain.Files);
        SandboxTelemetrySnapshot snap = ResolveSnapshot(req.SandboxId);
        int pageSize = Math.Clamp(req.PageSize <= 0 ? 500 : req.PageSize, 1, 500);
        int requestedPage = Math.Max(1, req.Page);

        Dictionary<int, string> imagePathsByPid = [];
        for (int i = 0; i < snap.Processes.Count; i++)
        {
            TelemetryProcessRecord proc = snap.Processes[i];
            if (proc.ProcessId > 0 && !string.IsNullOrWhiteSpace(proc.ImagePath))
            {
                imagePathsByPid[proc.ProcessId] = proc.ImagePath.Trim();
            }
        }

        if (_unifiedBySandboxId.TryGetValue(req.SandboxId, out IReadOnlyList<UnifiedBehaviorEventDto>? custom))
        {
            IEnumerable<UnifiedBehaviorEventDto> q = custom.Where(e => e.Domain == req.Domain);

            string src = req.SourceFilter?.Trim().ToLowerInvariant() ?? "all";
            if (src is "etw" or "etw_only" or "kernel")
            {
                q = q.Where(static e => (e.Sources & UnifiedSourceMask.Etw) != 0);
            }
            else if (src is "api" or "api_only" or "hook")
            {
                q = q.Where(static e => (e.Sources & UnifiedSourceMask.Api) != 0);
            }

            if (req.Domain == UnifiedBehaviorDomain.Api
                && !string.IsNullOrWhiteSpace(req.SubcategoryFilter)
                && !string.Equals(req.SubcategoryFilter, "all", StringComparison.OrdinalIgnoreCase))
            {
                string sub = req.SubcategoryFilter.Trim();
                q = q.Where(e => string.Equals(e.Subcategory, sub, StringComparison.OrdinalIgnoreCase));
            }

            if (req.ProcessId is > 0)
            {
                q = q.Where(e => e.ProcessId == req.ProcessId.Value);
            }

            if (req.FlaggedOnly)
            {
                q = q.Where(static e => e.IsFlagged || e.CallerTrustTier >= 2);
            }

            if (req.FilterGroup?.Conditions is { Count: > 0 } conds)
            {
                bool isOr = req.FilterGroup.Logic == TelemetryFilterLogic.Or;
                q = q.Where(e =>
                {
                    for (int i = 0; i < conds.Count; i++)
                    {
                        TelemetryFilterCondition c = conds[i];
                        bool matched;
                        if (string.Equals(c.Field, "Flagged", StringComparison.OrdinalIgnoreCase))
                        {
                            bool isFlagged = e.IsFlagged || e.CallerTrustTier >= 2;
                            matched = EvaluateBoolEnumFilter(isFlagged, FilterBoolDomain.BooleanFlag, c.Operator, c.Value);
                        }
                        else if (string.Equals(c.Field, "Category", StringComparison.OrdinalIgnoreCase))
                        {
                            string normCat = c.Value.Trim().ToLowerInvariant() switch
                            {
                                "memoryloader" or "memory_injection" or "memory & injection" => "memory",
                                "cryptotls" or "crypto" => "crypto",
                                "scriptcom" or "script" => "script",
                                "evasion" or "system" => "system",
                                string other => other,
                            };
                            matched = EvaluateTextFilter(e.Subcategory ?? string.Empty, c.Operator, normCat);
                        }
                        else
                        {
                            matched = c.Operator is TelemetryFilterOperator.NotEquals or TelemetryFilterOperator.NotContains;
                        }

                        if (isOr && matched)
                        {
                            return true;
                        }

                        if (!isOr && !matched)
                        {
                            return false;
                        }
                    }

                    return !isOr;
                });
            }

            if (!string.IsNullOrWhiteSpace(req.SearchText))
            {
                string s = req.SearchText.Trim();
                q = q.Where(e =>
                    e.Target.Contains(s, StringComparison.OrdinalIgnoreCase)
                    || e.Action.Contains(s, StringComparison.OrdinalIgnoreCase)
                    || (e.ProcessName?.Contains(s, StringComparison.OrdinalIgnoreCase) ?? false)
                    || (e.PrimaryApiName?.Contains(s, StringComparison.OrdinalIgnoreCase) ?? false)
                    || (e.DetailSummary?.Contains(s, StringComparison.OrdinalIgnoreCase) ?? false));
            }

            List<UnifiedBehaviorEventDto> filtered = q.ToList();
            int total = filtered.Count;
            int totalPages = Math.Max(1, (total + pageSize - 1) / pageSize);
            int effPage = Math.Clamp(requestedPage, 1, totalPages);
            List<UnifiedBehaviorEventDto> slice = filtered.Skip((effPage - 1) * pageSize).Take(pageSize).ToList();

            return new IpcResponse(
                request.RequestId,
                Success: true,
                UnifiedBehaviorPage: new UnifiedBehaviorPageResponse(
                    SandboxId: req.SandboxId,
                    Domain: req.Domain,
                    Page: effPage,
                    PageSize: pageSize,
                    TotalCount: total,
                    TotalPages: totalPages,
                    LastSequence: snap.LastSequence,
                    Items: slice,
                    ProcessImagePathsByPid: imagePathsByPid.Count > 0 ? imagePathsByPid : null));
        }

        // Default projection from SandboxTelemetrySnapshot via ExecutePageQuery for full filter/sort/locate parity.
        string sourceFilter = req.SourceFilter?.Trim().ToLowerInvariant() ?? "all";
        TelemetryPageTab mappedTab = req.Domain switch
        {
            UnifiedBehaviorDomain.Files => TelemetryPageTab.Files,
            UnifiedBehaviorDomain.Registry => TelemetryPageTab.Registry,
            UnifiedBehaviorDomain.Network => TelemetryPageTab.Network,
            _ => TelemetryPageTab.Api,
        };

        TelemetryFilterGroup? mergedFilter = req.FilterGroup;
        if (req.ProcessId is > 0)
        {
            var pidCond = new TelemetryFilterCondition(
                "Pid",
                TelemetryFilterOperator.Equals,
                req.ProcessId.Value.ToString(CultureInfo.InvariantCulture));
            mergedFilter = mergedFilter?.Conditions is { Count: > 0 } existingConds
                ? new TelemetryFilterGroup(TelemetryFilterLogic.And, [.. existingConds, pidCond])
                : new TelemetryFilterGroup(TelemetryFilterLogic.And, [pidCond]);
        }

        string apiFilterKey = "All";
        if (req.Domain == UnifiedBehaviorDomain.Api)
        {
            bool hasSub = !string.IsNullOrWhiteSpace(req.SubcategoryFilter)
                && !string.Equals(req.SubcategoryFilter, "all", StringComparison.OrdinalIgnoreCase);
            if (req.FlaggedOnly)
            {
                apiFilterKey = hasSub ? $"Flagged:{req.SubcategoryFilter}" : "Flagged";
            }
            else if (hasSub)
            {
                apiFilterKey = req.SubcategoryFilter!;
            }
        }

        string? mappedSort = string.Equals(req.SortColumn, "Source", StringComparison.OrdinalIgnoreCase)
            ? "Sequence"
            : req.SortColumn;

        TelemetryPageResponse rawPage = ExecutePageQuery(
            snap,
            new TelemetryPageQueryRequest(
                SandboxId: req.SandboxId,
                Tab: mappedTab,
                Page: requestedPage,
                PageSize: pageSize,
                SearchText: req.SearchText,
                FilterKey: apiFilterKey,
                SortColumn: mappedSort,
                SortDescending: req.SortDescending,
                LocateItemKey: req.LocateItemKey,
                IncludeIcons: false,
                FilterGroup: mergedFilter));

        var items = new List<UnifiedBehaviorEventDto>();
        switch (req.Domain)
        {
            case UnifiedBehaviorDomain.Files when rawPage.Files is not null:
                foreach (TelemetryFileEvent f in rawPage.Files)
                {
                    UnifiedSourceMask mask = f.Source == TelemetrySource.UserApiHook ? UnifiedSourceMask.Api : UnifiedSourceMask.Etw;
                    if (!MatchesUnifiedSourceFilter(mask, sourceFilter))
                    {
                        continue;
                    }

                    items.Add(new UnifiedBehaviorEventDto(
                        UnifiedSeq: f.Sequence,
                        Domain: UnifiedBehaviorDomain.Files,
                        Subcategory: null,
                        AnchorTable: "file_events",
                        AnchorSeq: f.Sequence,
                        TimestampUtc: f.TimestampUtc,
                        Sources: mask,
                        Action: f.Action,
                        Target: f.Path,
                        DetailSummary: !string.IsNullOrWhiteSpace(f.OldPath) ? $"From: {f.OldPath}" : null,
                        IsFlagged: f.CanExtract || string.Equals(f.Action, "Deleted", StringComparison.OrdinalIgnoreCase),
                        ProcessId: f.ProcessId,
                        ProcessStartKey: f.ProcessStartKey,
                        ProcessName: f.ProcessName,
                        PrimaryApiName: null,
                        ReturnStatus: null,
                        CallerTrustTier: 0,
                        LinkedRecordCount: 1,
                        SizeOrBytes: f.SizeBytes,
                        CanExtract: f.CanExtract,
                        Sha256: f.Sha256,
                        OldPath: f.OldPath));
                }

                break;

            case UnifiedBehaviorDomain.Registry when rawPage.Registry is not null:
                foreach (TelemetryRegistryEvent r in rawPage.Registry)
                {
                    UnifiedSourceMask mask = r.Source == TelemetrySource.UserApiHook ? UnifiedSourceMask.Api : UnifiedSourceMask.Etw;
                    if (!MatchesUnifiedSourceFilter(mask, sourceFilter))
                    {
                        continue;
                    }

                    items.Add(new UnifiedBehaviorEventDto(
                        UnifiedSeq: r.Sequence,
                        Domain: UnifiedBehaviorDomain.Registry,
                        Subcategory: null,
                        AnchorTable: "registry_events",
                        AnchorSeq: r.Sequence,
                        TimestampUtc: r.TimestampUtc,
                        Sources: mask,
                        Action: r.Action,
                        Target: r.KeyPath,
                        DetailSummary: r.ValueData,
                        IsFlagged: r.IsPersistence,
                        ProcessId: r.ProcessId,
                        ProcessStartKey: r.ProcessStartKey,
                        ProcessName: r.ProcessName,
                        PrimaryApiName: null,
                        ReturnStatus: null,
                        CallerTrustTier: 0,
                        LinkedRecordCount: 1,
                        ValueName: r.ValueName,
                        ValueData: r.ValueData,
                        IsPersistence: r.IsPersistence));
                }

                break;

            case UnifiedBehaviorDomain.Network when rawPage.Network is not null:
                foreach (TelemetryNetworkEvent n in rawPage.Network)
                {
                    UnifiedSourceMask mask = n.Source == TelemetrySource.UserApiHook ? UnifiedSourceMask.Api : UnifiedSourceMask.Etw;
                    if (!MatchesUnifiedSourceFilter(mask, sourceFilter))
                    {
                        continue;
                    }

                    string host = !string.IsNullOrWhiteSpace(n.DomainName) ? n.DomainName : n.RemoteEndpoint;
                    string tgt = n.RemotePort > 0 ? $"{host}:{n.RemotePort}" : host;
                    items.Add(new UnifiedBehaviorEventDto(
                        UnifiedSeq: n.Sequence,
                        Domain: UnifiedBehaviorDomain.Network,
                        Subcategory: null,
                        AnchorTable: "network_events",
                        AnchorSeq: n.Sequence,
                        TimestampUtc: n.TimestampUtc,
                        Sources: mask,
                        Action: n.Protocol,
                        Target: tgt,
                        DetailSummary: n.IsBlocked ? "Blocked" : null,
                        IsFlagged: n.IsBlocked,
                        ProcessId: n.ProcessId,
                        ProcessStartKey: n.ProcessStartKey,
                        ProcessName: n.ProcessName,
                        PrimaryApiName: null,
                        ReturnStatus: null,
                        CallerTrustTier: 0,
                        LinkedRecordCount: 1,
                        SizeOrBytes: n.BytesSent,
                        Protocol: n.Protocol,
                        RemotePort: n.RemotePort,
                        DomainName: n.DomainName,
                        IsBlocked: n.IsBlocked));
                }

                break;

            case UnifiedBehaviorDomain.Api when rawPage.ApiEvents is not null:
                foreach (TelemetryApiEvent a in rawPage.ApiEvents)
                {
                    string catKey = InspectorSignalTaxonomy.NormalizeApiCategoryKey(a.Category, a.ModuleName, a.ApiName);
                    items.Add(new UnifiedBehaviorEventDto(
                        UnifiedSeq: a.Sequence,
                        Domain: UnifiedBehaviorDomain.Api,
                        Subcategory: catKey.ToLowerInvariant(),
                        AnchorTable: "api_events",
                        AnchorSeq: a.Sequence,
                        TimestampUtc: a.TimestampUtc,
                        Sources: UnifiedSourceMask.Api,
                        Action: a.ApiName,
                        Target: !string.IsNullOrWhiteSpace(a.ArgumentsSummary) ? a.ArgumentsSummary : a.ApiName,
                        DetailSummary: a.Detail,
                        IsFlagged: InspectorSignalTaxonomy.IsFlaggedApiEvent(a),
                        ProcessId: a.ProcessId,
                        ProcessStartKey: a.ProcessStartKey,
                        ProcessName: a.ProcessName,
                        PrimaryApiName: a.ApiName,
                        ReturnStatus: a.ReturnStatus,
                        CallerTrustTier: a.CallerTrustTier,
                        LinkedRecordCount: 1,
                        ModuleName: a.ModuleName,
                        CallerModule: a.CallerModule,
                        ThreadId: a.ThreadId));
                }

                break;
        }

        int finalTotal = sourceFilter == "all" ? rawPage.TotalCount : items.Count;
        int finalTotalPages = sourceFilter == "all" ? rawPage.TotalPages : Math.Max(1, (finalTotal + pageSize - 1) / pageSize);
        return new IpcResponse(
            request.RequestId,
            Success: true,
            UnifiedBehaviorPage: new UnifiedBehaviorPageResponse(
                SandboxId: req.SandboxId,
                Domain: req.Domain,
                Page: sourceFilter == "all" ? rawPage.Page : 1,
                PageSize: rawPage.PageSize,
                TotalCount: finalTotal,
                TotalPages: finalTotalPages,
                LastSequence: rawPage.LastSequence,
                Items: items,
                LocatedRowIndexOnPage: rawPage.LocatedRowIndexOnPage,
                IsLegacyReadOnlyFallback: false,
                ProcessImagePathsByPid: rawPage.ProcessImagePathsByPid));
    }

    private IpcResponse HandleGetUnifiedBehaviorEvidence(IpcRequest request)
    {
        UnifiedBehaviorEvidenceRequest req = request.UnifiedBehaviorEvidenceQuery
            ?? new UnifiedBehaviorEvidenceRequest(request.SandboxId ?? string.Empty, 0);
        if (_unifiedEvidenceByKey.TryGetValue((req.SandboxId.ToUpperInvariant(), req.UnifiedSeq), out IReadOnlyList<UnifiedBehaviorEvidenceRef>? custom))
        {
            return new IpcResponse(
                request.RequestId,
                Success: true,
                UnifiedBehaviorEvidence: new UnifiedBehaviorEvidenceResponse(req.SandboxId, req.UnifiedSeq, custom));
        }

        SandboxTelemetrySnapshot snap = ResolveSnapshot(req.SandboxId);
        List<UnifiedBehaviorEvidenceRef> records = [];
        long seq = req.FallbackSeq > 0 ? req.FallbackSeq : req.UnifiedSeq;
        TelemetryFileEvent? f = snap.Files.FirstOrDefault(x => x.Sequence == seq);
        if (f is not null && (string.IsNullOrWhiteSpace(req.FallbackTable) || req.FallbackTable == "file_events"))
        {
            records.Add(new UnifiedBehaviorEvidenceRef("file_events", f.Sequence, "ETW", f.TimestampUtc, $"{f.Action}: {f.Path}", f.Sha256));
        }
        else if (snap.Registry.FirstOrDefault(x => x.Sequence == seq) is { } r
            && (string.IsNullOrWhiteSpace(req.FallbackTable) || req.FallbackTable == "registry_events"))
        {
            records.Add(new UnifiedBehaviorEvidenceRef("registry_events", r.Sequence, "ETW", r.TimestampUtc, $"{r.Action}: {r.KeyPath}", r.ValueData));
        }
        else if (snap.Network.FirstOrDefault(x => x.Sequence == seq) is { } n
            && (string.IsNullOrWhiteSpace(req.FallbackTable) || req.FallbackTable == "network_events"))
        {
            records.Add(new UnifiedBehaviorEvidenceRef("network_events", n.Sequence, "ETW", n.TimestampUtc, $"{n.Protocol} {InspectorViewModel.FormatNetworkDestination(n)}", n.IsBlocked ? "Blocked" : "Allowed"));
        }
        else if ((snap.ApiEvents ?? []).FirstOrDefault(x => x.Sequence == seq) is { } a)
        {
            records.Add(new UnifiedBehaviorEvidenceRef("api_events", a.Sequence, "API", a.TimestampUtc, $"{a.ApiName} -> {a.ReturnStatus}", a.ArgumentsSummary));
        }

        return new IpcResponse(
            request.RequestId,
            Success: true,
            UnifiedBehaviorEvidence: new UnifiedBehaviorEvidenceResponse(req.SandboxId, req.UnifiedSeq, records));
    }

    private static bool MatchesUnifiedSourceFilter(UnifiedSourceMask mask, string sourceFilter)
    {
        return sourceFilter switch
        {
            "etw" or "etw_only" or "kernel" => (mask & UnifiedSourceMask.Etw) != 0,
            "api" or "api_only" or "hook" => (mask & UnifiedSourceMask.Api) != 0,
            _ => true,
        };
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

        _forensicHoldReasonBySandboxId.TryGetValue(snap.SandboxId, out string? forensicHoldReason);
        _analysisBySandboxId.TryGetValue(snap.SandboxId, out DetectionAnalysisResponse? analysis);
        _reportBySandboxId.TryGetValue(snap.SandboxId, out DetectionReportResponse? report);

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
            AgentHealth: snap.AgentHealth != GuestAgentHealth.Healthy
                ? snap.AgentHealth
                : running?.AgentHealth ?? GuestAgentHealth.Healthy,
            ApiCount: snap.ApiEvents?.Count ?? 0,
            SecuritySignalCount: snap.SecuritySignals?.Count ?? 0,
            SecuritySignals: snap.SecuritySignals,
            LatestHealthMetrics: snap.HealthMetrics,
            IsForensicHoldActive: !string.IsNullOrWhiteSpace(forensicHoldReason),
            ForensicHoldReason: forensicHoldReason,
            AnalysisRevision: analysis?.AnalysisRevision ?? 0,
            ReportRevision: report?.ReportRevision ?? 0,
            SafetyScore: analysis is { HasData: true } ? analysis.CurrentSafetyScore : null,
            Verdict: analysis is { HasData: true } ? analysis.Verdict.ToString() : null,
            DetectionAlertCount: analysis?.Findings.Count(static f => f.Severity > TelemetrySignalSeverity.Info) ?? 0,
            HasCoverageGap: analysis?.HasCoverageGap ?? false,
            CoverageGapReason: analysis?.CoverageGapReason,
            IsArchived: snap.IsArchived,
            LifecycleMode: snap.SandboxId.StartsWith("eph-", StringComparison.OrdinalIgnoreCase)
                ? LifecycleMode.Ephemeral
                : LifecycleMode.Persistent,
            HasDisk: snap.HasDisk,
            ArchivedAtUtc: snap.ArchivedAtUtc,
            TotalStorageBytes: snap.DatabaseSizeBytes > 0 ? snap.DatabaseSizeBytes : 65536);
    }

    private enum FilterBoolDomain
    {
        ProcessStatus = 0,
        ArtifactSource = 1,
        BooleanFlag = 2,
        PersistenceFlag = 3,
        NetworkStatus = 4,
    }

    private IpcResponse HandleGetProcessIcons(IpcRequest request)
    {
        GetProcessIconsRequest? req = request.ProcessIcons;
        string sandboxId = req?.SandboxId ?? request.SandboxId ?? string.Empty;
        SandboxTelemetrySnapshot snap = ResolveSnapshot(sandboxId);
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (snap.ProcessIconsBase64 is { Count: > 0 } icons && req?.ImagePaths is { Count: > 0 } requested)
        {
            for (int i = 0; i < requested.Count; i++)
            {
                if (icons.TryGetValue(requested[i], out string? b64))
                {
                    result[requested[i]] = b64;
                }
            }
        }

        return new IpcResponse(
            request.RequestId,
            Success: true,
            ProcessIcons: new GetProcessIconsResponse(sandboxId, result));
    }

    private IpcResponse HandleQuerySandboxTimeline(IpcRequest request)
    {
        SandboxTimelineRequest req = request.SandboxTimeline
            ?? new SandboxTimelineRequest(request.SandboxId ?? string.Empty);
        if (_timelineBySandboxId.TryGetValue(req.SandboxId, out SandboxTimelineResponse? configured))
        {
            List<TimelineEventDto> filtered = [.. configured.Events];
            if (req.MinSeverity.HasValue)
            {
                filtered = filtered.Where(e => e.Severity >= req.MinSeverity.Value).ToList();
            }

            if (!string.IsNullOrWhiteSpace(req.SearchText))
            {
                string q = req.SearchText.Trim();
                filtered = filtered.Where(e =>
                    e.Target.Contains(q, StringComparison.OrdinalIgnoreCase)
                    || e.Action.Contains(q, StringComparison.OrdinalIgnoreCase)
                    || (e.Detail?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false)
                    || (e.ProcessName?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false)).ToList();
            }

            if (req.ProcessId.HasValue)
            {
                filtered = filtered.Where(e => e.ProcessId == req.ProcessId.Value).ToList();
            }

            return new IpcResponse(
                request.RequestId,
                Success: true,
                SandboxTimeline: configured with
                {
                    TotalCount = filtered.Count,
                    Events = filtered,
                });
        }

        SandboxTelemetrySnapshot snap = ResolveSnapshot(req.SandboxId);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var events = new List<TimelineEventDto>();
        foreach (TelemetryFileEvent f in snap.Files)
        {
            events.Add(new TimelineEventDto(
                f.Sequence, f.TimestampUtc, "File", f.Action, f.Path, null, f.ProcessId, f.ProcessStartKey, f.ProcessName,
                f.CanExtract ? TelemetrySignalSeverity.Low : TelemetrySignalSeverity.Info, TelemetryTrustLevel.GuestReported, f.Source));
        }

        foreach (TelemetryRegistryEvent r in snap.Registry)
        {
            events.Add(new TimelineEventDto(
                r.Sequence, r.TimestampUtc, "Registry", r.Action, r.KeyPath, r.ValueData, r.ProcessId, r.ProcessStartKey, r.ProcessName,
                r.IsPersistence ? TelemetrySignalSeverity.Medium : TelemetrySignalSeverity.Info, TelemetryTrustLevel.GuestReported, r.Source));
        }

        foreach (TelemetryNetworkEvent n in snap.Network)
        {
            events.Add(new TimelineEventDto(
                n.Sequence, n.TimestampUtc, "Network", n.Protocol, InspectorViewModel.FormatNetworkDestination(n), null,
                n.ProcessId, n.ProcessStartKey, n.ProcessName,
                n.IsBlocked ? TelemetrySignalSeverity.Medium : TelemetrySignalSeverity.Info, TelemetryTrustLevel.GuestReported, n.Source));
        }

        foreach (TelemetryApiEvent a in snap.ApiEvents ?? [])
        {
            events.Add(new TimelineEventDto(
                a.Sequence, a.TimestampUtc, "Api", a.ApiName, a.ArgumentsSummary ?? a.ApiName, a.Detail, a.ProcessId, a.ProcessStartKey, a.ProcessName,
                InspectorSignalTaxonomy.IsFlaggedApiEvent(a) ? TelemetrySignalSeverity.Medium : TelemetrySignalSeverity.Info, TelemetryTrustLevel.GuestReported, a.Source));
        }

        foreach (TelemetrySecuritySignal s in snap.SecuritySignals ?? [])
        {
            events.Add(new TimelineEventDto(
                s.Sequence, s.TimestampUtc, "Signal", s.SignalCode, s.Summary, s.Detail, s.ProcessId, s.ProcessStartKey, s.ProcessName,
                s.Severity, s.TrustLevel, s.Source));
        }

        events.Sort(static (a, b) => a.Sequence.CompareTo(b.Sequence));
        if (req.MinSeverity.HasValue)
        {
            events = events.Where(e => e.Severity >= req.MinSeverity.Value).ToList();
        }

        if (!string.IsNullOrWhiteSpace(req.SearchText))
        {
            string q = req.SearchText.Trim();
            events = events.Where(e =>
                e.Target.Contains(q, StringComparison.OrdinalIgnoreCase)
                || e.Action.Contains(q, StringComparison.OrdinalIgnoreCase)
                || (e.Detail?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false)
                || (e.ProcessName?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false)).ToList();
        }

        if (req.ProcessId.HasValue)
        {
            events = events.Where(e => e.ProcessId == req.ProcessId.Value).ToList();
        }

        DateTimeOffset startUtc = snap.Processes.Count > 0 ? snap.Processes.Min(static p => p.StartedAtUtc) : now.AddSeconds(-30);
        DateTimeOffset endUtc = events.Count > 0 ? events.Max(static e => e.TimestampUtc) : now;
        if (endUtc <= startUtc)
        {
            endUtc = startUtc.AddSeconds(10);
        }

        List<TimelineProcessSpanDto> spans = snap.Processes
            .Select(p => new TimelineProcessSpanDto(
                InstanceKey: InspectorViewModel.GetProcessItemKey(p),
                ProcessId: p.ProcessId,
                ParentProcessId: p.ParentProcessId,
                ProcessStartKey: p.ProcessStartKey,
                ImageName: p.ImageName,
                ImagePath: p.ImagePath,
                StartedAtUtc: p.StartedAtUtc,
                ExitedAtUtc: p.ExitedAtUtc,
                IsAlive: p.IsAlive,
                IsTrackedRoot: p.IsTrackedRoot,
                Depth: p.IsTrackedRoot ? 0 : 1,
                SignalCount: (snap.SecuritySignals ?? []).Count(s => s.ProcessId == p.ProcessId)))
            .ToList();

        return new IpcResponse(
            request.RequestId,
            Success: true,
            SandboxTimeline: new SandboxTimelineResponse(
                SandboxId: req.SandboxId,
                Page: 1,
                PageSize: Math.Max(1, req.PageSize),
                TotalCount: events.Count,
                TotalPages: 1,
                LastSequence: snap.LastSequence,
                SessionStartUtc: startUtc,
                SessionEndUtc: endUtc,
                ProcessSpans: spans,
                DensityBuckets:
                [
                    new TimelineDensityBucketDto(
                        BucketIndex: 0,
                        StartUtc: startUtc,
                        EndUtc: endUtc,
                        TotalCount: events.Count,
                        FileCount: snap.Files.Count,
                        RegistryCount: snap.Registry.Count,
                        NetworkCount: snap.Network.Count,
                        ApiCount: snap.ApiEvents?.Count ?? 0,
                        SignalCount: snap.SecuritySignals?.Count ?? 0,
                        MaxSeverity: events.Count > 0 ? events.Max(static e => e.Severity) : TelemetrySignalSeverity.Info),
                ],
                Events: events));
    }

    private IpcResponse HandleGetDetectionAnalysis(IpcRequest request)
    {
        string sandboxId = request.DetectionAnalysis?.SandboxId ?? request.SandboxId ?? string.Empty;
        if (_analysisBySandboxId.TryGetValue(sandboxId, out DetectionAnalysisResponse? configured))
        {
            return new IpcResponse(request.RequestId, Success: true, DetectionAnalysis: configured);
        }

        SandboxTelemetrySnapshot snap = ResolveSnapshot(sandboxId);
        bool hasRaw = snap.Processes.Count > 0 || snap.Files.Count > 0 || snap.Registry.Count > 0 || snap.Network.Count > 0;
        bool legacyUnscored = hasRaw && !snap.IsRunning;

        return new IpcResponse(
            request.RequestId,
            Success: true,
            DetectionAnalysis: new DetectionAnalysisResponse(
                SandboxId: sandboxId,
                BootSeq: 1,
                AnalysisRevision: 0,
                HasData: false,
                IsLegacyUnscored: legacyUnscored,
                CurrentSafetyScore: null,
                LowestSafetyScore: null,
                LowestSafetyScoreElapsedSec: 0,
                Verdict: DetectionVerdict.Unknown,
                HardCeiling: 100,
                HasCoverageGap: false,
                CoverageGapReason: null,
                ActiveElapsedSec: 0,
                BenignRadarAxes: [],
                MaliciousRadarAxes: [],
                AttckHits: [],
                Slices: [],
                Findings: [],
                ActiveDecisionModelName: "Built-in Offline Baseline",
                IsUsingOfflineBaseline: true));
    }

    private IpcResponse HandleGetDetectionReport(IpcRequest request)
    {
        string sandboxId = request.DetectionReport?.SandboxId ?? request.SandboxId ?? string.Empty;
        if (_reportBySandboxId.TryGetValue(sandboxId, out DetectionReportResponse? configured))
        {
            return new IpcResponse(request.RequestId, Success: true, DetectionReport: configured);
        }

        SandboxTelemetrySnapshot snap = ResolveSnapshot(sandboxId);
        return new IpcResponse(
            request.RequestId,
            Success: true,
            DetectionReport: new DetectionReportResponse(
                SandboxId: sandboxId,
                ReportRevision: 0,
                HasReport: false,
                CanGenerateInterim: snap.IsRunning,
                CooldownRemainingSeconds: 0,
                IsGenerationInProgress: false,
                LatestReport: null));
    }

    private IpcResponse HandleGenerateReport(IpcRequest request)
    {
        string sandboxId = request.DetectionReport?.SandboxId ?? request.SandboxId ?? string.Empty;
        DateTimeOffset now = DateTimeOffset.UtcNow;
        DetectionAnalysisResponse? analysis = _analysisBySandboxId.GetValueOrDefault(sandboxId);
        int score = analysis?.CurrentSafetyScore ?? 88;
        int lowest = analysis?.LowestSafetyScore ?? score;
        DetectionVerdict verdict = analysis?.Verdict ?? DetectionVerdict.Safe;
        var kpi = new DetectionReportKpiDto(
            FinalSafetyScore: score,
            LowestSafetyScore: lowest,
            LowestSafetyScoreElapsedSec: analysis?.LowestSafetyScoreElapsedSec ?? 12.0,
            ActiveElapsedSec: analysis?.ActiveElapsedSec ?? 30.0,
            ProcessCount: ResolveSnapshot(sandboxId).Processes.Count,
            ArtifactCount: BuildTestArtifacts(ResolveSnapshot(sandboxId)).Count,
            FindingCount: analysis?.Findings.Count ?? 0,
            HighCriticalFindingCount: analysis?.Findings.Count(static f => f.Severity >= TelemetrySignalSeverity.High) ?? 0,
            AttckTechniqueCount: analysis?.AttckHits.Count ?? 0,
            BlockedNetworkCount: ResolveSnapshot(sandboxId).Network.Count(static n => n.IsBlocked),
            PersistenceCount: ResolveSnapshot(sandboxId).Registry.Count(static r => r.IsPersistence),
            HasOfflineScan: ResolveSnapshot(sandboxId).HasOfflineScan,
            IsForensicHold: _forensicHoldReasonBySandboxId.ContainsKey(sandboxId));

        string? requestedModelId = request.Name;
        ModelProfileSummaryDto? modelProfile = string.IsNullOrWhiteSpace(requestedModelId)
            ? null
            : ModelProfiles.FirstOrDefault(p => string.Equals(p.ProfileId, requestedModelId, StringComparison.OrdinalIgnoreCase));

        var reportDto = new DetectionReportDto(
            ReportId: 1,
            BootSeq: 1,
            GeneratedUtc: now,
            ReportKind: ResolveSnapshot(sandboxId).IsRunning ? DetectionReportKind.InterimSnapshot : DetectionReportKind.Final,
            IsInterim: ResolveSnapshot(sandboxId).IsRunning,
            IsStaleAfterOfflineScan: false,
            ModelProfileId: modelProfile?.ProfileId,
            ModelDisplayName: modelProfile?.DisplayName ?? "Built-in Deterministic Summary",
            IsDeterministicFallback: modelProfile is null,
            FallbackReason: null,
            FinalSafetyScore: score,
            LowestSafetyScore: lowest,
            Verdict: verdict,
            Kpi: kpi,
            ExecutiveSummary: "Generated summary for sandbox execution.",
            Sections: [new DetectionReportSectionDto("Behavioral Overview", "Observed sandbox behavior summarized cleanly.")],
            SummaryParagraphs: ["Generated summary for sandbox execution."],
            CitedFindingIds: analysis?.Findings.Select(static f => f.FindingId).ToList() ?? [],
            RecommendedActions: ["Review flagged findings and artifacts before trusting the sample."]);

        var response = new DetectionReportResponse(
            SandboxId: sandboxId,
            ReportRevision: (_reportBySandboxId.GetValueOrDefault(sandboxId)?.ReportRevision ?? 0) + 1,
            HasReport: true,
            CanGenerateInterim: true,
            CooldownRemainingSeconds: 0,
            IsGenerationInProgress: false,
            LatestReport: reportDto);
        _reportBySandboxId[sandboxId] = response;
        return new IpcResponse(request.RequestId, Success: true, DetectionReport: response);
    }

    private IpcResponse HandleGetRulePackPreview(IpcRequest request)
    {
        GetRulePackPreviewRequest? req = request.RulePackPreview;
        if (req is null || string.IsNullOrWhiteSpace(req.PackId))
        {
            return new IpcResponse(request.RequestId, Success: false, ErrorMessage: "Missing pack preview request.");
        }

        RulePackInfo? pack = RulePacks.FirstOrDefault(
            p => string.Equals(p.PackId, req.PackId, StringComparison.OrdinalIgnoreCase));
        if (pack is null)
        {
            return new IpcResponse(request.RequestId, Success: false, ErrorMessage: "Rule pack not found.", ErrorCode: IpcErrorCodes.NotFound);
        }

        string json = !string.IsNullOrWhiteSpace(pack.PreviewJson)
            ? pack.PreviewJson
            : $"{{\n  \"packId\": \"{pack.PackId}\",\n  \"name\": \"{pack.Name}\",\n  \"rules\": []\n}}";
        return new IpcResponse(
            request.RequestId,
            Success: true,
            RulePackPreview: new RulePackPreviewResponse(pack.PackId, json));
    }

    private IpcResponse HandleToggleRulePack(IpcRequest request)
    {
        ToggleRulePackRequest? req = request.ToggleRulePack;
        if (req is null)
        {
            return new IpcResponse(request.RequestId, Success: false, ErrorMessage: "Missing toggle request.");
        }

        int idx = RulePacks.FindIndex(p => string.Equals(p.PackId, req.PackId, StringComparison.OrdinalIgnoreCase));
        if (idx < 0)
        {
            return new IpcResponse(request.RequestId, Success: false, ErrorMessage: "Rule pack not found.", ErrorCode: IpcErrorCodes.NotFound);
        }

        RulePacks[idx] = RulePacks[idx] with { IsEnabled = req.Enabled };
        return new IpcResponse(
            request.RequestId,
            Success: true,
            RulePack: RulePacks[idx],
            RulePacks: new ListRulePacksResponse([.. RulePacks], MaxCustomPacks: 4, MaxTotalCustomGraphRules: 64));
    }

    private IpcResponse HandleImportCustomRulePack(IpcRequest request)
    {
        ImportCustomRulePackRequest? req = request.ImportCustomRulePack;
        if (req is null)
        {
            return new IpcResponse(request.RequestId, Success: false, ErrorMessage: "Missing import request.");
        }

        string id = $"custom-{RulePacks.Count(static p => !p.IsBuiltIn) + 1}";
        var added = new RulePackInfo(
            PackId: id,
            Name: req.DisplayName ?? Path.GetFileNameWithoutExtension(req.SourceFilePath),
            Layer: AstaRuleLayer.Custom,
            IsBuiltIn: false,
            IsEnabled: true,
            RuleCount: 2,
            GraphRuleCount: 0,
            Description: "Imported custom rule pack",
            ImportedUtc: DateTimeOffset.UtcNow,
            PreviewJson: "{\"rules\":[]}");
        RulePacks.Add(added);
        return new IpcResponse(
            request.RequestId,
            Success: true,
            RulePack: added,
            RulePacks: new ListRulePacksResponse([.. RulePacks], MaxCustomPacks: 4, MaxTotalCustomGraphRules: 64));
    }

    private IpcResponse HandleDeleteCustomRulePack(IpcRequest request)
    {
        DeleteCustomRulePackRequest? req = request.DeleteCustomRulePack;
        if (req is null)
        {
            return new IpcResponse(request.RequestId, Success: false, ErrorMessage: "Missing delete request.");
        }

        RulePacks.RemoveAll(p => !p.IsBuiltIn && string.Equals(p.PackId, req.PackId, StringComparison.OrdinalIgnoreCase));
        return new IpcResponse(
            request.RequestId,
            Success: true,
            RulePacks: new ListRulePacksResponse([.. RulePacks], MaxCustomPacks: 4, MaxTotalCustomGraphRules: 64));
    }

    private IpcResponse HandleSaveModelProfile(IpcRequest request)
    {
        SaveModelProfileRequest? req = request.SaveModelProfile;
        if (req is null)
        {
            return new IpcResponse(request.RequestId, Success: false, ErrorMessage: "Missing profile request.");
        }

        string id = string.IsNullOrWhiteSpace(req.ProfileId)
            ? $"model-{Guid.NewGuid().ToString("N")[..8]}"
            : req.ProfileId.Trim();
        int idx = ModelProfiles.FindIndex(p => string.Equals(p.ProfileId, id, StringComparison.OrdinalIgnoreCase));
        bool hadKey = idx >= 0 && ModelProfiles[idx].HasApiKey;
        bool hasKey = !req.ClearApiKey && (!string.IsNullOrWhiteSpace(req.ApiKey) || hadKey);
        string? masked = req.ClearApiKey
            ? null
            : !string.IsNullOrWhiteSpace(req.ApiKey)
                ? ModelProfileRecord.MaskApiKey(req.ApiKey)
                : (idx >= 0 ? ModelProfiles[idx].MaskedApiKey : null);

        var summary = new ModelProfileSummaryDto(
            ProfileId: id,
            DisplayName: req.DisplayName.Trim(),
            Role: req.Role,
            Protocol: req.Protocol,
            BaseUrl: req.BaseUrl.Trim(),
            ModelId: req.ModelId.Trim(),
            HasApiKey: hasKey,
            MaskedApiKey: masked,
            AllowPrivateLanGateway: req.AllowPrivateLanGateway,
            TimeoutSeconds: req.TimeoutSeconds,
            MaxTokens: req.MaxTokens,
            IsBuiltIn: false,
            UpdatedUtc: DateTimeOffset.UtcNow);
        if (idx >= 0)
        {
            ModelProfiles[idx] = summary;
        }
        else
        {
            ModelProfiles.Add(summary);
        }

        return new IpcResponse(
            request.RequestId,
            Success: true,
            ModelProfile: summary,
            ModelProfiles: new ListModelProfilesResponse([.. ModelProfiles]));
    }

    private IpcResponse HandleDeleteModelProfile(IpcRequest request)
    {
        DeleteModelProfileRequest? req = request.DeleteModelProfile;
        if (req is not null)
        {
            ModelProfiles.RemoveAll(p => !p.IsBuiltIn && string.Equals(p.ProfileId, req.ProfileId, StringComparison.OrdinalIgnoreCase));

            // The real service falls back to the built-in model when the active one is deleted.
            UserAiPreferences = UserAiPreferences with
            {
                ActiveDecisionModelProfileId = string.Equals(UserAiPreferences.ActiveDecisionModelProfileId, req.ProfileId, StringComparison.OrdinalIgnoreCase)
                    ? "builtin-offline"
                    : UserAiPreferences.ActiveDecisionModelProfileId,
                ActiveAnalysisModelProfileId = string.Equals(UserAiPreferences.ActiveAnalysisModelProfileId, req.ProfileId, StringComparison.OrdinalIgnoreCase)
                    ? null
                    : UserAiPreferences.ActiveAnalysisModelProfileId,
            };
        }

        return new IpcResponse(
            request.RequestId,
            Success: true,
            ModelProfiles: new ListModelProfilesResponse([.. ModelProfiles]));
    }

    private IpcResponse HandleSaveUserAiPreferences(IpcRequest request)
    {
        SaveUserAiPreferencesRequest? req = request.SaveUserAiPreferences;
        if (req is not null)
        {
            UserAiPreferences = new UserAiPreferencesDto(
                req.ActiveDecisionModelProfileId,
                req.ActiveAnalysisModelProfileId,
                req.StrictRedaction);
        }

        return new IpcResponse(
            request.RequestId,
            Success: true,
            UserAiPreferences: UserAiPreferences);
    }

    private TelemetryPageResponse ExecutePageQuery(SandboxTelemetrySnapshot snap, TelemetryPageQueryRequest query)
    {
        const int MaxPageSize = 500;
        int pageSize = Math.Clamp(query.PageSize <= 0 ? 50 : query.PageSize, 1, MaxPageSize);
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
                            "WithSignals" => HasProcessDetectionOrAnomaly(query.SandboxId, snap, p),
                            _ => true,
                        };
                        bool matchesQuery = string.IsNullOrEmpty(search)
                            || p.ImageName.Contains(search, StringComparison.OrdinalIgnoreCase)
                            || p.ProcessId.ToString(CultureInfo.InvariantCulture).Contains(search, StringComparison.OrdinalIgnoreCase)
                            || p.ParentProcessId.ToString(CultureInfo.InvariantCulture).Contains(search, StringComparison.OrdinalIgnoreCase)
                            || (p.CommandLine?.Contains(search, StringComparison.OrdinalIgnoreCase) ?? false)
                            || (p.ImagePath?.Contains(search, StringComparison.OrdinalIgnoreCase) ?? false);
                        bool matchesGroup = EvaluateFilterGroup(
                            p,
                            query.FilterGroup,
                            (proc, field, op, val) => MatchesProcessCondition(query.SandboxId, snap, proc, field, op, val));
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

            case TelemetryPageTab.Api:
            {
                IReadOnlyList<TelemetryApiEvent> allApis = snap.ApiEvents ?? [];
                List<TelemetryApiEvent> rows = [];
                for (int i = 0; i < allApis.Count; i++)
                {
                    TelemetryApiEvent ev = allApis[i];
                    bool matchesFilterKey = MatchesApiFilterKey(ev, filter);
                    string procDisplay = InspectorViewModel.FormatSourceProcess(ev.ProcessName, ev.ProcessId, ev.Source);
                    bool matchesQuery = string.IsNullOrEmpty(search)
                        || ev.ApiName.Contains(search, StringComparison.OrdinalIgnoreCase)
                        || ev.Category.Contains(search, StringComparison.OrdinalIgnoreCase)
                        || (ev.ModuleName?.Contains(search, StringComparison.OrdinalIgnoreCase) ?? false)
                        || (ev.ArgumentsSummary?.Contains(search, StringComparison.OrdinalIgnoreCase) ?? false)
                        || (ev.ReturnStatus?.Contains(search, StringComparison.OrdinalIgnoreCase) ?? false)
                        || (ev.CallerModule?.Contains(search, StringComparison.OrdinalIgnoreCase) ?? false)
                        || (ev.Detail?.Contains(search, StringComparison.OrdinalIgnoreCase) ?? false)
                        || procDisplay.Contains(search, StringComparison.OrdinalIgnoreCase);
                    bool matchesGroup = EvaluateFilterGroup(ev, query.FilterGroup, MatchesApiCondition);
                    if (matchesFilterKey && matchesQuery && matchesGroup)
                    {
                        rows.Add(ev);
                    }
                }

                int dir = desc ? -1 : 1;
                rows.Sort((a, b) =>
                {
                    int cmp = (sortCol ?? "TIMESTAMP").ToUpperInvariant() switch
                    {
                        "TIMESTAMP" or "TIME" => a.TimestampUtc.CompareTo(b.TimestampUtc),
                        "PROCESS" => StringComparer.OrdinalIgnoreCase.Compare(
                            InspectorViewModel.FormatSourceProcess(a.ProcessName, a.ProcessId, a.Source),
                            InspectorViewModel.FormatSourceProcess(b.ProcessName, b.ProcessId, b.Source)),
                        "CATEGORY" => StringComparer.OrdinalIgnoreCase.Compare(a.Category, b.Category),
                        "API" or "APINAME" => StringComparer.OrdinalIgnoreCase.Compare(a.ApiName, b.ApiName),
                        "ARGUMENTS" => StringComparer.OrdinalIgnoreCase.Compare(a.ArgumentsSummary ?? string.Empty, b.ArgumentsSummary ?? string.Empty),
                        "RESULT" or "RETURNSTATUS" => StringComparer.OrdinalIgnoreCase.Compare(a.ReturnStatus ?? string.Empty, b.ReturnStatus ?? string.Empty),
                        _ => a.Sequence.CompareTo(b.Sequence),
                    };
                    return (cmp == 0 ? a.Sequence.CompareTo(b.Sequence) : cmp) * dir;
                });

                int? locateIdx = null;
                if (!string.IsNullOrWhiteSpace(query.LocateItemKey)
                    && query.LocateItemKey.StartsWith("api:", StringComparison.Ordinal)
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
                    TelemetryPageTab.Api,
                    page,
                    pageSize,
                    rows.Count,
                    totalPages,
                    snap.LastSequence,
                    rowOnPage,
                    ProcessImagePathsByPid: imagePathsByPid,
                    ProcessIconsBase64: query.IncludeIcons ? snap.ProcessIconsBase64 : null,
                    ApiEvents: rows.GetRange(skip, take));
            }

            case TelemetryPageTab.SecuritySignals:
            {
                IReadOnlyList<TelemetrySecuritySignal> allSignals = snap.SecuritySignals ?? [];
                List<TelemetrySecuritySignal> rows = [];
                for (int i = 0; i < allSignals.Count; i++)
                {
                    TelemetrySecuritySignal sig = allSignals[i];
                    string procDisplay = InspectorViewModel.FormatSourceProcess(sig.ProcessName, sig.ProcessId, sig.Source);
                    bool matchesQuery = string.IsNullOrEmpty(search)
                        || sig.SignalCode.Contains(search, StringComparison.OrdinalIgnoreCase)
                        || sig.Category.Contains(search, StringComparison.OrdinalIgnoreCase)
                        || sig.Summary.Contains(search, StringComparison.OrdinalIgnoreCase)
                        || (sig.Detail?.Contains(search, StringComparison.OrdinalIgnoreCase) ?? false)
                        || procDisplay.Contains(search, StringComparison.OrdinalIgnoreCase);
                    if (matchesQuery)
                    {
                        rows.Add(sig);
                    }
                }

                int dir = desc ? -1 : 1;
                rows.Sort((a, b) =>
                {
                    int cmp = (sortCol ?? "TIMESTAMP").ToUpperInvariant() switch
                    {
                        "SEVERITY" => a.Severity.CompareTo(b.Severity),
                        "SIGNALCODE" => StringComparer.OrdinalIgnoreCase.Compare(a.SignalCode, b.SignalCode),
                        "CATEGORY" => StringComparer.OrdinalIgnoreCase.Compare(a.Category, b.Category),
                        "SUMMARY" => StringComparer.OrdinalIgnoreCase.Compare(a.Summary, b.Summary),
                        "PROCESS" => StringComparer.OrdinalIgnoreCase.Compare(
                            InspectorViewModel.FormatSourceProcess(a.ProcessName, a.ProcessId, a.Source),
                            InspectorViewModel.FormatSourceProcess(b.ProcessName, b.ProcessId, b.Source)),
                        "TRUSTLEVEL" => a.TrustLevel.CompareTo(b.TrustLevel),
                        _ => a.TimestampUtc.CompareTo(b.TimestampUtc),
                    };
                    return (cmp == 0 ? a.Sequence.CompareTo(b.Sequence) : cmp) * dir;
                });

                int? locateIdx = null;
                if (!string.IsNullOrWhiteSpace(query.LocateItemKey)
                    && query.LocateItemKey.StartsWith("sig:", StringComparison.Ordinal)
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
                    TelemetryPageTab.SecuritySignals,
                    page,
                    pageSize,
                    rows.Count,
                    totalPages,
                    snap.LastSequence,
                    rowOnPage,
                    ProcessImagePathsByPid: imagePathsByPid,
                    ProcessIconsBase64: query.IncludeIcons ? snap.ProcessIconsBase64 : null,
                    SecuritySignals: rows.GetRange(skip, take));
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

    private bool MatchesProcessCondition(
        string sandboxId,
        SandboxTelemetrySnapshot snap,
        TelemetryProcessRecord p,
        string field,
        TelemetryFilterOperator op,
        string value)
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
            "detections" => MatchesProcessDetectionsCondition(sandboxId, snap, p, op, value),
            _ => false,
        };
    }

    private bool MatchesProcessDetectionsCondition(
        string sandboxId,
        SandboxTelemetrySnapshot snap,
        TelemetryProcessRecord p,
        TelemetryFilterOperator op,
        string value)
    {
        string norm = value.Trim().ToLowerInvariant();
        bool want = norm is not ("none" or "false" or "0" or "no");
        if (op == TelemetryFilterOperator.NotEquals)
        {
            want = !want;
        }

        return HasProcessDetectionOrAnomaly(sandboxId, snap, p) == want;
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
            "source" => MatchesArtifactSourceCondition(a, op, value),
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

    private static bool MatchesApiCondition(TelemetryApiEvent ev, string field, TelemetryFilterOperator op, string value)
    {
        return field.ToLowerInvariant() switch
        {
            "seq" or "sequence" => EvaluateNumericFilter(ev.Sequence, op, value, isByteSize: false),
            "time" or "timestamp" => EvaluateTextFilter(ev.TimestampUtc.ToString("O", CultureInfo.InvariantCulture), op, value),
            "process" => EvaluateTextFilter(ev.ProcessName, op, value),
            "pid" => EvaluateNumericFilter(ev.ProcessId, op, value, isByteSize: false),
            "tid" => EvaluateNumericFilter(ev.ThreadId, op, value, isByteSize: false),
            "category" => MatchesApiCategoryCondition(ev, op, value),
            "api" or "apiname" => EvaluateTextFilter(ev.ApiName, op, value),
            "module" => EvaluateTextFilter(ev.ModuleName, op, value),
            "arguments" => EvaluateTextFilter(ev.ArgumentsSummary, op, value),
            "result" or "returnstatus" => EvaluateTextFilter(ev.ReturnStatus, op, value),
            "caller" or "callermodule" => EvaluateTextFilter(ev.CallerModule, op, value),
            "trust_tier" or "trusttier" or "callertier" or "callertrusttier" => EvaluateNumericFilter(ev.CallerTrustTier, op, value, isByteSize: false),
            "source" => EvaluateTextFilter(ev.Source.ToString(), op, value),
            "flagged" => EvaluateBoolEnumFilter(InspectorSignalTaxonomy.IsFlaggedApiEvent(ev), FilterBoolDomain.BooleanFlag, op, value),
            _ => false,
        };
    }

    private static bool MatchesArtifactSourceCondition(TelemetryArtifactRecord a, TelemetryFilterOperator op, string value)
    {
        string normalized = value.Trim().ToLowerInvariant();
        bool matched = normalized switch
        {
            "diskdiff" or "diskscan" or "disk scan" or "offline" or "true" or "1" => a.IsFromDiskScan,
            "userapihook" or "memorycapture" or "memory" or "apihook" => a.Source == TelemetrySource.UserApiHook,
            "live" or "livekernel" or "realtime" or "false" or "0" => !a.IsFromDiskScan && a.Source != TelemetrySource.UserApiHook,
            _ => false,
        };
        return op is TelemetryFilterOperator.NotEquals or TelemetryFilterOperator.NotContains
            ? !matched
            : matched;
    }

    private static bool MatchesApiFilterKey(TelemetryApiEvent ev, string filterKey)
    {
        if (string.IsNullOrWhiteSpace(filterKey)
            || string.Equals(filterKey, "All", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (string.Equals(filterKey, "Flagged", StringComparison.OrdinalIgnoreCase))
        {
            return InspectorSignalTaxonomy.IsFlaggedApiEvent(ev);
        }

        if (filterKey.StartsWith("Flagged:", StringComparison.OrdinalIgnoreCase))
        {
            if (!InspectorSignalTaxonomy.IsFlaggedApiEvent(ev))
            {
                return false;
            }

            string catPart = filterKey["Flagged:".Length..].Trim();
            return string.IsNullOrEmpty(catPart)
                || string.Equals(catPart, "All", StringComparison.OrdinalIgnoreCase)
                || MatchesApiCategoryCondition(ev, TelemetryFilterOperator.Equals, catPart);
        }

        return MatchesApiCategoryCondition(ev, TelemetryFilterOperator.Equals, filterKey);
    }

    private static bool MatchesApiCategoryCondition(TelemetryApiEvent ev, TelemetryFilterOperator op, string value)
    {
        if (op is TelemetryFilterOperator.Equals or TelemetryFilterOperator.NotEquals)
        {
            string trimmed = value.Trim();
            bool isCanonical = trimmed.Equals("Process", StringComparison.OrdinalIgnoreCase)
                || trimmed.Equals("Memory", StringComparison.OrdinalIgnoreCase)
                || trimmed.Equals("File", StringComparison.OrdinalIgnoreCase)
                || trimmed.Equals("Registry", StringComparison.OrdinalIgnoreCase)
                || trimmed.Equals("Network", StringComparison.OrdinalIgnoreCase)
                || trimmed.Equals("Crypto", StringComparison.OrdinalIgnoreCase)
                || trimmed.Equals("Script", StringComparison.OrdinalIgnoreCase)
                || trimmed.Equals("System", StringComparison.OrdinalIgnoreCase);

            if (isCanonical)
            {
                string canonicalActual = InspectorSignalTaxonomy.NormalizeApiCategoryKey(ev.Category, ev.ModuleName);
                bool matched = string.Equals(canonicalActual, trimmed, StringComparison.OrdinalIgnoreCase);
                return op == TelemetryFilterOperator.NotEquals ? !matched : matched;
            }
        }

        return EvaluateTextFilter(ev.Category, op, value);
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

            if (action is not ("CREATED" or "CREATE" or "MODIFIED" or "MODIFY" or "WRITE" or "RENAMED" or "RENAME" or "MEMORYCAPTURE"))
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

    private IpcResponse HandleStopSandbox(IpcRequest request)
    {
        string sandboxId = request.SandboxId ?? string.Empty;
        RunningSandboxInfo? stopped = _running.Find(
            r => string.Equals(r.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase));
        if (stopped is not null)
        {
            // Mirrors the service: an auto-clean sandbox loses its disk and keeps only its archived record.
            bool isEphemeral = stopped.LifecycleMode == LifecycleMode.Ephemeral;
            SandboxTelemetrySnapshot snapshot = ResolveSnapshot(sandboxId);
            _running.Remove(stopped);
            _telemetryBySandboxId[sandboxId] = snapshot with
            {
                IsRunning = false,
                CanOfflineScan = !isEphemeral,
                HasDisk = !isEphemeral,
                IsArchived = isEphemeral,
                ArchivedAtUtc = isEphemeral ? DateTimeOffset.UtcNow : null,
            };
            if (isEphemeral)
            {
                _state = _state with
                {
                    Sandboxes = _state.Sandboxes
                        .Where(s => !string.Equals(s.Id, sandboxId, StringComparison.OrdinalIgnoreCase))
                        .ToList(),
                };
            }
        }

        return new IpcResponse(request.RequestId, Success: true);
    }

    private IpcResponse HandleEndSandboxAnalysis(IpcRequest request)
    {
        string sandboxId = request.SandboxId ?? string.Empty;
        _running.RemoveAll(r => string.Equals(r.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase));

        SandboxProfile? profile = _state.Sandboxes.FirstOrDefault(
            s => string.Equals(s.Id, sandboxId, StringComparison.OrdinalIgnoreCase));
        bool isEphemeral = profile?.LifecycleMode == LifecycleMode.Ephemeral;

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
            IsRunning = false,
            CanOfflineScan = !isEphemeral,
            HasOfflineScan = true,
            LastOfflineScanUtc = now,
            OfflineArtifacts = offlineArtifacts,
            LastSequence = nextSeq,
        };
        _telemetryBySandboxId[sandboxId] = updated;
        if (isEphemeral)
        {
            _state = _state with
            {
                Sandboxes = _state.Sandboxes
                    .Where(s => !string.Equals(s.Id, sandboxId, StringComparison.OrdinalIgnoreCase))
                    .ToList(),
            };
        }

        TelemetrySummaryResponse summary = BuildSummary(updated);
        if (isEphemeral)
        {
            summary = summary with
            {
                IsArchived = true,
                ArchivedAtUtc = now,
                CanOfflineScan = false,
            };
        }

        return new IpcResponse(
            request.RequestId,
            Success: true,
            Telemetry: updated,
            TelemetrySummary: summary,
            WarningMessage: DiskScanWarningMessage);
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
            progress = progress with { TargetId = created.Id };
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
            Name: request.Name ?? $"{source.Name} (Copy)",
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

internal sealed record RailLaunchCall(
    string SandboxId,
    string? GuestExecutablePath,
    string? GuestFilePath,
    string? GuestWorkingDirectory,
    string? Arguments,
    DeviceRedirectionSettings? Redirection = null);

internal sealed class RecordingRailSessionController : IRailSessionController
{
    private readonly Dictionary<string, int> _trackedWindows = new(StringComparer.OrdinalIgnoreCase);

    public event Action<string, int>? WindowCountChanged;

    public event Action<string, string>? SessionError;

    public event Action<string, int, int>? SessionDisconnected;

    public bool AutoEmitWindowReadyOnLaunch { get; set; } = true;

    public Action<RunningSandboxInfo>? OnConnectAndLaunch { get; set; }

    public List<RailLaunchCall> LaunchCalls { get; } = [];

    public List<(string SandboxId, string AccentHex, string? Label)> BorderColorUpdates { get; } = [];

    public List<string> FocusCalls { get; } = [];

    public bool FocusResult { get; set; } = true;

    public Task<bool> FocusSandboxWindowsAsync(string sandboxId, CancellationToken cancellationToken = default)
    {
        FocusCalls.Add(sandboxId);
        return Task.FromResult(FocusResult);
    }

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

internal sealed record RecordedNativeNotification(
    string Title,
    string Message,
    NativeNotificationSeverity Severity,
    string? SandboxIdToOpen,
    string? Tag = null,
    string? Group = null);

internal sealed record RecordedProgressNotification(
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

internal sealed class RecordingNativeNotificationService : INativeNotificationService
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

internal sealed class FakeModernContextMenuService : IModernContextMenuService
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

internal sealed class RecordingAutoStartService : IAutoStartService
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

internal sealed class StubOnboardingUpdateClientService : IUpdateClientService
{
    private UpdateStateSnapshot _snapshot;
    private readonly Func<bool, bool, CancellationToken, Task<UpdateStateSnapshot>> _checkHandler;
    private readonly Func<CancellationToken, Task<UpdateStateSnapshot>>? _downloadHandler;
    private readonly Func<string?, string?, CancellationToken, Task<UpdateApplyLaunchResult>>? _applyHandler;
    private readonly Action? _onSkipUpdate;

    public event Action<UpdateStateSnapshot>? StateChanged;

    public StubOnboardingUpdateClientService(
        UpdateStateSnapshot initialSnapshot,
        Func<bool, bool, CancellationToken, Task<UpdateStateSnapshot>> checkHandler,
        Func<CancellationToken, Task<UpdateStateSnapshot>>? downloadHandler = null,
        Func<string?, string?, CancellationToken, Task<UpdateApplyLaunchResult>>? applyHandler = null,
        Action? onSkipUpdate = null)
    {
        _snapshot = initialSnapshot;
        _checkHandler = checkHandler;
        _downloadHandler = downloadHandler;
        _applyHandler = applyHandler;
        _onSkipUpdate = onSkipUpdate;
    }

    public UpdateStateSnapshot CurrentSnapshot => _snapshot;

    public void SetSnapshot(UpdateStateSnapshot next) => _snapshot = next;

    public void Push(UpdateStateSnapshot next)
    {
        _snapshot = next;
        StateChanged?.Invoke(next);
    }

    public Task<UpdateStateSnapshot> RefreshStatusAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(_snapshot);

    public Task<UpdateStateSnapshot> EnsureReleaseNotesLoadedAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(_snapshot);

    public Task<UpdateStateSnapshot> CheckForUpdatesAsync(
        bool isManual = true,
        bool skipAutoDownload = false,
        CancellationToken cancellationToken = default) =>
        _checkHandler(isManual, skipAutoDownload, cancellationToken);

    public Task<UpdateStateSnapshot> DownloadUpdateAsync(CancellationToken cancellationToken = default) =>
        _downloadHandler is not null ? _downloadHandler(cancellationToken) : Task.FromResult(_snapshot);

    public Task CancelDownloadAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;

    public Task<UpdateStateSnapshot> SkipUpdateAsync(CancellationToken cancellationToken = default)
    {
        _onSkipUpdate?.Invoke();
        return Task.FromResult(_snapshot);
    }

    public Task<UpdateStateSnapshot> UpdatePreferencesAsync(
        UpdateChannel? channel = null,
        bool? autoCheckEnabled = null,
        bool? autoDownloadEnabled = null,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(_snapshot);

    public Task<UpdateApplyLaunchResult> ApplyStagedUpdateAndRestartAsync(
        string? language,
        string? theme,
        CancellationToken cancellationToken = default) =>
        _applyHandler is not null
            ? _applyHandler(language, theme, cancellationToken)
            : Task.FromResult(new UpdateApplyLaunchResult(UpdateApplyLaunchStatus.Launched));

    public void ClearJustUpdatedFlag() { }

    public void Dispose() { }
}
