using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;

namespace Sandvisor.App.Services;

public interface ISandvisorBackendClient
{
    event Action<bool>? ConnectionStateChanged;

    bool IsServiceConnected { get; }

    Task<IpcResponse> SendAsync(IpcRequest request, CancellationToken cancellationToken = default);

    async Task<IReadOnlyList<HostVpnAdapterInfo>> EnumerateHostVpnAdaptersAsync(
        CancellationToken cancellationToken = default)
    {
        IpcResponse response = await SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.EnumerateHostVpnAdapters),
            cancellationToken);
        return response.Success && response.HostVpnAdapters is not null
            ? response.HostVpnAdapters
            : [];
    }

    Task<bool> RequestAdminSessionAsync(CancellationToken cancellationToken = default);

    Task RevokeAdminSessionAsync(CancellationToken cancellationToken = default);

    Task<IpcResponse> CancelLaunchOperationAsync(string operationId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(operationId);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.CancelLaunchOperation,
                OperationId: operationId),
            cancellationToken);
    }

    Task<IpcResponse> UnmountSessionShareAsync(
        string sandboxId,
        string shareId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);
        ArgumentException.ThrowIfNullOrWhiteSpace(shareId);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.UnmountSessionShare,
                SandboxId: sandboxId,
                ShareId: shareId),
            cancellationToken);
    }

    Task<IpcResponse> GetSandboxTelemetrySummaryAsync(
        string sandboxId,
        string? ifNoneMatchEtag = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.GetSandboxTelemetrySummary,
                SandboxId: sandboxId,
                IfNoneMatchEtag: ifNoneMatchEtag),
            cancellationToken);
    }

    Task<IpcResponse> GetTelemetryOverviewAsync(
        string? ifNoneMatchEtag = null,
        CancellationToken cancellationToken = default)
    {
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.GetTelemetryOverview,
                IfNoneMatchEtag: ifNoneMatchEtag),
            cancellationToken);
    }

    Task<IpcResponse> UpsertSandboxAppAsync(
        SandboxAppEntry appEntry,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(appEntry);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.UpsertSandboxApp,
                AppEntry: appEntry),
            cancellationToken);
    }

    Task<IpcResponse> DeleteSandboxAppAsync(
        string appId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(appId);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.DeleteSandboxApp,
                AppId: appId),
            cancellationToken);
    }

    Task<IpcResponse> GetProcessIconsAsync(
        GetProcessIconsRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.GetProcessIcons,
                SandboxId: request.SandboxId,
                ProcessIcons: request),
            cancellationToken);
    }

    Task<IpcResponse> QuerySandboxTimelineAsync(
        SandboxTimelineRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.QuerySandboxTimeline,
                SandboxId: request.SandboxId,
                SandboxTimeline: request),
            cancellationToken);
    }

    Task<IpcResponse> QueryUnifiedBehaviorPageAsync(
        UnifiedBehaviorPageRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.QueryUnifiedBehaviorPage,
                SandboxId: request.SandboxId,
                UnifiedBehaviorPageQuery: request),
            cancellationToken);
    }

    Task<IpcResponse> GetUnifiedBehaviorEvidenceAsync(
        UnifiedBehaviorEvidenceRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.GetUnifiedBehaviorEvidence,
                SandboxId: request.SandboxId,
                UnifiedBehaviorEvidenceQuery: request),
            cancellationToken);
    }

    Task<IpcResponse> GetDetectionAnalysisAsync(
        DetectionAnalysisRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.GetDetectionAnalysis,
                SandboxId: request.SandboxId,
                DetectionAnalysis: request),
            cancellationToken);
    }

    Task<IpcResponse> GetDetectionReportAsync(
        DetectionReportRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.GetDetectionReport,
                SandboxId: request.SandboxId,
                DetectionReport: request),
            cancellationToken);
    }

    Task<IpcResponse> GenerateReportAsync(
        DetectionReportRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.GenerateReport,
                SandboxId: request.SandboxId,
                DetectionReport: request),
            cancellationToken);
    }

    Task<IpcResponse> ListRulePacksAsync(CancellationToken cancellationToken = default)
    {
        return SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.ListRulePacks),
            cancellationToken);
    }

    Task<IpcResponse> GetRulePackPreviewAsync(
        string packId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(packId);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.GetRulePackPreview,
                RulePackPreview: new GetRulePackPreviewRequest(packId)),
            cancellationToken);
    }

    Task<IpcResponse> ToggleRulePackAsync(
        ToggleRulePackRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.ToggleRulePack,
                ToggleRulePack: request),
            cancellationToken);
    }

    Task<IpcResponse> ImportCustomRulePackAsync(
        ImportCustomRulePackRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.ImportCustomRulePack,
                ImportCustomRulePack: request),
            cancellationToken);
    }

    Task<IpcResponse> DeleteCustomRulePackAsync(
        DeleteCustomRulePackRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.DeleteCustomRulePack,
                DeleteCustomRulePack: request),
            cancellationToken);
    }

    Task<IpcResponse> ListModelProfilesAsync(CancellationToken cancellationToken = default)
    {
        return SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.ListModelProfiles),
            cancellationToken);
    }

    Task<IpcResponse> SaveModelProfileAsync(
        SaveModelProfileRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.SaveModelProfile,
                SaveModelProfile: request),
            cancellationToken);
    }

    Task<IpcResponse> DeleteModelProfileAsync(
        DeleteModelProfileRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.DeleteModelProfile,
                DeleteModelProfile: request),
            cancellationToken);
    }

    Task<IpcResponse> TestModelConnectionAsync(
        TestModelConnectionRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.TestModelConnection,
                TestModelConnection: request),
            cancellationToken);
    }

    Task<IpcResponse> GetUserAiPreferencesAsync(CancellationToken cancellationToken = default)
    {
        return SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetUserAiPreferences),
            cancellationToken);
    }

    Task<IpcResponse> SaveUserAiPreferencesAsync(
        SaveUserAiPreferencesRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.SaveUserAiPreferences,
                SaveUserAiPreferences: request),
            cancellationToken);
    }
}
