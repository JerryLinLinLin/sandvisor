using Sandvisor.Core.Models;

namespace Sandvisor.App.Services;

public static class IpcCommands
{
    public const string GetStatus = IpcCommandNames.GetStatus;
    public const string LaunchSandbox = IpcCommandNames.LaunchSandbox;
    public const string StopSandbox = IpcCommandNames.StopSandbox;
    public const string RestartSandbox = IpcCommandNames.RestartSandbox;
    public const string SaveSandboxState = IpcCommandNames.SaveSandboxState;
    public const string SaveSandbox = IpcCommandNames.UpsertSandbox;
    public const string RenameSandbox = IpcCommandNames.RenameSandbox;
    public const string DeleteSandbox = IpcCommandNames.DeleteSandbox;
    public const string CreateSnapshot = IpcCommandNames.CreateSnapshot;
    public const string RollbackSnapshot = IpcCommandNames.RollbackSnapshot;
    public const string DeleteSnapshot = IpcCommandNames.DeleteSnapshot;
    public const string CompactSandbox = IpcCommandNames.CompactSandboxDisk;
    public const string CreateTemplate = IpcCommandNames.CreateTemplate;
    public const string GetTemplateBuildProgress = IpcCommandNames.GetTemplateBuildProgress;
    public const string CancelTemplateBuild = IpcCommandNames.CancelTemplateBuild;
    public const string CloneTemplate = IpcCommandNames.CloneTemplate;
    public const string RenameTemplate = IpcCommandNames.RenameTemplate;
    public const string StartTemplateMaintenance = IpcCommandNames.StartTemplateMaintenance;
    public const string SealTemplate = IpcCommandNames.SealTemplate;
    public const string DeleteTemplate = IpcCommandNames.DeleteTemplate;
    public const string InspectIso = IpcCommandNames.InspectIso;
    public const string BuildBaseImage = IpcCommandNames.BuildBaseImage;
    public const string GetBuildProgress = IpcCommandNames.GetBuildProgress;
    public const string RenameBaseImage = IpcCommandNames.RenameBaseImage;
    public const string DeleteBaseImage = IpcCommandNames.DeleteBaseImage;
    public const string UpdateNetworkAcl = IpcCommandNames.UpdateNetworkAcl;
    public const string EnumerateHostAdapters = IpcCommandNames.EnumerateHostAdapters;
    public const string EnumerateHostVpnAdapters = IpcCommandNames.EnumerateHostVpnAdapters;
    public const string UpdateSettings = IpcCommandNames.UpdateSettings;
    public const string GetActivityLog = IpcCommandNames.GetActivityLog;
    public const string ClearActivityLog = IpcCommandNames.ClearActivityLog;
    public const string ExportDiagnostics = IpcCommandNames.ExportDiagnostics;
    public const string GetSandboxTelemetry = IpcCommandNames.GetSandboxTelemetry;
    public const string GetSandboxTelemetrySummary = IpcCommandNames.GetSandboxTelemetrySummary;
    public const string QuerySandboxTelemetryPage = IpcCommandNames.QuerySandboxTelemetryPage;
    public const string RunOfflineDiskScan = IpcCommandNames.RunOfflineDiskScan;
    public const string ExtractArtifacts = IpcCommandNames.ExtractArtifacts;
    public const string DumpProcessMemory = IpcCommandNames.DumpProcessMemory;
    public const string GrantAdminSession = IpcCommandNames.GrantAdminSession;
    public const string RevokeAdminSession = IpcCommandNames.RevokeAdminSession;
    public const string StageVerifiedUpdatePackage = IpcCommandNames.StageVerifiedUpdatePackage;
    public const string CancelLaunchOperation = IpcCommandNames.CancelLaunchOperation;
    public const string UnmountSessionShare = IpcCommandNames.UnmountSessionShare;
    public const string GetHostPrerequisites = IpcCommandNames.GetHostPrerequisites;
    public const string RemediateHostPrerequisites = IpcCommandNames.RemediateHostPrerequisites;
    public const string GetHostRemediationProgress = IpcCommandNames.GetHostRemediationProgress;
    public const string RequestSystemRestart = IpcCommandNames.RequestSystemRestart;
    public const string StartTemplateSoftwareJob = IpcCommandNames.StartTemplateSoftwareJob;
    public const string GetTemplateSoftwareJobProgress = IpcCommandNames.GetTemplateSoftwareJobProgress;
    public const string ModifyTemplateSoftwareJob = IpcCommandNames.ModifyTemplateSoftwareJob;
    public const string GetTemplateSoftwareIcons = IpcCommandNames.GetTemplateSoftwareIcons;
    public const string RefreshTemplateSoftwareInventory = IpcCommandNames.RefreshTemplateSoftwareInventory;
}
