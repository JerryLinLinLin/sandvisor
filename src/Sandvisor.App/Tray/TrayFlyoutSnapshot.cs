using Sandvisor.Core.Models;

namespace Sandvisor.App.Tray;

internal enum TrayQuickLaunchStatus
{
    Offline = 0,
    Ready = 1,
    Preparing = 2,
    StandingBy = 3,
}

internal enum TraySandboxBusyKind
{
    None = 0,
    OpeningWindow = 1,
    SavingState = 2,
    Restarting = 3,
    Stopping = 4,
}

internal enum TraySandboxActionKind
{
    OpenDetail = 0,
    OpenNewWindow = 1,
    Hibernate = 2,
    Restart = 3,
    Stop = 4,
}

internal sealed record TrayFlyoutSandboxItem(
    string SandboxId,
    string Name,
    LifecycleMode LifecycleMode,
    SandboxInstanceState State,
    NetworkIsolationMode NetworkMode,
    int ActiveWindowCount,
    bool CanSaveState,
    bool HasGpuPv,
    bool HasPlan9Device,
    bool HasPendingHardwareRestart,
    GuestAgentHealth AgentHealth,
    TraySandboxBusyKind LocalBusyKind = TraySandboxBusyKind.None)
{
    public bool IsEphemeral => LifecycleMode == LifecycleMode.Ephemeral;

    public bool IsPersistent => LifecycleMode == LifecycleMode.Persistent;

    public bool IsRestarting => State == SandboxInstanceState.Restarting
        && LocalBusyKind == TraySandboxBusyKind.None;

    public bool IsAgentUnresponsive => !IsRestarting && AgentHealth != GuestAgentHealth.Healthy;

    public bool IsBusy => LocalBusyKind != TraySandboxBusyKind.None
        || State is SandboxInstanceState.Starting or SandboxInstanceState.Draining;

    public bool CanOpenNewWindow => !IsBusy
        && !IsRestarting
        && !IsAgentUnresponsive
        && State == SandboxInstanceState.Running;

    public bool ShowPauseAndRestart => IsPersistent;

    public bool CanHibernate => !IsBusy
        && !IsRestarting
        && IsPersistent
        && State == SandboxInstanceState.Running
        && CanSaveState
        && !IsAgentUnresponsive;

    public bool CanRestart => !IsBusy
        && !IsRestarting
        && IsPersistent
        && State == SandboxInstanceState.Running;

    public bool CanStop => !IsBusy;
}

internal sealed record TrayFlyoutSnapshot(
    bool IsServiceConnected,
    TrayQuickLaunchStatus QuickLaunchStatus,
    bool CanQuickLaunchNew,
    bool IsLaunchingNewSandbox,
    string? ReadyUpdateVersion,
    IReadOnlyList<TrayFlyoutSandboxItem> RunningSandboxes,
    bool IsHostEnvironmentReady = true,
    bool IsOnlyTemplateUpdating = false,
    bool IsOnlyTemplateNotFinalized = false)
{
    public static TrayFlyoutSnapshot CreateInitial(string? readyUpdateVersion = null) =>
        new(
            IsServiceConnected: true,
            QuickLaunchStatus: TrayQuickLaunchStatus.StandingBy,
            CanQuickLaunchNew: false,
            IsLaunchingNewSandbox: false,
            ReadyUpdateVersion: readyUpdateVersion,
            RunningSandboxes: []);
}
