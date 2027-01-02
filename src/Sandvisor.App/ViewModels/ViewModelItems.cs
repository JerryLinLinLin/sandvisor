using System.Collections.ObjectModel;
using System.Globalization;
using Avalonia.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.ViewModels;

public enum SandboxBusyAction
{
    None = 0,
    Starting = 1,
    Stopping = 2,
    SavingState = 3,
    CreatingSnapshot = 4,
    RestoringSnapshot = 5,
    Compacting = 6,
    Deleting = 7,
}

public enum TemplateBusyAction
{
    None = 0,
    OpeningEditor = 1,
    Finalizing = 2,
    Deleting = 3,
    Cloning = 4,
}

public sealed partial class HomeFileDeliveryOptionItem : ObservableObject
{
    public HomeFileDeliveryOptionItem(FileDeliveryMode mode)
    {
        Mode = mode;
    }

    public FileDeliveryMode Mode { get; }

    public IconKind Icon => Mode switch
    {
        FileDeliveryMode.Copy => IconKind.Copy,
        FileDeliveryMode.MapReadOnly => IconKind.Lock,
        FileDeliveryMode.MapReadWrite => IconKind.FolderPen,
        _ => IconKind.Zap,
    };

    public bool IsWarning => Mode == FileDeliveryMode.MapReadWrite;

    public bool IsNormal => !IsWarning;

    public string Label => Mode switch
    {
        FileDeliveryMode.Copy => Loc.Instance.HomeFileAccessCopy,
        FileDeliveryMode.MapReadOnly => Loc.Instance.HomeFileAccessReadOnly,
        FileDeliveryMode.MapReadWrite => Loc.Instance.HomeFileAccessReadWrite,
        _ => Loc.Instance.HomeFileAccessAuto,
    };

    public string Tooltip => Mode switch
    {
        FileDeliveryMode.Copy => Loc.Instance.LaunchOptionsDeliveryCopyDesc,
        FileDeliveryMode.MapReadOnly => Loc.Instance.LaunchOptionsDeliveryMapRoDesc,
        FileDeliveryMode.MapReadWrite => Loc.Instance.LaunchOptionsDeliveryMapRwDesc,
        _ => Loc.Instance.LaunchOptionsDeliveryAutoDesc,
    };

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Label));
        OnPropertyChanged(nameof(Tooltip));
    }

    public override string ToString() => Label;
}

public sealed partial class HomeLaunchStepItem : ObservableObject
{
    public HomeLaunchStepItem(string messageKey, bool isCompleted)
    {
        MessageKey = messageKey;
        IsCompleted = isCompleted;
    }

    public string MessageKey { get; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsActive))]
    public partial bool IsCompleted { get; set; }

    public bool IsActive => !IsCompleted;

    public string DisplayText => Loc.GetApp(MessageKey);

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(DisplayText));
    }
}

public sealed partial class TemplateOptionItem : ObservableObject
{
    public TemplateOptionItem(
        string? templateId,
        string name,
        int installedSoftwareCount = 0,
        string? softwareSummaryTooltip = null)
    {
        TemplateId = templateId;
        Name = name;
        InstalledSoftwareCount = installedSoftwareCount;
        SoftwareSummaryTooltip = softwareSummaryTooltip;
    }

    public string? TemplateId { get; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(DisplayName))]
    public partial string Name { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasInstalledSoftware))]
    [NotifyPropertyChangedFor(nameof(SoftwareCountText))]
    public partial int InstalledSoftwareCount { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TooltipText))]
    public partial string? SoftwareSummaryTooltip { get; set; }

    public string DisplayName => Name;

    public bool HasInstalledSoftware => InstalledSoftwareCount > 0;

    public string SoftwareCountText => HasInstalledSoftware
        ? Loc.FormatApp("SoftwareStore.DropdownCountFormat", InstalledSoftwareCount)
        : string.Empty;

    public string? TooltipText => !string.IsNullOrWhiteSpace(SoftwareSummaryTooltip)
        ? SoftwareSummaryTooltip
        : null;

    public static List<TemplateOptionItem> BuildDeduplicatedList(
        IReadOnlyList<SoftwareTemplateRecord> templates,
        bool sealedOnly = true)
    {
        List<TemplateOptionItem> result = new(templates.Count);
        HashSet<string> seenIds = new(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < templates.Count; i++)
        {
            SoftwareTemplateRecord template = templates[i];
            if (sealedOnly && !template.IsSealedReadOnly)
            {
                continue;
            }

            if (!seenIds.Add(template.Id))
            {
                continue;
            }

            (int count, string? summary) = SummarizeTemplateSoftware(template);
            result.Add(new TemplateOptionItem(template.Id, template.Name, count, summary));
        }

        return result;
    }

    public static bool SequenceMatches(
        IReadOnlyList<TemplateOptionItem> current,
        IReadOnlyList<TemplateOptionItem> desired)
    {
        if (current.Count != desired.Count)
        {
            return false;
        }

        for (int i = 0; i < current.Count; i++)
        {
            if (!string.Equals(current[i].TemplateId, desired[i].TemplateId, StringComparison.OrdinalIgnoreCase)
                || !string.Equals(current[i].Name, desired[i].Name, StringComparison.Ordinal)
                || current[i].InstalledSoftwareCount != desired[i].InstalledSoftwareCount
                || !string.Equals(current[i].SoftwareSummaryTooltip, desired[i].SoftwareSummaryTooltip, StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }

    public static bool ReconcileInPlace(
        ObservableCollection<TemplateOptionItem> target,
        IReadOnlyList<TemplateOptionItem> desired)
    {
        if (SequenceMatches(target, desired))
        {
            return false;
        }

        // Remove items whose key no longer exists in desired.
        for (int i = target.Count - 1; i >= 0; i--)
        {
            if (FindIndexByKey(desired, target[i].TemplateId) < 0)
            {
                target.RemoveAt(i);
            }
        }

        // Align positions and update changed labels/counts in place.
        for (int i = 0; i < desired.Count; i++)
        {
            TemplateOptionItem wanted = desired[i];
            int existingIdx = FindIndexByKey(target, wanted.TemplateId);
            if (existingIdx < 0)
            {
                target.Insert(i, wanted);
            }
            else
            {
                TemplateOptionItem existing = target[existingIdx];
                if (!string.Equals(existing.Name, wanted.Name, StringComparison.Ordinal)
                    || existing.InstalledSoftwareCount != wanted.InstalledSoftwareCount
                    || !string.Equals(existing.SoftwareSummaryTooltip, wanted.SoftwareSummaryTooltip, StringComparison.Ordinal))
                {
                    existing.Name = wanted.Name;
                    existing.InstalledSoftwareCount = wanted.InstalledSoftwareCount;
                    existing.SoftwareSummaryTooltip = wanted.SoftwareSummaryTooltip;
                }

                if (existingIdx != i && i < target.Count)
                {
                    target.Move(existingIdx, i);
                }
            }
        }

        return true;
    }

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(DisplayName));
        OnPropertyChanged(nameof(SoftwareCountText));
    }

    private static (int Count, string? Summary) SummarizeTemplateSoftware(SoftwareTemplateRecord template)
    {
        if (template.SoftwareInventory is { Count: > 0 } inventory)
        {
            var names = new List<string>();
            for (int i = 0; i < inventory.Count; i++)
            {
                if (!string.Equals(inventory[i].Category, "builtin", StringComparison.OrdinalIgnoreCase)
                    && !string.IsNullOrWhiteSpace(inventory[i].DisplayName))
                {
                    names.Add(inventory[i].DisplayName);
                }
            }

            if (names.Count == 0)
            {
                return (0, null);
            }

            string summary = names.Count <= 6
                ? string.Join(", ", names)
                : $"{string.Join(", ", names.GetRange(0, 6))} (+{names.Count - 6})";
            return (names.Count, summary);
        }

        if (template.InstalledSoftware is { Count: > 0 } legacyNames)
        {
            int count = legacyNames.Count;
            string summary = count <= 6
                ? string.Join(", ", legacyNames)
                : $"{string.Join(", ", legacyNames.Take(6))} (+{count - 6})";
            return (count, summary);
        }

        return (0, null);
    }

    public override string ToString()
    {
        return DisplayName;
    }

    private static int FindIndexByKey(
        IReadOnlyList<TemplateOptionItem> list,
        string? templateId)
    {
        for (int i = 0; i < list.Count; i++)
        {
            if (string.Equals(list[i].TemplateId, templateId, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }
}

public sealed partial class HomeSandboxRowViewModel : ObservableObject
{
    public HomeSandboxRowViewModel(
        string sandboxId,
        string name,
        LifecycleMode lifecycleMode,
        NetworkIsolationMode networkMode,
        bool isRunning,
        int activeWindowCount,
        long? diskSizeBytes,
        string borderAccentHex,
        bool isOutdated = false,
        GuestAgentHealth agentHealth = GuestAgentHealth.Healthy,
        bool hasActiveReadWriteShare = false,
        bool isRestarting = false,
        bool isSavedProfile = false)
    {
        SandboxId = sandboxId;
        Name = name;
        LifecycleMode = lifecycleMode;
        NetworkMode = networkMode;
        IsRunning = isRunning;
        ActiveWindowCount = activeWindowCount;
        DiskSizeBytes = diskSizeBytes;
        BorderAccentHex = string.IsNullOrWhiteSpace(borderAccentHex) ? "#0066CC" : borderAccentHex;
        IsOutdated = isOutdated;
        AgentHealth = agentHealth;
        HasActiveReadWriteShare = hasActiveReadWriteShare;
        IsRestarting = isRestarting;
        IsSavedProfile = isSavedProfile;
    }

    public string SandboxId { get; }

    [ObservableProperty]
    public partial string Name { get; set; }

    [ObservableProperty]
    public partial LifecycleMode LifecycleMode { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NetworkIcon))]
    [NotifyPropertyChangedFor(nameof(NetworkTooltip))]
    public partial NetworkIsolationMode NetworkMode { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsNotRunning))]
    [NotifyPropertyChangedFor(nameof(IsAgentUnresponsive))]
    [NotifyPropertyChangedFor(nameof(ShowAgentOfflineIcon))]
    [NotifyPropertyChangedFor(nameof(ShowReadWriteShareIcon))]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    [NotifyPropertyChangedFor(nameof(IsDotOff))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(CanOpenFile))]
    [NotifyPropertyChangedFor(nameof(ShowStopButton))]
    [NotifyPropertyChangedFor(nameof(ShowPlayButton))]
    [NotifyPropertyChangedFor(nameof(OpenFileTooltip))]
    [NotifyPropertyChangedFor(nameof(StopTooltip))]
    public partial bool IsRunning { get; set; }

    public bool IsNotRunning => !IsRunning;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsBusy))]
    [NotifyPropertyChangedFor(nameof(IsNotBusy))]
    [NotifyPropertyChangedFor(nameof(IsDimmed))]
    [NotifyPropertyChangedFor(nameof(IsPulsing))]
    [NotifyPropertyChangedFor(nameof(ShowRestartSpinIcon))]
    [NotifyPropertyChangedFor(nameof(ShowStatusDot))]
    [NotifyPropertyChangedFor(nameof(ShowAgentOfflineIcon))]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    [NotifyPropertyChangedFor(nameof(IsDotOff))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(IsDotBlue))]
    [NotifyPropertyChangedFor(nameof(CanOpenFile))]
    [NotifyPropertyChangedFor(nameof(CanLaunch))]
    [NotifyPropertyChangedFor(nameof(ShowStopButton))]
    [NotifyPropertyChangedFor(nameof(ShowPlayButton))]
    [NotifyPropertyChangedFor(nameof(ShowQuietMeta))]
    [NotifyPropertyChangedFor(nameof(BusyStatusText))]
    public partial SandboxBusyAction BusyAction { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowRestartSpinIcon))]
    [NotifyPropertyChangedFor(nameof(ShowStatusDot))]
    [NotifyPropertyChangedFor(nameof(IsAgentUnresponsive))]
    [NotifyPropertyChangedFor(nameof(ShowAgentOfflineIcon))]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    [NotifyPropertyChangedFor(nameof(IsDotOff))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(CanOpenFile))]
    [NotifyPropertyChangedFor(nameof(CanLaunch))]
    [NotifyPropertyChangedFor(nameof(OpenFileTooltip))]
    [NotifyPropertyChangedFor(nameof(PlayTooltip))]
    [NotifyPropertyChangedFor(nameof(StopTooltip))]
    public partial bool IsRestarting { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsNotOutdated))]
    [NotifyPropertyChangedFor(nameof(ShowRestartSpinIcon))]
    [NotifyPropertyChangedFor(nameof(ShowStatusDot))]
    [NotifyPropertyChangedFor(nameof(IsAgentUnresponsive))]
    [NotifyPropertyChangedFor(nameof(ShowAgentOfflineIcon))]
    [NotifyPropertyChangedFor(nameof(ShowReadWriteShareIcon))]
    [NotifyPropertyChangedFor(nameof(NameOpacity))]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    [NotifyPropertyChangedFor(nameof(IsDotOff))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(CanOpenFile))]
    [NotifyPropertyChangedFor(nameof(CanLaunch))]
    [NotifyPropertyChangedFor(nameof(ShowStopButton))]
    [NotifyPropertyChangedFor(nameof(ShowPlayButton))]
    [NotifyPropertyChangedFor(nameof(CanShowDeleteOnHome))]
    [NotifyPropertyChangedFor(nameof(OpenFileTooltip))]
    [NotifyPropertyChangedFor(nameof(PlayTooltip))]
    [NotifyPropertyChangedFor(nameof(StopTooltip))]
    public partial bool IsOutdated { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanShowDeleteOnHome))]
    public partial bool IsSavedProfile { get; set; }

    public bool CanShowDeleteOnHome => IsSavedProfile || IsOutdated;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowReadWriteShareIcon))]
    public partial bool HasActiveReadWriteShare { get; set; }

    public bool ShowReadWriteShareIcon => IsRunning && !IsOutdated && HasActiveReadWriteShare;

    public string ReadWriteShareTooltip => Loc.Instance.HomeRwShareIndicatorTooltip;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsAgentUnresponsive))]
    [NotifyPropertyChangedFor(nameof(ShowAgentOfflineIcon))]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(CanOpenFile))]
    [NotifyPropertyChangedFor(nameof(OpenFileTooltip))]
    [NotifyPropertyChangedFor(nameof(StopTooltip))]
    public partial GuestAgentHealth AgentHealth { get; set; }

    public bool IsNotOutdated => !IsOutdated;

    public bool ShowRestartSpinIcon => !IsBusy && !IsOutdated && IsRestarting;

    public bool ShowStatusDot => !ShowRestartSpinIcon;

    public bool IsAgentUnresponsive => IsRunning && !IsOutdated && !IsRestarting && AgentHealth != GuestAgentHealth.Healthy;

    public bool ShowAgentOfflineIcon => !IsBusy && IsAgentUnresponsive;

    public double NameOpacity => IsOutdated ? 0.58 : 1.0;

    public bool IsBusy => BusyAction != SandboxBusyAction.None;

    public bool IsNotBusy => BusyAction == SandboxBusyAction.None;

    public bool IsDimmed => BusyAction is SandboxBusyAction.Stopping or SandboxBusyAction.Deleting;

    public bool IsPulsing => IsBusy;

    public bool IsDotOn => !IsBusy && !IsOutdated && !IsRestarting && IsRunning && !IsAgentUnresponsive;

    public bool IsDotOff => !IsBusy && !IsOutdated && !IsRestarting && !IsRunning;

    public bool IsDotWarn => !IsBusy && !IsRestarting && (IsOutdated || IsAgentUnresponsive);

    public bool IsDotBlue => IsBusy;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanOpenFile))]
    [NotifyPropertyChangedFor(nameof(CanLaunch))]
    [NotifyPropertyChangedFor(nameof(OpenFileTooltip))]
    [NotifyPropertyChangedFor(nameof(PlayTooltip))]
    public partial bool IsHostEnvironmentBlocked { get; set; }

    public bool CanOpenFile => IsNotBusy && !IsOutdated && !IsRestarting && !IsAgentUnresponsive && !IsHostEnvironmentBlocked;

    public bool CanLaunch => IsNotBusy && !IsOutdated && !IsRestarting && !IsHostEnvironmentBlocked;

    public bool ShowStopButton => IsRunning && !IsBusy && !IsOutdated;

    public bool ShowPlayButton => (!IsRunning || IsOutdated) && !IsBusy;

    public bool ShowQuietMeta => !IsBusy && !IsDragOver;

    public string RestartingTooltip => Loc.Instance.SandboxesStatusRestarting;

    public string OutdatedRowTooltip => Loc.Instance.HomeOutdatedRowTooltip;

    public string AgentUnresponsiveRowTooltip => Loc.Instance.AgentUnresponsiveRowTooltip;

    public string OpenFileTooltip => IsHostEnvironmentBlocked
        ? Loc.Instance.HomeEnvBlockedTooltip
        : IsOutdated
            ? Loc.Instance.SandboxesOutdatedActionBlockedTooltip
            : IsRestarting
                ? Loc.Instance.SandboxesStatusRestarting
                : IsAgentUnresponsive
                    ? Loc.Instance.AgentUnavailableControlTooltip
                    : Loc.Instance.HomeOpenFileInSandboxTooltip;

    public string PlayTooltip => IsHostEnvironmentBlocked
        ? Loc.Instance.HomeEnvBlockedTooltip
        : IsOutdated
            ? Loc.Instance.SandboxesOutdatedActionBlockedTooltip
            : IsRestarting
                ? Loc.Instance.SandboxesStatusRestarting
                : Loc.Instance.SandboxesLaunch;

    public string StopTooltip => IsAgentUnresponsive
        ? Loc.Instance.AgentForceStopTooltip
        : Loc.Instance.SandboxesStop;

    public string BusyStatusText => FormatSandboxBusyText(BusyAction, LifecycleMode);

    [ObservableProperty]
    public partial string BorderAccentHex { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasDiskSize))]
    [NotifyPropertyChangedFor(nameof(DiskSizeText))]
    public partial long? DiskSizeBytes { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(WindowCountText))]
    public partial int ActiveWindowCount { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowQuietMeta))]
    public partial bool IsDragOver { get; set; }

    public void Update(
        string name,
        LifecycleMode lifecycleMode,
        NetworkIsolationMode networkMode,
        bool isRunning,
        int activeWindowCount,
        long? diskSizeBytes,
        string borderAccentHex,
        bool isOutdated = false,
        GuestAgentHealth agentHealth = GuestAgentHealth.Healthy,
        bool hasActiveReadWriteShare = false,
        bool isRestarting = false,
        bool isSavedProfile = false)
    {
        Name = name;
        LifecycleMode = lifecycleMode;
        NetworkMode = networkMode;
        IsRunning = isRunning;
        ActiveWindowCount = activeWindowCount;
        DiskSizeBytes = diskSizeBytes;
        BorderAccentHex = string.IsNullOrWhiteSpace(borderAccentHex) ? "#0066CC" : borderAccentHex;
        IsOutdated = isOutdated;
        AgentHealth = agentHealth;
        HasActiveReadWriteShare = hasActiveReadWriteShare;
        IsRestarting = isRestarting;
        IsSavedProfile = isSavedProfile;
    }

    public IconKind NetworkIcon => NetworkMode switch
    {
        NetworkIsolationMode.AirGapped => IconKind.Ban,
        NetworkIsolationMode.InternetOnly => IconKind.Globe,
        NetworkIsolationMode.StandardNat => IconKind.Sliders,
        NetworkIsolationMode.Transparent => IconKind.Network,
        NetworkIsolationMode.VpnTunnel => IconKind.Lock,
        _ => IconKind.Globe,
    };

    public string NetworkTooltip => NetworkMode switch
    {
        NetworkIsolationMode.AirGapped => Loc.Instance.NetworkModeAirGappedTitle,
        NetworkIsolationMode.InternetOnly => Loc.Instance.NetworkModeInternetOnlyTitle,
        NetworkIsolationMode.StandardNat => Loc.Instance.NetworkModeStandardNatTitle,
        NetworkIsolationMode.Transparent => Loc.Instance.NetworkModeTransparentTitle,
        NetworkIsolationMode.VpnTunnel => Loc.Instance.NetworkModeVpnTunnelTitle,
        _ => Loc.Instance.NetworkModeInternetOnlyTitle,
    };

    public string WindowCountText => SandvisorLocalizer.Format("Home.ActiveWindowsFormat", ActiveWindowCount);

    public bool HasDiskSize => DiskSizeBytes is > 0;

    public string DiskSizeText => DiskSizeBytes is > 0 ? FormatDiskBytes(DiskSizeBytes.Value) : string.Empty;

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(NetworkTooltip));
        OnPropertyChanged(nameof(WindowCountText));
        OnPropertyChanged(nameof(DiskSizeText));
        OnPropertyChanged(nameof(BusyStatusText));
        OnPropertyChanged(nameof(RestartingTooltip));
        OnPropertyChanged(nameof(OutdatedRowTooltip));
        OnPropertyChanged(nameof(AgentUnresponsiveRowTooltip));
        OnPropertyChanged(nameof(OpenFileTooltip));
        OnPropertyChanged(nameof(PlayTooltip));
        OnPropertyChanged(nameof(StopTooltip));
        OnPropertyChanged(nameof(ReadWriteShareTooltip));
    }

    internal static string FormatSandboxBusyText(SandboxBusyAction action, LifecycleMode lifecycle)
    {
        return action switch
        {
            SandboxBusyAction.Starting => Loc.Instance.SandboxesStatusStarting,
            SandboxBusyAction.Stopping => lifecycle == LifecycleMode.Ephemeral
                ? Loc.Instance.SandboxesStatusCleaning
                : Loc.Instance.SandboxesStatusStopping,
            SandboxBusyAction.SavingState => Loc.Instance.SandboxesStatusSavingState,
            SandboxBusyAction.CreatingSnapshot => Loc.Instance.SandboxesStatusCreatingSnapshot,
            SandboxBusyAction.RestoringSnapshot => Loc.Instance.SandboxesStatusRestoringSnapshot,
            SandboxBusyAction.Compacting => Loc.Instance.SandboxesStatusCompacting,
            SandboxBusyAction.Deleting => Loc.Instance.SandboxesStatusDeleting,
            _ => string.Empty,
        };
    }

    internal static string FormatDiskBytes(long bytes)
    {
        double megabytes = bytes / (1024.0 * 1024.0);
        if (megabytes >= 1024.0)
        {
            return Loc.FormatApp("Home.SizeGbFormat", megabytes / 1024.0);
        }

        return Loc.FormatApp("Home.SizeMbFormat", Math.Max(1.0, megabytes));
    }
}

public sealed partial class SandboxListItemViewModel : ObservableObject
{
    public SandboxListItemViewModel(
        SandboxProfile profile,
        bool isRunning,
        bool isTemporaryEphemeral = false,
        bool canSaveState = false,
        bool hasPlan9Device = false,
        bool isOutdated = false,
        GuestAgentHealth agentHealth = GuestAgentHealth.Healthy,
        bool hasGpuPv = false,
        bool hasPendingHardwareRestart = false,
        bool hasActiveReadWriteShare = false,
        bool isRestarting = false)
    {
        Profile = profile;
        IsRunning = isRunning;
        IsTemporaryEphemeral = isTemporaryEphemeral;
        CanSaveState = canSaveState;
        HasPlan9Device = hasPlan9Device;
        IsOutdated = isOutdated;
        AgentHealth = agentHealth;
        HasGpuPv = hasGpuPv;
        HasPendingHardwareRestart = hasPendingHardwareRestart;
        HasActiveReadWriteShare = hasActiveReadWriteShare;
        IsRestarting = isRestarting;
    }

    public bool IsTemporaryEphemeral { get; }

    public bool IsPersistentProfile => !IsTemporaryEphemeral;

    [ObservableProperty]
    public partial bool CanSaveState { get; set; }

    [ObservableProperty]
    public partial bool HasPlan9Device { get; set; }

    [ObservableProperty]
    public partial bool HasGpuPv { get; set; }

    [ObservableProperty]
    public partial bool HasPendingHardwareRestart { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Id))]
    [NotifyPropertyChangedFor(nameof(Name))]
    [NotifyPropertyChangedFor(nameof(LifecycleMode))]
    [NotifyPropertyChangedFor(nameof(BorderAccentHex))]
    [NotifyPropertyChangedFor(nameof(PinnedOnHome))]
    [NotifyPropertyChangedFor(nameof(HasSavedState))]
    [NotifyPropertyChangedFor(nameof(ShowSavedStateBadge))]
    [NotifyPropertyChangedFor(nameof(NetworkIcon))]
    [NotifyPropertyChangedFor(nameof(NetworkTooltip))]
    [NotifyPropertyChangedFor(nameof(StatusText))]
    [NotifyPropertyChangedFor(nameof(DotTooltip))]
    [NotifyPropertyChangedFor(nameof(ListItemTooltip))]
    [NotifyPropertyChangedFor(nameof(SubtitleText))]
    public partial SandboxProfile Profile { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsNotRunning))]
    [NotifyPropertyChangedFor(nameof(IsAgentUnresponsive))]
    [NotifyPropertyChangedFor(nameof(ShowAgentOfflineIcon))]
    [NotifyPropertyChangedFor(nameof(ShowReadWriteShareIcon))]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    [NotifyPropertyChangedFor(nameof(IsDotOff))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(ShowSavedStateBadge))]
    [NotifyPropertyChangedFor(nameof(StatusText))]
    [NotifyPropertyChangedFor(nameof(DotTooltip))]
    [NotifyPropertyChangedFor(nameof(ListItemTooltip))]
    [NotifyPropertyChangedFor(nameof(SubtitleText))]
    public partial bool IsRunning { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsBusy))]
    [NotifyPropertyChangedFor(nameof(IsNotBusy))]
    [NotifyPropertyChangedFor(nameof(IsDimmed))]
    [NotifyPropertyChangedFor(nameof(IsPulsing))]
    [NotifyPropertyChangedFor(nameof(ShowRestartSpinIcon))]
    [NotifyPropertyChangedFor(nameof(ShowStatusDot))]
    [NotifyPropertyChangedFor(nameof(ShowAgentOfflineIcon))]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    [NotifyPropertyChangedFor(nameof(IsDotOff))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(IsDotBlue))]
    [NotifyPropertyChangedFor(nameof(BusyStatusText))]
    [NotifyPropertyChangedFor(nameof(StatusText))]
    [NotifyPropertyChangedFor(nameof(DotTooltip))]
    [NotifyPropertyChangedFor(nameof(ListItemTooltip))]
    [NotifyPropertyChangedFor(nameof(SubtitleText))]
    public partial SandboxBusyAction BusyAction { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowRestartSpinIcon))]
    [NotifyPropertyChangedFor(nameof(ShowStatusDot))]
    [NotifyPropertyChangedFor(nameof(IsAgentUnresponsive))]
    [NotifyPropertyChangedFor(nameof(ShowAgentOfflineIcon))]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    [NotifyPropertyChangedFor(nameof(IsDotOff))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(StatusText))]
    [NotifyPropertyChangedFor(nameof(DotTooltip))]
    [NotifyPropertyChangedFor(nameof(ListItemTooltip))]
    [NotifyPropertyChangedFor(nameof(SubtitleText))]
    public partial bool IsRestarting { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsNotOutdated))]
    [NotifyPropertyChangedFor(nameof(ShowRestartSpinIcon))]
    [NotifyPropertyChangedFor(nameof(ShowStatusDot))]
    [NotifyPropertyChangedFor(nameof(IsAgentUnresponsive))]
    [NotifyPropertyChangedFor(nameof(ShowAgentOfflineIcon))]
    [NotifyPropertyChangedFor(nameof(ShowReadWriteShareIcon))]
    [NotifyPropertyChangedFor(nameof(NameOpacity))]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    [NotifyPropertyChangedFor(nameof(IsDotOff))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(ShowTemporaryBadge))]
    [NotifyPropertyChangedFor(nameof(ShowSavedStateBadge))]
    [NotifyPropertyChangedFor(nameof(StatusText))]
    [NotifyPropertyChangedFor(nameof(DotTooltip))]
    [NotifyPropertyChangedFor(nameof(ListItemTooltip))]
    [NotifyPropertyChangedFor(nameof(SubtitleText))]
    public partial bool IsOutdated { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowReadWriteShareIcon))]
    public partial bool HasActiveReadWriteShare { get; set; }

    public bool ShowReadWriteShareIcon => IsRunning && !IsOutdated && HasActiveReadWriteShare;

    public string ReadWriteShareTooltip => Loc.Instance.HomeRwShareIndicatorTooltip;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsAgentUnresponsive))]
    [NotifyPropertyChangedFor(nameof(ShowAgentOfflineIcon))]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(StatusText))]
    [NotifyPropertyChangedFor(nameof(DotTooltip))]
    [NotifyPropertyChangedFor(nameof(ListItemTooltip))]
    [NotifyPropertyChangedFor(nameof(SubtitleText))]
    public partial GuestAgentHealth AgentHealth { get; set; }

    [ObservableProperty]
    public partial bool IsSelected { get; set; }

    public string Id => Profile.Id;

    public string Name => Profile.Name;

    public LifecycleMode LifecycleMode => Profile.LifecycleMode;

    public string BorderAccentHex => string.IsNullOrWhiteSpace(Profile.BorderAccentHex)
        ? "#0066CC"
        : Profile.BorderAccentHex;

    public bool PinnedOnHome => Profile.PinnedOnHome;

    public bool IsNotRunning => !IsRunning;

    public bool IsNotOutdated => !IsOutdated;

    public bool ShowRestartSpinIcon => !IsBusy && !IsOutdated && IsRestarting;

    public bool ShowStatusDot => !ShowRestartSpinIcon;

    public bool IsAgentUnresponsive => IsRunning && !IsOutdated && !IsRestarting && AgentHealth != GuestAgentHealth.Healthy;

    public bool ShowAgentOfflineIcon => !IsBusy && IsAgentUnresponsive;

    public double NameOpacity => IsOutdated ? 0.58 : 1.0;

    public bool IsBusy => BusyAction != SandboxBusyAction.None;

    public bool IsNotBusy => BusyAction == SandboxBusyAction.None;

    public bool IsDimmed => BusyAction is SandboxBusyAction.Stopping or SandboxBusyAction.Deleting;

    public bool IsPulsing => IsBusy;

    public bool IsDotOn => !IsBusy && !IsOutdated && !IsRestarting && IsRunning && !IsAgentUnresponsive;

    public bool IsDotOff => !IsBusy && !IsOutdated && !IsRestarting && !IsRunning;

    public bool IsDotWarn => !IsBusy && !IsRestarting && (IsOutdated || IsAgentUnresponsive);

    public bool IsDotBlue => IsBusy;

    public string BusyStatusText => HomeSandboxRowViewModel.FormatSandboxBusyText(BusyAction, LifecycleMode);

    public bool HasSavedState => !IsTemporaryEphemeral && !string.IsNullOrWhiteSpace(Profile.SavedStateFilePath);

    public bool ShowTemporaryBadge => !IsOutdated && IsTemporaryEphemeral;

    public bool ShowSavedStateBadge => !IsOutdated && !IsRunning && HasSavedState;

    public string OutdatedIconTooltip => Loc.Instance.SandboxesOutdatedIconTooltip;

    public string AgentOfflineIconTooltip => Loc.Instance.AgentUnresponsiveRowTooltip;

    public IconKind NetworkIcon => (Profile.Network?.Mode ?? NetworkIsolationMode.InternetOnly) switch
    {
        NetworkIsolationMode.AirGapped => IconKind.Ban,
        NetworkIsolationMode.InternetOnly => IconKind.Globe,
        NetworkIsolationMode.StandardNat => IconKind.Sliders,
        NetworkIsolationMode.Transparent => IconKind.Network,
        NetworkIsolationMode.VpnTunnel => IconKind.Lock,
        _ => IconKind.Globe,
    };

    public string NetworkTooltip => (Profile.Network?.Mode ?? NetworkIsolationMode.InternetOnly) switch
    {
        NetworkIsolationMode.AirGapped => Loc.Instance.NetworkModeAirGappedTitle,
        NetworkIsolationMode.InternetOnly => Loc.Instance.NetworkModeInternetOnlyTitle,
        NetworkIsolationMode.StandardNat => Loc.Instance.NetworkModeStandardNatTitle,
        NetworkIsolationMode.Transparent => Loc.Instance.NetworkModeTransparentTitle,
        NetworkIsolationMode.VpnTunnel => Loc.Instance.NetworkModeVpnTunnelTitle,
        _ => Loc.Instance.NetworkModeInternetOnlyTitle,
    };

    public string TemporaryBadgeTooltip => Loc.Instance.SandboxesTempBadgeTooltip;

    public string SavedStateBadgeTooltip => Loc.Instance.SandboxesSavedStateBadgeTooltip;

    public string StatusText => IsBusy
        ? BusyStatusText
        : IsOutdated
            ? Loc.Instance.SandboxesStatusOutdated
            : IsRestarting
                ? Loc.Instance.SandboxesStatusRestarting
                : IsAgentUnresponsive
                    ? Loc.Instance.AgentUnresponsiveStatusLabel
                    : IsRunning
                        ? Loc.Instance.SandboxesStatusRunning
                        : HasSavedState
                            ? Loc.Instance.SandboxesStatusHibernated
                            : Loc.Instance.SandboxesStatusSaved;

    public string DotTooltip => IsOutdated && !IsBusy
        ? Loc.Instance.SandboxesOutdatedIconTooltip
        : IsRestarting && !IsBusy
            ? Loc.Instance.SandboxesStatusRestarting
            : IsAgentUnresponsive && !IsBusy
                ? Loc.Instance.AgentUnresponsiveRowTooltip
                : StatusText;

    public string ListItemTooltip => IsOutdated && !IsBusy
        ? $"{Name} — {Loc.Instance.SandboxesOutdatedIconTooltip}"
        : IsAgentUnresponsive && !IsBusy
            ? $"{Name} — {Loc.Instance.AgentUnresponsiveShort}"
            : $"{Name} ({StatusText})";

    public string SubtitleText => IsBusy
        ? BusyStatusText
        : $"{StatusText} — {FormatShortNetworkMode(Profile.Network?.Mode ?? NetworkIsolationMode.InternetOnly)}";

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(BusyStatusText));
        OnPropertyChanged(nameof(StatusText));
        OnPropertyChanged(nameof(DotTooltip));
        OnPropertyChanged(nameof(ListItemTooltip));
        OnPropertyChanged(nameof(NetworkTooltip));
        OnPropertyChanged(nameof(TemporaryBadgeTooltip));
        OnPropertyChanged(nameof(SavedStateBadgeTooltip));
        OnPropertyChanged(nameof(OutdatedIconTooltip));
        OnPropertyChanged(nameof(AgentOfflineIconTooltip));
        OnPropertyChanged(nameof(ReadWriteShareTooltip));
        OnPropertyChanged(nameof(SubtitleText));
    }

    public override string ToString()
    {
        return Name;
    }

    internal static string FormatShortNetworkMode(NetworkIsolationMode mode)
    {
        return mode switch
        {
            NetworkIsolationMode.AirGapped => Loc.Instance.NetworkModeAirGappedShort,
            NetworkIsolationMode.StandardNat => Loc.Instance.NetworkModeStandardNatShort,
            NetworkIsolationMode.Transparent => Loc.Instance.NetworkModeTransparentShort,
            NetworkIsolationMode.VpnTunnel => Loc.Instance.NetworkModeVpnTunnelShort,
            _ => Loc.Instance.NetworkModeInternetOnlyShort,
        };
    }
}

public sealed partial class SharedFolderItemViewModel : ObservableObject
{
    public SharedFolderItemViewModel(SharedFolderRule rule)
    {
        Id = rule.Id;
        HostPath = rule.HostPath;
        GuestMountPath = rule.GuestMountPath;
        IsFile = rule.IsFile;
        UseSingleCopy = rule.UseSingleCopy;
        ReadOnly = rule.IsFile && !rule.UseSingleCopy ? true : rule.ReadOnly;
    }

    public string Id { get; }

    public string HostPath { get; }

    public string GuestMountPath { get; }

    public bool IsFile { get; }

    public IconKind ItemIcon => IsFile ? IconKind.File : IconKind.Folder;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(SummaryText))]
    public partial bool UseSingleCopy { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(SummaryText))]
    public partial bool ReadOnly { get; set; }

    public string SummaryText
    {
        get
        {
            string access = ReadOnly ? Loc.Instance.SandboxesReadOnly : Loc.Instance.SandboxesReadWrite;
            string transport = UseSingleCopy ? Loc.Instance.SandboxesSingleCopyMode : Loc.Instance.SandboxesPlan9Mode;
            return Loc.FormatApp("Sandboxes.ShareSummaryFormat", GuestMountPath, access, transport);
        }
    }

    public SharedFolderRule ToRule()
    {
        bool enforcedReadOnly = IsFile && !UseSingleCopy ? true : ReadOnly;
        return new SharedFolderRule(Id, HostPath, GuestMountPath, enforcedReadOnly, UseSingleCopy, IsFile);
    }

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(SummaryText));
    }
}

public sealed partial class SessionMountItemViewModel : ObservableObject
{
    public SessionMountItemViewModel(SessionMountInfo info)
    {
        ShareId = info.ShareId;
        HostPath = info.HostPath;
        GuestMountPoint = info.GuestMountPath;
        IsFile = info.IsFile;
        ReadOnly = info.ReadOnly;
        MountedAtUtc = info.MountedAtUtc;

        string trimmed = Path.TrimEndingDirectorySeparator(info.HostPath);
        string leaf = Path.GetFileName(trimmed);
        DisplayName = string.IsNullOrWhiteSpace(leaf) ? info.HostPath : leaf;
    }

    public string ShareId { get; }

    public string HostPath { get; }

    public string GuestMountPoint { get; }

    public string DisplayName { get; }

    public bool IsFile { get; }

    public bool ReadOnly { get; }

    public bool IsReadOnly => ReadOnly;

    public bool IsReadWrite => !ReadOnly;

    public DateTimeOffset MountedAtUtc { get; }

    public IconKind ItemIcon => IsFile ? IconKind.File : IconKind.Folder;

    public string AccessTooltip => ReadOnly
        ? Loc.Instance.SandboxesSessionMountRoTooltip
        : Loc.Instance.SandboxesSessionMountRwTooltip;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanUnmount))]
    [NotifyPropertyChangedFor(nameof(UnmountButtonLabel))]
    public partial bool IsUnmounting { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(UnmountButtonLabel))]
    public partial bool IsConfirmingRwUnmount { get; set; }

    public bool CanUnmount => !IsUnmounting;

    public string UnmountButtonLabel => IsUnmounting
        ? Loc.Instance.SandboxesSessionMountUnmounting
        : IsConfirmingRwUnmount
            ? Loc.Instance.SandboxesSessionMountConfirmUnmountRw
            : Loc.Instance.SandboxesSessionMountUnmount;

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(AccessTooltip));
        OnPropertyChanged(nameof(UnmountButtonLabel));
    }
}

public sealed partial class SnapshotItemViewModel : ObservableObject
{
    public SnapshotItemViewModel(SnapshotRecord record)
    {
        Record = record;
        FileSizeBytes = record.FileSizeBytes ?? FileSizeHelper.TryReadFileSizeBytes(record.FrozenVhdxPath);
    }

    public SnapshotRecord Record { get; }

    public string Id => Record.Id;

    public string Name => Record.Name;

    public string FrozenVhdxPath => Record.FrozenVhdxPath;

    public long? FileSizeBytes { get; }

    public string CreatedAtDisplay => Record.CreatedAtUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.CurrentCulture);

    public string SubtitleText => FileSizeBytes is > 0
        ? $"{CreatedAtDisplay} — {HomeSandboxRowViewModel.FormatDiskBytes(FileSizeBytes.Value)}"
        : CreatedAtDisplay;

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(SubtitleText));
    }
}

public sealed class PortMappingItemViewModel
{
    public PortMappingItemViewModel(PortMappingRule rule)
    {
        Rule = rule;
    }

    public PortMappingRule Rule { get; }

    public string Protocol => Rule.Protocol;

    public ushort InternalPort => Rule.InternalPort;

    public ushort ExternalPort => Rule.ExternalPort;

    public string MappingDisplay => $"{Rule.Protocol}  {Rule.InternalPort} → {Rule.ExternalPort}";
}

public sealed partial class AdapterOptionItem : ObservableObject
{
    public AdapterOptionItem(string? adapterName)
    {
        AdapterName = adapterName;
    }

    public string? AdapterName { get; }

    public string Label => string.IsNullOrWhiteSpace(AdapterName)
        ? Loc.Instance.NetworkExternalAdapterAuto
        : AdapterName;

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Label));
    }

    public override string ToString()
    {
        return Label;
    }
}

public sealed partial class VpnAdapterOptionItem : ObservableObject
{
    public VpnAdapterOptionItem(HostVpnAdapterInfo adapter, bool isMissing = false)
    {
        Adapter = adapter;
        IsMissing = isMissing;
    }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Id))]
    [NotifyPropertyChangedFor(nameof(Name))]
    [NotifyPropertyChangedFor(nameof(IsUp))]
    [NotifyPropertyChangedFor(nameof(IsDisconnected))]
    [NotifyPropertyChangedFor(nameof(HasDefaultRoute))]
    [NotifyPropertyChangedFor(nameof(DisplayIp))]
    [NotifyPropertyChangedFor(nameof(Label))]
    [NotifyPropertyChangedFor(nameof(StatusText))]
    public partial HostVpnAdapterInfo Adapter { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsUp))]
    [NotifyPropertyChangedFor(nameof(IsDisconnected))]
    [NotifyPropertyChangedFor(nameof(HasDefaultRoute))]
    [NotifyPropertyChangedFor(nameof(Label))]
    [NotifyPropertyChangedFor(nameof(StatusText))]
    public partial bool IsMissing { get; set; }

    public string Id => Adapter.Id;

    public string Name => Adapter.Name;

    public bool IsUp => !IsMissing && Adapter.IsUp;

    public bool IsDisconnected => !IsUp;

    public bool HasDefaultRoute => !IsMissing && Adapter.HasDefaultRoute;

    public string? DisplayIp => !string.IsNullOrWhiteSpace(Adapter.Ipv4Address)
        ? Adapter.Ipv4Address
        : Adapter.Ipv6Address;

    public string Label
    {
        get
        {
            if (IsMissing)
            {
                return $"{Adapter.Name} ({Loc.Instance.NetworkVpnAdapterNotFoundShort})";
            }

            if (Adapter.IsUp)
            {
                return !string.IsNullOrWhiteSpace(DisplayIp)
                    ? $"{Adapter.Name} ({DisplayIp})"
                    : Adapter.Name;
            }

            return $"{Adapter.Name} ({Loc.Instance.NetworkVpnAdapterDisconnectedShort})";
        }
    }

    public string StatusText
    {
        get
        {
            if (IsMissing)
            {
                return Loc.Instance.NetworkVpnStatusMissing;
            }

            if (!Adapter.IsUp)
            {
                return Loc.Instance.NetworkVpnStatusDisconnected;
            }

            if (!Adapter.HasDefaultRoute)
            {
                return !string.IsNullOrWhiteSpace(DisplayIp)
                    ? Loc.FormatApp("Network.VpnStatusConnectedSplitTunnelIpFormat", DisplayIp)
                    : Loc.Instance.NetworkVpnStatusConnectedSplitTunnel;
            }

            return !string.IsNullOrWhiteSpace(DisplayIp)
                ? Loc.FormatApp("Network.VpnStatusConnectedIpFormat", DisplayIp)
                : Loc.Instance.NetworkVpnStatusConnected;
        }
    }

    public bool Update(HostVpnAdapterInfo adapter, bool isMissing)
    {
        bool changed = !Equals(Adapter, adapter) || IsMissing != isMissing;
        if (!changed)
        {
            return false;
        }

        Adapter = adapter;
        IsMissing = isMissing;
        return true;
    }

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Label));
        OnPropertyChanged(nameof(StatusText));
    }

    public override string ToString()
    {
        return Label;
    }

    public static bool ReconcileInPlace(
        ObservableCollection<VpnAdapterOptionItem> target,
        IReadOnlyList<HostVpnAdapterInfo> discovered,
        string? preserveAdapterId = null,
        string? preserveAdapterName = null)
    {
        List<(HostVpnAdapterInfo Adapter, bool IsMissing)> desired = new(discovered.Count + 1);
        HashSet<string> seenIds = new(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < discovered.Count; i++)
        {
            HostVpnAdapterInfo info = discovered[i];
            if (string.IsNullOrWhiteSpace(info.Id) && string.IsNullOrWhiteSpace(info.Name))
            {
                continue;
            }

            string key = !string.IsNullOrWhiteSpace(info.Id) ? info.Id : info.Name;
            if (!seenIds.Add(key))
            {
                continue;
            }

            desired.Add((info, false));
        }

        if ((!string.IsNullOrWhiteSpace(preserveAdapterId) || !string.IsNullOrWhiteSpace(preserveAdapterName))
            && !ContainsMatching(desired, preserveAdapterId, preserveAdapterName))
        {
            string fallbackId = !string.IsNullOrWhiteSpace(preserveAdapterId)
                ? preserveAdapterId.Trim()
                : preserveAdapterName!.Trim();
            string fallbackName = !string.IsNullOrWhiteSpace(preserveAdapterName)
                ? preserveAdapterName.Trim()
                : preserveAdapterId!.Trim();
            desired.Add((
                new HostVpnAdapterInfo(
                    Id: fallbackId,
                    Name: fallbackName,
                    Description: string.Empty,
                    IsUp: false,
                    IsLikelyVpn: true,
                    HasDefaultRoute: false),
                true));
        }

        bool changed = false;

        for (int i = target.Count - 1; i >= 0; i--)
        {
            if (FindDesiredIndex(desired, target[i].Id) < 0)
            {
                target.RemoveAt(i);
                changed = true;
            }
        }

        for (int i = 0; i < desired.Count; i++)
        {
            (HostVpnAdapterInfo wantedAdapter, bool wantedMissing) = desired[i];
            int existingIdx = FindTargetIndex(target, wantedAdapter.Id);
            if (existingIdx < 0)
            {
                target.Insert(i, new VpnAdapterOptionItem(wantedAdapter, wantedMissing));
                changed = true;
            }
            else
            {
                if (target[existingIdx].Update(wantedAdapter, wantedMissing))
                {
                    changed = true;
                }

                if (existingIdx != i && i < target.Count)
                {
                    target.Move(existingIdx, i);
                    changed = true;
                }
            }
        }

        return changed;
    }

    public static VpnAdapterOptionItem? FindMatching(
        IReadOnlyList<VpnAdapterOptionItem> options,
        string? adapterId,
        string? adapterName)
    {
        if (!string.IsNullOrWhiteSpace(adapterId))
        {
            for (int i = 0; i < options.Count; i++)
            {
                if (string.Equals(options[i].Id, adapterId, StringComparison.OrdinalIgnoreCase))
                {
                    return options[i];
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(adapterName))
        {
            for (int i = 0; i < options.Count; i++)
            {
                if (string.Equals(options[i].Name, adapterName, StringComparison.OrdinalIgnoreCase))
                {
                    return options[i];
                }
            }
        }

        return null;
    }

    public static VpnAdapterOptionItem? PickDefaultOption(IReadOnlyList<VpnAdapterOptionItem> options)
    {
        for (int i = 0; i < options.Count; i++)
        {
            if (options[i].Adapter.IsLikelyVpn && options[i].IsUp)
            {
                return options[i];
            }
        }

        for (int i = 0; i < options.Count; i++)
        {
            if (options[i].IsUp)
            {
                return options[i];
            }
        }

        for (int i = 0; i < options.Count; i++)
        {
            if (options[i].Adapter.IsLikelyVpn && !options[i].IsMissing)
            {
                return options[i];
            }
        }

        return options.Count > 0 ? options[0] : null;
    }

    private static bool ContainsMatching(
        List<(HostVpnAdapterInfo Adapter, bool IsMissing)> list,
        string? adapterId,
        string? adapterName)
    {
        for (int i = 0; i < list.Count; i++)
        {
            HostVpnAdapterInfo item = list[i].Adapter;
            if (!string.IsNullOrWhiteSpace(adapterId)
                && string.Equals(item.Id, adapterId, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (!string.IsNullOrWhiteSpace(adapterName)
                && string.Equals(item.Name, adapterName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static int FindDesiredIndex(
        List<(HostVpnAdapterInfo Adapter, bool IsMissing)> desired,
        string id)
    {
        for (int i = 0; i < desired.Count; i++)
        {
            if (string.Equals(desired[i].Adapter.Id, id, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }

    private static int FindTargetIndex(ObservableCollection<VpnAdapterOptionItem> target, string id)
    {
        for (int i = 0; i < target.Count; i++)
        {
            if (string.Equals(target[i].Id, id, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }
}

public sealed class TemplateMicroIconItem
{
    public TemplateMicroIconItem(
        IImage? iconBitmap,
        string fallbackGlyph,
        bool needsLightBackdrop,
        string tooltip)
    {
        IconBitmap = iconBitmap;
        FallbackGlyph = fallbackGlyph;
        NeedsLightBackdrop = needsLightBackdrop;
        Tooltip = tooltip;
    }

    public IImage? IconBitmap { get; }

    public string FallbackGlyph { get; }

    public bool NeedsLightBackdrop { get; }

    public string Tooltip { get; }
}

public sealed partial class TemplateItemViewModel : ObservableObject
{
    public TemplateItemViewModel(
        SoftwareTemplateRecord record,
        string? baseImageName,
        int runningSandboxCount,
        int dependentSandboxCount = 0,
        bool isMaintenanceOpen = false,
        bool isOutdated = false,
        bool isEditorDesktopOpen = false)
    {
        Record = record;
        BaseImageName = string.IsNullOrWhiteSpace(baseImageName) ? record.BaseImageId : baseImageName;
        RunningSandboxCount = runningSandboxCount;
        DependentSandboxCount = dependentSandboxCount;
        IsMaintenanceOpen = isMaintenanceOpen;
        IsEditorDesktopOpen = isMaintenanceOpen && isEditorDesktopOpen;
        IsOutdated = isOutdated;
        DiskSizeBytes = record.FileSizeBytes ?? FileSizeHelper.TryReadFileSizeBytes(record.VhdxPath);
    }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Id))]
    [NotifyPropertyChangedFor(nameof(Name))]
    [NotifyPropertyChangedFor(nameof(Description))]
    [NotifyPropertyChangedFor(nameof(BaseImageId))]
    [NotifyPropertyChangedFor(nameof(IsSealedReadOnly))]
    [NotifyPropertyChangedFor(nameof(IsDraft))]
    [NotifyPropertyChangedFor(nameof(CanSeal))]
    [NotifyPropertyChangedFor(nameof(CanEdit))]
    [NotifyPropertyChangedFor(nameof(CanClone))]
    [NotifyPropertyChangedFor(nameof(CanDelete))]
    [NotifyPropertyChangedFor(nameof(CanRename))]
    [NotifyPropertyChangedFor(nameof(EditTooltip))]
    [NotifyPropertyChangedFor(nameof(DeleteTooltip))]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(IsDotBlue))]
    [NotifyPropertyChangedFor(nameof(SubtitleText))]
    [NotifyPropertyChangedFor(nameof(IsSubtitleWarn))]
    [NotifyPropertyChangedFor(nameof(IsSubtitleBlue))]
    [NotifyPropertyChangedFor(nameof(IsSubtitleNormal))]
    [NotifyPropertyChangedFor(nameof(ShowOpenDesktopButton))]
    public partial SoftwareTemplateRecord Record { get; set; }

    public string Id => Record.Id;

    public string Name => Record.Name;

    public string Description => Record.Description;

    public string BaseImageId => Record.BaseImageId;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(SubtitleText))]
    public partial string BaseImageName { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(DiskSizeText))]
    public partial long? DiskSizeBytes { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(RunningSandboxCountText))]
    [NotifyPropertyChangedFor(nameof(HasRunningSandboxes))]
    [NotifyPropertyChangedFor(nameof(HasZeroRunningSandboxes))]
    [NotifyPropertyChangedFor(nameof(RunningTooltip))]
    [NotifyPropertyChangedFor(nameof(CanDelete))]
    [NotifyPropertyChangedFor(nameof(DeleteTooltip))]
    public partial int RunningSandboxCount { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(DependentSandboxCountText))]
    [NotifyPropertyChangedFor(nameof(HasDependentSandboxes))]
    [NotifyPropertyChangedFor(nameof(HasZeroDependentSandboxes))]
    [NotifyPropertyChangedFor(nameof(DependentTooltip))]
    [NotifyPropertyChangedFor(nameof(CanEdit))]
    [NotifyPropertyChangedFor(nameof(CanDelete))]
    [NotifyPropertyChangedFor(nameof(EditTooltip))]
    [NotifyPropertyChangedFor(nameof(DeleteTooltip))]
    [NotifyPropertyChangedFor(nameof(ShowOpenDesktopButton))]
    public partial int DependentSandboxCount { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsActiveHighlight))]
    [NotifyPropertyChangedFor(nameof(IsPulsing))]
    [NotifyPropertyChangedFor(nameof(CanSeal))]
    [NotifyPropertyChangedFor(nameof(CanEdit))]
    [NotifyPropertyChangedFor(nameof(CanClone))]
    [NotifyPropertyChangedFor(nameof(CanDelete))]
    [NotifyPropertyChangedFor(nameof(EditTooltip))]
    [NotifyPropertyChangedFor(nameof(DeleteTooltip))]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(IsDotBlue))]
    [NotifyPropertyChangedFor(nameof(SubtitleText))]
    [NotifyPropertyChangedFor(nameof(IsSubtitleWarn))]
    [NotifyPropertyChangedFor(nameof(IsSubtitleBlue))]
    [NotifyPropertyChangedFor(nameof(IsSubtitleNormal))]
    [NotifyPropertyChangedFor(nameof(ShowOpenDesktopButton))]
    [NotifyPropertyChangedFor(nameof(OpenDesktopButtonText))]
    public partial bool IsMaintenanceOpen { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(SubtitleText))]
    [NotifyPropertyChangedFor(nameof(IsSubtitleBlue))]
    [NotifyPropertyChangedFor(nameof(IsSubtitleWarn))]
    [NotifyPropertyChangedFor(nameof(IsSubtitleNormal))]
    public partial bool IsEditorDesktopOpen { get; set; }

    /// <summary>
    /// Gets or sets whether Windows in the template editor is restarting, for example to finish an installation.
    /// The desktop window comes back by itself.
    /// </summary>
    public bool IsEditorRestarting { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsNotOutdated))]
    [NotifyPropertyChangedFor(nameof(OutdatedDimOpacity))]
    [NotifyPropertyChangedFor(nameof(CanSeal))]
    [NotifyPropertyChangedFor(nameof(CanEdit))]
    [NotifyPropertyChangedFor(nameof(CanClone))]
    [NotifyPropertyChangedFor(nameof(CanDelete))]
    [NotifyPropertyChangedFor(nameof(CanRename))]
    [NotifyPropertyChangedFor(nameof(EditTooltip))]
    [NotifyPropertyChangedFor(nameof(CloneTooltip))]
    [NotifyPropertyChangedFor(nameof(DeleteTooltip))]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(SubtitleText))]
    [NotifyPropertyChangedFor(nameof(IsSubtitleWarn))]
    [NotifyPropertyChangedFor(nameof(IsSubtitleNormal))]
    [NotifyPropertyChangedFor(nameof(ShowOpenDesktopButton))]
    public partial bool IsOutdated { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsBusy))]
    [NotifyPropertyChangedFor(nameof(IsNotBusy))]
    [NotifyPropertyChangedFor(nameof(IsActiveHighlight))]
    [NotifyPropertyChangedFor(nameof(IsPulsing))]
    [NotifyPropertyChangedFor(nameof(IsDimmed))]
    [NotifyPropertyChangedFor(nameof(OutdatedDimOpacity))]
    [NotifyPropertyChangedFor(nameof(CanSeal))]
    [NotifyPropertyChangedFor(nameof(CanEdit))]
    [NotifyPropertyChangedFor(nameof(CanOpenSoftwareModal))]
    [NotifyPropertyChangedFor(nameof(CanClone))]
    [NotifyPropertyChangedFor(nameof(CanDelete))]
    [NotifyPropertyChangedFor(nameof(CanRename))]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(IsDotBlue))]
    [NotifyPropertyChangedFor(nameof(BusyStatusText))]
    [NotifyPropertyChangedFor(nameof(ShowOpenDesktopButton))]
    public partial TemplateBusyAction BusyAction { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsBusy))]
    [NotifyPropertyChangedFor(nameof(IsNotBusy))]
    [NotifyPropertyChangedFor(nameof(IsActiveHighlight))]
    [NotifyPropertyChangedFor(nameof(IsPulsing))]
    [NotifyPropertyChangedFor(nameof(CanSeal))]
    [NotifyPropertyChangedFor(nameof(CanOpenSoftwareModal))]
    [NotifyPropertyChangedFor(nameof(CanClone))]
    [NotifyPropertyChangedFor(nameof(CanDelete))]
    [NotifyPropertyChangedFor(nameof(CanRename))]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(IsDotBlue))]
    [NotifyPropertyChangedFor(nameof(BusyStatusText))]
    [NotifyPropertyChangedFor(nameof(ShowOpenDesktopButton))]
    [NotifyPropertyChangedFor(nameof(SubtitleText))]
    [NotifyPropertyChangedFor(nameof(IsSubtitleBlue))]
    [NotifyPropertyChangedFor(nameof(IsSubtitleWarn))]
    [NotifyPropertyChangedFor(nameof(IsSubtitleNormal))]
    public partial bool HasActiveSoftwareJob { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(BusyStatusText))]
    public partial string? ActiveSoftwareJobSummary { get; set; }

    public ObservableCollection<TemplateMicroIconItem> SoftwarePreviewIcons { get; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSoftwareOverflow))]
    [NotifyPropertyChangedFor(nameof(SoftwareOverflowText))]
    public partial int SoftwareOverflowCount { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSoftwarePreviewIcons))]
    public partial int InstalledSoftwareCount { get; set; }

    [ObservableProperty]
    public partial string? SoftwareStripTooltip { get; set; }

    public bool HasSoftwarePreviewIcons => SoftwarePreviewIcons.Count > 0;

    public bool HasSoftwareOverflow => SoftwareOverflowCount > 0;

    public string SoftwareOverflowText => SoftwareOverflowCount > 0
        ? $"+{SoftwareOverflowCount.ToString(CultureInfo.InvariantCulture)}"
        : string.Empty;

    public bool IsNotOutdated => !IsOutdated;

    public bool IsSealedReadOnly => Record.IsSealedReadOnly;

    public bool IsDraft => !Record.IsSealedReadOnly;

    public bool IsBusy => BusyAction != TemplateBusyAction.None || HasActiveSoftwareJob;

    public bool IsNotBusy => !IsBusy;

    public bool IsActiveHighlight => IsMaintenanceOpen || HasActiveSoftwareJob || (BusyAction != TemplateBusyAction.None && BusyAction != TemplateBusyAction.Deleting);

    public bool IsPulsing => IsMaintenanceOpen || IsBusy;

    public bool IsDimmed => BusyAction == TemplateBusyAction.Deleting;

    public double OutdatedDimOpacity => IsOutdated && !IsDimmed ? 0.54 : 1.0;

    public string DependentSandboxCountText => DependentSandboxCount.ToString(CultureInfo.InvariantCulture);

    public bool HasDependentSandboxes => DependentSandboxCount > 0;

    public bool HasZeroDependentSandboxes => DependentSandboxCount == 0;

    public string RunningSandboxCountText => RunningSandboxCount.ToString(CultureInfo.InvariantCulture);

    public bool HasRunningSandboxes => RunningSandboxCount > 0;

    public bool HasZeroRunningSandboxes => RunningSandboxCount == 0;

    public string DiskSizeText => DiskSizeBytes is > 0
        ? HomeSandboxRowViewModel.FormatDiskBytes(DiskSizeBytes.Value)
        : "—";

    public string DependentTooltip => Loc.FormatApp("Library.UsedBySandboxesFormat", DependentSandboxCount);

    public string RunningTooltip => Loc.FormatApp("Library.RunningCountFormat", RunningSandboxCount);

    public bool CanEdit => !IsOutdated && BusyAction == TemplateBusyAction.None && DependentSandboxCount == 0;

    public bool CanOpenSoftwareModal => !IsOutdated && BusyAction == TemplateBusyAction.None;

    public bool CanRename => !IsOutdated && !IsBusy;

    public bool CanClone => !IsOutdated && !IsBusy && !IsMaintenanceOpen && Record.IsSealedReadOnly;

    public bool CanDelete => IsOutdated
        ? !IsBusy && !IsMaintenanceOpen && RunningSandboxCount == 0
        : !IsBusy && DependentSandboxCount == 0;

    public bool CanSeal => !IsOutdated && (!Record.IsSealedReadOnly || IsMaintenanceOpen) && !IsBusy;

    /// <summary>
    /// Gets whether the row offers the way back to an edit that is not finished.
    /// </summary>
    public bool ShowOpenDesktopButton => CanEdit
        && !IsBusy
        && (IsMaintenanceOpen || (IsDraft && Record.NeedsSoftwareCheck == true));

    public string OpenDesktopButtonText => IsMaintenanceOpen
        ? Loc.Instance.LibraryTemplateOpenDesktopButton
        : Loc.Instance.LibraryTemplateContinueEditButton;

    public TemplateEditorState EditorState => BusyAction switch
    {
        TemplateBusyAction.Finalizing => TemplateEditorState.Locking,
        TemplateBusyAction.OpeningEditor when !IsEditorDesktopOpen => TemplateEditorState.Opening,
        _ when IsEditorDesktopOpen => TemplateEditorState.DesktopOpen,
        _ when IsMaintenanceOpen && IsEditorRestarting => TemplateEditorState.Opening,
        _ when IsMaintenanceOpen => TemplateEditorState.DesktopClosed,
        _ => TemplateEditorState.None,
    };

    public string EditTooltip => IsOutdated
        ? Loc.Instance.LibraryTemplateOutdatedActionBlockedTooltip
        : HasActiveSoftwareJob
            ? Loc.Instance.SoftwareStoreViewProgressTooltip
            : DependentSandboxCount > 0
                ? Loc.Instance.SoftwareStoreViewInventoryOrCloneTooltip
                : IsMaintenanceOpen
                    ? Loc.Instance.LibraryTemplateReopenEditorTooltip
                    : !Record.IsSealedReadOnly
                        ? Loc.Instance.LibraryTemplateContinueEditButton
                        : Loc.Instance.LibraryTemplateEditButton;

    public string CloneTooltip => IsOutdated
        ? Loc.Instance.LibraryTemplateOutdatedActionBlockedTooltip
        : Loc.Instance.LibraryCloneTooltip;

    public string DeleteTooltip => IsOutdated
        ? (RunningSandboxCount > 0 || IsMaintenanceOpen)
            ? Loc.Instance.LibraryDeleteOutdatedTemplateRunningTooltip
            : DependentSandboxCount > 0
                ? Loc.Instance.LibraryDeleteOutdatedTemplateTooltip
                : Loc.Instance.LibraryDeleteTemplateTooltip
        : DependentSandboxCount > 0
            ? Loc.Instance.LibraryTemplateDeleteBlockedTooltip
            : Loc.Instance.LibraryDeleteTemplateTooltip;

    public bool IsDotOn => !IsMaintenanceOpen && !IsBusy && !IsOutdated && !IsDraft;

    public bool IsDotWarn => !IsMaintenanceOpen && !IsBusy && (IsOutdated || IsDraft);

    public bool IsDotBlue => IsMaintenanceOpen || IsBusy;

    public string BusyStatusText => HasActiveSoftwareJob
        ? ActiveSoftwareJobSummary ?? string.Empty
        : BusyAction switch
        {
            TemplateBusyAction.OpeningEditor => Loc.Instance.LibraryTemplateOpeningStatus,
            TemplateBusyAction.Finalizing => Loc.Instance.LibraryTemplateFinalizingStatus,
            TemplateBusyAction.Cloning => Loc.Instance.LibraryTemplateCloningStatus,
            TemplateBusyAction.Deleting => Loc.Instance.LibraryTemplateDeletingStatus,
            _ => string.Empty,
        };

    public void RefreshSoftwareIcons(SoftwareCatalogService? catalog)
    {
        const int MaxPreviewIcons = 4;
        var desired = new List<TemplateMicroIconItem>(MaxPreviewIcons);
        var tooltipNames = new List<string>();
        int totalUserApps = 0;

        if (Record.SoftwareInventory is { Count: > 0 } inventory)
        {
            for (int i = 0; i < inventory.Count; i++)
            {
                TemplateSoftwareEntry entry = inventory[i];
                if (string.Equals(entry.Category, "builtin", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                totalUserApps++;
                tooltipNames.Add(entry.DisplayName);
                if (desired.Count < MaxPreviewIcons)
                {
                    bool lightPlate = entry.NeedsLightBackdrop;
                    IImage? bmp = catalog?.TryGetTemplateEntryIcon(Record.Id, entry, out lightPlate);
                    string glyph = !string.IsNullOrWhiteSpace(entry.DisplayName) ? entry.DisplayName[..1] : "A";
                    desired.Add(new TemplateMicroIconItem(bmp, glyph, lightPlate, entry.DisplayName));
                }
            }
        }
        else if (Record.InstalledSoftware is { Count: > 0 } names)
        {
            for (int i = 0; i < names.Count; i++)
            {
                string name = names[i];
                if (string.IsNullOrWhiteSpace(name))
                {
                    continue;
                }

                totalUserApps++;
                tooltipNames.Add(name);
                if (desired.Count < MaxPreviewIcons)
                {
                    desired.Add(new TemplateMicroIconItem(null, name[..1], false, name));
                }
            }
        }

        // Reconcile SoftwarePreviewIcons in-place so 4-second polling never tears down unchanged icons or tooltips.
        bool changed = desired.Count != SoftwarePreviewIcons.Count;
        if (!changed)
        {
            for (int i = 0; i < desired.Count; i++)
            {
                TemplateMicroIconItem a = SoftwarePreviewIcons[i];
                TemplateMicroIconItem b = desired[i];
                if (!ReferenceEquals(a.IconBitmap, b.IconBitmap)
                    || !string.Equals(a.FallbackGlyph, b.FallbackGlyph, StringComparison.Ordinal)
                    || a.NeedsLightBackdrop != b.NeedsLightBackdrop
                    || !string.Equals(a.Tooltip, b.Tooltip, StringComparison.Ordinal))
                {
                    changed = true;
                    break;
                }
            }
        }

        if (changed)
        {
            SoftwarePreviewIcons.Clear();
            for (int i = 0; i < desired.Count; i++)
            {
                SoftwarePreviewIcons.Add(desired[i]);
            }
        }

        InstalledSoftwareCount = totalUserApps;
        SoftwareOverflowCount = Math.Max(0, totalUserApps - SoftwarePreviewIcons.Count);
        SoftwareStripTooltip = tooltipNames.Count > 0 ? string.Join(", ", tooltipNames) : null;
        OnPropertyChanged(nameof(HasSoftwarePreviewIcons));
    }

    public bool IsSubtitleBlue => !HasActiveSoftwareJob && (IsMaintenanceOpen || IsEditorDesktopOpen);

    public bool IsSubtitleWarn => !HasActiveSoftwareJob && !IsSubtitleBlue && (IsOutdated || !Record.IsSealedReadOnly);

    public bool IsSubtitleNormal => !IsSubtitleBlue && !IsSubtitleWarn;

    public void Update(
        SoftwareTemplateRecord record,
        string? baseImageName,
        int runningSandboxCount,
        int dependentSandboxCount = 0,
        bool isMaintenanceOpen = false,
        bool isOutdated = false,
        bool isEditorDesktopOpen = false)
    {
        Record = record;
        BaseImageName = string.IsNullOrWhiteSpace(baseImageName) ? record.BaseImageId : baseImageName;
        RunningSandboxCount = runningSandboxCount;
        DependentSandboxCount = dependentSandboxCount;
        IsMaintenanceOpen = isMaintenanceOpen;
        IsEditorDesktopOpen = isMaintenanceOpen && isEditorDesktopOpen;
        IsOutdated = isOutdated;
        DiskSizeBytes = record.FileSizeBytes ?? FileSizeHelper.TryReadFileSizeBytes(record.VhdxPath);
    }

    /// <summary>
    /// Gets the line under the name. A software job already says what happens in the status column, and it unlocks the
    /// template by design, so the line must not ask the user to lock it.
    /// </summary>
    public string SubtitleText => HasActiveSoftwareJob
        ? BaseImageName
        : IsEditorDesktopOpen
            ? Loc.Instance.LibraryTemplateEditingStatus
            : IsMaintenanceOpen
                ? Loc.Instance.LibraryTemplateMaintenanceRunningStatus
                : IsOutdated
                    ? Loc.Instance.LibraryTemplateOutdatedSubtitle
                    : !Record.IsSealedReadOnly
                        ? Loc.Instance.LibraryTemplateDraftNotice
                        : BaseImageName;

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Name));
        OnPropertyChanged(nameof(DiskSizeText));
        OnPropertyChanged(nameof(DependentTooltip));
        OnPropertyChanged(nameof(RunningTooltip));
        OnPropertyChanged(nameof(EditTooltip));
        OnPropertyChanged(nameof(CloneTooltip));
        OnPropertyChanged(nameof(DeleteTooltip));
        OnPropertyChanged(nameof(BusyStatusText));
        OnPropertyChanged(nameof(SubtitleText));
        OnPropertyChanged(nameof(OpenDesktopButtonText));
    }
}

public sealed partial class IsoEditionItemViewModel : ObservableObject
{
    public IsoEditionItemViewModel(IsoEditionInfo info)
    {
        Info = info;
    }

    public IsoEditionInfo Info { get; }

    public int ImageIndex => Info.ImageIndex;

    public string ImageName => Info.ImageName;

    public bool IsSupportedForRail => Info.IsSupportedForRail;

    public bool IsUnsupportedForRail => !Info.IsSupportedForRail;

    [ObservableProperty]
    public partial bool IsSelected { get; set; }

    public string FormattedSize
    {
        get
        {
            double gigabytes = Info.ImageSizeBytes / (1024.0 * 1024.0 * 1024.0);
            return Loc.FormatApp("Library.SizeFormat", gigabytes);
        }
    }

    public string SupportStatusText => Info.IsSupportedForRail
        ? Loc.Instance.BaseImagesEditionSupported
        : Loc.Instance.BaseImagesEditionUnsupported;

    public string SupportTooltipText => Info.IsSupportedForRail
        ? Loc.Instance.TipBaseImagesSupported
        : Loc.Instance.TipBaseImagesUnsupported;

    public string SubtitleText => $"{FormattedSize} — {SupportStatusText}";

    public string OnboardingSubtitleText => Info.IsSupportedForRail
        ? Loc.FormatApp("Onboarding.EditionIndexFormat", ImageIndex, FormattedSize, SupportStatusText)
        : Loc.FormatApp("Onboarding.EditionUnsupportedSubFormat", ImageIndex, SupportStatusText);

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(FormattedSize));
        OnPropertyChanged(nameof(SupportStatusText));
        OnPropertyChanged(nameof(SupportTooltipText));
        OnPropertyChanged(nameof(SubtitleText));
        OnPropertyChanged(nameof(OnboardingSubtitleText));
    }
}

public sealed partial class BaseImageItemViewModel : ObservableObject
{
    public BaseImageItemViewModel(
        BaseImageRecord record,
        int dependentTemplateCount = 0,
        int runningDependentCount = 0)
    {
        Record = record;
        DependentTemplateCount = dependentTemplateCount;
        RunningDependentCount = runningDependentCount;
    }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Id))]
    [NotifyPropertyChangedFor(nameof(Name))]
    [NotifyPropertyChangedFor(nameof(EditionName))]
    [NotifyPropertyChangedFor(nameof(VhdxPath))]
    [NotifyPropertyChangedFor(nameof(FormattedSize))]
    [NotifyPropertyChangedFor(nameof(IsOutdated))]
    [NotifyPropertyChangedFor(nameof(IsNotOutdated))]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(IsSubtitleWarn))]
    [NotifyPropertyChangedFor(nameof(IsSubtitleNormal))]
    [NotifyPropertyChangedFor(nameof(OutdatedDimOpacity))]
    [NotifyPropertyChangedFor(nameof(CanDelete))]
    [NotifyPropertyChangedFor(nameof(CanRename))]
    [NotifyPropertyChangedFor(nameof(DeleteTooltip))]
    [NotifyPropertyChangedFor(nameof(SubtitleText))]
    public partial BaseImageRecord Record { get; set; }

    public string Id => Record.Id;

    public string Name => Record.Name;

    public string EditionName => Record.EditionName;

    public string VhdxPath => Record.VhdxPath;

    public bool IsOutdated => GuestEnvironmentCompatibility.IsBaseImageOutdated(Record);

    public bool IsNotOutdated => !IsOutdated;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(DependentTemplateCountText))]
    [NotifyPropertyChangedFor(nameof(HasDependentTemplates))]
    [NotifyPropertyChangedFor(nameof(HasZeroDependentTemplates))]
    [NotifyPropertyChangedFor(nameof(DependentTemplatesTooltip))]
    [NotifyPropertyChangedFor(nameof(CanDelete))]
    [NotifyPropertyChangedFor(nameof(DeleteTooltip))]
    [NotifyPropertyChangedFor(nameof(SubtitleText))]
    public partial int DependentTemplateCount { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanDelete))]
    [NotifyPropertyChangedFor(nameof(DeleteTooltip))]
    public partial int RunningDependentCount { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsNotDeleting))]
    [NotifyPropertyChangedFor(nameof(CanDelete))]
    [NotifyPropertyChangedFor(nameof(CanRename))]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(IsDotBlue))]
    [NotifyPropertyChangedFor(nameof(IsSubtitleWarn))]
    [NotifyPropertyChangedFor(nameof(IsSubtitleNormal))]
    [NotifyPropertyChangedFor(nameof(SubtitleText))]
    [NotifyPropertyChangedFor(nameof(OutdatedDimOpacity))]
    [NotifyPropertyChangedFor(nameof(DeletingStatusText))]
    public partial bool IsDeleting { get; set; }

    public bool IsNotDeleting => !IsDeleting;

    public bool IsDotOn => !IsDeleting && !IsOutdated;

    public bool IsDotWarn => !IsDeleting && IsOutdated;

    public bool IsDotBlue => IsDeleting;

    public bool IsSubtitleWarn => IsOutdated && !IsDeleting;

    public bool IsSubtitleNormal => !IsSubtitleWarn;

    public double OutdatedDimOpacity => IsOutdated && !IsDeleting ? 0.54 : 1.0;

    public string DependentTemplateCountText => DependentTemplateCount.ToString(CultureInfo.InvariantCulture);

    public bool HasDependentTemplates => DependentTemplateCount > 0;

    public bool HasZeroDependentTemplates => DependentTemplateCount == 0;

    public string DependentTemplatesTooltip => Loc.FormatApp("Library.UsedByTemplatesFormat", DependentTemplateCount);

    public bool CanDelete => IsOutdated
        ? !IsDeleting && RunningDependentCount == 0
        : !IsDeleting && DependentTemplateCount == 0;

    public bool CanRename => !IsOutdated && !IsDeleting;

    public string DeleteTooltip => IsOutdated
        ? RunningDependentCount > 0
            ? Loc.Instance.LibraryDeleteOutdatedBaseImageRunningTooltip
            : DependentTemplateCount > 0
                ? Loc.Instance.LibraryDeleteOutdatedBaseImageTooltip
                : Loc.Instance.LibraryDeleteBaseImageTooltip
        : DependentTemplateCount > 0
            ? Loc.Instance.LibraryDeleteBaseImageBlockedTooltip
            : Loc.Instance.LibraryDeleteBaseImageTooltip;

    public string DeletingStatusText => Loc.Instance.LibraryBaseImageDeletingStatus;

    public void Update(BaseImageRecord record, int dependentTemplateCount, int runningDependentCount = 0)
    {
        Record = record;
        DependentTemplateCount = dependentTemplateCount;
        RunningDependentCount = runningDependentCount;
    }

    public string FormattedSize
    {
        get
        {
            double gigabytes = Record.FileSizeBytes / (1024.0 * 1024.0 * 1024.0);
            return Loc.FormatApp("Library.SizeFormat", gigabytes);
        }
    }

    public string SubtitleText => IsSubtitleWarn
        ? Loc.Instance.LibraryBaseImageOutdatedSubtitle
        : EditionName;

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(FormattedSize));
        OnPropertyChanged(nameof(SubtitleText));
        OnPropertyChanged(nameof(DependentTemplatesTooltip));
        OnPropertyChanged(nameof(DeleteTooltip));
        OnPropertyChanged(nameof(DeletingStatusText));
    }

    public override string ToString()
    {
        return $"{Name} ({EditionName})";
    }
}

public sealed partial class LanguageOptionItem : ObservableObject
{
    private readonly string? _nativeName;

    public LanguageOptionItem(string code, string? nativeName = null)
    {
        Code = code;
        _nativeName = nativeName;
    }

    public string Code { get; }

    public string Label
    {
        get
        {
            if (string.Equals(Code, SandvisorLocalizer.AutoLanguageCode, StringComparison.OrdinalIgnoreCase))
            {
                return Loc.Instance.SettingsLanguageAuto;
            }

            if (!string.IsNullOrWhiteSpace(_nativeName))
            {
                return _nativeName;
            }

            return SandvisorLocalizer.GetLanguageDescriptor(Code)?.NativeName ?? Code;
        }
    }

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Label));
    }

    public override string ToString()
    {
        return Label;
    }
}

public sealed partial class ToastPositionOptionItem : ObservableObject
{
    public ToastPositionOptionItem(string value)
    {
        Value = value;
    }

    public string Value { get; }

    public string Label => Value switch
    {
        "top-right" => Loc.Instance.SettingsToastPosTopRight,
        "bottom-left" => Loc.Instance.SettingsToastPosBottomLeft,
        "top-left" => Loc.Instance.SettingsToastPosTopLeft,
        _ => Loc.Instance.SettingsToastPosBottomRight,
    };

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Label));
    }

    public override string ToString()
    {
        return Label;
    }
}

public sealed partial class ClipboardOptionItem : ObservableObject
{
    public ClipboardOptionItem(ClipboardMode value)
    {
        Value = value;
    }

    public ClipboardMode Value { get; }

    public string Label => Value switch
    {
        ClipboardMode.Disabled => Loc.Instance.SandboxesClipboardDisabled,
        ClipboardMode.Bidirectional => Loc.Instance.SandboxesClipboardBidirectional,
        _ => Loc.Instance.SandboxesClipboardHostToGuest,
    };

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Label));
    }

    public override string ToString()
    {
        return Label;
    }
}

public sealed partial class HostGpuOptionItem : ObservableObject
{
    public HostGpuOptionItem(
        string name,
        string? deviceInterfacePath,
        bool isAuto = false,
        bool isMissing = false)
    {
        Name = name;
        DeviceInterfacePath = deviceInterfacePath;
        IsAuto = isAuto;
        IsMissing = isMissing;
    }

    public string Name { get; }

    public string? DeviceInterfacePath { get; }

    public bool IsAuto { get; }

    public bool IsMissing { get; }

    public string DisplayName => IsAuto
        ? Loc.Instance.SandboxesGpuModeDefault
        : IsMissing
            ? Loc.FormatApp("Sandboxes.GpuMissingDeviceFormat", Name)
            : Name;

    public static HostGpuOptionItem CreateAuto() =>
        new(string.Empty, deviceInterfacePath: null, isAuto: true, isMissing: false);

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(DisplayName));
    }

    public override string ToString()
    {
        return DisplayName;
    }
}

public sealed partial class ColorSwatchItem : ObservableObject
{
    private static readonly string[] s_curatedHexColors =
    [
        "#0066CC",
        "#0284C7",
        "#4338CA",
        "#0F766E",
        "#475569",
    ];

    public ColorSwatchItem(string hex, bool isSelected = false)
    {
        Hex = hex;
        IsSelected = isSelected;
    }

    public string Hex { get; }

    [ObservableProperty]
    public partial bool IsSelected { get; set; }

    public static IReadOnlyList<ColorSwatchItem> CreatePalette(string selectedHex)
    {
        var list = new List<ColorSwatchItem>(s_curatedHexColors.Length);
        bool anySelected = false;
        for (int i = 0; i < s_curatedHexColors.Length; i++)
        {
            string hex = s_curatedHexColors[i];
            bool selected = string.Equals(hex, selectedHex, StringComparison.OrdinalIgnoreCase);
            if (selected)
            {
                anySelected = true;
            }

            list.Add(new ColorSwatchItem(hex, selected));
        }

        if (!anySelected && list.Count > 0)
        {
            list[0].IsSelected = true;
        }

        return list;
    }

    public static void UpdateSelection(IReadOnlyList<ColorSwatchItem> swatches, string selectedHex)
    {
        for (int i = 0; i < swatches.Count; i++)
        {
            swatches[i].IsSelected = string.Equals(swatches[i].Hex, selectedHex, StringComparison.OrdinalIgnoreCase);
        }
    }
}

public sealed partial class CpuOptionItem : ObservableObject
{
    public CpuOptionItem(int value)
    {
        Value = value;
    }

    public int Value { get; }

    public string Label => Loc.FormatApp("Settings.CpuOptionFormat", Value);

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Label));
    }

    public override string ToString()
    {
        return Label;
    }
}

public sealed partial class MemoryGbOptionItem : ObservableObject
{
    public MemoryGbOptionItem(int value)
    {
        Value = value;
    }

    public int Value { get; }

    public string Label => Loc.FormatApp("Settings.MemoryGbOptionFormat", Value);

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Label));
    }

    public override string ToString()
    {
        return Label;
    }
}

public sealed class StorageQuotaOptionItem
{
    public StorageQuotaOptionItem(int valueMb)
    {
        ValueMb = valueMb;
        Label = valueMb >= 1024 && valueMb % 1024 == 0
            ? $"{valueMb / 1024} GB"
            : $"{valueMb} MB";
    }

    public int ValueMb { get; }

    public string Label { get; }

    public override string ToString()
    {
        return Label;
    }
}

public sealed partial class EphemeralRetentionOptionItem : ObservableObject
{
    public EphemeralRetentionOptionItem(int value)
    {
        Value = value;
    }

    public int Value { get; }

    public string Label => Value < 0
        ? Loc.Instance.SettingsEphemeralRetentionUnlimited
        : Value == 0
            ? Loc.Instance.SettingsEphemeralRetentionNone
            : Loc.FormatApp("Settings.EphemeralRetentionCountFormat", Value);

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Label));
    }

    public override string ToString()
    {
        return Label;
    }
}

public sealed partial class ProtocolOptionItem : ObservableObject
{
    public ProtocolOptionItem(string value)
    {
        Value = value;
    }

    public string Value { get; }

    public string Label => string.Equals(Value, "ANY", StringComparison.OrdinalIgnoreCase)
        ? Loc.Instance.NetworkProtocolAny
        : Value;

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Label));
    }

    public override string ToString()
    {
        return Label;
    }
}

public sealed partial class WhitelistRuleItemViewModel : ObservableObject
{
    public WhitelistRuleItemViewModel(NetworkWhitelistRule rule)
    {
        Rule = rule;
    }

    public NetworkWhitelistRule Rule { get; }

    public string Id => Rule.Id;

    public string Description => Rule.Description;

    public string RemoteAddressPrefix => Rule.RemoteAddressPrefix;

    public string Protocol => Rule.Protocol;

    public string ProtocolDisplay => string.Equals(Rule.Protocol, "ANY", StringComparison.OrdinalIgnoreCase)
        ? Loc.Instance.NetworkProtocolAny
        : Rule.Protocol;

    public string RemotePorts => Rule.RemotePorts;

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(ProtocolDisplay));
    }
}

internal static class FileSizeHelper
{
    public static long? TryReadFileSizeBytes(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        try
        {
            var info = new FileInfo(path);
            return info.Exists ? info.Length : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }
}
