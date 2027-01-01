using System.Collections.ObjectModel;
using System.Globalization;
using System.Text;
using Avalonia;
using Avalonia.Media.Imaging;
using CommunityToolkit.Mvvm.ComponentModel;
using Sandvisor.App.Controls;
using Sandvisor.App.Localization;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.ViewModels;

public enum ProcessSortColumn
{
    Pid = 0,
    ImageName = 1,
    ParentPid = 2,
    Status = 3,
    StartedAt = 4,
}

public enum FileSortColumn
{
    Sequence = 0,
    Timestamp = 1,
    Action = 2,
    Path = 3,
    Process = 4,
    Size = 5,
    Source = 6,
}

public enum ArtifactSortColumn
{
    Name = 0,
    Path = 1,
    Process = 2,
    Size = 3,
    LastWrite = 4,
    Action = 5,
}

public enum RegistrySortColumn
{
    Sequence = 0,
    Timestamp = 1,
    Action = 2,
    KeyPath = 3,
    Process = 4,
    Source = 5,
}

public enum NetworkSortColumn
{
    Sequence = 0,
    Timestamp = 1,
    Protocol = 2,
    Destination = 3,
    Process = 4,
    Status = 5,
    Source = 6,
}

public enum ApiSortColumn
{
    Timestamp = 0,
    Process = 1,
    Category = 2,
    ApiName = 3,
    Arguments = 4,
    Result = 5,
}

public enum SignalSortColumn
{
    Timestamp = 0,
    Severity = 1,
    SignalCode = 2,
    Category = 3,
    Summary = 4,
    Process = 5,
    TrustLevel = 6,
}

public enum ReportRuleLayerFilter
{
    All = 0,
    Specific = 1,
    ApiHook = 2,
    Generic = 3,
    Custom = 4,
}

public enum InspectorFilterFieldKind
{
    Text = 0,
    Numeric = 1,
    Enum = 2,
}

public enum InspectorOverviewStatusFilter
{
    All = 0,
    Running = 1,
    Stopped = 2,
}

public enum InspectorOverviewScoreFilter
{
    All = 0,
    Malicious = 1,
    Suspicious = 2,
    Safe = 3,
}

public sealed partial class InspectorOverviewScoreFilterOption : ObservableObject
{
    private readonly Func<string> _labelSelector;

    public InspectorOverviewScoreFilterOption(InspectorOverviewScoreFilter value, Func<string> labelSelector)
    {
        Value = value;
        _labelSelector = labelSelector;
    }

    public InspectorOverviewScoreFilter Value { get; }

    public string Label => _labelSelector();

    public void RefreshLocalizedText() => OnPropertyChanged(nameof(Label));

    public override string ToString() => Label;
}

public sealed partial class InspectorSandboxOption : ObservableObject
{
    private string? _lastEmittedRelativeTimeText;

    public InspectorSandboxOption(
        string sandboxId,
        string name,
        bool isRunning,
        bool canOfflineScan,
        GuestAgentHealth agentHealth = GuestAgentHealth.Healthy,
        string? templateName = null,
        string? launchTargetPath = null,
        bool launchTargetIsDirectory = false,
        DateTimeOffset? lastUsedAtUtc = null,
        bool isMonitoringEnabled = true,
        bool isRestarting = false,
        bool isArchived = false,
        LifecycleMode lifecycleMode = LifecycleMode.Persistent,
        bool hasDisk = true,
        long storageSizeBytes = 0,
        DateTimeOffset? archivedAtUtc = null)
    {
        SandboxId = sandboxId;
        Name = name;
        IsRunning = isRunning;
        CanOfflineScan = canOfflineScan;
        AgentHealth = agentHealth;
        TemplateName = templateName ?? string.Empty;
        LaunchTargetPath = string.IsNullOrWhiteSpace(launchTargetPath) ? null : launchTargetPath.Trim();
        LaunchTargetIsDirectory = launchTargetIsDirectory;
        LastUsedAtUtc = lastUsedAtUtc ?? DateTimeOffset.UtcNow;
        IsMonitoringEnabled = isMonitoringEnabled;
        IsRestarting = isRestarting;
        IsArchived = isArchived;
        LifecycleMode = lifecycleMode;
        HasDisk = hasDisk;
        StorageSizeBytes = Math.Max(0L, storageSizeBytes);
        ArchivedAtUtc = archivedAtUtc;
        RenameDraftText = name;
        _lastEmittedRelativeTimeText = LastActiveRelativeText;
    }

    public string SandboxId { get; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(SpecimenTooltip))]
    public partial string Name { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsAgentUnresponsive))]
    [NotifyPropertyChangedFor(nameof(IsAgentTampered))]
    [NotifyPropertyChangedFor(nameof(CanExtractOverviewArtifacts))]
    [NotifyPropertyChangedFor(nameof(ShowUnmonitoredIcon))]
    [NotifyPropertyChangedFor(nameof(ShowScoreRow))]
    [NotifyPropertyChangedFor(nameof(ShowPendingScore))]
    [NotifyPropertyChangedFor(nameof(SpecimenTooltip))]
    public partial bool IsRunning { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsAgentUnresponsive))]
    [NotifyPropertyChangedFor(nameof(IsAgentTampered))]
    [NotifyPropertyChangedFor(nameof(CanExtractOverviewArtifacts))]
    [NotifyPropertyChangedFor(nameof(ShowUnmonitoredIcon))]
    [NotifyPropertyChangedFor(nameof(ShowScoreRow))]
    [NotifyPropertyChangedFor(nameof(ShowPendingScore))]
    [NotifyPropertyChangedFor(nameof(SpecimenTooltip))]
    public partial bool IsRestarting { get; set; }

    [ObservableProperty]
    public partial bool CanOfflineScan { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsAgentUnresponsive))]
    [NotifyPropertyChangedFor(nameof(IsAgentTampered))]
    [NotifyPropertyChangedFor(nameof(CanExtractOverviewArtifacts))]
    [NotifyPropertyChangedFor(nameof(ShowUnmonitoredIcon))]
    [NotifyPropertyChangedFor(nameof(ShowScoreRow))]
    [NotifyPropertyChangedFor(nameof(ShowPendingScore))]
    [NotifyPropertyChangedFor(nameof(SpecimenTooltip))]
    public partial GuestAgentHealth AgentHealth { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(SpecimenTooltip))]
    public partial string TemplateName { get; set; }

    [ObservableProperty]
    public partial string? LaunchTargetPath { get; set; }

    [ObservableProperty]
    public partial bool LaunchTargetIsDirectory { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(EffectiveActivityUtc))]
    [NotifyPropertyChangedFor(nameof(LastActiveRelativeText))]
    [NotifyPropertyChangedFor(nameof(SpecimenTooltip))]
    public partial DateTimeOffset LastUsedAtUtc { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsUnmonitored))]
    [NotifyPropertyChangedFor(nameof(ShowUnmonitoredIcon))]
    [NotifyPropertyChangedFor(nameof(ShowScoreRow))]
    [NotifyPropertyChangedFor(nameof(ShowPendingScore))]
    [NotifyPropertyChangedFor(nameof(SpecimenTooltip))]
    public partial bool IsMonitoringEnabled { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasProcesses))]
    [NotifyPropertyChangedFor(nameof(ProcessCountText))]
    [NotifyPropertyChangedFor(nameof(SpecimenTooltip))]
    public partial int ProcessCount { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasExtractableArtifacts))]
    [NotifyPropertyChangedFor(nameof(CanExtractOverviewArtifacts))]
    [NotifyPropertyChangedFor(nameof(ExtractableArtifactsText))]
    [NotifyPropertyChangedFor(nameof(SpecimenTooltip))]
    public partial int ExtractableArtifactCount { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasPersistenceAlerts))]
    [NotifyPropertyChangedFor(nameof(PersistenceAlertsText))]
    [NotifyPropertyChangedFor(nameof(SpecimenTooltip))]
    public partial int PersistenceCount { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasBlockedNetworkAlerts))]
    [NotifyPropertyChangedFor(nameof(BlockedNetworkAlertsText))]
    [NotifyPropertyChangedFor(nameof(SpecimenTooltip))]
    public partial int BlockedNetworkCount { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSafetyScore))]
    [NotifyPropertyChangedFor(nameof(SafetyScoreNumberText))]
    [NotifyPropertyChangedFor(nameof(SafetyVerdictShortText))]
    [NotifyPropertyChangedFor(nameof(SafetyScoreTooltipText))]
    [NotifyPropertyChangedFor(nameof(IsSafetyScoreGood))]
    [NotifyPropertyChangedFor(nameof(IsSafetyScoreWarn))]
    [NotifyPropertyChangedFor(nameof(IsSafetyScoreDanger))]
    [NotifyPropertyChangedFor(nameof(ShowScoreRow))]
    [NotifyPropertyChangedFor(nameof(ShowPendingScore))]
    [NotifyPropertyChangedFor(nameof(SpecimenTooltip))]
    public partial int? SafetyScore { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(SpecimenTooltip))]
    public partial string? Verdict { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasDetectionAlerts))]
    [NotifyPropertyChangedFor(nameof(DetectionAlertsText))]
    [NotifyPropertyChangedFor(nameof(SpecimenTooltip))]
    public partial int DetectionAlertCount { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(SpecimenTooltip))]
    public partial bool IsForensicHoldActive { get; set; }

    /// <summary>
    /// Whether the current run is under forensic hold. <see cref="IsForensicHoldActive"/> describes the saved record
    /// instead, and stays set when a held sandbox is started again.
    /// </summary>
    public bool IsCurrentRunUnderForensicHold { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(EffectiveActivityUtc))]
    [NotifyPropertyChangedFor(nameof(LastActiveRelativeText))]
    [NotifyPropertyChangedFor(nameof(SpecimenTooltip))]
    public partial DateTimeOffset? LastEventUtc { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasLaunchIcon))]
    [NotifyPropertyChangedFor(nameof(HasNoLaunchIcon))]
    public partial Bitmap? LaunchIconBitmap { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanRenameArchived))]
    [NotifyPropertyChangedFor(nameof(DeleteMenuLabel))]
    [NotifyPropertyChangedFor(nameof(SpecimenTooltip))]
    public partial bool IsArchived { get; set; }

    [ObservableProperty]
    public partial LifecycleMode LifecycleMode { get; set; }

    [ObservableProperty]
    public partial bool HasDisk { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(SpecimenTooltip))]
    public partial long StorageSizeBytes { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(EffectiveActivityUtc))]
    [NotifyPropertyChangedFor(nameof(LastActiveRelativeText))]
    [NotifyPropertyChangedFor(nameof(SpecimenTooltip))]
    public partial DateTimeOffset? ArchivedAtUtc { get; set; }

    [ObservableProperty]
    public partial bool IsSelectedForEdit { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowNameText))]
    [NotifyPropertyChangedFor(nameof(RenameEditorTarget))]
    public partial bool IsRenaming { get; set; }

    [ObservableProperty]
    public partial string RenameDraftText { get; set; } = string.Empty;

    public bool ShowNameText => !IsRenaming;

    public InspectorSandboxOption? RenameEditorTarget => IsRenaming ? this : null;

    public bool CanRenameArchived => IsArchived && !IsRunning;

    public string DeleteMenuLabel => IsArchived
        ? Loc.Instance.SandboxesDelete
        : Loc.Instance.InspectorClearRecordAction;

    public bool HasLaunchIcon => LaunchIconBitmap is not null;

    public bool HasNoLaunchIcon => LaunchIconBitmap is null;

    public bool IsAgentUnresponsive => IsRunning && !IsRestarting && AgentHealth == GuestAgentHealth.Unresponsive;

    public bool IsAgentTampered => IsRunning && !IsRestarting && AgentHealth == GuestAgentHealth.Tampered;

    public bool IsUnmonitored => !IsMonitoringEnabled;

    public bool HasProcesses => ProcessCount > 0;

    public bool HasExtractableArtifacts => ExtractableArtifactCount > 0;

    public bool CanExtractOverviewArtifacts => HasExtractableArtifacts
        && !IsRestarting
        && !IsAgentUnresponsive
        && !IsAgentTampered;

    public bool HasPersistenceAlerts => PersistenceCount > 0;

    public bool HasBlockedNetworkAlerts => BlockedNetworkCount > 0;

    public bool HasSafetyScore => SafetyScore.HasValue;

    public bool IsSafetyScoreGood => SafetyScore is >= JuliusScoringEngine.SafeThreshold;

    public bool IsSafetyScoreWarn => SafetyScore is >= JuliusScoringEngine.SuspiciousThreshold and < JuliusScoringEngine.SafeThreshold;

    public bool IsSafetyScoreDanger => SafetyScore is < JuliusScoringEngine.SuspiciousThreshold;

    public bool HasDetectionAlerts => DetectionAlertCount > 0;

    public bool ShowUnmonitoredIcon => !IsRestarting && !IsAgentUnresponsive && !IsAgentTampered && !IsMonitoringEnabled;

    public bool ShowScoreRow => !IsRestarting && !IsAgentUnresponsive && !IsAgentTampered && IsMonitoringEnabled && HasSafetyScore;

    public bool ShowPendingScore => !IsRestarting && !IsAgentUnresponsive && !IsAgentTampered && IsMonitoringEnabled && !HasSafetyScore;

    public DateTimeOffset EffectiveActivityUtc
    {
        get
        {
            DateTimeOffset latest = LastUsedAtUtc;
            if (LastEventUtc.HasValue && LastEventUtc.Value > latest)
            {
                latest = LastEventUtc.Value;
            }

            if (ArchivedAtUtc.HasValue && ArchivedAtUtc.Value > latest)
            {
                latest = ArchivedAtUtc.Value;
            }

            return latest;
        }
    }

    public string SafetyScoreNumberText => SafetyScore.HasValue
        ? Math.Clamp(SafetyScore.Value, 0, 100).ToString(CultureInfo.InvariantCulture)
        : "—";

    public string SafetyVerdictShortText => SafetyScore.HasValue
        ? JuliusScoringEngine.ClassifyVerdict(Math.Clamp(SafetyScore.Value, 0, 100)) switch
        {
            DetectionVerdict.Safe => Loc.Instance.InspectorVerdictSafe,
            DetectionVerdict.Suspicious => Loc.Instance.InspectorVerdictSuspicious,
            _ => Loc.Instance.InspectorVerdictMalicious,
        }
        : Loc.Instance.InspectorVerdictUnknown;

    public string SafetyScoreTooltipText => SafetyScore.HasValue
        ? Loc.FormatApp("Inspector.OverviewSafetyScoreFormat", Math.Clamp(SafetyScore.Value, 0, 100))
        : string.Empty;

    public string DetectionAlertsText => Loc.FormatApp("Inspector.OverviewAlertsFormat", DetectionAlertCount);

    public string ProcessCountText => Loc.FormatApp("Inspector.OverviewProcessesFormat", ProcessCount);

    public string ExtractableArtifactsText => Loc.FormatApp("Inspector.OverviewArtifactsFormat", ExtractableArtifactCount);

    public string PersistenceAlertsText => Loc.FormatApp("Inspector.OverviewPersistenceFormat", PersistenceCount);

    public string BlockedNetworkAlertsText => Loc.FormatApp("Inspector.OverviewBlockedFormat", BlockedNetworkCount);

    public string LastActiveRelativeText => FormatRelativeActivityTime(EffectiveActivityUtc);

    public string SpecimenTooltip
    {
        get
        {
            List<string> details = [];
            if (!string.IsNullOrWhiteSpace(TemplateName))
            {
                details.Add(TemplateName);
            }

            if (IsRestarting)
            {
                details.Add(Loc.Instance.SandboxesStatusRestarting);
            }
            else if (IsAgentTampered)
            {
                details.Add(Loc.Instance.AgentTamperedShort);
            }
            else if (IsAgentUnresponsive)
            {
                details.Add(Loc.Instance.InspectorOverviewAgentUnresponsive);
            }
            else if (!IsMonitoringEnabled)
            {
                details.Add(Loc.Instance.InspectorOverviewMonitoringDisabled);
            }
            else
            {
                if (SafetyScore.HasValue)
                {
                    details.Add(SafetyScoreTooltipText);
                }

                if (DetectionAlertCount > 0)
                {
                    details.Add(DetectionAlertsText);
                }

                if (IsForensicHoldActive)
                {
                    details.Add(Loc.Instance.InspectorForensicHoldBadge);
                }

                if (ProcessCount > 0)
                {
                    details.Add(ProcessCountText);
                }

                if (ExtractableArtifactCount > 0)
                {
                    details.Add(ExtractableArtifactsText);
                }

                if (PersistenceCount > 0)
                {
                    details.Add(PersistenceAlertsText);
                }

                if (BlockedNetworkCount > 0)
                {
                    details.Add(BlockedNetworkAlertsText);
                }
            }

            if (IsArchived)
            {
                details.Add(Loc.Instance.InspectorStatusArchived);
            }

            if (StorageSizeBytes > 0)
            {
                details.Add(InspectorViewModel.FormatByteSize(StorageSizeBytes));
            }

            string timeText = LastActiveRelativeText;
            if (!string.IsNullOrEmpty(timeText))
            {
                details.Add(timeText);
            }

            return details.Count > 0
                ? $"{Name}\n{string.Join(", ", details)}"
                : Name;
        }
    }

    public void RefreshRelativeTimeIfChanged()
    {
        string current = LastActiveRelativeText;
        if (!string.Equals(_lastEmittedRelativeTimeText, current, StringComparison.Ordinal))
        {
            _lastEmittedRelativeTimeText = current;
            OnPropertyChanged(nameof(LastActiveRelativeText));
            OnPropertyChanged(nameof(SpecimenTooltip));
        }
    }

    partial void OnLastUsedAtUtcChanged(DateTimeOffset value)
    {
        _lastEmittedRelativeTimeText = LastActiveRelativeText;
    }

    partial void OnLastEventUtcChanged(DateTimeOffset? value)
    {
        _lastEmittedRelativeTimeText = LastActiveRelativeText;
    }

    public void RefreshLocalizedText()
    {
        _lastEmittedRelativeTimeText = LastActiveRelativeText;
        OnPropertyChanged(nameof(ProcessCountText));
        OnPropertyChanged(nameof(ExtractableArtifactsText));
        OnPropertyChanged(nameof(PersistenceAlertsText));
        OnPropertyChanged(nameof(BlockedNetworkAlertsText));
        OnPropertyChanged(nameof(SafetyVerdictShortText));
        OnPropertyChanged(nameof(SafetyScoreTooltipText));
        OnPropertyChanged(nameof(DetectionAlertsText));
        OnPropertyChanged(nameof(LastActiveRelativeText));
        OnPropertyChanged(nameof(DeleteMenuLabel));
        OnPropertyChanged(nameof(SpecimenTooltip));
    }

    public override string ToString()
    {
        return Name;
    }

    private static string FormatRelativeActivityTime(DateTimeOffset timestampUtc)
    {
        if (timestampUtc <= DateTimeOffset.MinValue.AddDays(1))
        {
            return string.Empty;
        }

        DateTimeOffset now = DateTimeOffset.Now;
        DateTimeOffset local = timestampUtc.ToLocalTime();
        TimeSpan elapsed = now - local;

        if (elapsed.TotalSeconds < 60)
        {
            return Loc.Instance.InspectorOverviewTimeJustNow;
        }

        if (elapsed.TotalMinutes < 60)
        {
            int mins = Math.Max(1, (int)elapsed.TotalMinutes);
            return Loc.FormatApp("Inspector.OverviewTimeMinutesAgoFormat", mins);
        }

        if (local.Date == now.Date)
        {
            return Loc.FormatApp(
                "Inspector.OverviewTimeTodayFormat",
                local.ToString("HH:mm", CultureInfo.InvariantCulture));
        }

        if (local.Date == now.Date.AddDays(-1))
        {
            return Loc.FormatApp(
                "Inspector.OverviewTimeYesterdayFormat",
                local.ToString("HH:mm", CultureInfo.InvariantCulture));
        }

        return local.Year == now.Year
            ? local.ToString("MM-dd", CultureInfo.InvariantCulture)
            : local.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
    }
}

public sealed record InspectorSignalBadge(
    string Label,
    string Tooltip,
    bool IsDanger,
    bool IsWarn);

public sealed record InspectorStaticAnomalyBadge(
    string Label,
    bool IsDanger,
    bool IsWarn);

public sealed record InspectorStaticCapabilityItem(
    IconKind Icon,
    string Title,
    string AttckId,
    bool IsHighRisk)
{
    public bool HasAttckId => !string.IsNullOrWhiteSpace(AttckId);
}

public sealed record InspectorDetailDetectionItem(
    DetectionFindingDto Finding,
    string Title,
    string PackLabel,
    string AttckId,
    bool IsDanger,
    bool IsWarn)
{
    public bool HasAttckId => !string.IsNullOrWhiteSpace(AttckId);

    public bool HasCount => Finding.Occurrences > 1;

    public string CountText => string.Create(CultureInfo.InvariantCulture, $"×{Finding.Occurrences}");
}

public sealed partial class InspectorReportPackTabItem : ObservableObject
{
    public InspectorReportPackTabItem(string packId, Func<string> shortLabelFactory, Func<string> tooltipFactory, bool isActive)
    {
        PackId = packId;
        _shortLabelFactory = shortLabelFactory;
        _tooltipFactory = tooltipFactory;
        IsActive = isActive;
    }

    private readonly Func<string> _shortLabelFactory;
    private readonly Func<string> _tooltipFactory;

    public string PackId { get; }

    public string ShortLabel => _shortLabelFactory();

    public string FullTooltip => _tooltipFactory();

    [ObservableProperty]
    public partial bool IsActive { get; set; }

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(ShortLabel));
        OnPropertyChanged(nameof(FullTooltip));
    }
}

public enum InspectorDetectionRowKind
{
    FindingParent = 0,
    FindingChildEvidence = 1,
}

public sealed partial class InspectorDetectionListRow : ObservableObject, IInspectorSelectableRow
{
    public InspectorDetectionListRow(
        InspectorDetectionRowKind kind,
        string rowKey,
        DetectionFindingDto? finding = null,
        string? primaryText = null,
        string? secondaryText = null,
        string? processDisplay = null,
        string? attckId = null,
        string? packId = null,
        string? timeDisplay = null,
        bool isDanger = false,
        bool isWarn = false,
        bool isExpandable = false,
        bool isExpanded = false,
        int childCount = 0,
        Bitmap? iconBitmap = null)
    {
        Kind = kind;
        RowKey = rowKey;
        Finding = finding;
        PrimaryText = primaryText ?? string.Empty;
        SecondaryText = secondaryText ?? string.Empty;
        ProcessDisplay = processDisplay ?? string.Empty;
        AttckId = attckId ?? string.Empty;
        PackId = packId ?? string.Empty;
        TimeDisplay = timeDisplay ?? string.Empty;
        IsDanger = isDanger;
        IsWarn = isWarn;
        IsExpandable = isExpandable;
        IsExpanded = isExpanded;
        ChildCount = childCount;
        IconBitmap = iconBitmap;
    }

    public InspectorDetectionRowKind Kind { get; }

    public string RowKey { get; }

    public DetectionFindingDto? Finding { get; }

    public string PrimaryText { get; }

    public string SecondaryText { get; }

    public string ProcessDisplay { get; }

    public string AttckId { get; }

    public string PackId { get; }

    public string TimeDisplay { get; }

    public bool IsDanger { get; }

    public bool IsWarn { get; }

    public bool IsNeutral => !IsDanger && !IsWarn;

    public bool HasSeverityBar => IsFindingParent && (IsDanger || IsWarn);

    public bool IsExpandable { get; }

    public bool IsExpanded { get; }

    public int ChildCount { get; }

    public Bitmap? IconBitmap { get; }

    public bool HasIcon => IconBitmap is not null;

    public bool HasNoIcon => IconBitmap is null;

    public bool IsFindingParent => Kind == InspectorDetectionRowKind.FindingParent;

    public bool IsFindingChild => Kind == InspectorDetectionRowKind.FindingChildEvidence;

    public bool IsFindingChildEvidence => Kind == InspectorDetectionRowKind.FindingChildEvidence;

    public IconKind ChevronIcon => IsExpanded ? IconKind.ChevronDown : IconKind.ChevronRight;

    public string ChevronTooltip => IsExpanded
        ? Loc.Instance.InspectorDetectionsCollapseTooltip
        : Loc.Instance.InspectorDetectionsExpandTooltip;

    public IconKind RowIcon => Kind switch
    {
        InspectorDetectionRowKind.FindingParent => InspectorViewModel.FormatRulePackIcon(PackId),
        _ => IconKind.Code,
    };

    public string PackLabel => string.IsNullOrWhiteSpace(PackId)
        ? string.Empty
        : InspectorViewModel.FormatRulePackShortLabel(PackId);

    public string PackTooltip => string.IsNullOrWhiteSpace(PackId)
        ? string.Empty
        : InspectorViewModel.FormatRulePackTooltip(PackId);

    public bool HasPackLabel => IsFindingParent && !string.IsNullOrWhiteSpace(PackLabel);

    public bool IsAccentPack => InspectorViewModel.IsAccentRulePack(PackId);

    public bool HasAttckId => !string.IsNullOrWhiteSpace(AttckId);

    public bool HasProcessDisplay => !string.IsNullOrWhiteSpace(ProcessDisplay);

    public bool HasSecondaryText => !string.IsNullOrWhiteSpace(SecondaryText);

    public bool HasOccurrenceCount => Finding is { Occurrences: > 1 };

    public string OccurrenceCountText => Finding is { Occurrences: > 1 }
        ? string.Create(CultureInfo.InvariantCulture, $"×{Finding.Occurrences}")
        : string.Empty;

    [ObservableProperty]
    public partial bool IsSelected { get; set; }

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(PackLabel));
        OnPropertyChanged(nameof(PackTooltip));
        OnPropertyChanged(nameof(ChevronTooltip));
    }
}

public sealed partial class UnifiedSourceFilterOption : ObservableObject
{
    private readonly Func<string> _labelFactory;

    public UnifiedSourceFilterOption(string key, Func<string> labelFactory)
    {
        Key = key;
        _labelFactory = labelFactory;
    }

    public string Key { get; }

    public string Label => _labelFactory();

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Label));
    }

    public override string ToString() => Label;
}

public sealed record InspectorDetailEvidenceItem(
    string SourceKind,
    string SourceTable,
    long SourceSeq,
    DateTimeOffset TimestampUtc,
    string Summary,
    string? Detail)
{
    public string TimeDisplay => TimestampUtc.ToLocalTime().ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture);

    public bool HasDetail => !string.IsNullOrWhiteSpace(Detail);

    public bool IsApiSource => string.Equals(SourceKind, "API", StringComparison.OrdinalIgnoreCase);

    public string SequenceLabel => string.Create(CultureInfo.InvariantCulture, $"#{SourceSeq}");
}

public sealed partial class InspectorApiCategoryChip : ObservableObject
{
    private readonly Func<string> _labelFactory;

    public InspectorApiCategoryChip(string key, Func<string> labelFactory, bool isActive = false)
    {
        Key = key;
        _labelFactory = labelFactory;
        IsActive = isActive;
    }

    public string Key { get; }

    public string Label => _labelFactory();

    [ObservableProperty]
    public partial bool IsActive { get; set; }

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Label));
    }
}

internal interface IInspectorSelectableRow
{
    bool IsSelected { get; set; }
}

public sealed partial class InspectorProcessRow : ObservableObject, IInspectorSelectableRow
{
    private readonly IReadOnlyList<TelemetrySecuritySignal> _signals;
    private readonly IReadOnlyList<DetectionFindingDto> _findings;

    public InspectorProcessRow(
        TelemetryProcessRecord record,
        int depth,
        Bitmap? iconBitmap = null,
        string? nodeKey = null,
        bool isLastSibling = false,
        ulong ancestorContinuesMask = 0UL,
        bool hasChildren = false,
        bool isCollapsed = false,
        int hiddenDescendantCount = 0,
        bool showTreeToggleSlot = false,
        IReadOnlyList<TelemetrySecuritySignal>? signals = null,
        IReadOnlyList<DetectionFindingDto>? findings = null)
    {
        Record = record;
        Depth = depth;
        IconBitmap = iconBitmap;
        NodeKey = !string.IsNullOrWhiteSpace(nodeKey)
            ? nodeKey
            : InspectorViewModel.GetProcessItemKey(record);
        IsLastSibling = isLastSibling;
        AncestorContinuesMask = ancestorContinuesMask;
        HasChildren = hasChildren;
        IsCollapsed = isCollapsed;
        HiddenDescendantCount = hiddenDescendantCount;
        ShowTreeToggleSlot = showTreeToggleSlot;
        _signals = signals ?? [];
        _findings = findings ?? [];
        RebuildSignatureBadge();
        RebuildSignalBadges();
    }

    public TelemetryProcessRecord Record { get; }

    public bool HasSignatureBadge { get; private set; }

    public string SignatureBadgeLabel { get; private set; } = string.Empty;

    public string SignatureBadgeTooltip { get; private set; } = string.Empty;

    public bool IsSignatureTrusted { get; private set; }

    public bool IsSignatureDanger { get; private set; }

    public bool IsSignatureWarn { get; private set; }

    public InspectorSignalBadge? SignalBadge1 { get; private set; }

    public bool HasSignalBadge1 => SignalBadge1 is not null;

    public InspectorSignalBadge? SignalBadge2 { get; private set; }

    public bool HasSignalBadge2 => SignalBadge2 is not null;

    public int OverflowSignalCount { get; private set; }

    public bool HasOverflowSignals => OverflowSignalCount > 0;

    public string OverflowSignalCountText => $"+{OverflowSignalCount}";

    public string OverflowSignalTooltip { get; private set; } = string.Empty;

    public int TotalSignalCount { get; private set; }

    public bool HasAnySignals => TotalSignalCount > 0;

    public bool HasCriticalSignal { get; private set; }

    public bool HasWarnSignal { get; private set; }

    public bool HasSeverityBar => HasCriticalSignal || HasWarnSignal;

    private void RebuildSignatureBadge()
    {
        HasSignatureBadge = false;
        SignatureBadgeLabel = string.Empty;
        SignatureBadgeTooltip = string.Empty;
        IsSignatureTrusted = false;
        IsSignatureDanger = false;
        IsSignatureWarn = false;

        TelemetryStaticProfileDto? sp = Record.StaticProfile;
        if (sp is null)
        {
            return;
        }

        if (InspectorViewModel.TryFormatProcessSignatureBadge(
                sp,
                out string label,
                out string tooltip,
                out bool isTrusted,
                out bool isDanger,
                out bool isWarn))
        {
            HasSignatureBadge = true;
            SignatureBadgeLabel = label;
            SignatureBadgeTooltip = tooltip;
            IsSignatureTrusted = isTrusted;
            IsSignatureDanger = isDanger;
            IsSignatureWarn = isWarn;
        }
    }

    private void RebuildSignalBadges()
    {
        SignalBadge1 = null;
        SignalBadge2 = null;
        OverflowSignalCount = 0;
        OverflowSignalTooltip = string.Empty;
        TotalSignalCount = 0;
        HasCriticalSignal = IsSignatureDanger;
        HasWarnSignal = !IsSignatureDanger && IsSignatureWarn;

        List<InspectorSignalBadge> grouped = [];
        HashSet<string> seenGroups = new(StringComparer.OrdinalIgnoreCase);

        // Synced Detection v4 findings are the sole source of Process Tree detection badges
        // (zero raw AntiDebugQuery / sensor noise). Deduplicate HostSignature.* findings when
        // the inline Signature anomaly badge already communicates that state (Say It Once).
        for (int i = 0; i < _findings.Count; i++)
        {
            DetectionFindingDto f = _findings[i];
            if (f.Severity == TelemetrySignalSeverity.Info)
            {
                continue;
            }

            if ((IsSignatureDanger || IsSignatureWarn)
                && (f.RuleId.StartsWith("HostSignature.", StringComparison.OrdinalIgnoreCase)
                    || f.GroupKey.StartsWith("HostSignature", StringComparison.OrdinalIgnoreCase)))
            {
                TotalSignalCount++;
                if (f.Severity >= TelemetrySignalSeverity.High)
                {
                    HasCriticalSignal = true;
                }
                else if (f.Severity == TelemetrySignalSeverity.Medium)
                {
                    HasWarnSignal = true;
                }

                continue;
            }

            TotalSignalCount++;
            bool isDanger = f.Severity >= TelemetrySignalSeverity.High;
            bool isWarn = f.Severity == TelemetrySignalSeverity.Medium;
            if (isDanger)
            {
                HasCriticalSignal = true;
            }
            else if (isWarn)
            {
                HasWarnSignal = true;
            }

            string dedupKey = !string.IsNullOrWhiteSpace(f.GroupKey) ? f.GroupKey : f.RuleId;
            if (seenGroups.Add(dedupKey))
            {
                string rawLabel = !string.IsNullOrWhiteSpace(f.GroupTitle) ? f.GroupTitle : f.Title;
                string compactLabel = rawLabel.Length > 20 ? string.Concat(rawLabel.AsSpan(0, 19), "…") : rawLabel;
                string attck = f.AttckIds is { Count: > 0 } ? $" ({f.AttckIds[0]})" : string.Empty;
                string tip = string.IsNullOrWhiteSpace(f.Detail)
                    ? $"{f.Title}{attck}"
                    : $"{f.Title}{attck}: {f.Detail}";
                grouped.Add(new InspectorSignalBadge(compactLabel, tip, isDanger, isWarn));
            }
        }

        if (grouped.Count == 0)
        {
            if (HasCriticalSignal)
            {
                HasWarnSignal = false;
            }

            return;
        }

        // Order danger badges ahead of warning badges for immediate visual priority.
        grouped.Sort(static (a, b) => b.IsDanger.CompareTo(a.IsDanger));

        SignalBadge1 = grouped[0];
        if (grouped.Count > 1)
        {
            SignalBadge2 = grouped[1];
        }

        if (grouped.Count > 2)
        {
            OverflowSignalCount = grouped.Count - 2;
            string[] extraLabels = new string[OverflowSignalCount];
            for (int i = 0; i < OverflowSignalCount; i++)
            {
                extraLabels[i] = grouped[i + 2].Label;
            }

            OverflowSignalTooltip = Loc.FormatApp(
                "Inspector.ProcessSignalsOverflowTooltipFormat",
                OverflowSignalCount,
                string.Join(", ", extraLabels));
        }

        if (HasCriticalSignal)
        {
            HasWarnSignal = false;
        }
    }

    public string NodeKey { get; }

    public int ProcessId => Record.ProcessId;

    public int ParentProcessId => Record.ParentProcessId;

    public string PidText => Record.ProcessId.ToString(CultureInfo.InvariantCulture);

    public string ParentPidText => Record.ParentProcessId > 0
        ? Record.ParentProcessId.ToString(CultureInfo.InvariantCulture)
        : "—";

    public string ImageName => Record.ImageName;

    public int Depth { get; }

    public bool IsLastSibling { get; }

    public ulong AncestorContinuesMask { get; }

    public bool HasChildren { get; }

    public bool ShowTreeToggleSlot { get; }

    public bool IsCollapsed { get; }

    public bool IsExpanded => HasChildren && !IsCollapsed;

    public IconKind TreeToggleIcon => IsCollapsed ? IconKind.ChevronRight : IconKind.ChevronDown;

    public int HiddenDescendantCount { get; }

    public bool HasCollapsedDescendants => IsCollapsed && HiddenDescendantCount > 0;

    public string CollapsedCountBadgeText => $"+{HiddenDescendantCount}";

    public string TreeToggleTooltip => IsCollapsed
        ? Loc.Instance.InspectorTreeExpandNodeTooltip
        : Loc.Instance.InspectorTreeCollapseNodeTooltip;

    public string CollapsedDescendantsTooltip => Loc.FormatApp(
        "Inspector.TreeCollapsedCountFormat",
        HiddenDescendantCount);

    public string? CreationMethod => Record.CreationMethod;

    public string ProvenanceLabel => InspectorViewModel.FormatCreationMethod(Record.CreationMethod);

    public bool HasProvenance => !string.IsNullOrEmpty(ProvenanceLabel);

    public bool IsProvenanceDanger =>
        string.Equals(Record.CreationMethod, "RemoteThread", StringComparison.OrdinalIgnoreCase)
        || string.Equals(Record.CreationMethod, "PpidSpoofed", StringComparison.OrdinalIgnoreCase);

    public bool IsProvenanceWarn =>
        string.Equals(Record.CreationMethod, "Wmi", StringComparison.OrdinalIgnoreCase)
        || string.Equals(Record.CreationMethod, "ScheduledTask", StringComparison.OrdinalIgnoreCase)
        || string.Equals(Record.CreationMethod, "PersistenceScheduledTask", StringComparison.OrdinalIgnoreCase);

    public bool IsProvenanceInfo =>
        string.Equals(Record.CreationMethod, "Service", StringComparison.OrdinalIgnoreCase)
        || string.Equals(Record.CreationMethod, "PersistenceService", StringComparison.OrdinalIgnoreCase);

    public string ProvenanceTooltip => !HasProvenance
        ? string.Empty
        : Record.CreatorProcessId > 0
            ? Loc.FormatApp("Inspector.ProvTooltipFormat", ProvenanceLabel, Record.CreatorProcessId)
            : Loc.FormatApp("Inspector.ProvTooltipNoPidFormat", ProvenanceLabel);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasIcon))]
    [NotifyPropertyChangedFor(nameof(HasNoIcon))]
    public partial Bitmap? IconBitmap { get; set; }

    public bool HasIcon => IconBitmap is not null;

    public bool HasNoIcon => IconBitmap is null;

    public Thickness IndentMargin => new(Math.Min(Depth, 6) * 14.0, 0, 0, 0);

    public bool IsAlive => Record.IsAlive;

    public bool IsExited => !Record.IsAlive;

    public string StatusText => Record.IsAlive
        ? Loc.Instance.InspectorProcessRunning
        : Record.ExitCode.HasValue
            ? Loc.FormatApp("Inspector.ProcessExitedCodeFormat", Record.ExitCode.Value)
            : Loc.Instance.InspectorProcessExited;

    public string StartedAtText => Record.StartedAtUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);

    public DateTimeOffset StartedAtUtc => Record.StartedAtUtc;

    [ObservableProperty]
    public partial bool IsSelected { get; set; }

    public void RefreshLocalizedText()
    {
        RebuildSignatureBadge();
        RebuildSignalBadges();
        OnPropertyChanged(nameof(HasSignatureBadge));
        OnPropertyChanged(nameof(SignatureBadgeLabel));
        OnPropertyChanged(nameof(SignatureBadgeTooltip));
        OnPropertyChanged(nameof(IsSignatureTrusted));
        OnPropertyChanged(nameof(IsSignatureDanger));
        OnPropertyChanged(nameof(IsSignatureWarn));
        OnPropertyChanged(nameof(SignalBadge1));
        OnPropertyChanged(nameof(HasSignalBadge1));
        OnPropertyChanged(nameof(SignalBadge2));
        OnPropertyChanged(nameof(HasSignalBadge2));
        OnPropertyChanged(nameof(OverflowSignalCount));
        OnPropertyChanged(nameof(HasOverflowSignals));
        OnPropertyChanged(nameof(OverflowSignalCountText));
        OnPropertyChanged(nameof(OverflowSignalTooltip));
        OnPropertyChanged(nameof(HasCriticalSignal));
        OnPropertyChanged(nameof(HasWarnSignal));
        OnPropertyChanged(nameof(HasSeverityBar));
        OnPropertyChanged(nameof(StatusText));
        OnPropertyChanged(nameof(TreeToggleTooltip));
        OnPropertyChanged(nameof(CollapsedDescendantsTooltip));
        OnPropertyChanged(nameof(ProvenanceLabel));
        OnPropertyChanged(nameof(ProvenanceTooltip));
    }
}

public sealed partial class InspectorArtifactRow : ObservableObject, IInspectorSelectableRow
{
    public InspectorArtifactRow(TelemetryArtifactRecord item, bool sandboxHasDisk = true)
    {
        Item = item;
        SandboxHasDisk = sandboxHasDisk;
    }

    public TelemetryArtifactRecord Item { get; }

    public bool SandboxHasDisk { get; }

    public string ItemKey => Item.ItemKey;

    public string FileName => Item.FileName;

    public string Path => Item.NormalizedPath;

    public string InitialAction => Item.InitialAction;

    public string ActionDisplay => InspectorViewModel.FormatFileAction(Item.InitialAction);

    public string ProcessDisplay => InspectorViewModel.FormatSourceProcess(Item.ProcessName, Item.ProcessId, Item.Source);

    public long SizeBytes => Item.SizeBytes;

    public string SizeText => Item.SizeBytes > 0
        ? InspectorViewModel.FormatByteSize(Item.SizeBytes)
        : "—";

    public DateTimeOffset LastWriteUtc => Item.LastWriteUtc;

    public string LastWriteText => Item.LastWriteUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);

    public string? Sha256 => Item.Sha256;

    public bool CanExtract => Item.CanExtract;

    public TelemetrySource Source => Item.Source;

    public bool IsFromDiskScan => Item.IsFromDiskScan;

    public bool IsMemoryCapture => Item.Source == TelemetrySource.UserApiHook;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ExtractButtonTooltip))]
    public partial string? RuntimeUnavailableTooltip { get; set; }

    public string? ExtractButtonTooltip => !string.IsNullOrWhiteSpace(RuntimeUnavailableTooltip)
        ? RuntimeUnavailableTooltip
        : (!CanExtract && !SandboxHasDisk ? Loc.Instance.InspectorArtifactDiskDestroyedTooltip : null);

    [ObservableProperty]
    public partial bool IsSelected { get; set; }

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(ActionDisplay));
        OnPropertyChanged(nameof(ProcessDisplay));
        OnPropertyChanged(nameof(ExtractButtonTooltip));
    }
}

public sealed partial class InspectorFileRow : ObservableObject, IInspectorSelectableRow
{
    public InspectorFileRow(TelemetryFileEvent record, UnifiedBehaviorEventDto? unified = null)
    {
        Record = record;
        UnifiedRecord = unified;
        Sources = unified?.Sources ?? (record.Source == TelemetrySource.UserApiHook ? UnifiedSourceMask.Api : UnifiedSourceMask.Etw);
    }

    public InspectorFileRow(UnifiedBehaviorEventDto unified)
        : this(
            new TelemetryFileEvent(
                Sequence: unified.AnchorSeq > 0 ? unified.AnchorSeq : unified.UnifiedSeq,
                TimestampUtc: unified.TimestampUtc,
                Action: unified.Action,
                Path: unified.Target,
                ProcessName: unified.ProcessName ?? string.Empty,
                ProcessId: unified.ProcessId,
                SizeBytes: unified.SizeOrBytes,
                Sha256: unified.Sha256,
                CanExtract: unified.CanExtract,
                Source: unified.Sources == UnifiedSourceMask.Api
                    ? TelemetrySource.UserApiHook
                    : (unified.ProcessId <= 0 && (string.IsNullOrWhiteSpace(unified.ProcessName) || string.Equals(unified.ProcessName, "DiskDiff", StringComparison.OrdinalIgnoreCase)))
                        ? TelemetrySource.DiskDiff
                        : TelemetrySource.LiveKernel,
                OldPath: unified.OldPath,
                ProcessStartKey: unified.ProcessStartKey),
            unified)
    {
    }

    public TelemetryFileEvent Record { get; }

    public UnifiedBehaviorEventDto? UnifiedRecord { get; }

    public UnifiedSourceMask Sources { get; }

    public long UnifiedSeq => UnifiedRecord?.UnifiedSeq ?? Record.Sequence;

    public int LinkedRecordCount => Math.Max(1, UnifiedRecord?.LinkedRecordCount ?? 1);

    public string ItemKey => UnifiedRecord is not null
        ? (string.Equals(UnifiedRecord.AnchorTable, "file_events", StringComparison.OrdinalIgnoreCase) && UnifiedRecord.AnchorSeq > 0
            ? $"file:{UnifiedRecord.AnchorSeq}"
            : $"unified:{UnifiedRecord.UnifiedSeq}")
        : $"file:{Record.Sequence}";

    public string SourceBadgeText => FormatSourceMaskBadge(Sources);

    public bool IsDualSource => Sources == UnifiedSourceMask.EtwAndApi;

    public bool IsApiOnlySource => Sources == UnifiedSourceMask.Api;

    public long Sequence => Record.Sequence;

    public string SequenceText => Record.Sequence.ToString(CultureInfo.InvariantCulture);

    public DateTimeOffset TimestampUtc => Record.TimestampUtc;

    public string TimeText => Record.TimestampUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);

    public string RawAction => Record.Action;

    public string ActionDisplay => InspectorViewModel.FormatFileAction(Record.Action);

    public bool IsDeleted => string.Equals(Record.Action, "Deleted", StringComparison.OrdinalIgnoreCase);

    public string Path => Record.Path;

    public string ProcessDisplay => InspectorViewModel.FormatSourceProcess(Record.ProcessName, Record.ProcessId, Record.Source);

    public long SizeBytes => Record.SizeBytes;

    public string SizeText => Record.SizeBytes > 0
        ? InspectorViewModel.FormatByteSize(Record.SizeBytes)
        : "—";

    public bool CanExtract => Record.CanExtract;

    public string ArtifactText => Record.CanExtract
        ? Loc.Instance.InspectorArtifactExtractable
        : Loc.Instance.InspectorArtifactUnavailable;

    [ObservableProperty]
    public partial bool IsSelected { get; set; }

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(ActionDisplay));
        OnPropertyChanged(nameof(ProcessDisplay));
        OnPropertyChanged(nameof(ArtifactText));
    }

    internal static string FormatSourceMaskBadge(UnifiedSourceMask mask) => mask switch
    {
        UnifiedSourceMask.EtwAndApi => "ETW + API",
        UnifiedSourceMask.Api => "API",
        _ => "ETW",
    };
}

public sealed partial class InspectorRegistryRow : ObservableObject, IInspectorSelectableRow
{
    public InspectorRegistryRow(TelemetryRegistryEvent record, UnifiedBehaviorEventDto? unified = null)
    {
        Record = record;
        UnifiedRecord = unified;
        Sources = unified?.Sources ?? (record.Source == TelemetrySource.UserApiHook ? UnifiedSourceMask.Api : UnifiedSourceMask.Etw);
    }

    public InspectorRegistryRow(UnifiedBehaviorEventDto unified)
        : this(
            new TelemetryRegistryEvent(
                Sequence: unified.AnchorSeq > 0 ? unified.AnchorSeq : unified.UnifiedSeq,
                TimestampUtc: unified.TimestampUtc,
                Action: unified.Action,
                KeyPath: unified.Target,
                ValueName: unified.ValueName,
                ValueData: unified.ValueData ?? unified.DetailSummary,
                ProcessName: unified.ProcessName ?? string.Empty,
                ProcessId: unified.ProcessId,
                IsPersistence: unified.IsPersistence,
                Source: unified.Sources == UnifiedSourceMask.Api
                    ? TelemetrySource.UserApiHook
                    : (unified.ProcessId <= 0 && (string.IsNullOrWhiteSpace(unified.ProcessName) || string.Equals(unified.ProcessName, "DiskDiff", StringComparison.OrdinalIgnoreCase)))
                        ? TelemetrySource.DiskDiff
                        : TelemetrySource.LiveKernel,
                ProcessStartKey: unified.ProcessStartKey),
            unified)
    {
    }

    public TelemetryRegistryEvent Record { get; }

    public UnifiedBehaviorEventDto? UnifiedRecord { get; }

    public UnifiedSourceMask Sources { get; }

    public long UnifiedSeq => UnifiedRecord?.UnifiedSeq ?? Record.Sequence;

    public int LinkedRecordCount => Math.Max(1, UnifiedRecord?.LinkedRecordCount ?? 1);

    public string ItemKey => UnifiedRecord is not null
        ? (string.Equals(UnifiedRecord.AnchorTable, "registry_events", StringComparison.OrdinalIgnoreCase) && UnifiedRecord.AnchorSeq > 0
            ? $"reg:{UnifiedRecord.AnchorSeq}"
            : $"unified:{UnifiedRecord.UnifiedSeq}")
        : $"reg:{Record.Sequence}";

    public string SourceBadgeText => InspectorFileRow.FormatSourceMaskBadge(Sources);

    public bool IsDualSource => Sources == UnifiedSourceMask.EtwAndApi;

    public bool IsApiOnlySource => Sources == UnifiedSourceMask.Api;

    public long Sequence => Record.Sequence;

    public string SequenceText => Record.Sequence.ToString(CultureInfo.InvariantCulture);

    public DateTimeOffset TimestampUtc => Record.TimestampUtc;

    public string TimeText => Record.TimestampUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);

    public string RawAction => Record.Action;

    public string ActionDisplay => InspectorViewModel.FormatRegistryAction(Record.Action);

    public string KeyPath => Record.KeyPath;

    public string DisplayKeyPath => string.IsNullOrWhiteSpace(Record.ValueName)
        ? Record.KeyPath
        : $"{Record.KeyPath}\\{Record.ValueName}";

    public bool IsPersistence => Record.IsPersistence;

    public string ProcessDisplay => InspectorViewModel.FormatSourceProcess(Record.ProcessName, Record.ProcessId, Record.Source);

    [ObservableProperty]
    public partial bool IsSelected { get; set; }

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(ActionDisplay));
        OnPropertyChanged(nameof(ProcessDisplay));
    }
}

public sealed partial class InspectorNetworkRow : ObservableObject, IInspectorSelectableRow
{
    public InspectorNetworkRow(TelemetryNetworkEvent record, UnifiedBehaviorEventDto? unified = null)
    {
        Record = record;
        UnifiedRecord = unified;
        Sources = unified?.Sources ?? (record.Source == TelemetrySource.UserApiHook ? UnifiedSourceMask.Api : UnifiedSourceMask.Etw);
    }

    public InspectorNetworkRow(UnifiedBehaviorEventDto unified)
        : this(
            new TelemetryNetworkEvent(
                Sequence: unified.AnchorSeq > 0 ? unified.AnchorSeq : unified.UnifiedSeq,
                TimestampUtc: unified.TimestampUtc,
                Protocol: !string.IsNullOrWhiteSpace(unified.Protocol) ? unified.Protocol : unified.Action,
                RemoteEndpoint: ResolveRemoteEndpoint(unified),
                RemotePort: (ushort)Math.Clamp(unified.RemotePort, 0, ushort.MaxValue),
                DomainName: unified.DomainName,
                ProcessName: unified.ProcessName ?? string.Empty,
                ProcessId: unified.ProcessId,
                BytesSent: unified.SizeOrBytes,
                IsBlocked: unified.IsBlocked,
                Source: unified.Sources == UnifiedSourceMask.Api ? TelemetrySource.UserApiHook : TelemetrySource.LiveKernel,
                ProcessStartKey: unified.ProcessStartKey),
            unified)
    {
    }

    public TelemetryNetworkEvent Record { get; }

    public UnifiedBehaviorEventDto? UnifiedRecord { get; }

    public UnifiedSourceMask Sources { get; }

    public long UnifiedSeq => UnifiedRecord?.UnifiedSeq ?? Record.Sequence;

    public int LinkedRecordCount => Math.Max(1, UnifiedRecord?.LinkedRecordCount ?? 1);

    public string ItemKey => UnifiedRecord is not null
        ? (string.Equals(UnifiedRecord.AnchorTable, "network_events", StringComparison.OrdinalIgnoreCase) && UnifiedRecord.AnchorSeq > 0
            ? $"net:{UnifiedRecord.AnchorSeq}"
            : $"unified:{UnifiedRecord.UnifiedSeq}")
        : $"net:{Record.Sequence}";

    public string SourceBadgeText => InspectorFileRow.FormatSourceMaskBadge(Sources);

    public bool IsDualSource => Sources == UnifiedSourceMask.EtwAndApi;

    public bool IsApiOnlySource => Sources == UnifiedSourceMask.Api;

    public long Sequence => Record.Sequence;

    public string SequenceText => Record.Sequence.ToString(CultureInfo.InvariantCulture);

    public DateTimeOffset TimestampUtc => Record.TimestampUtc;

    public string TimeText => Record.TimestampUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);

    public string Protocol => Record.Protocol;

    public string DestinationDisplay => InspectorViewModel.FormatNetworkDestination(Record);

    public string ProcessDisplay => InspectorViewModel.FormatSourceProcess(Record.ProcessName, Record.ProcessId, Record.Source);

    public bool IsBlocked => Record.IsBlocked;

    public bool IsAllowed => !Record.IsBlocked;

    public string StatusText => Record.IsBlocked
        ? Loc.Instance.InspectorNetworkBlocked
        : Loc.Instance.InspectorNetworkAllowed;

    [ObservableProperty]
    public partial bool IsSelected { get; set; }

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(StatusText));
        OnPropertyChanged(nameof(ProcessDisplay));
    }

    private static string ResolveRemoteEndpoint(UnifiedBehaviorEventDto unified)
    {
        if (!string.IsNullOrWhiteSpace(unified.DomainName)
            && !string.IsNullOrWhiteSpace(unified.DetailSummary))
        {
            string candidate = unified.DetailSummary.Trim();
            if (System.Net.IPAddress.TryParse(candidate, out _))
            {
                return candidate;
            }
        }

        return ExtractEndpointFromTarget(unified.Target);
    }

    private static string ExtractEndpointFromTarget(string target)
    {
        if (string.IsNullOrWhiteSpace(target))
        {
            return string.Empty;
        }

        if (target.StartsWith('['))
        {
            int close = target.IndexOf(']');
            if (close > 1)
            {
                return target[1..close];
            }
        }

        int lastColon = target.LastIndexOf(':');
        if (lastColon > 0 && lastColon < target.Length - 1
            && target.IndexOf(':') == lastColon
            && ushort.TryParse(target.AsSpan(lastColon + 1), NumberStyles.Integer, CultureInfo.InvariantCulture, out _))
        {
            return target[..lastColon];
        }

        return target;
    }
}

public sealed partial class InspectorApiRow : ObservableObject, IInspectorSelectableRow
{
    public InspectorApiRow(TelemetryApiEvent record, Bitmap? iconBitmap = null, UnifiedBehaviorEventDto? unified = null)
    {
        Record = record;
        IconBitmap = iconBitmap;
        UnifiedRecord = unified;
    }

    public InspectorApiRow(UnifiedBehaviorEventDto unified, Bitmap? iconBitmap = null)
        : this(
            new TelemetryApiEvent(
                Sequence: unified.AnchorSeq > 0 ? unified.AnchorSeq : unified.UnifiedSeq,
                TimestampUtc: unified.TimestampUtc,
                ApiId: 0,
                Category: !string.IsNullOrWhiteSpace(unified.Subcategory) ? unified.Subcategory : "System",
                ApiName: !string.IsNullOrWhiteSpace(unified.PrimaryApiName) ? unified.PrimaryApiName : unified.Action,
                ModuleName: unified.ModuleName,
                ArgumentsSummary: string.Equals(unified.Target, unified.PrimaryApiName, StringComparison.Ordinal) ? null : unified.Target,
                ReturnStatus: unified.ReturnStatus,
                Detail: unified.DetailSummary,
                ProcessId: unified.ProcessId,
                ThreadId: unified.ThreadId,
                ProcessStartKey: unified.ProcessStartKey,
                CallerTrustTier: unified.CallerTrustTier,
                CallerModule: unified.CallerModule,
                ProcessName: unified.ProcessName ?? string.Empty,
                Source: TelemetrySource.UserApiHook),
            iconBitmap,
            unified)
    {
    }

    public TelemetryApiEvent Record { get; }

    public UnifiedBehaviorEventDto? UnifiedRecord { get; }

    public long UnifiedSeq => UnifiedRecord?.UnifiedSeq ?? Record.Sequence;

    public int LinkedRecordCount => Math.Max(1, UnifiedRecord?.LinkedRecordCount ?? 1);

    public string ItemKey => UnifiedRecord is not null
        ? (string.Equals(UnifiedRecord.AnchorTable, "api_events", StringComparison.OrdinalIgnoreCase) && UnifiedRecord.AnchorSeq > 0
            ? $"api:{UnifiedRecord.AnchorSeq}"
            : $"unified:{UnifiedRecord.UnifiedSeq}")
        : $"api:{Record.Sequence}";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasIcon))]
    [NotifyPropertyChangedFor(nameof(HasNoIcon))]
    public partial Bitmap? IconBitmap { get; set; }

    public bool HasIcon => IconBitmap is not null;

    public bool HasNoIcon => IconBitmap is null;

    public long Sequence => Record.Sequence;

    public string SequenceText => Record.Sequence.ToString(CultureInfo.InvariantCulture);

    public DateTimeOffset TimestampUtc => Record.TimestampUtc;

    public string TimestampDisplay => Record.TimestampUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);

    public string ProcessDisplay => InspectorViewModel.FormatSourceProcess(Record.ProcessName, Record.ProcessId, Record.Source);

    public string RawCategory => Record.Category;

    public string CategoryDisplay => InspectorSignalTaxonomy.FormatCategoryLabel(Record.Category, Record.ModuleName, Record.ApiName);

    public string ApiName => Record.ApiName;

    public string ArgumentsSummary => string.IsNullOrWhiteSpace(Record.ArgumentsSummary)
        ? "—"
        : Record.ArgumentsSummary;

    public string ReturnStatusDisplay => InspectorViewModel.FormatApiReturnStatus(Record.ReturnStatus);

    public uint CallerTrustTier => Record.CallerTrustTier;

    public bool IsSuspiciousCaller => Record.CallerTrustTier >= 2;

    public bool IsFailedResult => InspectorViewModel.IsApiFailedReturnStatus(Record.ReturnStatus);

    public bool IsCriticalRow => InspectorSignalTaxonomy.IsCriticalApiEvent(Record) || (UnifiedRecord?.IsFlagged == true && !IsSuspiciousCaller && !IsFailedResult);

    public bool IsWarnRow => !IsCriticalRow && (IsSuspiciousCaller || InspectorSignalTaxonomy.IsFlaggedApiEvent(Record));

    public bool HasSeverityBar => IsCriticalRow || IsWarnRow;

    public bool IsWarnResult => IsSuspiciousCaller || IsFailedResult || IsCriticalRow;

    public bool IsNormalResult => !IsWarnResult;

    public bool ShowResultDot => IsSuspiciousCaller || IsCriticalRow || IsFailedResult;

    public bool IsDangerResultDot => IsCriticalRow;

    public bool IsWarnResultDot => ShowResultDot && !IsCriticalRow;

    public string? ResultTooltip => IsSuspiciousCaller
        ? Loc.Instance.InspectorApiCallerTierUnbacked
        : null;

    [ObservableProperty]
    public partial bool IsSelected { get; set; }

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(ProcessDisplay));
        OnPropertyChanged(nameof(CategoryDisplay));
        OnPropertyChanged(nameof(ReturnStatusDisplay));
        OnPropertyChanged(nameof(ResultTooltip));
    }
}

public sealed record InspectorDetailField(
    string Label,
    string Value,
    bool IsMonospace = false,
    IconKind? Icon = null,
    bool IsAccent = false,
    bool IsDanger = false,
    bool IsWarn = false,
    bool IsMuted = false,
    string? Tooltip = null)
{
    public bool HasIcon => Icon.HasValue;

    public IconKind ResolvedIcon => Icon ?? IconKind.Info;

    public bool HasTooltip => !string.IsNullOrWhiteSpace(Tooltip);
}

public sealed class InspectorDetailViewModel
{
    public required BehaviorGraphNodeKind Kind { get; init; }

    public required string ItemKey { get; init; }

    public required string HeaderTitle { get; init; }

    public required string Title { get; init; }

    public required IconKind HeaderIcon { get; init; }

    public StatusIconState IconState { get; init; } = StatusIconState.Neutral;

    public required IReadOnlyList<InspectorDetailField> Metadata { get; init; }

    public IReadOnlyList<InspectorStaticAnomalyBadge> StaticAnomalies { get; init; } = [];

    public bool HasStaticAnomalies => StaticAnomalies.Count > 0;

    public IReadOnlyList<InspectorStaticCapabilityItem> StaticCapabilities { get; init; } = [];

    public bool HasStaticCapabilities => StaticCapabilities.Count > 0;

    public IReadOnlyList<InspectorDetailDetectionItem> Detections { get; init; } = [];

    public bool HasDetections => Detections.Count > 0;

    public IReadOnlyList<InspectorDetailField> ParsedArguments { get; init; } = [];

    public bool HasParsedArguments => ParsedArguments.Count > 0;

    public string? PreviewLabel { get; init; }

    public string? PreviewText { get; init; }

    public bool HasPreviewBlock => !string.IsNullOrWhiteSpace(PreviewText);

    public string? MonospaceLabel { get; init; }

    public string? MonospaceText { get; init; }

    public bool HasMonospaceBlock => !string.IsNullOrWhiteSpace(MonospaceText);

    public bool CanDumpMemory { get; init; }

    public bool CanViewProcessApiCalls { get; init; }

    public bool CanLocateProcessInTree { get; init; }

    public bool CanLocateProcessInGraph { get; init; }

    public bool CanLocateProcessInGraphOnly => CanLocateProcessInGraph && !CanLocateProcessInTree;

    public bool CanLocateTriggeringApi { get; init; }

    public int? TargetProcessId { get; init; }

    public ulong TargetProcessStartKey { get; init; }

    public string? TargetProcessName { get; init; }

    public bool CanExtractArtifact { get; init; }

    public string? TargetGuestPath { get; init; }

    public string? DetectionRuleId { get; init; }

    public string? DetectionRuleLayer { get; init; }

    public string? DetectionGroupTitle { get; init; }

    public string? DetectionDescription { get; init; }

    public string? DetectionBenignContext { get; init; }

    public string? DetectionMaliciousContext { get; init; }

    public IReadOnlyList<string> DetectionAttckIds { get; init; } = [];

    public IReadOnlyList<string> DetectionEvidenceItems { get; init; } = [];

    public bool HasDetectionRuleId => !string.IsNullOrWhiteSpace(DetectionRuleId);

    public bool HasDetectionRuleLayer => !string.IsNullOrWhiteSpace(DetectionRuleLayer);

    public bool HasDetectionGroupTitle => !string.IsNullOrWhiteSpace(DetectionGroupTitle);

    public bool HasDetectionDescription => !string.IsNullOrWhiteSpace(DetectionDescription);

    public bool HasDetectionBenignContext => !string.IsNullOrWhiteSpace(DetectionBenignContext);

    public bool HasDetectionMaliciousContext => !string.IsNullOrWhiteSpace(DetectionMaliciousContext);

    public bool HasDetectionDescriptionAndContext => HasDetectionDescription
        && (HasDetectionBenignContext || HasDetectionMaliciousContext);

    public bool HasDetectionContextCard => HasDetectionDescription
        || HasDetectionBenignContext
        || HasDetectionMaliciousContext;

    public bool HasDetectionAttckIds => DetectionAttckIds.Count > 0;

    public bool HasDetectionRuleMeta => HasDetectionRuleId
        || HasDetectionRuleLayer
        || HasDetectionGroupTitle
        || HasDetectionAttckIds;

    public bool HasDetectionEvidence => DetectionEvidenceItems.Count > 0;

    public bool HasDetectionSection => HasDetectionRuleMeta || HasDetectionContextCard || HasDetectionEvidence;

    public long? UnifiedSeq { get; init; }

    public string? FallbackEvidenceTable { get; init; }

    public long FallbackEvidenceSeq { get; init; }

    public int LinkedRecordCount { get; init; }

    public UnifiedSourceMask Sources { get; init; }

    public bool HasRawRecordsTab => UnifiedSeq is > 0;

    public string FormatForClipboard()
    {
        var sb = new StringBuilder(256);
        sb.AppendLine(Title);
        for (int i = 0; i < Metadata.Count; i++)
        {
            sb.Append(Metadata[i].Label).Append(": ").AppendLine(Metadata[i].Value);
        }

        if (HasDetectionSection)
        {
            sb.AppendLine();
            sb.AppendLine(Loc.Instance.InspectorDetailDetectionEvidenceSection);
            if (HasDetectionRuleLayer)
            {
                sb.Append(Loc.Instance.InspectorDetailRuleLayerLabel).Append(": ").AppendLine(DetectionRuleLayer);
            }

            if (HasDetectionGroupTitle)
            {
                sb.Append(Loc.Instance.InspectorDetailGroupLabel).Append(": ").AppendLine(DetectionGroupTitle);
            }

            if (HasDetectionRuleId)
            {
                sb.Append(Loc.Instance.InspectorDetailRuleIdLabel).Append(": ").AppendLine(DetectionRuleId);
            }

            if (HasDetectionAttckIds)
            {
                sb.Append(Loc.Instance.InspectorDetailAttckLabel).Append(": ").AppendLine(string.Join(", ", DetectionAttckIds));
            }

            if (HasDetectionDescription)
            {
                sb.AppendLine(DetectionDescription);
            }

            if (HasDetectionBenignContext)
            {
                sb.Append(Loc.Instance.InspectorDetailBenignContextLabel).Append(": ").AppendLine(DetectionBenignContext);
            }

            if (HasDetectionMaliciousContext)
            {
                sb.Append(Loc.Instance.InspectorDetailMaliciousContextLabel).Append(": ").AppendLine(DetectionMaliciousContext);
            }

            for (int i = 0; i < DetectionEvidenceItems.Count; i++)
            {
                sb.Append("- ").AppendLine(DetectionEvidenceItems[i]);
            }
        }

        if (HasStaticCapabilities)
        {
            sb.AppendLine();
            sb.AppendLine(Loc.Instance.InspectorDetailStaticCapabilitiesSection);
            for (int i = 0; i < StaticCapabilities.Count; i++)
            {
                InspectorStaticCapabilityItem cap = StaticCapabilities[i];
                sb.Append("- ").Append(cap.Title);
                if (cap.HasAttckId)
                {
                    sb.Append(" (").Append(cap.AttckId).Append(')');
                }

                sb.AppendLine();
            }
        }

        if (HasDetections)
        {
            sb.AppendLine();
            sb.AppendLine(Loc.Instance.InspectorDetailSignalsSection);
            for (int i = 0; i < Detections.Count; i++)
            {
                InspectorDetailDetectionItem det = Detections[i];
                sb.Append("- ").Append(det.Title);
                if (det.HasAttckId)
                {
                    sb.Append(" (").Append(det.AttckId).Append(')');
                }

                sb.AppendLine();
            }
        }

        if (HasParsedArguments)
        {
            sb.AppendLine();
            sb.AppendLine(Loc.Instance.InspectorDetailParsedArgsSection);
            for (int i = 0; i < ParsedArguments.Count; i++)
            {
                sb.Append(ParsedArguments[i].Label).Append(": ").AppendLine(ParsedArguments[i].Value);
            }
        }

        if (HasPreviewBlock)
        {
            sb.AppendLine();
            if (!string.IsNullOrWhiteSpace(PreviewLabel))
            {
                sb.AppendLine(PreviewLabel);
            }

            sb.AppendLine(PreviewText);
        }

        if (HasMonospaceBlock)
        {
            sb.AppendLine();
            if (!string.IsNullOrWhiteSpace(MonospaceLabel))
            {
                sb.AppendLine(MonospaceLabel);
            }

            sb.AppendLine(MonospaceText);
        }

        return sb.ToString().TrimEnd();
    }
}

public sealed partial class InspectorFilterEnumOption : ObservableObject
{
    private readonly Func<string> _labelFactory;

    public InspectorFilterEnumOption(string value, Func<string> labelFactory)
    {
        Value = value;
        _labelFactory = labelFactory;
    }

    public string Value { get; }

    public string Label => _labelFactory();

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Label));
    }

    public override string ToString() => Label;
}

public sealed partial class InspectorFilterOperatorOption : ObservableObject
{
    private readonly Func<string> _labelFactory;

    public InspectorFilterOperatorOption(TelemetryFilterOperator op, Func<string> labelFactory)
    {
        Operator = op;
        _labelFactory = labelFactory;
    }

    public TelemetryFilterOperator Operator { get; }

    public string Label => _labelFactory();

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Label));
    }

    public override string ToString() => Label;
}

public sealed partial class InspectorFilterFieldOption : ObservableObject
{
    private readonly Func<string> _labelFactory;

    public InspectorFilterFieldOption(
        string fieldKey,
        InspectorFilterFieldKind kind,
        Func<string> labelFactory,
        IReadOnlyList<InspectorFilterEnumOption>? enumOptions = null)
    {
        FieldKey = fieldKey;
        Kind = kind;
        _labelFactory = labelFactory;
        EnumOptions = enumOptions ?? [];
    }

    public string FieldKey { get; }

    public InspectorFilterFieldKind Kind { get; }

    public IReadOnlyList<InspectorFilterEnumOption> EnumOptions { get; }

    public bool IsEnum => Kind == InspectorFilterFieldKind.Enum;

    public bool IsTextOrNumeric => !IsEnum;

    public string Label => _labelFactory();

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Label));
        for (int i = 0; i < EnumOptions.Count; i++)
        {
            EnumOptions[i].RefreshLocalizedText();
        }
    }

    public override string ToString() => Label;
}

public sealed partial class InspectorColumnPopoverCheckItem : ObservableObject
{
    private readonly Func<string> _labelFactory;

    public InspectorColumnPopoverCheckItem(string value, Func<string> labelFactory, bool isChecked)
    {
        Value = value;
        _labelFactory = labelFactory;
        IsChecked = isChecked;
    }

    public string Value { get; }

    public string Label => _labelFactory();

    [ObservableProperty]
    public partial bool IsChecked { get; set; }

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Label));
    }
}

public sealed partial class InspectorFilterRuleRow : ObservableObject
{
    private readonly Func<InspectorFilterFieldKind, IReadOnlyList<InspectorFilterOperatorOption>> _operatorResolver;

    public InspectorFilterRuleRow(
        IReadOnlyList<InspectorFilterFieldOption> availableFields,
        Func<InspectorFilterFieldKind, IReadOnlyList<InspectorFilterOperatorOption>> operatorResolver,
        TelemetryFilterCondition? initialCondition = null)
    {
        AvailableFields = availableFields;
        _operatorResolver = operatorResolver;
        ValueText = string.Empty;

        InspectorFilterFieldOption? field = null;
        if (initialCondition is not null)
        {
            for (int i = 0; i < availableFields.Count; i++)
            {
                if (string.Equals(availableFields[i].FieldKey, initialCondition.Field, StringComparison.OrdinalIgnoreCase))
                {
                    field = availableFields[i];
                    break;
                }
            }
        }

        field ??= availableFields.Count > 0 ? availableFields[0] : null;
        SelectedField = field;

        if (initialCondition is not null && field is not null)
        {
            for (int i = 0; i < AvailableOperators.Count; i++)
            {
                if (AvailableOperators[i].Operator == initialCondition.Operator)
                {
                    SelectedOperator = AvailableOperators[i];
                    break;
                }
            }

            if (field.IsEnum)
            {
                for (int i = 0; i < EnumOptions.Count; i++)
                {
                    if (string.Equals(EnumOptions[i].Value, initialCondition.Value, StringComparison.OrdinalIgnoreCase))
                    {
                        SelectedEnumOption = EnumOptions[i];
                        break;
                    }
                }
            }
            else
            {
                ValueText = initialCondition.Value;
            }
        }
    }

    public IReadOnlyList<InspectorFilterFieldOption> AvailableFields { get; }

    public ObservableCollection<InspectorFilterOperatorOption> AvailableOperators { get; } = [];

    public ObservableCollection<InspectorFilterEnumOption> EnumOptions { get; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsEnumField))]
    [NotifyPropertyChangedFor(nameof(IsTextField))]
    public partial InspectorFilterFieldOption? SelectedField { get; set; }

    public bool IsEnumField => SelectedField is { IsEnum: true };

    public bool IsTextField => !IsEnumField;

    [ObservableProperty]
    public partial InspectorFilterOperatorOption? SelectedOperator { get; set; }

    [ObservableProperty]
    public partial InspectorFilterEnumOption? SelectedEnumOption { get; set; }

    [ObservableProperty]
    public partial string ValueText { get; set; }

    partial void OnSelectedFieldChanged(InspectorFilterFieldOption? value)
    {
        AvailableOperators.Clear();
        EnumOptions.Clear();

        if (value is null)
        {
            SelectedOperator = null;
            SelectedEnumOption = null;
            return;
        }

        IReadOnlyList<InspectorFilterOperatorOption> ops = _operatorResolver(value.Kind);
        for (int i = 0; i < ops.Count; i++)
        {
            AvailableOperators.Add(ops[i]);
        }

        SelectedOperator = AvailableOperators.Count > 0 ? AvailableOperators[0] : null;

        if (value.IsEnum)
        {
            for (int i = 0; i < value.EnumOptions.Count; i++)
            {
                EnumOptions.Add(value.EnumOptions[i]);
            }

            SelectedEnumOption = EnumOptions.Count > 0 ? EnumOptions[0] : null;
        }
        else
        {
            SelectedEnumOption = null;
        }
    }

    public TelemetryFilterCondition? ToCondition()
    {
        if (SelectedField is null || SelectedOperator is null)
        {
            return null;
        }

        if (SelectedField.IsEnum)
        {
            if (SelectedEnumOption is null)
            {
                return null;
            }

            return new TelemetryFilterCondition(
                SelectedField.FieldKey,
                SelectedOperator.Operator,
                SelectedEnumOption.Value);
        }

        string trimmed = ValueText.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return null;
        }

        return new TelemetryFilterCondition(
            SelectedField.FieldKey,
            SelectedOperator.Operator,
            trimmed);
    }

    public void RefreshLocalizedText()
    {
        for (int i = 0; i < AvailableOperators.Count; i++)
        {
            AvailableOperators[i].RefreshLocalizedText();
        }

        for (int i = 0; i < EnumOptions.Count; i++)
        {
            EnumOptions[i].RefreshLocalizedText();
        }
    }
}

public sealed partial class InspectorActiveFilterChip : ObservableObject
{
    public InspectorActiveFilterChip(
        int index,
        TelemetryPageTab tableTab,
        TelemetryFilterCondition condition,
        string displayText,
        string logicLabel)
    {
        Index = index;
        TableTab = tableTab;
        Condition = condition;
        DisplayText = displayText;
        LogicLabel = logicLabel;
    }

    public int Index { get; }

    public TelemetryPageTab TableTab { get; }

    public TelemetryFilterCondition Condition { get; }

    public bool ShowLogicSeparator => Index > 0;

    [ObservableProperty]
    public partial string DisplayText { get; set; }

    [ObservableProperty]
    public partial string LogicLabel { get; set; }
}

public sealed partial class InspectorSignalRow : ObservableObject, IInspectorSelectableRow
{
    public InspectorSignalRow(TelemetrySecuritySignal record, Bitmap? iconBitmap = null)
    {
        Record = record;
        IconBitmap = iconBitmap;
    }

    public TelemetrySecuritySignal Record { get; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasIcon))]
    [NotifyPropertyChangedFor(nameof(HasNoIcon))]
    public partial Bitmap? IconBitmap { get; set; }

    public bool HasIcon => IconBitmap is not null;

    public bool HasNoIcon => IconBitmap is null;

    public long Sequence => Record.Sequence;

    public string TimestampDisplay => Record.TimestampUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);

    public TelemetrySignalSeverity Severity => Record.Severity;

    public bool IsDangerRow => Record.Severity >= TelemetrySignalSeverity.High;

    public bool IsWarnRow => Record.Severity == TelemetrySignalSeverity.Medium;

    public bool IsNeutralRow => Record.Severity <= TelemetrySignalSeverity.Low;

    public string SeverityDisplay => InspectorViewModel.FormatSeverityLabel(Record.Severity);

    public string SignalCode => Record.SignalCode;

    public string SignalDisplay
    {
        get
        {
            InspectorSignalTaxonomy.SignalPresentation pres = InspectorSignalTaxonomy.ClassifySignal(Record);
            return !string.IsNullOrWhiteSpace(pres.Label) ? pres.Label : Record.SignalCode;
        }
    }

    public string CategoryDisplay => string.IsNullOrWhiteSpace(Record.Category) ? "—" : Record.Category;

    public string Summary => Record.Summary;

    public string ProcessDisplay => InspectorViewModel.FormatSourceProcess(Record.ProcessName, Record.ProcessId, Record.Source);

    public bool IsHostVerified => Record.TrustLevel == TelemetryTrustLevel.HostVerified;

    public string TrustDisplay => IsHostVerified
        ? Loc.Instance.InspectorTrustHostVerified
        : Loc.Instance.InspectorTrustGuestReported;

    [ObservableProperty]
    public partial bool IsSelected { get; set; }

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(SeverityDisplay));
        OnPropertyChanged(nameof(SignalDisplay));
        OnPropertyChanged(nameof(ProcessDisplay));
        OnPropertyChanged(nameof(TrustDisplay));
    }
}

public sealed partial class InspectorAnalysisDriverRow : ObservableObject
{
    public InspectorAnalysisDriverRow(
        DetectionSliceDriverDto driver,
        DetectionFindingDto? matchedFinding)
    {
        Driver = driver;
        MatchedFinding = matchedFinding;
    }

    public DetectionSliceDriverDto Driver { get; }

    public DetectionFindingDto? MatchedFinding { get; }

    public string Title => IsModelDriver && string.Equals(Driver.RuleId, "Model.Probabilities", StringComparison.OrdinalIgnoreCase)
        ? FormatLocalizedModelProbabilitySummary(Driver.Title)
        : (!string.IsNullOrWhiteSpace(MatchedFinding?.Title)
            ? MatchedFinding.Title
            : (!string.IsNullOrWhiteSpace(Driver.Title) ? Driver.Title : Driver.RuleId));

    public string RuleId => Driver.RuleId;

    public string? GroupTitle => MatchedFinding?.GroupTitle;

    public bool HasGroupTitle => !string.IsNullOrWhiteSpace(GroupTitle);

    public string? BenignContext => MatchedFinding?.BenignContext;

    public bool HasBenignContext => !string.IsNullOrWhiteSpace(BenignContext);

    public string? MaliciousContext => MatchedFinding?.MaliciousContext;

    public bool HasMaliciousContext => !string.IsNullOrWhiteSpace(MaliciousContext);

    public string PackId => InspectorViewModel.ResolveCanonicalPackId(Driver.RuleId, Driver.Layer, Driver.PackId ?? MatchedFinding?.PackId);

    public bool IsModelDriver => string.Equals(PackId, DetectionSliceDriverPacks.DecisionModel, StringComparison.OrdinalIgnoreCase);

    public string LayerLabel => InspectorViewModel.FormatRulePackLabel(PackId);

    public string AttckId => MatchedFinding?.AttckIds is { Count: > 0 } ids ? ids[0] : string.Empty;

    public bool HasAttckId => !string.IsNullOrWhiteSpace(AttckId);

    public bool IsDanger => Driver.Severity >= TelemetrySignalSeverity.High;

    public bool IsWarn => Driver.Severity == TelemetrySignalSeverity.Medium;

    public bool IsPositiveRescue => IsModelDriver && Driver.WeightDelta > 0.05;

    public bool IsHeavyDrop => IsModelDriver
        ? Driver.WeightDelta <= -10.0
        : (Driver.WeightDelta >= 15.0 || IsDanger);

    public bool IsWarnDrop => IsModelDriver && Driver.WeightDelta < -0.05 && Driver.WeightDelta > -10.0;

    public bool IsNeutralDelta => !IsPositiveRescue && !IsHeavyDrop && !IsWarnDrop;

    public string DeltaText => FormatDriverDeltaText(Driver.WeightDelta, IsModelDriver);

    internal static string FormatDriverDeltaText(double weightDelta, bool isModelDriver)
    {
        int rounded = (int)Math.Round(weightDelta, MidpointRounding.AwayFromZero);
        if (isModelDriver)
        {
            return rounded > 0
                ? string.Create(CultureInfo.InvariantCulture, $"+{rounded}")
                : (rounded < 0 ? rounded.ToString(CultureInfo.InvariantCulture) : "0");
        }

        return rounded > 0
            ? string.Create(CultureInfo.InvariantCulture, $"-{rounded}")
            : "0";
    }

    public IconKind Icon => InspectorViewModel.FormatRulePackIcon(PackId);

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Title));
        OnPropertyChanged(nameof(LayerLabel));
    }

    internal static string FormatLocalizedModelProbabilitySummary(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return Loc.Instance.AiModelsRoleDecisionShort;
        }

        string[] segments = raw.Split('·', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var formatted = new List<string>(segments.Length);
        for (int i = 0; i < segments.Length; i++)
        {
            string seg = segments[i];
            int spaceIdx = seg.IndexOf(' ');
            if (spaceIdx <= 0)
            {
                formatted.Add(seg);
                continue;
            }

            string token = seg[..spaceIdx].Trim().ToLowerInvariant();
            string rest = seg[(spaceIdx + 1)..].Trim();
            string localizedToken = token switch
            {
                "benign" => Loc.Instance.InspectorVerdictSafe,
                "low_risk" => Loc.Instance.InspectorSeverityLow,
                "suspicious" => Loc.Instance.InspectorVerdictSuspicious,
                "malicious" => Loc.Instance.InspectorVerdictMalicious,
                _ => InspectorViewModel.FormatRadarAxisLabel(token),
            };
            if (string.Equals(localizedToken, token, StringComparison.Ordinal))
            {
                localizedToken = seg[..spaceIdx].Trim();
            }
            formatted.Add(string.Concat(localizedToken, " ", rest));
        }

        return formatted.Count > 0 ? string.Join(" · ", formatted) : raw;
    }
}

public sealed partial class InspectorAttckHitRow : ObservableObject
{
    public InspectorAttckHitRow(DetectionAttckHitDto hit)
    {
        Hit = hit;
    }

    public DetectionAttckHitDto Hit { get; }

    public string TechniqueId => Hit.TechniqueId;

    public string Tactic => string.IsNullOrWhiteSpace(Hit.Tactic) ? "—" : Hit.Tactic;

    public string CountText => Hit.FindingCount.ToString(CultureInfo.InvariantCulture);

    public bool IsDanger => Hit.MaxSeverity >= TelemetrySignalSeverity.High;

    public bool IsWarn => Hit.MaxSeverity == TelemetrySignalSeverity.Medium;
}

public sealed partial class InspectorOverflowTabItem : ObservableObject
{
    private readonly Func<string> _labelSelector;

    public InspectorOverflowTabItem(
        InspectorTab tab,
        IconKind icon,
        Func<string> labelSelector,
        bool isActive,
        int badgeCount = 0,
        bool isBadgeWarn = false)
    {
        Tab = tab;
        Icon = icon;
        _labelSelector = labelSelector;
        IsActive = isActive;
        BadgeCount = badgeCount;
        IsBadgeWarn = isBadgeWarn;
    }

    public InspectorTab Tab { get; }

    public IconKind Icon { get; }

    public string Label => _labelSelector();

    [ObservableProperty]
    public partial bool IsActive { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasBadge))]
    [NotifyPropertyChangedFor(nameof(BadgeText))]
    public partial int BadgeCount { get; set; }

    [ObservableProperty]
    public partial bool IsBadgeWarn { get; set; }

    public bool HasBadge => BadgeCount > 0;

    public string BadgeText => BadgeCount.ToString(CultureInfo.InvariantCulture);

    public void RefreshLocalizedText() => OnPropertyChanged(nameof(Label));
}

public sealed partial class InspectorReportFindingRow : ObservableObject
{
    public InspectorReportFindingRow(DetectionFindingDto finding)
    {
        Finding = finding;
    }

    public DetectionFindingDto Finding { get; }

    public string FindingId => Finding.FindingId;

    public AstaRuleLayer Layer => Finding.Layer;

    public string Title => Finding.Title;

    public string Detail => string.IsNullOrWhiteSpace(Finding.Detail) ? Finding.RuleId : Finding.Detail;

    public string? GroupTitle => Finding.GroupTitle;

    public bool HasGroupTitle => !string.IsNullOrWhiteSpace(GroupTitle);

    public string? BenignContext => Finding.BenignContext;

    public bool HasBenignContext => !string.IsNullOrWhiteSpace(BenignContext);

    public string? MaliciousContext => Finding.MaliciousContext;

    public bool HasMaliciousContext => !string.IsNullOrWhiteSpace(MaliciousContext);

    public bool HasCount => Finding.Occurrences > 1;

    public string CountText => string.Create(CultureInfo.InvariantCulture, $"×{Finding.Occurrences}");

    public string PackId => InspectorViewModel.ResolveCanonicalPackId(Finding.RuleId, Finding.Layer, Finding.PackId);

    public string LayerLabel => InspectorViewModel.FormatRulePackLabel(PackId);

    public bool IsAccentLayer => InspectorViewModel.IsAccentRulePack(PackId);

    public string PrimaryAttckId => Finding.AttckIds is { Count: > 0 } ids ? ids[0] : string.Empty;

    public bool HasAttck => !string.IsNullOrWhiteSpace(PrimaryAttckId);

    public bool IsDanger => Finding.Severity >= TelemetrySignalSeverity.High;

    public bool IsWarn => Finding.Severity == TelemetrySignalSeverity.Medium;

    public bool IsNeutral => Finding.Severity <= TelemetrySignalSeverity.Low;

    public IconKind Icon => InspectorViewModel.FormatRulePackIcon(PackId);

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(LayerLabel));
    }
}

public sealed partial class InspectorFilterPresetItem : ObservableObject
{
    private readonly Func<string> _labelFactory;

    public InspectorFilterPresetItem(
        string key,
        IconKind icon,
        Func<string> labelFactory,
        TelemetryFilterLogic logic,
        IReadOnlyList<TelemetryFilterCondition> conditions)
    {
        Key = key;
        Icon = icon;
        _labelFactory = labelFactory;
        Logic = logic;
        Conditions = conditions;
    }

    public string Key { get; }

    public IconKind Icon { get; }

    public TelemetryFilterLogic Logic { get; }

    public IReadOnlyList<TelemetryFilterCondition> Conditions { get; }

    public string Label => _labelFactory();

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Label));
    }
}
