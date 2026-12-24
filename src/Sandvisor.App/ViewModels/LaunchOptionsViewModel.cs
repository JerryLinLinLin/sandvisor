using System.Collections.ObjectModel;
using Avalonia.Media.Imaging;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Shell;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.ViewModels;

public enum LaunchOptionsTargetKind
{
    NewDisposable = 0,
    NewPersistent = 1,
    ExistingSandbox = 2,
}

public sealed record LaunchOptionsResult(
    string? TargetSandboxId,
    LifecycleMode LifecycleMode,
    string? TemplateId,
    NetworkIsolationMode NetworkMode,
    NetworkProfileConfig? CustomNetworkProfile,
    IReadOnlyList<TargetDeliveryEntry> TargetDeliveries,
    FileDeliveryMode EffectiveDeliveryMode,
    bool AllowRestartForPlan9,
    bool DiscardSavedStateForPlan9,
    bool ForceHostInstalledRun);

public enum LaunchNetworkOptionKind
{
    Offline = 0,
    InternetOnly = 1,
    Custom = 2,
}

public sealed partial class LaunchNetworkOptionItem : ObservableObject
{
    private readonly Func<string> _getCustomLabel;
    private readonly Func<IconKind> _getCustomIcon;

    public LaunchNetworkOptionItem(
        LaunchNetworkOptionKind kind,
        Func<string> getCustomLabel,
        Func<IconKind> getCustomIcon)
    {
        Kind = kind;
        _getCustomLabel = getCustomLabel;
        _getCustomIcon = getCustomIcon;
    }

    public LaunchNetworkOptionKind Kind { get; }

    public IconKind Icon => Kind switch
    {
        LaunchNetworkOptionKind.Offline => IconKind.Ban,
        LaunchNetworkOptionKind.InternetOnly => IconKind.Globe,
        _ => _getCustomIcon(),
    };

    public string Label => Kind switch
    {
        LaunchNetworkOptionKind.Offline => Loc.Instance.HomePrefOffline,
        LaunchNetworkOptionKind.InternetOnly => Loc.Instance.HomePrefInternetOnly,
        _ => _getCustomLabel(),
    };

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Icon));
        OnPropertyChanged(nameof(Label));
    }

    public override string ToString() => Label;
}

public sealed partial class DeliveryChoiceOption : ObservableObject
{
    public DeliveryChoiceOption(FileDeliveryMode mode)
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

    [ObservableProperty]
    public partial bool IsSelected { get; set; }

    public string Label => Mode switch
    {
        FileDeliveryMode.Copy => Loc.Instance.HomeFileAccessCopy,
        FileDeliveryMode.MapReadOnly => Loc.Instance.HomeFileAccessReadOnly,
        FileDeliveryMode.MapReadWrite => Loc.Instance.HomeFileAccessReadWrite,
        _ => Loc.Instance.HomeFileAccessAuto,
    };

    public string ShortSummary => Mode switch
    {
        FileDeliveryMode.Copy => Loc.Instance.LaunchOptionsDeliveryCopyShort,
        FileDeliveryMode.MapReadOnly => Loc.Instance.LaunchOptionsDeliveryMapRoShort,
        FileDeliveryMode.MapReadWrite => Loc.Instance.LaunchOptionsDeliveryMapRwShort,
        _ => string.Empty,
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
        OnPropertyChanged(nameof(ShortSummary));
        OnPropertyChanged(nameof(Tooltip));
    }

    public override string ToString() => Label;
}

public sealed partial class LaunchTargetItemViewModel : ObservableObject
{
    private readonly Action _onDeliveryChanged;
    private bool _suppressNotify;

    public LaunchTargetItemViewModel(
        string hostPath,
        bool isDirectory,
        bool isHostInstalledWarning,
        string? hostInstalledWarningMessage,
        FileDeliveryMode initialMode,
        Action onDeliveryChanged,
        Bitmap? shellIcon = null)
    {
        HostPath = hostPath;
        IsDirectory = isDirectory;
        IsHostInstalledWarning = isHostInstalledWarning;
        HostInstalledWarningMessage = hostInstalledWarningMessage;
        _onDeliveryChanged = onDeliveryChanged;
        ShellIcon = shellIcon;

        string trimmed = Path.TrimEndingDirectorySeparator(hostPath);
        string leaf = Path.GetFileName(trimmed);
        DisplayName = string.IsNullOrWhiteSpace(leaf) ? hostPath : leaf;
        string? parentDir = Path.GetDirectoryName(trimmed);
        ParentDirectoryDisplay = string.IsNullOrWhiteSpace(parentDir) ? hostPath : parentDir;

        AvailableOptions = isDirectory
            ? [
                new DeliveryChoiceOption(FileDeliveryMode.MapReadOnly),
                new DeliveryChoiceOption(FileDeliveryMode.Copy),
                new DeliveryChoiceOption(FileDeliveryMode.MapReadWrite),
            ]
            : [
                new DeliveryChoiceOption(FileDeliveryMode.Copy),
                new DeliveryChoiceOption(FileDeliveryMode.MapReadOnly),
            ];

        FileDeliveryMode resolved = NormalizeModeForItem(initialMode, isDirectory);
        _suppressNotify = true;
        try
        {
            SelectedOption = FindOption(resolved);
        }
        finally
        {
            _suppressNotify = false;
        }
    }

    public string HostPath { get; }

    public string DisplayName { get; }

    public string ParentDirectoryDisplay { get; }

    public bool IsDirectory { get; }

    public bool IsFile => !IsDirectory;

    public bool IsHostInstalledWarning { get; }

    public string? HostInstalledWarningMessage { get; }

    public IconKind ItemIcon => IsDirectory ? IconKind.Folder : IconKind.File;

    public Bitmap? ShellIcon { get; }

    public bool HasShellIcon => ShellIcon is not null;

    public IReadOnlyList<DeliveryChoiceOption> AvailableOptions { get; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(EffectiveMode))]
    [NotifyPropertyChangedFor(nameof(IsReadWrite))]
    public partial DeliveryChoiceOption SelectedOption { get; set; } = null!;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsBlocked))]
    public partial string? PolicyBlockMessage { get; set; }

    [ObservableProperty]
    public partial bool RequiresDriveRootConfirmation { get; set; }

    public bool IsBlocked => !string.IsNullOrWhiteSpace(PolicyBlockMessage);

    public FileDeliveryMode EffectiveMode => SelectedOption?.Mode
        ?? (IsDirectory ? FileDeliveryMode.MapReadOnly : FileDeliveryMode.Copy);

    public bool IsReadWrite => EffectiveMode == FileDeliveryMode.MapReadWrite;

    public void SetModeSilently(FileDeliveryMode mode)
    {
        FileDeliveryMode resolved = NormalizeModeForItem(mode, IsDirectory);
        DeliveryChoiceOption option = FindOption(resolved);
        if (ReferenceEquals(SelectedOption, option))
        {
            return;
        }

        _suppressNotify = true;
        try
        {
            SelectedOption = option;
        }
        finally
        {
            _suppressNotify = false;
        }
    }

    public void RefreshLocalizedText()
    {
        for (int i = 0; i < AvailableOptions.Count; i++)
        {
            AvailableOptions[i].RefreshLocalizedText();
        }
    }

    partial void OnSelectedOptionChanged(DeliveryChoiceOption value)
    {
        if (!_suppressNotify)
        {
            _onDeliveryChanged();
        }
    }

    private DeliveryChoiceOption FindOption(FileDeliveryMode mode)
    {
        for (int i = 0; i < AvailableOptions.Count; i++)
        {
            if (AvailableOptions[i].Mode == mode)
            {
                return AvailableOptions[i];
            }
        }

        return AvailableOptions[0];
    }

    public static FileDeliveryMode NormalizeModeForItem(FileDeliveryMode requested, bool isDirectory)
    {
        return requested switch
        {
            FileDeliveryMode.Auto => isDirectory ? FileDeliveryMode.MapReadOnly : FileDeliveryMode.Copy,
            FileDeliveryMode.Copy => FileDeliveryMode.Copy,
            FileDeliveryMode.MapReadOnly => FileDeliveryMode.MapReadOnly,
            FileDeliveryMode.MapReadWrite => isDirectory ? FileDeliveryMode.MapReadWrite : FileDeliveryMode.MapReadOnly,
            _ => isDirectory ? FileDeliveryMode.MapReadOnly : FileDeliveryMode.Copy,
        };
    }
}

public sealed partial class LaunchOptionsViewModel : ObservableObject, IDisposable
{
    private const int MaxShellIconsPerLoad = 64;

    private readonly Func<LaunchOptionsResult, Task> _onConfirmAsync;
    private readonly Action _onClose;
    private readonly Func<NetworkProfileConfig?, Action<NetworkProfileConfig>, Task> _openCustomNetworkAsync;
    private readonly HostShellIconCache _shellIconCache = new();

    private string? _dataRootPath;
    private string? _callerUserProfilePath;
    private NetworkProfileConfig? _customNetworkConfig;
    private bool _syncingDelivery;
    private bool _syncingDeliveryOption;
    private bool _syncingNetworkOption;

    public LaunchOptionsViewModel(
        Func<LaunchOptionsResult, Task> onConfirmAsync,
        Action onClose,
        Func<NetworkProfileConfig?, Action<NetworkProfileConfig>, Task> openCustomNetworkAsync)
    {
        _onConfirmAsync = onConfirmAsync;
        _onClose = onClose;
        _openCustomNetworkAsync = openCustomNetworkAsync;

        NetworkOptions =
        [
            new LaunchNetworkOptionItem(LaunchNetworkOptionKind.Offline, () => CustomNetworkButtonLabel, GetCustomNetworkIcon),
            new LaunchNetworkOptionItem(LaunchNetworkOptionKind.InternetOnly, () => CustomNetworkButtonLabel, GetCustomNetworkIcon),
            new LaunchNetworkOptionItem(LaunchNetworkOptionKind.Custom, () => CustomNetworkButtonLabel, GetCustomNetworkIcon),
        ];
        SyncSelectedNetworkOptionFromMode();
    }

    public IReadOnlyList<LaunchNetworkOptionItem> NetworkOptions { get; }

    [ObservableProperty]
    public partial LaunchNetworkOptionItem? SelectedNetworkOption { get; set; }

    [ObservableProperty]
    public partial DeliveryChoiceOption? SelectedDeliveryOption { get; set; }

    public ObservableCollection<LaunchTargetItemViewModel> Items { get; } = [];

    public ObservableCollection<DeliveryChoiceOption> DeliveryModeOptions { get; } = [];

    public ObservableCollection<SandboxListItemViewModel> ExistingSandboxes { get; } = [];

    public ObservableCollection<TemplateOptionItem> TemplateOptions { get; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsTargetNewDisposable))]
    [NotifyPropertyChangedFor(nameof(IsTargetNewPersistent))]
    [NotifyPropertyChangedFor(nameof(IsTargetNew))]
    [NotifyPropertyChangedFor(nameof(IsTargetExisting))]
    [NotifyPropertyChangedFor(nameof(ShowSavedStateMapNotice))]
    [NotifyPropertyChangedFor(nameof(ShowPlan9RestartNotice))]
    [NotifyPropertyChangedFor(nameof(ShowEphemeralPlan9BlockedNotice))]
    [NotifyPropertyChangedFor(nameof(HasAnyPinnedNotice))]
    [NotifyPropertyChangedFor(nameof(RequiresDiscardSavedState))]
    [NotifyPropertyChangedFor(nameof(RequiresRestartForPlan9))]
    [NotifyPropertyChangedFor(nameof(IsEphemeralPlan9Blocked))]
    [NotifyPropertyChangedFor(nameof(IsConfirmWarning))]
    [NotifyPropertyChangedFor(nameof(IsConfirmPrimary))]
    [NotifyPropertyChangedFor(nameof(ConfirmButtonLabel))]
    [NotifyPropertyChangedFor(nameof(CanConfirm))]
    public partial LaunchOptionsTargetKind TargetKind { get; set; }

    public bool IsTargetNewDisposable => TargetKind == LaunchOptionsTargetKind.NewDisposable;

    public bool IsTargetNewPersistent => TargetKind == LaunchOptionsTargetKind.NewPersistent;

    public bool IsTargetNew => TargetKind is LaunchOptionsTargetKind.NewDisposable or LaunchOptionsTargetKind.NewPersistent;

    public bool IsTargetExisting => TargetKind == LaunchOptionsTargetKind.ExistingSandbox;

    public bool HasExistingSandboxes => ExistingSandboxes.Count > 0;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowSavedStateMapNotice))]
    [NotifyPropertyChangedFor(nameof(ShowPlan9RestartNotice))]
    [NotifyPropertyChangedFor(nameof(ShowEphemeralPlan9BlockedNotice))]
    [NotifyPropertyChangedFor(nameof(HasAnyPinnedNotice))]
    [NotifyPropertyChangedFor(nameof(RequiresDiscardSavedState))]
    [NotifyPropertyChangedFor(nameof(RequiresRestartForPlan9))]
    [NotifyPropertyChangedFor(nameof(IsEphemeralPlan9Blocked))]
    [NotifyPropertyChangedFor(nameof(IsConfirmWarning))]
    [NotifyPropertyChangedFor(nameof(IsConfirmPrimary))]
    [NotifyPropertyChangedFor(nameof(ConfirmButtonLabel))]
    [NotifyPropertyChangedFor(nameof(CanConfirm))]
    public partial SandboxListItemViewModel? SelectedExistingSandbox { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanConfirm))]
    public partial TemplateOptionItem? SelectedTemplateOption { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsNetworkOffline))]
    [NotifyPropertyChangedFor(nameof(IsNetworkInternetOnly))]
    [NotifyPropertyChangedFor(nameof(IsNetworkCustom))]
    [NotifyPropertyChangedFor(nameof(CustomNetworkButtonLabel))]
    public partial NetworkIsolationMode SelectedNetworkMode { get; set; } = NetworkIsolationMode.InternetOnly;

    public bool IsNetworkOffline => SelectedNetworkMode == NetworkIsolationMode.AirGapped;

    public bool IsNetworkInternetOnly => SelectedNetworkMode == NetworkIsolationMode.InternetOnly;

    public bool IsNetworkCustom => SelectedNetworkMode is NetworkIsolationMode.StandardNat
        or NetworkIsolationMode.Transparent
        or NetworkIsolationMode.VpnTunnel;

    public string CustomNetworkButtonLabel => SettingsViewModel.FormatCustomNetworkButtonLabel(
        IsNetworkCustom,
        SelectedNetworkMode,
        _customNetworkConfig);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsDeliveryAuto))]
    [NotifyPropertyChangedFor(nameof(IsDeliveryCopy))]
    [NotifyPropertyChangedFor(nameof(IsDeliveryMapRo))]
    [NotifyPropertyChangedFor(nameof(IsDeliveryMapRw))]
    public partial FileDeliveryMode? SelectedDeliveryMode { get; set; } = FileDeliveryMode.Auto;

    public bool IsDeliveryAuto => SelectedDeliveryMode == FileDeliveryMode.Auto;

    public bool IsDeliveryCopy => SelectedDeliveryMode == FileDeliveryMode.Copy;

    public bool IsDeliveryMapRo => SelectedDeliveryMode == FileDeliveryMode.MapReadOnly;

    public bool IsDeliveryMapRw => SelectedDeliveryMode == FileDeliveryMode.MapReadWrite;

    public int FileCount { get; private set; }

    public int FolderCount { get; private set; }

    public bool HasFiles => FileCount > 0;

    public bool HasFolders => FolderCount > 0;

    public bool IsFilesOnly => FileCount > 0 && FolderCount == 0;

    public bool IsFoldersOnly => FolderCount > 0 && FileCount == 0;

    public bool IsMixedSelection => FileCount > 0 && FolderCount > 0;

    public bool ShowAutoDeliveryOption => IsMixedSelection;

    public bool ShowReadWriteDeliveryOption => HasFolders;

    public string DeliverySectionInfoTip
    {
        get
        {
            string baseTip = Loc.Instance.TipLaunchOptionsFileAccess;
            if (IsFilesOnly)
            {
                return $"{baseTip} {Loc.Instance.LaunchOptionsSingleFileRwNotice}";
            }

            if (IsMixedSelection && HasEffectiveReadWrite && HasReadOnlyMappedFiles)
            {
                return $"{baseTip} {Loc.Instance.LaunchOptionsMixedFilesClampedNotice}";
            }

            return baseTip;
        }
    }

    public string RwWarningBannerText => HasDriveRootReadWrite
        ? Loc.Instance.LaunchOptionsDriveRootRwWarning
        : Loc.Instance.LaunchOptionsRwWarningBody;

    public bool ShowPerItemList => Items.Count > 1;

    public bool ShowDeliveryTiles => !ShowPerItemList;

    public bool ShowCustomDeliveryPlaceholder => ShowPerItemList && SelectedDeliveryOption is null;

    public string SelectionSummaryText
    {
        get
        {
            string noun;
            if (IsMixedSelection)
            {
                string filePart = FileCount == 1
                    ? Loc.Instance.LaunchOptionsSingleFileLabel
                    : Loc.FormatApp("LaunchOptions.MultiFilesFormat", FileCount);
                string folderPart = FolderCount == 1
                    ? Loc.Instance.LaunchOptionsSingleFolderLabel
                    : Loc.FormatApp("LaunchOptions.MultiFoldersFormat", FolderCount);
                noun = Loc.FormatApp("LaunchOptions.MixedSummaryFormat", filePart, folderPart);
            }
            else if (FolderCount == 1)
            {
                noun = Loc.Instance.LaunchOptionsSingleFolderLabel;
            }
            else if (FolderCount > 1)
            {
                noun = Loc.FormatApp("LaunchOptions.MultiFoldersFormat", FolderCount);
            }
            else if (FileCount == 1)
            {
                noun = Loc.Instance.LaunchOptionsSingleFileLabel;
            }
            else
            {
                noun = Loc.FormatApp("LaunchOptions.MultiFilesFormat", Math.Max(1, FileCount));
            }

            return Loc.FormatApp("LaunchOptions.SubtitleFormat", noun);
        }
    }

    public string SingleTargetDisplayPath => Items.Count == 1 ? Items[0].HostPath : string.Empty;

    public string SingleTargetParentPath
    {
        get
        {
            if (Items.Count != 1)
            {
                return string.Empty;
            }

            string path = Items[0].HostPath;
            string trimmed = Path.TrimEndingDirectorySeparator(path);
            string? parent = Path.GetDirectoryName(trimmed);
            return string.IsNullOrWhiteSpace(parent) ? path : parent;
        }
    }

    public string SingleTargetDisplayName => Items.Count == 1 ? Items[0].DisplayName : string.Empty;

    public IconKind SingleTargetIcon => Items.Count == 1 && Items[0].IsDirectory ? IconKind.Folder : IconKind.File;

    public bool ShowSingleTargetHeader => Items.Count == 1;

    public IconKind HeaderIcon => ShowSingleTargetHeader ? SingleTargetIcon : IconKind.Layers;

    public Bitmap? HeaderShellIcon => ShowSingleTargetHeader ? Items[0].ShellIcon : null;

    public bool HasHeaderShellIcon => HeaderShellIcon is not null;

    public bool ShowHeaderFallbackNormalIcon => !HasHeaderShellIcon && !HasBlockedItems;

    public bool ShowHeaderFallbackBlockedIcon => !HasHeaderShellIcon && HasBlockedItems;

    public string HeaderTitle => ShowSingleTargetHeader ? SingleTargetDisplayName : SelectionSummaryText;

    public string HeaderSubtitle => ShowSingleTargetHeader ? SingleTargetParentPath : Loc.Instance.LaunchOptionsTitle;

    public string? HeaderTooltip => ShowSingleTargetHeader ? SingleTargetDisplayPath : null;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowRwWarningBanner))]
    [NotifyPropertyChangedFor(nameof(DeliverySectionInfoTip))]
    [NotifyPropertyChangedFor(nameof(HasAnyPinnedNotice))]
    [NotifyPropertyChangedFor(nameof(IsConfirmWarning))]
    [NotifyPropertyChangedFor(nameof(IsConfirmPrimary))]
    [NotifyPropertyChangedFor(nameof(ConfirmButtonLabel))]
    public partial bool HasEffectiveReadWrite { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(DeliverySectionInfoTip))]
    public partial bool HasReadOnlyMappedFiles { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(RwWarningBannerText))]
    public partial bool HasDriveRootReadWrite { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowRwWarningBanner))]
    [NotifyPropertyChangedFor(nameof(HasAnyPinnedNotice))]
    [NotifyPropertyChangedFor(nameof(CanConfirm))]
    [NotifyPropertyChangedFor(nameof(ShowHeaderFallbackNormalIcon))]
    [NotifyPropertyChangedFor(nameof(ShowHeaderFallbackBlockedIcon))]
    public partial bool HasBlockedItems { get; set; }

    [ObservableProperty]
    public partial bool CanResolveBlockedBySwitchingToCopy { get; set; }

    [ObservableProperty]
    public partial string? BlockedSummaryMessage { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasAnyPinnedNotice))]
    public partial bool HasHostInstalledWarning { get; set; }

    [ObservableProperty]
    public partial string? HostInstalledWarningMessage { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowSavedStateMapNotice))]
    [NotifyPropertyChangedFor(nameof(ShowPlan9RestartNotice))]
    [NotifyPropertyChangedFor(nameof(ShowEphemeralPlan9BlockedNotice))]
    [NotifyPropertyChangedFor(nameof(HasAnyPinnedNotice))]
    [NotifyPropertyChangedFor(nameof(RequiresDiscardSavedState))]
    [NotifyPropertyChangedFor(nameof(RequiresRestartForPlan9))]
    [NotifyPropertyChangedFor(nameof(IsEphemeralPlan9Blocked))]
    [NotifyPropertyChangedFor(nameof(IsConfirmWarning))]
    [NotifyPropertyChangedFor(nameof(IsConfirmPrimary))]
    [NotifyPropertyChangedFor(nameof(ConfirmButtonLabel))]
    public partial bool RequiresFolderPlan9 { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowSavedStateMapNotice))]
    [NotifyPropertyChangedFor(nameof(RequiresDiscardSavedState))]
    [NotifyPropertyChangedFor(nameof(IsConfirmWarning))]
    [NotifyPropertyChangedFor(nameof(IsConfirmPrimary))]
    [NotifyPropertyChangedFor(nameof(ConfirmButtonLabel))]
    public partial bool RequiresVirtualFileMap { get; set; }

    public bool ShowRwWarningBanner => HasEffectiveReadWrite && !HasBlockedItems;

    public bool RequiresDiscardSavedState =>
        IsTargetExisting
        && SelectedExistingSandbox is { IsRunning: false, HasSavedState: true }
        && RequiresFolderPlan9;

    public bool RequiresRestartForPlan9 =>
        IsTargetExisting
        && SelectedExistingSandbox is { IsRunning: true, HasPlan9Device: false, LifecycleMode: LifecycleMode.Persistent }
        && RequiresFolderPlan9;

    public bool IsEphemeralPlan9Blocked =>
        IsTargetExisting
        && SelectedExistingSandbox is { IsRunning: true, HasPlan9Device: false, LifecycleMode: not LifecycleMode.Persistent }
        && RequiresFolderPlan9;

    public bool ShowSavedStateMapNotice => RequiresDiscardSavedState && !HasBlockedItems;

    public bool ShowPlan9RestartNotice => RequiresRestartForPlan9 && !HasBlockedItems;

    public bool ShowEphemeralPlan9BlockedNotice => IsEphemeralPlan9Blocked && !HasBlockedItems;

    public string EphemeralPlan9BlockedMessage => SandvisorLocalizer.Get("ServiceErr.SandboxCannotRestartEphemeral");

    public bool HasAnyPinnedNotice => HasBlockedItems
        || HasHostInstalledWarning
        || ShowRwWarningBanner
        || ShowSavedStateMapNotice
        || ShowPlan9RestartNotice
        || ShowEphemeralPlan9BlockedNotice;

    public bool IsConfirmWarning => HasEffectiveReadWrite || RequiresDiscardSavedState || RequiresRestartForPlan9;

    public bool IsConfirmPrimary => !IsConfirmWarning;

    public bool CanConfirm => Items.Count > 0
        && !HasBlockedItems
        && !IsEphemeralPlan9Blocked
        && (!IsTargetExisting || SelectedExistingSandbox is not null)
        && (!IsTargetNew || TemplateOptions.Count > 0);

    public string ConfirmButtonLabel
    {
        get
        {
            if (RequiresDiscardSavedState)
            {
                return HasEffectiveReadWrite
                    ? Loc.Instance.LaunchOptionsConfirmStartFreshRwAndMap
                    : Loc.Instance.LaunchOptionsConfirmStartFreshAndMap;
            }

            if (RequiresRestartForPlan9)
            {
                return HasEffectiveReadWrite
                    ? Loc.Instance.LaunchOptionsConfirmRestartRwAndMap
                    : Loc.Instance.LaunchOptionsConfirmRestartAndMap;
            }

            if (HasEffectiveReadWrite)
            {
                return Loc.Instance.LaunchOptionsConfirmRwLaunch;
            }

            return IsTargetExisting
                ? Loc.Instance.LaunchOptionsConfirmOpenInSandbox
                : Loc.Instance.LaunchOptionsConfirmLaunch;
        }
    }

    public void Load(
        IReadOnlyList<string> normalizedPaths,
        IReadOnlyList<SandboxListItemViewModel> existingSandboxes,
        IReadOnlyList<TemplateOptionItem> templates,
        string? defaultTemplateId,
        LifecycleMode defaultLifecycle,
        NetworkIsolationMode defaultNetworkMode,
        NetworkProfileConfig? defaultCustomNetwork,
        FileDeliveryMode initialDeliveryMode,
        string? initialExistingSandboxId,
        string? dataRootPath,
        string? callerUserProfilePath = null)
    {
        _dataRootPath = dataRootPath;
        _callerUserProfilePath = callerUserProfilePath ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        _customNetworkConfig = defaultCustomNetwork;

        ExistingSandboxes.Clear();
        for (int i = 0; i < existingSandboxes.Count; i++)
        {
            ExistingSandboxes.Add(existingSandboxes[i]);
        }

        TemplateOptions.Clear();
        for (int i = 0; i < templates.Count; i++)
        {
            TemplateOptions.Add(templates[i]);
        }

        SelectedTemplateOption = FindTemplate(defaultTemplateId) ?? (TemplateOptions.Count > 0 ? TemplateOptions[0] : null);
        SelectedNetworkMode = defaultNetworkMode;
        RefreshNetworkOptionLabels();
        SyncSelectedNetworkOptionFromMode();

        SandboxListItemViewModel? matchedExisting = FindExisting(initialExistingSandboxId);
        if (matchedExisting is not null)
        {
            SelectedExistingSandbox = matchedExisting;
            TargetKind = LaunchOptionsTargetKind.ExistingSandbox;
        }
        else
        {
            SelectedExistingSandbox = ExistingSandboxes.Count > 0 ? ExistingSandboxes[0] : null;
            TargetKind = defaultLifecycle == LifecycleMode.Persistent
                ? LaunchOptionsTargetKind.NewPersistent
                : LaunchOptionsTargetKind.NewDisposable;
        }

        Items.Clear();
        int files = 0;
        int folders = 0;
        string? firstHostInstallMessage = null;

        for (int i = 0; i < normalizedPaths.Count; i++)
        {
            string path = normalizedPaths[i];
            PathAnalysisResult analysis = PathSafetyAnalyzer.Analyze(path);
            bool isDir = Directory.Exists(analysis.NormalizedPath);
            if (isDir)
            {
                folders++;
            }
            else
            {
                files++;
            }

            if (firstHostInstallMessage is null && analysis.RequiresHostInstallWarning)
            {
                firstHostInstallMessage = analysis.WarningMessage;
            }

            Bitmap? shellIcon = i < MaxShellIconsPerLoad
                ? _shellIconCache.TryGetOrExtract(analysis.NormalizedPath, isDir)
                : null;

            Items.Add(new LaunchTargetItemViewModel(
                hostPath: analysis.NormalizedPath,
                isDirectory: isDir,
                isHostInstalledWarning: analysis.RequiresHostInstallWarning,
                hostInstalledWarningMessage: analysis.WarningMessage,
                initialMode: initialDeliveryMode,
                onDeliveryChanged: OnPerItemDeliveryChanged,
                shellIcon: shellIcon));
        }

        FileCount = files;
        FolderCount = folders;
        HasHostInstalledWarning = !string.IsNullOrWhiteSpace(firstHostInstallMessage);
        HostInstalledWarningMessage = firstHostInstallMessage;

        DeliveryModeOptions.Clear();
        if (IsMixedSelection)
        {
            DeliveryModeOptions.Add(new DeliveryChoiceOption(FileDeliveryMode.Auto));
        }

        DeliveryModeOptions.Add(new DeliveryChoiceOption(FileDeliveryMode.Copy));
        DeliveryModeOptions.Add(new DeliveryChoiceOption(FileDeliveryMode.MapReadOnly));
        if (HasFolders)
        {
            DeliveryModeOptions.Add(new DeliveryChoiceOption(FileDeliveryMode.MapReadWrite));
        }

        // Normalize the initial segment choice to one visible for the selection kind.
        FileDeliveryMode initialCard = initialDeliveryMode;
        if (IsFilesOnly)
        {
            initialCard = initialDeliveryMode == FileDeliveryMode.MapReadOnly
                ? FileDeliveryMode.MapReadOnly
                : FileDeliveryMode.Copy;
        }
        else if (IsFoldersOnly)
        {
            initialCard = initialDeliveryMode switch
            {
                FileDeliveryMode.Copy => FileDeliveryMode.Copy,
                FileDeliveryMode.MapReadWrite => FileDeliveryMode.MapReadWrite,
                _ => FileDeliveryMode.MapReadOnly,
            };
        }

        _syncingDelivery = true;
        try
        {
            SelectedDeliveryMode = initialCard;
            SyncDeliveryModeSelectionFlags(initialCard);
            ApplyGlobalDeliveryToItems(initialCard);
        }
        finally
        {
            _syncingDelivery = false;
        }

        ReevaluatePolicies();
        RaiseSelectionShapeProperties();
    }

    public void RefreshLocalizedText()
    {
        for (int i = 0; i < DeliveryModeOptions.Count; i++)
        {
            DeliveryModeOptions[i].RefreshLocalizedText();
        }

        for (int i = 0; i < Items.Count; i++)
        {
            Items[i].RefreshLocalizedText();
        }

        for (int i = 0; i < ExistingSandboxes.Count; i++)
        {
            ExistingSandboxes[i].RefreshLocalizedText();
        }

        RefreshNetworkOptionLabels();
        OnPropertyChanged(nameof(SelectionSummaryText));
        OnPropertyChanged(nameof(HeaderTitle));
        OnPropertyChanged(nameof(HeaderSubtitle));
        OnPropertyChanged(nameof(DeliverySectionInfoTip));
        OnPropertyChanged(nameof(RwWarningBannerText));
        OnPropertyChanged(nameof(CustomNetworkButtonLabel));
        OnPropertyChanged(nameof(ConfirmButtonLabel));
        OnPropertyChanged(nameof(EphemeralPlan9BlockedMessage));
        ReevaluatePolicies();
    }

    [RelayCommand]
    private void SetTargetNewDisposable() => TargetKind = LaunchOptionsTargetKind.NewDisposable;

    [RelayCommand]
    private void SetTargetNewPersistent() => TargetKind = LaunchOptionsTargetKind.NewPersistent;

    [RelayCommand]
    private void SetTargetExisting()
    {
        if (!HasExistingSandboxes)
        {
            return;
        }

        SelectedExistingSandbox ??= ExistingSandboxes[0];
        TargetKind = LaunchOptionsTargetKind.ExistingSandbox;
    }

    [RelayCommand]
    private void SelectExistingSandbox(SandboxListItemViewModel? item)
    {
        if (item is not null)
        {
            SelectedExistingSandbox = item;
            TargetKind = LaunchOptionsTargetKind.ExistingSandbox;
        }
    }

    partial void OnSelectedNetworkModeChanged(NetworkIsolationMode value)
    {
        RefreshNetworkOptionLabels();
        SyncSelectedNetworkOptionFromMode();
    }

    partial void OnSelectedNetworkOptionChanged(LaunchNetworkOptionItem? value)
    {
        if (_syncingNetworkOption || value is null)
        {
            return;
        }

        switch (value.Kind)
        {
            case LaunchNetworkOptionKind.Offline:
                SelectedNetworkMode = NetworkIsolationMode.AirGapped;
                break;
            case LaunchNetworkOptionKind.InternetOnly:
                SelectedNetworkMode = NetworkIsolationMode.InternetOnly;
                break;
            case LaunchNetworkOptionKind.Custom:
                _ = SetNetworkCustomAsync();
                break;
        }
    }

    partial void OnSelectedDeliveryOptionChanged(DeliveryChoiceOption? value)
    {
        OnPropertyChanged(nameof(ShowCustomDeliveryPlaceholder));
        if (_syncingDeliveryOption || value is null)
        {
            return;
        }

        SelectDeliveryOption(value);
    }

    [RelayCommand]
    private void SetNetworkOffline() => SelectedNetworkMode = NetworkIsolationMode.AirGapped;

    [RelayCommand]
    private void SetNetworkInternetOnly() => SelectedNetworkMode = NetworkIsolationMode.InternetOnly;

    [RelayCommand]
    private async Task SetNetworkCustomAsync()
    {
        NetworkProfileConfig? initial = _customNetworkConfig
            ?? (IsNetworkCustom ? new NetworkProfileConfig(SelectedNetworkMode) : null);
        await _openCustomNetworkAsync(initial, ApplyCustomNetwork);
        RefreshNetworkOptionLabels();
        SyncSelectedNetworkOptionFromMode();
    }

    private void ApplyCustomNetwork(NetworkProfileConfig config)
    {
        _customNetworkConfig = config;
        SelectedNetworkMode = config.Mode;
        OnPropertyChanged(nameof(CustomNetworkButtonLabel));
        RefreshNetworkOptionLabels();
        SyncSelectedNetworkOptionFromMode();
    }

    private IconKind GetCustomNetworkIcon() => SelectedNetworkMode switch
    {
        NetworkIsolationMode.Transparent => IconKind.Network,
        NetworkIsolationMode.VpnTunnel => IconKind.Lock,
        _ => IconKind.Sliders,
    };

    private void RefreshNetworkOptionLabels()
    {
        if (NetworkOptions is null)
        {
            return;
        }

        for (int i = 0; i < NetworkOptions.Count; i++)
        {
            NetworkOptions[i].RefreshLocalizedText();
        }
    }

    private void SyncSelectedNetworkOptionFromMode()
    {
        if (NetworkOptions is null || _syncingNetworkOption)
        {
            return;
        }

        LaunchNetworkOptionKind targetKind = SelectedNetworkMode switch
        {
            NetworkIsolationMode.AirGapped => LaunchNetworkOptionKind.Offline,
            NetworkIsolationMode.InternetOnly => LaunchNetworkOptionKind.InternetOnly,
            _ => LaunchNetworkOptionKind.Custom,
        };

        _syncingNetworkOption = true;
        try
        {
            for (int i = 0; i < NetworkOptions.Count; i++)
            {
                if (NetworkOptions[i].Kind == targetKind)
                {
                    SelectedNetworkOption = NetworkOptions[i];
                    break;
                }
            }
        }
        finally
        {
            _syncingNetworkOption = false;
        }
    }

    [RelayCommand]
    private void SelectDeliveryOption(DeliveryChoiceOption? option)
    {
        if (option is null)
        {
            return;
        }

        if (option.Mode == FileDeliveryMode.MapReadWrite && !ShowReadWriteDeliveryOption)
        {
            return;
        }

        ApplyDeliverySelection(option.Mode);
    }

    [RelayCommand]
    private void SetDeliveryAuto() => ApplyDeliverySelection(FileDeliveryMode.Auto);

    [RelayCommand]
    private void SetDeliveryCopy() => ApplyDeliverySelection(FileDeliveryMode.Copy);

    [RelayCommand]
    private void SetDeliveryMapRo() => ApplyDeliverySelection(FileDeliveryMode.MapReadOnly);

    [RelayCommand]
    private void SetDeliveryMapRw()
    {
        if (!ShowReadWriteDeliveryOption)
        {
            return;
        }

        ApplyDeliverySelection(FileDeliveryMode.MapReadWrite);
    }

    [RelayCommand]
    private void SwitchAllToCopy() => ApplyDeliverySelection(FileDeliveryMode.Copy);

    [RelayCommand]
    private void Cancel() => _onClose();

    [RelayCommand]
    private async Task ConfirmAsync()
    {
        if (!CanConfirm)
        {
            return;
        }

        List<TargetDeliveryEntry> entries = new(Items.Count);
        for (int i = 0; i < Items.Count; i++)
        {
            entries.Add(new TargetDeliveryEntry(Items[i].HostPath, Items[i].EffectiveMode));
        }

        string? targetSandboxId = IsTargetExisting ? SelectedExistingSandbox?.Id : null;
        LifecycleMode lifecycle = TargetKind switch
        {
            LaunchOptionsTargetKind.NewPersistent => LifecycleMode.Persistent,
            LaunchOptionsTargetKind.ExistingSandbox => SelectedExistingSandbox?.LifecycleMode ?? LifecycleMode.Persistent,
            _ => LifecycleMode.Ephemeral,
        };

        NetworkProfileConfig? customNet = IsTargetNew && IsNetworkCustom
            ? (_customNetworkConfig ?? new NetworkProfileConfig(SelectedNetworkMode))
            : null;

        var result = new LaunchOptionsResult(
            TargetSandboxId: targetSandboxId,
            LifecycleMode: lifecycle,
            TemplateId: IsTargetNew ? SelectedTemplateOption?.TemplateId : null,
            NetworkMode: SelectedNetworkMode,
            CustomNetworkProfile: customNet,
            TargetDeliveries: entries,
            EffectiveDeliveryMode: SelectedDeliveryMode ?? FileDeliveryMode.Auto,
            AllowRestartForPlan9: RequiresRestartForPlan9,
            DiscardSavedStateForPlan9: RequiresDiscardSavedState,
            ForceHostInstalledRun: HasHostInstalledWarning);

        _onClose();
        await _onConfirmAsync(result);
    }

    partial void OnSelectedDeliveryModeChanged(FileDeliveryMode? value)
    {
        SyncDeliveryModeSelectionFlags(value);
    }

    private void SyncDeliveryModeSelectionFlags(FileDeliveryMode? mode)
    {
        DeliveryChoiceOption? matched = null;
        for (int i = 0; i < DeliveryModeOptions.Count; i++)
        {
            bool selected = mode.HasValue && DeliveryModeOptions[i].Mode == mode.Value;
            DeliveryModeOptions[i].IsSelected = selected;
            if (selected)
            {
                matched = DeliveryModeOptions[i];
            }
        }

        _syncingDeliveryOption = true;
        try
        {
            SelectedDeliveryOption = matched;
        }
        finally
        {
            _syncingDeliveryOption = false;
        }

        OnPropertyChanged(nameof(ShowCustomDeliveryPlaceholder));
    }

    private void ApplyDeliverySelection(FileDeliveryMode mode)
    {
        _syncingDelivery = true;
        try
        {
            SelectedDeliveryMode = mode;
            ApplyGlobalDeliveryToItems(mode);
        }
        finally
        {
            _syncingDelivery = false;
        }

        ReevaluatePolicies();
    }

    private void ApplyGlobalDeliveryToItems(FileDeliveryMode mode)
    {
        for (int i = 0; i < Items.Count; i++)
        {
            Items[i].SetModeSilently(mode);
        }
    }

    private void OnPerItemDeliveryChanged()
    {
        if (_syncingDelivery)
        {
            return;
        }

        _syncingDelivery = true;
        try
        {
            SelectedDeliveryMode = InferGlobalDeliveryModeFromItems();
        }
        finally
        {
            _syncingDelivery = false;
        }

        ReevaluatePolicies();
    }

    private FileDeliveryMode? InferGlobalDeliveryModeFromItems()
    {
        if (Items.Count == 0)
        {
            return FileDeliveryMode.Auto;
        }

        bool allCopy = true;
        bool allRo = true;
        bool allAuto = true;
        bool hasFolderRw = false;
        bool allFoldersRwAndFilesRo = true;

        for (int i = 0; i < Items.Count; i++)
        {
            LaunchTargetItemViewModel item = Items[i];
            FileDeliveryMode mode = item.EffectiveMode;

            if (mode != FileDeliveryMode.Copy)
            {
                allCopy = false;
            }

            if (mode != FileDeliveryMode.MapReadOnly)
            {
                allRo = false;
            }

            FileDeliveryMode autoMode = item.IsDirectory ? FileDeliveryMode.MapReadOnly : FileDeliveryMode.Copy;
            if (mode != autoMode)
            {
                allAuto = false;
            }

            if (item.IsDirectory)
            {
                if (mode == FileDeliveryMode.MapReadWrite)
                {
                    hasFolderRw = true;
                }
                else
                {
                    allFoldersRwAndFilesRo = false;
                }
            }
            else if (mode != FileDeliveryMode.MapReadOnly)
            {
                allFoldersRwAndFilesRo = false;
            }
        }

        if (allCopy)
        {
            return FileDeliveryMode.Copy;
        }

        if (allRo)
        {
            return FileDeliveryMode.MapReadOnly;
        }

        if (hasFolderRw && allFoldersRwAndFilesRo)
        {
            return FileDeliveryMode.MapReadWrite;
        }

        return allAuto ? FileDeliveryMode.Auto : null;
    }

    private void ReevaluatePolicies()
    {
        bool anyRw = false;
        bool anyDriveRootRw = false;
        bool anyBlocked = false;
        bool allBlockedResolvableByCopy = true;
        string? firstBlockMessage = null;
        bool needsFolderPlan9 = false;
        bool needsVirtualFileMap = false;

        for (int i = 0; i < Items.Count; i++)
        {
            LaunchTargetItemViewModel item = Items[i];
            FileDeliveryMode mode = item.EffectiveMode;

            if (mode == FileDeliveryMode.MapReadWrite)
            {
                anyRw = true;
            }

            if (item.IsDirectory && mode is FileDeliveryMode.MapReadOnly or FileDeliveryMode.MapReadWrite)
            {
                needsFolderPlan9 = true;
            }
            else if (item.IsFile && mode == FileDeliveryMode.MapReadOnly)
            {
                needsVirtualFileMap = true;
            }

            HostPathPolicyEvaluation evaluation = HostPathMappingPolicy.Evaluate(
                item.HostPath,
                isFile: item.IsFile,
                mode,
                dataRootPath: _dataRootPath,
                callerUserProfilePath: _callerUserProfilePath);

            item.PolicyBlockMessage = evaluation.IsBlocked ? evaluation.Message : null;
            item.RequiresDriveRootConfirmation = evaluation.RequiresExplicitConfirmation;

            if (evaluation.IsBlocked)
            {
                anyBlocked = true;
                firstBlockMessage ??= evaluation.Message;
                if (evaluation.Decision != HostPathPolicyDecision.BlockedReadWriteSensitivePath)
                {
                    allBlockedResolvableByCopy = false;
                }
            }

            if (evaluation.RequiresExplicitConfirmation && mode == FileDeliveryMode.MapReadWrite)
            {
                anyDriveRootRw = true;
            }
        }

        HasEffectiveReadWrite = anyRw;
        HasReadOnlyMappedFiles = needsVirtualFileMap;
        HasDriveRootReadWrite = anyDriveRootRw;
        HasBlockedItems = anyBlocked;
        CanResolveBlockedBySwitchingToCopy = anyBlocked && allBlockedResolvableByCopy;
        BlockedSummaryMessage = firstBlockMessage;
        RequiresFolderPlan9 = needsFolderPlan9;
        RequiresVirtualFileMap = needsVirtualFileMap;

        OnPropertyChanged(nameof(ShowRwWarningBanner));
        OnPropertyChanged(nameof(RwWarningBannerText));
        OnPropertyChanged(nameof(DeliverySectionInfoTip));
        OnPropertyChanged(nameof(ShowSavedStateMapNotice));
        OnPropertyChanged(nameof(ShowPlan9RestartNotice));
        OnPropertyChanged(nameof(ShowEphemeralPlan9BlockedNotice));
        OnPropertyChanged(nameof(HasAnyPinnedNotice));
        OnPropertyChanged(nameof(RequiresDiscardSavedState));
        OnPropertyChanged(nameof(RequiresRestartForPlan9));
        OnPropertyChanged(nameof(IsEphemeralPlan9Blocked));
        OnPropertyChanged(nameof(CanConfirm));
        OnPropertyChanged(nameof(IsConfirmWarning));
        OnPropertyChanged(nameof(IsConfirmPrimary));
        OnPropertyChanged(nameof(ConfirmButtonLabel));
    }

    private void RaiseSelectionShapeProperties()
    {
        OnPropertyChanged(nameof(HasExistingSandboxes));
        OnPropertyChanged(nameof(HasFiles));
        OnPropertyChanged(nameof(HasFolders));
        OnPropertyChanged(nameof(IsFilesOnly));
        OnPropertyChanged(nameof(IsFoldersOnly));
        OnPropertyChanged(nameof(IsMixedSelection));
        OnPropertyChanged(nameof(ShowAutoDeliveryOption));
        OnPropertyChanged(nameof(ShowReadWriteDeliveryOption));
        OnPropertyChanged(nameof(DeliverySectionInfoTip));
        OnPropertyChanged(nameof(RwWarningBannerText));
        OnPropertyChanged(nameof(ShowPerItemList));
        OnPropertyChanged(nameof(ShowDeliveryTiles));
        OnPropertyChanged(nameof(ShowCustomDeliveryPlaceholder));
        OnPropertyChanged(nameof(ShowSingleTargetHeader));
        OnPropertyChanged(nameof(SingleTargetDisplayPath));
        OnPropertyChanged(nameof(SingleTargetParentPath));
        OnPropertyChanged(nameof(SingleTargetDisplayName));
        OnPropertyChanged(nameof(SingleTargetIcon));
        OnPropertyChanged(nameof(HeaderIcon));
        OnPropertyChanged(nameof(HeaderShellIcon));
        OnPropertyChanged(nameof(HasHeaderShellIcon));
        OnPropertyChanged(nameof(ShowHeaderFallbackNormalIcon));
        OnPropertyChanged(nameof(ShowHeaderFallbackBlockedIcon));
        OnPropertyChanged(nameof(HeaderTitle));
        OnPropertyChanged(nameof(HeaderSubtitle));
        OnPropertyChanged(nameof(HeaderTooltip));
        OnPropertyChanged(nameof(SelectionSummaryText));
        OnPropertyChanged(nameof(CustomNetworkButtonLabel));
    }

    public void Dispose()
    {
        _shellIconCache.Dispose();
    }

    private TemplateOptionItem? FindTemplate(string? templateId)
    {
        if (string.IsNullOrWhiteSpace(templateId))
        {
            return null;
        }

        for (int i = 0; i < TemplateOptions.Count; i++)
        {
            if (string.Equals(TemplateOptions[i].TemplateId, templateId, StringComparison.OrdinalIgnoreCase))
            {
                return TemplateOptions[i];
            }
        }

        return null;
    }

    private SandboxListItemViewModel? FindExisting(string? sandboxId)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return null;
        }

        for (int i = 0; i < ExistingSandboxes.Count; i++)
        {
            if (string.Equals(ExistingSandboxes[i].Id, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return ExistingSandboxes[i];
            }
        }

        return null;
    }
}
