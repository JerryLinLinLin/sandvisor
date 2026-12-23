using System.Collections.ObjectModel;
using Avalonia.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Software;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.ViewModels;

public enum TemplateSoftwareModalMode
{
    Store = 0,
    Inventory = 1,
    Queue = 2,
    Finished = 3,
}

public enum InventorySourceFilter
{
    All = 0,
    Store = 1,
    Manual = 2,
}

public sealed partial class StoreCategoryTabItem : ObservableObject
{
    public StoreCategoryTabItem(string categoryId, IconKind icon, string labelKey)
    {
        CategoryId = categoryId;
        Icon = icon;
        LabelKey = labelKey;
    }

    public string CategoryId { get; }

    public IconKind Icon { get; }

    public string LabelKey { get; }

    public string Label => Loc.GetApp(LabelKey);

    [ObservableProperty]
    public partial bool IsSelected { get; set; }

    public void RefreshLocalizedText() => OnPropertyChanged(nameof(Label));
}

public sealed partial class StarterComboItemViewModel : ObservableObject
{
    public StarterComboItemViewModel(SoftwareCatalogCombo combo)
    {
        Combo = combo;
    }

    public SoftwareCatalogCombo Combo { get; }

    public string Id => Combo.Id;

    public string Name => Combo.Name.Resolve(SandvisorLocalizer.EffectiveLanguage);

    public string Description => string.Join(", ", Combo.WingetIds);

    public IReadOnlyList<string> WingetIds => Combo.WingetIds;

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Name));
    }
}

public sealed partial class StoreAppCardViewModel : ObservableObject
{
    private readonly Action<StoreAppCardViewModel> _onSelectionToggled;

    public StoreAppCardViewModel(
        SoftwareCatalogEntry entry,
        Action<StoreAppCardViewModel> onSelectionToggled)
    {
        Entry = entry;
        _onSelectionToggled = onSelectionToggled;
        NeedsLightBackdrop = entry.NeedsLightBackdrop;
    }

    public SoftwareCatalogEntry Entry { get; }

    public string WingetId => Entry.WingetId;

    public string DisplayName => Entry.DisplayName;

    public string Publisher => ExtractPublisherFromWingetId(Entry.WingetId);

    public string IconKey => Entry.IconKey;

    public string Category => Entry.Category;

    [ObservableProperty]
    public partial bool NeedsLightBackdrop { get; set; }

    public string FallbackGlyph => DisplayName.Length > 0 ? DisplayName[..1] : "?";

    public string Summary => Entry.Summary.Resolve(SandvisorLocalizer.EffectiveLanguage);

    public string VersionText => !string.IsNullOrWhiteSpace(InstalledVersion)
        ? Loc.FormatApp("SoftwareStore.InstalledVersionFormat", InstalledVersion)
        : (!string.IsNullOrWhiteSpace(Entry.LatestVersion)
            ? $"v{Entry.LatestVersion}"
            : (Entry.EstimatedSizeMb > 0 ? $"~{Entry.EstimatedSizeMb} MB" : Publisher));

    [ObservableProperty]
    public partial IImage? IconBitmap { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanSelect))]
    [NotifyPropertyChangedFor(nameof(ShowCheckbox))]
    [NotifyPropertyChangedFor(nameof(ShowQuickInstall))]
    [NotifyPropertyChangedFor(nameof(ShowInstalledBadge))]
    [NotifyPropertyChangedFor(nameof(VersionText))]
    public partial bool IsInstalled { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(VersionText))]
    public partial string? InstalledVersion { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanSelect))]
    [NotifyPropertyChangedFor(nameof(ShowCheckbox))]
    [NotifyPropertyChangedFor(nameof(ShowQuickInstall))]
    public partial bool IsReadOnly { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanSelect))]
    [NotifyPropertyChangedFor(nameof(ShowCheckbox))]
    [NotifyPropertyChangedFor(nameof(ShowQuickInstall))]
    public partial bool IsQueuedInActiveJob { get; set; }

    [ObservableProperty]
    public partial bool IsSelected { get; set; }

    public bool CanSelect => !IsInstalled && !IsReadOnly && !IsQueuedInActiveJob;

    public bool ShowCheckbox => CanSelect;

    public bool ShowQuickInstall => CanSelect;

    public bool ShowInstalledBadge => IsInstalled;

    partial void OnIsSelectedChanged(bool value)
    {
        _onSelectionToggled(this);
    }

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Summary));
        OnPropertyChanged(nameof(VersionText));
    }

    private static string ExtractPublisherFromWingetId(string wingetId)
    {
        int dot = wingetId.IndexOf('.');
        return dot > 0 ? wingetId[..dot] : wingetId;
    }
}

public sealed partial class CommunityPackageItemViewModel : ObservableObject
{
    public CommunityPackageItemViewModel(WingetCommunityPackage package)
    {
        Package = package;
    }

    public WingetCommunityPackage Package { get; }

    public string WingetId => Package.WingetId;

    public string DisplayName => Package.Name;

    public string Publisher => string.IsNullOrWhiteSpace(Package.Publisher) ? WingetId : Package.Publisher;

    public string? LatestVersion => Package.LatestVersion;

    public string FallbackGlyph => DisplayName.Length > 0 ? DisplayName[..1] : "P";

    public string MetaText => !string.IsNullOrWhiteSpace(LatestVersion)
        ? $"{WingetId}  v{LatestVersion}"
        : WingetId;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasIconBitmap))]
    [NotifyPropertyChangedFor(nameof(ShowPackagePlaceholder))]
    public partial IImage? IconBitmap { get; set; }

    [ObservableProperty]
    public partial bool NeedsLightBackdrop { get; set; }

    public bool HasIconBitmap => IconBitmap is not null;

    public bool ShowPackagePlaceholder => IconBitmap is null;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanToggle))]
    [NotifyPropertyChangedFor(nameof(ActionButtonText))]
    public partial bool IsInstalled { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ActionButtonText))]
    public partial bool IsSelected { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanToggle))]
    public partial bool IsReadOnly { get; set; }

    public bool CanToggle => !IsInstalled && !IsReadOnly;

    public string ActionButtonText => IsInstalled
        ? Loc.Instance.SoftwareStoreInstalledBadge
        : IsSelected
            ? Loc.Instance.SoftwareStoreSelectedBadge
            : Loc.Instance.SoftwareStoreSelectAction;

    public void RefreshLocalizedText() => OnPropertyChanged(nameof(ActionButtonText));
}

public sealed partial class InventoryAppItemViewModel : ObservableObject
{
    public InventoryAppItemViewModel(TemplateSoftwareEntry entry, bool isReadOnly)
    {
        Entry = entry;
        IsReadOnly = isReadOnly;
    }

    public TemplateSoftwareEntry Entry { get; }

    public string DisplayName => Entry.DisplayName;

    public string? WingetId => Entry.WingetId;

    public string VersionText => string.IsNullOrWhiteSpace(Entry.Version) ? "—" : Entry.Version;

    public string Publisher => string.IsNullOrWhiteSpace(Entry.Publisher)
        ? Loc.Instance.SoftwareStoreUnknownPublisher
        : Entry.Publisher;

    public TemplateSoftwareSource Source => Entry.Source;

    public bool IsStoreManaged => !string.IsNullOrWhiteSpace(Entry.WingetId);

    public bool IsManual => !IsStoreManaged;

    public bool IsSystemBuiltIn => string.Equals(Entry.Category, "builtin", StringComparison.OrdinalIgnoreCase);

    public string SourceBadgeText => IsStoreManaged
        ? Loc.Instance.SoftwareStoreSourceStore
        : Loc.Instance.SoftwareStoreSourceManual;

    public string FallbackGlyph => DisplayName.Length > 0 ? DisplayName[..1] : "A";

    [ObservableProperty]
    public partial IImage? IconBitmap { get; set; }

    [ObservableProperty]
    public partial bool NeedsLightBackdrop { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanUpdate))]
    [NotifyPropertyChangedFor(nameof(CanUninstall))]
    [NotifyPropertyChangedFor(nameof(CanRemoveInDesktop))]
    public partial bool IsReadOnly { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasUpdate))]
    [NotifyPropertyChangedFor(nameof(CanUpdate))]
    [NotifyPropertyChangedFor(nameof(UpdateVersionText))]
    public partial string? AvailableUpdateVersion { get; set; }

    public bool HasUpdate => !string.IsNullOrWhiteSpace(AvailableUpdateVersion);

    public string UpdateVersionText => HasUpdate ? $"→ {AvailableUpdateVersion}" : string.Empty;

    public bool CanUpdate => HasUpdate && IsStoreManaged && !IsReadOnly;

    public bool CanUninstall => IsStoreManaged && !IsReadOnly && !IsSystemBuiltIn;

    public bool CanRemoveInDesktop => IsManual && !IsReadOnly && !IsSystemBuiltIn;

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Publisher));
        OnPropertyChanged(nameof(SourceBadgeText));
    }
}

public sealed partial class SoftwareQueueItemViewModel : ObservableObject
{
    public SoftwareQueueItemViewModel(TemplateSoftwareJobItemState state)
    {
        WingetId = state.WingetId;
        DisplayName = state.DisplayName;
        Kind = state.Kind;
        IconKey = state.IconKey;
        Update(state);
    }

    public string WingetId { get; }

    public string DisplayName { get; }

    public TemplateSoftwareOperationKind Kind { get; }

    public string? IconKey { get; }

    public string FallbackGlyph => DisplayName.Length > 0 ? DisplayName[..1] : "P";

    public string KindLabel => Kind switch
    {
        TemplateSoftwareOperationKind.Upgrade => Loc.Instance.SoftwareStoreOpUpgrade,
        TemplateSoftwareOperationKind.Uninstall => Loc.Instance.SoftwareStoreOpUninstall,
        _ => Loc.Instance.SoftwareStoreOpInstall,
    };

    [ObservableProperty]
    public partial IImage? IconBitmap { get; set; }

    [ObservableProperty]
    public partial bool NeedsLightBackdrop { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsQueued))]
    [NotifyPropertyChangedFor(nameof(IsActive))]
    [NotifyPropertyChangedFor(nameof(IsSucceeded))]
    [NotifyPropertyChangedFor(nameof(IsFailed))]
    [NotifyPropertyChangedFor(nameof(IsCanceled))]
    [NotifyPropertyChangedFor(nameof(CanRemove))]
    [NotifyPropertyChangedFor(nameof(CanRetry))]
    public partial TemplateSoftwareJobItemStatus Status { get; set; }

    [ObservableProperty]
    public partial string DetailText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string? InstalledVersion { get; set; }

    public bool IsQueued => Status == TemplateSoftwareJobItemStatus.Queued;

    public bool IsActive => Status is TemplateSoftwareJobItemStatus.Downloading or TemplateSoftwareJobItemStatus.Installing;

    public bool IsSucceeded => Status is TemplateSoftwareJobItemStatus.Succeeded or TemplateSoftwareJobItemStatus.AlreadyUpToDate;

    public bool IsFailed => Status == TemplateSoftwareJobItemStatus.Failed;

    public bool IsCanceled => Status == TemplateSoftwareJobItemStatus.Canceled;

    public bool CanRemove => IsQueued;

    public bool CanRetry => IsFailed;

    public void Update(TemplateSoftwareJobItemState state)
    {
        Status = state.Status;
        InstalledVersion = state.InstalledVersion;
        DetailText = !string.IsNullOrWhiteSpace(state.DetailKey)
            ? SandvisorLocalizer.FormatOrFallback(state.DetailKey, state.DetailArgs, state.Detail ?? string.Empty)
            : (state.Detail ?? string.Empty);
        if (string.IsNullOrWhiteSpace(DetailText) && Status == TemplateSoftwareJobItemStatus.Queued)
        {
            DetailText = Loc.Instance.SoftwareStoreItemQueued;
        }
    }

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(KindLabel));
        if (Status == TemplateSoftwareJobItemStatus.Queued)
        {
            DetailText = Loc.Instance.SoftwareStoreItemQueued;
        }
    }
}

public sealed partial class TemplateSoftwareModalViewModel : ObservableObject, IDisposable
{
    private readonly ISandvisorBackendClient _backend;
    private readonly SoftwareCatalogService _catalog;
    private readonly Func<Task> _refreshStateAsync;
    private readonly Func<string, Task> _openEditorDesktopAsync;
    private readonly Func<string, Task<SoftwareTemplateRecord?>> _cloneTemplateForEditAsync;
    private readonly Func<string, string, Task> _sealTemplateAsync;
    private readonly Action<string, string, ToastSeverity> _showToast;
    private readonly Action<string> _showErrorDialog;
    private readonly Action _closeModal;

    private readonly List<StoreAppCardViewModel> _allCuratedCards = [];
    private readonly Dictionary<string, TemplateSoftwareOperationRequest> _selectedPendingOps = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _availableUpdatesByWingetId = new(StringComparer.OrdinalIgnoreCase);

    private CancellationTokenSource? _communitySearchCts;
    private CancellationTokenSource? _updateCheckCts;
    private CancellationTokenSource? _jobPollCts;
    private SoftwareTemplateRecord? _template;
    private SandvisorGlobalSettings? _globalSettings;
    private int _dependentSandboxCount;
    private int _openGeneration;
    private List<TemplateSoftwareOperationRequest>? _pendingRestartOps;
    private bool _pendingRestartAutoSeal;
    private bool _disposed;

    public TemplateSoftwareModalViewModel(
        ISandvisorBackendClient backend,
        SoftwareCatalogService catalog,
        Func<Task> refreshStateAsync,
        Func<string, Task> openEditorDesktopAsync,
        Func<string, Task<SoftwareTemplateRecord?>> cloneTemplateForEditAsync,
        Func<string, string, Task> sealTemplateAsync,
        Action<string, string, ToastSeverity> showToast,
        Action<string> showErrorDialog,
        Action closeModal)
    {
        _backend = backend;
        _catalog = catalog;
        _refreshStateAsync = refreshStateAsync;
        _openEditorDesktopAsync = openEditorDesktopAsync;
        _cloneTemplateForEditAsync = cloneTemplateForEditAsync;
        _sealTemplateAsync = sealTemplateAsync;
        _showToast = showToast;
        _showErrorDialog = showErrorDialog;
        _closeModal = closeModal;

        CategoryTabs =
        [
            new(CuratedSoftwareCatalogDefaults.CategoryIds.All, IconKind.Package, "SoftwareStore.CatAll"),
            new(CuratedSoftwareCatalogDefaults.CategoryIds.Browser, IconKind.Globe, "SoftwareStore.CatBrowsers"),
            new(CuratedSoftwareCatalogDefaults.CategoryIds.Dev, IconKind.Code, "SoftwareStore.CatDev"),
            new(CuratedSoftwareCatalogDefaults.CategoryIds.Office, IconKind.FileText, "SoftwareStore.CatOffice"),
            new(CuratedSoftwareCatalogDefaults.CategoryIds.Security, IconKind.Shield, "SoftwareStore.CatSecurity"),
            new(CuratedSoftwareCatalogDefaults.CategoryIds.Messaging, IconKind.MessageSquare, "SoftwareStore.CatCommunication"),
            new(CuratedSoftwareCatalogDefaults.CategoryIds.Util, IconKind.Wrench, "SoftwareStore.CatUtilities"),
        ];
        CategoryTabs[0].IsSelected = true;

        _catalog.CatalogUpdated += OnCatalogUpdated;
        _catalog.IconsUpdated += OnCatalogOrIconsUpdated;
        CommunityResults.CollectionChanged += OnCommunityResultsCollectionChanged;
        RebuildCatalogCards();
    }

    private void OnCommunityResultsCollectionChanged(object? sender, System.Collections.Specialized.NotifyCollectionChangedEventArgs e)
    {
        OnPropertyChanged(nameof(HasCommunityResults));
        OnPropertyChanged(nameof(ShowCommunitySection));
        OnPropertyChanged(nameof(ShowStoreEmptyState));
    }

    public ObservableCollection<StoreCategoryTabItem> CategoryTabs { get; }

    public ObservableCollection<StarterComboItemViewModel> StarterCombos { get; } = [];

    public ObservableCollection<StoreAppCardViewModel> FilteredCuratedApps { get; } = [];

    public ObservableCollection<CommunityPackageItemViewModel> CommunityResults { get; } = [];

    public ObservableCollection<InventoryAppItemViewModel> FilteredInventoryApps { get; } = [];

    public ObservableCollection<InventoryAppItemViewModel> BuiltInInventoryApps { get; } = [];

    public ObservableCollection<SoftwareQueueItemViewModel> QueueItems { get; } = [];

    public ObservableCollection<SoftwareQueueItemViewModel> FailedSummaryItems { get; } = [];

    public string TemplateId => _template?.Id ?? string.Empty;

    [ObservableProperty]
    public partial string TemplateName { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsStoreMode))]
    [NotifyPropertyChangedFor(nameof(IsInventoryMode))]
    [NotifyPropertyChangedFor(nameof(IsQueueMode))]
    [NotifyPropertyChangedFor(nameof(IsFinishedMode))]
    [NotifyPropertyChangedFor(nameof(IsBrowsingMode))]
    [NotifyPropertyChangedFor(nameof(ShowHeaderSegTrack))]
    [NotifyPropertyChangedFor(nameof(HeaderStatusText))]
    [NotifyPropertyChangedFor(nameof(CanOpenEditorDesktop))]
    [NotifyPropertyChangedFor(nameof(ShowAirGappedTempInternetBanner))]
    public partial TemplateSoftwareModalMode Mode { get; set; } = TemplateSoftwareModalMode.Store;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsEditable))]
    [NotifyPropertyChangedFor(nameof(CanOpenEditorDesktop))]
    [NotifyPropertyChangedFor(nameof(ShowReadOnlyBanner))]
    [NotifyPropertyChangedFor(nameof(ShowAirGappedTempInternetBanner))]
    [NotifyPropertyChangedFor(nameof(ShowFinalizeButtonInInventory))]
    public partial bool IsReadOnlyTemplate { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowRdpActiveBanner))]
    [NotifyPropertyChangedFor(nameof(ShowFinalizeButtonInInventory))]
    [NotifyPropertyChangedFor(nameof(CanRefreshInventoryFromVm))]
    [NotifyPropertyChangedFor(nameof(IsDotBlue))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    public partial bool IsMaintenanceOpen { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsDotBlue))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    [NotifyPropertyChangedFor(nameof(ShowFinalizeButtonInInventory))]
    public partial bool IsDraftTemplate { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsDotBlue))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    [NotifyPropertyChangedFor(nameof(StorePrimaryActionText))]
    [NotifyPropertyChangedFor(nameof(ShowAutoSealOption))]
    [NotifyPropertyChangedFor(nameof(ShowReturnToQueueButton))]
    public partial bool IsJobActiveForCurrentTemplate { get; set; }

    [ObservableProperty]
    public partial bool IsCloningForEdit { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanOpenEditorDesktop))]
    public partial bool IsOpeningDesktop { get; set; }

    [ObservableProperty]
    public partial bool IsSubmittingJob { get; set; }

    [ObservableProperty]
    public partial bool AutoSealAfterInstall { get; set; } = true;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSearchQuery))]
    [NotifyPropertyChangedFor(nameof(CanDirectInstallWingetId))]
    [NotifyPropertyChangedFor(nameof(DirectWingetIdText))]
    [NotifyPropertyChangedFor(nameof(ShowStoreEmptyState))]
    public partial string SearchQuery { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowCommunitySection))]
    [NotifyPropertyChangedFor(nameof(ShowStoreEmptyState))]
    public partial bool IsSearchingCommunity { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsInventoryFilterAll))]
    [NotifyPropertyChangedFor(nameof(IsInventoryFilterStore))]
    [NotifyPropertyChangedFor(nameof(IsInventoryFilterManual))]
    public partial InventorySourceFilter InventoryFilter { get; set; } = InventorySourceFilter.All;

    [ObservableProperty]
    public partial bool IsCheckingUpdates { get; set; }

    [ObservableProperty]
    public partial bool IsRefreshingInventory { get; set; }

    [ObservableProperty]
    public partial bool IsBuiltInSectionExpanded { get; set; }

    [ObservableProperty]
    public partial bool IsQueueLogExpanded { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowAirGappedRestartBanner))]
    public partial bool ShowAirGappedRestartConfirm { get; set; }

    [ObservableProperty]
    public partial string QueuePrepStatusText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial bool IsQueuePrepDone { get; set; }

    [ObservableProperty]
    public partial string QueueProgressSummaryText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial int QueueProgressPercent { get; set; }

    [ObservableProperty]
    public partial string QueueLogText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string FinishedTitle { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string FinishedSubtitle { get; set; } = string.Empty;

    [ObservableProperty]
    public partial bool IsFinishedSuccess { get; set; }

    [ObservableProperty]
    public partial bool IsFinishedWithErrors { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanOpenEditorDesktop))]
    public partial bool IsFinishedAutoSealed { get; set; }

    [ObservableProperty]
    public partial string? LastCheckedUpdatesText { get; set; }

    public bool IsStoreMode => Mode == TemplateSoftwareModalMode.Store;

    public bool IsInventoryMode => Mode == TemplateSoftwareModalMode.Inventory;

    public bool IsQueueMode => Mode == TemplateSoftwareModalMode.Queue;

    public bool IsFinishedMode => Mode == TemplateSoftwareModalMode.Finished;

    public bool IsBrowsingMode => IsStoreMode || IsInventoryMode;

    public bool ShowHeaderSegTrack => IsBrowsingMode;

    public string HeaderStatusText => Mode switch
    {
        TemplateSoftwareModalMode.Queue => Loc.Instance.SoftwareStoreHeaderInstalling,
        TemplateSoftwareModalMode.Finished => FinishedTitle,
        _ => string.Empty,
    };

    public bool IsEditable => !IsReadOnlyTemplate;

    public bool CanOpenEditorDesktop => !IsReadOnlyTemplate && !IsOpeningDesktop && !(IsFinishedMode && IsFinishedAutoSealed);

    public bool ShowReadOnlyBanner => IsReadOnlyTemplate;

    public string ReadOnlyBannerText => Loc.FormatApp("SoftwareStore.ReadOnlyBannerFormat", _dependentSandboxCount);

    public bool ShowAirGappedRestartBanner => ShowAirGappedRestartConfirm && !IsReadOnlyTemplate;

    public bool ShowAirGappedTempInternetBanner =>
        !IsReadOnlyTemplate
        && !ShowAirGappedRestartConfirm
        && IsStoreMode
        && !IsJobActiveForCurrentTemplate
        && _globalSettings?.TemplateNetworkMode == NetworkIsolationMode.AirGapped;

    public bool ShowRdpActiveBanner => IsMaintenanceOpen && !IsReadOnlyTemplate && !ShowAirGappedRestartConfirm && IsBrowsingMode;

    public bool IsDotBlue => IsJobActiveForCurrentTemplate || IsMaintenanceOpen;

    public bool IsDotWarn => !IsDotBlue && IsDraftTemplate;

    public bool IsDotOn => !IsDotBlue && !IsDotWarn;

    public bool HasSearchQuery => !string.IsNullOrWhiteSpace(SearchQuery);

    public bool HasCommunityResults => CommunityResults.Count > 0;

    public bool ShowCommunitySection => IsSearchingCommunity || CommunityResults.Count > 0;

    public bool CanDirectInstallWingetId
    {
        get
        {
            if (IsReadOnlyTemplate || !WingetIdValidator.TryNormalize(SearchQuery, out string normalized))
            {
                return false;
            }

            if (IsAlreadyInstalled(normalized) || _selectedPendingOps.ContainsKey(normalized))
            {
                return false;
            }

            for (int i = 0; i < FilteredCuratedApps.Count; i++)
            {
                if (string.Equals(FilteredCuratedApps[i].WingetId, normalized, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }

            return true;
        }
    }

    public string DirectWingetIdText => SearchQuery.Trim();

    public bool ShowStoreEmptyState =>
        FilteredCuratedApps.Count == 0
        && !IsSearchingCommunity
        && CommunityResults.Count == 0
        && !CanDirectInstallWingetId;

    public int SelectedCount => _selectedPendingOps.Count;

    public bool HasSelection => _selectedPendingOps.Count > 0;

    public string SelectionSummaryText => HasSelection
        ? Loc.FormatApp("SoftwareStore.SelectedCountFormat", _selectedPendingOps.Count)
        : Loc.Instance.SoftwareStoreSelectHint;

    public string StorePrimaryActionText => IsJobActiveForCurrentTemplate
        ? Loc.FormatApp("SoftwareStore.AddToQueueFormat", _selectedPendingOps.Count)
        : Loc.FormatApp("SoftwareStore.InstallSelectedFormat", _selectedPendingOps.Count);

    public bool ShowAutoSealOption => IsEditable && !IsJobActiveForCurrentTemplate;

    public bool ShowReturnToQueueButton => IsJobActiveForCurrentTemplate && IsBrowsingMode;

    public int InstalledUserAppCount => CountUserInstalledApps();

    public string InstalledTabLabel => InstalledUserAppCount > 0
        ? Loc.FormatApp("SoftwareStore.TabInstalledCountFormat", InstalledUserAppCount)
        : Loc.Instance.SoftwareStoreTabInstalled;

    public bool IsInventoryFilterAll => InventoryFilter == InventorySourceFilter.All;

    public bool IsInventoryFilterStore => InventoryFilter == InventorySourceFilter.Store;

    public bool IsInventoryFilterManual => InventoryFilter == InventorySourceFilter.Manual;

    public bool HasFilteredInventoryApps => FilteredInventoryApps.Count > 0;

    public bool ShowInventoryEmptyState => FilteredInventoryApps.Count == 0;

    public bool HasBuiltInApps => BuiltInInventoryApps.Count > 0;

    public string BuiltInDisclosureLabel => Loc.FormatApp("SoftwareStore.BuiltInAppsFormat", BuiltInInventoryApps.Count);

    public int UpdatableAppCount => CountUpdatableApps();

    public bool HasUpdatableApps => UpdatableAppCount > 0 && IsEditable;

    public string UpdateAllButtonText => Loc.FormatApp("SoftwareStore.UpdateAllFormat", UpdatableAppCount);

    public bool CanRefreshInventoryFromVm => IsMaintenanceOpen && !IsReadOnlyTemplate && !IsJobActiveForCurrentTemplate && !IsRefreshingInventory;

    public bool ShowFinalizeButtonInInventory => IsEditable && (IsDraftTemplate || IsMaintenanceOpen) && !IsJobActiveForCurrentTemplate;

    public bool HasFailedSummaryItems => FailedSummaryItems.Count > 0;

    public string RetryFailedButtonText => Loc.FormatApp("SoftwareStore.RetryFailedFormat", FailedSummaryItems.Count);

    public bool HasQueueLog => !string.IsNullOrWhiteSpace(QueueLogText);

    public void OpenForTemplate(
        SoftwareTemplateRecord template,
        SandvisorGlobalSettings? settings,
        int dependentSandboxCount,
        bool isMaintenanceOpen,
        TemplateSoftwareJobState? activeOrLatestJob,
        bool preferInventoryTab = false,
        bool showCompletedJobSummary = false)
    {
        ArgumentNullException.ThrowIfNull(template);

        _openGeneration++;
        StopJobPolling();
        CancelCommunitySearch();
        CancelUpdateCheck();

        _template = template;
        _globalSettings = settings;
        _dependentSandboxCount = dependentSandboxCount;
        _pendingRestartOps = null;
        _availableUpdatesByWingetId.Clear();
        QueueItems.Clear();
        FailedSummaryItems.Clear();
        QueueLogText = string.Empty;
        QueueProgressPercent = 0;
        QueueProgressSummaryText = string.Empty;
        IsCheckingUpdates = false;
        IsRefreshingInventory = false;
        IsSearchingCommunity = false;

        TemplateName = template.Name;
        IsReadOnlyTemplate = dependentSandboxCount > 0;
        IsMaintenanceOpen = isMaintenanceOpen;
        IsDraftTemplate = !template.IsSealedReadOnly;
        ShowAirGappedRestartConfirm = false;
        SearchQuery = string.Empty;
        CommunityResults.Clear();
        _selectedPendingOps.Clear();
        AutoSealAfterInstall = template.IsSealedReadOnly && !isMaintenanceOpen;
        IsQueueLogExpanded = false;
        IsBuiltInSectionExpanded = false;
        LastCheckedUpdatesText = null;
        IsFinishedAutoSealed = false;

        _catalog.EnsureTemplateIconsLoaded(template);
        _catalog.EnsureAllStoreIconsDownloaded();
        _ = _catalog.RefreshCatalogAsync();

        bool matchesThisTemplate = activeOrLatestJob is not null
            && string.Equals(activeOrLatestJob.TemplateId, template.Id, StringComparison.OrdinalIgnoreCase);
        bool hasRunningJobForThis = matchesThisTemplate && activeOrLatestJob!.IsRunning;
        bool hasCompletedJobToShow = showCompletedJobSummary && matchesThisTemplate && activeOrLatestJob!.IsCompleted;
        IsJobActiveForCurrentTemplate = hasRunningJobForThis;

        RebuildCatalogCards();
        RebuildInventoryLists();

        if (hasRunningJobForThis && activeOrLatestJob is not null)
        {
            ApplyJobState(activeOrLatestJob, switchToQueueIfRunning: true);
            StartJobPolling();
        }
        else if (hasCompletedJobToShow && activeOrLatestJob is not null)
        {
            ApplyJobState(activeOrLatestJob, switchToQueueIfRunning: true);
        }
        else if (IsReadOnlyTemplate || preferInventoryTab)
        {
            Mode = TemplateSoftwareModalMode.Inventory;
        }
        else
        {
            Mode = TemplateSoftwareModalMode.Store;
        }

        NotifyAllComputedProperties();
    }

    public void SyncFromState(
        SandvisorStateDocument state,
        IReadOnlyList<RunningSandboxInfo> runningSandboxes,
        TemplateSoftwareJobState? latestJob)
    {
        _globalSettings = state.Settings;
        if (_template is null)
        {
            return;
        }

        SoftwareTemplateRecord? updated = null;
        for (int i = 0; i < state.Templates.Count; i++)
        {
            if (string.Equals(state.Templates[i].Id, _template.Id, StringComparison.OrdinalIgnoreCase))
            {
                updated = state.Templates[i];
                break;
            }
        }

        if (updated is null)
        {
            return;
        }

        int depCount = 0;
        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            if (string.Equals(state.Sandboxes[i].TemplateId, updated.Id, StringComparison.OrdinalIgnoreCase))
            {
                depCount++;
            }
        }

        bool maintOpen = false;
        string maintId = $"maint-{updated.Id}";
        for (int i = 0; i < runningSandboxes.Count; i++)
        {
            if (string.Equals(runningSandboxes[i].SandboxId, maintId, StringComparison.OrdinalIgnoreCase)
                || string.Equals(runningSandboxes[i].MaintenanceTemplateId, updated.Id, StringComparison.OrdinalIgnoreCase))
            {
                maintOpen = true;
                break;
            }
        }

        bool inventoryChanged = updated.SoftwareInventoryScannedAtUtc != _template.SoftwareInventoryScannedAtUtc
            || (updated.SoftwareInventory?.Count ?? 0) != (_template.SoftwareInventory?.Count ?? 0);

        bool nextReadOnly = depCount > 0;
        bool readOnlyChanged = IsReadOnlyTemplate != nextReadOnly;
        _template = updated;
        _dependentSandboxCount = depCount;
        TemplateName = updated.Name;
        IsReadOnlyTemplate = nextReadOnly;
        IsMaintenanceOpen = maintOpen;
        IsDraftTemplate = !updated.IsSealedReadOnly;

        if (readOnlyChanged)
        {
            if (nextReadOnly)
            {
                ClearSelection();
            }

            for (int i = 0; i < _allCuratedCards.Count; i++)
            {
                _allCuratedCards[i].IsReadOnly = nextReadOnly;
            }

            for (int i = 0; i < FilteredInventoryApps.Count; i++)
            {
                FilteredInventoryApps[i].IsReadOnly = nextReadOnly;
            }

            for (int i = 0; i < CommunityResults.Count; i++)
            {
                CommunityResults[i].IsReadOnly = nextReadOnly;
            }
        }

        if (inventoryChanged)
        {
            _catalog.EnsureTemplateIconsLoaded(updated);
            RefreshInstalledMarkersOnCatalogCards();
            RebuildInventoryLists();
            if (!string.IsNullOrEmpty(LastCheckedUpdatesText))
            {
                LastCheckedUpdatesText = _availableUpdatesByWingetId.Count > 0
                    ? Loc.FormatApp("SoftwareStore.UpdatesAvailableFormat", _availableUpdatesByWingetId.Count)
                    : Loc.Instance.SoftwareStoreAllUpToDate;
            }
        }

        if (latestJob is not null
            && string.Equals(latestJob.TemplateId, updated.Id, StringComparison.OrdinalIgnoreCase))
        {
            ApplyJobState(latestJob, switchToQueueIfRunning: false);
        }
        else if (IsJobActiveForCurrentTemplate && latestJob is null)
        {
            IsJobActiveForCurrentTemplate = false;
            StopJobPolling();
        }

        NotifyAllComputedProperties();
    }

    public void RefreshLocalizedText()
    {
        for (int i = 0; i < CategoryTabs.Count; i++)
        {
            CategoryTabs[i].RefreshLocalizedText();
        }

        for (int i = 0; i < StarterCombos.Count; i++)
        {
            StarterCombos[i].RefreshLocalizedText();
        }

        for (int i = 0; i < _allCuratedCards.Count; i++)
        {
            _allCuratedCards[i].RefreshLocalizedText();
        }

        for (int i = 0; i < CommunityResults.Count; i++)
        {
            CommunityResults[i].RefreshLocalizedText();
        }

        for (int i = 0; i < FilteredInventoryApps.Count; i++)
        {
            FilteredInventoryApps[i].RefreshLocalizedText();
        }

        for (int i = 0; i < BuiltInInventoryApps.Count; i++)
        {
            BuiltInInventoryApps[i].RefreshLocalizedText();
        }

        for (int i = 0; i < QueueItems.Count; i++)
        {
            QueueItems[i].RefreshLocalizedText();
        }

        NotifyAllComputedProperties();
    }

    public void OnModalClosed()
    {
        _openGeneration++;
        StopJobPolling();
        CancelCommunitySearch();
        CancelUpdateCheck();
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _openGeneration++;
        _catalog.CatalogUpdated -= OnCatalogUpdated;
        _catalog.IconsUpdated -= OnCatalogOrIconsUpdated;
        CommunityResults.CollectionChanged -= OnCommunityResultsCollectionChanged;
        StopJobPolling();
        CancelCommunitySearch();
        CancelUpdateCheck();
    }

    [RelayCommand]
    private void SelectStoreTab()
    {
        Mode = TemplateSoftwareModalMode.Store;
        NotifyAllComputedProperties();
    }

    [RelayCommand]
    private void SelectInventoryTab()
    {
        Mode = TemplateSoftwareModalMode.Inventory;
        NotifyAllComputedProperties();
    }

    [RelayCommand]
    private void ReturnToQueueView()
    {
        if (IsJobActiveForCurrentTemplate)
        {
            Mode = TemplateSoftwareModalMode.Queue;
            NotifyAllComputedProperties();
        }
    }

    [RelayCommand]
    private void SelectCategory(StoreCategoryTabItem? tab)
    {
        if (tab is null)
        {
            return;
        }

        for (int i = 0; i < CategoryTabs.Count; i++)
        {
            CategoryTabs[i].IsSelected = ReferenceEquals(CategoryTabs[i], tab);
        }

        ApplyStoreFilters();
    }

    [RelayCommand]
    private void ClearSearch()
    {
        SearchQuery = string.Empty;
    }

    [RelayCommand]
    private void ApplyStarterCombo(StarterComboItemViewModel? combo)
    {
        if (combo is null || IsReadOnlyTemplate)
        {
            return;
        }

        int added = 0;
        for (int i = 0; i < combo.WingetIds.Count; i++)
        {
            string id = combo.WingetIds[i];
            StoreAppCardViewModel? card = FindCuratedCard(id);
            if (card is not null && card.CanSelect && !card.IsSelected)
            {
                card.IsSelected = true;
                added++;
            }
        }

        if (added > 0)
        {
            _showToast(combo.Name, Loc.FormatApp("SoftwareStore.ComboAppliedToastFormat", added), ToastSeverity.Info);
        }
    }

    [RelayCommand]
    private void ClearSelection()
    {
        _selectedPendingOps.Clear();
        for (int i = 0; i < _allCuratedCards.Count; i++)
        {
            if (_allCuratedCards[i].IsSelected)
            {
                _allCuratedCards[i].IsSelected = false;
            }
        }

        for (int i = 0; i < CommunityResults.Count; i++)
        {
            CommunityResults[i].IsSelected = false;
        }

        NotifySelectionProperties();
    }

    [RelayCommand]
    private void ToggleCommunityPackage(CommunityPackageItemViewModel? item)
    {
        if (item is null || !item.CanToggle)
        {
            return;
        }

        if (item.IsSelected)
        {
            item.IsSelected = false;
            _selectedPendingOps.Remove(item.WingetId);
        }
        else
        {
            item.IsSelected = true;
            _selectedPendingOps[item.WingetId] = new TemplateSoftwareOperationRequest(
                WingetId: item.WingetId,
                DisplayName: item.DisplayName,
                Kind: TemplateSoftwareOperationKind.Install);
        }

        NotifySelectionProperties();
    }

    [RelayCommand]
    private void SelectDirectWingetId()
    {
        if (!CanDirectInstallWingetId || !WingetIdValidator.TryNormalize(SearchQuery, out string normalized))
        {
            return;
        }

        _selectedPendingOps[normalized] = new TemplateSoftwareOperationRequest(
            WingetId: normalized,
            DisplayName: normalized,
            Kind: TemplateSoftwareOperationKind.Install);
        NotifySelectionProperties();
        OnPropertyChanged(nameof(CanDirectInstallWingetId));
    }

    [RelayCommand]
    private async Task QuickInstallAppAsync(StoreAppCardViewModel? card)
    {
        if (card is null || !card.CanSelect)
        {
            return;
        }

        var op = new TemplateSoftwareOperationRequest(
            WingetId: card.WingetId,
            DisplayName: card.DisplayName,
            Kind: TemplateSoftwareOperationKind.Install,
            IconKey: card.IconKey,
            Category: card.Category);
        await SubmitOrAppendOperationsAsync([op]);
    }

    [RelayCommand]
    private async Task InstallSelectedAsync()
    {
        if (_selectedPendingOps.Count == 0 || IsReadOnlyTemplate || IsSubmittingJob)
        {
            return;
        }

        List<TemplateSoftwareOperationRequest> ops = [.. _selectedPendingOps.Values];
        await SubmitOrAppendOperationsAsync(ops);
    }

    [RelayCommand]
    private async Task ConfirmAirGappedRestartAndInstallAsync()
    {
        if (_pendingRestartOps is null || _pendingRestartOps.Count == 0)
        {
            ShowAirGappedRestartConfirm = false;
            return;
        }

        List<TemplateSoftwareOperationRequest> ops = _pendingRestartOps;
        bool autoSeal = _pendingRestartAutoSeal;
        _pendingRestartOps = null;
        ShowAirGappedRestartConfirm = false;
        await StartNewJobAsync(ops, autoSeal, restartMaintenanceForNetwork: true);
    }

    [RelayCommand]
    private void DismissAirGappedRestartBanner()
    {
        _pendingRestartOps = null;
        ShowAirGappedRestartConfirm = false;
    }

    [RelayCommand]
    private void SetInventoryFilterAll()
    {
        InventoryFilter = InventorySourceFilter.All;
        RebuildInventoryLists();
    }

    [RelayCommand]
    private void SetInventoryFilterStore()
    {
        InventoryFilter = InventorySourceFilter.Store;
        RebuildInventoryLists();
    }

    [RelayCommand]
    private void SetInventoryFilterManual()
    {
        InventoryFilter = InventorySourceFilter.Manual;
        RebuildInventoryLists();
    }

    [RelayCommand]
    private void ToggleBuiltInSection()
    {
        IsBuiltInSectionExpanded = !IsBuiltInSectionExpanded;
    }

    [RelayCommand]
    private void ToggleQueueLog()
    {
        IsQueueLogExpanded = !IsQueueLogExpanded;
    }

    [RelayCommand]
    private async Task CheckForUpdatesAsync()
    {
        if (IsCheckingUpdates || _template?.SoftwareInventory is not { Count: > 0 } inventory)
        {
            return;
        }

        string targetTemplateId = _template.Id;
        int generation = _openGeneration;

        var wingetIds = new List<string>();
        for (int i = 0; i < inventory.Count; i++)
        {
            if (!string.Equals(inventory[i].Category, "builtin", StringComparison.OrdinalIgnoreCase)
                && !string.IsNullOrWhiteSpace(inventory[i].WingetId))
            {
                wingetIds.Add(inventory[i].WingetId!);
            }
        }

        if (wingetIds.Count == 0)
        {
            LastCheckedUpdatesText = Loc.Instance.SoftwareStoreAllUpToDate;
            return;
        }

        CancelUpdateCheck();
        var cts = new CancellationTokenSource();
        _updateCheckCts = cts;
        IsCheckingUpdates = true;
        try
        {
            IReadOnlyDictionary<string, string> latestVersions = await _catalog
                .CheckLatestVersionsAsync(wingetIds, cts.Token)
                .ConfigureAwait(true);

            if (_disposed
                || cts.Token.IsCancellationRequested
                || generation != _openGeneration
                || !string.Equals(_template?.Id, targetTemplateId, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            _availableUpdatesByWingetId.Clear();
            int updatesFound = 0;
            IReadOnlyList<TemplateSoftwareEntry>? currentInventory = _template?.SoftwareInventory;
            if (currentInventory is not null)
            {
                for (int i = 0; i < currentInventory.Count; i++)
                {
                    TemplateSoftwareEntry entry = currentInventory[i];
                    if (string.Equals(entry.Category, "builtin", StringComparison.OrdinalIgnoreCase)
                        || string.IsNullOrWhiteSpace(entry.WingetId))
                    {
                        continue;
                    }

                    if (latestVersions.TryGetValue(entry.WingetId, out string? latest)
                        && WingetVersionComparer.IsUpdateAvailable(entry.Version, latest))
                    {
                        _availableUpdatesByWingetId[entry.WingetId] = latest;
                        updatesFound++;
                    }
                }
            }

            for (int i = 0; i < FilteredInventoryApps.Count; i++)
            {
                InventoryAppItemViewModel item = FilteredInventoryApps[i];
                if (!string.IsNullOrWhiteSpace(item.WingetId)
                    && _availableUpdatesByWingetId.TryGetValue(item.WingetId, out string? latest))
                {
                    item.AvailableUpdateVersion = latest;
                }
                else
                {
                    item.AvailableUpdateVersion = null;
                }
            }

            LastCheckedUpdatesText = updatesFound > 0
                ? Loc.FormatApp("SoftwareStore.UpdatesAvailableFormat", updatesFound)
                : Loc.Instance.SoftwareStoreAllUpToDate;
            NotifyInventoryProperties();
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (!_disposed && generation == _openGeneration)
            {
                _showToast(Loc.Instance.SoftwareStoreCheckUpdates, ex.Message, ToastSeverity.Warning);
            }
        }
        finally
        {
            if (generation == _openGeneration)
            {
                IsCheckingUpdates = false;
            }
        }
    }

    [RelayCommand]
    private async Task UpdateSingleAppAsync(InventoryAppItemViewModel? item)
    {
        if (item is null || !item.CanUpdate || string.IsNullOrWhiteSpace(item.WingetId))
        {
            return;
        }

        var op = new TemplateSoftwareOperationRequest(
            WingetId: item.WingetId,
            DisplayName: item.DisplayName,
            Kind: TemplateSoftwareOperationKind.Upgrade,
            IconKey: item.Entry.IconKey);
        await SubmitOrAppendOperationsAsync([op]);
    }

    [RelayCommand]
    private async Task UpdateAllAppsAsync()
    {
        if (!HasUpdatableApps)
        {
            return;
        }

        var ops = new List<TemplateSoftwareOperationRequest>();
        for (int i = 0; i < FilteredInventoryApps.Count; i++)
        {
            InventoryAppItemViewModel item = FilteredInventoryApps[i];
            if (item.CanUpdate && !string.IsNullOrWhiteSpace(item.WingetId))
            {
                ops.Add(new TemplateSoftwareOperationRequest(
                    WingetId: item.WingetId,
                    DisplayName: item.DisplayName,
                    Kind: TemplateSoftwareOperationKind.Upgrade,
                    IconKey: item.Entry.IconKey));
            }
        }

        if (ops.Count > 0)
        {
            await SubmitOrAppendOperationsAsync(ops);
        }
    }

    [RelayCommand]
    private async Task UninstallAppAsync(InventoryAppItemViewModel? item)
    {
        if (item is null || !item.CanUninstall || string.IsNullOrWhiteSpace(item.WingetId))
        {
            return;
        }

        var op = new TemplateSoftwareOperationRequest(
            WingetId: item.WingetId,
            DisplayName: item.DisplayName,
            Kind: TemplateSoftwareOperationKind.Uninstall,
            IconKey: item.Entry.IconKey);
        await SubmitOrAppendOperationsAsync([op]);
    }

    [RelayCommand]
    private async Task RefreshInventoryFromVmAsync()
    {
        if (!CanRefreshInventoryFromVm || _template is null)
        {
            return;
        }

        string targetTemplateId = _template.Id;
        int generation = _openGeneration;
        IsRefreshingInventory = true;
        try
        {
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.RefreshTemplateSoftwareInventory,
                    TemplateId: targetTemplateId));
            if (_disposed || generation != _openGeneration)
            {
                return;
            }

            if (!response.Success)
            {
                _showToast(TemplateName, response.ErrorMessage ?? Loc.Instance.CommonError, ToastSeverity.Warning);
                return;
            }

            _catalog.InvalidateTemplateIconStamp(targetTemplateId);
            await _refreshStateAsync();
        }
        finally
        {
            if (generation == _openGeneration)
            {
                IsRefreshingInventory = false;
                OnPropertyChanged(nameof(CanRefreshInventoryFromVm));
            }
        }
    }

    [RelayCommand]
    private async Task RemoveQueuedItemAsync(SoftwareQueueItemViewModel? item)
    {
        if (item is null || !item.CanRemove || _template is null)
        {
            return;
        }

        IpcResponse response = await _backend.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.ModifyTemplateSoftwareJob,
                ModifyTemplateSoftwareJob: new ModifyTemplateSoftwareJobRequest(
                    TemplateId: _template.Id,
                    Action: TemplateSoftwareJobActions.RemoveQueued,
                    TargetWingetId: item.WingetId)));
        if (response.Success && response.TemplateSoftwareJob is not null)
        {
            ApplyJobState(response.TemplateSoftwareJob, switchToQueueIfRunning: false);
        }
    }

    [RelayCommand]
    private async Task CancelAllQueueItemsAsync()
    {
        if (_template is null || !IsJobActiveForCurrentTemplate)
        {
            return;
        }

        IpcResponse response = await _backend.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.ModifyTemplateSoftwareJob,
                ModifyTemplateSoftwareJob: new ModifyTemplateSoftwareJobRequest(
                    TemplateId: _template.Id,
                    Action: TemplateSoftwareJobActions.CancelAll)));
        if (response.Success && response.TemplateSoftwareJob is not null)
        {
            ApplyJobState(response.TemplateSoftwareJob, switchToQueueIfRunning: false);
        }
    }

    [RelayCommand]
    private async Task RetrySingleFailedItemAsync(SoftwareQueueItemViewModel? item)
    {
        if (item is null || !item.CanRetry || IsReadOnlyTemplate)
        {
            return;
        }

        var op = new TemplateSoftwareOperationRequest(
            WingetId: item.WingetId,
            DisplayName: item.DisplayName,
            Kind: item.Kind,
            IconKey: item.IconKey);
        await SubmitOrAppendOperationsAsync([op]);
    }

    [RelayCommand]
    private async Task RetryAllFailedItemsAsync()
    {
        if (FailedSummaryItems.Count == 0 || IsReadOnlyTemplate)
        {
            return;
        }

        var ops = new List<TemplateSoftwareOperationRequest>(FailedSummaryItems.Count);
        for (int i = 0; i < FailedSummaryItems.Count; i++)
        {
            SoftwareQueueItemViewModel item = FailedSummaryItems[i];
            ops.Add(new TemplateSoftwareOperationRequest(
                WingetId: item.WingetId,
                DisplayName: item.DisplayName,
                Kind: item.Kind,
                IconKey: item.IconKey));
        }

        await SubmitOrAppendOperationsAsync(ops);
    }

    [RelayCommand]
    private void OpenStoreToAppendMore()
    {
        Mode = TemplateSoftwareModalMode.Store;
        NotifyAllComputedProperties();
    }

    [RelayCommand]
    private async Task OpenEditorDesktopAsync()
    {
        if (!CanOpenEditorDesktop || _template is null)
        {
            return;
        }

        IsOpeningDesktop = true;
        OnPropertyChanged(nameof(CanOpenEditorDesktop));
        try
        {
            string templateId = _template.Id;
            if (!IsJobActiveForCurrentTemplate)
            {
                _closeModal();
            }

            await _openEditorDesktopAsync(templateId);
        }
        finally
        {
            IsOpeningDesktop = false;
            OnPropertyChanged(nameof(CanOpenEditorDesktop));
        }
    }

    [RelayCommand]
    private async Task CloneAsNewTemplateAndEditAsync()
    {
        if (!IsReadOnlyTemplate || IsCloningForEdit || _template is null)
        {
            return;
        }

        string sourceTemplateId = _template.Id;
        int generation = _openGeneration;
        IsCloningForEdit = true;
        try
        {
            SoftwareTemplateRecord? cloned = await _cloneTemplateForEditAsync(sourceTemplateId);
            if (cloned is not null
                && !_disposed
                && generation == _openGeneration
                && string.Equals(_template?.Id, sourceTemplateId, StringComparison.OrdinalIgnoreCase))
            {
                OpenForTemplate(
                    cloned,
                    _globalSettings,
                    dependentSandboxCount: 0,
                    isMaintenanceOpen: false,
                    activeOrLatestJob: null,
                    preferInventoryTab: false);
            }
        }
        finally
        {
            IsCloningForEdit = false;
        }
    }

    [RelayCommand]
    private async Task FinalizeTemplateAsync()
    {
        if (_template is null || !ShowFinalizeButtonInInventory)
        {
            return;
        }

        string id = _template.Id;
        string name = _template.Name;
        _closeModal();
        await _sealTemplateAsync(id, name);
    }

    [RelayCommand]
    private void CloseOrRunInBackground()
    {
        _closeModal();
    }

    partial void OnSearchQueryChanged(string value)
    {
        ApplyStoreFilters();
        TriggerDebouncedCommunitySearch(value);
        OnPropertyChanged(nameof(CanDirectInstallWingetId));
        OnPropertyChanged(nameof(DirectWingetIdText));
        OnPropertyChanged(nameof(ShowStoreEmptyState));
    }

    private async Task SubmitOrAppendOperationsAsync(List<TemplateSoftwareOperationRequest> operations)
    {
        if (_template is null || IsReadOnlyTemplate || operations.Count == 0 || IsSubmittingJob)
        {
            return;
        }

        string targetTemplateId = _template.Id;
        int generation = _openGeneration;
        if (IsJobActiveForCurrentTemplate)
        {
            IsSubmittingJob = true;
            try
            {
                IpcResponse appendResp = await _backend.SendAsync(
                    new IpcRequest(
                        Guid.NewGuid().ToString("N"),
                        IpcCommands.ModifyTemplateSoftwareJob,
                        ModifyTemplateSoftwareJob: new ModifyTemplateSoftwareJobRequest(
                            TemplateId: targetTemplateId,
                            Action: TemplateSoftwareJobActions.Append,
                            Operations: operations)));
                if (_disposed
                    || generation != _openGeneration
                    || !string.Equals(_template?.Id, targetTemplateId, StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }

                if (!appendResp.Success)
                {
                    _showErrorDialog(appendResp.ErrorMessage ?? Loc.Instance.CommonError);
                    return;
                }

                ClearSelection();
                if (appendResp.TemplateSoftwareJob is not null)
                {
                    ApplyJobState(appendResp.TemplateSoftwareJob, switchToQueueIfRunning: true);
                }

                Mode = TemplateSoftwareModalMode.Queue;
                NotifyAllComputedProperties();
                _ = _refreshStateAsync();
            }
            finally
            {
                IsSubmittingJob = false;
            }

            return;
        }

        await StartNewJobAsync(operations, AutoSealAfterInstall, restartMaintenanceForNetwork: false);
    }

    private async Task StartNewJobAsync(
        List<TemplateSoftwareOperationRequest> operations,
        bool autoSeal,
        bool restartMaintenanceForNetwork)
    {
        if (_template is null || IsReadOnlyTemplate || IsSubmittingJob)
        {
            return;
        }

        string targetTemplateId = _template.Id;
        int generation = _openGeneration;
        IsSubmittingJob = true;
        try
        {
            bool needsTempInternet = _globalSettings?.TemplateNetworkMode == NetworkIsolationMode.AirGapped;
            IReadOnlyList<string> bootstrapPaths = await _catalog
                .PrepareVerifiedBootstrapAssetsAsync()
                .ConfigureAwait(true);

            // Re-verify the user did not close or switch templates while bootstrap assets downloaded.
            if (_disposed
                || generation != _openGeneration
                || IsReadOnlyTemplate
                || !string.Equals(_template?.Id, targetTemplateId, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            var startReq = new StartTemplateSoftwareJobRequest(
                TemplateId: targetTemplateId,
                Operations: operations,
                AutoSeal: autoSeal,
                OpenRdpAfter: false,
                TemporaryAllowInternet: needsTempInternet,
                RestartMaintenanceForNetwork: restartMaintenanceForNetwork,
                StagedBootstrapPackagePaths: bootstrapPaths.Count > 0 ? bootstrapPaths : null);

            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.StartTemplateSoftwareJob,
                    StartTemplateSoftwareJob: startReq));

            if (_disposed
                || generation != _openGeneration
                || !string.Equals(_template?.Id, targetTemplateId, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            if (!response.Success)
            {
                if (string.Equals(response.ErrorCode, IpcErrorCodes.ElevationRequired, StringComparison.OrdinalIgnoreCase))
                {
                    _showToast(TemplateName, Loc.Instance.CommonElevationCancelled, ToastSeverity.Info);
                    return;
                }

                if (response.RequiresRestart == true)
                {
                    _pendingRestartOps = [.. operations];
                    _pendingRestartAutoSeal = autoSeal;
                    ShowAirGappedRestartConfirm = true;
                    return;
                }

                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            ClearSelection();
            ShowAirGappedRestartConfirm = false;
            if (response.TemplateSoftwareJob is not null)
            {
                ApplyJobState(response.TemplateSoftwareJob, switchToQueueIfRunning: true);
                StartJobPolling();
                _ = _refreshStateAsync();
            }
        }
        finally
        {
            IsSubmittingJob = false;
        }
    }

    private void StartJobPolling()
    {
        StopJobPolling();
        var cts = new CancellationTokenSource();
        _jobPollCts = cts;
        _ = PollJobLoopAsync(cts.Token);
    }

    private void StopJobPolling()
    {
        CancellationTokenSource? cts = Interlocked.Exchange(ref _jobPollCts, null);
        if (cts is not null)
        {
            cts.Cancel();
            cts.Dispose();
        }
    }

    private async Task PollJobLoopAsync(CancellationToken token)
    {
        try
        {
            while (!token.IsCancellationRequested && _template is not null)
            {
                await Task.Delay(1200, token).ConfigureAwait(true);
                if (token.IsCancellationRequested || _template is null)
                {
                    break;
                }

                IpcResponse resp = await _backend.SendAsync(
                    new IpcRequest(
                        Guid.NewGuid().ToString("N"),
                        IpcCommands.GetTemplateSoftwareJobProgress,
                        TemplateId: _template.Id),
                    token).ConfigureAwait(true);

                if (resp.Success && resp.TemplateSoftwareJob is not null)
                {
                    bool wasRunning = IsJobActiveForCurrentTemplate;
                    ApplyJobState(resp.TemplateSoftwareJob, switchToQueueIfRunning: false);
                    if (wasRunning && resp.TemplateSoftwareJob.IsCompleted)
                    {
                        _catalog.InvalidateTemplateIconStamp(_template.Id);
                        await _refreshStateAsync().ConfigureAwait(true);
                        break;
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Debug("SoftwareStore", $"Job progress poll stopped: {ex.Message}");
        }
    }

    public void ApplyJobStateForTesting(TemplateSoftwareJobState job, bool switchToQueueIfRunning = true) =>
        ApplyJobState(job, switchToQueueIfRunning);

    private void ApplyJobState(TemplateSoftwareJobState job, bool switchToQueueIfRunning)
    {
        if (_template is null
            || !string.Equals(job.TemplateId, _template.Id, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        IsJobActiveForCurrentTemplate = job.IsRunning;

        QueuePrepStatusText = job.Phase switch
        {
            TemplateSoftwareJobPhase.PreparingVm => Loc.Instance.SoftwareStorePhasePreparingVm,
            TemplateSoftwareJobPhase.PreparingWinGet => Loc.Instance.SoftwareStorePhasePreparingWinGet,
            TemplateSoftwareJobPhase.RebootingGuest => Loc.Instance.SoftwareStorePhaseRebooting,
            TemplateSoftwareJobPhase.ScanningInventory => Loc.Instance.SoftwareStorePhaseScanning,
            TemplateSoftwareJobPhase.FinalizingTemplate => Loc.Instance.SoftwareStorePhaseFinalizing,
            _ => Loc.Instance.SoftwareStorePhaseReady,
        };
        IsQueuePrepDone = job.WinGetReady
            && job.Phase is not (TemplateSoftwareJobPhase.PreparingVm or TemplateSoftwareJobPhase.PreparingWinGet);

        int completed = 0;
        int succeeded = 0;
        int alreadyUpToDate = 0;
        int failed = 0;
        int total = job.Items.Count;

        while (QueueItems.Count > job.Items.Count)
        {
            QueueItems.RemoveAt(QueueItems.Count - 1);
        }

        FailedSummaryItems.Clear();
        for (int i = 0; i < job.Items.Count; i++)
        {
            TemplateSoftwareJobItemState itemState = job.Items[i];
            SoftwareQueueItemViewModel vm;
            if (i < QueueItems.Count && string.Equals(QueueItems[i].WingetId, itemState.WingetId, StringComparison.OrdinalIgnoreCase))
            {
                vm = QueueItems[i];
                vm.Update(itemState);
            }
            else
            {
                vm = new SoftwareQueueItemViewModel(itemState);
                if (i < QueueItems.Count)
                {
                    QueueItems[i] = vm;
                }
                else
                {
                    QueueItems.Add(vm);
                }
            }

            BindIconForQueueItem(vm);

            switch (itemState.Status)
            {
                case TemplateSoftwareJobItemStatus.Succeeded:
                    completed++;
                    succeeded++;
                    break;
                case TemplateSoftwareJobItemStatus.AlreadyUpToDate:
                    completed++;
                    alreadyUpToDate++;
                    break;
                case TemplateSoftwareJobItemStatus.Failed:
                    completed++;
                    failed++;
                    FailedSummaryItems.Add(vm);
                    break;
                case TemplateSoftwareJobItemStatus.Canceled:
                    completed++;
                    break;
            }
        }

        QueueProgressPercent = total > 0 ? (int)Math.Round(completed * 100.0 / total) : 0;
        QueueProgressSummaryText = Loc.FormatApp("SoftwareStore.QueueProgressFormat", completed, total);
        QueueLogText = job.LogTail ?? string.Empty;
        OnPropertyChanged(nameof(HasQueueLog));
        OnPropertyChanged(nameof(HasFailedSummaryItems));
        OnPropertyChanged(nameof(RetryFailedButtonText));

        RefreshQueuedMarkersOnCatalogCards(job);

        if (job.IsRunning)
        {
            if (switchToQueueIfRunning)
            {
                Mode = TemplateSoftwareModalMode.Queue;
            }
        }
        else if (job.IsCompleted)
        {
            StopJobPolling();
            IsFinishedAutoSealed = job.AutoSealed;
            IsFinishedWithErrors = failed > 0 || job.Phase is TemplateSoftwareJobPhase.Failed or TemplateSoftwareJobPhase.CompletedWithErrors;
            IsFinishedSuccess = !IsFinishedWithErrors && job.Phase != TemplateSoftwareJobPhase.Canceled;

            FinishedTitle = job.Phase switch
            {
                TemplateSoftwareJobPhase.Canceled => Loc.Instance.SoftwareStoreFinishedCanceledTitle,
                TemplateSoftwareJobPhase.Failed => Loc.Instance.SoftwareStoreFinishedFailedTitle,
                TemplateSoftwareJobPhase.CompletedWithErrors => Loc.Instance.SoftwareStoreFinishedPartialTitle,
                _ => Loc.Instance.SoftwareStoreFinishedTitle,
            };

            if (!string.IsNullOrWhiteSpace(job.ErrorMessage) && job.Phase == TemplateSoftwareJobPhase.Failed)
            {
                FinishedSubtitle = job.ErrorMessage;
            }
            else if (job.AutoSealed)
            {
                FinishedSubtitle = Loc.FormatApp(
                    "SoftwareStore.FinishedAutoSealedFormat",
                    succeeded + alreadyUpToDate,
                    failed);
            }
            else
            {
                FinishedSubtitle = Loc.FormatApp(
                    "SoftwareStore.FinishedSummaryFormat",
                    succeeded,
                    alreadyUpToDate,
                    failed);
            }

            if (Mode == TemplateSoftwareModalMode.Queue || switchToQueueIfRunning)
            {
                Mode = TemplateSoftwareModalMode.Finished;
            }
        }

        NotifyAllComputedProperties();
    }

    private void RebuildCatalogCards()
    {
        SoftwareCatalogManifest manifest = _catalog.CurrentManifest;
        StarterCombos.Clear();
        for (int i = 0; i < manifest.Combos.Count; i++)
        {
            StarterCombos.Add(new StarterComboItemViewModel(manifest.Combos[i]));
        }

        var previousSelections = new HashSet<string>(_selectedPendingOps.Keys, StringComparer.OrdinalIgnoreCase);
        _allCuratedCards.Clear();
        for (int i = 0; i < manifest.Entries.Count; i++)
        {
            SoftwareCatalogEntry entry = manifest.Entries[i];
            var card = new StoreAppCardViewModel(entry, OnCuratedCardSelectionToggled)
            {
                IsReadOnly = IsReadOnlyTemplate,
            };
            ResolveCuratedCardIcon(card);
            if (previousSelections.Contains(entry.WingetId))
            {
                card.IsSelected = true;
            }

            _allCuratedCards.Add(card);
        }

        RefreshInstalledMarkersOnCatalogCards();
        RefreshQueuedMarkersFromQueueItems();
        ApplyStoreFilters();
    }

    private void RefreshQueuedMarkersFromQueueItems()
    {
        if (!IsJobActiveForCurrentTemplate || QueueItems.Count == 0)
        {
            return;
        }

        var activeIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < QueueItems.Count; i++)
        {
            SoftwareQueueItemViewModel item = QueueItems[i];
            if (item.IsQueued || item.IsActive)
            {
                activeIds.Add(item.WingetId);
            }
        }

        for (int i = 0; i < _allCuratedCards.Count; i++)
        {
            _allCuratedCards[i].IsQueuedInActiveJob = activeIds.Contains(_allCuratedCards[i].WingetId);
        }
    }

    private void RefreshInstalledMarkersOnCatalogCards()
    {
        for (int i = 0; i < _allCuratedCards.Count; i++)
        {
            StoreAppCardViewModel card = _allCuratedCards[i];
            card.IsReadOnly = IsReadOnlyTemplate;
            TemplateSoftwareEntry? installed = FindInstalledEntry(card.WingetId);
            card.IsInstalled = installed is not null;
            card.InstalledVersion = installed?.Version;
            ResolveCuratedCardIcon(card, installed);
            if (card.IsInstalled && card.IsSelected)
            {
                card.IsSelected = false;
                _selectedPendingOps.Remove(card.WingetId);
            }
        }
    }

    private void RefreshQueuedMarkersOnCatalogCards(TemplateSoftwareJobState job)
    {
        var activeIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (job.IsRunning)
        {
            for (int i = 0; i < job.Items.Count; i++)
            {
                if (job.Items[i].Status is TemplateSoftwareJobItemStatus.Queued
                    or TemplateSoftwareJobItemStatus.Downloading
                    or TemplateSoftwareJobItemStatus.Installing)
                {
                    activeIds.Add(job.Items[i].WingetId);
                }
            }
        }

        for (int i = 0; i < _allCuratedCards.Count; i++)
        {
            _allCuratedCards[i].IsQueuedInActiveJob = activeIds.Contains(_allCuratedCards[i].WingetId);
        }
    }

    private void ApplyStoreFilters()
    {
        string activeCategory = CuratedSoftwareCatalogDefaults.CategoryIds.All;
        for (int i = 0; i < CategoryTabs.Count; i++)
        {
            if (CategoryTabs[i].IsSelected)
            {
                activeCategory = CategoryTabs[i].CategoryId;
                break;
            }
        }

        string query = SearchQuery.Trim();
        bool filterByCategory = !string.Equals(activeCategory, CuratedSoftwareCatalogDefaults.CategoryIds.All, StringComparison.OrdinalIgnoreCase);
        FilteredCuratedApps.Clear();
        for (int i = 0; i < _allCuratedCards.Count; i++)
        {
            StoreAppCardViewModel card = _allCuratedCards[i];
            if (filterByCategory && string.IsNullOrEmpty(query)
                && !string.Equals(card.Category, activeCategory, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!string.IsNullOrEmpty(query))
            {
                bool matches = card.DisplayName.Contains(query, StringComparison.OrdinalIgnoreCase)
                    || card.WingetId.Contains(query, StringComparison.OrdinalIgnoreCase)
                    || card.Publisher.Contains(query, StringComparison.OrdinalIgnoreCase)
                    || card.Summary.Contains(query, StringComparison.OrdinalIgnoreCase);
                if (!matches && card.Entry.SearchKeywords is { Count: > 0 } kws)
                {
                    for (int k = 0; k < kws.Count; k++)
                    {
                        if (kws[k].Contains(query, StringComparison.OrdinalIgnoreCase))
                        {
                            matches = true;
                            break;
                        }
                    }
                }

                if (!matches)
                {
                    continue;
                }
            }

            FilteredCuratedApps.Add(card);
        }

        OnPropertyChanged(nameof(ShowStoreEmptyState));
        OnPropertyChanged(nameof(CanDirectInstallWingetId));
    }

    private void RebuildInventoryLists()
    {
        FilteredInventoryApps.Clear();
        BuiltInInventoryApps.Clear();
        if (_template is null)
        {
            NotifyInventoryProperties();
            return;
        }

        IReadOnlyList<TemplateSoftwareEntry> sourceEntries;
        if (_template.SoftwareInventory is { Count: > 0 } scannedInventory)
        {
            sourceEntries = scannedInventory;
        }
        else if (_template.InstalledSoftware is { Count: > 0 } legacyNames)
        {
            var synthesized = new List<TemplateSoftwareEntry>(legacyNames.Count);
            for (int i = 0; i < legacyNames.Count; i++)
            {
                string name = legacyNames[i];
                if (!string.IsNullOrWhiteSpace(name))
                {
                    synthesized.Add(new TemplateSoftwareEntry(
                        DisplayName: name,
                        WingetId: null,
                        Version: null,
                        Publisher: null,
                        Category: null,
                        Source: TemplateSoftwareSource.Manual));
                }
            }

            sourceEntries = synthesized;
        }
        else
        {
            NotifyInventoryProperties();
            return;
        }

        for (int i = 0; i < sourceEntries.Count; i++)
        {
            TemplateSoftwareEntry entry = sourceEntries[i];
            var vm = new InventoryAppItemViewModel(entry, IsReadOnlyTemplate);
            vm.IconBitmap = _catalog.TryGetTemplateEntryIcon(_template.Id, entry, out bool needsLightPlate);
            vm.NeedsLightBackdrop = needsLightPlate;
            if (!string.IsNullOrWhiteSpace(entry.WingetId)
                && _availableUpdatesByWingetId.TryGetValue(entry.WingetId, out string? availableVer))
            {
                if (WingetVersionComparer.IsUpdateAvailable(entry.Version, availableVer))
                {
                    vm.AvailableUpdateVersion = availableVer;
                }
                else
                {
                    _availableUpdatesByWingetId.Remove(entry.WingetId);
                }
            }

            if (vm.IsSystemBuiltIn)
            {
                BuiltInInventoryApps.Add(vm);
                continue;
            }

            bool include = InventoryFilter switch
            {
                InventorySourceFilter.Store => vm.IsStoreManaged,
                InventorySourceFilter.Manual => vm.IsManual,
                _ => true,
            };
            if (include)
            {
                FilteredInventoryApps.Add(vm);
            }
        }

        NotifyInventoryProperties();
    }

    private void TriggerDebouncedCommunitySearch(string rawQuery)
    {
        CancelCommunitySearch();
        string trimmed = rawQuery.Trim();
        if (trimmed.Length < 2)
        {
            CommunityResults.Clear();
            IsSearchingCommunity = false;
            OnPropertyChanged(nameof(HasCommunityResults));
            OnPropertyChanged(nameof(ShowCommunitySection));
            OnPropertyChanged(nameof(ShowStoreEmptyState));
            return;
        }

        var cts = new CancellationTokenSource();
        _communitySearchCts = cts;
        _ = RunDebouncedCommunitySearchAsync(trimmed, cts.Token);
    }

    private async Task RunDebouncedCommunitySearchAsync(string query, CancellationToken token)
    {
        try
        {
            await Task.Delay(250, token).ConfigureAwait(true);
            IsSearchingCommunity = true;
            IReadOnlyList<WingetCommunityPackage> results = await _catalog
                .SearchCommunityPackagesAsync(query, maxResults: 20, token)
                .ConfigureAwait(true);
            if (token.IsCancellationRequested)
            {
                return;
            }

            var curatedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < _allCuratedCards.Count; i++)
            {
                curatedIds.Add(_allCuratedCards[i].WingetId);
            }

            CommunityResults.Clear();
            for (int i = 0; i < results.Count; i++)
            {
                WingetCommunityPackage pkg = results[i];
                if (curatedIds.Contains(pkg.WingetId))
                {
                    continue;
                }

                IImage? pkgIcon = ResolveCommunityPackageIcon(pkg.WingetId, out bool pkgLightPlate);
                CommunityResults.Add(new CommunityPackageItemViewModel(pkg)
                {
                    IconBitmap = pkgIcon,
                    NeedsLightBackdrop = pkgLightPlate,
                    IsInstalled = IsAlreadyInstalled(pkg.WingetId),
                    IsSelected = _selectedPendingOps.ContainsKey(pkg.WingetId),
                    IsReadOnly = IsReadOnlyTemplate,
                });
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Debug("SoftwareStore", $"Community search skipped: {ex.Message}");
        }
        finally
        {
            if (!token.IsCancellationRequested)
            {
                IsSearchingCommunity = false;
                OnPropertyChanged(nameof(HasCommunityResults));
                OnPropertyChanged(nameof(ShowCommunitySection));
                OnPropertyChanged(nameof(ShowStoreEmptyState));
            }
        }
    }

    private void CancelCommunitySearch()
    {
        CancellationTokenSource? cts = Interlocked.Exchange(ref _communitySearchCts, null);
        if (cts is not null)
        {
            cts.Cancel();
            cts.Dispose();
        }
    }

    private void CancelUpdateCheck()
    {
        CancellationTokenSource? cts = Interlocked.Exchange(ref _updateCheckCts, null);
        if (cts is not null)
        {
            cts.Cancel();
            cts.Dispose();
        }
    }

    private void OnCatalogUpdated()
    {
        if (_disposed)
        {
            return;
        }

        RebuildCatalogCards();
        NotifyAllComputedProperties();
    }

    private void OnCuratedCardSelectionToggled(StoreAppCardViewModel card)
    {
        if (card.IsSelected)
        {
            _selectedPendingOps[card.WingetId] = new TemplateSoftwareOperationRequest(
                WingetId: card.WingetId,
                DisplayName: card.DisplayName,
                Kind: TemplateSoftwareOperationKind.Install,
                IconKey: card.IconKey,
                Category: card.Category);
        }
        else
        {
            _selectedPendingOps.Remove(card.WingetId);
        }

        NotifySelectionProperties();
    }

    private void OnCatalogOrIconsUpdated()
    {
        if (_disposed)
        {
            return;
        }

        for (int i = 0; i < _allCuratedCards.Count; i++)
        {
            ResolveCuratedCardIcon(_allCuratedCards[i]);
        }

        for (int i = 0; i < CommunityResults.Count; i++)
        {
            CommunityPackageItemViewModel item = CommunityResults[i];
            item.IconBitmap = ResolveCommunityPackageIcon(item.WingetId, out bool lightPlate);
            item.NeedsLightBackdrop = lightPlate;
        }

        if (_template is not null)
        {
            for (int i = 0; i < FilteredInventoryApps.Count; i++)
            {
                InventoryAppItemViewModel item = FilteredInventoryApps[i];
                item.IconBitmap = _catalog.TryGetTemplateEntryIcon(_template.Id, item.Entry, out bool lightPlate);
                item.NeedsLightBackdrop = lightPlate;
            }

            for (int i = 0; i < BuiltInInventoryApps.Count; i++)
            {
                InventoryAppItemViewModel item = BuiltInInventoryApps[i];
                item.IconBitmap = _catalog.TryGetTemplateEntryIcon(_template.Id, item.Entry, out bool lightPlate);
                item.NeedsLightBackdrop = lightPlate;
            }
        }

        for (int i = 0; i < QueueItems.Count; i++)
        {
            BindIconForQueueItem(QueueItems[i]);
        }
    }

    private void ResolveCuratedCardIcon(StoreAppCardViewModel card, TemplateSoftwareEntry? installedEntry = null)
    {
        // Strict Tier 3 (SHA-256 verified store icon) > Tier 1 (current template guest-extracted icon) fallback.
        IImage? storeIcon = _catalog.TryGetStoreIcon(card.IconKey);
        if (storeIcon is not null)
        {
            card.IconBitmap = storeIcon;
            card.NeedsLightBackdrop = card.Entry.NeedsLightBackdrop;
            return;
        }

        if (_template is not null)
        {
            TemplateSoftwareEntry? installed = installedEntry ?? FindInstalledEntry(card.WingetId);
            if (installed is not null)
            {
                IImage? guestIcon = _catalog.TryGetTemplateEntryIcon(_template.Id, installed, out bool lightPlate);
                if (guestIcon is not null)
                {
                    card.IconBitmap = guestIcon;
                    card.NeedsLightBackdrop = lightPlate;
                    return;
                }
            }
        }

        card.IconBitmap = null;
        card.NeedsLightBackdrop = card.Entry.NeedsLightBackdrop;
    }

    private IImage? ResolveCommunityPackageIcon(string wingetId, out bool needsLightBackdrop)
    {
        needsLightBackdrop = false;
        if (_template is not null)
        {
            TemplateSoftwareEntry? installed = FindInstalledEntry(wingetId);
            if (installed is not null)
            {
                IImage? tier1Icon = _catalog.TryGetTemplateEntryIcon(_template.Id, installed, out bool tier1Light);
                if (tier1Icon is not null)
                {
                    needsLightBackdrop = tier1Light;
                    return tier1Icon;
                }
            }
        }

        return _catalog.TryGetLearnedCommunityIcon(wingetId, out needsLightBackdrop);
    }

    private void BindIconForQueueItem(SoftwareQueueItemViewModel vm)
    {
        // Strict Tier 3 (SHA-256 verified store icon) > Tier 1 (current template) > Tier 2 (learned community).
        SoftwareCatalogEntry? catalogEntry = _catalog.FindCatalogEntry(vm.WingetId);
        if (catalogEntry is not null)
        {
            IImage? storeIcon = _catalog.TryGetStoreIcon(catalogEntry.IconKey);
            if (storeIcon is not null)
            {
                vm.IconBitmap = storeIcon;
                vm.NeedsLightBackdrop = catalogEntry.NeedsLightBackdrop;
                return;
            }
        }

        if (_template is not null)
        {
            TemplateSoftwareEntry? installed = FindInstalledEntry(vm.WingetId);
            if (installed is not null)
            {
                IImage? tier1Icon = _catalog.TryGetTemplateEntryIcon(_template.Id, installed, out bool tier1Light);
                if (tier1Icon is not null)
                {
                    vm.IconBitmap = tier1Icon;
                    vm.NeedsLightBackdrop = tier1Light;
                    return;
                }
            }
        }

        if (catalogEntry is null)
        {
            IImage? tier2Icon = _catalog.TryGetLearnedCommunityIcon(vm.WingetId, out bool tier2Light);
            if (tier2Icon is not null)
            {
                vm.IconBitmap = tier2Icon;
                vm.NeedsLightBackdrop = tier2Light;
                return;
            }
        }

        if (!string.IsNullOrWhiteSpace(vm.IconKey))
        {
            vm.IconBitmap = _catalog.TryGetStoreIcon(vm.IconKey);
        }
    }

    private StoreAppCardViewModel? FindCuratedCard(string wingetId)
    {
        for (int i = 0; i < _allCuratedCards.Count; i++)
        {
            if (string.Equals(_allCuratedCards[i].WingetId, wingetId, StringComparison.OrdinalIgnoreCase))
            {
                return _allCuratedCards[i];
            }
        }

        return null;
    }

    private TemplateSoftwareEntry? FindInstalledEntry(string wingetId)
    {
        if (_template?.SoftwareInventory is null)
        {
            return null;
        }

        for (int i = 0; i < _template.SoftwareInventory.Count; i++)
        {
            TemplateSoftwareEntry entry = _template.SoftwareInventory[i];
            if (!string.IsNullOrWhiteSpace(entry.WingetId)
                && string.Equals(entry.WingetId, wingetId, StringComparison.OrdinalIgnoreCase))
            {
                return entry;
            }
        }

        return null;
    }

    private bool IsAlreadyInstalled(string wingetId) => FindInstalledEntry(wingetId) is not null;

    private int CountUserInstalledApps()
    {
        if (_template?.SoftwareInventory is null)
        {
            return _template?.InstalledSoftware?.Count ?? 0;
        }

        int count = 0;
        for (int i = 0; i < _template.SoftwareInventory.Count; i++)
        {
            if (!string.Equals(_template.SoftwareInventory[i].Category, "builtin", StringComparison.OrdinalIgnoreCase))
            {
                count++;
            }
        }

        return count;
    }

    private int CountUpdatableApps()
    {
        int count = 0;
        for (int i = 0; i < FilteredInventoryApps.Count; i++)
        {
            if (FilteredInventoryApps[i].HasUpdate)
            {
                count++;
            }
        }

        return count;
    }

    private void NotifySelectionProperties()
    {
        OnPropertyChanged(nameof(SelectedCount));
        OnPropertyChanged(nameof(HasSelection));
        OnPropertyChanged(nameof(SelectionSummaryText));
        OnPropertyChanged(nameof(StorePrimaryActionText));
    }

    internal void NotifyInventoryPropertiesForTesting() => NotifyInventoryProperties();

    private void NotifyInventoryProperties()
    {
        OnPropertyChanged(nameof(InstalledUserAppCount));
        OnPropertyChanged(nameof(InstalledTabLabel));
        OnPropertyChanged(nameof(HasFilteredInventoryApps));
        OnPropertyChanged(nameof(ShowInventoryEmptyState));
        OnPropertyChanged(nameof(HasBuiltInApps));
        OnPropertyChanged(nameof(BuiltInDisclosureLabel));
        OnPropertyChanged(nameof(UpdatableAppCount));
        OnPropertyChanged(nameof(HasUpdatableApps));
        OnPropertyChanged(nameof(UpdateAllButtonText));
    }

    private void NotifyAllComputedProperties()
    {
        NotifySelectionProperties();
        NotifyInventoryProperties();
        OnPropertyChanged(nameof(ReadOnlyBannerText));
        OnPropertyChanged(nameof(ShowReadOnlyBanner));
        OnPropertyChanged(nameof(ShowAirGappedRestartBanner));
        OnPropertyChanged(nameof(ShowAirGappedTempInternetBanner));
        OnPropertyChanged(nameof(ShowRdpActiveBanner));
        OnPropertyChanged(nameof(ShowFinalizeButtonInInventory));
        OnPropertyChanged(nameof(CanRefreshInventoryFromVm));
        OnPropertyChanged(nameof(CanOpenEditorDesktop));
        OnPropertyChanged(nameof(HeaderStatusText));
        OnPropertyChanged(nameof(ShowReturnToQueueButton));
    }
}
