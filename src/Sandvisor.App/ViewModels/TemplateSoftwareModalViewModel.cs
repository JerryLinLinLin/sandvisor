using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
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
    public StoreCategoryTabItem(string categoryId, string labelKey, IconKind iconKind)
    {
        CategoryId = categoryId;
        LabelKey = labelKey;
        IconKind = iconKind;
    }

    public string CategoryId { get; }

    public string LabelKey { get; }

    public IconKind IconKind { get; }

    public string Label => Loc.GetApp(LabelKey);

    [ObservableProperty]
    public partial bool IsSelected { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ItemCountText))]
    public partial int ItemCount { get; set; }

    public string ItemCountText => ItemCount.ToString(CultureInfo.InvariantCulture);

    public void RefreshLocalizedText() => OnPropertyChanged(nameof(Label));
}

public sealed partial class SelectedAppPreviewItem : ObservableObject
{
    public SelectedAppPreviewItem(
        string wingetId,
        string displayName,
        IImage? iconBitmap,
        bool needsLightBackdrop)
    {
        WingetId = wingetId;
        DisplayName = displayName;
        IconBitmap = iconBitmap;
        NeedsLightBackdrop = needsLightBackdrop;
    }

    public string WingetId { get; }

    public string DisplayName { get; }

    public string FallbackGlyph => DisplayName.Length > 0 ? DisplayName[..1] : "P";

    [ObservableProperty]
    public partial IImage? IconBitmap { get; set; }

    [ObservableProperty]
    public partial bool NeedsLightBackdrop { get; set; }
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

    public string Publisher => !string.IsNullOrWhiteSpace(Entry.Publisher)
        ? Entry.Publisher
        : ExtractPublisherFromWingetId(Entry.WingetId);

    public string IconKey => Entry.IconKey;

    public string Category => Entry.Category;

    [ObservableProperty]
    public partial bool NeedsLightBackdrop { get; set; }

    public string FallbackGlyph => DisplayName.Length > 0 ? DisplayName[..1] : "?";

    public string Summary => Entry.Summary?.Resolve(SandvisorLocalizer.EffectiveLanguage) ?? string.Empty;

    public string CardSubtitle => !string.IsNullOrWhiteSpace(Summary) ? Summary : Publisher;

    public string VersionText => !string.IsNullOrWhiteSpace(InstalledVersion)
        ? InstalledVersion
        : (!string.IsNullOrWhiteSpace(Entry.LatestVersion)
            ? Entry.LatestVersion
            : (Entry.EstimatedSizeMb > 0 ? $"~{Entry.EstimatedSizeMb} MB" : string.Empty));

    public bool HasVersionText => !string.IsNullOrWhiteSpace(VersionText);

    [ObservableProperty]
    public partial IImage? IconBitmap { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanSelect))]
    [NotifyPropertyChangedFor(nameof(HasUpdate))]
    [NotifyPropertyChangedFor(nameof(ShowUpdateAction))]
    [NotifyPropertyChangedFor(nameof(ShowInstalledCheck))]
    [NotifyPropertyChangedFor(nameof(IsInstalledUpToDate))]
    [NotifyPropertyChangedFor(nameof(ShowInstallAction))]
    [NotifyPropertyChangedFor(nameof(ShowSelectedAction))]
    [NotifyPropertyChangedFor(nameof(VersionText))]
    [NotifyPropertyChangedFor(nameof(HasVersionText))]
    [NotifyPropertyChangedFor(nameof(InstalledTooltip))]
    [NotifyPropertyChangedFor(nameof(UpdateTooltip))]
    public partial bool IsInstalled { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(VersionText))]
    [NotifyPropertyChangedFor(nameof(HasVersionText))]
    [NotifyPropertyChangedFor(nameof(InstalledTooltip))]
    [NotifyPropertyChangedFor(nameof(UpdateTooltip))]
    public partial string? InstalledVersion { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasUpdate))]
    [NotifyPropertyChangedFor(nameof(ShowUpdateAction))]
    [NotifyPropertyChangedFor(nameof(ShowInstalledCheck))]
    [NotifyPropertyChangedFor(nameof(IsInstalledUpToDate))]
    [NotifyPropertyChangedFor(nameof(UpdateTooltip))]
    public partial string? AvailableUpdateVersion { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanSelect))]
    [NotifyPropertyChangedFor(nameof(ShowUpdateAction))]
    [NotifyPropertyChangedFor(nameof(ShowInstalledCheck))]
    [NotifyPropertyChangedFor(nameof(IsInstalledUpToDate))]
    [NotifyPropertyChangedFor(nameof(ShowInstallAction))]
    [NotifyPropertyChangedFor(nameof(ShowSelectedAction))]
    public partial bool IsReadOnly { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanSelect))]
    [NotifyPropertyChangedFor(nameof(ShowUpdateAction))]
    [NotifyPropertyChangedFor(nameof(ShowInstalledCheck))]
    [NotifyPropertyChangedFor(nameof(IsInstalledUpToDate))]
    [NotifyPropertyChangedFor(nameof(ShowInstallAction))]
    [NotifyPropertyChangedFor(nameof(ShowSelectedAction))]
    [NotifyPropertyChangedFor(nameof(ShowQueuedSpinner))]
    public partial bool IsQueuedInActiveJob { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowInstallAction))]
    [NotifyPropertyChangedFor(nameof(ShowSelectedAction))]
    public partial bool IsSelected { get; set; }

    public bool CanSelect => !IsInstalled && !IsReadOnly && !IsQueuedInActiveJob;

    public bool HasUpdate => IsInstalled && !string.IsNullOrWhiteSpace(AvailableUpdateVersion);

    public bool ShowUpdateAction => HasUpdate && !IsReadOnly && !IsQueuedInActiveJob;

    public bool ShowInstalledCheck => IsInstalled && !ShowUpdateAction && !IsQueuedInActiveJob;

    public bool IsInstalledUpToDate => ShowInstalledCheck;

    public bool ShowInstallAction => CanSelect && !IsSelected;

    public bool ShowSelectedAction => CanSelect && IsSelected;

    public bool ShowQueuedSpinner => IsQueuedInActiveJob;

    public string InstalledTooltip => !string.IsNullOrWhiteSpace(InstalledVersion)
        ? $"{Loc.Instance.SoftwareStoreInstalledBadge} {InstalledVersion}"
        : Loc.Instance.SoftwareStoreInstalledBadge;

    public string UpdateTooltip => HasUpdate
        ? (!string.IsNullOrWhiteSpace(InstalledVersion)
            ? $"{InstalledVersion} → {AvailableUpdateVersion}"
            : $"→ {AvailableUpdateVersion}")
        : string.Empty;

    partial void OnIsSelectedChanged(bool value)
    {
        _onSelectionToggled(this);
    }

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Summary));
        OnPropertyChanged(nameof(CardSubtitle));
        OnPropertyChanged(nameof(VersionText));
        OnPropertyChanged(nameof(InstalledTooltip));
        OnPropertyChanged(nameof(UpdateTooltip));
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
        ? $"{WingetId}  {LatestVersion}"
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
    [NotifyPropertyChangedFor(nameof(ShowInstalledCheck))]
    [NotifyPropertyChangedFor(nameof(ShowInstallAction))]
    [NotifyPropertyChangedFor(nameof(ShowSelectedAction))]
    public partial bool IsInstalled { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowInstallAction))]
    [NotifyPropertyChangedFor(nameof(ShowSelectedAction))]
    public partial bool IsSelected { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanToggle))]
    [NotifyPropertyChangedFor(nameof(ShowInstallAction))]
    [NotifyPropertyChangedFor(nameof(ShowSelectedAction))]
    public partial bool IsReadOnly { get; set; }

    public bool CanToggle => !IsInstalled && !IsReadOnly;

    public bool ShowInstalledCheck => IsInstalled;

    public bool ShowInstallAction => CanToggle && !IsSelected;

    public bool ShowSelectedAction => CanToggle && IsSelected;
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

    public bool ShowKindLabel => Kind != TemplateSoftwareOperationKind.Install;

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
    [NotifyPropertyChangedFor(nameof(ShowDetailText))]
    [NotifyPropertyChangedFor(nameof(DisplayDetailText))]
    [NotifyPropertyChangedFor(nameof(IsDetailMono))]
    [NotifyPropertyChangedFor(nameof(IsDetailAccent))]
    [NotifyPropertyChangedFor(nameof(IsDetailDanger))]
    public partial TemplateSoftwareJobItemStatus Status { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowDetailText))]
    [NotifyPropertyChangedFor(nameof(DisplayDetailText))]
    public partial string DetailText { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowDetailText))]
    [NotifyPropertyChangedFor(nameof(DisplayDetailText))]
    public partial string? InstalledVersion { get; set; }

    public bool IsQueued => Status == TemplateSoftwareJobItemStatus.Queued;

    public bool IsActive => Status is TemplateSoftwareJobItemStatus.Downloading or TemplateSoftwareJobItemStatus.Installing;

    public bool IsSucceeded => Status is TemplateSoftwareJobItemStatus.Succeeded or TemplateSoftwareJobItemStatus.AlreadyUpToDate;

    public bool IsFailed => Status == TemplateSoftwareJobItemStatus.Failed;

    public bool IsCanceled => Status == TemplateSoftwareJobItemStatus.Canceled;

    public bool CanRemove => IsQueued;

    public bool CanRetry => IsFailed;

    public string DisplayDetailText => IsSucceeded
        ? (InstalledVersion ?? string.Empty)
        : (IsQueued ? string.Empty : DetailText);

    public bool ShowDetailText => !string.IsNullOrWhiteSpace(DisplayDetailText);

    public bool IsDetailMono => IsSucceeded;

    public bool IsDetailAccent => IsActive;

    public bool IsDetailDanger => IsFailed;

    public void Update(TemplateSoftwareJobItemState state)
    {
        Status = state.Status;
        InstalledVersion = state.InstalledVersion;
        DetailText = !string.IsNullOrWhiteSpace(state.DetailKey)
            ? SandvisorLocalizer.FormatOrFallback(state.DetailKey, state.DetailArgs, state.Detail ?? string.Empty)
            : (state.Detail ?? string.Empty);
    }

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(KindLabel));
    }
}

public sealed partial class TemplateSoftwareModalViewModel : ObservableObject, IDisposable
{
    private const int MaxDockPreviewIcons = 5;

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
    private readonly DelayedSkeletonGate _communitySkeletonGate;
    private readonly DelayedSkeletonGate _inventorySkeletonGate;

    private CancellationTokenSource? _communitySearchCts;
    private CancellationTokenSource? _updateCheckCts;
    private CancellationTokenSource? _jobPollCts;
    private CancellationTokenSource? _detailFetchCts;
    private SoftwareTemplateRecord? _template;
    private SandvisorGlobalSettings? _globalSettings;
    private int _dependentSandboxCount;
    private int _openGeneration;
    private int _detailGeneration;
    private List<TemplateSoftwareOperationRequest>? _pendingRestartOps;
    private bool _pendingRestartAutoSeal;
    private bool _lastBuiltDockSpacer;
    private bool _disposed;

    public TemplateSoftwareModalViewModel(
        ISandvisorBackendClient backend,
        SoftwareCatalogService catalog,
        Func<Task> refreshStateAsync,
        Func<string, Task> openEditorDesktopAsync,
        Func<string, Task<SoftwareTemplateRecord?>> cloneTemplateForEditAsync,
        Func<string, string, Task> sealTemplateAsync,
        ShellUiCallbacks ui,
        Action closeModal)
    {
        ArgumentNullException.ThrowIfNull(ui);

        _backend = backend;
        _catalog = catalog;
        _refreshStateAsync = refreshStateAsync;
        _openEditorDesktopAsync = openEditorDesktopAsync;
        _cloneTemplateForEditAsync = cloneTemplateForEditAsync;
        _sealTemplateAsync = sealTemplateAsync;
        _showToast = ui.ShowToast;
        _showErrorDialog = ui.ShowErrorDialog;
        _closeModal = closeModal;
        _communitySkeletonGate = new DelayedSkeletonGate(NotifyCommunitySkeletonChanged);
        _inventorySkeletonGate = new DelayedSkeletonGate(NotifyInventorySkeletonChanged);

        CategoryTabs =
        [
            new(CuratedSoftwareCatalogDefaults.CategoryIds.All, "SoftwareStore.CatAll", IconKind.LayoutGrid),
            new(CuratedSoftwareCatalogDefaults.CategoryIds.Browser, "SoftwareStore.CatBrowsers", IconKind.Globe),
            new(CuratedSoftwareCatalogDefaults.CategoryIds.Dev, "SoftwareStore.CatDev", IconKind.Code),
            new(CuratedSoftwareCatalogDefaults.CategoryIds.Ai, "SoftwareStore.CatAi", IconKind.Sparkles),
            new(CuratedSoftwareCatalogDefaults.CategoryIds.Office, "SoftwareStore.CatOffice", IconKind.FileText),
            new(CuratedSoftwareCatalogDefaults.CategoryIds.Messaging, "SoftwareStore.CatCommunication", IconKind.MessageSquare),
            new(CuratedSoftwareCatalogDefaults.CategoryIds.Security, "SoftwareStore.CatSecurity", IconKind.Shield),
            new(CuratedSoftwareCatalogDefaults.CategoryIds.Media, "SoftwareStore.CatMedia", IconKind.Film),
            new(CuratedSoftwareCatalogDefaults.CategoryIds.Creative, "SoftwareStore.CatCreative", IconKind.Palette),
            new(CuratedSoftwareCatalogDefaults.CategoryIds.Network, "SoftwareStore.CatNetwork", IconKind.Cloud),
            new(CuratedSoftwareCatalogDefaults.CategoryIds.Util, "SoftwareStore.CatUtilities", IconKind.Wrench),
        ];
        CategoryTabs[0].IsSelected = true;

        _catalog.CatalogUpdated += OnCatalogUpdated;
        _catalog.IconsUpdated += OnCatalogOrIconsUpdated;
        CommunityResults.CollectionChanged += OnCommunityResultsCollectionChanged;
        DetailDrawer.PropertyChanged += OnDetailDrawerPropertyChanged;
        RebuildCatalogCards();
    }

    private bool _suppressCommunityFeedRebuild;

    public event Action? CategorySelectionChanged;

    public event Action? DetailDrawerOpened;

    private void OnCommunityResultsCollectionChanged(object? sender, System.Collections.Specialized.NotifyCollectionChangedEventArgs e)
    {
        if (_suppressCommunityFeedRebuild)
        {
            return;
        }

        NotifyCommunityCollectionChanged();
    }

    private void NotifyCommunityCollectionChanged()
    {
        OnPropertyChanged(nameof(HasCommunityResults));
        OnPropertyChanged(nameof(ShowCommunitySection));
        OnPropertyChanged(nameof(ShowCommunitySearchSkeleton));
        NotifyDirectWingetIdProperties();
        OnPropertyChanged(nameof(ShowStoreEmptyState));
        RebuildStoreFeedRows();
    }

    internal void SetSkeletonTimingsForTesting(TimeSpan showDelay, TimeSpan minHoldDuration)
    {
        _communitySkeletonGate.ShowDelay = showDelay;
        _communitySkeletonGate.MinHoldDuration = minHoldDuration;
        _inventorySkeletonGate.ShowDelay = showDelay;
        _inventorySkeletonGate.MinHoldDuration = minHoldDuration;
        DetailDrawer.SetSkeletonTimingsForTesting(showDelay, minHoldDuration);
    }

    public StoreDetailDrawerViewModel DetailDrawer { get; } = new();

    public bool IsDetailDrawerOpen => DetailDrawer.IsOpen;

    public ObservableCollection<StoreCategoryTabItem> CategoryTabs { get; }

    public ObservableCollection<StoreAppCardViewModel> FilteredCuratedApps { get; } = [];

    public ObservableCollection<StoreFeedRow> StoreFeedRows { get; } = [];

    [ObservableProperty]
    public partial bool IsCompactColumns { get; set; }

    partial void OnIsCompactColumnsChanged(bool value)
    {
        RebuildStoreFeedRows();
    }

    partial void OnModeChanged(TemplateSoftwareModalMode value)
    {
        CloseDetailDrawer();
    }

    partial void OnIsSearchingCommunityChanged(bool value)
    {
        RebuildStoreFeedRows();
    }

    public ObservableCollection<SelectedAppPreviewItem> SelectedPreviewIcons { get; } = [];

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
    [NotifyPropertyChangedFor(nameof(ShowHeaderStatusText))]
    [NotifyPropertyChangedFor(nameof(HeaderStatusText))]
    [NotifyPropertyChangedFor(nameof(CanOpenEditorDesktop))]
    [NotifyPropertyChangedFor(nameof(ShowReturnToQueueButton))]
    [NotifyPropertyChangedFor(nameof(ShowAirGappedTempInternetIndicator))]
    [NotifyPropertyChangedFor(nameof(ShowRdpActiveBanner))]
    [NotifyPropertyChangedFor(nameof(ShowToolbarRefreshInventoryButton))]
    [NotifyPropertyChangedFor(nameof(ShowFinalizeButtonInInventory))]
    [NotifyPropertyChangedFor(nameof(CanRefreshInventoryFromVm))]
    [NotifyPropertyChangedFor(nameof(ShowToolbarRefreshInventoryButton))]
    [NotifyPropertyChangedFor(nameof(ShowSelectionDock))]
    [NotifyPropertyChangedFor(nameof(ShowModalFooter))]
    [NotifyPropertyChangedFor(nameof(ShowReadOnlyFooter))]
    public partial TemplateSoftwareModalMode Mode { get; set; } = TemplateSoftwareModalMode.Store;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsEditable))]
    [NotifyPropertyChangedFor(nameof(CanOpenEditorDesktop))]
    [NotifyPropertyChangedFor(nameof(ShowReadOnlyIndicator))]
    [NotifyPropertyChangedFor(nameof(ShowAirGappedTempInternetIndicator))]
    [NotifyPropertyChangedFor(nameof(ShowAutoSealOption))]
    [NotifyPropertyChangedFor(nameof(CanDirectInstallWingetId))]
    [NotifyPropertyChangedFor(nameof(IsDirectWingetIdSelected))]
    [NotifyPropertyChangedFor(nameof(ShowDirectWingetInstallAction))]
    [NotifyPropertyChangedFor(nameof(ShowDirectWingetSelectedAction))]
    [NotifyPropertyChangedFor(nameof(ShowStoreEmptyState))]
    [NotifyPropertyChangedFor(nameof(ShowFinalizeButtonInInventory))]
    [NotifyPropertyChangedFor(nameof(CanRefreshInventoryFromVm))]
    [NotifyPropertyChangedFor(nameof(ShowToolbarRefreshInventoryButton))]
    [NotifyPropertyChangedFor(nameof(ShowSelectionDock))]
    [NotifyPropertyChangedFor(nameof(ShowModalFooter))]
    [NotifyPropertyChangedFor(nameof(ShowReadOnlyFooter))]
    public partial bool IsReadOnlyTemplate { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowRdpActiveBanner))]
    [NotifyPropertyChangedFor(nameof(ShowToolbarRefreshInventoryButton))]
    [NotifyPropertyChangedFor(nameof(ShowFinalizeButtonInInventory))]
    [NotifyPropertyChangedFor(nameof(ShowModalFooter))]
    [NotifyPropertyChangedFor(nameof(CanRefreshInventoryFromVm))]
    [NotifyPropertyChangedFor(nameof(IsDotBlue))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    public partial bool IsMaintenanceOpen { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowRdpActiveBanner))]
    [NotifyPropertyChangedFor(nameof(ShowToolbarRefreshInventoryButton))]
    public partial bool IsEditorDesktopOpen { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsDotBlue))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    [NotifyPropertyChangedFor(nameof(ShowFinalizeButtonInInventory))]
    [NotifyPropertyChangedFor(nameof(ShowModalFooter))]
    public partial bool IsDraftTemplate { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsDotBlue))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    [NotifyPropertyChangedFor(nameof(StorePrimaryActionText))]
    [NotifyPropertyChangedFor(nameof(ShowAutoSealOption))]
    [NotifyPropertyChangedFor(nameof(ShowReturnToQueueButton))]
    [NotifyPropertyChangedFor(nameof(CanOpenEditorDesktop))]
    [NotifyPropertyChangedFor(nameof(ShowAirGappedTempInternetIndicator))]
    [NotifyPropertyChangedFor(nameof(CanRefreshInventoryFromVm))]
    [NotifyPropertyChangedFor(nameof(ShowToolbarRefreshInventoryButton))]
    [NotifyPropertyChangedFor(nameof(ShowFinalizeButtonInInventory))]
    [NotifyPropertyChangedFor(nameof(ShowModalFooter))]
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
    [NotifyPropertyChangedFor(nameof(IsDirectWingetIdSelected))]
    [NotifyPropertyChangedFor(nameof(ShowDirectWingetInstallAction))]
    [NotifyPropertyChangedFor(nameof(ShowDirectWingetSelectedAction))]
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
    [NotifyPropertyChangedFor(nameof(CanRefreshInventoryFromVm))]
    [NotifyPropertyChangedFor(nameof(ShowToolbarRefreshInventoryButton))]
    public partial bool IsRefreshingInventory { get; set; }

    [ObservableProperty]
    public partial bool IsBuiltInSectionExpanded { get; set; }

    [ObservableProperty]
    public partial bool IsQueueLogExpanded { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowAirGappedRestartBanner))]
    [NotifyPropertyChangedFor(nameof(ShowRdpActiveBanner))]
    [NotifyPropertyChangedFor(nameof(ShowToolbarRefreshInventoryButton))]
    [NotifyPropertyChangedFor(nameof(ShowAirGappedTempInternetIndicator))]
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
    [NotifyPropertyChangedFor(nameof(ShowFinalizeButtonInInventory))]
    [NotifyPropertyChangedFor(nameof(ShowModalFooter))]
    public partial bool IsFinishedAutoSealed { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowAllUpToDateNotice))]
    public partial bool HasCheckedAllUpToDate { get; set; }

    public bool IsStoreMode => Mode == TemplateSoftwareModalMode.Store;

    public bool IsInventoryMode => Mode == TemplateSoftwareModalMode.Inventory;

    public bool IsQueueMode => Mode == TemplateSoftwareModalMode.Queue;

    public bool IsFinishedMode => Mode == TemplateSoftwareModalMode.Finished;

    public bool IsBrowsingMode => IsStoreMode || IsInventoryMode;

    public bool ShowHeaderSegTrack => IsBrowsingMode;

    public bool ShowHeaderStatusText => IsQueueMode;

    public string HeaderStatusText => IsQueueMode
        ? Loc.Instance.SoftwareStoreHeaderInstalling
        : string.Empty;

    public bool IsEditable => !IsReadOnlyTemplate;

    public bool CanOpenEditorDesktop =>
        !IsReadOnlyTemplate
        && !IsOpeningDesktop
        && !ShowReturnToQueueButton
        && !(IsFinishedMode && IsFinishedAutoSealed);

    public bool ShowReadOnlyIndicator => IsReadOnlyTemplate;

    public string ReadOnlyCompactLabel => Loc.FormatApp("SoftwareStore.ReadOnlyCompactFormat", _dependentSandboxCount);

    public string ReadOnlyBannerText => Loc.FormatApp("SoftwareStore.ReadOnlyBannerFormat", _dependentSandboxCount);

    public bool ShowAirGappedRestartBanner => ShowAirGappedRestartConfirm && !IsReadOnlyTemplate;

    public bool ShowAirGappedTempInternetIndicator =>
        !IsReadOnlyTemplate
        && !ShowAirGappedRestartConfirm
        && IsBrowsingMode
        && !IsJobActiveForCurrentTemplate
        && _globalSettings?.TemplateNetworkMode == NetworkIsolationMode.AirGapped;

    public string? CurrentTemplateId => _template?.Id;

    public bool ShowRdpActiveBanner => IsEditorDesktopOpen && IsMaintenanceOpen && !IsReadOnlyTemplate && !ShowAirGappedRestartConfirm && IsBrowsingMode;

    public bool IsDotBlue => IsJobActiveForCurrentTemplate || IsMaintenanceOpen;

    public bool IsDotWarn => !IsDotBlue && IsDraftTemplate;

    public bool IsDotOn => !IsDotBlue && !IsDotWarn;

    public bool HasSearchQuery => !string.IsNullOrWhiteSpace(SearchQuery);

    public bool HasCommunityResults => CommunityResults.Count > 0;

    public bool ShowCommunitySection => IsSearchingCommunity || CommunityResults.Count > 0 || ShowCommunitySearchSkeleton;

    public bool ShowCommunitySearchSkeleton => _communitySkeletonGate.IsSkeletonVisible && CommunityResults.Count == 0;

    public bool CanDirectInstallWingetId
    {
        get
        {
            if (IsReadOnlyTemplate || !WingetIdValidator.TryNormalize(SearchQuery, out string normalized))
            {
                return false;
            }

            if (IsAlreadyInstalled(normalized))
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

            for (int i = 0; i < CommunityResults.Count; i++)
            {
                if (string.Equals(CommunityResults[i].WingetId, normalized, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }

            return true;
        }
    }

    public bool IsDirectWingetIdSelected =>
        WingetIdValidator.TryNormalize(SearchQuery, out string normalized)
        && _selectedPendingOps.ContainsKey(normalized);

    public bool ShowDirectWingetInstallAction => CanDirectInstallWingetId && !IsDirectWingetIdSelected;

    public bool ShowDirectWingetSelectedAction => CanDirectInstallWingetId && IsDirectWingetIdSelected;

    public string DirectWingetIdText => SearchQuery.Trim();

    public bool ShowStoreEmptyState =>
        FilteredCuratedApps.Count == 0
        && !IsSearchingCommunity
        && !_communitySkeletonGate.IsPending
        && !ShowCommunitySearchSkeleton
        && CommunityResults.Count == 0
        && !CanDirectInstallWingetId;

    public bool HasSelection => _selectedPendingOps.Count > 0;

    public bool ShowSelectionDock => IsStoreMode && IsEditable && HasSelection;

    public bool HasSelectedOverflow => _selectedPendingOps.Count > MaxDockPreviewIcons;

    public string SelectedOverflowText => HasSelectedOverflow
        ? $"+{(_selectedPendingOps.Count - MaxDockPreviewIcons).ToString(CultureInfo.InvariantCulture)}"
        : string.Empty;

    public string SelectedAppsTooltip => _selectedPendingOps.Count > 0
        ? string.Join(", ", _selectedPendingOps.Values.Select(static op => op.DisplayName))
        : string.Empty;

    public string StorePrimaryActionText => IsJobActiveForCurrentTemplate
        ? Loc.FormatApp("SoftwareStore.AddToQueueFormat", _selectedPendingOps.Count)
        : Loc.FormatApp("SoftwareStore.InstallSelectedFormat", _selectedPendingOps.Count);

    public bool ShowAutoSealOption => IsEditable && !IsJobActiveForCurrentTemplate;

    public bool ShowReturnToQueueButton => IsJobActiveForCurrentTemplate && IsBrowsingMode;

    public int InstalledUserAppCount => CountUserInstalledApps();

    public bool HasInstalledUserApps => InstalledUserAppCount > 0;

    public string InstalledUserAppCountText => InstalledUserAppCount.ToString(CultureInfo.InvariantCulture);

    public bool IsInventoryFilterAll => InventoryFilter == InventorySourceFilter.All;

    public bool IsInventoryFilterStore => InventoryFilter == InventorySourceFilter.Store;

    public bool IsInventoryFilterManual => InventoryFilter == InventorySourceFilter.Manual;

    public bool HasFilteredInventoryApps => FilteredInventoryApps.Count > 0;

    public bool IsInventoryRefreshPending => _inventorySkeletonGate.IsPending;

    public bool ShowInventorySkeleton => _inventorySkeletonGate.IsSkeletonVisible && FilteredInventoryApps.Count == 0;

    public bool ShowInventoryAppsList => HasFilteredInventoryApps && !ShowInventorySkeleton;

    public bool ShowInventoryEmptyState => FilteredInventoryApps.Count == 0 && !IsInventoryRefreshPending;

    public bool HasBuiltInApps => BuiltInInventoryApps.Count > 0;

    public string BuiltInDisclosureLabel => Loc.FormatApp("SoftwareStore.BuiltInAppsFormat", BuiltInInventoryApps.Count);

    public int UpdatableAppCount => CountUpdatableApps();

    public bool HasUpdatableApps => UpdatableAppCount > 0 && IsEditable;

    public bool ShowAllUpToDateNotice => HasCheckedAllUpToDate && !HasUpdatableApps && !IsCheckingUpdates;

    public string UpdateAllButtonText => Loc.FormatApp("SoftwareStore.UpdateAllFormat", UpdatableAppCount);

    public bool CanRefreshInventoryFromVm => IsMaintenanceOpen && !IsReadOnlyTemplate && !IsJobActiveForCurrentTemplate && !IsRefreshingInventory;

    public bool ShowToolbarRefreshInventoryButton => CanRefreshInventoryFromVm && !ShowRdpActiveBanner;

    public bool ShowFinalizeButtonInInventory =>
        IsEditable
        && (IsDraftTemplate || IsMaintenanceOpen)
        && !IsJobActiveForCurrentTemplate
        && !(IsFinishedMode && IsFinishedAutoSealed);

    public bool ShowReadOnlyFooter => IsBrowsingMode && IsReadOnlyTemplate;

    public bool ShowModalFooter =>
        IsQueueMode
        || IsFinishedMode
        || ShowReadOnlyFooter
        || (IsInventoryMode && ShowFinalizeButtonInInventory);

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
        bool showCompletedJobSummary = false,
        bool isEditorDesktopOpen = false)
    {
        ArgumentNullException.ThrowIfNull(template);

        _openGeneration++;
        StopJobPolling();
        CancelCommunitySearch();
        CancelUpdateCheck();
        CloseDetailDrawer();
        _inventorySkeletonGate.Reset();

        _template = template;
        _globalSettings = settings;
        _dependentSandboxCount = dependentSandboxCount;
        _pendingRestartOps = null;
        _availableUpdatesByWingetId.Clear();
        QueueItems.Clear();
        FailedSummaryItems.Clear();
        SelectedPreviewIcons.Clear();
        QueueLogText = string.Empty;
        QueueProgressPercent = 0;
        QueueProgressSummaryText = string.Empty;
        IsCheckingUpdates = false;
        IsRefreshingInventory = false;
        IsSearchingCommunity = false;

        TemplateName = template.Name;
        IsReadOnlyTemplate = dependentSandboxCount > 0;
        IsMaintenanceOpen = isMaintenanceOpen;
        IsEditorDesktopOpen = isMaintenanceOpen && isEditorDesktopOpen;
        IsDraftTemplate = !template.IsSealedReadOnly;
        ShowAirGappedRestartConfirm = false;
        SearchQuery = string.Empty;
        CommunityResults.Clear();
        _selectedPendingOps.Clear();
        AutoSealAfterInstall = template.IsSealedReadOnly && !isMaintenanceOpen;
        IsQueueLogExpanded = false;
        IsBuiltInSectionExpanded = false;
        HasCheckedAllUpToDate = false;
        IsFinishedAutoSealed = false;

        _catalog.EnsureTemplateIconsLoaded(template);
        _catalog.EnsureAllStoreIconsDownloaded(GetSelectedCategoryId());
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
        SyncDetailDrawerState();
    }

    public void SyncFromState(
        SandvisorStateDocument state,
        IReadOnlyList<RunningSandboxInfo> runningSandboxes,
        TemplateSoftwareJobState? latestJob,
        bool? isEditorDesktopOpen = null)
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

        (int depCount, bool maintOpen) = ResolveTemplateRuntimeUsage(state, runningSandboxes, updated.Id);

        bool inventoryChanged = updated.SoftwareInventoryScannedAtUtc != _template.SoftwareInventoryScannedAtUtc
            || (updated.SoftwareInventory?.Count ?? 0) != (_template.SoftwareInventory?.Count ?? 0);

        bool nextReadOnly = depCount > 0;
        bool readOnlyChanged = IsReadOnlyTemplate != nextReadOnly;
        _template = updated;
        _dependentSandboxCount = depCount;
        TemplateName = updated.Name;
        IsReadOnlyTemplate = nextReadOnly;
        IsMaintenanceOpen = maintOpen;
        IsEditorDesktopOpen = maintOpen && (isEditorDesktopOpen ?? IsEditorDesktopOpen);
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
            RefreshInstalledMarkersOnCommunityAndPendingOps();
            RebuildInventoryLists();
            SyncCatalogUpdateMarkers();
            if (HasCheckedAllUpToDate)
            {
                HasCheckedAllUpToDate = _availableUpdatesByWingetId.Count == 0;
            }
        }

        if (latestJob is not null
            && string.Equals(latestJob.TemplateId, updated.Id, StringComparison.OrdinalIgnoreCase))
        {
            ApplyJobState(latestJob, switchToQueueIfRunning: false);
        }
        else if (IsJobActiveForCurrentTemplate)
        {
            IsJobActiveForCurrentTemplate = false;
            StopJobPolling();
            ClearQueuedMarkersOnCatalogCards();
        }

        NotifyAllComputedProperties();
        if (readOnlyChanged || inventoryChanged)
        {
            SyncDirectWingetFeedRow();
        }

        SyncDetailDrawerState();
    }

    public void UpdateEditorDesktopOpen(string templateId, bool isEditorDesktopOpen)
    {
        if (_template is null
            || !string.Equals(_template.Id, templateId, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        if (isEditorDesktopOpen && !IsMaintenanceOpen)
        {
            IsMaintenanceOpen = true;
        }

        IsEditorDesktopOpen = isEditorDesktopOpen;
        OnPropertyChanged(nameof(ShowRdpActiveBanner));
        OnPropertyChanged(nameof(ShowToolbarRefreshInventoryButton));
    }

    public void RefreshLocalizedText()
    {
        for (int i = 0; i < CategoryTabs.Count; i++)
        {
            CategoryTabs[i].RefreshLocalizedText();
        }

        for (int i = 0; i < _allCuratedCards.Count; i++)
        {
            _allCuratedCards[i].RefreshLocalizedText();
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

        DetailDrawer.RefreshLocalizedText();
        NotifyAllComputedProperties();
        SyncDetailDrawerState();
    }

    public void OnModalClosed()
    {
        _openGeneration++;
        StopJobPolling();
        CancelCommunitySearch();
        CancelUpdateCheck();
        CloseDetailDrawer();
        _inventorySkeletonGate.Reset();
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
        DetailDrawer.PropertyChanged -= OnDetailDrawerPropertyChanged;
        StopJobPolling();
        CancelCommunitySearch();
        CancelUpdateCheck();
        CancelDetailFetch();
        _communitySkeletonGate.Dispose();
        _inventorySkeletonGate.Dispose();
        DetailDrawer.Dispose();
    }

    [RelayCommand]
    private void SelectStoreTab()
    {
        Mode = TemplateSoftwareModalMode.Store;
        NotifyAllComputedProperties();
        SyncDetailDrawerState();
    }

    [RelayCommand]
    private void SelectInventoryTab()
    {
        Mode = TemplateSoftwareModalMode.Inventory;
        NotifyAllComputedProperties();
        SyncDetailDrawerState();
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
        _catalog.EnsureAllStoreIconsDownloaded(tab.CategoryId);
        CategorySelectionChanged?.Invoke();
    }

    [RelayCommand]
    private void OpenCuratedCardDetail(StoreAppCardViewModel? card)
    {
        if (card is null)
        {
            return;
        }

        OpenDetailDrawerInternal(
            wingetId: card.WingetId,
            displayName: card.DisplayName,
            publisher: card.Publisher,
            versionDisplay: card.HasUpdate
                ? (!string.IsNullOrWhiteSpace(card.InstalledVersion)
                    ? $"{card.InstalledVersion} → {card.AvailableUpdateVersion}"
                    : card.AvailableUpdateVersion)
                : card.VersionText,
            manifestVersion: card.AvailableUpdateVersion ?? card.InstalledVersion ?? card.Entry.LatestVersion,
            iconBitmap: card.IconBitmap,
            needsLightBackdrop: card.NeedsLightBackdrop,
            curatedEntry: card.Entry,
            isManualApp: false,
            isBuiltInApp: false);
    }

    [RelayCommand]
    private void OpenCommunityPackageDetail(CommunityPackageItemViewModel? item)
    {
        if (item is null)
        {
            return;
        }

        TemplateSoftwareEntry? installed = FindInstalledEntry(item.WingetId);
        string? ver = !string.IsNullOrWhiteSpace(installed?.Version) ? installed.Version : item.LatestVersion;
        OpenDetailDrawerInternal(
            wingetId: item.WingetId,
            displayName: item.DisplayName,
            publisher: item.Publisher,
            versionDisplay: ver,
            manifestVersion: ver,
            iconBitmap: item.IconBitmap,
            needsLightBackdrop: item.NeedsLightBackdrop,
            curatedEntry: _catalog.FindCatalogEntry(item.WingetId),
            isManualApp: false,
            isBuiltInApp: false);
    }

    [RelayCommand]
    private void OpenInventoryItemDetail(InventoryAppItemViewModel? item)
    {
        if (item is null)
        {
            return;
        }

        string? ver = item.HasUpdate && !string.IsNullOrWhiteSpace(item.Entry.Version)
            ? $"{item.Entry.Version} → {item.AvailableUpdateVersion}"
            : (string.IsNullOrWhiteSpace(item.Entry.Version) ? null : item.Entry.Version);
        OpenDetailDrawerInternal(
            wingetId: item.WingetId,
            displayName: item.DisplayName,
            publisher: item.Entry.Publisher,
            versionDisplay: ver,
            manifestVersion: item.AvailableUpdateVersion ?? item.Entry.Version,
            iconBitmap: item.IconBitmap,
            needsLightBackdrop: item.NeedsLightBackdrop,
            curatedEntry: _catalog.FindCatalogEntry(item.WingetId),
            isManualApp: item.IsManual,
            isBuiltInApp: item.IsSystemBuiltIn);
    }

    [RelayCommand]
    private void CloseDetailDrawer()
    {
        CancelDetailFetch();
        if (!DetailDrawer.IsOpen)
        {
            return;
        }

        DetailDrawer.Close();
        OnPropertyChanged(nameof(IsDetailDrawerOpen));
    }

    [RelayCommand]
    private void ToggleDetailInstallSelection()
    {
        if (!DetailDrawer.IsOpen
            || IsReadOnlyTemplate
            || DetailDrawer.IsManualApp
            || DetailDrawer.IsBuiltInApp
            || string.IsNullOrWhiteSpace(DetailDrawer.WingetId))
        {
            return;
        }

        string wingetId = DetailDrawer.WingetId;
        StoreAppCardViewModel? card = FindCuratedCard(wingetId);
        if (card is not null)
        {
            ToggleStoreCardSelection(card);
            SyncDetailDrawerState();
            return;
        }

        for (int i = 0; i < CommunityResults.Count; i++)
        {
            if (string.Equals(CommunityResults[i].WingetId, wingetId, StringComparison.OrdinalIgnoreCase))
            {
                ToggleCommunityPackage(CommunityResults[i]);
                SyncDetailDrawerState();
                return;
            }
        }

        if (IsAlreadyInstalled(wingetId))
        {
            return;
        }

        if (!_selectedPendingOps.Remove(wingetId))
        {
            _selectedPendingOps[wingetId] = new TemplateSoftwareOperationRequest(
                WingetId: wingetId,
                DisplayName: DetailDrawer.DisplayName,
                Kind: TemplateSoftwareOperationKind.Install);
        }

        RebuildSelectedPreviewIcons();
        NotifySelectionProperties();
        NotifyDirectWingetIdProperties();
        SyncDetailDrawerState();
    }

    [RelayCommand]
    private async Task UpdateDetailPackageAsync()
    {
        if (!DetailDrawer.IsOpen
            || !DetailDrawer.ShowUpdateAction
            || string.IsNullOrWhiteSpace(DetailDrawer.WingetId))
        {
            return;
        }

        string wingetId = DetailDrawer.WingetId;
        SoftwareCatalogEntry? curated = _catalog.FindCatalogEntry(wingetId);
        var op = new TemplateSoftwareOperationRequest(
            WingetId: wingetId,
            DisplayName: DetailDrawer.DisplayName,
            Kind: TemplateSoftwareOperationKind.Upgrade,
            IconKey: curated?.IconKey,
            Category: curated?.Category);
        await SubmitOrAppendOperationsAsync([op]);
    }

    [RelayCommand]
    private async Task UninstallDetailPackageAsync()
    {
        if (!DetailDrawer.IsOpen
            || !DetailDrawer.ShowUninstallAction
            || string.IsNullOrWhiteSpace(DetailDrawer.WingetId))
        {
            return;
        }

        string wingetId = DetailDrawer.WingetId;
        TemplateSoftwareEntry? installed = FindInstalledEntry(wingetId);
        var op = new TemplateSoftwareOperationRequest(
            WingetId: wingetId,
            DisplayName: DetailDrawer.DisplayName,
            Kind: TemplateSoftwareOperationKind.Uninstall,
            IconKey: installed?.IconKey);
        await SubmitOrAppendOperationsAsync([op]);
    }

    [RelayCommand]
    private void OpenExternalUrl(string? rawUrl)
    {
        string? safeUrl = StoreDetailDrawerViewModel.FilterSafeHttpUrl(rawUrl);
        if (safeUrl is null)
        {
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo(safeUrl) { UseShellExecute = true });
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            AppDiagnostics.Debug("SoftwareStore", $"Failed to launch browser URL '{safeUrl}': {ex.Message}");
        }
    }

    [RelayCommand]
    private void ClearSearch()
    {
        SearchQuery = string.Empty;
    }

    [RelayCommand]
    private void ToggleStoreCardSelection(StoreAppCardViewModel? card)
    {
        if (card is null || !card.CanSelect)
        {
            return;
        }

        card.IsSelected = !card.IsSelected;
    }

    [RelayCommand]
    private async Task UpdateCuratedAppAsync(StoreAppCardViewModel? card)
    {
        if (card is null || !card.ShowUpdateAction)
        {
            return;
        }

        var op = new TemplateSoftwareOperationRequest(
            WingetId: card.WingetId,
            DisplayName: card.DisplayName,
            Kind: TemplateSoftwareOperationKind.Upgrade,
            IconKey: card.IconKey,
            Category: card.Category);
        await SubmitOrAppendOperationsAsync([op]);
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

        RebuildSelectedPreviewIcons();
        NotifySelectionProperties();
        NotifyDirectWingetIdProperties();
        OnPropertyChanged(nameof(ShowStoreEmptyState));
        SyncDetailDrawerState();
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

        RebuildSelectedPreviewIcons();
        NotifySelectionProperties();
        NotifyDirectWingetIdProperties();
        SyncDetailDrawerState();
    }

    [RelayCommand]
    private void ToggleDirectWingetId()
    {
        if (!CanDirectInstallWingetId || !WingetIdValidator.TryNormalize(SearchQuery, out string normalized))
        {
            return;
        }

        bool nowSelected;
        if (_selectedPendingOps.Remove(normalized))
        {
            nowSelected = false;
        }
        else
        {
            _selectedPendingOps[normalized] = new TemplateSoftwareOperationRequest(
                WingetId: normalized,
                DisplayName: normalized,
                Kind: TemplateSoftwareOperationKind.Install);
            nowSelected = true;
        }

        for (int i = 0; i < CommunityResults.Count; i++)
        {
            if (string.Equals(CommunityResults[i].WingetId, normalized, StringComparison.OrdinalIgnoreCase))
            {
                CommunityResults[i].IsSelected = nowSelected;
            }
        }

        RebuildSelectedPreviewIcons();
        NotifySelectionProperties();
        NotifyDirectWingetIdProperties();
        OnPropertyChanged(nameof(ShowStoreEmptyState));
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
            HasCheckedAllUpToDate = true;
            NotifyInventoryProperties();
            return;
        }

        CancelUpdateCheck();
        var cts = new CancellationTokenSource();
        _updateCheckCts = cts;
        IsCheckingUpdates = true;
        OnPropertyChanged(nameof(ShowAllUpToDateNotice));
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

            SyncCatalogUpdateMarkers();
            HasCheckedAllUpToDate = updatesFound == 0;
            NotifyInventoryProperties();
            SyncDetailDrawerState();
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
                OnPropertyChanged(nameof(ShowAllUpToDateNotice));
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
        if (!HasUpdatableApps || _template?.SoftwareInventory is not { Count: > 0 } inventory)
        {
            return;
        }

        var ops = new List<TemplateSoftwareOperationRequest>();
        for (int i = 0; i < inventory.Count; i++)
        {
            TemplateSoftwareEntry entry = inventory[i];
            if (string.Equals(entry.Category, "builtin", StringComparison.OrdinalIgnoreCase)
                || string.IsNullOrWhiteSpace(entry.WingetId))
            {
                continue;
            }

            if (_availableUpdatesByWingetId.TryGetValue(entry.WingetId, out string? latest)
                && WingetVersionComparer.IsUpdateAvailable(entry.Version, latest))
            {
                ops.Add(new TemplateSoftwareOperationRequest(
                    WingetId: entry.WingetId,
                    DisplayName: entry.DisplayName,
                    Kind: TemplateSoftwareOperationKind.Upgrade,
                    IconKey: entry.IconKey));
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
        long skeletonToken = FilteredInventoryApps.Count == 0 ? _inventorySkeletonGate.BeginLoad() : 0;
        bool completed = false;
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
            completed = true;
        }
        finally
        {
            if (skeletonToken > 0)
            {
                _inventorySkeletonGate.EndLoad(skeletonToken, allowMinHold: completed);
            }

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
        SyncDetailDrawerState();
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

    internal void SetAvailableUpdateForTesting(string wingetId, string latestVersion)
    {
        _availableUpdatesByWingetId[wingetId] = latestVersion;
        for (int i = 0; i < FilteredInventoryApps.Count; i++)
        {
            if (string.Equals(FilteredInventoryApps[i].WingetId, wingetId, StringComparison.OrdinalIgnoreCase))
            {
                FilteredInventoryApps[i].AvailableUpdateVersion = latestVersion;
            }
        }

        SyncCatalogUpdateMarkers();
        HasCheckedAllUpToDate = false;
        NotifyInventoryProperties();
        SyncDetailDrawerState();
    }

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
            else
            {
                FinishedSubtitle = FormatFinishedSummary(succeeded, alreadyUpToDate, failed, job.AutoSealed);
            }

            if (Mode == TemplateSoftwareModalMode.Queue || switchToQueueIfRunning)
            {
                Mode = TemplateSoftwareModalMode.Finished;
            }
        }

        NotifyAllComputedProperties();
        SyncDetailDrawerState();
    }

    internal static string FormatFinishedSummary(int succeeded, int alreadyUpToDate, int failed, bool autoSealed)
    {
        var parts = new List<string>(4);
        if (succeeded > 0)
        {
            parts.Add(Loc.FormatApp("SoftwareStore.FinishedSucceededPartFormat", succeeded));
        }

        if (alreadyUpToDate > 0)
        {
            parts.Add(Loc.FormatApp("SoftwareStore.FinishedUpToDatePartFormat", alreadyUpToDate));
        }

        if (failed > 0)
        {
            parts.Add(Loc.FormatApp("SoftwareStore.FinishedFailedPartFormat", failed));
        }

        string separator = Loc.GetApp("SoftwareStore.FinishedPartSeparator");
        string counts = string.Join(separator, parts);
        if (autoSealed)
        {
            return string.IsNullOrEmpty(counts)
                ? Loc.GetApp("SoftwareStore.FinishedSealedSuffix")
                : Loc.FormatApp("SoftwareStore.FinishedSealedWithCountsFormat", counts);
        }

        return counts;
    }

    private void RebuildCatalogCards()
    {
        SoftwareCatalogManifest manifest = _catalog.CurrentManifest;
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
        SyncCatalogUpdateMarkers();
        RefreshQueuedMarkersFromQueueItems();
        UpdateCategoryCounts();
        ApplyStoreFilters();
        RebuildSelectedPreviewIcons();
        SyncDetailDrawerState();
    }

    private void UpdateCategoryCounts()
    {
        var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < _allCuratedCards.Count; i++)
        {
            string cat = _allCuratedCards[i].Category;
            counts[cat] = counts.TryGetValue(cat, out int existing) ? existing + 1 : 1;
        }

        for (int i = 0; i < CategoryTabs.Count; i++)
        {
            StoreCategoryTabItem tab = CategoryTabs[i];
            tab.ItemCount = string.Equals(tab.CategoryId, CuratedSoftwareCatalogDefaults.CategoryIds.All, StringComparison.OrdinalIgnoreCase)
                ? _allCuratedCards.Count
                : (counts.TryGetValue(tab.CategoryId, out int c) ? c : 0);
        }
    }

    private string GetSelectedCategoryId()
    {
        for (int i = 0; i < CategoryTabs.Count; i++)
        {
            if (CategoryTabs[i].IsSelected)
            {
                return CategoryTabs[i].CategoryId;
            }
        }

        return CuratedSoftwareCatalogDefaults.CategoryIds.All;
    }

    private void SyncCatalogUpdateMarkers()
    {
        for (int i = 0; i < _allCuratedCards.Count; i++)
        {
            StoreAppCardViewModel card = _allCuratedCards[i];
            if (card.IsInstalled
                && _availableUpdatesByWingetId.TryGetValue(card.WingetId, out string? latest)
                && WingetVersionComparer.IsUpdateAvailable(card.InstalledVersion, latest))
            {
                card.AvailableUpdateVersion = latest;
            }
            else
            {
                card.AvailableUpdateVersion = null;
            }
        }
    }

    private void RefreshQueuedMarkersFromQueueItems()
    {
        if (!IsJobActiveForCurrentTemplate || QueueItems.Count == 0)
        {
            ClearQueuedMarkersOnCatalogCards();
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

        ApplyQueuedMarkers(activeIds);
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

    private void RefreshInstalledMarkersOnCommunityAndPendingOps()
    {
        bool pendingChanged = false;
        for (int i = 0; i < CommunityResults.Count; i++)
        {
            CommunityPackageItemViewModel item = CommunityResults[i];
            bool installed = IsAlreadyInstalled(item.WingetId);
            item.IsInstalled = installed;
            IImage? pkgIcon = ResolveCommunityPackageIcon(item.WingetId, out bool lightPlate);
            item.IconBitmap = pkgIcon;
            item.NeedsLightBackdrop = lightPlate;
            if (installed && item.IsSelected)
            {
                item.IsSelected = false;
                if (_selectedPendingOps.Remove(item.WingetId))
                {
                    pendingChanged = true;
                }
            }
        }

        List<string>? toPrune = null;
        foreach (string id in _selectedPendingOps.Keys)
        {
            if (IsAlreadyInstalled(id))
            {
                toPrune ??= [];
                toPrune.Add(id);
            }
        }

        if (toPrune is not null)
        {
            for (int i = 0; i < toPrune.Count; i++)
            {
                _selectedPendingOps.Remove(toPrune[i]);
            }

            pendingChanged = true;
        }

        if (pendingChanged)
        {
            RebuildSelectedPreviewIcons();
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

        ApplyQueuedMarkers(activeIds);
    }

    private void ApplyQueuedMarkers(HashSet<string> activeIds)
    {
        bool pendingChanged = false;
        for (int i = 0; i < _allCuratedCards.Count; i++)
        {
            StoreAppCardViewModel card = _allCuratedCards[i];
            bool isQueued = activeIds.Contains(card.WingetId);
            card.IsQueuedInActiveJob = isQueued;
            if (isQueued && card.IsSelected)
            {
                card.IsSelected = false;
                if (_selectedPendingOps.Remove(card.WingetId))
                {
                    pendingChanged = true;
                }
            }
        }

        if (activeIds.Count > 0)
        {
            for (int i = 0; i < CommunityResults.Count; i++)
            {
                CommunityPackageItemViewModel item = CommunityResults[i];
                if (activeIds.Contains(item.WingetId) && item.IsSelected)
                {
                    item.IsSelected = false;
                    if (_selectedPendingOps.Remove(item.WingetId))
                    {
                        pendingChanged = true;
                    }
                }
            }

            foreach (string activeId in activeIds)
            {
                if (_selectedPendingOps.Remove(activeId))
                {
                    pendingChanged = true;
                }
            }
        }

        if (pendingChanged)
        {
            RebuildSelectedPreviewIcons();
            NotifySelectionProperties();
            NotifyDirectWingetIdProperties();
        }
    }

    private void ClearQueuedMarkersOnCatalogCards()
    {
        for (int i = 0; i < _allCuratedCards.Count; i++)
        {
            _allCuratedCards[i].IsQueuedInActiveJob = false;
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
        RebuildStoreFeedRows();
    }

    private void RebuildStoreFeedRows()
    {
        StoreFeedRows.Clear();
        bool singleColumn = IsCompactColumns;
        if (singleColumn)
        {
            for (int i = 0; i < FilteredCuratedApps.Count; i++)
            {
                StoreFeedRows.Add(new StoreAppPairRow(FilteredCuratedApps[i], right: null, isSingleColumn: true));
            }
        }
        else
        {
            for (int i = 0; i < FilteredCuratedApps.Count; i += 2)
            {
                StoreAppCardViewModel left = FilteredCuratedApps[i];
                StoreAppCardViewModel? right = i + 1 < FilteredCuratedApps.Count ? FilteredCuratedApps[i + 1] : null;
                StoreFeedRows.Add(new StoreAppPairRow(left, right, isSingleColumn: false));
            }
        }

        if (CanDirectInstallWingetId)
        {
            StoreFeedRows.Add(new StoreDirectWingetRow(this));
        }

        if (ShowCommunitySection)
        {
            StoreFeedRows.Add(new StoreCommunityHeaderRow(this));
            for (int i = 0; i < CommunityResults.Count; i++)
            {
                StoreFeedRows.Add(new StoreCommunityPackageRow(CommunityResults[i]));
            }
        }

        _lastBuiltDockSpacer = ShowSelectionDock;
        if (_lastBuiltDockSpacer && StoreFeedRows.Count > 0)
        {
            StoreFeedRows.Add(new StoreDockSpacerRow());
        }
    }

    private void SyncStoreDockSpacerRow()
    {
        bool wantSpacer = ShowSelectionDock && StoreFeedRows.Count > 0;
        bool hasTrailingSpacer = StoreFeedRows.Count > 0 && StoreFeedRows[^1] is StoreDockSpacerRow;
        if (wantSpacer && !hasTrailingSpacer)
        {
            StoreFeedRows.Add(new StoreDockSpacerRow());
        }
        else if (!wantSpacer && hasTrailingSpacer)
        {
            StoreFeedRows.RemoveAt(StoreFeedRows.Count - 1);
        }

        _lastBuiltDockSpacer = ShowSelectionDock;
    }

    private void SyncDirectWingetFeedRow()
    {
        bool hasDirectRow = false;
        for (int i = 0; i < StoreFeedRows.Count; i++)
        {
            if (StoreFeedRows[i] is StoreDirectWingetRow)
            {
                hasDirectRow = true;
                break;
            }
        }

        if (hasDirectRow != CanDirectInstallWingetId)
        {
            RebuildStoreFeedRows();
        }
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

    private void RebuildSelectedPreviewIcons()
    {
        SelectedPreviewIcons.Clear();
        int count = 0;
        foreach (TemplateSoftwareOperationRequest op in _selectedPendingOps.Values)
        {
            if (count >= MaxDockPreviewIcons)
            {
                break;
            }

            (IImage? bmp, bool needsLight) = ResolveSelectedOpIcon(op);
            SelectedPreviewIcons.Add(new SelectedAppPreviewItem(op.WingetId, op.DisplayName, bmp, needsLight));
            count++;
        }
    }

    private (IImage? IconBitmap, bool NeedsLightBackdrop) ResolveSelectedOpIcon(TemplateSoftwareOperationRequest op)
    {
        StoreAppCardViewModel? card = FindCuratedCard(op.WingetId);
        if (card is not null)
        {
            return (card.IconBitmap, card.NeedsLightBackdrop);
        }

        IImage? communityIcon = ResolveCommunityPackageIcon(op.WingetId, out bool lightPlate);
        return (communityIcon, lightPlate);
    }

    private void TriggerDebouncedCommunitySearch(string rawQuery)
    {
        CancelCommunitySearch();
        string trimmed = rawQuery.Trim();
        if (trimmed.Length < 2)
        {
            bool hadResults = CommunityResults.Count > 0;
            _suppressCommunityFeedRebuild = true;
            try
            {
                CommunityResults.Clear();
            }
            finally
            {
                _suppressCommunityFeedRebuild = false;
            }

            IsSearchingCommunity = false;
            if (hadResults)
            {
                NotifyCommunityCollectionChanged();
            }
            else
            {
                OnPropertyChanged(nameof(HasCommunityResults));
                OnPropertyChanged(nameof(ShowCommunitySection));
                OnPropertyChanged(nameof(ShowStoreEmptyState));
            }

            return;
        }

        var cts = new CancellationTokenSource();
        _communitySearchCts = cts;
        _ = RunDebouncedCommunitySearchAsync(trimmed, cts.Token);
    }

    private async Task RunDebouncedCommunitySearchAsync(string query, CancellationToken token)
    {
        long skeletonToken = 0;
        bool completed = false;
        try
        {
            await Task.Delay(250, token).ConfigureAwait(true);
            IsSearchingCommunity = true;
            if (CommunityResults.Count == 0)
            {
                skeletonToken = _communitySkeletonGate.BeginLoad();
            }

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

            _suppressCommunityFeedRebuild = true;
            try
            {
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
            finally
            {
                _suppressCommunityFeedRebuild = false;
            }

            completed = true;
            NotifyCommunityCollectionChanged();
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
            if (skeletonToken > 0)
            {
                _communitySkeletonGate.EndLoad(skeletonToken, allowMinHold: completed && !token.IsCancellationRequested);
            }

            if (!token.IsCancellationRequested)
            {
                IsSearchingCommunity = false;
                OnPropertyChanged(nameof(HasCommunityResults));
                OnPropertyChanged(nameof(ShowCommunitySection));
                OnPropertyChanged(nameof(ShowCommunitySearchSkeleton));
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

        _communitySkeletonGate.Reset();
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
        SyncDetailDrawerState();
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

        RebuildSelectedPreviewIcons();
        NotifySelectionProperties();
        SyncDetailDrawerState();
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

        for (int i = 0; i < SelectedPreviewIcons.Count; i++)
        {
            SelectedAppPreviewItem preview = SelectedPreviewIcons[i];
            if (_selectedPendingOps.TryGetValue(preview.WingetId, out TemplateSoftwareOperationRequest? op))
            {
                (IImage? bmp, bool lightPlate) = ResolveSelectedOpIcon(op);
                preview.IconBitmap = bmp;
                preview.NeedsLightBackdrop = lightPlate;
            }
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

        SyncDetailDrawerIcon();
    }

    private void ResolveCuratedCardIcon(StoreAppCardViewModel card, TemplateSoftwareEntry? installedEntry = null)
    {
        // Strict Tier 3 (memory-only SHA-256 verified store icon — zero disk I/O on UI thread)
        // > Tier 1 (current template guest-extracted icon) fallback.
        IImage? storeIcon = _catalog.TryGetLoadedStoreIcon(card.IconKey);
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

    private int CountUserInstalledApps() => CountUserInstalledApps(_template);

    internal static (int DependentSandboxCount, bool IsMaintenanceOpen) ResolveTemplateRuntimeUsage(
        SandvisorStateDocument state,
        IReadOnlyList<RunningSandboxInfo> runningSandboxes,
        string templateId)
    {
        int dependentSandboxCount = 0;
        HashSet<string> persistedSandboxIds = new(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            SandboxProfile sb = state.Sandboxes[i];
            persistedSandboxIds.Add(sb.Id);
            if (string.Equals(sb.TemplateId, templateId, StringComparison.OrdinalIgnoreCase))
            {
                dependentSandboxCount++;
            }
        }

        bool isMaintenanceOpen = false;
        string maintId = $"maint-{templateId}";
        for (int i = 0; i < runningSandboxes.Count; i++)
        {
            RunningSandboxInfo running = runningSandboxes[i];
            if (running.IsTemplateMaintenance
                || string.Equals(running.SandboxId, maintId, StringComparison.OrdinalIgnoreCase))
            {
                if (string.Equals(running.SandboxId, maintId, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(running.MaintenanceTemplateId, templateId, StringComparison.OrdinalIgnoreCase))
                {
                    isMaintenanceOpen = true;
                }

                continue;
            }

            if (!persistedSandboxIds.Contains(running.SandboxId)
                && string.Equals(running.TemplateId, templateId, StringComparison.OrdinalIgnoreCase))
            {
                dependentSandboxCount++;
            }
        }

        return (dependentSandboxCount, isMaintenanceOpen);
    }

    internal static int CountUserInstalledApps(SoftwareTemplateRecord? template)
    {
        if (template?.SoftwareInventory is null)
        {
            return template?.InstalledSoftware?.Count ?? 0;
        }

        int count = 0;
        for (int i = 0; i < template.SoftwareInventory.Count; i++)
        {
            if (!string.Equals(template.SoftwareInventory[i].Category, "builtin", StringComparison.OrdinalIgnoreCase))
            {
                count++;
            }
        }

        return count;
    }

    private int CountUpdatableApps()
    {
        if (_template?.SoftwareInventory is not { Count: > 0 } inventory
            || _availableUpdatesByWingetId.Count == 0)
        {
            return 0;
        }

        int count = 0;
        for (int i = 0; i < inventory.Count; i++)
        {
            TemplateSoftwareEntry entry = inventory[i];
            if (string.Equals(entry.Category, "builtin", StringComparison.OrdinalIgnoreCase)
                || string.IsNullOrWhiteSpace(entry.WingetId))
            {
                continue;
            }

            if (_availableUpdatesByWingetId.TryGetValue(entry.WingetId, out string? latest)
                && WingetVersionComparer.IsUpdateAvailable(entry.Version, latest))
            {
                count++;
            }
        }

        return count;
    }

    private void NotifyDirectWingetIdProperties()
    {
        OnPropertyChanged(nameof(CanDirectInstallWingetId));
        OnPropertyChanged(nameof(IsDirectWingetIdSelected));
        OnPropertyChanged(nameof(ShowDirectWingetInstallAction));
        OnPropertyChanged(nameof(ShowDirectWingetSelectedAction));
    }

    private void NotifySelectionProperties()
    {
        OnPropertyChanged(nameof(HasSelection));
        OnPropertyChanged(nameof(ShowSelectionDock));
        OnPropertyChanged(nameof(HasSelectedOverflow));
        OnPropertyChanged(nameof(SelectedOverflowText));
        OnPropertyChanged(nameof(SelectedAppsTooltip));
        OnPropertyChanged(nameof(StorePrimaryActionText));

        bool wantSpacer = ShowSelectionDock;
        if (wantSpacer != _lastBuiltDockSpacer)
        {
            SyncStoreDockSpacerRow();
        }
    }

    private void OpenDetailDrawerInternal(
        string? wingetId,
        string displayName,
        string? publisher,
        string? versionDisplay,
        string? manifestVersion,
        IImage? iconBitmap,
        bool needsLightBackdrop,
        SoftwareCatalogEntry? curatedEntry,
        bool isManualApp,
        bool isBuiltInApp)
    {
        CancelDetailFetch();
        int detailGen = ++_detailGeneration;
        bool willFetchManifest = !isManualApp
            && !isBuiltInApp
            && !string.IsNullOrWhiteSpace(wingetId)
            && WingetIdValidator.IsValid(wingetId);

        DetailDrawer.BeginOpen(
            wingetId: wingetId,
            displayName: displayName,
            publisher: publisher,
            versionDisplay: versionDisplay,
            manifestVersion: manifestVersion,
            iconBitmap: iconBitmap,
            needsLightBackdrop: needsLightBackdrop,
            curatedEntry: curatedEntry,
            isManualApp: isManualApp,
            isBuiltInApp: isBuiltInApp,
            willFetchManifest: willFetchManifest);
        OnPropertyChanged(nameof(IsDetailDrawerOpen));
        SyncDetailDrawerState();
        DetailDrawerOpened?.Invoke();

        if (!willFetchManifest || string.IsNullOrWhiteSpace(wingetId))
        {
            return;
        }

        var cts = new CancellationTokenSource();
        _detailFetchCts = cts;
        _ = LoadDetailManifestAsync(wingetId, detailGen, cts.Token);
    }

    private async Task LoadDetailManifestAsync(string wingetId, int detailGen, CancellationToken token)
    {
        try
        {
            WingetPackageDetails? details = await _catalog
                .GetPackageDetailsAsync(wingetId, SandvisorLocalizer.EffectiveLanguage, token)
                .ConfigureAwait(true);

            if (_disposed || token.IsCancellationRequested || detailGen != _detailGeneration || !DetailDrawer.IsOpen)
            {
                return;
            }

            if (details is null)
            {
                DetailDrawer.MarkLoadFailed();
                return;
            }

            TemplateSoftwareEntry? installed = FindInstalledEntry(wingetId);
            string? availableUpdate = _availableUpdatesByWingetId.TryGetValue(wingetId, out string? latest)
                && WingetVersionComparer.IsUpdateAvailable(installed?.Version, latest)
                ? latest
                : null;
            DetailDrawer.ApplyManifestDetails(details, installed?.Version, availableUpdate);
            SyncDetailDrawerState();
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Debug("SoftwareStore", $"WinGet detail fetch failed for '{wingetId}': {ex.Message}");
            if (!_disposed && detailGen == _detailGeneration && DetailDrawer.IsOpen)
            {
                DetailDrawer.MarkLoadFailed();
            }
        }
    }

    private void SyncDetailDrawerState()
    {
        if (!DetailDrawer.IsOpen)
        {
            return;
        }

        SyncDetailDrawerIcon();

        if (DetailDrawer.IsBuiltInApp)
        {
            DetailDrawer.ShowInstallAction = false;
            DetailDrawer.ShowSelectedAction = false;
            DetailDrawer.ShowUpdateAction = false;
            DetailDrawer.ShowInstalledCheck = true;
            DetailDrawer.ShowQueuedSpinner = false;
            DetailDrawer.ShowUninstallAction = false;
            DetailDrawer.ShowManageInDesktopAction = false;
            DetailDrawer.InstalledTooltip = Loc.Instance.SoftwareStoreDetailSourceBuiltIn;
            return;
        }

        if (DetailDrawer.IsManualApp || string.IsNullOrWhiteSpace(DetailDrawer.WingetId))
        {
            DetailDrawer.ShowInstallAction = false;
            DetailDrawer.ShowSelectedAction = false;
            DetailDrawer.ShowUpdateAction = false;
            DetailDrawer.ShowInstalledCheck = true;
            DetailDrawer.ShowQueuedSpinner = false;
            DetailDrawer.ShowUninstallAction = false;
            DetailDrawer.ShowManageInDesktopAction = CanOpenEditorDesktop;
            DetailDrawer.InstalledTooltip = Loc.Instance.SoftwareStoreDetailSourceManual;
            return;
        }

        string wingetId = DetailDrawer.WingetId;
        TemplateSoftwareEntry? installed = FindInstalledEntry(wingetId);
        bool isInstalled = installed is not null;
        bool isQueued = IsPackageQueuedInActiveJob(wingetId);
        bool hasUpdate = isInstalled
            && _availableUpdatesByWingetId.TryGetValue(wingetId, out string? latest)
            && WingetVersionComparer.IsUpdateAvailable(installed?.Version, latest);
        bool isSelected = _selectedPendingOps.ContainsKey(wingetId);
        bool canSelect = !isInstalled && !IsReadOnlyTemplate && !isQueued;

        if (isInstalled)
        {
            if (hasUpdate && _availableUpdatesByWingetId.TryGetValue(wingetId, out string? updateVer))
            {
                DetailDrawer.VersionDisplay = !string.IsNullOrWhiteSpace(installed?.Version)
                    ? $"{installed.Version} → {updateVer}"
                    : updateVer;
            }
            else if (!string.IsNullOrWhiteSpace(installed?.Version))
            {
                DetailDrawer.VersionDisplay = installed.Version;
            }
        }
        else if (DetailDrawer.VersionDisplay?.Contains('→', StringComparison.Ordinal) == true)
        {
            SoftwareCatalogEntry? catalogEntry = _catalog.FindCatalogEntry(wingetId);
            DetailDrawer.VersionDisplay = catalogEntry?.LatestVersion;
        }

        DetailDrawer.ShowQueuedSpinner = isQueued;
        DetailDrawer.ShowUpdateAction = hasUpdate && !IsReadOnlyTemplate && !isQueued;
        DetailDrawer.ShowInstalledCheck = isInstalled && !DetailDrawer.ShowUpdateAction && !isQueued;
        DetailDrawer.ShowInstallAction = canSelect && !isSelected;
        DetailDrawer.ShowSelectedAction = canSelect && isSelected;
        DetailDrawer.ShowUninstallAction = isInstalled && !IsReadOnlyTemplate && !isQueued;
        DetailDrawer.ShowManageInDesktopAction = false;
        DetailDrawer.InstalledTooltip = !string.IsNullOrWhiteSpace(installed?.Version)
            ? $"{Loc.Instance.SoftwareStoreInstalledBadge} {installed.Version}"
            : Loc.Instance.SoftwareStoreInstalledBadge;
        DetailDrawer.UpdateTooltip = hasUpdate
            ? (!string.IsNullOrWhiteSpace(installed?.Version)
                ? $"{installed.Version} → {_availableUpdatesByWingetId[wingetId]}"
                : $"→ {_availableUpdatesByWingetId[wingetId]}")
            : string.Empty;
    }

    private void SyncDetailDrawerIcon()
    {
        if (!DetailDrawer.IsOpen || string.IsNullOrWhiteSpace(DetailDrawer.WingetId))
        {
            return;
        }

        StoreAppCardViewModel? card = FindCuratedCard(DetailDrawer.WingetId);
        if (card is not null && card.IconBitmap is not null)
        {
            DetailDrawer.IconBitmap = card.IconBitmap;
            DetailDrawer.NeedsLightBackdrop = card.NeedsLightBackdrop;
            return;
        }

        IImage? communityIcon = ResolveCommunityPackageIcon(DetailDrawer.WingetId, out bool lightPlate);
        if (communityIcon is not null)
        {
            DetailDrawer.IconBitmap = communityIcon;
            DetailDrawer.NeedsLightBackdrop = lightPlate;
        }
    }

    private bool IsPackageQueuedInActiveJob(string wingetId)
    {
        if (!IsJobActiveForCurrentTemplate)
        {
            return false;
        }

        for (int i = 0; i < QueueItems.Count; i++)
        {
            if (string.Equals(QueueItems[i].WingetId, wingetId, StringComparison.OrdinalIgnoreCase)
                && (QueueItems[i].IsQueued || QueueItems[i].IsActive))
            {
                return true;
            }
        }

        return false;
    }

    private void CancelDetailFetch()
    {
        CancellationTokenSource? cts = Interlocked.Exchange(ref _detailFetchCts, null);
        if (cts is not null)
        {
            cts.Cancel();
            cts.Dispose();
        }
    }

    private void NotifyInventoryProperties()
    {
        OnPropertyChanged(nameof(InstalledUserAppCount));
        OnPropertyChanged(nameof(HasInstalledUserApps));
        OnPropertyChanged(nameof(InstalledUserAppCountText));
        OnPropertyChanged(nameof(HasFilteredInventoryApps));
        OnPropertyChanged(nameof(ShowInventorySkeleton));
        OnPropertyChanged(nameof(ShowInventoryAppsList));
        OnPropertyChanged(nameof(ShowInventoryEmptyState));
        OnPropertyChanged(nameof(HasBuiltInApps));
        OnPropertyChanged(nameof(BuiltInDisclosureLabel));
        OnPropertyChanged(nameof(UpdatableAppCount));
        OnPropertyChanged(nameof(HasUpdatableApps));
        OnPropertyChanged(nameof(ShowAllUpToDateNotice));
        OnPropertyChanged(nameof(UpdateAllButtonText));
    }

    private void NotifyCommunitySkeletonChanged()
    {
        OnPropertyChanged(nameof(ShowCommunitySearchSkeleton));
        OnPropertyChanged(nameof(ShowCommunitySection));
        OnPropertyChanged(nameof(ShowStoreEmptyState));
        bool hasHeaderRow = false;
        for (int i = 0; i < StoreFeedRows.Count; i++)
        {
            if (StoreFeedRows[i] is StoreCommunityHeaderRow)
            {
                hasHeaderRow = true;
                break;
            }
        }

        if (hasHeaderRow != ShowCommunitySection)
        {
            RebuildStoreFeedRows();
        }
    }

    private void NotifyInventorySkeletonChanged()
    {
        OnPropertyChanged(nameof(IsInventoryRefreshPending));
        OnPropertyChanged(nameof(ShowInventorySkeleton));
        OnPropertyChanged(nameof(ShowInventoryAppsList));
        OnPropertyChanged(nameof(ShowInventoryEmptyState));
    }

    private void OnDetailDrawerPropertyChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(StoreDetailDrawerViewModel.IsOpen))
        {
            OnPropertyChanged(nameof(IsDetailDrawerOpen));
        }
    }

    private void NotifyAllComputedProperties()
    {
        NotifySelectionProperties();
        NotifyDirectWingetIdProperties();
        NotifyInventoryProperties();
        OnPropertyChanged(nameof(ReadOnlyCompactLabel));
        OnPropertyChanged(nameof(ReadOnlyBannerText));
        OnPropertyChanged(nameof(ShowReadOnlyIndicator));
        OnPropertyChanged(nameof(ShowAutoSealOption));
        OnPropertyChanged(nameof(ShowStoreEmptyState));
        OnPropertyChanged(nameof(ShowAirGappedRestartBanner));
        OnPropertyChanged(nameof(ShowAirGappedTempInternetIndicator));
        OnPropertyChanged(nameof(ShowRdpActiveBanner));
        OnPropertyChanged(nameof(ShowToolbarRefreshInventoryButton));
        OnPropertyChanged(nameof(ShowFinalizeButtonInInventory));
        OnPropertyChanged(nameof(ShowReadOnlyFooter));
        OnPropertyChanged(nameof(ShowModalFooter));
        OnPropertyChanged(nameof(CanRefreshInventoryFromVm));
        OnPropertyChanged(nameof(CanOpenEditorDesktop));
        OnPropertyChanged(nameof(ShowHeaderStatusText));
        OnPropertyChanged(nameof(HeaderStatusText));
        OnPropertyChanged(nameof(ShowReturnToQueueButton));
    }
}
