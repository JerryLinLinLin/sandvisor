using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using Avalonia;
using Avalonia.Media;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Software;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.ViewModels;

public enum SoftwareStoreUsage
{
    /// <summary>Picks apps for the Apps page. Apps that the template already has can be picked too.</summary>
    AddApps = 0,

    /// <summary>Picks software to install into a template, and updates or removes what is already there.</summary>
    EditTemplate = 1,
}

/// <summary>
/// What the window that hosts the store does when the user leaves the normal pick-and-install path.
/// </summary>
/// <param name="OpenDesktopAsync">Lets the user install software by hand on the template's Windows desktop.</param>
/// <param name="RunOperationAsync">Updates one installed package. Only used when editing a template.</param>
/// <param name="RequestUninstall">Tells the user how to uninstall an app. Only used when editing a template.</param>
public sealed record SoftwareStoreActions(
    Func<Task> OpenDesktopAsync,
    Func<TemplateSoftwareOperationRequest, Task>? RunOperationAsync = null,
    Action<string>? RequestUninstall = null);

public sealed partial class StoreCategoryTabItem : ObservableObject
{
    private readonly string? _labelKey;

    public StoreCategoryTabItem(string categoryId, string? labelKey, IconKind iconKind)
    {
        CategoryId = categoryId;
        _labelKey = labelKey;
        IconKind = iconKind;
    }

    public string CategoryId { get; }

    public IconKind IconKind { get; }

    public string Label => _labelKey is null ? CategoryId : Loc.GetApp(_labelKey);

    [ObservableProperty]
    public partial bool IsSelected { get; set; }

    public void RefreshLocalizedText() => OnPropertyChanged(nameof(Label));
}

public sealed partial class SelectedAppPreviewItem : ObservableObject
{
    public SelectedAppPreviewItem(StorePackage package)
    {
        Package = package;
    }

    public StorePackage Package { get; }

    public string DisplayName => Package.DisplayName;

    public string FallbackGlyph => DisplayName.Length > 0 ? DisplayName[..1] : "P";

    [ObservableProperty]
    public partial IImage? IconBitmap { get; set; }

    [ObservableProperty]
    public partial bool NeedsLightBackdrop { get; set; }
}

/// <summary>
/// The software store shared by the Add App window and the template editor: categories, search over the curated
/// catalog and all of WinGet, the picked packages, and the package details.
/// </summary>
public sealed partial class SoftwareStoreViewModel : ObservableObject, IDisposable
{
    private const int MaxPreviewIcons = 6;
    private const int MinCommunityQueryLength = 2;
    private const int MaxCommunityResults = 20;
    private static readonly TimeSpan s_communitySearchDelay = TimeSpan.FromMilliseconds(250);

    private readonly SoftwareCatalogService _catalog;
    private readonly SoftwareStoreUsage _usage;
    private readonly SoftwareStoreActions _actions;
    private readonly DelayedSkeletonGate _communitySkeletonGate;
    private readonly StoreCommunityHeaderRow _communityHeaderRow;
    private readonly List<StoreAppCardViewModel> _allCuratedApps = [];
    private readonly Dictionary<string, StoreAppCardViewModel> _curatedAppsById = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<StoreAppCardViewModel> _curatedApps = [];
    private readonly List<StoreAppCardViewModel> _communityApps = [];
    private readonly OrderedDictionary<string, StorePackage> _selectedPackages = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, TemplateSoftwareEntry> _installedById = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _availableUpdates = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _queuedIds = new(StringComparer.OrdinalIgnoreCase);

    private SoftwareTemplateRecord? _template;
    private bool _isReadOnly;
    private (string CategoryId, string Query)? _appliedFilter;
    private int _curatedRowCount;
    private CancellationTokenSource? _communitySearchCts;
    private CancellationTokenSource? _detailCts;
    private bool _disposed;

    public SoftwareStoreViewModel(SoftwareCatalogService catalog, SoftwareStoreUsage usage, SoftwareStoreActions actions)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        ArgumentNullException.ThrowIfNull(actions);

        _catalog = catalog;
        _usage = usage;
        _actions = actions;
        _communitySkeletonGate = new DelayedSkeletonGate(OnCommunityStateChanged);
        _communityHeaderRow = new StoreCommunityHeaderRow(this);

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
        _catalog.IconsUpdated += OnIconsUpdated;
        DetailDrawer.PropertyChanged += OnDetailDrawerPropertyChanged;
    }

    /// <summary>
    /// Raised after packages were picked or removed from the selection.
    /// </summary>
    public event Action? SelectionChanged;

    /// <summary>
    /// Raised when the list shows different content and should start at the top again.
    /// </summary>
    public event Action? ListReset;

    public event Action? DetailDrawerOpened;

    public StoreDetailDrawerViewModel DetailDrawer { get; } = new();

    public bool IsDetailDrawerOpen => DetailDrawer.IsOpen;

    public ObservableCollection<StoreCategoryTabItem> CategoryTabs { get; }

    public ObservableCollection<StoreFeedRow> Rows { get; } = [];

    public ObservableCollection<SelectedAppPreviewItem> SelectedPreviewIcons { get; } = [];

    /// <summary>
    /// The curated apps that match the current category or search text.
    /// </summary>
    public IReadOnlyList<StoreAppCardViewModel> CuratedApps => _curatedApps;

    /// <summary>
    /// WinGet search results that the curated catalog does not have.
    /// </summary>
    public IReadOnlyList<StoreAppCardViewModel> CommunityApps => _communityApps;

    /// <summary>
    /// The package ID in the search box, when it is valid and no other card stands for it.
    /// </summary>
    public StoreAppCardViewModel? TypedPackage { get; private set; }

    /// <summary>
    /// The picked packages, in the order they were picked.
    /// </summary>
    public IReadOnlyList<StorePackage> SelectedPackages => [.. _selectedPackages.Values];

    public int SelectedCount => _selectedPackages.Count;

    public bool HasSelection => _selectedPackages.Count > 0;

    public string SelectedCountText => Loc.FormatApp("SoftwareStore.SelectedCountFormat", _selectedPackages.Count);

    public bool HasSelectedOverflow => _selectedPackages.Count > MaxPreviewIcons;

    public string SelectedOverflowText => HasSelectedOverflow
        ? $"+{(_selectedPackages.Count - MaxPreviewIcons).ToString(CultureInfo.InvariantCulture)}"
        : string.Empty;

    public string SelectedAppsTooltip => string.Join(", ", _selectedPackages.Values.Select(static package => package.DisplayName));

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSearchQuery))]
    public partial string SearchQuery { get; set; } = string.Empty;

    [ObservableProperty]
    public partial bool IsSearchingCommunity { get; set; }

    /// <summary>
    /// Gets or sets whether the user may open the template's Windows desktop from the store.
    /// </summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowManualInstallButton))]
    public partial bool CanOpenDesktop { get; set; } = true;

    public bool HasSearchQuery => !string.IsNullOrWhiteSpace(SearchQuery);

    public bool IsAddingApps => _usage == SoftwareStoreUsage.AddApps;

    public bool ShowManualInstallButton => IsAddingApps && CanOpenDesktop;

    public string DesktopActionText => IsAddingApps
        ? Loc.Instance.SoftwareStoreManualInstallAction
        : Loc.Instance.LibraryTemplateOpenDesktopButton;

    public string DesktopActionTooltip => IsAddingApps
        ? Loc.Instance.SoftwareStoreManualInstallTooltip
        : Loc.Instance.SoftwareStoreOpenDesktopTooltip;

    public bool ShowCommunitySkeleton => _communitySkeletonGate.IsSkeletonVisible && _communityApps.Count == 0;

    public bool ShowCommunitySection => IsSearchingCommunity
        || ShowCommunitySkeleton
        || _communityApps.Count > 0
        || TypedPackage is not null;

    public bool ShowEmptyState => _curatedApps.Count == 0
        && !_communitySkeletonGate.IsPending
        && !ShowCommunitySection;

    /// <summary>
    /// Starts a new visit: nothing picked, no search text, all categories.
    /// </summary>
    public void Open(SoftwareTemplateRecord? template, bool isReadOnly)
    {
        Close();
        _selectedPackages.Clear();
        _queuedIds.Clear();
        _availableUpdates.Clear();
        SelectCategoryTab(CategoryTabs[0]);
        SearchQuery = string.Empty;
        SetTargetCore(template, isReadOnly);

        if (_allCuratedApps.Count == 0)
        {
            RebuildCuratedApps();
        }
        else
        {
            RefreshCards();
            ApplyFilter();
        }

        NotifySelectionChanged();
        ListReset?.Invoke();

        DownloadInBackground(() =>
        {
            _ = _catalog.RefreshCatalogAsync();
            _catalog.EnsureAllStoreIconsDownloaded(CuratedSoftwareCatalogDefaults.CategoryIds.All);
        });
    }

    /// <summary>
    /// Stops searches and closes the details when the hosting window closes.
    /// </summary>
    public void Close()
    {
        CancelCommunitySearch();
        CloseDetail();
    }

    /// <summary>
    /// Shows which packages <paramref name="template"/> already has. Picked packages stay picked where that
    /// still makes sense.
    /// </summary>
    public void SetTarget(SoftwareTemplateRecord? template, bool isReadOnly)
    {
        SetTargetCore(template, isReadOnly);
        RefreshCards();
        RemoveStaleSelection();
        SyncDetail();
    }

    /// <summary>
    /// Marks the packages that a running job is still going to install.
    /// </summary>
    public void SetQueuedPackages(IReadOnlySet<string> wingetIds)
    {
        ArgumentNullException.ThrowIfNull(wingetIds);

        if (_queuedIds.SetEquals(wingetIds))
        {
            return;
        }

        _queuedIds.Clear();
        _queuedIds.UnionWith(wingetIds);
        RefreshCards();
        RemoveStaleSelection();
        SyncDetail();
    }

    public void SetAvailableUpdates(IReadOnlyDictionary<string, string> latestVersionsById)
    {
        ArgumentNullException.ThrowIfNull(latestVersionsById);

        _availableUpdates.Clear();
        foreach ((string wingetId, string version) in latestVersionsById)
        {
            _availableUpdates[wingetId] = version;
        }

        RefreshCards();
        SyncDetail();
    }

    public void RefreshLocalizedText()
    {
        for (int i = 0; i < CategoryTabs.Count; i++)
        {
            CategoryTabs[i].RefreshLocalizedText();
        }

        foreach (StoreAppCardViewModel card in EnumerateCards())
        {
            card.RefreshLocalizedText();
        }

        if (HasSearchQuery)
        {
            // Summaries are searchable and follow the language.
            _appliedFilter = null;
            ApplyFilter();
        }

        DetailDrawer.RefreshLocalizedText();
        OnPropertyChanged(nameof(SelectedCountText));
        OnPropertyChanged(nameof(DesktopActionText));
        OnPropertyChanged(nameof(DesktopActionTooltip));
        SyncDetail();
    }

    /// <summary>
    /// Opens the details of software that the template's inventory lists.
    /// </summary>
    public void OpenInstalledAppDetail(InventoryAppItemViewModel item)
    {
        ArgumentNullException.ThrowIfNull(item);

        OpenDetail(
            wingetId: item.WingetId,
            displayName: item.DisplayName,
            publisher: item.Entry.Publisher,
            versionDisplay: item.HasUpdate
                ? FormatUpdateTooltip(item.Entry.Version, item.AvailableUpdateVersion)
                : item.Entry.Version,
            manifestVersion: item.AvailableUpdateVersion ?? item.Entry.Version,
            iconBitmap: item.IconBitmap,
            needsLightBackdrop: item.NeedsLightBackdrop,
            curatedEntry: _catalog.FindCatalogEntry(item.WingetId),
            isManualApp: item.IsManual,
            isBuiltInApp: item.IsSystemBuiltIn);
    }

    public static string FormatUpdateTooltip(string? installedVersion, string? availableVersion)
    {
        if (string.IsNullOrWhiteSpace(availableVersion))
        {
            return string.Empty;
        }

        return string.IsNullOrWhiteSpace(installedVersion)
            ? $"→ {availableVersion}"
            : $"{installedVersion} → {availableVersion}";
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _catalog.CatalogUpdated -= OnCatalogUpdated;
        _catalog.IconsUpdated -= OnIconsUpdated;
        DetailDrawer.PropertyChanged -= OnDetailDrawerPropertyChanged;
        CancelCommunitySearch();
        CancelDetailLoad();
        _communitySkeletonGate.Dispose();
        DetailDrawer.Dispose();
    }

    internal void SetSkeletonTimingsForTesting(TimeSpan showDelay, TimeSpan minHoldDuration)
    {
        _communitySkeletonGate.ShowDelay = showDelay;
        _communitySkeletonGate.MinHoldDuration = minHoldDuration;
        DetailDrawer.SetSkeletonTimingsForTesting(showDelay, minHoldDuration);
    }

    internal void ShowCommunityResultsForTesting(IReadOnlyList<WingetCommunityPackage> packages) =>
        ShowCommunityResults(packages);

    partial void OnSearchQueryChanged(string value)
    {
        if (HasSearchQuery)
        {
            // A search covers every category, so the rail must not point at one of them.
            SelectCategoryTab(CategoryTabs[0]);
        }

        ApplyFilter();
        StartCommunitySearch(value.Trim());
    }

    partial void OnIsSearchingCommunityChanged(bool value) => OnCommunityStateChanged();

    [RelayCommand]
    private void SelectCategory(StoreCategoryTabItem? tab)
    {
        if (tab is null)
        {
            return;
        }

        SelectCategoryTab(tab);
        SearchQuery = string.Empty;
        ApplyFilter();
        DownloadInBackground(() => _catalog.EnsureAllStoreIconsDownloaded(tab.CategoryId));
        ListReset?.Invoke();
    }

    [RelayCommand]
    private void ToggleCard(StoreAppCardViewModel? card)
    {
        if (card is null)
        {
            return;
        }

        if (card.CanSelect)
        {
            TogglePackage(card.Package);
        }
        else
        {
            OpenCardDetail(card);
        }
    }

    [RelayCommand]
    public void ClearSelection()
    {
        if (_selectedPackages.Count == 0)
        {
            return;
        }

        _selectedPackages.Clear();
        ApplySelection();
    }

    [RelayCommand]
    private void ClearSearch() => SearchQuery = string.Empty;

    [RelayCommand]
    private Task OpenDesktopAsync() => _actions.OpenDesktopAsync();

    [RelayCommand]
    private Task UpdateCardAsync(StoreAppCardViewModel? card)
    {
        return card is { ShowUpdateAction: true }
            ? RunOperationAsync(card.Package, TemplateSoftwareOperationKind.Upgrade)
            : Task.CompletedTask;
    }

    [RelayCommand]
    private void OpenCardDetail(StoreAppCardViewModel? card)
    {
        if (card is null)
        {
            return;
        }

        string? version = card.InstalledVersion ?? card.LatestVersion;
        OpenDetail(
            wingetId: card.WingetId,
            displayName: card.DisplayName,
            publisher: card.Publisher,
            versionDisplay: card.HasUpdate ? card.UpdateTooltip : version,
            manifestVersion: card.AvailableUpdateVersion ?? version,
            iconBitmap: card.IconBitmap,
            needsLightBackdrop: card.NeedsLightBackdrop,
            curatedEntry: card.Entry,
            isManualApp: false,
            isBuiltInApp: false);
    }

    [RelayCommand]
    public void CloseDetail()
    {
        CancelDetailLoad();
        DetailDrawer.Close();
    }

    [RelayCommand]
    private void ToggleDetailSelection()
    {
        if (DetailDrawer.ShowInstallAction || DetailDrawer.ShowSelectedAction)
        {
            TogglePackage(GetDetailPackage());
        }
    }

    [RelayCommand]
    private Task UpdateDetailPackageAsync()
    {
        return DetailDrawer.ShowUpdateAction
            ? RunOperationAsync(GetDetailPackage(), TemplateSoftwareOperationKind.Upgrade)
            : Task.CompletedTask;
    }

    [RelayCommand]
    private void UninstallDetailApp()
    {
        if (DetailDrawer.ShowUninstallAction)
        {
            _actions.RequestUninstall?.Invoke(DetailDrawer.DisplayName);
        }
    }

    [RelayCommand]
    private static void OpenExternalUrl(string? rawUrl)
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

    private Task RunOperationAsync(StorePackage package, TemplateSoftwareOperationKind kind)
    {
        return _actions.RunOperationAsync is null
            ? Task.CompletedTask
            : _actions.RunOperationAsync(package.ToOperation(kind));
    }

    private void SetTargetCore(SoftwareTemplateRecord? template, bool isReadOnly)
    {
        _template = template;
        _isReadOnly = isReadOnly;
        _installedById.Clear();
        if (template?.SoftwareInventory is not { } inventory)
        {
            return;
        }

        for (int i = 0; i < inventory.Count; i++)
        {
            if (!string.IsNullOrWhiteSpace(inventory[i].WingetId))
            {
                _installedById.TryAdd(inventory[i].WingetId!, inventory[i]);
            }
        }
    }

    private void RebuildCuratedApps()
    {
        IReadOnlyList<SoftwareCatalogEntry> entries = _catalog.CurrentManifest.Entries;
        _allCuratedApps.Clear();
        _curatedAppsById.Clear();
        for (int i = 0; i < entries.Count; i++)
        {
            var card = new StoreAppCardViewModel(entries[i], _usage);
            _allCuratedApps.Add(card);
            _curatedAppsById.TryAdd(card.WingetId, card);
            RefreshCard(card);
        }

        AddUnknownCategories(entries);
        _appliedFilter = null;
        ApplyFilter();
    }

    /// <summary>
    /// A newer catalog can use categories that this version has no name for. They are listed under their own ID.
    /// </summary>
    private void AddUnknownCategories(IReadOnlyList<SoftwareCatalogEntry> entries)
    {
        var known = new HashSet<string>(CategoryTabs.Select(static tab => tab.CategoryId), StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < entries.Count; i++)
        {
            string category = entries[i].Category;
            if (!string.IsNullOrWhiteSpace(category) && known.Add(category))
            {
                CategoryTabs.Add(new StoreCategoryTabItem(category, labelKey: null, IconKind.Package));
            }
        }
    }

    private void SelectCategoryTab(StoreCategoryTabItem selected)
    {
        for (int i = 0; i < CategoryTabs.Count; i++)
        {
            CategoryTabs[i].IsSelected = ReferenceEquals(CategoryTabs[i], selected);
        }
    }

    /// <summary>
    /// Starts downloads once the window is on screen, so they cannot make its opening animation stutter.
    /// </summary>
    private static void DownloadInBackground(Action startDownload)
    {
        if (Application.Current is null)
        {
            startDownload();
        }
        else
        {
            Dispatcher.UIThread.Post(startDownload, DispatcherPriority.Background);
        }
    }

    private IEnumerable<StoreAppCardViewModel> EnumerateCards()
    {
        foreach (StoreAppCardViewModel card in _allCuratedApps)
        {
            yield return card;
        }

        foreach (StoreAppCardViewModel card in _communityApps)
        {
            yield return card;
        }

        if (TypedPackage is not null)
        {
            yield return TypedPackage;
        }
    }

    private void RefreshCards()
    {
        foreach (StoreAppCardViewModel card in EnumerateCards())
        {
            RefreshCard(card);
        }
    }

    private void RefreshCard(StoreAppCardViewModel card)
    {
        _installedById.TryGetValue(card.WingetId, out TemplateSoftwareEntry? installed);
        card.IsReadOnly = _isReadOnly;
        card.IsInstalled = installed is not null;
        card.InstalledVersion = installed?.Version;
        card.AvailableUpdateVersion = GetAvailableUpdate(card.WingetId, installed);
        card.IsQueued = _queuedIds.Contains(card.WingetId);
        card.IsSelected = _selectedPackages.ContainsKey(card.WingetId);
        (card.IconBitmap, card.NeedsLightBackdrop) = ResolveIcon(card.Package);
    }

    private string? GetAvailableUpdate(string wingetId, TemplateSoftwareEntry? installed)
    {
        return installed is not null
            && _availableUpdates.TryGetValue(wingetId, out string? latest)
            && WingetVersionComparer.IsUpdateAvailable(installed.Version, latest)
            ? latest
            : null;
    }

    /// <summary>
    /// Uses the catalog's own icon first, then the icon read from the template, then one seen in another template.
    /// Only looks at icons already in memory, so it is safe to call for every card.
    /// </summary>
    private (IImage? Icon, bool NeedsLightBackdrop) ResolveIcon(StorePackage package)
    {
        if (_catalog.TryGetLoadedStoreIcon(package.IconKey) is { } storeIcon)
        {
            return (storeIcon, package.NeedsLightBackdrop);
        }

        if (_template is not null
            && _installedById.TryGetValue(package.WingetId, out TemplateSoftwareEntry? installed)
            && _catalog.TryGetTemplateEntryIcon(_template.Id, installed, out bool guestIconNeedsLight) is { } guestIcon)
        {
            return (guestIcon, guestIconNeedsLight);
        }

        return _catalog.TryGetLearnedCommunityIcon(package.WingetId, out bool learnedIconNeedsLight) is { } learnedIcon
            ? (learnedIcon, learnedIconNeedsLight)
            : (null, package.NeedsLightBackdrop);
    }

    private void TogglePackage(StorePackage package)
    {
        if (!_selectedPackages.Remove(package.WingetId))
        {
            _selectedPackages.Add(package.WingetId, package);
        }

        ApplySelection();
    }

    private void ApplySelection()
    {
        foreach (StoreAppCardViewModel card in EnumerateCards())
        {
            card.IsSelected = _selectedPackages.ContainsKey(card.WingetId);
        }

        NotifySelectionChanged();
        SyncDetail();
    }

    /// <summary>
    /// In the template editor, a package that is installed or already on its way no longer belongs in the selection.
    /// </summary>
    private void RemoveStaleSelection()
    {
        if (_usage != SoftwareStoreUsage.EditTemplate || _selectedPackages.Count == 0)
        {
            return;
        }

        bool changed = false;
        foreach (string wingetId in _selectedPackages.Keys.ToArray())
        {
            if (_isReadOnly || _installedById.ContainsKey(wingetId) || _queuedIds.Contains(wingetId))
            {
                changed |= _selectedPackages.Remove(wingetId);
            }
        }

        if (changed)
        {
            ApplySelection();
        }
    }

    private void NotifySelectionChanged()
    {
        SelectedPreviewIcons.Clear();
        foreach (StorePackage package in _selectedPackages.Values.Take(MaxPreviewIcons))
        {
            (IImage? icon, bool needsLightBackdrop) = ResolveIcon(package);
            SelectedPreviewIcons.Add(new SelectedAppPreviewItem(package)
            {
                IconBitmap = icon,
                NeedsLightBackdrop = needsLightBackdrop,
            });
        }

        OnPropertyChanged(nameof(SelectedCount));
        OnPropertyChanged(nameof(HasSelection));
        OnPropertyChanged(nameof(SelectedCountText));
        OnPropertyChanged(nameof(HasSelectedOverflow));
        OnPropertyChanged(nameof(SelectedOverflowText));
        OnPropertyChanged(nameof(SelectedAppsTooltip));
        SelectionChanged?.Invoke();
    }

    private void ApplyFilter()
    {
        string query = SearchQuery.Trim();
        string categoryId = CategoryTabs.FirstOrDefault(static tab => tab.IsSelected)?.CategoryId
            ?? CuratedSoftwareCatalogDefaults.CategoryIds.All;
        if (_appliedFilter == (categoryId, query))
        {
            return;
        }

        _appliedFilter = (categoryId, query);
        _curatedApps.Clear();
        if (query.Length > 0)
        {
            // Name matches come first.
            _curatedApps.AddRange(_allCuratedApps
                .Where(card => MatchesQuery(card, query))
                .OrderBy(card => RankNameMatch(card.DisplayName, query)));
        }
        else
        {
            bool isAll = string.Equals(categoryId, CuratedSoftwareCatalogDefaults.CategoryIds.All, StringComparison.OrdinalIgnoreCase);
            _curatedApps.AddRange(_allCuratedApps.Where(
                card => isAll || string.Equals(card.Package.Category, categoryId, StringComparison.OrdinalIgnoreCase)));
        }

        UpdateTypedPackage();
        Rows.Clear();
        AddPairRows(_curatedApps);
        _curatedRowCount = Rows.Count;
        RebuildCommunityRows();
    }

    private static bool MatchesQuery(StoreAppCardViewModel card, string query)
    {
        return card.DisplayName.Contains(query, StringComparison.OrdinalIgnoreCase)
            || card.WingetId.Contains(query, StringComparison.OrdinalIgnoreCase)
            || card.Publisher.Contains(query, StringComparison.OrdinalIgnoreCase)
            || card.Summary.Contains(query, StringComparison.OrdinalIgnoreCase)
            || card.Entry?.SearchKeywords?.Any(keyword => keyword.Contains(query, StringComparison.OrdinalIgnoreCase)) == true;
    }

    private static int RankNameMatch(string displayName, string query)
    {
        int index = displayName.IndexOf(query, StringComparison.OrdinalIgnoreCase);
        return index switch
        {
            0 => 0,
            > 0 => 1,
            _ => 2,
        };
    }

    private void UpdateTypedPackage()
    {
        bool isUnmatchedId = WingetIdValidator.TryNormalize(SearchQuery, out string packageId)
            && !_curatedAppsById.ContainsKey(packageId)
            && !_communityApps.Exists(card => string.Equals(card.WingetId, packageId, StringComparison.OrdinalIgnoreCase));
        if (!isUnmatchedId)
        {
            TypedPackage = null;
        }
        else if (!string.Equals(TypedPackage?.WingetId, packageId, StringComparison.Ordinal))
        {
            TypedPackage = new StoreAppCardViewModel(packageId, _usage);
            RefreshCard(TypedPackage);
        }
    }

    private void AddPairRows(List<StoreAppCardViewModel> cards)
    {
        for (int i = 0; i < cards.Count; i += 2)
        {
            Rows.Add(new StoreAppPairRow(cards[i], i + 1 < cards.Count ? cards[i + 1] : null));
        }
    }

    /// <summary>
    /// Replaces only the rows below the curated apps, so the cards the user is looking at stay where they are.
    /// </summary>
    private void RebuildCommunityRows()
    {
        while (Rows.Count > _curatedRowCount)
        {
            Rows.RemoveAt(Rows.Count - 1);
        }

        if (ShowCommunitySection)
        {
            Rows.Add(_communityHeaderRow);
            AddPairRows(TypedPackage is null ? _communityApps : [TypedPackage, .. _communityApps]);
        }

        NotifyCommunityProperties();
    }

    /// <summary>
    /// Runs when a search starts or ends and when its placeholder appears or disappears.
    /// </summary>
    private void OnCommunityStateChanged()
    {
        bool hasHeader = Rows.Count > _curatedRowCount;
        if (hasHeader != ShowCommunitySection)
        {
            RebuildCommunityRows();
        }
        else
        {
            NotifyCommunityProperties();
        }
    }

    private void NotifyCommunityProperties()
    {
        OnPropertyChanged(nameof(ShowCommunitySkeleton));
        OnPropertyChanged(nameof(ShowCommunitySection));
        OnPropertyChanged(nameof(ShowEmptyState));
    }

    private void StartCommunitySearch(string query)
    {
        CancelCommunitySearch();
        if (query.Length < MinCommunityQueryLength)
        {
            ShowCommunityResults([]);
            IsSearchingCommunity = false;
            return;
        }

        IsSearchingCommunity = true;
        var cts = new CancellationTokenSource();
        _communitySearchCts = cts;
        _ = SearchCommunityAsync(query, cts.Token);
    }

    private async Task SearchCommunityAsync(string query, CancellationToken cancellationToken)
    {
        long skeletonToken = 0;
        bool completed = false;
        try
        {
            await Task.Delay(s_communitySearchDelay, cancellationToken);
            if (_communityApps.Count == 0)
            {
                skeletonToken = _communitySkeletonGate.BeginLoad();
            }

            IReadOnlyList<WingetCommunityPackage> packages = await _catalog.SearchCommunityPackagesAsync(
                query,
                MaxCommunityResults,
                cancellationToken);
            cancellationToken.ThrowIfCancellationRequested();
            ShowCommunityResults(packages);
            completed = true;
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Debug("SoftwareStore", $"Community search skipped: {ex.Message}");
            if (!cancellationToken.IsCancellationRequested)
            {
                ShowCommunityResults([]);
            }
        }
        finally
        {
            if (skeletonToken > 0)
            {
                _communitySkeletonGate.EndLoad(skeletonToken, allowMinHold: completed);
            }

            if (!cancellationToken.IsCancellationRequested)
            {
                IsSearchingCommunity = false;
            }
        }
    }

    private void ShowCommunityResults(IReadOnlyList<WingetCommunityPackage> packages)
    {
        if (packages.Count == 0 && _communityApps.Count == 0)
        {
            return;
        }

        _communityApps.Clear();
        for (int i = 0; i < packages.Count; i++)
        {
            if (_curatedAppsById.ContainsKey(packages[i].WingetId))
            {
                continue;
            }

            var card = new StoreAppCardViewModel(packages[i], _usage);
            _communityApps.Add(card);
            if (_selectedPackages.ContainsKey(card.WingetId))
            {
                // A package picked by its typed ID gets its real name as soon as WinGet returns it.
                _selectedPackages[card.WingetId] = card.Package;
            }

            RefreshCard(card);
        }

        UpdateTypedPackage();
        RebuildCommunityRows();
    }

    private void CancelCommunitySearch()
    {
        CancellationTokenSource? cts = Interlocked.Exchange(ref _communitySearchCts, null);
        cts?.Cancel();
        cts?.Dispose();
        _communitySkeletonGate.Reset();
    }

    private void OnCatalogUpdated()
    {
        if (_disposed || _allCuratedApps.Count == 0)
        {
            return;
        }

        RebuildCuratedApps();
        SyncDetail();
    }

    private void OnIconsUpdated()
    {
        if (_disposed || _allCuratedApps.Count == 0)
        {
            return;
        }

        foreach (StoreAppCardViewModel card in EnumerateCards())
        {
            (card.IconBitmap, card.NeedsLightBackdrop) = ResolveIcon(card.Package);
        }

        for (int i = 0; i < SelectedPreviewIcons.Count; i++)
        {
            SelectedAppPreviewItem preview = SelectedPreviewIcons[i];
            (preview.IconBitmap, preview.NeedsLightBackdrop) = ResolveIcon(preview.Package);
        }

        SyncDetailIcon();
    }

    private void OpenDetail(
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
        CancelDetailLoad();
        bool hasManifest = !isManualApp && !isBuiltInApp && WingetIdValidator.IsValid(wingetId);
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
            willFetchManifest: hasManifest);
        SyncDetail();
        DetailDrawerOpened?.Invoke();

        if (hasManifest)
        {
            var cts = new CancellationTokenSource();
            _detailCts = cts;
            _ = LoadDetailAsync(wingetId!, cts.Token);
        }
    }

    private async Task LoadDetailAsync(string wingetId, CancellationToken cancellationToken)
    {
        try
        {
            WingetPackageDetails? details = await _catalog.GetPackageDetailsAsync(
                wingetId,
                SandvisorLocalizer.EffectiveLanguage,
                cancellationToken);
            cancellationToken.ThrowIfCancellationRequested();
            if (details is null)
            {
                DetailDrawer.MarkLoadFailed();
                return;
            }

            _installedById.TryGetValue(wingetId, out TemplateSoftwareEntry? installed);
            DetailDrawer.ApplyManifestDetails(details, installed?.Version, GetAvailableUpdate(wingetId, installed));
            SyncDetail();
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Debug("SoftwareStore", $"WinGet detail fetch failed for '{wingetId}': {ex.Message}");
            if (!cancellationToken.IsCancellationRequested)
            {
                DetailDrawer.MarkLoadFailed();
            }
        }
    }

    private void CancelDetailLoad()
    {
        CancellationTokenSource? cts = Interlocked.Exchange(ref _detailCts, null);
        cts?.Cancel();
        cts?.Dispose();
    }

    private StorePackage GetDetailPackage()
    {
        string wingetId = DetailDrawer.WingetId ?? string.Empty;
        return EnumerateCards().FirstOrDefault(card => string.Equals(card.WingetId, wingetId, StringComparison.OrdinalIgnoreCase))?.Package
            ?? new StorePackage(wingetId, DetailDrawer.DisplayName);
    }

    /// <summary>
    /// Brings the buttons and the version in the open details in line with the template and the selection.
    /// </summary>
    private void SyncDetail()
    {
        if (!DetailDrawer.IsOpen)
        {
            return;
        }

        SyncDetailIcon();
        string wingetId = DetailDrawer.WingetId ?? string.Empty;
        bool isPackage = !DetailDrawer.IsManualApp && !DetailDrawer.IsBuiltInApp && wingetId.Length > 0;
        _installedById.TryGetValue(wingetId, out TemplateSoftwareEntry? installed);
        string? availableUpdate = GetAvailableUpdate(wingetId, installed);
        bool isQueued = isPackage && _queuedIds.Contains(wingetId);
        bool isInstalled = !isPackage || installed is not null;
        bool canChangeTemplate = isInstalled
            && _usage == SoftwareStoreUsage.EditTemplate
            && !_isReadOnly
            && !isQueued;
        bool canSelect = isPackage
            && !_isReadOnly
            && (_usage == SoftwareStoreUsage.AddApps || (!isInstalled && !isQueued));

        if (isPackage && !string.IsNullOrWhiteSpace(installed?.Version))
        {
            DetailDrawer.VersionDisplay = availableUpdate is null
                ? installed.Version
                : FormatUpdateTooltip(installed.Version, availableUpdate);
        }

        DetailDrawer.ShowQueuedSpinner = isQueued;
        DetailDrawer.ShowUpdateAction = canChangeTemplate && availableUpdate is not null;
        DetailDrawer.ShowInstalledCheck = isInstalled && !isQueued && !DetailDrawer.ShowUpdateAction;
        DetailDrawer.ShowInstallAction = canSelect && !_selectedPackages.ContainsKey(wingetId);
        DetailDrawer.ShowSelectedAction = canSelect && _selectedPackages.ContainsKey(wingetId);
        DetailDrawer.ShowUninstallAction = canChangeTemplate
            && !DetailDrawer.IsBuiltInApp
            && !string.Equals(installed?.Category, "builtin", StringComparison.OrdinalIgnoreCase)
            && CanOpenDesktop;
        DetailDrawer.QueuedTooltip = isInstalled
            ? Loc.Instance.SoftwareStoreUpdatingStatus
            : Loc.GetApp("SoftwareStore.StageInstalling");
        DetailDrawer.UpdateTooltip = FormatUpdateTooltip(installed?.Version, availableUpdate);
        DetailDrawer.InstalledTooltip = DetailDrawer.IsBuiltInApp
            ? Loc.Instance.SoftwareStoreDetailSourceBuiltIn
            : DetailDrawer.IsManualApp
                ? Loc.Instance.SoftwareStoreDetailSourceManual
                : string.IsNullOrWhiteSpace(installed?.Version)
                    ? Loc.Instance.SoftwareStoreInstalledBadge
                    : $"{Loc.Instance.SoftwareStoreInstalledBadge} {installed.Version}";
    }

    private void SyncDetailIcon()
    {
        if (!DetailDrawer.IsOpen || string.IsNullOrWhiteSpace(DetailDrawer.WingetId))
        {
            return;
        }

        (IImage? icon, bool needsLightBackdrop) = ResolveIcon(GetDetailPackage());
        if (icon is not null)
        {
            DetailDrawer.IconBitmap = icon;
            DetailDrawer.NeedsLightBackdrop = needsLightBackdrop;
        }
    }

    private void OnDetailDrawerPropertyChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(StoreDetailDrawerViewModel.IsOpen))
        {
            OnPropertyChanged(nameof(IsDetailDrawerOpen));
        }
    }

    partial void OnCanOpenDesktopChanged(bool value) => SyncDetail();
}
