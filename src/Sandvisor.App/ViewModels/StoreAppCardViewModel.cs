using Avalonia.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using Sandvisor.App.Localization;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;

namespace Sandvisor.App.ViewModels;

/// <summary>
/// A package picked in the software store, wherever it came from: the curated catalog, a WinGet search result,
/// or a package ID typed by the user.
/// </summary>
public sealed record StorePackage(
    string WingetId,
    string DisplayName,
    string? IconKey = null,
    string? Category = null,
    bool NeedsLightBackdrop = false)
{
    public TemplateSoftwareOperationRequest ToOperation(TemplateSoftwareOperationKind kind) =>
        new(WingetId, DisplayName, kind, IconKey: IconKey, Category: Category);
}

/// <summary>
/// One card in the software store.
/// </summary>
public sealed partial class StoreAppCardViewModel : ObservableObject
{
    private readonly SoftwareStoreUsage _usage;
    private readonly string? _communityPublisher;
    private readonly bool _isPackageIdOnly;

    public StoreAppCardViewModel(SoftwareCatalogEntry entry, SoftwareStoreUsage usage)
    {
        Entry = entry;
        Package = new StorePackage(
            entry.WingetId,
            entry.DisplayName,
            entry.IconKey,
            entry.Category,
            entry.NeedsLightBackdrop);
        LatestVersion = entry.LatestVersion;
        NeedsLightBackdrop = entry.NeedsLightBackdrop;
        _usage = usage;
    }

    public StoreAppCardViewModel(WingetCommunityPackage package, SoftwareStoreUsage usage)
    {
        Package = new StorePackage(package.WingetId, package.Name);
        LatestVersion = package.LatestVersion;
        _communityPublisher = package.Publisher;
        _usage = usage;
    }

    /// <summary>
    /// Creates a card for a package ID the user typed that no search result matched.
    /// </summary>
    public StoreAppCardViewModel(string packageId, SoftwareStoreUsage usage)
    {
        Package = new StorePackage(packageId, packageId);
        _isPackageIdOnly = true;
        _usage = usage;
    }

    public StorePackage Package { get; }

    /// <summary>
    /// The curated catalog entry, or <see langword="null"/> for WinGet search results and typed package IDs.
    /// </summary>
    public SoftwareCatalogEntry? Entry { get; }

    public string WingetId => Package.WingetId;

    public string DisplayName => Package.DisplayName;

    public string? LatestVersion { get; }

    public string Publisher
    {
        get
        {
            string? known = Entry?.Publisher ?? _communityPublisher;
            if (!string.IsNullOrWhiteSpace(known))
            {
                return known;
            }

            int dot = WingetId.IndexOf('.', StringComparison.Ordinal);
            return dot > 0 ? WingetId[..dot] : WingetId;
        }
    }

    public string Summary => Entry?.Summary?.Resolve(SandvisorLocalizer.EffectiveLanguage) ?? string.Empty;

    public string Subtitle
    {
        get
        {
            if (_isPackageIdOnly)
            {
                return Loc.Instance.SoftwareStoreDirectIdHint;
            }

            if (Entry is not null)
            {
                return string.IsNullOrWhiteSpace(Summary) ? Publisher : Summary;
            }

            return string.IsNullOrWhiteSpace(LatestVersion) ? WingetId : $"{WingetId}  {LatestVersion}";
        }
    }

    public bool IsSubtitleMono => Entry is null && !_isPackageIdOnly;

    public bool IsSubtitleText => !IsSubtitleMono;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasNoIcon))]
    [NotifyPropertyChangedFor(nameof(ShowLightIconPlate))]
    [NotifyPropertyChangedFor(nameof(ShowBareIcon))]
    public partial IImage? IconBitmap { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowLightIconPlate))]
    [NotifyPropertyChangedFor(nameof(ShowBareIcon))]
    public partial bool NeedsLightBackdrop { get; set; }

    public bool HasNoIcon => IconBitmap is null;

    public bool ShowLightIconPlate => IconBitmap is not null && NeedsLightBackdrop;

    public bool ShowBareIcon => IconBitmap is not null && !NeedsLightBackdrop;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanSelect))]
    [NotifyPropertyChangedFor(nameof(HasUpdate))]
    [NotifyPropertyChangedFor(nameof(ShowUpdateAction))]
    [NotifyPropertyChangedFor(nameof(ShowStatusTag))]
    [NotifyPropertyChangedFor(nameof(UpdateTooltip))]
    public partial bool IsInstalled { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(UpdateTooltip))]
    public partial string? InstalledVersion { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasUpdate))]
    [NotifyPropertyChangedFor(nameof(ShowUpdateAction))]
    [NotifyPropertyChangedFor(nameof(UpdateTooltip))]
    public partial string? AvailableUpdateVersion { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanSelect))]
    [NotifyPropertyChangedFor(nameof(ShowUpdateAction))]
    [NotifyPropertyChangedFor(nameof(ShowStatusTag))]
    [NotifyPropertyChangedFor(nameof(StatusTagText))]
    public partial bool IsQueued { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanSelect))]
    [NotifyPropertyChangedFor(nameof(ShowUpdateAction))]
    public partial bool IsReadOnly { get; set; }

    [ObservableProperty]
    public partial bool IsSelected { get; set; }

    /// <summary>
    /// Gets whether the card can be picked. On the Apps page an installed app can still be picked, because that
    /// only adds it to the page. In the template editor there is nothing left to install.
    /// </summary>
    public bool CanSelect => !IsReadOnly
        && (_usage == SoftwareStoreUsage.AddApps || (!IsInstalled && !IsQueued));

    public bool HasUpdate => IsInstalled && !string.IsNullOrWhiteSpace(AvailableUpdateVersion);

    public bool ShowUpdateAction => HasUpdate && !IsReadOnly && !IsQueued;

    public bool ShowStatusTag => IsInstalled || IsQueued;

    public string StatusTagText => IsQueued
        ? Loc.Instance.AppsWizardQueuedTag
        : Loc.Instance.SoftwareStoreInstalledBadge;

    public string UpdateTooltip => SoftwareStoreViewModel.FormatUpdateTooltip(InstalledVersion, AvailableUpdateVersion);

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Summary));
        OnPropertyChanged(nameof(Subtitle));
        OnPropertyChanged(nameof(StatusTagText));
    }
}

/// <summary>
/// Base type for the rows of the virtualized software store list.
/// </summary>
public abstract class StoreFeedRow;

public sealed class StoreAppPairRow : StoreFeedRow
{
    public StoreAppPairRow(StoreAppCardViewModel left, StoreAppCardViewModel? right)
    {
        Left = left;
        Right = right;
    }

    public StoreAppCardViewModel Left { get; }

    public StoreAppCardViewModel? Right { get; }

    public bool HasRight => Right is not null;
}

/// <summary>
/// Heading above the WinGet search results. Also shows the loading placeholder.
/// </summary>
public sealed class StoreCommunityHeaderRow : StoreFeedRow
{
    public StoreCommunityHeaderRow(SoftwareStoreViewModel owner)
    {
        Owner = owner;
    }

    public SoftwareStoreViewModel Owner { get; }
}
