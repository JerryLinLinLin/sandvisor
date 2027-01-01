using System.Collections.ObjectModel;
using Avalonia.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using Sandvisor.App.Localization;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;

namespace Sandvisor.App.ViewModels;

/// <summary>
/// ViewModel backing the UniGetUI-inspired right slide-over package detail drawer in the
/// Template Software Store modal. Supports curated catalog apps, WinGet community search results,
/// and installed inventory apps (including manual and Windows built-in entries).
/// </summary>
public sealed partial class StoreDetailDrawerViewModel : ObservableObject, IDisposable
{
    private readonly DelayedSkeletonGate _loadingSkeletonGate;
    private SoftwareCatalogEntry? _curatedEntry;
    private long _loadingSkeletonToken;
    private bool _disposed;

    public StoreDetailDrawerViewModel()
    {
        _loadingSkeletonGate = new DelayedSkeletonGate(NotifyLoadingSkeletonChanged);
    }

    public ObservableCollection<string> Tags { get; } = [];

    [ObservableProperty]
    public partial bool IsOpen { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasWingetId))]
    [NotifyPropertyChangedFor(nameof(HasAnyMetadata))]
    [NotifyPropertyChangedFor(nameof(ShowMetadataSection))]
    public partial string? WingetId { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(FallbackGlyph))]
    public partial string DisplayName { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasPublisher))]
    [NotifyPropertyChangedFor(nameof(HasAuthor))]
    [NotifyPropertyChangedFor(nameof(HasAnyMetadata))]
    [NotifyPropertyChangedFor(nameof(ShowMetadataSection))]
    public partial string? Publisher { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasAuthor))]
    [NotifyPropertyChangedFor(nameof(HasAnyMetadata))]
    [NotifyPropertyChangedFor(nameof(ShowMetadataSection))]
    public partial string? Author { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasVersionDisplay))]
    public partial string? VersionDisplay { get; set; }

    [ObservableProperty]
    public partial string SourceLabel { get; set; } = string.Empty;

    [ObservableProperty]
    public partial IImage? IconBitmap { get; set; }

    [ObservableProperty]
    public partial bool NeedsLightBackdrop { get; set; }

    [ObservableProperty]
    public partial bool IsLoading { get; set; }

    [ObservableProperty]
    public partial bool LoadFailed { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasShortDescription))]
    [NotifyPropertyChangedFor(nameof(HasAnyDescription))]
    [NotifyPropertyChangedFor(nameof(ShowDescriptionSection))]
    [NotifyPropertyChangedFor(nameof(HasDistinctDescription))]
    public partial string? ShortDescription { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasDistinctDescription))]
    [NotifyPropertyChangedFor(nameof(HasAnyDescription))]
    [NotifyPropertyChangedFor(nameof(ShowDescriptionSection))]
    public partial string? Description { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasLicense))]
    [NotifyPropertyChangedFor(nameof(HasAnyMetadata))]
    [NotifyPropertyChangedFor(nameof(ShowMetadataSection))]
    public partial string? License { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasLicenseUrl))]
    public partial string? LicenseUrl { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasHomepageUrl))]
    [NotifyPropertyChangedFor(nameof(HomepageDisplayText))]
    [NotifyPropertyChangedFor(nameof(HasAnyMetadata))]
    [NotifyPropertyChangedFor(nameof(ShowMetadataSection))]
    public partial string? HomepageUrl { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasInstallerType))]
    [NotifyPropertyChangedFor(nameof(HasAnyMetadata))]
    [NotifyPropertyChangedFor(nameof(ShowMetadataSection))]
    public partial string? InstallerType { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasArchitecture))]
    [NotifyPropertyChangedFor(nameof(HasAnyMetadata))]
    [NotifyPropertyChangedFor(nameof(ShowMetadataSection))]
    public partial string? Architecture { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasScope))]
    [NotifyPropertyChangedFor(nameof(HasAnyMetadata))]
    [NotifyPropertyChangedFor(nameof(ShowMetadataSection))]
    public partial string? Scope { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasReleaseDate))]
    [NotifyPropertyChangedFor(nameof(HasAnyMetadata))]
    [NotifyPropertyChangedFor(nameof(ShowMetadataSection))]
    public partial string? ReleaseDate { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasInstallerSha256))]
    [NotifyPropertyChangedFor(nameof(InstallerSha256Short))]
    [NotifyPropertyChangedFor(nameof(HasAnyMetadata))]
    [NotifyPropertyChangedFor(nameof(ShowMetadataSection))]
    public partial string? InstallerSha256 { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasInstallerUrl))]
    [NotifyPropertyChangedFor(nameof(HasAnyMetadata))]
    [NotifyPropertyChangedFor(nameof(ShowMetadataSection))]
    public partial string? InstallerUrl { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasManifestWebUrl))]
    [NotifyPropertyChangedFor(nameof(HasAnyMetadata))]
    [NotifyPropertyChangedFor(nameof(ShowMetadataSection))]
    public partial string? ManifestWebUrl { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasReleaseNotes))]
    [NotifyPropertyChangedFor(nameof(ShowReleaseNotesSection))]
    public partial string? ReleaseNotes { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasReleaseNotesUrl))]
    public partial string? ReleaseNotesUrl { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasNoteTip))]
    public partial string? NoteTipText { get; set; }

    [ObservableProperty]
    public partial bool IsManualApp { get; set; }

    [ObservableProperty]
    public partial bool IsBuiltInApp { get; set; }

    [ObservableProperty]
    public partial bool ShowInstallAction { get; set; }

    [ObservableProperty]
    public partial bool ShowSelectedAction { get; set; }

    [ObservableProperty]
    public partial bool ShowUpdateAction { get; set; }

    [ObservableProperty]
    public partial bool ShowInstalledCheck { get; set; }

    [ObservableProperty]
    public partial bool ShowQueuedSpinner { get; set; }

    [ObservableProperty]
    public partial bool ShowUninstallAction { get; set; }

    [ObservableProperty]
    public partial string QueuedTooltip { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string InstalledTooltip { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string UpdateTooltip { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsPackageIdCopied))]
    [NotifyPropertyChangedFor(nameof(IsSha256Copied))]
    public partial string? CopiedFieldKey { get; set; }

    public string FallbackGlyph => DisplayName.Length > 0 ? DisplayName[..1] : "P";

    public bool HasWingetId => !string.IsNullOrWhiteSpace(WingetId);

    public bool HasPublisher => !string.IsNullOrWhiteSpace(Publisher);

    public bool HasAuthor => !string.IsNullOrWhiteSpace(Author)
        && !string.Equals(Author, Publisher, StringComparison.OrdinalIgnoreCase);

    public bool HasVersionDisplay => !string.IsNullOrWhiteSpace(VersionDisplay);

    public bool HasShortDescription => !string.IsNullOrWhiteSpace(ShortDescription);

    public bool HasDistinctDescription =>
        !string.IsNullOrWhiteSpace(Description)
        && !string.Equals(Description.Trim(), ShortDescription?.Trim(), StringComparison.OrdinalIgnoreCase);

    public bool HasAnyDescription => HasShortDescription || HasDistinctDescription;

    public bool IsLoadingPending => _loadingSkeletonGate.IsPending;

    public bool ShowLoadingSkeleton => _loadingSkeletonGate.IsSkeletonVisible;

    public bool ShowDescriptionSection => HasAnyDescription && !IsLoadingPending;

    public bool ShowMetadataSection => HasAnyMetadata && !IsLoadingPending;

    public bool ShowReleaseNotesSection => HasReleaseNotes && !IsLoadingPending;

    public bool ShowTagsSection => HasTags && !IsLoadingPending;

    internal void SetSkeletonTimingsForTesting(TimeSpan showDelay, TimeSpan minHoldDuration)
    {
        _loadingSkeletonGate.ShowDelay = showDelay;
        _loadingSkeletonGate.MinHoldDuration = minHoldDuration;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _loadingSkeletonToken = 0;
        _loadingSkeletonGate.Dispose();
    }

    public bool HasLicense => !string.IsNullOrWhiteSpace(License);

    public bool HasLicenseUrl => IsSafeHttpUrl(LicenseUrl);

    public bool HasHomepageUrl => IsSafeHttpUrl(HomepageUrl);

    public string HomepageDisplayText
    {
        get
        {
            if (string.IsNullOrWhiteSpace(HomepageUrl)
                || !Uri.TryCreate(HomepageUrl.Trim(), UriKind.Absolute, out Uri? uri))
            {
                return string.Empty;
            }

            string host = uri.Host;
            return host.StartsWith("www.", StringComparison.OrdinalIgnoreCase) ? host[4..] : host;
        }
    }

    public bool HasInstallerType => !string.IsNullOrWhiteSpace(InstallerType);

    public bool HasArchitecture => !string.IsNullOrWhiteSpace(Architecture);

    public bool HasScope => !string.IsNullOrWhiteSpace(Scope);

    public bool HasReleaseDate => !string.IsNullOrWhiteSpace(ReleaseDate);

    public bool HasInstallerSha256 => !string.IsNullOrWhiteSpace(InstallerSha256);

    public string InstallerSha256Short =>
        string.IsNullOrWhiteSpace(InstallerSha256)
            ? string.Empty
            : (InstallerSha256.Length > 18 ? $"{InstallerSha256[..18]}…" : InstallerSha256);

    public bool HasInstallerUrl => IsSafeHttpUrl(InstallerUrl);

    public bool HasManifestWebUrl => IsSafeHttpUrl(ManifestWebUrl);

    public bool HasAnyMetadata =>
        HasWingetId
        || HasPublisher
        || HasAuthor
        || HasLicense
        || HasHomepageUrl
        || HasInstallerType
        || HasArchitecture
        || HasScope
        || HasReleaseDate
        || HasInstallerSha256
        || HasInstallerUrl
        || HasManifestWebUrl;

    public bool HasReleaseNotes => !string.IsNullOrWhiteSpace(ReleaseNotes);

    public bool HasReleaseNotesUrl => IsSafeHttpUrl(ReleaseNotesUrl);

    public bool HasNoteTip => !string.IsNullOrWhiteSpace(NoteTipText);

    public bool HasTags => Tags.Count > 0;

    public bool IsPackageIdCopied => string.Equals(CopiedFieldKey, "id", StringComparison.Ordinal);

    public bool IsSha256Copied => string.Equals(CopiedFieldKey, "sha", StringComparison.Ordinal);

    public void BeginOpen(
        string? wingetId,
        string displayName,
        string? publisher,
        string? versionDisplay,
        string? manifestVersion,
        IImage? iconBitmap,
        bool needsLightBackdrop,
        SoftwareCatalogEntry? curatedEntry,
        bool isManualApp,
        bool isBuiltInApp,
        bool willFetchManifest)
    {
        _curatedEntry = curatedEntry;
        WingetId = wingetId;
        DisplayName = displayName;
        Publisher = string.IsNullOrWhiteSpace(publisher) ? null : publisher.Trim();
        Author = null;
        VersionDisplay = string.IsNullOrWhiteSpace(versionDisplay) ? null : versionDisplay.Trim();
        IconBitmap = iconBitmap;
        NeedsLightBackdrop = needsLightBackdrop;
        IsManualApp = isManualApp;
        IsBuiltInApp = isBuiltInApp;
        IsLoading = willFetchManifest;
        LoadFailed = false;
        CopiedFieldKey = null;
        _loadingSkeletonGate.Reset();
        _loadingSkeletonToken = willFetchManifest ? _loadingSkeletonGate.BeginLoad() : 0;

        SourceLabel = isBuiltInApp
            ? Loc.Instance.SoftwareStoreDetailSourceBuiltIn
            : (isManualApp ? Loc.Instance.SoftwareStoreDetailSourceManual : Loc.Instance.SoftwareStoreDetailSourceWinget);

        string lang = SandvisorLocalizer.EffectiveLanguage;
        ShortDescription = curatedEntry?.Summary?.Resolve(lang);
        Description = null;
        License = curatedEntry?.License;
        LicenseUrl = FilterSafeHttpUrl(curatedEntry?.LicenseUrl);
        HomepageUrl = FilterSafeHttpUrl(curatedEntry?.HomepageUrl);
        InstallerType = null;
        Architecture = null;
        Scope = null;
        ReleaseDate = null;
        InstallerSha256 = null;
        InstallerUrl = null;
        string? cleanManifestVer = string.IsNullOrWhiteSpace(manifestVersion) ? null : manifestVersion.Trim();
        ManifestWebUrl = FilterSafeHttpUrl(
            !isManualApp && !isBuiltInApp && !string.IsNullOrWhiteSpace(wingetId)
                ? Core.Software.WingetMergedManifestParser.BuildGitHubManifestUrl(wingetId, cleanManifestVer)
                : null);
        ReleaseNotes = null;
        ReleaseNotesUrl = null;
        NoteTipText = curatedEntry?.NoteTip?.Resolve(lang);
        Tags.Clear();
        OnPropertyChanged(nameof(HasTags));
        OnPropertyChanged(nameof(ShowTagsSection));
        IsOpen = true;
    }

    public void ApplyManifestDetails(WingetPackageDetails details, string? installedVersion, string? availableUpdateVersion)
    {
        IsLoading = false;
        LoadFailed = false;

        if (!string.IsNullOrWhiteSpace(details.PackageName) && string.IsNullOrWhiteSpace(DisplayName))
        {
            DisplayName = details.PackageName;
        }

        if (!string.IsNullOrWhiteSpace(details.Publisher))
        {
            Publisher = details.Publisher;
        }

        Author = details.Author;

        if (!string.IsNullOrWhiteSpace(installedVersion) && !string.IsNullOrWhiteSpace(availableUpdateVersion))
        {
            VersionDisplay = $"{installedVersion} → {availableUpdateVersion}";
        }
        else if (!string.IsNullOrWhiteSpace(installedVersion))
        {
            VersionDisplay = installedVersion;
        }
        else if (!string.IsNullOrWhiteSpace(details.PackageVersion))
        {
            VersionDisplay = details.PackageVersion;
        }

        if (!string.IsNullOrWhiteSpace(details.ShortDescription))
        {
            ShortDescription = details.ShortDescription;
        }

        Description = details.Description;
        if (!string.IsNullOrWhiteSpace(details.License))
        {
            License = details.License;
        }

        LicenseUrl = FilterSafeHttpUrl(details.LicenseUrl) ?? LicenseUrl;
        HomepageUrl = FilterSafeHttpUrl(details.PackageUrl) ?? FilterSafeHttpUrl(details.PublisherUrl) ?? HomepageUrl;
        InstallerType = details.InstallerType;
        Architecture = details.Architecture;
        Scope = details.Scope;
        ReleaseDate = details.ReleaseDate;
        InstallerSha256 = details.InstallerSha256;
        InstallerUrl = FilterSafeHttpUrl(details.InstallerUrl);
        ManifestWebUrl = FilterSafeHttpUrl(details.ManifestWebUrl) ?? ManifestWebUrl;
        ReleaseNotes = details.ReleaseNotes;
        ReleaseNotesUrl = FilterSafeHttpUrl(details.ReleaseNotesUrl);

        Tags.Clear();
        if (details.Tags is { Count: > 0 } tags)
        {
            for (int i = 0; i < tags.Count; i++)
            {
                Tags.Add(tags[i]);
            }
        }

        OnPropertyChanged(nameof(HasTags));
        OnPropertyChanged(nameof(ShowTagsSection));
        long completedToken = _loadingSkeletonToken;
        _loadingSkeletonToken = 0;
        if (completedToken > 0)
        {
            _loadingSkeletonGate.EndLoad(completedToken, allowMinHold: true);
        }
    }

    public void MarkLoadFailed()
    {
        IsLoading = false;
        LoadFailed = true;
        long completedToken = _loadingSkeletonToken;
        _loadingSkeletonToken = 0;
        if (completedToken > 0)
        {
            _loadingSkeletonGate.EndLoad(completedToken, allowMinHold: false);
        }
    }

    public void Close()
    {
        IsOpen = false;
        IsLoading = false;
        LoadFailed = false;
        CopiedFieldKey = null;
        _loadingSkeletonToken = 0;
        _loadingSkeletonGate.Reset();
    }

    private void NotifyLoadingSkeletonChanged()
    {
        OnPropertyChanged(nameof(IsLoadingPending));
        OnPropertyChanged(nameof(ShowLoadingSkeleton));
        OnPropertyChanged(nameof(ShowDescriptionSection));
        OnPropertyChanged(nameof(ShowMetadataSection));
        OnPropertyChanged(nameof(ShowReleaseNotesSection));
        OnPropertyChanged(nameof(ShowTagsSection));
    }

    public void RefreshLocalizedText()
    {
        if (!IsOpen)
        {
            return;
        }

        SourceLabel = IsBuiltInApp
            ? Loc.Instance.SoftwareStoreDetailSourceBuiltIn
            : (IsManualApp ? Loc.Instance.SoftwareStoreDetailSourceManual : Loc.Instance.SoftwareStoreDetailSourceWinget);

        if (_curatedEntry is not null)
        {
            string lang = SandvisorLocalizer.EffectiveLanguage;
            NoteTipText = _curatedEntry.NoteTip?.Resolve(lang);
            if (_curatedEntry.Summary is not null && !HasDistinctDescription)
            {
                ShortDescription = _curatedEntry.Summary.Resolve(lang);
            }
        }
    }

    public static bool IsSafeHttpUrl(string? rawUrl) => FilterSafeHttpUrl(rawUrl) is not null;

    public static string? FilterSafeHttpUrl(string? rawUrl)
    {
        if (string.IsNullOrWhiteSpace(rawUrl))
        {
            return null;
        }

        string trimmed = rawUrl.Trim();
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out Uri? uri))
        {
            return null;
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
            && !string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        if (string.IsNullOrWhiteSpace(uri.Host) || uri.IsLoopback)
        {
            return null;
        }

        return uri.AbsoluteUri;
    }
}
