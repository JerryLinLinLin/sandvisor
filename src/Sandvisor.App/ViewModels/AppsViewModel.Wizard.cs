using System.Collections.ObjectModel;
using Avalonia.Media.Imaging;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Software;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.ViewModels;

public sealed record WizardTemplateOption(
    string TemplateId,
    string Name,
    int DependentSandboxCount)
{
    public string DisplayLabel => DependentSandboxCount > 0
        ? $"{Name} ({DependentSandboxCount})"
        : Name;
}

public sealed record WizardBaseImageOption(string BaseImageId, string Name);

public sealed partial class WizardCategoryOption : ObservableObject
{
    public WizardCategoryOption(string categoryKey, string displayName, IconKind iconKind, bool isSelected = false)
    {
        CategoryKey = categoryKey;
        DisplayName = displayName;
        IconKind = iconKind;
        IsSelected = isSelected;
    }

    public string CategoryKey { get; }

    public string DisplayName { get; }

    public IconKind IconKind { get; }

    [ObservableProperty]
    public partial bool IsSelected { get; set; }
}

public sealed partial class AddAppStoreCardViewModel : ObservableObject
{
    public AddAppStoreCardViewModel(
        string wingetId,
        string displayName,
        string category,
        string summary,
        string? iconKey,
        bool needsLightBackdrop,
        bool isAlreadyInstalled,
        bool isSelected)
    {
        WingetId = wingetId;
        DisplayName = displayName;
        Category = category;
        Summary = summary;
        IconKey = iconKey;
        NeedsLightBackdrop = needsLightBackdrop;
        IsAlreadyInstalled = isAlreadyInstalled;
        IsSelected = isSelected;
    }

    public string WingetId { get; }

    public string DisplayName { get; }

    public string Category { get; }

    public string Summary { get; }

    public string? IconKey { get; }

    public bool NeedsLightBackdrop { get; }

    [ObservableProperty]
    public partial bool IsAlreadyInstalled { get; set; }

    [ObservableProperty]
    public partial bool IsSelected { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasIcon))]
    [NotifyPropertyChangedFor(nameof(HasNoIcon))]
    [NotifyPropertyChangedFor(nameof(ShowLightIconPlate))]
    [NotifyPropertyChangedFor(nameof(ShowBareIcon))]
    public partial Bitmap? IconBitmap { get; set; }

    public bool HasIcon => IconBitmap is not null;

    public bool HasNoIcon => IconBitmap is null;

    public bool ShowLightIconPlate => HasIcon && NeedsLightBackdrop;

    public bool ShowBareIcon => HasIcon && !NeedsLightBackdrop;
}

public sealed partial class WizardInstallStepItem : ObservableObject
{
    public WizardInstallStepItem(string labelKey)
    {
        LabelKey = labelKey;
        Label = Loc.GetApp(labelKey);
    }

    public string LabelKey { get; }

    [ObservableProperty]
    public partial string Label { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsPending))]
    public partial bool IsCompleted { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsPending))]
    public partial bool IsActive { get; set; }

    public bool IsPending => !IsCompleted && !IsActive;

    public void RefreshLocalizedText() => Label = Loc.GetApp(LabelKey);
}

public sealed partial class AppsViewModel
{
    private CancellationTokenSource? _wizardInstallCts;
    private bool _wizardActiveTemplateBuild;
    private string? _wizardActiveSoftwareJobTemplateId;
    private readonly HashSet<string> _wizardSelectedWingetIds = new(StringComparer.OrdinalIgnoreCase);
    private NetworkProfileConfig? _wizardCustomNetwork;
    private string? _wizardCompletedFirstAppId;
    private string? _wizardCompletedFirstAppName;

    public ObservableCollection<WizardTemplateOption> WizardTemplateOptions { get; } = [];

    public ObservableCollection<WizardBaseImageOption> WizardBaseImageOptions { get; } = [];

    public ObservableCollection<WizardCategoryOption> WizardCategories { get; } = [];

    public ObservableCollection<AddAppStoreCardViewModel> WizardStoreCards { get; } = [];

    public ObservableCollection<WizardInstallStepItem> WizardProgressSteps { get; } = [];

    [ObservableProperty]
    public partial bool IsAddAppWizardOpen { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsWizardStep1))]
    [NotifyPropertyChangedFor(nameof(IsWizardStep2))]
    [NotifyPropertyChangedFor(nameof(IsWizardStep3))]
    [NotifyPropertyChangedFor(nameof(IsWizardStep1Done))]
    [NotifyPropertyChangedFor(nameof(IsWizardStep2Done))]
    [NotifyPropertyChangedFor(nameof(IsWizardStep3Done))]
    [NotifyPropertyChangedFor(nameof(IsWizardInstallRunning))]
    public partial int WizardStep { get; set; } = 1;

    public bool IsWizardStep1 => WizardStep == 1;

    public bool IsWizardStep2 => WizardStep == 2;

    public bool IsWizardStep3 => WizardStep == 3;

    public bool IsWizardStep1Done => WizardStep > 1;

    public bool IsWizardStep2Done => WizardStep > 2;

    public bool IsWizardStep3Done => WizardStep == 3 && IsWizardInstallCompleted;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsWizardTemplateExisting))]
    [NotifyPropertyChangedFor(nameof(IsWizardTemplateNew))]
    [NotifyPropertyChangedFor(nameof(CanWizardAdvanceFromStep1))]
    [NotifyPropertyChangedFor(nameof(ShowWizardReadOnlyCloneHint))]
    [NotifyPropertyChangedFor(nameof(WizardReadOnlyCloneHint))]
    [NotifyPropertyChangedFor(nameof(WizardStep1FooterHint))]
    [NotifyPropertyChangedFor(nameof(WizardStep2PrimaryLabel))]
    public partial bool WizardCreateNewTemplate { get; set; }

    public bool IsWizardTemplateExisting => !WizardCreateNewTemplate;

    public bool IsWizardTemplateNew => WizardCreateNewTemplate;

    public bool HasWizardExistingTemplates => WizardTemplateOptions.Count > 0;

    public string? WizardExistingTemplateDisabledTooltip => HasWizardExistingTemplates
        ? null
        : Loc.Instance.AppsWizardTemplateNoExistingHint;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanWizardAdvanceFromStep1))]
    [NotifyPropertyChangedFor(nameof(ShowWizardReadOnlyCloneHint))]
    [NotifyPropertyChangedFor(nameof(WizardReadOnlyCloneHint))]
    [NotifyPropertyChangedFor(nameof(WizardStep1FooterHint))]
    [NotifyPropertyChangedFor(nameof(WizardStep2PrimaryLabel))]
    public partial WizardTemplateOption? WizardSelectedTemplate { get; set; }

    [ObservableProperty]
    public partial string WizardNewTemplateName { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanWizardAdvanceFromStep1))]
    public partial WizardBaseImageOption? WizardSelectedBaseImage { get; set; }

    [ObservableProperty]
    public partial string WizardSelectedCategoryKey { get; set; } = "all";

    [ObservableProperty]
    public partial string WizardStoreSearch { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanWizardAdvanceFromStep1))]
    [NotifyPropertyChangedFor(nameof(WizardSelectedCountText))]
    [NotifyPropertyChangedFor(nameof(WizardStep1FooterHint))]
    [NotifyPropertyChangedFor(nameof(WizardStep2PrimaryLabel))]
    public partial int WizardSelectedCount { get; set; }

    public bool CanWizardAdvanceFromStep1 => WizardSelectedCount > 0
        && (WizardCreateNewTemplate
            ? (!string.IsNullOrWhiteSpace(WizardNewTemplateName) && WizardSelectedBaseImage is not null)
            : WizardSelectedTemplate is not null);

    public string WizardSelectedCountText => Loc.FormatApp("Apps.WizardSelectedCountFormat", WizardSelectedCount);

    public bool ShowWizardReadOnlyCloneHint => !WizardCreateNewTemplate
        && WizardSelectedTemplate is { DependentSandboxCount: > 0 }
        && !AreAllWizardSelectionsAlreadyInstalled();

    public string WizardReadOnlyCloneHint => WizardSelectedTemplate is { DependentSandboxCount: > 0 }
        ? Loc.FormatApp("Apps.WizardTemplateReadOnlyHintFormat", WizardSelectedTemplate.DependentSandboxCount)
        : string.Empty;

    public string WizardStep1FooterHint => AreAllWizardSelectionsAlreadyInstalled()
        ? Loc.Instance.AppsWizardAlreadyInstalledFooter
        : Loc.Instance.AppsWizardWillInstallFooter;

    public string WizardStep2PrimaryLabel => AreAllWizardSelectionsAlreadyInstalled()
        ? Loc.Instance.AppsWizardAddButton
        : Loc.Instance.AppsWizardInstallButton;

    // Step 2 setup options
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsWizardLifeAsk))]
    [NotifyPropertyChangedFor(nameof(IsWizardLifeTemp))]
    [NotifyPropertyChangedFor(nameof(IsWizardLifePersist))]
    public partial AppLaunchModePreference WizardDefaultLaunchMode { get; set; } = AppLaunchModePreference.Ephemeral;

    public bool IsWizardLifeAsk => WizardDefaultLaunchMode == AppLaunchModePreference.Ask;

    public bool IsWizardLifeTemp => WizardDefaultLaunchMode == AppLaunchModePreference.Ephemeral;

    public bool IsWizardLifePersist => WizardDefaultLaunchMode == AppLaunchModePreference.Persistent;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsWizardNetOffline))]
    [NotifyPropertyChangedFor(nameof(IsWizardNetInternet))]
    [NotifyPropertyChangedFor(nameof(IsWizardNetCustom))]
    public partial NetworkIsolationMode WizardNetworkMode { get; set; } = NetworkIsolationMode.InternetOnly;

    public bool IsWizardNetOffline => WizardNetworkMode == NetworkIsolationMode.AirGapped;

    public bool IsWizardNetInternet => WizardNetworkMode == NetworkIsolationMode.InternetOnly;

    public bool IsWizardNetCustom => WizardNetworkMode is NetworkIsolationMode.StandardNat or NetworkIsolationMode.Transparent or NetworkIsolationMode.VpnTunnel;

    [ObservableProperty]
    public partial bool WizardBehaviorMonitoring { get; set; }

    [ObservableProperty]
    public partial bool WizardCreateDesktopShortcut { get; set; } = true;

    [ObservableProperty]
    public partial bool WizardCreateStartMenuShortcut { get; set; } = true;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasWizardPreviewIcon))]
    [NotifyPropertyChangedFor(nameof(ShowWizardPreviewLightPlate))]
    [NotifyPropertyChangedFor(nameof(ShowWizardPreviewBareIcon))]
    public partial Bitmap? WizardPreviewAppIcon { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowWizardPreviewLightPlate))]
    [NotifyPropertyChangedFor(nameof(ShowWizardPreviewBareIcon))]
    public partial bool WizardPreviewNeedsLightBackdrop { get; set; }

    public bool HasWizardPreviewIcon => WizardPreviewAppIcon is not null;

    public bool ShowWizardPreviewLightPlate => HasWizardPreviewIcon && WizardPreviewNeedsLightBackdrop;

    public bool ShowWizardPreviewBareIcon => HasWizardPreviewIcon && !WizardPreviewNeedsLightBackdrop;

    [ObservableProperty]
    public partial string WizardSelectedSummaryText { get; set; } = string.Empty;

    // Step 3 install state
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsWizardInstallRunning))]
    public partial bool IsWizardInstallInFlight { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsWizardStep3Done))]
    [NotifyPropertyChangedFor(nameof(IsWizardInstallRunning))]
    [NotifyPropertyChangedFor(nameof(ShowWizardLaunchNowButton))]
    [NotifyPropertyChangedFor(nameof(WizardLaunchNowLabel))]
    public partial bool IsWizardInstallCompleted { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasWizardInstallError))]
    [NotifyPropertyChangedFor(nameof(IsWizardInstallRunning))]
    public partial string? WizardInstallError { get; set; }

    public bool HasWizardInstallError => !string.IsNullOrWhiteSpace(WizardInstallError);

    public bool IsWizardInstallRunning => IsWizardInstallInFlight && WizardStep == 3 && !IsWizardInstallCompleted && !HasWizardInstallError;

    public bool ShowWizardLaunchNowButton => IsWizardInstallCompleted && !string.IsNullOrWhiteSpace(_wizardCompletedFirstAppId);

    public string WizardLaunchNowLabel => string.IsNullOrWhiteSpace(_wizardCompletedFirstAppName)
        ? Loc.Instance.AppsLaunchAction
        : Loc.FormatApp("Apps.WizardLaunchNowFormat", _wizardCompletedFirstAppName);

    [ObservableProperty]
    public partial bool IsBackgroundAppInstallActive { get; set; }

    [ObservableProperty]
    public partial string BackgroundAppInstallLabel { get; set; } = string.Empty;

    private void InitializeWizardState()
    {
        RebuildWizardCategories();
    }

    private void DisposeWizard()
    {
        _wizardInstallCts?.Cancel();
        _wizardInstallCts?.Dispose();
        _wizardInstallCts = null;
    }

    private void RebuildWizardCategories()
    {
        WizardCategories.Clear();
        (string Key, string LabelKey, IconKind Icon)[] standard =
        [
            (CuratedSoftwareCatalogDefaults.CategoryIds.All, "SoftwareStore.CatAll", IconKind.LayoutGrid),
            (CuratedSoftwareCatalogDefaults.CategoryIds.Browser, "SoftwareStore.CatBrowsers", IconKind.Globe),
            (CuratedSoftwareCatalogDefaults.CategoryIds.Dev, "SoftwareStore.CatDev", IconKind.Code),
            (CuratedSoftwareCatalogDefaults.CategoryIds.Ai, "SoftwareStore.CatAi", IconKind.Sparkles),
            (CuratedSoftwareCatalogDefaults.CategoryIds.Office, "SoftwareStore.CatOffice", IconKind.FileText),
            (CuratedSoftwareCatalogDefaults.CategoryIds.Messaging, "SoftwareStore.CatCommunication", IconKind.MessageSquare),
            (CuratedSoftwareCatalogDefaults.CategoryIds.Security, "SoftwareStore.CatSecurity", IconKind.Shield),
            (CuratedSoftwareCatalogDefaults.CategoryIds.Media, "SoftwareStore.CatMedia", IconKind.Film),
            (CuratedSoftwareCatalogDefaults.CategoryIds.Creative, "SoftwareStore.CatCreative", IconKind.Palette),
            (CuratedSoftwareCatalogDefaults.CategoryIds.Network, "SoftwareStore.CatNetwork", IconKind.Cloud),
            (CuratedSoftwareCatalogDefaults.CategoryIds.Util, "SoftwareStore.CatUtilities", IconKind.Wrench),
        ];

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < standard.Length; i++)
        {
            (string key, string labelKey, IconKind icon) = standard[i];
            seen.Add(key);
            WizardCategories.Add(new WizardCategoryOption(
                key,
                Loc.HasAppKey(labelKey) ? Loc.GetApp(labelKey) : key,
                icon,
                string.Equals(WizardSelectedCategoryKey, key, StringComparison.OrdinalIgnoreCase)));
        }

        SoftwareCatalogManifest manifest = _catalog.CurrentManifest;
        for (int i = 0; i < manifest.Entries.Count; i++)
        {
            string cat = manifest.Entries[i].Category;
            if (!string.IsNullOrWhiteSpace(cat) && seen.Add(cat))
            {
                WizardCategories.Add(new WizardCategoryOption(
                    cat,
                    cat,
                    IconKind.Package,
                    string.Equals(WizardSelectedCategoryKey, cat, StringComparison.OrdinalIgnoreCase)));
            }
        }
    }

    private void RefreshWizardTemplatesFromState(SandvisorStateDocument state)
    {
        string? prevTplId = WizardSelectedTemplate?.TemplateId;
        var desiredTemplates = new List<WizardTemplateOption>();

        for (int i = 0; i < state.Templates.Count; i++)
        {
            SoftwareTemplateRecord tpl = state.Templates[i];
            if (!tpl.IsSealedReadOnly || GuestEnvironmentCompatibility.IsTemplateOutdated(state, tpl))
            {
                continue;
            }

            // Count both persistent profiles and currently running ephemeral sandboxes referencing this template.
            var dependentIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int s = 0; s < state.Sandboxes.Count; s++)
            {
                if (string.Equals(state.Sandboxes[s].TemplateId, tpl.Id, StringComparison.OrdinalIgnoreCase))
                {
                    dependentIds.Add(state.Sandboxes[s].Id);
                }
            }

            for (int r = 0; r < _lastRunning.Count; r++)
            {
                if (!_lastRunning[r].IsTemplateMaintenance
                    && string.Equals(_lastRunning[r].TemplateId, tpl.Id, StringComparison.OrdinalIgnoreCase))
                {
                    dependentIds.Add(_lastRunning[r].SandboxId);
                }
            }

            desiredTemplates.Add(new WizardTemplateOption(tpl.Id, tpl.Name, dependentIds.Count));
        }

        bool templatesChanged = desiredTemplates.Count != WizardTemplateOptions.Count;
        if (!templatesChanged)
        {
            for (int i = 0; i < desiredTemplates.Count; i++)
            {
                if (desiredTemplates[i] != WizardTemplateOptions[i])
                {
                    templatesChanged = true;
                    break;
                }
            }
        }

        if (templatesChanged)
        {
            WizardTemplateOptions.Clear();
            for (int i = 0; i < desiredTemplates.Count; i++)
            {
                WizardTemplateOptions.Add(desiredTemplates[i]);
            }

            WizardSelectedTemplate = WizardTemplateOptions.FirstOrDefault(
                    t => string.Equals(t.TemplateId, prevTplId, StringComparison.OrdinalIgnoreCase))
                ?? WizardTemplateOptions.FirstOrDefault(
                    t => string.Equals(t.TemplateId, state.Settings.DefaultTemplateId, StringComparison.OrdinalIgnoreCase))
                ?? WizardTemplateOptions.FirstOrDefault();

            OnPropertyChanged(nameof(HasWizardExistingTemplates));
            OnPropertyChanged(nameof(WizardExistingTemplateDisabledTooltip));
            OnPropertyChanged(nameof(CanWizardAdvanceFromStep1));
        }

        string? prevBaseId = WizardSelectedBaseImage?.BaseImageId;
        var desiredBaseImages = new List<WizardBaseImageOption>();
        for (int i = 0; i < state.BaseImages.Count; i++)
        {
            BaseImageRecord img = state.BaseImages[i];
            if (!GuestEnvironmentCompatibility.IsBaseImageOutdated(img))
            {
                desiredBaseImages.Add(new WizardBaseImageOption(img.Id, img.Name));
            }
        }

        bool baseImagesChanged = desiredBaseImages.Count != WizardBaseImageOptions.Count;
        if (!baseImagesChanged)
        {
            for (int i = 0; i < desiredBaseImages.Count; i++)
            {
                if (desiredBaseImages[i] != WizardBaseImageOptions[i])
                {
                    baseImagesChanged = true;
                    break;
                }
            }
        }

        if (baseImagesChanged)
        {
            WizardBaseImageOptions.Clear();
            for (int i = 0; i < desiredBaseImages.Count; i++)
            {
                WizardBaseImageOptions.Add(desiredBaseImages[i]);
            }

            WizardSelectedBaseImage = WizardBaseImageOptions.FirstOrDefault(
                    b => string.Equals(b.BaseImageId, prevBaseId, StringComparison.OrdinalIgnoreCase))
                ?? WizardBaseImageOptions.FirstOrDefault();
        }
    }

    [RelayCommand]
    private void OpenAddAppWizard()
    {
        if (IsBackgroundAppInstallActive || IsWizardInstallRunning)
        {
            // Resume the active background installation progress view instead of corrupting in-flight state.
            IsAddAppWizardOpen = true;
            return;
        }

        if (!CanAddApps)
        {
            return;
        }

        _ = _catalog.RefreshCatalogAsync();
        _catalog.EnsureAllStoreIconsDownloaded(CuratedSoftwareCatalogDefaults.CategoryIds.All);
        RebuildWizardCategories();

        WizardStep = 1;
        _wizardSelectedWingetIds.Clear();
        WizardSelectedCount = 0;
        WizardStoreSearch = string.Empty;
        WizardSelectedCategoryKey = "all";
        for (int i = 0; i < WizardCategories.Count; i++)
        {
            WizardCategories[i].IsSelected = string.Equals(WizardCategories[i].CategoryKey, "all", StringComparison.OrdinalIgnoreCase);
        }
        WizardCreateNewTemplate = WizardTemplateOptions.Count == 0;
        WizardNewTemplateName = string.Empty;
        WizardDefaultLaunchMode = AppLaunchModePreference.Ephemeral;
        WizardNetworkMode = _lastState?.Settings.DefaultNetworkMode ?? NetworkIsolationMode.InternetOnly;
        _wizardCustomNetwork = null;
        WizardBehaviorMonitoring = false; // Always OFF by default for Apps
        WizardCreateDesktopShortcut = true;
        WizardCreateStartMenuShortcut = true;
        IsWizardInstallCompleted = false;
        WizardInstallError = null;
        _wizardCompletedFirstAppId = null;
        _wizardCompletedFirstAppName = null;
        WizardProgressSteps.Clear();

        RebuildWizardStoreCards();
        IsAddAppWizardOpen = true;
    }

    [RelayCommand]
    private void CloseAddAppWizard()
    {
        if (IsWizardInstallRunning)
        {
            RunWizardInBackground();
            return;
        }

        IsAddAppWizardOpen = false;
    }

    [RelayCommand]
    private async Task CancelAddAppWizardAsync()
    {
        bool cancelTemplateBuild = _wizardActiveTemplateBuild;
        string? activeJobTemplateId = _wizardActiveSoftwareJobTemplateId;
        _wizardInstallCts?.Cancel();
        IsWizardInstallInFlight = false;
        IsBackgroundAppInstallActive = false;
        BackgroundAppInstallLabel = string.Empty;
        WizardStep = 1;
        IsAddAppWizardOpen = false;

        try
        {
            if (cancelTemplateBuild)
            {
                _ = await _backend.SendAsync(
                    new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.CancelTemplateBuild));
            }
            else if (!string.IsNullOrWhiteSpace(activeJobTemplateId))
            {
                _ = await _backend.SendAsync(
                    new IpcRequest(
                        Guid.NewGuid().ToString("N"),
                        IpcCommands.ModifyTemplateSoftwareJob,
                        ModifyTemplateSoftwareJob: new ModifyTemplateSoftwareJobRequest(activeJobTemplateId, "cancel")));
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Best-effort cancellation on backend.
            _ = ex;
        }
    }

    [RelayCommand]
    private void RunWizardInBackground()
    {
        IsBackgroundAppInstallActive = true;
        IsAddAppWizardOpen = false;
        _ui.ShowInfoToast(
            Loc.GetApp("Apps.ToastBackgroundInstall"),
            Loc.GetApp("Apps.ToastBackgroundInstallBody"));
    }

    [RelayCommand]
    private void SelectWizardTemplateExisting()
    {
        if (WizardTemplateOptions.Count > 0)
        {
            WizardCreateNewTemplate = false;
            RebuildWizardStoreCards();
        }
    }

    [RelayCommand]
    private void SelectWizardTemplateNew()
    {
        WizardCreateNewTemplate = true;
        RebuildWizardStoreCards();
        _catalog.EnsureAllStoreIconsDownloaded(WizardSelectedCategoryKey);
    }

    [RelayCommand]
    private void SelectWizardCategory(WizardCategoryOption? option)
    {
        if (option is null)
        {
            return;
        }

        WizardSelectedCategoryKey = option.CategoryKey;
        for (int i = 0; i < WizardCategories.Count; i++)
        {
            WizardCategories[i].IsSelected = string.Equals(
                WizardCategories[i].CategoryKey,
                WizardSelectedCategoryKey,
                StringComparison.OrdinalIgnoreCase);
        }

        RebuildWizardStoreCards();
        _catalog.EnsureAllStoreIconsDownloaded(WizardSelectedCategoryKey);
    }

    [RelayCommand]
    private void ToggleWizardStoreCard(AddAppStoreCardViewModel? card)
    {
        if (card is null)
        {
            return;
        }

        if (_wizardSelectedWingetIds.Contains(card.WingetId))
        {
            _wizardSelectedWingetIds.Remove(card.WingetId);
            card.IsSelected = false;
        }
        else
        {
            _wizardSelectedWingetIds.Add(card.WingetId);
            card.IsSelected = true;
        }

        WizardSelectedCount = _wizardSelectedWingetIds.Count;
        OnPropertyChanged(nameof(ShowWizardReadOnlyCloneHint));
        OnPropertyChanged(nameof(WizardReadOnlyCloneHint));
    }

    partial void OnWizardStoreSearchChanged(string value) => RebuildWizardStoreCards();

    partial void OnWizardSelectedTemplateChanged(WizardTemplateOption? value) => RebuildWizardStoreCards();

    partial void OnWizardNewTemplateNameChanged(string value) => OnPropertyChanged(nameof(CanWizardAdvanceFromStep1));

    [RelayCommand]
    private void WizardGoNext()
    {
        if (!CanWizardAdvanceFromStep1)
        {
            return;
        }

        List<SoftwareCatalogEntry> picked = GetPickedCatalogEntries();
        if (picked.Count > 0)
        {
            WizardPreviewAppIcon = _catalog.TryGetStoreIcon(picked[0].IconKey);
            WizardPreviewNeedsLightBackdrop = picked[0].NeedsLightBackdrop;
            WizardSelectedSummaryText = string.Join(", ", picked.Select(static p => p.DisplayName));
        }

        WizardStep = 2;
    }

    [RelayCommand]
    private void WizardGoBack()
    {
        if (WizardStep == 2)
        {
            WizardStep = 1;
        }
    }

    [RelayCommand]
    private void SetWizardLifeAsk() => WizardDefaultLaunchMode = AppLaunchModePreference.Ask;

    [RelayCommand]
    private void SetWizardLifeTemp() => WizardDefaultLaunchMode = AppLaunchModePreference.Ephemeral;

    [RelayCommand]
    private void SetWizardLifePersist() => WizardDefaultLaunchMode = AppLaunchModePreference.Persistent;

    [RelayCommand]
    private void SetWizardNetOffline()
    {
        WizardNetworkMode = NetworkIsolationMode.AirGapped;
        _wizardCustomNetwork = new NetworkProfileConfig(NetworkIsolationMode.AirGapped);
    }

    [RelayCommand]
    private void SetWizardNetInternet()
    {
        WizardNetworkMode = NetworkIsolationMode.InternetOnly;
        _wizardCustomNetwork = new NetworkProfileConfig(NetworkIsolationMode.InternetOnly);
    }

    [RelayCommand]
    private async Task OpenWizardCustomNetworkAsync()
    {
        NetworkProfileConfig seed = _wizardCustomNetwork ?? new NetworkProfileConfig(NetworkIsolationMode.StandardNat);
        await _openCustomNetworkAsync(seed, applied =>
        {
            _wizardCustomNetwork = applied;
            WizardNetworkMode = applied.Mode;
        });
    }

    [RelayCommand]
    private async Task StartWizardInstallAsync()
    {
        List<SoftwareCatalogEntry> picked = GetPickedCatalogEntries();
        if (picked.Count == 0)
        {
            return;
        }

        bool alreadyInstalled = AreAllWizardSelectionsAlreadyInstalled();
        bool createNewTpl = WizardCreateNewTemplate;
        bool needsClone = !createNewTpl && !alreadyInstalled && WizardSelectedTemplate is { DependentSandboxCount: > 0 };

        WizardInstallError = null;
        IsWizardInstallCompleted = false;
        IsWizardInstallInFlight = true;
        WizardStep = 3;
        WizardProgressSteps.Clear();

        if (!alreadyInstalled)
        {
            WizardProgressSteps.Add(new WizardInstallStepItem(
                createNewTpl
                    ? "Apps.WizardProgressStepCreate"
                    : needsClone
                        ? "Apps.WizardProgressStepClone"
                        : "Apps.WizardProgressStepTemplate"));
            WizardProgressSteps.Add(new WizardInstallStepItem("Apps.WizardProgressStepInstall"));
            WizardProgressSteps.Add(new WizardInstallStepItem("Apps.WizardProgressStepFinalize"));
        }

        WizardProgressSteps.Add(new WizardInstallStepItem("Apps.WizardProgressStepShortcuts"));
        BackgroundAppInstallLabel = string.Join(", ", picked.Select(static p => p.DisplayName));

        _wizardInstallCts?.Cancel();
        _wizardInstallCts?.Dispose();
        var cts = new CancellationTokenSource();
        _wizardInstallCts = cts;
        CancellationToken ct = cts.Token;

        try
        {
            string? targetTemplateId = WizardSelectedTemplate?.TemplateId;
            int stepIndex = 0;

            if (!alreadyInstalled)
            {
                MarkWizardStepActive(stepIndex);

                if (createNewTpl)
                {
                    if (WizardSelectedBaseImage is null)
                    {
                        throw new InvalidOperationException(Loc.Instance.CommonError);
                    }

                    IpcResponse createResp = await _backend.SendAsync(
                        new IpcRequest(
                            Guid.NewGuid().ToString("N"),
                            IpcCommands.CreateTemplate,
                            CreateTemplate: new CreateTemplateRequest(
                                Name: WizardNewTemplateName.Trim(),
                                Description: string.Empty,
                                BaseImageId: WizardSelectedBaseImage.BaseImageId)),
                        ct);

                    if (!createResp.Success)
                    {
                        throw new InvalidOperationException(createResp.ErrorMessage ?? Loc.Instance.CommonError);
                    }

                    _wizardActiveTemplateBuild = true;
                    try
                    {
                        targetTemplateId = await WaitForTemplateBuildCompletionAsync(createResp.Template?.Id, ct);
                    }
                    finally
                    {
                        _wizardActiveTemplateBuild = false;
                    }
                }
                else if (needsClone && !string.IsNullOrWhiteSpace(targetTemplateId))
                {
                    string cloneName = $"{WizardSelectedTemplate!.Name} ({picked[0].DisplayName})";
                    IpcResponse cloneResp = await _backend.SendAsync(
                        new IpcRequest(
                            Guid.NewGuid().ToString("N"),
                            IpcCommands.CloneTemplate,
                            TemplateId: targetTemplateId,
                            Name: cloneName),
                        ct);
                    if (!cloneResp.Success || cloneResp.Template is null)
                    {
                        throw new InvalidOperationException(cloneResp.ErrorMessage ?? Loc.Instance.CommonError);
                    }

                    targetTemplateId = cloneResp.Template.Id;
                }

                if (string.IsNullOrWhiteSpace(targetTemplateId))
                {
                    throw new InvalidOperationException(Loc.Instance.CommonError);
                }

                MarkWizardStepDone(stepIndex++);
                MarkWizardStepActive(stepIndex);

                // Filter strictly to apps not yet present in targetTemplateId.
                var installedWingetIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                if (!createNewTpl && _lastState is not null)
                {
                    SoftwareTemplateRecord? existingTpl = _lastState.Templates.FirstOrDefault(
                        t => string.Equals(t.Id, targetTemplateId, StringComparison.OrdinalIgnoreCase)
                            || string.Equals(t.Id, WizardSelectedTemplate?.TemplateId, StringComparison.OrdinalIgnoreCase));
                    if (existingTpl?.SoftwareInventory is { Count: > 0 } existingInv)
                    {
                        for (int j = 0; j < existingInv.Count; j++)
                        {
                            if (!string.IsNullOrWhiteSpace(existingInv[j].WingetId))
                            {
                                installedWingetIds.Add(existingInv[j].WingetId!);
                            }
                        }
                    }
                }

                List<TemplateSoftwareOperationRequest> ops = [];
                for (int i = 0; i < picked.Count; i++)
                {
                    SoftwareCatalogEntry p = picked[i];
                    if (installedWingetIds.Contains(p.WingetId))
                    {
                        continue;
                    }

                    ops.Add(new TemplateSoftwareOperationRequest(
                        WingetId: p.WingetId,
                        DisplayName: p.DisplayName,
                        Kind: TemplateSoftwareOperationKind.Install,
                        IconKey: p.IconKey,
                        Category: p.Category));
                }

                if (ops.Count > 0)
                {
                    IpcResponse jobResp = await _backend.SendAsync(
                        new IpcRequest(
                            Guid.NewGuid().ToString("N"),
                            IpcCommands.StartTemplateSoftwareJob,
                            StartTemplateSoftwareJob: new StartTemplateSoftwareJobRequest(
                                TemplateId: targetTemplateId,
                                Operations: ops,
                                AutoSeal: true,
                                OpenRdpAfter: false,
                                TemporaryAllowInternet: true)),
                        ct);
                    if (!jobResp.Success)
                    {
                        throw new InvalidOperationException(jobResp.ErrorMessage ?? Loc.Instance.CommonError);
                    }

                    _wizardActiveSoftwareJobTemplateId = targetTemplateId;
                    try
                    {
                        await WaitForSoftwareJobCompletionAsync(targetTemplateId, stepIndex, ct);
                    }
                    finally
                    {
                        _wizardActiveSoftwareJobTemplateId = null;
                    }
                }

                MarkWizardStepDone(stepIndex++); // Install
                MarkWizardStepDone(stepIndex++); // Finalize
            }

            if (string.IsNullOrWhiteSpace(targetTemplateId))
            {
                throw new InvalidOperationException(Loc.Instance.CommonError);
            }

            MarkWizardStepActive(stepIndex);
            await _refreshStateAsync();

            NetworkProfileConfig? configuredNetwork = _wizardCustomNetwork ?? new NetworkProfileConfig(WizardNetworkMode);
            for (int i = 0; i < picked.Count; i++)
            {
                SoftwareCatalogEntry p = picked[i];
                string appKey = GuestAppLaunchTargetValidator.ResolveCanonicalAppKey(p.WingetId, p.DisplayName);

                // Reuse existing persisted app ID for this user + (template, appKey) if present; otherwise let service allocate a unique per-user ID.
                SandboxAppEntry? existingUserApp = _lastState?.Apps?.FirstOrDefault(
                    a => string.Equals(a.TemplateId, targetTemplateId, StringComparison.OrdinalIgnoreCase)
                        && string.Equals(a.AppKey, appKey, StringComparison.OrdinalIgnoreCase));

                TemplateSoftwareEntry? invMatch = _lastState is not null
                    && _lastState.Templates.FirstOrDefault(t => string.Equals(t.Id, targetTemplateId, StringComparison.OrdinalIgnoreCase)) is { } tplRec
                    ? FindInventoryMatch(tplRec, p.WingetId, appKey, p.DisplayName)
                    : null;

                var appEntry = new SandboxAppEntry(
                    Id: existingUserApp?.Id ?? string.Empty,
                    OwnerSid: string.Empty,
                    DisplayName: p.DisplayName,
                    TemplateId: targetTemplateId,
                    AppKey: appKey,
                    WingetId: p.WingetId,
                    IconKey: p.IconKey ?? invMatch?.IconKey,
                    NeedsLightBackdrop: p.NeedsLightBackdrop || (invMatch?.NeedsLightBackdrop ?? false),
                    LaunchTarget: invMatch?.LaunchTarget,
                    LaunchMode: WizardDefaultLaunchMode,
                    BoundPersistentSandboxId: existingUserApp?.BoundPersistentSandboxId,
                    ReclickMode: existingUserApp?.ReclickMode ?? AppReclickPreference.Ask,
                    Network: configuredNetwork,
                    EnableBehaviorMonitoring: WizardBehaviorMonitoring,
                    IsHidden: false);

                IpcResponse saveResp = await _backend.UpsertSandboxAppAsync(appEntry, ct);
                if (!saveResp.Success || saveResp.AppEntry is null)
                {
                    throw new InvalidOperationException(saveResp.ErrorMessage ?? Loc.Instance.CommonError);
                }

                string persistedAppId = saveResp.AppEntry.Id;

                if (WizardCreateDesktopShortcut || WizardCreateStartMenuShortcut)
                {
                    Bitmap? iconBmp = _catalog.TryGetStoreIcon(p.IconKey);
                    _ = _shortcutService.ApplyShortcuts(
                        persistedAppId,
                        p.DisplayName,
                        iconBmp,
                        WizardCreateDesktopShortcut,
                        WizardCreateStartMenuShortcut);
                }

                if (i == 0)
                {
                    _wizardCompletedFirstAppId = persistedAppId;
                    _wizardCompletedFirstAppName = p.DisplayName;
                }
            }

            MarkWizardStepDone(stepIndex);
            await _refreshStateAsync();

            IsBackgroundAppInstallActive = false;
            BackgroundAppInstallLabel = string.Empty;
            IsWizardInstallCompleted = true;

            if (!IsAddAppWizardOpen && !string.IsNullOrWhiteSpace(_wizardCompletedFirstAppName))
            {
                _ui.ShowInfoToast(Loc.Instance.AppsWizardProgressDoneTitle, _wizardCompletedFirstAppName);
            }
        }
        catch (OperationCanceledException)
        {
            IsBackgroundAppInstallActive = false;
            BackgroundAppInstallLabel = string.Empty;
            WizardStep = 1;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            IsBackgroundAppInstallActive = false;
            BackgroundAppInstallLabel = string.Empty;
            WizardInstallError = ex.Message;
            if (!IsAddAppWizardOpen)
            {
                _ui.ShowToast(Loc.Instance.CommonError, ex.Message, ToastSeverity.Error);
            }
        }
        finally
        {
            IsWizardInstallInFlight = false;
            if (ReferenceEquals(_wizardInstallCts, cts))
            {
                _wizardInstallCts = null;
            }

            cts.Dispose();
        }
    }

    [RelayCommand]
    private async Task LaunchWizardCompletedAppAsync()
    {
        string? appId = _wizardCompletedFirstAppId;
        IsAddAppWizardOpen = false;
        if (!string.IsNullOrWhiteSpace(appId))
        {
            await HandleExternalAppLaunchAsync(appId);
        }
    }

    private async Task<string?> WaitForTemplateBuildCompletionAsync(string? knownTemplateId, CancellationToken ct)
    {
        for (int attempt = 0; attempt < 600; attempt++)
        {
            ct.ThrowIfCancellationRequested();
            IpcResponse prog = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetTemplateBuildProgress),
                ct);
            if (prog.TemplateBuildProgress is { IsCompleted: true } done)
            {
                if (!string.IsNullOrWhiteSpace(done.ErrorMessage))
                {
                    throw new InvalidOperationException(done.ErrorMessage);
                }

                return !string.IsNullOrWhiteSpace(done.TargetId) ? done.TargetId : knownTemplateId;
            }

            await Task.Delay(1000, ct);
        }

        throw new TimeoutException(Loc.Instance.AppsWizardErrTemplateTimeout);
    }

    private async Task WaitForSoftwareJobCompletionAsync(string templateId, int installStepIndex, CancellationToken ct)
    {
        for (int attempt = 0; attempt < 1800; attempt++)
        {
            ct.ThrowIfCancellationRequested();
            IpcResponse resp = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.GetTemplateSoftwareJobProgress,
                    TemplateId: templateId),
                ct);

            if (resp.TemplateSoftwareJob is { } job)
            {
                if (job.Phase is TemplateSoftwareJobPhase.ScanningInventory or TemplateSoftwareJobPhase.FinalizingTemplate)
                {
                    MarkWizardStepDone(installStepIndex);
                    MarkWizardStepActive(installStepIndex + 1);
                }

                if (job.IsCompleted)
                {
                    if (job.Phase is TemplateSoftwareJobPhase.Failed
                        or TemplateSoftwareJobPhase.Canceled
                        or TemplateSoftwareJobPhase.CompletedWithErrors)
                    {
                        string? itemError = job.Items?.FirstOrDefault(
                            it => it.Status == TemplateSoftwareJobItemStatus.Failed && !string.IsNullOrWhiteSpace(it.Detail))?.Detail;
                        throw new InvalidOperationException(job.ErrorMessage ?? itemError ?? Loc.Instance.CommonError);
                    }

                    return;
                }
            }

            await Task.Delay(1000, ct);
        }

        throw new TimeoutException(Loc.Instance.AppsWizardErrInstallTimeout);
    }

    private void MarkWizardStepActive(int index)
    {
        if (index >= 0 && index < WizardProgressSteps.Count)
        {
            WizardProgressSteps[index].IsActive = true;
            WizardProgressSteps[index].IsCompleted = false;
        }
    }

    private void MarkWizardStepDone(int index)
    {
        if (index >= 0 && index < WizardProgressSteps.Count)
        {
            WizardProgressSteps[index].IsActive = false;
            WizardProgressSteps[index].IsCompleted = true;
        }
    }

    private void RebuildWizardStoreCards()
    {
        SoftwareCatalogManifest manifest = _catalog.CurrentManifest;
        string lang = SandvisorLocalizer.EffectiveLanguage;
        string q = WizardStoreSearch?.Trim() ?? string.Empty;
        string cat = WizardSelectedCategoryKey;

        var installedInSelectedTemplate = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!WizardCreateNewTemplate && WizardSelectedTemplate is not null && _lastState is not null)
        {
            SoftwareTemplateRecord? tpl = _lastState.Templates.FirstOrDefault(
                t => string.Equals(t.Id, WizardSelectedTemplate.TemplateId, StringComparison.OrdinalIgnoreCase));
            if (tpl?.SoftwareInventory is { Count: > 0 } inv)
            {
                for (int i = 0; i < inv.Count; i++)
                {
                    if (!string.IsNullOrWhiteSpace(inv[i].WingetId))
                    {
                        installedInSelectedTemplate.Add(inv[i].WingetId!);
                    }
                }
            }
        }

        WizardStoreCards.Clear();
        for (int i = 0; i < manifest.Entries.Count; i++)
        {
            SoftwareCatalogEntry e = manifest.Entries[i];
            if (!string.Equals(cat, "all", StringComparison.OrdinalIgnoreCase)
                && !string.Equals(e.Category, cat, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string summary = e.Summary?.Resolve(lang) ?? string.Empty;
            if (q.Length > 0
                && !e.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase)
                && !e.WingetId.Contains(q, StringComparison.OrdinalIgnoreCase)
                && !summary.Contains(q, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var card = new AddAppStoreCardViewModel(
                e.WingetId,
                e.DisplayName,
                e.Category,
                summary,
                e.IconKey,
                e.NeedsLightBackdrop,
                installedInSelectedTemplate.Contains(e.WingetId),
                _wizardSelectedWingetIds.Contains(e.WingetId))
            {
                IconBitmap = _catalog.TryGetStoreIcon(e.IconKey),
            };
            WizardStoreCards.Add(card);
        }

        OnPropertyChanged(nameof(ShowWizardReadOnlyCloneHint));
        OnPropertyChanged(nameof(WizardReadOnlyCloneHint));
        OnPropertyChanged(nameof(WizardStep1FooterHint));
        OnPropertyChanged(nameof(WizardStep2PrimaryLabel));
    }

    private void RefreshWizardIcons()
    {
        for (int i = 0; i < WizardStoreCards.Count; i++)
        {
            AddAppStoreCardViewModel card = WizardStoreCards[i];
            if (card.IconBitmap is null && !string.IsNullOrWhiteSpace(card.IconKey))
            {
                card.IconBitmap = _catalog.TryGetStoreIcon(card.IconKey);
            }
        }

        List<SoftwareCatalogEntry> picked = GetPickedCatalogEntries();
        if (picked.Count > 0 && WizardPreviewAppIcon is null)
        {
            WizardPreviewAppIcon = _catalog.TryGetStoreIcon(picked[0].IconKey);
        }
    }

    private void RefreshWizardLocalizedText()
    {
        RebuildWizardCategories();
        RebuildWizardStoreCards();
        for (int i = 0; i < WizardProgressSteps.Count; i++)
        {
            WizardProgressSteps[i].RefreshLocalizedText();
        }

        OnPropertyChanged(nameof(WizardSelectedCountText));
        OnPropertyChanged(nameof(WizardReadOnlyCloneHint));
        OnPropertyChanged(nameof(WizardStep1FooterHint));
        OnPropertyChanged(nameof(WizardStep2PrimaryLabel));
        OnPropertyChanged(nameof(WizardLaunchNowLabel));
        OnPropertyChanged(nameof(WizardExistingTemplateDisabledTooltip));
    }

    private List<SoftwareCatalogEntry> GetPickedCatalogEntries()
    {
        SoftwareCatalogManifest manifest = _catalog.CurrentManifest;
        List<SoftwareCatalogEntry> picked = [];
        for (int i = 0; i < manifest.Entries.Count; i++)
        {
            if (_wizardSelectedWingetIds.Contains(manifest.Entries[i].WingetId))
            {
                picked.Add(manifest.Entries[i]);
            }
        }

        return picked;
    }

    private bool AreAllWizardSelectionsAlreadyInstalled()
    {
        if (WizardCreateNewTemplate || WizardSelectedTemplate is null || _lastState is null || _wizardSelectedWingetIds.Count == 0)
        {
            return false;
        }

        SoftwareTemplateRecord? tpl = _lastState.Templates.FirstOrDefault(
            t => string.Equals(t.Id, WizardSelectedTemplate.TemplateId, StringComparison.OrdinalIgnoreCase));
        if (tpl?.SoftwareInventory is not { Count: > 0 } inv)
        {
            return false;
        }

        var installed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < inv.Count; i++)
        {
            if (!string.IsNullOrWhiteSpace(inv[i].WingetId))
            {
                installed.Add(inv[i].WingetId!);
            }
        }

        foreach (string wingetId in _wizardSelectedWingetIds)
        {
            if (!installed.Contains(wingetId))
            {
                return false;
            }
        }

        return true;
    }
}
