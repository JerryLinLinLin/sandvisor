using System.Collections.ObjectModel;
using Avalonia.Media.Imaging;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.Core.Models;

namespace Sandvisor.App.ViewModels;

/// <summary>
/// One app that was found in a template after an edit, and whether the user wants it on the Apps page.
/// </summary>
public sealed partial class NewAppItemViewModel : ObservableObject
{
    private readonly Action _selectionChanged;

    public NewAppItemViewModel(TemplateSoftwareEntry entry, Action selectionChanged)
    {
        Entry = entry;
        _selectionChanged = selectionChanged;
        IsSelected = entry.IsLaunchableGuiApp == true;
        NeedsLightBackdrop = entry.NeedsLightBackdrop;
    }

    public TemplateSoftwareEntry Entry { get; }

    public string DisplayName => Entry.DisplayName;

    public string? Detail => string.IsNullOrWhiteSpace(Entry.Publisher) ? Entry.Version : Entry.Publisher;

    public bool HasDetail => !string.IsNullOrWhiteSpace(Detail);

    [ObservableProperty]
    public partial bool IsSelected { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasNoIcon))]
    [NotifyPropertyChangedFor(nameof(ShowLightIconPlate))]
    [NotifyPropertyChangedFor(nameof(ShowBareIcon))]
    public partial Bitmap? IconBitmap { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowLightIconPlate))]
    [NotifyPropertyChangedFor(nameof(ShowBareIcon))]
    public partial bool NeedsLightBackdrop { get; set; }

    public bool HasNoIcon => IconBitmap is null;

    public bool ShowLightIconPlate => IconBitmap is not null && NeedsLightBackdrop;

    public bool ShowBareIcon => IconBitmap is not null && !NeedsLightBackdrop;

    partial void OnIsSelectedChanged(bool value) => _selectionChanged();
}

/// <summary>
/// The window where the user decides which of the newly found apps go on the Apps page.
/// </summary>
public sealed partial class AppsViewModel
{
    private string _newAppsTemplateId = string.Empty;

    public ObservableCollection<NewAppItemViewModel> NewApps { get; } = [];

    [ObservableProperty]
    public partial bool IsNewAppsModalOpen { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NewAppsSourceText))]
    public partial string NewAppsTemplateName { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(ConfirmNewAppsCommand))]
    public partial bool IsSavingNewApps { get; set; }

    public string NewAppsTitle => Loc.FormatApp("Apps.NewAppsFoundFormat", NewApps.Count);

    public string NewAppsSourceText => Loc.FormatApp("Apps.NewAppsSourceFormat", NewAppsTemplateName);

    public int SelectedNewAppsCount => NewApps.Count(static app => app.IsSelected);

    public bool HasSelectedNewApps => SelectedNewAppsCount > 0;

    public string NewAppsPrimaryLabel => HasSelectedNewApps
        ? Loc.FormatApp("Apps.NewAppsAddFormat", SelectedNewAppsCount)
        : Loc.Instance.AppsNewAppsAddNone;

    private bool CanConfirmNewApps() => !IsSavingNewApps;

    private void OpenNewApps(string templateId, string templateName)
    {
        if (IsSavingNewApps || !_newAppsByTemplate.TryGetValue(templateId, out IReadOnlyList<TemplateSoftwareEntry>? found))
        {
            return;
        }

        IsHiddenAppsPopoverOpen = false;
        _newAppsTemplateId = templateId;
        NewAppsTemplateName = templateName;
        ResetLaunchSetup();
        NewApps.Clear();
        foreach (TemplateSoftwareEntry entry in found.OrderByDescending(static entry => entry.IsLaunchableGuiApp == true))
        {
            var item = new NewAppItemViewModel(entry, NotifyNewAppsSelectionChanged);
            RefreshNewAppIcon(item);
            NewApps.Add(item);
        }

        NotifyNewAppsSelectionChanged();
        OnPropertyChanged(nameof(NewAppsTitle));
        IsNewAppsModalOpen = true;
    }

    private void NotifyNewAppsSelectionChanged()
    {
        OnPropertyChanged(nameof(SelectedNewAppsCount));
        OnPropertyChanged(nameof(HasSelectedNewApps));
        OnPropertyChanged(nameof(NewAppsPrimaryLabel));
        RefreshNewAppsPreviewIcon();
    }

    private void RefreshNewAppIcon(NewAppItemViewModel item)
    {
        if (_catalog.TryGetTemplateEntryIcon(_newAppsTemplateId, item.Entry, out bool needsLight) is { } icon)
        {
            item.IconBitmap = icon;
            item.NeedsLightBackdrop = needsLight;
        }
    }

    private void RefreshNewAppsPreviewIcon()
    {
        NewAppItemViewModel? first = NewApps.FirstOrDefault(static app => app.IsSelected);
        WizardPreviewAppIcon = first?.IconBitmap;
        WizardPreviewNeedsLightBackdrop = first?.NeedsLightBackdrop == true;
    }

    /// <summary>
    /// Closes the window when its apps were handled elsewhere, for example because the template was deleted.
    /// </summary>
    private void CloseNewAppsIfHandled()
    {
        if (IsNewAppsModalOpen && !_newAppsByTemplate.ContainsKey(_newAppsTemplateId))
        {
            CloseNewApps();
        }
    }

    [RelayCommand]
    private void ToggleNewApp(NewAppItemViewModel? item)
    {
        if (item is not null && !IsSavingNewApps)
        {
            item.IsSelected = !item.IsSelected;
        }
    }

    [RelayCommand]
    private void CloseNewApps()
    {
        if (!IsSavingNewApps)
        {
            IsNewAppsModalOpen = false;
        }
    }

    [RelayCommand(CanExecute = nameof(CanConfirmNewApps))]
    private async Task ConfirmNewAppsAsync()
    {
        // The choices are fixed here, whatever changes in the window while they are saved.
        List<(TemplateSoftwareEntry Entry, SandboxAppEntry App)> apps =
        [
            .. NewApps.Select(item => (item.Entry, CreateNewAppRecord(item))),
        ];
        bool createDesktopShortcut = WizardCreateDesktopShortcut;
        bool createStartMenuShortcut = WizardCreateStartMenuShortcut;
        IsSavingNewApps = true;
        string? error = null;
        try
        {
            for (int i = 0; i < apps.Count && error is null; i++)
            {
                error = await SaveNewAppAsync(apps[i].Entry, apps[i].App, createDesktopShortcut, createStartMenuShortcut);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            error = ex.Message;
        }
        finally
        {
            IsSavingNewApps = false;
        }

        // Apps that could not be saved still count as new, so their tile stays.
        IsNewAppsModalOpen = false;
        await _refreshStateAsync();
        if (error is not null)
        {
            _ui.ShowErrorDialog(error);
        }
    }

    private SandboxAppEntry CreateNewAppRecord(NewAppItemViewModel item) => new(
        Id: string.Empty,
        OwnerSid: string.Empty,
        DisplayName: item.Entry.DisplayName,
        TemplateId: _newAppsTemplateId,
        AppKey: ResolveCanonicalAppKey(item.Entry),
        WingetId: item.Entry.WingetId,
        IconKey: item.Entry.IconKey,
        NeedsLightBackdrop: item.NeedsLightBackdrop,
        LaunchTarget: item.Entry.LaunchTarget,
        LaunchMode: item.IsSelected ? WizardDefaultLaunchMode : AppDefaults.LaunchMode,
        ReclickMode: AppDefaults.ReclickMode.AlignTo(item.IsSelected ? WizardDefaultLaunchMode : AppDefaults.LaunchMode),
        Network: item.IsSelected ? _wizardCustomNetwork ?? new NetworkProfileConfig(WizardNetworkMode) : null,
        EnableBehaviorMonitoring: item.IsSelected ? WizardBehaviorMonitoring : AppDefaults.EnableBehaviorMonitoring,
        IsHidden: !item.IsSelected);

    private async Task<string?> SaveNewAppAsync(
        TemplateSoftwareEntry entry,
        SandboxAppEntry app,
        bool createDesktopShortcut,
        bool createStartMenuShortcut)
    {
        IpcResponse response = await _backend.UpsertSandboxAppAsync(app);
        if (!response.Success || response.AppEntry is null)
        {
            return response.ErrorMessage ?? Loc.Instance.CommonError;
        }

        if (!app.IsHidden)
        {
            await CreateAppShortcutsAsync(
                response.AppEntry,
                entry,
                storeIconKey: null,
                createDesktopShortcut,
                createStartMenuShortcut,
                CancellationToken.None);
        }

        return null;
    }

    private void RefreshNewAppsLocalizedText()
    {
        OnPropertyChanged(nameof(NewAppsTitle));
        OnPropertyChanged(nameof(NewAppsSourceText));
        OnPropertyChanged(nameof(NewAppsPrimaryLabel));
    }
}
