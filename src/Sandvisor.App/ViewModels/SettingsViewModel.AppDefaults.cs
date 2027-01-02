using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.Core.Models;

namespace Sandvisor.App.ViewModels;

/// <summary>
/// The app defaults section of the Settings page.
/// </summary>
public sealed partial class SettingsViewModel
{
    // The values stay saved while apps follow the sandbox defaults, so switching back brings them back.
    private bool _hasAppIsolationValues;

    public event Func<NetworkProfileConfig?, Task>? RequestOpenAppCustomNetworkDialog;

    public IReadOnlyList<ColorSwatchItem> AppBorderColorSwatches { get; } =
        ColorSwatchItem.CreatePalette(new AppIsolationDefaults().BorderAccentHex);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsAppModeAsk))]
    [NotifyPropertyChangedFor(nameof(IsAppModeTemp))]
    [NotifyPropertyChangedFor(nameof(IsAppModePersist))]
    [NotifyPropertyChangedFor(nameof(AppReclickNewLabel))]
    public partial AppLaunchModePreference AppLaunchMode { get; set; }

    public bool IsAppModeAsk => AppLaunchMode == AppLaunchModePreference.Ask;

    public bool IsAppModeTemp => AppLaunchMode == AppLaunchModePreference.Ephemeral;

    public bool IsAppModePersist => AppLaunchMode == AppLaunchModePreference.Persistent;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsAppReclickAsk))]
    [NotifyPropertyChangedFor(nameof(IsAppReclickFocus))]
    [NotifyPropertyChangedFor(nameof(IsAppReclickNew))]
    public partial AppReclickPreference AppReclickMode { get; set; }

    public bool IsAppReclickAsk => AppReclickMode == AppReclickPreference.Ask;

    public bool IsAppReclickFocus => AppReclickMode == AppReclickPreference.FocusExisting;

    public bool IsAppReclickNew => AppReclickMode is AppReclickPreference.LaunchNewInstance or AppReclickPreference.OpenWindowInSameSandbox;

    public string AppReclickNewLabel => IsAppModePersist
        ? Loc.Instance.AppsSettingsReclickSameWindow
        : Loc.Instance.AppsSettingsReclickNewInstance;

    [ObservableProperty]
    public partial bool AppBehaviorMonitoring { get; set; }

    [ObservableProperty]
    public partial bool AppDesktopShortcut { get; set; }

    [ObservableProperty]
    public partial bool AppStartMenuShortcut { get; set; }

    [ObservableProperty]
    public partial bool UseSeparateAppIsolation { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsAppNetOffline))]
    [NotifyPropertyChangedFor(nameof(IsAppNetInternet))]
    [NotifyPropertyChangedFor(nameof(IsAppNetCustom))]
    [NotifyPropertyChangedFor(nameof(AppCustomNetworkButtonLabel))]
    [NotifyPropertyChangedFor(nameof(AppCustomNetworkButtonTooltip))]
    public partial NetworkIsolationMode AppNetworkMode { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(AppCustomNetworkButtonLabel))]
    [NotifyPropertyChangedFor(nameof(AppCustomNetworkButtonTooltip))]
    public partial NetworkProfileConfig? AppCustomNetworkProfile { get; set; }

    public bool IsAppNetOffline => AppNetworkMode == NetworkIsolationMode.AirGapped;

    public bool IsAppNetInternet => AppNetworkMode == NetworkIsolationMode.InternetOnly;

    public bool IsAppNetCustom => !IsAppNetOffline && !IsAppNetInternet;

    public string AppCustomNetworkButtonLabel => FormatCustomNetworkButtonLabel(
        IsAppNetCustom,
        AppNetworkMode,
        AppCustomNetworkProfile);

    public string? AppCustomNetworkButtonTooltip => FormatCustomNetworkButtonTooltip(
        IsAppNetCustom,
        AppNetworkMode,
        AppCustomNetworkProfile);

    [ObservableProperty]
    public partial ClipboardOptionItem? SelectedAppClipboard { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanToggleAppGpu))]
    [NotifyPropertyChangedFor(nameof(AppGpuDisabledTooltip))]
    public partial bool AppGpuEnabled { get; set; }

    public bool CanToggleAppGpu => HasHostGpus || AppGpuEnabled;

    public string? AppGpuDisabledTooltip => CanToggleAppGpu ? null : Loc.Instance.SandboxesGpuNoDeviceFound;

    [ObservableProperty]
    public partial string AppBorderAccentHex { get; set; } = "#0066CC";

    public void ApplyAppCustomNetwork(NetworkProfileConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);

        bool prevSuppress = _suppressAutoSave;
        _suppressAutoSave = true;
        try
        {
            AppCustomNetworkProfile = config;
            AppNetworkMode = config.Mode;
        }
        finally
        {
            _suppressAutoSave = prevSuppress;
        }

        TriggerAutoSave(debounce: false);
    }

    partial void OnAppLaunchModeChanged(AppLaunchModePreference value)
    {
        AppReclickMode = AppReclickMode.AlignTo(value);
        TriggerAutoSave(debounce: false);
    }

    partial void OnAppReclickModeChanged(AppReclickPreference value) => TriggerAutoSave(debounce: false);

    partial void OnAppBehaviorMonitoringChanged(bool value) => TriggerAutoSave(debounce: false);

    partial void OnAppDesktopShortcutChanged(bool value) => TriggerAutoSave(debounce: false);

    partial void OnAppStartMenuShortcutChanged(bool value) => TriggerAutoSave(debounce: false);

    partial void OnUseSeparateAppIsolationChanged(bool value) => TriggerAutoSave(debounce: false);

    partial void OnAppNetworkModeChanged(NetworkIsolationMode value) => TriggerAutoSave(debounce: false);

    partial void OnSelectedAppClipboardChanged(ClipboardOptionItem? value)
    {
        if (value is not null)
        {
            TriggerAutoSave(debounce: false);
        }
    }

    partial void OnAppGpuEnabledChanged(bool value) => TriggerAutoSave(debounce: false);

    partial void OnAppBorderAccentHexChanged(string value)
    {
        foreach (ColorSwatchItem swatch in AppBorderColorSwatches)
        {
            swatch.IsSelected = string.Equals(swatch.Hex, value, StringComparison.OrdinalIgnoreCase);
        }

        TriggerAutoSave(debounce: false);
    }

    [RelayCommand]
    private void SetAppModeAsk() => AppLaunchMode = AppLaunchModePreference.Ask;

    [RelayCommand]
    private void SetAppModeTemp() => AppLaunchMode = AppLaunchModePreference.Ephemeral;

    [RelayCommand]
    private void SetAppModePersist() => AppLaunchMode = AppLaunchModePreference.Persistent;

    [RelayCommand]
    private void SetAppReclickAsk() => AppReclickMode = AppReclickPreference.Ask;

    [RelayCommand]
    private void SetAppReclickFocus() => AppReclickMode = AppReclickPreference.FocusExisting;

    [RelayCommand]
    private void SetAppReclickNew() => AppReclickMode = AppReclickPreference.LaunchNewInstance.AlignTo(AppLaunchMode);

    [RelayCommand]
    private void FollowSandboxIsolation() => UseSeparateAppIsolation = false;

    [RelayCommand]
    private void SeparateAppIsolation()
    {
        if (UseSeparateAppIsolation)
        {
            return;
        }

        bool prevSuppress = _suppressAutoSave;
        _suppressAutoSave = true;
        try
        {
            if (!_hasAppIsolationValues)
            {
                ApplyAppIsolation(new AppIsolationDefaults(
                    DefaultNetworkMode,
                    DefaultCustomNetworkProfile,
                    SelectedDefaultClipboard?.Value ?? ClipboardMode.Disabled,
                    DefaultGpuEnabled ? GpuMode.Default : GpuMode.Disabled,
                    DefaultBorderAccentHex));
                _hasAppIsolationValues = true;
            }

            UseSeparateAppIsolation = true;
        }
        finally
        {
            _suppressAutoSave = prevSuppress;
        }

        TriggerAutoSave(debounce: false);
    }

    [RelayCommand]
    private void SetAppNetworkOffline() => AppNetworkMode = NetworkIsolationMode.AirGapped;

    [RelayCommand]
    private void SetAppNetworkInternet() => AppNetworkMode = NetworkIsolationMode.InternetOnly;

    [RelayCommand]
    private async Task SetAppNetworkCustomAsync()
    {
        if (RequestOpenAppCustomNetworkDialog is not null)
        {
            NetworkProfileConfig? initial = AppCustomNetworkProfile
                ?? (IsAppNetCustom ? new NetworkProfileConfig(AppNetworkMode) : null);
            await RequestOpenAppCustomNetworkDialog.Invoke(initial);
        }
    }

    [RelayCommand]
    private void SelectAppBorderColor(ColorSwatchItem? swatch)
    {
        if (swatch is not null)
        {
            AppBorderAccentHex = swatch.Hex;
        }
    }

    private void ApplyAppDefaults(AppDefaultSettings defaults)
    {
        AppLaunchMode = defaults.LaunchMode;
        AppReclickMode = defaults.ReclickMode.AlignTo(defaults.LaunchMode);
        AppBehaviorMonitoring = defaults.EnableBehaviorMonitoring;
        AppDesktopShortcut = defaults.CreateDesktopShortcut;
        AppStartMenuShortcut = defaults.CreateStartMenuShortcut;
        _hasAppIsolationValues = defaults.Isolation is not null;
        ApplyAppIsolation(defaults.Isolation ?? new AppIsolationDefaults());
        UseSeparateAppIsolation = defaults.UseSeparateIsolation;
    }

    private void ApplyAppIsolation(AppIsolationDefaults isolation)
    {
        AppCustomNetworkProfile = isolation.CustomNetworkProfile;
        AppNetworkMode = isolation.NetworkMode;
        SelectedAppClipboard = FindClipboardOption(isolation.ClipboardMode);
        AppGpuEnabled = isolation.GpuMode != GpuMode.Disabled;
        AppBorderAccentHex = isolation.BorderAccentHex;
    }

    private AppDefaultSettings BuildAppDefaults() => new(
        AppLaunchMode,
        AppReclickMode,
        AppBehaviorMonitoring,
        AppDesktopShortcut,
        AppStartMenuShortcut,
        UseSeparateAppIsolation,
        _hasAppIsolationValues
            ? new AppIsolationDefaults(
                AppNetworkMode,
                AppCustomNetworkProfile,
                SelectedAppClipboard?.Value ?? ClipboardMode.Disabled,
                AppGpuEnabled ? GpuMode.Default : GpuMode.Disabled,
                AppBorderAccentHex)
            : null);

    private void RefreshAppDefaultsLocalizedText()
    {
        OnPropertyChanged(nameof(AppReclickNewLabel));
        OnPropertyChanged(nameof(AppCustomNetworkButtonLabel));
        OnPropertyChanged(nameof(AppCustomNetworkButtonTooltip));
        OnPropertyChanged(nameof(AppGpuDisabledTooltip));
    }
}
