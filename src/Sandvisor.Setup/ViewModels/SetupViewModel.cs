using System.Collections.ObjectModel;
using System.ComponentModel;
using Avalonia;
using Avalonia.Styling;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Setup.Engine;
using Sandvisor.Setup.Localization;

namespace Sandvisor.Setup.ViewModels;

public sealed partial class SetupViewModel : ObservableObject
{
    private readonly InstallerEngine _engine = new();
    private readonly SetupOptions _options;
    private readonly InstalledVersionInfo _existingInstall;
    private readonly bool _launchedDirectlyInUninstallMode;
    private readonly bool _payloadUnavailableErrorOnly;
    private readonly IHostPrerequisiteProbe? _prerequisiteProbe;
    private HostPrerequisiteReport _prerequisites = null!;
    private string _lastCheckedVolumeRoot = string.Empty;

    internal SetupViewModel(SetupOptions options)
        : this(options, prerequisiteProbe: null)
    {
    }

    internal SetupViewModel(SetupOptions options, IHostPrerequisiteProbe? prerequisiteProbe)
        : this(options, prerequisiteProbe, hasEmbeddedManifestOverride: null, existingInstallOverride: null)
    {
    }

    internal SetupViewModel(
        SetupOptions options,
        IHostPrerequisiteProbe? prerequisiteProbe,
        bool? hasEmbeddedManifestOverride,
        InstalledVersionInfo? existingInstallOverride)
    {
        _options = options;
        _prerequisiteProbe = prerequisiteProbe;
        Loc = new SetupLoc(options.InitialLanguage);
        Loc.PropertyChanged += OnLocalizationChanged;

        LanguageOptions = new ObservableCollection<SetupLanguageItemViewModel>();
        for (int i = 0; i < SetupLoc.SupportedLanguages.Count; i++)
        {
            SetupLanguageOption option = SetupLoc.SupportedLanguages[i];
            LanguageOptions.Add(new SetupLanguageItemViewModel(
                option.Code,
                option.DisplayName,
                string.Equals(option.Code, Loc.CurrentLanguageCode, StringComparison.OrdinalIgnoreCase)));
        }

        App.ApplyLocaleFontFamily(Loc.CurrentLanguageCode);

        _existingInstall = existingInstallOverride ?? InstallerEngine.DetectExistingInstallation();
        bool hasEmbeddedManifest = hasEmbeddedManifestOverride ?? InstallerEngine.HasEmbeddedManifest();
        bool isPayloadFreeLaunch = hasEmbeddedManifest
            && !options.SfxStaged
            && string.IsNullOrWhiteSpace(options.PayloadDirectory);
        _launchedDirectlyInUninstallMode = options.Uninstall || (isPayloadFreeLaunch && _existingInstall.IsInstalled);
        _payloadUnavailableErrorOnly = !options.Uninstall && isPayloadFreeLaunch && !_existingInstall.IsInstalled;

        RequiredPrerequisiteItems = new ObservableCollection<PrerequisiteItemViewModel>();
        RecommendedPrerequisiteItems = new ObservableCollection<PrerequisiteItemViewModel>();

        InstallDirectory = options.UninstallTargetDir
            ?? options.InstallDirOverride
            ?? _existingInstall.InstallLocation
            ?? InstallerEngine.TryGetRegisteredServiceInstallDirectory()
            ?? InstallerEngine.DefaultInstallDirectory;

        RefreshPrerequisites(force: true);

        InstallContextMenu = !options.NoContextMenu;
        CreateShortcuts = true;
        PurgeUserData = options.PurgeData;

        OperationMode = DetermineInitialOperationMode();
        if (_launchedDirectlyInUninstallMode)
        {
            CurrentScreen = SetupScreen.UninstallConfirm;
        }
        else if (_payloadUnavailableErrorOnly)
        {
            ErrorMessage = Loc.ErrorPayloadUnavailable;
            CurrentScreen = SetupScreen.Error;
        }
        else
        {
            CurrentScreen = SetupScreen.Ready;
        }

        CurrentStep = SetupStep.ValidatingPayload;

        InitializeTheme(options.InitialTheme);
    }

    public event Action? RequestCloseWindow;

    public SetupLoc Loc { get; }

    public ObservableCollection<SetupLanguageItemViewModel> LanguageOptions { get; }

    public ObservableCollection<PrerequisiteItemViewModel> RequiredPrerequisiteItems { get; }

    public ObservableCollection<PrerequisiteItemViewModel> RecommendedPrerequisiteItems { get; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsReadyScreen))]
    [NotifyPropertyChangedFor(nameof(IsUninstallConfirmScreen))]
    [NotifyPropertyChangedFor(nameof(IsProgressScreen))]
    [NotifyPropertyChangedFor(nameof(IsCompleteScreen))]
    [NotifyPropertyChangedFor(nameof(IsErrorScreen))]
    [NotifyPropertyChangedFor(nameof(CanCloseWindow))]
    [NotifyPropertyChangedFor(nameof(ShowHeaderBrand))]
    public partial SetupScreen CurrentScreen { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(PrimaryActionLabel))]
    [NotifyPropertyChangedFor(nameof(ProgressHeadline))]
    [NotifyPropertyChangedFor(nameof(CompleteHeadline))]
    [NotifyPropertyChangedFor(nameof(IsUninstallComplete))]
    [NotifyPropertyChangedFor(nameof(ErrorHeadline))]
    [NotifyPropertyChangedFor(nameof(ShowLaunchButton))]
    public partial SetupOperationMode OperationMode { get; set; }

    [ObservableProperty]
    public partial string InstallDirectory { get; set; }

    [ObservableProperty]
    public partial bool InstallContextMenu { get; set; }

    [ObservableProperty]
    public partial bool CreateShortcuts { get; set; }

    [ObservableProperty]
    public partial bool PurgeUserData { get; set; }

    [ObservableProperty]
    public partial int ProgressPercent { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ProgressStepText))]
    internal partial SetupStep CurrentStep { get; set; }

    [ObservableProperty]
    public partial string ErrorMessage { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasRollbackNote))]
    public partial string RollbackNote { get; set; } = string.Empty;

    [ObservableProperty]
    public partial bool IsDarkTheme { get; set; }

    [ObservableProperty]
    public partial bool IsPrerequisitesModalOpen { get; set; }

    public bool IsReadyScreen => CurrentScreen == SetupScreen.Ready;

    public bool IsUninstallConfirmScreen => CurrentScreen == SetupScreen.UninstallConfirm;

    public bool IsProgressScreen => CurrentScreen == SetupScreen.Progress;

    public bool IsCompleteScreen => CurrentScreen == SetupScreen.Complete;

    public bool IsErrorScreen => CurrentScreen == SetupScreen.Error;

    public bool CanCloseWindow => CurrentScreen != SetupScreen.Progress;

    public bool ShowHeaderBrand => CurrentScreen is SetupScreen.Progress or SetupScreen.Complete or SetupScreen.Error;

    public bool IsAlreadyInstalled => _existingInstall.IsInstalled;

    public bool CanReturnFromUninstall => !_launchedDirectlyInUninstallMode;

    public bool CanRetryFromError => !_payloadUnavailableErrorOnly;

    public bool CanInstall => _prerequisites.CanInstallGui;

    public bool HasPrerequisiteWarnings => _prerequisites.HasRuntimeRequiredIssues || _prerequisites.HasWarnings;

    public bool IsPrerequisiteReady => _prerequisites.CanInstallGui
        && !_prerequisites.HasRuntimeRequiredIssues
        && !_prerequisites.HasWarnings;

    public bool IsPrerequisiteWarning => _prerequisites.CanInstallGui
        && (_prerequisites.HasRuntimeRequiredIssues || _prerequisites.HasWarnings);

    public bool IsPrerequisiteBlocked => !_prerequisites.CanInstallGui;

    public string PrerequisiteSummaryText => Loc.FormatPrerequisiteSummary(_prerequisites);

    public string? InstallBlockedTooltip => CanInstall ? null : Loc.InstallBlockedTooltip;

    public string VersionDisplayText => _existingInstall.IsInstalled
        ? Loc.FormatInstalledVersion(_existingInstall.InstalledVersion, InstallerEngine.CurrentVersion)
        : $"v{InstallerEngine.CurrentVersion}";

    public string PrimaryActionLabel => OperationMode switch
    {
        SetupOperationMode.Upgrade => Loc.ActionUpgrade,
        SetupOperationMode.Repair => Loc.ActionRepair,
        SetupOperationMode.Reinstall => Loc.ActionReinstall,
        _ => Loc.ActionInstall,
    };

    public string ProgressHeadline => OperationMode switch
    {
        SetupOperationMode.Upgrade => Loc.ProgressUpgradingTitle,
        SetupOperationMode.Repair => Loc.ProgressRepairingTitle,
        SetupOperationMode.Reinstall => Loc.ProgressReinstallingTitle,
        SetupOperationMode.Uninstall => Loc.ProgressUninstallingTitle,
        _ => Loc.ProgressInstallingTitle,
    };

    public string ProgressStepText => Loc.FormatStep(CurrentStep);

    public string CompleteHeadline => OperationMode == SetupOperationMode.Uninstall
        ? Loc.CompleteRemovedTitle
        : Loc.CompleteInstalledTitle;

    public bool IsUninstallComplete => OperationMode == SetupOperationMode.Uninstall;

    public bool ShowLaunchButton => OperationMode != SetupOperationMode.Uninstall && !_options.NoLaunch;

    public string ErrorHeadline => OperationMode == SetupOperationMode.Uninstall
        ? Loc.ErrorUninstallTitle
        : Loc.ErrorInstallTitle;

    public bool HasRollbackNote => !string.IsNullOrWhiteSpace(RollbackNote);

    public async Task OnWindowOpenedAsync()
    {
        if (_options.IsUninstallWorker && _options.AutoConfirmUninstall)
        {
            await ExecuteUninstallAsync().ConfigureAwait(true);
        }
    }

    partial void OnInstallDirectoryChanged(string value)
    {
        if (_prerequisites is null)
        {
            return;
        }

        string volumeRoot = ExtractVolumeRootKey(value);
        if (!string.Equals(volumeRoot, _lastCheckedVolumeRoot, StringComparison.OrdinalIgnoreCase))
        {
            RefreshPrerequisites(force: true);
        }
    }

    [RelayCommand]
    private void SelectLanguage(string? languageCode)
    {
        if (string.IsNullOrWhiteSpace(languageCode))
        {
            return;
        }

        Loc.SetLanguage(languageCode);
    }

    [RelayCommand]
    private void ToggleTheme()
    {
        IsDarkTheme = !IsDarkTheme;
        ApplyThemeVariant(IsDarkTheme ? ThemeVariant.Dark : ThemeVariant.Light);
    }

    [RelayCommand]
    private void CloseWindow()
    {
        if (CanCloseWindow)
        {
            RequestCloseWindow?.Invoke();
        }
    }

    [RelayCommand]
    private void OpenPrerequisitesModal()
    {
        IsPrerequisitesModalOpen = true;
    }

    [RelayCommand]
    private void ClosePrerequisitesModal()
    {
        IsPrerequisitesModalOpen = false;
    }

    [RelayCommand]
    private void RecheckPrerequisites()
    {
        RefreshPrerequisites(force: true);
    }

    [RelayCommand(CanExecute = nameof(CanInstall))]
    private async Task StartInstallAsync()
    {
        IsPrerequisitesModalOpen = false;
        ErrorMessage = string.Empty;
        RollbackNote = string.Empty;
        OperationMode = DetermineInitialOperationMode();
        ProgressPercent = 0;
        CurrentStep = SetupStep.ValidatingPayload;
        CurrentScreen = SetupScreen.Progress;

        var request = new InstallRequest(
            InstallDirectory: InstallDirectory,
            InstallService: true,
            InstallContextMenu: InstallContextMenu,
            CreateShortcuts: CreateShortcuts,
            PayloadDirectory: _options.PayloadDirectory,
            CreateDesktopShortcut: CreateShortcuts && !_options.NoDesktopShortcut,
            EnableAutoStart: !_options.NoAutoStart,
            PersistMachineWideContextMenuOptOut: !InstallContextMenu,
            SfxStaged: _options.SfxStaged);

        var progress = new Progress<SetupProgress>(report =>
        {
            Dispatcher.UIThread.Post(() =>
            {
                ProgressPercent = report.Percent;
                CurrentStep = report.Step;
            });
        });

        try
        {
            await Task.Run(() => _engine.InstallAsync(request, progress)).ConfigureAwait(true);
            InstallDirectory = InstallerEngine.ValidateInstallDirectory(InstallDirectory);
            ProgressPercent = 100;
            CurrentStep = SetupStep.Completed;
            CurrentScreen = SetupScreen.Complete;
        }
        catch (InstallerRollbackException ex)
        {
            ErrorMessage = ex.Message;
            RollbackNote = ex.RollbackSucceeded ? Loc.RollbackSucceededNote : Loc.RollbackPartialNote;
            CurrentScreen = SetupScreen.Error;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            ErrorMessage = ex.Message;
            RollbackNote = string.Empty;
            CurrentScreen = SetupScreen.Error;
        }
    }

    [RelayCommand]
    private void ShowUninstallConfirm()
    {
        IsPrerequisitesModalOpen = false;
        OperationMode = SetupOperationMode.Uninstall;
        CurrentScreen = SetupScreen.UninstallConfirm;
    }

    [RelayCommand]
    private void BackToReady()
    {
        if (_launchedDirectlyInUninstallMode)
        {
            CurrentScreen = SetupScreen.UninstallConfirm;
            return;
        }

        if (_payloadUnavailableErrorOnly)
        {
            CurrentScreen = SetupScreen.Error;
            return;
        }

        RefreshPrerequisites(force: true);
        OperationMode = DetermineInitialOperationMode();
        CurrentScreen = SetupScreen.Ready;
    }

    [RelayCommand]
    private async Task ConfirmUninstallAsync()
    {
        if (!_options.IsUninstallWorker && InstallerEngine.IsRunningFromDirectory(InstallDirectory))
        {
            try
            {
                InstallerEngine.SpawnTempUninstallWorker(
                    installDir: InstallDirectory,
                    silent: false,
                    purgeData: PurgeUserData,
                    autoConfirm: true,
                    language: Loc.CurrentLanguageCode,
                    theme: IsDarkTheme ? "dark" : "light",
                    keepData: _options.KeepData);

                RequestCloseWindow?.Invoke();
                return;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                ErrorMessage = ex.Message;
                RollbackNote = string.Empty;
                CurrentScreen = SetupScreen.Error;
                return;
            }
        }

        await ExecuteUninstallAsync().ConfigureAwait(true);
    }

    [RelayCommand]
    private void LaunchAppAndDone()
    {
        try
        {
            InstallerEngine.LaunchInstalledApp(InstallDirectory);
        }
        catch (Win32Exception)
        {
            // Ignore launch failures when user clicks launch on completion.
        }

        RequestCloseWindow?.Invoke();
    }

    private void RefreshPrerequisites(bool force)
    {
        string volumeRoot = ExtractVolumeRootKey(InstallDirectory);
        if (!force && string.Equals(volumeRoot, _lastCheckedVolumeRoot, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        _lastCheckedVolumeRoot = volumeRoot;
        _prerequisites = PrerequisiteChecker.Evaluate(InstallDirectory, _prerequisiteProbe);

        ReconcilePrerequisiteCollection(RequiredPrerequisiteItems, PrerequisiteChecker.GetRequiredChecks(_prerequisites));
        ReconcilePrerequisiteCollection(RecommendedPrerequisiteItems, PrerequisiteChecker.GetRecommendedChecks(_prerequisites));

        OnPropertyChanged(nameof(CanInstall));
        OnPropertyChanged(nameof(HasPrerequisiteWarnings));
        OnPropertyChanged(nameof(IsPrerequisiteReady));
        OnPropertyChanged(nameof(IsPrerequisiteWarning));
        OnPropertyChanged(nameof(IsPrerequisiteBlocked));
        OnPropertyChanged(nameof(PrerequisiteSummaryText));
        OnPropertyChanged(nameof(InstallBlockedTooltip));
        StartInstallCommand.NotifyCanExecuteChanged();
    }

    private void ReconcilePrerequisiteCollection(
        ObservableCollection<PrerequisiteItemViewModel> target,
        IReadOnlyList<HostPrerequisiteItem> source)
    {
        if (target.Count == source.Count)
        {
            for (int i = 0; i < source.Count; i++)
            {
                target[i].Update(source[i]);
            }

            return;
        }

        target.Clear();
        for (int i = 0; i < source.Count; i++)
        {
            target.Add(new PrerequisiteItemViewModel(source[i], Loc));
        }
    }

    private static string ExtractVolumeRootKey(string? rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return ExtractVolumeRootKey(InstallerEngine.DefaultInstallDirectory);
        }

        string trimmed = rawPath.Trim().Trim('"');
        try
        {
            string fullPath = Path.GetFullPath(trimmed);
            string? root = Path.GetPathRoot(fullPath);
            return string.IsNullOrWhiteSpace(root) ? trimmed : root.ToUpperInvariant();
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return trimmed;
        }
    }

    private async Task ExecuteUninstallAsync()
    {
        ErrorMessage = string.Empty;
        RollbackNote = string.Empty;
        OperationMode = SetupOperationMode.Uninstall;
        ProgressPercent = 0;
        CurrentStep = SetupStep.StoppingProcesses;
        CurrentScreen = SetupScreen.Progress;

        var request = new UninstallRequest(
            InstallDirectory: InstallDirectory,
            PurgeData: PurgeUserData,
            KeepData: _options.KeepData,
            AutoCleanEmptyDataRoot: false);

        var progress = new Progress<SetupProgress>(report =>
        {
            Dispatcher.UIThread.Post(() =>
            {
                ProgressPercent = report.Percent;
                CurrentStep = report.Step;
            });
        });

        try
        {
            await Task.Run(() => _engine.UninstallAsync(request, progress)).ConfigureAwait(true);
            ProgressPercent = 100;
            CurrentStep = SetupStep.Completed;
            CurrentScreen = SetupScreen.Complete;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            ErrorMessage = ex.Message;
            RollbackNote = string.Empty;
            CurrentScreen = SetupScreen.Error;
        }
    }

    private SetupOperationMode DetermineInitialOperationMode()
    {
        if (_launchedDirectlyInUninstallMode)
        {
            return SetupOperationMode.Uninstall;
        }

        if (!_existingInstall.IsInstalled)
        {
            return SetupOperationMode.Install;
        }

        if (InstallerEngine.TryCompareVersions(
                InstallerEngine.CurrentVersion,
                _existingInstall.InstalledVersion,
                out int comparison))
        {
            if (comparison > 0)
            {
                return SetupOperationMode.Upgrade;
            }

            if (comparison < 0)
            {
                return SetupOperationMode.Reinstall;
            }

            return SetupOperationMode.Repair;
        }

        if (string.Equals(_existingInstall.InstalledVersion, InstallerEngine.CurrentVersion, StringComparison.OrdinalIgnoreCase))
        {
            return SetupOperationMode.Repair;
        }

        return SetupOperationMode.Reinstall;
    }

    private void InitializeTheme(string? initialTheme)
    {
        if (string.Equals(initialTheme, "dark", StringComparison.OrdinalIgnoreCase))
        {
            IsDarkTheme = true;
            ApplyThemeVariant(ThemeVariant.Dark);
            return;
        }

        if (string.Equals(initialTheme, "light", StringComparison.OrdinalIgnoreCase))
        {
            IsDarkTheme = false;
            ApplyThemeVariant(ThemeVariant.Light);
            return;
        }

        IsDarkTheme = Application.Current?.ActualThemeVariant == ThemeVariant.Dark;
    }

    private static void ApplyThemeVariant(ThemeVariant variant)
    {
        if (Application.Current is not null)
        {
            Application.Current.RequestedThemeVariant = variant;
        }
    }

    private void OnLocalizationChanged(object? sender, PropertyChangedEventArgs e)
    {
        for (int i = 0; i < LanguageOptions.Count; i++)
        {
            LanguageOptions[i].IsSelected = string.Equals(
                LanguageOptions[i].Code,
                Loc.CurrentLanguageCode,
                StringComparison.OrdinalIgnoreCase);
        }

        App.ApplyLocaleFontFamily(Loc.CurrentLanguageCode);

        for (int i = 0; i < RequiredPrerequisiteItems.Count; i++)
        {
            RequiredPrerequisiteItems[i].RefreshLocalization();
        }

        for (int i = 0; i < RecommendedPrerequisiteItems.Count; i++)
        {
            RecommendedPrerequisiteItems[i].RefreshLocalization();
        }

        OnPropertyChanged(nameof(PrerequisiteSummaryText));
        OnPropertyChanged(nameof(InstallBlockedTooltip));
        OnPropertyChanged(nameof(VersionDisplayText));
        OnPropertyChanged(nameof(PrimaryActionLabel));
        OnPropertyChanged(nameof(ProgressHeadline));
        OnPropertyChanged(nameof(ProgressStepText));
        OnPropertyChanged(nameof(CompleteHeadline));
        OnPropertyChanged(nameof(ErrorHeadline));

        if (_payloadUnavailableErrorOnly)
        {
            ErrorMessage = Loc.ErrorPayloadUnavailable;
        }
    }
}
