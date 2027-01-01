using System.ComponentModel;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using Sandvisor.App.Controls;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.App.Tray;
using Sandvisor.App.ViewModels;
using Sandvisor.App.Views;
using Sandvisor.Core.Interop;
using Sandvisor.UI.Controls;

namespace Sandvisor.App;

public sealed partial class MainWindow : Window
{
    private static readonly TimeSpan s_foregroundPollInterval = TimeSpan.FromSeconds(4);
    private static readonly TimeSpan s_unfocusedPollInterval = TimeSpan.FromSeconds(12);
    private static readonly TimeSpan s_backgroundPollInterval = TimeSpan.FromSeconds(12);
    private static readonly TimeSpan s_statusMetricsForegroundInterval = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan s_statusMetricsUnfocusedInterval = TimeSpan.FromSeconds(4);

    private readonly MainViewModel _viewModel;
    private readonly IReadOnlyList<string> _startupArgs;
    private readonly bool _ownsViewModel;
    private readonly bool _enableBackgroundPolling;
    private readonly TaskCompletionSource _stateReadyTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly EntranceTransitionRunner _pageTransitionRunner = new();
    private DispatcherTimer? _pollTimer;
    private DispatcherTimer? _statusMetricsTimer;
    private string? _lastMetricsPollingSandboxId;
    private bool _wasStatusMetricsPollingActive;
    private IDisposable? _licensesForegroundBinding;
    private Task? _preloadTask;
    private Task? _postOpenInitTask;
    private bool _hasCompletedInitialOpen;
    private bool _postOpenInitialized;
    private bool _cleanedUp;
    private bool _isWindowDeactivated;
    private bool _wasWindowVisibleToUser;
    private bool _isExitingToTrayHost;
    private bool _exitAbortedByReactivation;

    private double _lastNormalWidth = 1160;
    private double _lastNormalHeight = 700;
    private PixelPoint? _lastNormalPosition;
    private WindowState _lastWindowStateBeforeHide = WindowState.Normal;

    public MainWindow()
        : this(new MainViewModel(), startupArgs: null, ownsViewModel: true, enableBackgroundPolling: true)
    {
    }

    public MainWindow(
        MainViewModel viewModel,
        IReadOnlyList<string>? startupArgs = null,
        bool ownsViewModel = false,
        bool enableBackgroundPolling = true)
    {
        ArgumentNullException.ThrowIfNull(viewModel);

        _viewModel = viewModel;
        _startupArgs = startupArgs ?? [];
        _ownsViewModel = ownsViewModel;
        _enableBackgroundPolling = enableBackgroundPolling;

        InitializeComponent();
        DataContext = _viewModel;
        ApplySidebarMicaPreference();
        SyncActiveSectionView();
        SyncOnboardingHost();
        SyncModalHosts();
        _viewModel.PropertyChanged += OnViewModelPropertyChanged;
        _viewModel.Apps.PropertyChanged += OnAppsViewModelPropertyChanged;
        _viewModel.Sandboxes.PropertyChanged += OnSandboxesViewModelPropertyChanged;
        _viewModel.BackgroundWorkStateChanged += OnBackgroundWorkStateChanged;

        Opened += OnWindowOpened;
        Closing += OnWindowClosing;
        Closed += OnWindowClosed;
        Activated += OnWindowActivated;
        Deactivated += OnWindowDeactivated;
        PropertyChanged += OnWindowPropertyChanged;
        KeyDown += OnWindowKeyDown;
        AddHandler(KeyDownEvent, OnWindowPreviewKeyDown, RoutingStrategies.Tunnel);
        PositionChanged += OnWindowPositionChanged;
        SizeChanged += OnWindowSizeChanged;
    }

    public MainViewModel ViewModel => _viewModel;

    public bool HideToTrayOnClose { get; set; }

    public bool AllowExit { get; set; }

    internal bool ExitProcessOnCloseToTray { get; set; }

    internal Func<TrayUiWindowState, Task>? SaveStateBeforeExitAsync { get; set; }

    internal bool IsPollingTimerEnabled => _pollTimer is { IsEnabled: true };

    internal TimeSpan? CurrentPollingInterval => _pollTimer is { IsEnabled: true } ? _pollTimer.Interval : null;

    internal bool IsStatusMetricsTimerEnabled => _statusMetricsTimer is { IsEnabled: true };

    internal TimeSpan? CurrentStatusMetricsInterval => _statusMetricsTimer is { IsEnabled: true } ? _statusMetricsTimer.Interval : null;

    internal void ApplySavedWindowState(
        TrayUiWindowState saved,
        bool isPreShow = false,
        bool suppressSectionRestore = false)
    {
        ArgumentNullException.ThrowIfNull(saved);
        if (_cleanedUp)
        {
            return;
        }

        if (double.IsFinite(saved.Width) && saved.Width >= MinWidth)
        {
            _lastNormalWidth = saved.Width;
            Width = saved.Width;
        }

        if (double.IsFinite(saved.Height) && saved.Height >= MinHeight)
        {
            _lastNormalHeight = saved.Height;
            Height = saved.Height;
        }

        if (saved.PositionX.HasValue && saved.PositionY.HasValue)
        {
            if (IsSavedPositionVisibleOnAnyScreen(
                saved.PositionX.Value,
                saved.PositionY.Value,
                _lastNormalWidth,
                _lastNormalHeight))
            {
                var pt = new PixelPoint(saved.PositionX.Value, saved.PositionY.Value);
                _lastNormalPosition = pt;
                if (isPreShow)
                {
                    WindowStartupLocation = WindowStartupLocation.Manual;
                }

                Position = pt;
            }
            else if (isPreShow)
            {
                _lastNormalPosition = null;
                WindowStartupLocation = WindowStartupLocation.CenterScreen;
            }
        }

        _lastWindowStateBeforeHide = saved.IsMaximized
            ? WindowState.Maximized
            : WindowState.Normal;

        if (saved.IsMaximized)
        {
            WindowState = WindowState.Maximized;
        }

        if (suppressSectionRestore)
        {
            return;
        }

        if (!App.ContainsNavigationOverrideFlag(_startupArgs)
            && !string.IsNullOrWhiteSpace(saved.ActiveSection)
            && Enum.TryParse(saved.ActiveSection, ignoreCase: true, out NavigationSection parsedSection)
            && parsedSection != _viewModel.CurrentSection
            && !_viewModel.IsOnboardingActive)
        {
            _viewModel.CurrentSection = parsedSection;
        }
    }

    internal Task PreloadStateAsync()
    {
        return _preloadTask ??= PreloadStateCoreAsync();
    }

    public Task InitializeAsync()
    {
        return CompletePostOpenInitializationAsync();
    }

    internal Task WaitForStateReadyAsync()
    {
        _ = PreloadStateAsync();
        return _stateReadyTcs.Task;
    }

    private async Task PreloadStateCoreAsync()
    {
        if (_cleanedUp)
        {
            _stateReadyTcs.TrySetResult();
            return;
        }

        if (_startupArgs.Count > 0)
        {
            _viewModel.NotifyStartupActivationArgs(_startupArgs);
        }

        try
        {
            await _viewModel.RefreshStateAsync();
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Startup", "Initial state preload failed.", ex);
        }
        finally
        {
            _stateReadyTcs.TrySetResult();
        }
    }

    private Task CompletePostOpenInitializationAsync()
    {
        return _postOpenInitTask ??= CompletePostOpenInitializationCoreAsync();
    }

    private async Task CompletePostOpenInitializationCoreAsync()
    {
        await PreloadStateAsync();
        if (_cleanedUp)
        {
            return;
        }

        if (_startupArgs.Count > 0)
        {
            await _viewModel.HandleStartupArgumentsAsync(_startupArgs);
        }

        _postOpenInitialized = true;
        if (_enableBackgroundPolling && !_cleanedUp)
        {
            UpdatePollingSchedule();
        }
    }

    private bool IsSavedPositionVisibleOnAnyScreen(int posX, int posY, double widthDip, double heightDip)
    {
        IReadOnlyList<Avalonia.Platform.Screen>? screens = Screens?.All;
        if (screens is null || screens.Count == 0)
        {
            return false;
        }

        double safeWidth = double.IsFinite(widthDip) && widthDip > 0 ? widthDip : MinWidth;
        double safeHeight = double.IsFinite(heightDip) && heightDip > 0 ? heightDip : MinHeight;

        for (int i = 0; i < screens.Count; i++)
        {
            Avalonia.Platform.Screen screen = screens[i];
            double scale = double.IsFinite(screen.Scaling) && screen.Scaling > 0 ? screen.Scaling : 1.0;
            int pxWidth = Math.Max(1, (int)Math.Round(safeWidth * scale));
            int pxHeight = Math.Max(1, (int)Math.Round(safeHeight * scale));
            var candidate = new PixelRect(posX, posY, pxWidth, pxHeight);
            PixelRect work = screen.WorkingArea;

            int interLeft = Math.Max(candidate.X, work.X);
            int interTop = Math.Max(candidate.Y, work.Y);
            int interRight = Math.Min(candidate.Right, work.Right);
            int interBottom = Math.Min(candidate.Bottom, work.Bottom);

            if (interRight - interLeft >= 100
                && interBottom - interTop >= 48
                && candidate.Y >= work.Y - 16
                && candidate.Y <= work.Bottom - 48)
            {
                return true;
            }
        }

        return false;
    }

    public void RestoreFromTray()
    {
        WindowState targetState = _lastWindowStateBeforeHide == WindowState.Minimized
            ? WindowState.Normal
            : _lastWindowStateBeforeHide;

        if (targetState == WindowState.Normal)
        {
            if (WindowState != WindowState.Normal)
            {
                WindowState = WindowState.Normal;
            }

            Width = _lastNormalWidth;
            Height = _lastNormalHeight;
            if (_lastNormalPosition.HasValue)
            {
                Position = _lastNormalPosition.Value;
            }

            Show();

            // Guard against Win32 unexpectedly maximizing borderless/extended-client windows on Show().
            if (WindowState != WindowState.Normal)
            {
                WindowState = WindowState.Normal;
                Width = _lastNormalWidth;
                Height = _lastNormalHeight;
                if (_lastNormalPosition.HasValue)
                {
                    Position = _lastNormalPosition.Value;
                }
            }
        }
        else
        {
            Show();
            if (WindowState != targetState)
            {
                WindowState = targetState;
            }
        }

        BringToForeground();
        if (_hasCompletedInitialOpen && !_cleanedUp)
        {
            _ = RefreshStateSafeAsync();
        }
    }

    public void BringToForeground()
    {
        nint hwnd = TryGetPlatformHandle()?.Handle ?? nint.Zero;
        if (hwnd != nint.Zero)
        {
            _ = ForegroundWindowHelper.TryBringWindowToForeground(hwnd);
        }

        Activate();
    }

    internal bool TryAbortExitToTrayHost()
    {
        if (!_isExitingToTrayHost)
        {
            return false;
        }

        _exitAbortedByReactivation = true;
        _isExitingToTrayHost = false;
        return true;
    }

    internal void CleanupOnShutdown()
    {
        if (_cleanedUp)
        {
            return;
        }

        _cleanedUp = true;
        _stateReadyTcs.TrySetResult();
        _viewModel.PropertyChanged -= OnViewModelPropertyChanged;
        _viewModel.Apps.PropertyChanged -= OnAppsViewModelPropertyChanged;
        _viewModel.Sandboxes.PropertyChanged -= OnSandboxesViewModelPropertyChanged;
        _viewModel.BackgroundWorkStateChanged -= OnBackgroundWorkStateChanged;
        Activated -= OnWindowActivated;
        Deactivated -= OnWindowDeactivated;
        PropertyChanged -= OnWindowPropertyChanged;
        _pageTransitionRunner.Cancel();

        _licensesForegroundBinding?.Dispose();
        _licensesForegroundBinding = null;

        if (_pollTimer is not null)
        {
            _pollTimer.Stop();
            _pollTimer.Tick -= OnPollTimerTick;
            _pollTimer = null;
        }

        StopStatusMetricsTimer();
        _viewModel.Sandboxes.CancelRuntimeMetricsPolling();

        UnmountHost(InspectorViewHost);
        UnmountHost(ActivityViewHost);
        UnmountHost(AppsViewHost);
        UnmountHost(SandboxesViewHost);
        UnmountHost(HomeViewHost);
        UnmountHost(BaseImagesViewHost);
        UnmountHost(TemplatesViewHost);
        UnmountHost(SettingsViewHost);
        UnmountHost(OnboardingViewHost);
        UnmountHost(WizardViewHost);
        UnmountHost(LaunchOptionsViewHost);
        UnmountHost(TemplateEditPathModalHost);
        UnmountHost(TemplateSoftwareModalHost);
        UnmountHost(AppLaunchModeHost);
        UnmountHost(AppRunningChoiceHost);
        UnmountHost(AppSettingsModalHost);
        UnmountHost(AddAppWizardModalHost);
        UnmountHost(NewAppsHost);
        UnmountHost(ManualInstallHost);
        UnmountHost(TemplateBlockingHost);
        UnmountHost(CustomNetworkEditorHost);
        UnmountHost(LicensesContentHost);
        UnmountHost(AgentSkillModalHost);
        UnmountHost(AiModelsModalHost);
        UnmountHost(RulePacksModalHost);
        UnmountHost(UpdateModalHost);

        if (_ownsViewModel)
        {
            _viewModel.Dispose();
        }
    }

    private async void OnWindowOpened(object? sender, EventArgs e)
    {
        _hasCompletedInitialOpen = true;
        _wasWindowVisibleToUser = IsWindowVisibleToUser();
        RecordNormalBoundsIfApplicable();
        await CompletePostOpenInitializationAsync();
    }

    private void OnWindowClosing(object? sender, WindowClosingEventArgs e)
    {
        if (ExitProcessOnCloseToTray
            && !AllowExit
            && e.CloseReason is not WindowCloseReason.ApplicationShutdown
            && e.CloseReason is not WindowCloseReason.OSShutdown)
        {
            if (_isExitingToTrayHost)
            {
                e.Cancel = true;
                return;
            }

            _isExitingToTrayHost = true;
            _exitAbortedByReactivation = false;
            RecordNormalBoundsIfApplicable();
            bool isMaximized = WindowState == WindowState.Maximized;
            var snapshot = new TrayUiWindowState(
                Width: _lastNormalWidth,
                Height: _lastNormalHeight,
                PositionX: _lastNormalPosition?.X,
                PositionY: _lastNormalPosition?.Y,
                IsMaximized: isMaximized,
                ActiveSection: _viewModel.CurrentSection.ToString());

            e.Cancel = true;
            // Hide immediately for zero perceived latency while revoking admin lease and persisting geometry.
            Hide();
            UpdatePollingSchedule();
            _ = CompleteExitToTrayHostAsync(snapshot);
            return;
        }

        if (HideToTrayOnClose
            && !AllowExit
            && e.CloseReason is not WindowCloseReason.ApplicationShutdown
            && e.CloseReason is not WindowCloseReason.OSShutdown)
        {
            _lastWindowStateBeforeHide = WindowState == WindowState.Minimized
                ? WindowState.Normal
                : WindowState;
            RecordNormalBoundsIfApplicable();
            e.Cancel = true;
            Hide();
            UpdatePollingSchedule();
            _ = _viewModel.OnHiddenToTrayAsync();
        }
    }

    private async Task CompleteExitToTrayHostAsync(TrayUiWindowState snapshot)
    {
        try
        {
            Task revokeTask = _viewModel.OnHiddenToTrayAsync();
            Task saveTask = SaveStateBeforeExitAsync?.Invoke(snapshot) ?? Task.CompletedTask;
            await Task.WhenAll(revokeTask, saveTask).WaitAsync(TimeSpan.FromMilliseconds(1500));
        }
        catch (TimeoutException)
        {
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Tray", "Best-effort cleanup before UI process exit encountered an error.", ex);
        }
        finally
        {
            Dispatcher.UIThread.Post(() =>
            {
                if (_exitAbortedByReactivation || _cleanedUp)
                {
                    _exitAbortedByReactivation = false;
                    return;
                }

                AllowExit = true;
                Close();
            });
        }
    }

    private void OnBackgroundWorkStateChanged()
    {
        if (_cleanedUp)
        {
            return;
        }

        if (Dispatcher.UIThread.CheckAccess())
        {
            UpdatePollingSchedule();
        }
        else
        {
            Dispatcher.UIThread.Post(UpdatePollingSchedule);
        }
    }

    private void OnWindowActivated(object? sender, EventArgs e)
    {
        _isWindowDeactivated = false;
        UpdatePollingSchedule();
    }

    private void OnWindowDeactivated(object? sender, EventArgs e)
    {
        _isWindowDeactivated = true;
        UpdatePollingSchedule();
    }

    private void OnWindowPropertyChanged(object? sender, AvaloniaPropertyChangedEventArgs e)
    {
        if (e.Property != Visual.IsVisibleProperty && e.Property != Window.WindowStateProperty)
        {
            return;
        }

        bool isVisibleNow = IsWindowVisibleToUser();
        if (isVisibleNow && WindowState is WindowState.Normal or WindowState.Maximized)
        {
            _lastWindowStateBeforeHide = WindowState;
        }

        if (!_hasCompletedInitialOpen)
        {
            return;
        }

        bool becameVisible = !_wasWindowVisibleToUser && isVisibleNow;
        _wasWindowVisibleToUser = isVisibleNow;

        if (!isVisibleNow)
        {
            _pageTransitionRunner.Cancel();
        }

        UpdatePollingSchedule();

        if (becameVisible && _postOpenInitialized && !_cleanedUp)
        {
            _ = RefreshStateSafeAsync();
        }
    }

    private bool IsWindowVisibleToUser()
    {
        return IsVisible && WindowState != WindowState.Minimized;
    }

    internal void UpdatePollingSchedule()
    {
        if (!_enableBackgroundPolling || !_postOpenInitialized || _cleanedUp)
        {
            return;
        }

        bool visibleToUser = IsWindowVisibleToUser();
        TimeSpan? desiredInterval;
        if (visibleToUser)
        {
            desiredInterval = _isWindowDeactivated
                ? s_unfocusedPollInterval
                : s_foregroundPollInterval;
        }
        else if (_viewModel.HasActiveBackgroundWork)
        {
            desiredInterval = s_backgroundPollInterval;
        }
        else
        {
            desiredInterval = null;
        }

        if (!desiredInterval.HasValue)
        {
            if (_pollTimer is not null && _pollTimer.IsEnabled)
            {
                _pollTimer.Stop();
            }

            UpdateStatusMetricsSchedule();
            _viewModel.CloseIdleBackendConnections();
            return;
        }

        if (_pollTimer is null)
        {
            _pollTimer = new DispatcherTimer
            {
                Interval = desiredInterval.Value,
            };
            _pollTimer.Tick += OnPollTimerTick;
        }
        else if (_pollTimer.Interval != desiredInterval.Value)
        {
            _pollTimer.Interval = desiredInterval.Value;
        }

        if (!_pollTimer.IsEnabled)
        {
            _pollTimer.Start();
        }

        UpdateStatusMetricsSchedule();
    }

    internal void UpdateStatusMetricsSchedule()
    {
        if (!_enableBackgroundPolling || !_postOpenInitialized || _cleanedUp)
        {
            StopStatusMetricsTimer();
            return;
        }

        bool visibleToUser = IsWindowVisibleToUser();
        bool eligible = visibleToUser
            && _viewModel.IsServiceConnected
            && !_viewModel.IsOnboardingActive
            && _viewModel.CurrentSection == NavigationSection.Sandboxes
            && _viewModel.Sandboxes.IsTabStatus
            && _viewModel.Sandboxes.IsSelectedSandboxLiveMetricsEligible;

        if (!eligible)
        {
            bool wasActive = _wasStatusMetricsPollingActive;
            _wasStatusMetricsPollingActive = false;
            _lastMetricsPollingSandboxId = null;
            StopStatusMetricsTimer();
            if (wasActive)
            {
                _viewModel.Sandboxes.CancelRuntimeMetricsPolling();
            }

            return;
        }

        TimeSpan desiredInterval = _isWindowDeactivated
            ? s_statusMetricsUnfocusedInterval
            : s_statusMetricsForegroundInterval;

        if (_statusMetricsTimer is null)
        {
            _statusMetricsTimer = new DispatcherTimer
            {
                Interval = desiredInterval,
            };
            _statusMetricsTimer.Tick += OnStatusMetricsTimerTick;
        }
        else if (_statusMetricsTimer.Interval != desiredInterval)
        {
            _statusMetricsTimer.Interval = desiredInterval;
        }

        if (!_statusMetricsTimer.IsEnabled)
        {
            _statusMetricsTimer.Start();
        }

        string? selectedId = _viewModel.Sandboxes.SelectedSandboxItem?.Id;
        bool shouldSampleImmediately = !_wasStatusMetricsPollingActive
            || !string.Equals(_lastMetricsPollingSandboxId, selectedId, StringComparison.OrdinalIgnoreCase);

        _wasStatusMetricsPollingActive = true;
        _lastMetricsPollingSandboxId = selectedId;

        if (shouldSampleImmediately)
        {
            _ = RefreshSelectedStatusMetricsSafeAsync();
        }
    }

    private void StopStatusMetricsTimer()
    {
        if (_statusMetricsTimer is not null)
        {
            _statusMetricsTimer.Stop();
            _statusMetricsTimer.Tick -= OnStatusMetricsTimerTick;
            _statusMetricsTimer = null;
        }
    }

    private void OnStatusMetricsTimerTick(object? sender, EventArgs e)
    {
        if (_cleanedUp)
        {
            return;
        }

        _ = RefreshSelectedStatusMetricsSafeAsync();
    }

    private async Task RefreshSelectedStatusMetricsSafeAsync()
    {
        try
        {
            await _viewModel.Sandboxes.RefreshSelectedRuntimeMetricsAsync();
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Polling", "Sandbox runtime metrics poll tick failed.", ex);
        }
    }

    private void OnSandboxesViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (_cleanedUp)
        {
            return;
        }

        if (e.PropertyName is nameof(SandboxesViewModel.SelectedDetailTab)
            or nameof(SandboxesViewModel.SelectedSandboxItem)
            or nameof(SandboxesViewModel.IsSelectedSandboxLiveMetricsEligible))
        {
            UpdateStatusMetricsSchedule();
        }
    }

    private async Task RefreshStateSafeAsync()
    {
        try
        {
            await _viewModel.RefreshStateAsync();
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Tray", "Failed to refresh state after restoring from tray.", ex);
        }
    }

    private void OnWindowPositionChanged(object? sender, PixelPointEventArgs e)
    {
        RecordNormalBoundsIfApplicable();
    }

    private void OnWindowSizeChanged(object? sender, SizeChangedEventArgs e)
    {
        RecordNormalBoundsIfApplicable();
    }

    private void RecordNormalBoundsIfApplicable()
    {
        if (!IsVisible || WindowState != WindowState.Normal)
        {
            return;
        }

        double w = Bounds.Width > 0 ? Bounds.Width : Width;
        double h = Bounds.Height > 0 ? Bounds.Height : Height;
        if (!double.IsNaN(w) && w >= MinWidth)
        {
            _lastNormalWidth = w;
        }

        if (!double.IsNaN(h) && h >= MinHeight)
        {
            _lastNormalHeight = h;
        }

        _lastNormalPosition = Position;
    }

    private async void OnPollTimerTick(object? sender, EventArgs e)
    {
        if (_viewModel.IsBusy || _cleanedUp)
        {
            return;
        }

        bool backgroundOnly = !IsWindowVisibleToUser();
        try
        {
            await _viewModel.RefreshStateAsync(isBackgroundOnly: backgroundOnly, CancellationToken.None);
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Error("Polling", "Background state poll tick failed.", ex);
        }
        finally
        {
            UpdatePollingSchedule();
        }
    }

    private async void OnBrowseIsoClick(object? sender, RoutedEventArgs e)
    {
        if (!_viewModel.Library.CanInspectIso || StorageProvider is null)
        {
            return;
        }

        IReadOnlyList<IStorageFile> files = await StorageProvider.OpenFilePickerAsync(
            new FilePickerOpenOptions
            {
                Title = Loc.Instance.BaseImagesSelectIso,
                AllowMultiple = false,
                FileTypeFilter =
                [
                    new FilePickerFileType(Loc.Instance.LibraryIsoFileTypeFilter)
                    {
                        Patterns = ["*.iso"],
                    },
                    FilePickerFileTypes.All,
                ],
            });

        if (files.Count > 0)
        {
            string? localPath = files[0].TryGetLocalPath();
            if (!string.IsNullOrWhiteSpace(localPath))
            {
                _viewModel.Library.IsoPath = localPath;
            }
        }
    }

    private void OnWindowPreviewKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Left
            && e.KeyModifiers == KeyModifiers.Alt
            && _viewModel.IsInspectorSelected
            && _viewModel.Inspector.ShowDetailStage
            && !_viewModel.IsOnboardingActive
            && !_viewModel.HasBlockingOverlayOpen
            && !_viewModel.Inspector.IsEndAnalysisConfirmOpen
            && !_viewModel.Inspector.IsFilterDialogOpen
            && !_viewModel.Inspector.IsColumnFilterPopoverOpen)
        {
            if (_viewModel.Inspector.HasDetailDrawer)
            {
                _viewModel.Inspector.CloseDetailDrawerCommand.Execute(null);
            }
            else
            {
                _viewModel.Inspector.ReturnToOverviewCommand.Execute(null);
            }

            e.Handled = true;
        }
    }

    private async void OnWindowKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape)
        {
            if (_viewModel.HasActiveDialog)
            {
                _viewModel.ActiveDialog?.ExecuteCancelCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.IsUpdateModalOpen)
            {
                _viewModel.CloseUpdateModalCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.IsAgentSkillModalOpen)
            {
                _viewModel.AgentSkillModal.CancelCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.IsAiModelsModalOpen)
            {
                if (_viewModel.AiModelsModal.IsEditingModelForm)
                {
                    _viewModel.AiModelsModal.CancelEditModelCommand.Execute(null);
                }
                else
                {
                    _viewModel.AiModelsModal.CloseCommand.Execute(null);
                }

                e.Handled = true;
                return;
            }

            if (_viewModel.IsRulePacksModalOpen)
            {
                if (_viewModel.RulePacksModal.IsInspectingRulePack)
                {
                    _viewModel.RulePacksModal.CloseRulePackInspectorCommand.Execute(null);
                }
                else
                {
                    _viewModel.RulePacksModal.CloseCommand.Execute(null);
                }

                e.Handled = true;
                return;
            }

            if (_viewModel.IsLicensesDialogOpen)
            {
                _viewModel.CloseLicensesDialogCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.Apps.IsTemplateBlockingDialogOpen)
            {
                _viewModel.Apps.TemplateBlockingDialog.CancelCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.Apps.IsManualInstallDialogOpen)
            {
                _viewModel.Apps.CloseManualInstallDialogCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.IsCustomNetworkDialogOpen)
            {
                _viewModel.CustomNetworkDialog.CancelCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.Apps.IsNewAppsModalOpen)
            {
                _viewModel.Apps.CloseNewAppsCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.Apps.IsFirstLaunchModalOpen)
            {
                _viewModel.Apps.CancelFirstLaunchModalCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.Apps.IsRunningChoiceModalOpen)
            {
                _viewModel.Apps.CancelRunningChoiceModalCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.Apps.IsAppSettingsModalOpen)
            {
                _viewModel.Apps.CloseAppSettingsModalCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.Apps.IsAddAppWizardOpen)
            {
                if (_viewModel.Apps.WizardStore.IsDetailDrawerOpen)
                {
                    _viewModel.Apps.WizardStore.CloseDetail();
                }
                else
                {
                    _viewModel.Apps.CloseAddAppWizardCommand.Execute(null);
                }

                e.Handled = true;
                return;
            }

            if (_viewModel.IsLaunchOptionsOpen)
            {
                _viewModel.LaunchOptions.CancelCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.IsTemplateSoftwareModalOpen)
            {
                if (_viewModel.TemplateSoftwareModal.Store.IsDetailDrawerOpen)
                {
                    _viewModel.TemplateSoftwareModal.Store.CloseDetail();
                }
                else
                {
                    _viewModel.CloseTemplateSoftwareModal();
                }

                e.Handled = true;
                return;
            }

            if (_viewModel.IsTemplateEditPathModalOpen)
            {
                _viewModel.CloseTemplateEditPathModal();
                e.Handled = true;
                return;
            }

            if (_viewModel.Library.IsCreateTemplateOpen)
            {
                _viewModel.Library.CloseCreateTemplatePanelCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.Library.IsImportIsoOpen)
            {
                _viewModel.Library.CloseImportIsoPanelCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.IsWizardOpen)
            {
                _viewModel.NewSandboxWizard.CancelCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.IsStatusPopoverOpen)
            {
                _viewModel.CloseStatusPopoverCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.IsAppsSelected && _viewModel.Apps.IsHiddenAppsPopoverOpen)
            {
                _viewModel.Apps.CloseHiddenAppsPopoverCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.IsActivitySelected && _viewModel.Activity.HasSelectedEntry)
            {
                _viewModel.Activity.CloseDetailDrawerCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.IsInspectorSelected && _viewModel.Inspector.IsEndAnalysisConfirmOpen)
            {
                _viewModel.Inspector.CancelEndAnalysisCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.IsInspectorSelected && _viewModel.Inspector.IsFilterDialogOpen)
            {
                _viewModel.Inspector.CloseGlobalFilterDialogCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.IsInspectorSelected && _viewModel.Inspector.IsColumnFilterPopoverOpen)
            {
                _viewModel.Inspector.CloseColumnFilterPopoverCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.IsInspectorSelected && _viewModel.Inspector.HasDetailDrawer)
            {
                _viewModel.Inspector.CloseDetailDrawerCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.IsInspectorSelected && _viewModel.Inspector.IsRenamingDetailArchived)
            {
                _viewModel.Inspector.CancelDetailArchivedRenameCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.IsInspectorSelected
                && _viewModel.Inspector.IsOverviewMode
                && _viewModel.Inspector.HasActiveInlineRename)
            {
                _viewModel.Inspector.CancelInlineRenameCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.IsInspectorSelected
                && _viewModel.Inspector.IsOverviewMode
                && _viewModel.Inspector.IsOverviewEditMode)
            {
                _viewModel.Inspector.ExitOverviewEditModeCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.IsInspectorSelected
                && _viewModel.Inspector.IsOverviewMode
                && _viewModel.Inspector.HasOverviewSearchText)
            {
                _viewModel.Inspector.ClearOverviewSearchCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.IsSettingsSelected && _viewModel.Settings.HasSearchQuery)
            {
                _viewModel.Settings.ClearSearchCommand.Execute(null);
                e.Handled = true;
                return;
            }
        }

        if (e.Key == Key.F
            && e.KeyModifiers.HasFlag(KeyModifiers.Control)
            && _viewModel.IsSettingsSelected
            && !_viewModel.IsOnboardingActive
            && !_viewModel.HasBlockingOverlayOpen)
        {
            if (EnsureSectionViewMounted(NavigationSection.Settings) is SettingsView settingsView)
            {
                settingsView.FocusSearchBox();
                e.Handled = true;
            }

            return;
        }

        if (e.Key != Key.V || !e.KeyModifiers.HasFlag(KeyModifiers.Control))
        {
            return;
        }

        if (_viewModel.IsOnboardingActive
            || !_viewModel.IsHomeSelected
            || _viewModel.IsHomeLaunching
            || _viewModel.ShowHomeOutdatedComposerOverlay
            || _viewModel.HasBlockingOverlayOpen)
        {
            return;
        }

        if (FocusManager?.GetFocusedElement() is TextBox)
        {
            return;
        }

        e.Handled = true;
        if (EnsureSectionViewMounted(NavigationSection.Home) is HomeView homeView)
        {
            await homeView.HandlePasteFromClipboardAsync();
        }
    }

    private void OnStatusPopoverBackdropPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        _viewModel.CloseStatusPopoverCommand.Execute(null);
        e.Handled = true;
    }

    private void ApplySidebarMicaPreference()
    {
        TransparencyLevelHint = _viewModel.EnableSidebarMica
            ? [WindowTransparencyLevel.Mica]
            : [WindowTransparencyLevel.None];
    }

    private void OnLicensesBackdropPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (ReferenceEquals(e.Source, LicensesBackdrop))
        {
            _viewModel.CloseLicensesDialogCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnAgentSkillModalBackdropPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (ReferenceEquals(e.Source, AgentSkillModalBackdrop))
        {
            _viewModel.AgentSkillModal.CancelCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnAiModelsModalBackdropPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (ReferenceEquals(e.Source, AiModelsModalBackdrop))
        {
            _viewModel.AiModelsModal.CloseCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnRulePacksModalBackdropPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (ReferenceEquals(e.Source, RulePacksModalBackdrop))
        {
            _viewModel.RulePacksModal.CloseCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnUpdateModalBackdropPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (ReferenceEquals(e.Source, UpdateModalBackdrop))
        {
            _viewModel.CloseUpdateModalCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnLaunchOptionsBackdropPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (ReferenceEquals(e.Source, LaunchOptionsBackdrop))
        {
            _viewModel.LaunchOptions.CancelCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnTemplateEditPathModalBackdropPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (ReferenceEquals(e.Source, TemplateEditPathModalBackdrop))
        {
            _viewModel.CloseTemplateEditPathModal();
            e.Handled = true;
        }
    }

    private void OnTemplateSoftwareModalBackdropPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (ReferenceEquals(e.Source, TemplateSoftwareModalBackdrop))
        {
            _viewModel.CloseTemplateSoftwareModal();
            e.Handled = true;
        }
    }

    private void OnAppLaunchModeBackdropPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (ReferenceEquals(e.Source, AppLaunchModeBackdrop))
        {
            _viewModel.Apps.CancelFirstLaunchModalCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnAppRunningChoiceBackdropPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (ReferenceEquals(e.Source, AppRunningChoiceBackdrop))
        {
            _viewModel.Apps.CancelRunningChoiceModalCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnAppSettingsModalBackdropPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (ReferenceEquals(e.Source, AppSettingsModalBackdrop))
        {
            _viewModel.Apps.CloseAppSettingsModalCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnAddAppWizardModalBackdropPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (ReferenceEquals(e.Source, AddAppWizardModalBackdrop))
        {
            _viewModel.Apps.CloseAddAppWizardCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnNewAppsBackdropPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (ReferenceEquals(e.Source, NewAppsBackdrop))
        {
            _viewModel.Apps.CloseNewAppsCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnManualInstallBackdropPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (ReferenceEquals(e.Source, ManualInstallBackdrop))
        {
            _viewModel.Apps.CloseManualInstallDialogCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnTemplateBlockingBackdropPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (ReferenceEquals(e.Source, TemplateBlockingBackdrop))
        {
            _viewModel.Apps.TemplateBlockingDialog.CancelCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnAppsViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (_cleanedUp)
        {
            return;
        }

        if (e.PropertyName is nameof(AppsViewModel.IsFirstLaunchModalOpen)
            or nameof(AppsViewModel.IsRunningChoiceModalOpen)
            or nameof(AppsViewModel.IsAppSettingsModalOpen)
            or nameof(AppsViewModel.IsAddAppWizardOpen)
            or nameof(AppsViewModel.IsNewAppsModalOpen)
            or nameof(AppsViewModel.IsManualInstallDialogOpen)
            or nameof(AppsViewModel.IsTemplateBlockingDialogOpen))
        {
            SyncModalHosts();
        }
    }

    private void OnTopBarPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            return;
        }

        if (IsInteractiveAncestor(e.Source as Control))
        {
            return;
        }

        BeginMoveDrag(e);
    }

    private void OnTopBarDoubleTapped(object? sender, TappedEventArgs e)
    {
        if (IsInteractiveAncestor(e.Source as Control))
        {
            return;
        }

        ToggleMaximize();
    }

    private void OnMinimizeClick(object? sender, RoutedEventArgs e)
    {
        WindowState = WindowState.Minimized;
    }

    private void OnMaximizeClick(object? sender, RoutedEventArgs e)
    {
        ToggleMaximize();
    }

    private void OnCloseClick(object? sender, RoutedEventArgs e)
    {
        Close();
    }

    private void ToggleMaximize()
    {
        WindowState = WindowState == WindowState.Maximized
            ? WindowState.Normal
            : WindowState.Maximized;
    }

    private void OnWindowClosed(object? sender, EventArgs e)
    {
        CleanupOnShutdown();
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (_cleanedUp)
        {
            return;
        }

        if (e.PropertyName == nameof(MainViewModel.EnableSidebarMica))
        {
            ApplySidebarMicaPreference();
            return;
        }

        if (e.PropertyName == nameof(MainViewModel.EnableAnimations))
        {
            if (!_viewModel.EnableAnimations)
            {
                _pageTransitionRunner.Cancel();
            }

            return;
        }

        if (e.PropertyName == nameof(MainViewModel.IsOnboardingActive))
        {
            if (_viewModel.IsOnboardingActive)
            {
                _pageTransitionRunner.Cancel();
            }

            SyncOnboardingHost();
            UpdateStatusMetricsSchedule();
            return;
        }

        if (e.PropertyName == nameof(MainViewModel.IsServiceConnected))
        {
            UpdateStatusMetricsSchedule();
            return;
        }

        if (e.PropertyName is nameof(MainViewModel.IsWizardOpen)
            or nameof(MainViewModel.IsLaunchOptionsOpen)
            or nameof(MainViewModel.IsTemplateEditPathModalOpen)
            or nameof(MainViewModel.IsTemplateSoftwareModalOpen)
            or nameof(MainViewModel.IsCustomNetworkDialogOpen)
            or nameof(MainViewModel.IsLicensesDialogOpen)
            or nameof(MainViewModel.IsAgentSkillModalOpen)
            or nameof(MainViewModel.IsAiModelsModalOpen)
            or nameof(MainViewModel.IsRulePacksModalOpen)
            or nameof(MainViewModel.IsUpdateModalOpen))
        {
            SyncModalHosts();
            return;
        }

        if (e.PropertyName != nameof(MainViewModel.CurrentSection))
        {
            return;
        }

        _pageTransitionRunner.Cancel();
        Control? activeControl = SyncActiveSectionView();
        UpdateStatusMetricsSchedule();

        if (_viewModel.IsScrollableStageVisible)
        {
            StageScrollViewer.Offset = Vector.Zero;
        }
        else if (activeControl is SettingsView activeSettingsView)
        {
            activeSettingsView.ResetScrollPosition();
        }

        if (!_viewModel.EnableAnimations || !_viewModel.IsWorkspaceVisible || !IsVisible)
        {
            return;
        }

        if (activeControl is not null)
        {
            _pageTransitionRunner.Run(
                activeControl,
                EntranceTransitionKind.PageEntrance,
                () => !_cleanedUp && _viewModel.EnableAnimations && _viewModel.IsWorkspaceVisible && IsVisible);
        }
    }

    private Control? SyncActiveSectionView()
    {
        NavigationSection section = _viewModel.CurrentSection;

        // Heavy views (Inspector, Activity) are unmounted immediately on navigate-away to release visual trees & caches.
        if (section != NavigationSection.Inspector)
        {
            UnmountHost(InspectorViewHost);
        }

        if (section != NavigationSection.Activity)
        {
            UnmountHost(ActivityViewHost);
        }

        return EnsureSectionViewMounted(section);
    }

    private Control? EnsureSectionViewMounted(NavigationSection section)
    {
        switch (section)
        {
            case NavigationSection.Apps:
                if (AppsViewHost.Content is not AppsView appsView)
                {
                    appsView = new AppsView { DataContext = _viewModel.Apps };
                    AppsViewHost.Content = appsView;
                }

                return appsView;

            case NavigationSection.Sandboxes:
                if (SandboxesViewHost.Content is not SandboxesView sandboxesView)
                {
                    sandboxesView = new SandboxesView { DataContext = _viewModel.Sandboxes };
                    SandboxesViewHost.Content = sandboxesView;
                }

                return sandboxesView;

            case NavigationSection.Inspector:
                if (InspectorViewHost.Content is not InspectorView inspectorView)
                {
                    inspectorView = new InspectorView { DataContext = _viewModel.Inspector };
                    InspectorViewHost.Content = inspectorView;
                }

                return inspectorView;

            case NavigationSection.Activity:
                if (ActivityViewHost.Content is not ActivityView activityView)
                {
                    activityView = new ActivityView { DataContext = _viewModel.Activity };
                    ActivityViewHost.Content = activityView;
                }

                return activityView;

            case NavigationSection.BaseImages:
                if (BaseImagesViewHost.Content is not BaseImagesView baseImagesView)
                {
                    baseImagesView = new BaseImagesView { DataContext = _viewModel.Library };
                    BaseImagesViewHost.Content = baseImagesView;
                }

                return baseImagesView;

            case NavigationSection.Templates:
                if (TemplatesViewHost.Content is not TemplatesView templatesView)
                {
                    templatesView = new TemplatesView { DataContext = _viewModel.Library };
                    TemplatesViewHost.Content = templatesView;
                }

                return templatesView;

            case NavigationSection.Settings:
                if (SettingsViewHost.Content is not SettingsView settingsView)
                {
                    settingsView = new SettingsView { DataContext = _viewModel.Settings };
                    SettingsViewHost.Content = settingsView;
                }

                return settingsView;

            default:
                if (HomeViewHost.Content is not HomeView homeView)
                {
                    homeView = new HomeView();
                    HomeViewHost.Content = homeView;
                }

                return homeView;
        }
    }

    private void SyncOnboardingHost()
    {
        if (_viewModel.IsOnboardingActive)
        {
            if (OnboardingViewHost.Content is not OnboardingView)
            {
                OnboardingViewHost.Content = new OnboardingView { DataContext = _viewModel.Onboarding };
            }
        }
        else
        {
            UnmountHost(OnboardingViewHost);
        }
    }

    private void SyncModalHosts()
    {
        if (_viewModel.IsWizardOpen)
        {
            if (WizardViewHost.Content is not NewSandboxWizardView)
            {
                var wizardView = new NewSandboxWizardView
                {
                    DataContext = _viewModel.NewSandboxWizard,
                    HorizontalAlignment = Avalonia.Layout.HorizontalAlignment.Stretch,
                    MaxWidth = 600,
                    VerticalAlignment = Avalonia.Layout.VerticalAlignment.Center,
                };
                wizardView.Classes.Add("ModalCard");
                WizardViewHost.Content = wizardView;
            }
        }
        else
        {
            UnmountHost(WizardViewHost);
        }

        if (_viewModel.IsLaunchOptionsOpen)
        {
            if (LaunchOptionsViewHost.Content is not LaunchOptionsDialog)
            {
                LaunchOptionsViewHost.Content = new LaunchOptionsDialog
                {
                    DataContext = _viewModel.LaunchOptions,
                };
            }
        }
        else
        {
            UnmountHost(LaunchOptionsViewHost);
        }

        if (_viewModel.IsTemplateEditPathModalOpen)
        {
            if (TemplateEditPathModalHost.Content is not TemplateEditPathModalView)
            {
                TemplateEditPathModalHost.Content = new TemplateEditPathModalView
                {
                    DataContext = _viewModel.TemplateEditPathModal,
                };
            }
        }
        else
        {
            UnmountHost(TemplateEditPathModalHost);
        }

        if (_viewModel.IsTemplateSoftwareModalOpen)
        {
            if (TemplateSoftwareModalHost.Content is not TemplateSoftwareModalView)
            {
                TemplateSoftwareModalHost.Content = new TemplateSoftwareModalView
                {
                    DataContext = _viewModel.TemplateSoftwareModal,
                    HorizontalAlignment = Avalonia.Layout.HorizontalAlignment.Stretch,
                    VerticalAlignment = Avalonia.Layout.VerticalAlignment.Stretch,
                };
            }
        }
        else
        {
            UnmountHost(TemplateSoftwareModalHost);
        }

        if (_viewModel.Apps.IsFirstLaunchModalOpen)
        {
            if (AppLaunchModeHost.Content is not AppLaunchModeDialog)
            {
                AppLaunchModeHost.Content = new AppLaunchModeDialog
                {
                    DataContext = _viewModel.Apps,
                };
            }
        }
        else
        {
            UnmountHost(AppLaunchModeHost);
        }

        if (_viewModel.Apps.IsRunningChoiceModalOpen)
        {
            if (AppRunningChoiceHost.Content is not AppRunningChoiceDialog)
            {
                AppRunningChoiceHost.Content = new AppRunningChoiceDialog
                {
                    DataContext = _viewModel.Apps,
                };
            }
        }
        else
        {
            UnmountHost(AppRunningChoiceHost);
        }

        if (_viewModel.Apps.IsAppSettingsModalOpen)
        {
            if (AppSettingsModalHost.Content is not AppSettingsModalView)
            {
                AppSettingsModalHost.Content = new AppSettingsModalView
                {
                    DataContext = _viewModel.Apps,
                };
            }
        }
        else
        {
            UnmountHost(AppSettingsModalHost);
        }

        if (_viewModel.Apps.IsAddAppWizardOpen)
        {
            if (AddAppWizardModalHost.Content is not AddAppWizardModalView)
            {
                AddAppWizardModalHost.Content = new AddAppWizardModalView
                {
                    DataContext = _viewModel.Apps,
                    HorizontalAlignment = Avalonia.Layout.HorizontalAlignment.Stretch,
                    VerticalAlignment = Avalonia.Layout.VerticalAlignment.Stretch,
                };
            }
        }
        else
        {
            UnmountHost(AddAppWizardModalHost);
        }

        if (_viewModel.Apps.IsNewAppsModalOpen)
        {
            if (NewAppsHost.Content is not NewAppsModalView)
            {
                NewAppsHost.Content = new NewAppsModalView
                {
                    DataContext = _viewModel.Apps,
                };
            }
        }
        else
        {
            UnmountHost(NewAppsHost);
        }

        if (_viewModel.Apps.IsManualInstallDialogOpen)
        {
            if (ManualInstallHost.Content is not ManualInstallDialog)
            {
                ManualInstallHost.Content = new ManualInstallDialog
                {
                    DataContext = _viewModel.Apps,
                };
            }
        }
        else
        {
            UnmountHost(ManualInstallHost);
        }

        if (_viewModel.Apps.IsTemplateBlockingDialogOpen)
        {
            if (TemplateBlockingHost.Content is not TemplateBlockingDialog)
            {
                TemplateBlockingHost.Content = new TemplateBlockingDialog
                {
                    DataContext = _viewModel.Apps.TemplateBlockingDialog,
                };
            }
        }
        else
        {
            UnmountHost(TemplateBlockingHost);
        }

        if (_viewModel.IsCustomNetworkDialogOpen)
        {
            if (CustomNetworkEditorHost.Content is not NetworkConfigEditor)
            {
                CustomNetworkEditorHost.Content = new NetworkConfigEditor
                {
                    Name = "CustomDialogNetworkEditor",
                    DataContext = _viewModel.CustomNetworkDialog.NetworkEditor,
                };
            }
        }
        else
        {
            UnmountHost(CustomNetworkEditorHost);
        }

        if (_viewModel.IsLicensesDialogOpen)
        {
            if (LicensesContentHost.Content is not SelectableTextBlock)
            {
                var textBlock = new SelectableTextBlock
                {
                    Name = "ThirdPartyLicensesTextBlock",
                    Text = _viewModel.ThirdPartyLicensesText,
                    FontSize = 12,
                    LineHeight = 18,
                    TextWrapping = TextWrapping.Wrap,
                    Padding = new Thickness(14, 12),
                };
                if (Application.Current?.TryFindResource("MonoFontFamily", ActualThemeVariant, out object? monoFont) == true
                    && monoFont is FontFamily fontFamily)
                {
                    textBlock.FontFamily = fontFamily;
                }

                _licensesForegroundBinding?.Dispose();
                _licensesForegroundBinding = textBlock.Bind(
                    SelectableTextBlock.ForegroundProperty,
                    this.GetResourceObservable("InkSecondaryBrush"));
                LicensesContentHost.Content = textBlock;
            }
        }
        else
        {
            _licensesForegroundBinding?.Dispose();
            _licensesForegroundBinding = null;
            UnmountHost(LicensesContentHost);
        }

        if (_viewModel.IsAgentSkillModalOpen)
        {
            if (AgentSkillModalHost.Content is not AgentSkillModalView)
            {
                AgentSkillModalHost.Content = new AgentSkillModalView
                {
                    DataContext = _viewModel.AgentSkillModal,
                };
            }
        }
        else
        {
            UnmountHost(AgentSkillModalHost);
        }

        if (_viewModel.IsAiModelsModalOpen)
        {
            if (AiModelsModalHost.Content is not AiModelsModalView)
            {
                AiModelsModalHost.Content = new AiModelsModalView
                {
                    DataContext = _viewModel.AiModelsModal,
                };
            }
        }
        else
        {
            UnmountHost(AiModelsModalHost);
        }

        if (_viewModel.IsRulePacksModalOpen)
        {
            if (RulePacksModalHost.Content is not RulePacksModalView)
            {
                RulePacksModalHost.Content = new RulePacksModalView
                {
                    DataContext = _viewModel.RulePacksModal,
                };
            }
        }
        else
        {
            UnmountHost(RulePacksModalHost);
        }

        if (_viewModel.IsUpdateModalOpen)
        {
            if (UpdateModalHost.Content is not UpdateModalView)
            {
                UpdateModalHost.Content = new UpdateModalView
                {
                    DataContext = _viewModel.UpdateModal,
                };
            }
        }
        else
        {
            UnmountHost(UpdateModalHost);
        }
    }

    private static void UnmountHost(ContentControl host)
    {
        if (host.Content is Control existing)
        {
            existing.DataContext = null;
        }

        host.Content = null;
    }

    private static bool IsInteractiveAncestor(Control? control)
    {
        Control? current = control;
        while (current is not null)
        {
            if (current is Button or TextBox or ComboBox)
            {
                return true;
            }

            current = current.Parent as Control;
        }

        return false;
    }
}
