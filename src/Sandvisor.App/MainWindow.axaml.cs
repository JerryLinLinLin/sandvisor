using System.ComponentModel;
using Avalonia;
using Avalonia.Animation;
using Avalonia.Animation.Easings;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Avalonia.Styling;
using Avalonia.Threading;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.App.ViewModels;

namespace Sandvisor.App;

public sealed partial class MainWindow : Window
{
    private static readonly Animation s_pageEntranceAnimation = new()
    {
        Duration = TimeSpan.FromMilliseconds(150),
        Easing = new CubicEaseOut(),
        FillMode = FillMode.None,
        Children =
        {
            new KeyFrame
            {
                Cue = new Cue(0.0),
                Setters =
                {
                    new Setter(OpacityProperty, 0.0),
                    new Setter(TranslateTransform.YProperty, 6.0),
                },
            },
            new KeyFrame
            {
                Cue = new Cue(1.0),
                Setters =
                {
                    new Setter(OpacityProperty, 1.0),
                    new Setter(TranslateTransform.YProperty, 0.0),
                },
            },
        },
    };

    private readonly MainViewModel _viewModel;
    private readonly IReadOnlyList<string> _startupArgs;
    private readonly bool _ownsViewModel;
    private readonly bool _enableBackgroundPolling;
    private readonly TaskCompletionSource _stateReadyTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private DispatcherTimer? _pollTimer;
    private CancellationTokenSource? _pageTransitionCts;
    private bool _initialized;
    private bool _cleanedUp;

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
        _viewModel.PropertyChanged += OnViewModelPropertyChanged;

        Opened += OnWindowOpened;
        Closing += OnWindowClosing;
        Closed += OnWindowClosed;
        KeyDown += OnWindowKeyDown;
        PositionChanged += OnWindowPositionChanged;
        SizeChanged += OnWindowSizeChanged;
    }

    public MainViewModel ViewModel => _viewModel;

    public bool HideToTrayOnClose { get; set; }

    public bool AllowExit { get; set; }

    public async Task InitializeAsync()
    {
        if (_initialized)
        {
            return;
        }

        _initialized = true;
        if (_startupArgs.Count > 0)
        {
            _viewModel.NotifyStartupActivationArgs(_startupArgs);
        }

        try
        {
            await _viewModel.RefreshStateAsync();
        }
        finally
        {
            _stateReadyTcs.TrySetResult();
        }

        if (_startupArgs.Count > 0)
        {
            await _viewModel.HandleStartupArgumentsAsync(_startupArgs);
        }

        if (_enableBackgroundPolling && _pollTimer is null && !_cleanedUp)
        {
            _pollTimer = new DispatcherTimer
            {
                Interval = TimeSpan.FromSeconds(4),
            };
            _pollTimer.Tick += OnPollTimerTick;
            _pollTimer.Start();
        }
    }

    internal Task WaitForStateReadyAsync()
    {
        if (!_initialized)
        {
            _ = InitializeAsync();
        }

        return _stateReadyTcs.Task;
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

        Activate();
        if (_initialized && !_cleanedUp)
        {
            _ = RefreshStateSafeAsync();
        }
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
        _pageTransitionCts?.Cancel();
        _pageTransitionCts?.Dispose();
        _pageTransitionCts = null;

        if (_pollTimer is not null)
        {
            _pollTimer.Stop();
            _pollTimer.Tick -= OnPollTimerTick;
            _pollTimer = null;
        }

        if (_ownsViewModel)
        {
            _viewModel.Dispose();
        }
    }

    private async void OnWindowOpened(object? sender, EventArgs e)
    {
        RecordNormalBoundsIfApplicable();
        await InitializeAsync();
    }

    private void OnWindowClosing(object? sender, WindowClosingEventArgs e)
    {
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
            _ = _viewModel.OnHiddenToTrayAsync();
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

        try
        {
            await _viewModel.RefreshStateAsync();
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Error("Polling", "Background state poll tick failed.", ex);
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

            if (_viewModel.IsLicensesDialogOpen)
            {
                _viewModel.CloseLicensesDialogCommand.Execute(null);
                e.Handled = true;
                return;
            }

            if (_viewModel.IsCustomNetworkDialogOpen)
            {
                _viewModel.CustomNetworkDialog.CancelCommand.Execute(null);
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

            if (_viewModel.IsActivitySelected && _viewModel.Activity.HasSelectedEntry)
            {
                _viewModel.Activity.CloseDetailDrawerCommand.Execute(null);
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
        }

        if (e.Key != Key.V || !e.KeyModifiers.HasFlag(KeyModifiers.Control))
        {
            return;
        }

        if (_viewModel.IsOnboardingActive
            || !_viewModel.IsHomeSelected
            || _viewModel.IsHomeLaunching
            || _viewModel.ShowHomeOutdatedComposerOverlay
            || _viewModel.HasActiveDialog
            || _viewModel.IsWizardOpen
            || _viewModel.IsCustomNetworkDialogOpen
            || _viewModel.IsLicensesDialogOpen
            || _viewModel.Library.IsCreateTemplateOpen
            || _viewModel.Library.IsImportIsoOpen)
        {
            return;
        }

        if (FocusManager?.GetFocusedElement() is TextBox)
        {
            return;
        }

        e.Handled = true;
        await HomeViewControl.HandlePasteFromClipboardAsync();
    }

    private void OnLicensesBackdropPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (ReferenceEquals(e.Source, LicensesBackdrop))
        {
            _viewModel.CloseLicensesDialogCommand.Execute(null);
            e.Handled = true;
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
        if (e.PropertyName != nameof(MainViewModel.CurrentSection) || _cleanedUp)
        {
            return;
        }

        if (_viewModel.IsScrollableStageVisible)
        {
            StageScrollViewer.Offset = Vector.Zero;
        }

        if (!_viewModel.EnableAnimations || !IsVisible)
        {
            return;
        }

        Control? activeControl = _viewModel.CurrentSection switch
        {
            NavigationSection.Sandboxes => SandboxesViewControl,
            NavigationSection.Inspector => InspectorViewControl,
            NavigationSection.Activity => ActivityViewControl,
            NavigationSection.BaseImages => BaseImagesViewControl,
            NavigationSection.Templates => TemplatesViewControl,
            NavigationSection.Settings => SettingsViewControl,
            _ => HomeViewControl,
        };

        if (activeControl is not null)
        {
            _ = RunPageEntranceAnimationAsync(activeControl);
        }
    }

    private async Task RunPageEntranceAnimationAsync(Control target)
    {
        _pageTransitionCts?.Cancel();
        _pageTransitionCts?.Dispose();
        var cts = new CancellationTokenSource();
        _pageTransitionCts = cts;
        CancellationToken token = cts.Token;

        try
        {
            await s_pageEntranceAnimation.RunAsync(target, token);
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            if (ReferenceEquals(_pageTransitionCts, cts))
            {
                _pageTransitionCts = null;
                cts.Dispose();
            }
        }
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
