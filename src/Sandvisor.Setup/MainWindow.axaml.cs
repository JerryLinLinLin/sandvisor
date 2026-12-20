using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Sandvisor.Core.Interop;
using Sandvisor.Setup.ViewModels;

namespace Sandvisor.Setup;

public sealed partial class MainWindow : Window
{
    private readonly SetupViewModel _viewModel;

    public MainWindow()
        : this(new SetupViewModel(App.CurrentOptions))
    {
    }

    internal MainWindow(SetupViewModel viewModel)
    {
        _viewModel = viewModel;
        DataContext = viewModel;
        InitializeComponent();

        _viewModel.RequestCloseWindow += OnRequestCloseWindow;
        Closing += OnWindowClosing;
        Opened += OnWindowOpened;
    }

    protected override void OnKeyDown(KeyEventArgs e)
    {
        if (e.Key == Key.Escape && _viewModel.IsPrerequisitesModalOpen)
        {
            _viewModel.ClosePrerequisitesModalCommand.Execute(null);
            e.Handled = true;
            return;
        }

        base.OnKeyDown(e);
    }

    private void OnTitleBarPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            BeginMoveDrag(e);
        }
    }

    private void OnModalBackdropPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (ReferenceEquals(e.Source, sender))
        {
            _viewModel.ClosePrerequisitesModalCommand.Execute(null);
        }
    }

    private void OnLanguageMenuItemClick(object? sender, RoutedEventArgs e)
    {
        if (sender is Control { DataContext: SetupLanguageItemViewModel item })
        {
            _viewModel.SelectLanguageCommand.Execute(item.Code);
        }

        LanguageMenuButton?.Flyout?.Hide();
    }

    private async void OnCopyRemediationClick(object? sender, RoutedEventArgs e)
    {
        if (sender is not Control { DataContext: PrerequisiteItemViewModel item }
            || string.IsNullOrWhiteSpace(item.RemediationCommand))
        {
            return;
        }

        if (Clipboard is not null)
        {
            await Clipboard.SetTextAsync(item.RemediationCommand).ConfigureAwait(true);
            await item.MarkCopiedAsync().ConfigureAwait(true);
        }
    }

    private async void OnBrowseFolderClick(object? sender, RoutedEventArgs e)
    {
        IStorageProvider? storage = StorageProvider;
        if (storage is null || !storage.CanPickFolder)
        {
            return;
        }

        IStorageFolder? suggestedStart = null;
        if (!string.IsNullOrWhiteSpace(_viewModel.InstallDirectory)
            && Directory.Exists(_viewModel.InstallDirectory))
        {
            suggestedStart = await storage.TryGetFolderFromPathAsync(_viewModel.InstallDirectory).ConfigureAwait(true);
        }

        IReadOnlyList<IStorageFolder> folders = await storage.OpenFolderPickerAsync(
            new FolderPickerOpenOptions
            {
                Title = _viewModel.Loc.BrowseFolderTooltip,
                AllowMultiple = false,
                SuggestedStartLocation = suggestedStart,
            }).ConfigureAwait(true);

        if (folders.Count > 0)
        {
            string? selectedPath = folders[0].TryGetLocalPath();
            if (!string.IsNullOrWhiteSpace(selectedPath))
            {
                _viewModel.InstallDirectory = selectedPath;
            }
        }
    }

    private void OnRequestCloseWindow()
    {
        Close();
    }

    private void OnWindowClosing(object? sender, WindowClosingEventArgs e)
    {
        if (!_viewModel.CanCloseWindow)
        {
            e.Cancel = true;
        }
    }

    private async void OnWindowOpened(object? sender, EventArgs e)
    {
        BringToForeground();
        await _viewModel.OnWindowOpenedAsync().ConfigureAwait(true);
    }

    private void BringToForeground()
    {
        nint hwnd = TryGetPlatformHandle()?.Handle ?? nint.Zero;
        if (hwnd != nint.Zero)
        {
            _ = ForegroundWindowHelper.TryBringWindowToForeground(hwnd);
        }

        Activate();
    }
}
