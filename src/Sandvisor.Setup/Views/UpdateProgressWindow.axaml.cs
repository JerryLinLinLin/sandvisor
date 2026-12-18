using Avalonia.Controls;
using Avalonia.Input;
using Sandvisor.Setup.ViewModels;

namespace Sandvisor.Setup.Views;

internal sealed partial class UpdateProgressWindow : Window
{
    private readonly UpdateProgressViewModel _viewModel;

    public UpdateProgressWindow(UpdateProgressViewModel viewModel)
    {
        ArgumentNullException.ThrowIfNull(viewModel);
        _viewModel = viewModel;
        InitializeComponent();
        DataContext = _viewModel;

        _viewModel.RequestCloseWindow += Close;
        Opened += OnWindowOpened;
        Closing += OnWindowClosing;
        Closed += OnWindowClosed;
    }

    private async void OnWindowOpened(object? sender, EventArgs e)
    {
        await _viewModel.StartAsync();
    }

    private void OnWindowClosing(object? sender, WindowClosingEventArgs e)
    {
        if (!_viewModel.CanCloseWindow && e.CloseReason is not WindowCloseReason.OSShutdown)
        {
            e.Cancel = true;
        }
    }

    private void OnWindowClosed(object? sender, EventArgs e)
    {
        _viewModel.RequestCloseWindow -= Close;
        Opened -= OnWindowOpened;
        Closing -= OnWindowClosing;
        Closed -= OnWindowClosed;
    }

    private void OnCardPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (e.GetCurrentPoint(this).Properties.IsLeftButtonPressed && e.Source is not Button)
        {
            BeginMoveDrag(e);
        }
    }
}
