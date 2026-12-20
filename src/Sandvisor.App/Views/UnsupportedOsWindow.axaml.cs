using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Sandvisor.App.ViewModels;
using Sandvisor.Core.Diagnostics;

namespace Sandvisor.App.Views;

public sealed partial class UnsupportedOsWindow : Window
{
    private readonly UnsupportedOsViewModel _viewModel;

    public UnsupportedOsWindow()
        : this(new UnsupportedOsViewModel())
    {
    }

    public UnsupportedOsWindow(HostPrerequisiteItem osCheck)
        : this(new UnsupportedOsViewModel(osCheck))
    {
    }

    public UnsupportedOsWindow(UnsupportedOsViewModel viewModel)
    {
        ArgumentNullException.ThrowIfNull(viewModel);

        _viewModel = viewModel;
        InitializeComponent();
        DataContext = _viewModel;
        _viewModel.RequestClose += OnRequestClose;
        Closed += OnWindowClosed;
    }

    public UnsupportedOsViewModel ViewModel => _viewModel;

    private void OnRequestClose()
    {
        Close();
    }

    private void OnWindowClosed(object? sender, EventArgs e)
    {
        _viewModel.RequestClose -= OnRequestClose;
    }

    private void OnTopBarPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            return;
        }

        Control? current = e.Source as Control;
        while (current is not null)
        {
            if (current is Button)
            {
                return;
            }

            current = current.Parent as Control;
        }

        BeginMoveDrag(e);
    }

    private void OnMinimizeClick(object? sender, RoutedEventArgs e)
    {
        WindowState = WindowState.Minimized;
    }

    private void OnCloseClick(object? sender, RoutedEventArgs e)
    {
        Close();
    }
}
