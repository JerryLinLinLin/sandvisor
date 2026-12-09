using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;
using Sandvisor.App.ViewModels;

namespace Sandvisor.App.Views;

public sealed partial class ActivityView : UserControl
{
    private ActivityViewModel? _wiredViewModel;

    public ActivityView()
    {
        InitializeComponent();
        DataContextChanged += OnDataContextChanged;
    }

    private void OnDataContextChanged(object? sender, EventArgs e)
    {
        if (_wiredViewModel is not null)
        {
            _wiredViewModel.CopyTextToClipboardAsync = null;
            _wiredViewModel = null;
        }

        if (DataContext is ActivityViewModel vm)
        {
            _wiredViewModel = vm;
            vm.CopyTextToClipboardAsync = CopyTextAsync;
        }
    }

    private async Task CopyTextAsync(string text)
    {
        TopLevel? topLevel = TopLevel.GetTopLevel(this);
        if (topLevel?.Clipboard is not null)
        {
            await topLevel.Clipboard.SetTextAsync(text);
        }
    }

    private void OnActivityRowPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            return;
        }

        if (sender is Border { DataContext: ActivityTimelineItemViewModel entry }
            && DataContext is ActivityViewModel vm)
        {
            vm.SelectEntryCommand.Execute(entry);
        }
    }

    private async void OnCopyLogClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not ActivityViewModel vm)
        {
            return;
        }

        string text = vm.FormatTimelineForClipboard();
        if (!string.IsNullOrWhiteSpace(text))
        {
            await CopyTextAsync(text);
            vm.NotifyCopied();
        }
    }
}
