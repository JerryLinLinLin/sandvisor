using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;
using Avalonia.VisualTree;
using Sandvisor.App.ViewModels;

namespace Sandvisor.App.Views;

/// <summary>
/// The package details that slide in over the software store and over a template's installed software.
/// </summary>
public sealed partial class StoreDetailDrawerView : UserControl
{
    private SoftwareStoreViewModel? _store;
    private CancellationTokenSource? _copyFeedbackCts;

    public StoreDetailDrawerView()
    {
        InitializeComponent();
    }

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        AttachStore(DataContext as SoftwareStoreViewModel);
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        AttachStore(DataContext as SoftwareStoreViewModel);
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        AttachStore(null);
        CancelCopyFeedback();
        base.OnDetachedFromVisualTree(e);
    }

    protected override void OnSizeChanged(SizeChangedEventArgs e)
    {
        base.OnSizeChanged(e);

        // Leave a strip of the store visible, so there is always somewhere to click to close the details.
        PackageDetailDrawer.Width = Math.Clamp(e.NewSize.Width - 48.0, 320.0, 404.0);
    }

    private void AttachStore(SoftwareStoreViewModel? store)
    {
        if (ReferenceEquals(_store, store))
        {
            return;
        }

        if (_store is not null)
        {
            _store.DetailDrawerOpened -= OnDetailDrawerOpened;
        }

        _store = store;
        if (_store is not null)
        {
            _store.DetailDrawerOpened += OnDetailDrawerOpened;
        }
    }

    private void OnDetailDrawerOpened() => DetailDrawerScrollViewer.Offset = Vector.Zero;

    private void OnDetailDrawerScrimPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        _store?.CloseDetail();
        e.Handled = true;
    }

    private async void OnCopyDetailPackageIdClick(object? sender, RoutedEventArgs e)
    {
        if (_store?.DetailDrawer is { WingetId: { Length: > 0 } wingetId } drawer)
        {
            await CopyTextWithFeedbackAsync(drawer, wingetId, "id");
        }
    }

    private async void OnCopyDetailSha256Click(object? sender, RoutedEventArgs e)
    {
        if (_store?.DetailDrawer is { InstallerSha256: { Length: > 0 } sha256 } drawer)
        {
            await CopyTextWithFeedbackAsync(drawer, sha256, "sha");
        }
    }

    private async Task CopyTextWithFeedbackAsync(StoreDetailDrawerViewModel drawer, string value, string fieldKey)
    {
        string? copiedFromWingetId = drawer.WingetId;
        try
        {
            if (TopLevel.GetTopLevel(this)?.Clipboard is not { } clipboard)
            {
                return;
            }

            await clipboard.SetTextAsync(value);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return;
        }

        if (!this.IsAttachedToVisualTree() || !IsStillShowing())
        {
            return;
        }

        CancelCopyFeedback();
        var cts = new CancellationTokenSource();
        _copyFeedbackCts = cts;
        CancellationToken token = cts.Token;
        drawer.CopiedFieldKey = fieldKey;
        try
        {
            await Task.Delay(1200, token);
            if (IsStillShowing() && string.Equals(drawer.CopiedFieldKey, fieldKey, StringComparison.Ordinal))
            {
                drawer.CopiedFieldKey = null;
            }
        }
        catch (OperationCanceledException)
        {
        }

        bool IsStillShowing() => drawer.IsOpen
            && string.Equals(drawer.WingetId, copiedFromWingetId, StringComparison.OrdinalIgnoreCase);
    }

    private void CancelCopyFeedback()
    {
        CancellationTokenSource? cts = Interlocked.Exchange(ref _copyFeedbackCts, null);
        cts?.Cancel();
        cts?.Dispose();
    }
}
