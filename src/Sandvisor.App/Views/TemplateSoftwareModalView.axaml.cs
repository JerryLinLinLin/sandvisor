using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;
using Avalonia.VisualTree;
using Sandvisor.App.ViewModels;

namespace Sandvisor.App.Views;

public sealed partial class TemplateSoftwareModalView : UserControl
{
    private const double CompactColumnWidthThreshold = 860.0;
    private TemplateSoftwareModalViewModel? _subscribedVm;
    private CancellationTokenSource? _copyFeedbackCts;

    public TemplateSoftwareModalView()
    {
        InitializeComponent();
        DataContextChanged += OnViewDataContextChanged;
        SizeChanged += OnModalSizeChanged;
        DetachedFromVisualTree += OnDetachedFromVisualTree;
    }

    private void OnViewDataContextChanged(object? sender, EventArgs e)
    {
        if (_subscribedVm is not null)
        {
            _subscribedVm.CategorySelectionChanged -= OnCategorySelectionChanged;
            _subscribedVm.DetailDrawerOpened -= OnDetailDrawerOpened;
            _subscribedVm = null;
        }

        if (DataContext is TemplateSoftwareModalViewModel vm)
        {
            _subscribedVm = vm;
            vm.CategorySelectionChanged += OnCategorySelectionChanged;
            vm.DetailDrawerOpened += OnDetailDrawerOpened;
            UpdateResponsiveLayout(Bounds.Width);
        }
    }

    private void OnDetachedFromVisualTree(object? sender, VisualTreeAttachmentEventArgs e)
    {
        if (_subscribedVm is not null)
        {
            _subscribedVm.CategorySelectionChanged -= OnCategorySelectionChanged;
            _subscribedVm.DetailDrawerOpened -= OnDetailDrawerOpened;
            _subscribedVm = null;
        }

        CancellationTokenSource? copyCts = Interlocked.Exchange(ref _copyFeedbackCts, null);
        if (copyCts is not null)
        {
            copyCts.Cancel();
            copyCts.Dispose();
        }
    }

    private void OnModalSizeChanged(object? sender, SizeChangedEventArgs e)
    {
        UpdateResponsiveLayout(e.NewSize.Width);
    }

    private void UpdateResponsiveLayout(double width)
    {
        if (width <= 0)
        {
            return;
        }

        if (DataContext is TemplateSoftwareModalViewModel vm)
        {
            vm.IsCompactColumns = width < CompactColumnWidthThreshold;
        }

        if (PackageDetailDrawer is not null)
        {
            double clampedDrawerWidth = Math.Min(404.0, Math.Max(320.0, width - 48.0));
            PackageDetailDrawer.Width = clampedDrawerWidth;
        }
    }

    private void OnCategorySelectionChanged()
    {
        ScrollViewer? scrollViewer = CuratedAppsList?.FindDescendantOfType<ScrollViewer>();
        if (scrollViewer is not null)
        {
            scrollViewer.Offset = Vector.Zero;
        }
    }

    private void OnDetailDrawerOpened()
    {
        if (DetailDrawerScrollViewer is not null)
        {
            DetailDrawerScrollViewer.Offset = Vector.Zero;
        }
    }

    private void OnStoreAppCardPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed
            || IsInsideInteractiveControl(e.Source, sender as Visual))
        {
            return;
        }

        if (sender is Control { DataContext: StoreAppCardViewModel card }
            && DataContext is TemplateSoftwareModalViewModel vm)
        {
            vm.OpenCuratedCardDetailCommand.Execute(card);
            e.Handled = true;
        }
    }

    private void OnCommunityPackageRowPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed
            || IsInsideInteractiveControl(e.Source, sender as Visual))
        {
            return;
        }

        if (sender is Control { DataContext: StoreCommunityPackageRow row }
            && DataContext is TemplateSoftwareModalViewModel vm)
        {
            vm.OpenCommunityPackageDetailCommand.Execute(row.Package);
            e.Handled = true;
        }
    }

    private void OnInventoryItemRowPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed
            || IsInsideInteractiveControl(e.Source, sender as Visual))
        {
            return;
        }

        if (sender is Control { DataContext: InventoryAppItemViewModel item }
            && DataContext is TemplateSoftwareModalViewModel vm)
        {
            vm.OpenInventoryItemDetailCommand.Execute(item);
            e.Handled = true;
        }
    }

    private void OnDetailDrawerScrimPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (DataContext is TemplateSoftwareModalViewModel vm)
        {
            vm.CloseDetailDrawerCommand.Execute(null);
            e.Handled = true;
        }
    }

    private async void OnCopyDetailPackageIdClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is TemplateSoftwareModalViewModel vm
            && !string.IsNullOrWhiteSpace(vm.DetailDrawer.WingetId))
        {
            await CopyTextWithFeedbackAsync(vm.DetailDrawer, vm.DetailDrawer.WingetId, "id");
        }
    }

    private async void OnCopyDetailSha256Click(object? sender, RoutedEventArgs e)
    {
        if (DataContext is TemplateSoftwareModalViewModel vm
            && !string.IsNullOrWhiteSpace(vm.DetailDrawer.InstallerSha256))
        {
            await CopyTextWithFeedbackAsync(vm.DetailDrawer, vm.DetailDrawer.InstallerSha256, "sha");
        }
    }

    private async Task CopyTextWithFeedbackAsync(StoreDetailDrawerViewModel drawer, string value, string fieldKey)
    {
        string? expectedWingetId = drawer.WingetId;
        try
        {
            TopLevel? topLevel = TopLevel.GetTopLevel(this);
            if (topLevel?.Clipboard is null)
            {
                return;
            }

            await topLevel.Clipboard.SetTextAsync(value);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return;
        }

        if (!this.IsAttachedToVisualTree()
            || !drawer.IsOpen
            || !string.Equals(drawer.WingetId, expectedWingetId, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        CancellationTokenSource? oldCts = Interlocked.Exchange(ref _copyFeedbackCts, new CancellationTokenSource());
        if (oldCts is not null)
        {
            oldCts.Cancel();
            oldCts.Dispose();
        }

        CancellationToken token = _copyFeedbackCts!.Token;
        drawer.CopiedFieldKey = fieldKey;
        try
        {
            await Task.Delay(1200, token);
            if (!token.IsCancellationRequested
                && string.Equals(drawer.WingetId, expectedWingetId, StringComparison.OrdinalIgnoreCase)
                && string.Equals(drawer.CopiedFieldKey, fieldKey, StringComparison.Ordinal))
            {
                drawer.CopiedFieldKey = null;
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private static bool IsInsideInteractiveControl(object? source, Visual? stopAt)
    {
        for (Visual? current = source as Visual; current is not null && !ReferenceEquals(current, stopAt); current = current.GetVisualParent())
        {
            if (current is Button)
            {
                return true;
            }
        }

        return false;
    }
}
