using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Sandvisor.App.Controls;
using Sandvisor.App.ViewModels;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.Views;

public sealed partial class InspectorView : UserControl
{
    private const double EstimatedRowHeightPx = 38.0;

    private InspectorViewModel? _wiredViewModel;

    public InspectorView()
    {
        InitializeComponent();
        DataContextChanged += OnDataContextChanged;
        BehaviorGraphControl.NodeSelected += OnGraphNodeSelected;
        BehaviorGraphControl.ZoomChanged += OnGraphZoomChanged;

        ProcessTableHost.SizeChanged += (_, e) => AutoFitTable(InspectorTab.ProcessTree, e.NewSize.Width);
        ArtifactTableHost.SizeChanged += (_, e) => AutoFitTable(InspectorTab.Artifacts, e.NewSize.Width);
        FileTableHost.SizeChanged += (_, e) => AutoFitTable(InspectorTab.Files, e.NewSize.Width);
        RegistryTableHost.SizeChanged += (_, e) => AutoFitTable(InspectorTab.Registry, e.NewSize.Width);
        NetworkTableHost.SizeChanged += (_, e) => AutoFitTable(InspectorTab.Network, e.NewSize.Width);
        ApiTableHost.SizeChanged += (_, e) => AutoFitTable(InspectorTab.Api, e.NewSize.Width);
        SizeChanged += (_, e) => UpdateCompactTopBar(e.NewSize.Width);

        AddHandler(PointerPressedEvent, OnInspectorPointerPressed, RoutingStrategies.Tunnel);
        AddHandler(InspectorColumnHeader.FilterClickEvent, OnColumnHeaderFilterClick);
        AddHandler(InspectorColumnHeader.ResizeDeltaEvent, OnColumnHeaderResizeDelta);
        AddHandler(InspectorColumnHeader.ResizeResetEvent, OnColumnHeaderResizeReset);
    }

    private void OnInspectorPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (e.GetCurrentPoint(this).Properties.PointerUpdateKind == PointerUpdateKind.XButton1Pressed
            && DataContext is InspectorViewModel
            {
                ShowDetailStage: true,
                IsFilterDialogOpen: false,
                IsColumnFilterPopoverOpen: false,
            } vm)
        {
            vm.ReturnToOverviewCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnDataContextChanged(object? sender, EventArgs e)
    {
        if (_wiredViewModel is not null)
        {
            _wiredViewModel.CopyTextToClipboardAsync = null;
            _wiredViewModel.ScrollToTableRowRequested -= OnScrollToTableRowRequested;
            _wiredViewModel.DetailInlineRenameStarted -= OnDetailInlineRenameStarted;
            _wiredViewModel = null;
        }

        if (DataContext is InspectorViewModel vm)
        {
            _wiredViewModel = vm;
            vm.CopyTextToClipboardAsync = CopyTextAsync;
            vm.ScrollToTableRowRequested += OnScrollToTableRowRequested;
            vm.DetailInlineRenameStarted += OnDetailInlineRenameStarted;
            vm.UpdateGraphZoom(BehaviorGraphControl.ZoomScale);

            AutoFitTable(InspectorTab.ProcessTree, ProcessTableHost.Bounds.Width);
            AutoFitTable(InspectorTab.Artifacts, ArtifactTableHost.Bounds.Width);
            AutoFitTable(InspectorTab.Files, FileTableHost.Bounds.Width);
            AutoFitTable(InspectorTab.Registry, RegistryTableHost.Bounds.Width);
            AutoFitTable(InspectorTab.Network, NetworkTableHost.Bounds.Width);
            AutoFitTable(InspectorTab.Api, ApiTableHost.Bounds.Width);
            UpdateCompactTopBar(Bounds.Width);
        }
    }

    private void UpdateCompactTopBar(double width)
    {
        if (DataContext is InspectorViewModel vm && width > 0)
        {
            vm.IsCompactDetailTopBar = width < 880.0;
        }
    }

    private void AutoFitTable(InspectorTab tab, double width)
    {
        if (DataContext is InspectorViewModel vm && width > 0)
        {
            vm.AutoFitTableColumns(tab, width);
        }
    }

    private void OnColumnHeaderResizeDelta(object? sender, InspectorColumnResizeDeltaEventArgs e)
    {
        if (DataContext is InspectorViewModel vm
            && TryParseColumnTag(e.ResizeTag, out InspectorTab tab, out int columnIndex))
        {
            vm.ResizeTableColumn(tab, columnIndex, e.DeltaX);
            e.Handled = true;
        }
    }

    private void OnColumnHeaderResizeReset(object? sender, InspectorColumnResizeResetEventArgs e)
    {
        if (DataContext is InspectorViewModel vm
            && TryParseColumnTag(e.ResizeTag, out InspectorTab tab, out _))
        {
            vm.ResetTableColumns(tab);
            e.Handled = true;
        }
    }

    private void OnColumnHeaderFilterClick(object? sender, InspectorColumnFilterClickEventArgs e)
    {
        if (DataContext is not InspectorViewModel vm
            || !TryParseColumnFilterTag(e.FilterTag, out InspectorTab tab, out string fieldKey))
        {
            return;
        }

        if (ColumnFilterPopover.IsOpen)
        {
            ColumnFilterPopover.IsOpen = false;
        }

        ColumnFilterPopover.PlacementTarget = e.PlacementTarget;
        vm.OpenColumnFilter(tab, fieldKey);

        if (vm.IsColumnFilterTextOrNumeric)
        {
            Dispatcher.UIThread.Post(() =>
            {
                ColumnFilterValueTextBox.Focus();
                ColumnFilterValueTextBox.SelectAll();
            }, DispatcherPriority.Input);
        }

        e.Handled = true;
    }

    private void OnColumnFilterValueKeyDown(object? sender, KeyEventArgs e)
    {
        if (DataContext is not InspectorViewModel vm)
        {
            return;
        }

        if (e.Key == Key.Enter)
        {
            vm.ApplyColumnFilterCommand.Execute(null);
            e.Handled = true;
        }
        else if (e.Key == Key.Escape)
        {
            vm.CloseColumnFilterPopoverCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnDetailInlineRenameStarted()
    {
        Dispatcher.UIThread.Post(() =>
        {
            InspectorDetailRenameBox.Focus();
            InspectorDetailRenameBox.SelectAll();
        }, DispatcherPriority.Input);
    }

    private void OnDetailRenameKeyDown(object? sender, KeyEventArgs e)
    {
        if (DataContext is not InspectorViewModel vm)
        {
            return;
        }

        if (e.Key == Key.Enter)
        {
            e.Handled = true;
            vm.CommitDetailArchivedRenameCommand.Execute(null);
        }
        else if (e.Key == Key.Escape)
        {
            e.Handled = true;
            vm.CancelDetailArchivedRenameCommand.Execute(null);
        }
    }

    private void OnDetailRenameLostFocus(object? sender, RoutedEventArgs e)
    {
        if (DataContext is InspectorViewModel { IsRenamingDetailArchived: true } vm)
        {
            vm.CommitDetailArchivedRenameCommand.Execute(null);
        }
    }

    private static bool TryParseColumnTag(string tag, out InspectorTab tab, out int columnIndex)
    {
        tab = default;
        columnIndex = -1;

        int sep = tag.IndexOf(':');
        if (sep <= 0 || sep >= tag.Length - 1)
        {
            return false;
        }

        if (!int.TryParse(tag.AsSpan(sep + 1), NumberStyles.Integer, CultureInfo.InvariantCulture, out columnIndex))
        {
            return false;
        }

        return TryParseTablePrefix(tag[..sep], out tab);
    }

    private static bool TryParseColumnFilterTag(string tag, out InspectorTab tab, out string fieldKey)
    {
        tab = default;
        fieldKey = string.Empty;

        int sep = tag.IndexOf(':');
        if (sep <= 0 || sep >= tag.Length - 1)
        {
            return false;
        }

        if (!TryParseTablePrefix(tag[..sep], out tab))
        {
            return false;
        }

        fieldKey = tag[(sep + 1)..];
        return !string.IsNullOrWhiteSpace(fieldKey);
    }

    private static bool TryParseTablePrefix(string tableName, out InspectorTab tab)
    {
        switch (tableName)
        {
            case "Process":
                tab = InspectorTab.ProcessTree;
                return true;
            case "Artifact":
                tab = InspectorTab.Artifacts;
                return true;
            case "File":
                tab = InspectorTab.Files;
                return true;
            case "Registry":
                tab = InspectorTab.Registry;
                return true;
            case "Network":
                tab = InspectorTab.Network;
                return true;
            case "Api":
                tab = InspectorTab.Api;
                return true;
            default:
                tab = default;
                return false;
        }
    }

    private void OnScrollToTableRowRequested(InspectorTab tab, int rowIndexOnPage)
    {
        Dispatcher.UIThread.Post(() =>
        {
            (ScrollViewer? scroller, ItemsControl? itemsControl) = tab switch
            {
                InspectorTab.ProcessTree => (ProcessBodyScrollViewer, ProcessItemsControl),
                InspectorTab.Artifacts => (ArtifactBodyScrollViewer, ArtifactItemsControl),
                InspectorTab.Files => (FileBodyScrollViewer, FileItemsControl),
                InspectorTab.Registry => (RegistryBodyScrollViewer, RegistryItemsControl),
                InspectorTab.Network => (NetworkBodyScrollViewer, NetworkItemsControl),
                InspectorTab.Api => (ApiBodyScrollViewer, ApiItemsControl),
                _ => (null, null),
            };

            if (scroller is null || itemsControl is null)
            {
                return;
            }

            Control? container = itemsControl.ContainerFromIndex(rowIndexOnPage);
            if (container is not null)
            {
                container.BringIntoView();
                return;
            }

            double targetY = Math.Max(0, (rowIndexOnPage * EstimatedRowHeightPx) - (EstimatedRowHeightPx * 2.0));
            scroller.Offset = new Vector(scroller.Offset.X, targetY);
        }, DispatcherPriority.Background);
    }

    private void OnGraphNodeSelected(BehaviorGraphNode? node)
    {
        if (DataContext is InspectorViewModel vm)
        {
            vm.SelectGraphNode(node);
        }
    }

    private void OnGraphZoomChanged(double zoomScale)
    {
        if (DataContext is InspectorViewModel vm)
        {
            vm.UpdateGraphZoom(zoomScale);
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

    private void OnProcessRowPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed || IsInsideButton(e.Source as Visual))
        {
            return;
        }

        if (sender is Border { DataContext: InspectorProcessRow row }
            && DataContext is InspectorViewModel vm)
        {
            vm.SelectProcessRowCommand.Execute(row);
        }
    }

    private void OnArtifactRowPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed || IsInsideButton(e.Source as Visual))
        {
            return;
        }

        if (sender is Border { DataContext: InspectorArtifactRow row }
            && DataContext is InspectorViewModel vm)
        {
            vm.SelectArtifactRowCommand.Execute(row);
        }
    }

    private static bool IsInsideButton(Visual? visual)
    {
        Visual? current = visual;
        while (current is not null)
        {
            if (current is Button)
            {
                return true;
            }

            current = current.GetVisualParent();
        }

        return false;
    }

    private void OnFileRowPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            return;
        }

        if (sender is Border { DataContext: InspectorFileRow row }
            && DataContext is InspectorViewModel vm)
        {
            vm.SelectFileRowCommand.Execute(row);
        }
    }

    private void OnRegistryRowPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            return;
        }

        if (sender is Border { DataContext: InspectorRegistryRow row }
            && DataContext is InspectorViewModel vm)
        {
            vm.SelectRegistryRowCommand.Execute(row);
        }
    }

    private void OnNetworkRowPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            return;
        }

        if (sender is Border { DataContext: InspectorNetworkRow row }
            && DataContext is InspectorViewModel vm)
        {
            vm.SelectNetworkRowCommand.Execute(row);
        }
    }

    private void OnApiRowPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            return;
        }

        if (sender is Border { DataContext: InspectorApiRow row }
            && DataContext is InspectorViewModel vm)
        {
            vm.SelectApiRowCommand.Execute(row);
        }
    }
}
