using System.Globalization;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;
using Avalonia.Threading;
using Sandvisor.App.Controls;
using Sandvisor.App.ViewModels;
using Sandvisor.Core.Models;

namespace Sandvisor.App.Views;

public sealed partial class InspectorView : UserControl
{
    private InspectorViewModel? _wiredViewModel;

    public InspectorView()
    {
        InitializeComponent();
        DataContextChanged += OnDataContextChanged;

        BehaviorGraphControl.NodeSelected += OnGraphNodeSelected;
        BehaviorGraphControl.ZoomChanged += OnGraphZoomChanged;
        BehaviorGraphControl.NodeLocateRequested += OnGraphNodeLocateRequested;
        BehaviorGraphControl.NodeCopyRequested += OnGraphNodeCopyRequested;
        BehaviorGraphControl.LayoutResetRequested += OnGraphLayoutResetRequested;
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
            _wiredViewModel.ScrollTableToTopRequested -= OnScrollTableToTopRequested;
            _wiredViewModel.DetailInlineRenameStarted -= OnDetailInlineRenameStarted;
            _wiredViewModel = null;
        }

        if (DataContext is InspectorViewModel vm)
        {
            _wiredViewModel = vm;
            vm.CopyTextToClipboardAsync = CopyTextAsync;
            vm.ScrollToTableRowRequested += OnScrollToTableRowRequested;
            vm.ScrollTableToTopRequested += OnScrollTableToTopRequested;
            vm.DetailInlineRenameStarted += OnDetailInlineRenameStarted;
            vm.UpdateGraphZoom(BehaviorGraphControl.ZoomScale);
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

    private void OnColumnHeaderResizeDelta(object? sender, InspectorColumnResizeDeltaEventArgs e)
    {
        if (DataContext is InspectorViewModel vm
            && TryParseColumnTag(e.ResizeTag, out TelemetryPageTab tab, out int columnIndex))
        {
            vm.ResizeTableColumn(tab, columnIndex, e.DeltaX);
            e.Handled = true;
        }
    }

    private void OnColumnHeaderResizeReset(object? sender, InspectorColumnResizeResetEventArgs e)
    {
        if (DataContext is InspectorViewModel vm
            && TryParseColumnTag(e.ResizeTag, out TelemetryPageTab tab, out _))
        {
            vm.ResetTableColumns(tab);
            e.Handled = true;
        }
    }

    private void OnColumnHeaderFilterClick(object? sender, InspectorColumnFilterClickEventArgs e)
    {
        if (DataContext is not InspectorViewModel vm
            || !TryParseColumnFilterTag(e.FilterTag, out TelemetryPageTab tab, out string fieldKey))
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

    private void OnJumpPageKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter && DataContext is InspectorViewModel vm)
        {
            vm.JumpToPageCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnJumpSequenceKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter && DataContext is InspectorViewModel vm)
        {
            vm.JumpToSequenceCommand.Execute(null);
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

    private static bool TryParseColumnTag(string tag, out TelemetryPageTab tab, out int columnIndex)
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

    private static bool TryParseColumnFilterTag(string tag, out TelemetryPageTab tab, out string fieldKey)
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

    private static bool TryParseTablePrefix(string tableName, out TelemetryPageTab tab)
    {
        switch (tableName)
        {
            case "Process":
                tab = TelemetryPageTab.ProcessTree;
                return true;
            case "Artifact":
                tab = TelemetryPageTab.Artifacts;
                return true;
            case "File":
                tab = TelemetryPageTab.Files;
                return true;
            case "Registry":
                tab = TelemetryPageTab.Registry;
                return true;
            case "Network":
                tab = TelemetryPageTab.Network;
                return true;
            case "Api":
                tab = TelemetryPageTab.Api;
                return true;
            case "Signal":
                tab = TelemetryPageTab.SecuritySignals;
                return true;
            default:
                tab = default;
                return false;
        }
    }

    private void OnScrollToTableRowRequested(TelemetryPageTab tab, int rowIndexOnPage)
    {
        if (tab == TelemetryPageTab.Artifacts)
        {
            ArtifactsTabView.ScrollToRow(rowIndexOnPage);
        }
        else
        {
            EventsTabView.ScrollToRow(tab, rowIndexOnPage);
        }
    }

    private void OnScrollTableToTopRequested(TelemetryPageTab tab)
    {
        if (tab == TelemetryPageTab.Artifacts)
        {
            ArtifactsTabView.ScrollToTop();
        }
        else
        {
            EventsTabView.ScrollToTop(tab);
        }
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

    private void OnGraphNodeLocateRequested(BehaviorGraphNode node)
    {
        if (DataContext is InspectorViewModel vm)
        {
            _ = vm.LocateGraphNodeInEventsAsync(node);
        }
    }

    private void OnGraphNodeCopyRequested(BehaviorGraphNode node)
    {
        if (DataContext is InspectorViewModel vm)
        {
            _ = vm.CopyGraphNodeDetailAsync(node);
        }
    }

    private void OnGraphLayoutResetRequested()
    {
        if (DataContext is InspectorViewModel vm)
        {
            vm.UpdateGraphZoom(1.0);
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
}
