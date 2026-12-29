using Avalonia.Controls;
using Sandvisor.App.Controls;
using Sandvisor.App.ViewModels;

namespace Sandvisor.App.Views;

public sealed partial class InspectorGraphView : UserControl
{
    public InspectorGraphView()
    {
        InitializeComponent();
        DataContextChanged += OnDataContextChanged;

        BehaviorGraphControl.NodeSelected += OnGraphNodeSelected;
        BehaviorGraphControl.ZoomChanged += OnGraphZoomChanged;
        BehaviorGraphControl.NodeLocateRequested += OnGraphNodeLocateRequested;
        BehaviorGraphControl.NodeCopyRequested += OnGraphNodeCopyRequested;
        BehaviorGraphControl.LayoutResetRequested += OnGraphLayoutResetRequested;
    }

    private void OnDataContextChanged(object? sender, EventArgs e)
    {
        if (DataContext is InspectorViewModel vm)
        {
            vm.UpdateGraphZoom(BehaviorGraphControl.ZoomScale);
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
}
