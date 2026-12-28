using Avalonia.Controls;
using Avalonia.Input;
using Sandvisor.App.ViewModels;
using Sandvisor.Core.Models;

namespace Sandvisor.App.Views;

public sealed partial class InspectorTimelineView : UserControl
{
    public InspectorTimelineView()
    {
        InitializeComponent();
        TimelineDensityStrip.BucketClicked += OnDensityBucketClicked;
    }

    private void OnDensityBucketClicked(TimelineDensityBucketDto bucket)
    {
        if (DataContext is InspectorViewModel vm)
        {
            vm.SelectTimelineDensityBucket(bucket);
        }
    }

    private void OnGanttProcessRowPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            return;
        }

        if (sender is Border { DataContext: InspectorTimelineProcessRow row }
            && DataContext is InspectorViewModel vm)
        {
            vm.ToggleTimelineProcessFilterCommand.Execute(row);
            e.Handled = true;
        }
    }
}
