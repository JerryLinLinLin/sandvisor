using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Interactivity;
using Sandvisor.App.Controls;

namespace Sandvisor.App.Views;

public sealed partial class InspectorAnalysisView : UserControl
{
    private const double CompactBreakpointWidth = 660.0;
    private bool _isCompactLayout;

    public InspectorAnalysisView()
    {
        InitializeComponent();
        AnalysisScoreTimeline.ViewStateChanged += SyncScoreChartToolbarState;
        SyncScoreChartToolbarState();
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == BoundsProperty)
        {
            UpdateResponsiveLayout(Bounds.Width);
        }
    }

    private void OnScoreChartPanModeClick(object? sender, RoutedEventArgs e)
    {
        AnalysisScoreTimeline.InteractionMode = ChartInteractionMode.Pan;
        SyncScoreChartToolbarState();
    }

    private void OnScoreChartBoxZoomModeClick(object? sender, RoutedEventArgs e)
    {
        AnalysisScoreTimeline.InteractionMode = ChartInteractionMode.BoxZoom;
        SyncScoreChartToolbarState();
    }

    private void OnScoreChartAutoFitYClick(object? sender, RoutedEventArgs e)
    {
        AnalysisScoreTimeline.AutoFitYToVisibleData();
        SyncScoreChartToolbarState();
    }

    private void OnScoreChartFollowLiveClick(object? sender, RoutedEventArgs e)
    {
        AnalysisScoreTimeline.JumpToLive();
        SyncScoreChartToolbarState();
    }

    private void OnScoreChartResetZoomClick(object? sender, RoutedEventArgs e)
    {
        AnalysisScoreTimeline.ResetZoom();
        SyncScoreChartToolbarState();
    }

    private void SyncScoreChartToolbarState()
    {
        bool isPan = AnalysisScoreTimeline.InteractionMode == ChartInteractionMode.Pan;
        ScoreChartPanModeButton.Classes.Set("Active", isPan);
        ScoreChartBoxZoomModeButton.Classes.Set("Active", !isPan);
        ScoreChartResetZoomButton.IsEnabled = AnalysisScoreTimeline.IsZoomed;
        ScoreChartFollowLiveButton.IsVisible = !AnalysisScoreTimeline.IsFollowingLive;
    }

    private void UpdateResponsiveLayout(double width)
    {
        if (width <= 0.0)
        {
            return;
        }

        bool compact = width < CompactBreakpointWidth;
        if (compact == _isCompactLayout)
        {
            return;
        }

        _isCompactLayout = compact;

        if (compact)
        {
            AnalysisCompactOuterScroller.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
            AnalysisSplitGrid.ColumnDefinitions = new ColumnDefinitions("*");
            AnalysisSplitGrid.RowDefinitions = new RowDefinitions("Auto,Auto");

            Grid.SetColumn(AnalysisLeftPanelBorder, 0);
            Grid.SetRow(AnalysisLeftPanelBorder, 0);
            AnalysisLeftPanelBorder.BorderThickness = new Thickness(0, 0, 0, 1);
            AnalysisLeftScrollViewer.VerticalScrollBarVisibility = ScrollBarVisibility.Disabled;

            Grid.SetColumn(AnalysisRightScrollViewer, 0);
            Grid.SetRow(AnalysisRightScrollViewer, 1);
            AnalysisRightScrollViewer.VerticalScrollBarVisibility = ScrollBarVisibility.Disabled;
            AnalysisRightContentStack.Margin = new Thickness(16, 14);

            AnalysisSkeletonSplitGrid.ColumnDefinitions = new ColumnDefinitions("*");
            AnalysisSkeletonSplitGrid.RowDefinitions = new RowDefinitions("Auto,Auto");
            Grid.SetColumn(AnalysisSkeletonLeftBorder, 0);
            Grid.SetRow(AnalysisSkeletonLeftBorder, 0);
            AnalysisSkeletonLeftBorder.BorderThickness = new Thickness(0, 0, 0, 1);
            Grid.SetColumn(AnalysisSkeletonRightPanel, 0);
            Grid.SetRow(AnalysisSkeletonRightPanel, 1);
            AnalysisSkeletonRightPanel.Margin = new Thickness(16, 14);
        }
        else
        {
            AnalysisCompactOuterScroller.VerticalScrollBarVisibility = ScrollBarVisibility.Disabled;
            AnalysisSplitGrid.ColumnDefinitions = new ColumnDefinitions("396,*");
            AnalysisSplitGrid.RowDefinitions = new RowDefinitions("*");

            Grid.SetColumn(AnalysisLeftPanelBorder, 0);
            Grid.SetRow(AnalysisLeftPanelBorder, 0);
            AnalysisLeftPanelBorder.BorderThickness = new Thickness(0, 0, 1, 0);
            AnalysisLeftScrollViewer.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;

            Grid.SetColumn(AnalysisRightScrollViewer, 1);
            Grid.SetRow(AnalysisRightScrollViewer, 0);
            AnalysisRightScrollViewer.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
            AnalysisRightContentStack.Margin = new Thickness(22, 16);

            AnalysisSkeletonSplitGrid.ColumnDefinitions = new ColumnDefinitions("396,*");
            AnalysisSkeletonSplitGrid.RowDefinitions = new RowDefinitions("*");
            Grid.SetColumn(AnalysisSkeletonLeftBorder, 0);
            Grid.SetRow(AnalysisSkeletonLeftBorder, 0);
            AnalysisSkeletonLeftBorder.BorderThickness = new Thickness(0, 0, 1, 0);
            Grid.SetColumn(AnalysisSkeletonRightPanel, 1);
            Grid.SetRow(AnalysisSkeletonRightPanel, 0);
            AnalysisSkeletonRightPanel.Margin = new Thickness(22, 16);
        }
    }
}
