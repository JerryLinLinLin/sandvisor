using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;

namespace Sandvisor.App.Views;

public sealed partial class InspectorAnalysisView : UserControl
{
    private const double CompactBreakpointWidth = 660.0;
    private bool _isCompactLayout;

    public InspectorAnalysisView()
    {
        InitializeComponent();
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == BoundsProperty)
        {
            UpdateResponsiveLayout(Bounds.Width);
        }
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
        }
    }
}
