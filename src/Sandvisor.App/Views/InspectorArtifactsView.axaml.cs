using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Threading;
using Sandvisor.App.ViewModels;
using Sandvisor.Core.Models;

namespace Sandvisor.App.Views;

public sealed partial class InspectorArtifactsView : UserControl
{
    private ScrollViewer? _bodyScroller;

    public InspectorArtifactsView()
    {
        InitializeComponent();
        DataContextChanged += OnDataContextChanged;
        ArtifactTableHost.SizeChanged += (_, e) => AutoFit(e.NewSize.Width);
        ArtifactItemsList.TemplateApplied += OnArtifactListTemplateApplied;
    }

    public void ScrollToRow(int rowIndexOnPage)
    {
        Dispatcher.UIThread.Post(() =>
        {
            if (ArtifactItemsList.ItemCount <= 0)
            {
                return;
            }

            int clamped = Math.Clamp(rowIndexOnPage, 0, ArtifactItemsList.ItemCount - 1);
            ArtifactItemsList.ScrollIntoView(clamped);
        }, DispatcherPriority.Background);
    }

    public void ScrollToTop()
    {
        Dispatcher.UIThread.Post(() =>
        {
            if (_bodyScroller is not null)
            {
                _bodyScroller.Offset = new Vector(_bodyScroller.Offset.X, 0);
            }
        }, DispatcherPriority.Background);
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        if (_bodyScroller is not null)
        {
            _bodyScroller.ScrollChanged -= OnBodyScrollChanged;
            _bodyScroller = null;
        }

        base.OnDetachedFromVisualTree(e);
    }

    private void OnDataContextChanged(object? sender, EventArgs e)
    {
        AutoFit(ArtifactTableHost.Bounds.Width);
    }

    private void AutoFit(double width)
    {
        if (DataContext is InspectorViewModel vm && width > 0)
        {
            vm.AutoFitTableColumns(TelemetryPageTab.Artifacts, width);
        }
    }

    private void OnArtifactListTemplateApplied(object? sender, TemplateAppliedEventArgs e)
    {
        if (_bodyScroller is not null)
        {
            _bodyScroller.ScrollChanged -= OnBodyScrollChanged;
            _bodyScroller = null;
        }

        _bodyScroller = e.NameScope.Find<ScrollViewer>("PART_ScrollViewer");
        if (_bodyScroller is not null)
        {
            _bodyScroller.ScrollChanged += OnBodyScrollChanged;
        }
    }

    private void OnBodyScrollChanged(object? sender, ScrollChangedEventArgs e)
    {
        if (sender is not ScrollViewer scroller)
        {
            return;
        }

        if (Math.Abs(ArtifactHeaderScroller.Offset.X - scroller.Offset.X) > 0.5)
        {
            ArtifactHeaderScroller.Offset = new Vector(scroller.Offset.X, 0);
        }

        if (DataContext is InspectorViewModel { ActiveTableTab: TelemetryPageTab.Artifacts } vm)
        {
            vm.UpdateActiveTableScrollOffset(scroller.Offset.Y);
        }
    }
}
