using Avalonia;
using Avalonia.Controls;
using Sandvisor.App.Controls;
using Sandvisor.Core.Models;

namespace Sandvisor.App.Views;

public sealed partial class InspectorEventsProcessTableView : UserControl, IInspectorTableSubView
{
    private readonly InspectorTableScrollSync _scrollSync;

    public InspectorEventsProcessTableView()
    {
        InitializeComponent();
        _scrollSync = new InspectorTableScrollSync(
            this,
            ProcessTableHost,
            ProcessHeaderScroller,
            ProcessItemsList,
            TelemetryPageTab.ProcessTree);
    }

    public void ScrollToRow(int rowIndexOnPage)
    {
        _scrollSync.ScrollToRow(rowIndexOnPage);
    }

    public void ScrollToTop()
    {
        _scrollSync.ScrollToTop();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        _scrollSync.Detach();
        base.OnDetachedFromVisualTree(e);
    }
}
