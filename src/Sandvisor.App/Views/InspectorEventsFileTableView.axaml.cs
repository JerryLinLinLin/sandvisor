using Avalonia;
using Avalonia.Controls;
using Sandvisor.App.Controls;
using Sandvisor.Core.Models;

namespace Sandvisor.App.Views;

public sealed partial class InspectorEventsFileTableView : UserControl, IInspectorTableSubView
{
    private readonly InspectorTableScrollSync _scrollSync;

    public InspectorEventsFileTableView()
    {
        InitializeComponent();
        _scrollSync = new InspectorTableScrollSync(
            this,
            FileTableHost,
            FileHeaderScroller,
            FileItemsList,
            TelemetryPageTab.Files);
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
