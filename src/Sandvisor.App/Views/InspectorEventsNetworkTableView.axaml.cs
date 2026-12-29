using Avalonia;
using Avalonia.Controls;
using Sandvisor.App.Controls;
using Sandvisor.Core.Models;

namespace Sandvisor.App.Views;

public sealed partial class InspectorEventsNetworkTableView : UserControl, IInspectorTableSubView
{
    private readonly InspectorTableScrollSync _scrollSync;

    public InspectorEventsNetworkTableView()
    {
        InitializeComponent();
        _scrollSync = new InspectorTableScrollSync(
            this,
            NetworkTableHost,
            NetworkHeaderScroller,
            NetworkItemsList,
            TelemetryPageTab.Network);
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
