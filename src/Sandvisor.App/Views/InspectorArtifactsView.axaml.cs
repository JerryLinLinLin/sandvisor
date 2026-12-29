using Avalonia;
using Avalonia.Controls;
using Sandvisor.App.Controls;
using Sandvisor.Core.Models;

namespace Sandvisor.App.Views;

public sealed partial class InspectorArtifactsView : UserControl
{
    private readonly InspectorTableScrollSync _scrollSync;

    public InspectorArtifactsView()
    {
        InitializeComponent();
        _scrollSync = new InspectorTableScrollSync(
            this,
            ArtifactTableHost,
            ArtifactHeaderScroller,
            ArtifactItemsList,
            TelemetryPageTab.Artifacts);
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
