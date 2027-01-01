using Avalonia;
using Avalonia.Controls;
using Avalonia.VisualTree;
using Sandvisor.App.ViewModels;

namespace Sandvisor.App.Views;

public sealed partial class SoftwareStoreView : UserControl
{
    private SoftwareStoreViewModel? _store;

    public SoftwareStoreView()
    {
        InitializeComponent();
    }

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        AttachStore(DataContext as SoftwareStoreViewModel);
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        AttachStore(DataContext as SoftwareStoreViewModel);
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        AttachStore(null);
        base.OnDetachedFromVisualTree(e);
    }

    private void AttachStore(SoftwareStoreViewModel? store)
    {
        if (ReferenceEquals(_store, store))
        {
            return;
        }

        if (_store is not null)
        {
            _store.ListReset -= OnListReset;
        }

        _store = store;
        if (_store is not null)
        {
            _store.ListReset += OnListReset;
        }
    }

    private void OnListReset()
    {
        ScrollViewer? scrollViewer = StoreList.FindDescendantOfType<ScrollViewer>();
        if (scrollViewer is not null)
        {
            scrollViewer.Offset = Vector.Zero;
        }
    }
}
