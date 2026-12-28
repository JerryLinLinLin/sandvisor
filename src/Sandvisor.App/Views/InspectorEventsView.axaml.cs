using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Threading;
using Sandvisor.App.ViewModels;
using Sandvisor.Core.Models;

namespace Sandvisor.App.Views;

public sealed partial class InspectorEventsView : UserControl
{
    private readonly Dictionary<TelemetryPageTab, (ScrollViewer Body, EventHandler<ScrollChangedEventArgs> Handler)> _scrollers = [];

    public InspectorEventsView()
    {
        InitializeComponent();
        DataContextChanged += OnDataContextChanged;

        ProcessTableHost.SizeChanged += (_, e) => AutoFit(TelemetryPageTab.ProcessTree, e.NewSize.Width);
        FileTableHost.SizeChanged += (_, e) => AutoFit(TelemetryPageTab.Files, e.NewSize.Width);
        RegistryTableHost.SizeChanged += (_, e) => AutoFit(TelemetryPageTab.Registry, e.NewSize.Width);
        NetworkTableHost.SizeChanged += (_, e) => AutoFit(TelemetryPageTab.Network, e.NewSize.Width);
        ApiTableHost.SizeChanged += (_, e) => AutoFit(TelemetryPageTab.Api, e.NewSize.Width);
        SignalTableHost.SizeChanged += (_, e) => AutoFit(TelemetryPageTab.SecuritySignals, e.NewSize.Width);

        WireListScrollSync(TelemetryPageTab.ProcessTree, ProcessItemsList, ProcessHeaderScroller);
        WireListScrollSync(TelemetryPageTab.Files, FileItemsList, FileHeaderScroller);
        WireListScrollSync(TelemetryPageTab.Registry, RegistryItemsList, RegistryHeaderScroller);
        WireListScrollSync(TelemetryPageTab.Network, NetworkItemsList, NetworkHeaderScroller);
        WireListScrollSync(TelemetryPageTab.Api, ApiItemsList, ApiHeaderScroller);
        WireListScrollSync(TelemetryPageTab.SecuritySignals, SignalItemsList, SignalHeaderScroller);
    }

    public void ScrollToRow(TelemetryPageTab tab, int rowIndexOnPage)
    {
        Dispatcher.UIThread.Post(() =>
        {
            ListBox? list = GetListBox(tab);
            if (list is null || list.ItemCount <= 0)
            {
                return;
            }

            int clamped = Math.Clamp(rowIndexOnPage, 0, list.ItemCount - 1);
            list.ScrollIntoView(clamped);
        }, DispatcherPriority.Background);
    }

    public void ScrollToTop(TelemetryPageTab tab)
    {
        Dispatcher.UIThread.Post(() =>
        {
            if (_scrollers.TryGetValue(tab, out var entry))
            {
                entry.Body.Offset = new Vector(entry.Body.Offset.X, 0);
            }
        }, DispatcherPriority.Background);
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        foreach ((ScrollViewer body, EventHandler<ScrollChangedEventArgs> handler) in _scrollers.Values)
        {
            body.ScrollChanged -= handler;
        }

        _scrollers.Clear();
        base.OnDetachedFromVisualTree(e);
    }

    private void OnDataContextChanged(object? sender, EventArgs e)
    {
        AutoFit(TelemetryPageTab.ProcessTree, ProcessTableHost.Bounds.Width);
        AutoFit(TelemetryPageTab.Files, FileTableHost.Bounds.Width);
        AutoFit(TelemetryPageTab.Registry, RegistryTableHost.Bounds.Width);
        AutoFit(TelemetryPageTab.Network, NetworkTableHost.Bounds.Width);
        AutoFit(TelemetryPageTab.Api, ApiTableHost.Bounds.Width);
        AutoFit(TelemetryPageTab.SecuritySignals, SignalTableHost.Bounds.Width);
    }

    private void AutoFit(TelemetryPageTab tab, double width)
    {
        if (DataContext is InspectorViewModel vm && width > 0)
        {
            vm.AutoFitTableColumns(tab, width);
        }
    }

    private void WireListScrollSync(TelemetryPageTab tab, ListBox listBox, ScrollViewer headerScroller)
    {
        listBox.TemplateApplied += (_, e) =>
        {
            if (_scrollers.Remove(tab, out var prev))
            {
                prev.Body.ScrollChanged -= prev.Handler;
            }

            if (e.NameScope.Find<ScrollViewer>("PART_ScrollViewer") is not ScrollViewer bodyScroller)
            {
                return;
            }

            void Handler(object? s, ScrollChangedEventArgs args)
            {
                if (s is not ScrollViewer scroller)
                {
                    return;
                }

                if (Math.Abs(headerScroller.Offset.X - scroller.Offset.X) > 0.5)
                {
                    headerScroller.Offset = new Vector(scroller.Offset.X, 0);
                }

                if (DataContext is InspectorViewModel vm && vm.ActiveTableTab == tab)
                {
                    vm.UpdateActiveTableScrollOffset(scroller.Offset.Y);
                }
            }

            bodyScroller.ScrollChanged += Handler;
            _scrollers[tab] = (bodyScroller, Handler);
        };
    }

    private ListBox? GetListBox(TelemetryPageTab tab) => tab switch
    {
        TelemetryPageTab.ProcessTree => ProcessItemsList,
        TelemetryPageTab.Files => FileItemsList,
        TelemetryPageTab.Registry => RegistryItemsList,
        TelemetryPageTab.Network => NetworkItemsList,
        TelemetryPageTab.Api => ApiItemsList,
        TelemetryPageTab.SecuritySignals => SignalItemsList,
        _ => null,
    };
}
