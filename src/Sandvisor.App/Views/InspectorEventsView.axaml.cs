using System.ComponentModel;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Threading;
using Sandvisor.App.ViewModels;
using Sandvisor.Core.Models;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.Views;

public sealed partial class InspectorEventsView : UserControl
{
    private readonly EntranceTransitionRunner _subTabTransitionRunner = new();
    private InspectorViewModel? _wiredViewModel;
    private bool _suppressSubTabAnimationThisTurn;

    public InspectorEventsView()
    {
        InitializeComponent();
        DataContextChanged += OnDataContextChanged;
    }

    public void ScrollToRow(TelemetryPageTab tab, int rowIndexOnPage)
    {
        ContentControl? host = EnsureHostMounted(tab);
        if (host?.Content is IInspectorTableSubView subView)
        {
            subView.ScrollToRow(rowIndexOnPage);
        }
    }

    public void ScrollToTop(TelemetryPageTab tab)
    {
        if (GetHost(tab)?.Content is IInspectorTableSubView subView)
        {
            subView.ScrollToTop();
        }
    }

    public void ReleaseHostedTables()
    {
        _subTabTransitionRunner.Cancel();
        ReleaseHost(ProcessTableHost);
        ReleaseHost(FileTableHost);
        ReleaseHost(RegistryTableHost);
        ReleaseHost(NetworkTableHost);
        ReleaseHost(ApiTableHost);
        ReleaseHost(SignalTableHost);
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        ReleaseHostedTables();
        UnwireViewModel();
        base.OnDetachedFromVisualTree(e);
    }

    private void OnDataContextChanged(object? sender, EventArgs e)
    {
        UnwireViewModel();

        if (DataContext is InspectorViewModel vm)
        {
            _wiredViewModel = vm;
            vm.PropertyChanged += OnViewModelPropertyChanged;
            _ = EnsureHostMounted(MapSubTab(vm.SelectedEventsSubTab));
        }
        else
        {
            ReleaseHostedTables();
        }
    }

    private void UnwireViewModel()
    {
        if (_wiredViewModel is not null)
        {
            _wiredViewModel.PropertyChanged -= OnViewModelPropertyChanged;
            _wiredViewModel = null;
        }
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (_wiredViewModel is not InspectorViewModel vm)
        {
            return;
        }

        if (e.PropertyName == nameof(InspectorViewModel.SelectedTab))
        {
            if (vm.IsTabEvents)
            {
                _ = EnsureHostMounted(MapSubTab(vm.SelectedEventsSubTab));
                SuppressSubTabAnimationForCurrentTurn();
            }
            else
            {
                _subTabTransitionRunner.Cancel();
            }
        }
        else if (e.PropertyName == nameof(InspectorViewModel.SelectedEventsSubTab))
        {
            ContentControl? host = EnsureHostMounted(MapSubTab(vm.SelectedEventsSubTab));
            if (host is not null
                && vm.IsTabEvents
                && IsEffectivelyVisible
                && !_suppressSubTabAnimationThisTurn)
            {
                _subTabTransitionRunner.Run(host, EntranceTransitionKind.SubTabFade, () => vm.IsAnimationEnabled);
            }
        }
    }

    private void SuppressSubTabAnimationForCurrentTurn()
    {
        if (_suppressSubTabAnimationThisTurn)
        {
            return;
        }

        _suppressSubTabAnimationThisTurn = true;
        Dispatcher.UIThread.Post(
            () => _suppressSubTabAnimationThisTurn = false,
            DispatcherPriority.Loaded);
    }

    private ContentControl? EnsureHostMounted(TelemetryPageTab tab)
    {
        ContentControl? host = GetHost(tab);
        if (host is null)
        {
            return null;
        }

        if (host.Content is null)
        {
            UserControl? view = tab switch
            {
                TelemetryPageTab.ProcessTree => new InspectorEventsProcessTableView(),
                TelemetryPageTab.Files => new InspectorEventsFileTableView(),
                TelemetryPageTab.Registry => new InspectorEventsRegistryTableView(),
                TelemetryPageTab.Network => new InspectorEventsNetworkTableView(),
                TelemetryPageTab.Api => new InspectorEventsApiTableView(),
                TelemetryPageTab.SecuritySignals => new InspectorEventsSignalTableView(),
                _ => null,
            };

            if (view is not null)
            {
                host.Content = view;
            }
        }

        return host;
    }

    private ContentControl? GetHost(TelemetryPageTab tab) => tab switch
    {
        TelemetryPageTab.ProcessTree => ProcessTableHost,
        TelemetryPageTab.Files => FileTableHost,
        TelemetryPageTab.Registry => RegistryTableHost,
        TelemetryPageTab.Network => NetworkTableHost,
        TelemetryPageTab.Api => ApiTableHost,
        TelemetryPageTab.SecuritySignals => SignalTableHost,
        _ => null,
    };

    private static TelemetryPageTab MapSubTab(InspectorEventsSubTab subTab) => subTab switch
    {
        InspectorEventsSubTab.Processes => TelemetryPageTab.ProcessTree,
        InspectorEventsSubTab.Files => TelemetryPageTab.Files,
        InspectorEventsSubTab.Registry => TelemetryPageTab.Registry,
        InspectorEventsSubTab.Network => TelemetryPageTab.Network,
        InspectorEventsSubTab.Api => TelemetryPageTab.Api,
        InspectorEventsSubTab.Signals => TelemetryPageTab.SecuritySignals,
        _ => TelemetryPageTab.ProcessTree,
    };

    private static void ReleaseHost(ContentControl host)
    {
        if (host.Content is Control child)
        {
            child.DataContext = null;
        }

        host.Content = null;
    }
}
