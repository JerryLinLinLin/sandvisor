using System.ComponentModel;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Sandvisor.App.Localization;
using Sandvisor.App.ViewModels;
using Sandvisor.Core.Models;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.Views;

public sealed partial class InspectorEventsView : UserControl
{
    private readonly EntranceTransitionRunner _subTabTransitionRunner = new();
    private readonly ContextMenuSession _contextMenuSession;
    private InspectorViewModel? _wiredViewModel;
    private bool _wasPromotedEventsTabActive;

    public InspectorEventsView()
    {
        InitializeComponent();
        _contextMenuSession = new ContextMenuSession(this);
        DataContextChanged += OnDataContextChanged;

        ProcessTableHost.ContextRequested += OnEventsListContextRequested;
        FileTableHost.ContextRequested += OnEventsListContextRequested;
        RegistryTableHost.ContextRequested += OnEventsListContextRequested;
        NetworkTableHost.ContextRequested += OnEventsListContextRequested;
        ApiTableHost.ContextRequested += OnEventsListContextRequested;
        SignalTableHost.ContextRequested += OnEventsListContextRequested;

        ProcessTableHost.AddHandler(InputElement.PointerPressedEvent, OnTablePointerPressedTunnel, RoutingStrategies.Tunnel);
        FileTableHost.AddHandler(InputElement.PointerPressedEvent, OnTablePointerPressedTunnel, RoutingStrategies.Tunnel);
        RegistryTableHost.AddHandler(InputElement.PointerPressedEvent, OnTablePointerPressedTunnel, RoutingStrategies.Tunnel);
        NetworkTableHost.AddHandler(InputElement.PointerPressedEvent, OnTablePointerPressedTunnel, RoutingStrategies.Tunnel);
        ApiTableHost.AddHandler(InputElement.PointerPressedEvent, OnTablePointerPressedTunnel, RoutingStrategies.Tunnel);
        SignalTableHost.AddHandler(InputElement.PointerPressedEvent, OnTablePointerPressedTunnel, RoutingStrategies.Tunnel);
    }

    private static void OnTablePointerPressedTunnel(object? sender, PointerPressedEventArgs e)
    {
        if (e.GetCurrentPoint(null).Properties.IsRightButtonPressed)
        {
            // Prevent Avalonia ListBox from selecting the row on right-click (which would open
            // the workspace-dimming floating detail sheet behind the context menu).
            e.Handled = true;
        }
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
        _contextMenuSession.Close();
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
            _wasPromotedEventsTabActive = vm.IsPromotedEventsTabActive;
            vm.PropertyChanged += OnViewModelPropertyChanged;
            if (vm.ActiveTableTab is TelemetryPageTab tableTab && tableTab != TelemetryPageTab.Artifacts)
            {
                _ = EnsureHostMounted(tableTab);
            }
        }
        else
        {
            _wasPromotedEventsTabActive = false;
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
            bool wasPromoted = _wasPromotedEventsTabActive;
            bool isPromoted = vm.IsPromotedEventsTabActive;
            _wasPromotedEventsTabActive = isPromoted;

            if (isPromoted && vm.ActiveTableTab is TelemetryPageTab tableTab)
            {
                ContentControl? host = EnsureHostMounted(tableTab);
                if (host is not null
                    && IsEffectivelyVisible
                    && wasPromoted)
                {
                    _subTabTransitionRunner.Run(host, EntranceTransitionKind.SubTabFade, () => vm.IsAnimationEnabled);
                }
            }
            else
            {
                _subTabTransitionRunner.Cancel();
            }
        }
    }

    private void OnEventsListContextRequested(object? sender, ContextRequestedEventArgs e)
    {
        if (DataContext is not InspectorViewModel vm || e.Source is not Visual sourceVisual)
        {
            return;
        }

        ListBoxItem? rowContainer = sourceVisual.FindAncestorOfType<ListBoxItem>(includeSelf: true);
        ListBox? listBox = rowContainer?.FindAncestorOfType<ListBox>();
        if (listBox is null || rowContainer?.DataContext is null)
        {
            return;
        }

        // Do not mutate listBox.SelectedItem on right-click; mutating selection opens the
        // workspace-dimming floating detail overlay behind the open context menu.

        var items = new List<object>(6);
        switch (rowContainer.DataContext)
        {
            case InspectorProcessRow procRow:
            {
                string copyPath = !string.IsNullOrWhiteSpace(procRow.Record.ImagePath)
                    ? procRow.Record.ImagePath
                    : procRow.ImageName;
                items.Add(ContextMenuFactory.CreateItem(
                    Loc.Instance.InspectorMenuCopyPath,
                    IconKind.Copy,
                    () => _ = vm.CopyTextWithToastAsync(copyPath, procRow.ImageName),
                    isEnabled: !string.IsNullOrWhiteSpace(copyPath)));

                if (!string.IsNullOrWhiteSpace(procRow.Record.CommandLine))
                {
                    items.Add(ContextMenuFactory.CreateItem(
                        Loc.Instance.InspectorMenuCopyCommandLine,
                        IconKind.Code,
                        () => _ = vm.CopyTextWithToastAsync(procRow.Record.CommandLine, procRow.ImageName)));
                }

                if (procRow.ProcessId > 0)
                {
                    ContextMenuFactory.AddSeparatorIfNeeded(items);
                    items.Add(ContextMenuFactory.CreateItem(
                        Loc.Instance.InspectorMenuViewProcessFiles,
                        IconKind.File,
                        () => vm.ScopeEventsToProcess(
                            TelemetryPageTab.Files,
                            procRow.ProcessId,
                            procRow.Record.ProcessStartKey,
                            procRow.ImageName)));
                    items.Add(ContextMenuFactory.CreateItem(
                        Loc.Instance.InspectorMenuViewProcessNetwork,
                        IconKind.Globe,
                        () => vm.ScopeEventsToProcess(
                            TelemetryPageTab.Network,
                            procRow.ProcessId,
                            procRow.Record.ProcessStartKey,
                            procRow.ImageName)));
                    items.Add(ContextMenuFactory.CreateItem(
                        Loc.Instance.InspectorMenuViewProcessApi,
                        IconKind.Activity,
                        () => vm.ScopeEventsToProcess(
                            TelemetryPageTab.Api,
                            procRow.ProcessId,
                            procRow.Record.ProcessStartKey,
                            procRow.ImageName)));
                }

                break;
            }

            case InspectorFileRow fileRow:
            {
                items.Add(ContextMenuFactory.CreateItem(
                    Loc.Instance.InspectorMenuCopyPath,
                    IconKind.Copy,
                    () => _ = vm.CopyTextWithToastAsync(fileRow.Record.Path),
                    isEnabled: !string.IsNullOrWhiteSpace(fileRow.Record.Path)));

                if (fileRow.Record.ProcessId > 0)
                {
                    ContextMenuFactory.AddSeparatorIfNeeded(items);
                    items.Add(ContextMenuFactory.CreateItem(
                        Loc.Instance.InspectorMenuFilterByProcess,
                        IconKind.Filter,
                        () => vm.ScopeEventsToProcess(
                            TelemetryPageTab.Files,
                            fileRow.Record.ProcessId,
                            fileRow.Record.ProcessStartKey,
                            fileRow.Record.ProcessName)));
                }

                break;
            }

            case InspectorRegistryRow regRow:
            {
                items.Add(ContextMenuFactory.CreateItem(
                    Loc.Instance.InspectorMenuCopyKeyPath,
                    IconKind.Copy,
                    () => _ = vm.CopyTextWithToastAsync(regRow.DisplayKeyPath),
                    isEnabled: !string.IsNullOrWhiteSpace(regRow.DisplayKeyPath)));

                if (regRow.Record.ProcessId > 0)
                {
                    ContextMenuFactory.AddSeparatorIfNeeded(items);
                    items.Add(ContextMenuFactory.CreateItem(
                        Loc.Instance.InspectorMenuFilterByProcess,
                        IconKind.Filter,
                        () => vm.ScopeEventsToProcess(
                            TelemetryPageTab.Registry,
                            regRow.Record.ProcessId,
                            regRow.Record.ProcessStartKey,
                            regRow.Record.ProcessName)));
                }

                break;
            }

            case InspectorNetworkRow netRow:
            {
                items.Add(ContextMenuFactory.CreateItem(
                    Loc.Instance.InspectorMenuCopyDestination,
                    IconKind.Copy,
                    () => _ = vm.CopyTextWithToastAsync(netRow.DestinationDisplay),
                    isEnabled: !string.IsNullOrWhiteSpace(netRow.DestinationDisplay)));

                if (netRow.Record.ProcessId > 0)
                {
                    ContextMenuFactory.AddSeparatorIfNeeded(items);
                    items.Add(ContextMenuFactory.CreateItem(
                        Loc.Instance.InspectorMenuFilterByProcess,
                        IconKind.Filter,
                        () => vm.ScopeEventsToProcess(
                            TelemetryPageTab.Network,
                            netRow.Record.ProcessId,
                            netRow.Record.ProcessStartKey,
                            netRow.Record.ProcessName)));
                }

                break;
            }

            case InspectorApiRow apiRow:
            {
                string apiCallText = string.IsNullOrWhiteSpace(apiRow.Record.ArgumentsSummary)
                    ? apiRow.Record.ApiName
                    : $"{apiRow.Record.ApiName}({apiRow.Record.ArgumentsSummary})";
                items.Add(ContextMenuFactory.CreateItem(
                    Loc.Instance.InspectorMenuCopyApiCall,
                    IconKind.Copy,
                    () => _ = vm.CopyTextWithToastAsync(apiCallText),
                    isEnabled: !string.IsNullOrWhiteSpace(apiCallText)));

                if (apiRow.Record.ProcessId > 0)
                {
                    ContextMenuFactory.AddSeparatorIfNeeded(items);
                    items.Add(ContextMenuFactory.CreateItem(
                        Loc.Instance.InspectorMenuFilterByProcess,
                        IconKind.Filter,
                        () => vm.ScopeEventsToProcess(
                            TelemetryPageTab.Api,
                            apiRow.Record.ProcessId,
                            apiRow.Record.ProcessStartKey,
                            apiRow.Record.ProcessName)));
                }

                break;
            }

            case InspectorDetectionListRow detRow:
            {
                if (detRow.Finding is { } finding)
                {
                    string copyText = detRow.IsFindingChildEvidence
                        ? detRow.PrimaryText
                        : (!string.IsNullOrWhiteSpace(finding.Detail) ? finding.Detail : finding.Title);
                    items.Add(ContextMenuFactory.CreateItem(
                        Loc.Instance.InspectorMenuCopySummary,
                        IconKind.Copy,
                        () => _ = vm.CopyTextWithToastAsync(copyText, finding.Title),
                        isEnabled: !string.IsNullOrWhiteSpace(copyText)));

                    if (finding.LeadPid > 0)
                    {
                        ContextMenuFactory.AddSeparatorIfNeeded(items);
                        items.Add(ContextMenuFactory.CreateItem(
                            Loc.Instance.InspectorMenuFilterByProcess,
                            IconKind.Filter,
                            () => vm.ScopeEventsToProcess(
                                TelemetryPageTab.SecuritySignals,
                                finding.LeadPid,
                                0UL,
                                finding.LeadActor)));
                    }
                }
                else
                {
                    return;
                }

                break;
            }

            case InspectorSignalRow sigRow:
            {
                items.Add(ContextMenuFactory.CreateItem(
                    Loc.Instance.InspectorMenuCopySummary,
                    IconKind.Copy,
                    () => _ = vm.CopyTextWithToastAsync(sigRow.Summary, sigRow.SignalDisplay),
                    isEnabled: !string.IsNullOrWhiteSpace(sigRow.Summary)));

                if (sigRow.Record.ProcessId > 0)
                {
                    ContextMenuFactory.AddSeparatorIfNeeded(items);
                    items.Add(ContextMenuFactory.CreateItem(
                        Loc.Instance.InspectorMenuFilterByProcess,
                        IconKind.Filter,
                        () => vm.ScopeEventsToProcess(
                            TelemetryPageTab.SecuritySignals,
                            sigRow.Record.ProcessId,
                            sigRow.Record.ProcessStartKey,
                            sigRow.Record.ProcessName)));
                }

                break;
            }

            default:
                return;
        }

        _contextMenuSession.Show(rowContainer, e, items);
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

    private static void ReleaseHost(ContentControl host)
    {
        if (host.Content is Control child)
        {
            child.DataContext = null;
        }

        host.Content = null;
    }
}
