using System.ComponentModel;
using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Sandvisor.App.Controls;
using Sandvisor.App.Localization;
using Sandvisor.App.ViewModels;
using Sandvisor.Core.Models;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.Views;

public sealed partial class InspectorView : UserControl
{
    private readonly record struct PrimaryTabEntry(
        InspectorTab Tab,
        Button Button,
        IconKind Icon,
        Func<string> LabelSelector);

    private readonly EntranceTransitionRunner _stageTransitionRunner = new();
    private readonly EntranceTransitionRunner _tabTransitionRunner = new();
    private readonly PrimaryTabEntry[] _primaryTabEntries;

    private InspectorViewModel? _wiredViewModel;
    private bool _hasSyncedInitialState;
    private bool _lastShowOverviewStage;
    private bool _lastShowDetailStage;
    private InspectorTab _lastSelectedTab;
    private bool _suppressTabAnimationThisTurn;
    private bool _locSubscribed;

    public InspectorView()
    {
        InitializeComponent();
        _primaryTabEntries =
        [
            new(InspectorTab.Signals, TabSignalsButton, IconKind.Shield, () => Loc.Instance.InspectorEventsSubSignals),
            new(InspectorTab.Analysis, TabAnalysisButton, IconKind.Activity, () => Loc.Instance.InspectorTabAnalysis),
            new(InspectorTab.Report, TabReportButton, IconKind.FileText, () => Loc.Instance.InspectorTabReport),
            new(InspectorTab.Graph, TabGraphButton, IconKind.Network, () => Loc.Instance.InspectorTabGraph),
            new(InspectorTab.Artifacts, TabArtifactsButton, IconKind.Package, () => Loc.Instance.InspectorTabArtifacts),
            new(InspectorTab.ProcessTree, TabProcessTreeButton, IconKind.Cpu, () => Loc.Instance.InspectorEventsSubProcess),
            new(InspectorTab.Files, TabFilesButton, IconKind.Folder, () => Loc.Instance.InspectorEventsSubFiles),
            new(InspectorTab.Registry, TabRegistryButton, IconKind.Layers, () => Loc.Instance.InspectorEventsSubRegistry),
            new(InspectorTab.Network, TabNetworkButton, IconKind.Globe, () => Loc.Instance.InspectorEventsSubNetwork),
            new(InspectorTab.Api, TabApiButton, IconKind.Code, () => Loc.Instance.InspectorEventsSubApi),
        ];

        DataContextChanged += OnDataContextChanged;

        SizeChanged += (_, e) => UpdateCompactTopBar(e.NewSize.Width);
        PrimaryTabsBarHost.SizeChanged += (_, _) => UpdatePrimaryTabsOverflow();
        WorkspaceStageHost.SizeChanged += (_, e) => UpdateFloatingSheetWidth(e.NewSize.Width);

        AddHandler(PointerPressedEvent, OnInspectorPointerPressed, RoutingStrategies.Tunnel);
        AddHandler(InspectorColumnHeader.FilterClickEvent, OnColumnHeaderFilterClick);
        AddHandler(InspectorColumnHeader.ResizeDeltaEvent, OnColumnHeaderResizeDelta);
        AddHandler(InspectorColumnHeader.ResizeResetEvent, OnColumnHeaderResizeReset);
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        ReleaseHostedViews();
        UnwireViewModel();
        base.OnDetachedFromVisualTree(e);
    }

    private void OnInspectorPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (e.GetCurrentPoint(this).Properties.PointerUpdateKind == PointerUpdateKind.XButton1Pressed
            && DataContext is InspectorViewModel
            {
                ShowDetailStage: true,
                IsEndAnalysisConfirmOpen: false,
                IsFilterDialogOpen: false,
                IsColumnFilterPopoverOpen: false,
            } vm)
        {
            if (vm.HasDetailDrawer)
            {
                vm.CloseDetailDrawerCommand.Execute(null);
            }
            else
            {
                vm.ReturnToOverviewCommand.Execute(null);
            }

            e.Handled = true;
        }
    }

    private void OnDetailOverlayScrimPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (ReferenceEquals(e.Source, InspectorDetailOverlayScrim)
            && DataContext is InspectorViewModel { HasDetailDrawer: true } vm)
        {
            vm.CloseDetailDrawerCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void UpdateFloatingSheetWidth(double stageWidth)
    {
        if (stageWidth > 0)
        {
            InspectorDetailDrawer.Width = Math.Clamp(stageWidth - 44.0, 300.0, 380.0);
        }
    }

    private void OnDataContextChanged(object? sender, EventArgs e)
    {
        UnwireViewModel();

        if (DataContext is InspectorViewModel vm)
        {
            _wiredViewModel = vm;
            vm.CopyTextToClipboardAsync = CopyTextAsync;
            vm.ScrollToTableRowRequested += OnScrollToTableRowRequested;
            vm.ScrollTableToTopRequested += OnScrollTableToTopRequested;
            vm.DetailInlineRenameStarted += OnDetailInlineRenameStarted;
            vm.PropertyChanged += OnViewModelPropertyChanged;
            if (!_locSubscribed)
            {
                Loc.Instance.PropertyChanged += OnLocalizationChanged;
                _locSubscribed = true;
            }

            UpdateCompactTopBar(Bounds.Width);

            SyncMountedHosts(vm, allowStageAnimation: false, allowTabAnimation: false);
            _lastShowOverviewStage = vm.ShowOverviewStage;
            _lastShowDetailStage = vm.ShowDetailStage;
            _lastSelectedTab = vm.SelectedTab;
            _hasSyncedInitialState = true;
            SchedulePrimaryTabsOverflowUpdate();
        }
        else
        {
            ReleaseHostedViews();
        }
    }

    private void UnwireViewModel()
    {
        if (_locSubscribed)
        {
            Loc.Instance.PropertyChanged -= OnLocalizationChanged;
            _locSubscribed = false;
        }

        if (_wiredViewModel is not null)
        {
            _wiredViewModel.CopyTextToClipboardAsync = null;
            _wiredViewModel.ScrollToTableRowRequested -= OnScrollToTableRowRequested;
            _wiredViewModel.ScrollTableToTopRequested -= OnScrollTableToTopRequested;
            _wiredViewModel.DetailInlineRenameStarted -= OnDetailInlineRenameStarted;
            _wiredViewModel.PropertyChanged -= OnViewModelPropertyChanged;
            _wiredViewModel = null;
        }
    }

    private void OnLocalizationChanged(object? sender, PropertyChangedEventArgs e)
    {
        SchedulePrimaryTabsOverflowUpdate();
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (_wiredViewModel is not InspectorViewModel vm)
        {
            return;
        }

        switch (e.PropertyName)
        {
            case nameof(InspectorViewModel.ShowOverviewStage):
            case nameof(InspectorViewModel.ShowDetailStage):
            case nameof(InspectorViewModel.IsOverviewMode):
                SyncMountedHosts(vm, allowStageAnimation: _hasSyncedInitialState, allowTabAnimation: false);
                SchedulePrimaryTabsOverflowUpdate();
                break;

            case nameof(InspectorViewModel.SelectedTab):
                SyncMountedHosts(vm, allowStageAnimation: false, allowTabAnimation: _hasSyncedInitialState);
                UpdatePrimaryTabsOverflow();
                break;

            case nameof(InspectorViewModel.HasDetailDrawer):
                SyncDetailDrawerHost(vm);
                if (vm.HasDetailDrawer)
                {
                    UpdateFloatingSheetWidth(WorkspaceStageHost.Bounds.Width);
                }

                break;

            case nameof(InspectorViewModel.DetectionBadgeCount):
            case nameof(InspectorViewModel.IsDetectionBadgeWarn):
                SchedulePrimaryTabsOverflowUpdate();
                break;

            case nameof(InspectorViewModel.IsFilterDialogOpen):
                SyncFilterDialogHost(vm);
                break;

            case nameof(InspectorViewModel.IsAnimationEnabled):
                if (!vm.IsAnimationEnabled)
                {
                    _stageTransitionRunner.Cancel();
                    _tabTransitionRunner.Cancel();
                }

                break;
        }
    }

    private void SyncMountedHosts(
        InspectorViewModel vm,
        bool allowStageAnimation,
        bool allowTabAnimation)
    {
        bool showOverview = vm.ShowOverviewStage;
        bool showDetail = vm.ShowDetailStage;
        InspectorTab selectedTab = vm.SelectedTab;

        bool enteredOverview = showOverview && !_lastShowOverviewStage;
        bool enteredDetail = showDetail && !_lastShowDetailStage;
        bool returnedFromDetail = enteredOverview && _lastShowDetailStage;
        InspectorTab previousTab = _lastSelectedTab;
        bool tabChanged = selectedTab != previousTab;
        bool switchedBetweenPromotedEventsTabs = tabChanged
            && IsPromotedEventsTab(previousTab)
            && IsPromotedEventsTab(selectedTab);

        if (showOverview && OverviewViewHost.Content is null)
        {
            OverviewViewHost.Content = new InspectorOverviewView();
        }

        ContentControl? activeTabHost = null;
        if (showDetail)
        {
            activeTabHost = EnsureTabHostMounted(selectedTab);
        }

        SyncDetailDrawerHost(vm);
        SyncFilterDialogHost(vm);

        _lastShowOverviewStage = showOverview;
        _lastShowDetailStage = showDetail;
        _lastSelectedTab = selectedTab;

        if (!showOverview && !showDetail)
        {
            _stageTransitionRunner.Cancel();
            _tabTransitionRunner.Cancel();
            return;
        }

        if (!allowStageAnimation && !allowTabAnimation)
        {
            return;
        }

        if (enteredDetail && allowStageAnimation)
        {
            _tabTransitionRunner.Cancel();
            SuppressTabAnimationForCurrentTurn();
            _stageTransitionRunner.Run(
                InspectorDetailStage,
                EntranceTransitionKind.PageEntrance,
                () => vm.IsAnimationEnabled);
            return;
        }

        if (enteredOverview && allowStageAnimation)
        {
            _tabTransitionRunner.Cancel();
            // Cold Overview reveal after initial IPC shares MainWindow's outer PageEntrance slide;
            // use a pure opacity fade (0px shift) so nested glides never double-stack.
            EntranceTransitionKind kind = returnedFromDetail
                ? EntranceTransitionKind.StageReturn
                : EntranceTransitionKind.SubTabFade;
            _stageTransitionRunner.Run(OverviewViewHost, kind, () => vm.IsAnimationEnabled);
            return;
        }

        if (showDetail && tabChanged && allowTabAnimation && !_suppressTabAnimationThisTurn && activeTabHost is not null)
        {
            if (switchedBetweenPromotedEventsTabs)
            {
                // InspectorEventsView already runs SubTabFade on the inner table host.
                _tabTransitionRunner.Cancel();
            }
            else
            {
                _tabTransitionRunner.Run(
                    activeTabHost,
                    EntranceTransitionKind.PrimaryTabReveal,
                    () => vm.IsAnimationEnabled);
            }
        }
    }

    private static bool IsPromotedEventsTab(InspectorTab tab) => tab is
        InspectorTab.ProcessTree
        or InspectorTab.Files
        or InspectorTab.Registry
        or InspectorTab.Network
        or InspectorTab.Api
        or InspectorTab.Signals;

    private void SuppressTabAnimationForCurrentTurn()
    {
        if (_suppressTabAnimationThisTurn)
        {
            return;
        }

        _suppressTabAnimationThisTurn = true;
        Dispatcher.UIThread.Post(
            () => _suppressTabAnimationThisTurn = false,
            DispatcherPriority.Loaded);
    }

    private ContentControl EnsureTabHostMounted(InspectorTab tab)
    {
        ContentControl host = tab switch
        {
            InspectorTab.Analysis => AnalysisTabHost,
            InspectorTab.Report => ReportTabHost,
            InspectorTab.Graph => GraphTabHost,
            InspectorTab.Artifacts => ArtifactsTabHost,
            InspectorTab.ProcessTree
                or InspectorTab.Files
                or InspectorTab.Registry
                or InspectorTab.Network
                or InspectorTab.Api
                or InspectorTab.Signals => EventsTabHost,
            _ => AnalysisTabHost,
        };

        if (host.Content is null)
        {
            host.Content = tab switch
            {
                InspectorTab.Analysis => new InspectorAnalysisView(),
                InspectorTab.Report => new InspectorReportView(),
                InspectorTab.Graph => new InspectorGraphView(),
                InspectorTab.Artifacts => new InspectorArtifactsView(),
                InspectorTab.ProcessTree
                    or InspectorTab.Files
                    or InspectorTab.Registry
                    or InspectorTab.Network
                    or InspectorTab.Api
                    or InspectorTab.Signals => new InspectorEventsView(),
                _ => new InspectorAnalysisView(),
            };
        }

        return host;
    }

    private void SyncDetailDrawerHost(InspectorViewModel vm)
    {
        if (vm.HasDetailDrawer && DetailDrawerHost.Content is null)
        {
            DetailDrawerHost.Content = new InspectorDetailDrawerView();
        }
    }

    private void SyncFilterDialogHost(InspectorViewModel vm)
    {
        if (vm.IsFilterDialogOpen)
        {
            if (FilterDialogHost.Content is null)
            {
                FilterDialogHost.Content = new InspectorFilterDialogView();
            }
        }
        else if (FilterDialogHost.Content is not null)
        {
            ReleaseHost(FilterDialogHost);
        }
    }

    private void ReleaseHostedViews()
    {
        _stageTransitionRunner.Cancel();
        _tabTransitionRunner.Cancel();

        ColumnFilterPopover.IsOpen = false;
        ColumnFilterPopover.PlacementTarget = null;
        PrimaryTabsOverflowPopup.IsOpen = false;

        if (EventsTabHost.Content is InspectorEventsView eventsView)
        {
            eventsView.ReleaseHostedTables();
        }

        ReleaseHost(OverviewViewHost);
        ReleaseHost(AnalysisTabHost);
        ReleaseHost(GraphTabHost);
        ReleaseHost(ArtifactsTabHost);
        ReleaseHost(ReportTabHost);
        ReleaseHost(EventsTabHost);
        ReleaseHost(DetailDrawerHost);
        ReleaseHost(FilterDialogHost);

        _hasSyncedInitialState = false;
        _lastShowOverviewStage = false;
        _lastShowDetailStage = false;
        _suppressTabAnimationThisTurn = false;
    }

    private static void ReleaseHost(ContentControl host)
    {
        if (host.Content is Control child)
        {
            child.DataContext = null;
        }

        host.Content = null;
    }

    private void UpdateCompactTopBar(double width)
    {
        if (DataContext is InspectorViewModel vm && width > 0)
        {
            vm.IsCompactDetailTopBar = width < 880.0;
        }
    }

    private void OnColumnHeaderResizeDelta(object? sender, InspectorColumnResizeDeltaEventArgs e)
    {
        if (DataContext is InspectorViewModel vm
            && TryParseColumnTag(e.ResizeTag, out TelemetryPageTab tab, out int columnIndex))
        {
            vm.ResizeTableColumn(tab, columnIndex, e.DeltaX);
            e.Handled = true;
        }
    }

    private void OnColumnHeaderResizeReset(object? sender, InspectorColumnResizeResetEventArgs e)
    {
        if (DataContext is InspectorViewModel vm
            && TryParseColumnTag(e.ResizeTag, out TelemetryPageTab tab, out _))
        {
            vm.ResetTableColumns(tab);
            e.Handled = true;
        }
    }

    private void OnColumnHeaderFilterClick(object? sender, InspectorColumnFilterClickEventArgs e)
    {
        if (DataContext is not InspectorViewModel vm
            || !TryParseColumnFilterTag(e.FilterTag, out TelemetryPageTab tab, out string fieldKey))
        {
            return;
        }

        if (ColumnFilterPopover.IsOpen)
        {
            ColumnFilterPopover.IsOpen = false;
        }

        ColumnFilterPopover.PlacementTarget = e.PlacementTarget;
        vm.OpenColumnFilter(tab, fieldKey);

        if (vm.IsColumnFilterTextOrNumeric)
        {
            Dispatcher.UIThread.Post(() =>
            {
                if (!this.IsAttachedToVisualTree() || !ColumnFilterPopover.IsOpen)
                {
                    return;
                }

                ColumnFilterValueTextBox.Focus();
                ColumnFilterValueTextBox.SelectAll();
            }, DispatcherPriority.Input);
        }

        e.Handled = true;
    }

    private void OnColumnFilterPopoverClosed(object? sender, EventArgs e)
    {
        ColumnFilterPopover.PlacementTarget = null;
    }

    private void OnFilterDialogBackdropPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (ReferenceEquals(e.Source, InspectorFilterDialogBackdrop)
            && DataContext is InspectorViewModel vm)
        {
            vm.CloseGlobalFilterDialogCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnEndAnalysisBackdropPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (ReferenceEquals(e.Source, EndAnalysisConfirmBackdrop)
            && DataContext is InspectorViewModel vm)
        {
            vm.CancelEndAnalysisCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnPrimaryTabsOverflowClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is InspectorViewModel { OverflowTabs.Count: > 0 })
        {
            PrimaryTabsOverflowPopup.IsOpen = !PrimaryTabsOverflowPopup.IsOpen;
        }
    }

    private void OnOverflowTabItemClick(object? sender, RoutedEventArgs e)
    {
        PrimaryTabsOverflowPopup.IsOpen = false;
        if (sender is Button { DataContext: InspectorOverflowTabItem item }
            && DataContext is InspectorViewModel vm)
        {
            vm.SelectInspectorTabCommand.Execute(item.Tab);
        }
    }

    private void SchedulePrimaryTabsOverflowUpdate()
    {
        Dispatcher.UIThread.Post(UpdatePrimaryTabsOverflow, DispatcherPriority.Render);
    }

    internal void UpdatePrimaryTabsOverflow()
    {
        if (DataContext is not InspectorViewModel vm || !vm.ShowDetailStage)
        {
            return;
        }

        double availableWidth = PrimaryTabsBarHost.Bounds.Width;
        if (availableWidth <= 0)
        {
            return;
        }

        const double TabSpacing = 13.0;
        const double DividerWidth = 3.0; // 1px divider + 2px horizontal margin
        const double OverflowButtonMarginAndSlack = 10.0; // 8px left margin + 2px layout slack
        const int GroupDividerBeforeIndex = 5; // Separates Behavior Detections/Analysis/Report/Graph/Artifacts from ProcessTree..API

        double[] itemWidths = new double[_primaryTabEntries.Length];
        double totalNeeded = 0;
        int activeTabIndex = -1;
        for (int i = 0; i < _primaryTabEntries.Length; i++)
        {
            if (_primaryTabEntries[i].Tab == vm.SelectedTab)
            {
                activeTabIndex = i;
            }

            Button btn = _primaryTabEntries[i].Button;
            if (!btn.IsVisible)
            {
                btn.IsVisible = true;
            }

            btn.Measure(new Size(double.PositiveInfinity, 40));
            double w = Math.Ceiling(btn.DesiredSize.Width);
            itemWidths[i] = w;
            if (i > 0)
            {
                totalNeeded += TabSpacing;
            }

            if (i == GroupDividerBeforeIndex)
            {
                totalNeeded += DividerWidth + TabSpacing;
            }

            totalNeeded += w;
        }

        double MeasureOverflowReserve(string candidateLabel, bool isActive)
        {
            PrimaryTabsOverflowButton.IsVisible = true;
            PrimaryTabsOverflowButton.Classes.Set("Active", isActive);
            PrimaryTabsOverflowLabel.Text = candidateLabel;
            PrimaryTabsOverflowButton.Measure(new Size(double.PositiveInfinity, 40));
            return Math.Ceiling(PrimaryTabsOverflowButton.DesiredSize.Width) + OverflowButtonMarginAndSlack;
        }

        int ComputeVisibleCount(double reserveWidth)
        {
            double budget = Math.Max(140.0, availableWidth - reserveWidth);
            double used = 0;
            int count = 0;
            for (int i = 0; i < _primaryTabEntries.Length; i++)
            {
                double extra = itemWidths[i];
                if (i > 0)
                {
                    extra += TabSpacing;
                }

                if (i == GroupDividerBeforeIndex)
                {
                    extra += DividerWidth + TabSpacing;
                }

                if (used + extra <= budget || count < 2)
                {
                    used += extra;
                    count++;
                }
                else
                {
                    break;
                }
            }

            return count;
        }

        int visibleCount = _primaryTabEntries.Length;
        if (totalNeeded > availableWidth + 0.5)
        {
            double initialReserve = MeasureOverflowReserve(
                Loc.FormatApp("Inspector.TabsMoreCountFormat", _primaryTabEntries.Length),
                isActive: false);
            visibleCount = ComputeVisibleCount(initialReserve);

            if (visibleCount < _primaryTabEntries.Length)
            {
                bool activeHidden = activeTabIndex >= visibleCount;
                string exactLabel = activeHidden
                    ? _primaryTabEntries[activeTabIndex].LabelSelector()
                    : Loc.FormatApp("Inspector.TabsMoreCountFormat", _primaryTabEntries.Length - visibleCount);
                double exactReserve = MeasureOverflowReserve(exactLabel, isActive: activeHidden);
                int refinedCount = ComputeVisibleCount(exactReserve);
                if (refinedCount != visibleCount)
                {
                    visibleCount = refinedCount;
                    if (visibleCount < _primaryTabEntries.Length)
                    {
                        bool refinedActiveHidden = activeTabIndex >= visibleCount;
                        string refinedLabel = refinedActiveHidden
                            ? _primaryTabEntries[activeTabIndex].LabelSelector()
                            : Loc.FormatApp("Inspector.TabsMoreCountFormat", _primaryTabEntries.Length - visibleCount);
                        double refinedReserve = MeasureOverflowReserve(refinedLabel, isActive: refinedActiveHidden);
                        visibleCount = Math.Min(visibleCount, ComputeVisibleCount(refinedReserve));
                    }
                }
            }
        }

        for (int i = 0; i < _primaryTabEntries.Length; i++)
        {
            _primaryTabEntries[i].Button.IsVisible = i < visibleCount;
        }

        PrimaryTabsGroupDivider.IsVisible = visibleCount > GroupDividerBeforeIndex;

        vm.OverflowTabs.Clear();
        if (visibleCount >= _primaryTabEntries.Length)
        {
            PrimaryTabsOverflowButton.IsVisible = false;
            PrimaryTabsOverflowButton.Classes.Set("Active", false);
            PrimaryTabsOverflowPopup.IsOpen = false;
            return;
        }

        InspectorOverflowTabItem? activeOverflowItem = null;
        for (int i = visibleCount; i < _primaryTabEntries.Length; i++)
        {
            PrimaryTabEntry entry = _primaryTabEntries[i];
            bool isActive = vm.SelectedTab == entry.Tab;
            int badge = entry.Tab == InspectorTab.Signals ? vm.DetectionBadgeCount : 0;
            bool isBadgeWarn = entry.Tab == InspectorTab.Signals && vm.IsDetectionBadgeWarn;
            var overflowItem = new InspectorOverflowTabItem(entry.Tab, entry.Icon, entry.LabelSelector, isActive, badge, isBadgeWarn);
            vm.OverflowTabs.Add(overflowItem);
            if (isActive)
            {
                activeOverflowItem = overflowItem;
            }
        }

        PrimaryTabsOverflowButton.IsVisible = true;
        PrimaryTabsOverflowButton.Classes.Set("Active", activeOverflowItem is not null);
        PrimaryTabsOverflowLabel.Text = activeOverflowItem is not null
            ? activeOverflowItem.Label
            : Loc.FormatApp("Inspector.TabsMoreCountFormat", vm.OverflowTabs.Count);
    }

    private void OnColumnFilterValueKeyDown(object? sender, KeyEventArgs e)
    {
        if (DataContext is not InspectorViewModel vm)
        {
            return;
        }

        if (e.Key == Key.Enter)
        {
            vm.ApplyColumnFilterCommand.Execute(null);
            e.Handled = true;
        }
        else if (e.Key == Key.Escape)
        {
            vm.CloseColumnFilterPopoverCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnJumpPageKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter && DataContext is InspectorViewModel vm)
        {
            vm.JumpToPageCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnJumpSequenceKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter && DataContext is InspectorViewModel vm)
        {
            vm.JumpToSequenceCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnDetailInlineRenameStarted()
    {
        Dispatcher.UIThread.Post(() =>
        {
            if (!this.IsAttachedToVisualTree())
            {
                return;
            }

            InspectorDetailRenameBox.Focus();
            InspectorDetailRenameBox.SelectAll();
        }, DispatcherPriority.Input);
    }

    private void OnDetailRenameKeyDown(object? sender, KeyEventArgs e)
    {
        if (DataContext is not InspectorViewModel vm)
        {
            return;
        }

        if (e.Key == Key.Enter)
        {
            e.Handled = true;
            vm.CommitDetailArchivedRenameCommand.Execute(null);
        }
        else if (e.Key == Key.Escape)
        {
            e.Handled = true;
            vm.CancelDetailArchivedRenameCommand.Execute(null);
        }
    }

    private void OnDetailRenameLostFocus(object? sender, RoutedEventArgs e)
    {
        if (DataContext is InspectorViewModel { IsRenamingDetailArchived: true } vm)
        {
            vm.CommitDetailArchivedRenameCommand.Execute(null);
        }
    }

    private static bool TryParseColumnTag(string tag, out TelemetryPageTab tab, out int columnIndex)
    {
        tab = default;
        columnIndex = -1;

        int sep = tag.IndexOf(':');
        if (sep <= 0 || sep >= tag.Length - 1)
        {
            return false;
        }

        if (!int.TryParse(tag.AsSpan(sep + 1), NumberStyles.Integer, CultureInfo.InvariantCulture, out columnIndex))
        {
            return false;
        }

        return TryParseTablePrefix(tag[..sep], out tab);
    }

    private static bool TryParseColumnFilterTag(string tag, out TelemetryPageTab tab, out string fieldKey)
    {
        tab = default;
        fieldKey = string.Empty;

        int sep = tag.IndexOf(':');
        if (sep <= 0 || sep >= tag.Length - 1)
        {
            return false;
        }

        if (!TryParseTablePrefix(tag[..sep], out tab))
        {
            return false;
        }

        fieldKey = tag[(sep + 1)..];
        return !string.IsNullOrWhiteSpace(fieldKey);
    }

    private static bool TryParseTablePrefix(string tableName, out TelemetryPageTab tab)
    {
        switch (tableName)
        {
            case "Process":
                tab = TelemetryPageTab.ProcessTree;
                return true;
            case "Artifact":
                tab = TelemetryPageTab.Artifacts;
                return true;
            case "File":
                tab = TelemetryPageTab.Files;
                return true;
            case "Registry":
                tab = TelemetryPageTab.Registry;
                return true;
            case "Network":
                tab = TelemetryPageTab.Network;
                return true;
            case "Api":
                tab = TelemetryPageTab.Api;
                return true;
            case "Signal":
                tab = TelemetryPageTab.SecuritySignals;
                return true;
            default:
                tab = default;
                return false;
        }
    }

    private void OnScrollToTableRowRequested(TelemetryPageTab tab, int rowIndexOnPage)
    {
        if (tab == TelemetryPageTab.Artifacts)
        {
            ContentControl host = EnsureTabHostMounted(InspectorTab.Artifacts);
            if (host.Content is InspectorArtifactsView artifactsView)
            {
                artifactsView.ScrollToRow(rowIndexOnPage);
            }
        }
        else
        {
            ContentControl host = EnsureTabHostMounted(InspectorTab.ProcessTree);
            if (host.Content is InspectorEventsView eventsView)
            {
                eventsView.ScrollToRow(tab, rowIndexOnPage);
            }
        }
    }

    private void OnScrollTableToTopRequested(TelemetryPageTab tab)
    {
        if (tab == TelemetryPageTab.Artifacts)
        {
            if (ArtifactsTabHost.Content is InspectorArtifactsView artifactsView)
            {
                artifactsView.ScrollToTop();
            }
        }
        else if (EventsTabHost.Content is InspectorEventsView eventsView)
        {
            eventsView.ScrollToTop(tab);
        }
    }

    private async Task CopyTextAsync(string text)
    {
        TopLevel? topLevel = TopLevel.GetTopLevel(this);
        if (topLevel?.Clipboard is not null)
        {
            await topLevel.Clipboard.SetTextAsync(text);
        }
    }
}
