using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Presenters;
using Avalonia.Controls.Primitives;
using Avalonia.Headless;
using Avalonia.Headless.XUnit;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Styling;
using Avalonia.VisualTree;
using Sandvisor.App;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.App.ViewModels;
using Sandvisor.App.Views;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Software;
using Sandvisor.Tests.Helpers;
using Sandvisor.Tests.Helpers.Ui;
using Sandvisor.UI.Controls;
using Xunit;

namespace Sandvisor.Tests.Integration.Ui;

[Trait("Category", "Ui")]
public sealed class ContextMenuUiTests : AvaloniaUiTestBase
{
    [AvaloniaFact]
    public async Task UnifiedProposalBContextMenuThemeAppsAndTextBoxFlyoutRenderAndGuardCleanly()
    {
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        if (Application.Current is not null)
        {
            Application.Current.RequestedThemeVariant = ThemeVariant.Light;
        }

        string tempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorCtxAppsUiTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        var shortcutService = new AppShortcutService(
            Path.Combine(tempRoot, "Shortcuts"),
            Path.Combine(tempRoot, "Desktop"),
            Path.Combine(tempRoot, "StartMenu"),
            @"C:\Program Files\Sandvisor\Sandvisor.App.exe");

        (SandvisorStateDocument state, List<RunningSandboxInfo> running) = CreateAppsContextSeedState("zh-CN");
        var backend = new RecordingBackendClient(state, running);
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail, appShortcutService: shortcutService);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            viewModel.NavigateAppsCommand.Execute(null);
            PumpUi(window);

            AppsView appsView = FindSingleDescendant<AppsView>(window);
            AssignTestIcons(viewModel.Apps.AllApps);
            PumpUi(window);

            // Right-click the running Google Chrome tile.
            Button chromeButton = Assert.Single(
                appsView.GetVisualDescendants().OfType<Button>(),
                static b => b.Classes.Contains("AppLauncherTile")
                    && b.DataContext is AppLauncherTileViewModel tile
                    && string.Equals(tile.DisplayName, "Google Chrome", StringComparison.Ordinal));

            ContextMenu openMenu = RightClickAndFindOpenContextMenu(window, chromeButton);
            Assert.False(openMenu.WindowManagerAddShadowHint);
            Assert.Equal(new CornerRadius(11), openMenu.CornerRadius);

            Border? chromeBorder = openMenu.GetVisualDescendants()
                .OfType<Border>()
                .FirstOrDefault(static b => string.Equals(b.Name, "PART_MenuChrome", StringComparison.Ordinal));
            Assert.NotNull(chromeBorder);
            Assert.NotEqual(default, chromeBorder!.BoxShadow);

            ItemsPresenter? itemsPresenter = openMenu.GetVisualDescendants()
                .OfType<ItemsPresenter>()
                .FirstOrDefault(static p => string.Equals(p.Name, "PART_ItemsPresenter", StringComparison.Ordinal));
            Assert.NotNull(itemsPresenter);
            Assert.True(Grid.GetIsSharedSizeScope(itemsPresenter!));

            List<MenuItem> visibleItems = openMenu.GetVisualDescendants()
                .OfType<MenuItem>()
                .Where(static item => item.IsVisible)
                .ToList();
            Assert.True(visibleItems.Count >= 7);
            Assert.All(visibleItems, static item => Assert.IsType<SvgIcon>(item.Icon));
            MenuItem stopAllItem = Assert.Single(visibleItems, static item => item.Classes.Contains("DangerMenuItem"));

            // Highlight "Switch to running window" for Light + Dark visual proof.
            MenuItem switchItem = visibleItems[1];
            HoverMenuItem(window, switchItem);
            Assert.True(switchItem.IsSelected);
            CaptureIfRequested(window, screenshotDir, "ctx-01-apps-light.png");

            if (Application.Current is not null)
            {
                Application.Current.RequestedThemeVariant = ThemeVariant.Dark;
            }

            PumpUi(window);
            HoverMenuItem(window, switchItem);
            CaptureIfRequested(window, screenshotDir, "ctx-02-apps-dark.png");

            // Highlight Danger item ("Stop all instances") in Dark mode.
            HoverMenuItem(window, stopAllItem);
            Assert.True(stopAllItem.IsSelected);
            CaptureIfRequested(window, screenshotDir, "ctx-03-apps-danger-hover-dark.png");

            // Close Apps menu, switch back to Light, and verify TextBox built-in ContextFlyout inherits Proposal B with zero icon indent.
            window.KeyPressQwerty(PhysicalKey.Escape, RawInputModifiers.None);
            PumpUi(window);
            if (Application.Current is not null)
            {
                Application.Current.RequestedThemeVariant = ThemeVariant.Light;
            }

            PumpUi(window);
            TextBox? searchBox = appsView.FindControl<TextBox>("AppsSearchBox");
            Assert.NotNull(searchBox);
            searchBox!.Text = "Chrome";
            PumpUi(window);

            MenuFlyoutPresenter flyoutPresenter = RightClickAndFindOpenFlyoutPresenter(window, searchBox);
            Assert.Equal(new CornerRadius(11), flyoutPresenter.CornerRadius);
            List<MenuItem> flyoutItems = flyoutPresenter.GetVisualDescendants().OfType<MenuItem>().ToList();
            Assert.NotEmpty(flyoutItems);
            Assert.All(flyoutItems, static mi =>
            {
                ContentPresenter? iconPresenter = mi.GetVisualDescendants()
                    .OfType<ContentPresenter>()
                    .FirstOrDefault(static p => string.Equals(p.Name, "PART_IconPresenter", StringComparison.Ordinal));
                Assert.NotNull(iconPresenter);
                Assert.False(iconPresenter!.IsVisible);
            });
            HoverMenuItem(window, flyoutItems.First(static mi => mi.IsEnabled));
            CaptureIfRequested(window, screenshotDir, "ctx-04-textbox-flyout-light.png");

            window.KeyPressQwerty(PhysicalKey.Escape, RawInputModifiers.None);
            PumpUi(window);

            // Verify explicit <TextBlock> headers inside MenuItem inherit Proposal B hover & danger foregrounds cleanly.
            var textBlockNormalHeader = new TextBlock { Text = "Explicit Header" };
            var textBlockDangerHeader = new TextBlock { Text = "Explicit Danger" };
            var explicitNormalItem = new MenuItem { Header = textBlockNormalHeader };
            var explicitDangerItem = new MenuItem { Header = textBlockDangerHeader };
            explicitDangerItem.Classes.Add("DangerMenuItem");
            var explicitMenu = new ContextMenu { ItemsSource = new object[] { explicitNormalItem, explicitDangerItem } };
            explicitMenu.Open(appsView);
            PumpUi(window);
            try
            {
                Color accentFgColor = Assert.IsAssignableFrom<ISolidColorBrush>(window.FindResource("AccentFgBrush")).Color;
                Color dangerFgColor = Assert.IsAssignableFrom<ISolidColorBrush>(window.FindResource("MenuDangerFgBrush")).Color;

                Assert.Equal(dangerFgColor, Assert.IsAssignableFrom<ISolidColorBrush>(textBlockDangerHeader.Foreground).Color);
                HoverMenuItem(window, explicitNormalItem);
                Assert.Equal(accentFgColor, Assert.IsAssignableFrom<ISolidColorBrush>(textBlockNormalHeader.Foreground).Color);
                HoverMenuItem(window, explicitDangerItem);
                Assert.Equal(accentFgColor, Assert.IsAssignableFrom<ISolidColorBrush>(textBlockDangerHeader.Foreground).Color);
            }
            finally
            {
                explicitMenu.Close();
                PumpUi(window);
            }

            // Verify LaunchNewTemporaryInstanceCommand respects IsHostEnvironmentReady == false.
            AppLauncherTileViewModel chromeTile = viewModel.Apps.AllApps.Single(static t => t.DisplayName == "Google Chrome");
            viewModel.Apps.IsHostEnvironmentReady = false;
            int launchCountBefore = backend.SentRequests.Count(static r => r.Command == IpcCommands.LaunchSandbox);
            await viewModel.Apps.LaunchNewTemporaryInstanceCommand.ExecuteAsync(chromeTile);
            int launchCountAfter = backend.SentRequests.Count(static r => r.Command == IpcCommands.LaunchSandbox);
            Assert.Equal(launchCountBefore, launchCountAfter);
        }
        finally
        {
            window.Close();
            TestFsHelpers.CleanupDirectory(tempRoot);
        }
    }

    [AvaloniaFact]
    public async Task SandboxesAndSnapshotsContextMenusTargetUnselectedItemAndPreserveDraftState()
    {
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        if (Application.Current is not null)
        {
            Application.Current.RequestedThemeVariant = ThemeVariant.Light;
        }

        SandvisorStateDocument seed = CreateSeedState("zh-CN");
        var backend = new RecordingBackendClient(seed, CreateSeedRunning());
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            viewModel.NavigateSandboxesCommand.Execute(null);
            PumpUi(window);

            SandboxesView sandboxesView = FindSingleDescendant<SandboxesView>(window);
            SandboxListItemViewModel reviewItem = viewModel.Sandboxes.Sandboxes.Single(static s => s.Id == ReviewSandboxId);
            SandboxListItemViewModel devItem = viewModel.Sandboxes.Sandboxes.Single(static s => s.Id == DevSandboxId);
            SandboxListItemViewModel triageItem = viewModel.Sandboxes.Sandboxes.Single(static s => s.Id == TriageSandboxId);

            // Select running ReviewSandboxId and populate a draft snapshot name.
            viewModel.Sandboxes.SelectSandboxCommand.Execute(reviewItem);
            viewModel.Sandboxes.NewSnapshotName = "Review Draft Snapshot";
            PumpUi(window);
            Assert.Equal(ReviewSandboxId, viewModel.Sandboxes.SelectedSandboxItem?.Id);

            // Right-click UNSELECTED stopped DevSandboxId in the expanded list.
            ItemsControl? expandedList = sandboxesView.FindControl<ItemsControl>("SandboxListExpandedItemsControl");
            Assert.NotNull(expandedList);
            Button devButton = Assert.Single(
                expandedList!.GetVisualDescendants().OfType<Button>(),
                static b => b.DataContext is SandboxListItemViewModel item && item.Id == DevSandboxId);

            ContextMenu devMenu = RightClickAndFindOpenContextMenu(window, devButton);
            List<MenuItem> devMenuItems = devMenu.GetVisualDescendants().OfType<MenuItem>().ToList();
            AssertNoLeadingTrailingOrConsecutiveSeparators(devMenu);

            MenuItem snapshotMenuItem = Assert.Single(
                devMenuItems,
                static mi => string.Equals(mi.Header as string, Loc.Instance.SandboxesCreateSnapshotTooltip, StringComparison.Ordinal));
            Assert.True(snapshotMenuItem.IsEnabled);

            HoverMenuItem(window, snapshotMenuItem);
            CaptureIfRequested(window, screenshotDir, "ctx-05-sandboxes-light.png");

            if (Application.Current is not null)
            {
                Application.Current.RequestedThemeVariant = ThemeVariant.Dark;
            }

            PumpUi(window);
            HoverMenuItem(window, snapshotMenuItem);
            CaptureIfRequested(window, screenshotDir, "ctx-06-sandboxes-dark.png");

            // Invoke Create snapshot on UNSELECTED DevSandboxId -> must target DevSandboxId and preserve ReviewSandboxId's draft!
            ClickMenuItem(window, snapshotMenuItem);
            await WaitForConditionAsync(
                () => backend.SentRequests.Any(static r => r.Command == IpcCommands.CreateSnapshot),
                window);

            IpcRequest snapshotReq = backend.SentRequests.Last(static r => r.Command == IpcCommands.CreateSnapshot);
            Assert.Equal(DevSandboxId, snapshotReq.SandboxId);
            Assert.NotEqual("Review Draft Snapshot", snapshotReq.Name);
            Assert.Equal(ReviewSandboxId, viewModel.Sandboxes.SelectedSandboxItem?.Id);
            Assert.Equal("Review Draft Snapshot", viewModel.Sandboxes.NewSnapshotName);

            // Stop UNSELECTED running TriageSandboxId -> must target TriageSandboxId while keeping ReviewSandboxId selected.
            Button triageButton = Assert.Single(
                expandedList.GetVisualDescendants().OfType<Button>(),
                static b => b.DataContext is SandboxListItemViewModel item && item.Id == TriageSandboxId);
            ContextMenu triageMenu = RightClickAndFindOpenContextMenu(window, triageButton);
            MenuItem stopTriageItem = Assert.Single(
                triageMenu.GetVisualDescendants().OfType<MenuItem>(),
                static mi => string.Equals(mi.Header as string, Loc.Instance.SandboxesStop, StringComparison.Ordinal));
            ClickMenuItem(window, stopTriageItem);
            await WaitForConditionAsync(
                () => backend.SentRequests.Any(static r => r.Command == IpcCommands.StopSandbox && r.SandboxId == TriageSandboxId),
                window);
            Assert.Equal(ReviewSandboxId, viewModel.Sandboxes.SelectedSandboxItem?.Id);

            // Right-click DevSandboxId -> Rename -> selects DevSandboxId and activates header inline edit after popup closes.
            devButton = Assert.Single(
                expandedList.GetVisualDescendants().OfType<Button>(),
                static b => b.DataContext is SandboxListItemViewModel item && item.Id == DevSandboxId);
            ContextMenu renameMenu = RightClickAndFindOpenContextMenu(window, devButton);
            MenuItem renameItem = Assert.Single(
                renameMenu.GetVisualDescendants().OfType<MenuItem>(),
                static mi => string.Equals(mi.Header as string, Loc.Instance.InspectorMenuRename, StringComparison.Ordinal));
            ClickMenuItem(window, renameItem);
            InlineEditableTitle? headerTitle = sandboxesView.FindControl<InlineEditableTitle>("SelectedSandboxHeaderTitle");
            Assert.NotNull(headerTitle);
            await WaitForConditionAsync(() => headerTitle!.IsEditing, window);
            Assert.Equal(DevSandboxId, viewModel.Sandboxes.SelectedSandboxItem?.Id);
            headerTitle!.CancelEdit();
            PumpUi(window);

            // Collapsed list dot item also opens the unified context menu.
            viewModel.Sandboxes.ToggleSandboxListCommand.Execute(null);
            PumpUi(window);
            AvaloniaHeadlessPlatform.ForceRenderTimerTick(1);
            Thread.Sleep(220);
            AvaloniaHeadlessPlatform.ForceRenderTimerTick(2);
            PumpUi(window);
            ItemsControl? collapsedList = sandboxesView.FindControl<ItemsControl>("SandboxListCollapsedItemsControl");
            Assert.NotNull(collapsedList);
            Button collapsedDevDot = Assert.Single(
                collapsedList!.GetVisualDescendants().OfType<Button>(),
                static b => b.DataContext is SandboxListItemViewModel item && item.Id == DevSandboxId);
            ContextMenu collapsedMenu = RightClickAndFindOpenContextMenu(window, collapsedDevDot);
            Assert.NotEmpty(collapsedMenu.GetVisualDescendants().OfType<MenuItem>());
            window.KeyPressQwerty(PhysicalKey.Escape, RawInputModifiers.None);
            PumpUi(window);

            // Snapshots row context menu works even when right-clicking blank area of Border.PropRow.
            viewModel.Sandboxes.ToggleSandboxListCommand.Execute(null);
            PumpUi(window);
            AvaloniaHeadlessPlatform.ForceRenderTimerTick(1);
            Thread.Sleep(220);
            AvaloniaHeadlessPlatform.ForceRenderTimerTick(2);
            viewModel.Sandboxes.SelectSandboxCommand.Execute(reviewItem);
            viewModel.Sandboxes.SelectTabSnapshotsCommand.Execute(null);
            PumpUi(window);

            ItemsControl? snapshotsList = sandboxesView.FindControl<ItemsControl>("SnapshotsItemsControl");
            Assert.NotNull(snapshotsList);
            Border snapshotRow = Assert.Single(
                snapshotsList!.GetVisualDescendants().OfType<Border>(),
                static b => b.Classes.Contains("PropRow") && b.DataContext is SnapshotItemViewModel);
            ContextMenu snapshotRowMenu = RightClickAndFindOpenContextMenu(window, snapshotRow, horizontalFraction: 0.65);
            List<MenuItem> snapItems = snapshotRowMenu.GetVisualDescendants().OfType<MenuItem>().ToList();
            Assert.Equal(2, snapItems.Count);
            Assert.Contains(snapItems, static mi => string.Equals(mi.Header as string, Loc.Instance.SandboxesRestoreSnapshotTooltip, StringComparison.Ordinal));
            Assert.Contains(snapItems, static mi => mi.Classes.Contains("DangerMenuItem")
                && string.Equals(mi.Header as string, Loc.Instance.SandboxesDeleteSnapshotTooltip, StringComparison.Ordinal));

            // Navigating away while a dynamic context menu is open closes it and releases its ItemsSource cleanly.
            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);
            Assert.False(snapshotRowMenu.IsOpen);
            Assert.Null(snapshotRowMenu.ItemsSource);
        }
        finally
        {
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task HomeTemplatesBaseImagesAndActivityContextMenusWorkEndToEnd()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        if (Application.Current is not null)
        {
            Application.Current.RequestedThemeVariant = ThemeVariant.Light;
        }

        SandvisorStateDocument seed = CreateSeedState("en-US");
        List<RunningSandboxInfo> running = CreateSeedRunning();
        running.Add(new RunningSandboxInfo(
            SandboxId: "eph-transient-only",
            ComputeSystemId: "vm-ephemeral",
            Name: "Transient Notepad",
            LifecycleMode: LifecycleMode.Ephemeral,
            State: SandboxInstanceState.Running,
            ActiveWindowCount: 1,
            ActiveProcessCount: 1,
            LocalRdpTunnelPort: 54099,
            BorderAccentHex: "#0066CC",
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: null,
            StartedAtUtc: DateTimeOffset.UtcNow,
            TemplateId: CleanTemplateId));

        var backend = new RecordingBackendClient(seed, running);
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 1. HomeView: Saved persistent row shows Delete; transient ephemeral row does NOT show Delete; Open in Inspector navigates.
            HomeView homeView = FindSingleDescendant<HomeView>(window);
            Border reviewRow = Assert.Single(
                homeView.GetVisualDescendants().OfType<Border>(),
                static b => b.Classes.Contains("SandboxRow")
                    && b.DataContext is HomeSandboxRowViewModel row
                    && row.SandboxId == ReviewSandboxId);
            ContextMenu homeReviewMenu = RightClickAndFindOpenContextMenu(window, reviewRow);
            AssertNoLeadingTrailingOrConsecutiveSeparators(homeReviewMenu);
            List<MenuItem> homeReviewItems = homeReviewMenu.GetVisualDescendants().OfType<MenuItem>().ToList();
            Assert.Contains(homeReviewItems, static mi => mi.Classes.Contains("DangerMenuItem")
                && string.Equals(mi.Header as string, Loc.Instance.SandboxesDelete, StringComparison.Ordinal));
            window.KeyPressQwerty(PhysicalKey.Escape, RawInputModifiers.None);
            PumpUi(window);

            Border transientRow = Assert.Single(
                homeView.GetVisualDescendants().OfType<Border>(),
                static b => b.Classes.Contains("SandboxRow")
                    && b.DataContext is HomeSandboxRowViewModel row
                    && row.SandboxId == "eph-transient-only");
            ContextMenu transientMenu = RightClickAndFindOpenContextMenu(window, transientRow);
            AssertNoLeadingTrailingOrConsecutiveSeparators(transientMenu);
            Assert.DoesNotContain(
                transientMenu.GetVisualDescendants().OfType<MenuItem>(),
                static mi => string.Equals(mi.Header as string, Loc.Instance.SandboxesDelete, StringComparison.Ordinal));
            MenuItem openInInspectorItem = Assert.Single(
                transientMenu.GetVisualDescendants().OfType<MenuItem>(),
                static mi => string.Equals(mi.Header as string, Loc.Instance.SandboxesMenuOpenInInspector, StringComparison.Ordinal));
            ClickMenuItem(window, openInInspectorItem);
            PumpUi(window);
            Assert.Equal(NavigationSection.Inspector, viewModel.CurrentSection);

            // 2. TemplatesView: Row context menu opens, Rename triggers inline edit, and active inline edit blocks row menu.
            viewModel.NavigateTemplatesCommand.Execute(null);
            PumpUi(window);
            TemplatesView templatesView = FindSingleDescendant<TemplatesView>(window);
            Border cleanTplRow = Assert.Single(
                templatesView.GetVisualDescendants().OfType<Border>(),
                static b => b.Classes.Contains("FlatRow")
                    && b.DataContext is TemplateItemViewModel tpl
                    && tpl.Id == CleanTemplateId);
            ContextMenu tplMenu = RightClickAndFindOpenContextMenu(window, cleanTplRow);
            AssertNoLeadingTrailingOrConsecutiveSeparators(tplMenu);
            MenuItem tplRenameItem = Assert.Single(
                tplMenu.GetVisualDescendants().OfType<MenuItem>(),
                static mi => string.Equals(mi.Header as string, Loc.Instance.InspectorMenuRename, StringComparison.Ordinal));
            ClickMenuItem(window, tplRenameItem);

            InlineEditableTitle tplTitle = Assert.Single(cleanTplRow.GetVisualDescendants().OfType<InlineEditableTitle>());
            await WaitForConditionAsync(() => tplTitle.IsEditing, window);

            // Right-clicking the row outside its TextBox while editing must NOT pop up the row context menu.
            RightClickAt(window, cleanTplRow, horizontalFraction: 0.55);
            Assert.Null(FindOpenContextMenu(window));
            tplTitle.CancelEdit();
            PumpUi(window);

            // 3. BaseImagesView: Row context menu shows Rename & Delete.
            viewModel.NavigateBaseImagesCommand.Execute(null);
            PumpUi(window);
            BaseImagesView baseImagesView = FindSingleDescendant<BaseImagesView>(window);
            Border baseImgRow = Assert.Single(
                baseImagesView.GetVisualDescendants().OfType<Border>(),
                static b => b.Classes.Contains("FlatRow") && b.DataContext is BaseImageItemViewModel);
            ContextMenu baseImgMenu = RightClickAndFindOpenContextMenu(window, baseImgRow);
            List<MenuItem> baseImgItems = baseImgMenu.GetVisualDescendants().OfType<MenuItem>().ToList();
            Assert.Contains(baseImgItems, static mi => string.Equals(mi.Header as string, Loc.Instance.InspectorMenuRename, StringComparison.Ordinal));
            Assert.Contains(baseImgItems, static mi => mi.Classes.Contains("DangerMenuItem")
                && string.Equals(mi.Header as string, Loc.Instance.SandboxesDelete, StringComparison.Ordinal));
            window.KeyPressQwerty(PhysicalKey.Escape, RawInputModifiers.None);
            PumpUi(window);

            // 4. ActivityView: Row context menu copies unselected entry without changing SelectedEntry; day header does not open menu.
            backend.CustomActivityEntries =
            [
                new ActivityLogEntry(
                    101,
                    DateTimeOffset.UtcNow.AddSeconds(-5),
                    ActivityCategory.Sandbox,
                    ActivitySeverity.Info,
                    "Started sandbox 7-Zip Review Lab",
                    "Launched cleanly."),
            ];
            viewModel.NavigateActivityCommand.Execute(null);
            await viewModel.Activity.RefreshFromServiceAsync();
            PumpUi(window);

            string? copiedActivityText = null;
            viewModel.Activity.CopyTextToClipboardAsync = text =>
            {
                copiedActivityText = text;
                return Task.CompletedTask;
            };

            ActivityView activityView = FindSingleDescendant<ActivityView>(window);
            TextBlock dayHeader = Assert.Single(
                activityView.GetVisualDescendants().OfType<TextBlock>(),
                static tb => tb.Classes.Contains("ActivityDayHeader") && tb.IsVisible);
            RightClickAt(window, dayHeader);
            Assert.Null(FindOpenContextMenu(window));

            Border activityRow = Assert.Single(
                activityView.GetVisualDescendants().OfType<Border>(),
                static b => b.Classes.Contains("ActivityRow") && b.DataContext is ActivityTimelineItemViewModel);
            ContextMenu activityMenu = RightClickAndFindOpenContextMenu(window, activityRow);
            MenuItem copyEntryItem = Assert.Single(
                activityMenu.GetVisualDescendants().OfType<MenuItem>(),
                static mi => string.Equals(mi.Header as string, Loc.Instance.ActivityMenuCopyEntry, StringComparison.Ordinal));
            ClickMenuItem(window, copyEntryItem);
            await WaitForConditionAsync(() => copiedActivityText is not null, window);
            Assert.Contains("Started sandbox 7-Zip Review Lab", copiedActivityText!, StringComparison.Ordinal);
            Assert.Null(viewModel.Activity.SelectedEntry);

            // Keyboard ContextRequested (Shift+F10 / Apps key on focused ListBoxItem) also opens the Activity row menu.
            ListBoxItem activityListItem = Assert.Single(
                activityView.GetVisualDescendants().OfType<ListBoxItem>(),
                static item => item.DataContext is ActivityTimelineItemViewModel);
            var keyboardContextArgs = new ContextRequestedEventArgs
            {
                RoutedEvent = Control.ContextRequestedEvent,
                Source = activityListItem,
            };
            activityListItem.RaiseEvent(keyboardContextArgs);
            PumpUi(window);
            ContextMenu? keyboardActivityMenu = FindOpenContextMenu(window);
            Assert.NotNull(keyboardActivityMenu);
            Assert.Equal(PlacementMode.BottomEdgeAlignedLeft, keyboardActivityMenu!.Placement);
            window.KeyPressQwerty(PhysicalKey.Escape, RawInputModifiers.None);
            PumpUi(window);
        }
        finally
        {
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task InspectorOverviewEventsAndArtifactsContextMenusWorkEndToEnd()
    {
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        if (Application.Current is not null)
        {
            Application.Current.RequestedThemeVariant = ThemeVariant.Light;
        }

        SandvisorStateDocument seed = CreateSeedState("zh-CN");
        var backend = new RecordingBackendClient(seed, CreateSeedRunning());
        SandboxTelemetrySnapshot richSnapshot = CreateRichTelemetrySnapshot(ReviewSandboxId, "7-Zip Review Lab", isRunning: true);
        // Append a DiskDiff file event (ProcessId == 0) to verify zero trailing separator when process filter is omitted.
        List<TelemetryFileEvent> filesWithDiskDiff =
        [
            .. richSnapshot.Files,
            new TelemetryFileEvent(
                Sequence: richSnapshot.LastSequence + 1,
                TimestampUtc: DateTimeOffset.UtcNow,
                Action: "Created",
                Path: @"C:\Users\admin\Desktop\dropped_offline.bin",
                ProcessName: string.Empty,
                ProcessId: 0,
                SizeBytes: 2048,
                Sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                CanExtract: true,
                Source: TelemetrySource.DiskDiff),
        ];
        richSnapshot = richSnapshot with
        {
            Files = filesWithDiskDiff,
            LastSequence = richSnapshot.LastSequence + 1,
        };
        backend.SetTelemetry(ReviewSandboxId, richSnapshot);
        backend.SetTelemetry(DevSandboxId, CreateStoppedTelemetrySnapshot(DevSandboxId, "Dev Workspace"));

        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            viewModel.NavigateInspectorCommand.Execute(null);
            await WaitForConditionAsync(() => viewModel.Inspector.OverviewSandboxes.Count > 0, window);
            PumpUi(window);

            string? copiedInspectorText = null;
            viewModel.Inspector.CopyTextToClipboardAsync = text =>
            {
                copiedInspectorText = text;
                return Task.CompletedTask;
            };

            InspectorOverviewView overviewView = FindSingleDescendant<InspectorOverviewView>(window);

            // 1. Running specimen context menu (Tier 1 parity) + CanExtractOverviewArtifacts gating.
            ItemsControl? overviewItems = overviewView.FindControl<ItemsControl>("OverviewItemsControl");
            Assert.NotNull(overviewItems);
            Button runningSpecimenBtn = Assert.Single(
                overviewItems!.GetVisualDescendants().OfType<Button>(),
                static b => b.DataContext is InspectorSandboxOption opt && opt.SandboxId == ReviewSandboxId);
            InspectorSandboxOption runningOpt = (InspectorSandboxOption)runningSpecimenBtn.DataContext!;
            runningOpt.ExtractableArtifactCount = 3;
            PumpUi(window);

            ContextMenu runningMenu = RightClickAndFindOpenContextMenu(window, runningSpecimenBtn);
            List<MenuItem> runningMenuItems = runningMenu.GetVisualDescendants().OfType<MenuItem>().ToList();
            Assert.Equal(3, runningMenuItems.Count);
            MenuItem runningExtractItem = Assert.Single(
                runningMenuItems,
                static mi => string.Equals(mi.Header as string, Loc.Instance.InspectorMenuExtractArtifacts, StringComparison.Ordinal));
            Assert.True(runningExtractItem.IsEnabled);

            HoverMenuItem(window, runningMenuItems[0]);
            CaptureIfRequested(window, screenshotDir, "ctx-07-inspector-overview-light.png");

            if (Application.Current is not null)
            {
                Application.Current.RequestedThemeVariant = ThemeVariant.Dark;
            }

            PumpUi(window);
            HoverMenuItem(window, runningMenuItems[0]);
            CaptureIfRequested(window, screenshotDir, "ctx-08-inspector-overview-dark.png");

            window.KeyPressQwerty(PhysicalKey.Escape, RawInputModifiers.None);
            PumpUi(window);

            // Degraded agent or restarting disables Extract artifacts on running specimen.
            runningOpt.IsRestarting = true;
            PumpUi(window);
            ContextMenu restartingMenu = RightClickAndFindOpenContextMenu(window, runningSpecimenBtn);
            MenuItem disabledExtractItem = Assert.Single(
                restartingMenu.GetVisualDescendants().OfType<MenuItem>(),
                static mi => string.Equals(mi.Header as string, Loc.Instance.InspectorMenuExtractArtifacts, StringComparison.Ordinal));
            Assert.False(disabledExtractItem.IsEnabled);
            window.KeyPressQwerty(PhysicalKey.Escape, RawInputModifiers.None);
            runningOpt.IsRestarting = false;
            PumpUi(window);

            // 2. Open Detail -> Process Tree row context menu -> copy & scope to files.
            viewModel.Inspector.OpenSandboxDetailCommand.Execute(runningOpt);
            await WaitForConditionAsync(() => viewModel.Inspector.IsDetailMode, window);
            viewModel.Inspector.SelectTabProcessTreeCommand.Execute(null);
            await WaitForConditionAsync(() => viewModel.Inspector.PagedProcesses.Count > 0, window);
            PumpUi(window);

            InspectorEventsView eventsView = FindSingleDescendant<InspectorEventsView>(window);
            ListBox? procList = eventsView.GetVisualDescendants()
                .OfType<ListBox>()
                .FirstOrDefault(static lb => string.Equals(lb.Name, "ProcessItemsList", StringComparison.Ordinal));
            Assert.NotNull(procList);
            ListBoxItem procRowContainer = Assert.Single(
                procList!.GetVisualDescendants().OfType<ListBoxItem>(),
                static item => item.DataContext is InspectorProcessRow row && row.ProcessId == 2048);

            ContextMenu procMenu = RightClickAndFindOpenContextMenu(window, procRowContainer);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            AssertNoLeadingTrailingOrConsecutiveSeparators(procMenu);
            List<MenuItem> procMenuItems = procMenu.GetVisualDescendants().OfType<MenuItem>().ToList();
            MenuItem viewFilesItem = Assert.Single(
                procMenuItems,
                static mi => string.Equals(mi.Header as string, Loc.Instance.InspectorMenuViewProcessFiles, StringComparison.Ordinal));

            HoverMenuItem(window, viewFilesItem);
            CaptureIfRequested(window, screenshotDir, "ctx-09-inspector-events-dark.png");

            // Switching top-level table tab while a row menu is open dismisses the menu via anchor ancestor hide.
            viewModel.Inspector.SelectTabFilesCommand.Execute(null);
            PumpUi(window);
            Assert.False(procMenu.IsOpen);
            Assert.Null(procMenu.ItemsSource);
            viewModel.Inspector.SelectTabProcessTreeCommand.Execute(null);
            await WaitForConditionAsync(() => viewModel.Inspector.PagedProcesses.Count > 0, window);
            PumpUi(window);

            procRowContainer = Assert.Single(
                procList.GetVisualDescendants().OfType<ListBoxItem>(),
                static item => item.DataContext is InspectorProcessRow row && row.ProcessId == 2048);
            procMenu = RightClickAndFindOpenContextMenu(window, procRowContainer);
            viewFilesItem = Assert.Single(
                procMenu.GetVisualDescendants().OfType<MenuItem>(),
                static mi => string.Equals(mi.Header as string, Loc.Instance.InspectorMenuViewProcessFiles, StringComparison.Ordinal));

            ClickMenuItem(window, viewFilesItem);
            await WaitForConditionAsync(
                () => viewModel.Inspector.IsTabFiles && viewModel.Inspector.EventsScopedProcessId == 2048,
                window);

            // Clear process scope and verify DiskDiff file row (ProcessId == 0) has Copy path and NO filter item / trailing separator.
            viewModel.Inspector.ClearEventsProcessScopeCommand.Execute(null);
            await WaitForConditionAsync(
                () => viewModel.Inspector.PagedFiles.Any(static f => f.Record.ProcessId == 0),
                window);
            PumpUi(window);

            ListBox? fileList = eventsView.GetVisualDescendants()
                .OfType<ListBox>()
                .FirstOrDefault(static lb => string.Equals(lb.Name, "FileItemsList", StringComparison.Ordinal));
            Assert.NotNull(fileList);
            InspectorFileRow diskDiffFile = viewModel.Inspector.PagedFiles.First(static f => f.Record.ProcessId == 0);
            fileList!.ScrollIntoView(diskDiffFile);
            PumpUi(window);

            ListBoxItem? diskDiffContainer = fileList.GetVisualDescendants()
                .OfType<ListBoxItem>()
                .FirstOrDefault(item => ReferenceEquals(item.DataContext, diskDiffFile));
            Assert.NotNull(diskDiffContainer);
            ContextMenu diskDiffMenu = RightClickAndFindOpenContextMenu(window, diskDiffContainer!);
            AssertNoLeadingTrailingOrConsecutiveSeparators(diskDiffMenu);
            List<MenuItem> diskDiffMenuItems = diskDiffMenu.GetVisualDescendants().OfType<MenuItem>().ToList();
            Assert.Single(diskDiffMenuItems);
            Assert.Equal(Loc.Instance.InspectorMenuCopyPath, diskDiffMenuItems[0].Header as string);
            ClickMenuItem(window, diskDiffMenuItems[0]);
            await WaitForConditionAsync(() => copiedInspectorText is not null, window);
            Assert.Equal(diskDiffFile.Record.Path, copiedInspectorText);

            // 3. Artifacts tab row context menu -> Copy SHA-256.
            copiedInspectorText = null;
            viewModel.Inspector.SelectTabArtifactsCommand.Execute(null);
            await WaitForConditionAsync(() => viewModel.Inspector.PagedArtifacts.Count > 0, window);
            PumpUi(window);

            InspectorArtifactsView artifactsView = FindSingleDescendant<InspectorArtifactsView>(window);
            ListBox? artifactsList = artifactsView.FindControl<ListBox>("ArtifactItemsList");
            Assert.NotNull(artifactsList);
            ListBoxItem artifactContainer = artifactsList!.GetVisualDescendants()
                .OfType<ListBoxItem>()
                .First(static item => item.DataContext is InspectorArtifactRow row && !string.IsNullOrWhiteSpace(row.Sha256));
            InspectorArtifactRow artifactRow = (InspectorArtifactRow)artifactContainer.DataContext!;

            ContextMenu artifactMenu = RightClickAndFindOpenContextMenu(window, artifactContainer);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            AssertNoLeadingTrailingOrConsecutiveSeparators(artifactMenu);
            MenuItem copyShaItem = Assert.Single(
                artifactMenu.GetVisualDescendants().OfType<MenuItem>(),
                static mi => string.Equals(mi.Header as string, Loc.Instance.InspectorMenuCopySha256, StringComparison.Ordinal));
            ClickMenuItem(window, copyShaItem);
            await WaitForConditionAsync(() => copiedInspectorText is not null, window);
            Assert.Equal(artifactRow.Sha256, copiedInspectorText);
        }
        finally
        {
            window.Close();
        }
    }

    private static ContextMenu RightClickAndFindOpenContextMenu(
        Window window,
        Visual target,
        double horizontalFraction = 0.5,
        double verticalFraction = 0.5)
    {
        RightClickAt(window, target, horizontalFraction, verticalFraction);
        ContextMenu? menu = FindOpenContextMenu(window);
        Assert.NotNull(menu);
        return menu!;
    }

    private static MenuFlyoutPresenter RightClickAndFindOpenFlyoutPresenter(Window window, Visual target)
    {
        RightClickAt(window, target);
        MenuFlyoutPresenter? presenter = window.OpenedPopups
            .Select(static p => p.Child)
            .OfType<MenuFlyoutPresenter>()
            .FirstOrDefault(static p => p.IsEffectivelyVisible);
        Assert.NotNull(presenter);
        return presenter!;
    }

    private static ContextMenu? FindOpenContextMenu(Window window)
    {
        return window.OpenedPopups
            .Select(static p => p.Child)
            .OfType<ContextMenu>()
            .FirstOrDefault(static m => m.IsOpen && m.IsEffectivelyVisible);
    }

    private static void RightClickAt(
        Window window,
        Visual target,
        double horizontalFraction = 0.5,
        double verticalFraction = 0.5)
    {
        Point localPoint = new(
            Math.Max(2.0, target.Bounds.Width * horizontalFraction),
            Math.Max(2.0, target.Bounds.Height * verticalFraction));
        Point? windowPoint = target.TranslatePoint(localPoint, window);
        Assert.NotNull(windowPoint);

        window.MouseMove(windowPoint!.Value, RawInputModifiers.None);
        window.MouseDown(windowPoint.Value, MouseButton.Right, RawInputModifiers.None);
        window.MouseUp(windowPoint.Value, MouseButton.Right, RawInputModifiers.None);
        PumpUi(window);
    }

    private static void HoverMenuItem(Window window, MenuItem item)
    {
        Point? pt = item.TranslatePoint(new Point(item.Bounds.Width * 0.5, item.Bounds.Height * 0.5), window);
        Assert.NotNull(pt);
        window.MouseMove(pt!.Value, RawInputModifiers.None);
        PumpUi(window);
    }

    private static void ClickMenuItem(Window window, MenuItem item)
    {
        Point? pt = item.TranslatePoint(new Point(item.Bounds.Width * 0.5, item.Bounds.Height * 0.5), window);
        Assert.NotNull(pt);
        window.MouseMove(pt!.Value, RawInputModifiers.None);
        window.MouseDown(pt.Value, MouseButton.Left, RawInputModifiers.None);
        window.MouseUp(pt.Value, MouseButton.Left, RawInputModifiers.None);
        PumpUi(window);
    }

    private static void AssertNoLeadingTrailingOrConsecutiveSeparators(ContextMenu menu)
    {
        List<Control> visibleChildren = menu.Items
            .OfType<Control>()
            .Where(static c => c.IsVisible)
            .ToList();
        Assert.NotEmpty(visibleChildren);
        Assert.IsNotType<Separator>(visibleChildren[0]);
        Assert.IsNotType<Separator>(visibleChildren[^1]);
        for (int i = 1; i < visibleChildren.Count; i++)
        {
            Assert.False(
                visibleChildren[i - 1] is Separator && visibleChildren[i] is Separator,
                "ContextMenu contains consecutive separators.");
        }
    }

    private static (SandvisorStateDocument State, List<RunningSandboxInfo> Running) CreateAppsContextSeedState(string uiLanguage)
    {
        SandvisorStateDocument baseState = CreateSeedState(uiLanguage);
        DateTimeOffset now = DateTimeOffset.UtcNow;

        SoftwareTemplateRecord cleanTpl = baseState.Templates[0] with
        {
            SoftwareInventory =
            [
                new TemplateSoftwareEntry(
                    DisplayName: "Google Chrome",
                    WingetId: "Google.Chrome",
                    Category: "browsers",
                    IconKey: "google.chrome",
                    LaunchTarget: new GuestAppLaunchTarget(GuestAppLaunchKind.Executable, @"C:\Program Files\Google\Chrome\Application\chrome.exe"),
                    IsLaunchableGuiApp: true),
                new TemplateSoftwareEntry(
                    DisplayName: "Notepad++",
                    WingetId: "Notepad++.Notepad++",
                    Category: "editors",
                    IconKey: "notepadpp",
                    LaunchTarget: new GuestAppLaunchTarget(GuestAppLaunchKind.Executable, @"C:\Program Files\Notepad++\notepad++.exe"),
                    IsLaunchableGuiApp: true),
            ],
            SoftwareInventoryScannedAtUtc = now,
        };

        string chromeAppKey = GuestAppLaunchTargetValidator.ResolveCanonicalAppKey("Google.Chrome", "Google Chrome");
        string chromeAppId = SandboxAppIdentity.BuildAutoAppId(cleanTpl.Id, chromeAppKey);

        SandboxAppEntry chromeEntry = new(
            Id: chromeAppId,
            OwnerSid: string.Empty,
            DisplayName: "Google Chrome",
            TemplateId: cleanTpl.Id,
            AppKey: chromeAppKey,
            WingetId: "Google.Chrome",
            IconKey: "google.chrome",
            LaunchTarget: new GuestAppLaunchTarget(GuestAppLaunchKind.Executable, @"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            LaunchMode: AppLaunchModePreference.Ephemeral,
            ReclickMode: AppReclickPreference.Ask,
            Network: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            EnableBehaviorMonitoring: false);

        SandvisorStateDocument state = baseState with
        {
            Templates = [cleanTpl, baseState.Templates[1]],
            Apps = [chromeEntry],
        };

        var running = new List<RunningSandboxInfo>
        {
            new(
                SandboxId: "eph-chrome-01",
                ComputeSystemId: "vm-chrome-01",
                Name: "Google Chrome",
                LifecycleMode: LifecycleMode.Ephemeral,
                State: SandboxInstanceState.Running,
                ActiveWindowCount: 1,
                ActiveProcessCount: 4,
                LocalRdpTunnelPort: 54101,
                BorderAccentHex: "#0066CC",
                GuestUsername: SandvisorConstants.DefaultGuestUsername,
                ProtectedPasswordBase64: null,
                StartedAtUtc: now,
                NetworkMode: NetworkIsolationMode.InternetOnly,
                TemplateId: cleanTpl.Id,
                IsTelemetryEnabled: false,
                LaunchedAppId: chromeAppId,
                ActiveAppIds: [chromeAppId]),
        };

        return (state, running);
    }

    private static void AssignTestIcons(IEnumerable<AppLauncherTileViewModel> tiles)
    {
        Color[] palette =
        [
            Color.Parse("#EA4335"),
            Color.Parse("#6CA93E"),
            Color.Parse("#007ACC"),
            Color.Parse("#334155"),
        ];

        int idx = 0;
        foreach (AppLauncherTileViewModel tile in tiles)
        {
            Color bg = palette[idx % palette.Length];
            var bmp = new RenderTargetBitmap(new PixelSize(96, 96), new Vector(96, 96));
            using (DrawingContext ctx = bmp.CreateDrawingContext(clear: true))
            {
                ctx.DrawRectangle(new SolidColorBrush(bg), null, new RoundedRect(new Rect(6, 6, 84, 84), 20));
                ctx.DrawEllipse(new SolidColorBrush(Color.FromArgb(235, 255, 255, 255)), null, new Point(48, 48), 20, 20);
                ctx.DrawEllipse(new SolidColorBrush(bg), null, new Point(48, 48), 10, 10);
            }

            tile.IconBitmap = bmp;
            idx++;
        }
    }
}
