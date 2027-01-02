using System.Buffers.Binary;
using Avalonia;
using Avalonia.Controls;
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
using Xunit;

namespace Sandvisor.Tests.Integration.Ui;

[Trait("Category", "Ui")]
public sealed class AppsLauncherUiTests : AvaloniaUiTestBase
{
    private readonly string _tempRoot;

    public AppsLauncherUiTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorAppsUiTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    [AvaloniaFact]
    public async Task AppsLauncherSidebarGroupsOptionBGridFiltersAndLightDarkScreenshots()
    {
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        if (Application.Current is not null)
        {
            Application.Current.RequestedThemeVariant = ThemeVariant.Light;
        }

        AppShortcutService shortcutService = CreateIsolatedShortcutService();
        (SandvisorStateDocument state, List<RunningSandboxInfo> running) = CreateAppsSeedState("en-US");
        var backend = new RecordingBackendClient(state, running);
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail, appShortcutService: shortcutService);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // Verify 3 single-word sidebar group headers (no "X and Y" / "X 与 Y" compounds).
            Assert.Equal("Workspace", Loc.Instance.NavGroupWorkspace);
            Assert.Equal("Environment", Loc.Instance.NavGroupEnvironment);
            Assert.Equal("Records", Loc.Instance.NavGroupRecords);
            Assert.DoesNotContain(" and ", Loc.Instance.NavGroupWorkspace, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(" and ", Loc.Instance.NavGroupEnvironment, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(" and ", Loc.Instance.NavGroupRecords, StringComparison.OrdinalIgnoreCase);

            // Verify Workspace sidebar visual order is strictly Home -> Sandboxes -> Apps!
            Button? navHome = window.FindControl<Button>("NavHomeButton");
            Button? navSandboxes = window.FindControl<Button>("NavSandboxesButton");
            Button? navApps = window.FindControl<Button>("NavAppsButton");
            Assert.NotNull(navHome);
            Assert.NotNull(navSandboxes);
            Assert.NotNull(navApps);
            Point? homePos = navHome!.TranslatePoint(default, window);
            Point? sandboxesPos = navSandboxes!.TranslatePoint(default, window);
            Point? appsPos = navApps!.TranslatePoint(default, window);
            Assert.NotNull(homePos);
            Assert.NotNull(sandboxesPos);
            Assert.NotNull(appsPos);
            Assert.True(
                homePos!.Value.Y < sandboxesPos!.Value.Y && sandboxesPos.Value.Y < appsPos!.Value.Y,
                $"Expected Workspace sidebar order Home ({homePos.Value.Y:F1}) < Sandboxes ({sandboxesPos.Value.Y:F1}) < Apps ({appsPos!.Value.Y:F1}).");

            // Navigate to Apps page.
            viewModel.NavigateAppsCommand.Execute(null);
            PumpUi(window);

            Assert.Equal(NavigationSection.Apps, viewModel.CurrentSection);
            Assert.True(viewModel.IsAppsSelected);
            Assert.Equal(Loc.Instance.NavApps, viewModel.CurrentPageTitle);
            AppsView appsView = FindSingleDescendant<AppsView>(window);
            Assert.True(appsView.IsVisible);

            // Auto-discovery exposes launchable GUI apps and filters out builtin + CLI-only Git.
            Assert.Equal(4, viewModel.Apps.TotalAppsCount);
            Assert.DoesNotContain(viewModel.Apps.AllApps, a => a.DisplayName.Contains("Git", StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(viewModel.Apps.AllApps, a => a.DisplayName.Contains("Windows Notepad", StringComparison.OrdinalIgnoreCase));

            // Paint crisp test icons onto tiles so rendered screenshots look realistic.
            AssignTestIcons(viewModel.Apps.AllApps);
            PumpUi(window);

            // Chrome has 1 running instance -> badge shows "1", Running filter counts 1.
            AppLauncherTileViewModel chromeTile = viewModel.Apps.AllApps.Single(a => a.DisplayName == "Google Chrome");
            Assert.Equal(1, chromeTile.RunningCount);
            Assert.True(chromeTile.HasRunningInstances);
            Assert.Equal("1", chromeTile.RunningBadgeText);
            Assert.Equal(1, viewModel.Apps.RunningAppsCount);

            // Multi-template dropdown appears automatically because apps span 2 templates.
            Assert.True(viewModel.Apps.ShowTemplateFilterDropdown);

            // Verify header subtitle + compact "+ Add app" button in top header row and toolbar row below.
            TextBlock? headerSubtitle = appsView.FindControl<TextBlock>("AppsHeaderSubtitle");
            Grid? headerRow = appsView.FindControl<Grid>("AppsHeaderRow");
            Grid? toolbarRow = appsView.FindControl<Grid>("AppsToolbarRow");
            Button? addBtnInitial = appsView.FindControl<Button>("AppsAddButton");
            Assert.NotNull(headerSubtitle);
            Assert.NotNull(headerRow);
            Assert.NotNull(toolbarRow);
            Assert.NotNull(addBtnInitial);
            Assert.True(headerSubtitle!.IsVisible);
            Assert.Equal(Loc.Instance.AppsHeaderDesc, headerSubtitle.Text);
            Assert.True(addBtnInitial!.Bounds.Height <= 28.5, $"Expected compact AppsAddButton height <= 28.5px, got {addBtnInitial.Bounds.Height:F1}px.");
            Assert.True(toolbarRow!.IsVisible);
            Point? headerBottomInitial = headerRow!.TranslatePoint(new Point(0, headerRow.Bounds.Height), appsView);
            Point? toolbarTopInitial = toolbarRow.TranslatePoint(default, appsView);
            Assert.NotNull(headerBottomInitial);
            Assert.NotNull(toolbarTopInitial);
            Assert.True(
                toolbarTopInitial!.Value.Y >= headerBottomInitial!.Value.Y - 0.5,
                $"AppsToolbarRow top ({toolbarTopInitial.Value.Y:F1}) overlapped AppsHeaderRow bottom ({headerBottomInitial.Value.Y:F1}).");

            // Capture Light 1160x700 screenshot of Apps grid.
            CaptureIfRequested(window, screenshotDir, "apps_grid_light_1160x700.png");

            // Test Running filter + Search + Clear filters.
            viewModel.Apps.SetFilterRunningCommand.Execute(null);
            PumpUi(window);
            Assert.Single(viewModel.Apps.VisibleApps);
            Assert.Equal("Google Chrome", viewModel.Apps.VisibleApps[0].DisplayName);

            viewModel.Apps.SetFilterAllCommand.Execute(null);
            viewModel.Apps.SearchText = "Visual Studio";
            PumpUi(window);
            Assert.Single(viewModel.Apps.VisibleApps);
            Assert.Equal("Visual Studio Code", viewModel.Apps.VisibleApps[0].DisplayName);

            viewModel.Apps.ClearFiltersCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(4, viewModel.Apps.VisibleApps.Count);

            // Switch to Dark theme and capture 1160x700 + 1920x1080 screenshots.
            if (Application.Current is not null)
            {
                Application.Current.RequestedThemeVariant = ThemeVariant.Dark;
            }

            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "apps_grid_dark_1160x700.png");

            window.Width = 1920;
            window.Height = 1080;
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "apps_grid_dark_1920x1080.png", minWidth: 1600, minHeight: 900);

            // Verify reactive NeedsLightBackdrop and ShowMicroCueStrip notifications work in-place on existing tiles!
            chromeTile.NeedsLightBackdrop = true;
            Assert.True(chromeTile.ShowLightIconPlate);
            Assert.False(chromeTile.ShowBareIconBitmap);
            chromeTile.NeedsLightBackdrop = false;
            Assert.False(chromeTile.ShowLightIconPlate);
            Assert.True(chromeTile.ShowBareIconBitmap);

            AppLauncherTileViewModel nppTileCheck = viewModel.Apps.AllApps.Single(a => a.DisplayName == "Notepad++");
            bool microCueNotified = false;
            nppTileCheck.PropertyChanged += (_, args) =>
            {
                if (args.PropertyName == nameof(AppLauncherTileViewModel.ShowMicroCueStrip))
                {
                    microCueNotified = true;
                }
            };
            nppTileCheck.HasDesktopShortcut = true;
            Assert.True(microCueNotified);
            Assert.True(nppTileCheck.ShowMicroCueStrip);
            nppTileCheck.HasDesktopShortcut = false;

            // Verify compact 820x560 viewport does NOT overflow/clip "+ Add app" or overlap subtitle in en-US or ja-JP!
            window.Width = 820;
            window.Height = 560;
            PumpUi(window);
            Button? addBtn = appsView.FindControl<Button>("AppsAddButton");
            Assert.NotNull(addBtn);
            Point? subtitleRightEn = headerSubtitle.TranslatePoint(new Point(headerSubtitle.Bounds.Width, 0), appsView);
            Point? addBtnLeftEn = addBtn!.TranslatePoint(default, appsView);
            Point? addBtnTopRightEn = addBtn.TranslatePoint(new Point(addBtn.Bounds.Width, 0), appsView);
            Assert.NotNull(subtitleRightEn);
            Assert.NotNull(addBtnLeftEn);
            Assert.NotNull(addBtnTopRightEn);
            Assert.True(
                subtitleRightEn!.Value.X <= addBtnLeftEn!.Value.X + 0.5,
                $"en-US AppsHeaderSubtitle right ({subtitleRightEn.Value.X:F1}) overlapped AppsAddButton left ({addBtnLeftEn.Value.X:F1}).");
            Assert.True(
                addBtnTopRightEn!.Value.X <= appsView.Bounds.Width + 1.0,
                $"en-US AppsAddButton right edge ({addBtnTopRightEn.Value.X:F1}) clipped past AppsView width ({appsView.Bounds.Width:F1}).");

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.JapaneseLanguageCode);
            PumpUi(window);
            Assert.Equal(Loc.Instance.AppsHeaderDesc, headerSubtitle.Text);
            Point? addBtnTopRightJa = addBtn.TranslatePoint(new Point(addBtn.Bounds.Width, 0), appsView);
            Assert.NotNull(addBtnTopRightJa);
            Assert.True(
                addBtnTopRightJa!.Value.X <= appsView.Bounds.Width + 1.0,
                $"ja-JP AppsAddButton right edge ({addBtnTopRightJa.Value.X:F1}) clipped past AppsView width ({appsView.Bounds.Width:F1}).");
            CaptureIfRequested(window, screenshotDir, "apps_grid_compact_820x560_ja.png", minWidth: 800, minHeight: 540);

            // Test zh-CN localization parity for sidebar groups & Apps page (and capture zh-CN Light 1160x700 screenshot).
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            window.Width = 1160;
            window.Height = 700;
            if (Application.Current is not null)
            {
                Application.Current.RequestedThemeVariant = ThemeVariant.Light;
            }

            PumpUi(window);
            Assert.Equal("工作区", Loc.Instance.NavGroupWorkspace);
            Assert.Equal("环境", Loc.Instance.NavGroupEnvironment);
            Assert.Equal("记录", Loc.Instance.NavGroupRecords);
            Assert.Equal("下一步", Loc.Instance.AppsWizardNext);
            Assert.Equal(Loc.Instance.AppsHeaderDesc, headerSubtitle.Text);
            Assert.DoesNotContain("与", Loc.Instance.NavGroupWorkspace, StringComparison.Ordinal);
            Assert.DoesNotContain("与", Loc.Instance.NavGroupEnvironment, StringComparison.Ordinal);
            Assert.DoesNotContain("与", Loc.Instance.NavGroupRecords, StringComparison.Ordinal);
            CaptureIfRequested(window, screenshotDir, "apps_grid_zh_light_1160x700.png");
        }
        finally
        {
            window.Close();
            TestFsHelpers.CleanupDirectory(_tempRoot);
        }
    }

    [AvaloniaFact]
    public async Task AppsLauncherFirstLaunchPromptAndRunningReclickFlowsLaunchWithMonitoringOffAndFocus()
    {
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        if (Application.Current is not null)
        {
            Application.Current.RequestedThemeVariant = ThemeVariant.Light;
        }

        AppShortcutService shortcutService = CreateIsolatedShortcutService();
        (SandvisorStateDocument state, List<RunningSandboxInfo> running) = CreateAppsSeedState("en-US");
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
            AssignTestIcons(viewModel.Apps.AllApps);
            PumpUi(window);

            // 1. Click unconfigured Notepad++ -> opens First-Launch Mode Prompt.
            AppLauncherTileViewModel nppTile = viewModel.Apps.AllApps.Single(a => a.DisplayName == "Notepad++");
            Assert.Equal(AppLaunchModePreference.Ask, nppTile.LaunchMode);
            Assert.False(nppTile.EnableBehaviorMonitoring);

            await viewModel.Apps.ClickAppCommand.ExecuteAsync(nppTile);
            PumpUi(window);
            Assert.True(viewModel.Apps.IsFirstLaunchModalOpen);
            _ = FindSingleDescendant<AppLaunchModeDialog>(window);

            // Toggle to Persistent to verify progressive sandbox picker, then screenshot, then choose Temporary + Remember.
            viewModel.Apps.SelectFirstLaunchPersistentCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Apps.ShowFirstLaunchPersistentOptions);
            CaptureIfRequested(window, screenshotDir, "apps_first_launch_prompt_light.png");

            viewModel.Apps.SelectFirstLaunchEphemeralCommand.Execute(null);
            viewModel.Apps.FirstLaunchRememberChoice = true;
            await viewModel.Apps.ConfirmFirstLaunchCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.False(viewModel.Apps.IsFirstLaunchModalOpen);
            Assert.Equal(AppLaunchModePreference.Ephemeral, nppTile.LaunchMode);
            Assert.Equal(1, nppTile.RunningCount);

            // Verify LaunchSandboxRequest passed BehaviorMonitoringOverride == false and AppId!
            IpcRequest launchReq = Assert.Single(backend.SentRequests, r => r.Command == IpcCommands.LaunchSandbox);
            Assert.NotNull(launchReq.Launch);
            Assert.Equal(nppTile.Id, launchReq.Launch!.AppId);
            Assert.False(launchReq.Launch.BehaviorMonitoringOverride);
            Assert.Equal(LifecycleMode.Ephemeral, launchReq.Launch.LifecycleMode);

            // 2. Click now-running Notepad++ again -> opens Running Re-Click Choice Dialog.
            await viewModel.Apps.ClickAppCommand.ExecuteAsync(nppTile);
            PumpUi(window);
            Assert.True(viewModel.Apps.IsRunningChoiceModalOpen);
            Assert.False(viewModel.Apps.RunningChoiceIsPersistentBound);
            _ = FindSingleDescendant<AppRunningChoiceDialog>(window);
            CaptureIfRequested(window, screenshotDir, "apps_running_reclick_dialog_light.png");

            // Confirm "Open new instance" -> increments running badge from 1 -> 2!
            viewModel.Apps.SelectRunningChoiceNewCommand.Execute(null);
            viewModel.Apps.RunningChoiceRemember = false;
            await viewModel.Apps.ConfirmRunningChoiceCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Equal(2, nppTile.RunningCount);
            Assert.Equal("2", nppTile.RunningBadgeText);

            // 3. Click again -> choose "Switch to window" + Remember -> focuses window without launching 3rd instance!
            await viewModel.Apps.ClickAppCommand.ExecuteAsync(nppTile);
            PumpUi(window);
            Assert.True(viewModel.Apps.IsRunningChoiceModalOpen);
            viewModel.Apps.SelectRunningChoiceFocusCommand.Execute(null);
            viewModel.Apps.RunningChoiceRemember = true;
            await viewModel.Apps.ConfirmRunningChoiceCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Equal(AppReclickPreference.FocusExisting, nppTile.ReclickMode);
            Assert.Single(rail.FocusCalls);

            // Clicking again now honors remembered FocusExisting directly without opening a dialog!
            await viewModel.Apps.ClickAppCommand.ExecuteAsync(nppTile);
            PumpUi(window);
            Assert.False(viewModel.Apps.IsRunningChoiceModalOpen);
            Assert.Equal(2, rail.FocusCalls.Count);
            Assert.Equal(2, nppTile.RunningCount);
        }
        finally
        {
            window.Close();
            TestFsHelpers.CleanupDirectory(_tempRoot);
        }
    }

    [AvaloniaFact]
    public async Task AppsLauncherSettingsModalCreatesRealBadgedShortcutsAndAddAppWizardVerifiesNextButton()
    {
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        if (Application.Current is not null)
        {
            Application.Current.RequestedThemeVariant = ThemeVariant.Light;
        }

        string shortcutsRoot = Path.Combine(_tempRoot, "shortcuts");
        string desktopDir = Path.Combine(_tempRoot, "Desktop");
        string programsDir = Path.Combine(_tempRoot, "Programs");
        string fakeAppExe = Path.Combine(_tempRoot, "Sandvisor.App.exe");
        Directory.CreateDirectory(desktopDir);
        Directory.CreateDirectory(programsDir);
        File.WriteAllText(fakeAppExe, "stub");

        // Place a real host shortcut named "Google Chrome.lnk" to prove collision-safe "(Sandvisor)" naming!
        string hostChromeLnk = Path.Combine(desktopDir, "Google Chrome.lnk");
        ShellShortcutWriter.CreateShortcut(hostChromeLnk, Path.Combine(_tempRoot, "host-chrome.exe"), null, _tempRoot);

        var shortcutService = new AppShortcutService(shortcutsRoot, desktopDir, programsDir, fakeAppExe);
        (SandvisorStateDocument state, List<RunningSandboxInfo> running) = CreateAppsSeedState("en-US");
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
            AssignTestIcons(viewModel.Apps.AllApps);
            PumpUi(window);

            // 1. Open App Settings for Google Chrome -> verify running instance listed, toggle shortcuts ON, save.
            AppLauncherTileViewModel chromeTile = viewModel.Apps.AllApps.Single(a => a.DisplayName == "Google Chrome");
            viewModel.Apps.OpenAppSettingsCommand.Execute(chromeTile);
            PumpUi(window);

            Assert.True(viewModel.Apps.IsAppSettingsModalOpen);
            Assert.True(viewModel.Apps.HasSettingsRunningInstances);
            Assert.Equal("Google Chrome (Sandvisor).lnk", viewModel.Apps.SettingsShortcutPreviewName);
            _ = FindSingleDescendant<AppSettingsModalView>(window);

            // Verify live rename immediately updates shortcut filename preview.
            viewModel.Apps.SettingsDisplayName = "Chrome Work";
            Assert.Equal("Chrome Work.lnk", viewModel.Apps.SettingsShortcutPreviewName);
            viewModel.Apps.SettingsDisplayName = "Google Chrome";
            Assert.Equal("Google Chrome (Sandvisor).lnk", viewModel.Apps.SettingsShortcutPreviewName);

            viewModel.Apps.SettingsDesktopShortcut = true;
            viewModel.Apps.SettingsStartMenuShortcut = true;
            viewModel.Apps.SettingsBehaviorMonitoring = true;
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "apps_settings_modal_light.png");

            await viewModel.Apps.SaveAppSettingsCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.False(viewModel.Apps.IsAppSettingsModalOpen);
            Assert.True(chromeTile.HasDesktopShortcut);
            Assert.True(chromeTile.HasStartMenuShortcut);
            Assert.True(chromeTile.EnableBehaviorMonitoring);

            AppShortcutStatus status = shortcutService.GetShortcutStatus(chromeTile.Id);
            Assert.True(status.HasDesktopShortcut);
            Assert.True(status.HasStartMenuShortcut);
            Assert.NotNull(status.DesktopShortcutPath);
            Assert.EndsWith("Google Chrome (Sandvisor).lnk", status.DesktopShortcutPath!, StringComparison.OrdinalIgnoreCase);
            Assert.True(File.Exists(status.DesktopShortcutPath));
            Assert.True(File.Exists(status.StartMenuShortcutPath));
            Assert.True(File.Exists(status.IconFilePath));
            Assert.True(File.Exists(hostChromeLnk));

            // Verify generated multi-res badged .ico has valid 4-frame Vista+ PNG-in-ICO structure!
            byte[] icoBytes = File.ReadAllBytes(status.IconFilePath!);
            Assert.Equal(0, BinaryPrimitives.ReadUInt16LittleEndian(icoBytes.AsSpan(0, 2)));
            Assert.Equal(1, BinaryPrimitives.ReadUInt16LittleEndian(icoBytes.AsSpan(2, 2)));
            Assert.Equal(4, BinaryPrimitives.ReadUInt16LittleEndian(icoBytes.AsSpan(4, 2)));

            // Export the 128x128 PNG slice from the real generated .ico so we can visually inspect the badged shortcut icon!
            if (!string.IsNullOrWhiteSpace(screenshotDir))
            {
                int firstPngSize = BinaryPrimitives.ReadInt32LittleEndian(icoBytes.AsSpan(6 + 8, 4));
                int firstPngOffset = BinaryPrimitives.ReadInt32LittleEndian(icoBytes.AsSpan(6 + 12, 4));
                Directory.CreateDirectory(screenshotDir);
                File.WriteAllBytes(
                    Path.Combine(screenshotDir, "apps_badged_shortcut_icon_128px.png"),
                    icoBytes.AsSpan(firstPngOffset, firstPngSize).ToArray());
            }

            // 2. Open Add App Wizard -> verify clean Step 1 (no premature clone banner), "Next" button, Proposal B blocking dialog, and Step 2 setup!
            viewModel.Apps.OpenAddAppWizardCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.Apps.IsAddAppWizardOpen);
            Assert.Equal(1, viewModel.Apps.WizardStep);
            AddAppWizardModalView wizardView = FindSingleDescendant<AddAppWizardModalView>(window);
            Button? nextButton = wizardView.FindControl<Button>("WizardNextButton");
            Assert.NotNull(nextButton);
            Assert.Equal("Next", nextButton!.Content?.ToString());
            Assert.False(nextButton.IsEnabled);
            Assert.Null(wizardView.FindControl<Border>("WizardCloneNoticeBanner"));
            Assert.Equal("Daily Browsers", viewModel.Apps.WizardSelectedTemplate?.DisplayLabel);

            // Select an uninstalled app from the embedded store on a template with a running ephemeral sandbox.
            StoreAppCardViewModel? cardToPick = viewModel.Apps.WizardStore.CuratedApps.FirstOrDefault(c => !c.IsInstalled)
                ?? (viewModel.Apps.WizardStore.CuratedApps.Count > 0 ? viewModel.Apps.WizardStore.CuratedApps[0] : null);
            Assert.NotNull(cardToPick);
            viewModel.Apps.WizardStore.ToggleCardCommand.Execute(cardToPick);
            PumpUi(window);

            Assert.True(viewModel.Apps.CanWizardAdvanceFromStep1);
            Assert.True(nextButton.IsEnabled);

            // Verify toggling Existing <-> New template updates Next button enabled state reactively.
            viewModel.Apps.SelectWizardTemplateNewCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.Apps.CanWizardAdvanceFromStep1);
            Assert.False(nextButton.IsEnabled);
            viewModel.Apps.SelectWizardTemplateExistingCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Apps.CanWizardAdvanceFromStep1);
            Assert.True(nextButton.IsEnabled);

            CaptureIfRequested(window, screenshotDir, "apps_add_wizard_step1_light.png");

            // Clicking Next on a template with both running ephemeral and persistent sandboxes opens Proposal B blocking dialog!
            viewModel.Apps.WizardGoNextCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(1, viewModel.Apps.WizardStep);
            Assert.True(viewModel.Apps.IsTemplateBlockingDialogOpen);
            Assert.Equal(TemplateBlockingKind.Mixed, viewModel.Apps.TemplateBlockingDialog.BlockingKind);
            Assert.True(viewModel.Apps.TemplateBlockingDialog.IsCloneSelected);

            // Confirm recommended Clone -> advances to Step 2 with deferred clone intent (zero eager CloneTemplate IPC).
            await viewModel.Apps.TemplateBlockingDialog.ConfirmCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.False(viewModel.Apps.IsTemplateBlockingDialogOpen);
            Assert.Equal(2, viewModel.Apps.WizardStep);
            Assert.True(viewModel.Apps.HasWizardStep2TargetSummary);
            Assert.False(viewModel.Apps.WizardBehaviorMonitoring);
            Assert.True(viewModel.Apps.WizardCreateDesktopShortcut);
            Assert.True(viewModel.Apps.WizardCreateStartMenuShortcut);
            CaptureIfRequested(window, screenshotDir, "apps_add_wizard_step2_light.png");

            if (Application.Current is not null)
            {
                Application.Current.RequestedThemeVariant = ThemeVariant.Dark;
            }

            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "apps_add_wizard_step2_dark.png");

            // Clean up tracked shortcuts and prove host shortcut stays intact.
            AppShortcutManifestStore.RemoveAllTrackedAppShortcuts(shortcutsRoot, programsDir, desktopDir);
            Assert.False(File.Exists(status.DesktopShortcutPath));
            Assert.True(File.Exists(hostChromeLnk));
        }
        finally
        {
            window.Close();
            TestFsHelpers.CleanupDirectory(_tempRoot);
        }
    }

    [AvaloniaFact]
    public async Task AppDefaultsApplyToUnsavedAndNewAppsAndLeaveSavedAppsAlone()
    {
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        if (Application.Current is not null)
        {
            Application.Current.RequestedThemeVariant = ThemeVariant.Light;
        }

        var vpn = new NetworkProfileConfig(NetworkIsolationMode.VpnTunnel, VpnAdapterId: "{11111111-1111-1111-1111-111111111111}", VpnAdapterName: "wg0");
        (SandvisorStateDocument state, List<RunningSandboxInfo> running) = CreateAppsSeedState("en-US");
        var ownGpu = new GpuSettings(GpuMode.Default);
        state = state with
        {
            Settings = state.Settings with
            {
                DefaultNetworkMode = NetworkIsolationMode.AirGapped,
                AppDefaults = new AppDefaultSettings(
                    LaunchMode: AppLaunchModePreference.Persistent,
                    ReclickMode: AppReclickPreference.OpenWindowInSameSandbox,
                    EnableBehaviorMonitoring: true,
                    CreateDesktopShortcut: false,
                    UseSeparateIsolation: true,
                    Isolation: new AppIsolationDefaults(
                        NetworkIsolationMode.VpnTunnel,
                        vpn,
                        ClipboardMode.Bidirectional,
                        GpuMode.Disabled,
                        "#0F766E")),
            },
            Apps = [.. state.Apps!.Select(app => app.DisplayName == "Google Chrome"
                ? app with { Gpu = ownGpu, Clipboard = ClipboardMode.HostToGuestOnly, BorderAccentHex = "#4338CA" }
                : app)],
        };
        var backend = new RecordingBackendClient(state, running);
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail, appShortcutService: CreateIsolatedShortcutService());
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            viewModel.NavigateAppsCommand.Execute(null);
            PumpUi(window);
            AssignTestIcons(viewModel.Apps.AllApps);
            PumpUi(window);

            // 1. An app the user never changed follows the defaults without looking like one with its own choice.
            AppLauncherTileViewModel notepad = viewModel.Apps.AllApps.Single(a => a.DisplayName == "Notepad++");
            AppLauncherTileViewModel chrome = viewModel.Apps.AllApps.Single(a => a.DisplayName == "Google Chrome");
            Assert.Equal(AppLaunchModePreference.Persistent, notepad.LaunchMode);
            Assert.True(notepad.EnableBehaviorMonitoring);
            Assert.False(notepad.HasRememberedChoice);
            Assert.Equal(AppLaunchModePreference.Ephemeral, chrome.LaunchMode);
            Assert.False(chrome.EnableBehaviorMonitoring);
            CaptureIfRequested(window, screenshotDir, "app_defaults_tiles_light.png");

            // 2. Its settings show the values a new sandbox gets, and no sandbox of another app. Saving keeps the VPN adapter.
            viewModel.Apps.OpenAppSettingsCommand.Execute(notepad);
            PumpUi(window);
            Assert.Equal(NetworkIsolationMode.VpnTunnel, viewModel.Apps.SettingsNetworkMode);
            Assert.Equal(ClipboardMode.Bidirectional, viewModel.Apps.SettingsSelectedClipboard?.Value);
            Assert.Equal("#0F766E", Assert.Single(viewModel.Apps.SettingsBorderSwatches, static swatch => swatch.IsSelected).Hex);
            viewModel.Apps.SetSettingsModeTempCommand.Execute(null);
            viewModel.Apps.SetSettingsModePersistCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Apps.ShowSettingsBoundSandboxPicker);
            Assert.True(viewModel.Apps.SettingsBoundSandbox?.IsNewSandbox);
            CaptureIfRequested(window, screenshotDir, "app_defaults_app_settings_light.png");
            await viewModel.Apps.SaveAppSettingsCommand.ExecuteAsync(null);
            PumpUi(window);
            SandboxAppEntry savedNotepad = backend.CurrentState.Apps!.Single(a => a.DisplayName == "Notepad++");
            Assert.Equal("wg0", savedNotepad.Network?.VpnAdapterName);
            Assert.Null(savedNotepad.BoundPersistentSandboxId);

            // 3. Opening an unsaved app creates its persistent sandbox once and saves it for the app. The service fills in
            //    the isolation defaults, so the request names none.
            AppLauncherTileViewModel sevenZip = viewModel.Apps.AllApps.Single(a => a.DisplayName == "7-Zip");
            await viewModel.Apps.ClickAppCommand.ExecuteAsync(sevenZip);
            PumpUi(window);
            Assert.False(viewModel.Apps.IsFirstLaunchModalOpen);
            LaunchSandboxRequest launch = backend.SentRequests.Last(static r => r.Command == IpcCommands.LaunchSandbox).Launch!;
            Assert.Equal(LifecycleMode.Persistent, launch.LifecycleMode);
            Assert.Null(launch.SandboxId);
            Assert.Null(launch.NetworkOverride);
            Assert.Null(launch.ClipboardOverride);
            SandboxAppEntry savedSevenZip = backend.CurrentState.Apps!.Single(a => a.DisplayName == "7-Zip");
            Assert.Equal(sevenZip.BoundPersistentSandboxId, savedSevenZip.BoundPersistentSandboxId);
            Assert.Contains(backend.CurrentState.Sandboxes, sandbox => sandbox.Id == savedSevenZip.BoundPersistentSandboxId);

            // 4. Its settings show what this sandbox uses. Changing only the name leaves the sandbox as it is.
            string? ownSandboxId = savedSevenZip.BoundPersistentSandboxId;
            backend.UpdateState(current => current with
            {
                Sandboxes = [.. current.Sandboxes.Select(sandbox => sandbox.Id == ownSandboxId
                    ? sandbox with { Network = new NetworkProfileConfig(NetworkIsolationMode.AirGapped), BorderAccentHex = "#475569" }
                    : sandbox)],
            });
            await viewModel.RefreshStateAsync();
            sevenZip = viewModel.Apps.AllApps.Single(a => a.DisplayName == "7-Zip");
            viewModel.Apps.OpenAppSettingsCommand.Execute(sevenZip);
            PumpUi(window);
            Assert.Equal(ownSandboxId, viewModel.Apps.SettingsBoundSandbox?.SandboxId);
            Assert.Equal(NetworkIsolationMode.AirGapped, viewModel.Apps.SettingsNetworkMode);
            Assert.Equal("#475569", viewModel.Apps.SettingsBorderAccentHex);
            viewModel.Apps.SettingsDisplayName = "7-Zip Archive";
            await viewModel.Apps.SaveAppSettingsCommand.ExecuteAsync(null);
            PumpUi(window);
            savedSevenZip = backend.CurrentState.Apps!.Single(a => a.DisplayName == "7-Zip Archive");
            Assert.Equal(ownSandboxId, savedSevenZip.BoundPersistentSandboxId);
            Assert.Null(savedSevenZip.Network);
            Assert.Null(savedSevenZip.BorderAccentHex);

            // In another sandbox, the app still uses what its settings showed. It must not get that sandbox's network instead.
            viewModel.Apps.OpenAppSettingsCommand.Execute(viewModel.Apps.AllApps.Single(a => a.DisplayName == "7-Zip Archive"));
            CompatiblePersistentSandboxOption otherSandbox = viewModel.Apps.SettingsSandboxOptions.First(
                option => !option.IsNewSandbox && option.SandboxId != ownSandboxId);
            viewModel.Apps.SettingsBoundSandbox = otherSandbox;
            Assert.Equal(NetworkIsolationMode.AirGapped, viewModel.Apps.SettingsNetworkMode);
            await viewModel.Apps.SaveAppSettingsCommand.ExecuteAsync(null);
            PumpUi(window);
            savedSevenZip = backend.CurrentState.Apps!.Single(a => a.DisplayName == "7-Zip Archive");
            Assert.Equal(otherSandbox.SandboxId, savedSevenZip.BoundPersistentSandboxId);
            Assert.Equal(NetworkIsolationMode.AirGapped, savedSevenZip.Network?.Mode);
            Assert.Equal("#475569", savedSevenZip.BorderAccentHex);

            // 5. The Add App wizard starts from the defaults. Adding an app again keeps the settings the wizard does not ask for.
            viewModel.Apps.OpenAddAppWizardCommand.Execute(null);
            PumpUi(window);
            viewModel.Apps.WizardSelectedTemplate = viewModel.Apps.WizardTemplateOptions.Single(t => t.TemplateId == chrome.TemplateId);
            viewModel.Apps.WizardStore.ToggleCardCommand.Execute(
                viewModel.Apps.WizardStore.CuratedApps.Single(static card => card.WingetId == "Google.Chrome"));
            viewModel.Apps.WizardGoNextCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(2, viewModel.Apps.WizardStep);
            Assert.True(viewModel.Apps.IsWizardLifePersist);
            Assert.Equal(NetworkIsolationMode.VpnTunnel, viewModel.Apps.WizardNetworkMode);
            Assert.True(viewModel.Apps.WizardBehaviorMonitoring);
            Assert.False(viewModel.Apps.WizardCreateDesktopShortcut);
            Assert.True(viewModel.Apps.WizardCreateStartMenuShortcut);
            CaptureIfRequested(window, screenshotDir, "app_defaults_wizard_light.png");

            await viewModel.Apps.StartWizardInstallCommand.ExecuteAsync(null);
            PumpUi(window);
            SandboxAppEntry savedChrome = backend.CurrentState.Apps!.Single(a => a.DisplayName == "Google Chrome");
            Assert.Equal(AppLaunchModePreference.Persistent, savedChrome.LaunchMode);
            Assert.Equal("wg0", savedChrome.Network?.VpnAdapterName);
            Assert.Equal(ownGpu, savedChrome.Gpu);
            Assert.Equal(ClipboardMode.HostToGuestOnly, savedChrome.Clipboard);
            Assert.Equal("#4338CA", savedChrome.BorderAccentHex);
        }
        finally
        {
            window.Close();
            TestFsHelpers.CleanupDirectory(_tempRoot);
        }
    }

    [AvaloniaFact]
    public async Task AppsLauncherEmptyStateInstallingTilesAppendEligibilityAndVirtualizedToggleWorkCleanly()
    {
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        if (Application.Current is not null)
        {
            Application.Current.RequestedThemeVariant = ThemeVariant.Light;
        }

        // 1. Verify concise "模板" / "範本" / "テンプレート" / "Templates" main title parity (subtitles untouched).
        Assert.Equal("模板", Loc.Instance.NavTemplates);
        Assert.Equal("模板", Loc.Instance.LibraryTabTemplates);
        Assert.Contains("可复用的预装软件环境", Loc.Instance.LibraryTemplatesHeaderDesc, StringComparison.Ordinal);

        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.TraditionalChineseLanguageCode);
        Assert.Equal("範本", Loc.Instance.NavTemplates);
        Assert.Equal("範本", Loc.Instance.LibraryTabTemplates);

        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.JapaneseLanguageCode);
        Assert.Equal("テンプレート", Loc.Instance.NavTemplates);
        Assert.Equal("テンプレート", Loc.Instance.LibraryTabTemplates);

        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        Assert.Equal("Templates", Loc.Instance.NavTemplates);
        Assert.Equal("Templates", Loc.Instance.LibraryTabTemplates);

        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);

        // 2. Empty Apps page: verify truly centered empty state with ZERO duplicate center CTA button!
        AppShortcutService shortcutService = CreateIsolatedShortcutService();
        SandvisorStateDocument emptyBase = CreateSeedState("zh-CN");
        SoftwareTemplateRecord cleanTpl = emptyBase.Templates[0] with
        {
            Name = "纯净系统",
            InstalledSoftware = [],
            SoftwareInventory = [],
        };
        SoftwareTemplateRecord devTpl = emptyBase.Templates[1] with
        {
            Name = "开发环境",
            InstalledSoftware = [],
            SoftwareInventory = [],
        };
        SandvisorStateDocument emptyState = emptyBase with
        {
            Templates = [cleanTpl, devTpl],
            Sandboxes = [],
            Apps = [],
        };

        var backend = new RecordingBackendClient(emptyState, []);
        TemplateSoftwareJobState? activeJob = null;
        ModifyTemplateSoftwareJobRequest? capturedAppend = null;
        backend.CustomHandler = (req, _) =>
        {
            if (req.Command == IpcCommands.GetStatus && activeJob is not null)
            {
                return Task.FromResult<IpcResponse?>(new IpcResponse(
                    req.RequestId,
                    Success: true,
                    State: backend.CurrentState,
                    RunningSandboxes: [.. backend.RunningSandboxes],
                    StandbyStatus: new WarmStandbyStatus(true, true, cleanTpl.Id, cleanTpl.Name, "standby-test", 128),
                    HostGpus: backend.HostGpus,
                    TemplateSoftwareJob: activeJob,
                    IsHostEnvironmentReady: true,
                    IsHostOsSupported: true));
            }

            if (req.Command == IpcCommands.ModifyTemplateSoftwareJob && req.ModifyTemplateSoftwareJob is { Action: TemplateSoftwareJobActions.Append } mod)
            {
                capturedAppend = mod;
                List<TemplateSoftwareJobItemState> nextItems = [.. activeJob?.Items ?? []];
                if (mod.Operations is not null)
                {
                    foreach (TemplateSoftwareOperationRequest op in mod.Operations)
                    {
                        nextItems.Add(new TemplateSoftwareJobItemState(
                            op.WingetId,
                            op.DisplayName,
                            op.Kind,
                            TemplateSoftwareJobItemStatus.Queued,
                            IconKey: op.IconKey));
                    }
                }

                activeJob = activeJob! with { Items = nextItems };
                return Task.FromResult<IpcResponse?>(new IpcResponse(
                    req.RequestId,
                    Success: true,
                    TemplateSoftwareJob: activeJob));
            }

            if (req.Command == IpcCommands.GetTemplateSoftwareJobProgress && activeJob is not null)
            {
                // Complete immediately on first progress poll in test after append verification.
                TemplateSoftwareJobState completed = activeJob with
                {
                    Phase = TemplateSoftwareJobPhase.Completed,
                    IsRunning = false,
                    IsCompleted = true,
                };
                return Task.FromResult<IpcResponse?>(new IpcResponse(
                    req.RequestId,
                    Success: true,
                    TemplateSoftwareJob: completed));
            }

            return Task.FromResult<IpcResponse?>(null);
        };

        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail, appShortcutService: shortcutService);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            viewModel.NavigateAppsCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.Apps.ShowEmptyState);
            Assert.False(viewModel.Apps.ShowToolbarRow);
            Assert.False(viewModel.Apps.ShowAppsGrid);
            AppsView appsView = FindSingleDescendant<AppsView>(window);
            TextBlock? emptyHeaderSubtitle = appsView.FindControl<TextBlock>("AppsHeaderSubtitle");
            Grid? emptyToolbarRow = appsView.FindControl<Grid>("AppsToolbarRow");
            StackPanel? emptyPanel = appsView.FindControl<StackPanel>("AppsEmptyState");
            Assert.NotNull(emptyHeaderSubtitle);
            Assert.NotNull(emptyToolbarRow);
            Assert.NotNull(emptyPanel);
            Assert.True(emptyHeaderSubtitle!.IsVisible);
            Assert.False(emptyToolbarRow!.IsVisible);
            Assert.True(emptyPanel!.IsVisible);
            Assert.Empty(Avalonia.VisualTree.VisualExtensions.GetVisualDescendants(emptyPanel).OfType<Button>());
            CaptureIfRequested(window, screenshotDir, "apps_empty_state_zh_light.png");

            if (Application.Current is not null)
            {
                Application.Current.RequestedThemeVariant = ThemeVariant.Dark;
            }

            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "apps_empty_state_zh_dark.png");

            if (Application.Current is not null)
            {
                Application.Current.RequestedThemeVariant = ThemeVariant.Light;
            }

            PumpUi(window);

            // 3. Active background install -> installing tiles appear on AppsView AND TemplatesView reflects busy state!
            activeJob = new TemplateSoftwareJobState(
                OperationId: "swjob-live-01",
                TemplateId: cleanTpl.Id,
                TemplateName: cleanTpl.Name,
                Phase: TemplateSoftwareJobPhase.RunningQueue,
                IsRunning: true,
                IsCompleted: false,
                AutoSeal: true,
                OpenRdpAfter: false,
                PendingReboot: false,
                WinGetReady: true,
                Items:
                [
                    new TemplateSoftwareJobItemState(
                        "Google.Chrome",
                        "Google Chrome",
                        TemplateSoftwareOperationKind.Install,
                        TemplateSoftwareJobItemStatus.Installing,
                        IconKey: "google.chrome"),
                    new TemplateSoftwareJobItemState(
                        "Microsoft.VisualStudioCode",
                        "Visual Studio Code",
                        TemplateSoftwareOperationKind.Install,
                        TemplateSoftwareJobItemStatus.Queued,
                        IconKey: "vscode"),
                ],
                LogTail: null,
                StartedAtUtc: DateTimeOffset.UtcNow,
                CompletedAtUtc: null,
                ErrorMessage: null);

            await viewModel.RefreshStateAsync();
            PumpUi(window);

            Assert.False(viewModel.Apps.ShowEmptyState);
            Assert.True(viewModel.Apps.ShowAppsGrid);
            Assert.Equal(2, viewModel.Apps.VisibleApps.Count);
            Assert.All(viewModel.Apps.VisibleApps, t =>
            {
                Assert.True(t.IsInstalling);
                Assert.False(t.IsNotInstalling);
                Assert.False(t.ShowRunningBadge);
                Assert.False(t.HasRememberedChoice);
                Assert.Equal(0.45, t.IconOpacity);
            });
            Assert.Equal("正在安装…", viewModel.Apps.VisibleApps[0].InstallStatusText);
            Assert.Equal("排队中…", viewModel.Apps.VisibleApps[1].InstallStatusText);
            Assert.True(viewModel.Library.HasActiveSoftwareJob);

            AssignTestIcons(viewModel.Apps.AllApps);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "apps_installing_tile_zh_light.png");

            if (Application.Current is not null)
            {
                Application.Current.RequestedThemeVariant = ThemeVariant.Dark;
            }

            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "apps_installing_tile_zh_dark.png");

            if (Application.Current is not null)
            {
                Application.Current.RequestedThemeVariant = ThemeVariant.Light;
            }

            PumpUi(window);

            // Live language switch refreshes installing tile captions immediately.
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            PumpUi(window);
            Assert.Equal("Installing…", viewModel.Apps.VisibleApps[0].InstallStatusText);
            Assert.Equal("Queued…", viewModel.Apps.VisibleApps[1].InstallStatusText);
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);

            // 4. Clicking "+ 添加应用" during an active install ALWAYS opens fresh Step 1 with pre-seal template appendable!
            viewModel.Apps.OpenAddAppWizardCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.Apps.IsAddAppWizardOpen);
            Assert.Equal(1, viewModel.Apps.WizardStep);
            AddAppWizardModalView wizardView = FindSingleDescendant<AddAppWizardModalView>(window);
            Assert.Single(wizardView.GetVisualDescendants().OfType<ListBox>(), static list => list.Name == "StoreList");
            Assert.NotEmpty(viewModel.Apps.WizardStore.Rows);

            WizardTemplateOption? appendableOption = viewModel.Apps.WizardTemplateOptions.FirstOrDefault(
                t => string.Equals(t.TemplateId, cleanTpl.Id, StringComparison.OrdinalIgnoreCase));
            Assert.NotNull(appendableOption);
            Assert.True(appendableOption!.IsInstallingAppendable);
            Assert.Contains("安装中", appendableOption.DisplayLabel, StringComparison.Ordinal);

            // Virtualized in-place toggle check: switching Existing <-> New template must NOT rebuild the store rows or cards!
            StoreFeedRow firstRowRef = viewModel.Apps.WizardStore.Rows[0];
            StoreAppCardViewModel firstCardRef = viewModel.Apps.WizardStore.CuratedApps[0];
            viewModel.Apps.SelectWizardTemplateNewCommand.Execute(null);
            PumpUi(window);
            Assert.True(ReferenceEquals(firstRowRef, viewModel.Apps.WizardStore.Rows[0]));
            Assert.True(ReferenceEquals(firstCardRef, viewModel.Apps.WizardStore.CuratedApps[0]));

            viewModel.Apps.SelectWizardTemplateExistingCommand.Execute(null);
            viewModel.Apps.WizardSelectedTemplate = appendableOption;
            PumpUi(window);
            Assert.True(ReferenceEquals(firstRowRef, viewModel.Apps.WizardStore.Rows[0]));
            Assert.True(ReferenceEquals(firstCardRef, viewModel.Apps.WizardStore.CuratedApps[0]));

            // Chrome is tagged Queued in active job; pick another app to trigger the Append-to-active notice!
            StoreAppCardViewModel? chromeCard = viewModel.Apps.WizardStore.CuratedApps.FirstOrDefault(
                c => string.Equals(c.WingetId, "Google.Chrome", StringComparison.OrdinalIgnoreCase));
            if (chromeCard is not null)
            {
                Assert.True(chromeCard.IsQueued);
                Assert.True(chromeCard.ShowStatusTag);
            }

            StoreAppCardViewModel extraCard = viewModel.Apps.WizardStore.CuratedApps.First(
                c => !c.IsInstalled && !c.IsQueued);
            viewModel.Apps.WizardStore.ToggleCardCommand.Execute(extraCard);
            PumpUi(window);
            Assert.True(viewModel.Apps.ShowWizardAppendToActiveHint);
            CaptureIfRequested(window, screenshotDir, "apps_add_wizard_append_zh_light.png");

            // Confirm Step 2 -> sends ModifyTemplateSoftwareJob("append")!
            viewModel.Apps.WizardGoNextCommand.Execute(null);
            PumpUi(window);
            await viewModel.Apps.StartWizardInstallCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.NotNull(capturedAppend);
            Assert.Equal(cleanTpl.Id, capturedAppend!.TemplateId);
            Assert.Equal(TemplateSoftwareJobActions.Append, capturedAppend.Action);
            Assert.Contains(capturedAppend.Operations!, op => string.Equals(op.WingetId, extraCard.WingetId, StringComparison.OrdinalIgnoreCase));

            // 5. Once the queue stops or template enters RebootingGuest / ScanningInventory / FinalizingTemplate — OR has AutoSeal == false —
            //    EXCLUDE it from appendable dropdown!
            foreach (TemplateSoftwareJobPhase lockedPhase in new[]
            {
                TemplateSoftwareJobPhase.StoppingQueue,
                TemplateSoftwareJobPhase.RebootingGuest,
                TemplateSoftwareJobPhase.ScanningInventory,
                TemplateSoftwareJobPhase.FinalizingTemplate,
            })
            {
                TemplateSoftwareJobState lockedJob = activeJob! with
                {
                    Phase = lockedPhase,
                    IsRunning = true,
                    IsCompleted = false,
                };
                viewModel.Apps.SyncTemplateSoftwareJob(lockedJob);
                Assert.DoesNotContain(
                    viewModel.Apps.WizardTemplateOptions,
                    t => string.Equals(t.TemplateId, cleanTpl.Id, StringComparison.OrdinalIgnoreCase));
            }

            // Non-auto-sealing Templates Store job (e.g. "Install & open desktop") must be completely excluded from dropdown!
            TemplateSoftwareJobState unsealedStoreJob = activeJob! with
            {
                Phase = TemplateSoftwareJobPhase.RunningQueue,
                IsRunning = true,
                IsCompleted = false,
                AutoSeal = false,
                OpenRdpAfter = true,
            };
            viewModel.Apps.SyncTemplateSoftwareJob(unsealedStoreJob);
            Assert.DoesNotContain(
                viewModel.Apps.WizardTemplateOptions,
                t => string.Equals(t.TemplateId, cleanTpl.Id, StringComparison.OrdinalIgnoreCase));

            // 6. Step 2 pinned-target safety: if the pinned appendable template enters Finalizing while user is on Step 2,
            //    clicking Install must NOT silently install into another template — it bounces back to Step 1 cleanly.
            TemplateSoftwareJobState appendableAgain = activeJob! with
            {
                Phase = TemplateSoftwareJobPhase.RunningQueue,
                IsRunning = true,
                IsCompleted = false,
                AutoSeal = true,
            };
            viewModel.Apps.SyncTemplateSoftwareJob(appendableAgain);
            viewModel.Apps.OpenAddAppWizardCommand.Execute(null);
            PumpUi(window);
            WizardTemplateOption pinnedAppendable = viewModel.Apps.WizardTemplateOptions.First(
                t => string.Equals(t.TemplateId, cleanTpl.Id, StringComparison.OrdinalIgnoreCase) && t.IsInstallingAppendable);
            viewModel.Apps.WizardSelectedTemplate = pinnedAppendable;
            StoreAppCardViewModel pickedForRace = viewModel.Apps.WizardStore.CuratedApps.First(
                c => !c.IsInstalled && !c.IsQueued);
            viewModel.Apps.WizardStore.ToggleCardCommand.Execute(pickedForRace);
            viewModel.Apps.WizardGoNextCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(2, viewModel.Apps.WizardStep);

            // Mid-Step-2 transition into FinalizingTemplate:
            viewModel.Apps.SyncTemplateSoftwareJob(appendableAgain with { Phase = TemplateSoftwareJobPhase.FinalizingTemplate });
            int sentBeforeRace = backend.SentRequests.Count;
            await viewModel.Apps.StartWizardInstallCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.Equal(1, viewModel.Apps.WizardStep);
            Assert.Equal(sentBeforeRace, backend.SentRequests.Count);
            Assert.True(viewModel.HasActiveDialog);
            viewModel.ActiveDialog?.ExecuteCancelCommand.Execute(null);

            // 7. Re-entrant StartWizardInstallCommand check: while a wizard-started install is actively polling in background,
            //    reopening "+ Add app" -> Step 2 must keep WizardInstallButton enabled and allow appending!
            TaskCompletionSource<IpcResponse> pollGate = new(TaskCreationOptions.RunContinuationsAsynchronously);
            ModifyTemplateSoftwareJobRequest? concurrentAppend = null;
            backend.CustomHandler = (req, ct) =>
            {
                if (req.Command == IpcCommands.GetStatus && activeJob is not null)
                {
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        req.RequestId,
                        Success: true,
                        State: backend.CurrentState,
                        RunningSandboxes: [.. backend.RunningSandboxes],
                        StandbyStatus: new WarmStandbyStatus(true, true, cleanTpl.Id, cleanTpl.Name, "standby-test", 128),
                        HostGpus: backend.HostGpus,
                        TemplateSoftwareJob: activeJob,
                        IsHostEnvironmentReady: true,
                        IsHostOsSupported: true));
                }

                if (req.Command == IpcCommands.StartTemplateSoftwareJob && req.StartTemplateSoftwareJob is { } startReq)
                {
                    activeJob = new TemplateSoftwareJobState(
                        OperationId: "swjob-concurrent-01",
                        TemplateId: startReq.TemplateId,
                        TemplateName: backend.CurrentState.Templates.FirstOrDefault(
                            t => string.Equals(t.Id, startReq.TemplateId, StringComparison.OrdinalIgnoreCase))?.Name ?? cleanTpl.Name,
                        Phase: TemplateSoftwareJobPhase.RunningQueue,
                        IsRunning: true,
                        IsCompleted: false,
                        AutoSeal: true,
                        OpenRdpAfter: false,
                        PendingReboot: false,
                        WinGetReady: true,
                        Items: startReq.Operations.Select(o => new TemplateSoftwareJobItemState(
                            o.WingetId, o.DisplayName, o.Kind, TemplateSoftwareJobItemStatus.Installing, IconKey: o.IconKey)).ToList(),
                        LogTail: null,
                        StartedAtUtc: DateTimeOffset.UtcNow,
                        CompletedAtUtc: null,
                        ErrorMessage: null);
                    return Task.FromResult<IpcResponse?>(new IpcResponse(req.RequestId, Success: true, TemplateSoftwareJob: activeJob));
                }

                if (req.Command == IpcCommands.GetTemplateSoftwareJobProgress)
                {
                    return pollGate.Task.WaitAsync(ct).ContinueWith<IpcResponse?>(t => t.Result, ct, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                }

                if (req.Command == IpcCommands.ModifyTemplateSoftwareJob && req.ModifyTemplateSoftwareJob is { Action: TemplateSoftwareJobActions.Append } modReq)
                {
                    concurrentAppend = modReq;
                    return Task.FromResult<IpcResponse?>(new IpcResponse(req.RequestId, Success: true, TemplateSoftwareJob: activeJob));
                }

                return Task.FromResult<IpcResponse?>(null);
            };

            activeJob = null;
            viewModel.Apps.SyncTemplateSoftwareJob(null);
            viewModel.Apps.OpenAddAppWizardCommand.Execute(null);
            PumpUi(window);
            WizardTemplateOption cleanOpt = viewModel.Apps.WizardTemplateOptions.First(
                t => string.Equals(t.TemplateId, cleanTpl.Id, StringComparison.OrdinalIgnoreCase));
            viewModel.Apps.WizardSelectedTemplate = cleanOpt;
            StoreAppCardViewModel firstCard = viewModel.Apps.WizardStore.CuratedApps[0];
            StoreAppCardViewModel secondCard = viewModel.Apps.WizardStore.CuratedApps[1];
            viewModel.Apps.WizardStore.ToggleCardCommand.Execute(firstCard);
            viewModel.Apps.WizardGoNextCommand.Execute(null);
            PumpUi(window);

            // Start 1st install from Wizard (stays awaiting pollGate) and move to background!
            Task firstInstallTask = viewModel.Apps.StartWizardInstallCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.True(viewModel.Apps.IsWizardInstallInFlight);
            Assert.NotNull(activeJob);
            viewModel.Apps.RunWizardInBackgroundCommand.Execute(null);
            PumpUi(window);

            // Reopen "+ Add app" while 1st install is STILL running -> Step 1 -> select 2nd app -> Step 2 -> WizardInstallButton MUST be enabled!
            viewModel.Apps.OpenAddAppWizardCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(1, viewModel.Apps.WizardStep);
            WizardTemplateOption activeAppendOpt = viewModel.Apps.WizardTemplateOptions.First(
                t => string.Equals(t.TemplateId, activeJob!.TemplateId, StringComparison.OrdinalIgnoreCase) && t.IsInstallingAppendable);
            viewModel.Apps.WizardSelectedTemplate = activeAppendOpt;
            viewModel.Apps.WizardStore.ToggleCardCommand.Execute(secondCard);
            viewModel.Apps.WizardGoNextCommand.Execute(null);
            PumpUi(window);

            AddAppWizardModalView concurrentWizardView = FindSingleDescendant<AddAppWizardModalView>(window);
            Button? installBtn = concurrentWizardView.FindControl<Button>("WizardInstallButton");
            Assert.NotNull(installBtn);
            Assert.True(viewModel.Apps.StartWizardInstallCommand.CanExecute(null));
            Assert.True(installBtn!.IsEffectivelyEnabled);

            await viewModel.Apps.StartWizardInstallCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.NotNull(concurrentAppend);
            Assert.Equal(3, viewModel.Apps.WizardStep);

            // Release pollGate so firstInstallTask completes cleanly before teardown.
            pollGate.TrySetResult(new IpcResponse(
                "done",
                Success: true,
                TemplateSoftwareJob: activeJob! with { Phase = TemplateSoftwareJobPhase.Completed, IsRunning = false, IsCompleted = true }));
            await firstInstallTask;
            PumpUi(window);
        }
        finally
        {
            window.Close();
            TestFsHelpers.CleanupDirectory(_tempRoot);
        }
    }

    [AvaloniaFact]
    public async Task AppsLauncherOptionBHiddenAppsPopoverRestoresStoreAndManualAppsAndHandlesAllHiddenEmptyState()
    {
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        if (Application.Current is not null)
        {
            Application.Current.RequestedThemeVariant = ThemeVariant.Light;
        }

        AppShortcutService shortcutService = CreateIsolatedShortcutService();
        (SandvisorStateDocument seed, List<RunningSandboxInfo> running) = CreateAppsSeedState("zh-CN");

        // Add a manually installed non-store app (WingetId == null) to verify Option B restores non-store apps too!
        SoftwareTemplateRecord tplWithManual = seed.Templates[0] with
        {
            SoftwareInventory =
            [
                .. seed.Templates[0].SoftwareInventory!,
                new TemplateSoftwareEntry(
                    DisplayName: "企业自研客户端",
                    WingetId: null,
                    Category: "utilities",
                    Source: TemplateSoftwareSource.Manual,
                    LaunchTarget: new GuestAppLaunchTarget(GuestAppLaunchKind.Executable, @"C:\Program Files\Corp\CorpClient.exe"),
                    IsLaunchableGuiApp: true),
            ],
        };
        SandvisorStateDocument state = seed with { Templates = [tplWithManual, seed.Templates[1]] };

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
            Button? hiddenBtn = appsView.FindControl<Button>("AppsHiddenButton");
            Assert.NotNull(hiddenBtn);

            // 1. Zero hidden apps -> zero extra chrome!
            Assert.Equal(5, viewModel.Apps.TotalAppsCount);
            Assert.Equal(0, viewModel.Apps.HiddenAppsCount);
            Assert.False(viewModel.Apps.HasHiddenApps);
            Assert.False(hiddenBtn!.IsVisible);

            AssignTestIcons(viewModel.Apps.AllApps);
            PumpUi(window);

            // 2. Hide Google Chrome (store app) and 企业自研客户端 (manual non-store app).
            AppLauncherTileViewModel chromeTile = viewModel.Apps.AllApps.Single(a => a.DisplayName == "Google Chrome");
            AppLauncherTileViewModel manualTile = viewModel.Apps.AllApps.Single(a => a.DisplayName == "企业自研客户端");

            await viewModel.Apps.HideAppCommand.ExecuteAsync(chromeTile);
            await viewModel.Apps.HideAppCommand.ExecuteAsync(manualTile);
            PumpUi(window);

            Assert.Equal(3, viewModel.Apps.TotalAppsCount);
            Assert.Equal(2, viewModel.Apps.HiddenAppsCount);
            Assert.True(viewModel.Apps.HasHiddenApps);
            Assert.True(hiddenBtn.IsVisible);
            Assert.Contains(viewModel.Apps.HiddenApps, h => h.DisplayName == "Google Chrome");
            Assert.Contains(viewModel.Apps.HiddenApps, h => h.DisplayName == "企业自研客户端");

            // Paint crisp icons onto hidden items too for realistic rendered screenshots.
            AssignTestIcons(viewModel.Apps.AllApps);
            viewModel.Apps.HiddenApps[0].IconBitmap = CreateColoredIconBitmap(Color.Parse("#EA4335"));
            viewModel.Apps.HiddenApps[1].IconBitmap = CreateColoredIconBitmap(Color.Parse("#7C3AED"));

            // 3. Open Option B popover -> capture Light & Dark screenshots!
            viewModel.Apps.ToggleHiddenAppsPopoverCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Apps.IsHiddenAppsPopoverOpen);
            CaptureIfRequested(window, screenshotDir, "apps_hidden_popover_zh_light.png");

            if (Application.Current is not null)
            {
                Application.Current.RequestedThemeVariant = ThemeVariant.Dark;
            }

            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "apps_hidden_popover_zh_dark.png");

            if (Application.Current is not null)
            {
                Application.Current.RequestedThemeVariant = ThemeVariant.Light;
            }

            PumpUi(window);

            // Compact 820x560 layout check in ja-JP with header subtitle + BOTH multi-template dropdown AND hidden-apps button visible!
            window.Width = 820;
            window.Height = 560;
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.JapaneseLanguageCode);
            PumpUi(window);
            Grid? headerRow = appsView.FindControl<Grid>("AppsHeaderRow");
            Grid? toolbarRow = appsView.FindControl<Grid>("AppsToolbarRow");
            TextBlock? headerSubtitle = appsView.FindControl<TextBlock>("AppsHeaderSubtitle");
            TextBox? searchBox = appsView.FindControl<TextBox>("AppsSearchBox");
            ComboBox? templateCombo = appsView.FindControl<ComboBox>("AppsTemplateFilterComboBox");
            Button? addBtn = appsView.FindControl<Button>("AppsAddButton");
            Border? popoverCard = appsView.FindControl<Border>("AppsHiddenPopoverCard");
            Assert.NotNull(headerRow);
            Assert.NotNull(toolbarRow);
            Assert.NotNull(headerSubtitle);
            Assert.NotNull(searchBox);
            Assert.NotNull(templateCombo);
            Assert.NotNull(addBtn);
            Assert.NotNull(popoverCard);
            Point? headerBottom = headerRow!.TranslatePoint(new Point(0, headerRow.Bounds.Height), appsView);
            Point? toolbarTop = toolbarRow!.TranslatePoint(default, appsView);
            Point? subtitleRight = headerSubtitle!.TranslatePoint(new Point(headerSubtitle.Bounds.Width, 0), appsView);
            Point? searchRight = searchBox!.TranslatePoint(new Point(searchBox.Bounds.Width, 0), appsView);
            Point? comboLeft = templateCombo!.TranslatePoint(default, appsView);
            Point? comboRight = templateCombo.TranslatePoint(new Point(templateCombo.Bounds.Width, 0), appsView);
            Point? hiddenLeft = hiddenBtn.TranslatePoint(default, appsView);
            Point? hiddenRight = hiddenBtn.TranslatePoint(new Point(hiddenBtn.Bounds.Width, 0), appsView);
            Point? hiddenBottom = hiddenBtn.TranslatePoint(new Point(0, hiddenBtn.Bounds.Height), appsView);
            Point? addLeft = addBtn!.TranslatePoint(default, appsView);
            Point? addBtnTopRightJa = addBtn.TranslatePoint(new Point(addBtn.Bounds.Width, 0), appsView);
            Point? popoverTop = popoverCard!.TranslatePoint(default, appsView);
            Assert.NotNull(headerBottom);
            Assert.NotNull(toolbarTop);
            Assert.NotNull(subtitleRight);
            Assert.NotNull(searchRight);
            Assert.NotNull(comboLeft);
            Assert.NotNull(comboRight);
            Assert.NotNull(hiddenLeft);
            Assert.NotNull(hiddenRight);
            Assert.NotNull(hiddenBottom);
            Assert.NotNull(addLeft);
            Assert.NotNull(addBtnTopRightJa);
            Assert.NotNull(popoverTop);
            Assert.True(toolbarTop!.Value.Y >= headerBottom!.Value.Y - 0.5, $"AppsToolbarRow ({toolbarTop.Value.Y:F1}) overlapped AppsHeaderRow ({headerBottom.Value.Y:F1}).");
            Assert.True(subtitleRight!.Value.X <= addLeft!.Value.X + 0.5, $"AppsHeaderSubtitle ({subtitleRight.Value.X:F1}) overlapped AppsAddButton ({addLeft.Value.X:F1}).");
            Assert.True(searchBox.Bounds.Width >= 80.0, $"ja-JP AppsSearchBox squeezed to {searchBox.Bounds.Width:F1}px.");
            Assert.True(searchRight!.Value.X <= comboLeft!.Value.X + 0.5, $"AppsSearchBox ({searchRight.Value.X:F1}) overlapped AppsTemplateFilterComboBox ({comboLeft.Value.X:F1}).");
            Assert.True(comboRight!.Value.X <= hiddenLeft!.Value.X + 0.5, $"AppsTemplateFilterComboBox ({comboRight.Value.X:F1}) overlapped AppsHiddenButton ({hiddenLeft.Value.X:F1}).");
            Assert.True(
                hiddenRight!.Value.X <= appsView.Bounds.Width + 1.0,
                $"ja-JP AppsHiddenButton right edge ({hiddenRight.Value.X:F1}) clipped past AppsView width ({appsView.Bounds.Width:F1}).");
            Assert.True(
                Math.Abs(hiddenRight.Value.X - addBtnTopRightJa!.Value.X) <= 1.0,
                $"AppsHiddenButton right edge ({hiddenRight.Value.X:F1}) did not align with AppsAddButton right edge ({addBtnTopRightJa.Value.X:F1}).");
            Assert.True(
                addBtnTopRightJa.Value.X <= appsView.Bounds.Width + 1.0,
                $"ja-JP AppsAddButton right edge ({addBtnTopRightJa.Value.X:F1}) clipped past AppsView width ({appsView.Bounds.Width:F1}) when AppsHiddenButton is visible.");
            Assert.True(
                popoverTop!.Value.Y >= hiddenBottom!.Value.Y - 0.5,
                $"AppsHiddenPopoverCard top ({popoverTop.Value.Y:F1}) overlapped AppsHiddenButton bottom ({hiddenBottom.Value.Y:F1}) at compact ja-JP width.");

            window.Width = 1160;
            window.Height = 700;
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);

            // Mutual exclusion with Top-Bar Status Popover: opening status popover closes hidden-apps popover and vice versa!
            Assert.True(viewModel.Apps.IsHiddenAppsPopoverOpen);
            viewModel.ToggleStatusPopoverCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.IsStatusPopoverOpen);
            Assert.False(viewModel.Apps.IsHiddenAppsPopoverOpen);
            viewModel.Apps.ToggleHiddenAppsPopoverCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.IsStatusPopoverOpen);
            Assert.True(viewModel.Apps.IsHiddenAppsPopoverOpen);

            // Navigating away closes the popover cleanly.
            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.Apps.IsHiddenAppsPopoverOpen);
            viewModel.NavigateAppsCommand.Execute(null);
            PumpUi(window);

            // 4. Restore the manually installed non-store app -> reappears immediately in AllApps!
            HiddenAppItemViewModel manualHidden = viewModel.Apps.HiddenApps.Single(h => h.DisplayName == "企业自研客户端");
            await viewModel.Apps.RestoreHiddenAppCommand.ExecuteAsync(manualHidden);
            PumpUi(window);

            Assert.Equal(4, viewModel.Apps.TotalAppsCount);
            Assert.Equal(1, viewModel.Apps.HiddenAppsCount);
            Assert.Contains(viewModel.Apps.AllApps, a => a.DisplayName == "企业自研客户端");

            // 5. Hide ALL remaining apps while a SearchText filter is active -> SearchText clears cleanly so restoring shows the apps!
            viewModel.Apps.SearchText = "Notepad";
            PumpUi(window);
            List<AppLauncherTileViewModel> remaining = [.. viewModel.Apps.AllApps];
            for (int i = 0; i < remaining.Count; i++)
            {
                await viewModel.Apps.HideAppCommand.ExecuteAsync(remaining[i]);
            }

            viewModel.Notifications.Clear();
            PumpUi(window);
            Assert.Equal(0, viewModel.Apps.TotalAppsCount);
            Assert.Equal(5, viewModel.Apps.HiddenAppsCount);
            Assert.Equal(string.Empty, viewModel.Apps.SearchText);
            Assert.False(viewModel.Apps.FilterRunningOnly);
            Assert.False(viewModel.Apps.ShowEmptyState);
            Assert.True(viewModel.Apps.ShowAllHiddenEmptyState);
            Assert.True(hiddenBtn.IsVisible);
            CaptureIfRequested(window, screenshotDir, "apps_all_hidden_empty_zh_light.png");

            // 6. Restore all hidden apps -> zero hidden chrome again, full grid restored!
            await viewModel.Apps.RestoreAllHiddenAppsCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Equal(5, viewModel.Apps.TotalAppsCount);
            Assert.Equal(0, viewModel.Apps.HiddenAppsCount);
            Assert.False(viewModel.Apps.HasHiddenApps);
            Assert.False(viewModel.Apps.IsHiddenAppsPopoverOpen);
            Assert.False(hiddenBtn.IsVisible);
            Assert.True(viewModel.Apps.ShowAppsGrid);
        }
        finally
        {
            window.Close();
            TestFsHelpers.CleanupDirectory(_tempRoot);
        }
    }

    [AvaloniaFact]
    public async Task AddAppWizardProposalBTemplateBlockingHandlesAllScenariosCustomCloneLiveReleaseAndRaceRecheck()
    {
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        if (Application.Current is not null)
        {
            Application.Current.RequestedThemeVariant = ThemeVariant.Light;
        }

        const string currentSid = "S-1-5-21-1000-2000-3000-1001";
        const string otherSid = "S-1-5-21-1000-2000-3000-1002";

        (SandvisorStateDocument seed, List<RunningSandboxInfo> seedRunning) = CreateAppsSeedState("zh-CN");
        DateTimeOffset now = DateTimeOffset.UtcNow;

        SoftwareTemplateRecord tplEph = seed.Templates[0] with { Name = "日常浏览模板" };
        SoftwareTemplateRecord tplPersist = seed.Templates[1] with { Name = "开发办公模板" };
        SoftwareTemplateRecord tplMixed = seed.Templates[0] with
        {
            Id = "tpl-mixed-01",
            Name = "混合场景模板",
            InstalledSoftware = ["Google Chrome"],
        };
        SoftwareTemplateRecord tplProtected = seed.Templates[0] with
        {
            Id = "tpl-protected-01",
            Name = "受保护模板",
            InstalledSoftware = ["Google Chrome"],
        };

        SandboxProfile stoppedPersist = seed.Sandboxes.Single(s => s.Id == DevSandboxId) with
        {
            Name = "工作 Chrome",
            TemplateId = tplPersist.Id,
            OwnerSid = currentSid,
            FileSizeBytes = 1_932_735_283L,
            SavedStateFilePath = null,
            Snapshots =
            [
                new SnapshotRecord("snap-01", "初始配置", @"C:\ProgramData\Sandvisor\snap-01.vhdx", now.AddHours(-4)),
                new SnapshotRecord("snap-02", "扩展就绪", @"C:\ProgramData\Sandvisor\snap-02.vhdx", now.AddHours(-1)),
            ],
        };
        SandboxProfile savedPersist = stoppedPersist with
        {
            Id = "sb-saved-01",
            Name = "财务环境",
            SavedStateFilePath = @"C:\ProgramData\Sandvisor\saved\sb-saved-01.vmrs",
            FileSizeBytes = 2_000_000_000L,
            SavedStateFileSizeBytes = 576_980_377L,
            Snapshots = [],
        };
        SandboxProfile mixedPersist = stoppedPersist with
        {
            Id = "sb-mixed-persist-01",
            Name = "日常办公沙盒",
            TemplateId = tplMixed.Id,
            FileSizeBytes = 3_328_599_654L,
            SavedStateFilePath = null,
            Snapshots = [new SnapshotRecord("snap-m1", "干净状态", @"C:\ProgramData\Sandvisor\snap-m1.vhdx", now.AddHours(-2))],
        };
        SandboxProfile otherUserPersist = stoppedPersist with
        {
            Id = "sb-other-user-01",
            Name = "其他用户的沙盒",
            TemplateId = tplProtected.Id,
            OwnerSid = otherSid,
            SavedStateFilePath = null,
            Snapshots = [],
        };

        SandvisorStateDocument state = seed with
        {
            Templates = [tplEph, tplPersist, tplMixed, tplProtected],
            Sandboxes = [stoppedPersist, savedPersist, mixedPersist, otherUserPersist],
            Settings = seed.Settings with { DefaultTemplateId = tplEph.Id },
        };

        var running = new List<RunningSandboxInfo>
        {
            seedRunning[0] with { SandboxId = "eph-run-01", Name = "Google Chrome", TemplateId = tplEph.Id, State = SandboxInstanceState.Running },
            seedRunning[0] with { SandboxId = "eph-drain-01", Name = "Notepad++ (临时)", TemplateId = tplEph.Id, State = SandboxInstanceState.Draining },
            seedRunning[0] with { SandboxId = "eph-mixed-01", Name = "Google Chrome", TemplateId = tplMixed.Id, State = SandboxInstanceState.Running },
            seedRunning[0] with { SandboxId = "eph-forensic-01", Name = "可疑样本分析", TemplateId = tplProtected.Id, State = SandboxInstanceState.Running, IsForensicHoldActive = true },
        };

        AppShortcutService shortcutService = CreateIsolatedShortcutService();
        SandvisorStateDocument currentState = state;
        var backend = new RecordingBackendClient(currentState, running);
        List<string> stoppedIds = [];
        List<string> deletedIds = [];
        string? capturedCloneName = null;
        string? capturedCloneSourceId = null;

        backend.CustomHandler = (req, _) =>
        {
            if (req.Command == IpcCommands.GetStatus)
            {
                return Task.FromResult<IpcResponse?>(new IpcResponse(
                    req.RequestId,
                    Success: true,
                    State: currentState,
                    RunningSandboxes: [.. running],
                    StandbyStatus: new WarmStandbyStatus(true, true, tplEph.Id, tplEph.Name, "standby-test", 128),
                    HostGpus: backend.HostGpus,
                    IsHostEnvironmentReady: true,
                    IsHostOsSupported: true));
            }

            if (req.Command == IpcCommands.StopSandbox && !string.IsNullOrWhiteSpace(req.SandboxId))
            {
                stoppedIds.Add(req.SandboxId!);
                running.RemoveAll(r => string.Equals(r.SandboxId, req.SandboxId, StringComparison.OrdinalIgnoreCase));
                return Task.FromResult<IpcResponse?>(new IpcResponse(req.RequestId, Success: true));
            }

            if (req.Command == IpcCommands.DeleteSandbox && !string.IsNullOrWhiteSpace(req.SandboxId))
            {
                deletedIds.Add(req.SandboxId!);
                running.RemoveAll(r => string.Equals(r.SandboxId, req.SandboxId, StringComparison.OrdinalIgnoreCase));
                currentState = currentState with
                {
                    Sandboxes = currentState.Sandboxes
                        .Where(s => !string.Equals(s.Id, req.SandboxId, StringComparison.OrdinalIgnoreCase))
                        .ToList(),
                };
                return Task.FromResult<IpcResponse?>(new IpcResponse(req.RequestId, Success: true, State: currentState));
            }

            if (req.Command == IpcCommands.CloneTemplate && !string.IsNullOrWhiteSpace(req.TemplateId))
            {
                capturedCloneSourceId = req.TemplateId;
                capturedCloneName = req.Name;
                var cloned = tplPersist with
                {
                    Id = "tpl-cloned-custom-01",
                    Name = req.Name ?? "Cloned",
                    IsSealedReadOnly = true,
                };
                currentState = currentState with
                {
                    Templates = [.. currentState.Templates, cloned],
                };
                return Task.FromResult<IpcResponse?>(new IpcResponse(req.RequestId, Success: true, Template: cloned));
            }

            if (req.Command == IpcCommands.StartTemplateSoftwareJob && req.StartTemplateSoftwareJob is { } startReq)
            {
                var doneJob = new TemplateSoftwareJobState(
                    OperationId: "swjob-clone-done",
                    TemplateId: startReq.TemplateId,
                    TemplateName: capturedCloneName ?? tplPersist.Name,
                    Phase: TemplateSoftwareJobPhase.Completed,
                    IsRunning: false,
                    IsCompleted: true,
                    AutoSeal: true,
                    OpenRdpAfter: false,
                    PendingReboot: false,
                    WinGetReady: true,
                    Items: [],
                    LogTail: null,
                    StartedAtUtc: now,
                    CompletedAtUtc: now,
                    ErrorMessage: null);
                return Task.FromResult<IpcResponse?>(new IpcResponse(req.RequestId, Success: true, TemplateSoftwareJob: doneJob));
            }

            if (req.Command == IpcCommands.GetTemplateSoftwareJobProgress && !string.IsNullOrWhiteSpace(req.TemplateId))
            {
                var doneJob = new TemplateSoftwareJobState(
                    OperationId: "swjob-clone-done",
                    TemplateId: req.TemplateId!,
                    TemplateName: capturedCloneName ?? tplPersist.Name,
                    Phase: TemplateSoftwareJobPhase.Completed,
                    IsRunning: false,
                    IsCompleted: true,
                    AutoSeal: true,
                    OpenRdpAfter: false,
                    PendingReboot: false,
                    WinGetReady: true,
                    Items: [],
                    LogTail: null,
                    StartedAtUtc: now,
                    CompletedAtUtc: now,
                    ErrorMessage: null);
                return Task.FromResult<IpcResponse?>(new IpcResponse(req.RequestId, Success: true, TemplateSoftwareJob: doneJob));
            }

            return Task.FromResult<IpcResponse?>(null);
        };

        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail, appShortcutService: shortcutService);
        viewModel.Apps.SetBlockingCurrentUserSidProviderForTesting(() => currentSid);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            viewModel.NavigateAppsCommand.Execute(null);
            PumpUi(window);
            AssignTestIcons(viewModel.Apps.AllApps);

            // 1. Already-installed-only selection on a blocked template MUST skip the blocking dialog completely!
            viewModel.Apps.OpenAddAppWizardCommand.Execute(null);
            PumpUi(window);
            StoreAppCardViewModel? installedChromeCard = viewModel.Apps.WizardStore.CuratedApps.FirstOrDefault(
                c => string.Equals(c.WingetId, "Google.Chrome", StringComparison.OrdinalIgnoreCase));
            Assert.NotNull(installedChromeCard);
            Assert.True(installedChromeCard!.IsInstalled);
            viewModel.Apps.WizardStore.ToggleCardCommand.Execute(installedChromeCard);
            viewModel.Apps.WizardGoNextCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.Apps.IsTemplateBlockingDialogOpen);
            Assert.Equal(2, viewModel.Apps.WizardStep);

            // Go back to Step 1 and pick an uninstalled app (e.g. Firefox or first uninstalled card).
            viewModel.Apps.WizardGoBackCommand.Execute(null);
            PumpUi(window);
            viewModel.Apps.WizardStore.ToggleCardCommand.Execute(installedChromeCard);
            StoreAppCardViewModel uninstalledCard = viewModel.Apps.WizardStore.CuratedApps.First(c => !c.IsInstalled);
            viewModel.Apps.WizardStore.ToggleCardCommand.Execute(uninstalledCard);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "blocking_step1_clean_zh_light.png");

            // 2. Scenario A (Ephemeral Only): Clean card is selected by default -> Close & Next stops both ephemeral sandboxes and advances to Step 2!
            viewModel.Apps.WizardGoNextCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Apps.IsTemplateBlockingDialogOpen);
            TemplateBlockingDialog dialogView = FindSingleDescendant<TemplateBlockingDialog>(window);
            Assert.NotNull(dialogView);

            TemplateBlockingDialogViewModel dlg = viewModel.Apps.TemplateBlockingDialog;
            Assert.Equal(TemplateBlockingKind.EphemeralOnly, dlg.BlockingKind);
            Assert.True(dlg.IsCleanSelected);
            Assert.False(dlg.ShowDangerAckPanel);
            Assert.False(dlg.ShowCloneNamePanel);
            Assert.True(dlg.CanConfirm);
            Assert.Equal(2, dlg.BlockingSandboxes.Count);
            Assert.False(dlg.BlockingSandboxes[0].ShowTopDivider);
            Assert.True(dlg.BlockingSandboxes[1].ShowTopDivider);

            // The choice cards are drawn in the app's style, and the selected one stands out.
            Button cloneTile = dialogView.FindControl<Button>("BlockingCloneChoiceTile")!;
            Button cleanTile = dialogView.FindControl<Button>("BlockingCleanChoiceTile")!;
            Assert.Equal(new CornerRadius(9), cloneTile.CornerRadius);
            Assert.Equal(new CornerRadius(9), cleanTile.CornerRadius);
            Assert.NotEqual(cloneTile.Background, cleanTile.Background);
            Assert.NotEqual(cloneTile.BorderBrush, cleanTile.BorderBrush);

            // Live language switch refreshes dialog titles, card captions, & status labels immediately!
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            PumpUi(window);
            Assert.Contains("Can't modify", dlg.HeaderTitle, StringComparison.Ordinal);
            Assert.Equal("Close & Next", dlg.PrimaryActionLabel);
            Assert.Equal("Running", dlg.BlockingSandboxes[0].StatusShortText);
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);
            Assert.Equal("关闭并继续", dlg.PrimaryActionLabel);
            Assert.Equal("运行中", dlg.BlockingSandboxes[0].StatusShortText);

            // Pressing Escape dismisses ONLY TemplateBlockingDialog and keeps AddAppWizardModalView open on Step 1!
            window.KeyPressQwerty(PhysicalKey.Escape, RawInputModifiers.None);
            PumpUi(window);
            Assert.False(viewModel.Apps.IsTemplateBlockingDialogOpen);
            Assert.True(viewModel.Apps.IsAddAppWizardOpen);
            Assert.Equal(1, viewModel.Apps.WizardStep);

            // Reopen Scenario A for clean Light/Dark screenshots & confirmation!
            viewModel.Apps.WizardGoNextCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Apps.IsTemplateBlockingDialogOpen);

            CaptureIfRequested(window, screenshotDir, "blocking_ephemeral_zh_light.png");
            if (Application.Current is not null)
            {
                Application.Current.RequestedThemeVariant = ThemeVariant.Dark;
            }

            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "blocking_ephemeral_zh_dark.png");
            if (Application.Current is not null)
            {
                Application.Current.RequestedThemeVariant = ThemeVariant.Light;
            }

            PumpUi(window);

            await dlg.ConfirmCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.False(viewModel.Apps.IsTemplateBlockingDialogOpen);
            Assert.Equal(2, viewModel.Apps.WizardStep);
            Assert.Equal(2, stoppedIds.Count);
            Assert.Empty(deletedIds);
            Assert.Contains("日常浏览模板", viewModel.Apps.WizardStep2TargetSummaryText, StringComparison.Ordinal);

            // 3. Mid-Step-2 race re-check: if a new ephemeral sandbox starts while user sits on Step 2, clicking Install intercepts cleanly!
            running.Add(seedRunning[0] with
            {
                SandboxId = "eph-race-01",
                Name = "新启动的临时沙盒",
                TemplateId = tplEph.Id,
                State = SandboxInstanceState.Running,
            });
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            await viewModel.Apps.StartWizardInstallCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.True(viewModel.Apps.IsTemplateBlockingDialogOpen);
            Assert.Equal(2, viewModel.Apps.WizardStep);
            Assert.Equal(TemplateBlockingKind.EphemeralOnly, dlg.BlockingKind);
            Assert.Single(dlg.BlockingSandboxes);

            // Simulate external live auto-release while the dialog stays open!
            running.RemoveAll(r => r.SandboxId == "eph-race-01");
            await viewModel.RefreshStateAsync();
            PumpUi(window);
            Assert.True(dlg.HasNoRemainingBlockers);
            Assert.Equal("继续", dlg.PrimaryActionLabel);

            // Confirming from Step 2 race-recheck MUST complete ConfirmCommand immediately (never trapping ConfirmCommand while Step 3 runs).
            await dlg.ConfirmCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.False(viewModel.Apps.IsTemplateBlockingDialogOpen);
            Assert.False(dlg.ConfirmCommand.IsRunning);
            Assert.Equal(3, viewModel.Apps.WizardStep);
            viewModel.Apps.CloseAddAppWizardCommand.Execute(null);
            PumpUi(window);

            // 4. Scenario B (Persistent Only): Clone card is recommended & selected by default with editable name; expanded details show size/bound app/snapshots!
            viewModel.Apps.OpenAddAppWizardCommand.Execute(null);
            PumpUi(window);
            WizardTemplateOption persistOpt = viewModel.Apps.WizardTemplateOptions.Single(t => t.TemplateId == tplPersist.Id);
            Assert.Equal("开发办公模板", persistOpt.DisplayLabel);
            Assert.True(persistOpt.HasDependentSandboxes);
            viewModel.Apps.WizardSelectedTemplate = persistOpt;
            StoreAppCardViewModel persistAppCard = viewModel.Apps.WizardStore.CuratedApps.First(c => !c.IsInstalled);
            viewModel.Apps.WizardStore.ToggleCardCommand.Execute(persistAppCard);
            PumpUi(window);

            viewModel.Apps.WizardGoNextCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Apps.IsTemplateBlockingDialogOpen);
            Assert.Equal(TemplateBlockingKind.PersistentOnly, dlg.BlockingKind);
            Assert.True(dlg.IsCloneSelected);
            Assert.True(dlg.ShowCloneNamePanel);
            Assert.False(dlg.ShowDangerAckPanel);

            // Verify single-layer compact icon metrics: bound app tooltip, snapshot count, disk size, and hibernated state.
            TemplateBlockingSandboxItem workChromeRow = dlg.BlockingSandboxes.Single(s => s.Name == "工作 Chrome");
            Assert.True(workChromeRow.HasBoundApp);
            Assert.Contains("Visual Studio Code", workChromeRow.BoundAppTooltip, StringComparison.Ordinal);
            Assert.True(workChromeRow.HasSnapshots);
            Assert.Equal("2", workChromeRow.SnapshotCountText);
            Assert.True(workChromeRow.HasDiskSize);
            Assert.Contains(dlg.BlockingSandboxes, s => s.Name == "财务环境" && s.Status == TemplateBlockingSandboxStatus.SavedState);
            CaptureIfRequested(window, screenshotDir, "blocking_persistent_clone_zh_light.png");

            if (Application.Current is not null)
            {
                Application.Current.RequestedThemeVariant = ThemeVariant.Dark;
            }

            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "blocking_persistent_clone_zh_dark.png");

            // Switch to Clean (Destroy) card -> red danger panel appears and Destroy & Next stays disabled until acknowledged!
            dlg.SelectCleanChoiceCommand.Execute(null);
            PumpUi(window);
            Assert.True(dlg.IsCleanDangerSelected);
            Assert.True(dlg.ShowDangerAckPanel);
            Assert.True(dlg.ShowPrimaryDangerButton);
            Assert.False(dlg.CanConfirm);
            CaptureIfRequested(window, screenshotDir, "blocking_persistent_destroy_zh_dark.png");

            if (Application.Current is not null)
            {
                Application.Current.RequestedThemeVariant = ThemeVariant.Light;
            }

            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "blocking_persistent_destroy_zh_light.png");

            // Verify English danger-acknowledgment checkbox wraps cleanly inside the modal with zero clipping!
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "blocking_persistent_destroy_en_light.png");
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);

            // Safety regression: acknowledging persistent destruction must immediately reset if another persistent sandbox appears live!
            dlg.DangerAcknowledged = true;
            Assert.True(dlg.CanConfirm);
            SandboxProfile suddenPersist = stoppedPersist with
            {
                Id = "sb-sudden-persist-01",
                Name = "新创建的永久沙盒",
            };
            currentState = currentState with { Sandboxes = [.. currentState.Sandboxes, suddenPersist] };
            await viewModel.RefreshStateAsync();
            PumpUi(window);
            Assert.Equal(3, dlg.BlockingSandboxes.Count);
            Assert.False(dlg.DangerAcknowledged);
            Assert.False(dlg.CanConfirm);
            currentState = currentState with
            {
                Sandboxes = currentState.Sandboxes.Where(s => s.Id != "sb-sudden-persist-01").ToList(),
            };
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // Compact viewport check (820x560) in BOTH English & Chinese with details expanded and danger panel visible -> Footer button stays strictly inside modal bounds!
            window.Width = 820;
            window.Height = 560;
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            PumpUi(window);
            TemplateBlockingDialog compactDialog = FindSingleDescendant<TemplateBlockingDialog>(window);
            Border? compactCard = compactDialog.FindControl<Border>("TemplateBlockingCard");
            Button? compactDangerBtn = compactDialog.FindControl<Button>("BlockingConfirmDangerButton");
            Assert.NotNull(compactCard);
            Assert.NotNull(compactDangerBtn);
            Point? dangerBottomRight = compactDangerBtn!.TranslatePoint(
                new Point(compactDangerBtn.Bounds.Width, compactDangerBtn.Bounds.Height),
                compactCard!);
            Assert.NotNull(dangerBottomRight);
            Assert.True(
                dangerBottomRight!.Value.Y <= compactCard!.Bounds.Height + 0.5,
                $"Expected footer button bottom ({dangerBottomRight.Value.Y:F1}) to stay inside card height ({compactCard.Bounds.Height:F1}) at 820x560.");
            CaptureIfRequested(window, screenshotDir, "blocking_persistent_destroy_compact_en_light.png", minWidth: 800, minHeight: 540);

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "blocking_persistent_destroy_compact_light.png", minWidth: 800, minHeight: 540);
            window.Width = 1160;
            window.Height = 700;
            PumpUi(window);

            // Switch back to Clone, type a custom template name, confirm -> deferred clone flows into Step 2 & Step 3 CloneTemplate IPC!
            dlg.SelectCloneChoiceCommand.Execute(null);
            dlg.CloneTemplateName = "   ";
            Assert.False(dlg.CanConfirm);
            dlg.CloneTemplateName = "我的自定义克隆模板";
            Assert.True(dlg.CanConfirm);
            await dlg.ConfirmCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.False(viewModel.Apps.IsTemplateBlockingDialogOpen);
            Assert.Equal(2, viewModel.Apps.WizardStep);
            Assert.Null(capturedCloneSourceId); // Must NOT eagerly clone before Step 3!
            Assert.Contains("我的自定义克隆模板", viewModel.Apps.WizardStep2TargetSummaryText, StringComparison.Ordinal);
            CaptureIfRequested(window, screenshotDir, "blocking_step2_clone_summary_zh_light.png");

            await viewModel.Apps.StartWizardInstallCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.Equal(tplPersist.Id, capturedCloneSourceId);
            Assert.Equal("我的自定义克隆模板", capturedCloneName);
            Assert.Equal(3, viewModel.Apps.WizardStep);
            Assert.True(viewModel.Apps.IsWizardInstallCompleted);
            viewModel.Apps.CloseAddAppWizardCommand.Execute(null);
            PumpUi(window);

            // 5. Scenario C (Mixed: Ephemeral + Persistent): Clone is default; switching to Clean + acknowledging danger stops ephemeral AND deletes persistent!
            viewModel.Apps.OpenAddAppWizardCommand.Execute(null);
            PumpUi(window);
            viewModel.Apps.WizardSelectedTemplate = viewModel.Apps.WizardTemplateOptions.Single(t => t.TemplateId == tplMixed.Id);
            StoreAppCardViewModel mixedCard = viewModel.Apps.WizardStore.CuratedApps.First(c => !c.IsInstalled);
            viewModel.Apps.WizardStore.ToggleCardCommand.Execute(mixedCard);
            viewModel.Apps.WizardGoNextCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.Apps.IsTemplateBlockingDialogOpen);
            Assert.Equal(TemplateBlockingKind.Mixed, dlg.BlockingKind);
            Assert.True(dlg.IsCloneSelected);
            dlg.SelectCleanChoiceCommand.Execute(null);
            Assert.False(dlg.CanConfirm);
            dlg.DangerAcknowledged = true;
            Assert.True(dlg.CanConfirm);
            CaptureIfRequested(window, screenshotDir, "blocking_mixed_zh_light.png");

            await dlg.ConfirmCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.False(viewModel.Apps.IsTemplateBlockingDialogOpen);
            Assert.Equal(2, viewModel.Apps.WizardStep);
            Assert.Contains("eph-mixed-01", stoppedIds);
            Assert.Contains("sb-mixed-persist-01", deletedIds);

            // 6. Scenario D (Protected: Forensic Hold + Other Windows User): Clean card is disabled; Clone is forced!
            viewModel.Apps.WizardGoBackCommand.Execute(null);
            PumpUi(window);
            viewModel.Apps.WizardSelectedTemplate = viewModel.Apps.WizardTemplateOptions.Single(t => t.TemplateId == tplProtected.Id);
            viewModel.Apps.WizardGoNextCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.Apps.IsTemplateBlockingDialogOpen);
            Assert.Equal(TemplateBlockingKind.Protected, dlg.BlockingKind);
            Assert.False(dlg.CanSelectClean);
            Assert.True(dlg.IsCloneSelected);
            Assert.False(string.IsNullOrWhiteSpace(dlg.CleanDisabledTooltip));
            CaptureIfRequested(window, screenshotDir, "blocking_protected_zh_light.png");

            // 6b. Regression: releasing forensic hold live while the dialog stays open must notify IsDotGreen so the status dot reappears!
            TemplateBlockingSandboxItem forensicItem = dlg.BlockingSandboxes.Single(s => s.SandboxId == "eph-forensic-01");
            Assert.True(forensicItem.IsLockStatus);
            Assert.False(forensicItem.IsDotGreen);
            bool dotGreenNotified = false;
            forensicItem.PropertyChanged += (_, args) =>
            {
                if (string.Equals(args.PropertyName, nameof(TemplateBlockingSandboxItem.IsDotGreen), StringComparison.Ordinal))
                {
                    dotGreenNotified = true;
                }
            };

            int forensicIndex = running.FindIndex(r => r.SandboxId == "eph-forensic-01");
            running[forensicIndex] = running[forensicIndex] with { IsForensicHoldActive = false };
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            Assert.True(forensicItem.CanClear);
            Assert.False(forensicItem.IsLockStatus);
            Assert.True(forensicItem.IsDotGreen);
            Assert.True(dotGreenNotified);

            // 7. Regression: deleting all templates while blocking dialog is open closes dialog AND switches Step 1 cleanly to New Template tab!
            currentState = currentState with { Templates = [] };
            await viewModel.RefreshStateAsync();
            PumpUi(window);
            Assert.False(viewModel.Apps.IsTemplateBlockingDialogOpen);
            Assert.True(viewModel.Apps.WizardCreateNewTemplate);
        }
        finally
        {
            window.Close();
            TestFsHelpers.CleanupDirectory(_tempRoot);
        }
    }

    private AppShortcutService CreateIsolatedShortcutService()
    {
        return new AppShortcutService(
            shortcutsRootOverride: Path.Combine(_tempRoot, "shortcuts"),
            desktopDirectoryOverride: Path.Combine(_tempRoot, "Desktop"),
            programsDirectoryOverride: Path.Combine(_tempRoot, "Programs"),
            appExecutablePathOverride: Path.Combine(_tempRoot, "Sandvisor.App.exe"));
    }

    [AvaloniaFact]
    public async Task ManualInstallPausesTheTemplatesAppsAndOffersTheNewOnesAfterLocking()
    {
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        (SandvisorStateDocument state, _) = CreateAppsSeedState("zh-CN");
        string templateId = state.Templates[0].Id;
        string editorId = $"maint-{templateId}";
        state = state with { Sandboxes = [.. state.Sandboxes.Where(sandbox => sandbox.TemplateId != templateId)] };
        var backend = new RecordingBackendClient(state) { HasAdminAccess = true };
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail, appShortcutService: CreateIsolatedShortcutService());
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);
        AppsViewModel apps = viewModel.Apps;

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            viewModel.NavigateAppsCommand.Execute(null);
            PumpUi(window);
            AssignTestIcons(apps.AllApps);

            // 1. The store offers the manual way out, and the dialog says what happens to the picked apps and the running ones.
            apps.OpenAddAppWizardCommand.Execute(null);
            PumpUi(window);
            apps.WizardSelectedTemplate = apps.WizardTemplateOptions.Single(option => option.TemplateId == templateId);
            apps.WizardStore.ToggleCardCommand.Execute(apps.WizardStore.CuratedApps.First(static card => !card.IsInstalled));
            PumpUi(window);
            Button manualInstallButton = FindSingleDescendant<SoftwareStoreView>(window).FindControl<Button>("ManualInstallButton")!;
            Assert.True(manualInstallButton.IsVisible);
            CaptureIfRequested(window, screenshotDir, "manual_install_store_light.png");

            await apps.WizardStore.OpenDesktopCommand.ExecuteAsync(null);
            PumpUi(window);
            ManualInstallDialog dialog = FindSingleDescendant<ManualInstallDialog>(window);
            Assert.Equal("Daily Browsers", dialog.FindControl<TextBlock>("ManualTemplateNameText")!.Text);
            Assert.True(dialog.FindControl<Grid>("ManualSelectionNote")!.IsVisible);
            Assert.True(dialog.FindControl<Grid>("ManualAppsPausedNote")!.IsVisible);
            CaptureInBothThemes(window, screenshotDir, "manual_install_dialog");
            (window.Width, window.Height) = (820, 560);
            CaptureIfRequested(window, screenshotDir, "manual_install_dialog_compact_light.png", minWidth: 800, minHeight: 540);
            (window.Width, window.Height) = (1160, 700);

            // Escape goes back to the store with the selection intact.
            window.KeyPressQwerty(PhysicalKey.Escape, RawInputModifiers.None);
            PumpUi(window);
            Assert.False(apps.IsManualInstallDialogOpen);
            Assert.True(apps.IsAddAppWizardOpen);
            Assert.True(apps.WizardStore.HasSelection);

            // An app that was started from the desktop meanwhile uses the template, so the user is asked what to do first.
            await apps.WizardStore.OpenDesktopCommand.ExecuteAsync(null);
            SandboxProfile startedMeanwhile = CreateAppsSeedState("zh-CN").State.Sandboxes[0] with { Id = "sbx-meanwhile", TemplateId = templateId };
            backend.UpdateState(current => current with { Sandboxes = [.. current.Sandboxes, startedMeanwhile] });
            await viewModel.RefreshStateAsync();
            await apps.ConfirmManualInstallCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.True(apps.TemplateBlockingDialog.IsOpen);
            Assert.True(apps.IsAddAppWizardOpen);
            Assert.DoesNotContain(backend.SentRequests, static request => request.Command == IpcCommands.StartTemplateMaintenance);
            apps.TemplateBlockingDialog.CancelCommand.Execute(null);
            backend.UpdateState(current => current with { Sandboxes = [.. current.Sandboxes.Where(static sandbox => sandbox.Id != "sbx-meanwhile")] });
            await viewModel.RefreshStateAsync();

            // 2. While the desktop is open, the template has a tile and its apps stay visible but cannot start.
            await apps.WizardStore.OpenDesktopCommand.ExecuteAsync(null);
            await apps.ConfirmManualInstallCommand.ExecuteAsync(null);
            SetTemplate(backend, templateId, static template => template with { IsSealedReadOnly = false, NeedsSoftwareCheck = true });
            await viewModel.RefreshStateAsync();
            PumpUi(window);
            Assert.False(apps.HasAnyModalOpen);
            Assert.Contains(backend.SentRequests, request => request.Command == IpcCommands.StartTemplateMaintenance && request.TemplateId == templateId);
            TemplateStatusTileViewModel tile = Assert.Single(apps.TemplateTiles);
            Assert.Equal(TemplateStatusKind.Editing, tile.Kind);
            Assert.Same(tile, apps.GridItems[0]);
            AppLauncherTileViewModel chrome = apps.AllApps.Single(static app => app.DisplayName == "Google Chrome");
            Assert.Equal(AppUnavailableReason.TemplateBeingEdited, chrome.UnavailableReason);
            Assert.True(apps.AllApps.Single(static app => app.DisplayName == "Visual Studio Code").IsAvailable);
            CaptureInBothThemes(window, screenshotDir, "apps_template_editing");

            viewModel.Notifications.Clear();
            await apps.ClickAppCommand.ExecuteAsync(chrome);
            await apps.LaunchNewTemporaryInstanceCommand.ExecuteAsync(chrome);
            Assert.DoesNotContain(backend.SentRequests, static request => request.Command == IpcCommands.LaunchSandbox);
            Assert.Contains(viewModel.Notifications, static toast => toast.Title == "Google Chrome");

            await apps.ClickTemplateTileCommand.ExecuteAsync(tile);
            Assert.Equal(editorId, Assert.Single(rail.FocusCalls));

            // Without administrator rights the service names the template but hides its editor. Nothing changes on screen.
            RunningSandboxInfo[] withEditor = [.. backend.RunningSandboxes];
            backend.EditingTemplateIds = [templateId];
            backend.SetRunningSandboxes([.. withEditor.Where(static sandbox => !sandbox.IsTemplateMaintenance)]);
            viewModel.OpenTemplateSoftwareModal(templateId);
            await viewModel.RefreshStateAsync();
            PumpUi(window);
            Assert.True(viewModel.TemplateSoftwareModal.IsMaintenanceOpen);
            Assert.Equal(TemplateStatusKind.Editing, tile.Kind);
            viewModel.CloseTemplateSoftwareModal();
            backend.EditingTemplateIds = null;
            backend.SetRunningSandboxes(withEditor);
            await viewModel.RefreshStateAsync();

            // 3. Closing the desktop without locking turns the same tile into a reminder that can lock or continue.
            rail.EmitWindowCount(editorId, 0);
            PumpUi(window);
            Assert.Same(tile, Assert.Single(apps.TemplateTiles));
            Assert.Equal(TemplateStatusKind.NotLocked, tile.Kind);
            Assert.Equal(AppUnavailableReason.TemplateNotLocked, chrome.UnavailableReason);
            CaptureInBothThemes(window, screenshotDir, "apps_template_not_locked");
            await apps.ClickTemplateTileCommand.ExecuteAsync(tile);
            PumpUi(window);
            Assert.True(viewModel.HasActiveDialog);
            CaptureIfRequested(window, screenshotDir, "apps_template_not_locked_dialog_light.png");
            await viewModel.ActiveDialog!.ExecutePrimaryCommand.ExecuteAsync(null);
            Assert.Contains(backend.SentRequests, request => request.Command == IpcCommands.SealTemplate && request.TemplateId == templateId);

            // 4. The check after locking found two apps: one toast, one tile, and the old apps work again.
            viewModel.Notifications.Clear();
            backend.SetRunningSandboxes([]);
            SetTemplate(backend, templateId, static template => template with
            {
                IsSealedReadOnly = true,
                NeedsSoftwareCheck = null,
                SoftwareInventory =
                [
                    .. template.SoftwareInventory!,
                    new TemplateSoftwareEntry(
                        "WeChat",
                        Version: "4.0.1",
                        Publisher: "Tencent",
                        LaunchTarget: new GuestAppLaunchTarget(GuestAppLaunchKind.Executable, @"C:\Program Files\Tencent\WeChat\WeChat.exe"),
                        IsLaunchableGuiApp: true,
                        IsNewlyFound: true),
                    new TemplateSoftwareEntry(
                        "Driver Helper",
                        Publisher: "Contoso",
                        Source: TemplateSoftwareSource.Shortcut,
                        LaunchTarget: new GuestAppLaunchTarget(GuestAppLaunchKind.Executable, @"C:\Program Files\Contoso\helper.exe"),
                        IsNewlyFound: true),
                ],
            });
            await viewModel.RefreshStateAsync();
            await viewModel.RefreshStateAsync();
            PumpUi(window);
            Assert.Equal(TemplateStatusKind.NewApps, tile.Kind);
            Assert.Equal(2, tile.NewAppsCount);
            Assert.Single(viewModel.Notifications, toast => toast.Title == tile.Title);
            Assert.True(chrome.IsAvailable);
            Assert.DoesNotContain(apps.AllApps, static app => app.DisplayName == "WeChat");
            CaptureInBothThemes(window, screenshotDir, "apps_new_apps_found");

            // 5. Ticked apps go on the page, the others into the hidden list, and nothing is asked twice.
            await apps.ClickTemplateTileCommand.ExecuteAsync(tile);
            PumpUi(window);
            Assert.True(apps.NewApps.Single(static app => app.DisplayName == "WeChat").IsSelected);
            Assert.False(apps.NewApps.Single(static app => app.DisplayName == "Driver Helper").IsSelected);
            CaptureInBothThemes(window, screenshotDir, "new_apps_window");
            (window.Width, window.Height) = (820, 560);
            CaptureIfRequested(window, screenshotDir, "new_apps_window_compact_light.png", minWidth: 800, minHeight: 540);
            (window.Width, window.Height) = (1160, 700);
            apps.WizardCreateDesktopShortcut = false;
            apps.WizardCreateStartMenuShortcut = false;

            // Saving cannot be interrupted halfway, and late clicks do not change what is saved.
            var release = new TaskCompletionSource();
            backend.CustomHandler = async (request, cancellationToken) =>
            {
                if (request.Command == IpcCommands.UpsertSandboxApp)
                {
                    await release.Task.WaitAsync(cancellationToken);
                }

                return null;
            };
            Task saving = apps.ConfirmNewAppsCommand.ExecuteAsync(null);
            window.KeyPressQwerty(PhysicalKey.Escape, RawInputModifiers.None);
            apps.ToggleNewAppCommand.Execute(apps.NewApps.Single(static app => app.DisplayName == "Driver Helper"));
            Assert.True(apps.IsNewAppsModalOpen);
            release.SetResult();
            await saving;
            backend.CustomHandler = null;
            PumpUi(window);
            Assert.False(apps.IsNewAppsModalOpen);
            Assert.Empty(apps.TemplateTiles);
            Assert.Contains(apps.AllApps, static app => app.DisplayName == "WeChat");
            Assert.Contains(apps.HiddenApps, static app => app.DisplayName == "Driver Helper");

            // 6. A template whose check failed offers to check again.
            SetTemplate(backend, templateId, static template => template with { NeedsSoftwareCheck = true });
            await viewModel.RefreshStateAsync();
            PumpUi(window);
            tile = Assert.Single(apps.TemplateTiles);
            Assert.Equal(TemplateStatusKind.CheckFailed, tile.Kind);
            Assert.True(chrome.IsAvailable);
            CaptureInBothThemes(window, screenshotDir, "apps_check_failed");
            await apps.ClickTemplateTileCommand.ExecuteAsync(tile);
            Assert.Contains(
                backend.SentRequests,
                request => request.Command == IpcCommands.RefreshTemplateSoftwareInventory && request.TemplateId == templateId);

            // 7. Uninstalling Chrome happens on the Windows desktop, and a small window explains how.
            SetTemplate(backend, templateId, static template => template with { NeedsSoftwareCheck = null });
            await viewModel.RefreshStateAsync();
            apps.OpenAppSettingsCommand.Execute(chrome);
            apps.SettingsDesktopShortcut = true;
            await apps.SaveAppSettingsCommand.ExecuteAsync(null);
            string shortcutPath = viewModel.AppShortcuts.GetShortcutStatus(chrome.Id).DesktopShortcutPath!;
            Assert.True(File.Exists(shortcutPath));
            viewModel.OpenTemplateSoftwareModal(templateId, preferInventoryTab: true);
            PumpUi(window);
            TemplateSoftwareModalViewModel softwareModal = viewModel.TemplateSoftwareModal;

            // A portable app is not in the Windows list of installed apps, so its files have to be deleted.
            softwareModal.UninstallAppCommand.Execute(
                softwareModal.FilteredInventoryApps.Single(static app => app.DisplayName == "Driver Helper"));
            PumpUi(window);
            Assert.Equal("在打开的 Windows 桌面里，删除它的文件和快捷方式", viewModel.ActiveDialog!.Steps[0].Text);
            CaptureIfRequested(window, screenshotDir, "uninstall_dialog_portable_light.png");
            viewModel.ActiveDialog.ExecuteCancelCommand.Execute(null);
            PumpUi(window);
            softwareModal.UninstallAppCommand.Execute(
                softwareModal.FilteredInventoryApps.Single(static app => app.DisplayName == "Google Chrome"));
            PumpUi(window);
            Assert.Equal(2, viewModel.ActiveDialog!.Steps.Count);
            CaptureInBothThemes(window, screenshotDir, "uninstall_dialog");
            (window.Width, window.Height) = (820, 560);
            CaptureIfRequested(window, screenshotDir, "uninstall_dialog_compact_light.png", minWidth: 800, minHeight: 540);
            (window.Width, window.Height) = (1160, 700);
            backend.SentRequests.Clear();
            await viewModel.ActiveDialog.ExecutePrimaryCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.False(viewModel.IsTemplateSoftwareModalOpen);
            Assert.Contains(backend.SentRequests, request => request.Command == IpcCommands.StartTemplateMaintenance && request.TemplateId == templateId);
            Assert.DoesNotContain(backend.SentRequests, static request => request.Command == IpcCommands.StartTemplateSoftwareJob);

            // 8. Once the template is locked, its tile, open settings, and shortcut go away without a message.
            SetTemplate(backend, templateId, static template => template with { IsSealedReadOnly = false, NeedsSoftwareCheck = true });
            await viewModel.RefreshStateAsync();
            apps.OpenAppSettingsCommand.Execute(chrome);
            Assert.True(apps.IsAppSettingsModalOpen);
            viewModel.Notifications.Clear();
            backend.SetRunningSandboxes([]);
            SetTemplate(backend, templateId, static template => template with
            {
                SoftwareInventory = [.. template.SoftwareInventory!.Where(static entry => entry.WingetId != "Google.Chrome")],
            });
            backend.UpdateState(current => current with { Apps = [.. current.Apps!.Where(app => app.Id != chrome.Id)] });
            await viewModel.RefreshStateAsync();
            SetTemplate(backend, templateId, static template => template with { IsSealedReadOnly = true, NeedsSoftwareCheck = null });
            await viewModel.RefreshStateAsync();
            PumpUi(window);
            Assert.DoesNotContain(apps.AllApps, static app => app.DisplayName == "Google Chrome");
            Assert.False(apps.IsAppSettingsModalOpen);
            Assert.False(File.Exists(shortcutPath));
            Assert.Empty(viewModel.Notifications);
            CaptureIfRequested(window, screenshotDir, "apps_after_uninstall_light.png");

            // 9. A shortcut that was left behind while the window was closed goes away when it is used.
            shortcutPath = viewModel.AppShortcuts.ApplyShortcuts("app-gone", "Gone", null, createDesktopShortcut: true, createStartMenuShortcut: false)
                .DesktopShortcutPath!;
            backend.UpdateState(static current => current with { Settings = current.Settings with { } });
            await apps.HandleExternalAppLaunchAsync("app-gone");
            Assert.False(File.Exists(shortcutPath));
            Assert.Equal("快捷方式已移除", Assert.Single(viewModel.Notifications).Title);

            // If the list of shortcuts cannot be saved, the user gets an error and the app keeps running.
            _ = viewModel.AppShortcuts.ApplyShortcuts("app-gone", "Gone", null, createDesktopShortcut: true, createStartMenuShortcut: false);
            string manifestPath = AppShortcutManifestStore.GetManifestPath(Path.Combine(_tempRoot, "shortcuts"));
            File.SetAttributes(manifestPath, FileAttributes.ReadOnly);
            viewModel.Notifications.Clear();
            backend.UpdateState(static current => current with { Settings = current.Settings with { } });
            await apps.HandleExternalAppLaunchAsync("app-gone");
            File.SetAttributes(manifestPath, FileAttributes.Normal);
            Assert.NotEqual("快捷方式已移除", Assert.Single(viewModel.Notifications).Title);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        }
    }

    [AvaloniaFact]
    public async Task ManualInstallPreparesNewAndClonedTemplatesBeforeOpeningTheDesktop()
    {
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        (SandvisorStateDocument state, List<RunningSandboxInfo> running) = CreateAppsSeedState("zh-CN");
        string templateId = state.Templates[0].Id;
        var backend = new RecordingBackendClient(state, running) { HasAdminAccess = true };
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail, appShortcutService: CreateIsolatedShortcutService());
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);
        AppsViewModel apps = viewModel.Apps;
        var buildRunning = new BuildProgressInfo("op-manual", "Creating", 20, IsCompleted: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            viewModel.NavigateAppsCommand.Execute(null);
            PumpUi(window);
            AssignTestIcons(apps.AllApps);

            // 1. Canceling while the new template is being created stops the build and opens nothing.
            backend.TemplateBuildProgressSequence.Enqueue(buildRunning);
            backend.TemplateBuildProgressSequence.Enqueue(buildRunning);
            await OpenForNewTemplateAsync("微信模板");
            Task preparation = apps.ConfirmManualInstallCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.True(apps.IsManualPreparing);
            Assert.False(apps.IsAddAppWizardOpen);
            CaptureInBothThemes(window, screenshotDir, "manual_install_preparing");
            await apps.CancelManualInstallCommand.ExecuteAsync(null);
            await preparation;
            PumpUi(window);
            Assert.False(apps.IsManualInstallDialogOpen);
            Assert.Empty(apps.TemplateTiles);
            Assert.Contains(backend.SentRequests, static request => request.Command == IpcCommands.CancelTemplateBuild);
            Assert.DoesNotContain(backend.SentRequests, static request => request.Command == IpcCommands.StartTemplateMaintenance);

            // 2. In the background the Apps page shows the progress, and the desktop opens once the template is there.
            backend.TemplateBuildProgressSequence.Enqueue(buildRunning);
            backend.TemplateBuildProgressSequence.Enqueue(buildRunning);
            await OpenForNewTemplateAsync("微信模板");
            preparation = apps.ConfirmManualInstallCommand.ExecuteAsync(null);
            apps.CloseManualInstallDialogCommand.Execute(null);
            PumpUi(window);
            Assert.False(preparation.IsCompleted);
            TemplateStatusTileViewModel tile = Assert.Single(apps.TemplateTiles);
            Assert.Equal(TemplateStatusKind.Creating, tile.Kind);
            await apps.ClickTemplateTileCommand.ExecuteAsync(tile);
            Assert.True(apps.IsManualInstallDialogOpen);

            await preparation;
            PumpUi(window);
            SoftwareTemplateRecord created = backend.CurrentState.Templates.Single(static template => template.Name == "微信模板");
            Assert.Contains(backend.SentRequests, request => request.Command == IpcCommands.StartTemplateMaintenance && request.TemplateId == created.Id);
            Assert.False(apps.IsManualInstallDialogOpen);
            Assert.Equal(TemplateStatusKind.Editing, Assert.Single(apps.TemplateTiles).Kind);

            // 3. A template that a sandbox still uses is cloned first, and the clone is what gets edited.
            apps.OpenAddAppWizardCommand.Execute(null);
            PumpUi(window);
            apps.WizardSelectedTemplate = apps.WizardTemplateOptions.Single(option => option.TemplateId == templateId);
            await apps.WizardStore.OpenDesktopCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.True(apps.IsTemplateBlockingDialogOpen);
            apps.TemplateBlockingDialog.SelectCloneChoiceCommand.Execute(null);
            apps.TemplateBlockingDialog.CloneTemplateName = "浏览器副本";
            await apps.TemplateBlockingDialog.ConfirmCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.True(apps.IsManualInstallDialogOpen);
            Assert.Equal("浏览器副本", apps.ManualTemplateName);
            Assert.False(apps.ShowManualAppsPausedNote);
            await apps.ConfirmManualInstallCommand.ExecuteAsync(null);
            SoftwareTemplateRecord cloned = backend.CurrentState.Templates.Single(static template => template.Name == "浏览器副本");
            Assert.Contains(backend.SentRequests, request => request.Command == IpcCommands.StartTemplateMaintenance && request.TemplateId == cloned.Id);
            Assert.DoesNotContain(backend.SentRequests, request => request.Command == IpcCommands.StartTemplateMaintenance && request.TemplateId == templateId);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        }

        async Task OpenForNewTemplateAsync(string name)
        {
            apps.OpenAddAppWizardCommand.Execute(null);
            apps.SelectWizardTemplateNewCommand.Execute(null);
            apps.WizardNewTemplateName = name;
            await apps.WizardStore.OpenDesktopCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.True(apps.IsManualInstallDialogOpen);
        }
    }

    [AvaloniaFact]
    public async Task SoftwareJobShowsTheSameStageOnEveryPageUntilTheTemplateIsLocked()
    {
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        Application.Current!.RequestedThemeVariant = ThemeVariant.Light;
        (SandvisorStateDocument seed, _) = CreateAppsSeedState("zh-CN");
        SoftwareTemplateRecord template = seed.Templates[0] with
        {
            Name = "日常",
            IsSealedReadOnly = false,
            SoftwareInventory = [seed.Templates[0].SoftwareInventory![0]],
        };
        var backend = new RecordingBackendClient(
            seed with
            {
                Templates = [template],
                Sandboxes = [],
                Apps = [seed.Apps![0]],
                Settings = seed.Settings with { OnboardingCompleted = true },
            },
            []);
        var service = new FakeSoftwareJobService(backend);
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail, appShortcutService: CreateIsolatedShortcutService());
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);
        try
        {
            window.Show();
            const TemplateSoftwareJobItemStatus Installing = TemplateSoftwareJobItemStatus.Installing;
            const TemplateSoftwareJobItemStatus Queued = TemplateSoftwareJobItemStatus.Queued;
            const TemplateSoftwareJobItemStatus Done = TemplateSoftwareJobItemStatus.Succeeded;
            (TemplateSoftwareJobPhase Phase, TemplateSoftwareJobItemStatus First, TemplateSoftwareJobItemStatus Second, string Stage, string[] Tiles)[] stages =
            [
                (TemplateSoftwareJobPhase.RunningQueue, Installing, Queued, "正在安装软件 1/2", ["模板更新中", "正在安装…", "排队中…"]),
                (TemplateSoftwareJobPhase.RebootingGuest, Done, Queued, "正在重启模板…", ["模板更新中", "已安装", "排队中…"]),
                (TemplateSoftwareJobPhase.ScanningInventory, Done, Done, "正在扫描应用…", ["模板更新中", "已安装", "已安装"]),
                (TemplateSoftwareJobPhase.FinalizingTemplate, Done, Done, "正在锁定模板…", ["正在锁定模板…", "正在锁定模板…", "正在锁定模板…"]),
            ];
            foreach ((TemplateSoftwareJobPhase phase, TemplateSoftwareJobItemStatus first, TemplateSoftwareJobItemStatus second, string stage, string[] tiles) in stages)
            {
                service.Job = FakeSoftwareJobService.CreateJob(template, phase, first, second);
                await viewModel.RefreshStateAsync();
                if (!viewModel.IsTemplateSoftwareModalOpen)
                {
                    viewModel.OpenTemplateSoftwareModal(template.Id, preferInventoryTab: false);
                }

                PumpUi(window);
                Assert.Equal(stage, viewModel.StatusPopoverActiveTaskTitle);
                Assert.Equal(stage, Assert.Single(viewModel.Library.Templates).BusyStatusText);
                Assert.Equal(stage, viewModel.TemplateSoftwareModal.HeaderStatusText);
                Assert.Equal(stage, viewModel.HomeOutdatedOverlayTitle);
                Assert.Equal("查看进度", viewModel.HomeOutdatedOverlayActionText);
                Assert.Equal(tiles, viewModel.Apps.AllApps.Select(static app => app.IsInstalling ? app.InstallStatusText : app.UnavailableText));

                viewModel.CloseTemplateSoftwareModal();
                AssignTestIcons(viewModel.Apps.AllApps);
                viewModel.NavigateAppsCommand.Execute(null);
                PumpUi(window);
                CaptureInBothThemes(window, screenshotDir, $"job_apps_{phase}");
                viewModel.NavigateTemplatesCommand.Execute(null);
                PumpUi(window);
                CaptureInBothThemes(window, screenshotDir, $"job_templates_{phase}");
                viewModel.NavigateHomeCommand.Execute(null);
                PumpUi(window);
                CaptureInBothThemes(window, screenshotDir, $"job_home_{phase}");
            }

            // A click on any app of the template leads to the progress, also while it is being locked.
            await viewModel.Apps.ClickAppCommand.ExecuteAsync(viewModel.Apps.AllApps[0]);
            Assert.True(viewModel.IsTemplateSoftwareModalOpen);
            Assert.Equal(TemplateSoftwareModalMode.Queue, viewModel.TemplateSoftwareModal.Mode);
            viewModel.CloseTemplateSoftwareModal();

            // No window shows the job, so a notification does. An answer from before the end changes nothing anymore.
            TemplateSoftwareJobState running = service.Job!;
            service.Complete();
            await viewModel.RefreshStateAsync();
            NotificationToastItem toast = Assert.Single(viewModel.Notifications);
            Assert.Equal("安装完成", toast.Title);
            Assert.Equal("日常：2 个应用已可用，模板已锁定", toast.Body);
            service.Job = running;
            await viewModel.RefreshStateAsync();
            service.Complete();
            await viewModel.RefreshStateAsync();
            Assert.Single(viewModel.Notifications);
            Assert.All(viewModel.Apps.AllApps, static app => Assert.True(app is { IsInstalling: false, IsAvailable: true }));
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task AddAppWizardKeepsInstalledAppsAndRetriesTheFailedOneWithItsSettings()
    {
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        Application.Current!.RequestedThemeVariant = ThemeVariant.Light;
        (SandvisorStateDocument seed, _) = CreateAppsSeedState("zh-CN");
        SoftwareTemplateRecord template = seed.Templates[0] with { Name = "日常", SoftwareInventory = [] };
        var backend = new RecordingBackendClient(
            seed with
            {
                Templates = [template],
                Sandboxes = [],
                Apps = [],
                Settings = seed.Settings with { OnboardingCompleted = true },
            },
            []);
        var service = new FakeSoftwareJobService(backend);
        AppShortcutService shortcuts = CreateIsolatedShortcutService();
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail, appShortcutService: shortcuts);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);
        AppsViewModel apps = viewModel.Apps;
        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            viewModel.NavigateAppsCommand.Execute(null);

            // 1. One of two apps fails. The other one is added and the template is ready.
            Task install = StartInstall(2);
            Assert.True(Assert.Single(service.Starts).AutoSeal);
            string[] picked = [.. service.Starts[0].Operations.Select(static operation => operation.WingetId)];
            Assert.Equal("正在安装软件 1/2", apps.WizardProgressTitle);
            Assert.Equal("完成后自动锁定", apps.WizardProgressDetail);
            Assert.True(apps.CanStopWizardInstall);
            CaptureInBothThemes(window, screenshotDir, "wizard_installing");

            service.SetPhase(TemplateSoftwareJobPhase.FinalizingTemplate, TemplateSoftwareJobItemStatus.Succeeded, TemplateSoftwareJobItemStatus.Failed);
            await WaitUntilAsync(window, () => apps.WizardProgressTitle == "正在锁定模板…");
            Assert.Equal("锁定后即可使用", apps.WizardProgressDetail);
            Assert.False(apps.CanStopWizardInstall);
            CaptureInBothThemes(window, screenshotDir, "wizard_locking");

            service.Complete();
            await viewModel.RefreshStateAsync();
            Assert.DoesNotContain(apps.AllApps, static app => app.IsInstalling);
            await install;
            PumpUi(window);
            Assert.True(apps.ShowWizardResult);
            Assert.Equal("1 个应用已安装，1 个安装失败", apps.WizardResult.Title);
            Assert.Equal("模板已锁定，可以正常使用", apps.WizardResult.Detail);
            SoftwareQueueItemViewModel failed = Assert.Single(apps.WizardResult.Items, static item => item.IsFailed);
            Assert.Equal(picked[1], failed.WingetId);
            Assert.Equal(FakeSoftwareJobService.FailureDetail, failed.DetailText);
            Assert.Equal(picked[0], Assert.Single(backend.CurrentState.Apps!).WingetId);
            Assert.Empty(viewModel.Notifications);
            CaptureInBothThemes(window, screenshotDir, "wizard_partial_failure");

            // A retry that is refused changes nothing: the installed app can still be started from here.
            string launchLabel = apps.WizardLaunchNowLabel;
            Assert.True(apps.ShowWizardLaunchNowButton);
            service.StartError = "Busy";
            await apps.WizardResult.RetryCommand.ExecuteAsync(failed);
            Assert.Equal("Busy", viewModel.ActiveDialog?.Message);
            viewModel.ActiveDialog = null;
            service.StartError = null;
            service.Starts.RemoveAt(1);
            Assert.True(apps.ShowWizardResult);
            Assert.True(apps.ShowWizardLaunchNowButton);
            Assert.Equal(launchLabel, apps.WizardLaunchNowLabel);
            failed = Assert.Single(apps.WizardResult.Items, static item => item.IsFailed);

            // 2. The retry only installs the failed app, into the same template, and keeps what the user chose for it.
            Task retry = apps.WizardResult.RetryCommand.ExecuteAsync(failed);
            await WaitUntilAsync(window, () => service.Starts.Count == 2);
            Assert.Equal(template.Id, service.Starts[1].TemplateId);
            Assert.Equal(picked[1], Assert.Single(service.Starts[1].Operations).WingetId);
            Assert.Equal("正在安装软件 1/1", apps.WizardProgressTitle);
            service.Complete(TemplateSoftwareJobItemStatus.Succeeded);
            await retry;
            PumpUi(window);
            Assert.Equal("安装完成", apps.WizardResult.Title);
            Assert.Equal("2 个应用已可用，模板已锁定", apps.WizardResult.Detail);
            Assert.Equal(picked, apps.WizardResult.Items.Select(static item => item.WingetId));
            SandboxAppEntry retried = Assert.Single(backend.CurrentState.Apps!, app => app.WingetId == picked[1]);
            Assert.True(retried.EnableBehaviorMonitoring);
            Assert.Equal(NetworkIsolationMode.AirGapped, retried.Network!.Mode);
            Assert.True(shortcuts.GetShortcutStatus(retried.Id).HasDesktopShortcut);
            Assert.False(shortcuts.GetShortcutStatus(retried.Id).HasStartMenuShortcut);
            CaptureInBothThemes(window, screenshotDir, "wizard_retry_done");
            apps.CloseAddAppWizardCommand.Execute(null);

            // 3. In the background only a notification reports the failure. The next visit offers the retry once.
            install = StartInstall(1);
            apps.RunWizardInBackgroundCommand.Execute(null);
            viewModel.Notifications.Clear();
            service.Complete(TemplateSoftwareJobItemStatus.Failed);
            await install;
            NotificationToastItem toast = Assert.Single(viewModel.Notifications);
            Assert.Equal("安装失败", toast.Title);
            Assert.Contains(service.Starts[2].Operations[0].DisplayName, toast.Body, StringComparison.Ordinal);
            apps.OpenAddAppWizardCommand.Execute(null);
            Assert.True(apps.ShowWizardResult);
            apps.CloseAddAppWizardCommand.Execute(null);
            apps.OpenAddAppWizardCommand.Execute(null);
            Assert.Equal(1, apps.WizardStep);
            apps.CloseAddAppWizardCommand.Execute(null);

            // The notification leads to the software window. A retry there keeps the settings of the wizard as well.
            install = StartInstall(1);
            apps.RunWizardInBackgroundCommand.Execute(null);
            await viewModel.RefreshStateAsync();
            viewModel.JumpToActiveSidebarOperationCommand.Execute(null);
            Assert.True(apps.IsAddAppWizardOpen);
            Assert.Equal(3, apps.WizardStep);
            apps.RunWizardInBackgroundCommand.Execute(null);
            service.Complete(TemplateSoftwareJobItemStatus.Failed);
            await install;
            string retriedElsewhere = service.Starts[3].Operations[0].WingetId;
            Assert.DoesNotContain(backend.CurrentState.Apps!, app => app.WingetId == retriedElsewhere);
            service.Job = service.Job! with { OperationId = "swjob-window", IsRunning = true, IsCompleted = false };
            service.SetPhase(TemplateSoftwareJobPhase.RunningQueue, TemplateSoftwareJobItemStatus.Installing);
            await viewModel.RefreshStateAsync();
            service.Complete(TemplateSoftwareJobItemStatus.Succeeded);
            await viewModel.RefreshStateAsync();
            await WaitUntilAsync(window, () => backend.CurrentState.Apps!.Any(app => app.WingetId == retriedElsewhere));
            retried = Assert.Single(backend.CurrentState.Apps!, app => app.WingetId == retriedElsewhere);
            Assert.Equal(NetworkIsolationMode.AirGapped, retried.Network!.Mode);
            await WaitUntilAsync(window, () => shortcuts.GetShortcutStatus(retried.Id).HasDesktopShortcut);
            apps.OpenAddAppWizardCommand.Execute(null);
            Assert.Equal(1, apps.WizardStep);
            apps.CloseAddAppWizardCommand.Execute(null);

            // 4. Stopping keeps the app that is installed by then, and the wizard stays until the template is ready.
            viewModel.Notifications.Clear();
            install = StartInstall(2);
            string kept = service.Starts[4].Operations[0].WingetId;
            service.SetPhase(TemplateSoftwareJobPhase.RunningQueue, TemplateSoftwareJobItemStatus.Succeeded, TemplateSoftwareJobItemStatus.Queued);
            await apps.CancelAddAppWizardCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.Equal(TemplateSoftwareJobActions.CancelAll, Assert.Single(service.Changes).Action);
            Assert.True(apps.IsAddAppWizardOpen);
            Assert.False(apps.CanStopWizardInstall);
            Assert.Equal("正在停止…", apps.WizardProgressTitle);
            service.Complete();
            await install;
            PumpUi(window);
            Assert.Equal("安装已停止", apps.WizardResult.Title);
            Assert.Equal("已取消", Assert.Single(apps.WizardResult.Items, static item => item.IsCanceled).DetailText);
            Assert.Contains(backend.CurrentState.Apps!, app => app.WingetId == kept);
            await viewModel.RefreshStateAsync();
            Assert.Empty(viewModel.Notifications);
            CaptureInBothThemes(window, screenshotDir, "wizard_stopped");
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }

        Task StartInstall(int appCount)
        {
            apps.OpenAddAppWizardCommand.Execute(null);
            PumpUi(window);
            foreach (StoreAppCardViewModel card in apps.WizardStore.CuratedApps.Where(static card => !card.IsInstalled).Take(appCount).ToArray())
            {
                apps.WizardStore.ToggleCardCommand.Execute(card);
            }

            apps.WizardGoNextCommand.Execute(null);
            apps.SetWizardNetOfflineCommand.Execute(null);
            apps.WizardBehaviorMonitoring = true;
            apps.WizardCreateStartMenuShortcut = false;
            Task task = apps.StartWizardInstallCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.Equal(3, apps.WizardStep);
            return task;
        }
    }

    [AvaloniaFact]
    public async Task AddAppWizardKeepsItsInstallApartFromTheJobOfAnotherTemplate()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        (SandvisorStateDocument seed, _) = CreateAppsSeedState("zh-CN");
        SoftwareTemplateRecord other = seed.Templates[0] with { Name = "日常", SoftwareInventory = [] };
        var backend = new RecordingBackendClient(
            seed with
            {
                Templates = [other],
                Sandboxes = [],
                Apps = [],
                Settings = seed.Settings with { OnboardingCompleted = true },
            },
            []);
        var service = new FakeSoftwareJobService(backend) { IsTemplateBuildPaused = true };
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail, appShortcutService: CreateIsolatedShortcutService());
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);
        AppsViewModel apps = viewModel.Apps;
        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            viewModel.NavigateAppsCommand.Execute(null);

            // The wizard creates a template in the background while the Templates page installs into another one.
            OpenWizardWith("Google.Chrome");
            apps.WizardCreateNewTemplate = true;
            apps.WizardNewTemplateName = "工作";
            apps.WizardGoNextCommand.Execute(null);
            Task install = apps.StartWizardInstallCommand.ExecuteAsync(null);
            PumpUi(window);
            apps.RunWizardInBackgroundCommand.Execute(null);
            Assert.True(apps.IsWizardInstallInFlight);
            service.Job = FakeSoftwareJobService.CreateJob(
                other,
                TemplateSoftwareJobPhase.RunningQueue,
                TemplateSoftwareJobItemStatus.Installing,
                TemplateSoftwareJobItemStatus.Queued);
            await viewModel.RefreshStateAsync();

            // 1. The progress and the cancel button of an app lead to the install that the app belongs to.
            AppLauncherTileViewModel otherTile = Assert.Single(apps.AllApps, app => app.WingetId == "Mozilla.Firefox");
            apps.ViewInstallProgressForTileCommand.Execute(otherTile);
            Assert.False(apps.IsAddAppWizardOpen);
            Assert.True(viewModel.IsTemplateSoftwareModalOpen);
            viewModel.CloseTemplateSoftwareModal();

            // The top bar names the job of the other template, so it has to open that one too.
            Assert.Equal("正在安装软件 1/2", viewModel.StandbyStatusText);
            viewModel.JumpToActiveSidebarOperationCommand.Execute(null);
            Assert.False(apps.IsAddAppWizardOpen);
            Assert.True(viewModel.IsTemplateSoftwareModalOpen);
            Assert.Equal(other.Id, viewModel.TemplateSoftwareModal.CurrentTemplateId);
            viewModel.CloseTemplateSoftwareModal();
            viewModel.NavigateAppsCommand.Execute(null);

            // 2. Adding apps to the other job is refused, because the wizard would lose track of its own install.
            OpenWizardWith("VideoLAN.VLC");
            apps.WizardCreateNewTemplate = false;
            apps.WizardSelectedTemplate = Assert.Single(apps.WizardTemplateOptions, option => option.TemplateId == other.Id);
            apps.WizardGoNextCommand.Execute(null);
            await apps.StartWizardInstallCommand.ExecuteAsync(null);
            Assert.Empty(service.Changes);
            Assert.Contains("Google Chrome", viewModel.ActiveDialog?.Message, StringComparison.Ordinal);
            viewModel.ActiveDialog = null;
            apps.CloseAddAppWizardCommand.Execute(null);

            await apps.CancelInstallForTileCommand.ExecuteAsync(otherTile);
            Assert.Equal(other.Id, Assert.Single(service.Changes).TemplateId);
            Assert.True(apps.IsWizardInstallInFlight);

            // 3. The new template is ready, but its job is refused. Nothing pretends to be installing after that.
            service.Complete();
            await viewModel.RefreshStateAsync();
            Assert.Equal("Google.Chrome", Assert.Single(apps.AllApps, static app => app.IsInstalling).WingetId);
            service.StartError = "Declined";
            service.IsTemplateBuildPaused = false;
            await install;
            await viewModel.RefreshStateAsync();
            Assert.Single(service.Starts);
            Assert.NotEqual(other.Id, service.Starts[0].TemplateId);
            Assert.DoesNotContain(apps.AllApps, static app => app.IsInstalling);
            Assert.Contains(viewModel.Notifications, static toast => toast.Body == "Declined");
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }

        void OpenWizardWith(string wingetId)
        {
            apps.OpenAddAppWizardCommand.Execute(null);
            PumpUi(window);
            apps.WizardStore.ToggleCardCommand.Execute(Assert.Single(apps.WizardStore.CuratedApps, card => card.WingetId == wingetId));
        }
    }

    private static async Task WaitUntilAsync(Window window, Func<bool> condition)
    {
        DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(10);
        while (!condition())
        {
            Assert.True(DateTimeOffset.UtcNow < deadline, "The expected state did not appear in time.");
            await Task.Delay(20, TestContext.Current.CancellationToken);
            PumpUi(window);
        }
    }

    private static void SetTemplate(
        RecordingBackendClient backend,
        string templateId,
        Func<SoftwareTemplateRecord, SoftwareTemplateRecord> change)
    {
        backend.UpdateState(state => state with
        {
            Templates = [.. state.Templates.Select(template => template.Id == templateId ? change(template) : template)],
        });
    }

    private static void CaptureInBothThemes(Window window, string? screenshotDir, string name)
    {
        CaptureIfRequested(window, screenshotDir, $"{name}_light.png");
        Application.Current!.RequestedThemeVariant = ThemeVariant.Dark;
        CaptureIfRequested(window, screenshotDir, $"{name}_dark.png");
        Application.Current.RequestedThemeVariant = ThemeVariant.Light;
        PumpUi(window);
    }

    private static (SandvisorStateDocument State, List<RunningSandboxInfo> Running) CreateAppsSeedState(string uiLanguage)
    {
        SandvisorStateDocument baseState = CreateSeedState(uiLanguage);
        DateTimeOffset now = DateTimeOffset.UtcNow;

        SoftwareTemplateRecord cleanTpl = baseState.Templates[0] with
        {
            Name = "Daily Browsers",
            InstalledSoftware = ["Google Chrome", "Notepad++", "Windows Notepad"],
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
                    Category: "dev",
                    IconKey: "notepadpp",
                    LaunchTarget: new GuestAppLaunchTarget(GuestAppLaunchKind.Executable, @"C:\Program Files\Notepad++\notepad++.exe"),
                    IsLaunchableGuiApp: true),
                new TemplateSoftwareEntry(
                    DisplayName: "Windows Notepad",
                    Category: "builtin",
                    IsLaunchableGuiApp: false),
            ],
            SoftwareInventoryScannedAtUtc = now,
        };

        SoftwareTemplateRecord devTpl = baseState.Templates[1] with
        {
            Name = "Dev Toolchain",
            InstalledSoftware = ["Visual Studio Code", "7-Zip", "Git"],
            SoftwareInventory =
            [
                new TemplateSoftwareEntry(
                    DisplayName: "Visual Studio Code",
                    WingetId: "Microsoft.VisualStudioCode",
                    Category: "dev",
                    IconKey: "vscode",
                    LaunchTarget: new GuestAppLaunchTarget(GuestAppLaunchKind.Executable, @"C:\Users\admin\AppData\Local\Programs\Microsoft VS Code\Code.exe"),
                    IsLaunchableGuiApp: true),
                new TemplateSoftwareEntry(
                    DisplayName: "7-Zip",
                    WingetId: "7zip.7zip",
                    Category: "utilities",
                    IconKey: "7zip",
                    LaunchTarget: new GuestAppLaunchTarget(GuestAppLaunchKind.Executable, @"C:\Program Files\7-Zip\7zFM.exe"),
                    IsLaunchableGuiApp: true),
                new TemplateSoftwareEntry(
                    DisplayName: "Git",
                    WingetId: "Git.Git",
                    Category: "dev",
                    IsLaunchableGuiApp: false),
            ],
            SoftwareInventoryScannedAtUtc = now,
        };

        string chromeAppKey = GuestAppLaunchTargetValidator.ResolveCanonicalAppKey("Google.Chrome", "Google Chrome");
        string vscodeAppKey = GuestAppLaunchTargetValidator.ResolveCanonicalAppKey("Microsoft.VisualStudioCode", "Visual Studio Code");
        string chromeAppId = SandboxAppIdentity.BuildAutoAppId(cleanTpl.Id, chromeAppKey);
        string vscodeAppId = SandboxAppIdentity.BuildAutoAppId(devTpl.Id, vscodeAppKey);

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

        SandboxAppEntry vscodeEntry = new(
            Id: vscodeAppId,
            OwnerSid: string.Empty,
            DisplayName: "Visual Studio Code",
            TemplateId: devTpl.Id,
            AppKey: vscodeAppKey,
            WingetId: "Microsoft.VisualStudioCode",
            IconKey: "vscode",
            LaunchTarget: new GuestAppLaunchTarget(GuestAppLaunchKind.Executable, @"C:\Users\admin\AppData\Local\Programs\Microsoft VS Code\Code.exe"),
            LaunchMode: AppLaunchModePreference.Persistent,
            BoundPersistentSandboxId: DevSandboxId,
            ReclickMode: AppReclickPreference.Ask,
            Network: new NetworkProfileConfig(NetworkIsolationMode.StandardNat),
            EnableBehaviorMonitoring: false);

        SandvisorStateDocument state = baseState with
        {
            Templates = [cleanTpl, devTpl],
            Apps = [chromeEntry, vscodeEntry],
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
            Color.Parse("#EA4335"), // Chrome-like warm red/coral
            Color.Parse("#007ACC"), // VS Code blue
            Color.Parse("#6CA93E"), // Notepad++ green
            Color.Parse("#334155"), // 7-Zip slate
        ];

        int idx = 0;
        foreach (AppLauncherTileViewModel tile in tiles)
        {
            Color bg = palette[idx % palette.Length];
            tile.IconBitmap = CreateColoredIconBitmap(bg);
            idx++;
        }
    }

    private static RenderTargetBitmap CreateColoredIconBitmap(Color color)
    {
        var bmp = new RenderTargetBitmap(new PixelSize(96, 96), new Vector(96, 96));
        using DrawingContext ctx = bmp.CreateDrawingContext(clear: true);
        ctx.DrawRectangle(new SolidColorBrush(color), null, new RoundedRect(new Rect(6, 6, 84, 84), 20));
        ctx.DrawEllipse(
            new SolidColorBrush(Color.FromArgb(235, 255, 255, 255)),
            null,
            new Point(48, 48),
            20,
            20);
        ctx.DrawEllipse(
            new SolidColorBrush(color),
            null,
            new Point(48, 48),
            10,
            10);
        return bmp;
    }
}
