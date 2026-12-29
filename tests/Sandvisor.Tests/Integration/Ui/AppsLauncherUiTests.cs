using System.Buffers.Binary;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless.XUnit;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Styling;
using Sandvisor.App;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.App.ViewModels;
using Sandvisor.App.Views;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Shell;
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

            // 2. Open Add App Wizard -> verify Step 1 "Next" button, read-only clone notice, and Step 2 setup!
            viewModel.Apps.OpenAddAppWizardCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.Apps.IsAddAppWizardOpen);
            Assert.Equal(1, viewModel.Apps.WizardStep);
            AddAppWizardModalView wizardView = FindSingleDescendant<AddAppWizardModalView>(window);
            Button? nextButton = wizardView.FindControl<Button>("WizardNextButton");
            Assert.NotNull(nextButton);
            Assert.Equal("Next", nextButton!.Content?.ToString());
            Assert.False(nextButton.IsEnabled);

            // Select an uninstalled app from the embedded store on a template with dependent persistent sandboxes -> triggers clone hint!
            AddAppStoreCardViewModel? cardToPick = viewModel.Apps.WizardStoreCards.FirstOrDefault(c => !c.IsAlreadyInstalled)
                ?? (viewModel.Apps.WizardStoreCards.Count > 0 ? viewModel.Apps.WizardStoreCards[0] : null);
            Assert.NotNull(cardToPick);
            viewModel.Apps.ToggleWizardStoreCardCommand.Execute(cardToPick);
            PumpUi(window);

            Assert.True(viewModel.Apps.CanWizardAdvanceFromStep1);
            Assert.True(nextButton.IsEnabled);
            Assert.True(viewModel.Apps.ShowWizardReadOnlyCloneHint);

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

            // Advance to Step 2 -> verify Monitoring defaults OFF, Shortcuts default ON!
            viewModel.Apps.WizardGoNextCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(2, viewModel.Apps.WizardStep);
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
                            0,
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
                        TemplateSoftwareJobItemStatus.Downloading,
                        PercentComplete: 45,
                        IconKey: "google.chrome"),
                    new TemplateSoftwareJobItemState(
                        "Microsoft.VisualStudioCode",
                        "Visual Studio Code",
                        TemplateSoftwareOperationKind.Install,
                        TemplateSoftwareJobItemStatus.Queued,
                        PercentComplete: 0,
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
            Assert.Equal("正在下载 45%", viewModel.Apps.VisibleApps[0].InstallStatusText);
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
            Assert.Equal("Downloading 45%", viewModel.Apps.VisibleApps[0].InstallStatusText);
            Assert.Equal("Queued…", viewModel.Apps.VisibleApps[1].InstallStatusText);
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);

            // 4. Clicking "+ 添加应用" during an active install ALWAYS opens fresh Step 1 with pre-seal template appendable!
            viewModel.Apps.OpenAddAppWizardCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.Apps.IsAddAppWizardOpen);
            Assert.Equal(1, viewModel.Apps.WizardStep);
            AddAppWizardModalView wizardView = FindSingleDescendant<AddAppWizardModalView>(window);
            ListBox? virtualList = wizardView.FindControl<ListBox>("WizardStoreCardsControl");
            Assert.NotNull(virtualList);
            Assert.NotEmpty(viewModel.Apps.WizardStoreRows);

            WizardTemplateOption? appendableOption = viewModel.Apps.WizardTemplateOptions.FirstOrDefault(
                t => string.Equals(t.TemplateId, cleanTpl.Id, StringComparison.OrdinalIgnoreCase));
            Assert.NotNull(appendableOption);
            Assert.True(appendableOption!.IsInstallingAppendable);
            Assert.Contains("安装中", appendableOption.DisplayLabel, StringComparison.Ordinal);

            // Virtualized in-place toggle check: switching Existing <-> New template must NOT rebuild WizardStoreRows or cards!
            WizardStorePairRow firstRowRef = viewModel.Apps.WizardStoreRows[0];
            AddAppStoreCardViewModel firstCardRef = viewModel.Apps.WizardStoreCards[0];
            viewModel.Apps.SelectWizardTemplateNewCommand.Execute(null);
            PumpUi(window);
            Assert.True(ReferenceEquals(firstRowRef, viewModel.Apps.WizardStoreRows[0]));
            Assert.True(ReferenceEquals(firstCardRef, viewModel.Apps.WizardStoreCards[0]));

            viewModel.Apps.SelectWizardTemplateExistingCommand.Execute(null);
            viewModel.Apps.WizardSelectedTemplate = appendableOption;
            PumpUi(window);
            Assert.True(ReferenceEquals(firstRowRef, viewModel.Apps.WizardStoreRows[0]));
            Assert.True(ReferenceEquals(firstCardRef, viewModel.Apps.WizardStoreCards[0]));

            // Chrome is tagged Queued in active job; pick another app to trigger the Append-to-active notice!
            AddAppStoreCardViewModel? chromeCard = viewModel.Apps.WizardStoreCards.FirstOrDefault(
                c => string.Equals(c.WingetId, "Google.Chrome", StringComparison.OrdinalIgnoreCase));
            if (chromeCard is not null)
            {
                Assert.True(chromeCard.IsQueuedInActiveJob);
                Assert.True(chromeCard.ShowStatusTag);
            }

            AddAppStoreCardViewModel extraCard = viewModel.Apps.WizardStoreCards.First(
                c => !c.IsAlreadyInstalled && !c.IsQueuedInActiveJob);
            viewModel.Apps.ToggleWizardStoreCardCommand.Execute(extraCard);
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

            // 5. Once template enters RebootingGuest / ScanningInventory / FinalizingTemplate — OR has AutoSeal == false —
            //    EXCLUDE it from appendable dropdown!
            foreach (TemplateSoftwareJobPhase lockedPhase in new[]
            {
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
            AddAppStoreCardViewModel pickedForRace = viewModel.Apps.WizardStoreCards.First(
                c => !c.IsAlreadyInstalled && !c.IsQueuedInActiveJob);
            viewModel.Apps.ToggleWizardStoreCardCommand.Execute(pickedForRace);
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
                            o.WingetId, o.DisplayName, o.Kind, TemplateSoftwareJobItemStatus.Installing, 20, IconKey: o.IconKey)).ToList(),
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
            AddAppStoreCardViewModel firstCard = viewModel.Apps.WizardStoreCards[0];
            AddAppStoreCardViewModel secondCard = viewModel.Apps.WizardStoreCards[1];
            viewModel.Apps.ToggleWizardStoreCardCommand.Execute(firstCard);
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
            viewModel.Apps.ToggleWizardStoreCardCommand.Execute(secondCard);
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

    private AppShortcutService CreateIsolatedShortcutService()
    {
        return new AppShortcutService(
            shortcutsRootOverride: Path.Combine(_tempRoot, "shortcuts"),
            desktopDirectoryOverride: Path.Combine(_tempRoot, "Desktop"),
            programsDirectoryOverride: Path.Combine(_tempRoot, "Programs"),
            appExecutablePathOverride: Path.Combine(_tempRoot, "Sandvisor.App.exe"));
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
        string chromeAppId = AppsViewModel.BuildAutoAppId(cleanTpl.Id, chromeAppKey);
        string vscodeAppId = AppsViewModel.BuildAutoAppId(devTpl.Id, vscodeAppKey);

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
