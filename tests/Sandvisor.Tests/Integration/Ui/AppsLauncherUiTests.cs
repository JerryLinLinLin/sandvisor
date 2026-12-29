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

            // Verify reactive NeedsLightBackdrop notification toggles ShowLightIconPlate cleanly.
            chromeTile.NeedsLightBackdrop = true;
            Assert.True(chromeTile.ShowLightIconPlate);
            Assert.False(chromeTile.ShowBareIconBitmap);
            chromeTile.NeedsLightBackdrop = false;
            Assert.False(chromeTile.ShowLightIconPlate);
            Assert.True(chromeTile.ShowBareIconBitmap);

            // Verify compact 820x560 viewport does NOT overflow/clip "+ Add app" in en-US or ja-JP!
            window.Width = 820;
            window.Height = 560;
            PumpUi(window);
            Button? addBtn = appsView.FindControl<Button>("AppsAddButton");
            Assert.NotNull(addBtn);
            Point? addBtnTopRightEn = addBtn!.TranslatePoint(new Point(addBtn.Bounds.Width, 0), appsView);
            Assert.NotNull(addBtnTopRightEn);
            Assert.True(
                addBtnTopRightEn!.Value.X <= appsView.Bounds.Width + 1.0,
                $"en-US AppsAddButton right edge ({addBtnTopRightEn.Value.X:F1}) clipped past AppsView width ({appsView.Bounds.Width:F1}).");

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.JapaneseLanguageCode);
            PumpUi(window);
            Point? addBtnTopRightJa = addBtn.TranslatePoint(new Point(addBtn.Bounds.Width, 0), appsView);
            Assert.NotNull(addBtnTopRightJa);
            Assert.True(
                addBtnTopRightJa!.Value.X <= appsView.Bounds.Width + 1.0,
                $"ja-JP AppsAddButton right edge ({addBtnTopRightJa.Value.X:F1}) clipped past AppsView width ({appsView.Bounds.Width:F1}).");
            CaptureIfRequested(window, screenshotDir, "apps_grid_compact_820x560_ja.png", minWidth: 800, minHeight: 540);

            // Test zh-CN localization parity for sidebar groups & Apps page.
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);
            Assert.Equal("工作区", Loc.Instance.NavGroupWorkspace);
            Assert.Equal("环境", Loc.Instance.NavGroupEnvironment);
            Assert.Equal("记录", Loc.Instance.NavGroupRecords);
            Assert.Equal("下一步", Loc.Instance.AppsWizardNext);
            Assert.DoesNotContain("与", Loc.Instance.NavGroupWorkspace, StringComparison.Ordinal);
            Assert.DoesNotContain("与", Loc.Instance.NavGroupEnvironment, StringComparison.Ordinal);
            Assert.DoesNotContain("与", Loc.Instance.NavGroupRecords, StringComparison.Ordinal);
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
                ?? viewModel.Apps.WizardStoreCards.FirstOrDefault();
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

        string chromeAppId = AppsViewModel.BuildAutoAppId(cleanTpl.Id, "google.chrome");
        string vscodeAppId = AppsViewModel.BuildAutoAppId(devTpl.Id, "microsoft.visualstudiocode");

        SandboxAppEntry chromeEntry = new(
            Id: chromeAppId,
            OwnerSid: string.Empty,
            DisplayName: "Google Chrome",
            TemplateId: cleanTpl.Id,
            AppKey: "google.chrome",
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
            AppKey: "microsoft.visualstudiocode",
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
