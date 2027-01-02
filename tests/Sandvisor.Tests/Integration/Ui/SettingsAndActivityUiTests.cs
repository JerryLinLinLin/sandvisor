using System.Collections.Frozen;
using System.Globalization;
using System.IO.Compression;
using System.IO.Pipes;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Headless;
using Avalonia.Headless.XUnit;
using Avalonia.Input;
using Avalonia.Input.Raw;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Microsoft.Data.Sqlite;
using Microsoft.Win32;
using Sandvisor.App;
using Sandvisor.App.Controls;
using Sandvisor.App.Localization;
using Sandvisor.App.Rail;
using Sandvisor.App.Services;
using Sandvisor.App.Tray;
using Sandvisor.App.ViewModels;
using Sandvisor.App.Views;
using Sandvisor.Service.Ipc;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Software;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Skills;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Updates;
using Sandvisor.GuestAgent.Services;
using Sandvisor.Tests.Helpers;
using Sandvisor.UI.Controls;
using Xunit;

using Sandvisor.Tests.Helpers.Ui;

namespace Sandvisor.Tests.Integration.Ui;

[Trait("Category", "Ui")]
public sealed class SettingsAndActivityUiTests : AvaloniaUiTestBase
{
    [AvaloniaFact]
    public async Task SettingsAboutLicensesButtonOpensAndClosesEmbeddedNoticesModal()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        var backend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.EnglishLanguageCode));
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);

            SettingsView settingsView = FindSingleDescendant<SettingsView>(window);
            Button? viewLicensesBtn = settingsView.FindControl<Button>("ViewLicensesButton");
            Assert.NotNull(viewLicensesBtn);
            Assert.True(viewLicensesBtn.IsEffectivelyVisible);
            Assert.NotNull(viewLicensesBtn.Command);

            Border? licensesBackdrop = window.FindControl<Border>("LicensesBackdrop");
            Assert.NotNull(licensesBackdrop);
            Assert.False(viewModel.IsLicensesDialogOpen);
            Assert.False(licensesBackdrop.IsEffectivelyVisible);

            viewLicensesBtn.Command.Execute(viewLicensesBtn.CommandParameter);
            PumpUi(window);

            Assert.True(viewModel.IsLicensesDialogOpen);
            Assert.True(licensesBackdrop.IsEffectivelyVisible);

            SelectableTextBlock noticesBlock = FindSingleDescendant<SelectableTextBlock>(licensesBackdrop);
            Assert.Equal("ThirdPartyLicensesTextBlock", noticesBlock.Name);
            Assert.True(noticesBlock.IsEffectivelyVisible);

            string notices = noticesBlock.Text ?? string.Empty;
            Assert.NotEqual(Loc.Instance.SettingsLicensesUnavailable, notices);
            Assert.Contains("WinFsp", notices, StringComparison.Ordinal);
            Assert.Contains("Wintun", notices, StringComparison.Ordinal);
            Assert.Contains("HevSocks5Tunnel", notices, StringComparison.Ordinal);
            Assert.Contains("lwIP", notices, StringComparison.Ordinal);
            Assert.Contains("Avalonia", notices, StringComparison.Ordinal);

            window.KeyPressQwerty(PhysicalKey.Escape, RawInputModifiers.None);
            PumpUi(window);

            Assert.False(viewModel.IsLicensesDialogOpen);
            Assert.False(licensesBackdrop.IsEffectivelyVisible);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task SettingsExplorerContextMenuToggleReflectsAvailabilityPersistsModernSettingAndRevertsOnFailure()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        // 1. Unsigned local build: toggle is disabled with clear tooltip & subtitle across all 4 locales.
        var unsignedBackend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.EnglishLanguageCode));
        using var unsignedRail = new RecordingRailSessionController();
        var unsignedService = new FakeModernContextMenuService(canRegister: false, installed: false);
        using var unsignedVm = new MainViewModel(unsignedBackend, unsignedRail, contextMenuService: unsignedService);
        var unsignedWindow = new MainWindow(unsignedVm, ownsViewModel: false, enableBackgroundPolling: false);
        unsignedWindow.Show();
        try
        {
            await unsignedVm.RefreshStateAsync();
            await unsignedVm.WaitForStartupContextMenuCheckAsync();
            unsignedVm.NavigateSettingsCommand.Execute(null);
            PumpUi(unsignedWindow);

            SettingsView settingsView = FindSingleDescendant<SettingsView>(unsignedWindow);
            Border explorerRow = Assert.IsType<Border>(settingsView.FindControl<Border>("ExplorerContextMenuSettingsRow"));
            ToggleButton? toggle = settingsView.FindControl<ToggleButton>("ExplorerContextMenuToggle");
            InfoTip? infoTip = settingsView.FindControl<InfoTip>("ExplorerContextMenuInfoTip");

            Assert.NotNull(toggle);
            Assert.NotNull(infoTip);
            Assert.Null(settingsView.FindControl<TextBlock>("ExplorerContextMenuSubtitle"));
            Assert.DoesNotContain(
                explorerRow.GetVisualDescendants().OfType<TextBlock>(),
                static tb => tb.Classes.Contains("PropSub"));
            Assert.False(unsignedVm.Settings.IsContextMenuAvailable);
            Assert.False(unsignedVm.Settings.IsContextMenuInstalled);
            Assert.False(toggle.IsEnabled);
            Assert.Equal(false, toggle.IsChecked);
            Assert.True(ToolTip.GetShowOnDisabled(toggle));
            Assert.Equal("Requires a signed release build", ToolTip.GetTip(toggle));
            Assert.Equal(Loc.Instance.TipSettingsContextMenu, infoTip.Tip);
            Assert.Single(
                settingsView.GetVisualDescendants().OfType<TextBlock>(),
                static tb => string.Equals(tb.Text, "Explorer context menu", StringComparison.Ordinal));
            Assert.Equal(1, unsignedService.LegacyCleanupCallCount);
            Assert.Equal(0, unsignedService.InstallCallCount);

            (string Code, string ExpectedTitle, string ExpectedUnavailable)[] expectedLocales =
            [
                (SandvisorLocalizer.EnglishLanguageCode, "Explorer context menu", "Requires a signed release build"),
                (SandvisorLocalizer.SimplifiedChineseLanguageCode, "资源管理器右键菜单", "仅正式签名版支持注册 Win11 右键菜单"),
                (SandvisorLocalizer.TraditionalChineseLanguageCode, "檔案總管右鍵選單", "僅正式簽名版支援註冊 Win11 右鍵選單"),
                (SandvisorLocalizer.JapaneseLanguageCode, "エクスプローラーの右クリックメニュー", "署名済みリリースビルドでのみ利用できます"),
            ];

            foreach ((string code, string expectedTitle, string expectedUnavailable) in expectedLocales)
            {
                SandvisorLocalizer.SetLanguage(code);
                PumpUi(unsignedWindow);

                Assert.Equal(expectedTitle, Loc.Instance.SettingsExplorerMenuLabel);
                Assert.Equal(Loc.Instance.TipSettingsContextMenu, infoTip.Tip);
                Assert.Equal(expectedUnavailable, ToolTip.GetTip(toggle));
                Assert.DoesNotContain('·', Loc.Instance.SettingsExplorerMenuLabel);
                Assert.DoesNotContain('·', infoTip.Tip ?? string.Empty);
                Assert.DoesNotContain("Classic", Loc.Instance.SettingsExplorerMenuLabel, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("旧版", Loc.Instance.SettingsExplorerMenuLabel, StringComparison.Ordinal);
            }
        }
        finally
        {
            unsignedWindow.AllowExit = true;
            unsignedWindow.Close();
        }

        // 2. Signed release build: toggle runs Install/Uninstall off UI thread, persists ModernContextMenuInstalled,
        //    and reverts cleanly with error dialog on failure.
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        SandvisorStateDocument signedSeed = CreateSeedState(SandvisorLocalizer.EnglishLanguageCode);
        var signedBackend = new RecordingBackendClient(signedSeed with
        {
            Settings = signedSeed.Settings with { ModernContextMenuInstalled = false },
        });
        using var signedRail = new RecordingRailSessionController();
        var signedService = new FakeModernContextMenuService(canRegister: true, installed: false);
        using var signedVm = new MainViewModel(signedBackend, signedRail, contextMenuService: signedService);
        var signedWindow = new MainWindow(signedVm, ownsViewModel: false, enableBackgroundPolling: false);
        signedWindow.Show();
        try
        {
            await signedVm.RefreshStateAsync();
            await signedVm.WaitForStartupContextMenuCheckAsync();
            signedVm.NavigateSettingsCommand.Execute(null);
            PumpUi(signedWindow);

            SettingsView settingsView = FindSingleDescendant<SettingsView>(signedWindow);
            Border explorerRow = Assert.IsType<Border>(settingsView.FindControl<Border>("ExplorerContextMenuSettingsRow"));
            ToggleButton toggle = Assert.IsType<ToggleButton>(settingsView.FindControl<ToggleButton>("ExplorerContextMenuToggle"));
            InfoTip infoTip = Assert.IsType<InfoTip>(settingsView.FindControl<InfoTip>("ExplorerContextMenuInfoTip"));

            Assert.True(signedVm.Settings.IsContextMenuAvailable);
            Assert.True(toggle.IsEnabled);
            Assert.Equal(false, toggle.IsChecked);
            Assert.Null(ToolTip.GetTip(toggle));
            Assert.Equal(Loc.Instance.TipSettingsContextMenu, infoTip.Tip);
            Assert.DoesNotContain(
                explorerRow.GetVisualDescendants().OfType<TextBlock>(),
                static tb => tb.Classes.Contains("PropSub"));

            int uiThreadId = Environment.CurrentManagedThreadId;

            // Enable via the bound ToggleButton: left-hand label and InfoTip remain state-invariant.
            toggle.IsChecked = true;
            PumpUi(signedWindow);
            await signedVm.Settings.WaitForPendingSaveAsync();
            PumpUi(signedWindow);

            Assert.Equal(1, signedService.InstallCallCount);
            Assert.Equal(AppContext.BaseDirectory, signedService.LastInstallDirectory);
            Assert.NotEqual(uiThreadId, signedService.LastInstallThreadId);
            Assert.True(signedVm.Settings.IsContextMenuInstalled);
            Assert.Equal(true, toggle.IsChecked);
            Assert.True(toggle.IsEnabled);
            Assert.Equal(Loc.Instance.TipSettingsContextMenu, infoTip.Tip);
            Assert.Contains(
                signedVm.Notifications,
                n => string.Equals(n.Body, Loc.Instance.SettingsContextMenuEnabledStatus, StringComparison.Ordinal));
            SandvisorGlobalSettings persistedAfterEnable = signedBackend.SentRequests
                .Last(static r => r.Command == IpcCommands.UpdateSettings)
                .Settings!;
            Assert.True(persistedAfterEnable.ModernContextMenuInstalled);

            // Uninstall failure reverts toggle, shows clear error dialog, and does not persist false.
            int updateCountBeforeFailure = signedBackend.SentRequests.Count(static r => r.Command == IpcCommands.UpdateSettings);
            signedService.NextUninstallResult = new ContextMenuOperationResult(Success: false, ErrorMessage: "Package busy");
            toggle.IsChecked = false;
            PumpUi(signedWindow);
            await signedVm.Settings.WaitForPendingContextMenuOperationAsync();
            PumpUi(signedWindow);

            Assert.Equal(1, signedService.UninstallCallCount);
            Assert.Equal(false, signedService.LastUninstallAllUsers);
            Assert.NotEqual(uiThreadId, signedService.LastUninstallThreadId);
            Assert.True(signedVm.Settings.IsContextMenuInstalled);
            Assert.Equal(true, toggle.IsChecked);
            Assert.True(signedVm.HasActiveDialog);
            Assert.Equal("Package busy", signedVm.ActiveDialog?.Message);
            Assert.Equal(
                updateCountBeforeFailure,
                signedBackend.SentRequests.Count(static r => r.Command == IpcCommands.UpdateSettings));

            signedVm.ActiveDialog!.ExecutePrimaryCommand.Execute(null);
            PumpUi(signedWindow);
            Assert.False(signedVm.HasActiveDialog);

            // Successful disable persists ModernContextMenuInstalled = false while left copy stays invariant.
            signedService.NextUninstallResult = new ContextMenuOperationResult(Success: true);
            toggle.IsChecked = false;
            PumpUi(signedWindow);
            await signedVm.Settings.WaitForPendingSaveAsync();
            PumpUi(signedWindow);

            Assert.Equal(2, signedService.UninstallCallCount);
            Assert.Equal(false, signedService.LastUninstallAllUsers);
            Assert.False(signedVm.Settings.IsContextMenuInstalled);
            Assert.Equal(false, toggle.IsChecked);
            Assert.Equal(Loc.Instance.TipSettingsContextMenu, infoTip.Tip);
            SandvisorGlobalSettings persistedAfterDisable = signedBackend.SentRequests
                .Last(static r => r.Command == IpcCommands.UpdateSettings)
                .Settings!;
            Assert.False(persistedAfterDisable.ModernContextMenuInstalled);
        }
        finally
        {
            signedWindow.AllowExit = true;
            signedWindow.Close();
        }
    }

    [AvaloniaFact]
    public async Task StartupContextMenuSelfCheckRegistersForCurrentUserWhenEnabledAndSkipsWhenDisabledOrUnsigned()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        // 1. Signed build + ModernContextMenuInstalled == true + not yet installed -> auto-registers once & refreshes Settings.
        SandvisorStateDocument seed = CreateSeedState(SandvisorLocalizer.EnglishLanguageCode);
        SandvisorStateDocument enabledState = seed with
        {
            Settings = seed.Settings with { ModernContextMenuInstalled = true },
        };
        var autoBackend = new RecordingBackendClient(enabledState);
        using var autoRail = new RecordingRailSessionController();
        var autoService = new FakeModernContextMenuService(canRegister: true, installed: false);
        using var autoVm = new MainViewModel(autoBackend, autoRail, contextMenuService: autoService);

        Assert.True(autoVm.Settings.IsContextMenuAvailable);
        Assert.False(autoVm.Settings.IsContextMenuInstalled);

        await autoVm.RefreshStateAsync();
        await autoVm.WaitForStartupContextMenuCheckAsync();

        Assert.Equal(1, autoService.LegacyCleanupCallCount);
        Assert.Equal(1, autoService.InstallCallCount);
        Assert.Equal(AppContext.BaseDirectory, autoService.LastInstallDirectory);
        Assert.True(autoVm.Settings.IsContextMenuInstalled);
        Assert.Null(autoVm.Settings.ContextMenuDisabledTooltip);

        // Subsequent poll ticks must NOT re-run the once-per-launch self-check.
        await autoVm.RefreshStateAsync();
        await autoVm.WaitForStartupContextMenuCheckAsync();
        Assert.Equal(1, autoService.LegacyCleanupCallCount);
        Assert.Equal(1, autoService.InstallCallCount);

        // 2. Signed build + ModernContextMenuInstalled == false -> cleans legacy keys only, does NOT auto-install.
        SandvisorStateDocument disabledState = seed with
        {
            Settings = seed.Settings with { ModernContextMenuInstalled = false },
        };
        var optOutBackend = new RecordingBackendClient(disabledState);
        using var optOutRail = new RecordingRailSessionController();
        var optOutService = new FakeModernContextMenuService(canRegister: true, installed: false);
        using var optOutVm = new MainViewModel(optOutBackend, optOutRail, contextMenuService: optOutService);

        await optOutVm.RefreshStateAsync();
        await optOutVm.WaitForStartupContextMenuCheckAsync();

        Assert.Equal(1, optOutService.LegacyCleanupCallCount);
        Assert.Equal(0, optOutService.InstallCallCount);
        Assert.False(optOutVm.Settings.IsContextMenuInstalled);

        // 3. Unsigned local build + ModernContextMenuInstalled == true -> cleans legacy keys only, skips Install cleanly.
        var unsignedBackend = new RecordingBackendClient(enabledState);
        using var unsignedRail = new RecordingRailSessionController();
        var unsignedService = new FakeModernContextMenuService(canRegister: false, installed: false);
        using var unsignedVm = new MainViewModel(unsignedBackend, unsignedRail, contextMenuService: unsignedService);

        await unsignedVm.RefreshStateAsync();
        await unsignedVm.WaitForStartupContextMenuCheckAsync();

        Assert.Equal(1, unsignedService.LegacyCleanupCallCount);
        Assert.Equal(0, unsignedService.InstallCallCount);
        Assert.False(unsignedVm.Settings.IsContextMenuAvailable);
        Assert.False(unsignedVm.Settings.IsContextMenuInstalled);

        // 4. WaitForPendingSaveAsync() on the UI thread completes cleanly without deadlocking while
        //    RunStartupContextMenuSelfCheckAsync is actively executing Install off the UI thread.
        using var installEntered = new ManualResetEventSlim(initialState: false);
        using var releaseInstall = new ManualResetEventSlim(initialState: false);
        var concurrentBackend = new RecordingBackendClient(enabledState);
        using var concurrentRail = new RecordingRailSessionController();
        var concurrentService = new FakeModernContextMenuService(canRegister: true, installed: false)
        {
            OnInstallEntered = () =>
            {
                installEntered.Set();
                _ = releaseInstall.Wait(TimeSpan.FromSeconds(5));
            },
        };
        using var concurrentVm = new MainViewModel(concurrentBackend, concurrentRail, contextMenuService: concurrentService);
        var concurrentWindow = new MainWindow(concurrentVm, ownsViewModel: false, enableBackgroundPolling: false);
        concurrentWindow.Show();
        try
        {
            await concurrentVm.RefreshStateAsync();
            Assert.True(installEntered.Wait(TimeSpan.FromSeconds(5)), "Expected startup self-check to enter Install.");

            Task releaseTask = Task.Run(async () =>
            {
                await Task.Delay(50);
                releaseInstall.Set();
            });

            Task waitTask = concurrentVm.Settings.WaitForPendingSaveAsync();
            Task completed = await Task.WhenAny(waitTask, Task.Delay(TimeSpan.FromSeconds(5)));
            Assert.Same(waitTask, completed);
            await waitTask;
            await releaseTask;
            PumpUi(concurrentWindow);

            Assert.Equal(1, concurrentService.InstallCallCount);
            Assert.True(concurrentVm.Settings.IsContextMenuInstalled);
        }
        finally
        {
            releaseInstall.Set();
            concurrentWindow.AllowExit = true;
            concurrentWindow.Close();
        }
    }

    [AvaloniaFact]
    public async Task SettingsSearchAboutAndHomePairedTogglesWorkEndToEnd()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);

        var backend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.SimplifiedChineseLanguageCode));
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);

            // 1. Home drop card right pane pairs Behavior monitoring & GPU toggles on the same horizontal row.
            HomeView homeView = FindSingleDescendant<HomeView>(window);
            Grid quickTogglesRow = Assert.IsType<Grid>(homeView.FindControl<Grid>("HomeQuickTogglesRow"));
            ToggleButton monitoringToggle = Assert.IsType<ToggleButton>(homeView.FindControl<ToggleButton>("HomeBehaviorMonitoringToggle"));
            ToggleButton gpuToggle = Assert.IsType<ToggleButton>(homeView.FindControl<ToggleButton>("HomeGpuToggle"));
            Assert.True(quickTogglesRow.IsEffectivelyVisible);
            Assert.True(monitoringToggle.IsEffectivelyVisible);
            Assert.True(gpuToggle.IsEffectivelyVisible);

            Point? monOrigin = monitoringToggle.TranslatePoint(new Point(0, 0), homeView);
            Point? gpuOrigin = gpuToggle.TranslatePoint(new Point(0, 0), homeView);
            Assert.NotNull(monOrigin);
            Assert.NotNull(gpuOrigin);
            Assert.True(Math.Abs(monOrigin.Value.Y - gpuOrigin.Value.Y) <= 1.0, "Paired toggles should sit on the same horizontal row.");
            Assert.True(gpuOrigin.Value.X > monOrigin.Value.X + 40.0, "GPU toggle should sit to the right of Behavior monitoring toggle.");

            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(window, captureDir, "ui-home-1160-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-home-1160-zh-dark.png");

                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-home-1160-en-light.png");

                window.Width = 1920;
                window.Height = 1080;
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-home-1920-en-light.png");

                window.Width = 1160;
                window.Height = 700;
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
                PumpUi(window);
            }

            // 2. Settings sticky search bar filters live across sections/languages and keeps header pinned while scrolling.
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);

            SettingsView settingsView = FindSingleDescendant<SettingsView>(window);
            Border searchHeader = Assert.IsType<Border>(settingsView.FindControl<Border>("SettingsSearchHeader"));
            ScrollViewer settingsScroll = Assert.IsType<ScrollViewer>(settingsView.FindControl<ScrollViewer>("SettingsScrollViewer"));
            TextBox searchInput = Assert.IsType<TextBox>(settingsView.FindControl<TextBox>("SettingsSearchTextBox"));
            StackPanel emptyState = Assert.IsType<StackPanel>(settingsView.FindControl<StackPanel>("SettingsSearchEmptyState"));

            Assert.True(searchHeader.IsEffectivelyVisible);
            Assert.False(emptyState.IsEffectivelyVisible);
            Assert.False(viewModel.Settings.HasSearchQuery);
            Assert.Equal(51, viewModel.Settings.Search.MatchCount);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(window, captureDir, "ui-settings-top-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-settings-top-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
            }

            // Measure relative to settingsView (not window) so MainWindow's 150ms page-entrance TranslateTransform.Y
            // animation on settingsView cannot race with scroll-pinning verification when screenshot capture is off.
            Point? headerBeforeScroll = searchHeader.TranslatePoint(new Point(0, 0), settingsView);
            settingsScroll.Offset = new Vector(0, 1400);
            PumpUi(window);
            Point? headerAfterScroll = searchHeader.TranslatePoint(new Point(0, 0), settingsView);
            Assert.NotNull(headerBeforeScroll);
            Assert.NotNull(headerAfterScroll);
            Assert.True(settingsScroll.Offset.Y > 0.0, "Settings ScrollViewer should scroll before verifying header pinning.");
            Assert.Equal(headerBeforeScroll.Value.Y, headerAfterScroll.Value.Y, precision: 1);

            // 3. About section shows GitHub author credit and ExternalLink repository button opening the exact repo URL.
            TextBlock authorText = Assert.IsType<TextBlock>(settingsView.FindControl<TextBlock>("AboutAuthorText"));
            Button repoButton = Assert.IsType<Button>(settingsView.FindControl<Button>("OpenProjectRepoButton"));
            Assert.Equal(SettingsViewModel.AppAuthorDisplay, authorText.Text);
            Assert.True(repoButton.IsEffectivelyVisible);
            Assert.NotNull(repoButton.Command);

            string? openedUrl = null;
            viewModel.Settings.OpenExternalUrlOverride = url => openedUrl = url;
            repoButton.Command.Execute(repoButton.CommandParameter);
            Assert.Equal(SettingsViewModel.ProjectRepositoryUrl, openedUrl);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(window, captureDir, "ui-settings-about-bottom-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-settings-about-bottom-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
            }

            // Cross-language search ("network" in Chinese UI matches Network Proxy, Default Network, and Template Network).
            viewModel.Settings.SearchQuery = "network";
            PumpUi(window);
            Assert.True(viewModel.Settings.HasSearchQuery);
            Assert.True(viewModel.Settings.Search.ShowSectionGeneral);
            Assert.True(viewModel.Settings.Search.ShowNetworkProxy);
            Assert.True(viewModel.Settings.Search.ShowSectionSandboxDefaults);
            Assert.True(viewModel.Settings.Search.ShowDefaultNetwork);
            Assert.True(viewModel.Settings.Search.ShowSectionTemplateDefaults);
            Assert.True(viewModel.Settings.Search.ShowTemplateNetwork);
            Assert.True(viewModel.Settings.Search.IsGeneralFirstVisible);
            Assert.Equal(0.0, settingsScroll.Offset.Y, precision: 1);

            // Cross-language search ("GPU" in Chinese UI matches Default GPU and the isolation defaults for apps).
            viewModel.Settings.SearchQuery = "GPU";
            PumpUi(window);
            Assert.Equal(2, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowSectionSandboxDefaults);
            Assert.True(viewModel.Settings.Search.ShowDefaultGpu);
            Assert.True(viewModel.Settings.Search.ShowAppIsolation);
            Assert.False(viewModel.Settings.Search.ShowSectionTemplateDefaults);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(window, captureDir, "ui-settings-search-gpu-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-settings-search-gpu-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
            }

            // Multi-term search narrows to Template Network only.
            viewModel.Settings.SearchQuery = "模板 网络";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.False(viewModel.Settings.Search.ShowSectionSandboxDefaults);
            Assert.True(viewModel.Settings.Search.ShowSectionTemplateDefaults);
            Assert.True(viewModel.Settings.Search.ShowTemplateNetwork);
            Assert.True(viewModel.Settings.Search.IsTemplateDefaultsFirstVisible);

            // Live language switch refreshes match summary text cleanly.
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            PumpUi(window);
            Assert.Equal("1 result", viewModel.Settings.Search.MatchSummaryText);

            // Author username matches About section.
            viewModel.Settings.SearchQuery = SettingsViewModel.GitHubUsername;
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowSectionAbout);
            Assert.True(viewModel.Settings.Search.IsAboutFirstVisible);

            // Non-matching query displays empty state and ClearSearch restores all 43 rows.
            viewModel.Settings.SearchQuery = "nonexistent-setting-xyz";
            PumpUi(window);
            Assert.True(viewModel.Settings.Search.HasNoMatches);
            Assert.True(emptyState.IsEffectivelyVisible);

            viewModel.Settings.ClearSearchCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.Settings.HasSearchQuery);
            Assert.False(emptyState.IsEffectivelyVisible);
            Assert.Equal(51, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.IsGeneralFirstVisible);

            // Ctrl+F focuses the search input cleanly.
            searchInput.Text = string.Empty;
            window.RaiseEvent(new KeyEventArgs
            {
                RoutedEvent = InputElement.KeyDownEvent,
                Key = Key.F,
                KeyModifiers = KeyModifiers.Control,
            });
            PumpUi(window);
            Assert.True(searchInput.IsFocused);
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task SettingsAutoStartToggleAndAboutPrivacyPolicyRenderCleanlyAtCompactWidthsAcrossLocales()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);

        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        var backend = new RecordingBackendClient(CreateSeedState("en-US"), CreateSeedRunning());
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var autoStart = new RecordingAutoStartService { Enabled = false };
        viewModel.Settings.SetAutoStartServiceForTesting(autoStart);

        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false)
        {
            Width = 1160,
            Height = 700,
        };

        try
        {
            window.Show();
            await window.InitializeAsync();
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);

            SettingsView settingsView = FindSingleDescendant<SettingsView>(window);
            ScrollViewer settingsScroll = Assert.IsType<ScrollViewer>(settingsView.FindControl<ScrollViewer>("SettingsScrollViewer"));
            ToggleButton autoStartToggle = Assert.IsType<ToggleButton>(settingsView.FindControl<ToggleButton>("AutoStartToggle"));
            Button privacyButton = Assert.IsType<Button>(settingsView.FindControl<Button>("PrivacyPolicyButton"));

            // 0. Verify Proposal B progressive-disclosure tiers on refactored Settings rows:
            //    - Mica effect: Tier 0 (Title only — no PropSub, no InfoTip).
            //    - Animations, Launch at sign-in, Explorer context menu, Default drop location, Log level:
            //      Tier 1 (Title + InfoTip — zero PropSub).
            //    - Diagnostic bundle: Tier 2 (keeps static action-preview PropSub).
            Border micaRow = Assert.IsType<Border>(settingsView.FindControl<Border>("SidebarMicaSettingsRow"));
            Assert.DoesNotContain(micaRow.GetVisualDescendants().OfType<TextBlock>(), static tb => tb.Classes.Contains("PropSub"));
            Assert.Empty(micaRow.GetVisualDescendants().OfType<InfoTip>());
            Assert.Equal("Mica effect", Loc.Instance.SettingsSidebarMicaLabel);
            Assert.Equal("Launch at sign-in", Loc.Instance.SettingsAutoStartLabel);

            (string RowName, string TipName, Func<string> ExpectedTip)[] tier1Rows =
            [
                ("AnimationsSettingsRow", "AnimationsInfoTip", static () => Loc.Instance.TipSettingsAnimations),
                ("AutoStartSettingsRow", "AutoStartInfoTip", static () => Loc.Instance.TipSettingsAutoStart),
                ("ExplorerContextMenuSettingsRow", "ExplorerContextMenuInfoTip", static () => Loc.Instance.TipSettingsContextMenu),
                ("DefaultDropLocationSettingsRow", "DefaultDropLocationInfoTip", static () => Loc.Instance.TipSettingsDefaultDropLocation),
                ("LogLevelSettingsRow", "LogLevelInfoTip", static () => Loc.Instance.TipSettingsLogLevel),
            ];
            foreach ((string rowName, string tipName, Func<string> expectedTip) in tier1Rows)
            {
                Border row = Assert.IsType<Border>(settingsView.FindControl<Border>(rowName));
                InfoTip tip = Assert.IsType<InfoTip>(settingsView.FindControl<InfoTip>(tipName));
                Assert.DoesNotContain(row.GetVisualDescendants().OfType<TextBlock>(), static tb => tb.Classes.Contains("PropSub"));
                Assert.Equal(expectedTip(), tip.Tip);
            }

            Assert.Contains(
                settingsView.GetVisualDescendants().OfType<TextBlock>(),
                tb => tb.Classes.Contains("PropSub")
                    && string.Equals(tb.Text, Loc.Instance.SettingsDiagnosticsBundleSub, StringComparison.Ordinal));

            // 1. Per-user sign-in toggle updates IAutoStartService directly without UpdateSettings IPC.
            Assert.True(autoStartToggle.IsEffectivelyVisible);
            Assert.False(viewModel.Settings.EnableAutoStart);
            int ipcCountBefore = backend.SentRequests.Count;

            viewModel.Settings.EnableAutoStart = true;
            PumpUi(window);
            Assert.True(autoStart.Enabled);
            Assert.Equal(1, autoStart.SetCallCount);
            Assert.False(string.IsNullOrWhiteSpace(autoStart.LastInstallDirectory));
            Assert.Equal(ipcCountBefore, backend.SentRequests.Count);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                viewModel.Notifications.Clear();
                settingsScroll.Offset = new Vector(0, 0);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "settings-redesign-01-top-en-light.png");

                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "settings-redesign-01-top-en-dark.png");

                settingsScroll.Offset = new Vector(0, 560);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "settings-redesign-02-mid-en-dark.png");

                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "settings-redesign-02-mid-en-light.png");

                settingsScroll.Offset = new Vector(0, 1280);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "settings-redesign-03-bottom-en-light.png");

                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "settings-redesign-03-bottom-en-dark.png");

                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                settingsScroll.Offset = new Vector(0, 0);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "settings-redesign-01-top-zh-light.png");

                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "settings-redesign-01-top-zh-dark.png");

                settingsScroll.Offset = new Vector(0, 560);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "settings-redesign-02-mid-zh-dark.png");

                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "settings-redesign-02-mid-zh-light.png");

                settingsScroll.Offset = new Vector(0, 1280);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "settings-redesign-03-bottom-zh-light.png");

                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "settings-redesign-03-bottom-zh-dark.png");

                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                settingsScroll.Offset = new Vector(0, 0);
                PumpUi(window);
            }

            viewModel.Settings.EnableAutoStart = false;
            PumpUi(window);
            Assert.False(autoStart.Enabled);
            Assert.Equal(2, autoStart.SetCallCount);

            // 2. Settings search indexes refactored InfoTip/title rows and Privacy Policy across languages.
            viewModel.Settings.SearchQuery = "autostart";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowSectionGeneral);
            Assert.True(viewModel.Settings.Search.ShowAutoStart);

            viewModel.Settings.SearchQuery = "mica";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowSidebarMica);

            viewModel.Settings.SearchQuery = "transitions";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowAnimations);

            viewModel.Settings.SearchQuery = "troubleshooting";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowLogLevel);

            viewModel.Settings.SearchQuery = "privacy";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowSectionAbout);

            viewModel.Settings.SearchQuery = "プライバシー";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowSectionAbout);

            viewModel.Settings.ClearSearchCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(51, viewModel.Settings.Search.MatchCount);

            // 3. Privacy Policy button opens exact Policy 10.5.1 repository PRIVACY.md URL.
            string? openedUrl = null;
            viewModel.Settings.OpenExternalUrlOverride = url => openedUrl = url;
            Assert.NotNull(privacyButton.Command);
            privacyButton.Command.Execute(privacyButton.CommandParameter);
            Assert.Equal("https://github.com/JerryLinLinLin/sandvisor/blob/main/PRIVACY.md", openedUrl);

            // 4. Compact 820x560 layout & visual screenshot check in en-US and ja-JP (Light + Dark).
            window.Width = 820;
            window.Height = 560;
            PumpUi(window);
            settingsScroll.Offset = new Vector(0, 10000);
            PumpUi(window);
            Assert.True(privacyButton.IsEffectivelyVisible);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                viewModel.Notifications.Clear();
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "pr2-settings-about-compact-en-light.png", minWidth: 800, minHeight: 540);
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "pr2-settings-about-compact-en-dark.png", minWidth: 800, minHeight: 540);
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);

                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.JapaneseLanguageCode);
                PumpUi(window);
                settingsScroll.Offset = new Vector(0, 10000);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "pr2-settings-about-compact-ja-light.png", minWidth: 800, minHeight: 540);

                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "pr2-settings-about-compact-ja-dark.png", minWidth: 800, minHeight: 540);

                window.Width = 1160;
                window.Height = 700;
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
                settingsScroll.Offset = new Vector(0, 10000);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "pr2-settings-about-default-ja-light.png");
            }
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task SettingsViewModelShellLanguageSyncCoversLoadImmediateSwitchPersistRollbackAndOfflineProtection()
    {
        string testRegRoot = $@"Software\SandvisorTest_{Guid.NewGuid():N}";
        string testRegPath = $@"{testRegRoot}\ShellLanguageUiSync";
        var recordedLanguages = new List<string?>();
        var recordingService = new CallbackShellLanguagePreferenceService(code =>
        {
            recordedLanguages.Add(code);
            ShellLanguageRegistryHelper.WriteConfiguredLanguage(code, Registry.CurrentUser, testRegPath);
        });

        string originalLanguage = SandvisorLocalizer.ConfiguredLanguage;
        try
        {
            // Seed a pre-existing persisted HKCU preference to verify offline reverts never clobber it.
            ShellLanguageRegistryHelper.WriteConfiguredLanguage("zh-CN", Registry.CurrentUser, testRegPath);

            // 1. Offline start (_hasSyncedSettings == false): failed UpdateSettings + revert must not write "auto".
            var offlineBackend = new RecordingBackendClient(CreateSeedState("zh-TW"))
            {
                IsServiceConnected = false,
                CustomHandler = (request, _) =>
                {
                    if (string.Equals(request.Command, IpcCommands.UpdateSettings, StringComparison.Ordinal))
                    {
                        return Task.FromResult<IpcResponse?>(new IpcResponse(
                            request.RequestId,
                            Success: false,
                            ErrorMessage: "Service offline"));
                    }

                    return Task.FromResult<IpcResponse?>(null);
                },
            };

            using var offlineRail = new RecordingRailSessionController();
            using var offlineVm = new MainViewModel(offlineBackend, offlineRail, shellLanguageService: recordingService);
            offlineVm.Settings.SelectedLanguageOption = Assert.Single(
                offlineVm.Settings.LanguageOptions,
                static o => string.Equals(o.Code, SandvisorLocalizer.JapaneseLanguageCode, StringComparison.Ordinal));
            await offlineVm.Settings.WaitForPendingSaveAsync();
            Dispatcher.UIThread.RunJobs();

            Assert.Empty(recordedLanguages);
            Assert.Equal("zh-CN", ShellLanguageRegistryHelper.TryReadConfiguredLanguage(Registry.CurrentUser, testRegPath));

            // Tray bridge payloads built from an unsynced UI must not push default "auto" preferences.
            Assert.Null(global::Sandvisor.App.App.TryBuildSyncPreferencesRequest(offlineVm));
            var dummyWindowState = new TrayUiWindowState(Width: 1160, Height: 700, PositionX: 100, PositionY: 100, IsMaximized: false, ActiveSection: "Settings");
            TrayBridgeRequest offlineSaveWindowReq = global::Sandvisor.App.App.BuildSaveWindowStateRequest(offlineVm, dummyWindowState);
            Assert.Equal(TrayBridgeCommands.SaveUiWindowState, offlineSaveWindowReq.Command);
            Assert.True(offlineSaveWindowReq.IsClosingToTray);
            Assert.Equal(dummyWindowState, offlineSaveWindowReq.WindowState);
            Assert.Null(offlineSaveWindowReq.UiLanguage);
            Assert.Null(offlineSaveWindowReq.UiTheme);
            Assert.Null(offlineSaveWindowReq.EnableSidebarMica);
            Assert.Null(offlineSaveWindowReq.EnableAnimations);
            Assert.Null(offlineSaveWindowReq.DebugLoggingEnabled);
            Assert.Null(offlineSaveWindowReq.GracePeriodSeconds);

            // 2. Connected start: UpdateFromState syncs persisted UiLanguage ("zh-TW") immediately
            //    and updates SandvisorLocalizer BEFORE raising ThemeModeChanged / DebugLoggingChanged.
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.AutoLanguageCode);
            var languagesObservedOnPreferenceEvents = new List<string>();
            TaskCompletionSource<bool>? gateUpdateSettings = null;
            bool failNextUpdateSettings = false;
            var backend = new RecordingBackendClient(CreateSeedState("zh-TW"))
            {
                CustomHandler = async (request, ct) =>
                {
                    if (string.Equals(request.Command, IpcCommands.UpdateSettings, StringComparison.Ordinal))
                    {
                        if (gateUpdateSettings is not null)
                        {
                            _ = await gateUpdateSettings.Task.WaitAsync(ct);
                        }

                        if (failNextUpdateSettings)
                        {
                            return new IpcResponse(request.RequestId, Success: false, ErrorMessage: "Simulated save failure");
                        }
                    }

                    return null;
                },
            };

            using var rail = new RecordingRailSessionController();
            using var viewModel = new MainViewModel(backend, rail, shellLanguageService: recordingService);
            viewModel.Settings.ThemeModeChanged += () => languagesObservedOnPreferenceEvents.Add(SandvisorLocalizer.ConfiguredLanguage);
            viewModel.Settings.DebugLoggingChanged += _ => languagesObservedOnPreferenceEvents.Add(SandvisorLocalizer.ConfiguredLanguage);
            await viewModel.RefreshStateAsync();
            Dispatcher.UIThread.RunJobs();

            Assert.Equal("zh-TW", Assert.Single(recordedLanguages));
            Assert.Equal("zh-TW", ShellLanguageRegistryHelper.TryReadConfiguredLanguage(Registry.CurrentUser, testRegPath));
            Assert.NotEmpty(languagesObservedOnPreferenceEvents);
            Assert.All(languagesObservedOnPreferenceEvents, static lang => Assert.Equal("zh-TW", lang));

            TrayBridgeRequest? syncedPrefReq = global::Sandvisor.App.App.TryBuildSyncPreferencesRequest(viewModel);
            Assert.NotNull(syncedPrefReq);
            Assert.Equal("zh-TW", syncedPrefReq.UiLanguage);
            TrayBridgeRequest syncedSaveWindowReq = global::Sandvisor.App.App.BuildSaveWindowStateRequest(viewModel, dummyWindowState);
            Assert.Equal("zh-TW", syncedSaveWindowReq.UiLanguage);

            // 3. Language switch syncs immediately BEFORE UpdateSettings IPC finishes, and re-syncs after commit.
            recordedLanguages.Clear();
            gateUpdateSettings = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            viewModel.Settings.SelectedLanguageOption = Assert.Single(
                viewModel.Settings.LanguageOptions,
                static o => string.Equals(o.Code, SandvisorLocalizer.JapaneseLanguageCode, StringComparison.Ordinal));

            Assert.Equal(["ja-JP"], recordedLanguages);
            Assert.Equal("ja-JP", ShellLanguageRegistryHelper.TryReadConfiguredLanguage(Registry.CurrentUser, testRegPath));

            // Simulate a concurrent stale TrayDaemonHost GetStatus clobbering HKCU while IPC is in flight.
            ShellLanguageRegistryHelper.WriteConfiguredLanguage("zh-TW", Registry.CurrentUser, testRegPath);
            gateUpdateSettings.TrySetResult(true);
            await viewModel.Settings.WaitForPendingSaveAsync();
            Dispatcher.UIThread.RunJobs();

            // Post-commit sync heals the clobbered HKCU value back to "ja-JP".
            Assert.Equal("ja-JP", ShellLanguageRegistryHelper.TryReadConfiguredLanguage(Registry.CurrentUser, testRegPath));
            Assert.Equal(2, recordedLanguages.Count);
            Assert.All(recordedLanguages, static code => Assert.Equal("ja-JP", code));

            // 4. Failed UpdateSettings IPC after connected sync rolls HKCU back to last persisted language ("ja-JP")
            //    and preference events fired during revert already see "ja-JP" (never the failed "en-US").
            gateUpdateSettings = null;
            failNextUpdateSettings = true;
            recordedLanguages.Clear();
            languagesObservedOnPreferenceEvents.Clear();
            viewModel.Settings.SelectedLanguageOption = Assert.Single(
                viewModel.Settings.LanguageOptions,
                static o => string.Equals(o.Code, SandvisorLocalizer.EnglishLanguageCode, StringComparison.Ordinal));
            await viewModel.Settings.WaitForPendingSaveAsync();
            Dispatcher.UIThread.RunJobs();

            Assert.Equal(["en-US", "ja-JP"], recordedLanguages);
            Assert.Equal("ja-JP", ShellLanguageRegistryHelper.TryReadConfiguredLanguage(Registry.CurrentUser, testRegPath));
            Assert.NotEmpty(languagesObservedOnPreferenceEvents);
            Assert.All(languagesObservedOnPreferenceEvents, static lang => Assert.Equal("ja-JP", lang));

            // 5. Switching to "auto" writes literal "auto" (not resolved EffectiveLanguage).
            failNextUpdateSettings = false;
            recordedLanguages.Clear();
            viewModel.Settings.SelectedLanguageOption = Assert.Single(
                viewModel.Settings.LanguageOptions,
                static o => string.Equals(o.Code, SandvisorLocalizer.AutoLanguageCode, StringComparison.Ordinal));
            await viewModel.Settings.WaitForPendingSaveAsync();
            Dispatcher.UIThread.RunJobs();

            Assert.Equal(SandvisorLocalizer.AutoLanguageCode, ShellLanguageRegistryHelper.TryReadConfiguredLanguage(Registry.CurrentUser, testRegPath));
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(originalLanguage);
            Registry.CurrentUser.DeleteSubKeyTree(testRegRoot, throwOnMissingSubKey: false);
        }
    }

    [AvaloniaFact]
    public async Task StatusIconSchemeBUnifiesActivityFeedAndDrawerHeadersAcrossStatesAndThemes()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        SandvisorStateDocument seed = CreateSeedState("zh-CN");
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var backend = new RecordingBackendClient(seed, CreateSeedRunning())
        {
            CustomActivityEntries =
            [
                new ActivityLogEntry(
                    10,
                    now.AddSeconds(-2),
                    ActivityCategory.Template,
                    ActivitySeverity.InProgress,
                    "正在创建模板 模板 3（55%）",
                    "正在执行首次系统初始化（可能需要几分钟）",
                    TargetId: "tpl-3",
                    IsInProgress: true),
                new ActivityLogEntry(
                    9,
                    now.AddSeconds(-12),
                    ActivityCategory.Network,
                    ActivitySeverity.Warning,
                    "VPN 隧道连接已断开",
                    "已自动阻断沙盒外网流量以防泄露",
                    TargetId: ReviewSandboxId),
                new ActivityLogEntry(
                    8,
                    now.AddSeconds(-24),
                    ActivityCategory.Standby,
                    ActivitySeverity.Error,
                    "快速启动准备失败",
                    "无法创建差分磁盘，请检查数据目录可用空间",
                    TargetId: "standby-pool",
                    DiagnosticTrace: "HRESULT: 0x80070070\nInsufficient disk space on target volume"),
                new ActivityLogEntry(
                    7,
                    now.AddSeconds(-40),
                    ActivityCategory.Image,
                    ActivitySeverity.Success,
                    "Windows 11 (3) 已就绪",
                    "系统镜像已准备就绪",
                    TargetId: "base-win11"),
                new ActivityLogEntry(
                    6,
                    now.AddSeconds(-55),
                    ActivityCategory.Standby,
                    ActivitySeverity.Success,
                    "快速启动就绪",
                    "仅外网，已暂停省内存",
                    TargetId: "standby-pool"),
                new ActivityLogEntry(
                    5,
                    now.AddSeconds(-70),
                    ActivityCategory.Sandbox,
                    ActivitySeverity.Info,
                    "已停止 Argus_0.9.1_x64-setup.exe",
                    "临时数据已清除",
                    TargetId: TriageSandboxId),
            ],
        };
        backend.SetTelemetry(ReviewSandboxId, CreateRichTelemetrySnapshot(ReviewSandboxId, "7-Zip Review Lab", isRunning: true));

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            viewModel.NavigateActivityCommand.Execute(null);
            await viewModel.Activity.RefreshFromServiceAsync();
            PumpUi(window);

            ActivityView activityView = FindSingleDescendant<ActivityView>(window);
            ListBox activityListBox = Assert.IsAssignableFrom<ListBox>(activityView.FindControl<ListBox>("ActivityListBox"));

            // 1. Standalone status dots before titles are completely removed from Activity rows.
            Assert.DoesNotContain(
                activityListBox.GetVisualDescendants().OfType<Avalonia.Controls.Shapes.Ellipse>(),
                static e => e.Classes.Contains("StatusDot") || e.Classes.Contains("StatusPulseRing"));

            List<Border> rows = activityListBox
                .GetVisualDescendants()
                .OfType<Border>()
                .Where(static b => b.Classes.Contains("ActivityRow"))
                .ToList();
            Assert.Equal(6, rows.Count);

            // 2. Every row title aligns on the exact same vertical X axis (including Active vs Neutral).
            List<double> titleXPositions = rows
                .Select(row =>
                {
                    ActivityTimelineItemViewModel item = Assert.IsType<ActivityTimelineItemViewModel>(row.DataContext);
                    TextBlock titleTb = row.GetVisualDescendants().OfType<TextBlock>()
                        .First(tb => string.Equals(tb.Text, item.Title, StringComparison.Ordinal));
                    Point? origin = titleTb.TranslatePoint(new Point(0, 0), activityListBox);
                    Assert.NotNull(origin);
                    return origin.Value.X;
                })
                .ToList();
            double expectedTitleX = titleXPositions[0];
            Assert.All(titleXPositions, x => Assert.InRange(Math.Abs(x - expectedTitleX), 0, 0.5));

            // 3. Verify Scheme B StatusIcon template parts across Active, Warning, Error, Success (neutral), and Info (neutral).
            static void AssertStatusIconVisuals(
                StatusIcon statusIcon,
                IconKind expectedKind,
                StatusIconState expectedState,
                bool expectOrbitVisible,
                bool expectHaloVisible,
                double expectedIconSize,
                bool expectOrbitAnimActive)
            {
                Assert.Equal(expectedKind, statusIcon.Kind);
                Assert.Equal(expectedState, statusIcon.State);

                Panel orbit = statusIcon.GetVisualDescendants().OfType<Panel>().Single(static p => p.Name == "PART_Orbit");
                Border halo = statusIcon.GetVisualDescendants().OfType<Border>().Single(static b => b.Name == "PART_Halo");
                SvgIcon glyph = statusIcon.GetVisualDescendants().OfType<SvgIcon>().Single(static s => s.Name == "PART_Icon");
                Avalonia.Controls.Shapes.Arc orbitArc = statusIcon.GetVisualDescendants().OfType<Avalonia.Controls.Shapes.Arc>().Single(static a => a.Name == "PART_OrbitArc");

                Assert.Equal(expectOrbitVisible, orbit.IsVisible);
                Assert.Equal(expectHaloVisible, halo.IsVisible);
                Assert.Equal(expectedIconSize, glyph.IconSize);
                Assert.Equal(expectOrbitAnimActive, orbitArc.Classes.Contains(EffectiveVisibilityAnimation.ActiveClassName));
            }

            List<StatusIcon> rowIcons = rows
                .Select(r => r.GetVisualDescendants().OfType<StatusIcon>().Single())
                .ToList();
            AssertStatusIconVisuals(rowIcons[0], IconKind.Layers, StatusIconState.Active, true, false, 13, true);
            AssertStatusIconVisuals(rowIcons[1], IconKind.Globe, StatusIconState.Warning, false, true, 15, false);
            AssertStatusIconVisuals(rowIcons[2], IconKind.Zap, StatusIconState.Error, false, true, 15, false);
            AssertStatusIconVisuals(rowIcons[3], IconKind.Disc, StatusIconState.Neutral, false, false, 17, false);
            AssertStatusIconVisuals(rowIcons[4], IconKind.Zap, StatusIconState.Neutral, false, false, 17, false);
            AssertStatusIconVisuals(rowIcons[5], IconKind.Box, StatusIconState.Neutral, false, false, 17, false);

            // 4. Activity detail drawer header StatusIcon syncs live with selection across Active -> Warning -> Error -> Neutral.
            Border activityDrawer = Assert.IsType<Border>(activityView.FindControl<Border>("ActivityDetailDrawer"));
            viewModel.Activity.SelectEntryCommand.Execute(viewModel.Activity.VisibleEntries[0]);
            PumpUi(window);
            Assert.True(activityDrawer.IsVisible);
            StatusIcon activityDrawerIcon = activityDrawer.GetVisualDescendants().OfType<StatusIcon>().Single();
            AssertStatusIconVisuals(activityDrawerIcon, IconKind.Layers, StatusIconState.Active, true, false, 13, true);

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "status-icon-activity-active-light.png");

            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "status-icon-activity-active-dark.png");

            // Switching selection to Warning updates drawer header icon & clears ActiveAnim on hidden orbit arc.
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            viewModel.Activity.SelectEntryCommand.Execute(viewModel.Activity.VisibleEntries[1]);
            PumpUi(window);
            AssertStatusIconVisuals(activityDrawerIcon, IconKind.Globe, StatusIconState.Warning, false, true, 15, false);
            CaptureIfRequested(window, screenshotDir, "status-icon-activity-warn-light.png");

            // Selecting Error entry shows soft red halo in drawer header and renders cleanly at compact 820x560.
            window.Width = 820;
            window.Height = 560;
            viewModel.Activity.SelectEntryCommand.Execute(viewModel.Activity.VisibleEntries[2]);
            PumpUi(window);
            AssertStatusIconVisuals(activityDrawerIcon, IconKind.Zap, StatusIconState.Error, false, true, 15, false);
            CaptureIfRequested(window, screenshotDir, "status-icon-activity-error-compact-light.png", minWidth: 820, minHeight: 560);

            // Restoring default size & testing Success (neutral) + Escape close clears animations.
            window.Width = 1160;
            window.Height = 700;
            viewModel.Activity.SelectEntryCommand.Execute(viewModel.Activity.VisibleEntries[3]);
            PumpUi(window);
            AssertStatusIconVisuals(activityDrawerIcon, IconKind.Disc, StatusIconState.Neutral, false, false, 17, false);

            viewModel.Activity.SelectEntryCommand.Execute(viewModel.Activity.VisibleEntries[0]);
            PumpUi(window);
            AssertStatusIconVisuals(activityDrawerIcon, IconKind.Layers, StatusIconState.Active, true, false, 13, true);
            window.KeyPressQwerty(PhysicalKey.Escape, RawInputModifiers.None);
            PumpUi(window);
            Assert.False(activityDrawer.IsVisible);
            Avalonia.Controls.Shapes.Arc hiddenDrawerOrbitArc = activityDrawerIcon
                .GetVisualDescendants()
                .OfType<Avalonia.Controls.Shapes.Arc>()
                .Single(static a => a.Name == "PART_OrbitArc");
            Assert.DoesNotContain(EffectiveVisibilityAnimation.ActiveClassName, hiddenDrawerOrbitArc.Classes);

            // 5. Inspector detail drawer header StatusIcon syncs across Process (Active), Persistence Registry (Warning),
            //    Blocked Network (Error), and Artifact (Neutral) in Light & Dark themes.
            viewModel.NavigateInspectorCommand.Execute(null);
            viewModel.Inspector.OpenSandboxDetailCommand.Execute(viewModel.Inspector.SelectedSandbox);
            viewModel.Inspector.SelectTabGraphCommand.Execute(null);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);

            InspectorView inspectorView = FindSingleDescendant<InspectorView>(window);
            Border inspectorDrawer = Assert.IsType<Border>(inspectorView.FindControl<Border>("InspectorDetailDrawer"));

            BehaviorGraphNode aliveProcNode = viewModel.Inspector.GraphModel.Nodes.First(
                static n => n.Kind == BehaviorGraphNodeKind.Process && n.Payload is TelemetryProcessRecord { IsAlive: true });
            viewModel.Inspector.SelectGraphNode(aliveProcNode);
            PumpUi(window);
            Assert.True(inspectorDrawer.IsVisible);
            StatusIcon inspectorDrawerIcon = inspectorDrawer.GetVisualDescendants().OfType<StatusIcon>().Single();
            AssertStatusIconVisuals(inspectorDrawerIcon, IconKind.Activity, StatusIconState.Active, true, false, 13, true);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "status-icon-inspector-active-light.png");

            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "status-icon-inspector-active-dark.png");

            BehaviorGraphNode persistenceRegNode = viewModel.Inspector.GraphModel.Nodes.First(
                static n => n.Kind == BehaviorGraphNodeKind.Registry && n.Payload is TelemetryRegistryEvent { IsPersistence: true });
            viewModel.Inspector.SelectGraphNode(persistenceRegNode);
            PumpUi(window);
            AssertStatusIconVisuals(inspectorDrawerIcon, IconKind.Lock, StatusIconState.Warning, false, true, 15, false);
            CaptureIfRequested(window, screenshotDir, "status-icon-inspector-warn-dark.png");

            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            BehaviorGraphNode blockedNetNode = viewModel.Inspector.GraphModel.Nodes.First(
                static n => n.Kind == BehaviorGraphNodeKind.Network && n.Payload is TelemetryNetworkEvent { IsBlocked: true });
            viewModel.Inspector.SelectGraphNode(blockedNetNode);
            PumpUi(window);
            AssertStatusIconVisuals(inspectorDrawerIcon, IconKind.Globe, StatusIconState.Error, false, true, 15, false);
            CaptureIfRequested(window, screenshotDir, "status-icon-inspector-error-light.png");

            BehaviorGraphNode createdFileNode = viewModel.Inspector.GraphModel.Nodes.First(
                static n => n.Kind == BehaviorGraphNodeKind.File
                    && n.Payload is TelemetryFileEvent f
                    && !string.Equals(f.Action, "Deleted", StringComparison.OrdinalIgnoreCase));
            viewModel.Inspector.SelectGraphNode(createdFileNode);
            PumpUi(window);
            AssertStatusIconVisuals(inspectorDrawerIcon, IconKind.File, StatusIconState.Neutral, false, false, 17, false);
        }
        finally
        {
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task SettingsIntegrationsAgentSkillModalEndToEnd()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), $"sandvisor-ui-skills-{Guid.NewGuid():N}");
        string userProfile = Path.Combine(tempRoot, "profile");
        string appData = Path.Combine(userProfile, "AppData", "Roaming");
        string projectDir = Path.Combine(tempRoot, "demo-project");
        Directory.CreateDirectory(userProfile);
        Directory.CreateDirectory(appData);
        Directory.CreateDirectory(projectDir);

        // Seed detected directories & skill states strictly inside isolated temp directories (never touches host profile).
        const string currentVersion = "1.5.0";
        var skillEnv = new AgentSkillEnvironment(
            userProfileDirectory: userProfile,
            appDataDirectory: appData,
            getEnvironmentVariable: static _ => null,
            skillVersion: currentVersion);
        EmbeddedSkillPackage currentSkill = SkillCatalog.GetSkill(null, currentVersion);
        EmbeddedSkillPackage oldSkill = SkillCatalog.GetSkill(null, "1.4.0");

        static void SeedGlobalSkill(AgentSkillEnvironment env, string harnessId, EmbeddedSkillPackage skill)
        {
            HarnessDefinition def = HarnessRegistry.All.Single(h => h.Id == harnessId);
            IReadOnlyList<SkillInstallTarget> targets = SkillInstaller.DeduplicateTargets(
                [def],
                SkillInstallScope.Global,
                env,
                projectRoot: null,
                skill.Name);
            SkillInstaller.InstallToTarget(targets[0], skill, force: true, dryRun: false, writeManifest: true);
        }

        // Installed up-to-date: claude, cursor; outdated: antigravity; modified: openclaw; detected not installed: codex, devin.
        SeedGlobalSkill(skillEnv, "claude", currentSkill);
        SeedGlobalSkill(skillEnv, "cursor", currentSkill);
        SeedGlobalSkill(skillEnv, "antigravity", oldSkill);
        SeedGlobalSkill(skillEnv, "openclaw", currentSkill);
        string openClawSkillMd = Path.Combine(userProfile, ".openclaw", "skills", "sandvisor", "SKILL.md");
        await File.AppendAllTextAsync(openClawSkillMd, "\n# local user tweak\n");
        Directory.CreateDirectory(Path.Combine(userProfile, ".codex"));
        Directory.CreateDirectory(Path.Combine(appData, "devin"));

        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);

        var backend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.SimplifiedChineseLanguageCode));
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(
            backend,
            rail,
            agentSkillEnvironmentFactory: () => skillEnv);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);

            // 1. Navigate to Settings and verify Integrations section + mini LobeHub badges + Update all button.
            viewModel.NavigateSettingsCommand.Execute(null);
            await viewModel.Settings.RefreshAgentSkillSummaryAsync();
            PumpUi(window);

            SettingsView settingsView = FindSingleDescendant<SettingsView>(window);
            Border agentSkillRow = Assert.IsType<Border>(settingsView.FindControl<Border>("AgentSkillSettingsRow"));
            Button badgeClusterButton = Assert.IsType<Button>(settingsView.FindControl<Button>("AgentSkillMiniBadgesButton"));
            ToggleButton explorerToggle = Assert.IsType<ToggleButton>(settingsView.FindControl<ToggleButton>("ExplorerContextMenuToggle"));
            Assert.True(agentSkillRow.IsEffectivelyVisible);
            Assert.True(badgeClusterButton.IsEffectivelyVisible);
            Assert.True(explorerToggle.IsEffectivelyVisible);
            // Single-line Settings row: no redundant status dot or subtitle beside the title.
            Assert.Null(settingsView.FindControl<TextBlock>("AgentSkillSummaryTextBlock"));
            Assert.DoesNotContain(
                agentSkillRow.GetVisualDescendants().OfType<Avalonia.Controls.Shapes.Ellipse>(),
                el => el.Classes.Contains("StatusDot"));

            Assert.Equal(4, viewModel.Settings.InstalledAgentBadges.Count);
            Assert.True(viewModel.Settings.HasInstalledAgentBadges);
            Assert.False(viewModel.Settings.HasExtraInstalledAgentBadges);
            Assert.True(viewModel.Settings.HasOutdatedAgentSkills);
            Assert.Equal(Loc.Instance.SettingsAgentSkillManage, viewModel.Settings.AgentSkillActionButtonText);
            Assert.Contains("4", viewModel.Settings.AgentSkillBadgeClusterTooltip, StringComparison.Ordinal);

            InstalledHarnessBadgeItem antigravityBadge = viewModel.Settings.InstalledAgentBadges.Single(b => b.HarnessId == "antigravity");
            InstalledHarnessBadgeItem openClawBadge = viewModel.Settings.InstalledAgentBadges.Single(b => b.HarnessId == "openclaw");
            InstalledHarnessBadgeItem claudeBadge = viewModel.Settings.InstalledAgentBadges.Single(b => b.HarnessId == "claude");
            Assert.True(antigravityBadge.HasAttention);
            Assert.Contains("1.4.0", antigravityBadge.TooltipText, StringComparison.Ordinal);
            Assert.Contains("1.5.0", antigravityBadge.TooltipText, StringComparison.Ordinal);
            Assert.True(openClawBadge.HasAttention);
            Assert.Contains(Loc.Instance.AgentSkillStatusModified, openClawBadge.TooltipText, StringComparison.Ordinal);
            Assert.False(claudeBadge.HasAttention);
            Assert.Contains("1.5.0", claudeBadge.TooltipText, StringComparison.Ordinal);

            // Live language switch refreshes badge tooltips, cluster tooltip, and action button label without restarting.
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            PumpUi(window);
            Assert.Equal("Manage\u2026", viewModel.Settings.AgentSkillActionButtonText);
            Assert.Contains("Modified", openClawBadge.TooltipText, StringComparison.Ordinal);
            Assert.Contains("4 tools", viewModel.Settings.AgentSkillBadgeClusterTooltip, StringComparison.Ordinal);
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);
            Assert.Equal(Loc.Instance.SettingsAgentSkillManage, viewModel.Settings.AgentSkillActionButtonText);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(window, captureDir, "agent-skill-01-settings-row-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "agent-skill-01-settings-row-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "agent-skill-01-settings-row-en-light.png");

                window.Width = 820;
                window.Height = 560;
                ScrollViewer settingsScroll = Assert.IsType<ScrollViewer>(settingsView.FindControl<ScrollViewer>("SettingsScrollViewer"));
                settingsScroll.Offset = new Vector(0, 220);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "agent-skill-01-settings-row-compact-en-light.png", minWidth: 800, minHeight: 540);
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "agent-skill-01-settings-row-compact-en-dark.png", minWidth: 800, minHeight: 540);

                settingsScroll.Offset = new Vector(0, 0);
                window.Width = 1160;
                window.Height = 700;
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
                PumpUi(window);
            }

            // 2. Settings search indexes Integrations, harness names, and Windsurf -> Devin successor keyword.
            viewModel.Settings.SearchQuery = "windsurf";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowSectionIntegrations);
            Assert.True(viewModel.Settings.Search.ShowAgentSkills);
            Assert.True(viewModel.Settings.Search.IsIntegrationsFirstVisible);

            viewModel.Settings.SearchQuery = "claude";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowAgentSkills);

            viewModel.Settings.ClearSearchCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(51, viewModel.Settings.Search.MatchCount);

            // 3. Direct "Update all (1)" updates outdated Antigravity in place and shows a properly formatted Status Toast.
            await viewModel.Settings.UpdateAllAgentSkillsCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.False(viewModel.Settings.HasOutdatedAgentSkills);
            Assert.Single(viewModel.Notifications);
            Assert.Contains("Google Antigravity", viewModel.Notifications[0].Body, StringComparison.Ordinal);
            Assert.Contains("v1.5.0", viewModel.Notifications[0].Body, StringComparison.Ordinal);
            viewModel.Notifications.Clear();
            PumpUi(window);

            // 4. Click installed badge cluster button to open modal; verify single-line rows, hidden uninstalled text, path tooltips, and pending tags.
            Assert.NotNull(badgeClusterButton.Command);
            badgeClusterButton.Command.Execute(null);
            await viewModel.AgentSkillModal.OpenAsync();
            PumpUi(window);

            Assert.True(viewModel.IsAgentSkillModalOpen);
            AgentSkillModalView modalView = FindSingleDescendant<AgentSkillModalView>(window);
            // 7 detected (claude, cursor, antigravity, gemini via shared ~/.gemini, openclaw, codex, devin) + 7 undetected.
            Assert.Equal(7, viewModel.AgentSkillModal.DetectedItems.Count);
            Assert.Equal(7, viewModel.AgentSkillModal.OtherItems.Count);
            Assert.False(viewModel.AgentSkillModal.IsOtherListVisible);
            Assert.True(viewModel.AgentSkillModal.ShowForceOverwriteOption);
            Assert.False(viewModel.AgentSkillModal.ForceOverwriteModified);

            // Uninstalled unchecked row hides status text (no repetitive "Not installed") and exposes install path only via ToolTip.
            AgentSkillHarnessItemViewModel codexInitial = viewModel.AgentSkillModal.DetectedItems.Single(i => i.HarnessId == "codex");
            Assert.False(codexInitial.ShowStatusIndicator);
            Assert.False(codexInitial.ShowPendingTag);
            Assert.Contains(".codex/skills/sandvisor", codexInitial.PathTooltipText, StringComparison.Ordinal);

            Border codexInitialBorder = modalView.GetVisualDescendants()
                .OfType<Border>()
                .First(b => b.Classes.Contains("AgentSkillHarnessRow")
                    && b.DataContext is AgentSkillHarnessItemViewModel h
                    && h.HarnessId == "codex");
            Assert.Equal(codexInitial.PathTooltipText, ToolTip.GetTip(codexInitialBorder));
            Assert.DoesNotContain(
                codexInitialBorder.GetVisualDescendants().OfType<TextBlock>(),
                tb => string.Equals(tb.Text, codexInitial.DisplayPath, StringComparison.Ordinal));

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(window, captureDir, "agent-skill-02-modal-global-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "agent-skill-02-modal-global-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "agent-skill-02-modal-global-en-light.png");
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
                PumpUi(window);
            }

            // Expand all undetected tools so all 14 LobeHub Color + Lucide icons render and are verified.
            viewModel.AgentSkillModal.ToggleShowUndetectedCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.AgentSkillModal.IsOtherListVisible);
            var renderedHarnessIcons = modalView.GetVisualDescendants().OfType<AgentHarnessIcon>().ToList();
            Assert.Equal(14, renderedHarnessIcons.Count);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                ScrollViewer modalScroll = Assert.IsType<ScrollViewer>(modalView.FindControl<ScrollViewer>("AgentSkillListScrollViewer"));
                modalScroll.Offset = new Vector(0, 460);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "agent-skill-03-modal-all-icons-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "agent-skill-03-modal-all-icons-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                modalScroll.Offset = new Vector(0, 0);
                PumpUi(window);
            }

            // Search "windsurf" finds Devin via search keywords.
            viewModel.AgentSkillModal.SearchQuery = "windsurf";
            PumpUi(window);
            Assert.Single(viewModel.AgentSkillModal.DetectedItems);
            Assert.Equal("devin", viewModel.AgentSkillModal.DetectedItems[0].HarnessId);
            Assert.Empty(viewModel.AgentSkillModal.OtherItems);

            viewModel.AgentSkillModal.ClearSearchCommand.Execute(null);
            PumpUi(window);

            // Verify harness CheckBoxes are non-focusable (prevents Tab+Space desync) and row Border toggles cleanly via Space.
            Border codexRowBorder = modalView.GetVisualDescendants()
                .OfType<Border>()
                .First(b => b.Classes.Contains("AgentSkillHarnessRow")
                    && b.DataContext is AgentSkillHarnessItemViewModel h
                    && h.HarnessId == "codex");
            CheckBox codexCheckBox = codexRowBorder.GetVisualDescendants().OfType<CheckBox>().Single();
            Assert.False(codexCheckBox.Focusable);
            Assert.True(codexRowBorder.Focusable);

            // Check Codex via Space key on row border, check Devin via command, opt into overwriting modified OpenClaw, and Apply.
            AgentSkillHarnessItemViewModel codexItem = viewModel.AgentSkillModal.DetectedItems.Single(i => i.HarnessId == "codex");
            AgentSkillHarnessItemViewModel devinItem = viewModel.AgentSkillModal.DetectedItems.Single(i => i.HarnessId == "devin");
            AgentSkillHarnessItemViewModel openClawItem = viewModel.AgentSkillModal.DetectedItems.Single(i => i.HarnessId == "openclaw");
            codexRowBorder.RaiseEvent(new KeyEventArgs
            {
                RoutedEvent = InputElement.KeyDownEvent,
                Key = Key.Space,
            });
            Assert.True(codexItem.IsSelected);
            Assert.True(codexItem.ShowPendingTag);
            Assert.True(codexItem.IsPendingInstall);
            Assert.False(codexItem.ShowStatusIndicator);
            Assert.Equal(Loc.Instance.AgentSkillPendingInstallTag, codexItem.PendingTagText);

            // Re-invoking OpenAgentSkillModal while already open must NOT wipe unsaved selections.
            viewModel.Settings.OpenAgentSkillModalCommand.Execute(null);
            PumpUi(window);
            Assert.True(codexItem.IsSelected);

            // Unchecking the only modified harness shows "Will remove", hides the overwrite guard, and disarms ForceOverwriteModified.
            viewModel.AgentSkillModal.ForceOverwriteModified = true;
            Assert.True(openClawItem.ShowPendingTag);
            Assert.True(openClawItem.IsPendingOverwrite);
            Assert.Equal(Loc.Instance.AgentSkillPendingOverwriteTag, openClawItem.PendingTagText);

            viewModel.AgentSkillModal.ToggleHarnessCommand.Execute(openClawItem);
            PumpUi(window);
            Assert.True(openClawItem.ShowPendingTag);
            Assert.True(openClawItem.IsPendingRemove);
            Assert.Equal(Loc.Instance.AgentSkillPendingRemoveTag, openClawItem.PendingTagText);
            Assert.False(viewModel.AgentSkillModal.ShowForceOverwriteOption);
            Assert.False(viewModel.AgentSkillModal.ForceOverwriteModified);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(window, captureDir, "agent-skill-02b-modal-pending-tags-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "agent-skill-02b-modal-pending-tags-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
            }

            viewModel.AgentSkillModal.ToggleHarnessCommand.Execute(openClawItem);
            PumpUi(window);
            Assert.True(viewModel.AgentSkillModal.ShowForceOverwriteOption);
            Assert.False(viewModel.AgentSkillModal.ForceOverwriteModified);
            Assert.True(openClawItem.ShowStatusIndicator);
            Assert.False(openClawItem.ShowPendingTag);

            viewModel.AgentSkillModal.ToggleHarnessCommand.Execute(devinItem);
            viewModel.AgentSkillModal.ForceOverwriteModified = true;
            PumpUi(window);
            Assert.True(openClawItem.IsPendingOverwrite);
            Assert.True(viewModel.AgentSkillModal.CanApply);

            await viewModel.AgentSkillModal.ApplyCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.False(viewModel.IsAgentSkillModalOpen);
            Assert.True(File.Exists(Path.Combine(userProfile, ".codex", "skills", "sandvisor", "SKILL.md")));
            Assert.True(File.Exists(Path.Combine(appData, "devin", "skills", "sandvisor", "SKILL.md")));
            Assert.DoesNotContain("local user tweak", await File.ReadAllTextAsync(openClawSkillMd), StringComparison.Ordinal);

            // Settings row now reflects 6 installed tools: 4 clickable mini badges + "+2" overflow + zero attention dots + Manage… label.
            Assert.Equal(4, viewModel.Settings.InstalledAgentBadges.Count);
            Assert.All(viewModel.Settings.InstalledAgentBadges, b => Assert.False(b.HasAttention));
            Assert.True(viewModel.Settings.HasExtraInstalledAgentBadges);
            Assert.Equal("+2", viewModel.Settings.ExtraInstalledAgentBadgesText);
            Assert.Equal(Loc.Instance.SettingsAgentSkillManage, viewModel.Settings.AgentSkillActionButtonText);
            Assert.Single(viewModel.Notifications);
            Assert.Contains("OpenAI Codex", viewModel.Notifications[0].Body, StringComparison.Ordinal);
            Assert.Contains("Devin", viewModel.Notifications[0].Body, StringComparison.Ordinal);
            Assert.Contains("OpenClaw", viewModel.Notifications[0].Body, StringComparison.Ordinal);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(window, captureDir, "agent-skill-04-settings-applied-toast-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "agent-skill-04-settings-applied-toast-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
            }

            // When >4 harnesses are installed and a 5th+ harness (OpenClaw) is modified, it is prioritized into the visible 4 badges.
            await File.AppendAllTextAsync(openClawSkillMd, "\n# post-apply tweak\n");
            await viewModel.Settings.RefreshAgentSkillSummaryAsync();
            PumpUi(window);
            Assert.Equal(4, viewModel.Settings.InstalledAgentBadges.Count);
            Assert.Equal("openclaw", viewModel.Settings.InstalledAgentBadges[0].HarnessId);
            Assert.True(viewModel.Settings.InstalledAgentBadges[0].HasAttention);
            Assert.Equal("+2", viewModel.Settings.ExtraInstalledAgentBadgesText);

            // 5. Re-open modal in Project scope: verify non-sticky ShowUndetected on scope switch, hover InfoTip, invalid path rejection, shared-path sync & deduped write.
            viewModel.Notifications.Clear();
            viewModel.Settings.OpenAgentSkillModalCommand.Execute(null);
            await viewModel.AgentSkillModal.OpenAsync();
            await viewModel.AgentSkillModal.SetProjectScopeCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.True(viewModel.AgentSkillModal.IsOtherListVisible);
            Assert.False(viewModel.AgentSkillModal.ShowUndetected);

            // Returning to Global scope keeps undetected tools collapsed (non-sticky).
            await viewModel.AgentSkillModal.SetGlobalScopeCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.False(viewModel.AgentSkillModal.ShowUndetected);
            Assert.False(viewModel.AgentSkillModal.IsOtherListVisible);

            await viewModel.AgentSkillModal.SetProjectScopeCommand.ExecuteAsync(null);
            PumpUi(window);

            modalView = FindSingleDescendant<AgentSkillModalView>(window);
            InfoTip sharedPathTip = Assert.IsType<InfoTip>(modalView.FindControl<InfoTip>("AgentSkillProjectScopeInfoTip"));
            Assert.True(sharedPathTip.IsEffectivelyVisible);
            Assert.False(viewModel.AgentSkillModal.CanApply);

            // Reject unsafe system folder cleanly without mutating ProjectDirectory.
            await viewModel.AgentSkillModal.SetProjectDirectoryAsync(@"C:\Windows");
            PumpUi(window);
            Assert.False(viewModel.AgentSkillModal.HasProjectDirectory);
            Assert.NotEmpty(viewModel.Notifications);
            viewModel.Notifications.Clear();

            // Select safe isolated project folder and toggle Antigravity -> Codex, OpenClaw, Universal all sync & highlight.
            await viewModel.AgentSkillModal.SetProjectDirectoryAsync(projectDir);
            PumpUi(window);
            Assert.True(viewModel.AgentSkillModal.HasProjectDirectory);
            Assert.Equal(14, viewModel.AgentSkillModal.OtherItems.Count);
            Assert.True(viewModel.AgentSkillModal.IsOtherListVisible);

            AgentSkillHarnessItemViewModel projAgy = viewModel.AgentSkillModal.OtherItems.Single(i => i.HarnessId == "antigravity");
            AgentSkillHarnessItemViewModel projCodex = viewModel.AgentSkillModal.OtherItems.Single(i => i.HarnessId == "codex");
            AgentSkillHarnessItemViewModel projOpenClaw = viewModel.AgentSkillModal.OtherItems.Single(i => i.HarnessId == "openclaw");
            AgentSkillHarnessItemViewModel projUniversal = viewModel.AgentSkillModal.OtherItems.Single(i => i.HarnessId == "universal");

            viewModel.AgentSkillModal.ToggleHarnessCommand.Execute(projAgy);
            PumpUi(window);

            Assert.True(projAgy.IsSelected);
            Assert.True(projCodex.IsSelected);
            Assert.True(projOpenClaw.IsSelected);
            Assert.True(projUniversal.IsSelected);
            Assert.True(projAgy.IsSharedHighlighted);
            Assert.True(projCodex.IsSharedHighlighted);
            Assert.True(projOpenClaw.IsSharedHighlighted);
            Assert.True(projUniversal.IsSharedHighlighted);
            Assert.True(projAgy.ShowSharedAgentsBadge);
            Assert.True(projCodex.ShowSharedAgentsBadge);
            Assert.True(projOpenClaw.ShowSharedAgentsBadge);
            Assert.False(projUniversal.ShowSharedAgentsBadge);
            Assert.True(projAgy.IsPendingInstall);
            Assert.Contains("1", viewModel.AgentSkillModal.DeltaSummaryText, StringComparison.Ordinal);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(window, captureDir, "agent-skill-05-modal-project-scope-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "agent-skill-05-modal-project-scope-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
            }

            await viewModel.AgentSkillModal.ApplyCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.False(viewModel.IsAgentSkillModalOpen);
            Assert.True(File.Exists(Path.Combine(projectDir, ".agents", "skills", "sandvisor", "SKILL.md")));

            // 6. Escape closes modal cleanly.
            viewModel.Settings.OpenAgentSkillModalCommand.Execute(null);
            await viewModel.AgentSkillModal.OpenAsync();
            PumpUi(window);
            Assert.True(viewModel.IsAgentSkillModalOpen);

            window.RaiseEvent(new KeyEventArgs
            {
                RoutedEvent = InputElement.KeyDownEvent,
                Key = Key.Escape,
            });
            PumpUi(window);
            Assert.False(viewModel.IsAgentSkillModalOpen);
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.AllowExit = true;
            window.Close();
            try
            {
                if (Directory.Exists(tempRoot))
                {
                    Directory.Delete(tempRoot, recursive: true);
                }
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }

    [AvaloniaFact]
    public async Task SettingsAndActivitySingleLineMaxActivityCapDayGroupingScrollLazyLoadAndAccessChangeScrub()
    {
        DateTimeOffset now = DateTimeOffset.FromUnixTimeMilliseconds(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        DateTime localTodayDate = now.ToLocalTime().Date;
        DateTimeOffset localTodayStartUtc = new DateTimeOffset(
            localTodayDate,
            TimeZoneInfo.Local.GetUtcOffset(localTodayDate)).ToUniversalTime();
        DateTimeOffset todayEntry1Utc = now.AddMinutes(-12) >= localTodayStartUtc
            ? now.AddMinutes(-12)
            : localTodayStartUtc;
        DateTimeOffset todayEntry2Utc = now.AddMinutes(-35) >= localTodayStartUtc
            ? now.AddMinutes(-35)
            : localTodayStartUtc;
        DateTime localYesterdayAfternoon = localTodayDate.AddDays(-1).AddHours(14);
        DateTimeOffset yesterday = new DateTimeOffset(
            localYesterdayAfternoon,
            TimeZoneInfo.Local.GetUtcOffset(localYesterdayAfternoon)).ToUniversalTime();
        DateTime localOlderDayAfternoon = localTodayDate.AddDays(-3).AddHours(14);
        DateTimeOffset olderDay = new DateTimeOffset(
            localOlderDayAfternoon,
            TimeZoneInfo.Local.GetUtcOffset(localOlderDayAfternoon)).ToUniversalTime();

        // Seed 24 paginated historical entries across Today, Yesterday, and 3 days ago + 1 pinned active op.
        var allServerEntries = new List<ActivityLogEntry>
        {
            new(
                Id: 200,
                TimestampUtc: now,
                Category: ActivityCategory.Sandbox,
                Severity: ActivitySeverity.InProgress,
                Title: "正在运行持久沙盒“ReverseLab”",
                Detail: "已挂载实时共享目录，行为监视运行中",
                TargetId: "sb-reverselab-04",
                IsInProgress: true,
                DiagnosticTrace: "vmId=8f2a91c0\nnetwork=InternetOnly"),
            new(
                Id: 199,
                TimestampUtc: todayEntry1Utc,
                Category: ActivityCategory.Standby,
                Severity: ActivitySeverity.Success,
                Title: "后台快速启动环境已就绪",
                Detail: "模板“Windows 11 默认环境”已完成预热",
                TargetId: "tpl-win11-default"),
            new(
                Id: 198,
                TimestampUtc: todayEntry2Utc,
                Category: ActivityCategory.Network,
                Severity: ActivitySeverity.Warning,
                Title: "VPN 隧道适配器状态变更，已自动重连",
                Detail: "宿主机网关切换，沙盒流量未中断",
                TargetId: "sb-reverselab-04"),
            new(
                Id: 197,
                TimestampUtc: yesterday,
                Category: ActivityCategory.Template,
                Severity: ActivitySeverity.Success,
                Title: "软件模板“DevTools-2026”已完成并锁定",
                Detail: "已生成只读父磁盘",
                TargetId: "tpl-devtools-26"),
            new(
                Id: 196,
                TimestampUtc: yesterday.AddHours(-2),
                Category: ActivityCategory.Sandbox,
                Severity: ActivitySeverity.Error,
                Title: "无法连接“Temp-Installer”的沙盒显示",
                Detail: "显示通道初始化超时",
                TargetId: "sb-temp-9102",
                TitleKey: "AppActivity.DisplayConnectionFailed",
                TitleArgs: ["Temp-Installer"]),
            new(
                Id: 195,
                TimestampUtc: olderDay,
                Category: ActivityCategory.System,
                Severity: ActivitySeverity.Success,
                Title: "已更新至 v1.7.0",
                Detail: "从 v1.6.2 升级至 v1.7.0",
                TargetId: "SandvisorService",
                TitleKey: "Activity.ServiceUpdated",
                TitleArgs: ["v1.7.0"],
                DetailKey: "Activity.ServiceUpdatedDetail",
                DetailArgs: ["v1.6.2", "v1.7.0"]),
        };

        for (int i = 0; i < 18; i++)
        {
            allServerEntries.Add(new ActivityLogEntry(
                Id: 190 - i,
                TimestampUtc: olderDay.AddMinutes(-(i + 1) * 5),
                Category: ActivityCategory.Sandbox,
                Severity: ActivitySeverity.Info,
                Title: $"历史隔离会话 #{190 - i}",
                Detail: "一次性沙盒退出后已自动清理",
                TargetId: $"sb-old-{190 - i}"));
        }

        const int page1Count = 12;
        long serverRevision = 10;
        int tailPageRequests = 0;
        bool activeOpUpdated = false;
        ActivityLogEntry? updatedOpDelta = null;
        bool forceResetResponse = false;
        TaskCompletionSource<IpcResponse?>? pendingTailPageTcs = null;
        TaskCompletionSource<IpcResponse?>? pendingClearTcs = null;

        SandvisorStateDocument seedState = CreateSeedState(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        SandvisorStateDocument state = seedState with
        {
            Settings = seedState.Settings with
            {
                OnboardingCompleted = true,
                MaxActivityStorageMb = 1024,
            },
        };

        var backend = new RecordingBackendClient(state)
        {
            HasAdminAccess = true,
            CustomHandler = (req, _) =>
            {
                if (req.Command == IpcCommands.ClearActivityLog && pendingClearTcs is not null)
                {
                    return pendingClearTcs.Task;
                }

                if (req.Command == IpcCommands.GetActivityLog)
                {
                    if (req.BeforeActivityId.HasValue && req.BeforeActivityTimestampUtcMs.HasValue)
                    {
                        tailPageRequests++;
                        if (pendingTailPageTcs is not null)
                        {
                            return pendingTailPageTcs.Task;
                        }

                        List<ActivityLogEntry> older = allServerEntries
                            .Where(e => !e.IsInProgress
                                && (e.TimestampUtc.ToUnixTimeMilliseconds() < req.BeforeActivityTimestampUtcMs.Value
                                    || (e.TimestampUtc.ToUnixTimeMilliseconds() == req.BeforeActivityTimestampUtcMs.Value
                                        && e.Id < req.BeforeActivityId.Value)))
                            .ToList();
                        return Task.FromResult<IpcResponse?>(new IpcResponse(
                            req.RequestId,
                            Success: true,
                            ActivityEntries: older,
                            HasMoreActivityEntries: false,
                            LatestActivityRevision: serverRevision));
                    }

                    if (req.AfterActivityRevision.HasValue)
                    {
                        if (forceResetResponse)
                        {
                            return Task.FromResult<IpcResponse?>(new IpcResponse(
                                req.RequestId,
                                Success: true,
                                ActivityEntries: [allServerEntries[0]],
                                HasMoreActivityEntries: false,
                                LatestActivityRevision: serverRevision,
                                ActivityResetRequired: true));
                        }

                        if (activeOpUpdated && req.AfterActivityRevision.Value < serverRevision && updatedOpDelta is not null)
                        {
                            return Task.FromResult<IpcResponse?>(new IpcResponse(
                                req.RequestId,
                                Success: true,
                                ActivityEntries: [updatedOpDelta],
                                HasMoreActivityEntries: false,
                                LatestActivityRevision: serverRevision));
                        }

                        return Task.FromResult<IpcResponse?>(new IpcResponse(
                            req.RequestId,
                            Success: true,
                            ActivityEntries: [],
                            HasMoreActivityEntries: false,
                            LatestActivityRevision: serverRevision));
                    }

                    List<ActivityLogEntry> page1 = allServerEntries.Take(page1Count).ToList();
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        req.RequestId,
                        Success: true,
                        ActivityEntries: page1,
                        HasMoreActivityEntries: allServerEntries.Count > page1Count,
                        LatestActivityRevision: serverRevision));
                }

                return Task.FromResult<IpcResponse?>(null);
            },
        };

        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        try
        {
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 1. Settings -> Logging & Diagnostics: single-line Max Activity History row (default 1 GB, zero subtitle).
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);

            SettingsView settingsView = FindSingleDescendant<SettingsView>(window);
            ScrollViewer settingsScroll = Assert.IsType<ScrollViewer>(settingsView.FindControl<ScrollViewer>("SettingsScrollViewer"));
            ComboBox maxActivityCombo = Assert.IsType<ComboBox>(settingsView.FindControl<ComboBox>("MaxActivityStorageComboBox"));

            Assert.Equal(1024, viewModel.Settings.SelectedMaxActivityStorage?.ValueMb);
            Assert.Equal("1 GB", viewModel.Settings.SelectedMaxActivityStorage?.Label);

            // Verify zero subtitle on the MaxActivityStorage row (left column contains only the single PropKey label).
            Grid maxActivityRowGrid = Assert.IsType<Grid>(maxActivityCombo.Parent);
            StackPanel leftLabelPanel = Assert.IsType<StackPanel>(maxActivityRowGrid.Children[0]);
            Assert.Single(leftLabelPanel.Children.OfType<TextBlock>());

            // Settings search indexes Max Activity History cleanly across languages.
            viewModel.Settings.SearchQuery = "活动记录";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowSectionDiagnostics);
            Assert.True(viewModel.Settings.Search.ShowMaxActivityStorage);

            viewModel.Settings.ClearSearchCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(51, viewModel.Settings.Search.MatchCount);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                // Scroll directly to Logging & Diagnostics section for crisp review screenshots.
                settingsScroll.Offset = new Vector(0, 1400);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-activity-settings-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-activity-settings-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
            }

            // Selecting a new cap auto-saves MaxActivityStorageMb via UpdateSettings.
            viewModel.Settings.SelectedMaxActivityStorage = viewModel.Settings.ActivityStorageQuotaOptions.Single(o => o.ValueMb == 512);
            await WaitForConditionAsync(
                () => backend.SentRequests.Any(r => r.Command == IpcCommands.UpdateSettings && r.Settings?.MaxActivityStorageMb == 512),
                window);

            // 2. Navigate to Activity: verify pinned active task has NO day header, completed rows group by day.
            viewModel.NavigateActivityCommand.Execute(null);
            await viewModel.Activity.RefreshFromServiceAsync();
            PumpUi(window);

            Assert.Equal(page1Count, viewModel.Activity.VisibleEntries.Count);
            Assert.True(viewModel.Activity.HasMoreOlder);
            Assert.False(viewModel.Activity.VisibleEntries[0].ShowDayHeader); // Pinned active op
            Assert.True(viewModel.Activity.VisibleEntries[1].ShowDayHeader);
            Assert.Equal(Loc.Instance.ActivityDayToday, viewModel.Activity.VisibleEntries[1].DayHeaderText);
            Assert.Contains(viewModel.Activity.VisibleEntries, e => e.ShowDayHeader && e.DayHeaderText == Loc.Instance.ActivityDayYesterday);

            // Full-date clipboard export includes yyyy-MM-dd.
            string clipText = viewModel.Activity.FormatTimelineForClipboard();
            Assert.Contains(now.ToLocalTime().ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture), clipText, StringComparison.Ordinal);

            // Select active op (opening the 360px detail drawer) and capture Activity screenshots in Light & Dark.
            viewModel.Activity.SelectEntryCommand.Execute(viewModel.Activity.VisibleEntries[0]);
            PumpUi(window);
            Assert.True(viewModel.Activity.HasSelectedEntry);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(window, captureDir, "ui-activity-timeline-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-activity-timeline-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                window.Width = 820;
                window.Height = 560;
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-activity-timeline-compact-light.png", minWidth: 800, minHeight: 540);
                window.Width = 1160;
                window.Height = 700;
                PumpUi(window);
            }

            // 3. Scroll down near bottom of ActivityListBox -> triggers automatic scroll lazy load!
            ActivityView activityView = FindSingleDescendant<ActivityView>(window);
            ListBox activityListBox = Assert.IsAssignableFrom<ListBox>(activityView.FindControl<ListBox>("ActivityListBox"));
            ScrollViewer activityScroll = activityListBox.Scroll as ScrollViewer
                ?? activityListBox.GetVisualDescendants().OfType<ScrollViewer>().First();

            double bottomOffset = Math.Max(0, activityScroll.Extent.Height - activityScroll.Viewport.Height);
            Assert.True(bottomOffset > 0, "Activity list must be scrollable to test scroll-triggered lazy load.");
            activityScroll.Offset = new Vector(0, bottomOffset);
            await WaitForConditionAsync(
                () => tailPageRequests >= 1 && viewModel.Activity.VisibleEntries.Count == allServerEntries.Count,
                window);
            Assert.False(viewModel.Activity.HasMoreOlder);

            // 4. 4s revision delta updates active op in place WITHOUT discarding lazy-loaded Page 2 or closing the detail drawer!
            serverRevision = 11;
            activeOpUpdated = true;
            updatedOpDelta = allServerEntries[0] with
            {
                TimestampUtc = now.AddSeconds(5),
                Detail = "正在运行（已更新实时状态）",
            };
            await viewModel.Activity.RefreshFromServiceAsync();
            PumpUi(window);

            Assert.Equal(allServerEntries.Count, viewModel.Activity.VisibleEntries.Count);
            Assert.True(viewModel.Activity.HasSelectedEntry);
            Assert.Equal(200, viewModel.Activity.SelectedEntry!.SortKey);
            Assert.Equal("正在运行（已更新实时状态）", viewModel.Activity.SelectedEntry.Detail);

            // 5. In-flight LoadMoreOlderAsync is discarded when a ResetRequired full-page replacement completes first.
            viewModel.Activity.ResetServiceWatermark();
            await viewModel.Activity.RefreshFromServiceAsync();
            PumpUi(window);
            Assert.True(viewModel.Activity.HasMoreOlder);

            pendingTailPageTcs = new TaskCompletionSource<IpcResponse?>();
            Task staleLoadMoreTask = viewModel.Activity.LoadMoreOlderAsync();
            Assert.True(viewModel.Activity.IsLoadingMoreOlder);

            serverRevision = 20;
            forceResetResponse = true;
            await viewModel.Activity.RefreshFromServiceAsync();
            PumpUi(window);
            Assert.Single(viewModel.Activity.VisibleEntries);
            Assert.False(viewModel.Activity.IsLoadingMoreOlder);

            // Release the stale tail page -> must NOT resurrect pre-reset rows.
            pendingTailPageTcs.SetResult(new IpcResponse(
                "stale-tail",
                Success: true,
                ActivityEntries: allServerEntries.Skip(page1Count).ToList(),
                HasMoreActivityEntries: true,
                LatestActivityRevision: 10));
            await staleLoadMoreTask;
            PumpUi(window);
            Assert.Single(viewModel.Activity.VisibleEntries);
            Assert.False(viewModel.Activity.HasMoreOlder);
            pendingTailPageTcs = null;
            forceResetResponse = false;

            // 6. ClearAsync completing after navigating away (ReleaseViewItems) does not repopulate VisibleEntries,
            //    even when local client events or admin access changes arrive while Activity is unmounted.
            pendingClearTcs = new TaskCompletionSource<IpcResponse?>();
            Task clearTask = viewModel.Activity.ClearCommand.ExecuteAsync(null);
            viewModel.Activity.ReleaseViewItems();
            viewModel.Activity.RecordClientEvent(
                ActivityCategory.Sandbox,
                ActivitySeverity.Info,
                "后台连接事件",
                isInProgress: false);
            viewModel.Activity.ClearServiceEntriesOnAccessChange();
            PumpUi(window);
            Assert.Empty(viewModel.Activity.VisibleEntries);

            pendingClearTcs.SetResult(new IpcResponse(
                "late-clear",
                Success: true,
                ActivityEntries: [allServerEntries[0]],
                HasMoreActivityEntries: false,
                LatestActivityRevision: 25));
            await clearTask;
            PumpUi(window);
            Assert.Empty(viewModel.Activity.VisibleEntries);
            pendingClearTcs = null;

            // 7. Re-enter Activity, then revoking admin access immediately scrubs server rows & diagnostic traces.
            await viewModel.Activity.RefreshFromServiceAsync();
            PumpUi(window);
            Assert.NotEmpty(viewModel.Activity.VisibleEntries);

            viewModel.HasAdminAccess = false;
            PumpUi(window);
            Assert.Empty(viewModel.Activity.VisibleEntries);
            Assert.False(viewModel.Activity.HasSelectedEntry);
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task SettingsSandboxPerformanceAndSecurityTogglesSearchAndScreenshotsWorkEndToEnd()
    {
        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);

        SandvisorStateDocument seedState = CreateSeedState(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        var backend = new RecordingBackendClient(seedState)
        {
            HasAdminAccess = false,
            AdminSessionRequestHandler = _ => Task.FromResult(false),
        };
        backend.CustomHandler = (req, _) =>
        {
            if (req.Command == IpcCommands.UpdateSettings && req.Settings is not null)
            {
                if (!backend.HasAdminAccess
                    && (req.Settings.TemplateTrimBackgroundServices != seedState.Settings.TemplateTrimBackgroundServices
                        || req.Settings.TemplateDisableSmartAppControl != seedState.Settings.TemplateDisableSmartAppControl))
                {
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        req.RequestId,
                        Success: false,
                        ErrorMessage: "Elevation required.",
                        ErrorCode: IpcErrorCodes.ElevationRequired,
                        HasAdminAccess: false));
                }
            }

            return Task.FromResult<IpcResponse?>(null);
        };

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);

            SettingsView settingsView = FindSingleDescendant<SettingsView>(window);
            ScrollViewer settingsScroll = Assert.IsType<ScrollViewer>(settingsView.FindControl<ScrollViewer>("SettingsScrollViewer"));
            ToggleButton winSecToggle = Assert.IsType<ToggleButton>(settingsView.FindControl<ToggleButton>("DefaultDisableWindowsSecurityToggle"));
            ToggleButton trimToggle = Assert.IsType<ToggleButton>(settingsView.FindControl<ToggleButton>("TemplateTrimBackgroundServicesToggle"));
            ToggleButton sacToggle = Assert.IsType<ToggleButton>(settingsView.FindControl<ToggleButton>("TemplateDisableSmartAppControlToggle"));

            // 1. Performance defaults: Disable Windows Security ON, template optimizations ON.
            Assert.True(viewModel.Settings.DefaultDisableWindowsSecurity);
            Assert.Equal(true, winSecToggle.IsChecked);
            Assert.True(viewModel.Settings.TemplateTrimBackgroundServices);
            Assert.Equal(true, trimToggle.IsChecked);
            Assert.True(viewModel.Settings.TemplateDisableSmartAppControl);
            Assert.Equal(true, sacToggle.IsChecked);

            // Verify Template Defaults section header localization across all 4 locales with zero middot regressions.
            foreach (string lang in new[]
            {
                SandvisorLocalizer.EnglishLanguageCode,
                SandvisorLocalizer.SimplifiedChineseLanguageCode,
                SandvisorLocalizer.TraditionalChineseLanguageCode,
                SandvisorLocalizer.JapaneseLanguageCode,
            })
            {
                SandvisorLocalizer.SetLanguage(lang);
                Assert.False(string.IsNullOrWhiteSpace(Loc.Instance.SettingsSectionTemplateDefaults));
                Assert.DoesNotContain('·', Loc.Instance.SettingsSectionTemplateDefaults);
                Assert.False(string.IsNullOrWhiteSpace(Loc.Instance.SettingsDefaultDisableWindowsSecurityLabel));
                Assert.False(string.IsNullOrWhiteSpace(Loc.Instance.SettingsTemplateTrimBackgroundServicesLabel));
                Assert.False(string.IsNullOrWhiteSpace(Loc.Instance.SettingsTemplateDisableSmartAppControlLabel));
            }

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);

            // Scroll so both Default Sandbox Settings (bottom) and Template Defaults are visible together.
            Border winSecRow = Assert.IsType<Border>(settingsView.FindControl<Border>("DefaultDisableWindowsSecurityRow"));
            Point? winSecPos = winSecRow.TranslatePoint(new Point(0, 0), settingsView);
            double targetOffset = Math.Max(0, (winSecPos?.Y ?? 460) - 240);
            settingsScroll.Offset = new Vector(0, targetOffset);
            PumpUi(window);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(window, captureDir, "ui-perf-settings-default-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-perf-settings-default-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
            }

            // 2. Non-admin toggles Disable Windows Security OFF -> persists without elevation.
            viewModel.Settings.DefaultDisableWindowsSecurity = false;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            Assert.False(backend.CurrentState.Settings.DefaultDisableWindowsSecurity);
            Assert.Equal(false, winSecToggle.IsChecked);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(window, captureDir, "ui-perf-settings-winsec-off-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-perf-settings-winsec-off-zh-dark.png");

                // Restore default ON and capture English Light + Dark and compact 820x560 width to verify zero text truncation.
                viewModel.Settings.DefaultDisableWindowsSecurity = true;
                await viewModel.Settings.WaitForPendingSaveAsync();
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-perf-settings-default-en-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-perf-settings-default-en-dark.png");

                double origWidth = window.Width;
                double origHeight = window.Height;
                window.Width = 820;
                window.Height = 560;
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-perf-settings-default-en-compact-light.png", minWidth: 800, minHeight: 540);
                window.Width = origWidth;
                window.Height = origHeight;
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
                PumpUi(window);
                viewModel.Settings.DefaultDisableWindowsSecurity = false;
                await viewModel.Settings.WaitForPendingSaveAsync();
                PumpUi(window);
            }

            // 3. Sticky search indexes all 3 new rows cleanly across languages.
            viewModel.Settings.SearchQuery = "Smart App Control";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowSectionTemplateDefaults);
            Assert.True(viewModel.Settings.Search.ShowTemplateDisableSmartAppControl);

            viewModel.Settings.SearchQuery = "精简后台服务";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowTemplateTrimBackgroundServices);

            viewModel.Settings.SearchQuery = "Defender";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowDefaultDisableWindowsSecurity);

            viewModel.Settings.SearchQuery = "GPU";
            PumpUi(window);
            Assert.Equal(2, viewModel.Settings.Search.MatchCount);
            Assert.False(viewModel.Settings.Search.ShowDefaultDisableWindowsSecurity);

            viewModel.Settings.ClearSearchCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(51, viewModel.Settings.Search.MatchCount);

            // 4. Non-admin edits to Template Defaults optimization toggles hit ElevationRequired and revert cleanly,
            //    while keeping the user's DefaultDisableWindowsSecurity preference intact.
            viewModel.Settings.TemplateTrimBackgroundServices = false;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.True(viewModel.Settings.TemplateTrimBackgroundServices);
            Assert.True(backend.CurrentState.Settings.TemplateTrimBackgroundServices);
            Assert.False(viewModel.Settings.DefaultDisableWindowsSecurity);

            viewModel.Settings.TemplateDisableSmartAppControl = false;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.True(viewModel.Settings.TemplateDisableSmartAppControl);
            Assert.True(backend.CurrentState.Settings.TemplateDisableSmartAppControl);
            Assert.False(viewModel.Settings.DefaultDisableWindowsSecurity);

            // 5. Elevated admin can toggle both Template Defaults optimization switches and persist them.
            backend.HasAdminAccess = true;
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            viewModel.Settings.TemplateTrimBackgroundServices = false;
            viewModel.Settings.TemplateDisableSmartAppControl = false;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.False(backend.CurrentState.Settings.TemplateTrimBackgroundServices);
            Assert.False(backend.CurrentState.Settings.TemplateDisableSmartAppControl);
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task AppDefaultsSaveThemselvesAndKeepTheirIsolationWhileAppsFollowTheSandbox()
    {
        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);

        SandvisorStateDocument seedState = CreateSeedState(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        var vpnAdapter = new HostVpnAdapterInfo(
            Id: "{11111111-1111-1111-1111-111111111111}",
            Name: "wg0",
            Description: "WireGuard Tunnel",
            IsUp: true,
            IsLikelyVpn: true,
            HasDefaultRoute: true,
            Ipv4Address: "10.66.0.2");
        var backend = new RecordingBackendClient(seedState with
        {
            Settings = seedState.Settings with { DefaultClipboardMode = ClipboardMode.HostToGuestOnly, DefaultBorderAccentHex = "#0F766E" },
        })
        {
            HostVpnAdapters = [vpnAdapter],
        };
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);
            SettingsViewModel settings = viewModel.Settings;
            SettingsView view = FindSingleDescendant<SettingsView>(window);
            StackPanel isolationPanel = Assert.IsType<StackPanel>(view.FindControl<StackPanel>("AppIsolationPanel"));

            // 1. Opening the page saves nothing. Apps follow the sandbox defaults until the user decides otherwise.
            Assert.True(settings.IsAppModeAsk);
            Assert.False(settings.UseSeparateAppIsolation);
            Assert.False(isolationPanel.IsEffectivelyVisible);
            Assert.Null(backend.CurrentState.Settings.AppDefaults);
            ScrollToAppDefaults();
            CaptureInBothThemes("app_defaults_settings_follow");

            // 2. Each row saves itself. The choice for a running app follows the run mode.
            settings.SetAppReclickNewCommand.Execute(null);
            settings.SetAppModePersistCommand.Execute(null);
            view.FindControl<ToggleButton>("AppMonitoringToggle")!.IsChecked = true;
            view.FindControl<ToggleButton>("AppDesktopShortcutToggle")!.IsChecked = false;
            AppDefaultSettings saved = await WaitForSaveAsync();
            Assert.Equal(AppLaunchModePreference.Persistent, saved.LaunchMode);
            Assert.Equal(AppReclickPreference.OpenWindowInSameSandbox, saved.ReclickMode);
            Assert.True(saved.EnableBehaviorMonitoring);
            Assert.False(saved.CreateDesktopShortcut);
            Assert.True(saved.CreateStartMenuShortcut);
            Assert.Null(saved.Isolation);

            // 3. Separate values start from the sandbox defaults, so the switch itself changes nothing for the user.
            settings.SeparateAppIsolationCommand.Execute(null);
            PumpUi(window);
            Assert.True(isolationPanel.IsEffectivelyVisible);
            saved = await WaitForSaveAsync();
            Assert.Equal(ClipboardMode.HostToGuestOnly, saved.Isolation?.ClipboardMode);
            Assert.Equal("#0F766E", saved.Isolation?.BorderAccentHex);

            await settings.SetAppNetworkCustomCommand.ExecuteAsync(null);
            PumpUi(window);
            viewModel.CustomNetworkDialog.NetworkEditor.SelectedVpnAdapter = Assert.Single(
                viewModel.CustomNetworkDialog.NetworkEditor.HostVpnAdapters,
                adapter => adapter.Id == vpnAdapter.Id);
            viewModel.CustomNetworkDialog.ApplyCommand.Execute(null);
            PumpUi(window);
            saved = await WaitForSaveAsync();
            Assert.Equal(NetworkIsolationMode.VpnTunnel, saved.Isolation?.NetworkMode);
            Assert.Equal("wg0", saved.Isolation?.CustomNetworkProfile?.VpnAdapterName);
            Assert.Equal(seedState.Settings.DefaultNetworkMode, backend.CurrentState.Settings.DefaultNetworkMode);
            ScrollToAppDefaults();
            CaptureInBothThemes("app_defaults_settings_separate");

            // 4. Following the sandbox again hides the values and keeps them, also after the app is started again.
            settings.FollowSandboxIsolationCommand.Execute(null);
            PumpUi(window);
            Assert.False(isolationPanel.IsEffectivelyVisible);
            saved = await WaitForSaveAsync();
            Assert.False(saved.UseSeparateIsolation);
            Assert.Equal("wg0", saved.Isolation?.CustomNetworkProfile?.VpnAdapterName);
            using (var restarted = new MainViewModel(backend, rail))
            {
                await restarted.RefreshStateAsync();
                Assert.True(restarted.Settings.IsAppModePersist);
                Assert.True(restarted.Settings.IsAppReclickNew);
                Assert.True(restarted.Settings.AppBehaviorMonitoring);
                Assert.False(restarted.Settings.AppDesktopShortcut);
                Assert.False(restarted.Settings.UseSeparateAppIsolation);
                restarted.Settings.SeparateAppIsolationCommand.Execute(null);
                await restarted.Settings.WaitForPendingSaveAsync();
            }

            await viewModel.RefreshStateAsync();
            Assert.True(settings.UseSeparateAppIsolation);
            Assert.Equal("wg0", settings.AppCustomNetworkProfile?.VpnAdapterName);
            PumpUi(window);

            // 5. A search for a value inside the separate isolation shows its rows with the section.
            settings.SearchQuery = "应用 边框";
            PumpUi(window);
            Assert.Equal(1, settings.Search.MatchCount);
            Assert.True(isolationPanel.IsEffectivelyVisible);
            Assert.False(settings.Search.ShowSectionSandboxDefaults);
            Assert.False(settings.Search.ShowAppLaunchMode);
            CaptureIfRequested(window, captureDir, "app_defaults_settings_search_light.png");
            settings.ClearSearchCommand.Execute(null);
            PumpUi(window);

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            window.Width = 820;
            window.Height = 560;
            PumpUi(window);
            ScrollToAppDefaults();
            CaptureIfRequested(window, captureDir, "app_defaults_settings_compact_en_light.png", minWidth: 800, minHeight: 540);
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.JapaneseLanguageCode);
            PumpUi(window);
            ScrollToAppDefaults();
            CaptureIfRequested(window, captureDir, "app_defaults_settings_compact_ja_light.png", minWidth: 800, minHeight: 540);

            async Task<AppDefaultSettings> WaitForSaveAsync()
            {
                await settings.WaitForPendingSaveAsync();
                PumpUi(window);
                return backend.CurrentState.Settings.EffectiveAppDefaults;
            }

            void ScrollToAppDefaults()
            {
                ScrollViewer scroll = Assert.IsType<ScrollViewer>(view.FindControl<ScrollViewer>("SettingsScrollViewer"));
                TextBlock header = Assert.IsType<TextBlock>(view.FindControl<TextBlock>("AppDefaultsSectionHeader"));
                Point? position = header.TranslatePoint(new Point(0, 0), scroll);
                Assert.NotNull(position);
                scroll.Offset = new Vector(0, scroll.Offset.Y + position.Value.Y - 20);
                PumpUi(window);
            }

            void CaptureInBothThemes(string name)
            {
                CaptureIfRequested(window, captureDir, $"{name}_light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, $"{name}_dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
            }
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task SettingsDefaultUsernameValidatesKeepsDraftAndSavesOnlyWhenApplied()
    {
        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);

        SandvisorStateDocument seedState = CreateSeedState(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        var backend = new RecordingBackendClient(seedState)
        {
            HasAdminAccess = false,
            AdminSessionRequestHandler = _ => Task.FromResult(false),
        };
        backend.CustomHandler = (req, _) => Task.FromResult<IpcResponse?>(
            req.Command == IpcCommands.UpdateSettings
                && !backend.HasAdminAccess
                && !string.Equals(
                    req.Settings?.TemplateGuestUsername,
                    backend.CurrentState.Settings.TemplateGuestUsername,
                    StringComparison.Ordinal)
                ? new IpcResponse(
                    req.RequestId,
                    Success: false,
                    ErrorMessage: "Elevation required.",
                    ErrorCode: IpcErrorCodes.ElevationRequired,
                    HasAdminAccess: false)
                : null);

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);

            SettingsView settingsView = FindSingleDescendant<SettingsView>(window);
            TextBox usernameBox = Assert.IsType<TextBox>(settingsView.FindControl<TextBox>("TemplateGuestUsernameTextBox"));
            Button applyButton = Assert.IsType<Button>(settingsView.FindControl<Button>("TemplateGuestUsernameApplyButton"));
            TextBlock errorText = Assert.IsType<TextBlock>(settingsView.FindControl<TextBlock>("TemplateGuestUsernameErrorText"));

            void TypeUsername(string text)
            {
                usernameBox.Focus();
                usernameBox.SelectAll();
                window.KeyTextInput(text);
                PumpUi(window);
            }

            int CountSettingsRequests() => backend.SentRequests.Count(static r => r.Command == IpcCommands.UpdateSettings);

            void CaptureRow(string fileName, int minWidth = 900, int minHeight = 600)
            {
                if (!string.IsNullOrWhiteSpace(captureDir))
                {
                    PumpUi(window);
                    settingsView.FindControl<Border>("TemplateDisableSmartAppControlRow")!.BringIntoView();
                    viewModel.Notifications.Clear();
                    CaptureIfRequested(window, captureDir, fileName, minWidth, minHeight);
                }
            }

            Assert.Equal("admin", usernameBox.Text);
            Assert.False(applyButton.IsEffectivelyEnabled);
            CaptureRow("default-username-saved-zh-light.png");

            // 1. An unusable name shows the reason in the row and never reaches the service.
            TypeUsername("沙盒用户");
            Assert.False(errorText.IsVisible);
            window.KeyPressQwerty(PhysicalKey.Enter, RawInputModifiers.None);
            PumpUi(window);
            await viewModel.Settings.WaitForPendingSaveAsync();
            Assert.True(errorText.IsVisible);
            Assert.Equal(0, CountSettingsRequests());
            CaptureRow("default-username-invalid-zh-light.png");

            // 2. Typing is only a draft: it clears the error, sends nothing, and survives both a background
            //    refresh with other changed settings and an unrelated setting being saved.
            TypeUsername("casey");
            Assert.False(errorText.IsVisible);
            Assert.True(applyButton.IsEffectivelyEnabled);
            await viewModel.Settings.WaitForPendingSaveAsync();
            Assert.Equal(0, CountSettingsRequests());
            CaptureRow("default-username-draft-zh-light.png");

            viewModel.Settings.DefaultDisableWindowsSecurity = false;
            await viewModel.Settings.WaitForPendingSaveAsync();
            backend.UpdateState(static state => state with
            {
                Settings = state.Settings with { TemplateTrimBackgroundServices = false },
            });
            await viewModel.RefreshStateAsync();
            PumpUi(window);
            Assert.False(viewModel.Settings.TemplateTrimBackgroundServices);
            Assert.Equal("admin", backend.CurrentState.Settings.TemplateGuestUsername);
            Assert.Equal("casey", usernameBox.Text);
            Assert.True(applyButton.IsEffectivelyEnabled);

            // 3. Declining the administrator prompt restores the saved username.
            window.KeyPressQwerty(PhysicalKey.Enter, RawInputModifiers.None);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.Equal("admin", usernameBox.Text);
            Assert.Equal("admin", backend.CurrentState.Settings.TemplateGuestUsername);

            // 4. With administrator access the applied name is saved, and clearing the box restores the default.
            backend.HasAdminAccess = true;
            await viewModel.RefreshStateAsync();
            TypeUsername("casey");
            applyButton.Command!.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.Equal("casey", backend.CurrentState.Settings.TemplateGuestUsername);
            Assert.False(applyButton.IsEffectivelyEnabled);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                CaptureRow("default-username-custom-zh-dark.png");
                TypeUsername("Administrator");
                viewModel.Settings.SaveTemplateGuestUsernameCommand.Execute(null);
                CaptureRow("default-username-invalid-zh-dark.png");

                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                double originalWidth = window.Width;
                double originalHeight = window.Height;
                window.Width = 820;
                window.Height = 560;
                foreach ((string language, string suffix) in new[]
                {
                    (SandvisorLocalizer.EnglishLanguageCode, "en"),
                    (SandvisorLocalizer.JapaneseLanguageCode, "ja"),
                    (SandvisorLocalizer.TraditionalChineseLanguageCode, "zh-tw"),
                })
                {
                    SandvisorLocalizer.SetLanguage(language);
                    CaptureRow($"default-username-invalid-{suffix}-compact-light.png", minWidth: 800, minHeight: 540);
                }

                window.Width = originalWidth;
                window.Height = originalHeight;
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
                PumpUi(window);
            }

            usernameBox.Text = string.Empty;
            viewModel.Settings.SaveTemplateGuestUsernameCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.Equal("admin", backend.CurrentState.Settings.TemplateGuestUsername);
            Assert.Equal("admin", usernameBox.Text);

            viewModel.Settings.SearchQuery = "用户名";
            PumpUi(window);
            Assert.True(viewModel.Settings.Search.ShowTemplateGuestUsername);
            Assert.True(viewModel.Settings.Search.ShowSectionTemplateDefaults);
            Assert.False(viewModel.Settings.Search.ShowTemplateTrimBackgroundServices);
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task SettingsDetectionRowsSearchAndRulePacksModalWorkEndToEnd()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);

        var backend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.EnglishLanguageCode), CreateSeedRunning());
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            viewModel.NavigateSettingsCommand.Execute(null);
            await viewModel.Settings.RefreshDetectionConfigSummaryAsync();
            PumpUi(window);

            SettingsView settingsView = FindSingleDescendant<SettingsView>(window);

            // 1. All 4 detection and AI model rows render cleanly and total Settings search row count is 51.
            Assert.Equal(51, viewModel.Settings.Search.MatchCount);
            Border detectionRulesRow = Assert.IsType<Border>(settingsView.FindControl<Border>("DetectionRulesSettingsRow"));
            Border liveDecisionRow = Assert.IsType<Border>(settingsView.FindControl<Border>("LiveDecisionModelSettingsRow"));
            Border analysisModelRow = Assert.IsType<Border>(settingsView.FindControl<Border>("AnalysisModelSettingsRow"));
            Border strictRedactionRow = Assert.IsType<Border>(settingsView.FindControl<Border>("StrictRedactionSettingsRow"));
            Assert.True(detectionRulesRow.IsEffectivelyVisible);
            Assert.True(liveDecisionRow.IsEffectivelyVisible);
            Assert.True(analysisModelRow.IsEffectivelyVisible);
            Assert.True(strictRedactionRow.IsEffectivelyVisible);

            // 2. Settings sticky search indexes all 4 rows across languages.
            viewModel.Settings.SearchQuery = "rule pack";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowSectionBehaviorAnalysis);
            Assert.True(viewModel.Settings.Search.ShowDetectionRules);

            viewModel.Settings.SearchQuery = "live decision";
            PumpUi(window);
            Assert.Equal(2, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowLiveDecisionModel);
            Assert.True(viewModel.Settings.Search.ShowStrictRedaction);

            viewModel.Settings.SearchQuery = "offline baseline";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowLiveDecisionModel);

            viewModel.Settings.SearchQuery = "analysis model";
            PumpUi(window);
            Assert.Equal(3, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowAnalysisModel);

            viewModel.Settings.SearchQuery = "rule summary";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowAnalysisModel);

            viewModel.Settings.SearchQuery = "dpapi";
            PumpUi(window);
            Assert.Equal(2, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowLiveDecisionModel);
            Assert.True(viewModel.Settings.Search.ShowAnalysisModel);

            viewModel.Settings.SearchQuery = "redaction";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowStrictRedaction);

            viewModel.Settings.ClearSearchCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(51, viewModel.Settings.Search.MatchCount);

            // 3. Open RulePacksModalView via Manage button, inspect JSON preview, toggle a pack, and close.
            Button manageRulesBtn = Assert.IsType<Button>(settingsView.FindControl<Button>("ManageDetectionRulesButton"));
            Assert.NotNull(manageRulesBtn.Command);
            manageRulesBtn.Command.Execute(manageRulesBtn.CommandParameter);
            await viewModel.RulePacksModal.OpenAsync();
            PumpUi(window);

            Assert.True(viewModel.IsRulePacksModalOpen);
            RulePacksModalView rulePacksView = FindSingleDescendant<RulePacksModalView>(window);
            Assert.True(rulePacksView.IsEffectivelyVisible);
            Assert.Equal(5, viewModel.RulePacksModal.RulePacks.Count);

            RulePackRowViewModel communityPack = Assert.Single(
                viewModel.RulePacksModal.RulePacks,
                static p => string.Equals(p.PackId, "community", StringComparison.OrdinalIgnoreCase));
            viewModel.RulePacksModal.InspectRulePackCommand.Execute(communityPack);
            PumpUi(window);
            Assert.True(viewModel.RulePacksModal.IsInspectingRulePack);
            TextBox jsonPreview = Assert.IsType<TextBox>(rulePacksView.FindControl<TextBox>("RulePackJsonInspectorTextBox"));
            Assert.True(jsonPreview.IsEffectivelyVisible);
            Assert.Contains("community", jsonPreview.Text, StringComparison.OrdinalIgnoreCase);

            viewModel.RulePacksModal.CloseRulePackInspectorCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.RulePacksModal.IsShowingRulePackList);

            viewModel.RulePacksModal.CloseCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.IsRulePacksModalOpen);
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task SettingsKeepWindowsInBackgroundTogglePersistsSearchesAndCapturesThemeScreenshots()
    {
        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);

        SandvisorStateDocument seed = CreateSeedState(SandvisorLocalizer.EnglishLanguageCode);
        var backend = new RecordingBackendClient(seed) { HasAdminAccess = false };
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false)
        {
            Width = 1160,
            Height = 700,
        };

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);

            SettingsView settingsView = FindSingleDescendant<SettingsView>(window);
            Border row = Assert.IsType<Border>(settingsView.FindControl<Border>("KeepSandboxWindowsInBackgroundSettingsRow"));
            InfoTip tip = Assert.IsType<InfoTip>(settingsView.FindControl<InfoTip>("KeepSandboxWindowsInBackgroundInfoTip"));
            ToggleButton toggle = Assert.IsType<ToggleButton>(settingsView.FindControl<ToggleButton>("KeepSandboxWindowsInBackgroundToggle"));

            // Tier-1 PropRow contract: title + InfoTip, zero PropSub, default OFF.
            Assert.True(row.IsEffectivelyVisible);
            Assert.DoesNotContain(row.GetVisualDescendants().OfType<TextBlock>(), static tb => tb.Classes.Contains("PropSub"));
            Assert.Equal(Loc.Instance.TipSettingsKeepWindowsInBackground, tip.Tip);
            Assert.False(viewModel.Settings.KeepSandboxWindowsInBackground);
            Assert.Equal(false, toggle.IsChecked);

            // Toggle ON persists per-user without admin elevation and keeps left copy state-invariant.
            toggle.IsChecked = true;
            PumpUi(window);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            Assert.True(viewModel.Settings.KeepSandboxWindowsInBackground);
            Assert.True(backend.CurrentState.Settings.KeepSandboxWindowsInBackground);
            Assert.Equal(Loc.Instance.TipSettingsKeepWindowsInBackground, tip.Tip);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                viewModel.Notifications.Clear();
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "settings-bg-focus-en-light.png");

                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "settings-bg-focus-en-dark.png");

                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "settings-bg-focus-zh-light.png");

                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "settings-bg-focus-zh-dark.png");

                window.Width = 820;
                window.Height = 560;
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "settings-bg-focus-zh-compact-light.png", minWidth: 800, minHeight: 540);

                window.Width = 1160;
                window.Height = 700;
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
                PumpUi(window);
            }

            // Cross-language search indexing.
            viewModel.Settings.SearchQuery = "focus";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowKeepWindowsInBackground);

            viewModel.Settings.SearchQuery = "焦点";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowKeepWindowsInBackground);

            viewModel.Settings.SearchQuery = "バックグラウンド";
            PumpUi(window);
            Assert.True(viewModel.Settings.Search.ShowKeepWindowsInBackground);

            viewModel.Settings.ClearSearchCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(51, viewModel.Settings.Search.MatchCount);
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task SettingsNetworkProxyFlowPersistsGuardsPollingAndRemovesAiModalDuplicate()
    {
        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);

        SandvisorStateDocument seed = CreateSeedState(SandvisorLocalizer.EnglishLanguageCode);
        var backend = new RecordingBackendClient(seed) { HasAdminAccess = false };
        var mirroredSnapshots = new List<Sandvisor.Core.Networking.HostProxySettingsSnapshot>();
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(
            backend,
            rail,
            syncHostProxyMirror: snapshot => mirroredSnapshots.Add(snapshot));
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false)
        {
            Width = 1160,
            Height = 700,
        };

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);

            SettingsView settingsView = FindSingleDescendant<SettingsView>(window);
            Border proxyRow = Assert.IsType<Border>(settingsView.FindControl<Border>("NetworkProxySettingsRow"));
            InfoTip proxyTip = Assert.IsType<InfoTip>(settingsView.FindControl<InfoTip>("NetworkProxyInfoTip"));
            StackPanel customInputPanel = Assert.IsType<StackPanel>(settingsView.FindControl<StackPanel>("NetworkProxyCustomInputPanel"));
            TextBox proxyUrlBox = Assert.IsType<TextBox>(settingsView.FindControl<TextBox>("NetworkProxyUrlTextBox"));
            Button proxySaveBtn = Assert.IsType<Button>(settingsView.FindControl<Button>("NetworkProxySaveButton"));

            // 1. Default System mode: Tier-1 PropRow (title + InfoTip, zero PropSub), custom input collapsed.
            Assert.True(proxyRow.IsEffectivelyVisible);
            Assert.DoesNotContain(proxyRow.GetVisualDescendants().OfType<TextBlock>(), static tb => tb.Classes.Contains("PropSub"));
            Assert.Equal(Loc.Instance.TipSettingsNetworkProxy, proxyTip.Tip);
            Assert.True(viewModel.Settings.IsHostProxySystem);
            Assert.False(customInputPanel.IsVisible);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                viewModel.Notifications.Clear();
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "settings-network-proxy-system-en-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "settings-network-proxy-system-en-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
            }

            // 2. Switching to Custom with empty URL stays a local draft (does not send invalid empty IPC)
            //    and survives both unrelated auto-saves AND 4-second state polls!
            viewModel.Settings.SetHostProxyCustomCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Settings.IsHostProxyCustom);
            Assert.True(customInputPanel.IsVisible);
            Assert.False(proxySaveBtn.IsEnabled);
            Assert.Equal(HostProxyMode.System, backend.CurrentState.Settings.HostProxyMode);

            proxyUrlBox.Text = "127.0.0.1:7890";
            PumpUi(window);
            Assert.True(viewModel.Settings.CanSaveCustomHostProxy);

            // Simulate unrelated setting toggle + state poll while editing custom proxy draft.
            viewModel.Settings.EnableAnimations = false;
            await viewModel.Settings.WaitForPendingSaveAsync();
            await viewModel.RefreshStateAsync();
            PumpUi(window);
            Assert.True(viewModel.Settings.IsHostProxyCustom);
            Assert.Equal("127.0.0.1:7890", viewModel.Settings.HostCustomProxyUrl);
            Assert.Equal(HostProxyMode.System, backend.CurrentState.Settings.HostProxyMode);

            // 3. Invalid URL shows inline error without touching backend; valid URL normalizes and persists!
            viewModel.Settings.HostCustomProxyUrl = "http://user:pass@127.0.0.1:7890";
            PumpUi(window);
            viewModel.Settings.SaveCustomHostProxyCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Settings.HasHostProxyError);
            Assert.Equal(HostProxyMode.System, backend.CurrentState.Settings.HostProxyMode);

            viewModel.Settings.HostCustomProxyUrl = "127.0.0.1:7890";
            PumpUi(window);
            viewModel.Settings.SaveCustomHostProxyCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            Assert.False(viewModel.Settings.HasHostProxyError);
            Assert.Equal(HostProxyMode.Custom, backend.CurrentState.Settings.HostProxyMode);
            Assert.Equal("http://127.0.0.1:7890", backend.CurrentState.Settings.HostCustomProxyUrl);
            Assert.Equal("http://127.0.0.1:7890", viewModel.Settings.HostCustomProxyUrl);
            Assert.False(viewModel.Settings.CanSaveCustomHostProxy);
            Assert.NotEmpty(mirroredSnapshots);
            Assert.Equal(HostProxyMode.Custom, mirroredSnapshots[^1].Mode);
            Assert.Equal("http://127.0.0.1:7890", mirroredSnapshots[^1].CustomProxyUrl);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                viewModel.Notifications.Clear();
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "settings-network-proxy-custom-en-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "settings-network-proxy-custom-en-dark.png");

                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "settings-network-proxy-custom-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "settings-network-proxy-custom-zh-dark.png");

                window.Width = 820;
                window.Height = 560;
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "settings-network-proxy-custom-zh-compact-light.png", minWidth: 800, minHeight: 540);

                window.Width = 1160;
                window.Height = 700;
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
                PumpUi(window);
            }

            // 3b. External proxy update (e.g. via CLI) MUST sync cleanly when Custom UI is NOT dirty,
            //     instead of getting stuck on the old Custom URL.
            await backend.SendAsync(
                new IpcRequest(
                    "ext-cli-proxy-1",
                    IpcCommands.UpdateSettings,
                    Settings: backend.CurrentState.Settings with
                    {
                        HostProxyMode = HostProxyMode.Custom,
                        HostCustomProxyUrl = "http://127.0.0.1:7897",
                    }));
            await viewModel.RefreshStateAsync();
            PumpUi(window);
            Assert.True(viewModel.Settings.IsHostProxyCustom);
            Assert.Equal("http://127.0.0.1:7897", viewModel.Settings.HostCustomProxyUrl);
            Assert.False(viewModel.Settings.IsCustomProxyDirty);

            await backend.SendAsync(
                new IpcRequest(
                    "ext-cli-proxy-2",
                    IpcCommands.UpdateSettings,
                    Settings: backend.CurrentState.Settings with
                    {
                        HostProxyMode = HostProxyMode.System,
                        HostCustomProxyUrl = "http://127.0.0.1:7890",
                    }));
            await viewModel.RefreshStateAsync();
            PumpUi(window);
            Assert.True(viewModel.Settings.IsHostProxySystem);
            Assert.Equal("http://127.0.0.1:7890", viewModel.Settings.HostCustomProxyUrl);

            // 4. Rapid Apply(newUrl) -> Direct while first UpdateSettings IPC is still in flight MUST NOT
            //    clobber the newly applied HostCustomProxyUrl with the stale pre-save URL!
            TaskCompletionSource firstSaveGate = new(TaskCreationOptions.RunContinuationsAsynchronously);
            TaskCompletionSource firstSaveReached = new(TaskCreationOptions.RunContinuationsAsynchronously);
            int gatedSaveSeen = 0;
            backend.CustomHandler = async (req, ct) =>
            {
                if (req.Command == IpcCommands.UpdateSettings
                    && req.Settings?.HostCustomProxyUrl == "http://127.0.0.1:8080"
                    && Interlocked.CompareExchange(ref gatedSaveSeen, 1, 0) == 0)
                {
                    firstSaveReached.TrySetResult();
                    await firstSaveGate.Task.WaitAsync(ct);
                }

                return null;
            };

            viewModel.Settings.SetHostProxyCustomCommand.Execute(null);
            viewModel.Settings.HostCustomProxyUrl = "127.0.0.1:8080";
            PumpUi(window);
            viewModel.Settings.SaveCustomHostProxyCommand.Execute(null);
            await firstSaveReached.Task.WaitAsync(TimeSpan.FromSeconds(5));

            // Click Direct BEFORE the first save IPC finishes!
            viewModel.Settings.SetHostProxyDirectCommand.Execute(null);
            firstSaveGate.TrySetResult();
            await viewModel.Settings.WaitForPendingSaveAsync();
            backend.CustomHandler = null;
            PumpUi(window);

            Assert.True(viewModel.Settings.IsHostProxyDirect);
            Assert.Equal(HostProxyMode.Direct, backend.CurrentState.Settings.HostProxyMode);
            Assert.Equal("http://127.0.0.1:8080", backend.CurrentState.Settings.HostCustomProxyUrl);
            Assert.Equal("http://127.0.0.1:8080", viewModel.Settings.HostCustomProxyUrl);
            Assert.False(customInputPanel.IsVisible);

            // 5. Cross-language Settings search finds Network Proxy row cleanly.
            viewModel.Settings.SearchQuery = "socks5";
            PumpUi(window);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);
            Assert.True(viewModel.Settings.Search.ShowNetworkProxy);
            Assert.True(viewModel.Settings.Search.ShowSectionGeneral);

            viewModel.Settings.SearchQuery = "代理";
            PumpUi(window);
            Assert.True(viewModel.Settings.Search.ShowNetworkProxy);
            Assert.False(viewModel.Settings.Search.ShowStrictRedaction);

            viewModel.Settings.ClearSearchCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(51, viewModel.Settings.Search.MatchCount);
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task DecisionModelAndReportLlmAreConfiguredInSeparateModals()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        var backend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.EnglishLanguageCode), CreateSeedRunning());
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            viewModel.NavigateSettingsCommand.Execute(null);
            await viewModel.Settings.RefreshDetectionConfigSummaryAsync();
            PumpUi(window);

            SettingsViewModel settings = viewModel.Settings;
            AiModelsModalViewModel modal = viewModel.AiModelsModal;
            SettingsView settingsView = FindSingleDescendant<SettingsView>(window);

            // 1. "Add model" in the decision dropdown opens the decision form and never becomes a selection.
            ComboBox decisionPicker = Assert.IsType<ComboBox>(settingsView.FindControl<ComboBox>("LiveDecisionModelComboBox"));
            settingsView.FindControl<Border>("StrictRedactionSettingsRow")!.BringIntoView();
            PumpUi(window);
            decisionPicker.IsDropDownOpen = true;
            PumpUi(window);
            Popup popup = Assert.Single(decisionPicker.GetVisualDescendants().OfType<Popup>());
            Button addButton = Assert.Single(popup.Child!.GetVisualDescendants().OfType<Button>(), static b => b.Classes.Contains("AiModelPickerAdd"));
            CaptureAllStates("settings-picker-open", decisionPicker);
            decisionPicker.ContainerFromIndex(0)!.Focus(NavigationMethod.Tab);
            window.KeyPressQwerty(PhysicalKey.Tab, RawInputModifiers.None);
            PumpUi(window);
            Assert.Same(addButton, TopLevel.GetTopLevel(addButton)!.FocusManager!.GetFocusedElement());
            window.KeyPressQwerty(PhysicalKey.Enter, RawInputModifiers.None);
            PumpUi(window);

            Assert.False(decisionPicker.IsDropDownOpen);
            Assert.True(Assert.Single(settings.DecisionModelOptions).IsBuiltIn);
            Assert.Same(settings.DecisionModelOptions[0], settings.SelectedDecisionModelOption);
            Assert.True(viewModel.IsAiModelsModalOpen);
            Assert.True(modal.IsEditingModelForm);
            Assert.Equal(ModelRoleKind.LiveDecision, modal.Role);
            AiModelsModalView modalView = FindSingleDescendant<AiModelsModalView>(window);
            Assert.Equal("Add live decision model", modalView.FindControl<TextBlock>("AiModelsModalTitleText")!.Text);
            Assert.Equal(7, modal.AvailableProtocols.Count);
            Assert.Equal(
                ["Decision APIs", "General LLM APIs"],
                modal.AvailableProtocols.Select(static p => p.GroupHeader).OfType<string>());
            CaptureAllStates("decision-form");
            ComboBox protocolPicker = Assert.IsType<ComboBox>(modalView.FindControl<ComboBox>("AiModelProtocolComboBox"));
            CaptureAllStates("decision-protocols-open", protocolPicker);
            protocolPicker.IsDropDownOpen = false;

            // 2. A new model becomes the active one for its own role only.
            modal.FormDisplayName = "Team Scorer";
            modal.FormApiKey = "sv-mock-key-1234567890";
            await modal.SaveModelFormCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.False(modal.IsEditingModelForm);
            string decisionId = Assert.Single(backend.ModelProfiles, static p => !p.IsBuiltIn).ProfileId;
            Assert.Equal(decisionId, backend.UserAiPreferences.ActiveDecisionModelProfileId);
            Assert.Null(backend.UserAiPreferences.ActiveAnalysisModelProfileId);
            Assert.Equal("Team Scorer", settings.SelectedDecisionModelOption?.DisplayName);
            Assert.DoesNotContain(
                backend.ModelProfiles,
                static p => string.Equals(p.MaskedApiKey, "sv-mock-key-1234567890", StringComparison.Ordinal));
            CaptureAllStates("decision-list");
            modal.CloseCommand.Execute(null);
            PumpUi(window);

            // 3. The gear on the report row opens a modal without any decision model in it.
            Button manageReportButton = Assert.IsType<Button>(settingsView.FindControl<Button>("ManageReportModelsButton"));
            Assert.Equal("Manage report LLMs", AutomationProperties.GetName(manageReportButton));
            manageReportButton.Command!.Execute(manageReportButton.CommandParameter);
            PumpUi(window);
            modalView = FindSingleDescendant<AiModelsModalView>(window);
            Assert.Equal(ModelRoleKind.AnalysisLlm, modal.Role);
            Assert.Equal("Report LLM", modalView.FindControl<TextBlock>("AiModelsModalTitleText")!.Text);
            Assert.Equal("Built-in rule summary", Assert.Single(modal.Models).DisplayName);
            Assert.True(modal.ShowEmptyCustomHint);
            CaptureAllStates("report-list-empty");

            modal.BeginAddModelCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(4, modal.AvailableProtocols.Count);
            Assert.All(modal.AvailableProtocols, static p => Assert.Null(p.GroupHeader));
            CheckBox allowLan = Assert.IsType<CheckBox>(modalView.FindControl<CheckBox>("AiModelAllowLanCheckBox"));
            Assert.False(allowLan.IsEffectivelyVisible);
            modal.SetFormTransportCommand.Execute("local");
            PumpUi(window);
            Assert.True(allowLan.IsEffectivelyVisible);
            CaptureAllStates("report-form-local");

            // A LAN address entered as a cloud model is rejected, and the option that allows it comes into view unticked.
            modal.SetFormTransportCommand.Execute("cloud");
            modal.FormEndpointUrl = "http://192.168.1.50:11434/v1";
            await modal.SaveModelFormCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.True(modal.IsEditingModelForm);
            Assert.False(string.IsNullOrEmpty(modal.FormTestFeedback));
            Assert.True(allowLan.IsEffectivelyVisible);
            Assert.False(allowLan.IsChecked);

            modal.FormDisplayName = "Local Writer";
            modal.FormEndpointUrl = "http://127.0.0.1:18080/v1";
            modal.FormModelId = "mock-report-v1";
            await modal.SaveModelFormCommand.ExecuteAsync(null);
            PumpUi(window);
            string reportId = Assert.Single(backend.ModelProfiles, static p => p.Role == ModelRoleKind.AnalysisLlm).ProfileId;
            Assert.Equal(new UserAiPreferencesDto(decisionId, reportId, StrictRedaction: false), backend.UserAiPreferences);
            Assert.Equal("Local Writer", settings.SelectedAnalysisModelOption?.DisplayName);

            // 4. Editing keeps the active choice, even when another model is active.
            await settings.ActivateAiModelAsync(ModelRoleKind.AnalysisLlm, null);
            modal.BeginEditModelCommand.Execute(modal.Models[1]);
            modal.FormDisplayName = "Local Writer 2";
            await modal.SaveModelFormCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.Null(backend.UserAiPreferences.ActiveAnalysisModelProfileId);
            Assert.True(settings.SelectedAnalysisModelOption?.IsBuiltIn);
            Assert.Contains(settings.AnalysisModelOptions, static o => o.DisplayName == "Local Writer 2");
            modal.CloseCommand.Execute(null);
            PumpUi(window);

            // 5. The redaction switch on the settings page saves without touching either model choice.
            ToggleButton redactionToggle = Assert.IsType<ToggleButton>(settingsView.FindControl<ToggleButton>("StrictRedactionToggle"));
            redactionToggle.IsChecked = true;
            await WaitForConditionAsync(() => backend.UserAiPreferences.StrictRedaction, window);
            Assert.Equal(decisionId, backend.UserAiPreferences.ActiveDecisionModelProfileId);
            CaptureAllStates("settings-rows");

            // 6. Inspector entry points open the role they belong to. Deleting the active model falls back to the built-in one.
            viewModel.Inspector.OpenAiModelsFromReportCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(ModelRoleKind.AnalysisLlm, modal.Role);
            modal.CloseCommand.Execute(null);
            viewModel.Inspector.ConfigureDecisionModelCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(ModelRoleKind.LiveDecision, modal.Role);
            Assert.False(modal.IsEditingModelForm);
            await modal.DeleteModelCommand.ExecuteAsync(modal.Models[1]);
            PumpUi(window);
            Assert.True(settings.SelectedDecisionModelOption?.IsBuiltIn);
            Assert.True(settings.StrictRedaction);
            modal.CloseCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.IsAiModelsModalOpen);

            // 7. Clicking the scroll bar of a long list does not count as "Add model".
            ModelProfileSummaryDto template = Assert.Single(backend.ModelProfiles, static p => !p.IsBuiltIn);
            backend.ModelProfiles.AddRange(Enumerable.Range(1, 12).Select(i => template with
            {
                ProfileId = $"scorer-{i}",
                DisplayName = $"Scorer {i}",
                Role = ModelRoleKind.LiveDecision,
            }));
            await settings.ReloadAiModelProfilesAsync();
            decisionPicker.IsDropDownOpen = true;
            PumpUi(window);
            RepeatButton scrollBarButton = popup.Child!.GetVisualDescendants().OfType<RepeatButton>().First();
            scrollBarButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            PumpUi(window);
            Assert.True(decisionPicker.IsDropDownOpen);
            Assert.False(viewModel.IsAiModelsModalOpen);
            Assert.True(addButton.IsEffectivelyVisible);
            CaptureAllStates("settings-picker-long", decisionPicker);
            decisionPicker.IsDropDownOpen = false;
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.AllowExit = true;
            window.Close();
        }

        void CaptureAllStates(string name, ComboBox? dropDown = null)
        {
            if (string.IsNullOrWhiteSpace(captureDir))
            {
                return;
            }

            viewModel.Notifications.Clear();
            foreach ((string language, AppThemeMode theme, int width, int height, string suffix) in new[]
            {
                (SandvisorLocalizer.EnglishLanguageCode, AppThemeMode.Light, 1160, 700, "en-light"),
                ("zh-CN", AppThemeMode.Dark, 1160, 700, "zh-dark"),
                ("zh-CN", AppThemeMode.Light, 820, 560, "zh-light-compact"),
            })
            {
                SandvisorLocalizer.SetLanguage(language);
                global::Sandvisor.App.App.ApplyThemeMode(theme);
                window.Width = width;
                window.Height = height;
                PumpUi(window);
                FindSingleDescendant<SettingsView>(window).FindControl<Border>("StrictRedactionSettingsRow")!.BringIntoView();
                PumpUi(window);
                if (dropDown is not null)
                {
                    // Scrolling and resizing close or misplace an open dropdown, so open it again in its final place.
                    dropDown.IsDropDownOpen = false;
                    PumpUi(window);
                    dropDown.IsDropDownOpen = true;
                    PumpUi(window);
                    Assert.True(dropDown.IsDropDownOpen);
                }

                CaptureIfRequested(window, captureDir, $"ai-{name}-{suffix}.png", minWidth: 800, minHeight: 540);
            }

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.Width = 1160;
            window.Height = 700;
            PumpUi(window);
        }
    }

    [AvaloniaFact]
    public async Task AiPreferenceSavesKeepEachOtherAndRevertOnFailure()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        var backend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.EnglishLanguageCode), CreateSeedRunning());
        backend.ModelProfiles.Add(CreateProfile("model-a", ModelRoleKind.LiveDecision, ModelProtocolKind.GeminiDecisions));
        backend.ModelProfiles.Add(CreateProfile("model-b", ModelRoleKind.AnalysisLlm, ModelProtocolKind.OpenAiChat));
        backend.UserAiPreferences = new UserAiPreferencesDto("model-a", "model-b", StrictRedaction: true);
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            SettingsViewModel settings = viewModel.Settings;

            // 0. When the first load fails, nothing is saved and the list that Inspector loaded itself stays.
            viewModel.Inspector.SyncAiModelOptionsFromSettings(backend.UserAiPreferences, backend.ModelProfiles);
            backend.CustomHandler = static (request, _) => Task.FromResult<IpcResponse?>(
                request.Command == IpcCommands.ListModelProfiles
                    ? new IpcResponse(request.RequestId, Success: false, ErrorMessage: "The service is restarting.")
                    : null);
            Assert.False(await settings.ActivateAiModelAsync(ModelRoleKind.AnalysisLlm, null));
            PumpUi(window);
            Assert.Equal("model-b", backend.UserAiPreferences.ActiveAnalysisModelProfileId);
            Assert.Equal(2, viewModel.Inspector.ReportAnalysisModels.Count);
            viewModel.ActiveDialog!.ExecuteCancelCommand.Execute(null);
            Assert.Null(viewModel.ActiveDialog);
            backend.CustomHandler = null;

            // 1. A change made before the settings were ever loaded keeps the other two stored choices.
            Assert.True(await settings.ActivateAiModelAsync(ModelRoleKind.AnalysisLlm, null));
            Assert.Equal(new UserAiPreferencesDto("model-a", null, StrictRedaction: true), backend.UserAiPreferences);
            Assert.True(settings.StrictRedaction);

            // 2. A second change made while the first is still being saved does not undo it, and neither does a reload.
            TaskCompletionSource releaseSave = new(TaskCreationOptions.RunContinuationsAsynchronously);
            backend.CustomHandler = async (request, cancellationToken) =>
            {
                if (request.Command == IpcCommands.SaveUserAiPreferences)
                {
                    await releaseSave.Task.WaitAsync(cancellationToken);
                }

                return null;
            };
            settings.StrictRedaction = false;
            settings.SelectedDecisionModelOption = settings.DecisionModelOptions[0];
            Task reload = settings.RefreshDetectionConfigSummaryAsync();
            PumpUi(window);
            Assert.False(settings.StrictRedaction);
            releaseSave.SetResult();
            await reload;
            PumpUi(window);
            Assert.Equal(new UserAiPreferencesDto(null, null, StrictRedaction: false), backend.UserAiPreferences);
            Assert.False(settings.StrictRedaction);
            Assert.True(settings.SelectedDecisionModelOption?.IsBuiltIn);

            // 3. A rejected save puts the stored choices back and tells the user why.
            backend.CustomHandler = static (request, _) => Task.FromResult<IpcResponse?>(
                request.Command == IpcCommands.SaveUserAiPreferences
                    ? new IpcResponse(request.RequestId, Success: false, ErrorMessage: "The preference store is read-only.")
                    : null);
            settings.StrictRedaction = true;
            await WaitForConditionAsync(() => viewModel.ActiveDialog is not null, window);
            Assert.False(settings.StrictRedaction);
            Assert.False(backend.UserAiPreferences.StrictRedaction);
        }
        finally
        {
            backend.CustomHandler = null;
            window.AllowExit = true;
            window.Close();
        }

        static ModelProfileSummaryDto CreateProfile(string id, ModelRoleKind role, ModelProtocolKind protocol) => new(
            ProfileId: id,
            DisplayName: id,
            Role: role,
            Protocol: protocol,
            BaseUrl: "https://api.example.com/v1",
            ModelId: id,
            HasApiKey: true,
            MaskedApiKey: "sv-…7890",
            AllowPrivateLanGateway: false,
            TimeoutSeconds: 0,
            MaxTokens: 0,
            IsBuiltIn: false);
    }

    [AvaloniaFact]
    public async Task ActivityInitialLoadSkeletonSuppressesEmptyFlashAndIgnoresPollingAsync()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        SandvisorStateDocument seed = CreateSeedState(SandvisorLocalizer.EnglishLanguageCode);
        var backend = new RecordingBackendClient(seed, CreateSeedRunning());
        TaskCompletionSource? activityGate = new(TaskCreationOptions.RunContinuationsAsynchronously);

        backend.CustomHandler = async (req, ct) =>
        {
            if (req.Command == IpcCommands.GetActivityLog && activityGate is not null)
            {
                await activityGate.Task.WaitAsync(ct);
            }

            return null;
        };

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Activity.SetSkeletonTimingsForTesting(TimeSpan.FromMilliseconds(120), TimeSpan.FromMilliseconds(80));

        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 1. Slow cold entry into Activity: suppresses empty state before 120ms, then renders 7-row skeleton.
            viewModel.NavigateActivityCommand.Execute(null);
            Assert.True(viewModel.Activity.IsInitialLoadPending);
            Assert.False(viewModel.Activity.ShowActivityEmptyState);
            Assert.False(viewModel.Activity.ShowInitialLoadingSkeleton);
            PumpUi(window);

            ActivityView activityView = FindSingleDescendant<ActivityView>(window);

            for (int i = 0; i < 40 && !viewModel.Activity.ShowInitialLoadingSkeleton; i++)
            {
                await Task.Delay(20);
                PumpUi(window);
            }

            Assert.True(viewModel.Activity.ShowInitialLoadingSkeleton);
            Assert.True(activityView.FindControl<StackPanel>("ActivityInitialSkeleton")!.IsVisible);
            Assert.False(viewModel.Activity.ShowActivityEmptyState);

            CaptureIfRequested(window, screenshotDir, "skeleton-activity-light.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "skeleton-activity-dark.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);

            // Resolve cold load -> skeleton clears after min-hold and real entries render.
            activityGate.TrySetResult();
            activityGate = null;
            for (int i = 0; i < 60 && (viewModel.Activity.ShowInitialLoadingSkeleton || !viewModel.Activity.ShowActivityList); i++)
            {
                await Task.Delay(20);
                PumpUi(window);
            }

            Assert.False(viewModel.Activity.ShowInitialLoadingSkeleton);
            Assert.True(viewModel.Activity.ShowActivityList);
            Assert.NotEmpty(viewModel.Activity.VisibleEntries);

            // 2. Empty InProgress filter: fast load (<120ms) never flashes skeleton, AND repeated 4s polling never triggers skeleton!
            backend.CustomActivityEntries = [];
            viewModel.Activity.SetFilterInProgressCommand.Execute(null);
            await Task.Delay(20);
            PumpUi(window);
            Assert.False(viewModel.Activity.ShowInitialLoadingSkeleton);
            Assert.True(viewModel.Activity.ShowActivityEmptyState);

            // Simulate slow 4s background poll on empty InProgress tab -> MUST NOT show skeleton again!
            activityGate = new(TaskCreationOptions.RunContinuationsAsynchronously);
            Task pollTask = viewModel.Activity.RefreshFromServiceAsync();
            await Task.Delay(170);
            PumpUi(window);
            Assert.False(viewModel.Activity.ShowInitialLoadingSkeleton);
            Assert.True(viewModel.Activity.ShowActivityEmptyState);
            activityGate.TrySetResult();
            activityGate = null;
            await pollTask;
            PumpUi(window);

            // 3. Filter switch while an active refresh is in flight + local event arrival must NEVER stick the skeleton!
            activityGate = new(TaskCreationOptions.RunContinuationsAsynchronously);
            Task inFlightRefresh = viewModel.Activity.RefreshFromServiceAsync();
            viewModel.Activity.SetFilterIssuesCommand.Execute(null);
            viewModel.Activity.RecordClientEvent(
                ActivityCategory.System,
                ActivitySeverity.Warning,
                "Transient local warning");
            PumpUi(window);
            activityGate.TrySetResult();
            activityGate = null;
            await inFlightRefresh;
            await Task.Delay(170);
            PumpUi(window);
            Assert.False(viewModel.Activity.ShowInitialLoadingSkeleton);
            Assert.True(viewModel.Activity.ShowActivityList);
        }
        finally
        {
            activityGate?.TrySetCanceled();
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.AllowExit = true;
            window.Close();
        }
    }
}
