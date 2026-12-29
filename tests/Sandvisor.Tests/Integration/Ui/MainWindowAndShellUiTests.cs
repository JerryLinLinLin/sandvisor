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
using Avalonia.Controls;
using Avalonia.Controls.Chrome;
using Avalonia.Controls.Primitives;
using Avalonia.Headless;
using Avalonia.Headless.XUnit;
using Avalonia.Input;
using Avalonia.Input.Raw;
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
public sealed class MainWindowAndShellUiTests : AvaloniaUiTestBase
{
    [AvaloniaFact]
    public async Task MainWindowNavigatesAllFourSectionsDeduplicatesTemplatesAndOpensIntegratedNetworkTab()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        var backend = new RecordingBackendClient(CreateSeedState("en-US"), CreateSeedRunning());
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // Default landing view is Home with side-by-side drop composer and real-only template options
            // (zero phantom null-ID or rewritten "Default Template" entries).
            Assert.Equal(NavigationSection.Home, viewModel.CurrentSection);
            Assert.True(viewModel.IsHomeSelected);
            Assert.Equal(2, viewModel.TemplateOptions.Count);
            Assert.All(viewModel.TemplateOptions, static t => Assert.False(string.IsNullOrWhiteSpace(t.TemplateId)));
            Assert.DoesNotContain(
                viewModel.TemplateOptions,
                t => string.Equals(t.DisplayName, Loc.Instance.HomeEnvCleanSystem, StringComparison.OrdinalIgnoreCase));
            Assert.Equal(
                ["Clean System", "Dev Toolchain"],
                viewModel.TemplateOptions.Select(static t => t.DisplayName).ToArray());

            // Startup lazily mounts ONLY HomeView; unvisited views & OnboardingView are absent from the visual tree.
            HomeView homeView = FindSingleDescendant<HomeView>(window);
            Assert.Empty(window.GetVisualDescendants().OfType<AppsView>());
            Assert.Empty(window.GetVisualDescendants().OfType<SandboxesView>());
            Assert.Empty(window.GetVisualDescendants().OfType<InspectorView>());
            Assert.Empty(window.GetVisualDescendants().OfType<BaseImagesView>());
            Assert.Empty(window.GetVisualDescendants().OfType<TemplatesView>());
            Assert.Empty(window.GetVisualDescendants().OfType<ActivityView>());
            Assert.Empty(window.GetVisualDescendants().OfType<SettingsView>());
            Assert.Empty(window.GetVisualDescendants().OfType<OnboardingView>());

            Border? heroDropZone = homeView.FindControl<Border>("HeroDropZone");
            Assert.NotNull(heroDropZone);
            Assert.True(heroDropZone.IsVisible);
            Assert.True(DragDrop.GetAllowDrop(heroDropZone));
            Assert.True(heroDropZone.Bounds.Width > 0 && heroDropZone.Bounds.Height > 0);
            double newModeComposerHeight = heroDropZone.Bounds.Height;

            // Switch Home composer target to Existing and verify drop well heading updates AND height stays fixed.
            viewModel.SetTargetExistingCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.IsTargetExisting);
            Assert.Contains("7-Zip Review Lab", viewModel.HomeDropHeading, StringComparison.Ordinal);
            Assert.True(viewModel.HasSelectedExistingSummary);
            Assert.True(Math.Abs(heroDropZone.Bounds.Height - newModeComposerHeight) <= 2.0);

            viewModel.SetTargetNewCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(Loc.Instance.HomeDropTitle, viewModel.HomeDropHeading);

            // Clicking Custom network on Home opens real configuration dialog and applies custom NAT/Bridge config.
            await viewModel.SetNetworkCustomCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.True(viewModel.IsCustomNetworkDialogOpen);
            viewModel.CustomNetworkDialog.NetworkEditor.SelectModeCommand.Execute("Transparent");
            viewModel.CustomNetworkDialog.ApplyCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.IsCustomNetworkDialogOpen);
            Assert.True(viewModel.IsNetworkCustom);
            Assert.Equal(NetworkIsolationMode.Transparent, viewModel.SelectedNetworkMode);

            // Verify all 8 top-level views lazy-mount cleanly, display exclusively, and heavy Inspector/Activity views unmount on leave.
            (NavigationSection Section, Action Navigate, Func<UserControl> ResolveView)[] transitions =
            [
                (NavigationSection.Home, () => viewModel.NavigateHomeCommand.Execute(null), () => FindSingleDescendant<HomeView>(window)),
                (NavigationSection.Apps, () => viewModel.NavigateAppsCommand.Execute(null), () => FindSingleDescendant<AppsView>(window)),
                (NavigationSection.Sandboxes, () => viewModel.NavigateSandboxesCommand.Execute(null), () => FindSingleDescendant<SandboxesView>(window)),
                (NavigationSection.Inspector, () => viewModel.NavigateInspectorCommand.Execute(null), () => FindSingleDescendant<InspectorView>(window)),
                (NavigationSection.BaseImages, () => viewModel.NavigateBaseImagesCommand.Execute(null), () => FindSingleDescendant<BaseImagesView>(window)),
                (NavigationSection.Templates, () => viewModel.NavigateTemplatesCommand.Execute(null), () => FindSingleDescendant<TemplatesView>(window)),
                (NavigationSection.Activity, () => viewModel.NavigateActivityCommand.Execute(null), () => FindSingleDescendant<ActivityView>(window)),
                (NavigationSection.Settings, () => viewModel.NavigateSettingsCommand.Execute(null), () => FindSingleDescendant<SettingsView>(window)),
                (NavigationSection.Home, () => viewModel.NavigateHomeCommand.Execute(null), () => FindSingleDescendant<HomeView>(window)),
            ];

            for (int i = 0; i < transitions.Length; i++)
            {
                (NavigationSection expectedSection, Action navigate, Func<UserControl> resolveView) = transitions[i];
                navigate();
                PumpUi(window);

                Assert.Equal(expectedSection, viewModel.CurrentSection);
                UserControl activeView = resolveView();
                Assert.True(activeView.IsVisible);
                Assert.True(activeView.Bounds.Width > 0 && activeView.Bounds.Height > 0);

                if (expectedSection != NavigationSection.Inspector)
                {
                    Assert.Empty(window.GetVisualDescendants().OfType<InspectorView>());
                }

                if (expectedSection != NavigationSection.Activity)
                {
                    Assert.Empty(window.GetVisualDescendants().OfType<ActivityView>());
                }
            }

            // Integrated Network tab inside Sandboxes enumerates physical adapters when switched to Transparent.
            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectTabNetworkCommand.Execute(null);
            await viewModel.Sandboxes.NetworkEditor.RefreshPhysicalAdaptersCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.True(viewModel.Sandboxes.IsTabNetwork);
            Assert.Contains(backend.SentRequests, req => req.Command == IpcCommands.EnumerateHostAdapters);
            Assert.Contains(viewModel.Sandboxes.NetworkEditor.HostAdapters, a => string.Equals(a.AdapterName, "Ethernet", StringComparison.Ordinal));
        }
        finally
        {
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task LiveLanguageAndThemeSwitchingUpdateVisualTreeAndPersistSettings()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        var backend = new RecordingBackendClient(CreateSeedState("en-US"));
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            string englishHome = Loc.Instance.NavHome;
            string englishDropTitle = Loc.Instance.HomeDropTitle;

            TextBlock dropTitleBlock = window
                .GetVisualDescendants()
                .OfType<TextBlock>()
                .First(tb => string.Equals(tb.Text, englishDropTitle, StringComparison.Ordinal));

            // Language selector is built dynamically from Auto + SupportedLanguages using native endonyms.
            Assert.Equal(SandvisorLocalizer.SupportedLanguages.Count + 1, viewModel.Settings.LanguageOptions.Count);
            Assert.Equal(SandvisorLocalizer.AutoLanguageCode, viewModel.Settings.LanguageOptions[0].Code);
            Assert.Equal("Follow system", viewModel.Settings.LanguageOptions[0].Label);
            Assert.Equal("English", viewModel.Settings.LanguageOptions.Single(o => o.Code == SandvisorLocalizer.EnglishLanguageCode).Label);
            Assert.Equal("简体中文", viewModel.Settings.LanguageOptions.Single(o => o.Code == SandvisorLocalizer.SimplifiedChineseLanguageCode).Label);

            // Switch live to zh-CN via Settings display language selector — triggers real-time auto-save immediately!
            viewModel.Settings.SelectedLanguageOption = viewModel.Settings.LanguageOptions
                .First(o => string.Equals(o.Code, SandvisorLocalizer.SimplifiedChineseLanguageCode, StringComparison.OrdinalIgnoreCase));
            PumpUi(window);

            Assert.Equal(SandvisorLocalizer.SimplifiedChineseLanguageCode, SandvisorLocalizer.EffectiveLanguage);
            Assert.Equal("跟随系统", viewModel.Settings.LanguageOptions[0].Label);
            Assert.Equal("English", viewModel.Settings.LanguageOptions.Single(o => o.Code == SandvisorLocalizer.EnglishLanguageCode).Label);
            Assert.Equal("简体中文", viewModel.Settings.LanguageOptions.Single(o => o.Code == SandvisorLocalizer.SimplifiedChineseLanguageCode).Label);
            Assert.NotEqual(englishHome, Loc.Instance.NavHome);
            Assert.NotEqual(englishDropTitle, Loc.Instance.HomeDropTitle);
            Assert.Equal(Loc.Instance.HomeDropTitle, dropTitleBlock.Text);

            // Structured Activity timeline entries re-translate live on language switch (fetched on demand when Activity loads).
            await viewModel.Activity.RefreshFromServiceAsync();
            Assert.Contains(
                viewModel.Activity.VisibleEntries,
                e => string.Equals(e.Title, SandvisorLocalizer.Get("Activity.ServiceReady"), StringComparison.Ordinal));

            // Switch to Dark theme — real-time auto-save persists both changes without any Save button!
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            List<IpcRequest> updateRequests = backend.SentRequests
                .Where(r => r.Command == IpcCommands.UpdateSettings)
                .ToList();
            Assert.NotEmpty(updateRequests);
            IpcRequest lastSaveReq = updateRequests[^1];
            Assert.NotNull(lastSaveReq.Settings);
            Assert.Equal("dark", lastSaveReq.Settings.UiTheme);
            Assert.Equal(SandvisorLocalizer.SimplifiedChineseLanguageCode, lastSaveReq.Settings.UiLanguage);

            // Switch back to English + Light cleanly and verify debounced slider auto-save persists cleanly.
            viewModel.Settings.SelectedLanguageOption = viewModel.Settings.LanguageOptions
                .First(o => string.Equals(o.Code, SandvisorLocalizer.EnglishLanguageCode, StringComparison.OrdinalIgnoreCase));
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            viewModel.Settings.ProcessExitGracePeriodSeconds = 60;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            Assert.Equal(SandvisorLocalizer.EnglishLanguageCode, SandvisorLocalizer.EffectiveLanguage);
            Assert.Equal(englishDropTitle, dropTitleBlock.Text);
            SandvisorGlobalSettings finalPersisted = backend.SentRequests.Last(r => r.Command == IpcCommands.UpdateSettings).Settings!;
            Assert.Equal("light", finalPersisted.UiTheme);
            Assert.Equal(60, finalPersisted.ProcessExitGracePeriodSeconds);

            // Settings view must have zero explicit Save button (real-time auto-save only).
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);
            SettingsView settingsView = FindSingleDescendant<SettingsView>(window);
            Assert.DoesNotContain(
                settingsView.GetVisualDescendants().OfType<Button>(),
                b => string.Equals(b.Content as string, Loc.Instance.SettingsSave, StringComparison.Ordinal));
        }
        finally
        {
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task HeadlessSkiaRendersAllFourViewsAndWizardInLightAndDarkWithoutErrors()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        string? outputDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        var backend = new RecordingBackendClient(CreateSeedState("en-US"), CreateSeedRunning());
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            (string ThemeTag, Action ApplyTheme)[] themes =
            [
                ("light", () => viewModel.Settings.SetThemeLightCommand.Execute(null)),
                ("dark", () => viewModel.Settings.SetThemeDarkCommand.Execute(null)),
            ];

            foreach ((string themeTag, Action applyTheme) in themes)
            {
                applyTheme();
                PumpUi(window);

                viewModel.NavigateHomeCommand.Execute(null);
                CaptureIfRequested(window, outputDir, $"home-{themeTag}.png");

                viewModel.NavigateSandboxesCommand.Execute(null);
                viewModel.Sandboxes.SelectTabNetworkCommand.Execute(null);
                CaptureIfRequested(window, outputDir, $"sandboxes-network-{themeTag}.png");

                viewModel.NavigateBaseImagesCommand.Execute(null);
                CaptureIfRequested(window, outputDir, $"base-images-{themeTag}.png");

                viewModel.NavigateTemplatesCommand.Execute(null);
                CaptureIfRequested(window, outputDir, $"templates-{themeTag}.png");

                viewModel.NavigateActivityCommand.Execute(null);
                CaptureIfRequested(window, outputDir, $"activity-{themeTag}.png");

                viewModel.NavigateSettingsCommand.Execute(null);
                CaptureIfRequested(window, outputDir, $"settings-{themeTag}.png");

                viewModel.NavigateHomeCommand.Execute(null);
                viewModel.OpenNewSandboxWizardCommand.Execute(null);
                CaptureIfRequested(window, outputDir, $"wizard-{themeTag}.png");
                viewModel.NewSandboxWizard.CancelCommand.Execute(null);
                PumpUi(window);
            }

            viewModel.Settings.SetThemeLightCommand.Execute(null);
            PumpUi(window);
        }
        finally
        {
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task EphemeralRunningSandboxSynchronizesBetweenHomeSandboxesAndActivityTimeline()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        var backend = new RecordingBackendClient(CreateSeedState("en-US"));
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // Launch an ephemeral sandbox via Home drop well.
            string tempFile = Path.Combine(Path.GetTempPath(), $"sv-test-{Guid.NewGuid():N}.txt");
            await File.WriteAllTextAsync(tempFile, "hello");
            try
            {
                await viewModel.HandleDroppedPathAsync(tempFile);
                PumpUi(window);

                // The running ephemeral sandbox must appear on Home, Home Existing dropdown, AND Sandboxes page.
                Assert.Contains(viewModel.HomeSandboxes, r => r.LifecycleMode == LifecycleMode.Ephemeral && r.IsRunning);
                Assert.Contains(viewModel.ExistingSandboxes, s => s.IsTemporaryEphemeral && s.IsRunning);
                Assert.Contains(viewModel.Sandboxes.Sandboxes, s => s.IsTemporaryEphemeral && s.IsRunning);

                // Activity timeline fetches service + client events on demand when navigated to Activity.
                viewModel.NavigateActivityCommand.Execute(null);
                await viewModel.Activity.RefreshFromServiceAsync();
                PumpUi(window);
                Assert.True(viewModel.Activity.HasEntries);
                Assert.Contains(viewModel.Activity.VisibleEntries, e => e.Title.Contains("Sandvisor service ready", StringComparison.Ordinal));
            }
            finally
            {
                File.Delete(tempFile);
            }
        }
        finally
        {
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task ChooseActivationForwardsOverPipeAndRestoresMinimizedMaximizedWindow()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string sid = ProcessTokenHelper.GetCurrentUserSid();
        string pipeName = $"SandvisorChooseFocusTest_{Guid.NewGuid():N}";

        // Pure --tray invocations skip foreground transfer; interactive --choose / empty invocations do not.
        Assert.True(TrayDaemonHost.IsPureTrayFlagOnly(["--tray"]));
        Assert.False(TrayDaemonHost.IsPureTrayFlagOnly([]));
        Assert.False(TrayDaemonHost.IsPureTrayFlagOnly(["--choose", @"C:\temp\sample.exe"]));

        using var server = new SingleInstanceActivationServer(pipeName, new SecurityIdentifier(sid));
        var receivedTcs = new TaskCompletionSource<IReadOnlyList<string>>(TaskCreationOptions.RunContinuationsAsynchronously);
        server.AttachHandler(args => receivedTcs.TrySetResult(args));

        Assert.True(SingleInstanceActivationServer.TryForwardToExistingInstance(pipeName, ["--choose", @"C:\temp\sample.exe"]));
        IReadOnlyList<string> forwarded = await receivedTcs.Task.WaitAsync(TimeSpan.FromSeconds(3), ct);
        Assert.Equal(["--choose", @"C:\temp\sample.exe"], forwarded);

        // Minimizing a maximized MainWindow and restoring it preserves Maximized state and invokes BringToForeground cleanly.
        var backend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.EnglishLanguageCode));
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, startupArgs: null, ownsViewModel: false, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await window.InitializeAsync();
            PumpUi(window);

            window.WindowState = WindowState.Maximized;
            PumpUi(window);
            window.WindowState = WindowState.Minimized;
            PumpUi(window);

            window.RestoreFromTray();
            PumpUi(window);
            Assert.True(window.IsVisible);
            Assert.Equal(WindowState.Maximized, window.WindowState);

            window.BringToForeground();
            PumpUi(window);
            Assert.True(window.IsVisible);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task FourLanguageUiSwitchingUpdatesDynamicCjkFontsHeadingsAndShortVpnLabelWithScreenshots()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        // 1. Dynamic CJK font resolution prioritizes locale-native UI font per language.
        Avalonia.Media.FontFamily twFont = Sandvisor.App.App.ResolveFontFamilyForLanguage(SandvisorLocalizer.TraditionalChineseLanguageCode);
        Avalonia.Media.FontFamily jaFont = Sandvisor.App.App.ResolveFontFamilyForLanguage(SandvisorLocalizer.JapaneseLanguageCode);
        Avalonia.Media.FontFamily cnFont = Sandvisor.App.App.ResolveFontFamilyForLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        Avalonia.Media.FontFamily enFont = Sandvisor.App.App.ResolveFontFamilyForLanguage(SandvisorLocalizer.EnglishLanguageCode);

        Assert.Equal("Microsoft JhengHei UI", twFont.FamilyNames[1]);
        Assert.Equal("Yu Gothic UI", jaFont.FamilyNames[1]);
        Assert.Equal("Microsoft YaHei UI", cnFont.FamilyNames[1]);
        Assert.Equal("Microsoft YaHei UI", enFont.FamilyNames[1]);

        var onlineWg0 = new HostVpnAdapterInfo(
            Id: "{11111111-1111-1111-1111-111111111111}",
            Name: "wg0",
            Description: "WireGuard Tunnel",
            IsUp: true,
            IsLikelyVpn: true,
            HasDefaultRoute: true,
            Ipv4Address: "10.66.0.2");

        var backend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.EnglishLanguageCode))
        {
            HostVpnAdapters = [onlineWg0],
        };
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false)
        {
            Width = 1160,
            Height = 700,
        };
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // Settings exposes Auto + all 4 languages with native endonyms.
            Assert.Equal(5, viewModel.Settings.LanguageOptions.Count);
            Assert.Equal("English", viewModel.Settings.LanguageOptions.Single(static o => o.Code == SandvisorLocalizer.EnglishLanguageCode).Label);
            Assert.Equal("简体中文", viewModel.Settings.LanguageOptions.Single(static o => o.Code == SandvisorLocalizer.SimplifiedChineseLanguageCode).Label);
            Assert.Equal("繁體中文", viewModel.Settings.LanguageOptions.Single(static o => o.Code == SandvisorLocalizer.TraditionalChineseLanguageCode).Label);
            Assert.Equal("日本語", viewModel.Settings.LanguageOptions.Single(static o => o.Code == SandvisorLocalizer.JapaneseLanguageCode).Label);

            // Select VPN Tunnel (wg0) on Home so the short "VPN" segmented button renders across all 4 locales.
            await viewModel.SetNetworkCustomCommand.ExecuteAsync(null);
            PumpUi(window);
            VpnAdapterOptionItem wg0Option = Assert.Single(
                viewModel.CustomNetworkDialog.NetworkEditor.HostVpnAdapters,
                a => string.Equals(a.Id, onlineWg0.Id, StringComparison.OrdinalIgnoreCase));
            viewModel.CustomNetworkDialog.NetworkEditor.SelectedVpnAdapter = wg0Option;
            viewModel.CustomNetworkDialog.ApplyCommand.Execute(null);
            await viewModel.WaitForPendingHomePreferencesSaveAsync();
            viewModel.Notifications.Clear();
            PumpUi(window);

            HomeView homeView = FindSingleDescendant<HomeView>(window);

            void AssertHomeLocaleState(string expectedLangCode, string expectedHomeHeading, string expectedVpnTitle, Avalonia.Media.FontFamily expectedFont)
            {
                Assert.Equal(expectedLangCode, SandvisorLocalizer.EffectiveLanguage);
                Assert.Equal(expectedHomeHeading, Loc.Instance.NavHome);
                Assert.Equal(expectedHomeHeading, viewModel.CurrentPageTitle);
                Assert.Contains(
                    window.GetVisualDescendants().OfType<TextBlock>(),
                    tb => tb.IsEffectivelyVisible && string.Equals(tb.Text, expectedHomeHeading, StringComparison.Ordinal));

                Assert.Equal("VPN", viewModel.HomeCustomNetworkButtonLabel);
                Assert.NotNull(viewModel.HomeCustomNetworkButtonTooltip);
                Assert.Contains(expectedVpnTitle, viewModel.HomeCustomNetworkButtonTooltip, StringComparison.Ordinal);
                Assert.Contains("wg0", viewModel.HomeCustomNetworkButtonTooltip, StringComparison.Ordinal);

                Button vpnButton = Assert.Single(
                    homeView.GetVisualDescendants().OfType<Button>(),
                    static b => b.IsEffectivelyVisible
                        && string.Equals(b.Content as string, "VPN", StringComparison.Ordinal));
                Assert.True(vpnButton.Bounds.Width > 0 && vpnButton.Bounds.Height > 0);
                Assert.Equal(viewModel.HomeCustomNetworkButtonTooltip, ToolTip.GetTip(vpnButton) as string);

                Avalonia.Media.FontFamily activeFont = Assert.IsType<Avalonia.Media.FontFamily>(Application.Current?.Resources["AppFontFamily"]);
                Assert.Equal(expectedFont, activeFont);
            }

            // en-US (Light)
            AssertHomeLocaleState(SandvisorLocalizer.EnglishLanguageCode, "Home", "VPN Tunnel", enFont);

            // zh-CN (Dark — visual proof matching dark-mode Home VPN short button)
            viewModel.Settings.SelectedLanguageOption = Assert.Single(
                viewModel.Settings.LanguageOptions,
                static o => string.Equals(o.Code, SandvisorLocalizer.SimplifiedChineseLanguageCode, StringComparison.Ordinal));
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            PumpUi(window);
            AssertHomeLocaleState(SandvisorLocalizer.SimplifiedChineseLanguageCode, "主页", "VPN 隧道", cnFont);
            CaptureIfRequested(window, screenshotDir, "r9-home-vpn-short-zh-cn-dark.png");

            // zh-TW (Light)
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            viewModel.Settings.SelectedLanguageOption = Assert.Single(
                viewModel.Settings.LanguageOptions,
                static o => string.Equals(o.Code, SandvisorLocalizer.TraditionalChineseLanguageCode, StringComparison.Ordinal));
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            PumpUi(window);
            AssertHomeLocaleState(SandvisorLocalizer.TraditionalChineseLanguageCode, "首頁", "VPN 通道", twFont);
            CaptureIfRequested(window, screenshotDir, "r9-home-vpn-short-zh-tw-light.png");

            // ja-JP (Light)
            viewModel.Settings.SelectedLanguageOption = Assert.Single(
                viewModel.Settings.LanguageOptions,
                static o => string.Equals(o.Code, SandvisorLocalizer.JapaneseLanguageCode, StringComparison.Ordinal));
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            PumpUi(window);
            AssertHomeLocaleState(SandvisorLocalizer.JapaneseLanguageCode, "ホーム", "VPN トンネル", jaFont);
            CaptureIfRequested(window, screenshotDir, "r9-home-vpn-short-ja-jp-light.png");
        }
        finally
        {
            Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task Round10BackgroundContextMenuSilentTrayAndNativeNotificationsWorkEndToEnd()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        // 1. Silent-in-tray startup classification for background Explorer context-menu flags vs --choose / --toast-activated.
        Assert.True(Sandvisor.App.App.ShouldStartSilentlyInTray(["--run-ephemeral", @"C:\temp\rufus.exe"]));
        Assert.True(Sandvisor.App.App.ShouldStartSilentlyInTray(["--run-ephemeral", @"C:\temp\rufus.exe", @"C:\temp\notes.pdf"]));
        Assert.True(Sandvisor.App.App.ShouldStartSilentlyInTray(["--run-persistent", @"C:\temp\rufus.exe"]));
        Assert.False(Sandvisor.App.App.ShouldStartSilentlyInTray(["--choose", @"C:\temp\rufus.exe"]));
        Assert.False(Sandvisor.App.App.ShouldStartSilentlyInTray([WindowsToastIdentity.ToastActivatedArgument]));
        Assert.False(Sandvisor.App.App.ShouldStartSilentlyInTray(["--tray", WindowsToastIdentity.ToastActivatedArgument]));

        string tempDir = Path.Combine(Path.GetTempPath(), $"SandvisorR10Notify_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string file1 = Path.Combine(tempDir, "rufus.exe");
        string file2 = Path.Combine(tempDir, "notes.pdf");
        await File.WriteAllTextAsync(file1, "exe-stub");
        await File.WriteAllTextAsync(file2, "pdf-stub");

        try
        {
            var backend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.EnglishLanguageCode));
            using var rail = new RecordingRailSessionController();
            var nativeNotifications = new RecordingNativeNotificationService
            {
                IsMainWindowFocused = false,
            };

            using var viewModel = new MainViewModel(backend, rail, nativeNotifications)
            {
                HomeLaunchResetDelayMs = 0,
                ActivationBatchDelayMs = 15,
                LaunchReadinessTimeout = TimeSpan.FromMilliseconds(250),
                WindowlessProcessGrace = TimeSpan.FromMilliseconds(50),
                LaunchReadinessPollInterval = TimeSpan.FromMilliseconds(25),
            };

            await viewModel.RefreshStateAsync();

            // 2. Multi-file --run-ephemeral sends ONE batched LaunchSandboxRequest, shows a live progress toast,
            // advances in place with monotonic sequence numbers, and replaces the same tag/group upon completion.
            await viewModel.HandleStartupArgumentsAsync(["--run-ephemeral", file1, file2]);

            IpcRequest batchedLaunchReq = Assert.Single(
                backend.SentRequests,
                static r => r.Command == IpcCommands.LaunchSandbox);
            Assert.NotNull(batchedLaunchReq.Launch);
            Assert.Equal(LifecycleMode.Ephemeral, batchedLaunchReq.Launch.LifecycleMode);
            Assert.Equal(file1, batchedLaunchReq.Launch.TargetPath, StringComparer.OrdinalIgnoreCase);
            Assert.NotNull(batchedLaunchReq.Launch.AdditionalTargetPaths);
            string additionalPath = Assert.Single(batchedLaunchReq.Launch.AdditionalTargetPaths);
            Assert.Equal(file2, additionalPath, StringComparer.OrdinalIgnoreCase);

            string expectedMultiLabel = Loc.FormatApp("Notify.MultiTargetFormat", "rufus.exe", 2);
            Assert.True(nativeNotifications.ProgressUpdates.Count >= 2);

            RecordedProgressNotification initialProgress = nativeNotifications.ProgressUpdates[0];
            Assert.True(initialProgress.IsInitial);
            Assert.Equal(1u, initialProgress.SequenceNumber);
            Assert.Equal(Loc.Instance.NotifyStartingTitle, initialProgress.Title);
            Assert.Equal(expectedMultiLabel, initialProgress.TargetLabel);
            Assert.Equal(Loc.Instance.HomeLaunchStepPreparing, initialProgress.StatusText);
            Assert.Contains("rufus.exe", initialProgress.TargetLabel, StringComparison.Ordinal);
            Assert.DoesNotContain(tempDir, initialProgress.TargetLabel, StringComparison.OrdinalIgnoreCase);
            Assert.False(string.IsNullOrWhiteSpace(initialProgress.Tag));
            Assert.False(string.IsNullOrWhiteSpace(initialProgress.Group));

            RecordedProgressNotification lastProgress = nativeNotifications.ProgressUpdates[^1];
            Assert.False(lastProgress.IsInitial);
            Assert.Equal(initialProgress.Tag, lastProgress.Tag);
            Assert.Equal(initialProgress.Group, lastProgress.Group);
            Assert.True(lastProgress.SequenceNumber > initialProgress.SequenceNumber);
            Assert.True(lastProgress.ProgressValue > initialProgress.ProgressValue);
            Assert.Equal(Loc.Instance.HomeLaunchStepLaunching, lastProgress.StatusText);

            RecordedNativeNotification startedNotif = Assert.Single(nativeNotifications.Notifications);
            Assert.Equal(NativeNotificationSeverity.Info, startedNotif.Severity);
            Assert.Equal(Loc.Instance.NotifyStartedTitle, startedNotif.Title);
            Assert.Equal(expectedMultiLabel, startedNotif.Message);
            Assert.Equal(initialProgress.Tag, startedNotif.Tag);
            Assert.Equal(initialProgress.Group, startedNotif.Group);
            Assert.False(string.IsNullOrWhiteSpace(startedNotif.SandboxIdToOpen));

            // 3. Background launch returning a WarningMessage replaces the progress toast with a merged Warning completion.
            nativeNotifications.ClearAll();
            backend.LaunchWarningMessage = "VPN adapter offline; isolated in Air-Gapped mode.";
            await viewModel.HandleStartupArgumentsAsync(["--run-persistent", file1]);
            backend.LaunchWarningMessage = null;

            Assert.True(nativeNotifications.ProgressUpdates.Count >= 2);
            Assert.Equal("rufus.exe", nativeNotifications.ProgressUpdates[0].TargetLabel);

            RecordedNativeNotification warningCompletion = Assert.Single(nativeNotifications.Notifications);
            Assert.Equal(NativeNotificationSeverity.Warning, warningCompletion.Severity);
            Assert.Equal(Loc.Instance.NotifyStartedTitle, warningCompletion.Title);
            Assert.Equal(nativeNotifications.ProgressUpdates[0].Tag, warningCompletion.Tag);
            Assert.Equal(nativeNotifications.ProgressUpdates[0].Group, warningCompletion.Group);
            Assert.Contains("rufus.exe", warningCompletion.Message, StringComparison.Ordinal);
            Assert.Contains("VPN adapter offline; isolated in Air-Gapped mode.", warningCompletion.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(tempDir, warningCompletion.Message, StringComparison.OrdinalIgnoreCase);
            Assert.False(string.IsNullOrWhiteSpace(warningCompletion.SandboxIdToOpen));

            // 4. Failing background launch replaces the progress toast in place with an Error notification.
            nativeNotifications.ClearAll();
            backend.CustomHandler = (req, _) =>
            {
                if (req.Command == IpcCommands.LaunchSandbox)
                {
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        req.RequestId,
                        Success: false,
                        ErrorMessage: "Guest compute system failed to start."));
                }

                return Task.FromResult<IpcResponse?>(null);
            };

            await viewModel.HandleStartupArgumentsAsync(["--run-ephemeral", file1]);

            RecordedProgressNotification failedLaunchProgress = Assert.Single(nativeNotifications.ProgressUpdates);
            Assert.True(failedLaunchProgress.IsInitial);
            RecordedNativeNotification failureNotif = Assert.Single(nativeNotifications.Notifications);
            Assert.Equal(NativeNotificationSeverity.Error, failureNotif.Severity);
            Assert.Equal(Loc.Instance.NotifyFailedTitle, failureNotif.Title);
            Assert.Equal("Guest compute system failed to start.", failureNotif.Message);
            Assert.Equal(failedLaunchProgress.Tag, failureNotif.Tag);
            Assert.Equal(failedLaunchProgress.Group, failureNotif.Group);

            // 5. When main window is focused by the user, ZERO native notifications or progress toasts are emitted.
            backend.CustomHandler = null;
            nativeNotifications.ClearAll();
            nativeNotifications.IsMainWindowFocused = true;

            await viewModel.HandleStartupArgumentsAsync(["--run-ephemeral", file1]);

            Assert.Empty(nativeNotifications.ProgressUpdates);
            Assert.Empty(nativeNotifications.Notifications);
            Assert.Empty(nativeNotifications.RemovedNotifications);

            // 6. If the user focuses the main window before a background launch finishes, the progress toast is removed cleanly.
            nativeNotifications.ClearAll();
            nativeNotifications.IsMainWindowFocused = false;
            backend.CustomHandler = (req, _) =>
            {
                if (req.Command == IpcCommands.LaunchSandbox)
                {
                    nativeNotifications.IsMainWindowFocused = true;
                }

                return Task.FromResult<IpcResponse?>(null);
            };

            await viewModel.HandleStartupArgumentsAsync(["--run-ephemeral", file1]);

            Assert.NotEmpty(nativeNotifications.ProgressUpdates);
            Assert.Empty(nativeNotifications.Notifications);
            (string removedTag, string removedGroup) = Assert.Single(nativeNotifications.RemovedNotifications);
            Assert.Equal(nativeNotifications.ProgressUpdates[0].Tag, removedTag);
            Assert.Equal(nativeNotifications.ProgressUpdates[0].Group, removedGroup);

            // 7. Foreground launch where the newly spawned RAIL window takes foreground focus must NOT pop
            // a redundant native completion toast and must still display the in-app completion + warning toasts.
            backend.CustomHandler = null;
            nativeNotifications.ClearAll();
            viewModel.Notifications.Clear();
            nativeNotifications.IsMainWindowFocused = true;
            nativeNotifications.FocusedRailSandboxId = null;
            backend.LaunchWarningMessage = "VPN adapter offline; isolated in Air-Gapped mode.";

            void OnRailWindowCreated(string sandboxId, int count)
            {
                if (count > 0)
                {
                    nativeNotifications.IsMainWindowFocused = false;
                    nativeNotifications.FocusedRailSandboxId = sandboxId;
                }
            }

            rail.WindowCountChanged += OnRailWindowCreated;
            try
            {
                await viewModel.HandleDroppedPathsAsync([file1]);
            }
            finally
            {
                rail.WindowCountChanged -= OnRailWindowCreated;
                backend.LaunchWarningMessage = null;
                nativeNotifications.FocusedRailSandboxId = null;
            }

            Assert.Empty(nativeNotifications.ProgressUpdates);
            Assert.Empty(nativeNotifications.Notifications);
            Assert.Empty(nativeNotifications.RemovedNotifications);
            Assert.Contains(
                viewModel.Notifications,
                static n => n.Severity == ToastSeverity.Warning
                    && n.Body.Contains("VPN adapter offline; isolated in Air-Gapped mode.", StringComparison.Ordinal));
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                try
                {
                    Directory.Delete(tempDir, recursive: true);
                }
                catch (IOException)
                {
                    // Best-effort cleanup of temp launch files.
                }
            }
        }
    }

    [AvaloniaFact]
    public async Task HostSecurityUacLeaseRetryTrayRevokeAndMultiUserAdminViewWorkCleanly()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        // 1. Real NamedPipeBackendClient transparent UAC lease retry, cancel handling, concurrent serialization, and revoke.
        string pipeName = $"Sandvisor.SecurityRetry.{Guid.NewGuid():N}";
        var currentUserSid = new SecurityIdentifier(ProcessTokenHelper.GetCurrentUserSid());
        using var serverCts = CancellationTokenSource.CreateLinkedTokenSource(ct);

        bool adminLeaseGranted = false;
        List<IpcRequest> pipeRequests = [];
        List<Task> connectionTasks = [];
        object pipeSync = new();
        TaskCompletionSource<bool>? bothConcurrentReceived = null;

        // Pre-bind the initial server pipe synchronously and serve persistent multi-request
        // connections concurrently (matching NamedPipeIpcServer) so NamedPipeBackendClient's
        // idle connection pool never races with a single-request server closing mid-write.
        NamedPipeServerStream? pendingPipe = PipeSecurityHelper.CreateAuthenticatedServerPipe(
            pipeName,
            allowedUserSid: currentUserSid);

        Task pipeServerTask = Task.Run(async () =>
        {
            async Task HandleConnectionAsync(NamedPipeServerStream connPipe)
            {
                await using (connPipe)
                {
                    try
                    {
                        while (!serverCts.IsCancellationRequested && connPipe.IsConnected)
                        {
                            IpcRequest? req = await IpcFraming.ReceiveAsync(
                                connPipe,
                                SandvisorIpcJsonContext.Default.IpcRequest,
                                serverCts.Token);
                            if (req is null)
                            {
                                break;
                            }

                            // Verify client connected with Impersonation level so service-side RunAsClient works
                            // (Windows requires at least one read before ImpersonateNamedPipeClient).
                            bool impersonationSucceeded = false;
                            connPipe.RunAsClient(() => impersonationSucceeded = true);
                            Assert.True(impersonationSucceeded);

                            IpcResponse resp;
                            lock (pipeSync)
                            {
                                pipeRequests.Add(req);
                                if (string.Equals(req.Command, IpcCommands.RevokeAdminSession, StringComparison.Ordinal))
                                {
                                    adminLeaseGranted = false;
                                    resp = new IpcResponse(req.RequestId, Success: true, HasAdminAccess: false);
                                }
                                else if (!adminLeaseGranted)
                                {
                                    resp = new IpcResponse(
                                        req.RequestId,
                                        Success: false,
                                        ErrorMessage: "Administrator elevation required.",
                                        ErrorCode: IpcErrorCodes.ElevationRequired,
                                        HasAdminAccess: false);
                                }
                                else
                                {
                                    resp = new IpcResponse(req.RequestId, Success: true, HasAdminAccess: true);
                                }

                                if (bothConcurrentReceived is not null
                                    && pipeRequests.Any(static r => r.RequestId == "req-concurrent-a")
                                    && pipeRequests.Any(static r => r.RequestId == "req-concurrent-b"))
                                {
                                    bothConcurrentReceived.TrySetResult(true);
                                }
                            }

                            await IpcFraming.SendAsync(connPipe, resp, SandvisorIpcJsonContext.Default.IpcResponse, serverCts.Token);
                        }
                    }
                    catch (Exception ex) when (ex is OperationCanceledException or IOException or EndOfStreamException)
                    {
                        // Client closed pooled connection or server shut down.
                    }
                }
            }

            try
            {
                while (!serverCts.IsCancellationRequested)
                {
                    NamedPipeServerStream serverPipe = pendingPipe
                        ?? PipeSecurityHelper.CreateAuthenticatedServerPipe(pipeName, allowedUserSid: currentUserSid);
                    pendingPipe = null;

                    bool handedOff = false;
                    try
                    {
                        await serverPipe.WaitForConnectionAsync(serverCts.Token);
                        if (!serverCts.IsCancellationRequested)
                        {
                            pendingPipe = PipeSecurityHelper.CreateAuthenticatedServerPipe(
                                pipeName,
                                allowedUserSid: currentUserSid);
                        }

                        Task connTask = Task.Run(() => HandleConnectionAsync(serverPipe), CancellationToken.None);
                        handedOff = true;
                        lock (pipeSync)
                        {
                            connectionTasks.Add(connTask);
                        }
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                    finally
                    {
                        if (!handedOff)
                        {
                            await serverPipe.DisposeAsync();
                        }
                    }
                }
            }
            finally
            {
                if (pendingPipe is not null)
                {
                    await pendingPipe.DisposeAsync();
                    pendingPipe = null;
                }

                Task[] activeConnections;
                lock (pipeSync)
                {
                    activeConnections = [.. connectionTasks];
                }

                if (activeConnections.Length > 0)
                {
                    await Task.WhenAll(activeConnections);
                }
            }
        }, CancellationToken.None);

        try
        {
            int elevationCalls = 0;
            bool approveNextElevation = false;
            TaskCompletionSource<bool>? elevationGateRelease = null;

            using var pipeClient = new NamedPipeBackendClient(
                pipeName,
                requestAdminElevationAsync: async token =>
                {
                    Interlocked.Increment(ref elevationCalls);
                    TaskCompletionSource<bool>? gate = elevationGateRelease;
                    if (gate is not null)
                    {
                        await gate.Task.WaitAsync(token);
                    }

                    bool approved = approveNextElevation;
                    if (approved)
                    {
                        lock (pipeSync)
                        {
                            adminLeaseGranted = true;
                        }
                    }

                    return approved;
                });

            SandvisorGlobalSettings toggledSettings = new SandvisorGlobalSettings(SandvisorConstants.DefaultDataRoot) with
            {
                EnableWarmStandby = false,
            };

            // 1a. Cancelled UAC returns ElevationRequired cleanly without retrying.
            IpcResponse cancelledResp = await pipeClient.SendAsync(
                new IpcRequest("req-uac-cancel", IpcCommands.UpdateSettings, Settings: toggledSettings),
                ct);
            Assert.False(cancelledResp.Success);
            Assert.Equal(IpcErrorCodes.ElevationRequired, cancelledResp.ErrorCode);
            Assert.Equal(1, Volatile.Read(ref elevationCalls));
            lock (pipeSync)
            {
                Assert.Single(pipeRequests, static r => r.RequestId == "req-uac-cancel");
            }

            // 1b. Approved UAC retries the EXACT same request once and succeeds.
            approveNextElevation = true;
            IpcResponse retriedResp = await pipeClient.SendAsync(
                new IpcRequest("req-uac-retry", IpcCommands.UpdateSettings, Settings: toggledSettings),
                ct);
            Assert.True(retriedResp.Success);
            Assert.True(retriedResp.HasAdminAccess);
            Assert.Equal(2, Volatile.Read(ref elevationCalls));
            lock (pipeSync)
            {
                List<IpcRequest> matching = pipeRequests.Where(static r => r.RequestId == "req-uac-retry").ToList();
                Assert.Equal(2, matching.Count);
                Assert.All(matching, static r =>
                {
                    Assert.Equal(IpcCommands.UpdateSettings, r.Command);
                    Assert.NotNull(r.Settings);
                    Assert.False(r.Settings.EnableWarmStandby);
                });
            }

            // 1c. RevokeAdminSession clears server lease.
            await pipeClient.RevokeAdminSessionAsync(ct);
            lock (pipeSync)
            {
                Assert.False(adminLeaseGranted);
                Assert.Contains(pipeRequests, static r => r.Command == IpcCommands.RevokeAdminSession);
            }

            // 1d. Concurrent ElevationRequired calls serialize behind _elevationGate so only ONE UAC prompt fires.
            int elevationBeforeConcurrent = Volatile.Read(ref elevationCalls);
            bothConcurrentReceived = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            elevationGateRelease = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            Task<IpcResponse> concurrentA = pipeClient.SendAsync(
                new IpcRequest("req-concurrent-a", IpcCommands.UpdateSettings, Settings: toggledSettings),
                ct);
            Task<IpcResponse> concurrentB = pipeClient.SendAsync(
                new IpcRequest("req-concurrent-b", IpcCommands.UpdateSettings, Settings: toggledSettings),
                ct);
            await bothConcurrentReceived.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
            elevationGateRelease.TrySetResult(true);
            IpcResponse[] concurrentResults = await Task.WhenAll(concurrentA, concurrentB);
            elevationGateRelease = null;
            bothConcurrentReceived = null;

            Assert.All(concurrentResults, static r => Assert.True(r.Success));
            Assert.Equal(elevationBeforeConcurrent + 1, Volatile.Read(ref elevationCalls));
        }
        finally
        {
            await serverCts.CancelAsync();
            try
            {
                await pipeServerTask;
            }
            catch (OperationCanceledException)
            {
            }
        }

        // 2-4. Headless UI verification for graceful UAC cancel revert, Settings OpenDataFolder removal,
        //      Multi-user Admin View shield button, and Hide-to-Tray admin lease revocation.
        DateTimeOffset now = DateTimeOffset.UtcNow;
        SandvisorStateDocument seedState = CreateSeedState(SandvisorLocalizer.EnglishLanguageCode);
        var otherUserSandbox = new SandboxProfile(
            Id: "sbx-other-user",
            Name: "Colleague Sandbox",
            TemplateId: "tpl-clean",
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: @"C:\ProgramData\Sandvisor\Sandboxes\sbx-other-user\disk.vhdx",
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#10B981",
            PinnedOnHome: false,
            CreatedAtUtc: now,
            LastUsedAtUtc: now,
            OwnerSid: "S-1-5-21-9999-8888-7777-1002");

        var backend = new RecordingBackendClient(seedState)
        {
            HasAdminAccess = false,
            HasOtherUsersResources = false,
        };
        backend.AdminSessionRequestHandler = _ =>
        {
            backend.UpdateState(s => s.Sandboxes.Any(x => x.Id == otherUserSandbox.Id)
                ? s
                : s with { Sandboxes = [.. s.Sandboxes, otherUserSandbox] });
            return Task.FromResult(true);
        };

        var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false)
        {
            HideToTrayOnClose = true,
        };

        try
        {
            window.Show();
            await window.InitializeAsync();
            PumpUi(window);

            // 2. UAC cancel on EnableWarmStandby reverts cleanly with calm toast and NO error modal dialog.
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.Settings.EnableWarmStandby);
            backend.CustomHandler = (req, _) =>
            {
                if (req.Command == IpcCommands.UpdateSettings)
                {
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        req.RequestId,
                        Success: false,
                        ErrorMessage: "Administrator elevation required.",
                        ErrorCode: IpcErrorCodes.ElevationRequired));
                }

                return Task.FromResult<IpcResponse?>(null);
            };

            viewModel.Settings.EnableWarmStandby = false;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            Assert.True(viewModel.Settings.EnableWarmStandby);
            Assert.False(viewModel.HasActiveDialog);
            Assert.Contains(
                viewModel.Notifications,
                static t => !t.IsError && string.Equals(t.Body, Loc.Instance.CommonElevationCancelled, StringComparison.Ordinal));
            backend.CustomHandler = null;

            // 4. OpenDataFolder command & button are removed from SettingsView while ExportDiagnostics remains intact.
            Assert.Null(typeof(SettingsViewModel).GetProperty("OpenDataFolderCommand"));
            SettingsView settingsView = Assert.Single(window.GetVisualDescendants().OfType<SettingsView>());
            List<Button> settingsButtons = settingsView.GetVisualDescendants().OfType<Button>().ToList();

            Assert.DoesNotContain(
                settingsButtons,
                static b => b.GetVisualDescendants().OfType<SvgIcon>().Any(static icon => icon.Kind == IconKind.Folder));

            Button exportDiagnosticsBtn = Assert.Single(
                settingsButtons,
                b => ReferenceEquals(b.Command, viewModel.Settings.ExportDiagnosticsCommand));
            Assert.True(exportDiagnosticsBtn.IsEffectivelyVisible);
            Assert.True(exportDiagnosticsBtn.IsEnabled);

            Button changeFolderBtn = Assert.Single(
                settingsButtons,
                static b => string.Equals(b.Content as string, Loc.Instance.SettingsChangeFolderTooltip, StringComparison.Ordinal));
            Assert.True(changeFolderBtn.IsEffectivelyVisible);

            // 3. Multi-user Admin View shield button visibility, elevation acquisition, and Hide-to-Tray lease revocation.
            viewModel.NavigateSandboxesCommand.Execute(null);
            PumpUi(window);

            SandboxesView sandboxesView = Assert.Single(window.GetVisualDescendants().OfType<SandboxesView>());
            Button? adminViewBtn = sandboxesView.FindControl<Button>("AdminViewButton");
            Assert.NotNull(adminViewBtn);

            // Single-user machine (HasOtherUsersResources == false): shield button is hidden.
            Assert.False(viewModel.ShowAdminViewButton);
            Assert.False(viewModel.Sandboxes.ShowAdminViewButton);
            Assert.False(adminViewBtn.IsEffectivelyVisible);

            // Multi-user machine without admin lease: shield button appears with localized tooltip.
            backend.HasOtherUsersResources = true;
            backend.HasAdminAccess = false;
            await viewModel.RefreshStateAsync(ct);
            PumpUi(window);

            Assert.True(viewModel.ShowAdminViewButton);
            Assert.True(viewModel.Sandboxes.ShowAdminViewButton);
            Assert.True(adminViewBtn.IsEffectivelyVisible);
            Assert.Equal(Loc.Instance.SandboxesAdminViewTooltip, ToolTip.GetTip(adminViewBtn));

            // Clicking shield acquires Admin lease, reveals other users' sandboxes, and hides shield button.
            await viewModel.Sandboxes.RequestAdminViewCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Equal(1, backend.AdminSessionRequestCount);
            Assert.True(viewModel.HasAdminAccess);
            Assert.False(viewModel.ShowAdminViewButton);
            Assert.False(viewModel.Sandboxes.ShowAdminViewButton);
            Assert.False(adminViewBtn.IsEffectivelyVisible);
            Assert.Contains(viewModel.Sandboxes.Sandboxes, s => s.Id == otherUserSandbox.Id);

            // Direct OnHiddenToTrayAsync revokes Admin lease and resets HasAdminAccess = false.
            await viewModel.OnHiddenToTrayAsync();
            PumpUi(window);

            Assert.Equal(1, backend.AdminSessionRevokeCount);
            Assert.Contains(backend.SentRequests, static r => r.Command == IpcCommands.RevokeAdminSession);
            Assert.False(viewModel.HasAdminAccess);
            Assert.True(viewModel.ShowAdminViewButton);
            Assert.True(adminViewBtn.IsEffectivelyVisible);

            // Window hide-to-tray (Close with HideToTrayOnClose=true) also revokes Admin lease, and RestoreFromTray refreshes state.
            await viewModel.RequestAdminViewCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.True(viewModel.HasAdminAccess);

            int statusCallsBeforeHide = backend.SentRequests.Count(static r => r.Command == IpcCommands.GetStatus);
            window.Close();
            PumpUi(window);

            Assert.False(window.IsVisible);
            Assert.Equal(2, backend.AdminSessionRevokeCount);
            Assert.False(viewModel.HasAdminAccess);

            window.RestoreFromTray();
            PumpUi(window);

            Assert.True(window.IsVisible);
            Assert.True(backend.SentRequests.Count(static r => r.Command == IpcCommands.GetStatus) > statusCallsBeforeHide);
            Assert.False(viewModel.HasAdminAccess);
            Assert.True(adminViewBtn.IsEffectivelyVisible);

            // 5. Server-populated FileSizeBytes renders exact formatted disk sizes across Home, Templates, and Snapshots
            //    even when local VHDX paths are unreadable/non-existent (Admin-only ProgramData).
            const long templateBytes = 3L * 1024 * 1024 * 1024;
            const long sandboxBytes = 1536L * 1024 * 1024;
            const long snapshotBytes = 512L * 1024 * 1024;
            var adminOnlySnapshot = new SnapshotRecord(
                Id: "snap-admin-only",
                Name: "Clean Checkpoint",
                FrozenVhdxPath: @"Z:\NonExistentAdminOnly\snapshots\snap-admin-only.vhdx",
                CreatedAtUtc: now,
                FileSizeBytes: snapshotBytes);

            backend.UpdateState(s => s with
            {
                Templates = s.Templates
                    .Select(t => string.Equals(t.Id, CleanTemplateId, StringComparison.OrdinalIgnoreCase)
                        ? t with
                        {
                            VhdxPath = @"Z:\NonExistentAdminOnly\templates\clean.vhdx",
                            FileSizeBytes = templateBytes,
                        }
                        : t)
                    .ToList(),
                Sandboxes = s.Sandboxes
                    .Select(sb => string.Equals(sb.Id, ReviewSandboxId, StringComparison.OrdinalIgnoreCase)
                        ? sb with
                        {
                            ActiveVhdxPath = @"Z:\NonExistentAdminOnly\sandboxes\review.vhdx",
                            FileSizeBytes = sandboxBytes,
                            Snapshots = [adminOnlySnapshot],
                        }
                        : sb)
                    .ToList(),
            });

            await viewModel.RefreshStateAsync(ct);
            PumpUi(window);

            string expectedTemplateSize = HomeSandboxRowViewModel.FormatDiskBytes(templateBytes);
            string expectedSandboxSize = HomeSandboxRowViewModel.FormatDiskBytes(sandboxBytes);
            string expectedSnapshotSize = HomeSandboxRowViewModel.FormatDiskBytes(snapshotBytes);

            viewModel.NavigateTemplatesCommand.Execute(null);
            PumpUi(window);
            TemplateItemViewModel cleanTemplateRow = Assert.Single(
                viewModel.Library.Templates,
                static t => string.Equals(t.Id, CleanTemplateId, StringComparison.OrdinalIgnoreCase));
            Assert.Equal(templateBytes, cleanTemplateRow.DiskSizeBytes);
            Assert.Equal(expectedTemplateSize, cleanTemplateRow.DiskSizeText);
            Assert.NotEqual("—", cleanTemplateRow.DiskSizeText);
            TemplatesView templatesView = Assert.Single(window.GetVisualDescendants().OfType<TemplatesView>());
            Assert.Contains(
                templatesView.GetVisualDescendants().OfType<TextBlock>(),
                tb => tb.IsEffectivelyVisible && string.Equals(tb.Text, expectedTemplateSize, StringComparison.Ordinal));

            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);
            HomeSandboxRowViewModel reviewHomeRow = Assert.Single(
                viewModel.HomeSandboxes,
                static r => string.Equals(r.SandboxId, ReviewSandboxId, StringComparison.OrdinalIgnoreCase));
            Assert.True(reviewHomeRow.HasDiskSize);
            Assert.Equal(sandboxBytes, reviewHomeRow.DiskSizeBytes);
            Assert.Equal(expectedSandboxSize, reviewHomeRow.DiskSizeText);
            HomeView homeView = Assert.Single(window.GetVisualDescendants().OfType<HomeView>());
            Assert.Contains(
                homeView.GetVisualDescendants().OfType<TextBlock>(),
                tb => tb.IsEffectivelyVisible && string.Equals(tb.Text, expectedSandboxSize, StringComparison.Ordinal));

            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectSandboxById(ReviewSandboxId);
            viewModel.Sandboxes.SelectTabSnapshotsCommand.Execute(null);
            PumpUi(window);
            SnapshotItemViewModel renderedSnapshot = Assert.Single(
                viewModel.Sandboxes.EditSnapshots,
                static s => string.Equals(s.Id, "snap-admin-only", StringComparison.OrdinalIgnoreCase));
            Assert.Equal(snapshotBytes, renderedSnapshot.FileSizeBytes);
            Assert.Contains(expectedSnapshotSize, renderedSnapshot.SubtitleText, StringComparison.Ordinal);
            Assert.Contains(
                sandboxesView.GetVisualDescendants().OfType<TextBlock>(),
                tb => tb.IsEffectivelyVisible && string.Equals(tb.Text, renderedSnapshot.SubtitleText, StringComparison.Ordinal));

            // 6. UAC cancel on ActivityViewModel.ClearAsync, LibraryViewModel, and OnboardingViewModel
            //    keeps existing state intact and shows calm info toast without a modal error dialog.
            await viewModel.Activity.RefreshFromServiceAsync(ct);
            viewModel.Activity.RecordClientEvent(ActivityCategory.Sandbox, ActivitySeverity.Info, "Local client entry");
            int entryCountBeforeClear = viewModel.Activity.VisibleEntries.Count;
            Assert.True(entryCountBeforeClear >= 3);

            viewModel.Notifications.Clear();
            backend.CustomHandler = (req, _) =>
            {
                if (req.Command is IpcCommands.ClearActivityLog or IpcCommands.InspectIso)
                {
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        req.RequestId,
                        Success: false,
                        ErrorMessage: "Administrator elevation required.",
                        ErrorCode: IpcErrorCodes.ElevationRequired));
                }

                return Task.FromResult<IpcResponse?>(null);
            };

            await viewModel.Activity.ClearCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Equal(entryCountBeforeClear, viewModel.Activity.VisibleEntries.Count);
            Assert.Contains(
                viewModel.Activity.VisibleEntries,
                static e => string.Equals(e.Title, "Local client entry", StringComparison.Ordinal));
            Assert.False(viewModel.HasActiveDialog);
            Assert.Contains(
                viewModel.Notifications,
                static t => !t.IsError && string.Equals(t.Body, Loc.Instance.CommonElevationCancelled, StringComparison.Ordinal));

            viewModel.Notifications.Clear();
            viewModel.Library.IsoPath = @"C:\temp\win11-test.iso";
            await viewModel.Library.InspectIsoCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.False(viewModel.Library.IsInspecting);
            Assert.False(viewModel.HasActiveDialog);
            Assert.Contains(
                viewModel.Notifications,
                static t => !t.IsError && string.Equals(t.Body, Loc.Instance.CommonElevationCancelled, StringComparison.Ordinal));

            viewModel.Notifications.Clear();
            await viewModel.Onboarding.InspectIsoAsync(@"C:\temp\win11-test.iso", ct);
            PumpUi(window);

            Assert.False(viewModel.Onboarding.IsInspecting);
            Assert.False(viewModel.HasActiveDialog);
            Assert.Contains(
                viewModel.Notifications,
                static t => !t.IsError && string.Equals(t.Body, Loc.Instance.CommonElevationCancelled, StringComparison.Ordinal));
            backend.CustomHandler = null;

            // 7. Non-admin setting edit preserves non-preset admin fields (e.g. TemplateProcessorCount == 12)
            //    and null DefaultTemplateId untouched in UpdateSettings without phantom admin diffs.
            backend.UpdateState(s => s with
            {
                Settings = s.Settings with
                {
                    TemplateProcessorCount = 12,
                    TemplateMemoryLimitMb = 12288,
                    MaxTelemetryStorageMb = 1500,
                    DefaultTemplateId = null,
                    EnableAnimations = true,
                },
            });

            await viewModel.RefreshStateAsync(ct);
            PumpUi(window);

            viewModel.Settings.EnableAnimations = false;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            SandvisorGlobalSettings persistedNonAdmin = backend.SentRequests
                .Last(static r => r.Command == IpcCommands.UpdateSettings)
                .Settings!;
            Assert.False(persistedNonAdmin.EnableAnimations);
            Assert.Equal(12, persistedNonAdmin.TemplateProcessorCount);
            Assert.Equal(12288, persistedNonAdmin.TemplateMemoryLimitMb);
            Assert.Equal(1500, persistedNonAdmin.MaxTelemetryStorageMb);
            Assert.Null(persistedNonAdmin.DefaultTemplateId);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task PerformanceOptimizationsGateAnimationsAdaptivePollingLazyUnmountPipePoolingAndTrayBridge()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        // 1. Animation gating + Adaptive polling + On-demand Activity + Heavy view unmount/reload.
        SandvisorStateDocument seed = CreateSeedState("en-US");
        var backend = new RecordingBackendClient(seed);
        backend.SetTelemetry(ReviewSandboxId, CreateRichTelemetrySnapshot(ReviewSandboxId, "7-Zip Review Lab", isRunning: false));

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: true)
        {
            HideToTrayOnClose = true,
        };
        window.Show();
        try
        {
            await window.InitializeAsync();
            PumpUi(window);

            // While on Home, RefreshStateAsync must NOT poll GetActivityLog.
            Assert.DoesNotContain(backend.SentRequests, static r => r.Command == IpcCommands.GetActivityLog);

            // Hidden StatusPulseRing controls must NOT carry ActiveAnim when idle.
            List<Avalonia.Controls.Shapes.Ellipse> pulseRings = window
                .GetVisualDescendants()
                .OfType<Avalonia.Controls.Shapes.Ellipse>()
                .Where(static e => e.Classes.Contains("StatusPulseRing"))
                .ToList();
            Assert.NotEmpty(pulseRings);
            Assert.All(pulseRings, static ring => Assert.DoesNotContain(EffectiveVisibilityAnimation.ActiveClassName, ring.Classes));

            // Foreground focused window polls at 4s; hiding to tray with 0 running sandboxes stops polling completely.
            Assert.True(window.IsPollingTimerEnabled);
            Assert.Equal(TimeSpan.FromSeconds(4), window.CurrentPollingInterval);

            window.Close(); // HideToTrayOnClose = true -> Hide()
            PumpUi(window);
            Assert.False(window.IsVisible);
            Assert.False(window.IsPollingTimerEnabled);

            // With a running sandbox while hidden, BackgroundWorkStateChanged AUTOMATICALLY re-arms 12s background polling!
            backend.SetRunningSandboxes(
            [
                new RunningSandboxInfo(
                    ReviewSandboxId,
                    "vm-review",
                    "7-Zip Review Lab",
                    LifecycleMode.Persistent,
                    SandboxInstanceState.Running,
                    ActiveWindowCount: 1,
                    ActiveProcessCount: 1,
                    LocalRdpTunnelPort: 54001,
                    BorderAccentHex: "#0066CC",
                    GuestUsername: SandvisorConstants.DefaultGuestUsername,
                    ProtectedPasswordBase64: null,
                    StartedAtUtc: DateTimeOffset.UtcNow),
            ]);
            await viewModel.RefreshStateAsync(isBackgroundOnly: true, ct);
            PumpUi(window);
            Assert.True(window.IsPollingTimerEnabled);
            Assert.Equal(TimeSpan.FromSeconds(12), window.CurrentPollingInterval);

            // Restoring window returns to 4s foreground cadence.
            window.RestoreFromTray();
            PumpUi(window);
            Assert.True(window.IsVisible);
            Assert.Equal(TimeSpan.FromSeconds(4), window.CurrentPollingInterval);

            // Entering Inspector mounts InspectorView and loads telemetry; leaving unmounts it and clears transient data.
            viewModel.NavigateInspectorCommand.Execute(null);
            viewModel.Inspector.OpenSandboxDetailCommand.Execute(viewModel.Inspector.SelectedSandbox);
            viewModel.Inspector.SelectTabGraphCommand.Execute(null);
            await viewModel.Inspector.RefreshTelemetryAsync(ct);
            PumpUi(window);
            Assert.Single(window.GetVisualDescendants().OfType<InspectorView>());
            Assert.True(viewModel.Inspector.HasGraphNodes);

            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);
            Assert.Empty(window.GetVisualDescendants().OfType<InspectorView>());
            Assert.False(viewModel.Inspector.HasGraphNodes);
            Assert.Empty(viewModel.Inspector.PagedProcesses);

            // Entering Activity mounts virtualized ListBox and fetches Activity log; leaving unmounts ActivityView & releases entries.
            viewModel.NavigateActivityCommand.Execute(null);
            await viewModel.Activity.RefreshFromServiceAsync(ct);
            PumpUi(window);
            ActivityView activityView = FindSingleDescendant<ActivityView>(window);
            Assert.NotNull(activityView.FindControl<ListBox>("ActivityListBox"));
            Assert.True(viewModel.Activity.HasEntries);

            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);
            Assert.Empty(window.GetVisualDescendants().OfType<ActivityView>());
            Assert.Empty(viewModel.Activity.VisibleEntries);

            // Client-recorded activity events reappear on return to Activity even when the service returns 0 entries.
            viewModel.Activity.RecordClientEvent(ActivityCategory.Sandbox, ActivitySeverity.Warning, "Client-only event");
            viewModel.Activity.ReleaseViewItems();
            Assert.Empty(viewModel.Activity.VisibleEntries);
            backend.CustomHandler = (req, _) => req.Command == IpcCommands.GetActivityLog
                ? Task.FromResult<IpcResponse?>(new IpcResponse(req.RequestId, Success: true, ActivityEntries: []))
                : Task.FromResult<IpcResponse?>(null);
            await viewModel.Activity.RefreshFromServiceAsync(ct);
            Assert.Contains(viewModel.Activity.VisibleEntries, static e => string.Equals(e.Title, "Client-only event", StringComparison.Ordinal));
            backend.CustomHandler = null;
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }

        // 2. NamedPipeBackendClient reuses a single persistent NamedPipeServerStream across sequential calls.
        string ipcPipeName = $"Sandvisor.PerfPoolTest.{Guid.NewGuid():N}";
        int acceptedConnections = 0;
        int handledRequests = 0;
        var currentUserSid = new SecurityIdentifier(ProcessTokenHelper.GetCurrentUserSid());
        await using var ipcServer = new NamedPipeIpcServer(
            (req, _, _) =>
            {
                Interlocked.Increment(ref handledRequests);
                return Task.FromResult(new IpcResponse(req.RequestId, Success: true));
            },
            ipcPipeName,
            currentUserSid,
            logger: null,
            serviceImagePath: null,
            serviceSignerThumbprint: null,
            useExplicitSignerThumbprint: true);
        ipcServer.Start();

        using (var pooledClient = new NamedPipeBackendClient(ipcPipeName))
        {
            for (int i = 0; i < 4; i++)
            {
                IpcResponse resp = await pooledClient.SendAsync(
                    new IpcRequest($"pool-{i}", IpcCommands.GetStatus),
                    ct);
                Assert.True(resp.Success, resp.ErrorMessage);
                if (i == 0)
                {
                    acceptedConnections = ipcServer.ActiveClientCount;
                }
            }

            Assert.Equal(4, Volatile.Read(ref handledRequests));
            Assert.Equal(1, acceptedConnections);
            Assert.Equal(1, ipcServer.ActiveClientCount);

            pooledClient.CloseIdleConnections();
        }

        // 3. Real SID-authenticated duplex TrayHostBridgeServer <-> TrayHostBridgeClient + TrayBridgeRailController round-trip
        //    (including PID-binding security rejection, FIFO ordered notification delivery, and TrayDaemonHost localization keys).
        string bridgePipeName = TrayHostBridgeServer.BuildRandomPipeName();
        TrayUiWindowState? storedState = null;
        string? disconnectedSandboxId = null;
        List<string> orderedNotifications = [];
        int allowedClientPid = -1; // Initially reject our own PID to prove unauthorized same-user PIDs are blocked.

        using var bridgeServer = new TrayHostBridgeServer(
            bridgePipeName,
            currentUserSid,
            (req, _) =>
            {
                switch (req.Command)
                {
                    case TrayBridgeCommands.GetTrackedWindowCounts:
                        return Task.FromResult(new TrayBridgeResponse(
                            req.RequestId,
                            Success: true,
                            TrackedWindowCounts: new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase) { ["sbx-live"] = 2 }));

                    case TrayBridgeCommands.DisconnectSandbox:
                        disconnectedSandboxId = req.SandboxId;
                        return Task.FromResult(new TrayBridgeResponse(req.RequestId, Success: true));

                    case TrayBridgeCommands.ShowProgressNotification:
                    case TrayBridgeCommands.UpdateProgressNotification:
                    case TrayBridgeCommands.ShowNotification:
                    case TrayBridgeCommands.RemoveNotification:
                        lock (orderedNotifications)
                        {
                            orderedNotifications.Add(req.Command);
                        }

                        return Task.FromResult(new TrayBridgeResponse(req.RequestId, Success: true));

                    case TrayBridgeCommands.SaveUiWindowState:
                        storedState = req.WindowState;
                        return Task.FromResult(new TrayBridgeResponse(req.RequestId, Success: true));

                    case TrayBridgeCommands.GetStartupSnapshot:
                        return Task.FromResult(new TrayBridgeResponse(
                            req.RequestId,
                            Success: true,
                            StartupSnapshot: new TrayUiStartupSnapshot(WindowState: storedState)));

                    default:
                        return Task.FromResult(new TrayBridgeResponse(req.RequestId, Success: true));
                }
            },
            expectedClientPidProvider: () =>
            {
                int pid = Volatile.Read(ref allowedClientPid);
                return pid > 0 ? pid : null;
            },
            enforceAuthenticodeGate: false);

        // Unauthorized PID must be rejected by TrayHostBridgeServer (server closes pipe without dispatching).
        using (var rejectedClient = new TrayHostBridgeClient(bridgePipeName))
        {
            if (rejectedClient.TryConnect())
            {
                TrayBridgeResponse rejectedResp = await rejectedClient.SendRequestAsync(
                    new TrayBridgeRequest("unauth-1", TrayBridgeCommands.GetTrackedWindowCounts),
                    ct);
                Assert.False(rejectedResp.Success);
            }
        }

        // Now authorize the current process PID and verify full round-trip + FIFO notification ordering.
        Volatile.Write(ref allowedClientPid, Environment.ProcessId);
        using var bridgeClient = new TrayHostBridgeClient(bridgePipeName);
        Assert.True(bridgeClient.TryConnect());
        using var bridgeRail = new TrayBridgeRailController(bridgeClient);

        await bridgeRail.SyncInitialWindowCountsAsync(ct);
        Assert.Equal(2, bridgeRail.GetTrackedWindowCount("sbx-live"));

        var windowCountEventTcs = new TaskCompletionSource<(string Id, int Count)>(TaskCreationOptions.RunContinuationsAsynchronously);
        bridgeRail.WindowCountChanged += (id, count) => windowCountEventTcs.TrySetResult((id, count));
        Assert.True(await bridgeServer.TryPushEventAsync(
            new TrayBridgeEvent(TrayBridgeEvents.WindowCountChanged, SandboxId: "sbx-live", WindowCount: 3),
            ct));
        (string evId, int evCount) = await windowCountEventTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.Equal("sbx-live", evId);
        Assert.Equal(3, evCount);
        Assert.Equal(3, bridgeRail.GetTrackedWindowCount("sbx-live"));

        Task<TrayBridgeResponse> n1 = bridgeClient.SendRequestAsync(new TrayBridgeRequest("n1", TrayBridgeCommands.ShowProgressNotification, NotificationTag: "t1", NotificationGroup: "g1"), ct);
        Task<TrayBridgeResponse> n2 = bridgeClient.SendRequestAsync(new TrayBridgeRequest("n2", TrayBridgeCommands.UpdateProgressNotification, NotificationTag: "t1", NotificationGroup: "g1"), ct);
        Task<TrayBridgeResponse> n3 = bridgeClient.SendRequestAsync(new TrayBridgeRequest("n3", TrayBridgeCommands.RemoveNotification, NotificationTag: "t1", NotificationGroup: "g1"), ct);
        await Task.WhenAll(n1, n2, n3);
        Assert.Equal(
            [TrayBridgeCommands.ShowProgressNotification, TrayBridgeCommands.UpdateProgressNotification, TrayBridgeCommands.RemoveNotification],
            orderedNotifications);

        // Verify all localization keys referenced by TrayDaemonHost resolve cleanly (never return raw keys).
        Assert.True(AppStrings.HasKey("Home.LaunchStepPreparing"));
        Assert.True(AppStrings.HasKey("Home.LaunchStepLaunching"));
        Assert.True(AppStrings.HasKey("Notify.StartingTitle"));
        Assert.True(AppStrings.HasKey("Notify.StartedTitle"));
        Assert.True(AppStrings.HasKey("Notify.FailedTitle"));
        Assert.True(AppStrings.HasKey("Network.VpnWarningTitle"));
        Assert.True(SandvisorLocalizer.HasKey("Common.Error"));

        var savedSnapshot = new TrayUiWindowState(1280, 760, 120, 80, IsMaximized: false, ActiveSection: nameof(NavigationSection.Sandboxes));
        TrayBridgeResponse saveResp = await bridgeClient.SendRequestAsync(
            new TrayBridgeRequest("save-1", TrayBridgeCommands.SaveUiWindowState, WindowState: savedSnapshot),
            ct);
        Assert.True(saveResp.Success);

        TrayBridgeResponse loadResp = await bridgeClient.SendRequestAsync(
            new TrayBridgeRequest("load-1", TrayBridgeCommands.GetStartupSnapshot),
            ct);
        Assert.True(loadResp.Success);
        Assert.NotNull(loadResp.StartupSnapshot);
        Assert.Equal(savedSnapshot, loadResp.StartupSnapshot.WindowState);

        await bridgeRail.DisconnectSandboxAsync("sbx-live");
        Assert.Equal("sbx-live", disconnectedSandboxId);
        Assert.Equal(0, bridgeRail.GetTrackedWindowCount("sbx-live"));
    }

    [AvaloniaFact]
    public async Task AppWindowsUseFullDecorationsWithCustomChromeHitTestingAndNoDrawnOverlay()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        SandvisorStateDocument seed = CreateSeedState("en-US");
        var backend = new RecordingBackendClient(seed);
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var mainWindow = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        var unsupportedWindow = new UnsupportedOsWindow(new HostPrerequisiteItem(
            Id: PrerequisiteCheckId.WindowsVersion,
            Status: PrerequisiteStatus.Failed,
            Severity: PrerequisiteSeverity.InstallBlocker,
            Reason: PrerequisiteReason.WindowsBuildTooOld,
            RemediationKind: PrerequisiteRemediationKind.UnsupportedHardwareOrOs,
            SuggestedActions: HostRemediationActions.None,
            Title: "Windows 11",
            Detail: "Windows 10 Build 19045",
            OsBuildNumber: 19045));

        try
        {
            mainWindow.Show();
            await mainWindow.InitializeAsync();
            unsupportedWindow.Show();
            PumpUi(mainWindow);
            PumpUi(unsupportedWindow);

            // 1. MainWindow preserves WS_CAPTION | WS_SYSMENU via WindowDecorations.Full + empty WindowDecorationsTheme.
            Assert.Equal(WindowDecorations.Full, mainWindow.WindowDecorations);
            Assert.True(mainWindow.ExtendClientAreaToDecorationsHint);
            Assert.Equal(48d, mainWindow.ExtendClientAreaTitleBarHeightHint);
            AssertEmptyDrawnDecorationsTheme(mainWindow.WindowDecorationsTheme);

            Panel mainRootPanel = Assert.IsType<Panel>(mainWindow.Content);
            Assert.Equal(WindowDecorationsElementRole.User, WindowDecorationProperties.GetElementRole(mainRootPanel));

            Border topBar = Assert.IsType<Border>(mainWindow.FindControl<Border>("TopBarChrome"));
            Assert.Equal(WindowDecorationsElementRole.TitleBar, WindowDecorationProperties.GetElementRole(topBar));

            Grid topBarGrid = Assert.IsType<Grid>(topBar.Child);
            StackPanel topBarButtons = topBarGrid.Children.OfType<StackPanel>().Single();
            Assert.Equal(WindowDecorationsElementRole.User, WindowDecorationProperties.GetElementRole(topBarButtons));

            // Onboarding top bar also marks its drag strip TitleBar and interactive right buttons User.
            viewModel.IsOnboardingActive = true;
            PumpUi(mainWindow);
            OnboardingView onboardingView = mainWindow.GetVisualDescendants().OfType<OnboardingView>().Single();
            Grid onboardingGrid = Assert.IsType<Grid>(onboardingView.Content);
            Border onboardingTopBar = onboardingGrid.Children.OfType<Border>().First();
            Assert.Equal(WindowDecorationsElementRole.TitleBar, WindowDecorationProperties.GetElementRole(onboardingTopBar));
            StackPanel onboardingButtons = Assert.IsType<Grid>(onboardingTopBar.Child).Children
                .OfType<StackPanel>()
                .Single(static s => Grid.GetColumn(s) == 1);
            Assert.Equal(WindowDecorationsElementRole.User, WindowDecorationProperties.GetElementRole(onboardingButtons));
            viewModel.IsOnboardingActive = false;
            PumpUi(mainWindow);

            // 2. UnsupportedOsWindow uses WindowDecorations.Full, disables resize/maximize, drops the 1px square border,
            //    and keeps its custom top bar draggable while buttons resolve to User (HTCLIENT).
            Assert.False(unsupportedWindow.CanResize);
            Assert.False(unsupportedWindow.CanMaximize);
            Assert.Equal(WindowDecorations.Full, unsupportedWindow.WindowDecorations);
            Assert.True(unsupportedWindow.ExtendClientAreaToDecorationsHint);
            Assert.Equal(48d, unsupportedWindow.ExtendClientAreaTitleBarHeightHint);
            AssertEmptyDrawnDecorationsTheme(unsupportedWindow.WindowDecorationsTheme);
            Assert.Equal(
                Win32Properties.WindowCornerPreference.Round,
                Win32Properties.GetWindowCornerPreference(unsupportedWindow));
            Border unsupportedRoot = Assert.IsType<Border>(unsupportedWindow.Content);
            Assert.Equal(default, unsupportedRoot.BorderThickness);
            Assert.Equal(WindowDecorationsElementRole.User, WindowDecorationProperties.GetElementRole(unsupportedRoot));
            Border unsupportedTopBar = Assert.IsType<Grid>(unsupportedRoot.Child).Children.OfType<Border>().First();
            Assert.Equal(WindowDecorationsElementRole.TitleBar, WindowDecorationProperties.GetElementRole(unsupportedTopBar));
            StackPanel unsupportedButtons = Assert.IsType<Grid>(unsupportedTopBar.Child).Children
                .OfType<StackPanel>()
                .Single(static s => Grid.GetColumn(s) == 1);
            Assert.Equal(WindowDecorationsElementRole.User, WindowDecorationProperties.GetElementRole(unsupportedButtons));

            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(mainWindow);
                PumpUi(unsupportedWindow);
                CaptureIfRequested(mainWindow, captureDir, "ui-mainwindow-full-decorations-light.png", minWidth: 1000, minHeight: 600);
                CaptureIfRequested(unsupportedWindow, captureDir, "ui-unsupported-os-full-decorations-light.png", minWidth: 500, minHeight: 380);

                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(mainWindow);
                PumpUi(unsupportedWindow);
                CaptureIfRequested(mainWindow, captureDir, "ui-mainwindow-full-decorations-dark.png", minWidth: 1000, minHeight: 600);
                CaptureIfRequested(unsupportedWindow, captureDir, "ui-unsupported-os-full-decorations-dark.png", minWidth: 500, minHeight: 380);
            }
        }
        finally
        {
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            unsupportedWindow.Close();
            mainWindow.Close();
        }
    }

    [AvaloniaFact]
    public async Task TrayStartupSnapshotRoundTripsAndPreShowHydrationAvoidsOfflineToastAndDuplicateRefresh()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string originalLanguage = SandvisorLocalizer.ConfiguredLanguage;

        SandvisorStateDocument seed = CreateSeedState("zh-CN");
        seed = seed with
        {
            Settings = seed.Settings with
            {
                UiTheme = "dark",
                UiLanguage = "zh-CN",
                EnableSidebarMica = false,
                EnableAnimations = false,
                OnboardingCompleted = true,
            },
        };

        var cachedStandby = new WarmStandbyStatus(
            Enabled: true,
            Ready: true,
            TemplateId: seed.Templates[0].Id,
            TemplateName: seed.Templates[0].Name,
            ComputeSystemId: "standby-1",
            EstimatedMemoryMb: 512);
        var cachedGpu = new HostGpuDeviceInfo(
            Name: "Test GPU",
            DeviceInterfacePath: @"\\?\PCI#TEST_GPU",
            DriverStoreFolderPath: @"C:\Windows\System32\DriverStore\FileRepository\testgpu.inf",
            DeviceInstanceId: "PCI\\VEN_0000&DEV_0000");
        var savedWindowState = new TrayUiWindowState(
            Width: 1240,
            Height: 740,
            PositionX: -8, // Windows 11 left-snapped window has -8px invisible resize frame
            PositionY: 0,
            IsMaximized: true,
            ActiveSection: nameof(NavigationSection.Templates));
        var seededUpdateState = new UpdateStateSnapshot(
            Phase: UpdatePhase.Idle,
            Channel: UpdateChannel.Stable,
            AutoCheckEnabled: true,
            AutoDownloadEnabled: true,
            CurrentVersion: "1.9.0",
            JustUpdatedFromVersion: "1.8.0");

        var expectedSnapshot = new TrayUiStartupSnapshot(
            WindowState: savedWindowState,
            UiTheme: "dark",
            UiLanguage: "zh-CN",
            EnableSidebarMica: false,
            EnableAnimations: false,
            TrackedWindowCounts: new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase) { ["sbx-cached"] = 2 },
            WorkerProcessIdsBySandbox: new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase) { ["sbx-cached"] = 4242 },
            WorkerProcessIdsVersion: 7,
            UpdateState: seededUpdateState,
            HasServiceSnapshot: true,
            ServiceConnected: true,
            HostEnvironmentReady: true,
            CachedState: seed,
            CachedRunningSandboxes: [],
            CachedStandbyStatus: cachedStandby,
            CachedHostGpus: [cachedGpu]);

        var clearJustUpdatedSent = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        string bridgePipeName = TrayHostBridgeServer.BuildRandomPipeName();
        var currentUserSid = new SecurityIdentifier(ProcessTokenHelper.GetCurrentUserSid());

        using var bridgeServer = new TrayHostBridgeServer(
            bridgePipeName,
            currentUserSid,
            (req, _) =>
            {
                switch (req.Command)
                {
                    case TrayBridgeCommands.GetStartupSnapshot:
                        return Task.FromResult(new TrayBridgeResponse(
                            req.RequestId,
                            Success: true,
                            StartupSnapshot: expectedSnapshot));

                    case TrayBridgeCommands.ClearJustUpdatedFlag:
                        clearJustUpdatedSent.TrySetResult(true);
                        return Task.FromResult(new TrayBridgeResponse(req.RequestId, Success: true));

                    default:
                        return Task.FromResult(new TrayBridgeResponse(req.RequestId, Success: true));
                }
            },
            expectedClientPidProvider: () => Environment.ProcessId,
            enforceAuthenticodeGate: false);

        using var bridgeClient = new TrayHostBridgeClient(bridgePipeName);
        Assert.True(bridgeClient.TryConnect());
        using var bridgeRail = new TrayBridgeRailController(bridgeClient);
        using var bridgeUpdate = new TrayBridgeUpdateClientService(bridgeClient, "1.9.0");

        try
        {
            // 1. Real Named Pipe + AOT JSON round-trip of GetStartupSnapshot.
            TrayBridgeResponse snapResp = await bridgeClient.SendRequestAsync(
                new TrayBridgeRequest("snap-1", TrayBridgeCommands.GetStartupSnapshot),
                ct);
            Assert.True(snapResp.Success);
            TrayUiStartupSnapshot roundTripped = Assert.IsType<TrayUiStartupSnapshot>(snapResp.StartupSnapshot);
            Assert.Equal(savedWindowState, roundTripped.WindowState);
            Assert.Equal("dark", roundTripped.UiTheme);
            Assert.Equal("zh-CN", roundTripped.UiLanguage);
            Assert.False(roundTripped.EnableSidebarMica);
            Assert.False(roundTripped.EnableAnimations);
            Assert.True(roundTripped.HasServiceSnapshot);
            Assert.True(roundTripped.ServiceConnected);
            Assert.NotNull(roundTripped.CachedState);
            Assert.Single(roundTripped.CachedHostGpus!);

            // 2. Seed rail & update service; verify ClearJustUpdatedFlag propagates to TrayDaemonHost
            //    and that an already-received authoritative push is not overwritten by a stale seed.
            bridgeRail.ApplyInitialSnapshot(
                roundTripped.TrackedWindowCounts,
                roundTripped.WorkerProcessIdsBySandbox,
                roundTripped.WorkerProcessIdsVersion);
            Assert.Equal(2, bridgeRail.GetTrackedWindowCount("sbx-cached"));
            Assert.True(bridgeRail.IsWorkerProcessForSandbox("sbx-cached", 4242));

            bridgeUpdate.TrySeedSnapshot(roundTripped.UpdateState);
            Assert.Equal("1.8.0", bridgeUpdate.CurrentSnapshot.JustUpdatedFromVersion);
            bridgeUpdate.ClearJustUpdatedFlag();
            Assert.True(await clearJustUpdatedSent.Task.WaitAsync(TimeSpan.FromSeconds(5), ct));
            Assert.Null(bridgeUpdate.CurrentSnapshot.JustUpdatedFromVersion);

            // Stale seed must NOT overwrite authoritative state after ClearJustUpdatedFlag / live push.
            bridgeUpdate.TrySeedSnapshot(roundTripped.UpdateState);
            Assert.Null(bridgeUpdate.CurrentSnapshot.JustUpdatedFromVersion);

            // 3. Cached hydration keeps HasSyncedSettings == false, preserves --debug CLI logging
            //    prior to live sync, and avoids a spurious red error toast when the service went
            //    offline between tray cache and live GetStatus.
            var offlineBackend = new RecordingBackendClient(seed)
            {
                IsServiceConnected = false,
                CustomHandler = (request, _) =>
                {
                    if (string.Equals(request.Command, IpcCommands.GetStatus, StringComparison.Ordinal)
                        || string.Equals(request.Command, IpcCommands.UpdateSettings, StringComparison.Ordinal))
                    {
                        return Task.FromResult<IpcResponse?>(new IpcResponse(
                            request.RequestId,
                            Success: false,
                            ErrorMessage: "Service offline"));
                    }

                    return Task.FromResult<IpcResponse?>(null);
                },
            };

            bool originalDebugEnabled = AppDiagnostics.IsDebugEnabled;
            AppDiagnostics.SetDebugEnabled(true);
            try
            {
                using var offlineVm = new MainViewModel(offlineBackend, bridgeRail);
                List<bool> debugChanges = [];
                offlineVm.Settings.DebugLoggingChanged += debugChanges.Add;

                offlineVm.HydrateFromCachedTraySnapshot(roundTripped);
                Assert.True(AppDiagnostics.IsDebugEnabled);
                Assert.Empty(debugChanges);
                Assert.False(offlineVm.Settings.HasSyncedSettings);
                Assert.True(offlineVm.IsServiceConnected);
                Assert.True(offlineVm.WarmStandbyStatus.Ready);
                Assert.False(offlineVm.EnableSidebarMica);
                Assert.False(offlineVm.EnableAnimations);
                Assert.True(offlineVm.HasHostGpus);
                Assert.NotEmpty(offlineVm.TemplateOptions);
                Assert.Null(global::Sandvisor.App.App.TryBuildSyncPreferencesRequest(offlineVm));

                await offlineVm.RefreshStateAsync(ct);
                Assert.False(offlineVm.IsServiceConnected);
                Assert.True(AppDiagnostics.IsDebugEnabled);
                Assert.DoesNotContain(offlineVm.Notifications, static n => n.IsError);

                // Reverting a failed offline user log-level edit enables debug then restores AppDiagnostics.IsDebugEnabled.
                AppDiagnostics.SetDebugEnabled(false);
                offlineVm.Settings.SetLogLevelDebugCommand.Execute(null);
                await offlineVm.Settings.WaitForPendingSaveAsync();
                Assert.Equal([true, false], debugChanges);
                Assert.Equal("standard", offlineVm.Settings.SelectedLogLevel);
                Assert.False(AppDiagnostics.IsDebugEnabled);
            }
            finally
            {
                AppDiagnostics.SetDebugEnabled(originalDebugEnabled);
            }

            // 4. Pre-show ApplySavedWindowState accepts Win11 left-snapped (-8, 0), rejects off-screen (5000, 5000),
            //    and PreloadStateAsync -> Show -> InitializeAsync issues exactly ONE GetStatus and enables polling.
            int liveGetStatusCalls = 0;
            var liveBackend = new RecordingBackendClient(seed)
            {
                CustomHandler = (request, _) =>
                {
                    if (string.Equals(request.Command, IpcCommands.GetStatus, StringComparison.Ordinal))
                    {
                        Interlocked.Increment(ref liveGetStatusCalls);
                    }

                    return Task.FromResult<IpcResponse?>(null);
                },
            };

            using var liveRail = new RecordingRailSessionController();
            using var liveVm = new MainViewModel(liveBackend, liveRail);
            liveVm.HydrateFromCachedTraySnapshot(roundTripped);

            var window = new MainWindow(liveVm, ownsViewModel: false, enableBackgroundPolling: true);
            try
            {
                // Off-screen saved position falls back to CenterScreen.
                window.ApplySavedWindowState(
                    savedWindowState with { PositionX = 5000, PositionY = 5000, IsMaximized = false },
                    isPreShow: true);
                Assert.Equal(WindowStartupLocation.CenterScreen, window.WindowStartupLocation);

                // Left-snapped Windows 11 position (-8, 0) is accepted as Manual + Maximized + Templates section.
                window.ApplySavedWindowState(savedWindowState, isPreShow: true);
                Assert.Equal(WindowStartupLocation.Manual, window.WindowStartupLocation);
                Assert.Equal(new PixelPoint(-8, 0), window.Position);
                Assert.Equal(WindowState.Maximized, window.WindowState);
                Assert.Equal(NavigationSection.Templates, liveVm.CurrentSection);
                Assert.False(window.IsPollingTimerEnabled);

                // --choose suppresses saved section restore so Explorer "Open in Sandvisor..." opens on Home.
                Assert.True(global::Sandvisor.App.App.ContainsNavigationOverrideFlag(["--choose", @"C:\test.exe"]));
                using var chooseVm = new MainViewModel(liveBackend, liveRail);
                var chooseWindow = new MainWindow(chooseVm, ["--choose", @"C:\test.exe"], ownsViewModel: false, enableBackgroundPolling: false);
                chooseWindow.ApplySavedWindowState(savedWindowState, isPreShow: true);
                Assert.Equal(NavigationSection.Home, chooseVm.CurrentSection);

                // Preload before Show completes live GetStatus once without arming polling pre-show.
                await window.PreloadStateAsync();
                Assert.Equal(1, Volatile.Read(ref liveGetStatusCalls));
                Assert.False(window.IsPollingTimerEnabled);
                Assert.True(liveVm.Settings.HasSyncedSettings);

                window.Show();
                await window.InitializeAsync();
                PumpUi(window);

                // Show() + InitializeAsync() must NOT trigger a duplicate GetStatus, and must arm polling post-open.
                Assert.Equal(1, Volatile.Read(ref liveGetStatusCalls));
                Assert.True(window.IsPollingTimerEnabled);

                // Synced save request includes EnableSidebarMica & EnableAnimations.
                TrayBridgeRequest syncedSave = global::Sandvisor.App.App.BuildSaveWindowStateRequest(liveVm, savedWindowState);
                Assert.Equal(false, syncedSave.EnableSidebarMica);
                Assert.Equal(false, syncedSave.EnableAnimations);
            }
            finally
            {
                window.Close();
            }
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(originalLanguage);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
        }
    }

    [AvaloniaFact]
    public async Task MainWindowMicaSidebarAndFluentNavIndicatorWorkAcrossThemes()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        SandvisorStateDocument seed = CreateSeedState("en-US");
        seed = seed with
        {
            Settings = seed.Settings with
            {
                EnableAnimations = false,
            },
        };
        var backend = new RecordingBackendClient(seed);
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await window.InitializeAsync();
            PumpUi(window);

            // 1. Window configures Windows 11 Mica backdrop with transparent background and RailBgBrush fallback.
            Assert.Contains(WindowTransparencyLevel.Mica, window.TransparencyLevelHint);
            Assert.Equal(Brushes.Transparent, window.Background);
            Assert.NotNull(window.TransparencyBackgroundFallback);

            // 2. Left sidebar rail enables grayscale text antialiasing and solid fallback when headless ActualTransparencyLevel == None.
            Border sidebarRail = window
                .GetVisualDescendants()
                .OfType<Border>()
                .Single(static b => b.Classes.Contains("MicaSidebarRail"));
            Assert.Equal(TextRenderingMode.Antialias, TextOptions.GetTextRenderingMode(sidebarRail));
            Assert.Equal(WindowTransparencyLevel.None, window.ActualTransparencyLevel);
            SolidColorBrush lightRailBg = Assert.IsType<SolidColorBrush>(sidebarRail.Background);
            Assert.Equal(Color.Parse("#F3F5F8"), lightRailBg.Color);

            // 3. Fluent NavBtn renders left 3x16 PART_SelectionIndicator on active item with neutral translucent gray fill.
            static Border FindNavIndicator(Button navBtn)
            {
                return navBtn
                    .GetVisualDescendants()
                    .OfType<Border>()
                    .Single(static b => string.Equals(b.Name, "PART_SelectionIndicator", StringComparison.Ordinal));
            }

            List<Button> navButtons = sidebarRail
                .GetVisualDescendants()
                .OfType<Button>()
                .Where(static b => b.Classes.Contains("NavBtn"))
                .ToList();
            Assert.True(navButtons.Count >= 7, $"Expected at least 7 sidebar NavBtn controls, found {navButtons.Count}.");

            Button activeHome = Assert.Single(navButtons, static b => b.Classes.Contains("Active"));
            Assert.Equal(35.0, activeHome.Height);
            Assert.Equal(new CornerRadius(7), activeHome.CornerRadius);
            Assert.Equal(1.0, FindNavIndicator(activeHome).Opacity);
            Assert.All(
                navButtons.Where(b => !ReferenceEquals(b, activeHome)),
                btn => Assert.Equal(0.0, FindNavIndicator(btn).Opacity));

            // 4. Switching navigation section moves the Fluent left pill indicator cleanly.
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);
            Button activeSettings = Assert.Single(navButtons, static b => b.Classes.Contains("Active"));
            Assert.NotSame(activeHome, activeSettings);
            Assert.Equal(0.0, FindNavIndicator(activeHome).Opacity);
            Assert.Equal(1.0, FindNavIndicator(activeSettings).Opacity);

            // 5. Light and Dark theme switching updates Sandvisor.UI Mica rail tokens cleanly.
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);
            SolidColorBrush lightSelectedBg = Assert.IsType<SolidColorBrush>(activeSettings.Background);
            Assert.Equal(Color.Parse("#0C000000"), lightSelectedBg.Color);

            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            SolidColorBrush darkSelectedBg = Assert.IsType<SolidColorBrush>(activeSettings.Background);
            Assert.Equal(Color.Parse("#12FFFFFF"), darkSelectedBg.Color);
            SolidColorBrush darkRailBg = Assert.IsType<SolidColorBrush>(sidebarRail.Background);
            Assert.Equal(Color.Parse("#141517"), darkRailBg.Color);

            // 6. Settings Sidebar Mica toggle defaults ON and updates MainWindow.TransparencyLevelHint live without restart.
            Assert.True(viewModel.Settings.EnableSidebarMica);
            Assert.Contains(WindowTransparencyLevel.Mica, window.TransparencyLevelHint);

            viewModel.Settings.EnableSidebarMica = false;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.Equal([WindowTransparencyLevel.None], window.TransparencyLevelHint);
            Assert.False(backend.CurrentState.Settings.EnableSidebarMica);

            viewModel.Settings.EnableSidebarMica = true;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.Contains(WindowTransparencyLevel.Mica, window.TransparencyLevelHint);
            Assert.True(backend.CurrentState.Settings.EnableSidebarMica);

            // 7. Unified Soft Recessed SegTrack/SegBtn + 29px SelectField/Field + 32x18 FlatToggle across Home and Settings.
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);
            HomeView homeView = FindSingleDescendant<HomeView>(window);
            Border segTrack = homeView
                .GetVisualDescendants()
                .OfType<Border>()
                .First(static b => b.IsEffectivelyVisible && b.Classes.Contains("SegTrack"));
            Assert.Equal(new CornerRadius(7), segTrack.CornerRadius);
            Assert.Equal(new Thickness(1), segTrack.BorderThickness);
            Assert.Equal(new Thickness(2), segTrack.Padding);
            SolidColorBrush lightTrackBg = Assert.IsType<SolidColorBrush>(segTrack.Background);
            SolidColorBrush lightTrackBorder = Assert.IsType<SolidColorBrush>(segTrack.BorderBrush);
            Assert.Equal(Color.Parse("#EBEEF3"), lightTrackBg.Color);
            Assert.Equal(lightTrackBg.Color, lightTrackBorder.Color);

            List<Button> lifecycleSegButtons = homeView
                .GetVisualDescendants()
                .OfType<Border>()
                .Where(static b => b.IsEffectivelyVisible && b.Classes.Contains("SegTrack"))
                .Skip(1)
                .First()
                .GetVisualDescendants()
                .OfType<Button>()
                .Where(static b => b.Classes.Contains("SegBtn"))
                .ToList();
            Assert.Equal(2, lifecycleSegButtons.Count);
            Button activeSegBtn = Assert.Single(lifecycleSegButtons, static b => b.Classes.Contains("Active"));
            Button inactiveSegBtn = Assert.Single(lifecycleSegButtons, static b => !b.Classes.Contains("Active"));
            Assert.Equal(FontWeight.Medium, activeSegBtn.FontWeight);
            Assert.Equal(FontWeight.Normal, inactiveSegBtn.FontWeight);
            Assert.Equal(new Thickness(0), activeSegBtn.BorderThickness);
            Assert.Equal(Color.Parse("#FFFFFF"), Assert.IsType<SolidColorBrush>(activeSegBtn.Background).Color);
            Assert.Equal(Color.Parse("#111827"), Assert.IsType<SolidColorBrush>(activeSegBtn.Foreground).Color);
            Border activeSegBorder = activeSegBtn.GetVisualDescendants().OfType<Border>().First(static b => b.Name == "PART_Border");
            Border inactiveSegBorder = inactiveSegBtn.GetVisualDescendants().OfType<Border>().First(static b => b.Name == "PART_Border");
            Assert.NotEqual(default, activeSegBorder.BoxShadow);
            Assert.Equal(default, inactiveSegBorder.BoxShadow);

            // Toggling active segment cleanly moves elevated thumb styling and shadow without stale state.
            viewModel.SetLifecyclePersistentCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(default, activeSegBorder.BoxShadow);
            Assert.NotEqual(default, inactiveSegBorder.BoxShadow);
            Assert.Equal(FontWeight.Normal, activeSegBtn.FontWeight);
            Assert.Equal(FontWeight.Medium, inactiveSegBtn.FontWeight);
            viewModel.SetLifecycleEphemeralCommand.Execute(null);
            PumpUi(window);

            // Dark theme updates Soft Recessed well and lifted graphite thumb tokens reactively.
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            Assert.Equal(Color.Parse("#121316"), Assert.IsType<SolidColorBrush>(segTrack.Background).Color);
            Assert.Equal(Color.Parse("#26282F"), Assert.IsType<SolidColorBrush>(segTrack.BorderBrush).Color);
            Assert.Equal(Color.Parse("#2C2F37"), Assert.IsType<SolidColorBrush>(activeSegBtn.Background).Color);
            Assert.Equal(Color.Parse("#F3F4F6"), Assert.IsType<SolidColorBrush>(activeSegBtn.Foreground).Color);
            Assert.NotEqual(default, activeSegBorder.BoxShadow);

            ComboBox homeClipboardCombo = Assert.IsType<ComboBox>(homeView.FindControl<ComboBox>("HomeClipboardComboBox"));
            Assert.Equal(29.0, homeClipboardCombo.Height);
            ToggleButton homeGpuToggle = Assert.IsType<ToggleButton>(homeView.FindControl<ToggleButton>("HomeGpuToggle"));
            Assert.Equal(32.0, homeGpuToggle.Width);
            Assert.Equal(18.0, homeGpuToggle.Height);

            // 8. Home quick overrides (Clipboard, GPU, Behavior monitoring) sync cleanly & forward to LaunchSandboxRequest.
            Assert.False(viewModel.HomeGpuEnabled);
            viewModel.SelectedHomeClipboardOption = viewModel.HomeClipboardOptions
                .Single(static o => o.Value == ClipboardMode.Bidirectional);
            viewModel.HomeGpuEnabled = true;
            viewModel.HomeBehaviorMonitoringEnabled = false;
            await viewModel.Settings.WaitForPendingSaveAsync();
            Assert.Equal(ClipboardMode.Bidirectional, backend.CurrentState.Settings.DefaultClipboardMode);
            Assert.Equal(GpuMode.Default, backend.CurrentState.Settings.DefaultGpuMode);
            // Global admin-protected EnableBehaviorMonitoring remains untouched when toggled on Home.
            Assert.True(backend.CurrentState.Settings.EnableBehaviorMonitoring);

            // Editing an unrelated default in Settings must NOT clobber Home's per-launch Behavior monitoring override.
            viewModel.Settings.DefaultLifecycleMode = LifecycleMode.Persistent;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.False(viewModel.HomeBehaviorMonitoringEnabled);
            viewModel.Settings.DefaultLifecycleMode = LifecycleMode.Ephemeral;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            // Verify EnableSidebarMica is a non-admin preference and defaults to true on legacy state.json payloads.
            SandvisorGlobalSettings baselineSettings = new(SandvisorConstants.DefaultDataRoot);
            Assert.False(Sandvisor.Service.Orchestration.SandboxOrchestrator.HasAdminSettingChanged(
                baselineSettings,
                baselineSettings with { EnableSidebarMica = false }));
            SandvisorGlobalSettings? legacyDeserialized = JsonSerializer.Deserialize(
                """{"dataRootPath":"C:\\ProgramData\\Sandvisor","uiTheme":"light"}""",
                SandvisorStateJsonContext.Default.SandvisorGlobalSettings);
            Assert.NotNull(legacyDeserialized);
            Assert.True(legacyDeserialized.EnableSidebarMica);

            string samplePath = Path.Combine(Path.GetTempPath(), $"sandvisor-override-launch-{Guid.NewGuid():N}.txt");
            await File.WriteAllTextAsync(samplePath, "hello");
            try
            {
                await viewModel.HandleDroppedPathsAsync([samplePath]);
            }
            finally
            {
                File.Delete(samplePath);
            }

            IpcRequest launchIpc = backend.SentRequests.Last(static r => r.Command == IpcCommands.LaunchSandbox);
            Assert.NotNull(launchIpc.Launch);
            Assert.Equal(ClipboardMode.Bidirectional, launchIpc.Launch.ClipboardOverride);
            Assert.Equal(GpuMode.Default, launchIpc.Launch.GpuModeOverride);
            Assert.False(launchIpc.Launch.BehaviorMonitoringOverride);

            // 9. Proposal C Top-Bar adaptive status icon & compact dropdown popover navigate to Activity and close on onboarding.
            Assert.True(viewModel.IsTopBarStatusIconOnly);
            Assert.False(viewModel.IsStatusPopoverOpen);
            viewModel.ToggleStatusPopoverCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.IsStatusPopoverOpen);
            Panel popoverOverlay = Assert.IsType<Panel>(window.FindControl<Panel>("TopBarStatusPopoverOverlay"));
            Assert.True(popoverOverlay.IsVisible);

            // Capture live popover state if screenshot capture is active.
            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "topbar-popover-home-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "topbar-popover-home-dark.png");
            }

            viewModel.IsOnboardingActive = true;
            PumpUi(window);
            Assert.False(viewModel.IsStatusPopoverOpen);
            viewModel.IsOnboardingActive = false;
            PumpUi(window);

            viewModel.ToggleStatusPopoverCommand.Execute(null);
            PumpUi(window);
            viewModel.OpenActivityFromStatusPopoverCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.IsStatusPopoverOpen);
            Assert.Equal(NavigationSection.Activity, viewModel.CurrentSection);
        }
        finally
        {
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task TopBarStatusAndPopoverDistinguishWarmStandbyPreparingFailedIdleAndReadyStates()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);

        SandvisorStateDocument seedState = CreateSeedState(SandvisorLocalizer.EnglishLanguageCode);
        WarmStandbyStatus currentStandby = new(
            Enabled: true,
            Ready: false,
            TemplateId: null,
            TemplateName: null,
            ComputeSystemId: null,
            EstimatedMemoryMb: 0,
            IsPreparing: true,
            LastError: null);

        var backend = new RecordingBackendClient(seedState, CreateSeedRunning());
        backend.CustomHandler = (request, _) =>
        {
            if (request.Command == IpcCommands.GetStatus)
            {
                return Task.FromResult<IpcResponse?>(new IpcResponse(
                    request.RequestId,
                    Success: true,
                    State: backend.CurrentState,
                    RunningSandboxes: [.. backend.RunningSandboxes],
                    StandbyStatus: currentStandby,
                    HostGpus: backend.HostGpus,
                    HasAdminAccess: backend.HasAdminAccess,
                    HasOtherUsersResources: backend.HasOtherUsersResources));
            }

            return Task.FromResult<IpcResponse?>(null);
        };

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

            // 1. Preparing state (Enabled=true, Ready=false, IsPreparing=true) -> blue spinner pill.
            Assert.True(viewModel.IsSidebarStatusBusy);
            Assert.True(viewModel.IsTopBarStatusBusyPill);
            Assert.False(viewModel.IsTopBarStatusWarnPill);
            Assert.False(viewModel.IsStandbyDotWarn);
            Assert.Equal(Loc.Instance.StandbyPreparing, viewModel.StandbyStatusText);
            Assert.Equal(Loc.Instance.StandbyPreparing, viewModel.StatusPopoverQuickLaunchValue);

            Button? busyButton = window.FindControl<Button>("TopBarStatusBusyButton");
            Button? warnButton = window.FindControl<Button>("TopBarStatusWarnButton");
            Assert.NotNull(busyButton);
            Assert.NotNull(warnButton);
            Assert.True(busyButton.IsEffectivelyVisible);
            Assert.False(warnButton.IsEffectivelyVisible);

            viewModel.ToggleStatusPopoverCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "standby-preparing-popover-light.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "standby-preparing-popover-dark.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);

            // 2. Failed state (Enabled=true, Ready=false, IsPreparing=false, LastError!=null) -> amber warning pill & card.
            currentStandby = new WarmStandbyStatus(
                Enabled: true,
                Ready: false,
                TemplateId: null,
                TemplateName: null,
                ComputeSystemId: null,
                EstimatedMemoryMb: 0,
                IsPreparing: false,
                LastError: "HCS operation 'HcsStartComputeSystem' failed with HRESULT 0x80070005: Access is denied.");

            await viewModel.RefreshStateAsync();
            PumpUi(window);

            Assert.False(viewModel.IsSidebarStatusBusy);
            Assert.False(viewModel.IsTopBarStatusBusyPill);
            Assert.True(viewModel.HasWarmStandbyFailure);
            Assert.True(viewModel.IsStandbyDotWarn);
            Assert.True(viewModel.IsTopBarStatusWarnPill);
            Assert.True(viewModel.HasStatusPopoverWarningCard);
            Assert.False(busyButton.IsEffectivelyVisible);
            Assert.True(warnButton.IsEffectivelyVisible);
            Assert.Equal(Loc.Instance.StandbyFailed, viewModel.StandbyStatusText);
            Assert.Equal(Loc.Instance.StandbyFailedShort, viewModel.StatusPopoverQuickLaunchValue);
            Assert.Equal(Loc.Instance.StandbyFailedTooltip, viewModel.StatusPopoverWarningMessage);

            // Onboarding summary mirrors Failed state accurately when synced during onboarding.
            viewModel.Onboarding.SyncFromState(seedState, currentStandby);
            Assert.False(viewModel.Onboarding.IsStandbyDotBlue);
            Assert.True(viewModel.Onboarding.IsStandbyDotWarn);
            Assert.False(viewModel.Onboarding.IsStandbyDotOn);
            Assert.Equal(Loc.Instance.StandbyFailed, viewModel.Onboarding.SummaryStandbyText);

            CaptureIfRequested(window, captureDir, "standby-failed-popover-light.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "standby-failed-popover-dark.png");

            // Live zh-CN switch refreshes failed pill, popover row, and warning card immediately.
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);
            Assert.Equal("快速启动准备失败", viewModel.StandbyStatusText);
            Assert.Equal("准备失败", viewModel.StatusPopoverQuickLaunchValue);
            Assert.Equal("后台快速启动准备失败，请在活动日志中查看详情。", viewModel.StatusPopoverWarningMessage);
            CaptureIfRequested(window, captureDir, "standby-failed-popover-zh-dark.png");

            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "standby-failed-popover-zh-light.png");

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            PumpUi(window);

            // 3. Idle state (Enabled=true, Ready=false, IsPreparing=false, LastError=null) -> calm icon-only, NOT Preparing.
            currentStandby = new WarmStandbyStatus(
                Enabled: true,
                Ready: false,
                TemplateId: null,
                TemplateName: null,
                ComputeSystemId: null,
                EstimatedMemoryMb: 0,
                IsPreparing: false,
                LastError: null);

            await viewModel.RefreshStateAsync();
            PumpUi(window);

            Assert.False(viewModel.IsSidebarStatusBusy);
            Assert.False(viewModel.HasWarmStandbyFailure);
            Assert.False(viewModel.IsStandbyDotWarn);
            Assert.True(viewModel.IsTopBarStatusIconOnly);
            Assert.Equal(Loc.Instance.StandbyStandingBy, viewModel.StandbyStatusText);
            Assert.Equal(Loc.Instance.StandbyStandingBy, viewModel.StatusPopoverQuickLaunchValue);
            viewModel.Onboarding.SyncFromState(seedState, currentStandby);
            Assert.False(viewModel.Onboarding.IsStandbyDotBlue);
            Assert.False(viewModel.Onboarding.IsStandbyDotWarn);
            Assert.True(viewModel.Onboarding.IsStandbyDotOff);

            // 4. Ready state (Enabled=true, Ready=true) -> green dot, icon-only top bar, Ready popover value.
            currentStandby = new WarmStandbyStatus(
                Enabled: true,
                Ready: true,
                TemplateId: CleanTemplateId,
                TemplateName: "Clean System",
                ComputeSystemId: "standby-ready-vm",
                EstimatedMemoryMb: 128,
                IsPreparing: false,
                LastError: null);

            await viewModel.RefreshStateAsync();
            PumpUi(window);

            Assert.False(viewModel.IsSidebarStatusBusy);
            Assert.False(viewModel.IsStandbyDotWarn);
            Assert.True(viewModel.IsStandbyDotOn);
            Assert.True(viewModel.IsTopBarStatusIconOnly);
            Assert.Equal(Loc.Instance.StatusPopoverReady, viewModel.StatusPopoverQuickLaunchValue);
            viewModel.Onboarding.SyncFromState(seedState, currentStandby);
            Assert.True(viewModel.Onboarding.IsStandbyDotOn);

            CaptureIfRequested(window, captureDir, "standby-ready-popover-light.png");
            viewModel.CloseStatusPopoverCommand.Execute(null);
            PumpUi(window);
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task LaunchNotificationReadinessFocusSettlePerSandboxIsolationAndConcurrentLaunchesWorkCleanly()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        string tempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorLaunchTiming_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        string appFile = Path.Combine(tempRoot, "installer.exe");
        string folderDir = Path.Combine(tempRoot, "ProjectFolder");
        Directory.CreateDirectory(folderDir);
        await File.WriteAllTextAsync(appFile, "installer-stub");

        try
        {
            var backend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.EnglishLanguageCode));
            using var rail = new RecordingRailSessionController
            {
                AutoEmitWindowReadyOnLaunch = false,
            };
            var nativeNotifications = new RecordingNativeNotificationService
            {
                IsMainWindowFocused = false,
            };

            // 1. Direct shared RailLaunchReadinessWaiter: WindowReady vs WindowlessReady vs SessionFailed vs FocusSettle.
            using (RailLaunchReadinessScope scope = RailLaunchReadinessWaiter.Begin(rail, "sbx-waiter-1", shouldWaitForReady: true))
            {
                rail.EmitSessionError("sbx-waiter-1", "Simulated early RAIL error");
                RailLaunchReadinessResult failedResult = await scope.WaitAsync(
                    backend,
                    DateTimeOffset.UtcNow,
                    readinessTimeout: TimeSpan.FromSeconds(5),
                    windowlessProcessGrace: TimeSpan.FromSeconds(2),
                    pollInterval: TimeSpan.FromMilliseconds(20));
                Assert.Equal(RailLaunchReadinessKind.SessionFailed, failedResult.Kind);
                Assert.Equal("Simulated early RAIL error", failedResult.ErrorMessage);
                Assert.False(failedResult.IsReady);
            }

            nativeNotifications.FocusedRailSandboxId = string.Empty;
            _ = Task.Run(async () =>
            {
                await Task.Delay(35);
                nativeNotifications.FocusedRailSandboxId = "sbx-settle";
            });
            bool settledFocused = await RailLaunchReadinessWaiter.WaitForSandboxFocusSettleAsync(
                nativeNotifications,
                "sbx-settle",
                allowSettleDelay: true,
                settleTimeout: TimeSpan.FromMilliseconds(1000),
                pollInterval: TimeSpan.FromMilliseconds(15));
            Assert.True(settledFocused);

            nativeNotifications.FocusedRailSandboxId = "sbx-other";
            bool wrongSandboxFocused = await RailLaunchReadinessWaiter.WaitForSandboxFocusSettleAsync(
                nativeNotifications,
                "sbx-settle",
                allowSettleDelay: false);
            Assert.False(wrongSandboxFocused);

            // 2. Background --ui launch where a native progress toast WAS shown and THIS sandbox's window
            //    (e.g., UAC consent prompt or foreground app) immediately takes focus:
            //    progress toast MUST be replaced in-place with "Started in sandbox" (never removed/stuck at 90%),
            //    and completes immediately without waiting for HomeLaunchResetDelayMs (1500ms).
            nativeNotifications.ClearAll();
            nativeNotifications.IsMainWindowFocused = false;
            nativeNotifications.FocusedRailSandboxId = string.Empty;

            using var viewModel = new MainViewModel(backend, rail, nativeNotifications)
            {
                HomeLaunchResetDelayMs = 1500,
                ActivationBatchDelayMs = 0,
                LaunchReadinessTimeout = TimeSpan.FromSeconds(5),
                WindowlessProcessGrace = TimeSpan.FromSeconds(2),
                LaunchReadinessPollInterval = TimeSpan.FromMilliseconds(25),
                RailFocusSettleTimeout = TimeSpan.FromMilliseconds(800),
            };
            await viewModel.RefreshStateAsync();

            Task singleBgLaunch = viewModel.HandleStartupArgumentsAsync(["--run-ephemeral", appFile]);
            DateTime deadline = DateTime.UtcNow.AddSeconds(2);
            while (rail.LaunchCalls.Count == 0 && DateTime.UtcNow < deadline)
            {
                await Task.Delay(10);
            }

            string bgSandboxId = Assert.Single(rail.LaunchCalls).SandboxId;
            var swBg = System.Diagnostics.Stopwatch.StartNew();
            nativeNotifications.FocusedRailSandboxId = bgSandboxId;
            rail.EmitWindowCount(bgSandboxId, 1);
            await singleBgLaunch.WaitAsync(TimeSpan.FromSeconds(3));
            swBg.Stop();

            Assert.True(swBg.Elapsed < TimeSpan.FromMilliseconds(1000), $"Expected background completion without 1500ms UI hold, took {swBg.ElapsedMilliseconds}ms.");
            Assert.NotEmpty(nativeNotifications.ProgressUpdates);
            RecordedNativeNotification bgCompleted = Assert.Single(nativeNotifications.Notifications);
            Assert.Equal(Loc.Instance.NotifyStartedTitle, bgCompleted.Title);
            Assert.Equal("installer.exe", bgCompleted.Message);
            Assert.Equal(bgSandboxId, bgCompleted.SandboxIdToOpen);
            Assert.Equal(nativeNotifications.ProgressUpdates[0].Tag, bgCompleted.Tag);
            Assert.Equal(nativeNotifications.ProgressUpdates[0].Group, bgCompleted.Group);
            Assert.Empty(nativeNotifications.RemovedNotifications);

            // 3. Foreground Home launch (NO native progress toast shown):
            //    - 3a: THIS sandbox takes foreground focus 35ms after WindowReady -> suppressed via focus settle (no native toast).
            //    - 3b: A DIFFERENT sandbox holds focus when THIS sandbox finishes -> still emits "Started in sandbox".
            nativeNotifications.ClearAll();
            rail.LaunchCalls.Clear();
            nativeNotifications.IsMainWindowFocused = true;
            nativeNotifications.FocusedRailSandboxId = string.Empty;
            viewModel.HomeLaunchResetDelayMs = 0;

            Task fgLaunchFocused = viewModel.HandleDroppedPathsAsync([appFile]);
            deadline = DateTime.UtcNow.AddSeconds(2);
            while (rail.LaunchCalls.Count == 0 && DateTime.UtcNow < deadline)
            {
                await Task.Delay(10);
            }

            string fgSandboxId = Assert.Single(rail.LaunchCalls).SandboxId;
            nativeNotifications.IsMainWindowFocused = false;
            rail.EmitWindowCount(fgSandboxId, 1);
            _ = Task.Run(async () =>
            {
                await Task.Delay(35);
                nativeNotifications.FocusedRailSandboxId = fgSandboxId;
            });
            await fgLaunchFocused.WaitAsync(TimeSpan.FromSeconds(3));

            Assert.Empty(nativeNotifications.ProgressUpdates);
            Assert.Empty(nativeNotifications.Notifications);
            Assert.Empty(nativeNotifications.RemovedNotifications);

            nativeNotifications.ClearAll();
            rail.LaunchCalls.Clear();
            nativeNotifications.IsMainWindowFocused = true;
            nativeNotifications.FocusedRailSandboxId = string.Empty;

            Task fgLaunchOtherFocused = viewModel.HandleDroppedPathsAsync([appFile]);
            deadline = DateTime.UtcNow.AddSeconds(2);
            while (rail.LaunchCalls.Count == 0 && DateTime.UtcNow < deadline)
            {
                await Task.Delay(10);
            }

            string fgOtherSandboxId = Assert.Single(rail.LaunchCalls).SandboxId;
            nativeNotifications.IsMainWindowFocused = false;
            nativeNotifications.FocusedRailSandboxId = "sbx-other-running";
            rail.EmitWindowCount(fgOtherSandboxId, 1);
            await fgLaunchOtherFocused.WaitAsync(TimeSpan.FromSeconds(3));

            Assert.Empty(nativeNotifications.ProgressUpdates);
            RecordedNativeNotification fgOtherCompleted = Assert.Single(nativeNotifications.Notifications);
            Assert.Equal(Loc.Instance.NotifyStartedTitle, fgOtherCompleted.Title);
            Assert.Equal("installer.exe", fgOtherCompleted.Message);
            Assert.Equal(fgOtherSandboxId, fgOtherCompleted.SandboxIdToOpen);

            // 4. Concurrent multi-sandbox launches (Slow App A + Fast Folder B, both with progress toasts):
            //    - Launch B finishes first while taking foreground focus (FocusedRailSandboxId = sandboxB):
            //      replaces Launch B's progress toast in-place with "Started in sandbox" and does NOT clear Launch A's Home progress!
            //    - Launch A finishes later while Sandbox B is STILL focused:
            //      replaces Launch A's progress toast in-place with "Started in sandbox" using Launch A's own tag!
            nativeNotifications.ClearAll();
            rail.LaunchCalls.Clear();
            nativeNotifications.IsMainWindowFocused = false;
            nativeNotifications.FocusedRailSandboxId = string.Empty;
            viewModel.HomeLaunchResetDelayMs = 1500;

            var appLaunchGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var concurrentRunningLock = new Lock();
            List<RunningSandboxInfo> concurrentRunningSandboxes = [];
            string? sandboxAId = null;
            string? sandboxBId = null;
            int launchCounter = 0;
            int simulateConcurrentVpnPhase = 0;

            backend.CustomHandler = async (req, ct) =>
            {
                if (req.Command == IpcCommands.LaunchSandbox && req.Launch is not null)
                {
                    bool isAppLaunch = string.Equals(req.Launch.TargetPath, appFile, StringComparison.OrdinalIgnoreCase);
                    if (isAppLaunch)
                    {
                        await appLaunchGate.Task.WaitAsync(ct);
                    }
                    else
                    {
                        Volatile.Write(ref simulateConcurrentVpnPhase, 1);
                        await Task.Delay(350, ct);
                        Volatile.Write(ref simulateConcurrentVpnPhase, 0);
                    }

                    int seq = Interlocked.Increment(ref launchCounter);
                    string sbxId = isAppLaunch ? $"eph-app-{seq}" : $"eph-folder-{seq}";
                    if (isAppLaunch)
                    {
                        sandboxAId = sbxId;
                    }
                    else
                    {
                        sandboxBId = sbxId;
                    }

                    var launchedInfo = new RunningSandboxInfo(
                        sbxId,
                        $"vm-{sbxId}",
                        isAppLaunch ? "installer.exe" : "ProjectFolder",
                        LifecycleMode.Ephemeral,
                        SandboxInstanceState.Running,
                        ActiveWindowCount: 0,
                        ActiveProcessCount: 1,
                        LocalRdpTunnelPort: 56000 + seq,
                        BorderAccentHex: "#0066CC",
                        GuestUsername: SandvisorConstants.DefaultGuestUsername,
                        ProtectedPasswordBase64: null,
                        StartedAtUtc: DateTimeOffset.UtcNow,
                        LaunchCommand: new GuestLaunchDescriptor(
                            ExecutablePath: null,
                            FilePath: isAppLaunch ? @"C:\Sandbox\Files\installer.exe" : @"C:\Sandbox\Shared\ProjectFolder",
                            WorkingDirectory: null,
                            Arguments: null));

                    lock (concurrentRunningLock)
                    {
                        concurrentRunningSandboxes.Add(launchedInfo);
                    }

                    return new IpcResponse(req.RequestId, Success: true, LaunchedSandbox: launchedInfo);
                }

                if (req.Command == IpcCommands.GetStatus)
                {
                    List<RunningSandboxInfo> runningSnapshot;
                    lock (concurrentRunningLock)
                    {
                        runningSnapshot = [.. concurrentRunningSandboxes];
                    }

                    // Simulate global ActiveLaunchPhase == ConfiguringVpn while a sibling launch is concurrently running.
                    return new IpcResponse(
                        req.RequestId,
                        Success: true,
                        State: CreateSeedState(SandvisorLocalizer.EnglishLanguageCode),
                        RunningSandboxes: runningSnapshot,
                        ActiveLaunchPhase: Volatile.Read(ref simulateConcurrentVpnPhase) != 0 ? "ConfiguringVpn" : null);
                }

                return null;
            };

            Task launchATask = viewModel.HandleStartupArgumentsAsync(["--run-ephemeral", appFile]);
            deadline = DateTime.UtcNow.AddSeconds(2);
            while (!viewModel.IsHomeLaunching && DateTime.UtcNow < deadline)
            {
                await Task.Delay(10);
            }

            Assert.True(viewModel.IsHomeLaunching);

            // Start concurrent Folder B while App A is still gated inside LaunchSandbox.
            Task launchBTask = viewModel.HandleStartupArgumentsAsync(["--map-ro", folderDir]);
            deadline = DateTime.UtcNow.AddSeconds(2);
            while (sandboxBId is null || rail.LaunchCalls.Count == 0)
            {
                Assert.True(DateTime.UtcNow < deadline, "Timed out waiting for concurrent Folder B to reach RAIL attach.");
                await Task.Delay(10);
            }

            // Folder B opens its Explorer window and takes foreground focus.
            nativeNotifications.FocusedRailSandboxId = sandboxBId;
            rail.EmitWindowCount(sandboxBId, 1);
            await launchBTask.WaitAsync(TimeSpan.FromSeconds(2));

            // Launch B finished while Launch A is still active: Home launching card must remain active for Launch A,
            // and Launch B's progress toast transitions in-place to "Started in sandbox".
            Assert.True(viewModel.IsHomeLaunching);
            RecordedNativeNotification folderCompleted = Assert.Single(nativeNotifications.Notifications);
            Assert.Equal(Loc.Instance.NotifyStartedTitle, folderCompleted.Title);
            Assert.Equal("ProjectFolder", folderCompleted.Message);
            Assert.Equal(sandboxBId, folderCompleted.SandboxIdToOpen);
            Assert.Empty(nativeNotifications.RemovedNotifications);

            // Non-VPN Launch A must never have been tricked into ConfiguringVpn by global ActiveLaunchPhase.
            Assert.DoesNotContain(
                nativeNotifications.ProgressUpdates,
                p => string.Equals(p.StatusText, Loc.Instance.HomeLaunchStepVpn, StringComparison.Ordinal));

            // Now let App A complete while Sandbox B STILL holds foreground focus.
            appLaunchGate.TrySetResult();
            deadline = DateTime.UtcNow.AddSeconds(2);
            while (sandboxAId is null || rail.LaunchCalls.Count < 2)
            {
                Assert.True(DateTime.UtcNow < deadline, "Timed out waiting for App A to reach RAIL attach.");
                await Task.Delay(10);
            }

            rail.EmitWindowCount(sandboxAId, 1);
            await launchATask.WaitAsync(TimeSpan.FromSeconds(2));

            Assert.False(viewModel.IsHomeLaunching);
            Assert.Equal(2, nativeNotifications.Notifications.Count);
            RecordedNativeNotification appCompleted = nativeNotifications.Notifications[1];
            Assert.Equal(Loc.Instance.NotifyStartedTitle, appCompleted.Title);
            Assert.Equal("installer.exe", appCompleted.Message);
            Assert.Equal(sandboxAId, appCompleted.SandboxIdToOpen);
            Assert.NotEqual(folderCompleted.Tag, appCompleted.Tag);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }
}
