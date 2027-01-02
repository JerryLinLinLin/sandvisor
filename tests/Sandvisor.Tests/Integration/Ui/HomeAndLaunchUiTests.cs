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
public sealed class HomeAndLaunchUiTests : AvaloniaUiTestBase
{
    [AvaloniaFact]
    public async Task DroppingHostInstalledAppOpensModalDialogOnBothHomeDropWellAndSandboxRow()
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

            HomeView homeView = FindSingleDescendant<HomeView>(window);
            Border? heroDropZone = homeView.FindControl<Border>("HeroDropZone");
            Assert.NotNull(heroDropZone);

            const string HostNotepadPath = @"C:\Windows\System32\notepad.exe";
            await SimulateHeadlessDropAsync(window, heroDropZone, HostNotepadPath);
            PumpUi(window);

            // F-05 opens clean Modal Dialog and blocks automatic launch.
            Assert.True(viewModel.HasActiveDialog);
            Assert.NotNull(viewModel.ActiveDialog);
            Assert.Equal(ModalDialogKind.HostInstalledWarning, viewModel.ActiveDialog.Kind);
            Assert.True(viewModel.HasHostInstallWarning);
            Assert.DoesNotContain(backend.SentRequests, req => req.Command == IpcCommands.LaunchSandbox);

            // Confirm "Run anyway" (Secondary button) dispatches forced launch & forwards LaunchCommand to RAIL.
            await viewModel.ActiveDialog.ExecuteSecondaryCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.False(viewModel.HasActiveDialog);
            IpcRequest firstLaunch = Assert.Single(backend.SentRequests, req => req.Command == IpcCommands.LaunchSandbox);
            Assert.NotNull(firstLaunch.Launch);
            Assert.True(firstLaunch.Launch.ForceHostInstalledRun);
            Assert.Equal(HostNotepadPath, firstLaunch.Launch.TargetPath, StringComparer.OrdinalIgnoreCase);
            RailLaunchCall railCall = Assert.Single(rail.LaunchCalls);
            Assert.Equal(HostNotepadPath, railCall.GuestExecutablePath, StringComparer.OrdinalIgnoreCase);

            // Dropping a host-installed executable onto an EXISTING sandbox row MUST ALSO trigger the F-05 modal dialog.
            Border sandboxRow = homeView
                .GetVisualDescendants()
                .OfType<Border>()
                .Single(border =>
                    border.Classes.Contains("SandboxRow")
                    && border.DataContext is HomeSandboxRowViewModel row
                    && string.Equals(row.SandboxId, DevSandboxId, StringComparison.OrdinalIgnoreCase));

            await SimulateHeadlessDropAsync(window, sandboxRow, HostNotepadPath);
            PumpUi(window);

            Assert.True(viewModel.HasActiveDialog);
            Assert.Equal(ModalDialogKind.HostInstalledWarning, viewModel.ActiveDialog!.Kind);

            await viewModel.ActiveDialog.ExecuteSecondaryCommand.ExecuteAsync(null);
            PumpUi(window);

            List<IpcRequest> allLaunches = backend.SentRequests.Where(r => r.Command == IpcCommands.LaunchSandbox).ToList();
            Assert.Equal(2, allLaunches.Count);
            Assert.Equal(DevSandboxId, allLaunches[1].Launch!.SandboxId);
            Assert.True(allLaunches[1].Launch!.ForceHostInstalledRun);
        }
        finally
        {
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task ContextMenuRunFlagsSkipOnboardingAndLaunchWithRequestedLifecycleMode()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        SandvisorStateDocument freshState = new(
            SchemaVersion: 1,
            Settings: new SandvisorGlobalSettings(
                DataRootPath: SandvisorConstants.DefaultDataRoot,
                UiLanguage: "en-US",
                UiTheme: "light",
                OnboardingCompleted: false),
            BaseImages: [],
            Templates: [],
            Sandboxes: []);

        var backend = new RecordingBackendClient(freshState);
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);

        string tempFile = Path.Combine(Path.GetTempPath(), $"sv-ctx-{Guid.NewGuid():N}.txt");
        await File.WriteAllTextAsync(tempFile, "test");
        try
        {
            viewModel.NotifyStartupActivationArgs(["--run-persistent", tempFile]);
            await viewModel.RefreshStateAsync();
            Assert.False(viewModel.IsOnboardingActive);

            await viewModel.HandleStartupArgumentsAsync(["--run-persistent", tempFile]);

            IpcRequest launchReq = Assert.Single(backend.SentRequests, r => r.Command == IpcCommands.LaunchSandbox);
            Assert.NotNull(launchReq.Launch);
            Assert.Equal(LifecycleMode.Persistent, launchReq.Launch.LifecycleMode);
            Assert.Equal(tempFile, launchReq.Launch.TargetPath, StringComparer.OrdinalIgnoreCase);
        }
        finally
        {
            File.Delete(tempFile);
        }
    }

    [AvaloniaFact]
    public async Task UxV130HomePureLaunchViewMaintenanceExclusionTemplateFilterAndLiveSidebarStatus()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        DateTimeOffset now = DateTimeOffset.UtcNow;
        SandvisorStateDocument baseSeed = CreateSeedState("zh-CN");
        var draftTemplate = new SoftwareTemplateRecord(
            Id: "tpl-draft-01",
            Name: "未锁定开发模板",
            Description: "Draft template",
            BaseImageId: baseSeed.BaseImages[0].Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-draft-01.vhdx",
            InstalledSoftware: [],
            IsSealedReadOnly: false,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        SoftwareTemplateRecord devTemplate = baseSeed.Templates[1];
        SandvisorStateDocument state = baseSeed with
        {
            Templates = [baseSeed.Templates[0], devTemplate, draftTemplate],
        };

        RunningSandboxInfo runningReview = CreateSeedRunning()[0];
        var runningMaintenance = new RunningSandboxInfo(
            SandboxId: $"maint-{devTemplate.Id}",
            ComputeSystemId: "vm-maint-01",
            Name: $"{devTemplate.Name} (Editor)",
            LifecycleMode: LifecycleMode.Persistent,
            State: SandboxInstanceState.Maintenance,
            ActiveWindowCount: 1,
            ActiveProcessCount: 1,
            LocalRdpTunnelPort: 53399,
            BorderAccentHex: "#FF9F0A",
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            StartedAtUtc: now,
            UseFullDesktopRdp: true,
            NetworkMode: NetworkIsolationMode.InternetOnly,
            MaintenanceTemplateId: devTemplate.Id);

        var launchGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        bool gateNextLaunch = true;
        var backend = new RecordingBackendClient(state, [runningReview, runningMaintenance])
        {
            CustomHandler = async (request, ct) =>
            {
                if (request.Command == IpcCommands.LaunchSandbox && gateNextLaunch)
                {
                    gateNextLaunch = false;
                    await launchGate.Task.WaitAsync(ct);
                    return new IpcResponse(request.RequestId, true, LaunchedSandbox: runningReview);
                }

                return null;
            },
        };
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail)
        {
            HomeLaunchResetDelayMs = 0,
            ActivationBatchDelayMs = 25,
        };

        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 1. Home must exclude Template Maintenance sessions from HomeSandboxes.
            Assert.DoesNotContain(viewModel.HomeSandboxes, r => r.SandboxId == runningMaintenance.SandboxId);
            Assert.Contains(viewModel.HomeSandboxes, r => r.SandboxId == runningReview.SandboxId);

            // 2. All sandbox template pickers must strictly exclude unsealed draft templates.
            Assert.DoesNotContain(viewModel.TemplateOptions, o => o.TemplateId == draftTemplate.Id);
            Assert.DoesNotContain(viewModel.Sandboxes.TemplateOptions, o => o.TemplateId == draftTemplate.Id);
            Assert.DoesNotContain(viewModel.Settings.TemplateOptions, o => o.TemplateId == draftTemplate.Id);

            // 3. Clean 3-column Templates view: no revision badges, no top hint banner, Clone workflow verified.
            TemplateItemViewModel cleanRow = Assert.Single(viewModel.Library.Templates, t => t.Id == CleanTemplateId);
            Assert.Equal(2, cleanRow.DependentSandboxCount);
            Assert.Equal(1, cleanRow.RunningSandboxCount);
            Assert.False(cleanRow.CanEdit);
            Assert.True(cleanRow.CanOpenSoftwareModal);
            Assert.False(cleanRow.CanDelete);
            Assert.True(cleanRow.CanClone);
            Assert.False(cleanRow.CanSeal);
            Assert.Equal(cleanRow.BaseImageName, cleanRow.SubtitleText);
            Assert.Equal(Loc.Instance.SoftwareStoreViewInventoryOrCloneTooltip, cleanRow.EditTooltip);
            Assert.Equal(Loc.Instance.LibraryTemplateDeleteBlockedTooltip, cleanRow.DeleteTooltip);

            TemplateItemViewModel draftRow = Assert.Single(viewModel.Library.Templates, t => t.Id == draftTemplate.Id);
            Assert.True(draftRow.IsDraft);
            Assert.True(draftRow.CanSeal);
            Assert.True(draftRow.CanEdit);
            Assert.True(draftRow.CanDelete);
            Assert.False(draftRow.CanClone);
            Assert.True(draftRow.IsDotWarn);
            Assert.DoesNotContain('·', draftRow.SubtitleText);

            TemplateItemViewModel editingRow = Assert.Single(viewModel.Library.Templates, t => t.Id == devTemplate.Id);
            Assert.True(editingRow.IsMaintenanceOpen);
            Assert.True(editingRow.IsPulsing);
            Assert.True(editingRow.CanSeal);
            Assert.False(editingRow.CanClone);

            // 4. Adaptive top-bar status pill reflects active operation and jumps to Templates.
            Assert.True(viewModel.IsSidebarStatusBusy);
            Assert.True(viewModel.IsTopBarStatusBusyPill);
            Assert.Equal(Loc.Instance.SidebarBusyEditingTemplate, viewModel.StandbyStatusText);
            Button? topBarBusyButton = window.FindControl<Button>("TopBarStatusBusyButton");
            Assert.NotNull(topBarBusyButton);
            Assert.True(topBarBusyButton.IsVisible);
            List<TextBlock> visibleTopBarTextBlocks = topBarBusyButton
                .GetVisualDescendants()
                .OfType<TextBlock>()
                .Where(tb => tb.IsVisible)
                .ToList();
            Assert.Single(visibleTopBarTextBlocks);
            Assert.Equal(Loc.Instance.SidebarBusyEditingTemplate, visibleTopBarTextBlocks[0].Text);

            viewModel.JumpToActiveSidebarOperationCommand.Execute(null);
            Assert.Equal(NavigationSection.Templates, viewModel.CurrentSection);
            PumpUi(window);

            // Templates view has NO top hint subtitle banner — only the header row, collapsible create panel, and 3-column table.
            TemplatesView templatesView = FindSingleDescendant<TemplatesView>(window);
            Assert.Contains(
                templatesView.GetVisualDescendants().OfType<TextBlock>(),
                tb => string.Equals(tb.Text, Loc.Instance.LibraryColName, StringComparison.Ordinal));
            Assert.Contains(
                templatesView.GetVisualDescendants().OfType<TextBlock>(),
                tb => string.Equals(tb.Text, Loc.Instance.LibraryColStatus, StringComparison.Ordinal));
            Assert.Contains(
                templatesView.GetVisualDescendants().OfType<TextBlock>(),
                tb => string.Equals(tb.Text, Loc.Instance.LibraryColActions, StringComparison.Ordinal));

            CaptureIfRequested(window, screenshotDir, "v132-templates-light.png");

            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "v132-templates-dark.png");

            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            // Clone sealed template sends IpcCommands.CloneTemplate and adds cloned draft to Templates.
            await viewModel.Library.CloneTemplateCommand.ExecuteAsync(cleanRow);
            PumpUi(window);
            IpcRequest cloneReq = Assert.Single(backend.SentRequests, r => r.Command == IpcCommands.CloneTemplate);
            Assert.Equal(CleanTemplateId, cloneReq.TemplateId);
            Assert.Contains(viewModel.Library.Templates, t => t.Id.StartsWith("tpl-clone-", StringComparison.OrdinalIgnoreCase));

            // 5. Activity category icon mapping across all 6 categories + icon-led Activity screenshot.
            (ActivityCategory Category, IconKind ExpectedIcon)[] expectedIcons =
            [
                (ActivityCategory.Image, IconKind.Disc),
                (ActivityCategory.Sandbox, IconKind.Box),
                (ActivityCategory.Template, IconKind.Layers),
                (ActivityCategory.Network, IconKind.Globe),
                (ActivityCategory.Standby, IconKind.Zap),
                (ActivityCategory.System, IconKind.Settings),
            ];
            foreach ((ActivityCategory category, IconKind expectedIcon) in expectedIcons)
            {
                var item = new ActivityTimelineItemViewModel(
                    sortKey: 1,
                    timestampUtc: now,
                    category: category,
                    severity: ActivitySeverity.Info,
                    title: "Test",
                    detail: null,
                    targetId: null,
                    isInProgress: false);
                Assert.Equal(expectedIcon, item.CategoryIcon);
            }

            viewModel.NavigateActivityCommand.Execute(null);
            await viewModel.Activity.RefreshFromServiceAsync();
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "v132-activity-light.png");

            // 5b. Base Images 3-column table, dependent template delete guard, and Import ISO modal toggle.
            viewModel.NavigateBaseImagesCommand.Execute(null);
            PumpUi(window);
            BaseImageItemViewModel seedImage = Assert.Single(viewModel.Library.BaseImages);
            Assert.Equal("4", seedImage.DependentTemplateCountText);
            Assert.True(seedImage.HasDependentTemplates);
            Assert.False(seedImage.CanDelete);
            Assert.Equal(seedImage.EditionName, seedImage.SubtitleText);
            Assert.False(viewModel.Library.IsImportIsoOpen);
            CaptureIfRequested(window, screenshotDir, "v133-base-images-light.png");

            viewModel.Library.ToggleImportIsoPanelCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Library.IsImportIsoOpen);
            viewModel.Library.CloseImportIsoPanelCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.Library.IsImportIsoOpen);

            // Responsive maximized viewport check (1920x1080) across Base Images, Sandboxes, and Home.
            window.Width = 1920;
            window.Height = 1080;
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "v133-base-images-maximized.png");

            viewModel.NavigateSandboxesCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "v133-sandboxes-maximized.png");

            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "v133-home-maximized.png");

            window.Width = 1160;
            window.Height = 700;
            PumpUi(window);

            // 6. Settings DefaultDropLocation (desktop <-> downloads) real-time auto-save + screenshot.
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Settings.IsDropLocationDesktop);
            Assert.False(viewModel.Settings.IsDropLocationDownloads);

            viewModel.Settings.SetDropLocationDownloadsCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.True(viewModel.Settings.IsDropLocationDownloads);
            Assert.Equal(
                "downloads",
                backend.SentRequests.Last(r => r.Command == IpcCommands.UpdateSettings).Settings?.DefaultDropLocation);

            viewModel.Settings.SetDropLocationDesktopCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.True(viewModel.Settings.IsDropLocationDesktop);
            Assert.Equal(
                "desktop",
                backend.SentRequests.Last(r => r.Command == IpcCommands.UpdateSettings).Settings?.DefaultDropLocation);
            CaptureIfRequested(window, screenshotDir, "v132-settings-light.png");

            // 7. Home view + dimmed stopping row + pure-status launch view.
            viewModel.NavigateHomeCommand.Execute(null);
            viewModel.Sandboxes.SetSandboxBusy(runningReview.SandboxId, SandboxBusyAction.Stopping);
            PumpUi(window);
            HomeSandboxRowViewModel reviewHomeRow = Assert.Single(viewModel.HomeSandboxes, r => r.SandboxId == runningReview.SandboxId);
            Assert.True(reviewHomeRow.IsDimmed);
            Assert.True(reviewHomeRow.IsBusy);
            viewModel.Sandboxes.SetSandboxBusy(runningReview.SandboxId, SandboxBusyAction.None);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "v132-home-light.png");

            string tempFile = Path.Combine(Path.GetTempPath(), $"sandvisor-v132-{Guid.NewGuid():N}.txt");
            await File.WriteAllTextAsync(tempFile, "v1.3.2 launch test");
            try
            {
                Task launchTask = viewModel.HandleDroppedPathAsync(tempFile);
                PumpUi(window);

                Assert.True(viewModel.IsHomeLaunching);
                Assert.False(viewModel.IsHomeIdle);
                Assert.Single(viewModel.HomeLaunchSteps);
                Assert.True(viewModel.HomeLaunchSteps[0].IsActive);
                Assert.Equal(Loc.Instance.SidebarBusyLaunching, viewModel.StandbyStatusText);

                launchGate.SetResult(true);
                await launchTask;
                PumpUi(window);

                Assert.False(viewModel.IsHomeLaunching);
                Assert.True(viewModel.IsHomeIdle);
                Assert.Empty(viewModel.HomeLaunchSteps);
            }
            finally
            {
                File.Delete(tempFile);
            }

            // 8. Multi-file Explorer context menu batching: 3 concurrent --run-ephemeral invocations coalesce into ONE LaunchSandbox IPC request.
            string batchFile1 = Path.Combine(Path.GetTempPath(), $"sv-batch-1-{Guid.NewGuid():N}.txt");
            string batchFile2 = Path.Combine(Path.GetTempPath(), $"sv-batch-2-{Guid.NewGuid():N}.txt");
            string batchFile3 = Path.Combine(Path.GetTempPath(), $"sv-batch-3-{Guid.NewGuid():N}.txt");
            await File.WriteAllTextAsync(batchFile1, "1");
            await File.WriteAllTextAsync(batchFile2, "2");
            await File.WriteAllTextAsync(batchFile3, "3");
            try
            {
                int launchesBefore = backend.SentRequests.Count(r => r.Command == IpcCommands.LaunchSandbox);
                await Task.WhenAll(
                    viewModel.HandleStartupArgumentsAsync(["--run-ephemeral", batchFile1]),
                    viewModel.HandleStartupArgumentsAsync(["--run-ephemeral", batchFile2]),
                    viewModel.HandleStartupArgumentsAsync(["--run-ephemeral", batchFile3]));

                List<IpcRequest> batchLaunches = backend.SentRequests
                    .Where(r => r.Command == IpcCommands.LaunchSandbox)
                    .Skip(launchesBefore)
                    .ToList();
                IpcRequest coalesced = Assert.Single(batchLaunches);
                Assert.NotNull(coalesced.Launch);
                Assert.Equal(LifecycleMode.Ephemeral, coalesced.Launch.LifecycleMode);
                Assert.Equal(batchFile1, coalesced.Launch.TargetPath, StringComparer.OrdinalIgnoreCase);
                Assert.NotNull(coalesced.Launch.AdditionalTargetPaths);
                Assert.Equal(2, coalesced.Launch.AdditionalTargetPaths.Count);
                Assert.Contains(coalesced.Launch.AdditionalTargetPaths, p => string.Equals(p, batchFile2, StringComparison.OrdinalIgnoreCase));
                Assert.Contains(coalesced.Launch.AdditionalTargetPaths, p => string.Equals(p, batchFile3, StringComparison.OrdinalIgnoreCase));
            }
            finally
            {
                File.Delete(batchFile1);
                File.Delete(batchFile2);
                File.Delete(batchFile3);
            }
        }
        finally
        {
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task LaunchReadinessWaitResolvesImmediatelyOnWindowCountAndCleanlyOnWindowlessProcess()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        var backend = new RecordingBackendClient(CreateSeedState("en-US"));
        using var rail = new RecordingRailSessionController
        {
            AutoEmitWindowReadyOnLaunch = false,
        };
        using var viewModel = new MainViewModel(backend, rail)
        {
            HomeLaunchResetDelayMs = 0,
            LaunchReadinessTimeout = TimeSpan.FromSeconds(10),
            WindowlessProcessGrace = TimeSpan.FromSeconds(5),
            LaunchReadinessPollInterval = TimeSpan.FromMilliseconds(40),
            UnexpectedDisconnectReprobeDelay = TimeSpan.FromMilliseconds(20),
        };

        await viewModel.RefreshStateAsync();

        string tempFile = Path.Combine(Path.GetTempPath(), $"sv-ready-{Guid.NewGuid():N}.txt");
        await File.WriteAllTextAsync(tempFile, "readiness");
        try
        {
            // Case 1: GUI window readiness — stays in Launching step until WindowCountChanged(1) fires, then resolves immediately!
            Task guiLaunchTask = viewModel.HandleDroppedPathAsync(tempFile);

            // Wait until ConnectAndLaunchAsync has fired (rail.LaunchCalls populated).
            DateTime deadline = DateTime.UtcNow.AddSeconds(2);
            while (rail.LaunchCalls.Count == 0 && DateTime.UtcNow < deadline)
            {
                await Task.Delay(10);
            }

            Assert.Single(rail.LaunchCalls);
            Assert.True(viewModel.IsHomeLaunching);
            Assert.False(guiLaunchTask.IsCompleted);
            Assert.Contains(viewModel.HomeLaunchSteps, s => s.MessageKey == "Home.LaunchStepLaunching" && !s.IsCompleted);

            string guiSandboxId = rail.LaunchCalls[0].SandboxId;
            var swGui = System.Diagnostics.Stopwatch.StartNew();
            rail.EmitWindowCount(guiSandboxId, 1);
            await guiLaunchTask.WaitAsync(TimeSpan.FromSeconds(2));
            swGui.Stop();

            Assert.True(swGui.Elapsed < TimeSpan.FromSeconds(1), $"Expected immediate resolve on WindowCountChanged(1), took {swGui.ElapsedMilliseconds}ms");
            Assert.False(viewModel.IsHomeLaunching);

            // Case 2: Windowless CLI / silent app fallback — no window ever arrives, resolves cleanly after WindowlessProcessGrace (120ms) without stalling for 10s timeout!
            viewModel.LaunchReadinessTimeout = TimeSpan.FromSeconds(10);
            viewModel.WindowlessProcessGrace = TimeSpan.FromMilliseconds(120);
            viewModel.LaunchReadinessPollInterval = TimeSpan.FromMilliseconds(30);

            var swWindowless = System.Diagnostics.Stopwatch.StartNew();
            await viewModel.HandleDroppedPathAsync(tempFile).WaitAsync(TimeSpan.FromSeconds(3));
            swWindowless.Stop();

            Assert.Equal(2, rail.LaunchCalls.Count);
            Assert.True(swWindowless.Elapsed < TimeSpan.FromSeconds(2), $"Windowless fallback should resolve cleanly near 120ms grace, took {swWindowless.ElapsedMilliseconds}ms");
            Assert.False(viewModel.IsHomeLaunching);

            // Case 3: SessionDisconnected early exit resolves immediately without stalling and suppresses launch success toast!
            viewModel.Notifications.Clear();
            viewModel.WindowlessProcessGrace = TimeSpan.FromSeconds(8);
            Task disconnectLaunchTask = viewModel.HandleDroppedPathAsync(tempFile);
            deadline = DateTime.UtcNow.AddSeconds(2);
            while (rail.LaunchCalls.Count < 3 && DateTime.UtcNow < deadline)
            {
                await Task.Delay(10);
            }

            Assert.Equal(3, rail.LaunchCalls.Count);
            Assert.False(disconnectLaunchTask.IsCompleted);

            var swDisconnect = System.Diagnostics.Stopwatch.StartNew();
            rail.EmitSessionDisconnected(rail.LaunchCalls[2].SandboxId);
            await disconnectLaunchTask.WaitAsync(TimeSpan.FromSeconds(2));
            swDisconnect.Stop();

            Assert.True(swDisconnect.Elapsed < TimeSpan.FromSeconds(1), $"Disconnect early exit should resolve immediately, took {swDisconnect.ElapsedMilliseconds}ms");
            Assert.False(viewModel.IsHomeLaunching);
            Assert.DoesNotContain(viewModel.Notifications, n => !n.IsError);

            // Case 4: Unexpected RDP disconnect codes (e.g., 303 RDP_GFX OOM, 2308 drop, ext 6 / 0x1108)
            // surface an error toast when the sandbox is still running, while normal codes stay quiet.
            Assert.False(RailSessionManager.IsUnexpectedDisconnectReason(0, 0));
            Assert.False(RailSessionManager.IsUnexpectedDisconnectReason(1, 0));
            Assert.False(RailSessionManager.IsUnexpectedDisconnectReason(2, 0));
            Assert.False(RailSessionManager.IsUnexpectedDisconnectReason(3, 12));
            Assert.True(RailSessionManager.IsUnexpectedDisconnectReason(303, 0));
            Assert.True(RailSessionManager.IsUnexpectedDisconnectReason(2308, 0));
            Assert.True(RailSessionManager.IsUnexpectedDisconnectReason(3, 0));
            Assert.True(RailSessionManager.IsUnexpectedDisconnectReason(0, 6));
            Assert.True(RailSessionManager.IsUnexpectedDisconnectReason(2, 0x1108));

            viewModel.Notifications.Clear();
            string runningSandboxId = rail.LaunchCalls[2].SandboxId;
            rail.EmitSessionDisconnected(runningSandboxId, disconnectReason: 303, extendedDisconnectReason: 0);
            deadline = DateTime.UtcNow.AddSeconds(2);
            while (!viewModel.Notifications.Any(n => n.IsError) && DateTime.UtcNow < deadline)
            {
                Avalonia.Threading.Dispatcher.UIThread.RunJobs();
                await Task.Delay(20);
            }

            Assert.Contains(viewModel.Notifications, n => n.IsError && n.Body.Contains("303", StringComparison.Ordinal));
        }
        finally
        {
            File.Delete(tempFile);
        }
    }

    [AvaloniaFact]
    public async Task LaunchReadinessHandlesSecondDropEarlySessionFailureAndStaleExitedProcesses()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        SandvisorStateDocument seed = CreateSeedState("en-US");
        List<RunningSandboxInfo> initialRunning = CreateSeedRunning();
        bool forceZeroActiveProcessForDev = false;

        var backend = new RecordingBackendClient(seed, initialRunning)
        {
            CustomHandler = (request, _) =>
            {
                if (!forceZeroActiveProcessForDev)
                {
                    return Task.FromResult<IpcResponse?>(null);
                }

                if (request.Command == IpcCommands.LaunchSandbox
                    && string.Equals(request.Launch?.SandboxId, DevSandboxId, StringComparison.OrdinalIgnoreCase))
                {
                    string target = request.Launch!.TargetPath ?? @"C:\Windows\explorer.exe";
                    var launched = new RunningSandboxInfo(
                        SandboxId: DevSandboxId,
                        ComputeSystemId: "vm-dev-stale-test",
                        Name: "Dev Workspace",
                        LifecycleMode: LifecycleMode.Persistent,
                        State: SandboxInstanceState.Running,
                        ActiveWindowCount: 0,
                        ActiveProcessCount: 0,
                        LocalRdpTunnelPort: 54325,
                        BorderAccentHex: "#4338CA",
                        GuestUsername: SandvisorConstants.DefaultGuestUsername,
                        ProtectedPasswordBase64: null,
                        StartedAtUtc: DateTimeOffset.UtcNow,
                        LaunchCommand: new GuestLaunchDescriptor(ExecutablePath: target));
                    return Task.FromResult<IpcResponse?>(new IpcResponse(request.RequestId, true, LaunchedSandbox: launched));
                }

                if (request.Command == IpcCommands.GetStatus)
                {
                    var runningDev = new RunningSandboxInfo(
                        SandboxId: DevSandboxId,
                        ComputeSystemId: "vm-dev-stale-test",
                        Name: "Dev Workspace",
                        LifecycleMode: LifecycleMode.Persistent,
                        State: SandboxInstanceState.Running,
                        ActiveWindowCount: 0,
                        ActiveProcessCount: 0,
                        LocalRdpTunnelPort: 54325,
                        BorderAccentHex: "#4338CA",
                        GuestUsername: SandvisorConstants.DefaultGuestUsername,
                        ProtectedPasswordBase64: null,
                        StartedAtUtc: DateTimeOffset.UtcNow);
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        request.RequestId,
                        Success: true,
                        State: seed,
                        RunningSandboxes: [.. initialRunning, runningDev]));
                }

                return Task.FromResult<IpcResponse?>(null);
            },
        };

        using var rail = new RecordingRailSessionController
        {
            AutoEmitWindowReadyOnLaunch = false,
        };
        using var viewModel = new MainViewModel(backend, rail)
        {
            HomeLaunchResetDelayMs = 0,
            LaunchReadinessTimeout = TimeSpan.FromSeconds(10),
            WindowlessProcessGrace = TimeSpan.FromSeconds(5),
            LaunchReadinessPollInterval = TimeSpan.FromMilliseconds(30),
        };

        await viewModel.RefreshStateAsync();

        string tempFile = Path.Combine(Path.GetTempPath(), $"sv-audit-ready-{Guid.NewGuid():N}.txt");
        await File.WriteAllTextAsync(tempFile, "audit readiness");
        try
        {
            // 1. 2nd drop into an already-running sandbox with baselineWindowCount == 1 must wait for count > 1!
            rail.EmitWindowCount(ReviewSandboxId, 1);
            viewModel.Notifications.Clear();

            Task secondDropTask = viewModel.HandleDroppedPathAsync(tempFile, targetSandboxId: ReviewSandboxId);
            DateTime deadline = DateTime.UtcNow.AddSeconds(2);
            while (rail.LaunchCalls.Count == 0 && DateTime.UtcNow < deadline)
            {
                await Task.Delay(10);
            }

            Assert.Single(rail.LaunchCalls);
            Assert.True(viewModel.IsHomeLaunching);
            Assert.False(secondDropTask.IsCompleted);

            await Task.Delay(120);
            Assert.False(secondDropTask.IsCompleted);

            var swSecond = System.Diagnostics.Stopwatch.StartNew();
            rail.EmitWindowCount(ReviewSandboxId, 2);
            await secondDropTask.WaitAsync(TimeSpan.FromSeconds(2));
            swSecond.Stop();

            Assert.True(swSecond.Elapsed < TimeSpan.FromSeconds(1), $"Expected immediate resolve on WindowCountChanged(2), took {swSecond.ElapsedMilliseconds}ms");
            Assert.False(viewModel.IsHomeLaunching);
            Assert.Contains(viewModel.Notifications, n => !n.IsError);

            // 2. Synchronous SessionError emitted during ConnectAndLaunchAsync is caught before wait starts and suppresses success toast!
            viewModel.Notifications.Clear();
            rail.OnConnectAndLaunch = sb => rail.EmitSessionError(sb.SandboxId, "Early RAIL init failure");
            try
            {
                var swEarlyError = System.Diagnostics.Stopwatch.StartNew();
                await viewModel.HandleDroppedPathAsync(tempFile).WaitAsync(TimeSpan.FromSeconds(2));
                swEarlyError.Stop();

                Assert.True(swEarlyError.Elapsed < TimeSpan.FromSeconds(1), $"Early SessionError should resolve immediately, took {swEarlyError.ElapsedMilliseconds}ms");
                Assert.False(viewModel.IsHomeLaunching);
                Assert.Contains(viewModel.Notifications, n => n.IsError && n.Body.Contains("Early RAIL init failure", StringComparison.Ordinal));
                Assert.DoesNotContain(viewModel.Notifications, n => !n.IsError);
            }
            finally
            {
                rail.OnConnectAndLaunch = null;
            }

            // 3. Stale exited processes in a persistent sandbox must NOT prematurely trigger WindowlessProcessGrace!
            DateTimeOffset historical = DateTimeOffset.UtcNow.AddMinutes(-15);
            backend.SetTelemetry(
                DevSandboxId,
                new SandboxTelemetrySnapshot(
                    SandboxId: DevSandboxId,
                    SandboxName: "Dev Workspace",
                    IsRunning: true,
                    CanOfflineScan: true,
                    HasOfflineScan: false,
                    LastOfflineScanUtc: null,
                    Processes:
                    [
                        new TelemetryProcessRecord(
                            ProcessId: 4100,
                            ParentProcessId: 1000,
                            ImageName: "old_run.exe",
                            ImagePath: @"C:\Tools\old_run.exe",
                            CommandLine: null,
                            StartedAtUtc: historical,
                            ExitedAtUtc: historical.AddSeconds(20),
                            ExitCode: 0,
                            IsAlive: false),
                    ],
                    Files: [],
                    Registry: [],
                    Network: [],
                    LastSequence: 1));

            forceZeroActiveProcessForDev = true;
            viewModel.WindowlessProcessGrace = TimeSpan.FromMilliseconds(100);
            viewModel.LaunchReadinessPollInterval = TimeSpan.FromMilliseconds(25);
            viewModel.Notifications.Clear();

            Task stalePersistTask = viewModel.HandleDroppedPathAsync(tempFile, targetSandboxId: DevSandboxId);
            deadline = DateTime.UtcNow.AddSeconds(2);
            while (rail.LaunchCalls.Count < 3 && DateTime.UtcNow < deadline)
            {
                await Task.Delay(10);
            }

            // Wait > 3x WindowlessProcessGrace (350ms vs 100ms) — stale exited process must NOT trigger grace completion.
            await Task.Delay(350);
            Assert.False(stalePersistTask.IsCompleted);
            Assert.True(viewModel.IsHomeLaunching);

            var swPersistWindow = System.Diagnostics.Stopwatch.StartNew();
            rail.EmitWindowCount(DevSandboxId, 1);
            await stalePersistTask.WaitAsync(TimeSpan.FromSeconds(2));
            swPersistWindow.Stop();

            Assert.True(swPersistWindow.Elapsed < TimeSpan.FromSeconds(1));
            Assert.False(viewModel.IsHomeLaunching);
            Assert.Contains(viewModel.Notifications, n => !n.IsError);
        }
        finally
        {
            File.Delete(tempFile);
        }
    }

    [AvaloniaFact]
    public async Task HomeAndSettingsBidirectionalSyncAndRestartPersistenceRestoreTargetAndFallbackOnMissingOrOutdatedSandbox()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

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

        // 1. Home edits immediately sync to Settings and persist all Home defaults + target selection.
        using (var rail1 = new RecordingRailSessionController())
        using (var viewModel1 = new MainViewModel(backend, rail1))
        {
            var window1 = new MainWindow(viewModel1, ownsViewModel: false, enableBackgroundPolling: false);
            window1.Show();
            try
            {
                await viewModel1.RefreshStateAsync();
                PumpUi(window1);

                viewModel1.SetLifecyclePersistentCommand.Execute(null);

                await viewModel1.SetNetworkCustomCommand.ExecuteAsync(null);
                PumpUi(window1);
                VpnAdapterOptionItem wg0Option = Assert.Single(
                    viewModel1.CustomNetworkDialog.NetworkEditor.HostVpnAdapters,
                    a => string.Equals(a.Id, onlineWg0.Id, StringComparison.OrdinalIgnoreCase));
                viewModel1.CustomNetworkDialog.NetworkEditor.SelectedVpnAdapter = wg0Option;
                viewModel1.CustomNetworkDialog.ApplyCommand.Execute(null);

                viewModel1.SelectedTemplateOption = Assert.Single(
                    viewModel1.TemplateOptions,
                    static t => string.Equals(t.TemplateId, DevTemplateId, StringComparison.OrdinalIgnoreCase));

                viewModel1.SetTargetExistingCommand.Execute(null);
                viewModel1.SelectedExistingSandbox = Assert.Single(
                    viewModel1.ExistingSandboxes,
                    static s => string.Equals(s.Id, DevSandboxId, StringComparison.OrdinalIgnoreCase));

                await viewModel1.WaitForPendingHomePreferencesSaveAsync();
                PumpUi(window1);

                // SettingsViewModel updated live without refresh/restart.
                Assert.Equal(LifecycleMode.Persistent, viewModel1.Settings.DefaultLifecycleMode);
                Assert.Equal(NetworkIsolationMode.VpnTunnel, viewModel1.Settings.DefaultNetworkMode);
                Assert.Equal(NetworkIsolationMode.VpnTunnel, viewModel1.Settings.DefaultCustomNetworkProfile?.Mode);
                Assert.Equal("wg0", viewModel1.Settings.DefaultCustomNetworkProfile?.VpnAdapterName);
                Assert.Equal("VPN", viewModel1.Settings.DefaultCustomNetworkButtonLabel);
                Assert.NotNull(viewModel1.Settings.DefaultCustomNetworkButtonTooltip);
                Assert.Contains("wg0", viewModel1.Settings.DefaultCustomNetworkButtonTooltip, StringComparison.Ordinal);
                Assert.Equal(DevTemplateId, viewModel1.Settings.DefaultTemplateOption?.TemplateId);

                // Backend UpdateSettings persisted every Home preference field.
                IpcRequest lastUpdate = backend.SentRequests.Last(static r => r.Command == IpcCommands.UpdateSettings);
                Assert.NotNull(lastUpdate.Settings);
                SandvisorGlobalSettings persisted = lastUpdate.Settings;
                Assert.Equal(LifecycleMode.Persistent, persisted.DefaultLifecycleMode);
                Assert.Equal(NetworkIsolationMode.VpnTunnel, persisted.DefaultNetworkMode);
                Assert.Equal(NetworkIsolationMode.VpnTunnel, persisted.DefaultCustomNetworkProfile?.Mode);
                Assert.Equal("wg0", persisted.DefaultCustomNetworkProfile?.VpnAdapterName);
                Assert.Equal(DevTemplateId, persisted.DefaultTemplateId);
                Assert.Equal("existing", persisted.HomeTargetMode);
                Assert.Equal(DevSandboxId, persisted.HomeSelectedSandboxId);
            }
            finally
            {
                window1.AllowExit = true;
                window1.Close();
            }
        }

        // 2. Brand-new MainViewModel against same persisted state (simulated app restart) restores Home selections,
        //    and Settings -> Home edits sync bidirectionally in real time WITHOUT restarting.
        using (var rail2 = new RecordingRailSessionController())
        using (var viewModel2 = new MainViewModel(backend, rail2))
        {
            var window2 = new MainWindow(viewModel2, ownsViewModel: false, enableBackgroundPolling: false);
            window2.Show();
            try
            {
                await viewModel2.RefreshStateAsync();
                PumpUi(window2);

                Assert.Equal(LifecycleMode.Persistent, viewModel2.SelectedLifecycleMode);
                Assert.Equal(NetworkIsolationMode.VpnTunnel, viewModel2.SelectedNetworkMode);
                Assert.True(viewModel2.IsNetworkCustom);
                Assert.Equal("VPN", viewModel2.HomeCustomNetworkButtonLabel);
                Assert.NotNull(viewModel2.HomeCustomNetworkButtonTooltip);
                Assert.Contains("wg0", viewModel2.HomeCustomNetworkButtonTooltip, StringComparison.Ordinal);
                Assert.Equal(DevTemplateId, viewModel2.SelectedTemplateId);
                Assert.Equal(HomeTargetMode.ExistingSandbox, viewModel2.TargetMode);
                Assert.Equal(DevSandboxId, viewModel2.SelectedExistingSandbox?.Id);

                // Settings -> Home live sync: AirGapped immediately clears custom button label on Home.
                viewModel2.Settings.SetDefaultNetworkOfflineCommand.Execute(null);
                await viewModel2.Settings.WaitForPendingSaveAsync();
                PumpUi(window2);

                Assert.Equal(NetworkIsolationMode.AirGapped, viewModel2.SelectedNetworkMode);
                Assert.True(viewModel2.IsNetworkOffline);
                Assert.Equal("Custom", viewModel2.HomeCustomNetworkButtonLabel);
                Assert.Null(viewModel2.HomeCustomNetworkButtonTooltip);

                // Settings -> Home live sync: Custom StandardNat immediately updates Home button to "NAT".
                await viewModel2.Settings.SetDefaultNetworkCustomCommand.ExecuteAsync(null);
                PumpUi(window2);
                Assert.True(viewModel2.IsCustomNetworkDialogOpen);
                viewModel2.CustomNetworkDialog.NetworkEditor.SelectModeCommand.Execute("StandardNat");
                viewModel2.CustomNetworkDialog.ApplyCommand.Execute(null);
                await viewModel2.Settings.WaitForPendingSaveAsync();
                PumpUi(window2);

                Assert.Equal(NetworkIsolationMode.StandardNat, viewModel2.SelectedNetworkMode);
                Assert.True(viewModel2.IsNetworkCustom);
                Assert.Equal("NAT", viewModel2.HomeCustomNetworkButtonLabel);
                Assert.Equal(Loc.Instance.NetworkModeStandardNatTitle, viewModel2.HomeCustomNetworkButtonTooltip);

                // Settings -> Home live sync: Lifecycle and Template update Home immediately too.
                viewModel2.Settings.SetDefaultLifecycleEphemeralCommand.Execute(null);
                viewModel2.Settings.DefaultTemplateOption = Assert.Single(
                    viewModel2.Settings.TemplateOptions,
                    static t => string.Equals(t.TemplateId, CleanTemplateId, StringComparison.OrdinalIgnoreCase));
                await viewModel2.Settings.WaitForPendingSaveAsync();
                PumpUi(window2);

                Assert.Equal(LifecycleMode.Ephemeral, viewModel2.SelectedLifecycleMode);
                Assert.Equal(CleanTemplateId, viewModel2.SelectedTemplateId);
            }
            finally
            {
                window2.AllowExit = true;
                window2.Close();
            }
        }

        // 3. Restart fallback: deleted HomeSelectedSandboxId gracefully falls back to NewSandbox.
        backend.UpdateState(static s => s with
        {
            Settings = s.Settings with
            {
                HomeTargetMode = "existing",
                HomeSelectedSandboxId = "sbx-deleted-missing",
            },
        });

        using (var rail3 = new RecordingRailSessionController())
        using (var viewModel3 = new MainViewModel(backend, rail3))
        {
            var window3 = new MainWindow(viewModel3, ownsViewModel: false, enableBackgroundPolling: false);
            window3.Show();
            try
            {
                await viewModel3.RefreshStateAsync();
                PumpUi(window3);

                Assert.Equal(HomeTargetMode.NewSandbox, viewModel3.TargetMode);
                Assert.True(viewModel3.IsTargetNew);
            }
            finally
            {
                window3.AllowExit = true;
                window3.Close();
            }
        }

        // 4. Restart fallback: outdated HomeSelectedSandboxId is excluded from ExistingSandboxes and falls back to NewSandbox.
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var outdatedTemplate = new SoftwareTemplateRecord(
            Id: "tpl-v1-outdated-home-fallback",
            Name: "Legacy Home Fallback Template",
            Description: "Outdated v1 template",
            BaseImageId: backend.CurrentState.BaseImages[0].Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-v1-outdated-home-fallback.vhdx",
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: now.AddDays(-5),
            UpdatedAtUtc: now.AddDays(-5),
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion);

        var outdatedSandbox = new SandboxProfile(
            Id: "sbx-outdated-home-target",
            Name: "Outdated Target Lab",
            TemplateId: outdatedTemplate.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: @"C:\ProgramData\Sandvisor\sandboxes\sbx-outdated-home-target\active.vhdx",
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(ProcessorCount: 4, MemoryLimitMb: 4096),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: true,
            CreatedAtUtc: now.AddDays(-4),
            LastUsedAtUtc: now.AddDays(-3));

        backend.UpdateState(s => s with
        {
            Templates = [.. s.Templates, outdatedTemplate],
            Sandboxes = [.. s.Sandboxes, outdatedSandbox],
            Settings = s.Settings with
            {
                HomeTargetMode = "existing",
                HomeSelectedSandboxId = outdatedSandbox.Id,
            },
        });

        using (var rail4 = new RecordingRailSessionController())
        using (var viewModel4 = new MainViewModel(backend, rail4))
        {
            var window4 = new MainWindow(viewModel4, ownsViewModel: false, enableBackgroundPolling: false);
            window4.Show();
            try
            {
                await viewModel4.RefreshStateAsync();
                PumpUi(window4);

                Assert.DoesNotContain(
                    viewModel4.ExistingSandboxes,
                    s => string.Equals(s.Id, outdatedSandbox.Id, StringComparison.OrdinalIgnoreCase));
                Assert.Equal(HomeTargetMode.NewSandbox, viewModel4.TargetMode);
                Assert.True(viewModel4.IsTargetNew);
            }
            finally
            {
                window4.AllowExit = true;
                window4.Close();
            }
        }
    }

    [AvaloniaFact]
    public async Task HomeVpnLaunchShowsFourStepChecklistWithVpnStepWhileNonVpnOmitsIt()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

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

        string? activeLaunchPhase = null;
        TaskCompletionSource<bool>? launchGate = null;
        backend.CustomHandler = async (req, token) =>
        {
            if (req.Command == IpcCommands.GetStatus && activeLaunchPhase is not null)
            {
                return new IpcResponse(
                    req.RequestId,
                    Success: true,
                    State: backend.CurrentState,
                    RunningSandboxes: [.. backend.RunningSandboxes],
                    StandbyStatus: new WarmStandbyStatus(true, true, CleanTemplateId, "Clean System", "standby-test", 128),
                    HostGpus: [new HostGpuDeviceInfo("NVIDIA GeForce RTX 4080", @"\\?\PCI#VEN_10DE", null)],
                    ActiveLaunchPhase: activeLaunchPhase);
            }

            if (req.Command == IpcCommands.LaunchSandbox && launchGate is not null)
            {
                await launchGate.Task.WaitAsync(token);
                return null;
            }

            return null;
        };

        using var rail = new RecordingRailSessionController
        {
            AutoEmitWindowReadyOnLaunch = false,
        };
        using var viewModel = new MainViewModel(backend, rail)
        {
            HomeLaunchResetDelayMs = 0,
            LaunchReadinessTimeout = TimeSpan.FromSeconds(15),
            WindowlessProcessGrace = TimeSpan.FromSeconds(10),
            LaunchReadinessPollInterval = TimeSpan.FromMilliseconds(25),
        };

        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false)
        {
            Width = 1160,
            Height = 700,
        };
        window.Show();

        string tempFile = Path.Combine(Path.GetTempPath(), $"sv-r9-vpn-launch-{Guid.NewGuid():N}.exe");
        await File.WriteAllTextAsync(tempFile, "vpn-launch-step-test", ct);
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // Configure Home for VPN Tunnel (wg0).
            await viewModel.SetNetworkCustomCommand.ExecuteAsync(null);
            PumpUi(window);
            VpnAdapterOptionItem wg0Option = Assert.Single(
                viewModel.CustomNetworkDialog.NetworkEditor.HostVpnAdapters,
                a => string.Equals(a.Id, onlineWg0.Id, StringComparison.OrdinalIgnoreCase));
            viewModel.CustomNetworkDialog.NetworkEditor.SelectedVpnAdapter = wg0Option;
            viewModel.CustomNetworkDialog.ApplyCommand.Execute(null);
            await viewModel.WaitForPendingHomePreferencesSaveAsync();
            PumpUi(window);
            Assert.Equal(NetworkIsolationMode.VpnTunnel, viewModel.SelectedNetworkMode);

            // 1. VPN Tunnel launch transitions Copying -> ConfiguringVpn -> Launching (4 steps).
            activeLaunchPhase = "Copying";
            launchGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

            Task vpnLaunchTask = viewModel.HandleDroppedPathAsync(tempFile, cancellationToken: ct);

            DateTime deadline = DateTime.UtcNow.AddSeconds(4);
            while (!viewModel.HomeLaunchSteps.Any(static s => string.Equals(s.MessageKey, "Home.LaunchStepCopying", StringComparison.Ordinal))
                && DateTime.UtcNow < deadline)
            {
                await Task.Delay(25, ct);
                PumpUi(window);
            }

            Assert.True(viewModel.IsHomeLaunching);
            Assert.Equal(2, viewModel.HomeLaunchSteps.Count);
            Assert.Equal("Home.LaunchStepPreparing", viewModel.HomeLaunchSteps[0].MessageKey);
            Assert.True(viewModel.HomeLaunchSteps[0].IsCompleted);
            Assert.Equal("Home.LaunchStepCopying", viewModel.HomeLaunchSteps[1].MessageKey);
            Assert.True(viewModel.HomeLaunchSteps[1].IsActive);

            activeLaunchPhase = "ConfiguringVpn";
            deadline = DateTime.UtcNow.AddSeconds(4);
            while (!viewModel.HomeLaunchSteps.Any(static s => string.Equals(s.MessageKey, "Home.LaunchStepVpn", StringComparison.Ordinal))
                && DateTime.UtcNow < deadline)
            {
                await Task.Delay(25, ct);
                PumpUi(window);
            }

            Assert.Equal(3, viewModel.HomeLaunchSteps.Count);
            Assert.True(viewModel.HomeLaunchSteps[0].IsCompleted);
            Assert.True(viewModel.HomeLaunchSteps[1].IsCompleted);
            Assert.Equal("Home.LaunchStepVpn", viewModel.HomeLaunchSteps[2].MessageKey);
            Assert.True(viewModel.HomeLaunchSteps[2].IsActive);

            // Verify live localized VPN step copy across all 4 supported languages.
            Assert.Equal("Setting up VPN connection", viewModel.HomeLaunchSteps[2].DisplayText);
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);
            Assert.Equal("正在建立 VPN 连接", viewModel.HomeLaunchSteps[2].DisplayText);
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.TraditionalChineseLanguageCode);
            PumpUi(window);
            Assert.Equal("正在建立 VPN 連線", viewModel.HomeLaunchSteps[2].DisplayText);
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.JapaneseLanguageCode);
            PumpUi(window);
            Assert.Equal("VPN 接続を構成中", viewModel.HomeLaunchSteps[2].DisplayText);
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            PumpUi(window);

            activeLaunchPhase = null;
            launchGate.SetResult(true);

            deadline = DateTime.UtcNow.AddSeconds(4);
            while ((rail.LaunchCalls.Count < 1
                    || !viewModel.HomeLaunchSteps.Any(static s => string.Equals(s.MessageKey, "Home.LaunchStepLaunching", StringComparison.Ordinal)))
                && DateTime.UtcNow < deadline)
            {
                await Task.Delay(25, ct);
                PumpUi(window);
            }

            Assert.Single(rail.LaunchCalls);
            Assert.Equal(4, viewModel.HomeLaunchSteps.Count);
            Assert.Equal("Home.LaunchStepPreparing", viewModel.HomeLaunchSteps[0].MessageKey);
            Assert.True(viewModel.HomeLaunchSteps[0].IsCompleted);
            Assert.Equal("Home.LaunchStepCopying", viewModel.HomeLaunchSteps[1].MessageKey);
            Assert.True(viewModel.HomeLaunchSteps[1].IsCompleted);
            Assert.Equal("Home.LaunchStepVpn", viewModel.HomeLaunchSteps[2].MessageKey);
            Assert.True(viewModel.HomeLaunchSteps[2].IsCompleted);
            Assert.Equal("Home.LaunchStepLaunching", viewModel.HomeLaunchSteps[3].MessageKey);
            Assert.True(viewModel.HomeLaunchSteps[3].IsActive);

            HomeView homeView = FindSingleDescendant<HomeView>(window);
            Border? launchPanel = homeView.FindControl<Border>("HomeLaunchStatusPanel");
            Assert.NotNull(launchPanel);
            Assert.True(launchPanel.IsEffectivelyVisible);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "r9-home-vpn-launch-steps-light.png");

            rail.EmitWindowCount(rail.LaunchCalls[0].SandboxId, 1);
            await vpnLaunchTask.WaitAsync(TimeSpan.FromSeconds(3), ct);
            PumpUi(window);
            Assert.False(viewModel.IsHomeLaunching);
            Assert.Empty(viewModel.HomeLaunchSteps);

            // 2. Non-VPN (InternetOnly) launch of the same file omits Home.LaunchStepVpn (3 steps only).
            launchGate = null;
            activeLaunchPhase = null;
            viewModel.SetNetworkInternetOnlyCommand.Execute(null);
            await viewModel.WaitForPendingHomePreferencesSaveAsync();
            PumpUi(window);

            Task internetLaunchTask = viewModel.HandleDroppedPathAsync(tempFile, cancellationToken: ct);

            deadline = DateTime.UtcNow.AddSeconds(4);
            while ((rail.LaunchCalls.Count < 2
                    || !viewModel.HomeLaunchSteps.Any(static s => string.Equals(s.MessageKey, "Home.LaunchStepLaunching", StringComparison.Ordinal)))
                && DateTime.UtcNow < deadline)
            {
                await Task.Delay(25, ct);
                PumpUi(window);
            }

            Assert.Equal(2, rail.LaunchCalls.Count);
            Assert.Equal(3, viewModel.HomeLaunchSteps.Count);
            Assert.Equal("Home.LaunchStepPreparing", viewModel.HomeLaunchSteps[0].MessageKey);
            Assert.Equal("Home.LaunchStepCopying", viewModel.HomeLaunchSteps[1].MessageKey);
            Assert.Equal("Home.LaunchStepLaunching", viewModel.HomeLaunchSteps[2].MessageKey);
            Assert.DoesNotContain(
                viewModel.HomeLaunchSteps,
                static s => string.Equals(s.MessageKey, "Home.LaunchStepVpn", StringComparison.Ordinal));

            rail.EmitWindowCount(rail.LaunchCalls[1].SandboxId, 1);
            await internetLaunchTask.WaitAsync(TimeSpan.FromSeconds(3), ct);
            PumpUi(window);
            Assert.False(viewModel.IsHomeLaunching);
        }
        finally
        {
            activeLaunchPhase = null;
            launchGate?.TrySetResult(true);
            window.AllowExit = true;
            window.Close();
            if (File.Exists(tempFile))
            {
                File.Delete(tempFile);
            }
        }
    }

    [AvaloniaFact]
    public async Task Round10RealOnlyTemplateDropdownAndHomeNoTemplateDisabledOverlayWorkEndToEnd()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        DateTimeOffset now = DateTimeOffset.UtcNow;
        var baseImage = new BaseImageRecord(
            Id: "base-win11-r10",
            Name: "Windows 11 Pro (26300)",
            EditionName: "Windows 11 Pro",
            VhdxPath: @"C:\ProgramData\Sandvisor\base-images\base-win11-r10.vhdx",
            VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
            FileSizeBytes: 15L * 1024 * 1024 * 1024,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: now,
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);

        var devWorkstationTemplate = new SoftwareTemplateRecord(
            Id: "tpl-dev-workstation",
            Name: "Dev Workstation",
            Description: "Sealed developer environment",
            BaseImageId: baseImage.Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-dev-workstation.vhdx",
            InstalledSoftware: ["Visual Studio Code"],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        var reverseLabTemplate = new SoftwareTemplateRecord(
            Id: "tpl-reverse-lab",
            Name: "Reverse Lab",
            Description: "Sealed analysis environment",
            BaseImageId: baseImage.Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-reverse-lab.vhdx",
            InstalledSoftware: ["Rizin"],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        var unsealedDraftTemplate = new SoftwareTemplateRecord(
            Id: "tpl-draft-unsealed",
            Name: "Draft Workspace",
            Description: "Not sealed yet",
            BaseImageId: baseImage.Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-draft-unsealed.vhdx",
            InstalledSoftware: [],
            IsSealedReadOnly: false,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        var settings = new SandvisorGlobalSettings(
            DataRootPath: SandvisorConstants.DefaultDataRoot,
            EnableWarmStandby: true,
            DefaultTemplateId: devWorkstationTemplate.Id,
            UiLanguage: SandvisorLocalizer.EnglishLanguageCode,
            UiTheme: "light",
            OnboardingCompleted: true);

        SandvisorStateDocument customTemplatesState = new(
            SchemaVersion: 1,
            Settings: settings,
            BaseImages: [baseImage],
            Templates: [devWorkstationTemplate, reverseLabTemplate],
            Sandboxes: []);

        BuildProgressInfo? activeTemplateBuildProgress = null;
        var backend = new RecordingBackendClient(customTemplatesState);
        backend.CustomHandler = (request, _) =>
        {
            if (activeTemplateBuildProgress is not null)
            {
                if (request.Command == IpcCommands.GetStatus)
                {
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        request.RequestId,
                        Success: true,
                        State: backend.CurrentState,
                        RunningSandboxes: [.. backend.RunningSandboxes],
                        StandbyStatus: new WarmStandbyStatus(
                            Enabled: backend.CurrentState.Settings.EnableWarmStandby,
                            Ready: false,
                            TemplateId: null,
                            TemplateName: null,
                            ComputeSystemId: null,
                            EstimatedMemoryMb: 0),
                        TemplateBuildProgress: activeTemplateBuildProgress));
                }

                if (request.Command == IpcCommands.GetTemplateBuildProgress)
                {
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        request.RequestId,
                        Success: true,
                        State: backend.CurrentState,
                        TemplateBuildProgress: activeTemplateBuildProgress));
                }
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

            static void AssertRealTwoTemplatesOnly(IReadOnlyList<TemplateOptionItem> options)
            {
                Assert.Equal(2, options.Count);
                Assert.All(options, static o => Assert.False(string.IsNullOrWhiteSpace(o.TemplateId)));
                Assert.DoesNotContain(
                    options,
                    o => string.Equals(o.DisplayName, Loc.Instance.HomeEnvCleanSystem, StringComparison.OrdinalIgnoreCase));
                Assert.Equal(
                    ["Dev Workstation", "Reverse Lab"],
                    options.Select(static o => o.DisplayName).ToArray());
                Assert.Equal(
                    ["tpl-dev-workstation", "tpl-reverse-lab"],
                    options.Select(static o => o.TemplateId!).ToArray());
            }

            // 1. All four template pickers expose ONLY the 2 real custom-named sealed templates (zero phantom null-ID entries).
            Assert.False(viewModel.IsHomeComposerLocked);
            Assert.False(viewModel.ShowHomeOutdatedComposerOverlay);
            Assert.True(viewModel.IsHomeComposerEnabled);
            Assert.Equal(1.0, viewModel.HomeComposerOpacity);

            AssertRealTwoTemplatesOnly(viewModel.TemplateOptions);
            AssertRealTwoTemplatesOnly(viewModel.Settings.TemplateOptions);
            AssertRealTwoTemplatesOnly(viewModel.Sandboxes.TemplateOptions);

            viewModel.OpenNewSandboxWizardCommand.Execute(null);
            PumpUi(window);
            AssertRealTwoTemplatesOnly(viewModel.NewSandboxWizard.TemplateOptions);
            viewModel.NewSandboxWizard.CancelCommand.Execute(null);
            PumpUi(window);

            // 2. Compatible base image + 0 sealed templates (only an unsealed draft) locks Home and asks to finalize the draft.
            backend.UpdateState(state => state with
            {
                Settings = state.Settings with { DefaultTemplateId = null },
                Templates = [unsealedDraftTemplate],
            });
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            Assert.Empty(viewModel.TemplateOptions);
            Assert.Empty(viewModel.Settings.TemplateOptions);
            Assert.Empty(viewModel.Sandboxes.TemplateOptions);
            Assert.Null(viewModel.SelectedTemplateOption);
            Assert.True(viewModel.HasNoTemplateOptions);
            Assert.False(viewModel.HasTemplateOptions);
            Assert.True(viewModel.IsHomeComposerLocked);
            Assert.True(viewModel.ShowHomeOutdatedComposerOverlay);
            Assert.False(viewModel.IsHomeComposerEnabled);
            Assert.True(viewModel.HomeComposerOpacity < 0.5);
            Assert.Equal(Loc.Instance.HomeTemplateNotLockedOverlayTitle, viewModel.HomeOutdatedOverlayTitle);
            Assert.True(viewModel.ShowHomeOverlayNoTemplateIcon);
            Assert.False(viewModel.ShowHomeOverlayBuildingIcon);
            Assert.False(viewModel.ShowHomeOverlayNoBaseImageIcon);
            Assert.False(viewModel.ShowHomeOverlayOutdatedIcon);

            HomeView homeView = FindSingleDescendant<HomeView>(window);
            Border? overlayBorder = homeView.FindControl<Border>("HomeOutdatedComposerOverlay");
            Assert.NotNull(overlayBorder);
            Assert.True(overlayBorder.IsVisible);

            viewModel.NavigateFromHomeOutdatedOverlayCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.Templates, viewModel.CurrentSection);

            // 3. Active TemplateBuildProgress with 0 sealed templates flips Home overlay to Building state.
            viewModel.NavigateHomeCommand.Execute(null);
            activeTemplateBuildProgress = new BuildProgressInfo(
                OperationId: "op-r10-tpl-build",
                Stage: "Provisioning software template",
                PercentComplete: 45,
                IsCompleted: false,
                StageKey: "TemplateStep.Provisioning",
                TargetName: "Reverse Lab");
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            Assert.True(viewModel.Library.IsTemplateBuilding);
            Assert.True(viewModel.IsHomeComposerLocked);
            Assert.True(viewModel.ShowHomeOutdatedComposerOverlay);
            Assert.False(viewModel.IsHomeComposerEnabled);
            Assert.True(viewModel.ShowHomeOverlayBuildingIcon);
            Assert.False(viewModel.ShowHomeOverlayNoTemplateIcon);
            Assert.False(viewModel.ShowHomeOverlayNoBaseImageIcon);
            Assert.Equal(Loc.Instance.HomeBuildingTemplateOverlayTitle, viewModel.HomeOutdatedOverlayTitle);

            // 4. 0 base images with active BuildProgress shows BuildingBaseImage overlay and navigates to BaseImages.
            activeTemplateBuildProgress = null;
            backend.UpdateState(state => state with
            {
                BaseImages = [],
                Templates = [],
            });
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            viewModel.Library.BaseImageBuildPollInterval = TimeSpan.FromSeconds(10);
            viewModel.Library.SyncLiveBuildProgress(new BuildProgressInfo(
                OperationId: "op-r10-base-build",
                Stage: "Installing Windows 11 Pro system files (38%)",
                PercentComplete: 38,
                IsCompleted: false,
                StageKey: "BuildStep.ApplyImage",
                StageArgs: ["Windows 11 Pro", "38"]));
            PumpUi(window);

            Assert.True(viewModel.Library.IsBuilding);
            Assert.True(viewModel.IsHomeComposerLocked);
            Assert.True(viewModel.ShowHomeOutdatedComposerOverlay);
            Assert.True(viewModel.ShowHomeOverlayBuildingIcon);
            Assert.False(viewModel.ShowHomeOverlayNoBaseImageIcon);
            Assert.Equal(Loc.Instance.HomeBuildingBaseImageOverlayTitle, viewModel.HomeOutdatedOverlayTitle);
            Assert.Equal(Loc.Instance.HomeBuildingBaseImageOverlayAction, viewModel.HomeOutdatedOverlayActionText);

            viewModel.NavigateFromHomeOutdatedOverlayCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.BaseImages, viewModel.CurrentSection);

            // 5. 0 base images (with build cleared) shows NoBaseImage overlay and navigates to BaseImages.
            viewModel.NavigateHomeCommand.Execute(null);
            viewModel.Library.SyncLiveBuildProgress(null);
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            Assert.False(viewModel.Library.IsBuilding);
            Assert.False(viewModel.Library.IsTemplateBuilding);
            Assert.True(viewModel.IsHomeComposerLocked);
            Assert.True(viewModel.ShowHomeOutdatedComposerOverlay);
            Assert.False(viewModel.IsHomeComposerEnabled);
            Assert.True(viewModel.ShowHomeOverlayNoBaseImageIcon);
            Assert.False(viewModel.ShowHomeOverlayBuildingIcon);
            Assert.False(viewModel.ShowHomeOverlayNoTemplateIcon);
            Assert.Equal(Loc.Instance.HomeNoBaseImageOverlayTitle, viewModel.HomeOutdatedOverlayTitle);

            viewModel.NavigateFromHomeOutdatedOverlayCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.BaseImages, viewModel.CurrentSection);
        }
        finally
        {
            activeTemplateBuildProgress = null;
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task InstallingIntoTheOnlyTemplateIsReportedAsProgressInsteadOfMissingTemplate()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        SandvisorStateDocument seed = CreateSeedState(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        SoftwareTemplateRecord ready = seed.Templates[0] with { IsSealedReadOnly = true };
        SoftwareTemplateRecord other = seed.Templates[1] with { IsSealedReadOnly = true };
        SoftwareTemplateRecord unlocked = ready with { IsSealedReadOnly = false };
        var backend = new RecordingBackendClient(
            seed with
            {
                Settings = seed.Settings with { DefaultTemplateId = ready.Id, OnboardingCompleted = false },
                Templates = [other, ready],
                Sandboxes = [],
            },
            []);

        TemplateSoftwareJobState? job = null;
        IReadOnlyList<string> editingTemplateIds = [];
        backend.CustomHandler = (request, _) => Task.FromResult<IpcResponse?>(request.Command == IpcCommands.GetStatus
            ? new IpcResponse(
                request.RequestId,
                Success: true,
                State: backend.CurrentState,
                RunningSandboxes: [],
                StandbyStatus: new WarmStandbyStatus(true, false, null, null, null, 0),
                TemplateSoftwareJob: job,
                EditingTemplateIds: editingTemplateIds)
            : null);

        TemplateSoftwareJobState CreateJob(TemplateSoftwareOperationKind kind) => new(
            OperationId: "job-only-template",
            TemplateId: ready.Id,
            TemplateName: ready.Name,
            Phase: TemplateSoftwareJobPhase.RunningQueue,
            IsRunning: true,
            IsCompleted: false,
            AutoSeal: true,
            OpenRdpAfter: false,
            PendingReboot: false,
            WinGetReady: true,
            Items: [new TemplateSoftwareJobItemState("7zip.7zip", "7-Zip", kind, TemplateSoftwareJobItemStatus.Installing, 40)],
            LogTail: null,
            StartedAtUtc: DateTimeOffset.UtcNow);

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);

        async Task ShowStateAsync(params SoftwareTemplateRecord[] templates)
        {
            backend.UpdateState(state => state with { Templates = [.. templates] });
            await viewModel.RefreshStateAsync();
            PumpUi(window);
        }

        try
        {
            window.Show();
            await ShowStateAsync(other, ready);
            Assert.Equal(ready.Id, viewModel.SelectedTemplateId);

            // 1. With a second template Home stays usable, and the saved default comes back after the install.
            job = CreateJob(TemplateSoftwareOperationKind.Install);
            await ShowStateAsync(other, unlocked);
            Assert.False(viewModel.ShowHomeOutdatedComposerOverlay);
            Assert.Equal(other.Id, viewModel.SelectedTemplateId);
            Assert.Equal(ready.Id, viewModel.Settings.DefaultTemplateOption?.TemplateId);

            viewModel.SetNetworkOfflineCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.Equal(ready.Id, viewModel.Settings.DefaultTemplateOption?.TemplateId);
            Assert.Equal(ready.Id, backend.CurrentState.Settings.DefaultTemplateId);

            job = null;
            await ShowStateAsync(other, ready);
            Assert.Equal(ready.Id, viewModel.SelectedTemplateId);

            // 2. With one template Home reports the install, and setup does not start over.
            job = CreateJob(TemplateSoftwareOperationKind.Install);
            await ShowStateAsync(unlocked);
            Assert.False(viewModel.IsOnboardingActive);
            Assert.True(viewModel.ShowHomeOutdatedComposerOverlay);
            Assert.True(viewModel.ShowHomeOverlayBuildingIcon);
            Assert.False(viewModel.ShowHomeOverlayNoTemplateIcon);
            Assert.Equal(Loc.Instance.SidebarBusyInstallingSoftware, viewModel.HomeOutdatedOverlayTitle);
            Assert.Equal(viewModel.StandbyStatusText, viewModel.HomeOutdatedOverlayTitle);
            Assert.Equal(Loc.Instance.HomeSoftwareJobOverlayDesc, viewModel.HomeOutdatedOverlaySubtitle);
            Assert.False(viewModel.Sandboxes.CanCreateNewSandbox);
            Assert.Equal(
                Loc.Instance.SandboxesNewSandboxTemplateUpdatingTooltip,
                viewModel.Sandboxes.NewSandboxButtonDisabledTooltip);
            CaptureIfRequested(window, screenshotDir, "home-installing-zh-light.png");

            viewModel.NavigateFromHomeOutdatedOverlayCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.Templates, viewModel.CurrentSection);
            Assert.True(viewModel.IsTemplateSoftwareModalOpen);
            Assert.Equal(ready.Id, viewModel.TemplateSoftwareModal.CurrentTemplateId);
            CaptureIfRequested(window, screenshotDir, "home-installing-view-progress-zh-light.png");
            viewModel.CloseTemplateSoftwareModal();
            viewModel.NavigateHomeCommand.Execute(null);

            job = CreateJob(TemplateSoftwareOperationKind.Upgrade);
            await ShowStateAsync(unlocked);
            Assert.Equal(Loc.Instance.SidebarBusyUpdatingSoftware, viewModel.HomeOutdatedOverlayTitle);

            // An install started from the Add App wizard is named as an app, and its progress opens on the Apps page.
            job = CreateJob(TemplateSoftwareOperationKind.Install);
            viewModel.Apps.IsWizardInstallInFlight = true;
            viewModel.Apps.RunWizardInBackgroundCommand.Execute(null);
            await ShowStateAsync(unlocked);
            Assert.Equal(Loc.Instance.AppsWizardProgressTitle, viewModel.HomeOutdatedOverlayTitle);
            Assert.Equal(Loc.Instance.HomeSoftwareJobOverlayDesc, viewModel.HomeOutdatedOverlaySubtitle);
            Assert.True(viewModel.ShowHomeOverlayBuildingIcon);
            CaptureIfRequested(window, screenshotDir, "home-installing-app-zh-light.png");

            viewModel.NavigateFromHomeOutdatedOverlayCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.Apps, viewModel.CurrentSection);
            Assert.True(viewModel.Apps.IsAddAppWizardOpen);
            Assert.Equal(3, viewModel.Apps.WizardStep);
            await viewModel.Apps.CancelAddAppWizardCommand.ExecuteAsync(null);
            viewModel.NavigateHomeCommand.Execute(null);

            // 3. An open edit and a template that was left unlocked each name their own reason.
            job = null;
            backend.UpdateState(state => state with { Settings = state.Settings with { OnboardingCompleted = true } });
            editingTemplateIds = [ready.Id];
            await ShowStateAsync(unlocked);
            Assert.Equal(Loc.Instance.SidebarBusyEditingTemplate, viewModel.HomeOutdatedOverlayTitle);
            Assert.True(viewModel.ShowHomeOverlayNoTemplateIcon);
            Assert.False(viewModel.ShowHomeOverlayBuildingIcon);
            CaptureIfRequested(window, screenshotDir, "home-editing-zh-light.png");

            editingTemplateIds = [];
            await ShowStateAsync(unlocked);
            viewModel.Library.Templates[0].BusyAction = TemplateBusyAction.Finalizing;
            await ShowStateAsync(unlocked);
            Assert.Equal(Loc.Instance.SidebarBusyFinalizingTemplate, viewModel.HomeOutdatedOverlayTitle);
            Assert.True(viewModel.ShowHomeOverlayBuildingIcon);
            CaptureIfRequested(window, screenshotDir, "home-finalizing-zh-light.png");

            viewModel.Library.Templates[0].BusyAction = TemplateBusyAction.None;
            await ShowStateAsync(unlocked);
            Assert.Equal(Loc.Instance.HomeTemplateNotLockedOverlayTitle, viewModel.HomeOutdatedOverlayTitle);
            Assert.Equal(Loc.Instance.HomeTemplateNotLockedOverlayTitle, viewModel.StandbyStatusText);
            Assert.Equal(
                Loc.Instance.HomeTemplateNotLockedOverlayTitle,
                viewModel.Sandboxes.NewSandboxButtonDisabledTooltip);
            CaptureIfRequested(window, screenshotDir, "home-not-finalized-zh-light.png");

            // 4. No template at all keeps the original guidance.
            await ShowStateAsync();
            Assert.Equal(Loc.Instance.HomeNoTemplateOverlayTitle, viewModel.HomeOutdatedOverlayTitle);
            Assert.Equal(
                Loc.Instance.SandboxesNewSandboxNoCompatibleTemplateTooltip,
                viewModel.Sandboxes.NewSandboxButtonDisabledTooltip);

            if (!string.IsNullOrWhiteSpace(screenshotDir))
            {
                job = CreateJob(TemplateSoftwareOperationKind.Install);
                backend.UpdateState(state => state with
                {
                    Settings = state.Settings with { UiTheme = "dark", UiLanguage = SandvisorLocalizer.EnglishLanguageCode },
                });
                await ShowStateAsync(unlocked);
                CaptureIfRequested(window, screenshotDir, "home-installing-en-dark.png");
                window.Width = 820;
                window.Height = 560;
                CaptureIfRequested(window, screenshotDir, "home-installing-en-dark-compact.png", minWidth: 800, minHeight: 500);
                job = null;
                await ShowStateAsync(unlocked);
                CaptureIfRequested(window, screenshotDir, "home-not-finalized-en-dark-compact.png", minWidth: 800, minHeight: 500);
            }

            // 5. The locked template opens Home again.
            job = null;
            await ShowStateAsync(ready);
            Assert.False(viewModel.ShowHomeOutdatedComposerOverlay);
            Assert.True(viewModel.Sandboxes.CanCreateNewSandbox);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task FileMappingHomeLaunchOptionsSandboxesAndCopyProgressEndToEnd()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorFileMappingUi_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        string sampleFolder = Path.Combine(tempRoot, "ProjectWorkspace");
        string sampleFile = Path.Combine(tempRoot, "Invoice.pdf");
        string sampleExe = Path.Combine(tempRoot, "SampleTool.exe");
        string savedStateStub = Path.Combine(tempRoot, "saved-state.vmrs");
        Directory.CreateDirectory(sampleFolder);
        File.WriteAllText(sampleFile, "pdf-stub");
        string sourceExe = Path.Combine(AppContext.BaseDirectory, "Sandvisor.App.exe");
        if (File.Exists(sourceExe))
        {
            File.Copy(sourceExe, sampleExe, overwrite: true);
        }
        else
        {
            File.Copy(Path.Combine(Environment.SystemDirectory, "cmd.exe"), sampleExe, overwrite: true);
        }

        File.WriteAllBytes(savedStateStub, [0x56, 0x4D, 0x52, 0x53]);

        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        try
        {
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            SandvisorStateDocument seedState = CreateSeedState(SandvisorLocalizer.EnglishLanguageCode);

            // Give Dev Workspace a SavedState file so we can verify gray dot + Moon + SavedState conflict notice.
            List<SandboxProfile> updatedSandboxes = [.. seedState.Sandboxes];
            int devIdx = updatedSandboxes.FindIndex(s => s.Id == DevSandboxId);
            Assert.True(devIdx >= 0);
            updatedSandboxes[devIdx] = updatedSandboxes[devIdx] with { SavedStateFilePath = savedStateStub };
            seedState = seedState with { Sandboxes = updatedSandboxes };

            DateTimeOffset now = DateTimeOffset.UtcNow;
            List<RunningSandboxInfo> seedRunning =
            [
                new RunningSandboxInfo(
                    ReviewSandboxId,
                    "vm-review",
                    "7-Zip Review Lab",
                    LifecycleMode.Persistent,
                    SandboxInstanceState.Running,
                    ActiveWindowCount: 2,
                    ActiveProcessCount: 2,
                    LocalRdpTunnelPort: 54001,
                    BorderAccentHex: "#0066CC",
                    GuestUsername: SandvisorConstants.DefaultGuestUsername,
                    ProtectedPasswordBase64: null,
                    StartedAtUtc: now,
                    HasPlan9Device: true,
                    ActiveSessionMounts:
                    [
                        new SessionMountInfo(
                            ShareId: "s-rw-folder",
                            HostPath: sampleFolder,
                            GuestMountPath: @"C:\Shared\ProjectWorkspace",
                            ReadOnly: false,
                            IsFile: false,
                            MountedAtUtc: now),
                    ]),
                new RunningSandboxInfo(
                    "temp-filemap-noplan9",
                    "vm-temp-filemap",
                    "Disposable File Reader",
                    LifecycleMode.Ephemeral,
                    SandboxInstanceState.Running,
                    ActiveWindowCount: 1,
                    ActiveProcessCount: 1,
                    LocalRdpTunnelPort: 54009,
                    BorderAccentHex: "#0F766E",
                    GuestUsername: SandvisorConstants.DefaultGuestUsername,
                    ProtectedPasswordBase64: null,
                    StartedAtUtc: now,
                    HasPlan9Device: false,
                    ActiveSessionMounts:
                    [
                        new SessionMountInfo(
                            ShareId: "vmap-file-1",
                            HostPath: sampleFile,
                            GuestMountPath: @"C:\Shared\Mapped Files\Invoice.pdf",
                            ReadOnly: true,
                            IsFile: true,
                            MountedAtUtc: now),
                        new SessionMountInfo(
                            ShareId: "s-rw-temp",
                            HostPath: sampleFolder,
                            GuestMountPath: @"C:\Shared\ProjectWorkspace",
                            ReadOnly: false,
                            IsFile: false,
                            MountedAtUtc: now),
                    ]),
            ];

            var backend = new RecordingBackendClient(seedState, seedRunning);
            using var rail = new RecordingRailSessionController();
            var notifications = new RecordingNativeNotificationService();
            using var viewModel = new MainViewModel(
                backend,
                rail,
                nativeNotifications: notifications)
            {
                HomeLaunchResetDelayMs = 0,
            };

            var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false)
            {
                Width = 1160,
                Height = 760,
            };

            try
            {
                window.Show();
                await window.InitializeAsync();
                PumpUi(window);

                // 1. Home view: Icon-led File access dropdown synced with SelectedHomeFileDeliveryMode
                //    + amber FolderPen RW indicator ONLY on RW-mounted sandbox.
                Assert.True(viewModel.IsHomeDeliveryAuto);
                Assert.Equal(FileDeliveryMode.Auto, viewModel.SelectedHomeFileDeliveryOption?.Mode);
                HomeSandboxRowViewModel reviewRow = Assert.Single(viewModel.HomeSandboxes, r => r.SandboxId == ReviewSandboxId);
                Assert.True(reviewRow.ShowReadWriteShareIcon);
                HomeSandboxRowViewModel devRow = Assert.Single(viewModel.HomeSandboxes, r => r.SandboxId == DevSandboxId);
                Assert.False(devRow.ShowReadWriteShareIcon);

                CaptureIfRequested(window, captureDir, "file-mapping-home-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "file-mapping-home-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);

                // Compact 820x560 layout check (zero clipping) + Japanese locale check.
                window.Width = 820;
                window.Height = 560;
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "file-mapping-home-compact-light.png", minWidth: 780, minHeight: 520);
                window.Width = 1160;
                window.Height = 760;
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.JapaneseLanguageCode);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "file-mapping-home-ja-light.png");
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "file-mapping-home-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "file-mapping-home-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
                PumpUi(window);

                // 2. Ironclad Home one-shot Read-Write rule: switching Target while MapReadWrite is armed
                //    MUST NOT disarm MapReadWrite or clobber persisted delivery mode; dropping a folder
                //    MUST open LaunchOptionsDialog (NOT launch directly) AND immediately reset Home to Auto!
                viewModel.SelectedHomeFileDeliveryOption = Assert.Single(
                    viewModel.HomeFileDeliveryOptions,
                    o => o.Mode == FileDeliveryMode.MapReadWrite);
                Assert.True(viewModel.IsHomeDeliveryMapRw);
                viewModel.SetTargetExistingCommand.Execute(null);
                PumpUi(window);
                Assert.True(viewModel.IsHomeDeliveryMapRw);
                viewModel.SetTargetNewCommand.Execute(null);
                PumpUi(window);
                Assert.True(viewModel.IsHomeDeliveryMapRw);

                int launchesBeforeRwDrop = backend.SentRequests.Count(r => r.Command == IpcCommands.LaunchSandbox);
                await viewModel.HandleDroppedPathsAsync([sampleFolder]);
                PumpUi(window);

                Assert.True(viewModel.IsLaunchOptionsOpen);
                Assert.True(viewModel.IsHomeDeliveryAuto);
                Assert.Equal(FileDeliveryMode.Auto, viewModel.SelectedHomeFileDeliveryOption?.Mode);
                Assert.Equal(launchesBeforeRwDrop, backend.SentRequests.Count(r => r.Command == IpcCommands.LaunchSandbox));
                Assert.True(viewModel.LaunchOptions.HasEffectiveReadWrite);
                Assert.True(viewModel.LaunchOptions.ShowRwWarningBanner);
                Assert.True(viewModel.LaunchOptions.IsConfirmWarning);
                Assert.True(viewModel.LaunchOptions.HasHeaderShellIcon);
                Assert.NotNull(viewModel.LaunchOptions.HeaderShellIcon);
                Assert.True(viewModel.LaunchOptions.HeaderShellIcon.PixelSize.Width >= 16);
                Assert.True(viewModel.LaunchOptions.HeaderShellIcon.PixelSize.Height >= 16);

                CaptureIfRequested(window, captureDir, "file-mapping-launch-options-rw-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "file-mapping-launch-options-rw-dark.png");

                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "file-mapping-launch-options-rw-zh-light.png");
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
                PumpUi(window);

                viewModel.LaunchOptions.CancelCommand.Execute(null);
                PumpUi(window);
                Assert.False(viewModel.IsLaunchOptionsOpen);

                // 3. Route 1 single-file LaunchOptionsDialog: only Copy and Read-Only focus tiles visible (NO RW!),
                //    with single-file explanation surfaced via File handling InfoTip and real Windows Explorer icon.
                viewModel.OpenLaunchOptionsDialog([sampleExe], deliveryOverride: FileDeliveryMode.Auto);
                PumpUi(window);
                Assert.True(viewModel.IsLaunchOptionsOpen);
                Assert.True(viewModel.LaunchOptions.IsFilesOnly);
                Assert.Equal("SampleTool.exe", viewModel.LaunchOptions.HeaderTitle);
                Assert.True(viewModel.LaunchOptions.HasHeaderShellIcon);
                Assert.NotNull(viewModel.LaunchOptions.HeaderShellIcon);
                Assert.True(viewModel.LaunchOptions.HeaderShellIcon.PixelSize.Width >= 16);
                CaptureIfRequested(window, captureDir, "file-mapping-launch-options-exe-light.png");
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "file-mapping-launch-options-exe-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
                PumpUi(window);
                viewModel.LaunchOptions.CancelCommand.Execute(null);
                PumpUi(window);

                // Verify HostShellIconCache rejects UNC and non-existent paths, recognizes drive roots,
                // normalizes forward-slash local paths, and never poisons shared cache keys on failure.
                using (var iconCacheCheck = new HostShellIconCache())
                {
                    Assert.Null(iconCacheCheck.TryGetOrExtract(@"\\untrusted-host\share\payload.exe", isDirectory: false));
                    Assert.Null(iconCacheCheck.TryGetOrExtract(Path.Combine(tempRoot, "does-not-exist.exe"), isDirectory: false));
                    Assert.True(HostShellIconCache.IsDriveRootPath(@"C:\"));
                    Assert.True(HostShellIconCache.IsDriveRootPath("D:/"));
                    Assert.False(HostShellIconCache.IsDriveRootPath(sampleFolder));

                    Bitmap? forwardSlashFileIcon = iconCacheCheck.TryGetOrExtract(sampleFile.Replace('\\', '/'), isDirectory: false);
                    Assert.NotNull(forwardSlashFileIcon);
                    Bitmap? driveRootIcon = iconCacheCheck.TryGetOrExtract(Path.GetPathRoot(sampleFolder)!, isDirectory: true);
                    Bitmap? standardFolderIcon = iconCacheCheck.TryGetOrExtract(sampleFolder, isDirectory: true);
                    Assert.NotNull(driveRootIcon);
                    Assert.NotNull(standardFolderIcon);
                    Assert.NotSame(driveRootIcon, standardFolderIcon);
                }

                viewModel.OpenLaunchOptionsDialog([sampleFile], deliveryOverride: FileDeliveryMode.Auto);
                PumpUi(window);
                Assert.True(viewModel.IsLaunchOptionsOpen);
                Assert.True(viewModel.LaunchOptions.IsFilesOnly);
                Assert.True(viewModel.LaunchOptions.ShowDeliveryTiles);
                Assert.False(viewModel.LaunchOptions.ShowReadWriteDeliveryOption);
                Assert.Equal(2, viewModel.LaunchOptions.DeliveryModeOptions.Count);
                Assert.Equal("Invoice.pdf", viewModel.LaunchOptions.HeaderTitle);
                Assert.True(viewModel.LaunchOptions.HasHeaderShellIcon);
                Assert.Equal(LaunchNetworkOptionKind.InternetOnly, viewModel.LaunchOptions.SelectedNetworkOption?.Kind);
                Assert.Contains(Loc.Instance.LaunchOptionsSingleFileRwNotice, viewModel.LaunchOptions.DeliverySectionInfoTip, StringComparison.Ordinal);
                CaptureIfRequested(window, captureDir, "file-mapping-launch-options-file-light.png");
                viewModel.LaunchOptions.CancelCommand.Execute(null);
                PumpUi(window);

                // 4. Mixed selection + per-item Explorer shell icons + SavedState conflict + Switch to isolated copy + Sensitive path block.
                viewModel.OpenLaunchOptionsDialog([sampleExe, sampleFile, sampleFolder], deliveryOverride: FileDeliveryMode.Auto);
                PumpUi(window);
                Assert.True(viewModel.LaunchOptions.IsMixedSelection);
                Assert.False(viewModel.LaunchOptions.ShowDeliveryTiles);
                Assert.True(viewModel.LaunchOptions.ShowPerItemList);
                Assert.False(viewModel.LaunchOptions.HasHeaderShellIcon);
                Assert.All(viewModel.LaunchOptions.Items, i => Assert.True(i.HasShellIcon));
                Assert.Equal(4, viewModel.LaunchOptions.DeliveryModeOptions.Count);
                viewModel.LaunchOptions.SetDeliveryMapRwCommand.Execute(null);
                PumpUi(window);
                Assert.Equal(FileDeliveryMode.MapReadWrite, viewModel.LaunchOptions.SelectedDeliveryOption?.Mode);
                Assert.Contains(Loc.Instance.LaunchOptionsMixedFilesClampedNotice, viewModel.LaunchOptions.DeliverySectionInfoTip, StringComparison.Ordinal);
                LaunchTargetItemViewModel mixedFileItem = Assert.Single(
                    viewModel.LaunchOptions.Items,
                    i => string.Equals(i.DisplayName, "Invoice.pdf", StringComparison.OrdinalIgnoreCase));
                Assert.Equal(FileDeliveryMode.MapReadOnly, mixedFileItem.EffectiveMode);

                // Custom per-item override (file -> Copy while folder stays RW) must NOT falsely highlight Auto
                // and must clear Apply All selection (showing Custom placeholder) and mixed-clamped detail.
                DeliveryChoiceOption copyChoice = Assert.Single(mixedFileItem.AvailableOptions, o => o.Mode == FileDeliveryMode.Copy);
                mixedFileItem.SelectedOption = copyChoice;
                PumpUi(window);
                Assert.Null(viewModel.LaunchOptions.SelectedDeliveryMode);
                Assert.Null(viewModel.LaunchOptions.SelectedDeliveryOption);
                Assert.True(viewModel.LaunchOptions.ShowCustomDeliveryPlaceholder);
                Assert.False(viewModel.LaunchOptions.IsDeliveryAuto);
                Assert.All(viewModel.LaunchOptions.DeliveryModeOptions, o => Assert.False(o.IsSelected));
                Assert.Contains(Loc.Instance.LaunchOptionsMixedFilesClampedNotice, viewModel.LaunchOptions.DeliverySectionInfoTip, StringComparison.Ordinal);
                LaunchTargetItemViewModel mixedExeItem = Assert.Single(
                    viewModel.LaunchOptions.Items,
                    i => string.Equals(i.DisplayName, "SampleTool.exe", StringComparison.OrdinalIgnoreCase));
                mixedExeItem.SelectedOption = Assert.Single(mixedExeItem.AvailableOptions, o => o.Mode == FileDeliveryMode.Copy);
                PumpUi(window);
                Assert.DoesNotContain(Loc.Instance.LaunchOptionsMixedFilesClampedNotice, viewModel.LaunchOptions.DeliverySectionInfoTip, StringComparison.Ordinal);
                viewModel.LaunchOptions.SetDeliveryMapRwCommand.Execute(null);
                PumpUi(window);

                // Select SavedState sandbox (Dev Workspace) -> shows SavedState conflict banner & Switch to isolated copy!
                viewModel.LaunchOptions.SetTargetExistingCommand.Execute(null);
                SandboxListItemViewModel savedStateOpt = Assert.Single(
                    viewModel.LaunchOptions.ExistingSandboxes,
                    s => s.Id == DevSandboxId);
                Assert.True(savedStateOpt.HasSavedState);
                viewModel.LaunchOptions.SelectedExistingSandbox = savedStateOpt;
                PumpUi(window);
                Assert.True(viewModel.LaunchOptions.RequiresDiscardSavedState);
                Assert.True(viewModel.LaunchOptions.ShowSavedStateMapNotice);
                CaptureIfRequested(window, captureDir, "file-mapping-launch-options-mixed-savedstate-light.png");

                // Select running Ephemeral sandbox without Plan 9 -> MUST block folder mapping instead of offering Restart!
                SandboxListItemViewModel ephemeralNoPlan9Opt = Assert.Single(
                    viewModel.LaunchOptions.ExistingSandboxes,
                    s => s.Id == "temp-filemap-noplan9");
                viewModel.LaunchOptions.SelectedExistingSandbox = ephemeralNoPlan9Opt;
                PumpUi(window);
                Assert.False(viewModel.LaunchOptions.RequiresRestartForPlan9);
                Assert.True(viewModel.LaunchOptions.IsEphemeralPlan9Blocked);
                Assert.True(viewModel.LaunchOptions.ShowEphemeralPlan9BlockedNotice);
                Assert.False(viewModel.LaunchOptions.CanConfirm);

                viewModel.LaunchOptions.SwitchAllToCopyCommand.Execute(null);
                PumpUi(window);
                Assert.False(viewModel.LaunchOptions.IsEphemeralPlan9Blocked);
                Assert.True(viewModel.LaunchOptions.CanConfirm);
                Assert.False(viewModel.LaunchOptions.RequiresDiscardSavedState);
                Assert.False(viewModel.LaunchOptions.HasEffectiveReadWrite);
                Assert.All(viewModel.LaunchOptions.Items, i => Assert.Equal(FileDeliveryMode.Copy, i.EffectiveMode));
                viewModel.LaunchOptions.CancelCommand.Execute(null);
                PumpUi(window);

                // Sensitive path hard block disables confirm button (and hides Switch to copy for C:\Windows
                // because Windows system folders are blocked under Copy as well).
                string windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                viewModel.OpenLaunchOptionsDialog([windowsDir], deliveryOverride: FileDeliveryMode.MapReadOnly);
                PumpUi(window);
                Assert.True(viewModel.LaunchOptions.HasBlockedItems);
                Assert.False(viewModel.LaunchOptions.CanResolveBlockedBySwitchingToCopy);
                Assert.False(viewModel.LaunchOptions.CanConfirm);
                CaptureIfRequested(window, captureDir, "file-mapping-launch-options-blocked-light.png");
                viewModel.LaunchOptions.CancelCommand.Execute(null);
                PumpUi(window);

                // 5. Direct Sandbox Row drop always resolves delivery as Auto regardless of Home File access toggle.
                viewModel.SetHomeDeliveryCopyCommand.Execute(null);
                Assert.True(viewModel.IsHomeDeliveryCopy);
                await viewModel.HandleDroppedPathsAsync([sampleFolder], targetSandboxId: ReviewSandboxId);
                PumpUi(window);
                IpcRequest rowDropLaunch = backend.SentRequests.Last(r => r.Command == IpcCommands.LaunchSandbox);
                Assert.Equal(ReviewSandboxId, rowDropLaunch.Launch?.SandboxId);
                Assert.Equal(FileDeliveryMode.Auto, rowDropLaunch.Launch?.DeliveryMode);
                viewModel.SetHomeDeliveryAutoCommand.Execute(null);

                // 6. Live copy progress bar + Cancel + Continue in background + Top-Bar Status Popover!
                var copyGate = new TaskCompletionSource<IpcResponse?>(TaskCreationOptions.RunContinuationsAsynchronously);
                string? capturedCopyOpId = null;
                backend.CustomHandler = (req, _) =>
                {
                    if (req.Command == IpcCommands.LaunchSandbox && req.Launch is not null)
                    {
                        capturedCopyOpId = req.Launch.OperationId;
                        backend.ActiveLaunchPhase = "Copying";
                        backend.ActiveCopyOperations =
                        [
                            new CopyProgressInfo(
                                OperationId: capturedCopyOpId ?? "op-copy-1",
                                SandboxId: ReviewSandboxId,
                                TargetName: "ProjectWorkspace",
                                FilesCompleted: 42,
                                TotalFiles: 120,
                                BytesCopied: 180L * 1024 * 1024,
                                TotalBytes: 420L * 1024 * 1024),
                        ];
                        return copyGate.Task;
                    }

                    if (req.Command == IpcCommands.CancelLaunchOperation)
                    {
                        copyGate.TrySetResult(new IpcResponse(
                            req.RequestId,
                            Success: false,
                            ErrorMessage: "Copy canceled.",
                            ErrorCode: IpcErrorCodes.OperationCanceled));
                        return Task.FromResult<IpcResponse?>(new IpcResponse(req.RequestId, Success: true));
                    }

                    return Task.FromResult<IpcResponse?>(null);
                };

                viewModel.SetHomeDeliveryCopyCommand.Execute(null);
                Task copyLaunchTask = viewModel.HandleDroppedPathsAsync([sampleFolder]);

                DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(5);
                while (!viewModel.IsHomeCopyProgressActive && DateTimeOffset.UtcNow < deadline)
                {
                    PumpUi(window);
                    await Task.Delay(30);
                }

                PumpUi(window);
                Assert.True(viewModel.IsHomeLaunching);
                Assert.True(viewModel.IsHomeCopyProgressActive);
                Assert.True(viewModel.HomeCopyProgressPercent > 30 && viewModel.HomeCopyProgressPercent < 60);
                Assert.False(string.IsNullOrWhiteSpace(viewModel.HomeCopyProgressSummaryText));
                CaptureIfRequested(window, captureDir, "file-mapping-copy-progress-light.png");

                // Continue in background -> Home reveals sandbox list (composer cleanly dimmed while single-flight copy runs),
                // Top-Bar Status Popover retains progress + Cancel!
                viewModel.ContinueLaunchInBackgroundCommand.Execute(null);
                viewModel.ToggleStatusPopoverCommand.Execute(null);
                PumpUi(window);
                Assert.True(viewModel.IsHomeLaunchBackgrounded);
                Assert.False(viewModel.IsHomeComposerEnabled);
                Assert.True(viewModel.HomeComposerOpacity < 1.0);
                Assert.True(viewModel.IsStatusPopoverOpen);
                Assert.True(viewModel.HasStatusPopoverActiveProgress);
                Assert.Equal("42/120, 180.0 MB / 420.0 MB", viewModel.StatusPopoverActiveTaskSubtitle);
                Assert.Equal(viewModel.HomeCopyProgressSummaryText, viewModel.StatusPopoverActiveTaskTooltip);
                CaptureIfRequested(window, captureDir, "file-mapping-copy-popover-light.png");

                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "file-mapping-copy-popover-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);

                // Cancel from Status Popover sends CancelLaunchOperation and resolves cleanly.
                await viewModel.CancelStatusPopoverTaskCommand.ExecuteAsync(null);
                await copyLaunchTask;
                backend.CustomHandler = null;
                backend.ActiveCopyOperations = null;
                backend.ActiveLaunchPhase = null;
                viewModel.SetHomeDeliveryAutoCommand.Execute(null);
                viewModel.CloseStatusPopoverCommand.Execute(null);
                PumpUi(window);
                Assert.Contains(backend.SentRequests, r => r.Command == IpcCommands.CancelLaunchOperation);
                Assert.False(viewModel.IsHomeLaunching);

                // 7. SandboxesView Folders & Devices: Temporary session mounts ALWAYS active even when HasPlan9Device == false!
                viewModel.CurrentSection = NavigationSection.Sandboxes;
                viewModel.Sandboxes.SelectSandboxById("temp-filemap-noplan9");
                viewModel.Sandboxes.SelectTabFoldersCommand.Execute(null);
                PumpUi(window);

                Assert.False(viewModel.Sandboxes.CanEditTemporarySharesLive);
                Assert.True(viewModel.Sandboxes.ShowSessionMountsSection);
                Assert.True(viewModel.Sandboxes.CanManageSessionMounts);
                Assert.Equal(2, viewModel.Sandboxes.ActiveSessionMounts.Count);

                CaptureIfRequested(window, captureDir, "file-mapping-sandboxes-mounts-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "file-mapping-sandboxes-mounts-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);

                // RO session mount unmounts in 1 click; RW session mount uses two-step confirmation!
                SessionMountItemViewModel roMount = Assert.Single(viewModel.Sandboxes.ActiveSessionMounts, m => m.IsReadOnly);
                SessionMountItemViewModel rwMount = Assert.Single(viewModel.Sandboxes.ActiveSessionMounts, m => m.IsReadWrite);

                await viewModel.Sandboxes.UnmountSessionMountCommand.ExecuteAsync(rwMount);
                PumpUi(window);
                Assert.True(rwMount.IsConfirmingRwUnmount);
                Assert.DoesNotContain(backend.SentRequests, r => r.Command == IpcCommands.UnmountSessionShare && r.ShareId == rwMount.ShareId);
                CaptureIfRequested(window, captureDir, "file-mapping-sandboxes-mounts-rw-confirm-light.png");

                await viewModel.Sandboxes.UnmountSessionMountCommand.ExecuteAsync(rwMount);
                PumpUi(window);
                Assert.Contains(backend.SentRequests, r => r.Command == IpcCommands.UnmountSessionShare && r.ShareId == rwMount.ShareId);

                await viewModel.Sandboxes.UnmountSessionMountCommand.ExecuteAsync(roMount);
                PumpUi(window);
                Assert.Contains(backend.SentRequests, r => r.Command == IpcCommands.UnmountSessionShare && r.ShareId == roMount.ShareId);

                // Route 1 in SandboxesView SharedFolders editor: selecting a file locks ReadOnly = true
                // and surfaces the explanation on the disabled Read-only checkbox tooltip!
                viewModel.Sandboxes.SelectSandboxById(ReviewSandboxId);
                PumpUi(window);
                viewModel.Sandboxes.NewShareReadOnly = false;
                viewModel.Sandboxes.NewShareHostPath = sampleFile;
                PumpUi(window);
                Assert.True(viewModel.Sandboxes.NewShareIsFile);
                Assert.True(viewModel.Sandboxes.NewShareReadOnly);
                Assert.False(viewModel.Sandboxes.CanToggleNewShareReadOnly);
                Assert.Equal(Loc.Instance.SandboxesSingleFileReadOnlyHint, viewModel.Sandboxes.SingleFileReadOnlyTooltip);

                // 8. ToastXmlBuilder Cancel action & TrayDaemonHost flag parsing (--map-ro / --copy-ephemeral).
                string cancelXml = ToastXmlBuilder.BuildProgressToastXml(
                    title: "Copying to Sandbox",
                    sandboxIdToOpen: ReviewSandboxId,
                    cancelActionLabel: "Cancel",
                    cancelOperationId: "op-toast-99");
                Assert.Contains("action=cancel-op&amp;opId=op-toast-99", cancelXml, StringComparison.Ordinal);

                ToastActivationPayload parsedCancel = ToastXmlBuilder.ParseActivationArguments("action=cancel-op&opId=op-toast-99");
                Assert.Equal(ToastXmlBuilder.ActionCancelOp, parsedCancel.Action);
                Assert.Equal("op-toast-99", parsedCancel.OperationId);

                Assert.True(TrayDaemonHost.TryExtractBackgroundRunCommand(
                    ["--map-ro", sampleFile],
                    out LifecycleMode mapRoLifecycle,
                    out FileDeliveryMode mapRoDelivery,
                    out List<string> mapRoPaths));
                Assert.Equal(LifecycleMode.Ephemeral, mapRoLifecycle);
                Assert.Equal(FileDeliveryMode.MapReadOnly, mapRoDelivery);
                Assert.Equal([sampleFile], mapRoPaths);

                Assert.True(TrayDaemonHost.TryExtractBackgroundRunCommand(
                    ["--copy-ephemeral", sampleFolder],
                    out LifecycleMode copyLifecycle,
                    out FileDeliveryMode copyDelivery,
                    out List<string> copyPaths));
                Assert.Equal(LifecycleMode.Ephemeral, copyLifecycle);
                Assert.Equal(FileDeliveryMode.Copy, copyDelivery);
                Assert.Equal([sampleFolder], copyPaths);
            }
            finally
            {
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                window.Close();
                viewModel.Dispose();
            }
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                try
                {
                    Directory.Delete(tempRoot, recursive: true);
                }
                catch (IOException)
                {
                }
            }
        }
    }

    [AvaloniaFact]
    public async Task HomeSingleFileCopyProgressUpdatesLiveAndDisappearsWhenCopyStepEnds()
    {
        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        string tempRoot = Path.Combine(Path.GetTempPath(), $"sandvisor-copy-progress-ui-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        try
        {
            string sampleFile = Path.Combine(tempRoot, "SetupBundle.exe");
            await File.WriteAllBytesAsync(sampleFile, new byte[2048]);

            SandvisorStateDocument seedState = CreateSeedState("zh-CN");
            List<RunningSandboxInfo> seedRunning = CreateSeedRunning();
            var backend = new RecordingBackendClient(seedState, seedRunning);
            using var rail = new RecordingRailSessionController { AutoEmitWindowReadyOnLaunch = false };
            var notifications = new RecordingNativeNotificationService();
            using var viewModel = new MainViewModel(
                backend,
                rail,
                nativeNotifications: notifications)
            {
                HomeLaunchResetDelayMs = 0,
            };

            var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false)
            {
                Width = 1160,
                Height = 720,
            };

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.Show();
            try
            {
                await window.InitializeAsync();
                PumpUi(window);

                var launchGate = new TaskCompletionSource<IpcResponse?>(TaskCreationOptions.RunContinuationsAsynchronously);
                var statusPollCount = 0;
                string? capturedOpId = null;
                string? capturedRequestId = null;
                var railConnectedTcs = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
                rail.OnConnectAndLaunch = launched => railConnectedTcs.TrySetResult(launched.SandboxId);

                backend.CustomHandler = (req, _) =>
                {
                    if (req.Command == IpcCommands.LaunchSandbox && req.Launch is not null)
                    {
                        capturedOpId = req.Launch.OperationId;
                        capturedRequestId = req.RequestId;
                        return launchGate.Task;
                    }

                    if (req.Command == IpcCommands.GetStatus)
                    {
                        Interlocked.Increment(ref statusPollCount);
                    }

                    return Task.FromResult<IpcResponse?>(null);
                };

                Task launchTask = viewModel.HandleDroppedPathsAsync([sampleFile]);

                // 1. Preparing phase (no active copy operation yet): copy progress bar must stay hidden (no fake 0/0).
                DateTimeOffset prepDeadline = DateTimeOffset.UtcNow.AddSeconds(5);
                while (Volatile.Read(ref statusPollCount) < 1 && DateTimeOffset.UtcNow < prepDeadline)
                {
                    PumpUi(window);
                    await Task.Delay(25);
                }

                PumpUi(window);
                Assert.True(viewModel.IsHomeLaunching);
                Assert.False(viewModel.IsHomeCopyProgressActive);
                StackPanel copyProgressBlock = window.GetVisualDescendants()
                    .OfType<StackPanel>()
                    .Single(p => p.Name == "HomeCopyProgressBlock");
                Assert.False(copyProgressBlock.IsEffectivelyVisible);
                Assert.Single(viewModel.HomeLaunchSteps);
                Assert.Equal("Home.LaunchStepPreparing", viewModel.HomeLaunchSteps[0].MessageKey);
                Assert.True(viewModel.HomeLaunchSteps[0].IsActive);

                // 2. Active single-file copy: progress bar appears and updates MB + percentage in real time.
                Assert.False(string.IsNullOrWhiteSpace(capturedOpId));
                const long TotalFileBytes = 500L * 1024 * 1024;
                backend.ActiveLaunchPhase = "Copying";
                backend.ActiveCopyOperations =
                [
                    new CopyProgressInfo(
                        OperationId: capturedOpId!,
                        SandboxId: "sbx-live-copy",
                        TargetName: "SetupBundle.exe",
                        FilesCompleted: 0,
                        TotalFiles: 1,
                        BytesCopied: 120L * 1024 * 1024,
                        TotalBytes: TotalFileBytes),
                ];

                DateTimeOffset copyDeadline = DateTimeOffset.UtcNow.AddSeconds(5);
                while (!viewModel.IsHomeCopyProgressActive && DateTimeOffset.UtcNow < copyDeadline)
                {
                    PumpUi(window);
                    await Task.Delay(25);
                }

                PumpUi(window);
                Assert.True(viewModel.IsHomeCopyProgressActive);
                Assert.True(copyProgressBlock.IsEffectivelyVisible);
                Assert.False(viewModel.IsHomeCopyIndeterminate);
                Assert.Equal("24%", viewModel.HomeCopyProgressPercentText);
                Assert.Contains(CopyProgressFormatter.FormatByteCount(120L * 1024 * 1024), viewModel.HomeCopyProgressSummaryText, StringComparison.Ordinal);
                Assert.Contains(CopyProgressFormatter.FormatByteCount(TotalFileBytes), viewModel.HomeCopyProgressSummaryText, StringComparison.Ordinal);

                // Advance copied MB live (simulating real-time chunk updates from SendFileAsync).
                backend.ActiveCopyOperations =
                [
                    new CopyProgressInfo(
                        OperationId: capturedOpId!,
                        SandboxId: "sbx-live-copy",
                        TargetName: "SetupBundle.exe",
                        FilesCompleted: 0,
                        TotalFiles: 1,
                        BytesCopied: 360L * 1024 * 1024,
                        TotalBytes: TotalFileBytes),
                ];

                DateTimeOffset updateDeadline = DateTimeOffset.UtcNow.AddSeconds(5);
                while (viewModel.HomeCopyProgressPercent < 70 && DateTimeOffset.UtcNow < updateDeadline)
                {
                    PumpUi(window);
                    await Task.Delay(25);
                }

                PumpUi(window);
                Assert.True(viewModel.IsHomeCopyProgressActive);
                Assert.Equal("72%", viewModel.HomeCopyProgressPercentText);
                Assert.Contains(CopyProgressFormatter.FormatByteCount(360L * 1024 * 1024), viewModel.HomeCopyProgressSummaryText, StringComparison.Ordinal);

                CaptureIfRequested(window, captureDir, "copy-progress-live-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "copy-progress-live-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);

                // 3. Direct non-VPN transition: LaunchSandbox returns WHILE IsHomeCopyProgressActive is still true!
                //    AdvanceHomeLaunchToAttaching must immediately hide HomeCopyProgressBlock, Cancel/Background buttons,
                //    and Status Popover copy progress as soon as the copy step ends and Launching begins.
                var launchedSandbox = new RunningSandboxInfo(
                    SandboxId: "sbx-live-copy",
                    ComputeSystemId: "vm-live-copy",
                    Name: "SetupBundle.exe",
                    LifecycleMode: LifecycleMode.Ephemeral,
                    State: SandboxInstanceState.Running,
                    ActiveWindowCount: 0,
                    ActiveProcessCount: 0,
                    LocalRdpTunnelPort: 54019,
                    BorderAccentHex: "#0066CC",
                    GuestUsername: SandvisorConstants.DefaultGuestUsername,
                    ProtectedPasswordBase64: null,
                    StartedAtUtc: DateTimeOffset.UtcNow,
                    NetworkMode: NetworkIsolationMode.InternetOnly,
                    LaunchCommand: new GuestLaunchDescriptor(
                        ExecutablePath: @"C:\Users\sandbox\Downloads\SetupBundle.exe",
                        FilePath: null,
                        WorkingDirectory: @"C:\Users\sandbox\Downloads",
                        Arguments: null));

                backend.SetRunningSandboxes([.. seedRunning, launchedSandbox]);
                launchGate.TrySetResult(new IpcResponse(
                    capturedRequestId ?? "req-copy-launch",
                    Success: true,
                    LaunchedSandbox: launchedSandbox));

                string connectedSandboxId = await railConnectedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
                Assert.Equal("sbx-live-copy", connectedSandboxId);
                PumpUi(window);

                Assert.True(viewModel.IsHomeLaunching);
                Assert.False(viewModel.IsHomeCopyProgressActive);
                Assert.False(copyProgressBlock.IsEffectivelyVisible);
                Assert.Equal(string.Empty, viewModel.HomeCopyProgressSummaryText);
                Assert.False(viewModel.CanCancelHomeLaunch);
                Assert.False(viewModel.HasStatusPopoverActiveProgress);
                Assert.False(viewModel.HasStatusPopoverActiveTaskSubtitle);
                Assert.False(viewModel.CanCancelStatusPopoverTask);
                Button cancelButton = window.GetVisualDescendants()
                    .OfType<Button>()
                    .Single(b => b.Name == "HomeCancelLaunchButton");
                Assert.False(cancelButton.IsEffectivelyVisible);
                Assert.True(viewModel.HomeLaunchSteps.Single(s => s.MessageKey == "Home.LaunchStepCopying").IsCompleted);
                Assert.True(viewModel.HomeLaunchSteps.Single(s => s.MessageKey == "Home.LaunchStepLaunching").IsActive);

                CaptureIfRequested(window, captureDir, "copy-progress-postcopy-launching-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "copy-progress-postcopy-launching-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);

                // 4. RAIL window becomes ready -> launch completes and Home composer restores cleanly.
                rail.EmitWindowCount("sbx-live-copy", 1);
                await launchTask.WaitAsync(TimeSpan.FromSeconds(5));
                PumpUi(window);

                Assert.False(viewModel.IsHomeLaunching);
                Assert.True(viewModel.IsHomeIdle);
                Assert.False(viewModel.IsHomeCopyProgressActive);
                Assert.Empty(viewModel.HomeLaunchSteps);

                // 5. Mid-launch transition: copy ends while ConfiguringVpn continues -> bar disappears immediately!
                backend.ActiveCopyOperations = null;
                backend.ActiveLaunchPhase = null;
                var vpnLaunchGate = new TaskCompletionSource<IpcResponse?>(TaskCreationOptions.RunContinuationsAsynchronously);
                string? vpnOpId = null;
                string? vpnReqId = null;
                rail.AutoEmitWindowReadyOnLaunch = true;
                backend.CustomHandler = (req, _) =>
                {
                    if (req.Command == IpcCommands.LaunchSandbox && req.Launch is not null)
                    {
                        vpnOpId = req.Launch.OperationId;
                        vpnReqId = req.RequestId;
                        backend.ActiveLaunchPhase = "Copying";
                        backend.ActiveCopyOperations =
                        [
                            new CopyProgressInfo(
                                OperationId: vpnOpId!,
                                SandboxId: "sbx-vpn-copy",
                                TargetName: "SetupBundle.exe",
                                FilesCompleted: 0,
                                TotalFiles: 1,
                                BytesCopied: 200L * 1024 * 1024,
                                TotalBytes: TotalFileBytes),
                        ];
                        return vpnLaunchGate.Task;
                    }

                    return Task.FromResult<IpcResponse?>(null);
                };

                Task vpnLaunchTask = viewModel.HandleDroppedPathsAsync([sampleFile]);
                DateTimeOffset vpnCopyDeadline = DateTimeOffset.UtcNow.AddSeconds(5);
                while (!viewModel.IsHomeCopyProgressActive && DateTimeOffset.UtcNow < vpnCopyDeadline)
                {
                    PumpUi(window);
                    await Task.Delay(25);
                }

                Assert.True(viewModel.IsHomeCopyProgressActive);

                // Backend finishes copy phase while VPN tunnel setup continues.
                backend.ActiveCopyOperations = null;
                backend.ActiveLaunchPhase = "ConfiguringVpn";

                DateTimeOffset vpnPhaseDeadline = DateTimeOffset.UtcNow.AddSeconds(5);
                while ((viewModel.IsHomeCopyProgressActive
                        || !viewModel.HomeLaunchSteps.Any(s => s.MessageKey == "Home.LaunchStepVpn"))
                    && DateTimeOffset.UtcNow < vpnPhaseDeadline)
                {
                    PumpUi(window);
                    await Task.Delay(25);
                }

                PumpUi(window);
                Assert.False(viewModel.IsHomeCopyProgressActive);
                Assert.False(copyProgressBlock.IsEffectivelyVisible);
                Assert.True(viewModel.HomeLaunchSteps.Single(s => s.MessageKey == "Home.LaunchStepCopying").IsCompleted);
                Assert.True(viewModel.HomeLaunchSteps.Single(s => s.MessageKey == "Home.LaunchStepVpn").IsActive);

                vpnLaunchGate.TrySetResult(new IpcResponse(
                    vpnReqId ?? "req-vpn-launch",
                    Success: true,
                    LaunchedSandbox: launchedSandbox with
                    {
                        SandboxId = "sbx-vpn-copy",
                        ComputeSystemId = "vm-vpn-copy",
                        NetworkMode = NetworkIsolationMode.VpnTunnel,
                    }));
                await vpnLaunchTask.WaitAsync(TimeSpan.FromSeconds(5));
                PumpUi(window);
                Assert.False(viewModel.IsHomeLaunching);
            }
            finally
            {
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                window.Close();
                viewModel.Dispose();
            }
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                try
                {
                    Directory.Delete(tempRoot, recursive: true);
                }
                catch (IOException)
                {
                }
            }
        }
    }

    [AvaloniaFact]
    public async Task ClipboardPasteAndPlainTextDropRequireConfirmationDialogAndDisplayFullParentPath()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        string tempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorR401Ui_{Guid.NewGuid():N}");
        string financeDir = Path.Combine(tempRoot, "FinanceReports");
        string keysDir = Path.Combine(tempRoot, "SensitiveKeys");
        Directory.CreateDirectory(financeDir);
        Directory.CreateDirectory(keysDir);

        string fileA = Path.Combine(financeDir, "invoice.pdf");
        string fileB = Path.Combine(keysDir, "id_rsa.key");
        string decoyNormalFile = Path.Combine(financeDir, "notes.txt");
        await File.WriteAllTextAsync(fileA, "invoice");
        await File.WriteAllTextAsync(fileB, "secret-key");
        await File.WriteAllTextAsync(decoyNormalFile, "notes");

        var backend = new RecordingBackendClient(CreateSeedState("en-US"));
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            HomeView homeView = FindSingleDescendant<HomeView>(window);
            Border? heroDropZone = homeView.FindControl<Border>("HeroDropZone");
            Assert.NotNull(heroDropZone);

            // 1. ParseBoundedPathLines enforces strict line, length, and 64-path caps.
            var hugeClipboardBuilder = new System.Text.StringBuilder();
            for (int i = 0; i < 600; i++)
            {
                hugeClipboardBuilder.AppendLine(CultureInfo.InvariantCulture, $@"C:\Temp\Batch\item-{i:D4}.txt");
            }

            List<string> boundedPaths = [];
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            MainViewModel.ParseBoundedPathLines(hugeClipboardBuilder.ToString(), boundedPaths, seen);
            Assert.Equal(MainViewModel.MaxIntakePathCount, boundedPaths.Count);

            // 2. Clipboard text paste MUST open LaunchOptionsDialog, reset one-shot RW to Auto,
            //    send ZERO LaunchSandbox IPC prior to confirmation, and expose ParentDirectoryDisplay.
            viewModel.SelectedHomeFileDeliveryMode = FileDeliveryMode.MapReadWrite;
            await viewModel.PastePathFromClipboardAsync($"{fileA}\r\n{fileB}");
            PumpUi(window);

            Assert.True(viewModel.IsLaunchOptionsOpen);
            Assert.Equal(FileDeliveryMode.Auto, viewModel.SelectedHomeFileDeliveryMode);
            Assert.DoesNotContain(backend.SentRequests, req => req.Command == IpcCommands.LaunchSandbox);
            Assert.Equal(2, viewModel.LaunchOptions.Items.Count);
            Assert.Equal(financeDir, viewModel.LaunchOptions.Items[0].ParentDirectoryDisplay, StringComparer.OrdinalIgnoreCase);
            Assert.Equal(keysDir, viewModel.LaunchOptions.Items[1].ParentDirectoryDisplay, StringComparer.OrdinalIgnoreCase);

            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(window, captureDir, "r401-launch-options-multi-paste-light.png");
                viewModel.ToggleThemeCommand.Execute(null);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "r401-launch-options-multi-paste-dark.png");
                viewModel.ToggleThemeCommand.Execute(null);
                PumpUi(window);
            }

            viewModel.LaunchOptions.CancelCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.IsLaunchOptionsOpen);
            Assert.DoesNotContain(backend.SentRequests, req => req.Command == IpcCommands.LaunchSandbox);

            // 3. Clipboard CF_HDROP file list paste ALSO requires LaunchOptionsDialog confirmation.
            await viewModel.PastePathFromClipboardAsync(clipboardText: null, clipboardFiles: [fileA, fileB]);
            PumpUi(window);
            Assert.True(viewModel.IsLaunchOptionsOpen);
            Assert.DoesNotContain(backend.SentRequests, req => req.Command == IpcCommands.LaunchSandbox);
            viewModel.LaunchOptions.CancelCommand.Execute(null);
            PumpUi(window);

            // 4. Plain-text drag-and-drop onto HeroDropZone opens LaunchOptionsDialog (not silent 1-click).
            SimulateHeadlessTextDrop(window, heroDropZone, $"{fileA}\n{fileB}");
            PumpUi(window);
            Assert.True(viewModel.IsLaunchOptionsOpen);
            Assert.DoesNotContain(backend.SentRequests, req => req.Command == IpcCommands.LaunchSandbox);
            viewModel.LaunchOptions.CancelCommand.Execute(null);
            PumpUi(window);

            // 5. Real Explorer file drop (DataFormat.File) still preserves fast 1-click launch.
            await SimulateHeadlessDropAsync(window, heroDropZone, decoyNormalFile);
            PumpUi(window);
            Assert.False(viewModel.IsLaunchOptionsOpen);
            IpcRequest launchReq = Assert.Single(backend.SentRequests, req => req.Command == IpcCommands.LaunchSandbox);
            Assert.Equal(decoyNormalFile, launchReq.Launch?.TargetPath, StringComparer.OrdinalIgnoreCase);

            // 6. R3-22 residual: Pasting UNC/device/ADS paths into SandboxesViewModel.NewShareHostPath
            //    must skip File.Exists/Directory.Exists so zero outbound SMB/NTLM probe occurs.
            var uncSw = System.Diagnostics.Stopwatch.StartNew();
            viewModel.Sandboxes.NewShareHostPath = @"\\198.51.100.1\share\probe.exe";
            uncSw.Stop();
            Assert.False(viewModel.Sandboxes.NewShareIsFile);
            Assert.True(uncSw.Elapsed < TimeSpan.FromMilliseconds(500), $"UNC paste blocked for {uncSw.ElapsedMilliseconds}ms.");
        }
        finally
        {
            window.Close();
            if (Directory.Exists(tempRoot))
            {
                try
                {
                    Directory.Delete(tempRoot, recursive: true);
                }
                catch (IOException)
                {
                }
            }
        }
    }
}
