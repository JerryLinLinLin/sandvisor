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
public sealed class SandboxesAndNetworkUiTests : AvaloniaUiTestBase
{
    [AvaloniaFact]
    public async Task NewSandboxWizardCreatesAndLaunchesConfiguredSandbox()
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

            viewModel.OpenNewSandboxWizardCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.IsWizardOpen);
            Assert.True(viewModel.NewSandboxWizard.IsStep1);

            viewModel.NewSandboxWizard.Name = "7-Zip Testing";
            viewModel.NewSandboxWizard.SelectKeepDataCommand.Execute(null);
            viewModel.NewSandboxWizard.NextStepCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.NewSandboxWizard.IsStep2);
            viewModel.NewSandboxWizard.NetworkEditor.SelectModeCommand.Execute("StandardNat");
            viewModel.NewSandboxWizard.NextStepCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.NewSandboxWizard.IsStep3);
            viewModel.NewSandboxWizard.SelectBalancedProfileCommand.Execute(null);
            WizardHardwareSpec expectedSpec = viewModel.NewSandboxWizard.BalancedSpec;
            await viewModel.NewSandboxWizard.CreateAndLaunchCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.False(viewModel.IsWizardOpen);
            Assert.Equal(NavigationSection.Sandboxes, viewModel.CurrentSection);

            IpcRequest saveReq = Assert.Single(backend.SentRequests, r => r.Command == IpcCommands.SaveSandbox);
            Assert.NotNull(saveReq.Profile);
            Assert.Equal("7-Zip Testing", saveReq.Profile.Name);
            Assert.Equal(LifecycleMode.Persistent, saveReq.Profile.LifecycleMode);
            Assert.Equal(NetworkIsolationMode.StandardNat, saveReq.Profile.Network.Mode);
            Assert.Equal(expectedSpec.ProcessorCount, saveReq.Profile.Resources.ProcessorCount);
            Assert.Equal(expectedSpec.MemoryGb * 1024, saveReq.Profile.Resources.MemoryLimitMb);
            Assert.Equal(GpuMode.Disabled, saveReq.Profile.Gpu.Mode);
            Assert.Contains(backend.SentRequests, r => r.Command == IpcCommands.LaunchSandbox);
        }
        finally
        {
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task FourSecondBackgroundRefreshPreservesPendingSandboxEditsAndAutoSaveShowsInlineRestartBanner()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        var backend = new RecordingBackendClient(CreateSeedState("en-US"), CreateSeedRunning())
        {
            ReturnRequiresRestartOnUpsert = true,
        };
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            viewModel.NavigateSandboxesCommand.Execute(null);
            PumpUi(window);

            SandboxesViewModel sb = viewModel.Sandboxes;
            Assert.NotNull(sb.SelectedSandboxItem);

            // Debounced edits (compute sliders) MUST survive 4s background polling while debounce timer is pending.
            sb.EditProcessorCount = 8;
            sb.EditMemoryLimitMb = 8192;

            await viewModel.RefreshStateAsync();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            Assert.Equal(8, sb.EditProcessorCount);
            Assert.Equal(8192, sb.EditMemoryLimitMb);

            // Immediate edits across Network & Folders auto-save right away and coalesce with pending edits.
            sb.NetworkEditor.SelectedMode = NetworkIsolationMode.StandardNat;
            sb.NetworkEditor.NewRuleDescription = "Local Proxy";
            sb.NetworkEditor.NewRuleRemotePrefix = "192.168.1.10/32";
            sb.NetworkEditor.NewRuleRemotePorts = "7890";
            sb.NetworkEditor.AddWhitelistRuleCommand.Execute(null);

            sb.NewShareHostPath = @"D:\Projects\Samples";
            Assert.Equal(@"C:\Shared\Samples", sb.NewShareGuestMountPath);
            sb.AddSharedFolderCommand.Execute(null);

            await sb.WaitForPendingSaveAsync();
            PumpUi(window);

            Assert.Equal(NetworkIsolationMode.StandardNat, sb.NetworkEditor.SelectedMode);
            Assert.Contains(sb.NetworkEditor.WhitelistRules, r => r.Description == "Local Proxy");
            Assert.Contains(sb.EditSharedFolders, f => f.GuestMountPath == @"C:\Shared\Samples");
            Assert.Equal(8, sb.EditProcessorCount);
            Assert.Equal(8192, sb.EditMemoryLimitMb);

            // Auto-save with RequiresRestart shows non-blocking inline banner (NO modal popup!) and updates border color.
            Assert.False(viewModel.HasActiveDialog);
            Assert.True(sb.HasPendingRestartNotice);
            Assert.True(sb.CanRestartSelectedNow);
            Assert.Contains(rail.BorderColorUpdates, u => string.Equals(u.SandboxId, ReviewSandboxId, StringComparison.OrdinalIgnoreCase));

            // Clicking inline "Restart now" dispatches RestartSandbox IPC and clears the banner.
            await sb.RestartSelectedNowCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Contains(backend.SentRequests, r => r.Command == IpcCommands.RestartSandbox);
            Assert.False(sb.HasPendingRestartNotice);
        }
        finally
        {
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task V134WizardDynamicProfilesModalsStateLocksSettingsCustomNetworkAndScreenshots()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        // 1. Dynamic hardware profile math across representative host specifications (CPU/RAM only; GPU is opt-in).
        var (light8, bal8, perf8) = NewSandboxWizardViewModel.ComputeDynamicProfiles(hostCores: 8, hostRamGb: 16);
        Assert.Equal(new WizardHardwareSpec(2, 2), light8);
        Assert.Equal(new WizardHardwareSpec(4, 4), bal8);
        Assert.Equal(new WizardHardwareSpec(6, 8), perf8);

        var (light16, bal16, perf16) = NewSandboxWizardViewModel.ComputeDynamicProfiles(hostCores: 16, hostRamGb: 32);
        Assert.Equal(new WizardHardwareSpec(4, 4), light16);
        Assert.Equal(new WizardHardwareSpec(8, 8), bal16);
        Assert.Equal(new WizardHardwareSpec(12, 16), perf16);

        var (light32, bal32, perf32) = NewSandboxWizardViewModel.ComputeDynamicProfiles(hostCores: 32, hostRamGb: 64);
        Assert.Equal(new WizardHardwareSpec(4, 4), light32);
        Assert.Equal(new WizardHardwareSpec(8, 8), bal32);
        Assert.Equal(new WizardHardwareSpec(16, 16), perf32);

        // 2. Seed state with custom defaults so Home initial default sync is verified end-to-end.
        DateTimeOffset now = DateTimeOffset.UtcNow;
        SandvisorStateDocument baseSeed = CreateSeedState("zh-CN");
        var customNetDefault = new NetworkProfileConfig(
            Mode: NetworkIsolationMode.StandardNat,
            WhitelistRules: [new NetworkWhitelistRule("wl-def", "Default LAN", "10.0.0.0/24", "ANY", "443")]);

        var standaloneDraft = new SoftwareTemplateRecord(
            Id: "tpl-reopen-test",
            Name: "办公软件模板",
            Description: "Standalone template under edit",
            BaseImageId: baseSeed.BaseImages[0].Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-reopen-test.vhdx",
            InstalledSoftware: [],
            IsSealedReadOnly: false,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        SandvisorStateDocument state = baseSeed with
        {
            Templates = [baseSeed.Templates[0], baseSeed.Templates[1], standaloneDraft],
            Settings = baseSeed.Settings with
            {
                DefaultLifecycleMode = LifecycleMode.Persistent,
                DefaultNetworkMode = NetworkIsolationMode.StandardNat,
                DefaultCustomNetworkProfile = customNetDefault,
                DefaultTemplateId = DevTemplateId,
            },
        };

        var runningReviewNoSave = CreateSeedRunning()[0] with { CanSaveState = false };
        var runningTriage = CreateSeedRunning()[1];
        var runningTransientEphemeral = new RunningSandboxInfo(
            SandboxId: "eph-temp-99",
            ComputeSystemId: "vm-eph-99",
            Name: "sample.exe",
            LifecycleMode: LifecycleMode.Ephemeral,
            State: SandboxInstanceState.Running,
            ActiveWindowCount: 1,
            ActiveProcessCount: 1,
            LocalRdpTunnelPort: 54099,
            BorderAccentHex: "#0066CC",
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: null,
            StartedAtUtc: now,
            NetworkMode: NetworkIsolationMode.InternetOnly,
            TemplateId: DevTemplateId,
            CanSaveState: false);
        var runningStandaloneMaint = new RunningSandboxInfo(
            SandboxId: $"maint-{standaloneDraft.Id}",
            ComputeSystemId: "vm-maint-standalone",
            Name: $"{standaloneDraft.Name} (Editor)",
            LifecycleMode: LifecycleMode.Persistent,
            State: SandboxInstanceState.Maintenance,
            ActiveWindowCount: 1,
            ActiveProcessCount: 1,
            LocalRdpTunnelPort: 54088,
            BorderAccentHex: "#FF9F0A",
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: null,
            StartedAtUtc: now,
            UseFullDesktopRdp: true,
            MaintenanceTemplateId: standaloneDraft.Id);

        bool failNextSettingsUpdate = false;
        var backend = new RecordingBackendClient(
            state,
            [runningReviewNoSave, runningTriage, runningTransientEphemeral, runningStandaloneMaint])
        {
            CustomHandler = (request, _) =>
            {
                if (request.Command == IpcCommands.UpdateSettings && failNextSettingsUpdate)
                {
                    failNextSettingsUpdate = false;
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        request.RequestId,
                        Success: false,
                        ErrorMessage: "Simulated settings rejection"));
                }

                return Task.FromResult<IpcResponse?>(null);
            },
        };
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        int restoreWindowRequests = 0;
        viewModel.RequestRestoreWindow += () => restoreWindowRequests++;

        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 3. Home honors Settings defaults on initial refresh.
            Assert.Equal(LifecycleMode.Persistent, viewModel.SelectedLifecycleMode);
            Assert.Equal(NetworkIsolationMode.StandardNat, viewModel.SelectedNetworkMode);
            Assert.Equal(DevTemplateId, viewModel.SelectedTemplateId);
            Assert.Equal(Loc.Instance.HomeCustomNetSummaryNat, viewModel.HomeCustomNetworkButtonLabel);

            // Live Home overrides sync to Settings and persist, so subsequent refresh preserves them.
            viewModel.SetLifecycleEphemeralCommand.Execute(null);
            viewModel.SetNetworkOfflineCommand.Execute(null);
            await viewModel.WaitForPendingHomePreferencesSaveAsync();
            await viewModel.RefreshStateAsync();
            Assert.Equal(LifecycleMode.Ephemeral, viewModel.SelectedLifecycleMode);
            Assert.Equal(NetworkIsolationMode.AirGapped, viewModel.SelectedNetworkMode);
            Assert.Equal(LifecycleMode.Ephemeral, viewModel.Settings.DefaultLifecycleMode);
            Assert.Equal(NetworkIsolationMode.AirGapped, viewModel.Settings.DefaultNetworkMode);

            // 4. Template Edit Re-attach: CanEdit == true while IsMaintenanceOpen == true when DependentSandboxCount == 0.
            TemplateItemViewModel maintRow = Assert.Single(viewModel.Library.Templates, t => t.Id == standaloneDraft.Id);
            Assert.True(maintRow.IsMaintenanceOpen);
            Assert.Equal(0, maintRow.DependentSandboxCount);
            Assert.True(maintRow.CanEdit);
            Assert.Equal(Loc.Instance.LibraryTemplateReopenEditorTooltip, maintRow.EditTooltip);

            // 5. Temporary ephemeral sandbox is counted on Templates (both dependent & running) and preserves TemplateId.
            TemplateItemViewModel devRow = Assert.Single(viewModel.Library.Templates, t => t.Id == DevTemplateId);
            Assert.Equal(2, devRow.DependentSandboxCount); // devSandbox + runningTransientEphemeral
            Assert.Equal(1, devRow.RunningSandboxCount);
            Assert.False(devRow.CanEdit);
            Assert.False(devRow.CanDelete);

            SandboxListItemViewModel transientItem = Assert.Single(
                viewModel.Sandboxes.Sandboxes,
                s => string.Equals(s.Id, runningTransientEphemeral.SandboxId, StringComparison.OrdinalIgnoreCase));
            Assert.Equal(DevTemplateId, transientItem.Profile.TemplateId);

            // 6. SyncLiveBuildProgress sets IsBuilding while active, and resets cleanly when completed/null.
            viewModel.Library.SyncLiveBuildProgress(new BuildProgressInfo(
                OperationId: "op-live",
                Stage: "Applying image",
                PercentComplete: 42,
                IsCompleted: false,
                StageKey: "BuildStep.ApplyImage",
                StageArgs: ["Windows 11 Pro", "42"]));
            Assert.True(viewModel.Library.IsBuilding);
            Assert.False(viewModel.Library.CanInspectIso);
            Assert.True(viewModel.Library.HasBuildSteps);

            viewModel.Library.SyncLiveBuildProgress(new BuildProgressInfo(
                OperationId: "op-live",
                Stage: "Done",
                PercentComplete: 100,
                IsCompleted: true));
            Assert.False(viewModel.Library.IsBuilding);
            Assert.True(viewModel.Library.CanInspectIso);
            Assert.Equal(string.Empty, viewModel.Library.BuildProgressStage);
            Assert.Empty(viewModel.Library.BuildSteps);

            // 7. Sandboxes guards: CanSaveState == false blocks Hibernate; running blocks Snapshot/Compact.
            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectSandboxById(ReviewSandboxId);
            PumpUi(window);
            Assert.True(viewModel.Sandboxes.IsSelectedSandboxRunning);
            Assert.False(viewModel.Sandboxes.CanHibernateSelected);
            Assert.Equal(Loc.Instance.SandboxesHibernateUnavailableTooltip, viewModel.Sandboxes.HibernateTooltip);
            Assert.False(viewModel.Sandboxes.CanSnapshotSelected);
            Assert.False(viewModel.Sandboxes.CanCompactSelected);

            // Stopped persistent sandbox allows Snapshot & Compact.
            viewModel.Sandboxes.SelectSandboxById(DevSandboxId);
            PumpUi(window);
            Assert.False(viewModel.Sandboxes.IsSelectedSandboxRunning);
            Assert.True(viewModel.Sandboxes.CanSnapshotSelected);
            Assert.True(viewModel.Sandboxes.CanCompactSelected);

            // Ephemeral sandbox RequiresRestart shows quiet inline notice and MUST NOT offer "Restart now" or pop a modal.
            backend.ReturnRequiresRestartOnUpsert = true;
            viewModel.Sandboxes.SelectSandboxById(TriageSandboxId);
            viewModel.Sandboxes.EditRedirectAudioOutput = !viewModel.Sandboxes.EditRedirectAudioOutput;
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.False(viewModel.HasActiveDialog);
            Assert.True(viewModel.Sandboxes.HasPendingRestartNotice);
            Assert.False(viewModel.Sandboxes.CanRestartSelectedNow);
            backend.ReturnRequiresRestartOnUpsert = false;
            PumpUi(window);

            // Capture Sandboxes Folders & Devices tab showing rounded CheckBoxes.
            viewModel.Sandboxes.SelectSandboxById(ReviewSandboxId);
            viewModel.Sandboxes.SelectTabFoldersCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "v134-sandboxes-checkboxes.png");

            // 8. Wizard Step 3 screenshot: 3 dynamic cards + key-value summary list.
            viewModel.NavigateHomeCommand.Execute(null);
            viewModel.OpenNewSandboxWizardCommand.Execute(null);
            viewModel.NewSandboxWizard.Name = "安全分析沙盒";
            viewModel.NewSandboxWizard.NextStepCommand.Execute(null);
            viewModel.NewSandboxWizard.NextStepCommand.Execute(null);
            Assert.True(viewModel.NewSandboxWizard.IsStep3);
            Assert.True(viewModel.NewSandboxWizard.IsBalancedProfile);
            viewModel.NewSandboxWizard.SelectPerformanceProfileCommand.Execute(null);
            Assert.True(viewModel.NewSandboxWizard.IsPerformanceProfile);
            Assert.Equal("安全分析沙盒", viewModel.NewSandboxWizard.SummaryName);
            Assert.Contains(
                viewModel.NewSandboxWizard.PerformanceSpec.ProcessorCount.ToString(System.Globalization.CultureInfo.InvariantCulture),
                viewModel.NewSandboxWizard.SummaryResources,
                StringComparison.Ordinal);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "v134-wizard-step3.png");
            viewModel.NewSandboxWizard.CancelCommand.Execute(null);
            PumpUi(window);

            // 9. Create Template modal dialog overlay + screenshot.
            viewModel.NavigateTemplatesCommand.Execute(null);
            viewModel.Library.ToggleCreateTemplatePanelCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Library.IsCreateTemplateOpen);
            Border? createTplBackdrop = window.FindControl<Border>("CreateTemplateBackdrop");
            Assert.NotNull(createTplBackdrop);
            Assert.True(createTplBackdrop.IsVisible);
            CaptureIfRequested(window, screenshotDir, "v134-create-tpl-modal.png");
            viewModel.Library.CloseCreateTemplatePanelCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.Library.IsCreateTemplateOpen);

            // 10. Import ISO modal dialog overlay + inspect editions + screenshot + closes when build starts.
            viewModel.NavigateBaseImagesCommand.Execute(null);
            viewModel.Library.ToggleImportIsoPanelCommand.Execute(null);
            viewModel.Library.IsoPath = @"D:\ISOs\Win11_25H2_x64.iso";
            await viewModel.Library.InspectIsoCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.True(viewModel.Library.IsImportIsoOpen);
            Assert.True(viewModel.Library.HasEditions);
            Border? importIsoBackdrop = window.FindControl<Border>("ImportIsoBackdrop");
            Assert.NotNull(importIsoBackdrop);
            Assert.True(importIsoBackdrop.IsVisible);
            CaptureIfRequested(window, screenshotDir, "v134-import-iso-modal.png");

            IsoEditionItemViewModel proEdition = viewModel.Library.IsoEditions.First(e => e.IsSupportedForRail);
            await viewModel.Library.BuildEditionCommand.ExecuteAsync(proEdition);
            PumpUi(window);
            Assert.False(viewModel.Library.IsImportIsoOpen);

            // 11. Settings Custom Network dialog + auto-save + failure revert.
            viewModel.NavigateSettingsCommand.Execute(null);
            await viewModel.Settings.SetDefaultNetworkCustomCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.True(viewModel.IsCustomNetworkDialogOpen);
            Assert.Contains(
                viewModel.CustomNetworkDialog.NetworkEditor.WhitelistRules,
                r => string.Equals(r.RemoteAddressPrefix, "10.0.0.0/24", StringComparison.Ordinal));

            viewModel.CustomNetworkDialog.NetworkEditor.SelectModeCommand.Execute("Transparent");
            viewModel.CustomNetworkDialog.ApplyCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            Assert.False(viewModel.IsCustomNetworkDialogOpen);
            Assert.Equal(NetworkIsolationMode.Transparent, viewModel.Settings.DefaultNetworkMode);
            Assert.Equal(NetworkIsolationMode.Transparent, viewModel.Settings.DefaultCustomNetworkProfile?.Mode);
            SandvisorGlobalSettings persistedNet = backend.SentRequests.Last(r => r.Command == IpcCommands.UpdateSettings).Settings!;
            Assert.Equal(NetworkIsolationMode.Transparent, persistedNet.DefaultNetworkMode);
            Assert.Equal(NetworkIsolationMode.Transparent, persistedNet.DefaultCustomNetworkProfile?.Mode);

            // Failure during auto-save MUST revert Settings (and synced Home) properties cleanly back to last persisted state.
            Assert.Equal(LifecycleMode.Ephemeral, viewModel.Settings.DefaultLifecycleMode);
            failNextSettingsUpdate = true;
            viewModel.Settings.SetDefaultLifecyclePersistentCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.Equal(LifecycleMode.Ephemeral, viewModel.Settings.DefaultLifecycleMode);
            Assert.Equal(LifecycleMode.Ephemeral, viewModel.SelectedLifecycleMode);
            Assert.True(viewModel.HasActiveDialog);
            Assert.True(restoreWindowRequests > 0);
            viewModel.ActiveDialog!.ExecutePrimaryCommand.Execute(null);
            PumpUi(window);

            // 12. Tray restore keeps Normal WindowState and saved dimensions.
            window.HideToTrayOnClose = true;
            window.Width = 1160;
            window.Height = 700;
            PumpUi(window);
            window.Close(); // Hides to tray instead of closing.
            Assert.False(window.IsVisible);
            window.RestoreFromTray();
            PumpUi(window);
            Assert.True(window.IsVisible);
            Assert.Equal(WindowState.Normal, window.WindowState);
            Assert.Equal(1160, window.Width);
            Assert.Equal(700, window.Height);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task V136RealtimeSandboxesActivityDrawerDiagnosticsToastsSidebarTargetAndSupportedIsoOnly()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        DateTimeOffset now = DateTimeOffset.UtcNow;
        SandvisorStateDocument seed = CreateSeedState("zh-CN");
        var slowSaveGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        bool gateNextSandboxSave = false;

        var backend = new RecordingBackendClient(seed, CreateSeedRunning())
        {
            CustomHandler = async (request, ct) =>
            {
                if (request.Command == IpcCommands.SaveSandbox && gateNextSandboxSave)
                {
                    gateNextSandboxSave = false;
                    await slowSaveGate.Task.WaitAsync(ct);
                }

                return null;
            },
        };

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 1. Adaptive top-bar status trigger: icon-only when idle ready; offline pill when disconnected; busy pill when active.
            Button? topBarIconBtn = window.FindControl<Button>("TopBarStatusIconButton");
            Button? topBarBusyBtn = window.FindControl<Button>("TopBarStatusBusyButton");
            Button? topBarOfflineBtn = window.FindControl<Button>("TopBarStatusOfflineButton");
            Assert.NotNull(topBarIconBtn);
            Assert.NotNull(topBarBusyBtn);
            Assert.NotNull(topBarOfflineBtn);

            Assert.False(viewModel.HasSidebarJumpTarget);
            Assert.True(viewModel.HasNoSidebarJumpTarget);
            Assert.True(topBarIconBtn.IsVisible);
            Assert.False(topBarBusyBtn.IsVisible);
            Assert.False(topBarOfflineBtn.IsVisible);

            // Offline -> expands offline pill while HasSidebarJumpTarget remains false.
            backend.IsServiceConnected = false;
            PumpUi(window);
            Assert.False(viewModel.HasSidebarJumpTarget);
            Assert.False(topBarIconBtn.IsVisible);
            Assert.True(topBarOfflineBtn.IsVisible);
            backend.IsServiceConnected = true;
            PumpUi(window);

            // Active operation -> expands busy pill with clickable jump target inside popover.
            viewModel.Sandboxes.SetSandboxBusy(ReviewSandboxId, SandboxBusyAction.Starting);
            PumpUi(window);
            Assert.True(viewModel.HasSidebarJumpTarget);
            Assert.True(topBarBusyBtn.IsVisible);
            Assert.False(topBarIconBtn.IsVisible);
            viewModel.Sandboxes.SetSandboxBusy(ReviewSandboxId, SandboxBusyAction.None);
            PumpUi(window);
            Assert.False(viewModel.HasSidebarJumpTarget);
            Assert.True(topBarIconBtn.IsVisible);

            // 2. Toast default position = bottom-right + live 4-corner updates + persistence.
            Assert.Equal("bottom-right", viewModel.Settings.SelectedToastPosition);
            Assert.Equal(HorizontalAlignment.Right, viewModel.ToastHorizontalAlignment);
            Assert.Equal(VerticalAlignment.Bottom, viewModel.ToastVerticalAlignment);
            Assert.Equal(new Thickness(0, 0, 20, 20), viewModel.ToastMargin);

            viewModel.Settings.SelectedToastPositionOption = viewModel.Settings.ToastPositionOptions.Single(o => o.Value == "top-left");
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.Equal(HorizontalAlignment.Left, viewModel.ToastHorizontalAlignment);
            Assert.Equal(VerticalAlignment.Top, viewModel.ToastVerticalAlignment);
            Assert.Equal(new Thickness(20, 58, 0, 0), viewModel.ToastMargin);
            Assert.Equal("top-left", backend.SentRequests.Last(r => r.Command == IpcCommands.UpdateSettings).Settings?.ToastPosition);

            viewModel.Settings.SelectedToastPositionOption = viewModel.Settings.ToastPositionOptions.Single(o => o.Value == "bottom-left");
            PumpUi(window);
            Assert.Equal(HorizontalAlignment.Left, viewModel.ToastHorizontalAlignment);
            Assert.Equal(VerticalAlignment.Bottom, viewModel.ToastVerticalAlignment);

            viewModel.Settings.SelectedToastPositionOption = viewModel.Settings.ToastPositionOptions.Single(o => o.Value == "top-right");
            PumpUi(window);
            Assert.Equal(HorizontalAlignment.Right, viewModel.ToastHorizontalAlignment);
            Assert.Equal(VerticalAlignment.Top, viewModel.ToastVerticalAlignment);

            viewModel.Settings.SelectedToastPositionOption = viewModel.Settings.ToastPositionOptions.Single(o => o.Value == "bottom-right");
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            // 3. Real-time Sandboxes: ZERO Save / Apply Network buttons, immediate + debounced auto-save, dim+spinner overlay, inline restart banner, template confirmation guard.
            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectSandboxById(ReviewSandboxId);
            PumpUi(window);

            SandboxesView sandboxesView = FindSingleDescendant<SandboxesView>(window);
            Assert.DoesNotContain(
                sandboxesView.GetVisualDescendants().OfType<Button>(),
                b => string.Equals(b.Content as string, Loc.Instance.SandboxesSaveChanges, StringComparison.Ordinal));
            Assert.DoesNotContain(
                sandboxesView.GetVisualDescendants().OfType<Button>(),
                b => string.Equals(b.Content as string, Loc.Instance.NetworkApplyPolicy, StringComparison.Ordinal));

            // Running sandbox disables template selector with clear tooltip.
            Assert.False(viewModel.Sandboxes.CanEditSelectedTemplate);
            Assert.Equal(Loc.Instance.SandboxesTemplateStopFirstTooltip, viewModel.Sandboxes.TemplateSelectorTooltip);

            // Slow async save displays dim + spinner overlay, then clears cleanly and shows inline restart banner.
            backend.ReturnRequiresRestartOnUpsert = true;
            gateNextSandboxSave = true;
            int saveCountBefore = backend.SentRequests.Count(r => r.Command == IpcCommands.SaveSandbox);
            viewModel.Sandboxes.EditPinnedOnHome = !viewModel.Sandboxes.EditPinnedOnHome;
            PumpUi(window);
            Assert.True(viewModel.Sandboxes.IsApplyingSettings);
            Assert.False(string.IsNullOrWhiteSpace(viewModel.Sandboxes.ApplyingSettingsText));

            slowSaveGate.SetResult(true);
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);

            Assert.False(viewModel.Sandboxes.IsApplyingSettings);
            Assert.Equal(saveCountBefore + 1, backend.SentRequests.Count(r => r.Command == IpcCommands.SaveSandbox));
            Assert.True(viewModel.Sandboxes.HasPendingRestartNotice);
            Assert.True(viewModel.Sandboxes.CanRestartSelectedNow);
            Assert.False(viewModel.HasActiveDialog);
            CaptureIfRequested(window, screenshotDir, "v136-sandboxes-realtime.png");
            backend.ReturnRequiresRestartOnUpsert = false;

            // Debounced slider auto-save on stopped persistent sandbox with 0 snapshots (DevSandboxId).
            viewModel.Sandboxes.SelectSandboxById(DevSandboxId);
            PumpUi(window);
            Assert.False(viewModel.Sandboxes.HasPendingRestartNotice);
            Assert.True(viewModel.Sandboxes.CanEditSelectedTemplate);

            viewModel.Sandboxes.AutoSaveDebounceDelayMs = 40;
            int sliderSavesBefore = backend.SentRequests.Count(r => r.Command == IpcCommands.SaveSandbox);
            viewModel.Sandboxes.EditProcessorCount = 6;
            viewModel.Sandboxes.EditMemoryLimitMb = 6144;
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);
            IpcRequest sliderSave = backend.SentRequests.Last(r => r.Command == IpcCommands.SaveSandbox);
            Assert.True(backend.SentRequests.Count(r => r.Command == IpcCommands.SaveSandbox) > sliderSavesBefore);
            Assert.Equal(6, sliderSave.Profile?.Resources.ProcessorCount);
            Assert.Equal(6144, sliderSave.Profile?.Resources.MemoryLimitMb);

            // Destructive Template Switch Confirmation Guard: Cancel reverts, Confirm sends SaveSandbox.
            TemplateOptionItem originalTpl = viewModel.Sandboxes.EditSelectedTemplate!;
            TemplateOptionItem otherTpl = viewModel.Sandboxes.TemplateOptions.First(t => !string.Equals(t.TemplateId, originalTpl.TemplateId, StringComparison.OrdinalIgnoreCase));
            int tplSavesBefore = backend.SentRequests.Count(r => r.Command == IpcCommands.SaveSandbox);

            viewModel.Sandboxes.EditSelectedTemplate = otherTpl;
            PumpUi(window);
            Assert.True(viewModel.HasActiveDialog);
            Assert.Equal(Loc.Instance.DialogSwitchTemplateTitle, viewModel.ActiveDialog!.Title);

            // Cancel reverts cleanly without IPC.
            viewModel.ActiveDialog.ExecuteCancelCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.HasActiveDialog);
            Assert.Equal(originalTpl.TemplateId, viewModel.Sandboxes.EditSelectedTemplate?.TemplateId);
            Assert.Equal(tplSavesBefore, backend.SentRequests.Count(r => r.Command == IpcCommands.SaveSandbox));

            // Confirm applies template switch.
            viewModel.Sandboxes.EditSelectedTemplate = otherTpl;
            PumpUi(window);
            Assert.True(viewModel.HasActiveDialog);
            await viewModel.ActiveDialog!.ExecutePrimaryCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.False(viewModel.HasActiveDialog);
            Assert.Equal(otherTpl.TemplateId, backend.SentRequests.Last(r => r.Command == IpcCommands.SaveSandbox).Profile?.TemplateId);

            // 4. Activity right-side 1/3 detail drawer + DiagnosticTrace + Escape close + screenshot.
            viewModel.Notifications.Clear();
            viewModel.NavigateActivityCommand.Execute(null);
            await viewModel.Activity.RefreshFromServiceAsync();
            PumpUi(window);

            ActivityTimelineItemViewModel traceEntry = viewModel.Activity.VisibleEntries.First(e => e.HasDiagnosticTrace);
            viewModel.Activity.SelectEntryCommand.Execute(traceEntry);
            PumpUi(window);

            Assert.True(viewModel.Activity.HasSelectedEntry);
            Assert.Same(traceEntry, viewModel.Activity.SelectedEntry);
            Assert.True(traceEntry.IsSelected);
            Assert.Contains("ComputeSystemId: standby-test", viewModel.Activity.FormatSelectedDetailForClipboard(), StringComparison.Ordinal);

            ActivityView activityView = FindSingleDescendant<ActivityView>(window);
            Border? drawer = activityView.FindControl<Border>("ActivityDetailDrawer");
            Assert.NotNull(drawer);
            Assert.True(drawer.IsVisible);
            CaptureIfRequested(window, screenshotDir, "v136-activity-drawer.png");

            // CopySelectedDetailCommand triggers toast.
            await viewModel.Activity.CopySelectedDetailCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.Contains(viewModel.Notifications, n => string.Equals(n.Body, Loc.Instance.ActivityDetailCopiedToast, StringComparison.Ordinal));

            // Escape closes detail drawer.
            window.KeyPressQwerty(PhysicalKey.Escape, RawInputModifiers.None);
            PumpUi(window);
            Assert.False(viewModel.Activity.HasSelectedEntry);
            Assert.False(drawer.IsVisible);

            // 5. Settings bottom sections: LogLevel, ExportDiagnostics, About version, Animations toggle + screenshot.
            viewModel.Notifications.Clear();
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.Settings.IsLogLevelStandard);
            Assert.True(viewModel.Settings.EnableAnimations);
            Assert.True(viewModel.EnableAnimations);
            Assert.DoesNotContain("NoAnimations", window.Classes);
            Assert.StartsWith("v", viewModel.Settings.AppVersionDisplay, StringComparison.Ordinal);

            viewModel.Settings.SetLogLevelDebugCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            Assert.True(viewModel.Settings.IsLogLevelDebug);
            Assert.Equal("debug", backend.SentRequests.Last(r => r.Command == IpcCommands.UpdateSettings).Settings?.LogLevel);

            await viewModel.Settings.ExportDiagnosticsCommand.ExecuteAsync(null);
            PumpUi(window);
            IpcRequest exportReq = Assert.Single(backend.SentRequests, r => r.Command == IpcCommands.ExportDiagnostics);
            Assert.NotNull(exportReq.Path);
            Assert.EndsWith(".zip", exportReq.Path, StringComparison.OrdinalIgnoreCase);

            viewModel.Settings.EnableAnimations = false;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.False(viewModel.EnableAnimations);
            Assert.Contains("NoAnimations", window.Classes);
            Assert.False(backend.SentRequests.Last(r => r.Command == IpcCommands.UpdateSettings).Settings?.EnableAnimations);

            viewModel.Settings.EnableAnimations = true;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.DoesNotContain("NoAnimations", window.Classes);

            // Scroll Settings to bottom to capture clean Logging & Diagnostics + About.
            viewModel.Notifications.Clear();
            ScrollViewer? settingsScroll = FindSingleDescendant<SettingsView>(window).FindControl<ScrollViewer>("SettingsScrollViewer");
            Assert.NotNull(settingsScroll);
            settingsScroll.Offset = new Vector(0, 1200);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "v136-settings-bottom.png");

            // 6. Base Images build card has NO redundant "%" TextBlock, and Home-only ISO shows error dialog.
            viewModel.NavigateBaseImagesCommand.Execute(null);
            viewModel.Library.SyncLiveBuildProgress(new BuildProgressInfo(
                OperationId: "op-no-pct",
                Stage: "Finalizing base image",
                PercentComplete: 72,
                IsCompleted: false,
                StageKey: "BuildStep.SealBaseImage",
                CompletedSteps:
                [
                    new BuildStepProgress("BuildStep.MountIsoDone", "Verified Windows 11 ISO"),
                ]));
            PumpUi(window);
            BaseImagesView baseImagesView = FindSingleDescendant<BaseImagesView>(window);
            Assert.DoesNotContain(
                baseImagesView.GetVisualDescendants().OfType<TextBlock>(),
                tb => tb.IsEffectivelyVisible && string.Equals(tb.Text?.Trim(), "72%", StringComparison.Ordinal));
            viewModel.Library.SyncLiveBuildProgress(null);

            backend.CustomIsoEditions =
            [
                new IsoEditionInfo(1, "Windows 11 Home", 15L * 1024 * 1024 * 1024, IsSupportedForRail: false),
            ];
            viewModel.Library.IsoPath = @"D:\ISOs\Win11_HomeOnly.iso";
            await viewModel.Library.InspectIsoCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.Empty(viewModel.Library.IsoEditions);
            Assert.True(viewModel.HasActiveDialog);
            Assert.Equal(Loc.Instance.LibraryIsoNoSupportedEditions, viewModel.ActiveDialog!.Message);
            viewModel.ActiveDialog.ExecutePrimaryCommand.Execute(null);
            PumpUi(window);

            // 7. Onboarding Home-only ISO stays on Step 1a, and Step 2 build card has NO redundant percentage text.
            viewModel.IsOnboardingActive = true;
            viewModel.Onboarding.CurrentStep = OnboardingStep.SelectIso;
            await viewModel.Onboarding.InspectIsoAsync(@"D:\ISOs\Win11_HomeOnly.iso");
            PumpUi(window);
            Assert.Equal(OnboardingStep.SelectIso, viewModel.Onboarding.CurrentStep);
            Assert.Empty(viewModel.Onboarding.IsoEditions);
            Assert.True(viewModel.HasActiveDialog);
            Assert.Equal(Loc.Instance.LibraryIsoNoSupportedEditions, viewModel.ActiveDialog!.Message);
            viewModel.ActiveDialog.ExecutePrimaryCommand.Execute(null);
            PumpUi(window);

            viewModel.Onboarding.ImageName = "Windows 11 Pro";
            viewModel.Onboarding.CurrentStep = OnboardingStep.Building;
            viewModel.Onboarding.ApplyBuildProgress(new BuildProgressInfo(
                OperationId: "op-ob-nopct",
                Stage: SandvisorLocalizer.Get("BuildStep.SealBaseImage"),
                PercentComplete: 78,
                IsCompleted: false,
                StageKey: "BuildStep.SealBaseImage",
                CompletedSteps:
                [
                    new BuildStepProgress("BuildStep.MountIsoDone", SandvisorLocalizer.Get("BuildStep.MountIsoDone")),
                    new BuildStepProgress("BuildStep.ApplyImageDone", SandvisorLocalizer.Format("BuildStep.ApplyImageDone", "Windows 11 Pro"), ["Windows 11 Pro"]),
                    new BuildStepProgress("BuildStep.ConfigureBootDone", SandvisorLocalizer.Get("BuildStep.ConfigureBootDone")),
                ]));
            PumpUi(window);

            OnboardingView onboardingView = FindSingleDescendant<OnboardingView>(window);
            Assert.DoesNotContain(
                onboardingView.GetVisualDescendants().OfType<TextBlock>(),
                tb => tb.IsEffectivelyVisible && string.Equals(tb.Text?.Trim(), "78%", StringComparison.Ordinal));
            CaptureIfRequested(window, screenshotDir, "v136-onboarding-no-pct.png");
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }

        // 8. Missing base image exposes sidebar jump target to Base Images.
        SandvisorStateDocument noImageState = seed with
        {
            BaseImages = [],
            Templates = [],
            Sandboxes = [],
            Settings = seed.Settings with { OnboardingCompleted = true },
        };
        var noImageBackend = new RecordingBackendClient(noImageState);
        using var noImageRail = new RecordingRailSessionController();
        using var noImageVm = new MainViewModel(noImageBackend, noImageRail);
        await noImageVm.RefreshStateAsync();
        Assert.True(noImageVm.HasSidebarJumpTarget);
        Assert.False(noImageVm.HasNoSidebarJumpTarget);
        noImageVm.JumpToActiveSidebarOperationCommand.Execute(null);
        Assert.Equal(NavigationSection.BaseImages, noImageVm.CurrentSection);
    }

    [AvaloniaFact]
    public async Task NetworkIconsHomeAndSandboxesListMatchAllFiveModes()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        (string SandboxId, string Name, NetworkIsolationMode Mode, IconKind ExpectedIcon, string ExpectedEnTooltip, string ExpectedZhTooltip)[] expectedModes =
        [
            ("sbx-net-airgapped", "Offline Lab", NetworkIsolationMode.AirGapped, IconKind.Ban, "Offline", "断网"),
            ("sbx-net-internet", "Internet Lab", NetworkIsolationMode.InternetOnly, IconKind.Globe, "Internet Only", "仅外网"),
            ("sbx-net-nat", "Custom NAT Lab", NetworkIsolationMode.StandardNat, IconKind.Sliders, "Custom NAT", "自定义 NAT"),
            ("sbx-net-bridge", "LAN Bridge Lab", NetworkIsolationMode.Transparent, IconKind.Network, "Local Network Bridge", "局域网桥接"),
            ("sbx-net-vpn", "VPN Tunnel Lab", NetworkIsolationMode.VpnTunnel, IconKind.Lock, "VPN Tunnel", "VPN 隧道"),
        ];

        DateTimeOffset now = DateTimeOffset.UtcNow;
        SandvisorStateDocument baseSeed = CreateSeedState(SandvisorLocalizer.EnglishLanguageCode);
        List<SandboxProfile> fiveModeSandboxes = [];
        foreach ((string sandboxId, string name, NetworkIsolationMode mode, _, _, _) in expectedModes)
        {
            fiveModeSandboxes.Add(new SandboxProfile(
                Id: sandboxId,
                Name: name,
                TemplateId: CleanTemplateId,
                LifecycleMode: LifecycleMode.Persistent,
                ActiveVhdxPath: $@"C:\ProgramData\Sandvisor\sandboxes\{sandboxId}\active.vhdx",
                SavedStateFilePath: null,
                Resources: new ResourceQuotaSettings(ProcessorCount: 4, MemoryLimitMb: 4096),
                Gpu: new GpuSettings(GpuMode.Default),
                Network: new NetworkProfileConfig(mode),
                Redirection: new DeviceRedirectionSettings(),
                SharedFolders: [],
                Snapshots: [],
                BorderAccentHex: "#0066CC",
                PinnedOnHome: true,
                CreatedAtUtc: now,
                LastUsedAtUtc: now));
        }

        SandvisorStateDocument seedState = baseSeed with { Sandboxes = fiveModeSandboxes };
        var backend = new RecordingBackendClient(seedState);
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            static void AssertRenderedIconsAndTooltips(
                MainWindow hostWindow,
                MainViewModel vm,
                (string SandboxId, string Name, NetworkIsolationMode Mode, IconKind ExpectedIcon, string ExpectedEnTooltip, string ExpectedZhTooltip)[] modes,
                bool expectChinese)
            {
                vm.NavigateHomeCommand.Execute(null);
                PumpUi(hostWindow);

                HomeView homeView = FindSingleDescendant<HomeView>(hostWindow);
                List<Border> homeRows = homeView
                    .GetVisualDescendants()
                    .OfType<Border>()
                    .Where(b => b.IsEffectivelyVisible && b.Classes.Contains("SandboxRow"))
                    .ToList();
                Assert.Equal(modes.Length, homeRows.Count);

                foreach ((string sandboxId, _, _, IconKind expectedIcon, string expectedEnTooltip, string expectedZhTooltip) in modes)
                {
                    string expectedTooltip = expectChinese ? expectedZhTooltip : expectedEnTooltip;
                    HomeSandboxRowViewModel homeVm = Assert.Single(vm.HomeSandboxes, r => r.SandboxId == sandboxId);
                    Assert.Equal(expectedIcon, homeVm.NetworkIcon);
                    Assert.Equal(expectedTooltip, homeVm.NetworkTooltip);

                    Border row = Assert.Single(homeRows, r => ReferenceEquals(r.DataContext, homeVm));
                    Border iconHost = Assert.Single(
                        row.GetVisualDescendants().OfType<Border>(),
                        b => b.IsEffectivelyVisible
                            && string.Equals(ToolTip.GetTip(b) as string, expectedTooltip, StringComparison.Ordinal));
                    SvgIcon renderedIcon = Assert.Single(
                        iconHost.GetVisualDescendants().OfType<SvgIcon>(),
                        icon => icon.IsEffectivelyVisible);
                    Assert.Equal(expectedIcon, renderedIcon.Kind);
                }

                vm.NavigateSandboxesCommand.Execute(null);
                PumpUi(hostWindow);

                SandboxesView sandboxesView = FindSingleDescendant<SandboxesView>(hostWindow);
                Border? sandboxListRail = sandboxesView.FindControl<Border>("SandboxListRail");
                Assert.NotNull(sandboxListRail);

                List<Button> listButtons = sandboxListRail
                    .GetVisualDescendants()
                    .OfType<Button>()
                    .Where(b => b.IsEffectivelyVisible && b.Classes.Contains("SbListItem"))
                    .ToList();
                Assert.Equal(modes.Length, listButtons.Count);

                foreach ((string sandboxId, _, _, IconKind expectedIcon, string expectedEnTooltip, string expectedZhTooltip) in modes)
                {
                    string expectedTooltip = expectChinese ? expectedZhTooltip : expectedEnTooltip;
                    SandboxListItemViewModel listVm = Assert.Single(vm.Sandboxes.Sandboxes, s => s.Id == sandboxId);
                    Assert.Equal(expectedIcon, listVm.NetworkIcon);
                    Assert.Equal(expectedTooltip, listVm.NetworkTooltip);

                    Button rowBtn = Assert.Single(listButtons, b => ReferenceEquals(b.DataContext, listVm));
                    Border iconHost = Assert.Single(
                        rowBtn.GetVisualDescendants().OfType<Border>(),
                        b => b.IsEffectivelyVisible
                            && string.Equals(ToolTip.GetTip(b) as string, expectedTooltip, StringComparison.Ordinal));
                    SvgIcon renderedIcon = Assert.Single(
                        iconHost.GetVisualDescendants().OfType<SvgIcon>(),
                        icon => icon.IsEffectivelyVisible);
                    Assert.Equal(expectedIcon, renderedIcon.Kind);
                }
            }

            AssertRenderedIconsAndTooltips(window, viewModel, expectedModes, expectChinese: false);

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);
            AssertRenderedIconsAndTooltips(window, viewModel, expectedModes, expectChinese: true);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task VpnTunnelNetworkUiSandboxesTabAndCustomNetworkDialogWorkEndToEnd()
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
        var offlineMeta = new HostVpnAdapterInfo(
            Id: "{22222222-2222-2222-2222-222222222222}",
            Name: "Meta",
            Description: "Clash Meta TUN",
            IsUp: false,
            IsLikelyVpn: true,
            HasDefaultRoute: false);

        var backend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.EnglishLanguageCode))
        {
            HostVpnAdapters = [onlineWg0, offlineMeta],
        };
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 1. SandboxesView Network tab (`SandboxNetworkEditor`): unified 5-mode order & per-mode sub-options.
            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectSandboxById(ReviewSandboxId);
            viewModel.Sandboxes.SelectTabNetworkCommand.Execute(null);
            await viewModel.Sandboxes.RefreshHostAdaptersAsync(TestContext.Current.CancellationToken);
            await viewModel.Sandboxes.RefreshHostVpnAdaptersAsync(TestContext.Current.CancellationToken);
            PumpUi(window);

            Assert.Contains(backend.SentRequests, r => r.Command == IpcCommands.EnumerateHostVpnAdapters);

            SandboxesView sandboxesView = FindSingleDescendant<SandboxesView>(window);
            NetworkConfigEditor? sandboxNetworkEditor = sandboxesView.FindControl<NetworkConfigEditor>("SandboxNetworkEditor");
            Assert.NotNull(sandboxNetworkEditor);
            Assert.Equal(
                ["AirGapped", "InternetOnly", "VpnTunnel", "Transparent", "StandardNat"],
                GetVisibleNetworkModeOrder(sandboxNetworkEditor));

            ComboBox? vpnCombo = sandboxNetworkEditor.FindControl<ComboBox>("VpnAdapterComboBox");
            TextBlock? vpnStatusText = sandboxNetworkEditor.FindControl<TextBlock>("VpnAdapterStatusText");
            ComboBox? physicalCombo = sandboxNetworkEditor.FindControl<ComboBox>("PhysicalAdapterComboBox");
            Assert.NotNull(vpnCombo);
            Assert.NotNull(vpnStatusText);
            Assert.NotNull(physicalCombo);

            // Seed sandbox starts in InternetOnly: NAT rules, VPN picker, and physical adapter picker are all hidden.
            Assert.True(viewModel.Sandboxes.NetworkEditor.IsInternetOnlySelected);
            Assert.False(viewModel.Sandboxes.NetworkEditor.IsStandardNatSelected);
            Assert.False(vpnCombo.IsEffectivelyVisible);
            Assert.False(vpnStatusText.IsEffectivelyVisible);
            Assert.False(physicalCombo.IsEffectivelyVisible);
            AssertNatRuleSectionsVisibility(sandboxNetworkEditor, expectedVisible: false);

            // StandardNat reveals Whitelist Rules + Port Forwarding while keeping adapter pickers hidden.
            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("StandardNat");
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.True(viewModel.Sandboxes.NetworkEditor.IsStandardNatSelected);
            Assert.False(vpnCombo.IsEffectivelyVisible);
            Assert.False(physicalCombo.IsEffectivelyVisible);
            AssertNatRuleSectionsVisibility(sandboxNetworkEditor, expectedVisible: true);

            // Transparent reveals PhysicalAdapterComboBox while hiding VPN picker and NAT rules.
            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("Transparent");
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.True(viewModel.Sandboxes.NetworkEditor.IsTransparentSelected);
            Assert.True(physicalCombo.IsEffectivelyVisible);
            Assert.False(vpnCombo.IsEffectivelyVisible);
            AssertNatRuleSectionsVisibility(sandboxNetworkEditor, expectedVisible: false);

            // VpnTunnel reveals VpnAdapterComboBox + VpnAdapterStatusText while hiding physical picker and NAT rules.
            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("VpnTunnel");
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);

            Assert.True(viewModel.Sandboxes.NetworkEditor.IsVpnTunnelSelected);
            Assert.True(vpnCombo.IsEffectivelyVisible);
            Assert.True(vpnStatusText.IsEffectivelyVisible);
            Assert.False(physicalCombo.IsEffectivelyVisible);
            Assert.Equal(2, viewModel.Sandboxes.NetworkEditor.HostVpnAdapters.Count);
            AssertNatRuleSectionsVisibility(sandboxNetworkEditor, expectedVisible: false);

            StackPanel statusPanel = Assert.IsType<StackPanel>(vpnStatusText.Parent);
            Avalonia.Controls.Shapes.Ellipse statusDot = Assert.Single(
                statusPanel.Children.OfType<Avalonia.Controls.Shapes.Ellipse>());

            // Default selection picks online wg0 -> green status dot + EN connected IP status.
            Assert.Equal(onlineWg0.Id, viewModel.Sandboxes.NetworkEditor.SelectedVpnAdapter?.Id);
            Assert.True(viewModel.Sandboxes.NetworkEditor.IsSelectedVpnAdapterUp);
            Assert.False(viewModel.Sandboxes.NetworkEditor.IsSelectedVpnAdapterOffline);
            Assert.Contains("On", statusDot.Classes);
            Assert.DoesNotContain("Warn", statusDot.Classes);
            Assert.Equal("Connected — 10.66.0.2", vpnStatusText.Text);

            SandboxProfile savedVpnProfile = Assert.Single(backend.PersistedSandboxes, s => s.Id == ReviewSandboxId);
            Assert.Equal(NetworkIsolationMode.VpnTunnel, savedVpnProfile.Network.Mode);
            Assert.Equal(onlineWg0.Id, savedVpnProfile.Network.VpnAdapterId);
            Assert.Equal("wg0", savedVpnProfile.Network.VpnAdapterName);

            // Switch to offline Meta -> warning dot + EN disconnected status.
            VpnAdapterOptionItem metaOption = Assert.Single(viewModel.Sandboxes.NetworkEditor.HostVpnAdapters, a => a.Id == offlineMeta.Id);
            viewModel.Sandboxes.NetworkEditor.SelectedVpnAdapter = metaOption;
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);

            Assert.False(viewModel.Sandboxes.NetworkEditor.IsSelectedVpnAdapterUp);
            Assert.True(viewModel.Sandboxes.NetworkEditor.IsSelectedVpnAdapterOffline);
            Assert.DoesNotContain("On", statusDot.Classes);
            Assert.Contains("Warn", statusDot.Classes);
            Assert.Equal("Disconnected — sandbox traffic blocked", vpnStatusText.Text);

            // Live switch to ZH updates offline & online VPN status text cleanly.
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);

            Assert.Equal("未连接 — 沙盒网络已自动阻断", vpnStatusText.Text);
            Assert.Contains("Warn", statusDot.Classes);

            VpnAdapterOptionItem wg0Option = Assert.Single(viewModel.Sandboxes.NetworkEditor.HostVpnAdapters, a => a.Id == onlineWg0.Id);
            viewModel.Sandboxes.NetworkEditor.SelectedVpnAdapter = wg0Option;
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);

            Assert.Equal("已连接 — 10.66.0.2", vpnStatusText.Text);
            Assert.Contains("On", statusDot.Classes);
            Assert.DoesNotContain("Warn", statusDot.Classes);

            // Switching back to InternetOnly hides NAT rules and adapter pickers cleanly.
            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("InternetOnly");
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.True(viewModel.Sandboxes.NetworkEditor.IsInternetOnlySelected);
            Assert.False(vpnCombo.IsEffectivelyVisible);
            Assert.False(physicalCombo.IsEffectivelyVisible);
            AssertNatRuleSectionsVisibility(sandboxNetworkEditor, expectedVisible: false);

            // 2. Home -> CustomNetworkDialog (`CustomDialogNetworkEditor`): defaults to VpnTunnel, 3-mode order, VPN & multi-rule Custom NAT.
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);
            Assert.Equal("Custom", viewModel.HomeCustomNetworkButtonLabel);
            Assert.Null(viewModel.HomeCustomNetworkButtonTooltip);

            await viewModel.SetNetworkCustomCommand.ExecuteAsync(null);
            PumpUi(window);

            Border? customNetBackdrop = window.FindControl<Border>("CustomNetworkBackdrop");
            Assert.NotNull(customNetBackdrop);
            NetworkConfigEditor customDialogEditor = FindSingleDescendant<NetworkConfigEditor>(customNetBackdrop);
            Assert.Equal("CustomDialogNetworkEditor", customDialogEditor.Name);
            Assert.True(viewModel.IsCustomNetworkDialogOpen);
            Assert.True(customNetBackdrop.IsEffectivelyVisible);

            Button? dialogOfflineCard = customDialogEditor.FindControl<Button>("NetworkModeOfflineCard");
            Button? dialogInternetCard = customDialogEditor.FindControl<Button>("NetworkModeInternetCard");
            ComboBox? dialogVpnCombo = customDialogEditor.FindControl<ComboBox>("VpnAdapterComboBox");
            TextBlock? dialogVpnStatusText = customDialogEditor.FindControl<TextBlock>("VpnAdapterStatusText");
            ComboBox? dialogPhysicalCombo = customDialogEditor.FindControl<ComboBox>("PhysicalAdapterComboBox");
            Assert.NotNull(dialogOfflineCard);
            Assert.NotNull(dialogInternetCard);
            Assert.NotNull(dialogVpnCombo);
            Assert.NotNull(dialogVpnStatusText);
            Assert.NotNull(dialogPhysicalCombo);

            // With no prior custom profile, CustomNetworkDialog defaults to VpnTunnel and exposes 3 custom modes in exact order.
            Assert.False(dialogOfflineCard.IsEffectivelyVisible);
            Assert.False(dialogInternetCard.IsEffectivelyVisible);
            Assert.Equal(
                ["VpnTunnel", "Transparent", "StandardNat"],
                GetVisibleNetworkModeOrder(customDialogEditor));
            Assert.True(viewModel.CustomNetworkDialog.NetworkEditor.IsVpnTunnelSelected);
            Assert.True(dialogVpnCombo.IsEffectivelyVisible);
            Assert.True(dialogVpnStatusText.IsEffectivelyVisible);
            Assert.False(dialogPhysicalCombo.IsEffectivelyVisible);
            AssertNatRuleSectionsVisibility(customDialogEditor, expectedVisible: false);
            Assert.Equal(2, viewModel.CustomNetworkDialog.NetworkEditor.HostVpnAdapters.Count);

            VpnAdapterOptionItem dialogWg0 = Assert.Single(viewModel.CustomNetworkDialog.NetworkEditor.HostVpnAdapters, a => a.Id == onlineWg0.Id);
            viewModel.CustomNetworkDialog.NetworkEditor.SelectedVpnAdapter = dialogWg0;
            PumpUi(window);
            Assert.True(viewModel.CustomNetworkDialog.NetworkEditor.IsSelectedVpnAdapterUp);
            Assert.Equal("Connected — 10.66.0.2", viewModel.CustomNetworkDialog.NetworkEditor.SelectedVpnAdapterStatusText);

            viewModel.CustomNetworkDialog.ApplyCommand.Execute(null);
            await viewModel.WaitForPendingHomePreferencesSaveAsync();
            PumpUi(window);

            Assert.False(viewModel.IsCustomNetworkDialogOpen);
            Assert.False(customNetBackdrop.IsEffectivelyVisible);
            Assert.Equal(NetworkIsolationMode.VpnTunnel, viewModel.SelectedNetworkMode);
            Assert.True(viewModel.IsNetworkCustom);
            Assert.Equal(Loc.Instance.HomeCustomNetShortVpn, viewModel.HomeCustomNetworkButtonLabel);
            Assert.Equal("VPN", viewModel.HomeCustomNetworkButtonLabel);
            Assert.NotNull(viewModel.HomeCustomNetworkButtonTooltip);
            Assert.Contains("VPN Tunnel", viewModel.HomeCustomNetworkButtonTooltip, StringComparison.Ordinal);
            Assert.Contains("wg0", viewModel.HomeCustomNetworkButtonTooltip, StringComparison.Ordinal);

            HomeView homeView = FindSingleDescendant<HomeView>(window);
            Button homeCustomNetButton = Assert.Single(
                homeView.GetVisualDescendants().OfType<Button>(),
                static b => b.IsEffectivelyVisible
                    && string.Equals(b.Content as string, "VPN", StringComparison.Ordinal));
            Assert.Equal(viewModel.HomeCustomNetworkButtonTooltip, ToolTip.GetTip(homeCustomNetButton) as string);

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);
            Assert.Equal(Loc.Instance.HomeCustomNetShortVpn, viewModel.HomeCustomNetworkButtonLabel);
            Assert.Equal("VPN", viewModel.HomeCustomNetworkButtonLabel);
            Assert.NotNull(viewModel.HomeCustomNetworkButtonTooltip);
            Assert.Contains("VPN 隧道", viewModel.HomeCustomNetworkButtonTooltip, StringComparison.Ordinal);
            Assert.Contains("wg0", viewModel.HomeCustomNetworkButtonTooltip, StringComparison.Ordinal);

            // Re-open CustomNetworkDialog -> verify Bridge short label & tooltip, then multi-rule Whitelist + Port Forwarding under Custom NAT.
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            await viewModel.SetNetworkCustomCommand.ExecuteAsync(null);
            PumpUi(window);

            customDialogEditor = FindSingleDescendant<NetworkConfigEditor>(customNetBackdrop);
            dialogVpnCombo = customDialogEditor.FindControl<ComboBox>("VpnAdapterComboBox")!;
            dialogPhysicalCombo = customDialogEditor.FindControl<ComboBox>("PhysicalAdapterComboBox")!;

            NetworkConfigEditorViewModel dialogEditorVm = viewModel.CustomNetworkDialog.NetworkEditor;
            dialogEditorVm.SelectModeCommand.Execute("Transparent");
            PumpUi(window);
            Assert.True(dialogPhysicalCombo.IsEffectivelyVisible);
            Assert.False(dialogVpnCombo.IsEffectivelyVisible);
            AssertNatRuleSectionsVisibility(customDialogEditor, expectedVisible: false);

            viewModel.CustomNetworkDialog.ApplyCommand.Execute(null);
            await viewModel.WaitForPendingHomePreferencesSaveAsync();
            PumpUi(window);
            Assert.Equal(NetworkIsolationMode.Transparent, viewModel.SelectedNetworkMode);
            Assert.Equal(Loc.Instance.HomeCustomNetSummaryBridge, viewModel.HomeCustomNetworkButtonLabel);
            Assert.Equal("Bridge", viewModel.HomeCustomNetworkButtonLabel);
            Assert.NotNull(viewModel.HomeCustomNetworkButtonTooltip);
            Assert.Contains("Local Network Bridge", viewModel.HomeCustomNetworkButtonTooltip, StringComparison.Ordinal);

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);
            Assert.Equal("桥接", viewModel.HomeCustomNetworkButtonLabel);
            Assert.NotNull(viewModel.HomeCustomNetworkButtonTooltip);
            Assert.Contains("局域网桥接", viewModel.HomeCustomNetworkButtonTooltip, StringComparison.Ordinal);

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            await viewModel.SetNetworkCustomCommand.ExecuteAsync(null);
            PumpUi(window);

            customDialogEditor = FindSingleDescendant<NetworkConfigEditor>(customNetBackdrop);
            dialogVpnCombo = customDialogEditor.FindControl<ComboBox>("VpnAdapterComboBox")!;
            dialogPhysicalCombo = customDialogEditor.FindControl<ComboBox>("PhysicalAdapterComboBox")!;

            dialogEditorVm.SelectModeCommand.Execute("StandardNat");
            PumpUi(window);
            Assert.False(dialogPhysicalCombo.IsEffectivelyVisible);
            Assert.False(dialogVpnCombo.IsEffectivelyVisible);
            AssertNatRuleSectionsVisibility(customDialogEditor, expectedVisible: true);

            dialogEditorVm.NewRuleDescription = "Corp API";
            dialogEditorVm.NewRuleRemotePrefix = "10.10.0.0/16";
            dialogEditorVm.SelectedNewRuleProtocol = dialogEditorVm.ProtocolOptions.Single(p => p.Value == "TCP");
            dialogEditorVm.NewRuleRemotePorts = "443";
            dialogEditorVm.AddWhitelistRuleCommand.Execute(null);

            dialogEditorVm.NewRuleDescription = "Internal DNS";
            dialogEditorVm.NewRuleRemotePrefix = "10.10.0.53/32";
            dialogEditorVm.SelectedNewRuleProtocol = dialogEditorVm.ProtocolOptions.Single(p => p.Value == "UDP");
            dialogEditorVm.NewRuleRemotePorts = "53";
            dialogEditorVm.AddWhitelistRuleCommand.Execute(null);

            dialogEditorVm.NewPortProtocol = "TCP";
            dialogEditorVm.NewInternalPortText = "8080";
            dialogEditorVm.NewExternalPortText = "18080";
            dialogEditorVm.AddPortMappingCommand.Execute(null);

            dialogEditorVm.NewPortProtocol = "UDP";
            dialogEditorVm.NewInternalPortText = "5353";
            dialogEditorVm.NewExternalPortText = "15353";
            dialogEditorVm.AddPortMappingCommand.Execute(null);

            viewModel.CustomNetworkDialog.ApplyCommand.Execute(null);
            await viewModel.WaitForPendingHomePreferencesSaveAsync();
            PumpUi(window);

            Assert.False(viewModel.IsCustomNetworkDialogOpen);
            Assert.Equal(NetworkIsolationMode.StandardNat, viewModel.SelectedNetworkMode);
            Assert.Equal(Loc.Instance.HomeCustomNetSummaryNat, viewModel.HomeCustomNetworkButtonLabel);
            Assert.Equal("NAT", viewModel.HomeCustomNetworkButtonLabel);
            Assert.Equal(Loc.Instance.NetworkModeStandardNatTitle, viewModel.HomeCustomNetworkButtonTooltip);

            // Re-opening restores the full multi-rule Custom NAT profile cleanly.
            await viewModel.SetNetworkCustomCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.Equal(NetworkIsolationMode.StandardNat, dialogEditorVm.SelectedMode);
            Assert.Equal(2, dialogEditorVm.WhitelistRules.Count);
            Assert.Contains(dialogEditorVm.WhitelistRules, r => r.Description == "Corp API" && r.RemoteAddressPrefix == "10.10.0.0/16" && r.RemotePorts == "443");
            Assert.Contains(dialogEditorVm.WhitelistRules, r => r.Description == "Internal DNS" && r.RemoteAddressPrefix == "10.10.0.53/32" && r.RemotePorts == "53");
            Assert.Equal(2, dialogEditorVm.PortMappings.Count);
            Assert.Contains(dialogEditorVm.PortMappings, m => m.Rule is { Protocol: "TCP", InternalPort: 8080, ExternalPort: 18080 });
            Assert.Contains(dialogEditorVm.PortMappings, m => m.Rule is { Protocol: "UDP", InternalPort: 5353, ExternalPort: 15353 });
            // Verify inline invalid-rule validation rejects wildcards (0.0.0.0/0) with localized error text,
            // and capture Light & Dark UI states when SANDVISOR_CAPTURE_SCREENSHOTS is set.
            dialogEditorVm.NewRuleDescription = "Wildcard Reject";
            dialogEditorVm.NewRuleRemotePrefix = "0.0.0.0/0";
            dialogEditorVm.SelectedNewRuleProtocol = dialogEditorVm.ProtocolOptions.Single(p => p.Value == "TCP");
            dialogEditorVm.NewRuleRemotePorts = "443";
            dialogEditorVm.AddWhitelistRuleCommand.Execute(null);
            PumpUi(window);
            Assert.True(dialogEditorVm.HasWhitelistValidationError);
            Assert.Equal(Loc.Instance.NetworkInvalidWhitelistRule, dialogEditorVm.WhitelistValidationError);
            Assert.Equal(2, dialogEditorVm.WhitelistRules.Count);

            string? netValidationCaptureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            CaptureIfRequested(window, netValidationCaptureDir, "network-config-editor-validation-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, netValidationCaptureDir, "network-config-editor-validation-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            PumpUi(window);

            // Editing input clears the inline validation error cleanly.
            dialogEditorVm.NewRuleRemotePrefix = "10.30.0.0/24";
            PumpUi(window);
            Assert.False(dialogEditorVm.HasWhitelistValidationError);

            viewModel.CustomNetworkDialog.CancelCommand.Execute(null);
            PumpUi(window);

            // Switching back to non-custom restores "Custom" / "自定义" and clears custom tooltip.
            viewModel.SetNetworkInternetOnlyCommand.Execute(null);
            await viewModel.WaitForPendingHomePreferencesSaveAsync();
            PumpUi(window);
            Assert.Equal("Custom", viewModel.HomeCustomNetworkButtonLabel);
            Assert.Null(viewModel.HomeCustomNetworkButtonTooltip);

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);
            Assert.Equal("自定义", viewModel.HomeCustomNetworkButtonLabel);
            Assert.Null(viewModel.HomeCustomNetworkButtonTooltip);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task UnifiedWizardNetworkEditorPersistsAllModesAndLaunchSurfacesVpnStartupWarningToast()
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
        var offlineMeta = new HostVpnAdapterInfo(
            Id: "{22222222-2222-2222-2222-222222222222}",
            Name: "Meta",
            Description: "Clash Meta TUN",
            IsUp: false,
            IsLikelyVpn: true,
            HasDefaultRoute: false);

        var backend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.EnglishLanguageCode))
        {
            HostVpnAdapters = [onlineWg0, offlineMeta],
        };
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // Wizard view is lazy-mounted ONLY once opened.
            Assert.Empty(window.GetVisualDescendants().OfType<NewSandboxWizardView>());

            // 1. Wizard Step 2 (`WizardNetworkEditor`): unified 5-mode order, sub-options visibility, and StandardNat persistence.
            viewModel.OpenNewSandboxWizardCommand.Execute(null);
            await viewModel.NewSandboxWizard.RefreshAdaptersAsync();
            PumpUi(window);

            NewSandboxWizardView wizardView = FindSingleDescendant<NewSandboxWizardView>(window);
            NetworkConfigEditor? wizardNetworkEditor = wizardView.FindControl<NetworkConfigEditor>("WizardNetworkEditor");
            Assert.NotNull(wizardNetworkEditor);

            ComboBox? wizardVpnCombo = wizardNetworkEditor.FindControl<ComboBox>("VpnAdapterComboBox");
            TextBlock? wizardVpnStatusText = wizardNetworkEditor.FindControl<TextBlock>("VpnAdapterStatusText");
            ComboBox? wizardPhysicalCombo = wizardNetworkEditor.FindControl<ComboBox>("PhysicalAdapterComboBox");
            Assert.NotNull(wizardVpnCombo);
            Assert.NotNull(wizardVpnStatusText);
            Assert.NotNull(wizardPhysicalCombo);

            viewModel.NewSandboxWizard.Name = "Wizard Custom NAT Lab";
            viewModel.NewSandboxWizard.NextStepCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.NewSandboxWizard.IsStep2);
            Assert.Equal(
                ["AirGapped", "InternetOnly", "VpnTunnel", "Transparent", "StandardNat"],
                GetVisibleNetworkModeOrder(wizardNetworkEditor));

            // Default InternetOnly hides NAT rules and adapter pickers.
            NetworkConfigEditorViewModel wizardNetVm = viewModel.NewSandboxWizard.NetworkEditor;
            Assert.True(wizardNetVm.IsInternetOnlySelected);
            Assert.False(wizardVpnCombo.IsEffectivelyVisible);
            Assert.False(wizardVpnStatusText.IsEffectivelyVisible);
            Assert.False(wizardPhysicalCombo.IsEffectivelyVisible);
            AssertNatRuleSectionsVisibility(wizardNetworkEditor, expectedVisible: false);

            // StandardNat reveals Whitelist Rules + Port Forwarding and persists both on submit.
            wizardNetVm.SelectModeCommand.Execute("StandardNat");
            PumpUi(window);
            Assert.True(wizardNetVm.IsStandardNatSelected);
            Assert.False(wizardVpnCombo.IsEffectivelyVisible);
            Assert.False(wizardPhysicalCombo.IsEffectivelyVisible);
            AssertNatRuleSectionsVisibility(wizardNetworkEditor, expectedVisible: true);

            wizardNetVm.NewRuleDescription = "Artifact Mirror";
            wizardNetVm.NewRuleRemotePrefix = "10.42.0.0/24";
            wizardNetVm.SelectedNewRuleProtocol = wizardNetVm.ProtocolOptions.Single(p => p.Value == "TCP");
            wizardNetVm.NewRuleRemotePorts = "443,8443";
            wizardNetVm.AddWhitelistRuleCommand.Execute(null);

            wizardNetVm.NewPortProtocol = "TCP";
            wizardNetVm.NewInternalPortText = "3000";
            wizardNetVm.NewExternalPortText = "13000";
            wizardNetVm.AddPortMappingCommand.Execute(null);

            viewModel.NewSandboxWizard.NextStepCommand.Execute(null);
            await viewModel.NewSandboxWizard.CreateOnlyCommand.ExecuteAsync(null);
            PumpUi(window);

            SandboxProfile savedNatProfile = Assert.Single(backend.PersistedSandboxes, s => s.Name == "Wizard Custom NAT Lab");
            Assert.Equal(NetworkIsolationMode.StandardNat, savedNatProfile.Network.Mode);
            NetworkWhitelistRule savedNatRule = Assert.Single(savedNatProfile.Network.WhitelistRules!);
            Assert.Equal("Artifact Mirror", savedNatRule.Description);
            Assert.Equal("10.42.0.0/24", savedNatRule.RemoteAddressPrefix);
            Assert.Equal("TCP", savedNatRule.Protocol);
            Assert.Equal("443,8443", savedNatRule.RemotePorts);
            PortMappingRule savedNatPort = Assert.Single(savedNatProfile.Network.PortMappings!);
            Assert.Equal(new PortMappingRule("TCP", 3000, 13000), savedNatPort);

            // 2. Wizard Step 2: Transparent reveals PhysicalAdapterComboBox and persists ExternalAdapterName.
            viewModel.OpenNewSandboxWizardCommand.Execute(null);
            await viewModel.NewSandboxWizard.RefreshAdaptersAsync();
            PumpUi(window);
            wizardView = FindSingleDescendant<NewSandboxWizardView>(window);
            wizardNetworkEditor = wizardView.FindControl<NetworkConfigEditor>("WizardNetworkEditor")!;
            wizardVpnCombo = wizardNetworkEditor.FindControl<ComboBox>("VpnAdapterComboBox")!;
            wizardVpnStatusText = wizardNetworkEditor.FindControl<TextBlock>("VpnAdapterStatusText")!;
            wizardPhysicalCombo = wizardNetworkEditor.FindControl<ComboBox>("PhysicalAdapterComboBox")!;

            viewModel.NewSandboxWizard.Name = "Wizard Bridge Lab";
            viewModel.NewSandboxWizard.NextStepCommand.Execute(null);
            wizardNetVm.SelectModeCommand.Execute("Transparent");
            PumpUi(window);

            Assert.True(wizardNetVm.IsTransparentSelected);
            Assert.True(wizardPhysicalCombo.IsEffectivelyVisible);
            Assert.False(wizardVpnCombo.IsEffectivelyVisible);
            AssertNatRuleSectionsVisibility(wizardNetworkEditor, expectedVisible: false);

            AdapterOptionItem ethernetOption = Assert.Single(
                wizardNetVm.HostAdapters,
                a => string.Equals(a.AdapterName, "Ethernet", StringComparison.Ordinal));
            wizardNetVm.SelectedPhysicalAdapter = ethernetOption;

            viewModel.NewSandboxWizard.NextStepCommand.Execute(null);
            await viewModel.NewSandboxWizard.CreateOnlyCommand.ExecuteAsync(null);
            PumpUi(window);

            SandboxProfile savedBridgeProfile = Assert.Single(backend.PersistedSandboxes, s => s.Name == "Wizard Bridge Lab");
            Assert.Equal(NetworkIsolationMode.Transparent, savedBridgeProfile.Network.Mode);
            Assert.Equal("Ethernet", savedBridgeProfile.Network.ExternalAdapterName);

            // 3. Wizard Step 2: VpnTunnel reveals VpnAdapterComboBox + VpnAdapterStatusText and persists VpnAdapterId/Name.
            viewModel.OpenNewSandboxWizardCommand.Execute(null);
            await viewModel.NewSandboxWizard.RefreshAdaptersAsync();
            PumpUi(window);
            wizardView = FindSingleDescendant<NewSandboxWizardView>(window);
            wizardNetworkEditor = wizardView.FindControl<NetworkConfigEditor>("WizardNetworkEditor")!;
            wizardVpnCombo = wizardNetworkEditor.FindControl<ComboBox>("VpnAdapterComboBox")!;
            wizardVpnStatusText = wizardNetworkEditor.FindControl<TextBlock>("VpnAdapterStatusText")!;
            wizardPhysicalCombo = wizardNetworkEditor.FindControl<ComboBox>("PhysicalAdapterComboBox")!;

            viewModel.NewSandboxWizard.Name = "Wizard VPN Lab";
            viewModel.NewSandboxWizard.NextStepCommand.Execute(null);
            wizardNetVm.SelectModeCommand.Execute("VpnTunnel");
            PumpUi(window);

            Assert.True(wizardNetVm.IsVpnTunnelSelected);
            Assert.True(wizardVpnCombo.IsEffectivelyVisible);
            Assert.True(wizardVpnStatusText.IsEffectivelyVisible);
            Assert.False(wizardPhysicalCombo.IsEffectivelyVisible);
            AssertNatRuleSectionsVisibility(wizardNetworkEditor, expectedVisible: false);
            Assert.Equal("Connected — 10.66.0.2", wizardVpnStatusText.Text);

            VpnAdapterOptionItem wizardWg0 = Assert.Single(wizardNetVm.HostVpnAdapters, a => a.Id == onlineWg0.Id);
            wizardNetVm.SelectedVpnAdapter = wizardWg0;

            viewModel.NewSandboxWizard.NextStepCommand.Execute(null);
            await viewModel.NewSandboxWizard.CreateOnlyCommand.ExecuteAsync(null);
            PumpUi(window);

            SandboxProfile savedVpnProfile = Assert.Single(backend.PersistedSandboxes, s => s.Name == "Wizard VPN Lab");
            Assert.Equal(NetworkIsolationMode.VpnTunnel, savedVpnProfile.Network.Mode);
            Assert.Equal(onlineWg0.Id, savedVpnProfile.Network.VpnAdapterId);
            Assert.Equal("wg0", savedVpnProfile.Network.VpnAdapterName);

            // 4. LaunchSandbox WarningMessage surfaces a Warning toast; null WarningMessage emits no warning toast.
            const string ExpectedVpnWarning = "VPN \"wg0\" is unavailable — sandbox network is blocked until it reconnects.";
            backend.LaunchWarningMessage = ExpectedVpnWarning;
            viewModel.Notifications.Clear();

            viewModel.Sandboxes.SelectSandboxById(savedVpnProfile.Id);
            await viewModel.Sandboxes.LaunchSelectedCommand.ExecuteAsync(null);
            PumpUi(window);

            NotificationToastItem warningToast = Assert.Single(
                viewModel.Notifications,
                t => t.Severity == ToastSeverity.Warning);
            Assert.True(warningToast.IsWarning);
            Assert.Equal(Loc.Instance.NetworkVpnWarningTitle, warningToast.Title);
            Assert.Equal(ExpectedVpnWarning, warningToast.Body);

            backend.LaunchWarningMessage = null;
            viewModel.Notifications.Clear();

            await viewModel.Sandboxes.LaunchSelectedCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.DoesNotContain(viewModel.Notifications, t => t.Severity == ToastSeverity.Warning);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task GpuAccelerationUiAdaptsToZeroOneTwoGpusAndWizardOptInDefaultOff()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        SandvisorStateDocument seed = CreateSeedState("en-US");
        List<RunningSandboxInfo> running =
        [
            new(
                SandboxId: ReviewSandboxId,
                ComputeSystemId: "vm-gpu-running",
                Name: "7-Zip Review Lab",
                LifecycleMode: LifecycleMode.Persistent,
                State: SandboxInstanceState.Running,
                ActiveWindowCount: 1,
                ActiveProcessCount: 1,
                LocalRdpTunnelPort: 55101,
                BorderAccentHex: "#0066CC",
                GuestUsername: "admin",
                ProtectedPasswordBase64: null,
                StartedAtUtc: DateTimeOffset.UtcNow,
                TemplateId: CleanTemplateId,
                CanSaveState: false,
                HasPlan9Device: false,
                HasGpuPv: true,
                HasPendingHardwareRestart: false),
        ];

        var backend = new RecordingBackendClient(seed, running)
        {
            HostGpus = [],
        };
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Sandboxes.AutoSaveDebounceDelayMs = 10;
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await window.InitializeAsync();
            PumpUi(window);

            // 1. 0-GPU host: toggles disabled cleanly across Home, Settings, Wizard, and Sandboxes (when GPU is OFF).
            Assert.False(viewModel.HasHostGpus);
            Assert.False(viewModel.CanToggleHomeGpu);
            Assert.False(viewModel.Settings.CanToggleDefaultGpu);
            Assert.False(viewModel.Sandboxes.HasHostGpus);

            // Running GPU-PV sandbox shows specific GPU Hibernate unavailable tooltip.
            viewModel.Sandboxes.SelectSandboxById(ReviewSandboxId);
            PumpUi(window);
            Assert.Equal(Loc.Instance.SandboxesHibernateUnavailableGpuTooltip, viewModel.Sandboxes.HibernateTooltip);

            // 0-GPU escape hatch: a previously GPU-ON sandbox can still be toggled OFF even on a 0-GPU host.
            Assert.True(viewModel.Sandboxes.EditGpuEnabled);
            Assert.True(viewModel.Sandboxes.CanToggleGpu);
            CaptureIfRequested(window, captureDir, "gpu-home-0gpu-light.png");

            // 2. 1-GPU host: single toggle + GPU name shown, no Graphics device dropdown.
            const string Gpu1Path = @"\\?\PCI#VEN_8086&DEV_E20C#{064092b3-625e-43bf-9eb5-dc845897dd59}\GPUPARAV";
            const string Gpu2Path = @"\\?\PCI#VEN_10DE&DEV_2704#{064092b3-625e-43bf-9eb5-dc845897dd59}\GPUPARAV";
            backend.HostGpus = [new HostGpuDeviceInfo("Intel(R) Arc(TM) B570 Graphics", Gpu1Path, null)];
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            Assert.True(viewModel.HasHostGpus);
            Assert.True(viewModel.Settings.CanToggleDefaultGpu);
            Assert.True(viewModel.Sandboxes.HasSingleHostGpu);
            Assert.False(viewModel.Sandboxes.HasMultipleHostGpus);
            Assert.True(viewModel.Sandboxes.ShowSingleHostGpuName);
            Assert.Equal("Intel(R) Arc(TM) B570 Graphics", viewModel.Sandboxes.SingleHostGpuName);
            Assert.False(viewModel.Sandboxes.ShowGpuDevicePicker);
            CaptureIfRequested(window, captureDir, "gpu-home-default-off-light.png");

            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectedDetailTab = SandboxDetailTab.Compute;
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "gpu-sandboxes-1gpu-light.png");

            // 3. 2-GPU host: single Graphics device dropdown shows Auto + 2 GPUs; polling does not reset list.
            backend.HostGpus =
            [
                new HostGpuDeviceInfo("Intel(R) Arc(TM) B570 Graphics", Gpu1Path, null),
                new HostGpuDeviceInfo("NVIDIA GeForce RTX 4080", Gpu2Path, null),
            ];
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            Assert.True(viewModel.Sandboxes.HasMultipleHostGpus);
            Assert.True(viewModel.Sandboxes.ShowGpuDevicePicker);
            Assert.Equal(3, viewModel.Sandboxes.GpuDeviceOptions.Count);
            Assert.True(viewModel.Sandboxes.GpuDeviceOptions[0].IsAuto);
            Assert.Equal("NVIDIA GeForce RTX 4080", viewModel.Sandboxes.GpuDeviceOptions[2].DisplayName);
            CaptureIfRequested(window, captureDir, "gpu-sandboxes-2gpu-light.png");

            // Capture Settings GPU row (single Default GPU toggle, Template GPU row removed).
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);
            ScrollViewer? settingsScroller = window.GetVisualDescendants()
                .OfType<ScrollViewer>()
                .FirstOrDefault(static sv => sv.IsEffectivelyVisible && sv.Extent.Height > sv.Viewport.Height);
            if (settingsScroller is not null)
            {
                settingsScroller.Offset = new Vector(0, settingsScroller.Extent.Height * 0.28);
                PumpUi(window);
            }

            CaptureIfRequested(window, captureDir, "gpu-settings-light.png");

            // 4. Wizard Step 3 defaults GPU OFF and lets user opt in explicitly.
            viewModel.OpenNewSandboxWizardCommand.Execute(null);
            viewModel.NewSandboxWizard.NextStepCommand.Execute(null);
            viewModel.NewSandboxWizard.NextStepCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.NewSandboxWizard.HasHostGpus);
            Assert.False(viewModel.NewSandboxWizard.EnableGpu);
            Assert.DoesNotContain("GPU", viewModel.NewSandboxWizard.SummaryResources, StringComparison.OrdinalIgnoreCase);
            CaptureIfRequested(window, captureDir, "gpu-wizard-step3-light.png");

            viewModel.NewSandboxWizard.EnableGpu = true;
            PumpUi(window);
            Assert.Contains("GPU", viewModel.NewSandboxWizard.SummaryResources, StringComparison.OrdinalIgnoreCase);
            CaptureIfRequested(window, captureDir, "gpu-wizard-step3-on-light.png");

            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "gpu-wizard-step3-dark.png");
            viewModel.NewSandboxWizard.CancelCommand.Execute(null);
            viewModel.NavigateSandboxesCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "gpu-sandboxes-2gpu-dark.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
        }
        finally
        {
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task InlineRenameSandboxesTemplatesAndBaseImagesHoverEditCommitSyncAndVisualCapture()
    {
        SandvisorStateDocument seedState = CreateSeedState("en-US");
        List<RunningSandboxInfo> seedRunning = CreateSeedRunning();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        const string tempSandboxId = "ephemeral-inline-01";
        seedRunning.Insert(
            0,
            new RunningSandboxInfo(
                SandboxId: tempSandboxId,
                ComputeSystemId: "vm-ephemeral-inline-01",
                Name: "installer.exe",
                LifecycleMode: LifecycleMode.Ephemeral,
                State: SandboxInstanceState.Running,
                ActiveWindowCount: 1,
                ActiveProcessCount: 2,
                LocalRdpTunnelPort: 54099,
                BorderAccentHex: "#0066CC",
                GuestUsername: SandvisorConstants.DefaultGuestUsername,
                ProtectedPasswordBase64: null,
                StartedAtUtc: now,
                TemplateId: CleanTemplateId,
                HasPlan9Device: true));

        var backend = new RecordingBackendClient(seedState, seedRunning);
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

            // =========================================================================
            // 1. SandboxesView Detail Header: Hover -> Instant Leave -> Edit -> Validate -> Commit
            // =========================================================================
            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectSandboxById(ReviewSandboxId);
            PumpUi(window);

            SandboxesView sandboxesView = FindSingleDescendant<SandboxesView>(window);
            InlineEditableTitle? sbTitle = sandboxesView.FindControl<InlineEditableTitle>("SelectedSandboxHeaderTitle");
            Assert.NotNull(sbTitle);
            Assert.True(sbTitle.IsEditable);
            Assert.False(sbTitle.IsEditing);

            Border? displayChrome = sbTitle.GetVisualDescendants().OfType<Border>().FirstOrDefault(b => b.Name == "PART_DisplayChrome");
            SvgIcon? editCue = sbTitle.GetVisualDescendants().OfType<SvgIcon>().FirstOrDefault(i => i.Name == "PART_EditCueIcon");
            Button? confirmBtn = sbTitle.GetVisualDescendants().OfType<Button>().FirstOrDefault(b => b.Name == "PART_ConfirmButton");
            Assert.NotNull(displayChrome);
            Assert.NotNull(editCue);
            Assert.NotNull(confirmBtn);

            // Variant B without cancel X button: strictly one Button inside InlineEditableTitle template.
            Assert.Single(sbTitle.GetVisualDescendants().OfType<Button>());
            Assert.False(editCue.IsVisible);

            // Hover enters display chrome -> frame + edit cue appear immediately.
            Point? chromeCenter = displayChrome.TranslatePoint(
                new Point(displayChrome.Bounds.Width / 2.0, displayChrome.Bounds.Height / 2.0),
                window);
            Assert.NotNull(chromeCenter);
            window.MouseMove(chromeCenter.Value);
            PumpUi(window);
            Assert.True(editCue.IsVisible);
            Assert.Contains(":display-hover", sbTitle.Classes);

            CaptureIfRequested(window, captureDir, "inline-rename-sandbox-hover-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "inline-rename-sandbox-hover-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            PumpUi(window);

            // Pointer moves away -> frame + cue vanish immediately.
            window.MouseMove(new Point(4, 4));
            PumpUi(window);
            Assert.False(editCue.IsVisible);
            Assert.DoesNotContain(":display-hover", sbTitle.Classes);

            // Click enters edit mode; empty input sets :error without firing IPC; Escape cancels cleanly.
            Assert.True(sbTitle.BeginEdit());
            PumpUi(window);
            Assert.True(sbTitle.IsEditing);

            sbTitle.EditorText = "   ";
            bool emptyCommit = await sbTitle.CommitEditAsync();
            PumpUi(window);
            Assert.False(emptyCommit);
            Assert.True(sbTitle.IsEditing);
            Assert.Contains(":error", sbTitle.Classes);
            Assert.DoesNotContain(backend.SentRequests, r => r.Command == IpcCommands.RenameSandbox);

            sbTitle.CancelEdit();
            PumpUi(window);
            Assert.False(sbTitle.IsEditing);
            Assert.Equal("7-Zip Review Lab", sbTitle.Text);

            // Re-enter edit mode: verify SelectAll contrast (SelectionForegroundBrush == InkBrush),
            // status label hides while actions stay visible at 1160x700, and 4s polling does NOT clobber EditorText.
            Assert.True(sbTitle.BeginEdit());
            PumpUi(window);

            TextBox? sbEditor = sbTitle.GetVisualDescendants().OfType<TextBox>().FirstOrDefault(tb => tb.Name == "PART_Editor");
            Panel? sbStatusPanel = sandboxesView.FindControl<Panel>("SelectedSandboxHeaderStatusPanel");
            StackPanel? sbHeaderActions = sandboxesView.FindControl<StackPanel>("SelectedSandboxHeaderActions");
            Grid? sbHeaderGrid = sandboxesView.FindControl<Grid>("SelectedSandboxHeaderGrid");
            Assert.NotNull(sbEditor);
            Assert.NotNull(sbStatusPanel);
            Assert.NotNull(sbHeaderActions);
            Assert.NotNull(sbHeaderGrid);
            Assert.False(sbStatusPanel.IsVisible);
            Assert.True(sbHeaderActions.IsVisible);
            Assert.Equal(
                Assert.IsType<SolidColorBrush>(sbEditor.Foreground).Color,
                Assert.IsType<SolidColorBrush>(sbEditor.SelectionForegroundBrush).Color);
            CaptureIfRequested(window, captureDir, "inline-rename-sandbox-edit-selected-light.png");

            sbTitle.EditorText = "Finance Audit Sandbox";
            PumpUi(window);
            Assert.Contains(":dirty", sbTitle.Classes);

            CaptureIfRequested(window, captureDir, "inline-rename-sandbox-edit-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "inline-rename-sandbox-edit-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            PumpUi(window);

            await viewModel.RefreshStateAsync();
            PumpUi(window);
            Assert.True(sbTitle.IsEditing);
            Assert.Equal("Finance Audit Sandbox", sbTitle.EditorText);

            // Compact 820x560 edit-mode visual check (actions temporarily step aside, zero clipping on editor + confirm button).
            window.Width = 820;
            window.Height = 560;
            PumpUi(window);
            Assert.False(sbStatusPanel.IsVisible);
            Assert.False(sbHeaderActions.IsVisible);
            Border? sbInputChrome = sbTitle.GetVisualDescendants().OfType<Border>().FirstOrDefault(b => b.Name == "PART_InputChrome");
            Button? sbConfirmBtn = sbTitle.GetVisualDescendants().OfType<Button>().FirstOrDefault(b => b.Name == "PART_ConfirmButton");
            Assert.NotNull(sbInputChrome);
            Assert.NotNull(sbConfirmBtn);
            Assert.True(sbInputChrome.Bounds.Width >= 120.0, $"Expected unclipped compact edit box width >= 120, got {sbInputChrome.Bounds.Width:F1}");
            Point? confirmRight = sbConfirmBtn.TranslatePoint(new Point(sbConfirmBtn.Bounds.Width, 0), sbHeaderGrid);
            Assert.NotNull(confirmRight);
            Assert.True(
                confirmRight.Value.X <= sbHeaderGrid.Bounds.Width + 0.5,
                $"Confirm button clipped past compact header grid ({confirmRight.Value.X:F1} > {sbHeaderGrid.Bounds.Width:F1}).");
            CaptureIfRequested(window, captureDir, "inline-rename-compact-820-edit-light.png", minWidth: 820, minHeight: 560);
            window.Width = 1160;
            window.Height = 700;
            PumpUi(window);
            Assert.True(sbHeaderActions.IsVisible);

            // Commit persistent running sandbox rename -> propagates to Detail, Left Rail, Home, Inspector, and RAIL border!
            bool sbCommitted = await sbTitle.CommitEditAsync();
            PumpUi(window);
            Assert.True(sbCommitted);
            Assert.False(sbTitle.IsEditing);
            Assert.True(sbStatusPanel.IsVisible);
            Assert.True(sbHeaderActions.IsVisible);
            Assert.Equal("Finance Audit Sandbox", sbTitle.Text);
            Assert.Equal("Finance Audit Sandbox", viewModel.Sandboxes.SelectedSandboxItem!.Name);
            Assert.Contains(viewModel.HomeSandboxes, r => r.SandboxId == ReviewSandboxId && r.Name == "Finance Audit Sandbox");
            Assert.Contains(viewModel.ExistingSandboxes, r => r.Id == ReviewSandboxId && r.Name == "Finance Audit Sandbox");
            Assert.Contains(viewModel.Inspector.Sandboxes, r => r.SandboxId == ReviewSandboxId && r.Name == "Finance Audit Sandbox");
            Assert.Contains(rail.BorderColorUpdates, u => u.SandboxId == ReviewSandboxId && u.Label == "Finance Audit Sandbox");

            // =========================================================================
            // 2. Temporary Running Ephemeral Sandbox Rename
            // =========================================================================
            viewModel.Sandboxes.SelectSandboxById(tempSandboxId);
            PumpUi(window);
            Assert.True(viewModel.Sandboxes.IsSelectedSandboxTemporary);
            Assert.True(viewModel.Sandboxes.CanRenameSelected);
            Assert.True(sbTitle.IsEditable);

            Assert.True(sbTitle.BeginEdit());
            sbTitle.EditorText = "Installer Quick Check";
            bool tempCommitted = await sbTitle.CommitEditAsync();
            PumpUi(window);
            Assert.True(tempCommitted);
            Assert.Equal("Installer Quick Check", viewModel.Sandboxes.SelectedSandboxItem!.Name);
            Assert.Contains(viewModel.HomeSandboxes, r => r.SandboxId == tempSandboxId && r.Name == "Installer Quick Check");
            Assert.Contains(rail.BorderColorUpdates, u => u.SandboxId == tempSandboxId && u.Label == "Installer Quick Check");

            // =========================================================================
            // 3. Software Template Inline Rename (even while sealed & used by sandboxes)
            // =========================================================================
            viewModel.NavigateTemplatesCommand.Execute(null);
            PumpUi(window);

            TemplatesView templatesView = FindSingleDescendant<TemplatesView>(window);
            List<InlineEditableTitle> templateTitles = [.. templatesView.GetVisualDescendants().OfType<InlineEditableTitle>()];
            Assert.Equal(2, templateTitles.Count);
            InlineEditableTitle cleanTplTitle = templateTitles[0];
            Assert.True(cleanTplTitle.IsEditable);

            Border? tplDisplay = cleanTplTitle.GetVisualDescendants().OfType<Border>().FirstOrDefault(b => b.Name == "PART_DisplayChrome");
            Assert.NotNull(tplDisplay);
            Point? tplCenter = tplDisplay.TranslatePoint(
                new Point(tplDisplay.Bounds.Width / 2.0, tplDisplay.Bounds.Height / 2.0),
                window);
            Assert.NotNull(tplCenter);
            viewModel.Notifications.Clear();
            window.MouseMove(tplCenter.Value);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "inline-rename-template-hover-light.png");

            Assert.True(cleanTplTitle.BeginEdit());
            cleanTplTitle.EditorText = "Clean Office Base";
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "inline-rename-template-edit-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "inline-rename-template-edit-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            PumpUi(window);

            bool tplCommitted = await cleanTplTitle.CommitEditAsync();
            PumpUi(window);
            Assert.True(tplCommitted);
            Assert.Equal("Clean Office Base", cleanTplTitle.Text);
            Assert.Contains(viewModel.TemplateOptions, o => o.TemplateId == CleanTemplateId && o.DisplayName == "Clean Office Base");
            Assert.Contains(viewModel.Settings.TemplateOptions, o => o.TemplateId == CleanTemplateId && o.DisplayName == "Clean Office Base");
            Assert.Contains(viewModel.Sandboxes.TemplateOptions, o => o.TemplateId == CleanTemplateId && o.DisplayName == "Clean Office Base");

            // ReconcileInPlace updates Name + software count/tooltip in place and converges cleanly.
            TemplateOptionItem existingOpt = Assert.Single(viewModel.TemplateOptions, o => o.TemplateId == CleanTemplateId);
            List<TemplateOptionItem> updatedDesired =
            [
                .. viewModel.TemplateOptions.Select(o => o.TemplateId == CleanTemplateId
                    ? new TemplateOptionItem(o.TemplateId, "Clean Office Base", installedSoftwareCount: 3, softwareSummaryTooltip: "VS Code, Git, 7-Zip")
                    : new TemplateOptionItem(o.TemplateId, o.Name, o.InstalledSoftwareCount, o.SoftwareSummaryTooltip)),
            ];
            Assert.True(TemplateOptionItem.ReconcileInPlace(viewModel.TemplateOptions, updatedDesired));
            Assert.Same(existingOpt, Assert.Single(viewModel.TemplateOptions, o => o.TemplateId == CleanTemplateId));
            Assert.Equal(3, existingOpt.InstalledSoftwareCount);
            Assert.Equal("VS Code, Git, 7-Zip", existingOpt.TooltipText);
            Assert.False(TemplateOptionItem.ReconcileInPlace(viewModel.TemplateOptions, updatedDesired));

            // Busy template disables inline rename cleanly.
            TemplateItemViewModel cleanTplVm = Assert.Single(viewModel.Library.Templates, t => t.Id == CleanTemplateId);
            cleanTplVm.BusyAction = TemplateBusyAction.Cloning;
            PumpUi(window);
            Assert.False(cleanTplTitle.IsEditable);
            Assert.False(cleanTplTitle.BeginEdit());
            cleanTplVm.BusyAction = TemplateBusyAction.None;
            PumpUi(window);

            // =========================================================================
            // 4. Base OS Image Inline Rename -> Live Propagation to Templates Subtitles
            // =========================================================================
            viewModel.NavigateBaseImagesCommand.Execute(null);
            PumpUi(window);

            BaseImagesView baseImagesView = FindSingleDescendant<BaseImagesView>(window);
            InlineEditableTitle imgTitle = Assert.Single(baseImagesView.GetVisualDescendants().OfType<InlineEditableTitle>());
            Assert.True(imgTitle.IsEditable);

            viewModel.Notifications.Clear();
            Assert.True(imgTitle.BeginEdit());
            imgTitle.EditorText = "Windows 11 24H2 Corporate";
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "inline-rename-baseimage-edit-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "inline-rename-baseimage-edit-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            PumpUi(window);

            bool imgCommitted = await imgTitle.CommitEditAsync();
            PumpUi(window);
            Assert.True(imgCommitted);
            Assert.Equal("Windows 11 24H2 Corporate", imgTitle.Text);
            Assert.Equal("Windows 11 24H2 Corporate", cleanTplVm.BaseImageName);
            Assert.Equal("Windows 11 24H2 Corporate", cleanTplVm.SubtitleText);
            Assert.Contains(viewModel.Library.CompatibleBaseImages, b => b.Id == "base-win11" && b.Name == "Windows 11 24H2 Corporate");

            // =========================================================================
            // 5. Race & Lifecycle Regressions: Stale 4s Poll + Auto-Save, Entity Switch Mid-Save,
            //    Faulted CommitTask, and Dispose During In-Flight Rename
            // =========================================================================
            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectSandboxById(ReviewSandboxId);
            PumpUi(window);

            // 5a. Stale 4s poll while debounced auto-save is pending must NOT revert a committed rename.
            SandvisorStateDocument staleSnapshotBeforeRename = backend.CurrentState;
            viewModel.Sandboxes.AutoSaveDebounceDelayMs = 60;
            viewModel.Sandboxes.EditProcessorCount = 6;
            bool secondRename = await viewModel.Sandboxes.RenameSelectedSandboxAsync("Audit Final");
            Assert.True(secondRename);
            viewModel.Sandboxes.UpdateFromState(staleSnapshotBeforeRename, backend.RunningSandboxes, []);
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            IpcRequest lastSaveSandbox = backend.SentRequests.Last(r => r.Command == IpcCommands.SaveSandbox);
            Assert.NotNull(lastSaveSandbox.Profile);
            Assert.Equal("Audit Final", lastSaveSandbox.Profile.Name);

            // 5b. InlineEditableTitle: EntityKey change mid-save immediately resets edit/saving state,
            //     late completion does not clobber the new entity, and faulted CommitTask reverts cleanly.
            var midSaveTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var standaloneTitle = new InlineEditableTitle
            {
                EntityKey = "sbx-a",
                Text = "Alpha",
                IsEditable = true,
            };
            standaloneTitle.RenameRequested += (_, args) => args.CommitTask = midSaveTcs.Task;
            window.Content = standaloneTitle;
            PumpUi(window);

            Assert.True(standaloneTitle.BeginEdit());
            standaloneTitle.EditorText = "Alpha Renamed";
            Task<bool> inFlightCommit = standaloneTitle.CommitEditAsync();
            PumpUi(window);
            Assert.True(standaloneTitle.IsSaving);
            Assert.True(standaloneTitle.IsEditing);

            standaloneTitle.EntityKey = "sbx-b";
            standaloneTitle.Text = "Beta";
            PumpUi(window);
            Assert.False(standaloneTitle.IsSaving);
            Assert.False(standaloneTitle.IsEditing);

            Assert.True(standaloneTitle.BeginEdit());
            standaloneTitle.EditorText = "Beta Draft";
            midSaveTcs.SetResult(true);
            Assert.True(await inFlightCommit);
            PumpUi(window);
            Assert.True(standaloneTitle.IsEditing);
            Assert.Equal("Beta Draft", standaloneTitle.EditorText);

            var faultTitle = new InlineEditableTitle
            {
                EntityKey = "sbx-fault",
                Text = "Stable Name",
                IsEditable = true,
            };
            faultTitle.RenameRequested += (_, args) =>
                args.CommitTask = Task.FromException<bool>(new InvalidOperationException("Simulated pipe disconnect"));
            window.Content = faultTitle;
            PumpUi(window);
            Assert.True(faultTitle.BeginEdit());
            faultTitle.EditorText = "Will Fail";
            Assert.False(await faultTitle.CommitEditAsync());
            PumpUi(window);
            Assert.False(faultTitle.IsEditing);
            Assert.False(faultTitle.IsSaving);
            Assert.Equal("Stable Name", faultTitle.Text);

            // 5c. Disposing SandboxesViewModel while RenameSelectedSandboxAsync is in flight must not throw ObjectDisposedException.
            var disposeGate = new TaskCompletionSource<IpcResponse?>(TaskCreationOptions.RunContinuationsAsynchronously);
            var gatedBackend = new RecordingBackendClient(CreateSeedState(SandvisorLocalizer.EnglishLanguageCode))
            {
                CustomHandler = (req, _) => req.Command == IpcCommands.RenameSandbox
                    ? disposeGate.Task
                    : Task.FromResult<IpcResponse?>(null),
            };
            using var gatedRail = new RecordingRailSessionController();
            var disposableVm = new MainViewModel(gatedBackend, gatedRail);
            await disposableVm.RefreshStateAsync();
            disposableVm.Sandboxes.SelectSandboxById(ReviewSandboxId);
            Task<bool> renameDuringDispose = disposableVm.Sandboxes.RenameSelectedSandboxAsync("Disposed Mid-Flight");
            disposableVm.Dispose();
            disposeGate.SetResult(new IpcResponse("r-dispose", Success: true));
            bool disposeResult = await renameDuringDispose;
            Assert.True(disposeResult);
        }
        finally
        {
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task SettingsAndSandboxesDeepApiTracingToggleDefaultsOffRespectsMonitoringDependencyAndPersists()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);

        var backend = new RecordingBackendClient(CreateSeedState("zh-CN"), CreateSeedRunning());
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);
        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        try
        {
            window.Width = 1160;
            window.Height = 700;
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 1. Navigate to Settings -> verify Default deep API tracing defaults OFF and is searchable.
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.Settings.EnableBehaviorMonitoring);
            Assert.False(viewModel.Settings.EnableApiHooking);
            Assert.True(viewModel.Settings.CanToggleApiHooking);

            SettingsView settingsView = FindSingleDescendant<SettingsView>(window);
            ToggleButton apiToggle = Assert.IsType<ToggleButton>(settingsView.FindControl<ToggleButton>("EnableApiHookingToggle"));
            Assert.True(apiToggle.IsVisible);
            Assert.True(apiToggle.IsEnabled);
            Assert.Equal(false, apiToggle.IsChecked);

            viewModel.Settings.SearchQuery = "深度 API";
            PumpUi(window);
            Assert.True(viewModel.Settings.Search.ShowSectionBehaviorAnalysis);
            Assert.True(viewModel.Settings.Search.ShowApiHooking);
            Assert.False(viewModel.Settings.Search.ShowMaxTelemetryStorage);

            viewModel.Settings.ClearSearchCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(43, viewModel.Settings.Search.MatchCount);

            // Capture Settings Behavior Analysis section (Light & Dark) with toggle OFF by default.
            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                viewModel.Settings.SearchQuery = "行为监视";
                PumpUi(window);
                viewModel.Notifications.Clear();
                CaptureIfRequested(window, captureDir, "ui-settings-deep-api-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-settings-deep-api-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                viewModel.Settings.ClearSearchCommand.Execute(null);
                PumpUi(window);
            }

            // 2. Toggle ON persists EnableApiHooking=true; turning BehaviorMonitoring OFF auto-resets & disables it.
            viewModel.Settings.EnableApiHooking = true;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.True(backend.CurrentState.Settings.EnableApiHooking);

            viewModel.Settings.EnableBehaviorMonitoring = false;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.False(viewModel.Settings.EnableApiHooking);
            Assert.False(viewModel.Settings.CanToggleApiHooking);
            Assert.False(apiToggle.IsEnabled);
            Assert.False(backend.CurrentState.Settings.EnableApiHooking);

            viewModel.Settings.EnableBehaviorMonitoring = true;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            // 3. Navigate to Sandboxes -> General tab -> verify per-sandbox Deep API tracing toggle.
            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectTabGeneralCommand.Execute(null);
            PumpUi(window);

            SandboxesView sandboxesView = FindSingleDescendant<SandboxesView>(window);
            ToggleButton sbApiToggle = Assert.IsType<ToggleButton>(sandboxesView.FindControl<ToggleButton>("SandboxApiHookingToggle"));
            Assert.True(sbApiToggle.IsVisible);
            Assert.True(sbApiToggle.IsEnabled);
            Assert.Equal(false, sbApiToggle.IsChecked);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                viewModel.Notifications.Clear();
                CaptureIfRequested(window, captureDir, "ui-sandboxes-general-deep-api-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-sandboxes-general-deep-api-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
            }

            viewModel.Sandboxes.EditEnableApiHooking = true;
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);
            SandboxProfile updatedProfile = Assert.Single(
                backend.CurrentState.Sandboxes,
                s => string.Equals(s.Id, viewModel.Sandboxes.SelectedSandboxItem!.Id, StringComparison.OrdinalIgnoreCase));
            Assert.True(updatedProfile.EnableApiHooking);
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
    public async Task ProposalCRestartingSandboxRendersSpinningRefreshAcrossHomeSandboxesAndInspectorAndSuppressesDisconnectNoise()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        DateTimeOffset now = DateTimeOffset.UtcNow;
        SandvisorStateDocument state = CreateSeedState("en-US");
        List<RunningSandboxInfo> seedRunning = CreateSeedRunning();

        RunningSandboxInfo restartingPersistent = seedRunning[0] with
        {
            State = SandboxInstanceState.Restarting,
            AgentHealth = GuestAgentHealth.Unresponsive,
            CanSaveState = false,
            ActiveWindowCount = 0,
        };
        RunningSandboxInfo healthyEphemeral = seedRunning[1] with
        {
            State = SandboxInstanceState.Running,
            AgentHealth = GuestAgentHealth.Healthy,
        };
        RunningSandboxInfo restartingMaint = new(
            SandboxId: $"maint-{CleanTemplateId}",
            ComputeSystemId: "vm-maint-reboot",
            Name: "Clean System",
            LifecycleMode: LifecycleMode.Persistent,
            State: SandboxInstanceState.Restarting,
            ActiveWindowCount: 0,
            ActiveProcessCount: 0,
            LocalRdpTunnelPort: 54090,
            BorderAccentHex: "#FF9F0A",
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: null,
            StartedAtUtc: now,
            UseFullDesktopRdp: true,
            MaintenanceTemplateId: CleanTemplateId);

        var backend = new RecordingBackendClient(state, [restartingPersistent, healthyEphemeral, restartingMaint])
        {
            HasAdminAccess = true,
        };
        var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail)
        {
            UnexpectedDisconnectReprobeDelay = TimeSpan.FromMilliseconds(40),
        };
        var window = new MainWindow(viewModel)
        {
            Width = 1160,
            Height = 720,
        };

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 1. Home view: Proposal C spinning Refresh icon in status slot, zero extra text line,
            //    Stop stays enabled, OpenFile disabled with "Restarting" tooltip, no Unplug icon,
            //    and restarting template maintenance never leaks into Home rows.
            Assert.DoesNotContain(viewModel.HomeSandboxes, r => r.SandboxId.StartsWith("maint-", StringComparison.OrdinalIgnoreCase));
            HomeSandboxRowViewModel homeRestarting = Assert.Single(
                viewModel.HomeSandboxes,
                r => string.Equals(r.SandboxId, ReviewSandboxId, StringComparison.OrdinalIgnoreCase));
            Assert.True(homeRestarting.IsRestarting);
            Assert.True(homeRestarting.ShowRestartSpinIcon);
            Assert.False(homeRestarting.ShowStatusDot);
            Assert.False(homeRestarting.IsAgentUnresponsive);
            Assert.False(homeRestarting.ShowAgentOfflineIcon);
            Assert.False(homeRestarting.IsBusy);
            Assert.True(homeRestarting.ShowStopButton);
            Assert.False(homeRestarting.CanOpenFile);
            Assert.Equal(Loc.Instance.SandboxesStatusRestarting, homeRestarting.OpenFileTooltip);
            Assert.Empty(viewModel.Notifications);

            CaptureIfRequested(window, captureDir, "reboot-home-light.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "reboot-home-dark.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);

            // 2. Sandboxes view (Expanded + Collapsed + Detail Header):
            //    Spinning Refresh in left rail + header, "Restarting" in AccentTextBrush in header status slot,
            //    zero BusyStrip, zero AgentUnresponsiveBanner, Stop enabled, Launch/Hibernate/Rename disabled.
            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectSandboxById(ReviewSandboxId);
            PumpUi(window);

            Assert.True(viewModel.Sandboxes.IsSelectedSandboxRestarting);
            Assert.True(viewModel.Sandboxes.ShowSelectedRestartSpinIcon);
            Assert.False(viewModel.Sandboxes.ShowSelectedStatusDot);
            Assert.True(viewModel.Sandboxes.ShowSelectedStatusRestarting);
            Assert.False(viewModel.Sandboxes.ShowSelectedStatusNormal);
            Assert.False(viewModel.Sandboxes.ShowSelectedStatusWarn);
            Assert.False(viewModel.Sandboxes.IsSelectedSandboxBusy);
            Assert.False(viewModel.Sandboxes.ShowSelectedAgentUnresponsiveBanner);
            Assert.True(viewModel.Sandboxes.CanStopSelected);
            Assert.False(viewModel.Sandboxes.CanLaunchSelected);
            Assert.False(viewModel.Sandboxes.CanHibernateSelected);
            Assert.False(viewModel.Sandboxes.CanSnapshotSelected);
            Assert.False(viewModel.Sandboxes.CanCompactSelected);
            Assert.False(viewModel.Sandboxes.CanRenameSelected);
            Assert.False(viewModel.Sandboxes.CanRestartSelectedNow);
            Assert.Equal(Loc.Instance.SandboxesStatusRestarting, viewModel.Sandboxes.SelectedStatusText);

            SandboxesView sbView = FindSingleDescendant<SandboxesView>(window);
            SvgIcon sbHeaderIcon = Assert.IsType<SvgIcon>(sbView.FindControl<SvgIcon>("SelectedSandboxHeaderRestartIcon"));
            TextBlock sbHeaderStatus = Assert.IsType<TextBlock>(sbView.FindControl<TextBlock>("SelectedSandboxHeaderStatusRestarting"));
            Border sbUnrespBanner = Assert.IsType<Border>(sbView.FindControl<Border>("AgentUnresponsiveBanner"));
            Assert.True(sbHeaderIcon.IsVisible);
            Assert.True(sbHeaderStatus.IsVisible);
            Assert.False(sbUnrespBanner.IsVisible);

            CaptureIfRequested(window, captureDir, "reboot-sandboxes-light.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "reboot-sandboxes-dark.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);

            // Collapsed left rail preserves Proposal C spinning Refresh icon cleanly.
            viewModel.Sandboxes.ToggleSandboxListCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Sandboxes.IsSandboxListCollapsed);
            CaptureIfRequested(window, captureDir, "reboot-sandboxes-collapsed-light.png");
            viewModel.Sandboxes.ToggleSandboxListCommand.Execute(null);
            PumpUi(window);

            // 3. Inspector Overview & Detail Header:
            //    Overview specimen shows spinning Refresh (no Unplug/Shield), Detail top bar shows
            //    spinning Refresh + "Restarting", and AgentUnresponsive/Tampered banners stay hidden.
            viewModel.NavigateInspectorCommand.Execute(null);
            PumpUi(window);

            InspectorSandboxOption inspOpt = Assert.Single(
                viewModel.Inspector.Sandboxes,
                s => string.Equals(s.SandboxId, ReviewSandboxId, StringComparison.OrdinalIgnoreCase));
            Assert.True(inspOpt.IsRestarting);
            Assert.False(inspOpt.IsAgentUnresponsive);
            Assert.False(inspOpt.IsAgentTampered);
            CaptureIfRequested(window, captureDir, "reboot-inspector-overview-light.png");

            viewModel.Inspector.OpenSandboxDetailCommand.Execute(inspOpt);
            PumpUi(window);

            Assert.True(viewModel.Inspector.IsSelectedRestarting);
            Assert.False(viewModel.Inspector.ShowSelectedStatusDot);
            Assert.False(viewModel.Inspector.ShowAgentUnresponsiveBanner);
            Assert.False(viewModel.Inspector.ShowAgentTamperedBanner);
            Assert.Equal(Loc.Instance.SandboxesStatusRestarting, viewModel.Inspector.SelectedStatusLabel);

            InspectorView inspView = FindSingleDescendant<InspectorView>(window);
            SvgIcon inspHeaderIcon = Assert.IsType<SvgIcon>(inspView.FindControl<SvgIcon>("InspectorHeaderRestartIcon"));
            TextBlock inspHeaderStatus = Assert.IsType<TextBlock>(inspView.FindControl<TextBlock>("InspectorHeaderStatusRestarting"));
            Assert.True(inspHeaderIcon.IsVisible);
            Assert.True(inspHeaderStatus.IsVisible);

            CaptureIfRequested(window, captureDir, "reboot-inspector-detail-light.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "reboot-inspector-detail-dark.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);

            // 4. Deferred disconnect suppression: non-user RDP disconnect (reason=2308) on a restarting sandbox
            //    or restarting template maintenance MUST NOT show error toast or "Seal now?" modal.
            viewModel.Notifications.Clear();
            rail.EmitSessionDisconnected(ReviewSandboxId, disconnectReason: 2308, extendedDisconnectReason: 0);
            rail.EmitSessionDisconnected(restartingMaint.SandboxId, disconnectReason: 2308, extendedDisconnectReason: 0);
            await Task.Delay(120);
            PumpUi(window);
            Assert.Empty(viewModel.Notifications);
            Assert.Null(viewModel.ActiveDialog);

            // Also verify early RDP drop BEFORE State flips to Restarting is suppressed by the deferred re-probe!
            RunningSandboxInfo earlyDropSandbox = healthyEphemeral with { IsOsShutdownPending = false };
            backend.SetRunningSandboxes([restartingPersistent, earlyDropSandbox, restartingMaint]);
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            int reprobeCalls = 0;
            backend.CustomHandler = (req, _) =>
            {
                if (req.Command == IpcCommands.GetStatus && Interlocked.Increment(ref reprobeCalls) >= 2)
                {
                    backend.SetRunningSandboxes([restartingPersistent, earlyDropSandbox with { State = SandboxInstanceState.Restarting }, restartingMaint]);
                }

                return Task.FromResult<IpcResponse?>(null);
            };
            rail.EmitSessionDisconnected(earlyDropSandbox.SandboxId, disconnectReason: 2308, extendedDisconnectReason: 0);
            await Task.Delay(180);
            PumpUi(window);
            Assert.Empty(viewModel.Notifications);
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
    public async Task SandboxStatusDashboardProposalALiveSparklinesStoppedHibernatedTimerGatingAndScreenshots()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        DateTimeOffset now = DateTimeOffset.UtcNow;
        SandvisorStateDocument seed = CreateSeedState("zh-CN");
        SandboxProfile runningProfile = seed.Sandboxes[0] with
        {
            FileSizeBytes = 1_420_000_000L,
            Gpu = new GpuSettings(GpuMode.Default),
            SharedFolders =
            [
                new SharedFolderRule("sf-1", @"D:\Work", @"C:\Shared\Work", ReadOnly: true),
                new SharedFolderRule("sf-2", @"D:\Docs", @"C:\Shared\Docs", ReadOnly: true),
            ],
        };
        SandboxProfile stoppedProfile = seed.Sandboxes[1] with
        {
            FileSizeBytes = 1_420_000_000L,
            SavedStateFilePath = null,
            SavedStateFileSizeBytes = null,
            LastUsedAtUtc = now.AddMinutes(-14),
            Snapshots =
            [
                new SnapshotRecord("snap-1", "Clean", @"C:\ProgramData\Sandvisor\snapshots\snap-1.vhdx", now.AddDays(-2), 520_000_000L),
                new SnapshotRecord("snap-2", "With SDK", @"C:\ProgramData\Sandvisor\snapshots\snap-2.vhdx", now.AddHours(-6), 340_000_000L),
            ],
        };
        SandboxProfile hibernatedProfile = new(
            Id: "sb-hibernated-proposal-a",
            Name: "休眠工作区",
            TemplateId: seed.Templates[0].Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: @"C:\ProgramData\Sandvisor\sandboxes\sb-hibernated.vhdx",
            SavedStateFilePath: @"C:\ProgramData\Sandvisor\sandboxes\sb-hibernated.vmrs",
            Resources: new ResourceQuotaSettings(ProcessorCount: 4, MemoryLimitMb: 4096, AllowMemoryOvercommit: true),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots:
            [
                new SnapshotRecord("snap-h1", "Base", @"C:\ProgramData\Sandvisor\snapshots\snap-h1.vhdx", now.AddDays(-1), 860_000_000L),
            ],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: false,
            CreatedAtUtc: now.AddDays(-5),
            LastUsedAtUtc: now.AddMinutes(-22),
            FileSizeBytes: 1_420_000_000L,
            SavedStateFileSizeBytes: 1_940_000_000L);

        SandvisorStateDocument state = seed with
        {
            Sandboxes = [runningProfile, stoppedProfile, hibernatedProfile],
        };

        RunningSandboxInfo runningInfo = CreateSeedRunning()[0] with
        {
            SandboxId = runningProfile.Id,
            Name = runningProfile.Name,
            StartedAtUtc = now.AddMinutes(-84),
            HasGpuPv = true,
            ActiveWindowCount = 0,
            ActiveSharedFolders = runningProfile.SharedFolders,
        };

        var backend = new RecordingBackendClient(state, [runningInfo]);
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: true);

        try
        {
            window.Width = 1160;
            window.Height = 700;
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 1. Timer MUST remain stopped on Home (zero overhead when not on Sandboxes -> Status).
            Assert.False(window.IsStatusMetricsTimerEnabled);

            // Navigate to Sandboxes -> Status for running sandbox: timer turns ON at 2s foreground interval!
            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectSandboxById(runningProfile.Id);
            window.UpdateStatusMetricsSchedule();
            PumpUi(window);

            Assert.True(window.IsStatusMetricsTimerEnabled);
            Assert.Equal(TimeSpan.FromSeconds(2), window.CurrentStatusMetricsInterval);

            // Feed 16 realistic runtime samples so sparklines render rich curves.
            double[] cpuSamples = [14, 18, 25, 22, 19, 28, 33, 27, 21, 18, 22, 26, 20, 17, 21, 18];
            double[] rxSamples = [420_000, 780_000, 1_900_000, 2_400_000, 1_600_000, 920_000, 640_000, 1_200_000, 1_650_000, 2_100_000, 1_850_000, 1_300_000, 880_000, 1_100_000, 1_450_000, 1_280_000];
            double[] txSamples = [62_000, 88_000, 145_000, 190_000, 120_000, 74_000, 56_000, 92_000, 118_000, 155_000, 132_000, 98_000, 72_000, 84_000, 110_000, 86_000];
            double[] ioSamples = [1_200_000, 2_800_000, 4_100_000, 2_000_000, 1_400_000, 800_000, 650_000, 1_900_000, 3_200_000, 2_500_000, 1_100_000, 900_000, 1_500_000, 2_400_000, 3_100_000, 1_750_000];

            for (int i = 0; i < cpuSamples.Length; i++)
            {
                backend.SetRuntimeMetrics(
                    runningProfile.Id,
                    new SandboxRuntimeMetrics(
                        SandboxId: runningProfile.Id,
                        IsRunning: true,
                        SampledAtUtc: now.AddSeconds(i * 2),
                        StartedAtUtc: runningInfo.StartedAtUtc,
                        ProcessorCount: 4,
                        MemoryLimitMb: 4096,
                        CpuPercent: cpuSamples[i],
                        MemoryUsedBytes: (ulong)((1.62 + (i * 0.014)) * 1024.0 * 1024.0 * 1024.0),
                        MemoryTotalBytes: 4UL * 1024 * 1024 * 1024,
                        ActiveProcessCount: 12,
                        TotalOsProcessCount: 78,
                        ActiveWindowCount: 0,
                        ActiveNetworkConnections: 14,
                        NetworkRxBytesPerSec: rxSamples[i],
                        NetworkTxBytesPerSec: txSamples[i],
                        NetworkTotalRxBytes: 184_000_000UL,
                        NetworkTotalTxBytes: 16_000_000UL,
                        DiskReadBytesPerSec: ioSamples[i] * 0.72,
                        DiskWriteBytesPerSec: ioSamples[i] * 0.28,
                        ActiveVhdxBytes: 1_420_000_000L,
                        SnapshotsTotalBytes: 0L,
                        SavedStateBytes: 0L,
                        GuestDiskFreeBytes: 41_200_000_000UL,
                        GuestDiskTotalBytes: 64_000_000_000UL,
                        HasGuestMetrics: true,
                        IsGuestMetricsSupported: true));
                await viewModel.Sandboxes.RefreshSelectedRuntimeMetricsAsync();
            }

            // Live RAIL window count update propagates immediately to StatusWindowsDisplay.
            rail.EmitWindowCount(runningProfile.Id, 3);
            PumpUi(window);

            Assert.True(viewModel.Sandboxes.ShowStatusLiveDashboard);
            Assert.False(viewModel.Sandboxes.ShowStatusStaticSummary);
            Assert.Equal("78", viewModel.Sandboxes.StatusProcessesDisplay);
            Assert.Equal("3", viewModel.Sandboxes.StatusWindowsDisplay);
            Assert.Equal("14", viewModel.Sandboxes.StatusConnectionsDisplay);
            Assert.Equal("18%", viewModel.Sandboxes.StatusCpuPrimaryText);
            Assert.InRange(viewModel.Sandboxes.StatusCpuSeries.Count, cpuSamples.Length, 30);

            // 4s GetState poll with no new metrics sample must NOT bump StatusSparklineDataVersion
            // (preserves active hover state and avoids unnecessary SparklineChart geometry rebuilds).
            long versionBeforeStatePoll = viewModel.Sandboxes.StatusSparklineDataVersion;
            await viewModel.RefreshStateAsync();
            PumpUi(window);
            Assert.Equal(versionBeforeStatePoll, viewModel.Sandboxes.StatusSparklineDataVersion);

            // Hover formatter must never emit middot characters.
            string cpuHover = viewModel.Sandboxes.CpuHoverFormatter(24.0, null, 8);
            Assert.DoesNotContain('·', cpuHover);
            string netHover = viewModel.Sandboxes.NetworkHoverFormatter(1_250_000.0, 84_000.0, 4);
            Assert.DoesNotContain('·', netHover);

            SandboxesView sandboxesView = FindSingleDescendant<SandboxesView>(window);
            AssertNoJargonInVisibleText(sandboxesView);
            viewModel.Notifications.Clear();

            // Screenshots: Running Light + Dark at default 1160x700
            CaptureIfRequested(window, screenshotDir, "proposal-a-running-light-1160.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "proposal-a-running-dark-1160.png");

            // Compact 820x560 layout check (Light & Dark)
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.Width = 820;
            window.Height = 560;
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "proposal-a-running-light-820.png", minWidth: 800, minHeight: 540);

            // Wide 1920x1080 layout check
            window.Width = 1920;
            window.Height = 1080;
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "proposal-a-running-light-1920.png");

            window.Width = 1160;
            window.Height = 700;
            PumpUi(window);

            // 2. Switching to General tab MUST stop the 2s metrics timer immediately.
            viewModel.Sandboxes.SelectTabGeneralCommand.Execute(null);
            PumpUi(window);
            Assert.False(window.IsStatusMetricsTimerEnabled);

            // Back to Status, then select Stopped sandbox -> timer stays OFF and static summary renders cleanly.
            viewModel.Sandboxes.SelectTabStatusCommand.Execute(null);
            PumpUi(window);
            Assert.True(window.IsStatusMetricsTimerEnabled);

            viewModel.Sandboxes.SelectSandboxById(stoppedProfile.Id);
            PumpUi(window);
            Assert.False(window.IsStatusMetricsTimerEnabled);
            Assert.False(viewModel.Sandboxes.ShowStatusLiveDashboard);
            Assert.True(viewModel.Sandboxes.ShowStatusStaticSummary);
            Assert.True(viewModel.Sandboxes.HasStaticSnapshotsStorage);
            Assert.False(viewModel.Sandboxes.HasStaticSavedStateStorage);
            AssertNoJargonInVisibleText(sandboxesView);
            CaptureIfRequested(window, screenshotDir, "proposal-a-stopped-light-1160.png");

            // 3. Hibernated sandbox renders Saved State summary + 3-segment breakdown bar (Light & Dark).
            viewModel.Sandboxes.SelectSandboxById(hibernatedProfile.Id);
            PumpUi(window);
            Assert.False(window.IsStatusMetricsTimerEnabled);
            Assert.True(viewModel.Sandboxes.ShowStatusStaticSummary);
            Assert.True(viewModel.Sandboxes.HasStaticSavedStateStorage);
            Assert.Equal(Loc.Instance.SandboxesStatusHibernatedTitle, viewModel.Sandboxes.StatusSectionTitle);
            AssertNoJargonInVisibleText(sandboxesView);
            CaptureIfRequested(window, screenshotDir, "proposal-a-hibernated-light-1160.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "proposal-a-hibernated-dark-1160.png");

            // 4. Service disconnect stops metrics timer immediately even on running sandbox.
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            viewModel.Sandboxes.SelectSandboxById(runningProfile.Id);
            PumpUi(window);
            Assert.True(window.IsStatusMetricsTimerEnabled);

            backend.IsServiceConnected = false;
            PumpUi(window);
            Assert.False(window.IsStatusMetricsTimerEnabled);

            // 5. Rapid switching between two running sandboxes while A's poll is in flight
            //    must NOT drop B's immediate poll, and live env strip must reflect runtime GPU/Network (not pending profile edits).
            backend.IsServiceConnected = true;
            SandboxProfile secondRunningProfile = stoppedProfile with
            {
                Gpu = new GpuSettings(GpuMode.Default), // Saved profile wants GPU, but live VM has HasGpuPv = false
                Network = new NetworkProfileConfig(NetworkIsolationMode.Transparent), // Saved profile wants Transparent, live is AirGapped
            };
            RunningSandboxInfo secondRunningInfo = CreateSeedRunning()[0] with
            {
                SandboxId = secondRunningProfile.Id,
                Name = secondRunningProfile.Name,
                StartedAtUtc = now.AddMinutes(-10),
                HasGpuPv = false,
                NetworkMode = NetworkIsolationMode.AirGapped,
                ActiveWindowCount = 0,
            };
            var backend2 = new RecordingBackendClient(
                state with { Sandboxes = [runningProfile, secondRunningProfile] },
                [runningInfo, secondRunningInfo]);
            backend2.SetRuntimeMetrics(
                secondRunningProfile.Id,
                new SandboxRuntimeMetrics(
                    SandboxId: secondRunningProfile.Id,
                    IsRunning: true,
                    SampledAtUtc: now,
                    StartedAtUtc: secondRunningInfo.StartedAtUtc,
                    ProcessorCount: 2,
                    MemoryLimitMb: 2048,
                    CpuPercent: 9.0,
                    MemoryUsedBytes: 1_024_000_000UL,
                    MemoryTotalBytes: 2_048_000_000UL,
                    ActiveProcessCount: 4,
                    TotalOsProcessCount: 41,
                    ActiveWindowCount: 0,
                    ActiveNetworkConnections: 0,
                    NetworkRxBytesPerSec: 0,
                    NetworkTxBytesPerSec: 0,
                    NetworkTotalRxBytes: 0,
                    NetworkTotalTxBytes: 0,
                    DiskReadBytesPerSec: 0,
                    DiskWriteBytesPerSec: 0,
                    ActiveVhdxBytes: 1_420_000_000L,
                    SnapshotsTotalBytes: 0L,
                    SavedStateBytes: 0L,
                    GuestDiskFreeBytes: 30_000_000_000UL,
                    GuestDiskTotalBytes: 64_000_000_000UL,
                    HasGuestMetrics: true,
                    IsGuestMetricsSupported: true));

            var gateA = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var aEntered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            int bRequests = 0;
            backend2.CustomHandler = async (req, token) =>
            {
                if (req.Command == IpcCommands.GetSandboxRuntimeMetrics)
                {
                    if (string.Equals(req.SandboxId, runningProfile.Id, StringComparison.OrdinalIgnoreCase))
                    {
                        aEntered.TrySetResult(true);
                        await gateA.Task.WaitAsync(token);
                    }
                    else if (string.Equals(req.SandboxId, secondRunningProfile.Id, StringComparison.OrdinalIgnoreCase))
                    {
                        Interlocked.Increment(ref bRequests);
                    }
                }

                return null;
            };

            using var rail2 = new RecordingRailSessionController();
            using var vm2 = new MainViewModel(backend2, rail2);
            var window2 = new MainWindow(vm2, ownsViewModel: false, enableBackgroundPolling: true);
            try
            {
                window2.Show();
                await vm2.RefreshStateAsync();
                vm2.NavigateSandboxesCommand.Execute(null);
                vm2.Sandboxes.SelectSandboxById(runningProfile.Id);
                PumpUi(window2);

                await aEntered.Task.WaitAsync(TimeSpan.FromSeconds(2));

                // Switch to running Sandbox B while A's RPC is still in flight.
                vm2.Sandboxes.SelectSandboxById(secondRunningProfile.Id);
                PumpUi(window2);
                await Task.Delay(50);
                PumpUi(window2);

                Assert.True(Volatile.Read(ref bRequests) >= 1, "Immediate metrics request for newly selected running sandbox B must not be dropped.");
                Assert.Equal("41", vm2.Sandboxes.StatusProcessesDisplay);
                Assert.Equal(Loc.Instance.SandboxesMetricGpuDisabled, vm2.Sandboxes.StatusGpuEnvText);
                Assert.Equal(IconKind.Ban, vm2.Sandboxes.StatusNetworkEnvIcon);
                Assert.Equal(Loc.Instance.NetworkModeAirGappedShort, vm2.Sandboxes.StatusNetworkEnvText);
            }
            finally
            {
                gateA.TrySetResult(true);
                window2.AllowExit = true;
                window2.Close();
            }

            // 6. Verify all 6 primary underline tabs transition cleanly with settled Opacity == 1.0 on TabStatusPanel (#137 motion compatibility).
            foreach (Action selectTab in new Action[]
            {
                () => viewModel.Sandboxes.SelectTabGeneralCommand.Execute(null),
                () => viewModel.Sandboxes.SelectTabNetworkCommand.Execute(null),
                () => viewModel.Sandboxes.SelectTabFoldersCommand.Execute(null),
                () => viewModel.Sandboxes.SelectTabComputeCommand.Execute(null),
                () => viewModel.Sandboxes.SelectTabSnapshotsCommand.Execute(null),
                () => viewModel.Sandboxes.SelectTabStatusCommand.Execute(null),
            })
            {
                selectTab();
                PumpUi(window);
            }

            AvaloniaHeadlessPlatform.ForceRenderTimerTick(1);
            await Task.Delay(170);
            AvaloniaHeadlessPlatform.ForceRenderTimerTick(2);
            PumpUi(window);
            Assert.Equal(1.0, sandboxesView.FindControl<StackPanel>("TabStatusPanel")!.Opacity, precision: 2);
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.AllowExit = true;
            window.Close();
        }
    }
}
