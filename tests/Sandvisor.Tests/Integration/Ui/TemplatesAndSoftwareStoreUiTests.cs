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
public sealed class TemplatesAndSoftwareStoreUiTests : AvaloniaUiTestBase
{
    [AvaloniaFact]
    public async Task OutdatedResourcesLockOutAllActionsExceptDeleteAcrossViewsWhileInspectorStaysReadOnly()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        DateTimeOffset now = DateTimeOffset.UtcNow;

        var compatBaseImage = new BaseImageRecord(
            Id: "base-win11-v2",
            Name: "Windows 11 Pro (v2)",
            EditionName: "Windows 11 Pro",
            VhdxPath: @"C:\ProgramData\Sandvisor\base-images\base-win11-v2.vhdx",
            VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
            FileSizeBytes: 15L * 1024 * 1024 * 1024,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: now,
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);

        var outdatedBaseImage = new BaseImageRecord(
            Id: "base-win11-v1",
            Name: "Windows 11 Pro (Legacy v1)",
            EditionName: "Windows 11 Pro",
            VhdxPath: @"C:\ProgramData\Sandvisor\base-images\base-win11-v1.vhdx",
            VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
            FileSizeBytes: 14L * 1024 * 1024 * 1024,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: now.AddDays(-14),
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.LegacyBaseImageFormatVersion);

        var compatTemplate = new SoftwareTemplateRecord(
            Id: "tpl-v2-dev",
            Name: "Modern Dev Toolchain",
            Description: "Compatible v2 sealed template",
            BaseImageId: compatBaseImage.Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-v2-dev.vhdx",
            InstalledSoftware: ["Git", "VS Code"],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        var outdatedTemplate = new SoftwareTemplateRecord(
            Id: "tpl-v1-legacy",
            Name: "Legacy Office Template",
            Description: "Outdated v1 sealed template",
            BaseImageId: outdatedBaseImage.Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-v1-legacy.vhdx",
            InstalledSoftware: ["LibreOffice"],
            IsSealedReadOnly: true,
            CreatedAtUtc: now.AddDays(-13),
            UpdatedAtUtc: now.AddDays(-13),
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion);

        var compatSandbox = new SandboxProfile(
            Id: "sbx-v2-lab",
            Name: "Modern Persistent Lab",
            TemplateId: compatTemplate.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: @"C:\ProgramData\Sandvisor\sandboxes\sbx-v2-lab\active.vhdx",
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(ProcessorCount: 4, MemoryLimitMb: 4096),
            Gpu: new GpuSettings(GpuMode.Default),
            Network: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: true,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);

        var outdatedSandbox = new SandboxProfile(
            Id: "sbx-v1-legacy",
            Name: "Legacy Analysis Lab",
            TemplateId: outdatedTemplate.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: @"C:\ProgramData\Sandvisor\sandboxes\sbx-v1-legacy\active.vhdx",
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(ProcessorCount: 4, MemoryLimitMb: 4096),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots:
            [
                new SnapshotRecord(
                    "snap-legacy-1",
                    "Before sample detonation",
                    @"C:\ProgramData\Sandvisor\sandboxes\sbx-v1-legacy\snap-1.vhdx",
                    now.AddDays(-10)),
            ],
            BorderAccentHex: "#0F766E",
            PinnedOnHome: true,
            CreatedAtUtc: now.AddDays(-12),
            LastUsedAtUtc: now.AddDays(-9));

        var mixedState = new SandvisorStateDocument(
            SchemaVersion: 1,
            Settings: new SandvisorGlobalSettings(
                DataRootPath: SandvisorConstants.DefaultDataRoot,
                EnableWarmStandby: true,
                DefaultTemplateId: compatTemplate.Id,
                UiLanguage: SandvisorLocalizer.EnglishLanguageCode,
                UiTheme: "light",
                OnboardingCompleted: true),
            BaseImages: [compatBaseImage, outdatedBaseImage],
            Templates: [compatTemplate, outdatedTemplate],
            Sandboxes: [compatSandbox, outdatedSandbox]);

        var backend = new RecordingBackendClient(mixedState);
        backend.SetTelemetry(
            outdatedSandbox.Id,
            new SandboxTelemetrySnapshot(
                SandboxId: outdatedSandbox.Id,
                SandboxName: outdatedSandbox.Name,
                IsRunning: false,
                CanOfflineScan: true,
                HasOfflineScan: false,
                LastOfflineScanUtc: null,
                Processes:
                [
                    new TelemetryProcessRecord(
                        ProcessId: 4204,
                        ParentProcessId: 1024,
                        ImageName: "legacy-sample.exe",
                        ImagePath: @"C:\Users\admin\Desktop\legacy-sample.exe",
                        CommandLine: "\"C:\\Users\\admin\\Desktop\\legacy-sample.exe\" --inspect",
                        StartedAtUtc: now.AddDays(-9),
                        ExitedAtUtc: now.AddDays(-9).AddMinutes(2),
                        ExitCode: 0,
                        IsAlive: false,
                        IsTrackedRoot: true),
                ],
                Files:
                [
                    new TelemetryFileEvent(
                        Sequence: 10,
                        TimestampUtc: now.AddDays(-9).AddSeconds(30),
                        Action: "Created",
                        Path: @"C:\Users\admin\AppData\Local\Temp\legacy-artifact.bin",
                        ProcessName: "legacy-sample.exe",
                        ProcessId: 4204,
                        SizeBytes: 2048,
                        CanExtract: true),
                ],
                Registry: [],
                Network: [],
                LastSequence: 10));

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 1. Base Images: outdated v1 image is warning-marked and cascade-deletable even with dependents;
            //    compatible v2 image stays ready and delete-protected by its dependent template.
            viewModel.NavigateBaseImagesCommand.Execute(null);
            PumpUi(window);

            BaseImageItemViewModel outdatedImgItem = Assert.Single(viewModel.Library.BaseImages, b => b.Id == outdatedBaseImage.Id);
            Assert.True(outdatedImgItem.IsOutdated);
            Assert.True(outdatedImgItem.IsDotWarn);
            Assert.False(outdatedImgItem.IsDotOn);
            Assert.Equal(1, outdatedImgItem.DependentTemplateCount);
            Assert.True(outdatedImgItem.CanDelete);

            viewModel.Library.RequestDeleteBaseImageCommand.Execute(outdatedImgItem);
            PumpUi(window);
            Assert.True(viewModel.HasActiveDialog);
            Assert.NotNull(viewModel.ActiveDialog);
            Assert.Equal(ModalDialogKind.Confirm, viewModel.ActiveDialog.Kind);
            Assert.Contains(outdatedTemplate.Name, viewModel.ActiveDialog.Message, StringComparison.Ordinal);
            Assert.Contains(outdatedSandbox.Name, viewModel.ActiveDialog.Message, StringComparison.Ordinal);
            viewModel.ActiveDialog.ExecuteCancelCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.HasActiveDialog);

            BaseImageItemViewModel compatImgItem = Assert.Single(viewModel.Library.BaseImages, b => b.Id == compatBaseImage.Id);
            Assert.False(compatImgItem.IsOutdated);
            Assert.True(compatImgItem.IsDotOn);
            Assert.False(compatImgItem.IsDotWarn);
            Assert.False(compatImgItem.CanDelete);

            // 2. Templates: outdated template disables Edit/Clone/Seal while allowing cascade delete;
            //    CompatibleBaseImages contains ONLY the compatible v2 base image.
            viewModel.NavigateTemplatesCommand.Execute(null);
            PumpUi(window);

            TemplateItemViewModel outdatedTplItem = Assert.Single(viewModel.Library.Templates, t => t.Id == outdatedTemplate.Id);
            Assert.True(outdatedTplItem.IsOutdated);
            Assert.True(outdatedTplItem.IsDotWarn);
            Assert.False(outdatedTplItem.IsDotOn);
            Assert.False(outdatedTplItem.CanEdit);
            Assert.False(outdatedTplItem.CanClone);
            Assert.False(outdatedTplItem.CanSeal);
            Assert.True(outdatedTplItem.CanDelete);

            BaseImageItemViewModel onlyCompatibleBase = Assert.Single(viewModel.Library.CompatibleBaseImages);
            Assert.Equal(compatBaseImage.Id, onlyCompatibleBase.Id);

            viewModel.Library.RequestDeleteTemplateCommand.Execute(outdatedTplItem);
            PumpUi(window);
            Assert.True(viewModel.HasActiveDialog);
            Assert.NotNull(viewModel.ActiveDialog);
            Assert.Equal(ModalDialogKind.Confirm, viewModel.ActiveDialog.Kind);
            Assert.Contains(outdatedSandbox.Name, viewModel.ActiveDialog.Message, StringComparison.Ordinal);
            viewModel.ActiveDialog.ExecuteCancelCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.HasActiveDialog);

            // 3. Sandboxes: left rail shows icon-only warning (no text badge); detail view locks out all actions
            //    and edits/auto-save while keeping Delete enabled.
            viewModel.NavigateSandboxesCommand.Execute(null);
            PumpUi(window);

            SandboxListItemViewModel outdatedSbItem = Assert.Single(viewModel.Sandboxes.Sandboxes, s => s.Id == outdatedSandbox.Id);
            Assert.True(outdatedSbItem.IsOutdated);
            Assert.True(outdatedSbItem.IsDotWarn);
            Assert.False(outdatedSbItem.IsDotOn);
            Assert.False(outdatedSbItem.IsDotOff);

            SandboxesView sandboxesView = FindSingleDescendant<SandboxesView>(window);
            Button outdatedRailButton = Assert.Single(
                sandboxesView.GetVisualDescendants().OfType<Button>(),
                b => b.Classes.Contains("SbListItem")
                    && !b.Classes.Contains("Collapsed")
                    && ReferenceEquals(b.DataContext, outdatedSbItem));
            Assert.Contains(
                outdatedRailButton.GetVisualDescendants().OfType<SvgIcon>(),
                static icon => icon.IsEffectivelyVisible && icon.Kind == IconKind.AlertTriangle);
            List<string> visibleRailTexts = outdatedRailButton.GetVisualDescendants()
                .OfType<TextBlock>()
                .Where(static tb => tb.IsEffectivelyVisible && !string.IsNullOrWhiteSpace(tb.Text))
                .Select(static tb => tb.Text!.Trim())
                .ToList();
            string singleRailText = Assert.Single(visibleRailTexts);
            Assert.Equal(outdatedSandbox.Name, singleRailText);
            Assert.DoesNotContain(Loc.Instance.SandboxesStatusOutdated, visibleRailTexts, StringComparer.Ordinal);

            viewModel.Sandboxes.SelectSandboxById(outdatedSandbox.Id);
            PumpUi(window);

            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            CaptureIfRequested(window, captureDir, "outdated-sandboxes-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            CaptureIfRequested(window, captureDir, "outdated-sandboxes-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.Sandboxes.IsSelectedSandboxOutdated);
            Assert.False(viewModel.Sandboxes.IsSelectedSandboxNotOutdated);
            Assert.True(viewModel.Sandboxes.ShowSelectedOutdatedBanner);
            Assert.False(viewModel.Sandboxes.CanLaunchSelected);
            Assert.False(viewModel.Sandboxes.CanStopSelected);
            Assert.False(viewModel.Sandboxes.CanHibernateSelected);
            Assert.False(viewModel.Sandboxes.CanSnapshotSelected);
            Assert.False(viewModel.Sandboxes.CanCompactSelected);
            Assert.True(viewModel.Sandboxes.CanDeleteSelected);

            int saveCountBefore = backend.SentRequests.Count(r => r.Command == IpcCommands.SaveSandbox);
            int renameCountBefore = backend.SentRequests.Count(r => r.Command == IpcCommands.RenameSandbox);
            int launchCountBefore = backend.SentRequests.Count(r => r.Command == IpcCommands.LaunchSandbox);
            Assert.False(viewModel.Sandboxes.CanRenameSelected);
            bool outdatedRenamed = await viewModel.Sandboxes.RenameSelectedSandboxAsync("Blocked Outdated Rename");
            Assert.False(outdatedRenamed);
            viewModel.Sandboxes.NewShareHostPath = @"D:\BlockedOutdatedShare";
            viewModel.Sandboxes.AddSharedFolderCommand.Execute(null);
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            await viewModel.Sandboxes.LaunchSelectedCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Equal(saveCountBefore, backend.SentRequests.Count(r => r.Command == IpcCommands.SaveSandbox));
            Assert.Equal(renameCountBefore, backend.SentRequests.Count(r => r.Command == IpcCommands.RenameSandbox));
            Assert.Equal(launchCountBefore, backend.SentRequests.Count(r => r.Command == IpcCommands.LaunchSandbox));
            Assert.Empty(viewModel.Sandboxes.EditSharedFolders);

            // Compatible persistent sandbox stays fully actionable as a positive control.
            viewModel.Sandboxes.SelectSandboxById(compatSandbox.Id);
            PumpUi(window);
            Assert.False(viewModel.Sandboxes.IsSelectedSandboxOutdated);
            Assert.True(viewModel.Sandboxes.IsSelectedSandboxNotOutdated);
            Assert.True(viewModel.Sandboxes.CanLaunchSelected);
            Assert.True(viewModel.Sandboxes.CanSnapshotSelected);
            Assert.True(viewModel.Sandboxes.CanCompactSelected);

            viewModel.NavigateTemplatesCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "outdated-templates-light.png");
            viewModel.NavigateBaseImagesCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "outdated-images-light.png");

            // 4. Home: composer dropdowns exclude outdated template/sandbox; HomeSandboxes row locks open/launch;
            //    overlay stays hidden because a compatible v2 base image exists.
            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "outdated-home-mixed-light.png");

            Assert.DoesNotContain(
                viewModel.TemplateOptions,
                t => string.Equals(t.TemplateId, outdatedTemplate.Id, StringComparison.OrdinalIgnoreCase));
            Assert.Contains(
                viewModel.TemplateOptions,
                t => string.Equals(t.TemplateId, compatTemplate.Id, StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(
                viewModel.ExistingSandboxes,
                s => string.Equals(s.Id, outdatedSandbox.Id, StringComparison.OrdinalIgnoreCase));
            Assert.Contains(
                viewModel.ExistingSandboxes,
                s => string.Equals(s.Id, compatSandbox.Id, StringComparison.OrdinalIgnoreCase));

            HomeSandboxRowViewModel outdatedHomeRow = Assert.Single(viewModel.HomeSandboxes, r => r.SandboxId == outdatedSandbox.Id);
            Assert.True(outdatedHomeRow.IsOutdated);
            Assert.True(outdatedHomeRow.IsDotWarn);
            Assert.False(outdatedHomeRow.CanOpenFile);
            Assert.False(outdatedHomeRow.CanLaunch);
            Assert.False(viewModel.ShowHomeOutdatedComposerOverlay);
            Assert.True(viewModel.IsHomeComposerEnabled);

            // 5. NewSandboxWizard & Settings: template dropdowns exclude outdated templates.
            viewModel.OpenNewSandboxWizardCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.IsWizardOpen);
            Assert.DoesNotContain(
                viewModel.NewSandboxWizard.TemplateOptions,
                t => string.Equals(t.TemplateId, outdatedTemplate.Id, StringComparison.OrdinalIgnoreCase));
            Assert.Contains(
                viewModel.NewSandboxWizard.TemplateOptions,
                t => string.Equals(t.TemplateId, compatTemplate.Id, StringComparison.OrdinalIgnoreCase));
            viewModel.NewSandboxWizard.CancelCommand.Execute(null);
            PumpUi(window);

            Assert.DoesNotContain(
                viewModel.Settings.TemplateOptions,
                t => string.Equals(t.TemplateId, outdatedTemplate.Id, StringComparison.OrdinalIgnoreCase));
            Assert.Contains(
                viewModel.Settings.TemplateOptions,
                t => string.Equals(t.TemplateId, compatTemplate.Id, StringComparison.OrdinalIgnoreCase));

            // 6. Inspector: outdated sandbox remains selectable and browsable read-only with zero lockout.
            viewModel.NavigateInspectorCommand.Execute(null);
            PumpUi(window);

            InspectorSandboxOption outdatedInspectorOption = Assert.Single(
                viewModel.Inspector.Sandboxes,
                s => string.Equals(s.SandboxId, outdatedSandbox.Id, StringComparison.OrdinalIgnoreCase));
            viewModel.Inspector.SelectedSandbox = outdatedInspectorOption;
            await viewModel.Inspector.RefreshTelemetryAsync();
            viewModel.Inspector.SelectTabProcessTreeCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            Assert.Equal(outdatedSandbox.Id, viewModel.Inspector.SelectedSandbox?.SandboxId);
            Assert.Contains(
                viewModel.Inspector.PagedProcesses,
                static p => string.Equals(p.Record.ImageName, "legacy-sample.exe", StringComparison.Ordinal));
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task AllBaseImagesOutdatedShowsLockedHomeComposerAndClickableSidebarWarningWithoutForcingOnboarding()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        DateTimeOffset now = DateTimeOffset.UtcNow;

        var outdatedBaseImage = new BaseImageRecord(
            Id: "base-win11-v1-only",
            Name: "Windows 11 Pro (Legacy v1)",
            EditionName: "Windows 11 Pro",
            VhdxPath: @"C:\ProgramData\Sandvisor\base-images\base-win11-v1-only.vhdx",
            VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
            FileSizeBytes: 14L * 1024 * 1024 * 1024,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: now.AddDays(-20),
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.LegacyBaseImageFormatVersion);

        var outdatedTemplate = new SoftwareTemplateRecord(
            Id: "tpl-v1-only",
            Name: "Legacy Clean System",
            Description: "Outdated v1 sealed template",
            BaseImageId: outdatedBaseImage.Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-v1-only.vhdx",
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: now.AddDays(-20),
            UpdatedAtUtc: now.AddDays(-20),
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion);

        var outdatedSandbox = new SandboxProfile(
            Id: "sbx-v1-only",
            Name: "Legacy Work Sandbox",
            TemplateId: outdatedTemplate.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: @"C:\ProgramData\Sandvisor\sandboxes\sbx-v1-only\active.vhdx",
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(ProcessorCount: 4, MemoryLimitMb: 4096),
            Gpu: new GpuSettings(GpuMode.Default),
            Network: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: true,
            CreatedAtUtc: now.AddDays(-18),
            LastUsedAtUtc: now.AddDays(-10));

        var allOutdatedState = new SandvisorStateDocument(
            SchemaVersion: 1,
            Settings: new SandvisorGlobalSettings(
                DataRootPath: SandvisorConstants.DefaultDataRoot,
                EnableWarmStandby: true,
                DefaultTemplateId: outdatedTemplate.Id,
                UiLanguage: SandvisorLocalizer.EnglishLanguageCode,
                UiTheme: "light",
                OnboardingCompleted: false),
            BaseImages: [outdatedBaseImage],
            Templates: [outdatedTemplate],
            Sandboxes: [outdatedSandbox]);

        var backend = new RecordingBackendClient(allOutdatedState);
        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // Stays inside workspace (does NOT force onboarding) so the user can clean up outdated resources.
            Assert.False(viewModel.IsOnboardingActive);
            Assert.True(viewModel.IsWorkspaceVisible);

            // Home composer shows the centered outdated overlay and disables composer controls.
            Assert.True(viewModel.HasAllBaseImagesOutdated);
            Assert.False(viewModel.HasAllTemplatesOutdated);
            Assert.True(viewModel.IsHomeComposerLockedOutdated);
            Assert.True(viewModel.ShowHomeOutdatedComposerOverlay);
            Assert.False(viewModel.IsHomeComposerEnabled);
            Assert.Equal("Import a Windows 11 ISO and remove outdated images.", viewModel.HomeOutdatedOverlaySubtitle);
            HomeView homeView = FindSingleDescendant<HomeView>(window);
            Border? outdatedOverlay = homeView.FindControl<Border>("HomeOutdatedComposerOverlay");
            Assert.NotNull(outdatedOverlay);
            Assert.True(outdatedOverlay.IsEffectivelyVisible);

            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            CaptureIfRequested(window, captureDir, "outdated-home-all-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, captureDir, "outdated-home-all-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            PumpUi(window);

            // Live language switch updates Home outdated overlay copy cleanly.
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);
            Assert.Equal("请重新导入 Windows ISO 并清理旧镜像。", viewModel.HomeOutdatedOverlaySubtitle);
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            PumpUi(window);
            Assert.Equal("Import a Windows 11 ISO and remove outdated images.", viewModel.HomeOutdatedOverlaySubtitle);

            viewModel.NavigateFromHomeOutdatedOverlayCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.BaseImages, viewModel.CurrentSection);
            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);

            // Adaptive top-bar status displays amber warning pill + jump target to Base Images.
            Assert.True(viewModel.IsStandbyDotWarn);
            Assert.True(viewModel.IsTopBarStatusWarnPill);
            Assert.True(viewModel.HasSidebarJumpTarget);
            Assert.False(viewModel.HasNoSidebarJumpTarget);
            Assert.Equal(Loc.Instance.StandbyBaseImageOutdated, viewModel.StandbyStatusText);

            Button? topBarWarnButton = window.FindControl<Button>("TopBarStatusWarnButton");
            Assert.NotNull(topBarWarnButton);
            Assert.True(topBarWarnButton.IsEffectivelyVisible);

            viewModel.JumpToActiveSidebarOperationCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.BaseImages, viewModel.CurrentSection);

            // Creation gates are blocked across Templates and Sandboxes until a compatible v2 base image is imported.
            Assert.True(viewModel.Library.HasNoCompatibleBaseImages);
            Assert.False(viewModel.Library.HasCompatibleBaseImages);
            Assert.False(viewModel.Library.CanCreateTemplate);
            Assert.False(viewModel.Sandboxes.CanCreateNewSandbox);

            viewModel.Library.ToggleCreateTemplatePanelCommand.Execute(null);
            viewModel.OpenNewSandboxWizardCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.Library.IsCreateTemplateOpen);
            Assert.False(viewModel.IsWizardOpen);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task AsyncTemplateCreationShowsProgressCardSidebarJumpCancelAndCompletionFlow()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        DateTimeOffset now = DateTimeOffset.UtcNow;

        var baseImage = new BaseImageRecord(
            Id: "base-win11-v2-async",
            Name: "Windows 11 Pro (26300)",
            EditionName: "Windows 11 Pro",
            VhdxPath: @"C:\ProgramData\Sandvisor\base-images\base-win11-v2-async.vhdx",
            VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
            FileSizeBytes: 15L * 1024 * 1024 * 1024,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: now,
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);

        var sealedTemplate = new SoftwareTemplateRecord(
            Id: CleanTemplateId,
            Name: "Default Template",
            Description: "Clean Windows 11 Pro base layer",
            BaseImageId: baseImage.Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-clean-system.vhdx",
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        var existingDraft = new SoftwareTemplateRecord(
            Id: "tpl-draft-office",
            Name: "Office Review",
            Description: "Draft software template",
            BaseImageId: baseImage.Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-draft-office.vhdx",
            InstalledSoftware: ["LibreOffice"],
            IsSealedReadOnly: false,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        var initialState = new SandvisorStateDocument(
            SchemaVersion: 1,
            Settings: new SandvisorGlobalSettings(
                DataRootPath: SandvisorConstants.DefaultDataRoot,
                EnableWarmStandby: true,
                DefaultTemplateId: sealedTemplate.Id,
                UiLanguage: SandvisorLocalizer.EnglishLanguageCode,
                UiTheme: "light",
                OnboardingCompleted: true),
            BaseImages: [baseImage],
            Templates: [sealedTemplate, existingDraft],
            Sandboxes: []);

        var cancelPollGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var completePollGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        int createCallCount = 0;
        int completePollCount = 0;

        var backend = new RecordingBackendClient(initialState);
        backend.CustomHandler = async (request, ct) =>
        {
            if (request.Command == IpcCommands.CreateTemplate && request.CreateTemplate is not null)
            {
                createCallCount++;
                string targetName = request.CreateTemplate.Name;
                if (createCallCount == 1)
                {
                    return new IpcResponse(
                        request.RequestId,
                        Success: true,
                        State: backend.CurrentState,
                        TemplateBuildProgress: new BuildProgressInfo(
                            OperationId: "op-tpl-cancel-1",
                            Stage: "Completing first-boot Windows setup (this may take a few minutes)",
                            PercentComplete: 45,
                            IsCompleted: false,
                            StageKey: "TemplateStep.SpecializingWindows",
                            CompletedSteps:
                            [
                                new BuildStepProgress("TemplateStep.CreatingDiskDone", "Created template disk"),
                                new BuildStepProgress("TemplateStep.StagingGuestDone", "Staged sandbox guest components"),
                            ],
                            TargetName: targetName));
                }

                return new IpcResponse(
                    request.RequestId,
                    Success: true,
                    State: backend.CurrentState,
                    TemplateBuildProgress: new BuildProgressInfo(
                        OperationId: "op-tpl-complete-2",
                        Stage: "Staging sandbox guest components",
                        PercentComplete: 35,
                        IsCompleted: false,
                        StageKey: "TemplateStep.StagingGuest",
                        CompletedSteps:
                        [
                            new BuildStepProgress("TemplateStep.CreatingDiskDone", "Created template disk"),
                        ],
                        TargetName: targetName));
            }

            if (request.Command == IpcCommands.GetTemplateBuildProgress)
            {
                if (string.Equals(request.Name, "op-tpl-cancel-1", StringComparison.Ordinal))
                {
                    await cancelPollGate.Task.WaitAsync(ct);
                    return new IpcResponse(
                        request.RequestId,
                        Success: true,
                        State: backend.CurrentState,
                        TemplateBuildProgress: new BuildProgressInfo(
                            OperationId: "op-tpl-cancel-1",
                            Stage: "Completing first-boot Windows setup (this may take a few minutes)",
                            PercentComplete: 45,
                            IsCompleted: false,
                            StageKey: "TemplateStep.SpecializingWindows",
                            CompletedSteps:
                            [
                                new BuildStepProgress("TemplateStep.CreatingDiskDone", "Created template disk"),
                                new BuildStepProgress("TemplateStep.StagingGuestDone", "Staged sandbox guest components"),
                            ],
                            TargetName: "Dev Toolchain"));
                }

                if (string.Equals(request.Name, "op-tpl-complete-2", StringComparison.Ordinal))
                {
                    completePollCount++;
                    if (completePollCount == 1)
                    {
                        return new IpcResponse(
                            request.RequestId,
                            Success: true,
                            State: backend.CurrentState,
                            TemplateBuildProgress: new BuildProgressInfo(
                                OperationId: "op-tpl-complete-2",
                                Stage: "Completing first-boot Windows setup (this may take a few minutes)",
                                PercentComplete: 75,
                                IsCompleted: false,
                                StageKey: "TemplateStep.SpecializingWindows",
                                CompletedSteps:
                                [
                                    new BuildStepProgress("TemplateStep.CreatingDiskDone", "Created template disk"),
                                    new BuildStepProgress("TemplateStep.StagingGuestDone", "Staged sandbox guest components"),
                                ],
                                TargetName: "Dev Toolchain"));
                    }

                    await completePollGate.Task.WaitAsync(ct);

                    DateTimeOffset createdAt = DateTimeOffset.UtcNow;
                    var createdDraft = new SoftwareTemplateRecord(
                        Id: "tpl-dev-created",
                        Name: "Dev Toolchain",
                        Description: "Git and VS Code",
                        BaseImageId: baseImage.Id,
                        VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-dev-created.vhdx",
                        InstalledSoftware: [],
                        IsSealedReadOnly: false,
                        CreatedAtUtc: createdAt,
                        UpdatedAtUtc: createdAt,
                        TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

                    backend.UpdateState(s => s.Templates.Any(t => string.Equals(t.Id, createdDraft.Id, StringComparison.OrdinalIgnoreCase))
                        ? s
                        : s with { Templates = [.. s.Templates, createdDraft] });

                    return new IpcResponse(
                        request.RequestId,
                        Success: true,
                        State: backend.CurrentState,
                        Template: createdDraft,
                        TemplateBuildProgress: new BuildProgressInfo(
                            OperationId: "op-tpl-complete-2",
                            Stage: "Template is ready",
                            PercentComplete: 100,
                            IsCompleted: true,
                            StageKey: "TemplateStep.Ready",
                            CompletedSteps:
                            [
                                new BuildStepProgress("TemplateStep.CreatingDiskDone", "Created template disk"),
                                new BuildStepProgress("TemplateStep.StagingGuestDone", "Staged sandbox guest components"),
                                new BuildStepProgress("TemplateStep.SpecializingWindowsDone", "Completed first-boot Windows setup"),
                            ],
                            TargetName: createdDraft.Name,
                            TargetId: createdDraft.Id));
                }
            }

            if (request.Command == IpcCommands.CancelTemplateBuild)
            {
                return new IpcResponse(
                    request.RequestId,
                    Success: true,
                    State: backend.CurrentState,
                    TemplateBuildProgress: new BuildProgressInfo(
                        OperationId: request.Name ?? "op-tpl-cancel-1",
                        Stage: "Base image build was canceled",
                        PercentComplete: 0,
                        IsCompleted: true,
                        StageKey: "BuildStep.Canceled",
                        TargetName: "Dev Toolchain"));
            }

            return null;
        };

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Library.TemplateBuildPollInterval = TimeSpan.FromMilliseconds(20);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            viewModel.NavigateTemplatesCommand.Execute(null);
            PumpUi(window);

            // 1. Open Create Template modal and submit async build -> modal closes immediately, progress card appears.
            viewModel.Library.ToggleCreateTemplatePanelCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Library.IsCreateTemplateOpen);

            viewModel.Library.NewTemplateName = "Dev Toolchain";
            viewModel.Library.NewTemplateDescription = "Git and VS Code";
            await viewModel.Library.CreateTemplateCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.False(viewModel.Library.IsCreateTemplateOpen);
            Assert.True(viewModel.Library.HasTemplateBuildProgress);
            Assert.True(viewModel.Library.IsTemplateBuilding);
            Assert.False(viewModel.Library.CanCreateTemplate);
            Assert.True(viewModel.Library.CanCancelTemplateBuild);
            Assert.Equal(45, viewModel.Library.TemplateBuildProgressPercent);
            Assert.True(viewModel.Library.HasTemplateBuildSteps);
            Assert.Equal(3, viewModel.Library.TemplateBuildSteps.Count);
            Assert.True(viewModel.Library.TemplateBuildSteps[0].IsCompleted);
            Assert.True(viewModel.Library.TemplateBuildSteps[1].IsCompleted);
            Assert.True(viewModel.Library.TemplateBuildSteps[2].IsActive);
            Assert.Equal("Creating template \"Dev Toolchain\"", viewModel.Library.TemplateBuildProgressTitle);

            TemplatesView templatesView = FindSingleDescendant<TemplatesView>(window);
            Border? progressCard = templatesView.FindControl<Border>("TemplateBuildProgressCard");
            Button? newTemplateButton = templatesView.FindControl<Button>("NewTemplateButton");
            Button? cancelButton = templatesView.FindControl<Button>("CancelTemplateBuildButton");
            Assert.NotNull(progressCard);
            Assert.NotNull(newTemplateButton);
            Assert.NotNull(cancelButton);
            Assert.True(progressCard.IsEffectivelyVisible);
            Assert.False(newTemplateButton.IsEnabled);
            Assert.True(cancelButton.IsEffectivelyVisible);
            Assert.True(cancelButton.IsEnabled);

            // Capture visual proof screenshots (Light + Dark) of Templates with active progress card + Draft/Sealed rows.
            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, captureDir, "template-build-progress-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, captureDir, "template-build-progress-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            PumpUi(window);

            // 2. Adaptive top-bar status displays busy spinner pill "Creating template…" and jumps directly to Templates.
            Assert.True(viewModel.IsSidebarStatusBusy);
            Assert.True(viewModel.IsTopBarStatusBusyPill);
            Assert.True(viewModel.IsStandbyDotBlue);
            Assert.False(viewModel.IsStandbyDotWarn);
            Assert.True(viewModel.HasSidebarJumpTarget);
            Assert.Equal("Creating template…", viewModel.StandbyStatusText);

            Button? topBarBusyButton = window.FindControl<Button>("TopBarStatusBusyButton");
            Assert.NotNull(topBarBusyButton);
            Assert.True(topBarBusyButton.IsEffectivelyVisible);
            Assert.Contains(
                topBarBusyButton.GetVisualDescendants().OfType<Avalonia.Controls.Shapes.Arc>(),
                static a => a.IsEffectivelyVisible && a.Classes.Contains("OnboardingSpinner"));

            // Live language switch updates TemplateBuildProgressTitle, step checklist, and sidebar status cleanly.
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);
            Assert.Equal("正在创建模板“Dev Toolchain”", viewModel.Library.TemplateBuildProgressTitle);
            Assert.Equal("正在创建模板…", viewModel.StandbyStatusText);
            Assert.Equal("已创建模板磁盘", viewModel.Library.TemplateBuildSteps[0].DisplayText);

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            PumpUi(window);
            Assert.Equal("Creating template \"Dev Toolchain\"", viewModel.Library.TemplateBuildProgressTitle);
            Assert.Equal("Creating template…", viewModel.StandbyStatusText);

            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.Home, viewModel.CurrentSection);
            viewModel.JumpToActiveSidebarOperationCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.Templates, viewModel.CurrentSection);

            // 3. Cancel active build -> sends CancelTemplateBuild IPC, dismisses card, restores creation gate.
            viewModel.Notifications.Clear();
            await viewModel.Library.CancelTemplateBuildCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Contains(
                backend.SentRequests,
                r => r.Command == IpcCommands.CancelTemplateBuild && r.Name == "op-tpl-cancel-1");
            Assert.False(viewModel.Library.IsTemplateBuilding);
            Assert.False(viewModel.Library.HasTemplateBuildProgress);
            Assert.False(progressCard.IsEffectivelyVisible);
            Assert.True(viewModel.Library.CanCreateTemplate);
            Assert.True(newTemplateButton.IsEnabled);
            Assert.DoesNotContain(
                viewModel.Library.Templates,
                t => string.Equals(t.Name, "Dev Toolchain", StringComparison.Ordinal));
            Assert.Contains(
                viewModel.Notifications,
                n => !n.IsError && string.Equals(n.Body, Loc.Instance.LibraryTemplateBuildCanceledToast, StringComparison.Ordinal));

            // 4. Start second async build -> polls progress (35% -> 75% -> 100% completed), dismisses card, adds Draft row.
            viewModel.Notifications.Clear();
            viewModel.Library.ToggleCreateTemplatePanelCommand.Execute(null);
            viewModel.Library.NewTemplateName = "Dev Toolchain";
            viewModel.Library.NewTemplateDescription = "Git and VS Code";
            await viewModel.Library.CreateTemplateCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.False(viewModel.Library.IsCreateTemplateOpen);
            Assert.True(viewModel.Library.IsTemplateBuilding);
            Assert.InRange(viewModel.Library.TemplateBuildProgressPercent, 35, 75);

            DateTime pollDeadline = DateTime.UtcNow.AddSeconds(3);
            while (viewModel.Library.TemplateBuildProgressPercent < 75 && DateTime.UtcNow < pollDeadline)
            {
                await Task.Delay(15);
                PumpUi(window);
            }

            Assert.Equal(75, viewModel.Library.TemplateBuildProgressPercent);
            Assert.Contains(
                backend.SentRequests,
                r => r.Command == IpcCommands.GetTemplateBuildProgress && r.Name == "op-tpl-complete-2");

            completePollGate.TrySetResult(true);
            DateTime completeDeadline = DateTime.UtcNow.AddSeconds(3);
            while ((viewModel.Library.IsTemplateBuilding
                    || viewModel.Library.Templates.All(t => !string.Equals(t.Id, "tpl-dev-created", StringComparison.OrdinalIgnoreCase)))
                && DateTime.UtcNow < completeDeadline)
            {
                await Task.Delay(15);
                PumpUi(window);
            }

            PumpUi(window);

            Assert.False(viewModel.Library.IsTemplateBuilding);
            Assert.False(viewModel.Library.HasTemplateBuildProgress);
            Assert.False(progressCard.IsEffectivelyVisible);
            Assert.True(viewModel.Library.CanCreateTemplate);
            Assert.True(newTemplateButton.IsEnabled);

            TemplateItemViewModel createdRow = Assert.Single(
                viewModel.Library.Templates,
                t => string.Equals(t.Id, "tpl-dev-created", StringComparison.OrdinalIgnoreCase));
            Assert.Equal("Dev Toolchain", createdRow.Name);
            Assert.False(createdRow.IsSealedReadOnly);
            Assert.True(createdRow.IsDraft);
            Assert.False(createdRow.IsOutdated);
            Assert.True(createdRow.CanEdit);
            Assert.True(createdRow.CanSeal);
            Assert.True(createdRow.CanDelete);
            Assert.Contains(
                viewModel.Notifications,
                n => !n.IsError
                    && string.Equals(
                        n.Body,
                        Loc.FormatApp("Library.TemplateBuildReadyDraftToastFormat", "Dev Toolchain"),
                        StringComparison.Ordinal));
        }
        finally
        {
            cancelPollGate.TrySetCanceled();
            completePollGate.TrySetCanceled();
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task TemplateOnlyOutdatedLocksHomeWithCrispCopyPromotesNewTemplateCtaAndKeepsBaseImageAndInspectorNormal()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        DateTimeOffset now = DateTimeOffset.UtcNow;

        var compatBaseImage = new BaseImageRecord(
            Id: "base-win11-v2-compat",
            Name: "Windows 11 Pro (26300)",
            EditionName: "Windows 11 Pro",
            VhdxPath: @"C:\ProgramData\Sandvisor\base-images\base-win11-v2-compat.vhdx",
            VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
            FileSizeBytes: 15L * 1024 * 1024 * 1024,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: now.AddDays(-10),
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);

        var outdatedTemplate = new SoftwareTemplateRecord(
            Id: "tpl-v1-on-v2-base",
            Name: "Legacy Office Template",
            Description: "Outdated v1 template on compatible v2 base image",
            BaseImageId: compatBaseImage.Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-v1-on-v2-base.vhdx",
            InstalledSoftware: ["LibreOffice"],
            IsSealedReadOnly: true,
            CreatedAtUtc: now.AddDays(-9),
            UpdatedAtUtc: now.AddDays(-9),
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion);

        var outdatedSandbox = new SandboxProfile(
            Id: "sbx-v1-tpl-outdated",
            Name: "Legacy Review Lab",
            TemplateId: outdatedTemplate.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: @"C:\ProgramData\Sandvisor\sandboxes\sbx-v1-tpl-outdated\active.vhdx",
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(ProcessorCount: 4, MemoryLimitMb: 4096),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: true,
            CreatedAtUtc: now.AddDays(-8),
            LastUsedAtUtc: now.AddDays(-7));

        var templateOnlyOutdatedState = new SandvisorStateDocument(
            SchemaVersion: 1,
            Settings: new SandvisorGlobalSettings(
                DataRootPath: SandvisorConstants.DefaultDataRoot,
                EnableWarmStandby: true,
                DefaultTemplateId: outdatedTemplate.Id,
                UiLanguage: SandvisorLocalizer.EnglishLanguageCode,
                UiTheme: "light",
                OnboardingCompleted: true),
            BaseImages: [compatBaseImage],
            Templates: [outdatedTemplate],
            Sandboxes: [outdatedSandbox]);

        var backend = new RecordingBackendClient(templateOnlyOutdatedState);
        backend.SetTelemetry(
            outdatedSandbox.Id,
            new SandboxTelemetrySnapshot(
                SandboxId: outdatedSandbox.Id,
                SandboxName: outdatedSandbox.Name,
                IsRunning: false,
                CanOfflineScan: true,
                HasOfflineScan: false,
                LastOfflineScanUtc: null,
                Processes:
                [
                    new TelemetryProcessRecord(
                        ProcessId: 5120,
                        ParentProcessId: 1024,
                        ImageName: "legacy-review.exe",
                        ImagePath: @"C:\Users\admin\Desktop\legacy-review.exe",
                        CommandLine: "\"C:\\Users\\admin\\Desktop\\legacy-review.exe\" --audit",
                        StartedAtUtc: now.AddDays(-7),
                        ExitedAtUtc: now.AddDays(-7).AddMinutes(1),
                        ExitCode: 0,
                        IsAlive: false,
                        IsTrackedRoot: true),
                ],
                Files:
                [
                    new TelemetryFileEvent(
                        Sequence: 12,
                        TimestampUtc: now.AddDays(-7).AddSeconds(20),
                        Action: "Created",
                        Path: @"C:\Users\admin\AppData\Local\Temp\review-drop.bin",
                        ProcessName: "legacy-review.exe",
                        ProcessId: 5120,
                        SizeBytes: 1024,
                        CanExtract: true),
                ],
                Registry: [],
                Network: [],
                LastSequence: 12));

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

            // 1. Base Images: compatible v2 base image stays healthy (green dot, normal delete protection).
            viewModel.NavigateBaseImagesCommand.Execute(null);
            PumpUi(window);

            BaseImageItemViewModel baseImgItem = Assert.Single(
                viewModel.Library.BaseImages,
                b => string.Equals(b.Id, compatBaseImage.Id, StringComparison.OrdinalIgnoreCase));
            Assert.False(baseImgItem.IsOutdated);
            Assert.True(baseImgItem.IsDotOn);
            Assert.False(baseImgItem.IsDotWarn);
            Assert.True(baseImgItem.IsSubtitleNormal);
            Assert.False(baseImgItem.IsSubtitleWarn);
            Assert.Equal(1, baseImgItem.DependentTemplateCount);
            Assert.False(baseImgItem.CanDelete);
            Assert.Equal(Loc.Instance.LibraryDeleteBaseImageBlockedTooltip, baseImgItem.DeleteTooltip);
            Assert.True(viewModel.Library.HasCompatibleBaseImages);
            Assert.False(viewModel.Library.HasNoCompatibleBaseImages);

            // 2. Templates: outdated v1 template is delete-only; NewTemplateButton promotes to BtnPrimary CTA.
            viewModel.NavigateTemplatesCommand.Execute(null);
            PumpUi(window);

            TemplateItemViewModel outdatedTplItem = Assert.Single(
                viewModel.Library.Templates,
                t => string.Equals(t.Id, outdatedTemplate.Id, StringComparison.OrdinalIgnoreCase));
            Assert.True(outdatedTplItem.IsOutdated);
            Assert.True(outdatedTplItem.IsDotWarn);
            Assert.False(outdatedTplItem.IsDotOn);
            Assert.True(outdatedTplItem.IsSubtitleWarn);
            Assert.False(outdatedTplItem.CanEdit);
            Assert.False(outdatedTplItem.CanClone);
            Assert.False(outdatedTplItem.CanSeal);
            Assert.True(outdatedTplItem.CanDelete);

            Assert.True(viewModel.Library.CanCreateTemplate);
            Assert.False(viewModel.Library.HasCompatibleTemplates);
            Assert.True(viewModel.Library.IsNewTemplatePrimaryCta);
            Assert.False(viewModel.Library.IsNewTemplateSecondaryCta);

            TemplatesView templatesView = FindSingleDescendant<TemplatesView>(window);
            Button? newTemplateButton = templatesView.FindControl<Button>("NewTemplateButton");
            Assert.NotNull(newTemplateButton);
            Assert.True(newTemplateButton.IsEffectivelyVisible);
            Assert.True(newTemplateButton.IsEnabled);
            Assert.Contains("BtnPrimary", newTemplateButton.Classes);
            Assert.DoesNotContain("BtnSecondary", newTemplateButton.Classes);

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, captureDir, "outdated-templates-only-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, captureDir, "outdated-templates-only-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            PumpUi(window);

            // 3. Home: locked overlay with template-only crisp copy (EN + ZH) and CTA jumping to Templates (NOT BaseImages).
            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);

            Assert.False(viewModel.IsOnboardingActive);
            Assert.True(viewModel.IsWorkspaceVisible);
            Assert.False(viewModel.HasAllBaseImagesOutdated);
            Assert.True(viewModel.HasAllTemplatesOutdated);
            Assert.True(viewModel.IsHomeComposerLockedOutdated);
            Assert.True(viewModel.ShowHomeOutdatedComposerOverlay);
            Assert.False(viewModel.IsHomeComposerEnabled);
            Assert.Equal(Loc.Instance.HomeOutdatedTemplatesOverlayTitle, viewModel.HomeOutdatedOverlayTitle);
            Assert.Equal("Create a new template and remove outdated ones.", viewModel.HomeOutdatedOverlaySubtitle);
            Assert.Equal(Loc.Instance.HomeOutdatedTemplatesOverlayAction, viewModel.HomeOutdatedOverlayActionText);

            HomeView homeView = FindSingleDescendant<HomeView>(window);
            Border? outdatedOverlay = homeView.FindControl<Border>("HomeOutdatedComposerOverlay");
            Assert.NotNull(outdatedOverlay);
            Assert.True(outdatedOverlay.IsEffectivelyVisible);

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, captureDir, "outdated-home-templates-only-en-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, captureDir, "outdated-home-templates-only-en-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            PumpUi(window);

            // Live language switch EN -> ZH -> EN updates overlay subtitle and sidebar warning text cleanly.
            viewModel.Settings.SelectedLanguageOption = Assert.Single(
                viewModel.Settings.LanguageOptions,
                static l => string.Equals(l.Code, SandvisorLocalizer.SimplifiedChineseLanguageCode, StringComparison.Ordinal));
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            PumpUi(window);
            Assert.Equal("请新建软件模板并清理过旧模板。", viewModel.HomeOutdatedOverlaySubtitle);
            Assert.Equal("软件模板需更新", viewModel.StandbyStatusText);

            CaptureIfRequested(window, captureDir, "outdated-home-templates-only-zh-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, captureDir, "outdated-home-templates-only-zh-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Settings.SelectedLanguageOption = Assert.Single(
                viewModel.Settings.LanguageOptions,
                static l => string.Equals(l.Code, SandvisorLocalizer.EnglishLanguageCode, StringComparison.Ordinal));
            await viewModel.Settings.WaitForPendingSaveAsync();
            viewModel.Notifications.Clear();
            PumpUi(window);
            Assert.Equal("Create a new template and remove outdated ones.", viewModel.HomeOutdatedOverlaySubtitle);
            Assert.Equal("Templates outdated", viewModel.StandbyStatusText);

            viewModel.NavigateFromHomeOutdatedOverlayCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.Templates, viewModel.CurrentSection);

            // 4. Sidebar status shows amber "Templates outdated" and clicking jumps to Templates.
            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);

            Assert.False(viewModel.IsSidebarStatusBusy);
            Assert.True(viewModel.IsStandbyDotWarn);
            Assert.False(viewModel.IsStandbyDotOn);
            Assert.False(viewModel.IsStandbyDotBlue);
            Assert.True(viewModel.HasSidebarJumpTarget);
            Assert.False(viewModel.HasNoSidebarJumpTarget);
            Assert.Equal(Loc.Instance.StandbyTemplatesOutdated, viewModel.StandbyStatusText);
            Assert.Equal("Templates outdated", viewModel.StandbyStatusText);

            Button? topBarWarnButton = window.FindControl<Button>("TopBarStatusWarnButton");
            Assert.NotNull(topBarWarnButton);
            Assert.True(topBarWarnButton.IsEffectivelyVisible);
            Assert.Contains(
                topBarWarnButton.GetVisualDescendants().OfType<SvgIcon>(),
                static icon => icon.IsEffectivelyVisible && icon.Kind == IconKind.AlertTriangle);

            viewModel.JumpToActiveSidebarOperationCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.Templates, viewModel.CurrentSection);

            // 5. Inspector: outdated sandbox remains browsable read-only with normal telemetry and zero extra outdated text.
            viewModel.NavigateInspectorCommand.Execute(null);
            PumpUi(window);

            InspectorSandboxOption outdatedInspectorOption = Assert.Single(
                viewModel.Inspector.Sandboxes,
                s => string.Equals(s.SandboxId, outdatedSandbox.Id, StringComparison.OrdinalIgnoreCase));
            viewModel.Inspector.SelectedSandbox = outdatedInspectorOption;
            await viewModel.Inspector.RefreshTelemetryAsync();
            viewModel.Inspector.SelectTabProcessTreeCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            Assert.Equal(outdatedSandbox.Id, viewModel.Inspector.SelectedSandbox?.SandboxId);
            Assert.Contains(
                viewModel.Inspector.PagedProcesses,
                static p => string.Equals(p.Record.ImageName, "legacy-review.exe", StringComparison.Ordinal));

            InspectorView inspectorView = FindSingleDescendant<InspectorView>(window);
            List<string> visibleInspectorTexts = inspectorView.GetVisualDescendants()
                .OfType<TextBlock>()
                .Where(static tb => tb.IsEffectivelyVisible && !string.IsNullOrWhiteSpace(tb.Text))
                .Select(static tb => tb.Text!.Trim())
                .ToList();
            Assert.DoesNotContain(
                visibleInspectorTexts,
                static t => t.Contains("outdated", StringComparison.OrdinalIgnoreCase)
                    || t.Contains("版本过旧", StringComparison.Ordinal));
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task TemplateSoftwareStoreModalEnforcesFixedHeightHeaderAndRendersAllStatesInLightAndDark()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        DateTimeOffset now = DateTimeOffset.UtcNow;
        byte[] samplePng = Convert.FromBase64String(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==");
        string samplePngBase64 = Convert.ToBase64String(samplePng);

        SandvisorStateDocument baseSeed = CreateSeedState("zh-CN");
        var editableTemplate = new SoftwareTemplateRecord(
            Id: "tpl-store-edit",
            Name: "通用开发模板",
            Description: "Editable template with pre-installed software",
            BaseImageId: baseSeed.BaseImages[0].Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-store-edit.vhdx",
            InstalledSoftware: ["Google Chrome", "VS Code", "Git", "7-Zip", "内部测试客户端"],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion,
            SoftwareInventory:
            [
                new TemplateSoftwareEntry("Google Chrome", "Google.Chrome", "134.0.1", "Google LLC", "browser", TemplateSoftwareSource.Store, IconKey: "google-chrome"),
                new TemplateSoftwareEntry("VS Code", "Microsoft.VisualStudioCode", "1.98.0", "Microsoft", "dev", TemplateSoftwareSource.Store, IconKey: "vscode"),
                new TemplateSoftwareEntry("Git", "Git.Git", "2.48.0", "Git", "dev", TemplateSoftwareSource.Store, IconKey: "git"),
                new TemplateSoftwareEntry("7-Zip", "7zip.7zip", "24.09", "Igor Pavlov", "util", TemplateSoftwareSource.Store, IconKey: "7zip"),
                new TemplateSoftwareEntry("内部测试客户端", null, "2.3.1", "Internal Corp", null, TemplateSoftwareSource.Manual, IconKey: "guest-internal1", NeedsLightBackdrop: true),
                new TemplateSoftwareEntry("Microsoft Edge", "Microsoft.Edge", "135.0.0", "Microsoft", "builtin", TemplateSoftwareSource.Manual),
            ],
            SoftwareInventoryScannedAtUtc: now);

        // Give devTemplate (which has dependent sandbox devSandbox -> read-only!) an inventory too.
        SoftwareTemplateRecord readOnlyDevTemplate = baseSeed.Templates[1] with
        {
            SoftwareInventory =
            [
                new TemplateSoftwareEntry("VS Code", "Microsoft.VisualStudioCode", "1.98.0", "Microsoft", "dev", TemplateSoftwareSource.Store, IconKey: "vscode"),
                new TemplateSoftwareEntry("Python 3.12", "Python.Python.3.12", "3.12.7", "Python", "dev", TemplateSoftwareSource.Store, IconKey: "python"),
            ],
            SoftwareInventoryScannedAtUtc = now,
        };

        SandvisorStateDocument state = baseSeed with
        {
            Templates = [baseSeed.Templates[0], readOnlyDevTemplate, editableTemplate],
        };

        var backend = new RecordingBackendClient(state, CreateSeedRunning())
        {
            CustomHandler = (req, _) =>
            {
                if (string.Equals(req.Command, IpcCommands.GetTemplateSoftwareIcons, StringComparison.OrdinalIgnoreCase))
                {
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        req.RequestId,
                        Success: true,
                        TemplateSoftwareIcons: new TemplateSoftwareIconsResponse(
                            req.TemplateId ?? string.Empty,
                            [
                                new TemplateSoftwareIconEntry("guest-internal1", samplePngBase64, NeedsLightBackdrop: true),
                                new TemplateSoftwareIconEntry("google-chrome", samplePngBase64, NeedsLightBackdrop: false),
                            ])));
                }

                return Task.FromResult<IpcResponse?>(null);
            },
        };

        string isolatedCacheDir = Path.Combine(Path.GetTempPath(), $"SandvisorUiCatalogTest_{Guid.NewGuid():N}");
        Directory.CreateDirectory(isolatedCacheDir);
        string isolatedWingetDir = Path.Combine(isolatedCacheDir, "winget-index");
        Directory.CreateDirectory(isolatedWingetDir);

        // Seed a realistic local index.db + cached merged WinGet YAML for Google.Chrome so the
        // headless test exercises and renders the full UniGetUI-style Detail Drawer offline.
        SQLitePCL.Batteries_V2.Init();
        byte[] fakeChromeHash = Enumerable.Repeat((byte)0xAA, 32).ToArray();
        string seededIndexDbPath = Path.Combine(isolatedWingetDir, "index.db");
        using (var conn = new SqliteConnection($"Data Source={seededIndexDbPath};Pooling=false"))
        {
            conn.Open();
            using SqliteCommand cmd = conn.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE packages (
                    id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    moniker TEXT,
                    latest_version TEXT,
                    hash BLOB
                );
                INSERT INTO packages VALUES ('Google.Chrome', 'Google Chrome', 'chrome', '135.0.7049.85', @h);
                """;
            cmd.Parameters.Add("@h", SqliteType.Blob).Value = fakeChromeHash;
            cmd.ExecuteNonQuery();
        }

        string seededManifestDir = Path.Combine(isolatedWingetDir, "manifests");
        Directory.CreateDirectory(seededManifestDir);
        File.WriteAllText(
            Path.Combine(seededManifestDir, "google-chrome_aaaaaaaaaaaaaaaa.yaml"),
            """
            PackageIdentifier: Google.Chrome
            PackageVersion: 135.0.7049.85
            PackageLocale: en-US
            Publisher: Google LLC
            Author: Google LLC
            PackageName: Google Chrome
            PackageUrl: https://www.google.com/chrome/
            License: Freeware
            LicenseUrl: https://www.google.com/chrome/terms/
            ShortDescription: The Fast & Secure Web Browser Built to be Yours
            Description: Google Chrome is a fast, simple, and secure web browser built for the modern web.
            ReleaseDate: 2026-10-15
            ReleaseNotes: "- Security fixes and V8 performance improvements.\n- Updated Blink rendering engine."
            ReleaseNotesUrl: https://chromereleases.googleblog.com/
            Scope: machine
            Tags:
            - browser
            - web
            - chromium
            Localization:
            - PackageLocale: zh-CN
              ShortDescription: 快速安全的网络浏览器，专为您而打造
              Description: Google Chrome 是一款快速、简洁且安全的现代网页浏览器，内置多进程沙箱与自动安全更新。
              Tags:
              - 浏览器
              - 网页
              - Chromium
            Installers:
            - Architecture: x64
              InstallerType: msi
              InstallerSha256: 8f91e7a2b5c4d3e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0
              InstallerUrl: https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi
            """);

        using var isolatedIndex = new WingetIndexReader(
            cacheDirectory: isolatedWingetDir,
            requireMicrosoftSignature: false);
        var isolatedFeed = new CatalogFeedClient(cacheDirectory: Path.Combine(isolatedCacheDir, "store-catalog"));
        using var isolatedCatalog = new SoftwareCatalogService(
            backend,
            isolatedFeed,
            isolatedIndex,
            disableNetworkForTesting: true);

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail, softwareCatalog: isolatedCatalog);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false)
        {
            Width = 1160,
            Height = 700,
        };

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            viewModel.CurrentSection = NavigationSection.Templates;
            PumpUi(window);

            // 1. Verify TemplatesView micro-icon strip & CreateTemplate checkbox default UNCHECKED!
            TemplateItemViewModel editRow = Assert.Single(viewModel.Library.Templates, t => t.Id == editableTemplate.Id);
            Assert.True(editRow.HasSoftwarePreviewIcons);
            Assert.Equal(4, editRow.SoftwarePreviewIcons.Count);
            Assert.True(editRow.HasSoftwareOverflow);
            Assert.Equal("+1", editRow.SoftwareOverflowText);
            Assert.True(editRow.CanOpenSoftwareModal);

            CaptureIfRequested(window, captureDir, "templates-with-micro-icons-light.png");

            viewModel.Library.ToggleCreateTemplatePanelCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.Library.OpenStoreAfterCreateTemplate);
            CaptureIfRequested(window, captureDir, "create-template-modal-unchecked-light.png");
            viewModel.Library.CloseCreateTemplatePanelCommand.Execute(null);
            PumpUi(window);

            // 2. Open Software Store modal on editable template & assert STRICT FIXED HEIGHT & HEADER across ALL modes!
            viewModel.OpenTemplateSoftwareModal(editableTemplate.Id, preferInventoryTab: false);
            PumpUi(window);

            Assert.True(viewModel.IsTemplateSoftwareModalOpen);
            Assert.Equal(TemplateSoftwareModalMode.Store, viewModel.TemplateSoftwareModal.Mode);

            Border modalCard = window.GetVisualDescendants().OfType<Border>().Single(b => b.Name == "TemplateSoftwareModalCard");
            Border modalHeader = window.GetVisualDescendants().OfType<Border>().Single(b => b.Name == "TemplateSoftwareModalHeader");
            Border modalFooter = window.GetVisualDescendants().OfType<Border>().Single(b => b.Name == "TemplateSoftwareModalFooter");
            SoftwareStoreViewModel store = viewModel.TemplateSoftwareModal.Store;

            double storeCardHeight = modalCard.Bounds.Height;
            double storeHeaderHeight = modalHeader.Bounds.Height;

            Assert.InRange(storeHeaderHeight, 55.5, 56.5);
            Assert.InRange(storeCardHeight, 609.0, 611.0); // MaxHeight=610 strictly filled at 1160x700, like the Add App wizard.

            // The footer stays in place while nothing is selected, so picking the first app moves nothing.
            Assert.True(modalFooter.IsVisible);
            Button installButton = window.GetVisualDescendants().OfType<Button>().Single(b => b.Name == "InstallSelectedButton");
            Assert.False(installButton.IsEffectivelyEnabled);

            Assert.Equal(11, store.CategoryTabs.Count);
            Assert.True(store.CuratedApps.Count >= 200);
            Assert.NotEmpty(store.Rows);

            // Verify Tier 3 -> Tier 1 fallback on Store tab: Google Chrome is installed in this template and has
            // a guest-extracted icon even with remote catalog network disabled.
            StoreAppCardViewModel chromeCard = Assert.Single(viewModel.TemplateSoftwareModal.Store.CuratedApps, c => c.WingetId == "Google.Chrome");
            Assert.True(chromeCard.IsInstalled);
            Assert.False(chromeCard.CanSelect);
            Assert.Equal("134.0.1", chromeCard.InstalledVersion);
            Assert.NotNull(chromeCard.IconBitmap);

            // Verify Right Slide-Over Package Detail Drawer (Curated app + full WinGet manifest metadata + Escape closes drawer BEFORE modal!).
            viewModel.TemplateSoftwareModal.Store.OpenCardDetailCommand.Execute(chromeCard);
            for (int wait = 0; wait < 40 && viewModel.TemplateSoftwareModal.Store.DetailDrawer.IsLoading; wait++)
            {
                await Task.Delay(15);
                PumpUi(window);
            }

            PumpUi(window);
            Assert.True(viewModel.TemplateSoftwareModal.Store.IsDetailDrawerOpen);
            Assert.False(viewModel.TemplateSoftwareModal.Store.DetailDrawer.IsLoading);
            Assert.False(viewModel.TemplateSoftwareModal.Store.DetailDrawer.LoadFailed);
            Assert.Equal("Google.Chrome", viewModel.TemplateSoftwareModal.Store.DetailDrawer.WingetId);
            Assert.Equal("快速安全的网络浏览器，专为您而打造", viewModel.TemplateSoftwareModal.Store.DetailDrawer.ShortDescription);
            Assert.Equal("Freeware", viewModel.TemplateSoftwareModal.Store.DetailDrawer.License);
            Assert.Equal("msi", viewModel.TemplateSoftwareModal.Store.DetailDrawer.InstallerType);
            Assert.Equal("x64", viewModel.TemplateSoftwareModal.Store.DetailDrawer.Architecture);
            Assert.Equal("machine", viewModel.TemplateSoftwareModal.Store.DetailDrawer.Scope);
            Assert.Equal("2026-10-15", viewModel.TemplateSoftwareModal.Store.DetailDrawer.ReleaseDate);
            Assert.True(viewModel.TemplateSoftwareModal.Store.DetailDrawer.HasInstallerSha256);
            Assert.True(viewModel.TemplateSoftwareModal.Store.DetailDrawer.HasReleaseNotes);
            Assert.True(viewModel.TemplateSoftwareModal.Store.DetailDrawer.HasTags);
            Assert.True(viewModel.TemplateSoftwareModal.Store.DetailDrawer.ShowInstalledCheck);
            Assert.True(viewModel.TemplateSoftwareModal.Store.DetailDrawer.ShowUninstallAction);
            CaptureIfRequested(window, captureDir, "software-store-modal-detail-drawer-light.png");

            // Switching to Dark theme while Detail Drawer is open confirms dark drawer polish + CornerRadius fit.
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "software-store-modal-detail-drawer-dark.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);

            // First Escape closes Detail Drawer ONLY; modal stays open.
            window.KeyPressQwerty(PhysicalKey.Escape, RawInputModifiers.None);
            PumpUi(window);
            Assert.False(viewModel.TemplateSoftwareModal.Store.IsDetailDrawerOpen);
            Assert.True(viewModel.IsTemplateSoftwareModalOpen);

            // Verify Manual installed app opens Detail Drawer in local-metadata mode (no WinGet lookup, Editor desktop action visible).
            InventoryAppItemViewModel manualInventoryRow = Assert.Single(viewModel.TemplateSoftwareModal.FilteredInventoryApps, i => i.IsManual);
            viewModel.TemplateSoftwareModal.OpenInventoryItemDetailCommand.Execute(manualInventoryRow);
            PumpUi(window);
            Assert.True(viewModel.TemplateSoftwareModal.Store.IsDetailDrawerOpen);
            Assert.True(viewModel.TemplateSoftwareModal.Store.DetailDrawer.IsManualApp);
            Assert.False(viewModel.TemplateSoftwareModal.Store.DetailDrawer.IsLoading);
            Assert.False(viewModel.TemplateSoftwareModal.Store.DetailDrawer.HasManifestWebUrl);
            Assert.True(viewModel.TemplateSoftwareModal.Store.DetailDrawer.ShowUninstallAction);

            // Uninstalling works the same for every app: the user is sent to the Windows desktop.
            viewModel.TemplateSoftwareModal.Store.UninstallDetailAppCommand.Execute(null);
            PumpUi(window);
            Assert.Equal($"卸载“{manualInventoryRow.DisplayName}”", viewModel.ActiveDialog!.Title);
            viewModel.ActiveDialog.ExecuteCancelCommand.Execute(null);
            PumpUi(window);

            // Switching tabs (Store -> Inventory) must automatically close the open Detail Drawer.
            viewModel.TemplateSoftwareModal.SelectInventoryTabCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.TemplateSoftwareModal.Store.IsDetailDrawerOpen);

            // Verify Windows built-in app opens Detail Drawer in local-metadata mode (no WinGet lookup or broken GitHub link).
            InventoryAppItemViewModel builtInRow = Assert.Single(viewModel.TemplateSoftwareModal.BuiltInInventoryApps);
            viewModel.TemplateSoftwareModal.OpenInventoryItemDetailCommand.Execute(builtInRow);
            PumpUi(window);
            Assert.True(viewModel.TemplateSoftwareModal.Store.IsDetailDrawerOpen);
            Assert.True(viewModel.TemplateSoftwareModal.Store.DetailDrawer.IsBuiltInApp);
            Assert.False(viewModel.TemplateSoftwareModal.Store.DetailDrawer.IsLoading);
            Assert.False(viewModel.TemplateSoftwareModal.Store.DetailDrawer.HasManifestWebUrl);
            Assert.False(viewModel.TemplateSoftwareModal.Store.DetailDrawer.ShowUninstallAction);
            viewModel.TemplateSoftwareModal.SelectStoreTabCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.TemplateSoftwareModal.Store.IsDetailDrawerOpen);

            // The same app found through the search cannot be uninstalled either.
            store.SearchQuery = builtInRow.WingetId!;
            PumpUi(window);
            store.OpenCardDetailCommand.Execute(store.TypedPackage);
            Assert.True(store.DetailDrawer.ShowInstalledCheck);
            Assert.False(store.DetailDrawer.ShowUninstallAction);
            store.SearchQuery = string.Empty;
            viewModel.TemplateSoftwareModal.SelectInventoryTabCommand.Execute(null);
            viewModel.TemplateSoftwareModal.SelectStoreTabCommand.Execute(null);
            PumpUi(window);

            // Picking an app must not rebuild the rows, or the list would jump.
            StoreFeedRow[] rowsBeforeSelect = [.. store.Rows];
            store.ToggleCardCommand.Execute(Assert.Single(store.CuratedApps, c => c.WingetId == "Mozilla.Firefox"));
            PumpUi(window);
            Assert.True(installButton.IsEffectivelyEnabled);
            Assert.Equal(rowsBeforeSelect, store.Rows);
            store.ClearSelectionCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(rowsBeforeSelect, store.Rows);

            // Verify Editor Desktop button prominence (BtnSecondary + InfoTip) and strict separation between
            // background maintenance VM running vs. actual Editor Desktop RDP window open!
            Button openDesktopButton = window.GetVisualDescendants().OfType<Button>().Single(b => b.Name == "OpenEditorDesktopButton");
            Border editorDesktopInfoTip = window.GetVisualDescendants().OfType<Border>().Single(b => b.Name == "EditorDesktopInfoTip");
            Border rdpActiveBanner = window.GetVisualDescendants().OfType<Border>().Single(b => b.Name == "RdpActiveBanner");
            Button inventoryRefreshButton = window.GetVisualDescendants().OfType<Button>().Single(b => b.Name == "InventoryRefreshFromVmButton");
            Assert.Contains("BtnSecondary", openDesktopButton.Classes);
            Assert.True(openDesktopButton.IsVisible);
            Assert.True(editorDesktopInfoTip.IsVisible);
            Assert.False(rdpActiveBanner.IsVisible);
            Assert.False(viewModel.TemplateSoftwareModal.ShowToolbarRefreshInventoryButton);

            string maintSandboxId = $"maint-{editableTemplate.Id}";
            var maintRunning = new RunningSandboxInfo(
                SandboxId: maintSandboxId,
                ComputeSystemId: "vm-maint-store",
                Name: editableTemplate.Name,
                LifecycleMode: LifecycleMode.Persistent,
                State: SandboxInstanceState.Maintenance,
                ActiveWindowCount: 0,
                ActiveProcessCount: 1,
                LocalRdpTunnelPort: 54321,
                BorderAccentHex: "#0A6CD6",
                GuestUsername: SandvisorConstants.DefaultGuestUsername,
                ProtectedPasswordBase64: string.Empty,
                StartedAtUtc: now,
                UseFullDesktopRdp: true,
                NetworkMode: NetworkIsolationMode.InternetOnly,
                MaintenanceTemplateId: editableTemplate.Id);
            backend.SetRunningSandboxes([.. CreateSeedRunning(), maintRunning]);
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 1) Maintenance VM running in background with NO open RDP window: banner stays hidden, Templates row says
            // "后台编辑中", and Inventory tab exposes the fallback "Refresh list" toolbar button so users can rescan!
            Assert.True(viewModel.TemplateSoftwareModal.IsMaintenanceOpen);
            Assert.False(viewModel.TemplateSoftwareModal.IsEditorDesktopOpen);
            Assert.False(viewModel.TemplateSoftwareModal.ShowRdpActiveBanner);
            Assert.True(viewModel.TemplateSoftwareModal.ShowToolbarRefreshInventoryButton);
            Assert.False(rdpActiveBanner.IsVisible);
            Assert.True(editRow.IsMaintenanceOpen);
            Assert.False(editRow.IsEditorDesktopOpen);
            Assert.Equal(Loc.Instance.LibraryTemplateMaintenanceRunningStatus, editRow.SubtitleText);
            CaptureIfRequested(window, captureDir, "software-store-modal-maint-bg-no-rdp-light.png");

            viewModel.TemplateSoftwareModal.SelectInventoryTabCommand.Execute(null);
            PumpUi(window);
            Assert.True(inventoryRefreshButton.IsVisible);
            CaptureIfRequested(window, captureDir, "software-store-modal-inventory-maint-bg-light.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "software-store-modal-inventory-maint-bg-dark.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            viewModel.TemplateSoftwareModal.SelectStoreTabCommand.Execute(null);
            PumpUi(window);

            // 2) Full-desktop RDP window opens (WindowCountChanged 1): banner appears immediately, toolbar Refresh button
            // hides (no duplicate button), and Templates row says "编辑桌面已打开".
            rail.EmitWindowCount(maintSandboxId, 1);
            PumpUi(window);
            Assert.True(viewModel.TemplateSoftwareModal.IsEditorDesktopOpen);
            Assert.True(viewModel.TemplateSoftwareModal.ShowRdpActiveBanner);
            Assert.False(viewModel.TemplateSoftwareModal.ShowToolbarRefreshInventoryButton);
            Assert.True(rdpActiveBanner.IsVisible);
            Assert.False(inventoryRefreshButton.IsVisible);
            Assert.True(editRow.IsEditorDesktopOpen);
            Assert.Equal(Loc.Instance.LibraryTemplateEditingStatus, editRow.SubtitleText);
            CaptureIfRequested(window, captureDir, "software-store-modal-rdp-open-light.png");

            // 3) Full-desktop RDP window closes while maintenance VM stays running (WindowCountChanged 0):
            // banner disappears immediately and Templates row switches back to "后台编辑中".
            rail.EmitWindowCount(maintSandboxId, 0);
            PumpUi(window);
            Assert.True(viewModel.TemplateSoftwareModal.IsMaintenanceOpen);
            Assert.False(viewModel.TemplateSoftwareModal.IsEditorDesktopOpen);
            Assert.False(viewModel.TemplateSoftwareModal.ShowRdpActiveBanner);
            Assert.True(viewModel.TemplateSoftwareModal.ShowToolbarRefreshInventoryButton);
            Assert.False(rdpActiveBanner.IsVisible);
            Assert.False(editRow.IsEditorDesktopOpen);
            Assert.Equal(Loc.Instance.LibraryTemplateMaintenanceRunningStatus, editRow.SubtitleText);

            // 4a) Unexpected server-initiated disconnect (reason=3, e.g. RdpIdd crash) while elevated must emit an error
            // toast and must NOT pop up the "Seal now?" modal.
            viewModel.UnexpectedDisconnectReprobeDelay = TimeSpan.FromMilliseconds(20);
            viewModel.Notifications.Clear();
            rail.EmitWindowCount(maintSandboxId, 1);
            PumpUi(window);
            rail.EmitSessionDisconnected(maintSandboxId, disconnectReason: 3, extendedDisconnectReason: 0);
            await Task.Delay(100);
            PumpUi(window);
            Assert.False(viewModel.TemplateSoftwareModal.ShowRdpActiveBanner);
            Assert.False(viewModel.HasActiveDialog);
            Assert.Contains(viewModel.Notifications, n => n.Severity == ToastSeverity.Error && n.Title == editableTemplate.Name);

            // 4b) Unprivileged client parity: when HasAdminAccess == false, GetStatus omits maint-* from RunningSandboxes
            // and reports HasActiveTemplateMaintenance == true instead; unexpected disconnect must STILL emit an error toast!
            bool previousAdminAccess = backend.HasAdminAccess;
            viewModel.Notifications.Clear();
            backend.HasAdminAccess = false;
            backend.HasActiveTemplateMaintenance = true;
            backend.SetRunningSandboxes(CreateSeedRunning());
            rail.EmitWindowCount(maintSandboxId, 1);
            PumpUi(window);
            rail.EmitSessionDisconnected(maintSandboxId, disconnectReason: 3, extendedDisconnectReason: 0);
            await Task.Delay(100);
            PumpUi(window);
            Assert.False(viewModel.HasActiveDialog);
            Assert.Contains(viewModel.Notifications, n => n.Severity == ToastSeverity.Error && n.Title == editableTemplate.Name);
            backend.HasAdminAccess = previousAdminAccess;
            backend.HasActiveTemplateMaintenance = null;
            backend.SetRunningSandboxes([.. CreateSeedRunning(), maintRunning]);
            await viewModel.RefreshStateAsync();
            viewModel.Notifications.Clear();
            PumpUi(window);

            // Capture Dark theme with prominent Editor Desktop button + InfoTip + active RDP banner!
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            rail.EmitWindowCount(maintSandboxId, 1);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "software-store-modal-rdp-open-dark.png");
            rail.EmitWindowCount(maintSandboxId, 0);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "software-store-modal-maint-bg-no-rdp-dark.png");
            viewModel.CloseTemplateSoftwareModal();
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "templates-maint-bg-no-rdp-dark.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "templates-maint-bg-no-rdp-light.png");
            backend.SetRunningSandboxes(CreateSeedRunning());
            await viewModel.RefreshStateAsync();
            viewModel.OpenTemplateSoftwareModal(editableTemplate.Id, preferInventoryTab: false);
            PumpUi(window);
            modalCard = window.GetVisualDescendants().OfType<Border>().Single(b => b.Name == "TemplateSoftwareModalCard");
            modalHeader = window.GetVisualDescendants().OfType<Border>().Single(b => b.Name == "TemplateSoftwareModalHeader");
            modalFooter = window.GetVisualDescendants().OfType<Border>().Single(b => b.Name == "TemplateSoftwareModalFooter");

            viewModel.TemplateSoftwareModal.SetAvailableUpdateForTesting("Microsoft.VisualStudioCode", "1.99.2");
            StoreAppCardViewModel vscodeCard = Assert.Single(viewModel.TemplateSoftwareModal.Store.CuratedApps, c => c.WingetId == "Microsoft.VisualStudioCode");
            Assert.True(vscodeCard.ShowUpdateAction);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "software-store-modal-store-idle-light.png");

            // Select two curated apps -> the footer shows their icons.
            StoreAppCardViewModel firefoxCard = Assert.Single(viewModel.TemplateSoftwareModal.Store.CuratedApps, c => c.WingetId == "Mozilla.Firefox");
            StoreAppCardViewModel braveCard = Assert.Single(viewModel.TemplateSoftwareModal.Store.CuratedApps, c => c.WingetId == "Brave.Brave");
            viewModel.TemplateSoftwareModal.Store.ToggleCardCommand.Execute(firefoxCard);
            viewModel.TemplateSoftwareModal.Store.ToggleCardCommand.Execute(braveCard);
            PumpUi(window);
            Assert.True(modalFooter.IsVisible);
            Assert.Equal(2, viewModel.TemplateSoftwareModal.Store.SelectedPreviewIcons.Count);
            CaptureIfRequested(window, captureDir, "software-store-modal-store-selected-light.png");

            // Community search row rendering: verify both Tier-2/Tier-1 real icon and Lucide Package placeholder states.
            viewModel.TemplateSoftwareModal.Store.SearchQuery = "WinMerge";
            await Task.Delay(350);
            PumpUi(window);
            store.ShowCommunityResultsForTesting(
            [
                new WingetCommunityPackage("WinMerge.WinMerge", "WinMerge", "2.16.44", "winmerge", "Thingamahoochie"),
                new WingetCommunityPackage("Acme.UncachedCli", "Acme CLI Tool", "1.4.2", "acme", "Acme Corp"),
            ]);
            store.CommunityApps[0].IconBitmap = chromeCard.IconBitmap;
            PumpUi(window);
            Assert.True(store.ShowCommunitySection);
            Assert.False(store.ShowEmptyState);
            Assert.True(store.CommunityApps[0].ShowBareIcon);
            Assert.True(store.CommunityApps[1].HasNoIcon);
            CaptureIfRequested(window, captureDir, "software-store-modal-community-search-light.png");
            viewModel.TemplateSoftwareModal.Store.SearchQuery = string.Empty;
            PumpUi(window);

            // A package ID that no search result matches gets its own card, which can be picked like any other.
            store.SearchQuery = "Contoso.UnindexedTool";
            PumpUi(window);
            StoreAppCardViewModel typedCard = Assert.IsType<StoreAppCardViewModel>(store.TypedPackage);
            Assert.False(store.ShowEmptyState);
            store.ToggleCardCommand.Execute(typedCard);
            Assert.True(typedCard.IsSelected);
            Assert.Contains(store.SelectedPackages, static package => package.WingetId == "Contoso.UnindexedTool");
            store.ToggleCardCommand.Execute(typedCard);
            Assert.False(typedCard.IsSelected);
            store.SearchQuery = string.Empty;
            PumpUi(window);

            // Empty search state must keep IDENTICAL modal outer height and header height!
            viewModel.TemplateSoftwareModal.Store.SearchQuery = "zzzz-nonexistent-package-xyz";
            PumpUi(window);
            Assert.True(Math.Abs(modalCard.Bounds.Height - storeCardHeight) < 0.5, $"Empty search changed modal height: {modalCard.Bounds.Height} vs {storeCardHeight}");
            Assert.True(Math.Abs(modalHeader.Bounds.Height - 56.0) < 0.5);
            viewModel.TemplateSoftwareModal.Store.SearchQuery = string.Empty;
            PumpUi(window);

            // Switch to Inventory tab -> sealed editable template hides redundant empty footer while keeping exact modal height!
            viewModel.TemplateSoftwareModal.SelectInventoryTabCommand.Execute(null);
            PumpUi(window);
            Assert.True(Math.Abs(modalCard.Bounds.Height - storeCardHeight) < 0.5, $"Inventory tab changed modal height: {modalCard.Bounds.Height} vs {storeCardHeight}");
            Assert.True(Math.Abs(modalHeader.Bounds.Height - 56.0) < 0.5);
            Assert.False(modalFooter.IsVisible);
            Assert.True(viewModel.TemplateSoftwareModal.HasUpdatableApps);
            viewModel.TemplateSoftwareModal.SetInventoryFilterManualCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.TemplateSoftwareModal.HasUpdatableApps);
            viewModel.TemplateSoftwareModal.SetInventoryFilterAllCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "software-store-modal-inventory-light.png");

            // Switch to Queue mode -> assert IDENTICAL modal height, 56px footer, and zero redundant queued/default-install copy!
            var runningJob = new TemplateSoftwareJobState(
                OperationId: "swjob-ui-test",
                TemplateId: editableTemplate.Id,
                TemplateName: editableTemplate.Name,
                Phase: TemplateSoftwareJobPhase.RunningQueue,
                IsRunning: true,
                IsCompleted: false,
                AutoSeal: true,
                OpenRdpAfter: false,
                PendingReboot: false,
                WinGetReady: true,
                Items:
                [
                    new TemplateSoftwareJobItemState("Mozilla.Firefox", "Firefox", TemplateSoftwareOperationKind.Install, TemplateSoftwareJobItemStatus.Succeeded, InstalledVersion: "136.0.2", Detail: "已完成", IconKey: "firefox"),
                    new TemplateSoftwareJobItemState("Microsoft.VisualStudioCode", "VS Code", TemplateSoftwareOperationKind.Upgrade, TemplateSoftwareJobItemStatus.Installing, Detail: "正在下载并安装", IconKey: "vscode"),
                    new TemplateSoftwareJobItemState("Python.Python.3.12", "Python 3.12", TemplateSoftwareOperationKind.Install, TemplateSoftwareJobItemStatus.Queued, Detail: "等待安装", IconKey: "python"),
                    new TemplateSoftwareJobItemState("WiresharkFoundation.Wireshark", "Wireshark", TemplateSoftwareOperationKind.Install, TemplateSoftwareJobItemStatus.Failed, Detail: "Npcap 驱动需要手动确认", IconKey: "wireshark"),
                ],
                LogTail: "[WinGet] Ready (v1.10.340)\n[Firefox] Installed successfully.");
            viewModel.TemplateSoftwareModal.ApplyJobStateForTesting(runningJob, switchToQueueIfRunning: true);
            PumpUi(window);
            Assert.Equal(TemplateSoftwareModalMode.Queue, viewModel.TemplateSoftwareModal.Mode);
            Assert.True(modalFooter.IsVisible);
            Assert.InRange(modalFooter.Bounds.Height, 55.5, 56.5);
            Assert.True(Math.Abs(modalCard.Bounds.Height - storeCardHeight) < 0.5, $"Queue mode changed modal height: {modalCard.Bounds.Height} vs {storeCardHeight}");
            Assert.True(Math.Abs(modalHeader.Bounds.Height - 56.0) < 0.5);
            Assert.False(viewModel.TemplateSoftwareModal.QueueItems[0].ShowKindLabel);
            Assert.Equal("136.0.2", viewModel.TemplateSoftwareModal.QueueItems[0].DisplayDetailText);
            Assert.True(viewModel.TemplateSoftwareModal.QueueItems[1].ShowKindLabel);
            Assert.False(viewModel.TemplateSoftwareModal.QueueItems[2].ShowDetailText);
            Assert.Equal("正在安装软件 3/4", viewModel.TemplateSoftwareModal.HeaderStatusText);
            CaptureIfRequested(window, captureDir, "software-store-modal-queue-light.png");

            // A job that only updates software says so everywhere.
            TemplateSoftwareJobState updateJob = runningJob with { Items = [runningJob.Items[1]] };
            viewModel.TemplateSoftwareModal.ApplyJobStateForTesting(updateJob, switchToQueueIfRunning: true);
            viewModel.Library.SyncTemplateSoftwareJob(updateJob);
            PumpUi(window);
            Assert.Equal("正在更新软件 1/1", viewModel.TemplateSoftwareModal.HeaderStatusText);
            Assert.Equal("正在更新软件 1/1", viewModel.Library.Templates.Single(item => item.Id == editableTemplate.Id).BusyStatusText);
            Assert.True(viewModel.Library.TryGetActiveStatus(out string busyTitle, out _, out _));
            Assert.Equal("正在更新软件 1/1", busyTitle);
            CaptureIfRequested(window, captureDir, "software-store-modal-queue-update-light.png");
            viewModel.Library.SyncTemplateSoftwareJob(null);
            viewModel.TemplateSoftwareModal.ApplyJobStateForTesting(runningJob, switchToQueueIfRunning: true);
            PumpUi(window);

            // Returning to Store while a job is active shows View Progress, hides Editor Desktop, and clears selection on queued cards.
            viewModel.TemplateSoftwareModal.OpenStoreToAppendMoreCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.TemplateSoftwareModal.ShowReturnToQueueButton);
            Assert.False(viewModel.TemplateSoftwareModal.CanOpenEditorDesktop);
            StoreAppCardViewModel queuedPythonCard = Assert.Single(viewModel.TemplateSoftwareModal.Store.CuratedApps, c => c.WingetId == "Python.Python.3.12");
            Assert.True(queuedPythonCard.IsQueued);
            Assert.False(queuedPythonCard.IsSelected);

            // A picked package that the template has by now leaves the selection, and cards lose their queued mark with the job.
            viewModel.TemplateSoftwareModal.Store.ClearSelectionCommand.Execute(null);
            viewModel.TemplateSoftwareModal.Store.SearchQuery = "Contoso.JustInstalled";
            PumpUi(window);
            store.ToggleCardCommand.Execute(store.TypedPackage);
            Assert.True(store.HasSelection);
            SoftwareTemplateRecord updatedEditable = editableTemplate with
            {
                SoftwareInventory =
                [
                    .. editableTemplate.SoftwareInventory!,
                    new TemplateSoftwareEntry("Contoso Tool", "Contoso.JustInstalled", "1.0.0", "Contoso", null, TemplateSoftwareSource.Store),
                ],
                SoftwareInventoryScannedAtUtc = now.AddSeconds(5),
            };
            viewModel.TemplateSoftwareModal.SyncFromState(
                state with { Templates = [baseSeed.Templates[0], readOnlyDevTemplate, updatedEditable] },
                runningSandboxes: [],
                editingTemplateIds: [],
                latestJob: null);
            PumpUi(window);
            Assert.False(queuedPythonCard.IsQueued);
            Assert.False(viewModel.TemplateSoftwareModal.Store.HasSelection);
            Assert.Empty(viewModel.TemplateSoftwareModal.Store.SelectedPreviewIcons);
            Assert.True(store.TypedPackage!.IsInstalled);
            Assert.False(store.TypedPackage.CanSelect);
            viewModel.TemplateSoftwareModal.Store.SearchQuery = string.Empty;
            viewModel.TemplateSoftwareModal.SyncFromState(state, runningSandboxes: [], editingTemplateIds: [], latestJob: null);
            viewModel.TemplateSoftwareModal.ApplyJobStateForTesting(runningJob, switchToQueueIfRunning: true);
            PumpUi(window);

            // Switch to Finished mode -> header center MUST be empty because the result names itself.
            var finishedJob = runningJob with
            {
                Phase = TemplateSoftwareJobPhase.Completed,
                IsRunning = false,
                IsCompleted = true,
                AutoSealed = true,
                Items =
                [
                    runningJob.Items[0],
                    runningJob.Items[1] with { Status = TemplateSoftwareJobItemStatus.Succeeded, InstalledVersion = "1.99.2", Detail = "已完成" },
                    runningJob.Items[2] with { Status = TemplateSoftwareJobItemStatus.Succeeded, InstalledVersion = "3.12.10", Detail = "已完成" },
                ],
            };
            viewModel.TemplateSoftwareModal.ApplyJobStateForTesting(finishedJob, switchToQueueIfRunning: true);
            PumpUi(window);
            Assert.Equal(TemplateSoftwareModalMode.Finished, viewModel.TemplateSoftwareModal.Mode);
            Assert.False(viewModel.TemplateSoftwareModal.ShowHeaderStatusText);
            Assert.True(string.IsNullOrEmpty(viewModel.TemplateSoftwareModal.HeaderStatusText));
            Assert.False(viewModel.TemplateSoftwareModal.ShowFinalizeButtonInInventory);
            Assert.Equal("安装完成", viewModel.TemplateSoftwareModal.Result.Title);
            Assert.Equal("3 个应用已可用，模板已锁定", viewModel.TemplateSoftwareModal.Result.Detail);
            Assert.Equal(3, viewModel.TemplateSoftwareModal.Result.Items.Count);

            Assert.True(modalFooter.IsVisible);
            Assert.True(Math.Abs(modalCard.Bounds.Height - storeCardHeight) < 0.5, $"Finished mode changed modal height: {modalCard.Bounds.Height} vs {storeCardHeight}");
            Assert.True(Math.Abs(modalHeader.Bounds.Height - 56.0) < 0.5);
            CaptureIfRequested(window, captureDir, "software-store-modal-finished-light.png");

            // Switch to Dark Theme & capture Dark Store (idle & selected), Dark Inventory, Dark Queue, Dark Finished, Dark Read-Only, and Dark Templates!
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "software-store-modal-finished-dark.png");

            viewModel.TemplateSoftwareModal.SelectStoreTabCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.TemplateSoftwareModal.CanOpenEditorDesktop);
            CaptureIfRequested(window, captureDir, "software-store-modal-store-dark.png");

            viewModel.TemplateSoftwareModal.SelectInventoryTabCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.TemplateSoftwareModal.CanOpenEditorDesktop);
            CaptureIfRequested(window, captureDir, "software-store-modal-inventory-dark.png");

            // Open Read-Only template (used by Dev Workspace) -> compact header lock indicator + Clone & Edit footer + identical fixed height!
            viewModel.OpenTemplateSoftwareModal(readOnlyDevTemplate.Id, preferInventoryTab: true);
            PumpUi(window);
            Assert.True(viewModel.TemplateSoftwareModal.IsReadOnlyTemplate);
            Assert.True(viewModel.TemplateSoftwareModal.ShowReadOnlyIndicator);
            Assert.True(modalFooter.IsVisible);
            Assert.Equal(TemplateSoftwareModalMode.Inventory, viewModel.TemplateSoftwareModal.Mode);
            Assert.True(Math.Abs(modalCard.Bounds.Height - storeCardHeight) < 0.5, $"Read-only mode changed modal height: {modalCard.Bounds.Height} vs {storeCardHeight}");
            Assert.True(Math.Abs(modalHeader.Bounds.Height - 56.0) < 0.5);
            CaptureIfRequested(window, captureDir, "software-store-modal-readonly-dark.png");

            viewModel.CloseTemplateSoftwareModal();
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "templates-with-micro-icons-dark.png");

            // Compact 820x560 viewport check -> the modal shrinks with the window and keeps one height in every mode.
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.Width = 820;
            window.Height = 560;
            viewModel.OpenTemplateSoftwareModal(editableTemplate.Id, preferInventoryTab: false);
            PumpUi(window);
            StoreAppCardViewModel compactFirefox = Assert.Single(viewModel.TemplateSoftwareModal.Store.CuratedApps, c => c.WingetId == "Mozilla.Firefox");
            StoreAppCardViewModel compactBrave = Assert.Single(viewModel.TemplateSoftwareModal.Store.CuratedApps, c => c.WingetId == "Brave.Brave");
            viewModel.TemplateSoftwareModal.Store.ToggleCardCommand.Execute(compactFirefox);
            viewModel.TemplateSoftwareModal.Store.ToggleCardCommand.Execute(compactBrave);
            PumpUi(window);
            modalCard = window.GetVisualDescendants().OfType<Border>().Single(b => b.Name == "TemplateSoftwareModalCard");
            modalHeader = window.GetVisualDescendants().OfType<Border>().Single(b => b.Name == "TemplateSoftwareModalHeader");
            double compactStoreHeight = modalCard.Bounds.Height;
            Assert.InRange(compactStoreHeight, 519.0, 521.0);
            Assert.InRange(modalHeader.Bounds.Height, 55.5, 56.5);
            CaptureIfRequested(window, captureDir, "software-store-modal-compact-820x560-light.png", minWidth: 800, minHeight: 540);

            viewModel.TemplateSoftwareModal.SelectInventoryTabCommand.Execute(null);
            PumpUi(window);
            Assert.True(Math.Abs(modalCard.Bounds.Height - compactStoreHeight) < 0.5);

            // Verify --open-software-job toast activation opens directly to Finished summary when job is completed!
            viewModel.CloseTemplateSoftwareModal();
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "templates-compact-820x560-light.png", minWidth: 800, minHeight: 540);
            var failedCompletedJob = new TemplateSoftwareJobState(
                OperationId: "swjob-ui-toast-fail",
                TemplateId: editableTemplate.Id,
                TemplateName: editableTemplate.Name,
                Phase: TemplateSoftwareJobPhase.CompletedWithErrors,
                IsRunning: false,
                IsCompleted: true,
                AutoSeal: true,
                OpenRdpAfter: false,
                PendingReboot: false,
                WinGetReady: true,
                Items:
                [
                    new TemplateSoftwareJobItemState("Broken.Pkg", "Broken Pkg", TemplateSoftwareOperationKind.Install, TemplateSoftwareJobItemStatus.Failed, ErrorCode: "DownloadFailed", Detail: "Download failed"),
                ],
                LogTail: "[Broken Pkg] HTTP 503");
            viewModel.TemplateSoftwareModal.OpenForTemplate(
                editableTemplate,
                state.Settings,
                dependentSandboxCount: 0,
                isMaintenanceOpen: false,
                activeOrLatestJob: failedCompletedJob,
                preferInventoryTab: false,
                showCompletedJobSummary: true);
            PumpUi(window);
            Assert.Equal(TemplateSoftwareModalMode.Finished, viewModel.TemplateSoftwareModal.Mode);
            Assert.True(Assert.Single(viewModel.TemplateSoftwareModal.Result.Items).IsFailed);

            // Verify legacy upgraded template (SoftwareInventory == null, InstalledSoftware non-empty) populates Inventory rows matching tab badge count!
            SoftwareTemplateRecord legacyTemplate = editableTemplate with
            {
                Id = "tpl-legacy-names",
                Name = "Legacy Template",
                SoftwareInventory = null,
                InstalledSoftware = ["Custom Legacy App 1", "Custom Legacy App 2"],
            };
            viewModel.TemplateSoftwareModal.OpenForTemplate(
                legacyTemplate,
                state.Settings,
                dependentSandboxCount: 0,
                isMaintenanceOpen: false,
                activeOrLatestJob: null,
                preferInventoryTab: true);
            PumpUi(window);
            Assert.Equal(2, viewModel.TemplateSoftwareModal.InstalledUserAppCount);
            Assert.Equal(2, viewModel.TemplateSoftwareModal.FilteredInventoryApps.Count);

            // Reopen editable template at maximized-like 1920x1080 viewport -> stays strictly fixed at 610px!
            window.Width = 1920;
            window.Height = 1080;
            viewModel.OpenTemplateSoftwareModal(editableTemplate.Id, preferInventoryTab: false);
            PumpUi(window);
            modalCard = window.GetVisualDescendants().OfType<Border>().Single(b => b.Name == "TemplateSoftwareModalCard");
            modalHeader = window.GetVisualDescendants().OfType<Border>().Single(b => b.Name == "TemplateSoftwareModalHeader");
            Assert.InRange(modalCard.Bounds.Height, 609.0, 611.0);
            Assert.InRange(modalHeader.Bounds.Height, 55.5, 56.5);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
            try
            {
                if (Directory.Exists(isolatedCacheDir))
                {
                    Directory.Delete(isolatedCacheDir, recursive: true);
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
    public async Task TemplateEditPathSelectorRoutesPeerPathsBypassesRestrictedStatesAndMaintainsEqualCardGeometry()
    {
        string previousLanguage = SandvisorLocalizer.ConfiguredLanguage;
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        DateTimeOffset now = DateTimeOffset.UtcNow;
        SandvisorStateDocument baseSeed = CreateSeedState("zh-CN");
        var editableTemplate = new SoftwareTemplateRecord(
            Id: "tpl-path-edit",
            Name: "通用开发模板",
            Description: "Editable template with pre-installed apps",
            BaseImageId: baseSeed.BaseImages[0].Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-path-edit.vhdx",
            InstalledSoftware: ["Google Chrome", "VS Code", "Git", "7-Zip", "Wireshark"],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion,
            SoftwareInventory:
            [
                new TemplateSoftwareEntry("Google Chrome", "Google.Chrome", "134.0.1", "Google LLC", "browser", TemplateSoftwareSource.Store, IconKey: "google-chrome"),
                new TemplateSoftwareEntry("VS Code", "Microsoft.VisualStudioCode", "1.98.0", "Microsoft", "dev", TemplateSoftwareSource.Store, IconKey: "vscode"),
                new TemplateSoftwareEntry("Git", "Git.Git", "2.48.0", "Git", "dev", TemplateSoftwareSource.Store, IconKey: "git"),
                new TemplateSoftwareEntry("7-Zip", "7zip.7zip", "24.09", "Igor Pavlov", "util", TemplateSoftwareSource.Store, IconKey: "7zip"),
                new TemplateSoftwareEntry("Wireshark", "WiresharkFoundation.Wireshark", "4.4.5", "Wireshark", "security", TemplateSoftwareSource.Store, IconKey: "wireshark"),
                new TemplateSoftwareEntry("Microsoft Edge", "Microsoft.Edge", "135.0.0", "Microsoft", "builtin", TemplateSoftwareSource.Manual),
            ],
            SoftwareInventoryScannedAtUtc: now);

        var draftEmptyTemplate = new SoftwareTemplateRecord(
            Id: "tpl-path-empty",
            Name: "全新测试模板",
            Description: string.Empty,
            BaseImageId: baseSeed.BaseImages[0].Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-path-empty.vhdx",
            InstalledSoftware: [],
            IsSealedReadOnly: false,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion,
            SoftwareInventory: [],
            SoftwareInventoryScannedAtUtc: now);

        var singleAppTemplate = new SoftwareTemplateRecord(
            Id: "tpl-path-single",
            Name: "Single App Template",
            Description: string.Empty,
            BaseImageId: baseSeed.BaseImages[0].Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-path-single.vhdx",
            InstalledSoftware: ["Git"],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion,
            SoftwareInventory:
            [
                new TemplateSoftwareEntry("Git", "Git.Git", "2.48.0", "Git", "dev", TemplateSoftwareSource.Store, IconKey: "git"),
            ],
            SoftwareInventoryScannedAtUtc: now);

        SoftwareTemplateRecord readOnlyDevTemplate = baseSeed.Templates[1];
        SandvisorStateDocument state = baseSeed with
        {
            Templates = [baseSeed.Templates[0], readOnlyDevTemplate, editableTemplate, draftEmptyTemplate, singleAppTemplate],
        };

        var backend = new RecordingBackendClient(state, CreateSeedRunning());
        string isolatedCacheDir = Path.Combine(Path.GetTempPath(), $"SandvisorEditPathUiTest_{Guid.NewGuid():N}");
        Directory.CreateDirectory(isolatedCacheDir);
        using var isolatedIndex = new WingetIndexReader(
            cacheDirectory: Path.Combine(isolatedCacheDir, "winget-index"),
            requireMicrosoftSignature: false);
        var isolatedFeed = new CatalogFeedClient(cacheDirectory: Path.Combine(isolatedCacheDir, "store-catalog"));
        using var isolatedCatalog = new SoftwareCatalogService(
            backend,
            isolatedFeed,
            isolatedIndex,
            disableNetworkForTesting: true);

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail, softwareCatalog: isolatedCatalog);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false)
        {
            Width = 1160,
            Height = 700,
        };

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            viewModel.CurrentSection = NavigationSection.Templates;
            PumpUi(window);

            TemplateItemViewModel editRow = Assert.Single(viewModel.Library.Templates, t => t.Id == editableTemplate.Id);
            TemplateItemViewModel emptyRow = Assert.Single(viewModel.Library.Templates, t => t.Id == draftEmptyTemplate.Id);
            TemplateItemViewModel singleRow = Assert.Single(viewModel.Library.Templates, t => t.Id == singleAppTemplate.Id);
            TemplateItemViewModel readOnlyRow = Assert.Single(viewModel.Library.Templates, t => t.Id == readOnlyDevTemplate.Id);

            // 1. Clicking Edit on an editable template opens the Scheme A equal-peer path selector (NOT Software Store directly).
            viewModel.Library.OpenSoftwareStoreCommand.Execute(editRow);
            PumpUi(window);

            Assert.True(viewModel.IsTemplateEditPathModalOpen);
            Assert.False(viewModel.IsTemplateSoftwareModalOpen);
            Assert.Equal(editableTemplate.Id, viewModel.TemplateEditPathModal.CurrentTemplateId);
            Assert.Equal(editableTemplate.Name, viewModel.TemplateEditPathModal.TemplateName);
            Assert.Equal(5, viewModel.TemplateEditPathModal.InstalledUserAppCount);
            Assert.True(viewModel.TemplateEditPathModal.IsDotOn);
            Assert.True(viewModel.TemplateEditPathModal.ShowDesktopIdleMeta);
            Assert.Equal(Loc.FormatApp("TemplateEditPath.StoreInstalledCountFormat", 5), viewModel.TemplateEditPathModal.StoreMetaText);
            Assert.Equal(Loc.Instance.TemplateEditPathDesktopIdleMeta, viewModel.TemplateEditPathModal.DesktopMetaText);

            Button storeCard = window.GetVisualDescendants().OfType<Button>().Single(b => b.Name == "EditPathStoreCard");
            Button desktopCard = window.GetVisualDescendants().OfType<Button>().Single(b => b.Name == "EditPathDesktopCard");
            Assert.True(storeCard.Bounds.Width > 200.0);
            Assert.True(Math.Abs(storeCard.Bounds.Width - desktopCard.Bounds.Width) < 0.5,
                $"Peer cards must share identical width: {storeCard.Bounds.Width} vs {desktopCard.Bounds.Width}");
            Assert.True(Math.Abs(storeCard.Bounds.Height - desktopCard.Bounds.Height) < 0.5,
                $"Peer cards must share identical height: {storeCard.Bounds.Height} vs {desktopCard.Bounds.Height}");

            CaptureIfRequested(window, captureDir, "edit-path-modal-ready-light.png");

            // 2. Choosing the Software Store card closes the path selector and transitions directly into Store mode.
            viewModel.TemplateEditPathModal.ChooseSoftwareStoreCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.IsTemplateEditPathModalOpen);
            Assert.True(viewModel.IsTemplateSoftwareModalOpen);
            Assert.Equal(TemplateSoftwareModalMode.Store, viewModel.TemplateSoftwareModal.Mode);
            Assert.Equal(editableTemplate.Id, viewModel.TemplateSoftwareModal.CurrentTemplateId);
            CaptureIfRequested(window, captureDir, "edit-path-to-store-light.png");
            viewModel.CloseTemplateSoftwareModal();
            PumpUi(window);

            // 3. Choosing the Editor Desktop card closes the path selector, dispatches StartTemplateMaintenance,
            // and MUST NOT disable the Editor Desktop card for other templates while startup is still in flight.
            var releaseMaintTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            backend.CustomHandler = async (req, _) =>
            {
                if (string.Equals(req.Command, IpcCommands.StartTemplateMaintenance, StringComparison.OrdinalIgnoreCase)
                    && string.Equals(req.TemplateId, editableTemplate.Id, StringComparison.OrdinalIgnoreCase))
                {
                    await releaseMaintTcs.Task;
                }

                return null;
            };

            viewModel.Library.OpenSoftwareStoreCommand.Execute(editRow);
            PumpUi(window);
            Assert.True(viewModel.IsTemplateEditPathModalOpen);
            Task launchDesktopTask = viewModel.TemplateEditPathModal.ChooseEditorDesktopCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.False(viewModel.IsTemplateEditPathModalOpen);
            Assert.False(viewModel.IsTemplateSoftwareModalOpen);

            // Reopen path selector on another template while Template A's maintenance start is in-flight -> Desktop card stays enabled!
            viewModel.Library.OpenSoftwareStoreCommand.Execute(emptyRow);
            PumpUi(window);
            Assert.True(viewModel.IsTemplateEditPathModalOpen);
            Assert.True(viewModel.TemplateEditPathModal.ChooseEditorDesktopCommand.CanExecute(null));
            desktopCard = window.GetVisualDescendants().OfType<Button>().Single(b => b.Name == "EditPathDesktopCard");
            Assert.True(desktopCard.IsEnabled);
            viewModel.CloseTemplateEditPathModal();
            PumpUi(window);

            releaseMaintTcs.TrySetResult();
            await launchDesktopTask;
            backend.CustomHandler = null;
            PumpUi(window);
            Assert.Contains(backend.SentRequests, r =>
                string.Equals(r.Command, IpcCommands.StartTemplateMaintenance, StringComparison.OrdinalIgnoreCase)
                && string.Equals(r.TemplateId, editableTemplate.Id, StringComparison.OrdinalIgnoreCase));

            // 4. Live maintenance & Editor Desktop window open state updates right card meta cleanly in Light & Dark themes.
            string maintSandboxId = $"maint-{editableTemplate.Id}";
            var maintRunning = new RunningSandboxInfo(
                SandboxId: maintSandboxId,
                ComputeSystemId: "vm-maint-edit-path",
                Name: editableTemplate.Name,
                LifecycleMode: LifecycleMode.Persistent,
                State: SandboxInstanceState.Maintenance,
                ActiveWindowCount: 0,
                ActiveProcessCount: 1,
                LocalRdpTunnelPort: 54322,
                BorderAccentHex: "#0A6CD6",
                GuestUsername: SandvisorConstants.DefaultGuestUsername,
                ProtectedPasswordBase64: string.Empty,
                StartedAtUtc: now,
                UseFullDesktopRdp: true,
                NetworkMode: NetworkIsolationMode.InternetOnly,
                MaintenanceTemplateId: editableTemplate.Id);
            backend.SetRunningSandboxes([.. CreateSeedRunning(), maintRunning]);
            rail.EmitWindowCount(maintSandboxId, 0);
            await viewModel.RefreshStateAsync();

            viewModel.Library.OpenSoftwareStoreCommand.Execute(editRow);
            PumpUi(window);
            Assert.True(viewModel.IsTemplateEditPathModalOpen);
            Assert.True(viewModel.TemplateEditPathModal.IsMaintenanceOpen);
            Assert.False(viewModel.TemplateEditPathModal.IsEditorDesktopOpen);
            Assert.True(viewModel.TemplateEditPathModal.IsDotBlue);
            Assert.True(viewModel.TemplateEditPathModal.ShowDesktopRunningMeta);
            Assert.Equal(Loc.Instance.TemplateEditPathDesktopBackgroundMeta, viewModel.TemplateEditPathModal.DesktopMetaText);

            rail.EmitWindowCount(maintSandboxId, 1);
            PumpUi(window);
            Assert.True(viewModel.TemplateEditPathModal.IsEditorDesktopOpen);
            Assert.Equal(Loc.Instance.TemplateEditPathDesktopActiveMeta, viewModel.TemplateEditPathModal.DesktopMetaText);
            CaptureIfRequested(window, captureDir, "edit-path-modal-active-light.png");

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            PumpUi(window);
            Assert.Equal("Desktop open", viewModel.TemplateEditPathModal.DesktopMetaText);
            CaptureIfRequested(window, captureDir, "edit-path-modal-active-english-light.png");
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);

            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "edit-path-modal-active-dark.png");

            // 5. Draft empty template state in Dark theme + English singular/plural parity + Compact 820x560 viewport.
            viewModel.CloseTemplateEditPathModal();
            rail.EmitWindowCount(maintSandboxId, 0);
            backend.SetRunningSandboxes(CreateSeedRunning());
            await viewModel.RefreshStateAsync();

            viewModel.Library.OpenSoftwareStoreCommand.Execute(emptyRow);
            PumpUi(window);
            Assert.True(viewModel.IsTemplateEditPathModalOpen);
            Assert.True(viewModel.TemplateEditPathModal.IsDotWarn);
            Assert.Equal(Loc.Instance.TemplateEditPathStoreEmptyMeta, viewModel.TemplateEditPathModal.StoreMetaText);
            storeCard = window.GetVisualDescendants().OfType<Button>().Single(b => b.Name == "EditPathStoreCard");
            desktopCard = window.GetVisualDescendants().OfType<Button>().Single(b => b.Name == "EditPathDesktopCard");
            Assert.True(Math.Abs(storeCard.Bounds.Width - desktopCard.Bounds.Width) < 0.5);
            Assert.True(Math.Abs(storeCard.Bounds.Height - desktopCard.Bounds.Height) < 0.5);
            CaptureIfRequested(window, captureDir, "edit-path-modal-empty-dark.png");

            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.Width = 820;
            window.Height = 560;
            PumpUi(window);
            storeCard = window.GetVisualDescendants().OfType<Button>().Single(b => b.Name == "EditPathStoreCard");
            desktopCard = window.GetVisualDescendants().OfType<Button>().Single(b => b.Name == "EditPathDesktopCard");
            Assert.True(Math.Abs(storeCard.Bounds.Width - desktopCard.Bounds.Width) < 0.5);
            Assert.True(Math.Abs(storeCard.Bounds.Height - desktopCard.Bounds.Height) < 0.5);
            CaptureIfRequested(window, captureDir, "edit-path-modal-compact-820x560-light.png", minWidth: 800, minHeight: 540);

            // English live language switch & singular grammar check ("1 app installed") & equal card height in English locale.
            window.Width = 1160;
            window.Height = 700;
            viewModel.Library.OpenSoftwareStoreCommand.Execute(singleRow);
            PumpUi(window);
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            PumpUi(window);
            Assert.Equal("1 app installed", viewModel.TemplateEditPathModal.StoreMetaText);
            Assert.Equal("Standalone Windows desktop", viewModel.TemplateEditPathModal.DesktopMetaText);
            storeCard = window.GetVisualDescendants().OfType<Button>().Single(b => b.Name == "EditPathStoreCard");
            desktopCard = window.GetVisualDescendants().OfType<Button>().Single(b => b.Name == "EditPathDesktopCard");
            Assert.True(Math.Abs(storeCard.Bounds.Width - desktopCard.Bounds.Width) < 0.5);
            Assert.True(Math.Abs(storeCard.Bounds.Height - desktopCard.Bounds.Height) < 0.5);
            CaptureIfRequested(window, captureDir, "edit-path-modal-english-light.png");
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);

            // 6. Escape closes the path selector cleanly.
            window.KeyPressQwerty(PhysicalKey.Escape, RawInputModifiers.None);
            PumpUi(window);
            Assert.False(viewModel.IsTemplateEditPathModalOpen);

            // 7. Auto-dismiss if a transient ephemeral sandbox starts using this template while path selector is open.
            viewModel.Library.OpenSoftwareStoreCommand.Execute(editRow);
            PumpUi(window);
            Assert.True(viewModel.IsTemplateEditPathModalOpen);

            var transientDependent = new RunningSandboxInfo(
                SandboxId: "sb-ephemeral-dep",
                ComputeSystemId: "vm-ephemeral-dep",
                Name: "Transient Ephemeral",
                LifecycleMode: LifecycleMode.Ephemeral,
                State: SandboxInstanceState.Running,
                ActiveWindowCount: 1,
                ActiveProcessCount: 2,
                LocalRdpTunnelPort: 54325,
                BorderAccentHex: "#0066CC",
                GuestUsername: SandvisorConstants.DefaultGuestUsername,
                ProtectedPasswordBase64: string.Empty,
                StartedAtUtc: now,
                UseFullDesktopRdp: false,
                NetworkMode: NetworkIsolationMode.InternetOnly,
                TemplateId: editableTemplate.Id);
            backend.SetRunningSandboxes([.. CreateSeedRunning(), transientDependent]);
            await viewModel.RefreshStateAsync();
            PumpUi(window);
            Assert.False(viewModel.IsTemplateEditPathModalOpen);

            // Transient ephemeral dependency also bypasses path selector to read-only Inventory and STAYS read-only across 4s polling!
            viewModel.Library.OpenSoftwareStoreCommand.Execute(editRow);
            PumpUi(window);
            Assert.False(viewModel.IsTemplateEditPathModalOpen);
            Assert.True(viewModel.IsTemplateSoftwareModalOpen);
            Assert.Equal(TemplateSoftwareModalMode.Inventory, viewModel.TemplateSoftwareModal.Mode);
            Assert.True(viewModel.TemplateSoftwareModal.IsReadOnlyTemplate);
            await viewModel.RefreshStateAsync();
            PumpUi(window);
            Assert.True(viewModel.TemplateSoftwareModal.IsReadOnlyTemplate);
            viewModel.CloseTemplateSoftwareModal();
            PumpUi(window);

            backend.SetRunningSandboxes(CreateSeedRunning());
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 8. Bypass check: Read-only template (used by sandboxes) bypasses path selector directly to Inventory mode.
            Assert.True(readOnlyRow.DependentSandboxCount > 0);
            viewModel.Library.OpenSoftwareStoreCommand.Execute(readOnlyRow);
            PumpUi(window);
            Assert.False(viewModel.IsTemplateEditPathModalOpen);
            Assert.True(viewModel.IsTemplateSoftwareModalOpen);
            Assert.Equal(TemplateSoftwareModalMode.Inventory, viewModel.TemplateSoftwareModal.Mode);
            Assert.True(viewModel.TemplateSoftwareModal.IsReadOnlyTemplate);
            viewModel.CloseTemplateSoftwareModal();
            PumpUi(window);

            // 9. Bypass check: Active software install job bypasses path selector directly to Queue mode.
            var activeJob = new TemplateSoftwareJobState(
                OperationId: "swjob-path-bypass",
                TemplateId: editableTemplate.Id,
                TemplateName: editableTemplate.Name,
                Phase: TemplateSoftwareJobPhase.RunningQueue,
                IsRunning: true,
                IsCompleted: false,
                AutoSeal: true,
                OpenRdpAfter: false,
                PendingReboot: false,
                WinGetReady: true,
                Items:
                [
                    new TemplateSoftwareJobItemState("Mozilla.Firefox", "Firefox", TemplateSoftwareOperationKind.Install, TemplateSoftwareJobItemStatus.Installing, Detail: "Installing"),
                ],
                LogTail: "[Firefox] Installing");
            backend.CustomHandler = (req, _) =>
            {
                if (string.Equals(req.Command, IpcCommands.GetStatus, StringComparison.OrdinalIgnoreCase))
                {
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        req.RequestId,
                        Success: true,
                        State: state,
                        RunningSandboxes: CreateSeedRunning(),
                        StandbyStatus: new WarmStandbyStatus(
                            Enabled: true,
                            Ready: true,
                            TemplateId: state.Settings.DefaultTemplateId,
                            TemplateName: "Clean System",
                            ComputeSystemId: "standby-test",
                            EstimatedMemoryMb: 128),
                        TemplateSoftwareJob: activeJob));
                }

                return Task.FromResult<IpcResponse?>(null);
            };
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            viewModel.Library.OpenSoftwareStoreCommand.Execute(editRow);
            PumpUi(window);
            Assert.False(viewModel.IsTemplateEditPathModalOpen);
            Assert.True(viewModel.IsTemplateSoftwareModalOpen);
            Assert.Equal(TemplateSoftwareModalMode.Queue, viewModel.TemplateSoftwareModal.Mode);
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(previousLanguage);
            window.AllowExit = true;
            window.Close();
            try
            {
                if (Directory.Exists(isolatedCacheDir))
                {
                    Directory.Delete(isolatedCacheDir, recursive: true);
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
    public async Task SoftwareWindowOffersOnlyWhatStillHasAnEffectAndLocksByDefault()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        SandvisorStateDocument seed = CreateSeedState("zh-CN");

        // The template was left unlocked by an earlier edit, and nobody is editing it now.
        SoftwareTemplateRecord template = seed.Templates[0] with { Name = "日常", IsSealedReadOnly = false, SoftwareInventory = [] };
        SandvisorStateDocument state = seed with
        {
            Templates = [template],
            Sandboxes = [],
            Settings = seed.Settings with { OnboardingCompleted = true },
        };
        var backend = new RecordingBackendClient(state, []);
        var service = new FakeSoftwareJobService(backend);
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);
        TemplateSoftwareModalViewModel modal = viewModel.TemplateSoftwareModal;
        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            viewModel.NavigateTemplatesCommand.Execute(null);

            viewModel.OpenTemplateSoftwareModal(template.Id, preferInventoryTab: false);
            PumpUi(window);
            Assert.True(modal.AutoSealAfterInstall);
            modal.OpenForTemplate(template, state.Settings, dependentSandboxCount: 0, isMaintenanceOpen: true, activeOrLatestJob: null);
            Assert.False(modal.AutoSealAfterInstall);

            // 1. Apps are still to come: the user can stop, add more, and decide about the lock.
            service.Job = FakeSoftwareJobService.CreateJob(
                template,
                TemplateSoftwareJobPhase.RunningQueue,
                TemplateSoftwareJobItemStatus.Installing,
                TemplateSoftwareJobItemStatus.Queued);
            await viewModel.RefreshStateAsync();
            viewModel.OpenTemplateSoftwareModal(template.Id, preferInventoryTab: false);
            PumpUi(window);
            TemplateSoftwareModalView view = FindSingleDescendant<TemplateSoftwareModalView>(window);
            AssertFooter(canStop: true, canAdd: true, canChangeLock: true);
            Assert.Equal(["准备模板环境", "安装软件", "扫描应用并锁定模板"], modal.QueueSteps.Select(static step => step.Label));
            CaptureInBothThemes("software-window-installing");

            // The longer languages must fit the smallest window too.
            (double width, double height) = (window.Width, window.Height);
            (window.Width, window.Height) = (window.MinWidth, window.MinHeight);
            foreach (string language in new[] { "en-US", "ja-JP" })
            {
                SandvisorLocalizer.SetLanguage(language);
                PumpUi(window);
                CheckBox option = view.FindControl<CheckBox>("QueueAutoSealCheckBox")!;
                Button stop = view.FindControl<Button>("StopQueueButton")!;
                double optionEnd = option.TranslatePoint(new Point(option.DesiredSize.Width, 0), window)!.Value.X;
                Assert.True(optionEnd <= stop.TranslatePoint(default, window)!.Value.X, $"The footer does not fit in {language}.");
                CaptureInBothThemes($"software-window-installing-compact-{language}");
            }

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            (window.Width, window.Height) = (width, height);
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 2. The choice reaches the running job. A refused one goes back to what the job does.
            CheckBox autoSeal = view.FindControl<CheckBox>("QueueAutoSealCheckBox")!;
            autoSeal.IsChecked = false;
            PumpUi(window);
            ModifyTemplateSoftwareJobRequest change = Assert.Single(service.Changes);
            Assert.Equal(TemplateSoftwareJobActions.SetAutoSeal, change.Action);
            Assert.False(change.AutoSeal);
            Assert.False(modal.AutoSealAfterInstall);
            Assert.Equal("扫描应用，模板保持未锁定", modal.QueueSteps[2].Label);
            service.ChangeError = "Too late";
            autoSeal.IsChecked = true;
            PumpUi(window);
            Assert.Equal(2, service.Changes.Count);
            Assert.False(modal.AutoSealAfterInstall);
            Assert.Contains(viewModel.Notifications, static toast => toast.Body == "Too late");
            viewModel.Notifications.Clear();
            service.ChangeError = null;
            autoSeal.IsChecked = true;
            PumpUi(window);
            Assert.True(service.Job!.AutoSeal);
            Assert.True(modal.AutoSealAfterInstall);

            // 3. Everything is installed. What is left only gets the template ready.
            foreach ((TemplateSoftwareJobPhase phase, string stage) in new[]
            {
                (TemplateSoftwareJobPhase.RebootingGuest, "正在重启模板…"),
                (TemplateSoftwareJobPhase.ScanningInventory, "正在扫描应用…"),
                (TemplateSoftwareJobPhase.FinalizingTemplate, "正在锁定模板…"),
            })
            {
                service.Job = service.Job with
                {
                    Phase = phase,
                    Items = [.. service.Job.Items.Select(static item => item with { Status = TemplateSoftwareJobItemStatus.Succeeded })],
                };
                await viewModel.RefreshStateAsync();
                PumpUi(window);
                Assert.Equal(stage, modal.HeaderStatusText);
                AssertFooter(canStop: false, canAdd: false, canChangeLock: false);
                Assert.Equal([true, true, false], modal.QueueSteps.Select(static step => step.IsCompleted));
                Assert.True(modal.QueueSteps[2].IsActive);

                // Nobody can use the desktop of a template that is being locked.
                Assert.Equal(phase != TemplateSoftwareJobPhase.FinalizingTemplate, modal.CanOpenEditorDesktop);
            }

            CaptureInBothThemes("software-window-locking");

            // 4. Locked: the apps can be used. Not locked: the user gets the way to lock them.
            service.Complete();
            await viewModel.RefreshStateAsync();
            PumpUi(window);
            Assert.Equal(TemplateSoftwareModalMode.Finished, modal.Mode);
            Assert.Equal("安装完成", modal.Result.Title);
            Assert.Equal("2 个应用已可用，模板已锁定", modal.Result.Detail);
            Assert.Equal(2, modal.Result.Items.Count);
            Assert.DoesNotContain(viewModel.Notifications, static toast => toast.Title == "安装完成");
            CaptureInBothThemes("software-window-finished");

            service.Job = FakeSoftwareJobService.CreateJob(
                template,
                TemplateSoftwareJobPhase.ScanningInventory,
                TemplateSoftwareJobItemStatus.Succeeded,
                TemplateSoftwareJobItemStatus.Succeeded) with
            {
                OperationId = "swjob-unlocked",
                AutoSeal = false,
            };
            service.Complete();
            modal.OpenForTemplate(
                backend.CurrentState.Templates[0],
                state.Settings,
                dependentSandboxCount: 0,
                isMaintenanceOpen: false,
                activeOrLatestJob: null);
            await viewModel.RefreshStateAsync();
            modal.ApplyJobStateForTesting(service.Job, switchToQueueIfRunning: true);
            PumpUi(window);
            Assert.Equal("模板未锁定，锁定后才能启动应用", modal.Result.Detail);
            Assert.True(view.FindControl<Button>("FinishedLockNowButton")!.IsEffectivelyVisible);
            CaptureInBothThemes("software-window-finished-not-locked");

            // 5. A retry completes the shown result. Another install has its own, even if it includes the failed app.
            await InstallAsync("Google.Chrome", "VideoLAN.VLC");
            await FinishAsync(TemplateSoftwareJobItemStatus.Succeeded, TemplateSoftwareJobItemStatus.Failed);
            await modal.Result.RetryCommand.ExecuteAsync(Assert.Single(modal.Result.Items, static item => item.IsFailed));
            await FinishAsync(TemplateSoftwareJobItemStatus.Failed);
            Assert.Equal(["Google.Chrome", "VideoLAN.VLC"], modal.Result.Items.Select(static item => item.WingetId));
            Assert.Equal("1 个应用已安装，1 个安装失败", modal.Result.Title);
            await InstallAsync("VideoLAN.VLC", "Brave.Brave");
            await FinishAsync(TemplateSoftwareJobItemStatus.Succeeded, TemplateSoftwareJobItemStatus.Succeeded);
            Assert.Equal(["VideoLAN.VLC", "Brave.Brave"], modal.Result.Items.Select(static item => item.WingetId));

            // A job without apps, such as the one of another user, has nothing to count.
            modal.ApplyJobStateForTesting(
                service.Job with { OperationId = "swjob-empty", Phase = TemplateSoftwareJobPhase.CompletedWithErrors, Items = [] },
                switchToQueueIfRunning: true);
            Assert.Equal("安装已结束", modal.Result.Title);
            Assert.Equal("模板已锁定，可以正常使用", modal.Result.Detail);

            // 6. Many apps: every row can be reached in the smallest window.
            TemplateSoftwareJobItemState sample = service.Job.Items[0];
            modal.ApplyJobStateForTesting(
                service.Job with
                {
                    OperationId = "swjob-many",
                    Phase = TemplateSoftwareJobPhase.CompletedWithErrors,
                    Items =
                    [
                        .. Enumerable.Range(1, 15).Select(index => sample with
                        {
                            WingetId = $"Many.App{index}",
                            DisplayName = $"应用 {index}",
                            Status = index % 5 == 0 ? TemplateSoftwareJobItemStatus.Failed : TemplateSoftwareJobItemStatus.Succeeded,
                            Detail = index % 5 == 0 ? FakeSoftwareJobService.FailureDetail : null,
                        }),
                    ],
                },
                switchToQueueIfRunning: true);
            (window.Width, window.Height) = (window.MinWidth, window.MinHeight);
            PumpUi(window);
            ScrollViewer results = view.FindControl<ScrollViewer>("FinishedModeContainer")!;
            Assert.True(results.Extent.Height > results.Viewport.Height);
            Assert.True(results.Extent.Width <= results.Viewport.Width);
            CaptureInBothThemes("software-window-finished-many-top");
            results.ScrollToEnd();
            PumpUi(window);
            Assert.Equal(results.Extent.Height - results.Viewport.Height, results.Offset.Y, 1.0);
            CaptureInBothThemes("software-window-finished-many-end");

            async Task InstallAsync(params string[] wingetIds)
            {
                modal.SelectStoreTabCommand.Execute(null);
                PumpUi(window);
                foreach (string wingetId in wingetIds)
                {
                    modal.Store.ToggleCardCommand.Execute(Assert.Single(modal.Store.CuratedApps, card => card.WingetId == wingetId));
                }

                await modal.InstallSelectedCommand.ExecuteAsync(null);
                Assert.Equal(wingetIds, service.Starts[^1].Operations.Select(static operation => operation.WingetId));
            }

            async Task FinishAsync(params TemplateSoftwareJobItemStatus[] statuses)
            {
                service.Complete(statuses);
                await viewModel.RefreshStateAsync();
                PumpUi(window);
                Assert.Equal(TemplateSoftwareModalMode.Finished, modal.Mode);
            }

            void AssertFooter(bool canStop, bool canAdd, bool canChangeLock)
            {
                Assert.Equal(canStop, view.FindControl<Button>("StopQueueButton")!.IsEffectivelyVisible);
                Assert.Equal(canAdd, view.FindControl<Button>("AddMoreToQueueButton")!.IsEffectivelyVisible);
                Assert.Equal(canChangeLock, view.FindControl<CheckBox>("QueueAutoSealCheckBox")!.IsEffectivelyVisible);
            }
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }

        void CaptureInBothThemes(string name)
        {
            CaptureIfRequested(window, captureDir, $"{name}-light.png", minWidth: (int)window.MinWidth, minHeight: (int)window.MinHeight);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, $"{name}-dark.png", minWidth: (int)window.MinWidth, minHeight: (int)window.MinHeight);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);
        }
    }

    [AvaloniaFact]
    public async Task SoftwareCatalogServiceEnforcesThreeTierIconPrecedenceHashRotationAndLearnedPersistence()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        SQLitePCL.Batteries_V2.Init();

        string tempDir = Path.Combine(Path.GetTempPath(), $"SandvisorThreeTierIconTest_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        // Two distinct valid 1x1 RGBA PNGs (different pixel colors -> different SHA-256 hashes).
        byte[] pngA = Convert.FromBase64String(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==");
        byte[] pngB = Convert.FromBase64String(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==");
        string shaA = Convert.ToHexStringLower(SHA256.HashData(pngA));
        string shaB = Convert.ToHexStringLower(SHA256.HashData(pngB));
        Assert.NotEqual(shaA, shaB);

        static byte[] BuildManifestBytes(string chromeSha)
        {
            var manifest = new SoftwareCatalogManifest(
                SchemaVersion: CuratedSoftwareCatalogDefaults.CurrentSchemaVersion,
                UpdatedAtUtc: DateTimeOffset.UtcNow,
                Entries:
                [
                    new SoftwareCatalogEntry(
                        WingetId: "Google.Chrome",
                        DisplayName: "Google Chrome",
                        Category: CuratedSoftwareCatalogDefaults.CategoryIds.Browser,
                        Summary: new SoftwareCatalogLocalizedText("Web browser"),
                        IconKey: "google-chrome",
                        IconRelativePath: "icons/google-chrome.png",
                        IconSha256: chromeSha,
                        NeedsLightBackdrop: false,
                        LatestVersion: "135.0.1"),
                ],
                Combos: []);
            return JsonSerializer.SerializeToUtf8Bytes(manifest, SandvisorCatalogJsonContext.Default.SoftwareCatalogManifest);
        }

        // Build tiny synthetic source2.msix for real debounced community search verification.
        string idxDbPath = Path.Combine(tempDir, "index.db");
        using (var conn = new SqliteConnection($"Data Source={idxDbPath};Pooling=false"))
        {
            conn.Open();
            using SqliteCommand cmd = conn.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE packages (id TEXT NOT NULL, name TEXT NOT NULL, latest_version TEXT, moniker TEXT, publisher TEXT);
                INSERT INTO packages VALUES ('WinMerge.WinMerge', 'WinMerge', '2.16.44', 'winmerge', 'Thingamahoochie');
                INSERT INTO packages VALUES ('Acme.UncachedTool', 'WinMerge Companion Uncached', '1.0.0', 'acmetool', 'Acme');
                """;
            cmd.ExecuteNonQuery();
        }

        string msixPath = Path.Combine(tempDir, "source2.msix");
        using (var zip = ZipFile.Open(msixPath, ZipArchiveMode.Create))
        {
            zip.CreateEntryFromFile(idxDbPath, "Public/index.db");
        }

        byte[] msixBytes = await File.ReadAllBytesAsync(msixPath, ct);

        await using var server = new LoopbackHttpFileServer(
            new Dictionary<string, (byte[] Body, string ContentType, string? ETag)>(StringComparer.OrdinalIgnoreCase)
            {
                ["/catalog/v2/manifest.json"] = (BuildManifestBytes(shaA), "application/json", "\"v1\""),
                ["/catalog/v2/icons/google-chrome.png"] = (pngA, "image/png", null),
                ["/cache/source2.msix"] = (msixBytes, "application/octet-stream", "\"idx1\""),
            });
        server.Start();

        try
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            var templateA = new SoftwareTemplateRecord(
                Id: "tpl-a",
                Name: "Template A",
                Description: string.Empty,
                BaseImageId: "base-1",
                VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-a.vhdx",
                InstalledSoftware: ["Google Chrome", "WinMerge"],
                IsSealedReadOnly: true,
                CreatedAtUtc: now,
                UpdatedAtUtc: now,
                TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion,
                SoftwareInventory:
                [
                    new TemplateSoftwareEntry("Google Chrome", "Google.Chrome", "135.0.1", "Google", "browser", TemplateSoftwareSource.Store, IconKey: "google-chrome"),
                    new TemplateSoftwareEntry("WinMerge", "WinMerge.WinMerge", "2.16.44", "Thingamahoochie", null, TemplateSoftwareSource.Store, IconKey: "winmerge-winmerge"),
                ],
                SoftwareInventoryScannedAtUtc: now);

            SandvisorStateDocument seed = CreateSeedState("en-US") with { Templates = [templateA] };
            int ipcIconFetches = 0;
            var backend = new RecordingBackendClient(seed, [])
            {
                CustomHandler = (req, _) =>
                {
                    if (string.Equals(req.Command, IpcCommands.GetTemplateSoftwareIcons, StringComparison.OrdinalIgnoreCase))
                    {
                        Interlocked.Increment(ref ipcIconFetches);
                        return Task.FromResult<IpcResponse?>(new IpcResponse(
                            req.RequestId,
                            Success: true,
                            TemplateSoftwareIcons: new TemplateSoftwareIconsResponse(
                                req.TemplateId ?? string.Empty,
                                [
                                    new TemplateSoftwareIconEntry("google-chrome", Convert.ToBase64String(pngB), NeedsLightBackdrop: true),
                                    new TemplateSoftwareIconEntry("winmerge-winmerge", Convert.ToBase64String(pngB), NeedsLightBackdrop: true),
                                ])));
                    }

                    return Task.FromResult<IpcResponse?>(null);
                },
            };

            string catalogCacheDir = Path.Combine(tempDir, "catalog-cache");
            string indexCacheDir = Path.Combine(tempDir, "index-cache");
            var feedClient = new CatalogFeedClient(
                catalogBaseUrl: $"{server.BaseUrl}catalog/v2/",
                cacheDirectory: catalogCacheDir,
                allowInsecureLoopbackForTesting: true);
            using var indexReader = new WingetIndexReader(
                sourceMsixUrl: $"{server.BaseUrl}cache/source2.msix",
                cacheDirectory: indexCacheDir,
                requireMicrosoftSignature: false,
                allowInsecureLoopbackForTesting: true);

            using (var catalog = new SoftwareCatalogService(backend, feedClient, indexReader, disableNetworkForTesting: false))
            {
                // 1. Fetch manifest v1 + Tier 3 store icon A.
                var iconUpdatedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                catalog.IconsUpdated += () => iconUpdatedTcs.TrySetResult();

                await catalog.RefreshCatalogAsync(forceRefresh: true, ct);
                await iconUpdatedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

                Bitmap? storeBmpA = catalog.TryGetStoreIcon("google-chrome");
                Assert.NotNull(storeBmpA);

                // 2. Rotate manifest icon SHA-256 to pngB -> store bitmap must atomically swap without prematurely disposing bmpA!
                server.SetRoute("/catalog/v2/manifest.json", (BuildManifestBytes(shaB), "application/json", "\"v2\""));
                server.SetRoute("/catalog/v2/icons/google-chrome.png", (pngB, "image/png", null));

                var rotatedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                catalog.IconsUpdated += () => rotatedTcs.TrySetResult();
                await catalog.RefreshCatalogAsync(forceRefresh: true, ct);
                await rotatedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

                Bitmap? storeBmpB = catalog.TryGetStoreIcon("google-chrome");
                Assert.NotNull(storeBmpB);
                Assert.False(ReferenceEquals(storeBmpA, storeBmpB));
                Assert.Equal(1, storeBmpA.PixelSize.Width); // Deferred disposal: still valid until service Dispose().

                // 3. Load Template A icons -> learns non-curated WinMerge.WinMerge into Tier 2, MUST NOT learn curated Google.Chrome!
                var learnedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                catalog.IconsUpdated += () => learnedTcs.TrySetResult();
                catalog.EnsureTemplateIconsLoaded(templateA);
                await learnedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

                Assert.Null(catalog.TryGetLearnedCommunityIcon("Google.Chrome", out _));
                Bitmap? learnedWinMerge = catalog.TryGetLearnedCommunityIcon("WinMerge.WinMerge", out bool learnedLight);
                Assert.NotNull(learnedWinMerge);
                Assert.True(learnedLight);

                // Strict Tier 3 > Tier 1 precedence for curated app: even though Template A had guest pngB with lightPlate=true,
                // Tier 3 store entry has NeedsLightBackdrop=false and wins!
                Bitmap? resolvedChrome = catalog.TryGetTemplateEntryIcon(templateA.Id, templateA.SoftwareInventory![0], out bool chromeLight);
                Assert.Same(storeBmpB, resolvedChrome);
                Assert.False(chromeLight);

                // 4. Cross-template fallback: Template B (no IPC fetch) resolves WinMerge via Tier 2 learned cache!
                Bitmap? crossTemplateWinMerge = catalog.TryGetTemplateEntryIcon(
                    "tpl-b-other",
                    templateA.SoftwareInventory[1],
                    out bool crossLight);
                Assert.Same(learnedWinMerge, crossTemplateWinMerge);
                Assert.True(crossLight);

                // 5. Real debounced community search binds learned Tier 2 icon to WinMerge and Package placeholder to Acme.UncachedTool!
                using var modalVm = new TemplateSoftwareModalViewModel(
                    backend,
                    catalog,
                    refreshStateAsync: static () => Task.CompletedTask,
                    openEditorDesktopAsync: static _ => Task.CompletedTask,
                    cloneTemplateForEditAsync: static _ => Task.FromResult<SoftwareTemplateRecord?>(null),
                    sealTemplateAsync: static (_, _) => Task.CompletedTask,
                    publishJob: static _ => { },
                    ui: new ShellUiCallbacks(
                        ShowToast: static (_, _, _) => { },
                        ShowErrorDialog: static _ => { },
                        ShowDialog: static _ => { },
                        CloseDialog: static () => { }),
                    closeModal: static () => { });
                modalVm.OpenForTemplate(
                    templateA with { Id = "tpl-b-other", SoftwareInventory = [] },
                    seed.Settings,
                    dependentSandboxCount: 0,
                    isMaintenanceOpen: false,
                    activeOrLatestJob: null);
                modalVm.Store.SearchQuery = "WinMerge";
                DateTimeOffset searchDeadline = DateTimeOffset.UtcNow.AddSeconds(5);
                while (modalVm.Store.CommunityApps.Count < 2 && DateTimeOffset.UtcNow < searchDeadline)
                {
                    Dispatcher.UIThread.RunJobs();
                    await Task.Delay(40, ct);
                }

                StoreAppCardViewModel winMergeRow = Assert.Single(modalVm.Store.CommunityApps, r => r.WingetId == "WinMerge.WinMerge");
                StoreAppCardViewModel uncachedRow = Assert.Single(modalVm.Store.CommunityApps, r => r.WingetId == "Acme.UncachedTool");
                Assert.True(winMergeRow.ShowLightIconPlate);
                Assert.True(uncachedRow.HasNoIcon);
            }

            // 6. Simulate app restart: new SoftwareCatalogService instance immediately loads Tier 2 learned icon from disk with ZERO IPC!
            int ipcBeforeRestart = Volatile.Read(ref ipcIconFetches);
            var feedClientRestart = new CatalogFeedClient(
                catalogBaseUrl: $"{server.BaseUrl}catalog/v2/",
                cacheDirectory: catalogCacheDir,
                allowInsecureLoopbackForTesting: true);
            using var indexReaderRestart = new WingetIndexReader(
                sourceMsixUrl: $"{server.BaseUrl}cache/source2.msix",
                cacheDirectory: indexCacheDir,
                requireMicrosoftSignature: false,
                allowInsecureLoopbackForTesting: true);
            using var catalogAfterRestart = new SoftwareCatalogService(backend, feedClientRestart, indexReaderRestart, disableNetworkForTesting: true);

            Bitmap? persistedLearned = catalogAfterRestart.TryGetLearnedCommunityIcon("WinMerge.WinMerge", out bool persistedLight);
            Assert.NotNull(persistedLearned);
            Assert.True(persistedLight);
            Assert.Null(catalogAfterRestart.TryGetLearnedCommunityIcon("Google.Chrome", out _));
            Assert.Equal(ipcBeforeRestart, Volatile.Read(ref ipcIconFetches));
        }
        finally
        {
            try
            {
                if (Directory.Exists(tempDir))
                {
                    Directory.Delete(tempDir, recursive: true);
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
    public async Task SoftwareStoreSkeletonsDetailDrawerAndInventoryWorkAcrossLightAndDarkAsync()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        string tempDir = Path.Combine(Path.GetTempPath(), $"sandvisor-store-skel-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        SandvisorStateDocument seed = CreateSeedState(SandvisorLocalizer.EnglishLanguageCode);
        var editableTemplate = new SoftwareTemplateRecord(
            Id: "tpl-store-skel",
            Name: "Skeleton Test Template",
            Description: "Editable template with empty initial inventory",
            BaseImageId: seed.BaseImages[0].Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-store-skel.vhdx",
            InstalledSoftware: [],
            IsSealedReadOnly: false,
            CreatedAtUtc: DateTimeOffset.UtcNow,
            UpdatedAtUtc: DateTimeOffset.UtcNow,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion,
            SoftwareInventory: []);

        var state = seed with { Templates = [.. seed.Templates, editableTemplate] };
        var maintSandbox = new RunningSandboxInfo(
            SandboxId: "maint-tpl-store-skel",
            ComputeSystemId: "vm-maint-skel",
            Name: editableTemplate.Name,
            LifecycleMode: LifecycleMode.Persistent,
            State: SandboxInstanceState.Running,
            ActiveWindowCount: 0,
            ActiveProcessCount: 1,
            LocalRdpTunnelPort: 54099,
            BorderAccentHex: "#0066CC",
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: null,
            StartedAtUtc: DateTimeOffset.UtcNow,
            MaintenanceTemplateId: editableTemplate.Id);

        var backend = new RecordingBackendClient(state, [.. CreateSeedRunning(), maintSandbox]);
        TaskCompletionSource? inventoryGate = null;
        backend.CustomHandler = async (req, ct) =>
        {
            if (req.Command == IpcCommands.RefreshTemplateSoftwareInventory && inventoryGate is not null)
            {
                await inventoryGate.Task.WaitAsync(ct);
            }

            return null;
        };

        await using var communityServer = new LoopbackHttpFileServer(
            new Dictionary<string, (byte[] Body, string ContentType, string? ETag)>(StringComparer.OrdinalIgnoreCase));
        TaskCompletionSource? communityGate = null;
        communityServer.OnRequestAsync = async (path, ct) =>
        {
            if (string.Equals(path, "/cache/source2.msix", StringComparison.OrdinalIgnoreCase)
                && communityGate is not null)
            {
                await communityGate.Task.WaitAsync(ct);
            }
        };
        communityServer.Start();

        using var isolatedIndex = new WingetIndexReader(
            sourceMsixUrl: $"{communityServer.BaseUrl}cache/source2.msix",
            cacheDirectory: Path.Combine(tempDir, "winget"),
            requireMicrosoftSignature: false,
            allowInsecureLoopbackForTesting: true);
        var isolatedFeed = new CatalogFeedClient(
            catalogBaseUrl: $"{communityServer.BaseUrl}catalog/v2/",
            cacheDirectory: Path.Combine(tempDir, "catalog"),
            allowInsecureLoopbackForTesting: true);
        using var isolatedCatalog = new SoftwareCatalogService(backend, isolatedFeed, isolatedIndex, disableNetworkForTesting: false);

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail, softwareCatalog: isolatedCatalog);
        viewModel.TemplateSoftwareModal.SetSkeletonTimingsForTesting(TimeSpan.FromMilliseconds(120), TimeSpan.FromMilliseconds(80));

        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            viewModel.CurrentSection = NavigationSection.Templates;
            PumpUi(window);

            viewModel.OpenTemplateSoftwareModal(editableTemplate.Id, preferInventoryTab: true);
            PumpUi(window);

            TemplateSoftwareModalView modalView = FindSingleDescendant<TemplateSoftwareModalView>(window);

            // 1. Slow refresh on empty Inventory -> suppresses empty state, shows 4-row skeleton, then clears cleanly.
            inventoryGate = new(TaskCreationOptions.RunContinuationsAsynchronously);
            Task refreshTask = viewModel.TemplateSoftwareModal.RefreshInventoryFromVmCommand.ExecuteAsync(null);
            Assert.True(viewModel.TemplateSoftwareModal.IsInventoryRefreshPending);
            Assert.False(viewModel.TemplateSoftwareModal.ShowInventoryEmptyState);
            Assert.False(viewModel.TemplateSoftwareModal.ShowInventorySkeleton);
            PumpUi(window);

            DateTimeOffset invDeadline = DateTimeOffset.UtcNow.AddSeconds(3);
            while (!viewModel.TemplateSoftwareModal.ShowInventorySkeleton && DateTimeOffset.UtcNow < invDeadline)
            {
                await Task.Delay(20);
                PumpUi(window);
            }

            Assert.True(viewModel.TemplateSoftwareModal.ShowInventorySkeleton);
            Assert.True(modalView.FindControl<StackPanel>("InventoryRefreshSkeleton")!.IsVisible);

            CaptureIfRequested(window, screenshotDir, "skeleton-software-store-inventory-light.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "skeleton-software-store-inventory-dark.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);

            inventoryGate.TrySetResult();
            inventoryGate = null;
            await refreshTask;
            for (int i = 0; i < 60 && viewModel.TemplateSoftwareModal.ShowInventorySkeleton; i++)
            {
                await Task.Delay(20);
                PumpUi(window);
            }

            Assert.False(viewModel.TemplateSoftwareModal.ShowInventorySkeleton);
            Assert.True(viewModel.TemplateSoftwareModal.ShowInventoryEmptyState);

            // 2. Package Detail Drawer slow manifest fetch -> structured description + metadata skeleton, then real content.
            viewModel.TemplateSoftwareModal.SelectStoreTabCommand.Execute(null);
            PumpUi(window);

            StoreDetailDrawerViewModel drawer = viewModel.TemplateSoftwareModal.Store.DetailDrawer;
            drawer.BeginOpen(
                wingetId: "Git.Git",
                displayName: "Git",
                publisher: "The Git Development Community",
                versionDisplay: "2.49.0",
                manifestVersion: "2.49.0",
                iconBitmap: null,
                needsLightBackdrop: false,
                curatedEntry: null,
                isManualApp: false,
                isBuiltInApp: false,
                willFetchManifest: true);
            Assert.True(viewModel.TemplateSoftwareModal.Store.IsDetailDrawerOpen);
            Assert.True(drawer.IsLoading);
            Assert.True(drawer.IsLoadingPending);
            Assert.False(drawer.ShowLoadingSkeleton);
            Assert.False(drawer.ShowDescriptionSection);
            Assert.False(drawer.ShowMetadataSection);
            Assert.False(drawer.ShowReleaseNotesSection);
            Assert.False(drawer.ShowTagsSection);
            PumpUi(window);

            DateTimeOffset drawerDeadline = DateTimeOffset.UtcNow.AddSeconds(3);
            while (!drawer.ShowLoadingSkeleton && DateTimeOffset.UtcNow < drawerDeadline)
            {
                await Task.Delay(20);
                PumpUi(window);
            }

            Assert.True(drawer.ShowLoadingSkeleton);
            Assert.False(drawer.ShowMetadataSection);
            Assert.True(modalView.GetVisualDescendants().OfType<StackPanel>().Single(panel => panel.Name == "DetailDrawerSkeleton").IsVisible);

            CaptureIfRequested(window, screenshotDir, "skeleton-software-store-drawer-light.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "skeleton-software-store-drawer-dark.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);

            drawer.ApplyManifestDetails(
                new WingetPackageDetails(
                    WingetId: "Git.Git",
                    PackageName: "Git",
                    Publisher: "The Git Development Community",
                    Author: "Git Contributors",
                    PackageVersion: "2.49.0",
                    ShortDescription: "Distributed version control system",
                    Description: "Git is a fast, scalable, distributed revision control system.",
                    License: "GPL-2.0",
                    LicenseUrl: "https://git-scm.com/about/free-and-open-source",
                    PackageUrl: "https://git-scm.com/",
                    PublisherUrl: "https://git-scm.com/",
                    InstallerType: "inno",
                    Architecture: "x64",
                    Scope: "machine",
                    ReleaseDate: "2026-03-10",
                    InstallerSha256: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
                    InstallerUrl: "https://github.com/git-for-windows/git/releases/download/v2.49.0.windows.1/Git-2.49.0-64-bit.exe",
                    ManifestWebUrl: "https://github.com/microsoft/winget-pkgs",
                    ReleaseNotes: null,
                    ReleaseNotesUrl: null,
                    Tags: ["git", "vcs"]),
                installedVersion: null,
                availableUpdateVersion: null);

            Assert.False(drawer.IsLoading);
            for (int i = 0; i < 60 && drawer.ShowLoadingSkeleton; i++)
            {
                await Task.Delay(20);
                PumpUi(window);
            }

            Assert.False(drawer.ShowLoadingSkeleton);
            Assert.True(drawer.ShowDescriptionSection);
            Assert.True(drawer.ShowMetadataSection);
            Assert.True(drawer.ShowTagsSection);
            drawer.Close();
            PumpUi(window);

            // 3. Community search with 0 curated matches -> shows delayed Community skeleton inside StoreCommunityHeaderRow,
            //    suppresses the empty state during search & min-hold, then removes header row & reveals empty state once min-hold clears.
            communityGate = new(TaskCreationOptions.RunContinuationsAsynchronously);
            viewModel.TemplateSoftwareModal.Store.SearchQuery = "zzz-nonexistent-community-pkg";
            PumpUi(window);

            DateTimeOffset skeletonDeadline = DateTimeOffset.UtcNow.AddSeconds(4);
            while (!viewModel.TemplateSoftwareModal.Store.ShowCommunitySkeleton && DateTimeOffset.UtcNow < skeletonDeadline)
            {
                await Task.Delay(25);
                PumpUi(window);
            }

            Assert.True(viewModel.TemplateSoftwareModal.Store.ShowCommunitySkeleton);
            Assert.True(viewModel.TemplateSoftwareModal.Store.ShowCommunitySection);
            Assert.False(viewModel.TemplateSoftwareModal.Store.ShowEmptyState);
            Assert.Contains(viewModel.TemplateSoftwareModal.Store.Rows, static r => r is StoreCommunityHeaderRow);

            // Release loopback server with 404 (0 results) -> min-hold keeps empty state suppressed until hold clears.
            communityGate.TrySetResult();
            communityGate = null;
            DateTimeOffset clearDeadline = DateTimeOffset.UtcNow.AddSeconds(4);
            while (viewModel.TemplateSoftwareModal.Store.ShowCommunitySkeleton && DateTimeOffset.UtcNow < clearDeadline)
            {
                Assert.False(viewModel.TemplateSoftwareModal.Store.ShowEmptyState);
                await Task.Delay(15);
                PumpUi(window);
            }

            Assert.False(viewModel.TemplateSoftwareModal.Store.ShowCommunitySkeleton);
            Assert.False(viewModel.TemplateSoftwareModal.Store.ShowCommunitySection);
            Assert.DoesNotContain(viewModel.TemplateSoftwareModal.Store.Rows, static r => r is StoreCommunityHeaderRow);
            Assert.True(viewModel.TemplateSoftwareModal.Store.ShowEmptyState);
        }
        finally
        {
            inventoryGate?.TrySetCanceled();
            communityGate?.TrySetCanceled();
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.AllowExit = true;
            window.Close();
            try
            {
                if (Directory.Exists(tempDir))
                {
                    Directory.Delete(tempDir, recursive: true);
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
}
