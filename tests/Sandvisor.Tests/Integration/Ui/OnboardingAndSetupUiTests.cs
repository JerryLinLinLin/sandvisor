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
public sealed class OnboardingAndSetupUiTests : AvaloniaUiTestBase
{
    [AvaloniaFact]
    public async Task FirstRunOnboardingWizardProgressesThroughBuildChecklistTemplateGuideAndSkipPersistence()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        // Fresh install: zero base images and OnboardingCompleted == false.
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
        backend.BuildProgressSequence.Enqueue(new BuildProgressInfo(
            OperationId: "op-ob-1",
            Stage: "Reading Windows 11 ISO and checking editions",
            PercentComplete: 15,
            IsCompleted: false,
            StageKey: "BuildStep.MountIso",
            CompletedSteps: []));
        backend.BuildProgressSequence.Enqueue(new BuildProgressInfo(
            OperationId: "op-ob-1",
            Stage: "Installing Windows 11 Pro system files (48%)",
            PercentComplete: 48,
            IsCompleted: false,
            StageKey: "BuildStep.ApplyImage",
            StageArgs: ["Windows 11 Pro", "48"],
            CompletedSteps:
            [
                new BuildStepProgress("BuildStep.MountIsoDone", "Verified Windows 11 ISO"),
            ]));
        backend.BuildProgressSequence.Enqueue(new BuildProgressInfo(
            OperationId: "op-ob-1",
            Stage: "Base image is ready",
            PercentComplete: 100,
            IsCompleted: true,
            StageKey: "BuildStep.BaseImageReady",
            CompletedSteps:
            [
                new BuildStepProgress("BuildStep.MountIsoDone", "Verified Windows 11 ISO"),
                new BuildStepProgress("BuildStep.ApplyImageDone", "Installed Windows 11 Pro system files", ["Windows 11 Pro"]),
                new BuildStepProgress("BuildStep.ConfigureBootDone", "Configured startup and isolation services"),
                new BuildStepProgress("BuildStep.SealBaseImageDone", "Finalized base image"),
            ]));

        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        viewModel.Onboarding.BuildPollInterval = TimeSpan.FromMilliseconds(20);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // First-run triggers full-canvas Onboarding inside exact same MainWindow (workspace hidden).
            Assert.True(viewModel.IsOnboardingActive);
            Assert.False(viewModel.IsWorkspaceVisible);
            Assert.Equal(OnboardingStep.SelectIso, viewModel.Onboarding.CurrentStep);

            OnboardingView onboardingView = FindSingleDescendant<OnboardingView>(window);
            Assert.True(onboardingView.IsVisible);

            // Step 1a exposes the official Microsoft Windows 11 download link directly beneath the subtitle.
            Button? downloadLinkButton = onboardingView.FindControl<Button>("DownloadFromMicrosoftLinkButton");
            Assert.NotNull(downloadLinkButton);
            Assert.True(downloadLinkButton.IsVisible);
            Assert.True(downloadLinkButton.IsEnabled);
            Assert.Equal(OnboardingViewModel.MicrosoftWindows11DownloadUrl, ToolTip.GetTip(downloadLinkButton));

            TextBlock downloadLinkText = Assert.Single(downloadLinkButton.GetVisualDescendants().OfType<TextBlock>());
            SvgIcon downloadLinkIcon = Assert.Single(downloadLinkButton.GetVisualDescendants().OfType<SvgIcon>());
            Assert.Equal(Loc.Instance.OnboardingDownloadFromMicrosoft, downloadLinkText.Text);
            Assert.Equal(IconKind.ExternalLink, downloadLinkIcon.Kind);

            string? openedDownloadUrl = null;
            viewModel.Onboarding.OpenExternalUrlOverride = url => openedDownloadUrl = url;
            Assert.NotNull(downloadLinkButton.Command);
            downloadLinkButton.Command.Execute(downloadLinkButton.CommandParameter);
            Assert.Equal(OnboardingViewModel.MicrosoftWindows11DownloadUrl, openedDownloadUrl);

            // Hover + ToolTip regression: underline & accent styling stay scoped to the link label
            // and never bleed into the button's hosted ToolTip popup TextBlock.
            Point? linkOrigin = downloadLinkButton.TranslatePoint(new Point(10, 10), window);
            Assert.NotNull(linkOrigin);
            try
            {
                window.MouseMove(linkOrigin.Value);
                ToolTip.SetIsOpen(downloadLinkButton, true);
                PumpUi(window);

                Assert.True(downloadLinkButton.IsPointerOver);
                Assert.Equal(TextDecorations.Underline, downloadLinkText.TextDecorations);

                AvaloniaProperty? toolTipProperty = AvaloniaPropertyRegistry.Instance.FindRegistered(typeof(ToolTip), "ToolTip");
                Assert.NotNull(toolTipProperty);
                ToolTip? openToolTip = downloadLinkButton.GetValue(toolTipProperty) as ToolTip;
                Assert.NotNull(openToolTip);
                openToolTip.UpdateLayout();

                TextBlock tipTextBlock = Assert.Single(openToolTip.GetVisualDescendants().OfType<TextBlock>());
                Assert.Equal(OnboardingViewModel.MicrosoftWindows11DownloadUrl, tipTextBlock.Text);
                Assert.Null(tipTextBlock.TextDecorations);
                Assert.Equal(
                    Assert.IsType<SolidColorBrush>(window.FindResource("TooltipFgBrush")).Color,
                    Assert.IsType<SolidColorBrush>(tipTextBlock.Foreground).Color);
            }
            finally
            {
                ToolTip.SetIsOpen(downloadLinkButton, false);
                window.MouseMove(new Point(1, 1));
                PumpUi(window);
            }

            string? onboardingScreenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            if (!string.IsNullOrWhiteSpace(onboardingScreenshotDir))
            {
                double originalWidth = window.Width;
                double originalHeight = window.Height;

                CaptureIfRequested(window, onboardingScreenshotDir, "oobe-step1-select-iso-en-light.png");

                viewModel.Onboarding.ToggleThemeCommand.Execute(null);
                PumpUi(window);
                CaptureIfRequested(window, onboardingScreenshotDir, "oobe-step1-select-iso-en-dark.png");

                window.Width = 820;
                window.Height = 560;
                PumpUi(window);
                CaptureIfRequested(window, onboardingScreenshotDir, "oobe-step1-select-iso-compact-dark.png", minWidth: 800, minHeight: 540);

                window.Width = originalWidth;
                window.Height = originalHeight;
                viewModel.Onboarding.ToggleThemeCommand.Execute(null);
                PumpUi(window);
            }

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);
            Assert.Equal(Loc.Instance.OnboardingDownloadFromMicrosoft, downloadLinkText.Text);
            CaptureIfRequested(window, onboardingScreenshotDir, "oobe-step1-select-iso-zh-light.png");
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            PumpUi(window);
            Assert.Equal(Loc.Instance.OnboardingDownloadFromMicrosoft, downloadLinkText.Text);

            // Step 1a -> Step 1b: Inspect ISO shows ONLY RAIL-supported editions (Pro & Enterprise, excluding Home) and auto-selects first.
            await viewModel.Onboarding.InspectIsoAsync(@"D:\ISOs\Win11_25H2_x64.iso");
            PumpUi(window);

            Assert.Equal(OnboardingStep.PickEdition, viewModel.Onboarding.CurrentStep);
            Assert.Equal(2, viewModel.Onboarding.IsoEditions.Count);
            Assert.All(viewModel.Onboarding.IsoEditions, e => Assert.True(e.IsSupportedForRail));
            Assert.NotNull(viewModel.Onboarding.SelectedEdition);
            Assert.Equal(6, viewModel.Onboarding.SelectedEdition.ImageIndex);
            Assert.True(viewModel.Onboarding.CanStartBuild);

            // Verify progressive checklist invariant directly: ONLY completed steps + ONE active step (never future steps!).
            viewModel.Onboarding.ApplyBuildProgress(new BuildProgressInfo(
                OperationId: "op-check",
                Stage: "Applying Windows 11 Pro system image (48%)",
                PercentComplete: 48,
                IsCompleted: false,
                StageKey: "BuildStep.ApplyImage",
                StageArgs: ["Windows 11 Pro", "48"],
                CompletedSteps:
                [
                    new BuildStepProgress("BuildStep.MountIsoDone", "Mounted Windows 11 ISO and verified image"),
                ]));
            Assert.Equal(2, viewModel.Onboarding.BuildSteps.Count);
            Assert.True(viewModel.Onboarding.BuildSteps[0].IsCompleted);
            Assert.True(viewModel.Onboarding.BuildSteps[1].IsActive);

            // Verify live language switch dynamically re-translates progressive build steps.
            string englishDoneStep = viewModel.Onboarding.BuildSteps[0].DisplayText;
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);
            Assert.NotEqual(englishDoneStep, viewModel.Onboarding.BuildSteps[0].DisplayText);
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            PumpUi(window);

            // Step 1b -> Step 2 (Pure Base Image Build ONLY) -> automatic advance to Step 3a (TemplateGuide) when complete.
            await viewModel.Onboarding.StartBuildCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Equal(OnboardingStep.TemplateGuide, viewModel.Onboarding.CurrentStep);
            Assert.True(viewModel.Onboarding.IsSeg1Done);
            Assert.True(viewModel.Onboarding.IsSeg2Done);
            Assert.True(viewModel.Onboarding.IsSeg3Active);
            Assert.True(viewModel.Onboarding.ShowSkipButton);
            Assert.Single(viewModel.Library.BaseImages);
            Assert.Empty(viewModel.Library.Templates);
            Assert.Equal(Loc.Instance.OnboardingCreateDefaultTemplateButton, viewModel.Onboarding.TemplateStepContinueLabel);
            CaptureIfRequested(window, onboardingScreenshotDir, "oobe-step3-choice-default-light.png");

            // Capture Custom Template selected state in Dark mode before starting build.
            viewModel.Onboarding.SelectCustomTemplateChoiceCommand.Execute(null);
            viewModel.Onboarding.CustomTemplateName = "Office Review";
            viewModel.Onboarding.CustomTemplateDescription = "PDF & Office tools";
            viewModel.Onboarding.ToggleThemeCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, onboardingScreenshotDir, "oobe-step3-choice-custom-dark.png");
            viewModel.Onboarding.ToggleThemeCommand.Execute(null);
            PumpUi(window);

            // Step 3a -> Step 3b (Dedicated Template Build view): create custom template, verify cancel returns to Step 3a,
            // then run to completion and advance to Step 4 (Ready) with Skip hidden.
            backend.TemplateBuildProgressSequence.Enqueue(new BuildProgressInfo(
                OperationId: "op-ob-tpl-cancel",
                Stage: "Staging sandbox guest components",
                PercentComplete: 35,
                IsCompleted: false,
                StageKey: "TemplateStep.StagingGuest",
                CompletedSteps:
                [
                    new BuildStepProgress("TemplateStep.CreatingDiskDone", "Created template disk"),
                ],
                TargetName: "Office Review"));
            backend.TemplateBuildProgressSequence.Enqueue(new BuildProgressInfo(
                OperationId: "op-ob-tpl-cancel",
                Stage: "Completing first-boot Windows setup (this may take a few minutes)",
                PercentComplete: 62,
                IsCompleted: false,
                StageKey: "TemplateStep.SpecializingWindows",
                CompletedSteps:
                [
                    new BuildStepProgress("TemplateStep.CreatingDiskDone", "Created template disk"),
                    new BuildStepProgress("TemplateStep.StagingGuestDone", "Staged sandbox guest components"),
                ],
                TargetName: "Office Review"));

            Assert.Equal(Loc.Instance.OnboardingCreateTemplateButton, viewModel.Onboarding.TemplateStepContinueLabel);

            viewModel.Onboarding.BuildPollInterval = TimeSpan.FromSeconds(10);
            Task cancelableBuildTask = viewModel.Onboarding.ContinueFromTemplateStepCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Equal(OnboardingStep.BuildingTemplate, viewModel.Onboarding.CurrentStep);
            Assert.True(viewModel.Onboarding.IsSeg3Active);
            Assert.True(viewModel.Onboarding.IsCreatingTemplate);
            Assert.True(viewModel.Onboarding.CanCancelTemplateBuild);
            CaptureIfRequested(window, onboardingScreenshotDir, "oobe-step3-building-light.png");

            await viewModel.Onboarding.CancelTemplateBuildCommand.ExecuteAsync(null);
            await cancelableBuildTask;
            PumpUi(window);

            Assert.Equal(OnboardingStep.TemplateGuide, viewModel.Onboarding.CurrentStep);
            Assert.False(viewModel.Onboarding.IsCreatingTemplate);
            Assert.Contains(backend.SentRequests, r => r.Command == IpcCommands.CancelTemplateBuild);

            // Re-run Step 3a -> Step 3b to completion (using Default Template choice).
            viewModel.Onboarding.BuildPollInterval = TimeSpan.FromMilliseconds(20);
            viewModel.Onboarding.SelectCleanTemplateChoiceCommand.Execute(null);
            backend.TemplateBuildProgressSequence.Enqueue(new BuildProgressInfo(
                OperationId: "op-ob-tpl-1",
                Stage: "Staging sandbox guest components",
                PercentComplete: 55,
                IsCompleted: false,
                StageKey: "TemplateStep.StagingGuest",
                CompletedSteps:
                [
                    new BuildStepProgress("TemplateStep.CreatingDiskDone", "Created template disk"),
                ],
                TargetName: "Default Template"));
            backend.TemplateBuildProgressSequence.Enqueue(new BuildProgressInfo(
                OperationId: "op-ob-tpl-1",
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
                TargetName: "Default Template"));

            await viewModel.Onboarding.ContinueFromTemplateStepCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Equal(OnboardingStep.Ready, viewModel.Onboarding.CurrentStep);
            Assert.True(viewModel.Onboarding.IsSeg3Done);
            Assert.False(viewModel.Onboarding.ShowSkipButton);
            Assert.Equal("Default Template", viewModel.Onboarding.SummaryDefaultTemplateName);
            Assert.Contains(backend.SentRequests, r => r.Command == IpcCommands.CreateTemplate && r.CreateTemplate?.Name == "Default Template");
            Assert.Contains(backend.SentRequests, r => r.Command == IpcCommands.GetTemplateBuildProgress && r.Name == "op-ob-tpl-1");
            CaptureIfRequested(window, onboardingScreenshotDir, "oobe-step4-ready-light.png");
            viewModel.Onboarding.ToggleThemeCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, onboardingScreenshotDir, "oobe-step4-ready-dark.png");
            viewModel.Onboarding.ToggleThemeCommand.Execute(null);
            PumpUi(window);

            // Step 4 -> Finish seamlessly switches to Home (Target: New) and persists OnboardingCompleted = true.
            await viewModel.Onboarding.FinishOnboardingCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.False(viewModel.IsOnboardingActive);
            Assert.True(viewModel.IsWorkspaceVisible);
            Assert.Equal(NavigationSection.Home, viewModel.CurrentSection);
            Assert.Equal(HomeTargetMode.NewSandbox, viewModel.TargetMode);
            Assert.Contains(
                backend.SentRequests,
                r => r.Command == IpcCommands.UpdateSettings && r.Settings?.OnboardingCompleted == true);
        }
        finally
        {
            window.Close();
        }

        // Verify localized Default Template naming collision resolution.
        using (SandvisorLocalizer.BeginScope(SandvisorLocalizer.EnglishLanguageCode))
        {
            Assert.Equal("Default Template", OnboardingViewModel.ResolveDefaultTemplateName(["Custom Tools"], "Windows 11 Pro"));
            Assert.Equal(
                "Default Template (Windows 11 Pro)",
                OnboardingViewModel.ResolveDefaultTemplateName(["Default Template"], "Windows 11 Pro"));
        }

        using (SandvisorLocalizer.BeginScope(SandvisorLocalizer.SimplifiedChineseLanguageCode))
        {
            Assert.Equal("默认模板", OnboardingViewModel.ResolveDefaultTemplateName(["Custom Tools"], "Windows 11 Pro"));
            Assert.Equal(
                "默认模板 (Windows 11 Pro)",
                OnboardingViewModel.ResolveDefaultTemplateName(["默认模板"], "Windows 11 Pro"));
        }

        // Verify Skip persists OnboardingCompleted = true and never re-enters onboarding on subsequent refreshes.
        var skipBackend = new RecordingBackendClient(freshState);
        using var skipRail = new RecordingRailSessionController();
        using var skipVm = new MainViewModel(skipBackend, skipRail);

        await skipVm.RefreshStateAsync();
        Assert.True(skipVm.IsOnboardingActive);

        await skipVm.Onboarding.SkipOnboardingCommand.ExecuteAsync(null);
        Assert.False(skipVm.IsOnboardingActive);
        Assert.Equal(NavigationSection.Home, skipVm.CurrentSection);
        Assert.Contains(
            skipBackend.SentRequests,
            r => r.Command == IpcCommands.UpdateSettings && r.Settings?.OnboardingCompleted == true);

        await skipVm.RefreshStateAsync();
        Assert.False(skipVm.IsOnboardingActive);

        // Verify Skip during Step 2 (pure Base Image build) routes directly to BaseImages with ONLY base-image progress
        // and Home shows BuildingBaseImage overlay.
        BuildProgressInfo? liveBaseBuild = new(
            OperationId: "op-skip-base",
            Stage: "Installing Windows 11 Pro system files (54%)",
            PercentComplete: 54,
            IsCompleted: false,
            StageKey: "BuildStep.ApplyImage",
            StageArgs: ["Windows 11 Pro", "54"],
            CompletedSteps:
            [
                new BuildStepProgress("BuildStep.MountIsoDone", "Verified Windows 11 ISO"),
            ]);
        var skipBaseBackend = new RecordingBackendClient(freshState);
        skipBaseBackend.CustomHandler = (req, _) => req.Command == IpcCommands.GetStatus
            ? Task.FromResult<IpcResponse?>(new IpcResponse(req.RequestId, Success: true, State: skipBaseBackend.CurrentState, BuildProgress: liveBaseBuild))
            : Task.FromResult<IpcResponse?>(null);
        using var skipBaseRail = new RecordingRailSessionController();
        var skipBaseVm = new MainViewModel(skipBaseBackend, skipBaseRail);
        skipBaseVm.Onboarding.BuildPollInterval = TimeSpan.FromSeconds(10);
        skipBaseVm.Library.BaseImageBuildPollInterval = TimeSpan.FromSeconds(10);
        var skipBaseWindow = new MainWindow(skipBaseVm, ownsViewModel: true, enableBackgroundPolling: false);
        try
        {
            string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            skipBaseWindow.Show();
            await skipBaseVm.RefreshStateAsync();
            PumpUi(skipBaseWindow);
            Assert.True(skipBaseVm.IsOnboardingActive);
            Assert.Equal(OnboardingStep.Building, skipBaseVm.Onboarding.CurrentStep);
            CaptureIfRequested(skipBaseWindow, screenshotDir, "oobe-step2-base-light.png");

            await skipBaseVm.Onboarding.SkipOnboardingCommand.ExecuteAsync(null);
            PumpUi(skipBaseWindow);
            Assert.False(skipBaseVm.IsOnboardingActive);
            Assert.Equal(NavigationSection.BaseImages, skipBaseVm.CurrentSection);
            Assert.True(skipBaseVm.Library.IsBuilding);
            Assert.False(skipBaseVm.Library.IsTemplateBuilding);
            Assert.Equal(54, skipBaseVm.Library.BuildProgressPercent);
            Assert.Equal(Loc.Instance.HomeBuildingBaseImageOverlayTitle, skipBaseVm.HomeOutdatedOverlayTitle);
            Assert.True(skipBaseVm.ShowHomeOverlayBuildingIcon);
            Assert.False(skipBaseVm.ShowHomeOverlayNoBaseImageIcon);
            CaptureIfRequested(skipBaseWindow, screenshotDir, "oobe-skip-step2-baseimages-light.png");

            skipBaseVm.NavigateHomeCommand.Execute(null);
            PumpUi(skipBaseWindow);
            CaptureIfRequested(skipBaseWindow, screenshotDir, "oobe-skip-step2-home-light.png");
        }
        finally
        {
            skipBaseWindow.AllowExit = true;
            skipBaseWindow.Close();
        }

        // Verify mid-OOBE restart recovery (compatible base image exists, 0 templates, OnboardingCompleted == false):
        // automatically resumes at Step 3a (TemplateGuide), and if a template build is running, resumes at Step 3b
        // (BuildingTemplate); Skip during Step 3b routes directly to Templates (never BaseImages!).
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var builtBase = new BaseImageRecord(
            Id: "base-ready-1",
            Name: "Windows 11",
            EditionName: "Windows 11 Pro",
            VhdxPath: @"C:\ProgramData\Sandvisor\base-images\base-ready-1.vhdx",
            VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
            FileSizeBytes: 15L * 1024 * 1024 * 1024,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: now,
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);
        SandvisorStateDocument baseReadyNoTemplateState = freshState with
        {
            BaseImages = [builtBase],
            Templates = [],
        };

        var resumeGuideBackend = new RecordingBackendClient(baseReadyNoTemplateState);
        using var resumeGuideRail = new RecordingRailSessionController();
        using var resumeGuideVm = new MainViewModel(resumeGuideBackend, resumeGuideRail);
        await resumeGuideVm.RefreshStateAsync();
        Assert.True(resumeGuideVm.IsOnboardingActive);
        Assert.Equal(OnboardingStep.TemplateGuide, resumeGuideVm.Onboarding.CurrentStep);

        BuildProgressInfo liveTemplateBuild = new(
            OperationId: "op-skip-tpl",
            Stage: "Completing first-boot Windows setup (this may take a few minutes)",
            PercentComplete: 68,
            IsCompleted: false,
            StageKey: "TemplateStep.SpecializingWindows",
            CompletedSteps:
            [
                new BuildStepProgress("TemplateStep.CreatingDiskDone", "Created template disk"),
                new BuildStepProgress("TemplateStep.StagingGuestDone", "Staged sandbox guest components"),
            ],
            TargetName: "Default Template");
        var skipTplBackend = new RecordingBackendClient(baseReadyNoTemplateState);
        skipTplBackend.CustomHandler = (req, _) => req.Command == IpcCommands.GetStatus
            ? Task.FromResult<IpcResponse?>(new IpcResponse(req.RequestId, Success: true, State: skipTplBackend.CurrentState, TemplateBuildProgress: liveTemplateBuild))
            : Task.FromResult<IpcResponse?>(null);
        using var skipTplRail = new RecordingRailSessionController();
        var skipTplVm = new MainViewModel(skipTplBackend, skipTplRail);
        skipTplVm.Onboarding.BuildPollInterval = TimeSpan.FromSeconds(10);
        skipTplVm.Library.TemplateBuildPollInterval = TimeSpan.FromSeconds(10);
        var skipTplWindow = new MainWindow(skipTplVm, ownsViewModel: true, enableBackgroundPolling: false);
        try
        {
            string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            skipTplWindow.Show();
            await skipTplVm.RefreshStateAsync();
            PumpUi(skipTplWindow);
            Assert.True(skipTplVm.IsOnboardingActive);
            Assert.Equal(OnboardingStep.BuildingTemplate, skipTplVm.Onboarding.CurrentStep);
            Assert.True(skipTplVm.Onboarding.IsCreatingTemplate);

            // Capture Dark-mode Step 3b before skipping.
            skipTplVm.Onboarding.ToggleThemeCommand.Execute(null);
            PumpUi(skipTplWindow);
            CaptureIfRequested(skipTplWindow, screenshotDir, "oobe-step3-building-dark.png");
            skipTplVm.Onboarding.ToggleThemeCommand.Execute(null);
            PumpUi(skipTplWindow);

            await skipTplVm.Onboarding.SkipOnboardingCommand.ExecuteAsync(null);
            PumpUi(skipTplWindow);
            Assert.False(skipTplVm.IsOnboardingActive);
            Assert.Equal(NavigationSection.Templates, skipTplVm.CurrentSection);
            Assert.True(skipTplVm.Library.IsTemplateBuilding);
            Assert.False(skipTplVm.Library.IsBuilding);
            Assert.False(skipTplVm.Library.HasBuildProgress);
            Assert.Equal(68, skipTplVm.Library.TemplateBuildProgressPercent);
            Assert.Equal("Default Template", skipTplVm.Library.TemplateBuildTargetName);
            Assert.Equal(Loc.Instance.HomeBuildingTemplateOverlayTitle, skipTplVm.HomeOutdatedOverlayTitle);
            Assert.True(skipTplVm.ShowHomeOverlayBuildingIcon);
            CaptureIfRequested(skipTplWindow, screenshotDir, "oobe-skip-step3-templates-light.png");

            // Also verify BaseImages page has NO template progress mixed in after Step 3 skip.
            skipTplVm.NavigateBaseImagesCommand.Execute(null);
            PumpUi(skipTplWindow);
            CaptureIfRequested(skipTplWindow, screenshotDir, "oobe-skip-step3-baseimages-clean-light.png");

            // Capture Dark-mode Templates page and Home overlay for complete Light/Dark visual proof.
            skipTplVm.NavigateTemplatesCommand.Execute(null);
            skipTplVm.ToggleThemeCommand.Execute(null);
            PumpUi(skipTplWindow);
            CaptureIfRequested(skipTplWindow, screenshotDir, "oobe-skip-step3-templates-dark.png");

            skipTplVm.NavigateHomeCommand.Execute(null);
            PumpUi(skipTplWindow);
            CaptureIfRequested(skipTplWindow, screenshotDir, "oobe-skip-step3-home-dark.png");
        }
        finally
        {
            skipTplWindow.AllowExit = true;
            skipTplWindow.Close();
        }

        // Regression tests for async race conditions verified during independent review:
        // (a) Cancel racing with clean TemplateStep.Ready completion transitions to Ready (not falsely canceled).
        var cancelReadyRaceBackend = new RecordingBackendClient(baseReadyNoTemplateState);
        var readyTemplate = new SoftwareTemplateRecord(
            Id: "tpl-race-ready",
            Name: "Default Template",
            Description: string.Empty,
            BaseImageId: builtBase.Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-race-ready.vhdx",
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);
        cancelReadyRaceBackend.CustomHandler = (req, _) =>
        {
            if (req.Command == IpcCommands.CreateTemplate)
            {
                return Task.FromResult<IpcResponse?>(new IpcResponse(
                    req.RequestId,
                    Success: true,
                    State: cancelReadyRaceBackend.CurrentState,
                    TemplateBuildProgress: new BuildProgressInfo(
                        OperationId: "op-race-ready",
                        Stage: "Finalizing template configuration",
                        PercentComplete: 95,
                        IsCompleted: false,
                        StageKey: "TemplateStep.Finalizing",
                        TargetName: "Default Template")));
            }

            if (req.Command == IpcCommands.CancelTemplateBuild)
            {
                cancelReadyRaceBackend.UpdateState(s => s with { Templates = [readyTemplate] });
                return Task.FromResult<IpcResponse?>(new IpcResponse(
                    req.RequestId,
                    Success: true,
                    State: cancelReadyRaceBackend.CurrentState,
                    Template: readyTemplate,
                    TemplateBuildProgress: new BuildProgressInfo(
                        OperationId: "op-race-ready",
                        Stage: "Template is ready",
                        PercentComplete: 100,
                        IsCompleted: true,
                        StageKey: "TemplateStep.Ready",
                        TargetName: "Default Template")));
            }

            return Task.FromResult<IpcResponse?>(null);
        };
        using var cancelReadyRaceRail = new RecordingRailSessionController();
        using var cancelReadyRaceVm = new MainViewModel(cancelReadyRaceBackend, cancelReadyRaceRail);
        cancelReadyRaceVm.Onboarding.BuildPollInterval = TimeSpan.FromSeconds(10);
        await cancelReadyRaceVm.RefreshStateAsync();
        Assert.Equal(OnboardingStep.TemplateGuide, cancelReadyRaceVm.Onboarding.CurrentStep);

        Task raceCreateTask = cancelReadyRaceVm.Onboarding.ContinueFromTemplateStepCommand.ExecuteAsync(null);
        Assert.Equal(OnboardingStep.BuildingTemplate, cancelReadyRaceVm.Onboarding.CurrentStep);
        await cancelReadyRaceVm.Onboarding.CancelTemplateBuildCommand.ExecuteAsync(null);
        await raceCreateTask;
        Assert.Equal(OnboardingStep.Ready, cancelReadyRaceVm.Onboarding.CurrentStep);
        Assert.Equal("Default Template", cancelReadyRaceVm.Onboarding.SummaryDefaultTemplateName);

        // (b) Clicking Skip while CreateTemplate IPC is in flight must not start an orphaned OOBE poll loop.
        var inFlightCreateTcs = new TaskCompletionSource<IpcResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
        var inFlightSkipBackend = new RecordingBackendClient(baseReadyNoTemplateState);
        inFlightSkipBackend.CustomHandler = (req, _) => req.Command == IpcCommands.CreateTemplate
            ? inFlightCreateTcs.Task.ContinueWith<IpcResponse?>(t => t.Result, TaskScheduler.Default)
            : Task.FromResult<IpcResponse?>(null);
        using var inFlightSkipRail = new RecordingRailSessionController();
        using var inFlightSkipVm = new MainViewModel(inFlightSkipBackend, inFlightSkipRail);
        inFlightSkipVm.Onboarding.BuildPollInterval = TimeSpan.FromMilliseconds(20);
        await inFlightSkipVm.RefreshStateAsync();
        Assert.Equal(OnboardingStep.TemplateGuide, inFlightSkipVm.Onboarding.CurrentStep);

        Task pendingCreateTask = inFlightSkipVm.Onboarding.ContinueFromTemplateStepCommand.ExecuteAsync(null);
        Assert.Equal(OnboardingStep.BuildingTemplate, inFlightSkipVm.Onboarding.CurrentStep);

        await inFlightSkipVm.Onboarding.SkipOnboardingCommand.ExecuteAsync(null);
        Assert.False(inFlightSkipVm.IsOnboardingActive);
        Assert.Equal(NavigationSection.Templates, inFlightSkipVm.CurrentSection);

        inFlightCreateTcs.SetResult(new IpcResponse(
            "req-inflight",
            Success: true,
            State: inFlightSkipBackend.CurrentState,
            TemplateBuildProgress: new BuildProgressInfo(
                OperationId: "op-inflight-skip",
                Stage: "Staging sandbox guest components",
                PercentComplete: 40,
                IsCompleted: false,
                StageKey: "TemplateStep.StagingGuest",
                TargetName: "Default Template")));
        await pendingCreateTask;
        await Task.Delay(60);
        Assert.False(inFlightSkipVm.Onboarding.IsCreatingTemplate);
        Assert.DoesNotContain(inFlightSkipBackend.SentRequests, r => r.Command == IpcCommands.GetTemplateBuildProgress);

        // (c) LibraryViewModel.SyncLiveBuildProgress ignores stale completed op-1 and null progress while op-2 starts/runs.
        var inFlightLibraryBuildTcs = new TaskCompletionSource<IpcResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
        var libraryRaceBackend = new RecordingBackendClient(freshState with { Settings = freshState.Settings with { OnboardingCompleted = true } });
        libraryRaceBackend.CustomHandler = (req, _) => req.Command == IpcCommands.BuildBaseImage
            ? inFlightLibraryBuildTcs.Task.ContinueWith<IpcResponse?>(t => t.Result, TaskScheduler.Default)
            : Task.FromResult<IpcResponse?>(null);
        using var libraryRaceRail = new RecordingRailSessionController();
        using var libraryRaceVm = new MainViewModel(libraryRaceBackend, libraryRaceRail);
        libraryRaceVm.Library.BaseImageBuildPollInterval = TimeSpan.FromSeconds(10);
        libraryRaceVm.Library.IsoPath = @"C:\ISOs\Win11.iso";
        await libraryRaceVm.Library.InspectIsoCommand.ExecuteAsync(null);

        Task libraryBuildTask = libraryRaceVm.Library.BuildEditionCommand.ExecuteAsync(libraryRaceVm.Library.IsoEditions[0]);
        Assert.True(libraryRaceVm.Library.IsBuilding);

        // Refresh landing with null or stale completed progress while BuildBaseImage IPC is in flight must not clear IsBuilding.
        libraryRaceVm.Library.SyncLiveBuildProgress(null);
        libraryRaceVm.Library.SyncLiveBuildProgress(new BuildProgressInfo(
            OperationId: "op-old-1",
            Stage: "Base image is ready",
            PercentComplete: 100,
            IsCompleted: true,
            StageKey: "BuildStep.BaseImageReady"));
        Assert.True(libraryRaceVm.Library.IsBuilding);

        inFlightLibraryBuildTcs.SetResult(new IpcResponse(
            "req-lib-build",
            Success: true,
            State: libraryRaceBackend.CurrentState,
            BuildProgress: new BuildProgressInfo(
                OperationId: "op-new-2",
                Stage: "Installing Windows 11 Pro system files (22%)",
                PercentComplete: 22,
                IsCompleted: false,
                StageKey: "BuildStep.ApplyImage",
                StageArgs: ["Windows 11 Pro", "22"])));
        await Task.Delay(30);
        Assert.True(libraryRaceVm.Library.IsBuilding);
        Assert.Equal(22, libraryRaceVm.Library.BuildProgressPercent);

        // Stale completed op-old-1 arriving while op-new-2 is active must not cancel or clear op-new-2.
        libraryRaceVm.Library.SyncLiveBuildProgress(new BuildProgressInfo(
            OperationId: "op-old-1",
            Stage: "Base image is ready",
            PercentComplete: 100,
            IsCompleted: true,
            StageKey: "BuildStep.BaseImageReady"));
        Assert.True(libraryRaceVm.Library.IsBuilding);
        Assert.Equal(22, libraryRaceVm.Library.BuildProgressPercent);

        // Matching completion for op-new-2 clears cleanly.
        libraryRaceVm.Library.SyncLiveBuildProgress(new BuildProgressInfo(
            OperationId: "op-new-2",
            Stage: "Base image is ready",
            PercentComplete: 100,
            IsCompleted: true,
            StageKey: "BuildStep.BaseImageReady"));
        await libraryBuildTask;
        Assert.False(libraryRaceVm.Library.IsBuilding);
    }

    [AvaloniaFact]
    public void SetupCompleteScreenShowsSandvisorIconWithBottomRightCheckBadge()
    {
        Assembly setupAssembly = SetupAssemblyLoader.LoadSetupAssembly();
        Type optionsType = setupAssembly.GetType("Sandvisor.Setup.Engine.SetupOptions", throwOnError: true)!;
        Type vmType = setupAssembly.GetType("Sandvisor.Setup.ViewModels.SetupViewModel", throwOnError: true)!;
        Type screenEnum = setupAssembly.GetType("Sandvisor.Setup.ViewModels.SetupScreen", throwOnError: true)!;
        Type opModeEnum = setupAssembly.GetType("Sandvisor.Setup.ViewModels.SetupOperationMode", throwOnError: true)!;
        Type windowType = setupAssembly.GetType("Sandvisor.Setup.MainWindow", throwOnError: true)!;

        string[] setupArgs = ["--lang", "zh-CN", "--theme", "light"];
        object options = optionsType.GetMethod("Parse", BindingFlags.Public | BindingFlags.Static)!
            .Invoke(null, [setupArgs])!;
        object vm = Activator.CreateInstance(
            vmType,
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public,
            binder: null,
            args: [options],
            culture: null)!;

        Window setupWindow = (Window)Activator.CreateInstance(
            windowType,
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public,
            binder: null,
            args: [vm],
            culture: null)!;
        setupWindow.Styles.Add(new global::Avalonia.Markup.Xaml.Styling.StyleInclude(new Uri("avares://Sandvisor.Setup/App.axaml"))
        {
            Source = new Uri("avares://Sandvisor.Setup/Styles/SetupTheme.axaml"),
        });

        setupWindow.Show();
        try
        {
            PropertyInfo currentScreenProp = vmType.GetProperty("CurrentScreen")!;
            PropertyInfo opModeProp = vmType.GetProperty("OperationMode")!;
            object installMode = Enum.Parse(opModeEnum, "Install");
            object uninstallMode = Enum.Parse(opModeEnum, "Uninstall");
            object completeScreen = Enum.Parse(screenEnum, "Complete");

            opModeProp.SetValue(vm, installMode);
            currentScreenProp.SetValue(vm, completeScreen);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            setupWindow.RequestedThemeVariant = global::Avalonia.Styling.ThemeVariant.Light;
            PumpUi(setupWindow);

            Panel badgeHost = Assert.IsType<Panel>(setupWindow.FindControl<Panel>("InstallCompleteBadgeHost"));
            Border checkBadge = Assert.IsType<Border>(setupWindow.FindControl<Border>("InstallCompleteCheckBadge"));
            Assert.True(badgeHost.IsEffectivelyVisible);
            Assert.True(checkBadge.IsEffectivelyVisible);

            Point? hostOrigin = badgeHost.TranslatePoint(new Point(0, 0), setupWindow);
            Point? badgeOrigin = checkBadge.TranslatePoint(new Point(0, 0), setupWindow);
            Assert.NotNull(hostOrigin);
            Assert.NotNull(badgeOrigin);
            Assert.True(badgeOrigin.Value.X > hostOrigin.Value.X + 20.0, "Check badge should sit at the right edge of the Sandvisor icon.");
            Assert.True(badgeOrigin.Value.Y > hostOrigin.Value.Y + 20.0, "Check badge should sit at the bottom edge of the Sandvisor icon.");

            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(setupWindow, captureDir, "ui-setup-complete-light.png", minWidth: 500, minHeight: 400);

                setupWindow.RequestedThemeVariant = global::Avalonia.Styling.ThemeVariant.Dark;
                PumpUi(setupWindow);
                CaptureIfRequested(setupWindow, captureDir, "ui-setup-complete-dark.png", minWidth: 500, minHeight: 400);
                setupWindow.RequestedThemeVariant = global::Avalonia.Styling.ThemeVariant.Light;
                PumpUi(setupWindow);
            }

            // Uninstall complete keeps neutral slate check instead of install brand badge.
            opModeProp.SetValue(vm, uninstallMode);
            PumpUi(setupWindow);
            Assert.False(badgeHost.IsEffectivelyVisible);
        }
        finally
        {
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            setupWindow.Close();
        }
    }

    [AvaloniaFact]
    public void SetupInstallUninstallAndUpdateWindowsUseWin11RoundedCornersWithoutInnerSquareBorder()
    {
        Assembly setupAssembly = SetupAssemblyLoader.LoadSetupAssembly();
        Type optionsType = setupAssembly.GetType("Sandvisor.Setup.Engine.SetupOptions", throwOnError: true)!;
        Type setupVmType = setupAssembly.GetType("Sandvisor.Setup.ViewModels.SetupViewModel", throwOnError: true)!;
        Type screenEnum = setupAssembly.GetType("Sandvisor.Setup.ViewModels.SetupScreen", throwOnError: true)!;
        Type opModeEnum = setupAssembly.GetType("Sandvisor.Setup.ViewModels.SetupOperationMode", throwOnError: true)!;
        Type setupWindowType = setupAssembly.GetType("Sandvisor.Setup.MainWindow", throwOnError: true)!;
        Type updateVmType = setupAssembly.GetType("Sandvisor.Setup.ViewModels.UpdateProgressViewModel", throwOnError: true)!;
        Type updateWindowType = setupAssembly.GetType("Sandvisor.Setup.Views.UpdateProgressWindow", throwOnError: true)!;

        string[] setupArgs = ["--lang", "zh-CN", "--theme", "light"];
        object setupOptions = optionsType.GetMethod("Parse", BindingFlags.Public | BindingFlags.Static)!
            .Invoke(null, [setupArgs])!;
        object setupVm = Activator.CreateInstance(
            setupVmType,
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public,
            binder: null,
            args: [setupOptions],
            culture: null)!;

        Window setupWindow = (Window)Activator.CreateInstance(
            setupWindowType,
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public,
            binder: null,
            args: [setupVm],
            culture: null)!;
        setupWindow.Styles.Add(new global::Avalonia.Markup.Xaml.Styling.StyleInclude(new Uri("avares://Sandvisor.Setup/App.axaml"))
        {
            Source = new Uri("avares://Sandvisor.Setup/Styles/SetupTheme.axaml"),
        });

        string[] updateArgs = ["--update", "--lang", "zh-CN", "--theme", "light"];
        object updateOptions = optionsType.GetMethod("Parse", BindingFlags.Public | BindingFlags.Static)!
            .Invoke(null, [updateArgs])!;
        object updateVm = Activator.CreateInstance(
            updateVmType,
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public,
            binder: null,
            args: [updateOptions],
            culture: null)!;

        // Prevent UpdateProgressWindow.OnWindowOpened from running a real upgrade workflow during headless rendering.
        FieldInfo startedField = updateVmType.GetField("_started", BindingFlags.Instance | BindingFlags.NonPublic)!;
        startedField.SetValue(updateVm, true);
        updateVmType.GetProperty("ProgressPercent")!.SetValue(updateVm, 62);

        Window updateWindow = (Window)Activator.CreateInstance(
            updateWindowType,
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public,
            binder: null,
            args: [updateVm],
            culture: null)!;
        updateWindow.Styles.Add(new global::Avalonia.Markup.Xaml.Styling.StyleInclude(new Uri("avares://Sandvisor.Setup/App.axaml"))
        {
            Source = new Uri("avares://Sandvisor.Setup/Styles/SetupTheme.axaml"),
        });

        setupWindow.Show();
        updateWindow.Show();
        try
        {
            // Both Setup windows use WindowDecorations.Full + ExtendClientAreaToDecorationsHint with an
            // empty WindowDecorationsTheme so Win32 preserves WS_CAPTION | WS_SYSMENU (restoring native
            // Windows 11 DWM minimize/restore/open/close animations and DWMWCP_ROUND corners) without
            // drawing default caption chrome or a 1px inner square Border fighting the rounded frame.
            Assert.False(setupWindow.CanResize);
            Assert.False(setupWindow.CanMaximize);
            Assert.Equal(WindowDecorations.Full, setupWindow.WindowDecorations);
            Assert.True(setupWindow.ExtendClientAreaToDecorationsHint);
            Assert.Equal(44d, setupWindow.ExtendClientAreaTitleBarHeightHint);
            AssertEmptyDrawnDecorationsTheme(setupWindow.WindowDecorationsTheme);
            Assert.Equal(
                Win32Properties.WindowCornerPreference.Round,
                Win32Properties.GetWindowCornerPreference(setupWindow));
            Border setupRootBorder = Assert.IsType<Border>(setupWindow.Content);
            Assert.Equal(default, setupRootBorder.BorderThickness);
            Assert.Equal(WindowDecorationsElementRole.User, WindowDecorationProperties.GetElementRole(setupRootBorder));

            Assert.False(updateWindow.CanResize);
            Assert.False(updateWindow.CanMaximize);
            Assert.Equal(WindowDecorations.Full, updateWindow.WindowDecorations);
            Assert.True(updateWindow.ExtendClientAreaToDecorationsHint);
            Assert.Equal(40d, updateWindow.ExtendClientAreaTitleBarHeightHint);
            AssertEmptyDrawnDecorationsTheme(updateWindow.WindowDecorationsTheme);
            Assert.Equal(
                Win32Properties.WindowCornerPreference.Round,
                Win32Properties.GetWindowCornerPreference(updateWindow));
            Border updateRootBorder = Assert.IsType<Border>(updateWindow.Content);
            Assert.Equal(default, updateRootBorder.BorderThickness);
            Assert.Equal(WindowDecorationsElementRole.User, WindowDecorationProperties.GetElementRole(updateRootBorder));

            PropertyInfo currentScreenProp = setupVmType.GetProperty("CurrentScreen")!;
            PropertyInfo opModeProp = setupVmType.GetProperty("OperationMode")!;
            object readyScreen = Enum.Parse(screenEnum, "Ready");
            object uninstallConfirmScreen = Enum.Parse(screenEnum, "UninstallConfirm");
            object installMode = Enum.Parse(opModeEnum, "Install");
            object uninstallMode = Enum.Parse(opModeEnum, "Uninstall");

            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                // Install Ready (Light & Dark)
                opModeProp.SetValue(setupVm, installMode);
                currentScreenProp.SetValue(setupVm, readyScreen);
                setupWindow.RequestedThemeVariant = global::Avalonia.Styling.ThemeVariant.Light;
                PumpUi(setupWindow);
                CaptureIfRequested(setupWindow, captureDir, "ui-setup-install-ready-light.png", minWidth: 500, minHeight: 400);

                setupWindow.RequestedThemeVariant = global::Avalonia.Styling.ThemeVariant.Dark;
                PumpUi(setupWindow);
                CaptureIfRequested(setupWindow, captureDir, "ui-setup-install-ready-dark.png", minWidth: 500, minHeight: 400);

                // Uninstall Confirm (Light & Dark)
                opModeProp.SetValue(setupVm, uninstallMode);
                currentScreenProp.SetValue(setupVm, uninstallConfirmScreen);
                setupWindow.RequestedThemeVariant = global::Avalonia.Styling.ThemeVariant.Light;
                PumpUi(setupWindow);
                CaptureIfRequested(setupWindow, captureDir, "ui-setup-uninstall-confirm-light.png", minWidth: 500, minHeight: 400);

                setupWindow.RequestedThemeVariant = global::Avalonia.Styling.ThemeVariant.Dark;
                PumpUi(setupWindow);
                CaptureIfRequested(setupWindow, captureDir, "ui-setup-uninstall-confirm-dark.png", minWidth: 500, minHeight: 400);

                // Update Progress (Light & Dark)
                updateWindow.RequestedThemeVariant = global::Avalonia.Styling.ThemeVariant.Light;
                PumpUi(updateWindow);
                CaptureIfRequested(updateWindow, captureDir, "ui-setup-update-progress-light.png", minWidth: 400, minHeight: 100);

                updateWindow.RequestedThemeVariant = global::Avalonia.Styling.ThemeVariant.Dark;
                PumpUi(updateWindow);
                CaptureIfRequested(updateWindow, captureDir, "ui-setup-update-progress-dark.png", minWidth: 400, minHeight: 100);
            }
        }
        finally
        {
            updateVmType.GetProperty("IsCompleted")!.SetValue(updateVm, true);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            updateWindow.Close();
            setupWindow.Close();
        }
    }

    [AvaloniaFact]
    public async Task OnboardingStep0FlowDegradedHomeUnsupportedOsAndAmberSetupRenderAndBehaveCorrectly()
    {
        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);

        HostPrerequisiteReport win11HomeUnready = HostPrerequisiteEvaluator.Evaluate(
            probe: FakeHostPrerequisiteProbe.CreateWin11HomeNoVmp());
        HostPrerequisiteReport biosDisabledReport = HostPrerequisiteEvaluator.Evaluate(
            probe: FakeHostPrerequisiteProbe.CreateBiosDisabled());
        HostPrerequisiteReport readyReport = HostPrerequisiteEvaluator.Evaluate(
            probe: FakeHostPrerequisiteProbe.CreateReady());

        FakeHostPrerequisiteProbe rebootPendingProbe = FakeHostPrerequisiteProbe.CreateWin11HomeNoVmp();
        rebootPendingProbe.VirtualMachinePlatformEnablePending = true;
        HostPrerequisiteReport rebootPendingReport = HostPrerequisiteEvaluator.Evaluate(probe: rebootPendingProbe);

        // 1. Fresh install on Windows 11 Home without VMP -> enters 4-step Onboarding at Step 0 (Auto-Fix).
        var freshEmptyState = new SandvisorStateDocument(
            SchemaVersion: 1,
            Settings: new SandvisorGlobalSettings(
                DataRootPath: @"C:\ProgramData\Sandvisor",
                UiLanguage: "zh-CN",
                UiTheme: "light",
                OnboardingCompleted: false),
            BaseImages: [],
            Templates: [],
            Sandboxes: []);

        var backend = new RecordingBackendClient(freshEmptyState)
        {
            IsHostEnvironmentReady = false,
            IsHostOsSupported = true,
            IsHostRebootPending = false,
            HostPrerequisites = win11HomeUnready,
        };
        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        viewModel.Onboarding.EnvRemediationPollInterval = TimeSpan.FromMilliseconds(20);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            Assert.True(viewModel.IsOnboardingActive);
            Assert.True(viewModel.Onboarding.ShowEnvironmentStep);
            Assert.True(viewModel.Onboarding.ShowStepper);
            Assert.Equal(OnboardingStep.EnvironmentSetup, viewModel.Onboarding.CurrentStep);
            Assert.Equal(EnvSetupSubState.AutoFix, viewModel.Onboarding.EnvSubState);
            Assert.True(viewModel.Onboarding.IsEnvOsPassed);
            Assert.True(viewModel.Onboarding.IsEnvVirtPassed);
            Assert.True(viewModel.Onboarding.IsEnvVmpWarn);
            Assert.Equal("家庭版 26100", viewModel.Onboarding.EnvOsValueText);
            Assert.True(viewModel.Onboarding.ShowSkipButton);

            CaptureIfRequested(window, captureDir, "pr1-onboarding-step0-autofix-light.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "pr1-onboarding-step0-autofix-dark.png");

            // Compact width + English check.
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.Width = 820;
            window.Height = 560;
            PumpUi(window);
            Assert.Equal("Home 26100", viewModel.Onboarding.EnvOsValueText);
            CaptureIfRequested(window, captureDir, "pr1-onboarding-step0-autofix-compact-en-light.png", minWidth: 800, minHeight: 540);

            // Restore 1160x700 zh-CN for remaining captures.
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            window.Width = 1160;
            window.Height = 700;
            PumpUi(window);

            // 2. Enabling progressive checklist (ONLY completed + active items, zero future bullets, skip hidden).
            var enablingInProgress = new HostRemediationProgress(
                OperationId: "env-op-ui-1",
                IsRunning: true,
                IsCompleted: false,
                Succeeded: false,
                RequiresReboot: false,
                RecoveredWithoutReboot: false,
                PercentComplete: 42,
                Stage: SandvisorLocalizer.Format("RemediationStep.EnablingVmpPercent", "42"),
                StageKey: "RemediationStep.EnablingVmpPercent",
                StageArgs: ["42"],
                CompletedSteps:
                [
                    new BuildStepProgress("RemediationStep.AdminAuthorized", SandvisorLocalizer.Get("RemediationStep.AdminAuthorized")),
                ]);

            viewModel.Onboarding.EnvSubState = EnvSetupSubState.Enabling;
            viewModel.Onboarding.IsRemediatingEnvironment = true;
            viewModel.Onboarding.ApplyEnvRemediationProgress(enablingInProgress);
            PumpUi(window);

            Assert.False(viewModel.Onboarding.ShowSkipButton);
            Assert.Equal(2, viewModel.Onboarding.EnvRemediationSteps.Count);
            Assert.True(viewModel.Onboarding.EnvRemediationSteps[0].IsCompleted);
            Assert.True(viewModel.Onboarding.EnvRemediationSteps[1].IsActive);
            CaptureIfRequested(window, captureDir, "pr1-onboarding-step0-enabling-light.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "pr1-onboarding-step0-enabling-dark.png");

            // 3. Reboot Required centered hero + secondary confirmation modal before RequestSystemRestart.
            backend.IsHostRebootPending = true;
            backend.HostPrerequisites = rebootPendingReport;
            viewModel.Onboarding.IsRemediatingEnvironment = false;
            viewModel.Onboarding.EnvSubState = EnvSetupSubState.RebootRequired;
            PumpUi(window);

            Assert.False(viewModel.Onboarding.ShowSkipButton);
            CaptureIfRequested(window, captureDir, "pr1-onboarding-step0-reboot-dark.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "pr1-onboarding-step0-reboot-light.png");

            // Clicking Restart now opens secondary confirmation dialog (does NOT send RequestSystemRestart yet).
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            viewModel.Onboarding.RequestRestartCommand.Execute(null);
            PumpUi(window);
            Assert.NotNull(viewModel.ActiveDialog);
            Assert.DoesNotContain(backend.SentRequests, r => r.Command == IpcCommands.RequestSystemRestart);
            CaptureIfRequested(window, captureDir, "pr1-onboarding-step0-reboot-confirm-dark.png");

            // Confirming secondary modal sends RequestSystemRestart.
            await viewModel.ActiveDialog.ExecutePrimaryCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.Contains(backend.SentRequests, r => r.Command == IpcCommands.RequestSystemRestart);
            Assert.Null(viewModel.ActiveDialog);

            // 4. Manual BIOS guide (3 crisp numbered steps + Re-check + bottom-right Skip).
            viewModel.Notifications.Clear();
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            backend.IsHostRebootPending = false;
            backend.HostPrerequisites = biosDisabledReport;
            viewModel.Onboarding.SyncHostEnvironment(biosDisabledReport, null, isRemediationInProgress: false);
            PumpUi(window);

            Assert.Equal(EnvSetupSubState.ManualBios, viewModel.Onboarding.EnvSubState);
            Assert.True(viewModel.Onboarding.ShowSkipButton);
            CaptureIfRequested(window, captureDir, "pr1-onboarding-step0-bios-light.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "pr1-onboarding-step0-bios-dark.png");

            // 5. Clicking Skip on Step 0 dismisses for session ONLY — NEVER persists OnboardingCompleted = true!
            backend.SentRequests.Clear();
            await viewModel.Onboarding.SkipOnboardingCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.False(viewModel.IsOnboardingActive);
            Assert.DoesNotContain(backend.SentRequests, r => r.Command == IpcCommands.UpdateSettings);
            Assert.False(backend.CurrentState.Settings.OnboardingCompleted);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }

        // 6. HomeView Degraded State (reuses HomeOutdatedComposerOverlay + TopBarStatusWarnButton, blocks sandbox row Play)
        //    and Environment-Only re-entry mode (hides stepper, returns straight to Home on hot recovery).
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
        SandvisorStateDocument seededState = CreateSeedState("zh-CN");
        var degradedBackend = new RecordingBackendClient(seededState, [])
        {
            IsHostEnvironmentReady = false,
            IsHostOsSupported = true,
            IsHostRebootPending = false,
            HostPrerequisites = win11HomeUnready,
        };
        using var degradedRail = new RecordingRailSessionController();
        var degradedVm = new MainViewModel(degradedBackend, degradedRail);
        var degradedWindow = new MainWindow(degradedVm, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            degradedWindow.Show();
            await degradedVm.RefreshStateAsync();
            PumpUi(degradedWindow);

            // Already-onboarded user lands on HomeView with degraded overlay and amber topbar pill.
            Assert.False(degradedVm.IsOnboardingActive);
            Assert.True(degradedVm.IsHostEnvironmentDegraded);
            Assert.True(degradedVm.ShowHomeOutdatedComposerOverlay);
            Assert.True(degradedVm.ShowHomeOverlayOutdatedIcon);
            Assert.True(degradedVm.IsTopBarStatusWarnPill);
            Assert.Equal(Loc.Instance.HomeEnvNotReadyTitle, degradedVm.HomeOutdatedOverlayTitle);
            Assert.Equal(Loc.Instance.StandbyEnvNotReady, degradedVm.StandbyStatusText);
            Assert.NotEmpty(degradedVm.HomeSandboxes);
            Assert.All(degradedVm.HomeSandboxes, row => Assert.False(row.CanLaunch));
            Assert.False(degradedVm.Sandboxes.CanLaunchSelected);

            CaptureIfRequested(degradedWindow, captureDir, "pr1-home-degraded-light.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(degradedWindow);
            CaptureIfRequested(degradedWindow, captureDir, "pr1-home-degraded-dark.png");

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            degradedWindow.Width = 820;
            degradedWindow.Height = 560;
            PumpUi(degradedWindow);
            CaptureIfRequested(degradedWindow, captureDir, "pr1-home-degraded-compact-en-light.png", minWidth: 800, minHeight: 540);

            // Clicking Home overlay primary action enters Environment-Only mode (stepper hidden).
            degradedVm.NavigateFromHomeOutdatedOverlayCommand.Execute(null);
            PumpUi(degradedWindow);
            Assert.True(degradedVm.IsOnboardingActive);
            Assert.True(degradedVm.Onboarding.IsEnvironmentOnlyMode);
            Assert.False(degradedVm.Onboarding.ShowStepper);
            Assert.Equal(OnboardingStep.EnvironmentSetup, degradedVm.Onboarding.CurrentStep);

            // Hot recovery on re-check returns straight to Home (not ISO import!).
            degradedBackend.IsHostEnvironmentReady = true;
            degradedBackend.HostPrerequisites = readyReport;
            await degradedVm.Onboarding.RecheckEnvironmentCommand.ExecuteAsync(null);
            PumpUi(degradedWindow);
            Assert.False(degradedVm.IsOnboardingActive);
            Assert.Equal(NavigationSection.Home, degradedVm.CurrentSection);
            Assert.False(degradedVm.ShowHomeOutdatedComposerOverlay);
        }
        finally
        {
            degradedWindow.AllowExit = true;
            degradedWindow.Close();
        }

        // 7. UnsupportedOsWindow for Windows 10 Build 19045 (Light & Dark).
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
        HostPrerequisiteItem win10Check = HostPrerequisiteEvaluator.CheckWindowsVersion(FakeHostPrerequisiteProbe.CreateWin10(19045));
        var unsupportedWindow = new UnsupportedOsWindow(win10Check);
        try
        {
            unsupportedWindow.Show();
            PumpUi(unsupportedWindow);
            Assert.Contains("19045", unsupportedWindow.ViewModel.CurrentSystemDisplay, StringComparison.Ordinal);
            CaptureIfRequested(unsupportedWindow, captureDir, "pr1-win10-unsupported-light.png", minWidth: 500, minHeight: 380);

            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            unsupportedWindow.ViewModel.IsDarkTheme = true;
            PumpUi(unsupportedWindow);
            CaptureIfRequested(unsupportedWindow, captureDir, "pr1-win10-unsupported-dark.png", minWidth: 500, minHeight: 380);
        }
        finally
        {
            unsupportedWindow.Close();
        }

        // 8. Sandvisor.Setup non-blocking amber Ready screen (Win11 Home without VMP).
        Assembly setupAssembly = SetupAssemblyLoader.LoadSetupAssembly();
        Type optionsType = setupAssembly.GetType("Sandvisor.Setup.Engine.SetupOptions", throwOnError: true)!;
        Type setupVmType = setupAssembly.GetType("Sandvisor.Setup.ViewModels.SetupViewModel", throwOnError: true)!;
        Type setupWindowType = setupAssembly.GetType("Sandvisor.Setup.MainWindow", throwOnError: true)!;

        string[] setupArgs = ["--lang", "zh-CN", "--theme", "light"];
        object setupOptions = optionsType.GetMethod("Parse", BindingFlags.Public | BindingFlags.Static)!
            .Invoke(null, [setupArgs])!;
        object setupVm = Activator.CreateInstance(
            setupVmType,
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public,
            binder: null,
            args: [setupOptions, FakeHostPrerequisiteProbe.CreateWin11HomeNoVmp()],
            culture: null)!;
        Window setupWindow = (Window)Activator.CreateInstance(
            setupWindowType,
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public,
            binder: null,
            args: [setupVm],
            culture: null)!;
        setupWindow.Styles.Add(new global::Avalonia.Markup.Xaml.Styling.StyleInclude(new Uri("avares://Sandvisor.Setup/App.axaml"))
        {
            Source = new Uri("avares://Sandvisor.Setup/Styles/SetupTheme.axaml"),
        });

        setupWindow.Show();
        try
        {
            Assert.True((bool)setupVmType.GetProperty("CanInstall")!.GetValue(setupVm)!);
            Assert.True((bool)setupVmType.GetProperty("IsPrerequisiteWarning")!.GetValue(setupVm)!);
            Assert.False((bool)setupVmType.GetProperty("IsPrerequisiteBlocked")!.GetValue(setupVm)!);

            // Windows 10 is still blocked cleanly in interactive Setup GUI.
            object win10SetupVm = Activator.CreateInstance(
                setupVmType,
                BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public,
                binder: null,
                args: [setupOptions, FakeHostPrerequisiteProbe.CreateWin10()],
                culture: null)!;
            Assert.False((bool)setupVmType.GetProperty("CanInstall")!.GetValue(win10SetupVm)!);
            Assert.True((bool)setupVmType.GetProperty("IsPrerequisiteBlocked")!.GetValue(win10SetupVm)!);

            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            setupWindow.RequestedThemeVariant = global::Avalonia.Styling.ThemeVariant.Light;
            PumpUi(setupWindow);
            CaptureIfRequested(setupWindow, captureDir, "pr1-setup-ready-amber-light.png", minWidth: 500, minHeight: 400);

            setupWindow.RequestedThemeVariant = global::Avalonia.Styling.ThemeVariant.Dark;
            PumpUi(setupWindow);
            CaptureIfRequested(setupWindow, captureDir, "pr1-setup-ready-amber-dark.png", minWidth: 500, minHeight: 400);
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            setupWindow.Close();
        }
    }

    [AvaloniaFact]
    public async Task OnboardingEnvRemediationSyncRacesStatusPopoverAndEditionFormattingWorkCleanly()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);

        // 1. FormatHostOsSummary maps ProWorkstation, CoreCountrySpecific, ProEducation, and IoTEnterprise cleanly.
        HostPrerequisiteReport EvalWithEdition(string editionId, string productName)
        {
            FakeHostPrerequisiteProbe p = FakeHostPrerequisiteProbe.CreateReady();
            p.EditionId = editionId;
            p.ProductName = productName;
            p.OsBuildNumber = 26100;
            return HostPrerequisiteEvaluator.Evaluate(dataRootPath: null, probe: p);
        }

        Assert.Equal("Pro for Workstations 26100", OnboardingViewModel.FormatHostOsSummary(EvalWithEdition("ProfessionalWorkstation", "Windows 11 Pro for Workstations")));
        Assert.Equal("Home 26100", OnboardingViewModel.FormatHostOsSummary(EvalWithEdition("CoreCountrySpecific", "Windows 10 Home China")));
        Assert.Equal("Pro Education 26100", OnboardingViewModel.FormatHostOsSummary(EvalWithEdition("ProfessionalEducation", "Windows 11 Pro Education")));
        Assert.Equal("IoT Enterprise 26100", OnboardingViewModel.FormatHostOsSummary(EvalWithEdition("IoTEnterprise", "Windows 11 IoT Enterprise")));

        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        Assert.Equal("专业工作站版 26100", OnboardingViewModel.FormatHostOsSummary(EvalWithEdition("ProfessionalWorkstation", "Windows 11 Pro for Workstations")));
        Assert.Equal("家庭版 26100", OnboardingViewModel.FormatHostOsSummary(EvalWithEdition("CoreCountrySpecific", "Windows 10 Home China")));
        Assert.Equal("专业教育版 26100", OnboardingViewModel.FormatHostOsSummary(EvalWithEdition("ProfessionalEducation", "Windows 11 Pro Education")));
        Assert.Equal("IoT 企业版 26100", OnboardingViewModel.FormatHostOsSummary(EvalWithEdition("IoTEnterprise", "Windows 11 IoT Enterprise")));

        // 2. SyncHostEnvironment arriving during UAC wait or active 500ms polling must NOT clobber remediation state
        //    or dismiss Environment-Only before the hot-recovery toast is displayed.
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        HostPrerequisiteReport unreadyReport = HostPrerequisiteEvaluator.Evaluate(
            dataRootPath: null,
            probe: FakeHostPrerequisiteProbe.CreateWin11ServicesDisabled());
        HostPrerequisiteReport readyReport = HostPrerequisiteEvaluator.Evaluate(
            dataRootPath: null,
            probe: FakeHostPrerequisiteProbe.CreateReady());

        SandvisorStateDocument seededState = CreateSeedState("en-US");
        var uacGate = new TaskCompletionSource<IpcResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
        int pollCount = 0;

        var backend = new RecordingBackendClient(seededState, [])
        {
            IsHostEnvironmentReady = false,
            IsHostOsSupported = true,
            IsHostRebootPending = false,
            IsHostRemediationInProgress = false,
            HostPrerequisites = unreadyReport,
        };
        backend.CustomHandler = async (req, _) =>
        {
            if (req.Command == IpcCommands.RemediateHostPrerequisites)
            {
                return await uacGate.Task;
            }

            if (req.Command == IpcCommands.GetHostRemediationProgress)
            {
                pollCount++;
                if (pollCount == 1)
                {
                    return new IpcResponse(
                        req.RequestId,
                        Success: true,
                        IsHostEnvironmentReady: false,
                        IsHostOsSupported: true,
                        IsHostRemediationInProgress: true,
                        HostPrerequisites: unreadyReport,
                        HostRemediationProgress: new HostRemediationProgress(
                            OperationId: "op-new",
                            IsRunning: true,
                            IsCompleted: false,
                            Succeeded: false,
                            RequiresReboot: false,
                            RecoveredWithoutReboot: false,
                            PercentComplete: 55,
                            Stage: "Configuring services",
                            StageKey: "RemediationStep.ConfiguringServices"));
                }

                backend.IsHostEnvironmentReady = true;
                backend.IsHostRemediationInProgress = false;
                backend.HostPrerequisites = readyReport;
                return new IpcResponse(
                    req.RequestId,
                    Success: true,
                    IsHostEnvironmentReady: true,
                    IsHostOsSupported: true,
                    IsHostRemediationInProgress: false,
                    HostPrerequisites: readyReport,
                    HostRemediationProgress: new HostRemediationProgress(
                        OperationId: "op-new",
                        IsRunning: false,
                        IsCompleted: true,
                        Succeeded: true,
                        RequiresReboot: false,
                        RecoveredWithoutReboot: true,
                        PercentComplete: 100,
                        Stage: "Ready",
                        StageKey: "RemediationStep.Ready",
                        UpdatedReport: readyReport));
            }

            return null;
        };

        using var rail = new RecordingRailSessionController();
        var vm = new MainViewModel(backend, rail);
        var window = new MainWindow(vm, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await vm.RefreshStateAsync();
            PumpUi(window);

            // Enter Environment-Only mode from degraded Home.
            vm.NavigateFromHomeOutdatedOverlayCommand.Execute(null);
            PumpUi(window);
            Assert.True(vm.IsOnboardingActive);
            Assert.True(vm.Onboarding.IsEnvironmentOnlyMode);

            // Start remediation (paused on UAC prompt).
            Task enableTask = vm.Onboarding.EnableEnvironmentCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.True(vm.Onboarding.IsRemediatingEnvironment);

            // Periodic 4s GetStatus arrives with isRemediationInProgress=false and a stale prior completed op.
            var staleCompletedOp = new HostRemediationProgress(
                OperationId: "op-stale-previous",
                IsRunning: false,
                IsCompleted: true,
                Succeeded: false,
                RequiresReboot: false,
                RecoveredWithoutReboot: false,
                PercentComplete: 0,
                Stage: "Failed",
                ErrorMessage: "Stale prior error");
            vm.Onboarding.SyncHostEnvironment(unreadyReport, staleCompletedOp, isRemediationInProgress: false);
            PumpUi(window);

            // Must NOT clobber UAC wait or inject stale error.
            Assert.True(vm.Onboarding.IsRemediatingEnvironment);
            Assert.Equal(string.Empty, vm.Onboarding.EnvRemediationErrorMessage);
            Assert.True(vm.IsOnboardingActive);

            // Release UAC gate with running op-new; poller runs and completes hot recovery.
            uacGate.TrySetResult(new IpcResponse(
                "uac-ok",
                Success: true,
                IsHostEnvironmentReady: false,
                IsHostOsSupported: true,
                IsHostRemediationInProgress: true,
                HostPrerequisites: unreadyReport,
                HostRemediationProgress: new HostRemediationProgress(
                    OperationId: "op-new",
                    IsRunning: true,
                    IsCompleted: false,
                    Succeeded: false,
                    RequiresReboot: false,
                    RecoveredWithoutReboot: false,
                    PercentComplete: 25,
                    Stage: "Configuring services",
                    StageKey: "RemediationStep.ConfiguringServices")));

            // Simulate a 4s GetStatus arriving mid-poll with readyReport & isRemediationInProgress=false.
            await Task.Delay(150);
            vm.Onboarding.SyncHostEnvironment(readyReport, null, isRemediationInProgress: false);
            PumpUi(window);
            // Still owned by the active 500ms poller until poller handles completion + toast!
            Assert.True(vm.IsOnboardingActive);

            await enableTask.WaitAsync(TimeSpan.FromSeconds(5));
            PumpUi(window);

            // After poller completes, toast was shown AND Environment-Only dismissed back to Home.
            Assert.False(vm.IsOnboardingActive);
            Assert.Equal(NavigationSection.Home, vm.CurrentSection);
            Assert.Contains(
                vm.Notifications,
                n => string.Equals(n.Title, Loc.Instance.EnvSetupHotRecoveredToastTitle, StringComparison.Ordinal));

            // 3. TopBarStatusPopoverOverlay wires active host remediation progress & View details jump.
            backend.CustomHandler = null;
            backend.IsHostEnvironmentReady = false;
            backend.IsHostRemediationInProgress = true;
            backend.HostPrerequisites = unreadyReport;
            backend.HostRemediationProgress = new HostRemediationProgress(
                OperationId: "op-popover",
                IsRunning: true,
                IsCompleted: false,
                Succeeded: false,
                RequiresReboot: false,
                RecoveredWithoutReboot: false,
                PercentComplete: 42,
                Stage: "Enabling Virtual Machine Platform (42%)",
                StageKey: "RemediationStep.EnablingVmpPercent",
                StageArgs: ["42"]);

            await vm.RefreshStateAsync();
            PumpUi(window);

            // While not on Step 0 (so _envRemediationPollCts is null) with _activeEnvRemediationOpId == "op-popover",
            // a stale completed snapshot with a DIFFERENT OperationId must NOT complete or inject an error.
            vm.Onboarding.CurrentStep = OnboardingStep.SelectIso;
            vm.Onboarding.SyncHostEnvironment(unreadyReport, backend.HostRemediationProgress, isRemediationInProgress: true);
            vm.Onboarding.SyncHostEnvironment(
                unreadyReport,
                new HostRemediationProgress(
                    OperationId: "op-older-mismatched",
                    IsRunning: false,
                    IsCompleted: true,
                    Succeeded: false,
                    RequiresReboot: false,
                    RecoveredWithoutReboot: false,
                    PercentComplete: 0,
                    Stage: "Failed",
                    ErrorMessage: "Mismatched stale failure"),
                isRemediationInProgress: false);
            PumpUi(window);
            Assert.Equal(string.Empty, vm.Onboarding.EnvRemediationErrorMessage);
            Assert.True(vm.Onboarding.IsRemediatingEnvironment);

            Assert.True(vm.IsTopBarStatusBusyPill);
            Assert.True(vm.HasStatusPopoverActiveTask);
            Assert.Equal(Loc.Instance.StandbyEnvConfiguring, vm.StatusPopoverActiveTaskTitle);
            Assert.True(vm.HasStatusPopoverActiveProgress);
            Assert.Equal(42, vm.StatusPopoverActiveProgressPercent);
            Assert.Equal("42%", vm.StatusPopoverActiveProgressText);

            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            vm.Notifications.Clear();
            vm.IsStatusPopoverOpen = true;
            PumpUi(window);
            CaptureIfRequested(window, captureDir, "pr1-topbar-popover-remediation-light.png");

            vm.JumpToActiveSidebarOperationCommand.Execute(null);
            PumpUi(window);
            Assert.False(vm.IsStatusPopoverOpen);
            Assert.True(vm.IsOnboardingActive);
            Assert.Equal(OnboardingStep.EnvironmentSetup, vm.Onboarding.CurrentStep);
            Assert.Equal(EnvSetupSubState.Enabling, vm.Onboarding.EnvSubState);

            // Return to Home to test connection-drop property notifications while degraded.
            vm.IsOnboardingActive = false;
            vm.CurrentSection = NavigationSection.Home;
            PumpUi(window);
            Assert.True(vm.IsHostEnvironmentDegraded);
            Assert.True(vm.ShowHomeOutdatedComposerOverlay);
            Assert.False(vm.IsHomeComposerEnabled);

            HashSet<string> notifiedProps = new(StringComparer.Ordinal);
            vm.PropertyChanged += (_, args) =>
            {
                if (!string.IsNullOrWhiteSpace(args.PropertyName))
                {
                    notifiedProps.Add(args.PropertyName);
                }
            };

            backend.IsServiceConnected = false;
            PumpUi(window);

            Assert.False(vm.IsHostEnvironmentDegraded);
            Assert.False(vm.ShowHomeOutdatedComposerOverlay);
            Assert.True(vm.IsHomeComposerEnabled);
            Assert.Contains(nameof(MainViewModel.IsHostEnvironmentDegraded), notifiedProps);
            Assert.Contains(nameof(MainViewModel.ShowHomeOutdatedComposerOverlay), notifiedProps);
            Assert.Contains(nameof(MainViewModel.IsHomeComposerEnabled), notifiedProps);
            Assert.Contains(nameof(MainViewModel.HomeOutdatedOverlayTitle), notifiedProps);

            // 4. Detached DISM timeout drain (IsHostRemediationInProgress=true, progress IsCompleted=true & Succeeded=false):
            //    no stuck 0% popover progress bar, no Enabling oscillation loop, and no forced Enabling on UI reopen.
            backend.IsServiceConnected = true;
            var detachedTimeoutProgress = new HostRemediationProgress(
                OperationId: "op-detached-timeout",
                IsRunning: false,
                IsCompleted: true,
                Succeeded: false,
                RequiresReboot: false,
                RecoveredWithoutReboot: false,
                PercentComplete: 0,
                Stage: "Failed",
                ErrorMessage: "Enabling Virtual Machine Platform timed out.",
                ErrorCode: "DISM_TIMEOUT");
            backend.IsHostEnvironmentReady = false;
            backend.IsHostRemediationInProgress = true;
            backend.HostPrerequisites = unreadyReport;
            backend.HostRemediationProgress = detachedTimeoutProgress;

            await vm.RefreshStateAsync();
            PumpUi(window);

            Assert.True(vm.HasStatusPopoverActiveTask);
            Assert.False(vm.HasStatusPopoverActiveProgress);

            vm.Onboarding.EnterEnvironmentSetup(
                isEnvironmentOnlyMode: true,
                report: unreadyReport,
                remediationProgress: detachedTimeoutProgress,
                isRemediationInProgress: true);
            vm.IsOnboardingActive = true;
            PumpUi(window);

            Assert.Equal(EnvSetupSubState.AutoFix, vm.Onboarding.EnvSubState);
            Assert.False(vm.Onboarding.IsRemediatingEnvironment);
            Assert.Equal("Enabling Virtual Machine Platform timed out.", vm.Onboarding.EnvRemediationErrorMessage);

            // Repeating 4s GetStatus sync during detached drain must stay on AutoFix (zero Enabling oscillation).
            vm.Onboarding.SyncHostEnvironment(unreadyReport, detachedTimeoutProgress, isRemediationInProgress: true);
            PumpUi(window);
            Assert.Equal(EnvSetupSubState.AutoFix, vm.Onboarding.EnvSubState);
            Assert.False(vm.Onboarding.IsRemediatingEnvironment);

            // Fresh UI reopen during detached drain must NOT force-enter Enabling.
            using var reopenRail = new RecordingRailSessionController();
            var reopenVm = new MainViewModel(backend, reopenRail);
            await reopenVm.RefreshStateAsync();
            Assert.False(reopenVm.IsOnboardingActive);
            Assert.False(reopenVm.HasStatusPopoverActiveProgress);
            reopenVm.Dispose();

            // 5. Partial failure after committed reboot change surfaces EnvRebootErrorWell on EnvStepRebootPanel,
            //    while a clean reboot-required result hides EnvRebootErrorWell.
            FakeHostPrerequisiteProbe rebootProbe = FakeHostPrerequisiteProbe.CreateWin11HomeNoVmp();
            rebootProbe.VirtualMachinePlatformEnablePending = true;
            HostPrerequisiteReport rebootPendingReport = HostPrerequisiteEvaluator.Evaluate(
                dataRootPath: null,
                probe: rebootProbe);
            var partialFailProgress = new HostRemediationProgress(
                OperationId: "op-partial-reboot",
                IsRunning: false,
                IsCompleted: true,
                Succeeded: false,
                RequiresReboot: true,
                RecoveredWithoutReboot: false,
                PercentComplete: 0,
                Stage: "Failed",
                ErrorMessage: "Failed to configure vmcompute.",
                ErrorCode: "SCM_CONFIG_FAILED",
                UpdatedReport: rebootPendingReport);

            backend.IsHostRemediationInProgress = false;
            backend.IsHostRebootPending = true;
            backend.HostPrerequisites = rebootPendingReport;
            backend.HostRemediationProgress = partialFailProgress;
            vm.Onboarding.IsRemediatingEnvironment = true;
            vm.Onboarding.SyncHostEnvironment(rebootPendingReport, partialFailProgress, isRemediationInProgress: false);
            await Task.Delay(50);
            PumpUi(window);

            Assert.Equal(EnvSetupSubState.RebootRequired, vm.Onboarding.EnvSubState);
            Assert.True(vm.Onboarding.HasEnvRemediationError);
            Assert.Equal("Failed to configure vmcompute.", vm.Onboarding.EnvRemediationErrorMessage);
            Border rebootErrorWell = window
                .GetVisualDescendants()
                .OfType<Border>()
                .Single(b => string.Equals(b.Name, "EnvRebootErrorWell", StringComparison.Ordinal));
            Assert.True(rebootErrorWell.IsVisible);

            // Clean reboot-required success hides EnvRebootErrorWell cleanly.
            var cleanRebootProgress = new HostRemediationProgress(
                OperationId: "op-clean-reboot",
                IsRunning: false,
                IsCompleted: true,
                Succeeded: true,
                RequiresReboot: true,
                RecoveredWithoutReboot: false,
                PercentComplete: 100,
                Stage: "Restart required",
                UpdatedReport: rebootPendingReport);
            vm.Onboarding.IsRemediatingEnvironment = true;
            vm.Onboarding.SyncHostEnvironment(rebootPendingReport, cleanRebootProgress, isRemediationInProgress: false);
            await Task.Delay(50);
            PumpUi(window);
            Assert.Equal(EnvSetupSubState.RebootRequired, vm.Onboarding.EnvSubState);
            Assert.False(vm.Onboarding.HasEnvRemediationError);
            Assert.False(rebootErrorWell.IsVisible);

            // 6. PollHostRemediationProgressAsync adopts a live superseded OperationId and also exits cleanly
            //    when a mismatched non-running snapshot arrives with IsHostRemediationInProgress == false.
            int supersedeStep = 0;
            backend.IsHostEnvironmentReady = false;
            backend.IsHostRebootPending = false;
            backend.IsHostRemediationInProgress = true;
            backend.HostPrerequisites = unreadyReport;
            backend.CustomHandler = (req, _) =>
            {
                if (req.Command == IpcCommands.RemediateHostPrerequisites)
                {
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        req.RequestId,
                        Success: true,
                        IsHostEnvironmentReady: false,
                        IsHostOsSupported: true,
                        IsHostRemediationInProgress: true,
                        HostPrerequisites: unreadyReport,
                        HostRemediationProgress: new HostRemediationProgress(
                            OperationId: "op-orig",
                            IsRunning: true,
                            IsCompleted: false,
                            Succeeded: false,
                            RequiresReboot: false,
                            RecoveredWithoutReboot: false,
                            PercentComplete: 15,
                            Stage: "Starting")));
                }

                if (req.Command == IpcCommands.GetHostRemediationProgress)
                {
                    supersedeStep++;
                    if (supersedeStep == 1)
                    {
                        return Task.FromResult<IpcResponse?>(new IpcResponse(
                            req.RequestId,
                            Success: true,
                            IsHostEnvironmentReady: false,
                            IsHostOsSupported: true,
                            IsHostRemediationInProgress: true,
                            HostPrerequisites: unreadyReport,
                            HostRemediationProgress: new HostRemediationProgress(
                                OperationId: "op-superseded",
                                IsRunning: true,
                                IsCompleted: false,
                                Succeeded: false,
                                RequiresReboot: false,
                                RecoveredWithoutReboot: false,
                                PercentComplete: 60,
                                Stage: "Configuring services")));
                    }

                    backend.IsHostEnvironmentReady = true;
                    backend.IsHostRemediationInProgress = false;
                    backend.HostPrerequisites = readyReport;
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        req.RequestId,
                        Success: true,
                        IsHostEnvironmentReady: true,
                        IsHostOsSupported: true,
                        IsHostRemediationInProgress: false,
                        HostPrerequisites: readyReport,
                        HostRemediationProgress: new HostRemediationProgress(
                            OperationId: "op-superseded",
                            IsRunning: false,
                            IsCompleted: true,
                            Succeeded: true,
                            RequiresReboot: false,
                            RecoveredWithoutReboot: true,
                            PercentComplete: 100,
                            Stage: "Ready",
                            UpdatedReport: readyReport)));
                }

                return Task.FromResult<IpcResponse?>(null);
            };

            vm.Onboarding.EnterEnvironmentSetup(
                isEnvironmentOnlyMode: true,
                report: unreadyReport,
                remediationProgress: null,
                isRemediationInProgress: false);
            vm.IsOnboardingActive = true;
            PumpUi(window);

            await vm.Onboarding.EnableEnvironmentCommand.ExecuteAsync(null).WaitAsync(TimeSpan.FromSeconds(5));
            PumpUi(window);
            Assert.False(vm.Onboarding.IsRemediatingEnvironment);
            Assert.False(vm.IsOnboardingActive);
            Assert.Equal(100, vm.Onboarding.EnvRemediationPercent);

            // Mismatched non-running snapshot with IsHostRemediationInProgress == false exits polling cleanly.
            backend.IsHostEnvironmentReady = false;
            backend.IsHostRemediationInProgress = false;
            backend.HostPrerequisites = unreadyReport;
            backend.CustomHandler = (req, _) =>
            {
                if (req.Command == IpcCommands.RemediateHostPrerequisites)
                {
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        req.RequestId,
                        Success: true,
                        IsHostEnvironmentReady: false,
                        IsHostOsSupported: true,
                        IsHostRemediationInProgress: true,
                        HostPrerequisites: unreadyReport,
                        HostRemediationProgress: new HostRemediationProgress(
                            OperationId: "op-orig-2",
                            IsRunning: true,
                            IsCompleted: false,
                            Succeeded: false,
                            RequiresReboot: false,
                            RecoveredWithoutReboot: false,
                            PercentComplete: 20,
                            Stage: "Starting")));
                }

                if (req.Command == IpcCommands.GetHostRemediationProgress)
                {
                    return Task.FromResult<IpcResponse?>(new IpcResponse(
                        req.RequestId,
                        Success: true,
                        IsHostEnvironmentReady: false,
                        IsHostOsSupported: true,
                        IsHostRemediationInProgress: false,
                        HostPrerequisites: unreadyReport,
                        HostRemediationProgress: new HostRemediationProgress(
                            OperationId: "op-different-finished",
                            IsRunning: false,
                            IsCompleted: true,
                            Succeeded: true,
                            RequiresReboot: false,
                            RecoveredWithoutReboot: false,
                            PercentComplete: 100,
                            Stage: "Done")));
                }

                return Task.FromResult<IpcResponse?>(null);
            };

            vm.Onboarding.EnterEnvironmentSetup(
                isEnvironmentOnlyMode: true,
                report: unreadyReport,
                remediationProgress: null,
                isRemediationInProgress: false);
            vm.IsOnboardingActive = true;
            PumpUi(window);

            await vm.Onboarding.EnableEnvironmentCommand.ExecuteAsync(null).WaitAsync(TimeSpan.FromSeconds(5));
            PumpUi(window);
            Assert.False(vm.Onboarding.IsRemediatingEnvironment);
            Assert.Equal(EnvSetupSubState.AutoFix, vm.Onboarding.EnvSubState);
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
    public async Task FirstRunOnboardingUpdateCheckSupportsCheckingAvailableDownloadRetryAndSilentFallback()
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

        const long UpdateSizeBytes = 50_541_363; // ~48.2 MB
        UpdateStateSnapshot idleSnap = new(
            Phase: UpdatePhase.Idle,
            Channel: UpdateChannel.Stable,
            AutoCheckEnabled: true,
            AutoDownloadEnabled: true,
            CurrentVersion: "1.5.0");
        UpdateStateSnapshot availableSnap = idleSnap with
        {
            Phase = UpdatePhase.Available,
            TargetVersion = "1.6.0",
            FileSizeBytes = UpdateSizeBytes,
        };
        UpdateStateSnapshot downloadingSnap = availableSnap with
        {
            Phase = UpdatePhase.Downloading,
            DownloadedBytes = 32_346_472,
            ProgressPercent = 64,
        };
        UpdateStateSnapshot verifyingSnap = availableSnap with
        {
            Phase = UpdatePhase.Verifying,
            DownloadedBytes = UpdateSizeBytes,
            ProgressPercent = 100,
        };
        UpdateStateSnapshot readySnap = availableSnap with
        {
            Phase = UpdatePhase.ReadyToRestart,
            DownloadedBytes = UpdateSizeBytes,
            ProgressPercent = 100,
            StagedInstallerPath = @"C:\ProgramData\SandvisorUpdates\Sandvisor-Setup-1.6.0-win-x64.exe",
            StagedSha256 = new string('a', 64),
        };

        // Flow A: Checking -> Available -> Cancel/Re-click race -> Downloading/Verifying -> UAC Cancel -> StagedMissing Error -> Retry offline -> Later -> Step 1.
        {
            var checkGate = new TaskCompletionSource<UpdateStateSnapshot>(TaskCreationOptions.RunContinuationsAsynchronously);
            var downloadGate = new TaskCompletionSource<UpdateStateSnapshot>(TaskCreationOptions.RunContinuationsAsynchronously);
            bool? observedInitialIsManual = null;
            bool? observedSkipAutoDownload = null;
            bool? observedRetryIsManual = null;
            int checkCallCount = 0;
            int applyCalls = 0;
            int skipVersionCalls = 0;
            UpdateApplyLaunchResult nextApplyResult = new(UpdateApplyLaunchStatus.UserCancelled);

            StubOnboardingUpdateClientService? updateServiceRef = null;
            using var updateService = new StubOnboardingUpdateClientService(
                initialSnapshot: idleSnap,
                checkHandler: (isManual, skipAutoDownload, _) =>
                {
                    checkCallCount++;
                    if (checkCallCount == 1)
                    {
                        observedInitialIsManual = isManual;
                        observedSkipAutoDownload = skipAutoDownload;
                        return checkGate.Task;
                    }

                    observedRetryIsManual = isManual;
                    return Task.FromResult(idleSnap with
                    {
                        Phase = UpdatePhase.Error,
                        ErrorCode = "CheckFailed",
                        ErrorMessage = "Network offline",
                    });
                },
                downloadHandler: _ => downloadGate.Task,
                applyHandler: (_, _, _) =>
                {
                    applyCalls++;
                    if (nextApplyResult.Status == UpdateApplyLaunchStatus.StagedFileMissing)
                    {
                        // Match real UpdateCoordinator ordering: emit UpToDate BEFORE returning StagedFileMissing.
                        updateServiceRef?.Push(idleSnap with { Phase = UpdatePhase.UpToDate });
                    }

                    return Task.FromResult(nextApplyResult);
                },
                onSkipUpdate: () => skipVersionCalls++);
            updateServiceRef = updateService;

            var backend = new RecordingBackendClient(freshState);
            using var rail = new RecordingRailSessionController();
            var viewModel = new MainViewModel(backend, rail, updateService: updateService);
            viewModel.Onboarding.UpdateCheckTimeout = TimeSpan.FromSeconds(5);
            var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

            try
            {
                window.Show();
                await viewModel.RefreshStateAsync();
                PumpUi(window);

                Assert.True(viewModel.IsOnboardingActive);
                Assert.Equal(OnboardingStep.UpdateCheck, viewModel.Onboarding.CurrentStep);
                Assert.Equal(OnboardingUpdateSubState.Checking, viewModel.Onboarding.UpdateSubState);
                Assert.False(viewModel.Onboarding.ShowStepper);
                Assert.True(viewModel.Onboarding.ShowSkipButton);

                OnboardingView onboardingView = FindSingleDescendant<OnboardingView>(window);
                StackPanel? checkingPanel = onboardingView.FindControl<StackPanel>("OnboardingUpdateCheckingPanel");
                StackPanel? availablePanel = onboardingView.FindControl<StackPanel>("OnboardingUpdateAvailablePanel");
                StackPanel? downloadingPanel = onboardingView.FindControl<StackPanel>("OnboardingUpdateDownloadingPanel");
                StackPanel? errorPanel = onboardingView.FindControl<StackPanel>("OnboardingUpdateErrorPanel");
                Assert.NotNull(checkingPanel);
                Assert.NotNull(availablePanel);
                Assert.NotNull(downloadingPanel);
                Assert.NotNull(errorPanel);
                Assert.True(checkingPanel.IsVisible);
                Assert.False(availablePanel.IsVisible);

                string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
                if (!string.IsNullOrWhiteSpace(captureDir))
                {
                    CaptureIfRequested(window, captureDir, "oobe-update-01-checking-en-light.png");
                    viewModel.Onboarding.ToggleThemeCommand.Execute(null);
                    PumpUi(window);
                    CaptureIfRequested(window, captureDir, "oobe-update-01-checking-en-dark.png");
                    viewModel.Onboarding.ToggleThemeCommand.Execute(null);
                    PumpUi(window);
                }

                // Resolve check -> Available (must have passed skipAutoDownload: true).
                updateService.SetSnapshot(availableSnap);
                checkGate.TrySetResult(availableSnap);
                await WaitForConditionAsync(
                    () => viewModel.Onboarding.UpdateSubState == OnboardingUpdateSubState.Available,
                    window);

                Assert.Equal(false, observedInitialIsManual);
                Assert.Equal(true, observedSkipAutoDownload);
                Assert.False(viewModel.Onboarding.ShowStepper);
                Assert.False(viewModel.Onboarding.ShowSkipButton);
                Assert.True(availablePanel.IsVisible);
                Assert.Equal("v1.5.0", viewModel.Onboarding.OnboardingUpdateCurrentVersionText);
                Assert.Equal("v1.6.0", viewModel.Onboarding.OnboardingUpdateTargetVersionText);
                Assert.Equal(Loc.Instance.OnboardingUpdateNowButton, viewModel.Onboarding.OnboardingUpdatePrimaryActionLabel);

                if (!string.IsNullOrWhiteSpace(captureDir))
                {
                    CaptureIfRequested(window, captureDir, "oobe-update-02-available-en-light.png");
                    viewModel.Onboarding.ToggleThemeCommand.Execute(null);
                    PumpUi(window);
                    CaptureIfRequested(window, captureDir, "oobe-update-02-available-en-dark.png");
                    viewModel.Onboarding.ToggleThemeCommand.Execute(null);
                    SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
                    PumpUi(window);
                    CaptureIfRequested(window, captureDir, "oobe-update-02-available-zh-light.png");
                    SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
                    PumpUi(window);
                }

                // Click Update now -> stale Available from prior canceled attempt must NOT clear _autoApplyWhenReady.
                Task startUpdateTask = viewModel.Onboarding.StartOnboardingUpdateCommand.ExecuteAsync(null);
                PumpUi(window);

                Assert.Equal(OnboardingUpdateSubState.Downloading, viewModel.Onboarding.UpdateSubState);
                Assert.True(downloadingPanel.IsVisible);

                // Simulate queued Downloading progress tick + late Available from prior canceled attempt
                // arriving while Download #2 is awaiting; must NOT clear _autoApplyWhenReady.
                updateService.Push(downloadingSnap);
                updateService.Push(availableSnap);
                PumpUi(window);
                Assert.Equal(OnboardingUpdateSubState.Downloading, viewModel.Onboarding.UpdateSubState);

                updateService.Push(downloadingSnap);
                PumpUi(window);
                Assert.Equal("64%", viewModel.Onboarding.OnboardingUpdateProgressPercentText);
                Assert.True(viewModel.Onboarding.CanCancelOnboardingUpdateDownload);

                if (!string.IsNullOrWhiteSpace(captureDir))
                {
                    CaptureIfRequested(window, captureDir, "oobe-update-03-downloading-en-light.png");
                    viewModel.Onboarding.ToggleThemeCommand.Execute(null);
                    PumpUi(window);
                    CaptureIfRequested(window, captureDir, "oobe-update-03-downloading-en-dark.png");
                    viewModel.Onboarding.ToggleThemeCommand.Execute(null);
                    PumpUi(window);
                }

                updateService.Push(verifyingSnap);
                PumpUi(window);
                Assert.True(viewModel.Onboarding.IsOnboardingUpdateProgressIndeterminate);
                Assert.False(viewModel.Onboarding.CanCancelOnboardingUpdateDownload);

                // Complete download with ReadyToRestart -> auto-triggers Apply, UAC cancelled returns calmly to Available ("Restart to update").
                updateService.SetSnapshot(readySnap);
                downloadGate.TrySetResult(readySnap);
                await startUpdateTask;
                await WaitForConditionAsync(
                    () => applyCalls == 1 && viewModel.Onboarding.UpdateSubState == OnboardingUpdateSubState.Available,
                    window);

                Assert.True(viewModel.Onboarding.IsOnboardingUpdateReady);
                Assert.Equal(Loc.Instance.UpdateRestartAction, viewModel.Onboarding.OnboardingUpdatePrimaryActionLabel);

                // Next apply fails with StagedFileMissing (coordinator emits UpToDate BEFORE returning StagedFileMissing).
                nextApplyResult = new UpdateApplyLaunchResult(UpdateApplyLaunchStatus.StagedFileMissing);
                await viewModel.Onboarding.StartOnboardingUpdateCommand.ExecuteAsync(null);
                PumpUi(window);

                Assert.Equal(2, applyCalls);
                Assert.Equal(OnboardingUpdateSubState.Error, viewModel.Onboarding.UpdateSubState);
                Assert.True(errorPanel.IsVisible);
                Assert.False(string.IsNullOrWhiteSpace(viewModel.Onboarding.OnboardingUpdateErrorMessage));

                // Explicit Retry while offline must use isManual=true and keep the Error view open (not dismiss to Step 1).
                await viewModel.Onboarding.RetryOnboardingUpdateCommand.ExecuteAsync(null);
                PumpUi(window);
                Assert.Equal(true, observedRetryIsManual);
                Assert.Equal(OnboardingStep.UpdateCheck, viewModel.Onboarding.CurrentStep);
                Assert.Equal(OnboardingUpdateSubState.Error, viewModel.Onboarding.UpdateSubState);
                Assert.Equal("Network offline", viewModel.Onboarding.OnboardingUpdateErrorMessage);

                if (!string.IsNullOrWhiteSpace(captureDir))
                {
                    CaptureIfRequested(window, captureDir, "oobe-update-04-error-en-light.png");
                    viewModel.Onboarding.ToggleThemeCommand.Execute(null);
                    PumpUi(window);
                    CaptureIfRequested(window, captureDir, "oobe-update-04-error-en-dark.png");
                    viewModel.Onboarding.ToggleThemeCommand.Execute(null);
                    PumpUi(window);
                }

                // Clicking Later advances cleanly to Step 1 (SelectIso) without marking onboarding complete or skipping the version.
                viewModel.Onboarding.SkipOnboardingUpdateCheckCommand.Execute(null);
                PumpUi(window);

                Assert.True(viewModel.IsOnboardingActive);
                Assert.Equal(OnboardingStep.SelectIso, viewModel.Onboarding.CurrentStep);
                Assert.True(viewModel.Onboarding.ShowStepper);
                Assert.Equal(0, skipVersionCalls);
                Assert.False(backend.CurrentState.Settings.OnboardingCompleted);
                Assert.DoesNotContain(
                    backend.SentRequests,
                    r => r.Command == IpcCommands.UpdateSettings && r.Settings?.OnboardingCompleted == true);
            }
            finally
            {
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                window.AllowExit = true;
                window.Close();
            }
        }

        // Flow B: Timeout during Checking silently advances to EnvironmentSetup when host is not ready.
        {
            using var updateService = new StubOnboardingUpdateClientService(
                initialSnapshot: idleSnap,
                checkHandler: async (_, _, token) =>
                {
                    await Task.Delay(TimeSpan.FromSeconds(10), token);
                    return availableSnap;
                });

            HostPrerequisiteReport notReadyReport = HostPrerequisiteEvaluator.Evaluate(
                probe: FakeHostPrerequisiteProbe.CreateWin11HomeNoVmp());

            var backend = new RecordingBackendClient(freshState)
            {
                IsHostEnvironmentReady = false,
                IsHostOsSupported = true,
                IsHostRebootPending = false,
                HostPrerequisites = notReadyReport,
            };
            using var rail = new RecordingRailSessionController();
            var viewModel = new MainViewModel(backend, rail, updateService: updateService);
            viewModel.Onboarding.UpdateCheckTimeout = TimeSpan.FromMilliseconds(350);
            var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

            try
            {
                window.Show();
                await viewModel.RefreshStateAsync();
                PumpUi(window);

                Assert.Equal(OnboardingStep.UpdateCheck, viewModel.Onboarding.CurrentStep);

                await WaitForConditionAsync(
                    () => viewModel.Onboarding.CurrentStep == OnboardingStep.EnvironmentSetup,
                    window);

                Assert.True(viewModel.IsOnboardingActive);
                Assert.Equal(OnboardingStep.EnvironmentSetup, viewModel.Onboarding.CurrentStep);
                Assert.True(viewModel.Onboarding.ShowStepper);
                Assert.True(viewModel.Onboarding.ShowEnvironmentStep);
            }
            finally
            {
                window.AllowExit = true;
                window.Close();
            }
        }

        // Flow C: Clicking footer Skip during Checking cancels the check and advances to Step 1 without exiting onboarding.
        {
            bool checkCanceled = false;
            using var updateService = new StubOnboardingUpdateClientService(
                initialSnapshot: idleSnap,
                checkHandler: async (_, _, token) =>
                {
                    try
                    {
                        await Task.Delay(TimeSpan.FromSeconds(10), token);
                    }
                    catch (OperationCanceledException)
                    {
                        checkCanceled = true;
                        throw;
                    }

                    return availableSnap;
                });

            var backend = new RecordingBackendClient(freshState);
            using var rail = new RecordingRailSessionController();
            var viewModel = new MainViewModel(backend, rail, updateService: updateService);
            viewModel.Onboarding.UpdateCheckTimeout = TimeSpan.FromSeconds(5);
            var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

            try
            {
                window.Show();
                await viewModel.RefreshStateAsync();
                PumpUi(window);

                Assert.Equal(OnboardingStep.UpdateCheck, viewModel.Onboarding.CurrentStep);
                Assert.True(viewModel.Onboarding.ShowSkipButton);

                await viewModel.Onboarding.SkipOnboardingCommand.ExecuteAsync(null);
                PumpUi(window);

                Assert.True(viewModel.IsOnboardingActive);
                Assert.Equal(OnboardingStep.SelectIso, viewModel.Onboarding.CurrentStep);
                Assert.True(viewModel.Onboarding.ShowStepper);
                Assert.True(checkCanceled);
                Assert.False(backend.CurrentState.Settings.OnboardingCompleted);
                Assert.DoesNotContain(
                    backend.SentRequests,
                    r => r.Command == IpcCommands.UpdateSettings && r.Settings?.OnboardingCompleted == true);
            }
            finally
            {
                window.AllowExit = true;
                window.Close();
            }
        }

        // Flow D: Synchronous UpToDate completion during EnterUpdateCheck advances immediately to Step 1 (no deadlock).
        {
            UpdateStateSnapshot upToDateSnap = idleSnap with { Phase = UpdatePhase.UpToDate };
            using var updateService = new StubOnboardingUpdateClientService(
                initialSnapshot: idleSnap,
                checkHandler: (_, _, _) => Task.FromResult(upToDateSnap));

            var backend = new RecordingBackendClient(freshState);
            using var rail = new RecordingRailSessionController();
            var viewModel = new MainViewModel(backend, rail, updateService: updateService);
            var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

            try
            {
                window.Show();
                await viewModel.RefreshStateAsync();
                PumpUi(window);

                Assert.True(viewModel.IsOnboardingActive);
                Assert.Equal(OnboardingStep.SelectIso, viewModel.Onboarding.CurrentStep);
                Assert.True(viewModel.Onboarding.ShowStepper);
            }
            finally
            {
                window.AllowExit = true;
                window.Close();
            }
        }

        // Flow E: Bridge disconnect mid-download (returning stale Downloading snapshot) surfaces Error instead of hanging.
        {
            using var updateService = new StubOnboardingUpdateClientService(
                initialSnapshot: availableSnap,
                checkHandler: (_, _, _) => Task.FromResult(availableSnap),
                downloadHandler: _ => Task.FromResult(downloadingSnap));

            var backend = new RecordingBackendClient(freshState);
            using var rail = new RecordingRailSessionController();
            var viewModel = new MainViewModel(backend, rail, updateService: updateService);
            var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

            try
            {
                window.Show();
                await viewModel.RefreshStateAsync();
                PumpUi(window);

                Assert.Equal(OnboardingStep.UpdateCheck, viewModel.Onboarding.CurrentStep);
                Assert.Equal(OnboardingUpdateSubState.Available, viewModel.Onboarding.UpdateSubState);

                await viewModel.Onboarding.StartOnboardingUpdateCommand.ExecuteAsync(null);
                PumpUi(window);

                Assert.Equal(OnboardingUpdateSubState.Error, viewModel.Onboarding.UpdateSubState);
                Assert.False(string.IsNullOrWhiteSpace(viewModel.Onboarding.OnboardingUpdateErrorMessage));
            }
            finally
            {
                window.AllowExit = true;
                window.Close();
            }
        }

        // Flow F: Safety Gate B confirmation triggers over OOBE when other Windows users have running sandboxes,
        // and --open-updates in IsEnvironmentOnlyMode exits overlay to workspace without hijacking into OOBE.
        {
            int applyCalls = 0;
            using var updateService = new StubOnboardingUpdateClientService(
                initialSnapshot: readySnap,
                checkHandler: (_, _, _) => Task.FromResult(readySnap),
                applyHandler: (_, _, _) =>
                {
                    applyCalls++;
                    return Task.FromResult(new UpdateApplyLaunchResult(UpdateApplyLaunchStatus.Launched));
                });

            var backend = new RecordingBackendClient(freshState)
            {
                HasOtherUsersRunningSandboxes = true,
            };
            using var rail = new RecordingRailSessionController();
            var viewModel = new MainViewModel(backend, rail, updateService: updateService);
            var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

            try
            {
                window.Show();
                await viewModel.RefreshStateAsync();
                PumpUi(window);

                Assert.Equal(OnboardingStep.UpdateCheck, viewModel.Onboarding.CurrentStep);
                Assert.Equal(OnboardingUpdateSubState.Available, viewModel.Onboarding.UpdateSubState);

                // Clicking Restart to update must enforce Safety Gate B confirmation modal instead of applying immediately.
                await viewModel.Onboarding.StartOnboardingUpdateCommand.ExecuteAsync(null);
                PumpUi(window);

                Assert.Equal(0, applyCalls);
                Assert.True(viewModel.HasActiveDialog);
                Assert.NotNull(viewModel.ActiveDialog);
                Assert.Equal(ModalDialogKind.Confirm, viewModel.ActiveDialog.Kind);

                // Confirming the dialog executes the apply cleanly.
                await viewModel.ActiveDialog.ExecutePrimaryCommand.ExecuteAsync(null);
                PumpUi(window);
                Assert.Equal(1, applyCalls);
                Assert.False(viewModel.HasActiveDialog);

                // Existing onboarded user in IsEnvironmentOnlyMode receiving --open-updates must exit overlay cleanly.
                backend.UpdateState(s => s with
                {
                    Settings = s.Settings with { OnboardingCompleted = true },
                });
                viewModel.Onboarding.EnterEnvironmentSetup(
                    isEnvironmentOnlyMode: true,
                    report: HostPrerequisiteEvaluator.Evaluate(probe: FakeHostPrerequisiteProbe.CreateWin11HomeNoVmp()),
                    remediationProgress: null,
                    isRemediationInProgress: false);
                viewModel.IsOnboardingActive = true;
                PumpUi(window);

                await viewModel.HandleStartupArgumentsAsync(["--open-updates"]);
                PumpUi(window);

                Assert.False(viewModel.IsOnboardingActive);
                Assert.True(viewModel.IsUpdateModalOpen);
                Assert.False(viewModel.IsStatusPopoverOpen);
            }
            finally
            {
                window.AllowExit = true;
                window.Close();
            }
        }
    }

    private static readonly string[] s_sfxStagedSetupArgs = ["--sfx-staged", "--theme", "light"];
    private static readonly string[] s_defaultLightSetupArgs = ["--theme", "light"];

    [AvaloniaFact]
    public void SetupViewModelPayloadFreeReleaseLaunchRoutesToUninstallOrStickyError()
    {
        Assembly setupAssembly = SetupAssemblyLoader.LoadSetupAssembly();
        Type optionsType = setupAssembly.GetType("Sandvisor.Setup.Engine.SetupOptions", throwOnError: true)!;
        Type installedInfoType = setupAssembly.GetType("Sandvisor.Setup.Engine.InstalledVersionInfo", throwOnError: true)!;
        Type setupVmType = setupAssembly.GetType("Sandvisor.Setup.ViewModels.SetupViewModel", throwOnError: true)!;
        Type screenEnum = setupAssembly.GetType("Sandvisor.Setup.ViewModels.SetupScreen", throwOnError: true)!;
        Type opModeEnum = setupAssembly.GetType("Sandvisor.Setup.ViewModels.SetupOperationMode", throwOnError: true)!;

        MethodInfo parseMethod = optionsType.GetMethod("Parse", BindingFlags.Public | BindingFlags.Static)!;
        ConstructorInfo vmCtor = setupVmType.GetConstructor(
            BindingFlags.Instance | BindingFlags.NonPublic,
            [optionsType, typeof(IHostPrerequisiteProbe), typeof(bool?), installedInfoType])!;
        Assert.NotNull(vmCtor);

        IHostPrerequisiteProbe probe = FakeHostPrerequisiteProbe.CreateWin11HomeNoVmp();
        object defaultOpts = parseMethod.Invoke(null, [s_defaultLightSetupArgs])!;
        object installedInfo = Activator.CreateInstance(installedInfoType, [true, "1.8.0", @"C:\Program Files\Sandvisor", true])!;
        object notInstalledInfo = Activator.CreateInstance(installedInfoType, [false, null, null, false])!;

        // Installed copy of Sandvisor-Setup.exe launched with no flags -> direct UninstallConfirm (no Back button).
        object vmInstalled = vmCtor.Invoke([defaultOpts, probe, true, installedInfo]);
        Assert.Equal(Enum.Parse(screenEnum, "UninstallConfirm"), setupVmType.GetProperty("CurrentScreen")!.GetValue(vmInstalled));
        Assert.Equal(Enum.Parse(opModeEnum, "Uninstall"), setupVmType.GetProperty("OperationMode")!.GetValue(vmInstalled));
        Assert.False((bool)setupVmType.GetProperty("CanReturnFromUninstall")!.GetValue(vmInstalled)!);

        // Standalone release Sandvisor-Setup.exe launched without SFX or installed copy -> sticky Error screen.
        object vmNotInstalled = vmCtor.Invoke([defaultOpts, probe, true, notInstalledInfo]);
        Assert.Equal(Enum.Parse(screenEnum, "Error"), setupVmType.GetProperty("CurrentScreen")!.GetValue(vmNotInstalled));
        Assert.False((bool)setupVmType.GetProperty("CanRetryFromError")!.GetValue(vmNotInstalled)!);
        string englishError = (string)setupVmType.GetProperty("ErrorMessage")!.GetValue(vmNotInstalled)!;
        Assert.False(string.IsNullOrWhiteSpace(englishError));
        MethodInfo backToReadyMethod = setupVmType.GetMethod("BackToReady", BindingFlags.Instance | BindingFlags.NonPublic)!;
        backToReadyMethod.Invoke(vmNotInstalled, null);
        Assert.Equal(Enum.Parse(screenEnum, "Error"), setupVmType.GetProperty("CurrentScreen")!.GetValue(vmNotInstalled));

        // Switching language live on the payload-free Error screen updates ErrorMessage to the new locale.
        object locObj = setupVmType.GetProperty("Loc")!.GetValue(vmNotInstalled)!;
        locObj.GetType().GetMethod("SetLanguage", BindingFlags.Public | BindingFlags.Instance)!.Invoke(locObj, ["zh-CN"]);
        string zhError = (string)setupVmType.GetProperty("ErrorMessage")!.GetValue(vmNotInstalled)!;
        Assert.NotEqual(englishError, zhError);
        Assert.Contains("Sandvisor", zhError, StringComparison.Ordinal);

        // Render the real Setup MainWindow in payload-free Error state and verify the Try Again button is hidden.
        locObj.GetType().GetMethod("SetLanguage", BindingFlags.Public | BindingFlags.Instance)!.Invoke(locObj, ["en-US"]);
        Type setupWindowType = setupAssembly.GetType("Sandvisor.Setup.MainWindow", throwOnError: true)!;
        Window errorWindow = (Window)Activator.CreateInstance(
            setupWindowType,
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public,
            binder: null,
            args: [vmNotInstalled],
            culture: null)!;
        errorWindow.Styles.Add(new global::Avalonia.Markup.Xaml.Styling.StyleInclude(new Uri("avares://Sandvisor.Setup/App.axaml"))
        {
            Source = new Uri("avares://Sandvisor.Setup/Styles/SetupTheme.axaml"),
        });
        errorWindow.Show();
        try
        {
            errorWindow.RequestedThemeVariant = global::Avalonia.Styling.ThemeVariant.Light;
            PumpUi(errorWindow);

            string tryAgainLabel = (string)locObj.GetType().GetProperty("ActionTryAgain")!.GetValue(locObj)!;
            Button? tryAgainButton = errorWindow
                .GetVisualDescendants()
                .OfType<Button>()
                .FirstOrDefault(b => string.Equals(b.Content?.ToString(), tryAgainLabel, StringComparison.Ordinal));
            Assert.NotNull(tryAgainButton);
            Assert.False(tryAgainButton.IsVisible);

            string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(errorWindow, captureDir, "ui-setup-payload-unavailable-error-light.png", minWidth: 500, minHeight: 400);
                errorWindow.RequestedThemeVariant = global::Avalonia.Styling.ThemeVariant.Dark;
                PumpUi(errorWindow);
                CaptureIfRequested(errorWindow, captureDir, "ui-setup-payload-unavailable-error-dark.png", minWidth: 500, minHeight: 400);
            }
        }
        finally
        {
            errorWindow.Close();
        }

        // Same release Sandvisor-Setup.exe launched by SFX with --sfx-staged -> normal Ready screen.
        object sfxGuiOpts = parseMethod.Invoke(null, [s_sfxStagedSetupArgs])!;
        object vmSfxReady = vmCtor.Invoke([sfxGuiOpts, probe, true, notInstalledInfo]);
        Assert.Equal(Enum.Parse(screenEnum, "Ready"), setupVmType.GetProperty("CurrentScreen")!.GetValue(vmSfxReady));
        Assert.True((bool)setupVmType.GetProperty("CanRetryFromError")!.GetValue(vmSfxReady)!);
    }
}
