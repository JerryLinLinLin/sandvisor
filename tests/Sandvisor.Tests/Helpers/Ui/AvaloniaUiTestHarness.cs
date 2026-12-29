using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Chrome;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Input.Raw;
using Avalonia.Media.Imaging;
using Avalonia.Platform.Storage;
using Avalonia.Styling;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Sandvisor.App.Controls;
using Sandvisor.App.Localization;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Xunit;

namespace Sandvisor.Tests.Helpers.Ui;

/// <summary>
/// Centralizes headless Skia frame verification and optional PNG export controlled by
/// <c>SANDVISOR_CAPTURE_SCREENSHOTS</c>. Always pumps the UI thread and verifies a non-empty rendered frame.
/// </summary>
internal static class UiScreenshotHelper
{
    public static void CaptureIfRequested(
        Window window,
        string? outputDir,
        string fileName,
        int minWidth = 900,
        int minHeight = 600)
    {
        PumpUi(window);
        if (!string.IsNullOrWhiteSpace(outputDir))
        {
            // Anchor Tick 0 on Loaded-deferred animations before waiting for 110-160ms transitions to settle.
            AvaloniaHeadlessPlatform.ForceRenderTimerTick(1);
            Thread.Sleep(220);
            AvaloniaHeadlessPlatform.ForceRenderTimerTick(2);
            PumpUi(window);
        }

        using WriteableBitmap? frame = window.CaptureRenderedFrame();
        Assert.NotNull(frame);
        Assert.True(frame.PixelSize.Width >= minWidth && frame.PixelSize.Height >= minHeight);

        if (!string.IsNullOrWhiteSpace(outputDir))
        {
            Directory.CreateDirectory(outputDir);
            frame.Save(Path.Combine(outputDir, fileName), PngBitmapEncoderOptions.Default);
        }
    }

    public static void PumpUi(Window window)
    {
        window.UpdateLayout();
        Dispatcher.UIThread.RunJobs();
        window.UpdateLayout();
        Dispatcher.UIThread.RunJobs();
    }
}

/// <summary>
/// Base class for Avalonia headless UI integration tests under PerAssembly isolation.
/// Deterministically restores both <see cref="SandvisorLocalizer.ConfiguredLanguage"/> and
/// <see cref="Application.RequestedThemeVariant"/> and drains pending UI dispatcher jobs on disposal.
/// </summary>
public abstract class AvaloniaUiTestBase : IDisposable
{
    private readonly string _originalLanguage;
    private readonly ThemeVariant? _originalThemeVariant;

    protected AvaloniaUiTestBase()
    {
        _originalLanguage = SandvisorLocalizer.ConfiguredLanguage;
        _originalThemeVariant = Application.Current?.RequestedThemeVariant;
    }

    public void Dispose()
    {
        SandvisorLocalizer.SetLanguage(_originalLanguage);
        if (Application.Current is { } app)
        {
            if (_originalThemeVariant is not null)
            {
                app.RequestedThemeVariant = _originalThemeVariant;
            }

            Dispatcher.UIThread.RunJobs();
        }

        GC.SuppressFinalize(this);
    }

    protected static void CaptureIfRequested(
        Window window,
        string? outputDir,
        string fileName,
        int minWidth = 900,
        int minHeight = 600) =>
        UiScreenshotHelper.CaptureIfRequested(window, outputDir, fileName, minWidth, minHeight);

    protected const string ReviewSandboxId = "sbx-review-lab";

    protected const string TriageSandboxId = "sbx-malware-triage";

    protected const string DevSandboxId = "sbx-dev-workspace";

    protected const string CleanTemplateId = "tpl-clean-system";

    protected const string DevTemplateId = "tpl-dev-tools";

    protected static SandvisorStateDocument CreateSeedState(string uiLanguage)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;

        var baseImage = new BaseImageRecord(
            Id: "base-win11",
            Name: "Windows 11 Pro (26300)",
            EditionName: "Windows 11 Pro",
            VhdxPath: @"C:\ProgramData\Sandvisor\base-images\base-win11.vhdx",
            VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
            FileSizeBytes: 15L * 1024 * 1024 * 1024,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: now,
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);

        var cleanTemplate = new SoftwareTemplateRecord(
            Id: CleanTemplateId,
            Name: "Clean System",
            Description: "Clean Windows 11 Pro base layer",
            BaseImageId: baseImage.Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-clean-system.vhdx",
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        var devTemplate = new SoftwareTemplateRecord(
            Id: DevTemplateId,
            Name: "Dev Toolchain",
            Description: "Sealed developer tools template",
            BaseImageId: baseImage.Id,
            VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-dev-tools.vhdx",
            InstalledSoftware: ["Visual Studio Code", "Git"],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        var reviewSandbox = new SandboxProfile(
            Id: ReviewSandboxId,
            Name: "7-Zip Review Lab",
            TemplateId: cleanTemplate.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: @"C:\ProgramData\Sandvisor\sandboxes\sbx-review-lab\active.vhdx",
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(ProcessorCount: 4, MemoryLimitMb: 4096),
            Gpu: new GpuSettings(GpuMode.Default),
            Network: new NetworkProfileConfig(
                NetworkIsolationMode.InternetOnly,
                WhitelistRules:
                [
                    new NetworkWhitelistRule("wl-proxy", "Local Proxy", "192.168.1.10/32", "TCP", "7890"),
                ]),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders:
            [
                new SharedFolderRule("sf-1", @"C:\Samples\Incoming", @"C:\Shared\Samples", ReadOnly: true),
            ],
            Snapshots:
            [
                new SnapshotRecord("snap-1", "After 7-Zip 24.09 install", @"C:\ProgramData\Sandvisor\snap-1.vhdx", now),
            ],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: true,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);

        var triageSandbox = new SandboxProfile(
            Id: TriageSandboxId,
            Name: "Malware Triage",
            TemplateId: cleanTemplate.Id,
            LifecycleMode: LifecycleMode.Ephemeral,
            ActiveVhdxPath: @"C:\ProgramData\Sandvisor\sandboxes\sbx-malware-triage\active.vhdx",
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(ProcessorCount: 2, MemoryLimitMb: 2048),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(Clipboard: ClipboardMode.Disabled),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0F766E",
            PinnedOnHome: true,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);

        var devSandbox = new SandboxProfile(
            Id: DevSandboxId,
            Name: "Dev Workspace",
            TemplateId: devTemplate.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: @"C:\ProgramData\Sandvisor\sandboxes\sbx-dev-workspace\active.vhdx",
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(ProcessorCount: 4, MemoryLimitMb: 4096),
            Gpu: new GpuSettings(GpuMode.Default),
            Network: new NetworkProfileConfig(NetworkIsolationMode.StandardNat),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#4338CA",
            PinnedOnHome: true,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);

        var settings = new SandvisorGlobalSettings(
            DataRootPath: SandvisorConstants.DefaultDataRoot,
            EnableWarmStandby: true,
            DefaultTemplateId: cleanTemplate.Id,
            UiLanguage: uiLanguage,
            UiTheme: "light");

        // Seed a realistic 3rd editable template with installed apps & real extracted icon PNGs for Software Store UI verification.
        return new SandvisorStateDocument(
            SchemaVersion: 1,
            Settings: settings,
            BaseImages: [baseImage],
            Templates: [cleanTemplate, devTemplate],
            Sandboxes: [reviewSandbox, triageSandbox, devSandbox]);
    }

    protected static List<RunningSandboxInfo> CreateSeedRunning()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        return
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
                StartedAtUtc: now),
            new RunningSandboxInfo(
                TriageSandboxId,
                "vm-triage",
                "Malware Triage",
                LifecycleMode.Ephemeral,
                SandboxInstanceState.Running,
                ActiveWindowCount: 1,
                ActiveProcessCount: 1,
                LocalRdpTunnelPort: 54002,
                BorderAccentHex: "#0F766E",
                GuestUsername: SandvisorConstants.DefaultGuestUsername,
                ProtectedPasswordBase64: null,
                StartedAtUtc: now),
        ];
    }

    protected static SandboxTelemetrySnapshot CreateRichTelemetrySnapshot(string sandboxId, string name, bool isRunning)
    {
        DateTimeOffset t0 = DateTimeOffset.UtcNow.AddMinutes(-3);

        List<TelemetryProcessRecord> processes =
        [
            new(1024, 0, "explorer.exe", @"C:\Windows\explorer.exe", @"C:\Windows\explorer.exe", t0, IsAlive: true, IsTrackedRoot: true),
            new(2048, 1024, "7z2409-x64.exe", @"C:\Users\admin\Downloads\7z2409-x64.exe", "\"C:\\Users\\admin\\Downloads\\7z2409-x64.exe\" /S", t0.AddSeconds(4), IsAlive: true, IsTrackedRoot: true),
            new(3012, 2048, "cmd.exe", @"C:\Windows\System32\cmd.exe", "cmd.exe /c powershell -NoProfile -File C:\\Users\\admin\\AppData\\Local\\Temp\\stage.ps1", t0.AddSeconds(9), IsAlive: true),
            new(3180, 3012, "powershell.exe", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -NoProfile -ExecutionPolicy Bypass -File stage.ps1", t0.AddSeconds(11), IsAlive: true),
            new(3450, 3012, "conhost.exe", @"C:\Windows\System32\conhost.exe", @"\??\C:\Windows\system32\conhost.exe 0x4", t0.AddSeconds(12), IsAlive: true),
            new(3600, 3180, "certutil.exe", @"C:\Windows\System32\certutil.exe", "certutil.exe -decode payload.b64 updater.dll", t0.AddSeconds(15), ExitedAtUtc: t0.AddSeconds(19), ExitCode: 0, IsAlive: false),
        ];

        List<TelemetryFileEvent> files = new(62);
        long seq = 1;
        files.Add(new(seq++, t0.AddSeconds(12), "Created", @"C:\Users\admin\AppData\Local\Temp\stage.ps1", "7z2409-x64.exe", 2048, 4210, "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", CanExtract: true));
        files.Add(new(seq++, t0.AddSeconds(16), "Created", @"C:\Users\admin\AppData\Roaming\AppCache\updater.dll", "certutil.exe", 3600, 184320, "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce", CanExtract: true));
        files.Add(new(seq++, t0.AddSeconds(18), "Modified", @"C:\Users\admin\Documents\notes.txt", "powershell.exe", 3180, 1280, null, CanExtract: false));
        files.Add(new(seq++, t0.AddSeconds(20), "Deleted", @"C:\Users\admin\AppData\Local\Temp\payload.b64", "powershell.exe", 3180, 0, null, CanExtract: false));

        for (int i = 0; i < 58; i++)
        {
            string action = (i % 4) switch
            {
                0 => "Created",
                1 => "Modified",
                2 => "Deleted",
                _ => "Renamed",
            };
            bool extractable = action == "Created" && i < 12;
            files.Add(new TelemetryFileEvent(
                Sequence: seq++,
                TimestampUtc: t0.AddSeconds(22 + i),
                Action: action,
                Path: $@"C:\Users\admin\AppData\Local\Temp\artifact_{i + 1:000}.dat",
                ProcessName: i % 2 == 0 ? "powershell.exe" : "7z2409-x64.exe",
                ProcessId: i % 2 == 0 ? 3180 : 2048,
                SizeBytes: action == "Deleted" ? 0 : 1024L * (i + 2),
                Sha256: extractable ? $"a1b2c3d4e5f60718293a4b5c6d7e8f90{i:x32}"[..64] : null,
                CanExtract: extractable));
        }

        List<TelemetryRegistryEvent> registry =
        [
            new(seq++, t0.AddSeconds(17), "SetValue", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "ReviewUpdater", @"C:\Users\admin\AppData\Roaming\AppCache\updater.dll", "powershell.exe", 3180, IsPersistence: true),
            new(seq++, t0.AddSeconds(19), "SetValue", @"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce", "StageTask", @"cmd.exe /c stage.ps1", "cmd.exe", 3012, IsPersistence: true),
            new(seq++, t0.AddSeconds(21), "CreateKey", @"HKCU\Software\7-Zip\Options", null, null, "7z2409-x64.exe", 2048, IsPersistence: false),
        ];

        for (int i = 0; i < 9; i++)
        {
            registry.Add(new TelemetryRegistryEvent(
                Sequence: seq++,
                TimestampUtc: t0.AddSeconds(25 + i),
                Action: i % 3 == 0 ? "DeleteValue" : "SetValue",
                KeyPath: $@"HKCU\Software\AppReview\Config\Item{i + 1}",
                ValueName: $"Setting{i + 1}",
                ValueData: $"Value_{i + 1}",
                ProcessName: "7z2409-x64.exe",
                ProcessId: 2048,
                IsPersistence: false));
        }

        List<TelemetryNetworkEvent> network =
        [
            new(seq++, t0.AddSeconds(13), "DNS", "1.1.1.1", "api.github.com", 53, "powershell.exe", 3180, IsBlocked: false, BytesSent: 92),
            new(seq++, t0.AddSeconds(14), "TCP", "140.82.121.6", "api.github.com", 443, "powershell.exe", 3180, IsBlocked: false, BytesSent: 18420),
            new(seq++, t0.AddSeconds(16), "TCP", "192.168.1.1", null, 445, "powershell.exe", 3180, IsBlocked: true, BytesSent: 0),
            new(seq++, t0.AddSeconds(18), "TCP", "10.0.0.5", null, 3389, "cmd.exe", 3012, IsBlocked: true, BytesSent: 0),
            new(seq++, t0.AddSeconds(20), "UDP", "172.217.16.14", "update.googleapis.com", 443, "7z2409-x64.exe", 2048, IsBlocked: false, BytesSent: 2048),
            new(seq++, t0.AddSeconds(22), "TCP", "104.18.32.7", "cdn.example.org", 443, "7z2409-x64.exe", 2048, IsBlocked: false, BytesSent: 4096),
            new(seq++, t0.AddSeconds(24), "DNS", "8.8.8.8", "telemetry.example.net", 53, "powershell.exe", 3180, IsBlocked: false, BytesSent: 74),
            new(seq++, t0.AddSeconds(26), "TCP", "192.168.1.50", null, 8080, "powershell.exe", 3180, IsBlocked: true, BytesSent: 0),
            new(seq++, t0.AddSeconds(28), "TCP", "52.96.165.130", "login.microsoftonline.com", 443, "explorer.exe", 1024, IsBlocked: false, BytesSent: 3120),
            new(seq++, t0.AddSeconds(30), "UDP", "162.159.200.1", "time.cloudflare.com", 123, "explorer.exe", 1024, IsBlocked: false, BytesSent: 48),
        ];

        return new SandboxTelemetrySnapshot(
            SandboxId: sandboxId,
            SandboxName: name,
            IsRunning: isRunning,
            CanOfflineScan: true,
            HasOfflineScan: false,
            LastOfflineScanUtc: null,
            Processes: processes,
            Files: files,
            Registry: registry,
            Network: network,
            LastSequence: seq - 1);
    }

    protected static SandboxTelemetrySnapshot CreateStoppedTelemetrySnapshot(string sandboxId, string name)
    {
        return new SandboxTelemetrySnapshot(
            SandboxId: sandboxId,
            SandboxName: name,
            IsRunning: false,
            CanOfflineScan: true,
            HasOfflineScan: false,
            LastOfflineScanUtc: null,
            Processes: [],
            Files: [],
            Registry: [],
            Network: [],
            LastSequence: 0);
    }

    protected static void AssertNoJargonInVisibleText(Visual root)
    {
        string[] forbidden = ["ETW", "VHDX", "WFP", "Plan 9", "DiskDiff"];
        foreach (TextBlock tb in root.GetVisualDescendants().OfType<TextBlock>())
        {
            string? text = tb.Text;
            if (string.IsNullOrWhiteSpace(text))
            {
                continue;
            }

            for (int i = 0; i < forbidden.Length; i++)
            {
                Assert.DoesNotContain(forbidden[i], text, StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    protected static string[] GetVisibleNetworkModeOrder(NetworkConfigEditor editor)
    {
        return editor.GetVisualDescendants()
            .OfType<Button>()
            .Where(static b => b.IsEffectivelyVisible && b.Classes.Contains("ChoiceCard"))
            .Select(static b => (string)b.CommandParameter!)
            .ToArray();
    }

    protected static void AssertNatRuleSectionsVisibility(NetworkConfigEditor editor, bool expectedVisible)
    {
        bool whitelistVisible = editor.GetVisualDescendants()
            .OfType<TextBlock>()
            .Any(static tb => tb.IsEffectivelyVisible
                && string.Equals(tb.Text, Loc.Instance.NetworkWhitelistSectionTitle, StringComparison.Ordinal));
        bool portForwardingVisible = editor.GetVisualDescendants()
            .OfType<TextBlock>()
            .Any(static tb => tb.IsEffectivelyVisible
                && string.Equals(tb.Text, Loc.Instance.NetworkPortMappingsSectionTitle, StringComparison.Ordinal));

        Assert.Equal(expectedVisible, whitelistVisible);
        Assert.Equal(expectedVisible, portForwardingVisible);
    }

    protected static async Task WaitForConditionAsync(Func<bool> predicate, Window window, int timeoutMs = 3000)
    {
        DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (!predicate() && DateTime.UtcNow < deadline)
        {
            await Task.Delay(15);
            PumpUi(window);
        }

        PumpUi(window);
        Assert.True(predicate(), "Timed out waiting for expected UI state transition.");
    }

    protected static async Task SimulateHeadlessDropAsync(Window window, Control targetControl, string localPath)
    {
        Point? targetCenter = targetControl.TranslatePoint(
            new Point(targetControl.Bounds.Width / 2.0, targetControl.Bounds.Height / 2.0),
            window);

        Assert.NotNull(targetCenter);

        IStorageFile? storageFile = await window.StorageProvider.TryGetFileFromPathAsync(new Uri(localPath));
        Assert.NotNull(storageFile);

        var dataTransfer = new DataTransfer();
        dataTransfer.Add(DataTransferItem.CreateFile(storageFile));

        window.DragDrop(
            targetCenter.Value,
            RawDragEventType.DragEnter,
            dataTransfer,
            DragDropEffects.Copy,
            RawInputModifiers.None);

        window.DragDrop(
            targetCenter.Value,
            RawDragEventType.DragOver,
            dataTransfer,
            DragDropEffects.Copy,
            RawInputModifiers.None);

        window.DragDrop(
            targetCenter.Value,
            RawDragEventType.Drop,
            dataTransfer,
            DragDropEffects.Copy,
            RawInputModifiers.None);
    }

    protected static void SimulateHeadlessTextDrop(Window window, Control targetControl, string text)
    {
        Point? targetCenter = targetControl.TranslatePoint(
            new Point(targetControl.Bounds.Width / 2.0, targetControl.Bounds.Height / 2.0),
            window);

        Assert.NotNull(targetCenter);

        var dataTransfer = new DataTransfer();
        dataTransfer.Add(DataTransferItem.CreateText(text));

        window.DragDrop(
            targetCenter.Value,
            RawDragEventType.DragEnter,
            dataTransfer,
            DragDropEffects.Copy,
            RawInputModifiers.None);

        window.DragDrop(
            targetCenter.Value,
            RawDragEventType.DragOver,
            dataTransfer,
            DragDropEffects.Copy,
            RawInputModifiers.None);

        window.DragDrop(
            targetCenter.Value,
            RawDragEventType.Drop,
            dataTransfer,
            DragDropEffects.Copy,
            RawInputModifiers.None);
    }

    protected static TControl FindSingleDescendant<TControl>(Visual root)
        where TControl : Visual
    {
        return root.GetVisualDescendants().OfType<TControl>().Single();
    }

    protected static void PumpUi(Window window)
    {
        window.UpdateLayout();
        Dispatcher.UIThread.RunJobs();
        window.UpdateLayout();
        Dispatcher.UIThread.RunJobs();
    }

    protected static void AssertEmptyDrawnDecorationsTheme(ControlTheme? theme)
    {
        Assert.NotNull(theme);
        Assert.Equal(typeof(WindowDrawnDecorations), theme.TargetType);

        // Must explicitly provide a non-null empty WindowDrawnDecorationsTemplate so Avalonia's
        // WindowDrawnDecorations.ApplyTemplate() tears down any SimpleTheme template that was
        // applied while ExtendClientAreaToDecorationsHint initialized prior to WindowDecorationsTheme.
        Setter templateSetter = Assert.Single(
            theme.Setters.OfType<Setter>(),
            static s => s.Property == WindowDrawnDecorations.TemplateProperty);
        IWindowDrawnDecorationsTemplate template = Assert.IsAssignableFrom<IWindowDrawnDecorationsTemplate>(templateSetter.Value);
        WindowDrawnDecorationsContent? content = template.Build().Result;
        Assert.NotNull(content);
        Assert.Null(content.Underlay);
        Assert.Null(content.Overlay);
        Assert.Null(content.FullscreenPopover);

        Setter titleHeightSetter = Assert.Single(
            theme.Setters.OfType<Setter>(),
            static s => s.Property == WindowDrawnDecorations.DefaultTitleBarHeightProperty);
        Assert.Equal(0d, Assert.IsType<double>(titleHeightSetter.Value));

        Setter frameSetter = Assert.Single(
            theme.Setters.OfType<Setter>(),
            static s => s.Property == WindowDrawnDecorations.DefaultFrameThicknessProperty);
        Assert.Equal(default(Thickness), Assert.IsType<Thickness>(frameSetter.Value));

        Setter shadowSetter = Assert.Single(
            theme.Setters.OfType<Setter>(),
            static s => s.Property == WindowDrawnDecorations.DefaultShadowThicknessProperty);
        Assert.Equal(default(Thickness), Assert.IsType<Thickness>(shadowSetter.Value));
    }
}
