using System.Diagnostics;
using System.Globalization;
using Avalonia;
using Avalonia.Styling;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Setup.Engine;
using Sandvisor.Setup.Localization;

namespace Sandvisor.Setup.ViewModels;

internal sealed partial class UpdateProgressViewModel : ObservableObject
{
    private readonly SetupOptions _options;
    private readonly InstallerEngine _engine = new();
    private string _targetInstallDir = InstallerEngine.DefaultInstallDirectory;
    private bool _started;

    public event Action? RequestCloseWindow;

    public UpdateProgressViewModel(SetupOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options;
        Loc = new SetupLoc(options.InitialLanguage);

        InstalledVersionInfo existing = InstallerEngine.DetectExistingInstallation();
        _targetInstallDir = options.InstallDirOverride
            ?? existing.InstallLocation
            ?? InstallerEngine.TryGetRegisteredServiceInstallDirectory()
            ?? InstallerEngine.DefaultInstallDirectory;

        VersionTransitionText = !string.IsNullOrWhiteSpace(existing.InstalledVersion)
            ? $"v{existing.InstalledVersion} \u2192 v{InstallerEngine.CurrentVersion}"
            : $"v{InstallerEngine.CurrentVersion}";

        StatusText = Loc.Get("Update.WaitingForExit");
        ApplyInitialTheme(options.InitialTheme);
    }

    public SetupLoc Loc { get; }

    public string TitleText => HasError ? Loc.Get("Update.FailedTitle") : Loc.Get("Update.Title");

    public string VersionTransitionText { get; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ProgressPercentText))]
    public partial int ProgressPercent { get; set; }

    public string ProgressPercentText => string.Create(CultureInfo.InvariantCulture, $"{ProgressPercent}%");

    [ObservableProperty]
    public partial string StatusText { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TitleText))]
    [NotifyPropertyChangedFor(nameof(IsRunning))]
    [NotifyPropertyChangedFor(nameof(CanCloseWindow))]
    public partial bool HasError { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanCloseWindow))]
    public partial bool IsCompleted { get; set; }

    public bool IsRunning => !HasError;

    public bool CanCloseWindow => HasError || IsCompleted;

    [ObservableProperty]
    public partial string? ErrorDetail { get; set; }

    [ObservableProperty]
    public partial string? RollbackNote { get; set; }

    [ObservableProperty]
    public partial bool CanRelaunchPrevious { get; set; }

    public async Task StartAsync()
    {
        if (_started)
        {
            return;
        }

        _started = true;
        InstalledVersionInfo existing = InstallerEngine.DetectExistingInstallation();

        if (!InstallerEngine.IsStrictUpgradeOverInstalled(existing))
        {
            FailWithMessage(
                string.Format(
                    CultureInfo.CurrentCulture,
                    Loc.Get("Update.DowngradeBlocked"),
                    InstallerEngine.CurrentVersion,
                    existing.InstalledVersion ?? string.Empty),
                rollbackNote: null,
                canRelaunch: File.Exists(Path.Combine(_targetInstallDir, "Sandvisor.App.exe")));
            return;
        }

        try
        {
            if (_options.WaitForPid > 0)
            {
                StatusText = Loc.Get("Update.WaitingForExit");
                ProgressPercent = 4;
                await InstallerEngine.WaitForSandvisorAppExitAsync(_options.WaitForPid, TimeSpan.FromSeconds(15))
                    .ConfigureAwait(true);
            }

            HostPrerequisiteReport prerequisites = await Task.Run(() => PrerequisiteChecker.Evaluate(_targetInstallDir))
                .ConfigureAwait(true);
            if (!prerequisites.CanInstallSilent)
            {
                string detail = BuildFailedPrerequisitesSummary(prerequisites);
                FailWithMessage(
                    detail,
                    rollbackNote: null,
                    canRelaunch: File.Exists(Path.Combine(_targetInstallDir, "Sandvisor.App.exe")));
                return;
            }

            bool installContextMenu = InstallerEngine.ReadPersistedContextMenuPreference();
            bool persistMachineWideOptOut = !InstallerEngine.ReadMachineWideContextMenuPreference();
            bool createDesktopShortcut = ShortcutHelper.DoesDesktopShortcutExist();

            var request = new InstallRequest(
                InstallDirectory: _targetInstallDir,
                InstallService: true,
                InstallContextMenu: installContextMenu,
                CreateShortcuts: true,
                PayloadDirectory: _options.PayloadDirectory,
                CreateDesktopShortcut: createDesktopShortcut,
                IsUpdate: true,
                PersistMachineWideContextMenuOptOut: persistMachineWideOptOut,
                SfxStaged: _options.SfxStaged);

            var progress = new Progress<SetupProgress>(report =>
            {
                ProgressPercent = report.Percent;
                StatusText = Loc.FormatStep(report.Step);
            });

            await Task.Run(() => _engine.InstallAsync(request, progress)).ConfigureAwait(true);

            ProgressPercent = 100;
            StatusText = Loc.FormatStep(SetupStep.Completed);
            IsCompleted = true;

            if (!_options.NoLaunch)
            {
                if (_options.RelaunchTray && !_options.RelaunchUi)
                {
                    InstallerEngine.LaunchInstalledApp(_targetInstallDir, arguments: "--tray");
                }
                else
                {
                    InstallerEngine.LaunchInstalledApp(_targetInstallDir, arguments: null);
                }
            }

            await Task.Delay(250).ConfigureAwait(true);
            RequestCloseWindow?.Invoke();
        }
        catch (InstallerRollbackException ex)
        {
            FailWithMessage(
                ex.Message,
                rollbackNote: ex.RollbackSucceeded ? Loc.RollbackSucceededNote : Loc.RollbackPartialNote,
                canRelaunch: ex.RollbackSucceeded && File.Exists(Path.Combine(_targetInstallDir, "Sandvisor.App.exe")));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            FailWithMessage(
                ex.Message,
                rollbackNote: null,
                canRelaunch: File.Exists(Path.Combine(_targetInstallDir, "Sandvisor.App.exe")));
        }
    }

    [RelayCommand]
    private void OpenDiagnosticLog()
    {
        try
        {
            string logPath = SetupDiagnosticLog.LogFilePath;
            if (!File.Exists(logPath) || (File.GetAttributes(logPath) & FileAttributes.ReparsePoint) != 0)
            {
                return;
            }

            // Harden C:\ProgramData\SandvisorUpdates and its logs-view subfolder as Admin-only-write /
            // Users-ReadAndExecute, create a random filename via FileMode.CreateNew (never overwriting
            // symlinks/junctions), and launch Notepad strictly DE-ELEVATED.
            DirectoryAclHelper.EnsureInstallReadableDirectoryRootAtomically(SandvisorConstants.DefaultUpdatesStagingRoot);
            string snapshotDir = Path.Combine(SandvisorConstants.DefaultUpdatesStagingRoot, "logs-view");
            DirectoryAclHelper.EnsureInstallReadableDirectoryRootAtomically(snapshotDir);
            DirectoryAclHelper.HardenInstallDirectoryAcl(snapshotDir);

            string snapshotPath = Path.Combine(snapshotDir, $"setup-log-{Guid.NewGuid():N}.txt");
            using (var src = new FileStream(logPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var dst = new FileStream(snapshotPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                src.CopyTo(dst);
            }

            string notepadPath = Path.Combine(Environment.SystemDirectory, "notepad.exe");
            if (File.Exists(notepadPath))
            {
                InstallerEngine.LaunchDeElevated(notepadPath, snapshotDir, $"\"{snapshotPath}\"");
            }
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or IOException or InvalidOperationException or UnauthorizedAccessException)
        {
        }
    }

    [RelayCommand]
    private void RelaunchPrevious()
    {
        InstallerEngine.LaunchInstalledApp(_targetInstallDir, arguments: null);
        RequestCloseWindow?.Invoke();
    }

    [RelayCommand]
    private void CloseWindow()
    {
        RequestCloseWindow?.Invoke();
    }

    private void FailWithMessage(string detail, string? rollbackNote, bool canRelaunch)
    {
        void Apply()
        {
            HasError = true;
            ErrorDetail = detail;
            RollbackNote = rollbackNote;
            CanRelaunchPrevious = canRelaunch;
        }

        if (Dispatcher.UIThread.CheckAccess())
        {
            Apply();
        }
        else
        {
            Dispatcher.UIThread.Post(Apply);
        }
    }

    private string BuildFailedPrerequisitesSummary(HostPrerequisiteReport report)
    {
        var lines = new List<string>();
        for (int i = 0; i < report.Items.Count; i++)
        {
            HostPrerequisiteItem item = report.Items[i];
            if (item.Severity == PrerequisiteSeverity.InstallBlocker && item.Status != PrerequisiteStatus.Passed)
            {
                lines.Add(Loc.FormatPrerequisiteDetail(item));
            }
        }

        return lines.Count > 0 ? string.Join(Environment.NewLine, lines) : Loc.Get("Error.InstallTitle");
    }

    private static void ApplyInitialTheme(string? initialTheme)
    {
        if (Application.Current is null)
        {
            return;
        }

        if (string.Equals(initialTheme, "dark", StringComparison.OrdinalIgnoreCase))
        {
            Application.Current.RequestedThemeVariant = ThemeVariant.Dark;
        }
        else if (string.Equals(initialTheme, "light", StringComparison.OrdinalIgnoreCase))
        {
            Application.Current.RequestedThemeVariant = ThemeVariant.Light;
        }
        else
        {
            Application.Current.RequestedThemeVariant = ThemeVariant.Default;
        }
    }
}
