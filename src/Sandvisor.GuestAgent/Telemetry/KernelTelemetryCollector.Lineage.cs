using System.Diagnostics;
using System.Runtime.InteropServices;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;

namespace Sandvisor.GuestAgent.Services;

public sealed partial class KernelTelemetryCollector
{
    private static readonly HashSet<string> s_coreProtectedOsProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "System",
        "Registry",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
    };

    private static bool IsCoreProtectedOsProcessName(string? imageName) =>
        !string.IsNullOrWhiteSpace(imageName)
        && s_coreProtectedOsProcessNames.Contains(imageName.Trim());

    private static readonly HashSet<string> s_noisySystemProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "System",
        "Registry",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
        "MpDefenderCoreService.exe",
        "SecurityHealthService.exe",
        "NisSrv.exe",
        "sppsvc.exe",
        "audiodg.exe",
        "spoolsv.exe",
        "dasHost.exe",
        "SgrmBroker.exe",
        "WerFault.exe",
        "explorer.exe",
        "tzsync.exe",
        "OOBEFodSetup.exe",
        "rgnupdt.exe",
        "backgroundTaskHost.exe",
        "BackgroundTransferHost.exe",
        "TSTheme.exe",
        "rdpclip.exe",
        "rdpinit.exe",
        "rdpshell.exe",
        "rdptray.exe",
        "LogonUI.exe",
        "UserOOBEBroker.exe",
        "RuntimeBroker.exe",
        "ShellExperienceHost.exe",
        "ShellHost.exe",
        "ShellAppRuntime.exe",
        "StartMenuExperienceHost.exe",
        "ApplicationFrameHost.exe",
        "OpenWith.exe",
        "SearchHost.exe",
        "SearchApp.exe",
        "SearchIndexer.exe",
        "SearchProtocolHost.exe",
        "SearchFilterHost.exe",
        "LockApp.exe",
        "TextInputHost.exe",
        "Widgets.exe",
        "WidgetService.exe",
        "MoUsoCoreWorker.exe",
        "UsoClient.exe",
        "CompatTelRunner.exe",
        "DeviceCensus.exe",
        "WMIADAP.exe",
        "svchost.exe",
        "conhost.exe",
        "dllhost.exe",
        "WmiPrvSE.exe",
        "ctfmon.exe",
        "sihost.exe",
        "taskhostw.exe",
        "dwm.exe",
        "fontdrvhost.exe",
        "consent.exe",
        "dxgiadaptercache.exe",
        "CrossDeviceResume.exe",
        "SoftLandingTask.exe",
        "MsMpEng.exe",
        "TiWorker.exe",
        "TrustedInstaller.exe",
        "WUDFHost.exe",
        "smartscreen.exe",
        "hev-socks5-tunnel.exe",
    };

    private static readonly HashSet<string> s_brokerHostProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "RuntimeBroker.exe",
        "BackgroundTransferHost.exe",
    };

    private static readonly HashSet<string> s_interactiveShellParents = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer.exe",
    };

    private static readonly string[] s_noisySystemPackagePrefixes =
    [
        "Microsoft.Windows.ShellExperienceHost_",
        "Microsoft.Windows.StartMenuExperienceHost_",
        "Microsoft.Windows.Search_",
        "Microsoft.Windows.CloudExperienceHost_",
        "Microsoft.Windows.ContentDeliveryManager_",
        "Microsoft.Windows.OOBENetworkCaptivePortal_",
        "Microsoft.Windows.OOBENetworkConnectionFlow_",
        "Microsoft.Windows.PeopleExperienceHost_",
        "Microsoft.Windows.SecHealthUI_",
        "Microsoft.Windows.AssignedAccessLockApp_",
        "Microsoft.Windows.CallingShellApp_",
        "Microsoft.Windows.CapturePicker_",
        "Microsoft.Windows.NarratorQuickStart_",
        "Microsoft.Windows.PinningConfirmationDialog_",
        "Microsoft.Windows.PrintQueueActionCenter_",
        "Microsoft.Windows.XGpuEjectDialog_",
        "Microsoft.LockApp_",
        "Microsoft.AccountsControl_",
        "Microsoft.AsyncTextService_",
        "Microsoft.BioEnrollment_",
        "Microsoft.CredDialogHost_",
        "Microsoft.ECApp_",
        "Microsoft.AAD.BrokerPlugin_",
        "Microsoft.Win32WebViewHost_",
        "Microsoft.WindowsAppRuntime.",
        "MicrosoftWindows.Client.",
        "Microsoft.UI.Xaml.",
        "Microsoft.VCLibs.",
        "Microsoft.NET.",
        "Microsoft.Services.Store.Engagement_",
        "Windows.CBSPreview_",
        "Windows.PrintDialog_",
        "InputApp_",
        "NcsiUwpApp_",
        "c5e2524a-ea46-4f67-841f-6a9465d9d515_",
        "E2A4F912-2574-4A75-9BB0-0D023378592B_",
        "F46D4000-FD22-4DB4-AC8E-4E1DDDE828FE_",
    ];

    private static readonly HashSet<string> s_autoWatchExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe",
        ".tmp",
        ".msi",
        ".com",
        ".bat",
        ".cmd",
        ".ps1",
        ".scr",
    };

    private static readonly TimeSpan s_pendingActivationWindow = TimeSpan.FromSeconds(15);

    public void SetTrackInteractiveShellChildren(bool enabled)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        Volatile.Write(ref _trackInteractiveShellChildren, enabled ? 1 : 0);
        if (enabled)
        {
            SeedLiveExplorerPids();
        }
    }

    public void AddWatchedLaunchPaths(IEnumerable<string>? paths) =>
        AddWatchedLaunchPathsCore(paths, resolveFileActivations: true);

    public void AddWatchedPersistentPaths(IEnumerable<string>? paths) =>
        AddWatchedLaunchPathsCore(paths, resolveFileActivations: false);

    private void AddWatchedLaunchPathsCore(IEnumerable<string>? paths, bool resolveFileActivations)
    {
        if (paths is null || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        List<(string NormalizedPath, bool IsDirectory, string? ResolvedHandlerExe)> prepared = [];
        foreach (string rawPath in paths)
        {
            if (string.IsNullOrWhiteSpace(rawPath))
            {
                continue;
            }

            string trimmed = rawPath.Trim().Trim('"');
            string normalized = NormalizeWatchPath(trimmed);
            if (string.IsNullOrEmpty(normalized))
            {
                continue;
            }

            bool isDirectory = IsDirectoryWatchPath(trimmed, normalized);
            string? resolvedHandlerExe = null;
            if (resolveFileActivations && !isDirectory)
            {
                string filePath = normalized.TrimEnd('\\');
                string extension = Path.GetExtension(filePath);
                if (!string.IsNullOrEmpty(extension) && !s_autoWatchExecutableExtensions.Contains(extension))
                {
                    resolvedHandlerExe = GuestSystemNative.TryResolveAssociatedExecutable(extension);
                }
            }

            prepared.Add((normalized, isDirectory, resolvedHandlerExe));
        }

        if (prepared.Count == 0)
        {
            return;
        }

        long nowTimestamp = Stopwatch.GetTimestamp();
        lock (_stateLock)
        {
            PruneExpiredPendingActivationsLocked();

            for (int i = 0; i < prepared.Count; i++)
            {
                (string normalized, bool isDirectory, string? resolvedHandlerExe) = prepared[i];
                if (isDirectory)
                {
                    if (_watchedDirectories.Count < MaxWatchedPaths)
                    {
                        string dirPrefix = normalized.EndsWith('\\')
                            ? normalized
                            : string.Concat(normalized, @"\");
                        _watchedDirectories.Add(dirPrefix);
                    }
                }
                else
                {
                    string filePath = normalized.TrimEnd('\\');
                    string fileName = Path.GetFileName(filePath);
                    if (string.Equals(fileName, "explorer.exe", StringComparison.OrdinalIgnoreCase)
                        || IsExcludedInfraProcessName(fileName))
                    {
                        continue;
                    }

                    if (_watchedExecutablePaths.Count < MaxWatchedPaths)
                    {
                        _watchedExecutablePaths.Add(filePath);
                    }

                    if (!resolveFileActivations)
                    {
                        continue;
                    }

                    string extension = Path.GetExtension(filePath);
                    if (!string.IsNullOrEmpty(extension) && !s_autoWatchExecutableExtensions.Contains(extension))
                    {
                        string? normalizedHandlerPath = !string.IsNullOrWhiteSpace(resolvedHandlerExe)
                            ? NormalizeWatchPath(resolvedHandlerExe)
                            : null;
                        string? handlerName = !string.IsNullOrWhiteSpace(normalizedHandlerPath)
                            ? Path.GetFileName(normalizedHandlerPath)
                            : null;
                        string? handlerPackageFullName = !string.IsNullOrWhiteSpace(normalizedHandlerPath)
                            ? TryExtractWindowsAppsPackageName(normalizedHandlerPath)
                            : null;
                        string? handlerPackageFamilyName = ExtractPackageFamilyName(handlerPackageFullName);

                        if (_pendingFileActivations.Count >= MaxPendingFileActivations)
                        {
                            _pendingFileActivations.RemoveAt(0);
                        }

                        _pendingFileActivations.Add(new PendingFileActivation(
                            WatchedFilePath: filePath,
                            HandlerExecutablePath: string.IsNullOrWhiteSpace(normalizedHandlerPath)
                                ? null
                                : normalizedHandlerPath,
                            HandlerExecutableName: string.IsNullOrWhiteSpace(handlerName)
                                ? null
                                : handlerName,
                            PackageFullName: handlerPackageFullName,
                            PackageFamilyName: handlerPackageFamilyName,
                            CreatedTimestamp: nowTimestamp));
                    }
                }
            }

            UpdateCommandLineWatchTargetFlagLocked();
        }
    }

    public void AddWatchedPersistenceTargets(
        IEnumerable<string>? serviceNames,
        IEnumerable<string>? scheduledTaskNames)
    {
        if ((serviceNames is null && scheduledTaskNames is null) || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        lock (_stateLock)
        {
            if (serviceNames is not null)
            {
                foreach (string rawService in serviceNames)
                {
                    if (_seededWatchedServiceNames.Count >= MaxSeededPersistenceTargets)
                    {
                        break;
                    }

                    if (string.IsNullOrWhiteSpace(rawService))
                    {
                        continue;
                    }

                    string trimmed = rawService.Trim();
                    if (trimmed.Length > 0)
                    {
                        _ = _seededWatchedServiceNames.Add(trimmed);
                    }
                }
            }

            if (scheduledTaskNames is not null)
            {
                foreach (string rawTask in scheduledTaskNames)
                {
                    if (_seededWatchedScheduledTaskNames.Count >= MaxSeededPersistenceTargets)
                    {
                        break;
                    }

                    if (string.IsNullOrWhiteSpace(rawTask))
                    {
                        continue;
                    }

                    string normalizedTask = NormalizeScheduledTaskName(rawTask);
                    if (!string.IsNullOrEmpty(normalizedTask)
                        && !normalizedTask.StartsWith(@"Microsoft\Windows\", StringComparison.OrdinalIgnoreCase))
                    {
                        _ = _seededWatchedScheduledTaskNames.Add(normalizedTask);
                    }
                }
            }
        }
    }

    public void RetroactivelyAdoptMatchingBootProcesses()
    {
        if (Volatile.Read(ref _disposed) != 0 || !IsTelemetryEnabled)
        {
            return;
        }

        bool trackInteractiveShell = Volatile.Read(ref _trackInteractiveShellChildren) != 0;
        List<EarlyBootServiceStart>? matchedServices = null;
        List<EarlyBootScheduledTaskStart>? matchedTasks = null;
        List<(int Pid, UntrackedProcessSnapshot Snapshot)>? matchedProcesses = null;

        lock (_stateLock)
        {
            if (_seededWatchedServiceNames.Count > 0 && _untrackedStartedServices.Count > 0)
            {
                for (int i = _untrackedStartedServices.Count - 1; i >= 0; i--)
                {
                    EarlyBootServiceStart entry = _untrackedStartedServices[i];
                    if (Stopwatch.GetElapsedTime(entry.Timestamp) > s_breakawayAttributionWindow)
                    {
                        _untrackedStartedServices.RemoveAt(i);
                        continue;
                    }

                    if (!_seededWatchedServiceNames.Contains(entry.ServiceName))
                    {
                        continue;
                    }

                    _untrackedStartedServices.RemoveAt(i);
                    if (entry.ProcessId > 4
                        && !IsExcludedProcessId(entry.ProcessId)
                        && !_trackedPids.Contains(entry.ProcessId))
                    {
                        matchedServices ??= [];
                        matchedServices.Add(entry);
                    }
                }
            }

            if (_seededWatchedScheduledTaskNames.Count > 0 && _untrackedStartedTasks.Count > 0)
            {
                for (int i = _untrackedStartedTasks.Count - 1; i >= 0; i--)
                {
                    EarlyBootScheduledTaskStart entry = _untrackedStartedTasks[i];
                    if (Stopwatch.GetElapsedTime(entry.Timestamp) > s_breakawayAttributionWindow)
                    {
                        _untrackedStartedTasks.RemoveAt(i);
                        continue;
                    }

                    if (!_seededWatchedScheduledTaskNames.Contains(entry.NormalizedTaskName))
                    {
                        continue;
                    }

                    _untrackedStartedTasks.RemoveAt(i);
                    if (entry.ProcessId > 4
                        && !IsExcludedProcessId(entry.ProcessId)
                        && !_trackedPids.Contains(entry.ProcessId))
                    {
                        matchedTasks ??= [];
                        matchedTasks.Add(entry);
                    }
                }
            }

            if (_knownUntrackedMetadata.Count > 0
                && (_watchedExecutablePaths.Count > 0
                    || _watchedDirectories.Count > 0
                    || _pendingFileActivations.Count > 0
                    || trackInteractiveShell))
            {
                foreach (KeyValuePair<int, UntrackedProcessSnapshot> pair in _knownUntrackedMetadata)
                {
                    int pid = pair.Key;
                    if (pid <= 4 || IsExcludedProcessId(pid) || _trackedPids.Contains(pid))
                    {
                        continue;
                    }

                    UntrackedProcessSnapshot snap = pair.Value;
                    _ = _packageByPid.TryGetValue(pid, out string? pkg);
                    bool matched = MatchesWatchedLaunchTargetLocked(
                        snap.ImagePath ?? string.Empty,
                        snap.ImageName,
                        snap.CommandLine,
                        pkg);

                    if (!matched
                        && trackInteractiveShell
                        && !IsNoisyOrInfraProcess(snap.ImageName)
                        && snap.ParentProcessId > 4
                        && _explorerPids.Contains(snap.ParentProcessId))
                    {
                        matched = true;
                    }

                    if (matched)
                    {
                        matchedProcesses ??= [];
                        matchedProcesses.Add((pid, snap));
                    }
                }
            }
        }

        if (matchedServices is not null)
        {
            for (int i = 0; i < matchedServices.Count; i++)
            {
                EarlyBootServiceStart svc = matchedServices[i];
                string exeFileName = !string.IsNullOrWhiteSpace(svc.ImageName)
                    ? Path.GetFileName(svc.ImageName.Trim().Trim('"'))
                    : (ResolveProcessName(svc.ProcessId) ?? string.Empty);

                if (IsExcludedInfraProcessName(exeFileName))
                {
                    continue;
                }

                DateTimeOffset? processStart = GuestSystemNative.TryGetProcessCreationTimeUtc(svc.ProcessId);
                if (processStart.HasValue && processStart.Value > svc.ObservedAtUtc.AddSeconds(1))
                {
                    // PID was reused by a newer unrelated process after the early-boot service started.
                    continue;
                }

                if (string.Equals(exeFileName, "svchost.exe", StringComparison.OrdinalIgnoreCase))
                {
                    if (processStart is null
                        || (svc.ObservedAtUtc - processStart.Value) > TimeSpan.FromSeconds(5))
                    {
                        continue;
                    }
                }

                PromotePidToTracked(
                    svc.ProcessId,
                    imagePath: string.IsNullOrWhiteSpace(svc.ImageName) ? null : svc.ImageName.Trim().Trim('"'),
                    commandLine: null,
                    isTrackedRoot: true,
                    creatorProcessId: 0,
                    creationMethod: "PersistenceService");
            }
        }

        if (matchedTasks is not null)
        {
            for (int i = 0; i < matchedTasks.Count; i++)
            {
                EarlyBootScheduledTaskStart task = matchedTasks[i];
                string taskExeName = !string.IsNullOrWhiteSpace(task.ActionPath)
                    ? Path.GetFileName(task.ActionPath.Trim().Trim('"'))
                    : (ResolveProcessName(task.ProcessId) ?? string.Empty);
                if (IsExcludedInfraProcessName(taskExeName))
                {
                    continue;
                }

                DateTimeOffset? processStart = GuestSystemNative.TryGetProcessCreationTimeUtc(task.ProcessId);
                if (processStart.HasValue && processStart.Value > task.ObservedAtUtc.AddSeconds(1))
                {
                    // PID was reused by a newer unrelated process after the early-boot task started.
                    continue;
                }

                PromotePidToTracked(
                    task.ProcessId,
                    imagePath: string.IsNullOrWhiteSpace(task.ActionPath) ? null : task.ActionPath.Trim().Trim('"'),
                    commandLine: null,
                    isTrackedRoot: true,
                    creatorProcessId: 0,
                    creationMethod: "PersistenceScheduledTask");
            }
        }

        if (matchedProcesses is not null)
        {
            for (int i = 0; i < matchedProcesses.Count; i++)
            {
                (int pid, UntrackedProcessSnapshot snap) = matchedProcesses[i];
                PromotePidToTracked(
                    pid,
                    imagePath: snap.ImagePath,
                    commandLine: snap.CommandLine,
                    isTrackedRoot: true,
                    creatorProcessId: snap.CreatorProcessId,
                    creationMethod: snap.CreationMethod);
            }
        }
    }

    public bool IsPidTracked(int processId) =>
        processId > 0 && _trackedPidSet.ContainsKey(processId);

    public void RegisterExplorerProcess(int processId)
    {
        if (processId <= 0 || IsExcludedProcessId(processId) || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        _processNameCache[processId] = "explorer.exe";
        lock (_stateLock)
        {
            if (_explorerPids.Count >= MaxExplorerPids)
            {
                _explorerPids.Clear();
            }

            _explorerPids.Add(processId);
        }
    }

    public void RegisterTrackedRootProcess(
        int pid,
        string? imagePath = null,
        string? commandLine = null,
        bool isHeadlessExec = false,
        bool suppressLateAttach = false)
    {
        PromotePidToTracked(
            pid,
            imagePath,
            commandLine,
            isTrackedRoot: true,
            creatorProcessId: 0,
            creationMethod: null,
            packageFullName: null,
            isHeadlessExec: isHeadlessExec,
            suppressLateAttach: suppressLateAttach);
    }

    internal void UnregisterUnstartedSuspendedRoot(int processId)
    {
        if (processId <= 4 || IsExcludedProcessId(processId) || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        lock (_stateLock)
        {
            if (_activeInstanceKeyByPid.TryGetValue(processId, out ulong activeKey))
            {
                RemovePidInstanceTrackingStateLocked(activeKey, processId);
            }
            else
            {
                RemoveSyntheticPidStateLocked(processId);
            }
        }
    }

    public void RegisterJobTrackedProcess(int pid, bool isHeadlessExec = false)
    {
        if (pid <= 4
            || IsExcludedProcessId(pid)
            || Volatile.Read(ref _disposed) != 0
            || !IsTelemetryEnabled
            || _trackedPidSet.ContainsKey(pid))
        {
            return;
        }

        string? fileName = ResolveProcessName(pid);
        if (IsExcludedInfraProcessName(fileName))
        {
            return;
        }

        if (string.Equals(fileName, "explorer.exe", StringComparison.OrdinalIgnoreCase))
        {
            lock (_stateLock)
            {
                if (!(_allKnownParents.TryGetValue(pid, out int parentPid)
                        && IsTrackedParentLocked(parentPid, parentStartKey: 0)))
                {
                    if (_explorerPids.Count >= MaxExplorerPids)
                    {
                        _explorerPids.Clear();
                    }

                    _explorerPids.Add(pid);
                    return;
                }
            }
        }

        PromotePidToTracked(
            pid,
            imagePath: null,
            commandLine: null,
            isTrackedRoot: false,
            creatorProcessId: 0,
            creationMethod: null,
            packageFullName: null,
            isHeadlessExec: isHeadlessExec);
    }

    // An exec job can finish before ETW delivers its start and I/O. Allow two
    // one-second trace flushes for a verified lifetime, without retaining an OS
    // handle or delaying the command response. Expire on poll, prune or reuse.
    private readonly record struct PendingExecExit(DateTimeOffset Created, DateTimeOffset Exited, int? ExitCode, long Since);

    private static readonly TimeSpan s_execDrainLimit = TimeSpan.FromSeconds(2);
    private const int MaxPendingExecExits = 2 * GuestCommandExecutor.MaxConcurrentActiveJobs;
    private readonly Dictionary<int, PendingExecExit> _pendingExecExits = [];
    // One entry per provisional job/launcher record, evicted with that record.
    // Only an OS creation FILETIME may corroborate a late kernel generation.
    private readonly Dictionary<int, long> _provisionalCreationTimes = [];

    internal bool TryDeferExecExit(int pid, int? exitCode, DateTimeOffset created, DateTimeOffset exited)
    {
        lock (_stateLock)
        {
            ExpireExecExitsLocked();
            if (!IsTelemetryEnabled || created == default || exited < created
                || _pendingExecExits.Count >= MaxPendingExecExits || !_headlessExecTrackedPids.Contains(pid)
                || !_activeInstanceKeyByPid.TryGetValue(pid, out ulong key)
                || !_processesByInstanceKey.TryGetValue(key, out TelemetryProcessRecord? process)
                || !process.IsTrackedRoot || process.StartedAtUtc < created || process.StartedAtUtc > exited)
            {
                return false;
            }

            return _pendingExecExits.TryAdd(pid, new(created, exited, exitCode, Stopwatch.GetTimestamp()));
        }
    }

    private void ExpireExecExitsLocked(bool all = false)
    {
        foreach ((int pid, PendingExecExit pending) in _pendingExecExits)
        {
            if (all || Stopwatch.GetElapsedTime(pending.Since) >= s_execDrainLimit)
            {
                FinishExecExitLocked(pid, pending);
            }
        }
    }

    private void FinishExecExitLocked(int pid, PendingExecExit pending)
    {
        _pendingExecExits.Remove(pid);
        RecordProcessStop(pid, pending.ExitCode, pending.Exited);
    }

    internal void MarkHeadlessExecProcessExited(int processId, int? exitCode)
    {
        if (processId <= 0 || IsExcludedProcessId(processId))
        {
            return;
        }

        if (IsTelemetryEnabled)
        {
            RecordProcessStop(processId, exitCode);
            return;
        }

        bool signaledZero = false;
        lock (_stateLock)
        {
            _ = _headlessExecTrackedPids.Remove(processId);
            _ = _recentlyExitedHeadlessExecPids.Remove(processId);
            _ = _aliveTrackedPids.Remove(processId);
            _ = _trackedPids.Remove(processId);
            RemoveTrackedPid(processId);
            _ = _activeInstanceKeyByPid.Remove(processId);
            _ = _activeStartKeyByPid.Remove(processId);
            if (_aliveTrackedPids.Count == 0 || CountNonExecAliveTrackedPidsLocked() == 0)
            {
                signaledZero = true;
            }
        }

        if (signaledZero)
        {
            SignalActiveTrackedZero();
        }
    }

    public void ReconcileJobTrackedProcesses(IReadOnlyList<int>? activeProcessIds)
    {
        if (activeProcessIds is null
            || activeProcessIds.Count == 0
            || Volatile.Read(ref _disposed) != 0
            || !IsTelemetryEnabled)
        {
            return;
        }

        for (int i = 0; i < activeProcessIds.Count; i++)
        {
            int pid = activeProcessIds[i];
            if (pid > 4 && !IsExcludedProcessId(pid) && !_trackedPidSet.ContainsKey(pid))
            {
                RegisterJobTrackedProcess(pid);
            }
        }
    }

    public void PromotePidToTracked(
        int processId,
        string? imagePath = null,
        string? commandLine = null,
        bool isTrackedRoot = false)
    {
        PromotePidToTracked(
            processId,
            imagePath,
            commandLine,
            isTrackedRoot,
            creatorProcessId: 0,
            creationMethod: null,
            packageFullName: null);
    }

    internal void PromotePidToTracked(
        int processId,
        string? imagePath,
        string? commandLine,
        bool isTrackedRoot,
        int creatorProcessId,
        string? creationMethod,
        string? packageFullName = null,
        bool isHeadlessExec = false,
        bool suppressLateAttach = false,
        (ulong StartKey, long CreationFileTime)? expectedTarget = null)
    {
        if (processId <= 0 || IsExcludedProcessId(processId) || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        // All enrichment must describe the same process, even across PID reuse.
        using SafeKernelHandle handle = GuestSystemNative.OpenProcess(
            GuestSystemNative.ProcessQueryLimitedInformation, inheritHandle: false, (uint)processId);
        long created = !handle.IsInvalid && GuestSystemNative.GetProcessTimes(handle, out var time, out _, out _, out _)
            ? time.ToInt64() : 0;
        if (expectedTarget is { } target && !handle.IsInvalid && (created <= 0 || created != target.CreationFileTime))
        {
            // ETW may still describe the previous occupant. Verify the kernel
            // creation time before reading any live image or command line.
            return;
        }
        string? rawLiveImagePath = handle.IsInvalid ? null : TryQueryLiveProcessImagePath(handle);
        string? normalizedLivePath = !string.IsNullOrWhiteSpace(rawLiveImagePath)
            ? NormalizeWatchPath(rawLiveImagePath)
            : null;
        if (string.IsNullOrWhiteSpace(normalizedLivePath))
        {
            normalizedLivePath = null;
        }

        string? callerNormalizedPath = !string.IsNullOrWhiteSpace(imagePath)
            ? NormalizeWatchPath(imagePath)
            : null;
        if (string.IsNullOrWhiteSpace(callerNormalizedPath))
        {
            callerNormalizedPath = null;
        }

        bool callerIsExecutable = IsDirectExecutableImagePath(callerNormalizedPath);
        bool isAliveNow = !handle.IsInvalid && GuestSystemNative.GetExitCodeProcess(handle, out uint code)
            && code == GuestSystemNative.StillActiveExitCode;
        string? liveCommandLine = string.IsNullOrWhiteSpace(commandLine) && isAliveNow
            ? GuestSystemNative.TryQueryProcessCommandLine(handle)
            : null;

        string? inspectCommandLine = null;
        string? inspectImageName = null;
        ulong inspectStartKey = 0ul;
        DateTimeOffset inspectTimestamp = DateTimeOffset.UtcNow;
        bool shouldNotifySelfPromoted = false;
        ulong notifySelfStartKey = 0ul;
        List<(int Pid, ulong StartKey)>? promotedAliveDescendants = null;

        lock (_stateLock)
        {
            if (isTrackedRoot && _pendingExecExits.TryGetValue(processId, out PendingExecExit pending))
            {
                FinishExecExitLocked(processId, pending);
            }
            bool wasAlreadyTracked = _trackedPids.Contains(processId);
            ulong syntheticKey = GetSyntheticInstanceKey(processId);
            bool hasActiveInstance = _activeInstanceKeyByPid.TryGetValue(processId, out ulong existingInstanceKey);
            if (expectedTarget is { } expected && (hasActiveInstance || !IsTelemetryEnabled
                || !_knownUntrackedMetadata.TryGetValue(processId, out UntrackedProcessSnapshot? observed)
                || observed.ProcessStartKey != expected.StartKey || observed.CreationFileTime != expected.CreationFileTime
                || observed.ExitedAtUtc is not null))
            {
                // The process may have exited or changed between the observation and enrichment.
                return;
            }

            // If this PID previously exited as a synthetic (non-StartKey) test/pre-ETW record and is
            // now alive again, purge the stale synthetic state so reused PIDs start completely clean.
            if (!hasActiveInstance && isAliveNow)
            {
                bool hadDeadSyntheticRecord =
                    _stoppedPids.Contains(processId)
                    || (_processesByInstanceKey.TryGetValue(syntheticKey, out TelemetryProcessRecord? priorSynthetic)
                        && !priorSynthetic.IsAlive)
                    || (_knownUntrackedMetadata.TryGetValue(processId, out UntrackedProcessSnapshot? deadSnapshot)
                        && deadSnapshot.ExitedAtUtc is not null
                        && deadSnapshot.ProcessStartKey == 0);

                if (hadDeadSyntheticRecord)
                {
                    RemoveSyntheticPidStateLocked(processId);
                }
            }

            _ = _knownUntrackedMetadata.Remove(processId, out UntrackedProcessSnapshot? priorSnapshot);

            TelemetryProcessRecord? existing = null;
            ulong targetKey = syntheticKey;
            if (hasActiveInstance && _processesByInstanceKey.TryGetValue(existingInstanceKey, out TelemetryProcessRecord? activeRec))
            {
                existing = activeRec;
                targetKey = existingInstanceKey;
            }
            else if (priorSnapshot?.ProcessStartKey > 0)
            {
                targetKey = priorSnapshot.ProcessStartKey;
            }

            int knownParentPid = existing?.ParentProcessId > 0
                ? existing.ParentProcessId
                : (priorSnapshot?.ParentProcessId
                    ?? (_allKnownParents.TryGetValue(processId, out int cachedParent) ? cachedParent : 0));

            ulong effectiveStartKey = existing?.ProcessStartKey is > 0
                ? existing.ProcessStartKey
                : (priorSnapshot?.ProcessStartKey ?? 0ul);
            ulong effectiveParentStartKey = existing?.ParentProcessStartKey is > 0
                ? existing.ParentProcessStartKey
                : (priorSnapshot?.ParentProcessStartKey ?? 0ul);

            int effectiveCreatorPid = existing?.CreatorProcessId is > 0
                ? existing.CreatorProcessId
                : (creatorProcessId > 0 ? creatorProcessId : (priorSnapshot?.CreatorProcessId ?? 0));
            string? effectiveCreationMethod = !string.IsNullOrWhiteSpace(existing?.CreationMethod)
                ? existing.CreationMethod
                : (!string.IsNullOrWhiteSpace(creationMethod)
                    ? creationMethod
                    : priorSnapshot?.CreationMethod);

            if (effectiveCreatorPid > 4 && effectiveCreatorPid != knownParentPid && !IsExcludedProcessId(effectiveCreatorPid))
            {
                RecordKnownParentLocked(processId, knownParentPid, effectiveCreatorPid);
            }

            string? priorEtwImagePath = !string.IsNullOrWhiteSpace(priorSnapshot?.ImagePath)
                ? priorSnapshot.ImagePath
                : existing?.ImagePath;
            string? priorEtwImageName = !string.IsNullOrWhiteSpace(priorSnapshot?.ImageName)
                && !priorSnapshot.ImageName.StartsWith("pid-", StringComparison.Ordinal)
                ? priorSnapshot.ImageName
                : (!string.IsNullOrWhiteSpace(existing?.ImageName)
                    && !existing.ImageName.StartsWith("pid-", StringComparison.Ordinal)
                    ? existing.ImageName
                    : null);

            // Always prefer live kernel image path first, then prior ETW metadata,
            // and only fall back to caller-supplied imagePath when both are absent and it is executable.
            string? effectiveImagePath;
            string effectiveImageName;
            if (normalizedLivePath is not null)
            {
                effectiveImagePath = normalizedLivePath;
                effectiveImageName = Path.GetFileName(normalizedLivePath);
            }
            else if (priorEtwImagePath is not null || priorEtwImageName is not null)
            {
                effectiveImagePath = priorEtwImagePath;
                effectiveImageName = priorEtwImageName ?? Path.GetFileName(priorEtwImagePath!);
            }
            else if (callerIsExecutable && callerNormalizedPath is not null)
            {
                effectiveImagePath = callerNormalizedPath;
                effectiveImageName = Path.GetFileName(callerNormalizedPath);
            }
            else
            {
                effectiveImagePath = null;
                effectiveImageName = _processNameCache.TryGetValue(processId, out string? cachedName)
                    && !string.IsNullOrWhiteSpace(cachedName)
                    && !cachedName.StartsWith("pid-", StringComparison.Ordinal)
                    ? cachedName
                    : $"pid-{processId}";
            }

            string? fallbackTargetCommandLine = !callerIsExecutable ? callerNormalizedPath : null;
            string? effectiveCommandLine = !string.IsNullOrWhiteSpace(commandLine)
                ? commandLine
                : (liveCommandLine ?? priorSnapshot?.CommandLine ?? existing?.CommandLine ?? fallbackTargetCommandLine);

            if (!string.IsNullOrWhiteSpace(effectiveImageName)
                && !effectiveImageName.StartsWith("pid-", StringComparison.Ordinal))
            {
                _processNameCache[processId] = effectiveImageName;
            }

            string? effectivePackage = !string.IsNullOrWhiteSpace(packageFullName)
                ? packageFullName
                : (_packageByPid.TryGetValue(processId, out string? mappedPkg)
                    ? mappedPkg
                    : (!string.IsNullOrWhiteSpace(effectiveImagePath)
                        ? TryExtractWindowsAppsPackageName(effectiveImagePath)
                        : null));
            if (!string.IsNullOrWhiteSpace(effectivePackage) && !IsNoisySystemPackage(effectivePackage))
            {
                IncrementTrackedPackageLocked(effectivePackage);
            }

            bool alive = priorSnapshot is not null
                ? (priorSnapshot.ExitedAtUtc is null && isAliveNow)
                : (existing is not null ? (existing.IsAlive && isAliveNow) : (isAliveNow || isTrackedRoot));

            DateTimeOffset now = DateTimeOffset.UtcNow;
            if (existing is not null)
            {
                _processesByInstanceKey[targetKey] = existing with
                {
                    ParentProcessId = knownParentPid,
                    ImageName = effectiveImageName,
                    ImagePath = effectiveImagePath ?? existing.ImagePath,
                    CommandLine = effectiveCommandLine ?? existing.CommandLine,
                    IsAlive = alive,
                    ExitedAtUtc = alive ? null : existing.ExitedAtUtc ?? now,
                    IsTrackedRoot = existing.IsTrackedRoot || isTrackedRoot,
                    ProcessStartKey = effectiveStartKey,
                    ParentProcessStartKey = effectiveParentStartKey,
                    CreatorProcessId = effectiveCreatorPid,
                    CreationMethod = effectiveCreationMethod,
                };
            }
            else
            {
                EvictOldestProcessIfNeededLocked(targetKey);
                DateTimeOffset startedAt = priorSnapshot?.StartedAtUtc ?? now;
                if (targetKey == syntheticKey)
                {
                    _provisionalCreationTimes.Remove(processId);
                    if (priorSnapshot is null && created is > 0 and <= MaxValidFileTimeTicks)
                    {
                        _provisionalCreationTimes[processId] = created;
                        startedAt = DateTimeOffset.FromFileTime(created).ToUniversalTime();
                    }
                }
                DateTimeOffset? exitedAt = alive ? null : priorSnapshot?.ExitedAtUtc ?? now;

                _processesByInstanceKey[targetKey] = new TelemetryProcessRecord(
                    ProcessId: processId,
                    ParentProcessId: knownParentPid,
                    ImageName: effectiveImageName,
                    ImagePath: effectiveImagePath,
                    CommandLine: effectiveCommandLine,
                    StartedAtUtc: startedAt,
                    ExitedAtUtc: exitedAt,
                    ExitCode: priorSnapshot?.ExitCode,
                    IsAlive: alive,
                    IsTrackedRoot: isTrackedRoot,
                    Source: TelemetrySource.LiveKernel,
                    ProcessStartKey: effectiveStartKey,
                    ParentProcessStartKey: effectiveParentStartKey,
                    CreatorProcessId: effectiveCreatorPid,
                    CreationMethod: effectiveCreationMethod);
            }

            _processesDirty = true;
            TrackPendingIconPathLocked(effectiveImagePath ?? existing?.ImagePath);

            if (alive)
            {
                bool effectiveHeadlessExec = isHeadlessExec
                    || (!isTrackedRoot && _headlessExecTrackedPids.Contains(processId))
                    || (knownParentPid > 4 && (_headlessExecTrackedPids.Contains(knownParentPid) || _recentlyExitedHeadlessExecPids.Contains(knownParentPid)))
                    || (effectiveCreatorPid > 4 && (_headlessExecTrackedPids.Contains(effectiveCreatorPid) || _recentlyExitedHeadlessExecPids.Contains(effectiveCreatorPid)));

                _trackedPids.Add(processId);
                AddTrackedPid(processId);
                _aliveTrackedPids.Add(processId);
                if (effectiveHeadlessExec)
                {
                    _headlessExecTrackedPids.Add(processId);
                }
                else
                {
                    _headlessExecTrackedPids.Remove(processId);
                }

                _activeInstanceKeyByPid[processId] = targetKey;
                _activeStartKeyByPid[processId] = effectiveStartKey;
                _ = _recentlyExitedTrackedPids.Remove(processId);
                _ = _recentlyExitedHeadlessExecPids.Remove(processId);
                if (!suppressLateAttach && !wasAlreadyTracked && !IsNoisyOrInfraProcess(effectiveImageName))
                {
                    shouldNotifySelfPromoted = true;
                    notifySelfStartKey = effectiveStartKey;
                }
            }
            else
            {
                bool effectiveHeadlessExec = isHeadlessExec
                    || (!isTrackedRoot && (_headlessExecTrackedPids.Contains(processId) || _recentlyExitedHeadlessExecPids.Contains(processId)))
                    || (knownParentPid > 4 && (_headlessExecTrackedPids.Contains(knownParentPid) || _recentlyExitedHeadlessExecPids.Contains(knownParentPid)))
                    || (effectiveCreatorPid > 4 && (_headlessExecTrackedPids.Contains(effectiveCreatorPid) || _recentlyExitedHeadlessExecPids.Contains(effectiveCreatorPid)));

                _aliveTrackedPids.Remove(processId);
                _headlessExecTrackedPids.Remove(processId);
                _trackedPids.Remove(processId);
                RemoveTrackedPid(processId);
                _activeInstanceKeyByPid.Remove(processId);
                _activeStartKeyByPid.Remove(processId);
                RecordRecentlyExitedTrackedParentLocked(processId, effectiveStartKey);
                if (effectiveHeadlessExec)
                {
                    _recentlyExitedHeadlessExecPids.Add(processId);
                }

                MarkStoppedPidLocked(processId);
            }

            if (!string.IsNullOrWhiteSpace(effectiveCommandLine))
            {
                inspectCommandLine = effectiveCommandLine;
                inspectImageName = effectiveImageName;
                inspectStartKey = effectiveStartKey;
                inspectTimestamp = now;
            }

            // Retroactively adopt any children (including already-exited fast children) that ETW delivered first.
            AdoptRetroactiveDescendantsLocked(processId, ref promotedAliveDescendants);
        }

        if (shouldNotifySelfPromoted)
        {
            NotifyTrackedProcessPromoted(processId, notifySelfStartKey);
        }

        if (promotedAliveDescendants is not null)
        {
            for (int i = 0; i < promotedAliveDescendants.Count; i++)
            {
                NotifyTrackedProcessPromoted(promotedAliveDescendants[i].Pid, promotedAliveDescendants[i].StartKey);
            }
        }

        if (!string.IsNullOrWhiteSpace(inspectCommandLine))
        {
            InspectTierACommandLine(
                processId,
                inspectStartKey,
                inspectImageName,
                inspectCommandLine,
                inspectTimestamp);
        }
    }

    internal bool IsNoisyOrInfraProcess(string? imageName) =>
        IsNoisySystemProcess(imageName) || IsExcludedInfraProcessName(imageName);

    internal static bool IsNoisySystemProcess(string? imageName)
    {
        if (string.IsNullOrWhiteSpace(imageName))
        {
            return false;
        }

        string trimmed = imageName.Trim();
        if (s_noisySystemProcesses.Contains(trimmed))
        {
            return true;
        }

        string? currentExe = Environment.ProcessPath;
        if (!string.IsNullOrWhiteSpace(currentExe))
        {
            string currentFileName = Path.GetFileName(currentExe);
            if (!string.IsNullOrWhiteSpace(currentFileName)
                && string.Equals(trimmed, currentFileName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    internal static bool IsNoisySystemPackage(string? packageFullName)
    {
        if (string.IsNullOrWhiteSpace(packageFullName))
        {
            return false;
        }

        string trimmed = packageFullName.Trim();
        for (int i = 0; i < s_noisySystemPackagePrefixes.Length; i++)
        {
            if (trimmed.StartsWith(s_noisySystemPackagePrefixes[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    internal static bool IsDirectExecutableImagePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        string extension = Path.GetExtension(path.Trim().Trim('"'));
        return extension.Equals(".exe", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".com", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".scr", StringComparison.OrdinalIgnoreCase);
    }

    internal void RecordProcessStart(
        int processId,
        int parentProcessId,
        string? rawImagePath,
        string? commandLine = null,
        DateTimeOffset? startedAtUtc = null,
        string? packageFullName = null,
        int sessionId = -1,
        ulong processStartKey = 0,
        ulong parentProcessStartKey = 0,
        int creatorProcessId = 0,
        string? creationMethod = null)
    {
        _ = sessionId; // Unused after removing blanket Session > 0 packaged-app heuristics.
        bool tracked = RecordProcessStartCore(
            processId,
            parentProcessId,
            rawImagePath,
            commandLine,
            startedAtUtc,
            packageFullName,
            processStartKey,
            parentProcessStartKey,
            creatorProcessId,
            creationMethod,
            out _,
            out string? effectiveCommandLine);

        if (tracked && !string.IsNullOrWhiteSpace(effectiveCommandLine))
        {
            string? imageName = !string.IsNullOrWhiteSpace(rawImagePath)
                ? Path.GetFileName(rawImagePath.Trim())
                : null;
            InspectTierACommandLine(
                processId,
                processStartKey,
                imageName,
                effectiveCommandLine,
                startedAtUtc ?? DateTimeOffset.UtcNow);
        }
    }

    internal void RecordProcessStop(
        int processId,
        int? exitCode,
        DateTimeOffset? exitedAtUtc = null,
        ulong processStartKey = 0,
        long? creationFileTime = null)
    {
        if (processId <= 0 || IsExcludedProcessId(processId) || !IsTelemetryEnabled)
        {
            return;
        }

        DateTimeOffset timestamp = exitedAtUtc ?? DateTimeOffset.UtcNow;
        bool signaledZero = false;

        lock (_stateLock)
        {
            if (_pendingExecExits.TryGetValue(processId, out PendingExecExit pending) && timestamp < pending.Created)
            {
                return;
            }

            ulong syntheticKey = GetSyntheticInstanceKey(processId);
            bool hasActive = _activeInstanceKeyByPid.TryGetValue(processId, out ulong activeInstanceKey);
            ulong activeStartKey = _activeStartKeyByPid.TryGetValue(processId, out ulong k) ? k : 0ul;

            if (processStartKey != 0 && creationFileTime.HasValue
                && hasActive && activeInstanceKey == syntheticKey
                && !_provisionalCreationTimes.ContainsKey(processId))
            {
                // No independent lifetime anchor. PID alone cannot verify this stop.
                return;
            }

            if (processStartKey != 0 && creationFileTime.HasValue
                && (!hasActive || activeInstanceKey == syntheticKey)
                && _provisionalCreationTimes.TryGetValue(processId, out long created))
            {
                if (created != creationFileTime || timestamp < DateTimeOffset.FromFileTime(created))
                {
                    if (hasActive)
                    {
                        return;
                    }
                }
                else if (!_processesByInstanceKey.ContainsKey(processStartKey)
                    && _processesByInstanceKey.Remove(syntheticKey, out var provisional))
                {
                    // ProcessStart may have been lost. A matching stop confirms the
                    // process identity, but carries no parent relationship.
                    _processesByInstanceKey.Add(processStartKey, provisional);
                    _provisionalCreationTimes.Remove(processId);
                    if (hasActive)
                    {
                        activeInstanceKey = activeStartKey = processStartKey;
                    }
                    else
                    {
                        BindExitedStartKeyLocked(processId, processStartKey);
                    }
                }
            }

            ulong targetInstanceKey;
            bool isCurrentActiveInstance;
            if (processStartKey != 0)
            {
                if (hasActive && (activeStartKey == processStartKey || activeInstanceKey >= SyntheticInstanceKeyBase))
                {
                    targetInstanceKey = activeInstanceKey;
                    isCurrentActiveInstance = true;
                }
                else
                {
                    targetInstanceKey = processStartKey;
                    isCurrentActiveInstance = false;
                }
            }
            else
            {
                targetInstanceKey = hasActive ? activeInstanceKey : syntheticKey;
                isCurrentActiveInstance = hasActive || activeStartKey == 0;
            }

            if (isCurrentActiveInstance)
            {
                _pendingExecExits.Remove(processId);
                _ = _processNameCache.TryRemove(processId, out _);
                _ = _aliveTrackedPids.Remove(processId);
                bool wasHeadlessExec = _headlessExecTrackedPids.Remove(processId);
                bool wasTracked = _trackedPids.Remove(processId);
                RemoveTrackedPid(processId);
                _ = _explorerPids.Remove(processId);
                _ = _activeInstanceKeyByPid.Remove(processId);
                _ = _activeStartKeyByPid.Remove(processId);

                if (wasTracked)
                {
                    ulong recordedStartKey = processStartKey != 0 ? processStartKey : activeStartKey;
                    RecordRecentlyExitedTrackedParentLocked(processId, recordedStartKey);
                    if (wasHeadlessExec)
                    {
                        _recentlyExitedHeadlessExecPids.Add(processId);
                    }
                }

                if (_aliveTrackedPids.Count == 0 || CountNonExecAliveTrackedPidsLocked() == 0)
                {
                    signaledZero = true;
                }
            }

            if (isCurrentActiveInstance || !hasActive)
            {
                _ = _packageByPid.Remove(processId);
                _ = _pendingBreakawayHints.Remove(processId);
            }

            if (_processesByInstanceKey.TryGetValue(targetInstanceKey, out TelemetryProcessRecord? existing))
            {
                MarkStoppedPidLocked(processId);
                _processesByInstanceKey[targetInstanceKey] = existing with
                {
                    IsAlive = false,
                    ExitCode = exitCode ?? existing.ExitCode,
                    ExitedAtUtc = timestamp,
                    ProcessStartKey = processStartKey != 0 ? processStartKey : existing.ProcessStartKey,
                };
                _processesDirty = true;
            }
            else if (_knownUntrackedMetadata.TryGetValue(processId, out UntrackedProcessSnapshot? snapshot)
                && (processStartKey == 0 || snapshot.ProcessStartKey == 0 || snapshot.ProcessStartKey == processStartKey))
            {
                MarkStoppedPidLocked(processId);
                _knownUntrackedMetadata[processId] = snapshot with
                {
                    ExitedAtUtc = timestamp,
                    ExitCode = exitCode ?? snapshot.ExitCode,
                };
            }
        }

        if (signaledZero)
        {
            SignalActiveTrackedZero();
        }
    }

    private static (string? ImagePath, string? CommandLine) QueryEtwStartDetails(
        int processId, long creationFileTime, string? image, bool queryCommandLine)
    {
        // A delayed start may refer to a prior occupant of this PID. Bind both
        // queries to one process handle corroborated by the event's CreateTime.
        if (creationFileTime <= 0)
        {
            return default;
        }

        using SafeKernelHandle handle = GuestSystemNative.OpenProcess(
            GuestSystemNative.ProcessQueryLimitedInformation,
            inheritHandle: false,
            (uint)processId);
        if (handle.IsInvalid
            || !GuestSystemNative.GetProcessTimes(handle, out var created, out _, out _, out _)
            || created.ToInt64() != creationFileTime)
        {
            return default;
        }

        // A leaf alone is insufficient for a file-to-process path comparison.
        // Preserve any path supplied by ETW, including an ambiguous relative one.
        string? recoveredPath = null;
        if (image.AsSpan().IndexOfAny('\\', '/', ':') < 0
            && TryQueryLiveProcessImagePath(handle) is { } live
            && Path.IsPathFullyQualified(live)
            && (string.IsNullOrEmpty(image) || string.Equals(Path.GetFileName(live), image, StringComparison.OrdinalIgnoreCase)))
        {
            recoveredPath = live;
        }

        return (recoveredPath, queryCommandLine ? GuestSystemNative.TryQueryProcessCommandLine(handle) : null);
    }

    private void RecordEtwProcessStart(
        int processId,
        int parentProcessId,
        string? rawImagePath,
        string? packageFullName,
        int sessionId,
        ulong processStartKey,
        ulong parentProcessStartKey,
        int creatorProcessId,
        long creationFileTime,
        long rawTimestamp)
    {
        _ = sessionId;
        if (processId <= 0 || IsExcludedProcessId(processId) || !IsTelemetryEnabled)
        {
            return;
        }

        string rawFileName = !string.IsNullOrWhiteSpace(rawImagePath)
            ? Path.GetFileName(rawImagePath.Trim())
            : string.Empty;
        DateTimeOffset startedAt = ConvertFileTimeTimestamp(rawTimestamp);

        // Prefer the zero-syscall kernel CommandLine joined from SysProc (Process_V4_TypeGroup1).
        string? commandLine = TryConsumeJoinedSysProcCommandLine(processId, startedAt);

        // SysProc supplies the command line, but file-to-launch joins still need a qualified image.
        // Query a leaf only for a tracked lineage, never general system-wide process starts.
        bool queryCommand = commandLine is null && !IsSysProcSessionActive;
        bool leafOnly = !string.IsNullOrWhiteSpace(rawImagePath) && rawImagePath.AsSpan().IndexOfAny('\\', '/', ':') < 0;
        bool queried = false;
        if (queryCommand || leafOnly)
        {
            bool isNoisyProcess = !string.IsNullOrEmpty(rawFileName) && IsNoisyOrInfraProcess(rawFileName);
            bool parentOrCreatorTracked =
                _trackedPidSet.ContainsKey(processId)
                || (parentProcessId > 4 && _trackedPidSet.ContainsKey(parentProcessId))
                || (creatorProcessId > 4 && !IsExcludedProcessId(creatorProcessId) && _trackedPidSet.ContainsKey(creatorProcessId));

            if (parentOrCreatorTracked
                || (queryCommand && !isNoisyProcess && Volatile.Read(ref _hasCommandLineWatchTargets) != 0))
            {
                var details = QueryEtwStartDetails(processId, creationFileTime, rawImagePath, queryCommand);
                queried = true;
                rawImagePath = details.ImagePath ?? rawImagePath;
                commandLine ??= details.CommandLine;
            }
        }

        bool tracked = RecordProcessStartCore(
            processId,
            parentProcessId,
            rawImagePath,
            commandLine,
            startedAt,
            packageFullName,
            processStartKey,
            parentProcessStartKey,
            creatorProcessId,
            creationMethod: null,
            out ulong trackedInstanceKey,
            out string? effectiveCommandLine,
            creationFileTime);

        // A watch target or recently exited parent can admit a start after the fast check.
        // Never open the same process twice or overwrite a SysProc command line.
        bool needCommand = queryCommand && string.IsNullOrWhiteSpace(effectiveCommandLine);
        if (tracked && !queried && (leafOnly || needCommand))
        {
            var details = QueryEtwStartDetails(processId, creationFileTime, rawImagePath, needCommand);
            if (details.ImagePath is not null || !string.IsNullOrWhiteSpace(details.CommandLine))
            {
                lock (_stateLock)
                {
                    if (!_processesByInstanceKey.TryGetValue(trackedInstanceKey, out TelemetryProcessRecord? rec)
                        || rec.ProcessId != processId || rec.ProcessStartKey != processStartKey)
                    {
                        return;
                    }

                    string name = Path.GetFileName(details.ImagePath) ?? rec.ImageName;
                    string? resolvedCommand = rec.CommandLine;
                    if (string.IsNullOrWhiteSpace(resolvedCommand) && !string.IsNullOrWhiteSpace(details.CommandLine))
                    {
                        resolvedCommand = details.CommandLine;
                        effectiveCommandLine = resolvedCommand;
                        TryRecordSchtasksCommandLineLocked(processId, name, resolvedCommand);
                    }

                    _processesByInstanceKey[trackedInstanceKey] = rec with
                    {
                        ImagePath = details.ImagePath ?? rec.ImagePath,
                        ImageName = name,
                        CommandLine = resolvedCommand,
                    };
                    _processesDirty = true;
                    TrackPendingIconPathLocked(details.ImagePath);
                }
            }
        }

        if (tracked && !string.IsNullOrWhiteSpace(effectiveCommandLine))
        {
            InspectTierACommandLine(
                processId,
                processStartKey,
                rawFileName,
                effectiveCommandLine,
                startedAt);
        }
        else if (string.IsNullOrWhiteSpace(effectiveCommandLine) && IsSysProcSessionActive)
        {
            // Register for the 2-second bidirectional join when SysProc delivers CommandLine next.
            RegisterPendingProcessCommandLineJoin(
                processId,
                trackedInstanceKey,
                processStartKey,
                rawFileName,
                tracked,
                startedAt);
        }
    }

    private bool RecordProcessStartCore(
        int processId,
        int parentProcessId,
        string? rawImagePath,
        string? commandLine,
        DateTimeOffset? startedAtUtc,
        string? packageFullName,
        ulong processStartKey,
        ulong parentProcessStartKey,
        int creatorProcessId,
        string? creationMethod,
        out ulong trackedInstanceKey,
        out string? effectiveCommandLine,
        long? creationFileTime = null)
    {
        trackedInstanceKey = 0ul;
        effectiveCommandLine = commandLine;
        if (processId <= 0 || IsExcludedProcessId(processId) || !IsTelemetryEnabled)
        {
            return false;
        }

        string normalizedPath = !string.IsNullOrWhiteSpace(rawImagePath)
            ? NormalizeWatchPath(rawImagePath)
            : string.Empty;

        string imageName = !string.IsNullOrWhiteSpace(normalizedPath)
            ? Path.GetFileName(normalizedPath)
            : $"pid-{processId}";

        bool isNoisyImage = IsNoisyOrInfraProcess(imageName);
        bool trackInteractiveShell = Volatile.Read(ref _trackInteractiveShellChildren) != 0;

        string? resolvedParentName = null;
        if (trackInteractiveShell
            && !isNoisyImage
            && parentProcessId > 4
            && !_trackedPidSet.ContainsKey(parentProcessId))
        {
            resolvedParentName = ResolveProcessName(parentProcessId);
        }

        DateTimeOffset timestamp = startedAtUtc ?? DateTimeOffset.UtcNow;
        long startStamp = Stopwatch.GetTimestamp();
        bool shouldNotifyPromoted = false;
        List<(int Pid, ulong StartKey)>? promotedAliveDescendants = null;

        lock (_stateLock)
        {
            // A duplicate or reordered kernel start cannot reopen an exited lifetime.
            if (processStartKey != 0 && _processesByInstanceKey.TryGetValue(processStartKey, out var known)
                && (!known.IsAlive || known.ProcessId != processId))
            {
                return false;
            }

            if (_pendingExecExits.TryGetValue(processId, out PendingExecExit pending))
            {
                if (timestamp < pending.Created)
                {
                    return false;
                }
                if (timestamp > pending.Exited || Stopwatch.GetElapsedTime(pending.Since) >= s_execDrainLimit)
                {
                    FinishExecExitLocked(processId, pending);
                }
            }

            if (creationFileTime.HasValue && processStartKey != 0
                && _provisionalCreationTimes.TryGetValue(processId, out long created))
            {
                if (creationFileTime < created)
                {
                    // A delayed start for a prior generation cannot claim a new job member.
                    return false;
                }
                if (creationFileTime > created)
                {
                    // The PID has since been reused. Keep the old observation separate.
                    if (_activeInstanceKeyByPid.ContainsKey(processId))
                    {
                        RecordProcessStop(processId, exitCode: null, timestamp);
                    }
                    _provisionalCreationTimes.Remove(processId);
                }
                else if (!_activeInstanceKeyByPid.ContainsKey(processId)
                    && _processesByInstanceKey.TryGetValue(GetSyntheticInstanceKey(processId), out var provisional)
                    && provisional is { ProcessStartKey: 0, IsAlive: false })
                {
                    // Polling may have observed exit first. Enrich only the historical
                    // record. Never make this PID eligible for new events again.
                    if (timestamp > provisional.ExitedAtUtc)
                    {
                        return false;
                    }
                    _processesByInstanceKey.Remove(GetSyntheticInstanceKey(processId));
                    _provisionalCreationTimes.Remove(processId);
                    _processesByInstanceKey.Add(processStartKey, provisional with
                    {
                        ProcessStartKey = processStartKey,
                        ParentProcessId = parentProcessId,
                        ParentProcessStartKey = parentProcessStartKey,
                        CreatorProcessId = creatorProcessId > 0 ? creatorProcessId : provisional.CreatorProcessId,
                        ImageName = string.IsNullOrEmpty(normalizedPath) ? provisional.ImageName : imageName,
                        ImagePath = provisional.ImagePath ?? (string.IsNullOrEmpty(normalizedPath) ? null : normalizedPath),
                        CommandLine = commandLine ?? provisional.CommandLine,
                    });
                    BindExitedStartKeyLocked(processId, processStartKey);
                    _processesDirty = true;
                    return false;
                }
            }

            if (string.IsNullOrWhiteSpace(packageFullName)
                && _packageByPid.TryGetValue(processId, out string? mappedPackage))
            {
                packageFullName = mappedPackage;
            }
            else if (string.IsNullOrWhiteSpace(packageFullName) && !string.IsNullOrEmpty(normalizedPath))
            {
                packageFullName = TryExtractWindowsAppsPackageName(normalizedPath);
            }

            if (_processNameCache.Count >= MaxKnownParents * 2)
            {
                _processNameCache.Clear();
            }

            _processNameCache[processId] = imageName;
            _processStartTimestamps[processId] = startStamp;
            if (_processStartTimestamps.Count > MaxKnownParents)
            {
                _processStartTimestamps.Clear();
                _processStartTimestamps[processId] = startStamp;
            }

            ulong syntheticKey = GetSyntheticInstanceKey(processId);
            ulong instanceKey = processStartKey != 0 ? processStartKey : syntheticKey;

            // Handle PID reuse cleanly without ever wiping an un-drained dead record that has a distinct StartKey.
            if (_activeInstanceKeyByPid.TryGetValue(processId, out ulong previousActiveKey))
            {
                if (processStartKey != 0 && previousActiveKey >= SyntheticInstanceKeyBase)
                {
                    // Migrate early pre-ETW promoted record (created with synthetic key) to real StartKey.
                    _provisionalCreationTimes.Remove(processId);
                    if (_processesByInstanceKey.Remove(previousActiveKey, out TelemetryProcessRecord? earlyRec))
                    {
                        _processesByInstanceKey[instanceKey] = earlyRec with
                        {
                            ProcessStartKey = processStartKey,
                            StartedAtUtc = timestamp,
                        };
                        _processesDirty = true;
                    }

                    _activeInstanceKeyByPid[processId] = instanceKey;
                    _activeStartKeyByPid[processId] = processStartKey;
                }
                else if (processStartKey != 0
                    && _activeStartKeyByPid.TryGetValue(processId, out ulong prevStartKey)
                    && prevStartKey != 0
                    && prevStartKey != processStartKey)
                {
                    // Kernel reused PID before ETW delivered ProcessStop for the prior incarnation.
                    if (_processesByInstanceKey.TryGetValue(previousActiveKey, out TelemetryProcessRecord? staleAlive))
                    {
                        _processesByInstanceKey[previousActiveKey] = staleAlive with
                        {
                            IsAlive = false,
                            ExitedAtUtc = staleAlive.ExitedAtUtc ?? timestamp,
                        };
                        _processesDirty = true;
                    }

                    if (_trackedPids.Remove(processId))
                    {
                        RecordRecentlyExitedTrackedParentLocked(processId, prevStartKey);
                    }

                    _ = _aliveTrackedPids.Remove(processId);
                    _ = _headlessExecTrackedPids.Remove(processId);
                    RemoveTrackedPid(processId);
                    _ = _activeInstanceKeyByPid.Remove(processId);
                    _ = _activeStartKeyByPid.Remove(processId);
                }
            }
            else
            {
                // If processId exited earlier and is now reused:
                // - Always drop stale PID-keyed recentlyExited and child-link state when PID is reused
                //   so unrelated new incarnations don't borrow the old PID's parent status or children.
                bool hadExitedParent = _recentlyExitedTrackedPids.Remove(processId);
                _ = _recentlyExitedHeadlessExecPids.Remove(processId);
                bool wasStopped = _stoppedPids.Remove(processId);
                bool hadUntrackedExit = _knownUntrackedMetadata.Remove(processId, out UntrackedProcessSnapshot? priorSnapshot)
                    && priorSnapshot.ExitedAtUtc is not null;

                if (hadExitedParent || wasStopped || hadUntrackedExit)
                {
                    RemoveParentLinkIndexEntryLocked(processId);
                    RemoveChildrenForParentLocked(processId, removeOnlyExitedChildren: false);
                }

                if (processStartKey == 0)
                {
                    // Synthetic test reuse (no StartKey): purge prior dead synthetic entry cleanly.
                    if (_processesByInstanceKey.TryGetValue(syntheticKey, out TelemetryProcessRecord? priorSynth)
                        && !priorSynth.IsAlive)
                    {
                        RemoveSyntheticPidStateLocked(processId);
                    }
                }
            }

            if (parentProcessId > 0)
            {
                RecordKnownParentLocked(processId, parentProcessId, creatorProcessId);
            }

            if (string.Equals(imageName, "explorer.exe", StringComparison.OrdinalIgnoreCase))
            {
                if (_explorerPids.Count >= MaxExplorerPids)
                {
                    _explorerPids.Clear();
                }

                _explorerPids.Add(processId);
            }

            bool isTracked = false;
            bool isTrackedRoot = false;
            int effectiveCreatorPid = creatorProcessId;
            string? effectiveCreationMethod = creationMethod;

            // Check any breakaway hint registered right before ProcessStart arrived.
            if (_pendingBreakawayHints.Remove(processId, out BreakawayHint hint)
                && Stopwatch.GetElapsedTime(hint.Timestamp) <= s_breakawayAttributionWindow)
            {
                isTracked = true;
                isTrackedRoot = false;
                if (effectiveCreatorPid <= 0)
                {
                    effectiveCreatorPid = hint.CreatorProcessId;
                }

                effectiveCreationMethod ??= hint.CreationMethod;
                if (string.IsNullOrWhiteSpace(commandLine) && !string.IsNullOrWhiteSpace(hint.CommandLine))
                {
                    commandLine = hint.CommandLine;
                    effectiveCommandLine = commandLine;
                }
            }

            // 1. Existing active/migrated tracked root, direct descendant of a tracked (or 10s recently exited) parent,
            //    or spawned by a tracked non-Sandvisor creator with a spoofed PPID.
            if (_trackedPids.Contains(processId))
            {
                isTracked = true;
                isTrackedRoot = _processesByInstanceKey.TryGetValue(instanceKey, out TelemetryProcessRecord? existingTracked)
                    && existingTracked.IsTrackedRoot;
            }
            else if (parentProcessId > 4 && IsTrackedParentLocked(parentProcessId, parentProcessStartKey))
            {
                isTracked = true;
                isTrackedRoot = false;
            }
            else if (effectiveCreatorPid > 4
                && !IsExcludedProcessId(effectiveCreatorPid)
                && effectiveCreatorPid != parentProcessId
                && IsTrackedParentLocked(effectiveCreatorPid, parentStartKey: 0))
            {
                isTracked = true;
                isTrackedRoot = false;
                if (string.IsNullOrWhiteSpace(effectiveCreationMethod) && !IsGuestAgentPid(effectiveCreatorPid))
                {
                    effectiveCreationMethod = "PpidSpoofed";
                }
            }

            // Also annotate PPID spoofing even when parentProcessId happened to be tracked if creator != parent.
            if (isTracked
                && effectiveCreatorPid > 4
                && !IsExcludedProcessId(effectiveCreatorPid)
                && effectiveCreatorPid != parentProcessId
                && IsTrackedParentLocked(effectiveCreatorPid, parentStartKey: 0)
                && string.IsNullOrWhiteSpace(effectiveCreationMethod)
                && !IsGuestAgentPid(effectiveCreatorPid))
            {
                effectiveCreationMethod = "PpidSpoofed";
            }

            // 2. Watched launch path / drop folder / command-line / resolved file-activation match.
            if (!isTracked && MatchesWatchedLaunchTargetLocked(normalizedPath, imageName, commandLine, packageFullName))
            {
                isTracked = true;
                isTrackedRoot = true;
            }

            // 3. Strict interactive Explorer child launch (when enabled) — never SearchHost/StartMenu or blanket Session > 0.
            if (!isTracked && trackInteractiveShell && !isNoisyImage)
            {
                bool isExplorerChild = parentProcessId > 4
                    && (_explorerPids.Contains(parentProcessId)
                        || (!string.IsNullOrWhiteSpace(resolvedParentName)
                            && s_interactiveShellParents.Contains(resolvedParentName)));

                if (isExplorerChild)
                {
                    isTracked = true;
                    isTrackedRoot = true;
                }
            }

            // 4. Strict PackageFullName broker / pending activation correlation (no Session > 0 wildcard!).
            if (!isTracked && !string.IsNullOrWhiteSpace(packageFullName) && !IsNoisySystemPackage(packageFullName))
            {
                if (MatchesTrackedPackageOrExplicitPendingActivationLocked(imageName, packageFullName))
                {
                    isTracked = true;
                    isTrackedRoot = !_trackedPackageRefCounts.ContainsKey(packageFullName);
                }
            }

            if (!isTracked)
            {
                TrimUntrackedMetadataIfNeededLocked();
                _knownUntrackedMetadata[processId] = new UntrackedProcessSnapshot(
                    ParentProcessId: parentProcessId,
                    ImageName: imageName,
                    ImagePath: string.IsNullOrEmpty(normalizedPath) ? null : normalizedPath,
                    CommandLine: commandLine,
                    StartedAtUtc: timestamp,
                    CreationFileTime: creationFileTime.GetValueOrDefault(),
                    ExitedAtUtc: null,
                    ExitCode: null,
                    ProcessStartKey: processStartKey,
                    ParentProcessStartKey: parentProcessStartKey,
                    CreatorProcessId: effectiveCreatorPid,
                    CreationMethod: effectiveCreationMethod);
                return false;
            }

            bool wasAlreadyTracked = _trackedPids.Contains(processId);
            _trackedPids.Add(processId);
            AddTrackedPid(processId);
            _aliveTrackedPids.Add(processId);
            if (!wasAlreadyTracked && !isNoisyImage)
            {
                shouldNotifyPromoted = true;
            }
            if ((parentProcessId > 4 && (_headlessExecTrackedPids.Contains(parentProcessId) || _recentlyExitedHeadlessExecPids.Contains(parentProcessId)))
                || (effectiveCreatorPid > 4 && (_headlessExecTrackedPids.Contains(effectiveCreatorPid) || _recentlyExitedHeadlessExecPids.Contains(effectiveCreatorPid))))
            {
                _headlessExecTrackedPids.Add(processId);
            }

            _activeInstanceKeyByPid[processId] = instanceKey;
            _activeStartKeyByPid[processId] = processStartKey;
            _ = _knownUntrackedMetadata.Remove(processId);

            if (!string.IsNullOrWhiteSpace(packageFullName) && !IsNoisySystemPackage(packageFullName))
            {
                IncrementTrackedPackageLocked(packageFullName);
            }

            if (!string.IsNullOrWhiteSpace(commandLine))
            {
                TryRecordSchtasksCommandLineLocked(processId, imageName, commandLine);
            }

            string? effectivePath = string.IsNullOrEmpty(normalizedPath) ? null : normalizedPath;
            if (_processesByInstanceKey.TryGetValue(instanceKey, out TelemetryProcessRecord? existing))
            {
                string? updatedPath = effectivePath ?? existing.ImagePath;
                _processesByInstanceKey[instanceKey] = existing with
                {
                    ParentProcessId = parentProcessId > 0 ? parentProcessId : existing.ParentProcessId,
                    ImageName = !string.IsNullOrWhiteSpace(imageName) && !imageName.StartsWith("pid-", StringComparison.Ordinal)
                        ? imageName
                        : existing.ImageName,
                    ImagePath = updatedPath,
                    CommandLine = commandLine ?? existing.CommandLine,
                    IsAlive = true,
                    ExitedAtUtc = null,
                    ExitCode = null,
                    IsTrackedRoot = existing.IsTrackedRoot || isTrackedRoot,
                    ProcessStartKey = processStartKey != 0 ? processStartKey : existing.ProcessStartKey,
                    ParentProcessStartKey = parentProcessStartKey != 0 || (parentProcessId > 0
                        && parentProcessId != existing.ParentProcessId) ? parentProcessStartKey : existing.ParentProcessStartKey,
                    CreatorProcessId = existing.CreatorProcessId > 0 ? existing.CreatorProcessId : effectiveCreatorPid,
                    CreationMethod = !string.IsNullOrWhiteSpace(existing.CreationMethod)
                        ? existing.CreationMethod
                        : effectiveCreationMethod,
                };
                TrackPendingIconPathLocked(updatedPath);
            }
            else
            {
                EvictOldestProcessIfNeededLocked(instanceKey);
                _processesByInstanceKey[instanceKey] = new TelemetryProcessRecord(
                    ProcessId: processId,
                    ParentProcessId: parentProcessId,
                    ImageName: imageName,
                    ImagePath: effectivePath,
                    CommandLine: commandLine,
                    StartedAtUtc: timestamp,
                    ExitedAtUtc: null,
                    ExitCode: null,
                    IsAlive: true,
                    IsTrackedRoot: isTrackedRoot,
                    Source: TelemetrySource.LiveKernel,
                    ProcessStartKey: processStartKey,
                    ParentProcessStartKey: parentProcessStartKey,
                    CreatorProcessId: effectiveCreatorPid,
                    CreationMethod: effectiveCreationMethod);
                TrackPendingIconPathLocked(effectivePath);
            }

            _processesDirty = true;
            trackedInstanceKey = instanceKey;
            if (!wasAlreadyTracked)
            {
                AdoptRetroactiveDescendantsLocked(processId, ref promotedAliveDescendants);
            }
        }

        if (shouldNotifyPromoted)
        {
            NotifyTrackedProcessPromoted(processId, processStartKey);
        }

        if (promotedAliveDescendants is not null)
        {
            for (int i = 0; i < promotedAliveDescendants.Count; i++)
            {
                NotifyTrackedProcessPromoted(promotedAliveDescendants[i].Pid, promotedAliveDescendants[i].StartKey);
            }
        }

        return true;
    }

    private void HandleRemoteThreadStart(int headerPid, int targetPid, DateTimeOffset timestamp)
    {
        if (targetPid <= 4
            || headerPid <= 4
            || headerPid == targetPid
            || IsExcludedProcessId(headerPid)
            || IsExcludedProcessId(targetPid)
            || !IsTelemetryEnabled)
        {
            return;
        }

        if (!_trackedPidSet.ContainsKey(headerPid) || _trackedPidSet.ContainsKey(targetPid))
        {
            return;
        }

        (ulong StartKey, long CreationFileTime) expectedTarget;
        lock (_stateLock)
        {
            // An interaction can admit a known target to monitoring. It does not establish
            // who created it. Never synthesize a launch from the interaction timestamp.
            if (_trackedPids.Contains(targetPid)
                || !TryGetEventActorLocked(headerPid, timestamp, out _, out ulong sourceStartKey)
                || sourceStartKey == 0
                || !_knownUntrackedMetadata.TryGetValue(targetPid, out UntrackedProcessSnapshot? target)
                || target.ProcessStartKey == 0 || target.StartedAtUtc > timestamp || target.ExitedAtUtc is not null
                || IsExcludedInfraProcessName(target.ImageName) || IsCoreProtectedOsProcessName(target.ImageName))
            {
                return;
            }

            expectedTarget = (target.ProcessStartKey, target.CreationFileTime);

            // Suppress the initial thread created by CreateProcess on a direct child within 500ms.
            if (_allKnownParents.TryGetValue(targetPid, out int knownParent)
                && knownParent == headerPid
                && _processStartTimestamps.TryGetValue(targetPid, out long startedStamp)
                && Stopwatch.GetElapsedTime(startedStamp) <= s_remoteThreadChildSuppressionWindow)
            {
                return;
            }
        }

        PromotePidToTracked(
            targetPid,
            imagePath: null,
            commandLine: null,
            isTrackedRoot: false,
            creatorProcessId: 0,
            creationMethod: null,
            expectedTarget: expectedTarget);
    }

    private void RecordWmiCreatedProcess(int clientPid, int createdPid, string? commandLine)
    {
        if (clientPid <= 4
            || createdPid <= 4
            || IsExcludedProcessId(clientPid)
            || IsExcludedProcessId(createdPid)
            || !IsTelemetryEnabled)
        {
            return;
        }

        bool clientIsTracked;
        lock (_stateLock)
        {
            clientIsTracked = IsTrackedParentLocked(clientPid, parentStartKey: 0);
            if (clientIsTracked)
            {
                RecordBreakawayHintLocked(
                    createdPid,
                    clientPid,
                    "Wmi",
                    string.IsNullOrWhiteSpace(commandLine) ? null : commandLine.Trim());
            }
        }

        if (!clientIsTracked)
        {
            return;
        }

        PromotePidToTracked(
            createdPid,
            imagePath: null,
            commandLine: string.IsNullOrWhiteSpace(commandLine) ? null : commandLine.Trim(),
            isTrackedRoot: false,
            creatorProcessId: clientPid,
            creationMethod: "Wmi");
    }

    private void RecordServiceClientAttribution(string serviceName, int clientPid, ulong clientStartKey)
    {
        if (string.IsNullOrWhiteSpace(serviceName)
            || clientPid <= 4
            || IsExcludedProcessId(clientPid)
            || !IsTelemetryEnabled)
        {
            return;
        }

        string trimmedService = serviceName.Trim();
        lock (_stateLock)
        {
            if (!IsTrackedParentLocked(clientPid, clientStartKey))
            {
                return;
            }

            TrimBreakawayDictionaryIfNeededLocked(_trackedServiceClients, static entry => entry.Timestamp);
            _trackedServiceClients[trimmedService] = new ServiceClientAttribution(
                clientPid,
                clientStartKey,
                Stopwatch.GetTimestamp());
        }
    }

    internal void HandleServiceStarted(int servicePid, string serviceName, string? imageName)
    {
        if (servicePid <= 4
            || IsExcludedProcessId(servicePid)
            || !IsTelemetryEnabled
            || string.IsNullOrWhiteSpace(serviceName))
        {
            return;
        }

        int clientPid = 0;
        bool isSeededPersistenceService = false;
        DateTimeOffset? cachedStartTime = null;
        string trimmedService = serviceName.Trim();

        lock (_stateLock)
        {
            if (_trackedServiceClients.TryGetValue(trimmedService, out ServiceClientAttribution attribution))
            {
                if (Stopwatch.GetElapsedTime(attribution.Timestamp) > s_breakawayAttributionWindow)
                {
                    _ = _trackedServiceClients.Remove(trimmedService);
                }
                else
                {
                    clientPid = attribution.ClientProcessId;
                }
            }

            if (clientPid <= 0)
            {
                if (_seededWatchedServiceNames.Contains(trimmedService))
                {
                    isSeededPersistenceService = true;
                }
                else
                {
                    // Stash early-boot service starts so RetroactivelyAdoptMatchingBootProcesses
                    // can adopt seeded persistent services if ConfigureTelemetry arrives shortly after boot.
                    if (_untrackedStartedServices.Count >= MaxEarlyBootBreakawayRecords)
                    {
                        _untrackedStartedServices.RemoveAt(0);
                    }

                    ulong observedStartKey = _knownUntrackedMetadata.TryGetValue(servicePid, out UntrackedProcessSnapshot? svcSnap)
                        ? svcSnap.ProcessStartKey
                        : 0ul;
                    _untrackedStartedServices.Add(new EarlyBootServiceStart(
                        servicePid,
                        trimmedService,
                        string.IsNullOrWhiteSpace(imageName) ? null : imageName.Trim().Trim('"'),
                        Stopwatch.GetTimestamp(),
                        DateTimeOffset.UtcNow,
                        observedStartKey));
                    return;
                }
            }

            if (_activeInstanceKeyByPid.TryGetValue(servicePid, out ulong instKey)
                && _processesByInstanceKey.TryGetValue(instKey, out TelemetryProcessRecord? activeRec))
            {
                cachedStartTime = activeRec.StartedAtUtc;
            }
            else if (_knownUntrackedMetadata.TryGetValue(servicePid, out UntrackedProcessSnapshot? snap))
            {
                cachedStartTime = snap.StartedAtUtc;
            }
        }

        string exeFileName = !string.IsNullOrWhiteSpace(imageName)
            ? Path.GetFileName(imageName.Trim().Trim('"'))
            : (ResolveProcessName(servicePid) ?? string.Empty);

        // Never promote a shared pre-existing svchost.exe that was already running for > 5 seconds.
        if (string.Equals(exeFileName, "svchost.exe", StringComparison.OrdinalIgnoreCase))
        {
            DateTimeOffset? processStart = cachedStartTime ?? GuestSystemNative.TryGetProcessCreationTimeUtc(servicePid);
            if (processStart is null || (DateTimeOffset.UtcNow - processStart.Value) > TimeSpan.FromSeconds(5))
            {
                return;
            }
        }

        if (IsExcludedInfraProcessName(exeFileName))
        {
            return;
        }

        string creationMethod = isSeededPersistenceService ? "PersistenceService" : "Service";
        lock (_stateLock)
        {
            RecordBreakawayHintLocked(servicePid, clientPid, creationMethod, commandLine: null);
        }

        PromotePidToTracked(
            servicePid,
            imagePath: string.IsNullOrWhiteSpace(imageName) ? null : imageName.Trim().Trim('"'),
            commandLine: null,
            isTrackedRoot: isSeededPersistenceService,
            creatorProcessId: clientPid,
            creationMethod: creationMethod);
    }

    private void RecordScheduledTaskRegisteredOrUpdated(string taskName, int headerPid)
    {
        if (string.IsNullOrWhiteSpace(taskName) || !IsTelemetryEnabled)
        {
            return;
        }

        string normalizedTask = NormalizeScheduledTaskName(taskName);
        if (string.IsNullOrEmpty(normalizedTask))
        {
            return;
        }

        lock (_stateLock)
        {
            int creatorPid = 0;
            if (headerPid > 4 && !IsExcludedProcessId(headerPid) && IsTrackedParentLocked(headerPid, parentStartKey: 0))
            {
                creatorPid = headerPid;
            }
            else if (_recentSchtasksCreatorPid > 4
                && _recentSchtasksTimestamp != 0
                && Stopwatch.GetElapsedTime(_recentSchtasksTimestamp) <= TimeSpan.FromSeconds(10)
                && !normalizedTask.StartsWith(@"Microsoft\Windows\", StringComparison.OrdinalIgnoreCase))
            {
                creatorPid = _recentSchtasksCreatorPid;
            }

            if (creatorPid > 0)
            {
                TrimBreakawayDictionaryIfNeededLocked(_trackedScheduledTasks, static entry => entry.Timestamp);
                _trackedScheduledTasks[normalizedTask] = new ScheduledTaskAttribution(
                    creatorPid,
                    Stopwatch.GetTimestamp());
            }
        }
    }

    internal void HandleScheduledTaskProcessStarted(string taskName, string? actionPath, int targetPid)
    {
        if (targetPid <= 4
            || IsExcludedProcessId(targetPid)
            || !IsTelemetryEnabled
            || string.IsNullOrWhiteSpace(taskName))
        {
            return;
        }

        string normalizedTask = NormalizeScheduledTaskName(taskName);
        if (string.IsNullOrEmpty(normalizedTask))
        {
            return;
        }

        int creatorPid = 0;
        bool isSeededPersistenceTask = false;
        lock (_stateLock)
        {
            if (_trackedScheduledTasks.TryGetValue(normalizedTask, out ScheduledTaskAttribution attribution))
            {
                creatorPid = attribution.CreatorProcessId;
            }
            else if (_seededWatchedScheduledTaskNames.Contains(normalizedTask))
            {
                isSeededPersistenceTask = true;
            }
            else
            {
                if (!normalizedTask.StartsWith(@"Microsoft\Windows\", StringComparison.OrdinalIgnoreCase))
                {
                    if (_untrackedStartedTasks.Count >= MaxEarlyBootBreakawayRecords)
                    {
                        _untrackedStartedTasks.RemoveAt(0);
                    }

                    ulong observedStartKey = _knownUntrackedMetadata.TryGetValue(targetPid, out UntrackedProcessSnapshot? taskSnap)
                        ? taskSnap.ProcessStartKey
                        : 0ul;
                    _untrackedStartedTasks.Add(new EarlyBootScheduledTaskStart(
                        targetPid,
                        normalizedTask,
                        string.IsNullOrWhiteSpace(actionPath) ? null : actionPath.Trim().Trim('"'),
                        Stopwatch.GetTimestamp(),
                        DateTimeOffset.UtcNow,
                        observedStartKey));
                }

                return;
            }

            string creationMethod = isSeededPersistenceTask ? "PersistenceScheduledTask" : "ScheduledTask";
            RecordBreakawayHintLocked(targetPid, creatorPid, creationMethod, commandLine: null);
        }

        PromotePidToTracked(
            targetPid,
            imagePath: string.IsNullOrWhiteSpace(actionPath) ? null : actionPath.Trim().Trim('"'),
            commandLine: null,
            isTrackedRoot: isSeededPersistenceTask,
            creatorProcessId: creatorPid,
            creationMethod: isSeededPersistenceTask ? "PersistenceScheduledTask" : "ScheduledTask");
    }

    private void HandleShellCoreCommand(int headerPid, int targetPid, string command)
    {
        if (!IsTelemetryEnabled || string.IsNullOrWhiteSpace(command))
        {
            return;
        }

        bool trackInteractiveShell = Volatile.Read(ref _trackInteractiveShellChildren) != 0;
        string trimmedCommand = command.Trim();
        int creatorPid = 0;
        bool shouldCorrelate;

        lock (_stateLock)
        {
            bool headerTracked = headerPid > 4
                && !IsExcludedProcessId(headerPid)
                && IsTrackedParentLocked(headerPid, parentStartKey: 0);
            bool headerExplorer = trackInteractiveShell && headerPid > 4 && _explorerPids.Contains(headerPid);

            if (headerTracked)
            {
                creatorPid = headerPid;
            }

            shouldCorrelate = headerTracked
                || headerExplorer
                || CommandMatchesWatchedOrPendingLocked(trimmedCommand);

            if (shouldCorrelate)
            {
                RecordShellCorePackageOrExecutableActivationLocked(trimmedCommand);
            }
        }

        if (!shouldCorrelate || targetPid <= 4 || IsExcludedProcessId(targetPid))
        {
            return;
        }

        string? targetImage = ResolveProcessName(targetPid);
        if (!string.IsNullOrEmpty(targetImage) && IsNoisyOrInfraProcess(targetImage))
        {
            return;
        }

        PromotePidToTracked(
            targetPid,
            imagePath: null,
            commandLine: trimmedCommand,
            isTrackedRoot: creatorPid == 0,
            creatorProcessId: creatorPid,
            creationMethod: null);
    }

    private void HandleAppModelProcessStart(
        int processId,
        int parentProcessId,
        string packageFullName,
        string? imageName,
        string? praid)
    {
        _ = praid;
        if (processId <= 4
            || IsExcludedProcessId(processId)
            || !IsTelemetryEnabled
            || string.IsNullOrWhiteSpace(packageFullName))
        {
            return;
        }

        string trimmedPackage = packageFullName.Trim();
        string exeName = !string.IsNullOrWhiteSpace(imageName)
            ? Path.GetFileName(imageName.Trim().Trim('"'))
            : (ResolveProcessName(processId) ?? string.Empty);

        if (IsNoisySystemPackage(trimmedPackage))
        {
            return;
        }

        bool shouldPromote = false;
        bool isTrackedRoot = false;
        lock (_stateLock)
        {
            if (_packageByPid.Count >= MaxKnownParents)
            {
                _packageByPid.Clear();
            }

            _packageByPid[processId] = trimmedPackage;

            if (_trackedPids.Contains(processId)
                || (parentProcessId > 4 && IsTrackedParentLocked(parentProcessId, parentStartKey: 0)))
            {
                shouldPromote = true;
                isTrackedRoot = false;
            }
            else if (Volatile.Read(ref _trackInteractiveShellChildren) != 0
                && parentProcessId > 4
                && _explorerPids.Contains(parentProcessId)
                && !IsNoisyOrInfraProcess(exeName))
            {
                shouldPromote = true;
                isTrackedRoot = true;
            }
            else if (MatchesTrackedPackageOrExplicitPendingActivationLocked(exeName, trimmedPackage))
            {
                shouldPromote = true;
                isTrackedRoot = !_trackedPackageRefCounts.ContainsKey(trimmedPackage);
            }
        }

        if (shouldPromote)
        {
            PromotePidToTracked(
                processId,
                imagePath: string.IsNullOrWhiteSpace(imageName) ? null : imageName.Trim().Trim('"'),
                commandLine: null,
                isTrackedRoot: isTrackedRoot,
                creatorProcessId: 0,
                creationMethod: null,
                packageFullName: trimmedPackage);
        }
    }

    private bool MatchesWatchedLaunchTargetLocked(
        string normalizedPath,
        string imageName,
        string? commandLine,
        string? packageFullName)
    {
        if (!string.IsNullOrEmpty(normalizedPath) && _watchedExecutablePaths.Contains(normalizedPath))
        {
            return true;
        }

        if (IsNoisyOrInfraProcess(imageName))
        {
            return false;
        }

        if (!string.IsNullOrEmpty(normalizedPath) && _watchedDirectories.Count > 0)
        {
            foreach (string watchedDir in _watchedDirectories)
            {
                if (normalizedPath.StartsWith(watchedDir, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(commandLine))
        {
            foreach (string watchedFile in _watchedExecutablePaths)
            {
                if (commandLine.Contains(watchedFile, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            foreach (string watchedDir in _watchedDirectories)
            {
                if (CommandLineReferencesDirectory(commandLine, watchedDir))
                {
                    return true;
                }
            }
        }

        if (_pendingFileActivations.Count > 0)
        {
            PruneExpiredPendingActivationsLocked();
            string? packageFamilyName = ExtractPackageFamilyName(packageFullName);

            for (int i = 0; i < _pendingFileActivations.Count; i++)
            {
                PendingFileActivation activation = _pendingFileActivations[i];
                if (!string.IsNullOrEmpty(normalizedPath)
                    && !string.IsNullOrEmpty(activation.HandlerExecutablePath)
                    && string.Equals(normalizedPath, activation.HandlerExecutablePath, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }

                if (!string.IsNullOrEmpty(imageName)
                    && !string.IsNullOrEmpty(activation.HandlerExecutableName)
                    && string.Equals(imageName, activation.HandlerExecutableName, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }

                if (!string.IsNullOrWhiteSpace(packageFullName)
                    && !IsNoisySystemPackage(packageFullName)
                    && ((!string.IsNullOrEmpty(activation.PackageFullName)
                            && string.Equals(packageFullName, activation.PackageFullName, StringComparison.OrdinalIgnoreCase))
                        || (!string.IsNullOrEmpty(activation.PackageFamilyName)
                            && !string.IsNullOrEmpty(packageFamilyName)
                            && string.Equals(packageFamilyName, activation.PackageFamilyName, StringComparison.OrdinalIgnoreCase))))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private bool MatchesTrackedPackageOrExplicitPendingActivationLocked(string imageName, string packageFullName)
    {
        if (string.IsNullOrWhiteSpace(packageFullName) || IsNoisySystemPackage(packageFullName))
        {
            return false;
        }

        // Strict broker identity rule: out-of-proc broker hosts (BackgroundTransferHost.exe / RuntimeBroker.exe)
        // are ONLY tracked if an already-tracked process owns this exact PackageFullName or an explicit
        // pending activation resolved to that package.
        if (_trackedPackageRefCounts.ContainsKey(packageFullName))
        {
            return true;
        }

        PruneExpiredPendingActivationsLocked();
        string? packageFamilyName = ExtractPackageFamilyName(packageFullName);

        for (int i = 0; i < _pendingPackageActivations.Count; i++)
        {
            PendingPackageActivation pending = _pendingPackageActivations[i];
            if (!string.IsNullOrEmpty(pending.PackageFullName)
                && string.Equals(packageFullName, pending.PackageFullName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (!string.IsNullOrEmpty(pending.PackageFamilyName)
                && !string.IsNullOrEmpty(packageFamilyName)
                && string.Equals(packageFamilyName, pending.PackageFamilyName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        for (int i = 0; i < _pendingFileActivations.Count; i++)
        {
            PendingFileActivation activation = _pendingFileActivations[i];
            if (!string.IsNullOrEmpty(activation.PackageFullName)
                && string.Equals(packageFullName, activation.PackageFullName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (!string.IsNullOrEmpty(activation.PackageFamilyName)
                && !string.IsNullOrEmpty(packageFamilyName)
                && string.Equals(packageFamilyName, activation.PackageFamilyName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (!IsBrokerHostProcess(imageName)
                && !IsNoisyOrInfraProcess(imageName)
                && !string.IsNullOrEmpty(activation.HandlerExecutableName)
                && string.Equals(imageName, activation.HandlerExecutableName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private bool CommandMatchesWatchedOrPendingLocked(string command)
    {
        foreach (string watchedFile in _watchedExecutablePaths)
        {
            if (command.Contains(watchedFile, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        foreach (string watchedDir in _watchedDirectories)
        {
            if (CommandLineReferencesDirectory(command, watchedDir))
            {
                return true;
            }
        }

        for (int i = 0; i < _pendingFileActivations.Count; i++)
        {
            if (command.Contains(_pendingFileActivations[i].WatchedFilePath, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private void RecordShellCorePackageOrExecutableActivationLocked(string command)
    {
        long nowTimestamp = Stopwatch.GetTimestamp();
        int bangIndex = command.IndexOf('!');
        if (bangIndex > 0)
        {
            int tokenStart = bangIndex - 1;
            while (tokenStart >= 0 && !char.IsWhiteSpace(command[tokenStart]) && command[tokenStart] is not ('"' or '\'' or '\\' or '/'))
            {
                tokenStart--;
            }

            string familyCandidate = command[(tokenStart + 1)..bangIndex].Trim();
            if (familyCandidate.Contains('_', StringComparison.Ordinal)
                && !IsNoisySystemPackage(familyCandidate))
            {
                if (_pendingPackageActivations.Count >= MaxPendingFileActivations)
                {
                    _pendingPackageActivations.RemoveAt(0);
                }

                _pendingPackageActivations.Add(new PendingPackageActivation(
                    PackageFullName: null,
                    PackageFamilyName: familyCandidate,
                    CreatedTimestamp: nowTimestamp));
                UpdateCommandLineWatchTargetFlagLocked();
            }
        }

        string? windowsAppsPkg = TryExtractWindowsAppsPackageName(command);
        if (!string.IsNullOrWhiteSpace(windowsAppsPkg) && !IsNoisySystemPackage(windowsAppsPkg))
        {
            if (_pendingPackageActivations.Count >= MaxPendingFileActivations)
            {
                _pendingPackageActivations.RemoveAt(0);
            }

            _pendingPackageActivations.Add(new PendingPackageActivation(
                PackageFullName: windowsAppsPkg,
                PackageFamilyName: ExtractPackageFamilyName(windowsAppsPkg),
                CreatedTimestamp: nowTimestamp));
            UpdateCommandLineWatchTargetFlagLocked();
        }
    }

    private void AdoptRetroactiveDescendantsLocked(
        int seedPid,
        ref List<(int Pid, ulong StartKey)>? promotedAliveDescendants)
    {
        var pendingParents = new Queue<int>();
        if (seedPid > 0)
        {
            pendingParents.Enqueue(seedPid);
        }
        else
        {
            foreach (int trackedPid in _trackedPids)
            {
                pendingParents.Enqueue(trackedPid);
            }

            foreach (int recentlyExitedPid in _recentlyExitedTrackedPids.Keys)
            {
                pendingParents.Enqueue(recentlyExitedPid);
            }
        }

        var visitedParents = new HashSet<int>();
        while (pendingParents.Count > 0)
        {
            int parentPid = pendingParents.Dequeue();
            if (!visitedParents.Add(parentPid)
                || !_childrenByParent.TryGetValue(parentPid, out List<int>? children)
                || children.Count == 0)
            {
                continue;
            }

            ulong parentStartKey = _activeStartKeyByPid.TryGetValue(parentPid, out ulong activeParentKey)
                ? activeParentKey
                : (_recentlyExitedTrackedPids.TryGetValue(parentPid, out ExitedTrackedParent exitedParent)
                    ? exitedParent.ProcessStartKey
                    : 0ul);

            for (int i = 0; i < children.Count; i++)
            {
                int childPid = children[i];
                if (childPid <= 0
                    || IsExcludedProcessId(childPid)
                    || _trackedPids.Contains(childPid))
                {
                    continue;
                }

                _ = _knownUntrackedMetadata.TryGetValue(childPid, out UntrackedProcessSnapshot? snapshot);

                // If both child and parent carry real ProcessStartKeys, verify they match to prevent cross-reuse adoption.
                if (snapshot is not null
                    && snapshot.ParentProcessStartKey != 0
                    && parentStartKey != 0
                    && snapshot.ParentProcessStartKey != parentStartKey)
                {
                    continue;
                }

                ulong childStartKey = snapshot?.ProcessStartKey ?? 0ul;
                ulong childInstKey = childStartKey != 0 ? childStartKey : GetSyntheticInstanceKey(childPid);

                // Do not skip _stoppedPids: fast-exiting children must still be adopted with their exited state.
                if (_processesByInstanceKey.ContainsKey(childInstKey))
                {
                    continue;
                }

                _ = _knownUntrackedMetadata.Remove(childPid);
                bool childAlive = snapshot is not null
                    ? (snapshot.ExitedAtUtc is null && IsProcessAlive(childPid))
                    : IsProcessAlive(childPid);

                EvictOldestProcessIfNeededLocked(childInstKey);
                DateTimeOffset now = DateTimeOffset.UtcNow;
                string childName = !string.IsNullOrWhiteSpace(snapshot?.ImageName)
                    ? snapshot.ImageName
                    : (_processNameCache.TryGetValue(childPid, out string? cachedName) && !string.IsNullOrWhiteSpace(cachedName)
                        ? cachedName
                        : $"pid-{childPid}");

                int childCreatorPid = snapshot?.CreatorProcessId ?? 0;
                string? childCreationMethod = snapshot?.CreationMethod;
                int recordedParentPid = snapshot?.ParentProcessId ?? parentPid;
                if (childCreatorPid > 4
                    && childCreatorPid == parentPid
                    && recordedParentPid != childCreatorPid
                    && string.IsNullOrWhiteSpace(childCreationMethod)
                    && !IsGuestAgentPid(childCreatorPid))
                {
                    childCreationMethod = "PpidSpoofed";
                }

                _processesByInstanceKey[childInstKey] = new TelemetryProcessRecord(
                    ProcessId: childPid,
                    ParentProcessId: recordedParentPid,
                    ImageName: childName,
                    ImagePath: snapshot?.ImagePath,
                    CommandLine: snapshot?.CommandLine,
                    StartedAtUtc: snapshot?.StartedAtUtc ?? now,
                    ExitedAtUtc: childAlive ? null : snapshot?.ExitedAtUtc ?? now,
                    ExitCode: snapshot?.ExitCode,
                    IsAlive: childAlive,
                    IsTrackedRoot: false,
                    Source: TelemetrySource.LiveKernel,
                    ProcessStartKey: childStartKey,
                    ParentProcessStartKey: snapshot?.ParentProcessStartKey ?? parentStartKey,
                    CreatorProcessId: childCreatorPid,
                    CreationMethod: childCreationMethod);

                _processesDirty = true;
                TrackPendingIconPathLocked(snapshot?.ImagePath);

                if (childAlive)
                {
                    _trackedPids.Add(childPid);
                    AddTrackedPid(childPid);
                    _aliveTrackedPids.Add(childPid);
                    if (_headlessExecTrackedPids.Contains(parentPid) || _recentlyExitedHeadlessExecPids.Contains(parentPid))
                    {
                        _headlessExecTrackedPids.Add(childPid);
                    }

                    _activeInstanceKeyByPid[childPid] = childInstKey;
                    _activeStartKeyByPid[childPid] = childStartKey;
                    if (!IsNoisyOrInfraProcess(childName))
                    {
                        promotedAliveDescendants ??= [];
                        promotedAliveDescendants.Add((childPid, childStartKey));
                    }
                }
                else
                {
                    RecordRecentlyExitedTrackedParentLocked(childPid, childStartKey);
                    if (_headlessExecTrackedPids.Contains(parentPid) || _recentlyExitedHeadlessExecPids.Contains(parentPid))
                    {
                        _recentlyExitedHeadlessExecPids.Add(childPid);
                    }

                    MarkStoppedPidLocked(childPid);
                }

                pendingParents.Enqueue(childPid);
            }
        }
    }

    private void PruneExpiredExitedParentsLocked()
    {
        if (_recentlyExitedTrackedPids.Count > 0)
        {
            List<int>? expiredExitedPids = null;
            foreach (KeyValuePair<int, ExitedTrackedParent> entry in _recentlyExitedTrackedPids)
            {
                if (Stopwatch.GetElapsedTime(entry.Value.ExitedTimestamp) >= s_exitedParentGracePeriod)
                {
                    expiredExitedPids ??= [];
                    expiredExitedPids.Add(entry.Key);
                }
            }

            if (expiredExitedPids is not null)
            {
                for (int i = 0; i < expiredExitedPids.Count; i++)
                {
                    int expiredPid = expiredExitedPids[i];
                    _ = _recentlyExitedTrackedPids.Remove(expiredPid);
                    _ = _recentlyExitedHeadlessExecPids.Remove(expiredPid);
                    if (!_aliveTrackedPids.Contains(expiredPid))
                    {
                        RemoveParentLinkIndexEntryLocked(expiredPid);
                        RemoveExitedChildLinksForParentLocked(expiredPid);
                    }
                }
            }
        }

        if (_recentlyExitedStartKeys.Count > 0)
        {
            List<ulong>? expiredKeys = null;
            foreach (KeyValuePair<ulong, long> entry in _recentlyExitedStartKeys)
            {
                if (Stopwatch.GetElapsedTime(entry.Value) >= s_exitedParentGracePeriod)
                {
                    expiredKeys ??= [];
                    expiredKeys.Add(entry.Key);
                }
            }

            if (expiredKeys is not null)
            {
                for (int i = 0; i < expiredKeys.Count; i++)
                {
                    _ = _recentlyExitedStartKeys.Remove(expiredKeys[i]);
                }
            }
        }
    }

    private string? ResolveProcessName(int processId)
    {
        if (processId <= 0)
        {
            return null;
        }

        if (_processNameCache.TryGetValue(processId, out string? cached))
        {
            return cached;
        }

        string? liveImagePath = TryQueryLiveProcessImagePath(processId);
        string? fileName = !string.IsNullOrWhiteSpace(liveImagePath)
            ? Path.GetFileName(liveImagePath)
            : null;

        if (_processNameCache.Count >= MaxKnownParents * 2)
        {
            _processNameCache.Clear();
        }

        // Negative-cache inaccessible PIDs as null so repeated lookups don't hammer OpenProcess.
        _processNameCache[processId] = string.IsNullOrEmpty(fileName) ? null : fileName;
        return string.IsNullOrEmpty(fileName) ? null : fileName;
    }

    private unsafe void SeedLiveProcessesFromSnapshot()
    {
        using SafeKernelHandle snapshot = GuestSystemNative.CreateToolhelp32Snapshot(
            GuestSystemNative.Th32csSnapProcess,
            processId: 0u);

        if (snapshot.IsInvalid)
        {
            return;
        }

        GuestSystemNative.ProcessEntry32W entry = default;
        entry.DwSize = (uint)sizeof(GuestSystemNative.ProcessEntry32W);

        if (!GuestSystemNative.Process32FirstW(snapshot, ref entry))
        {
            return;
        }

        List<int>? explorerPids = null;
        do
        {
            int pid = unchecked((int)entry.Th32ProcessId);
            if (pid <= 0 || IsExcludedProcessId(pid))
            {
                continue;
            }

            string exeName = DevicePathNormalizer.ReadNullTerminatedChars(entry.SzExeFile, 260);
            if (string.IsNullOrWhiteSpace(exeName))
            {
                continue;
            }

            if (_processNameCache.Count < MaxKnownParents * 2)
            {
                _processNameCache[pid] = exeName;
            }

            if (string.Equals(exeName, "explorer.exe", StringComparison.OrdinalIgnoreCase))
            {
                explorerPids ??= [];
                explorerPids.Add(pid);
            }
        }
        while (GuestSystemNative.Process32NextW(snapshot, ref entry));

        if (explorerPids is null)
        {
            return;
        }

        lock (_stateLock)
        {
            for (int i = 0; i < explorerPids.Count; i++)
            {
                if (_explorerPids.Count >= MaxExplorerPids)
                {
                    break;
                }

                _ = _explorerPids.Add(explorerPids[i]);
            }
        }
    }

    private void SeedLiveExplorerPids()
    {
        SeedLiveProcessesFromSnapshot();
    }

    private void TryAutoWatchDroppedExecutableLocked(string normalizedPath)
    {
        if (_watchedExecutablePaths.Count >= MaxWatchedPaths)
        {
            return;
        }

        string extension = Path.GetExtension(normalizedPath);
        if (string.IsNullOrEmpty(extension) || !s_autoWatchExecutableExtensions.Contains(extension))
        {
            return;
        }

        string fileName = Path.GetFileName(normalizedPath);
        if (IsNoisyOrInfraProcess(fileName))
        {
            return;
        }

        string watchPath = NormalizeWatchPath(normalizedPath);
        if (!string.IsNullOrEmpty(watchPath) && _watchedExecutablePaths.Add(watchPath))
        {
            UpdateCommandLineWatchTargetFlagLocked();
        }
    }

    private void TryRecordBreakawayRegistryTouchLocked(int processId, string normalizedKey)
    {
        const string ServicesMarker = @"\Services\";
        int svcIdx = normalizedKey.IndexOf(ServicesMarker, StringComparison.OrdinalIgnoreCase);
        if (svcIdx >= 0)
        {
            string remainder = normalizedKey[(svcIdx + ServicesMarker.Length)..];
            int slash = remainder.IndexOf('\\');
            string serviceName = slash > 0 ? remainder[..slash] : remainder;
            if (!string.IsNullOrWhiteSpace(serviceName))
            {
                TrimBreakawayDictionaryIfNeededLocked(_trackedServiceClients, static entry => entry.Timestamp);
                _trackedServiceClients[serviceName] = new ServiceClientAttribution(
                    processId,
                    _activeStartKeyByPid.TryGetValue(processId, out ulong startKey) ? startKey : 0ul,
                    Stopwatch.GetTimestamp());
            }

            return;
        }

        const string TaskCacheMarker = @"\Schedule\TaskCache\Tree\";
        int taskIdx = normalizedKey.IndexOf(TaskCacheMarker, StringComparison.OrdinalIgnoreCase);
        if (taskIdx >= 0)
        {
            string taskName = NormalizeScheduledTaskName(normalizedKey[(taskIdx + TaskCacheMarker.Length)..]);
            if (!string.IsNullOrEmpty(taskName))
            {
                TrimBreakawayDictionaryIfNeededLocked(_trackedScheduledTasks, static entry => entry.Timestamp);
                _trackedScheduledTasks[taskName] = new ScheduledTaskAttribution(
                    processId,
                    Stopwatch.GetTimestamp());
            }
        }
    }

    private void TryRecordScheduledTaskFileTouchLocked(int processId, string normalizedPath)
    {
        const string TasksFolderMarker = @"\Windows\System32\Tasks\";
        int idx = normalizedPath.IndexOf(TasksFolderMarker, StringComparison.OrdinalIgnoreCase);
        if (idx < 0)
        {
            return;
        }

        string taskName = NormalizeScheduledTaskName(normalizedPath[(idx + TasksFolderMarker.Length)..]);
        if (!string.IsNullOrEmpty(taskName))
        {
            TrimBreakawayDictionaryIfNeededLocked(_trackedScheduledTasks, static entry => entry.Timestamp);
            _trackedScheduledTasks[taskName] = new ScheduledTaskAttribution(
                processId,
                Stopwatch.GetTimestamp());
        }
    }

    private void TryRecordSchtasksCommandLineLocked(int processId, string imageName, string commandLine)
    {
        if (!string.Equals(imageName, "schtasks.exe", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        _recentSchtasksCreatorPid = processId;
        _recentSchtasksTimestamp = Stopwatch.GetTimestamp();

        string? taskName = TryExtractSchtasksTaskName(commandLine);
        if (!string.IsNullOrEmpty(taskName))
        {
            TrimBreakawayDictionaryIfNeededLocked(_trackedScheduledTasks, static entry => entry.Timestamp);
            _trackedScheduledTasks[taskName] = new ScheduledTaskAttribution(
                processId,
                Stopwatch.GetTimestamp());
        }
    }

    private bool IsTrackedParentLocked(int parentPid, ulong parentStartKey)
    {
        if (parentPid <= 4)
        {
            return false;
        }

        if (_trackedPids.Contains(parentPid))
        {
            if (parentStartKey == 0
                || !_activeStartKeyByPid.TryGetValue(parentPid, out ulong activeParentKey)
                || activeParentKey == 0
                || activeParentKey == parentStartKey)
            {
                return true;
            }
        }

        if (parentStartKey != 0
            && _recentlyExitedStartKeys.TryGetValue(parentStartKey, out long exitedKeyStamp)
            && Stopwatch.GetElapsedTime(exitedKeyStamp) < s_exitedParentGracePeriod)
        {
            return true;
        }

        if (_recentlyExitedTrackedPids.TryGetValue(parentPid, out ExitedTrackedParent exitedParent)
            && Stopwatch.GetElapsedTime(exitedParent.ExitedTimestamp) < s_exitedParentGracePeriod)
        {
            if (parentStartKey == 0 || exitedParent.ProcessStartKey == 0 || exitedParent.ProcessStartKey == parentStartKey)
            {
                return true;
            }
        }

        return false;
    }

    private void BindExitedStartKeyLocked(int processId, ulong processStartKey)
    {
        if (_recentlyExitedTrackedPids.TryGetValue(processId, out var prior) && prior.ProcessStartKey == 0)
        {
            // Do not extend the parent grace period on a delayed observation.
            RecordRecentlyExitedTrackedParentLocked(processId, processStartKey, prior.ExitedTimestamp);
        }
    }

    private void RecordRecentlyExitedTrackedParentLocked(int processId, ulong processStartKey, long? exitedStamp = null)
    {
        long nowStamp = exitedStamp ?? Stopwatch.GetTimestamp();
        if (_recentlyExitedTrackedPids.Count >= MaxTrackedProcesses && !_recentlyExitedTrackedPids.ContainsKey(processId))
        {
            _recentlyExitedTrackedPids.Clear();
            _recentlyExitedHeadlessExecPids.Clear();
        }

        _recentlyExitedTrackedPids[processId] = new ExitedTrackedParent(processId, processStartKey, nowStamp);

        if (processStartKey != 0)
        {
            if (_recentlyExitedStartKeys.Count >= MaxTrackedProcesses)
            {
                _recentlyExitedStartKeys.Clear();
            }

            _recentlyExitedStartKeys[processStartKey] = nowStamp;
        }
    }

    private void RecordBreakawayHintLocked(int pid, int creatorPid, string creationMethod, string? commandLine)
    {
        TrimBreakawayDictionaryIfNeededLocked(_pendingBreakawayHints, static entry => entry.Timestamp);
        _pendingBreakawayHints[pid] = new BreakawayHint(
            creatorPid,
            creationMethod,
            commandLine,
            Stopwatch.GetTimestamp());
    }

    private void IncrementTrackedPackageLocked(string packageFullName)
    {
        if (_trackedPackageRefCounts.Count >= MaxWatchedPaths)
        {
            return;
        }

        _ = _trackedPackageRefCounts.TryGetValue(packageFullName, out int current);
        _trackedPackageRefCounts[packageFullName] = current + 1;
    }

    private bool IsGuestAgentPid(int pid) =>
        pid == _currentProcessId
        || (_processNameCache.TryGetValue(pid, out string? name)
            && IsExcludedInfraProcessName(name));

    private void RemoveSyntheticPidStateLocked(int pid)
    {
        ulong syntheticKey = GetSyntheticInstanceKey(pid);
        _provisionalCreationTimes.Remove(pid);
        if (_processesByInstanceKey.Remove(syntheticKey))
        {
            _processesDirty = true;
        }

        _ = _activeInstanceKeyByPid.Remove(pid);
        _ = _activeStartKeyByPid.Remove(pid);
        _ = _trackedPids.Remove(pid);
        RemoveTrackedPid(pid);
        _ = _aliveTrackedPids.Remove(pid);
        _ = _headlessExecTrackedPids.Remove(pid);
        _ = _recentlyExitedTrackedPids.Remove(pid);
        _ = _recentlyExitedHeadlessExecPids.Remove(pid);
        _ = _stoppedPids.Remove(pid);
        _ = _explorerPids.Remove(pid);
        _ = _processNameCache.TryRemove(pid, out _);
        _ = _knownUntrackedMetadata.Remove(pid);
        _ = _packageByPid.Remove(pid);
        _ = _pendingBreakawayHints.Remove(pid);

        RemoveParentLinkIndexEntryLocked(pid);
        RemoveChildrenForParentLocked(pid, removeOnlyExitedChildren: false);
    }

    private void RemovePidInstanceTrackingStateLocked(ulong instanceKey, int pid)
    {
        if (instanceKey == GetSyntheticInstanceKey(pid))
        {
            _provisionalCreationTimes.Remove(pid);
        }
        if (_processesByInstanceKey.Remove(instanceKey))
        {
            _processesDirty = true;
        }

        bool isCurrentActive = _activeInstanceKeyByPid.TryGetValue(pid, out ulong activeKey) && activeKey == instanceKey;
        if (isCurrentActive || !_activeInstanceKeyByPid.ContainsKey(pid))
        {
            _ = _activeInstanceKeyByPid.Remove(pid);
            _ = _activeStartKeyByPid.Remove(pid);
            _ = _trackedPids.Remove(pid);
            RemoveTrackedPid(pid);
            _ = _aliveTrackedPids.Remove(pid);
            _ = _recentlyExitedTrackedPids.Remove(pid);
            _ = _stoppedPids.Remove(pid);
            _ = _explorerPids.Remove(pid);
            _ = _processNameCache.TryRemove(pid, out _);
            _ = _knownUntrackedMetadata.Remove(pid);
            _ = _packageByPid.Remove(pid);
            _ = _pendingBreakawayHints.Remove(pid);

            RemoveParentLinkIndexEntryLocked(pid);
            RemoveChildrenForParentLocked(pid, removeOnlyExitedChildren: false);
        }
    }

    private void RemoveParentLinkIndexEntryLocked(int childPid)
    {
        if (_allKnownParents.Remove(childPid, out int oldParent)
            && _childrenByParent.TryGetValue(oldParent, out List<int>? oldChildren))
        {
            _ = oldChildren.Remove(childPid);
            if (oldChildren.Count == 0)
            {
                _ = _childrenByParent.Remove(oldParent);
            }
        }
    }

    private void RemoveExitedChildLinksForParentLocked(int parentPid)
    {
        RemoveChildrenForParentLocked(parentPid, removeOnlyExitedChildren: true);
    }

    private void RemoveChildrenForParentLocked(int parentPid, bool removeOnlyExitedChildren)
    {
        if (!_childrenByParent.TryGetValue(parentPid, out List<int>? childList) || childList.Count == 0)
        {
            return;
        }

        for (int i = childList.Count - 1; i >= 0; i--)
        {
            int childPid = childList[i];
            if (removeOnlyExitedChildren)
            {
                bool childStillActive = _aliveTrackedPids.Contains(childPid)
                    || _trackedPids.Contains(childPid)
                    || (_knownUntrackedMetadata.TryGetValue(childPid, out UntrackedProcessSnapshot? snapshot)
                        && snapshot.ExitedAtUtc is null);
                if (childStillActive)
                {
                    continue;
                }
            }

            childList.RemoveAt(i);
            if (_allKnownParents.TryGetValue(childPid, out int mappedParent) && mappedParent == parentPid)
            {
                _ = _allKnownParents.Remove(childPid);
            }
        }

        if (childList.Count == 0)
        {
            _ = _childrenByParent.Remove(parentPid);
        }
    }

    private void MarkStoppedPidLocked(int pid)
    {
        if (_stoppedPids.Add(pid))
        {
            _stoppedPidOrder.Enqueue(pid);
        }

        while (_stoppedPids.Count > MaxStoppedPids && _stoppedPidOrder.Count > 0)
        {
            int oldestStopped = _stoppedPidOrder.Dequeue();
            if (!_activeInstanceKeyByPid.ContainsKey(oldestStopped))
            {
                _ = _stoppedPids.Remove(oldestStopped);
            }
        }
    }

    private void RecordKnownParentLocked(int childPid, int parentPid, int creatorPid = 0)
    {
        if (_allKnownParents.Count >= MaxKnownParents && !_allKnownParents.ContainsKey(childPid))
        {
            List<int>? exitedKeys = null;
            foreach (KeyValuePair<int, int> pair in _allKnownParents)
            {
                int candidateChild = pair.Key;
                int candidateParent = pair.Value;
                bool isExited = (_stoppedPids.Contains(candidateChild) && !_recentlyExitedTrackedPids.ContainsKey(candidateChild))
                    || (_stoppedPids.Contains(candidateParent) && !_recentlyExitedTrackedPids.ContainsKey(candidateParent))
                    || (_knownUntrackedMetadata.TryGetValue(candidateChild, out UntrackedProcessSnapshot? snap)
                        && snap.ExitedAtUtc is not null);

                if (isExited)
                {
                    exitedKeys ??= [];
                    exitedKeys.Add(candidateChild);
                    if (exitedKeys.Count >= MaxKnownParents / 4)
                    {
                        break;
                    }
                }
            }

            if (exitedKeys is not null)
            {
                for (int i = 0; i < exitedKeys.Count; i++)
                {
                    RemoveParentLinkIndexEntryLocked(exitedKeys[i]);
                }
            }

            while (_allKnownParents.Count >= MaxKnownParents && _knownParentInsertionOrder.Count > 0)
            {
                int oldestChild = _knownParentInsertionOrder.Dequeue();
                RemoveParentLinkIndexEntryLocked(oldestChild);
            }
        }

        if (_allKnownParents.TryGetValue(childPid, out int prevParent) && prevParent != parentPid)
        {
            RemoveParentLinkIndexEntryLocked(childPid);
        }

        _allKnownParents[childPid] = parentPid;
        AddChildToParentIndexLocked(parentPid, childPid);

        if (creatorPid > 4 && !IsExcludedProcessId(creatorPid) && creatorPid != parentPid)
        {
            AddChildToParentIndexLocked(creatorPid, childPid);
        }

        _knownParentInsertionOrder.Enqueue(childPid);
        if (_knownParentInsertionOrder.Count > MaxKnownParents * 2)
        {
            int excess = _knownParentInsertionOrder.Count - MaxKnownParents;
            while (excess-- > 0 && _knownParentInsertionOrder.Count > 0)
            {
                _ = _knownParentInsertionOrder.Dequeue();
            }
        }
    }

    private void AddChildToParentIndexLocked(int parentPid, int childPid)
    {
        if (!_childrenByParent.TryGetValue(parentPid, out List<int>? children))
        {
            children = new List<int>(4);
            _childrenByParent[parentPid] = children;
        }

        if (!children.Contains(childPid))
        {
            children.Add(childPid);
        }
    }

    private void TrimUntrackedMetadataIfNeededLocked()
    {
        if (_knownUntrackedMetadata.Count < MaxKnownParents)
        {
            return;
        }

        List<int>? exited = null;
        int oldestPid = 0;
        DateTimeOffset oldestStarted = DateTimeOffset.MaxValue;

        foreach (KeyValuePair<int, UntrackedProcessSnapshot> pair in _knownUntrackedMetadata)
        {
            if (pair.Value.ExitedAtUtc is not null || _stoppedPids.Contains(pair.Key))
            {
                exited ??= [];
                exited.Add(pair.Key);
            }

            if (pair.Value.StartedAtUtc < oldestStarted)
            {
                oldestStarted = pair.Value.StartedAtUtc;
                oldestPid = pair.Key;
            }
        }

        if (exited is not null)
        {
            for (int i = 0; i < exited.Count; i++)
            {
                _ = _knownUntrackedMetadata.Remove(exited[i]);
            }
        }

        if (_knownUntrackedMetadata.Count >= MaxKnownParents && oldestPid != 0)
        {
            _ = _knownUntrackedMetadata.Remove(oldestPid);
        }
    }

    private void EvictOldestProcessIfNeededLocked(ulong excludeKey = 0)
    {
        if (_processesByInstanceKey.Count < MaxTrackedProcesses)
        {
            return;
        }

        ulong exitedVictimKey = 0;
        int exitedVictimPid = 0;
        DateTimeOffset oldestExited = DateTimeOffset.MaxValue;
        ulong fallbackVictimKey = 0;
        int fallbackVictimPid = 0;
        DateTimeOffset oldestAny = DateTimeOffset.MaxValue;

        foreach (KeyValuePair<ulong, TelemetryProcessRecord> entry in _processesByInstanceKey)
        {
            if (entry.Key == excludeKey)
            {
                continue;
            }

            TelemetryProcessRecord record = entry.Value;
            if (!record.IsAlive && record.StartedAtUtc < oldestExited)
            {
                oldestExited = record.StartedAtUtc;
                exitedVictimKey = entry.Key;
                exitedVictimPid = record.ProcessId;
            }

            if (record.StartedAtUtc < oldestAny)
            {
                oldestAny = record.StartedAtUtc;
                fallbackVictimKey = entry.Key;
                fallbackVictimPid = record.ProcessId;
            }
        }

        ulong victimKey = exitedVictimKey != 0 ? exitedVictimKey : fallbackVictimKey;
        int victimPid = exitedVictimKey != 0 ? exitedVictimPid : fallbackVictimPid;
        if (victimKey != 0)
        {
            RemovePidInstanceTrackingStateLocked(victimKey, victimPid);
        }
    }

    private void PruneExpiredPendingActivationsLocked()
    {
        for (int i = _pendingFileActivations.Count - 1; i >= 0; i--)
        {
            if (Stopwatch.GetElapsedTime(_pendingFileActivations[i].CreatedTimestamp) > s_pendingActivationWindow)
            {
                _pendingFileActivations.RemoveAt(i);
            }
        }

        for (int i = _pendingPackageActivations.Count - 1; i >= 0; i--)
        {
            if (Stopwatch.GetElapsedTime(_pendingPackageActivations[i].CreatedTimestamp) > s_pendingActivationWindow)
            {
                _pendingPackageActivations.RemoveAt(i);
            }
        }

        UpdateCommandLineWatchTargetFlagLocked();
    }

    private void UpdateCommandLineWatchTargetFlagLocked()
    {
        bool hasTargets = _watchedExecutablePaths.Count > 0
            || _watchedDirectories.Count > 0
            || _pendingFileActivations.Count > 0
            || _pendingPackageActivations.Count > 0;
        Volatile.Write(ref _hasCommandLineWatchTargets, hasTargets ? 1 : 0);
    }

    private static ulong GetSyntheticInstanceKey(int processId) =>
        SyntheticInstanceKeyBase | unchecked((uint)processId);

    private static bool IsBrokerHostProcess(string? imageName) =>
        !string.IsNullOrWhiteSpace(imageName) && s_brokerHostProcesses.Contains(imageName.Trim());

    private static string? TryExtractWindowsAppsPackageName(string path)
    {
        const string Marker = @"\Program Files\WindowsApps\";
        int markerIndex = path.IndexOf(Marker, StringComparison.OrdinalIgnoreCase);
        if (markerIndex < 0)
        {
            return null;
        }

        int start = markerIndex + Marker.Length;
        int nextSlash = path.IndexOf('\\', start);
        if (nextSlash <= start)
        {
            return null;
        }

        return path[start..nextSlash];
    }

    private static string? ExtractPackageFamilyName(string? packageFullName)
    {
        if (string.IsNullOrWhiteSpace(packageFullName))
        {
            return null;
        }

        string trimmed = packageFullName.Trim();
        int firstUnderscore = trimmed.IndexOf('_');
        int lastUnderscore = trimmed.LastIndexOf('_');
        if (firstUnderscore <= 0 || lastUnderscore <= firstUnderscore || lastUnderscore + 1 >= trimmed.Length)
        {
            return null;
        }

        return string.Concat(trimmed.AsSpan(0, firstUnderscore), "_", trimmed.AsSpan(lastUnderscore + 1));
    }

    private static string NormalizeScheduledTaskName(string rawTaskName) =>
        rawTaskName.Trim().Trim('"').Replace('/', '\\').TrimStart('\\');

    private static string? TryExtractSchtasksTaskName(string commandLine)
    {
        int index = 0;
        while (index < commandLine.Length)
        {
            int tnIndex = commandLine.IndexOf("/TN", index, StringComparison.OrdinalIgnoreCase);
            if (tnIndex < 0)
            {
                tnIndex = commandLine.IndexOf("-TN", index, StringComparison.OrdinalIgnoreCase);
                if (tnIndex < 0)
                {
                    return null;
                }
            }

            bool validLeft = tnIndex == 0 || char.IsWhiteSpace(commandLine[tnIndex - 1]);
            int afterFlag = tnIndex + 3;
            bool validRight = afterFlag < commandLine.Length && char.IsWhiteSpace(commandLine[afterFlag]);
            if (!validLeft || !validRight)
            {
                index = tnIndex + 1;
                continue;
            }

            int valueStart = afterFlag;
            while (valueStart < commandLine.Length && char.IsWhiteSpace(commandLine[valueStart]))
            {
                valueStart++;
            }

            if (valueStart >= commandLine.Length)
            {
                return null;
            }

            if (commandLine[valueStart] == '"')
            {
                int closeQuote = commandLine.IndexOf('"', valueStart + 1);
                if (closeQuote > valueStart + 1)
                {
                    return NormalizeScheduledTaskName(commandLine[(valueStart + 1)..closeQuote]);
                }

                return null;
            }

            int valueEnd = valueStart;
            while (valueEnd < commandLine.Length && !char.IsWhiteSpace(commandLine[valueEnd]))
            {
                valueEnd++;
            }

            return NormalizeScheduledTaskName(commandLine[valueStart..valueEnd]);
        }

        return null;
    }

    private static bool CommandLineReferencesDirectory(string commandLine, string watchedDirectoryPrefix)
    {
        if (commandLine.Contains(watchedDirectoryPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string trimmedDir = watchedDirectoryPrefix.TrimEnd('\\');
        if (trimmedDir.Length == 0)
        {
            return false;
        }

        int searchIndex = 0;
        while (searchIndex < commandLine.Length)
        {
            int matchIndex = commandLine.IndexOf(trimmedDir, searchIndex, StringComparison.OrdinalIgnoreCase);
            if (matchIndex < 0)
            {
                return false;
            }

            int afterIndex = matchIndex + trimmedDir.Length;
            bool validLeftBoundary = matchIndex == 0
                || char.IsWhiteSpace(commandLine[matchIndex - 1])
                || commandLine[matchIndex - 1] is '"' or '\'' or '=';
            bool validRightBoundary = afterIndex == commandLine.Length
                || char.IsWhiteSpace(commandLine[afterIndex])
                || commandLine[afterIndex] is '"' or '\'' or '\\' or '/';

            if (validLeftBoundary && validRightBoundary)
            {
                return true;
            }

            searchIndex = matchIndex + 1;
        }

        return false;
    }

    private static void TrimBreakawayDictionaryIfNeededLocked<TKey, TValue>(
        Dictionary<TKey, TValue> map,
        Func<TValue, long> timestampSelector)
        where TKey : notnull
    {
        if (map.Count < MaxBreakawayTrackingEntries)
        {
            return;
        }

        List<TKey>? expired = null;
        foreach (KeyValuePair<TKey, TValue> entry in map)
        {
            if (Stopwatch.GetElapsedTime(timestampSelector(entry.Value)) > s_breakawayAttributionWindow)
            {
                expired ??= [];
                expired.Add(entry.Key);
            }
        }

        if (expired is not null)
        {
            for (int i = 0; i < expired.Count; i++)
            {
                _ = map.Remove(expired[i]);
            }
        }

        if (map.Count >= MaxBreakawayTrackingEntries)
        {
            map.Clear();
        }
    }
}
