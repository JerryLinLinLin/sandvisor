using System.Collections.ObjectModel;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Services;
using Sandvisor.Core.Models;

namespace Sandvisor.App.ViewModels;

public sealed partial class InspectorViewModel
{
    private readonly SandboxLaunchIconCache _launchIconCache;
    private readonly bool _ownsLaunchIconCache;
    private long _overviewRequestVersion;
    private string? _lastOverviewEtag;
    private HashSet<string>? _lastPrunedSandboxIds;
    private bool _hasLoadedOverviewOnce;
    private bool _hasAttemptedOverviewLoad;

    public ObservableCollection<InspectorSandboxOption> RunningOverviewSandboxes { get; } = [];

    public ObservableCollection<InspectorSandboxOption> StoppedOverviewSandboxes { get; } = [];

    // ---------- Level 1 Showcase <-> Level 2 Detail Navigation ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsDetailMode))]
    [NotifyPropertyChangedFor(nameof(ShowOverviewSkeleton))]
    [NotifyPropertyChangedFor(nameof(ShowOverviewStage))]
    [NotifyPropertyChangedFor(nameof(ShowDetailStage))]
    [NotifyPropertyChangedFor(nameof(IsGraphCanvasVisible))]
    public partial bool IsOverviewMode { get; set; }

    public bool IsDetailMode => !IsOverviewMode;

    public bool ShowOverviewStage => HasSandboxes && IsOverviewMode && !IsOverviewPending;

    public bool ShowDetailStage => HasSandboxes && !IsOverviewMode;

    public bool IsGraphCanvasVisible => ShowDetailStage && IsTabGraph;

    // ---------- Level 1 Overview Search & Section Visibility ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasOverviewSearchText))]
    public partial string OverviewSearchText { get; set; }

    public bool HasOverviewSearchText => !string.IsNullOrWhiteSpace(OverviewSearchText);

    public bool HasRunningOverviewSandboxes => RunningOverviewSandboxes.Count > 0;

    public bool HasStoppedOverviewSandboxes => StoppedOverviewSandboxes.Count > 0;

    public bool HasAnyStoppedSandboxes
    {
        get
        {
            for (int i = 0; i < Sandboxes.Count; i++)
            {
                if (!Sandboxes[i].IsRunning)
                {
                    return true;
                }
            }

            return false;
        }
    }

    public bool ShowOverviewStoppedSection => HasStoppedOverviewSandboxes || (IsOverviewEditMode && HasAnyStoppedSandboxes);

    public bool ShowStoppedSectionTopSpacing => HasRunningOverviewSandboxes && ShowOverviewStoppedSection;

    public bool IsStoppedFirstSection => !HasRunningOverviewSandboxes;

    public bool ShowOverviewSearchEmpty => HasSandboxes
        && HasOverviewSearchText
        && !HasRunningOverviewSandboxes
        && !HasStoppedOverviewSandboxes;

    // ---------- Public Overview Commands & Interaction Hooks ----------

    [RelayCommand]
    private void OpenSandboxDetail(InspectorSandboxOption? option)
    {
        if (option is null || option.IsRenaming)
        {
            return;
        }

        if (IsOverviewEditMode)
        {
            ExitOverviewEditMode();
        }

        CancelInlineRename();
        CancelDetailArchivedRename();

        // Update SelectedSandbox and arm _summarySkeletonGate synchronously BEFORE exiting Overview mode
        // so InspectorView never mounts Detail views against a stale sandbox or briefly flashes WaitingData.
        _suppressSelectionFetch = true;
        try
        {
            if (!ReferenceEquals(SelectedSandbox, option))
            {
                SelectedSandbox = option;
            }
        }
        finally
        {
            _suppressSelectionFetch = false;
        }

        _ = RefreshTelemetryAsync();
        IsOverviewMode = false;
        _overviewSkeletonGate.Reset();
    }

    [RelayCommand]
    private void ReturnToOverview()
    {
        CancelDetailArchivedRename();
        ResetDetailOverlaysAndSelection();

        // Start overview refresh (arming _overviewSkeletonGate if Overview was never loaded yet, e.g. after deep-link)
        // BEFORE setting IsOverviewMode = true so OverviewViewHost never mounts prematurely and cancels StageReturn.
        _ = RefreshOverviewAsync();

        if (!IsOverviewMode)
        {
            IsOverviewMode = true;
        }
    }

    private void ResetDetailOverlaysAndSelection()
    {
        CloseColumnFilterPopover();
        CloseGlobalFilterDialog();
        SelectedDetail = null;
        _selectedDetailSourceRecord = null;
        SelectedGraphNodeId = null;
        ClearTableRowSelectionsSilent();
    }

    [RelayCommand]
    private Task RefreshOverviewAsync()
    {
        _lastOverviewEtag = null;
        return RefreshOverviewCoreAsync(CancellationToken.None);
    }

    [RelayCommand]
    private void ClearOverviewSearch()
    {
        OverviewSearchText = string.Empty;
    }

    public Task RefreshActiveViewAsync(CancellationToken cancellationToken = default)
    {
        return IsOverviewMode
            ? RefreshOverviewCoreAsync(cancellationToken)
            : RefreshTelemetryAsync(cancellationToken);
    }

    public async Task RefreshOverviewCoreAsync(CancellationToken cancellationToken = default)
    {
        if (_disposed)
        {
            return;
        }

        long requestVersion = Interlocked.Increment(ref _overviewRequestVersion);
        long sessionGen = Volatile.Read(ref _sessionGeneration);
        bool shouldGate = !_hasAttemptedOverviewLoad && (!_hasLoadedOverviewOnce || Sandboxes.Count == 0);
        long? gateToken = shouldGate ? _overviewSkeletonGate.BeginLoad() : null;
        bool completedNormally = false;

        try
        {
            IpcResponse response = await _backend.GetTelemetryOverviewAsync(
                ifNoneMatchEtag: _lastOverviewEtag,
                cancellationToken);

            if (_disposed
                || requestVersion != Volatile.Read(ref _overviewRequestVersion)
                || sessionGen != Volatile.Read(ref _sessionGeneration))
            {
                return;
            }

            _hasAttemptedOverviewLoad = true;
            if (response.Success && response.TelemetryOverview is TelemetryOverviewResponse overview)
            {
                if (!string.IsNullOrWhiteSpace(overview.Etag))
                {
                    _lastOverviewEtag = overview.Etag;
                }

                if (!overview.NotModified)
                {
                    ApplyOverviewResponse(overview);
                }

                completedNormally = true;
            }
            else if (!response.Success)
            {
                AppDiagnostics.Debug("Inspector", $"GetTelemetryOverview failed: {response.ErrorMessage}");
            }

            for (int i = 0; i < Sandboxes.Count; i++)
            {
                Sandboxes[i].RefreshRelativeTimeIfChanged();
            }
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            if (gateToken is long t)
            {
                _overviewSkeletonGate.EndLoad(t, allowMinHold: completedNormally);
            }
        }
    }

    // ---------- Partial Change Hooks & In-Place Reconciliation ----------

    partial void OnOverviewSearchTextChanged(string value)
    {
        CancelInlineRename();
        RebuildOverviewGroups();
        NotifyOverviewEditStateChanged();
    }

    private void ApplyOverviewResponse(TelemetryOverviewResponse overview)
    {
        _hasLoadedOverviewOnce = true;
        IReadOnlyList<TelemetrySandboxOverviewItem> items = overview.Items ?? [];
        var overviewById = new Dictionary<string, TelemetrySandboxOverviewItem>(items.Count, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < items.Count; i++)
        {
            overviewById[items[i].SandboxId] = items[i];
        }

        bool orderDirty = false;
        bool archivedListChanged = false;
        string? previousSelectedId = SelectedSandbox?.SandboxId;
        bool selectedArchivedRemoved = false;

        _suppressSelectionFetch = true;
        try
        {
            // Remove archived records that were deleted externally or evicted by retention quota.
            for (int i = Sandboxes.Count - 1; i >= 0; i--)
            {
                InspectorSandboxOption existing = Sandboxes[i];
                if (existing.IsArchived && !overviewById.ContainsKey(existing.SandboxId))
                {
                    if (previousSelectedId is not null
                        && string.Equals(existing.SandboxId, previousSelectedId, StringComparison.OrdinalIgnoreCase))
                    {
                        selectedArchivedRemoved = true;
                    }

                    if (ReferenceEquals(RenamingOption, existing))
                    {
                        CancelInlineRename();
                    }

                    Sandboxes.RemoveAt(i);
                    archivedListChanged = true;
                    orderDirty = true;
                }
            }

            for (int i = 0; i < items.Count; i++)
            {
                TelemetrySandboxOverviewItem item = items[i];
                InspectorSandboxOption? option = FindSandboxOption(item.SandboxId);
                if (option is null)
                {
                    if (!item.IsArchived)
                    {
                        continue;
                    }

                    DateTimeOffset activityTs = item.ArchivedAtUtc
                        ?? item.LastEventUtc
                        ?? item.StartedAtUtc
                        ?? DateTimeOffset.UtcNow;

                    option = new InspectorSandboxOption(
                        sandboxId: item.SandboxId,
                        name: !string.IsNullOrWhiteSpace(item.SandboxName) ? item.SandboxName : item.SandboxId,
                        isRunning: false,
                        canOfflineScan: false,
                        agentHealth: GuestAgentHealth.Healthy,
                        templateName: item.TemplateName,
                        launchTargetPath: item.LaunchTargetPath,
                        launchTargetIsDirectory: item.LaunchTargetIsDirectory == true,
                        lastUsedAtUtc: activityTs,
                        isMonitoringEnabled: item.IsMonitoringEnabled,
                        isRestarting: false,
                        isArchived: true,
                        lifecycleMode: item.LifecycleMode,
                        hasDisk: item.HasDisk,
                        storageSizeBytes: item.StorageSizeBytes,
                        archivedAtUtc: item.ArchivedAtUtc)
                    {
                        ProcessCount = item.ProcessCount,
                        ExtractableArtifactCount = item.ExtractableArtifactCount,
                        PersistenceCount = item.PersistenceCount,
                        BlockedNetworkCount = item.BlockedNetworkCount,
                        LastEventUtc = item.LastEventUtc,
                        SafetyScore = item.SafetyScore,
                        Verdict = item.Verdict,
                        DetectionAlertCount = item.DetectionAlertCount,
                        IsForensicHoldActive = item.IsForensicHoldActive,
                    };

                    Sandboxes.Add(option);
                    RequestLaunchIconForOption(option, item.PrimaryProcessIconBase64);
                    archivedListChanged = true;
                    orderDirty = true;
                    continue;
                }

                DateTimeOffset prevActivity = option.EffectiveActivityUtc;
                option.IsMonitoringEnabled = item.IsMonitoringEnabled;
                option.ProcessCount = item.ProcessCount;
                option.ExtractableArtifactCount = item.ExtractableArtifactCount;
                option.PersistenceCount = item.PersistenceCount;
                option.BlockedNetworkCount = item.BlockedNetworkCount;
                option.LastEventUtc = item.LastEventUtc;
                option.SafetyScore = item.SafetyScore;
                option.Verdict = item.Verdict;
                option.DetectionAlertCount = item.DetectionAlertCount;
                option.IsForensicHoldActive = item.IsForensicHoldActive;
                option.StorageSizeBytes = Math.Max(0L, item.StorageSizeBytes);
                if (!option.IsRunning)
                {
                    option.HasDisk = item.HasDisk;
                }

                option.LifecycleMode = item.LifecycleMode;

                if (item.ArchivedAtUtc.HasValue)
                {
                    option.ArchivedAtUtc = item.ArchivedAtUtc;
                }

                if (item.IsArchived && !option.IsRunning)
                {
                    option.IsArchived = true;
                    option.CanOfflineScan = false;
                    if (!option.IsRenaming && !string.IsNullOrWhiteSpace(item.SandboxName))
                    {
                        option.Name = item.SandboxName;
                    }

                    if (!string.IsNullOrWhiteSpace(item.TemplateName))
                    {
                        option.TemplateName = item.TemplateName;
                    }

                    if (!string.IsNullOrWhiteSpace(item.LaunchTargetPath)
                        && string.IsNullOrWhiteSpace(option.LaunchTargetPath))
                    {
                        option.LaunchTargetPath = item.LaunchTargetPath;
                        option.LaunchTargetIsDirectory = item.LaunchTargetIsDirectory == true;
                        RequestLaunchIconForOption(option, item.PrimaryProcessIconBase64);
                    }
                }

                if (option.EffectiveActivityUtc != prevActivity)
                {
                    orderDirty = true;
                }

                if (!string.IsNullOrWhiteSpace(item.PrimaryProcessIconBase64)
                    && string.IsNullOrWhiteSpace(option.LaunchTargetPath))
                {
                    RequestLaunchIconForOption(option, item.PrimaryProcessIconBase64);
                }
            }

            if (selectedArchivedRemoved)
            {
                SelectedSandbox = Sandboxes.Count > 0 ? Sandboxes[0] : null;
                ResetDetailOverlaysAndSelection();
                if (!IsOverviewMode)
                {
                    IsOverviewMode = true;
                }
            }
            else if (SelectedSandbox is null && Sandboxes.Count > 0)
            {
                SelectedSandbox = Sandboxes[0];
            }
        }
        finally
        {
            _suppressSelectionFetch = false;
        }

        if (orderDirty || archivedListChanged)
        {
            RebuildOverviewGroups();
            NotifySelectedSandboxRuntimeProperties();
        }

        if (IsOverviewEditMode && !HasAnyStoppedSandboxes)
        {
            ExitOverviewEditMode();
        }
        else
        {
            NotifyOverviewEditStateChanged();
        }

        var allIds = new HashSet<string>(Sandboxes.Count, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < Sandboxes.Count; i++)
        {
            allIds.Add(Sandboxes[i].SandboxId);
        }

        ScheduleIconCachePruneIfNeeded(allIds);
    }

    private void RequestLaunchIconForOption(
        InspectorSandboxOption option,
        string? fallbackProcessIconBase64 = null)
    {
        if (_disposed)
        {
            return;
        }

        if (_launchIconCache.TryGetCached(
                option.SandboxId,
                option.LaunchTargetPath,
                out Bitmap? cachedBitmap)
            && cachedBitmap is not null
            && (string.IsNullOrWhiteSpace(fallbackProcessIconBase64) || !string.IsNullOrWhiteSpace(option.LaunchTargetPath)))
        {
            option.LaunchIconBitmap = cachedBitmap;
            return;
        }

        _launchIconCache.RequestIcon(
            option.SandboxId,
            option.LaunchTargetPath,
            option.LaunchTargetIsDirectory,
            fallbackProcessIconBase64,
            (resolvedSandboxId, bitmap) =>
            {
                if (_disposed)
                {
                    return;
                }

                Dispatcher.UIThread.Post(() =>
                {
                    if (_disposed)
                    {
                        return;
                    }

                    InspectorSandboxOption? target = FindSandboxOption(resolvedSandboxId);
                    if (target is not null)
                    {
                        target.LaunchIconBitmap = bitmap;
                    }
                }, DispatcherPriority.Background);
            });
    }

    private void ScheduleIconCachePruneIfNeeded(HashSet<string> currentActiveIds)
    {
        if (!_hasLoadedOverviewOnce || currentActiveIds.Count == 0)
        {
            return;
        }

        bool shouldPrune = _lastPrunedSandboxIds is null;
        if (!shouldPrune && _lastPrunedSandboxIds is not null)
        {
            foreach (string previousId in _lastPrunedSandboxIds)
            {
                if (!currentActiveIds.Contains(previousId))
                {
                    shouldPrune = true;
                    break;
                }
            }
        }

        if (_lastPrunedSandboxIds is null || !_lastPrunedSandboxIds.SetEquals(currentActiveIds))
        {
            _lastPrunedSandboxIds = new HashSet<string>(currentActiveIds, StringComparer.OrdinalIgnoreCase);
        }

        if (shouldPrune)
        {
            _launchIconCache.SchedulePruneUnusedDiskEntries(currentActiveIds);
        }
    }

    private void RebuildOverviewGroups()
    {
        string query = OverviewSearchText?.Trim() ?? string.Empty;
        bool hasQuery = query.Length > 0;

        List<InspectorSandboxOption> desiredRunning = [];
        List<InspectorSandboxOption> desiredStopped = [];

        for (int i = 0; i < Sandboxes.Count; i++)
        {
            InspectorSandboxOption option = Sandboxes[i];
            if (hasQuery && !MatchesOverviewSearch(option, query))
            {
                continue;
            }

            if (option.IsRunning)
            {
                desiredRunning.Add(option);
            }
            else
            {
                desiredStopped.Add(option);
            }
        }

        desiredRunning.Sort(CompareOverviewRecency);
        desiredStopped.Sort(CompareOverviewRecency);

        ReconcileOverviewCollection(RunningOverviewSandboxes, desiredRunning);
        ReconcileOverviewCollection(StoppedOverviewSandboxes, desiredStopped);

        NotifyOverviewStateChanged();
    }

    private static bool MatchesOverviewSearch(InspectorSandboxOption option, string query)
    {
        if (option.Name.Contains(query, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(option.TemplateName)
            && option.TemplateName.Contains(query, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(option.LaunchTargetPath))
        {
            string fileName = Path.GetFileName(Path.TrimEndingDirectorySeparator(option.LaunchTargetPath));
            if (!string.IsNullOrWhiteSpace(fileName)
                && fileName.Contains(query, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static int CompareOverviewRecency(InspectorSandboxOption a, InspectorSandboxOption b)
    {
        int cmp = b.EffectiveActivityUtc.CompareTo(a.EffectiveActivityUtc);
        if (cmp != 0)
        {
            return cmp;
        }

        return string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase);
    }

    private static void ReconcileOverviewCollection(
        ObservableCollection<InspectorSandboxOption> target,
        List<InspectorSandboxOption> desired)
    {
        var desiredSet = new HashSet<InspectorSandboxOption>(desired);
        for (int i = target.Count - 1; i >= 0; i--)
        {
            if (!desiredSet.Contains(target[i]))
            {
                target.RemoveAt(i);
            }
        }

        for (int i = 0; i < desired.Count; i++)
        {
            InspectorSandboxOption item = desired[i];
            int currentIdx = target.IndexOf(item);
            if (currentIdx < 0)
            {
                target.Insert(i, item);
            }
            else if (currentIdx != i)
            {
                target.Move(currentIdx, i);
            }
        }
    }

    private void NotifyOverviewStateChanged()
    {
        OnPropertyChanged(nameof(HasSandboxes));
        OnPropertyChanged(nameof(HasNoSandboxes));
        OnPropertyChanged(nameof(ShowOverviewSkeleton));
        OnPropertyChanged(nameof(ShowEmptySandboxesState));
        OnPropertyChanged(nameof(ShowOverviewStage));
        OnPropertyChanged(nameof(ShowDetailStage));
        OnPropertyChanged(nameof(IsGraphCanvasVisible));
        OnPropertyChanged(nameof(HasRunningOverviewSandboxes));
        OnPropertyChanged(nameof(HasStoppedOverviewSandboxes));
        OnPropertyChanged(nameof(HasAnyStoppedSandboxes));
        OnPropertyChanged(nameof(ShowOverviewStoppedSection));
        OnPropertyChanged(nameof(ShowStoppedSectionTopSpacing));
        OnPropertyChanged(nameof(IsStoppedFirstSection));
        OnPropertyChanged(nameof(ShowOverviewSearchEmpty));
        OnPropertyChanged(nameof(ShowOverviewEditEnterButton));
        OnPropertyChanged(nameof(ShowOverviewEditHeaderControls));
    }
}
