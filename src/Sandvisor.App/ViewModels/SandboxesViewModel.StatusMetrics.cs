using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Models;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.ViewModels;

public sealed partial class SandboxesViewModel
{
    private const int MaxSparklineSamples = 30;
    private const int MaxCachedMetricHistories = 8;
    private const string UnavailableMetricText = "—";
    private static readonly TimeSpan s_maxMetricHistoryGap = TimeSpan.FromSeconds(20);

    private readonly Dictionary<string, SandboxMetricsHistory> _metricsHistoryBySandboxId =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly LinkedList<string> _metricsHistoryLru = new();
    private readonly Dictionary<string, long> _baseImageVirtualBytesByTemplateId =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly Lock _runtimeMetricsRequestLock = new();
    private ActiveRuntimeMetricsRequest? _activeRuntimeMetricsRequest;
    private long _sparklineDataVersionCounter;
    private SandboxMetricsHistory? _boundSparklineHistory;
    private long _boundSparklineHistoryVersion = -1;
    private SandboxRuntimeMetrics? _latestSelectedMetrics;

    private static readonly IReadOnlyList<double> s_emptySeries = [];

    // ---------- Visibility & Eligibility ----------

    public bool ShowStatusLiveDashboard => HasSelectedSandbox && IsSelectedSandboxRunning;

    public bool ShowStatusStaticSummary => HasSelectedSandbox && !IsSelectedSandboxRunning;

    public bool IsSelectedSandboxLiveMetricsEligible => IsSelectedSandboxRunning
        && !IsSelectedSandboxOutdated
        && !IsSelectedSandboxRestarting
        && !IsSelectedSandboxAgentUnresponsive
        && !IsSelectedSandboxBusy
        && !(SelectedSandboxItem is { } selected
            && _runningById.TryGetValue(selected.Id, out RunningSandboxInfo? runInfo)
            && runInfo.IsOsShutdownPending);

    public string StatusSectionTitle => IsSelectedSandboxRunning
        ? Loc.Instance.SandboxesStatusLiveTitle
        : (SelectedSandboxItem is { HasSavedState: true }
            ? Loc.Instance.SandboxesStatusHibernatedTitle
            : Loc.Instance.SandboxesStatusStaticTitle);

    // ---------- Live Vital Strip Properties ----------

    [ObservableProperty]
    public partial string StatusProcessesDisplay { get; set; } = UnavailableMetricText;

    [ObservableProperty]
    public partial string StatusWindowsDisplay { get; set; } = "0";

    [ObservableProperty]
    public partial string StatusConnectionsDisplay { get; set; } = UnavailableMetricText;

    [ObservableProperty]
    public partial string StatusUptimeDisplay { get; set; } = UnavailableMetricText;

    // ---------- Live Sparkline Card Readouts ----------

    [ObservableProperty]
    public partial string StatusCpuPrimaryText { get; set; } = UnavailableMetricText;

    [ObservableProperty]
    public partial string StatusCpuSecondaryText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string StatusMemoryPrimaryText { get; set; } = UnavailableMetricText;

    [ObservableProperty]
    public partial string StatusMemorySecondaryText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string StatusNetworkPrimaryText { get; set; } = UnavailableMetricText;

    [ObservableProperty]
    public partial string StatusNetworkSecondaryText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string StatusDiskPrimaryText { get; set; } = UnavailableMetricText;

    [ObservableProperty]
    public partial string StatusDiskSecondaryText { get; set; } = string.Empty;

    // ---------- Sparkline Series & Monotonic Version ----------

    [ObservableProperty]
    public partial IReadOnlyList<double> StatusCpuSeries { get; set; } = s_emptySeries;

    [ObservableProperty]
    public partial IReadOnlyList<double> StatusMemoryPercentSeries { get; set; } = s_emptySeries;

    [ObservableProperty]
    public partial IReadOnlyList<double> StatusNetworkRxSeries { get; set; } = s_emptySeries;

    [ObservableProperty]
    public partial IReadOnlyList<double> StatusNetworkTxSeries { get; set; } = s_emptySeries;

    [ObservableProperty]
    public partial IReadOnlyList<double> StatusDiskIoSeries { get; set; } = s_emptySeries;

    [ObservableProperty]
    public partial long StatusSparklineDataVersion { get; set; }

    public Func<double, double?, int, string> CpuHoverFormatter { get; } = FormatCpuHoverReadout;

    public Func<double, double?, int, string> MemoryHoverFormatter { get; } = FormatMemoryHoverReadout;

    public Func<double, double?, int, string> NetworkHoverFormatter { get; } = FormatNetworkHoverReadout;

    public Func<double, double?, int, string> DiskHoverFormatter { get; } = FormatDiskHoverReadout;

    // ---------- Bottom Quiet Environment Strip ----------

    [ObservableProperty]
    public partial bool HasStatusGuestDiskFree { get; set; }

    [ObservableProperty]
    public partial string StatusGuestDiskFreeText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial IconKind StatusNetworkEnvIcon { get; set; } = IconKind.Globe;

    [ObservableProperty]
    public partial string StatusNetworkEnvText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string StatusGpuEnvText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string StatusSharesEnvText { get; set; } = string.Empty;

    // ---------- Stopped / Hibernated Static Summary ----------

    [ObservableProperty]
    public partial string StaticDiskTotalText { get; set; } = UnavailableMetricText;

    [ObservableProperty]
    public partial string StaticDiskSubtitleText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string StaticQuotaPrimaryText { get; set; } = UnavailableMetricText;

    [ObservableProperty]
    public partial string StaticQuotaSubtitleText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string StaticLastActivePrimaryText { get; set; } = UnavailableMetricText;

    [ObservableProperty]
    public partial string StaticLastActiveSubtitleText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial bool HasStaticDiskCapacity { get; set; }

    [ObservableProperty]
    public partial string StaticDiskCapacityText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial double StaticDiskDiffRatio { get; set; }

    [ObservableProperty]
    public partial double StaticDiskSnapshotsRatio { get; set; }

    [ObservableProperty]
    public partial double StaticDiskSavedStateRatio { get; set; }

    [ObservableProperty]
    public partial string StaticSandboxDiskSizeText { get; set; } = UnavailableMetricText;

    [ObservableProperty]
    public partial bool HasStaticSnapshotsStorage { get; set; }

    [ObservableProperty]
    public partial string StaticSnapshotsStorageLabel { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string StaticSnapshotsSizeText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial bool HasStaticSavedStateStorage { get; set; }

    [ObservableProperty]
    public partial string StaticSavedStateSizeText { get; set; } = string.Empty;

    // ---------- Public Refresh & Coordination Methods ----------

    public void CancelRuntimeMetricsPolling()
    {
        ActiveRuntimeMetricsRequest? active;
        lock (_runtimeMetricsRequestLock)
        {
            active = _activeRuntimeMetricsRequest;
            _activeRuntimeMetricsRequest = null;
        }

        if (active is not null)
        {
            // Cancel only; the owning RefreshSelectedRuntimeMetricsAsync finally block disposes the CTS
            // once SendAsync exits so no concurrent registration on linkedCts.Token can hit ObjectDisposedException.
            try
            {
                active.Cts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }

    public void UpdateRailWindowCount(string sandboxId, int count)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return;
        }

        SandboxListItemViewModel? selected = SelectedSandboxItem;
        if (selected is null
            || !selected.IsRunning
            || !string.Equals(selected.Id, sandboxId, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        int effective = Math.Max(Math.Max(0, count), _latestSelectedMetrics?.ActiveWindowCount ?? 0);
        StatusWindowsDisplay = effective.ToString(CultureInfo.InvariantCulture);
    }

    public async Task RefreshSelectedRuntimeMetricsAsync(CancellationToken cancellationToken = default)
    {
        SandboxListItemViewModel? selected = SelectedSandboxItem;
        if (selected is null || !selected.IsRunning || _disposed)
        {
            SyncStatusDashboardForSelection();
            return;
        }

        string sandboxId = selected.Id;
        CancellationTokenSource linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var currentRequest = new ActiveRuntimeMetricsRequest(sandboxId, linkedCts);
        ActiveRuntimeMetricsRequest? priorRequest = null;

        lock (_runtimeMetricsRequestLock)
        {
            // Deduplicate periodic ticks targeting the same sandbox while an active uncancelled poll is running,
            // but allow switching to a different running sandbox (or re-entering after cancel) to proceed immediately.
            if (_activeRuntimeMetricsRequest is { } existing
                && string.Equals(existing.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase)
                && !existing.Cts.IsCancellationRequested)
            {
                linkedCts.Dispose();
                return;
            }

            priorRequest = _activeRuntimeMetricsRequest;
            _activeRuntimeMetricsRequest = currentRequest;
        }

        if (priorRequest is not null)
        {
            try
            {
                priorRequest.Cts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }

        try
        {
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.GetSandboxRuntimeMetrics,
                    SandboxId: sandboxId),
                linkedCts.Token);

            if (_disposed
                || linkedCts.IsCancellationRequested
                || !string.Equals(SelectedSandboxItem?.Id, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            if (response.Success && response.RuntimeMetrics is { } metrics)
            {
                ApplyRuntimeMetricsSample(metrics);
            }
            else
            {
                SyncStatusDashboardForSelection();
            }
        }
        catch (OperationCanceledException)
        {
            // Expected on sandbox switch, tab switch, or shutdown.
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Sandboxes", $"Failed to fetch runtime metrics for sandbox '{sandboxId}'.", ex);
        }
        finally
        {
            lock (_runtimeMetricsRequestLock)
            {
                if (ReferenceEquals(_activeRuntimeMetricsRequest, currentRequest))
                {
                    _activeRuntimeMetricsRequest = null;
                }
            }

            linkedCts.Dispose();
        }
    }

    private void IndexBaseImageVirtualSizes(SandvisorStateDocument state)
    {
        _baseImageVirtualBytesByTemplateId.Clear();

        if (state.BaseImages.Count == 0 || state.Templates.Count == 0)
        {
            return;
        }

        var baseImageVirtualSizeById = new Dictionary<string, long>(state.BaseImages.Count, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < state.BaseImages.Count; i++)
        {
            BaseImageRecord img = state.BaseImages[i];
            if (img.VirtualSizeBytes > 0)
            {
                baseImageVirtualSizeById[img.Id] = img.VirtualSizeBytes;
            }
        }

        for (int i = 0; i < state.Templates.Count; i++)
        {
            SoftwareTemplateRecord tpl = state.Templates[i];
            if (!string.IsNullOrWhiteSpace(tpl.BaseImageId)
                && baseImageVirtualSizeById.TryGetValue(tpl.BaseImageId, out long virtualBytes))
            {
                _baseImageVirtualBytesByTemplateId[tpl.Id] = virtualBytes;
            }
        }
    }

    private void PruneStaleMetricHistories(HashSet<string> activeRunningIds)
    {
        if (_metricsHistoryBySandboxId.Count == 0)
        {
            return;
        }

        List<string>? toRemove = null;
        foreach (string id in _metricsHistoryBySandboxId.Keys)
        {
            if (!activeRunningIds.Contains(id))
            {
                toRemove ??= [];
                toRemove.Add(id);
            }
        }

        if (toRemove is null)
        {
            return;
        }

        for (int i = 0; i < toRemove.Count; i++)
        {
            RemoveMetricsHistory(toRemove[i]);
        }
    }

    private void SyncStatusDashboardForSelection()
    {
        SandboxListItemViewModel? item = SelectedSandboxItem;
        if (item is null)
        {
            _latestSelectedMetrics = null;
            ResetLiveStatusReadouts();
            ResetStaticSummaryReadouts();
            NotifyStatusSectionProperties();
            return;
        }

        if (_latestSelectedMetrics is not null
            && (!string.Equals(_latestSelectedMetrics.SandboxId, item.Id, StringComparison.OrdinalIgnoreCase)
                || !item.IsRunning
                || item.IsRestarting))
        {
            _latestSelectedMetrics = null;
        }

        if (item.IsRunning)
        {
            ApplyRunningBaselineFromSelection(item);
        }
        else
        {
            RemoveMetricsHistory(item.Id);
            ResetLiveStatusReadouts();
            ApplyStaticSummaryFromSelection(item);
        }

        NotifyStatusSectionProperties();
    }

    private void ApplyRunningBaselineFromSelection(SandboxListItemViewModel item)
    {
        _runningById.TryGetValue(item.Id, out RunningSandboxInfo? runInfo);
        SandboxRuntimeMetrics? latest = _latestSelectedMetrics;

        int processorCount = latest?.ProcessorCount ?? Math.Max(1, item.Profile.Resources.ProcessorCount);
        int memoryLimitMb = latest?.MemoryLimitMb ?? Math.Max(512, item.Profile.Resources.MemoryLimitMb);
        DateTimeOffset? startedAtUtc = latest?.StartedAtUtc ?? runInfo?.StartedAtUtc;

        int trackedWindows = Math.Max(
            Math.Max(0, _railController.GetTrackedWindowCount(item.Id)),
            Math.Max(latest?.ActiveWindowCount ?? 0, runInfo?.ActiveWindowCount ?? 0));
        StatusWindowsDisplay = trackedWindows.ToString(CultureInfo.InvariantCulture);

        if (latest?.TotalOsProcessCount is int osProcs)
        {
            StatusProcessesDisplay = osProcs.ToString(CultureInfo.InvariantCulture);
        }
        else if (latest is not null && !latest.IsGuestMetricsSupported)
        {
            StatusProcessesDisplay = latest.ActiveProcessCount > 0
                ? latest.ActiveProcessCount.ToString(CultureInfo.InvariantCulture)
                : UnavailableMetricText;
        }
        else if (runInfo is { ActiveProcessCount: > 0 })
        {
            StatusProcessesDisplay = runInfo.ActiveProcessCount.ToString(CultureInfo.InvariantCulture);
        }
        else
        {
            StatusProcessesDisplay = UnavailableMetricText;
        }

        StatusConnectionsDisplay = latest?.ActiveNetworkConnections is int conns
            ? conns.ToString(CultureInfo.InvariantCulture)
            : ((runInfo?.NetworkMode ?? item.Profile.Network.Mode) == NetworkIsolationMode.AirGapped
                ? "0"
                : UnavailableMetricText);

        StatusUptimeDisplay = startedAtUtc.HasValue
            ? FormatUptimeDuration(DateTimeOffset.UtcNow - startedAtUtc.Value)
            : UnavailableMetricText;

        StatusCpuSecondaryText = Loc.FormatApp("Sandboxes.MetricCoresFormat", processorCount);
        StatusCpuPrimaryText = latest?.CpuPercent is double cpuPct
            ? string.Create(CultureInfo.InvariantCulture, $"{Math.Round(cpuPct):0}%")
            : UnavailableMetricText;

        double memLimitGb = memoryLimitMb / 1024.0;
        if (latest?.MemoryUsedBytes is ulong memUsed && latest.MemoryTotalBytes is ulong memTotal && memTotal > 0)
        {
            double pct = Math.Clamp((double)memUsed / memTotal * 100.0, 0.0, 100.0);
            StatusMemoryPrimaryText = FormatMemorySize(memUsed);
            StatusMemorySecondaryText = string.Create(
                CultureInfo.InvariantCulture,
                $"/ {FormatMemoryTotalCompact(memTotal)} ({Math.Round(pct):0}%)");
        }
        else
        {
            StatusMemoryPrimaryText = UnavailableMetricText;
            StatusMemorySecondaryText = string.Create(
                CultureInfo.InvariantCulture,
                $"/ {memLimitGb:0.#} GB");
        }

        NetworkIsolationMode effectiveNetMode = runInfo?.NetworkMode ?? item.Profile.Network.Mode;
        if (effectiveNetMode == NetworkIsolationMode.AirGapped)
        {
            StatusNetworkPrimaryText = "↓ 0 B/s";
            StatusNetworkSecondaryText = "↑ 0 B/s";
        }
        else if (latest?.NetworkRxBytesPerSec is double rxRate && latest.NetworkTxBytesPerSec is double txRate)
        {
            StatusNetworkPrimaryText = $"↓ {FormatTransferRate(rxRate)}";
            StatusNetworkSecondaryText = $"↑ {FormatTransferRate(txRate)}";
        }
        else
        {
            StatusNetworkPrimaryText = UnavailableMetricText;
            StatusNetworkSecondaryText = string.Empty;
        }

        long activeDiskBytes = latest?.ActiveVhdxBytes is > 0
            ? latest.ActiveVhdxBytes
            : (item.Profile.FileSizeBytes ?? 0L);
        StatusDiskPrimaryText = activeDiskBytes > 0
            ? FormatStorageBytes(activeDiskBytes)
            : UnavailableMetricText;

        if (latest?.DiskReadBytesPerSec is double readRate && latest.DiskWriteBytesPerSec is double writeRate)
        {
            StatusDiskSecondaryText = Loc.FormatApp("Sandboxes.MetricIoRateFormat", FormatTransferRate(readRate + writeRate));
        }
        else
        {
            StatusDiskSecondaryText = string.Empty;
        }

        // Bottom quiet environment strip
        if (latest?.GuestDiskFreeBytes is ulong guestFree && latest.GuestDiskTotalBytes is > 0)
        {
            HasStatusGuestDiskFree = true;
            StatusGuestDiskFreeText = Loc.FormatApp("Sandboxes.MetricFreeSpaceFormat", FormatStorageBytes((long)Math.Min(guestFree, (ulong)long.MaxValue)));
        }
        else
        {
            HasStatusGuestDiskFree = false;
            StatusGuestDiskFreeText = string.Empty;
        }

        StatusNetworkEnvIcon = FormatNetworkModeIcon(effectiveNetMode);
        StatusNetworkEnvText = FormatNetworkModeShortName(effectiveNetMode);

        bool gpuActive = runInfo is not null ? runInfo.HasGpuPv : item.HasGpuPv;
        StatusGpuEnvText = gpuActive ? Loc.Instance.SandboxesMetricGpuEnabled : Loc.Instance.SandboxesMetricGpuDisabled;

        int sharedCount = (runInfo?.ActiveSharedFolders?.Count ?? item.Profile.SharedFolders.Count)
            + (runInfo?.ActiveSessionMounts?.Count ?? 0);
        StatusSharesEnvText = sharedCount > 0
            ? Loc.FormatApp("Sandboxes.MetricSharedFoldersFormat", sharedCount)
            : Loc.Instance.SandboxesMetricNoSharedFolders;

        if (_metricsHistoryBySandboxId.TryGetValue(item.Id, out SandboxMetricsHistory? history))
        {
            TouchMetricsHistoryLru(item.Id);
            BindSparklineSeries(history);
        }
        else
        {
            ClearSparklineSeries();
        }
    }

    private void ApplyRuntimeMetricsSample(SandboxRuntimeMetrics metrics)
    {
        RunOnUiThread(() =>
        {
            SandboxListItemViewModel? selected = SelectedSandboxItem;
            if (selected is null
                || !string.Equals(selected.Id, metrics.SandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            _latestSelectedMetrics = metrics;

            if (!metrics.IsRunning)
            {
                _latestSelectedMetrics = null;
                RemoveMetricsHistory(metrics.SandboxId);
                if (selected.IsRunning)
                {
                    ApplyRunningBaselineFromSelection(selected);
                }
                else
                {
                    ResetLiveStatusReadouts();
                    ApplyStaticSummaryFromSelection(selected);
                }

                NotifyStatusSectionProperties();
                return;
            }

            SandboxMetricsHistory history = GetOrCreateMetricsHistory(metrics.SandboxId, metrics.StartedAtUtc, metrics.SampledAtUtc);

            if (metrics.CpuPercent is double cpuPct)
            {
                history.AppendCpu(Math.Clamp(cpuPct, 0.0, 100.0));
            }

            if (metrics.MemoryUsedBytes is ulong memUsed && metrics.MemoryTotalBytes is ulong memTotal && memTotal > 0)
            {
                history.AppendMemoryPercent(Math.Clamp((double)memUsed / memTotal * 100.0, 0.0, 100.0));
            }

            if (metrics.NetworkRxBytesPerSec is double rx && metrics.NetworkTxBytesPerSec is double tx)
            {
                history.AppendNetwork(Math.Max(0.0, rx), Math.Max(0.0, tx));
            }

            if (metrics.DiskReadBytesPerSec is double dr && metrics.DiskWriteBytesPerSec is double dw)
            {
                history.AppendDiskIo(Math.Max(0.0, dr + dw));
            }

            history.LastSampleUtc = metrics.SampledAtUtc;
            ApplyRunningBaselineFromSelection(selected);
            NotifyStatusSectionProperties();
        });
    }

    private void ApplyStaticSummaryFromSelection(SandboxListItemViewModel item)
    {
        SandboxProfile profile = item.Profile;
        long diffBytes = Math.Max(0L, profile.FileSizeBytes ?? 0L);

        long snapshotsBytes = 0L;
        for (int i = 0; i < profile.Snapshots.Count; i++)
        {
            long s = profile.Snapshots[i].FileSizeBytes ?? 0L;
            if (s > 0)
            {
                snapshotsBytes += s;
            }
        }

        long savedStateBytes = item.HasSavedState
            ? Math.Max(0L, profile.SavedStateFileSizeBytes ?? 0L)
            : 0L;

        long totalBytes = diffBytes + snapshotsBytes + savedStateBytes;
        StaticDiskTotalText = totalBytes > 0 ? FormatStorageBytes(totalBytes) : UnavailableMetricText;
        StaticSandboxDiskSizeText = diffBytes > 0 ? FormatStorageBytes(diffBytes) : "0 B";

        HasStaticSnapshotsStorage = profile.Snapshots.Count > 0 && snapshotsBytes > 0;
        StaticSnapshotsStorageLabel = Loc.FormatApp("Sandboxes.StaticSnapshotsLabel", profile.Snapshots.Count);
        StaticSnapshotsSizeText = FormatStorageBytes(snapshotsBytes);

        HasStaticSavedStateStorage = item.HasSavedState && savedStateBytes > 0;
        StaticSavedStateSizeText = FormatStorageBytes(savedStateBytes);

        if (item.HasSavedState)
        {
            StaticDiskSubtitleText = Loc.Instance.SandboxesStaticIncludesSavedState;
        }
        else if (profile.Snapshots.Count > 0)
        {
            StaticDiskSubtitleText = Loc.FormatApp("Sandboxes.StaticSnapshotsLabel", profile.Snapshots.Count);
        }
        else
        {
            StaticDiskSubtitleText = Loc.Instance.SandboxesStaticSandboxDiskLabel;
        }

        if (totalBytes > 0)
        {
            StaticDiskDiffRatio = (double)diffBytes / totalBytes;
            StaticDiskSnapshotsRatio = (double)snapshotsBytes / totalBytes;
            StaticDiskSavedStateRatio = (double)savedStateBytes / totalBytes;
        }
        else
        {
            StaticDiskDiffRatio = 0.0;
            StaticDiskSnapshotsRatio = 0.0;
            StaticDiskSavedStateRatio = 0.0;
        }

        if (!string.IsNullOrWhiteSpace(profile.TemplateId)
            && _baseImageVirtualBytesByTemplateId.TryGetValue(profile.TemplateId, out long virtualCapBytes)
            && virtualCapBytes > 0)
        {
            HasStaticDiskCapacity = true;
            StaticDiskCapacityText = Loc.FormatApp("Sandboxes.StaticDiskCapacityFormat", FormatStorageBytes(virtualCapBytes));
        }
        else
        {
            HasStaticDiskCapacity = false;
            StaticDiskCapacityText = string.Empty;
        }

        int cores = Math.Max(1, profile.Resources.ProcessorCount);
        double ramGb = Math.Max(512, profile.Resources.MemoryLimitMb) / 1024.0;
        StaticQuotaPrimaryText = string.Create(
            CultureInfo.InvariantCulture,
            $"{Loc.FormatApp("Sandboxes.MetricCoresFormat", cores)} / {ramGb:0.#} GB");

        string memMode = profile.Resources.AllowMemoryOvercommit
            ? Loc.Instance.SandboxesStaticDynamicMemoryOn
            : Loc.Instance.SandboxesStaticFixedMemory;
        string gpuMode = profile.Gpu.Mode != GpuMode.Disabled
            ? Loc.Instance.SandboxesMetricGpuEnabled
            : Loc.Instance.SandboxesMetricGpuDisabled;
        StaticQuotaSubtitleText = $"{memMode}, {gpuMode}";

        if (profile.LastUsedAtUtc > DateTimeOffset.MinValue.AddDays(1))
        {
            StaticLastActivePrimaryText = FormatRelativeOrShortTimestamp(profile.LastUsedAtUtc);
        }
        else
        {
            StaticLastActivePrimaryText = Loc.Instance.SandboxesStaticNeverUsed;
        }

        StaticLastActiveSubtitleText = FormatNetworkModeShortName(profile.Network.Mode);
    }

    private void ResetLiveStatusReadouts()
    {
        StatusProcessesDisplay = UnavailableMetricText;
        StatusWindowsDisplay = "0";
        StatusConnectionsDisplay = UnavailableMetricText;
        StatusUptimeDisplay = UnavailableMetricText;
        StatusCpuPrimaryText = UnavailableMetricText;
        StatusCpuSecondaryText = string.Empty;
        StatusMemoryPrimaryText = UnavailableMetricText;
        StatusMemorySecondaryText = string.Empty;
        StatusNetworkPrimaryText = UnavailableMetricText;
        StatusNetworkSecondaryText = string.Empty;
        StatusDiskPrimaryText = UnavailableMetricText;
        StatusDiskSecondaryText = string.Empty;
        HasStatusGuestDiskFree = false;
        StatusGuestDiskFreeText = string.Empty;
        StatusNetworkEnvText = string.Empty;
        StatusGpuEnvText = string.Empty;
        StatusSharesEnvText = string.Empty;
        ClearSparklineSeries();
    }

    private void ResetStaticSummaryReadouts()
    {
        StaticDiskTotalText = UnavailableMetricText;
        StaticDiskSubtitleText = string.Empty;
        StaticQuotaPrimaryText = UnavailableMetricText;
        StaticQuotaSubtitleText = string.Empty;
        StaticLastActivePrimaryText = UnavailableMetricText;
        StaticLastActiveSubtitleText = string.Empty;
        HasStaticDiskCapacity = false;
        StaticDiskCapacityText = string.Empty;
        StaticDiskDiffRatio = 0.0;
        StaticDiskSnapshotsRatio = 0.0;
        StaticDiskSavedStateRatio = 0.0;
        StaticSandboxDiskSizeText = UnavailableMetricText;
        HasStaticSnapshotsStorage = false;
        StaticSnapshotsStorageLabel = string.Empty;
        StaticSnapshotsSizeText = string.Empty;
        HasStaticSavedStateStorage = false;
        StaticSavedStateSizeText = string.Empty;
    }

    private void BindSparklineSeries(SandboxMetricsHistory history)
    {
        if (ReferenceEquals(_boundSparklineHistory, history)
            && _boundSparklineHistoryVersion == history.MutationVersion)
        {
            return;
        }

        _boundSparklineHistory = history;
        _boundSparklineHistoryVersion = history.MutationVersion;
        StatusCpuSeries = history.CpuSnapshot;
        StatusMemoryPercentSeries = history.MemoryPercentSnapshot;
        StatusNetworkRxSeries = history.NetworkRxSnapshot;
        StatusNetworkTxSeries = history.NetworkTxSnapshot;
        StatusDiskIoSeries = history.DiskIoSnapshot;
        StatusSparklineDataVersion = Interlocked.Increment(ref _sparklineDataVersionCounter);
    }

    private void ClearSparklineSeries()
    {
        if (_boundSparklineHistory is null
            && _boundSparklineHistoryVersion == 0
            && ReferenceEquals(StatusCpuSeries, s_emptySeries))
        {
            return;
        }

        _boundSparklineHistory = null;
        _boundSparklineHistoryVersion = 0;
        StatusCpuSeries = s_emptySeries;
        StatusMemoryPercentSeries = s_emptySeries;
        StatusNetworkRxSeries = s_emptySeries;
        StatusNetworkTxSeries = s_emptySeries;
        StatusDiskIoSeries = s_emptySeries;
        StatusSparklineDataVersion = Interlocked.Increment(ref _sparklineDataVersionCounter);
    }

    private void NotifyStatusSectionProperties()
    {
        OnPropertyChanged(nameof(ShowStatusLiveDashboard));
        OnPropertyChanged(nameof(ShowStatusStaticSummary));
        OnPropertyChanged(nameof(IsSelectedSandboxLiveMetricsEligible));
        OnPropertyChanged(nameof(StatusSectionTitle));
    }

    private void RefreshLocalizedStatusMetricsText()
    {
        SyncStatusDashboardForSelection();
    }

    private SandboxMetricsHistory GetOrCreateMetricsHistory(
        string sandboxId,
        DateTimeOffset? startedAtUtc,
        DateTimeOffset sampledAtUtc)
    {
        if (_metricsHistoryBySandboxId.TryGetValue(sandboxId, out SandboxMetricsHistory? existing))
        {
            bool restarted = existing.StartedAtUtc != startedAtUtc;
            bool gapExceeded = existing.LastSampleUtc != default
                && (sampledAtUtc - existing.LastSampleUtc) > s_maxMetricHistoryGap;

            if (restarted || gapExceeded)
            {
                existing.Reset(startedAtUtc);
            }

            TouchMetricsHistoryLru(sandboxId);
            return existing;
        }

        if (_metricsHistoryBySandboxId.Count >= MaxCachedMetricHistories
            && _metricsHistoryLru.Last is { } oldestNode)
        {
            RemoveMetricsHistory(oldestNode.Value);
        }

        var created = new SandboxMetricsHistory(startedAtUtc);
        _metricsHistoryBySandboxId[sandboxId] = created;
        _metricsHistoryLru.AddFirst(sandboxId);
        return created;
    }

    private void TouchMetricsHistoryLru(string sandboxId)
    {
        LinkedListNode<string>? node = _metricsHistoryLru.First;
        while (node is not null)
        {
            if (string.Equals(node.Value, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                if (!ReferenceEquals(node, _metricsHistoryLru.First))
                {
                    _metricsHistoryLru.Remove(node);
                    _metricsHistoryLru.AddFirst(node);
                }

                return;
            }

            node = node.Next;
        }
    }

    private void RemoveMetricsHistory(string sandboxId)
    {
        if (!_metricsHistoryBySandboxId.Remove(sandboxId))
        {
            return;
        }

        LinkedListNode<string>? node = _metricsHistoryLru.First;
        while (node is not null)
        {
            if (string.Equals(node.Value, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                _metricsHistoryLru.Remove(node);
                return;
            }

            node = node.Next;
        }
    }

    // ---------- Formatting Helpers (Zero Middots, Zero Jargon) ----------

    private static string FormatHoverRelativeTime(int secondsAgo)
    {
        return secondsAgo <= 0
            ? Loc.Instance.SandboxesHoverJustNow
            : Loc.FormatApp("Sandboxes.HoverSecondsAgoFormat", secondsAgo);
    }

    private static string FormatCpuHoverReadout(double value, double? _, int secondsAgo)
    {
        return string.Create(
            CultureInfo.InvariantCulture,
            $"{Math.Round(value):0}% ({FormatHoverRelativeTime(secondsAgo)})");
    }

    private static string FormatMemoryHoverReadout(double value, double? _, int secondsAgo)
    {
        return string.Create(
            CultureInfo.InvariantCulture,
            $"{Math.Round(value):0}% ({FormatHoverRelativeTime(secondsAgo)})");
    }

    private static string FormatNetworkHoverReadout(double rxBytesPerSec, double? txBytesPerSec, int secondsAgo)
    {
        string txPart = txBytesPerSec.HasValue ? $" ↑{FormatTransferRate(txBytesPerSec.Value)}" : string.Empty;
        return $"↓{FormatTransferRate(rxBytesPerSec)}{txPart} ({FormatHoverRelativeTime(secondsAgo)})";
    }

    private static string FormatDiskHoverReadout(double ioBytesPerSec, double? _, int secondsAgo)
    {
        return $"{FormatTransferRate(ioBytesPerSec)} ({FormatHoverRelativeTime(secondsAgo)})";
    }

    private static string FormatUptimeDuration(TimeSpan elapsed)
    {
        if (elapsed < TimeSpan.Zero)
        {
            elapsed = TimeSpan.Zero;
        }

        if (elapsed.TotalDays >= 1.0)
        {
            return string.Create(CultureInfo.InvariantCulture, $"{(int)elapsed.TotalDays}d {elapsed.Hours:D2}h");
        }

        if (elapsed.TotalHours >= 1.0)
        {
            return string.Create(CultureInfo.InvariantCulture, $"{(int)elapsed.TotalHours}h {elapsed.Minutes:D2}m");
        }

        if (elapsed.TotalMinutes >= 1.0)
        {
            return string.Create(CultureInfo.InvariantCulture, $"{elapsed.Minutes}m {elapsed.Seconds:D2}s");
        }

        return string.Create(CultureInfo.InvariantCulture, $"{elapsed.Seconds}s");
    }

    private static string FormatRelativeOrShortTimestamp(DateTimeOffset utcTimestamp)
    {
        DateTimeOffset nowLocal = DateTimeOffset.Now;
        DateTimeOffset local = utcTimestamp.ToLocalTime();
        TimeSpan age = nowLocal - local;

        if (age < TimeSpan.FromMinutes(1))
        {
            return Loc.GetApp("Inspector.OverviewTimeJustNow");
        }

        if (age < TimeSpan.FromHours(1))
        {
            return Loc.FormatApp("Inspector.OverviewTimeMinutesAgoFormat", Math.Max(1, (int)age.TotalMinutes));
        }

        string timeStr = local.ToString("HH:mm", CultureInfo.InvariantCulture);
        if (local.Date == nowLocal.Date)
        {
            return Loc.FormatApp("Inspector.OverviewTimeTodayFormat", timeStr);
        }

        if (local.Date == nowLocal.Date.AddDays(-1))
        {
            return Loc.FormatApp("Inspector.OverviewTimeYesterdayFormat", timeStr);
        }

        return local.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
    }

    private static string FormatMemoryTotalCompact(ulong bytes)
    {
        const double gib = 1024.0 * 1024.0 * 1024.0;
        const double mib = 1024.0 * 1024.0;

        if (bytes >= gib)
        {
            double gb = bytes / gib;
            double rounded = Math.Round(gb);
            return Math.Abs(gb - rounded) < 0.05
                ? string.Create(CultureInfo.InvariantCulture, $"{rounded:0} GB")
                : string.Create(CultureInfo.InvariantCulture, $"{gb:0.#} GB");
        }

        return string.Create(CultureInfo.InvariantCulture, $"{bytes / mib:0} MB");
    }

    private static string FormatMemorySize(ulong bytes)
    {
        const double gib = 1024.0 * 1024.0 * 1024.0;
        const double mib = 1024.0 * 1024.0;

        if (bytes >= gib)
        {
            double gb = bytes / gib;
            return gb >= 10.0
                ? string.Create(CultureInfo.InvariantCulture, $"{gb:0.0} GB")
                : string.Create(CultureInfo.InvariantCulture, $"{gb:0.00} GB");
        }

        return string.Create(CultureInfo.InvariantCulture, $"{bytes / mib:0} MB");
    }

    private static string FormatStorageBytes(long bytes)
    {
        if (bytes <= 0)
        {
            return "0 B";
        }

        const double gib = 1024.0 * 1024.0 * 1024.0;
        const double mib = 1024.0 * 1024.0;
        const double kib = 1024.0;

        if (bytes >= gib)
        {
            double gb = bytes / gib;
            return gb >= 100.0
                ? string.Create(CultureInfo.InvariantCulture, $"{gb:0} GB")
                : (gb >= 10.0
                    ? string.Create(CultureInfo.InvariantCulture, $"{gb:0.0} GB")
                    : string.Create(CultureInfo.InvariantCulture, $"{gb:0.00} GB"));
        }

        if (bytes >= mib)
        {
            return string.Create(CultureInfo.InvariantCulture, $"{bytes / mib:0.#} MB");
        }

        if (bytes >= kib)
        {
            return string.Create(CultureInfo.InvariantCulture, $"{bytes / kib:0} KB");
        }

        return string.Create(CultureInfo.InvariantCulture, $"{bytes} B");
    }

    private static string FormatTransferRate(double bytesPerSec)
    {
        if (!double.IsFinite(bytesPerSec) || bytesPerSec <= 0.0)
        {
            return "0 B/s";
        }

        const double mb = 1024.0 * 1024.0;
        const double kb = 1024.0;

        if (bytesPerSec >= mb)
        {
            double m = bytesPerSec / mb;
            return m >= 100.0
                ? string.Create(CultureInfo.InvariantCulture, $"{m:0} MB/s")
                : string.Create(CultureInfo.InvariantCulture, $"{m:0.0} MB/s");
        }

        if (bytesPerSec >= kb)
        {
            return string.Create(CultureInfo.InvariantCulture, $"{bytesPerSec / kb:0} KB/s");
        }

        return string.Create(CultureInfo.InvariantCulture, $"{bytesPerSec:0} B/s");
    }

    private static IconKind FormatNetworkModeIcon(NetworkIsolationMode mode)
    {
        return mode switch
        {
            NetworkIsolationMode.AirGapped => IconKind.Ban,
            NetworkIsolationMode.InternetOnly => IconKind.Globe,
            NetworkIsolationMode.StandardNat => IconKind.Sliders,
            NetworkIsolationMode.Transparent => IconKind.Network,
            NetworkIsolationMode.VpnTunnel => IconKind.Lock,
            _ => IconKind.Globe,
        };
    }

    private static string FormatNetworkModeShortName(NetworkIsolationMode mode)
    {
        return mode switch
        {
            NetworkIsolationMode.AirGapped => Loc.Instance.NetworkModeAirGappedShort,
            NetworkIsolationMode.InternetOnly => Loc.Instance.NetworkModeInternetOnlyShort,
            NetworkIsolationMode.StandardNat => Loc.Instance.NetworkModeStandardNatShort,
            NetworkIsolationMode.Transparent => Loc.Instance.NetworkModeTransparentShort,
            NetworkIsolationMode.VpnTunnel => Loc.Instance.NetworkModeVpnTunnelShort,
            _ => Loc.Instance.NetworkModeInternetOnlyShort,
        };
    }

    private sealed class ActiveRuntimeMetricsRequest(string sandboxId, CancellationTokenSource cts)
    {
        public string SandboxId { get; } = sandboxId;

        public CancellationTokenSource Cts { get; } = cts;
    }

    private sealed class SandboxMetricsHistory
    {
        private readonly List<double> _cpu = new(MaxSparklineSamples);
        private readonly List<double> _memoryPercent = new(MaxSparklineSamples);
        private readonly List<double> _networkRx = new(MaxSparklineSamples);
        private readonly List<double> _networkTx = new(MaxSparklineSamples);
        private readonly List<double> _diskIo = new(MaxSparklineSamples);

        public SandboxMetricsHistory(DateTimeOffset? startedAtUtc)
        {
            StartedAtUtc = startedAtUtc;
        }

        public DateTimeOffset? StartedAtUtc { get; private set; }

        public DateTimeOffset LastSampleUtc { get; set; }

        public long MutationVersion { get; private set; }

        public IReadOnlyList<double> CpuSnapshot => _cpu;

        public IReadOnlyList<double> MemoryPercentSnapshot => _memoryPercent;

        public IReadOnlyList<double> NetworkRxSnapshot => _networkRx;

        public IReadOnlyList<double> NetworkTxSnapshot => _networkTx;

        public IReadOnlyList<double> DiskIoSnapshot => _diskIo;

        public void Reset(DateTimeOffset? startedAtUtc)
        {
            StartedAtUtc = startedAtUtc;
            LastSampleUtc = default;
            _cpu.Clear();
            _memoryPercent.Clear();
            _networkRx.Clear();
            _networkTx.Clear();
            _diskIo.Clear();
            MutationVersion++;
        }

        public void AppendCpu(double value)
        {
            AppendBounded(_cpu, value);
            MutationVersion++;
        }

        public void AppendMemoryPercent(double value)
        {
            AppendBounded(_memoryPercent, value);
            MutationVersion++;
        }

        public void AppendNetwork(double rx, double tx)
        {
            AppendBounded(_networkRx, rx);
            AppendBounded(_networkTx, tx);
            MutationVersion++;
        }

        public void AppendDiskIo(double io)
        {
            AppendBounded(_diskIo, io);
            MutationVersion++;
        }

        private static void AppendBounded(List<double> target, double value)
        {
            if (target.Count >= MaxSparklineSamples)
            {
                target.RemoveAt(0);
            }

            target.Add(value);
        }
    }
}
