using Sandvisor.App.Tray;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Updates;

namespace Sandvisor.App.Services;

public interface IUpdateClientService : IDisposable
{
    event Action<UpdateStateSnapshot>? StateChanged;

    UpdateStateSnapshot CurrentSnapshot { get; }

    Task<UpdateStateSnapshot> RefreshStatusAsync(CancellationToken cancellationToken = default);

    Task<UpdateStateSnapshot> EnsureReleaseNotesLoadedAsync(CancellationToken cancellationToken = default);

    Task<UpdateStateSnapshot> CheckForUpdatesAsync(
        bool isManual = true,
        bool skipAutoDownload = false,
        CancellationToken cancellationToken = default);

    Task<UpdateStateSnapshot> DownloadUpdateAsync(CancellationToken cancellationToken = default);

    Task CancelDownloadAsync(CancellationToken cancellationToken = default);

    Task<UpdateStateSnapshot> SkipUpdateAsync(CancellationToken cancellationToken = default);

    Task<UpdateStateSnapshot> UpdatePreferencesAsync(
        UpdateChannel? channel = null,
        bool? autoCheckEnabled = null,
        bool? autoDownloadEnabled = null,
        CancellationToken cancellationToken = default);

    Task<UpdateApplyLaunchResult> ApplyStagedUpdateAndRestartAsync(
        string? language,
        string? theme,
        CancellationToken cancellationToken = default);

    void ClearJustUpdatedFlag();
}

/// <summary>
/// UI-side proxy forwarding update actions over <see cref="TrayHostBridgeClient"/> to the
/// singleton <see cref="UpdateCoordinator"/> hosted in <see cref="TrayDaemonHost"/>.
/// </summary>
internal sealed class TrayBridgeUpdateClientService : IUpdateClientService
{
    private readonly TrayHostBridgeClient _bridgeClient;
    private readonly Lock _lock = new();
    private UpdateStateSnapshot _currentSnapshot;
    private bool _hasAuthoritativeSnapshot;
    private bool _disposed;

    public event Action<UpdateStateSnapshot>? StateChanged;

    public TrayBridgeUpdateClientService(TrayHostBridgeClient bridgeClient, string currentVersion)
    {
        ArgumentNullException.ThrowIfNull(bridgeClient);
        _bridgeClient = bridgeClient;
        _currentSnapshot = new UpdateStateSnapshot(
            Phase: UpdatePhase.Idle,
            Channel: UpdateChannel.Stable,
            AutoCheckEnabled: true,
            AutoDownloadEnabled: true,
            CurrentVersion: currentVersion);
        _bridgeClient.UpdateStateChanged += OnBridgeUpdateStateChanged;
    }

    public UpdateStateSnapshot CurrentSnapshot
    {
        get
        {
            lock (_lock)
            {
                return _currentSnapshot;
            }
        }
    }

    public async Task<UpdateStateSnapshot> RefreshStatusAsync(CancellationToken cancellationToken = default)
    {
        TrayBridgeResponse resp = await _bridgeClient.SendRequestAsync(
            new TrayBridgeRequest(Guid.NewGuid().ToString("N"), TrayBridgeCommands.GetUpdateStatus),
            cancellationToken).ConfigureAwait(false);
        return ApplySnapshotFromResponse(resp);
    }

    public async Task<UpdateStateSnapshot> EnsureReleaseNotesLoadedAsync(CancellationToken cancellationToken = default)
    {
        TrayBridgeResponse resp = await _bridgeClient.SendRequestAsync(
            new TrayBridgeRequest(Guid.NewGuid().ToString("N"), TrayBridgeCommands.EnsureReleaseNotesLoaded),
            cancellationToken).ConfigureAwait(false);

        if (!resp.Success || resp.UpdateState is null)
        {
            return CurrentSnapshot;
        }

        UpdateStateSnapshot? mergedToNotify = null;
        UpdateStateSnapshot result;
        lock (_lock)
        {
            if (!_hasAuthoritativeSnapshot)
            {
                _hasAuthoritativeSnapshot = true;
                _currentSnapshot = resp.UpdateState;
                mergedToNotify = _currentSnapshot;
            }
            else if (!string.IsNullOrWhiteSpace(resp.UpdateState.TargetVersion)
                && string.Equals(_currentSnapshot.TargetVersion, resp.UpdateState.TargetVersion, StringComparison.OrdinalIgnoreCase))
            {
                // Merge only ReleaseNotes / PublishedAtUtc so an older bridge response can never
                // regress a newer Phase / DownloadedBytes / ProgressPercent push event.
                string? nextNotes = string.IsNullOrWhiteSpace(_currentSnapshot.ReleaseNotes)
                    ? resp.UpdateState.ReleaseNotes
                    : _currentSnapshot.ReleaseNotes;
                DateTimeOffset? nextPublishedAt = _currentSnapshot.PublishedAtUtc ?? resp.UpdateState.PublishedAtUtc;
                if (!string.Equals(nextNotes, _currentSnapshot.ReleaseNotes, StringComparison.Ordinal)
                    || nextPublishedAt != _currentSnapshot.PublishedAtUtc)
                {
                    _currentSnapshot = _currentSnapshot with
                    {
                        ReleaseNotes = nextNotes,
                        PublishedAtUtc = nextPublishedAt,
                    };
                    mergedToNotify = _currentSnapshot;
                }
            }

            result = _currentSnapshot;
        }

        if (mergedToNotify is not null)
        {
            StateChanged?.Invoke(mergedToNotify);
        }

        return result;
    }

    public async Task<UpdateStateSnapshot> CheckForUpdatesAsync(
        bool isManual = true,
        bool skipAutoDownload = false,
        CancellationToken cancellationToken = default)
    {
        TrayBridgeResponse resp = await _bridgeClient.SendRequestAsync(
            new TrayBridgeRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: TrayBridgeCommands.CheckForUpdates,
                IsManualCheck: isManual ? null : false,
                SkipAutoDownload: skipAutoDownload ? true : null),
            cancellationToken).ConfigureAwait(false);
        return ApplySnapshotFromResponse(resp);
    }

    public async Task<UpdateStateSnapshot> DownloadUpdateAsync(CancellationToken cancellationToken = default)
    {
        TrayBridgeResponse resp = await _bridgeClient.SendRequestAsync(
            new TrayBridgeRequest(Guid.NewGuid().ToString("N"), TrayBridgeCommands.DownloadUpdate),
            cancellationToken).ConfigureAwait(false);
        return ApplySnapshotFromResponse(resp);
    }

    public async Task CancelDownloadAsync(CancellationToken cancellationToken = default)
    {
        _ = await _bridgeClient.SendRequestAsync(
            new TrayBridgeRequest(Guid.NewGuid().ToString("N"), TrayBridgeCommands.CancelUpdateDownload),
            cancellationToken).ConfigureAwait(false);
    }

    public async Task<UpdateStateSnapshot> SkipUpdateAsync(CancellationToken cancellationToken = default)
    {
        TrayBridgeResponse resp = await _bridgeClient.SendRequestAsync(
            new TrayBridgeRequest(Guid.NewGuid().ToString("N"), TrayBridgeCommands.SkipUpdateVersion),
            cancellationToken).ConfigureAwait(false);
        return ApplySnapshotFromResponse(resp);
    }

    public async Task<UpdateStateSnapshot> UpdatePreferencesAsync(
        UpdateChannel? channel = null,
        bool? autoCheckEnabled = null,
        bool? autoDownloadEnabled = null,
        CancellationToken cancellationToken = default)
    {
        TrayBridgeResponse resp = await _bridgeClient.SendRequestAsync(
            new TrayBridgeRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: TrayBridgeCommands.SetUpdatePreferences,
                UpdateChannel: channel,
                AutoCheckUpdates: autoCheckEnabled,
                AutoDownloadUpdates: autoDownloadEnabled),
            cancellationToken).ConfigureAwait(false);
        return ApplySnapshotFromResponse(resp);
    }

    public async Task<UpdateApplyLaunchResult> ApplyStagedUpdateAndRestartAsync(
        string? language,
        string? theme,
        CancellationToken cancellationToken = default)
    {
        // Transfer the foreground UI window's activation right to TrayDaemonHost before it triggers
        // UAC elevation and launches Sandvisor-Setup.exe --update.
        _ = _bridgeClient.TryAllowSetForegroundWindowForServer();

        TrayBridgeResponse resp = await _bridgeClient.SendRequestAsync(
            new TrayBridgeRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: TrayBridgeCommands.ApplyUpdateAndShutdown,
                UiLanguage: language,
                UiTheme: theme),
            cancellationToken).ConfigureAwait(false);

        if (resp.UpdateState is not null)
        {
            UpdateSnapshotAndNotify(resp.UpdateState);
        }

        UpdateApplyLaunchResult result = resp.UpdateApplyStatus.HasValue
            ? new UpdateApplyLaunchResult((UpdateApplyLaunchStatus)resp.UpdateApplyStatus.Value, resp.ErrorMessage)
            : resp.Success
                ? new UpdateApplyLaunchResult(UpdateApplyLaunchStatus.Launched)
                : new UpdateApplyLaunchResult(UpdateApplyLaunchStatus.Failed, resp.ErrorMessage);

        if (result.Status == UpdateApplyLaunchStatus.Launched)
        {
            // UAC dismissal just returned foreground focus to this --ui window before shutdown begins;
            // grant foreground activation so UpdateProgressWindow opens in front after MainWindow closes.
            _ = ForegroundWindowHelper.TryAllowAnySetForegroundWindow();
        }

        return result;
    }

    public void ClearJustUpdatedFlag()
    {
        UpdateStateSnapshot? updated = null;
        lock (_lock)
        {
            _hasAuthoritativeSnapshot = true;
            if (_currentSnapshot.JustUpdatedFromVersion is not null)
            {
                _currentSnapshot = _currentSnapshot with { JustUpdatedFromVersion = null };
                updated = _currentSnapshot;
            }
        }

        if (updated is not null)
        {
            StateChanged?.Invoke(updated);
            if (_bridgeClient.IsConnected)
            {
                _ = _bridgeClient.SendRequestAsync(
                    new TrayBridgeRequest(Guid.NewGuid().ToString("N"), TrayBridgeCommands.ClearJustUpdatedFlag));
            }
        }
    }

    internal void TrySeedSnapshot(UpdateStateSnapshot? snapshot)
    {
        if (snapshot is null || _disposed)
        {
            return;
        }

        lock (_lock)
        {
            if (_hasAuthoritativeSnapshot)
            {
                return;
            }

            _currentSnapshot = snapshot;
        }

        StateChanged?.Invoke(snapshot);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _bridgeClient.UpdateStateChanged -= OnBridgeUpdateStateChanged;
    }

    private void OnBridgeUpdateStateChanged(UpdateStateSnapshot snapshot)
    {
        UpdateSnapshotAndNotify(snapshot);
    }

    private UpdateStateSnapshot ApplySnapshotFromResponse(TrayBridgeResponse resp)
    {
        if (resp.Success && resp.UpdateState is not null)
        {
            UpdateSnapshotAndNotify(resp.UpdateState);
            return resp.UpdateState;
        }

        return CurrentSnapshot;
    }

    private void UpdateSnapshotAndNotify(UpdateStateSnapshot snapshot)
    {
        lock (_lock)
        {
            _hasAuthoritativeSnapshot = true;
            _currentSnapshot = snapshot;
        }

        StateChanged?.Invoke(snapshot);
    }
}

/// <summary>
/// Direct local adapter used when <c>Sandvisor.App</c> runs standalone without a tray daemon bridge
/// (development runs and headless UI integration tests).
/// </summary>
public sealed class LocalUpdateClientService : IUpdateClientService
{
    private readonly UpdateCoordinator _coordinator;
    private readonly bool _ownsCoordinator;
    private bool _disposed;

    public event Action<UpdateStateSnapshot>? StateChanged;

    public LocalUpdateClientService(UpdateCoordinator coordinator, bool ownsCoordinator = true)
    {
        ArgumentNullException.ThrowIfNull(coordinator);
        _coordinator = coordinator;
        _ownsCoordinator = ownsCoordinator;
        _coordinator.StateChanged += OnCoordinatorStateChanged;
    }

    public UpdateStateSnapshot CurrentSnapshot => _coordinator.CurrentSnapshot;

    public Task<UpdateStateSnapshot> RefreshStatusAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(_coordinator.CurrentSnapshot);

    public Task<UpdateStateSnapshot> EnsureReleaseNotesLoadedAsync(CancellationToken cancellationToken = default) =>
        _coordinator.EnsureReleaseNotesLoadedAsync(cancellationToken);

    public Task<UpdateStateSnapshot> CheckForUpdatesAsync(
        bool isManual = true,
        bool skipAutoDownload = false,
        CancellationToken cancellationToken = default) =>
        _coordinator.CheckForUpdatesAsync(
            isManual: isManual,
            skipAutoDownload: skipAutoDownload,
            cancellationToken: cancellationToken);

    public Task<UpdateStateSnapshot> DownloadUpdateAsync(CancellationToken cancellationToken = default) =>
        _coordinator.DownloadCurrentUpdateAsync(isBackground: false, cancellationToken);

    public Task CancelDownloadAsync(CancellationToken cancellationToken = default)
    {
        _coordinator.CancelDownload();
        return Task.CompletedTask;
    }

    public Task<UpdateStateSnapshot> SkipUpdateAsync(CancellationToken cancellationToken = default) =>
        _coordinator.SkipCurrentUpdateAsync(cancellationToken);

    public Task<UpdateStateSnapshot> UpdatePreferencesAsync(
        UpdateChannel? channel = null,
        bool? autoCheckEnabled = null,
        bool? autoDownloadEnabled = null,
        CancellationToken cancellationToken = default) =>
        _coordinator.UpdatePreferencesAsync(channel, autoCheckEnabled, autoDownloadEnabled, cancellationToken);

    public Task<UpdateApplyLaunchResult> ApplyStagedUpdateAndRestartAsync(
        string? language,
        string? theme,
        CancellationToken cancellationToken = default) =>
        _coordinator.TryLaunchStagedUpdateAsync(
            waitForPid: Environment.ProcessId,
            language: language,
            theme: theme,
            relaunchUi: true,
            cancellationToken: cancellationToken);

    public void ClearJustUpdatedFlag() => _coordinator.ClearJustUpdatedFlag();

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _coordinator.StateChanged -= OnCoordinatorStateChanged;
        if (_ownsCoordinator)
        {
            _coordinator.Dispose();
        }
    }

    private void OnCoordinatorStateChanged(UpdateStateSnapshot snapshot)
    {
        StateChanged?.Invoke(snapshot);
    }
}
