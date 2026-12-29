using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Versioning;

namespace Sandvisor.Core.Updates;

public enum UpdateApplyLaunchStatus
{
    Launched = 0,
    UserCancelled = 1,
    StagedFileMissing = 2,
    Failed = 3,
}

public sealed record UpdateApplyLaunchResult(
    UpdateApplyLaunchStatus Status,
    string? ErrorMessage = null);

public sealed record UpdateStageOutcome(
    bool Success,
    string? StagedInstallerPath = null,
    string? ErrorMessage = null);

/// <summary>
/// Single-flight background update coordinator hosted in <c>TrayDaemonHost</c> (and injectable in tests).
/// Manages 6-hour periodic checks, wake/reconnect due checks, metered-network and disk-space guards,
/// user-local state persistence, verified staging via <c>Sandvisor.Service</c>, and single-entry UAC handoff.
/// </summary>
public sealed class UpdateCoordinator : IDisposable
{
    public const string DevFeedBaseUrlEnvVar = "SANDVISOR_UPDATE_FEED_BASE_URL";
    public const string DevDownloadBaseUrlEnvVar = "SANDVISOR_UPDATE_DOWNLOAD_BASE_URL";
    public const string DevReleaseApiBaseUrlEnvVar = "SANDVISOR_UPDATE_RELEASE_API_BASE_URL";
    public const string DevAllowUnsignedEnvVar = "SANDVISOR_ALLOW_UNSIGNED_UPDATE_TEST";

    private const string UninstallRegistryPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Sandvisor";
    private const int ErrorCancelled = 1223;
    private const long MinStagingDriveFreeBytes = 512L * 1024 * 1024;
    private const long MinTempDriveFreeFloorBytes = 256L * 1024 * 1024;

    private static readonly TimeSpan s_defaultCheckInterval = TimeSpan.FromHours(6);
    private static readonly TimeSpan s_initialStartupDelayMin = TimeSpan.FromSeconds(75);
    private static readonly TimeSpan s_initialStartupDelayMax = TimeSpan.FromSeconds(135);
    private static readonly TimeSpan s_minFailureBackoff = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan s_maxFailureBackoff = TimeSpan.FromHours(6);

    private sealed class SynchronousProgress<T>(Action<T> handler) : IProgress<T>
    {
        public void Report(T value) => handler(value);
    }

    private readonly string _currentVersion;
    private readonly SemVer2 _currentSemVer;
    private readonly string _localCacheDirectory;
    private readonly string _expectedStagingRoot;
    private readonly string _stateFilePath;
    private readonly string _currentExecutablePath;
    private readonly bool _isSupportedInstall;
    private readonly bool _isSignedProductionBuild;
    private readonly UpdateFeedClient _feedClient;
    private readonly Func<StageUpdatePackageRequest, CancellationToken, Task<UpdateStageOutcome>> _stagePackageAsync;
    private readonly Func<bool> _isServiceConnected;
    private readonly Func<CancellationToken, Task<bool>>? _probeServiceConnectedAsync;
    private readonly Func<bool> _isMeteredNetwork;
    private readonly Func<int> _currentWindowsBuild;
    private readonly Func<string, long> _freeDiskBytesProvider;
    private readonly Func<string, string, UpdateApplyLaunchResult> _elevatedLauncher;
    private readonly TimeSpan _checkInterval;
    private readonly IDiagnosticSink? _diagnosticSink;

    private readonly SemaphoreSlim _operationGate = new(1, 1);
    private readonly SemaphoreSlim _releaseNotesGate = new(1, 1);
    private readonly Lock _stateLock = new();
    private readonly Dictionary<string, ReleaseNotesFetchResult> _releaseNotesCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly Timer _scheduleTimer;
    private readonly CancellationTokenSource _disposeCts = new();

    private CancellationTokenSource? _activeDownloadCts;
    private UpdaterLocalState _persistedState;
    private UpdateManifest? _latestManifest;
    private UpdateStateSnapshot _currentSnapshot;
    private int _consecutiveFailures;
    private long _lastNetworkResumeTickMs;
    private bool _networkAvailabilitySubscribed;
    private int _disposed;

    public event Action<UpdateStateSnapshot>? StateChanged;

    public event Action<UpdateStateSnapshot>? BackgroundUpdateNotifiable;

    public UpdateCoordinator(
        string currentVersion,
        Func<StageUpdatePackageRequest, CancellationToken, Task<UpdateStageOutcome>> stagePackageAsync,
        Func<bool> isServiceConnected,
        string? localCacheDirectory = null,
        string? currentExecutablePath = null,
        bool? isSupportedInstallOverride = null,
        UpdateFeedClient? feedClient = null,
        Func<bool>? isMeteredNetwork = null,
        Func<int>? currentWindowsBuild = null,
        Func<string, long>? freeDiskBytesProvider = null,
        Func<string, string, UpdateApplyLaunchResult>? elevatedLauncher = null,
        TimeSpan? checkInterval = null,
        bool enableAutoScheduling = true,
        Func<CancellationToken, Task<bool>>? probeServiceConnectedAsync = null,
        string? expectedStagingRoot = null,
        IDiagnosticSink? diagnosticSink = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(currentVersion);
        ArgumentNullException.ThrowIfNull(stagePackageAsync);
        ArgumentNullException.ThrowIfNull(isServiceConnected);

        _diagnosticSink = diagnosticSink;

        _currentVersion = NormalizeVersionString(currentVersion);
        _ = SemVer2.TryParseLenient(_currentVersion, out _currentSemVer);
        _stagePackageAsync = stagePackageAsync;
        _isServiceConnected = isServiceConnected;
        _probeServiceConnectedAsync = probeServiceConnectedAsync;
        _isMeteredNetwork = isMeteredNetwork ?? MeteredNetworkDetector.IsMeteredConnection;
        _currentWindowsBuild = currentWindowsBuild ?? (static () => Environment.OSVersion.Version.Build);
        _freeDiskBytesProvider = freeDiskBytesProvider ?? UpdateFeedClient.TryGetAvailableDiskFreeBytes;
        _elevatedLauncher = elevatedLauncher ?? LaunchElevatedInstallerDefault;
        _checkInterval = checkInterval ?? s_defaultCheckInterval;

        _currentExecutablePath = string.IsNullOrWhiteSpace(currentExecutablePath)
            ? (Environment.ProcessPath ?? string.Empty)
            : Path.GetFullPath(currentExecutablePath);

        _localCacheDirectory = string.IsNullOrWhiteSpace(localCacheDirectory)
            ? ResolveDefaultLocalCacheDirectory()
            : Path.GetFullPath(localCacheDirectory);
        _expectedStagingRoot = Path.GetFullPath(
            string.IsNullOrWhiteSpace(expectedStagingRoot)
                ? SandvisorConstants.DefaultUpdatesStagingRoot
                : expectedStagingRoot).TrimEnd('\\', '/');
        _stateFilePath = Path.Combine(_localCacheDirectory, "updater-state.json");

        // Fail closed: treat VerificationError on our own executable as signed production so
        // transient trust/handle failures can never downgrade to unsigned dev mode.
        _isSignedProductionBuild = !string.IsNullOrWhiteSpace(_currentExecutablePath)
            && AuthenticodeVerifier.GetBinarySignatureState(_currentExecutablePath) != BinarySignatureState.ConfirmedUnsigned;

        bool devUnsignedAllowed = !_isSignedProductionBuild
            && string.Equals(Environment.GetEnvironmentVariable(DevAllowUnsignedEnvVar), "1", StringComparison.Ordinal);

        if (isSupportedInstallOverride.HasValue)
        {
            _isSupportedInstall = isSupportedInstallOverride.Value;
        }
        else if (_isSignedProductionBuild)
        {
            _isSupportedInstall = IsRunningFromRegisteredInstallDirectory(_currentExecutablePath);
        }
        else
        {
            _isSupportedInstall = devUnsignedAllowed;
        }

        if (feedClient is not null)
        {
            _feedClient = feedClient;
        }
        else if (!_isSignedProductionBuild && devUnsignedAllowed)
        {
            // Dev override env vars are strictly ignored when running a signed production binary.
            _feedClient = new UpdateFeedClient(
                feedBaseUrl: Environment.GetEnvironmentVariable(DevFeedBaseUrlEnvVar),
                downloadBaseUrl: Environment.GetEnvironmentVariable(DevDownloadBaseUrlEnvVar),
                allowInsecureLoopbackForTesting: true,
                releaseApiBaseUrl: Environment.GetEnvironmentVariable(DevReleaseApiBaseUrlEnvVar));
        }
        else
        {
            _feedClient = new UpdateFeedClient();
        }

        _persistedState = LoadPersistedStateOrDefault();

        // Detect first boot after an upgrade and clean up leftover local download temp files.
        // Never mutate persisted updater state from unsigned dev or portable runs outside the
        // registered install directory, so they cannot clobber a production installation's state.
        string? justUpdatedFrom = null;
        if (_isSupportedInstall)
        {
            SemVer2 prevVer = default;
            bool hasPrevVer = !string.IsNullOrWhiteSpace(_persistedState.LastRunningVersion)
                && SemVer2.TryParseLenient(_persistedState.LastRunningVersion, out prevVer);
            if (hasPrevVer && _currentSemVer > prevVer)
            {
                justUpdatedFrom = prevVer.NormalizedString;
            }

            bool stateChanged = false;
            if (!_persistedState.Channel.HasValue)
            {
                // Persist Pre-release sticky channel once a user runs or upgrades from a pre-release build
                // so graduating to a newer Stable release never silently reverts them to Stable.
                bool upgradedFromPrereleaseVersion = hasPrevVer
                    && prevVer.IsPrerelease
                    && _currentSemVer >= prevVer;
                bool upgradedFromPrereleaseStage = _persistedState.StagedChannel == UpdateChannel.Prerelease
                    && !string.IsNullOrWhiteSpace(_persistedState.StagedVersion)
                    && SemVer2.TryParseLenient(_persistedState.StagedVersion, out SemVer2 stagedChannelVer)
                    && stagedChannelVer <= _currentSemVer;

                if (_currentSemVer.IsPrerelease
                    || upgradedFromPrereleaseVersion
                    || upgradedFromPrereleaseStage)
                {
                    _persistedState = _persistedState with { Channel = UpdateChannel.Prerelease };
                    stateChanged = true;
                }
            }

            if (!string.Equals(_persistedState.LastRunningVersion, _currentVersion, StringComparison.OrdinalIgnoreCase))
            {
                _persistedState = _persistedState with { LastRunningVersion = _currentVersion };
                if (!string.IsNullOrWhiteSpace(_persistedState.StagedVersion)
                    && SemVer2.TryParseLenient(_persistedState.StagedVersion, out SemVer2 stagedVer)
                    && stagedVer <= _currentSemVer)
                {
                    _persistedState = ClearStagedFields(_persistedState);
                }

                stateChanged = true;
            }

            if (stateChanged)
            {
                PersistStateBestEffort(_persistedState);
            }

            CleanupStaleLocalDownloadTempFilesBestEffort();
        }

        _currentSnapshot = BuildInitialSnapshot(justUpdatedFrom);

        _scheduleTimer = new Timer(
            OnScheduledTimerTick,
            state: null,
            dueTime: Timeout.InfiniteTimeSpan,
            period: Timeout.InfiniteTimeSpan);

        if (enableAutoScheduling && _isSupportedInstall)
        {
            NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailabilityChanged;
            _networkAvailabilitySubscribed = true;
            ArmInitialStartupCheckIfEnabled();
        }
    }

    public UpdateStateSnapshot CurrentSnapshot
    {
        get
        {
            lock (_stateLock)
            {
                return _currentSnapshot;
            }
        }
    }

    public void ClearJustUpdatedFlag()
    {
        UpdateStateSnapshot? updated = null;
        lock (_stateLock)
        {
            if (_currentSnapshot.JustUpdatedFromVersion is not null)
            {
                _currentSnapshot = _currentSnapshot with { JustUpdatedFromVersion = null };
                updated = _currentSnapshot;
            }
        }

        if (updated is not null)
        {
            RaiseStateChanged(updated);
        }
    }

    private bool IsDisposed => Volatile.Read(ref _disposed) != 0;

    private async Task<bool> CheckServiceConnectedAsync(CancellationToken cancellationToken)
    {
        if (_isServiceConnected())
        {
            return true;
        }

        if (_probeServiceConnectedAsync is null)
        {
            return false;
        }

        try
        {
            return await _probeServiceConnectedAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return false;
        }
    }

    public void NotifySystemResumedOrReconnected()
    {
        if (IsDisposed || !_isSupportedInstall || !_persistedState.AutoCheckEnabled)
        {
            return;
        }

        long nowMs = Environment.TickCount64;
        long previousMs = Interlocked.Read(ref _lastNetworkResumeTickMs);
        if (nowMs - previousMs < 15_000)
        {
            return;
        }

        Interlocked.Exchange(ref _lastNetworkResumeTickMs, nowMs);

        DateTimeOffset? lastChecked = _persistedState.LastCheckedUtc;
        if (!lastChecked.HasValue || (DateTimeOffset.UtcNow - lastChecked.Value) >= _checkInterval)
        {
            RunDetachedSafe(() => CheckForUpdatesAsync(isManual: false, skipAutoDownload: false, _disposeCts.Token));
        }
        else if (CurrentSnapshot is { Phase: UpdatePhase.Available, PausedForServiceOffline: true }
            && _persistedState.AutoDownloadEnabled)
        {
            RunDetachedSafe(async () =>
            {
                if (await CheckServiceConnectedAsync(_disposeCts.Token).ConfigureAwait(false))
                {
                    await DownloadCurrentUpdateAsync(isBackground: true, _disposeCts.Token).ConfigureAwait(false);
                }
            });
        }
    }

    public async Task<UpdateStateSnapshot> UpdatePreferencesAsync(
        UpdateChannel? channel = null,
        bool? autoCheckEnabled = null,
        bool? autoDownloadEnabled = null,
        CancellationToken cancellationToken = default)
    {
        if (IsDisposed || !_isSupportedInstall)
        {
            return CurrentSnapshot;
        }

        bool channelChanged = false;
        UpdateStateSnapshot snapshot;

        // Disallow switching channel while Verifying or Applying to protect staged integrity.
        UpdatePhase currentPhase = CurrentSnapshot.Phase;
        if (channel.HasValue && currentPhase is UpdatePhase.Verifying or UpdatePhase.Applying)
        {
            return CurrentSnapshot;
        }

        if (channel.HasValue && channel.Value != ResolveEffectiveChannel(_persistedState))
        {
            CancelActiveDownloadCore();
        }

        if (!await TryEnterOperationGateAsync(cancellationToken).ConfigureAwait(false))
        {
            return CurrentSnapshot;
        }

        try
        {
            if (channel.HasValue && CurrentSnapshot.Phase is UpdatePhase.Verifying or UpdatePhase.Applying)
            {
                return CurrentSnapshot;
            }

            UpdateChannel oldChannel = ResolveEffectiveChannel(_persistedState);
            UpdateChannel newChannel = channel ?? oldChannel;
            bool newAutoCheck = autoCheckEnabled ?? _persistedState.AutoCheckEnabled;
            bool newAutoDownload = autoDownloadEnabled ?? _persistedState.AutoDownloadEnabled;

            channelChanged = newChannel != oldChannel;
            if (channelChanged)
            {
                // Clear cached manifest from the old channel so a subsequent 304 on the new channel
                // can never resurrect a manifest belonging to the previous channel.
                _latestManifest = null;
            }

            _persistedState = _persistedState with
            {
                Channel = channel ?? _persistedState.Channel,
                AutoCheckEnabled = newAutoCheck,
                AutoDownloadEnabled = newAutoDownload,
            };
            PersistStateBestEffort(_persistedState);

            lock (_stateLock)
            {
                _currentSnapshot = _currentSnapshot with
                {
                    Channel = newChannel,
                    AutoCheckEnabled = newAutoCheck,
                    AutoDownloadEnabled = newAutoDownload,
                };
                snapshot = _currentSnapshot;
            }

            RearmScheduleLocked(useBackoff: false);
        }
        finally
        {
            ReleaseOperationGateSafe();
        }

        RaiseStateChanged(snapshot);

        if (channelChanged)
        {
            return await CheckForUpdatesAsync(isManual: true, skipAutoDownload: false, cancellationToken).ConfigureAwait(false);
        }

        if (autoDownloadEnabled == true
            && CurrentSnapshot.Phase == UpdatePhase.Available
            && _latestManifest is not null)
        {
            return await DownloadCurrentUpdateAsync(isBackground: true, cancellationToken).ConfigureAwait(false);
        }

        return CurrentSnapshot;
    }

    public async Task<UpdateStateSnapshot> CheckForUpdatesAsync(
        bool isManual,
        bool skipAutoDownload = false,
        CancellationToken cancellationToken = default)
    {
        if (IsDisposed || !_isSupportedInstall)
        {
            return CurrentSnapshot;
        }

        CancellationTokenSource? linkedCts = TryCreateLinkedDisposeCts(cancellationToken);
        if (linkedCts is null)
        {
            return CurrentSnapshot;
        }

        using (linkedCts)
        {
            CancellationToken ct = linkedCts.Token;

            if (!await TryEnterOperationGateAsync(ct).ConfigureAwait(false))
            {
                return CurrentSnapshot;
            }

            UpdateManifest? autoDownloadManifest = null;
            UpdateStateSnapshot? notifySnapshot = null;
            UpdateStateSnapshot snapshotBeforeCheck = CurrentSnapshot;

            try
            {
                UpdatePhase existingPhase = snapshotBeforeCheck.Phase;
                if (existingPhase is UpdatePhase.Downloading or UpdatePhase.Verifying or UpdatePhase.Applying)
                {
                    return CurrentSnapshot;
                }

                UpdateChannel channel = ResolveEffectiveChannel(_persistedState);
                if (isManual && !string.IsNullOrWhiteSpace(_persistedState.SkippedVersion))
                {
                    // Explicit manual check clears skipped version so users always have a clear un-skip path.
                    _persistedState = _persistedState with { SkippedVersion = null };
                    PersistStateBestEffort(_persistedState);
                }

                if (isManual)
                {
                    PublishSnapshot(BuildBaseSnapshot(UpdatePhase.Checking));
                }

                string expectedChannelName = channel == UpdateChannel.Prerelease ? "prerelease" : "stable";
                string? previousETag = channel == UpdateChannel.Prerelease
                    ? _persistedState.PrereleaseETag
                    : _persistedState.StableETag;

                // Only reuse cached ETag when our in-memory manifest belongs to the exact same channel.
                bool hasMatchingCachedManifest = _latestManifest is not null
                    && string.Equals(_latestManifest.Channel, expectedChannelName, StringComparison.OrdinalIgnoreCase);
                string? requestETag = (!isManual && hasMatchingCachedManifest) ? previousETag : null;

                FeedFetchResult fetchResult = await _feedClient.FetchManifestAsync(channel, requestETag, ct)
                    .ConfigureAwait(false);

                _consecutiveFailures = 0;
                DateTimeOffset checkedUtc = DateTimeOffset.UtcNow;

                _persistedState = channel == UpdateChannel.Prerelease
                    ? _persistedState with { LastCheckedUtc = checkedUtc, PrereleaseETag = fetchResult.ETag }
                    : _persistedState with { LastCheckedUtc = checkedUtc, StableETag = fetchResult.ETag };

                UpdateManifest? manifest = fetchResult.NotModified
                    ? (hasMatchingCachedManifest ? _latestManifest : null)
                    : fetchResult.Manifest;
                if (manifest is null)
                {
                    PersistStateBestEffort(_persistedState);
                    PublishSnapshot(BuildBaseSnapshot(UpdatePhase.UpToDate));
                    RearmScheduleLocked(useBackoff: false);
                    return CurrentSnapshot;
                }

                _latestManifest = manifest;
                if (!SemVer2.TryParseStrict(manifest.Version, out SemVer2 targetVer))
                {
                    PersistStateBestEffort(_persistedState);
                    PublishSnapshot(BuildBaseSnapshot(UpdatePhase.UpToDate));
                    RearmScheduleLocked(useBackoff: false);
                    return CurrentSnapshot;
                }

                // Reconcile staged cache: if target changed or was rolled back on the feed, drop stale staged pointer.
                bool stagedMatchesTarget = IsStagedPackageValidForTarget(_persistedState, targetVer, manifest.Asset.Sha256);
                if (!stagedMatchesTarget && !string.IsNullOrWhiteSpace(_persistedState.StagedVersion))
                {
                    _persistedState = ClearStagedFields(_persistedState);
                }

                if (targetVer <= _currentSemVer)
                {
                    PersistStateBestEffort(_persistedState);
                    if (_currentSemVer.IsPrerelease && channel == UpdateChannel.Stable && _currentSemVer > targetVer)
                    {
                        PublishSnapshot(BuildBaseSnapshot(UpdatePhase.ChannelAheadOfStable) with
                        {
                            StableChannelLatestVersion = targetVer.NormalizedString,
                        });
                    }
                    else
                    {
                        PublishSnapshot(BuildBaseSnapshot(UpdatePhase.UpToDate));
                    }

                    RearmScheduleLocked(useBackoff: false);
                    return CurrentSnapshot;
                }

                // Minimum Windows build compatibility check.
                int currentOsBuild = _currentWindowsBuild();
                if (manifest.MinWindowsBuild > 0 && currentOsBuild > 0 && currentOsBuild < manifest.MinWindowsBuild)
                {
                    PersistStateBestEffort(_persistedState);
                    PublishSnapshot(BuildManifestSnapshot(UpdatePhase.UpToDate, manifest) with
                    {
                        BlockedByMinWindowsBuild = true,
                    });
                    RearmScheduleLocked(useBackoff: false);
                    return CurrentSnapshot;
                }

                // Skip check (background only; manual check already cleared SkippedVersion above).
                if (!isManual
                    && !string.IsNullOrWhiteSpace(_persistedState.SkippedVersion)
                    && string.Equals(_persistedState.SkippedVersion, targetVer.NormalizedString, StringComparison.OrdinalIgnoreCase))
                {
                    PersistStateBestEffort(_persistedState);
                    PublishSnapshot(BuildBaseSnapshot(UpdatePhase.UpToDate));
                    RearmScheduleLocked(useBackoff: false);
                    return CurrentSnapshot;
                }

                // Already staged & verified on disk (e.g., reused across channel switch or restart).
                if (stagedMatchesTarget)
                {
                    string? effectiveStagedNotes = ResolveCachedOrManifestReleaseNotes(manifest.Version, manifest.ReleaseNotes);
                    _persistedState = _persistedState with
                    {
                        StagedChannel = channel,
                        StagedPublishedAtUtc = manifest.PublishedAtUtc != default ? manifest.PublishedAtUtc : _persistedState.StagedPublishedAtUtc,
                        StagedReleaseNotes = effectiveStagedNotes ?? _persistedState.StagedReleaseNotes,
                    };
                    PersistStateBestEffort(_persistedState);
                    UpdateStateSnapshot readySnap = BuildManifestSnapshot(UpdatePhase.ReadyToRestart, manifest) with
                    {
                        DownloadedBytes = manifest.Asset.SizeBytes,
                        ProgressPercent = 100,
                        StagedInstallerPath = _persistedState.StagedInstallerPath,
                        StagedSha256 = _persistedState.StagedSha256,
                    };
                    PublishSnapshot(readySnap);
                    RearmScheduleLocked(useBackoff: false);
                    return readySnap;
                }

                PersistStateBestEffort(_persistedState);

                bool pausedMetered = false;
                bool pausedLowDisk = false;
                bool pausedServiceOffline = false;

                if (!skipAutoDownload && _persistedState.AutoDownloadEnabled)
                {
                    if (!await CheckServiceConnectedAsync(ct).ConfigureAwait(false))
                    {
                        pausedServiceOffline = true;
                    }
                    else if (_isMeteredNetwork())
                    {
                        pausedMetered = true;
                    }
                    else if (!HasSufficientDiskSpaceForDownload(manifest.Asset.SizeBytes))
                    {
                        pausedLowDisk = true;
                    }
                    else
                    {
                        autoDownloadManifest = manifest;
                    }
                }

                UpdateStateSnapshot availableSnap = BuildManifestSnapshot(UpdatePhase.Available, manifest) with
                {
                    PausedForMeteredNetwork = pausedMetered,
                    PausedForLowDiskSpace = pausedLowDisk,
                    PausedForServiceOffline = pausedServiceOffline,
                };
                PublishSnapshot(availableSnap);
                _diagnosticSink?.LogInfo(
                    "Updater",
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"Update available: v{manifest.Version} (channel={channel}, current=v{_currentVersion}, autoDownload={autoDownloadManifest is not null}, skipAutoDownload={skipAutoDownload}, pausedOffline={pausedServiceOffline}, pausedMetered={pausedMetered}, pausedLowDisk={pausedLowDisk})."));

                if (autoDownloadManifest is null && !isManual && !skipAutoDownload && ShouldNotifyVersion(targetVer.NormalizedString))
                {
                    _persistedState = _persistedState with { LastNotifiedVersion = targetVer.NormalizedString };
                    PersistStateBestEffort(_persistedState);
                    notifySnapshot = availableSnap;
                }

                RearmScheduleLocked(useBackoff: false);
            }
            catch (OperationCanceledException)
            {
                UpdateStateSnapshot current = CurrentSnapshot;
                if (current.Phase == UpdatePhase.Checking && !_disposeCts.IsCancellationRequested)
                {
                    PublishSnapshot(snapshotBeforeCheck with
                    {
                        JustUpdatedFromVersion = current.JustUpdatedFromVersion,
                    });
                }

                return CurrentSnapshot;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                _consecutiveFailures = Math.Min(_consecutiveFailures + 1, 8);
                _diagnosticSink?.LogWarning(
                    "Updater",
                    string.Create(CultureInfo.InvariantCulture, $"Update check failed (manual={isManual}, consecutiveFailures={_consecutiveFailures})."),
                    ex);
                RearmScheduleLocked(useBackoff: true);

                if (isManual)
                {
                    PublishSnapshot(BuildBaseSnapshot(UpdatePhase.Error) with
                    {
                        ErrorCode = "CheckFailed",
                        ErrorMessage = ex.Message,
                    });
                }

                return CurrentSnapshot;
            }
            finally
            {
                ReleaseOperationGateSafe();
            }

            if (notifySnapshot is not null)
            {
                BackgroundUpdateNotifiable?.Invoke(notifySnapshot);
            }

            if (autoDownloadManifest is not null)
            {
                return await DownloadCurrentUpdateAsync(isBackground: !isManual, ct).ConfigureAwait(false);
            }

            return CurrentSnapshot;
        }
    }

    public async Task<UpdateStateSnapshot> DownloadCurrentUpdateAsync(
        bool isBackground,
        CancellationToken cancellationToken = default)
    {
        if (IsDisposed || !_isSupportedInstall)
        {
            return CurrentSnapshot;
        }

        CancellationTokenSource? linkedCts = TryCreateLinkedDisposeCts(cancellationToken);
        if (linkedCts is null)
        {
            return CurrentSnapshot;
        }

        using (linkedCts)
        {
            CancellationToken ct = linkedCts.Token;

            if (!await TryEnterOperationGateAsync(ct).ConfigureAwait(false))
            {
                return CurrentSnapshot;
            }

            UpdateStateSnapshot? readyNotifySnapshot = null;

            try
            {
                UpdateManifest? manifest = _latestManifest;
                if (manifest is null)
                {
                    return CurrentSnapshot;
                }

                UpdateChannel channel = ResolveEffectiveChannel(_persistedState);

                if (!await CheckServiceConnectedAsync(ct).ConfigureAwait(false))
                {
                    UpdateStateSnapshot offlineSnap = BuildManifestSnapshot(UpdatePhase.Available, manifest) with
                    {
                        PausedForServiceOffline = true,
                    };
                    PublishSnapshot(offlineSnap);
                    return offlineSnap;
                }

                if (isBackground && _isMeteredNetwork())
                {
                    UpdateStateSnapshot meteredSnap = BuildManifestSnapshot(UpdatePhase.Available, manifest) with
                    {
                        PausedForMeteredNetwork = true,
                    };
                    PublishSnapshot(meteredSnap);
                    return meteredSnap;
                }

                if (!HasSufficientDiskSpaceForDownload(manifest.Asset.SizeBytes))
                {
                    if (isBackground)
                    {
                        UpdateStateSnapshot lowDiskSnap = BuildManifestSnapshot(UpdatePhase.Available, manifest) with
                        {
                            PausedForLowDiskSpace = true,
                        };
                        PublishSnapshot(lowDiskSnap);
                        return lowDiskSnap;
                    }

                    UpdateStateSnapshot errSnap = BuildManifestSnapshot(UpdatePhase.Error, manifest) with
                    {
                        ErrorCode = "LowDiskSpace",
                        ErrorMessage = "Insufficient free disk space to download and stage the update.",
                    };
                    PublishSnapshot(errSnap);
                    return errSnap;
                }

                var downloadCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                lock (_stateLock)
                {
                    _activeDownloadCts?.Dispose();
                    _activeDownloadCts = downloadCts;
                }

                Directory.CreateDirectory(_localCacheDirectory);
                string tempFilePath = Path.Combine(
                    _localCacheDirectory,
                    $"download-{manifest.Version}-{Guid.NewGuid():N}.tmp");

                try
                {
                    PublishSnapshot(BuildManifestSnapshot(UpdatePhase.Downloading, manifest) with
                    {
                        IsBackgroundDownload = isBackground,
                        DownloadedBytes = 0,
                        ProgressPercent = 0,
                    });

                    // Synchronous IProgress prevents out-of-order ThreadPool callbacks from overwriting
                    // Verifying / ReadyToRestart / Error after DownloadInstallerAsync completes.
                    var progress = new SynchronousProgress<DownloadProgressReport>(report =>
                    {
                        UpdateStateSnapshot? next = null;
                        lock (_stateLock)
                        {
                            if (_currentSnapshot.Phase == UpdatePhase.Downloading
                                && report.DownloadedBytes >= _currentSnapshot.DownloadedBytes)
                            {
                                _currentSnapshot = _currentSnapshot with
                                {
                                    DownloadedBytes = report.DownloadedBytes,
                                    ProgressPercent = report.Percent,
                                };
                                next = _currentSnapshot;
                            }
                        }

                        if (next is not null)
                        {
                            RaiseStateChanged(next);
                        }
                    });

                    string verifiedDownloadSha = await _feedClient.DownloadInstallerAsync(
                        manifest,
                        tempFilePath,
                        progress,
                        downloadCts.Token).ConfigureAwait(false);

                    // Transition to Verifying & Staging via Sandvisor.Service (cannot be cancelled mid-atomic move).
                    PublishSnapshot(BuildManifestSnapshot(UpdatePhase.Verifying, manifest) with
                    {
                        IsBackgroundDownload = isBackground,
                        DownloadedBytes = manifest.Asset.SizeBytes,
                        ProgressPercent = 100,
                    });

                    var stageRequest = new StageUpdatePackageRequest(
                        SourceFilePath: tempFilePath,
                        ExpectedVersion: manifest.Version,
                        ExpectedSha256: verifiedDownloadSha,
                        RequestedChannel: channel);

                    UpdateStageOutcome stageOutcome = await _stagePackageAsync(stageRequest, _disposeCts.Token)
                        .ConfigureAwait(false);

                    if (!stageOutcome.Success || string.IsNullOrWhiteSpace(stageOutcome.StagedInstallerPath))
                    {
                        throw new InvalidOperationException(
                            stageOutcome.ErrorMessage ?? "Update package verification and staging failed.");
                    }

                    string? effectiveNotes = ResolveCachedOrManifestReleaseNotes(manifest.Version, manifest.ReleaseNotes);
                    _persistedState = _persistedState with
                    {
                        StagedVersion = manifest.Version,
                        StagedChannel = channel,
                        StagedInstallerPath = stageOutcome.StagedInstallerPath,
                        StagedSha256 = verifiedDownloadSha,
                        StagedSizeBytes = manifest.Asset.SizeBytes,
                        StagedMinBaseImageFormatVersion = manifest.MinimumSupportedBaseImageFormatVersion,
                        StagedMinTemplateEnvironmentVersion = manifest.MinimumSupportedTemplateEnvironmentVersion,
                        StagedPublishedAtUtc = manifest.PublishedAtUtc != default ? manifest.PublishedAtUtc : _persistedState.StagedPublishedAtUtc,
                        StagedReleaseNotes = effectiveNotes,
                    };
                    PersistStateBestEffort(_persistedState);

                    UpdateStateSnapshot readySnap = BuildManifestSnapshot(UpdatePhase.ReadyToRestart, manifest) with
                    {
                        DownloadedBytes = manifest.Asset.SizeBytes,
                        ProgressPercent = 100,
                        StagedInstallerPath = stageOutcome.StagedInstallerPath,
                        StagedSha256 = verifiedDownloadSha,
                    };
                    PublishSnapshot(readySnap);
                    _diagnosticSink?.LogInfo(
                        "Updater",
                        string.Create(
                            CultureInfo.InvariantCulture,
                            $"Update v{manifest.Version} downloaded and staged (channel={channel}, bytes={manifest.Asset.SizeBytes})."));

                    if (isBackground && ShouldNotifyVersion(manifest.Version))
                    {
                        _persistedState = _persistedState with { LastNotifiedVersion = manifest.Version };
                        PersistStateBestEffort(_persistedState);
                        readyNotifySnapshot = readySnap;
                    }
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested && !_disposeCts.IsCancellationRequested)
                {
                    // User clicked Cancel download -> return cleanly to Available.
                    UpdateStateSnapshot cancelledSnap = BuildManifestSnapshot(UpdatePhase.Available, manifest);
                    PublishSnapshot(cancelledSnap);
                    return cancelledSnap;
                }
                catch (Exception ex) when (ex is not OutOfMemoryException and not OperationCanceledException)
                {
                    _diagnosticSink?.LogWarning(
                        "Updater",
                        string.Create(CultureInfo.InvariantCulture, $"Update download/stage failed for v{manifest.Version} (background={isBackground})."),
                        ex);
                    if (isBackground)
                    {
                        UpdateStateSnapshot fallbackSnap = BuildManifestSnapshot(UpdatePhase.Available, manifest);
                        PublishSnapshot(fallbackSnap);
                        return fallbackSnap;
                    }

                    UpdateStateSnapshot errorSnap = BuildManifestSnapshot(UpdatePhase.Error, manifest) with
                    {
                        ErrorCode = "DownloadOrVerifyFailed",
                        ErrorMessage = ex.Message,
                    };
                    PublishSnapshot(errorSnap);
                    return errorSnap;
                }
                finally
                {
                    TryDeleteFileBestEffort(tempFilePath);
                    lock (_stateLock)
                    {
                        if (ReferenceEquals(_activeDownloadCts, downloadCts))
                        {
                            _activeDownloadCts = null;
                        }
                    }

                    downloadCts.Dispose();
                }
            }
            finally
            {
                ReleaseOperationGateSafe();
            }

            if (readyNotifySnapshot is not null)
            {
                BackgroundUpdateNotifiable?.Invoke(readyNotifySnapshot);
            }

            return CurrentSnapshot;
        }
    }

    public void CancelDownload()
    {
        CancelActiveDownloadCore();
    }

    public async Task<UpdateStateSnapshot> EnsureReleaseNotesLoadedAsync(CancellationToken cancellationToken = default)
    {
        if (IsDisposed || !_isSupportedInstall)
        {
            return CurrentSnapshot;
        }

        UpdateStateSnapshot initial = CurrentSnapshot;
        if (string.IsNullOrWhiteSpace(initial.TargetVersion)
            || !string.IsNullOrWhiteSpace(initial.ReleaseNotes))
        {
            return initial;
        }

        string targetVersion = initial.TargetVersion;

        CancellationTokenSource? linkedCts = TryCreateLinkedDisposeCts(cancellationToken);
        if (linkedCts is null)
        {
            return CurrentSnapshot;
        }

        using (linkedCts)
        {
            CancellationToken ct = linkedCts.Token;
            if (!await TryEnterGateAsync(_releaseNotesGate, ct).ConfigureAwait(false))
            {
                return CurrentSnapshot;
            }

            try
            {
                UpdateStateSnapshot current = CurrentSnapshot;
                if (!string.Equals(current.TargetVersion, targetVersion, StringComparison.OrdinalIgnoreCase)
                    || !string.IsNullOrWhiteSpace(current.ReleaseNotes))
                {
                    return current;
                }

                ReleaseNotesFetchResult? fetched = null;
                lock (_stateLock)
                {
                    _ = _releaseNotesCache.TryGetValue(targetVersion, out fetched);
                }

                if (fetched is null)
                {
                    fetched = await _feedClient.FetchReleaseNotesFallbackAsync(targetVersion, ct)
                        .ConfigureAwait(false);
                    if (fetched is not null && !string.IsNullOrWhiteSpace(fetched.ReleaseNotes))
                    {
                        lock (_stateLock)
                        {
                            _releaseNotesCache[targetVersion] = fetched;
                        }
                    }
                }

                if (fetched is null || string.IsNullOrWhiteSpace(fetched.ReleaseNotes))
                {
                    return CurrentSnapshot;
                }

                UpdateStateSnapshot? updatedSnapshot = null;
                DateTimeOffset? resolvedPublishedAt = null;
                lock (_stateLock)
                {
                    if (string.Equals(_currentSnapshot.TargetVersion, targetVersion, StringComparison.OrdinalIgnoreCase)
                        && string.IsNullOrWhiteSpace(_currentSnapshot.ReleaseNotes))
                    {
                        resolvedPublishedAt = _currentSnapshot.PublishedAtUtc ?? fetched.PublishedAtUtc;
                        _currentSnapshot = _currentSnapshot with
                        {
                            ReleaseNotes = fetched.ReleaseNotes,
                            PublishedAtUtc = resolvedPublishedAt,
                        };
                        updatedSnapshot = _currentSnapshot;
                    }
                }

                // Persist staged release notes only when _operationGate is uncontended so _operationGate
                // remains the sole writer to _persistedState and updater-state.json. If a download is
                // currently in flight, it will read _releaseNotesCache when staging completes.
                if (updatedSnapshot is not null && !IsDisposed)
                {
                    bool acquiredOpGate = false;
                    try
                    {
                        acquiredOpGate = await _operationGate.WaitAsync(0, ct).ConfigureAwait(false);
                    }
                    catch (ObjectDisposedException)
                    {
                    }

                    if (acquiredOpGate)
                    {
                        try
                        {
                            if (!IsDisposed
                                && string.Equals(_persistedState.StagedVersion, targetVersion, StringComparison.OrdinalIgnoreCase))
                            {
                                _persistedState = _persistedState with
                                {
                                    StagedReleaseNotes = fetched.ReleaseNotes,
                                    StagedPublishedAtUtc = _persistedState.StagedPublishedAtUtc ?? resolvedPublishedAt,
                                };
                                PersistStateBestEffort(_persistedState);
                            }
                        }
                        finally
                        {
                            ReleaseOperationGateSafe();
                        }
                    }

                    // Only raise StateChanged if _currentSnapshot has not already advanced to a newer
                    // phase/progress snapshot (which already read _releaseNotesCache and raised StateChanged).
                    bool stillCurrent;
                    lock (_stateLock)
                    {
                        stillCurrent = ReferenceEquals(_currentSnapshot, updatedSnapshot);
                    }

                    if (stillCurrent)
                    {
                        RaiseStateChanged(updatedSnapshot);
                    }
                }

                return CurrentSnapshot;
            }
            catch (OperationCanceledException)
            {
                return CurrentSnapshot;
            }
            finally
            {
                ReleaseGateSafe(_releaseNotesGate);
            }
        }
    }

    public async Task<UpdateStateSnapshot> SkipCurrentUpdateAsync(CancellationToken cancellationToken = default)
    {
        if (IsDisposed || !_isSupportedInstall || !await TryEnterOperationGateAsync(cancellationToken).ConfigureAwait(false))
        {
            return CurrentSnapshot;
        }

        try
        {
            string? targetVersion = CurrentSnapshot.TargetVersion;
            if (string.IsNullOrWhiteSpace(targetVersion))
            {
                return CurrentSnapshot;
            }

            _persistedState = ClearStagedFields(_persistedState) with
            {
                SkippedVersion = targetVersion,
            };
            PersistStateBestEffort(_persistedState);

            UpdateStateSnapshot upToDateSnap = BuildBaseSnapshot(UpdatePhase.UpToDate);
            PublishSnapshot(upToDateSnap);
            return upToDateSnap;
        }
        finally
        {
            ReleaseOperationGateSafe();
        }
    }

    public async Task<UpdateApplyLaunchResult> TryLaunchStagedUpdateAsync(
        int waitForPid,
        string? language,
        string? theme,
        bool relaunchUi,
        CancellationToken cancellationToken = default)
    {
        if (IsDisposed || !_isSupportedInstall)
        {
            return new UpdateApplyLaunchResult(UpdateApplyLaunchStatus.Failed, "Updater is disabled.");
        }

        if (!await TryEnterOperationGateAsync(cancellationToken).ConfigureAwait(false))
        {
            return new UpdateApplyLaunchResult(UpdateApplyLaunchStatus.Failed, "Updater is shutting down.");
        }

        try
        {
            string? stagedPath = _persistedState.StagedInstallerPath;
            string? stagedVersion = _persistedState.StagedVersion;
            string? stagedSha = _persistedState.StagedSha256;

            if (string.IsNullOrWhiteSpace(stagedPath)
                || string.IsNullOrWhiteSpace(stagedVersion)
                || string.IsNullOrWhiteSpace(stagedSha)
                || !IsTrustedStagedInstallerPath(stagedPath, stagedVersion))
            {
                _persistedState = ClearStagedFields(_persistedState);
                PersistStateBestEffort(_persistedState);

                UpdateStateSnapshot fallback = _latestManifest is not null
                    ? BuildManifestSnapshot(UpdatePhase.Available, _latestManifest)
                    : BuildBaseSnapshot(UpdatePhase.UpToDate);
                PublishSnapshot(fallback);
                return new UpdateApplyLaunchResult(
                    UpdateApplyLaunchStatus.StagedFileMissing,
                    "Staged installer file is no longer present and must be downloaded again.");
            }

            UpdateChannel channel = ResolveEffectiveChannel(_persistedState);
            UpdateStateSnapshot priorReadySnapshot = CurrentSnapshot;

            // Cached-CRL offline re-verification right before UAC handoff (hard-rejects CERT_E_REVOKED).
            UpdatePackageVerificationResult verify = UpdatePackageVerifier.VerifyUpdatePackageFile(
                stagedPath,
                referenceSignedBinaryPath: _currentExecutablePath,
                expectedSha256: stagedSha,
                expectedVersion: stagedVersion,
                currentInstalledVersion: _currentVersion,
                requestedChannel: channel,
                checkOnlineRevocation: false,
                allowUnsignedDevOverride: !_isSignedProductionBuild);

            if (!verify.IsValid)
            {
                _diagnosticSink?.LogWarning(
                    "Updater",
                    $"Pre-launch re-verification failed for staged update v{stagedVersion} ({verify.FailureCode ?? "VerifyFailed"}): {verify.FailureReason}");
                _persistedState = ClearStagedFields(_persistedState);
                PersistStateBestEffort(_persistedState);
                PublishSnapshot(BuildBaseSnapshot(UpdatePhase.Error) with
                {
                    ErrorCode = verify.FailureCode ?? "VerifyFailed",
                    ErrorMessage = verify.FailureReason,
                });
                return new UpdateApplyLaunchResult(UpdateApplyLaunchStatus.Failed, verify.FailureReason);
            }

            PublishSnapshot(priorReadySnapshot with { Phase = UpdatePhase.Applying });

            string? installDir = TryReadRegisteredInstallLocation();
            string args = BuildSetupUpdateArguments(waitForPid, installDir, language, theme, relaunchUi);

            UpdateApplyLaunchResult launchResult = _elevatedLauncher(stagedPath, args);
            if (launchResult.Status == UpdateApplyLaunchStatus.UserCancelled)
            {
                _diagnosticSink?.LogInfo("Updater", $"User cancelled UAC elevation while applying update v{stagedVersion}.");
                PublishSnapshot(priorReadySnapshot);
                return launchResult;
            }

            if (launchResult.Status != UpdateApplyLaunchStatus.Launched)
            {
                _diagnosticSink?.LogWarning(
                    "Updater",
                    $"Failed to launch staged update installer v{stagedVersion}: {launchResult.ErrorMessage}");
                PublishSnapshot(priorReadySnapshot);
                return launchResult;
            }

            _diagnosticSink?.LogInfo("Updater", $"Launched elevated update installer for v{stagedVersion}.");
            return launchResult;
        }
        finally
        {
            ReleaseOperationGateSafe();
        }
    }

    public static string BuildSetupUpdateArguments(
        int waitForPid,
        string? installDir,
        string? language,
        string? theme,
        bool relaunchUi)
    {
        var parts = new List<string>(8)
        {
            "--update",
        };

        if (waitForPid > 0)
        {
            parts.Add("--wait-pid");
            parts.Add(waitForPid.ToString(CultureInfo.InvariantCulture));
        }

        if (TrySanitizeRootedInstallDir(installDir, out string cleanInstallDir))
        {
            parts.Add("--dir");
            parts.Add(EscapeWindowsArgument(cleanInstallDir));
        }

        if (SandvisorStateNormalizer.TryNormalizeUiLanguage(language, out string cleanLanguage))
        {
            parts.Add("--lang");
            parts.Add(EscapeWindowsArgument(cleanLanguage));
        }

        if (SandvisorStateNormalizer.TryNormalizeUiTheme(theme, out string cleanTheme))
        {
            parts.Add("--theme");
            parts.Add(EscapeWindowsArgument(cleanTheme));
        }

        parts.Add(relaunchUi ? "--relaunch-ui" : "--relaunch-tray");
        return string.Join(' ', parts);
    }

    private static bool TrySanitizeRootedInstallDir(string? rawInstallDir, out string cleanInstallDir)
    {
        cleanInstallDir = string.Empty;
        if (string.IsNullOrWhiteSpace(rawInstallDir))
        {
            return false;
        }

        string trimmed = rawInstallDir.Trim();
        for (int i = 0; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            if (c < 0x20 || c is '"' or ';' or '%' or '*' or '?')
            {
                return false;
            }
        }

        if (trimmed.StartsWith(@"\\", StringComparison.Ordinal)
            || trimmed.StartsWith("//", StringComparison.Ordinal)
            || trimmed.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            return false;
        }

        if (trimmed.Length < 3
            || !char.IsAsciiLetter(trimmed[0])
            || trimmed[1] != ':'
            || (trimmed[2] != '\\' && trimmed[2] != '/')
            || trimmed.AsSpan(2).Contains(':'))
        {
            return false;
        }

        try
        {
            string full = Path.GetFullPath(trimmed).TrimEnd('\\', '/');
            if (full.Length == 2 && full[1] == ':')
            {
                full += '\\';
            }

            cleanInstallDir = full;
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    internal static string EscapeWindowsArgument(string value)
    {
        // CommandLineToArgvW-compatible quoting: double backslashes preceding a quote or the
        // closing quote so trailing backslashes and embedded quotes cannot inject extra argv tokens.
        var sb = new StringBuilder(value.Length + 4);
        sb.Append('"');
        int backslashCount = 0;

        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            if (c == '\\')
            {
                backslashCount++;
            }
            else if (c == '"')
            {
                sb.Append('\\', (backslashCount * 2) + 1);
                sb.Append('"');
                backslashCount = 0;
            }
            else
            {
                if (backslashCount > 0)
                {
                    sb.Append('\\', backslashCount);
                    backslashCount = 0;
                }

                sb.Append(c);
            }
        }

        if (backslashCount > 0)
        {
            sb.Append('\\', backslashCount * 2);
        }

        sb.Append('"');
        return sb.ToString();
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        if (_networkAvailabilitySubscribed)
        {
            NetworkChange.NetworkAvailabilityChanged -= OnNetworkAvailabilityChanged;
            _networkAvailabilitySubscribed = false;
        }

        try
        {
            _scheduleTimer.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
        }
        catch (ObjectDisposedException)
        {
        }

        _scheduleTimer.Dispose();
        CancelActiveDownloadCore();
        try
        {
            _disposeCts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        // Wait briefly for any in-flight operation to release the gates before disposing primitives.
        bool opDrained = false;
        bool notesDrained = false;
        try
        {
            opDrained = _operationGate.Wait(TimeSpan.FromMilliseconds(500));
        }
        catch (ObjectDisposedException)
        {
        }

        try
        {
            notesDrained = _releaseNotesGate.Wait(TimeSpan.FromMilliseconds(500));
        }
        catch (ObjectDisposedException)
        {
        }

        if (opDrained)
        {
            _operationGate.Dispose();
        }

        if (notesDrained)
        {
            _releaseNotesGate.Dispose();
        }

        if (opDrained && notesDrained)
        {
            _disposeCts.Dispose();
        }
    }

    private void OnScheduledTimerTick(object? state)
    {
        if (IsDisposed || !_isSupportedInstall || !_persistedState.AutoCheckEnabled)
        {
            return;
        }

        RunDetachedSafe(() => CheckForUpdatesAsync(isManual: false, skipAutoDownload: false, _disposeCts.Token));
    }

    private void RunDetachedSafe(Func<Task> work)
    {
        _ = Task.Run(async () =>
        {
            try
            {
                await work().ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
        }, CancellationToken.None);
    }

    private CancellationTokenSource? TryCreateLinkedDisposeCts(CancellationToken cancellationToken)
    {
        if (IsDisposed)
        {
            return null;
        }

        try
        {
            return CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposeCts.Token);
        }
        catch (ObjectDisposedException)
        {
            return null;
        }
    }

    private Task<bool> TryEnterOperationGateAsync(CancellationToken cancellationToken)
    {
        return TryEnterGateAsync(_operationGate, cancellationToken);
    }

    private async Task<bool> TryEnterGateAsync(SemaphoreSlim gate, CancellationToken cancellationToken)
    {
        if (IsDisposed)
        {
            return false;
        }

        try
        {
            await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            if (IsDisposed)
            {
                ReleaseGateSafe(gate);
                return false;
            }

            return true;
        }
        catch (ObjectDisposedException)
        {
            return false;
        }
    }

    private void ReleaseOperationGateSafe()
    {
        ReleaseGateSafe(_operationGate);
    }

    private static void ReleaseGateSafe(SemaphoreSlim gate)
    {
        try
        {
            gate.Release();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private void OnNetworkAvailabilityChanged(object? sender, NetworkAvailabilityEventArgs e)
    {
        if (e.IsAvailable)
        {
            NotifySystemResumedOrReconnected();
        }
    }

    private void ArmInitialStartupCheckIfEnabled()
    {
        if (!_persistedState.AutoCheckEnabled || IsDisposed)
        {
            return;
        }

        int jitterRangeMs = (int)(s_initialStartupDelayMax - s_initialStartupDelayMin).TotalMilliseconds;
        int delayMs = (int)s_initialStartupDelayMin.TotalMilliseconds + Random.Shared.Next(0, Math.Max(1, jitterRangeMs));
        TryChangeTimer(TimeSpan.FromMilliseconds(delayMs));
    }

    private void RearmScheduleLocked(bool useBackoff)
    {
        if (IsDisposed || !_isSupportedInstall || !_persistedState.AutoCheckEnabled)
        {
            TryChangeTimer(Timeout.InfiniteTimeSpan);
            return;
        }

        TimeSpan delay;
        if (useBackoff && _consecutiveFailures > 0)
        {
            double minutes = s_minFailureBackoff.TotalMinutes * Math.Pow(2, Math.Min(_consecutiveFailures - 1, 5));
            delay = TimeSpan.FromMinutes(Math.Min(minutes, s_maxFailureBackoff.TotalMinutes));
        }
        else
        {
            delay = _checkInterval;
        }

        TryChangeTimer(delay);
    }

    private void TryChangeTimer(TimeSpan dueTime)
    {
        try
        {
            _scheduleTimer.Change(dueTime, Timeout.InfiniteTimeSpan);
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private UpdateStateSnapshot BuildInitialSnapshot(string? justUpdatedFromVersion)
    {
        UpdateChannel channel = ResolveEffectiveChannel(_persistedState);
        if (!_isSupportedInstall)
        {
            return new UpdateStateSnapshot(
                Phase: UpdatePhase.DisabledUnsupported,
                Channel: channel,
                AutoCheckEnabled: _persistedState.AutoCheckEnabled,
                AutoDownloadEnabled: _persistedState.AutoDownloadEnabled,
                CurrentVersion: _currentVersion,
                LastCheckedUtc: _persistedState.LastCheckedUtc,
                JustUpdatedFromVersion: justUpdatedFromVersion);
        }

        if (!string.IsNullOrWhiteSpace(_persistedState.StagedVersion)
            && !string.IsNullOrWhiteSpace(_persistedState.StagedInstallerPath)
            && !string.IsNullOrWhiteSpace(_persistedState.StagedSha256)
            && SemVer2.TryParseStrict(_persistedState.StagedVersion, out SemVer2 stagedVer)
            && stagedVer > _currentSemVer
            && (_persistedState.StagedChannel ?? channel) == channel
            && IsTrustedStagedInstallerPath(_persistedState.StagedInstallerPath, stagedVer.NormalizedString))
        {
            return new UpdateStateSnapshot(
                Phase: UpdatePhase.ReadyToRestart,
                Channel: channel,
                AutoCheckEnabled: _persistedState.AutoCheckEnabled,
                AutoDownloadEnabled: _persistedState.AutoDownloadEnabled,
                CurrentVersion: _currentVersion,
                TargetVersion: stagedVer.NormalizedString,
                TargetIsPrerelease: stagedVer.IsPrerelease,
                FileSizeBytes: _persistedState.StagedSizeBytes,
                DownloadedBytes: _persistedState.StagedSizeBytes,
                ProgressPercent: 100,
                MinimumSupportedBaseImageFormatVersion: _persistedState.StagedMinBaseImageFormatVersion,
                MinimumSupportedTemplateEnvironmentVersion: _persistedState.StagedMinTemplateEnvironmentVersion,
                ReleaseNotesUrl: UpdateFeedClient.BuildReleaseNotesUrl(stagedVer.NormalizedString),
                PublishedAtUtc: _persistedState.StagedPublishedAtUtc,
                ReleaseNotes: UpdateReleaseNotesParser.SanitizeRawNotes(_persistedState.StagedReleaseNotes),
                StagedInstallerPath: _persistedState.StagedInstallerPath,
                StagedSha256: _persistedState.StagedSha256,
                LastCheckedUtc: _persistedState.LastCheckedUtc,
                JustUpdatedFromVersion: justUpdatedFromVersion);
        }

        return new UpdateStateSnapshot(
            Phase: UpdatePhase.Idle,
            Channel: channel,
            AutoCheckEnabled: _persistedState.AutoCheckEnabled,
            AutoDownloadEnabled: _persistedState.AutoDownloadEnabled,
            CurrentVersion: _currentVersion,
            LastCheckedUtc: _persistedState.LastCheckedUtc,
            JustUpdatedFromVersion: justUpdatedFromVersion);
    }

    private UpdateStateSnapshot BuildBaseSnapshot(UpdatePhase phase)
    {
        return new UpdateStateSnapshot(
            Phase: phase,
            Channel: ResolveEffectiveChannel(_persistedState),
            AutoCheckEnabled: _persistedState.AutoCheckEnabled,
            AutoDownloadEnabled: _persistedState.AutoDownloadEnabled,
            CurrentVersion: _currentVersion,
            LastCheckedUtc: _persistedState.LastCheckedUtc,
            JustUpdatedFromVersion: CurrentSnapshot.JustUpdatedFromVersion);
    }

    private UpdateStateSnapshot BuildManifestSnapshot(UpdatePhase phase, UpdateManifest manifest)
    {
        bool isPre = SemVer2.TryParseStrict(manifest.Version, out SemVer2 parsed) && parsed.IsPrerelease;
        string? effectiveNotes = ResolveCachedOrManifestReleaseNotes(manifest.Version, manifest.ReleaseNotes);
        DateTimeOffset? publishedAt = manifest.PublishedAtUtc != default
            ? manifest.PublishedAtUtc
            : ResolveCachedPublishedAtUtc(manifest.Version);
        return BuildBaseSnapshot(phase) with
        {
            TargetVersion = manifest.Version,
            TargetIsPrerelease = isPre,
            FileSizeBytes = manifest.Asset.SizeBytes,
            MinimumSupportedBaseImageFormatVersion = manifest.MinimumSupportedBaseImageFormatVersion,
            MinimumSupportedTemplateEnvironmentVersion = manifest.MinimumSupportedTemplateEnvironmentVersion,
            ReleaseNotesUrl = UpdateFeedClient.BuildReleaseNotesUrl(manifest.Version),
            PublishedAtUtc = publishedAt,
            ReleaseNotes = effectiveNotes,
        };
    }

    private string? ResolveCachedOrManifestReleaseNotes(string version, string? manifestNotes)
    {
        string? sanitizedManifest = UpdateReleaseNotesParser.SanitizeRawNotes(manifestNotes);
        if (sanitizedManifest is not null)
        {
            return sanitizedManifest;
        }

        lock (_stateLock)
        {
            if (_releaseNotesCache.TryGetValue(version, out ReleaseNotesFetchResult? cached)
                && !string.IsNullOrWhiteSpace(cached.ReleaseNotes))
            {
                return cached.ReleaseNotes;
            }

            if (string.Equals(_persistedState.StagedVersion, version, StringComparison.OrdinalIgnoreCase))
            {
                return UpdateReleaseNotesParser.SanitizeRawNotes(_persistedState.StagedReleaseNotes);
            }
        }

        return null;
    }

    private DateTimeOffset? ResolveCachedPublishedAtUtc(string version)
    {
        lock (_stateLock)
        {
            if (_releaseNotesCache.TryGetValue(version, out ReleaseNotesFetchResult? cached)
                && cached.PublishedAtUtc.HasValue)
            {
                return cached.PublishedAtUtc;
            }

            if (string.Equals(_persistedState.StagedVersion, version, StringComparison.OrdinalIgnoreCase))
            {
                return _persistedState.StagedPublishedAtUtc;
            }
        }

        return null;
    }

    private void PublishSnapshot(UpdateStateSnapshot snapshot)
    {
        lock (_stateLock)
        {
            _currentSnapshot = snapshot;
        }

        RaiseStateChanged(snapshot);
    }

    private void RaiseStateChanged(UpdateStateSnapshot snapshot)
    {
        StateChanged?.Invoke(snapshot);
    }

    private UpdateChannel ResolveEffectiveChannel(UpdaterLocalState state)
    {
        if (state.Channel.HasValue)
        {
            return state.Channel.Value;
        }

        return _currentSemVer.IsPrerelease ? UpdateChannel.Prerelease : UpdateChannel.Stable;
    }

    private bool ShouldNotifyVersion(string version)
    {
        return !string.Equals(_persistedState.LastNotifiedVersion, version, StringComparison.OrdinalIgnoreCase);
    }

    private bool HasSufficientDiskSpaceForDownload(long fileSizeBytes)
    {
        long tempNeed = Math.Max(fileSizeBytes * 2L, MinTempDriveFreeFloorBytes);
        long tempFree = _freeDiskBytesProvider(_localCacheDirectory);
        if (tempFree >= 0 && tempFree < tempNeed)
        {
            return false;
        }

        long stagingFree = _freeDiskBytesProvider(SandvisorConstants.DefaultUpdatesStagingRoot);
        if (stagingFree >= 0 && stagingFree < MinStagingDriveFreeBytes)
        {
            return false;
        }

        return true;
    }

    private bool IsStagedPackageValidForTarget(
        UpdaterLocalState state,
        SemVer2 targetVer,
        string expectedSha256)
    {
        if (string.IsNullOrWhiteSpace(state.StagedVersion)
            || string.IsNullOrWhiteSpace(state.StagedInstallerPath)
            || string.IsNullOrWhiteSpace(state.StagedSha256))
        {
            return false;
        }

        if (!SemVer2.TryParseStrict(state.StagedVersion, out SemVer2 stagedVer) || stagedVer != targetVer)
        {
            return false;
        }

        if (!string.Equals(state.StagedSha256.Trim(), expectedSha256.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return IsTrustedStagedInstallerPath(state.StagedInstallerPath, stagedVer.NormalizedString);
    }

    private bool IsTrustedStagedInstallerPath(string? candidatePath, string? expectedVersion)
    {
        return IsTrustedStagedInstallerPath(
            candidatePath,
            _expectedStagingRoot,
            expectedVersion,
            requireAdminOwnedRoot: _isSignedProductionBuild);
    }

    public static bool IsTrustedStagedInstallerPath(
        string? candidatePath,
        string expectedStagingRoot,
        string? expectedVersion,
        bool requireAdminOwnedRoot)
    {
        if (string.IsNullOrWhiteSpace(candidatePath) || string.IsNullOrWhiteSpace(expectedStagingRoot))
        {
            return false;
        }

        try
        {
            string stagingRoot = Path.GetFullPath(expectedStagingRoot).TrimEnd('\\', '/');
            string fullPath = Path.GetFullPath(candidatePath);
            string expectedPrefix = stagingRoot + Path.DirectorySeparatorChar;
            if (!fullPath.StartsWith(expectedPrefix, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            // Strictly enforce 1-level layout: <stagingRoot>\<SemVer>\Sandvisor-Setup-<SemVer>-win-x64.exe.
            string relative = fullPath[expectedPrefix.Length..];
            string[] segments = relative.Split(['\\', '/'], StringSplitOptions.None);
            if (segments.Length != 2
                || string.IsNullOrWhiteSpace(segments[0])
                || string.IsNullOrWhiteSpace(segments[1]))
            {
                return false;
            }

            string versionSegment = segments[0];
            string fileName = segments[1];
            if (string.Equals(versionSegment, ".tmp", StringComparison.OrdinalIgnoreCase)
                || string.Equals(versionSegment, "logs-view", StringComparison.OrdinalIgnoreCase)
                || string.Equals(versionSegment, ".", StringComparison.Ordinal)
                || string.Equals(versionSegment, "..", StringComparison.Ordinal))
            {
                return false;
            }

            if (!SemVer2.TryParseStrict(versionSegment, out SemVer2 dirVer)
                || !string.Equals(versionSegment, dirVer.NormalizedString, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (!string.IsNullOrWhiteSpace(expectedVersion))
            {
                if (!SemVer2.TryParseStrict(expectedVersion.Trim(), out SemVer2 expectedSemVer)
                    || dirVer != expectedSemVer)
                {
                    return false;
                }
            }

            string expectedFileName = UpdateFeedClient.BuildExpectedInstallerFileName(dirVer.NormalizedString);
            if (!string.Equals(fileName, expectedFileName, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (!File.Exists(fullPath) || (File.GetAttributes(fullPath) & FileAttributes.ReparsePoint) != 0)
            {
                return false;
            }

            string? versionDir = Path.GetDirectoryName(fullPath);
            if (string.IsNullOrWhiteSpace(versionDir)
                || DirectoryAclHelper.IsDirectoryReparsePoint(stagingRoot)
                || DirectoryAclHelper.IsDirectoryReparsePoint(versionDir))
            {
                return false;
            }

            string defaultStagingRoot = Path.GetFullPath(SandvisorConstants.DefaultUpdatesStagingRoot).TrimEnd('\\', '/');
            bool enforceOwnership = requireAdminOwnedRoot
                || string.Equals(stagingRoot, defaultStagingRoot, StringComparison.OrdinalIgnoreCase);

            // Require Admin/SYSTEM ownership on the staging root and version directory so a
            // user-writable path in updater-state.json can never redirect UAC elevation.
            if (enforceOwnership
                && (!DirectoryAclHelper.IsOwnedByAdminOrSystem(stagingRoot)
                    || !DirectoryAclHelper.IsOwnedByAdminOrSystem(versionDir)))
            {
                return false;
            }

            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException or IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static UpdaterLocalState ClearStagedFields(UpdaterLocalState state)
    {
        return state with
        {
            StagedVersion = null,
            StagedChannel = null,
            StagedInstallerPath = null,
            StagedSha256 = null,
            StagedSizeBytes = 0,
            StagedMinBaseImageFormatVersion = GuestEnvironmentCompatibility.MinimumSupportedBaseImageFormatVersion,
            StagedMinTemplateEnvironmentVersion = GuestEnvironmentCompatibility.MinimumSupportedTemplateEnvironmentVersion,
            StagedPublishedAtUtc = null,
            StagedReleaseNotes = null,
        };
    }

    private void CancelActiveDownloadCore()
    {
        CancellationTokenSource? cts;
        lock (_stateLock)
        {
            cts = _activeDownloadCts;
        }

        try
        {
            cts?.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private UpdaterLocalState LoadPersistedStateOrDefault()
    {
        try
        {
            if (!File.Exists(_stateFilePath)
                || (File.GetAttributes(_stateFilePath) & FileAttributes.ReparsePoint) != 0)
            {
                return new UpdaterLocalState();
            }

            byte[] bytes = File.ReadAllBytes(_stateFilePath);
            return JsonSerializer.Deserialize(bytes, SandvisorUpdateJsonContext.Default.UpdaterLocalState)
                ?? new UpdaterLocalState();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return new UpdaterLocalState();
        }
    }

    private void PersistStateBestEffort(UpdaterLocalState state)
    {
        try
        {
            Directory.CreateDirectory(_localCacheDirectory);
            string tempPath = _stateFilePath + ".tmp";
            byte[] jsonBytes = JsonSerializer.SerializeToUtf8Bytes(
                state,
                SandvisorUpdateJsonContext.Default.UpdaterLocalState);
            File.WriteAllBytes(tempPath, jsonBytes);
            File.Move(tempPath, _stateFilePath, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    private void CleanupStaleLocalDownloadTempFilesBestEffort()
    {
        try
        {
            if (!Directory.Exists(_localCacheDirectory))
            {
                return;
            }

            foreach (string file in Directory.EnumerateFiles(_localCacheDirectory, "download-*.tmp"))
            {
                TryDeleteFileBestEffort(file);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    private static UpdateApplyLaunchResult LaunchElevatedInstallerDefault(string stagedInstallerPath, string arguments)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = stagedInstallerPath,
            Arguments = arguments,
            WorkingDirectory = Path.GetDirectoryName(stagedInstallerPath) ?? Environment.SystemDirectory,
            UseShellExecute = true,
            Verb = "runas",
            WindowStyle = ProcessWindowStyle.Normal,
        };

        try
        {
            _ = ForegroundWindowHelper.TryAllowAnySetForegroundWindow();
            using Process? proc = Process.Start(startInfo);
            if (proc is null)
            {
                return new UpdateApplyLaunchResult(
                    UpdateApplyLaunchStatus.Failed,
                    "Failed to launch the Sandvisor update installer.");
            }

            // Re-arm foreground permission right after UAC elevation returns so Sandvisor-Setup.exe
            // can focus UpdateProgressWindow once Avalonia native bootstrap finishes.
            _ = ForegroundWindowHelper.TryAllowAnySetForegroundWindow();
            return new UpdateApplyLaunchResult(UpdateApplyLaunchStatus.Launched);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorCancelled)
        {
            return new UpdateApplyLaunchResult(UpdateApplyLaunchStatus.UserCancelled);
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or IOException)
        {
            return new UpdateApplyLaunchResult(UpdateApplyLaunchStatus.Failed, ex.Message);
        }
    }

    private static bool IsRunningFromRegisteredInstallDirectory(string executablePath)
    {
        string? installLocation = TryReadRegisteredInstallLocation();
        if (string.IsNullOrWhiteSpace(installLocation) || string.IsNullOrWhiteSpace(executablePath))
        {
            return false;
        }

        try
        {
            string normalizedInstall = Path.GetFullPath(installLocation).TrimEnd('\\', '/') + Path.DirectorySeparatorChar;
            string normalizedExe = Path.GetFullPath(executablePath);
            return normalizedExe.StartsWith(normalizedInstall, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    private static string? TryReadRegisteredInstallLocation()
    {
        try
        {
            using RegistryKey? key = Registry.LocalMachine.OpenSubKey(UninstallRegistryPath, writable: false);
            string? location = key?.GetValue("InstallLocation") as string;
            return string.IsNullOrWhiteSpace(location) ? null : location.Trim();
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            return null;
        }
    }

    public static string GetDefaultStateFilePath()
    {
        return Path.Combine(ResolveDefaultLocalCacheDirectory(), "updater-state.json");
    }

    private static string ResolveDefaultLocalCacheDirectory()
    {
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            localAppData = Path.GetTempPath();
        }

        return Path.Combine(localAppData, "Sandvisor", "Updates");
    }

    private static string NormalizeVersionString(string raw)
    {
        string trimmed = raw.Trim();
        if (trimmed.StartsWith('v') || trimmed.StartsWith('V'))
        {
            trimmed = trimmed[1..].TrimStart();
        }

        int plus = trimmed.IndexOf('+');
        if (plus >= 0)
        {
            trimmed = trimmed[..plus];
        }

        return SemVer2.TryParseLenient(trimmed, out SemVer2 parsed) ? parsed.NormalizedString : trimmed;
    }

    private static void TryDeleteFileBestEffort(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }
}
