using System.Globalization;
using System.Reflection;
using System.Security.AccessControl;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Updates;
using Sandvisor.Core.Versioning;

namespace Sandvisor.Service.Orchestration;

/// <summary>
/// Authenticode-verified staging coordinator for Sandvisor auto-updates inside <c>Sandvisor.Service</c>.
/// Reads user-downloaded installer files safely via caller-impersonated exclusive write-locked handles,
/// verifies SHA-256 + Authenticode + RFC 3161 timestamp + publisher identity + PE identity + SemVer
/// anti-downgrade inside an Admin-only temp directory, and atomically publishes verified installers
/// into the sibling <c>C:\ProgramData\SandvisorUpdates\&lt;ver&gt;\</c> directory (<c>Users: ReadAndExecute</c>).
/// </summary>
public sealed partial class UpdateStagingCoordinator : IDisposable
{
    private const int MaxRetainedStagedVersions = 2;
    private static readonly TimeSpan s_deferredCleanupDelay = TimeSpan.FromSeconds(60);
    private static readonly UTF8Encoding s_utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private readonly string _stagingRoot;
    private readonly string _dataRoot;
    private readonly string _serviceExecutablePath;
    private readonly string _currentServiceVersion;
    private readonly SemVer2 _currentServiceSemVer;
    private readonly bool _allowUnsignedDevOverride;
    private readonly ILogger _logger;
    private readonly SemaphoreSlim _stageGate = new(1, 1);
    private int _disposed;

    public UpdateStagingCoordinator(
        string dataRoot,
        ILogger? logger = null,
        string? stagingRoot = null,
        string? serviceExecutablePath = null,
        string? currentServiceVersion = null,
        bool? allowUnsignedDevOverride = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataRoot);

        _dataRoot = Path.GetFullPath(dataRoot);
        _stagingRoot = string.IsNullOrWhiteSpace(stagingRoot)
            ? SandvisorConstants.DefaultUpdatesStagingRoot
            : Path.GetFullPath(stagingRoot);
        _serviceExecutablePath = string.IsNullOrWhiteSpace(serviceExecutablePath)
            ? (Environment.ProcessPath ?? string.Empty)
            : Path.GetFullPath(serviceExecutablePath);
        _currentServiceVersion = string.IsNullOrWhiteSpace(currentServiceVersion)
            ? ResolveCurrentServiceVersion()
            : currentServiceVersion.Trim();
        _ = SemVer2.TryParseLenient(_currentServiceVersion, out _currentServiceSemVer);
        _logger = logger ?? NullLogger.Instance;

        if (allowUnsignedDevOverride.HasValue)
        {
            _allowUnsignedDevOverride = allowUnsignedDevOverride.Value;
        }
        else
        {
            // Fail closed: only allow unsigned dev override when the running binary is confirmed unsigned.
            bool serviceIsSignedOrUnverified = !string.IsNullOrWhiteSpace(_serviceExecutablePath)
                && ServiceSelfIdentity.GetBinarySignatureStateCachedForSelf(_serviceExecutablePath)
                    != BinarySignatureState.ConfirmedUnsigned;
            _allowUnsignedDevOverride = !serviceIsSignedOrUnverified
                && string.Equals(
                    Environment.GetEnvironmentVariable(UpdateCoordinator.DevAllowUnsignedEnvVar),
                    "1",
                    StringComparison.Ordinal);
        }
    }

    public string StagingRoot => _stagingRoot;

    public string CurrentServiceVersion => _currentServiceVersion;

    public async Task<IpcResponse> HandleStageVerifiedUpdatePackageAsync(
        string requestId,
        StageUpdatePackageRequest? request,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(caller);

        if (request is null
            || string.IsNullOrWhiteSpace(request.SourceFilePath)
            || string.IsNullOrWhiteSpace(request.ExpectedVersion)
            || string.IsNullOrWhiteSpace(request.ExpectedSha256))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        if (!SemVer2.TryParseStrict(request.ExpectedVersion, out SemVer2 requestedSemVer))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"Invalid expected update version '{request.ExpectedVersion}'.");
        }

        if (requestedSemVer <= _currentServiceSemVer)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"Update version '{requestedSemVer}' is not newer than installed service version '{_currentServiceSemVer}'.");
        }

        if (request.RequestedChannel == UpdateChannel.Stable && requestedSemVer.IsPrerelease)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"Pre-release version '{requestedSemVer}' is not allowed on the Stable channel.");
        }

        await _stageGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        string? tempCopyPath = null;
        try
        {
            EnsureStagingDirectoriesHardened();
            string tempDir = Path.Combine(_stagingRoot, ".tmp");

            // Open the caller's downloaded file impersonating the caller, refusing reparse points
            // and holding an exclusive write lock (FILE_SHARE_READ only).
            (SafeFileHandle sourceHandle, _, long sourceLength) =
                SafeHostFileAccess.OpenFileHandleExclusiveWriteLockedNoReparseAsCaller(
                    caller,
                    request.SourceFilePath);

            using (sourceHandle)
            {
                if (sourceLength <= 0 || sourceLength > UpdateFeedClient.MaxInstallerBytes)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: $"Update package size ({sourceLength} bytes) is outside permitted bounds.");
                }

                tempCopyPath = Path.Combine(tempDir, $"stage-{Guid.NewGuid():N}.exe");
                await CopyBoundedFromHandleAsync(sourceHandle, tempCopyPath, sourceLength, cancellationToken)
                    .ConfigureAwait(false);
            }

            // Perform full SHA-256 + Authenticode + RFC 3161 + Publisher + PE identity + SemVer verification
            // strictly inside the Admin+SYSTEM-only temp directory.
            UpdatePackageVerificationResult verification = UpdatePackageVerifier.VerifyUpdatePackageFile(
                stagedFilePath: tempCopyPath,
                referenceSignedBinaryPath: _serviceExecutablePath,
                expectedSha256: request.ExpectedSha256,
                expectedVersion: requestedSemVer.NormalizedString,
                currentInstalledVersion: _currentServiceVersion,
                requestedChannel: request.RequestedChannel,
                checkOnlineRevocation: true,
                allowUnsignedDevOverride: _allowUnsignedDevOverride);

            if (!verification.IsValid || string.IsNullOrWhiteSpace(verification.VerifiedVersion))
            {
                LogStageVerificationFailed(
                    _logger,
                    request.ExpectedVersion,
                    verification.FailureCode ?? "Unknown",
                    verification.FailureReason ?? "Verification failed.");
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: verification.FailureReason ?? "Update package verification failed.");
            }

            // Derive target path strictly from the verified PE SemVer (never from caller-supplied strings).
            string verifiedVer = verification.VerifiedVersion;
            string versionDir = Path.Combine(_stagingRoot, verifiedVer);
            if (Directory.Exists(versionDir) && DirectoryAclHelper.IsDirectoryReparsePoint(versionDir))
            {
                throw new UnauthorizedAccessException(
                    $"Update staging subdirectory '{versionDir}' is a reparse point.");
            }

            Directory.CreateDirectory(versionDir);
            string finalFileName = UpdateFeedClient.BuildExpectedInstallerFileName(verifiedVer);
            string finalPath = Path.Combine(versionDir, finalFileName);
            if (File.Exists(finalPath) && (File.GetAttributes(finalPath) & FileAttributes.ReparsePoint) != 0)
            {
                throw new UnauthorizedAccessException(
                    $"Update staging destination '{finalPath}' is a reparse point.");
            }

            File.Move(tempCopyPath, finalPath, overwrite: true);
            tempCopyPath = null;

            ApplyReadExecuteAclToVerifiedVersionDir(versionDir);
            CleanupStaleAndExcessStagedVersionsBestEffort(keepVersion: verifiedVer);

            LogPackageStaged(_logger, verifiedVer, finalPath);
            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                StagedUpdateInstallerPath: finalPath);
        }
        finally
        {
            if (tempCopyPath is not null)
            {
                TryDeleteFileBestEffort(tempCopyPath);
            }

            _stageGate.Release();
        }
    }

    public void RecordVersionTransitionAndScheduleCleanup(
        ActivityLogStore activityLog,
        CancellationToken serviceShutdownToken)
    {
        ArgumentNullException.ThrowIfNull(activityLog);

        string versionFile = Path.Combine(_dataRoot, SandvisorConstants.ServiceVersionFileName);
        try
        {
            string? previousRaw = File.Exists(versionFile) && (File.GetAttributes(versionFile) & FileAttributes.ReparsePoint) == 0
                ? File.ReadAllText(versionFile, Encoding.UTF8).Trim()
                : null;

            if (!string.IsNullOrWhiteSpace(previousRaw)
                && SemVer2.TryParseLenient(previousRaw, out SemVer2 prevVer)
                && _currentServiceSemVer > prevVer)
            {
                string prevDisplay = $"v{prevVer.NormalizedString}";
                string currDisplay = $"v{_currentServiceSemVer.NormalizedString}";
                activityLog.Record(
                    ActivityCategory.System,
                    ActivitySeverity.Success,
                    SandvisorLocalizer.Format("Activity.ServiceUpdated", currDisplay),
                    SandvisorLocalizer.Format("Activity.ServiceUpdatedDetail", prevDisplay, currDisplay),
                    titleKey: "Activity.ServiceUpdated",
                    titleArgs: [currDisplay],
                    detailKey: "Activity.ServiceUpdatedDetail",
                    detailArgs: [prevDisplay, currDisplay],
                    isPublicSystemEvent: true);
            }

            if (!string.Equals(previousRaw, _currentServiceVersion, StringComparison.OrdinalIgnoreCase))
            {
                string tmpVersionFile = $"{versionFile}.{Guid.NewGuid():N}.tmp";
                try
                {
                    File.WriteAllText(tmpVersionFile, _currentServiceVersion, s_utf8NoBom);
                    File.Move(tmpVersionFile, versionFile, overwrite: true);
                }
                finally
                {
                    TryDeleteFileBestEffort(tmpVersionFile);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogVersionFileWarning(_logger, versionFile, ex);
        }

        // Defer cleanup 60s so a still-running Sandvisor-Setup.exe (--update) finishes cleanly
        // before we delete its staged executable from C:\ProgramData\SandvisorUpdates\.
        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(s_deferredCleanupDelay, serviceShutdownToken).ConfigureAwait(false);
                CleanupStaleAndExcessStagedVersionsBestEffort(keepVersion: null);
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                LogDeferredCleanupWarning(_logger, ex);
            }
        }, CancellationToken.None);
    }

    public void CleanupStaleAndExcessStagedVersionsBestEffort(string? keepVersion)
    {
        try
        {
            if (!Directory.Exists(_stagingRoot) || DirectoryAclHelper.IsDirectoryReparsePoint(_stagingRoot))
            {
                return;
            }

            if (ProcessTokenHelper.IsCurrentProcessElevatedAdmin()
                && !DirectoryAclHelper.IsOwnedByAdminOrSystem(_stagingRoot))
            {
                return;
            }

            // Clean any abandoned temporary staging files older than 5 minutes.
            string tempDir = Path.Combine(_stagingRoot, ".tmp");
            if (Directory.Exists(tempDir) && !DirectoryAclHelper.IsDirectoryReparsePoint(tempDir))
            {
                DateTime cutoffUtc = DateTime.UtcNow - TimeSpan.FromMinutes(5);
                foreach (string file in Directory.EnumerateFiles(tempDir, "stage-*.exe"))
                {
                    try
                    {
                        if (File.GetLastWriteTimeUtc(file) < cutoffUtc)
                        {
                            File.Delete(file);
                        }
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                    }
                }
            }

            var retained = new List<(SemVer2 Version, string DirPath)>();
            foreach (string dir in Directory.EnumerateDirectories(_stagingRoot))
            {
                string leaf = Path.GetFileName(dir);
                if (string.Equals(leaf, ".tmp", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (!SemVer2.TryParseStrict(leaf, out SemVer2 dirVer) || dirVer <= _currentServiceSemVer)
                {
                    TryDeleteDirectoryBestEffort(dir);
                    continue;
                }

                retained.Add((dirVer, dir));
            }

            if (retained.Count <= MaxRetainedStagedVersions)
            {
                return;
            }

            // Sort descending (keep newest + explicitly kept version, evict oldest beyond quota).
            retained.Sort((a, b) => b.Version.CompareTo(a.Version));
            int keptCount = 0;
            for (int i = 0; i < retained.Count; i++)
            {
                bool isExplicitKeep = !string.IsNullOrWhiteSpace(keepVersion)
                    && string.Equals(retained[i].Version.NormalizedString, keepVersion, StringComparison.OrdinalIgnoreCase);

                if (isExplicitKeep || keptCount < MaxRetainedStagedVersions)
                {
                    keptCount++;
                }
                else
                {
                    TryDeleteDirectoryBestEffort(retained[i].DirPath);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogDeferredCleanupWarning(_logger, ex);
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _stageGate.Dispose();
    }

    private void EnsureStagingDirectoriesHardened()
    {
        DirectoryAclHelper.EnsureInstallReadableDirectoryRootAtomically(_stagingRoot);

        string tempDir = Path.Combine(_stagingRoot, ".tmp");
        _ = DirectoryAclHelper.EnsureAdminOnlyDirectoryAtomically(
            tempDir,
            quarantineUntrustedExisting: true,
            takeOwnershipIfExistingRealDirectory: true);
    }

    private static void ApplyReadExecuteAclToVerifiedVersionDir(string versionDir)
    {
        if (!ProcessTokenHelper.IsCurrentProcessElevatedAdmin())
        {
            return;
        }

        DirectoryAclHelper.HardenInstallDirectoryAcl(versionDir);
    }

    private static async Task CopyBoundedFromHandleAsync(
        SafeFileHandle sourceHandle,
        string destinationPath,
        long expectedLength,
        CancellationToken cancellationToken)
    {
        await using var sourceStream = new FileStream(sourceHandle, FileAccess.Read, bufferSize: 81920, isAsync: false);
        await using var destStream = new FileStream(
            destinationPath,
            FileMode.CreateNew,
            FileAccess.Write,
            FileShare.None,
            bufferSize: 81920,
            FileOptions.Asynchronous | FileOptions.WriteThrough);

        byte[] buffer = new byte[81920];
        long totalCopied = 0;
        while (true)
        {
            int read = await sourceStream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            totalCopied += read;
            if (totalCopied > expectedLength || totalCopied > UpdateFeedClient.MaxInstallerBytes)
            {
                throw new InvalidDataException("Update package exceeded permitted size during staging copy.");
            }

            await destStream.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
        }

        if (totalCopied != expectedLength)
        {
            throw new InvalidDataException(
                $"Update package size changed during staging copy (expected {expectedLength}, copied {totalCopied}).");
        }

        await destStream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private static string ResolveCurrentServiceVersion()
    {
        Assembly assembly = typeof(UpdateStagingCoordinator).Assembly;
        string? info = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(info))
        {
            int plus = info.IndexOf('+');
            string clean = (plus >= 0 ? info[..plus] : info).Trim();
            if (clean.StartsWith('v') || clean.StartsWith('V'))
            {
                clean = clean[1..];
            }

            if (SemVer2.TryParseLenient(clean, out SemVer2 parsed))
            {
                return parsed.NormalizedString;
            }
        }

        Version? ver = assembly.GetName().Version;
        return ver is not null
            ? string.Create(CultureInfo.InvariantCulture, $"{Math.Max(0, ver.Major)}.{Math.Max(0, ver.Minor)}.{Math.Max(0, ver.Build)}")
            : "1.0.0";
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

    private static void TryDeleteDirectoryBestEffort(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    [LoggerMessage(
        EventId = 3201,
        Level = LogLevel.Information,
        Message = "Staged verified update package v{Version} at '{Path}'.")]
    private static partial void LogPackageStaged(ILogger logger, string version, string path);

    [LoggerMessage(
        EventId = 3202,
        Level = LogLevel.Warning,
        Message = "Rejected update package v{Version} during verification ({Code}): {Reason}")]
    private static partial void LogStageVerificationFailed(ILogger logger, string version, string code, string reason);

    [LoggerMessage(
        EventId = 3203,
        Level = LogLevel.Debug,
        Message = "Best-effort service version tracking file update failed for '{Path}'.")]
    private static partial void LogVersionFileWarning(ILogger logger, string path, Exception exception);

    [LoggerMessage(
        EventId = 3204,
        Level = LogLevel.Debug,
        Message = "Deferred staged update cache cleanup encountered an error.")]
    private static partial void LogDeferredCleanupWarning(ILogger logger, Exception exception);
}
