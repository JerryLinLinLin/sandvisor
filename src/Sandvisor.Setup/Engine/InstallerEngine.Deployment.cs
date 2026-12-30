using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Shell;
using Sandvisor.Setup.Interop;

namespace Sandvisor.Setup.Engine;

internal sealed partial class InstallerEngine
{
    private static void PreCreateUpdatesStagingRootBestEffort()
    {
        try
        {
            DirectoryAclHelper.EnsureInstallReadableDirectoryRootAtomically(
                SandvisorConstants.DefaultUpdatesStagingRoot,
                recurseSubtree: false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            SetupDiagnosticLog.Warning(
                $"Pre-creating hardened updates staging root '{SandvisorConstants.DefaultUpdatesStagingRoot}' failed; Sandvisor.Service will retry on update staging: {ex.Message}");
        }
    }

    private static Task<IReadOnlyList<string>> StagePayloadAsync(
        string? payloadDirectory,
        bool sfxStaged,
        string stagingDir,
        bool isUpdate,
        CancellationToken cancellationToken)
    {
        return StagePayloadCoreAsync(
            payloadDirectory,
            sfxStaged,
            stagingDir,
            isUpdate,
            cancellationToken,
            sfxBundleDirectoryOverride: null,
            embeddedManifestOverride: null,
            enforceElevatedBundleAcl: true);
    }

    internal static async Task<IReadOnlyList<string>> StagePayloadCoreAsync(
        string? payloadDirectory,
        bool sfxStaged,
        string stagingDir,
        bool isUpdate,
        CancellationToken cancellationToken,
        string? sfxBundleDirectoryOverride = null,
        Stream? embeddedManifestOverride = null,
        bool enforceElevatedBundleAcl = true)
    {
        if (sfxStaged)
        {
            if (!string.IsNullOrWhiteSpace(payloadDirectory))
            {
                throw new ArgumentException("Option '--payload' cannot be combined with '--sfx-staged'.");
            }

            using Stream? ownedManifestStream = embeddedManifestOverride is null
                ? typeof(InstallerEngine).Assembly.GetManifestResourceStream(EmbeddedManifestResourceName)
                : null;
            Stream? manifestStream = embeddedManifestOverride ?? ownedManifestStream;
            if (manifestStream is null)
            {
                throw new InvalidOperationException(
                    "Embedded payload SHA-256 manifest is missing from this installer binary.");
            }

            IReadOnlyDictionary<string, byte[]> manifestEntries = PayloadManifestParser.Parse(manifestStream);

            string? bundleDir = !string.IsNullOrWhiteSpace(sfxBundleDirectoryOverride)
                ? sfxBundleDirectoryOverride
                : Path.GetDirectoryName(Environment.ProcessPath);
            if (string.IsNullOrWhiteSpace(bundleDir))
            {
                throw new DirectoryNotFoundException("Unable to determine staged SFX bundle directory.");
            }

            string normalizedBundleDir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(bundleDir));
            if (!Directory.Exists(normalizedBundleDir)
                || DirectoryAclHelper.IsDirectoryReparsePoint(normalizedBundleDir))
            {
                throw new UnauthorizedAccessException(
                    $"Staged SFX bundle directory '{normalizedBundleDir}' is missing or is a reparse point.");
            }

            if (enforceElevatedBundleAcl && ProcessTokenHelper.IsCurrentProcessElevatedAdmin())
            {
                string expectedWinTemp = Path.TrimEndingDirectorySeparator(
                    Path.GetFullPath(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp")));
                string? actualParent = Path.GetDirectoryName(normalizedBundleDir);
                string leafName = Path.GetFileName(normalizedBundleDir);

                if (string.IsNullOrWhiteSpace(actualParent)
                    || !string.Equals(
                        Path.TrimEndingDirectorySeparator(Path.GetFullPath(actualParent)),
                        expectedWinTemp,
                        StringComparison.OrdinalIgnoreCase)
                    || !leafName.StartsWith(SfxStagingDirectoryPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    throw new UnauthorizedAccessException(
                        $"Staged SFX bundle directory '{normalizedBundleDir}' must be a direct '{SfxStagingDirectoryPrefix}*' child of '{expectedWinTemp}'.");
                }

                if (!DirectoryAclHelper.IsDirectoryProtectedFromNonAdminWrites(
                        normalizedBundleDir,
                        requireAdminOnlyRead: true,
                        out string? aclFailureReason))
                {
                    throw new UnauthorizedAccessException(
                        aclFailureReason
                        ?? $"Staged SFX bundle directory '{normalizedBundleDir}' does not have an Admin+SYSTEM-only ACL.");
                }
            }

            var stagedPaths = new List<string>(manifestEntries.Count);
            foreach (string relativePath in manifestEntries.Keys)
            {
                cancellationToken.ThrowIfCancellationRequested();

                string sourceFile = ResolveSafeRelativeSourceFileNoReparse(normalizedBundleDir, relativePath);
                string destinationFile = Path.Combine(stagingDir, relativePath);
                string? destinationParent = Path.GetDirectoryName(destinationFile);
                if (!string.IsNullOrWhiteSpace(destinationParent))
                {
                    Directory.CreateDirectory(destinationParent);
                }

                await CopyFileAsync(sourceFile, destinationFile, cancellationToken).ConfigureAwait(false);
                stagedPaths.Add(relativePath);
            }

            return stagedPaths;
        }

        if (!string.IsNullOrWhiteSpace(payloadDirectory))
        {
            string setupExePath = Environment.ProcessPath ?? string.Empty;
            bool allowExternalPayload = !isUpdate
                && !HasEmbeddedManifest()
                && !string.IsNullOrWhiteSpace(setupExePath)
                && AuthenticodeVerifier.GetBinarySignatureState(setupExePath) == BinarySignatureState.ConfirmedUnsigned;
            if (!allowExternalPayload)
            {
                throw new UnauthorizedAccessException(
                    "External '--payload' directories are not permitted for signed, update, or manifest-bound installers.");
            }

            if (!Directory.Exists(payloadDirectory))
            {
                throw new DirectoryNotFoundException($"Payload directory '{payloadDirectory}' was not found.");
            }

            if (DirectoryAclHelper.IsDirectoryReparsePoint(payloadDirectory))
            {
                throw new UnauthorizedAccessException(
                    $"Payload directory '{payloadDirectory}' cannot be a reparse point.");
            }

            return await CopyPayloadDirectoryAsync(payloadDirectory, stagingDir, cancellationToken).ConfigureAwait(false);
        }

        throw new InvalidOperationException(
            "No staged installer payload is available. Run the full Sandvisor installer package or pass --payload <dir> in unsigned development builds.");
    }

    private static string ResolveSafeRelativeSourceFileNoReparse(string normalizedRootDir, string normalizedRelativePath)
    {
        string[] segments = normalizedRelativePath.Split('\\');
        string current = normalizedRootDir;
        for (int i = 0; i < segments.Length - 1; i++)
        {
            current = Path.Combine(current, segments[i]);
            if (!Directory.Exists(current))
            {
                throw new DirectoryNotFoundException(
                    $"Expected staged payload subdirectory '{segments[i]}' was not found under '{normalizedRootDir}'.");
            }

            if (DirectoryAclHelper.IsDirectoryReparsePoint(current))
            {
                throw new UnauthorizedAccessException(
                    $"Refusing to follow reparse point directory '{current}' in staged payload.");
            }
        }

        string sourceFile = Path.Combine(current, segments[^1]);
        if (!File.Exists(sourceFile))
        {
            throw new FileNotFoundException(
                $"Expected staged payload file '{normalizedRelativePath}' was not found.",
                sourceFile);
        }

        if ((File.GetAttributes(sourceFile) & FileAttributes.ReparsePoint) != 0)
        {
            throw new UnauthorizedAccessException(
                $"Refusing to read reparse point file '{sourceFile}' from staged payload.");
        }

        return sourceFile;
    }

    private static async Task<IReadOnlyList<string>> CopyPayloadDirectoryAsync(
        string sourceDir,
        string stagingDir,
        CancellationToken cancellationToken)
    {
        var relativePaths = new List<string>();
        string normalizedSource = Path.GetFullPath(sourceDir);

        foreach (string sourceFile in Directory.EnumerateFiles(normalizedSource, "*", SearchOption.AllDirectories))
        {
            cancellationToken.ThrowIfCancellationRequested();

            string relativePath = Path.GetRelativePath(normalizedSource, sourceFile);
            string destinationFile = Path.Combine(stagingDir, relativePath);
            string? destinationParent = Path.GetDirectoryName(destinationFile);
            if (!string.IsNullOrWhiteSpace(destinationParent))
            {
                Directory.CreateDirectory(destinationParent);
            }

            await CopyFileAsync(sourceFile, destinationFile, cancellationToken).ConfigureAwait(false);
            if (!string.Equals(relativePath, ManifestFileName, StringComparison.OrdinalIgnoreCase))
            {
                relativePaths.Add(relativePath);
            }
        }

        if (relativePaths.Count == 0)
        {
            throw new InvalidOperationException($"Payload directory '{sourceDir}' contains no files to install.");
        }

        return relativePaths;
    }

    private static Task VerifyStagedPayloadAsync(
        string stagingDir,
        string? sourcePayloadDirectory,
        bool sfxStaged,
        IReadOnlyList<string> stagedRelativePaths,
        CancellationToken cancellationToken)
    {
        return VerifyStagedPayloadCoreAsync(
            stagingDir,
            sourcePayloadDirectory,
            sfxStaged,
            stagedRelativePaths,
            cancellationToken,
            embeddedManifestOverride: null);
    }

    internal static async Task VerifyStagedPayloadCoreAsync(
        string stagingDir,
        string? sourcePayloadDirectory,
        bool sfxStaged,
        IReadOnlyList<string> stagedRelativePaths,
        CancellationToken cancellationToken,
        Stream? embeddedManifestOverride = null)
    {
        if (sfxStaged)
        {
            using Stream? ownedManifestStream = embeddedManifestOverride is null
                ? typeof(InstallerEngine).Assembly.GetManifestResourceStream(EmbeddedManifestResourceName)
                : null;
            Stream? manifestStream = embeddedManifestOverride ?? ownedManifestStream;
            if (manifestStream is null)
            {
                throw new InvalidOperationException(
                    "Embedded payload SHA-256 manifest is missing; refusing to verify staged payload.");
            }

            IReadOnlyDictionary<string, byte[]> expectedHashes = PayloadManifestParser.Parse(manifestStream);

            string normalizedStaging = Path.GetFullPath(stagingDir);
            int observedFileCount = 0;
            foreach (string stagedFile in Directory.EnumerateFiles(normalizedStaging, "*", SearchOption.AllDirectories))
            {
                cancellationToken.ThrowIfCancellationRequested();
                string rawRel = Path.GetRelativePath(normalizedStaging, stagedFile);
                string normalizedRel = PayloadManifestParser.NormalizeManifestRelativePath(rawRel);
                if (!expectedHashes.ContainsKey(normalizedRel))
                {
                    throw new InvalidDataException(
                        $"Unexpected unlisted file '{normalizedRel}' found in staged payload directory.");
                }

                observedFileCount++;
            }

            if (observedFileCount != expectedHashes.Count)
            {
                throw new InvalidDataException(
                    $"Staged payload file count mismatch (expected {expectedHashes.Count}, found {observedFileCount}).");
            }

            foreach (KeyValuePair<string, byte[]> pair in expectedHashes)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string stagedFile = Path.Combine(normalizedStaging, pair.Key);
                if (!File.Exists(stagedFile))
                {
                    throw new FileNotFoundException(
                        $"Expected payload file '{pair.Key}' is missing after staging.",
                        stagedFile);
                }

                if ((File.GetAttributes(stagedFile) & FileAttributes.ReparsePoint) != 0)
                {
                    throw new InvalidDataException($"Staged payload file '{pair.Key}' cannot be a reparse point.");
                }

                byte[] actualBytes = await ComputeSha256BytesAsync(stagedFile, cancellationToken).ConfigureAwait(false);
                if (!CryptographicOperations.FixedTimeEquals(actualBytes, pair.Value))
                {
                    throw new InvalidDataException(
                        $"SHA-256 verification failed for '{pair.Key}' "
                        + $"(expected {Convert.ToHexStringLower(pair.Value)}, got {Convert.ToHexStringLower(actualBytes)}).");
                }
            }
        }
        else if (!string.IsNullOrWhiteSpace(sourcePayloadDirectory))
        {
            string manifestPath = Path.Combine(stagingDir, ManifestFileName);
            if (File.Exists(manifestPath))
            {
                string manifestText = await File.ReadAllTextAsync(manifestPath, cancellationToken).ConfigureAwait(false);
                IReadOnlyDictionary<string, byte[]> expectedHashes = PayloadManifestParser.ParseText(manifestText);
                foreach (KeyValuePair<string, byte[]> pair in expectedHashes)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    string stagedFile = Path.Combine(stagingDir, pair.Key);
                    if (!File.Exists(stagedFile))
                    {
                        throw new FileNotFoundException(
                            $"Expected payload file '{pair.Key}' is missing after staging.",
                            stagedFile);
                    }

                    byte[] actualBytes = await ComputeSha256BytesAsync(stagedFile, cancellationToken).ConfigureAwait(false);
                    if (!CryptographicOperations.FixedTimeEquals(actualBytes, pair.Value))
                    {
                        throw new InvalidDataException(
                            $"SHA-256 verification failed for '{pair.Key}' "
                            + $"(expected {Convert.ToHexStringLower(pair.Value)}, got {Convert.ToHexStringLower(actualBytes)}).");
                    }
                }
            }
            else
            {
                // For dev --payload <dir> without manifest.sha256, verify staged files match source hashes byte-for-byte.
                for (int i = 0; i < stagedRelativePaths.Count; i++)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    string relativePath = stagedRelativePaths[i];
                    string sourceFile = Path.Combine(sourcePayloadDirectory, relativePath);
                    string stagedFile = Path.Combine(stagingDir, relativePath);
                    byte[] sourceHash = await ComputeSha256BytesAsync(sourceFile, cancellationToken).ConfigureAwait(false);
                    byte[] stagedHash = await ComputeSha256BytesAsync(stagedFile, cancellationToken).ConfigureAwait(false);
                    if (!CryptographicOperations.FixedTimeEquals(sourceHash, stagedHash))
                    {
                        throw new InvalidDataException($"SHA-256 verification failed while staging '{relativePath}'.");
                    }
                }
            }
        }
        else
        {
            throw new InvalidOperationException(
                "Cannot verify staged payload without an SFX-staged embedded manifest or development payload directory.");
        }

        VerifyStagedServicePublisherIfSetupSigned(stagingDir);
    }

    private static void VerifyStagedServicePublisherIfSetupSigned(string stagingDir)
    {
        string setupExePath = Environment.ProcessPath ?? string.Empty;
        if (string.IsNullOrWhiteSpace(setupExePath))
        {
            return;
        }

        BinarySignatureState setupState = AuthenticodeVerifier.GetBinarySignatureState(
            setupExePath,
            out string? setupThumbprint);
        if (setupState == BinarySignatureState.ConfirmedUnsigned)
        {
            return;
        }

        if (setupState == BinarySignatureState.VerificationError || string.IsNullOrEmpty(setupThumbprint))
        {
            throw new UnauthorizedAccessException(
                "Unable to verify the Authenticode signature of the running Sandvisor installer.");
        }

        string stagedServicePath = Path.Combine(stagingDir, "Sandvisor.Service.exe");
        if (!File.Exists(stagedServicePath))
        {
            return;
        }

        string? stagedServiceThumbprint = AuthenticodeVerifier.TryGetSignerThumbprint(stagedServicePath);
        if (string.IsNullOrEmpty(stagedServiceThumbprint)
            || !string.Equals(stagedServiceThumbprint, setupThumbprint, StringComparison.OrdinalIgnoreCase))
        {
            throw new UnauthorizedAccessException(
                "Staged Sandvisor.Service.exe Authenticode signature does not match the running Sandvisor installer.");
        }
    }

    private static async Task<byte[]> ComputeSha256BytesAsync(string filePath, CancellationToken cancellationToken)
    {
        await using FileStream stream = File.OpenRead(filePath);
        return await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
    }

    private static async Task StopRunningSandvisorProcessesAsync(
        string installDir,
        string? additionalInstallDir,
        CancellationToken cancellationToken)
    {
        int currentPid = Environment.ProcessId;
        string normalizedInstallDir = EnsureTrailingSeparator(Path.GetFullPath(installDir));

        await StopProcessesByNameAsync("Sandvisor.App", currentPid, filterInstallDir: null, cancellationToken)
            .ConfigureAwait(false);
        await StopProcessesByNameAsync(CliProcessName, currentPid, filterInstallDir: normalizedInstallDir, cancellationToken)
            .ConfigureAwait(false);
        await StopProcessesByNameAsync(LegacyCliProcessName, currentPid, filterInstallDir: normalizedInstallDir, cancellationToken)
            .ConfigureAwait(false);

        if (!string.IsNullOrWhiteSpace(additionalInstallDir))
        {
            string normalizedAdditionalDir = EnsureTrailingSeparator(Path.GetFullPath(additionalInstallDir));
            if (!string.Equals(normalizedAdditionalDir, normalizedInstallDir, StringComparison.OrdinalIgnoreCase))
            {
                await StopProcessesByNameAsync(
                    CliProcessName,
                    currentPid,
                    filterInstallDir: normalizedAdditionalDir,
                    cancellationToken).ConfigureAwait(false);
                await StopProcessesByNameAsync(
                    LegacyCliProcessName,
                    currentPid,
                    filterInstallDir: normalizedAdditionalDir,
                    cancellationToken).ConfigureAwait(false);
            }
        }
    }

    private static async Task StopProcessesByNameAsync(
        string processName,
        int excludePid,
        string? filterInstallDir,
        CancellationToken cancellationToken)
    {
        Process[] processes = Process.GetProcessesByName(processName);
        var targets = new List<Process>();

        try
        {
            for (int i = 0; i < processes.Length; i++)
            {
                Process proc = processes[i];
                if (proc.Id == excludePid)
                {
                    proc.Dispose();
                    continue;
                }

                if (filterInstallDir is not null)
                {
                    string? modulePath = TryGetMainModulePath(proc);
                    if (modulePath is null || !modulePath.StartsWith(filterInstallDir, StringComparison.OrdinalIgnoreCase))
                    {
                        proc.Dispose();
                        continue;
                    }
                }

                targets.Add(proc);
            }

            // Ask GUI windows to close gracefully first
            for (int i = 0; i < targets.Count; i++)
            {
                try
                {
                    _ = targets[i].CloseMainWindow();
                }
                catch (InvalidOperationException)
                {
                    // Process already exited.
                }
            }

            if (targets.Count == 0)
            {
                return;
            }

            var stopwatch = Stopwatch.StartNew();
            while (stopwatch.Elapsed < TimeSpan.FromSeconds(3))
            {
                cancellationToken.ThrowIfCancellationRequested();
                bool anyAlive = false;
                for (int i = 0; i < targets.Count; i++)
                {
                    if (!IsProcessExited(targets[i]))
                    {
                        anyAlive = true;
                        break;
                    }
                }

                if (!anyAlive)
                {
                    return;
                }

                await Task.Delay(150, cancellationToken).ConfigureAwait(false);
            }

            // Force terminate remaining instances
            for (int i = 0; i < targets.Count; i++)
            {
                try
                {
                    if (!targets[i].HasExited)
                    {
                        // Never kill entireProcessTree: Sandvisor-Setup.exe launched via ShellExecuteEx("runas")
                        // may inherit Sandvisor.App.exe as its parent process, and all Sandvisor.App workers
                        // (--tray, --ui, --rail-worker) are already enumerated individually by name.
                        targets[i].Kill(entireProcessTree: false);
                        _ = targets[i].WaitForExit(3000);
                    }
                }
                catch (InvalidOperationException)
                {
                    // Already exited.
                }
                catch (Win32Exception)
                {
                    // Terminating or inaccessible.
                }
            }
        }
        finally
        {
            for (int i = 0; i < targets.Count; i++)
            {
                targets[i].Dispose();
            }
        }
    }

    internal static void BackupExistingBinaries(
        string installDir,
        string rollbackDir,
        IReadOnlyList<string> stagedRelativePaths,
        List<string> backedUpRelativePaths)
    {
        string? currentExe = Environment.ProcessPath is not null ? Path.GetFullPath(Environment.ProcessPath) : null;
        var candidateRelativePaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < stagedRelativePaths.Count; i++)
        {
            candidateRelativePaths.Add(stagedRelativePaths[i]);
        }

        for (int i = 0; i < s_obsoleteRootRelativePaths.Length; i++)
        {
            candidateRelativePaths.Add(s_obsoleteRootRelativePaths[i]);
        }

        candidateRelativePaths.Add(InstalledSetupFileName);

        foreach (string relativePath in candidateRelativePaths)
        {
            string existingFile = Path.Combine(installDir, relativePath);
            if (!File.Exists(existingFile))
            {
                continue;
            }

            string fullExisting = Path.GetFullPath(existingFile);
            if (currentExe is not null && string.Equals(fullExisting, currentExe, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string backupDestination = Path.Combine(rollbackDir, relativePath);
            string? backupParent = Path.GetDirectoryName(backupDestination);
            if (!string.IsNullOrWhiteSpace(backupParent))
            {
                Directory.CreateDirectory(backupParent);
            }

            File.Move(existingFile, backupDestination, overwrite: true);
            backedUpRelativePaths.Add(relativePath);
        }
    }

    internal static void DeployStagedFiles(
        string stagingDir,
        string installDir,
        IReadOnlyList<string> stagedRelativePaths,
        List<string> deployedRelativePaths)
    {
        string? currentExe = Environment.ProcessPath is not null ? Path.GetFullPath(Environment.ProcessPath) : null;

        for (int i = 0; i < stagedRelativePaths.Count; i++)
        {
            string relativePath = stagedRelativePaths[i];
            string sourcePath = Path.Combine(stagingDir, relativePath);
            string destinationPath = Path.Combine(installDir, relativePath);

            if (currentExe is not null
                && string.Equals(Path.GetFullPath(destinationPath), currentExe, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string? parentDir = Path.GetDirectoryName(destinationPath);
            if (!string.IsNullOrWhiteSpace(parentDir))
            {
                Directory.CreateDirectory(parentDir);
            }

            File.Move(sourcePath, destinationPath, overwrite: true);
            deployedRelativePaths.Add(relativePath);
        }
    }

    private static bool CopySelfToInstallDirectory(string installDir)
    {
        string? currentExe = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(currentExe) || !File.Exists(currentExe))
        {
            return false;
        }

        string destinationSetupExe = Path.Combine(installDir, InstalledSetupFileName);
        if (string.Equals(
            Path.GetFullPath(currentExe),
            Path.GetFullPath(destinationSetupExe),
            StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        File.Copy(currentExe, destinationSetupExe, overwrite: true);
        return true;
    }

    private static async Task<bool> RollbackAsync(
        string installDir,
        string rollbackDir,
        List<string> deployedRelativePaths,
        List<string> backedUpRelativePaths,
        bool serviceExistedBefore,
        bool serviceWasRunningBefore,
        string previousServiceExePath)
    {
        bool succeeded = true;

        try
        {
            await ServiceControlManager.StopServiceAsync(TimeSpan.FromSeconds(15)).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is Win32Exception or TimeoutException)
        {
            SetupDiagnosticLog.Warning("Rollback: failed to stop SandvisorService before restoring binaries.", ex);
            succeeded = false;
        }

        ReleaseShellExtensionLocks(installDir, previousInstallDir: null);

        if (!RollbackFiles(installDir, rollbackDir, deployedRelativePaths, backedUpRelativePaths))
        {
            succeeded = false;
        }

        if (serviceExistedBefore)
        {
            string serviceExe = File.Exists(previousServiceExePath)
                ? previousServiceExePath
                : Path.Combine(installDir, "Sandvisor.Service.exe");
            try
            {
                if (File.Exists(serviceExe))
                {
                    await ServiceControlManager.InstallOrUpdateServiceAsync(serviceExe).ConfigureAwait(false);
                }

                if (serviceWasRunningBefore)
                {
                    await ServiceControlManager.StartServiceAsync(TimeSpan.FromSeconds(15)).ConfigureAwait(false);
                }
            }
            catch (Exception ex) when (ex is Win32Exception or TimeoutException or InvalidOperationException)
            {
                SetupDiagnosticLog.Warning($"Rollback: failed to restore SandvisorService using '{serviceExe}'.", ex);
                succeeded = false;
            }
        }

        return succeeded;
    }

    internal static bool RollbackFiles(
        string installDir,
        string rollbackDir,
        IReadOnlyList<string> deployedRelativePaths,
        IReadOnlyList<string> backedUpRelativePaths)
    {
        bool succeeded = true;
        string normalizedInstallDir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(installDir));
        string installDirWithSeparator = EnsureTrailingSeparator(normalizedInstallDir);
        var candidateCleanupDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < deployedRelativePaths.Count; i++)
        {
            string deployedPath = Path.Combine(installDir, deployedRelativePaths[i]);
            string? deployedParent = Path.GetDirectoryName(Path.GetFullPath(deployedPath));
            if (!string.IsNullOrWhiteSpace(deployedParent))
            {
                candidateCleanupDirs.Add(Path.TrimEndingDirectorySeparator(deployedParent));
            }

            try
            {
                if (File.Exists(deployedPath))
                {
                    File.Delete(deployedPath);
                }
            }
            catch (IOException ex)
            {
                SetupDiagnosticLog.Warning($"Rollback: failed to remove deployed file '{deployedPath}'.", ex);
                succeeded = false;
            }
        }

        for (int i = 0; i < backedUpRelativePaths.Count; i++)
        {
            string relativePath = backedUpRelativePaths[i];
            string backupFile = Path.Combine(rollbackDir, relativePath);
            string originalPath = Path.Combine(installDir, relativePath);
            try
            {
                if (File.Exists(backupFile))
                {
                    string? originalParent = Path.GetDirectoryName(originalPath);
                    if (!string.IsNullOrWhiteSpace(originalParent))
                    {
                        Directory.CreateDirectory(originalParent);
                    }

                    File.Move(backupFile, originalPath, overwrite: true);
                }
            }
            catch (IOException ex)
            {
                SetupDiagnosticLog.Warning($"Rollback: failed to restore backup file '{originalPath}'.", ex);
                succeeded = false;
            }
        }

        // Remove newly created subdirectories (e.g., ShellExt\) left empty after restoring prior files.
        List<string> orderedCleanupDirs = [.. candidateCleanupDirs];
        orderedCleanupDirs.Sort(static (a, b) => b.Length.CompareTo(a.Length));
        for (int i = 0; i < orderedCleanupDirs.Count; i++)
        {
            string current = orderedCleanupDirs[i];
            while (current.StartsWith(installDirWithSeparator, StringComparison.OrdinalIgnoreCase)
                && !string.Equals(current, normalizedInstallDir, StringComparison.OrdinalIgnoreCase))
            {
                if (!Directory.Exists(current) || DirectoryAclHelper.IsDirectoryReparsePoint(current))
                {
                    break;
                }

                try
                {
                    Directory.Delete(current, recursive: false);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    break;
                }

                string? parent = Path.GetDirectoryName(current);
                if (string.IsNullOrWhiteSpace(parent))
                {
                    break;
                }

                current = Path.TrimEndingDirectorySeparator(parent);
            }
        }

        return succeeded;
    }

    private static void ReleaseShellExtensionLocks(string installDir, string? previousInstallDir)
    {
        ReleaseShellExtensionLocksInDirectory(installDir);

        if (!string.IsNullOrWhiteSpace(previousInstallDir)
            && !string.Equals(previousInstallDir, installDir, StringComparison.OrdinalIgnoreCase))
        {
            ReleaseShellExtensionLocksInDirectory(previousInstallDir);
        }
    }

    private static void ReleaseShellExtensionLocksInDirectory(string installDirectory)
    {
        // Release locks on both the isolated ShellExt\ path (current) and the legacy install-root path (<= v1.5.0).
        ShellExtensionLockReleaser.ReleaseDllHostLocksBestEffort(
            Path.Combine(
                installDirectory,
                ModernContextMenuRegistrar.ShellExtDirectoryName,
                ModernContextMenuRegistrar.ShellExtDllFileName));
        ShellExtensionLockReleaser.ReleaseDllHostLocksBestEffort(
            Path.Combine(installDirectory, ModernContextMenuRegistrar.ShellExtDllFileName));
    }

    private static int ComputeDirectorySizeKb(string directory)
    {
        long totalBytes = 0;
        foreach (string file in Directory.EnumerateFiles(directory, "*", SearchOption.AllDirectories))
        {
            string relativePath = Path.GetRelativePath(directory, file);
            if (relativePath.StartsWith(".staging-", StringComparison.OrdinalIgnoreCase)
                || relativePath.StartsWith(".rollback-", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            try
            {
                totalBytes += new FileInfo(file).Length;
            }
            catch (IOException)
            {
                // Ignore transient file stats error.
            }
        }

        long kb = (totalBytes + 1023) / 1024;
        return (int)Math.Clamp(kb, 1, int.MaxValue);
    }

    private static async Task CopyFileAsync(string source, string destination, CancellationToken cancellationToken)
    {
        await using FileStream input = File.OpenRead(source);
        await using FileStream output = File.Create(destination);
        await input.CopyToAsync(output, cancellationToken).ConfigureAwait(false);
    }

    private static string? TryGetMainModulePath(Process process)
    {
        try
        {
            return process.MainModule?.FileName;
        }
        catch (Win32Exception)
        {
            return null;
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    private static bool IsProcessExited(Process process)
    {
        try
        {
            return process.HasExited;
        }
        catch (InvalidOperationException)
        {
            return true;
        }
        catch (Win32Exception)
        {
            return true;
        }
    }
}
