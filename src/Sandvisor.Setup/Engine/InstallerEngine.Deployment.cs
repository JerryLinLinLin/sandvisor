using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Runtime.InteropServices;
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

    private static async Task<IReadOnlyList<string>> StagePayloadAsync(
        string? payloadDirectory,
        string stagingDir,
        bool isUpdate,
        CancellationToken cancellationToken)
    {
        if (!string.IsNullOrWhiteSpace(payloadDirectory))
        {
            string setupExePath = Environment.ProcessPath ?? string.Empty;
            bool allowExternalPayload = !isUpdate
                && !HasEmbeddedPayload()
                && !string.IsNullOrWhiteSpace(setupExePath)
                && AuthenticodeVerifier.GetBinarySignatureState(setupExePath) == BinarySignatureState.ConfirmedUnsigned;
            if (!allowExternalPayload)
            {
                throw new UnauthorizedAccessException(
                    "External '--payload' directories are not permitted for signed, update, or payload-embedded installers.");
            }

            if (!Directory.Exists(payloadDirectory))
            {
                throw new DirectoryNotFoundException($"Payload directory '{payloadDirectory}' was not found.");
            }

            return await CopyPayloadDirectoryAsync(payloadDirectory, stagingDir, cancellationToken).ConfigureAwait(false);
        }

        using Stream? resourceStream = typeof(InstallerEngine).Assembly
            .GetManifestResourceStream(EmbeddedPayloadResourceName);

        if (resourceStream is null)
        {
            throw new InvalidOperationException(
                "No embedded payload was found in this installer binary. Build with scripts/Build-Installer.ps1 or pass --payload <dir>.");
        }

        return await ExtractZipPayloadAsync(resourceStream, stagingDir, cancellationToken).ConfigureAwait(false);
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

    private static async Task<IReadOnlyList<string>> ExtractZipPayloadAsync(
        Stream zipStream,
        string stagingDir,
        CancellationToken cancellationToken)
    {
        var relativePaths = new List<string>();
        string normalizedStaging = EnsureTrailingSeparator(Path.GetFullPath(stagingDir));

        using var archive = new ZipArchive(zipStream, ZipArchiveMode.Read, leaveOpen: false);
        for (int i = 0; i < archive.Entries.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            ZipArchiveEntry entry = archive.Entries[i];
            if (string.IsNullOrEmpty(entry.Name))
            {
                continue;
            }

            string normalizedRelative = entry.FullName.Replace('/', Path.DirectorySeparatorChar).TrimStart(Path.DirectorySeparatorChar);
            string destinationPath = Path.GetFullPath(Path.Combine(stagingDir, normalizedRelative));

            // Zip Slip protection
            if (!destinationPath.StartsWith(normalizedStaging, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException($"Payload archive contains an invalid path entry: '{entry.FullName}'.");
            }

            string? parentDir = Path.GetDirectoryName(destinationPath);
            if (!string.IsNullOrWhiteSpace(parentDir))
            {
                Directory.CreateDirectory(parentDir);
            }

            await using Stream entryStream = await entry.OpenAsync(cancellationToken).ConfigureAwait(false);
            await using FileStream fileStream = File.Create(destinationPath);
            await entryStream.CopyToAsync(fileStream, cancellationToken).ConfigureAwait(false);

            if (!string.Equals(normalizedRelative, ManifestFileName, StringComparison.OrdinalIgnoreCase))
            {
                relativePaths.Add(normalizedRelative);
            }
        }

        if (relativePaths.Count == 0)
        {
            throw new InvalidDataException("Embedded payload archive contains no files.");
        }

        return relativePaths;
    }

    private static async Task VerifyStagedPayloadAsync(
        string stagingDir,
        string? sourcePayloadDirectory,
        IReadOnlyList<string> stagedRelativePaths,
        CancellationToken cancellationToken)
    {
        string manifestPath = Path.Combine(stagingDir, ManifestFileName);
        if (File.Exists(manifestPath))
        {
            var expectedHashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            string[] lines = await File.ReadAllLinesAsync(manifestPath, cancellationToken).ConfigureAwait(false);
            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i].Trim();
                if (string.IsNullOrEmpty(line))
                {
                    continue;
                }

                int splitIndex = line.IndexOf(' ', StringComparison.Ordinal);
                if (splitIndex <= 0)
                {
                    throw new InvalidDataException($"Malformed SHA-256 manifest line: '{line}'.");
                }

                string expectedHash = line[..splitIndex].Trim().ToLowerInvariant();
                string relativePath = line[splitIndex..].Trim().Replace('/', Path.DirectorySeparatorChar);
                expectedHashes[relativePath] = expectedHash;
            }

            foreach (KeyValuePair<string, string> pair in expectedHashes)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string stagedFile = Path.Combine(stagingDir, pair.Key);
                if (!File.Exists(stagedFile))
                {
                    throw new FileNotFoundException($"Expected payload file '{pair.Key}' is missing after extraction.", stagedFile);
                }

                string actualHash = await ComputeSha256HexAsync(stagedFile, cancellationToken).ConfigureAwait(false);
                if (!string.Equals(actualHash, pair.Value, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidDataException(
                        $"SHA-256 verification failed for '{pair.Key}' (expected {pair.Value}, got {actualHash}).");
                }
            }
        }
        else if (!string.IsNullOrWhiteSpace(sourcePayloadDirectory))
        {
            // For dev --payload <dir> without manifest.sha256, verify staged files match source hashes byte-for-byte.
            for (int i = 0; i < stagedRelativePaths.Count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string relativePath = stagedRelativePaths[i];
                string sourceFile = Path.Combine(sourcePayloadDirectory, relativePath);
                string stagedFile = Path.Combine(stagingDir, relativePath);
                string sourceHash = await ComputeSha256HexAsync(sourceFile, cancellationToken).ConfigureAwait(false);
                string stagedHash = await ComputeSha256HexAsync(stagedFile, cancellationToken).ConfigureAwait(false);
                if (!string.Equals(sourceHash, stagedHash, StringComparison.Ordinal))
                {
                    throw new InvalidDataException($"SHA-256 verification failed while staging '{relativePath}'.");
                }
            }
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

    private static async Task<string> ComputeSha256HexAsync(string filePath, CancellationToken cancellationToken)
    {
        await using FileStream stream = File.OpenRead(filePath);
        byte[] hash = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
        return Convert.ToHexStringLower(hash);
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
        candidateRelativePaths.Add(LegacyCliAliasFileName);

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
        bool deployedCanonicalCli = false;
        bool stagedLegacyCliAlias = false;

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

            if (string.Equals(relativePath, CliExecutableFileName, StringComparison.OrdinalIgnoreCase))
            {
                deployedCanonicalCli = true;
            }
            else if (string.Equals(relativePath, LegacyCliAliasFileName, StringComparison.OrdinalIgnoreCase))
            {
                stagedLegacyCliAlias = true;
            }
        }

        if (deployedCanonicalCli && !stagedLegacyCliAlias)
        {
            _ = EnsureCliCompatibilityAlias(installDir, deployedRelativePaths);
        }
    }

    internal static bool EnsureCliCompatibilityAlias(
        string installDir,
        List<string> deployedRelativePaths,
        Func<string, string, int>? hardLinkCreator = null,
        int maxLockRetryAttempts = DefaultHardLinkLockRetryAttempts,
        int retryDelayMs = DefaultHardLinkLockRetryDelayMs)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(installDir);
        ArgumentNullException.ThrowIfNull(deployedRelativePaths);

        string canonicalCliPath = Path.Combine(installDir, CliExecutableFileName);
        if (!File.Exists(canonicalCliPath))
        {
            throw new FileNotFoundException(
                $"Canonical CLI binary '{CliExecutableFileName}' was not found in '{installDir}'.",
                canonicalCliPath);
        }

        string legacyAliasPath = Path.Combine(installDir, LegacyCliAliasFileName);
        try
        {
            FileAttributes existingAttributes = File.GetAttributes(legacyAliasPath);
            if ((existingAttributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new UnauthorizedAccessException(
                    $"Refusing to overwrite reparse point at '{legacyAliasPath}'.");
            }

            if ((existingAttributes & FileAttributes.Directory) != 0)
            {
                throw new IOException(
                    $"Cannot create CLI compatibility alias '{legacyAliasPath}' because a directory exists at that path.");
            }

            if ((existingAttributes & FileAttributes.ReadOnly) != 0)
            {
                File.SetAttributes(legacyAliasPath, existingAttributes & ~FileAttributes.ReadOnly);
            }

            File.Delete(legacyAliasPath);
        }
        catch (FileNotFoundException)
        {
            // Expected when no pre-existing alias remains after backup.
        }
        catch (DirectoryNotFoundException)
        {
            // Expected when no pre-existing alias remains after backup.
        }

        if (!ContainsPathIgnoreCase(deployedRelativePaths, LegacyCliAliasFileName))
        {
            deployedRelativePaths.Add(LegacyCliAliasFileName);
        }

        Func<string, string, int> createLink = hardLinkCreator ?? CreateHardLinkWin32;
        int attempts = Math.Max(1, maxLockRetryAttempts);
        for (int attempt = 0; attempt < attempts; attempt++)
        {
            int win32Error = createLink(legacyAliasPath, canonicalCliPath);
            if (win32Error == 0)
            {
                return true;
            }

            if (win32Error is Kernel32.ERROR_INVALID_FUNCTION or Kernel32.ERROR_NOT_SUPPORTED)
            {
                SetupDiagnosticLog.Info(string.Create(
                    CultureInfo.InvariantCulture,
                    $"Hard links are not supported in '{installDir}' (Win32 error {win32Error}); copying '{LegacyCliAliasFileName}' from '{CliExecutableFileName}'."));

                CopyFileAtomically(canonicalCliPath, legacyAliasPath, installDir);
                return false;
            }

            bool isTransientLock = win32Error is Kernel32.ERROR_SHARING_VIOLATION
                or Kernel32.ERROR_LOCK_VIOLATION
                or Kernel32.ERROR_ACCESS_DENIED;
            if (isTransientLock && attempt + 1 < attempts)
            {
                if (retryDelayMs > 0)
                {
                    Thread.Sleep(retryDelayMs);
                }

                continue;
            }

            throw new Win32Exception(
                win32Error,
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"Failed to create CLI compatibility alias '{legacyAliasPath}' linked to '{canonicalCliPath}' (Win32 error {win32Error})."));
        }

        throw new InvalidOperationException(
            $"Failed to create CLI compatibility alias '{legacyAliasPath}' linked to '{canonicalCliPath}'.");
    }

    private static int CreateHardLinkWin32(string linkPath, string targetPath)
    {
        if (Kernel32.CreateHardLinkW(linkPath, targetPath, nint.Zero) != 0)
        {
            return 0;
        }

        int error = Marshal.GetLastPInvokeError();
        return error != 0 ? error : Kernel32.ERROR_GEN_FAILURE;
    }

    private static void CopyFileAtomically(string sourcePath, string destinationPath, string directory)
    {
        string tempCopyPath = Path.Combine(directory, $".{LegacyCliAliasFileName}.{Guid.NewGuid():N}.tmp");
        try
        {
            File.Copy(sourcePath, tempCopyPath, overwrite: true);
            File.Move(tempCopyPath, destinationPath, overwrite: true);
        }
        finally
        {
            try
            {
                if (File.Exists(tempCopyPath))
                {
                    File.Delete(tempCopyPath);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Best-effort cleanup of staging copy.
            }
        }
    }

    private static bool ContainsPathIgnoreCase(List<string> paths, string candidate)
    {
        for (int i = 0; i < paths.Count; i++)
        {
            if (string.Equals(paths[i], candidate, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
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
