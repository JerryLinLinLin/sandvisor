using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Models;

namespace Sandvisor.GuestAgent.Hooks;

internal sealed record StagedHookBinaryInfo(
    string Architecture,
    string StagedPath,
    string Sha256,
    long SizeBytes);

/// <summary>
/// Stages Authenticode-stripped <c>Sandvisor.Hook.x64.dll</c> and <c>Sandvisor.Hook.x86.dll</c>
/// binaries into a dedicated read-only guest directory with strict B6 ACLs (<c>SYSTEM:F</c>,
/// <c>Users:RX</c>, <c>Everyone:RX</c>, and best-effort <c>ALL APPLICATION PACKAGES:RX</c>;
/// zero Write for non-SYSTEM) so Medium/Low-IL processes load them without <c>STATUS_ACCESS_DENIED</c>.
/// </summary>
internal sealed class HookBinaryStager
{
    private const int MaxHookBinaryBytes = 16 * 1024 * 1024;
    private const string AllApplicationPackagesSidString = "S-1-15-2-1";

    private static readonly SecurityIdentifier s_localSystemSid = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier s_builtinUsersSid = new(WellKnownSidType.BuiltinUsersSid, null);
    private static readonly SecurityIdentifier s_worldSid = new(WellKnownSidType.WorldSid, null);

    private readonly string _stagingDirectory;
    private readonly string? _localFallbackDirectory;
    private readonly ILogger? _logger;
    private readonly Lock _stageLock = new();

    private string? _stagedX64Path;
    private string? _stagedX86Path;
    private string? _stagedX64Sha256;
    private string? _stagedX86Sha256;
    private MemoryStream? _pendingX64Upload;
    private MemoryStream? _pendingX86Upload;

    public HookBinaryStager(
        string? stagingDirectoryOverride = null,
        string? localFallbackDirectory = null,
        ILogger? logger = null)
    {
        _stagingDirectory = ResolveStagingDirectory(stagingDirectoryOverride);
        _localFallbackDirectory = string.IsNullOrWhiteSpace(localFallbackDirectory)
            ? null
            : Path.GetFullPath(localFallbackDirectory.Trim());
        _logger = logger;
    }

    public string StagingDirectory => _stagingDirectory;

    public StagedHookBinaryInfo? StageChunk(
        string architecture,
        byte[] chunkBytes,
        long fileOffset,
        bool isFinalChunk,
        string? expectedSha256 = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(architecture);
        ArgumentNullException.ThrowIfNull(chunkBytes);

        if (fileOffset == 0 && isFinalChunk)
        {
            return StageBinary(architecture, chunkBytes, expectedSha256);
        }

        string normalizedArch = NormalizeArchitecture(architecture);
        if (fileOffset < 0 || fileOffset > MaxHookBinaryBytes)
        {
            throw new InvalidDataException($"Hook binary chunk offset {fileOffset} is out of bounds.");
        }

        byte[]? completedBytes = null;
        lock (_stageLock)
        {
            ref MemoryStream? pending = ref (normalizedArch == "x64"
                ? ref _pendingX64Upload
                : ref _pendingX86Upload);

            if (fileOffset == 0)
            {
                pending?.Dispose();
                pending = new MemoryStream(Math.Max(chunkBytes.Length, 64 * 1024));
            }
            else if (pending is null || pending.Length != fileOffset)
            {
                long expectedOffset = pending?.Length ?? 0L;
                throw new InvalidDataException(
                    $"Out-of-order hook binary chunk for {normalizedArch}: expected offset {expectedOffset}, received {fileOffset}.");
            }

            if (pending.Length + chunkBytes.Length > MaxHookBinaryBytes)
            {
                pending.Dispose();
                pending = null;
                throw new InvalidDataException(
                    $"Hook binary upload for {normalizedArch} exceeded hard limit {MaxHookBinaryBytes} bytes.");
            }

            pending.Write(chunkBytes, 0, chunkBytes.Length);

            if (!isFinalChunk)
            {
                return null;
            }

            completedBytes = pending.ToArray();
            pending.Dispose();
            pending = null;
        }

        return StageBinary(normalizedArch, completedBytes, expectedSha256);
    }

    public StagedHookBinaryInfo StageBinary(
        string architecture,
        byte[] binaryBytes,
        string? expectedSha256 = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(architecture);
        ArgumentNullException.ThrowIfNull(binaryBytes);

        string normalizedArch = NormalizeArchitecture(architecture);
        string fileName = normalizedArch == "x64"
            ? SandvisorConstants.HookX64DllFileName
            : SandvisorConstants.HookX86DllFileName;

        if (binaryBytes.Length < 64 || binaryBytes.Length > MaxHookBinaryBytes)
        {
            throw new InvalidDataException(
                $"Hook binary size ({binaryBytes.Length} bytes) is outside valid bounds.");
        }

        if (binaryBytes[0] != (byte)'M' || binaryBytes[1] != (byte)'Z')
        {
            throw new InvalidDataException("Hook binary payload is not a valid PE image (missing MZ header).");
        }

        string actualSha256 = ComputeSha256Hex(binaryBytes);
        if (!string.IsNullOrWhiteSpace(expectedSha256))
        {
            string normalizedExpected = expectedSha256.Trim().ToLowerInvariant();
            if (!string.Equals(actualSha256, normalizedExpected, StringComparison.Ordinal))
            {
                throw new InvalidDataException(
                    $"Hook binary SHA-256 mismatch for {normalizedArch}: expected '{normalizedExpected}', actual '{actualSha256}'.");
            }
        }

        lock (_stageLock)
        {
            EnsureSecureStagingDirectory();

            string primaryPath = Path.Combine(_stagingDirectory, fileName);
            if (primaryPath.Length >= HookAbiConstants.BootstrapMaxPathChars)
            {
                throw new PathTooLongException(
                    $"Staged hook DLL path exceeds {HookAbiConstants.BootstrapMaxPathChars - 1} characters.");
            }

            string committedPath = CommitBinaryAtomically(primaryPath, normalizedArch, binaryBytes, actualSha256);

            if (normalizedArch == "x64")
            {
                _stagedX64Path = committedPath;
                _stagedX64Sha256 = actualSha256;
            }
            else
            {
                _stagedX86Path = committedPath;
                _stagedX86Sha256 = actualSha256;
            }

            if (_logger is not null)
            {
                HookBinaryStagerLog.StagedBinary(_logger, normalizedArch, committedPath, actualSha256, binaryBytes.Length);
            }

            return new StagedHookBinaryInfo(normalizedArch, committedPath, actualSha256, binaryBytes.Length);
        }
    }

    public bool TryGetHookDllPath(bool isWow64, out string dllPath)
    {
        string? cachedPath = isWow64 ? Volatile.Read(ref _stagedX86Path) : Volatile.Read(ref _stagedX64Path);
        if (IsUsableHookFile(cachedPath))
        {
            dllPath = cachedPath!;
            return true;
        }

        string fileName = isWow64
            ? SandvisorConstants.HookX86DllFileName
            : SandvisorConstants.HookX64DllFileName;

        string defaultStagedPath = Path.Combine(_stagingDirectory, fileName);
        if (IsUsableHookFile(defaultStagedPath))
        {
            if (isWow64)
            {
                Volatile.Write(ref _stagedX86Path, defaultStagedPath);
            }
            else
            {
                Volatile.Write(ref _stagedX64Path, defaultStagedPath);
            }

            dllPath = defaultStagedPath;
            return true;
        }

        if (!string.IsNullOrWhiteSpace(_localFallbackDirectory))
        {
            string fallbackPath = Path.Combine(_localFallbackDirectory, fileName);
            if (IsUsableHookFile(fallbackPath))
            {
                dllPath = fallbackPath;
                return true;
            }
        }

        dllPath = string.Empty;
        return false;
    }

    public (string? X64Sha256, string? X86Sha256) GetStagedHashes()
    {
        return (Volatile.Read(ref _stagedX64Sha256), Volatile.Read(ref _stagedX86Sha256));
    }

    private static string ResolveStagingDirectory(string? stagingDirectoryOverride)
    {
        if (!string.IsNullOrWhiteSpace(stagingDirectoryOverride))
        {
            return Path.GetFullPath(stagingDirectoryOverride.Trim());
        }

        string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (string.IsNullOrWhiteSpace(programData))
        {
            programData = @"C:\ProgramData";
        }

        return Path.Combine(programData, "Microsoft", "Windows", "SysCacheHook");
    }

    private static string NormalizeArchitecture(string architecture)
    {
        string trimmed = architecture.Trim().ToLowerInvariant();
        return trimmed switch
        {
            "x64" or "amd64" => "x64",
            "x86" or "wow64" or "i386" => "x86",
            _ => throw new ArgumentException(
                $"Unsupported hook architecture '{architecture}'. Expected 'x64' or 'x86'.",
                nameof(architecture)),
        };
    }

    private static bool IsUsableHookFile(string? candidatePath)
    {
        if (string.IsNullOrWhiteSpace(candidatePath)
            || candidatePath.Length >= HookAbiConstants.BootstrapMaxPathChars)
        {
            return false;
        }

        try
        {
            if (!File.Exists(candidatePath))
            {
                return false;
            }

            FileAttributes attrs = File.GetAttributes(candidatePath);
            if ((attrs & FileAttributes.ReparsePoint) != 0)
            {
                return false;
            }

            string? dir = Path.GetDirectoryName(candidatePath);
            if (!string.IsNullOrWhiteSpace(dir)
                && Directory.Exists(dir)
                && (File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0)
            {
                return false;
            }

            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return false;
        }
    }

    private static string ComputeSha256Hex(ReadOnlySpan<byte> data)
    {
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        _ = SHA256.HashData(data, hash);
        return Convert.ToHexStringLower(hash);
    }

    private static string? TryComputeFileSha256Hex(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            byte[] hash = SHA256.HashData(fs);
            return Convert.ToHexStringLower(hash);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private void EnsureSecureStagingDirectory()
    {
        DirectoryInfo dirInfo = Directory.CreateDirectory(_stagingDirectory);
        if ((dirInfo.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            throw new UnauthorizedAccessException(
                $"Refusing to stage hook binaries into reparse-point directory '{_stagingDirectory}'.");
        }

        ApplyReadOnlyHookDirectoryAclBestEffort(dirInfo);
    }

    private string CommitBinaryAtomically(
        string primaryPath,
        string normalizedArch,
        byte[] binaryBytes,
        string actualSha256)
    {
        // Fast path: if an identical verified binary is already staged on disk, ensure its ACL
        // is read-only and reuse it without disrupting already-loaded mappings.
        if (File.Exists(primaryPath) && (File.GetAttributes(primaryPath) & FileAttributes.ReparsePoint) == 0)
        {
            string? existingSha = TryComputeFileSha256Hex(primaryPath);
            if (string.Equals(existingSha, actualSha256, StringComparison.Ordinal))
            {
                ApplyReadOnlyHookFileAclBestEffort(primaryPath);
                return primaryPath;
            }
        }

        string tempPath = Path.Combine(
            _stagingDirectory,
            $".svhook-{normalizedArch}-{Guid.NewGuid():N}.tmp");

        try
        {
            using (var fs = new FileStream(
                tempPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                bufferSize: 65536,
                FileOptions.None))
            {
                fs.Write(binaryBytes, 0, binaryBytes.Length);
                fs.Flush(flushToDisk: true);
            }

            ApplyReadOnlyHookFileAclBestEffort(tempPath);

            try
            {
                File.Move(tempPath, primaryPath, overwrite: true);
                ApplyReadOnlyHookFileAclBestEffort(primaryPath);
                return primaryPath;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Target DLL may be mapped into an already-running sandboxed process.
                // Commit to a content-addressed sibling filename in the same read-only directory.
                string versionedName = $"Sandvisor.Hook.{normalizedArch}.{actualSha256[..8]}.dll";
                string versionedPath = Path.Combine(_stagingDirectory, versionedName);
                if (versionedPath.Length >= HookAbiConstants.BootstrapMaxPathChars)
                {
                    throw;
                }

                File.Move(tempPath, versionedPath, overwrite: true);
                ApplyReadOnlyHookFileAclBestEffort(versionedPath);
                return versionedPath;
            }
        }
        finally
        {
            TryDeleteFileBestEffort(tempPath);
        }
    }

    private static void ApplyReadOnlyHookDirectoryAclBestEffort(DirectoryInfo dirInfo)
    {
        try
        {
            bool runningAsSystem = IsRunningAsLocalSystem();
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

            security.AddAccessRule(new FileSystemAccessRule(
                s_localSystemSid,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));

            if (!runningAsSystem)
            {
                // Preserve full control for the current interactive/test user outside LocalSystem
                // so automated test harnesses can clean up isolated temporary directories.
                using WindowsIdentity identity = WindowsIdentity.GetCurrent();
                if (identity.User is not null && !identity.User.Equals(s_localSystemSid))
                {
                    security.AddAccessRule(new FileSystemAccessRule(
                        identity.User,
                        FileSystemRights.FullControl,
                        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                        PropagationFlags.None,
                        AccessControlType.Allow));
                }
            }

            security.AddAccessRule(new FileSystemAccessRule(
                s_builtinUsersSid,
                FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));

            security.AddAccessRule(new FileSystemAccessRule(
                s_worldSid,
                FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));

            TryAddAllApplicationPackagesDirectoryRule(security);

            dirInfo.SetAccessControl(security);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException
            or SecurityException
            or IOException
            or IdentityNotMappedException
            or InvalidOperationException
            or PlatformNotSupportedException)
        {
            // Best-effort ACL application.
        }
    }

    private static void ApplyReadOnlyHookFileAclBestEffort(string filePath)
    {
        try
        {
            var fileInfo = new FileInfo(filePath);
            if (!fileInfo.Exists || (fileInfo.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                return;
            }

            bool runningAsSystem = IsRunningAsLocalSystem();
            var security = new FileSecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

            security.AddAccessRule(new FileSystemAccessRule(
                s_localSystemSid,
                FileSystemRights.FullControl,
                AccessControlType.Allow));

            if (!runningAsSystem)
            {
                using WindowsIdentity identity = WindowsIdentity.GetCurrent();
                if (identity.User is not null && !identity.User.Equals(s_localSystemSid))
                {
                    security.AddAccessRule(new FileSystemAccessRule(
                        identity.User,
                        FileSystemRights.FullControl,
                        AccessControlType.Allow));
                }
            }

            security.AddAccessRule(new FileSystemAccessRule(
                s_builtinUsersSid,
                FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize,
                AccessControlType.Allow));

            security.AddAccessRule(new FileSystemAccessRule(
                s_worldSid,
                FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize,
                AccessControlType.Allow));

            TryAddAllApplicationPackagesFileRule(security);

            fileInfo.SetAccessControl(security);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException
            or SecurityException
            or IOException
            or IdentityNotMappedException
            or InvalidOperationException
            or PlatformNotSupportedException)
        {
            // Best-effort ACL application.
        }
    }

    private static void TryAddAllApplicationPackagesDirectoryRule(DirectorySecurity security)
    {
        try
        {
            var appPackagesSid = new SecurityIdentifier(AllApplicationPackagesSidString);
            security.AddAccessRule(new FileSystemAccessRule(
                appPackagesSid,
                FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
        }
        catch (Exception ex) when (ex is ArgumentException or IdentityNotMappedException or SystemException)
        {
            // Best-effort ALL APPLICATION PACKAGES ACE.
        }
    }

    private static void TryAddAllApplicationPackagesFileRule(FileSecurity security)
    {
        try
        {
            var appPackagesSid = new SecurityIdentifier(AllApplicationPackagesSidString);
            security.AddAccessRule(new FileSystemAccessRule(
                appPackagesSid,
                FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize,
                AccessControlType.Allow));
        }
        catch (Exception ex) when (ex is ArgumentException or IdentityNotMappedException or SystemException)
        {
            // Best-effort ALL APPLICATION PACKAGES ACE.
        }
    }

    private static bool IsRunningAsLocalSystem()
    {
        try
        {
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            return identity.IsSystem;
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            return false;
        }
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
            // Best-effort temporary file cleanup.
        }
    }
}

internal static partial class HookBinaryStagerLog
{
    [LoggerMessage(
        EventId = 6101,
        Level = LogLevel.Information,
        Message = "Staged {Architecture} API hook DLL at '{Path}' ({SizeBytes} bytes, SHA-256={Sha256}).")]
    internal static partial void StagedBinary(
        ILogger logger,
        string architecture,
        string path,
        string sha256,
        long sizeBytes);
}
