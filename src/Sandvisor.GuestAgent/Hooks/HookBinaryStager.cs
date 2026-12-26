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
    private const int MaxStagedFileNameLength = 64;
    private const string AllApplicationPackagesSidString = "S-1-15-2-1";
    private const string CanonicalWindowsStagingRoot = @"C:\ProgramData\Microsoft\Windows";

    private static readonly SecurityIdentifier s_localSystemSid = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier s_builtinUsersSid = new(WellKnownSidType.BuiltinUsersSid, null);
    private static readonly SecurityIdentifier s_worldSid = new(WellKnownSidType.WorldSid, null);

    private readonly string? _explicitTestRootDirectory;
    private readonly string? _localFallbackDirectory;
    private readonly ILogger? _logger;
    private readonly Lock _stageLock = new();

    private string _stagingDirectory;
    private string _defaultX64FileName;
    private string _defaultX86FileName;
    private string? _stagedX64Path;
    private string? _stagedX86Path;
    private string? _stagedX64FileName;
    private string? _stagedX86FileName;
    private string? _stagedX64Sha256;
    private string? _stagedX86Sha256;
    private MemoryStream? _pendingX64Upload;
    private MemoryStream? _pendingX86Upload;
    private string? _pendingX64StagingDirectory;
    private string? _pendingX86StagingDirectory;
    private string? _pendingX64StagedFileName;
    private string? _pendingX86StagedFileName;
    private bool _legacyCleanupAttempted;

    public HookBinaryStager(
        string? stagingDirectoryOverride = null,
        string? localFallbackDirectory = null,
        ILogger? logger = null)
    {
        if (!string.IsNullOrWhiteSpace(stagingDirectoryOverride))
        {
            string resolvedOverride = Path.GetFullPath(stagingDirectoryOverride.Trim()).TrimEnd('\\');
            _explicitTestRootDirectory = resolvedOverride;
            _stagingDirectory = resolvedOverride;
        }
        else
        {
            _stagingDirectory = GuestEnvironmentLayoutGenerator.GenerateHookStagingDirectory().TrimEnd('\\');
        }

        (string defaultX64FileName, string defaultX86FileName) =
            GuestEnvironmentLayoutGenerator.DeriveHookFileNames(_stagingDirectory);
        _defaultX64FileName = defaultX64FileName;
        _defaultX86FileName = defaultX86FileName;
        _stagedX64FileName = defaultX64FileName;
        _stagedX86FileName = defaultX86FileName;

        _localFallbackDirectory = string.IsNullOrWhiteSpace(localFallbackDirectory)
            ? null
            : Path.GetFullPath(localFallbackDirectory.Trim());
        _logger = logger;
    }

    public string ActiveStagingDirectory => Volatile.Read(ref _stagingDirectory);

    public string StagingDirectory => Volatile.Read(ref _stagingDirectory);

    public string? StagedX64FileName => Volatile.Read(ref _stagedX64FileName);

    public string? StagedX86FileName => Volatile.Read(ref _stagedX86FileName);

    public StagedHookBinaryInfo? StageChunk(
        string architecture,
        byte[] chunkBytes,
        long fileOffset,
        bool isFinalChunk,
        string? expectedSha256 = null,
        string? stagingDirectory = null,
        string? stagedFileName = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(architecture);
        ArgumentNullException.ThrowIfNull(chunkBytes);

        string? validatedDir = string.IsNullOrWhiteSpace(stagingDirectory)
            ? null
            : ValidateAndNormalizeStagingDirectory(stagingDirectory);
        string? validatedFileName = string.IsNullOrWhiteSpace(stagedFileName)
            ? null
            : ValidateStagedFileName(stagedFileName);

        string normalizedArch = NormalizeArchitecture(architecture);
        if (fileOffset == 0 && isFinalChunk)
        {
            lock (_stageLock)
            {
                if (normalizedArch == "x64")
                {
                    _pendingX64Upload?.Dispose();
                    _pendingX64Upload = null;
                    _pendingX64StagingDirectory = null;
                    _pendingX64StagedFileName = null;
                }
                else
                {
                    _pendingX86Upload?.Dispose();
                    _pendingX86Upload = null;
                    _pendingX86StagingDirectory = null;
                    _pendingX86StagedFileName = null;
                }
            }

            return StageBinary(normalizedArch, chunkBytes, expectedSha256, validatedDir, validatedFileName);
        }

        if (fileOffset < 0 || fileOffset > MaxHookBinaryBytes)
        {
            throw new InvalidDataException($"Hook binary chunk offset {fileOffset} is out of bounds.");
        }

        byte[]? completedBytes = null;
        string? effectiveDir = null;
        string? effectiveFileName = null;
        lock (_stageLock)
        {
            ref MemoryStream? pending = ref (normalizedArch == "x64"
                ? ref _pendingX64Upload
                : ref _pendingX86Upload);
            ref string? pendingDir = ref (normalizedArch == "x64"
                ? ref _pendingX64StagingDirectory
                : ref _pendingX86StagingDirectory);
            ref string? pendingFileName = ref (normalizedArch == "x64"
                ? ref _pendingX64StagedFileName
                : ref _pendingX86StagedFileName);

            if (fileOffset == 0)
            {
                pending?.Dispose();
                pending = new MemoryStream(Math.Max(chunkBytes.Length, 64 * 1024));
                pendingDir = validatedDir;
                pendingFileName = validatedFileName;
            }
            else if (pending is null || pending.Length != fileOffset)
            {
                long expectedOffset = pending?.Length ?? 0L;
                throw new InvalidDataException(
                    $"Out-of-order hook binary chunk for {normalizedArch}: expected offset {expectedOffset}, received {fileOffset}.");
            }
            else
            {
                if (validatedDir is not null)
                {
                    if (pendingDir is not null
                        && !string.Equals(pendingDir, validatedDir, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new InvalidDataException(
                            $"Conflicting hook staging directory mid-upload for {normalizedArch}: '{pendingDir}' vs '{validatedDir}'.");
                    }

                    pendingDir = validatedDir;
                }

                if (validatedFileName is not null)
                {
                    if (pendingFileName is not null
                        && !string.Equals(pendingFileName, validatedFileName, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new InvalidDataException(
                            $"Conflicting hook staged file name mid-upload for {normalizedArch}: '{pendingFileName}' vs '{validatedFileName}'.");
                    }

                    pendingFileName = validatedFileName;
                }
            }

            if (pending.Length + chunkBytes.Length > MaxHookBinaryBytes)
            {
                pending.Dispose();
                pending = null;
                pendingDir = null;
                pendingFileName = null;
                throw new InvalidDataException(
                    $"Hook binary upload for {normalizedArch} exceeded hard limit {MaxHookBinaryBytes} bytes.");
            }

            pending.Write(chunkBytes, 0, chunkBytes.Length);

            if (!isFinalChunk)
            {
                return null;
            }

            completedBytes = pending.ToArray();
            effectiveDir = validatedDir ?? pendingDir;
            effectiveFileName = validatedFileName ?? pendingFileName;
            pending.Dispose();
            pending = null;
            pendingDir = null;
            pendingFileName = null;
        }

        return StageBinary(normalizedArch, completedBytes, expectedSha256, effectiveDir, effectiveFileName);
    }

    public StagedHookBinaryInfo StageBinary(
        string architecture,
        byte[] binaryBytes,
        string? expectedSha256 = null,
        string? stagingDirectory = null,
        string? stagedFileName = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(architecture);
        ArgumentNullException.ThrowIfNull(binaryBytes);

        string normalizedArch = NormalizeArchitecture(architecture);
        string? validatedDir = string.IsNullOrWhiteSpace(stagingDirectory)
            ? null
            : ValidateAndNormalizeStagingDirectory(stagingDirectory);
        string? validatedFileName = string.IsNullOrWhiteSpace(stagedFileName)
            ? null
            : ValidateStagedFileName(stagedFileName);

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
            bool switchingDir = validatedDir is not null
                && !string.Equals(validatedDir, _stagingDirectory, StringComparison.OrdinalIgnoreCase);
            string effectiveDir = switchingDir ? validatedDir! : _stagingDirectory;
            string defaultX64 = _defaultX64FileName;
            string defaultX86 = _defaultX86FileName;
            if (switchingDir)
            {
                (defaultX64, defaultX86) = GuestEnvironmentLayoutGenerator.DeriveHookFileNames(effectiveDir);
            }

            string fileName = validatedFileName
                ?? (normalizedArch == "x64" ? defaultX64 : defaultX86);
            string primaryPath = Path.Combine(effectiveDir, fileName);
            if (primaryPath.Length >= HookAbiConstants.BootstrapMaxPathChars)
            {
                throw new PathTooLongException(
                    $"Staged hook DLL path exceeds {HookAbiConstants.BootstrapMaxPathChars - 1} characters.");
            }

            EnsureSecureStagingDirectory(effectiveDir);

            string committedPath = CommitBinaryAtomically(effectiveDir, primaryPath, fileName, binaryBytes, actualSha256);
            string committedFileName = Path.GetFileName(committedPath);

            if (switchingDir)
            {
                Volatile.Write(ref _stagingDirectory, effectiveDir);
                Volatile.Write(ref _defaultX64FileName, defaultX64);
                Volatile.Write(ref _defaultX86FileName, defaultX86);
                Volatile.Write(ref _stagedX64Path, null);
                Volatile.Write(ref _stagedX86Path, null);
                Volatile.Write(ref _stagedX64Sha256, null);
                Volatile.Write(ref _stagedX86Sha256, null);
                Volatile.Write(ref _stagedX64FileName, defaultX64);
                Volatile.Write(ref _stagedX86FileName, defaultX86);
            }

            if (normalizedArch == "x64")
            {
                Volatile.Write(ref _stagedX64Path, committedPath);
                Volatile.Write(ref _stagedX64FileName, committedFileName);
                Volatile.Write(ref _stagedX64Sha256, actualSha256);
            }
            else
            {
                Volatile.Write(ref _stagedX86Path, committedPath);
                Volatile.Write(ref _stagedX86FileName, committedFileName);
                Volatile.Write(ref _stagedX86Sha256, actualSha256);
            }

            TryCleanupLegacySysCacheHookDirectoryBestEffort(effectiveDir);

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

        string activeDir = Volatile.Read(ref _stagingDirectory);
        string fileName = isWow64
            ? (Volatile.Read(ref _stagedX86FileName) ?? Volatile.Read(ref _defaultX86FileName))
            : (Volatile.Read(ref _stagedX64FileName) ?? Volatile.Read(ref _defaultX64FileName));

        string defaultStagedPath = Path.Combine(activeDir, fileName);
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
            string fallbackNeutralPath = Path.Combine(_localFallbackDirectory, fileName);
            if (IsUsableHookFile(fallbackNeutralPath))
            {
                dllPath = fallbackNeutralPath;
                return true;
            }

            string legacyFallbackName = isWow64
                ? SandvisorConstants.HookX86DllFileName
                : SandvisorConstants.HookX64DllFileName;
            string fallbackPath = Path.Combine(_localFallbackDirectory, legacyFallbackName);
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

    private string ValidateAndNormalizeStagingDirectory(string rawStagingDirectory)
    {
        string trimmed = rawStagingDirectory.Trim().Trim('"').Trim();
        if (trimmed.Length == 0
            || trimmed.Contains('\0', StringComparison.Ordinal)
            || trimmed.StartsWith(@"\\", StringComparison.Ordinal)
            || trimmed.StartsWith("//", StringComparison.Ordinal)
            || trimmed.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            throw new ArgumentException(
                $"Hook staging directory '{rawStagingDirectory}' must be a local drive path.",
                nameof(rawStagingDirectory));
        }

        if (trimmed.Length < 3
            || !char.IsAsciiLetter(trimmed[0])
            || trimmed[1] != ':'
            || (trimmed[2] != '\\' && trimmed[2] != '/')
            || trimmed.AsSpan(2).Contains(':'))
        {
            throw new ArgumentException(
                $"Hook staging directory '{rawStagingDirectory}' must be a valid local drive path without ADS syntax.",
                nameof(rawStagingDirectory));
        }

        ReadOnlySpan<char> remaining = trimmed.AsSpan(3);
        while (!remaining.IsEmpty)
        {
            int sep = remaining.IndexOfAny('\\', '/');
            ReadOnlySpan<char> segment = sep >= 0 ? remaining[..sep] : remaining;
            if (segment.Equals("..", StringComparison.Ordinal) || segment.Equals(".", StringComparison.Ordinal))
            {
                throw new ArgumentException(
                    $"Hook staging directory '{rawStagingDirectory}' must not contain relative path traversal segments.",
                    nameof(rawStagingDirectory));
            }

            remaining = sep >= 0 ? remaining[(sep + 1)..] : ReadOnlySpan<char>.Empty;
        }

        string fullDir = Path.GetFullPath(trimmed).TrimEnd('\\');
        if (fullDir.Length >= HookAbiConstants.BootstrapMaxPathChars - 16)
        {
            throw new ArgumentException(
                $"Hook staging directory '{fullDir}' exceeds the maximum supported path length.",
                nameof(rawStagingDirectory));
        }

        bool allowedUnderWindowsRoot = IsStrictlyUnderAllowedWindowsStagingRoot(fullDir);
        bool allowedUnderTestRoot = _explicitTestRootDirectory is not null
            && IsSameOrDescendantDirectory(fullDir, _explicitTestRootDirectory);
        if (!allowedUnderWindowsRoot && !allowedUnderTestRoot)
        {
            throw new ArgumentException(
                $"Hook staging directory '{fullDir}' is outside the permitted staging root.",
                nameof(rawStagingDirectory));
        }

        EnsureExistingPathNotReparsePoint(fullDir, allowedUnderTestRoot ? _explicitTestRootDirectory : null);
        return fullDir;
    }

    private static string ValidateStagedFileName(string rawFileName)
    {
        string trimmed = rawFileName.Trim();
        if (trimmed.Length < 5 || trimmed.Length > MaxStagedFileNameLength)
        {
            throw new ArgumentException(
                $"Hook staged file name '{rawFileName}' must be between 5 and {MaxStagedFileNameLength} characters.",
                nameof(rawFileName));
        }

        if (!trimmed.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException(
                $"Hook staged file name '{rawFileName}' must end with '.dll'.",
                nameof(rawFileName));
        }

        if (trimmed[0] == '.' || trimmed.Contains("..", StringComparison.Ordinal))
        {
            throw new ArgumentException(
                $"Hook staged file name '{rawFileName}' must be a single-segment file name.",
                nameof(rawFileName));
        }

        for (int i = 0; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('_' or '.' or '-'))
            {
                throw new ArgumentException(
                    $"Hook staged file name '{rawFileName}' contains disallowed character '{c}'.",
                    nameof(rawFileName));
            }
        }

        string stem = trimmed[..^4];
        if (stem.Length == 0 || stem[^1] == '.')
        {
            throw new ArgumentException(
                $"Hook staged file name '{rawFileName}' has an invalid base name.",
                nameof(rawFileName));
        }

        return trimmed;
    }

    private static bool IsStrictlyUnderAllowedWindowsStagingRoot(string fullDir)
    {
        if (IsStrictDescendantDirectory(fullDir, CanonicalWindowsStagingRoot))
        {
            return true;
        }

        string commonAppData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (!string.IsNullOrWhiteSpace(commonAppData))
        {
            string envRoot = Path.Combine(commonAppData, "Microsoft", "Windows").TrimEnd('\\');
            if (!string.Equals(envRoot, CanonicalWindowsStagingRoot, StringComparison.OrdinalIgnoreCase)
                && IsStrictDescendantDirectory(fullDir, envRoot))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsStrictDescendantDirectory(string candidate, string root)
    {
        return candidate.Length > root.Length + 1
            && candidate.StartsWith(root, StringComparison.OrdinalIgnoreCase)
            && candidate[root.Length] == '\\';
    }

    private static bool IsSameOrDescendantDirectory(string candidate, string root)
    {
        return string.Equals(candidate, root, StringComparison.OrdinalIgnoreCase)
            || IsStrictDescendantDirectory(candidate, root);
    }

    private static void EnsureExistingPathNotReparsePoint(string fullDir, string? stopAtRoot)
    {
        string? current = fullDir;
        while (!string.IsNullOrEmpty(current))
        {
            if (Directory.Exists(current) || File.Exists(current))
            {
                FileAttributes attrs = File.GetAttributes(current);
                if ((attrs & FileAttributes.ReparsePoint) != 0)
                {
                    throw new UnauthorizedAccessException(
                        $"Refusing to stage hook binaries into reparse-point directory '{current}'.");
                }
            }

            if (string.Equals(current, CanonicalWindowsStagingRoot, StringComparison.OrdinalIgnoreCase)
                || (stopAtRoot is not null && string.Equals(current, stopAtRoot, StringComparison.OrdinalIgnoreCase)))
            {
                break;
            }

            string? parent = Path.GetDirectoryName(current);
            if (string.IsNullOrEmpty(parent) || string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            current = parent.TrimEnd('\\');
        }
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

    private static void EnsureSecureStagingDirectory(string stagingDirectory)
    {
        DirectoryInfo dirInfo = Directory.CreateDirectory(stagingDirectory);
        if ((dirInfo.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            throw new UnauthorizedAccessException(
                $"Refusing to stage hook binaries into reparse-point directory '{stagingDirectory}'.");
        }

        ApplyReadOnlyHookDirectoryAclBestEffort(dirInfo);
    }

    private static string CommitBinaryAtomically(
        string stagingDirectory,
        string primaryPath,
        string fileName,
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

        string tempToken = Guid.NewGuid().ToString("N")[..8];
        string tempPath = Path.Combine(stagingDirectory, $".tmp-{tempToken}.bin");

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
                // Commit to a content-addressed sibling filename using the neutral stem.
                string stem = Path.GetFileNameWithoutExtension(fileName);
                string versionedName = $"{stem}_{actualSha256[..8]}.dll";
                string versionedPath = Path.Combine(stagingDirectory, versionedName);
                if (versionedPath.Length >= HookAbiConstants.BootstrapMaxPathChars)
                {
                    throw;
                }

                if (File.Exists(versionedPath) && (File.GetAttributes(versionedPath) & FileAttributes.ReparsePoint) == 0)
                {
                    string? existingVersionedSha = TryComputeFileSha256Hex(versionedPath);
                    if (string.Equals(existingVersionedSha, actualSha256, StringComparison.Ordinal))
                    {
                        ApplyReadOnlyHookFileAclBestEffort(versionedPath);
                        return versionedPath;
                    }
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

    private void TryCleanupLegacySysCacheHookDirectoryBestEffort(string activeStagingDirectory)
    {
        if (_legacyCleanupAttempted || !IsStrictlyUnderAllowedWindowsStagingRoot(activeStagingDirectory))
        {
            return;
        }

        string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (string.IsNullOrWhiteSpace(programData))
        {
            programData = @"C:\ProgramData";
        }

        string legacyDir = Path.Combine(programData, "Microsoft", "Windows", "SysCacheHook").TrimEnd('\\');
        if (IsSameOrDescendantDirectory(activeStagingDirectory.TrimEnd('\\'), legacyDir))
        {
            return;
        }

        _legacyCleanupAttempted = true;
        try
        {
            if (!Directory.Exists(legacyDir))
            {
                return;
            }

            if ((File.GetAttributes(legacyDir) & FileAttributes.ReparsePoint) != 0)
            {
                return;
            }

            Directory.Delete(legacyDir, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
        {
            // Best-effort cleanup; ignore if files are still mapped or inaccessible.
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
