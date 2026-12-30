using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Sandvisor.Core.Interop;
using Sandvisor.Setup.Interop;

namespace Sandvisor.Setup.Engine;

public static class RuntimeBootstrap
{
    private const string RuntimeTempPrefix = "Sandvisor-Setup-Runtime";
    private const int ExtractBufferBytes = 65536;

    private static readonly Lock s_lifecycleLock = new();
    private static readonly string[] s_avaloniaNativeLibraries =
    [
        "libSkiaSharp.dll",
        "libHarfBuzzSharp.dll",
        "av_libglesv2.dll",
    ];

    private static string? s_runtimeDirectory;
    private static bool s_processExitRegistered;

    public static IReadOnlyList<string> AvaloniaNativeLibraryNames => s_avaloniaNativeLibraries;

    public static void EnsureAvaloniaNativeLibrariesLoaded()
    {
        using Stream? manifestStream = typeof(RuntimeBootstrap).Assembly
            .GetManifestResourceStream(InstallerEngine.EmbeddedManifestResourceName);

        _ = BootstrapAvaloniaNativeLibraries(
            manifestStream,
            AppContext.BaseDirectory,
            baseTempDirectory: null,
            loadLibraries: true);
    }

    internal static bool ShouldUseAdjacentLibraries(
        bool hasEmbeddedManifest,
        bool allAdjacentPresent,
        bool isAdjacentDirectoryProtected)
    {
        if (!allAdjacentPresent)
        {
            return false;
        }

        return !hasEmbeddedManifest || isAdjacentDirectoryProtected;
    }

    internal static string? BootstrapAvaloniaNativeLibraries(
        Stream? manifestStream,
        string adjacentDirectory,
        string? baseTempDirectory = null,
        bool loadLibraries = true,
        bool? treatAdjacentAsProtectedOverride = null)
    {
        bool hasEmbeddedManifest = manifestStream is not null;
        if (!hasEmbeddedManifest)
        {
            // Local dev / xUnit test build without embedded manifest: use adjacent DLLs directly.
            return null;
        }

        IReadOnlyDictionary<string, byte[]> manifestEntries = PayloadManifestParser.Parse(manifestStream!);
        var expectedHashes = new (string DllName, byte[] ExpectedSha256)[s_avaloniaNativeLibraries.Length];
        for (int i = 0; i < s_avaloniaNativeLibraries.Length; i++)
        {
            string dllName = s_avaloniaNativeLibraries[i];
            if (!manifestEntries.TryGetValue(dllName, out byte[]? expectedSha256))
            {
                throw new InvalidDataException(
                    $"Embedded payload manifest is missing required Avalonia native library '{dllName}'.");
            }

            expectedHashes[i] = (dllName, expectedSha256);
        }

        if (string.IsNullOrWhiteSpace(adjacentDirectory))
        {
            throw new DirectoryNotFoundException("Unable to determine adjacent runtime directory.");
        }

        string fullAdjacentDir = Path.GetFullPath(adjacentDirectory);
        if (!Directory.Exists(fullAdjacentDir) || DirectoryAclHelper.IsDirectoryReparsePoint(fullAdjacentDir))
        {
            throw new UnauthorizedAccessException(
                $"Adjacent runtime directory '{fullAdjacentDir}' is missing or is a reparse point.");
        }

        bool isProtected = treatAdjacentAsProtectedOverride
            ?? DirectoryAclHelper.IsDirectoryProtectedFromNonAdminWrites(
                fullAdjacentDir,
                requireAdminOnlyRead: false);

        if (isProtected)
        {
            // Fast path: directory is protected from non-admin writes (e.g., %WINDIR%\Temp\Sandvisor-Sfx-*,
            // %WINDIR%\Temp\Sandvisor-Uninstall-*, or C:\Program Files\Sandvisor). Verify every DLL against
            // its signed embedded SHA-256 BEFORE registering the directory or loading any native module.
            var verifiedPaths = new string[expectedHashes.Length];
            for (int i = 0; i < expectedHashes.Length; i++)
            {
                string dllPath = Path.Combine(fullAdjacentDir, expectedHashes[i].DllName);
                if (!File.Exists(dllPath))
                {
                    throw new FileNotFoundException(
                        $"Required Avalonia native library '{expectedHashes[i].DllName}' was not found alongside Setup.",
                        dllPath);
                }

                VerifyFileSha256(dllPath, expectedHashes[i].ExpectedSha256);
                verifiedPaths[i] = dllPath;
            }

            if (loadLibraries)
            {
                _ = ProcessHardening.TryAddDllDirectory(fullAdjacentDir);
                for (int i = 0; i < verifiedPaths.Length; i++)
                {
                    _ = NativeLibrary.TryLoad(verifiedPaths[i], out _);
                }
            }

            return null;
        }

        // Fallback path: Setup was launched from a user-writable or untrusted directory (e.g., Downloads\ or
        // C:\ProgramData). Never add adjacentDirectory to the DLL search path; copy each non-reparse DLL into a
        // hardened Admin+SYSTEM temp directory and enforce exact embedded-manifest SHA-256 match before loading.
        string runtimeDir = DirectoryAclHelper.CreateSecureAdminTempDirectory(RuntimeTempPrefix, baseTempDirectory);
        if (loadLibraries)
        {
            RegisterRuntimeDirectoryForCleanup(runtimeDir);
        }

        var stagedLibraries = new (string Path, byte[] ExpectedSha256)[expectedHashes.Length];
        try
        {
            for (int i = 0; i < expectedHashes.Length; i++)
            {
                (string dllName, byte[] expectedSha256) = expectedHashes[i];
                string sourcePath = Path.Combine(fullAdjacentDir, dllName);
                if (!File.Exists(sourcePath))
                {
                    throw new FileNotFoundException(
                        $"Required Avalonia native library '{dllName}' was not found alongside Setup.",
                        sourcePath);
                }

                if ((File.GetAttributes(sourcePath) & FileAttributes.ReparsePoint) != 0)
                {
                    throw new InvalidDataException($"Refusing to copy reparse point '{sourcePath}'.");
                }

                string destinationPath = Path.Combine(runtimeDir, dllName);
                byte[] copiedSha256;
                using (var sourceStream = new FileStream(
                    sourcePath,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.Read))
                {
                    copiedSha256 = ExtractStreamWithSha256(sourceStream, destinationPath);
                }

                if (!CryptographicOperations.FixedTimeEquals(copiedSha256, expectedSha256))
                {
                    throw new InvalidDataException(
                        $"SHA-256 verification failed for '{dllName}' "
                        + $"(expected {Convert.ToHexStringLower(expectedSha256)}, got {Convert.ToHexStringLower(copiedSha256)}).");
                }

                stagedLibraries[i] = (destinationPath, expectedSha256);
            }

            if (loadLibraries)
            {
                _ = ProcessHardening.TryAddDllDirectory(runtimeDir);
            }

            for (int i = 0; i < stagedLibraries.Length; i++)
            {
                (string dllPath, byte[] expectedSha256) = stagedLibraries[i];
                VerifyFileSha256(dllPath, expectedSha256);
                if (loadLibraries)
                {
                    _ = NativeLibrary.TryLoad(dllPath, out _);
                }
            }

            return runtimeDir;
        }
        catch
        {
            if (loadLibraries)
            {
                CleanupRuntimeDirectory();
            }
            else if (Directory.Exists(runtimeDir))
            {
                try
                {
                    Directory.Delete(runtimeDir, recursive: true);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // Best-effort cleanup when staging/verification fails in non-loading mode.
                }
            }

            throw;
        }
    }

    public static byte[] ExtractStreamWithSha256(Stream sourceStream, string destinationPath)
    {
        ArgumentNullException.ThrowIfNull(sourceStream);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationPath);

        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var outputStream = new FileStream(
            destinationPath,
            FileMode.CreateNew,
            FileAccess.Write,
            FileShare.None,
            bufferSize: ExtractBufferBytes,
            FileOptions.None);

        byte[] buffer = new byte[ExtractBufferBytes];
        while (true)
        {
            int bytesRead = sourceStream.Read(buffer, 0, buffer.Length);
            if (bytesRead <= 0)
            {
                break;
            }

            hasher.AppendData(buffer, 0, bytesRead);
            outputStream.Write(buffer, 0, bytesRead);
        }

        outputStream.Flush();
        return hasher.GetHashAndReset();
    }

    public static void VerifyFileSha256(string filePath, byte[] expectedSha256)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        ArgumentNullException.ThrowIfNull(expectedSha256);

        if (expectedSha256.Length != SHA256.HashSizeInBytes)
        {
            throw new ArgumentException(
                $"Expected a {SHA256.HashSizeInBytes}-byte SHA-256 digest, got {expectedSha256.Length} bytes.",
                nameof(expectedSha256));
        }

        if ((File.GetAttributes(filePath) & FileAttributes.ReparsePoint) != 0)
        {
            throw new InvalidDataException($"Refusing to load reparse point '{filePath}'.");
        }

        byte[] actualSha256;
        using (var stream = new FileStream(
            filePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read))
        {
            actualSha256 = SHA256.HashData(stream);
        }

        if (!CryptographicOperations.FixedTimeEquals(actualSha256, expectedSha256))
        {
            throw new InvalidDataException(
                $"SHA-256 verification failed for '{filePath}' "
                + $"(expected {Convert.ToHexStringLower(expectedSha256)}, got {Convert.ToHexStringLower(actualSha256)}).");
        }
    }

    public static void CleanupRuntimeDirectory()
    {
        string? directoryToDelete = Interlocked.Exchange(ref s_runtimeDirectory, null);
        if (string.IsNullOrWhiteSpace(directoryToDelete) || !Directory.Exists(directoryToDelete))
        {
            return;
        }

        try
        {
            Directory.Delete(directoryToDelete, recursive: true);
            return;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Mapped native DLLs stay locked until process exit; delete any unlocked files
            // and register reboot-time fallback deletion for remaining files and the folder.
        }

        try
        {
            foreach (string file in Directory.EnumerateFiles(directoryToDelete, "*", SearchOption.AllDirectories))
            {
                try
                {
                    File.Delete(file);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    _ = Kernel32.MoveFileExW(file, null, Kernel32.MOVEFILE_DELAY_UNTIL_REBOOT);
                }
            }

            try
            {
                Directory.Delete(directoryToDelete, recursive: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                _ = Kernel32.MoveFileExW(directoryToDelete, null, Kernel32.MOVEFILE_DELAY_UNTIL_REBOOT);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Best-effort cleanup during exit.
        }
    }

    private static void RegisterRuntimeDirectoryForCleanup(string runtimeDir)
    {
        string? previousDir;
        lock (s_lifecycleLock)
        {
            previousDir = s_runtimeDirectory;
            s_runtimeDirectory = runtimeDir;
            if (!s_processExitRegistered)
            {
                AppDomain.CurrentDomain.ProcessExit += OnProcessExit;
                s_processExitRegistered = true;
            }
        }

        if (!string.IsNullOrWhiteSpace(previousDir)
            && !string.Equals(previousDir, runtimeDir, StringComparison.OrdinalIgnoreCase)
            && Directory.Exists(previousDir))
        {
            try
            {
                Directory.Delete(previousDir, recursive: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Best-effort cleanup of superseded runtime directory.
            }
        }
    }

    private static void OnProcessExit(object? sender, EventArgs e)
    {
        CleanupRuntimeDirectory();
    }
}
