using System.IO.Compression;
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
        using Stream? payloadStream = typeof(RuntimeBootstrap).Assembly
            .GetManifestResourceStream(InstallerEngine.EmbeddedPayloadResourceName);

        _ = BootstrapAvaloniaNativeLibraries(
            payloadStream,
            AppContext.BaseDirectory,
            baseTempDirectory: null,
            loadLibraries: true);
    }

    internal static bool ShouldUseAdjacentLibraries(bool hasEmbeddedPayload, bool allAdjacentPresent)
    {
        return !hasEmbeddedPayload && allAdjacentPresent;
    }

    internal static string? BootstrapAvaloniaNativeLibraries(
        Stream? payloadStream,
        string adjacentDirectory,
        string? baseTempDirectory = null,
        bool loadLibraries = true)
    {
        bool hasEmbeddedPayload = payloadStream is not null;
        bool allAdjacent = !hasEmbeddedPayload && AreAllAdjacentLibrariesPresent(adjacentDirectory);
        if (ShouldUseAdjacentLibraries(hasEmbeddedPayload, allAdjacent) || !hasEmbeddedPayload)
        {
            return null;
        }

        string runtimeDir = DirectoryAclHelper.CreateSecureAdminTempDirectory(RuntimeTempPrefix, baseTempDirectory);
        if (loadLibraries)
        {
            RegisterRuntimeDirectoryForCleanup(runtimeDir);
        }

        var extractedLibraries = new List<(string Path, byte[] ExpectedSha256)>(s_avaloniaNativeLibraries.Length);

        try
        {
            using (var archive = new ZipArchive(payloadStream!, ZipArchiveMode.Read, leaveOpen: false))
            {
                for (int i = 0; i < s_avaloniaNativeLibraries.Length; i++)
                {
                    string dllName = s_avaloniaNativeLibraries[i];
                    ZipArchiveEntry? entry = FindArchiveEntry(archive, dllName);
                    if (entry is null)
                    {
                        continue;
                    }

                    string destinationPath = Path.Combine(runtimeDir, dllName);
                    using Stream entryStream = entry.Open();
                    byte[] expectedSha256 = ExtractStreamWithSha256(entryStream, destinationPath);
                    extractedLibraries.Add((destinationPath, expectedSha256));
                }
            }

            if (loadLibraries)
            {
                _ = ProcessHardening.TryAddDllDirectory(runtimeDir);
            }

            for (int i = 0; i < extractedLibraries.Count; i++)
            {
                (string dllPath, byte[] expectedSha256) = extractedLibraries[i];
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
                    // Best-effort cleanup when extraction/verification fails in non-loading mode.
                }
            }

            throw;
        }
    }

    private static bool AreAllAdjacentLibrariesPresent(string baseDirectory)
    {
        if (string.IsNullOrWhiteSpace(baseDirectory))
        {
            return false;
        }

        for (int i = 0; i < s_avaloniaNativeLibraries.Length; i++)
        {
            if (!File.Exists(Path.Combine(baseDirectory, s_avaloniaNativeLibraries[i])))
            {
                return false;
            }
        }

        return true;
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

    private static ZipArchiveEntry? FindArchiveEntry(ZipArchive archive, string fileName)
    {
        for (int i = 0; i < archive.Entries.Count; i++)
        {
            ZipArchiveEntry entry = archive.Entries[i];
            if (string.Equals(entry.Name, fileName, StringComparison.OrdinalIgnoreCase))
            {
                return entry;
            }
        }

        return null;
    }
}
