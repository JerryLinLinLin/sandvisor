using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Sandvisor.Setup.Interop;

namespace Sandvisor.Setup.Engine;

internal static class RuntimeBootstrap
{
    private static readonly string[] s_avaloniaNativeLibraries =
    [
        "libSkiaSharp.dll",
        "libHarfBuzzSharp.dll",
        "av_libglesv2.dll",
    ];

    public static void EnsureAvaloniaNativeLibrariesLoaded()
    {
        string baseDir = AppContext.BaseDirectory;
        bool allAdjacent = true;
        for (int i = 0; i < s_avaloniaNativeLibraries.Length; i++)
        {
            if (!File.Exists(Path.Combine(baseDir, s_avaloniaNativeLibraries[i])))
            {
                allAdjacent = false;
                break;
            }
        }

        if (allAdjacent)
        {
            return;
        }

        using Stream? payloadStream = typeof(RuntimeBootstrap).Assembly
            .GetManifestResourceStream(InstallerEngine.EmbeddedPayloadResourceName);

        if (payloadStream is null)
        {
            return;
        }

        string runtimeHash = ComputeShortHash(payloadStream);
        payloadStream.Position = 0;

        string runtimeDir = Path.Combine(
            Path.GetTempPath(),
            "Sandvisor-Setup-Runtime",
            runtimeHash);
        Directory.CreateDirectory(runtimeDir);

        using var archive = new ZipArchive(payloadStream, ZipArchiveMode.Read, leaveOpen: false);
        for (int i = 0; i < s_avaloniaNativeLibraries.Length; i++)
        {
            string dllName = s_avaloniaNativeLibraries[i];
            string destinationPath = Path.Combine(runtimeDir, dllName);
            if (!File.Exists(destinationPath))
            {
                ZipArchiveEntry? entry = FindArchiveEntry(archive, dllName);
                if (entry is null)
                {
                    continue;
                }

                string tempFile = $"{destinationPath}.{Environment.ProcessId}.tmp";
                try
                {
                    entry.ExtractToFile(tempFile, overwrite: true);
                    File.Move(tempFile, destinationPath, overwrite: true);
                }
                catch (IOException)
                {
                    // Another instance may have extracted the same immutable DLL concurrently.
                    TryDeleteFile(tempFile);
                }
            }
        }

        _ = Kernel32.SetDllDirectoryW(runtimeDir);

        for (int i = 0; i < s_avaloniaNativeLibraries.Length; i++)
        {
            string dllPath = Path.Combine(runtimeDir, s_avaloniaNativeLibraries[i]);
            if (File.Exists(dllPath))
            {
                _ = NativeLibrary.TryLoad(dllPath, out _);
            }
        }
    }

    public static IReadOnlyList<string> AvaloniaNativeLibraryNames => s_avaloniaNativeLibraries;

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

    private static string ComputeShortHash(Stream stream)
    {
        byte[] hash = SHA256.HashData(stream);
        return Convert.ToHexStringLower(hash.AsSpan(0, 6));
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (IOException)
        {
            // Ignore cleanup race.
        }
    }
}
