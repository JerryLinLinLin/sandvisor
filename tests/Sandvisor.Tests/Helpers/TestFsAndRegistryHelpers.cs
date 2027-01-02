using System.Diagnostics;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Helpers;

internal static partial class TestFsHelpers
{
    public static void CreateNtfsHardLink(string linkPath, string existingTargetPath)
    {
        int result = CreateHardLinkW(linkPath, existingTargetPath, nint.Zero);
        if (result == 0)
        {
            int error = Marshal.GetLastPInvokeError();
            Assert.Fail($"CreateHardLinkW('{linkPath}' -> '{existingTargetPath}') failed with Win32 error {error}.");
        }
    }

    public static void CreateNtfsJunction(string junctionPath, string targetDirectory)
    {
        using Process process = Process.Start(new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe"),
            Arguments = $"/c mklink /J \"{junctionPath}\" \"{targetDirectory}\"",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        }) ?? throw new InvalidOperationException("Failed to start cmd.exe to create NTFS junction.");

        string stdOut = process.StandardOutput.ReadToEnd();
        string stdErr = process.StandardError.ReadToEnd();
        Assert.True(process.WaitForExit(10_000), "Timed out waiting for mklink /J.");
        Assert.True(
            process.ExitCode == 0,
            $"mklink /J failed with exit code {process.ExitCode}. stdout='{stdOut}', stderr='{stdErr}'.");
    }

    public static void TryDeleteJunction(string junctionPath)
    {
        try
        {
            if (Directory.Exists(junctionPath))
            {
                Directory.Delete(junctionPath, recursive: false);
            }
        }
        catch (IOException)
        {
            // Best-effort junction cleanup.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort junction cleanup.
        }
    }

    public static void CleanupDirectory(string directoryPath)
    {
        if (!Directory.Exists(directoryPath))
        {
            return;
        }

        try
        {
            foreach (string file in Directory.EnumerateFiles(directoryPath, "*", SearchOption.AllDirectories))
            {
                FileAttributes attributes = File.GetAttributes(file);
                if ((attributes & FileAttributes.ReadOnly) != 0)
                {
                    File.SetAttributes(file, attributes & ~FileAttributes.ReadOnly);
                }
            }

            Directory.Delete(directoryPath, recursive: true);
        }
        catch (IOException)
        {
            // Best-effort cleanup.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort cleanup.
        }
    }

    public static string FindRepositoryRoot([CallerFilePath] string callerFilePath = "")
    {
        string? callerDirectory = Path.GetDirectoryName(callerFilePath);
        string[] roots = string.IsNullOrWhiteSpace(callerDirectory)
            ? [AppContext.BaseDirectory]
            : [AppContext.BaseDirectory, callerDirectory];

        for (int i = 0; i < roots.Length; i++)
        {
            DirectoryInfo? current = new DirectoryInfo(roots[i]);
            while (current is not null)
            {
                if (File.Exists(Path.Combine(current.FullName, "Sandvisor.slnx")))
                {
                    return current.FullName;
                }

                current = current.Parent;
            }
        }

        throw new InvalidOperationException(
            $"Could not locate Sandvisor.slnx walking upward from '{AppContext.BaseDirectory}'.");
    }

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int CreateHardLinkW(
        string lpFileName,
        string lpExistingFileName,
        nint lpSecurityAttributes);
}

internal sealed class DirectoryVolumeMount(string volumeRootPath) : IOfflineVolumeMount
{
    public string VolumeRootPath { get; } = volumeRootPath;

    public Stream OpenRead(string fullPath) =>
        new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);

    public void Dispose()
    {
    }
}

internal static partial class TestHiveWriter
{
    private const uint KeyAllAccess = 0x000F003Fu;
    private const uint RegProcessAppKey = 0x00000001u;
    private const uint RegSz = 1u;

    public static void CreateNtUserHive(
        string hivePath,
        Dictionary<string, string> runValues,
        Dictionary<string, string> environmentValues)
    {
        CreateCustomHive(
            hivePath,
            [
                (@"Software\Microsoft\Windows\CurrentVersion\Run", runValues),
                ("Environment", environmentValues),
            ]);
    }

    public static void CreateCustomHive(
        string hivePath,
        IReadOnlyList<(string SubKeyPath, Dictionary<string, string> Values)> keys)
    {
        string? directory = Path.GetDirectoryName(hivePath);
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }

        if (File.Exists(hivePath))
        {
            File.Delete(hivePath);
        }

        int rc = RegLoadAppKeyW(hivePath, out nint rootKey, KeyAllAccess, RegProcessAppKey, reserved: 0);
        Assert.Equal(0, rc);

        try
        {
            for (int i = 0; i < keys.Count; i++)
            {
                WriteStringValues(rootKey, keys[i].SubKeyPath, keys[i].Values);
            }

            _ = RegFlushKey(rootKey);
        }
        finally
        {
            _ = RegCloseKey(rootKey);
        }
    }

    private static unsafe void WriteStringValues(
        nint rootKey,
        string subKeyPath,
        Dictionary<string, string> values)
    {
        int rc = RegCreateKeyExW(
            rootKey,
            subKeyPath,
            reserved: 0,
            lpClass: null,
            dwOptions: 0,
            KeyAllAccess,
            lpSecurityAttributes: nint.Zero,
            out nint subKey,
            out _);
        Assert.Equal(0, rc);

        try
        {
            foreach (KeyValuePair<string, string> pair in values)
            {
                byte[] utf16Bytes = Encoding.Unicode.GetBytes(pair.Value + '\0');
                fixed (byte* ptr = utf16Bytes)
                {
                    int setRc = RegSetValueExW(
                        subKey,
                        pair.Key,
                        reserved: 0,
                        RegSz,
                        ptr,
                        (uint)utf16Bytes.Length);
                    Assert.Equal(0, setRc);
                }
            }

            _ = RegFlushKey(subKey);
        }
        finally
        {
            _ = RegCloseKey(subKey);
        }
    }

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int RegLoadAppKeyW(
        string lpFile,
        out nint phkResult,
        uint samDesired,
        uint dwOptions,
        uint reserved);

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int RegCreateKeyExW(
        nint hKey,
        string lpSubKey,
        uint reserved,
        string? lpClass,
        uint dwOptions,
        uint samDesired,
        nint lpSecurityAttributes,
        out nint phkResult,
        out uint lpdwDisposition);

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int RegSetValueExW(
        nint hKey,
        string lpValueName,
        uint reserved,
        uint dwType,
        byte* lpData,
        uint cbData);

    [LibraryImport("advapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int RegFlushKey(nint hKey);

    [LibraryImport("advapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int RegCloseKey(nint hKey);
}

internal static class SetupAssemblyLoader
{
    private static readonly Lazy<Assembly> s_setupAssembly = new(LoadUpToDateSetupAssembly);

    public static Assembly LoadSetupAssembly() => s_setupAssembly.Value;

    private static Assembly LoadUpToDateSetupAssembly()
    {
        string repoRoot = TestFsHelpers.FindRepositoryRoot();
        string setupDir = Path.Combine(repoRoot, "src", "Sandvisor.Setup");
        string setupProjectPath = Path.Combine(setupDir, "Sandvisor.Setup.csproj");

        DateTime sourceWriteTimeUtc = DateTime.MinValue;
        foreach (string filePath in Directory.EnumerateFiles(setupDir, "*", SearchOption.AllDirectories))
        {
            string relative = Path.GetRelativePath(setupDir, filePath);
            if (relative.StartsWith("bin" + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)
                || relative.StartsWith("obj" + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string ext = Path.GetExtension(filePath);
            if (!ext.Equals(".cs", StringComparison.OrdinalIgnoreCase)
                && !ext.Equals(".axaml", StringComparison.OrdinalIgnoreCase)
                && !ext.Equals(".json", StringComparison.OrdinalIgnoreCase)
                && !ext.Equals(".csproj", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            DateTime writeTime = File.GetLastWriteTimeUtc(filePath);
            if (writeTime > sourceWriteTimeUtc)
            {
                sourceWriteTimeUtc = writeTime;
            }
        }

        string[] candidates =
        [
            Path.Combine(repoRoot, "src", "Sandvisor.Setup", "bin", "Release", "net10.0-windows", "Sandvisor.Setup.dll"),
            Path.Combine(repoRoot, "src", "Sandvisor.Setup", "bin", "Debug", "net10.0-windows", "Sandvisor.Setup.dll"),
        ];

        string? freshestUpToDate = null;
        DateTime freshestTimeUtc = DateTime.MinValue;
        for (int i = 0; i < candidates.Length; i++)
        {
            if (File.Exists(candidates[i]))
            {
                DateTime dllTimeUtc = File.GetLastWriteTimeUtc(candidates[i]);
                if (dllTimeUtc >= sourceWriteTimeUtc && dllTimeUtc > freshestTimeUtc)
                {
                    freshestUpToDate = candidates[i];
                    freshestTimeUtc = dllTimeUtc;
                }
            }
        }

        if (freshestUpToDate is null)
        {
            var startInfo = new ProcessStartInfo
            {
                FileName = "dotnet",
                Arguments = $"build \"{setupProjectPath}\" -c Release --nologo",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            };

            using Process process = Process.Start(startInfo)
                ?? throw new InvalidOperationException("Failed to invoke dotnet build for Sandvisor.Setup.");
            string buildOutput = process.StandardOutput.ReadToEnd();
            string buildError = process.StandardError.ReadToEnd();
            Assert.True(process.WaitForExit(120_000), "Timed out building Sandvisor.Setup for integration test.");
            Assert.True(
                process.ExitCode == 0,
                $"Building Sandvisor.Setup failed (exit {process.ExitCode}): {buildOutput}\n{buildError}");

            freshestUpToDate = candidates[0];
        }

        Assert.True(File.Exists(freshestUpToDate), $"Compiled Sandvisor.Setup.dll not found at '{freshestUpToDate}'.");
        return Assembly.LoadFrom(freshestUpToDate);
    }
}
