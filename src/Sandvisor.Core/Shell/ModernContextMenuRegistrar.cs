using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using Microsoft.Win32;
using Sandvisor.Core.Interop;

namespace Sandvisor.Core.Shell;

public sealed class ModernContextMenuRegistrar
{
    public const string PackageName = "Sandvisor.ShellExt";
    public const string ShellExtDirectoryName = "ShellExt";
    public const string MsixFileName = "Sandvisor.ShellExt.msix";
    public const string ShellExtDllFileName = "Sandvisor.ShellExt.dll";
    public const string LegacyClassesBasePath = @"Software\Classes";
    public const string DefaultPackagesRegistryPath =
        @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
    public const string PackageRootFolderValueName = "PackageRootFolder";
    public const string UnsupportedOsError = "UnsupportedOs";

    private const string PackageNamePrefix = PackageName + "_";
    private const string MsixPathEnvironmentVariable = "SANDVISOR_MSIX_PATH";
    private const string ExternalLocationEnvironmentVariable = "SANDVISOR_EXT_DIR";
    private const string UnsignedLocalBuildError = "UnsignedLocalBuild";
    private const int PowerShellTimeoutMilliseconds = 30_000;

    private const string InstallScript =
        "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)\n"
        + "$ErrorActionPreference = 'Stop'\n"
        + "$existing = @(Get-AppxPackage -Name 'Sandvisor.ShellExt' -ErrorAction SilentlyContinue)\n"
        + "foreach ($pkg in $existing) { Remove-AppxPackage -Package $pkg.PackageFullName -ErrorAction SilentlyContinue }\n"
        + "Add-AppxPackage -Path $env:SANDVISOR_MSIX_PATH -ExternalLocation $env:SANDVISOR_EXT_DIR";

    private const string UninstallCurrentUserScript =
        "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)\n"
        + "$ErrorActionPreference = 'Stop'\n"
        + "$existing = @(Get-AppxPackage -Name 'Sandvisor.ShellExt' -ErrorAction SilentlyContinue)\n"
        + "foreach ($pkg in $existing) { Remove-AppxPackage -Package $pkg.PackageFullName }";

    private const string UninstallAllUsersScript =
        "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)\n"
        + "$ErrorActionPreference = 'Stop'\n"
        + "$existing = @(Get-AppxPackage -AllUsers -Name 'Sandvisor.ShellExt' -ErrorAction SilentlyContinue)\n"
        + "foreach ($pkg in $existing) { Remove-AppxPackage -AllUsers -Package $pkg.PackageFullName }";

    private static readonly string[] s_legacyClassicKeyRelativePaths =
    [
        @"*\shell\Sandvisor",
        @"Directory\shell\Sandvisor",
        @"Directory\Background\shell\Sandvisor",
        "Sandvisor.ContextMenu",
        "Sandvisor.ContextMenu.Background",
    ];

    private readonly RegistryKey _rootHive;
    private readonly string _packagesKeyPath;
    private readonly string _legacyClassesBasePath;
    private readonly bool _isSupportedOs;

    public ModernContextMenuRegistrar()
        : this(Registry.CurrentUser, DefaultPackagesRegistryPath)
    {
    }

    public ModernContextMenuRegistrar(RegistryKey rootHive, string packagesKeyPath)
        : this(rootHive, packagesKeyPath, LegacyClassesBasePath, IsSupportedOnCurrentOs)
    {
    }

    internal ModernContextMenuRegistrar(
        RegistryKey rootHive,
        string packagesKeyPath,
        string legacyClassesBasePath,
        bool isSupportedOs)
    {
        ArgumentNullException.ThrowIfNull(rootHive);
        ArgumentException.ThrowIfNullOrWhiteSpace(packagesKeyPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(legacyClassesBasePath);

        _rootHive = rootHive;
        _packagesKeyPath = packagesKeyPath.Trim('\\');
        _legacyClassesBasePath = legacyClassesBasePath.Trim('\\');
        _isSupportedOs = isSupportedOs;
    }

    public string PackagesKeyPath => _packagesKeyPath;

    public static bool IsSupportedOnCurrentOs => OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22000);

    public static bool CanRegisterInDirectory(string installDirectory)
    {
        return CanRegisterInDirectoryCore(installDirectory, IsSupportedOnCurrentOs);
    }

    public static string GetShellExtDirectoryPath(string installDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(installDirectory);
        string normalizedInstallDir = Path.TrimEndingDirectorySeparator(
            Path.GetFullPath(installDirectory.Trim().Trim('"')));
        return Path.Combine(normalizedInstallDir, ShellExtDirectoryName);
    }

    internal static bool TryResolveRegistrationPaths(
        string? installDirectory,
        out string externalLocation,
        out string msixPath,
        out string dllPath)
    {
        externalLocation = string.Empty;
        msixPath = string.Empty;
        dllPath = string.Empty;

        if (!TryNormalizeInstallDirectory(installDirectory, out string normalizedDir))
        {
            return false;
        }

        string shellExtDir = Path.Combine(normalizedDir, ShellExtDirectoryName);
        if (!Directory.Exists(shellExtDir))
        {
            return false;
        }

        externalLocation = shellExtDir;
        msixPath = Path.Combine(shellExtDir, MsixFileName);
        dllPath = Path.Combine(shellExtDir, ShellExtDllFileName);
        return true;
    }

    internal static bool CanRegisterInDirectoryCore(string installDirectory, bool isSupportedOs)
    {
        if (!isSupportedOs)
        {
            return false;
        }

        return TryResolveRegistrationPaths(installDirectory, out _, out string msixPath, out string dllPath)
            && CanRegisterResolvedFiles(dllPath, msixPath);
    }

    public static void RemoveLegacyClassicContextMenuKeys(
        RegistryKey? rootHive = null,
        string classesBasePath = LegacyClassesBasePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(classesBasePath);

        RegistryKey targetHive = rootHive ?? Registry.CurrentUser;
        string normalizedBasePath = classesBasePath.Trim('\\');

        for (int i = 0; i < s_legacyClassicKeyRelativePaths.Length; i++)
        {
            string subKeyPath = $"{normalizedBasePath}\\{s_legacyClassicKeyRelativePaths[i]}";
            targetHive.DeleteSubKeyTree(subKeyPath, throwOnMissingSubKey: false);
        }
    }

    public bool IsInstalled()
    {
        if (!_isSupportedOs)
        {
            return false;
        }

        using RegistryKey? packagesKey = _rootHive.OpenSubKey(_packagesKeyPath, writable: false);
        if (packagesKey is null)
        {
            return false;
        }

        string[] subKeyNames = packagesKey.GetSubKeyNames();
        for (int i = 0; i < subKeyNames.Length; i++)
        {
            if (subKeyNames[i].StartsWith(PackageNamePrefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public bool IsInstalledForDirectory(string installDirectory)
    {
        if (!_isSupportedOs || !TryNormalizePathForComparison(installDirectory, out string normalizedInstallDir))
        {
            return false;
        }

        string expectedExternalLocation = Path.Combine(normalizedInstallDir, ShellExtDirectoryName);

        using RegistryKey? packagesKey = _rootHive.OpenSubKey(_packagesKeyPath, writable: false);
        if (packagesKey is null)
        {
            return false;
        }

        bool matchedAny = false;
        string[] subKeyNames = packagesKey.GetSubKeyNames();
        for (int i = 0; i < subKeyNames.Length; i++)
        {
            if (!subKeyNames[i].StartsWith(PackageNamePrefix, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            matchedAny = true;
            using RegistryKey? packageKey = packagesKey.OpenSubKey(subKeyNames[i], writable: false);
            string? registeredRoot = packageKey?.GetValue(PackageRootFolderValueName) as string;
            if (!TryNormalizePathForComparison(registeredRoot, out string normalizedRegisteredRoot)
                || !string.Equals(normalizedRegisteredRoot, expectedExternalLocation, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return matchedAny;
    }

    public (bool Success, string? ErrorMessage) Install(string installDirectory)
    {
        RemoveLegacyClassicContextMenuKeys(_rootHive, _legacyClassesBasePath);

        if (!_isSupportedOs)
        {
            return (false, UnsupportedOsError);
        }

        if (!TryResolveRegistrationPaths(installDirectory, out string externalLocation, out string msixPath, out string dllPath)
            || !CanRegisterResolvedFiles(dllPath, msixPath))
        {
            return (false, UnsignedLocalBuildError);
        }

        return RunPowerShellScript(InstallScript, msixPath, externalLocation);
    }

    public (bool Success, string? ErrorMessage) Uninstall(bool allUsers = false)
    {
        RemoveLegacyClassicContextMenuKeys(_rootHive, _legacyClassesBasePath);

        if (!_isSupportedOs)
        {
            return (true, null);
        }

        string script = allUsers ? UninstallAllUsersScript : UninstallCurrentUserScript;
        return RunPowerShellScript(script, msixPath: null, externalLocation: null);
    }

    private static bool CanRegisterResolvedFiles(string dllPath, string msixPath)
    {
        if (!File.Exists(dllPath) || !File.Exists(msixPath))
        {
            return false;
        }

        return !string.IsNullOrEmpty(AuthenticodeVerifier.TryGetSignerThumbprint(msixPath));
    }

    private static bool TryNormalizePathForComparison(string? rawPath, out string normalizedPath)
    {
        normalizedPath = string.Empty;
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return false;
        }

        string candidate = rawPath.Trim().Trim('"');
        if (candidate.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            candidate = @"\\" + candidate[8..];
        }
        else if (candidate.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            candidate = candidate[4..];
        }

        if (string.IsNullOrWhiteSpace(candidate))
        {
            return false;
        }

        try
        {
            string fullPath = Path.GetFullPath(candidate);
            normalizedPath = Path.TrimEndingDirectorySeparator(fullPath);
            return !string.IsNullOrEmpty(normalizedPath);
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch (NotSupportedException)
        {
            return false;
        }
        catch (PathTooLongException)
        {
            return false;
        }
    }

    private static bool TryNormalizeInstallDirectory(string? installDirectory, out string normalizedDirectory)
    {
        normalizedDirectory = string.Empty;
        if (string.IsNullOrWhiteSpace(installDirectory))
        {
            return false;
        }

        try
        {
            string fullPath = Path.GetFullPath(installDirectory.Trim().Trim('"'));
            string trimmed = Path.TrimEndingDirectorySeparator(fullPath);
            if (!Directory.Exists(trimmed))
            {
                return false;
            }

            normalizedDirectory = trimmed;
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch (NotSupportedException)
        {
            return false;
        }
        catch (PathTooLongException)
        {
            return false;
        }
    }

    private static string ResolvePowerShellExecutablePath()
    {
        string systemPowerShell = Path.Combine(
            Environment.SystemDirectory,
            "WindowsPowerShell",
            "v1.0",
            "powershell.exe");

        return File.Exists(systemPowerShell) ? systemPowerShell : "powershell.exe";
    }

    private static (bool Success, string? ErrorMessage) RunPowerShellScript(
        string script,
        string? msixPath,
        string? externalLocation)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = ResolvePowerShellExecutablePath(),
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };

        startInfo.ArgumentList.Add("-NoProfile");
        startInfo.ArgumentList.Add("-NonInteractive");
        startInfo.ArgumentList.Add("-ExecutionPolicy");
        startInfo.ArgumentList.Add("Bypass");
        startInfo.ArgumentList.Add("-Command");
        startInfo.ArgumentList.Add(script);

        if (msixPath is not null)
        {
            startInfo.Environment[MsixPathEnvironmentVariable] = msixPath;
        }

        if (externalLocation is not null)
        {
            startInfo.Environment[ExternalLocationEnvironmentVariable] = externalLocation;
        }

        var stdoutBuilder = new StringBuilder();
        var stderrBuilder = new StringBuilder();
        var outputSync = new Lock();

        try
        {
            using var process = new Process { StartInfo = startInfo };
            process.OutputDataReceived += (_, eventArgs) =>
                AppendLineThreadSafe(outputSync, stdoutBuilder, eventArgs.Data);
            process.ErrorDataReceived += (_, eventArgs) =>
                AppendLineThreadSafe(outputSync, stderrBuilder, eventArgs.Data);

            if (!process.Start())
            {
                return (false, "Failed to start powershell.exe.");
            }

            process.BeginOutputReadLine();
            process.BeginErrorReadLine();

            if (!process.WaitForExit(PowerShellTimeoutMilliseconds))
            {
                TryKillProcessTree(process);
                return (false, "Timed out after 30 seconds while managing the Windows 11 context menu package.");
            }

            // Flush asynchronous stdout/stderr callbacks before inspecting buffered text.
            process.WaitForExit();

            if (process.ExitCode == 0)
            {
                return (true, null);
            }

            string errorOutput;
            lock (outputSync)
            {
                errorOutput = stderrBuilder.ToString().Trim();
                if (string.IsNullOrEmpty(errorOutput))
                {
                    errorOutput = stdoutBuilder.ToString().Trim();
                }
            }

            return (
                false,
                string.IsNullOrEmpty(errorOutput)
                    ? $"powershell.exe exited with code {process.ExitCode}."
                    : errorOutput);
        }
        catch (Win32Exception ex)
        {
            return (false, ex.Message);
        }
        catch (InvalidOperationException ex)
        {
            return (false, ex.Message);
        }
        catch (IOException ex)
        {
            return (false, ex.Message);
        }
    }

    private static void AppendLineThreadSafe(Lock sync, StringBuilder builder, string? data)
    {
        if (data is null)
        {
            return;
        }

        lock (sync)
        {
            if (builder.Length > 0)
            {
                builder.AppendLine();
            }

            builder.Append(data);
        }
    }

    private static void TryKillProcessTree(Process process)
    {
        try
        {
            process.Kill(entireProcessTree: true);
        }
        catch (InvalidOperationException)
        {
        }
        catch (Win32Exception)
        {
        }
    }
}
