using System.Diagnostics;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Skills;

namespace Sandvisor.Cli.Infrastructure;

internal enum ElevationRequestStatus
{
    Granted = 0,
    Cancelled = 1,
    Failed = 2,
}

internal readonly record struct ElevationRequestResult(
    ElevationRequestStatus Status,
    string? ErrorMessage = null);

internal delegate Task<ElevationRequestResult> CliElevationRequester(
    string pipeName,
    CancellationToken cancellationToken);

internal delegate Task<(bool Success, string? ErrorMessage)> CliDesktopActivator(
    string[] arguments,
    CancellationToken cancellationToken);

internal sealed class CliRuntimeEnvironment
{
    public CliRuntimeEnvironment(
        string pipeName = SandvisorConstants.PipeName,
        TextWriter? stdout = null,
        TextWriter? stderr = null,
        TextReader? stdin = null,
        bool? isInteractiveOverride = null,
        bool? isElevatedOverride = null,
        int? sessionIdOverride = null,
        string? userProfileDirectory = null,
        string? currentDirectory = null,
        Func<string, string?>? getEnvironmentVariable = null,
        CliElevationRequester? elevationRequester = null,
        CliDesktopActivator? desktopActivator = null,
        Action<string>? writeShellUiLanguage = null,
        string? updaterLocalCacheDirectory = null,
        bool? isSignedBuildOverride = null,
        Stream? rawStdin = null,
        Stream? rawStdout = null,
        Stream? rawStderr = null,
        bool? isInputRedirectedOverride = null,
        string? appDataDirectory = null,
        Func<HostProxySettingsSnapshot>? getHostProxySettings = null,
        Action<HostProxySettingsSnapshot>? writeHostProxySettings = null)
    {
        bool hasInjectedWriters = stdout is not null || stderr is not null || stdin is not null
            || rawStdout is not null || rawStderr is not null || rawStdin is not null;

        PipeName = string.IsNullOrWhiteSpace(pipeName) ? SandvisorConstants.PipeName : pipeName.Trim();
        Stdout = stdout ?? Console.Out;
        Stderr = stderr ?? Console.Error;
        Stdin = stdin ?? Console.In;
        RawStdin = rawStdin;
        RawStdout = rawStdout;
        RawStderr = rawStderr;
        HasInjectedTextStdout = stdout is not null;
        HasInjectedTextStderr = stderr is not null;
        HasInjectedTextStdin = stdin is not null;
        GetEnvironmentVariable = getEnvironmentVariable ?? Environment.GetEnvironmentVariable;
        bool hasCustomUserProfile = !string.IsNullOrWhiteSpace(userProfileDirectory);
        UserProfileDirectory = hasCustomUserProfile
            ? Path.GetFullPath(userProfileDirectory!)
            : Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        AppDataDirectory = !string.IsNullOrWhiteSpace(appDataDirectory)
            ? Path.GetFullPath(appDataDirectory)
            : hasCustomUserProfile
                ? Path.Combine(UserProfileDirectory, "AppData", "Roaming")
                : Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        CurrentDirectory = string.IsNullOrWhiteSpace(currentDirectory)
            ? Environment.CurrentDirectory
            : Path.GetFullPath(currentDirectory);
        IsInteractiveTerminal = isInteractiveOverride ?? (!hasInjectedWriters && DetectInteractiveTerminal());
        IsInputRedirected = isInputRedirectedOverride
            ?? (rawStdin is not null || stdin is not null || DetectInputRedirected());
        IsElevatedAdmin = isElevatedOverride ?? ProcessTokenHelper.IsCurrentProcessElevatedAdmin();
        SessionId = sessionIdOverride ?? DetectCurrentSessionId();
        ElevationRequester = elevationRequester;
        DesktopActivator = desktopActivator;
        WriteShellUiLanguage = writeShellUiLanguage ?? (static lang => ShellLanguageRegistryHelper.WriteConfiguredLanguage(lang));
        UpdaterLocalCacheDirectory = updaterLocalCacheDirectory;
        IsSignedBuildOverride = isSignedBuildOverride;
        string? isolatedProxyMirrorPath = hasCustomUserProfile
            ? Path.Combine(UserProfileDirectory, "AppData", "Local", "Sandvisor", HostProxyLocalStore.FileName)
            : null;
        GetHostProxySettings = getHostProxySettings
            ?? (isolatedProxyMirrorPath is not null
                ? () => HostProxyLocalStore.ReadFromPath(isolatedProxyMirrorPath)
                : hasInjectedWriters
                    ? static () => HostProxySettingsSnapshot.SystemDefault
                    : HostProxyLocalStore.ReadCurrent);
        WriteHostProxySettings = writeHostProxySettings
            ?? (isolatedProxyMirrorPath is not null
                ? snapshot => HostProxyLocalStore.WriteToPath(isolatedProxyMirrorPath, snapshot)
                : hasInjectedWriters
                    ? static _ => { }
                    : HostProxyLocalStore.WriteCurrent);
    }

    public string PipeName { get; }

    public TextWriter Stdout { get; }

    public TextWriter Stderr { get; }

    public TextReader Stdin { get; }

    public Stream? RawStdin { get; }

    public Stream? RawStdout { get; }

    public Stream? RawStderr { get; }

    public bool HasInjectedTextStdout { get; }

    public bool HasInjectedTextStderr { get; }

    public bool HasInjectedTextStdin { get; }

    public bool IsInputRedirected { get; }

    public bool IsInteractiveTerminal { get; }

    public bool IsElevatedAdmin { get; }

    public int SessionId { get; }

    public string UserProfileDirectory { get; }

    public string AppDataDirectory { get; }

    public string CurrentDirectory { get; }

    public Func<string, string?> GetEnvironmentVariable { get; }

    public CliElevationRequester? ElevationRequester { get; }

    public CliDesktopActivator? DesktopActivator { get; }

    public Action<string> WriteShellUiLanguage { get; }

    public Func<HostProxySettingsSnapshot> GetHostProxySettings { get; }

    public Action<HostProxySettingsSnapshot> WriteHostProxySettings { get; }

    public string? UpdaterLocalCacheDirectory { get; }

    public bool? IsSignedBuildOverride { get; }

    public bool IsCiEnvironment()
    {
        string? ci = GetEnvironmentVariable("CI");
        return !string.IsNullOrWhiteSpace(ci)
            && !string.Equals(ci.Trim(), "0", StringComparison.Ordinal)
            && !string.Equals(ci.Trim(), "false", StringComparison.OrdinalIgnoreCase);
    }

    public bool HasNoColorEnv() => !string.IsNullOrEmpty(GetEnvironmentVariable("NO_COLOR"));

    public bool HasNoElevateEnv()
    {
        string? value = GetEnvironmentVariable("SANDVISOR_NO_ELEVATE");
        return string.Equals(value?.Trim(), "1", StringComparison.Ordinal)
            || string.Equals(value?.Trim(), "true", StringComparison.OrdinalIgnoreCase);
    }

    public bool IsSignedProductionBuild()
    {
        if (IsSignedBuildOverride.HasValue)
        {
            return IsSignedBuildOverride.Value;
        }

        string? exePath = Environment.ProcessPath;
        return !string.IsNullOrWhiteSpace(exePath)
            && AuthenticodeVerifier.GetBinarySignatureState(exePath) != BinarySignatureState.ConfirmedUnsigned;
    }

    public string GetCliVersion() => HostDiagnosticsSnapshot.GetInformationalVersion(typeof(Program).Assembly);

    public AgentSkillEnvironment CreateSkillEnvironment() => new(
        userProfileDirectory: UserProfileDirectory,
        appDataDirectory: AppDataDirectory,
        getEnvironmentVariable: GetEnvironmentVariable,
        skillVersion: GetCliVersion());

    private static bool DetectInteractiveTerminal()
    {
        try
        {
            return !Console.IsInputRedirected && !Console.IsOutputRedirected;
        }
        catch (IOException)
        {
            return false;
        }
    }

    private static bool DetectInputRedirected()
    {
        try
        {
            return Console.IsInputRedirected;
        }
        catch (IOException)
        {
            return false;
        }
    }

    private static int DetectCurrentSessionId()
    {
        try
        {
            using Process current = Process.GetCurrentProcess();
            return current.SessionId;
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or NotSupportedException)
        {
            return -1;
        }
    }
}
