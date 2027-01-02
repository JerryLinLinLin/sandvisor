namespace Sandvisor.Core.Models;

/// <summary>
/// Defaults for apps on the Apps page. They apply to newly added apps and to apps the user has not changed yet.
/// The record is saved and inherited as a whole, so a user never gets a mix of their own and machine-wide values.
/// </summary>
public sealed record AppDefaultSettings(
    AppLaunchModePreference LaunchMode = AppLaunchModePreference.Ask,
    AppReclickPreference ReclickMode = AppReclickPreference.Ask,
    bool EnableBehaviorMonitoring = false,
    bool CreateDesktopShortcut = true,
    bool CreateStartMenuShortcut = true,
    bool UseSeparateIsolation = false,
    AppIsolationDefaults? Isolation = null)
{
    /// <summary>
    /// Gets the values used until someone changes them.
    /// </summary>
    public static AppDefaultSettings Factory { get; } = new();
}

/// <summary>
/// Isolation values for new app sandboxes. They replace the sandbox defaults only while
/// <see cref="AppDefaultSettings.UseSeparateIsolation"/> is on, and are kept while it is off.
/// </summary>
public sealed record AppIsolationDefaults(
    NetworkIsolationMode NetworkMode = NetworkIsolationMode.InternetOnly,
    NetworkProfileConfig? CustomNetworkProfile = null,
    ClipboardMode ClipboardMode = ClipboardMode.Disabled,
    GpuMode GpuMode = GpuMode.Disabled,
    string BorderAccentHex = "#0066CC");

public static class AppReclickPreferenceExtensions
{
    /// <summary>
    /// Returns the preference that fits <paramref name="launchMode"/>. A persistent sandbox opens another window where
    /// other apps start another sandbox, and the settings show both choices at the same position.
    /// </summary>
    public static AppReclickPreference AlignTo(this AppReclickPreference preference, AppLaunchModePreference launchMode) =>
        (preference, launchMode) switch
        {
            (AppReclickPreference.LaunchNewInstance, AppLaunchModePreference.Persistent) => AppReclickPreference.OpenWindowInSameSandbox,
            (AppReclickPreference.OpenWindowInSameSandbox, not AppLaunchModePreference.Persistent) => AppReclickPreference.LaunchNewInstance,
            _ => preference,
        };
}
