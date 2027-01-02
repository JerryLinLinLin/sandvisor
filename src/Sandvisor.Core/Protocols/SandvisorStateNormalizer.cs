using System.Security.Principal;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;

namespace Sandvisor.Core.Protocols;

public static class SandvisorSettingsBounds
{
    public const int MinGracePeriodSeconds = 0;
    public const int MaxGracePeriodSeconds = 3600;
    public const int DefaultProcessorCount = 4;
    public const int MinProcessorCount = 1;
    public const int MaxProcessorCount = 256;
    public const int DefaultMemoryLimitMb = 4096;
    public const int MinSettingsMemoryLimitMb = 1024;
    public const int MinSandboxMemoryLimitMb = 512;
    public const int MaxMemoryLimitMb = 65536;
    public const int DefaultStorageLimitMb = 1024;
    public const int MinStorageLimitMb = 64;
    public const int MaxStorageLimitMb = 16384;
    public const int DefaultMaxRetainedEphemeralTelemetryCount = 50;
    public const int MaxRetainedEphemeralTelemetryCountLimit = 1000;
    public const int UnlimitedRetainedEphemeralTelemetryCount = -1;
    public const int MaxUserSettingsEntries = 64;
}

public static class SandvisorStateNormalizer
{
    public static string NormalizeUiTheme(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return "system";
        }

        string trimmed = raw.Trim();
        if (string.Equals(trimmed, "light", StringComparison.OrdinalIgnoreCase))
        {
            return "light";
        }

        if (string.Equals(trimmed, "dark", StringComparison.OrdinalIgnoreCase))
        {
            return "dark";
        }

        return "system";
    }

    public static bool TryNormalizeUiTheme(string? raw, out string normalized)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            normalized = "system";
            return false;
        }

        string trimmed = raw.Trim();
        if (string.Equals(trimmed, "system", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "system";
            return true;
        }

        if (string.Equals(trimmed, "light", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "light";
            return true;
        }

        if (string.Equals(trimmed, "dark", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "dark";
            return true;
        }

        normalized = "system";
        return false;
    }

    public static string NormalizeUiLanguage(string? raw) =>
        TryNormalizeUiLanguage(raw, out string normalized) ? normalized : "auto";

    public static bool TryNormalizeUiLanguage(string? raw, out string normalized)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            normalized = "auto";
            return false;
        }

        string trimmed = raw.Trim();
        if (string.Equals(trimmed, "auto", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "auto";
            return true;
        }

        if (string.Equals(trimmed, "en-US", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "en", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "en-US";
            return true;
        }

        if (string.Equals(trimmed, "zh-CN", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "zh-Hans", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "zh-CN";
            return true;
        }

        if (string.Equals(trimmed, "zh-TW", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "zh-Hant", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "zh-TW";
            return true;
        }

        if (string.Equals(trimmed, "ja-JP", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "ja", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "ja-JP";
            return true;
        }

        normalized = "auto";
        return false;
    }

    public static string NormalizeToastPosition(string? value) =>
        TryNormalizeToastPosition(value, out string normalized) ? normalized : "bottom-right";

    public static bool TryNormalizeToastPosition(string? value, out string normalized)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            normalized = "bottom-right";
            return true;
        }

        string trimmed = value.Trim();
        if (string.Equals(trimmed, "bottom-right", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "bottom-right";
            return true;
        }

        if (string.Equals(trimmed, "top-right", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "top-right";
            return true;
        }

        if (string.Equals(trimmed, "bottom-left", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "bottom-left";
            return true;
        }

        if (string.Equals(trimmed, "top-left", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "top-left";
            return true;
        }

        normalized = "bottom-right";
        return false;
    }

    public static string NormalizeDropLocation(string? value) =>
        TryNormalizeDropLocation(value, out string normalized) ? normalized : "desktop";

    public static bool TryNormalizeDropLocation(string? value, out string normalized)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            normalized = "desktop";
            return true;
        }

        string trimmed = value.Trim();
        if (string.Equals(trimmed, "desktop", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "desktop";
            return true;
        }

        if (string.Equals(trimmed, "downloads", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "downloads";
            return true;
        }

        normalized = "desktop";
        return false;
    }

    public static string NormalizeLogLevel(string? value) =>
        TryNormalizeLogLevel(value, out string normalized) ? normalized : "standard";

    public static bool TryNormalizeLogLevel(string? value, out string normalized)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            normalized = "standard";
            return true;
        }

        string trimmed = value.Trim();
        if (string.Equals(trimmed, "standard", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "standard";
            return true;
        }

        if (string.Equals(trimmed, "debug", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "debug";
            return true;
        }

        normalized = "standard";
        return false;
    }

    public static string NormalizeHomeTargetMode(string? value) =>
        TryNormalizeHomeTargetMode(value, out string normalized) ? normalized : "new";

    public static bool TryNormalizeHomeTargetMode(string? value, out string normalized)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            normalized = "new";
            return true;
        }

        string trimmed = value.Trim();
        if (string.Equals(trimmed, "new", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "new";
            return true;
        }

        if (string.Equals(trimmed, "existing", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "existing";
            return true;
        }

        normalized = "new";
        return false;
    }

    public static string NormalizeBorderAccentHex(string? value) =>
        TryNormalizeBorderAccentHex(value, out string normalized) ? normalized : "#0066CC";

    public static bool TryNormalizeBorderAccentHex(string? value, out string normalized)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            normalized = "#0066CC";
            return true;
        }

        string trimmed = value.Trim();
        if ((trimmed.Length == 7 || trimmed.Length == 9) && trimmed[0] == '#')
        {
            bool allHex = true;
            for (int i = 1; i < trimmed.Length; i++)
            {
                if (!char.IsAsciiHexDigit(trimmed[i]))
                {
                    allHex = false;
                    break;
                }
            }

            if (allHex)
            {
                normalized = trimmed.ToUpperInvariant();
                return true;
            }
        }

        normalized = "#0066CC";
        return false;
    }

    public static string? TryNormalizeUserSid(string? rawSid)
    {
        if (string.IsNullOrWhiteSpace(rawSid))
        {
            return null;
        }

        string trimmed = rawSid.Trim();
        if (trimmed.Length > 128)
        {
            return null;
        }

        try
        {
            var sid = new SecurityIdentifier(trimmed);
            return sid.Value;
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    public static bool TryValidateSettings(
        SandvisorGlobalSettings settings,
        out SandvisorGlobalSettings sanitized,
        out string? errorMessage)
    {
        ArgumentNullException.ThrowIfNull(settings);
        sanitized = settings;
        errorMessage = null;

        if (!TryNormalizeUiTheme(settings.UiTheme, out string uiTheme))
        {
            errorMessage = $"Unsupported UI theme '{settings.UiTheme}'.";
            return false;
        }

        if (!TryNormalizeUiLanguage(settings.UiLanguage, out string uiLanguage))
        {
            errorMessage = $"Unsupported UI language '{settings.UiLanguage}'.";
            return false;
        }

        if (!TryNormalizeToastPosition(settings.ToastPosition, out string toastPosition))
        {
            errorMessage = $"Unsupported toast position '{settings.ToastPosition}'.";
            return false;
        }

        if (!TryNormalizeDropLocation(settings.DefaultDropLocation, out string dropLocation))
        {
            errorMessage = $"Unsupported drop location '{settings.DefaultDropLocation}'.";
            return false;
        }

        if (!TryNormalizeBorderAccentHex(settings.DefaultBorderAccentHex, out string borderAccentHex))
        {
            errorMessage = $"Invalid border accent color '{settings.DefaultBorderAccentHex}'. Expected #RRGGBB or #AARRGGBB.";
            return false;
        }

        if (!TryNormalizeLogLevel(settings.LogLevel, out string logLevel))
        {
            errorMessage = $"Unsupported log level '{settings.LogLevel}'.";
            return false;
        }

        if (!TryNormalizeHomeTargetMode(settings.HomeTargetMode, out string homeTargetMode))
        {
            errorMessage = $"Unsupported home target mode '{settings.HomeTargetMode}'.";
            return false;
        }

        if (settings.ProcessExitGracePeriodSeconds < SandvisorSettingsBounds.MinGracePeriodSeconds
            || settings.ProcessExitGracePeriodSeconds > SandvisorSettingsBounds.MaxGracePeriodSeconds)
        {
            errorMessage = $"Process exit grace period must be between {SandvisorSettingsBounds.MinGracePeriodSeconds} and {SandvisorSettingsBounds.MaxGracePeriodSeconds} seconds.";
            return false;
        }

        if (settings.DefaultProcessorCount < SandvisorSettingsBounds.MinProcessorCount
            || settings.DefaultProcessorCount > SandvisorSettingsBounds.MaxProcessorCount)
        {
            errorMessage = $"Default processor count must be between {SandvisorSettingsBounds.MinProcessorCount} and {SandvisorSettingsBounds.MaxProcessorCount}.";
            return false;
        }

        if (settings.DefaultMemoryLimitMb < SandvisorSettingsBounds.MinSettingsMemoryLimitMb
            || settings.DefaultMemoryLimitMb > SandvisorSettingsBounds.MaxMemoryLimitMb)
        {
            errorMessage = $"Default memory limit must be between {SandvisorSettingsBounds.MinSettingsMemoryLimitMb} MB and {SandvisorSettingsBounds.MaxMemoryLimitMb} MB.";
            return false;
        }

        if (settings.TemplateProcessorCount < SandvisorSettingsBounds.MinProcessorCount
            || settings.TemplateProcessorCount > SandvisorSettingsBounds.MaxProcessorCount)
        {
            errorMessage = $"Template processor count must be between {SandvisorSettingsBounds.MinProcessorCount} and {SandvisorSettingsBounds.MaxProcessorCount}.";
            return false;
        }

        if (settings.TemplateMemoryLimitMb < SandvisorSettingsBounds.MinSettingsMemoryLimitMb
            || settings.TemplateMemoryLimitMb > SandvisorSettingsBounds.MaxMemoryLimitMb)
        {
            errorMessage = $"Template memory limit must be between {SandvisorSettingsBounds.MinSettingsMemoryLimitMb} MB and {SandvisorSettingsBounds.MaxMemoryLimitMb} MB.";
            return false;
        }

        if (settings.MaxTelemetryStorageMb < SandvisorSettingsBounds.MinStorageLimitMb
            || settings.MaxTelemetryStorageMb > SandvisorSettingsBounds.MaxStorageLimitMb)
        {
            errorMessage = $"Max telemetry storage must be between {SandvisorSettingsBounds.MinStorageLimitMb} MB and {SandvisorSettingsBounds.MaxStorageLimitMb} MB.";
            return false;
        }

        if (settings.MaxRetainedEphemeralTelemetryCount != SandvisorSettingsBounds.UnlimitedRetainedEphemeralTelemetryCount
            && (settings.MaxRetainedEphemeralTelemetryCount < 0
                || settings.MaxRetainedEphemeralTelemetryCount > SandvisorSettingsBounds.MaxRetainedEphemeralTelemetryCountLimit))
        {
            errorMessage = $"Max retained ephemeral history count must be {SandvisorSettingsBounds.UnlimitedRetainedEphemeralTelemetryCount} (unlimited) or between 0 and {SandvisorSettingsBounds.MaxRetainedEphemeralTelemetryCountLimit}.";
            return false;
        }

        if (settings.MaxActivityStorageMb < SandvisorSettingsBounds.MinStorageLimitMb
            || settings.MaxActivityStorageMb > SandvisorSettingsBounds.MaxStorageLimitMb)
        {
            errorMessage = $"Max activity history storage must be between {SandvisorSettingsBounds.MinStorageLimitMb} MB and {SandvisorSettingsBounds.MaxStorageLimitMb} MB.";
            return false;
        }

        if (!GuestUsernamePolicy.TryNormalize(settings.TemplateGuestUsername, out string templateGuestUsername))
        {
            errorMessage = $"Invalid template username '{settings.TemplateGuestUsername}'. {GuestUsernamePolicy.RequirementText}";
            return false;
        }

        if (settings.DefaultCustomNetworkProfile is not null
            && !NetworkProfilePolicyValidator.TryValidateNetworkProfile(settings.DefaultCustomNetworkProfile, out string? defaultNetErr))
        {
            errorMessage = defaultNetErr ?? "Invalid default custom network profile.";
            return false;
        }

        if (settings.TemplateCustomNetworkProfile is not null
            && !NetworkProfilePolicyValidator.TryValidateNetworkProfile(settings.TemplateCustomNetworkProfile, out string? templateNetErr))
        {
            errorMessage = templateNetErr ?? "Invalid template custom network profile.";
            return false;
        }

        if (!TryValidateAppDefaults(settings.AppDefaults, out errorMessage))
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(settings.DefaultTemplateId)
            && !ResourceIdValidator.IsValidId(settings.DefaultTemplateId.Trim()))
        {
            errorMessage = $"Invalid default template ID '{settings.DefaultTemplateId}'.";
            return false;
        }

        if (!string.IsNullOrWhiteSpace(settings.HomeSelectedSandboxId)
            && !ResourceIdValidator.IsValidId(settings.HomeSelectedSandboxId.Trim()))
        {
            errorMessage = $"Invalid selected sandbox ID '{settings.HomeSelectedSandboxId}'.";
            return false;
        }

        if (!Enum.IsDefined(settings.HostProxyMode))
        {
            errorMessage = $"Unsupported host proxy mode '{settings.HostProxyMode}'.";
            return false;
        }

        string? normalizedHostCustomProxyUrl = null;
        if (!string.IsNullOrWhiteSpace(settings.HostCustomProxyUrl))
        {
            // Validate syntax, scheme, port, no credentials, and hard-forbidden IPs here while
            // deferring private-LAN privilege enforcement (ElevationRequired) to SandboxOrchestrator.
            if (!HostProxyPolicy.TryNormalizeAndValidateCustomProxyUrl(
                settings.HostCustomProxyUrl,
                allowPrivateLanProxy: true,
                out Uri? parsedProxy,
                out _,
                out string? proxyError)
                || parsedProxy is null)
            {
                errorMessage = proxyError ?? "Invalid host custom proxy URL.";
                return false;
            }

            normalizedHostCustomProxyUrl = HostProxyPolicy.NormalizeForStorage(parsedProxy);
        }
        else if (settings.HostProxyMode == HostProxyMode.Custom)
        {
            errorMessage = "Custom proxy URL is required when host proxy mode is set to Custom.";
            return false;
        }

        sanitized = settings with
        {
            UiTheme = uiTheme,
            UiLanguage = uiLanguage,
            ToastPosition = toastPosition,
            DefaultDropLocation = dropLocation,
            DefaultBorderAccentHex = borderAccentHex,
            LogLevel = logLevel,
            HomeTargetMode = homeTargetMode,
            DefaultTemplateId = string.IsNullOrWhiteSpace(settings.DefaultTemplateId)
                ? null
                : settings.DefaultTemplateId.Trim(),
            HomeSelectedSandboxId = string.IsNullOrWhiteSpace(settings.HomeSelectedSandboxId)
                ? null
                : settings.HomeSelectedSandboxId.Trim(),
            DefaultGpuMode = settings.DefaultGpuMode == GpuMode.MirrorAll
                ? GpuMode.Default
                : settings.DefaultGpuMode,
            HomeFileDeliveryMode = settings.HomeFileDeliveryMode == FileDeliveryMode.MapReadWrite
                ? FileDeliveryMode.Auto
                : settings.HomeFileDeliveryMode,
            EnableApiHooking = settings.EnableBehaviorMonitoring && settings.EnableApiHooking,
            HostCustomProxyUrl = normalizedHostCustomProxyUrl,
            AllowPrivateLanHostProxy = normalizedHostCustomProxyUrl is not null && settings.AllowPrivateLanHostProxy,
            TemplateGuestUsername = templateGuestUsername,
            AppDefaults = NormalizeAppDefaults(settings.AppDefaults),
        };
        return true;
    }

    internal static SandvisorStateDocument NormalizeLoadedState(
        SandvisorStateDocument loaded,
        string fallbackDataRootPath)
    {
        SandvisorGlobalSettings normalizedSettings = NormalizeSettings(loaded.Settings, fallbackDataRootPath);
        // Machine-wide Settings must never hold per-user proxy preferences.
        if (normalizedSettings.HostProxyMode != HostProxyMode.System
            || normalizedSettings.HostCustomProxyUrl is not null
            || normalizedSettings.AllowPrivateLanHostProxy)
        {
            normalizedSettings = normalizedSettings with
            {
                HostProxyMode = HostProxyMode.System,
                HostCustomProxyUrl = null,
                AllowPrivateLanHostProxy = false,
            };
        }
        IReadOnlyList<BaseImageRecord> normalizedBaseImages = NormalizeBaseImages(loaded.BaseImages);
        IReadOnlyList<SoftwareTemplateRecord> normalizedTemplates = NormalizeTemplates(loaded.Templates);
        IReadOnlyList<SandboxProfile> normalizedSandboxes = NormalizeSandboxes(loaded.Sandboxes, normalizedSettings);
        Dictionary<string, UserSettingsOverride>? normalizedUserSettings = NormalizeUserSettings(loaded.UserSettings);
        IReadOnlyList<SandboxAppEntry>? normalizedApps = NormalizeApps(loaded.Apps);

        if (ReferenceEquals(normalizedSettings, loaded.Settings)
            && ReferenceEquals(normalizedBaseImages, loaded.BaseImages)
            && ReferenceEquals(normalizedTemplates, loaded.Templates)
            && ReferenceEquals(normalizedSandboxes, loaded.Sandboxes)
            && ReferenceEquals(normalizedUserSettings, loaded.UserSettings)
            && ReferenceEquals(normalizedApps, loaded.Apps))
        {
            return loaded;
        }

        return loaded with
        {
            Settings = normalizedSettings,
            BaseImages = normalizedBaseImages,
            Templates = normalizedTemplates,
            Sandboxes = normalizedSandboxes,
            UserSettings = normalizedUserSettings,
            Apps = normalizedApps,
        };
    }

    internal static SandvisorGlobalSettings NormalizeSettings(
        SandvisorGlobalSettings? settings,
        string fallbackDataRootPath)
    {
        if (settings is null)
        {
            return new SandvisorGlobalSettings(DataRootPath: fallbackDataRootPath);
        }

        string resolvedDataRoot = string.IsNullOrWhiteSpace(settings.DataRootPath)
            ? fallbackDataRootPath
            : settings.DataRootPath;
        string resolvedAccent = NormalizeBorderAccentHex(settings.DefaultBorderAccentHex);
        string resolvedUiLanguage = NormalizeUiLanguage(settings.UiLanguage);
        string resolvedUiTheme = NormalizeUiTheme(settings.UiTheme);
        string resolvedDropLocation = NormalizeDropLocation(settings.DefaultDropLocation);
        string resolvedToastPosition = NormalizeToastPosition(settings.ToastPosition);
        string resolvedLogLevel = NormalizeLogLevel(settings.LogLevel);
        int resolvedGraceSeconds = Math.Clamp(
            settings.ProcessExitGracePeriodSeconds,
            SandvisorSettingsBounds.MinGracePeriodSeconds,
            SandvisorSettingsBounds.MaxGracePeriodSeconds);
        int resolvedDefaultCpu = settings.DefaultProcessorCount <= 0
            ? SandvisorSettingsBounds.DefaultProcessorCount
            : Math.Clamp(
                settings.DefaultProcessorCount,
                SandvisorSettingsBounds.MinProcessorCount,
                SandvisorSettingsBounds.MaxProcessorCount);
        int resolvedDefaultMemoryMb = settings.DefaultMemoryLimitMb <= 0
            ? SandvisorSettingsBounds.DefaultMemoryLimitMb
            : Math.Clamp(
                settings.DefaultMemoryLimitMb,
                SandvisorSettingsBounds.MinSettingsMemoryLimitMb,
                SandvisorSettingsBounds.MaxMemoryLimitMb);
        int resolvedTemplateCpu = settings.TemplateProcessorCount <= 0
            ? SandvisorSettingsBounds.DefaultProcessorCount
            : Math.Clamp(
                settings.TemplateProcessorCount,
                SandvisorSettingsBounds.MinProcessorCount,
                SandvisorSettingsBounds.MaxProcessorCount);
        int resolvedTemplateMemoryMb = settings.TemplateMemoryLimitMb <= 0
            ? SandvisorSettingsBounds.DefaultMemoryLimitMb
            : Math.Clamp(
                settings.TemplateMemoryLimitMb,
                SandvisorSettingsBounds.MinSettingsMemoryLimitMb,
                SandvisorSettingsBounds.MaxMemoryLimitMb);
        int resolvedMaxTelemetryMb = settings.MaxTelemetryStorageMb <= 0
            ? SandvisorSettingsBounds.DefaultStorageLimitMb
            : Math.Clamp(
                settings.MaxTelemetryStorageMb,
                SandvisorSettingsBounds.MinStorageLimitMb,
                SandvisorSettingsBounds.MaxStorageLimitMb);
        int resolvedMaxRetainedEphemeral = settings.MaxRetainedEphemeralTelemetryCount < SandvisorSettingsBounds.UnlimitedRetainedEphemeralTelemetryCount
            ? SandvisorSettingsBounds.DefaultMaxRetainedEphemeralTelemetryCount
            : settings.MaxRetainedEphemeralTelemetryCount == SandvisorSettingsBounds.UnlimitedRetainedEphemeralTelemetryCount
                ? SandvisorSettingsBounds.UnlimitedRetainedEphemeralTelemetryCount
                : Math.Clamp(
                    settings.MaxRetainedEphemeralTelemetryCount,
                    0,
                    SandvisorSettingsBounds.MaxRetainedEphemeralTelemetryCountLimit);
        int resolvedMaxActivityMb = settings.MaxActivityStorageMb <= 0
            ? SandvisorSettingsBounds.DefaultStorageLimitMb
            : Math.Clamp(
                settings.MaxActivityStorageMb,
                SandvisorSettingsBounds.MinStorageLimitMb,
                SandvisorSettingsBounds.MaxStorageLimitMb);
        GpuMode resolvedDefaultGpuMode = settings.DefaultGpuMode == GpuMode.MirrorAll
            ? GpuMode.Default
            : settings.DefaultGpuMode;
        string resolvedHomeTargetMode = NormalizeHomeTargetMode(settings.HomeTargetMode);
        string? resolvedHomeSelectedSandboxId = string.IsNullOrWhiteSpace(settings.HomeSelectedSandboxId)
            ? null
            : settings.HomeSelectedSandboxId.Trim();
        FileDeliveryMode resolvedHomeFileDeliveryMode = settings.HomeFileDeliveryMode == FileDeliveryMode.MapReadWrite
            ? FileDeliveryMode.Auto
            : settings.HomeFileDeliveryMode;
        NetworkProfileConfig? resolvedDefaultCustomNetwork = settings.DefaultCustomNetworkProfile is null
            ? null
            : NetworkProfilePolicyValidator.SanitizeNetworkProfileForLoad(settings.DefaultCustomNetworkProfile);
        NetworkProfileConfig? resolvedTemplateCustomNetwork = settings.TemplateCustomNetworkProfile is null
            ? null
            : NetworkProfilePolicyValidator.SanitizeNetworkProfileForLoad(settings.TemplateCustomNetworkProfile);
        AppDefaultSettings? resolvedAppDefaults = NormalizeAppDefaults(settings.AppDefaults);
        NormalizeHostProxySettings(
            settings.HostProxyMode,
            settings.HostCustomProxyUrl,
            settings.AllowPrivateLanHostProxy,
            out HostProxyMode resolvedHostProxyMode,
            out string? resolvedHostCustomProxyUrl,
            out bool resolvedAllowPrivateLanHostProxy);
        _ = GuestUsernamePolicy.TryNormalize(settings.TemplateGuestUsername, out string resolvedTemplateGuestUsername);

        if (ReferenceEquals(resolvedDataRoot, settings.DataRootPath)
            && string.Equals(resolvedAccent, settings.DefaultBorderAccentHex, StringComparison.Ordinal)
            && string.Equals(resolvedUiLanguage, settings.UiLanguage, StringComparison.Ordinal)
            && string.Equals(resolvedUiTheme, settings.UiTheme, StringComparison.Ordinal)
            && string.Equals(resolvedDropLocation, settings.DefaultDropLocation, StringComparison.Ordinal)
            && string.Equals(resolvedToastPosition, settings.ToastPosition, StringComparison.Ordinal)
            && string.Equals(resolvedLogLevel, settings.LogLevel, StringComparison.Ordinal)
            && resolvedGraceSeconds == settings.ProcessExitGracePeriodSeconds
            && resolvedDefaultCpu == settings.DefaultProcessorCount
            && resolvedDefaultMemoryMb == settings.DefaultMemoryLimitMb
            && resolvedDefaultGpuMode == settings.DefaultGpuMode
            && resolvedTemplateCpu == settings.TemplateProcessorCount
            && resolvedTemplateMemoryMb == settings.TemplateMemoryLimitMb
            && resolvedMaxTelemetryMb == settings.MaxTelemetryStorageMb
            && resolvedMaxRetainedEphemeral == settings.MaxRetainedEphemeralTelemetryCount
            && resolvedMaxActivityMb == settings.MaxActivityStorageMb
            && (settings.EnableBehaviorMonitoring || !settings.EnableApiHooking)
            && string.Equals(resolvedHomeTargetMode, settings.HomeTargetMode, StringComparison.Ordinal)
            && string.Equals(resolvedHomeSelectedSandboxId, settings.HomeSelectedSandboxId, StringComparison.Ordinal)
            && resolvedHomeFileDeliveryMode == settings.HomeFileDeliveryMode
            && ReferenceEquals(resolvedDefaultCustomNetwork, settings.DefaultCustomNetworkProfile)
            && ReferenceEquals(resolvedTemplateCustomNetwork, settings.TemplateCustomNetworkProfile)
            && ReferenceEquals(resolvedAppDefaults, settings.AppDefaults)
            && resolvedHostProxyMode == settings.HostProxyMode
            && string.Equals(resolvedHostCustomProxyUrl, settings.HostCustomProxyUrl, StringComparison.Ordinal)
            && resolvedAllowPrivateLanHostProxy == settings.AllowPrivateLanHostProxy
            && string.Equals(resolvedTemplateGuestUsername, settings.TemplateGuestUsername, StringComparison.Ordinal))
        {
            return settings;
        }

        return settings with
        {
            DataRootPath = resolvedDataRoot,
            DefaultBorderAccentHex = resolvedAccent,
            UiLanguage = resolvedUiLanguage,
            UiTheme = resolvedUiTheme,
            DefaultDropLocation = resolvedDropLocation,
            ToastPosition = resolvedToastPosition,
            LogLevel = resolvedLogLevel,
            ProcessExitGracePeriodSeconds = resolvedGraceSeconds,
            DefaultProcessorCount = resolvedDefaultCpu,
            DefaultMemoryLimitMb = resolvedDefaultMemoryMb,
            DefaultGpuMode = resolvedDefaultGpuMode,
            TemplateProcessorCount = resolvedTemplateCpu,
            TemplateMemoryLimitMb = resolvedTemplateMemoryMb,
            MaxTelemetryStorageMb = resolvedMaxTelemetryMb,
            MaxRetainedEphemeralTelemetryCount = resolvedMaxRetainedEphemeral,
            MaxActivityStorageMb = resolvedMaxActivityMb,
            EnableApiHooking = settings.EnableBehaviorMonitoring && settings.EnableApiHooking,
            HomeTargetMode = resolvedHomeTargetMode,
            HomeSelectedSandboxId = resolvedHomeSelectedSandboxId,
            HomeFileDeliveryMode = resolvedHomeFileDeliveryMode,
            DefaultCustomNetworkProfile = resolvedDefaultCustomNetwork,
            TemplateCustomNetworkProfile = resolvedTemplateCustomNetwork,
            HostProxyMode = resolvedHostProxyMode,
            HostCustomProxyUrl = resolvedHostCustomProxyUrl,
            AllowPrivateLanHostProxy = resolvedAllowPrivateLanHostProxy,
            TemplateGuestUsername = resolvedTemplateGuestUsername,
            AppDefaults = resolvedAppDefaults,
        };
    }

    internal static UserSettingsOverride BuildUserSettingsOverrideDiff(
        SandvisorGlobalSettings machineBase,
        SandvisorGlobalSettings incoming)
    {
        string? baseTemplateId = string.IsNullOrWhiteSpace(machineBase.DefaultTemplateId)
            ? null
            : machineBase.DefaultTemplateId.Trim();
        string? incomingTemplateId = string.IsNullOrWhiteSpace(incoming.DefaultTemplateId)
            ? null
            : incoming.DefaultTemplateId.Trim();

        string? overrideTemplateId = null;
        bool? clearDefaultTemplateId = null;
        if (!string.Equals(baseTemplateId, incomingTemplateId, StringComparison.OrdinalIgnoreCase))
        {
            if (incomingTemplateId is null)
            {
                clearDefaultTemplateId = true;
            }
            else
            {
                overrideTemplateId = incomingTemplateId;
            }
        }

        NetworkProfileConfig? overrideCustomNetwork = null;
        bool? clearDefaultCustomNetwork = null;
        if (!AreNetworkProfilesEquivalent(machineBase.DefaultCustomNetworkProfile, incoming.DefaultCustomNetworkProfile))
        {
            if (incoming.DefaultCustomNetworkProfile is null)
            {
                clearDefaultCustomNetwork = true;
            }
            else
            {
                overrideCustomNetwork = incoming.DefaultCustomNetworkProfile;
            }
        }

        return new UserSettingsOverride(
            DefaultTemplateId: overrideTemplateId,
            ClearDefaultTemplateId: clearDefaultTemplateId,
            DefaultLifecycleMode: incoming.DefaultLifecycleMode != machineBase.DefaultLifecycleMode
                ? incoming.DefaultLifecycleMode
                : null,
            DefaultNetworkMode: incoming.DefaultNetworkMode != machineBase.DefaultNetworkMode
                ? incoming.DefaultNetworkMode
                : null,
            DefaultBorderAccentHex: !string.Equals(incoming.DefaultBorderAccentHex, machineBase.DefaultBorderAccentHex, StringComparison.OrdinalIgnoreCase)
                ? incoming.DefaultBorderAccentHex
                : null,
            ModernContextMenuInstalled: incoming.ModernContextMenuInstalled != machineBase.ModernContextMenuInstalled
                ? incoming.ModernContextMenuInstalled
                : null,
            ProcessExitGracePeriodSeconds: incoming.ProcessExitGracePeriodSeconds != machineBase.ProcessExitGracePeriodSeconds
                ? incoming.ProcessExitGracePeriodSeconds
                : null,
            UiLanguage: !string.Equals(incoming.UiLanguage, machineBase.UiLanguage, StringComparison.OrdinalIgnoreCase)
                ? incoming.UiLanguage
                : null,
            UiTheme: !string.Equals(incoming.UiTheme, machineBase.UiTheme, StringComparison.OrdinalIgnoreCase)
                ? incoming.UiTheme
                : null,
            DefaultProcessorCount: incoming.DefaultProcessorCount != machineBase.DefaultProcessorCount
                ? incoming.DefaultProcessorCount
                : null,
            DefaultMemoryLimitMb: incoming.DefaultMemoryLimitMb != machineBase.DefaultMemoryLimitMb
                ? incoming.DefaultMemoryLimitMb
                : null,
            DefaultGpuMode: incoming.DefaultGpuMode != machineBase.DefaultGpuMode
                ? incoming.DefaultGpuMode
                : null,
            DefaultClipboardMode: incoming.DefaultClipboardMode != machineBase.DefaultClipboardMode
                ? incoming.DefaultClipboardMode
                : null,
            OnboardingCompleted: incoming.OnboardingCompleted != machineBase.OnboardingCompleted
                ? incoming.OnboardingCompleted
                : null,
            DefaultDropLocation: !string.Equals(incoming.DefaultDropLocation, machineBase.DefaultDropLocation, StringComparison.OrdinalIgnoreCase)
                ? incoming.DefaultDropLocation
                : null,
            DefaultCustomNetworkProfile: overrideCustomNetwork,
            ClearDefaultCustomNetworkProfile: clearDefaultCustomNetwork,
            ToastPosition: !string.Equals(incoming.ToastPosition, machineBase.ToastPosition, StringComparison.OrdinalIgnoreCase)
                ? incoming.ToastPosition
                : null,
            EnableAnimations: incoming.EnableAnimations != machineBase.EnableAnimations
                ? incoming.EnableAnimations
                : null,
            HomeTargetMode: !string.Equals(incoming.HomeTargetMode, machineBase.HomeTargetMode, StringComparison.OrdinalIgnoreCase)
                ? incoming.HomeTargetMode
                : null,
            HomeSelectedSandboxId: string.IsNullOrWhiteSpace(incoming.HomeSelectedSandboxId)
                ? null
                : incoming.HomeSelectedSandboxId.Trim(),
            EnableSidebarMica: incoming.EnableSidebarMica != machineBase.EnableSidebarMica
                ? incoming.EnableSidebarMica
                : null,
            HomeFileDeliveryMode: incoming.HomeFileDeliveryMode != machineBase.HomeFileDeliveryMode
                ? incoming.HomeFileDeliveryMode
                : null,
            DefaultDisableWindowsSecurity: incoming.DefaultDisableWindowsSecurity != machineBase.DefaultDisableWindowsSecurity
                ? incoming.DefaultDisableWindowsSecurity
                : null,
            KeepSandboxWindowsInBackground: incoming.KeepSandboxWindowsInBackground != machineBase.KeepSandboxWindowsInBackground
                ? incoming.KeepSandboxWindowsInBackground
                : null,
            HostProxyMode: incoming.HostProxyMode != HostProxyMode.System
                ? incoming.HostProxyMode
                : null,
            HostCustomProxyUrl: string.IsNullOrWhiteSpace(incoming.HostCustomProxyUrl)
                ? null
                : incoming.HostCustomProxyUrl.Trim(),
            AllowPrivateLanHostProxy: !string.IsNullOrWhiteSpace(incoming.HostCustomProxyUrl) && incoming.AllowPrivateLanHostProxy
                ? true
                : null,
            AppDefaults: !AreAppDefaultsEquivalent(incoming.AppDefaults, machineBase.AppDefaults)
                ? incoming.EffectiveAppDefaults
                : null);
    }

    internal static Dictionary<string, UserSettingsOverride>? ClearDeletedTemplateFromUserSettings(
        Dictionary<string, UserSettingsOverride>? userSettings,
        string deletedTemplateId)
    {
        if (userSettings is null || userSettings.Count == 0)
        {
            return userSettings;
        }

        Dictionary<string, UserSettingsOverride>? updated = null;
        foreach (KeyValuePair<string, UserSettingsOverride> pair in userSettings)
        {
            if (!string.Equals(pair.Value.DefaultTemplateId, deletedTemplateId, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            updated ??= new Dictionary<string, UserSettingsOverride>(userSettings, StringComparer.OrdinalIgnoreCase);
            UserSettingsOverride cleared = pair.Value with { DefaultTemplateId = null };
            if (cleared.IsEmpty())
            {
                updated.Remove(pair.Key);
            }
            else
            {
                updated[pair.Key] = cleared;
            }
        }

        if (updated is null)
        {
            return userSettings;
        }

        return updated.Count == 0 ? null : updated;
    }

    internal static Dictionary<string, UserSettingsOverride>? ClearDeletedSandboxFromUserSettings(
        Dictionary<string, UserSettingsOverride>? userSettings,
        string deletedSandboxId)
    {
        if (userSettings is null || userSettings.Count == 0)
        {
            return userSettings;
        }

        Dictionary<string, UserSettingsOverride>? updated = null;
        foreach (KeyValuePair<string, UserSettingsOverride> pair in userSettings)
        {
            if (!string.Equals(pair.Value.HomeSelectedSandboxId, deletedSandboxId, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            updated ??= new Dictionary<string, UserSettingsOverride>(userSettings, StringComparer.OrdinalIgnoreCase);
            UserSettingsOverride cleared = pair.Value with { HomeSelectedSandboxId = null };
            if (cleared.IsEmpty())
            {
                updated.Remove(pair.Key);
            }
            else
            {
                updated[pair.Key] = cleared;
            }
        }

        if (updated is null)
        {
            return userSettings;
        }

        return updated.Count == 0 ? null : updated;
    }

    private static Dictionary<string, UserSettingsOverride>? NormalizeUserSettings(
        Dictionary<string, UserSettingsOverride>? rawMap)
    {
        if (rawMap is null || rawMap.Count == 0)
        {
            return null;
        }

        var normalized = new Dictionary<string, UserSettingsOverride>(StringComparer.OrdinalIgnoreCase);
        bool changed = rawMap.Comparer != StringComparer.OrdinalIgnoreCase;

        foreach (KeyValuePair<string, UserSettingsOverride> pair in rawMap)
        {
            if (normalized.Count >= SandvisorSettingsBounds.MaxUserSettingsEntries)
            {
                changed = true;
                break;
            }

            string? validSid = TryNormalizeUserSid(pair.Key);
            if (validSid is null || pair.Value is null)
            {
                changed = true;
                continue;
            }

            if (!string.Equals(validSid, pair.Key, StringComparison.Ordinal))
            {
                changed = true;
            }

            UserSettingsOverride cleaned = NormalizeUserSettingsOverride(pair.Value);
            if (cleaned.IsEmpty())
            {
                changed = true;
                continue;
            }

            if (!ReferenceEquals(cleaned, pair.Value))
            {
                changed = true;
            }

            normalized[validSid] = cleaned;
        }

        if (normalized.Count == 0)
        {
            return null;
        }

        return changed ? normalized : rawMap;
    }

    private static UserSettingsOverride NormalizeUserSettingsOverride(UserSettingsOverride ov)
    {
        string? defaultTemplateId = ov.ClearDefaultTemplateId == true
            ? null
            : (string.IsNullOrWhiteSpace(ov.DefaultTemplateId) ? null : ov.DefaultTemplateId.Trim());
        bool? clearDefaultTemplateId = ov.ClearDefaultTemplateId == true ? true : null;
        string? borderAccentHex = ov.DefaultBorderAccentHex is null
            ? null
            : NormalizeBorderAccentHex(ov.DefaultBorderAccentHex);
        int? graceSeconds = ov.ProcessExitGracePeriodSeconds.HasValue
            ? Math.Clamp(
                ov.ProcessExitGracePeriodSeconds.Value,
                SandvisorSettingsBounds.MinGracePeriodSeconds,
                SandvisorSettingsBounds.MaxGracePeriodSeconds)
            : null;
        string? uiLanguage = ov.UiLanguage is null ? null : NormalizeUiLanguage(ov.UiLanguage);
        string? uiTheme = ov.UiTheme is null ? null : NormalizeUiTheme(ov.UiTheme);
        int? defaultCpu = ov.DefaultProcessorCount.HasValue
            ? Math.Clamp(
                ov.DefaultProcessorCount.Value,
                SandvisorSettingsBounds.MinProcessorCount,
                SandvisorSettingsBounds.MaxProcessorCount)
            : null;
        int? defaultMem = ov.DefaultMemoryLimitMb.HasValue
            ? Math.Clamp(
                ov.DefaultMemoryLimitMb.Value,
                SandvisorSettingsBounds.MinSettingsMemoryLimitMb,
                SandvisorSettingsBounds.MaxMemoryLimitMb)
            : null;
        GpuMode? defaultGpu = ov.DefaultGpuMode == GpuMode.MirrorAll
            ? GpuMode.Default
            : ov.DefaultGpuMode;
        string? dropLocation = ov.DefaultDropLocation is null
            ? null
            : NormalizeDropLocation(ov.DefaultDropLocation);
        bool? clearDefaultCustomNetwork = ov.ClearDefaultCustomNetworkProfile == true ? true : null;
        NetworkProfileConfig? customNet = clearDefaultCustomNetwork == true
            ? null
            : (ov.DefaultCustomNetworkProfile is null
                ? null
                : NetworkProfilePolicyValidator.SanitizeNetworkProfileForLoad(ov.DefaultCustomNetworkProfile));
        string? toastPosition = ov.ToastPosition is null
            ? null
            : NormalizeToastPosition(ov.ToastPosition);
        string? homeTargetMode = ov.HomeTargetMode is null
            ? null
            : NormalizeHomeTargetMode(ov.HomeTargetMode);
        string? homeSelectedSandboxId = string.IsNullOrWhiteSpace(ov.HomeSelectedSandboxId)
            ? null
            : ov.HomeSelectedSandboxId.Trim();
        FileDeliveryMode? homeFileDelivery = ov.HomeFileDeliveryMode == FileDeliveryMode.MapReadWrite
            ? FileDeliveryMode.Auto
            : ov.HomeFileDeliveryMode;
        AppDefaultSettings? appDefaults = NormalizeAppDefaults(ov.AppDefaults);

        NormalizeHostProxySettings(
            ov.HostProxyMode ?? HostProxyMode.System,
            ov.HostCustomProxyUrl,
            ov.AllowPrivateLanHostProxy == true,
            out HostProxyMode normalizedProxyMode,
            out string? normalizedProxyUrl,
            out bool normalizedAllowPrivateLan);

        HostProxyMode? overrideProxyMode = normalizedProxyMode != HostProxyMode.System
            ? normalizedProxyMode
            : null;
        bool? overrideAllowPrivateLan = normalizedProxyUrl is not null && normalizedAllowPrivateLan
            ? true
            : null;

        if (string.Equals(defaultTemplateId, ov.DefaultTemplateId, StringComparison.Ordinal)
            && clearDefaultTemplateId == ov.ClearDefaultTemplateId
            && string.Equals(borderAccentHex, ov.DefaultBorderAccentHex, StringComparison.Ordinal)
            && graceSeconds == ov.ProcessExitGracePeriodSeconds
            && string.Equals(uiLanguage, ov.UiLanguage, StringComparison.Ordinal)
            && string.Equals(uiTheme, ov.UiTheme, StringComparison.Ordinal)
            && defaultCpu == ov.DefaultProcessorCount
            && defaultMem == ov.DefaultMemoryLimitMb
            && defaultGpu == ov.DefaultGpuMode
            && string.Equals(dropLocation, ov.DefaultDropLocation, StringComparison.Ordinal)
            && ReferenceEquals(customNet, ov.DefaultCustomNetworkProfile)
            && clearDefaultCustomNetwork == ov.ClearDefaultCustomNetworkProfile
            && string.Equals(toastPosition, ov.ToastPosition, StringComparison.Ordinal)
            && string.Equals(homeTargetMode, ov.HomeTargetMode, StringComparison.Ordinal)
            && string.Equals(homeSelectedSandboxId, ov.HomeSelectedSandboxId, StringComparison.Ordinal)
            && homeFileDelivery == ov.HomeFileDeliveryMode
            && overrideProxyMode == ov.HostProxyMode
            && string.Equals(normalizedProxyUrl, ov.HostCustomProxyUrl, StringComparison.Ordinal)
            && overrideAllowPrivateLan == ov.AllowPrivateLanHostProxy
            && ReferenceEquals(appDefaults, ov.AppDefaults))
        {
            return ov;
        }

        return ov with
        {
            DefaultTemplateId = defaultTemplateId,
            ClearDefaultTemplateId = clearDefaultTemplateId,
            DefaultBorderAccentHex = borderAccentHex,
            ProcessExitGracePeriodSeconds = graceSeconds,
            UiLanguage = uiLanguage,
            UiTheme = uiTheme,
            DefaultProcessorCount = defaultCpu,
            DefaultMemoryLimitMb = defaultMem,
            DefaultGpuMode = defaultGpu,
            DefaultDropLocation = dropLocation,
            DefaultCustomNetworkProfile = customNet,
            ClearDefaultCustomNetworkProfile = clearDefaultCustomNetwork,
            ToastPosition = toastPosition,
            HomeTargetMode = homeTargetMode,
            HomeSelectedSandboxId = homeSelectedSandboxId,
            HomeFileDeliveryMode = homeFileDelivery,
            HostProxyMode = overrideProxyMode,
            HostCustomProxyUrl = normalizedProxyUrl,
            AllowPrivateLanHostProxy = overrideAllowPrivateLan,
            AppDefaults = appDefaults,
        };
    }

    /// <summary>
    /// Replaces values that are not supported with safe ones. Returns the same instance when nothing had to change.
    /// </summary>
    internal static AppDefaultSettings? NormalizeAppDefaults(AppDefaultSettings? defaults)
    {
        if (defaults is null)
        {
            return null;
        }

        AppLaunchModePreference launchMode = Enum.IsDefined(defaults.LaunchMode)
            ? defaults.LaunchMode
            : AppLaunchModePreference.Ask;
        AppReclickPreference reclickMode = (Enum.IsDefined(defaults.ReclickMode)
            ? defaults.ReclickMode
            : AppReclickPreference.Ask).AlignTo(launchMode);
        AppIsolationDefaults? isolation = NormalizeAppIsolation(defaults.Isolation);
        bool useSeparateIsolation = defaults.UseSeparateIsolation && isolation is not null;

        return launchMode == defaults.LaunchMode
            && reclickMode == defaults.ReclickMode
            && useSeparateIsolation == defaults.UseSeparateIsolation
            && ReferenceEquals(isolation, defaults.Isolation)
                ? defaults
                : defaults with
                {
                    LaunchMode = launchMode,
                    ReclickMode = reclickMode,
                    UseSeparateIsolation = useSeparateIsolation,
                    Isolation = isolation,
                };
    }

    private static AppIsolationDefaults? NormalizeAppIsolation(AppIsolationDefaults? isolation)
    {
        if (isolation is null)
        {
            return null;
        }

        NetworkIsolationMode networkMode = Enum.IsDefined(isolation.NetworkMode)
            ? isolation.NetworkMode
            : NetworkIsolationMode.AirGapped;
        NetworkProfileConfig? customNetwork = isolation.CustomNetworkProfile is null
            ? null
            : NetworkProfilePolicyValidator.SanitizeNetworkProfileForLoad(isolation.CustomNetworkProfile);
        ClipboardMode clipboardMode = Enum.IsDefined(isolation.ClipboardMode)
            ? isolation.ClipboardMode
            : ClipboardMode.Disabled;
        GpuMode gpuMode = isolation.GpuMode switch
        {
            GpuMode.Default or GpuMode.MirrorAll => GpuMode.Default,
            _ => GpuMode.Disabled,
        };
        string borderAccentHex = NormalizeBorderAccentHex(isolation.BorderAccentHex);

        return networkMode == isolation.NetworkMode
            && ReferenceEquals(customNetwork, isolation.CustomNetworkProfile)
            && clipboardMode == isolation.ClipboardMode
            && gpuMode == isolation.GpuMode
            && string.Equals(borderAccentHex, isolation.BorderAccentHex, StringComparison.Ordinal)
                ? isolation
                : new AppIsolationDefaults(networkMode, customNetwork, clipboardMode, gpuMode, borderAccentHex);
    }

    private static bool TryValidateAppDefaults(AppDefaultSettings? defaults, out string? errorMessage)
    {
        errorMessage = null;
        if (defaults is null)
        {
            return true;
        }

        if (!Enum.IsDefined(defaults.LaunchMode) || !Enum.IsDefined(defaults.ReclickMode))
        {
            errorMessage = "Invalid default launch or re-click preference for apps.";
            return false;
        }

        if (defaults.Isolation is not { } isolation)
        {
            if (defaults.UseSeparateIsolation)
            {
                errorMessage = "Separate isolation defaults for apps need values.";
                return false;
            }

            return true;
        }

        if (!Enum.IsDefined(isolation.NetworkMode)
            || !Enum.IsDefined(isolation.ClipboardMode)
            || !Enum.IsDefined(isolation.GpuMode))
        {
            errorMessage = "Invalid default network, clipboard, or GPU mode for apps.";
            return false;
        }

        if (!TryNormalizeBorderAccentHex(isolation.BorderAccentHex, out _))
        {
            errorMessage = $"Invalid border accent color '{isolation.BorderAccentHex}' for apps. Expected #RRGGBB or #AARRGGBB.";
            return false;
        }

        if (isolation.CustomNetworkProfile is not null
            && !NetworkProfilePolicyValidator.TryValidateNetworkProfile(isolation.CustomNetworkProfile, out string? networkError))
        {
            errorMessage = networkError ?? "Invalid default custom network profile for apps.";
            return false;
        }

        return true;
    }

    /// <summary>
    /// Compares app defaults by value. Record equality would compare the network rule lists by reference.
    /// </summary>
    public static bool AreAppDefaultsEquivalent(AppDefaultSettings? left, AppDefaultSettings? right)
    {
        left ??= AppDefaultSettings.Factory;
        right ??= AppDefaultSettings.Factory;
        if (ReferenceEquals(left, right))
        {
            return true;
        }

        if (left with { Isolation = null } != right with { Isolation = null })
        {
            return false;
        }

        if (left.Isolation is not { } leftIsolation || right.Isolation is not { } rightIsolation)
        {
            return left.Isolation is null && right.Isolation is null;
        }

        return leftIsolation.NetworkMode == rightIsolation.NetworkMode
            && leftIsolation.ClipboardMode == rightIsolation.ClipboardMode
            && leftIsolation.GpuMode == rightIsolation.GpuMode
            && string.Equals(leftIsolation.BorderAccentHex, rightIsolation.BorderAccentHex, StringComparison.OrdinalIgnoreCase)
            && AreNetworkProfilesEquivalent(leftIsolation.CustomNetworkProfile, rightIsolation.CustomNetworkProfile);
    }

    internal static void NormalizeHostProxySettings(
        HostProxyMode rawMode,
        string? rawCustomProxyUrl,
        bool rawAllowPrivateLan,
        out HostProxyMode normalizedMode,
        out string? normalizedCustomProxyUrl,
        out bool normalizedAllowPrivateLan)
    {
        normalizedMode = Enum.IsDefined(rawMode) ? rawMode : HostProxyMode.System;
        normalizedCustomProxyUrl = null;

        if (!string.IsNullOrWhiteSpace(rawCustomProxyUrl)
            && HostProxyPolicy.TryNormalizeAndValidateCustomProxyUrl(
                rawCustomProxyUrl,
                allowPrivateLanProxy: true,
                out Uri? parsed,
                out _,
                out _)
            && parsed is not null)
        {
            normalizedCustomProxyUrl = HostProxyPolicy.NormalizeForStorage(parsed);
        }

        if (normalizedMode == HostProxyMode.Custom && normalizedCustomProxyUrl is null)
        {
            normalizedMode = HostProxyMode.System;
        }

        normalizedAllowPrivateLan = normalizedCustomProxyUrl is not null && rawAllowPrivateLan;
    }

    private static bool AreNetworkProfilesEquivalent(NetworkProfileConfig? left, NetworkProfileConfig? right)
    {
        if (ReferenceEquals(left, right))
        {
            return true;
        }

        if (left is null || right is null)
        {
            return false;
        }

        if (left.Mode != right.Mode
            || !string.Equals(left.ExternalAdapterName, right.ExternalAdapterName, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(left.VpnAdapterId, right.VpnAdapterId, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(left.VpnAdapterName, right.VpnAdapterName, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        int leftRules = left.WhitelistRules?.Count ?? 0;
        int rightRules = right.WhitelistRules?.Count ?? 0;
        if (leftRules != rightRules)
        {
            return false;
        }

        for (int i = 0; i < leftRules; i++)
        {
            if (left.WhitelistRules![i] != right.WhitelistRules![i])
            {
                return false;
            }
        }

        int leftPorts = left.PortMappings?.Count ?? 0;
        int rightPorts = right.PortMappings?.Count ?? 0;
        if (leftPorts != rightPorts)
        {
            return false;
        }

        for (int i = 0; i < leftPorts; i++)
        {
            if (left.PortMappings![i] != right.PortMappings![i])
            {
                return false;
            }
        }

        return true;
    }

    private static IReadOnlyList<BaseImageRecord> NormalizeBaseImages(IReadOnlyList<BaseImageRecord>? baseImages)
    {
        if (baseImages is null)
        {
            return [];
        }

        bool changed = false;
        for (int i = 0; i < baseImages.Count; i++)
        {
            BaseImageRecord? image = baseImages[i];
            if (image is null || image.GuestEnvironmentVersion <= 0)
            {
                changed = true;
                break;
            }
        }

        if (!changed)
        {
            return baseImages;
        }

        List<BaseImageRecord> cleaned = new(baseImages.Count);
        for (int i = 0; i < baseImages.Count; i++)
        {
            BaseImageRecord? image = baseImages[i];
            if (image is null)
            {
                continue;
            }

            cleaned.Add(image.GuestEnvironmentVersion <= 0
                ? image with { GuestEnvironmentVersion = GuestEnvironmentCompatibility.LegacyBaseImageFormatVersion }
                : image);
        }

        return cleaned;
    }

    private static IReadOnlyList<SoftwareTemplateRecord> NormalizeTemplates(IReadOnlyList<SoftwareTemplateRecord>? templates)
    {
        if (templates is null)
        {
            return [];
        }

        bool changed = false;
        for (int i = 0; i < templates.Count; i++)
        {
            SoftwareTemplateRecord? template = templates[i];
            if (template is null
                || template.InstalledSoftware is null
                || template.TemplateEnvironmentVersion <= 0)
            {
                changed = true;
                break;
            }
        }

        if (!changed)
        {
            return templates;
        }

        List<SoftwareTemplateRecord> cleaned = new(templates.Count);
        for (int i = 0; i < templates.Count; i++)
        {
            SoftwareTemplateRecord? template = templates[i];
            if (template is null)
            {
                continue;
            }

            if (template.InstalledSoftware is null || template.TemplateEnvironmentVersion <= 0)
            {
                cleaned.Add(template with
                {
                    InstalledSoftware = template.InstalledSoftware ?? [],
                    TemplateEnvironmentVersion = template.TemplateEnvironmentVersion <= 0
                        ? GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion
                        : template.TemplateEnvironmentVersion,
                });
            }
            else
            {
                cleaned.Add(template);
            }
        }

        return cleaned;
    }

    private static IReadOnlyList<SandboxProfile> NormalizeSandboxes(
        IReadOnlyList<SandboxProfile>? sandboxes,
        SandvisorGlobalSettings settings)
    {
        if (sandboxes is null)
        {
            return [];
        }

        bool changed = false;
        for (int i = 0; i < sandboxes.Count; i++)
        {
            SandboxProfile? profile = sandboxes[i];
            if (profile is null
                || profile.Resources is null
                || profile.Resources.MemoryLimitMb < SandvisorSettingsBounds.MinSandboxMemoryLimitMb
                || profile.Resources.MemoryLimitMb > SandvisorSettingsBounds.MaxMemoryLimitMb
                || profile.Resources.ProcessorCount < SandvisorSettingsBounds.MinProcessorCount
                || profile.Resources.ProcessorCount > SandvisorSettingsBounds.MaxProcessorCount
                || profile.Gpu is null
                || NeedsGpuNormalization(profile.Gpu)
                || profile.Network is null
                || !ReferenceEquals(NetworkProfilePolicyValidator.SanitizeNetworkProfileForLoad(profile.Network), profile.Network)
                || profile.Redirection is null
                || profile.SharedFolders is null
                || profile.Snapshots is null
                || string.IsNullOrWhiteSpace(profile.BorderAccentHex)
                || ContainsNullElement(profile.SharedFolders)
                || NeedsSharedFolderNormalization(profile.SharedFolders)
                || ContainsNullElement(profile.Snapshots)
                || (profile.OwnerSid is not null
                    && (string.IsNullOrWhiteSpace(profile.OwnerSid)
                        || !string.Equals(profile.OwnerSid, profile.OwnerSid.Trim(), StringComparison.Ordinal))))
            {
                changed = true;
                break;
            }
        }

        if (!changed)
        {
            return sandboxes;
        }

        List<SandboxProfile> cleaned = new(sandboxes.Count);
        for (int i = 0; i < sandboxes.Count; i++)
        {
            SandboxProfile? profile = sandboxes[i];
            if (profile is null)
            {
                continue;
            }

            IReadOnlyList<SharedFolderRule> normalizedShares = NormalizeSharedFolders(profile.SharedFolders);
            IReadOnlyList<SnapshotRecord> normalizedSnapshots = RemoveNullElements(profile.Snapshots);
            string? normalizedOwnerSid = string.IsNullOrWhiteSpace(profile.OwnerSid)
                ? null
                : profile.OwnerSid.Trim();

            ResourceQuotaSettings rawResources = profile.Resources ?? new ResourceQuotaSettings();
            ResourceQuotaSettings normalizedResources = rawResources with
            {
                MemoryLimitMb = Math.Clamp(
                    rawResources.MemoryLimitMb,
                    SandvisorSettingsBounds.MinSandboxMemoryLimitMb,
                    SandvisorSettingsBounds.MaxMemoryLimitMb),
                ProcessorCount = Math.Clamp(
                    rawResources.ProcessorCount,
                    SandvisorSettingsBounds.MinProcessorCount,
                    SandvisorSettingsBounds.MaxProcessorCount),
            };

            cleaned.Add(profile with
            {
                Resources = normalizedResources,
                Gpu = NormalizeGpuSettings(profile.Gpu),
                Network = NetworkProfilePolicyValidator.SanitizeNetworkProfileForLoad(profile.Network),
                Redirection = profile.Redirection ?? new DeviceRedirectionSettings(),
                SharedFolders = normalizedShares,
                Snapshots = normalizedSnapshots,
                BorderAccentHex = string.IsNullOrWhiteSpace(profile.BorderAccentHex)
                    ? settings.DefaultBorderAccentHex
                    : profile.BorderAccentHex,
                OwnerSid = normalizedOwnerSid,
            });
        }

        return cleaned;
    }

    private static bool NeedsGpuNormalization(GpuSettings gpu)
    {
        if (gpu.Mode == GpuMode.MirrorAll)
        {
            return true;
        }

        if (gpu.Mode != GpuMode.SpecificDevice && !string.IsNullOrEmpty(gpu.DeviceInterfacePath))
        {
            return true;
        }

        if (gpu.Mode == GpuMode.SpecificDevice
            && gpu.DeviceInterfacePath is not null
            && (string.IsNullOrWhiteSpace(gpu.DeviceInterfacePath)
                || !string.Equals(gpu.DeviceInterfacePath, gpu.DeviceInterfacePath.Trim(), StringComparison.Ordinal)))
        {
            return true;
        }

        return false;
    }

    private static GpuSettings NormalizeGpuSettings(GpuSettings? gpu)
    {
        if (gpu is null)
        {
            return new GpuSettings(GpuMode.Disabled);
        }

        GpuMode mode = gpu.Mode == GpuMode.MirrorAll ? GpuMode.Default : gpu.Mode;
        string? interfacePath = mode == GpuMode.SpecificDevice && !string.IsNullOrWhiteSpace(gpu.DeviceInterfacePath)
            ? gpu.DeviceInterfacePath.Trim()
            : null;
        return new GpuSettings(mode, interfacePath);
    }

    private static bool NeedsSharedFolderNormalization(IReadOnlyList<SharedFolderRule> shares)
    {
        for (int i = 0; i < shares.Count; i++)
        {
            SharedFolderRule? rule = shares[i];
            if (rule is not null && rule.IsFile && !rule.UseSingleCopy && !rule.ReadOnly)
            {
                return true;
            }
        }

        return false;
    }

    private static IReadOnlyList<SharedFolderRule> NormalizeSharedFolders(IReadOnlyList<SharedFolderRule>? shares)
    {
        IReadOnlyList<SharedFolderRule> nonNull = RemoveNullElements(shares);
        if (!NeedsSharedFolderNormalization(nonNull))
        {
            return nonNull;
        }

        List<SharedFolderRule> normalized = new(nonNull.Count);
        for (int i = 0; i < nonNull.Count; i++)
        {
            SharedFolderRule rule = nonNull[i];
            normalized.Add(rule.IsFile && !rule.UseSingleCopy && !rule.ReadOnly
                ? rule with { ReadOnly = true }
                : rule);
        }

        return normalized;
    }

    private static IReadOnlyList<SandboxAppEntry> NormalizeApps(IReadOnlyList<SandboxAppEntry>? apps)
    {
        if (apps is null)
        {
            return [];
        }

        if (apps.Count == 0)
        {
            return apps;
        }

        var cleaned = new List<SandboxAppEntry>(apps.Count);
        var seenIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        bool changed = false;

        for (int i = 0; i < apps.Count; i++)
        {
            SandboxAppEntry? entry = apps[i];
            if (entry is null
                || !ResourceIdValidator.IsValidId(entry.Id)
                || !ResourceIdValidator.IsValidId(entry.TemplateId)
                || string.IsNullOrWhiteSpace(entry.OwnerSid)
                || !ResourceNameValidator.TryNormalize(entry.DisplayName, out string normalizedName))
            {
                changed = true;
                continue;
            }

            string trimmedId = entry.Id.Trim();
            if (!seenIds.Add(trimmedId))
            {
                changed = true;
                continue;
            }

            string trimmedOwnerSid = entry.OwnerSid.Trim();
            string trimmedTemplateId = entry.TemplateId.Trim();
            string rawAppKey = string.IsNullOrWhiteSpace(entry.AppKey) ? trimmedId : entry.AppKey.Trim();
            string boundedAppKey = rawAppKey.Length <= GuestAppLaunchTargetValidator.MaxAppKeyLength
                ? rawAppKey
                : rawAppKey[..GuestAppLaunchTargetValidator.MaxAppKeyLength];
            string? normalizedWingetId = Sandvisor.Core.Software.WingetIdValidator.TryNormalize(entry.WingetId, out string validWinget)
                ? validWinget
                : null;
            string? normalizedIconKey = !string.IsNullOrWhiteSpace(entry.IconKey)
                ? Sandvisor.Core.Software.WingetIdValidator.SanitizeIconKey(entry.IconKey)
                : null;
            if (string.IsNullOrEmpty(normalizedIconKey))
            {
                normalizedIconKey = null;
            }

            GuestAppLaunchTarget? sanitizedTarget = null;
            if (entry.LaunchTarget is not null
                && GuestAppLaunchTargetValidator.TrySanitize(entry.LaunchTarget, out GuestAppLaunchTarget? validTarget, out _))
            {
                sanitizedTarget = validTarget;
            }

            AppLaunchModePreference launchMode = Enum.IsDefined(entry.LaunchMode)
                ? entry.LaunchMode
                : AppLaunchModePreference.Ask;
            AppReclickPreference reclickMode = Enum.IsDefined(entry.ReclickMode)
                ? entry.ReclickMode
                : AppReclickPreference.Ask;
            ClipboardMode? clipboard = entry.Clipboard.HasValue && Enum.IsDefined(entry.Clipboard.Value)
                ? entry.Clipboard.Value
                : null;
            string? boundSandboxId = launchMode == AppLaunchModePreference.Persistent
                && ResourceIdValidator.IsValidId(entry.BoundPersistentSandboxId)
                ? entry.BoundPersistentSandboxId!.Trim()
                : null;
            NetworkProfileConfig? normalizedNet = entry.Network is null
                ? null
                : NetworkProfilePolicyValidator.SanitizeNetworkProfileForLoad(entry.Network);
            GpuSettings? normalizedGpu = entry.Gpu is null ? null : NormalizeGpuSettings(entry.Gpu);
            string? normalizedAccent = string.IsNullOrWhiteSpace(entry.BorderAccentHex)
                ? null
                : NormalizeBorderAccentHex(entry.BorderAccentHex);

            var normalizedEntry = entry with
            {
                Id = trimmedId,
                OwnerSid = trimmedOwnerSid,
                DisplayName = normalizedName,
                TemplateId = trimmedTemplateId,
                AppKey = boundedAppKey,
                WingetId = normalizedWingetId,
                IconKey = normalizedIconKey,
                LaunchTarget = sanitizedTarget,
                LaunchMode = launchMode,
                BoundPersistentSandboxId = boundSandboxId,
                ReclickMode = reclickMode,
                Network = normalizedNet,
                Gpu = normalizedGpu,
                Clipboard = clipboard,
                BorderAccentHex = normalizedAccent,
            };

            if (!Equals(normalizedEntry, entry))
            {
                changed = true;
            }

            cleaned.Add(normalizedEntry);
        }

        return changed ? cleaned : apps;
    }

    private static bool ContainsNullElement<T>(IReadOnlyList<T> items)
        where T : class
    {
        for (int i = 0; i < items.Count; i++)
        {
            if (items[i] is null)
            {
                return true;
            }
        }

        return false;
    }

    private static IReadOnlyList<T> RemoveNullElements<T>(IReadOnlyList<T>? items)
        where T : class
    {
        if (items is null)
        {
            return [];
        }

        if (!ContainsNullElement(items))
        {
            return items;
        }

        List<T> cleaned = new(items.Count);
        for (int i = 0; i < items.Count; i++)
        {
            if (items[i] is not null)
            {
                cleaned.Add(items[i]);
            }
        }

        return cleaned;
    }
}
