using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using Sandvisor.Core.Software;

namespace Sandvisor.Core.Models;

/// <summary>
/// Shared canonical key derivation and strict host-side validation/sanitization for
/// <see cref="GuestAppLaunchTarget"/> and <see cref="GuestLaunchDescriptor"/> payloads.
/// </summary>
public static class GuestAppLaunchTargetValidator
{
    public const int MaxTargetLength = 512;
    public const int MaxArgumentsLength = 2048;
    public const int MaxWorkingDirectoryLength = 512;
    public const int MaxAppKeyLength = 128;
    public const int MaxGpuDeviceInterfacePathChars = 512;

    private const string AppsFolderPrefix = @"shell:AppsFolder\";

    public static string ResolveCanonicalAppKey(string? wingetId, string displayName)
    {
        if (!string.IsNullOrWhiteSpace(wingetId))
        {
            string sanitizedWinget = WingetIdValidator.SanitizeIconKey(wingetId);
            if (!string.IsNullOrWhiteSpace(sanitizedWinget))
            {
                return sanitizedWinget.Length <= MaxAppKeyLength ? sanitizedWinget : sanitizedWinget[..MaxAppKeyLength];
            }
        }

        string trimmedName = displayName?.Trim() ?? string.Empty;
        string asciiStem = WingetIdValidator.SanitizeIconKey(trimmedName);
        byte[] hashBytes = SHA256.HashData(Encoding.UTF8.GetBytes(trimmedName.ToLowerInvariant()));
        string hash8 = Convert.ToHexStringLower(hashBytes)[..8];
        if (string.IsNullOrWhiteSpace(asciiStem))
        {
            return $"manual-{hash8}";
        }

        string combined = $"manual-{asciiStem}-{hash8}";
        return combined.Length <= MaxAppKeyLength ? combined : combined[..MaxAppKeyLength];
    }

    public static bool TrySanitize(
        GuestAppLaunchTarget? raw,
        out GuestAppLaunchTarget? sanitized,
        out string? error)
    {
        sanitized = null;
        error = null;

        if (raw is null)
        {
            return true;
        }

        if (!Enum.IsDefined(raw.Kind))
        {
            error = "Invalid GuestAppLaunchTarget.Kind value.";
            return false;
        }

        string target = raw.Target?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(target) || target.Length > MaxTargetLength || ContainsControlChars(target))
        {
            error = "Invalid or oversized GuestAppLaunchTarget.Target.";
            return false;
        }

        switch (raw.Kind)
        {
            case GuestAppLaunchKind.Executable:
                if (!IsRootedLocalWindowsPath(target))
                {
                    error = "Executable LaunchTarget must be a rooted local Windows path.";
                    return false;
                }

                break;

            case GuestAppLaunchKind.Shortcut:
                if (!IsRootedLocalWindowsPath(target)
                    || !target.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
                {
                    error = "Shortcut LaunchTarget must be a rooted local .lnk path.";
                    return false;
                }

                break;

            case GuestAppLaunchKind.AppxAumid:
                if (!IsValidAppsFolderAumid(target))
                {
                    error = "AppxAumid LaunchTarget must use shell:AppsFolder\\<AUMID> format.";
                    return false;
                }

                break;
        }

        string? arguments = null;
        if (!string.IsNullOrWhiteSpace(raw.Arguments))
        {
            string trimmedArgs = raw.Arguments.Trim();
            if (trimmedArgs.Length > MaxArgumentsLength || ContainsControlChars(trimmedArgs))
            {
                error = "Invalid or oversized GuestAppLaunchTarget.Arguments.";
                return false;
            }

            arguments = trimmedArgs;
        }

        string? workingDir = null;
        if (!string.IsNullOrWhiteSpace(raw.WorkingDirectory))
        {
            string trimmedWork = raw.WorkingDirectory.Trim();
            if (trimmedWork.Length > MaxWorkingDirectoryLength
                || ContainsControlChars(trimmedWork)
                || !IsRootedLocalDirectoryPath(trimmedWork))
            {
                error = "Invalid GuestAppLaunchTarget.WorkingDirectory.";
                return false;
            }

            workingDir = trimmedWork;
        }

        sanitized = new GuestAppLaunchTarget(raw.Kind, target, arguments, workingDir);
        return true;
    }

    public static bool TrySanitizeLaunchDescriptor(
        GuestLaunchDescriptor? raw,
        out GuestLaunchDescriptor? sanitized,
        out string? error)
    {
        sanitized = null;
        error = null;

        if (raw is null)
        {
            return true;
        }

        string? exePath = null;
        if (!string.IsNullOrWhiteSpace(raw.ExecutablePath))
        {
            string trimmed = raw.ExecutablePath.Trim();
            if (trimmed.Length > MaxTargetLength || ContainsControlChars(trimmed) || !IsRootedLocalWindowsPath(trimmed))
            {
                error = "Invalid GuestAppLaunch.ExecutablePath.";
                return false;
            }

            exePath = trimmed;
        }

        string? filePath = null;
        if (!string.IsNullOrWhiteSpace(raw.FilePath))
        {
            string trimmed = raw.FilePath.Trim();
            if (trimmed.Length > MaxTargetLength
                || ContainsControlChars(trimmed)
                || (!IsRootedLocalWindowsPath(trimmed) && !IsValidAppsFolderAumid(trimmed)))
            {
                error = "Invalid GuestAppLaunch.FilePath.";
                return false;
            }

            filePath = trimmed;
        }

        if (exePath is null && filePath is null)
        {
            error = "GuestAppLaunch must specify ExecutablePath or FilePath.";
            return false;
        }

        string? workingDir = null;
        if (!string.IsNullOrWhiteSpace(raw.WorkingDirectory))
        {
            string trimmed = raw.WorkingDirectory.Trim();
            if (trimmed.Length > MaxWorkingDirectoryLength || ContainsControlChars(trimmed) || !IsRootedLocalDirectoryPath(trimmed))
            {
                error = "Invalid GuestAppLaunch.WorkingDirectory.";
                return false;
            }

            workingDir = trimmed;
        }

        string? arguments = null;
        if (!string.IsNullOrWhiteSpace(raw.Arguments))
        {
            string trimmed = raw.Arguments.Trim();
            if (trimmed.Length > MaxArgumentsLength || ContainsControlChars(trimmed))
            {
                error = "Invalid GuestAppLaunch.Arguments.";
                return false;
            }

            arguments = trimmed;
        }

        sanitized = new GuestLaunchDescriptor(exePath, filePath, workingDir, arguments);
        return true;
    }

    public static bool IsRootedLocalDirectoryPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Length < 3)
        {
            return false;
        }

        if (!char.IsAsciiLetter(path[0]) || path[1] != ':' || (path[2] != '\\' && path[2] != '/'))
        {
            return false;
        }

        if (path.StartsWith(@"\\", StringComparison.Ordinal) || path.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }

        return true;
    }

    public static bool IsRootedLocalWindowsPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Length < 4)
        {
            return false;
        }

        return IsRootedLocalDirectoryPath(path);
    }

    public static bool IsValidAppsFolderAumid(string target)
    {
        if (!target.StartsWith(AppsFolderPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        ReadOnlySpan<char> aumid = target.AsSpan(AppsFolderPrefix.Length);
        if (aumid.IsEmpty || aumid.Length > 256 || !aumid.Contains('!'))
        {
            return false;
        }

        for (int i = 0; i < aumid.Length; i++)
        {
            char c = aumid[i];
            if (char.IsControl(c) || char.IsWhiteSpace(c) || c is '"' or '\'' or ';' or '&' or '|' or '<' or '>' or '`' or '$')
            {
                return false;
            }
        }

        return true;
    }

    public static bool ContainsControlChars(string value)
    {
        for (int i = 0; i < value.Length; i++)
        {
            if (char.IsControl(value[i]))
            {
                return true;
            }
        }

        return false;
    }
}

[JsonConverter(typeof(ResilientJsonStringEnumConverter<GuestAppLaunchKind>))]
public enum GuestAppLaunchKind
{
    Shortcut = 0,
    Executable = 1,
    AppxAumid = 2,
}

[JsonConverter(typeof(ResilientJsonStringEnumConverter<AppLaunchModePreference>))]
public enum AppLaunchModePreference
{
    Ask = 0,
    Ephemeral = 1,
    Persistent = 2,
}

[JsonConverter(typeof(ResilientJsonStringEnumConverter<AppReclickPreference>))]
public enum AppReclickPreference
{
    Ask = 0,
    FocusExisting = 1,
    LaunchNewInstance = 2,
    OpenWindowInSameSandbox = 3,
}

public sealed record GuestAppLaunchTarget(
    GuestAppLaunchKind Kind,
    string Target,
    string? Arguments = null,
    string? WorkingDirectory = null);

public sealed record SandboxAppEntry(
    string Id,
    string OwnerSid,
    string DisplayName,
    string TemplateId,
    string AppKey,
    string? WingetId = null,
    string? IconKey = null,
    bool NeedsLightBackdrop = false,
    GuestAppLaunchTarget? LaunchTarget = null,
    AppLaunchModePreference LaunchMode = AppLaunchModePreference.Ask,
    string? BoundPersistentSandboxId = null,
    AppReclickPreference ReclickMode = AppReclickPreference.Ask,
    NetworkProfileConfig? Network = null,
    bool EnableBehaviorMonitoring = false,
    GpuSettings? Gpu = null,
    ClipboardMode? Clipboard = null,
    string? BorderAccentHex = null,
    bool IsHidden = false,
    DateTimeOffset CreatedAtUtc = default,
    DateTimeOffset UpdatedAtUtc = default);

public sealed record ResolveGuestAppLaunchRequest(
    string GuestUsername,
    string? GuestPassword = null,
    string? WingetId = null,
    string? DisplayName = null,
    IReadOnlyList<string>? ExcludedGuestPrefixes = null);

public sealed record ResolveGuestAppLaunchResult(
    bool Found,
    GuestAppLaunchTarget? LaunchTarget = null,
    string? DiagnosticMessage = null,
    bool IsIncomplete = false);

public sealed record AppShortcutManifestEntry(
    string AppId,
    string DisplayName,
    string? DesktopShortcutPath = null,
    string? StartMenuShortcutPath = null,
    string? IconFilePath = null,
    DateTimeOffset UpdatedAtUtc = default);

public sealed record AppShortcutManifestDocument(
    int Version,
    IReadOnlyList<AppShortcutManifestEntry> Entries);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    WriteIndented = true,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(AppShortcutManifestDocument))]
[JsonSerializable(typeof(AppShortcutManifestEntry))]
[JsonSerializable(typeof(IReadOnlyList<AppShortcutManifestEntry>))]
public sealed partial class AppShortcutManifestJsonContext : JsonSerializerContext;
