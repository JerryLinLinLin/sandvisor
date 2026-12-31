using System.Buffers;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// Reads back what a program wrote to the registry. Windows reports the key, the name, the type, and the size of a
/// written value, but leaves its content empty.
/// </summary>
public sealed partial class KernelTelemetryCollector
{
    // A value may hold a command line of up to 32,767 characters.
    private const uint MaxRegistryValueBytes = 65_536u;

    /// <summary>
    /// The values whose content the detection rules look at, as part of a normalized key and the value names that
    /// matter there. No names stand for every value. Other content stays out of the telemetry, since keys such as
    /// Winlogon can hold passwords.
    /// </summary>
    private static readonly (string KeyPart, string[] ValueNames)[] s_inspectedRegistryValues =
    [
        (@"\Microsoft\Windows\CurrentVersion\Run", []),
        (@"\Policies\", []),
        (@"\Windows Defender", []),
        (@"\CurrentControlSet\Services\", ["ImagePath", "ServiceDll"]),
        (@"\FirewallPolicy\", ["EnableFirewall"]),
        (@"\Windows NT\CurrentVersion\Image File Execution Options\", []),
        (@"\Windows NT\CurrentVersion\SilentProcessExit\", []),
        (@"\Windows NT\CurrentVersion\Windows", ["AppInit_DLLs", "LoadAppInit_DLLs", "RequireSignedAppInit_DLLs"]),
        (@"\Windows NT\SystemRestore", []),
        (@"\Windows NT\CurrentVersion\SystemRestore", []),
        (@"HKCU\Software\Classes\CLSID\", []),
        (@"HKCU\Software\Classes\WOW6432Node\CLSID\", []),
        (@"\Control\SecurityProviders\WDigest", []),
        (@"\Control\DeviceGuard\", []),
        (@"\Control\CI\Config", []),
        (@"\Control\WMI\Autologger\", ["Enabled", "Start"]),
        (@"\CurrentVersion\WINEVT\Channels\", ["Enabled", "Start"]),
        (@"\CurrentVersion\Explorer", ["SmartScreenEnabled", "EnableSmartScreen"]),
        (@"\ShellIds\Microsoft.PowerShell", []),
        (@"\Control Panel\Desktop", ["Wallpaper"]),
        (@"\Outlook\WebView\", ["URL"]),
        (@"\Security\ProtectedView", []),
        (
            @"\Software\Microsoft\Office\",
            [
                "AccessVBOM", "VBAWarnings", "DisableAttachmentsInPV", "DisableInternetFilesInPV",
                "DisableUnsafeLocationsInPV", "LoadBehavior",
            ]),
    ];

    internal static bool IsInspectedRegistryValue(string normalizedKeyPath, string valueName) =>
        Array.Exists(
            s_inspectedRegistryValues,
            inspected => normalizedKeyPath.Contains(inspected.KeyPart, StringComparison.OrdinalIgnoreCase)
                && (inspected.ValueNames.Length == 0
                    || inspected.ValueNames.Contains(valueName, StringComparer.OrdinalIgnoreCase)));

    /// <summary>
    /// Returns the content of a value that was just written, or null when it is gone or no longer has the reported
    /// type and size. A later write is reported on its own.
    /// </summary>
    private static unsafe string? ReadWrittenRegistryValue(string kernelKeyPath, string valueName, uint type, uint sizeBytes)
    {
        const string MachinePrefix = @"\REGISTRY\MACHINE\";
        const string UserPrefix = @"\REGISTRY\USER\";
        (nint root, string subKey) = kernelKeyPath.StartsWith(MachinePrefix, StringComparison.OrdinalIgnoreCase)
            ? (GuestSystemNative.s_hkeyLocalMachine, kernelKeyPath[MachinePrefix.Length..])
            : kernelKeyPath.StartsWith(UserPrefix, StringComparison.OrdinalIgnoreCase)
                ? (GuestSystemNative.s_hkeyUsers, kernelKeyPath[UserPrefix.Length..])
                : (nint.Zero, string.Empty);
        if (root == nint.Zero
            || sizeBytes is 0u or > MaxRegistryValueBytes
            || GuestSystemNative.RegOpenKeyExW(
                root,
                subKey,
                ulOptions: 0u,
                GuestSystemNative.KeyQueryValue | GuestSystemNative.KeyWow6464Key,
                out nint key) != 0)
        {
            return null;
        }

        byte[] buffer = ArrayPool<byte>.Shared.Rent((int)sizeBytes);
        try
        {
            uint readBytes = sizeBytes;
            fixed (byte* data = buffer)
            {
                return GuestSystemNative.RegQueryValueExW(key, valueName, nint.Zero, out uint readType, data, ref readBytes) == 0
                    && readType == type
                    && readBytes == sizeBytes
                    ? FormatRegistryValueData(type, buffer.AsSpan(0, (int)sizeBytes))
                    : null;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
            _ = GuestSystemNative.RegCloseKey(key);
        }
    }
}
