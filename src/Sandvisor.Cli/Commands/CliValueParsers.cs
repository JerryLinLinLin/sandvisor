using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;

namespace Sandvisor.Cli.Commands;

internal static class CliValueParsers
{
    public static LifecycleMode ParseLifecycleMode(string raw, string commandContext)
    {
        if (Enum.TryParse(raw.Trim(), ignoreCase: true, out LifecycleMode parsed)
            && Enum.IsDefined(parsed))
        {
            return parsed;
        }

        throw CliException.Usage(
            $"Invalid --mode value '{raw}'. Valid modes: ephemeral, persistent.",
            command: commandContext);
    }

    public static FileDeliveryMode ParseDeliveryMode(string raw, string commandContext, string optionName = "--delivery")
    {
        if (TryParseDeliveryMode(raw, out FileDeliveryMode mode))
        {
            return mode;
        }

        throw CliException.Usage(
            $"Invalid {optionName} value '{raw}'. Valid modes: auto, copy, map-ro, map-rw.",
            command: commandContext);
    }

    public static bool TryParseDeliveryMode(string? raw, out FileDeliveryMode mode)
    {
        mode = FileDeliveryMode.Auto;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        switch (raw.Trim().ToLowerInvariant())
        {
            case "auto":
                mode = FileDeliveryMode.Auto;
                return true;
            case "copy":
                mode = FileDeliveryMode.Copy;
                return true;
            case "map-ro":
            case "mapreadonly":
            case "readonly":
            case "ro":
                mode = FileDeliveryMode.MapReadOnly;
                return true;
            case "map-rw":
            case "mapreadwrite":
            case "readwrite":
            case "rw":
                mode = FileDeliveryMode.MapReadWrite;
                return true;
            default:
                return false;
        }
    }

    public static NetworkIsolationMode ParseNetworkMode(string raw, string commandContext, string optionName = "--network")
    {
        if (TryParseNetworkMode(raw, out NetworkIsolationMode mode))
        {
            return mode;
        }

        throw CliException.Usage(
            $"Invalid {optionName} value '{raw}'. Valid modes: air-gapped, internet-only, standard-nat, transparent, vpn-tunnel.",
            command: commandContext);
    }

    public static bool TryParseNetworkMode(string? raw, out NetworkIsolationMode mode)
    {
        mode = default;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        switch (raw.Trim().ToLowerInvariant())
        {
            case "air-gapped":
            case "airgapped":
            case "offline":
                mode = NetworkIsolationMode.AirGapped;
                return true;
            case "internet-only":
            case "internetonly":
            case "internet":
                mode = NetworkIsolationMode.InternetOnly;
                return true;
            case "standard-nat":
            case "standardnat":
            case "nat":
                mode = NetworkIsolationMode.StandardNat;
                return true;
            case "transparent":
            case "bridge":
                mode = NetworkIsolationMode.Transparent;
                return true;
            case "vpn-tunnel":
            case "vpntunnel":
            case "vpn":
                mode = NetworkIsolationMode.VpnTunnel;
                return true;
            default:
                return false;
        }
    }

    public static ClipboardMode ParseClipboardMode(string raw, string commandContext, string optionName = "--clipboard")
    {
        switch (raw.Trim().ToLowerInvariant())
        {
            case "disabled":
            case "off":
            case "none":
                return ClipboardMode.Disabled;
            case "host-to-guest":
            case "hosttoguest":
            case "host-to-guest-only":
            case "hosttoguestonly":
                return ClipboardMode.HostToGuestOnly;
            case "bidirectional":
            case "both":
                return ClipboardMode.Bidirectional;
            default:
                throw CliException.Usage(
                    $"Invalid {optionName} value '{raw}'. Valid modes: disabled, host-to-guest, bidirectional.",
                    command: commandContext);
        }
    }

    public static GpuMode ParseGpuMode(string raw, string commandContext, bool allowSpecific = true, string optionName = "--gpu")
    {
        switch (raw.Trim().ToLowerInvariant())
        {
            case "disabled":
            case "off":
            case "none":
                return GpuMode.Disabled;
            case "default":
            case "auto":
            case "on":
                return GpuMode.Default;
            case "specific":
            case "specificdevice":
            case "specific-device":
                if (!allowSpecific)
                {
                    throw CliException.Usage(
                        $"Option {optionName} does not support 'specific'. Valid values: disabled, default.",
                        command: commandContext);
                }

                return GpuMode.SpecificDevice;
            default:
                string valid = allowSpecific ? "disabled, default, specific" : "disabled, default";
                throw CliException.Usage(
                    $"Invalid {optionName} value '{raw}'. Valid modes: {valid}.",
                    command: commandContext);
        }
    }

    public static string ValidateHexBorderColor(string raw, string commandContext, string optionName = "--border-color")
    {
        string trimmed = raw.Trim();
        if (trimmed.Length != 7 || trimmed[0] != '#')
        {
            throw CliException.Usage(
                $"Invalid {optionName} value '{raw}'. Expected #RRGGBB hex format (e.g., #0066CC).",
                command: commandContext);
        }

        for (int i = 1; i < trimmed.Length; i++)
        {
            if (!Uri.IsHexDigit(trimmed[i]))
            {
                throw CliException.Usage(
                    $"Invalid {optionName} value '{raw}'. Expected #RRGGBB hex format (e.g., #0066CC).",
                    command: commandContext);
            }
        }

        return trimmed.ToUpperInvariant();
    }

    public static bool ParseBool(string raw, string keyName, string commandContext)
    {
        switch (raw.Trim().ToLowerInvariant())
        {
            case "true":
            case "1":
            case "yes":
            case "on":
                return true;
            case "false":
            case "0":
            case "no":
            case "off":
                return false;
            default:
                throw CliException.Usage(
                    $"Invalid boolean value '{raw}' for '{keyName}'. Valid values: true, false.",
                    command: commandContext);
        }
    }

    public static NetworkProfileConfig BuildNetworkProfileWithOverrides(
        NetworkProfileConfig? existing,
        NetworkIsolationMode? modeOverride,
        string? vpnAdapter,
        string? bridgeAdapter,
        string commandContext)
    {
        if (!string.IsNullOrWhiteSpace(vpnAdapter) && !string.IsNullOrWhiteSpace(bridgeAdapter))
        {
            throw CliException.Usage(
                "Options '--vpn-adapter' and '--bridge-adapter' cannot be used together.",
                command: commandContext);
        }

        NetworkIsolationMode effectiveMode = modeOverride
            ?? (!string.IsNullOrWhiteSpace(vpnAdapter)
                ? NetworkIsolationMode.VpnTunnel
                : !string.IsNullOrWhiteSpace(bridgeAdapter)
                    ? NetworkIsolationMode.Transparent
                    : existing?.Mode ?? NetworkIsolationMode.InternetOnly);

        if (!string.IsNullOrWhiteSpace(vpnAdapter) && effectiveMode != NetworkIsolationMode.VpnTunnel)
        {
            throw CliException.Usage(
                $"Option '--vpn-adapter' requires '--network vpn-tunnel' (got '{effectiveMode}').",
                command: commandContext);
        }

        if (!string.IsNullOrWhiteSpace(bridgeAdapter) && effectiveMode != NetworkIsolationMode.Transparent)
        {
            throw CliException.Usage(
                $"Option '--bridge-adapter' requires '--network transparent' (got '{effectiveMode}').",
                command: commandContext);
        }

        string? resolvedVpnId = existing?.VpnAdapterId;
        string? resolvedVpnName = existing?.VpnAdapterName;
        if (!string.IsNullOrWhiteSpace(vpnAdapter))
        {
            string trimmedAdapter = vpnAdapter.Trim();
            ResolvedHostVpnAdapter? resolved = HostVpnAdapterDiscovery.ResolveAdapterBinding(
                trimmedAdapter,
                trimmedAdapter);
            resolvedVpnId = resolved?.Id ?? trimmedAdapter;
            resolvedVpnName = resolved?.Name ?? trimmedAdapter;
        }

        string? externalAdapter = !string.IsNullOrWhiteSpace(bridgeAdapter)
            ? bridgeAdapter.Trim()
            : existing?.ExternalAdapterName;

        return new NetworkProfileConfig(
            Mode: effectiveMode,
            ExternalAdapterName: externalAdapter,
            WhitelistRules: existing?.WhitelistRules,
            PortMappings: existing?.PortMappings,
            VpnAdapterId: resolvedVpnId,
            VpnAdapterName: resolvedVpnName);
    }

    public static bool IsLiveCompatibleEphemeralNetworkSwitch(
        NetworkIsolationMode currentMode,
        NetworkIsolationMode targetMode)
    {
        if (currentMode == targetMode)
        {
            return true;
        }

        // Adapter-free modes (AirGapped <-> VpnTunnel) can toggle live without adding/removing a vNIC.
        if (currentMode is NetworkIsolationMode.AirGapped or NetworkIsolationMode.VpnTunnel
            && targetMode is NetworkIsolationMode.AirGapped or NetworkIsolationMode.VpnTunnel)
        {
            return true;
        }

        // NAT vNIC modes (InternetOnly <-> StandardNat) share the same NAT endpoint topology.
        if (currentMode is NetworkIsolationMode.InternetOnly or NetworkIsolationMode.StandardNat
            && targetMode is NetworkIsolationMode.InternetOnly or NetworkIsolationMode.StandardNat)
        {
            return true;
        }

        return false;
    }

    public static string BuildDefaultGuestMountPath(string hostPath)
    {
        string trimmed = Path.TrimEndingDirectorySeparator(hostPath.Trim());
        string leaf = Path.GetFileName(trimmed);
        if (string.IsNullOrWhiteSpace(leaf))
        {
            string drive = trimmed.Length >= 1 ? trimmed[0].ToString().ToUpperInvariant() : "Drive";
            leaf = $"Drive_{drive}";
        }

        return $@"{SandvisorConstants.DefaultGuestSharesRoot}\{leaf}";
    }

    public static string FormatNetworkModeCli(NetworkIsolationMode mode) => mode switch
    {
        NetworkIsolationMode.AirGapped => "air-gapped",
        NetworkIsolationMode.InternetOnly => "internet-only",
        NetworkIsolationMode.StandardNat => "standard-nat",
        NetworkIsolationMode.Transparent => "transparent",
        NetworkIsolationMode.VpnTunnel => "vpn-tunnel",
        _ => mode.ToString(),
    };

    public static string FormatClipboardModeCli(ClipboardMode mode) => mode switch
    {
        ClipboardMode.Disabled => "disabled",
        ClipboardMode.HostToGuestOnly => "host-to-guest",
        ClipboardMode.Bidirectional => "bidirectional",
        _ => mode.ToString(),
    };

    public static string FormatGpuModeCli(GpuMode mode) => mode switch
    {
        GpuMode.Disabled => "disabled",
        GpuMode.Default => "default",
        GpuMode.SpecificDevice => "specific",
        _ => mode.ToString(),
    };
}
