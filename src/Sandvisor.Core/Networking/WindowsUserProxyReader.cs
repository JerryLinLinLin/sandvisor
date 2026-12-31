using System.Globalization;
using System.Net;
using System.Net.Sockets;
using Microsoft.Win32;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Protocols;

namespace Sandvisor.Core.Networking;

public readonly record struct EnvProxyValue(
    string? Value,
    bool IsFromMachine);

public sealed record WindowsSystemProxyConfig(
    bool ProxyEnabled,
    string? ProxyServer,
    string? ProxyOverride,
    string? AutoConfigUrl,
    bool IsFromMachinePolicy,
    EnvProxyValue EnvHttpProxy = default,
    EnvProxyValue EnvHttpsProxy = default,
    EnvProxyValue EnvAllProxy = default,
    string? EnvNoProxy = null)
{
    public static WindowsSystemProxyConfig Empty { get; } = new(
        ProxyEnabled: false,
        ProxyServer: null,
        ProxyOverride: null,
        AutoConfigUrl: null,
        IsFromMachinePolicy: false);
}

public sealed record WindowsResolvedProxy(
    string? RawProxy,
    bool IsMachineAdminConfigured,
    bool ExplicitlyBypassedOrDirect = false);

/// <summary>
/// Reads and evaluates Windows system proxy settings (<c>Internet Settings</c> registry +
/// Group Policy <c>ProxySettingsPerUser</c> + environment variable fallbacks) for both
/// interactive desktop processes (<c>HKCU</c>) and <c>Sandvisor.Service</c> (<c>HKEY_USERS\&lt;SID&gt;</c>).
/// </summary>
public static class WindowsUserProxyReader
{
    private const string InternetSettingsSubKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const string InternetSettingsPolicySubKey = @"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const string MachineEnvironmentSubKey = @"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
    private const string UserEnvironmentSubKey = "Environment";

    public static WindowsSystemProxyConfig ReadCurrentUser()
    {
        bool useMachineProxy = IsMachineWideProxyPolicyEnabled();
        ReadInternetSettings(
            useMachineProxy ? RegistryHive.LocalMachine : RegistryHive.CurrentUser,
            InternetSettingsSubKey,
            out bool proxyEnabled,
            out string? proxyServer,
            out string? proxyOverride,
            out string? autoConfigUrl);

        string? envHttp = ReadProcessEnvVar("HTTP_PROXY", "http_proxy");
        string? envHttps = ReadProcessEnvVar("HTTPS_PROXY", "https_proxy");
        string? envAll = ReadProcessEnvVar("ALL_PROXY", "all_proxy");
        string? envNoProxy = ReadProcessEnvVar("NO_PROXY", "no_proxy");

        return new WindowsSystemProxyConfig(
            ProxyEnabled: proxyEnabled,
            ProxyServer: proxyServer,
            ProxyOverride: proxyOverride,
            AutoConfigUrl: autoConfigUrl,
            IsFromMachinePolicy: useMachineProxy,
            EnvHttpProxy: new EnvProxyValue(envHttp, IsFromMachine: false),
            EnvHttpsProxy: new EnvProxyValue(envHttps, IsFromMachine: false),
            EnvAllProxy: new EnvProxyValue(envAll, IsFromMachine: false),
            EnvNoProxy: envNoProxy);
    }

    public static WindowsSystemProxyConfig ReadForUserSid(string? ownerSid)
    {
        string? normalizedSid = SandvisorStateNormalizer.TryNormalizeUserSid(ownerSid);
        bool useMachineProxy = IsMachineWideProxyPolicyEnabled();

        bool proxyEnabled = false;
        string? proxyServer = null;
        string? proxyOverride = null;
        string? autoConfigUrl = null;

        if (useMachineProxy)
        {
            ReadInternetSettings(
                RegistryHive.LocalMachine,
                InternetSettingsSubKey,
                out proxyEnabled,
                out proxyServer,
                out proxyOverride,
                out autoConfigUrl);
        }
        else if (!string.IsNullOrWhiteSpace(normalizedSid))
        {
            ReadInternetSettings(
                RegistryHive.Users,
                $@"{normalizedSid}\{InternetSettingsSubKey}",
                out proxyEnabled,
                out proxyServer,
                out proxyOverride,
                out autoConfigUrl);
        }

        // In LocalSystem service context, never propagate AutoConfigUrl (zero PAC/WPAD execution).
        autoConfigUrl = null;

        EnvProxyValue envHttp = ReadUserThenMachineEnvVar(normalizedSid, "HTTP_PROXY", "http_proxy");
        EnvProxyValue envHttps = ReadUserThenMachineEnvVar(normalizedSid, "HTTPS_PROXY", "https_proxy");
        EnvProxyValue envAll = ReadUserThenMachineEnvVar(normalizedSid, "ALL_PROXY", "all_proxy");
        EnvProxyValue envNoProxy = ReadUserThenMachineEnvVar(normalizedSid, "NO_PROXY", "no_proxy");

        return new WindowsSystemProxyConfig(
            ProxyEnabled: proxyEnabled,
            ProxyServer: proxyServer,
            ProxyOverride: proxyOverride,
            AutoConfigUrl: autoConfigUrl,
            IsFromMachinePolicy: useMachineProxy,
            EnvHttpProxy: envHttp,
            EnvHttpsProxy: envHttps,
            EnvAllProxy: envAll,
            EnvNoProxy: envNoProxy.Value);
    }

    public static WindowsResolvedProxy ResolveProxyForTarget(
        WindowsSystemProxyConfig config,
        Uri targetUri,
        bool allowPacEvaluation = false,
        Func<string, Uri, WinHttpPacLookupResult>? pacEvaluatorOverride = null)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(targetUri);

        // Loopback targets (e.g., local Ollama/vLLM, local test harnesses) never route through a proxy.
        if (HostProxyPolicy.IsLoopbackTarget(targetUri))
        {
            return new WindowsResolvedProxy(null, IsMachineAdminConfigured: false, ExplicitlyBypassedOrDirect: true);
        }

        // Precedence Tier 1: Manual Windows proxy (ProxyEnable == 1 && ProxyServer non-empty).
        if (config.ProxyEnabled && !string.IsNullOrWhiteSpace(config.ProxyServer))
        {
            if (IsBypassedByProxyOverride(targetUri, config.ProxyOverride))
            {
                return new WindowsResolvedProxy(null, IsMachineAdminConfigured: config.IsFromMachinePolicy, ExplicitlyBypassedOrDirect: true);
            }

            string? parsedManual = ParseWindowsProxyServerForTarget(config.ProxyServer, targetUri.Scheme);
            if (!string.IsNullOrWhiteSpace(parsedManual))
            {
                return new WindowsResolvedProxy(parsedManual, IsMachineAdminConfigured: config.IsFromMachinePolicy, ExplicitlyBypassedOrDirect: false);
            }

            // Manual proxy was explicitly enabled, but no entry matched the scheme — stay direct.
            return new WindowsResolvedProxy(null, IsMachineAdminConfigured: config.IsFromMachinePolicy, ExplicitlyBypassedOrDirect: true);
        }

        // Precedence Tier 2: User-context PAC script (AutoConfigURL) — never executed in LocalSystem.
        if (allowPacEvaluation && !string.IsNullOrWhiteSpace(config.AutoConfigUrl))
        {
            WinHttpPacLookupResult pacResult = pacEvaluatorOverride is not null
                ? pacEvaluatorOverride(config.AutoConfigUrl, targetUri)
                : WinHttpPacResolver.Resolve(config.AutoConfigUrl, targetUri);

            if (pacResult.Succeeded)
            {
                if (pacResult.ProxyUri is not null)
                {
                    return new WindowsResolvedProxy(
                        HostProxyPolicy.NormalizeForStorage(pacResult.ProxyUri),
                        IsMachineAdminConfigured: config.IsFromMachinePolicy,
                        ExplicitlyBypassedOrDirect: false);
                }

                if (pacResult.IsExplicitDirect)
                {
                    // Explicit DIRECT from PAC must not fall through to env vars.
                    return new WindowsResolvedProxy(null, IsMachineAdminConfigured: config.IsFromMachinePolicy, ExplicitlyBypassedOrDirect: true);
                }
            }
        }

        // Precedence Tier 3: Environment variables (HTTPS_PROXY / HTTP_PROXY / ALL_PROXY + NO_PROXY).
        if (IsBypassedByNoProxy(targetUri, config.EnvNoProxy))
        {
            return new WindowsResolvedProxy(null, IsMachineAdminConfigured: false, ExplicitlyBypassedOrDirect: true);
        }

        bool isHttps = string.Equals(targetUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        EnvProxyValue selected = isHttps
            ? FirstNonEmpty(config.EnvHttpsProxy, config.EnvAllProxy)
            : FirstNonEmpty(config.EnvHttpProxy, config.EnvAllProxy);

        if (!string.IsNullOrWhiteSpace(selected.Value))
        {
            return new WindowsResolvedProxy(
                selected.Value.Trim(),
                IsMachineAdminConfigured: selected.IsFromMachine,
                ExplicitlyBypassedOrDirect: false);
        }

        return new WindowsResolvedProxy(null, IsMachineAdminConfigured: false, ExplicitlyBypassedOrDirect: false);
    }

    public static string? ParseWindowsProxyServerForTarget(string? proxyServer, string targetScheme)
    {
        if (string.IsNullOrWhiteSpace(proxyServer))
        {
            return null;
        }

        string trimmed = proxyServer.Trim();
        if (!trimmed.Contains('=', StringComparison.Ordinal))
        {
            return NormalizeProxyServerToken(trimmed, defaultScheme: "http");
        }

        string? httpCandidate = null;
        string? httpsCandidate = null;
        string? socksCandidate = null;

        string[] parts = trimmed.Split([';', ' ', '\t'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        for (int i = 0; i < parts.Length; i++)
        {
            string part = parts[i];
            int eq = part.IndexOf('=');
            if (eq <= 0 || eq == part.Length - 1)
            {
                continue;
            }

            string key = part[..eq].Trim().ToLowerInvariant();
            string rawValue = part[(eq + 1)..].Trim();
            if (string.IsNullOrWhiteSpace(rawValue))
            {
                continue;
            }

            switch (key)
            {
                case "http":
                    httpCandidate ??= NormalizeProxyServerToken(rawValue, defaultScheme: "http");
                    break;
                case "https":
                    // In Windows Internet Settings, "https=127.0.0.1:7890" names the TARGET request scheme,
                    // NOT a TLS-to-proxy scheme; bare host:port speaks HTTP CONNECT ("http://").
                    httpsCandidate ??= NormalizeProxyServerToken(rawValue, defaultScheme: "http");
                    break;
                case "socks":
                case "socks5":
                case "socks5h":
                    socksCandidate ??= NormalizeProxyServerToken(rawValue, defaultScheme: "socks5");
                    break;
            }
        }

        bool isHttpsTarget = string.Equals(targetScheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        return isHttpsTarget
            ? httpsCandidate ?? socksCandidate
            : httpCandidate ?? socksCandidate;
    }

    public static bool IsBypassedByProxyOverride(Uri targetUri, string? proxyOverride)
    {
        ArgumentNullException.ThrowIfNull(targetUri);

        if (HostProxyPolicy.IsLoopbackTarget(targetUri))
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(proxyOverride))
        {
            return false;
        }

        string targetHost = targetUri.DnsSafeHost.Trim('[', ']');
        bool targetIsIp = IPAddress.TryParse(targetHost, out IPAddress? targetIp);
        if (targetIsIp && targetIp is not null)
        {
            targetIp = HardenedModelHttpHandler.UnwrapAddress(targetIp);
        }

        string[] entries = proxyOverride.Split([';', ' ', '\t'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        for (int i = 0; i < entries.Length; i++)
        {
            string rule = entries[i];
            if (string.Equals(rule, "<local>", StringComparison.OrdinalIgnoreCase))
            {
                // Windows <local> matches dotless hostnames ONLY, never IPv4/IPv6 literals.
                if (!targetIsIp && !targetHost.Contains('.', StringComparison.Ordinal))
                {
                    return true;
                }

                continue;
            }

            if (MatchesBypassRule(targetUri, targetHost, targetIsIp, targetIp, rule, isNoProxyFormat: false))
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsBypassedByNoProxy(Uri targetUri, string? noProxy)
    {
        ArgumentNullException.ThrowIfNull(targetUri);

        if (HostProxyPolicy.IsLoopbackTarget(targetUri))
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(noProxy))
        {
            return false;
        }

        string targetHost = targetUri.DnsSafeHost.Trim('[', ']');
        bool targetIsIp = IPAddress.TryParse(targetHost, out IPAddress? targetIp);
        if (targetIsIp && targetIp is not null)
        {
            targetIp = HardenedModelHttpHandler.UnwrapAddress(targetIp);
        }

        string[] entries = noProxy.Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        for (int i = 0; i < entries.Length; i++)
        {
            string rule = entries[i];
            if (string.Equals(rule, "*", StringComparison.Ordinal))
            {
                return true;
            }

            if (MatchesBypassRule(targetUri, targetHost, targetIsIp, targetIp, rule, isNoProxyFormat: true))
            {
                return true;
            }
        }

        return false;
    }

    private static string? NormalizeProxyServerToken(string rawValue, string defaultScheme)
    {
        string trimmed = rawValue.Trim();
        if (string.IsNullOrWhiteSpace(trimmed))
        {
            return null;
        }

        if (trimmed.Contains("://", StringComparison.Ordinal))
        {
            return trimmed;
        }

        return $"{defaultScheme}://{trimmed}";
    }

    private static bool MatchesBypassRule(
        Uri targetUri,
        string targetHost,
        bool targetIsIp,
        IPAddress? targetIp,
        string rawRule,
        bool isNoProxyFormat)
    {
        string rule = rawRule.Trim();
        if (string.IsNullOrEmpty(rule))
        {
            return false;
        }

        // Optional scheme filter in Windows ProxyOverride (e.g., "http://*.internal").
        int schemeIdx = rule.IndexOf("://", StringComparison.Ordinal);
        if (schemeIdx > 0)
        {
            string ruleScheme = rule[..schemeIdx];
            if (!string.Equals(ruleScheme, targetUri.Scheme, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            rule = rule[(schemeIdx + 3)..];
        }

        // Check CIDR match (e.g., 10.0.0.0/8, 192.168.0.0/16, fc00::/7).
        if (targetIsIp && targetIp is not null && rule.Contains('/', StringComparison.Ordinal))
        {
            return MatchesCidr(targetIp, rule);
        }

        // Extract optional :port filter (avoiding unbracketed IPv6 colons).
        string hostPattern = rule;
        int? requiredPort = null;
        if (hostPattern.StartsWith('['))
        {
            int closing = hostPattern.IndexOf(']');
            if (closing > 1)
            {
                string inside = hostPattern[1..closing];
                string tail = hostPattern[(closing + 1)..];
                hostPattern = inside;
                if (tail.StartsWith(':')
                    && int.TryParse(tail[1..], NumberStyles.None, CultureInfo.InvariantCulture, out int p))
                {
                    requiredPort = p;
                }
            }
        }
        else
        {
            int firstColon = hostPattern.IndexOf(':');
            int lastColon = hostPattern.LastIndexOf(':');
            if (firstColon > 0 && firstColon == lastColon)
            {
                string portText = hostPattern[(lastColon + 1)..];
                if (int.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out int p))
                {
                    requiredPort = p;
                    hostPattern = hostPattern[..lastColon];
                }
            }
        }

        if (requiredPort.HasValue && requiredPort.Value != targetUri.Port)
        {
            return false;
        }

        if (string.IsNullOrEmpty(hostPattern))
        {
            return false;
        }

        // Direct IP equality check (handles canonical IPv6 formatting differences).
        if (targetIsIp && targetIp is not null && IPAddress.TryParse(hostPattern, out IPAddress? ruleIp))
        {
            return targetIp.Equals(HardenedModelHttpHandler.UnwrapAddress(ruleIp));
        }

        // Wildcard matching (e.g., *.cn, 192.168.*, *foo*).
        if (hostPattern.Contains('*', StringComparison.Ordinal))
        {
            return WildcardMatches(targetHost, hostPattern);
        }

        if (string.Equals(targetHost, hostPattern, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // NO_PROXY suffix matching: ".example.com" or "example.com" matches "api.example.com".
        if (isNoProxyFormat && !targetIsIp)
        {
            string trimmedSuffix = hostPattern.TrimStart('.');
            if (trimmedSuffix.Length > 0)
            {
                if (string.Equals(targetHost, trimmedSuffix, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }

                if (targetHost.Length > trimmedSuffix.Length
                    && targetHost.EndsWith(trimmedSuffix, StringComparison.OrdinalIgnoreCase)
                    && targetHost[targetHost.Length - trimmedSuffix.Length - 1] == '.')
                {
                    return true;
                }
            }
        }
        else if (hostPattern.StartsWith('.') && !targetIsIp)
        {
            // Windows ProxyOverride ".example.com" suffix form.
            if (targetHost.EndsWith(hostPattern, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool MatchesCidr(IPAddress targetIp, string cidrText)
    {
        int slash = cidrText.IndexOf('/');
        if (slash <= 0 || slash == cidrText.Length - 1)
        {
            return false;
        }

        string prefixText = cidrText[..slash].Trim('[', ']');
        if (!IPAddress.TryParse(prefixText, out IPAddress? networkIp))
        {
            return false;
        }

        networkIp = HardenedModelHttpHandler.UnwrapAddress(networkIp);
        if (networkIp.AddressFamily != targetIp.AddressFamily)
        {
            return false;
        }

        int maxBits = targetIp.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (!int.TryParse(cidrText[(slash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out int prefixLength)
            || prefixLength < 0
            || prefixLength > maxBits)
        {
            return false;
        }

        Span<byte> targetBytes = stackalloc byte[16];
        Span<byte> networkBytes = stackalloc byte[16];
        if (!targetIp.TryWriteBytes(targetBytes, out int byteLen)
            || !networkIp.TryWriteBytes(networkBytes, out int netLen)
            || byteLen != netLen)
        {
            return false;
        }

        int fullBytes = prefixLength / 8;
        int remBits = prefixLength % 8;

        for (int i = 0; i < fullBytes; i++)
        {
            if (targetBytes[i] != networkBytes[i])
            {
                return false;
            }
        }

        if (remBits > 0)
        {
            byte mask = (byte)(0xFF << (8 - remBits));
            if ((targetBytes[fullBytes] & mask) != (networkBytes[fullBytes] & mask))
            {
                return false;
            }
        }

        return true;
    }

    private static bool WildcardMatches(string text, string pattern)
    {
        int ti = 0;
        int pi = 0;
        int starIdx = -1;
        int matchIdx = 0;

        while (ti < text.Length)
        {
            if (pi < pattern.Length && char.ToUpperInvariant(pattern[pi]) == char.ToUpperInvariant(text[ti]))
            {
                ti++;
                pi++;
            }
            else if (pi < pattern.Length && pattern[pi] == '*')
            {
                starIdx = pi;
                matchIdx = ti;
                pi++;
            }
            else if (starIdx != -1)
            {
                pi = starIdx + 1;
                matchIdx++;
                ti = matchIdx;
            }
            else
            {
                return false;
            }
        }

        while (pi < pattern.Length && pattern[pi] == '*')
        {
            pi++;
        }

        return pi == pattern.Length;
    }

    private static EnvProxyValue FirstNonEmpty(EnvProxyValue primary, EnvProxyValue fallback) =>
        !string.IsNullOrWhiteSpace(primary.Value) ? primary : fallback;

    private static bool IsMachineWideProxyPolicyEnabled()
    {
        try
        {
            using RegistryKey baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using RegistryKey? policyKey = baseKey.OpenSubKey(InternetSettingsPolicySubKey, writable: false);
            if (policyKey is null)
            {
                return false;
            }

            object? raw = policyKey.GetValue("ProxySettingsPerUser", defaultValue: null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            return raw is int intVal && intVal == 0;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return false;
        }
    }

    private static void ReadInternetSettings(
        RegistryHive hive,
        string subKeyPath,
        out bool proxyEnabled,
        out string? proxyServer,
        out string? proxyOverride,
        out string? autoConfigUrl)
    {
        proxyEnabled = false;
        proxyServer = null;
        proxyOverride = null;
        autoConfigUrl = null;

        try
        {
            using RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
            using RegistryKey? key = baseKey.OpenSubKey(subKeyPath, writable: false);
            if (key is null)
            {
                return;
            }

            object? rawEnable = key.GetValue("ProxyEnable", defaultValue: null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            proxyEnabled = rawEnable is int enableInt && enableInt != 0;

            proxyServer = ReadOptionalRegistryString(key, "ProxyServer");
            proxyOverride = ReadOptionalRegistryString(key, "ProxyOverride");
            autoConfigUrl = ReadOptionalRegistryString(key, "AutoConfigURL");
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            proxyEnabled = false;
            proxyServer = null;
            proxyOverride = null;
            autoConfigUrl = null;
        }
    }

    private static EnvProxyValue ReadUserThenMachineEnvVar(string? normalizedSid, string upperName, string lowerName)
    {
        if (!string.IsNullOrWhiteSpace(normalizedSid))
        {
            string? userVal = ReadRegistryEnvVar(RegistryHive.Users, $@"{normalizedSid}\{UserEnvironmentSubKey}", upperName, lowerName);
            if (!string.IsNullOrWhiteSpace(userVal))
            {
                return new EnvProxyValue(userVal, IsFromMachine: false);
            }
        }

        string? machineVal = ReadRegistryEnvVar(RegistryHive.LocalMachine, MachineEnvironmentSubKey, upperName, lowerName);
        if (!string.IsNullOrWhiteSpace(machineVal))
        {
            return new EnvProxyValue(machineVal, IsFromMachine: true);
        }

        return default;
    }

    private static string? ReadRegistryEnvVar(RegistryHive hive, string subKeyPath, string upperName, string lowerName)
    {
        try
        {
            using RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
            using RegistryKey? key = baseKey.OpenSubKey(subKeyPath, writable: false);
            if (key is null)
            {
                return null;
            }

            return ReadOptionalRegistryString(key, upperName)
                ?? ReadOptionalRegistryString(key, lowerName);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return null;
        }
    }

    private static string? ReadOptionalRegistryString(RegistryKey key, string valueName)
    {
        object? raw = key.GetValue(valueName, defaultValue: null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        if (raw is string str && !string.IsNullOrWhiteSpace(str))
        {
            return str.Trim();
        }

        return null;
    }

    private static string? ReadProcessEnvVar(string upperName, string lowerName)
    {
        string? upper = Environment.GetEnvironmentVariable(upperName);
        if (!string.IsNullOrWhiteSpace(upper))
        {
            return upper.Trim();
        }

        string? lower = Environment.GetEnvironmentVariable(lowerName);
        return string.IsNullOrWhiteSpace(lower) ? null : lower.Trim();
    }
}
