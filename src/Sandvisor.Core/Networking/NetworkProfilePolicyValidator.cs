using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Networking;

internal readonly record struct Ipv4Cidr(uint Address, uint Mask, int PrefixLength);

internal readonly record struct PortRange(ushort Low, ushort High);

internal sealed record ParsedWhitelistEntry(
    string RuleLabel,
    IReadOnlyList<Ipv4Cidr> Targets,
    IReadOnlyList<byte?> Protocols,
    IReadOnlyList<PortRange> PortRanges);

public static class NetworkProfilePolicyValidator
{
    public const int MaxWhitelistRulesPerProfile = 50;
    public const int MaxExpandedWfpWhitelistFilters = 256;
    public const int MaxWhitelistAddressPrefixChars = 4096;
    public const int MaxWhitelistPortsChars = 2048;
    public const int MaxWhitelistProtocolChars = 64;
    public const int MaxWhitelistRuleIdChars = 128;
    public const int MaxWhitelistRuleDescriptionChars = 256;
    public const int MaxNetworkAdapterNameChars = 256;
    public const int MaxWhitelistTokensPerField = MaxExpandedWfpWhitelistFilters;
    public const int MaxPortMappingsPerProfile = 50;

    internal const byte ProtocolIcmpV4 = 1;
    internal const byte ProtocolTcp = 6;
    internal const byte ProtocolUdp = 17;

    // RFC 2544 198.18.0.0/15 is widely used by host TUN/Fake-IP proxies (Clash/Mihomo/sing-box).
    private const uint Rfc2544BenchmarkNetwork = 0xC612_0000u;
    private const uint Rfc2544BenchmarkMask = 0xFFFE_0000u;

    internal static readonly Ipv4Cidr[] PrivateAndLinkLocalCidrs =
    [
        new(0x0000_0000u, 0xFF00_0000u, 8),  // 0.0.0.0/8 ("this network")
        new(0x0A00_0000u, 0xFF00_0000u, 8),  // 10.0.0.0/8
        new(0x6440_0000u, 0xFFC0_0000u, 10), // 100.64.0.0/10 (CGNAT / Tailscale)
        new(0x7F00_0000u, 0xFF00_0000u, 8),  // 127.0.0.0/8 (loopback)
        new(0xA9FE_0000u, 0xFFFF_0000u, 16), // 169.254.0.0/16 (link-local)
        new(0xAC10_0000u, 0xFFF0_0000u, 12), // 172.16.0.0/12 (also covers all peer ICS subnets)
        new(0xC0A8_0000u, 0xFFFF_0000u, 16), // 192.168.0.0/16
        new(0xE000_0000u, 0xF000_0000u, 4),  // 224.0.0.0/4 (multicast)
        new(0xF000_0000u, 0xF000_0000u, 4),  // 240.0.0.0/4 (reserved / broadcast)
    ];

    internal static readonly string[] PrivateAndLinkLocalPrefixStrings = BuildPrivatePrefixStrings();

    public static bool TryValidateWhitelistRule(
        string? remoteAddressPrefix,
        string? protocol,
        string? remotePorts,
        out string? errorMessage)
    {
        errorMessage = null;
        if (string.IsNullOrWhiteSpace(remoteAddressPrefix))
        {
            errorMessage = "Whitelist remote address prefix is required (IPv4 address or CIDR, e.g., 192.168.1.10 or 10.0.0.0/24).";
            return false;
        }

        if (remoteAddressPrefix.Length > MaxWhitelistAddressPrefixChars)
        {
            errorMessage = $"Whitelist remote address prefix exceeds maximum allowed length ({MaxWhitelistAddressPrefixChars} characters).";
            return false;
        }

        if (protocol is { Length: > MaxWhitelistProtocolChars })
        {
            errorMessage = $"Whitelist protocol exceeds maximum allowed length ({MaxWhitelistProtocolChars} characters).";
            return false;
        }

        if (remotePorts is { Length: > MaxWhitelistPortsChars })
        {
            errorMessage = $"Whitelist port specification exceeds maximum allowed length ({MaxWhitelistPortsChars} characters).";
            return false;
        }

        string[] addressTokens = remoteAddressPrefix.Split(
            ',',
            MaxWhitelistTokensPerField + 2,
            StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (addressTokens.Length == 0)
        {
            errorMessage = "Whitelist remote address prefix is required (IPv4 address or CIDR).";
            return false;
        }

        if (addressTokens.Length > MaxWhitelistTokensPerField)
        {
            errorMessage = $"Whitelist remote address prefix exceeds maximum allowed count ({MaxWhitelistTokensPerField} entries).";
            return false;
        }

        for (int i = 0; i < addressTokens.Length; i++)
        {
            if (!TryParseIpv4Cidr(addressTokens[i], out Ipv4Cidr parsedCidr))
            {
                errorMessage = $"Invalid IPv4 address or CIDR '{addressTokens[i]}'. Only IPv4 addresses/CIDRs are supported in NAT allowlist rules.";
                return false;
            }

            if (parsedCidr.PrefixLength == 0)
            {
                errorMessage = $"Wildcard prefix '{addressTokens[i]}' (0.0.0.0/0) is not permitted in NAT allowlist rules.";
                return false;
            }
        }

        bool hasIcmp = false;
        if (!string.IsNullOrWhiteSpace(protocol))
        {
            string normalizedProto = protocol.Trim().ToUpperInvariant();
            if (normalizedProto is not ("ANY" or "ALL" or "*" or "BOTH"))
            {
                string[] protoTokens = normalizedProto.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                if (protoTokens.Length == 0)
                {
                    errorMessage = $"Invalid protocol '{protocol}'. Valid values: tcp, udp, both, icmp, any.";
                    return false;
                }

                for (int i = 0; i < protoTokens.Length; i++)
                {
                    string token = protoTokens[i];
                    if (token is "ICMP" or "ICMPV4")
                    {
                        hasIcmp = true;
                        continue;
                    }

                    if (token is not ("TCP" or "UDP"))
                    {
                        errorMessage = $"Invalid protocol '{token}'. Valid values: tcp, udp, both, icmp, any.";
                        return false;
                    }
                }
            }
        }

        List<PortRange> parsedPorts = [];
        if (!string.IsNullOrWhiteSpace(remotePorts))
        {
            try
            {
                parsedPorts = ParsePortRanges(remotePorts);
            }
            catch (ArgumentException ex)
            {
                errorMessage = ex.Message;
                return false;
            }
        }

        if (hasIcmp && parsedPorts.Count > 0)
        {
            errorMessage = "ICMP allowlist rules cannot specify port numbers. Use '*' or leave ports empty.";
            return false;
        }

        return true;
    }

    public static bool TryValidatePortMappingRule(PortMappingRule? rule, out string? errorMessage)
    {
        errorMessage = null;
        if (rule is null)
        {
            errorMessage = "Port mapping rule cannot be null.";
            return false;
        }

        string normalizedProto = rule.Protocol?.Trim().ToUpperInvariant() ?? string.Empty;
        if (normalizedProto is not ("TCP" or "UDP"))
        {
            errorMessage = $"Invalid port mapping protocol '{rule.Protocol}'. Valid values: TCP, UDP.";
            return false;
        }

        if (rule.InternalPort == 0 || rule.ExternalPort == 0)
        {
            errorMessage = "Port mapping ports must be between 1 and 65535.";
            return false;
        }

        return true;
    }

    public static bool TryValidateNetworkProfile(NetworkProfileConfig? config, out string? errorMessage)
    {
        errorMessage = null;
        if (config is null)
        {
            errorMessage = "Network profile configuration is required.";
            return false;
        }

        if (!Enum.IsDefined(config.Mode))
        {
            errorMessage = $"Unsupported network isolation mode '{config.Mode}'.";
            return false;
        }

        if (config.ExternalAdapterName is { Length: > MaxNetworkAdapterNameChars })
        {
            errorMessage = $"External network adapter name cannot exceed {MaxNetworkAdapterNameChars} characters.";
            return false;
        }

        if (config.VpnAdapterId is { Length: > MaxNetworkAdapterNameChars })
        {
            errorMessage = $"VPN adapter identifier cannot exceed {MaxNetworkAdapterNameChars} characters.";
            return false;
        }

        if (config.VpnAdapterName is { Length: > MaxNetworkAdapterNameChars })
        {
            errorMessage = $"VPN adapter name cannot exceed {MaxNetworkAdapterNameChars} characters.";
            return false;
        }

        if (config.WhitelistRules is { Count: > 0 } whitelistRules)
        {
            if (whitelistRules.Count > MaxWhitelistRulesPerProfile)
            {
                errorMessage = $"NAT allowlist cannot exceed {MaxWhitelistRulesPerProfile} rules.";
                return false;
            }

            long expandedFilterCount = 0;
            for (int i = 0; i < whitelistRules.Count; i++)
            {
                NetworkWhitelistRule? rule = whitelistRules[i];
                if (rule is null)
                {
                    errorMessage = "NAT allowlist cannot contain null rules.";
                    return false;
                }

                if (rule.Id is { Length: > MaxWhitelistRuleIdChars })
                {
                    errorMessage = $"NAT allowlist rule identifier cannot exceed {MaxWhitelistRuleIdChars} characters.";
                    return false;
                }

                if (rule.Description is { Length: > MaxWhitelistRuleDescriptionChars })
                {
                    errorMessage = $"NAT allowlist rule description cannot exceed {MaxWhitelistRuleDescriptionChars} characters.";
                    return false;
                }

                if (!TryValidateWhitelistRule(rule.RemoteAddressPrefix, rule.Protocol, rule.RemotePorts, out errorMessage))
                {
                    return false;
                }

                long ruleExpanded = CountExpandedFiltersForValidRule(rule);
                if (ruleExpanded > MaxExpandedWfpWhitelistFilters
                    || expandedFilterCount > MaxExpandedWfpWhitelistFilters - ruleExpanded)
                {
                    errorMessage = $"NAT allowlist expands to more than {MaxExpandedWfpWhitelistFilters} kernel firewall filters.";
                    return false;
                }

                expandedFilterCount += ruleExpanded;
            }
        }

        if (config.PortMappings is { Count: > 0 } portMappings)
        {
            if (portMappings.Count > MaxPortMappingsPerProfile)
            {
                errorMessage = $"NAT port mappings cannot exceed {MaxPortMappingsPerProfile} rules.";
                return false;
            }

            for (int i = 0; i < portMappings.Count; i++)
            {
                if (!TryValidatePortMappingRule(portMappings[i], out errorMessage))
                {
                    return false;
                }
            }
        }

        return true;
    }

    public static NetworkProfileConfig SanitizeNetworkProfileForLoad(NetworkProfileConfig? config)
    {
        if (config is null)
        {
            return new NetworkProfileConfig(NetworkIsolationMode.AirGapped);
        }

        NetworkIsolationMode safeMode = Enum.IsDefined(config.Mode)
            ? config.Mode
            : NetworkIsolationMode.AirGapped;

        string? safeExternalAdapter = TruncateIfOversized(config.ExternalAdapterName, MaxNetworkAdapterNameChars);
        string? safeVpnAdapterId = TruncateIfOversized(config.VpnAdapterId, MaxNetworkAdapterNameChars);
        string? safeVpnAdapterName = TruncateIfOversized(config.VpnAdapterName, MaxNetworkAdapterNameChars);
        bool adapterFieldsChanged = !string.Equals(safeExternalAdapter, config.ExternalAdapterName, StringComparison.Ordinal)
            || !string.Equals(safeVpnAdapterId, config.VpnAdapterId, StringComparison.Ordinal)
            || !string.Equals(safeVpnAdapterName, config.VpnAdapterName, StringComparison.Ordinal);

        IReadOnlyList<NetworkWhitelistRule>? safeWhitelist = config.WhitelistRules;
        bool whitelistChanged = false;
        if (config.WhitelistRules is { Count: > 0 } rawWhitelist)
        {
            List<NetworkWhitelistRule>? cleaned = null;
            long expandedCount = 0;
            for (int i = 0; i < rawWhitelist.Count; i++)
            {
                NetworkWhitelistRule? rule = rawWhitelist[i];
                bool keep = rule is not null
                    && (cleaned?.Count ?? i) < MaxWhitelistRulesPerProfile
                    && TryValidateWhitelistRule(rule.RemoteAddressPrefix, rule.Protocol, rule.RemotePorts, out _);

                long ruleExpanded = 0;
                if (keep)
                {
                    ruleExpanded = CountExpandedFiltersForValidRule(rule!);
                    if (ruleExpanded > MaxExpandedWfpWhitelistFilters
                        || expandedCount > MaxExpandedWfpWhitelistFilters - ruleExpanded)
                    {
                        keep = false;
                    }
                }

                if (!keep)
                {
                    if (cleaned is null)
                    {
                        cleaned = new List<NetworkWhitelistRule>(rawWhitelist.Count);
                        for (int j = 0; j < i; j++)
                        {
                            cleaned.Add(rawWhitelist[j]);
                        }
                    }

                    whitelistChanged = true;
                    continue;
                }

                NetworkWhitelistRule normalizedRule = rule!;
                string safeId = TruncateIfOversized(normalizedRule.Id, MaxWhitelistRuleIdChars) ?? string.Empty;
                string safeDescription = TruncateIfOversized(normalizedRule.Description, MaxWhitelistRuleDescriptionChars) ?? string.Empty;
                if (!string.Equals(safeId, normalizedRule.Id, StringComparison.Ordinal)
                    || !string.Equals(safeDescription, normalizedRule.Description, StringComparison.Ordinal))
                {
                    if (cleaned is null)
                    {
                        cleaned = new List<NetworkWhitelistRule>(rawWhitelist.Count);
                        for (int j = 0; j < i; j++)
                        {
                            cleaned.Add(rawWhitelist[j]);
                        }
                    }

                    normalizedRule = normalizedRule with
                    {
                        Id = safeId,
                        Description = safeDescription,
                    };
                    whitelistChanged = true;
                }

                expandedCount += ruleExpanded;
                cleaned?.Add(normalizedRule);
            }

            if (cleaned is not null)
            {
                safeWhitelist = cleaned;
            }
        }

        IReadOnlyList<PortMappingRule>? safePortMappings = config.PortMappings;
        bool mappingsChanged = false;
        if (config.PortMappings is { Count: > 0 } rawMappings)
        {
            List<PortMappingRule>? cleaned = null;
            for (int i = 0; i < rawMappings.Count; i++)
            {
                PortMappingRule? mapping = rawMappings[i];
                bool keep = (cleaned?.Count ?? i) < MaxPortMappingsPerProfile
                    && TryValidatePortMappingRule(mapping, out _);

                if (!keep)
                {
                    if (cleaned is null)
                    {
                        cleaned = new List<PortMappingRule>(rawMappings.Count);
                        for (int j = 0; j < i; j++)
                        {
                            cleaned.Add(rawMappings[j]);
                        }
                    }

                    mappingsChanged = true;
                    continue;
                }

                cleaned?.Add(mapping!);
            }

            if (cleaned is not null)
            {
                safePortMappings = cleaned;
            }
        }

        if (safeMode == config.Mode && !adapterFieldsChanged && !whitelistChanged && !mappingsChanged)
        {
            return config;
        }

        return config with
        {
            Mode = safeMode,
            ExternalAdapterName = safeExternalAdapter,
            VpnAdapterId = safeVpnAdapterId,
            VpnAdapterName = safeVpnAdapterName,
            WhitelistRules = safeWhitelist,
            PortMappings = safePortMappings,
        };
    }

    internal static bool IsIpv4CidrInRfc2544BenchmarkRange(uint networkAddress, int prefixLength) =>
        prefixLength >= 15 && (networkAddress & Rfc2544BenchmarkMask) == Rfc2544BenchmarkNetwork;

    internal static bool TryParseIpv4Cidr(string rawValue, out Ipv4Cidr cidr)
    {
        cidr = default;
        if (string.IsNullOrWhiteSpace(rawValue))
        {
            return false;
        }

        string trimmed = rawValue.Trim();
        int slashIndex = trimmed.IndexOf('/', StringComparison.Ordinal);

        string addressPart;
        int prefixLength;

        if (slashIndex < 0)
        {
            addressPart = trimmed;
            prefixLength = 32;
        }
        else
        {
            addressPart = trimmed[..slashIndex].Trim();
            string prefixPart = trimmed[(slashIndex + 1)..].Trim();
            if (!int.TryParse(prefixPart, NumberStyles.None, CultureInfo.InvariantCulture, out prefixLength)
                || prefixLength < 0
                || prefixLength > 32)
            {
                return false;
            }
        }

        if (!IPAddress.TryParse(addressPart, out IPAddress? ipAddress)
            || ipAddress.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        Span<byte> bytes = stackalloc byte[4];
        if (!ipAddress.TryWriteBytes(bytes, out int written) || written != 4)
        {
            return false;
        }

        uint hostOrderAddress = BinaryPrimitives.ReadUInt32BigEndian(bytes);
        uint mask = prefixLength switch
        {
            0 => 0u,
            32 => 0xFFFF_FFFFu,
            _ => 0xFFFF_FFFFu << (32 - prefixLength),
        };

        cidr = new Ipv4Cidr(hostOrderAddress & mask, mask, prefixLength);
        return true;
    }

    internal static bool TryParseIpv4HostAddress(string rawAddress, out Ipv4Cidr hostCidr)
    {
        if (TryParseIpv4Cidr(rawAddress, out Ipv4Cidr parsed) && parsed.PrefixLength == 32)
        {
            hostCidr = parsed;
            return true;
        }

        hostCidr = default;
        return false;
    }

    internal static bool IsIpv4CidrCoveredByPrivateOrLinkLocal(uint hostOrderNetworkAddress, int prefixLength)
    {
        for (int i = 0; i < PrivateAndLinkLocalCidrs.Length; i++)
        {
            Ipv4Cidr privateRange = PrivateAndLinkLocalCidrs[i];
            if (privateRange.PrefixLength <= prefixLength
                && (hostOrderNetworkAddress & privateRange.Mask) == privateRange.Address)
            {
                return true;
            }
        }

        return false;
    }

    internal static bool DoesIpv4CidrOverlapSandboxOrGateway(
        string candidateCidr,
        string? sandboxSubnetCidr,
        string? gatewayIpv4)
    {
        if (!TryParseIpv4Cidr(candidateCidr, out Ipv4Cidr candidate))
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(sandboxSubnetCidr)
            && TryParseIpv4Cidr(sandboxSubnetCidr, out Ipv4Cidr sandboxSubnet)
            && CidrsOverlap(candidate, sandboxSubnet))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(gatewayIpv4)
            && TryParseIpv4HostAddress(gatewayIpv4, out Ipv4Cidr gatewayHost)
            && CidrsOverlap(candidate, gatewayHost))
        {
            return true;
        }

        return false;
    }

    internal static bool CidrsOverlap(Ipv4Cidr a, Ipv4Cidr b)
    {
        uint sharedMask = a.PrefixLength <= b.PrefixLength ? a.Mask : b.Mask;
        return (a.Address & sharedMask) == (b.Address & sharedMask);
    }

    internal static string FormatIpv4Cidr(Ipv4Cidr cidr)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, cidr.Address);
        var address = new IPAddress(bytes);
        return string.Create(CultureInfo.InvariantCulture, $"{address}/{cidr.PrefixLength}");
    }

    internal static List<ParsedWhitelistEntry> ParseWhitelistRules(IReadOnlyList<NetworkWhitelistRule>? rules)
    {
        var parsedEntries = new List<ParsedWhitelistEntry>();
        if (rules is null || rules.Count == 0)
        {
            return parsedEntries;
        }

        for (int index = 0; index < rules.Count; index++)
        {
            NetworkWhitelistRule rule = rules[index];
            if (string.IsNullOrWhiteSpace(rule.RemoteAddressPrefix))
            {
                continue;
            }

            List<Ipv4Cidr> targets = ParseIpv4CidrList(rule.RemoteAddressPrefix);
            if (targets.Count == 0)
            {
                continue;
            }

            List<PortRange> portRanges = ParsePortRanges(rule.RemotePorts);
            List<byte?> protocols = ParseProtocols(rule.Protocol, hasPortConstraint: portRanges.Count > 0);
            string label = string.IsNullOrWhiteSpace(rule.Id)
                ? string.Create(CultureInfo.InvariantCulture, $"rule-{index}")
                : rule.Id.Trim();

            parsedEntries.Add(new ParsedWhitelistEntry(label, targets, protocols, portRanges));
        }

        return parsedEntries;
    }

    internal static long CountExpandedFiltersForParsedEntries(List<ParsedWhitelistEntry> entries)
    {
        long total = 0;
        for (int i = 0; i < entries.Count; i++)
        {
            ParsedWhitelistEntry entry = entries[i];
            long entryCount = CountExpandedFiltersCore(entry.Targets.Count, entry.Protocols, entry.PortRanges.Count);
            if (entryCount > MaxExpandedWfpWhitelistFilters
                || total > MaxExpandedWfpWhitelistFilters - entryCount)
            {
                return MaxExpandedWfpWhitelistFilters + 1L;
            }

            total += entryCount;
        }

        return total;
    }

    private static string[] BuildPrivatePrefixStrings()
    {
        string[] prefixes = new string[PrivateAndLinkLocalCidrs.Length];
        for (int i = 0; i < PrivateAndLinkLocalCidrs.Length; i++)
        {
            prefixes[i] = FormatIpv4Cidr(PrivateAndLinkLocalCidrs[i]);
        }

        return prefixes;
    }

    private static string? TruncateIfOversized(string? value, int maxLength) =>
        value is { Length: > 0 } && value.Length > maxLength
            ? value[..maxLength]
            : value;

    private static long CountExpandedFiltersForValidRule(NetworkWhitelistRule rule)
    {
        List<Ipv4Cidr> targets = ParseIpv4CidrList(rule.RemoteAddressPrefix);
        List<PortRange> portRanges = ParsePortRanges(rule.RemotePorts);
        List<byte?> protocols = ParseProtocols(rule.Protocol, hasPortConstraint: portRanges.Count > 0);
        return CountExpandedFiltersCore(targets.Count, protocols, portRanges.Count);
    }

    private static long CountExpandedFiltersCore(int targetCount, IReadOnlyList<byte?> protocols, int portRangeCount)
    {
        if (targetCount <= 0)
        {
            return 0;
        }

        long perTarget = 0;
        for (int i = 0; i < protocols.Count; i++)
        {
            bool supportsPorts = protocols[i] is null or ProtocolTcp or ProtocolUdp;
            perTarget += supportsPorts && portRangeCount > 0 ? portRangeCount : 1L;
            if (perTarget > MaxExpandedWfpWhitelistFilters)
            {
                return MaxExpandedWfpWhitelistFilters + 1L;
            }
        }

        long effectivePerTarget = Math.Max(1L, perTarget);
        if (targetCount > MaxExpandedWfpWhitelistFilters
            || (long)targetCount * effectivePerTarget > MaxExpandedWfpWhitelistFilters)
        {
            return MaxExpandedWfpWhitelistFilters + 1L;
        }

        return (long)targetCount * effectivePerTarget;
    }

    private static List<Ipv4Cidr> ParseIpv4CidrList(string rawPrefixList)
    {
        if (string.IsNullOrWhiteSpace(rawPrefixList))
        {
            return [];
        }

        if (rawPrefixList.Length > MaxWhitelistAddressPrefixChars)
        {
            throw new ArgumentException(
                $"Whitelist remote address prefix exceeds maximum allowed length ({MaxWhitelistAddressPrefixChars} characters).",
                nameof(rawPrefixList));
        }

        string[] tokens = rawPrefixList.Split(
            ',',
            MaxWhitelistTokensPerField + 2,
            StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (tokens.Length > MaxWhitelistTokensPerField)
        {
            throw new ArgumentException(
                $"Whitelist remote address prefix exceeds maximum allowed count ({MaxWhitelistTokensPerField} entries).",
                nameof(rawPrefixList));
        }

        var targets = new List<Ipv4Cidr>(tokens.Length);
        var seen = new HashSet<Ipv4Cidr>();

        foreach (string token in tokens)
        {
            if (TryParseIpv4Cidr(token, out Ipv4Cidr cidr) && seen.Add(cidr))
            {
                targets.Add(cidr);
            }
        }

        return targets;
    }

    private static List<byte?> ParseProtocols(string? rawProtocol, bool hasPortConstraint)
    {
        if (string.IsNullOrWhiteSpace(rawProtocol))
        {
            return hasPortConstraint ? [ProtocolTcp, ProtocolUdp] : [null];
        }

        string normalized = rawProtocol.Trim().ToUpperInvariant();
        if (normalized is "ANY" or "ALL" or "*")
        {
            return hasPortConstraint ? [ProtocolTcp, ProtocolUdp] : [null];
        }

        if (normalized is "BOTH")
        {
            return [ProtocolTcp, ProtocolUdp];
        }

        var protocols = new List<byte?>();
        string[] tokens = normalized.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        foreach (string token in tokens)
        {
            byte? parsed = token switch
            {
                "TCP" => ProtocolTcp,
                "UDP" => ProtocolUdp,
                "ICMP" or "ICMPV4" => ProtocolIcmpV4,
                _ => null,
            };

            if (parsed.HasValue && !protocols.Contains(parsed))
            {
                protocols.Add(parsed);
            }
        }

        if (protocols.Count == 0)
        {
            return [];
        }

        return protocols;
    }

    private static List<PortRange> ParsePortRanges(string? rawPorts)
    {
        var ranges = new List<PortRange>();
        if (string.IsNullOrWhiteSpace(rawPorts))
        {
            return ranges;
        }

        if (rawPorts.Length > MaxWhitelistPortsChars)
        {
            throw new ArgumentException(
                $"Whitelist port specification exceeds maximum allowed length ({MaxWhitelistPortsChars} characters).",
                nameof(rawPorts));
        }

        string trimmed = rawPorts.Trim();
        if (trimmed is "*" or "ANY" or "any")
        {
            return ranges;
        }

        string[] tokens = trimmed.Split(
            ',',
            MaxWhitelistTokensPerField + 2,
            StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (tokens.Length == 0)
        {
            throw new ArgumentException($"Invalid empty port specification '{rawPorts}'.", nameof(rawPorts));
        }

        if (tokens.Length > MaxWhitelistTokensPerField)
        {
            throw new ArgumentException(
                $"Whitelist port specification exceeds maximum allowed count ({MaxWhitelistTokensPerField} entries).",
                nameof(rawPorts));
        }

        var seen = new HashSet<PortRange>();
        foreach (string token in tokens)
        {
            int dashIndex = token.IndexOf('-', StringComparison.Ordinal);
            if (dashIndex < 0)
            {
                if (!ushort.TryParse(token, NumberStyles.None, CultureInfo.InvariantCulture, out ushort port) || port == 0)
                {
                    throw new ArgumentException($"Invalid port '{token}' in whitelist specification.", nameof(rawPorts));
                }

                var singleRange = new PortRange(port, port);
                if (seen.Add(singleRange))
                {
                    ranges.Add(singleRange);
                }

                continue;
            }

            ReadOnlySpan<char> lowSpan = token.AsSpan(0, dashIndex).Trim();
            ReadOnlySpan<char> highSpan = token.AsSpan(dashIndex + 1).Trim();

            if (!ushort.TryParse(lowSpan, NumberStyles.None, CultureInfo.InvariantCulture, out ushort low)
                || !ushort.TryParse(highSpan, NumberStyles.None, CultureInfo.InvariantCulture, out ushort high)
                || low == 0
                || low > high)
            {
                throw new ArgumentException($"Invalid port range '{token}' in whitelist specification.", nameof(rawPorts));
            }

            var portRange = new PortRange(low, high);
            if (seen.Add(portRange))
            {
                ranges.Add(portRange);
            }
        }

        return ranges;
    }
}
