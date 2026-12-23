using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Networking;

public sealed record ResolvedHostVpnAdapter(
    string Id,
    string Name,
    string Description,
    bool IsUp,
    bool IsLikelyVpn,
    int? Ipv4InterfaceIndex,
    int? Ipv6InterfaceIndex,
    IPAddress? Ipv4Address,
    IPAddress? Ipv6Address,
    IReadOnlyList<IPAddress> DnsServersV4,
    IReadOnlyList<IPAddress> DnsServersV6,
    bool HasIpv4DefaultRoute,
    bool HasIpv6DefaultRoute);

public readonly record struct Ipv4SubnetRule(uint NetworkHostOrder, uint MaskHostOrder)
{
    public bool Contains(uint addressHostOrder) => (addressHostOrder & MaskHostOrder) == NetworkHostOrder;

    public static Ipv4SubnetRule FromAddressAndMask(IPAddress address, IPAddress mask)
    {
        uint addr = ReadIpv4HostOrder(address);
        uint m = ReadIpv4HostOrder(mask);
        return new Ipv4SubnetRule(addr & m, m);
    }

    public static Ipv4SubnetRule FromHostAddress(IPAddress address) =>
        new(ReadIpv4HostOrder(address), 0xFFFF_FFFFu);

    public static Ipv4SubnetRule FromPrefix(uint networkHostOrder, int prefixLength)
    {
        uint mask = prefixLength <= 0
            ? 0u
            : prefixLength >= 32
                ? 0xFFFF_FFFFu
                : unchecked(0xFFFF_FFFFu << (32 - prefixLength));
        return new Ipv4SubnetRule(networkHostOrder & mask, mask);
    }

    internal static uint ReadIpv4HostOrder(IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[4];
        if (!address.TryWriteBytes(bytes, out int written) || written != 4)
        {
            throw new ArgumentException("Address must be IPv4.", nameof(address));
        }

        return BinaryPrimitives.ReadUInt32BigEndian(bytes);
    }
}

public readonly record struct Ipv6PrefixRule(ulong HighBits, ulong LowBits, int PrefixLength)
{
    public bool Contains(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return false;
        }

        (ulong addrHigh, ulong addrLow) = ReadIpv6HostOrder(address);
        if (PrefixLength <= 0)
        {
            return true;
        }

        if (PrefixLength <= 64)
        {
            ulong highMask = PrefixLength == 64
                ? ulong.MaxValue
                : unchecked(ulong.MaxValue << (64 - PrefixLength));
            return (addrHigh & highMask) == HighBits;
        }

        int lowPrefix = Math.Min(64, PrefixLength - 64);
        ulong lowMask = lowPrefix == 64
            ? ulong.MaxValue
            : unchecked(ulong.MaxValue << (64 - lowPrefix));
        return addrHigh == HighBits && (addrLow & lowMask) == LowBits;
    }

    public static Ipv6PrefixRule FromAddressAndPrefixLength(IPAddress address, int prefixLength)
    {
        int clamped = Math.Clamp(prefixLength, 0, 128);
        (ulong addrHigh, ulong addrLow) = ReadIpv6HostOrder(address);

        if (clamped == 0)
        {
            return new Ipv6PrefixRule(0UL, 0UL, 0);
        }

        if (clamped <= 64)
        {
            ulong highMask = clamped == 64
                ? ulong.MaxValue
                : unchecked(ulong.MaxValue << (64 - clamped));
            return new Ipv6PrefixRule(addrHigh & highMask, 0UL, clamped);
        }

        int lowPrefix = clamped - 64;
        ulong lowMask = lowPrefix == 64
            ? ulong.MaxValue
            : unchecked(ulong.MaxValue << (64 - lowPrefix));
        return new Ipv6PrefixRule(addrHigh, addrLow & lowMask, clamped);
    }

    internal static (ulong High, ulong Low) ReadIpv6HostOrder(IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[16];
        if (!address.TryWriteBytes(bytes, out int written) || written != 16)
        {
            throw new ArgumentException("Address must be IPv6.", nameof(address));
        }

        return (
            BinaryPrimitives.ReadUInt64BigEndian(bytes[..8]),
            BinaryPrimitives.ReadUInt64BigEndian(bytes[8..16]));
    }
}

public sealed class VpnEgressAccessPolicy
{
    private readonly IReadOnlyList<Ipv4SubnetRule> _blockedIpv4Rules;
    private readonly HashSet<IPAddress> _blockedIpv6Addresses;
    private readonly IReadOnlyList<Ipv6PrefixRule> _blockedIpv6Prefixes;
    private readonly HashSet<IPAddress> _allowedDnsAddresses;

    public VpnEgressAccessPolicy(
        IReadOnlyList<Ipv4SubnetRule> blockedIpv4Rules,
        IReadOnlyCollection<IPAddress> blockedIpv6Addresses,
        IReadOnlyCollection<IPAddress>? allowedDnsAddresses = null,
        IReadOnlyList<Ipv6PrefixRule>? blockedIpv6Prefixes = null)
    {
        _blockedIpv4Rules = blockedIpv4Rules;
        _blockedIpv6Addresses = new HashSet<IPAddress>(blockedIpv6Addresses);
        _blockedIpv6Prefixes = blockedIpv6Prefixes ?? [];
        _allowedDnsAddresses = allowedDnsAddresses is not null
            ? new HashSet<IPAddress>(allowedDnsAddresses)
            : [];
    }

    public bool IsAllowedDnsAddress(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        return _allowedDnsAddresses.Contains(address);
    }

    public bool IsBlocked(IPAddress address, bool isDnsQuery = false)
    {
        ArgumentNullException.ThrowIfNull(address);

        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (isDnsQuery && _allowedDnsAddresses.Contains(address))
        {
            return false;
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            uint addr = Ipv4SubnetRule.ReadIpv4HostOrder(address);

            // Always block unspecified (0.0.0.0/8), loopback (127.0.0.0/8), link-local (169.254.0.0/16),
            // multicast (224.0.0.0/4), and reserved/broadcast (240.0.0.0/4).
            uint firstOctet = addr >> 24;
            if (firstOctet == 0 || firstOctet == 127 || firstOctet >= 224)
            {
                return true;
            }

            if ((addr & 0xFFFF_0000u) == 0xA9FE_0000u)
            {
                return true;
            }

            for (int i = 0; i < _blockedIpv4Rules.Count; i++)
            {
                if (_blockedIpv4Rules[i].Contains(addr))
                {
                    return true;
                }
            }

            return false;
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (IPAddress.IsLoopback(address)
                || address.Equals(IPAddress.IPv6Any)
                || address.Equals(IPAddress.IPv6None)
                || address.IsIPv6LinkLocal
                || address.IsIPv6Multicast
                || address.IsIPv6SiteLocal
                || IsIpv6UniqueLocalOrNat64(address))
            {
                return true;
            }

            if (_blockedIpv6Addresses.Contains(address))
            {
                return true;
            }

            for (int i = 0; i < _blockedIpv6Prefixes.Count; i++)
            {
                if (_blockedIpv6Prefixes[i].Contains(address))
                {
                    return true;
                }
            }

            return false;
        }

        return true;
    }

    private static bool IsIpv6UniqueLocalOrNat64(IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[16];
        if (!address.TryWriteBytes(bytes, out int written) || written != 16)
        {
            return true;
        }

        // ULA: fc00::/7
        if ((bytes[0] & 0xFE) == 0xFC)
        {
            return true;
        }

        // NAT64 well-known prefix (64:ff9b::/96) and local-use prefix (64:ff9b:1::/48)
        if (bytes[0] == 0x00 && bytes[1] == 0x64 && bytes[2] == 0xFF && bytes[3] == 0x9B)
        {
            if (bytes[4] == 0x00 && bytes[5] == 0x01)
            {
                return true;
            }

            bool allZeroMiddle = true;
            for (int i = 4; i < 12; i++)
            {
                if (bytes[i] != 0)
                {
                    allZeroMiddle = false;
                    break;
                }
            }

            if (allZeroMiddle)
            {
                return true;
            }
        }

        return false;
    }
}

public static partial class HostVpnAdapterDiscovery
{
    private const ushort AfInet = 2;
    private const ushort AfInet6 = 23;
    private const uint ErrorSuccess = 0;

    private static readonly string[] s_excludedNamePrefixes =
    [
        "vEthernet",
        "Loopback",
        "Local Area Connection*",
    ];

    private static readonly string[] s_excludedDescriptionTokens =
    [
        "Hyper-V Virtual",
        "Virtual Switch",
        "Wi-Fi Direct Virtual",
        "Loopback",
        "Kernel Debug",
        "Teredo",
        "ISATAP",
        "6to4",
        "Microsoft IP-HTTPS",
        "Bluetooth Device (Personal Area Network)",
        "QoS Packet Scheduler",
        "WFP ",
        "Filter Driver",
        "LightWeight Filter",
        "WAN Miniport (Network Monitor)",
    ];

    private static readonly string[] s_vpnAdapterTokens =
    [
        "Wintun",
        "WireGuard",
        "Tailscale",
        "TAP-Windows",
        "OpenVPN",
        "ovpn-dco",
        "Clash",
        "Mihomo",
        "Sing-box",
        "singbox",
        "Meta",
        "CloudflareWARP",
        "WARP",
        "Mullvad",
        "ProtonVPN",
        "Proton VPN",
        "NordLynx",
        "ZeroTier",
        "AnyConnect",
        "Cisco",
        "GlobalProtect",
        "PANGP",
        "Fortinet",
        "FortiSSL",
        "Pulse Secure",
        "Juniper",
        "Outline",
        "Nebula",
        "SoftEther",
        "Radmin VPN",
        "Hamachi",
        "WAN Miniport (IKEv2)",
        "WAN Miniport (L2TP)",
        "WAN Miniport (PPTP)",
        "WAN Miniport (SSTP)",
        "VPN",
        "Tunnel",
    ];

    public static IReadOnlyList<HostVpnAdapterInfo> EnumerateHostVpnAdapters()
    {
        DefaultRouteSet routes = QueryDefaultRoutes();
        Dictionary<Guid, WindowsNetworkInterfaceMetadata> ifTable = WindowsNetworkInterfaceTable.TryQueryByGuid();
        var results = new List<HostVpnAdapterInfo>();
        var seenIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            NetworkInterface[] interfaces = NetworkInterface.GetAllNetworkInterfaces();
            for (int i = 0; i < interfaces.Length; i++)
            {
                NetworkInterface nic = interfaces[i];
                if (!TryInspectAdapter(nic, routes, ifTable, out ResolvedHostVpnAdapter? resolved))
                {
                    continue;
                }

                if (!seenIds.Add(resolved.Id))
                {
                    continue;
                }

                // Include disconnected VPN adapters so users can pre-configure or see offline VPN profiles,
                // but omit disconnected non-VPN adapters to keep the dropdown focused.
                if (!resolved.IsUp && !resolved.IsLikelyVpn)
                {
                    continue;
                }

                results.Add(new HostVpnAdapterInfo(
                    Id: resolved.Id,
                    Name: resolved.Name,
                    Description: resolved.Description,
                    IsUp: resolved.IsUp,
                    IsLikelyVpn: resolved.IsLikelyVpn,
                    HasDefaultRoute: resolved.HasIpv4DefaultRoute || resolved.HasIpv6DefaultRoute,
                    Ipv4Address: resolved.Ipv4Address?.ToString(),
                    Ipv6Address: resolved.Ipv6Address?.ToString()));
            }
        }
        catch (NetworkInformationException)
        {
            // Return adapters collected prior to transient network table change.
        }

        results.Sort(static (left, right) =>
        {
            int vpnOrder = right.IsLikelyVpn.CompareTo(left.IsLikelyVpn);
            if (vpnOrder != 0)
            {
                return vpnOrder;
            }

            int upOrder = right.IsUp.CompareTo(left.IsUp);
            if (upOrder != 0)
            {
                return upOrder;
            }

            int defaultRouteOrder = right.HasDefaultRoute.CompareTo(left.HasDefaultRoute);
            if (defaultRouteOrder != 0)
            {
                return defaultRouteOrder;
            }

            return StringComparer.OrdinalIgnoreCase.Compare(left.Name, right.Name);
        });

        return results;
    }

    public static ResolvedHostVpnAdapter? ResolveAdapterBinding(string? adapterId, string? adapterName)
    {
        if (string.IsNullOrWhiteSpace(adapterId) && string.IsNullOrWhiteSpace(adapterName))
        {
            return null;
        }

        string trimmedId = adapterId?.Trim() ?? string.Empty;
        string trimmedName = adapterName?.Trim() ?? string.Empty;
        DefaultRouteSet routes = QueryDefaultRoutes();
        Dictionary<Guid, WindowsNetworkInterfaceMetadata> ifTable = WindowsNetworkInterfaceTable.TryQueryByGuid();

        ResolvedHostVpnAdapter? nameMatch = null;
        try
        {
            NetworkInterface[] interfaces = NetworkInterface.GetAllNetworkInterfaces();
            for (int i = 0; i < interfaces.Length; i++)
            {
                NetworkInterface nic = interfaces[i];
                if (!TryInspectAdapter(nic, routes, ifTable, out ResolvedHostVpnAdapter? resolved))
                {
                    continue;
                }

                if (!string.IsNullOrEmpty(trimmedId)
                    && string.Equals(resolved.Id, trimmedId, StringComparison.OrdinalIgnoreCase))
                {
                    return resolved;
                }

                if (!string.IsNullOrEmpty(trimmedName)
                    && string.Equals(resolved.Name, trimmedName, StringComparison.OrdinalIgnoreCase))
                {
                    // Prefer an active interface if multiple share the friendly name.
                    if (nameMatch is null || (!nameMatch.IsUp && resolved.IsUp))
                    {
                        nameMatch = resolved;
                    }
                }
            }
        }
        catch (NetworkInformationException)
        {
            return nameMatch;
        }

        return nameMatch;
    }

    public static VpnEgressAccessPolicy BuildHostAndNonVpnBlockedPolicy(
        ResolvedHostVpnAdapter? targetVpnAdapter)
    {
        var blockedIpv4 = new List<Ipv4SubnetRule>();
        var blockedIpv6 = new HashSet<IPAddress>();
        var blockedIpv6Prefixes = new List<Ipv6PrefixRule>();
        var allowedDns = new HashSet<IPAddress>();
        var hostUnicastAddresses = new HashSet<IPAddress>();

        // Always block peer Sandvisor/Hyper-V ICS subnet space.
        blockedIpv4.Add(Ipv4SubnetRule.FromPrefix(0xAC10_0000u, 12)); // 172.16.0.0/12 (covers 172.28.0.0/20 & Hyper-V ICS)

        try
        {
            NetworkInterface[] interfaces = NetworkInterface.GetAllNetworkInterfaces();
            for (int i = 0; i < interfaces.Length; i++)
            {
                NetworkInterface nic = interfaces[i];
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                bool isTargetVpn = targetVpnAdapter is not null
                    && string.Equals(nic.Id, targetVpnAdapter.Id, StringComparison.OrdinalIgnoreCase);

                IPInterfaceProperties ipProps;
                try
                {
                    ipProps = nic.GetIPProperties();
                }
                catch (NetworkInformationException)
                {
                    continue;
                }

                foreach (UnicastIPAddressInformation unicast in ipProps.UnicastAddresses)
                {
                    IPAddress addr = unicast.Address;
                    if (IPAddress.IsLoopback(addr))
                    {
                        continue;
                    }

                    hostUnicastAddresses.Add(addr);

                    if (addr.AddressFamily == AddressFamily.InterNetwork)
                    {
                        // Always block every host IPv4 address (including the VPN adapter's own local IP).
                        blockedIpv4.Add(Ipv4SubnetRule.FromHostAddress(addr));

                        // For non-VPN adapters (physical LAN, secondary adapters, Hyper-V vEthernet),
                        // block the entire local subnet so sandboxes cannot pivot onto the host LAN.
                        if (!isTargetVpn && unicast.IPv4Mask is not null)
                        {
                            uint maskVal = Ipv4SubnetRule.ReadIpv4HostOrder(unicast.IPv4Mask);
                            // Guard against degenerate 0.0.0.0 mask that would block the whole internet.
                            if (maskVal != 0u && maskVal != 0xFFFF_FFFFu)
                            {
                                blockedIpv4.Add(Ipv4SubnetRule.FromAddressAndMask(addr, unicast.IPv4Mask));
                            }
                        }
                    }
                    else if (addr.AddressFamily == AddressFamily.InterNetworkV6 && !addr.IsIPv6LinkLocal)
                    {
                        blockedIpv6.Add(addr);
                        if (!isTargetVpn)
                        {
                            int prefixLen = unicast.PrefixLength is >= 48 and <= 128
                                ? unicast.PrefixLength
                                : 64;
                            blockedIpv6Prefixes.Add(Ipv6PrefixRule.FromAddressAndPrefixLength(addr, prefixLen));
                        }
                    }
                }
            }
        }
        catch (NetworkInformationException)
        {
            // Keep collected rules.
        }

        if (targetVpnAdapter is not null)
        {
            for (int i = 0; i < targetVpnAdapter.DnsServersV4.Count; i++)
            {
                IPAddress dns = targetVpnAdapter.DnsServersV4[i];
                if (IsSafeVpnDnsAddress(dns, hostUnicastAddresses))
                {
                    allowedDns.Add(dns);
                }
            }

            for (int i = 0; i < targetVpnAdapter.DnsServersV6.Count; i++)
            {
                IPAddress dns = targetVpnAdapter.DnsServersV6[i];
                if (IsSafeVpnDnsAddress(dns, hostUnicastAddresses))
                {
                    allowedDns.Add(dns);
                }
            }
        }

        return new VpnEgressAccessPolicy(blockedIpv4, blockedIpv6, allowedDns, blockedIpv6Prefixes);
    }

    private static bool IsSafeVpnDnsAddress(IPAddress dns, HashSet<IPAddress> hostUnicastAddresses)
    {
        if (dns.IsIPv4MappedToIPv6)
        {
            dns = dns.MapToIPv4();
        }

        if (IPAddress.IsLoopback(dns) || hostUnicastAddresses.Contains(dns))
        {
            return false;
        }

        if (dns.AddressFamily == AddressFamily.InterNetwork)
        {
            uint addr = Ipv4SubnetRule.ReadIpv4HostOrder(dns);
            uint firstOctet = addr >> 24;
            if (firstOctet == 0 || firstOctet == 127 || firstOctet >= 224)
            {
                return false;
            }

            if ((addr & 0xFFFF_0000u) == 0xA9FE_0000u)
            {
                return false;
            }

            return true;
        }

        if (dns.AddressFamily == AddressFamily.InterNetworkV6)
        {
            return !dns.Equals(IPAddress.IPv6Any)
                && !dns.Equals(IPAddress.IPv6None)
                && !dns.IsIPv6LinkLocal
                && !dns.IsIPv6Multicast
                && !dns.IsIPv6SiteLocal;
        }

        return false;
    }

    internal static bool IsLikelyVpnAdapter(
        string name,
        string description,
        NetworkInterfaceType interfaceType)
    {
        if (interfaceType is NetworkInterfaceType.Tunnel or NetworkInterfaceType.Ppp)
        {
            return true;
        }

        for (int i = 0; i < s_vpnAdapterTokens.Length; i++)
        {
            string token = s_vpnAdapterTokens[i];
            if (name.Contains(token, StringComparison.OrdinalIgnoreCase)
                || description.Contains(token, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryInspectAdapter(
        NetworkInterface nic,
        DefaultRouteSet routes,
        Dictionary<Guid, WindowsNetworkInterfaceMetadata> ifTable,
        out ResolvedHostVpnAdapter resolved)
    {
        resolved = null!;

        if (string.IsNullOrWhiteSpace(nic.Name)
            || string.IsNullOrWhiteSpace(nic.Id)
            || nic.OperationalStatus == OperationalStatus.NotPresent
            || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
        {
            return false;
        }

        if (ifTable.Count > 0
            && WindowsNetworkInterfaceTable.TryParseNetworkInterfaceGuid(nic.Id, out Guid interfaceGuid)
            && ifTable.TryGetValue(interfaceGuid, out WindowsNetworkInterfaceMetadata metadata)
            && metadata.IsExcludedForVpnDiscovery)
        {
            return false;
        }

        string name = nic.Name.Trim();
        string description = nic.Description?.Trim() ?? string.Empty;

        for (int i = 0; i < s_excludedNamePrefixes.Length; i++)
        {
            if (name.StartsWith(s_excludedNamePrefixes[i], StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        for (int i = 0; i < s_excludedDescriptionTokens.Length; i++)
        {
            if (description.Contains(s_excludedDescriptionTokens[i], StringComparison.OrdinalIgnoreCase)
                || name.Contains(s_excludedDescriptionTokens[i], StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        IPInterfaceProperties ipProps;
        try
        {
            ipProps = nic.GetIPProperties();
        }
        catch (NetworkInformationException)
        {
            return false;
        }

        int? ipv4Index = null;
        int? ipv6Index = null;
        try
        {
            IPv4InterfaceProperties? v4Props = ipProps.GetIPv4Properties();
            if (v4Props is not null && v4Props.Index > 0)
            {
                ipv4Index = v4Props.Index;
            }
        }
        catch (NetworkInformationException)
        {
            // IPv4 not enabled on this adapter.
        }

        try
        {
            IPv6InterfaceProperties? v6Props = ipProps.GetIPv6Properties();
            if (v6Props is not null && v6Props.Index > 0)
            {
                ipv6Index = v6Props.Index;
            }
        }
        catch (NetworkInformationException)
        {
            // IPv6 not enabled on this adapter.
        }

        IPAddress? ipv4Address = null;
        IPAddress? ipv6Address = null;
        foreach (UnicastIPAddressInformation unicast in ipProps.UnicastAddresses)
        {
            IPAddress addr = unicast.Address;
            if (IPAddress.IsLoopback(addr))
            {
                continue;
            }

            if (addr.AddressFamily == AddressFamily.InterNetwork && ipv4Address is null)
            {
                uint hostOrder = Ipv4SubnetRule.ReadIpv4HostOrder(addr);
                if ((hostOrder & 0xFFFF_0000u) != 0xA9FE_0000u)
                {
                    ipv4Address = addr;
                }
            }
            else if (addr.AddressFamily == AddressFamily.InterNetworkV6
                && ipv6Address is null
                && !addr.IsIPv6LinkLocal
                && !addr.IsIPv6Multicast)
            {
                ipv6Address = addr;
            }
        }

        var dnsV4 = new List<IPAddress>();
        var dnsV6 = new List<IPAddress>();
        foreach (IPAddress dns in ipProps.DnsAddresses)
        {
            if (dns.AddressFamily == AddressFamily.InterNetwork)
            {
                dnsV4.Add(dns);
            }
            else if (dns.AddressFamily == AddressFamily.InterNetworkV6 && !dns.IsIPv6SiteLocal)
            {
                dnsV6.Add(dns);
            }
        }

        bool isLikelyVpn = IsLikelyVpnAdapter(name, description, nic.NetworkInterfaceType);
        bool isUp = nic.OperationalStatus == OperationalStatus.Up;
        bool hasV4Default = ipv4Index.HasValue && routes.Ipv4DefaultInterfaces.Contains(ipv4Index.Value);
        bool hasV6Default = ipv6Index.HasValue && routes.Ipv6DefaultInterfaces.Contains(ipv6Index.Value);

        resolved = new ResolvedHostVpnAdapter(
            Id: nic.Id.Trim(),
            Name: name,
            Description: description,
            IsUp: isUp,
            IsLikelyVpn: isLikelyVpn,
            Ipv4InterfaceIndex: ipv4Index,
            Ipv6InterfaceIndex: ipv6Index,
            Ipv4Address: ipv4Address,
            Ipv6Address: ipv6Address,
            DnsServersV4: dnsV4,
            DnsServersV6: dnsV6,
            HasIpv4DefaultRoute: hasV4Default,
            HasIpv6DefaultRoute: hasV6Default);

        return true;
    }

    private sealed class DefaultRouteSet
    {
        public HashSet<int> Ipv4DefaultInterfaces { get; } = [];

        public HashSet<int> Ipv6DefaultInterfaces { get; } = [];
    }

    private static unsafe DefaultRouteSet QueryDefaultRoutes()
    {
        var set = new DefaultRouteSet();
        if (!OperatingSystem.IsWindows())
        {
            return set;
        }

        // Track split-default /1 routes (0.0.0.0/1 + 128.0.0.0/1 used by OpenVPN/WireGuard).
        var v4LowHalf = new HashSet<int>();
        var v4HighHalf = new HashSet<int>();
        var v6LowHalf = new HashSet<int>();
        var v6HighHalf = new HashSet<int>();

        if (NativeMethods.GetIpForwardTable2(AfInet, out nint tableV4Ptr) == ErrorSuccess && tableV4Ptr != nint.Zero)
        {
            try
            {
                ParseForwardTable2(tableV4Ptr, AfInet, set.Ipv4DefaultInterfaces, v4LowHalf, v4HighHalf);
            }
            finally
            {
                NativeMethods.FreeMibTable(tableV4Ptr);
            }
        }

        if (NativeMethods.GetIpForwardTable2(AfInet6, out nint tableV6Ptr) == ErrorSuccess && tableV6Ptr != nint.Zero)
        {
            try
            {
                ParseForwardTable2(tableV6Ptr, AfInet6, set.Ipv6DefaultInterfaces, v6LowHalf, v6HighHalf);
            }
            finally
            {
                NativeMethods.FreeMibTable(tableV6Ptr);
            }
        }

        foreach (int idx in v4LowHalf)
        {
            if (v4HighHalf.Contains(idx))
            {
                set.Ipv4DefaultInterfaces.Add(idx);
            }
        }

        foreach (int idx in v6LowHalf)
        {
            if (v6HighHalf.Contains(idx))
            {
                set.Ipv6DefaultInterfaces.Add(idx);
            }
        }

        return set;
    }

    private static unsafe void ParseForwardTable2(
        nint tablePtr,
        ushort expectedFamily,
        HashSet<int> defaultInterfaces,
        HashSet<int> lowHalfInterfaces,
        HashSet<int> highHalfInterfaces)
    {
        // MIB_IPFORWARD_TABLE2: ULONG NumEntries at offset 0, followed by 8-byte aligned MIB_IPFORWARD_ROW2[NumEntries].
        uint numEntries = *(uint*)tablePtr;
        if (numEntries == 0 || numEntries > 65536)
        {
            return;
        }

        byte* rowsBase = (byte*)tablePtr + 8;
        int rowStride = sizeof(MibIpForwardRow2);

        for (uint i = 0; i < numEntries; i++)
        {
            MibIpForwardRow2* row = (MibIpForwardRow2*)(rowsBase + (nuint)i * (nuint)rowStride);
            if (row->DestFamily != expectedFamily || row->InterfaceIndex == 0)
            {
                continue;
            }

            int ifIndex = unchecked((int)row->InterfaceIndex);
            byte prefixLen = row->DestPrefixLength;
            if (prefixLen == 0)
            {
                defaultInterfaces.Add(ifIndex);
            }
            else if (prefixLen == 1)
            {
                // For AF_INET, sin_addr first byte is at DestAddrByte0 (offset 4 of SOCKADDR_IN).
                // For AF_INET6, sin6_addr first byte is at DestAddrV6Byte0 (offset 8 of SOCKADDR_IN6).
                byte firstByte = expectedFamily == AfInet ? row->DestIpv4Byte0 : row->DestIpv6Byte0;
                if ((firstByte & 0x80) == 0)
                {
                    lowHalfInterfaces.Add(ifIndex);
                }
                else
                {
                    highHalfInterfaces.Add(ifIndex);
                }
            }
        }
    }

    // Verified against Windows SDK 10.0.26100.0 shared/netioapi.h (_MIB_IPFORWARD_ROW2 = 104 bytes on x64).
    [StructLayout(LayoutKind.Explicit, Size = 104)]
    private struct MibIpForwardRow2
    {
        [FieldOffset(0)] public ulong InterfaceLuid;
        [FieldOffset(8)] public uint InterfaceIndex;
        // IP_ADDRESS_PREFIX DestinationPrefix starts at offset 12 (SOCKADDR_INET 28 bytes + PrefixLength 1 byte).
        [FieldOffset(12)] public ushort DestFamily;
        [FieldOffset(16)] public byte DestIpv4Byte0; // sin_addr[0] inside SOCKADDR_IN
        [FieldOffset(20)] public byte DestIpv6Byte0; // sin6_addr[0] inside SOCKADDR_IN6
        [FieldOffset(40)] public byte DestPrefixLength;
    }

    internal static unsafe int VerifyMibIpForwardRow2Size() => sizeof(MibIpForwardRow2);

    private static partial class NativeMethods
    {
        [LibraryImport("iphlpapi.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial uint GetIpForwardTable2(ushort family, out nint table);

        [LibraryImport("iphlpapi.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial void FreeMibTable(nint memory);
    }
}
