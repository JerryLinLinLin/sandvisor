using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Numerics;

namespace Sandvisor.Core.Networking;

public static class HostNetworkTopologyDiscovery
{
    private static readonly string[] s_virtualAdapterDescriptionTokens =
    [
        "Hyper-V Virtual",
        "Virtual Ethernet",
        "Virtual Switch",
        "Wi-Fi Direct Virtual",
        "Loopback",
        "VirtualBox",
        "VMware Virtual",
        "Bluetooth Device (Personal Area Network)",
        "WAN Miniport",
        "Kernel Debug",
        "TAP-Windows",
        "Wintun",
        "Tailscale",
        "ZeroTier",
    ];

    public static IReadOnlyList<string> EnumerateHostNetworkAdapters()
    {
        var candidates = new List<(string Name, bool IsUp)>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        Dictionary<Guid, WindowsNetworkInterfaceMetadata> ifTable = WindowsNetworkInterfaceTable.TryQueryByGuid();

        try
        {
            NetworkInterface[] interfaces = NetworkInterface.GetAllNetworkInterfaces();
            foreach (NetworkInterface networkInterface in interfaces)
            {
                if (string.IsNullOrWhiteSpace(networkInterface.Name))
                {
                    continue;
                }

                if (networkInterface.OperationalStatus == OperationalStatus.NotPresent)
                {
                    continue;
                }

                if (ifTable.Count > 0
                    && WindowsNetworkInterfaceTable.TryParseNetworkInterfaceGuid(networkInterface.Id, out Guid interfaceGuid)
                    && ifTable.TryGetValue(interfaceGuid, out WindowsNetworkInterfaceMetadata metadata)
                    && !metadata.IsPhysicalBridgeCandidate)
                {
                    continue;
                }

                if (networkInterface.NetworkInterfaceType is NetworkInterfaceType.Loopback
                    or NetworkInterfaceType.Tunnel
                    or NetworkInterfaceType.Ppp
                    or NetworkInterfaceType.Unknown)
                {
                    continue;
                }

                string name = networkInterface.Name.Trim();
                if (name.StartsWith("vEthernet", StringComparison.OrdinalIgnoreCase)
                    || name.StartsWith("Loopback", StringComparison.OrdinalIgnoreCase)
                    || name.StartsWith("Local Area Connection*", StringComparison.OrdinalIgnoreCase)
                    || name.Contains("-QoS Packet Scheduler", StringComparison.OrdinalIgnoreCase)
                    || name.Contains("-WFP ", StringComparison.OrdinalIgnoreCase)
                    || name.Contains("Filter Driver", StringComparison.OrdinalIgnoreCase)
                    || name.Contains("LightWeight Filter", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (IsVirtualAdapterDescription(networkInterface.Description))
                {
                    continue;
                }

                if (seen.Add(name))
                {
                    candidates.Add((name, networkInterface.OperationalStatus == OperationalStatus.Up));
                }
            }
        }
        catch (NetworkInformationException)
        {
            // Return any adapters collected before adapter enumeration changed state.
        }

        candidates.Sort(
            static (left, right) =>
            {
                int upOrder = right.IsUp.CompareTo(left.IsUp);
                return upOrder != 0
                    ? upOrder
                    : StringComparer.OrdinalIgnoreCase.Compare(left.Name, right.Name);
            });

        var result = new List<string>(candidates.Count);
        for (int i = 0; i < candidates.Count; i++)
        {
            result.Add(candidates[i].Name);
        }

        return result;
    }

    public static IReadOnlyList<string> DetectHostIpv4Addresses()
    {
        var addresses = new HashSet<string>(StringComparer.Ordinal);

        try
        {
            NetworkInterface[] interfaces = NetworkInterface.GetAllNetworkInterfaces();
            foreach (NetworkInterface networkInterface in interfaces)
            {
                if (networkInterface.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                IPInterfaceProperties ipProperties = networkInterface.GetIPProperties();
                foreach (UnicastIPAddressInformation unicast in ipProperties.UnicastAddresses)
                {
                    if (unicast.Address.AddressFamily != AddressFamily.InterNetwork
                        || IPAddress.IsLoopback(unicast.Address))
                    {
                        continue;
                    }

                    addresses.Add(unicast.Address.ToString());
                }
            }
        }
        catch (NetworkInformationException)
        {
            // Return any host IPv4 addresses collected before adapter enumeration changed state.
        }

        var sorted = new List<string>(addresses);
        sorted.Sort(StringComparer.Ordinal);
        return sorted;
    }

    public static IReadOnlyList<string> DetectHostOnLinkIpv4Subnets()
    {
        var subnets = new HashSet<string>(StringComparer.Ordinal);
        Dictionary<Guid, WindowsNetworkInterfaceMetadata> ifTable = WindowsNetworkInterfaceTable.TryQueryByGuid();

        try
        {
            NetworkInterface[] interfaces = NetworkInterface.GetAllNetworkInterfaces();
            foreach (NetworkInterface nic in interfaces)
            {
                if (nic.OperationalStatus != OperationalStatus.Up
                    || nic.NetworkInterfaceType is NetworkInterfaceType.Loopback
                        or NetworkInterfaceType.Tunnel
                        or NetworkInterfaceType.Ppp
                        or NetworkInterfaceType.Unknown)
                {
                    continue;
                }

                string name = nic.Name ?? string.Empty;
                string description = nic.Description ?? string.Empty;
                if (name.StartsWith("vEthernet", StringComparison.OrdinalIgnoreCase)
                    || IsVirtualAdapterDescription(description)
                    || HostVpnAdapterDiscovery.IsLikelyVpnAdapter(name, description, nic.NetworkInterfaceType))
                {
                    continue;
                }

                if (Guid.TryParse(nic.Id, out Guid nicGuid)
                    && ifTable.TryGetValue(nicGuid, out WindowsNetworkInterfaceMetadata metadata)
                    && !metadata.IsPhysicalBridgeCandidate)
                {
                    continue;
                }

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
                    if (unicast.Address.AddressFamily != AddressFamily.InterNetwork
                        || IPAddress.IsLoopback(unicast.Address)
                        || unicast.IPv4Mask is null)
                    {
                        continue;
                    }

                    if (!TryComputeNonPrivateOnLinkIpv4Prefix(unicast.Address, unicast.IPv4Mask, out string? prefix)
                        || string.IsNullOrEmpty(prefix))
                    {
                        continue;
                    }

                    subnets.Add(prefix);
                }
            }
        }
        catch (NetworkInformationException)
        {
            // Return any prefixes collected before adapter enumeration changed state.
        }

        var sorted = new List<string>(subnets);
        sorted.Sort(StringComparer.Ordinal);
        return sorted;
    }

    public static IReadOnlyList<string> DetectHostIpv6Addresses()
    {
        var addresses = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            NetworkInterface[] interfaces = NetworkInterface.GetAllNetworkInterfaces();
            foreach (NetworkInterface networkInterface in interfaces)
            {
                if (networkInterface.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                IPInterfaceProperties ipProperties = networkInterface.GetIPProperties();
                foreach (UnicastIPAddressInformation unicast in ipProperties.UnicastAddresses)
                {
                    IPAddress addr = unicast.Address;
                    if (addr.AddressFamily != AddressFamily.InterNetworkV6
                        || IPAddress.IsLoopback(addr)
                        || addr.IsIPv6LinkLocal
                        || addr.IsIPv6Multicast)
                    {
                        continue;
                    }

                    addresses.Add(addr.ToString());
                }
            }
        }
        catch (NetworkInformationException)
        {
            // Return any host IPv6 addresses collected before adapter enumeration changed state.
        }

        var sorted = new List<string>(addresses);
        sorted.Sort(StringComparer.OrdinalIgnoreCase);
        return sorted;
    }

    internal static bool TryComputeNonPrivateOnLinkIpv4Prefix(
        IPAddress address,
        IPAddress mask,
        out string? normalizedCidr)
    {
        normalizedCidr = null;
        if (address.AddressFamily != AddressFamily.InterNetwork || mask.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        Span<byte> addrBytes = stackalloc byte[4];
        Span<byte> maskBytes = stackalloc byte[4];
        if (!address.TryWriteBytes(addrBytes, out int addrLen) || addrLen != 4
            || !mask.TryWriteBytes(maskBytes, out int maskLen) || maskLen != 4)
        {
            return false;
        }

        uint addrVal = BinaryPrimitives.ReadUInt32BigEndian(addrBytes);
        uint maskVal = BinaryPrimitives.ReadUInt32BigEndian(maskBytes);
        if (!TryGetContiguousPrefixLength(maskVal, out int prefixLength) || prefixLength is < 16 or >= 32)
        {
            return false;
        }

        uint networkVal = addrVal & maskVal;

        if (NetworkProfilePolicyValidator.IsIpv4CidrInRfc2544BenchmarkRange(networkVal, prefixLength))
        {
            return false;
        }

        if (NetworkProfilePolicyValidator.IsIpv4CidrCoveredByPrivateOrLinkLocal(networkVal, prefixLength))
        {
            return false;
        }

        Span<byte> netBytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(netBytes, networkVal);
        normalizedCidr = string.Create(CultureInfo.InvariantCulture, $"{new IPAddress(netBytes)}/{prefixLength}");
        return true;
    }

    private static bool TryGetContiguousPrefixLength(uint mask, out int prefixLength)
    {
        prefixLength = 0;
        if (mask == 0)
        {
            return true;
        }

        uint inverted = ~mask;
        if ((inverted & (inverted + 1u)) != 0u)
        {
            return false;
        }

        prefixLength = BitOperations.PopCount(mask);
        return true;
    }

    private static bool IsVirtualAdapterDescription(string? description)
    {
        if (string.IsNullOrWhiteSpace(description))
        {
            return false;
        }

        for (int i = 0; i < s_virtualAdapterDescriptionTokens.Length; i++)
        {
            if (description.Contains(s_virtualAdapterDescriptionTokens[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
