using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Networking;

public sealed class WfpOperationException : Exception
{
    public WfpOperationException()
        : base("A Windows Filtering Platform operation failed.")
    {
        OperationName = string.Empty;
    }

    public WfpOperationException(string message)
        : base(message)
    {
        OperationName = string.Empty;
    }

    public WfpOperationException(string message, Exception innerException)
        : base(message, innerException)
    {
        OperationName = string.Empty;
    }

    public WfpOperationException(string operationName, uint errorCode)
        : base(FormatMessage(operationName, errorCode))
    {
        OperationName = operationName;
        ErrorCode = errorCode;
        HResult = unchecked((int)errorCode);
    }

    public string OperationName { get; }

    public uint ErrorCode { get; }

    private static string FormatMessage(string operationName, uint errorCode)
    {
        string knownName = errorCode switch
        {
            0x00000005 => "ERROR_ACCESS_DENIED",
            0x80320003 => "FWP_E_FILTER_NOT_FOUND",
            0x80320007 => "FWP_E_SUBLAYER_NOT_FOUND",
            0x80320009 => "FWP_E_ALREADY_EXISTS",
            0x8032000A => "FWP_E_IN_USE",
            0x8032000B => "FWP_E_DYNAMIC_SESSION_IN_PROGRESS",
            0x8032000C => "FWP_E_WRONG_SESSION",
            0x8032001D => "FWP_E_INVALID_ENUMERATOR",
            0x8032001E => "FWP_E_INVALID_FLAGS",
            0x8032001F => "FWP_E_INVALID_NET_MASK",
            0x80320020 => "FWP_E_INVALID_RANGE",
            0x80320023 => "FWP_E_NULL_DISPLAY_NAME",
            0x80320024 => "FWP_E_INVALID_ACTION_TYPE",
            0x80320025 => "FWP_E_INVALID_WEIGHT",
            0x80320026 => "FWP_E_MATCH_TYPE_MISMATCH",
            0x80320027 => "FWP_E_INCOMPATIBLE_LAYER",
            _ => string.Empty,
        };

        return string.IsNullOrEmpty(knownName)
            ? string.Create(CultureInfo.InvariantCulture, $"WFP operation '{operationName}' failed with error 0x{errorCode:X8}.")
            : string.Create(CultureInfo.InvariantCulture, $"WFP operation '{operationName}' failed with {knownName} (0x{errorCode:X8}).");
    }
}

public sealed partial class WfpIsolationManager : IDisposable
{
    public static readonly Guid DefaultSubLayerKey = new("6c4a8d2f-3b7e-4e91-9a5c-1d8f4b2e6a73");

    public const byte WeightAllowEssentialServices = 15;
    public const byte WeightAllowWhitelist = 12;
    public const byte WeightBlockIsolation = 10;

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

    private const uint ErrorSuccess = 0;
    private const uint RpcCAuthnDefault = 0xFFFF_FFFF;
    private const uint FwpmSessionFlagNone = 0x0000_0000;
    private const uint FwpmFilterFlagNone = 0x0000_0000;
    private const uint FwpErrorFilterNotFound = 0x8032_0003;
    private const uint FwpErrorSubLayerNotFound = 0x8032_0007;
    private const uint FwpErrorAlreadyExists = 0x8032_0009;
    private const uint FwpErrorInUse = 0x8032_000A;
    private const uint FilterEnumBatchSize = 256;

    private const ushort SubLayerMaxWeight = 0xFFFF;
    private const ushort DnsPort = 53;
    private const ushort DhcpServerPort = 67;
    private const byte ProtocolIcmpV4 = 1;
    private const byte ProtocolTcp = 6;
    private const byte ProtocolUdp = 17;
    private const byte NdisSwitchNicTypeSynthetic = 1;
    private const ushort EtherTypeIpv6 = 0x86DD;

    private const uint FwpDataTypeUint8 = 1;
    private const uint FwpDataTypeUint16 = 2;
    private const uint FwpDataTypeUint32 = 3;
    private const uint FwpDataTypeByteBlob = 12;
    private const uint FwpDataTypeV4AddrMask = 0x100;
    private const uint FwpDataTypeRange = 0x102;

    private const uint FwpmEngineOptionCollectNetEvents = 0;
    private const uint FwpmNetEventTypeClassifyDrop = 3;
    private const uint FwpIpVersionV4 = 0;
    private const uint FwpIpVersionV6 = 1;
    private const uint FwpmNetEventFlagIpProtocolSet = 0x0000_0001;
    private const uint FwpmNetEventFlagLocalAddrSet = 0x0000_0002;
    private const uint FwpmNetEventFlagRemoteAddrSet = 0x0000_0004;
    private const uint FwpmNetEventFlagLocalPortSet = 0x0000_0008;
    private const uint FwpmNetEventFlagRemotePortSet = 0x0000_0010;
    private const uint FwpmNetEventFlagIpVersionSet = 0x0000_0100;

    private const uint FwpMatchEqual = 0;
    private const uint FwpMatchRange = 5;

    private const uint FwpActionBlock = 0x0000_1001;
    private const uint FwpActionPermit = 0x0000_1002;

    private const string SessionDisplayName = "Sandvisor Network Isolation Session";
    private const string SessionDisplayDescription = "Static WFP session managing per-sandbox kernel network isolation filters that survive service crashes and clear automatically on reboot.";
    private const string SubLayerDisplayName = "Sandvisor Sandbox Isolation";
    private const string SubLayerDisplayDescription = "Kernel-mode network isolation sublayer for Sandvisor sandboxes.";

    // Verified against Windows SDK 10.0.28000.0 um/fwpmu.h and shared/ntddndis.h.
    private static readonly Guid s_layerInboundIpPacketV4 = new("c86fd1bf-21cd-497e-a0bb-17425c885c58");
    private static readonly Guid s_layerAleAuthRecvAcceptV4 = new("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
    private static readonly Guid s_layerInboundTransportV4 = new("5926dfc8-e3cf-4426-a283-dc393f5d0f9d");
    private static readonly Guid s_layerIpForwardV4 = new("a82acc24-4ee1-4ee1-b465-fd1d25cb10a4");
    private static readonly Guid s_layerIngressVSwitchEthernet = new("7d98577a-9a87-41ec-9718-7cf589c9f32d");
    private static readonly Guid s_layerIngressVSwitchTransportV4 = new("b2696ff6-774f-4554-9f7d-3da3945f8e85");
    private static readonly Guid s_layerIngressVSwitchTransportV6 = new("5ee314fc-7d8a-47f4-b7e3-291a36da4e12");
    private static readonly Guid[] s_hostInboundLayers = [s_layerAleAuthRecvAcceptV4, s_layerInboundTransportV4];

    private static readonly Guid s_conditionIpLocalAddress = new("d9ee00de-c1ef-4617-bfe3-ffd8f5a08957");
    private static readonly Guid s_conditionIpRemoteAddress = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    private static readonly Guid s_conditionIpSourceAddress = new("ae96897e-2e94-4bc9-b313-b27ee80e574d");
    private static readonly Guid s_conditionIpDestinationAddress = new("2d79133b-b390-45c6-8699-acaceaafed33");
    private static readonly Guid s_conditionIpProtocol = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    private static readonly Guid s_conditionIpLocalPort = new("0c1ba1af-5765-453f-af22-a8f791ac775b");
    private static readonly Guid s_conditionIpDestinationPort = new("ce6def45-60fb-4a7b-a304-af30a117000e");
    private static readonly Guid s_conditionEtherType = new("fd08948d-a219-4d52-bb98-1a5540ee7b4e");
    private static readonly Guid s_conditionIpSourcePort = new("a6afef91-3df4-4730-a214-f5426aebf821");
    private static readonly Guid s_conditionVSwitchId = new("c4a414ba-437b-4de6-9946-d99c1b95b312");
    private static readonly Guid s_conditionVSwitchSourceInterfaceType = new("e6b040a2-edaf-4c36-908b-f2f58ae43807");

    private static readonly Ipv4Cidr s_broadcastHost = new(0xFFFF_FFFFu, 0xFFFF_FFFFu, 32);

    private static readonly Ipv4Cidr[] s_privateAndLinkLocalCidrs =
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

    private readonly Lock _sync = new();
    private readonly Lock _auditLock = new();
    private readonly Guid _subLayerKey;
    private readonly Dictionary<Guid, List<ulong>> _endpointFilters = [];
    private readonly ConcurrentDictionary<ulong, TrackedWfpFilter> _filterToEndpoint = new();
    private SafeWfpEngineHandle? _engineHandle;
    private nint _netEventSubscriptionHandle;
    private GCHandle _netEventCallbackContext;
    private Action<Guid, TelemetryNetworkEvent>? _onNetEventBlockedPacket;
    private bool _disposed;

    public WfpIsolationManager(Guid? subLayerKey = null)
    {
        if (subLayerKey.HasValue && subLayerKey.Value == Guid.Empty)
        {
            throw new ArgumentException("Sublayer key must be a non-empty GUID.", nameof(subLayerKey));
        }

        _subLayerKey = subLayerKey ?? DefaultSubLayerKey;
    }

    public Guid SubLayerKey => _subLayerKey;

    internal static uint SessionFlags => FwpmSessionFlagNone;

    internal static IReadOnlyList<Ipv4Cidr> PrivateAndLinkLocalCidrs => s_privateAndLinkLocalCidrs;

    public int CleanupOrphanedFilters()
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            SafeWfpEngineHandle engine = EnsureEngineAndSubLayerLocked();
            int removed = DeleteAllSubLayerFiltersLocked(engine.DangerousGetHandle());
            _endpointFilters.Clear();
            _filterToEndpoint.Clear();
            return removed;
        }
    }

    private static readonly Ipv4Cidr s_unspecifiedSourceHost = new(0u, 0xFFFF_FFFFu, 32);

    public void ApplySandboxPolicy(
        Guid endpointId,
        string sandboxSubnetCidr,
        string gatewayIpv4,
        NetworkProfileConfig config,
        IReadOnlyCollection<string>? hostIpv4Override = null,
        Guid? vSwitchId = null,
        IReadOnlyCollection<string>? hostOnLinkIpv4SubnetsOverride = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (endpointId == Guid.Empty)
        {
            throw new ArgumentException("Endpoint ID must be a non-empty GUID.", nameof(endpointId));
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxSubnetCidr);
        ArgumentException.ThrowIfNullOrWhiteSpace(gatewayIpv4);
        ArgumentNullException.ThrowIfNull(config);

        if (config.Mode is NetworkIsolationMode.AirGapped
            or NetworkIsolationMode.Transparent
            or NetworkIsolationMode.VpnTunnel)
        {
            RemoveSandboxPolicy(endpointId);
            return;
        }

        if (!TryValidateNetworkProfile(config, out string? profileValidationError))
        {
            throw new ArgumentException(profileValidationError ?? "Invalid network profile configuration.", nameof(config));
        }

        if (!TryParseIpv4Cidr(sandboxSubnetCidr, out Ipv4Cidr sandboxSubnet) || sandboxSubnet.PrefixLength == 0)
        {
            throw new ArgumentException(
                $"Invalid IPv4 sandbox subnet CIDR '{sandboxSubnetCidr}'.",
                nameof(sandboxSubnetCidr));
        }

        if (!TryParseIpv4HostAddress(gatewayIpv4, out Ipv4Cidr gatewayHost))
        {
            throw new ArgumentException(
                $"Invalid IPv4 gateway address '{gatewayIpv4}'.",
                nameof(gatewayIpv4));
        }

        List<ParsedWhitelistEntry> whitelistEntries = config.Mode == NetworkIsolationMode.StandardNat
            ? ParseWhitelistRules(config.WhitelistRules)
            : [];

        long totalExpandedWhitelist = CountExpandedFiltersForParsedEntries(whitelistEntries);
        if (totalExpandedWhitelist > MaxExpandedWfpWhitelistFilters)
        {
            throw new ArgumentException(
                $"NAT allowlist expands to more than {MaxExpandedWfpWhitelistFilters} kernel firewall filters.",
                nameof(config));
        }

        IReadOnlyCollection<string> hostIpsSnapshot = hostIpv4Override ?? HcnNetworkManager.DetectHostIpv4Addresses();
        IReadOnlyCollection<string> hostOnLinkSubnetsSnapshot = hostOnLinkIpv4SubnetsOverride
            ?? (hostIpv4Override is null ? HcnNetworkManager.DetectHostOnLinkIpv4Subnets() : []);
        List<Ipv4Cidr> blockedForwardCidrs = BuildBlockedForwardCidrs(
            hostIpsSnapshot,
            hostOnLinkSubnetsSnapshot,
            sandboxSubnet,
            gatewayHost);
        string endpointTag = endpointId.ToString("D");

        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            SafeWfpEngineHandle engineHandle = EnsureEngineAndSubLayerLocked();
            nint rawHandle = engineHandle.DangerousGetHandle();

            ThrowIfWfpError(nameof(NativeMethods.FwpmTransactionBegin0), NativeMethods.FwpmTransactionBegin0(rawHandle, 0));
            bool committed = false;

            try
            {
                if (_endpointFilters.TryGetValue(endpointId, out List<ulong>? previousFilterIds))
                {
                    foreach (ulong oldFilterId in previousFilterIds)
                    {
                        uint deleteStatus = NativeMethods.FwpmFilterDeleteById0(rawHandle, oldFilterId);
                        if (deleteStatus != ErrorSuccess && deleteStatus != FwpErrorFilterNotFound)
                        {
                            throw new WfpOperationException(nameof(NativeMethods.FwpmFilterDeleteById0), deleteStatus);
                        }
                    }
                }

                var newFilterIds = new List<ulong>(32);
                var hostInboundFilterIds = new HashSet<ulong>();

                // Primary Layer (Hyper-V vSwitch Ingress): enforces pre-NAT 5-tuple IPv4 isolation and
                // Layer-2 IPv6 hard-drop directly at the per-sandbox vSwitch before WinNAT/SharedAccess SNAT.
                if (vSwitchId.HasValue && vSwitchId.Value != Guid.Empty)
                {
                    Guid switchGuid = vSwitchId.Value;

                    // IPv6 hard-drop at Ethernet (EtherType 0x86DD) + Transport V6 for synthetic guest frames.
                    newFilterIds.Add(
                        AddVSwitchEthernetIpv6BlockFilter(
                            rawHandle,
                            switchGuid,
                            name: "Sandvisor Block vSwitch Guest IPv6 (Ethernet)",
                            description: $"Block all IPv6 frames from synthetic guest NIC on vSwitch {switchGuid:D} (endpoint {endpointTag}).",
                            weight: WeightBlockIsolation));

                    newFilterIds.Add(
                        AddVSwitchTransportV6BlockFilter(
                            rawHandle,
                            switchGuid,
                            name: "Sandvisor Block vSwitch Guest IPv6 (Transport)",
                            description: $"Block all IPv6 transport traffic from synthetic guest NIC on vSwitch {switchGuid:D} (endpoint {endpointTag}).",
                            weight: WeightBlockIsolation));

                    // Weight 15: Permit gateway DNS (UDP/TCP 53) and DHCP (UDP 67 to gateway and 255.255.255.255),
                    // pinned to the sandbox source subnet (plus 0.0.0.0/32 for RFC 2131 broadcast DHCP DISCOVER/REQUEST)
                    // so off-subnet spoofed guest packets cannot reach the host ICS DNS/DHCP proxy.
                    newFilterIds.Add(
                        AddVSwitchTransportV4Filter(
                            rawHandle,
                            switchGuid,
                            name: "Sandvisor Allow vSwitch Gateway DNS (UDP)",
                            description: $"Allow UDP/53 DNS from {sandboxSubnetCidr} to gateway {gatewayIpv4} on vSwitch {switchGuid:D} (endpoint {endpointTag}).",
                            actionType: FwpActionPermit,
                            weight: WeightAllowEssentialServices,
                            destinationTarget: gatewayHost,
                            protocol: ProtocolUdp,
                            destinationPortRange: new PortRange(DnsPort, DnsPort),
                            sourceSubnet: sandboxSubnet));

                    newFilterIds.Add(
                        AddVSwitchTransportV4Filter(
                            rawHandle,
                            switchGuid,
                            name: "Sandvisor Allow vSwitch Gateway DNS (TCP)",
                            description: $"Allow TCP/53 DNS from {sandboxSubnetCidr} to gateway {gatewayIpv4} on vSwitch {switchGuid:D} (endpoint {endpointTag}).",
                            actionType: FwpActionPermit,
                            weight: WeightAllowEssentialServices,
                            destinationTarget: gatewayHost,
                            protocol: ProtocolTcp,
                            destinationPortRange: new PortRange(DnsPort, DnsPort),
                            sourceSubnet: sandboxSubnet));

                    newFilterIds.Add(
                        AddVSwitchTransportV4Filter(
                            rawHandle,
                            switchGuid,
                            name: "Sandvisor Allow vSwitch Gateway DHCP",
                            description: $"Allow UDP/67 DHCP from {sandboxSubnetCidr} to gateway {gatewayIpv4} on vSwitch {switchGuid:D} (endpoint {endpointTag}).",
                            actionType: FwpActionPermit,
                            weight: WeightAllowEssentialServices,
                            destinationTarget: gatewayHost,
                            protocol: ProtocolUdp,
                            destinationPortRange: new PortRange(DhcpServerPort, DhcpServerPort),
                            sourceSubnet: sandboxSubnet));

                    newFilterIds.Add(
                        AddVSwitchTransportV4Filter(
                            rawHandle,
                            switchGuid,
                            name: "Sandvisor Allow vSwitch Broadcast DHCP (Discover)",
                            description: $"Allow UDP/67 broadcast DHCP discovery from 0.0.0.0/32 on vSwitch {switchGuid:D} (endpoint {endpointTag}).",
                            actionType: FwpActionPermit,
                            weight: WeightAllowEssentialServices,
                            destinationTarget: s_broadcastHost,
                            protocol: ProtocolUdp,
                            destinationPortRange: new PortRange(DhcpServerPort, DhcpServerPort),
                            sourceSubnet: s_unspecifiedSourceHost));

                    newFilterIds.Add(
                        AddVSwitchTransportV4Filter(
                            rawHandle,
                            switchGuid,
                            name: "Sandvisor Allow vSwitch Broadcast DHCP (Rebind)",
                            description: $"Allow UDP/67 broadcast DHCP rebind from {sandboxSubnetCidr} on vSwitch {switchGuid:D} (endpoint {endpointTag}).",
                            actionType: FwpActionPermit,
                            weight: WeightAllowEssentialServices,
                            destinationTarget: s_broadcastHost,
                            protocol: ProtocolUdp,
                            destinationPortRange: new PortRange(DhcpServerPort, DhcpServerPort),
                            sourceSubnet: sandboxSubnet));

                    // Weight 12: Permit StandardNat whitelist rules with exact destination CIDR, L4 protocol, and port range.
                    foreach (ParsedWhitelistEntry entry in whitelistEntries)
                    {
                        foreach (Ipv4Cidr target in entry.Targets)
                        {
                            foreach (byte? protocol in entry.Protocols)
                            {
                                bool allowPortMatch = protocol is null or ProtocolTcp or ProtocolUdp;
                                if (!allowPortMatch || entry.PortRanges.Count == 0)
                                {
                                    newFilterIds.Add(
                                        AddVSwitchTransportV4Filter(
                                            rawHandle,
                                            switchGuid,
                                            name: $"Sandvisor Allow vSwitch Whitelist ({entry.RuleLabel})",
                                            description: $"Permit whitelisted pre-NAT traffic from {sandboxSubnetCidr} to {FormatIpv4Cidr(target)} on vSwitch {switchGuid:D} (endpoint {endpointTag}).",
                                            actionType: FwpActionPermit,
                                            weight: WeightAllowWhitelist,
                                            destinationTarget: target,
                                            protocol: protocol,
                                            destinationPortRange: null,
                                            sourceSubnet: sandboxSubnet));
                                }
                                else
                                {
                                    foreach (PortRange portRange in entry.PortRanges)
                                    {
                                        newFilterIds.Add(
                                            AddVSwitchTransportV4Filter(
                                                rawHandle,
                                                switchGuid,
                                                name: $"Sandvisor Allow vSwitch Whitelist ({entry.RuleLabel})",
                                                description: $"Permit whitelisted pre-NAT port traffic from {sandboxSubnetCidr} to {FormatIpv4Cidr(target)} on vSwitch {switchGuid:D} (endpoint {endpointTag}).",
                                                actionType: FwpActionPermit,
                                                weight: WeightAllowWhitelist,
                                                destinationTarget: target,
                                                protocol: protocol,
                                                destinationPortRange: portRange,
                                                sourceSubnet: sandboxSubnet));
                                    }
                                }
                            }
                        }
                    }

                    // Weight 12: Permit StandardNat PortMapping return replies narrowly to the sandbox's own
                    // vSwitch gateway IP only (never RFC1918 LAN or host LAN IPs). Outbound guest spoofing to host
                    // services on gatewayIpv4 remains blocked by Layer A (ALE_AUTH_RECV_ACCEPT_V4 / INBOUND_TRANSPORT_V4).
                    if (config.Mode == NetworkIsolationMode.StandardNat
                        && config.PortMappings is { Count: > 0 } portMappings)
                    {
                        var seenPortMappings = new HashSet<(byte Protocol, ushort InternalPort)>();
                        for (int i = 0; i < portMappings.Count; i++)
                        {
                            PortMappingRule mapping = portMappings[i];
                            if (!TryValidatePortMappingRule(mapping, out _))
                            {
                                continue;
                            }

                            byte mappingProto = string.Equals(mapping.Protocol.Trim(), "UDP", StringComparison.OrdinalIgnoreCase)
                                ? ProtocolUdp
                                : ProtocolTcp;
                            if (!seenPortMappings.Add((mappingProto, mapping.InternalPort)))
                            {
                                continue;
                            }

                            newFilterIds.Add(
                                AddVSwitchTransportV4PortMappingReturnFilter(
                                    rawHandle,
                                    switchGuid,
                                    name: $"Sandvisor Allow vSwitch PortMapping Reply ({mapping.Protocol.Trim().ToUpperInvariant()}:{mapping.InternalPort})",
                                    description: $"Permit PortMapping return traffic from {sandboxSubnetCidr}:{mapping.InternalPort} to gateway {gatewayIpv4} on vSwitch {switchGuid:D} (endpoint {endpointTag}).",
                                    weight: WeightAllowWhitelist,
                                    sourceSubnet: sandboxSubnet,
                                    gatewayTarget: gatewayHost,
                                    protocol: mappingProto,
                                    sourcePort: mapping.InternalPort));
                        }
                    }

                    // Weight 10: Hard-block all guest-originated IPv4 traffic to private/reserved/link-local ranges and host IPs.
                    foreach (Ipv4Cidr blockedDestination in blockedForwardCidrs)
                    {
                        newFilterIds.Add(
                            AddVSwitchTransportV4Filter(
                                rawHandle,
                                switchGuid,
                                name: "Sandvisor Block vSwitch Private And Host",
                                description: $"Block pre-NAT traffic to {FormatIpv4Cidr(blockedDestination)} on vSwitch {switchGuid:D} (endpoint {endpointTag}).",
                                actionType: FwpActionBlock,
                                weight: WeightBlockIsolation,
                                destinationTarget: blockedDestination,
                                protocol: null,
                                destinationPortRange: null));
                    }
                }

                // Layer A (Defense-in-Depth): FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 + FWPM_LAYER_INBOUND_TRANSPORT_V4 (sandbox -> host).
                int layerAStartIndex = newFilterIds.Count;
                foreach (Guid inboundLayer in s_hostInboundLayers)
                {
                    // Weight 15: Permit gateway DNS (UDP 53 and TCP 53) and DHCP (UDP 67 to gateway or broadcast only).
                    newFilterIds.Add(
                        AddHostInboundFilter(
                            rawHandle,
                            inboundLayer,
                            name: "Sandvisor Allow Gateway DNS (UDP)",
                            description: $"Allow UDP/53 DNS from {sandboxSubnetCidr} to gateway {gatewayIpv4} (endpoint {endpointTag}).",
                            actionType: FwpActionPermit,
                            weight: WeightAllowEssentialServices,
                            remoteSubnet: sandboxSubnet,
                            localTarget: gatewayHost,
                            protocol: ProtocolUdp,
                            localPortRange: new PortRange(DnsPort, DnsPort)));

                    newFilterIds.Add(
                        AddHostInboundFilter(
                            rawHandle,
                            inboundLayer,
                            name: "Sandvisor Allow Gateway DNS (TCP)",
                            description: $"Allow TCP/53 DNS from {sandboxSubnetCidr} to gateway {gatewayIpv4} (endpoint {endpointTag}).",
                            actionType: FwpActionPermit,
                            weight: WeightAllowEssentialServices,
                            remoteSubnet: sandboxSubnet,
                            localTarget: gatewayHost,
                            protocol: ProtocolTcp,
                            localPortRange: new PortRange(DnsPort, DnsPort)));

                    newFilterIds.Add(
                        AddHostInboundFilter(
                            rawHandle,
                            inboundLayer,
                            name: "Sandvisor Allow DHCP Server (Gateway)",
                            description: $"Allow UDP/67 DHCP renewals from {sandboxSubnetCidr} to gateway {gatewayIpv4} (endpoint {endpointTag}).",
                            actionType: FwpActionPermit,
                            weight: WeightAllowEssentialServices,
                            remoteSubnet: sandboxSubnet,
                            localTarget: gatewayHost,
                            protocol: ProtocolUdp,
                            localPortRange: new PortRange(DhcpServerPort, DhcpServerPort)));

                    newFilterIds.Add(
                        AddHostInboundFilter(
                            rawHandle,
                            inboundLayer,
                            name: "Sandvisor Allow DHCP Server (Broadcast)",
                            description: $"Allow UDP/67 broadcast DHCP requests from {sandboxSubnetCidr} (endpoint {endpointTag}).",
                            actionType: FwpActionPermit,
                            weight: WeightAllowEssentialServices,
                            remoteSubnet: sandboxSubnet,
                            localTarget: s_broadcastHost,
                            protocol: ProtocolUdp,
                            localPortRange: new PortRange(DhcpServerPort, DhcpServerPort)));

                    // Weight 12: Permit StandardNat whitelist rules to host services.
                    foreach (ParsedWhitelistEntry entry in whitelistEntries)
                    {
                        foreach (Ipv4Cidr target in entry.Targets)
                        {
                            Ipv4Cidr? localTarget = target.PrefixLength > 0 ? target : null;
                            foreach (byte? protocol in entry.Protocols)
                            {
                                bool allowPortMatch = protocol is null or ProtocolTcp or ProtocolUdp;
                                if (!allowPortMatch || entry.PortRanges.Count == 0)
                                {
                                    newFilterIds.Add(
                                        AddHostInboundFilter(
                                            rawHandle,
                                            inboundLayer,
                                            name: $"Sandvisor Allow Whitelist ({entry.RuleLabel})",
                                            description: $"Permit whitelisted host traffic from {sandboxSubnetCidr} (endpoint {endpointTag}).",
                                            actionType: FwpActionPermit,
                                            weight: WeightAllowWhitelist,
                                            remoteSubnet: sandboxSubnet,
                                            localTarget: localTarget,
                                            protocol: protocol,
                                            localPortRange: null));
                                }
                                else
                                {
                                    foreach (PortRange portRange in entry.PortRanges)
                                    {
                                        newFilterIds.Add(
                                            AddHostInboundFilter(
                                                rawHandle,
                                                inboundLayer,
                                                name: $"Sandvisor Allow Whitelist ({entry.RuleLabel})",
                                                description: $"Permit whitelisted host port traffic from {sandboxSubnetCidr} (endpoint {endpointTag}).",
                                                actionType: FwpActionPermit,
                                                weight: WeightAllowWhitelist,
                                                remoteSubnet: sandboxSubnet,
                                                localTarget: localTarget,
                                                protocol: protocol,
                                                localPortRange: portRange));
                                    }
                                }
                            }
                        }
                    }

                    // Weight 10: Hard-block all remaining inbound connections from this sandbox subnet to any host IP/port.
                    newFilterIds.Add(
                        AddHostInboundFilter(
                            rawHandle,
                            inboundLayer,
                            name: "Sandvisor Block Host Inbound",
                            description: $"Block all non-exempt traffic from {sandboxSubnetCidr} to local host endpoints (endpoint {endpointTag}).",
                            actionType: FwpActionBlock,
                            weight: WeightBlockIsolation,
                            remoteSubnet: sandboxSubnet,
                            localTarget: null,
                            protocol: null,
                            localPortRange: null));
                }

                for (int i = layerAStartIndex; i < newFilterIds.Count; i++)
                {
                    if (newFilterIds[i] != 0)
                    {
                        hostInboundFilterIds.Add(newFilterIds[i]);
                    }
                }

                // Layer B (Defense-in-Depth): FWPM_LAYER_IPFORWARD_V4 (sandbox -> private LAN & peer sandbox subnets).
                // Weight 12: Permit StandardNat whitelist IP destinations on the forwarding path.
                var permittedForwardTargets = new HashSet<Ipv4Cidr>();
                foreach (ParsedWhitelistEntry entry in whitelistEntries)
                {
                    foreach (Ipv4Cidr target in entry.Targets)
                    {
                        if (!permittedForwardTargets.Add(target))
                        {
                            continue;
                        }

                        Ipv4Cidr? destinationTarget = target.PrefixLength > 0 ? target : null;
                        newFilterIds.Add(
                            AddIpForwardFilter(
                                rawHandle,
                                name: $"Sandvisor Allow Forward Whitelist ({entry.RuleLabel})",
                                description: $"Permit whitelisted forwarded traffic from {sandboxSubnetCidr} (endpoint {endpointTag}).",
                                actionType: FwpActionPermit,
                                weight: WeightAllowWhitelist,
                                sourceSubnet: sandboxSubnet,
                                destinationTarget: destinationTarget));
                    }
                }

                // Weight 10: Hard-block forwarded traffic to RFC1918, link-local, peer ICS subnets, and non-RFC1918 host IPs.
                foreach (Ipv4Cidr blockedDestination in blockedForwardCidrs)
                {
                    newFilterIds.Add(
                        AddIpForwardFilter(
                            rawHandle,
                            name: "Sandvisor Block Private And Peer Forward",
                            description: $"Block forwarded traffic from {sandboxSubnetCidr} to {FormatIpv4Cidr(blockedDestination)} (endpoint {endpointTag}).",
                            actionType: FwpActionBlock,
                            weight: WeightBlockIsolation,
                            sourceSubnet: sandboxSubnet,
                            destinationTarget: blockedDestination));
                }

                // Layer C (Defense-in-Depth): FWPM_LAYER_INBOUND_IPPACKET_V4 (pre-NAT L3 drop for guest -> host LAN IPs).
                // Gateway DNS/DHCP (gatewayHost) is deliberately excluded so guest DHCP/DNS is never interrupted.
                int layerCStartIndex = newFilterIds.Count;
                foreach (Ipv4Cidr permittedTarget in permittedForwardTargets)
                {
                    if (permittedTarget.PrefixLength > 0)
                    {
                        newFilterIds.Add(
                            AddHostInboundFilter(
                                rawHandle,
                                s_layerInboundIpPacketV4,
                                name: "Sandvisor Allow Pre-NAT Host Whitelist",
                                description: $"Permit pre-NAT inbound IP packet from {sandboxSubnetCidr} to whitelisted {FormatIpv4Cidr(permittedTarget)} (endpoint {endpointTag}).",
                                actionType: FwpActionPermit,
                                weight: WeightAllowWhitelist,
                                remoteSubnet: sandboxSubnet,
                                localTarget: permittedTarget,
                                protocol: null,
                                localPortRange: null));
                    }
                }

                var preNatBlockedHosts = new HashSet<Ipv4Cidr>();
                foreach (string rawHostIp in hostIpsSnapshot)
                {
                    if (TryParseIpv4Cidr(rawHostIp, out Ipv4Cidr hostCidr)
                        && hostCidr != gatewayHost
                        && preNatBlockedHosts.Add(hostCidr))
                    {
                        newFilterIds.Add(
                            AddHostInboundFilter(
                                rawHandle,
                                s_layerInboundIpPacketV4,
                                name: "Sandvisor Block Pre-NAT Host IP",
                                description: $"Block pre-NAT packets from {sandboxSubnetCidr} to host IP {FormatIpv4Cidr(hostCidr)} (endpoint {endpointTag}).",
                                actionType: FwpActionBlock,
                                weight: WeightBlockIsolation,
                                remoteSubnet: sandboxSubnet,
                                localTarget: hostCidr,
                                protocol: null,
                                localPortRange: null));
                    }
                }

                for (int i = layerCStartIndex; i < newFilterIds.Count; i++)
                {
                    if (newFilterIds[i] != 0)
                    {
                        hostInboundFilterIds.Add(newFilterIds[i]);
                    }
                }

                ThrowIfWfpError(nameof(NativeMethods.FwpmTransactionCommit0), NativeMethods.FwpmTransactionCommit0(rawHandle));
                committed = true;
                if (_endpointFilters.TryGetValue(endpointId, out List<ulong>? replacedFilterIds))
                {
                    for (int i = 0; i < replacedFilterIds.Count; i++)
                    {
                        _filterToEndpoint.TryRemove(replacedFilterIds[i], out _);
                    }
                }

                _endpointFilters[endpointId] = newFilterIds;
                for (int i = 0; i < newFilterIds.Count; i++)
                {
                    ulong filterId = newFilterIds[i];
                    if (filterId != 0)
                    {
                        _filterToEndpoint[filterId] = new TrackedWfpFilter(
                            endpointId,
                            hostInboundFilterIds.Contains(filterId));
                    }
                }
            }
            finally
            {
                if (!committed)
                {
                    _ = NativeMethods.FwpmTransactionAbort0(rawHandle);
                }
            }
        }
    }

    public void RemoveSandboxPolicy(Guid endpointId)
    {
        if (endpointId == Guid.Empty)
        {
            return;
        }

        lock (_sync)
        {
            if (_disposed
                || _engineHandle is null
                || _engineHandle.IsInvalid
                || !_endpointFilters.TryGetValue(endpointId, out List<ulong>? filterIds))
            {
                return;
            }

            if (filterIds.Count == 0)
            {
                _endpointFilters.Remove(endpointId);
                return;
            }

            nint rawHandle = _engineHandle.DangerousGetHandle();
            ThrowIfWfpError(nameof(NativeMethods.FwpmTransactionBegin0), NativeMethods.FwpmTransactionBegin0(rawHandle, 0));
            bool committed = false;

            try
            {
                foreach (ulong filterId in filterIds)
                {
                    uint status = NativeMethods.FwpmFilterDeleteById0(rawHandle, filterId);
                    if (status != ErrorSuccess && status != FwpErrorFilterNotFound)
                    {
                        throw new WfpOperationException(nameof(NativeMethods.FwpmFilterDeleteById0), status);
                    }
                }

                ThrowIfWfpError(nameof(NativeMethods.FwpmTransactionCommit0), NativeMethods.FwpmTransactionCommit0(rawHandle));
                committed = true;
                for (int i = 0; i < filterIds.Count; i++)
                {
                    _filterToEndpoint.TryRemove(filterIds[i], out _);
                }

                _endpointFilters.Remove(endpointId);
            }
            finally
            {
                if (!committed)
                {
                    _ = NativeMethods.FwpmTransactionAbort0(rawHandle);
                }
            }
        }
    }

    public IReadOnlyList<ulong> GetActiveFilterIds(Guid endpointId)
    {
        lock (_sync)
        {
            if (!_endpointFilters.TryGetValue(endpointId, out List<ulong>? filterIds) || filterIds.Count == 0)
            {
                return [];
            }

            return [.. filterIds];
        }
    }

    public unsafe bool IsFilterActiveInKernel(ulong filterId)
    {
        if (filterId == 0)
        {
            return false;
        }

        lock (_sync)
        {
            if (_disposed || _engineHandle is null || _engineHandle.IsInvalid)
            {
                return false;
            }

            uint status = NativeMethods.FwpmFilterGetById0(
                _engineHandle.DangerousGetHandle(),
                filterId,
                out nint filterPtr);

            if (status == FwpErrorFilterNotFound)
            {
                return false;
            }

            ThrowIfWfpError(nameof(NativeMethods.FwpmFilterGetById0), status);

            if (filterPtr != nint.Zero)
            {
                NativeMethods.FwpmFreeMemory0(&filterPtr);
            }

            return true;
        }
    }

    /// <summary>
    /// Starts a best-effort kernel WFP dropped-packet event subscription mapped back to Sandvisor
    /// sandbox endpoints via active filter IDs. Silently returns <see langword="false"/> when
    /// running non-elevated, when BFE is unavailable, or when the OS does not expose the API.
    /// </summary>
    public unsafe bool TryStartNetEventAudit(Action<Guid, TelemetryNetworkEvent> onBlockedPacket)
    {
        ArgumentNullException.ThrowIfNull(onBlockedPacket);

        bool cleanupAfterDispose = false;
        try
        {
            lock (_auditLock)
            {
                SafeWfpEngineHandle? engine = null;
                bool addedRef = false;
                try
                {
                    lock (_sync)
                    {
                        if (_disposed)
                        {
                            return false;
                        }

                        if (_netEventSubscriptionHandle != nint.Zero)
                        {
                            Volatile.Write(ref _onNetEventBlockedPacket, onBlockedPacket);
                            return true;
                        }

                        engine = EnsureEngineAndSubLayerLocked();
                        engine.DangerousAddRef(ref addedRef);
                    }

                    nint rawEngine = engine.DangerousGetHandle();
                    FwpValue0 enableCollect = new()
                    {
                        Type = FwpDataTypeUint32,
                        Value = new FwpValueUnion { Uint32 = 1 },
                    };

                    uint optionStatus = NativeMethods.FwpmEngineSetOption0(
                        rawEngine,
                        FwpmEngineOptionCollectNetEvents,
                        &enableCollect);
                    if (optionStatus != ErrorSuccess || Volatile.Read(ref _disposed))
                    {
                        return false;
                    }

                    Volatile.Write(ref _onNetEventBlockedPacket, onBlockedPacket);
                    GCHandle contextHandle = GCHandle.Alloc(this, GCHandleType.Normal);
                    bool subscribed = false;
                    try
                    {
                        var subscription = new FwpmNetEventSubscription0
                        {
                            EnumTemplate = nint.Zero,
                            Flags = 0,
                            SessionKey = Guid.Empty,
                        };

                        delegate* unmanaged[Stdcall]<nint, FwpmNetEvent5*, void> callback = &OnWfpNetEventNative;
                        uint subStatus = NativeMethods.FwpmNetEventSubscribe4(
                            rawEngine,
                            &subscription,
                            callback,
                            GCHandle.ToIntPtr(contextHandle),
                            out nint eventsHandle);
                        if (subStatus != ErrorSuccess || eventsHandle == nint.Zero)
                        {
                            return false;
                        }

                        _netEventCallbackContext = contextHandle;
                        _netEventSubscriptionHandle = eventsHandle;
                        subscribed = true;

                        if (Volatile.Read(ref _disposed))
                        {
                            // Dispose() began while FwpmNetEventSubscribe4 was in flight. Unsubscribe
                            // outside _auditLock immediately below so neither eventsHandle nor GCHandle leaks.
                            cleanupAfterDispose = true;
                            return false;
                        }

                        return true;
                    }
                    finally
                    {
                        if (!subscribed)
                        {
                            Volatile.Write(ref _onNetEventBlockedPacket, null);
                            if (contextHandle.IsAllocated)
                            {
                                contextHandle.Free();
                            }
                        }
                    }
                }
                catch (Exception ex) when (ex is WfpOperationException
                    or DllNotFoundException
                    or EntryPointNotFoundException
                    or BadImageFormatException
                    or UnauthorizedAccessException
                    or ObjectDisposedException)
                {
                    Volatile.Write(ref _onNetEventBlockedPacket, null);
                    return false;
                }
                finally
                {
                    if (addedRef && engine is not null)
                    {
                        engine.DangerousRelease();
                    }
                }
            }
        }
        finally
        {
            if (cleanupAfterDispose)
            {
                StopNetEventAudit();
            }
        }
    }

    public void StopNetEventAudit()
    {
        nint eventsHandle;
        GCHandle contextHandle;
        SafeWfpEngineHandle? engine = null;
        bool addedRef = false;

        lock (_auditLock)
        {
            eventsHandle = _netEventSubscriptionHandle;
            _netEventSubscriptionHandle = nint.Zero;
            contextHandle = _netEventCallbackContext;
            _netEventCallbackContext = default;
            Volatile.Write(ref _onNetEventBlockedPacket, null);

            if (eventsHandle != nint.Zero)
            {
                lock (_sync)
                {
                    if (_engineHandle is { IsInvalid: false, IsClosed: false })
                    {
                        engine = _engineHandle;
                        try
                        {
                            engine.DangerousAddRef(ref addedRef);
                        }
                        catch (ObjectDisposedException)
                        {
                            addedRef = false;
                            engine = null;
                        }
                    }
                }
            }
        }

        try
        {
            if (eventsHandle != nint.Zero && addedRef && engine is not null)
            {
                try
                {
                    // Unsubscribe outside _sync and _auditLock so in-flight WFP callback threads can drain without deadlock.
                    _ = NativeMethods.FwpmNetEventUnsubscribe0(engine.DangerousGetHandle(), eventsHandle);
                }
                catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
                {
                    // Ignore if fwpuclnt is unavailable during teardown.
                }
            }
        }
        finally
        {
            if (addedRef && engine is not null)
            {
                engine.DangerousRelease();
            }

            if (contextHandle.IsAllocated)
            {
                contextHandle.Free();
            }
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static unsafe void OnWfpNetEventNative(nint context, FwpmNetEvent5* netEvent)
    {
        if (context == nint.Zero || netEvent is null)
        {
            return;
        }

        try
        {
            if (netEvent->Type != FwpmNetEventTypeClassifyDrop || netEvent->EventData == nint.Zero)
            {
                return;
            }

            if (GCHandle.FromIntPtr(context).Target is not WfpIsolationManager manager)
            {
                return;
            }

            Action<Guid, TelemetryNetworkEvent>? callback = Volatile.Read(ref manager._onNetEventBlockedPacket);
            if (callback is null)
            {
                return;
            }

            var classifyDrop = (FwpmNetEventClassifyDrop2*)netEvent->EventData;
            ulong filterId = classifyDrop->FilterId;
            if (filterId == 0 || !manager._filterToEndpoint.TryGetValue(filterId, out TrackedWfpFilter trackedFilter))
            {
                return;
            }

            FwpmNetEventHeader3* header = &netEvent->Header;
            string blockedDestination;
            ushort blockedPort;
            if (trackedFilter.IsHostInboundLayer)
            {
                // Layer A/C (ALE_AUTH_RECV_ACCEPT_V4, INBOUND_TRANSPORT_V4, INBOUND_IPPACKET_V4):
                // packets arrive from the sandbox toward the host, so LocalAddr/LocalPort identify
                // the blocked host destination while RemoteAddr/RemotePort are the sandbox source.
                blockedDestination = FormatNetEventAddress(header, useLocalAddress: true);
                blockedPort = (header->Flags & FwpmNetEventFlagLocalPortSet) != 0
                    ? header->LocalPort
                    : (ushort)0;
            }
            else
            {
                blockedDestination = FormatNetEventAddress(header, useLocalAddress: false);
                blockedPort = (header->Flags & FwpmNetEventFlagRemotePortSet) != 0
                    ? header->RemotePort
                    : (ushort)0;
            }

            string protocol = (header->Flags & FwpmNetEventFlagIpProtocolSet) != 0
                ? FormatIpProtocol(header->IpProtocol)
                : "IP";
            DateTimeOffset timestampUtc = ParseFileTimeOrNow(header->TimeStamp);

            var networkEvent = new TelemetryNetworkEvent(
                Sequence: 0,
                TimestampUtc: timestampUtc,
                Protocol: protocol,
                RemoteEndpoint: blockedDestination,
                DomainName: null,
                RemotePort: blockedPort,
                ProcessName: null,
                ProcessId: 0,
                IsBlocked: true,
                BytesSent: 0,
                Source: TelemetrySource.HostNetwork);

            callback(trackedFilter.EndpointId, networkEvent);
        }
        catch (Exception)
        {
            // Managed exceptions must never escape an UnmanagedCallersOnly WFP RPC callback.
        }
    }

    private static unsafe string FormatNetEventAddress(FwpmNetEventHeader3* header, bool useLocalAddress)
    {
        uint requiredFlag = useLocalAddress
            ? FwpmNetEventFlagLocalAddrSet
            : FwpmNetEventFlagRemoteAddrSet;
        if ((header->Flags & requiredFlag) == 0)
        {
            return "unknown";
        }

        FwpAddrUnion* address = useLocalAddress ? &header->LocalAddr : &header->RemoteAddr;
        uint ipVersion = (header->Flags & FwpmNetEventFlagIpVersionSet) != 0
            ? header->IpVersion
            : FwpIpVersionV4;
        if (ipVersion == FwpIpVersionV6)
        {
            var v6Span = new ReadOnlySpan<byte>(address->AddrV6, 16);
            return new IPAddress(v6Span).ToString();
        }

        Span<byte> v4Bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(v4Bytes, address->AddrV4);
        return new IPAddress(v4Bytes).ToString();
    }

    private static string FormatIpProtocol(byte protocol) => protocol switch
    {
        ProtocolTcp => "TCP",
        ProtocolUdp => "UDP",
        ProtocolIcmpV4 => "ICMP",
        58 => "ICMPv6",
        _ => protocol.ToString(CultureInfo.InvariantCulture),
    };

    private static DateTimeOffset ParseFileTimeOrNow(FwpFileTime fileTime)
    {
        long ticks = ((long)fileTime.HighDateTime << 32) | fileTime.LowDateTime;
        if (ticks <= 0)
        {
            return DateTimeOffset.UtcNow;
        }

        try
        {
            return DateTimeOffset.FromFileTime(ticks).ToUniversalTime();
        }
        catch (ArgumentOutOfRangeException)
        {
            return DateTimeOffset.UtcNow;
        }
    }

    public unsafe void Dispose()
    {
        // Mark _disposed = true under _sync BEFORE unsubscribing so concurrent TryStartNetEventAudit
        // cannot register a new subscription or leak handles after Dispose() begins.
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            Volatile.Write(ref _disposed, true);
        }

        StopNetEventAudit();

        lock (_sync)
        {
            if (_engineHandle is { IsInvalid: false })
            {
                nint rawHandle = _engineHandle.DangerousGetHandle();
                _ = DeleteAllSubLayerFiltersLocked(rawHandle);

                Guid subLayerKey = _subLayerKey;
                uint deleteSubLayerStatus = NativeMethods.FwpmSubLayerDeleteByKey0(rawHandle, &subLayerKey);
                if (deleteSubLayerStatus != ErrorSuccess
                    && deleteSubLayerStatus != FwpErrorSubLayerNotFound
                    && deleteSubLayerStatus != FwpErrorInUse)
                {
                    // Best-effort cleanup on shutdown; static objects also clear automatically on OS reboot.
                }

                _engineHandle.Dispose();
                _engineHandle = null;
            }

            _endpointFilters.Clear();
            _filterToEndpoint.Clear();
        }
    }

    private unsafe int DeleteAllSubLayerFiltersLocked(nint rawHandle)
    {
        var filterIdsToDelete = new HashSet<ulong>();
        foreach (List<ulong> trackedIds in _endpointFilters.Values)
        {
            for (int i = 0; i < trackedIds.Count; i++)
            {
                if (trackedIds[i] != 0)
                {
                    filterIdsToDelete.Add(trackedIds[i]);
                }
            }
        }

        uint createEnumStatus = NativeMethods.FwpmFilterCreateEnumHandle0(
            rawHandle,
            enumTemplate: nint.Zero,
            out nint enumHandle);

        if (createEnumStatus == ErrorSuccess && enumHandle != nint.Zero)
        {
            try
            {
                while (true)
                {
                    nint entriesPtr = nint.Zero;
                    uint enumStatus = NativeMethods.FwpmFilterEnum0(
                        rawHandle,
                        enumHandle,
                        FilterEnumBatchSize,
                        out entriesPtr,
                        out uint returnedCount);

                    if (enumStatus != ErrorSuccess)
                    {
                        break;
                    }

                    try
                    {
                        if (returnedCount == 0 || entriesPtr == nint.Zero)
                        {
                            break;
                        }

                        FwpmFilter0** entries = (FwpmFilter0**)entriesPtr;
                        for (uint i = 0; i < returnedCount; i++)
                        {
                            FwpmFilter0* filter = entries[i];
                            if (filter is not null && filter->SubLayerKey == _subLayerKey && filter->FilterId != 0)
                            {
                                filterIdsToDelete.Add(filter->FilterId);
                            }
                        }

                        if (returnedCount < FilterEnumBatchSize)
                        {
                            break;
                        }
                    }
                    finally
                    {
                        if (entriesPtr != nint.Zero)
                        {
                            NativeMethods.FwpmFreeMemory0(&entriesPtr);
                        }
                    }
                }
            }
            finally
            {
                _ = NativeMethods.FwpmFilterDestroyEnumHandle0(rawHandle, enumHandle);
            }
        }

        if (filterIdsToDelete.Count == 0)
        {
            return 0;
        }

        if (NativeMethods.FwpmTransactionBegin0(rawHandle, 0) != ErrorSuccess)
        {
            return 0;
        }

        int deleted = 0;
        bool committed = false;
        try
        {
            foreach (ulong filterId in filterIdsToDelete)
            {
                uint status = NativeMethods.FwpmFilterDeleteById0(rawHandle, filterId);
                if (status == ErrorSuccess)
                {
                    deleted++;
                }
            }

            if (NativeMethods.FwpmTransactionCommit0(rawHandle) == ErrorSuccess)
            {
                committed = true;
            }
        }
        finally
        {
            if (!committed)
            {
                _ = NativeMethods.FwpmTransactionAbort0(rawHandle);
            }
        }

        return committed ? deleted : 0;
    }

    internal static unsafe void VerifyNativeStructLayouts()
    {
        if (nint.Size != 8)
        {
            return;
        }

        if (sizeof(FwpmDisplayData0) != 16
            || sizeof(FwpByteBlob) != 16
            || sizeof(FwpV4AddrAndMask) != 8
            || sizeof(FwpValue0) != 16
            || sizeof(FwpRange0) != 32
            || sizeof(FwpmSession0) != 72
            || sizeof(FwpmSubLayer0) != 72
            || sizeof(FwpmAction0) != 20
            || sizeof(FwpmFilterCondition0) != 40
            || sizeof(FwpmFilter0) != 200
            || sizeof(FwpmNetEventSubscription0) != 32
            || sizeof(FwpmNetEventHeader3) != 136
            || sizeof(FwpmNetEventClassifyDrop2) != 56
            || sizeof(FwpmNetEvent5) != 152)
        {
            throw new InvalidOperationException("WFP native structure sizes do not match the Windows x64 ABI.");
        }

        FwpmFilter0 sample = default;
        nint contextOffset = Unsafe.ByteOffset(ref Unsafe.As<FwpmFilter0, byte>(ref sample), ref Unsafe.As<FwpmFilterContextUnion, byte>(ref sample.Context));
        nint reservedOffset = Unsafe.ByteOffset(ref Unsafe.As<FwpmFilter0, byte>(ref sample), ref Unsafe.As<nint, byte>(ref sample.Reserved));
        nint filterIdOffset = Unsafe.ByteOffset(ref Unsafe.As<FwpmFilter0, byte>(ref sample), ref Unsafe.As<ulong, byte>(ref sample.FilterId));
        nint effectiveWeightOffset = Unsafe.ByteOffset(ref Unsafe.As<FwpmFilter0, byte>(ref sample), ref Unsafe.As<FwpValue0, byte>(ref sample.EffectiveWeight));

        if (contextOffset != 152 || reservedOffset != 168 || filterIdOffset != 176 || effectiveWeightOffset != 184)
        {
            throw new InvalidOperationException("FWPM_FILTER0 field offsets do not match the Windows x64 ABI.");
        }

        FwpmNetEvent5 netEventSample = default;
        nint netEventTypeOffset = Unsafe.ByteOffset(ref Unsafe.As<FwpmNetEvent5, byte>(ref netEventSample), ref Unsafe.As<uint, byte>(ref netEventSample.Type));
        nint netEventDataOffset = Unsafe.ByteOffset(ref Unsafe.As<FwpmNetEvent5, byte>(ref netEventSample), ref Unsafe.As<nint, byte>(ref netEventSample.EventData));
        if (netEventTypeOffset != 136 || netEventDataOffset != 144)
        {
            throw new InvalidOperationException("FWPM_NET_EVENT5 field offsets do not match the Windows x64 ABI.");
        }
    }

    private unsafe SafeWfpEngineHandle EnsureEngineAndSubLayerLocked()
    {
        if (_engineHandle is { IsInvalid: false })
        {
            return _engineHandle;
        }

        VerifyNativeStructLayouts();

        nint rawHandle;
        fixed (char* sessionNamePtr = SessionDisplayName)
        fixed (char* sessionDescPtr = SessionDisplayDescription)
        {
            var session = new FwpmSession0
            {
                DisplayData = new FwpmDisplayData0
                {
                    Name = (nint)sessionNamePtr,
                    Description = (nint)sessionDescPtr,
                },
                Flags = FwpmSessionFlagNone,
            };

            uint openStatus = NativeMethods.FwpmEngineOpen0(
                serverName: null,
                authnService: RpcCAuthnDefault,
                authIdentity: nint.Zero,
                session: &session,
                engineHandle: out rawHandle);

            ThrowIfWfpError(nameof(NativeMethods.FwpmEngineOpen0), openStatus);
        }

        var handle = new SafeWfpEngineHandle(rawHandle);
        try
        {
            fixed (char* subLayerNamePtr = SubLayerDisplayName)
            fixed (char* subLayerDescPtr = SubLayerDisplayDescription)
            {
                var subLayer = new FwpmSubLayer0
                {
                    SubLayerKey = _subLayerKey,
                    DisplayData = new FwpmDisplayData0
                    {
                        Name = (nint)subLayerNamePtr,
                        Description = (nint)subLayerDescPtr,
                    },
                    Flags = 0,
                    ProviderKey = nint.Zero,
                    ProviderData = default,
                    Weight = SubLayerMaxWeight,
                };

                uint addSubLayerStatus = NativeMethods.FwpmSubLayerAdd0(
                    handle.DangerousGetHandle(),
                    &subLayer,
                    securityDescriptor: nint.Zero);

                if (addSubLayerStatus != ErrorSuccess && addSubLayerStatus != FwpErrorAlreadyExists)
                {
                    ThrowIfWfpError(nameof(NativeMethods.FwpmSubLayerAdd0), addSubLayerStatus);
                }
            }

            _engineHandle = handle;
            return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    private unsafe ulong AddHostInboundFilter(
        nint engineHandle,
        Guid layerKey,
        string name,
        string description,
        uint actionType,
        byte weight,
        Ipv4Cidr remoteSubnet,
        Ipv4Cidr? localTarget,
        byte? protocol,
        PortRange? localPortRange)
    {
        FwpV4AddrAndMask remoteAddrMask = new()
        {
            Addr = remoteSubnet.Address,
            Mask = remoteSubnet.Mask,
        };

        FwpV4AddrAndMask localAddrMask = default;
        if (localTarget.HasValue)
        {
            localAddrMask = new FwpV4AddrAndMask
            {
                Addr = localTarget.Value.Address,
                Mask = localTarget.Value.Mask,
            };
        }

        FwpRange0 portRangeStruct = default;
        if (localPortRange.HasValue && localPortRange.Value.Low != localPortRange.Value.High)
        {
            portRangeStruct = new FwpRange0
            {
                ValueLow = CreateUint16Value(localPortRange.Value.Low),
                ValueHigh = CreateUint16Value(localPortRange.Value.High),
            };
        }

        FwpmFilterCondition0* conditions = stackalloc FwpmFilterCondition0[4];
        int conditionCount = 0;

        conditions[conditionCount++] = new FwpmFilterCondition0
        {
            FieldKey = s_conditionIpRemoteAddress,
            MatchType = FwpMatchEqual,
            ConditionValue = CreatePointerValue(FwpDataTypeV4AddrMask, (nint)(&remoteAddrMask)),
        };

        if (localTarget.HasValue)
        {
            conditions[conditionCount++] = new FwpmFilterCondition0
            {
                FieldKey = s_conditionIpLocalAddress,
                MatchType = FwpMatchEqual,
                ConditionValue = CreatePointerValue(FwpDataTypeV4AddrMask, (nint)(&localAddrMask)),
            };
        }

        if (protocol.HasValue)
        {
            conditions[conditionCount++] = new FwpmFilterCondition0
            {
                FieldKey = s_conditionIpProtocol,
                MatchType = FwpMatchEqual,
                ConditionValue = CreateUint8Value(protocol.Value),
            };
        }

        if (localPortRange.HasValue)
        {
            if (localPortRange.Value.Low == localPortRange.Value.High)
            {
                conditions[conditionCount++] = new FwpmFilterCondition0
                {
                    FieldKey = s_conditionIpLocalPort,
                    MatchType = FwpMatchEqual,
                    ConditionValue = CreateUint16Value(localPortRange.Value.Low),
                };
            }
            else
            {
                conditions[conditionCount++] = new FwpmFilterCondition0
                {
                    FieldKey = s_conditionIpLocalPort,
                    MatchType = FwpMatchRange,
                    ConditionValue = CreatePointerValue(FwpDataTypeRange, (nint)(&portRangeStruct)),
                };
            }
        }

        return AddFilterCore(
            engineHandle,
            layerKey,
            name,
            description,
            actionType,
            weight,
            conditions,
            (uint)conditionCount);
    }

    private const int VSwitchIdUtf16ByteLength = 72; // 36 UTF-16LE chars for uppercase "D" GUID, no trailing NUL

    internal static int EncodeVSwitchIdUtf16Bytes(Guid vSwitchId, Span<byte> destination)
    {
        // wfplwfs.sys matches FWPM_CONDITION_VSWITCH_ID against NDIS_SWITCH_PARAMETERS.SwitchName,
        // which is an NDIS_IF_COUNTED_STRING containing the uppercase "D" GUID in UTF-16LE without trailing NUL.
        string switchName = vSwitchId.ToString("D").ToUpperInvariant();
        return Encoding.Unicode.GetBytes(switchName, destination);
    }

    private unsafe ulong AddVSwitchEthernetIpv6BlockFilter(
        nint engineHandle,
        Guid vSwitchId,
        string name,
        string description,
        byte weight)
    {
        byte* switchIdBytes = stackalloc byte[VSwitchIdUtf16ByteLength];
        int switchIdByteCount = EncodeVSwitchIdUtf16Bytes(vSwitchId, new Span<byte>(switchIdBytes, VSwitchIdUtf16ByteLength));
        FwpByteBlob switchIdBlob = new()
        {
            Size = (uint)switchIdByteCount,
            Data = (nint)switchIdBytes,
        };

        FwpmFilterCondition0* conditions = stackalloc FwpmFilterCondition0[3];
        conditions[0] = new FwpmFilterCondition0
        {
            FieldKey = s_conditionVSwitchId,
            MatchType = FwpMatchEqual,
            ConditionValue = CreatePointerValue(FwpDataTypeByteBlob, (nint)(&switchIdBlob)),
        };
        conditions[1] = new FwpmFilterCondition0
        {
            FieldKey = s_conditionVSwitchSourceInterfaceType,
            MatchType = FwpMatchEqual,
            ConditionValue = CreateUint8Value(NdisSwitchNicTypeSynthetic),
        };
        conditions[2] = new FwpmFilterCondition0
        {
            FieldKey = s_conditionEtherType,
            MatchType = FwpMatchEqual,
            ConditionValue = CreateUint16Value(EtherTypeIpv6),
        };

        return AddFilterCore(
            engineHandle,
            s_layerIngressVSwitchEthernet,
            name,
            description,
            FwpActionBlock,
            weight,
            conditions,
            3);
    }

    private unsafe ulong AddVSwitchTransportV6BlockFilter(
        nint engineHandle,
        Guid vSwitchId,
        string name,
        string description,
        byte weight)
    {
        byte* switchIdBytes = stackalloc byte[VSwitchIdUtf16ByteLength];
        int switchIdByteCount = EncodeVSwitchIdUtf16Bytes(vSwitchId, new Span<byte>(switchIdBytes, VSwitchIdUtf16ByteLength));
        FwpByteBlob switchIdBlob = new()
        {
            Size = (uint)switchIdByteCount,
            Data = (nint)switchIdBytes,
        };

        FwpmFilterCondition0* conditions = stackalloc FwpmFilterCondition0[2];
        conditions[0] = new FwpmFilterCondition0
        {
            FieldKey = s_conditionVSwitchId,
            MatchType = FwpMatchEqual,
            ConditionValue = CreatePointerValue(FwpDataTypeByteBlob, (nint)(&switchIdBlob)),
        };
        conditions[1] = new FwpmFilterCondition0
        {
            FieldKey = s_conditionVSwitchSourceInterfaceType,
            MatchType = FwpMatchEqual,
            ConditionValue = CreateUint8Value(NdisSwitchNicTypeSynthetic),
        };

        return AddFilterCore(
            engineHandle,
            s_layerIngressVSwitchTransportV6,
            name,
            description,
            FwpActionBlock,
            weight,
            conditions,
            2);
    }

    private unsafe ulong AddVSwitchTransportV4PortMappingReturnFilter(
        nint engineHandle,
        Guid vSwitchId,
        string name,
        string description,
        byte weight,
        Ipv4Cidr sourceSubnet,
        Ipv4Cidr gatewayTarget,
        byte protocol,
        ushort sourcePort)
    {
        byte* switchIdBytes = stackalloc byte[VSwitchIdUtf16ByteLength];
        int switchIdByteCount = EncodeVSwitchIdUtf16Bytes(vSwitchId, new Span<byte>(switchIdBytes, VSwitchIdUtf16ByteLength));
        FwpByteBlob switchIdBlob = new()
        {
            Size = (uint)switchIdByteCount,
            Data = (nint)switchIdBytes,
        };

        FwpV4AddrAndMask sourceAddrMask = new()
        {
            Addr = sourceSubnet.Address,
            Mask = sourceSubnet.Mask,
        };

        FwpV4AddrAndMask destinationAddrMask = new()
        {
            Addr = gatewayTarget.Address,
            Mask = gatewayTarget.Mask,
        };

        // Pin source address to sandboxSubnet so off-subnet spoofed guest packets cannot bypass
        // both this vSwitch permit and Layer A (which filters on remoteSubnet == sandboxSubnet).
        // Destination port is intentionally left unconstrained because WinNAT return replies
        // target the host/client's ephemeral port, not ExternalPort.
        FwpmFilterCondition0* conditions = stackalloc FwpmFilterCondition0[6];
        conditions[0] = new FwpmFilterCondition0
        {
            FieldKey = s_conditionVSwitchId,
            MatchType = FwpMatchEqual,
            ConditionValue = CreatePointerValue(FwpDataTypeByteBlob, (nint)(&switchIdBlob)),
        };
        conditions[1] = new FwpmFilterCondition0
        {
            FieldKey = s_conditionVSwitchSourceInterfaceType,
            MatchType = FwpMatchEqual,
            ConditionValue = CreateUint8Value(NdisSwitchNicTypeSynthetic),
        };
        conditions[2] = new FwpmFilterCondition0
        {
            FieldKey = s_conditionIpSourceAddress,
            MatchType = FwpMatchEqual,
            ConditionValue = CreatePointerValue(FwpDataTypeV4AddrMask, (nint)(&sourceAddrMask)),
        };
        conditions[3] = new FwpmFilterCondition0
        {
            FieldKey = s_conditionIpDestinationAddress,
            MatchType = FwpMatchEqual,
            ConditionValue = CreatePointerValue(FwpDataTypeV4AddrMask, (nint)(&destinationAddrMask)),
        };
        conditions[4] = new FwpmFilterCondition0
        {
            FieldKey = s_conditionIpProtocol,
            MatchType = FwpMatchEqual,
            ConditionValue = CreateUint8Value(protocol),
        };
        conditions[5] = new FwpmFilterCondition0
        {
            FieldKey = s_conditionIpSourcePort,
            MatchType = FwpMatchEqual,
            ConditionValue = CreateUint16Value(sourcePort),
        };

        return AddFilterCore(
            engineHandle,
            s_layerIngressVSwitchTransportV4,
            name,
            description,
            FwpActionPermit,
            weight,
            conditions,
            6);
    }

    private unsafe ulong AddVSwitchTransportV4Filter(
        nint engineHandle,
        Guid vSwitchId,
        string name,
        string description,
        uint actionType,
        byte weight,
        Ipv4Cidr destinationTarget,
        byte? protocol,
        PortRange? destinationPortRange,
        Ipv4Cidr? sourceSubnet = null)
    {
        byte* switchIdBytes = stackalloc byte[VSwitchIdUtf16ByteLength];
        int switchIdByteCount = EncodeVSwitchIdUtf16Bytes(vSwitchId, new Span<byte>(switchIdBytes, VSwitchIdUtf16ByteLength));
        FwpByteBlob switchIdBlob = new()
        {
            Size = (uint)switchIdByteCount,
            Data = (nint)switchIdBytes,
        };

        FwpV4AddrAndMask sourceAddrMask = sourceSubnet.HasValue
            ? new FwpV4AddrAndMask { Addr = sourceSubnet.Value.Address, Mask = sourceSubnet.Value.Mask }
            : default;

        FwpV4AddrAndMask destinationAddrMask = new()
        {
            Addr = destinationTarget.Address,
            Mask = destinationTarget.Mask,
        };

        FwpRange0 portRangeStruct = default;
        if (destinationPortRange.HasValue && destinationPortRange.Value.Low != destinationPortRange.Value.High)
        {
            portRangeStruct = new FwpRange0
            {
                ValueLow = CreateUint16Value(destinationPortRange.Value.Low),
                ValueHigh = CreateUint16Value(destinationPortRange.Value.High),
            };
        }

        FwpmFilterCondition0* conditions = stackalloc FwpmFilterCondition0[6];
        int conditionCount = 0;

        conditions[conditionCount++] = new FwpmFilterCondition0
        {
            FieldKey = s_conditionVSwitchId,
            MatchType = FwpMatchEqual,
            ConditionValue = CreatePointerValue(FwpDataTypeByteBlob, (nint)(&switchIdBlob)),
        };
        conditions[conditionCount++] = new FwpmFilterCondition0
        {
            FieldKey = s_conditionVSwitchSourceInterfaceType,
            MatchType = FwpMatchEqual,
            ConditionValue = CreateUint8Value(NdisSwitchNicTypeSynthetic),
        };
        if (sourceSubnet.HasValue)
        {
            conditions[conditionCount++] = new FwpmFilterCondition0
            {
                FieldKey = s_conditionIpSourceAddress,
                MatchType = FwpMatchEqual,
                ConditionValue = CreatePointerValue(FwpDataTypeV4AddrMask, (nint)(&sourceAddrMask)),
            };
        }

        conditions[conditionCount++] = new FwpmFilterCondition0
        {
            FieldKey = s_conditionIpDestinationAddress,
            MatchType = FwpMatchEqual,
            ConditionValue = CreatePointerValue(FwpDataTypeV4AddrMask, (nint)(&destinationAddrMask)),
        };

        if (protocol.HasValue)
        {
            conditions[conditionCount++] = new FwpmFilterCondition0
            {
                FieldKey = s_conditionIpProtocol,
                MatchType = FwpMatchEqual,
                ConditionValue = CreateUint8Value(protocol.Value),
            };
        }

        if (destinationPortRange.HasValue)
        {
            if (destinationPortRange.Value.Low == destinationPortRange.Value.High)
            {
                conditions[conditionCount++] = new FwpmFilterCondition0
                {
                    FieldKey = s_conditionIpDestinationPort,
                    MatchType = FwpMatchEqual,
                    ConditionValue = CreateUint16Value(destinationPortRange.Value.Low),
                };
            }
            else
            {
                conditions[conditionCount++] = new FwpmFilterCondition0
                {
                    FieldKey = s_conditionIpDestinationPort,
                    MatchType = FwpMatchRange,
                    ConditionValue = CreatePointerValue(FwpDataTypeRange, (nint)(&portRangeStruct)),
                };
            }
        }

        return AddFilterCore(
            engineHandle,
            s_layerIngressVSwitchTransportV4,
            name,
            description,
            actionType,
            weight,
            conditions,
            (uint)conditionCount);
    }

    private unsafe ulong AddIpForwardFilter(
        nint engineHandle,
        string name,
        string description,
        uint actionType,
        byte weight,
        Ipv4Cidr sourceSubnet,
        Ipv4Cidr? destinationTarget)
    {
        FwpV4AddrAndMask sourceAddrMask = new()
        {
            Addr = sourceSubnet.Address,
            Mask = sourceSubnet.Mask,
        };

        FwpV4AddrAndMask destinationAddrMask = default;
        if (destinationTarget.HasValue)
        {
            destinationAddrMask = new FwpV4AddrAndMask
            {
                Addr = destinationTarget.Value.Address,
                Mask = destinationTarget.Value.Mask,
            };
        }

        FwpmFilterCondition0* conditions = stackalloc FwpmFilterCondition0[2];
        int conditionCount = 0;

        conditions[conditionCount++] = new FwpmFilterCondition0
        {
            FieldKey = s_conditionIpSourceAddress,
            MatchType = FwpMatchEqual,
            ConditionValue = CreatePointerValue(FwpDataTypeV4AddrMask, (nint)(&sourceAddrMask)),
        };

        if (destinationTarget.HasValue)
        {
            conditions[conditionCount++] = new FwpmFilterCondition0
            {
                FieldKey = s_conditionIpDestinationAddress,
                MatchType = FwpMatchEqual,
                ConditionValue = CreatePointerValue(FwpDataTypeV4AddrMask, (nint)(&destinationAddrMask)),
            };
        }

        return AddFilterCore(
            engineHandle,
            s_layerIpForwardV4,
            name,
            description,
            actionType,
            weight,
            conditions,
            (uint)conditionCount);
    }

    private unsafe ulong AddFilterCore(
        nint engineHandle,
        Guid layerKey,
        string name,
        string description,
        uint actionType,
        byte weight,
        FwpmFilterCondition0* conditions,
        uint conditionCount)
    {
        fixed (char* namePtr = name)
        fixed (char* descPtr = description)
        {
            var filter = new FwpmFilter0
            {
                FilterKey = Guid.NewGuid(),
                DisplayData = new FwpmDisplayData0
                {
                    Name = (nint)namePtr,
                    Description = (nint)descPtr,
                },
                Flags = FwpmFilterFlagNone,
                ProviderKey = nint.Zero,
                ProviderData = default,
                LayerKey = layerKey,
                SubLayerKey = _subLayerKey,
                Weight = CreateUint8Value(weight),
                NumFilterConditions = conditionCount,
                FilterCondition = (nint)conditions,
                Action = new FwpmAction0
                {
                    Type = actionType,
                    FilterTypeOrCalloutKey = Guid.Empty,
                },
                Context = default,
                Reserved = nint.Zero,
                FilterId = 0,
                EffectiveWeight = default,
            };

            uint status = NativeMethods.FwpmFilterAdd0(
                engineHandle,
                &filter,
                securityDescriptor: nint.Zero,
                out ulong filterId);

            ThrowIfWfpError(nameof(NativeMethods.FwpmFilterAdd0), status);
            return filterId;
        }
    }

    internal static bool IsIpv4CidrInRfc2544BenchmarkRange(uint networkAddress, int prefixLength)
    {
        // RFC 2544 198.18.0.0/15 is widely used by host TUN/Fake-IP proxies (Clash/Mihomo/sing-box).
        const uint rfc2544Network = 0xC612_0000u;
        const uint rfc2544Mask = 0xFFFE_0000u;
        return prefixLength >= 15 && (networkAddress & rfc2544Mask) == rfc2544Network;
    }

    internal static List<Ipv4Cidr> BuildBlockedForwardCidrs(
        IReadOnlyCollection<string>? hostIpv4Override,
        IReadOnlyCollection<string>? hostOnLinkIpv4SubnetsOverride = null,
        Ipv4Cidr? sandboxSubnet = null,
        Ipv4Cidr? gatewayHost = null)
    {
        var seen = new HashSet<Ipv4Cidr>();
        var result = new List<Ipv4Cidr>(s_privateAndLinkLocalCidrs.Length + 6);

        for (int i = 0; i < s_privateAndLinkLocalCidrs.Length; i++)
        {
            Ipv4Cidr cidr = s_privateAndLinkLocalCidrs[i];
            if (seen.Add(cidr))
            {
                result.Add(cidr);
            }
        }

        IReadOnlyCollection<string> hostAddresses = hostIpv4Override ?? HcnNetworkManager.DetectHostIpv4Addresses();
        foreach (string rawAddress in hostAddresses)
        {
            if (string.IsNullOrWhiteSpace(rawAddress) || !TryParseIpv4Cidr(rawAddress, out Ipv4Cidr parsed))
            {
                continue;
            }

            if (IsIpv4CidrCoveredByPrivateOrLinkLocal(parsed.Address, parsed.PrefixLength))
            {
                continue;
            }

            if (seen.Add(parsed))
            {
                result.Add(parsed);
            }
        }

        IReadOnlyCollection<string> onLinkSubnets = hostOnLinkIpv4SubnetsOverride
            ?? (hostIpv4Override is null ? HcnNetworkManager.DetectHostOnLinkIpv4Subnets() : []);
        foreach (string rawSubnet in onLinkSubnets)
        {
            if (string.IsNullOrWhiteSpace(rawSubnet) || !TryParseIpv4Cidr(rawSubnet, out Ipv4Cidr parsed))
            {
                continue;
            }

            if (IsIpv4CidrCoveredByPrivateOrLinkLocal(parsed.Address, parsed.PrefixLength)
                || IsIpv4CidrInRfc2544BenchmarkRange(parsed.Address, parsed.PrefixLength))
            {
                continue;
            }

            if ((sandboxSubnet.HasValue && CidrsOverlap(parsed, sandboxSubnet.Value))
                || (gatewayHost.HasValue && CidrsOverlap(parsed, gatewayHost.Value)))
            {
                continue;
            }

            if (seen.Add(parsed))
            {
                result.Add(parsed);
            }
        }

        return result;
    }

    private static List<ParsedWhitelistEntry> ParseWhitelistRules(IReadOnlyList<NetworkWhitelistRule>? rules)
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

    private static long CountExpandedFiltersForParsedEntries(List<ParsedWhitelistEntry> entries)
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

    private static bool TryParseIpv4HostAddress(string rawAddress, out Ipv4Cidr hostCidr)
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
        for (int i = 0; i < s_privateAndLinkLocalCidrs.Length; i++)
        {
            Ipv4Cidr privateRange = s_privateAndLinkLocalCidrs[i];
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

    private static bool CidrsOverlap(Ipv4Cidr a, Ipv4Cidr b)
    {
        uint sharedMask = a.PrefixLength <= b.PrefixLength ? a.Mask : b.Mask;
        return (a.Address & sharedMask) == (b.Address & sharedMask);
    }

    private static string FormatIpv4Cidr(Ipv4Cidr cidr)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, cidr.Address);
        var address = new IPAddress(bytes);
        return string.Create(CultureInfo.InvariantCulture, $"{address}/{cidr.PrefixLength}");
    }

    private static FwpValue0 CreateUint8Value(byte value)
    {
        return new FwpValue0
        {
            Type = FwpDataTypeUint8,
            Value = new FwpValueUnion { Uint8 = value },
        };
    }

    private static FwpValue0 CreateUint16Value(ushort value)
    {
        return new FwpValue0
        {
            Type = FwpDataTypeUint16,
            Value = new FwpValueUnion { Uint16 = value },
        };
    }

    private static FwpValue0 CreatePointerValue(uint dataType, nint pointer)
    {
        return new FwpValue0
        {
            Type = dataType,
            Value = new FwpValueUnion { Pointer = pointer },
        };
    }

    private static void ThrowIfWfpError(string operationName, uint status)
    {
        if (status != ErrorSuccess)
        {
            throw new WfpOperationException(operationName, status);
        }
    }

    internal readonly record struct Ipv4Cidr(uint Address, uint Mask, int PrefixLength);

    private readonly record struct TrackedWfpFilter(Guid EndpointId, bool IsHostInboundLayer);

    private readonly record struct PortRange(ushort Low, ushort High);

    private sealed record ParsedWhitelistEntry(
        string RuleLabel,
        IReadOnlyList<Ipv4Cidr> Targets,
        IReadOnlyList<byte?> Protocols,
        IReadOnlyList<PortRange> PortRanges);

    private sealed class SafeWfpEngineHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        internal SafeWfpEngineHandle(nint handle)
            : base(ownsHandle: true)
        {
            SetHandle(handle);
        }

        protected override bool ReleaseHandle()
        {
            return NativeMethods.FwpmEngineClose0(handle) == ErrorSuccess;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmDisplayData0
    {
        public nint Name;
        public nint Description;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpByteBlob
    {
        public uint Size;
        public nint Data;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpV4AddrAndMask
    {
        public uint Addr;
        public uint Mask;
    }

    [StructLayout(LayoutKind.Explicit)]
    private struct FwpValueUnion
    {
        [FieldOffset(0)]
        public byte Uint8;

        [FieldOffset(0)]
        public ushort Uint16;

        [FieldOffset(0)]
        public uint Uint32;

        [FieldOffset(0)]
        public nint Pointer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpValue0
    {
        public uint Type;
        public FwpValueUnion Value;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpRange0
    {
        public FwpValue0 ValueLow;
        public FwpValue0 ValueHigh;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmSession0
    {
        public Guid SessionKey;
        public FwpmDisplayData0 DisplayData;
        public uint Flags;
        public uint TxnWaitTimeoutInMSec;
        public uint ProcessId;
        public nint Sid;
        public nint Username;
        public int KernelMode;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmSubLayer0
    {
        public Guid SubLayerKey;
        public FwpmDisplayData0 DisplayData;
        public uint Flags;
        public nint ProviderKey;
        public FwpByteBlob ProviderData;
        public ushort Weight;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmAction0
    {
        public uint Type;
        public Guid FilterTypeOrCalloutKey;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmFilterCondition0
    {
        public Guid FieldKey;
        public uint MatchType;
        public FwpValue0 ConditionValue;
    }

    [StructLayout(LayoutKind.Explicit)]
    private struct FwpmFilterContextUnion
    {
        [FieldOffset(0)]
        public ulong RawContext;

        [FieldOffset(0)]
        public Guid ProviderContextKey;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmFilter0
    {
        public Guid FilterKey;
        public FwpmDisplayData0 DisplayData;
        public uint Flags;
        public nint ProviderKey;
        public FwpByteBlob ProviderData;
        public Guid LayerKey;
        public Guid SubLayerKey;
        public FwpValue0 Weight;
        public uint NumFilterConditions;
        public nint FilterCondition;
        public FwpmAction0 Action;
        public FwpmFilterContextUnion Context;
        public nint Reserved;
        public ulong FilterId;
        public FwpValue0 EffectiveWeight;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpFileTime
    {
        public uint LowDateTime;
        public uint HighDateTime;
    }

    [StructLayout(LayoutKind.Explicit, Size = 16)]
    private unsafe struct FwpAddrUnion
    {
        [FieldOffset(0)]
        public uint AddrV4;

        [FieldOffset(0)]
        public fixed byte AddrV6[16];
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmNetEventSubscription0
    {
        public nint EnumTemplate;
        public uint Flags;
        public Guid SessionKey;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmNetEventHeader3
    {
        public FwpFileTime TimeStamp;
        public uint Flags;
        public uint IpVersion;
        public byte IpProtocol;
        public FwpAddrUnion LocalAddr;
        public FwpAddrUnion RemoteAddr;
        public ushort LocalPort;
        public ushort RemotePort;
        public uint ScopeId;
        public FwpByteBlob AppId;
        public nint UserId;
        public uint AddressFamily;
        public nint PackageSid;
        public nint EnterpriseId;
        public ulong PolicyFlags;
        public FwpByteBlob EffectiveName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmNetEventClassifyDrop2
    {
        public ulong FilterId;
        public ushort LayerId;
        public uint ReauthReason;
        public uint OriginalProfile;
        public uint CurrentProfile;
        public uint MsFwpDirection;
        public int IsLoopback;
        public FwpByteBlob VSwitchId;
        public uint VSwitchSourcePort;
        public uint VSwitchDestinationPort;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmNetEvent5
    {
        public FwpmNetEventHeader3 Header;
        public uint Type;
        public nint EventData;
    }

    private static partial class NativeMethods
    {
        private const string FwpuclntDll = "fwpuclnt.dll";

        [LibraryImport(FwpuclntDll, EntryPoint = "FwpmEngineOpen0")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static unsafe partial uint FwpmEngineOpen0(
            char* serverName,
            uint authnService,
            nint authIdentity,
            FwpmSession0* session,
            out nint engineHandle);

        [LibraryImport(FwpuclntDll, EntryPoint = "FwpmEngineClose0")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial uint FwpmEngineClose0(nint engineHandle);

        [LibraryImport(FwpuclntDll, EntryPoint = "FwpmEngineSetOption0")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static unsafe partial uint FwpmEngineSetOption0(
            nint engineHandle,
            uint option,
            FwpValue0* newValue);

        [LibraryImport(FwpuclntDll, EntryPoint = "FwpmNetEventSubscribe4")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static unsafe partial uint FwpmNetEventSubscribe4(
            nint engineHandle,
            FwpmNetEventSubscription0* subscription,
            delegate* unmanaged[Stdcall]<nint, FwpmNetEvent5*, void> callback,
            nint context,
            out nint eventsHandle);

        [LibraryImport(FwpuclntDll, EntryPoint = "FwpmNetEventUnsubscribe0")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial uint FwpmNetEventUnsubscribe0(
            nint engineHandle,
            nint eventsHandle);

        [LibraryImport(FwpuclntDll, EntryPoint = "FwpmSubLayerAdd0")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static unsafe partial uint FwpmSubLayerAdd0(
            nint engineHandle,
            FwpmSubLayer0* subLayer,
            nint securityDescriptor);

        [LibraryImport(FwpuclntDll, EntryPoint = "FwpmSubLayerDeleteByKey0")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static unsafe partial uint FwpmSubLayerDeleteByKey0(
            nint engineHandle,
            Guid* key);

        [LibraryImport(FwpuclntDll, EntryPoint = "FwpmTransactionBegin0")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial uint FwpmTransactionBegin0(
            nint engineHandle,
            uint flags);

        [LibraryImport(FwpuclntDll, EntryPoint = "FwpmTransactionCommit0")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial uint FwpmTransactionCommit0(nint engineHandle);

        [LibraryImport(FwpuclntDll, EntryPoint = "FwpmTransactionAbort0")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial uint FwpmTransactionAbort0(nint engineHandle);

        [LibraryImport(FwpuclntDll, EntryPoint = "FwpmFilterAdd0")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static unsafe partial uint FwpmFilterAdd0(
            nint engineHandle,
            FwpmFilter0* filter,
            nint securityDescriptor,
            out ulong filterId);

        [LibraryImport(FwpuclntDll, EntryPoint = "FwpmFilterDeleteById0")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial uint FwpmFilterDeleteById0(
            nint engineHandle,
            ulong filterId);

        [LibraryImport(FwpuclntDll, EntryPoint = "FwpmFilterGetById0")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static unsafe partial uint FwpmFilterGetById0(
            nint engineHandle,
            ulong filterId,
            out nint filter);

        [LibraryImport(FwpuclntDll, EntryPoint = "FwpmFilterCreateEnumHandle0")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial uint FwpmFilterCreateEnumHandle0(
            nint engineHandle,
            nint enumTemplate,
            out nint enumHandle);

        [LibraryImport(FwpuclntDll, EntryPoint = "FwpmFilterEnum0")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial uint FwpmFilterEnum0(
            nint engineHandle,
            nint enumHandle,
            uint numEntriesRequested,
            out nint entries,
            out uint numEntriesReturned);

        [LibraryImport(FwpuclntDll, EntryPoint = "FwpmFilterDestroyEnumHandle0")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial uint FwpmFilterDestroyEnumHandle0(
            nint engineHandle,
            nint enumHandle);

        [LibraryImport(FwpuclntDll, EntryPoint = "FwpmFreeMemory0")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static unsafe partial void FwpmFreeMemory0(nint* memory);
    }
}
