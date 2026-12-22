using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Networking;

public sealed record HcnEndpointAllocation(
    Guid EndpointId,
    Guid NetworkId,
    string EndpointName,
    NetworkIsolationMode Mode);

public sealed class HcnNetworkManager : IDisposable
{
    public const string SandvisorOwner = "Sandvisor";
    public const string NatNetworkName = "Sandvisor-NAT";
    public const string NatNetworkNamePrefix = "Sandvisor-NAT-";
    public const string TransparentNetworkNamePrefix = "Sandvisor-Transparent-";
    public const string NatSubnetPrefix = "172.28.0.0/20";
    public const string NatGatewayAddress = "172.28.0.1";

    public const ushort PriorityAllowGatewayServices = 100;
    public const ushort PriorityWhitelistBase = 150;
    public const ushort PriorityWhitelistMax = 199;
    public const ushort PriorityBlockPrivateAndHost = 200;
    public const ushort PriorityBlockIpv6Private = 201;
    public const ushort PriorityAllowInternet = 1000;
    public const string Ipv6BlockedPrivateAndLinkLocalPrefixes = "fe80::/10,fc00::/7,64:ff9b::/96";

    private const uint ProtocolTcp = 6;
    private const uint ProtocolUdp = 17;
    private static readonly TimeSpan s_hostAddressRefreshDebounce = TimeSpan.FromMilliseconds(1500);

    private static readonly SchemaVersion s_hcnSchemaVersion = new(2, 0);
    private static readonly string s_defaultQueryJson =
        JsonSerializer.Serialize(new HcnQuery(s_hcnSchemaVersion), HcnJsonContext.Default.HcnQuery);

    private static readonly string[] s_rfc1918AndLinkLocalPrefixes =
    [
        "10.0.0.0/8",
        "100.64.0.0/10",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
    ];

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

    private readonly SemaphoreSlim _networkLock = new(1, 1);
    private readonly ConcurrentDictionary<Guid, ManagedEndpointState> _managedEndpoints = new();
    private readonly WfpIsolationManager _wfpIsolation;
    private readonly string _ownerName;
    private readonly Lock _addressRefreshLock = new();
    private readonly IDiagnosticSink? _diagnosticSink;
    private CancellationTokenSource? _addressRefreshCts;
    private string? _lastHostIpFingerprint;
    private int _networkChangeSubscribed;
    private int _disposed;

    private bool IsDisposed => Volatile.Read(ref _disposed) != 0;

    public HcnNetworkManager(
        string ownerName = SandvisorOwner,
        Guid? wfpSubLayerKey = null,
        IDiagnosticSink? diagnosticSink = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ownerName);
        _ownerName = ownerName;
        _diagnosticSink = diagnosticSink;
        _wfpIsolation = new WfpIsolationManager(wfpSubLayerKey);
    }

    public IReadOnlyList<string> EnumerateNetworkSummariesBestEffort()
    {
        try
        {
            string idsJson = ComputeNetwork.EnumerateNetworks(s_defaultQueryJson);
            Guid[] networkIds = JsonSerializer.Deserialize(idsJson, HcnJsonContext.Default.GuidArray) ?? [];
            if (networkIds.Length == 0)
            {
                return [];
            }

            var summaries = new List<string>(networkIds.Length);
            for (int i = 0; i < networkIds.Length; i++)
            {
                Guid id = networkIds[i];
                try
                {
                    using SafeHcnNetworkHandle handle = ComputeNetwork.OpenNetwork(id);
                    string propsJson = ComputeNetwork.QueryNetworkProperties(handle, s_defaultQueryJson);
                    HcnNetworkProperties? props = JsonSerializer.Deserialize(
                        propsJson,
                        HcnJsonContext.Default.HcnNetworkProperties);
                    string name = props?.Name ?? "unnamed";
                    string type = props?.Type ?? "unknown";
                    summaries.Add(string.Create(CultureInfo.InvariantCulture, $"{id:D} | name={name} | type={type}"));
                }
                catch (HcnOperationException)
                {
                    summaries.Add(string.Create(CultureInfo.InvariantCulture, $"{id:D} | (properties unavailable)"));
                }
            }

            return summaries;
        }
        catch (Exception ex) when (ex is HcnOperationException
            or UnauthorizedAccessException
            or Win32Exception
            or DllNotFoundException
            or EntryPointNotFoundException
            or BadImageFormatException)
        {
            return [$"HCN enumeration unavailable: {ex.Message}"];
        }
    }

    public async Task<HcnEndpointAllocation?> CreateEndpointAsync(
        string sandboxId,
        NetworkProfileConfig networkConfig,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);
        ArgumentNullException.ThrowIfNull(networkConfig);

        if (networkConfig.Mode is NetworkIsolationMode.AirGapped or NetworkIsolationMode.VpnTunnel)
        {
            return null;
        }

        bool isPerSandboxNetwork;
        Guid networkId;
        switch (networkConfig.Mode)
        {
            case NetworkIsolationMode.InternetOnly:
            case NetworkIsolationMode.StandardNat:
                isPerSandboxNetwork = true;
                networkId = await CreateDedicatedNatNetworkAsync(sandboxId, cancellationToken)
                    .ConfigureAwait(false);
                break;

            case NetworkIsolationMode.Transparent:
                isPerSandboxNetwork = false;
                networkId = await EnsureTransparentNetworkAsync(networkConfig.ExternalAdapterName, cancellationToken)
                    .ConfigureAwait(false);
                break;

            default:
                throw new ArgumentOutOfRangeException(
                    nameof(networkConfig),
                    networkConfig.Mode,
                    "Unsupported network isolation mode.");
        }

        try
        {
            return await Task.Run(
                () => CreateEndpointCore(sandboxId, networkId, networkConfig, isPerSandboxNetwork),
                cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            if (isPerSandboxNetwork)
            {
                await DeleteNetworkWithLockAsync(networkId, CancellationToken.None).ConfigureAwait(false);
            }

            throw;
        }
    }

    public async Task UpdateEndpointAclAsync(
        Guid endpointId,
        NetworkProfileConfig networkConfig,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        ArgumentNullException.ThrowIfNull(networkConfig);

        if (endpointId == Guid.Empty)
        {
            throw new ArgumentException("Endpoint ID must be a non-empty GUID.", nameof(endpointId));
        }

        if (networkConfig.Mode == NetworkIsolationMode.AirGapped)
        {
            throw new InvalidOperationException(
                "Cannot update HCN endpoint ACLs for AirGapped mode. AirGapped sandboxes do not attach a virtual network adapter and require a restart to switch modes.");
        }

        await Task.Run(
            () =>
            {
                using SafeHcnEndpointHandle endpointHandle = ComputeNetwork.OpenEndpoint(endpointId);

                string? liveSubnet = null;
                string? liveGateway = null;
                if (networkConfig.Mode is NetworkIsolationMode.InternetOnly or NetworkIsolationMode.StandardNat)
                {
                    if (_managedEndpoints.TryGetValue(endpointId, out ManagedEndpointState? tracked)
                        && !string.IsNullOrWhiteSpace(tracked.SubnetPrefix)
                        && !string.IsNullOrWhiteSpace(tracked.GatewayAddress))
                    {
                        liveSubnet = tracked.SubnetPrefix;
                        liveGateway = tracked.GatewayAddress;
                    }
                    else
                    {
                        (liveSubnet, liveGateway) = ResolveLiveEndpointIpv4Topology(endpointHandle, endpointId);
                    }
                }

                IReadOnlyList<HcnEndpointPolicy> policies = networkConfig.Mode == NetworkIsolationMode.Transparent
                    ? []
                    : BuildEndpointPolicies(networkConfig, gatewayAddressOverride: liveGateway);

                var modifyRequest = new HcnModifyEndpointPoliciesRequest(
                    ResourceType: "Policy",
                    RequestType: "Update",
                    Settings: new HcnEndpointPolicyList(policies));

                string requestJson = JsonSerializer.Serialize(
                    modifyRequest,
                    HcnJsonContext.Default.HcnModifyEndpointPoliciesRequest);

                if (_diagnosticSink?.IsEnabled(DiagnosticLogSeverity.Debug) == true)
                {
                    _diagnosticSink.LogDebug(
                        "HcnNetworkManager",
                        string.Create(
                            CultureInfo.InvariantCulture,
                            $"UpdateEndpointAcl endpoint={endpointId:D} mode={networkConfig.Mode} json={DiagnosticExceptionFormatter.TruncateSingleLine(requestJson, 2048)}"));
                }

                ComputeNetwork.ModifyEndpoint(endpointHandle, requestJson);

                if (networkConfig.Mode is NetworkIsolationMode.InternetOnly or NetworkIsolationMode.StandardNat)
                {
                    _wfpIsolation.ApplySandboxPolicy(
                        endpointId,
                        liveSubnet!,
                        liveGateway!,
                        networkConfig);

                    EnsureHostAddressChangeSubscribed();
                    _managedEndpoints.AddOrUpdate(
                        endpointId,
                        _ => new ManagedEndpointState(Guid.Empty, liveSubnet, liveGateway, IsPerSandboxNetwork: false, networkConfig),
                        (_, existing) => existing with
                        {
                            SubnetPrefix = liveSubnet ?? existing.SubnetPrefix,
                            GatewayAddress = liveGateway ?? existing.GatewayAddress,
                            NetworkConfig = networkConfig,
                        });
                }
                else
                {
                    _wfpIsolation.RemoveSandboxPolicy(endpointId);
                    if (_managedEndpoints.TryGetValue(endpointId, out ManagedEndpointState? existing))
                    {
                        _managedEndpoints[endpointId] = existing with { NetworkConfig = networkConfig };
                    }
                }
            },
            cancellationToken).ConfigureAwait(false);
    }

    public async Task DeleteEndpointAsync(
        Guid endpointId,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);

        if (endpointId == Guid.Empty)
        {
            return;
        }

        Guid? dedicatedNetworkId = await Task.Run(
            () => DeleteEndpointCore(endpointId),
            cancellationToken).ConfigureAwait(false);

        if (dedicatedNetworkId.HasValue)
        {
            await DeleteNetworkWithLockAsync(dedicatedNetworkId.Value, cancellationToken).ConfigureAwait(false);
        }
    }

    public IReadOnlyList<ulong> GetActiveWfpFilterIds(Guid endpointId)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        return _wfpIsolation.GetActiveFilterIds(endpointId);
    }

    public bool IsWfpFilterActiveInKernel(ulong filterId)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        return _wfpIsolation.IsFilterActiveInKernel(filterId);
    }

    public async Task<IReadOnlyList<HcnNetworkProperties>> EnumerateSandvisorNetworksAsync(
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);

        return await Task.Run(
            EnumerateSandvisorNetworksCore,
            cancellationToken).ConfigureAwait(false);
    }

    public async Task CleanupAllSandvisorNetworksAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);

        await _networkLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await Task.Run(CleanupAllSandvisorNetworksCore, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _networkLock.Release();
        }
    }

    public static IReadOnlyList<HcnAclPolicyDocument> BuildAclPolicies(
        NetworkProfileConfig networkConfig,
        IReadOnlyCollection<string>? hostIpv4AddressesOverride = null,
        string? gatewayAddressOverride = null,
        IReadOnlyCollection<string>? hostIpv6AddressesOverride = null)
    {
        ArgumentNullException.ThrowIfNull(networkConfig);

        if (networkConfig.Mode is NetworkIsolationMode.AirGapped
            or NetworkIsolationMode.Transparent
            or NetworkIsolationMode.VpnTunnel)
        {
            return [];
        }

        string gatewayAddress = string.IsNullOrWhiteSpace(gatewayAddressOverride)
            ? NatGatewayAddress
            : gatewayAddressOverride.Trim();

        var policies = new List<HcnAclPolicyDocument>();

        // Priority 100: Allow guest DNS (UDP/TCP 53) and DHCP (UDP 67/68) to the Sandvisor-NAT gateway.
        policies.Add(
            new HcnAclPolicyDocument(
                Type: "ACL",
                Settings: new HcnAclPolicySettings(
                    Id: "sandvisor-allow-gateway-dns",
                    Action: "Allow",
                    Direction: "Out",
                    RuleType: "Switch",
                    Priority: PriorityAllowGatewayServices,
                    Protocols: "6,17",
                    RemoteAddresses: $"{gatewayAddress}/32",
                    RemotePorts: "53")));

        policies.Add(
            new HcnAclPolicyDocument(
                Type: "ACL",
                Settings: new HcnAclPolicySettings(
                    Id: "sandvisor-allow-gateway-dhcp",
                    Action: "Allow",
                    Direction: "Out",
                    RuleType: "Switch",
                    Priority: PriorityAllowGatewayServices,
                    Protocols: "17",
                    RemoteAddresses: $"{gatewayAddress}/32,255.255.255.255/32",
                    RemotePorts: "67,68")));

        // Priority 150-199: User-configured StandardNat whitelist Allow rules (higher priority than Priority 200 block).
        if (networkConfig.Mode == NetworkIsolationMode.StandardNat
            && networkConfig.WhitelistRules is { Count: > 0 } whitelistRules)
        {
            for (int index = 0; index < whitelistRules.Count; index++)
            {
                NetworkWhitelistRule rule = whitelistRules[index];
                if (string.IsNullOrWhiteSpace(rule.RemoteAddressPrefix))
                {
                    continue;
                }

                ushort priority = (ushort)Math.Min(PriorityWhitelistMax, PriorityWhitelistBase + index);
                string ruleId = string.IsNullOrWhiteSpace(rule.Id)
                    ? string.Create(CultureInfo.InvariantCulture, $"sandvisor-whitelist-{index}")
                    : $"sandvisor-whitelist-{rule.Id}";

                policies.Add(
                    new HcnAclPolicyDocument(
                        Type: "ACL",
                        Settings: new HcnAclPolicySettings(
                            Id: ruleId,
                            Action: "Allow",
                            Direction: "Out",
                            RuleType: "Switch",
                            Priority: priority,
                            Protocols: NormalizeAclProtocol(rule.Protocol),
                            RemoteAddresses: NormalizeAddressPrefix(rule.RemoteAddressPrefix),
                            RemotePorts: NormalizePortSpecification(rule.RemotePorts))));
            }
        }

        // Priority 200: Block outbound access to RFC1918 private networks, link-local, and all detected host IPv4 addresses.
        string blockedAddresses = BuildBlockedPrivateAndHostAddressList(hostIpv4AddressesOverride);
        policies.Add(
            new HcnAclPolicyDocument(
                Type: "ACL",
                Settings: new HcnAclPolicySettings(
                    Id: "sandvisor-block-private-and-host",
                    Action: "Block",
                    Direction: "Out",
                    RuleType: "Switch",
                    Priority: PriorityBlockPrivateAndHost,
                    Protocols: null,
                    RemoteAddresses: blockedAddresses)));

        // Priority 201: Block outbound IPv6 link-local, ULA, NAT64, and host IPv6 addresses so guests
        // cannot bypass IPv4 host/LAN isolation over IPv6.
        string blockedIpv6Addresses = BuildBlockedIpv6AddressList(hostIpv6AddressesOverride);
        policies.Add(
            new HcnAclPolicyDocument(
                Type: "ACL",
                Settings: new HcnAclPolicySettings(
                    Id: "sandvisor-block-ipv6-private",
                    Action: "Block",
                    Direction: "Out",
                    RuleType: "Switch",
                    Priority: PriorityBlockIpv6Private,
                    Protocols: null,
                    RemoteAddresses: blockedIpv6Addresses)));

        // Priority 1000: Allow remaining outbound public internet traffic.
        policies.Add(
            new HcnAclPolicyDocument(
                Type: "ACL",
                Settings: new HcnAclPolicySettings(
                    Id: "sandvisor-allow-internet-out",
                    Action: "Allow",
                    Direction: "Out",
                    RuleType: "Switch",
                    Priority: PriorityAllowInternet,
                    Protocols: null,
                    RemoteAddresses: "0.0.0.0/0")));

        return policies;
    }

    public static IReadOnlyList<HcnEndpointPolicy> BuildEndpointPolicies(
        NetworkProfileConfig networkConfig,
        IReadOnlyCollection<string>? hostIpv4AddressesOverride = null,
        string? gatewayAddressOverride = null,
        IReadOnlyCollection<string>? hostIpv6AddressesOverride = null)
    {
        ArgumentNullException.ThrowIfNull(networkConfig);

        if (networkConfig.Mode is NetworkIsolationMode.AirGapped
            or NetworkIsolationMode.Transparent
            or NetworkIsolationMode.VpnTunnel)
        {
            return [];
        }

        var endpointPolicies = new List<HcnEndpointPolicy>();

        IReadOnlyList<HcnAclPolicyDocument> aclPolicies = BuildAclPolicies(
            networkConfig,
            hostIpv4AddressesOverride: hostIpv4AddressesOverride,
            gatewayAddressOverride: gatewayAddressOverride,
            hostIpv6AddressesOverride: hostIpv6AddressesOverride);
        foreach (HcnAclPolicyDocument aclPolicy in aclPolicies)
        {
            JsonElement settingsElement = JsonSerializer.SerializeToElement(
                aclPolicy.Settings,
                HcnJsonContext.Default.HcnAclPolicySettings);
            endpointPolicies.Add(new HcnEndpointPolicy(aclPolicy.Type, settingsElement));
        }

        if (networkConfig.Mode == NetworkIsolationMode.StandardNat
            && networkConfig.PortMappings is { Count: > 0 } portMappings)
        {
            foreach (PortMappingRule mapping in portMappings)
            {
                uint protocolNumber = ParsePortMappingProtocol(mapping.Protocol);
                var portMappingSettings = new HcnPortMappingPolicySettings(
                    Protocol: protocolNumber,
                    InternalPort: mapping.InternalPort,
                    ExternalPort: mapping.ExternalPort,
                    Flags: 0);

                JsonElement settingsElement = JsonSerializer.SerializeToElement(
                    portMappingSettings,
                    HcnJsonContext.Default.HcnPortMappingPolicySettings);
                endpointPolicies.Add(new HcnEndpointPolicy("PortMapping", settingsElement));
            }
        }

        return endpointPolicies;
    }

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

    public int CleanupOrphanedWfpFilters()
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        return _wfpIsolation.CleanupOrphanedFilters();
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        CancellationTokenSource? pendingRefresh;
        lock (_addressRefreshLock)
        {
            if (_networkChangeSubscribed != 0)
            {
                _networkChangeSubscribed = 0;
                NetworkChange.NetworkAddressChanged -= OnHostNetworkAddressChanged;
            }

            pendingRefresh = _addressRefreshCts;
            _addressRefreshCts = null;
        }

        DisposeCancellationSourceBestEffort(pendingRefresh);

        _wfpIsolation.Dispose();
        _managedEndpoints.Clear();
        _networkLock.Dispose();
    }

    internal void TrackManagedEndpointForTesting(Guid endpointId, NetworkProfileConfig networkConfig)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        ArgumentNullException.ThrowIfNull(networkConfig);
        _managedEndpoints[endpointId] = new ManagedEndpointState(
            Guid.Empty,
            NatSubnetPrefix,
            NatGatewayAddress,
            IsPerSandboxNetwork: false,
            networkConfig);
    }

    internal void TriggerHostNetworkAddressChangedForTesting() =>
        OnHostNetworkAddressChanged(null, EventArgs.Empty);

    private void EnsureHostAddressChangeSubscribed()
    {
        if (IsDisposed || Volatile.Read(ref _networkChangeSubscribed) != 0)
        {
            return;
        }

        string initialFingerprint = ComputeHostIpFingerprint();
        lock (_addressRefreshLock)
        {
            if (IsDisposed || _networkChangeSubscribed != 0)
            {
                return;
            }

            _lastHostIpFingerprint = initialFingerprint;
            NetworkChange.NetworkAddressChanged += OnHostNetworkAddressChanged;
            Volatile.Write(ref _networkChangeSubscribed, 1);
        }
    }

    private void OnHostNetworkAddressChanged(object? sender, EventArgs e)
    {
        try
        {
            if (IsDisposed || _managedEndpoints.IsEmpty)
            {
                return;
            }

            CancellationTokenSource? previous;
            CancellationToken nextToken;
            lock (_addressRefreshLock)
            {
                if (IsDisposed)
                {
                    return;
                }

                previous = _addressRefreshCts;
                var next = new CancellationTokenSource();
                _addressRefreshCts = next;
                nextToken = next.Token;
            }

            DisposeCancellationSourceBestEffort(previous);

            if (nextToken.IsCancellationRequested)
            {
                return;
            }

            _ = RefreshManagedEndpointsAfterHostAddressChangeAsync(nextToken);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _diagnosticSink?.LogWarning(
                "HcnNetworkManager",
                "Unhandled error while scheduling host IP address refresh.",
                ex);
        }
    }

    private static void DisposeCancellationSourceBestEffort(CancellationTokenSource? cts)
    {
        if (cts is null)
        {
            return;
        }

        try
        {
            cts.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Already disposed concurrently.
        }
        finally
        {
            cts.Dispose();
        }
    }

    private async Task RefreshManagedEndpointsAfterHostAddressChangeAsync(CancellationToken cancellationToken)
    {
        try
        {
            await Task.Delay(s_hostAddressRefreshDebounce, cancellationToken).ConfigureAwait(false);
            if (IsDisposed || cancellationToken.IsCancellationRequested)
            {
                return;
            }

            string currentFingerprint = ComputeHostIpFingerprint();
            lock (_addressRefreshLock)
            {
                if (string.Equals(_lastHostIpFingerprint, currentFingerprint, StringComparison.Ordinal))
                {
                    return;
                }
            }

            bool allRefreshed = true;
            foreach (KeyValuePair<Guid, ManagedEndpointState> entry in _managedEndpoints)
            {
                if (IsDisposed || cancellationToken.IsCancellationRequested)
                {
                    return;
                }

                NetworkProfileConfig? config = entry.Value.NetworkConfig;
                if (config is null || config.Mode is not (NetworkIsolationMode.InternetOnly or NetworkIsolationMode.StandardNat))
                {
                    continue;
                }

                try
                {
                    await UpdateEndpointAclAsync(entry.Key, config, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                catch (Exception ex) when (ex is HcnOperationException
                    or WfpOperationException
                    or ObjectDisposedException)
                {
                    // If the endpoint is still tracked, keep the fingerprint uncommitted so a later
                    // refresh retries; if it was concurrently removed, ignore cleanly.
                    if (_managedEndpoints.ContainsKey(entry.Key))
                    {
                        allRefreshed = false;
                    }
                }
            }

            if (allRefreshed && !IsDisposed && !cancellationToken.IsCancellationRequested)
            {
                lock (_addressRefreshLock)
                {
                    _lastHostIpFingerprint = currentFingerprint;
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Debounced by newer network change or manager disposal.
        }
        catch (ObjectDisposedException)
        {
            // Manager disposed concurrently.
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _diagnosticSink?.LogWarning(
                "HcnNetworkManager",
                "Host network address refresh failed unexpectedly.",
                ex);
        }
    }

    private static string ComputeHostIpFingerprint()
    {
        string v4 = string.Join(',', DetectHostIpv4Addresses());
        string v6 = string.Join(',', DetectHostIpv6Addresses());
        return $"{v4}|{v6}";
    }

    private async Task<Guid> CreateDedicatedNatNetworkAsync(
        string sandboxId,
        CancellationToken cancellationToken)
    {
        await _networkLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await Task.Run(
                () => CreateDedicatedNatNetworkCore(sandboxId),
                cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _networkLock.Release();
        }
    }

    private async Task<Guid> EnsureTransparentNetworkAsync(
        string? externalAdapterName,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(externalAdapterName))
        {
            throw new ArgumentException(
                "ExternalAdapterName must be specified when using Transparent network mode.",
                nameof(externalAdapterName));
        }

        string trimmedAdapterName = externalAdapterName.Trim();

        await _networkLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await Task.Run(
                () => EnsureTransparentNetworkCore(trimmedAdapterName),
                cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _networkLock.Release();
        }
    }

    private async Task DeleteNetworkWithLockAsync(
        Guid networkId,
        CancellationToken cancellationToken = default)
    {
        await _networkLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await Task.Run(() => DeleteNetworkIfExists(networkId), cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _networkLock.Release();
        }
    }

    private Guid CreateDedicatedNatNetworkCore(string sandboxId)
    {
        Guid networkId = Guid.NewGuid();
        string networkName = $"{NatNetworkNamePrefix}{sandboxId}-{networkId.ToString("N")[..8]}";

        var networkDocument = new HcnNetworkDocument(
            SchemaVersion: s_hcnSchemaVersion,
            Name: networkName,
            Type: "ICS",
            Flags: HcnNetworkFlags.EnableDnsProxy | HcnNetworkFlags.EnableDhcpServer | HcnNetworkFlags.EnableNonPersistent,
            Ipams: null,
            Dns: null,
            Policies: null,
            Owner: _ownerName);

        string settingsJson = JsonSerializer.Serialize(networkDocument, HcnJsonContext.Default.HcnNetworkDocument);
        using SafeHcnNetworkHandle handle = ComputeNetwork.CreateNetwork(networkId, settingsJson);
        return networkId;
    }

    private Guid EnsureTransparentNetworkCore(string externalAdapterName)
    {
        string networkName = $"{TransparentNetworkNamePrefix}{externalAdapterName}";
        Guid? existingId = FindNetworkByNameAndType(networkName, expectedType: "Transparent");
        if (existingId.HasValue)
        {
            return existingId.Value;
        }

        Guid networkId = Guid.NewGuid();
        var networkDocument = new HcnNetworkDocument(
            SchemaVersion: s_hcnSchemaVersion,
            Name: networkName,
            Type: "Transparent",
            Flags: HcnNetworkFlags.None,
            Ipams: null,
            Dns: null,
            Policies:
            [
                new HcnNetworkPolicy(
                    Type: "NetAdapterName",
                    Settings: new HcnNetAdapterNamePolicySettings(externalAdapterName)),
            ],
            Owner: _ownerName);

        string settingsJson = JsonSerializer.Serialize(networkDocument, HcnJsonContext.Default.HcnNetworkDocument);
        try
        {
            using SafeHcnNetworkHandle handle = ComputeNetwork.CreateNetwork(networkId, settingsJson);
            return networkId;
        }
        catch (HcnOperationException ex)
        {
            _diagnosticSink?.LogWarning(
                "HcnNetworkManager",
                $"Failed to create Transparent HCN network on adapter '{externalAdapterName}' (HRESULT=0x{ex.HResult:X8}).",
                ex);
            throw new InvalidOperationException(
                Sandvisor.Core.Localization.SandvisorLocalizer.Format(
                    "ServiceErr.TransparentNetworkUnavailable",
                    externalAdapterName),
                ex);
        }
    }

    private HcnEndpointAllocation CreateEndpointCore(
        string sandboxId,
        Guid networkId,
        NetworkProfileConfig networkConfig,
        bool isPerSandboxNetwork)
    {
        Guid endpointId = Guid.NewGuid();
        string endpointName = $"Sandvisor-EP-{sandboxId}-{endpointId.ToString("N")}";
        uint endpointFlags = networkConfig.Mode == NetworkIsolationMode.Transparent
            ? HcnEndpointFlags.None
            : HcnEndpointFlags.DisableInterComputeCommunication;

        using SafeHcnNetworkHandle networkHandle = ComputeNetwork.OpenNetwork(networkId);
        (string SubnetPrefix, string GatewayAddress)? topology = TryResolveIpv4NetworkTopology(networkHandle);
        if (networkConfig.Mode is NetworkIsolationMode.InternetOnly or NetworkIsolationMode.StandardNat
            && topology is null)
        {
            throw new InvalidOperationException(
                $"Unable to resolve the live IPv4 subnet and gateway address for HCN network '{networkId}'.");
        }

        IReadOnlyList<HcnEndpointPolicy> builtPolicies = BuildEndpointPolicies(
            networkConfig,
            gatewayAddressOverride: topology?.GatewayAddress);
        IReadOnlyList<HcnEndpointPolicy>? policies = builtPolicies.Count > 0 ? builtPolicies : null;

        var endpointDocument = new HcnEndpointDocument(
            SchemaVersion: s_hcnSchemaVersion,
            Name: endpointName,
            HostComputeNetwork: networkId,
            Flags: endpointFlags,
            Policies: policies,
            Owner: _ownerName);

        string settingsJson = JsonSerializer.Serialize(endpointDocument, HcnJsonContext.Default.HcnEndpointDocument);

        if (_diagnosticSink?.IsEnabled(DiagnosticLogSeverity.Debug) == true)
        {
            _diagnosticSink.LogDebug(
                "HcnNetworkManager",
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"CreateEndpoint sandbox='{sandboxId}' endpoint={endpointId:D} mode={networkConfig.Mode} json={DiagnosticExceptionFormatter.TruncateSingleLine(settingsJson, 2048)}"));
        }

        bool endpointCreated = false;
        try
        {
            using SafeHcnEndpointHandle endpointHandle = ComputeNetwork.CreateEndpoint(
                networkHandle,
                endpointId,
                settingsJson);
            endpointCreated = true;

            if (networkConfig.Mode is NetworkIsolationMode.InternetOnly or NetworkIsolationMode.StandardNat)
            {
                _wfpIsolation.ApplySandboxPolicy(
                    endpointId,
                    topology!.Value.SubnetPrefix,
                    topology.Value.GatewayAddress,
                    networkConfig);
                EnsureHostAddressChangeSubscribed();
            }

            _managedEndpoints[endpointId] = new ManagedEndpointState(
                networkId,
                topology?.SubnetPrefix,
                topology?.GatewayAddress,
                isPerSandboxNetwork,
                networkConfig);

            return new HcnEndpointAllocation(endpointId, networkId, endpointName, networkConfig.Mode);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _diagnosticSink?.LogWarning(
                "HcnNetworkManager",
                $"CreateEndpoint failed for sandbox='{sandboxId}' endpoint={endpointId:D} mode={networkConfig.Mode}.",
                ex);
            _wfpIsolation.RemoveSandboxPolicy(endpointId);
            _managedEndpoints.TryRemove(endpointId, out _);

            if (endpointCreated)
            {
                DeleteEndpointHandleIfExists(endpointId);
            }

            throw;
        }
    }

    private static (string SubnetPrefix, string GatewayAddress) ResolveLiveEndpointIpv4Topology(
        SafeHcnEndpointHandle endpointHandle,
        Guid endpointId)
    {
        string endpointPropsJson = ComputeNetwork.QueryEndpointProperties(endpointHandle, s_defaultQueryJson);
        HcnEndpointProperties? endpointProps = JsonSerializer.Deserialize(
            endpointPropsJson,
            HcnJsonContext.Default.HcnEndpointProperties);

        string? liveSubnet = null;
        string? liveGateway = null;

        if (endpointProps is not null && endpointProps.HostComputeNetwork != Guid.Empty)
        {
            using SafeHcnNetworkHandle networkHandle = ComputeNetwork.OpenNetwork(endpointProps.HostComputeNetwork);
            (string SubnetPrefix, string GatewayAddress)? topology = TryResolveIpv4NetworkTopology(networkHandle);
            if (topology.HasValue)
            {
                liveSubnet = topology.Value.SubnetPrefix;
                liveGateway = topology.Value.GatewayAddress;
            }
        }

        if (string.IsNullOrWhiteSpace(liveGateway) && endpointProps?.Routes is not null)
        {
            foreach (HcnRoute route in endpointProps.Routes)
            {
                if (IsIpv4Address(route.NextHop))
                {
                    liveGateway = route.NextHop.Trim();
                    break;
                }
            }
        }

        if (string.IsNullOrWhiteSpace(liveSubnet) && endpointProps?.IpConfigurations is not null)
        {
            foreach (HcnIpConfiguration ipConfig in endpointProps.IpConfigurations)
            {
                string? derivedSubnet = TryFormatIpv4SubnetCidr(ipConfig.IpAddress, ipConfig.PrefixLength);
                if (!string.IsNullOrWhiteSpace(derivedSubnet))
                {
                    liveSubnet = derivedSubnet;
                    break;
                }
            }
        }

        if (string.IsNullOrWhiteSpace(liveSubnet) || string.IsNullOrWhiteSpace(liveGateway))
        {
            throw new InvalidOperationException(
                $"Unable to resolve the live IPv4 subnet and gateway address for endpoint '{endpointId}'.");
        }

        return (liveSubnet, liveGateway);
    }

    private static (string SubnetPrefix, string GatewayAddress)? TryResolveIpv4NetworkTopology(
        SafeHcnNetworkHandle networkHandle)
    {
        try
        {
            string propsJson = ComputeNetwork.QueryNetworkProperties(networkHandle, s_defaultQueryJson);
            HcnNetworkProperties? props = JsonSerializer.Deserialize(propsJson, HcnJsonContext.Default.HcnNetworkProperties);
            if (props?.Ipams is null)
            {
                return null;
            }

            foreach (HcnIpam ipam in props.Ipams)
            {
                if (ipam.Subnets is null)
                {
                    continue;
                }

                foreach (HcnSubnet subnet in ipam.Subnets)
                {
                    if (!WfpIsolationManager.TryParseIpv4Cidr(subnet.IpAddressPrefix, out _))
                    {
                        continue;
                    }

                    if (subnet.Routes is null)
                    {
                        continue;
                    }

                    foreach (HcnRoute route in subnet.Routes)
                    {
                        if (IsIpv4Address(route.NextHop))
                        {
                            return (subnet.IpAddressPrefix.Trim(), route.NextHop.Trim());
                        }
                    }
                }
            }

            return null;
        }
        catch (HcnOperationException)
        {
            return null;
        }
    }

    private static bool IsIpv4Address(string? candidate)
    {
        return !string.IsNullOrWhiteSpace(candidate)
            && IPAddress.TryParse(candidate.Trim(), out IPAddress? parsed)
            && parsed.AddressFamily == AddressFamily.InterNetwork;
    }

    private static string? TryFormatIpv4SubnetCidr(string? ipAddressText, ushort prefixLength)
    {
        if (string.IsNullOrWhiteSpace(ipAddressText)
            || prefixLength == 0
            || prefixLength > 32
            || !IPAddress.TryParse(ipAddressText.Trim(), out IPAddress? parsed)
            || parsed.AddressFamily != AddressFamily.InterNetwork)
        {
            return null;
        }

        Span<byte> bytes = stackalloc byte[4];
        if (!parsed.TryWriteBytes(bytes, out int written) || written != 4)
        {
            return null;
        }

        uint hostOrderAddress = BinaryPrimitives.ReadUInt32BigEndian(bytes);
        uint mask = prefixLength == 32 ? 0xFFFF_FFFFu : 0xFFFF_FFFFu << (32 - prefixLength);
        BinaryPrimitives.WriteUInt32BigEndian(bytes, hostOrderAddress & mask);
        var networkAddress = new IPAddress(bytes);
        return string.Create(CultureInfo.InvariantCulture, $"{networkAddress}/{prefixLength}");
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

    private static Guid? FindNetworkByNameAndType(string expectedName, string expectedType)
    {
        string idsJson = ComputeNetwork.EnumerateNetworks(s_defaultQueryJson);
        Guid[] networkIds = JsonSerializer.Deserialize(idsJson, HcnJsonContext.Default.GuidArray) ?? [];

        foreach (Guid networkId in networkIds)
        {
            HcnNetworkProperties? properties = TryQueryNetworkProperties(networkId);
            if (properties is null)
            {
                continue;
            }

            if (string.Equals(properties.Name, expectedName, StringComparison.OrdinalIgnoreCase)
                && string.Equals(properties.Type, expectedType, StringComparison.OrdinalIgnoreCase))
            {
                return properties.ID != Guid.Empty ? properties.ID : networkId;
            }
        }

        return null;
    }

    private static List<HcnNetworkProperties> EnumerateSandvisorNetworksCore()
    {
        string idsJson = ComputeNetwork.EnumerateNetworks(s_defaultQueryJson);
        Guid[] networkIds = JsonSerializer.Deserialize(idsJson, HcnJsonContext.Default.GuidArray) ?? [];
        var results = new List<HcnNetworkProperties>();

        foreach (Guid networkId in networkIds)
        {
            HcnNetworkProperties? properties = TryQueryNetworkProperties(networkId);
            if (properties is null || !IsSandvisorManagedNetwork(properties.Name))
            {
                continue;
            }

            results.Add(properties);
        }

        return results;
    }

    private void CleanupAllSandvisorNetworksCore()
    {
        List<HcnNetworkProperties> networks = EnumerateSandvisorNetworksCore();
        if (networks.Count > 0)
        {
            var targetNetworkIds = new HashSet<Guid>();
            foreach (HcnNetworkProperties network in networks)
            {
                targetNetworkIds.Add(network.ID);
            }

            string endpointIdsJson = ComputeNetwork.EnumerateEndpoints(s_defaultQueryJson);
            Guid[] endpointIds = JsonSerializer.Deserialize(endpointIdsJson, HcnJsonContext.Default.GuidArray) ?? [];

            foreach (Guid endpointId in endpointIds)
            {
                HcnEndpointProperties? endpointProps = TryQueryEndpointProperties(endpointId);
                if (endpointProps is not null && targetNetworkIds.Contains(endpointProps.HostComputeNetwork))
                {
                    _wfpIsolation.RemoveSandboxPolicy(endpointId);
                    _managedEndpoints.TryRemove(endpointId, out _);
                    DeleteEndpointHandleIfExists(endpointId);
                }
            }

            foreach (HcnNetworkProperties network in networks)
            {
                DeleteNetworkIfExists(network.ID);
            }
        }

        // Sweep any Static WFP filters left behind if the service crashed while isolated VMs were running.
        try
        {
            _ = _wfpIsolation.CleanupOrphanedFilters();
        }
        catch (WfpOperationException)
        {
            // Non-elevated or BFE unavailable; skip best-effort WFP orphan sweep.
        }
    }

    private Guid? DeleteEndpointCore(Guid endpointId)
    {
        _wfpIsolation.RemoveSandboxPolicy(endpointId);

        Guid? dedicatedNetworkId = null;
        if (_managedEndpoints.TryRemove(endpointId, out ManagedEndpointState? state))
        {
            if (state.IsPerSandboxNetwork)
            {
                dedicatedNetworkId = state.NetworkId;
            }
        }
        else
        {
            HcnEndpointProperties? endpointProps = TryQueryEndpointProperties(endpointId);
            if (endpointProps is not null && endpointProps.HostComputeNetwork != Guid.Empty)
            {
                HcnNetworkProperties? networkProps = TryQueryNetworkProperties(endpointProps.HostComputeNetwork);
                if (networkProps is not null
                    && networkProps.Name.StartsWith(NatNetworkNamePrefix, StringComparison.OrdinalIgnoreCase))
                {
                    dedicatedNetworkId = networkProps.ID != Guid.Empty
                        ? networkProps.ID
                        : endpointProps.HostComputeNetwork;
                }
            }
        }

        DeleteEndpointHandleIfExists(endpointId);
        return dedicatedNetworkId;
    }

    private static void DeleteEndpointHandleIfExists(Guid endpointId)
    {
        try
        {
            ComputeNetwork.DeleteEndpoint(endpointId);
        }
        catch (HcnOperationException ex) when (ex.HResult == ComputeNetwork.HcnErrorEndpointNotFound)
        {
            // Idempotent deletion when endpoint was already removed.
        }
    }

    private static void DeleteNetworkIfExists(Guid networkId)
    {
        if (networkId == Guid.Empty)
        {
            return;
        }

        try
        {
            ComputeNetwork.DeleteNetwork(networkId);
        }
        catch (HcnOperationException ex) when (ex.HResult == ComputeNetwork.HcnErrorNetworkNotFound)
        {
            // Already deleted concurrently.
        }
    }

    private static HcnNetworkProperties? TryQueryNetworkProperties(Guid networkId)
    {
        try
        {
            using SafeHcnNetworkHandle handle = ComputeNetwork.OpenNetwork(networkId);
            string propsJson = ComputeNetwork.QueryNetworkProperties(handle, s_defaultQueryJson);
            return JsonSerializer.Deserialize(propsJson, HcnJsonContext.Default.HcnNetworkProperties);
        }
        catch (HcnOperationException ex) when (ex.HResult == ComputeNetwork.HcnErrorNetworkNotFound)
        {
            return null;
        }
    }

    private static HcnEndpointProperties? TryQueryEndpointProperties(Guid endpointId)
    {
        try
        {
            using SafeHcnEndpointHandle handle = ComputeNetwork.OpenEndpoint(endpointId);
            string propsJson = ComputeNetwork.QueryEndpointProperties(handle, s_defaultQueryJson);
            return JsonSerializer.Deserialize(propsJson, HcnJsonContext.Default.HcnEndpointProperties);
        }
        catch (HcnOperationException ex) when (ex.HResult == ComputeNetwork.HcnErrorEndpointNotFound)
        {
            return null;
        }
    }

    private static bool IsSandvisorManagedNetwork(string? networkName)
    {
        if (string.IsNullOrWhiteSpace(networkName))
        {
            return false;
        }

        return string.Equals(networkName, NatNetworkName, StringComparison.OrdinalIgnoreCase)
            || networkName.StartsWith(NatNetworkNamePrefix, StringComparison.OrdinalIgnoreCase)
            || networkName.StartsWith(TransparentNetworkNamePrefix, StringComparison.OrdinalIgnoreCase);
    }

    private static string BuildBlockedPrivateAndHostAddressList(
        IReadOnlyCollection<string>? hostIpv4AddressesOverride)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var ordered = new List<string>(s_rfc1918AndLinkLocalPrefixes.Length + 4);

        foreach (string prefix in s_rfc1918AndLinkLocalPrefixes)
        {
            if (seen.Add(prefix))
            {
                ordered.Add(prefix);
            }
        }

        IReadOnlyCollection<string> hostAddresses = hostIpv4AddressesOverride ?? DetectHostIpv4Addresses();
        foreach (string rawAddress in hostAddresses)
        {
            if (string.IsNullOrWhiteSpace(rawAddress))
            {
                continue;
            }

            string normalized = NormalizeAddressPrefix(rawAddress);
            if (seen.Add(normalized))
            {
                ordered.Add(normalized);
            }
        }

        return string.Join(',', ordered);
    }

    internal static string BuildBlockedIpv6AddressList(IReadOnlyCollection<string>? hostIpv6AddressesOverride)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var ordered = new List<string>();

        foreach (string prefix in Ipv6BlockedPrivateAndLinkLocalPrefixes.Split(',', StringSplitOptions.RemoveEmptyEntries))
        {
            string trimmed = prefix.Trim();
            if (seen.Add(trimmed))
            {
                ordered.Add(trimmed);
            }
        }

        IReadOnlyCollection<string> hostAddresses = hostIpv6AddressesOverride ?? DetectHostIpv6Addresses();
        foreach (string rawAddress in hostAddresses)
        {
            if (string.IsNullOrWhiteSpace(rawAddress))
            {
                continue;
            }

            string normalized = NormalizeAddressPrefix(rawAddress);
            if (seen.Add(normalized))
            {
                ordered.Add(normalized);
            }
        }

        return string.Join(',', ordered);
    }

    private static string NormalizeAddressPrefix(string rawAddress)
    {
        string trimmed = rawAddress.Trim();
        if (trimmed.Contains('/', StringComparison.Ordinal))
        {
            return trimmed;
        }

        if (IPAddress.TryParse(trimmed, out IPAddress? parsed))
        {
            if (parsed.AddressFamily == AddressFamily.InterNetwork)
            {
                return $"{parsed}/32";
            }

            if (parsed.AddressFamily == AddressFamily.InterNetworkV6)
            {
                return $"{parsed}/128";
            }
        }

        return trimmed;
    }

    private static string? NormalizeAclProtocol(string? protocol)
    {
        if (string.IsNullOrWhiteSpace(protocol))
        {
            return null;
        }

        string normalized = protocol.Trim().ToUpperInvariant();
        return normalized switch
        {
            "ANY" or "ALL" or "*" => null,
            "TCP" => "6",
            "UDP" => "17",
            "ICMP" or "ICMPV4" => "1",
            "ICMPV6" => "58",
            "TCP,UDP" or "UDP,TCP" or "BOTH" => "6,17",
            _ => normalized,
        };
    }

    private static string? NormalizePortSpecification(string? remotePorts)
    {
        if (string.IsNullOrWhiteSpace(remotePorts))
        {
            return null;
        }

        string trimmed = remotePorts.Trim();
        return trimmed is "*" or "ANY" or "any" ? null : trimmed;
    }

    private static uint ParsePortMappingProtocol(string protocol)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(protocol);

        string normalized = protocol.Trim().ToUpperInvariant();
        if (normalized is "TCP" or "6")
        {
            return ProtocolTcp;
        }

        if (normalized is "UDP" or "17")
        {
            return ProtocolUdp;
        }

        if (uint.TryParse(normalized, NumberStyles.None, CultureInfo.InvariantCulture, out uint protocolNumber))
        {
            return protocolNumber;
        }

        throw new ArgumentException($"Unsupported port mapping protocol '{protocol}'.", nameof(protocol));
    }

    private sealed record ManagedEndpointState(
        Guid NetworkId,
        string? SubnetPrefix,
        string? GatewayAddress,
        bool IsPerSandboxNetwork,
        NetworkProfileConfig? NetworkConfig = null);
}
