using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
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

public sealed record HcnEndpointTrafficStats(
    ulong BytesSent,
    ulong BytesReceived,
    ulong PacketsSent,
    ulong PacketsReceived);

public sealed partial class HcnNetworkManager : IDisposable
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
    public const string Ipv6BlockedPrivateAndLinkLocalPrefixes =
        "::/128,::1/128,::ffff:0:0/96,fe80::/10,fc00::/7,fec0::/10,64:ff9b::/96,64:ff9b:1::/48,2002::/16,2001::/32,ff00::/8";
    public static readonly Guid MicrosoftWfpVSwitchExtensionId = new("E7C3B2F0-F3C5-48DF-AF2B-10FED6D72E7A");

    private const uint ProtocolTcp = 6;
    private const uint ProtocolUdp = 17;
    private const string HcnProtocolAny = "256";
    private const int HostAddressRefreshMaxRetries = 3;
    private static readonly TimeSpan s_hostAddressRefreshDebounce = TimeSpan.FromMilliseconds(1500);
    private static readonly TimeSpan s_hostAddressRefreshRetryDelay = TimeSpan.FromSeconds(5);

    private const uint HostComputeQueryFlagDetailed = 1;
    private static readonly SchemaVersion s_hcnSchemaVersion = new(2, 0);
    private static readonly string s_defaultQueryJson =
        JsonSerializer.Serialize(new HcnQuery(s_hcnSchemaVersion), HcnJsonContext.Default.HcnQuery);
    private static readonly string s_detailedQueryJson =
        JsonSerializer.Serialize(new HcnQuery(s_hcnSchemaVersion, Flags: HostComputeQueryFlagDetailed), HcnJsonContext.Default.HcnQuery);

    private static readonly string[] s_rfc1918AndLinkLocalPrefixes =
    [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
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

    private const int EndpointLockStripeCount = 16;

    private readonly SemaphoreSlim _networkLock = new(1, 1);
    private readonly SemaphoreSlim[] _endpointLocks = CreateEndpointLockStripes();
    private readonly ConcurrentDictionary<Guid, ManagedEndpointState> _managedEndpoints = new();
    private readonly WfpIsolationManager _wfpIsolation;
    private readonly string _ownerName;
    private readonly Lock _addressRefreshLock = new();
    private readonly IDiagnosticSink? _diagnosticSink;
    private readonly CancellationTokenSource _disposeCts = new();
    private bool _refreshRunning;
    private bool _refreshPending;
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
                if (IsDisposed)
                {
                    DeleteNetworkIfExists(networkId);
                }
                else
                {
                    await DeleteNetworkWithLockAsync(networkId, CancellationToken.None).ConfigureAwait(false);
                }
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

        if (networkConfig.Mode is NetworkIsolationMode.InternetOnly or NetworkIsolationMode.StandardNat
            && !WfpIsolationManager.TryValidateNetworkProfile(networkConfig, out string? validationError))
        {
            throw new ArgumentException(validationError ?? "Invalid network profile configuration.", nameof(networkConfig));
        }

        SemaphoreSlim endpointGate = GetEndpointGate(endpointId);
        await endpointGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await Task.Run(
                () => UpdateEndpointAclCore(endpointId, networkConfig),
                cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            endpointGate.Release();
        }
    }

    private void UpdateEndpointAclCore(Guid endpointId, NetworkProfileConfig networkConfig)
    {
        using SafeHcnEndpointHandle endpointHandle = ComputeNetwork.OpenEndpoint(endpointId);

        _managedEndpoints.TryGetValue(endpointId, out ManagedEndpointState? tracked);
        string? liveSubnet = null;
        string? liveGateway = null;
        Guid? liveVSwitchId = tracked?.VSwitchId;
        if (networkConfig.Mode is NetworkIsolationMode.InternetOnly or NetworkIsolationMode.StandardNat)
        {
            if (tracked is not null
                && !string.IsNullOrWhiteSpace(tracked.SubnetPrefix)
                && !string.IsNullOrWhiteSpace(tracked.GatewayAddress)
                && liveVSwitchId.HasValue
                && liveVSwitchId.Value != Guid.Empty)
            {
                liveSubnet = tracked.SubnetPrefix;
                liveGateway = tracked.GatewayAddress;
            }
            else
            {
                (liveSubnet, liveGateway, Guid? resolvedVSwitchId) = ResolveLiveEndpointIpv4Topology(endpointHandle, endpointId);
                liveVSwitchId ??= resolvedVSwitchId;
            }

            if (!liveVSwitchId.HasValue || liveVSwitchId.Value == Guid.Empty)
            {
                throw new InvalidOperationException(
                    $"Unable to resolve the Hyper-V virtual switch ID for endpoint '{endpointId}'.");
            }
        }

        IReadOnlyList<string> hostIpv4Snapshot = DetectHostIpv4Addresses();
        IReadOnlyList<string> hostIpv6Snapshot = DetectHostIpv6Addresses();
        IReadOnlyList<string> hostOnLinkSubnetsSnapshot = DetectHostOnLinkIpv4Subnets();

        IReadOnlyList<HcnEndpointPolicy> policies = networkConfig.Mode == NetworkIsolationMode.Transparent
            ? []
            : BuildEndpointPolicies(
                networkConfig,
                hostIpv4AddressesOverride: hostIpv4Snapshot,
                gatewayAddressOverride: liveGateway,
                hostIpv6AddressesOverride: hostIpv6Snapshot,
                subnetPrefixOverride: liveSubnet,
                hostOnLinkIpv4SubnetsOverride: hostOnLinkSubnetsSnapshot);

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

        if (networkConfig.Mode is NetworkIsolationMode.InternetOnly or NetworkIsolationMode.StandardNat)
        {
            // Apply kernel WFP policy BEFORE mutating HCN endpoint policies so no window exists
            // where HCN policies change without matching kernel enforcement; rollback on HCN failure.
            _wfpIsolation.ApplySandboxPolicy(
                endpointId,
                liveSubnet!,
                liveGateway!,
                networkConfig,
                hostIpv4Override: hostIpv4Snapshot,
                vSwitchId: liveVSwitchId,
                hostOnLinkIpv4SubnetsOverride: hostOnLinkSubnetsSnapshot);

            try
            {
                ComputeNetwork.ModifyEndpoint(endpointHandle, requestJson);
            }
            catch (Exception modifyEx)
            {
                try
                {
                    bool endpointMissing = (modifyEx is HcnOperationException hcnEx
                        && hcnEx.HResult == ComputeNetwork.HcnErrorEndpointNotFound)
                        || !_managedEndpoints.ContainsKey(endpointId);

                    if (!endpointMissing
                        && tracked?.NetworkConfig is { Mode: NetworkIsolationMode.InternetOnly or NetworkIsolationMode.StandardNat } previousConfig
                        && !string.IsNullOrWhiteSpace(tracked.SubnetPrefix)
                        && !string.IsNullOrWhiteSpace(tracked.GatewayAddress))
                    {
                        _wfpIsolation.ApplySandboxPolicy(
                            endpointId,
                            tracked.SubnetPrefix,
                            tracked.GatewayAddress,
                            previousConfig,
                            hostIpv4Override: hostIpv4Snapshot,
                            vSwitchId: tracked.VSwitchId ?? liveVSwitchId,
                            hostOnLinkIpv4SubnetsOverride: hostOnLinkSubnetsSnapshot);
                    }
                    else
                    {
                        _wfpIsolation.RemoveSandboxPolicy(endpointId);
                    }
                }
                catch (Exception rollbackEx) when (rollbackEx is not OutOfMemoryException)
                {
                    _diagnosticSink?.LogWarning(
                        "HcnNetworkManager",
                        $"Failed to roll back WFP policy after HCN ModifyEndpoint failure for endpoint={endpointId:D}.",
                        rollbackEx);
                }

                throw;
            }

            EnsureHostAddressChangeSubscribed(
                FormatHostIpFingerprint(hostIpv4Snapshot, hostIpv6Snapshot, hostOnLinkSubnetsSnapshot));
            _managedEndpoints.AddOrUpdate(
                endpointId,
                _ => new ManagedEndpointState(Guid.Empty, liveSubnet, liveGateway, IsPerSandboxNetwork: false, networkConfig, liveVSwitchId),
                (_, existing) => existing with
                {
                    SubnetPrefix = liveSubnet ?? existing.SubnetPrefix,
                    GatewayAddress = liveGateway ?? existing.GatewayAddress,
                    NetworkConfig = networkConfig,
                    VSwitchId = liveVSwitchId ?? existing.VSwitchId,
                });
        }
        else
        {
            ComputeNetwork.ModifyEndpoint(endpointHandle, requestJson);
            _wfpIsolation.RemoveSandboxPolicy(endpointId);
            if (_managedEndpoints.TryGetValue(endpointId, out ManagedEndpointState? existing))
            {
                _managedEndpoints[endpointId] = existing with { NetworkConfig = networkConfig };
            }
        }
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

        Guid? dedicatedNetworkId;
        SemaphoreSlim endpointGate = GetEndpointGate(endpointId);
        await endpointGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            dedicatedNetworkId = await Task.Run(
                () => DeleteEndpointCore(endpointId),
                cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            endpointGate.Release();
        }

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

    public string? TryGetManagedEndpointSubnet(Guid endpointId)
    {
        if (endpointId == Guid.Empty || IsDisposed)
        {
            return null;
        }

        return _managedEndpoints.TryGetValue(endpointId, out ManagedEndpointState? state)
            ? state.SubnetPrefix
            : null;
    }

    public bool TryStartWfpNetEventAudit(Action<Guid, TelemetryNetworkEvent> onBlockedPacket)
    {
        ArgumentNullException.ThrowIfNull(onBlockedPacket);
        if (IsDisposed)
        {
            return false;
        }

        return _wfpIsolation.TryStartNetEventAudit(onBlockedPacket);
    }

    public void StopWfpNetEventAudit()
    {
        _wfpIsolation.StopNetEventAudit();
    }

    public async Task<HcnEndpointTrafficStats?> TryQueryEndpointTrafficStatsAsync(
        Guid endpointId,
        CancellationToken cancellationToken = default)
    {
        if (endpointId == Guid.Empty || IsDisposed)
        {
            return null;
        }

        try
        {
            return await Task.Run(
                () => TryQueryEndpointTrafficStatsCore(endpointId),
                cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HcnOperationException
            or UnauthorizedAccessException
            or Win32Exception
            or DllNotFoundException
            or EntryPointNotFoundException
            or BadImageFormatException
            or JsonException
            or ObjectDisposedException)
        {
            return null;
        }
    }

    private static HcnEndpointTrafficStats? TryQueryEndpointTrafficStatsCore(Guid endpointId)
    {
        using SafeHcnEndpointHandle handle = ComputeNetwork.OpenEndpoint(endpointId);

        string? statsJson = TryQueryRawEndpointStatsJson(handle);
        if (!string.IsNullOrWhiteSpace(statsJson)
            && TryParseEndpointTrafficStats(statsJson, out HcnEndpointTrafficStats? parsedStats))
        {
            return parsedStats;
        }

        string propsJson = ComputeNetwork.QueryEndpointProperties(handle, s_detailedQueryJson);
        return TryParseEndpointTrafficStats(propsJson, out HcnEndpointTrafficStats? propsStats)
            ? propsStats
            : null;
    }

    private static string? TryQueryRawEndpointStatsJson(SafeHcnEndpointHandle handle)
    {
        nint statsPtr = nint.Zero;
        nint errorPtr = nint.Zero;
        try
        {
            int hr = NativeHcnStats.HcnQueryEndpointStats(
                handle,
                s_defaultQueryJson,
                out statsPtr,
                out errorPtr);
            if (hr < 0 || statsPtr == nint.Zero)
            {
                return null;
            }

            return Marshal.PtrToStringUni(statsPtr);
        }
        catch (Exception ex) when (ex is EntryPointNotFoundException
            or DllNotFoundException
            or BadImageFormatException)
        {
            return null;
        }
        finally
        {
            if (statsPtr != nint.Zero)
            {
                Marshal.FreeCoTaskMem(statsPtr);
            }

            if (errorPtr != nint.Zero)
            {
                Marshal.FreeCoTaskMem(errorPtr);
            }
        }
    }

    internal static bool TryParseEndpointTrafficStats(
        string? json,
        out HcnEndpointTrafficStats? stats)
    {
        stats = null;
        if (string.IsNullOrWhiteSpace(json))
        {
            return false;
        }

        try
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            ulong bytesSent = 0;
            ulong bytesReceived = 0;
            ulong packetsSent = 0;
            ulong packetsReceived = 0;
            bool foundAny = false;

            ExtractEndpointTrafficStatsCore(
                doc.RootElement,
                maxDepth: 8,
                ref bytesSent,
                ref bytesReceived,
                ref packetsSent,
                ref packetsReceived,
                ref foundAny);

            if (!foundAny)
            {
                return false;
            }

            stats = new HcnEndpointTrafficStats(bytesSent, bytesReceived, packetsSent, packetsReceived);
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static void ExtractEndpointTrafficStatsCore(
        JsonElement element,
        int maxDepth,
        ref ulong bytesSent,
        ref ulong bytesReceived,
        ref ulong packetsSent,
        ref ulong packetsReceived,
        ref bool foundAny)
    {
        if (maxDepth <= 0)
        {
            return;
        }

        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (JsonProperty property in element.EnumerateObject())
                {
                    if (TryReadUnsignedLong(property.Value, out ulong value))
                    {
                        if (property.Name.Equals("BytesSent", StringComparison.OrdinalIgnoreCase)
                            || property.Name.Equals("OutOctets", StringComparison.OrdinalIgnoreCase)
                            || property.Name.Equals("TxBytes", StringComparison.OrdinalIgnoreCase))
                        {
                            bytesSent = Math.Max(bytesSent, value);
                            foundAny = true;
                        }
                        else if (property.Name.Equals("BytesReceived", StringComparison.OrdinalIgnoreCase)
                            || property.Name.Equals("InOctets", StringComparison.OrdinalIgnoreCase)
                            || property.Name.Equals("RxBytes", StringComparison.OrdinalIgnoreCase))
                        {
                            bytesReceived = Math.Max(bytesReceived, value);
                            foundAny = true;
                        }
                        else if (property.Name.Equals("PacketsSent", StringComparison.OrdinalIgnoreCase)
                            || property.Name.Equals("OutUcastPkts", StringComparison.OrdinalIgnoreCase)
                            || property.Name.Equals("TxPackets", StringComparison.OrdinalIgnoreCase))
                        {
                            packetsSent = Math.Max(packetsSent, value);
                            foundAny = true;
                        }
                        else if (property.Name.Equals("PacketsReceived", StringComparison.OrdinalIgnoreCase)
                            || property.Name.Equals("InUcastPkts", StringComparison.OrdinalIgnoreCase)
                            || property.Name.Equals("RxPackets", StringComparison.OrdinalIgnoreCase))
                        {
                            packetsReceived = Math.Max(packetsReceived, value);
                            foundAny = true;
                        }
                    }
                    else
                    {
                        ExtractEndpointTrafficStatsCore(
                            property.Value,
                            maxDepth - 1,
                            ref bytesSent,
                            ref bytesReceived,
                            ref packetsSent,
                            ref packetsReceived,
                            ref foundAny);
                    }
                }

                break;

            case JsonValueKind.Array:
                foreach (JsonElement item in element.EnumerateArray())
                {
                    ExtractEndpointTrafficStatsCore(
                        item,
                        maxDepth - 1,
                        ref bytesSent,
                        ref bytesReceived,
                        ref packetsSent,
                        ref packetsReceived,
                        ref foundAny);
                }

                break;
        }
    }

    private static bool TryReadUnsignedLong(JsonElement value, out ulong result)
    {
        if (value.ValueKind == JsonValueKind.Number && value.TryGetUInt64(out result))
        {
            return true;
        }

        if (value.ValueKind == JsonValueKind.String
            && ulong.TryParse(value.GetString(), NumberStyles.None, CultureInfo.InvariantCulture, out result))
        {
            return true;
        }

        result = 0;
        return false;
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
        IReadOnlyCollection<string>? hostIpv6AddressesOverride = null,
        string? subnetPrefixOverride = null,
        IReadOnlyCollection<string>? hostOnLinkIpv4SubnetsOverride = null)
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
        string subnetPrefix = string.IsNullOrWhiteSpace(subnetPrefixOverride)
            ? NatSubnetPrefix
            : subnetPrefixOverride.Trim();

        var policies = new List<HcnAclPolicyDocument>();

        // Priority 100: Allow guest DNS (UDP/TCP 53) and DHCP (UDP 67/68) to the Sandvisor-NAT gateway,
        // pinned to the sandbox source subnet (plus 0.0.0.0/32 for RFC 2131 broadcast DHCP DISCOVER/REQUEST).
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
                    LocalAddresses: subnetPrefix,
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
                    LocalAddresses: subnetPrefix,
                    RemoteAddresses: $"{gatewayAddress}/32",
                    RemotePorts: "67,68")));

        policies.Add(
            new HcnAclPolicyDocument(
                Type: "ACL",
                Settings: new HcnAclPolicySettings(
                    Id: "sandvisor-allow-broadcast-dhcp-discover",
                    Action: "Allow",
                    Direction: "Out",
                    RuleType: "Switch",
                    Priority: PriorityAllowGatewayServices,
                    Protocols: "17",
                    LocalAddresses: "0.0.0.0/32",
                    RemoteAddresses: "255.255.255.255/32",
                    RemotePorts: "67,68")));

        policies.Add(
            new HcnAclPolicyDocument(
                Type: "ACL",
                Settings: new HcnAclPolicySettings(
                    Id: "sandvisor-allow-broadcast-dhcp-rebind",
                    Action: "Allow",
                    Direction: "Out",
                    RuleType: "Switch",
                    Priority: PriorityAllowGatewayServices,
                    Protocols: "17",
                    LocalAddresses: subnetPrefix,
                    RemoteAddresses: "255.255.255.255/32",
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

                string? normalizedPorts = NormalizePortSpecification(rule.RemotePorts);
                policies.Add(
                    new HcnAclPolicyDocument(
                        Type: "ACL",
                        Settings: new HcnAclPolicySettings(
                            Id: ruleId,
                            Action: "Allow",
                            Direction: "Out",
                            RuleType: "Switch",
                            Priority: priority,
                            Protocols: NormalizeAclProtocol(rule.Protocol, hasPortConstraint: normalizedPorts is not null),
                            LocalAddresses: subnetPrefix,
                            RemoteAddresses: NormalizeAddressPrefix(rule.RemoteAddressPrefix),
                            RemotePorts: normalizedPorts)));
            }
        }

        // Priority 200: Block outbound access to RFC1918 private networks, link-local, reserved ranges,
        // detected host IPv4 addresses, and publicly addressed physical on-link host subnets.
        string blockedAddresses = BuildBlockedPrivateAndHostAddressList(
            hostIpv4AddressesOverride,
            hostOnLinkIpv4SubnetsOverride,
            subnetPrefix,
            gatewayAddress);
        policies.Add(
            new HcnAclPolicyDocument(
                Type: "ACL",
                Settings: new HcnAclPolicySettings(
                    Id: "sandvisor-block-private-and-host",
                    Action: "Block",
                    Direction: "Out",
                    RuleType: "Switch",
                    Priority: PriorityBlockPrivateAndHost,
                    Protocols: HcnProtocolAny,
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
                    Protocols: HcnProtocolAny,
                    RemoteAddresses: blockedIpv6Addresses)));

        // Priority 1000: Allow remaining outbound public internet traffic from the sandbox subnet only.
        policies.Add(
            new HcnAclPolicyDocument(
                Type: "ACL",
                Settings: new HcnAclPolicySettings(
                    Id: "sandvisor-allow-internet-out",
                    Action: "Allow",
                    Direction: "Out",
                    RuleType: "Switch",
                    Priority: PriorityAllowInternet,
                    Protocols: HcnProtocolAny,
                    LocalAddresses: subnetPrefix,
                    RemoteAddresses: "0.0.0.0/0")));

        return policies;
    }

    public static IReadOnlyList<HcnEndpointPolicy> BuildEndpointPolicies(
        NetworkProfileConfig networkConfig,
        IReadOnlyCollection<string>? hostIpv4AddressesOverride = null,
        string? gatewayAddressOverride = null,
        IReadOnlyCollection<string>? hostIpv6AddressesOverride = null,
        string? subnetPrefixOverride = null,
        IReadOnlyCollection<string>? hostOnLinkIpv4SubnetsOverride = null)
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
            hostIpv6AddressesOverride: hostIpv6AddressesOverride,
            subnetPrefixOverride: subnetPrefixOverride,
            hostOnLinkIpv4SubnetsOverride: hostOnLinkIpv4SubnetsOverride);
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

        // Exclude RFC 2544 198.18.0.0/15 (widely used by host TUN/Fake-IP proxies such as Clash/Mihomo)
        // and any prefix already covered by the static private/link-local/reserved blocklist.
        const uint rfc2544Network = 0xC612_0000u;
        const uint rfc2544Mask = 0xFFFE_0000u;
        if ((networkVal & rfc2544Mask) == rfc2544Network && prefixLength >= 15)
        {
            return false;
        }

        if (WfpIsolationManager.IsIpv4CidrCoveredByPrivateOrLinkLocal(networkVal, prefixLength))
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

        prefixLength = System.Numerics.BitOperations.PopCount(mask);
        return true;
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

        bool disposeCtsNow;
        lock (_addressRefreshLock)
        {
            if (Interlocked.Exchange(ref _networkChangeSubscribed, 0) != 0)
            {
                NetworkChange.NetworkAddressChanged -= OnHostNetworkAddressChanged;
            }

            _refreshPending = false;
            disposeCtsNow = !_refreshRunning;
            try
            {
                _disposeCts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }

        if (disposeCtsNow)
        {
            DisposeCancellationSourceBestEffort(_disposeCts);
        }

        _wfpIsolation.Dispose();
        _managedEndpoints.Clear();
    }

    private static SemaphoreSlim[] CreateEndpointLockStripes()
    {
        var stripes = new SemaphoreSlim[EndpointLockStripeCount];
        for (int i = 0; i < stripes.Length; i++)
        {
            stripes[i] = new SemaphoreSlim(1, 1);
        }

        return stripes;
    }

    private SemaphoreSlim GetEndpointGate(Guid endpointId) =>
        _endpointLocks[(endpointId.GetHashCode() & int.MaxValue) % _endpointLocks.Length];

    internal void TrackManagedEndpointForTesting(Guid endpointId, NetworkProfileConfig networkConfig)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        ArgumentNullException.ThrowIfNull(networkConfig);
        _managedEndpoints[endpointId] = new ManagedEndpointState(
            Guid.Empty,
            NatSubnetPrefix,
            NatGatewayAddress,
            IsPerSandboxNetwork: false,
            networkConfig,
            VSwitchId: Guid.NewGuid());
    }

    internal void TriggerHostNetworkAddressChangedForTesting() =>
        OnHostNetworkAddressChanged(null, EventArgs.Empty);

    private void EnsureHostAddressChangeSubscribed(string? initialFingerprintOverride = null)
    {
        if (IsDisposed || Volatile.Read(ref _networkChangeSubscribed) != 0)
        {
            return;
        }

        string initialFingerprint = initialFingerprintOverride ?? ComputeHostIpFingerprint();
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

            bool startWorker = false;
            CancellationToken disposeToken = CancellationToken.None;
            lock (_addressRefreshLock)
            {
                if (IsDisposed)
                {
                    return;
                }

                _refreshPending = true;
                if (!_refreshRunning)
                {
                    disposeToken = _disposeCts.Token;
                    _refreshRunning = true;
                    startWorker = true;
                }
            }

            if (startWorker)
            {
                _ = RefreshManagedEndpointsLoopAsync(disposeToken);
            }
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

    private async Task RefreshManagedEndpointsLoopAsync(CancellationToken cancellationToken)
    {
        bool exitedNormally = false;
        bool disposeCtsOnExit = false;
        try
        {
            int consecutiveFailures = 0;
            while (!IsDisposed && !cancellationToken.IsCancellationRequested)
            {
                lock (_addressRefreshLock)
                {
                    _refreshPending = false;
                }

                TimeSpan delay = consecutiveFailures > 0
                    ? s_hostAddressRefreshRetryDelay
                    : s_hostAddressRefreshDebounce;
                await Task.Delay(delay, cancellationToken).ConfigureAwait(false);
                if (IsDisposed || cancellationToken.IsCancellationRequested)
                {
                    return;
                }

                string currentFingerprint = ComputeHostIpFingerprint();
                bool unchanged;
                lock (_addressRefreshLock)
                {
                    unchanged = string.Equals(_lastHostIpFingerprint, currentFingerprint, StringComparison.Ordinal);
                }

                bool allRefreshed = true;
                if (!unchanged)
                {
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
                            SemaphoreSlim endpointGate = GetEndpointGate(entry.Key);
                            await endpointGate.WaitAsync(cancellationToken).ConfigureAwait(false);
                            try
                            {
                                // Re-read the latest tracked config inside the per-endpoint gate so we never
                                // overwrite a newer user ACL update or re-install filters for a deleted endpoint.
                                if (!_managedEndpoints.TryGetValue(entry.Key, out ManagedEndpointState? latestState)
                                    || latestState.NetworkConfig is not { Mode: NetworkIsolationMode.InternetOnly or NetworkIsolationMode.StandardNat } latestConfig)
                                {
                                    continue;
                                }

                                await Task.Run(
                                    () => UpdateEndpointAclCore(entry.Key, latestConfig),
                                    cancellationToken).ConfigureAwait(false);
                            }
                            finally
                            {
                                endpointGate.Release();
                            }
                        }
                        catch (OperationCanceledException)
                        {
                            return;
                        }
                        catch (Exception ex) when (ex is not OutOfMemoryException)
                        {
                            if (_managedEndpoints.ContainsKey(entry.Key))
                            {
                                allRefreshed = false;
                                _diagnosticSink?.LogWarning(
                                    "HcnNetworkManager",
                                    $"Failed to refresh host IP isolation policy for endpoint {entry.Key:D}.",
                                    ex);
                            }
                        }
                    }

                    if (allRefreshed && !IsDisposed && !cancellationToken.IsCancellationRequested)
                    {
                        lock (_addressRefreshLock)
                        {
                            _lastHostIpFingerprint = currentFingerprint;
                        }

                        consecutiveFailures = 0;
                    }
                    else if (!allRefreshed)
                    {
                        consecutiveFailures++;
                    }
                }
                else
                {
                    consecutiveFailures = 0;
                }

                lock (_addressRefreshLock)
                {
                    bool shouldRetry = !allRefreshed && consecutiveFailures <= HostAddressRefreshMaxRetries;
                    if (!_refreshPending && !shouldRetry)
                    {
                        _refreshRunning = false;
                        exitedNormally = true;
                        disposeCtsOnExit = IsDisposed;
                        return;
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Manager disposed concurrently.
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
        finally
        {
            if (!exitedNormally)
            {
                lock (_addressRefreshLock)
                {
                    _refreshRunning = false;
                    disposeCtsOnExit = IsDisposed;
                }
            }

            if (disposeCtsOnExit)
            {
                DisposeCancellationSourceBestEffort(_disposeCts);
            }
        }
    }

    private static string ComputeHostIpFingerprint() =>
        FormatHostIpFingerprint(
            DetectHostIpv4Addresses(),
            DetectHostIpv6Addresses(),
            DetectHostOnLinkIpv4Subnets());

    internal static string FormatHostIpFingerprint(
        IReadOnlyCollection<string> ipv4Addresses,
        IReadOnlyCollection<string> ipv6Addresses,
        IReadOnlyCollection<string>? onLinkIpv4Subnets = null)
    {
        string v4 = string.Join(',', ipv4Addresses);
        string v6 = string.Join(',', ipv6Addresses);
        string onLink = onLinkIpv4Subnets is { Count: > 0 } ? string.Join(',', onLinkIpv4Subnets) : string.Empty;
        return $"{v4}|{v6}|{onLink}";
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

        JsonElement wfpExtensionSettings = JsonSerializer.SerializeToElement(
            new HcnVSwitchExtensionPolicySettings(MicrosoftWfpVSwitchExtensionId, Enable: true),
            HcnJsonContext.Default.HcnVSwitchExtensionPolicySettings);

        var networkDocument = new HcnNetworkDocument(
            SchemaVersion: s_hcnSchemaVersion,
            Name: networkName,
            Type: "ICS",
            Flags: HcnNetworkFlags.EnableDnsProxy | HcnNetworkFlags.EnableDhcpServer | HcnNetworkFlags.EnableNonPersistent,
            Ipams: null,
            Dns: null,
            Policies:
            [
                new HcnNetworkPolicy(
                    Type: "VSwitchExtension",
                    Settings: wfpExtensionSettings),
            ],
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
        JsonElement adapterPolicySettings = JsonSerializer.SerializeToElement(
            new HcnNetAdapterNamePolicySettings(externalAdapterName),
            HcnJsonContext.Default.HcnNetAdapterNamePolicySettings);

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
                    Settings: adapterPolicySettings),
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

        if (networkConfig.Mode is NetworkIsolationMode.InternetOnly or NetworkIsolationMode.StandardNat
            && !WfpIsolationManager.TryValidateNetworkProfile(networkConfig, out string? validationError))
        {
            throw new ArgumentException(validationError ?? "Invalid network profile configuration.", nameof(networkConfig));
        }

        using SafeHcnNetworkHandle networkHandle = ComputeNetwork.OpenNetwork(networkId);
        (string SubnetPrefix, string GatewayAddress, Guid? NetworkSwitchId)? topology = TryResolveIpv4NetworkTopology(networkHandle);
        if (networkConfig.Mode is NetworkIsolationMode.InternetOnly or NetworkIsolationMode.StandardNat
            && topology is null)
        {
            throw new InvalidOperationException(
                $"Unable to resolve the live IPv4 subnet and gateway address for HCN network '{networkId}'.");
        }

        IReadOnlyList<string> hostIpv4Snapshot = DetectHostIpv4Addresses();
        IReadOnlyList<string> hostIpv6Snapshot = DetectHostIpv6Addresses();
        IReadOnlyList<string> hostOnLinkSubnetsSnapshot = DetectHostOnLinkIpv4Subnets();

        IReadOnlyList<HcnEndpointPolicy> builtPolicies = BuildEndpointPolicies(
            networkConfig,
            hostIpv4AddressesOverride: hostIpv4Snapshot,
            gatewayAddressOverride: topology?.GatewayAddress,
            hostIpv6AddressesOverride: hostIpv6Snapshot,
            subnetPrefixOverride: topology?.SubnetPrefix,
            hostOnLinkIpv4SubnetsOverride: hostOnLinkSubnetsSnapshot);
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

            Guid? resolvedVSwitchId = topology?.NetworkSwitchId;
            if (networkConfig.Mode is NetworkIsolationMode.InternetOnly or NetworkIsolationMode.StandardNat)
            {
                if (!resolvedVSwitchId.HasValue || resolvedVSwitchId.Value == Guid.Empty)
                {
                    string epPropsJson = ComputeNetwork.QueryEndpointProperties(endpointHandle, s_detailedQueryJson);
                    HcnEndpointProperties? epProps = JsonSerializer.Deserialize(epPropsJson, HcnJsonContext.Default.HcnEndpointProperties);
                    resolvedVSwitchId = TryExtractVSwitchId(epProps?.AdditionalParams)
                        ?? TryExtractVSwitchId(epProps?.Health);
                }

                if (!resolvedVSwitchId.HasValue || resolvedVSwitchId.Value == Guid.Empty)
                {
                    throw new InvalidOperationException(
                        $"Unable to resolve the Hyper-V virtual switch ID for HCN endpoint '{endpointId}'.");
                }

                _wfpIsolation.ApplySandboxPolicy(
                    endpointId,
                    topology!.Value.SubnetPrefix,
                    topology.Value.GatewayAddress,
                    networkConfig,
                    hostIpv4Override: hostIpv4Snapshot,
                    vSwitchId: resolvedVSwitchId,
                    hostOnLinkIpv4SubnetsOverride: hostOnLinkSubnetsSnapshot);
                EnsureHostAddressChangeSubscribed(
                    FormatHostIpFingerprint(hostIpv4Snapshot, hostIpv6Snapshot, hostOnLinkSubnetsSnapshot));
            }

            _managedEndpoints[endpointId] = new ManagedEndpointState(
                networkId,
                topology?.SubnetPrefix,
                topology?.GatewayAddress,
                isPerSandboxNetwork,
                networkConfig,
                resolvedVSwitchId);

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

    private static (string SubnetPrefix, string GatewayAddress, Guid? VSwitchId) ResolveLiveEndpointIpv4Topology(
        SafeHcnEndpointHandle endpointHandle,
        Guid endpointId)
    {
        string endpointPropsJson = ComputeNetwork.QueryEndpointProperties(endpointHandle, s_detailedQueryJson);
        HcnEndpointProperties? endpointProps = JsonSerializer.Deserialize(
            endpointPropsJson,
            HcnJsonContext.Default.HcnEndpointProperties);

        string? liveSubnet = null;
        string? liveGateway = null;
        Guid? vSwitchId = TryExtractVSwitchId(endpointProps?.AdditionalParams)
            ?? TryExtractVSwitchId(endpointProps?.Health);

        if (endpointProps is not null && endpointProps.HostComputeNetwork != Guid.Empty)
        {
            using SafeHcnNetworkHandle networkHandle = ComputeNetwork.OpenNetwork(endpointProps.HostComputeNetwork);
            (string SubnetPrefix, string GatewayAddress, Guid? NetworkSwitchId)? topology = TryResolveIpv4NetworkTopology(networkHandle);
            if (topology.HasValue)
            {
                liveSubnet = topology.Value.SubnetPrefix;
                liveGateway = topology.Value.GatewayAddress;
                vSwitchId ??= topology.Value.NetworkSwitchId;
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

        return (liveSubnet, liveGateway, vSwitchId);
    }

    private static (string SubnetPrefix, string GatewayAddress, Guid? VSwitchId)? TryResolveIpv4NetworkTopology(
        SafeHcnNetworkHandle networkHandle)
    {
        try
        {
            string propsJson = ComputeNetwork.QueryNetworkProperties(networkHandle, s_detailedQueryJson);
            HcnNetworkProperties? props = JsonSerializer.Deserialize(propsJson, HcnJsonContext.Default.HcnNetworkProperties);
            if (props?.Ipams is null)
            {
                return null;
            }

            Guid? vSwitchId = TryExtractVSwitchId(props.Health)
                ?? TryExtractVSwitchId(props.AdditionalParams);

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
                            return (subnet.IpAddressPrefix.Trim(), route.NextHop.Trim(), vSwitchId);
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

    internal static Guid? TryExtractVSwitchId(JsonElement? container)
    {
        if (!container.HasValue)
        {
            return null;
        }

        return TryExtractVSwitchIdCore(container.Value, maxDepth: 8);
    }

    private static Guid? TryExtractVSwitchIdCore(JsonElement element, int maxDepth)
    {
        if (maxDepth <= 0)
        {
            return null;
        }

        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (JsonProperty property in element.EnumerateObject())
                {
                    if (property.Value.ValueKind == JsonValueKind.String
                        && (string.Equals(property.Name, "SwitchId", StringComparison.OrdinalIgnoreCase)
                            || string.Equals(property.Name, "SwitchGuid", StringComparison.OrdinalIgnoreCase)
                            || string.Equals(property.Name, "VSwitchId", StringComparison.OrdinalIgnoreCase)
                            || string.Equals(property.Name, "VirtualSwitchId", StringComparison.OrdinalIgnoreCase)))
                    {
                        if (Guid.TryParse(property.Value.GetString(), out Guid parsed) && parsed != Guid.Empty)
                        {
                            return parsed;
                        }
                    }

                    Guid? nested = TryExtractVSwitchIdCore(property.Value, maxDepth - 1);
                    if (nested.HasValue)
                    {
                        return nested;
                    }
                }

                return null;

            case JsonValueKind.Array:
                foreach (JsonElement item in element.EnumerateArray())
                {
                    Guid? nested = TryExtractVSwitchIdCore(item, maxDepth - 1);
                    if (nested.HasValue)
                    {
                        return nested;
                    }
                }

                return null;

            case JsonValueKind.String:
                // HNS Health.Extra / Extra.Resources may embed JSON as a serialized string.
                string? rawText = element.GetString();
                if (!string.IsNullOrWhiteSpace(rawText))
                {
                    ReadOnlySpan<char> trimmed = rawText.AsSpan().Trim();
                    if (trimmed.Length >= 2 && (trimmed[0] == '{' || trimmed[0] == '['))
                    {
                        try
                        {
                            using JsonDocument embedded = JsonDocument.Parse(rawText);
                            return TryExtractVSwitchIdCore(embedded.RootElement, maxDepth - 1);
                        }
                        catch (JsonException)
                        {
                        }
                    }
                }

                return null;

            default:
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
        IReadOnlyCollection<string>? hostIpv4AddressesOverride,
        IReadOnlyCollection<string>? hostOnLinkIpv4SubnetsOverride = null,
        string? sandboxSubnetCidr = null,
        string? gatewayAddress = null)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var ordered = new List<string>(s_rfc1918AndLinkLocalPrefixes.Length + 6);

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

        IReadOnlyCollection<string> onLinkSubnets = hostOnLinkIpv4SubnetsOverride
            ?? (hostIpv4AddressesOverride is null ? DetectHostOnLinkIpv4Subnets() : []);
        foreach (string rawSubnet in onLinkSubnets)
        {
            if (string.IsNullOrWhiteSpace(rawSubnet))
            {
                continue;
            }

            string normalized = NormalizeAddressPrefix(rawSubnet);
            if (!WfpIsolationManager.TryParseIpv4Cidr(normalized, out WfpIsolationManager.Ipv4Cidr parsedSubnet)
                || WfpIsolationManager.IsIpv4CidrCoveredByPrivateOrLinkLocal(parsedSubnet.Address, parsedSubnet.PrefixLength)
                || WfpIsolationManager.IsIpv4CidrInRfc2544BenchmarkRange(parsedSubnet.Address, parsedSubnet.PrefixLength)
                || WfpIsolationManager.DoesIpv4CidrOverlapSandboxOrGateway(normalized, sandboxSubnetCidr, gatewayAddress))
            {
                continue;
            }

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
        string[] tokens = rawAddress.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (tokens.Length == 0)
        {
            return rawAddress.Trim();
        }

        if (tokens.Length == 1)
        {
            return NormalizeSingleAddressPrefix(tokens[0]);
        }

        var normalized = new List<string>(tokens.Length);
        for (int i = 0; i < tokens.Length; i++)
        {
            normalized.Add(NormalizeSingleAddressPrefix(tokens[i]));
        }

        return string.Join(',', normalized);
    }

    private static string NormalizeSingleAddressPrefix(string trimmed)
    {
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

    private static string? NormalizeAclProtocol(string? protocol, bool hasPortConstraint)
    {
        if (string.IsNullOrWhiteSpace(protocol))
        {
            return hasPortConstraint ? "6,17" : HcnProtocolAny;
        }

        string normalized = protocol.Trim().ToUpperInvariant();
        if (normalized is "ANY" or "ALL" or "*")
        {
            return hasPortConstraint ? "6,17" : HcnProtocolAny;
        }

        if (normalized == "BOTH")
        {
            return "6,17";
        }

        string[] tokens = normalized.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (tokens.Length == 0)
        {
            return hasPortConstraint ? "6,17" : HcnProtocolAny;
        }

        var numericProtocols = new List<string>(tokens.Length);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < tokens.Length; i++)
        {
            string token = tokens[i];
            if (token is "ANY" or "ALL" or "*")
            {
                return hasPortConstraint ? "6,17" : HcnProtocolAny;
            }

            if (token == "BOTH")
            {
                if (seen.Add("6"))
                {
                    numericProtocols.Add("6");
                }

                if (seen.Add("17"))
                {
                    numericProtocols.Add("17");
                }

                continue;
            }

            string mapped = token switch
            {
                "TCP" => "6",
                "UDP" => "17",
                "ICMP" or "ICMPV4" => "1",
                "ICMPV6" => "58",
                _ => token,
            };

            if (seen.Add(mapped))
            {
                numericProtocols.Add(mapped);
            }
        }

        return string.Join(',', numericProtocols);
    }

    private static string? NormalizePortSpecification(string? remotePorts)
    {
        if (string.IsNullOrWhiteSpace(remotePorts))
        {
            return null;
        }

        string trimmed = remotePorts.Trim();
        if (trimmed is "*" or "ANY" or "any")
        {
            return null;
        }

        string[] tokens = trimmed.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (tokens.Length == 0)
        {
            return null;
        }

        for (int i = 0; i < tokens.Length; i++)
        {
            int dash = tokens[i].IndexOf('-', StringComparison.Ordinal);
            if (dash >= 0)
            {
                string low = tokens[i][..dash].Trim();
                string high = tokens[i][(dash + 1)..].Trim();
                tokens[i] = $"{low}-{high}";
            }
        }

        return string.Join(',', tokens);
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
        NetworkProfileConfig? NetworkConfig = null,
        Guid? VSwitchId = null);

    private static partial class NativeHcnStats
    {
        [LibraryImport("computenetwork.dll", StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcnQueryEndpointStats(
            SafeHcnEndpointHandle endpoint,
            string query,
            out nint stats,
            out nint errorRecord);
    }
}
