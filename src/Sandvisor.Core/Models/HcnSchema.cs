using System.Text.Json;
using System.Text.Json.Serialization;

namespace Sandvisor.Core.Models;

public sealed record HcnNetworkDocument(
    SchemaVersion SchemaVersion,
    string Name,
    string Type,
    uint Flags,
    IReadOnlyList<HcnIpam>? Ipams = null,
    HcnDns? Dns = null,
    IReadOnlyList<HcnNetworkPolicy>? Policies = null,
    string? Owner = "Sandvisor");

public sealed record HcnIpam(
    string Type,
    IReadOnlyList<HcnSubnet> Subnets);

public sealed record HcnSubnet(
    string IpAddressPrefix,
    IReadOnlyList<HcnRoute>? Routes = null);

public sealed record HcnRoute(
    string NextHop,
    string DestinationPrefix,
    byte? Metric = null);

public sealed record HcnDns(
    string? Domain = null,
    IReadOnlyList<string>? ServerList = null,
    IReadOnlyList<string>? Search = null);

public sealed record HcnNetworkPolicy(
    string Type,
    JsonElement Settings);

public sealed record HcnNetAdapterNamePolicySettings(
    string NetworkAdapterName);

public sealed record HcnVSwitchExtensionPolicySettings(
    Guid ExtensionID,
    bool Enable);

public sealed record HcnEndpointDocument(
    SchemaVersion SchemaVersion,
    string Name,
    Guid HostComputeNetwork,
    uint Flags,
    IReadOnlyList<HcnEndpointPolicy>? Policies = null,
    string? Owner = "Sandvisor");

public sealed record HcnEndpointPolicy(
    string Type,
    JsonElement Settings);

public sealed record HcnAclPolicyDocument(
    string Type,
    HcnAclPolicySettings Settings);

public sealed record HcnAclPolicySettings(
    string Id,
    string Action,
    string Direction,
    string RuleType,
    ushort Priority,
    string? Protocols = null,
    string? LocalAddresses = null,
    string? RemoteAddresses = null,
    string? LocalPorts = null,
    string? RemotePorts = null);

public sealed record HcnPortMappingPolicyDocument(
    string Type,
    HcnPortMappingPolicySettings Settings);

public sealed record HcnPortMappingPolicySettings(
    uint Protocol,
    ushort InternalPort,
    ushort ExternalPort,
    uint Flags = 0);

public sealed record HcnModifyEndpointPoliciesRequest(
    string ResourceType,
    string RequestType,
    HcnEndpointPolicyList Settings);

public sealed record HcnEndpointPolicyList(
    IReadOnlyList<HcnEndpointPolicy>? Policies = null);

public sealed record HcnQuery(
    SchemaVersion SchemaVersion,
    uint Flags = 0,
    string? Filter = null);

public sealed record HcnNetworkProperties(
    Guid ID,
    string Name,
    string Type,
    uint Flags,
    IReadOnlyList<HcnIpam>? Ipams = null,
    JsonElement? AdditionalParams = null,
    JsonElement? Health = null);

public sealed record HcnEndpointProperties(
    Guid ID,
    string Name,
    Guid HostComputeNetwork,
    string? MacAddress = null,
    IReadOnlyList<HcnIpConfiguration>? IpConfigurations = null,
    IReadOnlyList<HcnRoute>? Routes = null,
    IReadOnlyList<HcnEndpointPolicy>? Policies = null,
    JsonElement? AdditionalParams = null,
    JsonElement? Health = null);

public sealed record HcnIpConfiguration(
    string IpAddress,
    ushort PrefixLength);

public static class HcnNetworkFlags
{
    public const uint None = 0;
    public const uint EnableDnsProxy = 1;
    public const uint EnableDhcpServer = 2;
    public const uint EnableNonPersistent = 8;
    public const uint IsolateVSwitch = 32;
}

public static class HcnEndpointFlags
{
    public const uint None = 0;
    public const uint DisableInterComputeCommunication = 2;
}

[JsonSourceGenerationOptions(
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    WriteIndented = false)]
[JsonSerializable(typeof(HcnNetworkDocument))]
[JsonSerializable(typeof(HcnNetworkPolicy))]
[JsonSerializable(typeof(HcnNetAdapterNamePolicySettings))]
[JsonSerializable(typeof(HcnVSwitchExtensionPolicySettings))]
[JsonSerializable(typeof(HcnEndpointDocument))]
[JsonSerializable(typeof(HcnEndpointPolicy))]
[JsonSerializable(typeof(HcnEndpointPolicyList))]
[JsonSerializable(typeof(HcnAclPolicyDocument))]
[JsonSerializable(typeof(HcnAclPolicySettings))]
[JsonSerializable(typeof(HcnPortMappingPolicyDocument))]
[JsonSerializable(typeof(HcnPortMappingPolicySettings))]
[JsonSerializable(typeof(HcnModifyEndpointPoliciesRequest))]
[JsonSerializable(typeof(HcnQuery))]
[JsonSerializable(typeof(HcnNetworkProperties))]
[JsonSerializable(typeof(HcnEndpointProperties))]
[JsonSerializable(typeof(Guid[]))]
public sealed partial class HcnJsonContext : JsonSerializerContext;
