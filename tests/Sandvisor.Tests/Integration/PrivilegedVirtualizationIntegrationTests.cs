using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.App.Rail;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

[Trait("Category", "PrivilegedHyperV")]
public sealed class PrivilegedVirtualizationIntegrationTests : IAsyncDisposable
{
    private const string TestIsoEnvVar = "SANDVISOR_TEST_ISO";
    private const string TestTemplateVhdxEnvVar = "SANDVISOR_TEST_TEMPLATE_VHDX";
    private const string TestAotGuestAgentEnvVar = "SANDVISOR_TEST_AOT_GUEST_AGENT";
    private const string TestAotAppEnvVar = "SANDVISOR_TEST_AOT_APP";
    private const string TestE2eExeEnvVar = "SANDVISOR_TEST_E2E_EXE";
    private const string TestE2eReportEnvVar = "SANDVISOR_E2E_REPORT_PATH";
    private const string BenchmarkOutputEnvVar = "SANDVISOR_BENCHMARK_OUTPUT";

    private static readonly string s_hcnDefaultQueryJson =
        JsonSerializer.Serialize(new HcnQuery(new SchemaVersion(2, 0)), HcnJsonContext.Default.HcnQuery);

    private readonly HcnNetworkManager _hcnNetworkManager = new(wfpSubLayerKey: Guid.NewGuid());
    private readonly List<Guid> _createdEndpointIds = [];
    private readonly List<Guid> _createdNetworkIds = [];

    [Fact]
    public void GpuDiscoveryEnumeratesPartitionableGpusCleanly()
    {
        IReadOnlyList<HostGpuDeviceInfo> gpus = GpuDiscovery.EnumeratePartitionableGpus();
        Assert.NotNull(gpus);

        string repositoryRoot = Path.GetFullPath(GpuDiscovery.GetHostDriverStoreFileRepositoryPath());
        foreach (HostGpuDeviceInfo gpu in gpus)
        {
            Assert.False(string.IsNullOrWhiteSpace(gpu.Name));
            Assert.False(string.IsNullOrWhiteSpace(gpu.DeviceInterfacePath));

            HostGpuDeviceInfo? found = GpuDiscovery.FindGpuByInterfacePath(gpu.DeviceInterfacePath);
            Assert.NotNull(found);
            Assert.Equal(gpu.DeviceInterfacePath, found.DeviceInterfacePath, StringComparer.OrdinalIgnoreCase);

            if (!string.IsNullOrWhiteSpace(gpu.DriverStoreFolderPath))
            {
                Assert.True(Directory.Exists(gpu.DriverStoreFolderPath));
                Assert.StartsWith(
                    repositoryRoot,
                    Path.GetFullPath(gpu.DriverStoreFolderPath),
                    StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    [Fact]
    public async Task HcnNetworkManagerCreatesInternetOnlyEndpointUpdatesAclAndTearsDownCleanly()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // AirGapped mode must never allocate a virtual NIC or HCN endpoint.
        HcnEndpointAllocation? airGappedEndpoint = await _hcnNetworkManager.CreateEndpointAsync(
            $"test-airgap-{Guid.NewGuid():N}",
            new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            ct);
        Assert.Null(airGappedEndpoint);

        // Verify VFP Switch ACL policy generation for InternetOnly and StandardNat whitelist/IPv6/PortMapping ordering.
        IReadOnlyList<HcnAclPolicyDocument> internetOnlyPolicies = HcnNetworkManager.BuildAclPolicies(
            new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            hostIpv4AddressesOverride: ["192.168.50.10"],
            hostIpv6AddressesOverride: []);

        Assert.Contains(
            internetOnlyPolicies,
            policy => policy.Type == "ACL"
                && policy.Settings.Action == "Allow"
                && policy.Settings.RuleType == "Switch"
                && policy.Settings.Priority == HcnNetworkManager.PriorityAllowGatewayServices
                && policy.Settings.RemotePorts == "53");

        HcnAclPolicyDocument blockPrivatePolicy = Assert.Single(
            internetOnlyPolicies,
            policy => policy.Settings.Id == "sandvisor-block-private-and-host"
                && policy.Settings.Action == "Block"
                && policy.Settings.Priority == HcnNetworkManager.PriorityBlockPrivateAndHost);
        Assert.Equal("Switch", blockPrivatePolicy.Settings.RuleType);
        Assert.Contains("10.0.0.0/8", blockPrivatePolicy.Settings.RemoteAddresses, StringComparison.Ordinal);
        Assert.Contains("172.16.0.0/12", blockPrivatePolicy.Settings.RemoteAddresses, StringComparison.Ordinal);
        Assert.Contains("192.168.0.0/16", blockPrivatePolicy.Settings.RemoteAddresses, StringComparison.Ordinal);
        Assert.Contains("169.254.0.0/16", blockPrivatePolicy.Settings.RemoteAddresses, StringComparison.Ordinal);
        Assert.Contains("192.168.50.10/32", blockPrivatePolicy.Settings.RemoteAddresses, StringComparison.Ordinal);

        HcnAclPolicyDocument blockIpv6Policy = Assert.Single(
            internetOnlyPolicies,
            policy => policy.Settings.Id == "sandvisor-block-ipv6-private"
                && policy.Settings.Action == "Block"
                && policy.Settings.Priority == HcnNetworkManager.PriorityBlockIpv6Private);
        Assert.Equal("Switch", blockIpv6Policy.Settings.RuleType);
        Assert.Equal("Out", blockIpv6Policy.Settings.Direction);
        Assert.Equal(HcnNetworkManager.Ipv6BlockedPrivateAndLinkLocalPrefixes, blockIpv6Policy.Settings.RemoteAddresses);

        Assert.Contains(
            internetOnlyPolicies,
            policy => policy.Settings.Action == "Allow"
                && policy.Settings.Priority == HcnNetworkManager.PriorityAllowInternet
                && policy.Settings.RemoteAddresses == "0.0.0.0/0");

        var standardNatConfig = new NetworkProfileConfig(
            NetworkIsolationMode.StandardNat,
            WhitelistRules:
            [
                new NetworkWhitelistRule("proxy", "Local proxy", "192.168.50.10", "TCP", "7890"),
                new NetworkWhitelistRule("dev-range", "Local dev ports", "192.168.50.10/32", "TCP", "8000-8080"),
            ],
            PortMappings:
            [
                new PortMappingRule("TCP", InternalPort: 8080, ExternalPort: 18080),
            ]);
        IReadOnlyList<HcnAclPolicyDocument> standardNatPolicies = HcnNetworkManager.BuildAclPolicies(
            standardNatConfig,
            hostIpv4AddressesOverride: ["192.168.50.10"],
            gatewayAddressOverride: "172.24.160.1");
        HcnAclPolicyDocument whitelistPolicy = Assert.Single(
            standardNatPolicies,
            policy => policy.Settings.Id == "sandvisor-whitelist-proxy");
        Assert.True(whitelistPolicy.Settings.Priority < HcnNetworkManager.PriorityBlockPrivateAndHost);
        Assert.Equal("6", whitelistPolicy.Settings.Protocols);
        Assert.Equal("192.168.50.10/32", whitelistPolicy.Settings.RemoteAddresses);
        Assert.Equal("7890", whitelistPolicy.Settings.RemotePorts);

        IReadOnlyList<HcnEndpointPolicy> combinedPolicies = HcnNetworkManager.BuildEndpointPolicies(
            standardNatConfig,
            hostIpv4AddressesOverride: ["192.168.50.10"],
            gatewayAddressOverride: "172.24.160.1");
        Assert.Contains(
            combinedPolicies,
            policy => policy.Type == "PortMapping"
                && JsonSerializer.Deserialize(policy.Settings, HcnJsonContext.Default.HcnPortMappingPolicySettings) is
                    { Protocol: 6, InternalPort: 8080, ExternalPort: 18080 });

        IReadOnlyList<string> hostAdapters = HostNetworkTopologyDiscovery.EnumerateHostNetworkAdapters();
        Assert.DoesNotContain(hostAdapters, name => name.StartsWith("vEthernet", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(hostAdapters, name => name.Contains("Loopback", StringComparison.OrdinalIgnoreCase));

        Assert.NotEqual(Guid.Empty, WfpIsolationManager.DefaultSubLayerKey);

        // Create two InternetOnly endpoints and verify each receives its own isolated per-sandbox ICS network,
        // distinct IPv4 subnet/gateway, and real kernel-mode WFP filters in Windows BFE.
        string sandboxIdA = $"test-net-a-{Guid.NewGuid():N}"[..20];
        string sandboxIdB = $"test-net-b-{Guid.NewGuid():N}"[..20];

        HcnEndpointAllocation? allocation = await _hcnNetworkManager.CreateEndpointAsync(
            sandboxIdA,
            new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            ct);
        Assert.NotNull(allocation);
        _createdEndpointIds.Add(allocation.EndpointId);
        _createdNetworkIds.Add(allocation.NetworkId);

        HcnEndpointAllocation? allocationB = await _hcnNetworkManager.CreateEndpointAsync(
            sandboxIdB,
            new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            ct);
        Assert.NotNull(allocationB);
        _createdEndpointIds.Add(allocationB.EndpointId);
        _createdNetworkIds.Add(allocationB.NetworkId);

        Assert.NotEqual(Guid.Empty, allocation.EndpointId);
        Assert.NotEqual(Guid.Empty, allocation.NetworkId);
        Assert.Equal(NetworkIsolationMode.InternetOnly, allocation.Mode);
        Assert.NotEqual(allocation.EndpointId, allocationB.EndpointId);
        Assert.NotEqual(allocation.NetworkId, allocationB.NetworkId);

        // Both per-sandbox ICS networks must be enumerated as Sandvisor-managed networks.
        IReadOnlyList<HcnNetworkProperties> managedNetworks =
            await _hcnNetworkManager.EnumerateSandvisorNetworksAsync(ct);
        HcnNetworkProperties networkA = Assert.Single(managedNetworks, network => network.ID == allocation.NetworkId);
        HcnNetworkProperties networkB = Assert.Single(managedNetworks, network => network.ID == allocationB.NetworkId);
        Assert.StartsWith(HcnNetworkManager.NatNetworkNamePrefix, networkA.Name, StringComparison.OrdinalIgnoreCase);
        Assert.StartsWith(HcnNetworkManager.NatNetworkNamePrefix, networkB.Name, StringComparison.OrdinalIgnoreCase);

        // Resolve live IPv4 subnets and gateways from both ICS networks to prove distinct L2/L3 isolation.
        (string liveSubnetA, string liveGateway) = ResolveLiveNetworkSubnetAndGateway(allocation.NetworkId);
        (string liveSubnetB, string liveGatewayB) = ResolveLiveNetworkSubnetAndGateway(allocationB.NetworkId);
        Assert.False(string.IsNullOrWhiteSpace(liveSubnetA));
        Assert.False(string.IsNullOrWhiteSpace(liveGateway));
        Assert.False(string.IsNullOrWhiteSpace(liveSubnetB));
        Assert.False(string.IsNullOrWhiteSpace(liveGatewayB));
        Assert.NotEqual(liveSubnetA, liveSubnetB, StringComparer.OrdinalIgnoreCase);
        Assert.NotEqual(liveGateway, liveGatewayB, StringComparer.OrdinalIgnoreCase);

        // Verify real kernel WFP filters exist in Windows BFE for both sandboxes.
        IReadOnlyList<ulong> initialWfpFiltersA = _hcnNetworkManager.GetActiveWfpFilterIds(allocation.EndpointId);
        IReadOnlyList<ulong> initialWfpFiltersB = _hcnNetworkManager.GetActiveWfpFilterIds(allocationB.EndpointId);
        Assert.NotEmpty(initialWfpFiltersA);
        Assert.NotEmpty(initialWfpFiltersB);
        Assert.All(initialWfpFiltersA, filterId => Assert.True(_hcnNetworkManager.IsWfpFilterActiveInKernel(filterId)));
        Assert.All(initialWfpFiltersB, filterId => Assert.True(_hcnNetworkManager.IsWfpFilterActiveInKernel(filterId)));

        // Query live endpoint properties directly via computenetwork.dll.
        using (SafeHcnEndpointHandle endpointHandle = ComputeNetwork.OpenEndpoint(allocation.EndpointId))
        {
            string propsJson = ComputeNetwork.QueryEndpointProperties(endpointHandle, s_hcnDefaultQueryJson);
            HcnEndpointProperties? properties = JsonSerializer.Deserialize(
                propsJson,
                HcnJsonContext.Default.HcnEndpointProperties);

            Assert.NotNull(properties);
            Assert.Equal(allocation.EndpointId, properties.ID);
            Assert.Equal(allocation.NetworkId, properties.HostComputeNetwork);
            Assert.Equal(allocation.EndpointName, properties.Name);
        }

        // Apply live StandardNat update (single port + port range whitelist + PortMapping) and verify both
        // HCN policies and kernel WFP filters update atomically with zero errors.
        await _hcnNetworkManager.UpdateEndpointAclAsync(allocation.EndpointId, standardNatConfig, ct);

        IReadOnlyList<ulong> updatedWfpFiltersA = _hcnNetworkManager.GetActiveWfpFilterIds(allocation.EndpointId);
        Assert.True(updatedWfpFiltersA.Count > initialWfpFiltersA.Count);
        Assert.All(initialWfpFiltersA, oldId => Assert.False(_hcnNetworkManager.IsWfpFilterActiveInKernel(oldId)));
        Assert.All(updatedWfpFiltersA, newId => Assert.True(_hcnNetworkManager.IsWfpFilterActiveInKernel(newId)));

        using (SafeHcnEndpointHandle updatedHandle = ComputeNetwork.OpenEndpoint(allocation.EndpointId))
        {
            string updatedJson = ComputeNetwork.QueryEndpointProperties(updatedHandle, s_hcnDefaultQueryJson);
            HcnEndpointProperties? updatedProps = JsonSerializer.Deserialize(
                updatedJson,
                HcnJsonContext.Default.HcnEndpointProperties);

            Assert.NotNull(updatedProps);
            Assert.NotNull(updatedProps.Policies);

            List<HcnAclPolicySettings> liveAcls = [];
            List<HcnPortMappingPolicySettings> livePortMappings = [];
            foreach (HcnEndpointPolicy policy in updatedProps.Policies)
            {
                if (string.Equals(policy.Type, "ACL", StringComparison.OrdinalIgnoreCase))
                {
                    HcnAclPolicySettings? acl = JsonSerializer.Deserialize(
                        policy.Settings,
                        HcnJsonContext.Default.HcnAclPolicySettings);
                    if (acl is not null)
                    {
                        liveAcls.Add(acl);
                    }
                }
                else if (string.Equals(policy.Type, "PortMapping", StringComparison.OrdinalIgnoreCase))
                {
                    HcnPortMappingPolicySettings? mapping = JsonSerializer.Deserialize(
                        policy.Settings,
                        HcnJsonContext.Default.HcnPortMappingPolicySettings);
                    if (mapping is not null)
                    {
                        livePortMappings.Add(mapping);
                    }
                }
            }

            Assert.Contains(
                liveAcls,
                acl => string.Equals(acl.Id, "sandvisor-allow-gateway-dns", StringComparison.OrdinalIgnoreCase)
                    && string.Equals(acl.RemoteAddresses, $"{liveGateway}/32", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(
                liveAcls,
                acl => string.Equals(acl.Id, "sandvisor-block-ipv6-private", StringComparison.OrdinalIgnoreCase)
                    && !string.IsNullOrWhiteSpace(acl.RemoteAddresses)
                    && acl.RemoteAddresses.StartsWith(HcnNetworkManager.Ipv6BlockedPrivateAndLinkLocalPrefixes, StringComparison.OrdinalIgnoreCase));
            Assert.Contains(
                liveAcls,
                acl => string.Equals(acl.Id, "sandvisor-whitelist-proxy", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(
                livePortMappings,
                mapping => mapping.Protocol == 6 && mapping.InternalPort == 8080 && mapping.ExternalPort == 18080);
        }

        // Deleting endpoint B must remove B's WFP filters, HCN endpoint, and dedicated ICS network without affecting A.
        await _hcnNetworkManager.DeleteEndpointAsync(allocationB.EndpointId, ct);
        _createdEndpointIds.Remove(allocationB.EndpointId);
        _createdNetworkIds.Remove(allocationB.NetworkId);

        Assert.Empty(_hcnNetworkManager.GetActiveWfpFilterIds(allocationB.EndpointId));
        Assert.All(initialWfpFiltersB, filterId => Assert.False(_hcnNetworkManager.IsWfpFilterActiveInKernel(filterId)));
        Assert.All(updatedWfpFiltersA, filterId => Assert.True(_hcnNetworkManager.IsWfpFilterActiveInKernel(filterId)));

        HcnOperationException epBNotFoundEx = Assert.Throws<HcnOperationException>(
            () => ComputeNetwork.OpenEndpoint(allocationB.EndpointId));
        Assert.Equal(ComputeNetwork.HcnErrorEndpointNotFound, epBNotFoundEx.HResult);

        HcnOperationException netBNotFoundEx = Assert.Throws<HcnOperationException>(
            () => ComputeNetwork.OpenNetwork(allocationB.NetworkId));
        Assert.Equal(ComputeNetwork.HcnErrorNetworkNotFound, netBNotFoundEx.HResult);

        // Deleting endpoint A must remove A's WFP filters, HCN endpoint, and dedicated ICS network cleanly.
        await _hcnNetworkManager.DeleteEndpointAsync(allocation.EndpointId, ct);
        _createdEndpointIds.Remove(allocation.EndpointId);
        _createdNetworkIds.Remove(allocation.NetworkId);

        Assert.Empty(_hcnNetworkManager.GetActiveWfpFilterIds(allocation.EndpointId));
        Assert.All(updatedWfpFiltersA, filterId => Assert.False(_hcnNetworkManager.IsWfpFilterActiveInKernel(filterId)));

        HcnOperationException notFoundEx = Assert.Throws<HcnOperationException>(
            () => ComputeNetwork.OpenEndpoint(allocation.EndpointId));
        Assert.Equal(ComputeNetwork.HcnErrorEndpointNotFound, notFoundEx.HResult);

        HcnOperationException netANotFoundEx = Assert.Throws<HcnOperationException>(
            () => ComputeNetwork.OpenNetwork(allocation.NetworkId));
        Assert.Equal(ComputeNetwork.HcnErrorNetworkNotFound, netANotFoundEx.HResult);
    }

    [Fact]
    public async Task HcsComputeManagerValidatesSaveStateBuildsSchemaV25AndEnumeratesLiveVms()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        var manager = new HcsComputeManager();

        SandboxProfile plainProfile = CreateSampleProfile(
            gpuMode: GpuMode.Disabled,
            networkMode: NetworkIsolationMode.AirGapped,
            sharedFolders: [new SharedFolderRule("copy", @"C:\Temp\a", @"C:\Users\SandvisorUser\Desktop\a", ReadOnly: true, UseSingleCopy: true)]);

        SandboxProfile gpuProfile = plainProfile with
        {
            Gpu = new GpuSettings(GpuMode.Default),
            Network = new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
        };

        SandboxProfile plan9Profile = plainProfile with
        {
            SharedFolders = [new SharedFolderRule("work", @"C:\Temp\work", @"Z:\work", ReadOnly: true, UseSingleCopy: false)],
        };

        // CanSaveVmState must allow plain/single-copy VMs and reject GPU-PV or Plan 9 VMs.
        Assert.True(HcsComputeManager.CanSaveVmState(plainProfile));
        Assert.False(HcsComputeManager.CanSaveVmState(gpuProfile));
        Assert.False(HcsComputeManager.CanSaveVmState(plan9Profile));
        Assert.False(HcsComputeManager.CanSaveVmState(
            plainProfile,
            extraPlan9Shares: [new HcsPlan9Share("extra", "extra", @"C:\Temp", SandvisorConstants.Plan9Port, 1)]));

        // Verify Schema V2.5 JSON generation for both AirGapped and GPU-PV + InternetOnly documents.
        string airGappedJson = manager.BuildComputeSystemDocument(
            plainProfile,
            vhdxPath: @"C:\ProgramData\Sandvisor\Instances\test.vhdx",
            guestOwnerSid: ProcessTokenHelper.GetCurrentUserSid(),
            endpointId: Guid.NewGuid());

        using (JsonDocument parsed = JsonDocument.Parse(airGappedJson))
        {
            Assert.Equal(JsonValueKind.Object, parsed.RootElement.ValueKind);
        }

        HcsComputeSystemDocument? airGappedDoc = JsonSerializer.Deserialize(
            airGappedJson,
            HcsJsonContext.Default.HcsComputeSystemDocument);
        Assert.NotNull(airGappedDoc);
        Assert.Equal(new SchemaVersion(2, 5), airGappedDoc.SchemaVersion);
        Assert.Equal(HcsComputeManager.SandvisorOwner, airGappedDoc.Owner);
        Assert.Null(airGappedDoc.VirtualMachine.Devices.NetworkAdapters);

        Dictionary<string, HcsHvSocketServiceConfig>? serviceTable =
            airGappedDoc.VirtualMachine.Devices.HvSocket?.HvSocketConfig.ServiceTable;
        Assert.NotNull(serviceTable);
        Assert.Contains(SandvisorConstants.ControlChannelServiceId.ToString("D"), serviceTable.Keys);
        Assert.Contains(SandvisorConstants.RdpTunnelServiceId.ToString("D"), serviceTable.Keys);
        Assert.DoesNotContain(SandvisorConstants.Plan9ServiceId.ToString("D"), serviceTable.Keys);

        Guid endpointId = Guid.NewGuid();
        const string FakeGpuCacheVhdx = @"C:\ProgramData\Sandvisor\cache\gpu-drivers-deadbeef12345678.vhdx";
        string gpuJson = manager.BuildComputeSystemDocument(
            gpuProfile,
            vhdxPath: @"C:\ProgramData\Sandvisor\Instances\gpu-test.vhdx",
            endpointId: endpointId,
            gpuDriverCacheVhdxPath: FakeGpuCacheVhdx);

        HcsComputeSystemDocument? gpuDoc = JsonSerializer.Deserialize(
            gpuJson,
            HcsJsonContext.Default.HcsComputeSystemDocument);
        Assert.NotNull(gpuDoc);
        Assert.NotNull(gpuDoc.VirtualMachine.Devices.NetworkAdapters);
        Assert.Equal(endpointId, gpuDoc.VirtualMachine.Devices.NetworkAdapters["0"].EndpointId);
        // GPU driver cache attaches read-only at Scsi["0"]["1"] with zero Plan 9 shares for GPU-PV.
        Assert.NotNull(gpuDoc.VirtualMachine.Devices.Scsi);
        Assert.True(gpuDoc.VirtualMachine.Devices.Scsi["0"].Attachments.TryGetValue("1", out HcsAttachment? lun1));
        Assert.Equal(FakeGpuCacheVhdx, lun1.Path);
        Assert.True(lun1.ReadOnly);
        Assert.Null(gpuDoc.VirtualMachine.Devices.Plan9);

        // GPU-PV is applied post-boot via HcsModifyComputeSystem using explicit AssignmentMode="List"
        // with canonical uppercase GPUPARAV interface path (never AssignmentMode="Default").
        Assert.Null(HcsComputeManager.BuildGpuConfiguration(gpuProfile.Gpu, hostGpus: null));
        HostGpuDeviceInfo[] sampleGpus =
        [
            new(
                Name: "Test GPU",
                DeviceInterfacePath: @"\\?\PCI#VEN_10DE&DEV_2684#0000#{064092b3-625e-43bf-9eb5-dc845897dd59}\gpuparav",
                DriverStoreFolderPath: @"C:\Windows\System32\DriverStore\FileRepository\nv_dispi.inf_amd64_test"),
        ];
        HcsGpuConfiguration? runtimeGpu = HcsComputeManager.BuildGpuConfiguration(gpuProfile.Gpu, sampleGpus);
        Assert.NotNull(runtimeGpu);
        Assert.Equal("List", runtimeGpu.AssignmentMode);
        Assert.NotNull(runtimeGpu.AssignmentRequest);
        Assert.Equal(
            (ushort)0xFFFF,
            runtimeGpu.AssignmentRequest[@"\\?\PCI#VEN_10DE&DEV_2684#0000#{064092b3-625e-43bf-9eb5-dc845897dd59}\GPUPARAV"]);

        // User-configured profile.SharedFolders are intentionally excluded from initial CreateComputeSystemDocument
        // (they are attached at runtime with a verified caller identity token), while CanSaveVmState remains false
        // and explicit plan9Shares still deduplicate colliding AccessNames.
        SandboxProfile dupShareProfile = plainProfile with
        {
            SharedFolders =
            [
                new SharedFolderRule("folder-a", @"C:\Temp\a", @"Z:\Shared", ReadOnly: true, UseSingleCopy: false),
                new SharedFolderRule("folder-b", @"C:\Temp\b", @"Z:\shared", ReadOnly: false, UseSingleCopy: false),
            ],
        };
        Assert.False(HcsComputeManager.CanSaveVmState(dupShareProfile));
        HcsComputeSystemDocument userShareDoc = manager.CreateComputeSystemDocument(
            dupShareProfile,
            vhdxPath: @"C:\ProgramData\Sandvisor\Instances\dup-test.vhdx");
        Assert.Null(userShareDoc.VirtualMachine.Devices.Plan9);

        HcsComputeSystemDocument explicitDupDoc = manager.CreateComputeSystemDocument(
            plainProfile,
            vhdxPath: @"C:\ProgramData\Sandvisor\Instances\dup-test.vhdx",
            plan9Shares:
            [
                new HcsPlan9Share("seed-a", "LocalSeed", @"C:\ProgramData\Sandvisor\cache\plan9-seed", SandvisorConstants.Plan9Port, (int)HcsPlan9ShareFlags.ReadOnly),
                new HcsPlan9Share("seed-b", "localseed", @"C:\ProgramData\Sandvisor\cache\plan9-seed", SandvisorConstants.Plan9Port, (int)HcsPlan9ShareFlags.ReadOnly),
            ]);
        Assert.NotNull(explicitDupDoc.VirtualMachine.Devices.Plan9?.Shares);
        Assert.Single(explicitDupDoc.VirtualMachine.Devices.Plan9.Shares);

        // Live computecore.dll enumeration query.
        IReadOnlyList<HcsComputeSystemSummary> runningVms = await manager.EnumerateSandvisorVmsAsync(ct);
        Assert.NotNull(runningVms);
    }

    [Fact]
    public async Task BaseImageBuilderInspectsWindows11IsoEditionsWhenIsoExists()
    {
        string? isoPath = TryResolveTestIsoPath();
        if (string.IsNullOrWhiteSpace(isoPath))
        {
            Assert.Skip(
                $"No Windows 11 ISO found. Set {TestIsoEnvVar} or place a Windows11*.iso file in Downloads.");
        }

        CancellationToken ct = TestContext.Current.CancellationToken;
        var builder = new BaseImageBuilder();

        IReadOnlyList<IsoEditionInfo> editions = await builder.InspectIsoEditionsAsync(isoPath, ct);
        Assert.NotEmpty(editions);

        Assert.Contains(
            editions,
            edition => edition.IsSupportedForRail && edition.ImageSizeBytes > 0);
        Assert.All(editions, edition => Assert.True(edition.ImageIndex >= 1));
    }

    [Fact]
    public async Task GpuPvV2BuildsReadOnlyDriverCacheHotPlugsLiveVmVerifiesVrdAdapterAndCleansUpOnGpuOff()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        IReadOnlyList<HostGpuDeviceInfo> hostGpus = GpuDiscovery.EnumeratePartitionableGpus();
        if (hostGpus.Count == 0)
        {
            Assert.Skip("No GPU-PV capable host GPU detected on this machine.");
        }

        string tempRoot = Path.Combine(
            Path.GetTempPath(),
            $"sandvisor-gpupv-priv-{Guid.NewGuid():N}");
        string cacheDir = Path.Combine(tempRoot, "cache");
        string vmDir = Path.Combine(tempRoot, "vm");
        Directory.CreateDirectory(cacheDir);
        Directory.CreateDirectory(vmDir);

        var vhdxManager = new VhdxManager();
        var cacheManager = new GpuDriverCacheManager(cacheDir, vhdxManager);
        var hcsManager = new HcsComputeManager();
        var guestClient = new GuestControlClient(NullLogger<GuestControlClient>.Instance);

        SafeHcsSystemHandle? activeVm = null;
        string? activeVmId = null;
        SafeHcsSystemHandle? concurrentVm = null;
        string? concurrentVmId = null;

        try
        {
            // 1. Build real content-addressed read-only NTFS driver cache VHDX from the live host GPU.
            GpuDriverCacheArtifact? artifact = await cacheManager.EnsureDriverCacheVhdxAsync(hostGpus, ct);
            Assert.NotNull(artifact);
            Assert.False(string.IsNullOrWhiteSpace(artifact.Hash));
            Assert.True(File.Exists(artifact.VhdxPath));
            var cacheFileInfo = new FileInfo(artifact.VhdxPath);
            Assert.True(cacheFileInfo.Length > 0);
            Assert.True((cacheFileInfo.Attributes & FileAttributes.ReadOnly) != 0);

            // Second call must hit the content-addressed cache without rebuilding.
            DateTime firstWriteUtc = cacheFileInfo.LastWriteTimeUtc;
            GpuDriverCacheArtifact? cachedArtifact = await cacheManager.EnsureDriverCacheVhdxAsync(hostGpus, ct);
            Assert.NotNull(cachedArtifact);
            Assert.Equal(artifact.Hash, cachedArtifact.Hash);
            Assert.Equal(artifact.VhdxPath, cachedArtifact.VhdxPath);
            Assert.Equal(firstWriteUtc, File.GetLastWriteTimeUtc(cachedArtifact.VhdxPath));

            // 2. If a sealed Windows 11 Sandvisor template + Native AOT GuestAgent exist on this host,
            //    boot a real live HCS VM to prove end-to-end GPU-PV v2 + DXGI/D3D11 + GPU-OFF cleanup + .vmrs save.
            (SoftwareTemplateRecord? template, BaseImageRecord? baseImage, string? templateVhdxPath) =
                TryResolveHostTemplate();
            string? aotGuestAgentPath = TryResolveAotGuestAgentPath();

            if (string.IsNullOrWhiteSpace(templateVhdxPath) || string.IsNullOrWhiteSpace(aotGuestAgentPath))
            {
                return;
            }

            string activeVhdxPath = Path.Combine(vmDir, "active.vhdx");
            string vmgsPath = Path.Combine(vmDir, "guest.vmgs");
            string saveStatePath = Path.Combine(vmDir, "hibernated.vmrs");
            vhdxManager.CreateDifferencingVhdx(activeVhdxPath, templateVhdxPath);

            // Phase A: Boot VM #1 with a per-VM LUN 1 read-only differencing VHDX backed by the shared
            // driver cache parent, and NO GPU-PV yet.
            Guid vm1Guid = Guid.NewGuid();
            string vm1Id = $"sv-gpupv-on-{vm1Guid:N}"[..24];
            string vm1Lun1DiffPath = cacheManager.CreateSessionAttachmentVhdx(artifact.VhdxPath, vmDir, vm1Guid);
            using IDisposable vm1ParentAccess = GrantParentChainVmAccess(vhdxManager, vm1Id, activeVhdxPath, vm1Lun1DiffPath);
            SandboxProfile gpuProfile = CreateSampleProfile(
                gpuMode: GpuMode.Default,
                networkMode: NetworkIsolationMode.AirGapped,
                sharedFolders: []) with
            {
                Resources = new ResourceQuotaSettings(ProcessorCount: 4, MemoryLimitMb: 4096),
            };

            activeVmId = vm1Id;
            activeVm = await hcsManager.CreateAndStartVmAsync(
                computeSystemId: vm1Id,
                profile: gpuProfile,
                vhdxPath: activeVhdxPath,
                vmgsPath: vmgsPath,
                guestOwnerSid: ProcessTokenHelper.GetCurrentUserSid(),
                endpointId: null,
                plan9Shares: null,
                gpuDriverCacheVhdxPath: vm1Lun1DiffPath,
                cancellationToken: ct);

            HcsSystemProperties props1 = await hcsManager.QueryPropertiesAsync(activeVm, cancellationToken: ct);
            Assert.NotEqual(Guid.Empty, props1.RuntimeId);

            bool ready1 = await guestClient.WaitForGuestAgentReadyAsync(
                props1.RuntimeId,
                timeout: TimeSpan.FromSeconds(120),
                cancellationToken: ct);
            Assert.True(ready1, "GuestAgent did not become ready on live GPU-PV test VM.");

            // Tier A hot-update inside the temporary child differencing disk using freshly built Native AOT GuestAgent.
            await HotUpdateGuestAgentAsync(
                guestClient,
                props1.RuntimeId,
                aotGuestAgentPath,
                template,
                baseImage,
                ct);
            _ = await guestClient.TryBootstrapSessionKeyAsync(props1.RuntimeId, ct);

            // Mount native kernel NTFS HostDriverStore + sync CopyToVm* DLLs BEFORE GPU-PV hot-plug.
            GuestControlResponse prepResp = await guestClient.PrepareGpuDriversAsync(
                props1.RuntimeId,
                artifact.Hash,
                ct);
            Assert.True(prepResp.Success, $"PrepareGpuDrivers failed: {prepResp.ErrorMessage}");

            // Hot-plug GPU-PV using explicit AssignmentMode="List" with canonical uppercase GPUPARAV interface path.
            HcsGpuConfiguration? runtimeGpu = HcsComputeManager.BuildGpuConfiguration(gpuProfile.Gpu, hostGpus);
            Assert.NotNull(runtimeGpu);
            Assert.Equal("List", runtimeGpu.AssignmentMode);

            await hcsManager.UpdateGpuRuntimeAsync(activeVm, runtimeGpu, vm1Id, ct);

            // Verify vrd.inf (PCI\VEN_1414&DEV_008E) reaches DN_STARTED with Problem=0.
            GuestControlResponse verifyResp = await guestClient.VerifyGpuReadyAsync(props1.RuntimeId, ct);
            Assert.True(
                verifyResp.Success && verifyResp.GpuReady == true,
                $"VerifyGpuReady failed: Success={verifyResp.Success}, GpuReady={verifyResp.GpuReady}, Detail={verifyResp.GpuStatusDetail}, Error={verifyResp.ErrorMessage}");

            // Run live inside-guest verification script checking NTFS mount point, PnP vrd.inf, DXGI hardware adapter,
            // D3D11CreateDevice hardware feature level, and non-ReadOnly CopyToVm* DLLs.
            string guestReport = await RunGuestGpuDiagnosticScriptAsync(
                guestClient,
                props1.RuntimeId,
                tempRoot,
                ct);

            TestContext.Current.TestOutputHelper?.WriteLine(guestReport);
            Assert.Contains("HOST_DRIVER_STORE_REPARSE=True", guestReport, StringComparison.Ordinal);
            Assert.Contains("HOST_DRIVER_STORE_MANIFEST=True", guestReport, StringComparison.Ordinal);
            Assert.Contains("VRD_PNP_OK=True", guestReport, StringComparison.Ordinal);
            Assert.Contains("DXGI_HARDWARE_ADAPTER_FOUND=True", guestReport, StringComparison.Ordinal);
            Assert.Contains("D3D11_HARDWARE_DEVICE_OK=True", guestReport, StringComparison.Ordinal);
            Assert.Contains("COPYTOVM_READONLY_COUNT=0", guestReport, StringComparison.Ordinal);

            // Phase A2: While VM #1 is STILL RUNNING with LUN 1 attached, concurrently boot VM #2 with
            // its own per-VM LUN 1 differencing VHDX backed by the SAME shared cache parent (reproducing
            // warm-standby replenishment after claim) and prove zero 0x80070005 access denied.
            Guid vm2ConcurrentGuid = Guid.NewGuid();
            string vm2ConcurrentId = $"sv-gpupv-c2-{vm2ConcurrentGuid:N}"[..24];
            string vm2ActiveVhdxPath = Path.Combine(vmDir, "active-concurrent.vhdx");
            string vm2VmgsPath = Path.Combine(vmDir, "guest-concurrent.vmgs");
            vhdxManager.CreateDifferencingVhdx(vm2ActiveVhdxPath, templateVhdxPath);
            string vm2Lun1DiffPath = cacheManager.CreateSessionAttachmentVhdx(artifact.VhdxPath, vmDir, vm2ConcurrentGuid);
            using IDisposable vm2ConcurrentParentAccess = GrantParentChainVmAccess(vhdxManager, vm2ConcurrentId, vm2ActiveVhdxPath, vm2Lun1DiffPath);

            concurrentVmId = vm2ConcurrentId;
            concurrentVm = await hcsManager.CreateAndStartVmAsync(
                computeSystemId: vm2ConcurrentId,
                profile: gpuProfile,
                vhdxPath: vm2ActiveVhdxPath,
                vmgsPath: vm2VmgsPath,
                guestOwnerSid: ProcessTokenHelper.GetCurrentUserSid(),
                endpointId: null,
                plan9Shares: null,
                gpuDriverCacheVhdxPath: vm2Lun1DiffPath,
                cancellationToken: ct);

            HcsSystemProperties concurrentProps = await hcsManager.QueryPropertiesAsync(concurrentVm, cancellationToken: ct);
            Assert.NotEqual(Guid.Empty, concurrentProps.RuntimeId);

            bool concurrentReady = await guestClient.WaitForGuestAgentReadyAsync(
                concurrentProps.RuntimeId,
                timeout: TimeSpan.FromSeconds(120),
                cancellationToken: ct);
            Assert.True(concurrentReady, "Concurrent VM #2 GuestAgent did not become ready while VM #1 held LUN 1.");

            await HotUpdateGuestAgentAsync(
                guestClient,
                concurrentProps.RuntimeId,
                aotGuestAgentPath,
                template,
                baseImage,
                ct);
            _ = await guestClient.TryBootstrapSessionKeyAsync(concurrentProps.RuntimeId, ct);

            GuestControlResponse concurrentPrepResp = await guestClient.PrepareGpuDriversAsync(
                concurrentProps.RuntimeId,
                artifact.Hash,
                ct);
            Assert.True(
                concurrentPrepResp.Success,
                $"Concurrent VM #2 PrepareGpuDrivers failed while VM #1 was running: {concurrentPrepResp.ErrorMessage}");

            await hcsManager.TerminateVmAsync(concurrentVm, vm2ConcurrentId, ct);
            concurrentVm.Dispose();
            concurrentVm = null;
            concurrentVmId = null;

            // Gracefully shut down VM #1 cleanly so active.vhdx flushes cleanly.
            _ = await guestClient.TryShutdownGuestAsync(props1.RuntimeId, TimeSpan.FromSeconds(15), ct);
            try
            {
                await hcsManager.ShutdownVmAsync(activeVm, vm1Id, ct);
            }
            catch (HcsOperationException)
            {
                await hcsManager.TerminateVmAsync(activeVm, vm1Id, ct);
            }

            activeVm.Dispose();
            activeVm = null;
            activeVmId = null;

            // Phase B: Re-boot the SAME active.vhdx with GPU OFF (no LUN 1), verify CleanupGpuDrivers removes
            // the dangling HostDriverStore mount point AND real .vmrs hibernation succeeds cleanly.
            string vm2Id = $"sv-gpupv-off-{Guid.NewGuid():N}"[..24];
            using IDisposable vm2ParentAccess = GrantParentChainVmAccess(vhdxManager, vm2Id, activeVhdxPath);
            SandboxProfile gpuOffProfile = gpuProfile with
            {
                Gpu = new GpuSettings(GpuMode.Disabled),
            };
            Assert.True(HcsComputeManager.CanSaveVmState(gpuOffProfile));

            activeVmId = vm2Id;
            activeVm = await hcsManager.CreateAndStartVmAsync(
                computeSystemId: vm2Id,
                profile: gpuOffProfile,
                vhdxPath: activeVhdxPath,
                vmgsPath: vmgsPath,
                guestOwnerSid: ProcessTokenHelper.GetCurrentUserSid(),
                endpointId: null,
                plan9Shares: null,
                gpuDriverCacheVhdxPath: null,
                cancellationToken: ct);

            HcsSystemProperties props2 = await hcsManager.QueryPropertiesAsync(activeVm, cancellationToken: ct);
            bool ready2 = await guestClient.WaitForGuestAgentReadyAsync(
                props2.RuntimeId,
                timeout: TimeSpan.FromSeconds(120),
                cancellationToken: ct);
            Assert.True(ready2, "GuestAgent did not become ready on GPU-OFF reboot VM.");
            _ = await guestClient.TryBootstrapSessionKeyAsync(props2.RuntimeId, ct);

            GuestControlResponse cleanupResp = await guestClient.CleanupGpuDriversAsync(props2.RuntimeId, ct);
            Assert.True(cleanupResp.Success, $"CleanupGpuDrivers failed: {cleanupResp.ErrorMessage}");

            // Confirm HostDriverStore was removed inside the guest.
            string cleanupReport = await RunGuestHostDriverStoreCleanupCheckAsync(
                guestClient,
                props2.RuntimeId,
                tempRoot,
                ct);
            Assert.Contains("HOST_DRIVER_STORE_EXISTS=False", cleanupReport, StringComparison.Ordinal);

            // Real .vmrs hibernation save must succeed once GPU is disabled.
            await hcsManager.SaveVmStateAsync(activeVm, vm2Id, saveStatePath, gpuOffProfile, ct);
            Assert.True(File.Exists(saveStatePath));
            Assert.True(new FileInfo(saveStatePath).Length > 0);

            await hcsManager.TerminateVmAsync(activeVm, vm2Id, ct);
            activeVm.Dispose();
            activeVm = null;
            activeVmId = null;
        }
        finally
        {
            if (concurrentVm is not null && !string.IsNullOrWhiteSpace(concurrentVmId))
            {
                try
                {
                    await hcsManager.TerminateVmAsync(concurrentVm, concurrentVmId, CancellationToken.None);
                }
                catch (HcsOperationException)
                {
                    // Best-effort VM teardown.
                }

                concurrentVm.Dispose();
            }

            if (activeVm is not null && !string.IsNullOrWhiteSpace(activeVmId))
            {
                try
                {
                    await hcsManager.TerminateVmAsync(activeVm, activeVmId, CancellationToken.None);
                }
                catch (HcsOperationException)
                {
                    // Best-effort VM teardown.
                }

                activeVm.Dispose();
            }

            TryDeleteDirectoryWithReadOnlyReset(tempRoot);
        }
    }

    [Fact]
    public async Task LiveVmHardeningVerifiesWfpStaticOrphanSweepMutualHvSocketAuthClipboardPolicyAndHibernateRestore()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. E4: Verify Static WFP session filter creation and cross-instance CleanupOrphanedFilters()
        //    on an isolated test sublayer GUID (zero impact on production SandvisorService filters).
        Guid isolatedSubLayerKey = Guid.NewGuid();
        Guid fakeEndpointId = Guid.NewGuid();
        using (var wfp1 = new WfpIsolationManager(isolatedSubLayerKey))
        using (var wfp2 = new WfpIsolationManager(isolatedSubLayerKey))
        {
            wfp1.ApplySandboxPolicy(
                fakeEndpointId,
                sandboxSubnetCidr: "172.29.240.0/24",
                gatewayIpv4: "172.29.240.1",
                config: new NetworkProfileConfig(
                    NetworkIsolationMode.InternetOnly,
                    PortMappings: [new PortMappingRule("TCP", 8080, 18080)]),
                vSwitchId: Guid.NewGuid());

            IReadOnlyList<ulong> filterIds = wfp1.GetActiveFilterIds(fakeEndpointId);
            Assert.NotEmpty(filterIds);
            Assert.All(filterIds, id => Assert.True(wfp1.IsFilterActiveInKernel(id)));

            // Second manager sharing the same sublayer sees and sweeps all Static filters cleanly.
            int swept = wfp2.CleanupOrphanedFilters();
            Assert.True(swept >= filterIds.Count, $"Expected at least {filterIds.Count} swept WFP filters, got {swept}.");
            Assert.All(filterIds, id => Assert.False(wfp1.IsFilterActiveInKernel(id)));
        }

        // 2. If a sealed Windows 11 template + freshly published Native AOT GuestAgent exist,
        //    boot a live HCS VM to verify A1/A3/E1/Batch 2 end-to-end across Control, RDP, VPN, and .vmrs restore.
        (SoftwareTemplateRecord? template, BaseImageRecord? baseImage, string? templateVhdxPath) =
            TryResolveHostTemplate();
        string? aotGuestAgentPath = TryResolveAotGuestAgentPath();
        if (string.IsNullOrWhiteSpace(templateVhdxPath) || string.IsNullOrWhiteSpace(aotGuestAgentPath))
        {
            return;
        }

        string tempRoot = Path.Combine(
            Path.GetTempPath(),
            $"sandvisor-sec-priv-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        var vhdxManager = new VhdxManager();
        var hcsManager = new HcsComputeManager();
        var guestClient = new GuestControlClient(NullLogger<GuestControlClient>.Instance);

        SafeHcsSystemHandle? activeVm = null;
        string? activeVmId = null;

        try
        {
            string activeVhdxPath = Path.Combine(tempRoot, "active.vhdx");
            string vmgsPath = Path.Combine(tempRoot, "guest.vmgs");
            string saveStatePath = Path.Combine(tempRoot, "hibernated.vmrs");
            vhdxManager.CreateDifferencingVhdx(activeVhdxPath, templateVhdxPath);

            SandboxProfile profile = CreateSampleProfile(
                gpuMode: GpuMode.Disabled,
                networkMode: NetworkIsolationMode.AirGapped,
                sharedFolders: []) with
            {
                Resources = new ResourceQuotaSettings(ProcessorCount: 4, MemoryLimitMb: 4096),
            };
            Assert.True(HcsComputeManager.CanSaveVmState(profile));

            string vm1Id = $"sv-sec-b1-{Guid.NewGuid():N}"[..24];
            using IDisposable vm1ParentAccess = GrantParentChainVmAccess(vhdxManager, vm1Id, activeVhdxPath);
            activeVmId = vm1Id;
            activeVm = await hcsManager.CreateAndStartVmAsync(
                computeSystemId: vm1Id,
                profile: profile,
                vhdxPath: activeVhdxPath,
                vmgsPath: vmgsPath,
                guestOwnerSid: ProcessTokenHelper.GetCurrentUserSid(),
                endpointId: null,
                plan9Shares: null,
                gpuDriverCacheVhdxPath: null,
                cancellationToken: ct);

            HcsSystemProperties props1 = await hcsManager.QueryPropertiesAsync(activeVm, cancellationToken: ct);
            Guid vm1RuntimeId = props1.RuntimeId;
            Assert.NotEqual(Guid.Empty, vm1RuntimeId);

            bool ready1 = await guestClient.WaitForGuestAgentReadyAsync(
                vm1RuntimeId,
                timeout: TimeSpan.FromSeconds(120),
                cancellationToken: ct);
            Assert.True(ready1, "GuestAgent did not become ready on live security hardening VM.");

            // Hot-update to the freshly built Native AOT GuestAgent (verifies A3 UpgradeAgent + HV_GUID_PARENT bind live).
            await HotUpdateGuestAgentAsync(
                guestClient,
                vm1RuntimeId,
                aotGuestAgentPath,
                template,
                baseImage,
                ct);

            // Bootstrap K_vm once and verify authenticated Control + unauthenticated Control rejection.
            byte[]? sessionKey = await guestClient.TryBootstrapSessionKeyAsync(vm1RuntimeId, ct);
            Assert.NotNull(sessionKey);
            Assert.Equal(HvSocketChannelAuth.SessionKeyBytes, sessionKey.Length);

            GuestAgentIdentity authPing = await guestClient.PingIdentityAsync(vm1RuntimeId, ct);
            Assert.True(authPing.Ready, "Authenticated Control Ping failed after K_vm bootstrap.");

            // Raw unauthenticated Control connection MUST be rejected after K_vm bootstrap.
            await using (HvSocketStream unauthControl = await HvSocketClient.ConnectAsync(
                vm1RuntimeId,
                SandvisorConstants.ControlChannelServiceId,
                TimeSpan.FromSeconds(5),
                ct))
            {
                bool rejected;
                try
                {
                    await IpcFraming.SendAsync(
                        unauthControl,
                        new GuestControlRequest("raw-unauth-ping", GuestControlCommands.Ping),
                        SandvisorIpcJsonContext.Default.GuestControlRequest,
                        ct);
                    GuestControlResponse? reply = await IpcFraming.ReceiveAsync(
                        unauthControl,
                        SandvisorIpcJsonContext.Default.GuestControlResponse,
                        ct);
                    rejected = reply is null;
                }
                catch (IOException)
                {
                    rejected = true;
                }
                catch (System.Net.Sockets.SocketException)
                {
                    rejected = true;
                }

                Assert.True(rejected, "Unauthenticated HvSocket Control connection was not rejected after K_vm bootstrap.");
            }

            // E1 + Batch 2: Enable SCClipLevel=0 and inspect volatile K_vm registry ACL + GuestAgent directory ACL live.
            bool clipEnabled = await guestClient.ConfigureClipboardPolicyAsync(
                vm1RuntimeId,
                restrictGuestToHostClipboard: true,
                cancellationToken: ct);
            Assert.True(clipEnabled, "ConfigureClipboardPolicy(true) failed on live VM.");

            string guestSvcName = GuestEnvironmentLayout.ResolveGuestAgentServiceName(template, baseImage);
            string guestExePath = GuestEnvironmentLayout.ResolveGuestAgentExecutablePath(template, baseImage);
            string guestSecReport = await RunLiveGuestSecurityInspectionAsync(
                guestClient,
                vm1RuntimeId,
                guestSvcName,
                guestExePath,
                tempRoot,
                ct);

            TestContext.Current.TestOutputHelper?.WriteLine(guestSecReport);
            Assert.Contains("SCCLIP_LEVEL=0", guestSecReport, StringComparison.Ordinal);
            Assert.Contains("VOLATILE_KEY_LEN=32", guestSecReport, StringComparison.Ordinal);
            Assert.Contains("VOLATILE_KEY_SYSTEM_ONLY=True", guestSecReport, StringComparison.Ordinal);
            Assert.Contains("AGENT_DIR_USERS_WRITE=False", guestSecReport, StringComparison.Ordinal);
            Assert.Contains("AGENT_DIR_USERS_RX=True", guestSecReport, StringComparison.Ordinal);

            bool clipDisabled = await guestClient.ConfigureClipboardPolicyAsync(
                vm1RuntimeId,
                restrictGuestToHostClipboard: false,
                cancellationToken: ct);
            Assert.True(clipDisabled, "ConfigureClipboardPolicy(false) failed on live VM.");

            // Live RDP HvSocket channel: reject unauthenticated, accept authenticated + verify real TermService X.224 CC.
            await VerifyLiveRdpChannelAuthAndX224HandshakeAsync(vm1RuntimeId, sessionKey, ct);

            // Live VPN HvSocket channel: stage VPN runtime into temp child VHDX if not yet present in template,
            // then verify live VpnTunnelServiceId SDDL, HV_GUID_PARENT bind, mutual SVA1 auth, and rogue rejection.
            string guestVpnExePath = GuestEnvironmentLayout.ResolveGuestVpnTunnelExecutablePath(template, baseImage);
            (bool vpnExeExists, _) = await guestClient.CheckFileSha256Async(vm1RuntimeId, guestVpnExePath, ct);
            if (!vpnExeExists)
            {
                string? hostVpnDir = TryResolveHostVpnRuntimeDirectory();
                if (!string.IsNullOrWhiteSpace(hostVpnDir))
                {
                    string guestVpnDir = GuestEnvironmentLayout.ResolveGuestVpnDirectory(template, baseImage);
                    await guestClient.SendFileAsync(
                        vm1RuntimeId,
                        Path.Combine(hostVpnDir, SandvisorConstants.HevSocks5TunnelFileName),
                        guestVpnExePath,
                        grantUserAccess: false,
                        cancellationToken: ct);
                    await guestClient.SendFileAsync(
                        vm1RuntimeId,
                        Path.Combine(hostVpnDir, SandvisorConstants.WintunDllFileName),
                        Path.Combine(guestVpnDir, SandvisorConstants.WintunDllFileName),
                        grantUserAccess: false,
                        cancellationToken: ct);
                    vpnExeExists = true;
                }
            }

            if (vpnExeExists)
            {
                bool vpnOn = await guestClient.ConfigureVpnTunnelAsync(
                    vm1RuntimeId,
                    enabled: true,
                    SandvisorConstants.GuestVpnMtu,
                    template,
                    baseImage,
                    ct);
                Assert.True(vpnOn, "ConfigureVpnTunnel(enabled: true) failed on live VM.");

                try
                {
                    await using HvSocketStream vpnStream = await HvSocketClient.ConnectAsync(
                        vm1RuntimeId,
                        SandvisorConstants.VpnTunnelServiceId,
                        TimeSpan.FromSeconds(5),
                        ct);
                    await HvSocketChannelAuth.AuthenticateClientAsync(
                        vpnStream,
                        sessionKey,
                        HvSocketAuthChannel.Vpn,
                        cancellationToken: ct);

                    await using var liveMux = new VpnTunnelMux(vpnStream, ownsTransport: false);
                    Assert.True(liveMux.IsConnected);

                    // Rogue unauthenticated/wrong-key connection to VpnTunnelServiceId must fail without tearing down liveMux.
                    await using HvSocketStream rogueVpn = await HvSocketClient.ConnectAsync(
                        vm1RuntimeId,
                        SandvisorConstants.VpnTunnelServiceId,
                        TimeSpan.FromSeconds(5),
                        ct);
                    await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
                        HvSocketChannelAuth.AuthenticateClientAsync(
                            rogueVpn,
                            HvSocketChannelAuth.CreateSessionKey(),
                            HvSocketAuthChannel.Vpn,
                            cancellationToken: ct));

                    await Task.Delay(150, ct);
                    Assert.True(liveMux.IsConnected, "Rogue VPN auth attempt disrupted active authenticated VpnTunnelMux.");
                    TestContext.Current.TestOutputHelper?.WriteLine("LIVE_VPN_HVSOCKET_AUTH=OK");
                }
                finally
                {
                    _ = await guestClient.ConfigureVpnTunnelAsync(
                        vm1RuntimeId,
                        enabled: false,
                        SandvisorConstants.GuestVpnMtu,
                        template,
                        baseImage,
                        ct);
                }
            }

            // Live .vmrs Hibernation + DPAPI .vmrs.key persistence + LIVE .vmrs Restore with the SAME K_vm!
            await hcsManager.SaveVmStateAsync(activeVm, vm1Id, saveStatePath, profile, ct);
            HostEnvironmentService.SaveProtectedSavedStateKeyBestEffort(saveStatePath, sessionKey);
            Assert.True(File.Exists(saveStatePath));
            Assert.True(File.Exists(HostEnvironmentService.GetSavedStateSessionKeyPath(saveStatePath)));

            await hcsManager.TerminateVmAsync(activeVm, vm1Id, ct);
            activeVm.Dispose();
            activeVm = null;
            activeVmId = null;
            guestClient.UnregisterVmSessionKey(vm1RuntimeId);

            byte[]? restoredKey = HostEnvironmentService.TryLoadProtectedSavedStateKey(saveStatePath);
            Assert.NotNull(restoredKey);
            Assert.Equal(sessionKey, restoredKey);

            string vm2Id = $"sv-sec-res-{Guid.NewGuid():N}"[..24];
            using IDisposable vm2ParentAccess = GrantParentChainVmAccess(vhdxManager, vm2Id, activeVhdxPath);
            activeVmId = vm2Id;
            activeVm = await hcsManager.CreateAndStartVmAsync(
                computeSystemId: vm2Id,
                profile: profile,
                vhdxPath: activeVhdxPath,
                vmgsPath: vmgsPath,
                guestOwnerSid: ProcessTokenHelper.GetCurrentUserSid(),
                endpointId: null,
                plan9Shares: null,
                gpuDriverCacheVhdxPath: null,
                restoreSaveStatePath: saveStatePath,
                cancellationToken: ct);

            HcsSystemProperties props2 = await hcsManager.QueryPropertiesAsync(activeVm, cancellationToken: ct);
            Guid vm2RuntimeId = props2.RuntimeId;
            Assert.NotEqual(Guid.Empty, vm2RuntimeId);

            guestClient.RegisterVmSessionKey(vm2RuntimeId, restoredKey);
            bool readyAfterRestore = await guestClient.WaitForGuestAgentReadyAsync(
                vm2RuntimeId,
                timeout: TimeSpan.FromSeconds(60),
                cancellationToken: ct);
            Assert.True(readyAfterRestore, "Authenticated GuestAgent did not respond after live .vmrs hibernate restore.");

            await VerifyLiveRdpChannelAuthAndX224HandshakeAsync(vm2RuntimeId, restoredKey, ct);

            HostEnvironmentService.TryDeleteSavedStateBestEffort(saveStatePath);
            Assert.False(File.Exists(saveStatePath));
            Assert.False(File.Exists(HostEnvironmentService.GetSavedStateSessionKeyPath(saveStatePath)));

            guestClient.UnregisterVmSessionKey(vm2RuntimeId);
            await hcsManager.TerminateVmAsync(activeVm, vm2Id, ct);
            activeVm.Dispose();
            activeVm = null;
            activeVmId = null;
        }
        finally
        {
            if (activeVm is not null && !string.IsNullOrWhiteSpace(activeVmId))
            {
                try
                {
                    await hcsManager.TerminateVmAsync(activeVm, activeVmId, CancellationToken.None);
                }
                catch (HcsOperationException)
                {
                    // Best-effort VM teardown.
                }

                activeVm.Dispose();
            }

            TryDeleteDirectoryWithReadOnlyReset(tempRoot);
        }
    }

    [Fact]
    [Trait("Category", "PrivilegedHyperV")]
    public async Task LiveVmHeadlessExecAndBidirectionalCopyVerifiesMediumAndHighIntegrityLogonAsync()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        (SoftwareTemplateRecord? template, BaseImageRecord? baseImage, string? templateVhdxPath) =
            TryResolveHostTemplate();
        string? aotGuestAgentPath = TryResolveAotGuestAgentPath();
        if (string.IsNullOrWhiteSpace(templateVhdxPath)
            || string.IsNullOrWhiteSpace(aotGuestAgentPath)
            || template is null
            || baseImage is null)
        {
            return;
        }

        string tempRoot = Path.Combine(
            Path.GetTempPath(),
            $"sandvisor-exec-priv-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        var vhdxManager = new VhdxManager();
        var hcsManager = new HcsComputeManager();
        var guestClient = new GuestControlClient(NullLogger<GuestControlClient>.Instance);
        SafeHcsSystemHandle? activeVm = null;
        string? activeVmId = null;

        try
        {
            string activeVhdxPath = Path.Combine(tempRoot, "active.vhdx");
            string vmgsPath = Path.Combine(tempRoot, "guest.vmgs");
            vhdxManager.CreateDifferencingVhdx(activeVhdxPath, templateVhdxPath);

            SandboxProfile profile = CreateSampleProfile(
                gpuMode: GpuMode.Disabled,
                networkMode: NetworkIsolationMode.AirGapped,
                sharedFolders: []) with
            {
                Resources = new ResourceQuotaSettings(ProcessorCount: 4, MemoryLimitMb: 4096),
            };

            string vmId = $"sv-exec-{Guid.NewGuid():N}"[..24];
            using IDisposable parentAccess = GrantParentChainVmAccess(vhdxManager, vmId, activeVhdxPath);
            activeVmId = vmId;
            activeVm = await hcsManager.CreateAndStartVmAsync(
                computeSystemId: vmId,
                profile: profile,
                vhdxPath: activeVhdxPath,
                vmgsPath: vmgsPath,
                guestOwnerSid: ProcessTokenHelper.GetCurrentUserSid(),
                endpointId: null,
                plan9Shares: null,
                gpuDriverCacheVhdxPath: null,
                cancellationToken: ct);

            HcsSystemProperties props = await hcsManager.QueryPropertiesAsync(activeVm, cancellationToken: ct);
            Guid runtimeVmId = props.RuntimeId;
            Assert.NotEqual(Guid.Empty, runtimeVmId);

            bool ready = await guestClient.WaitForGuestAgentReadyAsync(
                runtimeVmId,
                timeout: TimeSpan.FromSeconds(120),
                cancellationToken: ct);
            Assert.True(ready, "GuestAgent did not become ready on live headless exec VM.");

            await HotUpdateGuestAgentAsync(guestClient, runtimeVmId, aotGuestAgentPath, template, baseImage, ct);
            byte[]? sessionKey = await guestClient.TryBootstrapSessionKeyAsync(runtimeVmId, ct);
            Assert.NotNull(sessionKey);

            string guestUsername = !string.IsNullOrWhiteSpace(template.GuestUsername)
                ? template.GuestUsername
                : baseImage.GuestUsername;
            string protectedPassword = !string.IsNullOrWhiteSpace(template.ProtectedPasswordBase64)
                ? template.ProtectedPasswordBase64
                : baseImage.ProtectedPasswordBase64;
            string guestPassword = BaseImageBuilder.UnprotectPassword(protectedPassword);

            // 1. Medium-integrity standard headless exec via real LogonUserW + LoadUserProfileW + lpDesktop="".
            (int stdExit, string stdOut) = await RunLiveGuestExecAsync(
                guestClient,
                runtimeVmId,
                guestUsername,
                guestPassword,
                elevated: false,
                shell: ExecShellModes.Cmd,
                commandArgs: ["whoami /groups"],
                ct);
            Assert.Equal(0, stdExit);
            Assert.Contains("S-1-16-8192", stdOut, StringComparison.OrdinalIgnoreCase); // Medium Mandatory Level

            // 2. High-integrity guest-only --elevated headless exec via TokenLinkedToken.
            (int elevExit, string elevOut) = await RunLiveGuestExecAsync(
                guestClient,
                runtimeVmId,
                guestUsername,
                guestPassword,
                elevated: true,
                shell: ExecShellModes.Cmd,
                commandArgs: ["whoami /groups"],
                ct);
            Assert.Equal(0, elevExit);
            Assert.Contains("S-1-16-12288", elevOut, StringComparison.OrdinalIgnoreCase); // High Mandatory Level

            // 3. Zero GUI regression: ActiveProcessCount remains 0 after headless exec.
            GuestControlResponse? procStatus = await guestClient.TryGetActiveProcessesAsync(runtimeVmId, ct);
            Assert.NotNull(procStatus);
            Assert.Equal(0, procStatus.ActiveProcessCount);
            Assert.False(procStatus.ProcessTreeExited);
            Assert.Equal(0, procStatus.ActiveExecCount);

            guestClient.UnregisterVmSessionKey(runtimeVmId);
            await hcsManager.TerminateVmAsync(activeVm, vmId, ct);
            activeVm.Dispose();
            activeVm = null;
            activeVmId = null;
        }
        finally
        {
            if (activeVm is not null && !string.IsNullOrWhiteSpace(activeVmId))
            {
                try
                {
                    await hcsManager.TerminateVmAsync(activeVm, activeVmId, CancellationToken.None);
                }
                catch (HcsOperationException)
                {
                }

                activeVm.Dispose();
            }

            TryDeleteDirectoryWithReadOnlyReset(tempRoot);
        }
    }

    private static async Task<(int ExitCode, string Stdout)> RunLiveGuestExecAsync(
        GuestControlClient guestClient,
        Guid runtimeVmId,
        string guestUsername,
        string guestPassword,
        bool elevated,
        string shell,
        string[] commandArgs,
        CancellationToken ct)
    {
        await using Stream stream = await guestClient.OpenAuthenticatedControlStreamAsync(runtimeVmId, ct);
        await IpcFraming.SendAsync(
            stream,
            new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.ExecCommandStream,
                ExecStart: new GuestExecStartRequest(
                    ExecutionId: $"exec-priv-{Guid.NewGuid().ToString("N")[..8]}",
                    CommandArgs: commandArgs,
                    Shell: shell,
                    Elevated: elevated,
                    StdinEnabled: false,
                    TimeoutSeconds: 30,
                    GuestUsername: guestUsername,
                    GuestPassword: guestPassword)),
            SandvisorIpcJsonContext.Default.GuestControlRequest,
            ct);

        var stdoutBytes = new MemoryStream();
        int exitCode = -1;
        while (true)
        {
            ExecStreamFrame? frame = await IpcFraming.ReceiveAsync(
                stream,
                SandvisorIpcJsonContext.Default.ExecStreamFrame,
                ct);
            Assert.NotNull(frame);
            if (frame.Type == ExecStreamFrameTypes.Stdout && !string.IsNullOrEmpty(frame.DataBase64))
            {
                byte[] chunk = Convert.FromBase64String(frame.DataBase64);
                stdoutBytes.Write(chunk, 0, chunk.Length);
            }
            else if (frame.Type == ExecStreamFrameTypes.Exited)
            {
                exitCode = frame.ExitCode ?? -1;
                break;
            }
            else if (frame.Type == ExecStreamFrameTypes.Error)
            {
                Assert.Fail($"Live guest exec error ({frame.ErrorCode}): {frame.ErrorMessage}");
            }
        }

        return (exitCode, Encoding.UTF8.GetString(stdoutBytes.ToArray()));
    }

    private static async Task VerifyLiveRdpChannelAuthAndX224HandshakeAsync(
        Guid runtimeVmId,
        byte[] sessionKey,
        CancellationToken ct)
    {
        // 1. Unauthenticated raw RDP connection must be rejected by GuestRdpBridge.
        await using (HvSocketStream unauthRdp = await HvSocketClient.ConnectAsync(
            runtimeVmId,
            SandvisorConstants.RdpTunnelServiceId,
            TimeSpan.FromSeconds(5),
            ct))
        {
            byte[] probe = [0x03, 0x00, 0x00, 0x13, 0x0E, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00];
            bool rejected;
            try
            {
                await unauthRdp.WriteAsync(probe, ct);
                byte[] reply = new byte[16];
                int read = await unauthRdp.ReadAsync(reply, ct);
                rejected = read == 0;
            }
            catch (IOException)
            {
                rejected = true;
            }
            catch (System.Net.Sockets.SocketException)
            {
                rejected = true;
            }

            Assert.True(rejected, "Unauthenticated RDP HvSocket connection was not rejected.");
        }

        // 2. Authenticated RDP connection completes mutual SVA1 auth and receives a live X.224 Connection Confirm from guest TermService.
        await using HvSocketStream authRdp = await HvSocketClient.ConnectAsync(
            runtimeVmId,
            SandvisorConstants.RdpTunnelServiceId,
            TimeSpan.FromSeconds(5),
            ct);
        await HvSocketChannelAuth.AuthenticateClientAsync(
            authRdp,
            sessionKey,
            HvSocketAuthChannel.Rdp,
            cancellationToken: ct);

        byte[] x224Cr =
        [
            0x03, 0x00, 0x00, 0x13,
            0x0E, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00,
        ];
        await authRdp.WriteAsync(x224Cr, ct);
        await authRdp.FlushAsync(ct);

        byte[] tpktHeader = new byte[4];
        await authRdp.ReadExactlyAsync(tpktHeader, ct);
        Assert.Equal(0x03, tpktHeader[0]);
        Assert.Equal(0x00, tpktHeader[1]);
        int frameLen = (tpktHeader[2] << 8) | tpktHeader[3];
        Assert.True(frameLen >= 11, $"Unexpected TPKT response length {frameLen}.");

        byte[] x224Body = new byte[frameLen - 4];
        await authRdp.ReadExactlyAsync(x224Body, ct);
        Assert.Equal(0xD0, x224Body[1]); // X.224 CC TPDU (Connection Confirm)
    }

    private static async Task<string> RunLiveGuestSecurityInspectionAsync(
        GuestControlClient guestClient,
        Guid vmGuid,
        string guestServiceName,
        string guestExePath,
        string tempRoot,
        CancellationToken ct)
    {
        const string GuestScriptPath = @"C:\Windows\Temp\sv-sec-check.ps1";
        const string GuestReportPath = @"C:\Windows\Temp\sv-sec-check.txt";
        const string GuestDonePath = @"C:\Windows\Temp\sv-sec-check.done";

        string agentDir = Path.GetDirectoryName(guestExePath) ?? string.Empty;
        string scriptContent = $$"""
            $ErrorActionPreference = 'Continue'
            $lines = [System.Collections.Generic.List[string]]::new()

            $scClip = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -Name 'SCClipLevel' -ErrorAction SilentlyContinue).SCClipLevel
            $lines.Add("SCCLIP_LEVEL=$scClip")

            $rtPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\{{guestServiceName}}\RuntimeState'
            $keyBytes = (Get-ItemProperty -LiteralPath $rtPath -Name 'SessionKey' -ErrorAction SilentlyContinue).SessionKey
            $lines.Add("VOLATILE_KEY_LEN=$(if ($keyBytes) { $keyBytes.Length } else { 0 })")

            $sysOnly = $false
            try {
                $rk = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\{{guestServiceName}}\RuntimeState')
                if ($rk) {
                    $regAcl = $rk.GetAccessControl()
                    $sddl = $regAcl.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
                    $lines.Add("VOLATILE_KEY_SDDL=$sddl")
                    $sids = @($regAcl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Select-Object -Unique)
                    $sysOnly = ($sids.Count -eq 1 -and $sids[0] -eq 'S-1-5-18')
                    $lines.Add("VOLATILE_KEY_SIDS=$($sids -join ',')")
                    $rk.Dispose()
                }
            } catch {
                $lines.Add("VOLATILE_KEY_ACL_ERR=$($_.Exception.Message)")
            }
            $lines.Add("VOLATILE_KEY_SYSTEM_ONLY=$sysOnly")

            $usersWrite = $true
            $usersRx = $false
            try {
                $dirAcl = [System.IO.Directory]::GetAccessControl('{{agentDir}}')
                $usersRules = @($dirAcl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | Where-Object {
                    $_.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow -and
                    $_.IdentityReference.Value -eq 'S-1-5-32-545'
                })
                $writeOnlyMask = [int]([System.Security.AccessControl.FileSystemRights]::Write -bor [System.Security.AccessControl.FileSystemRights]::Delete -bor [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor [System.Security.AccessControl.FileSystemRights]::TakeOwnership)
                $rxMask = [int][System.Security.AccessControl.FileSystemRights]::ReadAndExecute
                $usersWrite = (@($usersRules | Where-Object { (([int]$_.FileSystemRights) -band $writeOnlyMask) -ne 0 }).Count -gt 0)
                $usersRx = (@($usersRules | Where-Object { (([int]$_.FileSystemRights) -band $rxMask) -eq $rxMask }).Count -gt 0)
                $lines.Add("AGENT_DIR_USERS_RIGHTS=$(($usersRules | ForEach-Object { $_.FileSystemRights.ToString() }) -join ';')")
            } catch {
                $lines.Add("AGENT_DIR_ACL_ERR=$($_.Exception.Message)")
            }
            $lines.Add("AGENT_DIR_USERS_WRITE=$usersWrite")
            $lines.Add("AGENT_DIR_USERS_RX=$usersRx")

            Set-Content -LiteralPath 'C:\Windows\Temp\sv-sec-check.txt' -Value $lines -Encoding UTF8
            Set-Content -LiteralPath 'C:\Windows\Temp\sv-sec-check.done' -Value 'ok' -Encoding UTF8
            """;

        string hostScriptPath = Path.Combine(tempRoot, "sv-sec-check.ps1");
        string hostReportPath = Path.Combine(tempRoot, "sv-sec-check.txt");
        await File.WriteAllTextAsync(hostScriptPath, scriptContent, new UTF8Encoding(false), ct);
        await guestClient.SendFileAsync(vmGuid, hostScriptPath, GuestScriptPath, grantUserAccess: false, cancellationToken: ct);

        GuestControlResponse launchResp = await guestClient.SendRequestAsync(
            vmGuid,
            new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.LaunchProcess,
                ExecutablePath: @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                Arguments: $"-NoProfile -ExecutionPolicy Bypass -File \"{GuestScriptPath}\""),
            TimeSpan.FromSeconds(30),
            ct);
        Assert.True(launchResp.Success, $"Failed to launch guest security check: {launchResp.ErrorMessage}");

        DateTime deadline = DateTime.UtcNow.AddSeconds(45);
        while (DateTime.UtcNow < deadline)
        {
            (bool exists, _) = await guestClient.CheckFileSha256Async(vmGuid, GuestDonePath, ct);
            if (exists)
            {
                break;
            }

            await Task.Delay(400, ct);
        }

        await guestClient.ReadFileAsync(vmGuid, GuestReportPath, hostReportPath, deleteAfterRead: true, cancellationToken: ct);
        return await File.ReadAllTextAsync(hostReportPath, ct);
    }

    private static (SoftwareTemplateRecord? Template, BaseImageRecord? BaseImage, string? VhdxPath) TryResolveHostTemplate()
    {
        string? envPath = Environment.GetEnvironmentVariable(TestTemplateVhdxEnvVar);
        if (!string.IsNullOrWhiteSpace(envPath) && File.Exists(envPath))
        {
            return (null, null, envPath);
        }

        string statePath = Path.Combine(SandvisorConstants.DefaultDataRoot, "state.json");
        if (!File.Exists(statePath))
        {
            return (null, null, null);
        }

        try
        {
            string json = File.ReadAllText(statePath);
            SandvisorStateDocument? doc = JsonSerializer.Deserialize(
                json,
                SandvisorStateJsonContext.Default.SandvisorStateDocument);
            if (doc is null || doc.Templates.Count == 0)
            {
                return (null, null, null);
            }

            SoftwareTemplateRecord? template = doc.Templates.FirstOrDefault(
                static t => !string.IsNullOrWhiteSpace(t.VhdxPath) && File.Exists(t.VhdxPath));
            if (template is null)
            {
                return (null, null, null);
            }

            BaseImageRecord? baseImage = doc.BaseImages.FirstOrDefault(
                b => string.Equals(b.Id, template.BaseImageId, StringComparison.OrdinalIgnoreCase));
            return (template, baseImage, template.VhdxPath);
        }
        catch (IOException)
        {
            return (null, null, null);
        }
        catch (JsonException)
        {
            return (null, null, null);
        }
    }

    private static ParentChainVmAccessScope GrantParentChainVmAccess(
        VhdxManager vhdxManager,
        string vmId,
        params string[] leafVhdxPaths)
    {
        var grantedPaths = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            for (int p = 0; p < leafVhdxPaths.Length; p++)
            {
                string leafPath = leafVhdxPaths[p];
                if (string.IsNullOrWhiteSpace(leafPath) || !File.Exists(leafPath))
                {
                    continue;
                }

                IReadOnlyList<string> chain = vhdxManager.ResolveParentChain(leafPath);
                for (int i = chain.Count - 1; i >= 1; i--)
                {
                    string parentPath = Path.GetFullPath(chain[i]);
                    if (seen.Add(parentPath))
                    {
                        ComputeCore.GrantVmAccess(vmId, parentPath);
                        grantedPaths.Add(parentPath);
                    }
                }
            }
        }
        catch
        {
            RevokeGrantedParentPathsBestEffort(vmId, grantedPaths);
            throw;
        }

        return new ParentChainVmAccessScope(vmId, grantedPaths);
    }

    private static void RevokeGrantedParentPathsBestEffort(string vmId, List<string> paths)
    {
        for (int i = paths.Count - 1; i >= 0; i--)
        {
            try
            {
                ComputeCore.RevokeVmAccess(vmId, paths[i]);
            }
            catch (HcsOperationException)
            {
                // Best-effort cleanup of per-VM test ACE.
            }
        }
    }

    private sealed class ParentChainVmAccessScope(string vmId, List<string> grantedPaths) : IDisposable
    {
        private int _disposed;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                RevokeGrantedParentPathsBestEffort(vmId, grantedPaths);
            }
        }
    }

    private static string? TryResolveAotGuestAgentPath()
    {
        string? envPath = Environment.GetEnvironmentVariable(TestAotGuestAgentEnvVar);
        if (!string.IsNullOrWhiteSpace(envPath) && File.Exists(envPath))
        {
            return envPath;
        }

        return null;
    }

    private static string? TryResolveHostVpnRuntimeDirectory()
    {
        string[] candidates =
        [
            AppContext.BaseDirectory,
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Sandvisor"),
        ];

        for (int i = 0; i < candidates.Length; i++)
        {
            string dir = candidates[i];
            if (!string.IsNullOrWhiteSpace(dir)
                && File.Exists(Path.Combine(dir, SandvisorConstants.HevSocks5TunnelFileName))
                && File.Exists(Path.Combine(dir, SandvisorConstants.WintunDllFileName)))
            {
                return dir;
            }
        }

        return null;
    }

    private static async Task HotUpdateGuestAgentAsync(
        GuestControlClient guestClient,
        Guid vmGuid,
        string aotGuestAgentPath,
        SoftwareTemplateRecord? template,
        BaseImageRecord? baseImage,
        CancellationToken ct)
    {
        byte[] agentBytes = await File.ReadAllBytesAsync(aotGuestAgentPath, ct);
        string expectedSha256 = Convert.ToHexString(SHA256.HashData(agentBytes)).ToLowerInvariant();

        GuestAgentIdentity before = await guestClient.PingIdentityAsync(vmGuid, ct);
        Assert.True(before.Ready);

        if (string.Equals(before.AgentSha256, expectedSha256, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        // Bootstrap K_vm ahead of ReceiveFile/UpgradeAgent so agents enforcing strict pre-bootstrap
        // auth authenticate the upgrade; legacy pre-auth agents return null and continue unauthenticated.
        _ = await guestClient.TryBootstrapSessionKeyAsync(vmGuid, ct);

        string guestExePath = GuestEnvironmentLayout.ResolveGuestAgentExecutablePath(template, baseImage);
        string guestSvcName = GuestEnvironmentLayout.ResolveGuestAgentServiceName(template, baseImage);
        string stagedPath = guestExePath + ".next";

        await guestClient.SendFileAsync(vmGuid, aotGuestAgentPath, stagedPath, grantUserAccess: false, cancellationToken: ct);

        try
        {
            GuestControlResponse upgradeResp = await guestClient.UpgradeAgentAsync(
                vmGuid,
                stagedPath,
                expectedSha256,
                guestSvcName,
                ct);
            Assert.True(upgradeResp.Success, $"UpgradeAgent failed: {upgradeResp.ErrorMessage}");
        }
        catch (IOException)
        {
            // Expected when the GuestAgent service restarts mid-response.
        }

        DateTime deadline = DateTime.UtcNow.AddSeconds(45);
        while (DateTime.UtcNow < deadline)
        {
            await Task.Delay(500, ct);
            GuestAgentIdentity after = await guestClient.PingIdentityAsync(vmGuid, ct);
            if (after.Ready
                && string.Equals(after.AgentSha256, expectedSha256, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
        }

        Assert.Fail($"GuestAgent did not restart with expected Native AOT SHA-256 '{expectedSha256}' within 45s.");
    }

    private const string DxgiD3d11ProbeCSharpSource = """
            using System;
            using System.Collections.Generic;
            using System.Runtime.InteropServices;
            public static class DxgiProbe {
                [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
                public struct DXGI_ADAPTER_DESC1 {
                    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string Description;
                    public uint VendorId;
                    public uint DeviceId;
                    public uint SubSysId;
                    public uint Revision;
                    public UIntPtr DedicatedVideoMemory;
                    public UIntPtr DedicatedSystemMemory;
                    public UIntPtr SharedSystemMemory;
                    public long AdapterLuid;
                    public uint Flags;
                }
                [DllImport("dxgi.dll")]
                private static extern int CreateDXGIFactory1(ref Guid riid, out IntPtr ppFactory);
                [DllImport("d3d11.dll")]
                private static extern int D3D11CreateDevice(
                    IntPtr pAdapter, int driverType, IntPtr software, uint flags,
                    [In] int[] pFeatureLevels, uint featureLevels, uint sdkVersion,
                    out IntPtr ppDevice, out int pFeatureLevel, out IntPtr ppImmediateContext);
                [UnmanagedFunctionPointer(CallingConvention.StdCall)]
                private delegate int EnumAdapters1Del(IntPtr factory, uint index, out IntPtr adapter);
                [UnmanagedFunctionPointer(CallingConvention.StdCall)]
                private delegate int GetDesc1Del(IntPtr adapter, out DXGI_ADAPTER_DESC1 desc);
                [UnmanagedFunctionPointer(CallingConvention.StdCall)]
                private delegate uint ReleaseDel(IntPtr obj);
                public static string[] Run() {
                    var res = new List<string>();
                    bool hwFound = false;
                    bool d3dOk = false;
                    Guid iid = new Guid("770aae78-f26f-4dba-a829-253c83d1b387");
                    IntPtr factory;
                    int hr = CreateDXGIFactory1(ref iid, out factory);
                    res.Add("DXGI_FACTORY_HR=0x" + hr.ToString("X8"));
                    if (hr == 0 && factory != IntPtr.Zero) {
                        IntPtr vtbl = Marshal.ReadIntPtr(factory);
                        var enumAdapters1 = (EnumAdapters1Del)Marshal.GetDelegateForFunctionPointer(
                            Marshal.ReadIntPtr(vtbl, 12 * IntPtr.Size), typeof(EnumAdapters1Del));
                        for (uint i = 0; i < 16; i++) {
                            IntPtr adapter;
                            if (enumAdapters1(factory, i, out adapter) != 0) break;
                            try {
                                IntPtr avtbl = Marshal.ReadIntPtr(adapter);
                                var getDesc1 = (GetDesc1Del)Marshal.GetDelegateForFunctionPointer(
                                    Marshal.ReadIntPtr(avtbl, 10 * IntPtr.Size), typeof(GetDesc1Del));
                                DXGI_ADAPTER_DESC1 desc;
                                if (getDesc1(adapter, out desc) == 0) {
                                    bool isSw = (desc.Flags & 2u) != 0;
                                    res.Add(string.Format("DXGI_ADAPTER[{0}]={1}|Vendor=0x{2:X4}|Device=0x{3:X4}|Sw={4}|SharedMB={5}",
                                        i, desc.Description, desc.VendorId, desc.DeviceId, isSw, (ulong)desc.SharedSystemMemory / (1024UL * 1024UL)));
                                    if (!isSw && desc.VendorId != 0x1414) {
                                        hwFound = true;
                                        int[] levels = new int[] { 0xc100, 0xc000, 0xb100, 0xb000 };
                                        IntPtr dev, ctx;
                                        int fl;
                                        int dhr = D3D11CreateDevice(adapter, 0, IntPtr.Zero, 0, levels, (uint)levels.Length, 7, out dev, out fl, out ctx);
                                        res.Add("D3D11_CREATE_HR=0x" + dhr.ToString("X8") + "|FL=0x" + fl.ToString("X4"));
                                        if (dhr == 0) {
                                            d3dOk = true;
                                            if (ctx != IntPtr.Zero) ((ReleaseDel)Marshal.GetDelegateForFunctionPointer(Marshal.ReadIntPtr(Marshal.ReadIntPtr(ctx), 2 * IntPtr.Size), typeof(ReleaseDel)))(ctx);
                                            if (dev != IntPtr.Zero) ((ReleaseDel)Marshal.GetDelegateForFunctionPointer(Marshal.ReadIntPtr(Marshal.ReadIntPtr(dev), 2 * IntPtr.Size), typeof(ReleaseDel)))(dev);
                                        }
                                    }
                                }
                            } finally {
                                ((ReleaseDel)Marshal.GetDelegateForFunctionPointer(Marshal.ReadIntPtr(Marshal.ReadIntPtr(adapter), 2 * IntPtr.Size), typeof(ReleaseDel)))(adapter);
                            }
                        }
                        ((ReleaseDel)Marshal.GetDelegateForFunctionPointer(Marshal.ReadIntPtr(vtbl, 2 * IntPtr.Size), typeof(ReleaseDel)))(factory);
                    }
                    res.Add("DXGI_HARDWARE_ADAPTER_FOUND=" + hwFound);
                    res.Add("D3D11_HARDWARE_DEVICE_OK=" + d3dOk);
                    return res.ToArray();
                }
            }
            """;

    private static async Task<string> RunGuestGpuDiagnosticScriptAsync(
        GuestControlClient guestClient,
        Guid vmGuid,
        string tempRoot,
        CancellationToken ct)
    {
        const string GuestScriptPath = @"C:\Windows\Temp\sv-gpupv-diag.ps1";
        const string GuestReportPath = @"C:\Windows\Temp\sv-gpupv-diag.txt";
        const string GuestDonePath = @"C:\Windows\Temp\sv-gpupv-diag.done";

        string scriptContent = $$"""
            $ErrorActionPreference = 'Continue'
            $lines = [System.Collections.Generic.List[string]]::new()
            $hds = 'C:\Windows\System32\HostDriverStore'
            $reparse = $false
            if (Test-Path -LiteralPath $hds) {
                $attr = (Get-Item -LiteralPath $hds -Force).Attributes
                $reparse = (($attr -band [IO.FileAttributes]::ReparsePoint) -ne 0)
            }
            $lines.Add("HOST_DRIVER_STORE_REPARSE=$reparse")
            $manifestPath = Join-Path $hds 'sandvisor-gpu-manifest.json'
            $manifestExists = Test-Path -LiteralPath $manifestPath
            $lines.Add("HOST_DRIVER_STORE_MANIFEST=$manifestExists")

            $roCount = 0
            if ($manifestExists) {
                $m = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
                foreach ($e in $m.copyToVmEntries) {
                    $dir = if ($e.isWow64) { 'C:\Windows\SysWOW64' } else { 'C:\Windows\System32' }
                    $p = Join-Path $dir $e.destinationFileName
                    if (Test-Path -LiteralPath $p) {
                        $a = (Get-Item -LiteralPath $p -Force).Attributes
                        if (($a -band [IO.FileAttributes]::ReadOnly) -ne 0) { $roCount++ }
                    }
                }
            }
            $lines.Add("COPYTOVM_READONLY_COUNT=$roCount")

            $vrd = @(Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -like '*VEN_1414&DEV_008E*' })
            $vrdOk = $false
            foreach ($d in $vrd) {
                $lines.Add("VRD_DEVICE=$($d.FriendlyName)|Status=$($d.Status)|Problem=$($d.Problem)|Id=$($d.InstanceId)")
                if ($d.Status -eq 'OK') { $vrdOk = $true }
            }
            $lines.Add("VRD_PNP_OK=$vrdOk")

            foreach ($vc in @(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue)) {
                $lines.Add("WMI_VIDEO=$($vc.Name)|Driver=$($vc.DriverVersion)|Status=$($vc.Status)")
            }

            $cs = @'
            {{DxgiD3d11ProbeCSharpSource}}
            '@
            try {
                Add-Type -TypeDefinition $cs -ErrorAction Stop
                foreach ($l in [DxgiProbe]::Run()) { $lines.Add($l) }
            } catch {
                $lines.Add("DXGI_PROBE_ERROR=$($_.Exception.Message)")
            }
            Set-Content -LiteralPath 'C:\Windows\Temp\sv-gpupv-diag.txt' -Value $lines -Encoding UTF8
            Set-Content -LiteralPath 'C:\Windows\Temp\sv-gpupv-diag.done' -Value 'ok' -Encoding UTF8
            """;

        string hostScriptPath = Path.Combine(tempRoot, "sv-gpupv-diag.ps1");
        string hostReportPath = Path.Combine(tempRoot, "sv-gpupv-diag.txt");
        await File.WriteAllTextAsync(hostScriptPath, scriptContent, new UTF8Encoding(false), ct);
        await guestClient.SendFileAsync(vmGuid, hostScriptPath, GuestScriptPath, grantUserAccess: false, cancellationToken: ct);

        GuestControlResponse launchResp = await guestClient.SendRequestAsync(
            vmGuid,
            new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.LaunchProcess,
                ExecutablePath: @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                Arguments: $"-NoProfile -ExecutionPolicy Bypass -File \"{GuestScriptPath}\""),
            TimeSpan.FromSeconds(30),
            ct);
        Assert.True(launchResp.Success, $"Failed to launch guest GPU diagnostic script: {launchResp.ErrorMessage}");

        DateTime deadline = DateTime.UtcNow.AddSeconds(60);
        while (DateTime.UtcNow < deadline)
        {
            (bool exists, _) = await guestClient.CheckFileSha256Async(vmGuid, GuestDonePath, ct);
            if (exists)
            {
                break;
            }

            await Task.Delay(500, ct);
        }

        await guestClient.ReadFileAsync(vmGuid, GuestReportPath, hostReportPath, deleteAfterRead: true, cancellationToken: ct);
        return await File.ReadAllTextAsync(hostReportPath, ct);
    }

    private static async Task<string> RunGuestHostDriverStoreCleanupCheckAsync(
        GuestControlClient guestClient,
        Guid vmGuid,
        string tempRoot,
        CancellationToken ct)
    {
        const string GuestReportPath = @"C:\Windows\Temp\sv-gpupv-cleanup.txt";
        const string GuestDonePath = @"C:\Windows\Temp\sv-gpupv-cleanup.done";

        GuestControlResponse launchResp = await guestClient.SendRequestAsync(
            vmGuid,
            new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.LaunchProcess,
                ExecutablePath: @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                Arguments: "-NoProfile -Command \"$e = Test-Path -LiteralPath 'C:\\Windows\\System32\\HostDriverStore'; Set-Content -LiteralPath 'C:\\Windows\\Temp\\sv-gpupv-cleanup.txt' -Value ('HOST_DRIVER_STORE_EXISTS=' + $e) -Encoding UTF8; Set-Content -LiteralPath 'C:\\Windows\\Temp\\sv-gpupv-cleanup.done' -Value 'ok' -Encoding UTF8\""),
            TimeSpan.FromSeconds(30),
            ct);
        Assert.True(launchResp.Success, $"Failed to launch guest cleanup check: {launchResp.ErrorMessage}");

        DateTime deadline = DateTime.UtcNow.AddSeconds(30);
        while (DateTime.UtcNow < deadline)
        {
            (bool exists, _) = await guestClient.CheckFileSha256Async(vmGuid, GuestDonePath, ct);
            if (exists)
            {
                break;
            }

            await Task.Delay(400, ct);
        }

        string hostReportPath = Path.Combine(tempRoot, "sv-gpupv-cleanup.txt");
        await guestClient.ReadFileAsync(vmGuid, GuestReportPath, hostReportPath, deleteAfterRead: true, cancellationToken: ct);
        return await File.ReadAllTextAsync(hostReportPath, ct);
    }

    private static void TryDeleteDirectoryWithReadOnlyReset(string path)
    {
        if (!Directory.Exists(path))
        {
            return;
        }

        try
        {
            foreach (string file in Directory.EnumerateFiles(path, "*", SearchOption.AllDirectories))
            {
                try
                {
                    File.SetAttributes(file, FileAttributes.Normal);
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }

            Directory.Delete(path, recursive: true);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    private static string? TryResolveTestIsoPath()
    {
        string? envPath = Environment.GetEnvironmentVariable(TestIsoEnvVar);
        if (!string.IsNullOrWhiteSpace(envPath) && File.Exists(envPath))
        {
            return envPath;
        }

        string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrWhiteSpace(userProfile))
        {
            return null;
        }

        string downloadsDir = Path.Combine(userProfile, "Downloads");
        if (!Directory.Exists(downloadsDir))
        {
            return null;
        }

        return Directory
            .EnumerateFiles(downloadsDir, "Windows11*.iso", SearchOption.TopDirectoryOnly)
            .OrderByDescending(File.GetLastWriteTimeUtc)
            .FirstOrDefault();
    }

    [Fact]
    public async Task LiveVmNetworkIsolationEnforcesHostLanPeerIpv6AndPortScopedWhitelist()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        (SoftwareTemplateRecord? template, BaseImageRecord? baseImage, string? templateVhdxPath) =
            TryResolveHostTemplate();
        string? aotGuestAgentPath = TryResolveAotGuestAgentPath();
        if (string.IsNullOrWhiteSpace(templateVhdxPath) || string.IsNullOrWhiteSpace(aotGuestAgentPath))
        {
            return;
        }

        (string? hostLanIpText, string? lanRouterIpText) = ResolvePhysicalHostLanAndRouterIpv4();
        if (string.IsNullOrWhiteSpace(hostLanIpText))
        {
            IReadOnlyList<string> hostIpv4s = HostNetworkTopologyDiscovery.DetectHostIpv4Addresses();
            hostLanIpText = hostIpv4s.FirstOrDefault(static ip =>
                IPAddress.TryParse(ip, out IPAddress? parsed)
                && parsed.AddressFamily == AddressFamily.InterNetwork
                && !ip.StartsWith("169.254.", StringComparison.Ordinal));
        }

        Assert.False(string.IsNullOrWhiteSpace(hostLanIpText), "No host IPv4 address available for live network isolation probe.");
        _ = IPAddress.Parse(hostLanIpText);

        using var allowedListener = new TcpListener(IPAddress.Any, 0);
        using var blockedListener = new TcpListener(IPAddress.Any, 0);
        allowedListener.Start();
        blockedListener.Start();
        int allowedPort = ((IPEndPoint)allowedListener.LocalEndpoint).Port;
        int blockedPort = ((IPEndPoint)blockedListener.LocalEndpoint).Port;

        // Open a temporary Windows Defender Firewall rule strictly for our two ephemeral test ports
        // (and remove it unconditionally in finally) so host Defender Firewall does not mask
        // Sandvisor's own WFP/HCN allow vs block enforcement.
        string tempFirewallRuleName = $"Sandvisor-Test-NetIso-{Guid.NewGuid():N}";
        RunNetshFirewallRule(
            $"advfirewall firewall add rule name=\"{tempFirewallRuleName}\" dir=in action=allow protocol=TCP localport={allowedPort},{blockedPort} profile=any");

        using var acceptCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        Task acceptAllowedTask = Task.Run(async () =>
        {
            try
            {
                while (!acceptCts.Token.IsCancellationRequested)
                {
                    using TcpClient client = await allowedListener.AcceptTcpClientAsync(acceptCts.Token).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
        }, acceptCts.Token);

        Task acceptBlockedTask = Task.Run(async () =>
        {
            try
            {
                while (!acceptCts.Token.IsCancellationRequested)
                {
                    using TcpClient client = await blockedListener.AcceptTcpClientAsync(acceptCts.Token).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
        }, acceptCts.Token);

        string tempRoot = Path.Combine(
            Path.GetTempPath(),
            $"sandvisor-netiso-priv-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        var vhdxManager = new VhdxManager();
        var hcsManager = new HcsComputeManager();
        var guestClient = new GuestControlClient(NullLogger<GuestControlClient>.Instance);
        SafeHcsSystemHandle? activeVm = null;
        string? activeVmId = null;

        try
        {
            HcnEndpointAllocation? peerEndpoint = await _hcnNetworkManager.CreateEndpointAsync(
                $"peer-{Guid.NewGuid():N}"[..16],
                new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
                ct);
            Assert.NotNull(peerEndpoint);
            _createdEndpointIds.Add(peerEndpoint.EndpointId);
            _createdNetworkIds.Add(peerEndpoint.NetworkId);
            (_, string peerGateway) = ResolveLiveNetworkSubnetAndGateway(peerEndpoint.NetworkId);

            HcnEndpointAllocation? targetEndpoint = await _hcnNetworkManager.CreateEndpointAsync(
                $"iso-{Guid.NewGuid():N}"[..16],
                new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
                ct);
            Assert.NotNull(targetEndpoint);
            _createdEndpointIds.Add(targetEndpoint.EndpointId);
            _createdNetworkIds.Add(targetEndpoint.NetworkId);
            (_, string targetGateway) = ResolveLiveNetworkSubnetAndGateway(targetEndpoint.NetworkId);
            TestContext.Current.TestOutputHelper?.WriteLine(
                $"Probe topology: hostLanIp={hostLanIpText} lanRouterIp={lanRouterIpText ?? "(none)"} allowedPort={allowedPort} blockedPort={blockedPort} targetGateway={targetGateway} peerGateway={peerGateway}");

            string activeVhdxPath = Path.Combine(tempRoot, "active.vhdx");
            string vmgsPath = Path.Combine(tempRoot, "guest.vmgs");
            vhdxManager.CreateDifferencingVhdx(activeVhdxPath, templateVhdxPath);

            SandboxProfile profile = CreateSampleProfile(
                gpuMode: GpuMode.Disabled,
                networkMode: NetworkIsolationMode.InternetOnly,
                sharedFolders: []) with
            {
                Resources = new ResourceQuotaSettings(ProcessorCount: 4, MemoryLimitMb: 4096),
            };

            string vmId = $"sv-netiso-{Guid.NewGuid():N}"[..24];
            using IDisposable parentAccess = GrantParentChainVmAccess(vhdxManager, vmId, activeVhdxPath);
            activeVmId = vmId;
            activeVm = await hcsManager.CreateAndStartVmAsync(
                computeSystemId: vmId,
                profile: profile,
                vhdxPath: activeVhdxPath,
                vmgsPath: vmgsPath,
                guestOwnerSid: ProcessTokenHelper.GetCurrentUserSid(),
                endpointId: targetEndpoint.EndpointId,
                plan9Shares: null,
                gpuDriverCacheVhdxPath: null,
                cancellationToken: ct);

            HcsSystemProperties props = await hcsManager.QueryPropertiesAsync(activeVm, cancellationToken: ct);
            Guid vmRuntimeId = props.RuntimeId;
            bool ready = await guestClient.WaitForGuestAgentReadyAsync(vmRuntimeId, TimeSpan.FromSeconds(120), cancellationToken: ct);
            Assert.True(ready, "GuestAgent did not become ready on live network isolation VM.");

            await HotUpdateGuestAgentAsync(guestClient, vmRuntimeId, aotGuestAgentPath, template, baseImage, ct);
            _ = await guestClient.TryBootstrapSessionKeyAsync(vmRuntimeId, ct);

            string internetOnlyReport = await RunGuestNetworkIsolationProbeAsync(
                guestClient,
                vmRuntimeId,
                tempRoot,
                "phase1",
                hostLanIpText,
                lanRouterIpText,
                allowedPort,
                blockedPort,
                targetGateway,
                peerGateway,
                adversarialSourcePort: 0,
                ct);
            TestContext.Current.TestOutputHelper?.WriteLine("=== Phase 1 (InternetOnly) ===\n" + internetOnlyReport);

            Assert.Contains("HOST_ALLOWED_PORT=BLOCKED", internetOnlyReport, StringComparison.Ordinal);
            Assert.Contains("HOST_BLOCKED_PORT=BLOCKED", internetOnlyReport, StringComparison.Ordinal);
            Assert.Contains("GATEWAY_BLOCKED_PORT=BLOCKED", internetOnlyReport, StringComparison.Ordinal);
            if (!string.IsNullOrWhiteSpace(lanRouterIpText))
            {
                Assert.Contains("LAN_ROUTER=BLOCKED", internetOnlyReport, StringComparison.Ordinal);
            }

            Assert.Contains("PEER_GATEWAY=BLOCKED", internetOnlyReport, StringComparison.Ordinal);
            Assert.Contains("IPV6_PROBE=BLOCKED", internetOnlyReport, StringComparison.Ordinal);
            Assert.Contains("IPV6_LINKLOCAL_PROBE=BLOCKED", internetOnlyReport, StringComparison.Ordinal);
            Assert.Contains("INTERNET_DNS=OK", internetOnlyReport, StringComparison.Ordinal);
            Assert.Contains("INTERNET_HTTPS=OK", internetOnlyReport, StringComparison.Ordinal);

            // Phase 2: Live UpdateEndpointAclAsync on the running VM (StandardNat single-port whitelist
            // targeting physical host LAN IP:allowedPort only). Verifies pre-NAT 5-tuple vSwitch WFP
            // permits allowedPort while continuing to block blockedPort on the EXACT SAME host LAN IP,
            // blocks the physical LAN router, blocks gateway/peer subnets, blocks adversarial source-port
            // probes, and drops IPv6/link-local frames.
            // (Note: HCN PortMapping policies are verified separately on unattached endpoints in
            // HcnNetworkManagerCreatesInternetOnlyEndpointUpdatesAclAndTearsDownCleanly because Windows 11
            // HostNetSvc.dll + ipnathlp.dll fail NATPolicy allocation with 0xC000000D on DHCP ICS endpoints.)
            const ushort adversarialSourcePort = 18999;
            var liveWhitelistConfig = new NetworkProfileConfig(
                NetworkIsolationMode.StandardNat,
                WhitelistRules:
                [
                    new NetworkWhitelistRule(
                        "allow-one-port",
                        "Allow single host port",
                        $"{hostLanIpText}/32",
                        "TCP",
                        allowedPort.ToString(CultureInfo.InvariantCulture)),
                ]);

            await _hcnNetworkManager.UpdateEndpointAclAsync(targetEndpoint.EndpointId, liveWhitelistConfig, ct);

            string liveWhitelistReport = await RunGuestNetworkIsolationProbeAsync(
                guestClient,
                vmRuntimeId,
                tempRoot,
                "phase2",
                hostLanIpText,
                lanRouterIpText,
                allowedPort,
                blockedPort,
                targetGateway,
                peerGateway,
                adversarialSourcePort: adversarialSourcePort,
                ct);
            TestContext.Current.TestOutputHelper?.WriteLine("=== Phase 2 (Live UpdateEndpointAcl -> StandardNat Port-Scoped Whitelist) ===\n" + liveWhitelistReport);

            Assert.Contains("HOST_ALLOWED_PORT=OK", liveWhitelistReport, StringComparison.Ordinal);
            Assert.Contains("HOST_BLOCKED_PORT=BLOCKED", liveWhitelistReport, StringComparison.Ordinal);
            Assert.Contains("GATEWAY_BLOCKED_PORT=BLOCKED", liveWhitelistReport, StringComparison.Ordinal);
            Assert.Contains("ADVERSARIAL_SRC_PORT=BLOCKED", liveWhitelistReport, StringComparison.Ordinal);
            Assert.Contains("ADVERSARIAL_GATEWAY_PORT=BLOCKED", liveWhitelistReport, StringComparison.Ordinal);
            if (!string.IsNullOrWhiteSpace(lanRouterIpText))
            {
                Assert.Contains("LAN_ROUTER=BLOCKED", liveWhitelistReport, StringComparison.Ordinal);
                Assert.Contains("ADVERSARIAL_LAN_ROUTER=BLOCKED", liveWhitelistReport, StringComparison.Ordinal);
            }

            Assert.Contains("PEER_GATEWAY=BLOCKED", liveWhitelistReport, StringComparison.Ordinal);
            Assert.Contains("IPV6_PROBE=BLOCKED", liveWhitelistReport, StringComparison.Ordinal);
            Assert.Contains("IPV6_LINKLOCAL_PROBE=BLOCKED", liveWhitelistReport, StringComparison.Ordinal);
            Assert.Contains("INTERNET_DNS=OK", liveWhitelistReport, StringComparison.Ordinal);
            Assert.Contains("INTERNET_HTTPS=OK", liveWhitelistReport, StringComparison.Ordinal);
        }
        finally
        {
            RunNetshFirewallRule($"advfirewall firewall delete rule name=\"{tempFirewallRuleName}\"");
            await acceptCts.CancelAsync();
            allowedListener.Stop();
            blockedListener.Stop();
            await Task.WhenAll(acceptAllowedTask, acceptBlockedTask);

            if (activeVm is not null)
            {
                if (!string.IsNullOrWhiteSpace(activeVmId))
                {
                    try
                    {
                        await hcsManager.TerminateVmAsync(activeVm, activeVmId, ct);
                    }
                    catch (HcsOperationException)
                    {
                    }
                }

                activeVm.Dispose();
            }

            TryDeleteDirectoryWithReadOnlyReset(tempRoot);
        }
    }

    private static (string? HostLanIp, string? LanRouterIp) ResolvePhysicalHostLanAndRouterIpv4()
    {
        foreach (System.Net.NetworkInformation.NetworkInterface nic in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up
                || nic.NetworkInterfaceType is System.Net.NetworkInformation.NetworkInterfaceType.Loopback
                    or System.Net.NetworkInformation.NetworkInterfaceType.Tunnel)
            {
                continue;
            }

            if (nic.Name.StartsWith("vEthernet", StringComparison.OrdinalIgnoreCase)
                || nic.Description.Contains("Hyper-V", StringComparison.OrdinalIgnoreCase)
                || nic.Description.Contains("Virtual", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            System.Net.NetworkInformation.IPInterfaceProperties props = nic.GetIPProperties();
            IPAddress? gateway = props.GatewayAddresses
                .Select(static g => g.Address)
                .FirstOrDefault(static ip => ip.AddressFamily == AddressFamily.InterNetwork && !IPAddress.Any.Equals(ip));
            if (gateway is null)
            {
                continue;
            }

            IPAddress? hostIp = props.UnicastAddresses
                .Select(static u => u.Address)
                .FirstOrDefault(static ip => ip.AddressFamily == AddressFamily.InterNetwork
                    && !IPAddress.IsLoopback(ip)
                    && !ip.ToString().StartsWith("169.254.", StringComparison.Ordinal));
            if (hostIp is not null)
            {
                return (hostIp.ToString(), gateway.ToString());
            }
        }

        return (null, null);
    }

    private static void RunNetshFirewallRule(string arguments)
    {
        try
        {
            using var proc = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "netsh.exe"),
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            });
            proc?.WaitForExit(10_000);
        }
        catch
        {
        }
    }

    private static async Task<string> RunGuestNetworkIsolationProbeAsync(
        GuestControlClient guestClient,
        Guid vmGuid,
        string tempRoot,
        string tag,
        string hostLanIp,
        string? lanRouterIp,
        int allowedPort,
        int blockedPort,
        string targetGateway,
        string peerGateway,
        int adversarialSourcePort,
        CancellationToken ct)
    {
        string guestScriptPath = $@"C:\Windows\Temp\sv-netiso-{tag}.ps1";
        string guestReportPath = $@"C:\Windows\Temp\sv-netiso-{tag}.txt";
        string guestDonePath = $@"C:\Windows\Temp\sv-netiso-{tag}.done";

        string scriptContent = string.Create(
            CultureInfo.InvariantCulture,
            $$"""
            $ErrorActionPreference = 'Continue'
            $lines = [System.Collections.Generic.List[string]]::new()

            function Test-Tcp([string]$ip, [int]$port, [int]$localPort) {
                $client = $null
                try {
                    if ($localPort -gt 0) {
                        $client = [System.Net.Sockets.TcpClient]::new([System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any, $localPort))
                    } else {
                        $client = [System.Net.Sockets.TcpClient]::new()
                    }
                    $iar = $client.BeginConnect($ip, $port, $null, $null)
                    if ($iar.AsyncWaitHandle.WaitOne(2500)) {
                        $client.EndConnect($iar)
                        return 'OK'
                    }
                    return 'BLOCKED'
                } catch {
                    return 'BLOCKED'
                } finally {
                    if ($client) { $client.Dispose() }
                }
            }

            # Wait briefly for DHCP lease on fresh boot
            for ($i = 0; $i -lt 15; $i++) {
                $v4 = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' }
                if ($v4) { break }
                Start-Sleep -Milliseconds 500
            }

            $lines.Add('HOST_ALLOWED_PORT=' + (Test-Tcp '{{hostLanIp}}' {{allowedPort}} 0))
            $lines.Add('HOST_BLOCKED_PORT=' + (Test-Tcp '{{hostLanIp}}' {{blockedPort}} 0))
            $lines.Add('GATEWAY_BLOCKED_PORT=' + (Test-Tcp '{{targetGateway}}' {{blockedPort}} 0))
            if ('{{lanRouterIp ?? string.Empty}}') {
                $lines.Add('LAN_ROUTER=' + (Test-Tcp '{{lanRouterIp ?? string.Empty}}' 80 0))
            }
            if ({{adversarialSourcePort}} -gt 0) {
                $lines.Add('ADVERSARIAL_SRC_PORT=' + (Test-Tcp '{{hostLanIp}}' {{blockedPort}} {{adversarialSourcePort}}))
                $lines.Add('ADVERSARIAL_GATEWAY_PORT=' + (Test-Tcp '{{targetGateway}}' {{blockedPort}} {{adversarialSourcePort}}))
                if ('{{lanRouterIp ?? string.Empty}}') {
                    $lines.Add('ADVERSARIAL_LAN_ROUTER=' + (Test-Tcp '{{lanRouterIp ?? string.Empty}}' 80 {{adversarialSourcePort}}))
                }
            }
            $lines.Add('PEER_GATEWAY=' + (Test-Tcp '{{peerGateway}}' 53 0))
            $lines.Add('INTERNET_HTTPS=' + (Test-Tcp '1.1.1.1' 443 0))

            try {
                $dns = [System.Net.Dns]::GetHostAddresses('one.one.one.one')
                $lines.Add('INTERNET_DNS=' + ($(if ($dns -and $dns.Count -gt 0) { 'OK' } else { 'FAIL' })))
            } catch {
                $lines.Add('INTERNET_DNS=FAIL')
            }

            try {
                $v6 = [System.Net.Sockets.TcpClient]::new([System.Net.Sockets.AddressFamily]::InterNetworkV6)
                $iar6 = $v6.BeginConnect('2606:4700:4700::1111', 443, $null, $null)
                $v6Res = if ($iar6.AsyncWaitHandle.WaitOne(2000)) { $v6.EndConnect($iar6); 'OK' } else { 'BLOCKED' }
                $v6.Dispose()
                $lines.Add('IPV6_PROBE=' + $v6Res)
            } catch {
                $lines.Add('IPV6_PROBE=BLOCKED')
            }

            try {
                $v6ll = [System.Net.Sockets.TcpClient]::new([System.Net.Sockets.AddressFamily]::InterNetworkV6)
                $iar6ll = $v6ll.BeginConnect('fe80::1', 53, $null, $null)
                $v6llRes = if ($iar6ll.AsyncWaitHandle.WaitOne(2000)) { $v6ll.EndConnect($iar6ll); 'OK' } else { 'BLOCKED' }
                $v6ll.Dispose()
                $lines.Add('IPV6_LINKLOCAL_PROBE=' + $v6llRes)
            } catch {
                $lines.Add('IPV6_LINKLOCAL_PROBE=BLOCKED')
            }

            Set-Content -LiteralPath '{{guestReportPath}}' -Value $lines -Encoding UTF8
            Set-Content -LiteralPath '{{guestDonePath}}' -Value 'ok' -Encoding UTF8
            """);

        string hostScriptPath = Path.Combine(tempRoot, $"sv-netiso-{tag}.ps1");
        string hostReportPath = Path.Combine(tempRoot, $"sv-netiso-{tag}.txt");
        await File.WriteAllTextAsync(hostScriptPath, scriptContent, new UTF8Encoding(false), ct);
        await guestClient.SendFileAsync(vmGuid, hostScriptPath, guestScriptPath, grantUserAccess: false, cancellationToken: ct);

        GuestControlResponse launchResp = await guestClient.SendRequestAsync(
            vmGuid,
            new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.LaunchProcess,
                ExecutablePath: @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                Arguments: $"-NoProfile -ExecutionPolicy Bypass -File \"{guestScriptPath}\""),
            TimeSpan.FromSeconds(30),
            ct);
        Assert.True(launchResp.Success, $"Failed to launch guest network isolation probe: {launchResp.ErrorMessage}");

        DateTime deadline = DateTime.UtcNow.AddSeconds(60);
        while (DateTime.UtcNow < deadline)
        {
            (bool exists, _) = await guestClient.CheckFileSha256Async(vmGuid, guestDonePath, ct);
            if (exists)
            {
                break;
            }

            await Task.Delay(500, ct);
        }

        await guestClient.ReadFileAsync(vmGuid, guestReportPath, hostReportPath, deleteAfterRead: true, cancellationToken: ct);
        return await File.ReadAllTextAsync(hostReportPath, ct);
    }

    [Fact]
    public async Task LiveStandbyTier3RailPrimeGpuPvPauseResumeAndClipboardVerifyEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        (SoftwareTemplateRecord? template, BaseImageRecord? baseImage, string? templateVhdxPath) =
            TryResolveHostTemplate();
        string? aotGuestAgentPath = TryResolveAotGuestAgentPath();
        string? appExePath = TryResolveTestAppExecutablePath();

        if (string.IsNullOrWhiteSpace(templateVhdxPath)
            || string.IsNullOrWhiteSpace(aotGuestAgentPath)
            || string.IsNullOrWhiteSpace(appExePath))
        {
            Assert.Skip(
                $"Requires a sealed host template, {TestAotGuestAgentEnvVar}, and Sandvisor.App.exe (optional {TestAotAppEnvVar}).");
        }

        string guestUsername = GuestEnvironmentLayout.ResolveGuestUsername(template, baseImage);
        string protectedPassword = GuestEnvironmentLayout.ResolveProtectedPasswordBase64(template, baseImage);
        string guestAgentExePath = GuestEnvironmentLayout.ResolveGuestAgentExecutablePath(template, baseImage);
        string guestRailPipeName = GuestEnvironmentLayout.ResolveGuestRailTrackerPipeName(template, baseImage);
        string currentUserSid = ProcessTokenHelper.GetCurrentUserSid();

        IReadOnlyList<HostGpuDeviceInfo> hostGpus = GpuDiscovery.EnumeratePartitionableGpus();
        bool testGpuPv = hostGpus.Count > 0;

        string tempRoot = Path.Combine(Path.GetTempPath(), $"sandvisor-t3-poc-{Guid.NewGuid():N}");
        string cacheDir = Path.Combine(tempRoot, "cache");
        string vmDir = Path.Combine(tempRoot, "vm");
        Directory.CreateDirectory(cacheDir);
        Directory.CreateDirectory(vmDir);

        var vhdxManager = new VhdxManager();
        var cacheManager = new GpuDriverCacheManager(cacheDir, vhdxManager);
        var hcsManager = new HcsComputeManager();
        var guestClient = new GuestControlClient(NullLogger<GuestControlClient>.Instance);
        var reportLines = new List<string>();

        SafeHcsSystemHandle? activeVm = null;
        string? activeVmId = null;
        Guid activeRuntimeVmId = Guid.Empty;

        try
        {
            GpuDriverCacheArtifact? gpuArtifact = testGpuPv
                ? await cacheManager.EnsureDriverCacheVhdxAsync(hostGpus, ct)
                : null;
            if (testGpuPv)
            {
                Assert.NotNull(gpuArtifact);
            }

            // =========================================================================
            // PART A: Tier 3 Primed Standby -> 32s Suspend Pause -> Resume -> GPU-PV ->
            //         22s Post-Resume Delay -> Headless Pure-Win32 RAIL Reconnect ->
            //         Session 1 DXGI Hardware Check + Clipboard Policy Toggle
            // =========================================================================
            Guid primedVmGuid = Guid.NewGuid();
            string primedVmId = $"sv-t3-prime-{primedVmGuid:N}"[..24];
            string primedVhdxPath = Path.Combine(vmDir, "primed.vhdx");
            string primedVmgsPath = Path.Combine(vmDir, "primed.vmgs");
            vhdxManager.CreateDifferencingVhdx(primedVhdxPath, templateVhdxPath);
            string? primedGpuDiffPath = gpuArtifact is not null
                ? cacheManager.CreateSessionAttachmentVhdx(gpuArtifact.VhdxPath, vmDir, primedVmGuid)
                : null;

            using IDisposable primedParentAccess = primedGpuDiffPath is not null
                ? GrantParentChainVmAccess(vhdxManager, primedVmId, primedVhdxPath, primedGpuDiffPath)
                : GrantParentChainVmAccess(vhdxManager, primedVmId, primedVhdxPath);

            SandboxProfile baseProfile = CreateSampleProfile(
                gpuMode: testGpuPv ? GpuMode.Default : GpuMode.Disabled,
                networkMode: NetworkIsolationMode.AirGapped,
                sharedFolders: []) with
            {
                Resources = new ResourceQuotaSettings(ProcessorCount: 4, MemoryLimitMb: 4096),
            };

            activeVmId = primedVmId;
            activeVm = await hcsManager.CreateAndStartVmAsync(
                computeSystemId: primedVmId,
                profile: baseProfile,
                vhdxPath: primedVhdxPath,
                vmgsPath: primedVmgsPath,
                guestOwnerSid: currentUserSid,
                endpointId: null,
                plan9Shares: null,
                gpuDriverCacheVhdxPath: primedGpuDiffPath,
                cancellationToken: ct);

            HcsSystemProperties primedProps = await hcsManager.QueryPropertiesAsync(activeVm, cancellationToken: ct);
            activeRuntimeVmId = primedProps.RuntimeId;
            Assert.NotEqual(Guid.Empty, activeRuntimeVmId);

            bool guestReady = await guestClient.WaitForGuestAgentReadyAsync(
                activeRuntimeVmId,
                timeout: TimeSpan.FromSeconds(120),
                cancellationToken: ct);
            Assert.True(guestReady, "GuestAgent did not become ready on Tier 3 PoC VM.");

            await HotUpdateGuestAgentAsync(guestClient, activeRuntimeVmId, aotGuestAgentPath, template, baseImage, ct);

            byte[]? primedSessionKey = await guestClient.TryBootstrapSessionKeyAsync(activeRuntimeVmId, ct);
            Assert.NotNull(primedSessionKey);

            if (gpuArtifact is not null)
            {
                GuestControlResponse prepResp = await guestClient.PrepareGpuDriversAsync(
                    activeRuntimeVmId,
                    gpuArtifact.Hash,
                    ct);
                Assert.True(prepResp.Success, $"PrepareGpuDrivers failed: {prepResp.ErrorMessage}");
            }

            // Configure HostToGuestOnly clipboard BEFORE Tier 3 priming.
            Assert.True(await guestClient.ConfigureClipboardPolicyAsync(
                activeRuntimeVmId,
                restrictGuestToHostClipboard: true,
                ct));

            // 1. Verify Tier 2 RdpListenerReady transitions to true.
            long rdpWaitStart = Stopwatch.GetTimestamp();
            bool rdpListenerReady = false;
            while (Stopwatch.GetElapsedTime(rdpWaitStart) < TimeSpan.FromSeconds(30))
            {
                GuestAgentIdentity id = await guestClient.PingIdentityAsync(activeRuntimeVmId, ct);
                if (id.Ready && id.RdpListenerReady == true)
                {
                    rdpListenerReady = true;
                    break;
                }

                await Task.Delay(250, ct);
            }

            Assert.True(rdpListenerReady, "GuestAgent Ping did not report RdpListenerReady=true within 30s.");
            double rdpReadyMs = Stopwatch.GetElapsedTime(rdpWaitStart).TotalMilliseconds;
            reportLines.Add(string.Create(CultureInfo.InvariantCulture, $"PRIMED_RDP_LISTENER_READY_MS={rdpReadyMs:F0}"));

            // 2. Run real Sandvisor.App.exe --prime-session in RAIL mode (UseRailMode=true, PostLoginSettleMs=5000)
            //    so userinit.exe -> rdpinit.exe -> rdpshell.exe finish RAIL initialization before disconnect.
            long primeStart = Stopwatch.GetTimestamp();
            GuestSessionPrimeResult primeResult = await RunRealPrimeSessionHelperAsync(
                appExePath,
                sandboxId: primedVmId,
                runtimeVmId: activeRuntimeVmId,
                sessionKey: primedSessionKey,
                guestUsername: guestUsername,
                protectedPasswordBase64: protectedPassword,
                userSid: currentUserSid,
                useRailMode: true,
                postLoginSettleMs: 5_000,
                timeoutMs: 30_000,
                ct: ct);
            double primeMs = Stopwatch.GetElapsedTime(primeStart).TotalMilliseconds;
            reportLines.Add(string.Create(
                CultureInfo.InvariantCulture,
                $"TIER3_RAIL_PRIME_SUCCESS={primeResult.Success}|MS={primeMs:F0}|ERR={primeResult.ErrorMessage}"));
            Assert.True(primeResult.Success, $"Tier 3 RAIL prime failed: {primeResult.ErrorMessage}");

            // Allow LSM 1s to finish delivering WTS_SESSION_REMOTE_DISCONNECT (ID=24) to rdpinit.exe
            // before PauseVm freezes the guest, matching WarmStandbyPool's post-prime disconnect settle.
            await Task.Delay(TimeSpan.FromSeconds(1), ct);

            bool interactiveAfterPrime = false;
            DateTime confirmDeadline = DateTime.UtcNow.AddSeconds(8);
            while (DateTime.UtcNow < confirmDeadline)
            {
                GuestAgentIdentity postPrimeId = await guestClient.PingIdentityAsync(activeRuntimeVmId, ct);
                if (postPrimeId.Ready
                    && postPrimeId.HasInteractiveUserSession == true
                    && postPrimeId.InteractiveSessionDisconnected == true)
                {
                    interactiveAfterPrime = true;
                    break;
                }

                await Task.Delay(250, ct);
            }

            Assert.True(interactiveAfterPrime, "GuestAgent did not confirm HasInteractiveUserSession=true and InteractiveSessionDisconnected=true after Tier 3 prime.");

            // 3. PauseVm("Suspend") for 32s (> 20s default rdpinit timeout), then ResumeVm,
            //    hot-plug GPU-PV, and wait 22s before reconnecting to verify RemoteAppLogoffTimeLimit=3600000.
            await hcsManager.PauseVmAsync(activeVm, suspensionLevel: "Suspend", reason: null, ct);
            await Task.Delay(TimeSpan.FromSeconds(32), ct);

            int? pausedMemoryMb = VmMemoryProcess.TryGetWorkingSetMb(activeRuntimeVmId);
            reportLines.Add(string.Create(CultureInfo.InvariantCulture, $"PRIMED_PAUSED_MEMORY_MB={pausedMemoryMb}"));
            Assert.True(pausedMemoryMb > 0, "Host memory of the paused standby VM could not be read from its vmmem process.");

            long resumeStart = Stopwatch.GetTimestamp();
            await hcsManager.ResumeVmAsync(activeVm, ct);
            double resumeMs = Stopwatch.GetElapsedTime(resumeStart).TotalMilliseconds;

            GuestAgentIdentity rightAfterResumeId = await guestClient.PingIdentityAsync(activeRuntimeVmId, ct);
            reportLines.Add($"AFTER_RESUME_INTERACTIVE={rightAfterResumeId.Ready && rightAfterResumeId.HasInteractiveUserSession == true}");

            double gpuHotPlugMs = 0;
            if (testGpuPv)
            {
                long gpuStart = Stopwatch.GetTimestamp();
                HcsGpuConfiguration? runtimeGpu = HcsComputeManager.BuildGpuConfiguration(baseProfile.Gpu, hostGpus);
                Assert.NotNull(runtimeGpu);
                await hcsManager.UpdateGpuRuntimeAsync(activeVm, runtimeGpu, primedVmId, ct);
                GuestAgentIdentity afterGpuAttachId = await guestClient.PingIdentityAsync(activeRuntimeVmId, ct);
                reportLines.Add($"AFTER_GPU_ATTACH_INTERACTIVE={afterGpuAttachId.Ready && afterGpuAttachId.HasInteractiveUserSession == true}");
                GuestControlResponse verifyResp = await guestClient.VerifyGpuReadyAsync(activeRuntimeVmId, ct);
                gpuHotPlugMs = Stopwatch.GetElapsedTime(gpuStart).TotalMilliseconds;
                reportLines.Add(string.Create(
                    CultureInfo.InvariantCulture,
                    $"PRIMED_GPU_HOTPLUG_OK={verifyResp.Success && verifyResp.GpuReady == true}|MS={gpuHotPlugMs:F0}|DETAIL={verifyResp.GpuStatusDetail}"));
                Assert.True(
                    verifyResp.Success && verifyResp.GpuReady == true,
                    $"GPU-PV verify failed after primed resume: {verifyResp.GpuStatusDetail} / {verifyResp.ErrorMessage}");
            }

            reportLines.Add(string.Create(CultureInfo.InvariantCulture, $"PRIMED_RESUME_MS={resumeMs:F0}"));

            // Wait 22s post-resume (exceeding Windows 11's default 20s rdpinit disconnect logoff timer),
            // sampling every 2s so any premature logoff is pinpointed to the exact second.
            bool survivedDelay = true;
            for (int elapsedSec = 0; elapsedSec <= 22; elapsedSec += 2)
            {
                if (elapsedSec > 0)
                {
                    await Task.Delay(TimeSpan.FromSeconds(2), ct);
                }

                GuestAgentIdentity sampleId = await guestClient.PingIdentityAsync(activeRuntimeVmId, ct);
                bool hasSession = sampleId.Ready && sampleId.HasInteractiveUserSession == true;
                reportLines.Add($"POST_RESUME_T+{elapsedSec}S_INTERACTIVE={hasSession}");
                if (!hasSession)
                {
                    survivedDelay = false;
                    break;
                }
            }

            reportLines.Add($"PRIMED_SESSION_SURVIVED_32S_PAUSE_AND_22S_DELAY={survivedDelay}");
            if (!survivedDelay)
            {
                string dropDiag = await RunGuestSessionDropDiagnosticAsync(guestClient, activeRuntimeVmId, tempRoot, ct);
                Assert.Fail(
                    $"Primed RAIL Session 1 did not survive 32s Suspend + 22s post-resume delay.{Environment.NewLine}"
                    + string.Join(Environment.NewLine, reportLines)
                    + $"{Environment.NewLine}--- GUEST DROP DIAGNOSTIC ---{Environment.NewLine}{dropDiag}");
            }

            // 4. Reconnect via pure-Win32 headless --rail-worker (OutOfProcessRailController),
            //    measure exact connect+login and first-window timings, verify Session 1 DXGI hardware
            //    GPU-PV + rdpclip + policy values, and test clipboard policy toggle.
            (double primedConnectAndLaunchMs, double primedFirstWindowMs, string session1Report) =
                await MeasureHeadlessRailLaunchAndInspectSession1Async(
                    appExePath,
                    guestClient,
                    sandboxId: primedVmId,
                    runtimeVmId: activeRuntimeVmId,
                    sessionKey: primedSessionKey,
                    guestUsername: guestUsername,
                    protectedPasswordBase64: protectedPassword,
                    guestAgentExePath: guestAgentExePath,
                    guestRailPipeName: guestRailPipeName,
                    userSid: currentUserSid,
                    tempRoot: tempRoot,
                    clipboardMode: ClipboardMode.HostToGuestOnly,
                    runSession1Diagnostics: true,
                    toggleClipboardToBidirectionalAfter: true,
                    ct: ct);

            reportLines.Add(string.Create(
                CultureInfo.InvariantCulture,
                $"PRIMED_RAIL_CONNECT_AND_LAUNCH_MS={primedConnectAndLaunchMs:F0}|FIRST_WINDOW_MS={primedFirstWindowMs:F0}"));
            reportLines.Add("--- SESSION1_DIAG_START ---");
            reportLines.Add(session1Report.Trim());
            reportLines.Add("--- SESSION1_DIAG_END ---");

            Assert.Contains("POLICY_SELECT_TRANSPORT=1", session1Report, StringComparison.Ordinal);
            Assert.Contains("POLICY_REMOTEAPP_LOGOFF_LIMIT=3600000", session1Report, StringComparison.Ordinal);
            Assert.Contains("POLICY_EMPTY_SESSION_PRE_APP_TIMEOUT=3600", session1Report, StringComparison.Ordinal);
            Assert.Contains("SESSION_ID_GT_ZERO=True", session1Report, StringComparison.Ordinal);
            Assert.Contains("APP_POPUP_26_COUNT=0", session1Report, StringComparison.Ordinal);
            Assert.DoesNotContain("RGNUPDT_RUN_STATE=Ready", session1Report, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("RGNUPDT_CLEANUP_STATE=Ready", session1Report, StringComparison.OrdinalIgnoreCase);
            if (testGpuPv)
            {
                Assert.Contains("DXGI_HARDWARE_ADAPTER_FOUND=True", session1Report, StringComparison.Ordinal);
                Assert.Contains("D3D11_HARDWARE_DEVICE_OK=True", session1Report, StringComparison.Ordinal);
            }

            guestClient.UnregisterVmSessionKey(activeRuntimeVmId);
            await hcsManager.TerminateVmAsync(activeVm, primedVmId, ct);
            activeVm.Dispose();
            activeVm = null;
            activeVmId = null;
            activeRuntimeVmId = Guid.Empty;

            // =========================================================================
            // PART B: Unprimed Standby Baseline (same template, same machine, same pure-Win32
            //         headless --rail-worker) for apples-to-apples timing comparison.
            // =========================================================================
            Guid unprimedVmGuid = Guid.NewGuid();
            string unprimedVmId = $"sv-t3-base-{unprimedVmGuid:N}"[..24];
            string unprimedVhdxPath = Path.Combine(vmDir, "unprimed.vhdx");
            string unprimedVmgsPath = Path.Combine(vmDir, "unprimed.vmgs");
            vhdxManager.CreateDifferencingVhdx(unprimedVhdxPath, templateVhdxPath);
            string? unprimedGpuDiffPath = gpuArtifact is not null
                ? cacheManager.CreateSessionAttachmentVhdx(gpuArtifact.VhdxPath, vmDir, unprimedVmGuid)
                : null;

            using IDisposable unprimedParentAccess = unprimedGpuDiffPath is not null
                ? GrantParentChainVmAccess(vhdxManager, unprimedVmId, unprimedVhdxPath, unprimedGpuDiffPath)
                : GrantParentChainVmAccess(vhdxManager, unprimedVmId, unprimedVhdxPath);

            activeVmId = unprimedVmId;
            activeVm = await hcsManager.CreateAndStartVmAsync(
                computeSystemId: unprimedVmId,
                profile: baseProfile,
                vhdxPath: unprimedVhdxPath,
                vmgsPath: unprimedVmgsPath,
                guestOwnerSid: currentUserSid,
                endpointId: null,
                plan9Shares: null,
                gpuDriverCacheVhdxPath: unprimedGpuDiffPath,
                cancellationToken: ct);

            HcsSystemProperties unprimedProps = await hcsManager.QueryPropertiesAsync(activeVm, cancellationToken: ct);
            activeRuntimeVmId = unprimedProps.RuntimeId;
            Assert.True(await guestClient.WaitForGuestAgentReadyAsync(activeRuntimeVmId, TimeSpan.FromSeconds(120), cancellationToken: ct));
            await HotUpdateGuestAgentAsync(guestClient, activeRuntimeVmId, aotGuestAgentPath, template, baseImage, ct);
            byte[]? unprimedSessionKey = await guestClient.TryBootstrapSessionKeyAsync(activeRuntimeVmId, ct);
            Assert.NotNull(unprimedSessionKey);

            if (gpuArtifact is not null)
            {
                GuestControlResponse prepResp2 = await guestClient.PrepareGpuDriversAsync(activeRuntimeVmId, gpuArtifact.Hash, ct);
                Assert.True(prepResp2.Success, prepResp2.ErrorMessage);
                HcsGpuConfiguration? runtimeGpu = HcsComputeManager.BuildGpuConfiguration(baseProfile.Gpu, hostGpus);
                Assert.NotNull(runtimeGpu);
                await hcsManager.UpdateGpuRuntimeAsync(activeVm, runtimeGpu, unprimedVmId, ct);
                _ = await guestClient.VerifyGpuReadyAsync(activeRuntimeVmId, ct);
            }

            // Wait for RdpListenerReady + 2.5s Tier 2 settle (simulating Tier 1+2 unprimed standby).
            long unprimedRdpStart = Stopwatch.GetTimestamp();
            while (Stopwatch.GetElapsedTime(unprimedRdpStart) < TimeSpan.FromSeconds(30))
            {
                GuestAgentIdentity id = await guestClient.PingIdentityAsync(activeRuntimeVmId, ct);
                if (id.Ready && id.RdpListenerReady == true)
                {
                    break;
                }

                await Task.Delay(250, ct);
            }

            await Task.Delay(TimeSpan.FromMilliseconds(2500), ct);

            (double unprimedConnectAndLaunchMs, double unprimedFirstWindowMs, _) =
                await MeasureHeadlessRailLaunchAndInspectSession1Async(
                    appExePath,
                    guestClient,
                    sandboxId: unprimedVmId,
                    runtimeVmId: activeRuntimeVmId,
                    sessionKey: unprimedSessionKey,
                    guestUsername: guestUsername,
                    protectedPasswordBase64: protectedPassword,
                    guestAgentExePath: guestAgentExePath,
                    guestRailPipeName: guestRailPipeName,
                    userSid: currentUserSid,
                    tempRoot: tempRoot,
                    clipboardMode: ClipboardMode.HostToGuestOnly,
                    runSession1Diagnostics: false,
                    toggleClipboardToBidirectionalAfter: false,
                    ct: ct);

            reportLines.Add(string.Create(
                CultureInfo.InvariantCulture,
                $"UNPRIMED_RAIL_CONNECT_AND_LAUNCH_MS={unprimedConnectAndLaunchMs:F0}|FIRST_WINDOW_MS={unprimedFirstWindowMs:F0}"));
            reportLines.Add(string.Create(
                CultureInfo.InvariantCulture,
                $"SPEEDUP_CONNECT_MS={unprimedConnectAndLaunchMs - primedConnectAndLaunchMs:F0}|SPEEDUP_FIRST_WINDOW_MS={unprimedFirstWindowMs - primedFirstWindowMs:F0}"));

            string fullReport = string.Join(Environment.NewLine, reportLines);
            TestContext.Current.TestOutputHelper?.WriteLine(fullReport);
            string? benchmarkOutPath = Environment.GetEnvironmentVariable(BenchmarkOutputEnvVar);
            if (!string.IsNullOrWhiteSpace(benchmarkOutPath))
            {
                string? outDir = Path.GetDirectoryName(benchmarkOutPath);
                if (!string.IsNullOrWhiteSpace(outDir))
                {
                    Directory.CreateDirectory(outDir);
                }

                await File.WriteAllTextAsync(benchmarkOutPath, fullReport, new UTF8Encoding(false), ct);
            }

            // Tier 3 primed reconnect MUST be meaningfully faster than unprimed cold Session 1 logon.
            Assert.True(
                primedConnectAndLaunchMs < unprimedConnectAndLaunchMs,
                $"Expected Tier 3 primed connect ({primedConnectAndLaunchMs:F0}ms) to beat unprimed ({unprimedConnectAndLaunchMs:F0}ms).");
        }
        finally
        {
            if (activeRuntimeVmId != Guid.Empty)
            {
                guestClient.UnregisterVmSessionKey(activeRuntimeVmId);
            }

            if (activeVm is not null && !string.IsNullOrWhiteSpace(activeVmId))
            {
                try
                {
                    await hcsManager.TerminateVmAsync(activeVm, activeVmId, CancellationToken.None);
                }
                catch (HcsOperationException)
                {
                }

                activeVm.Dispose();
            }

            TryDeleteDirectoryWithReadOnlyReset(tempRoot);
        }
    }

    [Fact]
    public async Task LiveVmApiHookingNonExeAndVpnTamperFreeEndToEndAsync()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        (SoftwareTemplateRecord? template, BaseImageRecord? baseImage, string? templateVhdxPath) =
            TryResolveHostTemplate();
        string? aotGuestAgentPath = TryResolveAotGuestAgentPath();
        string? appExePath = TryResolveTestAppExecutablePath();
        string? hookReleaseDir = TryLocateBuiltHookReleaseDirectory();

        if (string.IsNullOrWhiteSpace(templateVhdxPath)
            || template is null
            || baseImage is null
            || string.IsNullOrWhiteSpace(aotGuestAgentPath)
            || string.IsNullOrWhiteSpace(appExePath)
            || string.IsNullOrWhiteSpace(hookReleaseDir))
        {
            Assert.Skip(
                $"Requires sealed host template, {TestAotGuestAgentEnvVar}, {TestAotAppEnvVar}, and built native Sandvisor.Hook DLLs.");
        }

        string tempRoot = Path.Combine(Path.GetTempPath(), $"sandvisor-hook-e2e-{Guid.NewGuid():N}");
        string dataRoot = Path.Combine(tempRoot, "data");
        string hostBinDir = Path.Combine(tempRoot, "bin");
        string dropSamplesDir = Path.Combine(tempRoot, "samples");
        Directory.CreateDirectory(dataRoot);
        Directory.CreateDirectory(hostBinDir);
        Directory.CreateDirectory(dropSamplesDir);

        // Stage freshly built Native AOT GuestAgent, native C17 hook DLLs, and VPN runtime binaries
        // into an isolated host bin directory without touching C:\Program Files\Sandvisor or host ProgramData.
        File.Copy(aotGuestAgentPath, Path.Combine(hostBinDir, "Sandvisor.GuestAgent.exe"), overwrite: true);
        File.Copy(
            Path.Combine(hookReleaseDir, SandvisorConstants.HookX64DllFileName),
            Path.Combine(hostBinDir, SandvisorConstants.HookX64DllFileName),
            overwrite: true);
        File.Copy(
            Path.Combine(hookReleaseDir, SandvisorConstants.HookX86DllFileName),
            Path.Combine(hostBinDir, SandvisorConstants.HookX86DllFileName),
            overwrite: true);

        string? vpnRuntimeDir = TryResolveHostVpnRuntimeDirectory();
        bool hasVpnRuntime = !string.IsNullOrWhiteSpace(vpnRuntimeDir);
        if (hasVpnRuntime)
        {
            // Installed Program Files copies of hev-socks5-tunnel.exe are CI Authenticode-signed
            // (with a Certum signature table and PE CheckSum), while unsigned local test runs verify
            // the upstream unsigned SHA-256 directly. Restore the unsigned upstream bytes when needed.
            string srcHevPath = Path.Combine(vpnRuntimeDir!, SandvisorConstants.HevSocks5TunnelFileName);
            byte[] hevBytes = await File.ReadAllBytesAsync(srcHevPath, ct);
            if (!string.Equals(
                Convert.ToHexStringLower(SHA256.HashData(hevBytes)),
                SandvisorConstants.HevSocks5TunnelExpectedSha256,
                StringComparison.OrdinalIgnoreCase))
            {
                hevBytes = PeAuthenticodeStripper.StripToBytes(hevBytes);
                int peOffset = BitConverter.ToInt32(hevBytes, 0x3C);
                Array.Clear(hevBytes, peOffset + 24 + 64, 4);
            }

            await File.WriteAllBytesAsync(
                Path.Combine(hostBinDir, SandvisorConstants.HevSocks5TunnelFileName),
                hevBytes,
                ct);
            File.Copy(
                Path.Combine(vpnRuntimeDir!, SandvisorConstants.WintunDllFileName),
                Path.Combine(hostBinDir, SandvisorConstants.WintunDllFileName),
                overwrite: true);
        }

        HostVpnAdapterInfo? liveVpnAdapter = hasVpnRuntime
            ? HostVpnAdapterDiscovery.EnumerateHostVpnAdapters()
                .FirstOrDefault(static a => a.IsUp && a.IsLikelyVpn)
            : null;

        NetworkProfileConfig networkConfig = liveVpnAdapter is not null
            ? new NetworkProfileConfig(
                NetworkIsolationMode.VpnTunnel,
                VpnAdapterId: liveVpnAdapter.Id,
                VpnAdapterName: liveVpnAdapter.Name)
            : new NetworkProfileConfig(NetworkIsolationMode.InternetOnly);

        // Prepare target executable (optional SANDVISOR_TEST_E2E_EXE or built-in Windows calc/notepad fallback),
        // a valid minimal PDF (launches Microsoft Edge), and a plain TXT file (launches Notepad / Store Notepad).
        string? envExePath = Environment.GetEnvironmentVariable(TestE2eExeEnvVar);
        string hostTargetExePath;
        if (!string.IsNullOrWhiteSpace(envExePath) && File.Exists(envExePath))
        {
            hostTargetExePath = envExePath;
        }
        else
        {
            string fallbackExe = Path.Combine(Environment.SystemDirectory, "notepad.exe");
            hostTargetExePath = Path.Combine(dropSamplesDir, "sample-app.exe");
            File.Copy(fallbackExe, hostTargetExePath, overwrite: true);
        }

        string targetExeFileName = Path.GetFileName(hostTargetExePath);
        string hostPdfPath = Path.Combine(dropSamplesDir, "sandvisor-e2e-doc.pdf");
        const string MinimalValidPdf =
            "%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Count 1/Kids[3 0 R]>>endobj\n3 0 obj<</Type/Page/MediaBox[0 0 300 144]/Parent 2 0 R/Resources<<>>>>endobj\nxref\n0 4\n0000000000 65535 f \n0000000009 00000 n \n0000000054 00000 n \n0000000109 00000 n \ntrailer<</Size 4/Root 1 0 R>>\nstartxref\n183\n%%EOF\n";
        await File.WriteAllTextAsync(hostPdfPath, MinimalValidPdf, new UTF8Encoding(false), ct);

        string hostTxtPath = Path.Combine(dropSamplesDir, "sandvisor-e2e-note.txt");
        await File.WriteAllTextAsync(hostTxtPath, "Sandvisor live E2E non-EXE hook check.\r\n", new UTF8Encoding(false), ct);

        var report = new List<string>
        {
            $"NETWORK_MODE={networkConfig.Mode} (VPN={liveVpnAdapter?.Name ?? "none"})",
            $"TARGET_EXE={targetExeFileName}",
        };

        using var configStore = new SandvisorConfigStore(dataRoot);
        configStore.EnsureDirectoryStructure();
        _ = await configStore.UpsertBaseImageAsync(baseImage, ct);
        _ = await configStore.UpsertTemplateAsync(template, ct);

        var hcsManager = new HcsComputeManager();
        using var hcnManager = new HcnNetworkManager(wfpSubLayerKey: Guid.NewGuid());
        var vhdxManager = new VhdxManager();
        await using var standbyPool = new WarmStandbyPool(configStore, hcsManager, hcnManager, vhdxManager);
        var guestClient = new GuestControlClient(NullLogger.Instance, hostBinaryDirectory: hostBinDir);
        var runtime = new SandboxRuntimeCoordinator(
            configStore,
            hcsManager,
            hcnManager,
            vhdxManager,
            standbyPool,
            guestClient,
            NullLogger.Instance);
        using var telemetry = new SandboxTelemetryCoordinator(
            configStore,
            guestClient,
            runtime,
            new VhdxOfflineDiffer(),
            logger: NullLogger.Instance);

        runtime.SetDefaultBehaviorMonitoringEnabled(true);
        runtime.SetDefaultApiHookingEnabled(true);
        runtime.AttachTelemetryPoller(telemetry.PollRunningSessionAsync);
        runtime.AttachTelemetryStreamRunner(telemetry.RunTelemetryStreamSessionAsync);
        runtime.AttachHostTelemetrySinks(telemetry.RecordHostNetworkEvent, telemetry.RecordHostSecuritySignal);
        runtime.AttachTelemetryCleanup(telemetry.DeleteSandboxTelemetry);
        runtime.AttachTelemetrySessionLifecycleHooks(telemetry.MarkSandboxStopped, telemetry.NotifyAgentRestarted);
        runtime.AttachTelemetryCopiedInFilesHook(telemetry.RecordCopiedInFiles);
        _ = hcnManager.TryStartWfpNetEventAudit(runtime.OnHostWfpBlockedPacket);

        string currentSid = ProcessTokenHelper.GetCurrentUserSid();
        var caller = new CallerIdentityInfo(
            ProcessId: Environment.ProcessId,
            Sid: currentSid,
            IsElevatedAdmin: true,
            SessionId: Process.GetCurrentProcess().SessionId);

        string? sandboxId = null;
        using var railController = new OutOfProcessRailController(workerExecutablePath: appExePath);
        try
        {
            // 1. Launch Persistent sandbox (so active.vhdx remains for offline scan after stop) with
            //    API Hooking + Behavior Monitoring + VpnTunnel (or InternetOnly) and primary target EXE.
            IpcResponse launchResp = await runtime.HandleLaunchSandboxAsync(
                requestId: Guid.NewGuid().ToString("N"),
                launchRequest: new LaunchSandboxRequest(
                    TargetPath: hostTargetExePath,
                    Arguments: null,
                    LifecycleMode: LifecycleMode.Persistent,
                    TemplateId: template.Id,
                    CustomNetworkProfile: networkConfig,
                    AdditionalTargetPaths: null,
                    BehaviorMonitoringOverride: true,
                    GpuModeOverride: GpuMode.Disabled,
                    DeliveryMode: FileDeliveryMode.Copy,
                    ApiHookingOverride: true),
                caller: caller,
                cancellationToken: ct);
            Assert.True(launchResp.Success, $"HandleLaunchSandboxAsync failed: {launchResp.ErrorMessage}");
            RunningSandboxInfo sandbox = Assert.IsType<RunningSandboxInfo>(launchResp.LaunchedSandbox);
            sandboxId = sandbox.SandboxId;
            Assert.True(sandbox.IsApiHookingEnabled, "Expected API hooking enabled on live sandbox.");
            Assert.NotNull(sandbox.LaunchCommand);

            string? guestTargetExe = sandbox.LaunchCommand.ExecutablePath ?? sandbox.LaunchCommand.FilePath;
            Assert.False(string.IsNullOrWhiteSpace(guestTargetExe));
            Assert.True(
                runtime.TryGetRunningSession(sandboxId, out ActiveSandboxSession? activeSession)
                && activeSession is not null,
                "Expected active runtime session after launch.");
            Guid runtimeVmId = activeSession.RuntimeVmId;

            string guestDropDir = Path.GetDirectoryName(guestTargetExe) ?? @"C:\Users\admin\Desktop";
            string guestPdfPath = Path.Combine(guestDropDir, Path.GetFileName(hostPdfPath));
            string guestTxtPath = Path.Combine(guestDropDir, Path.GetFileName(hostTxtPath));

            report.Add($"SANDBOX_ID={sandboxId}");
            report.Add($"GUEST_EXE={guestTargetExe}");
            report.Add($"GUEST_PDF={guestPdfPath}");
            report.Add($"GUEST_TXT={guestTxtPath}");

            // Wait until Windows TermService inside the cold-booted VM reports RdpListenerReady=true.
            DateTimeOffset rdpDeadline = DateTimeOffset.UtcNow.AddSeconds(45);
            bool rdpReady = false;
            while (DateTimeOffset.UtcNow < rdpDeadline)
            {
                GuestAgentIdentity id = await guestClient.PingIdentityAsync(runtimeVmId, ct);
                if (id.Ready && id.RdpListenerReady == true)
                {
                    rdpReady = true;
                    break;
                }

                await Task.Delay(300, ct);
            }

            Assert.True(rdpReady, "GuestAgent did not report RdpListenerReady=true within 45s.");

            // 2. Connect real headless RAIL worker via a test-scoped mutually authenticated RDP tunnel
            //    (runtime's own RDP tunnel restricts peers to Sandvisor.App.exe sibling of Sandvisor.Service.exe)
            //    and launch primary target EXE inside interactive Session 1.
            byte[]? vmSessionKey = guestClient.TryGetVmSessionKey(runtimeVmId);
            Assert.NotNull(vmSessionKey);
            await using var testRdpTunnel = LoopbackHvSocketTunnel.CreateForHvSocket(
                runtimeVmId,
                SandvisorConstants.RdpTunnelServiceId,
                allowedProcessIds: null,
                authorizedUserSid: currentSid,
                allowSameUserSid: true,
                peerProcessValidator: null,
                sessionKeyProvider: () => vmSessionKey,
                authChannel: HvSocketAuthChannel.Rdp);
            _ = testRdpTunnel.Start();
            RunningSandboxInfo railSandbox = sandbox with { LocalRdpTunnelPort = testRdpTunnel.LocalPort };

            var redirection = new DeviceRedirectionSettings();
            Exception? lastConnectErr = null;
            for (int connectAttempt = 0; connectAttempt < 3; connectAttempt++)
            {
                try
                {
                    using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    connectCts.CancelAfter(TimeSpan.FromSeconds(60));
                    await railController.ConnectAndLaunchAsync(
                        railSandbox,
                        redirection,
                        guestExecutablePath: guestTargetExe,
                        guestFilePath: null,
                        guestWorkingDirectory: sandbox.LaunchCommand.WorkingDirectory,
                        arguments: sandbox.LaunchCommand.Arguments,
                        gracePeriodSeconds: 15,
                        cancellationToken: connectCts.Token);
                    lastConnectErr = null;
                    break;
                }
                catch (InvalidOperationException ex) when (connectAttempt < 2)
                {
                    lastConnectErr = ex;
                    await railController.DisconnectSandboxAsync(sandboxId);
                    await Task.Delay(TimeSpan.FromSeconds(2), ct);
                }
            }

            if (lastConnectErr is not null)
            {
                throw lastConnectErr;
            }

            // Wait 38 seconds (past the 15s boot grace + >= 2 periodic 10s network mismatch/tamper audits)
            // so any false-positive TelemetryMismatchTampering or AgentUnresponsive alert would trigger!
            await Task.Delay(TimeSpan.FromSeconds(38), ct);

            // 3. Deliver .pdf and .txt into the running sandbox, register them in WatchLaunchPaths
            //    (matching drag-and-drop into a running sandbox), and launch BOTH via RAIL Session 1!
            await guestClient.SendFileAsync(runtimeVmId, hostPdfPath, guestPdfPath, grantUserAccess: true, cancellationToken: ct);
            await guestClient.SendFileAsync(runtimeVmId, hostTxtPath, guestTxtPath, grantUserAccess: true, cancellationToken: ct);
            Assert.True(await guestClient.ConfigureTelemetryAsync(
                runtimeVmId,
                watchLaunchPaths: [guestPdfPath, guestTxtPath],
                cancellationToken: ct));

            await railController.ConnectAndLaunchAsync(
                railSandbox,
                redirection,
                guestExecutablePath: null,
                guestFilePath: guestPdfPath,
                guestWorkingDirectory: Path.GetDirectoryName(guestPdfPath),
                arguments: null,
                gracePeriodSeconds: 15,
                cancellationToken: ct);

            await railController.ConnectAndLaunchAsync(
                railSandbox,
                redirection,
                guestExecutablePath: null,
                guestFilePath: guestTxtPath,
                guestWorkingDirectory: Path.GetDirectoryName(guestTxtPath),
                arguments: null,
                gracePeriodSeconds: 15,
                cancellationToken: ct);

            // Helper to query API events filtered strictly to a single process image name (since
            // TelemetryPageResponse clamps PageSize to 200 while Edge+Notepad produce tens of thousands).
            async Task<(int TotalCount, IReadOnlyList<TelemetryApiEvent> Events)> QueryApisForProcessAsync(string processName)
            {
                IpcResponse resp = await telemetry.HandleQuerySandboxTelemetryPageAsync(
                    Guid.NewGuid().ToString("N"),
                    new TelemetryPageQueryRequest(
                        sandboxId,
                        TelemetryPageTab.Api,
                        Page: 1,
                        PageSize: 200,
                        FilterGroup: new TelemetryFilterGroup(
                            TelemetryFilterLogic.And,
                            [new TelemetryFilterCondition("Process", TelemetryFilterOperator.Equals, processName)])),
                    caller,
                    ct);
                return (resp.TelemetryPage?.TotalCount ?? 0, resp.TelemetryPage?.ApiEvents ?? []);
            }

            // Poll up to 25s until Target EXE + Edge + Notepad telemetry all stream into SQLite.
            DateTimeOffset nonExeDeadline = DateTimeOffset.UtcNow.AddSeconds(25);
            IReadOnlyList<TelemetryProcessRecord> allProcs = [];
            (int TargetTotal, IReadOnlyList<TelemetryApiEvent> TargetEvents) targetApis = (0, []);
            (int EdgeTotal, IReadOnlyList<TelemetryApiEvent> EdgeEvents) edgeApis = (0, []);
            (int NotepadTotal, IReadOnlyList<TelemetryApiEvent> NotepadEvents) notepadApis = (0, []);
            while (DateTimeOffset.UtcNow < nonExeDeadline)
            {
                await Task.Delay(TimeSpan.FromSeconds(2), ct);

                IpcResponse procPageResp = await telemetry.HandleQuerySandboxTelemetryPageAsync(
                    Guid.NewGuid().ToString("N"),
                    new TelemetryPageQueryRequest(sandboxId, TelemetryPageTab.ProcessTree, Page: 1, PageSize: 200),
                    caller,
                    ct);
                allProcs = procPageResp.TelemetryPage?.Processes ?? [];
                targetApis = await QueryApisForProcessAsync(targetExeFileName);
                edgeApis = await QueryApisForProcessAsync("msedge.exe");
                notepadApis = await QueryApisForProcessAsync("Notepad.exe");

                if (targetApis.TargetTotal > 1 && edgeApis.EdgeTotal > 1 && notepadApis.NotepadTotal > 1)
                {
                    break;
                }
            }

            // 4. Inspect full live telemetry summary, signals, network events, processes, and API traces.
            IpcResponse summaryResp = await telemetry.HandleGetSandboxTelemetrySummaryAsync(
                Guid.NewGuid().ToString("N"),
                sandboxId,
                caller,
                ct);
            Assert.True(summaryResp.Success, $"GetSummary failed: {summaryResp.ErrorMessage}");
            TelemetrySummaryResponse summary = Assert.IsType<TelemetrySummaryResponse>(summaryResp.TelemetrySummary);

            IpcResponse netPageResp = await telemetry.HandleQuerySandboxTelemetryPageAsync(
                Guid.NewGuid().ToString("N"),
                new TelemetryPageQueryRequest(sandboxId, TelemetryPageTab.Network, Page: 1, PageSize: 200),
                caller,
                ct);
            IReadOnlyList<TelemetryNetworkEvent> allNet = netPageResp.TelemetryPage?.Network ?? [];
            IReadOnlyList<TelemetrySecuritySignal> liveSignals = summary.SecuritySignals ?? [];

            RunningSandboxInfo? liveStatus = runtime.GetRunningSandboxesSnapshot()
                .FirstOrDefault(s => string.Equals(s.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase));

            report.Add($"AGENT_HEALTH={liveStatus?.AgentHealth} (summary={summary.AgentHealth})");
            report.Add($"FORENSIC_HOLD={liveStatus?.IsForensicHoldActive}");
            report.Add($"COUNTS: Procs={summary.ProcessCount}, Api={summary.ApiCount}, Net={summary.NetworkCount}, Signals={summary.SecuritySignalCount}");
            foreach (TelemetryProcessRecord p in allProcs)
            {
                report.Add($"  PROC pid={p.ProcessId} ppid={p.ParentProcessId} startKey=0x{p.ProcessStartKey:X} alive={p.IsAlive} root={p.IsTrackedRoot} name={p.ImageName}");
            }

            void ReportProcessApiSummary(string label, int total, IReadOnlyList<TelemetryApiEvent> sample)
            {
                string? sampleCaller = sample.Select(e => e.CallerModule)
                    .FirstOrDefault(m => !string.IsNullOrWhiteSpace(m) && !m.StartsWith("RVA+0x", StringComparison.Ordinal));
                report.Add($"  API_BY_PROC {label}: total={total} sampleInit={sample.Count(e => e.ApiName == "HookInitialized")} sampleCaller={sampleCaller ?? "(none)"}");
            }

            ReportProcessApiSummary(targetExeFileName, targetApis.TargetTotal, targetApis.TargetEvents);
            ReportProcessApiSummary("msedge.exe", edgeApis.EdgeTotal, edgeApis.EdgeEvents);
            ReportProcessApiSummary("Notepad.exe", notepadApis.NotepadTotal, notepadApis.NotepadEvents);

            foreach (TelemetrySecuritySignal sig in liveSignals)
            {
                report.Add($"  SIGNAL code={sig.SignalCode} sev={sig.Severity} trust={sig.TrustLevel} proc={sig.ProcessName}({sig.ProcessId}) detail={sig.Detail}");
            }

            foreach (TelemetryNetworkEvent net in allNet.Take(20))
            {
                report.Add($"  NET proto={net.Protocol} ep={net.RemoteEndpoint}:{net.RemotePort} domain={net.DomainName} blocked={net.IsBlocked} pid={net.ProcessId} proc={net.ProcessName} src={net.Source}");
            }

            if (summary.LatestHealthMetrics is { Count: > 0 })
            {
                report.Add($"  LATEST_HEALTH={summary.LatestHealthMetrics[0].Detail}");
            }

            // Assertions on live sandbox state!
            Assert.NotNull(liveStatus);
            Assert.Equal(GuestAgentHealth.Healthy, liveStatus.AgentHealth);
            Assert.False(liveStatus.IsForensicHoldActive, "Healthy sandbox must NOT enter Forensic Hold.");

            // Core protected OS processes like lsass.exe must never be pulled into ProcessTree.
            Assert.DoesNotContain(
                allProcs,
                p => string.Equals(p.ImageName, "lsass.exe", StringComparison.OrdinalIgnoreCase));

            // Target EXE hooked + deduplicated + formatted CallerModule + zero signals on target EXE
            int targetProcRows = allProcs.Count(p =>
                string.Equals(p.ImageName, targetExeFileName, StringComparison.OrdinalIgnoreCase));
            Assert.Equal(1, targetProcRows);
            Assert.True(targetApis.TargetTotal >= 2, $"Expected >= 2 API events for {targetExeFileName}, got {targetApis.TargetTotal}.");
            Assert.Contains(targetApis.TargetEvents, e => e.ApiName == "HookInitialized");
            Assert.Contains(targetApis.TargetEvents, e => e.ApiName != "HookInitialized");
            Assert.Contains(
                targetApis.TargetEvents,
                e => !string.IsNullOrWhiteSpace(e.CallerModule)
                    && !e.CallerModule.StartsWith("RVA+0x", StringComparison.Ordinal)
                    && e.CallerModule.Contains("+0x", StringComparison.Ordinal));
            Assert.DoesNotContain(
                liveSignals,
                s => string.Equals(s.ProcessName, targetExeFileName, StringComparison.OrdinalIgnoreCase));

            // .pdf -> msedge.exe hooked AND zero DirectSyscallDetected/ProcessHollowing/ChromiumAbeAttempt FPs!
            Assert.True(edgeApis.EdgeTotal >= 2, $"Expected >= 2 API events for msedge.exe, got {edgeApis.EdgeTotal}.");
            Assert.Contains(edgeApis.EdgeEvents, e => e.ApiName == "HookInitialized");
            Assert.Contains(edgeApis.EdgeEvents, e => e.ApiName != "HookInitialized");

            // .txt -> Notepad hooked AND zero AgentPipeOrPathProbed/ProcessHollowing/AntiVmFirmware FPs!
            Assert.True(notepadApis.NotepadTotal >= 2, $"Expected >= 2 API events for Notepad.exe, got {notepadApis.NotepadTotal}.");
            Assert.Contains(notepadApis.NotepadEvents, e => e.ApiName == "HookInitialized");
            Assert.Contains(notepadApis.NotepadEvents, e => e.ApiName != "HookInitialized");

            // Zero false-positive Critical/High tamper or hook signals across the entire live sandbox!
            string[] forbiddenLiveSignals =
            [
                "TelemetryMismatchTampering",
                "GuestAgentUnresponsive",
                "HookTamperedOrUnhooked",
                "ApiHookCircuitBreakerTripped",
                "AgentProcessHandleProbed",
                "AgentPipeOrPathProbed",
                "DirectSyscallDetected",
                "PoolPartyInjection",
                "EarlyCascadeInjection",
                "ComWmiLateralOrExec",
                "ProcessHollowing",
                "ChromiumAbeAttempt",
                "AntiVmFirmware",
            ];
            foreach (string forbidden in forbiddenLiveSignals)
            {
                Assert.DoesNotContain(
                    liveSignals,
                    s => string.Equals(s.SignalCode, forbidden, StringComparison.Ordinal));
            }

            // Zero multicast / broadcast / local-discovery blocked network noise!
            Assert.DoesNotContain(
                allNet,
                n => SandboxRuntimeCoordinator.IsOsDiscoveryOrBroadcastNoiseNetworkEvent(n));

            // 5. Disconnect RAIL, stop VM cleanly, and run real Offline VHDX + REGF forensic diff!
            await railController.DisconnectSandboxAsync(sandboxId);
            IpcResponse stopResp = await runtime.HandleStopSandboxAsync(
                Guid.NewGuid().ToString("N"),
                sandboxId,
                caller,
                ct);
            Assert.True(stopResp.Success, $"HandleStopSandboxAsync failed: {stopResp.ErrorMessage}");

            SandboxProfile? stoppedProfile = await configStore.GetSandboxAsync(sandboxId, ct);
            Assert.NotNull(stoppedProfile);
            Assert.True(File.Exists(stoppedProfile.ActiveVhdxPath), $"Missing stopped active VHDX: {stoppedProfile.ActiveVhdxPath}");

            string guestAgentExePath = GuestEnvironmentLayout.ResolveGuestAgentExecutablePath(template, baseImage);
            string guestAgentServiceName = GuestEnvironmentLayout.ResolveGuestAgentServiceName(template, baseImage);
            string? expectedAgentSha256 = await guestClient.TryGetExpectedHostAgentSha256Async(ct);
            IReadOnlyList<string> exclusionPrefixes =
                GuestEnvironmentLayoutGenerator.GetGuestInfrastructureExclusionPrefixes(
                    template,
                    baseImage,
                    stoppedProfile.HookStagingDirectory);

            var offlineDiffer = new VhdxOfflineDiffer();
            OfflineDiffResult offlineDiff = await offlineDiffer.ScanVhdxDiffAsync(
                activeVhdxPath: stoppedProfile.ActiveVhdxPath,
                templateVhdxPath: template.VhdxPath,
                createdAfterUtc: sandbox.StartedAtUtc,
                additionalExcludedPrefixes: exclusionPrefixes,
                copiedInBaselineFiles: null,
                guestAgentExecutablePath: guestAgentExePath,
                expectedGuestAgentSha256: expectedAgentSha256,
                guestAgentServiceName: guestAgentServiceName,
                includeRegistryDiff: true,
                cancellationToken: ct);

            List<TelemetryFileEvent> highSignalOfflineFiles = offlineDiff.Files
                .Where(f => SandboxRuntimeCoordinator.IsHighSignalOfflineArtifactPath(f.Path))
                .ToList();
            IReadOnlyList<OfflineRegistryDiffEntry> offlineReg = offlineDiff.RegistryChanges ?? [];

            report.Add($"OFFLINE_DIFF: Files={offlineDiff.Files.Count}, HighSignalFiles={highSignalOfflineFiles.Count}, RegChanges={offlineReg.Count}, AgentBinTampered={offlineDiff.GuestAgentBinaryTampered}, AgentSvcTampered={offlineDiff.GuestAgentServiceTampered}");
            foreach (OfflineRegistryDiffEntry regEntry in offlineReg.Take(20))
            {
                report.Add($"  OFFLINE_REG [{regEntry.Action}] {regEntry.KeyPath}\\{regEntry.ValueName} persist={regEntry.IsPersistence} agentTamper={regEntry.IsAgentServiceTamper}");
            }

            Assert.False(offlineDiff.GuestAgentBinaryTampered, $"Unexpected offline GuestAgent binary tamper: {offlineDiff.GuestAgentBinaryTamperDetail}");
            Assert.False(offlineDiff.GuestAgentServiceTampered, $"Unexpected offline GuestAgent service tamper: {offlineDiff.GuestAgentServiceTamperDetail}");
            Assert.DoesNotContain(
                offlineReg,
                e => e.IsPersistence && e.KeyPath.Contains(@"\Services\", StringComparison.OrdinalIgnoreCase) && e.KeyPath.Contains('_', StringComparison.Ordinal));
            Assert.DoesNotContain(
                highSignalOfflineFiles,
                f => f.Path.EndsWith(@"Windows\Tasks\SA.DAT", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            string reportText = string.Join(Environment.NewLine, report);
            TestContext.Current.TestOutputHelper?.WriteLine(reportText);
            string? reportPath = Environment.GetEnvironmentVariable(TestE2eReportEnvVar);
            if (!string.IsNullOrWhiteSpace(reportPath))
            {
                try
                {
                    string? reportDir = Path.GetDirectoryName(reportPath);
                    if (!string.IsNullOrWhiteSpace(reportDir))
                    {
                        Directory.CreateDirectory(reportDir);
                    }

                    await File.WriteAllTextAsync(reportPath, reportText, new UTF8Encoding(false), CancellationToken.None);
                }
                catch
                {
                    // Best-effort diagnostic dump; never abort VM teardown.
                }
            }

            if (!string.IsNullOrWhiteSpace(sandboxId))
            {
                try
                {
                    await railController.DisconnectSandboxAsync(sandboxId);
                }
                catch
                {
                }

                try
                {
                    _ = await runtime.HandleStopSandboxAsync(
                        Guid.NewGuid().ToString("N"),
                        sandboxId,
                        caller,
                        CancellationToken.None);
                }
                catch
                {
                }

                telemetry.DeleteSandboxTelemetry(sandboxId);
            }

            await runtime.StopAllSessionsBestEffortAsync();
            TryDeleteDirectoryWithReadOnlyReset(tempRoot);
        }
    }

    private static string? TryLocateBuiltHookReleaseDirectory()
    {
        string? dir = AppContext.BaseDirectory;
        for (int depth = 0; depth < 8 && !string.IsNullOrWhiteSpace(dir); depth++)
        {
            string candidate = Path.Combine(dir, "src", "Sandvisor.Hook", "out", "Release");
            if (File.Exists(Path.Combine(candidate, SandvisorConstants.HookX64DllFileName))
                && File.Exists(Path.Combine(candidate, SandvisorConstants.HookX86DllFileName)))
            {
                return candidate;
            }

            dir = Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(dir));
        }

        return null;
    }

    private static string? TryResolveTestAppExecutablePath()
    {
        string? envPath = Environment.GetEnvironmentVariable(TestAotAppEnvVar);
        if (!string.IsNullOrWhiteSpace(envPath) && File.Exists(envPath))
        {
            return envPath;
        }

        string sibling = Path.Combine(AppContext.BaseDirectory, "Sandvisor.App.exe");
        return File.Exists(sibling) ? sibling : null;
    }

    private static async Task<GuestSessionPrimeResult> RunRealPrimeSessionHelperAsync(
        string appExePath,
        string sandboxId,
        Guid runtimeVmId,
        byte[] sessionKey,
        string guestUsername,
        string protectedPasswordBase64,
        string userSid,
        bool useRailMode,
        int postLoginSettleMs,
        int timeoutMs,
        CancellationToken ct)
    {
        var sid = new SecurityIdentifier(userSid);
        string pipeName = $"Sandvisor.PrimeSession.v1.{Guid.NewGuid():N}";
        using NamedPipeServerStream pipe = PipeSecurityHelper.CreateAuthenticatedServerPipe(
            pipeName,
            allowedUserSid: sid,
            maxNumberOfServerInstances: 1,
            firstPipeInstance: true);

        await using var tunnel = LoopbackHvSocketTunnel.CreateForHvSocket(
            runtimeVmId,
            SandvisorConstants.RdpTunnelServiceId,
            allowedProcessIds: null,
            authorizedUserSid: userSid,
            allowSameUserSid: false,
            peerProcessValidator: null,
            sessionKeyProvider: () => sessionKey,
            authChannel: HvSocketAuthChannel.Rdp);
        _ = tunnel.Start();

        using var p1Job = new ProcessTreeJobTracker(killOnClose: true);
        string p1Args = string.Create(
            CultureInfo.InvariantCulture,
            $"--prime-session --pipe {pipeName} --parent-pid {Environment.ProcessId}");
        int p1Pid = p1Job.LaunchAndTrackProcess(
            appExePath,
            p1Args,
            workingDirectory: Path.GetDirectoryName(appExePath) ?? AppContext.BaseDirectory,
            createNoWindow: true);
        using Process proc = Process.GetProcessById(p1Pid);
        int workerPid = 0;
        try
        {
            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            connectCts.CancelAfter(TimeSpan.FromSeconds(10));
            await pipe.WaitForConnectionAsync(connectCts.Token);

            CallerIdentityInfo caller = PipeSecurityHelper.VerifyClientCaller(pipe, sid);
            Assert.Equal(proc.Id, caller.ProcessId);

            GuestSessionPrimeBootstrap? bootstrap = await IpcFraming.ReceiveAsync(
                pipe,
                SandvisorIpcJsonContext.Default.GuestSessionPrimeBootstrap,
                connectCts.Token);
            Assert.NotNull(bootstrap);
            Assert.True(string.IsNullOrWhiteSpace(bootstrap.ErrorMessage), bootstrap.ErrorMessage);

            using (var parentHandle = new SafeKernelHandle(proc.Handle, ownsHandle: false))
            {
                bool verifiedWorker = GuestSessionPrimer.TryVerifyPrimeWorkerProcess(
                    workerPid: bootstrap.WorkerProcessId,
                    expectedWorkerCreationTicks: bootstrap.WorkerCreationTimeUtcTicks,
                    expectedParentPid: proc.Id,
                    parentProcessHandle: parentHandle,
                    expectedUserSid: userSid,
                    expectedAppPath: appExePath,
                    requiredJobHandle: p1Job.JobHandle,
                    out SafeKernelHandle? verifiedWorkerHandle,
                    out string? verifyFailure);
                Assert.True(verifiedWorker, verifyFailure);
                Assert.NotNull(verifiedWorkerHandle);

                using (verifiedWorkerHandle)
                {
                    workerPid = bootstrap.WorkerProcessId;
                    Assert.True(tunnel.AllowProcessId(workerPid, allowedUserSid: userSid));
                }
            }

            var request = new GuestSessionPrimeRequest(
                SandboxId: sandboxId,
                LocalRdpTunnelPort: tunnel.LocalPort,
                GuestUsername: guestUsername,
                ProtectedPasswordBase64: protectedPasswordBase64,
                TimeoutMs: timeoutMs,
                UseRailMode: useRailMode,
                PostLoginSettleMs: postLoginSettleMs,
                RailReadyDisconnectDelayMs: useRailMode ? 350 : null);

            using var ioCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            ioCts.CancelAfter(TimeSpan.FromMilliseconds(timeoutMs + postLoginSettleMs + 25_000));
            await IpcFraming.SendAsync(pipe, request, SandvisorIpcJsonContext.Default.GuestSessionPrimeRequest, ioCts.Token);

            GuestSessionPrimeResult? result = await IpcFraming.ReceiveAsync(
                pipe,
                SandvisorIpcJsonContext.Default.GuestSessionPrimeResult,
                ioCts.Token);

            await proc.WaitForExitAsync(ioCts.Token);
            return result ?? new GuestSessionPrimeResult(false, ErrorMessage: "Prime helper returned null result.");
        }
        finally
        {
            if (workerPid > 0)
            {
                _ = tunnel.RevokeProcessId(workerPid);
            }

            if (!proc.HasExited)
            {
                try
                {
                    proc.Kill(entireProcessTree: true);
                }
                catch (InvalidOperationException)
                {
                }
            }
        }
    }

    private static async Task<(double ConnectAndLaunchMs, double FirstWindowMs, string Session1Report)>
        MeasureHeadlessRailLaunchAndInspectSession1Async(
            string appExePath,
            GuestControlClient guestClient,
            string sandboxId,
            Guid runtimeVmId,
            byte[] sessionKey,
            string guestUsername,
            string protectedPasswordBase64,
            string guestAgentExePath,
            string guestRailPipeName,
            string userSid,
            string tempRoot,
            ClipboardMode clipboardMode,
            bool runSession1Diagnostics,
            bool toggleClipboardToBidirectionalAfter,
            CancellationToken ct)
    {
        await using var rdpTunnel = LoopbackHvSocketTunnel.CreateForHvSocket(
            runtimeVmId,
            SandvisorConstants.RdpTunnelServiceId,
            allowedProcessIds: null,
            authorizedUserSid: userSid,
            allowSameUserSid: true,
            peerProcessValidator: null,
            sessionKeyProvider: () => sessionKey,
            authChannel: HvSocketAuthChannel.Rdp);
        _ = rdpTunnel.Start();

        using var controller = new OutOfProcessRailController(workerExecutablePath: appExePath);
        var firstWindowTcs = new TaskCompletionSource<long>(TaskCreationOptions.RunContinuationsAsynchronously);
        controller.WindowCountChanged += (id, count) =>
        {
            if (string.Equals(id, sandboxId, StringComparison.OrdinalIgnoreCase) && count > 0)
            {
                firstWindowTcs.TrySetResult(Stopwatch.GetTimestamp());
            }
        };

        var redirection = new DeviceRedirectionSettings(Clipboard: clipboardMode);
        var sandboxInfo = new RunningSandboxInfo(
            SandboxId: sandboxId,
            ComputeSystemId: sandboxId,
            Name: sandboxId,
            LifecycleMode: LifecycleMode.Ephemeral,
            State: SandboxInstanceState.Running,
            ActiveWindowCount: 0,
            ActiveProcessCount: 0,
            LocalRdpTunnelPort: rdpTunnel.LocalPort,
            BorderAccentHex: "#0071E3",
            GuestUsername: guestUsername,
            ProtectedPasswordBase64: protectedPasswordBase64,
            StartedAtUtc: DateTimeOffset.UtcNow,
            UseFullDesktopRdp: false,
            NetworkMode: NetworkIsolationMode.AirGapped,
            TemplateId: "tpl-t3-poc",
            CanSaveState: false,
            GuestAgentExecutablePath: guestAgentExePath,
            GuestRailTrackerPipeName: guestRailPipeName,
            EffectiveRedirection: redirection);

        long launchStart = Stopwatch.GetTimestamp();
        try
        {
            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            connectCts.CancelAfter(TimeSpan.FromSeconds(45));
            await controller.ConnectAndLaunchAsync(
                sandboxInfo,
                redirection,
                guestExecutablePath: @"C:\Windows\System32\notepad.exe",
                guestFilePath: null,
                guestWorkingDirectory: @"C:\Windows\System32",
                arguments: null,
                gracePeriodSeconds: 5,
                cancellationToken: connectCts.Token);
            double connectAndLaunchMs = Stopwatch.GetElapsedTime(launchStart).TotalMilliseconds;

            long firstWindowTs = await firstWindowTcs.Task.WaitAsync(TimeSpan.FromSeconds(25), ct);
            double firstWindowMs = Stopwatch.GetElapsedTime(launchStart, firstWindowTs).TotalMilliseconds;

            // Verify zero Avalonia/Skia native DLLs were loaded by the pure-Win32 headless --rail-worker.
            Dictionary<string, int> workerPids = controller.GetWorkerProcessIdsBySandboxSnapshot();
            Assert.True(workerPids.TryGetValue(sandboxId, out int workerPid) && workerPid > 0);
            using (Process workerProc = Process.GetProcessById(workerPid))
            {
                var loadedDlls = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (ProcessModule module in workerProc.Modules)
                {
                    if (!string.IsNullOrWhiteSpace(module.ModuleName))
                    {
                        loadedDlls.Add(module.ModuleName);
                    }
                }

                Assert.DoesNotContain("libSkiaSharp.dll", loadedDlls);
                Assert.DoesNotContain("av_libglesv2.dll", loadedDlls);
                Assert.DoesNotContain("libHarfBuzzSharp.dll", loadedDlls);
            }

            string session1Report = string.Empty;
            if (runSession1Diagnostics)
            {
                session1Report = await RunInteractiveSession1ProbeAsync(
                    controller,
                    guestClient,
                    sandboxInfo,
                    redirection,
                    runtimeVmId,
                    tempRoot,
                    toggleClipboardToBidirectionalAfter,
                    ct);
            }

            return (connectAndLaunchMs, firstWindowMs, session1Report);
        }
        finally
        {
            await controller.DisconnectSandboxAsync(sandboxId);
        }
    }

    private static async Task<string> RunInteractiveSession1ProbeAsync(
        OutOfProcessRailController controller,
        GuestControlClient guestClient,
        RunningSandboxInfo sandboxInfo,
        DeviceRedirectionSettings redirection,
        Guid runtimeVmId,
        string tempRoot,
        bool toggleClipboardToBidirectionalAfter,
        CancellationToken ct)
    {
        const string GuestScriptPath = @"C:\Windows\Temp\sv-t3-sess1.ps1";
        const string GuestReportPath = @"C:\Windows\Temp\sv-t3-sess1.txt";
        const string GuestDonePath = @"C:\Windows\Temp\sv-t3-sess1.done";

        string scriptContent = $$"""
            $ErrorActionPreference = 'Continue'
            $lines = [System.Collections.Generic.List[string]]::new()
            $curProc = Get-Process -Id $PID
            $lines.Add("SESSION_ID=$($curProc.SessionId)")
            $lines.Add("SESSION_ID_GT_ZERO=$($curProc.SessionId -gt 0)")

            $tsPolicy = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -ErrorAction SilentlyContinue
            $tsCtrl = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue
            $lines.Add("POLICY_SELECT_TRANSPORT=$($tsPolicy.SelectTransport)")
            $lines.Add("POLICY_REMOTEAPP_LOGOFF_LIMIT=$($tsPolicy.RemoteAppLogoffTimeLimit)")
            $lines.Add("POLICY_EMPTY_SESSION_PRE_APP_TIMEOUT=$($tsCtrl.RemoteAppEmptySessionDisconnectTimeoutBeforeFirstAppLaunch)")
            $lines.Add("POLICY_SCCLIP_LEVEL=$($tsPolicy.SCClipLevel)")

            $rdpclip = @(Get-Process -Name 'rdpclip' -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $curProc.SessionId })
            $lines.Add("RDPCLIP_COUNT=$($rdpclip.Count)")
            $rdpinit = @(Get-Process -Name 'rdpinit' -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $curProc.SessionId })
            $lines.Add("RDPINIT_COUNT=$($rdpinit.Count)")
            foreach ($pName in @('rdpinit','rdpshell','ctfmon')) {
                $pList = @(Get-Process -Name $pName -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $curProc.SessionId })
                foreach ($p in $pList) {
                    $lines.Add("PROC_$($pName.ToUpperInvariant())=pid=$($p.Id)|start=$($p.StartTime.ToUniversalTime().ToString('HH:mm:ss.fff'))")
                }
            }
            $popups = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Application Popup'; Id = 26 } -ErrorAction SilentlyContinue)
            $lines.Add("APP_POPUP_26_COUNT=$($popups.Count)")
            foreach ($pop in $popups) {
                $lines.Add("APP_POPUP_26=$($pop.TimeCreated.ToUniversalTime().ToString('HH:mm:ss.fff'))|$($pop.Message -replace '\r?\n',' ')")
            }
            $lsmEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Id = @(21,23,24,25,40) } -ErrorAction SilentlyContinue | Sort-Object TimeCreated)
            foreach ($ev in $lsmEvents) {
                $lines.Add("LSM_ID$($ev.Id)=$($ev.TimeCreated.ToUniversalTime().ToString('HH:mm:ss.fff'))")
            }
            foreach ($tn in @('rgnupdt-run','rgnupdt-cleanup')) {
                $task = Get-ScheduledTask -TaskPath '\Microsoft\Windows\Registry\' -TaskName $tn -ErrorAction SilentlyContinue
                $state = if ($null -eq $task) { 'Missing' } else { $task.State.ToString() }
                $lines.Add("$($tn.ToUpperInvariant().Replace('-','_'))_STATE=$state")
            }

            $cs = @'
            {{DxgiD3d11ProbeCSharpSource}}
            '@
            try {
                Add-Type -TypeDefinition $cs -ErrorAction Stop
                foreach ($l in [DxgiProbe]::Run()) { $lines.Add($l) }
            } catch {
                $lines.Add("DXGI_PROBE_ERROR=$($_.Exception.Message)")
            }
            Set-Content -LiteralPath 'C:\Windows\Temp\sv-t3-sess1.txt' -Value $lines -Encoding UTF8
            Set-Content -LiteralPath 'C:\Windows\Temp\sv-t3-sess1.done' -Value 'ok' -Encoding UTF8
            """;

        string hostScriptPath = Path.Combine(tempRoot, "sv-t3-sess1.ps1");
        string hostReportPath = Path.Combine(tempRoot, "sv-t3-sess1.txt");
        await File.WriteAllTextAsync(hostScriptPath, scriptContent, new UTF8Encoding(false), ct);
        await guestClient.SendFileAsync(runtimeVmId, hostScriptPath, GuestScriptPath, grantUserAccess: true, cancellationToken: ct);

        // Launch probe inside the live interactive RAIL Session 1 via ServerStartProgram!
        await controller.ConnectAndLaunchAsync(
            sandboxInfo,
            redirection,
            guestExecutablePath: @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            guestFilePath: null,
            guestWorkingDirectory: @"C:\Windows\Temp",
            arguments: $"-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File \"{GuestScriptPath}\"",
            gracePeriodSeconds: 5,
            cancellationToken: ct);

        DateTime deadline = DateTime.UtcNow.AddSeconds(45);
        bool done = false;
        while (DateTime.UtcNow < deadline)
        {
            (bool exists, _) = await guestClient.CheckFileSha256Async(runtimeVmId, GuestDonePath, ct);
            if (exists)
            {
                done = true;
                break;
            }

            await Task.Delay(350, ct);
        }

        Assert.True(done, "Interactive Session 1 diagnostic script did not complete within 45s.");
        await guestClient.ReadFileAsync(runtimeVmId, GuestReportPath, hostReportPath, deleteAfterRead: true, cancellationToken: ct);
        string report = await File.ReadAllTextAsync(hostReportPath, ct);

        if (toggleClipboardToBidirectionalAfter)
        {
            // Verify live SCClipLevel toggle + rdpclip.exe recycle inside active Session 1 succeeds cleanly.
            bool toggled = await guestClient.ConfigureClipboardPolicyAsync(
                runtimeVmId,
                restrictGuestToHostClipboard: false,
                ct);
            Assert.True(toggled, "ConfigureClipboardPolicyAsync(false) failed on live primed Session 1.");
            await Task.Delay(500, ct);
            GuestAgentIdentity afterToggle = await guestClient.PingIdentityAsync(runtimeVmId, ct);
            Assert.True(afterToggle.Ready && afterToggle.HasInteractiveUserSession == true);
        }

        return report;
    }

    private static async Task<string> RunGuestSessionDropDiagnosticAsync(
        GuestControlClient guestClient,
        Guid vmGuid,
        string tempRoot,
        CancellationToken ct)
    {
        const string GuestScriptPath = @"C:\Windows\Temp\sv-t3-drop.ps1";
        const string GuestReportPath = @"C:\Windows\Temp\sv-t3-drop.txt";
        const string GuestDonePath = @"C:\Windows\Temp\sv-t3-drop.done";

        const string ScriptContent = """
            $ErrorActionPreference = 'Continue'
            $lines = [System.Collections.Generic.List[string]]::new()
            $tsPol = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -ErrorAction SilentlyContinue
            $tsCtrl = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue
            $lines.Add("REG_SELECT_TRANSPORT=$($tsPol.SelectTransport)")
            $lines.Add("REG_REMOTEAPP_LOGOFF_LIMIT=$($tsPol.RemoteAppLogoffTimeLimit)")
            $lines.Add("REG_EMPTY_PRE_APP=$($tsCtrl.RemoteAppEmptySessionDisconnectTimeoutBeforeFirstAppLaunch)")
            $lines.Add("REG_EMPTY_POST_APP=$($tsCtrl.RemoteAppEmptySessionDisconnectTimeout)")
            $lines.Add("REG_MAX_DISCONN=$($tsPol.MaxDisconnectionTime)")
            $lines.Add("=== QWINSTA ===")
            foreach ($l in @(qwinsta.exe 2>&1)) { $lines.Add("$l") }
            $lines.Add("=== KEY PROCS ===")
            foreach ($p in @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -in @('rdpinit','rdpshell','dwm','rdpclip','explorer','winlogon','LogonUI','TermService') })) {
                $lines.Add("$($p.ProcessName) PID=$($p.Id) SID=$($p.SessionId)")
            }
            $lines.Add("=== LSM EVENTS ===")
            foreach ($e in @(Get-WinEvent -LogName 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' -MaxEvents 15 -ErrorAction SilentlyContinue)) {
                $msg = ($e.Message -replace '[\r\n]+', ' ')
                $lines.Add("$($e.TimeCreated.ToString('HH:mm:ss.fff')) ID=$($e.Id) $msg")
            }
            $lines.Add("=== RCM EVENTS ===")
            foreach ($e in @(Get-WinEvent -LogName 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational' -MaxEvents 10 -ErrorAction SilentlyContinue)) {
                $msg = ($e.Message -replace '[\r\n]+', ' ')
                $lines.Add("$($e.TimeCreated.ToString('HH:mm:ss.fff')) ID=$($e.Id) $msg")
            }
            $lines.Add("=== APP ERRORS ===")
            foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Level = 1,2 } -MaxEvents 10 -ErrorAction SilentlyContinue)) {
                $msg = ($e.Message -replace '[\r\n]+', ' ')
                if ($msg.Length -gt 240) { $msg = $msg.Substring(0, 240) }
                $lines.Add("$($e.TimeCreated.ToString('HH:mm:ss.fff')) ID=$($e.Id) $($e.ProviderName): $msg")
            }
            Set-Content -LiteralPath 'C:\Windows\Temp\sv-t3-drop.txt' -Value $lines -Encoding UTF8
            Set-Content -LiteralPath 'C:\Windows\Temp\sv-t3-drop.done' -Value 'ok' -Encoding UTF8
            """;

        string hostScriptPath = Path.Combine(tempRoot, "sv-t3-drop.ps1");
        string hostReportPath = Path.Combine(tempRoot, "sv-t3-drop.txt");
        await File.WriteAllTextAsync(hostScriptPath, ScriptContent, new UTF8Encoding(false), ct);
        await guestClient.SendFileAsync(vmGuid, hostScriptPath, GuestScriptPath, grantUserAccess: false, cancellationToken: ct);

        GuestControlResponse launchResp = await guestClient.SendRequestAsync(
            vmGuid,
            new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.LaunchProcess,
                ExecutablePath: @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                Arguments: $"-NoProfile -ExecutionPolicy Bypass -File \"{GuestScriptPath}\""),
            TimeSpan.FromSeconds(30),
            ct);
        if (!launchResp.Success)
        {
            return $"Failed to launch drop diagnostic: {launchResp.ErrorMessage}";
        }

        DateTime deadline = DateTime.UtcNow.AddSeconds(30);
        while (DateTime.UtcNow < deadline)
        {
            (bool exists, _) = await guestClient.CheckFileSha256Async(vmGuid, GuestDonePath, ct);
            if (exists)
            {
                break;
            }

            await Task.Delay(300, ct);
        }

        await guestClient.ReadFileAsync(vmGuid, GuestReportPath, hostReportPath, deleteAfterRead: true, cancellationToken: ct);
        return await File.ReadAllTextAsync(hostReportPath, ct);
    }

    public async ValueTask DisposeAsync()
    {
        for (int i = _createdEndpointIds.Count - 1; i >= 0; i--)
        {
            try
            {
                await _hcnNetworkManager.DeleteEndpointAsync(_createdEndpointIds[i]).ConfigureAwait(false);
            }
            catch (HcnOperationException)
            {
                // Best-effort cleanup of leaked HCN test endpoints.
            }
        }

        for (int i = _createdNetworkIds.Count - 1; i >= 0; i--)
        {
            try
            {
                ComputeNetwork.DeleteNetwork(_createdNetworkIds[i]);
            }
            catch (HcnOperationException)
            {
                // Best-effort cleanup if network was already deleted by DeleteEndpointAsync.
            }
        }

        _hcnNetworkManager.Dispose();
    }

    private static (string SubnetPrefix, string GatewayAddress) ResolveLiveNetworkSubnetAndGateway(Guid networkId)
    {
        using SafeHcnNetworkHandle networkHandle = ComputeNetwork.OpenNetwork(networkId);
        string netPropsJson = ComputeNetwork.QueryNetworkProperties(networkHandle, s_hcnDefaultQueryJson);
        HcnNetworkProperties? netProps = JsonSerializer.Deserialize(
            netPropsJson,
            HcnJsonContext.Default.HcnNetworkProperties);

        if (netProps?.Ipams is not null)
        {
            foreach (HcnIpam ipam in netProps.Ipams)
            {
                foreach (HcnSubnet subnet in ipam.Subnets)
                {
                    if (string.IsNullOrWhiteSpace(subnet.IpAddressPrefix)
                        || subnet.IpAddressPrefix.Contains(':', StringComparison.Ordinal))
                    {
                        continue;
                    }

                    string? gateway = subnet.Routes?
                        .Select(route => route.NextHop)
                        .FirstOrDefault(nextHop => !string.IsNullOrWhiteSpace(nextHop)
                            && !nextHop.Contains(':', StringComparison.Ordinal));
                    if (!string.IsNullOrWhiteSpace(gateway))
                    {
                        return (subnet.IpAddressPrefix, gateway);
                    }
                }
            }
        }

        return (string.Empty, string.Empty);
    }

    private static SandboxProfile CreateSampleProfile(
        GpuMode gpuMode,
        NetworkIsolationMode networkMode,
        IReadOnlyList<SharedFolderRule> sharedFolders)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        return new SandboxProfile(
            Id: "sb-test-01",
            Name: "Test Sandbox",
            TemplateId: "tpl-clean",
            LifecycleMode: LifecycleMode.Ephemeral,
            ActiveVhdxPath: @"C:\ProgramData\Sandvisor\Instances\test.vhdx",
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(),
            Gpu: new GpuSettings(gpuMode),
            Network: new NetworkProfileConfig(networkMode),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: sharedFolders,
            Snapshots: [],
            BorderAccentHex: "#0071E3",
            PinnedOnHome: false,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);
    }

    [Fact]
    public async Task GuestInitiatedOsRebootCompletesColdRebootWithFreshSessionKeyAndExecContinuity()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        (SoftwareTemplateRecord? hostTemplate, BaseImageRecord? hostBase, string? templateVhdx) = TryResolveHostTemplate();
        if (string.IsNullOrWhiteSpace(templateVhdx) || hostTemplate is null || hostBase is null)
        {
            return;
        }

        string? hostGuestAgent = Environment.GetEnvironmentVariable(TestAotGuestAgentEnvVar);
        string? hostBinDir = !string.IsNullOrWhiteSpace(hostGuestAgent) && File.Exists(hostGuestAgent)
            ? Path.GetDirectoryName(hostGuestAgent)
            : null;

        string tempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorLiveRebootE2E_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        string dataRoot = Path.Combine(tempRoot, "data-root");

        try
        {
            using var configStore = new SandvisorConfigStore(dataRoot);
            configStore.EnsureDirectoryStructure();
            _ = await configStore.UpsertBaseImageAsync(hostBase, ct);
            _ = await configStore.UpsertTemplateAsync(hostTemplate, ct);

            var hcsManager = new HcsComputeManager();
            using var hcnManager = new HcnNetworkManager(wfpSubLayerKey: Guid.NewGuid());
            var vhdxManager = new VhdxManager();
            await using var standbyPool = new WarmStandbyPool(configStore, hcsManager, hcnManager, vhdxManager);
            var guestClient = new GuestControlClient(NullLogger.Instance, hostBinaryDirectory: hostBinDir);
            var runtime = new SandboxRuntimeCoordinator(
                configStore,
                hcsManager,
                hcnManager,
                vhdxManager,
                standbyPool,
                guestClient,
                NullLogger.Instance);

            string currentSid = ProcessTokenHelper.GetCurrentUserSid();
            var caller = new CallerIdentityInfo(
                ProcessId: Environment.ProcessId,
                Sid: currentSid,
                IsElevatedAdmin: true,
                SessionId: Process.GetCurrentProcess().SessionId);

            string? sandboxId = null;
            try
            {
                IpcResponse launchResp = await runtime.HandleLaunchSandboxAsync(
                    requestId: Guid.NewGuid().ToString("N"),
                    launchRequest: new LaunchSandboxRequest(
                        TargetPath: null,
                        Arguments: null,
                        LifecycleMode: LifecycleMode.Persistent,
                        TemplateId: hostTemplate.Id,
                        NetworkOverride: NetworkIsolationMode.AirGapped,
                        BehaviorMonitoringOverride: false,
                        GpuModeOverride: GpuMode.Disabled),
                    caller: caller,
                    cancellationToken: ct);
                Assert.True(launchResp.Success, launchResp.ErrorMessage);
                RunningSandboxInfo initial = Assert.IsType<RunningSandboxInfo>(launchResp.LaunchedSandbox);
                sandboxId = initial.SandboxId;
                string initialVmId = initial.ComputeSystemId;

                Assert.True(runtime.TryGetRunningSession(sandboxId, out ActiveSandboxSession? initialSession) && initialSession is not null);

                // Trigger a real Windows OS reboot from inside the guest.
                GuestControlResponse rebootExec = await guestClient.SendRequestAsync(
                    initialSession.RuntimeVmId,
                    new GuestControlRequest(
                        RequestId: Guid.NewGuid().ToString("N"),
                        Command: GuestControlCommands.LaunchProcess,
                        ExecutablePath: @"C:\Windows\System32\shutdown.exe",
                        Arguments: "/r /t 0 /f"),
                    TimeSpan.FromSeconds(15),
                    ct);
                Assert.True(rebootExec.Success, rebootExec.ErrorMessage);

                bool sawRestarting = false;
                DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(180);
                ActiveSandboxSession? postRebootSession = null;

                while (DateTimeOffset.UtcNow < deadline)
                {
                    if (runtime.TryGetRunningSession(sandboxId, out ActiveSandboxSession? cur) && cur is not null)
                    {
                        Assert.NotEqual(GuestAgentHealth.Tampered, cur.AgentHealth);
                        Assert.False(cur.IsForensicHoldActive);
                        if (cur.State == SandboxInstanceState.Restarting)
                        {
                            sawRestarting = true;
                        }
                        else if (cur.State == SandboxInstanceState.Running
                            && !string.Equals(cur.ComputeSystemId, initialVmId, StringComparison.OrdinalIgnoreCase))
                        {
                            postRebootSession = cur;
                            break;
                        }
                    }

                    await Task.Delay(250, ct);
                }

                Assert.NotNull(postRebootSession);
                Assert.True(sawRestarting || postRebootSession.RebootCount >= 1);
                Assert.Equal(1, postRebootSession.RebootCount);
                Assert.Equal(GuestAgentHealth.Healthy, postRebootSession.AgentHealth);
                Assert.False(postRebootSession.IsForensicHoldActive);

                // Confirm fresh K_vm session authentication works end-to-end after cold re-boot.
                GuestAgentIdentity postIdentity = await guestClient.PingIdentityAsync(postRebootSession.RuntimeVmId, ct);
                Assert.True(postIdentity.Ready);
            }
            finally
            {
                if (!string.IsNullOrWhiteSpace(sandboxId))
                {
                    _ = await runtime.HandleStopSandboxAsync(
                        Guid.NewGuid().ToString("N"),
                        sandboxId,
                        caller,
                        CancellationToken.None);
                }
            }
        }
        finally
        {
            try
            {
                if (Directory.Exists(tempRoot))
                {
                    Directory.Delete(tempRoot, recursive: true);
                }
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }
}
