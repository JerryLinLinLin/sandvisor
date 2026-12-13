using System.Text.Json;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Xunit;

namespace Sandvisor.Tests.Integration;

[Trait("Category", "PrivilegedHyperV")]
public sealed class PrivilegedVirtualizationIntegrationTests : IAsyncDisposable
{
    private const string TestIsoEnvVar = "SANDVISOR_TEST_ISO";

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
            hostIpv4AddressesOverride: ["192.168.50.10"]);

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

        IReadOnlyList<string> hostAdapters = HcnNetworkManager.EnumerateHostNetworkAdapters();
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
                    && string.Equals(acl.RemoteAddresses, HcnNetworkManager.Ipv6BlockedPrivateAndLinkLocalPrefixes, StringComparison.OrdinalIgnoreCase));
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
            Gpu = new GpuSettings(GpuMode.Default, EnableHostDriverStore: true),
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
            guestOwnerSid: PipeSecurityHelper.GetCurrentUserSid(),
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
        string gpuJson = manager.BuildComputeSystemDocument(
            gpuProfile,
            vhdxPath: @"C:\ProgramData\Sandvisor\Instances\gpu-test.vhdx",
            endpointId: endpointId);

        HcsComputeSystemDocument? gpuDoc = JsonSerializer.Deserialize(
            gpuJson,
            HcsJsonContext.Default.HcsComputeSystemDocument);
        Assert.NotNull(gpuDoc);
        Assert.NotNull(gpuDoc.VirtualMachine.Devices.NetworkAdapters);
        Assert.Equal(endpointId, gpuDoc.VirtualMachine.Devices.NetworkAdapters["0"].EndpointId);
        // GPU-PV is applied via HcsModifyComputeSystem("VirtualMachine/ComputeTopology/Gpu", "Update") after start.
        Assert.Null(gpuDoc.VirtualMachine.ComputeTopology.Gpu);
        HcsGpuConfiguration? runtimeGpu = HcsComputeManager.BuildGpuConfiguration(gpuProfile.Gpu, hostGpus: null);
        Assert.NotNull(runtimeGpu);
        Assert.Equal("Default", runtimeGpu.AssignmentMode);
        Assert.NotNull(gpuDoc.VirtualMachine.ComputeTopology.Memory.HighMmioGapInMB);
        Assert.NotNull(gpuDoc.VirtualMachine.Devices.Plan9?.Shares);
        Assert.Contains(
            gpuDoc.VirtualMachine.Devices.Plan9.Shares,
            share => share.Name.StartsWith("HostDriverStore", StringComparison.OrdinalIgnoreCase)
                && (share.Flags & (int)HcsPlan9ShareFlags.ReadOnly) != 0);

        // Verify BuildGpuDriverStoreShares and duplicate Plan 9 AccessName deduplication.
        IReadOnlyList<HcsPlan9Share> driverShares = HcsComputeManager.BuildGpuDriverStoreShares(
        [
            new HostGpuDeviceInfo(
                Name: "Test GPU",
                DeviceInterfacePath: @"\\?\PCI#VEN_10DE",
                DriverStoreFolderPath: @"C:\Windows\System32\DriverStore\FileRepository\nv_dispi.inf_amd64_test"),
        ]);
        HcsPlan9Share singleDriverShare = Assert.Single(driverShares);
        Assert.Equal("HostDriverStore/nv_dispi.inf_amd64_test", singleDriverShare.AccessName);
        Assert.NotEqual(0, singleDriverShare.Flags & (int)HcsPlan9ShareFlags.ReadOnly);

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
}
