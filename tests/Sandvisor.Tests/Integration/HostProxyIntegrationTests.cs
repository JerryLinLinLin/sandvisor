using System.Net;
using System.Net.Sockets;
using System.Security.Principal;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.App.Services;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Software;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Updates;
using Sandvisor.Core.Virtualization;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Ipc;
using Sandvisor.Service.Networking;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class HostProxyIntegrationTests : IAsyncDisposable
{
    private readonly string _tempRoot = Path.Combine(
        Path.GetTempPath(),
        "SandvisorTests",
        "HostProxy",
        Guid.NewGuid().ToString("N"));

    public HostProxyIntegrationTests()
    {
        Directory.CreateDirectory(_tempRoot);
    }

    public ValueTask DisposeAsync()
    {
        try
        {
            if (Directory.Exists(_tempRoot))
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }

        return ValueTask.CompletedTask;
    }

    [Fact]
    public void HostProxyPolicyNormalizesMainlandFormatsAndEnforcesSecurityBoundaries()
    {
        // Bare host:port, bracketed IPv6, socks5h -> socks5 normalization, and canonical IP formatting.
        Assert.True(HostProxyPolicy.TryNormalizeAndValidateCustomProxyUrl(
            "127.0.0.1:7890",
            allowPrivateLanProxy: false,
            out Uri? bareLoopback,
            out bool reqLan1,
            out _));
        Assert.False(reqLan1);
        Assert.Equal("http://127.0.0.1:7890", HostProxyPolicy.NormalizeForStorage(bareLoopback!));
        Assert.False(HostProxyPolicy.RequiresAdminAuthorization(bareLoopback!));

        Assert.True(HostProxyPolicy.TryNormalizeAndValidateCustomProxyUrl(
            "[::1]:7890",
            allowPrivateLanProxy: false,
            out Uri? bareIpv6,
            out _,
            out _));
        Assert.Equal("http://[::1]:7890", HostProxyPolicy.NormalizeForStorage(bareIpv6!));
        Assert.False(HostProxyPolicy.RequiresAdminAuthorization(bareIpv6!));

        Assert.True(HostProxyPolicy.TryNormalizeAndValidateCustomProxyUrl(
            "socks5h://127.0.0.1:10808",
            allowPrivateLanProxy: false,
            out Uri? socks5h,
            out _,
            out _));
        Assert.Equal("socks5://127.0.0.1:10808", HostProxyPolicy.NormalizeForStorage(socks5h!));

        Assert.True(HostProxyPolicy.TryNormalizeAndValidateCustomProxyUrl(
            "socks5h://[::1]:10808",
            allowPrivateLanProxy: false,
            out Uri? socks5hIpv6,
            out _,
            out _));
        Assert.Equal("socks5://[::1]:10808", HostProxyPolicy.NormalizeForStorage(socks5hIpv6!));

        // Decimal loopback integer canonicalizes cleanly to dotted quad.
        Assert.True(HostProxyPolicy.TryNormalizeAndValidateCustomProxyUrl(
            "http://2130706433:7890",
            allowPrivateLanProxy: false,
            out Uri? decimalLoopback,
            out _,
            out _));
        Assert.Equal("http://127.0.0.1:7890", HostProxyPolicy.NormalizeForStorage(decimalLoopback!));

        // Reject embedded credentials (including empty userinfo '@'), port 0, portless socks5, paths, socks4, forbidden IPs.
        string[] invalidUrls =
        [
            "http://user:pass@127.0.0.1:7890",
            "http://@127.0.0.1:7890",
            "http://127.0.0.1:0",
            "socks5://127.0.0.1",
            "http://127.0.0.1:7890/extra",
            "http://127.0.0.1:7890?a=1",
            "socks4://127.0.0.1:1080",
            "http://169.254.169.254:80",
            "http://198.18.0.1:7890",
            "http://[::ffff:127.0.0.1]:7890",
            "not-a-proxy",
        ];
        for (int i = 0; i < invalidUrls.Length; i++)
        {
            Assert.False(
                HostProxyPolicy.TryNormalizeAndValidateCustomProxyUrl(
                    invalidUrls[i],
                    allowPrivateLanProxy: true,
                    out _,
                    out _,
                    out _),
                $"Expected '{invalidUrls[i]}' to be rejected.");
        }

        // Private LAN IP requires administrator authorization; non-loopback hostname also flags RequiresAdminAuthorization.
        Assert.False(HostProxyPolicy.TryNormalizeAndValidateCustomProxyUrl(
            "http://192.168.1.5:7890",
            allowPrivateLanProxy: false,
            out _,
            out bool lanAuthRequired,
            out _));
        Assert.True(lanAuthRequired);

        Assert.True(HostProxyPolicy.TryNormalizeAndValidateCustomProxyUrl(
            "http://192.168.1.5:7890",
            allowPrivateLanProxy: true,
            out Uri? lanUri,
            out _,
            out _));
        Assert.True(HostProxyPolicy.RequiresAdminAuthorization(lanUri!));
        Assert.True(HostProxyPolicy.IsLiteralPrivateLanProxy(lanUri!));

        Assert.True(HostProxyPolicy.TryNormalizeAndValidateCustomProxyUrl(
            "http://proxy.corp.local:8080",
            allowPrivateLanProxy: true,
            out Uri? hostUri,
            out _,
            out _));
        Assert.True(HostProxyPolicy.RequiresAdminAuthorization(hostUri!));
        Assert.False(HostProxyPolicy.IsLiteralPrivateLanProxy(hostUri!));

        Assert.True(HostProxyPolicy.TryNormalizeAndValidateCustomProxyUrl(
            "http://1.1.1.1:8080",
            allowPrivateLanProxy: false,
            out Uri? publicUri,
            out _,
            out _));
        Assert.False(HostProxyPolicy.RequiresAdminAuthorization(publicUri!));
    }

    [Fact]
    public void WindowsUserProxyReaderParsesManualSchemeMapsOverridesPacAndProvenance()
    {
        var httpsTarget = new Uri("https://api.openai.com/v1/chat/completions");
        var httpTarget = new Uri("http://example.com/resource");

        // 1. Clash/v2rayN scheme-mapped ProxyServer: https=host:port MUST normalize to http:// (HTTP CONNECT), NOT https://!
        var schemeMapped = new WindowsSystemProxyConfig(
            ProxyEnabled: true,
            ProxyServer: "http=127.0.0.1:10809;https=127.0.0.1:10809;socks=127.0.0.1:10808",
            ProxyOverride: "localhost;127.*;10.*;192.168.*;*.cn;<local>",
            AutoConfigUrl: null,
            IsFromMachinePolicy: false);

        WindowsResolvedProxy resolvedHttps = WindowsUserProxyReader.ResolveProxyForTarget(schemeMapped, httpsTarget);
        Assert.Equal("http://127.0.0.1:10809", resolvedHttps.RawProxy);
        Assert.False(resolvedHttps.IsMachineAdminConfigured);

        // 2. Pure socks= format (ignored by .NET 10 built-in MultiProxy) resolves cleanly to socks5://.
        var pureSocks = new WindowsSystemProxyConfig(
            ProxyEnabled: true,
            ProxyServer: "socks=127.0.0.1:10808",
            ProxyOverride: null,
            AutoConfigUrl: null,
            IsFromMachinePolicy: false);
        Assert.Equal(
            "socks5://127.0.0.1:10808",
            WindowsUserProxyReader.ResolveProxyForTarget(pureSocks, httpsTarget).RawProxy);

        // 2b. Scheme-specific ProxyServer without https= must NOT route https:// through http=;
        //     instead https:// uses socks= when present, or stays direct when only http= is mapped.
        var httpAndSocks = new WindowsSystemProxyConfig(
            ProxyEnabled: true,
            ProxyServer: "http=127.0.0.1:8888;socks=127.0.0.1:10808",
            ProxyOverride: null,
            AutoConfigUrl: null,
            IsFromMachinePolicy: false);
        Assert.Equal(
            "socks5://127.0.0.1:10808",
            WindowsUserProxyReader.ResolveProxyForTarget(httpAndSocks, httpsTarget).RawProxy);
        Assert.Equal(
            "http://127.0.0.1:8888",
            WindowsUserProxyReader.ResolveProxyForTarget(httpAndSocks, httpTarget).RawProxy);

        var httpOnlyMap = new WindowsSystemProxyConfig(
            ProxyEnabled: true,
            ProxyServer: "http=127.0.0.1:8888",
            ProxyOverride: null,
            AutoConfigUrl: null,
            IsFromMachinePolicy: false);
        Assert.Null(WindowsUserProxyReader.ResolveProxyForTarget(httpOnlyMap, httpsTarget).RawProxy);
        Assert.Equal(
            "http://127.0.0.1:8888",
            WindowsUserProxyReader.ResolveProxyForTarget(httpOnlyMap, httpTarget).RawProxy);

        // 3. ProxyOverride rules: <local> matches dotless hostname, NOT global IPv6 literal; wildcards & CIDR work.
        Assert.True(WindowsUserProxyReader.IsBypassedByProxyOverride(new Uri("http://ollama:11434/v1"), "<local>"));
        Assert.False(WindowsUserProxyReader.IsBypassedByProxyOverride(new Uri("https://[2606:4700::1]/"), "<local>"));
        Assert.True(WindowsUserProxyReader.IsBypassedByProxyOverride(new Uri("https://mirror.tuna.tsinghua.edu.cn/"), "*.cn"));
        Assert.True(WindowsUserProxyReader.IsBypassedByProxyOverride(new Uri("http://10.20.30.40:8080/"), "10.0.0.0/8"));
        Assert.True(WindowsUserProxyReader.IsBypassedByProxyOverride(new Uri("http://127.0.0.1:11434/"), null));

        // 4. Explicit PAC DIRECT does NOT fall through to env vars.
        var pacAndEnv = new WindowsSystemProxyConfig(
            ProxyEnabled: false,
            ProxyServer: null,
            ProxyOverride: null,
            AutoConfigUrl: "http://127.0.0.1:9000/proxy.pac",
            IsFromMachinePolicy: false,
            EnvHttpsProxy: new EnvProxyValue("http://127.0.0.1:7890", IsFromMachine: false));

        WindowsResolvedProxy pacDirect = WindowsUserProxyReader.ResolveProxyForTarget(
            pacAndEnv,
            httpsTarget,
            allowPacEvaluation: true,
            pacEvaluatorOverride: (_, _) => new WinHttpPacLookupResult(Succeeded: true, ProxyUri: null, IsExplicitDirect: true));
        Assert.Null(pacDirect.RawProxy);
        Assert.True(pacDirect.ExplicitlyBypassedOrDirect);

        // 5. Env fallback preserves per-variable machine provenance and respects NO_PROXY.
        var mixedEnv = new WindowsSystemProxyConfig(
            ProxyEnabled: false,
            ProxyServer: null,
            ProxyOverride: null,
            AutoConfigUrl: null,
            IsFromMachinePolicy: false,
            EnvHttpProxy: new EnvProxyValue("http://127.0.0.1:7890", IsFromMachine: false),
            EnvHttpsProxy: new EnvProxyValue("http://192.168.1.2:3128", IsFromMachine: true),
            EnvNoProxy: ".internal.example,10.0.0.0/8");

        WindowsResolvedProxy envHttps = WindowsUserProxyReader.ResolveProxyForTarget(mixedEnv, httpsTarget);
        Assert.Equal("http://192.168.1.2:3128", envHttps.RawProxy);
        Assert.True(envHttps.IsMachineAdminConfigured);

        WindowsResolvedProxy envHttp = WindowsUserProxyReader.ResolveProxyForTarget(mixedEnv, httpTarget);
        Assert.Equal("http://127.0.0.1:7890", envHttp.RawProxy);
        Assert.False(envHttp.IsMachineAdminConfigured);

        WindowsResolvedProxy envBypassed = WindowsUserProxyReader.ResolveProxyForTarget(
            mixedEnv,
            new Uri("https://api.internal.example/v1"));
        Assert.Null(envBypassed.RawProxy);
    }

    [Fact]
    public async Task UserContextClientsRouteThroughRealLoopbackHttpProxyAndRespectDirectMode()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await using var proxyTrap = new LocalHttpProxyProbe();

        HostProxySettingsSnapshot customProxy = new(HostProxyMode.Custom, proxyTrap.ProxyUrl);

        // 1. Plain HTTP request through SandvisorHostWebProxy succeeds end-to-end via the local HTTP proxy.
        using (var handler = new SocketsHttpHandler { AllowAutoRedirect = false })
        {
            SandvisorHostWebProxy.ConfigureUserProxy(handler, () => customProxy);
            using var client = new HttpClient(handler);
            string body = await client.GetStringAsync("http://proxy-probe.example/hello", ct);
            Assert.Equal("proxied-ok", body);
        }

        Assert.Contains(
            proxyTrap.ReceivedRequestLines,
            static line => line.StartsWith("GET http://proxy-probe.example/hello HTTP/", StringComparison.OrdinalIgnoreCase));

        // 2. Real UpdateFeedClient, CatalogFeedClient, and WingetIndexReader send CONNECT to our Custom proxy
        //    for their real production HTTPS hostnames!
        var updateClient = new UpdateFeedClient(proxySettingsProvider: () => customProxy);
        _ = await Assert.ThrowsAsync<HttpRequestException>(() => updateClient.FetchManifestAsync(UpdateChannel.Stable, previousETag: null, ct));

        var catalogClient = new CatalogFeedClient(
            cacheDirectory: Path.Combine(_tempRoot, "catalog-cache"),
            proxySettingsProvider: () => customProxy);
        _ = await Assert.ThrowsAsync<HttpRequestException>(() => catalogClient.FetchManifestAsync(bypassETag: true, cancellationToken: ct));

        using var wingetReader = new WingetIndexReader(
            cacheDirectory: Path.Combine(_tempRoot, "winget-cache"),
            proxySettingsProvider: () => customProxy);
        _ = await wingetReader.EnsureIndexAvailableAsync(forceRefresh: true, cancellationToken: ct);

        Assert.Contains(
            proxyTrap.ReceivedRequestLines,
            static line => line.StartsWith("CONNECT jerrylinlinlin.github.io:443 HTTP/", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(
            proxyTrap.ReceivedRequestLines,
            static line => line.StartsWith("CONNECT cdn.winget.microsoft.com:443 HTTP/", StringComparison.OrdinalIgnoreCase));

        // 3. Direct mode ignores both custom proxy and system proxy completely.
        int countBeforeDirect = proxyTrap.ReceivedRequestLines.Count;
        using (var directHandler = new SocketsHttpHandler { AllowAutoRedirect = false })
        {
            SandvisorHostWebProxy.ConfigureUserProxy(
                directHandler,
                () => new HostProxySettingsSnapshot(HostProxyMode.Direct, proxyTrap.ProxyUrl),
                systemConfigReader: () => new WindowsSystemProxyConfig(true, proxyTrap.HostAndPort, null, null, false));
            Assert.False(directHandler.UseProxy);
            Assert.Null(directHandler.Proxy);
        }

        Assert.Equal(countBeforeDirect, proxyTrap.ReceivedRequestLines.Count);
    }

    [Fact]
    public async Task HardenedModelHttpHandlerSupportsMainlandChinaProxiesDualStackFakeIpAndBlocksPrivateLanExfiltration()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await using var proxyTrap = new LocalHttpProxyProbe();

        // 1. socks5h:// normalizes cleanly to socks5:// so .NET 10 SocketsHttpHandler never throws NotSupportedException.
        Uri? normalizedSocks = HardenedModelHttpHandler.ValidateProxyUri("socks5h://127.0.0.1:10808", allowPrivateLanGateway: false);
        Assert.Equal("socks5://127.0.0.1:10808", HostProxyPolicy.NormalizeForStorage(normalizedSocks!));

        // 2. Proxied CloudPublic HTTPS domain MUST reach the proxy even when local DNS fails or returns Clash Fake-IP (198.18.0.x)!
        var poisonedDnsClients = new ModelProtocolClients(
            dnsResolverOverride: (host, _) =>
            {
                if (string.Equals(host, "api.openai.com", StringComparison.OrdinalIgnoreCase))
                {
                    throw new SocketException((int)SocketError.HostNotFound);
                }

                return Task.FromResult<IPAddress[]>([IPAddress.Loopback]);
            });

        _ = await Assert.ThrowsAsync<HttpRequestException>(() => poisonedDnsClients.QueryDecisionAsync(
            new ModelProfileRecord(
                "cloud-proxied",
                "Cloud Proxied",
                ModelRoleKind.LiveDecision,
                ModelProtocolKind.OpenAiDecisions,
                "https://api.openai.com/v1",
                "dec-1",
                "sv-test-key"),
            "SANDBOX_BEHAVIOR_STATE_V1",
            proxyUrl: proxyTrap.ProxyUrl,
            allowPrivateLanProxy: false,
            cancellationToken: ct));

        Assert.Contains(
            proxyTrap.ReceivedRequestLines,
            static line => line.StartsWith("CONNECT api.openai.com:443 HTTP/", StringComparison.OrdinalIgnoreCase));

        // 3. Plaintext PrivateLanGateway NEVER routes through an explicit proxy (blocks DPAPI API-key exfiltration!).
        int proxyCountBeforeLan = proxyTrap.ReceivedRequestLines.Count;
        using SocketsHttpHandler lanHandler = HardenedModelHttpHandler.CreateHandler(new HardenedModelHttpOptions(
            BaseUri: new Uri("http://192.168.1.50:11434/v1"),
            EndpointClass: ModelEndpointClass.PrivateLanGateway,
            AllowPrivateLanGateway: true,
            ExplicitProxyUri: new Uri(proxyTrap.ProxyUrl),
            AllowPrivateLanProxy: false));
        Assert.False(lanHandler.UseProxy);
        Assert.Null(lanHandler.Proxy);
        Assert.Equal(proxyCountBeforeLan, proxyTrap.ReceivedRequestLines.Count);

        // 4. Direct TUN Dual-Stack Fake-IP (198.18.0.42 + companion IPv6 ULA fc00::1234): allowed & filtered to IPv4 Fake-IP only!
        IPAddress[] tunValidated = HardenedModelHttpHandler.ValidateResolvedAddresses(
            [IPAddress.Parse("198.18.0.42"), IPAddress.Parse("fc00::1234")],
            ModelEndpointClass.CloudPublic,
            isProxyConnection: false,
            allowPrivateLanGateway: false,
            isHttps: true,
            allowBenchmarkingFakeIp: true);
        Assert.Single(tunValidated);
        Assert.Equal(IPAddress.Parse("198.18.0.42"), tunValidated[0]);

        // Standalone IPv6 ULA, IPv4-mapped 198.18.x.x, literal 198.18.x.x URL, and mixed 198.18 + IMDS/LAN MUST stay blocked!
        Assert.Throws<InvalidOperationException>(() => HardenedModelHttpHandler.ValidateResolvedAddresses(
            [IPAddress.Parse("fc00::1234")],
            ModelEndpointClass.CloudPublic,
            isProxyConnection: false,
            allowPrivateLanGateway: false,
            isHttps: true,
            allowBenchmarkingFakeIp: true));
        Assert.Throws<InvalidOperationException>(() => HardenedModelHttpHandler.ValidateResolvedAddresses(
            [IPAddress.Parse("::ffff:198.18.0.42")],
            ModelEndpointClass.CloudPublic,
            isProxyConnection: false,
            allowPrivateLanGateway: false,
            isHttps: true,
            allowBenchmarkingFakeIp: true));
        Assert.Throws<InvalidOperationException>(() => HardenedModelHttpHandler.ValidateResolvedAddresses(
            [IPAddress.Parse("198.18.0.42"), IPAddress.Parse("169.254.169.254")],
            ModelEndpointClass.CloudPublic,
            isProxyConnection: false,
            allowPrivateLanGateway: false,
            isHttps: true,
            allowBenchmarkingFakeIp: true));
        Assert.Throws<InvalidOperationException>(() => HardenedModelHttpHandler.ValidateResolvedAddresses(
            [IPAddress.Parse("198.18.0.42"), IPAddress.Parse("192.168.1.1")],
            ModelEndpointClass.CloudPublic,
            isProxyConnection: false,
            allowPrivateLanGateway: false,
            isHttps: true,
            allowBenchmarkingFakeIp: true));
        Assert.Throws<InvalidOperationException>(() => HardenedModelHttpHandler.ValidateAndClassifyBaseUrl(
            "https://198.18.0.42/v1",
            allowPrivateLanGateway: true,
            out _,
            out _));
    }

    [Fact]
    public async Task OrchestratorAndServiceResolverEnforcePerSidIsolationElevationAndLegacyMigration()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string dataRoot = Path.Combine(_tempRoot, "service-data");
        Directory.CreateDirectory(dataRoot);

        const string adminSid = "S-1-5-21-1000000000-2000000000-3000000000-1001";
        const string userBSid = "S-1-5-21-1000000000-2000000000-3000000000-1002";
        const string legacySid = "S-1-5-21-1000000000-2000000000-3000000000-1003";

        var adminCaller = new CallerIdentityInfo(ProcessId: 4001, Sid: adminSid, IsElevatedAdmin: true);
        var userBCaller = new CallerIdentityInfo(ProcessId: 4002, Sid: userBSid, IsElevatedAdmin: false);
        var legacyCaller = new CallerIdentityInfo(ProcessId: 4003, Sid: legacySid, IsElevatedAdmin: false);

        // Seed a legacy encrypted vault.bin for legacySid containing an old ModelProxyUrl (socks5h://).
        var seedVault = new ModelVaultStore(dataRoot);
        string legacyVaultDir = seedVault.CredentialsDirectory;
        Directory.CreateDirectory(legacyVaultDir);
        SeedLegacyVaultWithProxy(dataRoot, legacySid, "socks5h://127.0.0.1:10808", allowPrivateLanProxy: false);

        WindowsSystemProxyConfig injectedSysConfig = new(
            ProxyEnabled: true,
            ProxyServer: "127.0.0.1:7890",
            ProxyOverride: "<local>",
            AutoConfigUrl: null,
            IsFromMachinePolicy: false);

        using var configStore = new SandvisorConfigStore(dataRoot);
        var vhdx = new VhdxManager();
        var hcs = new HcsComputeManager();
        var hcn = new HcnNetworkManager();
        var builder = new BaseImageBuilder(vhdx);
        await using var standby = new WarmStandbyPool(configStore, hcs, hcn, vhdx);
        await using var orchestrator = new SandboxOrchestrator(
            configStore,
            hcs,
            hcn,
            vhdx,
            builder,
            standby,
            templateProvisioningHook: null,
            logger: NullLogger<SandboxOrchestrator>.Instance,
            ownsDependencies: false,
            systemProxyReaderOverride: _ => injectedSysConfig);

        // 1. Admin sets a private LAN Custom proxy -> stored strictly in UserSettings[adminSid], NEVER machine state.Settings!
        IpcResponse adminStatus = await orchestrator.HandleRequestAsync(
            new IpcRequest("s1", IpcCommands.GetStatus),
            adminCaller,
            ct);
        Assert.True(adminStatus.Success);

        SandvisorGlobalSettings adminPayload = adminStatus.State!.Settings with
        {
            HostProxyMode = HostProxyMode.Custom,
            HostCustomProxyUrl = "http://192.168.10.5:7890",
        };
        IpcResponse adminSave = await orchestrator.HandleRequestAsync(
            new IpcRequest("u1", IpcCommands.UpdateSettings, Settings: adminPayload),
            adminCaller,
            ct);
        Assert.True(adminSave.Success, adminSave.ErrorMessage);
        Assert.Equal(HostProxyMode.Custom, adminSave.State!.Settings.HostProxyMode);
        Assert.Equal("http://192.168.10.5:7890", adminSave.State.Settings.HostCustomProxyUrl);
        Assert.True(adminSave.State.Settings.AllowPrivateLanHostProxy);

        SandvisorStateDocument persistedDoc = await configStore.GetStateAsync(ct);
        Assert.Equal(HostProxyMode.System, persistedDoc.Settings.HostProxyMode);
        Assert.Null(persistedDoc.Settings.HostCustomProxyUrl);
        Assert.False(persistedDoc.Settings.AllowPrivateLanHostProxy);

        // 2. Non-admin User B does NOT inherit Admin A's proxy or AllowPrivateLanHostProxy!
        IpcResponse userBStatus = await orchestrator.HandleRequestAsync(
            new IpcRequest("s2", IpcCommands.GetStatus),
            userBCaller,
            ct);
        Assert.Equal(HostProxyMode.System, userBStatus.State!.Settings.HostProxyMode);
        Assert.Null(userBStatus.State.Settings.HostCustomProxyUrl);
        Assert.False(userBStatus.State.Settings.AllowPrivateLanHostProxy);

        // Non-admin can save loopback Custom proxy without UAC, and client-forged AllowPrivateLanHostProxy is stripped.
        IpcResponse userBLoopback = await orchestrator.HandleRequestAsync(
            new IpcRequest(
                "u2",
                IpcCommands.UpdateSettings,
                Settings: userBStatus.State.Settings with
                {
                    HostProxyMode = HostProxyMode.Custom,
                    HostCustomProxyUrl = "127.0.0.1:7897",
                    AllowPrivateLanHostProxy = true, // forged by client
                }),
            userBCaller,
            ct);
        Assert.True(userBLoopback.Success, userBLoopback.ErrorMessage);
        Assert.Equal("http://127.0.0.1:7897", userBLoopback.State!.Settings.HostCustomProxyUrl);
        Assert.False(userBLoopback.State.Settings.AllowPrivateLanHostProxy);

        // Non-admin attempting to set a literal private LAN IP or non-loopback hostname MUST trigger ElevationRequired!
        IpcResponse userBLanAttempt = await orchestrator.HandleRequestAsync(
            new IpcRequest(
                "u3",
                IpcCommands.UpdateSettings,
                Settings: userBLoopback.State.Settings with
                {
                    HostProxyMode = HostProxyMode.Custom,
                    HostCustomProxyUrl = "http://192.168.10.6:7890",
                }),
            userBCaller,
            ct);
        Assert.False(userBLanAttempt.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, userBLanAttempt.ErrorCode);

        IpcResponse userBHostnameAttempt = await orchestrator.HandleRequestAsync(
            new IpcRequest(
                "u4",
                IpcCommands.UpdateSettings,
                Settings: userBLoopback.State.Settings with
                {
                    HostProxyMode = HostProxyMode.Custom,
                    HostCustomProxyUrl = "http://proxy.corp.local:8080",
                }),
            userBCaller,
            ct);
        Assert.False(userBHostnameAttempt.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, userBHostnameAttempt.ErrorCode);

        // 3. Legacy vault.bin ModelProxyUrl migrates once into UserSettings[legacySid] with socks5h -> socks5
        //    and clears the legacy vault field!
        IpcResponse legacyStatus = await orchestrator.HandleRequestAsync(
            new IpcRequest("s3", IpcCommands.GetStatus),
            legacyCaller,
            ct);
        Assert.True(legacyStatus.Success);
        Assert.Equal(HostProxyMode.Custom, legacyStatus.State!.Settings.HostProxyMode);
        Assert.Equal("socks5://127.0.0.1:10808", legacyStatus.State.Settings.HostCustomProxyUrl);
        Assert.Null(orchestrator.ModelVaultStore.GetUserAiPreferences(legacySid).ModelProxyUrl);

        // 4. ServiceHostProxyResolver fail-closed on HKCU private LAN proxy for CloudPublic HTTPS,
        //    while LoopbackLocal / PrivateLanGateway models bypass proxy cleanly without throwing!
        using var lanSysResolver = new ServiceHostProxyResolver(
            configStore,
            NullLogger.Instance,
            systemProxyReader: _ => new WindowsSystemProxyConfig(
                ProxyEnabled: true,
                ProxyServer: "192.168.1.99:7890",
                ProxyOverride: null,
                AutoConfigUrl: null,
                IsFromMachinePolicy: false));

        var cloudProfile = new ModelProfileRecord(
            "c1", "Cloud", ModelRoleKind.AnalysisLlm, ModelProtocolKind.OpenAiChat,
            "https://api.openai.com/v1", "gpt-5", "key");
        var lanProfile = new ModelProfileRecord(
            "l1", "LAN", ModelRoleKind.AnalysisLlm, ModelProtocolKind.OpenAiChat,
            "http://192.168.1.50:11434/v1", "qwen", null, AllowPrivateLanGateway: true);

        const string freshSystemSid = "S-1-5-21-1000000000-2000000000-3000000000-1004";
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            lanSysResolver.ResolveForModelProfileAsync(freshSystemSid, cloudProfile, ct));
        ServiceResolvedHostProxy lanResolved = await lanSysResolver.ResolveForModelProfileAsync(freshSystemSid, lanProfile, ct);
        Assert.Null(lanResolved.ProxyUri);

        // Machine-GPO HKLM private LAN proxy IS allowed in System mode.
        using var gpoLanResolver = new ServiceHostProxyResolver(
            configStore,
            NullLogger.Instance,
            systemProxyReader: _ => new WindowsSystemProxyConfig(
                ProxyEnabled: true,
                ProxyServer: "192.168.1.99:3128",
                ProxyOverride: null,
                AutoConfigUrl: null,
                IsFromMachinePolicy: true));
        ServiceResolvedHostProxy gpoResolved = await gpoLanResolver.ResolveForModelProfileAsync(freshSystemSid, cloudProfile, ct);
        Assert.Equal("http://192.168.1.99:3128", HostProxyPolicy.NormalizeForStorage(gpoResolved.ProxyUri!));
        Assert.True(gpoResolved.AllowPrivateLanProxy);
    }

    [Fact]
    public void HostProxyLocalStoreAndWinFspUriValidationBehaveSafely()
    {
        string mirrorPath = Path.Combine(_tempRoot, "mirror", HostProxyLocalStore.FileName);
        Assert.Equal(HostProxyMode.System, HostProxyLocalStore.ReadFromPath(mirrorPath).Mode);

        HostProxyLocalStore.WriteToPath(mirrorPath, new HostProxySettingsSnapshot(HostProxyMode.Custom, "127.0.0.1:7890"));
        HostProxySettingsSnapshot roundTripped = HostProxyLocalStore.ReadFromPath(mirrorPath);
        Assert.Equal(HostProxyMode.Custom, roundTripped.Mode);
        Assert.Equal("http://127.0.0.1:7890", roundTripped.CustomProxyUrl);

        // Identical snapshot write is idempotent (no unnecessary file replacement churn).
        DateTime sentinelMtime = new(2025, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        File.SetLastWriteTimeUtc(mirrorPath, sentinelMtime);
        HostProxyLocalStore.WriteToPath(mirrorPath, new HostProxySettingsSnapshot(HostProxyMode.Custom, "http://127.0.0.1:7890"));
        Assert.Equal(sentinelMtime, File.GetLastWriteTimeUtc(mirrorPath));

        // Reader succeeds even while another handle holds FileShare.ReadWrite | FileShare.Delete.
        using (var sharedHandle = new FileStream(
            mirrorPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete))
        {
            HostProxySettingsSnapshot concurrentRead = HostProxyLocalStore.ReadFromPath(mirrorPath);
            Assert.Equal(HostProxyMode.Custom, concurrentRead.Mode);
            Assert.Equal("http://127.0.0.1:7890", concurrentRead.CustomProxyUrl);
        }

        File.WriteAllText(mirrorPath, "{not-valid-json");
        Assert.Equal(HostProxyMode.System, HostProxyLocalStore.ReadFromPath(mirrorPath).Mode);

        // WinFsp download allowlist rejects non-HTTPS, non-allowlisted hosts, and wrong GitHub paths.
        TemplateProvisioningService.ValidateWinFspDownloadUri(new Uri(SandvisorConstants.WinFspDownloadUrl));
        TemplateProvisioningService.ValidateWinFspDownloadUri(new Uri("https://objects.githubusercontent.com/winfsp.msi"));
        Assert.Throws<InvalidOperationException>(() =>
            TemplateProvisioningService.ValidateWinFspDownloadUri(new Uri("http://github.com/winfsp/winfsp/releases/download/v2.2/x.msi")));
        Assert.Throws<InvalidOperationException>(() =>
            TemplateProvisioningService.ValidateWinFspDownloadUri(new Uri("https://github.com/attacker/repo/releases/download/v1/x.msi")));
        Assert.Throws<InvalidOperationException>(() =>
            TemplateProvisioningService.ValidateWinFspDownloadUri(new Uri("https://169.254.169.254/latest/meta-data")));
    }

    [Fact]
    public async Task CliSettingsCommandManagesHostProxyAndSyncsLocalMirror()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string dataRoot = Path.Combine(_tempRoot, "cli-data");
        Directory.CreateDirectory(dataRoot);

        string pipeName = "Sandvisor.Test.HostProxyCli." + Guid.NewGuid().ToString("N");
        using var configStore = new SandvisorConfigStore(dataRoot);
        var vhdx = new VhdxManager();
        var hcs = new HcsComputeManager();
        var hcn = new HcnNetworkManager();
        var builder = new BaseImageBuilder(vhdx);
        await using var standby = new WarmStandbyPool(configStore, hcs, hcn, vhdx);
        await using var orchestrator = new SandboxOrchestrator(
            configStore,
            hcs,
            hcn,
            vhdx,
            builder,
            standby,
            logger: NullLogger<SandboxOrchestrator>.Instance,
            ownsDependencies: false);

        var currentUserSid = new SecurityIdentifier(ProcessTokenHelper.GetCurrentUserSid());
        await using var server = new NamedPipeIpcServer(
            orchestrator,
            pipeName,
            allowedUserSid: currentUserSid);
        server.Start();

        {
            HostProxySettingsSnapshot? lastWrittenMirror = null;

            async Task<(int ExitCode, string Stdout, string Stderr)> RunCliAsync(params string[] args)
            {
                using var outWriter = new StringWriter();
                using var errWriter = new StringWriter();
                var env = new CliRuntimeEnvironment(
                    pipeName: pipeName,
                    stdout: outWriter,
                    stderr: errWriter,
                    isInteractiveOverride: false,
                    writeShellUiLanguage: static _ => { },
                    getHostProxySettings: () => lastWrittenMirror ?? HostProxySettingsSnapshot.SystemDefault,
                    writeHostProxySettings: snap => lastWrittenMirror = snap);

                int code = await Sandvisor.Cli.Program.RunAsync(args, env, ct);
                return (code, outWriter.ToString(), errWriter.ToString());
            }

            // 1. Setting host-proxy-mode=custom before URL fails cleanly with precondition error & hint.
            (int preCode, _, string preErr) = await RunCliAsync("settings", "set", "host-proxy-mode", "custom");
            Assert.NotEqual(0, preCode);
            Assert.Contains("host-custom-proxy-url", preErr, StringComparison.OrdinalIgnoreCase);

            // 2. Setting host-custom-proxy-url normalizes, auto-switches to custom, and syncs mirror.
            (int setUrlCode, _, string setUrlErr) = await RunCliAsync("settings", "set", "host-custom-proxy-url", "127.0.0.1:7890");
            Assert.Equal(0, setUrlCode);
            Assert.Empty(setUrlErr);
            Assert.NotNull(lastWrittenMirror);
            Assert.Equal(HostProxyMode.Custom, lastWrittenMirror!.Mode);
            Assert.Equal("http://127.0.0.1:7890", lastWrittenMirror.CustomProxyUrl);

            (int getModeCode, string modeOut, _) = await RunCliAsync("settings", "get", "host-proxy-mode", "--quiet");
            Assert.Equal(0, getModeCode);
            Assert.Equal("custom", modeOut.Trim());

            // 3. Clearing host-custom-proxy-url switches back to system.
            (int clearCode, _, _) = await RunCliAsync("settings", "set", "host-custom-proxy-url", "clear");
            Assert.Equal(0, clearCode);
            Assert.Equal(HostProxyMode.System, lastWrittenMirror!.Mode);
            Assert.Null(lastWrittenMirror.CustomProxyUrl);

            // 4. Isolated userProfileDirectory routes default CliRuntimeEnvironment proxy mirror into the temp profile,
            //    never mutating the host user's real %LocalAppData%\Sandvisor\network-proxy.json.
            string isolatedProfile = Path.Combine(_tempRoot, "isolated-cli-profile");
            var isolatedEnv = new CliRuntimeEnvironment(
                pipeName: pipeName,
                stdout: new StringWriter(),
                stderr: new StringWriter(),
                isInteractiveOverride: false,
                userProfileDirectory: isolatedProfile,
                writeShellUiLanguage: static _ => { });
            isolatedEnv.WriteHostProxySettings(new HostProxySettingsSnapshot(HostProxyMode.Custom, "127.0.0.1:7891"));
            string expectedIsolatedMirror = Path.Combine(
                isolatedProfile,
                "AppData",
                "Local",
                "Sandvisor",
                HostProxyLocalStore.FileName);
            Assert.True(File.Exists(expectedIsolatedMirror));
            Assert.Equal("http://127.0.0.1:7891", isolatedEnv.GetHostProxySettings().CustomProxyUrl);
        }
    }

    private static void SeedLegacyVaultWithProxy(
        string dataRoot,
        string userSid,
        string legacyProxyUrl,
        bool allowPrivateLanProxy)
    {
        string credentialsDir = Path.Combine(dataRoot, "credentials");
        Directory.CreateDirectory(credentialsDir);
        string vaultPath = Path.Combine(credentialsDir, userSid + ".vault.bin");
        var doc = new ModelCredentialVaultDocument(
            SchemaVersion: 1,
            Preferences: new UserAiPreferences(
                ActiveDecisionModelProfileId: ModelVaultStore.BuiltInOfflineProfileId,
                ActiveAnalysisModelProfileId: null,
                StrictRedaction: true,
                ModelProxyUrl: legacyProxyUrl,
                AllowPrivateLanProxy: allowPrivateLanProxy),
            Profiles: []);
        byte[] jsonBytes = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(
            doc,
            DetectionJsonContext.Default.ModelCredentialVaultDocument);
        byte[] entropy = System.Security.Cryptography.SHA256.HashData(
            Encoding.UTF8.GetBytes("Sandvisor.ModelVault.v1|" + userSid));
        byte[] encrypted = DpapiProtector.ProtectBytes(jsonBytes, entropy, localMachineScope: false);
        File.WriteAllBytes(vaultPath, encrypted);
    }

    private sealed class LocalHttpProxyProbe : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _acceptLoop;
        private readonly Lock _lock = new();
        private readonly List<string> _receivedRequestLines = [];

        public LocalHttpProxyProbe()
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _acceptLoop = Task.Run(AcceptLoopAsync);
        }

        public int Port { get; }

        public string HostAndPort => $"127.0.0.1:{Port}";

        public string ProxyUrl => $"http://127.0.0.1:{Port}";

        public IReadOnlyList<string> ReceivedRequestLines
        {
            get
            {
                lock (_lock)
                {
                    return [.. _receivedRequestLines];
                }
            }
        }

        private async Task AcceptLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient? client = null;
                try
                {
                    client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false);
                    _ = Task.Run(() => HandleClientAsync(client), CancellationToken.None);
                }
                catch (OperationCanceledException)
                {
                    client?.Dispose();
                    break;
                }
                catch (ObjectDisposedException)
                {
                    client?.Dispose();
                    break;
                }
            }
        }

        private async Task HandleClientAsync(TcpClient client)
        {
            using (client)
            {
                try
                {
                    using NetworkStream stream = client.GetStream();
                    byte[] buffer = new byte[4096];
                    int read = await stream.ReadAsync(buffer, _cts.Token).ConfigureAwait(false);
                    if (read <= 0)
                    {
                        return;
                    }

                    string text = Encoding.ASCII.GetString(buffer, 0, read);
                    int crlf = text.IndexOf("\r\n", StringComparison.Ordinal);
                    string requestLine = crlf >= 0 ? text[..crlf] : text;
                    lock (_lock)
                    {
                        _receivedRequestLines.Add(requestLine);
                    }

                    string response = requestLine.StartsWith("CONNECT ", StringComparison.OrdinalIgnoreCase)
                        ? "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        : "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\nproxied-ok";
                    byte[] responseBytes = Encoding.ASCII.GetBytes(response);
                    await stream.WriteAsync(responseBytes, _cts.Token).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException)
                {
                }
            }
        }

        public async ValueTask DisposeAsync()
        {
            await _cts.CancelAsync().ConfigureAwait(false);
            _listener.Stop();
            try
            {
                await _acceptLoop.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }

            _cts.Dispose();
        }
    }
}
