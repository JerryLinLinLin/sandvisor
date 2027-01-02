using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Skills;
using Sandvisor.Core.Software;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Updates;
using Sandvisor.Core.Virtualization;
using Sandvisor.Service.Ipc;
using Sandvisor.Service.Orchestration;
using Sandvisor.Tests.Helpers;
using Xunit;
using CliProgram = Sandvisor.Cli.Program;

namespace Sandvisor.Tests.Integration;

public sealed class CliIntegrationTests : IAsyncDisposable
{
    private const ulong TestVhdxVirtualSizeBytes = 16UL * 1024 * 1024;
    private const uint TestVhdxBlockSizeBytes = 1 * 1024 * 1024;

    private readonly string _tempRoot;
    private readonly string _originalLanguage;
    private readonly List<string> _junctionsToCleanup = [];

    public CliIntegrationTests()
    {
        _originalLanguage = SandvisorLocalizer.ConfiguredLanguage;
        _tempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorCliTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    public ValueTask DisposeAsync()
    {
        SandvisorLocalizer.SetLanguage(_originalLanguage);

        for (int i = _junctionsToCleanup.Count - 1; i >= 0; i--)
        {
            TestFsHelpers.TryDeleteJunction(_junctionsToCleanup[i]);
        }

        try
        {
            if (Directory.Exists(_tempRoot))
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }

        return ValueTask.CompletedTask;
    }

    [Fact]
    public async Task RealServiceEndToEndCrudSettingsNetworkTelemetryAndSecurityNoLeakAsync()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string dataRoot = Path.Combine(_tempRoot, "e2e-data");
        string pipeName = $"Sandvisor.CliE2E.{Guid.NewGuid():N}";
        string shareDir = Path.Combine(_tempRoot, "my-share");
        Directory.CreateDirectory(shareDir);

        await using RealCliServiceFixture fixture = await CreateRealServiceFixtureAsync(dataRoot, pipeName, ct);

        // Seed a BaseImage + Sealed Template with real DPAPI secrets to verify zero leakage.
        const string BaseSecretMarker = "SUPER_SECRET_BASE_IMAGE_DPAPI_BLOB_DO_NOT_LEAK";
        const string TemplateSecretMarker = "SUPER_SECRET_TEMPLATE_DPAPI_BLOB_DO_NOT_LEAK";
        BaseImageRecord baseImage = await fixture.SeedBaseImageAsync("base-cli-01", "Win11 Base", BaseSecretMarker, ct);
        SoftwareTemplateRecord template = await fixture.SeedSealedTemplateAsync(
            "tpl-cli-01",
            "Dev Template",
            baseImage.Id,
            TemplateSecretMarker,
            ct);

        string? capturedShellUiLanguage = null;
        CliRuntimeEnvironment MakeEnv(StringWriter stdout, StringWriter stderr) => new(
            pipeName: pipeName,
            stdout: stdout,
            stderr: stderr,
            isInteractiveOverride: false,
            isElevatedOverride: false,
            sessionIdOverride: 1,
            userProfileDirectory: Path.Combine(_tempRoot, "profile"),
            currentDirectory: _tempRoot,
            getEnvironmentVariable: static _ => null,
            writeShellUiLanguage: lang => capturedShellUiLanguage = lang);

        // 1. version --json and status --json
        (int verExit, string verOut, string verErr) = await InvokeCliAsync(["version", "--check-service", "--json"], MakeEnv);
        Assert.Equal(0, verExit);
        Assert.True(string.IsNullOrWhiteSpace(verErr), verErr);
        using (JsonDocument verDoc = JsonDocument.Parse(verOut))
        {
            Assert.True(verDoc.RootElement.GetProperty("ok").GetBoolean());
            Assert.Equal(1, verDoc.RootElement.GetProperty("schemaVersion").GetInt32());
            Assert.True(verDoc.RootElement.GetProperty("data").GetProperty("serviceReachable").GetBoolean());
            Assert.False(string.IsNullOrWhiteSpace(verDoc.RootElement.GetProperty("data").GetProperty("serviceVersion").GetString()));
        }

        // 2. settings get & set: user keys work, ui-language invokes shell callback while CLI stays English,
        //    read-only/invalid/unsafe settings rejected cleanly.
        (int langExit, string langOut, string langErr) = await InvokeCliAsync(
            ["settings", "set", "ui-language", "zh-CN", "--json"],
            MakeEnv);
        Assert.Equal(0, langExit);
        Assert.True(string.IsNullOrWhiteSpace(langErr), langErr);
        Assert.Equal("zh-CN", capturedShellUiLanguage);

        // Even after setting UiLanguage = zh-CN, CLI must still request English ("en-US") and get English errors!
        (int nfExit, string nfOut, string nfErr) = await InvokeCliAsync(["sandbox", "get", "sbx-missing-999", "--json"], MakeEnv);
        Assert.Equal(CliExitCodes.NotFound, nfExit);
        Assert.True(string.IsNullOrWhiteSpace(nfOut));
        using (JsonDocument errDoc = JsonDocument.Parse(nfErr))
        {
            Assert.False(errDoc.RootElement.GetProperty("ok").GetBoolean());
            Assert.Equal(IpcErrorCodes.NotFound, errDoc.RootElement.GetProperty("error").GetProperty("code").GetString());
            Assert.Contains("was not found", errDoc.RootElement.GetProperty("error").GetProperty("message").GetString(), StringComparison.OrdinalIgnoreCase);
        }

        // Read-only context-menu-installed rejected with UsageError (2).
        (int roExit, _, string roErr) = await InvokeCliAsync(["settings", "set", "context-menu-installed", "false", "--json"], MakeEnv);
        Assert.Equal(CliExitCodes.UsageError, roExit);
        Assert.Contains("read-only", roErr, StringComparison.OrdinalIgnoreCase);

        // home-file-delivery map-rw rejected with UsageError (2).
        (int rwHomeExit, _, _) = await InvokeCliAsync(["settings", "set", "home-file-delivery", "map-rw"], MakeEnv);
        Assert.Equal(CliExitCodes.UsageError, rwHomeExit);

        // Unsafe data-root C:\Windows rejected with PreconditionFailed (6); ADS stream syntax rejected with UsageError (2).
        (int unsafeRootExit, _, string unsafeRootErr) = await InvokeCliAsync(["settings", "set", "data-root", @"C:\Windows", "--yes", "--json"], MakeEnv);
        Assert.Equal(CliExitCodes.PreconditionFailed, unsafeRootExit);
        Assert.Contains(IpcErrorCodes.SensitivePathBlocked, unsafeRootErr, StringComparison.Ordinal);

        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["settings", "set", "data-root", @"D:\SandvisorData:ads", "--yes"], MakeEnv)).ExitCode);
        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["diagnostics", "export", "--offline", "-o", @"C:\Temp\out.txt:ads.zip"], MakeEnv)).ExitCode);
        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["diagnostics", "export", "--offline", "-o", "C:relative.zip"], MakeEnv)).ExitCode);

        // --version / -V MUST NOT silently execute another command; --args -h / --search -q preserve flag-like values!
        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["sandbox", "delete", "sbx-missing-999", "--yes", "-V", "--json"], MakeEnv)).ExitCode);
        (int verCheckExit, string verCheckOut, _) = await InvokeCliAsync(["--version", "--check-service", "--json"], MakeEnv);
        Assert.Equal(0, verCheckExit);
        Assert.Contains("\"serviceReachable\": true", verCheckOut, StringComparison.Ordinal);

        // User default settings affect subsequent sandbox create defaults!
        int expectedDefaultCpu = Math.Min(2, Environment.ProcessorCount);
        (int cpuSetExit, _, _) = await InvokeCliAsync(["settings", "set", "default-cpu", expectedDefaultCpu.ToString(CultureInfo.InvariantCulture)], MakeEnv);
        Assert.Equal(0, cpuSetExit);
        (int netSetExit, _, _) = await InvokeCliAsync(["settings", "set", "default-network", "air-gapped"], MakeEnv);
        Assert.Equal(0, netSetExit);

        // Setting default-vpn-adapter synchronizes DefaultCustomNetworkProfile.Mode = VpnTunnel.
        // For non-admin callers, writes stay isolated in UserSettings[callerSid] without mutating machine-wide defaults;
        // when running elevated (e.g., on CI runners), admin writes update machine-wide Settings directly.
        (int vpnSetExit, _, _) = await InvokeCliAsync(["settings", "set", "default-vpn-adapter", "WireGuard0"], MakeEnv);
        Assert.Equal(0, vpnSetExit);
        SandvisorStateDocument afterVpnState = await fixture.ConfigStore.GetStateAsync(ct);
        NetworkIsolationMode expectedGlobalDefaultMode = ProcessTokenHelper.IsCurrentProcessElevatedAdmin()
            ? NetworkIsolationMode.VpnTunnel
            : NetworkIsolationMode.InternetOnly;
        Assert.Equal(expectedGlobalDefaultMode, afterVpnState.Settings.DefaultNetworkMode);
        SandvisorGlobalSettings afterVpnSettings = afterVpnState.GetEffectiveSettingsForUser(ProcessTokenHelper.GetCurrentUserSid());
        Assert.Equal(NetworkIsolationMode.VpnTunnel, afterVpnSettings.DefaultNetworkMode);
        Assert.Equal(NetworkIsolationMode.VpnTunnel, afterVpnSettings.DefaultCustomNetworkProfile?.Mode);
        Assert.Equal("WireGuard0", afterVpnSettings.DefaultCustomNetworkProfile?.VpnAdapterName);

        // Restore default-network to air-gapped before sandbox create test.
        Assert.Equal(0, (await InvokeCliAsync(["settings", "set", "default-network", "air-gapped"], MakeEnv)).ExitCode);

        // Performance & Windows Security settings keys expose accurate defaults and per-user mutability via CLI.
        (int winSecGetExit, string winSecGetOut, _) = await InvokeCliAsync(["settings", "get", "default-disable-windows-security", "--json"], MakeEnv);
        Assert.Equal(0, winSecGetExit);
        Assert.Contains("\"value\": \"true\"", winSecGetOut, StringComparison.Ordinal);

        (int trimGetExit, string trimGetOut, _) = await InvokeCliAsync(["settings", "get", "template-trim-background-services", "--json"], MakeEnv);
        Assert.Equal(0, trimGetExit);
        Assert.Contains("\"value\": \"true\"", trimGetOut, StringComparison.Ordinal);

        (int sacGetExit, string sacGetOut, _) = await InvokeCliAsync(["settings", "get", "template-disable-smart-app-control", "--json"], MakeEnv);
        Assert.Equal(0, sacGetExit);
        Assert.Contains("\"value\": \"true\"", sacGetOut, StringComparison.Ordinal);

        (int usernameGetExit, string usernameGetOut, _) = await InvokeCliAsync(["settings", "get", "template-username", "--json"], MakeEnv);
        Assert.Equal(0, usernameGetExit);
        Assert.Contains("\"value\": \"admin\"", usernameGetOut, StringComparison.Ordinal);

        (int usernameSetExit, _, string usernameSetErr) = await InvokeCliAsync(["settings", "set", "template-username", "Administrator"], MakeEnv);
        Assert.Equal(CliExitCodes.UsageError, usernameSetExit);
        Assert.Contains("template-username", usernameSetErr, StringComparison.Ordinal);

        (int winSecSetOffExit, _, string winSecSetOffErr) = await InvokeCliAsync(["settings", "set", "default-disable-windows-security", "false"], MakeEnv);
        Assert.Equal(0, winSecSetOffExit);
        Assert.True(string.IsNullOrWhiteSpace(winSecSetOffErr), winSecSetOffErr);
        SandvisorStateDocument afterWinSecState = await fixture.ConfigStore.GetStateAsync(ct);
        Assert.False(afterWinSecState.GetEffectiveSettingsForUser(ProcessTokenHelper.GetCurrentUserSid()).DefaultDisableWindowsSecurity);
        Assert.Equal(0, (await InvokeCliAsync(["settings", "set", "default-disable-windows-security", "true"], MakeEnv)).ExitCode);

        // 3. sandbox create inherits state.Settings defaults (cpu, network=air-gapped) and supports name resolution.
        (int createExit, string createOut, string createErr) = await InvokeCliAsync(
            ["sandbox", "create", "--name", "Work", "--template", "Dev Template", "--json"],
            MakeEnv);
        Assert.Equal(0, createExit);
        Assert.True(string.IsNullOrWhiteSpace(createErr), createErr);

        string workSandboxId;
        using (JsonDocument createDoc = JsonDocument.Parse(createOut))
        {
            JsonElement sb = createDoc.RootElement.GetProperty("data").GetProperty("sandbox");
            workSandboxId = sb.GetProperty("id").GetString()!;
            Assert.Equal("Work", sb.GetProperty("name").GetString());
            Assert.Equal(expectedDefaultCpu, sb.GetProperty("resources").GetProperty("processorCount").GetInt32());
            Assert.Equal("AirGapped", sb.GetProperty("network").GetProperty("mode").GetString());
        }

        // Single-word name lookup: 'stop Work' resolves to workSandboxId (NOT treated as a canonical ID no-op).
        (int stopWorkExit, _, string stopWorkErr) = await InvokeCliAsync(["stop", "Work", "--json"], MakeEnv);
        Assert.Equal(0, stopWorkExit);
        Assert.True(string.IsNullOrWhiteSpace(stopWorkErr), stopWorkErr);

        // Unknown single-word name returns NotFound (4) rather than succeeding as a no-op!
        (int stopMissingExit, _, _) = await InvokeCliAsync(["stop", "NonExistentBox", "--json"], MakeEnv);
        Assert.Equal(CliExitCodes.NotFound, stopMissingExit);

        // sandbox share add / list / remove
        (int shareAddExit, string shareAddOut, string shareAddErr) = await InvokeCliAsync(
            ["sandbox", "share", "add", "Work", "--host", shareDir, "--mode", "ro", "--json"],
            MakeEnv);
        Assert.Equal(0, shareAddExit);
        Assert.True(string.IsNullOrWhiteSpace(shareAddErr), shareAddErr);
        Assert.Contains(shareDir.Replace("\\", "\\\\", StringComparison.Ordinal), shareAddOut, StringComparison.OrdinalIgnoreCase);

        (int shareListExit, string shareListOut, _) = await InvokeCliAsync(["sandbox", "share", "list", "Work", "--json"], MakeEnv);
        Assert.Equal(0, shareListExit);
        Assert.Contains("profileShares", shareListOut, StringComparison.Ordinal);

        (int shareRmExit, _, _) = await InvokeCliAsync(["sandbox", "share", "remove", "Work", shareDir], MakeEnv);
        Assert.Equal(0, shareRmExit);

        // 4. Snapshot CRUD with name resolution for both sandbox and snapshot.
        (int snapCreateExit, string snapCreateOut, string snapCreateErr) = await InvokeCliAsync(
            ["snapshot", "create", "Work", "--name", "CleanState", "--json"],
            MakeEnv);
        Assert.Equal(0, snapCreateExit);
        Assert.True(string.IsNullOrWhiteSpace(snapCreateErr), snapCreateErr);
        Assert.Contains("CleanState", snapCreateOut, StringComparison.Ordinal);

        (int snapListExit, string snapListOut, _) = await InvokeCliAsync(["snapshot", "list", "Work", "--json"], MakeEnv);
        Assert.Equal(0, snapListExit);
        Assert.Contains("CleanState", snapListOut, StringComparison.Ordinal);

        // Delete snapshot requires --yes in non-interactive mode (exit 2), succeeds with --yes.
        (int snapNoYesExit, _, _) = await InvokeCliAsync(["snapshot", "delete", "Work", "CleanState"], MakeEnv);
        Assert.Equal(CliExitCodes.UsageError, snapNoYesExit);

        (int snapDelExit, _, _) = await InvokeCliAsync(["snapshot", "delete", "Work", "CleanState", "--yes", "--json"], MakeEnv);
        Assert.Equal(0, snapDelExit);

        // 5. Network commands: adapters, vpn-adapters, ACL validation, non-StandardNat warning.
        Assert.Equal(0, (await InvokeCliAsync(["network", "adapters", "--json"], MakeEnv)).ExitCode);
        Assert.Equal(0, (await InvokeCliAsync(["network", "vpn-adapters", "--up-only", "--json"], MakeEnv)).ExitCode);

        // Invalid CIDR/port rejected upfront with exit 2.
        (int badAclExit, _, _) = await InvokeCliAsync(
            ["network", "acl", "add", "Work", "--address", "not-an-ip", "--protocol", "tcp", "--ports", "80"],
            MakeEnv);
        Assert.Equal(CliExitCodes.UsageError, badAclExit);

        // Adding ACL while mode is air-gapped succeeds and emits a clear warning.
        (int aclWarnExit, string aclWarnOut, _) = await InvokeCliAsync(
            ["network", "acl", "add", "Work", "--address", "192.168.10.0/24", "--protocol", "tcp", "--ports", "8080", "--description", "Proxy", "--json"],
            MakeEnv);
        Assert.Equal(0, aclWarnExit);
        Assert.Contains("standard-nat", aclWarnOut, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("warnings", aclWarnOut, StringComparison.Ordinal);

        Assert.Equal(0, (await InvokeCliAsync(["network", "set", "Work", "--mode", "standard-nat", "--json"], MakeEnv)).ExitCode);

        // 6. Telemetry summary + query with Split(':', 3) Windows path filter, ppid/key sort aliases, page-size cap, and stripped icons.
        SeedTelemetryDatabase(dataRoot, workSandboxId, "Work");

        (int sumExit, string sumOut, _) = await InvokeCliAsync(["telemetry", "summary", "Work", "--json"], MakeEnv);
        Assert.Equal(0, sumExit);
        using (JsonDocument sumDoc = JsonDocument.Parse(sumOut))
        {
            JsonElement data = sumDoc.RootElement.GetProperty("data");
            Assert.Equal(2, data.GetProperty("processCount").GetInt32());
            Assert.Equal(1, data.GetProperty("fileCount").GetInt32());
            Assert.False(data.TryGetProperty("graphProcesses", out _), "Graph arrays must be omitted unless --include-graph.");
            Assert.False(data.TryGetProperty("processIconsBase64", out _), "Icons must be omitted unless --include-icons.");
        }

        // Split(':', 3) preserves Windows drive colons in values, and sort aliases 'ppid' / 'key' work.
        (int qProcExit, string qProcOut, string qProcErr) = await InvokeCliAsync(
            ["telemetry", "query", "Work", "--tab", "processes", "--filter", @"path:contains:C:\Tools\sample.exe", "--sort", "ppid", "--json"],
            MakeEnv);
        Assert.Equal(0, qProcExit);
        Assert.True(string.IsNullOrWhiteSpace(qProcErr), qProcErr);
        using (JsonDocument qpDoc = JsonDocument.Parse(qProcOut))
        {
            Assert.Equal(1, qpDoc.RootElement.GetProperty("data").GetProperty("totalCount").GetInt32());
            Assert.False(qpDoc.RootElement.GetProperty("data").TryGetProperty("processIconsBase64", out _));
        }

        (int qRegExit, _, _) = await InvokeCliAsync(
            ["telemetry", "query", "Work", "--tab", "registry", "--sort", "key", "--json"],
            MakeEnv);
        Assert.Equal(0, qRegExit);

        // Page-size cap > 200 on files rejected with UsageError (2), while <= 500 on processes allowed.
        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["telemetry", "query", "Work", "--tab", "files", "--page-size", "201"], MakeEnv)).ExitCode);
        Assert.Equal(0, (await InvokeCliAsync(["telemetry", "query", "Work", "--tab", "processes", "--page-size", "500", "--json"], MakeEnv)).ExitCode);

        // Invalid filter field rejected with UsageError (2).
        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["telemetry", "query", "Work", "--tab", "files", "--filter", "bogusfield:eq:1"], MakeEnv)).ExitCode);

        // 7. Verify zero DPAPI/credential leakage across status, sandbox, template, and image commands.
        (int stExit, string stOut, _) = await InvokeCliAsync(["status", "--json"], MakeEnv);
        (int tplExit, string tplOut, _) = await InvokeCliAsync(["template", "list", "--json"], MakeEnv);
        (int imgExit, string imgOut, _) = await InvokeCliAsync(["image", "list", "--json"], MakeEnv);
        (int sbListExit, string sbListOut, _) = await InvokeCliAsync(["sandbox", "list", "--json"], MakeEnv);
        Assert.Equal(0, stExit);
        Assert.Equal(0, tplExit);
        Assert.Equal(0, imgExit);
        Assert.Equal(0, sbListExit);

        string combinedJson = stOut + tplOut + imgOut + sbListOut;
        Assert.DoesNotContain(BaseSecretMarker, combinedJson, StringComparison.Ordinal);
        Assert.DoesNotContain(TemplateSecretMarker, combinedJson, StringComparison.Ordinal);
        Assert.DoesNotContain("protectedPasswordBase64", combinedJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("diagnosticRedactionKey", combinedJson, StringComparison.OrdinalIgnoreCase);

        // 8. Activity list & host doctor / prerequisites succeed cleanly.
        (int actListExit, string actListOut, _) = await InvokeCliAsync(["activity", "list", "--limit", "5", "--json"], MakeEnv);
        Assert.Equal(0, actListExit);
        Assert.Contains("\"hasMore\"", actListOut, StringComparison.Ordinal);

        // Verify --after 0 returns ascending IDs (forward drain, not descending newest-first).
        (int afterZeroExit, string afterZeroOut, _) = await InvokeCliAsync(["activity", "list", "--after", "0", "--limit", "2", "--json"], MakeEnv);
        Assert.Equal(0, afterZeroExit);
        using (JsonDocument afterZeroDoc = JsonDocument.Parse(afterZeroOut))
        {
            JsonElement entries = afterZeroDoc.RootElement.GetProperty("data").GetProperty("entries");
            Assert.Equal(2, entries.GetArrayLength());
            Assert.True(entries[0].GetProperty("id").GetInt64() < entries[1].GetProperty("id").GetInt64());
        }

        // Verify Page 1 with pinned active operations >= --limit preserves a non-null nextBeforeId cursor and sets hasMore=true.
        string callerSid = ProcessTokenHelper.GetCurrentUserSid();
        long activeOp1 = fixture.Orchestrator.ActivityLog.StartOperation(ActivityCategory.Sandbox, "Active Op 1", ownerSid: callerSid);
        long activeOp2 = fixture.Orchestrator.ActivityLog.StartOperation(ActivityCategory.Sandbox, "Active Op 2", ownerSid: callerSid);
        try
        {
            (int pinnedExit, string pinnedOut, _) = await InvokeCliAsync(["activity", "list", "--limit", "2", "--json"], MakeEnv);
            Assert.Equal(0, pinnedExit);
            using JsonDocument pinnedDoc = JsonDocument.Parse(pinnedOut);
            JsonElement pinnedData = pinnedDoc.RootElement.GetProperty("data");
            Assert.True(pinnedData.GetProperty("hasMore").GetBoolean());
            Assert.Equal(JsonValueKind.Number, pinnedData.GetProperty("nextBeforeId").ValueKind);
            Assert.Equal(JsonValueKind.Number, pinnedData.GetProperty("nextBeforeTimestampUtcMs").ValueKind);
        }
        finally
        {
            fixture.Orchestrator.ActivityLog.CompleteOperation(activeOp1, ActivitySeverity.Success);
            fixture.Orchestrator.ActivityLog.CompleteOperation(activeOp2, ActivitySeverity.Success);
        }

        // Reject mutually exclusive --after + --before and out-of-range --limit > 200.
        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["activity", "list", "--after", "1", "--before", "2"], MakeEnv)).ExitCode);
        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["activity", "list", "--limit", "201"], MakeEnv)).ExitCode);

        // Settings get exposes max-activity-mb (default 1024).
        (int maxActExit, string maxActOut, _) = await InvokeCliAsync(["settings", "get", "max-activity-mb", "--json"], MakeEnv);
        Assert.Equal(0, maxActExit);
        Assert.Contains("\"value\": \"1024\"", maxActOut, StringComparison.Ordinal);

        Assert.Equal(0, (await InvokeCliAsync(["host", "prerequisites", "--json"], MakeEnv)).ExitCode);
        Assert.Equal(0, (await InvokeCliAsync(["host", "doctor", "--json"], MakeEnv)).ExitCode);

        // 9. Delete sandbox with --yes succeeds.
        Assert.Equal(0, (await InvokeCliAsync(["sandbox", "delete", "Work", "--yes", "--json"], MakeEnv)).ExitCode);
    }

    [Fact]
    public async Task RunningEphemeralLiveUpdateGuardsAndLaunchValidationAsync()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string dataRoot = Path.Combine(_tempRoot, "live-guard-data");
        string pipeName = $"Sandvisor.CliLiveGuard.{Guid.NewGuid():N}";
        await using RealCliServiceFixture fixture = await CreateRealServiceFixtureAsync(dataRoot, pipeName, ct);

        BaseImageRecord baseImage = await fixture.SeedBaseImageAsync("base-live-01", "Win11 Base", "SECRET_BASE", ct);
        SoftwareTemplateRecord template = await fixture.SeedSealedTemplateAsync("tpl-live-01", "Base Tpl", baseImage.Id, "SECRET_TPL", ct);

        string currentUserSid = ProcessTokenHelper.GetCurrentUserSid();
        string ephVhdx = Path.Combine(dataRoot, "sandboxes", "eph-live-01.vhdx");
        Directory.CreateDirectory(Path.GetDirectoryName(ephVhdx)!);
        await File.WriteAllBytesAsync(ephVhdx, [0x01], ct);

        var loopTunnel = new LoopbackHvSocketTunnel(static _ => Task.FromResult<Stream>(new MemoryStream()), authorizedUserSid: currentUserSid);
        _ = loopTunnel.Start();
        var runningEphemeral = new ActiveSandboxSession(
            sandboxId: "eph-live-01",
            computeSystemId: Guid.NewGuid().ToString("D"),
            runtimeVmId: Guid.Empty,
            name: "Quick Ephemeral",
            templateId: template.Id,
            lifecycleMode: LifecycleMode.Ephemeral,
            vhdxPath: ephVhdx,
            vmgsPath: Path.ChangeExtension(ephVhdx, ".vmgs"),
            systemHandle: new SafeHcsSystemHandle(),
            rdpTunnel: loopTunnel,
            networkEndpoint: null,
            effectiveNetwork: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            borderAccentHex: "#0066CC",
            guestUsername: SandvisorConstants.DefaultGuestUsername,
            protectedPasswordBase64: "RUNNING_EPH_RDP_SECRET_NO_LEAK",
            ownerSid: currentUserSid,
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false,
            canSaveVmState: false,
            initialProfileMounts: null,
            initialExtraShares: null,
            initialState: SandboxInstanceState.Running,
            startedAtUtc: DateTimeOffset.UtcNow);
        fixture.Orchestrator.RegisterRunningSessionForTesting(runningEphemeral);

        CliRuntimeEnvironment MakeEnv(StringWriter stdout, StringWriter stderr, bool interactive = false) => new(
            pipeName: pipeName,
            stdout: stdout,
            stderr: stderr,
            isInteractiveOverride: interactive,
            isElevatedOverride: false,
            sessionIdOverride: 1,
            userProfileDirectory: Path.Combine(_tempRoot, "profile-live"),
            currentDirectory: _tempRoot,
            getEnvironmentVariable: static _ => null);

        // 1. Running ephemeral sandbox status must NOT leak ProtectedPasswordBase64.
        (int stExit, string stOut, _) = await InvokeCliAsync(["status", "--json"], (o, e) => MakeEnv(o, e));
        Assert.Equal(0, stExit);
        Assert.DoesNotContain("RUNNING_EPH_RDP_SECRET_NO_LEAK", stOut, StringComparison.Ordinal);

        // 2. Updating restart-only fields (--cpu) on a running ephemeral sandbox fails with PreconditionFailed (6).
        //    Use 1 vCPU so the argument stays within Environment.ProcessorCount on small CI runners (e.g. 4-vCPU windows-latest).
        (int cpuUpdateExit, _, string cpuUpdateErr) = await InvokeCliAsync(
            ["sandbox", "update", "eph-live-01", "--cpu", "1", "--json"],
            (o, e) => MakeEnv(o, e));
        Assert.Equal(CliExitCodes.PreconditionFailed, cpuUpdateExit);
        Assert.Contains(IpcErrorCodes.PreconditionFailed, cpuUpdateErr, StringComparison.Ordinal);

        // 3. Incompatible live network switch (air-gapped -> standard-nat) AND non-live ACL add on AirGapped running ephemeral fail with PreconditionFailed (6).
        (int badNetExit, _, _) = await InvokeCliAsync(
            ["network", "set", "eph-live-01", "--mode", "standard-nat", "--json"],
            (o, e) => MakeEnv(o, e));
        Assert.Equal(CliExitCodes.PreconditionFailed, badNetExit);

        (int ephAclExit, _, string ephAclErr) = await InvokeCliAsync(
            ["network", "acl", "add", "eph-live-01", "--address", "10.0.0.1", "--protocol", "tcp", "--json"],
            (o, e) => MakeEnv(o, e));
        Assert.Equal(CliExitCodes.PreconditionFailed, ephAclExit);
        Assert.Contains(IpcErrorCodes.PreconditionFailed, ephAclErr, StringComparison.Ordinal);

        // 4. run validation: --gpu specific requires --gpu-device; --sandbox rejects --mode/--template/--gpu/--clipboard/--monitoring.
        string sampleFile = Path.Combine(_tempRoot, "demo.txt");
        await File.WriteAllTextAsync(sampleFile, "hello", ct);

        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["run", "--gpu", "specific", sampleFile], (o, e) => MakeEnv(o, e))).ExitCode);
        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["run", "--sandbox", "eph-live-01", "--mode", "persistent"], (o, e) => MakeEnv(o, e))).ExitCode);
        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["run", "--sandbox", "eph-live-01", "--template", "tpl-live-01"], (o, e) => MakeEnv(o, e))).ExitCode);
        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["run", "--sandbox", "eph-live-01", "--gpu", "default"], (o, e) => MakeEnv(o, e))).ExitCode);
        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["run", "--sandbox", "eph-live-01", "--clipboard", "bidirectional"], (o, e) => MakeEnv(o, e))).ExitCode);
        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["run", "--sandbox", "eph-live-01", "--monitoring"], (o, e) => MakeEnv(o, e))).ExitCode);

        // 5. host restart ALWAYS requires explicit --yes even in interactive terminal!
        (int restartNoYesExit, _, string restartNoYesErr) = await InvokeCliAsync(
            ["host", "restart", "--json"],
            (o, e) => MakeEnv(o, e, interactive: true));
        Assert.Equal(CliExitCodes.UsageError, restartNoYesExit);
        Assert.Contains("ConfirmationRequired", restartNoYesErr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CliUacElevationLeaseRevocationAndConfirmationBoundariesAsync()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string currentUserSidString = ProcessTokenHelper.GetCurrentUserSid();
        var currentUserSid = new SecurityIdentifier(currentUserSidString);

        // 1. Non-interactive mode fails immediately with exit 5 WITHOUT invoking ElevationRequester.
        string pipeNonInteractive = $"Sandvisor.CliUac.NonInt.{Guid.NewGuid():N}";
        int uacCallsNonInt = 0;
        (int nonIntExit, _, string nonIntErr) = await InvokeCliWithScriptedPipeAsync(
            pipeNonInteractive,
            currentUserSid,
            expectedRequests: 1,
            (req, _) => new IpcResponse(req.RequestId, Success: false, ErrorMessage: "Admin required.", ErrorCode: IpcErrorCodes.ElevationRequired),
            ["activity", "clear", "--yes", "--json"],
            (o, e) => new CliRuntimeEnvironment(
                pipeName: pipeNonInteractive,
                stdout: o,
                stderr: e,
                isInteractiveOverride: false,
                isElevatedOverride: false,
                sessionIdOverride: 1,
                getEnvironmentVariable: static _ => null,
                elevationRequester: (_, _) =>
                {
                    Interlocked.Increment(ref uacCallsNonInt);
                    return Task.FromResult(new ElevationRequestResult(ElevationRequestStatus.Granted));
                }),
            ct);
        Assert.Equal(CliExitCodes.AccessDenied, nonIntExit);
        Assert.Equal(0, uacCallsNonInt);
        Assert.Contains(IpcErrorCodes.ElevationRequired, nonIntErr, StringComparison.Ordinal);

        // 1b. Interactive terminal + --json (e.g., AI agent in ConPTY) MUST ALSO fail fast with exit 5 without popping UAC!
        string pipeInteractiveJson = $"Sandvisor.CliUac.IntJson.{Guid.NewGuid():N}";
        int uacCallsInteractiveJson = 0;
        (int intJsonExit, _, string intJsonErr) = await InvokeCliWithScriptedPipeAsync(
            pipeInteractiveJson,
            currentUserSid,
            expectedRequests: 1,
            (req, _) => new IpcResponse(req.RequestId, Success: false, ErrorMessage: "Admin required.", ErrorCode: IpcErrorCodes.ElevationRequired),
            ["activity", "clear", "--yes", "--json"],
            (o, e) => new CliRuntimeEnvironment(
                pipeName: pipeInteractiveJson,
                stdout: o,
                stderr: e,
                isInteractiveOverride: true,
                isElevatedOverride: false,
                sessionIdOverride: 1,
                getEnvironmentVariable: static _ => null,
                elevationRequester: (_, _) =>
                {
                    Interlocked.Increment(ref uacCallsInteractiveJson);
                    return Task.FromResult(new ElevationRequestResult(ElevationRequestStatus.Granted));
                }),
            ct);
        Assert.Equal(CliExitCodes.AccessDenied, intJsonExit);
        Assert.Equal(0, uacCallsInteractiveJson);
        Assert.Contains(IpcErrorCodes.ElevationRequired, intJsonErr, StringComparison.Ordinal);

        // 1c. Cross-user hidden sandbox 'network acl add' MUST elevate & re-fetch GetStatus BEFORE RMW so existing mode & rules are preserved!
        string pipeHiddenAcl = $"Sandvisor.CliUac.HiddenAcl.{Guid.NewGuid():N}";
        bool hiddenAclElevated = false;
        NetworkProfileConfig? observedUpdatedNet = null;
        var existingRule = new NetworkWhitelistRule("acl-keep", "Existing", "10.0.0.1/32", "TCP", "443");
        var hiddenProfile = new SandboxProfile(
            Id: "sbx-other-user",
            Name: "Other User Box",
            TemplateId: "tpl-1",
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: @"C:\fake\active.vhdx",
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped, WhitelistRules: [existingRule]),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: false,
            CreatedAtUtc: DateTimeOffset.UtcNow,
            LastUsedAtUtc: DateTimeOffset.UtcNow,
            OwnerSid: "S-1-5-21-999-999-999-1002");

        (int hiddenAclExit, _, _) = await InvokeCliWithScriptedPipeAsync(
            pipeHiddenAcl,
            currentUserSid,
            expectedRequests: 4, // GetStatus (unprivileged) -> GetStatus (elevated) -> UpdateNetworkAcl -> RevokeAdminSession
            (req, _) =>
            {
                if (req.Command == IpcCommandNames.GetStatus)
                {
                    return new IpcResponse(
                        req.RequestId,
                        Success: true,
                        HasAdminAccess: hiddenAclElevated,
                        HasOtherUsersResources: !hiddenAclElevated,
                        State: new SandvisorStateDocument(
                            4,
                            new SandvisorGlobalSettings(SandvisorConstants.DefaultDataRoot),
                            [],
                            [],
                            hiddenAclElevated ? [hiddenProfile] : []));
                }

                if (req.Command == IpcCommandNames.UpdateNetworkAcl)
                {
                    observedUpdatedNet = req.UpdateNetworkAcl?.Network;
                    return new IpcResponse(
                        req.RequestId,
                        Success: true,
                        Sandbox: hiddenProfile with { Network = req.UpdateNetworkAcl!.Network });
                }

                return new IpcResponse(req.RequestId, Success: true);
            },
            ["network", "acl", "add", "sbx-other-user", "--address", "192.168.1.0/24", "--protocol", "tcp", "--ports", "80", "--elevate", "--json"],
            (o, e) => new CliRuntimeEnvironment(
                pipeName: pipeHiddenAcl,
                stdout: o,
                stderr: e,
                isInteractiveOverride: false,
                isElevatedOverride: false,
                sessionIdOverride: 1,
                getEnvironmentVariable: static _ => null,
                elevationRequester: (_, _) =>
                {
                    hiddenAclElevated = true;
                    return Task.FromResult(new ElevationRequestResult(ElevationRequestStatus.Granted));
                }),
            ct);
        Assert.Equal(0, hiddenAclExit);
        Assert.NotNull(observedUpdatedNet);
        Assert.Equal(NetworkIsolationMode.AirGapped, observedUpdatedNet.Mode);
        Assert.Equal(2, observedUpdatedNet.WhitelistRules?.Count);
        Assert.Contains(observedUpdatedNet.WhitelistRules!, r => r.Id == "acl-keep");

        // 1d. Direct commands ('stop "Other User Box" --elevate') elevate to resolve another user's sandbox by display name!
        string pipeHiddenNameStop = $"Sandvisor.CliUac.HiddenNameStop.{Guid.NewGuid():N}";
        bool hiddenStopElevated = false;
        string? observedStoppedId = null;
        (int hiddenStopExit, _, _) = await InvokeCliWithScriptedPipeAsync(
            pipeHiddenNameStop,
            currentUserSid,
            expectedRequests: 4, // GetStatus (unprivileged) -> GetStatus (elevated) -> StopSandbox -> RevokeAdminSession
            (req, _) =>
            {
                if (req.Command == IpcCommandNames.GetStatus)
                {
                    return new IpcResponse(
                        req.RequestId,
                        Success: true,
                        HasAdminAccess: hiddenStopElevated,
                        HasOtherUsersResources: !hiddenStopElevated,
                        State: new SandvisorStateDocument(
                            4,
                            new SandvisorGlobalSettings(SandvisorConstants.DefaultDataRoot),
                            [],
                            [],
                            hiddenStopElevated ? [hiddenProfile] : []));
                }

                if (req.Command == IpcCommandNames.StopSandbox)
                {
                    observedStoppedId = req.SandboxId;
                    return new IpcResponse(req.RequestId, Success: true);
                }

                return new IpcResponse(req.RequestId, Success: true);
            },
            ["stop", "Other User Box", "--elevate", "--json"],
            (o, e) => new CliRuntimeEnvironment(
                pipeName: pipeHiddenNameStop,
                stdout: o,
                stderr: e,
                isInteractiveOverride: false,
                isElevatedOverride: false,
                sessionIdOverride: 1,
                getEnvironmentVariable: static _ => null,
                elevationRequester: (_, _) =>
                {
                    hiddenStopElevated = true;
                    return Task.FromResult(new ElevationRequestResult(ElevationRequestStatus.Granted));
                }),
            ct);
        Assert.Equal(0, hiddenStopExit);
        Assert.Equal("sbx-other-user", observedStoppedId);

        // 1e. 'settings set template-username' sends the trimmed name and leaves every other setting untouched.
        string pipeUsername = $"Sandvisor.CliSettings.Username.{Guid.NewGuid():N}";
        var settingsBefore = new SandvisorGlobalSettings(SandvisorConstants.DefaultDataRoot);
        SandvisorGlobalSettings? observedSettings = null;
        (int usernameExit, string usernameOut, string usernameErr) = await InvokeCliWithScriptedPipeAsync(
            pipeUsername,
            currentUserSid,
            expectedRequests: 2, // GetStatus -> UpdateSettings
            (req, _) =>
            {
                observedSettings = req.Settings ?? observedSettings;
                return new IpcResponse(
                    req.RequestId,
                    Success: true,
                    HasAdminAccess: true,
                    State: new SandvisorStateDocument(4, req.Settings ?? settingsBefore, [], [], []));
            },
            ["settings", "set", "template-username", " Casey.dev-01 ", "--json"],
            (o, e) => new CliRuntimeEnvironment(
                pipeName: pipeUsername,
                stdout: o,
                stderr: e,
                isInteractiveOverride: false,
                isElevatedOverride: true,
                sessionIdOverride: 1,
                getEnvironmentVariable: static _ => null,
                writeHostProxySettings: static _ => { }),
            ct);
        Assert.Equal(0, usernameExit);
        Assert.True(string.IsNullOrWhiteSpace(usernameErr), usernameErr);
        Assert.Equal(settingsBefore with { TemplateGuestUsername = "Casey.dev-01" }, observedSettings);
        Assert.Contains("\"Casey.dev-01\"", usernameOut, StringComparison.Ordinal);

        // 2. --elevate triggers UAC requester -> retries command -> ALWAYS sends RevokeAdminSession on exit!
        string pipeElevate = $"Sandvisor.CliUac.Elevate.{Guid.NewGuid():N}";
        var receivedCommands = new List<string>();
        bool leaseGranted = false;
        (int elevExit, string elevOut, string elevErr) = await InvokeCliWithScriptedPipeAsync(
            pipeElevate,
            currentUserSid,
            expectedRequests: 3, // ClearActivityLog (denied) -> ClearActivityLog (succeeded) -> RevokeAdminSession
            (req, _) =>
            {
                receivedCommands.Add(req.Command);
                if (req.Command == IpcCommandNames.RevokeAdminSession)
                {
                    leaseGranted = false;
                    return new IpcResponse(req.RequestId, Success: true);
                }

                if (!leaseGranted)
                {
                    return new IpcResponse(req.RequestId, Success: false, ErrorMessage: "Admin required.", ErrorCode: IpcErrorCodes.ElevationRequired);
                }

                return new IpcResponse(req.RequestId, Success: true, HasAdminAccess: true, ActivityEntries: []);
            },
            ["activity", "clear", "--yes", "--elevate", "--json"],
            (o, e) => new CliRuntimeEnvironment(
                pipeName: pipeElevate,
                stdout: o,
                stderr: e,
                isInteractiveOverride: false,
                isElevatedOverride: false,
                sessionIdOverride: 1,
                getEnvironmentVariable: static _ => null,
                elevationRequester: (_, _) =>
                {
                    leaseGranted = true;
                    return Task.FromResult(new ElevationRequestResult(ElevationRequestStatus.Granted));
                }),
            ct);
        Assert.Equal(0, elevExit);
        Assert.True(string.IsNullOrWhiteSpace(elevErr), elevErr);
        Assert.Contains("\"cleared\": true", elevOut, StringComparison.Ordinal);
        Assert.Equal([IpcCommandNames.ClearActivityLog, IpcCommandNames.ClearActivityLog, IpcCommandNames.RevokeAdminSession], receivedCommands);

        // 3. template create --wait revokes CLI admin lease BEFORE entering the GetTemplateBuildProgress poll loop!
        string pipeWait = $"Sandvisor.CliUac.Wait.{Guid.NewGuid():N}";
        var waitCommands = new List<string>();
        bool waitLeaseActive = false;
        (int waitExit, string waitOut, _) = await InvokeCliWithScriptedPipeAsync(
            pipeWait,
            currentUserSid,
            expectedRequests: 5, // CreateTemplate(denied) -> CreateTemplate(ok) -> RevokeAdminSession -> GetTemplateBuildProgress(completed) -> GetStatus
            (req, _) =>
            {
                waitCommands.Add(req.Command);
                if (req.Command == IpcCommandNames.CreateTemplate)
                {
                    if (!waitLeaseActive)
                    {
                        return new IpcResponse(req.RequestId, Success: false, ErrorCode: IpcErrorCodes.ElevationRequired);
                    }

                    return new IpcResponse(
                        req.RequestId,
                        Success: true,
                        TemplateBuildProgress: new BuildProgressInfo("op-tpl-1", "Starting", 10, IsCompleted: false, TargetId: "tpl-new"));
                }

                if (req.Command == IpcCommandNames.RevokeAdminSession)
                {
                    waitLeaseActive = false;
                    return new IpcResponse(req.RequestId, Success: true);
                }

                if (req.Command == IpcCommandNames.GetTemplateBuildProgress)
                {
                    // Lease MUST already have been revoked before polling started!
                    Assert.False(waitLeaseActive);
                    return new IpcResponse(
                        req.RequestId,
                        Success: true,
                        TemplateBuildProgress: new BuildProgressInfo("op-tpl-1", "Done", 100, IsCompleted: true, TargetId: "tpl-new"));
                }

                return new IpcResponse(
                    req.RequestId,
                    Success: true,
                    State: new SandvisorStateDocument(
                        4,
                        new SandvisorGlobalSettings(SandvisorConstants.DefaultDataRoot),
                        [],
                        [new SoftwareTemplateRecord("tpl-new", "MyTpl", "", "base-0123456789ab", @"C:\tpl.vhdx", [], true, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow)],
                        []));
            },
            ["template", "create", "--name", "MyTpl", "--base-image", "base-0123456789ab", "--wait", "--elevate", "--json"],
            (o, e) => new CliRuntimeEnvironment(
                pipeName: pipeWait,
                stdout: o,
                stderr: e,
                isInteractiveOverride: false,
                isElevatedOverride: false,
                sessionIdOverride: 1,
                getEnvironmentVariable: static _ => null,
                elevationRequester: (_, _) =>
                {
                    waitLeaseActive = true;
                    return Task.FromResult(new ElevationRequestResult(ElevationRequestStatus.Granted));
                }),
            ct);
        Assert.Equal(0, waitExit);
        Assert.Contains("tpl-new", waitOut, StringComparison.Ordinal);
        Assert.Equal(
            [
                IpcCommandNames.CreateTemplate,
                IpcCommandNames.CreateTemplate,
                IpcCommandNames.RevokeAdminSession,
                IpcCommandNames.GetTemplateBuildProgress,
                IpcCommandNames.GetStatus,
            ],
            waitCommands);

        // 4. UAC cancellation returns exit 5 with ElevationCancelled.
        string pipeCancel = $"Sandvisor.CliUac.Cancel.{Guid.NewGuid():N}";
        (int cancelExit, _, string cancelErr) = await InvokeCliWithScriptedPipeAsync(
            pipeCancel,
            currentUserSid,
            expectedRequests: 1,
            (req, _) => new IpcResponse(req.RequestId, Success: false, ErrorCode: IpcErrorCodes.ElevationRequired),
            ["activity", "clear", "--yes", "--elevate", "--json"],
            (o, e) => new CliRuntimeEnvironment(
                pipeName: pipeCancel,
                stdout: o,
                stderr: e,
                isInteractiveOverride: false,
                isElevatedOverride: false,
                sessionIdOverride: 1,
                getEnvironmentVariable: static _ => null,
                elevationRequester: (_, _) => Task.FromResult(new ElevationRequestResult(ElevationRequestStatus.Cancelled))),
            ct);
        Assert.Equal(CliExitCodes.AccessDenied, cancelExit);
        Assert.Contains("ElevationCancelled", cancelErr, StringComparison.Ordinal);

        // 5. menu uninstall --all-users checks local process elevation upfront -> exits 5 without spawning PowerShell.
        (int menuAllUsersExit, _, string menuAllUsersErr) = await InvokeCliAsync(
            ["menu", "uninstall", "--all-users", "--json"],
            (o, e) => new CliRuntimeEnvironment(
                stdout: o,
                stderr: e,
                isInteractiveOverride: false,
                isElevatedOverride: false,
                sessionIdOverride: 1,
                getEnvironmentVariable: static _ => null));
        Assert.Equal(CliExitCodes.AccessDenied, menuAllUsersExit);
        Assert.Contains("LocalElevationRequired", menuAllUsersErr, StringComparison.Ordinal);

        // 6. Destructive commands reject missing --yes in non-interactive mode with exit 2 BEFORE triggering UAC.
        (int delNoYesExit, _, string delNoYesErr) = await InvokeCliAsync(
            ["template", "delete", "tpl-0123456789ab", "--json"],
            (o, e) => new CliRuntimeEnvironment(
                pipeName: $"Sandvisor.NeverConnect.{Guid.NewGuid():N}",
                stdout: o,
                stderr: e,
                isInteractiveOverride: false,
                isElevatedOverride: false,
                sessionIdOverride: 1,
                getEnvironmentVariable: static _ => null));
        Assert.Equal(CliExitCodes.UsageError, delNoYesExit);
        Assert.Contains("ConfirmationRequired", delNoYesErr, StringComparison.Ordinal);

        int aclClearUacCalls = 0;
        (int aclClearNoYesExit, _, string aclClearNoYesErr) = await InvokeCliAsync(
            ["network", "acl", "clear", "sbx-other-user", "--elevate", "--json"],
            (o, e) => new CliRuntimeEnvironment(
                pipeName: $"Sandvisor.NeverConnect.{Guid.NewGuid():N}",
                stdout: o,
                stderr: e,
                isInteractiveOverride: false,
                isElevatedOverride: false,
                sessionIdOverride: 1,
                getEnvironmentVariable: static _ => null,
                elevationRequester: (_, _) =>
                {
                    Interlocked.Increment(ref aclClearUacCalls);
                    return Task.FromResult(new ElevationRequestResult(ElevationRequestStatus.Granted));
                }));
        Assert.Equal(CliExitCodes.UsageError, aclClearNoYesExit);
        Assert.Equal(0, aclClearUacCalls);
        Assert.Contains("ConfirmationRequired", aclClearNoYesErr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task DiagnosticsExportFallbackAndSecurityDenialBoundariesAsync()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string currentUserSidString = ProcessTokenHelper.GetCurrentUserSid();
        var currentUserSid = new SecurityIdentifier(currentUserSidString);

        // 1. --offline succeeds without touching the pipe.
        string offlineZip = Path.Combine(_tempRoot, "diag-explicit-offline.zip");
        (int offExit, string offOut, string offErr) = await InvokeCliAsync(
            ["diagnostics", "export", "--offline", "-o", offlineZip, "--json"],
            (o, e) => new CliRuntimeEnvironment(
                pipeName: $"Sandvisor.Unreachable.{Guid.NewGuid():N}",
                stdout: o,
                stderr: e,
                isInteractiveOverride: false,
                isElevatedOverride: false,
                sessionIdOverride: 1,
                getEnvironmentVariable: static _ => null));
        Assert.Equal(0, offExit);
        Assert.True(string.IsNullOrWhiteSpace(offErr), offErr);
        Assert.Contains("\"mode\": \"offline\"", offOut, StringComparison.Ordinal);
        Assert.True(File.Exists(Path.Combine(_tempRoot, "diag-explicit-offline-Offline.zip")) || File.Exists(offlineZip));

        // 2. Unreachable pipe + --no-fallback exits 3 (ServiceUnavailable) and does NOT create zip.
        string noFallbackZip = Path.Combine(_tempRoot, "diag-no-fallback.zip");
        (int nfExit, _, _) = await InvokeCliAsync(
            ["diagnostics", "export", "--no-fallback", "-o", noFallbackZip, "--json"],
            (o, e) => new CliRuntimeEnvironment(
                pipeName: $"Sandvisor.Unreachable.{Guid.NewGuid():N}",
                stdout: o,
                stderr: e,
                isInteractiveOverride: false,
                isElevatedOverride: false,
                sessionIdOverride: 1,
                getEnvironmentVariable: static _ => null));
        Assert.Equal(CliExitCodes.ServiceUnavailable, nfExit);
        Assert.False(File.Exists(noFallbackZip));

        // 3. AccessDenied from service MUST fail immediately with exit 5 (NO offline fallback!).
        string deniedPipe = $"Sandvisor.CliDiag.Denied.{Guid.NewGuid():N}";
        string deniedZip = Path.Combine(_tempRoot, "diag-denied.zip");
        (int deniedExit, _, string deniedErr) = await InvokeCliWithScriptedPipeAsync(
            deniedPipe,
            currentUserSid,
            expectedRequests: 1,
            (req, _) => new IpcResponse(req.RequestId, Success: false, ErrorMessage: "Unsafe path", ErrorCode: IpcErrorCodes.AccessDenied),
            ["diagnostics", "export", "-o", deniedZip, "--json"],
            (o, e) => new CliRuntimeEnvironment(
                pipeName: deniedPipe,
                stdout: o,
                stderr: e,
                isInteractiveOverride: false,
                isElevatedOverride: false,
                sessionIdOverride: 1,
                getEnvironmentVariable: static _ => null),
            ct);
        Assert.Equal(CliExitCodes.AccessDenied, deniedExit);
        Assert.Contains(IpcErrorCodes.AccessDenied, deniedErr, StringComparison.Ordinal);
        Assert.False(File.Exists(deniedZip));

        // 4. Both positional path and -o/--output rejected with exit 2.
        (int dupExit, _, _) = await InvokeCliAsync(
            ["diagnostics", "export", deniedZip, "-o", offlineZip],
            (o, e) => new CliRuntimeEnvironment(
                stdout: o,
                stderr: e,
                isInteractiveOverride: false,
                isElevatedOverride: false,
                sessionIdOverride: 1,
                getEnvironmentVariable: static _ => null));
        Assert.Equal(CliExitCodes.UsageError, dupExit);
    }

    [Fact]
    public async Task UpdateStatusAndCheckWithLocalLoopbackFeedAsync()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string cacheDir = Path.Combine(_tempRoot, "updater-cache");
        Directory.CreateDirectory(cacheDir);

        // Seed updater-state.json with a fake staged path outside C:\ProgramData\SandvisorUpdates -> StagedReady must be false!
        string fakeOutsideStaged = Path.Combine(_tempRoot, "outside-installer.exe");
        await File.WriteAllBytesAsync(fakeOutsideStaged, [0x4D, 0x5A], ct);
        var state = new UpdaterLocalState(
            Channel: UpdateChannel.Stable,
            AutoCheckEnabled: true,
            AutoDownloadEnabled: false,
            LastCheckedUtc: DateTimeOffset.UtcNow,
            StagedVersion: "9.9.9",
            StagedInstallerPath: fakeOutsideStaged);
        await File.WriteAllTextAsync(
            Path.Combine(cacheDir, "updater-state.json"),
            JsonSerializer.Serialize(state, SandvisorUpdateJsonContext.Default.UpdaterLocalState),
            ct);

        (int stExit, string stOut, _) = await InvokeCliAsync(
            ["update", "status", "--json"],
            (o, e) => new CliRuntimeEnvironment(
                stdout: o,
                stderr: e,
                isInteractiveOverride: false,
                isElevatedOverride: false,
                sessionIdOverride: 1,
                getEnvironmentVariable: static _ => null,
                updaterLocalCacheDirectory: cacheDir,
                isSignedBuildOverride: false));
        Assert.Equal(0, stExit);
        using (JsonDocument stDoc = JsonDocument.Parse(stOut))
        {
            Assert.False(stDoc.RootElement.GetProperty("data").GetProperty("stagedReady").GetBoolean());
            Assert.Equal("Stable", stDoc.RootElement.GetProperty("data").GetProperty("channel").GetString());
        }

        // Start a real local loopback HTTP server hosting a valid stable.json manifest for v99.0.0.
        int port = GetFreeLoopbackPort();
        string feedBase = string.Create(CultureInfo.InvariantCulture, $"http://127.0.0.1:{port}/updates/");
        var manifest = new UpdateManifest(
            SchemaVersion: 1,
            Channel: "stable",
            Version: "99.0.0",
            PublishedAtUtc: DateTimeOffset.UtcNow,
            MinWindowsBuild: 22000,
            MinimumSupportedBaseImageFormatVersion: 2,
            MinimumSupportedTemplateEnvironmentVersion: 2,
            Asset: new UpdateAssetInfo(
                FileName: "Sandvisor-Setup-99.0.0-win-x64.exe",
                SizeBytes: 1024 * 1024,
                Sha256: new string('a', 64)));
        byte[] manifestBytes = JsonSerializer.SerializeToUtf8Bytes(manifest, SandvisorUpdateJsonContext.Default.UpdateManifest);

        using var listener = new HttpListener();
        listener.Prefixes.Add(feedBase);
        listener.Start();

        bool sawIfNoneMatchHeader = false;
        using var httpCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        httpCts.CancelAfter(TimeSpan.FromSeconds(15));
        Task serverTask = Task.Run(async () =>
        {
            HttpListenerContext ctx = await listener.GetContextAsync().WaitAsync(httpCts.Token);
            sawIfNoneMatchHeader = !string.IsNullOrEmpty(ctx.Request.Headers["If-None-Match"]);
            ctx.Response.StatusCode = 200;
            ctx.Response.ContentType = "application/json";
            ctx.Response.ContentLength64 = manifestBytes.Length;
            await ctx.Response.OutputStream.WriteAsync(manifestBytes, httpCts.Token);
            ctx.Response.Close();
        }, httpCts.Token);

        int checkExit;
        string checkOut;
        string checkErr;
        try
        {
            (checkExit, checkOut, checkErr) = await InvokeCliAsync(
                ["update", "check", "--channel", "stable", "--json"],
                (o, e) => new CliRuntimeEnvironment(
                    stdout: o,
                    stderr: e,
                    isInteractiveOverride: false,
                    isElevatedOverride: false,
                    sessionIdOverride: 1,
                    updaterLocalCacheDirectory: cacheDir,
                    isSignedBuildOverride: false,
                    getEnvironmentVariable: name => name switch
                    {
                        UpdateCoordinator.DevAllowUnsignedEnvVar => "1",
                        UpdateCoordinator.DevFeedBaseUrlEnvVar => feedBase,
                        _ => null,
                    }));
        }
        finally
        {
            if (!serverTask.IsCompleted)
            {
                httpCts.CancelAfter(TimeSpan.FromSeconds(5));
            }
        }

        await serverTask;

        Assert.Equal(0, checkExit);
        Assert.True(string.IsNullOrWhiteSpace(checkErr), checkErr);
        Assert.False(sawIfNoneMatchHeader, "CLI update check must pass previousETag=null so 304 NotModified never drops manifest data.");
        using (JsonDocument chkDoc = JsonDocument.Parse(checkOut))
        {
            JsonElement data = chkDoc.RootElement.GetProperty("data");
            Assert.Equal("available", data.GetProperty("status").GetString());
            Assert.Equal("99.0.0", data.GetProperty("latestVersion").GetString());
        }
    }

    [Fact]
    public async Task AiSkillsInstallStatusDriftUninstallAndReparseSecurityAsync()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string userProfile = Path.Combine(_tempRoot, "skill-profile");
        string projectDir = Path.Combine(_tempRoot, "skill-project");
        string customExportDir = Path.Combine(_tempRoot, "skill-export");
        string outsideSecretDir = Path.Combine(_tempRoot, "outside-secret");
        Directory.CreateDirectory(userProfile);
        Directory.CreateDirectory(projectDir);
        Directory.CreateDirectory(outsideSecretDir);
        string outsideFile = Path.Combine(outsideSecretDir, "keep-me.txt");
        await File.WriteAllTextAsync(outsideFile, "DO_NOT_TOUCH", ct);

        CliRuntimeEnvironment MakeEnv(StringWriter stdout, StringWriter stderr, string? cwd = null) => new(
            stdout: stdout,
            stderr: stderr,
            isInteractiveOverride: false,
            isElevatedOverride: false,
            sessionIdOverride: 1,
            userProfileDirectory: userProfile,
            currentDirectory: cwd ?? projectDir,
            getEnvironmentVariable: static _ => null);

        // 1. skill list & skill show (raw Markdown + stamped version + strict agentskills.io YAML validation)
        (int listExit, string listOut, _) = await InvokeCliAsync(["skill", "list", "--json"], (o, e) => MakeEnv(o, e));
        Assert.Equal(0, listExit);
        using (JsonDocument listDoc = JsonDocument.Parse(listOut))
        {
            JsonElement skillEntry = listDoc.RootElement.GetProperty("data").GetProperty("skills")
                .EnumerateArray()
                .Single(e => e.GetProperty("name").GetString() == SkillCatalog.DefaultSkillName);
            Assert.Contains("automate GUI applications", skillEntry.GetProperty("description").GetString(), StringComparison.Ordinal);
            Assert.Equal(
                "Requires Windows 11 with Sandvisor installed and sandvisor on PATH.",
                skillEntry.GetProperty("compatibility").GetString());
        }

        (int showExit, string showOut, string showErr) = await InvokeCliAsync(["skill", "show"], (o, e) => MakeEnv(o, e));
        Assert.Equal(0, showExit);
        Assert.True(string.IsNullOrWhiteSpace(showErr), showErr);
        AgentSkillFrontmatterValidator.ValidationResult showValidation = AgentSkillFrontmatterValidator.ValidateText(
            showOut,
            expectedDirectoryName: SkillCatalog.DefaultSkillName);
        Assert.True(showValidation.IsValid, string.Join("; ", showValidation.Errors));
        Assert.Equal("sandvisor", showValidation.Frontmatter!.Metadata?["cli"]);
        Assert.DoesNotContain("sandvisor-cli", showOut, StringComparison.Ordinal);

        (int refExit, string refOut, _) = await InvokeCliAsync(["skill", "show", "--ref", "commands"], (o, e) => MakeEnv(o, e));
        Assert.Equal(0, refExit);
        Assert.Contains("sandvisor exec", refOut, StringComparison.Ordinal);
        Assert.DoesNotContain("sandvisor-cli", refOut, StringComparison.Ordinal);

        (int bundleExit, string bundleOut, _) = await InvokeCliAsync(["skill", "show", "--bundle"], (o, e) => MakeEnv(o, e));
        Assert.Equal(0, bundleExit);
        Assert.Contains("references/commands.md", bundleOut, StringComparison.Ordinal);
        Assert.Contains("references/telemetry-and-forensics.md", bundleOut, StringComparison.Ordinal);
        Assert.Contains("references/security-and-isolation.md", bundleOut, StringComparison.Ordinal);

        // 2. Global install into Antigravity, Claude Code, and Devin (%APPDATA%\devin\skills).
        (int instExit, string instOut, string instErr) = await InvokeCliAsync(
            ["skill", "install", "--agent", "antigravity", "--agent", "claude", "--agent", "devin", "--scope", "global", "--json"],
            (o, e) => MakeEnv(o, e));
        Assert.Equal(0, instExit);
        Assert.True(string.IsNullOrWhiteSpace(instErr), instErr);

        string agySkillDir = Path.Combine(userProfile, ".gemini", "config", "skills", "sandvisor");
        string claudeSkillDir = Path.Combine(userProfile, ".claude", "skills", "sandvisor");
        string devinSkillDir = Path.Combine(userProfile, "AppData", "Roaming", "devin", "skills", "sandvisor");
        Assert.True(File.Exists(Path.Combine(agySkillDir, "SKILL.md")));
        Assert.True(File.Exists(Path.Combine(agySkillDir, ".sandvisor-skill.json")));
        Assert.True(File.Exists(Path.Combine(claudeSkillDir, "SKILL.md")));
        Assert.True(File.Exists(Path.Combine(devinSkillDir, "SKILL.md")));

        // Retired harness ID ('windsurf') is rejected cleanly while 2026 harnesses ('openclaw', 'cline', 'kilocode', 'kiro', 'trae') work.
        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(
            ["skill", "install", "--agent", "windsurf", "--scope", "global", "--json"],
            (o, e) => MakeEnv(o, e))).ExitCode);

        (int newRosterExit, _, string newRosterErr) = await InvokeCliAsync(
            ["skill", "install", "--agent", "openclaw", "--agent", "cline", "--agent", "kilocode", "--agent", "kiro", "--agent", "trae", "--scope", "global", "--json"],
            (o, e) => MakeEnv(o, e));
        Assert.Equal(0, newRosterExit);
        Assert.True(string.IsNullOrWhiteSpace(newRosterErr), newRosterErr);
        Assert.True(File.Exists(Path.Combine(userProfile, ".openclaw", "skills", "sandvisor", "SKILL.md")));
        Assert.True(File.Exists(Path.Combine(userProfile, ".cline", "skills", "sandvisor", "SKILL.md")));
        Assert.True(File.Exists(Path.Combine(userProfile, ".kilocode", "skills", "sandvisor", "SKILL.md")));
        Assert.True(File.Exists(Path.Combine(userProfile, ".kiro", "skills", "sandvisor", "SKILL.md")));
        Assert.True(File.Exists(Path.Combine(userProfile, ".trae", "skills", "sandvisor", "SKILL.md")));

        // 3. Canonical deduplication in project scope: universal + antigravity + codex + openclaw -> ONE single write!
        (int projExit, string projOut, _) = await InvokeCliAsync(
            ["skill", "install", "--agent", "universal", "--agent", "antigravity", "--agent", "codex", "--agent", "openclaw", "--scope", "project", "--json"],
            (o, e) => MakeEnv(o, e));
        Assert.Equal(0, projExit);
        using (JsonDocument projDoc = JsonDocument.Parse(projOut))
        {
            Assert.Equal(1, projDoc.RootElement.GetProperty("data").GetProperty("count").GetInt32());
        }
        Assert.True(File.Exists(Path.Combine(projectDir, ".agents", "skills", "sandvisor", "SKILL.md")));

        // 4. --dir does not double-nest when ending in 'sandvisor', and skill export omits .sandvisor-skill.json.
        string explicitSkillDir = Path.Combine(customExportDir, "sandvisor");
        (int expExit, _, _) = await InvokeCliAsync(["skill", "export", "--dir", explicitSkillDir, "--json"], (o, e) => MakeEnv(o, e));
        Assert.Equal(0, expExit);
        string exportedSkillMdPath = Path.Combine(explicitSkillDir, "SKILL.md");
        Assert.True(File.Exists(exportedSkillMdPath));
        Assert.False(File.Exists(Path.Combine(explicitSkillDir, ".sandvisor-skill.json")));
        Assert.False(Directory.Exists(Path.Combine(explicitSkillDir, "sandvisor")));

        byte[] exportedSkillBytes = await File.ReadAllBytesAsync(exportedSkillMdPath, ct);
        AgentSkillFrontmatterValidator.ValidationResult exportValidation = AgentSkillFrontmatterValidator.ValidateBytes(
            exportedSkillBytes,
            expectedDirectoryName: Path.GetFileName(explicitSkillDir));
        Assert.True(exportValidation.IsValid, string.Join("; ", exportValidation.Errors));
        foreach (string refFilePath in Directory.EnumerateFiles(Path.Combine(explicitSkillDir, "references"), "*.md"))
        {
            AgentSkillFrontmatterValidator.AssertStrictUtf8NoBomLfBytes(
                await File.ReadAllBytesAsync(refFilePath, ct),
                Path.GetFileName(refFilePath));
        }

        // 5. Project-scope CWD safety guards reject C:\Windows, C:\, and userProfile root!
        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["skill", "install", "--scope", "project"], (o, e) => MakeEnv(o, e, @"C:\Windows"))).ExitCode);
        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["skill", "install", "--scope", "project"], (o, e) => MakeEnv(o, e, @"C:\"))).ExitCode);
        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["skill", "install", "--scope", "project"], (o, e) => MakeEnv(o, e, userProfile))).ExitCode);

        // 6. LF/CRLF hash normalization: converting SKILL.md to CRLF still reports 'installed'!
        string agySkillMdPath = Path.Combine(agySkillDir, "SKILL.md");
        string lfContent = await File.ReadAllTextAsync(agySkillMdPath, Encoding.UTF8, ct);
        await File.WriteAllTextAsync(agySkillMdPath, lfContent.Replace("\n", "\r\n", StringComparison.Ordinal), Encoding.UTF8, ct);

        (int crlfStatusExit, string crlfStatusOut, _) = await InvokeCliAsync(
            ["skill", "status", "--scope", "global", "--json"],
            (o, e) => MakeEnv(o, e));
        Assert.Equal(0, crlfStatusExit);
        Assert.Contains("\"harnessId\": \"antigravity\"", crlfStatusOut, StringComparison.Ordinal);
        using (JsonDocument stDoc = JsonDocument.Parse(crlfStatusOut))
        {
            JsonElement agyTarget = stDoc.RootElement.GetProperty("data").GetProperty("targets")
                .EnumerateArray()
                .Single(e => e.GetProperty("harnessId").GetString() == "antigravity");
            Assert.Equal("installed", agyTarget.GetProperty("status").GetString());
        }

        // 7. Modifying SKILL.md reports 'modified' and refuses overwrite without --force.
        await File.AppendAllTextAsync(agySkillMdPath, "\n# user customization\n", Encoding.UTF8, ct);
        (int modConflictExit, _, _) = await InvokeCliAsync(
            ["skill", "install", "--agent", "antigravity", "--scope", "global"],
            (o, e) => MakeEnv(o, e));
        Assert.Equal(CliExitCodes.PreconditionFailed, modConflictExit);

        // --force overwrites cleanly.
        Assert.Equal(0, (await InvokeCliAsync(["skill", "install", "--agent", "antigravity", "--scope", "global", "--force"], (o, e) => MakeEnv(o, e))).ExitCode);

        // 7b. Pre-Scheme-B installed skill (old sandvisor-cli content matching its recorded manifest)
        //     is detected as 'outdated' and updates cleanly without --force.
        string legacySkillMd = "---\nname: sandvisor\nmetadata:\n  cli: sandvisor-cli\n---\n\nLegacy sandvisor-cli instructions.\n";
        string legacySkillMdPath = Path.Combine(claudeSkillDir, "SKILL.md");
        await File.WriteAllTextAsync(legacySkillMdPath, legacySkillMd, Encoding.UTF8, ct);
        string legacyManifest = $$"""
            {
              "schemaVersion": 1,
              "skillName": "sandvisor",
              "cliVersion": "1.6.0",
              "installedAtUtc": "2026-01-01T00:00:00Z",
              "files": {
                "SKILL.md": "{{SkillCatalog.ComputeLfSha256Hex(legacySkillMd)}}"
              }
            }
            """;
        await File.WriteAllTextAsync(Path.Combine(claudeSkillDir, ".sandvisor-skill.json"), legacyManifest, Encoding.UTF8, ct);

        (int outdatedStatusExit, string outdatedStatusOut, _) = await InvokeCliAsync(
            ["skill", "status", "--scope", "global", "--json"],
            (o, e) => MakeEnv(o, e));
        Assert.Equal(0, outdatedStatusExit);
        using (JsonDocument outdatedDoc = JsonDocument.Parse(outdatedStatusOut))
        {
            JsonElement claudeTarget = outdatedDoc.RootElement.GetProperty("data").GetProperty("targets")
                .EnumerateArray()
                .Single(e => e.GetProperty("harnessId").GetString() == "claude");
            Assert.Equal("outdated", claudeTarget.GetProperty("status").GetString());
        }

        (int upgradeSkillExit, string upgradeSkillOut, string upgradeSkillErr) = await InvokeCliAsync(
            ["skill", "install", "--agent", "claude", "--scope", "global", "--json"],
            (o, e) => MakeEnv(o, e));
        Assert.Equal(0, upgradeSkillExit);
        Assert.True(string.IsNullOrWhiteSpace(upgradeSkillErr), upgradeSkillErr);
        using (JsonDocument upgradeDoc = JsonDocument.Parse(upgradeSkillOut))
        {
            JsonElement upgradedResult = upgradeDoc.RootElement.GetProperty("data").GetProperty("results")
                .EnumerateArray()
                .Single();
            Assert.Equal("updated", upgradedResult.GetProperty("action").GetString());
        }

        string upgradedSkillContent = await File.ReadAllTextAsync(legacySkillMdPath, Encoding.UTF8, ct);
        Assert.Contains("cli: sandvisor\n", upgradedSkillContent, StringComparison.Ordinal);

        // 8. Non-destructive uninstall preserves user's extra note file inside skill directory.
        string userNote = Path.Combine(claudeSkillDir, "my-custom-note.md");
        await File.WriteAllTextAsync(userNote, "keep my note", Encoding.UTF8, ct);
        (int uninstExit, _, _) = await InvokeCliAsync(
            ["skill", "uninstall", "--agent", "claude", "--scope", "global", "--json"],
            (o, e) => MakeEnv(o, e));
        Assert.Equal(0, uninstExit);
        Assert.False(File.Exists(Path.Combine(claudeSkillDir, "SKILL.md")));
        Assert.True(File.Exists(userNote), "Non-destructive skill uninstall must never delete unrelated user files.");

        // 9. Malicious .sandvisor-skill.json containing path traversal is rejected and never deletes outside files!
        string poisonDir = Path.Combine(_tempRoot, "poison-skill", "sandvisor");
        Directory.CreateDirectory(poisonDir);
        string poisonManifest = """
            {
              "schemaVersion": 1,
              "skillName": "sandvisor",
              "cliVersion": "1.0.0",
              "installedAtUtc": "2026-01-01T00:00:00Z",
              "files": {
                "../../outside-secret/keep-me.txt": "deadbeef"
              }
            }
            """;
        await File.WriteAllTextAsync(Path.Combine(poisonDir, ".sandvisor-skill.json"), poisonManifest, Encoding.UTF8, ct);

        (int poisonExit, _, _) = await InvokeCliAsync(
            ["skill", "uninstall", "--dir", Path.Combine(_tempRoot, "poison-skill")],
            (o, e) => MakeEnv(o, e));
        Assert.Equal(CliExitCodes.PreconditionFailed, poisonExit);
        Assert.True(File.Exists(outsideFile), "Malicious manifest must NEVER delete files outside the skill directory.");

        // 10. Real NTFS junction inside target path is refused (exit 6, SensitivePathBlocked) and target outside junction is untouched!
        string junctionParent = Path.Combine(_tempRoot, "junction-parent");
        Directory.CreateDirectory(junctionParent);
        string junctionSkillDir = Path.Combine(junctionParent, "sandvisor");
        TestFsHelpers.CreateNtfsJunction(junctionSkillDir, outsideSecretDir);
        _junctionsToCleanup.Add(junctionSkillDir);

        (int juncExit, _, string juncErr) = await InvokeCliAsync(
            ["skill", "install", "--dir", junctionParent, "--force", "--json"],
            (o, e) => MakeEnv(o, e));
        Assert.Equal(CliExitCodes.PreconditionFailed, juncExit);
        Assert.Contains(IpcErrorCodes.SensitivePathBlocked, juncErr, StringComparison.Ordinal);
        Assert.False(File.Exists(Path.Combine(outsideSecretDir, "SKILL.md")));
        Assert.True(File.Exists(outsideFile));

        // 11. Intermediate NTFS junction (references/ -> external dir) is detected by InspectTargetStatus (never reports 'installed') and refused on install!
        string subJuncParent = Path.Combine(_tempRoot, "sub-junc-parent");
        Assert.Equal(0, (await InvokeCliAsync(["skill", "install", "--dir", subJuncParent], (o, e) => MakeEnv(o, e))).ExitCode);
        string subJuncRefs = Path.Combine(subJuncParent, "sandvisor", "references");
        Directory.Delete(subJuncRefs, recursive: true);
        TestFsHelpers.CreateNtfsJunction(subJuncRefs, outsideSecretDir);
        _junctionsToCleanup.Add(subJuncRefs);

        (int subJuncExit, _, string subJuncErr) = await InvokeCliAsync(
            ["skill", "install", "--dir", subJuncParent, "--force", "--json"],
            (o, e) => MakeEnv(o, e));
        Assert.Equal(CliExitCodes.PreconditionFailed, subJuncExit);
        Assert.Contains(IpcErrorCodes.SensitivePathBlocked, subJuncErr, StringComparison.Ordinal);

        // 12. Foreign skillName manifest is rejected by uninstall without --force, and backslash/trailing-dot keys never cause self-deletion!
        string foreignParent = Path.Combine(_tempRoot, "foreign-skill-parent");
        string foreignSkillDir = Path.Combine(foreignParent, "sandvisor");
        Directory.CreateDirectory(foreignSkillDir);
        string foreignOwnedFile = Path.Combine(foreignSkillDir, "foreign-notes.md");
        await File.WriteAllTextAsync(foreignOwnedFile, "keep foreign skill file", Encoding.UTF8, ct);
        string foreignManifest = """
            {
              "schemaVersion": 1,
              "skillName": "other-tool",
              "cliVersion": "1.0.0",
              "installedAtUtc": "2026-01-01T00:00:00Z",
              "files": {
                "foreign-notes.md": "deadbeef"
              }
            }
            """;
        await File.WriteAllTextAsync(Path.Combine(foreignSkillDir, ".sandvisor-skill.json"), foreignManifest, Encoding.UTF8, ct);

        Assert.Equal(CliExitCodes.PreconditionFailed, (await InvokeCliAsync(["skill", "uninstall", "--dir", foreignParent], (o, e) => MakeEnv(o, e))).ExitCode);
        Assert.True(File.Exists(foreignOwnedFile), "Uninstall must reject manifests owned by a different skillName.");

        // Trailing-dot / backslash keys in a crafted manifest are rejected as unmanaged; --force reinstall keeps SKILL.md intact.
        string dotParent = Path.Combine(_tempRoot, "dot-manifest-parent");
        string dotSkillDir = Path.Combine(dotParent, "sandvisor");
        Directory.CreateDirectory(dotSkillDir);
        string dotManifest = """
            {
              "schemaVersion": 1,
              "skillName": "sandvisor",
              "cliVersion": "0.1.0",
              "installedAtUtc": "2026-01-01T00:00:00Z",
              "files": {
                "SKILL.md.": "deadbeef",
                "references\\commands.md": "deadbeef"
              }
            }
            """;
        await File.WriteAllTextAsync(Path.Combine(dotSkillDir, ".sandvisor-skill.json"), dotManifest, Encoding.UTF8, ct);

        Assert.Equal(0, (await InvokeCliAsync(["skill", "install", "--dir", dotParent, "--force"], (o, e) => MakeEnv(o, e))).ExitCode);
        Assert.True(File.Exists(Path.Combine(dotSkillDir, "SKILL.md")), "Newly installed SKILL.md must never be self-deleted by stale manifest cleanup.");
        Assert.True(File.Exists(Path.Combine(dotSkillDir, "references", "commands.md")), "Newly installed references/commands.md must remain intact.");
    }

    [Fact]
    public async Task EmbeddedAiSkillConformsToAgentSkillsSpecCrossHarnessYamlAndRepairsPr83UpgradeAsync()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. Raw embedded SKILL.md resource: strict UTF-8 without BOM; normalizes cleanly even on Windows CRLF checkouts.
        using (Stream? rawStream = typeof(SkillCatalog).Assembly.GetManifestResourceStream(
            "Sandvisor.Core.Skills.EmbeddedSkills.sandvisor.SKILL.md"))
        {
            Assert.NotNull(rawStream);
            using var ms = new MemoryStream();
            await rawStream.CopyToAsync(ms, ct);
            AgentSkillFrontmatterValidator.ValidationResult rawValidation = AgentSkillFrontmatterValidator.ValidateBytes(
                ms.ToArray(),
                expectedDirectoryName: SkillCatalog.DefaultSkillName,
                allowCrLf: true,
                allowVersionPlaceholder: true);
            Assert.True(rawValidation.IsValid, string.Join("; ", rawValidation.Errors));
            Assert.Equal("{{CLI_VERSION}}", rawValidation.Frontmatter!.Metadata?["version"]);
        }

        // 2. Rendered skill packages across SemVer, build-metadata, and numeric-looking versions pass strict YAML 1.1/1.2,
        //    AS001-AS010, cross-harness single-line/plain-scalar rules, SkillCatalog parity, and reference-link integrity.
        string[] testVersions = ["1.6.0-rc.1", "1.6.0+abc123", "1.6", "2.0"];
        for (int v = 0; v < testVersions.Length; v++)
        {
            string version = testVersions[v];
            IReadOnlyList<EmbeddedSkillPackage> skills = SkillCatalog.GetAllSkills(version);
            Assert.NotEmpty(skills);

            for (int s = 0; s < skills.Count; s++)
            {
                EmbeddedSkillPackage skill = skills[s];
                byte[] emittedBytes = SkillCatalog.EncodeLfUtf8(skill.SkillMarkdown);
                AgentSkillFrontmatterValidator.ValidationResult result = AgentSkillFrontmatterValidator.ValidateBytes(
                    emittedBytes,
                    expectedDirectoryName: skill.Name);
                Assert.True(result.IsValid, $"Version '{version}' failed validation: {string.Join("; ", result.Errors)}");

                AgentSkillFrontmatterValidator.ParsedFrontmatter fm = result.Frontmatter!;
                Assert.Equal(skill.Name, fm.Name);
                Assert.Equal(skill.License, fm.License);
                Assert.Equal(skill.Compatibility, fm.Compatibility);
                Assert.StartsWith(skill.Description, fm.Description, StringComparison.Ordinal);
                Assert.NotNull(fm.Metadata);
                Assert.Equal(skill.Version, fm.Metadata["version"]);

                IReadOnlySet<string> referencedPaths = AgentSkillFrontmatterValidator.ExtractReferencedRelativePaths(fm.Body);
                var actualReferencePaths = new HashSet<string>(
                    skill.ReferenceFiles.Select(static f => f.RelativePath),
                    StringComparer.OrdinalIgnoreCase);
                Assert.Equal(actualReferencePaths, referencedPaths);

                for (int r = 0; r < skill.ReferenceFiles.Count; r++)
                {
                    EmbeddedSkillFile refFile = skill.ReferenceFiles[r];
                    AgentSkillFrontmatterValidator.AssertStrictUtf8NoBomLfBytes(
                        SkillCatalog.EncodeLfUtf8(refFile.Content),
                        refFile.RelativePath);
                }
            }
        }

        // 3. Same-version PR #83 upgrade path: seed all 4 tracked files at the exact current CLI version with the broken
        //    unquoted-colon SKILL.md (UTF-8 no-BOM LF) so SkillInstaller exercises per-file SHA-256 hash-drift detection.
        string upgradeProfile = Path.Combine(_tempRoot, "pr83-upgrade-profile");
        Directory.CreateDirectory(upgradeProfile);
        CliRuntimeEnvironment MakeUpgradeEnv(StringWriter stdout, StringWriter stderr) => new(
            stdout: stdout,
            stderr: stderr,
            isInteractiveOverride: false,
            isElevatedOverride: false,
            sessionIdOverride: 1,
            userProfileDirectory: upgradeProfile,
            currentDirectory: _tempRoot,
            getEnvironmentVariable: static _ => null);

        string currentCliVersion;
        using (var dummyOut = new StringWriter())
        using (var dummyErr = new StringWriter())
        {
            currentCliVersion = MakeUpgradeEnv(dummyOut, dummyErr).GetCliVersion();
        }

        EmbeddedSkillPackage currentSkill = SkillCatalog.GetSkill(null, currentCliVersion);
        string agySkillDir = Path.Combine(upgradeProfile, ".gemini", "config", "skills", "sandvisor");
        string agyRefsDir = Path.Combine(agySkillDir, "references");
        Directory.CreateDirectory(agyRefsDir);

        string brokenPr83SkillMd = $$"""
            ---
            name: sandvisor
            description: >-
              Launch and inspect Windows 11 Hyper-V sandboxes using the sandvisor CLI.
            license: Apache-2.0
            compatibility: Requires Windows 11 with Sandvisor installed and sandvisor on PATH (legacy alias: sandvisor-cli).
            metadata:
              author: Sandvisor
              version: "{{currentCliVersion}}"
              cli: sandvisor
            ---

            # Sandvisor CLI Skill

            Legacy PR #83 content with broken frontmatter.
            """.Replace("\r\n", "\n", StringComparison.Ordinal) + "\n";

        string brokenSkillMdPath = Path.Combine(agySkillDir, "SKILL.md");
        await File.WriteAllBytesAsync(brokenSkillMdPath, SkillCatalog.EncodeLfUtf8(brokenPr83SkillMd), ct);

        var seededManifestFiles = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["SKILL.md"] = SkillCatalog.ComputeLfSha256Hex(brokenPr83SkillMd),
        };
        for (int i = 0; i < currentSkill.ReferenceFiles.Count; i++)
        {
            EmbeddedSkillFile refFile = currentSkill.ReferenceFiles[i];
            string refDest = Path.Combine(agySkillDir, refFile.RelativePath.Replace('/', Path.DirectorySeparatorChar));
            await File.WriteAllBytesAsync(refDest, SkillCatalog.EncodeLfUtf8(refFile.Content), ct);
            seededManifestFiles[refFile.RelativePath] = SkillCatalog.ComputeLfSha256Hex(refFile.Content);
        }

        var seededManifest = new SkillInstallManifest(
            SchemaVersion: 1,
            SkillName: currentSkill.Name,
            CliVersion: currentCliVersion,
            InstalledAtUtc: DateTimeOffset.UtcNow,
            Files: seededManifestFiles);
        string seededManifestJson = SkillCatalog.NormalizeToLf(
            JsonSerializer.Serialize(seededManifest, SkillManifestJsonContext.Default.SkillInstallManifest)) + "\n";
        await File.WriteAllBytesAsync(
            Path.Combine(agySkillDir, SkillInstaller.ManifestFileName),
            SkillCatalog.EncodeLfUtf8(seededManifestJson),
            ct);

        // Confirm seeded broken SKILL.md actually fails strict validation before upgrade.
        AgentSkillFrontmatterValidator.ValidationResult preUpgradeValidation = AgentSkillFrontmatterValidator.ValidateBytes(
            await File.ReadAllBytesAsync(brokenSkillMdPath, ct),
            expectedDirectoryName: SkillCatalog.DefaultSkillName);
        Assert.False(preUpgradeValidation.IsValid);

        (int statusBeforeExit, string statusBeforeOut, _) = await InvokeCliAsync(
            ["skill", "status", "--scope", "global", "--json"],
            MakeUpgradeEnv);
        Assert.Equal(0, statusBeforeExit);
        using (JsonDocument beforeDoc = JsonDocument.Parse(statusBeforeOut))
        {
            JsonElement agyTarget = beforeDoc.RootElement.GetProperty("data").GetProperty("targets")
                .EnumerateArray()
                .Single(e => e.GetProperty("harnessId").GetString() == "antigravity");
            Assert.Equal("outdated", agyTarget.GetProperty("status").GetString());
        }

        (int repairExit, string repairOut, string repairErr) = await InvokeCliAsync(
            ["skill", "install", "--agent", "antigravity", "--scope", "global", "--json"],
            MakeUpgradeEnv);
        Assert.Equal(0, repairExit);
        Assert.True(string.IsNullOrWhiteSpace(repairErr), repairErr);
        using (JsonDocument repairDoc = JsonDocument.Parse(repairOut))
        {
            JsonElement result = repairDoc.RootElement.GetProperty("data").GetProperty("results")
                .EnumerateArray()
                .Single();
            Assert.Equal("updated", result.GetProperty("action").GetString());
        }

        AgentSkillFrontmatterValidator.ValidationResult postUpgradeValidation = AgentSkillFrontmatterValidator.ValidateBytes(
            await File.ReadAllBytesAsync(brokenSkillMdPath, ct),
            expectedDirectoryName: SkillCatalog.DefaultSkillName);
        Assert.True(postUpgradeValidation.IsValid, string.Join("; ", postUpgradeValidation.Errors));

        (int statusAfterExit, string statusAfterOut, _) = await InvokeCliAsync(
            ["skill", "status", "--scope", "global", "--json"],
            MakeUpgradeEnv);
        Assert.Equal(0, statusAfterExit);
        using (JsonDocument afterDoc = JsonDocument.Parse(statusAfterOut))
        {
            JsonElement agyTarget = afterDoc.RootElement.GetProperty("data").GetProperty("targets")
                .EnumerateArray()
                .Single(e => e.GetProperty("harnessId").GetString() == "antigravity");
            Assert.Equal("installed", agyTarget.GetProperty("status").GetString());
        }

        // 4. Negative regression checks proving the validator rejects each concrete cross-harness failure mode.
        string[] invalidSkillDocuments =
        [
            // Unquoted colon-space in compatibility (exact PR #83 regression)
            "---\nname: sandvisor\ndescription: Single line description.\ncompatibility: Requires sandvisor (legacy alias: sandvisor-cli).\n---\n\n# Body\n",
            // Folded block scalar description (breaks Kiro CLI #11726 and Claude line-wise readers)
            "---\nname: sandvisor\ndescription: >-\n  Folded multiline description.\n---\n\n# Body\n",
            // Multi-line plain scalar description (folds newline to space but spans 2 physical lines)
            "---\nname: sandvisor\ndescription: First physical line\n  second physical line.\n---\n\n# Body\n",
            // Next-line scalar description (key and value on different physical lines)
            "---\nname: sandvisor\ndescription:\n  Next line description.\n---\n\n# Body\n",
            // Angle brackets in description (rejected by Anthropic & OpenClaw quick_validate.py)
            "---\nname: sandvisor\ndescription: Run <sandbox> commands safely.\n---\n\n# Body\n",
            // Unexpected top-level key
            "---\nname: sandvisor\ndescription: Valid description.\nextra-field: disallowed\n---\n\n# Body\n",
            // Duplicate top-level key
            "---\nname: sandvisor\nname: sandvisor\ndescription: Valid description.\n---\n\n# Body\n",
            // Duplicate key inside metadata
            "---\nname: sandvisor\ndescription: Valid description.\nmetadata:\n  author: Sandvisor\n  author: Other\n---\n\n# Body\n",
            // Tab indentation in frontmatter
            "---\nname: sandvisor\ndescription: Valid description.\nmetadata:\n\tauthor: Sandvisor\n---\n\n# Body\n",
            // Unquoted numeric metadata value (coerced to float in YAML parsers, violating AS008)
            "---\nname: sandvisor\ndescription: Valid description.\nmetadata:\n  version: 1.6\n---\n\n# Body\n",
            // Unquoted YAML 1.1 boolean literal in metadata
            "---\nname: sandvisor\ndescription: Valid description.\nmetadata:\n  enabled: yes\n---\n\n# Body\n",
            // Unquoted ISO date literal in metadata (coerced to date in PyYAML)
            "---\nname: sandvisor\ndescription: Valid description.\nmetadata:\n  released: 2026-01-01\n---\n\n# Body\n",
            // Unquoted null literal in metadata
            "---\nname: sandvisor\ndescription: Valid description.\nmetadata:\n  owner: null\n---\n\n# Body\n",
            // Explicit non-string YAML tag on quoted scalar
            "---\nname: sandvisor\ndescription: Valid description.\nmetadata:\n  version: !!float \"1.6\"\n---\n\n# Body\n",
            // Folded block scalar on name / metadata fields
            "---\nname: >-\n  sandvisor\ndescription: Valid description.\n---\n\n# Body\n",
            "---\nname: sandvisor\ndescription: Valid description.\nmetadata:\n  version:\n    \"1.6.0\"\n---\n\n# Body\n",
            // YAML anchor/alias in frontmatter (unsupported by strictyaml & VS Code yaml.ts)
            "---\nname: sandvisor\ndescription: Valid description.\nmetadata:\n  a: &a foo\n  *a: bar\n---\n\n# Body\n",
        ];

        for (int i = 0; i < invalidSkillDocuments.Length; i++)
        {
            AgentSkillFrontmatterValidator.ValidationResult negative = AgentSkillFrontmatterValidator.ValidateText(
                invalidSkillDocuments[i],
                expectedDirectoryName: SkillCatalog.DefaultSkillName);
            Assert.False(negative.IsValid, $"Expected negative fixture #{i} to fail validation.");
        }

        // UTF-8 BOM and CRLF rejected in strict emitted-byte mode.
        const string MinimalValid = "---\nname: sandvisor\ndescription: Valid single line description.\n---\n\n# Body\n";
        byte[] bomBytes = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(MinimalValid)];
        Assert.False(AgentSkillFrontmatterValidator.ValidateBytes(bomBytes, SkillCatalog.DefaultSkillName).IsValid);

        byte[] crlfBytes = Encoding.UTF8.GetBytes(MinimalValid.Replace("\n", "\r\n", StringComparison.Ordinal));
        Assert.False(AgentSkillFrontmatterValidator.ValidateBytes(crlfBytes, SkillCatalog.DefaultSkillName).IsValid);
    }

    [Fact]
    public async Task ResourceResolverNamesWithCanonicalPrefixesResolveByDisplayNameAsync()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string currentUserSid = ProcessTokenHelper.GetCurrentUserSid();
        string pipeName = $"Sandvisor.Cli.PrefixName.{Guid.NewGuid():N}";

        var snapshot = new SnapshotRecord(
            Id: "snap-52a9a097ac",
            Name: "Snap-V1",
            FrozenVhdxPath: @"C:\fake\snap.vhdx",
            CreatedAtUtc: DateTimeOffset.UtcNow);
        var profile = new SandboxProfile(
            Id: "sbx-8afa5f769fea",
            Name: "sbx-dev-box",
            TemplateId: "tpl-5f814f696943",
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: @"C:\fake\active.vhdx",
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [snapshot],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: false,
            CreatedAtUtc: DateTimeOffset.UtcNow,
            LastUsedAtUtc: DateTimeOffset.UtcNow,
            OwnerSid: currentUserSid);
        var baseImage = new BaseImageRecord(
            Id: "base-bef542bd11b2",
            Name: "base-win11",
            EditionName: "Windows 11 Pro",
            VhdxPath: @"C:\fake\base.vhdx",
            VirtualSizeBytes: 1024,
            FileSizeBytes: 512,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: "AQID",
            CreatedAtUtc: DateTimeOffset.UtcNow);
        var template = new SoftwareTemplateRecord(
            Id: "tpl-5f814f696943",
            Name: "tpl-office",
            Description: string.Empty,
            BaseImageId: baseImage.Id,
            VhdxPath: @"C:\fake\tpl.vhdx",
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: DateTimeOffset.UtcNow,
            UpdatedAtUtc: DateTimeOffset.UtcNow);
        var state = new SandvisorStateDocument(
            4,
            new SandvisorGlobalSettings(SandvisorConstants.DefaultDataRoot),
            [baseImage],
            [template],
            [profile]);

        string? observedRollbackSandboxId = null;
        string? observedRollbackSnapshotId = null;

        (int rbExit, _, string rbErr) = await InvokeCliWithScriptedPipeAsync(
            pipeName,
            new SecurityIdentifier(currentUserSid),
            expectedRequests: 2, // GetStatus -> RollbackSnapshot
            (req, _) =>
            {
                if (req.Command == IpcCommandNames.GetStatus)
                {
                    return new IpcResponse(req.RequestId, Success: true, State: state, RunningSandboxes: []);
                }

                if (req.Command == IpcCommandNames.RollbackSnapshot)
                {
                    observedRollbackSandboxId = req.SandboxId;
                    observedRollbackSnapshotId = req.SnapshotId;
                    return new IpcResponse(req.RequestId, Success: true, Sandbox: profile, State: state);
                }

                return new IpcResponse(req.RequestId, Success: true);
            },
            ["snapshot", "rollback", "sbx-dev-box", "Snap-V1", "--yes", "--json"],
            (o, e) => new CliRuntimeEnvironment(pipeName: pipeName, stdout: o, stderr: e, isInteractiveOverride: false),
            ct);
        Assert.True(rbExit == 0, $"Expected snapshot rollback by prefixed name to succeed, got exit {rbExit}: {rbErr}");
        Assert.Equal("sbx-8afa5f769fea", observedRollbackSandboxId);
        Assert.Equal("snap-52a9a097ac", observedRollbackSnapshotId);

        Assert.True(ResourceResolver.IsGeneratedCanonicalSnapshotId("snap-52a9a097ac"));
        Assert.False(ResourceResolver.IsGeneratedCanonicalSnapshotId("Snap-V1"));
        Assert.False(ResourceResolver.IsGeneratedCanonicalSnapshotId("snap-1"));
        Assert.True(ResourceResolver.IsGeneratedCanonicalSandboxId("sbx-8afa5f769fea"));
        Assert.False(ResourceResolver.IsGeneratedCanonicalSandboxId("sbx-dev-box"));
        Assert.True(ResourceResolver.IsGeneratedCanonicalTemplateId("tpl-5f814f696943"));
        Assert.False(ResourceResolver.IsGeneratedCanonicalTemplateId("tpl-office"));
        Assert.True(ResourceResolver.IsGeneratedCanonicalBaseImageId("base-bef542bd11b2"));
        Assert.False(ResourceResolver.IsGeneratedCanonicalBaseImageId("base-win11"));
    }

    [Fact]
    public async Task TelemetryCliApiFlaggedPidAndSignalsSeverityPidFilterAccuratelyAsync()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string currentUserSid = ProcessTokenHelper.GetCurrentUserSid();
        string pipeName = $"Sandvisor.Cli.TelemetryFilters.{Guid.NewGuid():N}";
        TelemetryPageQueryRequest? observedApiQuery = null;

        DateTimeOffset t0 = DateTimeOffset.UtcNow;
        var summary = new TelemetrySummaryResponse(
            SandboxId: "sbx-8afa5f769fea",
            SandboxName: "AuditBox",
            IsRunning: true,
            IsMonitoringEnabled: true,
            CanOfflineScan: false,
            HasOfflineScan: false,
            LastOfflineScanUtc: null,
            LastSequence: 10,
            DatabaseSizeBytes: 4096,
            ProcessCount: 2,
            ArtifactCount: 0,
            FileCount: 0,
            RegistryCount: 0,
            NetworkCount: 0,
            HasExtractableArtifacts: false,
            GraphProcesses: [],
            GraphFiles: [],
            GraphRegistry: [],
            GraphNetwork: [],
            ApiCount: 2,
            SecuritySignalCount: 3,
            SecuritySignals:
            [
                new TelemetrySecuritySignal(
                    Sequence: 1,
                    TimestampUtc: t0,
                    SignalCode: "LowProbe",
                    Category: "AntiEvasion",
                    Severity: TelemetrySignalSeverity.Low,
                    TrustLevel: TelemetryTrustLevel.GuestReported,
                    Score: 30,
                    Summary: "Low probe",
                    ProcessName: "sample.exe",
                    ProcessId: 1200),
                new TelemetrySecuritySignal(
                    Sequence: 2,
                    TimestampUtc: t0,
                    SignalCode: "HighMatch",
                    Category: "Memory",
                    Severity: TelemetrySignalSeverity.High,
                    TrustLevel: TelemetryTrustLevel.GuestReported,
                    Score: 85,
                    Summary: "High match on PID 1200",
                    ProcessName: "sample.exe",
                    ProcessId: 1200),
                new TelemetrySecuritySignal(
                    Sequence: 3,
                    TimestampUtc: t0,
                    SignalCode: "CriticalOtherPid",
                    Category: "Memory",
                    Severity: TelemetrySignalSeverity.Critical,
                    TrustLevel: TelemetryTrustLevel.HostVerified,
                    Score: 95,
                    Summary: "Critical on PID 9999",
                    ProcessName: "other.exe",
                    ProcessId: 9999),
            ]);

        (int apiExit, _, string apiErr) = await InvokeCliWithScriptedPipeAsync(
            pipeName,
            new SecurityIdentifier(currentUserSid),
            expectedRequests: 1,
            (req, _) =>
            {
                Assert.Equal(IpcCommandNames.QuerySandboxTelemetryPage, req.Command);
                observedApiQuery = req.TelemetryPageQuery;
                return new IpcResponse(
                    req.RequestId,
                    Success: true,
                    TelemetryPage: new TelemetryPageResponse(
                        SandboxId: "sbx-8afa5f769fea",
                        Tab: TelemetryPageTab.Api,
                        Page: 1,
                        PageSize: 20,
                        TotalCount: 0,
                        TotalPages: 0,
                        LastSequence: 10,
                        ApiEvents: []));
            },
            ["telemetry", "api", "sbx-8afa5f769fea", "--category", "Memory", "--flagged", "--pid", "1200", "--page-size", "20", "--json"],
            (o, e) => new CliRuntimeEnvironment(pipeName: pipeName, stdout: o, stderr: e, isInteractiveOverride: false),
            ct);
        Assert.True(apiExit == 0, $"telemetry api failed: {apiErr}");
        Assert.Equal("Flagged:Memory", observedApiQuery?.FilterKey);
        Assert.NotNull(observedApiQuery?.FilterGroup);
        Assert.Single(observedApiQuery!.FilterGroup!.Conditions, c => c.Field == "pid" && c.Value == "1200");

        // --flagged + --category stay AND-ed via FilterKey even when --logic or joins --filter clauses.
        string apiOrPipe = $"Sandvisor.Cli.TelemetryOr.{Guid.NewGuid():N}";
        TelemetryPageQueryRequest? observedOrQuery = null;
        (int orExit, _, string orErr) = await InvokeCliWithScriptedPipeAsync(
            apiOrPipe,
            new SecurityIdentifier(currentUserSid),
            expectedRequests: 1,
            (req, _) =>
            {
                observedOrQuery = req.TelemetryPageQuery;
                return new IpcResponse(
                    req.RequestId,
                    Success: true,
                    TelemetryPage: new TelemetryPageResponse(
                        SandboxId: "sbx-8afa5f769fea",
                        Tab: TelemetryPageTab.Api,
                        Page: 1,
                        PageSize: 50,
                        TotalCount: 0,
                        TotalPages: 0,
                        LastSequence: 10,
                        ApiEvents: []));
            },
            ["telemetry", "api", "sbx-8afa5f769fea", "--flagged", "--category", "Memory", "--filter", "api:contains:VirtualAlloc", "--filter", "api:contains:WriteProcessMemory", "--logic", "or", "--json"],
            (o, e) => new CliRuntimeEnvironment(pipeName: apiOrPipe, stdout: o, stderr: e, isInteractiveOverride: false),
            ct);
        Assert.True(orExit == 0, $"telemetry api --logic or failed: {orErr}");
        Assert.Equal("Flagged:Memory", observedOrQuery?.FilterKey);
        Assert.Equal(TelemetryFilterLogic.Or, observedOrQuery?.FilterGroup?.Logic);
        Assert.Equal(2, observedOrQuery?.FilterGroup?.Conditions.Count);

        (int pidOrExit, _, _) = await InvokeCliAsync(
            ["telemetry", "api", "sbx-8afa5f769fea", "--pid", "1200", "--filter", "api:contains:VirtualAlloc", "--logic", "or", "--json"],
            (o, e) => new CliRuntimeEnvironment(pipeName: $"Sandvisor.Never.{Guid.NewGuid():N}", stdout: o, stderr: e, isInteractiveOverride: false));
        Assert.Equal(CliExitCodes.UsageError, pidOrExit);

        string sigPipe = $"Sandvisor.Cli.SignalsFilter.{Guid.NewGuid():N}";
        (int sigExit, string sigOut, string sigErr) = await InvokeCliWithScriptedPipeAsync(
            sigPipe,
            new SecurityIdentifier(currentUserSid),
            expectedRequests: 1,
            (req, _) => new IpcResponse(req.RequestId, Success: true, TelemetrySummary: summary),
            ["telemetry", "signals", "sbx-8afa5f769fea", "--severity", "high", "--pid", "1200", "--json"],
            (o, e) => new CliRuntimeEnvironment(pipeName: sigPipe, stdout: o, stderr: e, isInteractiveOverride: false),
            ct);
        Assert.True(sigExit == 0, $"telemetry signals failed: {sigErr}");
        using JsonDocument sigDoc = JsonDocument.Parse(sigOut);
        JsonElement sigArray = sigDoc.RootElement.GetProperty("data").GetProperty("signals");
        Assert.Equal(1, sigArray.GetArrayLength());
        Assert.Equal("HighMatch", sigArray[0].GetProperty("signalCode").GetString());

        (int conflictExit, _, _) = await InvokeCliAsync(
            ["telemetry", "signals", "sbx-8afa5f769fea", "--severity", "high", "--min-severity", "low", "--json"],
            (o, e) => new CliRuntimeEnvironment(pipeName: $"Sandvisor.Never.{Guid.NewGuid():N}", stdout: o, stderr: e, isInteractiveOverride: false));
        Assert.Equal(CliExitCodes.UsageError, conflictExit);

        (int badSevExit, _, string badSevErr) = await InvokeCliAsync(
            ["telemetry", "signals", "sbx-8afa5f769fea", "--severity", "bogus", "--json"],
            (o, e) => new CliRuntimeEnvironment(pipeName: $"Sandvisor.Never.{Guid.NewGuid():N}", stdout: o, stderr: e, isInteractiveOverride: false));
        Assert.Equal(CliExitCodes.UsageError, badSevExit);
        Assert.Contains("--severity", badSevErr, StringComparison.Ordinal);
        Assert.DoesNotContain("--min-severity", badSevErr, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TelemetryExtractTellsThePasswordAndWhatIsMissingAsync(bool asJson)
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string pipeName = $"Sandvisor.CliExtract.{Guid.NewGuid():N}";
        const string ZipPath = @"C:\Temp\artifacts.zip";
        const string Warning = "Some files could not be exported.";
        string[] args = ["telemetry", "extract", "sbx-8afa5f769fea", "-o", ZipPath];

        (int exit, string stdout, string stderr) = await InvokeCliWithScriptedPipeAsync(
            pipeName,
            WindowsIdentity.GetCurrent().User!,
            expectedRequests: 1,
            (req, _) =>
            {
                Assert.Equal(IpcCommandNames.ExtractArtifacts, req.Command);
                return new IpcResponse(req.RequestId, Success: true, ExtractedArtifactPath: ZipPath, WarningMessage: Warning);
            },
            asJson ? [.. args, "--json"] : args,
            (o, e) => new CliRuntimeEnvironment(pipeName: pipeName, stdout: o, stderr: e, isInteractiveOverride: false),
            ct);

        Assert.True(exit == 0, $"telemetry extract failed: {stderr}");
        if (asJson)
        {
            using JsonDocument document = JsonDocument.Parse(stdout);
            Assert.Equal("infected", document.RootElement.GetProperty("data").GetProperty("password").GetString());
            Assert.Equal(Warning, Assert.Single(document.RootElement.GetProperty("warnings").EnumerateArray()).GetString());
        }
        else
        {
            Assert.Contains("Password: infected", stdout, StringComparison.Ordinal);
            Assert.Contains(Warning, stderr, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task DesktopAppActivatorStartDetachedProcessDoesNotInheritRedirectedPipeHandlesAsync()
    {
        string cmdLine = DesktopAppActivator.BuildWindowsCommandLine(
            @"C:\Program Files\Sandvisor\Sandvisor.App.exe",
            ["--attach", "eph-1234567890", @"C:\Users\Demo User\file ""quoted""\"]);
        Assert.Equal(
            "\"C:\\Program Files\\Sandvisor\\Sandvisor.App.exe\" --attach eph-1234567890 \"C:\\Users\\Demo User\\file \\\"quoted\\\"\\\\\"",
            cmdLine);

        // Real OS boundary test: hold an inheritable pipe write handle while spawning a sleeping
        // child via StartDetachedProcessWithoutInheritedHandles. After closing our own write end,
        // the read end MUST immediately observe EOF (0 bytes) while the child is still alive.
        using var pipeServer = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.Inheritable);
        var pipeClient = new AnonymousPipeClientStream(PipeDirection.Out, pipeServer.ClientSafePipeHandle);
        string cmdExe = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        int childPid = 0;
        try
        {
            childPid = DesktopAppActivator.StartDetachedProcessWithoutInheritedHandles(
                cmdExe,
                ["/c", "ping", "-n", "15", "127.0.0.1", ">nul"]);
            Assert.True(childPid > 0);

            // Close parent's write handle and verify no handle was leaked into the child process.
            pipeClient.Dispose();
            pipeServer.DisposeLocalCopyOfClientHandle();

            byte[] buf = new byte[16];
            int read = await pipeServer.ReadAsync(buf, TestContext.Current.CancellationToken)
                .AsTask()
                .WaitAsync(TimeSpan.FromSeconds(2), TestContext.Current.CancellationToken);
            Assert.Equal(0, read);
        }
        finally
        {
            pipeClient.Dispose();
            if (childPid > 0)
            {
                try
                {
                    using Process child = Process.GetProcessById(childPid);
                    if (!child.HasExited)
                    {
                        child.Kill(entireProcessTree: true);
                    }
                }
                catch (ArgumentException)
                {
                    // Child already exited.
                }
                catch (InvalidOperationException)
                {
                    // Child already exited.
                }
            }
        }
    }

    private static async Task<(int ExitCode, string Stdout, string Stderr)> InvokeCliAsync(
        string[] args,
        Func<StringWriter, StringWriter, CliRuntimeEnvironment> envFactory)
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        CliRuntimeEnvironment env = envFactory(stdout, stderr);
        int exitCode = await CliProgram.RunAsync(args, env, TestContext.Current.CancellationToken);
        return (exitCode, stdout.ToString(), stderr.ToString());
    }

    private static void SeedTelemetryDatabase(string dataRoot, string sandboxId, string sandboxName)
    {
        string dbPath = SandboxTelemetryDatabase.GetDatabasePath(dataRoot, sandboxId);
        Directory.CreateDirectory(Path.GetDirectoryName(dbPath)!);
        DateTimeOffset t0 = DateTimeOffset.UtcNow.AddMinutes(-2);

        var batch = new GuestTelemetryBatch(
            LastSequence: 10,
            Processes:
            [
                new TelemetryProcessRecord(
                    ProcessId: 1000,
                    ParentProcessId: 4,
                    ImageName: "launcher.exe",
                    ImagePath: @"C:\Tools\launcher.exe",
                    CommandLine: "launcher.exe",
                    StartedAtUtc: t0,
                    IsAlive: true,
                    ProcessStartKey: 10001),
                new TelemetryProcessRecord(
                    ProcessId: 1200,
                    ParentProcessId: 1000,
                    ImageName: "sample.exe",
                    ImagePath: @"C:\Tools\sample.exe",
                    CommandLine: @"C:\Tools\sample.exe --test",
                    StartedAtUtc: t0.AddSeconds(2),
                    IsAlive: true,
                    ProcessStartKey: 10002,
                    ParentProcessStartKey: 10001),
            ],
            Files:
            [
                new TelemetryFileEvent(
                    Sequence: 5,
                    TimestampUtc: t0.AddSeconds(3),
                    Action: "Created",
                    Path: @"C:\Users\admin\Desktop\dropped.bin",
                    ProcessName: "sample.exe",
                    ProcessId: 1200,
                    SizeBytes: 4096,
                    CanExtract: true),
            ],
            Registry:
            [
                new TelemetryRegistryEvent(
                    Sequence: 6,
                    TimestampUtc: t0.AddSeconds(4),
                    Action: "SetValue",
                    KeyPath: @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    ValueName: "Demo",
                    ValueData: @"C:\Tools\sample.exe",
                    ProcessName: "sample.exe",
                    ProcessId: 1200,
                    IsPersistence: true),
            ],
            Network:
            [
                new TelemetryNetworkEvent(
                    Sequence: 7,
                    TimestampUtc: t0.AddSeconds(5),
                    Protocol: "TCP",
                    RemoteEndpoint: "93.184.216.34",
                    DomainName: "example.com",
                    RemotePort: 443,
                    ProcessName: "sample.exe",
                    ProcessId: 1200,
                    IsBlocked: false),
            ],
            ProcessIconsBase64: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [@"C:\Tools\sample.exe"] = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==",
            });

        using var db = new SandboxTelemetryDatabase(sandboxId, sandboxName, dbPath);
        db.MergeGuestBatch(sandboxName, batch);
    }

    private static async Task<(int ExitCode, string Stdout, string Stderr)> InvokeCliWithScriptedPipeAsync(
        string pipeName,
        SecurityIdentifier allowedUserSid,
        int expectedRequests,
        Func<IpcRequest, int, IpcResponse> handler,
        string[] args,
        Func<StringWriter, StringWriter, CliRuntimeEnvironment> envFactory,
        CancellationToken cancellationToken)
    {
        using var serverCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        serverCts.CancelAfter(TimeSpan.FromSeconds(15));

        int receivedRequests = 0;
        Task serverTask = RunScriptedPipeServerAsync(
            pipeName,
            allowedUserSid,
            expectedRequests,
            (req, index) =>
            {
                Interlocked.Increment(ref receivedRequests);
                return handler(req, index);
            },
            serverCts.Token);

        (int ExitCode, string Stdout, string Stderr) result;
        try
        {
            result = await InvokeCliAsync(args, envFactory);
        }
        catch
        {
            await serverCts.CancelAsync();
            try
            {
                await serverTask;
            }
            catch (OperationCanceledException)
            {
            }

            throw;
        }

        if (!serverTask.IsCompleted)
        {
            serverCts.CancelAfter(TimeSpan.FromSeconds(5));
        }

        try
        {
            await serverTask;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException(
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"Scripted pipe server '{pipeName}' timed out after receiving {Volatile.Read(ref receivedRequests)}/{expectedRequests} request(s) (CLI exit={result.ExitCode}, stderr='{result.Stderr.Trim()}')."));
        }

        return result;
    }

    private static async Task RunScriptedPipeServerAsync(
        string pipeName,
        SecurityIdentifier allowedUserSid,
        int expectedRequests,
        Func<IpcRequest, int, IpcResponse> handler,
        CancellationToken cancellationToken)
    {
        for (int i = 0; i < expectedRequests; i++)
        {
            var pipeSecurity = new PipeSecurity();
            pipeSecurity.AddAccessRule(new PipeAccessRule(
                allowedUserSid,
                PipeAccessRights.ReadWrite,
                AccessControlType.Allow));

            await using NamedPipeServerStream server = NamedPipeServerStreamAcl.Create(
                pipeName,
                PipeDirection.InOut,
                NamedPipeServerStream.MaxAllowedServerInstances,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous,
                inBufferSize: 4096,
                outBufferSize: 4096,
                pipeSecurity);

            await server.WaitForConnectionAsync(cancellationToken);
            IpcRequest? request = await IpcFraming.ReceiveAsync(
                server,
                SandvisorIpcJsonContext.Default.IpcRequest,
                cancellationToken);
            Assert.NotNull(request);

            IpcResponse response = handler(request, i);
            await IpcFraming.SendAsync(server, response, SandvisorIpcJsonContext.Default.IpcResponse, cancellationToken);
            await server.FlushAsync(cancellationToken);
            server.WaitForPipeDrain();
        }
    }

    private static int GetFreeLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static async Task<RealCliServiceFixture> CreateRealServiceFixtureAsync(
        string dataRoot,
        string pipeName,
        CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(dataRoot);
        var configStore = new SandvisorConfigStore(dataRoot);
        var vhdxManager = new VhdxManager();
        var baseImageBuilder = new BaseImageBuilder(vhdxManager);
        var hcsComputeManager = new HcsComputeManager();
        var hcnNetworkManager = new HcnNetworkManager();
        var warmStandbyPool = new WarmStandbyPool(configStore, hcsComputeManager, hcnNetworkManager, vhdxManager);

        var orchestrator = new SandboxOrchestrator(
            configStore,
            hcsComputeManager,
            hcnNetworkManager,
            vhdxManager,
            baseImageBuilder,
            warmStandbyPool,
            templateProvisioningHook: null,
            logger: NullLogger<SandboxOrchestrator>.Instance,
            ownsDependencies: true,
            hostPrerequisiteProbe: FakeHostPrerequisiteProbe.CreateReady());

        await orchestrator.InitializeAsync(cancellationToken);

        var currentUserSid = new SecurityIdentifier(ProcessTokenHelper.GetCurrentUserSid());
        var ipcServer = new NamedPipeIpcServer(orchestrator, pipeName, allowedUserSid: currentUserSid);
        ipcServer.Start();

        return new RealCliServiceFixture(configStore, vhdxManager, orchestrator, ipcServer);
    }

    private sealed class RealCliServiceFixture(
        SandvisorConfigStore configStore,
        VhdxManager vhdxManager,
        SandboxOrchestrator orchestrator,
        NamedPipeIpcServer ipcServer) : IAsyncDisposable
    {
        public SandvisorConfigStore ConfigStore => configStore;

        public SandboxOrchestrator Orchestrator => orchestrator;

        public async Task<BaseImageRecord> SeedBaseImageAsync(
            string id,
            string name,
            string protectedPasswordBase64,
            CancellationToken cancellationToken)
        {
            Directory.CreateDirectory(configStore.BaseImagesDirectory);
            string vhdxPath = Path.Combine(configStore.BaseImagesDirectory, $"{id}.vhdx");
            vhdxManager.CreateDynamicBaseVhdx(vhdxPath, TestVhdxVirtualSizeBytes, TestVhdxBlockSizeBytes);
            File.SetAttributes(vhdxPath, FileAttributes.ReadOnly);

            var record = new BaseImageRecord(
                Id: id,
                Name: name,
                EditionName: "Windows 11 Pro",
                VhdxPath: vhdxPath,
                VirtualSizeBytes: (long)TestVhdxVirtualSizeBytes,
                FileSizeBytes: new FileInfo(vhdxPath).Length,
                GuestUsername: SandvisorConstants.DefaultGuestUsername,
                ProtectedPasswordBase64: protectedPasswordBase64,
                CreatedAtUtc: DateTimeOffset.UtcNow,
                GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);

            await configStore.UpsertBaseImageAsync(record, cancellationToken);
            return record;
        }

        public async Task<SoftwareTemplateRecord> SeedSealedTemplateAsync(
            string id,
            string name,
            string baseImageId,
            string protectedPasswordBase64,
            CancellationToken cancellationToken)
        {
            SandvisorStateDocument state = await configStore.GetStateAsync(cancellationToken);
            BaseImageRecord parent = state.BaseImages.Single(b => b.Id == baseImageId);

            Directory.CreateDirectory(configStore.TemplatesDirectory);
            string vhdxPath = Path.Combine(configStore.TemplatesDirectory, $"{id}.vhdx");
            vhdxManager.CreateDifferencingVhdx(vhdxPath, parent.VhdxPath);
            File.SetAttributes(vhdxPath, FileAttributes.ReadOnly);

            var record = new SoftwareTemplateRecord(
                Id: id,
                Name: name,
                Description: "Test template",
                BaseImageId: baseImageId,
                VhdxPath: vhdxPath,
                InstalledSoftware: [],
                IsSealedReadOnly: true,
                CreatedAtUtc: DateTimeOffset.UtcNow,
                UpdatedAtUtc: DateTimeOffset.UtcNow,
                TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion,
                GuestUsername: SandvisorConstants.DefaultGuestUsername,
                ProtectedPasswordBase64: protectedPasswordBase64);

            await configStore.UpsertTemplateAsync(record, cancellationToken);
            return record;
        }

        public async ValueTask DisposeAsync()
        {
            await ipcServer.DisposeAsync();
            await orchestrator.DisposeAsync();
        }
    }

    [Fact]
    public async Task TelemetryHistoryCliCommandsAndKeepTelemetryDeleteWorkOverRealNamedPipeAsync()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string workspace = Path.Combine(Path.GetTempPath(), $"SandvisorCliHistory_{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);
        string dataRoot = Path.Combine(workspace, "data");
        string pipeName = $"SandvisorTestCliHistory_{Guid.NewGuid():N}";
        string exportHtml = Path.Combine(workspace, "cli-report.html");

        try
        {
            await using RealCliServiceFixture fixture = await CreateRealServiceFixtureAsync(dataRoot, pipeName, ct);
            string ownerSid = ProcessTokenHelper.GetCurrentUserSid();
            DateTimeOffset t0 = DateTimeOffset.UtcNow.AddMinutes(-5);

            // Seed one archived ephemeral record.
            string ephId = "eph-a1b2c3d4";
            string ephDbPath = SandboxTelemetryDatabase.GetDatabasePath(dataRoot, ephId);
            using (var db = new SandboxTelemetryDatabase(ephId, "UnknownSetup.exe", ephDbPath))
            {
                db.MergeGuestBatch("UnknownSetup.exe", new GuestTelemetryBatch(
                    LastSequence: 1,
                    Processes: [new TelemetryProcessRecord(1234, 100, "UnknownSetup.exe", @"C:\UnknownSetup.exe", null, t0, t0.AddSeconds(20), 0, true, false)],
                    Files: [],
                    Registry: [],
                    Network: []), ownerSid: ownerSid);
                db.MarkArchived(new TelemetryArchiveMetadata(
                    ephId, "UnknownSetup.exe", LifecycleMode.Ephemeral, ownerSid, "Default", null, false, t0, t0.AddSeconds(20), true, false));
            }

            // Seed one persistent sandbox to verify `sandbox delete --keep-telemetry`.
            string persistId = "sbx-11223344";
            string persistVhdx = Path.Combine(dataRoot, "sandboxes", persistId, "active.vhdx");
            Directory.CreateDirectory(Path.GetDirectoryName(persistVhdx)!);
            await File.WriteAllBytesAsync(persistVhdx, [0x01], ct);
            await fixture.ConfigStore.UpsertSandboxAsync(new SandboxProfile(
                Id: persistId,
                Name: "CliKeepBox",
                TemplateId: "tpl-1",
                LifecycleMode: LifecycleMode.Persistent,
                ActiveVhdxPath: persistVhdx,
                SavedStateFilePath: null,
                Resources: new ResourceQuotaSettings(),
                Gpu: new GpuSettings(GpuMode.Disabled),
                Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
                Redirection: new DeviceRedirectionSettings(),
                SharedFolders: [],
                Snapshots: [],
                BorderAccentHex: "#0066CC",
                PinnedOnHome: false,
                CreatedAtUtc: t0,
                LastUsedAtUtc: t0,
                OwnerSid: ownerSid), ct);
            string persistDbPath = SandboxTelemetryDatabase.GetDatabasePath(dataRoot, persistId);
            using (var pdb = new SandboxTelemetryDatabase(persistId, "CliKeepBox", persistDbPath))
            {
                pdb.MergeGuestBatch("CliKeepBox", new GuestTelemetryBatch(
                    LastSequence: 1,
                    Processes: [new TelemetryProcessRecord(2000, 100, "demo.exe", @"C:\demo.exe", null, t0, t0.AddSeconds(5), 0, true, false)],
                    Files: [],
                    Registry: [],
                    Network: []), ownerSid: ownerSid);
            }

            CliRuntimeEnvironment MakeEnv(StringWriter stdout, StringWriter stderr) => new(
                pipeName: pipeName,
                stdout: stdout,
                stderr: stderr,
                isInteractiveOverride: false,
                isElevatedOverride: false,
                sessionIdOverride: 1,
                userProfileDirectory: Path.Combine(workspace, "profile"),
                currentDirectory: workspace,
                getEnvironmentVariable: static _ => null);

            // 1. telemetry list --archived --json
            (int listExit, string listOut, string listErr) = await InvokeCliAsync(["telemetry", "list", "--archived", "--json"], MakeEnv);
            Assert.Equal(CliExitCodes.Success, listExit);
            Assert.True(string.IsNullOrWhiteSpace(listErr), listErr);
            using (JsonDocument listDoc = JsonDocument.Parse(listOut))
            {
                JsonElement items = listDoc.RootElement.GetProperty("data").GetProperty("items");
                Assert.Equal(1, items.GetArrayLength());
                Assert.Equal(ephId, items[0].GetProperty("sandboxId").GetString());
                Assert.True(items[0].GetProperty("isArchived").GetBoolean());
            }

            // 2. telemetry rename by name -> resolves archived record from overview!
            (int renExit, _, string renErr) = await InvokeCliAsync(["telemetry", "rename", "UnknownSetup.exe", "Analyzed Sample", "--json"], MakeEnv);
            Assert.Equal(CliExitCodes.Success, renExit);
            Assert.True(string.IsNullOrWhiteSpace(renErr), renErr);

            // 3. telemetry export -> writes self-contained HTML report.
            (int expExit, _, string expErr) = await InvokeCliAsync(["telemetry", "export", "Analyzed Sample", "--format", "html", "-o", exportHtml, "--json"], MakeEnv);
            Assert.Equal(CliExitCodes.Success, expExit);
            Assert.True(string.IsNullOrWhiteSpace(expErr), expErr);
            Assert.True(File.Exists(exportHtml));
            Assert.Contains("Analyzed Sample", await File.ReadAllTextAsync(exportHtml, ct), StringComparison.Ordinal);

            // 4. sandbox delete --keep-telemetry preserves DB as archived!
            (int keepDelExit, _, string keepDelErr) = await InvokeCliAsync(["sandbox", "delete", persistId, "--keep-telemetry", "--yes", "--json"], MakeEnv);
            Assert.Equal(CliExitCodes.Success, keepDelExit);
            Assert.True(string.IsNullOrWhiteSpace(keepDelErr), keepDelErr);
            Assert.False(File.Exists(persistVhdx));
            Assert.True(File.Exists(persistDbPath));

            // 5. telemetry delete removes both archived records.
            (int delTelExit, _, string delTelErr) = await InvokeCliAsync(["telemetry", "delete", ephId, persistId, "--yes", "--json"], MakeEnv);
            Assert.Equal(CliExitCodes.Success, delTelExit);
            Assert.True(string.IsNullOrWhiteSpace(delTelErr), delTelErr);
            Assert.False(File.Exists(ephDbPath));
            Assert.False(File.Exists(persistDbPath));

            // 6. settings get/set max-ephemeral-history (including negative positional '-1' for unlimited!)
            (int getSetExit, string getSetOut, string getSetErr) = await InvokeCliAsync(["settings", "get", "max-ephemeral-history", "--json"], MakeEnv);
            Assert.Equal(CliExitCodes.Success, getSetExit);
            Assert.True(string.IsNullOrWhiteSpace(getSetErr), getSetErr);
            Assert.Contains("\"50\"", getSetOut, StringComparison.Ordinal);

            // Setting '-1' as a negative numeric positional must not trigger "Unknown option '-1'" (requires admin on service,
            // so verify parsing succeeds and passes past CLI usage validation with Elevated override or checking exit code != Usage).
            CliRuntimeEnvironment MakeAdminEnv(StringWriter stdout, StringWriter stderr) => new(
                pipeName: pipeName,
                stdout: stdout,
                stderr: stderr,
                isInteractiveOverride: false,
                isElevatedOverride: true,
                sessionIdOverride: 1,
                userProfileDirectory: Path.Combine(workspace, "profile"),
                currentDirectory: workspace,
                getEnvironmentVariable: static _ => null);
            (int negExit, _, string negErr) = await InvokeCliAsync(["settings", "set", "max-ephemeral-history", "-1", "--json"], MakeAdminEnv);
            Assert.NotEqual(CliExitCodes.UsageError, negExit);
            Assert.DoesNotContain("Unknown option '-1'", negErr, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (Directory.Exists(workspace))
            {
                try
                {
                    Directory.Delete(workspace, recursive: true);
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

    [Fact]
    public async Task AppRunReusesThePersistentSandboxItCreatedTheFirstTime()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        var currentUserSid = new SecurityIdentifier(ProcessTokenHelper.GetCurrentUserSid());
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var state = new SandvisorStateDocument(
            SchemaVersion: 5,
            Settings: new SandvisorGlobalSettings(
                _tempRoot,
                AppDefaults: new AppDefaultSettings(
                    LaunchMode: AppLaunchModePreference.Persistent,
                    ReclickMode: AppReclickPreference.OpenWindowInSameSandbox)),
            BaseImages:
            [
                new BaseImageRecord(
                    Id: "base-run",
                    Name: "Win11 Base",
                    EditionName: "Windows 11 Pro",
                    VhdxPath: Path.Combine(_tempRoot, "base-run.vhdx"),
                    VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
                    FileSizeBytes: 12L * 1024 * 1024 * 1024,
                    GuestUsername: SandvisorConstants.DefaultGuestUsername,
                    ProtectedPasswordBase64: string.Empty,
                    CreatedAtUtc: now,
                    GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion),
            ],
            Templates:
            [
                new SoftwareTemplateRecord(
                    Id: "tpl-run",
                    Name: "Daily Apps",
                    Description: "Daily apps",
                    BaseImageId: "base-run",
                    VhdxPath: Path.Combine(_tempRoot, "tpl-run.vhdx"),
                    InstalledSoftware: ["Notepad++"],
                    IsSealedReadOnly: true,
                    CreatedAtUtc: now,
                    UpdatedAtUtc: now,
                    TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion,
                    SoftwareInventory:
                    [
                        new TemplateSoftwareEntry(
                            DisplayName: "Notepad++",
                            WingetId: "Notepad++.Notepad++",
                            LaunchTarget: new GuestAppLaunchTarget(GuestAppLaunchKind.Executable, @"C:\Program Files\Notepad++\notepad++.exe"),
                            IsLaunchableGuiApp: true),
                    ]),
            ],
            Sandboxes: []);
        string autoId = SandboxAppIdentity.BuildAutoAppId("tpl-run", "Notepad++.Notepad++");
        List<IpcRequest> requests = [];
        SandboxAppEntry? savedDuringLaunch = null;
        TemplateSoftwareJobState? softwareJob = null;

        IpcResponse Respond(IpcRequest request, int index)
        {
            requests.Add(request);
            switch (request.Command)
            {
                case IpcCommandNames.LaunchSandbox:
                    if (savedDuringLaunch is not null)
                    {
                        state = state with { Apps = [savedDuringLaunch] };
                    }

                    return new IpcResponse(
                        request.RequestId,
                        Success: true,
                        LaunchedSandbox: new RunningSandboxInfo(
                            SandboxId: request.Launch!.SandboxId ?? "sbx-run-01",
                            ComputeSystemId: "vm-run-01",
                            Name: "Notepad++",
                            LifecycleMode: request.Launch.LifecycleMode,
                            State: SandboxInstanceState.Running,
                            ActiveWindowCount: 1,
                            ActiveProcessCount: 1,
                            LocalRdpTunnelPort: 51234,
                            BorderAccentHex: "#0066CC",
                            GuestUsername: "admin",
                            ProtectedPasswordBase64: null,
                            StartedAtUtc: now));
                case IpcCommandNames.UpsertSandboxApp:
                    SandboxAppEntry saved = request.AppEntry!.Id.Length > 0
                        ? request.AppEntry
                        : request.AppEntry with { Id = "app-assigned-by-service" };
                    state = state with { Apps = [saved] };
                    return new IpcResponse(request.RequestId, Success: true, AppEntry: saved);
                default:
                    return new IpcResponse(
                        request.RequestId,
                        Success: true,
                        State: state,
                        RunningSandboxes: [],
                        TemplateSoftwareJob: softwareJob);
            }
        }

        await RunAppAsync("Notepad++", expectedRequests: 4);
        LaunchSandboxRequest firstLaunch = Assert.Single(requests, static request => request.Launch is not null).Launch!;
        Assert.Equal(LifecycleMode.Persistent, firstLaunch.LifecycleMode);
        Assert.Null(firstLaunch.SandboxId);
        SandboxAppEntry savedApp = Assert.Single(state.Apps!);
        Assert.Equal("sbx-run-01", savedApp.BoundPersistentSandboxId);
        Assert.Equal(string.Empty, Assert.Single(requests, static request => request.AppEntry is not null).AppEntry!.Id);

        // The saved app has a new ID. A script that uses the first one still opens the same sandbox.
        requests.Clear();
        await RunAppAsync(autoId, expectedRequests: 2);
        Assert.Equal("sbx-run-01", requests[^1].Launch!.SandboxId);

        // The user saves the app as offline while it starts for the first time. That choice stays, in the same entry.
        savedDuringLaunch = savedApp with
        {
            Id = "app-saved-in-ui",
            BoundPersistentSandboxId = null,
            Network = new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
        };
        state = state with { Apps = null };
        await RunAppAsync("Notepad++", expectedRequests: 4);
        SandboxAppEntry bound = Assert.Single(state.Apps!);
        Assert.Equal("app-saved-in-ui", bound.Id);
        Assert.Equal("sbx-run-01", bound.BoundPersistentSandboxId);
        Assert.Equal(NetworkIsolationMode.AirGapped, bound.Network?.Mode);

        // An install or an edit unlocks the template. The app still exists, so the error says why it cannot start.
        state = state with { Templates = [state.Templates[0] with { IsSealedReadOnly = false }] };
        softwareJob = new TemplateSoftwareJobState(
            OperationId: "job-run",
            TemplateId: "tpl-run",
            TemplateName: "Daily Apps",
            Phase: TemplateSoftwareJobPhase.RunningQueue,
            IsRunning: true,
            IsCompleted: false,
            AutoSeal: true,
            OpenRdpAfter: false,
            PendingReboot: false,
            WinGetReady: true,
            Items: [],
            LogTail: null,
            StartedAtUtc: now);
        (int installingExit, string installingError) = await InvokeAppRunAsync("Notepad++", expectedRequests: 1);
        Assert.Equal(CliExitCodes.PreconditionFailed, installingExit);
        Assert.Contains("software is being installed", installingError, StringComparison.Ordinal);

        softwareJob = null;
        (int unfinalizedExit, string unfinalizedError) = await InvokeAppRunAsync("Notepad++", expectedRequests: 1);
        Assert.Equal(CliExitCodes.PreconditionFailed, unfinalizedExit);
        Assert.Contains("is not finalized", unfinalizedError, StringComparison.Ordinal);

        (int missingExit, _) = await InvokeAppRunAsync("Not Installed", expectedRequests: 1);
        Assert.Equal(CliExitCodes.NotFound, missingExit);

        async Task RunAppAsync(string app, int expectedRequests)
        {
            (int exitCode, string error) = await InvokeAppRunAsync(app, expectedRequests);
            Assert.True(exitCode == CliExitCodes.Success, error);
            Assert.True(string.IsNullOrWhiteSpace(error), error);
        }

        async Task<(int ExitCode, string Error)> InvokeAppRunAsync(string app, int expectedRequests)
        {
            string pipeName = $"sv-cli-app-run-{Guid.NewGuid():N}";
            (int exitCode, _, string error) = await InvokeCliWithScriptedPipeAsync(
                pipeName,
                currentUserSid,
                expectedRequests,
                Respond,
                args: ["app", "run", app, "--no-attach", "--json"],
                envFactory: (stdout, stderr) => new CliRuntimeEnvironment(
                    pipeName: pipeName,
                    stdout: stdout,
                    stderr: stderr,
                    isInteractiveOverride: false,
                    isElevatedOverride: false,
                    sessionIdOverride: 1,
                    userProfileDirectory: _tempRoot,
                    currentDirectory: _tempRoot,
                    getEnvironmentVariable: static _ => null),
                cancellationToken: ct);
            return (exitCode, error);
        }
    }

    [Fact]
    public async Task BackgroundFlagForwardsStartInBackgroundToServiceAndSilentAttachToDesktopApp()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        var currentUserSid = new SecurityIdentifier(ProcessTokenHelper.GetCurrentUserSid());
        string workspace = Path.Combine(Path.GetTempPath(), $"sv-cli-bg-{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);
        string targetFile = Path.Combine(workspace, "demo.txt");
        await File.WriteAllTextAsync(targetFile, "hello", ct);

        try
        {
            var runningInfo = new RunningSandboxInfo(
                SandboxId: "sbx-bg-01",
                ComputeSystemId: "vm-bg-01",
                Name: "BgBox",
                LifecycleMode: LifecycleMode.Persistent,
                State: SandboxInstanceState.Running,
                ActiveWindowCount: 0,
                ActiveProcessCount: 1,
                LocalRdpTunnelPort: 51234,
                BorderAccentHex: "#0066CC",
                GuestUsername: "admin",
                ProtectedPasswordBase64: null,
                StartedAtUtc: DateTimeOffset.UtcNow);

            var recordedActivations = new List<string[]>();
            var recordedRequests = new List<IpcRequest>();

            CliRuntimeEnvironment MakeEnv(string pipeName, StringWriter stdout, StringWriter stderr) => new(
                pipeName: pipeName,
                stdout: stdout,
                stderr: stderr,
                isInteractiveOverride: false,
                isElevatedOverride: false,
                sessionIdOverride: 1,
                userProfileDirectory: workspace,
                currentDirectory: workspace,
                getEnvironmentVariable: static _ => null,
                desktopActivator: (args, _) =>
                {
                    recordedActivations.Add(args);
                    return Task.FromResult<(bool, string?)>((true, null));
                });

            var persistedProfile = new SandboxProfile(
                Id: "sbx-bg-01",
                Name: "BgBox",
                TemplateId: "tpl-bg-01",
                LifecycleMode: LifecycleMode.Persistent,
                ActiveVhdxPath: Path.Combine(workspace, "sbx-bg-01.vhdx"),
                SavedStateFilePath: null,
                Resources: new ResourceQuotaSettings(),
                Gpu: new GpuSettings(GpuMode.Disabled),
                Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
                Redirection: new DeviceRedirectionSettings(),
                SharedFolders: [],
                Snapshots: [],
                BorderAccentHex: "#0066CC",
                PinnedOnHome: false,
                CreatedAtUtc: DateTimeOffset.UtcNow,
                LastUsedAtUtc: DateTimeOffset.UtcNow);

            var statusState = new SandvisorStateDocument(
                SchemaVersion: 4,
                Settings: new SandvisorGlobalSettings(SandvisorConstants.DefaultDataRoot),
                BaseImages: [],
                Templates: [],
                Sandboxes: [persistedProfile]);

            // 1. sandvisor run --mode ephemeral --background <file>
            string pipeRun = $"sv-cli-bg-run-{Guid.NewGuid():N}";
            (int runExit, _, string runErr) = await InvokeCliWithScriptedPipeAsync(
                pipeRun,
                currentUserSid,
                expectedRequests: 1,
                handler: (req, _) =>
                {
                    recordedRequests.Add(req);
                    return new IpcResponse(req.RequestId, Success: true, LaunchedSandbox: runningInfo);
                },
                args: ["run", "--mode", "ephemeral", "--background", "--json", targetFile],
                envFactory: (o, e) => MakeEnv(pipeRun, o, e),
                cancellationToken: ct);
            Assert.Equal(CliExitCodes.Success, runExit);
            Assert.True(string.IsNullOrWhiteSpace(runErr), runErr);
            Assert.True(recordedRequests[^1].Launch?.StartInBackground);
            Assert.Equal(["--attach", "sbx-bg-01", "--background"], recordedActivations[^1]);
            Assert.True(DesktopAppActivator.IsBackgroundActivation(recordedActivations[^1]));

            // 2. sandvisor sandbox start <id> --background (GetStatus resolve + LaunchSandbox)
            string pipeStart = $"sv-cli-bg-start-{Guid.NewGuid():N}";
            (int startExit, _, string startErr) = await InvokeCliWithScriptedPipeAsync(
                pipeStart,
                currentUserSid,
                expectedRequests: 2,
                handler: (req, _) =>
                {
                    recordedRequests.Add(req);
                    return string.Equals(req.Command, IpcCommandNames.GetStatus, StringComparison.OrdinalIgnoreCase)
                        ? new IpcResponse(req.RequestId, Success: true, State: statusState, RunningSandboxes: [])
                        : new IpcResponse(req.RequestId, Success: true, LaunchedSandbox: runningInfo);
                },
                args: ["sandbox", "start", "sbx-bg-01", "--background", "--json"],
                envFactory: (o, e) => MakeEnv(pipeStart, o, e),
                cancellationToken: ct);
            Assert.Equal(CliExitCodes.Success, startExit);
            Assert.True(string.IsNullOrWhiteSpace(startErr), startErr);
            Assert.True(recordedRequests[^1].Launch?.StartInBackground);
            Assert.Equal(["--attach", "sbx-bg-01", "--background"], recordedActivations[^1]);

            // 3. sandvisor restart <id> --background (GetStatus resolve + RestartSandbox)
            string pipeRestart = $"sv-cli-bg-restart-{Guid.NewGuid():N}";
            (int restartExit, _, string restartErr) = await InvokeCliWithScriptedPipeAsync(
                pipeRestart,
                currentUserSid,
                expectedRequests: 2,
                handler: (req, _) =>
                {
                    recordedRequests.Add(req);
                    return string.Equals(req.Command, IpcCommandNames.GetStatus, StringComparison.OrdinalIgnoreCase)
                        ? new IpcResponse(req.RequestId, Success: true, State: statusState, RunningSandboxes: [runningInfo])
                        : new IpcResponse(req.RequestId, Success: true, LaunchedSandbox: runningInfo);
                },
                args: ["restart", "sbx-bg-01", "--background", "--json"],
                envFactory: (o, e) => MakeEnv(pipeRestart, o, e),
                cancellationToken: ct);
            Assert.Equal(CliExitCodes.Success, restartExit);
            Assert.True(string.IsNullOrWhiteSpace(restartErr), restartErr);
            Assert.Equal(IpcCommandNames.RestartSandbox, recordedRequests[^1].Command);
            Assert.True(recordedRequests[^1].StartInBackground);
            Assert.Equal(["--attach", "sbx-bg-01", "--background"], recordedActivations[^1]);

            // 4. sandvisor sandbox attach <id> --background
            string pipeAttach = $"sv-cli-bg-attach-{Guid.NewGuid():N}";
            (int attachExit, _, string attachErr) = await InvokeCliWithScriptedPipeAsync(
                pipeAttach,
                currentUserSid,
                expectedRequests: 1,
                handler: (req, _) => new IpcResponse(
                    req.RequestId,
                    Success: true,
                    State: statusState,
                    RunningSandboxes: [runningInfo]),
                args: ["sandbox", "attach", "sbx-bg-01", "--background", "--json"],
                envFactory: (o, e) => MakeEnv(pipeAttach, o, e),
                cancellationToken: ct);
            Assert.Equal(CliExitCodes.Success, attachExit);
            Assert.True(string.IsNullOrWhiteSpace(attachErr), attachErr);
            Assert.Equal(["--attach", "sbx-bg-01", "--background"], recordedActivations[^1]);

            // 5. Round 3 regression guard: sandbox attach --background must fail explicitly on full-desktop
            //    template maintenance sessions and other-user sandboxes rather than exiting 0 silently.
            int activationsBeforeReject = recordedActivations.Count;
            var maintRunning = runningInfo with
            {
                SandboxId = "maint-tpl-01",
                Name = "Template Maintenance",
                State = SandboxInstanceState.Maintenance,
                UseFullDesktopRdp = true,
                MaintenanceTemplateId = "tpl-01",
            };
            string pipeMaint = $"sv-cli-bg-maint-{Guid.NewGuid():N}";
            (int maintExit, _, string maintErr) = await InvokeCliWithScriptedPipeAsync(
                pipeMaint,
                currentUserSid,
                expectedRequests: 1,
                handler: (req, _) => new IpcResponse(
                    req.RequestId,
                    Success: true,
                    State: statusState,
                    RunningSandboxes: [maintRunning]),
                args: ["sandbox", "attach", "maint-tpl-01", "--background", "--json"],
                envFactory: (o, e) => MakeEnv(pipeMaint, o, e),
                cancellationToken: ct);
            Assert.Equal(CliExitCodes.PreconditionFailed, maintExit);
            Assert.Contains("RAIL sandbox sessions", maintErr, StringComparison.OrdinalIgnoreCase);

            var otherUserProfile = persistedProfile with
            {
                Id = "sbx-other-01",
                Name = "Other User Box",
                OwnerSid = "S-1-5-21-111111111-222222222-333333333-1099",
            };
            var otherUserRunning = runningInfo with
            {
                SandboxId = "sbx-other-01",
                Name = "Other User Box",
            };
            var otherUserState = statusState with { Sandboxes = [persistedProfile, otherUserProfile] };
            string pipeOther = $"sv-cli-bg-other-{Guid.NewGuid():N}";
            (int otherExit, _, string otherErr) = await InvokeCliWithScriptedPipeAsync(
                pipeOther,
                currentUserSid,
                expectedRequests: 1,
                handler: (req, _) => new IpcResponse(
                    req.RequestId,
                    Success: true,
                    State: otherUserState,
                    RunningSandboxes: [otherUserRunning]),
                args: ["sandbox", "attach", "sbx-other-01", "--background", "--json"],
                envFactory: (o, e) => MakeEnv(pipeOther, o, e),
                cancellationToken: ct);
            Assert.Equal(CliExitCodes.PreconditionFailed, otherExit);
            Assert.Contains("your own RAIL sandbox sessions", otherErr, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(activationsBeforeReject, recordedActivations.Count);
        }
        finally
        {
            if (Directory.Exists(workspace))
            {
                try
                {
                    Directory.Delete(workspace, recursive: true);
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
}
