using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Compression;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Updates;
using Sandvisor.Core.Virtualization;
using Sandvisor.Service.Ipc;
using Sandvisor.Service.Orchestration;
using Sandvisor.Tests.Helpers;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class HostSecurityHardeningIntegrationTests : IAsyncDisposable
{
    private const ulong TestVhdxVirtualSizeBytes = 16UL * 1024 * 1024;
    private const uint TestVhdxBlockSizeBytes = 1 * 1024 * 1024;
    private const string UserASid = "S-1-5-21-1000000001-2000000002-3000000003-1001";
    private const string UserBSid = "S-1-5-21-1000000001-2000000002-3000000003-1002";
    private const string AdminBSid = "S-1-5-21-1000000001-2000000002-3000000003-500";

    private readonly string _tempRoot;
    private readonly string _originalLanguage;
    private readonly List<string> _junctionsToCleanup = [];

    public HostSecurityHardeningIntegrationTests()
    {
        _originalLanguage = SandvisorLocalizer.ConfiguredLanguage;
        _tempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorSecurityTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    [Fact]
    public async Task Gate1AuthenticodeAndSameDirectoryPolicyEnforcesSignedServiceAndBypassesUnsignedService()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. Verify AuthenticodeVerifier.TryGetSignerThumbprint against a real signed Windows binary vs unsigned temp file.
        string signedSystemBinary = ResolveRealSignedBinaryPath();
        string? realThumbprint = AuthenticodeVerifier.TryGetSignerThumbprint(signedSystemBinary);
        Assert.False(string.IsNullOrWhiteSpace(realThumbprint), $"Expected signed PE '{signedSystemBinary}' to have a SHA-256 thumbprint.");
        Assert.Equal(64, realThumbprint!.Length);

        string unsignedTempExe = Path.Combine(_tempRoot, "Sandvisor.App.exe");
        await File.WriteAllBytesAsync(unsignedTempExe, "MZ_UNSIGNED_STUB_BINARY"u8.ToArray(), ct);
        Assert.Null(AuthenticodeVerifier.TryGetSignerThumbprint(unsignedTempExe));

        IReadOnlySet<string> allowedClients = NamedPipeIpcServer.DefaultAllowedClientExecutables;
        Assert.Contains("sandvisor.exe", allowedClients);
        Assert.DoesNotContain("sandvisor-cli.exe", allowedClients);

        const string FakeInstallServicePath = @"C:\Program Files\Sandvisor\Sandvisor.Service.exe";

        // 2. Unsigned service bypasses Gate 1 cleanly for local dev / dotnet test builds.
        (bool bypassAllowed, string bypassReason) = AuthenticodeVerifier.EvaluateClientAccess(
            clientImagePath: unsignedTempExe,
            serviceImagePath: FakeInstallServicePath,
            serviceSignerThumbprint: null,
            allowedClientFileNames: allowedClients);
        Assert.True(bypassAllowed);
        Assert.Equal("UnsignedServiceBypass", bypassReason);

        // 3. Real Win32 Authenticode verification (no mock resolver): same directory + allowed filename + matching real signer -> Verified!
        string signedBinaryDir = Path.GetDirectoryName(signedSystemBinary)!;
        string signedBinaryName = Path.GetFileName(signedSystemBinary);
        var realBinaryAllowedNames = new HashSet<string>([signedBinaryName], StringComparer.OrdinalIgnoreCase);

        (bool verifiedAllowed, string verifiedReason) = AuthenticodeVerifier.EvaluateClientAccess(
            clientImagePath: signedSystemBinary,
            serviceImagePath: Path.Combine(signedBinaryDir, "Sandvisor.Service.exe"),
            serviceSignerThumbprint: realThumbprint,
            allowedClientFileNames: realBinaryAllowedNames);
        Assert.True(verifiedAllowed);
        Assert.Equal("Verified", verifiedReason);

        // 3b. Canonical sandvisor.exe verifies while a signed same-directory sandvisor-cli.exe hardlink is rejected.
        string signedInstallDir = Path.Combine(_tempRoot, "signed-cli-hardlink");
        Directory.CreateDirectory(signedInstallDir);
        string signedCanonicalCli = Path.Combine(signedInstallDir, "sandvisor.exe");
        string signedLegacyAliasCli = Path.Combine(signedInstallDir, "sandvisor-cli.exe");
        File.Copy(signedSystemBinary, signedCanonicalCli, overwrite: true);
        TestFsHelpers.CreateNtfsHardLink(signedLegacyAliasCli, signedCanonicalCli);

        string simulatedSignedService = Path.Combine(signedInstallDir, "Sandvisor.Service.exe");
        (bool canonicalCliAllowed, string canonicalCliReason) = AuthenticodeVerifier.EvaluateClientAccess(
            clientImagePath: signedCanonicalCli,
            serviceImagePath: simulatedSignedService,
            serviceSignerThumbprint: realThumbprint,
            allowedClientFileNames: allowedClients);
        Assert.True(canonicalCliAllowed, canonicalCliReason);
        Assert.Equal("Verified", canonicalCliReason);

        (bool legacyAliasAllowed, string legacyAliasReason) = AuthenticodeVerifier.EvaluateClientAccess(
            clientImagePath: signedLegacyAliasCli,
            serviceImagePath: simulatedSignedService,
            serviceSignerThumbprint: realThumbprint,
            allowedClientFileNames: allowedClients);
        Assert.False(legacyAliasAllowed);
        Assert.Equal("ExecutableNotAllowed", legacyAliasReason);

        // 4. Foreign directory (real signed binary in a different directory than service) -> InstallDirectoryMismatch!
        (bool foreignDirAllowed, string foreignDirReason) = AuthenticodeVerifier.EvaluateClientAccess(
            clientImagePath: signedSystemBinary,
            serviceImagePath: FakeInstallServicePath,
            serviceSignerThumbprint: realThumbprint,
            allowedClientFileNames: realBinaryAllowedNames);
        Assert.False(foreignDirAllowed);
        Assert.Equal("InstallDirectoryMismatch", foreignDirReason);

        // 5. Same directory + matching real signer + disallowed executable name -> ExecutableNotAllowed!
        (bool badNameAllowed, string badNameReason) = AuthenticodeVerifier.EvaluateClientAccess(
            clientImagePath: signedSystemBinary,
            serviceImagePath: Path.Combine(signedBinaryDir, "Sandvisor.Service.exe"),
            serviceSignerThumbprint: realThumbprint,
            allowedClientFileNames: allowedClients);
        Assert.False(badNameAllowed);
        Assert.Equal("ExecutableNotAllowed", badNameReason);

        // 6. Same directory + allowed filename + unsigned binary (real WinVerifyTrust) -> SignerThumbprintMismatch!
        (bool badSignerAllowed, string badSignerReason) = AuthenticodeVerifier.EvaluateClientAccess(
            clientImagePath: unsignedTempExe,
            serviceImagePath: Path.Combine(_tempRoot, "Sandvisor.Service.exe"),
            serviceSignerThumbprint: realThumbprint,
            allowedClientFileNames: allowedClients);
        Assert.False(badSignerAllowed);
        Assert.Equal("SignerThumbprintMismatch", badSignerReason);

        // 7. End-to-end REAL NamedPipeIpcServer enforcement:
        //    (a) Signed-service server rejects connecting test host with UnauthorizedClient without invoking handler.
        string signedPipeName = $"Sandvisor.Gate1Signed.{Guid.NewGuid():N}";
        int signedHandlerInvocations = 0;
        var currentUserSid = new SecurityIdentifier(ProcessTokenHelper.GetCurrentUserSid());

        await using (var signedServer = new NamedPipeIpcServer(
            requestHandler: (req, _, _) =>
            {
                Interlocked.Increment(ref signedHandlerInvocations);
                return Task.FromResult(new IpcResponse(req.RequestId, Success: true));
            },
            pipeName: signedPipeName,
            allowedUserSid: currentUserSid,
            logger: NullLogger<NamedPipeIpcServer>.Instance,
            serviceImagePath: FakeInstallServicePath,
            serviceSignerThumbprint: realThumbprint,
            useExplicitSignerThumbprint: true))
        {
            signedServer.Start();

            IpcResponse rejectedResp = await SendSinglePipeRequestAsync(
                signedPipeName,
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommandNames.GetStatus,
                    ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
                ct);

            Assert.False(rejectedResp.Success);
            Assert.Equal(IpcErrorCodes.UnauthorizedClient, rejectedResp.ErrorCode);
            Assert.False(string.IsNullOrWhiteSpace(rejectedResp.ErrorMessage));
            Assert.Equal(0, Volatile.Read(ref signedHandlerInvocations));
        }

        //    (b) Unsigned-service server allows connecting test host via UnsignedServiceBypass.
        string unsignedPipeName = $"Sandvisor.Gate1Unsigned.{Guid.NewGuid():N}";
        int unsignedHandlerInvocations = 0;
        await using (var unsignedServer = new NamedPipeIpcServer(
            requestHandler: (req, _, _) =>
            {
                Interlocked.Increment(ref unsignedHandlerInvocations);
                return Task.FromResult(new IpcResponse(req.RequestId, Success: true));
            },
            pipeName: unsignedPipeName,
            allowedUserSid: currentUserSid,
            logger: NullLogger<NamedPipeIpcServer>.Instance,
            serviceImagePath: FakeInstallServicePath,
            serviceSignerThumbprint: null,
            useExplicitSignerThumbprint: true))
        {
            unsignedServer.Start();

            IpcResponse allowedResp = await SendSinglePipeRequestAsync(
                unsignedPipeName,
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
                ct);

            Assert.True(allowedResp.Success, allowedResp.ErrorMessage);
            Assert.Equal(1, Volatile.Read(ref unsignedHandlerInvocations));
        }
    }

    [Fact]
    public async Task Gate2TwoTierAuthorizationEnforcesIsolationAdminLeasePidReuseTtlAndRevoke()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string dataRoot = Path.Combine(_tempRoot, "gate2-data");
        Directory.CreateDirectory(dataRoot);

        const int UserAPid = 42001;
        const long UserACreationTicks = 638_900_000_000_000_000L;
        const long ReusedPidCreationTicks = 638_900_000_005_000_000L;
        const int DisallowedCmdPid = 42099;

        DateTimeOffset syntheticClock = new(2026, 12, 13, 12, 0, 0, TimeSpan.Zero);

        var inspectedProcesses = new Dictionary<int, CallerIdentityInfo>
        {
            [UserAPid] = new CallerIdentityInfo(
                ProcessId: UserAPid,
                Sid: UserASid,
                IsElevatedAdmin: false,
                SessionId: 1,
                ProcessCreationTimeUtcTicks: UserACreationTicks,
                ProcessImagePath: @"C:\Program Files\Sandvisor\Sandvisor.App.exe"),
            [DisallowedCmdPid] = new CallerIdentityInfo(
                ProcessId: DisallowedCmdPid,
                Sid: UserASid,
                IsElevatedAdmin: false,
                SessionId: 1,
                ProcessCreationTimeUtcTicks: UserACreationTicks,
                ProcessImagePath: @"C:\Windows\System32\cmd.exe"),
        };

        var leaseManager = new AdminSessionLeaseManager(
            processInspector: (int pid, out CallerIdentityInfo? identity) =>
                inspectedProcesses.TryGetValue(pid, out identity),
            utcNowProvider: () => syntheticClock,
            serviceImagePath: @"C:\Program Files\Sandvisor\Sandvisor.Service.exe",
            serviceSignerThumbprint: null,
            useExplicitSignerThumbprint: true);

        await using TestOrchestratorHarness harness = await CreateOrchestratorHarnessAsync(dataRoot, leaseManager, ct);

        var adminCaller = new CallerIdentityInfo(
            ProcessId: 50001,
            Sid: AdminBSid,
            IsElevatedAdmin: true,
            SessionId: 1,
            ProcessCreationTimeUtcTicks: UserACreationTicks);

        var userACaller = new CallerIdentityInfo(
            ProcessId: UserAPid,
            Sid: UserASid,
            IsElevatedAdmin: false,
            SessionId: 1,
            ProcessCreationTimeUtcTicks: UserACreationTicks);

        var userBCaller = new CallerIdentityInfo(
            ProcessId: 42002,
            Sid: UserBSid,
            IsElevatedAdmin: false,
            SessionId: 2,
            ProcessCreationTimeUtcTicks: UserACreationTicks + 100);

        // Seed BaseImage + Sealed Templates with real DPAPI secrets, plus User B's persisted & running sandboxes.
        const string BaseSecretBlob = "DPAPI_BASE_IMAGE_SECRET_SHOULD_BE_REDACTED";
        BaseImageRecord baseImage = await harness.SeedBaseImageAsync("base-sec-01", "Win11 Sec Base", BaseSecretBlob, ct);
        SoftwareTemplateRecord sealedTemplate = await harness.CreateTemplateAsAdminAsync("Sec Template", baseImage.Id, adminCaller, ct);
        SoftwareTemplateRecord secondTemplate = await harness.CreateTemplateAsAdminAsync("Sec Alt Template", baseImage.Id, adminCaller, ct);

        IpcResponse createUserBSandboxResp = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandbox,
                Profile: CreateProfileRequest("sbx-user-b", "User B Secret Box", sealedTemplate.Id)),
            userBCaller,
            ct);
        Assert.True(createUserBSandboxResp.Success, createUserBSandboxResp.ErrorMessage);
        Assert.Equal(UserBSid, createUserBSandboxResp.Sandbox?.OwnerSid);

        ActiveSandboxSession userBRunningSession = CreateSyntheticSession(
            sandboxId: "sbx-user-b",
            name: "User B Secret Box",
            templateId: sealedTemplate.Id,
            vhdxPath: createUserBSandboxResp.Sandbox!.ActiveVhdxPath,
            ownerSid: UserBSid,
            protectedPasswordBase64: "USER_B_RDP_SECRET");
        harness.Orchestrator.RegisterRunningSessionForTesting(userBRunningSession);

        // Register a template maintenance session carrying User A's SID to verify IsTemplateMaintenance ALWAYS requires admin.
        string maintSessionId = SandboxRuntimeCoordinator.GetMaintenanceSandboxId(secondTemplate.Id);
        ActiveSandboxSession maintSession = CreateSyntheticSession(
            sandboxId: maintSessionId,
            name: $"{secondTemplate.Name} (Editor)",
            templateId: secondTemplate.Id,
            vhdxPath: secondTemplate.VhdxPath,
            ownerSid: UserASid,
            isTemplateMaintenance: true,
            maintenanceTemplateId: secondTemplate.Id);
        harness.Orchestrator.RegisterRunningSessionForTesting(maintSession);

        // Record sandbox-scoped & user-tagged activity entries for User B / Admin B to verify GetActivityLog isolation.
        harness.Orchestrator.ActivityLog.IsDebugEnabled = true;
        harness.Orchestrator.ActivityLog.Record(
            ActivityCategory.Sandbox,
            ActivitySeverity.Info,
            "User B private sandbox event",
            targetId: "sbx-user-b",
            ownerSid: UserBSid);

        // Corrupt User B's telemetry DB so RecordTelemetryDatabaseQuarantined emits a tagged warning that must not leak to User A.
        string userBCorruptDbPath = SandboxTelemetryDatabase.GetDatabasePath(dataRoot, "sbx-user-b");
        Directory.CreateDirectory(Path.GetDirectoryName(userBCorruptDbPath)!);
        await File.WriteAllBytesAsync(userBCorruptDbPath, "NOT_A_VALID_SQLITE_DATABASE_HEADER"u8.ToArray(), ct);
        IpcResponse userBCorruptTelemetry = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetSandboxTelemetrySummary, SandboxId: "sbx-user-b"),
            userBCaller,
            ct);
        Assert.True(userBCorruptTelemetry.Success, userBCorruptTelemetry.ErrorMessage);

        // Export diagnostics as Admin B to emit a tagged "Diagnostic bundle exported" debug entry that must not leak to User A.
        string adminDiagPath = Path.Combine(_tempRoot, "admin-b-diag.zip");
        IpcResponse adminDiagResp = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.ExportDiagnostics, Path: adminDiagPath),
            adminCaller,
            ct);
        Assert.True(adminDiagResp.Success, adminDiagResp.ErrorMessage);

        // 1. Non-elevated User A creates own sandbox, takes a real snapshot, and manages it WITHOUT UAC (spoofed OwnerSid is ignored!).
        IpcResponse createUserAResp = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandbox,
                Profile: CreateProfileRequest("sbx-user-a", "User A Box", sealedTemplate.Id) with { OwnerSid = UserBSid }),
            userACaller,
            ct);
        Assert.True(createUserAResp.Success, createUserAResp.ErrorMessage);
        Assert.NotNull(createUserAResp.Sandbox);
        Assert.Equal(UserASid, createUserAResp.Sandbox.OwnerSid);

        IpcResponse createSnapAResp = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.CreateSnapshot,
                SandboxId: "sbx-user-a",
                Name: "User A Snap 1"),
            userACaller,
            ct);
        Assert.True(createSnapAResp.Success, createSnapAResp.ErrorMessage);
        Assert.NotNull(createSnapAResp.Snapshot);

        ActiveSandboxSession userARunningSession = CreateSyntheticSession(
            sandboxId: "sbx-user-a",
            name: "User A Box",
            templateId: sealedTemplate.Id,
            vhdxPath: createUserAResp.Sandbox.ActiveVhdxPath,
            ownerSid: UserASid,
            protectedPasswordBase64: "USER_A_RDP_SECRET");
        harness.Orchestrator.RegisterRunningSessionForTesting(userARunningSession);

        // Non-elevated User A can update harmless personal preferences AND DefaultTemplateId WITHOUT UAC!
        SandvisorGlobalSettings baselineSettings = await harness.ConfigStore.GetSettingsAsync(ct);
        IpcResponse personalSettingsResp = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: baselineSettings with
                {
                    UiTheme = "dark",
                    UiLanguage = SandvisorLocalizer.EnglishLanguageCode,
                    EnableAnimations = false,
                    DefaultDropLocation = "downloads",
                    DefaultTemplateId = secondTemplate.Id,
                    HomeTargetMode = "existing",
                    HomeSelectedSandboxId = "sbx-user-a",
                }),
            userACaller,
            ct);
        Assert.True(personalSettingsResp.Success, personalSettingsResp.ErrorMessage);
        Assert.Equal("dark", personalSettingsResp.State?.Settings.UiTheme);
        Assert.Equal(secondTemplate.Id, personalSettingsResp.State?.Settings.DefaultTemplateId);

        // 2. Non-elevated User A gets ElevationRequired on ALL Admin-Only commands, ExportDiagnostics, maintenance sessions, AND User B's sandbox!
        IpcResponse deniedExportDiag = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.ExportDiagnostics),
            userACaller,
            ct);
        Assert.False(deniedExportDiag.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, deniedExportDiag.ErrorCode);

        IpcResponse deniedMaintStop = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.StopSandbox, SandboxId: maintSessionId),
            userACaller,
            ct);
        Assert.False(deniedMaintStop.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, deniedMaintStop.ErrorCode);

        IpcResponse deniedMaintTelemetry = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetSandboxTelemetrySummary, SandboxId: maintSessionId),
            userACaller,
            ct);
        Assert.False(deniedMaintTelemetry.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, deniedMaintTelemetry.ErrorCode);
        IpcResponse deniedCreateTpl = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.CreateTemplate,
                CreateTemplate: new CreateTemplateRequest("Unauthorized Tpl", "", baseImage.Id)),
            userACaller,
            ct);
        Assert.False(deniedCreateTpl.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, deniedCreateTpl.ErrorCode);

        IpcResponse deniedDeleteBase = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.DeleteBaseImage, BaseImageId: baseImage.Id),
            userACaller,
            ct);
        Assert.False(deniedDeleteBase.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, deniedDeleteBase.ErrorCode);

        IpcResponse deniedDataRootChange = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: (await harness.ConfigStore.GetSettingsAsync(ct)) with
                {
                    DataRootPath = Path.Combine(_tempRoot, "hijacked-root"),
                }),
            userACaller,
            ct);
        Assert.False(deniedDataRootChange.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, deniedDataRootChange.ErrorCode);

        IpcResponse deniedStandbyChange = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: (await harness.ConfigStore.GetSettingsAsync(ct)) with { EnableWarmStandby = false }),
            userACaller,
            ct);
        Assert.False(deniedStandbyChange.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, deniedStandbyChange.ErrorCode);

        // Template background-trim and Smart App Control defaults are machine-wide admin settings,
        // while DefaultDisableWindowsSecurity is a per-user sandbox preference stored in UserSettings[callerSid].
        SandvisorGlobalSettings prePerfSettings = await harness.ConfigStore.GetSettingsAsync(ct);
        Assert.True(prePerfSettings.TemplateTrimBackgroundServices);
        Assert.True(prePerfSettings.TemplateDisableSmartAppControl);
        Assert.True(prePerfSettings.DefaultDisableWindowsSecurity);

        IpcResponse deniedTemplateTrimChange = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: prePerfSettings with { TemplateTrimBackgroundServices = false }),
            userACaller,
            ct);
        Assert.False(deniedTemplateTrimChange.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, deniedTemplateTrimChange.ErrorCode);

        IpcResponse deniedTemplateSacChange = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: prePerfSettings with { TemplateDisableSmartAppControl = false }),
            userACaller,
            ct);
        Assert.False(deniedTemplateSacChange.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, deniedTemplateSacChange.ErrorCode);

        IpcResponse deniedTemplateUsernameChange = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: prePerfSettings with { TemplateGuestUsername = "casey" }),
            userACaller,
            ct);
        Assert.False(deniedTemplateUsernameChange.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, deniedTemplateUsernameChange.ErrorCode);

        // The name reaches SYSTEM scripts inside the template, so even an elevated caller cannot store an unsafe one.
        IpcResponse rejectedUnsafeUsername = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: prePerfSettings with { TemplateGuestUsername = "a' & calc" }),
            adminCaller,
            ct);
        Assert.False(rejectedUnsafeUsername.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, rejectedUnsafeUsername.ErrorCode);
        Assert.Equal("admin", (await harness.ConfigStore.GetSettingsAsync(ct)).TemplateGuestUsername);

        IpcResponse allowedUserWinSecChange = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: prePerfSettings with { DefaultDisableWindowsSecurity = false }),
            userACaller,
            ct);
        Assert.True(allowedUserWinSecChange.Success, allowedUserWinSecChange.ErrorMessage);
        Assert.False(allowedUserWinSecChange.State!.Settings.DefaultDisableWindowsSecurity);
        SandvisorStateDocument persistedAfterUserWinSec = await harness.ConfigStore.GetStateAsync(ct);
        Assert.True(persistedAfterUserWinSec.Settings.DefaultDisableWindowsSecurity);
        Assert.False(persistedAfterUserWinSec.GetEffectiveSettingsForUser(UserASid).DefaultDisableWindowsSecurity);
        Assert.True(persistedAfterUserWinSec.GetEffectiveSettingsForUser(UserBSid).DefaultDisableWindowsSecurity);
        Assert.False(SandboxOrchestrator.HasStandbyTargetSettingChanged(
            prePerfSettings,
            prePerfSettings with { DefaultDisableWindowsSecurity = false }));

        // Restore User A's DefaultDisableWindowsSecurity override back to default (true) and verify Admin can update template flags.
        IpcResponse restoreUserWinSec = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: prePerfSettings with { DefaultDisableWindowsSecurity = true }),
            userACaller,
            ct);
        Assert.True(restoreUserWinSec.Success, restoreUserWinSec.ErrorMessage);

        IpcResponse adminTemplateOptChange = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: prePerfSettings with
                {
                    TemplateTrimBackgroundServices = false,
                    TemplateDisableSmartAppControl = false,
                    TemplateGuestUsername = " casey ",
                }),
            adminCaller,
            ct);
        Assert.True(adminTemplateOptChange.Success, adminTemplateOptChange.ErrorMessage);
        Assert.False(adminTemplateOptChange.State!.Settings.TemplateTrimBackgroundServices);
        Assert.False(adminTemplateOptChange.State!.Settings.TemplateDisableSmartAppControl);
        Assert.Equal("casey", (await harness.ConfigStore.GetSettingsAsync(ct)).TemplateGuestUsername);
        IpcResponse restoreAdminTemplateOpt = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: prePerfSettings),
            adminCaller,
            ct);
        Assert.True(restoreAdminTemplateOpt.Success, restoreAdminTemplateOpt.ErrorMessage);

        // Legacy state.json payloads without the new fields deserialize to safe performance defaults.
        SandvisorGlobalSettings? legacyPerfDefaults = System.Text.Json.JsonSerializer.Deserialize(
            """{"dataRootPath":"C:\\ProgramData\\Sandvisor"}""",
            SandvisorStateJsonContext.Default.SandvisorGlobalSettings);
        Assert.NotNull(legacyPerfDefaults);
        Assert.True(legacyPerfDefaults.DefaultDisableWindowsSecurity);
        Assert.True(legacyPerfDefaults.TemplateTrimBackgroundServices);
        Assert.True(legacyPerfDefaults.TemplateDisableSmartAppControl);
        Assert.Equal("admin", legacyPerfDefaults.TemplateGuestUsername);

        IpcResponse deniedClearLog = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.ClearActivityLog),
            userACaller,
            ct);
        Assert.False(deniedClearLog.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, deniedClearLog.ErrorCode);

        IpcResponse deniedUserBStop = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.StopSandbox, SandboxId: "sbx-user-b"),
            userACaller,
            ct);
        Assert.False(deniedUserBStop.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, deniedUserBStop.ErrorCode);

        IpcResponse deniedUserBDelete = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.DeleteSandbox, SandboxId: "sbx-user-b"),
            userACaller,
            ct);
        Assert.False(deniedUserBDelete.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, deniedUserBDelete.ErrorCode);

        IpcResponse deniedUserBTelemetry = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetSandboxTelemetrySummary, SandboxId: "sbx-user-b"),
            userACaller,
            ct);
        Assert.False(deniedUserBTelemetry.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, deniedUserBTelemetry.ErrorCode);

        // 3. Non-elevated User A's GetStatus hides User B's sandbox, hides maintenance sessions, populates FileSizeBytes
        //    on templates/sandboxes/snapshots, sets HasOtherUsersResources=true, sets HasAdminAccess=false, strips
        //    BaseImage & Template ProtectedPasswordBase64, and preserves RDP password on own running sandbox!
        IpcResponse userAStatus = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
            userACaller,
            ct);
        Assert.True(userAStatus.Success, userAStatus.ErrorMessage);
        Assert.False(userAStatus.HasAdminAccess);
        Assert.True(userAStatus.HasOtherUsersResources);
        SandboxProfile userAProfileInStatus = Assert.Single(userAStatus.State!.Sandboxes, s => s.Id == "sbx-user-a");
        Assert.DoesNotContain(userAStatus.State.Sandboxes, s => s.Id == "sbx-user-b");
        RunningSandboxInfo userARunningInfo = Assert.Single(userAStatus.RunningSandboxes!);
        Assert.Equal("sbx-user-a", userARunningInfo.SandboxId);
        Assert.Equal("USER_A_RDP_SECRET", userARunningInfo.ProtectedPasswordBase64);
        Assert.All(userAStatus.State.BaseImages, b => Assert.True(string.IsNullOrEmpty(b.ProtectedPasswordBase64)));
        Assert.All(userAStatus.State.Templates, t => Assert.True(string.IsNullOrEmpty(t.ProtectedPasswordBase64)));

        // Verify service-populated FileSizeBytes on templates, sandboxes, and snapshots for Medium-IL UI clients.
        SoftwareTemplateRecord templateInStatus = Assert.Single(userAStatus.State.Templates, t => t.Id == sealedTemplate.Id);
        Assert.Equal(new FileInfo(sealedTemplate.VhdxPath).Length, templateInStatus.FileSizeBytes);
        Assert.Equal(new FileInfo(createUserAResp.Sandbox.ActiveVhdxPath).Length, userAProfileInStatus.FileSizeBytes);
        SnapshotRecord snapInStatus = Assert.Single(userAProfileInStatus.Snapshots);
        Assert.Equal(new FileInfo(createSnapAResp.Snapshot.FrozenVhdxPath).Length, snapInStatus.FileSizeBytes);

        // Non-elevated User A's GetActivityLog excludes User B's private entries, quarantined DB warnings,
        // and Admin B's diagnostic export entries, while keeping system entries and letting Admins see all.
        IpcResponse userALogResp = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetActivityLog),
            userACaller,
            ct);
        Assert.True(userALogResp.Success, userALogResp.ErrorMessage);
        Assert.DoesNotContain(userALogResp.ActivityEntries!, e => e.Title == "User B private sandbox event");
        Assert.DoesNotContain(userALogResp.ActivityEntries!, e => e.Title.Contains("Reset unreadable telemetry database", StringComparison.Ordinal));
        Assert.DoesNotContain(userALogResp.ActivityEntries!, e => e.Title == "Diagnostic bundle exported");
        Assert.Contains(userALogResp.ActivityEntries!, e => e.TitleKey == "Activity.ServiceReady");

        IpcResponse adminLogResp = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetActivityLog),
            adminCaller,
            ct);
        Assert.True(adminLogResp.Success, adminLogResp.ErrorMessage);
        Assert.Contains(adminLogResp.ActivityEntries!, e => e.Title == "User B private sandbox event");
        Assert.Contains(adminLogResp.ActivityEntries!, e => e.Title.Contains("Reset unreadable telemetry database", StringComparison.Ordinal));
        Assert.Contains(adminLogResp.ActivityEntries!, e => e.Title == "Diagnostic bundle exported");

        // 4. GrantAdminSession guards: non-elevated caller rejected; disallowed target binary rejected; elevated Admin B succeeds (Over-The-Shoulder UAC!).
        IpcResponse selfGrantDenied = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GrantAdminSession, TargetProcessId: UserAPid),
            userACaller,
            ct);
        Assert.False(selfGrantDenied.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, selfGrantDenied.ErrorCode);

        IpcResponse cmdGrantDenied = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GrantAdminSession, TargetProcessId: DisallowedCmdPid),
            adminCaller,
            ct);
        Assert.False(cmdGrantDenied.Success);
        Assert.Equal(IpcErrorCodes.UnauthorizedClient, cmdGrantDenied.ErrorCode);

        // Verify canonical sandvisor.exe is an authorized PID-bound lease target,
        // while legacy sandvisor-cli.exe and cross-session CLI PIDs are rejected.
        const int CanonicalCliSameSessionPid = 42087;
        const int LegacyCliSameSessionPid = 42088;
        const int CliCrossSessionPid = 42089;
        inspectedProcesses[CanonicalCliSameSessionPid] = new CallerIdentityInfo(
            ProcessId: CanonicalCliSameSessionPid,
            Sid: UserASid,
            IsElevatedAdmin: false,
            SessionId: 1,
            ProcessCreationTimeUtcTicks: UserACreationTicks + 45,
            ProcessImagePath: @"C:\Program Files\Sandvisor\sandvisor.exe");
        inspectedProcesses[LegacyCliSameSessionPid] = new CallerIdentityInfo(
            ProcessId: LegacyCliSameSessionPid,
            Sid: UserASid,
            IsElevatedAdmin: false,
            SessionId: 1,
            ProcessCreationTimeUtcTicks: UserACreationTicks + 50,
            ProcessImagePath: @"C:\Program Files\Sandvisor\sandvisor-cli.exe");
        inspectedProcesses[CliCrossSessionPid] = new CallerIdentityInfo(
            ProcessId: CliCrossSessionPid,
            Sid: UserBSid,
            IsElevatedAdmin: false,
            SessionId: 2,
            ProcessCreationTimeUtcTicks: UserACreationTicks + 60,
            ProcessImagePath: @"C:\Program Files\Sandvisor\sandvisor.exe");

        IpcResponse cliCrossSessionDenied = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GrantAdminSession, TargetProcessId: CliCrossSessionPid),
            adminCaller,
            ct);
        Assert.False(cliCrossSessionDenied.Success);
        Assert.Equal(IpcErrorCodes.AccessDenied, cliCrossSessionDenied.ErrorCode);

        IpcResponse legacyCliGrantDenied = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GrantAdminSession, TargetProcessId: LegacyCliSameSessionPid),
            adminCaller,
            ct);
        Assert.False(legacyCliGrantDenied.Success);
        Assert.Equal(IpcErrorCodes.UnauthorizedClient, legacyCliGrantDenied.ErrorCode);
        Assert.False(leaseManager.HasActiveAdminLease(inspectedProcesses[LegacyCliSameSessionPid], touchLease: false));

        IpcResponse cliGrantResp = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GrantAdminSession, TargetProcessId: CanonicalCliSameSessionPid),
            adminCaller,
            ct);
        Assert.True(cliGrantResp.Success, cliGrantResp.ErrorMessage);
        Assert.True(cliGrantResp.HasAdminAccess);
        Assert.True(leaseManager.HasActiveAdminLease(inspectedProcesses[CanonicalCliSameSessionPid], touchLease: false));
        Assert.True(leaseManager.RevokeLease(inspectedProcesses[CanonicalCliSameSessionPid]));
        Assert.False(leaseManager.HasActiveAdminLease(inspectedProcesses[CanonicalCliSameSessionPid], touchLease: false));

        // Signed-service lease allowlist also authorizes sandvisor.exe and rejects sandvisor-cli.exe.
        const string FakeSignedThumbprint = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
        var signedLeaseManager = new AdminSessionLeaseManager(
            processInspector: (int pid, out CallerIdentityInfo? info) => inspectedProcesses.TryGetValue(pid, out info),
            utcNowProvider: () => syntheticClock,
            serviceImagePath: @"C:\Program Files\Sandvisor\Sandvisor.Service.exe",
            serviceSignerThumbprint: FakeSignedThumbprint,
            useExplicitSignerThumbprint: true,
            signerThumbprintResolver: static _ => FakeSignedThumbprint);
        AdminLeaseGrantResult signedCanonicalGrant = signedLeaseManager.GrantLease(adminCaller, CanonicalCliSameSessionPid);
        Assert.True(signedCanonicalGrant.Success, signedCanonicalGrant.ErrorMessage);
        AdminLeaseGrantResult signedLegacyDenied = signedLeaseManager.GrantLease(adminCaller, LegacyCliSameSessionPid);
        Assert.False(signedLegacyDenied.Success);
        Assert.Equal(IpcErrorCodes.UnauthorizedClient, signedLegacyDenied.ErrorCode);

        IpcResponse grantResp = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GrantAdminSession, TargetProcessId: UserAPid),
            adminCaller,
            ct);
        Assert.True(grantResp.Success, grantResp.ErrorMessage);
        Assert.True(grantResp.HasAdminAccess);

        // User A now has effective Admin access via PID-bound lease (and sees maintenance + User B sessions)!
        IpcResponse leasedStatus = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
            userACaller,
            ct);
        Assert.True(leasedStatus.Success, leasedStatus.ErrorMessage);
        Assert.True(leasedStatus.HasAdminAccess);
        Assert.False(leasedStatus.HasOtherUsersResources);
        Assert.Equal(2, leasedStatus.State!.Sandboxes.Count);
        Assert.Equal(3, leasedStatus.RunningSandboxes!.Count);
        Assert.Contains(leasedStatus.RunningSandboxes, r => r.SandboxId == maintSessionId);

        // Medium-IL leased admin omitting Path on ExportDiagnostics NEVER writes under admin-only DataRoot\diagnostics.
        CallerIdentityInfo leasedImpersonatedCaller = userACaller with { RunImpersonated = static action => action() };
        IpcResponse leasedDefaultExportResp = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.ExportDiagnostics),
            leasedImpersonatedCaller,
            ct);
        Assert.False(leasedDefaultExportResp.Success);
        Assert.Equal(IpcErrorCodes.AccessDenied, leasedDefaultExportResp.ErrorCode);
        Assert.False(Directory.Exists(Path.Combine(dataRoot, "diagnostics")));

        IpcResponse leasedStandbyUpdate = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: leasedStatus.State.Settings with { EnableWarmStandby = false }),
            userACaller,
            ct);
        Assert.True(leasedStandbyUpdate.Success, leasedStandbyUpdate.ErrorMessage);
        Assert.False(leasedStandbyUpdate.State!.Settings.EnableWarmStandby);

        SoftwareTemplateRecord leasedTemplate = await harness.CreateTemplateAsAdminAsync(
            "Leased Admin Template",
            baseImage.Id,
            userACaller,
            ct);
        Assert.True(leasedTemplate.IsSealedReadOnly);

        // 5. Simulated PID reuse (same PID, different ProcessCreationTimeUtcTicks) MUST NOT inherit the lease!
        var recycledPidCaller = userACaller with { ProcessCreationTimeUtcTicks = ReusedPidCreationTicks };
        IpcResponse recycledStatus = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
            recycledPidCaller,
            ct);
        Assert.True(recycledStatus.Success, recycledStatus.ErrorMessage);
        Assert.False(recycledStatus.HasAdminAccess);
        Assert.DoesNotContain(recycledStatus.State!.Sandboxes, s => s.Id == "sbx-user-b");

        // Re-grant lease for User A and verify passive polls (GetStatus, GetActivityLog, GetSandboxTelemetrySummary)
        // NEVER extend the 30-minute idle TTL, whereas active mutating commands DO extend it.
        IpcResponse regrantResp = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GrantAdminSession, TargetProcessId: UserAPid),
            adminCaller,
            ct);
        Assert.True(regrantResp.Success, regrantResp.ErrorMessage);

        syntheticClock = syntheticClock.AddMinutes(20);
        IpcResponse passivePollStatus = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
            userACaller,
            ct);
        Assert.True(passivePollStatus.Success, passivePollStatus.ErrorMessage);
        Assert.True(passivePollStatus.HasAdminAccess);

        IpcResponse passiveTelemetryPoll = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetSandboxTelemetrySummary, SandboxId: "sbx-user-b"),
            userACaller,
            ct);
        Assert.True(passiveTelemetryPoll.Success, passiveTelemetryPoll.ErrorMessage);

        // Advance another 11 minutes (31m since grant, only 11m since passive polls) -> lease MUST expire!
        syntheticClock = syntheticClock.AddMinutes(11);
        IpcResponse expiredStatus = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
            userACaller,
            ct);
        Assert.True(expiredStatus.Success, expiredStatus.ErrorMessage);
        Assert.False(expiredStatus.HasAdminAccess);

        // Re-grant lease, advance 20m, perform an active command (UpdateSettings), advance 20m -> still active!
        IpcResponse regrantForTouch = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GrantAdminSession, TargetProcessId: UserAPid),
            adminCaller,
            ct);
        Assert.True(regrantForTouch.Success, regrantForTouch.ErrorMessage);

        syntheticClock = syntheticClock.AddMinutes(20);
        IpcResponse activeTouchResp = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: (await harness.ConfigStore.GetSettingsAsync(ct)) with { UiTheme = "light" }),
            userACaller,
            ct);
        Assert.True(activeTouchResp.Success, activeTouchResp.ErrorMessage);

        syntheticClock = syntheticClock.AddMinutes(20);
        IpcResponse stillActiveStatus = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
            userACaller,
            ct);
        Assert.True(stillActiveStatus.Success, stillActiveStatus.ErrorMessage);
        Assert.True(stillActiveStatus.HasAdminAccess);

        // 6. Re-grant lease, then call RevokeAdminSession -> immediately drops User A back to non-admin!
        IpcResponse regrantForRevoke = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GrantAdminSession, TargetProcessId: UserAPid),
            adminCaller,
            ct);
        Assert.True(regrantForRevoke.Success, regrantForRevoke.ErrorMessage);

        IpcResponse revokeResp = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.RevokeAdminSession),
            userACaller,
            ct);
        Assert.True(revokeResp.Success, revokeResp.ErrorMessage);
        Assert.False(revokeResp.HasAdminAccess);

        IpcResponse postRevokeStatus = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
            userACaller,
            ct);
        Assert.True(postRevokeStatus.Success, postRevokeStatus.ErrorMessage);
        Assert.False(postRevokeStatus.HasAdminAccess);
        Assert.True(postRevokeStatus.HasOtherUsersResources);
        Assert.DoesNotContain(postRevokeStatus.State!.Sandboxes, s => s.Id == "sbx-user-b");

        IpcResponse postRevokeCreateTpl = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.CreateTemplate,
                CreateTemplate: new CreateTemplateRequest("Post-Revoke Tpl", "", baseImage.Id)),
            userACaller,
            ct);
        Assert.False(postRevokeCreateTpl.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, postRevokeCreateTpl.ErrorCode);
    }

    [Fact]
    public async Task PathTraversalAndClientSuppliedManagedPathsAreRejectedOrReplacedServerSide()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string dataRoot = Path.Combine(_tempRoot, "path-traversal-data");
        Directory.CreateDirectory(dataRoot);

        await using TestOrchestratorHarness harness = await CreateOrchestratorHarnessAsync(dataRoot, leaseManager: null, ct);

        var adminCaller = new CallerIdentityInfo(
            ProcessId: Environment.ProcessId,
            Sid: UserASid,
            IsElevatedAdmin: true);

        BaseImageRecord baseImage = await harness.SeedBaseImageAsync("base-path-01", "Win11 Path Base", "", ct);
        SoftwareTemplateRecord sealedTemplate = await harness.CreateTemplateAsAdminAsync("Path Template", baseImage.Id, adminCaller, ct);

        // 1. Invalid / traversal resource IDs are rejected cleanly across commands.
        string[] maliciousIds = ["../escape", @"foo\bar", "foo/bar", "bad:id", new string('x', 65)];
        foreach (string badId in maliciousIds)
        {
            IpcResponse upsertBad = await harness.Orchestrator.HandleRequestAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommandNames.UpsertSandbox,
                    Profile: CreateProfileRequest(badId, "Malicious Box", sealedTemplate.Id),
                    ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
                adminCaller,
                ct);
            Assert.False(upsertBad.Success, $"Expected UpsertSandbox to reject invalid ID '{badId}'.");
            Assert.Contains("invalid", upsertBad.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

            IpcResponse deleteBad = await harness.Orchestrator.HandleRequestAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.DeleteSandbox, SandboxId: badId),
                adminCaller,
                ct);
            Assert.False(deleteBad.Success);

            IpcResponse telemetryBad = await harness.Orchestrator.HandleRequestAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetSandboxTelemetrySummary, SandboxId: badId),
                adminCaller,
                ct);
            Assert.False(telemetryBad.Success);
        }

        // 1b. Reserved internal prefixes ("maint-" and "eph-") are rejected by UpsertSandbox (case-insensitive).
        foreach (string reservedId in new[] { "maint-foo", "MAINT-tpl-01", "eph-bar", "EPH-1234" })
        {
            IpcResponse upsertReserved = await harness.Orchestrator.HandleRequestAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommandNames.UpsertSandbox,
                    Profile: CreateProfileRequest(reservedId, "Reserved Prefix Box", sealedTemplate.Id),
                    ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
                adminCaller,
                ct);
            Assert.False(upsertReserved.Success, $"Expected UpsertSandbox to reject reserved ID '{reservedId}'.");
            Assert.Equal(IpcErrorCodes.AccessDenied, upsertReserved.ErrorCode);
            Assert.Contains("invalid", upsertReserved.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);
        }

        // 1c. Cold-boot CreateComputeSystemDocument NEVER embeds user profile.SharedFolders (attached at runtime only),
        //     and AddUserPlan9ShareWithCallerLockAsync fails closed when caller primary token cannot be verified.
        string validHostShareDir = Path.Combine(_tempRoot, "valid-share-dir");
        Directory.CreateDirectory(validHostShareDir);
        SandboxProfile profileWithUserShare = CreateProfileRequest("sbx-doc-share", "Doc Share Box", sealedTemplate.Id) with
        {
            SharedFolders =
            [
                new SharedFolderRule("sf-1", validHostShareDir, @"C:\Shared\Work", ReadOnly: true, UseSingleCopy: false),
            ],
        };
        Assert.False(HcsComputeManager.CanSaveVmState(profileWithUserShare));
        HcsComputeSystemDocument coldBootDoc = harness.HcsComputeManager.CreateComputeSystemDocument(
            profileWithUserShare,
            vhdxPath: Path.Combine(harness.ConfigStore.SandboxesDirectory, "sbx-doc-share", "active.vhdx"));
        Assert.Null(coldBootDoc.VirtualMachine.Devices.Plan9);

        var unverifiableTokenCaller = new CallerIdentityInfo(
            ProcessId: 0,
            Sid: UserASid,
            IsElevatedAdmin: false,
            RunImpersonated: null);
        var runtimeForTokenCheck = new SandboxRuntimeCoordinator(
            harness.ConfigStore,
            harness.HcsComputeManager,
            harness.HcnNetworkManager,
            harness.VhdxManager,
            harness.WarmStandbyPool,
            new GuestControlClient(),
            NullLogger.Instance);
        using var dummyHandle = new SafeHcsSystemHandle();
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
            runtimeForTokenCheck.AddUserPlan9ShareWithCallerLockAsync(
                dummyHandle,
                "vm-token-check",
                HcsComputeManager.CreatePlan9Share(profileWithUserShare.SharedFolders[0], SandvisorConstants.Plan9Port),
                unverifiableTokenCaller,
                ct));

        // 2. Crafted ActiveVhdxPath, SavedStateFilePath, and Snapshots pointing outside DataRoot are IGNORED
        //    and replaced with canonical server-generated paths inside DataRoot\sandboxes\<id>\active.vhdx.
        string externalCanaryFile = Path.Combine(_tempRoot, "do-not-touch-canary.txt");
        await File.WriteAllTextAsync(externalCanaryFile, "CANARY_INTACT", ct);

        SandboxProfile craftedProfile = CreateProfileRequest("sbx-canonical-01", "Canonical Path Box", sealedTemplate.Id) with
        {
            ActiveVhdxPath = @"C:\Windows\win.ini",
            SavedStateFilePath = externalCanaryFile,
            Snapshots =
            [
                new SnapshotRecord("snap-evil", "Evil Snap", externalCanaryFile, DateTimeOffset.UtcNow),
            ],
            OwnerSid = UserBSid,
        };

        IpcResponse upsertCanonical = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.UpsertSandbox, Profile: craftedProfile),
            adminCaller,
            ct);
        Assert.True(upsertCanonical.Success, upsertCanonical.ErrorMessage);
        Assert.NotNull(upsertCanonical.Sandbox);

        string expectedActivePath = Path.Combine(harness.ConfigStore.SandboxesDirectory, "sbx-canonical-01", "active.vhdx");
        Assert.Equal(expectedActivePath, upsertCanonical.Sandbox.ActiveVhdxPath, StringComparer.OrdinalIgnoreCase);
        Assert.True(ResourceIdValidator.IsPathWithinDirectory(upsertCanonical.Sandbox.ActiveVhdxPath, harness.ConfigStore.DataRootPath));
        Assert.True(File.Exists(expectedActivePath));
        Assert.Null(upsertCanonical.Sandbox.SavedStateFilePath);
        Assert.Empty(upsertCanonical.Sandbox.Snapshots);
        Assert.Equal(UserASid, upsertCanonical.Sandbox.OwnerSid);

        // Deleting the sandbox must NEVER touch the external canary file.
        IpcResponse deleteCanonical = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.DeleteSandbox, SandboxId: "sbx-canonical-01"),
            adminCaller,
            ct);
        Assert.True(deleteCanonical.Success, deleteCanonical.ErrorMessage);
        Assert.True(File.Exists(externalCanaryFile));
        Assert.Equal("CANARY_INTACT", await File.ReadAllTextAsync(externalCanaryFile, ct));

        // 3. UNC and Win32 device paths in SharedFolders are rejected cleanly.
        foreach (string unsafeSharePath in new[] { @"\\evil-server\share\docs", @"\\.\PhysicalDrive0", @"relative\path" })
        {
            IpcResponse badShareResp = await harness.Orchestrator.HandleRequestAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommandNames.UpsertSandbox,
                    Profile: CreateProfileRequest("sbx-bad-share", "Bad Share Box", sealedTemplate.Id) with
                    {
                        SharedFolders = [new SharedFolderRule("sf-bad", unsafeSharePath, @"C:\Shared\Bad", ReadOnly: true)],
                    }),
                adminCaller,
                ct);
            Assert.False(badShareResp.Success, $"Expected UpsertSandbox to reject SharedFolder path '{unsafeSharePath}'.");
            Assert.Equal(IpcErrorCodes.AccessDenied, badShareResp.ErrorCode);
        }
    }

    [Fact]
    public async Task CallerImpersonatedFileIoRejectsUncDeviceAndUnauthorizedPathsWhileAllowingCallerOwnedWrites()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string dataRoot = Path.Combine(_tempRoot, "caller-io-data");
        Directory.CreateDirectory(dataRoot);

        await using TestOrchestratorHarness harness = await CreateOrchestratorHarnessAsync(dataRoot, leaseManager: null, ct);

        int impersonationInvocations = 0;
        var impersonatedUser = new CallerIdentityInfo(
            ProcessId: Environment.ProcessId,
            Sid: UserASid,
            IsElevatedAdmin: false,
            SessionId: 1,
            ProcessCreationTimeUtcTicks: 100,
            RunImpersonated: action =>
            {
                Interlocked.Increment(ref impersonationInvocations);
                action();
            });

        var deniedImpersonationUser = new CallerIdentityInfo(
            ProcessId: Environment.ProcessId,
            Sid: UserASid,
            IsElevatedAdmin: false,
            SessionId: 1,
            ProcessCreationTimeUtcTicks: 100,
            RunImpersonated: _ => throw new UnauthorizedAccessException("Simulated caller ACL denial."));

        var adminCaller = new CallerIdentityInfo(
            ProcessId: Environment.ProcessId,
            Sid: AdminBSid,
            IsElevatedAdmin: true);

        BaseImageRecord baseImage = await harness.SeedBaseImageAsync("base-io-01", "Win11 IO Base", "", ct);
        SoftwareTemplateRecord sealedTemplate = await harness.CreateTemplateAsAdminAsync("IO Template", baseImage.Id, adminCaller, ct);

        // Create a sandbox owned by User A + synthetic running session for DumpProcessMemory validation.
        IpcResponse createResp = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandbox,
                Profile: CreateProfileRequest("sbx-io-01", "Caller IO Box", sealedTemplate.Id)),
            impersonatedUser,
            ct);
        Assert.True(createResp.Success, createResp.ErrorMessage);

        // 1. ExportDiagnostics requires admin (non-admin receives ElevationRequired); for admins it rejects UNC,
        //    Win32 device, relative, and ACL-denied paths, and Medium-IL leased admins omitting Path never write to DataRoot.
        IpcResponse nonAdminDiagResp = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.ExportDiagnostics),
            impersonatedUser,
            ct);
        Assert.False(nonAdminDiagResp.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, nonAdminDiagResp.ErrorCode);

        CallerIdentityInfo impersonatedAdmin = impersonatedUser with { IsElevatedAdmin = true };
        CallerIdentityInfo deniedImpersonationAdmin = deniedImpersonationUser with { IsElevatedAdmin = true };

        foreach (string rejectedPath in new[] { @"\\fileserver\share\diag.zip", @"\\.\PhysicalDrive0", @"..\escape.zip" })
        {
            IpcResponse badDiagResp = await harness.Orchestrator.HandleRequestAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.ExportDiagnostics, Path: rejectedPath),
                impersonatedAdmin,
                ct);
            Assert.False(badDiagResp.Success, $"Expected ExportDiagnostics to reject '{rejectedPath}'.");
            Assert.Equal(IpcErrorCodes.AccessDenied, badDiagResp.ErrorCode);
        }

        string blockedByAclPath = Path.Combine(_tempRoot, "acl-blocked", "diag.zip");
        IpcResponse aclDeniedDiag = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.ExportDiagnostics, Path: blockedByAclPath),
            deniedImpersonationAdmin,
            ct);
        Assert.False(aclDeniedDiag.Success);
        Assert.Equal(IpcErrorCodes.AccessDenied, aclDeniedDiag.ErrorCode);
        Assert.False(File.Exists(blockedByAclPath));

        // 2. ExportDiagnostics succeeds on a legitimate caller-owned path using caller impersonation and produces a valid ZIP!
        int beforeImpersonationCount = Volatile.Read(ref impersonationInvocations);
        string validDiagZip = Path.Combine(_tempRoot, "caller-exports", "valid-diag.zip");
        IpcResponse validDiagResp = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.ExportDiagnostics, Path: validDiagZip),
            impersonatedAdmin,
            ct);
        Assert.True(validDiagResp.Success, validDiagResp.ErrorMessage);
        Assert.Equal(Path.GetFullPath(validDiagZip), validDiagResp.DiagnosticBundlePath, StringComparer.OrdinalIgnoreCase);
        Assert.True(File.Exists(validDiagZip));
        Assert.True(Volatile.Read(ref impersonationInvocations) > beforeImpersonationCount);

        using (ZipArchive diagArchive = ZipFile.OpenRead(validDiagZip))
        {
            Assert.NotNull(diagArchive.GetEntry("environment.txt"));
            Assert.NotNull(diagArchive.GetEntry("state-redacted.json"));
        }

        // 3. ExtractArtifacts rejects UNC/device paths and succeeds with caller impersonation on valid host path.
        string offlineVolumeRoot = Path.Combine(_tempRoot, "offline-vol");
        string artifactSourceFile = Path.Combine(offlineVolumeRoot, "Users", "admin", "Desktop", "sample.bin");
        Directory.CreateDirectory(Path.GetDirectoryName(artifactSourceFile)!);
        await File.WriteAllTextAsync(artifactSourceFile, "ARTIFACT_PAYLOAD", ct);

        using var telemetryCoordinator = new SandboxTelemetryCoordinator(
            harness.ConfigStore,
            new GuestControlClient(),
            new SandboxRuntimeCoordinator(
                harness.ConfigStore,
                harness.HcsComputeManager,
                harness.HcnNetworkManager,
                harness.VhdxManager,
                harness.WarmStandbyPool,
                new GuestControlClient(),
                NullLogger.Instance),
            new VhdxOfflineDiffer(),
            openOfflineVolumeAsync: (_, _) => Task.FromResult<IOfflineVolumeMount>(new DirectoryVolumeMount(offlineVolumeRoot)),
            isEffectiveAdmin: c => harness.Orchestrator.AdminLeases.IsEffectiveAdmin(c, touchLease: false));

        IpcResponse uncExtractResp = await telemetryCoordinator.HandleExtractArtifactsAsync(
            Guid.NewGuid().ToString("N"),
            new ExtractArtifactsRequest(
                SandboxId: "sbx-io-01",
                GuestPaths: [@"C:\Users\admin\Desktop\sample.bin"],
                OutputZipPath: @"\\server\share\artifacts.zip"),
            impersonatedUser,
            ct);
        Assert.False(uncExtractResp.Success);
        Assert.Equal(IpcErrorCodes.AccessDenied, uncExtractResp.ErrorCode);

        string validArtifactsZip = Path.Combine(_tempRoot, "caller-exports", "artifacts.zip");
        IpcResponse validExtractResp = await telemetryCoordinator.HandleExtractArtifactsAsync(
            Guid.NewGuid().ToString("N"),
            new ExtractArtifactsRequest(
                SandboxId: "sbx-io-01",
                GuestPaths: [@"C:\Users\admin\Desktop\sample.bin"],
                OutputZipPath: validArtifactsZip),
            impersonatedUser,
            ct);
        Assert.True(validExtractResp.Success, validExtractResp.ErrorMessage);
        Assert.True(File.Exists(validArtifactsZip));
        using (ZipArchive artArchive = EncryptedZipTestReader.OpenDecrypted(validArtifactsZip, ArtifactArchiveFormat.Password))
        {
            Assert.NotNull(artArchive.GetEntry("manifest.txt"));
        }

        // 4. DumpProcessMemory rejects UNC, Win32 device, and caller-ACL-denied paths before touching HvSocket.
        ActiveSandboxSession runningIoSession = CreateSyntheticSession(
            sandboxId: "sbx-io-01",
            name: "Caller IO Box",
            templateId: sealedTemplate.Id,
            vhdxPath: createResp.Sandbox!.ActiveVhdxPath,
            ownerSid: UserASid);
        harness.Orchestrator.RegisterRunningSessionForTesting(runningIoSession);

        foreach (string badDumpPath in new[] { @"\\server\share\proc.dmp", @"\\.\PhysicalDrive0" })
        {
            IpcResponse badDumpResp = await harness.Orchestrator.HandleRequestAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommandNames.DumpProcessMemory,
                    DumpProcessMemory: new DumpProcessMemoryRequest("sbx-io-01", ProcessId: 1234, OutputFilePath: badDumpPath)),
                impersonatedUser,
                ct);
            Assert.False(badDumpResp.Success, $"Expected DumpProcessMemory to reject '{badDumpPath}'.");
            Assert.Equal(IpcErrorCodes.AccessDenied, badDumpResp.ErrorCode);
        }

        IpcResponse aclDeniedDump = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DumpProcessMemory,
                DumpProcessMemory: new DumpProcessMemoryRequest(
                    "sbx-io-01",
                    ProcessId: 1234,
                    OutputFilePath: Path.Combine(_tempRoot, "acl-blocked", "proc.dmp"))),
            deniedImpersonationUser,
            ct);
        Assert.False(aclDeniedDump.Success);
        Assert.Equal(IpcErrorCodes.AccessDenied, aclDeniedDump.ErrorCode);

        // 5. InspectIso rejects UNC and Win32 device paths even for Admin callers.
        IpcResponse uncIsoResp = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.InspectIso, Path: @"\\server\isos\win11.iso"),
            adminCaller,
            ct);
        Assert.False(uncIsoResp.Success);
        Assert.Equal(IpcErrorCodes.AccessDenied, uncIsoResp.ErrorCode);
    }

    [Fact]
    public async Task StartupOwnerBackfillNtfsJunctionDetectionAndLocaleParityWorkCleanly()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string dataRoot = Path.Combine(_tempRoot, "backfill-data");
        Directory.CreateDirectory(dataRoot);

        // 1. Seed a legacy sandbox with OwnerSid == null and another sandbox with an explicit OwnerSid.
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using (var seedStore = new SandvisorConfigStore(dataRoot))
        {
            await seedStore.UpsertSandboxAsync(
                new SandboxProfile(
                    Id: "sbx-legacy-unowned",
                    Name: "Legacy Unowned Box",
                    TemplateId: "tpl-legacy",
                    LifecycleMode: LifecycleMode.Persistent,
                    ActiveVhdxPath: Path.Combine(seedStore.SandboxesDirectory, "sbx-legacy-unowned", "active.vhdx"),
                    SavedStateFilePath: null,
                    Resources: new ResourceQuotaSettings(),
                    Gpu: new GpuSettings(GpuMode.Disabled),
                    Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
                    Redirection: new DeviceRedirectionSettings(),
                    SharedFolders: [],
                    Snapshots: [],
                    BorderAccentHex: "#0066CC",
                    PinnedOnHome: false,
                    CreatedAtUtc: now,
                    LastUsedAtUtc: now,
                    OwnerSid: null),
                ct);

            await seedStore.UpsertSandboxAsync(
                new SandboxProfile(
                    Id: "sbx-owned-b",
                    Name: "Already Owned B",
                    TemplateId: "tpl-legacy",
                    LifecycleMode: LifecycleMode.Persistent,
                    ActiveVhdxPath: Path.Combine(seedStore.SandboxesDirectory, "sbx-owned-b", "active.vhdx"),
                    SavedStateFilePath: null,
                    Resources: new ResourceQuotaSettings(),
                    Gpu: new GpuSettings(GpuMode.Disabled),
                    Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
                    Redirection: new DeviceRedirectionSettings(),
                    SharedFolders: [],
                    Snapshots: [],
                    BorderAccentHex: "#0066CC",
                    PinnedOnHome: false,
                    CreatedAtUtc: now,
                    LastUsedAtUtc: now,
                    OwnerSid: UserBSid),
                ct);
        }

        // Write install-owner.sid inside DataRoot and initialize SandboxOrchestrator -> verifies automatic startup backfill!
        string installOwnerSidPath = Path.Combine(dataRoot, SandvisorConstants.InstallOwnerSidFileName);
        await File.WriteAllTextAsync(installOwnerSidPath, UserASid, ct);

        await using TestOrchestratorHarness harness = await CreateOrchestratorHarnessAsync(dataRoot, leaseManager: null, ct);

        // Startup backfill must delete install-owner.sid once processed cleanly.
        Assert.False(File.Exists(installOwnerSidPath));

        SandvisorStateDocument reloaded = await harness.ConfigStore.ReloadAsync(ct);
        SandboxProfile backfilled = Assert.Single(reloaded.Sandboxes, s => s.Id == "sbx-legacy-unowned");
        SandboxProfile preserved = Assert.Single(reloaded.Sandboxes, s => s.Id == "sbx-owned-b");
        Assert.Equal(UserASid, backfilled.OwnerSid);
        Assert.Equal(UserBSid, preserved.OwnerSid);

        // User A now sees the backfilled sandbox and still does NOT see User B's sandbox.
        var userACaller = new CallerIdentityInfo(ProcessId: 42050, Sid: UserASid, IsElevatedAdmin: false);
        IpcResponse statusA = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
            userACaller,
            ct);
        Assert.True(statusA.Success, statusA.ErrorMessage);
        Assert.Single(statusA.State!.Sandboxes, s => s.Id == "sbx-legacy-unowned");
        Assert.True(statusA.HasOtherUsersResources);

        // 1b. Upgrade fallback when install-owner.sid is absent: GrantAdminSession backfills legacy OwnerSid==null
        //     sandboxes once, and admin UpsertSandbox assigns caller.Sid if an unowned sandbox is edited.
        string fallbackDataRoot = Path.Combine(_tempRoot, "backfill-fallback-data");
        Directory.CreateDirectory(fallbackDataRoot);
        const int DesktopUserPid = 43010;
        const long DesktopCreationTicks = 638_900_000_000_000_001L;
        var fallbackProcesses = new Dictionary<int, CallerIdentityInfo>
        {
            [DesktopUserPid] = new CallerIdentityInfo(
                ProcessId: DesktopUserPid,
                Sid: UserASid,
                IsElevatedAdmin: false,
                SessionId: 1,
                ProcessCreationTimeUtcTicks: DesktopCreationTicks,
                ProcessImagePath: @"C:\Program Files\Sandvisor\Sandvisor.App.exe"),
        };
        var fallbackLeaseManager = new AdminSessionLeaseManager(
            processInspector: (int pid, out CallerIdentityInfo? identity) =>
                fallbackProcesses.TryGetValue(pid, out identity),
            serviceImagePath: @"C:\Program Files\Sandvisor\Sandvisor.Service.exe",
            serviceSignerThumbprint: null,
            useExplicitSignerThumbprint: true);

        await using TestOrchestratorHarness fallbackHarness = await CreateOrchestratorHarnessAsync(
            fallbackDataRoot,
            fallbackLeaseManager,
            ct);

        var fallbackAdmin = new CallerIdentityInfo(ProcessId: 50010, Sid: AdminBSid, IsElevatedAdmin: true, SessionId: 1);
        BaseImageRecord fallbackBase = await fallbackHarness.SeedBaseImageAsync("base-fb-01", "FB Base", "", ct);
        SoftwareTemplateRecord fallbackTpl = await fallbackHarness.CreateTemplateAsAdminAsync("FB Tpl", fallbackBase.Id, fallbackAdmin, ct);

        await fallbackHarness.ConfigStore.UpsertSandboxAsync(
            CreateProfileRequest("sbx-fb-lease", "Legacy Lease Box", fallbackTpl.Id) with
            {
                ActiveVhdxPath = Path.Combine(fallbackHarness.ConfigStore.SandboxesDirectory, "sbx-fb-lease", "active.vhdx"),
                OwnerSid = null,
            },
            ct);

        IpcResponse leaseGrantResp = await fallbackHarness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GrantAdminSession, TargetProcessId: DesktopUserPid),
            fallbackAdmin,
            ct);
        Assert.True(leaseGrantResp.Success, leaseGrantResp.ErrorMessage);
        SandboxProfile? leaseBackfilled = await fallbackHarness.ConfigStore.GetSandboxAsync("sbx-fb-lease", ct);
        Assert.NotNull(leaseBackfilled);
        Assert.Equal(UserASid, leaseBackfilled.OwnerSid);

        // Admin UpsertSandbox on a legacy unowned sandbox assigns caller.Sid instead of leaving OwnerSid null.
        await fallbackHarness.ConfigStore.UpsertSandboxAsync(
            CreateProfileRequest("sbx-fb-upsert", "Legacy Upsert Box", fallbackTpl.Id) with
            {
                ActiveVhdxPath = Path.Combine(fallbackHarness.ConfigStore.SandboxesDirectory, "sbx-fb-upsert", "active.vhdx"),
                OwnerSid = null,
            },
            ct);
        IpcResponse adminUpsertUnowned = await fallbackHarness.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandbox,
                Profile: CreateProfileRequest("sbx-fb-upsert", "Legacy Upsert Box Edited", fallbackTpl.Id)),
            fallbackAdmin,
            ct);
        Assert.True(adminUpsertUnowned.Success, adminUpsertUnowned.ErrorMessage);
        Assert.Equal(AdminBSid, adminUpsertUnowned.Sandbox?.OwnerSid);

        // 2. Real NTFS junction detection via DirectoryAclHelper.IsDirectoryReparsePoint.
        string realTargetDir = Path.Combine(_tempRoot, "real-target-dir");
        string junctionDir = Path.Combine(_tempRoot, "junction-dir");
        Directory.CreateDirectory(realTargetDir);
        TestFsHelpers.CreateNtfsJunction(junctionDir, realTargetDir);
        _junctionsToCleanup.Add(junctionDir);

        Assert.False(DirectoryAclHelper.IsDirectoryReparsePoint(realTargetDir));
        Assert.True(DirectoryAclHelper.IsDirectoryReparsePoint(junctionDir));

        // 2b. ActivePlan9Mount.ConfiguredHostPath preserves user-configured path (e.g., junction/SUBST) while
        //     Share.Path holds canonical finalPath, preventing spurious SharedFolders diffs on live updates.
        var junctionRule = new SharedFolderRule("sf-junc", junctionDir, @"C:\Shared\Junc", ReadOnly: true);
        HcsPlan9Share canonicalShare = HcsComputeManager.CreatePlan9Share(
            junctionRule with { HostPath = realTargetDir },
            SandvisorConstants.Plan9Port);
        ActiveSandboxSession junctionSession = CreateSyntheticSession(
            sandboxId: "sbx-fb-upsert",
            name: "Legacy Upsert Box Edited",
            templateId: fallbackTpl.Id,
            vhdxPath: adminUpsertUnowned.Sandbox!.ActiveVhdxPath,
            ownerSid: AdminBSid);
        junctionSession.AddProfilePlan9Mount(new ActivePlan9Mount(
            RuleId: junctionRule.Id,
            HostPath: canonicalShare.Path,
            GuestMountPoint: junctionRule.GuestMountPath,
            ReadOnly: junctionRule.ReadOnly,
            Share: canonicalShare,
            ConfiguredHostPath: junctionRule.HostPath));
        fallbackHarness.Orchestrator.RegisterRunningSessionForTesting(junctionSession);

        SharedFolderRule reportedFolder = Assert.Single(junctionSession.ToRunningInfo().ActiveSharedFolders!);
        Assert.Equal(junctionDir, reportedFolder.HostPath);

        IpcResponse noSpuriousDiffResp = await fallbackHarness.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandbox,
                Profile: adminUpsertUnowned.Sandbox with
                {
                    SharedFolders = [junctionRule],
                    BorderAccentHex = "#10B981",
                }),
            fallbackAdmin,
            ct);
        Assert.True(noSpuriousDiffResp.Success, noSpuriousDiffResp.ErrorMessage);
        Assert.False(noSpuriousDiffResp.RequiresRestart);
        Assert.NotNull(noSpuriousDiffResp.LiveAppliedChanges);
        Assert.Contains("BorderAccent", noSpuriousDiffResp.LiveAppliedChanges);
        Assert.DoesNotContain("SharedFolders", noSpuriousDiffResp.LiveAppliedChanges);

        // 3. Verify 100% localization key parity across all built-in locales for new security error strings.
        string[] requiredSecurityKeys =
        [
            "ServiceErr.ElevationRequired",
            "ServiceErr.AccessDenied",
            "ServiceErr.InvalidResourceId",
            "ServiceErr.UnauthorizedClient",
        ];

        string[] locales = ["en-US", "zh-CN", "zh-TW", "ja-JP"];
        foreach (string locale in locales)
        {
            using IDisposable scope = SandvisorLocalizer.BeginScope(locale);
            foreach (string key in requiredSecurityKeys)
            {
                string localized = SandvisorLocalizer.Get(key);
                Assert.False(string.IsNullOrWhiteSpace(localized), $"Key '{key}' missing in locale '{locale}'.");
                Assert.NotEqual(key, localized);
            }
        }
    }

    [Fact]
    public async Task HostSandboxBoundariesHardenHvSocketSddlRdpTunnelPeerWfpHcnLimitsAndSavedStateKey()
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeoutCts.Token;

        // 1. A1: HCS HvSocket SDDL excludes unprivileged guestOwnerSid, disables wildcard binds,
        //    and locks Control/RDP/VPN ServiceTable entries to SYSTEM + Builtin Administrators.
        var hcsManager = new HcsComputeManager();
        SandboxProfile profile = CreateProfileRequest("sbx-hvsock-a1", "HvSocket SDDL Box", "tpl-1");
        HcsComputeSystemDocument doc = hcsManager.CreateComputeSystemDocument(
            profile,
            vhdxPath: Path.Combine(_tempRoot, "a1.vhdx"),
            guestOwnerSid: UserASid);

        HcsHvSocket? hvSocket = doc.VirtualMachine.Devices.HvSocket;
        Assert.NotNull(hvSocket);
        Assert.Equal("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;S-1-5-83-0)", hvSocket.HvSocketConfig.DefaultBindSecurityDescriptor);
        Assert.Equal("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;S-1-5-83-0)", hvSocket.HvSocketConfig.DefaultConnectSecurityDescriptor);
        Assert.DoesNotContain(UserASid, hvSocket.HvSocketConfig.DefaultConnectSecurityDescriptor ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        Assert.NotNull(hvSocket.HvSocketConfig.ServiceTable);
        foreach (Guid serviceId in new[]
        {
            SandvisorConstants.ControlChannelServiceId,
            SandvisorConstants.RdpTunnelServiceId,
            SandvisorConstants.VpnTunnelServiceId,
        })
        {
            string key = serviceId.ToString("D");
            Assert.True(hvSocket.HvSocketConfig.ServiceTable.TryGetValue(key, out HcsHvSocketServiceConfig? entry));
            Assert.NotNull(entry);
            Assert.False(entry.AllowWildcardBinds);
            Assert.Equal("D:P(A;;FA;;;SY)(A;;FA;;;BA)", entry.BindSecurityDescriptor);
            Assert.Equal("D:P(A;;FA;;;SY)(A;;FA;;;BA)", entry.ConnectSecurityDescriptor);
        }

        // 2. A2: LoopbackHvSocketTunnel with allowSameUserSid: false enforces peerProcessValidator even for same-user callers.
        string currentUserSid = WindowsIdentity.GetCurrent().User!.Value;
        bool allowPeerProcess = false;
        int backendInvocations = 0;

        await using var rdpTunnel = new LoopbackHvSocketTunnel(
            async token =>
            {
                Interlocked.Increment(ref backendInvocations);
                return await Task.FromResult<Stream>(new MemoryStream("RDP-OK"u8.ToArray()));
            },
            authorizedUserSid: currentUserSid,
            allowSameUserSid: false,
            peerProcessValidator: pid => pid == Environment.ProcessId && Volatile.Read(ref allowPeerProcess));

        int tunnelPort = rdpTunnel.Start();
        using (var rejectedClient = new TcpClient { NoDelay = true })
        {
            await rejectedClient.ConnectAsync(IPAddress.Loopback, tunnelPort, ct);
            byte[] buf = new byte[16];
            int read = await rejectedClient.GetStream().ReadAsync(buf, ct);
            Assert.Equal(0, read);
            Assert.Equal(0, Volatile.Read(ref backendInvocations));
        }

        Volatile.Write(ref allowPeerProcess, true);
        using (var acceptedClient = new TcpClient { NoDelay = true })
        {
            await acceptedClient.ConnectAsync(IPAddress.Loopback, tunnelPort, ct);
            byte[] buf = new byte[6];
            await acceptedClient.GetStream().ReadExactlyAsync(buf, ct);
            Assert.Equal("RDP-OK", Encoding.ASCII.GetString(buf));
            Assert.Equal(1, Volatile.Read(ref backendInvocations));
        }

        // 3. E4: WFP uses Static session (Flags == 0) + 100.64.0.0/10, and HCN covers 100.64.0.0/10,
        //    NAT64 64:ff9b::/96, and host IPv6 /128 addresses.
        Assert.Equal(0u, WfpIsolationManager.SessionFlags);
        Assert.Contains(
            WfpIsolationManager.PrivateAndLinkLocalCidrs,
            cidr => cidr.Address == 0x6440_0000u && cidr.Mask == 0xFFC0_0000u && cidr.PrefixLength == 10);

        IReadOnlyList<HcnAclPolicyDocument> internetOnlyPolicies = HcnNetworkManager.BuildAclPolicies(
            new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            hostIpv4AddressesOverride: ["198.51.100.10"],
            hostIpv6AddressesOverride: ["2001:db8::10"]);

        HcnAclPolicyDocument v4PrivateBlock = Assert.Single(
            internetOnlyPolicies,
            p => string.Equals(p.Settings.Id, "sandvisor-block-private-and-host", StringComparison.Ordinal));
        Assert.Contains("100.64.0.0/10", v4PrivateBlock.Settings.RemoteAddresses, StringComparison.Ordinal);

        HcnAclPolicyDocument v6Block = Assert.Single(
            internetOnlyPolicies,
            p => string.Equals(p.Settings.Id, "sandvisor-block-ipv6-private", StringComparison.Ordinal));
        Assert.Contains("64:ff9b::/96", v6Block.Settings.RemoteAddresses, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("2001:db8::10/128", v6Block.Settings.RemoteAddresses, StringComparison.OrdinalIgnoreCase);

        // 4. D1/D3/D6: PNG pixel-bomb validation, Telemetry DB icon sanitization, ReadFile chunk validation,
        //    diagnostics truncation, and DPAPI .vmrs.key persistence & cleanup.
        const string valid1x1PngBase64 =
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
        byte[] pixelBombPng = CreateForgedPngHeader(width: 32768, height: 32768);
        string pixelBombBase64 = Convert.ToBase64String(pixelBombPng);

        Assert.True(PngHeaderValidator.TryValidateAndDecodeBase64(valid1x1PngBase64, out byte[] decodedOk));
        Assert.NotEmpty(decodedOk);
        Assert.False(PngHeaderValidator.TryValidateAndDecodeBase64(pixelBombBase64, out _));
        Assert.False(PngHeaderValidator.TryValidateAndDecodeBase64(Convert.ToBase64String("not-a-png"u8.ToArray()), out _));

        string iconDbPath = Path.Combine(_tempRoot, "icon-hardening.db");
        using (var db = new SandboxTelemetryDatabase("sbx-icon-sec", "Icon Sec Box", iconDbPath))
        {
            db.MergeGuestBatch(
                "Icon Sec Box",
                new GuestTelemetryBatch(
                    LastSequence: 1,
                    Processes:
                    [
                        new TelemetryProcessRecord(101, 1, "good.exe", @"C:\Apps\good.exe", null, DateTimeOffset.UtcNow, null, null, true, true),
                        new TelemetryProcessRecord(102, 1, "bomb.exe", @"C:\Apps\bomb.exe", null, DateTimeOffset.UtcNow, null, null, true, false),
                    ],
                    Files: [],
                    Registry: [],
                    Network: [],
                    ProcessIconsBase64: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        [@"C:\Apps\good.exe"] = valid1x1PngBase64,
                        [@"C:\Apps\bomb.exe"] = pixelBombBase64,
                    }),
                maxStorageBytes: SandboxTelemetryDatabase.DefaultMaxStorageBytes);

            TelemetryPageResponse page = db.QueryPage(
                new TelemetryPageQueryRequest("sbx-icon-sec", TelemetryPageTab.ProcessTree, Page: 1, PageSize: 20, IncludeIcons: true));
            Assert.NotNull(page.ProcessIconsBase64);
            Assert.True(page.ProcessIconsBase64.ContainsKey(@"C:\Apps\good.exe"));
            Assert.False(page.ProcessIconsBase64.ContainsKey(@"C:\Apps\bomb.exe"));
        }

        Assert.Throws<InvalidDataException>(() => GuestControlClient.DecodeValidatedReadChunk("!!!not-base64!!!", @"C:\a.bin"));
        Assert.Throws<InvalidDataException>(() => GuestControlClient.DecodeValidatedReadChunk(new string('A', 2_000_000), @"C:\a.bin"));

        string oversizedDiag = "HEAD-SENTINEL" + new string('X', 1_200_000) + "TAIL-SENTINEL";
        string truncatedDiag = GuestControlClient.TruncateDiagnosticsLog(oversizedDiag);
        Assert.True(truncatedDiag.Length <= 1024 * 1024);
        Assert.StartsWith("HEAD-SENTINEL", truncatedDiag, StringComparison.Ordinal);
        Assert.EndsWith("TAIL-SENTINEL", truncatedDiag, StringComparison.Ordinal);

        string vmrsPath = Path.Combine(_tempRoot, "saved-state.vmrs");
        await File.WriteAllBytesAsync(vmrsPath, "fake-vmrs"u8.ToArray(), ct);
        byte[] savedKey = HvSocketChannelAuth.CreateSessionKey();
        HostEnvironmentService.SaveProtectedSavedStateKeyBestEffort(vmrsPath, savedKey);

        string keyPath = HostEnvironmentService.GetSavedStateSessionKeyPath(vmrsPath);
        Assert.True(File.Exists(keyPath));
        string rawStored = await File.ReadAllTextAsync(keyPath, ct);
        Assert.DoesNotContain(Convert.ToBase64String(savedKey), rawStored, StringComparison.Ordinal);

        byte[]? loadedKey = HostEnvironmentService.TryLoadProtectedSavedStateKey(vmrsPath);
        Assert.NotNull(loadedKey);
        Assert.Equal(savedKey, loadedKey);

        HostEnvironmentService.TryDeleteSavedStateBestEffort(vmrsPath);
        Assert.False(File.Exists(vmrsPath));
        Assert.False(File.Exists(keyPath));
    }

    private static byte[] CreateForgedPngHeader(uint width, uint height)
    {
        byte[] bytes = new byte[33];
        ReadOnlySpan<byte> sig = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        sig.CopyTo(bytes);
        BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(8, 4), 13u);
        "IHDR"u8.CopyTo(bytes.AsSpan(12, 4));
        BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(16, 4), width);
        BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(20, 4), height);
        bytes[24] = 8; // bit depth
        bytes[25] = 6; // RGBA
        return bytes;
    }

    public ValueTask DisposeAsync()
    {
        try
        {
            for (int i = _junctionsToCleanup.Count - 1; i >= 0; i--)
            {
                TestFsHelpers.TryDeleteJunction(_junctionsToCleanup[i]);
            }
        }
        finally
        {
            SandvisorLocalizer.SetLanguage(_originalLanguage);
            TestFsHelpers.CleanupDirectory(_tempRoot);
        }

        return ValueTask.CompletedTask;
    }

    private static string ResolveRealSignedBinaryPath()
    {
        string[] candidates =
        [
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "dotnet", "dotnet.exe"),
            Environment.ProcessPath ?? string.Empty,
        ];

        for (int i = 0; i < candidates.Length; i++)
        {
            string candidate = candidates[i];
            if (!string.IsNullOrWhiteSpace(candidate)
                && File.Exists(candidate)
                && !string.IsNullOrEmpty(AuthenticodeVerifier.TryGetSignerThumbprint(candidate)))
            {
                return candidate;
            }
        }

        string? dotnetRoot = Environment.GetEnvironmentVariable("DOTNET_ROOT");
        if (!string.IsNullOrWhiteSpace(dotnetRoot))
        {
            string envDotnet = Path.Combine(dotnetRoot, "dotnet.exe");
            if (File.Exists(envDotnet) && !string.IsNullOrEmpty(AuthenticodeVerifier.TryGetSignerThumbprint(envDotnet)))
            {
                return envDotnet;
            }
        }

        return candidates[0];
    }

    private static async Task<IpcResponse> SendSinglePipeRequestAsync(
        string pipeName,
        IpcRequest request,
        CancellationToken cancellationToken)
    {
        await using var client = new NamedPipeClientStream(
            ".",
            pipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous,
            TokenImpersonationLevel.Impersonation);

        await client.ConnectAsync(5000, cancellationToken).ConfigureAwait(false);
        await IpcFraming.SendAsync(
            client,
            request,
            SandvisorIpcJsonContext.Default.IpcRequest,
            cancellationToken).ConfigureAwait(false);

        IpcResponse? response = await IpcFraming.ReceiveAsync(
            client,
            SandvisorIpcJsonContext.Default.IpcResponse,
            cancellationToken).ConfigureAwait(false);

        Assert.NotNull(response);
        return response;
    }

    private static SandboxProfile CreateProfileRequest(string id, string name, string templateId)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        return new SandboxProfile(
            Id: id,
            Name: name,
            TemplateId: templateId,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: string.Empty,
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(ProcessorCount: 2, MemoryLimitMb: 2048),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: false,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);
    }

    private static ActiveSandboxSession CreateSyntheticSession(
        string sandboxId,
        string name,
        string templateId,
        string vhdxPath,
        string ownerSid,
        string protectedPasswordBase64 = "",
        bool isTemplateMaintenance = false,
        string? maintenanceTemplateId = null)
    {
        var tunnel = new LoopbackHvSocketTunnel(
            static _ => Task.FromResult<Stream>(new MemoryStream()),
            authorizedUserSid: ownerSid);
        _ = tunnel.Start();

        return new ActiveSandboxSession(
            sandboxId: sandboxId,
            computeSystemId: Guid.NewGuid().ToString("D"),
            runtimeVmId: Guid.Empty,
            name: name,
            templateId: templateId,
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: vhdxPath,
            vmgsPath: Path.ChangeExtension(vhdxPath, ".vmgs"),
            systemHandle: new SafeHcsSystemHandle(),
            rdpTunnel: tunnel,
            networkEndpoint: null,
            effectiveNetwork: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            borderAccentHex: "#0066CC",
            guestUsername: SandvisorConstants.DefaultGuestUsername,
            protectedPasswordBase64: protectedPasswordBase64,
            ownerSid: ownerSid,
            isTemplateMaintenance: isTemplateMaintenance,
            maintenanceTemplateId: maintenanceTemplateId,
            hasPlan9Device: false,
            canSaveVmState: !isTemplateMaintenance,
            initialProfileMounts: null,
            initialExtraShares: null,
            initialState: isTemplateMaintenance ? SandboxInstanceState.Maintenance : SandboxInstanceState.Running,
            startedAtUtc: DateTimeOffset.UtcNow);
    }

    private static async Task<TestOrchestratorHarness> CreateOrchestratorHarnessAsync(
        string dataRoot,
        AdminSessionLeaseManager? leaseManager,
        CancellationToken cancellationToken)
    {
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
            templateProvisioningHook: static (_, _, provisioningOptions, reportStep, ct) =>
            {
                ct.ThrowIfCancellationRequested();
                reportStep("TemplateStep.StagingGuestDone", 60, null, true);
                GuestEnvironmentLayout layout = GuestEnvironmentLayoutGenerator.Generate();
                string protectedPwd = BaseImageBuilder.ProtectPassword($"SecPass!{Guid.NewGuid():N}"[..20]);
                return Task.FromResult(new StagedTemplateGuestEnvironment(
                    layout,
                    provisioningOptions.GuestUsername,
                    protectedPwd));
            },
            logger: NullLogger<SandboxOrchestrator>.Instance,
            ownsDependencies: true,
            adminSessionLeaseManager: leaseManager,
            hostPrerequisiteProbe: FakeHostPrerequisiteProbe.CreateReady());

        await orchestrator.InitializeAsync(cancellationToken).ConfigureAwait(false);
        return new TestOrchestratorHarness(configStore, vhdxManager, hcsComputeManager, hcnNetworkManager, warmStandbyPool, orchestrator);
    }

    [Fact]
    public void HostPathMappingPolicyPathsFileAndNoReparseHandlesEnforceSecurityBoundaries()
    {
        string customDataRoot = Path.Combine(_tempRoot, "sandvisor-data");
        string customUpdatesRoot = Path.Combine(_tempRoot, "sandvisor-updates");
        string fakeUserProfile = Path.Combine(_tempRoot, "UsersRoot", "Alice");
        string safeWorkDir = Path.Combine(fakeUserProfile, "Projects", "DemoApp");
        string safeFile = Path.Combine(safeWorkDir, "app.txt");
        Directory.CreateDirectory(customDataRoot);
        Directory.CreateDirectory(safeWorkDir);
        File.WriteAllText(safeFile, "pinned-content");

        // 1. Hard-blocked system & Sandvisor data roots (exact, ancestor, descendant) for both Copy and Map.
        string windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string systemDriveRoot = Path.GetPathRoot(windowsDir) ?? @"C:\";
        string programDataRoot = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);

        foreach (string hardBlocked in new[]
        {
            systemDriveRoot,
            windowsDir,
            Path.Combine(windowsDir, "System32"),
            programDataRoot,
            Path.Combine(_tempRoot, "UsersRoot"),
            customDataRoot,
            Path.Combine(customDataRoot, "sandboxes"),
            _tempRoot, // ancestor of customDataRoot!
            customUpdatesRoot,
        })
        {
            HostPathPolicyEvaluation roEval = HostPathMappingPolicy.Evaluate(
                hardBlocked,
                isFile: false,
                FileDeliveryMode.MapReadOnly,
                dataRootPath: customDataRoot,
                updatesStagingRootPath: customUpdatesRoot,
                callerUserProfilePath: fakeUserProfile);
            Assert.True(roEval.IsBlocked, $"Expected hard block (RO) for '{hardBlocked}', got {roEval.Decision}.");
            Assert.Equal(IpcErrorCodes.SensitivePathBlocked, roEval.ErrorCode);

            HostPathPolicyEvaluation copyEval = HostPathMappingPolicy.Evaluate(
                hardBlocked,
                isFile: false,
                FileDeliveryMode.Copy,
                dataRootPath: customDataRoot,
                updatesStagingRootPath: customUpdatesRoot,
                callerUserProfilePath: fakeUserProfile);
            Assert.True(copyEval.IsBlocked, $"Expected hard block (Copy) for '{hardBlocked}', got {copyEval.Decision}.");
        }

        // 2. Route 1: single/multi-file Read-Write mapping is ALWAYS blocked with SingleFileReadWriteUnsupported.
        HostPathPolicyEvaluation fileRwEval = HostPathMappingPolicy.Evaluate(
            safeFile,
            isFile: true,
            FileDeliveryMode.MapReadWrite,
            dataRootPath: customDataRoot,
            updatesStagingRootPath: customUpdatesRoot,
            callerUserProfilePath: fakeUserProfile);
        Assert.Equal(HostPathPolicyDecision.BlockedSingleFileReadWrite, fileRwEval.Decision);
        Assert.Equal(IpcErrorCodes.SingleFileReadWriteUnsupported, fileRwEval.ErrorCode);

        HostPathPolicyEvaluation fileRoEval = HostPathMappingPolicy.Evaluate(
            safeFile,
            isFile: true,
            FileDeliveryMode.MapReadOnly,
            dataRootPath: customDataRoot,
            updatesStagingRootPath: customUpdatesRoot,
            callerUserProfilePath: fakeUserProfile);
        Assert.Equal(HostPathPolicyDecision.Allowed, fileRoEval.Decision);

        // 3. User profile root blocked for RW, allowed for RO; non-system drive root requires explicit confirmation for RW.
        HostPathPolicyEvaluation profileRwEval = HostPathMappingPolicy.Evaluate(
            fakeUserProfile,
            isFile: false,
            FileDeliveryMode.MapReadWrite,
            dataRootPath: customDataRoot,
            updatesStagingRootPath: customUpdatesRoot,
            callerUserProfilePath: fakeUserProfile);
        Assert.Equal(HostPathPolicyDecision.BlockedReadWriteSensitivePath, profileRwEval.Decision);

        HostPathPolicyEvaluation profileRoEval = HostPathMappingPolicy.Evaluate(
            fakeUserProfile,
            isFile: false,
            FileDeliveryMode.MapReadOnly,
            dataRootPath: customDataRoot,
            updatesStagingRootPath: customUpdatesRoot,
            callerUserProfilePath: fakeUserProfile);
        Assert.Equal(HostPathPolicyDecision.Allowed, profileRoEval.Decision);

        string nonSystemDriveRoot = string.Equals(systemDriveRoot, @"Z:\", StringComparison.OrdinalIgnoreCase)
            ? @"Y:\"
            : @"Z:\";
        HostPathPolicyEvaluation driveRwEval = HostPathMappingPolicy.Evaluate(
            nonSystemDriveRoot,
            isFile: false,
            FileDeliveryMode.MapReadWrite,
            dataRootPath: customDataRoot,
            updatesStagingRootPath: customUpdatesRoot,
            callerUserProfilePath: fakeUserProfile);
        Assert.Equal(HostPathPolicyDecision.RequiresDriveRootReadWriteConfirmation, driveRwEval.Decision);
        Assert.True(driveRwEval.RequiresExplicitConfirmation);
        Assert.False(driveRwEval.IsBlocked);

        // 4. PathsFileHelper: round-trips & deletes-on-close inside isolated temp root, rejects outside paths.
        string allowedPathsTemp = Path.Combine(_tempRoot, "paths-temp");
        string writtenPathsFile = PathsFileHelper.WritePathsFile([safeFile, safeWorkDir], allowedPathsTemp);
        Assert.True(File.Exists(writtenPathsFile));

        IReadOnlyList<string> consumed = PathsFileHelper.ReadAndConsumePathsFile(writtenPathsFile, allowedPathsTemp);
        Assert.Equal([safeFile, safeWorkDir], consumed);
        Assert.False(File.Exists(writtenPathsFile));

        string outsideFile = Path.Combine(_tempRoot, "outside-paths.txt");
        File.WriteAllText(outsideFile, safeFile);
        Assert.Throws<UnauthorizedAccessException>(
            () => PathsFileHelper.ReadAndConsumePathsFile(outsideFile, allowedPathsTemp));

        string currentUserSid = ProcessTokenHelper.GetCurrentUserSid();
        Assert.True(PathsFileHelper.IsTrustedPathsFileOwnerSid(currentUserSid, currentUserSid));
        Assert.True(PathsFileHelper.IsTrustedPathsFileOwnerSid("S-1-5-32-544", currentUserSid));
        Assert.False(PathsFileHelper.IsTrustedPathsFileOwnerSid("S-1-5-21-1-2-3-1001", currentUserSid));
        Assert.False(PathsFileHelper.IsTrustedPathsFileOwnerSid("S-1-1-0", currentUserSid));
        Assert.False(PathsFileHelper.IsTrustedPathsFileOwnerSid("S-1-5-32-545", currentUserSid));
        Assert.False(PathsFileHelper.IsTrustedPathsFileOwnerSid(string.Empty, currentUserSid));

        // 5. No-reparse caller handle pinning rejects NTFS junctions while opening valid local targets cleanly.
        string junctionDir = Path.Combine(_tempRoot, "junction-escape");
        TestFsHelpers.CreateNtfsJunction(junctionDir, safeWorkDir);
        _junctionsToCleanup.Add(junctionDir);

        CallerIdentityInfo currentCaller = new(
            ProcessId: Environment.ProcessId,
            Sid: ProcessTokenHelper.GetCurrentUserSid(),
            IsElevatedAdmin: false);

        Assert.ThrowsAny<Exception>(
            () => SafeHostFileAccess.OpenDirectoryHandleLockedNoReparseAsCaller(currentCaller, junctionDir, requireWriteAccess: false));

        var (dirHandle, dirFinalPath) = SafeHostFileAccess.OpenDirectoryHandleLockedNoReparseAsCaller(
            currentCaller,
            safeWorkDir,
            requireWriteAccess: false);
        using (dirHandle)
        {
            Assert.False(dirHandle.IsInvalid);
            Assert.False(string.IsNullOrWhiteSpace(dirFinalPath));
        }

        var pinnedFile = SafeHostFileAccess.OpenPinnedReadOnlyFileHandleNoReparseAsCaller(currentCaller, safeFile);
        using (pinnedFile.Handle)
        {
            Assert.False(pinnedFile.Handle.IsInvalid);
            byte[] buf = new byte[14];
            int n = RandomAccess.Read(pinnedFile.Handle, buf.AsSpan(), 0);
            Assert.Equal("pinned-content", Encoding.UTF8.GetString(buf, 0, n));
        }
    }

    private sealed class TestOrchestratorHarness(
        SandvisorConfigStore configStore,
        VhdxManager vhdxManager,
        HcsComputeManager hcsComputeManager,
        HcnNetworkManager hcnNetworkManager,
        WarmStandbyPool warmStandbyPool,
        SandboxOrchestrator orchestrator) : IAsyncDisposable
    {
        public SandvisorConfigStore ConfigStore { get; } = configStore;

        public VhdxManager VhdxManager { get; } = vhdxManager;

        public HcsComputeManager HcsComputeManager { get; } = hcsComputeManager;

        public HcnNetworkManager HcnNetworkManager { get; } = hcnNetworkManager;

        public WarmStandbyPool WarmStandbyPool { get; } = warmStandbyPool;

        public SandboxOrchestrator Orchestrator { get; } = orchestrator;

        public async Task<BaseImageRecord> SeedBaseImageAsync(
            string id,
            string name,
            string protectedPasswordBase64,
            CancellationToken cancellationToken)
        {
            string baseVhdxPath = Path.Combine(ConfigStore.BaseImagesDirectory, $"{id}.vhdx");
            VhdxManager.CreateDynamicBaseVhdx(baseVhdxPath, TestVhdxVirtualSizeBytes, TestVhdxBlockSizeBytes);

            var baseImage = new BaseImageRecord(
                Id: id,
                Name: name,
                EditionName: "Windows 11 Pro",
                VhdxPath: baseVhdxPath,
                VirtualSizeBytes: (long)TestVhdxVirtualSizeBytes,
                FileSizeBytes: new FileInfo(baseVhdxPath).Length,
                GuestUsername: string.Empty,
                ProtectedPasswordBase64: protectedPasswordBase64,
                CreatedAtUtc: DateTimeOffset.UtcNow,
                GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion,
                Architecture: "amd64",
                ImageLanguage: "en-US");

            await ConfigStore.UpsertBaseImageAsync(baseImage, cancellationToken).ConfigureAwait(false);
            return baseImage;
        }

        public async Task<SoftwareTemplateRecord> CreateTemplateAsAdminAsync(
            string name,
            string baseImageId,
            CallerIdentityInfo adminCaller,
            CancellationToken cancellationToken)
        {
            IpcResponse startResp = await Orchestrator.HandleRequestAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommandNames.CreateTemplate,
                    CreateTemplate: new CreateTemplateRequest(name, "Security test template", baseImageId)),
                adminCaller,
                cancellationToken).ConfigureAwait(false);
            Assert.True(startResp.Success, startResp.ErrorMessage);
            Assert.NotNull(startResp.TemplateBuildProgress);

            string operationId = startResp.TemplateBuildProgress.OperationId;
            DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(15);

            while (DateTimeOffset.UtcNow < deadline)
            {
                IpcResponse progressResp = await Orchestrator.HandleRequestAsync(
                    new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetTemplateBuildProgress),
                    adminCaller,
                    cancellationToken).ConfigureAwait(false);
                Assert.True(progressResp.Success, progressResp.ErrorMessage);

                if (progressResp.TemplateBuildProgress is { IsCompleted: true } progress
                    && string.Equals(progress.OperationId, operationId, StringComparison.Ordinal))
                {
                    Assert.True(string.IsNullOrWhiteSpace(progress.ErrorMessage), progress.ErrorMessage);
                    Assert.NotNull(progressResp.Template);
                    return progressResp.Template;
                }

                await Task.Delay(TimeSpan.FromMilliseconds(20), cancellationToken).ConfigureAwait(false);
            }

            Assert.Fail($"Timed out waiting for template '{name}' build.");
            throw new UnreachableException();
        }

        public ValueTask DisposeAsync()
        {
            return Orchestrator.DisposeAsync();
        }
    }

    [Fact]
    public async Task SecurityAuditControlPlaneNetworkAndMultiUserIsolationIntegration()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. F-01 / F-13 / F-14: Network profile validation and load sanitization.
        var validNat = new NetworkProfileConfig(
            NetworkIsolationMode.StandardNat,
            WhitelistRules:
            [
                new NetworkWhitelistRule("r1", "Corp API", "10.10.0.0/16", "TCP", "443"),
                new NetworkWhitelistRule("r2", "DNS", "10.10.0.53", "UDP", "53,853"),
            ],
            PortMappings: [new PortMappingRule("TCP", 8080, 18080)]);
        Assert.True(NetworkProfilePolicyValidator.TryValidateNetworkProfile(validNat, out string? validErr), validErr);

        foreach (string badPrefix in new[] { "0.0.0.0/0", "10.0.0.0/0", "::/0", "fe80::1/128", "not-an-ip", "10.0.0.0/99", "" })
        {
            var invalid = new NetworkProfileConfig(
                NetworkIsolationMode.StandardNat,
                WhitelistRules: [new NetworkWhitelistRule("bad", "Bad", badPrefix, "TCP", "443")]);
            Assert.False(NetworkProfilePolicyValidator.TryValidateNetworkProfile(invalid, out _), $"Expected '{badPrefix}' to be rejected.");
        }

        // ICMP with explicit ports, comma-only port specs, and unknown/numeric protocols must be rejected;
        // ICMP with '*' stays valid for CLI compatibility.
        Assert.False(NetworkProfilePolicyValidator.TryValidateWhitelistRule("10.10.0.5", "ICMP", "80", out _));
        Assert.True(NetworkProfilePolicyValidator.TryValidateWhitelistRule("10.10.0.5", "ICMP", "*", out _));
        Assert.False(NetworkProfilePolicyValidator.TryValidateWhitelistRule("10.10.0.5", "TCP", ",", out _));
        Assert.False(NetworkProfilePolicyValidator.TryValidateWhitelistRule("10.10.0.5", "TCP", " , , ", out _));
        Assert.False(NetworkProfilePolicyValidator.TryValidateWhitelistRule("10.10.0.5", "47", "*", out _));
        Assert.False(NetworkProfilePolicyValidator.TryValidateWhitelistRule("10.10.0.5", "GRE", "*", out _));

        // Verify FWPM_CONDITION_VSWITCH_ID encodes exact 72-byte uppercase UTF-16LE GUID (no trailing NUL).
        Guid testSwitchGuid = new("790e58b4-7939-4434-9358-89ae7ddbe87e");
        Span<byte> vSwitchBlob = stackalloc byte[72];
        int encodedSwitchBytes = WfpIsolationManager.EncodeVSwitchIdUtf16Bytes(testSwitchGuid, vSwitchBlob);
        Assert.Equal(72, encodedSwitchBytes);
        Assert.Equal("790E58B4-7939-4434-9358-89AE7DDBE87E", Encoding.Unicode.GetString(vSwitchBlob));

        // Verify shared-vSwitch WFP weight hierarchy and cross-sandbox source-IP attribution:
        // Weight 10 pins per-sandbox subnet blocks, Weight 9 preserves unscoped anti-spoof defense,
        // and TryResolveSharedVSwitchEndpoint prevents peer/standby subnet packets from being
        // misattributed to another sandbox sharing the same Hyper-V vSwitch GUID.
        Assert.True(WfpIsolationManager.WeightBlockIsolation > WfpIsolationManager.WeightBlockSpoofFallback);
        Guid epA = Guid.NewGuid();
        Guid epB = Guid.NewGuid();
        Assert.True(NetworkProfilePolicyValidator.TryParseIpv4Cidr("172.24.128.0/20", out Ipv4Cidr subnetA));
        Assert.True(NetworkProfilePolicyValidator.TryParseIpv4Cidr("172.21.144.0/20", out Ipv4Cidr subnetB));
        var sharedSwitchSubnets = new Dictionary<Guid, Ipv4Cidr>
        {
            [epA] = subnetA,
            [epB] = subnetB,
        };
        uint peerStandbySrc = (172u << 24) | (21u << 16) | (150u << 8) | 42u;
        uint spoofedSrc = (1u << 24) | (2u << 16) | (3u << 8) | 4u;
        Assert.True(WfpIsolationManager.TryResolveSharedVSwitchEndpoint(sharedSwitchSubnets, epA, peerStandbySrc, out Guid resolvedPeer));
        Assert.Equal(epB, resolvedPeer);
        Assert.True(WfpIsolationManager.TryResolveSharedVSwitchEndpoint(sharedSwitchSubnets, epA, spoofedSrc, out Guid resolvedSpoof));
        Assert.Equal(epA, resolvedSpoof);
        Assert.False(WfpIsolationManager.TryResolveSharedVSwitchEndpoint(sharedSwitchSubnets, epA, 0u, out _));

        // Verify HcnNetworkManager.TryExtractVSwitchId extracts SwitchGuid from nested Health.Extra (object & JSON string).
        using (var healthObjDoc = System.Text.Json.JsonDocument.Parse(
            """{"Extra":{"Resources":{"Allocators":[{"SwitchGuid":"790e58b4-7939-4434-9358-89ae7ddbe87e"}]}}}"""))
        {
            Assert.Equal(testSwitchGuid, HcnNetworkManager.TryExtractVSwitchId(healthObjDoc.RootElement));
        }

        using (var healthStrDoc = System.Text.Json.JsonDocument.Parse(
            """{"Extra":"{\"SwitchGuid\":\"790E58B4-7939-4434-9358-89AE7DDBE87E\"}"}"""))
        {
            Assert.Equal(testSwitchGuid, HcnNetworkManager.TryExtractVSwitchId(healthStrDoc.RootElement));
        }

        // Verify HCN ACL policy normalizes spaced multi-protocol & multi-port specifications consistently.
        IReadOnlyList<HcnAclPolicyDocument> aclPolicies = HcnNetworkManager.BuildAclPolicies(
            new NetworkProfileConfig(
                NetworkIsolationMode.StandardNat,
                WhitelistRules: [new NetworkWhitelistRule("mp", "MultiProto", "10.10.0.5", "TCP, UDP", "80, 443, 8000 - 8080")]),
            hostIpv4AddressesOverride: ["192.168.1.10"],
            gatewayAddressOverride: "172.28.0.1");
        HcnAclPolicyDocument wlPolicy = Assert.Single(aclPolicies, p => p.Settings.Id == "sandvisor-whitelist-mp");
        Assert.Equal("6,17", wlPolicy.Settings.Protocols);
        Assert.Equal("80,443,8000-8080", wlPolicy.Settings.RemotePorts);

        Assert.False(NetworkProfilePolicyValidator.TryValidateNetworkProfile(
            new NetworkProfileConfig(NetworkIsolationMode.StandardNat, PortMappings: [new PortMappingRule("TCP", 0, 8080)]),
            out _));
        Assert.False(NetworkProfilePolicyValidator.TryValidateNetworkProfile(
            new NetworkProfileConfig(NetworkIsolationMode.StandardNat, PortMappings: [new PortMappingRule("ICMP", 80, 8080)]),
            out _));

        NetworkProfileConfig sanitizedNat = NetworkProfilePolicyValidator.SanitizeNetworkProfileForLoad(
            new NetworkProfileConfig(
                NetworkIsolationMode.StandardNat,
                WhitelistRules:
                [
                    new NetworkWhitelistRule("ok", "Good", "10.20.0.5/32", "TCP", "443"),
                    new NetworkWhitelistRule("bad", "Wildcard", "0.0.0.0/0", "TCP", "443"),
                ],
                PortMappings:
                [
                    new PortMappingRule("TCP", 8080, 18080),
                    new PortMappingRule("TCP", 0, 18081),
                ]));
        Assert.Single(sanitizedNat.WhitelistRules!);
        Assert.Single(sanitizedNat.PortMappings!);

        // 2. F-07: AuthenticodeVerifier fails closed when self-signature verification encounters an error,
        //    and GetBinarySignatureState distinguishes VerificationError from ConfirmedUnsigned.
        Assert.Equal(
            BinarySignatureState.VerificationError,
            AuthenticodeVerifier.GetBinarySignatureState(Path.Combine(_tempRoot, "missing-binary.exe"), out string? _));

        string nonPeFile = Path.Combine(_tempRoot, "corrupt-stub.exe");
        await File.WriteAllBytesAsync(nonPeFile, "NOT_A_VALID_PE_BINARY"u8.ToArray(), ct);
        Assert.Equal(
            BinarySignatureState.VerificationError,
            AuthenticodeVerifier.GetBinarySignatureState(nonPeFile, out string? _));

        (bool Allowed, string Reason) failClosedDecision = AuthenticodeVerifier.EvaluateClientAccess(
            clientImagePath: nonPeFile,
            serviceImagePath: Path.Combine(_tempRoot, "Sandvisor.Service.exe"),
            serviceSignerThumbprint: null,
            allowedClientFileNames: new HashSet<string>(["corrupt-stub.exe"], StringComparer.OrdinalIgnoreCase),
            signerThumbprintResolver: null,
            selfSignatureVerificationFailed: true);
        Assert.False(failClosedDecision.Allowed);
        Assert.Equal("ServiceSignatureVerificationFailed", failClosedDecision.Reason);

        // 3. F-08: Exclusive PreBindInitialPipe (FILE_FLAG_FIRST_PIPE_INSTANCE) + VerifyServerPipeIdentity + PayloadTooLarge.
        string pipeName = $"Sandvisor.SecAudit.Pipe.{Guid.NewGuid():N}";
        var currentUserSid = new SecurityIdentifier(ProcessTokenHelper.GetCurrentUserSid());
        using (NamedPipeServerStream occupiedPipe = PipeSecurityHelper.CreateAuthenticatedServerPipe(
            pipeName,
            allowedUserSid: currentUserSid,
            maxNumberOfServerInstances: 1,
            firstPipeInstance: true))
        {
            Assert.ThrowsAny<Exception>(() => PipeSecurityHelper.CreateAuthenticatedServerPipe(
                pipeName,
                allowedUserSid: currentUserSid,
                maxNumberOfServerInstances: 1,
                firstPipeInstance: true));

            // Real client verifies server pipe identity: custom unsigned dev pipe owned by current user succeeds,
            // while spoofing the production pipe name as a non-admin owner fails closed.
            Task acceptTask = occupiedPipe.WaitForConnectionAsync(ct);
            await using var clientPipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await clientPipe.ConnectAsync(5000, ct);
            await acceptTask;

            PipeSecurityHelper.VerifyServerPipeIdentity(clientPipe, pipeName);
            if (!ProcessTokenHelper.IsCurrentProcessElevatedAdmin())
            {
                Assert.Throws<UnauthorizedAccessException>(() =>
                    PipeSecurityHelper.VerifyServerPipeIdentity(clientPipe, SandvisorConstants.PipeName));
            }
        }

        // Exact MaxFrameSizeBytes cap: oversized request fails closed (disconnect), oversized response returns PayloadTooLarge.
        string largePipeName = $"Sandvisor.SecAudit.Oversize.{Guid.NewGuid():N}";
        await using (var oversizeServer = new NamedPipeIpcServer(
            (req, _, _) => Task.FromResult(new IpcResponse(
                req.RequestId,
                Success: true,
                ErrorMessage: string.Equals(req.Command, "BigResponse", StringComparison.Ordinal)
                    ? new string('R', IpcFraming.MaxFrameSizeBytes + 1024)
                    : null)),
            pipeName: largePipeName,
            allowedUserSid: currentUserSid,
            logger: NullLogger<NamedPipeIpcServer>.Instance))
        {
            oversizeServer.PreBindInitialPipe();
            oversizeServer.Start();
            try
            {
                // (a) Oversized request header -> server drops connection cleanly without allocating.
                await using (var badReqClient = new NamedPipeClientStream(".", largePipeName, PipeDirection.InOut, PipeOptions.Asynchronous))
                {
                    await badReqClient.ConnectAsync(5000, ct);
                    byte[] oversizedHeader = new byte[4];
                    BinaryPrimitives.WriteInt32LittleEndian(oversizedHeader, IpcFraming.MaxFrameSizeBytes + 1);
                    await badReqClient.WriteAsync(oversizedHeader, ct);
                    await badReqClient.FlushAsync(ct);

                    IpcResponse? droppedResp = await IpcFraming.ReceiveAsync(
                        badReqClient,
                        SandvisorIpcJsonContext.Default.IpcResponse,
                        ct);
                    Assert.Null(droppedResp);
                }

                // (b) Oversized response body -> PooledFrameBufferWriter enforces cap and server returns PayloadTooLarge.
                await using (var bigRespClient = new NamedPipeClientStream(".", largePipeName, PipeDirection.InOut, PipeOptions.Asynchronous))
                {
                    await bigRespClient.ConnectAsync(5000, ct);
                    await IpcFraming.SendAsync(
                        bigRespClient,
                        new IpcRequest("req-big-resp", "BigResponse"),
                        SandvisorIpcJsonContext.Default.IpcRequest,
                        ct);

                    IpcResponse? oversizeResp = await IpcFraming.ReceiveAsync(
                        bigRespClient,
                        SandvisorIpcJsonContext.Default.IpcResponse,
                        ct);
                    Assert.NotNull(oversizeResp);
                    Assert.False(oversizeResp.Success);
                    Assert.Equal("req-big-resp", oversizeResp.RequestId);
                    Assert.Equal(IpcErrorCodes.PayloadTooLarge, oversizeResp.ErrorCode);
                }
            }
            finally
            {
                await oversizeServer.StopAsync(ct);
            }
        }

        // 4. F-16 / F-18 / F-19: Setup update argument builder, ancestor junction guard, and logger reparse + message truncation.
        string relArgs = UpdateCoordinator.BuildSetupUpdateArguments(1234, @"relative\install", "en-US", "dark", relaunchUi: true);
        Assert.DoesNotContain("--dir", relArgs, StringComparison.Ordinal);
        string uncArgs = UpdateCoordinator.BuildSetupUpdateArguments(1234, @"\\unc\share\install", "en-US", "dark", relaunchUi: true);
        Assert.DoesNotContain("--dir", uncArgs, StringComparison.Ordinal);
        string injectedArgs = UpdateCoordinator.BuildSetupUpdateArguments(1234, "C:\\Program Files\\Sandvisor\r\n--evil", "bad\r\nlang", "bad\"theme", relaunchUi: false);
        Assert.DoesNotContain("--dir", injectedArgs, StringComparison.Ordinal);
        Assert.DoesNotContain("--evil", injectedArgs, StringComparison.Ordinal);
        Assert.DoesNotContain("--lang", injectedArgs, StringComparison.Ordinal);
        Assert.DoesNotContain("--theme", injectedArgs, StringComparison.Ordinal);
        string safeUpdateArgs = UpdateCoordinator.BuildSetupUpdateArguments(4321, @"C:\Program Files\Sandvisor\", "zh-CN", "light", relaunchUi: true);
        Assert.Contains("--update", safeUpdateArgs, StringComparison.Ordinal);
        Assert.Contains("--wait-pid 4321", safeUpdateArgs, StringComparison.Ordinal);
        Assert.Contains("--dir \"C:\\Program Files\\Sandvisor\"", safeUpdateArgs, StringComparison.Ordinal);
        Assert.Contains("--lang \"zh-CN\"", safeUpdateArgs, StringComparison.Ordinal);
        Assert.Contains("--theme \"light\"", safeUpdateArgs, StringComparison.Ordinal);

        string realAncestor = Path.Combine(_tempRoot, "real-ancestor");
        string junctionAncestor = Path.Combine(_tempRoot, "junc-ancestor");
        Directory.CreateDirectory(realAncestor);
        TestFsHelpers.CreateNtfsJunction(junctionAncestor, realAncestor);
        _junctionsToCleanup.Add(junctionAncestor);
        Assert.Throws<UnauthorizedAccessException>(() =>
            DirectoryAclHelper.VerifyAdminOnlyDirectoryRoot(Path.Combine(junctionAncestor, "sub", "leaf")));
        Assert.Throws<UnauthorizedAccessException>(() =>
            DirectoryAclHelper.EnsureAdminOnlyDirectoryAtomically(
                Path.Combine(junctionAncestor, "sub", "leaf"),
                quarantineUntrustedExisting: false,
                enforceWhenNonElevated: true));

        string logDir = Path.Combine(_tempRoot, "logger-hardening");
        using (var rollingLogger = new RollingDiagnosticLogger(logDir, "sec-audit", debugEnabled: true))
        {
            rollingLogger.Write(
                DiagnosticLogSeverity.Warning,
                "AuditCat",
                new string('M', 25_000),
                new InvalidOperationException(new string('E', 25_000)));
            rollingLogger.Flush();
        }

        string logFile = Path.Combine(logDir, "sec-audit.log");
        Assert.True(File.Exists(logFile));
        string logContent = await File.ReadAllTextAsync(logFile, ct);
        Assert.Contains("[truncated]", logContent, StringComparison.Ordinal);
        Assert.True(logContent.Length < 40_000, $"Expected truncated log entry (<40KB), got {logContent.Length} chars.");

        // 5. F-17 & F-20: Multi-user settings isolation, ClearDefaultTemplateId, invalid settings rejection,
        //    fail-closed ActivityLogStore visibility, ServiceReady detail stripping, and ingress identifier truncation.
        string multiUserRoot = Path.Combine(_tempRoot, "multi-user-settings");
        Directory.CreateDirectory(multiUserRoot);
        await using TestOrchestratorHarness harness = await CreateOrchestratorHarnessAsync(multiUserRoot, leaseManager: null, ct);

        var adminCaller = new CallerIdentityInfo(ProcessId: 60001, Sid: AdminBSid, IsElevatedAdmin: true);
        var userACaller = new CallerIdentityInfo(ProcessId: 60002, Sid: UserASid, IsElevatedAdmin: false);
        var userBCaller = new CallerIdentityInfo(ProcessId: 60003, Sid: UserBSid, IsElevatedAdmin: false);

        BaseImageRecord baseImg = await harness.SeedBaseImageAsync("base-mu-01", "MU Base", "", ct);
        SoftwareTemplateRecord tpl = await harness.CreateTemplateAsAdminAsync("MU Template", baseImg.Id, adminCaller, ct);

        // Admin sets machine-wide DefaultTemplateId and UiTheme="light".
        SandvisorStateDocument adminStateBefore = await harness.ConfigStore.GetStateAsync(ct);
        IpcResponse adminSetResp = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: adminStateBefore.Settings with
                {
                    DefaultTemplateId = tpl.Id,
                    UiTheme = "light",
                    UiLanguage = "en-US",
                }),
            adminCaller,
            ct);
        Assert.True(adminSetResp.Success, adminSetResp.ErrorMessage);
        Assert.Null(adminSetResp.State!.UserSettings);

        // Invalid settings are rejected with InvalidArgument.
        IpcResponse badThemeResp = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: adminSetResp.State.Settings with { UiTheme = "neon-invalid" }),
            userACaller,
            ct);
        Assert.False(badThemeResp.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, badThemeResp.ErrorCode);

        // User A updates user-scoped preferences including clearing DefaultTemplateId to null & opting out of context menu.
        IpcResponse userASetResp = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: adminSetResp.State.Settings with
                {
                    UiTheme = "dark",
                    UiLanguage = "zh-CN",
                    DefaultTemplateId = null,
                    ModernContextMenuInstalled = false,
                }),
            userACaller,
            ct);
        Assert.True(userASetResp.Success, userASetResp.ErrorMessage);
        Assert.Null(userASetResp.State!.UserSettings);
        Assert.Equal("dark", userASetResp.State.Settings.UiTheme);
        Assert.Equal("zh-CN", userASetResp.State.Settings.UiLanguage);
        Assert.Null(userASetResp.State.Settings.DefaultTemplateId);
        Assert.False(userASetResp.State.Settings.ModernContextMenuInstalled);

        // User B still sees machine-wide defaults (and UserSettings is stripped from IPC!).
        IpcResponse userBStatus = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
            userBCaller,
            ct);
        Assert.True(userBStatus.Success, userBStatus.ErrorMessage);
        Assert.Null(userBStatus.State!.UserSettings);
        Assert.Equal("light", userBStatus.State.Settings.UiTheme);
        Assert.Equal("en-US", userBStatus.State.Settings.UiLanguage);
        Assert.Equal(tpl.Id, userBStatus.State.Settings.DefaultTemplateId);
        Assert.True(userBStatus.State.Settings.ModernContextMenuInstalled);

        // Persisted state.json keeps machine defaults untouched and stores User A overrides under SchemaVersion 5.
        SandvisorStateDocument persistedMulti = await harness.ConfigStore.ReloadAsync(ct);
        Assert.Equal(5, persistedMulti.SchemaVersion);
        Assert.Equal("light", persistedMulti.Settings.UiTheme);
        Assert.NotNull(persistedMulti.UserSettings);
        Assert.True(persistedMulti.UserSettings!.ContainsKey(UserASid));
        Assert.True(persistedMulti.UserSettings[UserASid].ClearDefaultTemplateId);

        // F-20: Fail-closed ActivityLogStore visibility & ServiceReady detail stripping.
        var isolatedLog = new ActivityLogStore();
        isolatedLog.Record(ActivityCategory.System, ActivitySeverity.Success, "Ready", "3 templates, 7 sandboxes", titleKey: "Activity.ServiceReady", detailKey: "Activity.ServiceReadyDetail", detailArgs: ["3", "7"], diagnosticTrace: "dataRoot=C:\\secret", isPublicSystemEvent: true);
        isolatedLog.Record(ActivityCategory.Template, ActivitySeverity.Info, "Admin template build", "Sensitive admin detail", diagnosticTrace: "admin-trace", ownerSid: null);
        isolatedLog.Record(ActivityCategory.Sandbox, ActivitySeverity.Info, "User A box", "User A detail", diagnosticTrace: "user-a-trace", ownerSid: UserASid);
        isolatedLog.Record(ActivityCategory.Sandbox, ActivitySeverity.Info, "User B box", "User B detail", diagnosticTrace: "user-b-trace", ownerSid: UserBSid);

        IReadOnlyList<ActivityLogEntry> userAEntries = isolatedLog.GetSnapshot(filterCallerSid: UserASid);
        Assert.Equal(2, userAEntries.Count);
        ActivityLogEntry readyForUserA = Assert.Single(userAEntries, e => e.TitleKey == "Activity.ServiceReady");
        Assert.Null(readyForUserA.Detail);
        Assert.Null(readyForUserA.DetailKey);
        Assert.Null(readyForUserA.DetailArgs);
        Assert.Null(readyForUserA.DiagnosticTrace);
        ActivityLogEntry ownForUserA = Assert.Single(userAEntries, e => e.Title == "User A box");
        Assert.Null(ownForUserA.DiagnosticTrace);
        Assert.DoesNotContain(userAEntries, e => e.Title == "Admin template build" || e.Title == "User B box");

        IReadOnlyList<ActivityLogEntry> adminEntries = isolatedLog.GetSnapshot(filterCallerSid: null);
        Assert.Equal(4, adminEntries.Count);
        Assert.Equal("3 templates, 7 sandboxes", Assert.Single(adminEntries, e => e.TitleKey == "Activity.ServiceReady").Detail);
        Assert.Equal("admin-trace", Assert.Single(adminEntries, e => e.Title == "Admin template build").DiagnosticTrace);

        // Empty/whitespace non-admin filterCallerSid MUST fail closed (never escalate to admin view).
        IReadOnlyList<ActivityLogEntry> emptySidEntries = isolatedLog.GetSnapshot(filterCallerSid: "   ");
        ActivityLogEntry emptySidReady = Assert.Single(emptySidEntries);
        Assert.Equal("Activity.ServiceReady", emptySidReady.TitleKey);
        Assert.Null(emptySidReady.Detail);
        Assert.Null(emptySidReady.DiagnosticTrace);

        // Verify v4 -> v5 state.json migration relocates legacy Settings.HomeSelectedSandboxId into UserSettings[ownerSid].
        string migrationRoot = Path.Combine(_tempRoot, "v4-to-v5-migration");
        Directory.CreateDirectory(migrationRoot);
        var legacyV4State = new SandvisorStateDocument(
            SchemaVersion: 4,
            Settings: new SandvisorGlobalSettings(
                DataRootPath: migrationRoot,
                HomeSelectedSandboxId: "sbx-legacy-home"),
            BaseImages: [],
            Templates: [],
            Sandboxes:
            [
                new SandboxProfile(
                    Id: "sbx-legacy-home",
                    Name: "Legacy Home Box",
                    TemplateId: "tpl-missing",
                    LifecycleMode: LifecycleMode.Persistent,
                    ActiveVhdxPath: Path.Combine(migrationRoot, "legacy.vhdx"),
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
                    LastUsedAtUtc: DateTimeOffset.UtcNow,
                    OwnerSid: UserASid),
            ]);
        await File.WriteAllTextAsync(
            Path.Combine(migrationRoot, SandvisorConfigStore.StateFileName),
            System.Text.Json.JsonSerializer.Serialize(legacyV4State, SandvisorStateJsonContext.Default.SandvisorStateDocument),
            ct);
        var migratedStore = new SandvisorConfigStore(migrationRoot);
        SandvisorStateDocument migratedState = await migratedStore.GetStateAsync(ct);
        Assert.Equal(SandvisorConfigStore.CurrentSchemaVersion, migratedState.SchemaVersion);
        Assert.Null(migratedState.Settings.HomeSelectedSandboxId);
        Assert.Equal("sbx-legacy-home", migratedState.GetEffectiveSettingsForUser(UserASid).HomeSelectedSandboxId);
        Assert.Null(migratedState.GetEffectiveSettingsForUser(UserBSid).HomeSelectedSandboxId);
        await migratedStore.UpdateUserSettingsAsync(
            UserASid,
            migratedState.GetEffectiveSettingsForUser(UserASid) with { HomeSelectedSandboxId = null },
            ct);
        SandvisorStateDocument clearedState = await migratedStore.GetStateAsync(ct);
        Assert.Null(clearedState.GetEffectiveSettingsForUser(UserASid).HomeSelectedSandboxId);

        // F-20: Ingress truncation of oversized RequestId and Command in SandboxOrchestrator.
        IpcResponse hugeCmdResp = await harness.Orchestrator.HandleRequestAsync(
            new IpcRequest(new string('R', 500), new string('C', 500)),
            userACaller,
            ct);
        Assert.False(hugeCmdResp.Success);
        Assert.Equal(64, hugeCmdResp.RequestId.Length);
        Assert.True(hugeCmdResp.ErrorMessage!.Length < 200);
    }

    [Fact]
    public async Task Round2SecurityWfpOverflowGuestJsonBudgetErrorCodeCpAndActivationPipeHardenBoundaries()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. F-11: Unchecked 32-bit int overflow payloads MUST be rejected by TryValidateNetworkProfile
        //    and dropped by SanitizeNetworkProfileForLoad.
        string tenThousandTargets = string.Join(",", Enumerable.Repeat("1.1.1.1", 10_000));
        string hundredTenThousandPorts = string.Join(",", Enumerable.Repeat("1", 110_000));
        var overflowRule = new NetworkWhitelistRule(
            Id: "r-overflow",
            Description: "Overflow PoC",
            RemoteAddressPrefix: tenThousandTargets,
            Protocol: "ANY",
            RemotePorts: hundredTenThousandPorts);
        var overflowProfile = new NetworkProfileConfig(
            Mode: NetworkIsolationMode.StandardNat,
            WhitelistRules: [overflowRule]);

        Assert.False(NetworkProfilePolicyValidator.TryValidateNetworkProfile(overflowProfile, out string? overflowErr));
        Assert.NotNull(overflowErr);

        NetworkProfileConfig sanitizedProfile = NetworkProfilePolicyValidator.SanitizeNetworkProfileForLoad(overflowProfile);
        Assert.True(sanitizedProfile.WhitelistRules is null or { Count: 0 });

        // Duplicate tokens within valid length/count caps deduplicate cleanly and stay allowed.
        var dedupProfile = new NetworkProfileConfig(
            Mode: NetworkIsolationMode.StandardNat,
            WhitelistRules: [new NetworkWhitelistRule("r-dedup", "Dedup", "192.168.1.10, 192.168.1.10", "TCP", "443, 443")]);
        Assert.True(NetworkProfilePolicyValidator.TryValidateNetworkProfile(dedupProfile, out _));

        // 2. F-03: GuestControlClient rejects JSON collection amplification (thousands of `{}`) BEFORE deserialization.
        string amplificationJson = "{\"requestId\":\"r1\",\"success\":true,\"telemetry\":{\"processes\":["
            + string.Join(",", Enumerable.Repeat("{}", 1_000))
            + "]}}";
        byte[] ampPayload = Encoding.UTF8.GetBytes(amplificationJson);
        using (var ampStream = new MemoryStream())
        {
            await IpcFraming.WriteFrameAsync(ampStream, ampPayload, ct);
            ampStream.Position = 0;

            await Assert.ThrowsAsync<IOException>(
                () => GuestControlClient.ReceiveGuestResponseAsync(
                    ampStream,
                    ct,
                    GuestControlCommands.GetActiveProcesses));
        }

        // Bulk GetTelemetry still rejects > MaxTelemetryArrayElements (24,000) before materialization.
        string bulkAmpJson = "{\"requestId\":\"r2\",\"success\":true,\"telemetry\":{\"processes\":["
            + string.Join(",", Enumerable.Repeat("{}", 25_000))
            + "]}}";
        using (var bulkStream = new MemoryStream())
        {
            await IpcFraming.WriteFrameAsync(bulkStream, Encoding.UTF8.GetBytes(bulkAmpJson), ct);
            bulkStream.Position = 0;

            await Assert.ThrowsAsync<IOException>(
                () => GuestControlClient.ReceiveGuestResponseAsync(
                    bulkStream,
                    ct,
                    GuestControlCommands.GetTelemetry));
        }

        // Unspecified command (null) fails closed to lightweight limits.
        using (var nullCmdStream = new MemoryStream())
        {
            await IpcFraming.WriteFrameAsync(nullCmdStream, ampPayload, ct);
            nullCmdStream.Position = 0;

            await Assert.ThrowsAsync<IOException>(
                () => GuestControlClient.ReceiveGuestResponseAsync(nullCmdStream, ct, command: null));
        }

        // ExecStreamFrame guest receives reject array-amplified warnings payloads before deserialization.
        string execAmpJson = "{\"type\":\"stdout\",\"warnings\":["
            + string.Join(",", Enumerable.Repeat("\"a\"", 400))
            + "]}";
        using (var execAmpStream = new MemoryStream())
        {
            await IpcFraming.WriteFrameAsync(execAmpStream, Encoding.UTF8.GetBytes(execAmpJson), ct);
            execAmpStream.Position = 0;

            await Assert.ThrowsAsync<InvalidDataException>(
                async () => await SandboxExecCoordinator.ReceiveValidatedGuestExecFrameAsync(execAmpStream, ct));
        }

        // Depth-16 nested GUI element tree (JSON nesting depth ~36) must still succeed under GuiCommand.
        var deepGuiJson = new StringBuilder("{\"requestId\":\"r-gui16\",\"success\":true,\"guiResult\":{\"sandboxId\":\"sbx-1\",\"sandboxName\":\"Box\",\"action\":\"snapshot\",\"snapshotId\":\"snap1\",\"elements\":[");
        for (int depth = 0; depth < 16; depth++)
        {
            deepGuiJson.Append("{\"ref\":\"e").Append(depth).Append("\",\"controlType\":\"Pane\",\"rect\":{\"x\":0,\"y\":0,\"width\":10,\"height\":10},\"enabled\":true,\"focusable\":false,\"children\":[");
        }

        deepGuiJson.Append("{\"ref\":\"leaf\",\"controlType\":\"Button\",\"rect\":{\"x\":0,\"y\":0,\"width\":10,\"height\":10},\"enabled\":true,\"focusable\":true}");
        for (int depth = 0; depth < 16; depth++)
        {
            deepGuiJson.Append("]}");
        }

        deepGuiJson.Append("]}}");
        using (var deepGuiStream = new MemoryStream())
        {
            await IpcFraming.WriteFrameAsync(deepGuiStream, Encoding.UTF8.GetBytes(deepGuiJson.ToString()), ct);
            deepGuiStream.Position = 0;

            GuestControlResponse? deepGuiResp = await GuestControlClient.ReceiveGuestResponseAsync(
                deepGuiStream,
                ct,
                GuestControlCommands.GuiCommand);
            Assert.NotNull(deepGuiResp);
            Assert.True(deepGuiResp.Success);
            Assert.Equal("snap1", deepGuiResp.GuiResult?.SnapshotId);
        }

        // 3. F-13: Guest-forged ElevationRequired error code is neutralized at ReceiveGuestResponseAsync
        //    so a hostile guest can never trigger host UAC elevation or admin session leases.
        string forgedElevationJson = "{\"requestId\":\"r3\",\"success\":false,\"errorCode\":\"ElevationRequired\",\"errorMessage\":\"forged\"}";
        using (var errStream = new MemoryStream())
        {
            await IpcFraming.WriteFrameAsync(errStream, Encoding.UTF8.GetBytes(forgedElevationJson), ct);
            errStream.Position = 0;

            GuestControlResponse? sanitizedResp = await GuestControlClient.ReceiveGuestResponseAsync(
                errStream,
                ct,
                GuestControlCommands.ExecJobControl);
            Assert.NotNull(sanitizedResp);
            Assert.NotEqual(IpcErrorCodes.ElevationRequired, sanitizedResp.ErrorCode);
            Assert.Equal(IpcErrorCodes.InternalError, sanitizedResp.ErrorCode);
        }

        Assert.Equal(
            IpcErrorCodes.GuestElevationRequired,
            GuestControlClient.SanitizeGuestErrorCode(IpcErrorCodes.GuestElevationRequired));
        Assert.Equal(
            IpcErrorCodes.NotFound,
            GuestControlClient.SanitizeGuestErrorCode(IpcErrorCodes.NotFound));

        // 4. F-21: ValidateRelativeEntryPath rejects oversized paths BEFORE Split and truncates error text.
        string hugePath = string.Join("\\", Enumerable.Repeat("a", 50_000));
        UnauthorizedAccessException pathEx = Assert.Throws<UnauthorizedAccessException>(
            () => SandboxExecCoordinator.ValidateRelativeEntryPath(hugePath));
        Assert.True(pathEx.Message.Length < 512, $"Error message leaked oversized path ({pathEx.Message.Length} chars).");

        // 5. F-20: TryRecordPlannedDirectories caps aggregate unique host directories across deep entries.
        var plannedDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        bool exceededDirCap = false;
        for (int i = 0; i < 30; i++)
        {
            string deepDir = string.Join("\\", Enumerable.Range(0, 10).Select(d => $"d{i}_{d}"));
            if (!SandboxExecCoordinator.TryRecordPlannedDirectories(deepDir, isDirectory: true, plannedDirs, maxDirectories: 100))
            {
                exceededDirCap = true;
                break;
            }
        }

        Assert.True(exceededDirCap);

        // 6. F-16: Per-user activation pipe verifies server owner SID before sending activation payloads.
        string currentSid = ProcessTokenHelper.GetCurrentUserSid();
        string testActivationPipe = $"Sandvisor.Test.Activate.{Guid.NewGuid():N}";
        using var activationServer = new Sandvisor.App.Services.SingleInstanceActivationServer(
            testActivationPipe,
            new SecurityIdentifier(currentSid));

        var receivedArgs = new List<IReadOnlyList<string>>();
        var gotTwo = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        activationServer.AttachHandler(args =>
        {
            lock (receivedArgs)
            {
                receivedArgs.Add(args);
                if (receivedArgs.Count >= 2)
                {
                    gotTwo.TrySetResult(true);
                }
            }
        });

        Assert.True(Sandvisor.App.Services.SingleInstanceActivationServer.TryForwardToExistingInstance(testActivationPipe, ["--attach", "a"]));
        Assert.True(Sandvisor.App.Services.SingleInstanceActivationServer.TryForwardToExistingInstance(testActivationPipe, ["--attach", "b"]));
        Assert.True(await gotTwo.Task.WaitAsync(TimeSpan.FromSeconds(5), ct));

        if (!ProcessTokenHelper.IsCurrentProcessElevatedAdmin())
        {
            using var clientPipe = new NamedPipeClientStream(".", testActivationPipe, PipeDirection.InOut, PipeOptions.None, TokenImpersonationLevel.Identification);
            clientPipe.Connect(2000);
            Assert.Throws<UnauthorizedAccessException>(
                () => PipeSecurityHelper.VerifyServerPipeOwnedByCurrentUser(
                    clientPipe,
                    testActivationPipe,
                    expectedUserSid: "S-1-5-21-999999999-888888888-777777777-1001"));
        }
    }

    [Fact]
    public async Task Round3ExecStreamHardeningAndNetworkSourcePinningOnLinkBlockingWorkEndToEnd()
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeoutCts.Token;

        // 1. R3-05b: FilePipeLocalInformation detects killed Named Pipe client EVEN while unread bytes sit in NPFS
        //    AND wakes RelayClientToGuestAsync while blocked on a full stdin channel against a non-reading guest stream.
        string pipeName = $"Sandvisor.R305b.Exec.{Guid.NewGuid():N}";
        var currentSid = new SecurityIdentifier(ProcessTokenHelper.GetCurrentUserSid());
        await using (NamedPipeServerStream serverPipe = PipeSecurityHelper.CreateAuthenticatedServerPipe(
            pipeName,
            allowedUserSid: currentSid,
            maxNumberOfServerInstances: 1,
            firstPipeInstance: true))
        {
            Task acceptTask = serverPipe.WaitForConnectionAsync(ct);
            using var clientPipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await clientPipe.ConnectAsync(5000, ct);
            await acceptTask;

            Assert.True(PipeSecurityHelper.IsNamedPipeServerConnected(serverPipe));

            // Create a synthetic guest stream whose WriteAsync blocks indefinitely (simulating stalled guest agent).
            await using var blockingGuestStream = new BlockingWriteMemoryStream();
            using var guestWriteLock = new SemaphoreSlim(1, 1);
            using var clientDisconnectCts = new CancellationTokenSource();
            using var relayCts = CancellationTokenSource.CreateLinkedTokenSource(ct, clientDisconnectCts.Token);

            Task relayTask = SandboxExecCoordinator.RelayClientToGuestAsync(
                serverPipe,
                blockingGuestStream,
                guestWriteLock,
                clientDisconnectCts,
                relayCts.Token);

            // Saturate the 16-item stdin channel + leave unread bytes buffered in NPFS.
            var stdinFrame = new ExecStreamFrame(ExecStreamFrameTypes.Stdin, DataBase64: Convert.ToBase64String(new byte[512]));
            for (int i = 0; i < 24; i++)
            {
                await IpcFraming.SendAsync(clientPipe, stdinFrame, SandvisorIpcJsonContext.Default.ExecStreamFrame, ct);
            }

            // Wait briefly for writer to block on the stalled guest write and channel to fill, then kill client pipe.
            await Task.Delay(150, ct);
            Assert.False(clientDisconnectCts.IsCancellationRequested);
            clientPipe.Dispose();

            // Server MUST detect pipe disconnect via NtQueryInformationFile(FilePipeLocalInformation) even with unread bytes.
            await relayTask.WaitAsync(TimeSpan.FromSeconds(3), ct);
            Assert.True(clientDisconnectCts.IsCancellationRequested);
            Assert.False(PipeSecurityHelper.IsNamedPipeServerConnected(serverPipe));
        }

        // Calling IsNamedPipeServerConnected on an already-disposed pipe returns false without throwing.
        var disposedPipe = PipeSecurityHelper.CreateAuthenticatedServerPipe(
            $"Sandvisor.R305b.Disposed.{Guid.NewGuid():N}",
            allowedUserSid: currentSid,
            maxNumberOfServerInstances: 1,
            firstPipeInstance: true);
        disposedPipe.Dispose();
        Assert.False(PipeSecurityHelper.IsNamedPipeServerConnected(disposedPipe));

        // 2. R3-05b regression check: graceful Ctrl+C Cancel frame from a live client must NOT trip clientDisconnectCts.
        string cancelPipeName = $"Sandvisor.R305b.Cancel.{Guid.NewGuid():N}";
        await using (NamedPipeServerStream serverPipe = PipeSecurityHelper.CreateAuthenticatedServerPipe(
            cancelPipeName,
            allowedUserSid: currentSid,
            maxNumberOfServerInstances: 1,
            firstPipeInstance: true))
        {
            Task acceptTask = serverPipe.WaitForConnectionAsync(ct);
            await using var clientPipe = new NamedPipeClientStream(".", cancelPipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await clientPipe.ConnectAsync(5000, ct);
            await acceptTask;

            using var guestSink = new MemoryStream();
            using var guestWriteLock = new SemaphoreSlim(1, 1);
            using var clientDisconnectCts = new CancellationTokenSource();

            Task relayTask = SandboxExecCoordinator.RelayClientToGuestAsync(
                serverPipe,
                guestSink,
                guestWriteLock,
                clientDisconnectCts,
                ct);

            await IpcFraming.SendAsync(
                clientPipe,
                new ExecStreamFrame(ExecStreamFrameTypes.Cancel),
                SandvisorIpcJsonContext.Default.ExecStreamFrame,
                ct);

            await relayTask.WaitAsync(TimeSpan.FromSeconds(3), ct);
            Assert.False(clientDisconnectCts.IsCancellationRequested);
        }

        // 3. R3-05c residual: global total array-element budget rejects nested array-of-arrays amplification.
        var nestedArrayJson = new StringBuilder("{\"requestId\":\"r-nest\",\"success\":true,\"items\":[");
        for (int outer = 0; outer < 12; outer++)
        {
            if (outer > 0)
            {
                nestedArrayJson.Append(',');
            }

            nestedArrayJson.Append('[');
            for (int inner = 0; inner < 100; inner++)
            {
                if (inner > 0)
                {
                    nestedArrayJson.Append(',');
                }

                nestedArrayJson.Append('1');
            }

            nestedArrayJson.Append(']');
        }

        nestedArrayJson.Append("]}");
        Assert.Throws<InvalidDataException>(() =>
            GuestControlClient.ValidateGuestControlResponseJson(
                Encoding.UTF8.GetBytes(nestedArrayJson.ToString()),
                GuestControlCommands.Ping));

        // 4. R3-23 & R3-24: HCN ACL source pinning (single-CIDR LocalAddresses including 0.0.0.0/32 broadcast DHCP)
        //    and physical non-RFC1918 on-link IPv4 subnet blocking across both HCN and WFP.
        var natProfile = new NetworkProfileConfig(
            Mode: NetworkIsolationMode.StandardNat,
            WhitelistRules: [new NetworkWhitelistRule("w1", "Corp", "203.0.113.50/32", "TCP", "443")]);
        const string TestSandboxSubnet = "172.29.40.0/24";
        const string TestGateway = "172.29.40.1";
        string[] hostIps = ["198.51.100.10", "10.0.0.5"];
        string[] onLinkSubnets =
        [
            "198.51.100.0/24", // non-RFC1918 physical LAN -> MUST be blocked
            "198.18.0.0/15",   // RFC 2544 Fake-IP -> MUST be ignored
            "10.0.0.0/24",     // already covered by RFC1918 -> deduplicated/skipped
            "172.29.40.0/24",  // overlaps sandbox subnet -> MUST be skipped
        ];

        IReadOnlyList<HcnAclPolicyDocument> acls = HcnNetworkManager.BuildAclPolicies(
            natProfile,
            hostIpv4AddressesOverride: hostIps,
            gatewayAddressOverride: TestGateway,
            hostIpv6AddressesOverride: [],
            subnetPrefixOverride: TestSandboxSubnet,
            hostOnLinkIpv4SubnetsOverride: onLinkSubnets);

        HcnAclPolicyDocument dnsAcl = Assert.Single(acls, a => a.Settings.Id == "sandvisor-allow-gateway-dns");
        Assert.Equal(TestSandboxSubnet, dnsAcl.Settings.LocalAddresses);
        HcnAclPolicyDocument dhcpGwAcl = Assert.Single(acls, a => a.Settings.Id == "sandvisor-allow-gateway-dhcp");
        Assert.Equal(TestSandboxSubnet, dhcpGwAcl.Settings.LocalAddresses);
        HcnAclPolicyDocument dhcpBcastDiscover = Assert.Single(acls, a => a.Settings.Id == "sandvisor-allow-broadcast-dhcp-discover");
        Assert.Equal("0.0.0.0/32", dhcpBcastDiscover.Settings.LocalAddresses);
        Assert.Equal("255.255.255.255/32", dhcpBcastDiscover.Settings.RemoteAddresses);
        HcnAclPolicyDocument dhcpBcastSubnet = Assert.Single(acls, a => a.Settings.Id == "sandvisor-allow-broadcast-dhcp-rebind");
        Assert.Equal(TestSandboxSubnet, dhcpBcastSubnet.Settings.LocalAddresses);
        HcnAclPolicyDocument internetOut = Assert.Single(acls, a => a.Settings.Id == "sandvisor-allow-internet-out");
        Assert.Equal(TestSandboxSubnet, internetOut.Settings.LocalAddresses);
        HcnAclPolicyDocument whitelistAcl = Assert.Single(acls, a => a.Settings.Id.StartsWith("sandvisor-whitelist-", StringComparison.Ordinal));
        Assert.Equal(TestSandboxSubnet, whitelistAcl.Settings.LocalAddresses);

        HcnAclPolicyDocument blockPrivateAcl = Assert.Single(acls, a => a.Settings.Id == "sandvisor-block-private-and-host");
        Assert.Contains("198.51.100.0/24", blockPrivateAcl.Settings.RemoteAddresses!, StringComparison.Ordinal);
        Assert.DoesNotContain("198.18.0.0/15", blockPrivateAcl.Settings.RemoteAddresses!, StringComparison.Ordinal);
        Assert.DoesNotContain(TestSandboxSubnet, blockPrivateAcl.Settings.RemoteAddresses!, StringComparison.Ordinal);

        // Deterministic hostIpv4AddressesOverride without hostOnLinkIpv4SubnetsOverride must NOT leak live host NICs.
        IReadOnlyList<HcnAclPolicyDocument> emptyBaselineAcls = HcnNetworkManager.BuildAclPolicies(
            new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            hostIpv4AddressesOverride: [],
            hostOnLinkIpv4SubnetsOverride: [],
            gatewayAddressOverride: TestGateway,
            hostIpv6AddressesOverride: [],
            subnetPrefixOverride: TestSandboxSubnet);
        HcnAclPolicyDocument emptyBaselineBlock = Assert.Single(
            emptyBaselineAcls,
            a => a.Settings.Id == "sandvisor-block-private-and-host");

        IReadOnlyList<HcnAclPolicyDocument> deterministicAcls = HcnNetworkManager.BuildAclPolicies(
            new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            hostIpv4AddressesOverride: ["203.0.113.77"],
            gatewayAddressOverride: TestGateway,
            hostIpv6AddressesOverride: [],
            subnetPrefixOverride: TestSandboxSubnet);
        HcnAclPolicyDocument detBlock = Assert.Single(deterministicAcls, a => a.Settings.Id == "sandvisor-block-private-and-host");
        string[] baselineCidrs = emptyBaselineBlock.Settings.RemoteAddresses!.Split(',', StringSplitOptions.RemoveEmptyEntries);
        string[] deterministicCidrs = detBlock.Settings.RemoteAddresses!.Split(',', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(baselineCidrs.Length + 1, deterministicCidrs.Length);
        Assert.Contains("203.0.113.77/32", deterministicCidrs, StringComparer.Ordinal);

        // R3-08 residual: NetworkProfileConfig adapter strings and NetworkWhitelistRule metadata enforce length bounds.
        string oversized257 = new('a', NetworkProfilePolicyValidator.MaxNetworkAdapterNameChars + 1);
        string oversizedId = new('i', NetworkProfilePolicyValidator.MaxWhitelistRuleIdChars + 1);
        string oversizedDesc = new('d', NetworkProfilePolicyValidator.MaxWhitelistRuleDescriptionChars + 1);

        Assert.False(NetworkProfilePolicyValidator.TryValidateNetworkProfile(
            new NetworkProfileConfig(NetworkIsolationMode.InternetOnly, ExternalAdapterName: oversized257),
            out _));
        Assert.False(NetworkProfilePolicyValidator.TryValidateNetworkProfile(
            new NetworkProfileConfig(NetworkIsolationMode.VpnTunnel, VpnAdapterId: oversized257),
            out _));
        Assert.False(NetworkProfilePolicyValidator.TryValidateNetworkProfile(
            new NetworkProfileConfig(NetworkIsolationMode.VpnTunnel, VpnAdapterName: oversized257),
            out _));
        Assert.False(NetworkProfilePolicyValidator.TryValidateNetworkProfile(
            new NetworkProfileConfig(
                NetworkIsolationMode.InternetOnly,
                WhitelistRules: [new NetworkWhitelistRule(oversizedId, "ok", "203.0.113.10/32", "TCP", "443")]),
            out _));
        Assert.False(NetworkProfilePolicyValidator.TryValidateNetworkProfile(
            new NetworkProfileConfig(
                NetworkIsolationMode.InternetOnly,
                WhitelistRules: [new NetworkWhitelistRule("r1", oversizedDesc, "203.0.113.10/32", "TCP", "443")]),
            out _));

        NetworkProfileConfig sanitizedNetwork = NetworkProfilePolicyValidator.SanitizeNetworkProfileForLoad(
            new NetworkProfileConfig(
                NetworkIsolationMode.VpnTunnel,
                ExternalAdapterName: oversized257,
                WhitelistRules: [new NetworkWhitelistRule(oversizedId, oversizedDesc, "203.0.113.10/32", "TCP", "443")],
                VpnAdapterId: oversized257,
                VpnAdapterName: oversized257));
        Assert.Equal(NetworkProfilePolicyValidator.MaxNetworkAdapterNameChars, sanitizedNetwork.ExternalAdapterName?.Length);
        Assert.Equal(NetworkProfilePolicyValidator.MaxNetworkAdapterNameChars, sanitizedNetwork.VpnAdapterId?.Length);
        Assert.Equal(NetworkProfilePolicyValidator.MaxNetworkAdapterNameChars, sanitizedNetwork.VpnAdapterName?.Length);
        NetworkWhitelistRule sanitizedRule = Assert.Single(sanitizedNetwork.WhitelistRules!);
        Assert.Equal(NetworkProfilePolicyValidator.MaxWhitelistRuleIdChars, sanitizedRule.Id.Length);
        Assert.Equal(NetworkProfilePolicyValidator.MaxWhitelistRuleDescriptionChars, sanitizedRule.Description.Length);
        Assert.True(NetworkProfilePolicyValidator.TryValidateNetworkProfile(sanitizedNetwork, out _));

        // WFP BuildBlockedForwardCidrs applies identical on-link filtering & overlap protection.
        Assert.True(NetworkProfilePolicyValidator.TryParseIpv4Cidr(TestSandboxSubnet, out Ipv4Cidr sandboxCidr));
        Assert.True(NetworkProfilePolicyValidator.TryParseIpv4Cidr($"{TestGateway}/32", out Ipv4Cidr gatewayCidr));
        Assert.True(NetworkProfilePolicyValidator.TryParseIpv4Cidr("198.51.100.0/24", out Ipv4Cidr expectedOnLinkCidr));
        Assert.True(NetworkProfilePolicyValidator.TryParseIpv4Cidr("198.18.0.0/15", out Ipv4Cidr fakeIpCidr));

        List<Ipv4Cidr> wfpBlocked = WfpIsolationManager.BuildBlockedForwardCidrs(
            hostIpv4Override: hostIps,
            hostOnLinkIpv4SubnetsOverride: onLinkSubnets,
            sandboxSubnet: sandboxCidr,
            gatewayHost: gatewayCidr);
        Assert.Contains(expectedOnLinkCidr, wfpBlocked);
        Assert.DoesNotContain(fakeIpCidr, wfpBlocked);
        Assert.DoesNotContain(sandboxCidr, wfpBlocked);

        // Host IP fingerprint includes on-link subnets so NIC route/mask changes trigger ACL refresh.
        string fp1 = HcnNetworkManager.FormatHostIpFingerprint(hostIps, [], ["198.51.100.0/24"]);
        string fp2 = HcnNetworkManager.FormatHostIpFingerprint(hostIps, [], ["198.51.101.0/24"]);
        Assert.NotEqual(fp1, fp2);
    }

    private sealed class BlockingWriteMemoryStream : Stream
    {
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => 0;
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
    }

    [Fact]
    public async Task AuthenticodeVerifierAndPeStripperVerifyNativeHashStripRealWindowsSignedPeAndHandleVpnSignedAndUnsignedPaths()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string realSignedPePath = PeTestHelper.ResolveEmbeddedSignedWindowsPePath();

        string workDir = Path.Combine(_tempRoot, "pe-strip-verify");
        Directory.CreateDirectory(workDir);
        string signedCopyPath = Path.Combine(workDir, "signed-sample.exe");
        File.Copy(realSignedPePath, signedCopyPath, overwrite: true);

        // 1. Real Windows signed PE verifies as signed and yields a 64-char lowercase Authenticode SHA-256 hash.
        string? originalSignerThumbprint = AuthenticodeVerifier.TryGetSignerThumbprint(signedCopyPath);
        Assert.False(string.IsNullOrWhiteSpace(originalSignerThumbprint));

        string? signedAuthenticodeSha = AuthenticodeVerifier.TryComputeAuthenticodeSha256Hex(signedCopyPath);
        Assert.NotNull(signedAuthenticodeSha);
        Assert.Equal(64, signedAuthenticodeSha.Length);
        Assert.All(signedAuthenticodeSha, ch => Assert.True(char.IsAsciiHexDigitLower(ch)));

        byte[] signedBytes = await File.ReadAllBytesAsync(signedCopyPath, ct);
        (uint origCertOffset, uint origCertSize) = PeTestHelper.ReadSecurityDirectory(signedBytes);
        Assert.True(origCertOffset > 0 && origCertSize > 0);
        Assert.Equal((long)signedBytes.Length, (long)origCertOffset + origCertSize);

        // 2. PeAuthenticodeStripper strips WIN_CERTIFICATE in memory, zeroes DataDirectory[4],
        //    recomputes the exact Windows CheckSumMappedFile checksum, and leaves the PE strictly NotSigned.
        byte[] strippedBytes = PeAuthenticodeStripper.StripToBytes(signedBytes);
        Assert.Equal((int)origCertOffset, strippedBytes.Length);
        (uint strippedCertOffset, uint strippedCertSize) = PeTestHelper.ReadSecurityDirectory(strippedBytes);
        Assert.Equal(0u, strippedCertOffset);
        Assert.Equal(0u, strippedCertSize);

        uint headerCheckSum = PeTestHelper.ReadOptionalHeaderCheckSum(strippedBytes);
        uint expectedWinCheckSum = PeTestHelper.ComputeWindowsImageHlpCheckSum(strippedBytes);
        Assert.Equal(expectedWinCheckSum, headerCheckSum);

        string strippedCopyPath = Path.Combine(workDir, "stripped-sample.exe");
        await PeAuthenticodeStripper.CopyStrippedToFileAsync(signedCopyPath, strippedCopyPath, ct);
        Assert.Equal(strippedBytes, await File.ReadAllBytesAsync(strippedCopyPath, ct));
        Assert.Null(AuthenticodeVerifier.TryGetSignerThumbprint(strippedCopyPath));
        Assert.Null(AuthenticodeVerifier.TryGetVerifiedSignerIdentity(strippedCopyPath));

        // Native Windows Authenticode SHA-256 matches identically between the signed and stripped PE.
        string? strippedAuthenticodeSha = AuthenticodeVerifier.TryComputeAuthenticodeSha256Hex(strippedCopyPath);
        Assert.Equal(signedAuthenticodeSha, strippedAuthenticodeSha, StringComparer.OrdinalIgnoreCase);

        // 3. Flipping a single code/body byte changes the Authenticode SHA-256 immediately.
        byte[] tamperedBytes = (byte[])strippedBytes.Clone();
        tamperedBytes[^1] ^= 0xFF;
        string tamperedPath = Path.Combine(workDir, "tampered-sample.exe");
        await File.WriteAllBytesAsync(tamperedPath, tamperedBytes, ct);
        string? tamperedAuthenticodeSha = AuthenticodeVerifier.TryComputeAuthenticodeSha256Hex(tamperedPath);
        Assert.NotNull(tamperedAuthenticodeSha);
        Assert.NotEqual(signedAuthenticodeSha, tamperedAuthenticodeSha, StringComparer.OrdinalIgnoreCase);

        // 4. Unsigned PE input passes through unchanged; invalid/non-PE input throws InvalidDataException.
        Assert.Equal(strippedBytes, PeAuthenticodeStripper.StripToBytes(strippedBytes));
        using (MemoryStream strippedStream = PeAuthenticodeStripper.StripToStream(signedBytes))
        {
            Assert.Equal(strippedBytes, strippedStream.ToArray());
        }

        Assert.Throws<InvalidDataException>(() => PeAuthenticodeStripper.StripToBytes("not-a-pe-file"u8));

        // 5. GuestControlClient VPN runtime verification:
        //    - IsSandvisorServiceBinary guard keeps ServiceSignerThumbprint null under dotnet test.
        var defaultClient = new GuestControlClient(NullLogger.Instance);
        Assert.Null(defaultClient.ServiceSignerThumbprint);

        Assert.Equal(64, SandvisorConstants.HevSocks5TunnelExpectedPeAuthenticodeSha256.Length);
        Assert.All(SandvisorConstants.HevSocks5TunnelExpectedPeAuthenticodeSha256, ch => Assert.True(char.IsAsciiHexDigitLower(ch)));

        string signedVpnDir = Path.Combine(workDir, "vpn-host");
        Directory.CreateDirectory(signedVpnDir);
        string hevPath = Path.Combine(signedVpnDir, SandvisorConstants.HevSocks5TunnelFileName);
        File.Copy(signedCopyPath, hevPath, overwrite: true);

        const string PublisherThumbprint = "1111111111111111111111111111111111111111111111111111111111111111";
        var signedVpnClient = new GuestControlClient(
            logger: NullLogger.Instance,
            hostBinaryDirectory: signedVpnDir,
            serviceImagePath: @"C:\Program Files\Sandvisor\Sandvisor.Service.exe",
            serviceSignerThumbprint: PublisherThumbprint,
            useExplicitSignerThumbprint: true,
            signerThumbprintResolver: _ => PublisherThumbprint,
            authenticodeSha256Resolver: _ => SandvisorConstants.HevSocks5TunnelExpectedPeAuthenticodeSha256);

        (byte[] deployedHevBytes, string deployedHevSha) = await signedVpnClient.PrepareVerifiedVpnTunnelPayloadAsync(ct);
        Assert.Equal(strippedBytes, deployedHevBytes);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(strippedBytes)), deployedHevSha, StringComparer.OrdinalIgnoreCase);

        // Wrong publisher thumbprint or wrong Authenticode SHA-256 must fail closed.
        var badPublisherVpnClient = new GuestControlClient(
            logger: NullLogger.Instance,
            hostBinaryDirectory: signedVpnDir,
            serviceImagePath: @"C:\Program Files\Sandvisor\Sandvisor.Service.exe",
            serviceSignerThumbprint: PublisherThumbprint,
            useExplicitSignerThumbprint: true,
            signerThumbprintResolver: _ => "2222222222222222222222222222222222222222222222222222222222222222",
            authenticodeSha256Resolver: _ => SandvisorConstants.HevSocks5TunnelExpectedPeAuthenticodeSha256);
        await Assert.ThrowsAsync<InvalidDataException>(() => badPublisherVpnClient.PrepareVerifiedVpnTunnelPayloadAsync(ct));

        var badHashVpnClient = new GuestControlClient(
            logger: NullLogger.Instance,
            hostBinaryDirectory: signedVpnDir,
            serviceImagePath: @"C:\Program Files\Sandvisor\Sandvisor.Service.exe",
            serviceSignerThumbprint: PublisherThumbprint,
            useExplicitSignerThumbprint: true,
            signerThumbprintResolver: _ => PublisherThumbprint,
            authenticodeSha256Resolver: _ => new string('0', 64));
        await Assert.ThrowsAsync<InvalidDataException>(() => badHashVpnClient.PrepareVerifiedVpnTunnelPayloadAsync(ct));

        // Unsigned service path rejects a mismatched raw SHA-256 hev-socks5-tunnel.exe.
        var unsignedVpnClient = new GuestControlClient(
            logger: NullLogger.Instance,
            hostBinaryDirectory: signedVpnDir,
            serviceImagePath: @"C:\Dev\Sandvisor.Service.exe",
            serviceSignerThumbprint: null,
            useExplicitSignerThumbprint: true);
        await Assert.ThrowsAsync<InvalidDataException>(() => unsignedVpnClient.PrepareVerifiedVpnTunnelPayloadAsync(ct));
    }

    [Fact]
    public async Task NamedPipeBackendClientRejectsSaveAndDeleteSandboxWhenServiceIsOffline()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);

        using var client = new NamedPipeBackendClient(
            pipeName: $"SandvisorNonExistentPipe_{Guid.NewGuid():N}");

        DateTimeOffset now = DateTimeOffset.UtcNow;
        var profile = new SandboxProfile(
            Id: "sbx-offline-test",
            Name: "Offline Test",
            TemplateId: string.Empty,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: string.Empty,
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: false,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);

        IpcResponse statusResp = await client.SendAsync(
            new IpcRequest("req-status", IpcCommands.GetStatus),
            ct);
        Assert.False(statusResp.Success);
        Assert.False(client.IsServiceConnected);
        Assert.Equal(Loc.Instance.ServiceOfflineOperationBlocked, statusResp.ErrorMessage);

        IpcResponse settingsResp = await client.SendAsync(
            new IpcRequest("req-settings", IpcCommands.UpdateSettings, Settings: new SandvisorGlobalSettings(SandvisorConstants.DefaultDataRoot)),
            ct);
        Assert.False(settingsResp.Success);
        Assert.Equal(Loc.Instance.ServiceOfflineOperationBlocked, settingsResp.ErrorMessage);

        IpcResponse saveResp = await client.SendAsync(
            new IpcRequest("req-save", IpcCommands.SaveSandbox, Profile: profile),
            ct);
        Assert.False(saveResp.Success);
        Assert.Equal(Loc.Instance.ServiceOfflineOperationBlocked, saveResp.ErrorMessage);

        IpcResponse deleteResp = await client.SendAsync(
            new IpcRequest("req-del", IpcCommands.DeleteSandbox, SandboxId: profile.Id),
            ct);
        Assert.False(deleteResp.Success);
        Assert.Equal(Loc.Instance.ServiceOfflineOperationBlocked, deleteResp.ErrorMessage);
    }
}
