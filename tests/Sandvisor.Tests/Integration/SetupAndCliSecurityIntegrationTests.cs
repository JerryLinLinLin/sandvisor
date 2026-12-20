using System.Diagnostics;
using System.IO.Compression;
using System.IO.Pipes;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;
using Sandvisor.Tests.Helpers;
using Xunit;
using CliProgram = Sandvisor.Cli.Program;

namespace Sandvisor.Tests.Integration;

public sealed partial class SetupAndCliSecurityIntegrationTests : IDisposable
{
    private static readonly Lazy<Assembly> s_setupAssembly = new(LoadUpToDateSetupAssembly);

    internal static Assembly LoadSetupAssembly() => s_setupAssembly.Value;

    private readonly string _tempRoot;
    private readonly List<string> _junctionPaths = [];
    private readonly List<string> _hardenedDirectories = [];

    public SetupAndCliSecurityIntegrationTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorSecurityTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    [Fact]
    public void RuntimeBootstrapSha256HelperAcceptsValidBytesAndRejectsTamperedFile()
    {
        Assembly setupAssembly = s_setupAssembly.Value;
        Type runtimeBootstrapType = setupAssembly.GetType("Sandvisor.Setup.Engine.RuntimeBootstrap", throwOnError: true)!;
        MethodInfo extractMethod = runtimeBootstrapType.GetMethod(
            "ExtractStreamWithSha256",
            BindingFlags.Public | BindingFlags.Static)!;
        MethodInfo verifyMethod = runtimeBootstrapType.GetMethod(
            "VerifyFileSha256",
            BindingFlags.Public | BindingFlags.Static)!;

        Assert.NotNull(extractMethod);
        Assert.NotNull(verifyMethod);

        byte[] payloadBytes = new byte[128 * 1024];
        for (int i = 0; i < payloadBytes.Length; i++)
        {
            payloadBytes[i] = (byte)((i * 31 + 17) & 0xFF);
        }

        string extractedPath = Path.Combine(_tempRoot, "libSkiaSharp.test.dll");
        byte[] expectedSha256;
        using (var sourceStream = new MemoryStream(payloadBytes, writable: false))
        {
            expectedSha256 = (byte[])InvokeUnwrapping(extractMethod, [sourceStream, extractedPath])!;
        }

        Assert.Equal(32, expectedSha256.Length);
        Assert.True(File.Exists(extractedPath));
        Assert.Equal(payloadBytes, File.ReadAllBytes(extractedPath));

        // Valid untouched extracted bytes must pass SHA-256 verification cleanly.
        _ = InvokeUnwrapping(verifyMethod, [extractedPath, expectedSha256]);

        // Flip a single byte on disk to simulate post-extraction tampering.
        using (var tamperStream = new FileStream(extractedPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            tamperStream.Seek(4096, SeekOrigin.Begin);
            int originalByte = tamperStream.ReadByte();
            tamperStream.Seek(4096, SeekOrigin.Begin);
            tamperStream.WriteByte((byte)(originalByte ^ 0xFF));
        }

        Assert.Throws<InvalidDataException>(() => InvokeUnwrapping(verifyMethod, [extractedPath, expectedSha256]));
    }

    [Fact]
    public void RuntimeBootstrapPrefersEmbeddedPayloadOverAdjacentDecoyDlls()
    {
        Assembly setupAssembly = s_setupAssembly.Value;
        Type runtimeBootstrapType = setupAssembly.GetType("Sandvisor.Setup.Engine.RuntimeBootstrap", throwOnError: true)!;
        PropertyInfo libraryNamesProperty = runtimeBootstrapType.GetProperty(
            "AvaloniaNativeLibraryNames",
            BindingFlags.Public | BindingFlags.Static)!;
        MethodInfo shouldUseAdjacentMethod = runtimeBootstrapType.GetMethod(
            "ShouldUseAdjacentLibraries",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        MethodInfo bootstrapMethod = runtimeBootstrapType.GetMethod(
            "BootstrapAvaloniaNativeLibraries",
            BindingFlags.NonPublic | BindingFlags.Static)!;

        Assert.NotNull(libraryNamesProperty);
        Assert.NotNull(shouldUseAdjacentMethod);
        Assert.NotNull(bootstrapMethod);

        // Policy matrix: embedded payload ALWAYS wins over adjacent DLLs (e.g. Downloads\ decoy files).
        Assert.False((bool)InvokeUnwrapping(shouldUseAdjacentMethod, [true, true])!);
        Assert.False((bool)InvokeUnwrapping(shouldUseAdjacentMethod, [true, false])!);
        Assert.True((bool)InvokeUnwrapping(shouldUseAdjacentMethod, [false, true])!);
        Assert.False((bool)InvokeUnwrapping(shouldUseAdjacentMethod, [false, false])!);

        IReadOnlyList<string> nativeDllNames = (IReadOnlyList<string>)libraryNamesProperty.GetValue(null)!;
        Assert.NotEmpty(nativeDllNames);

        // Populate an adjacent directory (simulating Downloads\) with attacker-planted decoy DLLs.
        string decoyAdjacentDir = Path.Combine(_tempRoot, "adjacent-downloads-decoys");
        string tempExtractBaseDir = Path.Combine(_tempRoot, "isolated-runtime-base");
        Directory.CreateDirectory(decoyAdjacentDir);
        Directory.CreateDirectory(tempExtractBaseDir);

        var expectedPayloadByDll = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
        using var payloadZipStream = new MemoryStream();
        using (var archive = new ZipArchive(payloadZipStream, ZipArchiveMode.Create, leaveOpen: true))
        {
            for (int i = 0; i < nativeDllNames.Count; i++)
            {
                string dllName = nativeDllNames[i];
                byte[] decoyBytes = Encoding.UTF8.GetBytes($"DECOY-ADJACENT-{dllName}");
                File.WriteAllBytes(Path.Combine(decoyAdjacentDir, dllName), decoyBytes);

                byte[] trustedPayloadBytes = Encoding.UTF8.GetBytes($"TRUSTED-EMBEDDED-PAYLOAD-{dllName}-{Guid.NewGuid():N}");
                expectedPayloadByDll[dllName] = trustedPayloadBytes;

                ZipArchiveEntry entry = archive.CreateEntry(dllName);
                using Stream entryStream = entry.Open();
                entryStream.Write(trustedPayloadBytes, 0, trustedPayloadBytes.Length);
            }
        }

        payloadZipStream.Position = 0;

        string? extractedRuntimeDir = (string?)InvokeUnwrapping(
            bootstrapMethod,
            [payloadZipStream, decoyAdjacentDir, tempExtractBaseDir, false]);

        Assert.False(string.IsNullOrWhiteSpace(extractedRuntimeDir));
        _hardenedDirectories.Add(extractedRuntimeDir);

        string normalizedTempBase = Path.GetFullPath(tempExtractBaseDir) + Path.DirectorySeparatorChar;
        string normalizedExtracted = Path.GetFullPath(extractedRuntimeDir);
        Assert.StartsWith(normalizedTempBase, normalizedExtracted, StringComparison.OrdinalIgnoreCase);
        Assert.NotEqual(Path.GetFullPath(decoyAdjacentDir), normalizedExtracted, StringComparer.OrdinalIgnoreCase);

        foreach (KeyValuePair<string, byte[]> pair in expectedPayloadByDll)
        {
            string extractedDllPath = Path.Combine(extractedRuntimeDir, pair.Key);
            Assert.True(File.Exists(extractedDllPath), $"Expected embedded DLL '{pair.Key}' to be extracted.");
            Assert.Equal(pair.Value, File.ReadAllBytes(extractedDllPath));
        }

        // Unbundled dev build (no embedded payload): adjacent libraries are permitted and no temp dir is created.
        string? devBuildRuntimeDir = (string?)InvokeUnwrapping(
            bootstrapMethod,
            [null, decoyAdjacentDir, tempExtractBaseDir, false]);
        Assert.Null(devBuildRuntimeDir);
    }

    [Fact]
    public async Task InstallerEngineResolvesCustomDataRootsFromStateFileAndServiceArgsIgnoringReparsePoints()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        Assembly setupAssembly = s_setupAssembly.Value;
        Type installerEngineType = setupAssembly.GetType("Sandvisor.Setup.Engine.InstallerEngine", throwOnError: true)!;
        MethodInfo resolveRootsMethod = installerEngineType.GetMethod(
            "ResolveEffectiveDataRoots",
            BindingFlags.NonPublic | BindingFlags.Static,
            [typeof(string), typeof(string)])!;

        Assert.NotNull(resolveRootsMethod);

        string defaultRoot = Path.Combine(_tempRoot, "default-data-root");
        string stateCustomRoot = Path.Combine(_tempRoot, "custom state root");
        string serviceCustomRoot = Path.Combine(_tempRoot, "custom service root");
        Directory.CreateDirectory(defaultRoot);
        Directory.CreateDirectory(stateCustomRoot);
        Directory.CreateDirectory(serviceCustomRoot);

        string stateJson = JsonSerializer.Serialize(new
        {
            schemaVersion = 3,
            settings = new { dataRootPath = stateCustomRoot + "\\" },
        });
        File.WriteAllText(Path.Combine(defaultRoot, "state.json"), stateJson);

        // 1. Discovers both SCM --data-root (quoted path with spaces) and state.json DataRootPath.
        string serviceBinPath = $"\"C:\\Program Files\\Sandvisor\\Sandvisor.Service.exe\" --data-root \"{serviceCustomRoot}\"";
        var resolved = (IReadOnlyList<string>)InvokeUnwrapping(resolveRootsMethod, [defaultRoot, serviceBinPath])!;

        Assert.Equal(3, resolved.Count);
        Assert.Contains(defaultRoot, resolved, StringComparer.OrdinalIgnoreCase);
        Assert.Contains(serviceCustomRoot, resolved, StringComparer.OrdinalIgnoreCase);
        Assert.Contains(stateCustomRoot, resolved, StringComparer.OrdinalIgnoreCase);

        // 2. Deduplicates --data-root= when it matches state.json DataRootPath.
        string equalsBinPath = $"\"C:\\Program Files\\Sandvisor\\Sandvisor.Service.exe\" --data-root=\"{stateCustomRoot}\"";
        var deduplicated = (IReadOnlyList<string>)InvokeUnwrapping(resolveRootsMethod, [defaultRoot, equalsBinPath])!;
        Assert.Equal(2, deduplicated.Count);

        // 3. Rejects protected OS directories and drive roots from state.json or service args.
        string unsafeStateRoot = Path.Combine(_tempRoot, "unsafe-state-root");
        Directory.CreateDirectory(unsafeStateRoot);
        File.WriteAllText(
            Path.Combine(unsafeStateRoot, "state.json"),
            JsonSerializer.Serialize(new { settings = new { dataRootPath = Environment.GetFolderPath(Environment.SpecialFolder.Windows) } }));
        string unsafeServiceArgs = "\"C:\\Program Files\\Sandvisor\\Sandvisor.Service.exe\" --data-root C:\\";
        var filtered = (IReadOnlyList<string>)InvokeUnwrapping(resolveRootsMethod, [unsafeStateRoot, unsafeServiceArgs])!;
        Assert.Single(filtered);
        Assert.Equal(unsafeStateRoot, filtered[0], StringComparer.OrdinalIgnoreCase);

        // 4. Refuses to follow a reparse-point directory when reading state.json.
        string junctionRoot = Path.Combine(_tempRoot, "junction-data-root");
        CreateNtfsJunction(junctionRoot, defaultRoot);
        _junctionPaths.Add(junctionRoot);

        var fromJunction = (IReadOnlyList<string>)InvokeUnwrapping(resolveRootsMethod, [junctionRoot, null])!;
        Assert.Single(fromJunction);
        Assert.Equal(junctionRoot, fromJunction[0], StringComparer.OrdinalIgnoreCase);

        // 5. Exercise Session 0 WTS fallback and TokenUser SID extraction P/Invokes cleanly at runtime.
        MethodInfo wtsFallbackMethod = installerEngineType.GetMethod(
            "TryGetActiveConsoleSessionUserSid",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        MethodInfo extractSidMethod = installerEngineType.GetMethod(
            "TryExtractUserSidFromToken",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        Assert.NotNull(wtsFallbackMethod);
        Assert.NotNull(extractSidMethod);

        string? wtsSid = (string?)InvokeUnwrapping(wtsFallbackMethod, []);
        if (wtsSid is not null)
        {
            _ = new SecurityIdentifier(wtsSid);
        }

        using WindowsIdentity currentIdentity = WindowsIdentity.GetCurrent();
        using var borrowedTokenHandle = new SafeKernelHandle(
            currentIdentity.AccessToken.DangerousGetHandle(),
            ownsHandle: false);
        string? extractedCurrentSid = (string?)InvokeUnwrapping(extractSidMethod, [borrowedTokenHandle]);
        Assert.Equal(PipeSecurityHelper.GetCurrentUserSid(), extractedCurrentSid, StringComparer.OrdinalIgnoreCase);

        // 6. Setup context-menu opt-out persists ModernContextMenuInstalled = false for both fresh and existing installs
        //    without creating spurious state.json files in secondary VHDX storage roots.
        MethodInfo persistOptOutMethod = installerEngineType.GetMethod(
            "PersistContextMenuOptOutToDataRootsAsync",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        Assert.NotNull(persistOptOutMethod);

        string freshOptOutRoot = Path.Combine(_tempRoot, "setup-optout-fresh");
        Directory.CreateDirectory(freshOptOutRoot);
        await (Task)InvokeUnwrapping(persistOptOutMethod, [new[] { freshOptOutRoot }, ct])!;
        using (var freshStore = new SandvisorConfigStore(freshOptOutRoot))
        {
            Assert.True(File.Exists(freshStore.StateFilePath));
            SandvisorGlobalSettings freshSettings = await freshStore.GetSettingsAsync(ct);
            Assert.False(freshSettings.ModernContextMenuInstalled);
        }

        string upgradeConfigRoot = Path.Combine(_tempRoot, "setup-optout-upgrade-config");
        string upgradeVhdxRoot = Path.Combine(_tempRoot, "setup-optout-upgrade-vhdx");
        Directory.CreateDirectory(upgradeConfigRoot);
        Directory.CreateDirectory(upgradeVhdxRoot);
        using (var seedStore = new SandvisorConfigStore(upgradeConfigRoot))
        {
            await seedStore.SaveStateAsync(
                new SandvisorStateDocument(
                    SandvisorConfigStore.CurrentSchemaVersion,
                    new SandvisorGlobalSettings(upgradeVhdxRoot, ModernContextMenuInstalled: true),
                    [],
                    [],
                    []),
                ct);
        }

        await (Task)InvokeUnwrapping(
            persistOptOutMethod,
            [new[] { upgradeConfigRoot, upgradeVhdxRoot }, ct])!;

        using (var upgradedStore = new SandvisorConfigStore(upgradeConfigRoot))
        {
            SandvisorGlobalSettings upgradedSettings = await upgradedStore.GetSettingsAsync(ct);
            Assert.False(upgradedSettings.ModernContextMenuInstalled);
            Assert.Equal(upgradeVhdxRoot, upgradedSettings.DataRootPath, StringComparer.OrdinalIgnoreCase);
        }

        Assert.False(File.Exists(Path.Combine(upgradeVhdxRoot, SandvisorConfigStore.StateFileName)));
    }

    [Fact]
    public void DirectoryAclHelperQuarantinesPreExistingNtfsJunctionAndFileAtomically()
    {
        // 1. Pre-existing NTFS junction pointing to an attacker-controlled target directory.
        string junctionTarget = Path.Combine(_tempRoot, "junction-target");
        Directory.CreateDirectory(junctionTarget);
        string sentinelFile = Path.Combine(junctionTarget, "sentinel.txt");
        File.WriteAllText(sentinelFile, "do-not-follow");

        string plantedJunctionPath = Path.Combine(_tempRoot, "data-root-junction");
        CreateNtfsJunction(plantedJunctionPath, junctionTarget);
        _junctionPaths.Add(plantedJunctionPath);

        Assert.True(DirectoryAclHelper.IsDirectoryReparsePoint(plantedJunctionPath));

        string? quarantinedJunction = DirectoryAclHelper.EnsureAdminOnlyDirectoryAtomically(
            plantedJunctionPath,
            quarantineUntrustedExisting: true,
            enforceWhenNonElevated: true);
        _hardenedDirectories.Add(plantedJunctionPath);

        Assert.False(string.IsNullOrWhiteSpace(quarantinedJunction));
        _junctionPaths.Add(quarantinedJunction);

        Assert.True(Directory.Exists(quarantinedJunction));
        Assert.True(DirectoryAclHelper.IsDirectoryReparsePoint(quarantinedJunction));
        Assert.True(Directory.Exists(plantedJunctionPath));
        Assert.False(DirectoryAclHelper.IsDirectoryReparsePoint(plantedJunctionPath));
        Assert.True(File.Exists(sentinelFile));
        Assert.False(File.Exists(Path.Combine(plantedJunctionPath, "sentinel.txt")));

        // 2. When quarantine is disabled, an untrusted pre-existing junction must throw UnauthorizedAccessException.
        string strictJunctionPath = Path.Combine(_tempRoot, "strict-data-root-junction");
        CreateNtfsJunction(strictJunctionPath, junctionTarget);
        _junctionPaths.Add(strictJunctionPath);

        Assert.Throws<UnauthorizedAccessException>(() =>
            DirectoryAclHelper.EnsureAdminOnlyDirectoryAtomically(
                strictJunctionPath,
                quarantineUntrustedExisting: false,
                enforceWhenNonElevated: true));

        // 3. Pre-existing regular file planted at the data root path must be quarantined and replaced by a real directory.
        string plantedFilePath = Path.Combine(_tempRoot, "data-root-file");
        File.WriteAllText(plantedFilePath, "planted-file-content");

        string? quarantinedFile = DirectoryAclHelper.EnsureAdminOnlyDirectoryAtomically(
            plantedFilePath,
            quarantineUntrustedExisting: true,
            enforceWhenNonElevated: true);
        _hardenedDirectories.Add(plantedFilePath);

        Assert.False(string.IsNullOrWhiteSpace(quarantinedFile));
        Assert.True(File.Exists(quarantinedFile));
        Assert.Equal("planted-file-content", File.ReadAllText(quarantinedFile));
        Assert.True(Directory.Exists(plantedFilePath));
        Assert.False(DirectoryAclHelper.IsDirectoryReparsePoint(plantedFilePath));
    }

    [Fact]
    public void DirectoryAclHelperRejectsAndQuarantinesParentContainingChildNtfsJunctionAndBuildsValidEmptyInheritableAcl()
    {
        // 1. Verify the empty inheritable RawAcl binary form is non-null, valid, and has 0 explicit ACEs (never a NULL DACL).
        byte[] emptyAclBytes = DirectoryAclHelper.CreateEmptyInheritableAclBinaryForm();
        Assert.NotNull(emptyAclBytes);
        Assert.True(emptyAclBytes.Length >= 8, "Empty Win32 ACL header must be at least 8 bytes.");

        var parsedEmptyAcl = new RawAcl(emptyAclBytes, 0);
        Assert.Equal(GenericAcl.AclRevision, parsedEmptyAcl.Revision);
        Assert.Equal(0, parsedEmptyAcl.Count);
        Assert.Equal(emptyAclBytes.Length, parsedEmptyAcl.BinaryLength);

        // 2. Real parent directory containing a planted child NTFS junction (<dir>\logs -> <target>) must be quarantined
        //    even when takeOwnershipIfExistingRealDirectory: true (upgrade/repair adoption path).
        string junctionTarget = Path.Combine(_tempRoot, "child-junction-target");
        Directory.CreateDirectory(junctionTarget);
        string targetSentinel = Path.Combine(junctionTarget, "sentinel.txt");
        File.WriteAllText(targetSentinel, "do-not-follow-child-junction");

        string parentWithChildJunction = Path.Combine(_tempRoot, "parent-with-child-junction");
        Directory.CreateDirectory(parentWithChildJunction);
        File.WriteAllText(Path.Combine(parentWithChildJunction, "state.json"), "{\"poisoned\":true}");
        string plantedChildLogsJunction = Path.Combine(parentWithChildJunction, "logs");
        CreateNtfsJunction(plantedChildLogsJunction, junctionTarget);
        _junctionPaths.Add(plantedChildLogsJunction);

        Assert.False(DirectoryAclHelper.IsDirectoryReparsePoint(parentWithChildJunction));
        Assert.True(DirectoryAclHelper.IsDirectoryReparsePoint(plantedChildLogsJunction));

        string? quarantinedParent = DirectoryAclHelper.EnsureAdminOnlyDirectoryAtomically(
            parentWithChildJunction,
            quarantineUntrustedExisting: true,
            enforceWhenNonElevated: true,
            takeOwnershipIfExistingRealDirectory: true);
        _hardenedDirectories.Add(parentWithChildJunction);

        Assert.False(string.IsNullOrWhiteSpace(quarantinedParent));
        string quarantinedLogsJunction = Path.Combine(quarantinedParent, "logs");
        _junctionPaths.Add(quarantinedLogsJunction);

        Assert.True(Directory.Exists(quarantinedParent));
        Assert.True(DirectoryAclHelper.IsDirectoryReparsePoint(quarantinedLogsJunction));
        Assert.True(Directory.Exists(parentWithChildJunction));
        Assert.False(DirectoryAclHelper.IsDirectoryReparsePoint(parentWithChildJunction));
        Assert.False(Directory.Exists(Path.Combine(parentWithChildJunction, "logs")));
        Assert.False(File.Exists(Path.Combine(parentWithChildJunction, "state.json")));
        Assert.True(File.Exists(targetSentinel));
        Assert.Equal("do-not-follow-child-junction", File.ReadAllText(targetSentinel));

        // 3. With quarantine disabled, a deeply nested child junction must throw UnauthorizedAccessException even when
        //    takeOwnershipIfExistingRealDirectory: true.
        string strictParent = Path.Combine(_tempRoot, "strict-parent-with-nested-junction");
        string strictNested = Path.Combine(strictParent, "nested");
        Directory.CreateDirectory(strictNested);
        string nestedChildJunction = Path.Combine(strictNested, "cache");
        CreateNtfsJunction(nestedChildJunction, junctionTarget);
        _junctionPaths.Add(nestedChildJunction);

        Assert.Throws<UnauthorizedAccessException>(() =>
            DirectoryAclHelper.EnsureAdminOnlyDirectoryAtomically(
                strictParent,
                quarantineUntrustedExisting: false,
                enforceWhenNonElevated: true,
                takeOwnershipIfExistingRealDirectory: true));

        Assert.True(File.Exists(targetSentinel));
        Assert.Equal("do-not-follow-child-junction", File.ReadAllText(targetSentinel));
    }

    [Fact]
    public async Task CliHandlesElevationRequiredWithExitCode5AndDispatchesGrantAdminSessionOverNamedPipe()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string currentUserSidString = PipeSecurityHelper.GetCurrentUserSid();
        var currentUserSid = new SecurityIdentifier(currentUserSidString);

        // 1. ElevationRequired -> exit code 5 + actionable stderr message + Impersonation level negotiated.
        string elevationPipeName = $"Sandvisor.CliTest.Elevation.{Guid.NewGuid():N}";
        TokenImpersonationLevel? observedImpersonationLevel = null;
        IpcRequest? observedStopRequest = null;

        Task elevationServerTask = RunSingleRequestMockPipeServerAsync(
            elevationPipeName,
            currentUserSid,
            (request, impersonationLevel) =>
            {
                observedStopRequest = request;
                observedImpersonationLevel = impersonationLevel;
                return new IpcResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: "Stopping another user's sandbox requires elevation.",
                    ErrorCode: IpcErrorCodes.ElevationRequired);
            },
            ct);

        using var stopStdout = new StringWriter();
        using var stopStderr = new StringWriter();
        int stopExitCode = await CliProgram.RunAsync(
            ["stop", "sb-elevated"],
            pipeName: elevationPipeName,
            outputWriter: stopStdout,
            errorWriter: stopStderr);
        await elevationServerTask;

        Assert.Equal(5, stopExitCode);
        Assert.NotNull(observedStopRequest);
        Assert.Equal(IpcCommandNames.StopSandbox, observedStopRequest.Command);
        Assert.Equal("sb-elevated", observedStopRequest.SandboxId);
        Assert.Equal(TokenImpersonationLevel.Impersonation, observedImpersonationLevel);
        Assert.Contains("Administrator privileges required", stopStderr.ToString(), StringComparison.OrdinalIgnoreCase);

        // 2. UnauthorizedClient and AccessDenied also return exit code 5.
        foreach (string deniedCode in new[] { IpcErrorCodes.UnauthorizedClient, IpcErrorCodes.AccessDenied })
        {
            string deniedPipeName = $"Sandvisor.CliTest.Denied.{Guid.NewGuid():N}";
            Task deniedServerTask = RunSingleRequestMockPipeServerAsync(
                deniedPipeName,
                currentUserSid,
                (request, _) => new IpcResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: "Rejected by policy.",
                    ErrorCode: deniedCode),
                ct);

            using var statusStdout = new StringWriter();
            using var statusStderr = new StringWriter();
            int deniedExitCode = await CliProgram.RunAsync(
                ["status"],
                pipeName: deniedPipeName,
                outputWriter: statusStdout,
                errorWriter: statusStderr);
            await deniedServerTask;

            Assert.Equal(5, deniedExitCode);
            Assert.False(string.IsNullOrWhiteSpace(statusStderr.ToString()));
        }

        // 3. --grant-admin-session <pid> sends IpcCommandNames.GrantAdminSession with TargetProcessId.
        const int TargetAppPid = 42424;
        string grantPipeName = $"Sandvisor.CliTest.Grant.{Guid.NewGuid():N}";
        IpcRequest? observedGrantRequest = null;

        Task grantServerTask = RunSingleRequestMockPipeServerAsync(
            grantPipeName,
            currentUserSid,
            (request, _) =>
            {
                observedGrantRequest = request;
                return new IpcResponse(request.RequestId, Success: true, HasAdminAccess: true);
            },
            ct);

        using var grantStdout = new StringWriter();
        using var grantStderr = new StringWriter();
        int grantExitCode = await CliProgram.RunAsync(
            ["--grant-admin-session", TargetAppPid.ToString(System.Globalization.CultureInfo.InvariantCulture)],
            pipeName: grantPipeName,
            outputWriter: grantStdout,
            errorWriter: grantStderr);
        await grantServerTask;

        Assert.Equal(0, grantExitCode);
        Assert.NotNull(observedGrantRequest);
        Assert.Equal(IpcCommandNames.GrantAdminSession, observedGrantRequest.Command);
        Assert.Equal(TargetAppPid, observedGrantRequest.TargetProcessId);
        Assert.True(string.IsNullOrEmpty(grantStderr.ToString()));

        // 4. --grant-admin-session failure returns exit code 5 and writes to stderr.
        string grantFailPipeName = $"Sandvisor.CliTest.GrantFail.{Guid.NewGuid():N}";
        Task grantFailServerTask = RunSingleRequestMockPipeServerAsync(
            grantFailPipeName,
            currentUserSid,
            (request, _) => new IpcResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "Caller is not an elevated administrator.",
                ErrorCode: IpcErrorCodes.ElevationRequired),
            ct);

        using var grantFailStderr = new StringWriter();
        int grantFailExitCode = await CliProgram.RunAsync(
            ["--grant-admin-session", TargetAppPid.ToString(System.Globalization.CultureInfo.InvariantCulture)],
            pipeName: grantFailPipeName,
            outputWriter: new StringWriter(),
            errorWriter: grantFailStderr);
        await grantFailServerTask;

        Assert.Equal(5, grantFailExitCode);
        Assert.False(string.IsNullOrWhiteSpace(grantFailStderr.ToString()));

        // 5. Invalid PID returns exit code 2 without contacting the service; --help does not expose internal flag.
        using var invalidPidStderr = new StringWriter();
        int invalidPidExitCode = await CliProgram.RunAsync(
            ["--grant-admin-session", "0"],
            pipeName: grantPipeName,
            outputWriter: new StringWriter(),
            errorWriter: invalidPidStderr);
        Assert.Equal(2, invalidPidExitCode);

        using var helpStdout = new StringWriter();
        int helpExitCode = await CliProgram.RunAsync(
            ["--help"],
            pipeName: grantPipeName,
            outputWriter: helpStdout,
            errorWriter: new StringWriter());
        Assert.Equal(0, helpExitCode);
        Assert.DoesNotContain("--grant-admin-session", helpStdout.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ProcessHardeningAllowsNativeLibraryLoadFromTryAddDllDirectory()
    {
        string sourceDll = ResolveProbeNativeDllPath();
        string customDllDir = Path.Combine(_tempRoot, "custom-dll-dir");
        Directory.CreateDirectory(customDllDir);

        string uniqueDllName = $"sandvisor_probe_{Guid.NewGuid():N}.dll";
        string copiedDllPath = Path.Combine(customDllDir, uniqueDllName);
        File.Copy(sourceDll, copiedDllPath, overwrite: false);

        ProcessHardening.HardenDllSearchOrder();

        // Before adding customDllDir, SafeDirectories bare-name resolution must fail.
        Assert.False(NativeLibrary.TryLoad(
            uniqueDllName,
            typeof(SetupAndCliSecurityIntegrationTests).Assembly,
            DllImportSearchPath.SafeDirectories,
            out _));

        nint directoryCookie = ProcessHardening.TryAddDllDirectory(customDllDir);
        Assert.NotEqual(nint.Zero, directoryCookie);

        nint safeSearchHandle = nint.Zero;
        nint fullPathHandle = nint.Zero;
        try
        {
            bool loadedBySafeDirectories = NativeLibrary.TryLoad(
                uniqueDllName,
                typeof(SetupAndCliSecurityIntegrationTests).Assembly,
                DllImportSearchPath.SafeDirectories,
                out safeSearchHandle);
            Assert.True(
                loadedBySafeDirectories && safeSearchHandle != nint.Zero,
                $"Expected NativeLibrary.TryLoad('{uniqueDllName}', SafeDirectories) to resolve from directory added via TryAddDllDirectory.");

            bool loadedByFullPath = NativeLibrary.TryLoad(copiedDllPath, out fullPathHandle);
            Assert.True(
                loadedByFullPath && fullPathHandle != nint.Zero,
                $"Expected NativeLibrary.TryLoad('{copiedDllPath}') to succeed after HardenDllSearchOrder.");
        }
        finally
        {
            if (fullPathHandle != nint.Zero)
            {
                NativeLibrary.Free(fullPathHandle);
            }

            if (safeSearchHandle != nint.Zero)
            {
                NativeLibrary.Free(safeSearchHandle);
            }
        }
    }

    [Fact]
    public unsafe void ShortcutHelperWritesAppUserModelIdAndToastActivatorClsidToLnkFile()
    {
        Assembly setupAssembly = s_setupAssembly.Value;
        Type shortcutHelperType = setupAssembly.GetType("Sandvisor.Setup.Engine.ShortcutHelper", throwOnError: true)!;
        MethodInfo createShortcutMethod = shortcutHelperType.GetMethod(
            "CreateShortcut",
            BindingFlags.Public | BindingFlags.Static)!;
        Assert.NotNull(createShortcutMethod);

        string shortcutDir = Path.Combine(_tempRoot, "ShortcutTest");
        Directory.CreateDirectory(shortcutDir);
        string fakeExePath = Path.Combine(shortcutDir, "Sandvisor.App.exe");
        File.WriteAllText(fakeExePath, "stub");
        string shortcutPath = Path.Combine(shortcutDir, "Sandvisor.lnk");

        createShortcutMethod.Invoke(
            null,
            [
                shortcutPath,
                fakeExePath,
                shortcutDir,
                "Sandvisor",
                fakeExePath,
                0,
                WindowsToastIdentity.DesktopAppUserModelId,
                (Guid?)WindowsToastIdentity.ToastActivatorClsid,
            ]);

        Assert.True(File.Exists(shortcutPath));

        int coHr = CoInitializeEx(nint.Zero, 0x2);
        bool shouldUninit = coHr is 0 or 1;
        nint shellLinkPtr = nint.Zero;
        try
        {
            Guid clsidShellLink = new("00021401-0000-0000-C000-000000000046");
            Guid iidShellLink = new("000214F9-0000-0000-C000-000000000046");
            int createHr = CoCreateInstance(in clsidShellLink, nint.Zero, 1, in iidShellLink, out shellLinkPtr);
            Assert.True(createHr >= 0 && shellLinkPtr != nint.Zero, $"CoCreateInstance failed: 0x{createHr:X8}");

            var wrappers = new StrategyBasedComWrappers();
            object comObj = wrappers.GetOrCreateObjectForComInstance(shellLinkPtr, CreateObjectFlags.UniqueInstance);
            try
            {
                var persistFile = (IPersistFileTest)comObj;
                Assert.True(persistFile.Load(shortcutPath, 0) >= 0);

                var propertyStore = (IPropertyStoreTest)comObj;
                var appIdKey = new PropertyKeyTest
                {
                    FormatId = new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3"),
                    PropertyId = 5,
                };
                var activatorKey = new PropertyKeyTest
                {
                    FormatId = new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3"),
                    PropertyId = 26,
                };

                Assert.True(propertyStore.GetValue(in appIdKey, out PropVariantTest appIdVar) >= 0);
                try
                {
                    Assert.Equal((ushort)31, appIdVar.VariantType);
                    Assert.Equal(WindowsToastIdentity.DesktopAppUserModelId, Marshal.PtrToStringUni(appIdVar.PointerValue));
                }
                finally
                {
                    _ = PropVariantClear(ref appIdVar);
                }

                Assert.True(propertyStore.GetValue(in activatorKey, out PropVariantTest activatorVar) >= 0);
                try
                {
                    Assert.Equal((ushort)72, activatorVar.VariantType);
                    Assert.NotEqual(nint.Zero, activatorVar.PointerValue);
                    Assert.Equal(WindowsToastIdentity.ToastActivatorClsid, *(Guid*)activatorVar.PointerValue);
                }
                finally
                {
                    _ = PropVariantClear(ref activatorVar);
                }
            }
            finally
            {
                (comObj as ComObject)?.FinalRelease();
            }
        }
        finally
        {
            if (shellLinkPtr != nint.Zero)
            {
                Marshal.Release(shellLinkPtr);
            }

            if (shouldUninit)
            {
                CoUninitialize();
            }
        }
    }

    public void Dispose()
    {
        for (int i = _junctionPaths.Count - 1; i >= 0; i--)
        {
            string junctionPath = _junctionPaths[i];
            if (Directory.Exists(junctionPath) && DirectoryAclHelper.IsDirectoryReparsePoint(junctionPath))
            {
                try
                {
                    Directory.Delete(junctionPath, recursive: false);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // Best-effort junction cleanup.
                }
            }
        }

        SecurityIdentifier? currentUserSid = WindowsIdentity.GetCurrent().User;
        for (int i = 0; i < _hardenedDirectories.Count; i++)
        {
            string dirPath = _hardenedDirectories[i];
            if (Directory.Exists(dirPath) && currentUserSid is not null)
            {
                try
                {
                    var restoreSecurity = new DirectorySecurity();
                    restoreSecurity.AddAccessRule(new FileSystemAccessRule(
                        currentUserSid,
                        FileSystemRights.FullControl,
                        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                        PropagationFlags.None,
                        AccessControlType.Allow));
                    new DirectoryInfo(dirPath).SetAccessControl(restoreSecurity);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // Best-effort ACL restore before deleting test directory.
                }
            }
        }

        if (Directory.Exists(_tempRoot))
        {
            try
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Best-effort temp root cleanup.
            }
        }
    }

    private static async Task RunSingleRequestMockPipeServerAsync(
        string pipeName,
        SecurityIdentifier allowedUserSid,
        Func<IpcRequest, TokenImpersonationLevel, IpcResponse> handler,
        CancellationToken cancellationToken)
    {
        await using NamedPipeServerStream serverPipe = PipeSecurityHelper.CreateAuthenticatedServerPipe(
            pipeName,
            allowedUserSid: allowedUserSid,
            maxNumberOfServerInstances: 1);

        await serverPipe.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);

        CallerIdentityInfo caller = PipeSecurityHelper.VerifyClientCaller(serverPipe, expectedUserSid: allowedUserSid);
        Assert.Equal(Environment.ProcessId, caller.ProcessId);

        TokenImpersonationLevel impersonationLevel = TokenImpersonationLevel.None;
        serverPipe.RunAsClient(() =>
        {
            using WindowsIdentity? impersonated = WindowsIdentity.GetCurrent(ifImpersonating: true);
            if (impersonated is not null)
            {
                impersonationLevel = impersonated.ImpersonationLevel;
            }
        });

        IpcRequest? request = await IpcFraming.ReceiveAsync(
            serverPipe,
            SandvisorIpcJsonContext.Default.IpcRequest,
            cancellationToken).ConfigureAwait(false);
        Assert.NotNull(request);

        IpcResponse response = handler(request, impersonationLevel);
        await IpcFraming.SendAsync(
            serverPipe,
            response,
            SandvisorIpcJsonContext.Default.IpcResponse,
            cancellationToken).ConfigureAwait(false);
        await serverPipe.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private static void CreateNtfsJunction(string junctionPath, string targetPath)
    {
        string cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        var startInfo = new ProcessStartInfo
        {
            FileName = cmdPath,
            Arguments = $"/c mklink /J \"{junctionPath}\" \"{targetPath}\"",
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };

        using Process process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("Failed to start cmd.exe to create NTFS junction.");
        string stdOut = process.StandardOutput.ReadToEnd();
        string stdErr = process.StandardError.ReadToEnd();
        Assert.True(process.WaitForExit(5000), "Timed out waiting for mklink /J.");
        Assert.True(
            process.ExitCode == 0,
            $"mklink /J failed with exit code {process.ExitCode}. stdout='{stdOut}', stderr='{stdErr}'.");
    }

    private static string ResolveProbeNativeDllPath()
    {
        string[] appBaseCandidates =
        [
            "e_sqlite3.dll",
            "libSkiaSharp.dll",
            "libHarfBuzzSharp.dll",
            "av_libglesv2.dll",
        ];

        for (int i = 0; i < appBaseCandidates.Length; i++)
        {
            string candidate = Path.Combine(AppContext.BaseDirectory, appBaseCandidates[i]);
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        string systemFallback = Path.Combine(Environment.SystemDirectory, "version.dll");
        Assert.True(File.Exists(systemFallback), $"Unable to locate a native probe DLL (checked '{systemFallback}').");
        return systemFallback;
    }

    private static object? InvokeUnwrapping(MethodInfo method, object?[] parameters)
    {
        try
        {
            return method.Invoke(null, parameters);
        }
        catch (TargetInvocationException ex) when (ex.InnerException is not null)
        {
            ExceptionDispatchInfo.Capture(ex.InnerException).Throw();
            throw;
        }
    }

    private static Assembly LoadUpToDateSetupAssembly()
    {
        string repoRoot = FindRepositoryRoot();
        string setupProjectPath = Path.Combine(repoRoot, "src", "Sandvisor.Setup", "Sandvisor.Setup.csproj");
        string[] trackedSources =
        [
            Path.Combine(repoRoot, "src", "Sandvisor.Setup", "Program.cs"),
            Path.Combine(repoRoot, "src", "Sandvisor.Setup", "MainWindow.axaml"),
            Path.Combine(repoRoot, "src", "Sandvisor.Setup", "Styles", "SetupTheme.axaml"),
            Path.Combine(repoRoot, "src", "Sandvisor.Setup", "Engine", "RuntimeBootstrap.cs"),
            Path.Combine(repoRoot, "src", "Sandvisor.Setup", "Engine", "InstallerEngine.cs"),
            Path.Combine(repoRoot, "src", "Sandvisor.Setup", "Engine", "ServiceControlManager.cs"),
            Path.Combine(repoRoot, "src", "Sandvisor.Setup", "Engine", "SetupDiagnosticLog.cs"),
        ];

        DateTime sourceWriteTimeUtc = DateTime.MinValue;
        for (int i = 0; i < trackedSources.Length; i++)
        {
            DateTime writeTime = File.GetLastWriteTimeUtc(trackedSources[i]);
            if (writeTime > sourceWriteTimeUtc)
            {
                sourceWriteTimeUtc = writeTime;
            }
        }

        string[] candidates =
        [
            Path.Combine(repoRoot, "src", "Sandvisor.Setup", "bin", "Release", "net10.0-windows", "Sandvisor.Setup.dll"),
            Path.Combine(repoRoot, "src", "Sandvisor.Setup", "bin", "Debug", "net10.0-windows", "Sandvisor.Setup.dll"),
        ];

        string? freshestUpToDate = null;
        DateTime freshestTimeUtc = DateTime.MinValue;
        for (int i = 0; i < candidates.Length; i++)
        {
            if (File.Exists(candidates[i]))
            {
                DateTime dllTimeUtc = File.GetLastWriteTimeUtc(candidates[i]);
                if (dllTimeUtc >= sourceWriteTimeUtc && dllTimeUtc > freshestTimeUtc)
                {
                    freshestUpToDate = candidates[i];
                    freshestTimeUtc = dllTimeUtc;
                }
            }
        }

        if (freshestUpToDate is null)
        {
            var startInfo = new ProcessStartInfo
            {
                FileName = "dotnet",
                Arguments = $"build \"{setupProjectPath}\" -c Release --nologo",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            };

            using Process process = Process.Start(startInfo)
                ?? throw new InvalidOperationException("Failed to invoke dotnet build for Sandvisor.Setup.");
            string buildOutput = process.StandardOutput.ReadToEnd();
            string buildError = process.StandardError.ReadToEnd();
            Assert.True(process.WaitForExit(120_000), "Timed out building Sandvisor.Setup for integration test.");
            Assert.True(
                process.ExitCode == 0,
                $"Building Sandvisor.Setup failed (exit {process.ExitCode}): {buildOutput}\n{buildError}");

            freshestUpToDate = candidates[0];
        }

        Assert.True(File.Exists(freshestUpToDate), $"Compiled Sandvisor.Setup.dll not found at '{freshestUpToDate}'.");
        return Assembly.LoadFrom(freshestUpToDate);
    }

    private static string FindRepositoryRoot([CallerFilePath] string callerFilePath = "")
    {
        string? callerDirectory = Path.GetDirectoryName(callerFilePath);
        string[] roots = string.IsNullOrWhiteSpace(callerDirectory)
            ? [AppContext.BaseDirectory]
            : [AppContext.BaseDirectory, callerDirectory];

        for (int i = 0; i < roots.Length; i++)
        {
            DirectoryInfo? current = new DirectoryInfo(roots[i]);
            while (current is not null)
            {
                if (File.Exists(Path.Combine(current.FullName, "Sandvisor.slnx")))
                {
                    return current.FullName;
                }

                current = current.Parent;
            }
        }

        throw new InvalidOperationException(
            $"Could not locate Sandvisor.slnx walking upward from '{AppContext.BaseDirectory}'.");
    }

    [Fact]
    public void HostPrerequisiteEvaluatorClassifiesProfilesRebootMarkerAndSilentExitCodes()
    {
        Assembly setupAssembly = s_setupAssembly.Value;
        Type checkerType = setupAssembly.GetType("Sandvisor.Setup.Engine.PrerequisiteChecker", throwOnError: true)!;
        MethodInfo resolveExitCodeMethod = checkerType.GetMethod(
            "ResolveSilentBlockerExitCode",
            BindingFlags.Public | BindingFlags.Static)!;
        Assert.NotNull(resolveExitCodeMethod);

        // 1. Ready Windows 11 Pro host.
        FakeHostPrerequisiteProbe readyProbe = FakeHostPrerequisiteProbe.CreateReady();
        HostPrerequisiteReport readyReport = HostPrerequisiteEvaluator.Evaluate(
            dataRootPath: _tempRoot,
            installDirectory: _tempRoot,
            includeInstallDriveCheck: true,
            probe: readyProbe);
        Assert.True(readyReport.CanInstallSilent);
        Assert.True(readyReport.CanInstallGui);
        Assert.True(readyReport.IsOsSupported);
        Assert.True(readyReport.IsRuntimeReady);
        Assert.False(readyReport.HasRuntimeRequiredIssues);
        Assert.False(readyReport.IsRebootPending);
        Assert.Equal("Pro", readyReport.OsEditionKey);
        Assert.Equal("Windows 11 Pro", readyReport.OsDisplayName);

        // 2. Clean Windows 11 Home (CoreCountrySpecific) without VMP or HCN -> non-blocking install, auto-remediable.
        FakeHostPrerequisiteProbe homeProbe = FakeHostPrerequisiteProbe.CreateWin11HomeNoVmp();
        HostPrerequisiteReport homeReport = HostPrerequisiteEvaluator.Evaluate(
            dataRootPath: _tempRoot,
            installDirectory: _tempRoot,
            includeInstallDriveCheck: true,
            probe: homeProbe);
        Assert.True(homeReport.CanInstallSilent);
        Assert.True(homeReport.CanInstallGui);
        Assert.True(homeReport.IsOsSupported);
        Assert.False(homeReport.IsRuntimeReady);
        Assert.True(homeReport.HasRuntimeRequiredIssues);
        Assert.True(homeReport.CanAutoRemediate);
        Assert.False(homeReport.IsRebootPending);
        Assert.Equal("Home", homeReport.OsEditionKey);
        Assert.Equal("Windows 11 Home China", homeReport.OsDisplayName);
        FakeHostPrerequisiteProbe coreHomeProbe = FakeHostPrerequisiteProbe.CreateReady();
        coreHomeProbe.EditionId = "Core";
        coreHomeProbe.ProductName = "Windows 10 Home";
        HostPrerequisiteItem coreHomeCheck = HostPrerequisiteEvaluator.CheckWindowsVersion(coreHomeProbe);
        Assert.Equal("Home", coreHomeCheck.OsEditionKey);
        Assert.Equal("Windows 11 Home", coreHomeCheck.OsDisplayName);
        Assert.True(homeReport.AggregatedRemediationActions.HasFlag(HostRemediationActions.EnableVirtualMachinePlatform));
        Assert.True(homeReport.AggregatedRemediationActions.HasFlag(HostRemediationActions.EnableHypervisorAutoLaunch));

        // 3. Boot-session-scoped reboot marker is active on same boot and auto-expires after OS restart.
        string markerRoot = Path.Combine(_tempRoot, "reboot-marker-test");
        HostPrerequisiteEvaluator.WriteRebootPendingMarker(markerRoot, "EnableVirtualMachinePlatform", homeProbe);
        Assert.True(HostPrerequisiteEvaluator.HasActiveRebootPendingMarker(markerRoot, homeProbe));

        HostPrerequisiteReport pendingReport = HostPrerequisiteEvaluator.Evaluate(
            dataRootPath: markerRoot,
            probe: homeProbe);
        Assert.True(pendingReport.IsRebootPending);
        Assert.False(pendingReport.CanAutoRemediate);
        Assert.Contains(
            pendingReport.Items,
            i => i.Id == PrerequisiteCheckId.VirtualMachinePlatform && i.Reason == PrerequisiteReason.VirtualMachinePlatformRebootPending);

        // Simulate actual reboot: TickCount64 resets lower and boot epoch shifts forward.
        homeProbe.UtcNow = homeProbe.UtcNow.AddMinutes(5);
        homeProbe.TickCount64 = 15_000;
        Assert.False(HostPrerequisiteEvaluator.HasActiveRebootPendingMarker(markerRoot, homeProbe, deleteIfExpired: true));
        Assert.False(File.Exists(HostPrerequisiteEvaluator.GetRebootPendingMarkerPath(markerRoot)));

        // 4. BIOS virtualization disabled -> non-blocking install, NOT auto-remediable, ManualBios required.
        FakeHostPrerequisiteProbe biosProbe = FakeHostPrerequisiteProbe.CreateBiosDisabled();
        HostPrerequisiteReport biosReport = HostPrerequisiteEvaluator.Evaluate(dataRootPath: _tempRoot, probe: biosProbe);
        Assert.True(biosReport.CanInstallGui);
        Assert.False(biosReport.IsRuntimeReady);
        Assert.False(biosReport.CanAutoRemediate);
        Assert.True(biosReport.RequiresManualBiosAction);

        // 5. Windows 10 Build 19045 -> silent install allowed (Store Policy 10.4.1), GUI install blocked.
        FakeHostPrerequisiteProbe win10Probe = FakeHostPrerequisiteProbe.CreateWin10(19045);
        HostPrerequisiteReport win10Report = HostPrerequisiteEvaluator.Evaluate(
            dataRootPath: _tempRoot,
            installDirectory: _tempRoot,
            includeInstallDriveCheck: true,
            probe: win10Probe);
        Assert.True(win10Report.CanInstallSilent);
        Assert.False(win10Report.CanInstallGui);
        Assert.False(win10Report.IsOsSupported);

        // 6. Non-x64 architecture -> InstallBlocker, silent exit code 3.
        FakeHostPrerequisiteProbe armProbe = FakeHostPrerequisiteProbe.CreateArm64();
        HostPrerequisiteReport armReport = HostPrerequisiteEvaluator.Evaluate(
            dataRootPath: _tempRoot,
            installDirectory: _tempRoot,
            includeInstallDriveCheck: true,
            probe: armProbe);
        Assert.False(armReport.CanInstallSilent);
        Assert.Equal(3, (int)InvokeUnwrapping(resolveExitCodeMethod, [armReport])!);

        // 7. Low install disk space (< 500 MB) -> InstallBlocker, silent exit code 6.
        FakeHostPrerequisiteProbe lowDiskProbe = FakeHostPrerequisiteProbe.CreateLowInstallDisk();
        HostPrerequisiteReport lowDiskReport = HostPrerequisiteEvaluator.Evaluate(
            dataRootPath: _tempRoot,
            installDirectory: _tempRoot,
            includeInstallDriveCheck: true,
            probe: lowDiskProbe);
        Assert.False(lowDiskReport.CanInstallSilent);
        Assert.Equal(6, (int)InvokeUnwrapping(resolveExitCodeMethod, [lowDiskReport])!);

        // 8. Missing WindowsComponents preserves all 5 required component checks (including diskpart/bcdedit/dism).
        FakeHostPrerequisiteProbe missingToolsProbe = FakeHostPrerequisiteProbe.CreateReady();
        missingToolsProbe.PresentSystemFiles.Remove("bcdedit.exe");
        HostPrerequisiteReport missingToolsReport = HostPrerequisiteEvaluator.Evaluate(dataRootPath: _tempRoot, probe: missingToolsProbe);
        HostPrerequisiteItem componentsItem = Assert.Single(missingToolsReport.Items, i => i.Id == PrerequisiteCheckId.WindowsComponents);
        Assert.Equal(PrerequisiteStatus.Failed, componentsItem.Status);
        Assert.Equal(PrerequisiteReason.WindowsComponentsMissing, componentsItem.Reason);
        Assert.Contains("bcdedit.exe", componentsItem.MissingComponents, StringComparison.OrdinalIgnoreCase);
    }

    [LibraryImport("ole32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int CoInitializeEx(nint pvReserved, uint dwCoInit);

    [LibraryImport("ole32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial void CoUninitialize();

    [LibraryImport("ole32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int CoCreateInstance(
        in Guid rclsid,
        nint pUnkOuter,
        uint dwClsContext,
        in Guid riid,
        out nint ppv);

    [LibraryImport("ole32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int PropVariantClear(ref PropVariantTest pvar);

    [StructLayout(LayoutKind.Sequential)]
    internal struct PropertyKeyTest
    {
        public Guid FormatId;
        public uint PropertyId;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct PropVariantTest
    {
        public ushort VariantType;
        public ushort Reserved1;
        public ushort Reserved2;
        public ushort Reserved3;
        public nint PointerValue;
        public nint Padding;
    }

    [GeneratedComInterface]
    [Guid("0000010c-0000-0000-C000-000000000046")]
    internal partial interface IPersistTest
    {
        [PreserveSig]
        int GetClassID(out Guid pClassID);
    }

    [GeneratedComInterface(StringMarshalling = StringMarshalling.Utf16)]
    [Guid("0000010b-0000-0000-C000-000000000046")]
    internal partial interface IPersistFileTest : IPersistTest
    {
        [PreserveSig]
        int IsDirty();

        [PreserveSig]
        int Load(string pszFileName, uint dwMode);

        [PreserveSig]
        int Save(string? pszFileName, int fRemember);

        [PreserveSig]
        int SaveCompleted(string pszFileName);

        [PreserveSig]
        int GetCurFile(out nint ppszFileName);
    }

    [GeneratedComInterface]
    [Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99")]
    internal partial interface IPropertyStoreTest
    {
        [PreserveSig]
        int GetCount(out uint cProps);

        [PreserveSig]
        int GetAt(uint iProp, out PropertyKeyTest pkey);

        [PreserveSig]
        int GetValue(in PropertyKeyTest key, out PropVariantTest pv);

        [PreserveSig]
        int SetValue(in PropertyKeyTest key, in PropVariantTest propvar);

        [PreserveSig]
        int Commit();
    }
}
