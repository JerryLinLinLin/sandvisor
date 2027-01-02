using System.Diagnostics;
using System.IO.Compression;
using System.IO.Pipes;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using Sandvisor.App.Services;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Updates;
using Sandvisor.Core.Versioning;
using Sandvisor.Service.Detection;
using Sandvisor.Tests.Helpers;
using Xunit;
using CliProgram = Sandvisor.Cli.Program;

namespace Sandvisor.Tests.Integration;

public sealed partial class SetupAndCliSecurityIntegrationTests : IDisposable
{
    private sealed class TrackingDisposable : IDisposable
    {
        public bool Disposed { get; private set; }

        public void Dispose()
        {
            Disposed = true;
        }
    }

    private static readonly byte[] s_startupApprovedDisabledBytes =
        [0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    private static readonly byte[] s_startupApprovedEnabledBytes =
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

    private static readonly string[] s_silentFlags = ["/S", "/SILENT", "/VERYSILENT", "--silent"];
    private static readonly string[] s_mutuallyExclusivePurgeKeepArgs = ["--uninstall", "--purge-data", "--keep-data"];
    private static readonly string[] s_storeUpgradeSilentArgs = ["--silent", "--no-launch", "--no-autostart"];
    private static readonly string[] s_explicitDisableSilentArgs = ["--silent", "--no-context-menu", "--no-desktop-shortcut"];
    private static readonly string[] s_freshSilentArgs = ["--silent"];
    private static readonly string[] s_sfxStagedDuplicateSilentArgs = ["--sfx-staged", "--sfx-staged", "--silent"];

    private readonly string _tempRoot;
    private readonly string _testRegistryBasePath;
    private readonly List<string> _junctionPaths = [];
    private readonly List<string> _hardenedDirectories = [];

    public SetupAndCliSecurityIntegrationTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorSecurityTests_{Guid.NewGuid():N}");
        _testRegistryBasePath = $@"Software\SandvisorSetupTest_{Guid.NewGuid():N}";
        Directory.CreateDirectory(_tempRoot);
    }

    [Fact]
    public async Task SetupEndsAServiceProcessThatKeepsRunningAfterTheServiceStopped()
    {
        // The next service must not start while the last one still works on the same sandboxes.
        CancellationToken ct = TestContext.Current.CancellationToken;
        Assembly setupAssembly = SetupAssemblyLoader.LoadSetupAssembly();
        MethodInfo ensureProcessExited = setupAssembly
            .GetType("Sandvisor.Setup.Engine.ServiceControlManager", throwOnError: true)!
            .GetMethod("EnsureProcessExitedAsync", BindingFlags.Static | BindingFlags.NonPublic)!;
        Type diagnosticLog = setupAssembly.GetType("Sandvisor.Setup.Engine.SetupDiagnosticLog", throwOnError: true)!;
        using Process process = Process.Start(new ProcessStartInfo("ping.exe", "-n 120 127.0.0.1")
        {
            CreateNoWindow = true,
            UseShellExecute = false,
        })!;
        try
        {
            // The log of Setup has a fixed place on the PC, where a test must not write.
            _ = diagnosticLog.GetMethod("SuppressWrites", BindingFlags.Static | BindingFlags.Public)!.Invoke(null, null);
            await ((Task)ensureProcessExited.Invoke(null, [process.SafeHandle, (uint)process.Id, TimeSpan.Zero, ct])!)
                .WaitAsync(TimeSpan.FromSeconds(30), ct);
            Assert.True(process.HasExited);
        }
        finally
        {
            _ = diagnosticLog.GetMethod("ResetSuppressionForTesting", BindingFlags.Static | BindingFlags.NonPublic)!.Invoke(null, null);
            if (!process.HasExited)
            {
                process.Kill();
            }
        }
    }

    [Fact]
    public void RuntimeBootstrapSha256HelperAcceptsValidBytesAndRejectsTamperedFile()
    {
        Assembly setupAssembly = SetupAssemblyLoader.LoadSetupAssembly();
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
    public void RuntimeBootstrapEnforcesEmbeddedManifestSha256AcrossProtectedAndUntrustedDirectories()
    {
        Assembly setupAssembly = SetupAssemblyLoader.LoadSetupAssembly();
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

        // Policy matrix: embedded manifest permits adjacent fast-path ONLY when directory is write-protected.
        Assert.True((bool)InvokeUnwrapping(shouldUseAdjacentMethod, [true, true, true])!);
        Assert.False((bool)InvokeUnwrapping(shouldUseAdjacentMethod, [true, true, false])!);
        Assert.False((bool)InvokeUnwrapping(shouldUseAdjacentMethod, [true, false, true])!);
        Assert.True((bool)InvokeUnwrapping(shouldUseAdjacentMethod, [false, true, false])!);
        Assert.False((bool)InvokeUnwrapping(shouldUseAdjacentMethod, [false, false, true])!);

        IReadOnlyList<string> nativeDllNames = (IReadOnlyList<string>)libraryNamesProperty.GetValue(null)!;
        Assert.Equal(3, nativeDllNames.Count);

        string validAdjacentDir = Path.Combine(_tempRoot, "valid-adjacent-dlls");
        string decoyAdjacentDir = Path.Combine(_tempRoot, "decoy-adjacent-dlls");
        string tempExtractBaseDir = Path.Combine(_tempRoot, "isolated-runtime-base");
        Directory.CreateDirectory(validAdjacentDir);
        Directory.CreateDirectory(decoyAdjacentDir);
        Directory.CreateDirectory(tempExtractBaseDir);

        var manifestBuilder = new StringBuilder();
        var trustedBytesByDll = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < nativeDllNames.Count; i++)
        {
            string dllName = nativeDllNames[i];
            byte[] trustedBytes = Encoding.UTF8.GetBytes($"TRUSTED-AVALONIA-{dllName}-{Guid.NewGuid():N}");
            trustedBytesByDll[dllName] = trustedBytes;
            File.WriteAllBytes(Path.Combine(validAdjacentDir, dllName), trustedBytes);
            File.WriteAllBytes(Path.Combine(decoyAdjacentDir, dllName), Encoding.UTF8.GetBytes($"DECOY-{dllName}"));

            string shaHex = Convert.ToHexStringLower(SHA256.HashData(trustedBytes));
            manifestBuilder.Append(shaHex).Append("  ").Append(dllName).Append('\n');
        }

        byte[] manifestBytes = Encoding.UTF8.GetBytes(manifestBuilder.ToString());

        // 1. Untrusted directory fallback: valid DLLs are staged into hardened temp dir after SHA-256 verification.
        using (var ms = new MemoryStream(manifestBytes, writable: false))
        {
            string? stagedRuntimeDir = (string?)InvokeUnwrapping(
                bootstrapMethod,
                [ms, validAdjacentDir, tempExtractBaseDir, false, false]);
            Assert.False(string.IsNullOrWhiteSpace(stagedRuntimeDir));
            _hardenedDirectories.Add(stagedRuntimeDir);

            string normalizedTempBase = Path.GetFullPath(tempExtractBaseDir) + Path.DirectorySeparatorChar;
            Assert.StartsWith(normalizedTempBase, Path.GetFullPath(stagedRuntimeDir), StringComparison.OrdinalIgnoreCase);
            foreach (KeyValuePair<string, byte[]> pair in trustedBytesByDll)
            {
                Assert.Equal(pair.Value, File.ReadAllBytes(Path.Combine(stagedRuntimeDir, pair.Key)));
            }
        }

        // 2. Untrusted directory with decoy DLLs: rejected immediately by embedded-manifest SHA-256 check!
        using (var ms = new MemoryStream(manifestBytes, writable: false))
        {
            Assert.Throws<InvalidDataException>(() =>
                InvokeUnwrapping(bootstrapMethod, [ms, decoyAdjacentDir, tempExtractBaseDir, false, false]));
        }

        // 3. Protected directory fast path: verified in-place with ZERO temp directory created; decoys still rejected.
        using (var ms = new MemoryStream(manifestBytes, writable: false))
        {
            string? fastPathDir = (string?)InvokeUnwrapping(
                bootstrapMethod,
                [ms, validAdjacentDir, tempExtractBaseDir, false, true]);
            Assert.Null(fastPathDir);
        }

        using (var ms = new MemoryStream(manifestBytes, writable: false))
        {
            Assert.Throws<InvalidDataException>(() =>
                InvokeUnwrapping(bootstrapMethod, [ms, decoyAdjacentDir, tempExtractBaseDir, false, true]));
        }

        // 4. Incomplete embedded manifest (missing one Avalonia DLL) fails closed.
        byte[] incompleteManifestBytes = Encoding.UTF8.GetBytes(
            $"{Convert.ToHexStringLower(SHA256.HashData(trustedBytesByDll[nativeDllNames[0]]))}  {nativeDllNames[0]}\n");
        using (var ms = new MemoryStream(incompleteManifestBytes, writable: false))
        {
            Assert.Throws<InvalidDataException>(() =>
                InvokeUnwrapping(bootstrapMethod, [ms, validAdjacentDir, tempExtractBaseDir, false, true]));
        }

        // 5. Dev/xUnit build (no embedded manifest): returns null without temp extraction.
        string? devBuildRuntimeDir = (string?)InvokeUnwrapping(
            bootstrapMethod,
            [null, decoyAdjacentDir, tempExtractBaseDir, false, null]);
        Assert.Null(devBuildRuntimeDir);
    }

    [Fact]
    public async Task InstallerEngineResolvesCustomDataRootsFromStateFileAndServiceArgsIgnoringReparsePoints()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        Assembly setupAssembly = SetupAssemblyLoader.LoadSetupAssembly();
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
        TestFsHelpers.CreateNtfsJunction(junctionRoot, defaultRoot);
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
        Assert.Equal(ProcessTokenHelper.GetCurrentUserSid(), extractedCurrentSid, StringComparer.OrdinalIgnoreCase);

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
        TestFsHelpers.CreateNtfsJunction(plantedJunctionPath, junctionTarget);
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
        TestFsHelpers.CreateNtfsJunction(strictJunctionPath, junctionTarget);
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
        TestFsHelpers.CreateNtfsJunction(plantedChildLogsJunction, junctionTarget);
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
        TestFsHelpers.CreateNtfsJunction(nestedChildJunction, junctionTarget);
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
        string currentUserSidString = ProcessTokenHelper.GetCurrentUserSid();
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
            ["stop", "sbx-0123456789ab"],
            pipeName: elevationPipeName,
            outputWriter: stopStdout,
            errorWriter: stopStderr);
        await elevationServerTask;

        Assert.Equal(5, stopExitCode);
        Assert.NotNull(observedStopRequest);
        Assert.Equal(IpcCommandNames.StopSandbox, observedStopRequest.Command);
        Assert.Equal("sbx-0123456789ab", observedStopRequest.SandboxId);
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

        // 3. WinExe AdminElevationHelper handles --grant-admin-session <pid>, sends IpcCommandNames.GrantAdminSession
        //    with TargetProcessId, and downgrades pipe impersonation to Identification so a hijacked pipe cannot
        //    impersonate an elevated admin token.
        const int TargetAppPid = 42424;
        string targetPidArg = TargetAppPid.ToString(System.Globalization.CultureInfo.InvariantCulture);
        Assert.True(AdminElevationHelper.IsGrantAdminSessionCommandLine([AdminElevationHelper.GrantAdminSessionFlag, targetPidArg]));
        Assert.False(AdminElevationHelper.IsGrantAdminSessionCommandLine([]));
        Assert.False(AdminElevationHelper.IsGrantAdminSessionCommandLine([@"C:\temp\sample.exe", AdminElevationHelper.GrantAdminSessionFlag]));

        string grantPipeName = $"Sandvisor.AppTest.Grant.{Guid.NewGuid():N}";
        IpcRequest? observedGrantRequest = null;
        TokenImpersonationLevel? observedGrantImpersonationLevel = null;

        Task grantServerTask = RunSingleRequestMockPipeServerAsync(
            grantPipeName,
            currentUserSid,
            (request, impersonationLevel) =>
            {
                observedGrantRequest = request;
                observedGrantImpersonationLevel = impersonationLevel;
                return new IpcResponse(request.RequestId, Success: true, HasAdminAccess: true);
            },
            ct);

        int grantExitCode = await AdminElevationHelper.RunGrantAdminSessionAsync(
            [AdminElevationHelper.GrantAdminSessionFlag, targetPidArg],
            pipeName: grantPipeName,
            cancellationToken: ct);
        await grantServerTask;

        Assert.Equal(AdminElevationHelper.ExitCodeSuccess, grantExitCode);
        Assert.NotNull(observedGrantRequest);
        Assert.Equal(IpcCommandNames.GrantAdminSession, observedGrantRequest.Command);
        Assert.Equal(TargetAppPid, observedGrantRequest.TargetProcessId);
        Assert.Equal(TokenImpersonationLevel.Identification, observedGrantImpersonationLevel);

        // 4. --grant-admin-session failure returns exit code 5.
        string grantFailPipeName = $"Sandvisor.AppTest.GrantFail.{Guid.NewGuid():N}";
        Task grantFailServerTask = RunSingleRequestMockPipeServerAsync(
            grantFailPipeName,
            currentUserSid,
            (request, _) => new IpcResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "Caller is not an elevated administrator.",
                ErrorCode: IpcErrorCodes.ElevationRequired),
            ct);

        int grantFailExitCode = await AdminElevationHelper.RunGrantAdminSessionAsync(
            [AdminElevationHelper.GrantAdminSessionFlag, targetPidArg],
            pipeName: grantFailPipeName,
            cancellationToken: ct);
        await grantFailServerTask;

        Assert.Equal(AdminElevationHelper.ExitCodeAccessDenied, grantFailExitCode);

        // 5. Invalid PID/arity returns exit code 2 without contacting the service; sandvisor rejects the old flag
        //    and --help never exposes it.
        int invalidPidExitCode = await AdminElevationHelper.RunGrantAdminSessionAsync(
            [AdminElevationHelper.GrantAdminSessionFlag, "0"],
            pipeName: grantPipeName,
            cancellationToken: ct);
        Assert.Equal(AdminElevationHelper.ExitCodeUsageError, invalidPidExitCode);

        int missingPidExitCode = await AdminElevationHelper.RunGrantAdminSessionAsync(
            [AdminElevationHelper.GrantAdminSessionFlag],
            pipeName: grantPipeName,
            cancellationToken: ct);
        Assert.Equal(AdminElevationHelper.ExitCodeUsageError, missingPidExitCode);

        int extraArgExitCode = await AdminElevationHelper.RunGrantAdminSessionAsync(
            [AdminElevationHelper.GrantAdminSessionFlag, targetPidArg, "extra"],
            pipeName: grantPipeName,
            cancellationToken: ct);
        Assert.Equal(AdminElevationHelper.ExitCodeUsageError, extraArgExitCode);

        using var cliRemovedFlagStderr = new StringWriter();
        int cliRemovedFlagExitCode = await CliProgram.RunAsync(
            [AdminElevationHelper.GrantAdminSessionFlag, targetPidArg],
            pipeName: grantPipeName,
            outputWriter: new StringWriter(),
            errorWriter: cliRemovedFlagStderr);
        Assert.Equal(2, cliRemovedFlagExitCode);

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
        Assembly setupAssembly = SetupAssemblyLoader.LoadSetupAssembly();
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

    [Fact]
    public void SynchronousSelfUninstallHandoffDeletesTargetBeforeExitRollsBackOnFailureAndAvoidsPendingRebootKeys()
    {
        Assembly setupAssembly = SetupAssemblyLoader.LoadSetupAssembly();
        Type installerEngineType = setupAssembly.GetType("Sandvisor.Setup.Engine.InstallerEngine", throwOnError: true)!;
        Type diagnosticLogType = setupAssembly.GetType("Sandvisor.Setup.Engine.SetupDiagnosticLog", throwOnError: true)!;
        Type programType = setupAssembly.GetType("Sandvisor.Setup.Program", throwOnError: true)!;

        MethodInfo handoffMethod = installerEngineType.GetMethod(
            "ExecuteSynchronousSelfUninstallHandoff",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        MethodInfo scheduleCleanupCoreMethod = installerEngineType.GetMethod(
            "ScheduleSelfTempCleanupCore",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        MethodInfo resetCwdMethod = installerEngineType.GetMethod(
            "ResetWorkingDirectoryIfInside",
            BindingFlags.Public | BindingFlags.Static)!;
        MethodInfo deleteLockDirMethod = programType.GetMethod(
            "TryDeleteEmptySingleInstanceLockDirectory",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        MethodInfo suppressWritesMethod = diagnosticLogType.GetMethod(
            "SuppressWrites",
            BindingFlags.Public | BindingFlags.Static)!;
        MethodInfo resetSuppressionMethod = diagnosticLogType.GetMethod(
            "ResetSuppressionForTesting",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        MethodInfo writeForTestMethod = diagnosticLogType.GetMethod(
            "WriteForTesting",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        PropertyInfo isSuppressedProp = diagnosticLogType.GetProperty(
            "IsWritesSuppressed",
            BindingFlags.Public | BindingFlags.Static)!;

        Assert.NotNull(handoffMethod);
        Assert.NotNull(scheduleCleanupCoreMethod);
        Assert.NotNull(resetCwdMethod);
        Assert.NotNull(deleteLockDirMethod);

        string originalCwd = Environment.CurrentDirectory;
        try
        {
            // 1. Happy path (exit 0): origin.exe moved out, worker deletes installDir synchronously before handoff returns,
            //    passes --parent-waits (no --wait-pid), and latches SetupDiagnosticLog suppression.
            string baseTemp = Path.Combine(_tempRoot, "handoff-temp");
            Directory.CreateDirectory(baseTemp);

            string installDir = Path.Combine(_tempRoot, "sim-install-ok");
            Directory.CreateDirectory(installDir);
            string setupExePath = Path.Combine(installDir, "Sandvisor-Setup.exe");
            File.WriteAllText(setupExePath, "setup-binary-v1");
            File.WriteAllText(Path.Combine(installDir, "Sandvisor.App.exe"), "app-binary-v1");

            string[]? observedWorkerArgs = null;
            string[]? scheduledCleanupDirs = null;
            Func<string, string, string[], int> okWorker = (workerExe, workingDir, workerArgs) =>
            {
                observedWorkerArgs = workerArgs;
                Assert.True(File.Exists(workerExe));
                Assert.Equal("worker.exe", Path.GetFileName(workerExe), StringComparer.OrdinalIgnoreCase);
                Assert.True(File.Exists(Path.Combine(workingDir, "origin.exe")));
                Assert.False(File.Exists(setupExePath));
                Directory.Delete(installDir, recursive: true);
                return 0;
            };
            Action<string[]> captureCleanup = dirs => scheduledCleanupDirs = dirs;

            InvokeUnwrapping(resetSuppressionMethod, []);
            int okExit = (int)InvokeUnwrapping(
                handoffMethod,
                [installDir, setupExePath, baseTemp, false, true, false, "en-US", "dark", okWorker, captureCleanup])!;

            Assert.Equal(0, okExit);
            Assert.False(Directory.Exists(installDir));
            Assert.NotNull(observedWorkerArgs);
            Assert.Contains("--uninstall-worker", observedWorkerArgs, StringComparer.OrdinalIgnoreCase);
            Assert.Contains("--silent", observedWorkerArgs, StringComparer.OrdinalIgnoreCase);
            Assert.Contains("--parent-waits", observedWorkerArgs, StringComparer.OrdinalIgnoreCase);
            Assert.Contains("--keep-data", observedWorkerArgs, StringComparer.OrdinalIgnoreCase);
            Assert.DoesNotContain("--wait-pid", observedWorkerArgs, StringComparer.OrdinalIgnoreCase);
            Assert.NotNull(scheduledCleanupDirs);
            Assert.Single(scheduledCleanupDirs);
            Assert.StartsWith("Sandvisor-Uninstall-", Path.GetFileName(scheduledCleanupDirs[0]), StringComparison.OrdinalIgnoreCase);
            Assert.True((bool)isSuppressedProp.GetValue(null)!);

            // 2. Exit code 3010 passes through verbatim AND does NOT restore origin.exe into installDir
            //    even when installDir still exists with a locked file scheduled for reboot deletion.
            InvokeUnwrapping(resetSuppressionMethod, []);
            string installDir3010 = Path.Combine(_tempRoot, "sim-install-3010");
            Directory.CreateDirectory(installDir3010);
            string setupExe3010 = Path.Combine(installDir3010, "Sandvisor-Setup.exe");
            string lockedFile3010 = Path.Combine(installDir3010, "locked.dll");
            File.WriteAllText(setupExe3010, "setup-binary-3010");
            File.WriteAllText(lockedFile3010, "simulated-locked-file");

            Func<string, string, string[], int> rebootWorker = (_, _, _) => 3010;

            int exit3010 = (int)InvokeUnwrapping(
                handoffMethod,
                [installDir3010, setupExe3010, baseTemp, false, false, false, null, null, rebootWorker, captureCleanup])!;
            Assert.Equal(3010, exit3010);
            Assert.True(Directory.Exists(installDir3010));
            Assert.True(File.Exists(lockedFile3010));
            Assert.False(File.Exists(setupExe3010));
            Assert.True((bool)isSuppressedProp.GetValue(null)!);

            // 3. Failure rollback: non-zero worker exit while installDir still exists moves origin.exe back!
            InvokeUnwrapping(resetSuppressionMethod, []);
            string installDirFail = Path.Combine(_tempRoot, "sim-install-fail");
            Directory.CreateDirectory(installDirFail);
            string setupExeFail = Path.Combine(installDirFail, "Sandvisor-Setup.exe");
            File.WriteAllText(setupExeFail, "setup-binary-must-survive");

            Func<string, string, string[], int> failingWorker = (_, _, _) => 1;
            int failExit = (int)InvokeUnwrapping(
                handoffMethod,
                [installDirFail, setupExeFail, baseTemp, false, false, false, null, null, failingWorker, captureCleanup])!;
            Assert.Equal(1, failExit);
            Assert.True(File.Exists(setupExeFail));
            Assert.Equal("setup-binary-must-survive", File.ReadAllText(setupExeFail));

            // 4. ScheduleSelfTempCleanupCore validates prefix, rejects reparse points and '!' paths for cmd.exe,
            //    skips reboot fallback when cmd succeeds, and ONLY falls back to reboot deletion when detached cleaner fails.
            string validCleanupDir = Path.Combine(_tempRoot, $"Sandvisor-Uninstall-{Guid.NewGuid():N}");
            string bangCleanupDir = Path.Combine(_tempRoot, $"Sandvisor-Uninstall-bang!{Guid.NewGuid():N}");
            string invalidPrefixDir = Path.Combine(_tempRoot, "OtherTempDir");
            string junctionTarget = Path.Combine(_tempRoot, "cleanup-junction-target");
            string junctionCleanupDir = Path.Combine(_tempRoot, $"Sandvisor-Uninstall-{Guid.NewGuid():N}");
            Directory.CreateDirectory(validCleanupDir);
            Directory.CreateDirectory(bangCleanupDir);
            Directory.CreateDirectory(invalidPrefixDir);
            Directory.CreateDirectory(junctionTarget);
            TestFsHelpers.CreateNtfsJunction(junctionCleanupDir, junctionTarget);
            _junctionPaths.Add(junctionCleanupDir);

            string[]? passedToDetached = null;
            var rebootScheduled = new List<string>();
            InvokeUnwrapping(
                scheduleCleanupCoreMethod,
                [
                    new[] { validCleanupDir, bangCleanupDir, invalidPrefixDir, junctionCleanupDir },
                    new Func<string[], bool>(dirs =>
                    {
                        passedToDetached = dirs;
                        return true;
                    }),
                    new Action<string>(dir => rebootScheduled.Add(dir)),
                ]);
            Assert.NotNull(passedToDetached);
            Assert.Single(passedToDetached);
            Assert.Equal(Path.GetFullPath(validCleanupDir), passedToDetached[0], StringComparer.OrdinalIgnoreCase);
            Assert.Single(rebootScheduled);
            Assert.Equal(Path.GetFullPath(bangCleanupDir), rebootScheduled[0], StringComparer.OrdinalIgnoreCase);

            rebootScheduled.Clear();
            InvokeUnwrapping(
                scheduleCleanupCoreMethod,
                [
                    new[] { validCleanupDir },
                    new Func<string[], bool>(_ => false),
                    new Action<string>(dir => rebootScheduled.Add(dir)),
                ]);
            Assert.Single(rebootScheduled);
            Assert.Equal(Path.GetFullPath(validCleanupDir), rebootScheduled[0], StringComparer.OrdinalIgnoreCase);

            // 5. SetupDiagnosticLog.SuppressWrites() stops recreating logs\setup.log after clean data-root deletion.
            InvokeUnwrapping(resetSuppressionMethod, []);
            string testLogRoot = Path.Combine(_tempRoot, "diag-log-root");
            InvokeUnwrapping(writeForTestMethod, [testLogRoot, "before-suppress"]);
            Assert.True(File.Exists(Path.Combine(testLogRoot, "logs", "setup.log")));

            InvokeUnwrapping(suppressWritesMethod, []);
            Directory.Delete(testLogRoot, recursive: true);
            InvokeUnwrapping(writeForTestMethod, [testLogRoot, "after-suppress-must-not-write"]);
            Assert.False(Directory.Exists(testLogRoot));

            // 6. CWD reset releases direct handle inside install directory so Directory.Delete succeeds immediately.
            string cwdInstallDir = Path.Combine(_tempRoot, "cwd-lock-install");
            Directory.CreateDirectory(cwdInstallDir);
            Environment.CurrentDirectory = cwdInstallDir;
            bool didReset = (bool)InvokeUnwrapping(resetCwdMethod, [cwdInstallDir, _tempRoot])!;
            Assert.True(didReset);
            Directory.Delete(cwdInstallDir, recursive: true);
            Assert.False(Directory.Exists(cwdInstallDir));

            // 7. Lock directory cleanup removes empty real dir, refuses non-empty dir and NTFS junction.
            string emptyLockDir = Path.Combine(_tempRoot, "lock-empty");
            Directory.CreateDirectory(emptyLockDir);
            Assert.True((bool)InvokeUnwrapping(deleteLockDirMethod, [emptyLockDir])!);
            Assert.False(Directory.Exists(emptyLockDir));

            string nonEmptyLockDir = Path.Combine(_tempRoot, "lock-non-empty");
            Directory.CreateDirectory(nonEmptyLockDir);
            File.WriteAllText(Path.Combine(nonEmptyLockDir, "instance.lock"), "busy");
            Assert.False((bool)InvokeUnwrapping(deleteLockDirMethod, [nonEmptyLockDir])!);
            Assert.True(Directory.Exists(nonEmptyLockDir));

            string junctionLockDir = Path.Combine(_tempRoot, "lock-junction");
            TestFsHelpers.CreateNtfsJunction(junctionLockDir, junctionTarget);
            _junctionPaths.Add(junctionLockDir);
            Assert.False((bool)InvokeUnwrapping(deleteLockDirMethod, [junctionLockDir])!);
            Assert.True(Directory.Exists(junctionLockDir));

            // 8. Lock probe rejects concurrent installer with exit code 4 BEFORE handoff relocates Sandvisor-Setup.exe,
            //    and disposes the probe lock BEFORE invoking the child handoff so the child never deadlocks.
            MethodInfo lockProbeHandoffMethod = programType.GetMethod(
                "RunSynchronousSilentUninstallHandoffWithLockProbe",
                BindingFlags.NonPublic | BindingFlags.Static)!;
            Assert.NotNull(lockProbeHandoffMethod);

            bool handoffCalledWhenLocked = false;
            int busyExit = (int)InvokeUnwrapping(
                lockProbeHandoffMethod,
                [
                    new Func<IDisposable?>(() => null),
                    new Func<int>(() =>
                    {
                        handoffCalledWhenLocked = true;
                        return 0;
                    }),
                ])!;
            Assert.Equal(4, busyExit);
            Assert.False(handoffCalledWhenLocked);

            var probeLock = new TrackingDisposable();
            bool probeWasDisposedBeforeHandoff = false;
            int probeOkExit = (int)InvokeUnwrapping(
                lockProbeHandoffMethod,
                [
                    new Func<IDisposable?>(() => probeLock),
                    new Func<int>(() =>
                    {
                        probeWasDisposedBeforeHandoff = probeLock.Disposed;
                        return 3010;
                    }),
                ])!;
            Assert.Equal(3010, probeOkExit);
            Assert.True(probeWasDisposedBeforeHandoff);
        }
        finally
        {
            Environment.CurrentDirectory = originalCwd;
            InvokeUnwrapping(resetSuppressionMethod, []);
        }
    }

    [Fact]
    public void StrictAllowlistHasUserCreatedSandboxDataAndReparseSafeLocalAppDataCleanupProtectAssetsAndBlockEoP()
    {
        Assembly setupAssembly = SetupAssemblyLoader.LoadSetupAssembly();
        Type installerEngineType = setupAssembly.GetType("Sandvisor.Setup.Engine.InstallerEngine", throwOnError: true)!;
        MethodInfo hasUserDataMethod = installerEngineType.GetMethod(
            "HasUserCreatedSandboxData",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        MethodInfo cleanupLocalAppDataMethod = installerEngineType.GetMethod(
            "CleanupUserLocalAppDataSandvisorDirectory",
            BindingFlags.NonPublic | BindingFlags.Static)!;

        Assert.NotNull(hasUserDataMethod);
        Assert.NotNull(cleanupLocalAppDataMethod);

        bool HasUserData(string root, string expectedDefault, bool requireAdminOwner = false) =>
            (bool)InvokeUnwrapping(hasUserDataMethod, [root, expectedDefault, requireAdminOwner])!;

        string CreateCleanDataRoot(string name)
        {
            string root = Path.Combine(_tempRoot, name);
            string[] allowedDirs = ["base-images", "templates", "sandboxes", "snapshots", "ephemeral", "cache", "activity", "logs"];
            for (int i = 0; i < allowedDirs.Length; i++)
            {
                Directory.CreateDirectory(Path.Combine(root, allowedDirs[i]));
            }

            File.WriteAllText(Path.Combine(root, "logs", "setup.log"), "setup ok");
            File.WriteAllText(Path.Combine(root, "logs", "service.log"), "service ok");
            File.WriteAllText(Path.Combine(root, "logs", "service-20260401.log"), "archived ok");
            File.WriteAllText(Path.Combine(root, "activity", "activity.db"), "clean-db");
            File.WriteAllText(Path.Combine(root, "activity", "activity.db-wal"), "clean-wal");
            File.WriteAllText(Path.Combine(root, "activity", "activity.db-shm"), "clean-shm");
            File.WriteAllText(Path.Combine(root, SandvisorConstants.InstallOwnerSidFileName), "S-1-5-21-1-2-3-1001");
            File.WriteAllText(Path.Combine(root, SandvisorConstants.ServiceVersionFileName), "1.4.0");
            File.WriteAllText(Path.Combine(root, HostPrerequisiteEvaluator.RebootPendingMarkerFileName), "{}");

            var cleanState = new SandvisorStateDocument(
                SchemaVersion: SandvisorConfigStore.CurrentSchemaVersion,
                Settings: new SandvisorGlobalSettings(DataRootPath: root, OnboardingCompleted: false),
                BaseImages: [],
                Templates: [],
                Sandboxes: []);
            File.WriteAllText(
                Path.Combine(root, SandvisorConfigStore.StateFileName),
                JsonSerializer.Serialize(cleanState, SandvisorStateJsonContext.Default.SandvisorStateDocument));
            return root;
        }

        // 1. Clean fresh data root returns false (safe to auto-clean on silent uninstall).
        string cleanRoot = CreateCleanDataRoot("clean-data-root");
        Assert.False(HasUserData(cleanRoot, cleanRoot, requireAdminOwner: false));

        // 1b. Read-only inspection of ModelVaultStore and RulePackManager must lazily avoid creating
        //     credentials\ and detection\ directories so clean uninstall stays green.
        var vaultStore = new ModelVaultStore(cleanRoot);
        var rulePackManager = new RulePackManager(cleanRoot);
        _ = vaultStore.ListModelProfiles("S-1-5-21-1-2-3-1001");
        _ = vaultStore.GetUserAiPreferences("S-1-5-21-1-2-3-1001");
        _ = rulePackManager.ListRulePacks();
        Assert.False(Directory.Exists(vaultStore.CredentialsDirectory));
        Assert.False(Directory.Exists(rulePackManager.DetectionDirectory));
        Assert.False(HasUserData(cleanRoot, cleanRoot, requireAdminOwner: false));

        // 2. Non-elevated ownership fail-safe returns true when requireAdminOwner is enabled.
        if (!ProcessTokenHelper.IsCurrentProcessElevatedAdmin())
        {
            Assert.True(HasUserData(cleanRoot, cleanRoot, requireAdminOwner: true));
        }

        // 3. Every non-allowlisted asset/file/directory MUST return true (preserve!).
        string[] protectedRelativeFiles =
        [
            @"dumps\crash-1234.dmp",
            @"artifacts\extracted.exe",
            @"diagnostics\Sandvisor-Diagnostics.zip",
            "state.json.bak-v3",
            @"cache\winfsp-2.2.26323.msi",
            @"sandboxes\sb1\active.vhdx",
            @"sandboxes\sb1.db",
            @"logs\unexpected.txt",
            @"logs\sub\setup.log",
            @"activity\activity.db.bak-v1",
            @"activity\activity.db.corrupt-20261224-010203",
            @"activity\unexpected.db",
            @"activity\sub\activity.db",
            @"credentials\S-1-5-21-1-2-3-1001.vault.bin",
            @"detection\rule-config.json",
            @"detection\custom\custom-pack.json",
        ];

        for (int i = 0; i < protectedRelativeFiles.Length; i++)
        {
            string caseRoot = CreateCleanDataRoot($"protected-case-{i}");
            string extraFile = Path.Combine(caseRoot, protectedRelativeFiles[i]);
            Directory.CreateDirectory(Path.GetDirectoryName(extraFile)!);
            File.WriteAllText(extraFile, "user-asset");
            Assert.True(
                HasUserData(caseRoot, caseRoot, requireAdminOwner: false),
                $"Expected HasUserCreatedSandboxData to preserve '{protectedRelativeFiles[i]}'.");
        }

        // 4. Corrupt state.json, OnboardingCompleted=true, custom DataRootPath, or reparse point -> true.
        string corruptStateRoot = CreateCleanDataRoot("corrupt-state-root");
        File.WriteAllText(Path.Combine(corruptStateRoot, "state.json"), "{not-valid-json");
        Assert.True(HasUserData(corruptStateRoot, corruptStateRoot, requireAdminOwner: false));

        string onboardedRoot = CreateCleanDataRoot("onboarded-root");
        var onboardedState = new SandvisorStateDocument(
            SchemaVersion: SandvisorConfigStore.CurrentSchemaVersion,
            Settings: new SandvisorGlobalSettings(DataRootPath: onboardedRoot, OnboardingCompleted: true),
            BaseImages: [],
            Templates: [],
            Sandboxes: []);
        File.WriteAllText(
            Path.Combine(onboardedRoot, "state.json"),
            JsonSerializer.Serialize(onboardedState, SandvisorStateJsonContext.Default.SandvisorStateDocument));
        Assert.True(HasUserData(onboardedRoot, onboardedRoot, requireAdminOwner: false));

        string customDataPathRoot = CreateCleanDataRoot("custom-datapath-root");
        Assert.True(HasUserData(customDataPathRoot, @"C:\ProgramData\Sandvisor", requireAdminOwner: false));

        string junctionDataRoot = Path.Combine(_tempRoot, "junction-clean-data-root");
        TestFsHelpers.CreateNtfsJunction(junctionDataRoot, cleanRoot);
        _junctionPaths.Add(junctionDataRoot);
        Assert.True(HasUserData(junctionDataRoot, cleanRoot, requireAdminOwner: false));

        // 5. Reparse-point-safe %LOCALAPPDATA%\Sandvisor cleanup removes logs/, Updates/, toast-icon.png, and empty root.
        string localClean = Path.Combine(_tempRoot, "local-appdata-clean", "Sandvisor");
        Directory.CreateDirectory(Path.Combine(localClean, "logs"));
        Directory.CreateDirectory(Path.Combine(localClean, "Updates"));
        File.WriteAllText(Path.Combine(localClean, "logs", "app.log"), "log");
        File.WriteAllText(Path.Combine(localClean, "Updates", "updater-state.json"), "{}");
        File.WriteAllText(Path.Combine(localClean, "toast-icon.png"), "png");

        InvokeUnwrapping(cleanupLocalAppDataMethod, [localClean]);
        Assert.False(Directory.Exists(localClean));

        // 6. Reparse-point-safe %LOCALAPPDATA%\Sandvisor cleanup refuses NTFS junctions (prevents EoP arbitrary delete).
        string externalTarget = Path.Combine(_tempRoot, "local-appdata-victim");
        Directory.CreateDirectory(externalTarget);
        string victimSentinel = Path.Combine(externalTarget, "important.txt");
        File.WriteAllText(victimSentinel, "must-never-be-deleted");

        string localWithJunction = Path.Combine(_tempRoot, "local-appdata-junction", "Sandvisor");
        Directory.CreateDirectory(localWithJunction);
        string logsJunction = Path.Combine(localWithJunction, "logs");
        TestFsHelpers.CreateNtfsJunction(logsJunction, externalTarget);
        _junctionPaths.Add(logsJunction);
        File.WriteAllText(Path.Combine(localWithJunction, "toast-icon.png"), "png");

        InvokeUnwrapping(cleanupLocalAppDataMethod, [localWithJunction]);
        Assert.False(File.Exists(Path.Combine(localWithJunction, "toast-icon.png")));
        Assert.True(File.Exists(victimSentinel));
        Assert.Equal("must-never-be-deleted", File.ReadAllText(victimSentinel));
        Assert.True(Directory.Exists(localWithJunction));

        // 7. Interactive user & elevated current-user %LOCALAPPDATA%\Sandvisor cleanup MUST run exclusively
        //    under a non-elevated impersonation token (never as SYSTEM or un-impersonated elevated Admin).
        MethodInfo cleanupRemnantsCoreMethod = installerEngineType.GetMethod(
            "CleanupUserLocalAppDataRemnantsCore",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        MethodInfo tryAcquireSelfImpTokenMethod = installerEngineType.GetMethod(
            "TryAcquireCurrentProcessNonElevatedImpersonationToken",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        Assert.NotNull(cleanupRemnantsCoreMethod);
        Assert.NotNull(tryAcquireSelfImpTokenMethod);

        const string SystemSid = "S-1-5-18";
        const string UserASid = "S-1-5-21-100-200-300-1001";
        string fakeUserProfile = Path.Combine(_tempRoot, "fake-interactive-profile");
        string fakeUserSandvisorDir = Path.Combine(fakeUserProfile, "AppData", "Local", "Sandvisor");
        Directory.CreateDirectory(fakeUserSandvisorDir);

        // Case A: SYSTEM + impersonation token available -> cleanup runs strictly INSIDE impersonation callback.
        bool insideImpersonation = false;
        var systemCleanedUnderImpersonation = new List<(string Path, bool Impersonated)>();
        InvokeUnwrapping(
            cleanupRemnantsCoreMethod,
            [
                SystemSid,
                null,
                true,
                UserASid,
                fakeUserProfile,
                new Func<string, Action, bool>((sid, action) =>
                {
                    Assert.Equal(UserASid, sid);
                    insideImpersonation = true;
                    try
                    {
                        action();
                        return true;
                    }
                    finally
                    {
                        insideImpersonation = false;
                    }
                }),
                new Func<Action, bool>(_ => false),
                new Action<string>(dir => systemCleanedUnderImpersonation.Add((dir, insideImpersonation))),
            ]);
        Assert.Single(systemCleanedUnderImpersonation);
        Assert.Equal(fakeUserSandvisorDir, systemCleanedUnderImpersonation[0].Path, StringComparer.OrdinalIgnoreCase);
        Assert.True(systemCleanedUnderImpersonation[0].Impersonated);

        // Case B: SYSTEM + no non-elevated interactive token -> graceful skip, zero privileged touches.
        var skippedTargets = new List<string>();
        InvokeUnwrapping(
            cleanupRemnantsCoreMethod,
            [
                SystemSid,
                null,
                true,
                UserASid,
                fakeUserProfile,
                new Func<string, Action, bool>((_, _) => false),
                new Func<Action, bool>(_ => false),
                new Action<string>(dir => skippedTargets.Add(dir)),
            ]);
        Assert.Empty(skippedTargets);

        // Case C: Same user (currentSid == interactiveSid) + impersonation succeeds -> cleaned ONCE under impersonation.
        var sameUserTargets = new List<string>();
        bool selfImpersonationCalled = false;
        InvokeUnwrapping(
            cleanupRemnantsCoreMethod,
            [
                UserASid,
                Path.Combine(fakeUserProfile, "AppData", "Local"),
                true,
                UserASid,
                fakeUserProfile,
                new Func<string, Action, bool>((_, action) =>
                {
                    action();
                    return true;
                }),
                new Func<Action, bool>(_ =>
                {
                    selfImpersonationCalled = true;
                    return true;
                }),
                new Action<string>(dir => sameUserTargets.Add(dir)),
            ]);
        Assert.Single(sameUserTargets);
        Assert.False(selfImpersonationCalled);

        // Case D: Elevated current user when BOTH interactive & self non-elevated impersonation fail ->
        //         MUST skip cleanly (never fall back to elevated deletion of user-writable %LOCALAPPDATA%).
        var elevatedFallbackTargets = new List<string>();
        InvokeUnwrapping(
            cleanupRemnantsCoreMethod,
            [
                UserASid,
                Path.Combine(fakeUserProfile, "AppData", "Local"),
                true,
                UserASid,
                fakeUserProfile,
                new Func<string, Action, bool>((_, _) => false),
                new Func<Action, bool>(_ => false),
                new Action<string>(dir => elevatedFallbackTargets.Add(dir)),
            ]);
        Assert.Empty(elevatedFallbackTargets);

        // Case E: Non-elevated current user when interactive impersonation unavailable -> cleans own folder directly.
        var nonElevatedSelfTargets = new List<string>();
        InvokeUnwrapping(
            cleanupRemnantsCoreMethod,
            [
                UserASid,
                Path.Combine(fakeUserProfile, "AppData", "Local"),
                false,
                null,
                null,
                new Func<string, Action, bool>((_, _) => false),
                new Func<Action, bool>(_ => false),
                new Action<string>(dir => nonElevatedSelfTargets.Add(dir)),
            ]);
        Assert.Single(nonElevatedSelfTargets);
        Assert.Equal(fakeUserSandvisorDir, nonElevatedSelfTargets[0], StringComparer.OrdinalIgnoreCase);

        // Case F: Live Windows token verification — TryAcquireCurrentProcessNonElevatedImpersonationToken
        //         (including CreateRestrictedToken(LUA_TOKEN) fallback when elevated) yields a usable
        //         non-elevated impersonation handle accepted by WindowsIdentity.RunImpersonated.
        object?[] tokenArgs = [null, null];
        bool acquiredSelfImpToken = (bool)InvokeUnwrapping(tryAcquireSelfImpTokenMethod, tokenArgs)!;
        if (!string.Equals(ProcessTokenHelper.GetCurrentUserSid(), SystemSid, StringComparison.OrdinalIgnoreCase))
        {
            Assert.True(acquiredSelfImpToken);
            using var impToken = Assert.IsType<SafeAccessTokenHandle>(tokenArgs[0]);
            Assert.False(impToken.IsInvalid);
            string? resolvedSid = Assert.IsType<string>(tokenArgs[1]);
            Assert.Equal(ProcessTokenHelper.GetCurrentUserSid(), resolvedSid, StringComparer.OrdinalIgnoreCase);

            bool ranImpersonated = false;
            WindowsIdentity.RunImpersonated(impToken, () =>
            {
                ranImpersonated = true;
            });
            Assert.True(ranImpersonated);
        }
    }

    [Fact]
    public void SetupOptionsParsingStorePreferencePreservationAutoStartHelperHvSocketUnregisterAndWin10ContextMenuShortCircuit()
    {
        Assembly setupAssembly = SetupAssemblyLoader.LoadSetupAssembly();
        Type optionsType = setupAssembly.GetType("Sandvisor.Setup.Engine.SetupOptions", throwOnError: true)!;
        Type installedInfoType = setupAssembly.GetType("Sandvisor.Setup.Engine.InstalledVersionInfo", throwOnError: true)!;
        Type programType = setupAssembly.GetType("Sandvisor.Setup.Program", throwOnError: true)!;

        MethodInfo parseMethod = optionsType.GetMethod("Parse", BindingFlags.Public | BindingFlags.Static)!;
        MethodInfo resolvePrefsMethod = programType.GetMethod(
            "ResolveSilentInstallPreferences",
            BindingFlags.NonPublic | BindingFlags.Static)!;

        // 1. SetupOptions supports /S, /SILENT, /VERYSILENT, --no-autostart, --no-desktop-shortcut, --no-context-menu, --keep-data, --parent-waits.
        foreach (string silentFlag in s_silentFlags)
        {
            object parsed = InvokeUnwrapping(parseMethod, [new[] { silentFlag, "--no-autostart", "--no-desktop-shortcut", "--no-context-menu", "--keep-data", "--parent-waits" }])!;
            Assert.True((bool)optionsType.GetProperty("Silent")!.GetValue(parsed)!);
            Assert.True((bool)optionsType.GetProperty("NoAutoStart")!.GetValue(parsed)!);
            Assert.True((bool)optionsType.GetProperty("NoDesktopShortcut")!.GetValue(parsed)!);
            Assert.True((bool)optionsType.GetProperty("NoContextMenu")!.GetValue(parsed)!);
            Assert.True((bool)optionsType.GetProperty("KeepData")!.GetValue(parsed)!);
            Assert.True((bool)optionsType.GetProperty("ParentWaits")!.GetValue(parsed)!);
        }

        Assert.Throws<ArgumentException>(() => InvokeUnwrapping(parseMethod, [s_mutuallyExclusivePurgeKeepArgs]));

        // 2. Store upgrade preference preservation applies whenever existing.IsInstalled is true (even without --update).
        object existingInstalled = Activator.CreateInstance(installedInfoType, [true, "1.3.0", @"C:\Program Files\Sandvisor", true])!;
        object freshInstall = Activator.CreateInstance(installedInfoType, [false, null, null, false])!;

        object storeUpgradeOpts = InvokeUnwrapping(parseMethod, [s_storeUpgradeSilentArgs])!;
        (bool ctxPreserved, bool desktopPreserved, bool autoStartFlag) =
            ((bool, bool, bool))InvokeUnwrapping(
                resolvePrefsMethod,
                [storeUpgradeOpts, existingInstalled, new Func<bool>(() => false), new Func<bool>(() => false)])!;
        Assert.False(ctxPreserved);
        Assert.False(desktopPreserved);
        Assert.False(autoStartFlag);

        object explicitDisableOpts = InvokeUnwrapping(parseMethod, [s_explicitDisableSilentArgs])!;
        (bool ctxExplicit, bool desktopExplicit, bool autoStartDefault) =
            ((bool, bool, bool))InvokeUnwrapping(
                resolvePrefsMethod,
                [explicitDisableOpts, existingInstalled, new Func<bool>(() => true), new Func<bool>(() => true)])!;
        Assert.False(ctxExplicit);
        Assert.False(desktopExplicit);
        Assert.True(autoStartDefault);

        object freshOpts = InvokeUnwrapping(parseMethod, [s_freshSilentArgs])!;
        (bool ctxFresh, bool desktopFresh, bool autoStartFresh) =
            ((bool, bool, bool))InvokeUnwrapping(
                resolvePrefsMethod,
                [freshOpts, freshInstall, new Func<bool>(() => false), new Func<bool>(() => false)])!;
        Assert.True(ctxFresh);
        Assert.True(desktopFresh);
        Assert.True(autoStartFresh);

        // 3. AutoStartRegistryHelper reads/writes/migrates strictly within isolated HKCU test keys,
        //    preserves legacy HKLM when userRootHive is null or HKCU write fails, and honors StartupApproved\Run.
        string fakeUserRunPath = $@"{_testRegistryBasePath}\UserRun";
        string fakeUserStartupApprovedPath = $@"{_testRegistryBasePath}\StartupApprovedRun";
        string fakeMachineRunPath = $@"{_testRegistryBasePath}\LegacyMachineRun";
        string fakeMachineStartupApprovedPath = $@"{_testRegistryBasePath}\LegacyMachineStartupApprovedRun";
        const string InstallDirV1 = @"C:\Program Files\Sandvisor";
        const string InstallDirV2 = @"D:\Apps\Sandvisor";

        Assert.False(AutoStartRegistryHelper.IsEnabled(Registry.CurrentUser, fakeUserRunPath, fakeUserStartupApprovedPath));
        AutoStartRegistryHelper.SetEnabled(true, InstallDirV1, Registry.CurrentUser, fakeUserRunPath, fakeUserStartupApprovedPath);
        Assert.True(AutoStartRegistryHelper.IsEnabled(Registry.CurrentUser, fakeUserRunPath, fakeUserStartupApprovedPath));
        Assert.Equal(AutoStartRegistryHelper.BuildRunCommand(InstallDirV1), AutoStartRegistryHelper.TryGetCommand(Registry.CurrentUser, fakeUserRunPath));

        // Task Manager / Startup Apps disabled byte (odd first byte = 0x03) reports IsEnabled == false;
        // enabled byte (even = 0x02) reports true; re-enabling clears StartupApproved; Remove clears both.
        using (RegistryKey approvedKey = Registry.CurrentUser.CreateSubKey(fakeUserStartupApprovedPath, writable: true)!)
        {
            approvedKey.SetValue(AutoStartRegistryHelper.ValueName, s_startupApprovedDisabledBytes, RegistryValueKind.Binary);
        }

        Assert.False(AutoStartRegistryHelper.IsEnabled(Registry.CurrentUser, fakeUserRunPath, fakeUserStartupApprovedPath));

        // Upgrade when HKCU Run entry is disabled in Task Manager refreshes installDir without overriding the disabled flag.
        AutoStartRegistryHelper.MigrateOrConfigureForUser(
            InstallDirV2,
            isExistingInstall: true,
            enableAutoStartOnFreshInstall: false,
            userRootHive: Registry.CurrentUser,
            userRunKeyPath: fakeUserRunPath,
            machineRootHive: Registry.CurrentUser,
            machineRunKeyPath: fakeMachineRunPath,
            userStartupApprovedRunKeyPath: fakeUserStartupApprovedPath);
        Assert.Equal(AutoStartRegistryHelper.BuildRunCommand(InstallDirV2), AutoStartRegistryHelper.TryGetCommand(Registry.CurrentUser, fakeUserRunPath));
        Assert.False(AutoStartRegistryHelper.IsEnabled(Registry.CurrentUser, fakeUserRunPath, fakeUserStartupApprovedPath));

        using (RegistryKey approvedKey = Registry.CurrentUser.CreateSubKey(fakeUserStartupApprovedPath, writable: true)!)
        {
            approvedKey.SetValue(AutoStartRegistryHelper.ValueName, s_startupApprovedEnabledBytes, RegistryValueKind.Binary);
        }

        Assert.True(AutoStartRegistryHelper.IsEnabled(Registry.CurrentUser, fakeUserRunPath, fakeUserStartupApprovedPath));

        using (RegistryKey approvedKey = Registry.CurrentUser.CreateSubKey(fakeUserStartupApprovedPath, writable: true)!)
        {
            approvedKey.SetValue(AutoStartRegistryHelper.ValueName, s_startupApprovedDisabledBytes, RegistryValueKind.Binary);
        }

        AutoStartRegistryHelper.SetEnabled(true, InstallDirV1, Registry.CurrentUser, fakeUserRunPath, fakeUserStartupApprovedPath);
        Assert.True(AutoStartRegistryHelper.IsEnabled(Registry.CurrentUser, fakeUserRunPath, fakeUserStartupApprovedPath));
        using (RegistryKey? clearedApprovedKey = Registry.CurrentUser.OpenSubKey(fakeUserStartupApprovedPath, writable: false))
        {
            Assert.Null(clearedApprovedKey?.GetValue(AutoStartRegistryHelper.ValueName));
        }

        using (RegistryKey approvedKey = Registry.CurrentUser.CreateSubKey(fakeUserStartupApprovedPath, writable: true)!)
        {
            approvedKey.SetValue(AutoStartRegistryHelper.ValueName, s_startupApprovedDisabledBytes, RegistryValueKind.Binary);
        }

        AutoStartRegistryHelper.Remove(Registry.CurrentUser, fakeUserRunPath, fakeUserStartupApprovedPath);
        Assert.False(AutoStartRegistryHelper.IsEnabled(Registry.CurrentUser, fakeUserRunPath, fakeUserStartupApprovedPath));
        using (RegistryKey? removedApprovedKey = Registry.CurrentUser.OpenSubKey(fakeUserStartupApprovedPath, writable: false))
        {
            Assert.Null(removedApprovedKey?.GetValue(AutoStartRegistryHelper.ValueName));
        }

        // Session 0 upgrade (userRootHive == null): preserve legacy HKLM entry and update its path to InstallDirV2.
        AutoStartRegistryHelper.SetEnabled(true, InstallDirV1, Registry.CurrentUser, fakeMachineRunPath);
        AutoStartRegistryHelper.MigrateOrConfigureForUser(
            InstallDirV2,
            isExistingInstall: true,
            enableAutoStartOnFreshInstall: false,
            userRootHive: null,
            userRunKeyPath: fakeUserRunPath,
            machineRootHive: Registry.CurrentUser,
            machineRunKeyPath: fakeMachineRunPath,
            userStartupApprovedRunKeyPath: fakeUserStartupApprovedPath);
        Assert.Equal(AutoStartRegistryHelper.BuildRunCommand(InstallDirV2), AutoStartRegistryHelper.TryGetCommand(Registry.CurrentUser, fakeMachineRunPath));

        // If writing HKCU throws (e.g. read-only user hive), legacy HKLM entry MUST remain intact!
        using (RegistryKey? readOnlyUserBase = Registry.CurrentUser.OpenSubKey(_testRegistryBasePath, writable: false))
        {
            Assert.NotNull(readOnlyUserBase);
            Assert.Throws<UnauthorizedAccessException>(() =>
                AutoStartRegistryHelper.MigrateOrConfigureForUser(
                    InstallDirV1,
                    isExistingInstall: true,
                    enableAutoStartOnFreshInstall: false,
                    userRootHive: readOnlyUserBase,
                    userRunKeyPath: "UserRunReadOnlyFail",
                    machineRootHive: Registry.CurrentUser,
                    machineRunKeyPath: fakeMachineRunPath));
        }

        Assert.Equal(AutoStartRegistryHelper.BuildRunCommand(InstallDirV2), AutoStartRegistryHelper.TryGetCommand(Registry.CurrentUser, fakeMachineRunPath));

        // Upgrade migration when legacy HKLM entry was disabled in HKLM StartupApproved\Run:
        // removes legacy HKLM Run + StartupApproved WITHOUT re-enabling auto-start in HKCU.
        AutoStartRegistryHelper.Remove(Registry.CurrentUser, fakeUserRunPath, fakeUserStartupApprovedPath);
        AutoStartRegistryHelper.SetEnabled(true, InstallDirV1, Registry.CurrentUser, fakeMachineRunPath, fakeMachineStartupApprovedPath);
        using (RegistryKey machineApprovedKey = Registry.CurrentUser.CreateSubKey(fakeMachineStartupApprovedPath, writable: true)!)
        {
            machineApprovedKey.SetValue(AutoStartRegistryHelper.ValueName, s_startupApprovedDisabledBytes, RegistryValueKind.Binary);
        }

        Assert.False(AutoStartRegistryHelper.IsEnabled(Registry.CurrentUser, fakeMachineRunPath, fakeMachineStartupApprovedPath));
        AutoStartRegistryHelper.MigrateOrConfigureForUser(
            InstallDirV2,
            isExistingInstall: true,
            enableAutoStartOnFreshInstall: true,
            userRootHive: Registry.CurrentUser,
            userRunKeyPath: fakeUserRunPath,
            machineRootHive: Registry.CurrentUser,
            machineRunKeyPath: fakeMachineRunPath,
            userStartupApprovedRunKeyPath: fakeUserStartupApprovedPath,
            machineStartupApprovedRunKeyPath: fakeMachineStartupApprovedPath);
        Assert.False(AutoStartRegistryHelper.IsEnabled(Registry.CurrentUser, fakeUserRunPath, fakeUserStartupApprovedPath));
        Assert.Null(AutoStartRegistryHelper.TryGetCommand(Registry.CurrentUser, fakeUserRunPath));
        Assert.Null(AutoStartRegistryHelper.TryGetCommand(Registry.CurrentUser, fakeMachineRunPath));
        using (RegistryKey? clearedMachineApproved = Registry.CurrentUser.OpenSubKey(fakeMachineStartupApprovedPath, writable: false))
        {
            Assert.Null(clearedMachineApproved?.GetValue(AutoStartRegistryHelper.ValueName));
        }

        // Successful legacy HKLM migration writes HKCU first and then removes legacy HKLM entry.
        AutoStartRegistryHelper.SetEnabled(true, InstallDirV1, Registry.CurrentUser, fakeMachineRunPath, fakeMachineStartupApprovedPath);
        AutoStartRegistryHelper.MigrateOrConfigureForUser(
            InstallDirV2,
            isExistingInstall: true,
            enableAutoStartOnFreshInstall: false,
            userRootHive: Registry.CurrentUser,
            userRunKeyPath: fakeUserRunPath,
            machineRootHive: Registry.CurrentUser,
            machineRunKeyPath: fakeMachineRunPath,
            userStartupApprovedRunKeyPath: fakeUserStartupApprovedPath,
            machineStartupApprovedRunKeyPath: fakeMachineStartupApprovedPath);
        Assert.False(AutoStartRegistryHelper.IsEnabled(Registry.CurrentUser, fakeMachineRunPath, fakeMachineStartupApprovedPath));
        Assert.Equal(AutoStartRegistryHelper.BuildRunCommand(InstallDirV2), AutoStartRegistryHelper.TryGetCommand(Registry.CurrentUser, fakeUserRunPath));

        // Fresh install with --no-autostart does not create user Run value.
        AutoStartRegistryHelper.Remove(Registry.CurrentUser, fakeUserRunPath, fakeUserStartupApprovedPath);
        AutoStartRegistryHelper.MigrateOrConfigureForUser(
            InstallDirV1,
            isExistingInstall: false,
            enableAutoStartOnFreshInstall: false,
            userRootHive: Registry.CurrentUser,
            userRunKeyPath: fakeUserRunPath,
            machineRootHive: Registry.CurrentUser,
            machineRunKeyPath: fakeMachineRunPath,
            userStartupApprovedRunKeyPath: fakeUserStartupApprovedPath);
        Assert.False(AutoStartRegistryHelper.IsEnabled(Registry.CurrentUser, fakeUserRunPath, fakeUserStartupApprovedPath));

        // 4. HvSocket.UnregisterGuestCommunicationService removes only targeted GUIDs and preserves Plan9ServiceId.
        string fakeHvSocketBase = $@"{_testRegistryBasePath}\GuestCommunicationServices";
        Guid[] allGuids =
        [
            SandvisorConstants.ControlChannelServiceId,
            SandvisorConstants.RdpTunnelServiceId,
            SandvisorConstants.VpnTunnelServiceId,
            SandvisorConstants.Plan9ServiceId,
        ];
        for (int i = 0; i < allGuids.Length; i++)
        {
            using RegistryKey created = Registry.CurrentUser.CreateSubKey(
                $@"{fakeHvSocketBase}\{allGuids[i].ToString("D").ToUpperInvariant()}",
                writable: true)!;
            created.SetValue("ElementName", $"svc-{i}", RegistryValueKind.String);
        }

        HvSocket.UnregisterGuestCommunicationService(Registry.CurrentUser, fakeHvSocketBase, SandvisorConstants.ControlChannelServiceId);
        HvSocket.UnregisterGuestCommunicationService(Registry.CurrentUser, fakeHvSocketBase, SandvisorConstants.RdpTunnelServiceId);
        HvSocket.UnregisterGuestCommunicationService(Registry.CurrentUser, fakeHvSocketBase, SandvisorConstants.VpnTunnelServiceId);

        Assert.Null(Registry.CurrentUser.OpenSubKey($@"{fakeHvSocketBase}\{SandvisorConstants.ControlChannelServiceId.ToString("D").ToUpperInvariant()}"));
        Assert.Null(Registry.CurrentUser.OpenSubKey($@"{fakeHvSocketBase}\{SandvisorConstants.RdpTunnelServiceId.ToString("D").ToUpperInvariant()}"));
        Assert.Null(Registry.CurrentUser.OpenSubKey($@"{fakeHvSocketBase}\{SandvisorConstants.VpnTunnelServiceId.ToString("D").ToUpperInvariant()}"));
        using RegistryKey? plan9Key = Registry.CurrentUser.OpenSubKey($@"{fakeHvSocketBase}\{SandvisorConstants.Plan9ServiceId.ToString("D").ToUpperInvariant()}");
        Assert.NotNull(plan9Key);

        // 5. Win10 ModernContextMenuRegistrar short-circuit skips PowerShell, refuses Install, and cleans legacy keys on Uninstall.
        string fakeWin10Packages = $@"{_testRegistryBasePath}\Win10Packages";
        string fakeWin10Classes = $@"{_testRegistryBasePath}\Win10Classes";
        using (RegistryKey legacyKey = Registry.CurrentUser.CreateSubKey($@"{fakeWin10Classes}\*\shell\Sandvisor", writable: true)!)
        {
            legacyKey.SetValue(string.Empty, "legacy");
        }

        Assert.False(ModernContextMenuRegistrar.CanRegisterInDirectoryCore(_tempRoot, isSupportedOs: false));
        var win10Registrar = new ModernContextMenuRegistrar(
            Registry.CurrentUser,
            fakeWin10Packages,
            fakeWin10Classes,
            isSupportedOs: false);
        Assert.False(win10Registrar.IsInstalled());
        (bool win10InstallOk, string? win10InstallErr) = win10Registrar.Install(_tempRoot);
        Assert.False(win10InstallOk);
        Assert.Equal(ModernContextMenuRegistrar.UnsupportedOsError, win10InstallErr);
        Assert.Null(Registry.CurrentUser.OpenSubKey($@"{fakeWin10Classes}\*\shell\Sandvisor"));

        using (RegistryKey legacyKey2 = Registry.CurrentUser.CreateSubKey($@"{fakeWin10Classes}\Directory\shell\Sandvisor", writable: true)!)
        {
            legacyKey2.SetValue(string.Empty, "legacy2");
        }

        (bool win10UninstallOk, string? win10UninstallErr) = win10Registrar.Uninstall(allUsers: true);
        Assert.True(win10UninstallOk);
        Assert.Null(win10UninstallErr);
        Assert.Null(Registry.CurrentUser.OpenSubKey($@"{fakeWin10Classes}\Directory\shell\Sandvisor"));

        // 6. InstallerEngine.SyncShellLanguagePreferenceFromState backfills HKCU from state.json (respecting per-user overrides) and rejects junctions.
        Type installerEngineType = setupAssembly.GetType("Sandvisor.Setup.Engine.InstallerEngine", throwOnError: true)!;
        MethodInfo syncShellLanguageMethod = installerEngineType.GetMethod(
            "SyncShellLanguagePreferenceFromState",
            BindingFlags.NonPublic | BindingFlags.Static,
            binder: null,
            types: [typeof(RegistryKey), typeof(string), typeof(string), typeof(string)],
            modifiers: null)!;
        Assert.NotNull(syncShellLanguageMethod);

        string fakeShellLangKeyPath = $@"{_testRegistryBasePath}\ShellLanguageBackfill";
        string emptyStateDir = Path.Combine(_tempRoot, "shell-lang-missing");
        Directory.CreateDirectory(emptyStateDir);
        Assert.False((bool)InvokeUnwrapping(syncShellLanguageMethod, [Registry.CurrentUser, emptyStateDir, fakeShellLangKeyPath, null])!);
        Assert.Null(ShellLanguageRegistryHelper.TryReadConfiguredLanguage(Registry.CurrentUser, fakeShellLangKeyPath));

        string validStateDir = Path.Combine(_tempRoot, "shell-lang-valid");
        Directory.CreateDirectory(validStateDir);
        const string UserOverrideSid = "S-1-5-21-1000000001-2000000002-3000000003-1077";
        var localizedState = new SandvisorStateDocument(
            SchemaVersion: SandvisorConfigStore.CurrentSchemaVersion,
            Settings: new SandvisorGlobalSettings(DataRootPath: validStateDir, UiLanguage: "ja-JP", ModernContextMenuInstalled: true),
            BaseImages: [],
            Templates: [],
            Sandboxes: [],
            UserSettings: new Dictionary<string, UserSettingsOverride>(StringComparer.OrdinalIgnoreCase)
            {
                [UserOverrideSid] = new UserSettingsOverride(UiLanguage: "zh-CN", ModernContextMenuInstalled: false),
            });
        File.WriteAllText(
            Path.Combine(validStateDir, SandvisorConfigStore.StateFileName),
            JsonSerializer.Serialize(localizedState, SandvisorStateJsonContext.Default.SandvisorStateDocument));

        Assert.True((bool)InvokeUnwrapping(syncShellLanguageMethod, [Registry.CurrentUser, validStateDir, fakeShellLangKeyPath, null])!);
        Assert.Equal("ja-JP", ShellLanguageRegistryHelper.TryReadConfiguredLanguage(Registry.CurrentUser, fakeShellLangKeyPath));

        // Per-user override wins when targetUserSid matches UserSettings.
        Assert.True((bool)InvokeUnwrapping(syncShellLanguageMethod, [Registry.CurrentUser, validStateDir, fakeShellLangKeyPath, UserOverrideSid])!);
        Assert.Equal("zh-CN", ShellLanguageRegistryHelper.TryReadConfiguredLanguage(Registry.CurrentUser, fakeShellLangKeyPath));

        MethodInfo readMenuPrefMethod = installerEngineType.GetMethod(
            "ReadPersistedContextMenuPreference",
            BindingFlags.NonPublic | BindingFlags.Static,
            binder: null,
            types: [typeof(IReadOnlyList<string>), typeof(string)],
            modifiers: null)!;
        Assert.NotNull(readMenuPrefMethod);
        Assert.False((bool)InvokeUnwrapping(readMenuPrefMethod, [new[] { validStateDir }, UserOverrideSid])!);
        Assert.True((bool)InvokeUnwrapping(readMenuPrefMethod, [new[] { validStateDir }, "S-1-5-21-1000000001-2000000002-3000000003-1099"])!);

        string corruptLangStateDir = Path.Combine(_tempRoot, "shell-lang-corrupt");
        Directory.CreateDirectory(corruptLangStateDir);
        File.WriteAllText(Path.Combine(corruptLangStateDir, SandvisorConfigStore.StateFileName), "{corrupt-json");
        Assert.False((bool)InvokeUnwrapping(syncShellLanguageMethod, [Registry.CurrentUser, corruptLangStateDir, fakeShellLangKeyPath, null])!);
        Assert.Equal("zh-CN", ShellLanguageRegistryHelper.TryReadConfiguredLanguage(Registry.CurrentUser, fakeShellLangKeyPath));

        string junctionStateDir = Path.Combine(_tempRoot, "shell-lang-junction");
        TestFsHelpers.CreateNtfsJunction(junctionStateDir, validStateDir);
        _junctionPaths.Add(junctionStateDir);
        ShellLanguageRegistryHelper.Remove(Registry.CurrentUser, fakeShellLangKeyPath);
        Assert.False((bool)InvokeUnwrapping(syncShellLanguageMethod, [Registry.CurrentUser, junctionStateDir, fakeShellLangKeyPath, null])!);
        Assert.Null(ShellLanguageRegistryHelper.TryReadConfiguredLanguage(Registry.CurrentUser, fakeShellLangKeyPath));

        // 7. Upgrade from legacy v1.5.0 root ShellExt & sandvisor-cli.exe layout cleanly migrates to
        //    ShellExt\ + sandvisor.exe (removing obsolete sandvisor-cli.exe), passes ACL hardening, and rolls back atomically.
        MethodInfo backupMethod = installerEngineType.GetMethod(
            "BackupExistingBinaries",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        MethodInfo deployMethod = installerEngineType.GetMethod(
            "DeployStagedFiles",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        MethodInfo rollbackFilesMethod = installerEngineType.GetMethod(
            "RollbackFiles",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        MethodInfo resolveContextMenuCliMethod = installerEngineType.GetMethod(
            "ResolveContextMenuCliPath",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        MethodInfo registerAppPathsMethod = installerEngineType.GetMethod(
            "RegisterAppPaths",
            BindingFlags.NonPublic | BindingFlags.Static,
            binder: null,
            types: [typeof(string), typeof(RegistryKey), typeof(string)],
            modifiers: null)!;
        MethodInfo unregisterAppPathsMethod = installerEngineType.GetMethod(
            "UnregisterAppPaths",
            BindingFlags.NonPublic | BindingFlags.Static,
            binder: null,
            types: [typeof(RegistryKey), typeof(string)],
            modifiers: null)!;
        Assert.NotNull(backupMethod);
        Assert.NotNull(deployMethod);
        Assert.NotNull(rollbackFilesMethod);
        Assert.NotNull(resolveContextMenuCliMethod);
        Assert.NotNull(registerAppPathsMethod);
        Assert.NotNull(unregisterAppPathsMethod);

        string legacyInstallDir = Path.Combine(_tempRoot, "upgrade-legacy-install");
        string stagingDir = Path.Combine(_tempRoot, "upgrade-staging");
        string rollbackDir = Path.Combine(_tempRoot, "upgrade-rollback");
        Directory.CreateDirectory(legacyInstallDir);
        Directory.CreateDirectory(Path.Combine(stagingDir, ModernContextMenuRegistrar.ShellExtDirectoryName));
        Directory.CreateDirectory(rollbackDir);

        string oldRootApp = Path.Combine(legacyInstallDir, "Sandvisor.App.exe");
        string oldRootLegacyCli = Path.Combine(legacyInstallDir, "sandvisor-cli.exe");
        string newRootCanonicalCli = Path.Combine(legacyInstallDir, "sandvisor.exe");
        string oldRootDll = Path.Combine(legacyInstallDir, ModernContextMenuRegistrar.ShellExtDllFileName);
        string oldRootMsix = Path.Combine(legacyInstallDir, ModernContextMenuRegistrar.MsixFileName);
        File.WriteAllText(oldRootApp, "app-v1.5.0");
        File.WriteAllText(oldRootLegacyCli, "cli-v1.5.0");
        File.WriteAllText(oldRootDll, "dll-v1.5.0");
        File.WriteAllText(oldRootMsix, "msix-v1.5.0");

        // Cross-release uninstall migration: newer Setup uninstalling v1.5.0 resolves legacy sandvisor-cli.exe
        // only when install == false (install == true strictly requires canonical sandvisor.exe).
        Assert.Null(InvokeUnwrapping(resolveContextMenuCliMethod, [legacyInstallDir, true]));
        Assert.Equal(oldRootLegacyCli, InvokeUnwrapping(resolveContextMenuCliMethod, [legacyInstallDir, false]));

        string newRelApp = "Sandvisor.App.exe";
        string newRelCli = "sandvisor.exe";
        string newRelDll = Path.Combine(ModernContextMenuRegistrar.ShellExtDirectoryName, ModernContextMenuRegistrar.ShellExtDllFileName);
        string newRelMsix = Path.Combine(ModernContextMenuRegistrar.ShellExtDirectoryName, ModernContextMenuRegistrar.MsixFileName);
        File.WriteAllText(Path.Combine(stagingDir, newRelApp), "app-v1.8.0");
        File.WriteAllText(Path.Combine(stagingDir, newRelCli), "cli-v1.8.0");
        File.WriteAllText(Path.Combine(stagingDir, newRelDll), "dll-v1.8.0");
        File.WriteAllText(Path.Combine(stagingDir, newRelMsix), "msix-v1.8.0");

        IReadOnlyList<string> stagedRelPaths = [newRelApp, newRelCli, newRelDll, newRelMsix];
        var backedUpPaths = new List<string>();
        var deployedPaths = new List<string>();

        _ = InvokeUnwrapping(backupMethod, [legacyInstallDir, rollbackDir, stagedRelPaths, backedUpPaths]);
        _ = InvokeUnwrapping(deployMethod, [stagingDir, legacyInstallDir, stagedRelPaths, deployedPaths]);

        Assert.False(File.Exists(oldRootDll));
        Assert.False(File.Exists(oldRootMsix));
        Assert.False(File.Exists(oldRootLegacyCli));
        Assert.Equal("app-v1.8.0", File.ReadAllText(oldRootApp));
        Assert.Equal("cli-v1.8.0", File.ReadAllText(newRootCanonicalCli));
        Assert.Equal("dll-v1.8.0", File.ReadAllText(Path.Combine(legacyInstallDir, newRelDll)));
        Assert.Equal("msix-v1.8.0", File.ReadAllText(Path.Combine(legacyInstallDir, newRelMsix)));
        Assert.Equal(newRootCanonicalCli, InvokeUnwrapping(resolveContextMenuCliMethod, [legacyInstallDir, true]));
        Assert.Equal(newRootCanonicalCli, InvokeUnwrapping(resolveContextMenuCliMethod, [legacyInstallDir, false]));

        _hardenedDirectories.Add(legacyInstallDir);
        DirectoryAclHelper.HardenInstallDirectoryAcl(legacyInstallDir);

        bool rolledBack = (bool)InvokeUnwrapping(rollbackFilesMethod, [legacyInstallDir, rollbackDir, deployedPaths, backedUpPaths])!;
        Assert.True(rolledBack);
        Assert.Equal("app-v1.5.0", File.ReadAllText(oldRootApp));
        Assert.False(File.Exists(newRootCanonicalCli));
        Assert.Equal("cli-v1.5.0", File.ReadAllText(oldRootLegacyCli));
        Assert.Equal("dll-v1.5.0", File.ReadAllText(oldRootDll));
        Assert.Equal("msix-v1.5.0", File.ReadAllText(oldRootMsix));
        Assert.False(Directory.Exists(Path.Combine(legacyInstallDir, ModernContextMenuRegistrar.ShellExtDirectoryName)));

        // 8. Upgrade from v1.6/v1.7 (both sandvisor.exe and NTFS-hardlinked sandvisor-cli.exe present)
        //    removes sandvisor-cli.exe cleanly, and atomic rollback restores the original hardlinked pair intact.
        string vNextInstallDir = Path.Combine(_tempRoot, "upgrade-vnext-install");
        string vNextStageV2 = Path.Combine(_tempRoot, "upgrade-vnext-stage-v2");
        string vNextRollbackDir = Path.Combine(_tempRoot, "upgrade-vnext-rollback");
        Directory.CreateDirectory(vNextInstallDir);
        Directory.CreateDirectory(vNextStageV2);
        Directory.CreateDirectory(vNextRollbackDir);

        string vNextCanonical = Path.Combine(vNextInstallDir, newRelCli);
        string vNextAlias = Path.Combine(vNextInstallDir, "sandvisor-cli.exe");
        File.WriteAllText(vNextCanonical, "cli-v1.7");
        TestFsHelpers.CreateNtfsHardLink(vNextAlias, vNextCanonical);
        AssertSameNtfsHardLinkIdentity(vNextCanonical, vNextAlias);

        File.WriteAllText(Path.Combine(vNextStageV2, newRelCli), "cli-v1.8");

        var vNextBackedUp = new List<string>();
        var vNextDeployed = new List<string>();
        _ = InvokeUnwrapping(backupMethod, [vNextInstallDir, vNextRollbackDir, (IReadOnlyList<string>)[newRelCli], vNextBackedUp]);
        _ = InvokeUnwrapping(deployMethod, [vNextStageV2, vNextInstallDir, (IReadOnlyList<string>)[newRelCli], vNextDeployed]);
        Assert.Equal("cli-v1.8", File.ReadAllText(vNextCanonical));
        Assert.False(File.Exists(vNextAlias));

        Assert.True((bool)InvokeUnwrapping(rollbackFilesMethod, [vNextInstallDir, vNextRollbackDir, vNextDeployed, vNextBackedUp])!);
        Assert.Equal("cli-v1.7", File.ReadAllText(vNextCanonical));
        Assert.Equal("cli-v1.7", File.ReadAllText(vNextAlias));
        AssertSameNtfsHardLinkIdentity(vNextCanonical, vNextAlias);

        // 9. RegisterAppPaths registers sandvisor.exe and Sandvisor.App.exe while removing any stale
        //    App Paths\sandvisor-cli.exe entry from prior installations; UnregisterAppPaths removes all three.
        string fakeAppPathsBase = $@"{_testRegistryBasePath}\AppPaths";
        using (RegistryKey staleLegacyKey = Registry.CurrentUser.CreateSubKey($@"{fakeAppPathsBase}\sandvisor-cli.exe", writable: true))
        {
            staleLegacyKey.SetValue(string.Empty, Path.Combine(vNextInstallDir, "sandvisor-cli.exe"), RegistryValueKind.String);
            staleLegacyKey.SetValue("Path", vNextInstallDir, RegistryValueKind.String);
        }

        _ = InvokeUnwrapping(registerAppPathsMethod, [vNextInstallDir, Registry.CurrentUser, fakeAppPathsBase]);
        using (RegistryKey? canonicalAppPathKey = Registry.CurrentUser.OpenSubKey($@"{fakeAppPathsBase}\sandvisor.exe", writable: false))
        {
            Assert.NotNull(canonicalAppPathKey);
            Assert.Equal(Path.Combine(vNextInstallDir, "sandvisor.exe"), canonicalAppPathKey!.GetValue(string.Empty));
            Assert.Equal(vNextInstallDir, canonicalAppPathKey.GetValue("Path"));
        }

        using (RegistryKey? desktopAppPathKey = Registry.CurrentUser.OpenSubKey($@"{fakeAppPathsBase}\Sandvisor.App.exe", writable: false))
        {
            Assert.NotNull(desktopAppPathKey);
            Assert.Equal(Path.Combine(vNextInstallDir, "Sandvisor.App.exe"), desktopAppPathKey!.GetValue(string.Empty));
            Assert.Equal(vNextInstallDir, desktopAppPathKey.GetValue("Path"));
        }

        using (RegistryKey? removedLegacyKey = Registry.CurrentUser.OpenSubKey($@"{fakeAppPathsBase}\sandvisor-cli.exe", writable: false))
        {
            Assert.Null(removedLegacyKey);
        }

        using (RegistryKey reseededLegacyKey = Registry.CurrentUser.CreateSubKey($@"{fakeAppPathsBase}\sandvisor-cli.exe", writable: true))
        {
            reseededLegacyKey.SetValue(string.Empty, Path.Combine(vNextInstallDir, "sandvisor-cli.exe"), RegistryValueKind.String);
        }

        _ = InvokeUnwrapping(unregisterAppPathsMethod, [Registry.CurrentUser, fakeAppPathsBase]);
        using (RegistryKey? removedCanonicalKey = Registry.CurrentUser.OpenSubKey($@"{fakeAppPathsBase}\sandvisor.exe", writable: false))
        {
            Assert.Null(removedCanonicalKey);
        }

        using (RegistryKey? removedAfterUninstallLegacyKey = Registry.CurrentUser.OpenSubKey($@"{fakeAppPathsBase}\sandvisor-cli.exe", writable: false))
        {
            Assert.Null(removedAfterUninstallLegacyKey);
        }

        using (RegistryKey? removedDesktopAppKey = Registry.CurrentUser.OpenSubKey($@"{fakeAppPathsBase}\Sandvisor.App.exe", writable: false))
        {
            Assert.Null(removedDesktopAppKey);
        }
    }

    private static void AssertSameNtfsHardLinkIdentity(string firstPath, string secondPath)
    {
        using SafeFileHandle firstHandle = File.OpenHandle(firstPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using SafeFileHandle secondHandle = File.OpenHandle(secondPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        Assert.True(Kernel32.GetFileInformationByHandle(firstHandle, out BY_HANDLE_FILE_INFORMATION firstInfo));
        Assert.True(Kernel32.GetFileInformationByHandle(secondHandle, out BY_HANDLE_FILE_INFORMATION secondInfo));
        Assert.Equal(firstInfo.dwVolumeSerialNumber, secondInfo.dwVolumeSerialNumber);
        Assert.Equal(firstInfo.nFileIndexHigh, secondInfo.nFileIndexHigh);
        Assert.Equal(firstInfo.nFileIndexLow, secondInfo.nFileIndexLow);
        Assert.True(firstInfo.nNumberOfLinks >= 2, $"Expected hardlink count >= 2, got {firstInfo.nNumberOfLinks}.");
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

        try
        {
            Registry.CurrentUser.DeleteSubKeyTree(_testRegistryBasePath, throwOnMissingSubKey: false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Best-effort isolated test registry cleanup.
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

        IpcRequest? request = await IpcFraming.ReceiveAsync(
            serverPipe,
            SandvisorIpcJsonContext.Default.IpcRequest,
            cancellationToken).ConfigureAwait(false);
        Assert.NotNull(request);

        TokenImpersonationLevel impersonationLevel = TokenImpersonationLevel.None;
        serverPipe.RunAsClient(() =>
        {
            using WindowsIdentity? impersonated = WindowsIdentity.GetCurrent(ifImpersonating: true);
            if (impersonated is not null)
            {
                impersonationLevel = impersonated.ImpersonationLevel;
            }
        });

        IpcResponse response = handler(request, impersonationLevel);
        await IpcFraming.SendAsync(
            serverPipe,
            response,
            SandvisorIpcJsonContext.Default.IpcResponse,
            cancellationToken).ConfigureAwait(false);
        await serverPipe.FlushAsync(cancellationToken).ConfigureAwait(false);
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

    [Fact]
    public void HostPrerequisiteEvaluatorClassifiesProfilesRebootMarkerAndSilentExitCodes()
    {
        Assembly setupAssembly = SetupAssemblyLoader.LoadSetupAssembly();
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

        // 7. Low or unavailable install disk space (< 500 MB or query failure) -> InstallBlocker, silent exit code 6;
        //    architecture blocker takes precedence (exit code 3) when both fail.
        FakeHostPrerequisiteProbe lowDiskProbe = FakeHostPrerequisiteProbe.CreateLowInstallDisk();
        HostPrerequisiteReport lowDiskReport = HostPrerequisiteEvaluator.Evaluate(
            dataRootPath: _tempRoot,
            installDirectory: _tempRoot,
            includeInstallDriveCheck: true,
            probe: lowDiskProbe);
        Assert.False(lowDiskReport.CanInstallSilent);
        Assert.Equal(6, (int)InvokeUnwrapping(resolveExitCodeMethod, [lowDiskReport])!);

        FakeHostPrerequisiteProbe unavailableDiskProbe = FakeHostPrerequisiteProbe.CreateReady();
        unavailableDiskProbe.DiskQuerySucceeds = false;
        HostPrerequisiteReport unavailableDiskReport = HostPrerequisiteEvaluator.Evaluate(
            dataRootPath: _tempRoot,
            installDirectory: _tempRoot,
            includeInstallDriveCheck: true,
            probe: unavailableDiskProbe);
        Assert.False(unavailableDiskReport.CanInstallSilent);
        Assert.Equal(6, (int)InvokeUnwrapping(resolveExitCodeMethod, [unavailableDiskReport])!);

        FakeHostPrerequisiteProbe archAndLowDiskProbe = FakeHostPrerequisiteProbe.CreateArm64();
        archAndLowDiskProbe.AvailableDiskBytes = 128UL * 1024 * 1024;
        HostPrerequisiteReport archAndLowDiskReport = HostPrerequisiteEvaluator.Evaluate(
            dataRootPath: _tempRoot,
            installDirectory: _tempRoot,
            includeInstallDriveCheck: true,
            probe: archAndLowDiskProbe);
        Assert.False(archAndLowDiskReport.CanInstallSilent);
        Assert.Equal(3, (int)InvokeUnwrapping(resolveExitCodeMethod, [archAndLowDiskReport])!);

        // 8. Missing WindowsComponents preserves all 5 required component checks (including diskpart/bcdedit/dism).
        FakeHostPrerequisiteProbe missingToolsProbe = FakeHostPrerequisiteProbe.CreateReady();
        missingToolsProbe.PresentSystemFiles.Remove("bcdedit.exe");
        HostPrerequisiteReport missingToolsReport = HostPrerequisiteEvaluator.Evaluate(dataRootPath: _tempRoot, probe: missingToolsProbe);
        HostPrerequisiteItem componentsItem = Assert.Single(missingToolsReport.Items, i => i.Id == PrerequisiteCheckId.WindowsComponents);
        Assert.Equal(PrerequisiteStatus.Failed, componentsItem.Status);
        Assert.Equal(PrerequisiteReason.WindowsComponentsMissing, componentsItem.Reason);
        Assert.Contains("bcdedit.exe", componentsItem.MissingComponents, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Round2SecuritySetupDirUninstallContextMenuDiagnosticsJunctionAndDisplaySanitizationWorkEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. F-01: Install ancestor security accepts C:\Program Files\Sandvisor (TrustedInstaller owner)
        //    and rejects user-writable ancestors (e.g., %TEMP%\...).
        DirectoryAclHelper.EnsureSecureInstallDirectoryAncestors(@"C:\Program Files\Sandvisor");
        string userWritableInstallDir = Path.Combine(_tempRoot, "SvLpeTest", "Sandvisor");
        Assert.Throws<UnauthorizedAccessException>(
            () => DirectoryAclHelper.EnsureSecureInstallDirectoryAncestors(userWritableInstallDir));

        // 2. F-04: SetupOptions rejects --dir with --uninstall / --uninstall-worker, and
        //    InstallerEngine.ResolveAndValidateUninstallDirectory refuses arbitrary directories.
        Assembly setupAssembly = SetupAssemblyLoader.LoadSetupAssembly();
        Type optionsType = setupAssembly.GetType("Sandvisor.Setup.Engine.SetupOptions", throwOnError: true)!;
        MethodInfo parseMethod = optionsType.GetMethod("Parse", BindingFlags.Public | BindingFlags.Static)!;
        Assert.Throws<ArgumentException>(() => InvokeUnwrapping(parseMethod, [new[] { "--uninstall", "--dir", _tempRoot }]));
        Assert.Throws<ArgumentException>(() => InvokeUnwrapping(parseMethod, [new[] { "--uninstall-worker", _tempRoot, "--dir", _tempRoot }]));

        Type installerEngineType = setupAssembly.GetType("Sandvisor.Setup.Engine.InstallerEngine", throwOnError: true)!;
        Type installedInfoType = setupAssembly.GetType("Sandvisor.Setup.Engine.InstalledVersionInfo", throwOnError: true)!;
        MethodInfo validateInstallDirMethod = installerEngineType.GetMethod(
            "ValidateInstallDirectory",
            BindingFlags.Public | BindingFlags.Static)!;
        MethodInfo validateUninstallDirMethod = installerEngineType.GetMethod(
            "ResolveAndValidateUninstallDirectory",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        Assert.NotNull(validateInstallDirMethod);
        Assert.NotNull(validateUninstallDirMethod);

        // ValidateInstallDirectory rejects UNC, Win32 device paths, and shared OS roots.
        foreach (string unsafeInstallPath in new[] { @"\\attacker\share\Sandvisor", @"\\.\C:\Sandvisor", @"C:\ProgramData", @"C:\Users" })
        {
            Assert.Throws<ArgumentException>(() => InvokeUnwrapping(validateInstallDirMethod, [unsafeInstallPath, null]));
        }

        string registeredInstallDir = @"C:\Program Files\Sandvisor";
        object registeredInstall = Activator.CreateInstance(
            installedInfoType,
            [true, "1.5.2", registeredInstallDir, true])!;
        string victimDir = Path.Combine(_tempRoot, "victim-g2");
        Directory.CreateDirectory(victimDir);
        File.WriteAllText(Path.Combine(victimDir, "Sandvisor.App.exe"), "decoy-untrusted");

        Assert.Throws<UnauthorizedAccessException>(() => InvokeUnwrapping(
            validateUninstallDirMethod,
            [victimDir, registeredInstall, null, null]));

        string validatedMatch = (string)InvokeUnwrapping(
            validateUninstallDirMethod,
            [registeredInstallDir, registeredInstall, null, null])!;
        Assert.Equal(registeredInstallDir, validatedMatch, StringComparer.OrdinalIgnoreCase);

        object notInstalled = Activator.CreateInstance(
            installedInfoType,
            [false, null, null, false])!;
        Assert.Throws<UnauthorizedAccessException>(() => InvokeUnwrapping(
            validateUninstallDirMethod,
            [victimDir, notInstalled, null, null]));
        Assert.Throws<ArgumentException>(() => InvokeUnwrapping(
            validateUninstallDirMethod,
            [@"C:\ProgramData", notInstalled, null, null]));

        // 3. F-18: Per-user ModernContextMenuInstalled=false must NOT flip machine-wide preference.
        string multiUserStateDir = Path.Combine(_tempRoot, "f18-state");
        Directory.CreateDirectory(multiUserStateDir);
        const string UserASid = "S-1-5-21-1000000001-2000000002-3000000003-2001";
        var multiUserState = new SandvisorStateDocument(
            SchemaVersion: SandvisorConfigStore.CurrentSchemaVersion,
            Settings: new SandvisorGlobalSettings(DataRootPath: multiUserStateDir, ModernContextMenuInstalled: true),
            BaseImages: [],
            Templates: [],
            Sandboxes: [],
            UserSettings: new Dictionary<string, UserSettingsOverride>(StringComparer.OrdinalIgnoreCase)
            {
                [UserASid] = new UserSettingsOverride(ModernContextMenuInstalled: false),
            });
        File.WriteAllText(
            Path.Combine(multiUserStateDir, SandvisorConfigStore.StateFileName),
            JsonSerializer.Serialize(multiUserState, SandvisorStateJsonContext.Default.SandvisorStateDocument));

        MethodInfo readPerUserMenuMethod = installerEngineType.GetMethod(
            "ReadPersistedContextMenuPreference",
            BindingFlags.NonPublic | BindingFlags.Static,
            binder: null,
            types: [typeof(IReadOnlyList<string>), typeof(string)],
            modifiers: null)!;
        MethodInfo readMachineMenuMethod = installerEngineType.GetMethod(
            "ReadMachineWideContextMenuPreference",
            BindingFlags.NonPublic | BindingFlags.Static,
            binder: null,
            types: [typeof(IReadOnlyList<string>)],
            modifiers: null)!;
        Assert.False((bool)InvokeUnwrapping(readPerUserMenuMethod, [new[] { multiUserStateDir }, UserASid])!);
        Assert.True((bool)InvokeUnwrapping(readMachineMenuMethod, [new[] { multiUserStateDir }])!);

        // 4. F-15: Offline diagnostics bundle refuses to follow a junctioned client log directory.
        string decoySecretDir = Path.Combine(_tempRoot, "f15-secret-logs");
        Directory.CreateDirectory(decoySecretDir);
        File.WriteAllText(Path.Combine(decoySecretDir, "service.log"), "TOP_SECRET_ADMIN_LOG_LINE");

        string junctionLogsDir = Path.Combine(_tempRoot, "f15-client-logs-junction");
        TestFsHelpers.CreateNtfsJunction(junctionLogsDir, decoySecretDir);
        _junctionPaths.Add(junctionLogsDir);

        string bundleZipPath = Path.Combine(_tempRoot, "f15-offline-diag.zip");
        _ = await HostDiagnosticsSnapshot.CreateOfflineDiagnosticBundleAsync(
            bundleZipPath,
            reason: "F-15 junction regression test",
            callerAssembly: typeof(SetupAndCliSecurityIntegrationTests).Assembly,
            logDirectoryOverride: junctionLogsDir,
            cancellationToken: ct);

        using (ZipArchive zip = ZipFile.OpenRead(bundleZipPath))
        {
            Assert.Null(zip.GetEntry("client-logs/service.log"));
        }

        // 5. F-23: Display/log sanitizer neutralizes ANSI CSI/OSC, C0/C1, and bidi while preserving CJK.
        string hostileDisplay = "\x1b]0;PWNED\x07\x1b[31mEvil\u202Egpj.exe\x1b[0m\r\n中文テスト";
        string sanitizedDisplay = DiagnosticExceptionFormatter.SanitizeTerminalAndDisplayText(hostileDisplay);
        Assert.DoesNotContain("\x1b", sanitizedDisplay, StringComparison.Ordinal);
        Assert.DoesNotContain("\x07", sanitizedDisplay, StringComparison.Ordinal);
        Assert.DoesNotContain("\u202E", sanitizedDisplay, StringComparison.Ordinal);
        Assert.DoesNotContain("PWNED", sanitizedDisplay, StringComparison.Ordinal);
        Assert.Contains("Evilgpj.exe", sanitizedDisplay, StringComparison.Ordinal);
        Assert.Contains("中文テスト", sanitizedDisplay, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Round3InstallerPathGuardsStagingNonEmptyCheckRebootFallbackAndConfigStoreDataRootWorkEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        Assembly setupAssembly = SetupAssemblyLoader.LoadSetupAssembly();
        Type installerEngineType = setupAssembly.GetType("Sandvisor.Setup.Engine.InstallerEngine", throwOnError: true)!;
        Type installRequestType = setupAssembly.GetType("Sandvisor.Setup.Engine.InstallRequest", throwOnError: true)!;

        MethodInfo validateInstallDirMethod = installerEngineType.GetMethod(
            "ValidateInstallDirectory",
            BindingFlags.Public | BindingFlags.Static)!;
        MethodInfo deleteWithRetryMethod = installerEngineType.GetMethod(
            "DeleteDirectoryWithRetryAsync",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        Assert.NotNull(validateInstallDirMethod);
        Assert.NotNull(deleteWithRetryMethod);

        // 1. R3-01, R3-02, R3-03: ValidateInstallDirectory rejects PATH-poisoning chars (;, %), wildcards, quotes,
        //    control chars, ADS, drive-relative paths, OS/ProgramData subtrees, exact Users, and DataRoot overlaps.
        string customDataRoot = Path.Combine(_tempRoot, "CustomDataRoot");
        string[] blockedInstallDirs =
        [
            @"C:\Program Files\Sandvisor;C:\Evil",
            @"C:\Program Files\%TEMP%\Sandvisor",
            "C:\\Program Files\\Sand\"visor",
            "C:\\Program Files\\Sand\nvisor",
            @"C:\Program Files\Sand*visor",
            @"C:\Program Files\Sand?visor",
            @"C:\Program Files\Sandvisor:ads",
            @"C:RelativeSandvisor",
            @"C:\Windows\Sandvisor",
            @"C:\ProgramData\SandvisorApp",
            @"C:\Users",
            SandvisorConstants.DefaultDataRoot,
            Path.Combine(SandvisorConstants.DefaultDataRoot, "bin"),
            SandvisorConstants.DefaultUpdatesStagingRoot,
            Path.Combine(customDataRoot, "nested"),
        ];

        foreach (string badDir in blockedInstallDirs)
        {
            Assert.Throws<ArgumentException>(() => InvokeUnwrapping(validateInstallDirMethod, [badDir, new[] { customDataRoot }]));
        }

        // ResolveEffectiveDataRoots reads custom dataRootPath from state.json so ValidateInstallDirectory blocks overlaps.
        string fakeDefaultDataRoot = Path.Combine(_tempRoot, "fake-default-data-root");
        Directory.CreateDirectory(fakeDefaultDataRoot);
        await File.WriteAllTextAsync(
            Path.Combine(fakeDefaultDataRoot, SandvisorConfigStore.StateFileName),
            JsonSerializer.Serialize(
                new SandvisorStateDocument(
                    SchemaVersion: SandvisorConfigStore.CurrentSchemaVersion,
                    Settings: new SandvisorGlobalSettings(DataRootPath: customDataRoot),
                    BaseImages: [],
                    Templates: [],
                    Sandboxes: []),
                SandvisorStateJsonContext.Default.SandvisorStateDocument),
            ct);
        MethodInfo resolveRootsMethod = installerEngineType.GetMethod(
            "ResolveEffectiveDataRoots",
            BindingFlags.NonPublic | BindingFlags.Static,
            binder: null,
            types: [typeof(string), typeof(string)],
            modifiers: null)!;
        IReadOnlyList<string> effectiveRoots = (IReadOnlyList<string>)InvokeUnwrapping(
            resolveRootsMethod,
            [fakeDefaultDataRoot, null])!;
        Assert.Contains(customDataRoot, effectiveRoots, StringComparer.OrdinalIgnoreCase);
        Assert.Throws<ArgumentException>(() => InvokeUnwrapping(
            validateInstallDirMethod,
            [Path.Combine(customDataRoot, "bin"), effectiveRoots]));

        // UpdateCoordinator.BuildSetupUpdateArguments also strips ; and % install directories.
        Assert.DoesNotContain("--dir", Sandvisor.Core.Updates.UpdateCoordinator.BuildSetupUpdateArguments(100, @"C:\Sandvisor;C:\Evil", "en-US", "dark", true), StringComparison.Ordinal);
        Assert.DoesNotContain("--dir", Sandvisor.Core.Updates.UpdateCoordinator.BuildSetupUpdateArguments(100, @"C:\%TEMP%\Sandvisor", "en-US", "dark", true), StringComparison.Ordinal);

        // 2. R3-01: Non-empty foreign install target guard refuses foreign/decoy directories before ACL mutation
        //    while allowing empty directories, registered install locations, and signature-verified Sandvisor markers.
        Type installedInfoType = setupAssembly.GetType("Sandvisor.Setup.Engine.InstalledVersionInfo", throwOnError: true)!;
        MethodInfo validateTargetNotForeignMethod = installerEngineType.GetMethod(
            "ValidateInstallTargetDirectoryNotForeignNonEmpty",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        Assert.NotNull(validateTargetNotForeignMethod);

        object notInstalledInfo = Activator.CreateInstance(installedInfoType, [false, null, null, false])!;

        // (a) Foreign non-empty directory rejected with explicit non-empty error message.
        string nonEmptyForeignDir = Path.Combine(_tempRoot, "foreign-app");
        Directory.CreateDirectory(nonEmptyForeignDir);
        string foreignFile = Path.Combine(nonEmptyForeignDir, "important.dat");
        await File.WriteAllTextAsync(foreignFile, "do-not-touch", ct);

        UnauthorizedAccessException foreignEx = Assert.Throws<UnauthorizedAccessException>(() =>
            InvokeUnwrapping(validateTargetNotForeignMethod, [nonEmptyForeignDir, notInstalledInfo, null]));
        Assert.Contains("non-empty directory", foreignEx.Message, StringComparison.OrdinalIgnoreCase);

        // (b) Unsigned decoy Sandvisor.App.exe in unregistered non-empty directory is also rejected under signed runner.
        string decoyMarkerDir = Path.Combine(_tempRoot, "decoy-marker-app");
        Directory.CreateDirectory(decoyMarkerDir);
        await File.WriteAllTextAsync(Path.Combine(decoyMarkerDir, "Sandvisor.App.exe"), "decoy-unsigned", ct);
        if (!string.IsNullOrWhiteSpace(Environment.ProcessPath)
            && AuthenticodeVerifier.GetBinarySignatureState(Environment.ProcessPath, out SignerIdentity? _) == BinarySignatureState.VerifiedSigned)
        {
            UnauthorizedAccessException decoyEx = Assert.Throws<UnauthorizedAccessException>(() =>
                InvokeUnwrapping(validateTargetNotForeignMethod, [decoyMarkerDir, notInstalledInfo, null]));
            Assert.Contains("non-empty directory", decoyEx.Message, StringComparison.OrdinalIgnoreCase);
        }

        // (c) Empty target directory passes cleanly.
        string emptyTargetDir = Path.Combine(_tempRoot, "empty-install-target");
        Directory.CreateDirectory(emptyTargetDir);
        _ = InvokeUnwrapping(validateTargetNotForeignMethod, [emptyTargetDir, notInstalledInfo, null]);

        // (d) Pre-existing non-empty directory matching registered InstallLocation passes cleanly;
        //     malformed registered InstallLocation fails closed and still rejects foreign non-empty directory.
        object matchingRegisteredInfo = Activator.CreateInstance(
            installedInfoType,
            [true, "1.5.2", nonEmptyForeignDir, true])!;
        _ = InvokeUnwrapping(validateTargetNotForeignMethod, [nonEmptyForeignDir, matchingRegisteredInfo, null]);

        object malformedRegisteredInfo = Activator.CreateInstance(
            installedInfoType,
            [true, "1.5.2", "\"\"", true])!;
        UnauthorizedAccessException malformedEx = Assert.Throws<UnauthorizedAccessException>(() =>
            InvokeUnwrapping(validateTargetNotForeignMethod, [nonEmptyForeignDir, malformedRegisteredInfo, null]));
        Assert.Contains("non-empty directory", malformedEx.Message, StringComparison.OrdinalIgnoreCase);

        // (e) Pre-existing non-empty directory with matching-publisher signed marker passes cleanly (non-elevated or admin-owned).
        if (!string.IsNullOrWhiteSpace(Environment.ProcessPath)
            && File.Exists(Environment.ProcessPath)
            && !ProcessTokenHelper.IsCurrentProcessElevatedAdmin())
        {
            string verifiedMarkerDir = Path.Combine(_tempRoot, "verified-marker-app");
            Directory.CreateDirectory(verifiedMarkerDir);
            File.Copy(Environment.ProcessPath, Path.Combine(verifiedMarkerDir, "Sandvisor.App.exe"), overwrite: true);
            _ = InvokeUnwrapping(validateTargetNotForeignMethod, [verifiedMarkerDir, notInstalledInfo, null]);
        }

        // (f) Full InstallAsync call also refuses foreign target under untrusted ancestor without mutating files.
        string fakePayloadDir = Path.Combine(_tempRoot, "fake-payload");
        Directory.CreateDirectory(fakePayloadDir);
        object engine = Activator.CreateInstance(installerEngineType)!;
        object installReq = Activator.CreateInstance(
            installRequestType,
            [nonEmptyForeignDir, false, false, false, fakePayloadDir, false, false, false, false, false])!;
        MethodInfo installAsyncMethod = installerEngineType.GetMethod("InstallAsync", BindingFlags.Public | BindingFlags.Instance)!;

        await Assert.ThrowsAsync<UnauthorizedAccessException>(async () =>
        {
            try
            {
                await (Task)installAsyncMethod.Invoke(engine, [installReq, null, ct])!;
            }
            catch (TargetInvocationException ex) when (ex.InnerException is not null)
            {
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(ex.InnerException).Throw();
            }
        });

        Assert.True(File.Exists(foreignFile));
        Assert.Empty(Directory.GetDirectories(nonEmptyForeignDir, ".staging-*"));

        // 3. R3-02 residual: DeleteDirectoryWithRetryAsync executes MoveFileExW reboot fallback via injected callback
        //    (zero HKLM writes!) for locked files & subdirectories, and rethrows when allowRebootFallback == false.
        string lockedDir = Path.Combine(_tempRoot, "locked-dir");
        string lockedSubDir = Path.Combine(lockedDir, "nested");
        Directory.CreateDirectory(lockedSubDir);
        string lockedFile = Path.Combine(lockedSubDir, "inuse.dll");
        await File.WriteAllTextAsync(lockedFile, "locked-content", ct);

        using (var lockStream = new FileStream(lockedFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            var scheduledPaths = new List<string>();
            Action<string> fakeScheduler = p => scheduledPaths.Add(p);

            // allowRebootFallback: false -> rethrows IOException without scheduling reboot deletes.
            await Assert.ThrowsAnyAsync<IOException>(async () =>
                await (Task<bool>)InvokeUnwrapping(deleteWithRetryMethod, [lockedDir, false, ct, 0, fakeScheduler])!);
            Assert.Empty(scheduledPaths);

            // allowRebootFallback: true -> returns true and schedules locked file + parent subdirs + root (zero HKLM writes).
            bool usedFallback = await (Task<bool>)InvokeUnwrapping(deleteWithRetryMethod, [lockedDir, true, ct, 0, fakeScheduler])!;
            Assert.True(usedFallback);
            Assert.Contains(lockedFile, scheduledPaths, StringComparer.OrdinalIgnoreCase);
            Assert.Contains(lockedSubDir, scheduledPaths, StringComparer.OrdinalIgnoreCase);
            Assert.Contains(lockedDir, scheduledPaths, StringComparer.OrdinalIgnoreCase);
        }

        // 4. R3-13: Shared HostPathMappingPolicy.TryValidateDataRootPath & SandvisorConfigStore.UpdateAdminSettingsAsync.
        string nonEmptyWrongDir = Path.Combine(_tempRoot, "nonempty-no-state");
        Directory.CreateDirectory(nonEmptyWrongDir);
        await File.WriteAllTextAsync(Path.Combine(nonEmptyWrongDir, "other.txt"), "x", ct);
        Assert.False(HostPathMappingPolicy.TryValidateDataRootPath(@"D:\", out _, out _, out bool drivePolicyBlock));
        Assert.True(drivePolicyBlock);
        Assert.False(HostPathMappingPolicy.TryValidateDataRootPath(@"D:\$Recycle.Bin\Sandvisor", out _, out _, out _));
        Assert.False(HostPathMappingPolicy.TryValidateDataRootPath(@"D:\System Volume Information\Sandvisor", out _, out _, out _));
        Assert.False(HostPathMappingPolicy.TryValidateDataRootPath(_tempRoot, out _, out _, out _));
        Assert.True(HostPathMappingPolicy.TryValidateDataRootPath(
            @"Z:\SandvisorDedicatedData\Root",
            out string normalizedDedicatedRoot,
            out _,
            out _));
        Assert.Equal(@"Z:\SandvisorDedicatedData\Root", normalizedDedicatedRoot, StringComparer.OrdinalIgnoreCase);

        Assert.False(HostPathMappingPolicy.TryValidateDataRootDirectoryContents(nonEmptyWrongDir, out _));

        string emptyValidRoot = Path.Combine(_tempRoot, "valid-empty-root");
        Directory.CreateDirectory(emptyValidRoot);
        Assert.True(HostPathMappingPolicy.TryValidateDataRootDirectoryContents(emptyValidRoot, out _));

        // Existing non-empty directory WITH a non-reparse state.json is accepted (existing Sandvisor data root).
        string existingDataRoot = Path.Combine(_tempRoot, "existing-data-root");
        Directory.CreateDirectory(existingDataRoot);
        await File.WriteAllTextAsync(Path.Combine(existingDataRoot, SandvisorConfigStore.StateFileName), "{}", ct);
        Assert.True(HostPathMappingPolicy.TryValidateDataRootDirectoryContents(existingDataRoot, out _));

        // UpdateAdminSettingsAsync allows unchanged DataRootPath under %TEMP% (no regression)
        // while rejecting unsafe or non-empty DataRootPath when dataRootChanged == true.
        string storeRoot = Path.Combine(_tempRoot, "store-r313");
        Directory.CreateDirectory(storeRoot);
        using var store = new SandvisorConfigStore(storeRoot);
        SandvisorStateDocument initialState = await store.GetStateAsync(ct);

        // Unchanged DataRootPath + valid setting change succeeds.
        SandvisorGlobalSettings unchangedUpdated = await store.UpdateAdminSettingsAsync(
            callerSid: null,
            initialState.Settings with { ProcessExitGracePeriodSeconds = 45 },
            ct);
        Assert.Equal(45, unchangedUpdated.ProcessExitGracePeriodSeconds);

        // Changing DataRootPath to policy-blocked paths fails with UnauthorizedAccessException; invalid syntax fails with ArgumentException.
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
            store.UpdateAdminSettingsAsync(callerSid: null, initialState.Settings with { DataRootPath = @"C:\Windows\SandvisorData" }, ct));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
            store.UpdateAdminSettingsAsync(callerSid: null, initialState.Settings with { DataRootPath = nonEmptyWrongDir }, ct));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            store.UpdateAdminSettingsAsync(callerSid: null, initialState.Settings with { DataRootPath = @"\\attacker\share\sandvisor" }, ct));
    }

    [Fact]
    public async Task SfxInstallerSecurityEnforcesDaclProtectionManifestStagingAndPeIdentity()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        Assembly setupAssembly = SetupAssemblyLoader.LoadSetupAssembly();
        Type optionsType = setupAssembly.GetType("Sandvisor.Setup.Engine.SetupOptions", throwOnError: true)!;
        Type installerEngineType = setupAssembly.GetType("Sandvisor.Setup.Engine.InstallerEngine", throwOnError: true)!;

        // 1. DirectoryAclHelper.IsDirectoryProtectedFromNonAdminWrites: live OS + rule evaluator checks.
        string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        Assert.True(
            DirectoryAclHelper.IsDirectoryProtectedFromNonAdminWrites(programFiles, requireAdminOnlyRead: false, out string? pfFail),
            $"Expected '{programFiles}' to pass non-admin-write protection check: {pfFail}");
        Assert.False(DirectoryAclHelper.IsDirectoryProtectedFromNonAdminWrites(programFiles, requireAdminOnlyRead: true));
        Assert.False(DirectoryAclHelper.IsDirectoryProtectedFromNonAdminWrites(programData, requireAdminOnlyRead: false));
        Assert.False(DirectoryAclHelper.IsDirectoryProtectedFromNonAdminWrites(_tempRoot, requireAdminOnlyRead: false));

        DirectorySecurity adminOnlySec = DirectoryAclHelper.CreateAdminSystemOnlyDirectorySecurity();
        adminOnlySec.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
        Assert.True(DirectoryAclHelper.IsDirectorySecurityProtectedFromNonAdminWrites(adminOnlySec, "admin-only", requireAdminOnlyRead: false, out _));
        Assert.True(DirectoryAclHelper.IsDirectorySecurityProtectedFromNonAdminWrites(adminOnlySec, "admin-only", requireAdminOnlyRead: true, out _));

        DirectorySecurity installReadableSec = DirectoryAclHelper.CreateInstallDirectorySecurity();
        installReadableSec.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
        Assert.True(DirectoryAclHelper.IsDirectorySecurityProtectedFromNonAdminWrites(installReadableSec, "install-dir", requireAdminOnlyRead: false, out _));
        Assert.False(DirectoryAclHelper.IsDirectorySecurityProtectedFromNonAdminWrites(installReadableSec, "install-dir", requireAdminOnlyRead: true, out _));

        DirectorySecurity userWritableSec = DirectoryAclHelper.CreateInstallDirectorySecurity();
        userWritableSec.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
        userWritableSec.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
            FileSystemRights.WriteData,
            InheritanceFlags.None,
            PropagationFlags.None,
            AccessControlType.Allow));
        Assert.False(DirectoryAclHelper.IsDirectorySecurityProtectedFromNonAdminWrites(userWritableSec, "user-writable", requireAdminOnlyRead: false, out _));

        DirectorySecurity nonAdminOwnerSec = DirectoryAclHelper.CreateAdminSystemOnlyDirectorySecurity();
        nonAdminOwnerSec.SetOwner(new SecurityIdentifier(WellKnownSidType.WorldSid, null));
        Assert.False(DirectoryAclHelper.IsDirectorySecurityProtectedFromNonAdminWrites(nonAdminOwnerSec, "world-owner", requireAdminOnlyRead: false, out _));

        // InheritOnly non-privileged write/FullControl ACE must be rejected for both modes
        // (children created inside the directory would inherit non-admin write access).
        DirectorySecurity inheritOnlyUserWriteSec = DirectoryAclHelper.CreateAdminSystemOnlyDirectorySecurity();
        inheritOnlyUserWriteSec.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
        inheritOnlyUserWriteSec.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.InheritOnly,
            AccessControlType.Allow));
        Assert.False(DirectoryAclHelper.IsDirectorySecurityProtectedFromNonAdminWrites(inheritOnlyUserWriteSec, "inherit-only-user-write", requireAdminOnlyRead: false, out _));
        Assert.False(DirectoryAclHelper.IsDirectorySecurityProtectedFromNonAdminWrites(inheritOnlyUserWriteSec, "inherit-only-user-write", requireAdminOnlyRead: true, out _));

        // CREATOR OWNER InheritOnly FullControl is permitted on read-only install roots
        // (matching stock C:\Program Files) but rejected when Admin+SYSTEM-only reads are required.
        DirectorySecurity creatorOwnerInheritOnlySec = DirectoryAclHelper.CreateInstallDirectorySecurity();
        creatorOwnerInheritOnlySec.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
        creatorOwnerInheritOnlySec.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.CreatorOwnerSid, null),
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.InheritOnly,
            AccessControlType.Allow));
        Assert.True(DirectoryAclHelper.IsDirectorySecurityProtectedFromNonAdminWrites(creatorOwnerInheritOnlySec, "creator-owner-io", requireAdminOnlyRead: false, out _));
        Assert.False(DirectoryAclHelper.IsDirectorySecurityProtectedFromNonAdminWrites(creatorOwnerInheritOnlySec, "creator-owner-io", requireAdminOnlyRead: true, out _));

        // Direct children of %WINDIR%\Temp require SE_DACL_PROTECTED (non-inheriting DACL).
        DirectorySecurity unprotectedAdminSec = DirectoryAclHelper.CreateAdminSystemOnlyDirectorySecurity();
        unprotectedAdminSec.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
        unprotectedAdminSec.SetAccessRuleProtection(isProtected: false, preserveInheritance: false);
        Assert.False(DirectoryAclHelper.IsDirectorySecurityProtectedFromNonAdminWrites(unprotectedAdminSec, "unprotected-admin", requireAdminOnlyRead: true, out _, requireProtectedDacl: true));
        Assert.True(DirectoryAclHelper.IsDirectorySecurityProtectedFromNonAdminWrites(adminOnlySec, "protected-admin", requireAdminOnlyRead: true, out _, requireProtectedDacl: true));

        if (ProcessTokenHelper.IsCurrentProcessElevatedAdmin())
        {
            string winTemp = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp");
            Assert.False(DirectoryAclHelper.IsDirectoryProtectedFromNonAdminWrites(winTemp, requireAdminOnlyRead: false));

            string elevatedSfxDir = DirectoryAclHelper.CreateSecureAdminTempDirectory("Sandvisor-Sfx-AclTest");
            string elevatedUnprotectedDir = Path.Combine(winTemp, $"Sandvisor-Sfx-Unprot-{Guid.NewGuid():N}");
            Directory.CreateDirectory(elevatedUnprotectedDir);
            try
            {
                Assert.True(
                    DirectoryAclHelper.IsDirectoryProtectedFromNonAdminWrites(elevatedSfxDir, requireAdminOnlyRead: true, out string? elevFail),
                    $"Expected elevated Admin-only dir '{elevatedSfxDir}' to pass requireAdminOnlyRead: {elevFail}");
                Assert.False(
                    DirectoryAclHelper.IsDirectoryProtectedFromNonAdminWrites(elevatedUnprotectedDir, requireAdminOnlyRead: false),
                    $"Expected unprotected child '{elevatedUnprotectedDir}' under Windows\\Temp to be rejected for non-admin writes.");
                Assert.False(
                    DirectoryAclHelper.IsDirectoryProtectedFromNonAdminWrites(elevatedUnprotectedDir, requireAdminOnlyRead: true),
                    $"Expected unprotected child '{elevatedUnprotectedDir}' under Windows\\Temp to be rejected.");
            }
            finally
            {
                if (Directory.Exists(elevatedSfxDir))
                {
                    Directory.Delete(elevatedSfxDir, recursive: true);
                }

                if (Directory.Exists(elevatedUnprotectedDir))
                {
                    Directory.Delete(elevatedUnprotectedDir, recursive: true);
                }
            }
        }

        // 2. SetupOptions parses --sfx-staged idempotently and rejects --sfx-staged + --payload.
        MethodInfo parseMethod = optionsType.GetMethod("Parse", BindingFlags.Public | BindingFlags.Static)!;
        PropertyInfo sfxStagedProp = optionsType.GetProperty("SfxStaged", BindingFlags.Public | BindingFlags.Instance)!;

        object sfxOpts = InvokeUnwrapping(parseMethod, [s_sfxStagedDuplicateSilentArgs])!;
        Assert.True((bool)sfxStagedProp.GetValue(sfxOpts)!);

        Assert.Throws<ArgumentException>(() =>
            InvokeUnwrapping(parseMethod, [new[] { "--sfx-staged", "--payload", _tempRoot }]));

        // 3. StagePayloadCoreAsync & VerifyStagedPayloadCoreAsync enforce exact embedded-manifest set, SHA-256, and non-reparse.
        MethodInfo stageCoreMethod = installerEngineType.GetMethod("StagePayloadCoreAsync", BindingFlags.NonPublic | BindingFlags.Static)!;
        MethodInfo verifyCoreMethod = installerEngineType.GetMethod("VerifyStagedPayloadCoreAsync", BindingFlags.NonPublic | BindingFlags.Static)!;
        Assert.NotNull(stageCoreMethod);
        Assert.NotNull(verifyCoreMethod);

        string bundleDir = Path.Combine(_tempRoot, "sfx-bundle");
        string bundleAssetsDir = Path.Combine(bundleDir, "Assets");
        string stagingDir = Path.Combine(_tempRoot, "sfx-staging");
        Directory.CreateDirectory(bundleAssetsDir);
        Directory.CreateDirectory(stagingDir);

        byte[] appBytes = Encoding.UTF8.GetBytes("FAKE-APP-BINARY");
        byte[] logoBytes = Encoding.UTF8.GetBytes("FAKE-PNG-ASSET");
        await File.WriteAllBytesAsync(Path.Combine(bundleDir, "Sandvisor.App.exe"), appBytes, ct);
        await File.WriteAllBytesAsync(Path.Combine(bundleAssetsDir, "StoreLogo.png"), logoBytes, ct);
        await File.WriteAllBytesAsync(Path.Combine(bundleDir, "Sandvisor-Setup.exe"), Encoding.UTF8.GetBytes("SELF"), ct);
        await File.WriteAllBytesAsync(Path.Combine(bundleDir, "unlisted-extra.bin"), Encoding.UTF8.GetBytes("EXTRA"), ct);

        string manifestText =
            $"{Convert.ToHexStringLower(SHA256.HashData(appBytes))}  Sandvisor.App.exe\n" +
            $"{Convert.ToHexStringLower(SHA256.HashData(logoBytes))}  Assets/StoreLogo.png\n";
        byte[] manifestBytes = Encoding.UTF8.GetBytes(manifestText);

        IReadOnlyList<string> stagedPaths;
        using (var ms = new MemoryStream(manifestBytes, writable: false))
        {
            stagedPaths = await (Task<IReadOnlyList<string>>)InvokeUnwrapping(
                stageCoreMethod,
                [null, true, stagingDir, false, ct, bundleDir, ms, false])!;
        }

        Assert.Equal(2, stagedPaths.Count);
        Assert.False(File.Exists(Path.Combine(stagingDir, "Sandvisor-Setup.exe")));
        Assert.False(File.Exists(Path.Combine(stagingDir, "unlisted-extra.bin")));

        using (var ms = new MemoryStream(manifestBytes, writable: false))
        {
            await (Task)InvokeUnwrapping(verifyCoreMethod, [stagingDir, null, true, stagedPaths, ct, ms])!;
        }

        // Unlisted file injected into stagingDir is rejected.
        string injectedFile = Path.Combine(stagingDir, "rogue.dll");
        await File.WriteAllTextAsync(injectedFile, "rogue", ct);
        using (var ms = new MemoryStream(manifestBytes, writable: false))
        {
            await Assert.ThrowsAsync<InvalidDataException>(async () =>
                await (Task)InvokeUnwrapping(verifyCoreMethod, [stagingDir, null, true, stagedPaths, ct, ms])!);
        }

        File.Delete(injectedFile);

        // Tampered staged file is rejected.
        await File.WriteAllTextAsync(Path.Combine(stagingDir, "Sandvisor.App.exe"), "TAMPERED", ct);
        using (var ms = new MemoryStream(manifestBytes, writable: false))
        {
            await Assert.ThrowsAsync<InvalidDataException>(async () =>
                await (Task)InvokeUnwrapping(verifyCoreMethod, [stagingDir, null, true, stagedPaths, ct, ms])!);
        }

        // Neither sfxStaged nor payloadDirectory fails closed (never silently skips verification).
        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await (Task)InvokeUnwrapping(verifyCoreMethod, [stagingDir, null, false, stagedPaths, ct, null])!);

        // NTFS junction subdirectory inside bundleDir is rejected.
        string juncBundleDir = Path.Combine(_tempRoot, "sfx-junc-bundle");
        string juncTargetDir = Path.Combine(_tempRoot, "sfx-junc-target");
        string juncStagingDir = Path.Combine(_tempRoot, "sfx-junc-staging");
        Directory.CreateDirectory(juncBundleDir);
        Directory.CreateDirectory(juncTargetDir);
        Directory.CreateDirectory(juncStagingDir);
        await File.WriteAllBytesAsync(Path.Combine(juncBundleDir, "Sandvisor.App.exe"), appBytes, ct);
        await File.WriteAllBytesAsync(Path.Combine(juncTargetDir, "StoreLogo.png"), logoBytes, ct);
        string juncAssets = Path.Combine(juncBundleDir, "Assets");
        TestFsHelpers.CreateNtfsJunction(juncAssets, juncTargetDir);
        _junctionPaths.Add(juncAssets);

        using (var ms = new MemoryStream(manifestBytes, writable: false))
        {
            await Assert.ThrowsAsync<UnauthorizedAccessException>(async () =>
                await (Task<IReadOnlyList<string>>)InvokeUnwrapping(
                    stageCoreMethod,
                    [null, true, juncStagingDir, false, ct, juncBundleDir, ms, false])!);
        }

        // 4. Real zero-CRT C17 SFX smoke binary (sv_sfx_smoke.exe) matches UpdatePackageVerifier PE identity contract.
        string repoRoot = ResolveRepositoryRoot();
        string smokeSfxPath = Path.Combine(repoRoot, "src", "Sandvisor.Sfx", "out", "Release", "sv_sfx_smoke.exe");
        Assert.True(
            File.Exists(smokeSfxPath),
            $"Expected built SFX smoke executable at '{smokeSfxPath}'. Run .\\src\\Sandvisor.Sfx\\scripts\\Build-Sfx.ps1 -Configuration Release -BuildTests first.");

        FileVersionInfo vi = FileVersionInfo.GetVersionInfo(smokeSfxPath);
        Assert.Equal(UpdatePackageVerifier.ExpectedInstallerProductName, vi.ProductName?.Trim());
        Assert.Equal(UpdatePackageVerifier.ExpectedInstallerOriginalFilename, vi.OriginalFilename?.Trim());
        Assert.Equal(UpdatePackageVerifier.ExpectedInstallerInternalName, vi.InternalName?.Trim());
        Assert.True(SemVer2.TryParseStrict(vi.ProductVersion, out SemVer2 parsedSfxVer));
        Assert.Equal("1.9.0-rc.1", parsedSfxVer.NormalizedString);

        string smokeSha = Convert.ToHexStringLower(SHA256.HashData(await File.ReadAllBytesAsync(smokeSfxPath, ct)));
        UpdatePackageVerificationResult verifyResult = UpdatePackageVerifier.VerifyUpdatePackageFile(
            stagedFilePath: smokeSfxPath,
            referenceSignedBinaryPath: smokeSfxPath,
            expectedSha256: smokeSha,
            expectedVersion: "1.9.0-rc.1",
            currentInstalledVersion: "1.8.0",
            requestedChannel: UpdateChannel.Prerelease,
            checkOnlineRevocation: false,
            allowUnsignedDevOverride: true);
        Assert.True(verifyResult.IsValid, $"UpdatePackageVerifier failed on sv_sfx_smoke.exe: {verifyResult.FailureCode} - {verifyResult.FailureReason}");
        Assert.Equal("1.9.0-rc.1", verifyResult.VerifiedVersion);
    }

    private static string ResolveRepositoryRoot()
    {
        DirectoryInfo? current = new(AppContext.BaseDirectory);
        while (current is not null)
        {
            if (File.Exists(Path.Combine(current.FullName, "Sandvisor.slnx")))
            {
                return current.FullName;
            }

            current = current.Parent;
        }

        throw new DirectoryNotFoundException("Unable to locate Sandvisor.slnx repository root.");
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
