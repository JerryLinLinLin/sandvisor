using System.Collections.Frozen;
using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;
using System.Runtime.Loader;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Microsoft.Win32;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Shell;
using Sandvisor.Tests.Helpers;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed partial class ShellAndLocalizationIntegrationTests : IDisposable
{
    [JsonSourceGenerationOptions]
    [JsonSerializable(typeof(Dictionary<string, string>))]
    private sealed partial class TestLocaleJsonContext : JsonSerializerContext;

    private const string ExpectedShellExtClsid = "53414E44-5348-454C-4C00-000000000001";
    private const string ExpectedShellExtBackgroundClsid = "53414E44-5348-454C-4C00-000000000010";
    private const string ExpectedCertumPublisherSubject =
        "CN=Open Source Developer Hai Lin, O=Open Source Developer, L=Spring, S=Texas, C=US";

    private static readonly string[] s_expectedLocaleCodes =
    [
        SandvisorLocalizer.EnglishLanguageCode,
        SandvisorLocalizer.SimplifiedChineseLanguageCode,
        SandvisorLocalizer.TraditionalChineseLanguageCode,
        SandvisorLocalizer.JapaneseLanguageCode,
    ];

    private static readonly string[] s_expectedSupportedLanguageCodes =
    [
        SandvisorLocalizer.AutoLanguageCode,
        SandvisorLocalizer.EnglishLanguageCode,
        SandvisorLocalizer.SimplifiedChineseLanguageCode,
        SandvisorLocalizer.TraditionalChineseLanguageCode,
        SandvisorLocalizer.JapaneseLanguageCode,
    ];

    private static readonly string[] s_disallowedTerms =
    [
        "宿主机",
        "宿主機",
        "冷启动",
        "cold boot",
        "零侵入",
        "无注入",
        "无 DLL 注入",
        "zero-injection",
        "DLL-less",
        "without DLL injection",
        "SandvisorShares",
        "SandvisorIncoming",
    ];

    private readonly string _testRegistryBasePath;
    private readonly string _tempRoot;
    private readonly string _originalLanguage;

    public ShellAndLocalizationIntegrationTests()
    {
        _testRegistryBasePath = $@"Software\SandvisorTest_{Guid.NewGuid():N}";
        _tempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorShellTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
        _originalLanguage = SandvisorLocalizer.ConfiguredLanguage;
    }

    [Fact]
    public void ModernContextMenuRegistrarDetectsInstallationCleansLegacyKeysAndRejectsUnsignedDirectories()
    {
        // 1. IsInstalled() matches Sandvisor.ShellExt_* subkeys under an isolated HKCU test packages path.
        string testPackagesPath = $@"{_testRegistryBasePath}\AppModelPackages";
        var registrar = new ModernContextMenuRegistrar(Registry.CurrentUser, testPackagesPath);

        Assert.False(registrar.IsInstalled());

        using (RegistryKey packagesKey = Registry.CurrentUser.CreateSubKey(testPackagesPath, writable: true)!)
        {
            using (packagesKey.CreateSubKey("Contoso.OtherApp_1.0.0.0_neutral__1234567890abc", writable: true))
            {
            }

            Assert.False(registrar.IsInstalled());

            const string TestPackageFullName = "Sandvisor.ShellExt_1.3.0.0_neutral__8wekyb3d8bbwe";
            string fakeInstallDir = Path.Combine(_tempRoot, "registered-install");
            string fakeShellExtDir = ModernContextMenuRegistrar.GetShellExtDirectoryPath(fakeInstallDir);

            using (RegistryKey packageKey = packagesKey.CreateSubKey(TestPackageFullName, writable: true)!)
            {
                // Missing PackageRootFolder -> IsInstalled() is true, IsInstalledForDirectory() is false (triggers self-heal).
                Assert.True(registrar.IsInstalled());
                Assert.False(registrar.IsInstalledForDirectory(fakeInstallDir));

                // Stale <= v1.5.0 root ExternalLocation -> IsInstalledForDirectory() is false so startup self-check migrates it.
                packageKey.SetValue(ModernContextMenuRegistrar.PackageRootFolderValueName, fakeInstallDir, RegistryValueKind.String);
                Assert.False(registrar.IsInstalledForDirectory(fakeInstallDir));

                // Isolated ShellExt\ ExternalLocation (including trailing slash / extended path prefix) -> true.
                packageKey.SetValue(ModernContextMenuRegistrar.PackageRootFolderValueName, fakeShellExtDir, RegistryValueKind.String);
                Assert.True(registrar.IsInstalledForDirectory(fakeInstallDir));
                Assert.True(registrar.IsInstalledForDirectory(fakeInstallDir + Path.DirectorySeparatorChar));

                packageKey.SetValue(ModernContextMenuRegistrar.PackageRootFolderValueName, @"\\?\" + fakeShellExtDir + @"\", RegistryValueKind.String);
                Assert.True(registrar.IsInstalledForDirectory(fakeInstallDir));

                // Extended-length UNC PackageRootFolder matches standard UNC install directory.
                packageKey.SetValue(ModernContextMenuRegistrar.PackageRootFolderValueName, @"\\?\UNC\fileserver\share\Sandvisor\ShellExt\", RegistryValueKind.String);
                Assert.True(registrar.IsInstalledForDirectory(@"\\fileserver\share\Sandvisor"));
                Assert.False(registrar.IsInstalledForDirectory(fakeInstallDir));

                packageKey.SetValue(ModernContextMenuRegistrar.PackageRootFolderValueName, fakeShellExtDir, RegistryValueKind.String);
            }

            // Duplicate stale package alongside valid isolated package must still report false to force cleanup.
            const string StaleDuplicatePackage = "Sandvisor.ShellExt_1.5.0.0_neutral__ej2fbs2et48a0";
            using (RegistryKey staleKey = packagesKey.CreateSubKey(StaleDuplicatePackage, writable: true)!)
            {
                staleKey.SetValue(ModernContextMenuRegistrar.PackageRootFolderValueName, fakeInstallDir, RegistryValueKind.String);
            }

            Assert.False(registrar.IsInstalledForDirectory(fakeInstallDir));
            packagesKey.DeleteSubKeyTree(StaleDuplicatePackage, throwOnMissingSubKey: false);
            Assert.True(registrar.IsInstalledForDirectory(fakeInstallDir));

            packagesKey.DeleteSubKeyTree(TestPackageFullName, throwOnMissingSubKey: false);
            Assert.False(registrar.IsInstalled());
            Assert.False(registrar.IsInstalledForDirectory(fakeInstallDir));
        }

        // 2. RemoveLegacyClassicContextMenuKeys deletes only the 5 legacy Sandvisor keys and preserves unrelated siblings.
        string legacyClassesBasePath = $@"{_testRegistryBasePath}\LegacyClasses";
        string[] legacySandvisorPaths =
        [
            @"*\shell\Sandvisor",
            @"Directory\shell\Sandvisor",
            @"Directory\Background\shell\Sandvisor",
            "Sandvisor.ContextMenu",
            "Sandvisor.ContextMenu.Background",
        ];
        string[] unrelatedSiblingPaths =
        [
            @"*\shell\UnrelatedTool",
            @"Directory\shell\UnrelatedFolderTool",
            "OtherVendor.ContextMenu",
        ];

        for (int i = 0; i < legacySandvisorPaths.Length; i++)
        {
            string fullPath = $@"{legacyClassesBasePath}\{legacySandvisorPaths[i]}\shell\01_RunEphemeral\command";
            using RegistryKey created = Registry.CurrentUser.CreateSubKey(fullPath, writable: true)!;
            created.SetValue(string.Empty, "\"Sandvisor.App.exe\" --run-ephemeral \"%1\"", RegistryValueKind.String);
        }

        for (int i = 0; i < unrelatedSiblingPaths.Length; i++)
        {
            string fullPath = $@"{legacyClassesBasePath}\{unrelatedSiblingPaths[i]}";
            using RegistryKey sibling = Registry.CurrentUser.CreateSubKey(fullPath, writable: true)!;
            sibling.SetValue("PreserveMe", "yes", RegistryValueKind.String);
        }

        ModernContextMenuRegistrar.RemoveLegacyClassicContextMenuKeys(Registry.CurrentUser, legacyClassesBasePath);

        for (int i = 0; i < legacySandvisorPaths.Length; i++)
        {
            using RegistryKey? deleted = Registry.CurrentUser.OpenSubKey(
                $@"{legacyClassesBasePath}\{legacySandvisorPaths[i]}",
                writable: false);
            Assert.Null(deleted);
        }

        for (int i = 0; i < unrelatedSiblingPaths.Length; i++)
        {
            using RegistryKey? preserved = Registry.CurrentUser.OpenSubKey(
                $@"{legacyClassesBasePath}\{unrelatedSiblingPaths[i]}",
                writable: false);
            Assert.NotNull(preserved);
            Assert.Equal("yes", preserved.GetValue("PreserveMe") as string);
        }

        // 3. CanRegisterInDirectory enforces the isolated ShellExt\ subfolder and rejects missing, root-only, or unsigned directories.
        Assert.False(ModernContextMenuRegistrar.CanRegisterInDirectory(string.Empty));
        Assert.False(ModernContextMenuRegistrar.CanRegisterInDirectory(Path.Combine(_tempRoot, "does-not-exist")));

        string unsignedInstallDir = Path.Combine(_tempRoot, "unsigned-install");
        Directory.CreateDirectory(unsignedInstallDir);
        Assert.False(ModernContextMenuRegistrar.CanRegisterInDirectory(unsignedInstallDir));
        Assert.False(ModernContextMenuRegistrar.TryResolveRegistrationPaths(unsignedInstallDir, out _, out _, out _));

        // Legacy root-level files must NOT qualify as a valid ExternalLocation.
        File.WriteAllBytes(Path.Combine(unsignedInstallDir, ModernContextMenuRegistrar.ShellExtDllFileName), [0x4D, 0x5A]);
        File.WriteAllBytes(Path.Combine(unsignedInstallDir, ModernContextMenuRegistrar.MsixFileName), [0x50, 0x4B, 0x03, 0x04]);
        Assert.False(ModernContextMenuRegistrar.TryResolveRegistrationPaths(unsignedInstallDir, out _, out _, out _));
        Assert.False(ModernContextMenuRegistrar.CanRegisterInDirectory(unsignedInstallDir));

        string isolatedShellExtDir = ModernContextMenuRegistrar.GetShellExtDirectoryPath(unsignedInstallDir);
        Directory.CreateDirectory(isolatedShellExtDir);
        Assert.True(ModernContextMenuRegistrar.TryResolveRegistrationPaths(
            unsignedInstallDir,
            out string resolvedExternalLocation,
            out string resolvedMsixPath,
            out string resolvedDllPath));
        Assert.Equal(isolatedShellExtDir, resolvedExternalLocation);
        Assert.NotEqual(unsignedInstallDir, resolvedExternalLocation, StringComparer.OrdinalIgnoreCase);
        Assert.Equal(Path.Combine(isolatedShellExtDir, ModernContextMenuRegistrar.MsixFileName), resolvedMsixPath);
        Assert.Equal(Path.Combine(isolatedShellExtDir, ModernContextMenuRegistrar.ShellExtDllFileName), resolvedDllPath);

        File.WriteAllBytes(resolvedDllPath, [0x4D, 0x5A]);
        Assert.False(ModernContextMenuRegistrar.CanRegisterInDirectory(unsignedInstallDir));

        File.WriteAllBytes(resolvedMsixPath, [0x50, 0x4B, 0x03, 0x04]);
        Assert.False(ModernContextMenuRegistrar.CanRegisterInDirectory(unsignedInstallDir));

        // 4. Unpackaged host process must report no package identity via GetCurrentPackageFullName.
        Assert.Null(Sandvisor.App.Rail.ProcessAppUserModelId.TryGetCurrentPackageFullName());
    }

    [Fact]
    public async Task ShellExtBatchCommandLineAppxManifestAndCliUsageMeetWin11SparsePackageContract()
    {
        // 1. LauncherHelper.BuildBatchCommandLine formats multi-file command lines with Windows quote/backslash escaping.
        string appExe = @"C:\Program Files\Sandvisor\Sandvisor.App.exe";
        string batchCommandLine = InvokeShellExtBuildBatchCommandLine(
            appExe,
            "--run-ephemeral",
            [
                @"C:\Users\Alice\Downloads\first sample.exe",
                @"C:\Folder With Trailing Backslash\",
                @"C:\Quoted ""File""\run.bat",
                "   ",
            ]);

        Assert.Equal(
            "\"C:\\Program Files\\Sandvisor\\Sandvisor.App.exe\" --run-ephemeral "
            + "\"C:\\Users\\Alice\\Downloads\\first sample.exe\" "
            + "\"C:\\Folder With Trailing Backslash\\\\\" "
            + "\"C:\\Quoted \\\"File\\\"\\run.bat\"",
            batchCommandLine);

        string chooseBatchLine = InvokeShellExtBuildBatchCommandLine(
            appExe,
            "--choose",
            [@"C:\path1.exe", @"C:\path2.exe"]);
        Assert.Equal(
            "\"C:\\Program Files\\Sandvisor\\Sandvisor.App.exe\" --choose \"C:\\path1.exe\" \"C:\\path2.exe\"",
            chooseBatchLine);

        // 2. AppxManifest.xml declares CLSID, AllowExternalContent, Certum Publisher, 4 locales, and Explorer verbs.
        string repoRoot = TestFsHelpers.FindRepositoryRoot();
        string manifestPath = Path.Combine(repoRoot, "src", "Sandvisor.ShellExt", "Package", "AppxManifest.xml");
        Assert.True(File.Exists(manifestPath), $"AppxManifest.xml not found: '{manifestPath}'.");

        XDocument manifestDoc = XDocument.Load(manifestPath);
        XNamespace foundation = "http://schemas.microsoft.com/appx/manifest/foundation/windows10";
        XNamespace uap10 = "http://schemas.microsoft.com/appx/manifest/uap/windows10/10";
        XNamespace com = "http://schemas.microsoft.com/appx/manifest/com/windows10";
        XNamespace desktop5 = "http://schemas.microsoft.com/appx/manifest/desktop/windows10/5";
        XNamespace desktop6 = "http://schemas.microsoft.com/appx/manifest/desktop/windows10/6";

        XElement identity = Assert.Single(manifestDoc.Descendants(foundation + "Identity"));
        Assert.Equal(ModernContextMenuRegistrar.PackageName, identity.Attribute("Name")?.Value);
        Assert.Equal(ExpectedCertumPublisherSubject, identity.Attribute("Publisher")?.Value);
        Assert.Equal("neutral", identity.Attribute("ProcessorArchitecture")?.Value);

        XElement allowExternalContent = Assert.Single(manifestDoc.Descendants(uap10 + "AllowExternalContent"));
        Assert.Equal("true", allowExternalContent.Value.Trim(), ignoreCase: true);

        XElement registryWriteVirt = Assert.Single(manifestDoc.Descendants(desktop6 + "RegistryWriteVirtualization"));
        Assert.Equal("disabled", registryWriteVirt.Value.Trim(), ignoreCase: true);

        XElement fsWriteVirt = Assert.Single(manifestDoc.Descendants(desktop6 + "FileSystemWriteVirtualization"));
        Assert.Equal("disabled", fsWriteVirt.Value.Trim(), ignoreCase: true);

        string[] manifestLocales = manifestDoc.Descendants(foundation + "Resource")
            .Select(static e => e.Attribute("Language")?.Value ?? string.Empty)
            .OrderBy(static l => l, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        string[] expectedManifestLocales = ["en-us", "ja-jp", "zh-cn", "zh-tw"];
        Assert.Equal(expectedManifestLocales, manifestLocales, StringComparer.OrdinalIgnoreCase);

        Dictionary<string, XElement> comClassesById = manifestDoc.Descendants(com + "Class")
            .ToDictionary(
                static e => e.Attribute("Id")?.Value ?? string.Empty,
                static e => e,
                StringComparer.OrdinalIgnoreCase);
        Assert.Equal(2, comClassesById.Count);
        Assert.True(comClassesById.TryGetValue(ExpectedShellExtClsid, out XElement? selectionComClass));
        Assert.True(comClassesById.TryGetValue(ExpectedShellExtBackgroundClsid, out XElement? backgroundComClass));
        Assert.Equal(ModernContextMenuRegistrar.ShellExtDllFileName, selectionComClass.Attribute("Path")?.Value);
        Assert.Equal("STA", selectionComClass.Attribute("ThreadingModel")?.Value);
        Assert.Equal(ModernContextMenuRegistrar.ShellExtDllFileName, backgroundComClass.Attribute("Path")?.Value);
        Assert.Equal("STA", backgroundComClass.Attribute("ThreadingModel")?.Value);

        Dictionary<string, string> verbsByItemType = manifestDoc.Descendants(desktop5 + "ItemType")
            .ToDictionary(
                static e => e.Attribute("Type")?.Value ?? string.Empty,
                e => Assert.Single(e.Elements(desktop5 + "Verb")).Attribute("Clsid")?.Value ?? string.Empty,
                StringComparer.Ordinal);
        Assert.Equal(ExpectedShellExtClsid, verbsByItemType["*"]);
        Assert.Equal(ExpectedShellExtClsid, verbsByItemType["Directory"]);
        Assert.Equal(ExpectedShellExtBackgroundClsid, verbsByItemType[@"Directory\Background"]);

        // 3. Sandvisor.Cli --help reflects modern install-menu / uninstall-menu commands and rejects bad flags cleanly.
        using var helpOut = new StringWriter();
        using var helpErr = new StringWriter();
        int helpExitCode = await Sandvisor.Cli.Program.RunAsync(["--help"], outputWriter: helpOut, errorWriter: helpErr);
        Assert.Equal(0, helpExitCode);
        string helpText = helpOut.ToString();
        Assert.Contains("sandvisor install-menu", helpText, StringComparison.Ordinal);
        Assert.DoesNotContain("[icon-path]", helpText, StringComparison.Ordinal);
        Assert.Contains("sandvisor uninstall-menu", helpText, StringComparison.Ordinal);
        Assert.DoesNotContain("sandvisor-cli", helpText, StringComparison.Ordinal);

        using var badFlagOut = new StringWriter();
        using var badFlagErr = new StringWriter();
        int badFlagExitCode = await Sandvisor.Cli.Program.RunAsync(
            ["uninstall-menu", "--invalid-flag"],
            outputWriter: badFlagOut,
            errorWriter: badFlagErr);
        Assert.Equal(2, badFlagExitCode);
        Assert.Contains("--invalid-flag", badFlagErr.ToString(), StringComparison.Ordinal);

        // 4. Sandvisor.Cli validates --delivery flag values cleanly.
        using var badDeliveryOut = new StringWriter();
        using var badDeliveryErr = new StringWriter();
        int badDeliveryExit = await Sandvisor.Cli.Program.RunAsync(
            ["run", "--delivery", "invalid-mode", @"C:\sample.exe"],
            outputWriter: badDeliveryOut,
            errorWriter: badDeliveryErr);
        Assert.Equal(2, badDeliveryExit);

        // 5. LauncherHelper resolves Sandvisor.App.exe, sandvisor.exe, and icon strictly from the parent of ShellExt\.
        VerifyShellExtIsolatedInstallResolution();
    }

    private void VerifyShellExtIsolatedInstallResolution()
    {
        string mockInstallDir = Path.Combine(_tempRoot, "isolated-install");
        string mockShellExtDir = Path.Combine(mockInstallDir, ModernContextMenuRegistrar.ShellExtDirectoryName);
        Directory.CreateDirectory(mockShellExtDir);

        string expectedAppPath = Path.Combine(mockInstallDir, "Sandvisor.App.exe");
        string expectedCliPath = Path.Combine(mockInstallDir, "sandvisor.exe");

        string shellExtAssemblyPath = ResolveManagedShellExtAssemblyPath();
        byte[] assemblyBytes = File.ReadAllBytes(shellExtAssemblyPath);
        var loadContext = new AssemblyLoadContext("SandvisorShellExtPathResolutionTest", isCollectible: true);
        try
        {
            using var assemblyStream = new MemoryStream(assemblyBytes, writable: false);
            Assembly shellExtAssembly = loadContext.LoadFromStream(assemblyStream);
            Type launcherType = shellExtAssembly.GetType("Sandvisor.ShellExt.LauncherHelper", throwOnError: true)!;

            MethodInfo resolveInstallDir = launcherType.GetMethod("ResolveInstallDirectory", BindingFlags.Public | BindingFlags.Static, [typeof(string)])!;
            MethodInfo resolveAppPath = launcherType.GetMethod("ResolveAppPath", BindingFlags.Public | BindingFlags.Static, [typeof(string)])!;
            MethodInfo resolveCliPath = launcherType.GetMethod("ResolveCliPath", BindingFlags.Public | BindingFlags.Static, [typeof(string)])!;
            MethodInfo resolveIconLocation = launcherType.GetMethod("ResolveIconLocation", BindingFlags.Public | BindingFlags.Static, [typeof(string)])!;

            // Isolated ShellExt\ subfolder resolves parent install directory (with or without trailing separator).
            Assert.Equal(mockInstallDir, resolveInstallDir.Invoke(null, [mockShellExtDir]) as string);
            Assert.Equal(mockInstallDir, resolveInstallDir.Invoke(null, [mockShellExtDir + Path.DirectorySeparatorChar]) as string);
            Assert.Equal(expectedAppPath, resolveAppPath.Invoke(null, [mockShellExtDir]) as string);
            Assert.Equal(expectedCliPath, resolveCliPath.Invoke(null, [mockShellExtDir]) as string);

            // Non-ShellExt directory (e.g., legacy flat root) is rejected to prevent package identity leakage.
            Assert.Null(resolveInstallDir.Invoke(null, [mockInstallDir]));
            Assert.Null(resolveAppPath.Invoke(null, [mockInstallDir]));
            Assert.Null(resolveCliPath.Invoke(null, [mockInstallDir]));
            Assert.Null(resolveIconLocation.Invoke(null, [mockInstallDir]));

            // Icon falls back to sandvisor.exe when only CLI exists, and prefers Sandvisor.App.exe when present.
            File.WriteAllBytes(expectedCliPath, [0x4D, 0x5A]);
            Assert.Equal($"{expectedCliPath},0", resolveIconLocation.Invoke(null, [mockShellExtDir]) as string);

            File.WriteAllBytes(expectedAppPath, [0x4D, 0x5A]);
            Assert.Equal($"{expectedAppPath},0", resolveIconLocation.Invoke(null, [mockShellExtDir]) as string);
        }
        finally
        {
            loadContext.Unload();
        }
    }

    [Fact]
    public void ShellExtSchemeASlotVisibilityTitlesLaunchFlagsAndPathsFileSpillMeetSpec()
    {
        string shellExtAssemblyPath = ResolveManagedShellExtAssemblyPath();
        byte[] assemblyBytes = File.ReadAllBytes(shellExtAssemblyPath);
        var loadContext = new AssemblyLoadContext("SandvisorShellExtSchemeATest", isCollectible: true);
        try
        {
            using var assemblyStream = new MemoryStream(assemblyBytes, writable: false);
            Assembly shellExtAssembly = loadContext.LoadFromStream(assemblyStream);

            Type kindEnum = shellExtAssembly.GetType("Sandvisor.ShellExt.ShellSelectionKind", throwOnError: true)!;
            Type infoType = shellExtAssembly.GetType("Sandvisor.ShellExt.ShellSelectionInfo", throwOnError: true)!;
            Type slotEnum = shellExtAssembly.GetType("Sandvisor.ShellExt.SandvisorSubCommandSlot", throwOnError: true)!;
            Type launcherType = shellExtAssembly.GetType("Sandvisor.ShellExt.LauncherHelper", throwOnError: true)!;

            MethodInfo resolveState = launcherType.GetMethod("ResolveSubCommandState", BindingFlags.Public | BindingFlags.Static)!;
            MethodInfo resolveTitle = launcherType.GetMethod("ResolveSubCommandTitle", BindingFlags.Public | BindingFlags.Static)!;
            MethodInfo resolveFlags = launcherType.GetMethod("ResolveLaunchFlags", BindingFlags.Public | BindingFlags.Static)!;
            MethodInfo buildInvocation = launcherType.GetMethod("BuildInvocationCommandLine", BindingFlags.Public | BindingFlags.Static)!;

            object MakeInfo(string kindName, int count) =>
                Activator.CreateInstance(infoType, [Enum.Parse(kindEnum, kindName), count])!;

            object Slot(string name) => Enum.Parse(slotEnum, name);

            // 1. MixedMapReadOnly (slot 4) is HIDDEN for every non-Mixed selection and ENABLED only for Mixed.
            foreach (string nonMixed in new[] { "SingleFile", "MultiFiles", "SingleFolder", "MultiFolders", "FolderBackground" })
            {
                object info = MakeInfo(nonMixed, nonMixed.StartsWith("Multi", StringComparison.Ordinal) ? 3 : 1);
                Assert.Equal(2, Convert.ToInt32(resolveState.Invoke(null, [Slot("MixedMapReadOnly"), info]), CultureInfo.InvariantCulture));
                Assert.Equal(0, Convert.ToInt32(resolveState.Invoke(null, [Slot("PrimaryDisposable"), info]), CultureInfo.InvariantCulture));
                Assert.Equal(0, Convert.ToInt32(resolveState.Invoke(null, [Slot("SecondaryDisposable"), info]), CultureInfo.InvariantCulture));
                Assert.Equal(0, Convert.ToInt32(resolveState.Invoke(null, [Slot("ChooseOptions"), info]), CultureInfo.InvariantCulture));
            }

            object mixedInfo = MakeInfo("Mixed", 5);
            Assert.Equal(0, Convert.ToInt32(resolveState.Invoke(null, [Slot("MixedMapReadOnly"), mixedInfo]), CultureInfo.InvariantCulture));

            object noneInfo = MakeInfo("None", 0);
            Assert.Equal(2, Convert.ToInt32(resolveState.Invoke(null, [Slot("PrimaryDisposable"), noneInfo]), CultureInfo.InvariantCulture));

            // 2. Titles include dynamic item counts for multi-select & Mixed, and launch flags match Scheme A
            //    (NEVER one-click map-rw!).
            string multiFilesTitle = Assert.IsType<string>(resolveTitle.Invoke(null, [Slot("PrimaryDisposable"), MakeInfo("MultiFiles", 4)]));
            Assert.Contains("4", multiFilesTitle, StringComparison.Ordinal);

            string multiFoldersCopyTitle = Assert.IsType<string>(resolveTitle.Invoke(null, [Slot("SecondaryDisposable"), MakeInfo("MultiFolders", 2)]));
            Assert.Contains("2", multiFoldersCopyTitle, StringComparison.Ordinal);

            object? singleFileSecondaryFlags = resolveFlags.Invoke(null, [Slot("SecondaryDisposable"), MakeInfo("SingleFile", 1)]);
            Assert.Contains("--map-ro", singleFileSecondaryFlags?.ToString() ?? string.Empty, StringComparison.Ordinal);

            object? singleFolderSecondaryFlags = resolveFlags.Invoke(null, [Slot("SecondaryDisposable"), MakeInfo("SingleFolder", 1)]);
            Assert.Contains("--copy-ephemeral", singleFolderSecondaryFlags?.ToString() ?? string.Empty, StringComparison.Ordinal);

            object? mixedMapRoFlags = resolveFlags.Invoke(null, [Slot("MixedMapReadOnly"), mixedInfo]);
            Assert.Contains("--map-ro", mixedMapRoFlags?.ToString() ?? string.Empty, StringComparison.Ordinal);

            // Verify NO subcommand slot ever emits map-rw!
            foreach (string kindName in new[] { "SingleFile", "MultiFiles", "SingleFolder", "MultiFolders", "FolderBackground", "Mixed" })
            {
                object info = MakeInfo(kindName, 2);
                foreach (string slotName in Enum.GetNames(slotEnum))
                {
                    string flagsText = resolveFlags.Invoke(null, [Slot(slotName), info])?.ToString() ?? string.Empty;
                    Assert.DoesNotContain("map-rw", flagsText, StringComparison.OrdinalIgnoreCase);
                }
            }

            // 3. BuildInvocationCommandLine spills to --paths-file when > 32 paths, into isolated temp root.
            string isolatedSpillRoot = Path.Combine(_tempRoot, "shellext-spill");
            List<string> fortyPaths = [];
            for (int i = 0; i < 40; i++)
            {
                fortyPaths.Add($@"C:\Work\Sample\item_{i:D2}.txt");
            }

            object?[] invokeArgs =
            [
                @"C:\Program Files\Sandvisor\sandvisor.exe",
                "run --mode ephemeral --delivery auto",
                fortyPaths,
                null,
                isolatedSpillRoot,
            ];
            string? spilledCmdLine = Assert.IsType<string>(buildInvocation.Invoke(null, invokeArgs));
            string? tempPathsFile = Assert.IsType<string>(invokeArgs[3]);
            Assert.Contains("--paths-file", spilledCmdLine, StringComparison.Ordinal);
            Assert.True(File.Exists(tempPathsFile));
            IReadOnlyList<string> roundTripped = PathsFileHelper.ReadAndConsumePathsFile(tempPathsFile, isolatedSpillRoot);
            Assert.Equal(40, roundTripped.Count);
            Assert.Equal(fortyPaths[0], roundTripped[0]);
            Assert.Equal(fortyPaths[39], roundTripped[39]);
            Assert.False(File.Exists(tempPathsFile));
        }
        finally
        {
            loadContext.Unload();
        }
    }

    [Fact]
    public void PathSafetyAnalyzerClassifiesHostInstalledExecutablesPortableAppsInstallersAndFolders()
    {
        string programFilesApp = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "Contoso",
            "ContosoApp.exe");
        string windowsNotepad = Path.Combine(Environment.SystemDirectory, "notepad.exe");
        string portableExe = Path.Combine(_tempRoot, "MyPortableTool.exe");
        string setupExe = Path.Combine(_tempRoot, "AppSetup.exe");
        string msiPackage = Path.Combine(_tempRoot, "Bundle.msi");
        string documentFile = Path.Combine(_tempRoot, "notes.pdf");
        string targetFolder = Path.Combine(_tempRoot, "project-folder");

        File.WriteAllBytes(portableExe, []);
        File.WriteAllBytes(setupExe, []);
        File.WriteAllBytes(msiPackage, []);
        File.WriteAllBytes(documentFile, []);
        Directory.CreateDirectory(targetFolder);

        PathAnalysisResult hostProgramFiles = PathSafetyAnalyzer.Analyze(programFilesApp);
        Assert.Equal(DropTargetKind.HostInstalledExecutable, hostProgramFiles.Kind);
        Assert.True(hostProgramFiles.RequiresHostInstallWarning);
        Assert.False(string.IsNullOrWhiteSpace(hostProgramFiles.WarningMessage));

        PathAnalysisResult hostSystemExe = PathSafetyAnalyzer.Analyze(windowsNotepad);
        Assert.Equal(DropTargetKind.HostInstalledExecutable, hostSystemExe.Kind);
        Assert.True(hostSystemExe.RequiresHostInstallWarning);
        Assert.False(string.IsNullOrWhiteSpace(hostSystemExe.WarningMessage));

        PathAnalysisResult portableResult = PathSafetyAnalyzer.Analyze(portableExe);
        Assert.Equal(DropTargetKind.PortableExecutable, portableResult.Kind);
        Assert.False(portableResult.RequiresHostInstallWarning);
        Assert.Null(portableResult.WarningMessage);

        PathAnalysisResult setupResult = PathSafetyAnalyzer.Analyze(setupExe);
        Assert.Equal(DropTargetKind.Installer, setupResult.Kind);
        Assert.False(setupResult.RequiresHostInstallWarning);
        Assert.Null(setupResult.WarningMessage);

        PathAnalysisResult msiResult = PathSafetyAnalyzer.Analyze(msiPackage);
        Assert.Equal(DropTargetKind.Installer, msiResult.Kind);
        Assert.False(msiResult.RequiresHostInstallWarning);
        Assert.Null(msiResult.WarningMessage);

        PathAnalysisResult folderResult = PathSafetyAnalyzer.Analyze(targetFolder);
        Assert.Equal(DropTargetKind.Folder, folderResult.Kind);
        Assert.False(folderResult.RequiresHostInstallWarning);
        Assert.Null(folderResult.WarningMessage);

        PathAnalysisResult documentResult = PathSafetyAnalyzer.Analyze(documentFile);
        Assert.Equal(DropTargetKind.DocumentOrScript, documentResult.Kind);
        Assert.False(documentResult.RequiresHostInstallWarning);
        Assert.Null(documentResult.WarningMessage);
    }

    [Fact]
    public void SandvisorLocalizerSwitchesLanguagesLiveAndExposesDynamicRegistry()
    {
        IReadOnlyList<LanguageDescriptor> supported = SandvisorLocalizer.SupportedLanguages;
        Assert.Equal(4, supported.Count);

        Assert.Equal(SandvisorLocalizer.EnglishLanguageCode, supported[0].Code);
        Assert.Equal("English", supported[0].NativeName);
        Assert.Contains("en", supported[0].CulturePrefixes);

        Assert.Equal(SandvisorLocalizer.SimplifiedChineseLanguageCode, supported[1].Code);
        Assert.Equal("简体中文", supported[1].NativeName);
        Assert.Contains("zh-Hans", supported[1].CulturePrefixes);
        Assert.Contains("zh-CN", supported[1].CulturePrefixes);
        Assert.Contains("zh-SG", supported[1].CulturePrefixes);

        Assert.Equal(SandvisorLocalizer.TraditionalChineseLanguageCode, supported[2].Code);
        Assert.Equal("繁體中文", supported[2].NativeName);
        Assert.Contains("zh-Hant", supported[2].CulturePrefixes);
        Assert.Contains("zh-TW", supported[2].CulturePrefixes);
        Assert.Contains("zh-HK", supported[2].CulturePrefixes);
        Assert.Contains("zh-MO", supported[2].CulturePrefixes);

        Assert.Equal(SandvisorLocalizer.JapaneseLanguageCode, supported[3].Code);
        Assert.Equal("日本語", supported[3].NativeName);
        Assert.Contains("ja", supported[3].CulturePrefixes);

        Assert.Equal(s_expectedSupportedLanguageCodes, SandvisorLocalizer.SupportedLanguageCodes);

        int changeEventCount = 0;
        void OnLanguageChanged()
        {
            changeEventCount++;
        }

        SandvisorLocalizer.LanguageChanged += OnLanguageChanged;
        try
        {
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            Assert.Equal(SandvisorLocalizer.EnglishLanguageCode, SandvisorLocalizer.EffectiveLanguage);

            string[] keysToVerify =
            [
                "Nav.QuickLaunch",
                "Home.DropTitle",
                "ContextMenu.RunEphemeral",
                "ContextMenu.RunPersistent",
                "ContextMenu.ChooseProfile",
                "PathWarning.HostInstalled",
                "Network.ModeInternetOnly",
                "Settings.Title",
            ];

            var englishValues = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (string key in keysToVerify)
            {
                string value = SandvisorLocalizer.Get(key);
                Assert.False(string.IsNullOrWhiteSpace(value));
                Assert.NotEqual(key, value);
                englishValues[key] = value;
            }

            string englishAppHome = Loc.GetApp("Nav.Home");
            string englishAppVpn = Loc.GetApp("Home.LaunchStepVpn");
            Assert.False(string.IsNullOrWhiteSpace(englishAppHome));
            Assert.False(string.IsNullOrWhiteSpace(englishAppVpn));

            int eventsBeforeSwitch = changeEventCount;

            // Switch to Simplified Chinese (zh-CN).
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            Assert.Equal(SandvisorLocalizer.SimplifiedChineseLanguageCode, SandvisorLocalizer.EffectiveLanguage);
            Assert.Equal(eventsBeforeSwitch + 1, changeEventCount);

            var zhCnValues = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (string key in keysToVerify)
            {
                string value = SandvisorLocalizer.Get(key);
                Assert.False(string.IsNullOrWhiteSpace(value));
                Assert.NotEqual(key, value);
                Assert.NotEqual(englishValues[key], value);
                zhCnValues[key] = value;
            }

            string zhCnAppHome = Loc.GetApp("Nav.Home");
            string zhCnAppVpn = Loc.GetApp("Home.LaunchStepVpn");
            Assert.NotEqual(englishAppHome, zhCnAppHome);
            Assert.NotEqual(englishAppVpn, zhCnAppVpn);

            // Switch to Traditional Chinese (zh-TW).
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.TraditionalChineseLanguageCode);
            Assert.Equal(SandvisorLocalizer.TraditionalChineseLanguageCode, SandvisorLocalizer.EffectiveLanguage);
            Assert.Equal(eventsBeforeSwitch + 2, changeEventCount);

            foreach (string key in keysToVerify)
            {
                string value = SandvisorLocalizer.Get(key);
                Assert.False(string.IsNullOrWhiteSpace(value));
                Assert.NotEqual(key, value);
                Assert.NotEqual(englishValues[key], value);
                Assert.NotEqual(zhCnValues[key], value);
            }

            string zhTwAppHome = Loc.GetApp("Nav.Home");
            string zhTwAppVpn = Loc.GetApp("Home.LaunchStepVpn");
            Assert.NotEqual(englishAppHome, zhTwAppHome);
            Assert.NotEqual(zhCnAppHome, zhTwAppHome);
            Assert.NotEqual(zhCnAppVpn, zhTwAppVpn);

            // Switch to Japanese (ja-JP).
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.JapaneseLanguageCode);
            Assert.Equal(SandvisorLocalizer.JapaneseLanguageCode, SandvisorLocalizer.EffectiveLanguage);
            Assert.Equal(eventsBeforeSwitch + 3, changeEventCount);

            foreach (string key in keysToVerify)
            {
                string value = SandvisorLocalizer.Get(key);
                Assert.False(string.IsNullOrWhiteSpace(value));
                Assert.NotEqual(key, value);
                Assert.NotEqual(englishValues[key], value);
            }

            string jaAppHome = Loc.GetApp("Nav.Home");
            string jaAppVpn = Loc.GetApp("Home.LaunchStepVpn");
            Assert.NotEqual(englishAppHome, jaAppHome);
            Assert.NotEqual(zhCnAppHome, jaAppHome);
            Assert.NotEqual(zhTwAppHome, jaAppHome);
            Assert.NotEqual(englishAppVpn, jaAppVpn);

            // Switch back to English (en-US).
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            Assert.Equal(SandvisorLocalizer.EnglishLanguageCode, SandvisorLocalizer.EffectiveLanguage);
            Assert.Equal(eventsBeforeSwitch + 4, changeEventCount);
        }
        finally
        {
            SandvisorLocalizer.LanguageChanged -= OnLanguageChanged;
        }
    }

    [Fact]
    public void SandvisorLocalizerResolvesBcp47CulturesAndPerKeyFallbacks()
    {
        IReadOnlyList<LanguageDescriptor> builtIn = SandvisorLocalizer.SupportedLanguages;

        // Exact & subtag-prefix matches across all 4 built-in locales (en-US, zh-CN, zh-TW, ja-JP).
        Assert.Equal("en-US", SandvisorLocalizer.ResolveLanguageCode("en-US", builtIn));
        Assert.Equal("en-US", SandvisorLocalizer.ResolveLanguageCode("en-GB", builtIn));
        Assert.Equal("en-US", SandvisorLocalizer.ResolveLanguageCode("en", builtIn));
        Assert.Equal("zh-CN", SandvisorLocalizer.ResolveLanguageCode("zh-CN", builtIn));
        Assert.Equal("zh-CN", SandvisorLocalizer.ResolveLanguageCode("zh-Hans", builtIn));
        Assert.Equal("zh-CN", SandvisorLocalizer.ResolveLanguageCode("zh-Hans-CN", builtIn));
        Assert.Equal("zh-CN", SandvisorLocalizer.ResolveLanguageCode("zh-SG", builtIn));
        Assert.Equal("zh-TW", SandvisorLocalizer.ResolveLanguageCode("zh-TW", builtIn));
        Assert.Equal("zh-TW", SandvisorLocalizer.ResolveLanguageCode("zh-Hant", builtIn));
        Assert.Equal("zh-TW", SandvisorLocalizer.ResolveLanguageCode("zh-Hant-TW", builtIn));
        Assert.Equal("zh-TW", SandvisorLocalizer.ResolveLanguageCode("zh-Hant-HK", builtIn));
        Assert.Equal("zh-TW", SandvisorLocalizer.ResolveLanguageCode("zh-HK", builtIn));
        Assert.Equal("zh-TW", SandvisorLocalizer.ResolveLanguageCode("zh-MO", builtIn));
        Assert.Equal("ja-JP", SandvisorLocalizer.ResolveLanguageCode("ja", builtIn));
        Assert.Equal("ja-JP", SandvisorLocalizer.ResolveLanguageCode("ja-JP", builtIn));

        // Unknown / unsupported / empty cultures fall back cleanly to en-US.
        Assert.Equal("en-US", SandvisorLocalizer.ResolveLanguageCode("fr-FR", builtIn));
        Assert.Equal("en-US", SandvisorLocalizer.ResolveLanguageCode("de-DE", builtIn));
        Assert.Equal("en-US", SandvisorLocalizer.ResolveLanguageCode(string.Empty, builtIn));
        Assert.Equal("en-US", SandvisorLocalizer.ResolveLanguageCode(null, builtIn));

        // When zh-TW is absent from a reduced descriptor set, Traditional Chinese tags must never be hijacked into zh-CN.
        LanguageDescriptor[] zhCnOnly =
        [
            new LanguageDescriptor("en-US", "English", ["en"], "en-US"),
            new LanguageDescriptor("zh-CN", "简体中文", ["zh-Hans", "zh-CN", "zh-SG"], "en-US"),
        ];
        Assert.Equal("en-US", SandvisorLocalizer.ResolveLanguageCode("zh-TW", zhCnOnly));
        Assert.Equal("en-US", SandvisorLocalizer.ResolveLanguageCode("zh-Hant", zhCnOnly));
        Assert.Equal("en-US", SandvisorLocalizer.ResolveLanguageCode("zh-HK", zhCnOnly));
        Assert.Equal("en-US", SandvisorLocalizer.ResolveLanguageCode("zh-MO", zhCnOnly));

        // Extended descriptors (including ambiguous pt-BR/pt-PT) resolve deterministically.
        LanguageDescriptor[] extended =
        [
            new LanguageDescriptor("en-US", "English", ["en"], "en-US"),
            new LanguageDescriptor("zh-CN", "简体中文", ["zh-Hans", "zh-CN", "zh-SG"], "en-US"),
            new LanguageDescriptor("zh-TW", "繁體中文", ["zh-Hant", "zh-TW", "zh-HK", "zh-MO"], "zh-CN"),
            new LanguageDescriptor("ja-JP", "日本語", ["ja"], "en-US"),
            new LanguageDescriptor("pt-BR", "Português (Brasil)", [], "en-US"),
            new LanguageDescriptor("pt-PT", "Português (Portugal)", [], "en-US"),
        ];

        Assert.Equal("zh-TW", SandvisorLocalizer.ResolveLanguageCode("zh-Hant-HK", extended));
        Assert.Equal("zh-TW", SandvisorLocalizer.ResolveLanguageCode("zh-HK", extended));
        Assert.Equal("zh-TW", SandvisorLocalizer.ResolveLanguageCode("zh-MO", extended));
        Assert.Equal("ja-JP", SandvisorLocalizer.ResolveLanguageCode("ja", extended));
        Assert.Equal("pt-BR", SandvisorLocalizer.ResolveLanguageCode("pt-BR", extended));
        Assert.Equal("en-US", SandvisorLocalizer.ResolveLanguageCode("pt-AO", extended));

        // Per-key fallback chain: activeLocale -> descriptor.FallbackCode -> en-US -> key.
        var syntheticCatalogs = new Dictionary<string, FrozenDictionary<string, string>>(StringComparer.OrdinalIgnoreCase)
        {
            ["en-US"] = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["Key.All"] = "English All",
                ["Key.ZhFallback"] = "English Fallback",
                ["Key.EnOnly"] = "English Only",
            }.ToFrozenDictionary(StringComparer.Ordinal),
            ["zh-CN"] = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["Key.All"] = "简体全部",
                ["Key.ZhFallback"] = "简体回退",
            }.ToFrozenDictionary(StringComparer.Ordinal),
            ["zh-TW"] = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["Key.All"] = "繁體全部",
            }.ToFrozenDictionary(StringComparer.Ordinal),
        };

        Assert.Equal("繁體全部", SandvisorLocalizer.LookupFromCatalogs(syntheticCatalogs, "zh-TW", "Key.All", extended));
        Assert.Equal("简体回退", SandvisorLocalizer.LookupFromCatalogs(syntheticCatalogs, "zh-TW", "Key.ZhFallback", extended));
        Assert.Equal("English Only", SandvisorLocalizer.LookupFromCatalogs(syntheticCatalogs, "zh-TW", "Key.EnOnly", extended));
        Assert.Equal("Key.Missing", SandvisorLocalizer.LookupFromCatalogs(syntheticCatalogs, "zh-TW", "Key.Missing", extended));
    }

    [Fact]
    public void AllProjectLocaleCatalogsHaveCompleteKeyPlaceholderAndTerminologyParity()
    {
        // 1. Embedded Sandvisor.Core catalogs.
        FrozenDictionary<string, FrozenDictionary<string, string>> coreCatalogs =
            LocaleCatalogLoader.LoadEmbeddedJsonLocales(
                typeof(SandvisorLocalizer).Assembly,
                "Locales",
                TestLocaleJsonContext.Default.DictionaryStringString);
        AssertCatalogSetParity("Sandvisor.Core", coreCatalogs, forbidMiddot: false);

        // 2. Embedded Sandvisor.App catalogs.
        FrozenDictionary<string, FrozenDictionary<string, string>> appCatalogs =
            LocaleCatalogLoader.LoadEmbeddedJsonLocales(
                typeof(Loc).Assembly,
                "AppLocales",
                TestLocaleJsonContext.Default.DictionaryStringString);
        AssertCatalogSetParity("Sandvisor.App", appCatalogs, forbidMiddot: true);

        string repoRoot = TestFsHelpers.FindRepositoryRoot();

        // 3. Sandvisor.Setup JSON locale files on disk (including Tooltip.LanguageSwitch for LanguageMenuTooltip).
        string setupLocalesDir = Path.Combine(repoRoot, "src", "Sandvisor.Setup", "Localization", "Locales");
        Dictionary<string, FrozenDictionary<string, string>> setupCatalogs = LoadJsonLocalesFromDirectory(setupLocalesDir);
        AssertCatalogSetParity("Sandvisor.Setup", setupCatalogs, forbidMiddot: false);
        for (int i = 0; i < s_expectedLocaleCodes.Length; i++)
        {
            string localeCode = s_expectedLocaleCodes[i];
            Assert.True(
                setupCatalogs[localeCode].TryGetValue("Tooltip.LanguageSwitch", out string? tooltip)
                && !string.IsNullOrWhiteSpace(tooltip),
                $"Sandvisor.Setup ({localeCode}): missing or empty Tooltip.LanguageSwitch for SetupLoc.LanguageMenuTooltip.");
        }

        // 4. Sandvisor.ShellExt linked/local JSON locale files.
        Dictionary<string, FrozenDictionary<string, string>> shellExtCatalogs = LoadShellExtLocaleCatalogs(repoRoot);
        AssertCatalogSetParity("Sandvisor.ShellExt", shellExtCatalogs, forbidMiddot: false);
    }

    [Fact]
    public void SetupCompleteScreenIsMinimalAndInstallerStagesShellExtPayload()
    {
        string repoRoot = TestFsHelpers.FindRepositoryRoot();

        // 1. Setup Complete screen omits CompleteSubtitle and uses the minimal Lucide CircleCheck outline paths.
        string setupMainWindowPath = Path.Combine(repoRoot, "src", "Sandvisor.Setup", "MainWindow.axaml");
        Assert.True(File.Exists(setupMainWindowPath), $"Setup MainWindow.axaml not found: '{setupMainWindowPath}'.");

        string setupXaml = File.ReadAllText(setupMainWindowPath);
        Assert.DoesNotContain("CompleteSubtitle", setupXaml, StringComparison.Ordinal);

        XDocument setupDoc = XDocument.Load(setupMainWindowPath);
        XElement completeScreen = Assert.Single(
            setupDoc.Descendants(),
            static e => string.Equals(e.Name.LocalName, "StackPanel", StringComparison.Ordinal)
                && string.Equals(e.Attribute("IsVisible")?.Value, "{Binding IsCompleteScreen}", StringComparison.Ordinal));

        Assert.Contains(
            completeScreen.Descendants(),
            static e => string.Equals(e.Name.LocalName, "TextBlock", StringComparison.Ordinal)
                && string.Equals(e.Attribute("Text")?.Value, "{Binding CompleteHeadline}", StringComparison.Ordinal));

        List<string> completePathData = completeScreen.Descendants()
            .Where(static e => string.Equals(e.Name.LocalName, "Path", StringComparison.Ordinal))
            .Select(static e => e.Attribute("Data")?.Value ?? string.Empty)
            .ToList();

        Assert.Contains("M12,2 A10,10 0 1,1 12,22 A10,10 0 1,1 12,2 Z", completePathData);
        Assert.Contains("M9,12 L11,14 L15,10", completePathData);

        // 2. Installer build script stages ShellExt\Sandvisor.ShellExt.dll in an isolated subfolder
        //    while keeping Assets\ at install root for unpackaged toast notifications.
        string buildInstallerPath = Path.Combine(repoRoot, "scripts", "Build-Installer.ps1");
        Assert.True(File.Exists(buildInstallerPath), $"Build-Installer.ps1 not found: '{buildInstallerPath}'.");

        string installerScript = File.ReadAllText(buildInstallerPath);
        Assert.Contains("Sandvisor.ShellExt.csproj", installerScript, StringComparison.Ordinal);
        Assert.Contains(@"ShellExt\Sandvisor.ShellExt.dll", installerScript, StringComparison.Ordinal);
        Assert.Contains(@"Assets\StoreLogo.png", installerScript, StringComparison.Ordinal);
        Assert.Contains(@"Assets\Square150x150Logo.png", installerScript, StringComparison.Ordinal);
        Assert.Contains(@"Assets\Square44x44Logo.png", installerScript, StringComparison.Ordinal);

        Assert.Contains("Sandvisor.App.exe", installerScript, StringComparison.Ordinal);
        Assert.Contains("Sandvisor.Service.exe", installerScript, StringComparison.Ordinal);
        Assert.Contains("Sandvisor.GuestAgent.exe", installerScript, StringComparison.Ordinal);
        Assert.Contains("sandvisor.exe", installerScript, StringComparison.Ordinal);

        // 3. Release signing workflow signs sandvisor.exe and ShellExt\Sandvisor.ShellExt.dll, and packs ShellExt\Sandvisor.ShellExt.msix.
        string releaseWorkflowPath = Path.Combine(repoRoot, ".github", "workflows", "release.yml");
        Assert.True(File.Exists(releaseWorkflowPath), $"release.yml not found: '{releaseWorkflowPath}'.");

        string releaseWorkflow = File.ReadAllText(releaseWorkflowPath);
        Assert.Contains("sandvisor.exe", releaseWorkflow, StringComparison.Ordinal);
        Assert.Contains(@"ShellExt\Sandvisor.ShellExt.dll", releaseWorkflow, StringComparison.Ordinal);
        Assert.Contains(@"ShellExt\Sandvisor.ShellExt.msix", releaseWorkflow, StringComparison.Ordinal);
    }

    [Fact]
    public void UnifiedAutoCleanKeepDataTerminologyIsConsistentAcrossAllFourLocales()
    {
        (string Code, string ExpectedFileHandling, string ExpectedAutoClean, string ExpectedKeepData)[] locales =
        [
            (SandvisorLocalizer.EnglishLanguageCode, "File handling", "Auto-clean", "Keep data"),
            (SandvisorLocalizer.SimplifiedChineseLanguageCode, "传入方式", "自动清理", "保留数据"),
            (SandvisorLocalizer.TraditionalChineseLanguageCode, "傳入方式", "自動清除", "保留資料"),
            (SandvisorLocalizer.JapaneseLanguageCode, "取り込み方式", "自動消去", "データ保持"),
        ];

        string[] multiContextMenuFormatKeys =
        [
            "ContextMenu.RunEphemeralMultiFilesFormat",
            "ContextMenu.RunPersistentMultiFilesFormat",
            "ContextMenu.OpenReadOnlyEphemeralMultiFilesFormat",
            "ContextMenu.OpenFolderEphemeralMultiFormat",
            "ContextMenu.OpenFolderPersistentMultiFormat",
            "ContextMenu.CopyFolderEphemeralMultiFormat",
            "ContextMenu.OpenMixedEphemeralFormat",
            "ContextMenu.OpenMixedPersistentFormat",
            "ContextMenu.CopyAllEphemeralFormat",
            "ContextMenu.MapAllReadOnlyEphemeralFormat",
        ];

        string[] legacyTerms =
        [
            "Disposable",
            "Persistent",
            "一次性",
            "持久",
            "文件方式",
            "檔案方式",
            "ファイル方式",
            "使い捨て",
            "永続",
        ];

        foreach ((string code, string expectedFileHandling, string expectedAutoClean, string expectedKeepData) in locales)
        {
            SandvisorLocalizer.SetLanguage(code);

            // Core + App lifecycle terms stay 100% aligned across Home, Enum, Launch Options, and Explorer Context Menu.
            Assert.Equal(expectedAutoClean, SandvisorLocalizer.Get("Home.PrefAutoClean"));
            Assert.Equal(expectedKeepData, SandvisorLocalizer.Get("Home.PrefKeepData"));
            Assert.Equal(expectedAutoClean, SandvisorLocalizer.Get("Enum.Lifecycle.Ephemeral"));
            Assert.Equal(expectedKeepData, SandvisorLocalizer.Get("Enum.Lifecycle.Persistent"));
            Assert.Equal(expectedAutoClean, Loc.GetApp("LaunchOptions.TargetNewDisposable"));
            Assert.Equal(expectedKeepData, Loc.GetApp("LaunchOptions.TargetNewPersistent"));

            // File handling label stays identical between Home and Launch Options.
            Assert.Equal(expectedFileHandling, Loc.GetApp("Home.FileAccess"));
            Assert.Equal(expectedFileHandling, Loc.GetApp("LaunchOptions.DeliverySection"));

            string runEphemeral = SandvisorLocalizer.Get("ContextMenu.RunEphemeral");
            string runPersistent = SandvisorLocalizer.Get("ContextMenu.RunPersistent");
            Assert.Contains(expectedAutoClean, runEphemeral, StringComparison.Ordinal);
            Assert.Contains(expectedKeepData, runPersistent, StringComparison.Ordinal);

            // Multi-item Context Menu formats must never produce awkward double parentheses like ") (".
            foreach (string formatKey in multiContextMenuFormatKeys)
            {
                string formatted = SandvisorLocalizer.Format(formatKey, 3);
                Assert.Contains("3", formatted, StringComparison.Ordinal);
                Assert.DoesNotContain(") (", formatted, StringComparison.Ordinal);
                Assert.DoesNotContain("）（", formatted, StringComparison.Ordinal);
                Assert.DoesNotContain(")(", formatted, StringComparison.Ordinal);

                foreach (string legacy in legacyTerms)
                {
                    Assert.DoesNotContain(legacy, formatted, StringComparison.OrdinalIgnoreCase);
                }
            }
        }

        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
        Assert.Equal("Run in Sandbox (Auto-clean)", SandvisorLocalizer.Get("ContextMenu.RunEphemeral"));
        Assert.Equal("Run in Sandbox (Keep data)", SandvisorLocalizer.Get("ContextMenu.RunPersistent"));
    }

    [Fact]
    public void WindowsToastIdentityRegistersAndCleansUpAumidAndActivatorInRegistry()
    {
        string fakeInstallDir = Path.Combine(_tempRoot, "ToastInstall");
        string fakeAssetsDir = Path.Combine(fakeInstallDir, "Assets");
        Directory.CreateDirectory(fakeAssetsDir);

        string fakeExe = Path.Combine(fakeInstallDir, "Sandvisor.App.exe");
        string fakeIcon = Path.Combine(fakeAssetsDir, "Square44x44Logo.png");
        File.WriteAllText(fakeExe, "stub");
        File.WriteAllText(fakeIcon, "stub");

        string isolatedClassesBase = $@"{_testRegistryBasePath}\ToastClasses";
        WindowsToastIdentity.Register(fakeExe, iconPath: null, Registry.CurrentUser, isolatedClassesBase);

        using (RegistryKey? appIdKey = Registry.CurrentUser.OpenSubKey(
            WindowsToastIdentity.BuildAppUserModelIdSubKeyPath(isolatedClassesBase),
            writable: false))
        {
            Assert.NotNull(appIdKey);
            Assert.Equal(WindowsToastIdentity.DisplayName, appIdKey.GetValue("DisplayName"));
            Assert.Equal(fakeIcon, appIdKey.GetValue("IconUri"));
            Assert.Equal(WindowsToastIdentity.IconBackgroundColorTransparent, appIdKey.GetValue("IconBackgroundColor"));
            Assert.Equal(WindowsToastIdentity.ToastActivatorClsidBraced, appIdKey.GetValue("CustomActivator"));
        }

        using (RegistryKey? localServerKey = Registry.CurrentUser.OpenSubKey(
            $@"{WindowsToastIdentity.BuildActivatorClsidSubKeyPath(isolatedClassesBase)}\LocalServer32",
            writable: false))
        {
            Assert.NotNull(localServerKey);
            Assert.Equal(
                $"\"{fakeExe}\" {WindowsToastIdentity.ToastActivatedArgument}",
                localServerKey.GetValue(string.Empty));
        }

        Assert.True(WindowsToastIdentity.IsRegisteredForExecutable(fakeExe, Registry.CurrentUser, isolatedClassesBase));
        Assert.False(WindowsToastIdentity.IsRegisteredForExecutable(
            Path.Combine(_tempRoot, "OtherInstall", "Sandvisor.App.exe"),
            Registry.CurrentUser,
            isolatedClassesBase));

        WindowsToastIdentity.Unregister(Registry.CurrentUser, isolatedClassesBase);

        Assert.False(WindowsToastIdentity.IsRegisteredForExecutable(fakeExe, Registry.CurrentUser, isolatedClassesBase));

        Assert.Null(Registry.CurrentUser.OpenSubKey(
            WindowsToastIdentity.BuildAppUserModelIdSubKeyPath(isolatedClassesBase),
            writable: false));
        Assert.Null(Registry.CurrentUser.OpenSubKey(
            WindowsToastIdentity.BuildActivatorClsidSubKeyPath(isolatedClassesBase),
            writable: false));
    }

    [Fact]
    public void ToastXmlBuilderGeneratesValidEscapedStandardAndProgressPayloadsAndRoundTripsSandboxId()
    {
        string standardXml = ToastXmlBuilder.BuildStandardToastXml(
            title: "Started <R&D> \"App\"",
            message: "setup & patch <v1>.exe\x01",
            severity: NativeNotificationSeverity.Info,
            sandboxIdToOpen: "sbx-alpha/1&2");

        XDocument standardDoc = XDocument.Parse(standardXml);
        XElement toastElement = Assert.IsType<XElement>(standardDoc.Root);
        string? launchAttr = toastElement.Attribute("launch")?.Value;
        Assert.True(ToastXmlBuilder.TryParseSandboxIdFromArguments(launchAttr, out string? parsedSandboxId));
        Assert.Equal("sbx-alpha/1&2", parsedSandboxId);
        Assert.Null(toastElement.Attribute("duration"));
        Assert.Null(toastElement.Attribute("scenario"));
        Assert.NotNull(toastElement.Element("audio"));
        Assert.Equal("true", toastElement.Element("audio")!.Attribute("silent")?.Value);

        string errorXml = ToastXmlBuilder.BuildStandardToastXml(
            title: "Launch failed",
            message: "Service unreachable",
            severity: NativeNotificationSeverity.Error);
        XDocument errorDoc = XDocument.Parse(errorXml);
        Assert.Null(errorDoc.Root!.Attribute("duration"));
        Assert.Null(errorDoc.Root!.Element("audio"));

        string progressXml = ToastXmlBuilder.BuildProgressToastXml("Starting in sandbox");
        XDocument progressDoc = XDocument.Parse(progressXml);
        Assert.Equal("long", progressDoc.Root!.Attribute("duration")?.Value);
        Assert.Null(progressDoc.Root!.Attribute("scenario"));
        XElement progressElement = Assert.Single(progressDoc.Descendants("progress"));
        Assert.Equal("{progressTitle}", progressElement.Attribute("title")?.Value);
        Assert.Equal("{progressValue}", progressElement.Attribute("value")?.Value);
        Assert.Equal("{progressValueString}", progressElement.Attribute("valueStringOverride")?.Value);
        Assert.Equal("{progressStatus}", progressElement.Attribute("status")?.Value);

        Assert.Equal("0", ToastXmlBuilder.FormatProgressValue(-0.5, isIndeterminate: false));
        Assert.Equal("0.55", ToastXmlBuilder.FormatProgressValue(0.55, isIndeterminate: false));
        Assert.Equal("1", ToastXmlBuilder.FormatProgressValue(1.5, isIndeterminate: false));
        Assert.Equal("indeterminate", ToastXmlBuilder.FormatProgressValue(0.5, isIndeterminate: true));

        // Verify real Windows WinRT XmlDocument + ToastNotification activation, MTA keep-alive cookie,
        // and IToastDismissedEventHandler COM ABI without calling IToastNotifier.Show or touching host HKCU.
        Assert.Equal(WinRtNotificationInterop.SOk, WinRtNotificationInterop.CoIncrementMTAUsage(out nint mtaCookie));
        Assert.NotEqual(nint.Zero, mtaCookie);
        try
        {
            using var apartment = new ScopedWinRtApartment();
            Assert.Equal(WinRtNotificationInterop.SOk, apartment.Initialize());

            Assert.Equal(WinRtNotificationInterop.SOk, WinRtToastNotificationService.TryCreateXmlDocument(progressXml, out nint rawXmlDocPtr));
            Assert.NotEqual(nint.Zero, rawXmlDocPtr);
            using var xmlDocPtr = new ScopedComPtr(rawXmlDocPtr);

            Assert.Equal(WinRtNotificationInterop.SOk, WinRtToastNotificationService.TryCreateToastNotification(xmlDocPtr.Pointer, out nint rawToastPtr));
            Assert.NotEqual(nint.Zero, rawToastPtr);
            using var toastPtr = new ScopedComPtr(rawToastPtr);

            var comWrappers = new StrategyBasedComWrappers();
            using var toast = new ScopedComWrapper<IToastNotification>(comWrappers, toastPtr.Pointer);
            Assert.NotNull(toast.Instance);

            var dismissedHandler = new WinRtToastNotificationService.ToastDismissedHandler(static () => { });
            nint dismissedUnknown = comWrappers.GetOrCreateComInterfaceForObject(dismissedHandler, CreateComInterfaceFlags.None);
            try
            {
                Guid dismissedIid = WinRtNotificationInterop.IidToastDismissedEventHandler;
                int qiHr = Marshal.QueryInterface(dismissedUnknown, in dismissedIid, out nint rawDismissedPtr);
                Assert.Equal(WinRtNotificationInterop.SOk, qiHr);
                Assert.NotEqual(nint.Zero, rawDismissedPtr);

                using var dismissedHandlerPtr = new ScopedComPtr(rawDismissedPtr);
                Assert.Equal(WinRtNotificationInterop.SOk, toast.Instance.AddDismissed(dismissedHandlerPtr.Pointer, out long token));
                Assert.NotEqual(0L, token);
                Assert.Equal(WinRtNotificationInterop.SOk, toast.Instance.RemoveDismissed(token));
            }
            finally
            {
                Marshal.Release(dismissedUnknown);
            }
        }
        finally
        {
            Assert.Equal(WinRtNotificationInterop.SOk, WinRtNotificationInterop.CoDecrementMTAUsage(mtaCookie));
        }
    }

    [Fact]
    public void ShellExtLocalizerReadsLiveRegistryLanguagePreferenceAndFallsBackToSystemCulture()
    {
        string isolatedRegPath = $@"{_testRegistryBasePath}\ShellLanguageSync";
        string shellExtAssemblyPath = ResolveManagedShellExtAssemblyPath();
        byte[] assemblyBytes = File.ReadAllBytes(shellExtAssemblyPath);
        var loadContext = new AssemblyLoadContext("SandvisorShellExtLanguageSyncTest", isCollectible: true);
        try
        {
            using var assemblyStream = new MemoryStream(assemblyBytes, writable: false);
            Assembly shellExtAssembly = loadContext.LoadFromStream(assemblyStream);

            Type localizerType = shellExtAssembly.GetType("Sandvisor.ShellExt.ShellExtLocalizer", throwOnError: true)!;
            MethodInfo tryReadMethod = localizerType.GetMethod(
                "TryReadConfiguredLanguage",
                BindingFlags.NonPublic | BindingFlags.Static,
                binder: null,
                types: [typeof(string)],
                modifiers: null)!;
            MethodInfo resolveEffectiveMethod = localizerType.GetMethod(
                "ResolveEffectiveLanguage",
                BindingFlags.NonPublic | BindingFlags.Static,
                binder: null,
                types: [typeof(string), typeof(string)],
                modifiers: null)!;
            MethodInfo getMethod = localizerType.GetMethod(
                "Get",
                BindingFlags.NonPublic | BindingFlags.Static,
                binder: null,
                types: [typeof(string), typeof(string), typeof(string)],
                modifiers: null)!;

            string? TryReadShellExt() => tryReadMethod.Invoke(null, [isolatedRegPath]) as string;
            string ResolveShellExt(string systemCulture) =>
                Assert.IsType<string>(resolveEffectiveMethod.Invoke(null, [isolatedRegPath, systemCulture]));
            string GetShellExt(string key, string systemCulture) =>
                Assert.IsType<string>(getMethod.Invoke(null, [key, isolatedRegPath, systemCulture]));

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            string expectedEn = SandvisorLocalizer.Get("ContextMenu.RunEphemeral");
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
            string expectedZhCn = SandvisorLocalizer.Get("ContextMenu.RunEphemeral");
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.TraditionalChineseLanguageCode);
            string expectedZhTw = SandvisorLocalizer.Get("ContextMenu.RunEphemeral");
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.JapaneseLanguageCode);
            string expectedJa = SandvisorLocalizer.Get("ContextMenu.RunEphemeral");

            // 1. Missing registry key falls back to the active system UI culture.
            Assert.Null(ShellLanguageRegistryHelper.TryReadConfiguredLanguage(Registry.CurrentUser, isolatedRegPath));
            Assert.Null(TryReadShellExt());
            Assert.Equal("zh-CN", ResolveShellExt("zh-CN"));
            Assert.Equal(expectedZhCn, GetShellExt("ContextMenu.RunEphemeral", "zh-CN"));
            Assert.Equal("en-US", ResolveShellExt("en-US"));
            Assert.Equal(expectedEn, GetShellExt("ContextMenu.RunEphemeral", "en-US"));

            // 2. Writing an explicit non-system language takes effect immediately via Advapi32.RegGetValueW.
            ShellLanguageRegistryHelper.WriteConfiguredLanguage("ja-JP", Registry.CurrentUser, isolatedRegPath);
            Assert.Equal("ja-JP", ShellLanguageRegistryHelper.TryReadConfiguredLanguage(Registry.CurrentUser, isolatedRegPath));
            Assert.Equal("ja-JP", TryReadShellExt());
            Assert.Equal("ja-JP", ResolveShellExt("zh-CN"));
            Assert.Equal(expectedJa, GetShellExt("ContextMenu.RunEphemeral", "zh-CN"));

            // 3. Live switch updates subsequent reads immediately without reloading the extension.
            ShellLanguageRegistryHelper.WriteConfiguredLanguage("zh_Hant_HK", Registry.CurrentUser, isolatedRegPath);
            Assert.Equal("zh-TW", ShellLanguageRegistryHelper.TryReadConfiguredLanguage(Registry.CurrentUser, isolatedRegPath));
            Assert.Equal("zh-TW", ResolveShellExt("en-US"));
            Assert.Equal(expectedZhTw, GetShellExt("ContextMenu.RunEphemeral", "en-US"));

            // 4. Switching back to "auto" restores system-culture resolution.
            ShellLanguageRegistryHelper.WriteConfiguredLanguage(SandvisorLocalizer.AutoLanguageCode, Registry.CurrentUser, isolatedRegPath);
            Assert.Equal("auto", TryReadShellExt());
            Assert.Equal("zh-CN", ResolveShellExt("zh-CN"));
            Assert.Equal(expectedZhCn, GetShellExt("ContextMenu.RunEphemeral", "zh-CN"));
            Assert.Equal("en-US", ResolveShellExt("en-US"));
            Assert.Equal(expectedEn, GetShellExt("ContextMenu.RunEphemeral", "en-US"));

            // 5. Whitespace, empty REG_SZ (0-byte), and REG_EXPAND_SZ are handled safely without crashing or expanding.
            using (RegistryKey key = Registry.CurrentUser.CreateSubKey(isolatedRegPath, writable: true)!)
            {
                key.SetValue(ShellLanguageRegistryHelper.ValueName, "  auto  ", RegistryValueKind.String);
            }

            Assert.Equal("ja-JP", ResolveShellExt("ja-JP"));

            using (RegistryKey key = Registry.CurrentUser.CreateSubKey(isolatedRegPath, writable: true)!)
            {
                key.SetValue(ShellLanguageRegistryHelper.ValueName, "  zh-CN  ", RegistryValueKind.String);
            }

            Assert.Equal("zh-CN", ResolveShellExt("en-US"));

            using (RegistryKey key = Registry.CurrentUser.CreateSubKey(isolatedRegPath, writable: true)!)
            {
                key.SetValue(ShellLanguageRegistryHelper.ValueName, string.Empty, RegistryValueKind.String);
            }

            Assert.Null(TryReadShellExt());
            Assert.Equal("zh-TW", ResolveShellExt("zh-TW"));

            using (RegistryKey key = Registry.CurrentUser.CreateSubKey(isolatedRegPath, writable: true)!)
            {
                key.SetValue(ShellLanguageRegistryHelper.ValueName, "ja-JP", RegistryValueKind.ExpandString);
            }

            Assert.Null(ShellLanguageRegistryHelper.TryReadConfiguredLanguage(Registry.CurrentUser, isolatedRegPath));
            Assert.Null(TryReadShellExt());
            Assert.Equal("en-US", ResolveShellExt("en-US"));

            // Core writer must detect RegistryValueKind mismatch and overwrite REG_EXPAND_SZ with REG_SZ.
            ShellLanguageRegistryHelper.WriteConfiguredLanguage("ja-JP", Registry.CurrentUser, isolatedRegPath);
            Assert.Equal("ja-JP", TryReadShellExt());
            Assert.Equal("ja-JP", ResolveShellExt("en-US"));

            // 6. Remove deletes UiLanguage and empty key, while preserving key if sibling values exist.
            using (RegistryKey key = Registry.CurrentUser.OpenSubKey(isolatedRegPath, writable: true)!)
            {
                key.SetValue("SiblingSetting", "keep", RegistryValueKind.String);
            }

            ShellLanguageRegistryHelper.Remove(Registry.CurrentUser, isolatedRegPath);
            using (RegistryKey? preserved = Registry.CurrentUser.OpenSubKey(isolatedRegPath, writable: false))
            {
                Assert.NotNull(preserved);
                Assert.Null(preserved.GetValue(ShellLanguageRegistryHelper.ValueName));
                Assert.Equal("keep", preserved.GetValue("SiblingSetting") as string);
            }

            using (RegistryKey key = Registry.CurrentUser.OpenSubKey(isolatedRegPath, writable: true)!)
            {
                key.DeleteValue("SiblingSetting", throwOnMissingValue: false);
                key.SetValue(ShellLanguageRegistryHelper.ValueName, "en-US", RegistryValueKind.String);
            }

            ShellLanguageRegistryHelper.Remove(Registry.CurrentUser, isolatedRegPath);
            Assert.Null(Registry.CurrentUser.OpenSubKey(isolatedRegPath, writable: false));
        }
        finally
        {
            loadContext.Unload();
        }
    }

    [Fact]
    public void PathSafetyAnalyzerRejectsUncDeviceAdsAndControlCharPathsWithoutProbingNetwork()
    {
        string[] invalidPaths =
        [
            @"\\198.51.100.1\share\payload.exe",
            @"//198.51.100.1/share/payload.exe",
            @"\\.\C:\Windows\System32\notepad.exe",
            @"\\?\C:\Windows\System32\notepad.exe",
            @"\??\C:\Windows\System32\notepad.exe",
            @"C:\Users\Public\file.txt:hiddenstream",
            @"C:relative\file.exe",
            "C:\\Users\\Public\\nul\0char.exe",
            "C:\\Users\\Public\\line\nbreak.exe",
            "C:\\Users\\Public\\tab\tchar.exe",
        ];

        var sw = System.Diagnostics.Stopwatch.StartNew();
        foreach (string badPath in invalidPaths)
        {
            Assert.Throws<ArgumentException>(() => PathSafetyAnalyzer.Analyze(badPath));
            HostPathPolicyEvaluation eval = HostPathMappingPolicy.Evaluate(
                badPath,
                isFile: true,
                FileDeliveryMode.Copy);
            Assert.Equal(HostPathPolicyDecision.BlockedInvalidOrRemotePath, eval.Decision);
        }

        sw.Stop();
        Assert.True(
            sw.Elapsed < TimeSpan.FromMilliseconds(500),
            $"PathSafetyAnalyzer took {sw.Elapsed.TotalMilliseconds:F1} ms (must reject syntactically without SMB/filesystem probing).");
    }

    public void Dispose()
    {
        SandvisorLocalizer.SetLanguage(_originalLanguage);
        Registry.CurrentUser.DeleteSubKeyTree(_testRegistryBasePath, throwOnMissingSubKey: false);

        if (Directory.Exists(_tempRoot))
        {
            try
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
            catch (IOException)
            {
                // Best-effort temp directory cleanup.
            }
        }
    }

    private static string InvokeShellExtBuildBatchCommandLine(
        string executablePath,
        string flagPrefix,
        IReadOnlyList<string> targetPaths)
    {
        string shellExtAssemblyPath = ResolveManagedShellExtAssemblyPath();
        byte[] assemblyBytes = File.ReadAllBytes(shellExtAssemblyPath);
        var loadContext = new AssemblyLoadContext("SandvisorShellExtTest", isCollectible: true);
        try
        {
            using var assemblyStream = new MemoryStream(assemblyBytes, writable: false);
            Assembly shellExtAssembly = loadContext.LoadFromStream(assemblyStream);
            Type? launcherHelperType = shellExtAssembly.GetType("Sandvisor.ShellExt.LauncherHelper", throwOnError: false);
            Assert.NotNull(launcherHelperType);

            MethodInfo? buildMethod = launcherHelperType.GetMethod(
                "BuildBatchCommandLine",
                BindingFlags.Public | BindingFlags.Static,
                binder: null,
                types: [typeof(string), typeof(string), typeof(IReadOnlyList<string>)],
                modifiers: null);
            Assert.NotNull(buildMethod);

            object? formatted = buildMethod.Invoke(null, [executablePath, flagPrefix, targetPaths]);
            return Assert.IsType<string>(formatted);
        }
        finally
        {
            loadContext.Unload();
        }
    }

    private static string ResolveManagedShellExtAssemblyPath()
    {
        string localCopy = Path.Combine(AppContext.BaseDirectory, ModernContextMenuRegistrar.ShellExtDllFileName);
        if (File.Exists(localCopy))
        {
            return localCopy;
        }

        string repoRoot = TestFsHelpers.FindRepositoryRoot();
        bool isReleaseBuild = AppContext.BaseDirectory.Contains(
            $"{Path.DirectorySeparatorChar}Release{Path.DirectorySeparatorChar}",
            StringComparison.OrdinalIgnoreCase);

        string[] candidateConfigurations = isReleaseBuild ? ["Release", "Debug"] : ["Debug", "Release"];
        for (int i = 0; i < candidateConfigurations.Length; i++)
        {
            string candidate = Path.Combine(
                repoRoot,
                "src",
                "Sandvisor.ShellExt",
                "bin",
                candidateConfigurations[i],
                "net10.0-windows",
                ModernContextMenuRegistrar.ShellExtDllFileName);
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        throw new FileNotFoundException(
            $"Compiled managed '{ModernContextMenuRegistrar.ShellExtDllFileName}' was not found under src/Sandvisor.ShellExt/bin. Build Sandvisor.slnx or Sandvisor.ShellExt.csproj first.");
    }

    private static void AssertCatalogSetParity(
        string projectName,
        IReadOnlyDictionary<string, FrozenDictionary<string, string>> catalogs,
        bool forbidMiddot)
    {
        Assert.Equal(s_expectedLocaleCodes.Length, catalogs.Count);
        for (int i = 0; i < s_expectedLocaleCodes.Length; i++)
        {
            string expectedLocale = s_expectedLocaleCodes[i];
            Assert.True(
                catalogs.TryGetValue(expectedLocale, out _),
                $"{projectName}: missing required locale catalog '{expectedLocale}'.");
        }

        Assert.True(
            catalogs.TryGetValue(SandvisorLocalizer.EnglishLanguageCode, out FrozenDictionary<string, string>? neutral),
            $"{projectName}: missing neutral en-US catalog.");
        Assert.NotEmpty(neutral);

        foreach (KeyValuePair<string, FrozenDictionary<string, string>> entry in catalogs)
        {
            string localeCode = entry.Key;
            FrozenDictionary<string, string> catalog = entry.Value;
            Assert.NotEmpty(catalog);

            List<string> missingKeys = neutral.Keys
                .Except(catalog.Keys, StringComparer.Ordinal)
                .OrderBy(static k => k, StringComparer.Ordinal)
                .ToList();
            List<string> extraKeys = catalog.Keys
                .Except(neutral.Keys, StringComparer.Ordinal)
                .OrderBy(static k => k, StringComparer.Ordinal)
                .ToList();

            Assert.True(
                missingKeys.Count == 0,
                $"{projectName} ({localeCode}): missing keys vs en-US -> {string.Join(", ", missingKeys)}");
            Assert.True(
                extraKeys.Count == 0,
                $"{projectName} ({localeCode}): extra keys vs en-US -> {string.Join(", ", extraKeys)}");

            foreach (KeyValuePair<string, string> pair in neutral)
            {
                string key = pair.Key;
                string neutralValue = pair.Value;
                string localizedValue = catalog[key];

                if (!string.IsNullOrWhiteSpace(neutralValue))
                {
                    Assert.False(
                        string.IsNullOrWhiteSpace(localizedValue),
                        $"{projectName} ({localeCode}): empty translation for key '{key}'.");
                }

                string expectedPlaceholders = ExtractPlaceholderSignature(neutralValue);
                string actualPlaceholders = ExtractPlaceholderSignature(localizedValue);
                Assert.True(
                    string.Equals(expectedPlaceholders, actualPlaceholders, StringComparison.Ordinal),
                    $"{projectName} ({localeCode}): placeholder mismatch for '{key}' (en-US=[{expectedPlaceholders}], {localeCode}=[{actualPlaceholders}]).");

                if (forbidMiddot)
                {
                    Assert.False(
                        localizedValue.Contains('·'),
                        $"{projectName} ({localeCode}): middot found in key '{key}'.");
                }

                for (int i = 0; i < s_disallowedTerms.Length; i++)
                {
                    Assert.False(
                        localizedValue.Contains(s_disallowedTerms[i], StringComparison.OrdinalIgnoreCase),
                        $"{projectName} ({localeCode}): disallowed term '{s_disallowedTerms[i]}' found in key '{key}'.");
                }

                Match codenameLeak = InternalCodenameRegex().Match(localizedValue);
                Assert.False(
                    codenameLeak.Success,
                    $"{projectName} ({localeCode}): internal codename '{codenameLeak.Value}' leaked in key '{key}': \"{localizedValue}\".");
            }
        }
    }

    private static string ExtractPlaceholderSignature(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return string.Empty;
        }

        MatchCollection matches = FormatPlaceholderRegex().Matches(text);
        if (matches.Count == 0)
        {
            return string.Empty;
        }

        var indices = new HashSet<int>();
        for (int i = 0; i < matches.Count; i++)
        {
            if (int.TryParse(matches[i].Groups[1].Value, out int index))
            {
                indices.Add(index);
            }
        }

        List<int> sorted = [.. indices];
        sorted.Sort();
        return string.Join(',', sorted);
    }

    private static Dictionary<string, FrozenDictionary<string, string>> LoadJsonLocalesFromDirectory(string directory)
    {
        Assert.True(Directory.Exists(directory), $"Locale directory not found: '{directory}'.");

        string[] files = Directory.GetFiles(directory, "*.json", SearchOption.TopDirectoryOnly);
        var catalogs = new Dictionary<string, FrozenDictionary<string, string>>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < files.Length; i++)
        {
            string filePath = files[i];
            string localeCode = Path.GetFileNameWithoutExtension(filePath);
            catalogs[localeCode] = LoadJsonFileCatalog(filePath);
        }

        return catalogs;
    }

    private static Dictionary<string, FrozenDictionary<string, string>> LoadShellExtLocaleCatalogs(string repoRoot)
    {
        string shellExtDir = Path.Combine(repoRoot, "src", "Sandvisor.ShellExt");
        string csprojPath = Path.Combine(shellExtDir, "Sandvisor.ShellExt.csproj");
        Assert.True(File.Exists(csprojPath), $"ShellExt project not found: '{csprojPath}'.");

        var catalogs = new Dictionary<string, FrozenDictionary<string, string>>(StringComparer.OrdinalIgnoreCase);

        string localLocalesDir = Path.Combine(shellExtDir, "Locales");
        if (Directory.Exists(localLocalesDir))
        {
            foreach (KeyValuePair<string, FrozenDictionary<string, string>> pair in LoadJsonLocalesFromDirectory(localLocalesDir))
            {
                catalogs[pair.Key] = pair.Value;
            }
        }

        XDocument doc = XDocument.Load(csprojPath);
        foreach (XElement element in doc.Descendants("EmbeddedResource"))
        {
            string? include = element.Attribute("Include")?.Value;
            if (string.IsNullOrWhiteSpace(include) || !include.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (include.Contains('*') || include.Contains('?'))
            {
                string? includeDir = Path.GetDirectoryName(include);
                string searchPattern = Path.GetFileName(include);
                string resolvedDir = Path.GetFullPath(Path.Combine(shellExtDir, includeDir ?? string.Empty));
                Assert.True(Directory.Exists(resolvedDir), $"Linked ShellExt locale directory missing: '{resolvedDir}'.");

                string[] matchedFiles = Directory.GetFiles(resolvedDir, searchPattern, SearchOption.TopDirectoryOnly);
                Assert.NotEmpty(matchedFiles);
                for (int i = 0; i < matchedFiles.Length; i++)
                {
                    string localeCode = Path.GetFileNameWithoutExtension(matchedFiles[i]);
                    catalogs[localeCode] = LoadJsonFileCatalog(matchedFiles[i]);
                }
            }
            else
            {
                string resolvedPath = Path.GetFullPath(Path.Combine(shellExtDir, include));
                Assert.True(File.Exists(resolvedPath), $"Linked ShellExt locale file missing: '{resolvedPath}'.");

                string localeCode = Path.GetFileNameWithoutExtension(resolvedPath);
                catalogs[localeCode] = LoadJsonFileCatalog(resolvedPath);
            }
        }

        return catalogs;
    }

    private static FrozenDictionary<string, string> LoadJsonFileCatalog(string filePath)
    {
        using FileStream stream = File.OpenRead(filePath);
        Dictionary<string, string>? parsed = JsonSerializer.Deserialize(
            stream,
            TestLocaleJsonContext.Default.DictionaryStringString);
        Assert.NotNull(parsed);
        return parsed.ToFrozenDictionary(StringComparer.Ordinal);
    }

    [GeneratedRegex(@"\{(\d+)(?:,[^}]+)?(?::[^}]+)?\}")]
    private static partial Regex FormatPlaceholderRegex();

    [GeneratedRegex(@"\b(Asta|Julius|Nero)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex InternalCodenameRegex();
}
