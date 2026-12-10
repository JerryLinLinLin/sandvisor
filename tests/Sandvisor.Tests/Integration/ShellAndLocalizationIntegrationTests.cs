using System.Collections.Frozen;
using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Microsoft.Win32;
using Sandvisor.App.Localization;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Shell;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed partial class ShellAndLocalizationIntegrationTests : IDisposable
{
    [JsonSourceGenerationOptions]
    [JsonSerializable(typeof(Dictionary<string, string>))]
    private sealed partial class TestLocaleJsonContext : JsonSerializerContext;

    private const int ExpectedSeparatorBeforeFlag = 0x20;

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
    public void ClassicContextMenuRegistrarInstallsAllVerbsAndUninstallsCleanly()
    {
        var registrar = new ClassicContextMenuRegistrar(Registry.CurrentUser, _testRegistryBasePath);
        string fakeCliPath = Path.Combine(_tempRoot, "sandvisor-cli.exe");

        Assert.False(registrar.IsInstalled());

        registrar.Install(fakeCliPath);

        Assert.True(registrar.IsInstalled());

        VerifyRootEntry(@"*\shell\Sandvisor", "Sandvisor.ContextMenu");
        VerifyRootEntry(@"Directory\shell\Sandvisor", "Sandvisor.ContextMenu");
        VerifyRootEntry(@"Directory\Background\shell\Sandvisor", "Sandvisor.ContextMenu.Background");

        VerifySubCommandStore("Sandvisor.ContextMenu", fakeCliPath, "%1");
        VerifySubCommandStore("Sandvisor.ContextMenu.Background", fakeCliPath, "%V");

        registrar.Uninstall();

        Assert.False(registrar.IsInstalled());
        AssertSubKeyMissing(@"*\shell\Sandvisor");
        AssertSubKeyMissing(@"Directory\shell\Sandvisor");
        AssertSubKeyMissing(@"Directory\Background\shell\Sandvisor");
        AssertSubKeyMissing("Sandvisor.ContextMenu");
        AssertSubKeyMissing("Sandvisor.ContextMenu.Background");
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

        string repoRoot = FindRepositoryRoot();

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
    public void SetupCompleteScreenIsMinimalAndInstallerExcludesUnsignedShellExt()
    {
        string repoRoot = FindRepositoryRoot();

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

        // 2. Installer build script excludes unsigned Sandvisor.ShellExt.dll / .csproj while keeping core binaries.
        string buildInstallerPath = Path.Combine(repoRoot, "scripts", "Build-Installer.ps1");
        Assert.True(File.Exists(buildInstallerPath), $"Build-Installer.ps1 not found: '{buildInstallerPath}'.");

        string installerScript = File.ReadAllText(buildInstallerPath);
        Assert.DoesNotContain("Sandvisor.ShellExt.dll", installerScript, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Sandvisor.ShellExt.csproj", installerScript, StringComparison.OrdinalIgnoreCase);

        Assert.Contains("Sandvisor.App.exe", installerScript, StringComparison.Ordinal);
        Assert.Contains("Sandvisor.Service.exe", installerScript, StringComparison.Ordinal);
        Assert.Contains("Sandvisor.GuestAgent.exe", installerScript, StringComparison.Ordinal);
        Assert.Contains("sandvisor-cli.exe", installerScript, StringComparison.Ordinal);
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

    private void VerifyRootEntry(string relativePath, string expectedStoreKey)
    {
        using RegistryKey? key = Registry.CurrentUser.OpenSubKey($@"{_testRegistryBasePath}\{relativePath}", writable: false);
        Assert.NotNull(key);
        Assert.Equal(expectedStoreKey, key.GetValue("ExtendedSubCommandsKey") as string);
        Assert.False(string.IsNullOrWhiteSpace(key.GetValue("MUIVerb") as string));
        Assert.False(string.IsNullOrWhiteSpace(key.GetValue("Icon") as string));
    }

    private void VerifySubCommandStore(string storeKeyName, string expectedCliPath, string expectedPlaceholder)
    {
        string normalizedCli = Path.GetFullPath(expectedCliPath);

        VerifyVerb(
            storeKeyName,
            "01_RunEphemeral",
            $"\"{normalizedCli}\" run --mode ephemeral \"{expectedPlaceholder}\"",
            expectedCommandFlags: null);

        VerifyVerb(
            storeKeyName,
            "02_RunPersistent",
            $"\"{normalizedCli}\" run --mode persistent \"{expectedPlaceholder}\"",
            expectedCommandFlags: null);

        VerifyVerb(
            storeKeyName,
            "03_ChooseProfile",
            $"\"{normalizedCli}\" choose \"{expectedPlaceholder}\"",
            expectedCommandFlags: ExpectedSeparatorBeforeFlag);
    }

    private void VerifyVerb(
        string storeKeyName,
        string verbKeyName,
        string expectedCommandLine,
        int? expectedCommandFlags)
    {
        string verbPath = $@"{_testRegistryBasePath}\{storeKeyName}\shell\{verbKeyName}";
        using RegistryKey? verbKey = Registry.CurrentUser.OpenSubKey(verbPath, writable: false);
        Assert.NotNull(verbKey);
        Assert.False(string.IsNullOrWhiteSpace(verbKey.GetValue("MUIVerb") as string));
        Assert.False(string.IsNullOrWhiteSpace(verbKey.GetValue("Icon") as string));

        object? actualFlags = verbKey.GetValue("CommandFlags");
        if (expectedCommandFlags.HasValue)
        {
            Assert.Equal(expectedCommandFlags.Value, actualFlags);
        }
        else
        {
            Assert.Null(actualFlags);
        }

        using RegistryKey? commandKey = verbKey.OpenSubKey("command", writable: false);
        Assert.NotNull(commandKey);
        Assert.Equal(expectedCommandLine, commandKey.GetValue(string.Empty) as string);
    }

    private void AssertSubKeyMissing(string relativePath)
    {
        using RegistryKey? key = Registry.CurrentUser.OpenSubKey($@"{_testRegistryBasePath}\{relativePath}", writable: false);
        Assert.Null(key);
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

    private static string FindRepositoryRoot()
    {
        DirectoryInfo? current = new DirectoryInfo(AppContext.BaseDirectory);
        while (current is not null)
        {
            if (File.Exists(Path.Combine(current.FullName, "Sandvisor.slnx")))
            {
                return current.FullName;
            }

            current = current.Parent;
        }

        throw new InvalidOperationException(
            $"Could not locate Sandvisor.slnx walking upward from '{AppContext.BaseDirectory}'.");
    }

    [GeneratedRegex(@"\{(\d+)(?:,[^}]+)?(?::[^}]+)?\}")]
    private static partial Regex FormatPlaceholderRegex();
}
