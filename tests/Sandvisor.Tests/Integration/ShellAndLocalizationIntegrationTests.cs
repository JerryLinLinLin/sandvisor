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

    private static readonly string[] s_disallowedTerms =
    [
        "宿主机",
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
        Assert.True(supported.Count >= 2);

        LanguageDescriptor english = Assert.Single(
            supported,
            static d => string.Equals(d.Code, SandvisorLocalizer.EnglishLanguageCode, StringComparison.Ordinal));
        Assert.Equal("English", english.NativeName);
        Assert.Contains("en", english.CulturePrefixes);

        LanguageDescriptor zhCn = Assert.Single(
            supported,
            static d => string.Equals(d.Code, SandvisorLocalizer.SimplifiedChineseLanguageCode, StringComparison.Ordinal));
        Assert.Equal("简体中文", zhCn.NativeName);
        Assert.Contains("zh-Hans", zhCn.CulturePrefixes);
        Assert.Contains("zh-CN", zhCn.CulturePrefixes);
        Assert.Contains("zh-SG", zhCn.CulturePrefixes);

        Assert.Equal(supported.Count + 1, SandvisorLocalizer.SupportedLanguageCodes.Count);
        Assert.Equal(SandvisorLocalizer.AutoLanguageCode, SandvisorLocalizer.SupportedLanguageCodes[0]);
        for (int i = 0; i < supported.Count; i++)
        {
            Assert.Equal(supported[i].Code, SandvisorLocalizer.SupportedLanguageCodes[i + 1]);
        }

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

            int eventsBeforeSwitch = changeEventCount;
            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);

            Assert.Equal(SandvisorLocalizer.SimplifiedChineseLanguageCode, SandvisorLocalizer.EffectiveLanguage);
            Assert.Equal(eventsBeforeSwitch + 1, changeEventCount);

            foreach (string key in keysToVerify)
            {
                string chineseValue = SandvisorLocalizer.Get(key);
                Assert.False(string.IsNullOrWhiteSpace(chineseValue));
                Assert.NotEqual(key, chineseValue);
                Assert.NotEqual(englishValues[key], chineseValue);
            }

            SandvisorLocalizer.SetLanguage(SandvisorLocalizer.EnglishLanguageCode);
            Assert.Equal(SandvisorLocalizer.EnglishLanguageCode, SandvisorLocalizer.EffectiveLanguage);
            Assert.Equal(eventsBeforeSwitch + 2, changeEventCount);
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

        // Exact & prefix matches.
        Assert.Equal("en-US", SandvisorLocalizer.ResolveLanguageCode("en-US", builtIn));
        Assert.Equal("en-US", SandvisorLocalizer.ResolveLanguageCode("en-GB", builtIn));
        Assert.Equal("en-US", SandvisorLocalizer.ResolveLanguageCode("en", builtIn));
        Assert.Equal("zh-CN", SandvisorLocalizer.ResolveLanguageCode("zh-CN", builtIn));
        Assert.Equal("zh-CN", SandvisorLocalizer.ResolveLanguageCode("zh-Hans", builtIn));
        Assert.Equal("zh-CN", SandvisorLocalizer.ResolveLanguageCode("zh-Hans-CN", builtIn));
        Assert.Equal("zh-CN", SandvisorLocalizer.ResolveLanguageCode("zh-SG", builtIn));

        // Traditional Chinese tags must not be hijacked into zh-CN when zh-TW is not loaded.
        Assert.Equal("en-US", SandvisorLocalizer.ResolveLanguageCode("zh-TW", builtIn));
        Assert.Equal("en-US", SandvisorLocalizer.ResolveLanguageCode("zh-Hant", builtIn));
        Assert.Equal("en-US", SandvisorLocalizer.ResolveLanguageCode("zh-HK", builtIn));

        // Unknown / empty cultures fall back cleanly to en-US.
        Assert.Equal("en-US", SandvisorLocalizer.ResolveLanguageCode("ja-JP", builtIn));
        Assert.Equal("en-US", SandvisorLocalizer.ResolveLanguageCode("de-DE", builtIn));
        Assert.Equal("en-US", SandvisorLocalizer.ResolveLanguageCode(string.Empty, builtIn));
        Assert.Equal("en-US", SandvisorLocalizer.ResolveLanguageCode(null, builtIn));

        // Future locales (zh-TW with explicit Hant prefixes, ja-JP with unambiguous primary subtag,
        // and ambiguous pt-BR/pt-PT) resolve deterministically.
        LanguageDescriptor[] extended =
        [
            new LanguageDescriptor("en-US", "English", ["en"], "en-US"),
            new LanguageDescriptor("zh-CN", "简体中文", ["zh-Hans", "zh-CN", "zh-SG"], "en-US"),
            new LanguageDescriptor("zh-TW", "繁體中文", ["zh-Hant", "zh-TW", "zh-HK"], "zh-CN"),
            new LanguageDescriptor("ja-JP", "日本語", [], "en-US"),
            new LanguageDescriptor("pt-BR", "Português (Brasil)", [], "en-US"),
            new LanguageDescriptor("pt-PT", "Português (Portugal)", [], "en-US"),
        ];

        Assert.Equal("zh-TW", SandvisorLocalizer.ResolveLanguageCode("zh-Hant-HK", extended));
        Assert.Equal("zh-TW", SandvisorLocalizer.ResolveLanguageCode("zh-HK", extended));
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

        // 3. Sandvisor.Setup JSON locale files on disk.
        string setupLocalesDir = Path.Combine(repoRoot, "src", "Sandvisor.Setup", "Localization", "Locales");
        Dictionary<string, FrozenDictionary<string, string>> setupCatalogs = LoadJsonLocalesFromDirectory(setupLocalesDir);
        AssertCatalogSetParity("Sandvisor.Setup", setupCatalogs, forbidMiddot: false);

        // 4. Sandvisor.ShellExt linked/local JSON locale files.
        Dictionary<string, FrozenDictionary<string, string>> shellExtCatalogs = LoadShellExtLocaleCatalogs(repoRoot);
        AssertCatalogSetParity("Sandvisor.ShellExt", shellExtCatalogs, forbidMiddot: false);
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
        Assert.True(catalogs.Count >= 2, $"{projectName}: expected at least en-US and zh-CN catalogs.");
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
