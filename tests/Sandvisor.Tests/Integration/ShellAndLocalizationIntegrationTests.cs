using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32;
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
    public void SandvisorLocalizerSwitchesLanguagesLiveWithCompleteKeyParity()
    {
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

        Dictionary<string, string> enCatalog = LoadEmbeddedLocaleCatalog("en-US");
        Dictionary<string, string> zhCatalog = LoadEmbeddedLocaleCatalog("zh-CN");

        Assert.NotEmpty(enCatalog);
        Assert.Equal(enCatalog.Count, zhCatalog.Count);

        var missingInChinese = new List<string>();
        foreach (KeyValuePair<string, string> pair in enCatalog)
        {
            Assert.False(string.IsNullOrWhiteSpace(pair.Value), $"Empty en-US value for key '{pair.Key}'.");
            if (!zhCatalog.TryGetValue(pair.Key, out string? zhValue))
            {
                missingInChinese.Add(pair.Key);
            }
            else
            {
                Assert.False(string.IsNullOrWhiteSpace(zhValue), $"Empty zh-CN value for key '{pair.Key}'.");
            }
        }

        var extraInChinese = new List<string>();
        foreach (string key in zhCatalog.Keys)
        {
            if (!enCatalog.ContainsKey(key))
            {
                extraInChinese.Add(key);
            }
        }

        Assert.Empty(missingInChinese);
        Assert.Empty(extraInChinese);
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

    private static Dictionary<string, string> LoadEmbeddedLocaleCatalog(string localeCode)
    {
        Assembly assembly = typeof(SandvisorLocalizer).Assembly;
        string suffix = $".{localeCode}.json";
        string resourceName = assembly
            .GetManifestResourceNames()
            .Single(name => name.EndsWith(suffix, StringComparison.OrdinalIgnoreCase));

        using Stream? stream = assembly.GetManifestResourceStream(resourceName);
        Assert.NotNull(stream);

        Dictionary<string, string>? catalog = JsonSerializer.Deserialize(
            stream,
            TestLocaleJsonContext.Default.DictionaryStringString);
        Assert.NotNull(catalog);
        return catalog;
    }
}
