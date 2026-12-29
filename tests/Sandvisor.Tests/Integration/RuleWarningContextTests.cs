using Sandvisor.Matcher.OpenRules;
using Xunit;

namespace Sandvisor.Tests.Integration;

// These are normalized observations. No command runs and no Windows settings are changed.
public sealed class RuleWarningContextTests
{
    private const string Windows = @"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Windows";
    private const string Session = @"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager";
    private const string Verifier = @"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sample.exe";
    private const string Enabled = "0x00000001 (1)";
    private const string Disabled = "0x00000000 (0)";

    [Theory]
    [InlineData(Windows, "RequireSignedAppInit_DLLs", Enabled, Disabled, "Behmon.B.execution.appinit")]
    [InlineData(Windows, "LoadAppInit_DLLs", Disabled, Enabled, "Behmon.B.execution.appinit")]
    [InlineData(Windows, "AppInit_DLLs", "", "example.dll", "Behmon.B.execution.appinit")]
    [InlineData(Verifier, "VerifierDlls", "", "check.dll", "Behmon.B.execution.verifier")]
    [InlineData(Session, "BootExecute", "autocheck autochk *", "autocheck autochk *; example.exe", "Behmon.B.boot.session")]
    [InlineData(@"HKCU\Environment", "ComSpec", @"%SystemRoot%\System32\cmd.exe", @"C:\Temp\example.exe", "Behmon.B.environment.system")]
    public void SettingWritesNeedEvidenceBeyondCleanupOrRestoringDefaults(
        string key, string value, string repair, string change, string rule)
    {
        OpenEvent Setting(string data) => Row(1, "registry.set", ("key", key), ("value", value), ("data", data));
        AssertQuiet(Setting(repair));
        AssertQuiet(Row(1, "registry.set", ("key", key), ("value", value)));
        AssertWarning(rule, Setting(change));
    }

    [Theory]
    [InlineData("vssadmin.exe", "resize shadowstorage /?", "delete shadows /for=X:", "Sandvisor.Ransomware.recovery.shadow_delete")]
    [InlineData("bcdedit.exe", "/enum", "/set {example} recoveryenabled no", "Sandvisor.Ransomware.recovery.bcdedit_disable")]
    [InlineData("wbadmin.exe", "delete catalog /?", "delete catalog", "Sandvisor.Ransomware.recovery.wbadmin_usn_wipe")]
    [InlineData("fsutil.exe", "usn deletejournal /?", "usn deletejournal /D X:", "Sandvisor.Ransomware.recovery.wbadmin_usn_wipe")]
    [InlineData("fsutil.exe", "usn deletejournal /N X:", "usn deletejournal /D /N X:", "Sandvisor.Ransomware.recovery.wbadmin_usn_wipe")]
    [InlineData("fsutil.exe", "usn queryjournal X:", "usn deletejournal /N /D X:", "Sandvisor.Ransomware.recovery.wbadmin_usn_wipe")]
    [InlineData("render.exe", "--cuda-devices 0", "--algo=rx/0", "Sandvisor.Miner.process.cli_flags")]
    [InlineData("worker.exe", "--algorithm stable", "--url stratum+tcp://pool.invalid:123", "Sandvisor.Miner.process.cli_flags")]
    [InlineData("sc.exe", @"\\demo query Startup", @"\\demo start Example", "Sandvisor.Worm.process.remote_exec_cmd")]
    [InlineData("mavinject.exe", "/INJECTRUNNING /?", "123 /INJECTRUNNING example.dll", "Behmon.A.moduleinjection.launch")]
    public void HelpAndUnrelatedOptionsAreDistinctFromTargetedRequests(
        string process, string routine, string request, string rule)
    {
        OpenEvent Command(string tail) => Row(1, "process.start", ("process", process), ("commandLine", process + " " + tail));
        AssertQuiet(Command(routine));
        AssertQuiet(Command(request + " /?"));
        AssertWarning(rule, Command(request));
    }

    [Fact]
    public void FileNamesAndNestedDirectoriesDoNotImplyMiningOrShareDelivery()
    {
        AssertQuiet(Row(1, "process.start", ("process", "notepad.exe"), ("commandLine", @"notepad.exe C:\Notes\xmrig.md")));
        OpenEvent Write(string path, string bytes) =>
            Row(1, "file.write", ("path", path), ("sizeBytes", bytes), ("isPlan9Share", "false"));
        AssertQuiet(Write(@"\\server\backups\C$\example.exe", "2048"));
        AssertQuiet(Write(@"\\server\C$\Logs\activity.txt", "2048"));
        AssertQuiet(Write(@"\\server\C$\example.exe", "0"));
        AssertWarning("Sandvisor.Worm.file.smb_admin_write", Write(@"\\server\C$\example.exe", "2048"));
    }

    [Fact]
    public void RepeatedBackupAndCryptoOperationsRemainVisibleWithoutAccumulatingRisk()
    {
        var rows = new List<OpenEvent>();
        for (int i = 1; i <= 25; i++)
        {
            string path = FormattableString.Invariant($@"C:\Users\Sam\Documents\report{i}.pdf");
            rows.Add(Row(rows.Count + 1, "file.create", ("path", path)));
            rows.Add(Row(rows.Count + 1, "file.write", ("path", path), ("sizeBytes", "2048")));
            rows.Add(Row(rows.Count + 1, "file.rename", ("oldPath", path), ("path", path + ".bak")));
            rows.Add(Row(rows.Count + 1, "api.call", ("api", "BCryptEncrypt"), ("outcome", "success"), ("trust", "app")));
        }

        IReadOnlyList<OpenMatch> hits = Evaluate([.. rows]);
        Assert.Contains(hits, static hit => hit.RuleId == "Sandvisor.Ransomware.overwrite.slow_userdocs");
        Assert.Contains(hits, static hit => hit.RuleId == "Sandvisor.Ransomware.rename.temp_ext_evasion");
        Assert.Contains(hits, static hit => hit.RuleId == "Hook.Ransomware.CryptoEncryptBurst");
        Assert.All(hits, AssertInformational);
    }

    [Fact]
    public void AHandleOrFailedCallDoesNotProveSensitiveMemoryAccess()
    {
        OpenEvent Access(string api, string outcome) =>
            Row(1, "api.call", ("api", api), ("outcome", outcome), ("tag", "lsass_target"));
        AssertQuiet(Access("NtOpenProcess", "success"));
        AssertQuiet(Access("NtReadVirtualMemory", "failure"));
        AssertQuiet(Access("MiniDumpWriteDump", "unknown"));
        AssertWarning("Hook.Stealer.LsassMemoryAccess", Access("NtReadVirtualMemory", "success"));
        AssertWarning("Hook.Stealer.LsassMemoryAccess", Access("MiniDumpWriteDump", "success"));
    }

    [Theory]
    [InlineData("AgentOpenProcessTamperAttempt", "AgentTamper", "AgentTerminateProcessAttempt")]
    [InlineData("EtwSessionTamper", "Integrity", "EtwEventWritePatched")]
    [InlineData("PoolPartyInjection", "Process", "ProcessHerpaderping")]
    public void RoutineHookReportsStayVisibleBesideDistinctIntegrityWarnings(
        string routine, string category, string warning)
    {
        OpenEvent Signal(int index, string api) => Row(index, "api.signal", ("api", api), ("category", category));
        IReadOnlyList<OpenMatch> hits = Evaluate(Signal(1, routine), Signal(2, warning));
        AssertInformational(Assert.Single(hits, hit => hit.RuleId == "Hook." + routine));
        Assert.Contains(hits, hit => hit.RuleId == "Hook." + warning && hit.Severity == "suspicious");
    }

    private static OpenEvent Row(int index, string name, params (string Key, string Value)[] fields) =>
        new(name, index, DateTimeOffset.UnixEpoch.AddDays(20_000).AddMilliseconds(100 * index), 101, 1001,
            fields.ToDictionary(static field => field.Key, static field => field.Value, StringComparer.Ordinal));

    private static IReadOnlyList<OpenMatch> Evaluate(params OpenEvent[] rows)
    {
        var evaluator = new AstaRuleBatchEvaluator(BuiltInRulePackRegistry.AllRuleSets);
        AstaBatchEvaluationResult result = evaluator.EvaluateBatch(rows);
        Assert.False(result.BudgetShed);
        Assert.False(result.AnyPartial);
        return result.Matches;
    }

    private static void AssertQuiet(OpenEvent row) =>
        Assert.All(Evaluate(row), AssertInformational);

    private static void AssertInformational(OpenMatch hit)
    {
        Assert.Equal("info", hit.Severity);
        Assert.Equal(0.0, hit.CatalogEntry.BaseWeight);
        Assert.Equal(RuleCatalogMetadata.NoHardCeiling, hit.CatalogEntry.HardCeilingCap);
    }

    private static void AssertWarning(string rule, OpenEvent row) =>
        Assert.Contains(Evaluate(row), hit => hit.RuleId == rule && hit.Severity == "suspicious");
}
