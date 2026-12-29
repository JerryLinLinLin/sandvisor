using Sandvisor.Matcher.OpenRules;
using Xunit;

namespace Sandvisor.Tests.Integration;

// Passive normalized observations. No command is run and no registry or network access is performed.
public sealed class SpecificRuleContextTests
{
    private const string Documents = @"C:\Users\Demo\Documents\";
    private const string Chrome = @"C:\Users\Demo\AppData\Local\Google\Chrome\User Data\";
    private const string Windows = @"HKLM\Software\Microsoft\Windows NT\CurrentVersion\";
    private const string RunKey = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";

    [Fact]
    public void ProfileSettingsAreContextAndAnUnrelatedOrLocalSendDoesNotConfirmTransfer()
    {
        const string Access = "Specific.Stealer.ChromeCredReadThenDpapi";
        const string Network = "Specific.Stealer.ChromeCredDpapiExfil";
        OpenEvent settings = Row("file.read", ("path", Chrome + "Local State"), ("process", "migration.exe"));
        OpenEvent store = Row("file.read", ("path", Chrome + @"Default\Login Data"), ("process", "migration.exe"));
        OpenEvent decrypt = Row("api.call", ("api", "CryptUnprotectData"), ("outcome", "success"));
        OpenEvent outside = NetworkSend("192.0.2.30");

        OpenMatch context = Assert.Single(Matches(settings, decrypt, outside));
        Assert.Equal("Specific.Stealer.BrowserCredFileAccess", context.RuleId);
        Assert.Equal("info", context.Severity);
        Assert.DoesNotContain(Matches(store, decrypt with { ProcessStartKey = 202 }, outside),
            static hit => hit.RuleId is Access or Network);
        OpenMatch[] local = Matches(store, decrypt, NetworkSend("127.0.0.1"));
        Assert.Contains(local, static hit => hit.RuleId == Access);
        Assert.DoesNotContain(local, static hit => hit.RuleId == Network);
        OpenMatch lead = Assert.Single(Matches(store, decrypt, outside), static hit => hit.RuleId == Network);
        Assert.Equal("suspicious", lead.Severity);
        Assert.Equal(RuleCatalogMetadata.NoHardCeiling, lead.CatalogEntry.HardCeilingCap);

        static OpenEvent NetworkSend(string endpoint) => Row("network.observe",
            ("protocol", "TCP"), ("blocked", "false"), ("bytesSent", "42"), ("endpoint", endpoint));
    }

    [Fact]
    public void WalletBackupNeedsBothTheActualFileAndAnArchiveInTheObservedStagingLocation()
    {
        const string Id = "Specific.Stealer.WalletAndArchiveStaging";
        const string Path = @"C:\Users\Demo\AppData\Roaming\Bitcoin\wallet.dat";
        OpenEvent read = Row("file.read", ("path", Path));
        OpenEvent archive = Row("file.write", ("path", @"C:\Users\Demo\AppData\Local\Temp\copy.zip"), ("sizeBytes", "42"));
        Assert.DoesNotContain(Matches(Row("file.read", ("path", Path + ".txt")), archive), static hit => hit.RuleId == Id);
        Assert.DoesNotContain(Matches(read, Row("file.write", ("path", Documents + "backup.zip"), ("sizeBytes", "42"))),
            static hit => hit.RuleId == Id);
        Assert.Contains(Matches(read, archive), static hit => hit.RuleId == Id && hit.Severity == "suspicious");
    }

    [Fact]
    public void ProcessMemoryObservationNeedsANonemptyWriteToADumpPath()
    {
        const string Id = "Specific.CredentialAccess.LsassMiniDumpWrite";
        OpenEvent access = Row("api.call", ("api", "NtReadVirtualMemory"), ("tag", "lsass_target"), ("outcome", "success"));
        Assert.DoesNotContain(Matches(access, Write("trace.log", "128")), static hit => hit.RuleId == Id);
        Assert.DoesNotContain(Matches(access, Write("trace.dmp", "0")), static hit => hit.RuleId == Id);
        AssertRetainedCap(Id, access, Write("trace.dmp", "128"));

        static OpenEvent Write(string file, string size) =>
            Row("file.write", ("path", @"C:\Windows\Temp\" + file), ("sizeBytes", size));
    }

    [Fact]
    public void TracingReportRequiresConfirmedSensitiveMemoryAccessByTheSameProcess()
    {
        const string Id = "Specific.CredentialAccess.LsassDumpWithEvasion";
        OpenEvent report = Row("api.signal", ("api", "EtwSessionTamper"), ("category", "Integrity"));
        OpenEvent read = Row("api.call", ("api", "NtReadVirtualMemory"), ("tag", "lsass_target"), ("outcome", "success"));
        OpenEvent denied = Row("api.call", ("api", "NtReadVirtualMemory"), ("tag", "lsass_target"), ("outcome", "failure"));
        Assert.DoesNotContain(Matches(report, denied), static hit => hit.RuleId == Id);
        Assert.DoesNotContain(Matches(report, read with { ProcessStartKey = 202 }), static hit => hit.RuleId == Id);
        AssertRetainedCap(Id, report, read);
    }

    [Fact]
    public void SuccessfulChildSetupCallsRequireTheCorroboratedTransition()
    {
        const string Id = "Specific.Injection.HollowingChain";
        OpenEvent created = Row("api.call", ("api", "NtCreateUserProcess"), ("outcome", "success"));
        OpenEvent write = Row("api.call", ("api", "WriteProcessMemory"), ("outcome", "success"));
        OpenEvent context = Row("api.call", ("api", "NtSetContextThread"), ("outcome", "success"));
        OpenEvent corroborated = Row("api.call", ("api", "NtSetContextThread"), ("outcome", "success"),
            ("operation", "child_memory_transition"));
        Assert.DoesNotContain(Matches(created, write, context), static hit => hit.RuleId == Id);
        AssertRetainedCap(Id, created, write, corroborated);
    }

    [Theory]
    [InlineData(@"save HKLM\SYSTEM\CurrentControlSet\Services\Demo settings.hiv", false)]
    [InlineData(@"save HKLM\SYSTEMatic settings.hiv", false)]
    [InlineData(@"query HKLM\SYSTEM", false)]
    [InlineData(@"save HKLM\SYSTEM /?", false)]
    [InlineData(@"save ""HKEY_LOCAL_MACHINE\SYSTEM"" ""backup copy.hiv"" /y", true)]
    public void RegistryBackupRequiresTheExactRootOperationAndOutput(string arguments, bool expected)
    {
        OpenEvent command = Row("process.start", ("process", "reg.exe"), ("commandLine", "reg.exe " + arguments));
        OpenMatch[] hits = Matches(command);
        Assert.Equal(expected, hits.Any(static hit => hit.RuleId == "Specific.CredentialAccess.RegSaveSamSystem"));
        Assert.DoesNotContain(hits, static hit => hit.Severity == "malicious");
    }

    [Fact]
    public void DumpRequestRequiresAnExactLibraryAndACompleteArgumentList()
    {
        const string Id = "Specific.CredentialAccess.ComsvcsMiniDump";
        foreach (string request in new[]
        {
            @"comsvcs.dll,MiniDump 123 example.dmp full",
            @"""%SystemRoot%\System32\comsvcs.dll"" , #24 123 ""example report.dmp"" full",
            @"%WinDir%\System32\comsvcs.dll MiniDump 123 example.dmp full",
        })
        {
            Assert.Contains(Matches(Launch(request)), static hit => hit.RuleId == Id && hit.Severity == "suspicious");
            Assert.DoesNotContain(Matches(Launch(request + " /?")), static hit => hit.RuleId == Id);
        }

        Assert.Empty(Matches(Launch(@"example-comsvcs.dll,MiniDump 123 example.dmp full")));
        Assert.Empty(Matches(Launch(@"comsvcs.dll,MiniDump 123 example.dmp")));
        Assert.Empty(Matches(Launch(@"comsvcs.dll,MiniDump 123 example.dmp full", "viewer.exe")));

        static OpenEvent Launch(string arguments, string process = "rundll32.exe") =>
            Row("process.start", ("process", process), ("commandLine", process + " " + arguments));
    }

    [Fact]
    public void AnEncodedArgumentCannotAttributeAnUnrelatedProcessChangeToAChild()
    {
        const string Id = "Specific.Injection.PowershellEncodedThenInject";
        OpenEvent launch = Row("process.start", ("process", "pwsh.exe"), ("commandLine", "pwsh.exe -enc RwBlAHQA"));
        OpenEvent call = Row("api.call", ("api", "NtSetContextThread"), ("outcome", "success"));
        OpenEvent child = Row("api.call", ("api", "NtSetContextThread"), ("outcome", "success"),
            ("operation", "child_memory_transition"));
        Assert.DoesNotContain(Matches(launch, call), static hit => hit.RuleId == Id);
        Assert.DoesNotContain(Matches(launch, child with { ProcessStartKey = 202 }), static hit => hit.RuleId == Id);
        Assert.Contains(Matches(launch, child), static hit => hit.RuleId == Id && hit.Severity == "suspicious");
    }

    [Fact]
    public void SnapshotMaintenanceAndNewCopiesDoNotCountAsRewritesOfOriginalDocuments()
    {
        const string Id = "Specific.Ransomware.VssApiThenDocEncrypt";
        OpenEvent maintenance = Row("api.call", ("api", "VssDeleteSnapshots"), ("outcome", "success"));
        List<OpenEvent> rows = [maintenance];
        for (int i = 0; i < 6; i++)
        {
            string name = FormattableString.Invariant($"Draft{i}");
            AddCopy(rows, Documents + name + ".zip", created: false);
            AddCopy(rows, Documents + name + ".docx", created: true);
        }

        Assert.DoesNotContain(Matches([.. rows]), static hit => hit.RuleId == Id);

        // The adverse control in BehaviorControlTests reads, encrypts and rewrites six originals.
        rows = [maintenance];
        for (int i = 1; i <= 6; i++)
        {
            AddCopy(rows, Documents + FormattableString.Invariant($@"Project\Draft{i}.docx"), created: false);
            if (i == 4)
            {
                Assert.DoesNotContain(Matches([.. rows]), static hit => hit.RuleId == Id);
            }
        }

        Assert.Contains(Matches([.. rows]), static hit => hit.RuleId == Id);

        static void AddCopy(List<OpenEvent> events, string path, bool created)
        {
            if (created)
            {
                events.Add(Row("file.create", ("path", path)));
            }

            events.Add(Row("file.read", ("path", path)));
            events.Add(Row("api.call", ("api", "BCryptEncrypt"), ("outcome", "success")));
            events.Add(Row("file.write", ("path", path), ("sizeBytes", "4096")));
        }
    }

    [Fact]
    public void OnlyDistinctChangedDocumentsWithVerifiedHeaderLossCount()
    {
        const string Id = "Specific.Ransomware.DiskDiffHighEntropyBurst";
        List<OpenEvent> rows =
        [
            Document(0, "Created", "true"),
            Document(0, "Modified", "false"),
            Document(0, "Modified", "true") with { TrustLevel = EventTrustLevel.GuestReported },
            Document(1, "Modified", "true"),
        ];
        for (int i = 1; i <= 9; i++)
        {
            rows.Add(Document(i, "Modified", "true"));
        }

        Assert.DoesNotContain(Matches([.. rows]), static hit => hit.RuleId == Id);
        rows.Add(Document(10, "Modified", "true"));
        AssertRetainedCap(Id, [.. rows]);

        static OpenEvent Document(int index, string action, string lost) => Row("disk.file",
            ("path", Documents + FormattableString.Invariant($"report{index}.docx")),
            ("action", action), ("entropy", "7.95"), ("documentHeaderLost", lost));
    }

    [Fact]
    public void AdministrativeShareRequiresExecutableBytesAndAMatchingPeer()
    {
        const string Id = "Specific.Worm.LanScanThenSmbAdminDrop";
        Assert.DoesNotContain(Matches(Write("deploy.txt", "true"), Write("agent.exe", "false"),
            Write("agent.exe", "true", "0")), static hit => hit.RuleId == Id);
        Assert.Contains(Matches(Write("agent.exe", "true")), static hit => hit.RuleId == Id);

        static OpenEvent Write(string file, string recent, string size = "2048") => Row("file.write",
            ("path", @"\\192.168.1.20\ADMIN$\" + file), ("isPlan9Share", "false"),
            ("sizeBytes", size), ("recentSmbPeer", recent));
    }

    [Fact]
    public void StartupRegistrationAndAnAlternativeInstallDriveOnlyProvideContext()
    {
        OpenEvent install = Row("file.create", ("path", @"D:\Apps\Editor.exe"), ("isPlan9Share", "false"));
        Assert.Empty(Matches(install, Register(RunKey + "History")));
        Assert.Empty(Matches(install, Row("registry.set", ("key", RunKey), ("value", "Editor"))));
        OpenMatch startup = Assert.Single(Matches(install, Register(RunKey)));
        Assert.Equal("Specific.Worm.SelfReplicateAndPersistence", startup.RuleId);
        Assert.Equal("info", startup.Severity);

        static OpenEvent Register(string key) => Row("registry.set",
            ("key", key), ("value", "Editor"), ("data", @"D:\Apps\Editor.exe"));
    }

    [Fact]
    public void OfflineStartupAuditDistinguishesRestorationAndHardeningFromNewTargets()
    {
        const string Verifier = @"Image File Execution Options\Example.exe";
        const string Id = "Specific.HostVerified.DiskDiffPersistenceHijack";
        Assert.Empty(Matches(
            Setting("Windows", "RequireSignedAppInit_DLLs", "1"),
            Setting("Windows", "LoadAppInit_DLLs", "0"),
            Setting("Winlogon", "Userinit", @"C:\Windows\system32\userinit.exe,"),
            Setting("Winlogon", "Shell", "explorer.exe"),
            Setting("WinlogonBackup", "Shell", "example.exe"),
            Setting(Verifier, "VerifierDlls", "old.dll", "Deleted"),
            Setting(Verifier, "VerifierDlls", "")));
        foreach (OpenEvent setting in new[]
        {
            Setting("Windows", "AppInit_DLLs", "example.dll"),
            Setting(Verifier, "VerifierDlls", "example.dll", "Added"),
            Setting("Winlogon", "Shell", "example.exe"),
        })
        {
            Assert.Contains(Matches(setting), static hit => hit.RuleId == Id && hit.Severity == "suspicious");
        }

        static OpenEvent Setting(string key, string name, string data, string action = "Modified") =>
            Row("disk.registry", ("key", Windows + key), ("value", name), ("data", data),
                ("action", action), ("isPersistence", "true"));
    }

    [Fact]
    public void AGuestReportCannotEstablishHostMonitoringComponentTampering()
    {
        const string Id = "Specific.HostVerified.AgentBinaryTampered";
        OpenEvent integrity = Row("host.signal", ("signal", "GuestAgentDiskTampered"));
        Assert.DoesNotContain(Matches(integrity with { TrustLevel = EventTrustLevel.GuestReported }),
            static hit => hit.RuleId == Id);
        Assert.DoesNotContain(Matches(Row("disk.file", ("action", "Modified"),
            ("path", @"C:\Windows\System32\monitor.dll"))), static hit => hit.RuleId == Id);
        AssertRetainedCap(Id, integrity);
    }

    [Fact]
    public void BlockedConnectionsAndNetworkDiscrepanciesDoNotEstablishABreach()
    {
        const string Id = "Specific.HostVerified.WfpIsolationBypassAttempt";
        Assert.DoesNotContain(Matches(Signal("WfpBlockedBurst"), Signal("WfpIsolationBreachAttempt"),
            Signal("HostWfpBlockedExfil"), Signal("HostNetworkMismatch")), static hit => hit.RuleId == Id);
        AssertRetainedCap(Id, Signal("HostNetworkMismatchTampering"));

        static OpenEvent Signal(string signal) => Row("host.signal", ("signal", signal));
    }

    [Fact]
    public void ARecoveryHelpRequestOrDocumentationFileCannotCompleteTheRecoverySequence()
    {
        const string Id = "Specific.Ransomware.RecoveryWipeAndRansomNote";
        OpenEvent parent = Row("process.start", ("process", "maintenance.exe"));
        OpenEvent note = Row("file.create", ("path", Documents + "HOW_TO_DECRYPT.txt"));
        OpenEvent documentation = Row("file.create", ("path", Documents + "Decryption guide.pdf"));
        OpenEvent maintenance = Command("delete shadows /all /quiet");
        Assert.DoesNotContain(Matches(parent, Command("delete shadows /?"), note), static hit => hit.RuleId == Id);
        Assert.DoesNotContain(Matches(parent, maintenance, documentation), static hit => hit.RuleId == Id);
        AssertRetainedCap(Id, parent, maintenance, note);

        OpenEvent policy = Command(@"-set ""{example}"" recoveryenabled no", "bcdedit.exe");
        AssertRetainedCap(Id, parent, policy, note);
        Assert.DoesNotContain(Matches(parent, Command(@"-set ""{example}"" recoveryenabled yes", "bcdedit.exe"), note),
            static hit => hit.RuleId == Id);

        const string RenameId = "Specific.Ransomware.VssDeleteThenMassRename";
        OpenEvent rename = Row("file.rename", ("oldPath", Documents + "old.pdf"), ("path", Documents + "new.pdf"));
        Assert.DoesNotContain(Matches(parent, Command("shadowcopy get ID", "wmic.exe"), rename),
            static hit => hit.RuleId == RenameId);
        Assert.Contains(Matches(parent, Command("shadowcopy call delete", "wmic.exe"), rename),
            static hit => hit.RuleId == RenameId && hit.Severity == "suspicious");

        static OpenEvent Command(string arguments, string process = "vssadmin.exe") => Row("process.start",
            ("process", process), ("commandLine", process + " " + arguments)) with
        {
            ProcessId = 102,
            ProcessStartKey = 202,
            ParentProcessId = 101,
            ParentProcessStartKey = 201,
        };
    }

    [Fact]
    public void MiningWarningsRequireMoreThanACoincidentalPortAndComputeActivity()
    {
        const string Id = "Specific.Miner.CliFlagsWithStratumConnect";
        OpenEvent network = Row("network.observe", ("protocol", "TCP"), ("blocked", "false"),
            ("endpoint", "192.0.2.40"), ("port", "3333"));
        OpenEvent cpu = Row("process.cpu", ("cpuPercent", "90"));
        OpenMatch[] render = Matches(Launch("--algorithm stable --cuda-devices 0"), network, cpu);
        Assert.Contains(render, static hit => hit.RuleId == "Specific.Miner.StratumPortWithHighCpu");
        Assert.All(render, static hit => Assert.Equal("info", hit.Severity));
        Assert.DoesNotContain(Matches(Launch("--help --algo rx/0"), network), static hit => hit.RuleId == Id);
        Assert.Contains(Matches(Launch("--algo rx/0"), network), static hit => hit.RuleId == Id);

        static OpenEvent Launch(string options) =>
            Row("process.start", ("process", "worker.exe"), ("commandLine", "worker.exe " + options));
    }

    [Fact]
    public void AnIntegritySignalNeedsANonemptyStartupTargetFromThatSameProcess()
    {
        const string Id = "Specific.Backdoor.EtwPatchThenPersistence";
        OpenEvent report = Row("api.signal", ("api", "EtwSessionTamper"), ("category", "Integrity"));
        OpenEvent target = Row("registry.set", ("key", RunKey), ("data", @"C:\Apps\Editor.exe"));
        Assert.DoesNotContain(Matches(report, Row("registry.set", ("key", RunKey), ("data", ""))),
            static hit => hit.RuleId == Id);
        Assert.DoesNotContain(Matches(report, target with { ProcessStartKey = 202 }), static hit => hit.RuleId == Id);
        AssertRetainedCap(Id, report, target);
    }

    private static void AssertRetainedCap(string ruleId, params OpenEvent[] rows)
    {
        OpenMatch hit = Assert.Single(Matches(rows), item => item.RuleId == ruleId);
        Assert.Equal("malicious", hit.Severity);
        Assert.True(hit.CatalogEntry.IsStrong);
        Assert.Equal(RuleCatalogMetadata.KillChainHardCeiling, hit.CatalogEntry.HardCeilingCap);
    }

    private static OpenEvent Row(string name, params (string Field, string Value)[] fields)
    {
        bool host = name.StartsWith("disk.", StringComparison.Ordinal) || name == "host.signal";
        return new OpenEvent(name, 0, DateTimeOffset.UnixEpoch, host ? 0 : 101, host ? 0UL : 201UL,
            fields.ToDictionary(static pair => pair.Field, static pair => pair.Value, StringComparer.Ordinal))
        {
            TrustLevel = host ? EventTrustLevel.HostVerified : EventTrustLevel.GuestReported,
        };
    }

    private static OpenMatch[] Matches(params OpenEvent[] rows)
    {
        var evaluator = new AstaRuleBatchEvaluator(BuiltInRulePackRegistry.AllRuleSets);
        OpenEvent[] ordered = [.. rows.Select(static (row, i) => row with
        {
            Sequence = row.IsHostAudit || row.Event == "process.cpu" ? 0 : i + 1,
            TimestampUtc = row.TimestampUtc.AddDays(20000).AddMilliseconds(i),
        })];
        AstaBatchEvaluationResult result = evaluator.EvaluateBatch(ordered);
        Assert.False(result.BudgetShed);
        Assert.False(result.AnyPartial);
        return [.. result.Matches.Where(static hit => hit.Layer == AstaRuleLayer.Specific)];
    }
}
