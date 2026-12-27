using System.Text.Json;
using Sandvisor.Matcher.OpenRules;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class BundledOpenRuleTests
{
    private static byte[] Read(string name) =>
        File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, $"Sandvisor.{name}.json"));

    [Theory]
    [InlineData("Community", "A", 60, 89, 75, 4)]
    [InlineData("System", "B", 24, 123, 123, 10)]
    [InlineData("Monitoring", "C", 10, 21, 21, 7)]
    public void ReferenceMembersAreNamedDescribedAndReachable(string name, string letter, int groups, int count,
        int enabled, int conditional)
    {
        byte[] bytes = Read(name);
        var rules = OpenRuleSet.Parse(bytes);
        Assert.Equal(2, rules.Version);
        Assert.Equal(count, rules.TotalCount);
        Assert.Equal(enabled, rules.Count);
        Assert.Equal(conditional, rules.ConditionalInputCount);
        using var document = JsonDocument.Parse(rules.Export());
        var types = new HashSet<string>(StringComparer.Ordinal);
        foreach (var rule in document.RootElement.GetProperty("rules").EnumerateArray())
        {
            string id = rule.GetProperty("id").GetString()!;
            string group = rule.GetProperty("group").GetString()!;
            Assert.StartsWith($"Behmon.{letter}.", group, StringComparison.Ordinal);
            Assert.Equal(3, group.Split('.').Length);
            Assert.StartsWith(group + ".", id, StringComparison.Ordinal);
            types.Add(group);
            string description = rule.GetProperty("description").GetString()!;
            Assert.False(string.IsNullOrWhiteSpace(description));
            var session = rules.CreateSession();
            OpenEvent[] trace = Trace(id, rule);
            foreach (OpenEvent row in trace.AsSpan(0, trace.Length - 1))
            {
                Assert.DoesNotContain(session.Observe(row), hit => hit.Id == id);
            }
            IReadOnlyList<OpenHit> hits = session.Observe(trace[^1]);
            if (rule.GetProperty("enabled").GetBoolean())
            {
                var hit = Assert.Single(hits, h => h.Id == id);
                Assert.Equal(description, hit.Description);
                Assert.Equal(group, hit.Group);
                Assert.Equal(rule.GetProperty("severity").GetString(), hit.Severity);
            }
            else
            {
                Assert.DoesNotContain(hits, hit => hit.Id == id);
            }
        }
        Assert.Equal(groups, types.Count);
    }

    private const string UserPolicy = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System";
    private const string UserRun = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    private const string TempFolder = @"C:\Users\Example\AppData\Local\Temp\";
    private const string StartupFolder = @"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\";

    private static OpenEvent Start(int tick, int pid, string process, string commandLine, int parent = 0) =>
        new("process.start", 0, DateTimeOffset.UnixEpoch.AddSeconds(tick), pid, (ulong)pid,
            new Dictionary<string, string> { ["process"] = process, ["commandLine"] = commandLine })
        {
            ParentProcessId = parent,
            ParentProcessStartKey = (ulong)parent,
        };

    private static OpenEvent Write(int tick, string path, int pid = 51) =>
        new("file.write", tick, DateTimeOffset.UnixEpoch.AddSeconds(tick), pid, (ulong)pid,
            new Dictionary<string, string> { ["path"] = path, ["sizeBytes"] = "16" });

    private static OpenEvent Rename(int tick, string source, string target) =>
        new("file.rename", tick, DateTimeOffset.UnixEpoch.AddSeconds(tick), 51, 51,
            new Dictionary<string, string> { ["oldPath"] = source, ["path"] = target });

    private static OpenEvent Set(int tick, string key, string value, string preview) =>
        new("registry.set", tick, DateTimeOffset.UnixEpoch.AddSeconds(tick), 51, 51,
            new Dictionary<string, string> { ["key"] = key, ["value"] = value, ["data"] = preview });

    // These fixtures describe observations only. They never launch a program or change the registry.
    internal static OpenEvent[] Trace(string id, JsonElement rule) => id switch
    {
        "Behmon.A.moduleinjection.launch" =>
            [Start(1, 51, "mavinject.exe", @"mavinject.exe 123 /INJECTRUNNING C:\Demo\sample.dll")],
        "Behmon.A.archivelibrary.launch" =>
            [Start(1, 51, "rundll32.exe", @"rundll32.exe C:\Inbox\demo.zip\sample.dll,Entry")],
        "Behmon.A.archivescript.launch" =>
            [Start(1, 51, "cscript.exe", @"cscript.exe C:\Inbox\demo.zip\readme.js")],
        "Behmon.A.devicecredentials.mention" =>
            [Start(1, 51, "netsh.exe", "netsh.exe wlan show profile name=Example key=clear")],
        "Behmon.A.console.command" =>
            [Start(1, 51, "mmc.exe", "mmc.exe example.msc")],
        "Behmon.A.discovery.inventory" =>
        [
            Start(0, 51, "cmd.exe", "cmd.exe"),
            Start(1, 52, "whoami.exe", "whoami.exe", 51),
            Start(2, 53, "tasklist.exe", "tasklist.exe", 51),
        ],
        "Behmon.A.archivechild.temp" =>
        [
            Start(0, 51, "cscript.exe", @"cscript.exe C:\Inbox\sample.zip\readme.js"),
            Start(1, 52, "cmd.exe", "cmd.exe", 51),
            Write(2, TempFolder + "demo.cmd", 52),
        ],
        "Behmon.A.staging.url" =>
        [
            Start(0, 51, "pwsh.exe", "pwsh.exe https://example.invalid/help"),
            Write(2, TempFolder + "demo.exe"),
        ],
        "Behmon.B.startupscript.staged" =>
        [
            Write(1, TempFolder + "demo.js"),
            Set(2, UserRun, "Demo", "Example"),
        ],
        "Behmon.B.startupscript.renamed" =>
            [Rename(1, @"C:\Example\image.jpg", StartupFolder + "demo.js")],
        "Behmon.B.restrictions.paired" =>
        [
            Set(1, UserPolicy, "DisableTaskMgr", "0x00000001 (1)"),
            Set(2, UserPolicy, "DisableRegistryTools", "0x00000002 (2)"),
        ],
        "Behmon.C.renameburst.distinct" => Enumerable.Range(1, 8).Select(i =>
            Rename(i, $@"C:\Demo\report{i}.docx", $@"C:\Demo\report{i}.docx.demo")).ToArray(),
        _ => SimpleTrace(rule),
    };

    private static OpenEvent[] SimpleTrace(JsonElement rule)
    {
        var trace = new List<OpenEvent>();
        if (rule.TryGetProperty("after", out JsonElement lead))
        {
            trace.Add(Example(lead, 1));
        }
        int required = rule.TryGetProperty("count", out JsonElement threshold) ? threshold.GetInt32() : 1;
        for (int i = 0; i < required; i++)
        {
            trace.Add(Example(rule, trace.Count + 1));
        }
        return [.. trace];
    }

    // Generated positives check reachability. The independent controls below check meaning.
    private static OpenEvent Example(JsonElement rule, int sequence)
    {
        var fields = new Dictionary<string, string>();
        foreach (var property in rule.GetProperty("where").EnumerateObject())
        {
            string[] parts = property.Name.Split('|');
            string value = (property.Value.ValueKind == JsonValueKind.Array ? property.Value[0] : property.Value).GetString()!;
            string current = fields.GetValueOrDefault(parts[0], "");
            fields[parts[0]] = parts.ElementAtOrDefault(1) switch
            {
                "windowsPath" => value.Replace("?:", "D:", StringComparison.Ordinal)
                    .Replace("**", "Reports", StringComparison.Ordinal)
                    .Replace("*", "Example", StringComparison.Ordinal) + current,
                "commandSwitch" => "/" + value,
                "startsWith" => value + current,
                "contains" => current + value,
                "endsWith" => current + value,
                _ => value,
            };
        }
        return new(rule.GetProperty("event").GetString()!, sequence, DateTimeOffset.UnixEpoch.AddSeconds(sequence), 51, 101, fields);
    }

    [Theory]
    [InlineData(@"D:\Users\Local User\AppData\Roaming", "folder")]
    [InlineData(@"E:\ProgramData", "shared")]
    public void StartupRulesRequireAnImmediateChildOfTheStandardFolder(string root, string scope)
    {
        const string Folder = @"\Microsoft\Windows\Start Menu\Programs\Startup\";
        OpenRuleSession session = OpenRuleSet.Parse(Read("System")).CreateSession();
        string item = root + Folder + "Example.js";
        var hits = session.Observe(Rename(1, @"C:\Demo\original.jpg", item));
        Assert.Contains(hits, h => h.Id == $"Behmon.B.autostart.{scope}-rename");
        Assert.Contains(hits, h => h.Id == "Behmon.B.startupscript.renamed");
        Assert.Contains(session.Observe(Write(2, item)), h => h.Id == $"Behmon.B.autostart.{scope}-write");

        string nested = root + Folder + @"Archive\Example.js";
        Assert.Empty(session.Observe(Rename(3, @"C:\Demo\original.jpg", nested)));
        Assert.Empty(session.Observe(Write(4, nested)));
        Assert.Empty(session.Observe(Write(5, @"D:\Copy" + root[2..] + Folder + "Example.js")));
    }

    [Fact]
    public void TemporaryFilesCanBeNestedButRequireOneProfileComponent()
    {
        OpenRuleSession session = OpenRuleSet.Parse(Read("Community")).CreateSession();
        session.Observe(Start(0, 51, "pwsh.exe", "pwsh.exe https://example.invalid/help"));
        Assert.DoesNotContain(session.Observe(Write(1, @"D:\Users\Local\Copy\AppData\Local\Temp\new.exe")),
            h => h.Id == "Behmon.A.staging.url");
        Assert.Contains(session.Observe(Write(2, @"D:\Users\Local\AppData\Local\Temp\Setup\bin\new.exe")),
            h => h.Id == "Behmon.A.staging.url");
    }

    [Fact]
    public void TaskSubfoldersAreValidButCopiesOfWindowsDirectoriesDoNotCount()
    {
        OpenRuleSession session = OpenRuleSet.Parse(Read("Monitoring")).CreateSession();
        Assert.Contains(session.Observe(Write(1, @"E:\Windows\System32\Tasks\Daily\Weekly\Demo")),
            h => h.Id == "Behmon.C.taskfiles.write");
        Assert.Empty(session.Observe(Write(2, @"E:\Windows\System32\TasksOld\Demo")));
        const string Log = @"\Windows\System32\winevt\Logs\Microsoft-Windows-Sysmon%4Operational.evtx";
        Assert.Empty(session.Observe(Write(3, "D:\\Mirror" + Log) with { Event = "file.delete" }));
        Assert.Contains(session.Observe(Write(4, "D:" + Log) with { Event = "file.delete" }),
            h => h.Id == "Behmon.C.sysmonlog.remove");
    }

    [Fact]
    public void CommunityCorrelationsRejectUnrelatedActorsAndInterruptedChains()
    {
        OpenRuleSet rules = OpenRuleSet.Parse(Read("Community"));
        OpenRuleSession discovery = rules.CreateSession();
        discovery.Observe(Start(0, 51, "cmd.exe", "cmd.exe"));
        discovery.Observe(Start(1, 52, "whoami.exe", "whoami.exe", 51));
        OpenEvent stale = Start(2, 53, "tasklist.exe", "tasklist.exe", 51) with { ParentProcessStartKey = 50 };
        Assert.DoesNotContain(discovery.Observe(stale), h => h.Id == "Behmon.A.discovery.inventory");

        OpenRuleSession archive = rules.CreateSession();
        archive.Observe(Start(0, 51, "cscript.exe", @"cscript.exe C:\Inbox\sample.zip\readme.js"));
        archive.Observe(Start(1, 52, "cmd.exe", "cmd.exe", 51));
        Assert.DoesNotContain(archive.Observe(Write(2, TempFolder + "unrelated.cmd", 51)),
            h => h.Id == "Behmon.A.archivechild.temp");
        archive.Gap();
        Assert.DoesNotContain(archive.Observe(Write(3, TempFolder + "demo.cmd", 52)),
            h => h.Id == "Behmon.A.archivechild.temp");

        OpenRuleSession staging = rules.CreateSession();
        staging.Observe(Start(0, 51, "pwsh.exe", "pwsh.exe https://example.invalid/help"));
        OpenEvent missing = Write(1, TempFolder + "demo.exe") with
        {
            Fields = new Dictionary<string, string> { ["path"] = TempFolder + "demo.exe" },
        };
        Assert.DoesNotContain(staging.Observe(missing), h => h.Id == "Behmon.A.staging.url");
        Assert.True(staging.Partial);
        Assert.DoesNotContain(staging.Observe(Write(121, TempFolder + "late.exe")),
            h => h.Id == "Behmon.A.staging.url");
    }

    [Theory]
    [InlineData("demo.ps1", null, false)]
    [InlineData("demo.ps1", "0", false)]
    [InlineData("__PSScriptPolicyTest_abcd1234.abc.ps1", "32", false)]
    [InlineData("__psscriptpolicytest_abcd1234.abc.PS1", "32", false)]
    [InlineData("__PSScriptPolicyTest_abcd1234.abc.cmd", "32", true)]
    [InlineData("demo.ps1", "1", true)]
    public void StagingRequiresPositiveWritesAndIgnoresScriptPolicyProbes(string name, string? size, bool expected)
    {
        var fields = new Dictionary<string, string> { ["path"] = TempFolder + name };
        if (size is not null)
        {
            fields["sizeBytes"] = size;
        }
        OpenRuleSession archive = OpenRuleSet.Parse(Read("Community")).CreateSession();
        archive.Observe(Start(0, 51, "cscript.exe", @"cscript.exe C:\Inbox\sample.zip\readme.js"));
        archive.Observe(Start(1, 52, "powershell.exe", "powershell.exe", 51));
        var writes = archive.Observe(Write(2, TempFolder + name, 52) with { Fields = fields });
        Assert.Equal(expected, writes.Any(h => h.Id == "Behmon.A.archivechild.temp"));

        OpenRuleSession startup = OpenRuleSet.Parse(Read("System")).CreateSession();
        startup.Observe(Write(1, TempFolder + name) with { Fields = fields });
        var changes = startup.Observe(Set(2, UserRun, "Demo", "Example"));
        Assert.Contains(changes, h => h.Id == "Behmon.B.autostart.run");
        Assert.Equal(expected, changes.Any(h => h.Id == "Behmon.B.startupscript.staged"));
    }

    [Fact]
    public void OrdinaryStartupChangesAndRepeatedRestrictionsDoNotEscalate()
    {
        OpenRuleSession session = OpenRuleSet.Parse(Read("System")).CreateSession();
        session.Observe(Write(1, TempFolder + "demo.js"));
        session.Gap();
        IReadOnlyList<OpenHit> hits = session.Observe(Set(2, UserRun, "Demo", "Example"));
        Assert.Contains(hits, h => h.Id == "Behmon.B.autostart.run");
        Assert.DoesNotContain(hits, h => h.Group == "Behmon.B.startupscript");
        Assert.DoesNotContain(session.Observe(Rename(3, @"C:\Demo\original.jpg", StartupFolder + @"Archive\demo.js")),
            h => h.Id == "Behmon.B.startupscript.renamed");
        session.Observe(Set(4, UserPolicy, "DisableTaskMgr", "0x00000001 (1)"));
        Assert.DoesNotContain(session.Observe(Set(5, UserPolicy, "DisableTaskMgr", "0x00000001 (1)")),
            h => h.Id == "Behmon.B.restrictions.paired");
        Assert.DoesNotContain(session.Observe(Set(6, UserPolicy, "DisableRegistryTools", "0x00000000 (0)")),
            h => h.Id == "Behmon.B.restrictions.paired");
    }

    [Theory]
    [InlineData("Sysmon/Operational", "Behmon.C.sysmonsettings")]
    [InlineData("Kernel-EventTracing/Admin", "Behmon.C.etwsettings")]
    public void MonitoringEscalationRequiresTheExactValueNameAndZeroPreview(string channel, string group)
    {
        const string Root = @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-";
        OpenRuleSession session = OpenRuleSet.Parse(Read("Monitoring")).CreateSession();
        Assert.Equal("info", Assert.Single(session.Observe(Set(1, Root + channel, "Enabled", "0x00000001 (1)"))).Severity);
        Assert.Equal("info", Assert.Single(session.Observe(Set(2, Root + channel, "Other", "0x00000000 (0)"))).Severity);
        Assert.Equal("info", Assert.Single(session.Observe(Set(3, Root + channel, "Enabled", "0x00000000 (0)..."))).Severity);
        IReadOnlyList<OpenHit> hits = session.Observe(Set(4, Root + channel, "Enabled", "0x00000000 (0)"));
        Assert.Contains(hits, h => h.Id == group + ".disable" && h.Severity == "suspicious");
    }

    [Theory]
    [InlineData(".bak")]
    [InlineData(".crdownload")]
    [InlineData(".PARTIAL")]
    public void RenameBurstSeparatesDistinctNamesFromRepetitionsAndTemporaryFiles(string suffix)
    {
        OpenRuleSession session = OpenRuleSet.Parse(Read("Monitoring")).CreateSession();
        for (int i = 1; i <= 12; i++)
        {
            IReadOnlyList<OpenHit> hits = session.Observe(Rename(i, @"C:\Demo\one.pdf", @"C:\Demo\one.pdf.demo"));
            Assert.DoesNotContain(hits, h => h.Id == "Behmon.C.renameburst.distinct");
            Assert.Equal(i == 12, hits.Any(h => h.Id == "Behmon.C.renameburst.documents"));
        }
        for (int i = 13; i <= 22; i++)
        {
            string source = $@"C:\Demo\report{i}.pdf";
            Assert.DoesNotContain(session.Observe(Rename(i, source, source + suffix)),
                h => h.Id == "Behmon.C.renameburst.distinct");
        }
    }

    [Theory]
    [InlineData("NoBackupToDisk", "disk-policy")]
    [InlineData("NoBackupToNetwork", "network-policy")]
    [InlineData("NoBackupToOptical", "optical-policy")]
    [InlineData("NoRunNowBackup", "run-now")]
    [InlineData("OnlySystemBackup", "system-ui")]
    public void BackupServerSettingsUseTheMachinePolicyScope(string value, string suffix)
    {
        const string Key = @"\Software\Policies\Microsoft\Windows\Backup\Server";
        var session = OpenRuleSet.Parse(Read("Community")).CreateSession();
        string id = $"Behmon.A.backup.{suffix}";
        Assert.Contains(session.Observe(Set(1, "HKLM" + Key, value, "0")), hit => hit.Id == id);
        Assert.DoesNotContain(session.Observe(Set(2, "HKCU" + Key, value, "0")), hit => hit.Id == id);
        Assert.DoesNotContain(session.Observe(Set(3, "HKLM" + Key, value + "Copy", "0")), hit => hit.Id == id);
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData("0x00000000 (0)", false)]
    [InlineData("0x00000001 (1)...", false)]
    [InlineData("1", false)]
    [InlineData("0x00000001 (1)", true)]
    public void NamedChangeAndRestrictionHaveDifferentEvidenceRequirements(string? data, bool restrictive)
    {
        var session = OpenRuleSet.Parse(Read("System")).CreateSession();
        var fields = new Dictionary<string, string>
        {
            ["key"] = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System",
            ["value"] = "DisableTaskMgr",
        };
        if (data is not null)
        {
            fields["data"] = data;
        }
        var write = new OpenEvent("registry.set", 1, DateTimeOffset.UnixEpoch, 51, 101, fields);
        var matches = session.Observe(write);
        Assert.Equal(data is null, session.Partial);
        Assert.False(session.HasGap);
        Assert.Contains(matches, h => h.Id == "Behmon.B.jokeware.taskmgr" && h.Severity == "info");
        Assert.Equal(restrictive, matches.Any(h => h.Group == "Behmon.B.jokeware" && h.Severity == "suspicious"));
        Assert.Empty(session.Observe(write with { Event = "registry.delete", Sequence = 2 }));
        fields["key"] += @"\Other";
        Assert.Empty(session.Observe(write with { Sequence = 3 }));
        fields["key"] = @"HKLM\Software\Microsoft\Windows\CurrentVersion\Run";
        Assert.Contains(session.Observe(write with { Sequence = 4 }), hit => hit.Group == "Behmon.B.autostart");
        fields["key"] += "Backup";
        Assert.Empty(session.Observe(write with { Sequence = 5 }));
        fields["key"] = @"HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System";
        var machine = Assert.Single(session.Observe(write with { Sequence = 6 }));
        Assert.Equal("info", machine.Severity);
    }
}
