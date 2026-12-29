using Sandvisor.Core.Models;
using Sandvisor.Matcher.OpenRules;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class BehmonERuleTests
{
    private const string Download = @"C:\Users\Pat\Downloads\";
    private const string Temp = @"C:\Users\Pat\AppData\Local\Temp\";
    private const string Documents = @"C:\Users\Pat\Documents\";
    private static readonly DateTimeOffset s_start = new(2026, 12, 1, 9, 0, 0, TimeSpan.Zero);

    private readonly DetectionEventAdapter _adapter = new();
    private readonly AstaRuleBatchEvaluator _evaluator = new(
        [BuiltInRulePackRegistry.GetRuleSet(BuiltInRulePackRegistry.WorkflowsPackId)]);

    [Fact]
    public void DocumentReadMayPrecedeChildStartupButArriveAfterTheProcessSnapshots()
    {
        TelemetryProcessRecord reader = Root("WINWORD.EXE");
        TelemetryProcessRecord shell = Child(reader, "powershell.exe");
        Assert.Empty(Evaluate(new GuestTelemetryBatch(4, [reader, shell], [
            FileEvent(1, reader, "Read", Download + "order.docm") with { TimestampUtc = s_start.AddSeconds(1) },
            FileEvent(2, shell, "Modified", Temp + "__PSScriptPolicyTest_abc.ps1"),
            FileEvent(3, shell, "Modified", Temp + "draft.docx"),
            FileEvent(4, shell, "Modified", Temp + "empty.exe") with { SizeBytes = 0 },
        ], [], [])));

        OpenMatch hit = Assert.Single(Evaluate(new GuestTelemetryBatch(5, [],
            [FileEvent(5, shell, "Modified", Temp + @"sub\output.exe")], [], [])));
        Assert.Equal("Behmon.E.document.temp-write", hit.RuleId);
        Assert.Equal(shell.ProcessId, hit.ProcessId);
        Assert.Equal(AstaEvaluationLane.GenericSuspicious, hit.Lane);
        Assert.Equal(RuleCatalogMetadata.NoHardCeiling, hit.CatalogEntry.HardCeilingCap);
    }

    [Fact]
    public void UnrelatedInstallerShellAndFileReadLossCannotCompleteADocumentSequence()
    {
        TelemetryProcessRecord reader = Root("AcroRd32.exe");
        TelemetryProcessRecord setup = Root("setup.exe") with { ProcessId = 700, ProcessStartKey = 7001 };
        TelemetryProcessRecord installerShell = Child(setup, "cmd.exe");
        TelemetryProcessRecord readerShell = Child(reader, "cmd.exe") with { ProcessId = 701, ProcessStartKey = 7011 };
        Assert.Empty(Evaluate(new GuestTelemetryBatch(2, [reader, setup, installerShell, readerShell], [
            FileEvent(1, reader, "Read", Download + "statement.pdf"),
            FileEvent(2, installerShell, "Modified", Temp + "install.cmd"),
        ], [], [])));

        Assert.Empty(Evaluate(new GuestTelemetryBatch(3, [],
            [FileEvent(3, readerShell, "Modified", Temp + "install.cmd")], [], [],
            CategoryDropDelta: new TelemetryCategoryDropDelta(FileReadDropped: 1))));
    }

    [Fact]
    public void BrowserChildMustReadAScriptAndSetStartupInTheSameGeneration()
    {
        TelemetryProcessRecord browser = Root("msedge.exe");
        TelemetryProcessRecord shell = Child(browser, "wscript.exe");
        var entry = new TelemetryRegistryEvent(2, s_start.AddSeconds(4), "SetValue",
            @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run", "App", null,
            shell.ImageName, shell.ProcessId, ProcessStartKey: shell.ProcessStartKey);
        Assert.Empty(Evaluate(new GuestTelemetryBatch(2, [browser, shell],
            [FileEvent(1, shell, "Read", Download + "notice.vbs")],
            [entry with { ProcessStartKey = shell.ProcessStartKey + 1 }], [])));

        OpenMatch hit = Assert.Single(Evaluate(new GuestTelemetryBatch(3, [], [],
            [entry with { Sequence = 3, TimestampUtc = s_start.AddSeconds(5) }], [])));
        Assert.Equal("Behmon.E.browser.script-startup", hit.RuleId);
        Assert.Equal(AstaEvaluationLane.GenericSuspicious, hit.Lane);
    }

    [Fact]
    public void ADownloadedInstallerSettingRunOnceIsNotAScriptInterpreter()
    {
        TelemetryProcessRecord browser = Root("chrome.exe");
        TelemetryProcessRecord installer = Child(browser, "setup.exe");
        Assert.Empty(Evaluate(new GuestTelemetryBatch(2, [browser, installer],
            [FileEvent(1, installer, "Read", Download + "bootstrap.js")],
            [new TelemetryRegistryEvent(2, s_start.AddSeconds(4), "SetValue",
                @"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce", "Finish", null,
                installer.ImageName, installer.ProcessId, ProcessStartKey: installer.ProcessStartKey)], [])));
    }

    [Fact]
    public void MessagingChildReadingPublicKeyOrSshConfigurationDoesNotReportPrivateKeyAccess()
    {
        const string Ssh = @"C:\Users\Pat\.ssh\";
        TelemetryProcessRecord mail = Root("OUTLOOK.EXE");
        TelemetryProcessRecord shell = Child(mail, "pwsh.exe");
        Assert.Empty(Evaluate(new GuestTelemetryBatch(2, [mail, shell], [
            FileEvent(1, shell, "Read", Ssh + "id_ed25519.pub"),
            FileEvent(2, shell, "Read", Ssh + "config"),
        ], [], [])));

        OpenMatch hit = Assert.Single(Evaluate(new GuestTelemetryBatch(3, [],
            [FileEvent(3, shell, "Read", Ssh + "id_ed25519")], [], [])));
        Assert.Equal("Behmon.E.messaging.ssh-key", hit.RuleId);
        Assert.Equal(AstaEvaluationLane.GenericSuspicious, hit.Lane);
    }

    [Fact]
    public void WorkbookBackupRequiresTheChildArchiverToReadBeforeWritingAndRemainsInformational()
    {
        TelemetryProcessRecord spreadsheet = Root("excel.exe");
        TelemetryProcessRecord archiver = Child(spreadsheet, "7z.exe");
        Assert.Empty(Evaluate(new GuestTelemetryBatch(3, [spreadsheet, archiver], [
            FileEvent(1, archiver, "Modified", Temp + "early.zip"),
            FileEvent(2, archiver, "Read", Documents + "ledger.xlsx"),
            FileEvent(3, spreadsheet, "Modified", Temp + "other.zip"),
        ], [], [])));

        OpenMatch hit = Assert.Single(Evaluate(new GuestTelemetryBatch(4, [],
            [FileEvent(4, archiver, "Modified", Temp + "backup.7z")], [], [])));
        Assert.Equal("Behmon.E.business.temp-archive", hit.RuleId);
        Assert.Equal(AstaEvaluationLane.GenericInfo, hit.Lane);
        Assert.Equal(0.0, hit.CatalogEntry.BaseWeight);
    }

    [Theory]
    [InlineData("netsh.exe", "netsh wlan export profile", "wifi.xml", "Behmon.E.admin.wifi-export")]
    [InlineData("reg.exe", "reg export \"HKCU\\Software\\Microsoft\\Terminal Server Client\" session.reg",
        "session.reg", "Behmon.E.admin.rdp-export")]
    public void ExportCommandNeedsTimelyOutputFromTheSameTool(
        string image, string command, string output, string ruleId)
    {
        TelemetryProcessRecord tool = Root(image, command);
        TelemetryProcessRecord unrelated = Child(tool, "setup.exe");
        Assert.Empty(Evaluate(new GuestTelemetryBatch(2, [tool, unrelated], [
            FileEvent(1, unrelated, "Modified", Documents + output),
            FileEvent(2, tool, "Modified", Documents + "status.log"),
        ], [], [])));

        OpenMatch hit = Assert.Single(Evaluate(new GuestTelemetryBatch(3, [],
            [FileEvent(3, tool, "Modified", Documents + output)], [], [])));
        Assert.Equal(ruleId, hit.RuleId);
        Assert.Equal(AstaEvaluationLane.GenericInfo, hit.Lane);
        Assert.Equal(0.0, hit.CatalogEntry.BaseWeight);
        Assert.Empty(Evaluate(new GuestTelemetryBatch(4, [],
            [FileEvent(4, tool, "Modified", Documents + output) with { TimestampUtc = s_start.AddSeconds(31) }],
            [], [])));
    }

    [Theory]
    [InlineData("Run")]
    [InlineData("RunOnce")]
    public void DocumentStartupNeedsAChildInterpreterAndAnExactLogonKey(string subkey)
    {
        TelemetryProcessRecord reader = Root("AcroRd32.exe");
        TelemetryProcessRecord child = Child(reader, "cmd.exe");
        var entry = new TelemetryRegistryEvent(2, s_start.AddSeconds(4), "SetValue",
            @"HKCU\Software\Microsoft\Windows\CurrentVersion\" + subkey, "Example", null,
            child.ImageName, child.ProcessId, ProcessStartKey: child.ProcessStartKey);
        Assert.Empty(Evaluate(new GuestTelemetryBatch(2, [reader, child],
            [FileEvent(1, reader, "Read", Download + "notice.pdf") with { TimestampUtc = s_start.AddSeconds(1) }],
            [entry with { KeyPath = entry.KeyPath + "History" }], [])));
        Assert.Empty(Evaluate(new GuestTelemetryBatch(3, [], [], [entry with
        {
            Sequence = 3, ProcessStartKey = child.ProcessStartKey + 1,
        }], [])));
        OpenMatch hit = Assert.Single(Evaluate(new GuestTelemetryBatch(4, [], [],
            [entry with { Sequence = 4, TimestampUtc = s_start.AddSeconds(5) }], [])));
        Assert.Equal("Behmon.E.document.logon-entry", hit.RuleId);
        Assert.False(hit.CatalogEntry.IsStrong);
        Assert.Equal(RuleCatalogMetadata.NoHardCeiling, hit.CatalogEntry.HardCeilingCap);
    }

    [Theory]
    [InlineData(@"C:\Users\Pat\AppData\Roaming")]
    [InlineData(@"C:\ProgramData")]
    public void MessagingChildMustWriteDirectlyToStartup(string parent)
    {
        string folder = parent + @"\Microsoft\Windows\Start Menu\Programs\Startup\";
        TelemetryProcessRecord chat = Root("teams.exe");
        TelemetryProcessRecord child = Child(chat, "cmd.exe");
        Assert.Empty(Evaluate(new GuestTelemetryBatch(3, [chat, child], [
            FileEvent(1, child, "Modified", folder + "note.txt"),
            FileEvent(2, child, "Modified", folder + @"old\check.cmd"),
            FileEvent(3, child, "Modified", folder + "check.cmd") with { SizeBytes = 0 },
        ], [], [])));
        OpenMatch hit = Assert.Single(Evaluate(new GuestTelemetryBatch(4, [],
            [FileEvent(4, child, "Modified", folder + "check.cmd")], [], [])));
        Assert.Equal("Behmon.E.messaging.startup-script", hit.RuleId);
        Assert.False(hit.CatalogEntry.IsStrong);
        Assert.Equal(AstaEvaluationLane.GenericSuspicious, hit.Lane);
        Assert.Equal(RuleCatalogMetadata.NoHardCeiling, hit.CatalogEntry.HardCeilingCap);
    }

    private IReadOnlyList<OpenMatch> Evaluate(GuestTelemetryBatch batch)
    {
        var events = new List<OpenEvent>();
        _adapter.AdaptGuestBatch(batch, events, []);
        return _evaluator.EvaluateBatch(events, _adapter.ComputePreBatchGapMask(batch)).Matches;
    }

    private static TelemetryProcessRecord Root(string image, string? command = null) =>
        new(500, 0, image, null, command, s_start, ProcessStartKey: 5001);

    private static TelemetryProcessRecord Child(TelemetryProcessRecord parent, string image) =>
        new(600, parent.ProcessId, image, null, null, s_start.AddSeconds(2),
            ProcessStartKey: 6001, ParentProcessStartKey: parent.ProcessStartKey);

    private static TelemetryFileEvent FileEvent(
        int sequence, TelemetryProcessRecord actor, string action, string path) =>
        new(sequence, s_start.AddSeconds(sequence + 2), action, path, actor.ImageName, actor.ProcessId,
            SizeBytes: 1024, ProcessStartKey: actor.ProcessStartKey);
}
