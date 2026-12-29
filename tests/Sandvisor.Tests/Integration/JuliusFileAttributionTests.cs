using System.Globalization;
using System.Text;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class JuliusFileAttributionTests
{
    private const string Document = @"C:\Users\Example\Documents\private-marker.txt";
    private const string Temporary = @"C:\Temp\private-marker.tmp";
    private static readonly DateTimeOffset s_start = DateTimeOffset.UnixEpoch.AddDays(21000);
    private static readonly TelemetryProcessRecord s_editor = new(
        300, 0, "editor.exe", null, null, s_start, IsTrackedRoot: true, ProcessStartKey: 101);

    [Fact]
    public void ReplacementShowsTheCallerAndBothPathClassesUntilALateExitContradictsTheLink()
    {
        var batch = new GuestTelemetryBatch(4, [s_editor, s_editor with { ProcessId = 301, ProcessStartKey = 102 }],
            [
                Row(1, "Read", Document), Row(2, "Created", Temporary), Row(3, "Modified", Temporary),
                Row(4, "Renamed", Document) with { OldPath = Temporary },
            ], [], []);
        byte[] wire = TelemetryStreamProtocol.EncodePayload(new(TelemetryStreamFrameKind.Batch, Batch: batch));
        var evidence = new DecisionEvidence();
        evidence.Observe(TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.Batch, wire).Batch!);
        string text = evidence.Render();
        Assert.Contains("read links (p1, 5s)", text, StringComparison.Ordinal);
        Assert.Contains("p1 rename temp new to=user-data", text, StringComparison.Ordinal);
        Assert.Contains("rename onto read path/delete read path=1/0", text, StringComparison.Ordinal);
        Assert.Contains("no later change seen (any actor)=0/1", text, StringComparison.Ordinal);
        Assert.DoesNotContain("private-marker", text, StringComparison.OrdinalIgnoreCase);

        evidence.Observe(new GuestTelemetryBatch(4,
            [s_editor with { IsAlive = false, ExitedAtUtc = s_start.AddMilliseconds(350) }], [], [], []));
        Assert.DoesNotContain("read links (p", evidence.Render(), StringComparison.Ordinal);
    }

    [Fact]
    public void AcrossPagesTheTotalsCannotBeAssignedToOneCallerAfterAnotherCallerContributesOrAfterRestore()
    {
        var evidence = new DecisionEvidence();
        evidence.Observe(new GuestTelemetryBatch(2, [s_editor],
            [Row(1, "Read", Document), Row(2, "Modified", Document)], [], []));
        var resumed = new DecisionEvidence();
        resumed.RestoreCheckpoint(evidence.CaptureCheckpoint(), resumed: true);

        TelemetryProcessRecord peer = s_editor with { ProcessId = 301, ProcessStartKey = 102 };
        var page = new GuestTelemetryBatch(4, [peer],
            [Row(3, "Read", Document, peer), Row(4, "Deleted", Document, peer)], [], []);
        evidence.Observe(page);
        resumed.Observe(page);
        Assert.Contains("read links (5s per actor, mixed)", evidence.Render(), StringComparison.Ordinal);
        foreach (string text in new[] { evidence.Render(), resumed.Render() })
        {
            Assert.DoesNotContain("read links (p", text, StringComparison.Ordinal);
            Assert.Contains("same-path(write/rename/delete)=1/0/1", text, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void DifferentDestinationsRemainDistinctAndAMissingSourceStaysUnknown()
    {
        var evidence = new DecisionEvidence();
        evidence.Observe(new GuestTelemetryBatch(3, [s_editor],
            [
                Row(1, "Renamed", Document) with { OldPath = Temporary },
                Row(2, "Renamed", @"C:\Program Files\private-marker.dll") with { OldPath = Temporary + ".2" },
                Row(3, "Renamed", Document),
            ], [], []));
        string text = evidence.Render(1024);
        Assert.Contains("rename temp unknown to=user-data", text, StringComparison.Ordinal);
        Assert.Contains("rename temp unknown to=program-files", text, StringComparison.Ordinal);
        Assert.Contains("rename unknown unknown to=user-data", text, StringComparison.Ordinal);
        Assert.DoesNotContain("private-marker", text, StringComparison.OrdinalIgnoreCase);
        Assert.InRange(Encoding.UTF8.GetByteCount(text), 1, 1024);
    }

    [Theory]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    public void RepeatedBlocksKeepBothEndsAndThePartialFinalBlock(int width)
    {
        string[] paths = [Temporary, Document, @"C:\Windows\a", @"C:\Program Files\b", @"C:\Users\Example\AppData\c"];
        string[] classes = ["temp", "user-data", "windows", "program-files", "appdata"];
        int count = 4 * width + 1;
        var evidence = new DecisionEvidence();
        evidence.Observe(new GuestTelemetryBatch(count, [s_editor],
            [.. Enumerable.Range(0, count).Select(i => Row(i + 1, "Modified", paths[i % width]))], [], []));
        string text = evidence.Render();
        string heading = string.Create(CultureInfo.InvariantCulture,
            $"Additional repetitions of previous {width} rows in order = 2");
        Assert.Contains(heading, text, StringComparison.Ordinal);
        Assert.Equal(Enumerable.Range(0, count).Select(i => $"b1 p1 write {classes[i % width]} unknown scope=direct x1"),
            ExpandRows(text).Where(static row => row.StartsWith("b1 p1 write ", StringComparison.Ordinal)));
    }

    [Fact]
    public void ShorterOriginalsAndIncompleteRunsInDifferentBatchesRemainLiteral()
    {
        var evidence = new DecisionEvidence();
        TelemetryProcessRecord unknown = s_editor with { ProcessStartKey = 0 };
        evidence.Observe(new GuestTelemetryBatch(6, [],
            [.. Enumerable.Range(1, 6).Select(i => Row(i, i % 2 == 1 ? "Created" : "Deleted", Temporary, unknown))],
            [], []));
        for (int start = 7; start <= 11; start += 4)
        {
            evidence.Observe(new GuestTelemetryBatch(start + 3, [s_editor],
                [.. Enumerable.Range(start, 4).Select(i => Row(i, "Modified", i % 2 == 1 ? Document : Temporary))],
                [], []));
        }

        string text = evidence.Render();
        Assert.DoesNotContain("Additional repetitions", text, StringComparison.Ordinal);
        Assert.Contains("b1 p? create temp new x1\nb1 p? delete temp new x1", text, StringComparison.Ordinal);
        Assert.Contains("b2 p1 write temp unknown scope=direct x1\nb3 p1 write user-data unknown scope=direct x1",
            text, StringComparison.Ordinal);
    }

    [Fact]
    public void RepetitionSavingsCannotRestoreRowsBeyondTheOriginalByteLimit()
    {
        const int Limit = 1024;
        var evidence = new DecisionEvidence();
        evidence.Observe(new GuestTelemetryBatch(80, [s_editor],
            [.. Enumerable.Range(1, 80).Select(i => Row(i, "Modified", i % 2 == 1 ? Document : Temporary))], [], []));
        string text = evidence.Render(Limit);
        Assert.Contains("trimmed=1", text, StringComparison.Ordinal);
        Assert.Contains("Additional repetitions of previous 2 rows", text, StringComparison.Ordinal);
        int expanded = Encoding.UTF8.GetByteCount(string.Join('\n', ExpandRows(text)));
        const string LongestRow = "b1 p1 write user-data unknown scope=direct x1\n";
        Assert.InRange(expanded, Limit - LongestRow.Length + 1, Limit);
        Assert.True(text.Length < expanded);
        _ = evidence.Render();
        Assert.Equal(text, evidence.Render(Limit));
    }

    internal static List<string> ExpandRows(string prompt)
    {
        var rows = new List<string>();
        foreach (string row in prompt.Split('\n'))
        {
            if (row.Split(' ') is ["Additional", "repetitions", "of", "previous", string size,
                "rows", "in", "order", "=", string count])
            {
                int width = int.Parse(size, CultureInfo.InvariantCulture);
                int copies = int.Parse(count, CultureInfo.InvariantCulture);
                Assert.InRange(width, 2, 5);
                Assert.InRange(copies, 1, 30);
                List<string> block = rows.GetRange(rows.Count - width, width);
                for (int i = 0; i < copies; i++)
                {
                    rows.AddRange(block);
                }
            }
            else
            {
                rows.Add(row);
            }
        }

        return rows;
    }

    [Fact]
    public void CrossClassRenameRetainsDestinationWithoutDuplicatingTheSourceAfterRestore()
    {
        const string Login = @"C:\Example\Start Menu\Programs\Startup\item.lnk";
        var evidence = new DecisionEvidence();
        evidence.Observe(new GuestTelemetryBatch(2, [s_editor],
            [Row(1, "Created", Temporary), Row(2, "Renamed", Login) with { OldPath = Temporary }], [], []));
        Assert.Contains("changes(write/rename/delete)=0/1/0 user-data=0 startup=1", evidence.Render(),
            StringComparison.Ordinal);
        var resumed = new DecisionEvidence();
        resumed.RestoreCheckpoint(evidence.CaptureCheckpoint(), resumed: true);
        Assert.Contains("rename temp new to=startup", resumed.RenderEpisodes(800), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void OnlyAnInterveningChangeToTheStagedPathBreaksTheReplacementLink(bool touchesStagedPath)
    {
        var evidence = new DecisionEvidence();
        TelemetryProcessRecord peer = s_editor with { ProcessId = 301, ProcessStartKey = 102 };
        evidence.Observe(new GuestTelemetryBatch(5, [s_editor, peer],
            [
                Row(1, "Read", Document), Row(2, "Created", Temporary), Row(3, "Modified", Temporary),
                Row(4, "Modified", touchesStagedPath ? Temporary : @"C:\Temp\unrelated", peer),
                Row(5, "Renamed", Document) with { OldPath = Temporary },
            ], [], []));
        Assert.Equal(!touchesStagedPath,
            evidence.Render().Contains("rename onto read path/delete read path=1/0", StringComparison.Ordinal));
    }

    private static TelemetryFileEvent Row(int sequence, string action, string path, TelemetryProcessRecord? actor = null)
    {
        actor ??= s_editor;
        return new(sequence, s_start.AddMilliseconds(100 * sequence), action, path, actor.ImageName, actor.ProcessId,
            SizeBytes: action is "Read" or "Modified" ? 4096 : 0, ProcessStartKey: actor.ProcessStartKey);
    }
}
