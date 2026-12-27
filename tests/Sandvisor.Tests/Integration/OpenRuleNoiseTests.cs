using System.Text;
using System.Text.Json;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Models;
using Sandvisor.Matcher.OpenRules;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class OpenRuleNoiseTests : IDisposable
{
    private const string Rules = """
        {"version":2,"rules":[
          {"id":"save","title":"Save settings","group":"config","groupTitle":"Settings",
           "event":"registry.set","where":{"key|endsWith":"\\Demo"}},
          {"id":"change","title":"Restrict","group":"config","groupTitle":"Settings","severity":"suspicious",
           "event":"registry.set","where":{"value":"Security"}},
          {"id":"write","title":"Write report","event":"file.write","where":{"path|endsWith":".txt"}}
        ]}
        """;

    private readonly string _root = Directory.CreateTempSubdirectory("OpenRuleNoise-").FullName;
    private readonly Guid _vm = Guid.NewGuid();

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private SandboxTelemetryDatabase Open(DetectionProfile profile) =>
        new("demo", "Demo", Path.Combine(_root, "summary.db"), rules: profile);

    private static DetectionProfile Profile(bool enabled = true) =>
        new([new RuleSource("local", OpenRuleSet.Parse(Encoding.UTF8.GetBytes(Rules)))]) { MarkRepeatedInfo = enabled };

    private static BehaviorRuleSummary Read(SandboxTelemetryDatabase db) =>
        Assert.IsType<BehaviorRuleSummary>(db.GetSummary(null, true, true, false).BehaviorRules);

    private static GuestTelemetryBatch Settings(int sequence, int second, string? data = "demo",
        string value = "Color", ulong actor = 42) => new(sequence, [], [],
        [new(sequence, DateTimeOffset.UnixEpoch.AddSeconds(second), "SetValue", @"HKCU\Software\Demo", value,
            data, "sample.exe", 7, ProcessStartKey: actor)], []);

    private static GuestTelemetryBatch Write(int sequence, string path, string? digest, long size = 12) =>
        new(sequence, [], [new(sequence, DateTimeOffset.UnixEpoch.AddSeconds(sequence), "Modified", @"C:\Demo\" + path,
            "sample.exe", 7, SizeBytes: size, Sha256: digest, ProcessStartKey: 42)], [], []);

    [Fact]
    public void OptInKeepsEvidenceAndCountersAcrossPollingSerializationAndReopen()
    {
        string folder = Directory.CreateDirectory(Path.Combine(_root, "detection")).FullName;
        File.WriteAllText(Path.Combine(folder, "engines.json"), """
            {"version":1,"captureFileReads":false,"markRepeatedInfo":true,"sources":[{"id":"local","file":"pack.json"}]}
            """);
        File.WriteAllText(Path.Combine(folder, "pack.json"), Rules);
        DetectionProfile profile = DetectionProfile.Load(_root);
        using (var db = Open(profile))
        {
            Assert.True(Read(db).MarkRepeatedInfo);
            db.MergeGuestBatch(null, Settings(1, 1), _vm);
            db.MergeGuestBatch(null, Write(2, "a.txt", null), _vm);
            db.MergeGuestBatch(null, Settings(3, 3), _vm);
            db.MergeGuestBatch(null, Settings(3, 3), _vm);
            TelemetrySummaryResponse summary = db.GetSummary(null, true, true, false);
            Assert.Equal(2, summary.RegistryCount);
            Assert.Equal(1, summary.FileCount);
            CheckJson(JsonSerializer.Serialize(summary, SandvisorIpcJsonContext.Default.TelemetrySummaryResponse));
            var dto = CliTelemetrySummaryDto.From(summary, includeGraph: false, includeIcons: false);
            CheckJson(JsonSerializer.Serialize(dto, CliJsonContext.Default.CliTelemetrySummaryDto));
        }
        using var reopened = Open(profile with { MarkRepeatedInfo = false });
        BehaviorRuleSummary view = Read(reopened);
        Assert.False(view.MarkRepeatedInfo);
        Assert.Equal("config", view.Findings[0].Group);
        Assert.Null(view.Findings[0].LatestInfoRepeat);
        Assert.Equal(1, view.Findings[0].RepeatedInfoCount);

        static void CheckJson(string json)
        {
            using var document = JsonDocument.Parse(json);
            JsonElement rules = document.RootElement.GetProperty("behaviorRules");
            Assert.True(rules.GetProperty("markRepeatedInfo").GetBoolean());
            JsonElement findings = rules.GetProperty("findings");
            Assert.Equal("write", findings[0].GetProperty("group").GetString());
            Assert.Equal("same_registry_preview_30s", findings[1].GetProperty("latestInfoRepeat").GetString());
            Assert.Equal(2, findings[1].GetProperty("occurrences").GetInt32());
            Assert.Equal(1, findings[1].GetProperty("repeatedInfoCount").GetInt32());
            Assert.Equal(3L, findings[1].GetProperty("evidenceSequence").GetInt64());
        }
    }

    [Fact]
    public void OnlyTheSameMemberActorAndPreviewQualifyInsideAFixedWindow()
    {
        using var db = Open(Profile());
        db.MergeGuestBatch(null, Settings(1, 1), _vm);
        db.MergeGuestBatch(null, Settings(2, 30), _vm);
        Assert.Equal("same_registry_preview_30s", Assert.Single(Read(db).Findings).LatestInfoRepeat);
        GuestTelemetryBatch[] changed =
        [
            Settings(3, 31), Settings(4, 32, value: "Theme"), Settings(5, 33, value: "Theme", actor: 43),
            Settings(6, 34, "changed", "Theme", 43), Settings(7, 35, null, "Theme", 43),
            Settings(8, 36, null, "Theme", 43), Settings(9, 37, value: "Security"),
            Settings(10, 38, value: "Security"), Settings(11, 39), Settings(12, 40),
        ];
        foreach (GuestTelemetryBatch page in changed)
        {
            db.MergeGuestBatch(null, page, _vm);
            Assert.Null(Assert.Single(Read(db).Findings).LatestInfoRepeat);
        }
        BehaviorRuleFinding final = Assert.Single(Read(db).Findings);
        Assert.Equal("suspicious", final.Severity);
        Assert.Equal(10L, final.EvidenceSequence);
        Assert.Equal(12, final.Occurrences);
        Assert.Equal(1, final.RepeatedInfoCount);
    }

    [Fact]
    public void FilesNeedConsistentSizeAndDigestAndAGapClearsTheHint()
    {
        using var db = Open(Profile());
        string first = new('A', 64);
        string next = new('B', 64);
        GuestTelemetryBatch[] distinct =
        [
            Write(1, "a.txt", null), Write(2, "a.txt", null), Write(3, "a.txt", first, 0),
            Write(4, "a.txt", first, 0), Write(5, "a.txt", first), Write(6, "b.txt", first),
            Write(7, "b.txt", first, 42), Write(8, "b.txt", next, 42),
        ];
        foreach (GuestTelemetryBatch page in distinct)
        {
            db.MergeGuestBatch(null, page, _vm);
        }
        Assert.Equal(0, Assert.Single(Read(db).Findings).RepeatedInfoCount);
        db.MergeGuestBatch(null, Write(9, "b.txt", next, 42), _vm);
        Assert.Equal("same_file_30s", Assert.Single(Read(db).Findings).LatestInfoRepeat);
        db.MergeGuestBatch(null, Write(11, "b.txt", next, 42), _vm);
        BehaviorRuleSummary view = Read(db);
        Assert.True(view.Partial);
        BehaviorRuleFinding last = Assert.Single(view.Findings);
        Assert.Equal(10, last.Occurrences);
        Assert.Equal(1, last.RepeatedInfoCount);
        Assert.Null(last.LatestInfoRepeat);
    }

    [Fact]
    public void ASecondBurstIsASeparateSignalEvenWithIdenticalWrites()
    {
        const string burst = """
            {"version":2,"rules":[
              {"id":"burst","title":"Repeated saves","count":2,"withinSeconds":3,
               "event":"registry.set","where":{"value":"Color"}}
            ]}
            """;
        DetectionProfile profile = new([new RuleSource("local", OpenRuleSet.Parse(Encoding.UTF8.GetBytes(burst)))])
        {
            MarkRepeatedInfo = true,
        };
        using var db = Open(profile);
        db.MergeGuestBatch(null, Settings(1, 1), _vm);
        db.MergeGuestBatch(null, Settings(2, 2), _vm);
        db.MergeGuestBatch(null, Settings(3, 11), _vm);
        db.MergeGuestBatch(null, Settings(4, 12), _vm);
        BehaviorRuleFinding row = Assert.Single(Read(db).Findings);
        Assert.Equal(2, row.Occurrences);
        Assert.Equal(0, row.RepeatedInfoCount);
        Assert.Null(row.LatestInfoRepeat);
    }

    [Fact]
    public void DisabledAndDifferentRunsNeverShareHints()
    {
        using (var db = Open(Profile(false)))
        {
            db.MergeGuestBatch(null, Settings(1, 1), _vm);
            db.MergeGuestBatch(null, Settings(2, 2), _vm);
            Assert.Equal(0, Assert.Single(Read(db).Findings).RepeatedInfoCount);
        }
        using var live = Open(Profile());
        live.MergeGuestBatch(null, Settings(1, 3), Guid.NewGuid());
        live.MergeGuestBatch(null, Settings(1, 4), Guid.NewGuid());
        BehaviorRuleFinding row = Assert.Single(Read(live).Findings);
        Assert.Equal(1, row.Occurrences);
        Assert.Null(row.LatestInfoRepeat);
    }
}
