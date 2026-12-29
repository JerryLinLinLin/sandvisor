using System.Text;
using Sandvisor.Core.Models;
using Sandvisor.Matcher.OpenRules;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InstallerEvidenceTests
{
    private const string Shutdown = "Hook.Ransomware.RestartManagerShutdown";
    private const string Overwrite = "Specific.Ransomware.RestartManagerThenDocOverwrite";
    private const string Rename = "Specific.Ransomware.CryptoApiThenDocRename";
    private const ulong Generation = 50201;
    private static readonly DateTimeOffset s_start = new(2026, 12, 12, 10, 0, 0, TimeSpan.Zero);

    private readonly DetectionEventAdapter _adapter = new();
    private readonly AstaRuleBatchEvaluator _evaluator = new(BuiltInRulePackRegistry.AllRuleSets);

    [Fact]
    public void SuccessfulInstallerShutdownAndNewOrRepeatedWritesStayInformational()
    {
        var files = new List<TelemetryFileEvent>();
        for (int i = 0; i < 6; i++)
        {
            int sequence = 3 + (5 * i);
            files.Add(Document(sequence, "Created", i));
            files.Add(Document(sequence + 1, "Read", i));
            files.Add(Document(sequence + 2, "Modified", i));
            files.Add(Document(sequence + 3, "Modified", 100 + i));
            files.Add(Document(sequence + 4, "Modified", 99));
        }

        IReadOnlyList<OpenMatch> matches = Evaluate([Api(1, "RmStartSession"), Api(2, "RmShutdown")], files);
        OpenMatch shutdown = Assert.Single(matches, static m => m.RuleId == Shutdown);
        Assert.Equal("info", shutdown.Severity);
        Assert.False(shutdown.CatalogEntry.IsSuspicious);
        Assert.Equal(0.0, shutdown.CatalogEntry.BaseWeight);
        Assert.Empty(shutdown.CatalogEntry.Contributions);
        Assert.Equal(RuleCatalogMetadata.NoHardCeiling, shutdown.CatalogEntry.HardCeilingCap);
        Assert.DoesNotContain(matches, static m => m.RuleId == Overwrite);
    }

    [Theory]
    [InlineData("0x00000005")]
    [InlineData("1603")]
    [InlineData(null)]
    [InlineData("unknown")]
    [InlineData("0\0")]
    public void FailedOrUnresolvedShutdownCannotSeedAnOverwriteChain(string? status)
    {
        IReadOnlyList<OpenMatch> matches = Evaluate(
            [Api(1, "RmStartSession"), Api(2, "RmShutdown", status)], Overwrites(3, 0, 5));
        Assert.DoesNotContain(matches, static m => m.RuleId is Shutdown or Overwrite);
    }

    [Fact]
    public void OverwritesRequireFiveDistinctDocumentsInOneGenerationAcrossBatches()
    {
        Assert.DoesNotContain(Evaluate([Api(1, "RmShutdown", "0")], Overwrites(2, 0, 4)),
            static m => m.RuleId == Overwrite);
        Assert.DoesNotContain(Evaluate([], [
            Document(10, "Read", 0),
            Document(11, "Modified", 0) with { Path = @"\\?\C:\USERS\A\DOCUMENTS\NOTE0.DOCX" },
            Document(12, "Read", 4) with { ProcessStartKey = Generation + 1 },
            Document(13, "Modified", 4),
            Document(14, "Read", 5),
            Document(15, "Modified", 5) with { SizeBytes = 0 },
        ]), static m => m.RuleId == Overwrite);

        OpenMatch hit = Assert.Single(Evaluate([], Overwrites(16, 6, 2)), static m => m.RuleId == Overwrite);
        Assert.Equal(s_start.AddSeconds(17), hit.TimestampUtc);
        AssertUncappedWarning(hit);
    }

    [Fact]
    public void OtherReadersAndRepeatedShutdownCannotEraseAPendingRead()
    {
        Evaluate([Api(1, "RmShutdown")], Overwrites(2, 0, 4));
        Evaluate([], [
            Document(10, "Read", 4),
            Document(11, "Read", 4) with { ProcessId = 5070 },
            Document(12, "Read", 4) with { ProcessStartKey = Generation + 1 },
        ]);
        Assert.Contains(Evaluate([Api(13, "RmShutdown")], [Document(14, "Modified", 4)]),
            static m => m.RuleId == Overwrite);
    }

    [Fact]
    public void RepeatedShutdownAndRereadDoNotRenewACountedPath()
    {
        Evaluate([Api(1, "RmShutdown")], Overwrites(2, 0, 1));
        Evaluate([Api(110, "RmShutdown")], Overwrites(111, 0, 4));
        Assert.DoesNotContain(Evaluate([], Overwrites(122, 4, 1)), static m => m.RuleId == Overwrite);
        Assert.Contains(Evaluate([], Overwrites(124, 5, 1)), static m => m.RuleId == Overwrite);
    }

    [Fact]
    public void DelayedWriteExpiresWithTheApiBeforeItsReadEvenWhenOtherWritesFinishedFirst()
    {
        Evaluate([Api(1, "RmShutdown")], [Document(2, "Read", 0)]);
        Evaluate([Api(110, "RmShutdown")], Overwrites(111, 1, 3));
        Evaluate([], [Document(117, "Modified", 0)]);
        Assert.DoesNotContain(Evaluate([], Overwrites(122, 4, 1)), static m => m.RuleId == Overwrite);
        Assert.Contains(Evaluate([], Overwrites(124, 5, 1)), static m => m.RuleId == Overwrite);
    }

    [Theory]
    [InlineData("Created")]
    [InlineData("Deleted")]
    [InlineData("Renamed")]
    public void ReplacementByAnotherProcessGuardsBothRenamePathsAcrossGaps(string action)
    {
        Evaluate([Api(1, "RmShutdown")], [Document(2, "Read", 0), Document(3, "Read", 1)]);
        TelemetryFileEvent mutation = Document(4, action, 0) with { ProcessId = 5070, ProcessStartKey = Generation + 1 };
        if (action == "Renamed")
        {
            mutation = mutation with { OldPath = Document(4, action, 1).Path };
        }

        Evaluate([], [mutation]);
        _evaluator.GapCategory(EventCategoryMask.FileMutation);
        Evaluate([Api(5, "RmShutdown")], Overwrites(6, 2, 4));
        Assert.DoesNotContain(Evaluate([], Overwrites(14, 0, action == "Renamed" ? 2 : 1)),
            static m => m.RuleId == Overwrite);
        Assert.Contains(Evaluate([], Overwrites(18, 6, 1)), static m => m.RuleId == Overwrite);
    }

    [Fact]
    public void EvictedCreationGuardsSuppressUncertainMatchesOnlyUntilTheirWindowExpires()
    {
        OpenRuleSession session = _evaluator.SessionsByPackId[BuiltInRulePackRegistry.SpecificPackId];
        var files = new List<TelemetryFileEvent>();
        for (int i = 0; i <= 4096; i++)
        {
            files.Add(Document(i + 1, "Created", i) with { TimestampUtc = s_start });
        }

        var events = new List<OpenEvent>();
        _adapter.AdaptGuestBatch(new GuestTelemetryBatch(4097, [], files, [], []), events, []);
        foreach (OpenEvent item in events)
        {
            session.Observe(item);
        }

        Assert.True(session.HasGap);
        // Only the first of these five paths was created. Its guard was evicted.
        files = [.. Overwrites(4099, 0, 1), .. Overwrites(4101, 5000, 4)];
        Assert.DoesNotContain(Evaluate([Api(4098, "RmShutdown") with { TimestampUtc = s_start.AddSeconds(1) }],
            [.. files.Select(static file => file with { TimestampUtc = s_start.AddSeconds(2) })]),
            static m => m.RuleId == Overwrite);
        Assert.Contains(Evaluate([Api(4109, "RmShutdown")], Overwrites(4110, 0, 5)),
            static m => m.RuleId == Overwrite);
    }

    [Fact]
    public void FreshApiCallsCannotExtendOldEvidenceAndReadLossBreaksTheChain()
    {
        Evaluate([Api(1, "RmShutdown")], Overwrites(2, 0, 4));
        Assert.DoesNotContain(Evaluate([Api(119, "RmShutdown")], Overwrites(122, 4, 1)),
            static m => m.RuleId == Overwrite);
        _evaluator.GapCategory(EventCategoryMask.FileRead);
        Assert.DoesNotContain(Evaluate([], Overwrites(124, 5, 5)), static m => m.RuleId == Overwrite);
        Assert.Contains(Evaluate([Api(135, "RmShutdown")], Overwrites(136, 10, 5)),
            static m => m.RuleId == Overwrite);
    }

    [Theory]
    [InlineData("BCryptEncrypt", "0x00000000", "0xC000000D")]
    [InlineData("CryptEncrypt", "0x00000001", "0x00000000")]
    [InlineData("EVP_EncryptUpdate", "1", "0")]
    public void EncryptionRequiresSuccessfulCallsAndDistinctExtensionChanges(string api, string success, string failure)
    {
        Assert.DoesNotContain(Evaluate([Api(1, api, failure)], Renames(2, 0, ".locked")),
            static m => m.RuleId == Rename);
        Assert.DoesNotContain(Evaluate([Api(10, api, success)], Renames(11, 5, ".DOCX")),
            static m => m.RuleId == Rename);

        IReadOnlyList<OpenMatch> matches = Evaluate(
            [Api(20, api, success), Api(23, api, success)], Renames(21, 10, ".locked"));
        OpenMatch hit = Assert.Single(matches, static m => m.RuleId == Rename);
        Assert.Equal(s_start.AddSeconds(25), hit.TimestampUtc);
        AssertUncappedWarning(hit);
    }

    [Fact]
    public void FailedEncryptionCallsDoNotCountTowardASuccessfulBurst()
    {
        const string Burst = "Hook.Ransomware.CryptoEncryptBurst";
        TelemetryApiEvent[] failed = [.. Enumerable.Range(1, 25).Select(static n => Api(n, "CryptEncrypt", "0"))];
        TelemetryApiEvent[] succeeded = [.. Enumerable.Range(26, 25).Select(static n => Api(n, "CryptEncrypt", "1"))];
        Assert.DoesNotContain(Evaluate(failed, []), static m => m.RuleId == Burst);
        OpenMatch hit = Assert.Single(Evaluate(succeeded, []), static m => m.RuleId == Burst);
        Assert.Equal(s_start.AddSeconds(50), hit.TimestampUtc);
        Assert.Equal("info", hit.Severity);
        Assert.Equal(0.0, hit.CatalogEntry.BaseWeight);
        Assert.Empty(hit.CatalogEntry.Contributions);
        Assert.Equal(RuleCatalogMetadata.NoHardCeiling, hit.CatalogEntry.HardCeilingCap);
    }

    [Fact]
    public void WindowsGuestPathsDistinguishBrowserAccessFromAnUnrelatedReader()
    {
        const string Arguments = @"path=\??\C:\Users\a\AppData\Local\Google\Chrome\User Data\Default\Login Data";
        TelemetryApiEvent open = Api(1, "NtCreateFile") with { ArgumentsSummary = Arguments };
        var events = new List<OpenEvent>();
        _adapter.AdaptGuestBatch(new GuestTelemetryBatch(2, [
            new TelemetryProcessRecord(5020, 0, @"C:\Apps\chrome.exe", null, null, s_start,
                IsAlive: true, ProcessStartKey: Generation),
        ], [], [], [], ApiEvents: [
            open with { ProcessName = @"C:\Apps\chrome.exe" },
            open with { Sequence = 2, ProcessName = @"C:\Apps\viewer.exe" },
        ]), events, []);
        Assert.Equal("chrome.exe", events[0].Fields["process"]);
        Assert.DoesNotContain("tag", events[1].Fields.Keys);
        Assert.Equal("browser_cred_open", events[2].Fields["tag"]);
    }

    [Fact]
    public void CountedPrerequisitesRequireMatchingPathEvidenceAndRoundTrip()
    {
        OpenRuleSet original = BuiltInRulePackRegistry.GetRuleSet(BuiltInRulePackRegistry.SpecificPackId);
        byte[] canonical = original.Export();
        Assert.Equal(canonical, OpenRuleSet.Parse(canonical).Export());
        string invalid = Encoding.UTF8.GetString(canonical).Replace(
            "\"pathEvidence\":\"readBeforeWrite\"", "\"pathEvidence\":\"extensionChange\"", StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => OpenRuleSet.Parse(Encoding.UTF8.GetBytes(invalid)));
    }

    private static void AssertUncappedWarning(OpenMatch hit)
    {
        Assert.Equal("suspicious", hit.Severity);
        Assert.True(hit.CatalogEntry.IsSuspicious);
        Assert.False(hit.CatalogEntry.IsStrong);
        Assert.Equal(RuleCatalogMetadata.NoHardCeiling, hit.CatalogEntry.HardCeilingCap);
    }

    private IReadOnlyList<OpenMatch> Evaluate(TelemetryApiEvent[] apis, List<TelemetryFileEvent> files)
    {
        var events = new List<OpenEvent>();
        long last = Math.Max(files.Count == 0 ? 0 : files[^1].Sequence, apis.Length == 0 ? 0 : apis[^1].Sequence);
        _adapter.AdaptGuestBatch(new GuestTelemetryBatch(last, [], files, [], [], ApiEvents: apis),
            events, []);
        return _evaluator.EvaluateBatch(events).Matches;
    }

    private static TelemetryApiEvent Api(int sequence, string name, string? status = "0x00000000")
    {
        (uint id, string category) = name switch
        {
            "NtCreateFile" => (0x0201u, "File"),
            "RmStartSession" => (0x0216u, "File"),
            "RmShutdown" => (0x0219u, "File"),
            "BCryptEncrypt" => (0x0504u, "CryptoTls"),
            "CryptEncrypt" => (0x050Bu, "CryptoTls"),
            "EVP_EncryptUpdate" => (0x051Au, "CryptoTls"),
            _ => throw new ArgumentOutOfRangeException(nameof(name)),
        };
        return new(sequence, s_start.AddSeconds(sequence), id, category, name, null, null, status,
            "setup.exe", 5020, ProcessStartKey: Generation);
    }

    private static TelemetryFileEvent Document(int sequence, string action, int index) =>
        new(sequence, s_start.AddSeconds(sequence), action, $@"C:\Users\a\Documents\note{index}.docx",
            "setup.exe", 5020, 4096, ProcessStartKey: Generation);

    private static List<TelemetryFileEvent> Overwrites(int sequence, int index, int count)
    {
        var files = new List<TelemetryFileEvent>();
        for (int i = 0; i < count; i++)
        {
            files.Add(Document(sequence++, "Read", index + i));
            files.Add(Document(sequence++, "Modified", index + i));
        }

        return files;
    }

    private static List<TelemetryFileEvent> Renames(int sequence, int index, string extension)
    {
        var files = new List<TelemetryFileEvent>();
        for (int i = 0; i < 5; i++)
        {
            TelemetryFileEvent file = Document(sequence + i, "Renamed", index + i);
            files.Add(file with { OldPath = file.Path, Path = file.Path + extension });
        }

        return files;
    }
}
