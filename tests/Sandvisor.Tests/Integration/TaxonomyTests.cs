using System.Text.Json;
using Sandvisor.Core.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class TaxonomyTests
{
    private static readonly string s_key = new('a', 64);

    [Fact]
    public async Task BothBehaviorProtocolsAskTheSameIndependentQuestions()
    {
        var endpoint = new Uri("https://example.invalid");
        var profile = new ModelProfileRecord("test", "test", ModelRoleKind.LiveDecision,
            ModelProtocolKind.GeminiDecisions, endpoint.AbsoluteUri, "test");
        using HttpRequestMessage map = ModelProtocolClients.BuildDecisionRequest(
            profile, "test", endpoint, false, "fixture", includeAllRadarQuestions: true);
        using HttpRequestMessage list = ModelProtocolClients.BuildDecisionRequest(
            profile with { Protocol = ModelProtocolKind.OpenAiDecisions },
            "test", endpoint, true, "fixture", includeAllRadarQuestions: true);
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using JsonDocument mapBody = JsonDocument.Parse(await map.Content!.ReadAsStringAsync(cancellationToken));
        using JsonDocument listBody = JsonDocument.Parse(await list.Content!.ReadAsStringAsync(cancellationToken));
        Dictionary<string, JsonElement> mapped = mapBody.RootElement.GetProperty("questions").EnumerateObject()
            .ToDictionary(static item => item.Name, static item => item.Value, StringComparer.Ordinal);
        Dictionary<string, JsonElement> listed = listBody.RootElement.GetProperty("questions").EnumerateArray()
            .ToDictionary(static item => item.GetProperty("name").GetString()!, StringComparer.Ordinal);

        string[] expected =
        [
            "risk_level", "is_installer", "is_updater", "is_browser", "is_developer", "is_utility", "is_office",
            "is_stealer", "is_ransomware", "is_backdoor", "is_miner", "is_worm", "is_loader",
            "is_pua", "is_surveillance", "is_destructive", "is_storage_utility", "is_uninstaller", "insufficient_evidence",
        ];
        Assert.Equal(["adware", "bundling", "browser_change", "graphics_tool"], JuliusTaxonomy.Questions
            .Where(static question => !JuliusTaxonomy.IsSupported(question.AxisKey))
            .Select(static question => question.AxisKey));
        Assert.Equal(expected, mapped.Keys);
        Assert.Equal(expected, listed.Keys);
        foreach (string key in expected)
        {
            Assert.Equal(key == "risk_level" ? "choice" : "noul", mapped[key].GetProperty("type").GetString());
            Assert.Equal(key == "risk_level" ? "choice" : "predicate", listed[key].GetProperty("type").GetString());
            Assert.Equal(mapped[key].GetProperty("instructions").GetString(),
                listed[key].GetProperty("instructions").GetString());
        }
    }

    [Fact]
    public void PuaIsIndependentOfRiskAndRequiresASufficientFreshPoint()
    {
        JuliusModelAnswer answer = ModelProtocolClients.ParseDecisionResponse("""
            {"answers":{"risk_level":{"benign":0,"low_risk":1,"suspicious":0,"malicious":0},
              "is_pua":{"noul":0.93},"insufficient_evidence":{"noul":0.1}}}
            """u8);
        JuliusEstimateDto point = Assert.IsType<JuliusEstimateDto>(JuliusEstimateFactory.Create(answer, s_key, false));
        var without = JuliusEstimateFactory.Create(answer with { BehaviorProbabilities = null }, s_key, false);
        Assert.Equal(without!.Safety, point.Safety);
        Assert.Equal(without.Confidence, point.Confidence);
        var slice = new DetectionSliceDto(1, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch.AddSeconds(1),
            1, 78, 0, false, null, "decision_model", ModelEstimate: point);
        Assert.Equal(0.93, JuliusEstimateFactory.PuaProbability(slice));
        Assert.Null(JuliusEstimateFactory.PuaProbability(slice with { Source = "posterior_carry" }));
        Assert.Null(JuliusEstimateFactory.PuaProbability(slice with { IsPartial = true }));
        Assert.Null(JuliusEstimateFactory.PuaProbability(slice with { ModelEstimate = point with { LimitedCoverage = true } }));
        Assert.Null(JuliusEstimateFactory.PuaProbability(slice with { ModelEstimate = without }));
        var sparse = new Dictionary<string, double> { ["pua"] = 0.99 };
        Assert.Null(JuliusEstimateFactory.PuaProbability(slice with { ModelEstimate = point with { Probabilities = sparse } }));
        sparse["insufficient_evidence"] = 0.5;
        Assert.Null(JuliusEstimateFactory.PuaProbability(slice with { ModelEstimate = point with { Probabilities = sparse } }));
    }

    [Fact]
    public void IndependentAnswersRetainOverlappingRolesAndExcludeUnsupportedClaims()
    {
        JuliusModelAnswer answer = ModelProtocolClients.ParseDecisionResponse("""
            {"answers":{
              "risk_level":{"benign":0,"low_risk":1,"suspicious":0,"malicious":0},
              "is_installer":{"noul":0.95},"is_utility":{"noul":0.9},"is_storage_utility":{"noul":0.92},
              "is_bundler":{"noul":0.85},"is_stealer":{"noul":0.00002},"is_destructive":{"noul":0},
              "is_browser_change":{"noul":0.1},"is_adware":{"noul":0.05},"is_graphics_tool":{"noul":0.3},
              "insufficient_evidence":{"noul":0.8}
            }}
            """u8);
        Assert.NotNull(answer.BehaviorProbabilities);
        Assert.All(answer.BehaviorProbabilities.Keys, static key => Assert.True(JuliusTaxonomy.IsSupported(key)));

        // A direct provider adapter must not bypass the same observation limits.
        var supplemental = new Dictionary<string, double>(answer.BehaviorProbabilities) { ["bundling"] = 0.85 };
        JuliusEstimateDto? point = JuliusEstimateFactory.Create(
            answer with { BehaviorProbabilities = supplemental }, s_key, limitedCoverage: false);
        Assert.NotNull(point);
        Assert.Equal(78, point.Safety);
        Assert.False(point.LimitedCoverage);
        Assert.Equal(0.95, point.Probabilities["installer"]);
        Assert.Equal(0.9, point.Probabilities["utility"]);
        Assert.Equal(0.92, point.Probabilities["storage_utility"]);
        Assert.False(point.Probabilities.ContainsKey("bundling"));
        Assert.Equal(0.00002, point.Probabilities["stealer"]);
        Assert.Equal(0, point.Probabilities["destructive"]);
        Assert.Equal(0.8, point.Probabilities["insufficient_evidence"]);
        Assert.False(point.Probabilities.ContainsKey("browser_change"));
        Assert.False(point.Probabilities.ContainsKey("adware"));
        Assert.False(point.Probabilities.ContainsKey("graphics_tool"));
    }

    [Fact]
    public void IncompleteAndConflictingFacetsDoNotCreatePointsForThoseLabels()
    {
        JuliusModelAnswer answer = ModelProtocolClients.ParseDecisionResponse("""
            {"results":[
              {"name":"risk_level","scores":{"benign":1,"low_risk":0,"suspicious":0,"malicious":0}},
              {"name":"is_office","yes":0.9},
              {"name":"is_installer","noul":0.8,"distribution":{"true":0.1,"false":0.9}},
              {"name":"is_utility","value":true,"probabilities":{"true":0.25,"false":0.75}},
              {"name":"is_surveillance","probability":0.99,"confidence":"invalid"},
              {"name":"is_pua","probability":0.9},{"name":"is_pua","probability":0.1},
              {"name":"is_adware","probability":0.99},
              {"name":"is_loader","value":false,"confidence":0.75},
              {"name":"is_browser","value":false,"probabilities":{"true":0.125,"false":0.875}},
              {"name":"insufficient_evidence","probabilities":{"true":0.25}}
            ]}
            """u8);
        Assert.Null(answer.BehaviorProbabilities);
        JuliusEstimateDto? point = JuliusEstimateFactory.Create(answer, s_key, limitedCoverage: false);
        Assert.NotNull(point);
        Assert.Equal(new KeyValuePair<string, double>("browser", 0.125), Assert.Single(point.Probabilities));
        Assert.Null(JuliusEstimateFactory.Create(answer with
        {
            BenignProbability = 0.25,
            LowRiskProbability = 0.25,
            SuspiciousProbability = 0.25,
            MaliciousProbability = 0.25,
        }, s_key, limitedCoverage: false));
    }

    [Fact]
    public void DeltasUseOnlyAdjacentComparableRawAnswersAndBreakAtGaps()
    {
        JuliusModelAnswer answer = ModelProtocolClients.ParseDecisionResponse("""
            {"answers":{"risk_level":{"benign":0,"low_risk":1,"suspicious":0,"malicious":0},
              "insufficient_evidence":{"noul":0.1}}}
            """u8);
        JuliusEstimateDto? first = JuliusEstimateFactory.Create(answer, s_key, limitedCoverage: false);
        JuliusEstimateDto? next = JuliusEstimateFactory.Create(
            answer with { BenignProbability = 0.125, LowRiskProbability = 0.875 }, s_key, limitedCoverage: false);
        Assert.NotNull(first);
        Assert.NotNull(next);
        DateTimeOffset start = DateTimeOffset.UnixEpoch;
        var before = new DetectionSliceDto(5, start, start.AddSeconds(5), 5, 30, 0, false, null,
            "decision_model", ModelEstimate: first);
        DetectionSliceDto after = before with
        {
            SliceIndex = 6, StartUtc = before.EndUtc, EndUtc = start.AddSeconds(10), ActiveElapsedSec = 10,
            ModelEstimate = next,
        };

        Assert.Equal(2.5, JuliusEstimateFactory.ComparableDelta(before, after));
        Assert.Null(JuliusEstimateFactory.ComparableDelta(before, after with { SliceIndex = 7 }));
        Assert.Null(JuliusEstimateFactory.ComparableDelta(before with { IsPartial = true }, after));
        Assert.Null(JuliusEstimateFactory.ComparableDelta(before, after with { GapReason = "loss" }));
        Assert.Null(JuliusEstimateFactory.ComparableDelta(before, after with { Source = "posterior_carry" }));
        Assert.Null(JuliusEstimateFactory.ComparableDelta(before, after with { ModelEstimate = null }));
        JuliusEstimateDto[] incomparable =
        [
            next with { ComparisonKey = new string('b', 64) },
            next with { LimitedCoverage = true },
            next with { Probabilities = new Dictionary<string, double>() },
            next with { Probabilities = new Dictionary<string, double> { ["insufficient_evidence"] = 0.5 } },
        ];
        foreach (JuliusEstimateDto point in incomparable)
        {
            DetectionSliceDto slice = after with { ModelEstimate = point };
            Assert.True(JuliusEstimateFactory.IsPoint(slice));
            Assert.Null(JuliusEstimateFactory.ComparableDelta(before, slice));
        }

        Assert.False(JuliusEstimateFactory.IsValid(next with { ComparisonKey = "bad-key" }));
        Assert.False(JuliusEstimateFactory.IsValid(next with { Confidence = 0 }));
        Assert.False(JuliusEstimateFactory.IsValid(next with { Safety = double.NaN }));
        Assert.False(JuliusEstimateFactory.IsValid(next with
        {
            Probabilities = new Dictionary<string, double> { ["raw_text"] = 0.8 },
        }));
    }

    [Fact]
    public void ConsecutiveAnswersCanSpanOnlyACompleteRunOfCarryAndStaleSlices()
    {
        var first = new JuliusEstimateDto(81.25, 0.7, s_key,
            new Dictionary<string, double> { [JuliusTaxonomy.InsufficientEvidence] = 0.1 });
        JuliusEstimateDto second = first with { Safety = 75.5 };
        DetectionSliceDto before = Slice(12, "decision_model", first);
        DetectionSliceDto carry = Slice(13, "posterior_carry");
        DetectionSliceDto stale = Slice(14, "stale_model");
        DetectionSliceDto after = Slice(15, "decision_model", second);

        Assert.Equal(-5.75, JuliusEstimateFactory.ComparableDelta(
            [Slice(11, "offline"), before, carry, stale, after], 1, 4));
        Assert.Null(JuliusEstimateFactory.ComparableDelta([before, carry, after], 0, 2));
        DetectionSliceDto[] breaks =
        [
            stale with { IsPartial = true },
            stale with { GapReason = "loss" },
            stale with { SliceIndex = 13 },
            stale with { Source = "offline" },
            stale with { Source = "decision_model" },
            stale with { Source = "decision_model", ModelEstimate = second },
            stale with { ModelEstimate = first },
        ];
        foreach (DetectionSliceDto interruption in breaks)
        {
            Assert.Null(JuliusEstimateFactory.ComparableDelta([before, carry, interruption, after], 0, 3));
        }

        static DetectionSliceDto Slice(int index, string source, JuliusEstimateDto? estimate = null)
        {
            DateTimeOffset time = DateTimeOffset.UnixEpoch.AddSeconds(index * 5);
            return new(index, time, time.AddSeconds(5), (index + 1) * 5, 30, 0, false, null,
                source, ModelEstimate: estimate);
        }
    }
}
