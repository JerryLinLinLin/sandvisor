using System.Net;
using System.Text;
using System.Text.Json;
using Sandvisor.Core.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class DecisionParsingTests
{
    private sealed class DecisionHandler(string response) : HttpMessageHandler
    {
        public string RequestBody { get; private set; } = string.Empty;

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            RequestBody = await request.Content!.ReadAsStringAsync(cancellationToken);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(response, Encoding.UTF8, "application/json"),
            };
        }
    }

    private const string ValidMap = """{"benign":1,"low_risk":0,"suspicious":0,"malicious":0}""";

    [Fact]
    public void NamedDistributionsUseClassLabelsEvenWhenTheWinningPredicateIsFalse()
    {
        JuliusModelAnswer answer = ModelProtocolClients.ParseDecisionResponse("""
            {"answers":[
              {"type":"choice","name":"risk_level","choice":"malicious","probabilities":[
                {"value":"malicious","probability":0.75},{"value":"suspicious","probability":0.125},
                {"value":"benign","probability":0.125},{"value":"low_risk","probability":0}]},
              {"type":"predicate","name":"is_surveillance","value":false,"confidence":0.925,"probabilities":[
                {"value":false,"probability":0.925},{"value":true,"probability":0.075}]},
              {"name":"is_stealer","value":false,"probabilities":[
                {"value":"true","probability":0},{"value":"false","probability":1}]},
              {"name":"is_installer","type":"predicate","probability":1}
            ]}
            """u8);

        Assert.Equal(0.125, answer.BenignProbability);
        Assert.Equal(0, answer.LowRiskProbability);
        Assert.Equal(0.125, answer.SuspiciousProbability);
        Assert.Equal(0.75, answer.MaliciousProbability);
        Assert.Equal(0.075, answer.BehaviorProbabilities!["surveillance"]);
        Assert.Equal(0, answer.MaliciousAxisProbabilities[DetectionRadarAxes.Stealer]);
        Assert.Equal(1, answer.BenignAxisProbabilities[DetectionRadarAxes.Installer]);
    }

    [Fact]
    public void GatewayResultsSupportRoundedNamedScoresAndPreserveExactExtremes()
    {
        JuliusModelAnswer answer = ModelProtocolClients.ParseDecisionResponse("""
            {"results":[
              {"id":"risk_level","scores":[
                {"label":"low_risk","score":0.3333},{"label":"benign","score":0.3333},
                {"label":"suspicious","score":0.3333},{"label":"malicious","score":0}]},
              {"question":"is_browser","probabilities":{"yes":1,"no":0}},
              {"name":"is_storage_utility","noul":0},
              {"name":"is_loader","predicate":0.25}
            ]}
            """u8);

        Assert.Equal(1.0 / 3, answer.LowRiskProbability, precision: 12);
        Assert.Equal(0, answer.MaliciousProbability);
        Assert.Equal(1, answer.BenignAxisProbabilities[DetectionRadarAxes.Browser]);
        Assert.Equal(0, answer.BehaviorProbabilities!["storage_utility"]);
        Assert.Equal(0.25, answer.MaliciousAxisProbabilities[DetectionRadarAxes.Loader]);
    }

    [Fact]
    public void ACompleteTieIsAValidDistribution()
    {
        JuliusModelAnswer answer = ModelProtocolClients.ParseDecisionResponse("""
            {"answers":{"risk_level":{"benign":0.25,"low_risk":0.25,"suspicious":0.25,"malicious":0.25}}}
            """u8);
        Assert.Equal(0.25, answer.BenignProbability);
        Assert.Equal(0.25, answer.LowRiskProbability);
        Assert.Equal(0.25, answer.SuspiciousProbability);
        Assert.Equal(0.25, answer.MaliciousProbability);
        Assert.Null(answer.BehaviorProbabilities);
    }

    [Theory]
    [InlineData("\"malicious\"")]
    [InlineData("""{"choice":"malicious","confidence":0.98}""")]
    [InlineData("""{"choice":"malicious","probabilities":{"malicious":0.1}}""")]
    [InlineData("""{"benign":1,"low_risk":0,"suspicious":0}""")]
    [InlineData("""{"benign":0,"low_risk":0,"suspicious":0,"malicious":0}""")]
    [InlineData("""{"benign":0.2,"low_risk":0.2,"suspicious":0.2,"malicious":0.399}""")]
    [InlineData("""{"benign":0.2,"low_risk":0.2,"suspicious":0.2,"malicious":0.401}""")]
    [InlineData("""{"benign":-0.1,"low_risk":0.1,"suspicious":0,"malicious":1}""")]
    [InlineData("""{"benign":1.0001,"low_risk":0,"suspicious":0,"malicious":0}""")]
    [InlineData("""{"benign":1,"low_risk":1e999,"suspicious":0,"malicious":0}""")]
    [InlineData("""{"benign":1,"low_risk":"0","suspicious":0,"malicious":0}""")]
    [InlineData("""{"benign":1,"low_risk":0,"suspicious":0,"malicious":0,"unknown":0}""")]
    [InlineData("""{"benign":1,"low_risk":0,"suspicious":0,"malicious":0,"malicious":0}""")]
    [InlineData("""{"benign":1,"low_risk":0,"suspicious":0,"malicious":0,"probabilities":null}""")]
    [InlineData("""{"probabilities":null,"distribution":""" + ValidMap + "}")]
    [InlineData("""{"probabilities":[1,0,0,0]}""")]
    [InlineData("""{"blocked":true,"probabilities":""" + ValidMap + "}")]
    [InlineData("""{"type":"predicate","probabilities":""" + ValidMap + "}")]
    public void InvalidOrIncompleteRiskNeverCreatesAProbabilityVector(string risk)
    {
        byte[] bytes = Encoding.UTF8.GetBytes("{\"answers\":{\"risk_level\":" + risk + "}}");
        InvalidDataException exception = Assert.Throws<InvalidDataException>(
            () => ModelProtocolClients.ParseDecisionResponse(bytes));
        Assert.Contains("risk_level", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("""{"answers":{}""")]
    [InlineData("""{"answers":{"is_stealer":1}}""")]
    [InlineData("""{"error":{"message":"blocked"},"answers":{"risk_level":""" + ValidMap + "}}")]
    [InlineData("""{"answers":{},"answers":{"risk_level":""" + ValidMap + "}}")]
    [InlineData("""{"answers":{},"results":{"risk_level":""" + ValidMap + "}}")]
    [InlineData("""{"answers":{"RISK_LEVEL":null,"risk_level":""" + ValidMap + "}}")]
    [InlineData("""{"answers":[{"id":"risk_level"},{"name":"risk_level","scores":""" + ValidMap + "}]}")]
    [InlineData("""{"answers":[{"name":"is_stealer","name":"risk_level","scores":""" + ValidMap + "}]}")]
    public void MissingAndAmbiguousAnswerEnvelopesAreInvalidData(string reply)
    {
        Assert.Throws<InvalidDataException>(() => ModelProtocolClients.ParseDecisionResponse(Encoding.UTF8.GetBytes(reply)));
    }

    [Theory]
    [InlineData("""{"value":"BENIGN","probability":0}""")]
    [InlineData("""{"value":"unknown","probability":0}""")]
    [InlineData("""{"value":"malicious","probability":null}""")]
    [InlineData("""{"value":"malicious","probability":0,"score":0}""")]
    [InlineData("""{"value":"malicious","value":"malicious","probability":0}""")]
    public void NamedArrayRequiresExactlyOneValidEntryPerClass(string last)
    {
        string reply = $$$"""
            {"answers":[{"name":"risk_level","probabilities":[
              {"value":"benign","probability":1},{"value":"low_risk","probability":0},
              {"value":"suspicious","probability":0},{{{last}}}]}]}
            """;
        Assert.Throws<InvalidDataException>(() => ModelProtocolClients.ParseDecisionResponse(Encoding.UTF8.GetBytes(reply)));
    }

    [Fact]
    public void InvalidOptionalFacetsRemainUnknownWithoutDiscardingValidEvidence()
    {
        JuliusModelAnswer answer = ModelProtocolClients.ParseDecisionResponse("""
            {"answers":{
              "risk_level":{"distribution":{"benign":0,"low_risk":1,"suspicious":0,"malicious":0}},
              "is_installer":{"noul":0.3,"noul":0.4},
              "is_office":true,
              "is_utility":{"blocked":true,"noul":0.95},
              "is_stealer":{"value":false},
              "is_loader":{"probability":-0.1},
              "is_uninstaller":{"noul":1.01},
              "is_storage_utility":{"probabilities":{"true":0.4}},
              "is_destructive":{"value":false,"probability":0.9,"probabilities":[
                {"value":false,"probability":0.8},{"value":true,"probability":0.3}]},
              "is_worm":{"probabilities":[
                {"value":true,"probability":0.5},{"value":true,"probability":0.5}]},
              "is_surveillance":0.1,"is_surveillance":0.8,
              "insufficient_evidence":{"noul":0.25}
            }}
            """u8);

        Assert.Equal(1, answer.LowRiskProbability);
        Assert.Empty(answer.BenignAxisProbabilities);
        Assert.Empty(answer.MaliciousAxisProbabilities);
        Assert.Equal(new KeyValuePair<string, double>("insufficient_evidence", 0.25),
            Assert.Single(answer.BehaviorProbabilities!));
    }

    [Theory]
    [InlineData(ModelProtocolKind.GeminiDecisions, "/v1beta", false)]
    [InlineData(ModelProtocolKind.OpenAiDecisions, "/v1", true)]
    [InlineData(ModelProtocolKind.JevDecisions, "/v1/systemone", false)]
    [InlineData(ModelProtocolKind.JevDecisions, "/v1/decisions", true)]
    public async Task LaunchPayloadUsesMetadataCriteriaForEveryRoute(
        ModelProtocolKind protocol, string path, bool openAiFormat)
    {
        var profile = new ModelProfileRecord("test", "test", ModelRoleKind.LiveDecision, protocol,
            "https://example.invalid" + path, "test");
        var file = new LaunchFileEvidence(LaunchImageKind.PeX64, LaunchSignature.ConfirmedUnsigned, 128, "private", true);
        using var handler = new DecisionHandler("{\"answers\":{\"risk_level\":" + ValidMap + "}}");
        var client = new ModelProtocolClients(_ => handler);

        LaunchDecisionEvidence estimate = await client.QueryLaunchAsync(profile, file,
            cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(1, estimate.Confidence);
        using JsonDocument body = JsonDocument.Parse(handler.RequestBody);
        JsonElement questions = body.RootElement.GetProperty("questions");
        JsonElement risk = openAiFormat
            ? Assert.Single(questions.EnumerateArray())
            : Assert.Single(questions.EnumerateObject()).Value;
        JsonElement criteria = risk.GetProperty(openAiFormat ? "choices" : "criteria");
        string[] descriptions = openAiFormat
            ? criteria.EnumerateArray().Select(static item => item.GetProperty("description").GetString()!).ToArray()
            : criteria.EnumerateObject().Select(static item => item.Value.GetString()!).ToArray();
        Assert.Equal(4, descriptions.Length);
        Assert.All(descriptions, static text => Assert.Contains("metadata", text, StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain("private", handler.RequestBody, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ConnectivityProbeRejectsAChoiceOnlyResponseWithoutEchoingIt()
    {
        var profile = new ModelProfileRecord("test", "test", ModelRoleKind.LiveDecision,
            ModelProtocolKind.GeminiDecisions, "https://example.invalid", "test");
        using var handler = new DecisionHandler("""{"answers":{"risk_level":{"choice":"private-text"}}}""");
        var client = new ModelProtocolClients(_ => handler);

        TestModelConnectionResponse result = await client.TestConnectionAsync(profile,
            cancellationToken: TestContext.Current.CancellationToken);
        Assert.False(result.Success);
        Assert.NotNull(result.DiagnosticMessage);
        Assert.Contains("risk_level", result.DiagnosticMessage, StringComparison.Ordinal);
        Assert.DoesNotContain("private-text", result.DiagnosticMessage, StringComparison.Ordinal);
    }
}
