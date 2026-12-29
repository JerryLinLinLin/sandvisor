using System.Net;
using System.Text;
using Sandvisor.Core.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class GeminiReportTests
{
    private sealed class ReportHandler(string envelope) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(envelope, Encoding.UTF8, "application/json"),
            });
    }

    [Fact]
    public async Task GeminiRetainsOnlyCompletedAnswerParts()
    {
        const string Envelope = """
            {"candidates":[{"finishReason":"STOP","content":{"parts":[
              {"thought":true,"text":"private draft"},
              {"text":"{\"summary\":\"final"},
              {"thought":true,"text":"discard"},
              {"thought":false,"text":" answer\"}"}
            ]}}]}
            """;
        string report = await ReadAsync(ModelProtocolKind.GeminiGenerate, Envelope);
        Assert.Equal("""{"summary":"final answer"}""", report);
    }

    [Fact]
    public async Task ResponsesUsesOnlyFinalAssistantTextWhenOutputIncludesReasoningAndCommentary()
    {
        const string Envelope = """
            {"status":"completed","output_text":"unfiltered aggregate","output":[
              {"type":"reasoning","content":[{"type":"reasoning_text","text":"private draft"}]},
              {"type":"message","phase":"commentary","content":[{"type":"output_text","text":"working"}]},
              {"type":"message","role":"user","content":[{"type":"output_text","text":"user text"}]},
              {"type":"message","role":"assistant","phase":"final_answer","status":"completed","content":[
                {"type":"reasoning_text","text":"discard"},
                {"type":"output_text","text":"{\"summary\":\"final"},
                {"type":"output_text","text":" "},
                {"type":"output_text","text":"answer\"}"}
              ]}
            ]}
            """;
        string report = await ReadAsync(ModelProtocolKind.OpenAiResponses, Envelope);
        Assert.Equal("""{"summary":"final answer"}""", report);
    }

    [Theory]
    [InlineData(ModelProtocolKind.GeminiGenerate,
        """{"candidates":[{"finishReason":"MAX_TOKENS","content":{"parts":[{"text":"{}"}]}}]}""")]
    [InlineData(ModelProtocolKind.GeminiGenerate,
        """{"candidates":[{"finishReason":"STOP","content":{"parts":[{"thought":true,"text":"{}"}]}}]}""")]
    [InlineData(ModelProtocolKind.OpenAiResponses, """{"status":"incomplete","output_text":"{}"}""")]
    [InlineData(ModelProtocolKind.OpenAiResponses,
        """{"status":"completed","output_text":"{}","output":[{"status":"incomplete","content":[{"text":"{}"}]}]}""")]
    [InlineData(ModelProtocolKind.OpenAiResponses,
        """{"output_text":"{}","output":[{"type":"reasoning","content":[{"text":"{}"}]}]}""")]
    public async Task IncompleteOrReasoningOnlyResponsesCannotSupplyReports(ModelProtocolKind protocol, string envelope)
    {
        await Assert.ThrowsAsync<InvalidDataException>(() => ReadAsync(protocol, envelope));
    }

    [Fact]
    public async Task NullMessagePhaseAcceptsFinalTextAndStillSkipsCommentary()
    {
        const string Envelope = """
            {"output":[
              {"type":"message","phase":"commentary","content":[{"type":"output_text","text":"draft"}]},
              {"type":"message","phase":null,"role":"assistant","status":"completed",
               "content":[{"type":"output_text","text":"{}"}]}
            ]}
            """;
        Assert.Equal("{}", await ReadAsync(ModelProtocolKind.OpenAiResponses, Envelope));
    }

    [Fact]
    public async Task ResponsesStillReadsLegacyUntaggedMessageParts()
    {
        const string Envelope = """{"output":[{"content":[{"text":"{"},{"text":"}"}]}]}""";
        Assert.Equal("{}", await ReadAsync(ModelProtocolKind.OpenAiResponses, Envelope));
    }

    private static async Task<string> ReadAsync(ModelProtocolKind protocol, string envelope)
    {
        using var handler = new ReportHandler(envelope);
        var profile = new ModelProfileRecord(
            "analysis", "Analysis", ModelRoleKind.AnalysisLlm, protocol, "http://127.0.0.1:8080", "analysis");
        return await new ModelProtocolClients(_ => handler).GenerateAnalysisJsonAsync(
            profile, "Produce a report.", "Synthetic observations.", NeroReportEngine.ReportJsonSchema,
            cancellationToken: TestContext.Current.CancellationToken);
    }
}
