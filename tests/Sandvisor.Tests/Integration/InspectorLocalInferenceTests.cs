using System.Buffers.Binary;
using System.IO.Pipelines;
using System.Text;
using System.Text.Json;
using Sandvisor.Analysis;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InspectorLocalInferenceTests : IDisposable
{
    private readonly Pipe _requests = new();
    private readonly Pipe _responses = new();
    private readonly CancellationTokenSource _deadline =
        CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
    private readonly ObservationSlice _slice = new(
        Guid.NewGuid(), Guid.NewGuid(), 1, DateTimeOffset.UnixEpoch, false, 1, 0, 1, 0, 0, 0,
        [new("r1", "p1", "Behmon.A.write", "file.write", 1, true, [])]);

    public InspectorLocalInferenceTests() => _deadline.CancelAfter(TimeSpan.FromSeconds(10));

    public void Dispose()
    {
        _requests.Writer.Complete();
        _requests.Reader.Complete();
        _responses.Writer.Complete();
        _responses.Reader.Complete();
        _deadline.Dispose();
    }

    private LocalInferenceSession Open(double seconds = 5) => new(
        _slice.Run, _slice.Epoch, "local-test", _requests.Writer.AsStream(), _responses.Reader.AsStream(),
        TimeSpan.FromSeconds(seconds));

    private static ExperimentalBehaviorScoringEngine Scorer(LocalInferenceSession session) =>
        new(new ExperimentalScoringOptions { Mode = ExperimentalScoringMode.LocalModel }, session);

    [Fact]
    public async Task ModelAndAdvisorConsumeMatchingFramesAcrossOnePrefix()
    {
        LocalInferenceSession session = Open();
        ValueTask<ScoringUpdate> scoring = Scorer(session).ObserveAsync(_slice, _deadline.Token);
        using JsonDocument scoreRequest = await ReadRequestAsync();
        JsonElement score = scoreRequest.RootElement;
        Assert.Equal(1, score.GetProperty("score").GetProperty("currentSliceIndex").GetInt32());
        JsonElement header = score.GetProperty("header");
        Assert.Equal("score", header.GetProperty("operation").GetString());
        await ReplyAsync(header, "\"logits\":[1000,1002,1000]");
        ScoringPoint point = Assert.IsType<ScoringPoint>((await scoring).Point);
        Assert.Equal(ScoringOutcome.Suspicious, point.Outcome);
        Assert.Equal(79, point.Score);

        var advisor = new IntentAdvisor(session);
        Task<AdvisorReport> pending = advisor.AnalyzeOnDemandAsync([_slice], cancellationToken: _deadline.Token);
        using JsonDocument advisorRequest = await ReadRequestAsync();
        JsonElement advisorHeader = advisorRequest.RootElement.GetProperty("header");
        Assert.Equal("advisor", advisorHeader.GetProperty("operation").GetString());
        Assert.Equal(header.GetProperty("session").GetGuid(), advisorHeader.GetProperty("session").GetGuid());
        Assert.NotEqual(header.GetProperty("requestId").GetGuid(), advisorHeader.GetProperty("requestId").GetGuid());
        string id = advisorRequest.RootElement.GetProperty("advisor").GetProperty("allowedEvidenceIds")[0].GetRawText();
        await ReplyAsync(advisorHeader, $$"""
            "advisor":{"hypothesis":"Possible file update","hypothesisEvidenceIds":[{{id}}],
            "benignAlternatives":["Saving a document"],"facts":[{"text":"A file write was observed","evidenceIds":[{{id}}]}],
            "limitations":["No file contents were inspected"]}
            """);
        AdvisorReport report = await pending;
        Assert.Equal(AdvisorReportSource.LocalModel, report.Source);
        Assert.Equal("Possible file update", report.Hypothesis.Text);
    }

    [Fact]
    public async Task InvalidWeightsAndReplayCannotProduceAVerdict()
    {
        LocalInferenceSession session = Open();
        ExperimentalBehaviorScoringEngine engine = Scorer(session);
        ValueTask<ScoringUpdate> first = engine.ObserveAsync(_slice, _deadline.Token);
        using JsonDocument request = await ReadRequestAsync();
        JsonElement header = request.RootElement.GetProperty("header");
        await ReplyAsync(header, "\"weights\":[0.1,0.95,0.9]");
        Assert.Equal(ScoringOutcome.Unavailable, (await first).Point?.Outcome);

        ValueTask<ScoringUpdate> second = engine.ObserveAsync(
            _slice with { Index = 2, EndUtc = _slice.EndUtc.AddSeconds(1), Signals = [] }, _deadline.Token);
        using JsonDocument next = await ReadRequestAsync();
        await ReplyAsync(header, "\"weights\":[0.1,0.8,0.1]");
        Assert.Equal(ScoringOutcome.Unavailable, (await second).Point?.Outcome);
        Assert.True(session.IsClosed);
    }

    [Fact]
    public async Task UnresponsivePeerCannotBlockScoringOrSupplyALateAnswer()
    {
        LocalInferenceSession session = Open(0.1);
        ScoringUpdate result = await Scorer(session).ObserveAsync(_slice, _deadline.Token);
        Assert.Equal(ScoringOutcome.Unavailable, result.Point?.Outcome);
        Assert.True(session.IsClosed);
    }

    [Fact]
    public async Task OversizedReplyIsRejectedBeforeReadingTheBody()
    {
        LocalInferenceSession session = Open();
        Task<AdvisorReport> pending = new IntentAdvisor(session)
            .AnalyzePostmortemAsync([_slice], cancellationToken: _deadline.Token);
        using JsonDocument request = await ReadRequestAsync();
        byte[] prefix = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(prefix, int.MaxValue);
        await _responses.Writer.WriteAsync(prefix, _deadline.Token);
        Assert.Equal(AdvisorReportSource.DeterministicFallback, (await pending).Source);
        Assert.True(session.IsClosed);
    }

    [Fact]
    public async Task CallerCancellationDuringReplyPropagatesAndClosesTheSession()
    {
        LocalInferenceSession session = Open();
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(_deadline.Token);
        Task<ScoringUpdate> pending = Scorer(session).ObserveAsync(_slice, cancel.Token).AsTask();
        using JsonDocument request = await ReadRequestAsync();
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
        Assert.True(session.IsClosed);
    }

    private async Task<JsonDocument> ReadRequestAsync()
    {
        Stream input = _requests.Reader.AsStream();
        byte[] prefix = new byte[4];
        await input.ReadExactlyAsync(prefix, _deadline.Token);
        int size = BinaryPrimitives.ReadInt32LittleEndian(prefix);
        Assert.InRange(size, 1, 256 * 1024);
        byte[] body = new byte[size];
        await input.ReadExactlyAsync(body, _deadline.Token);
        return JsonDocument.Parse(body);
    }

    private async Task ReplyAsync(JsonElement header, string payload)
    {
        string json = "{\"header\":" + header.GetRawText() + "," + payload + "}";
        byte[] body = Encoding.UTF8.GetBytes(json);
        byte[] prefix = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(prefix, body.Length);
        await _responses.Writer.WriteAsync(prefix, _deadline.Token);
        await _responses.Writer.WriteAsync(body, _deadline.Token);
    }
}
