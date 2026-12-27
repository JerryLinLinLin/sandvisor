using System.Buffers;
using System.Buffers.Binary;
using System.Text;
using System.Text.Json;

namespace Sandvisor.Analysis;

/// <summary>
/// Connects one run and epoch to a user-approved local engine. Supply dedicated asynchronous pipe
/// streams from an unprivileged host. The host owns the streams and must close both after a failure.
/// Use separate sessions for concurrent scoring and Advisor work. Busy sessions decline new requests.
/// </summary>
/// <remarks>
/// Wire v1 is a little-endian uint32 byte length followed by a UTF-8 JSON object. The request has
/// a header (version, session, requestId, run, epoch, model, operation) and either score (temporal
/// features) or advisor (prompt). Return the same header and exactly one result. Score example:
/// <c>{"header":{...},"weights":[0.10,0.75,0.15]}</c>. A logits array uses the same order
/// (routine, suspicious, insufficient). For advisor return the model's JSON object in "advisor".
/// Correlation prevents stale replies. The host must authenticate the local peer separately.
/// </remarks>
public sealed class LocalInferenceSession : ILocalBehaviorScorer, ILocalAdvisorModelProvider
{
    private const int Idle = 0;
    private const int Busy = 1;
    private const int Closed = 2;
    private const int MaxRequestBytes = 256 * 1024;
    private const int HeaderAllowance = 1024;

    private readonly Guid _run;
    private readonly Guid _epoch;
    private readonly Guid _session = Guid.NewGuid();
    private readonly Stream _requests;
    private readonly Stream _responses;
    private readonly TimeSpan _timeout;
    private int _state;

    public LocalInferenceSession(
        Guid run, Guid epoch, string modelId, Stream requests, Stream responses, TimeSpan timeout)
    {
        ArgumentNullException.ThrowIfNull(requests);
        ArgumentNullException.ThrowIfNull(responses);
        ArgumentException.ThrowIfNullOrWhiteSpace(modelId);
        if (run == Guid.Empty || epoch == Guid.Empty || run == epoch)
        {
            throw new ArgumentException("Use distinct nonempty run and epoch IDs.", nameof(run));
        }
        if (modelId.Length > 64 || modelId.Any(static c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.')))
        {
            throw new ArgumentException("Use a short model identifier, never a path.", nameof(modelId));
        }
        if (!requests.CanWrite || !responses.CanRead)
        {
            throw new ArgumentException("A writable request pipe and readable response pipe are required.");
        }
        if (timeout < TimeSpan.FromMilliseconds(1) || timeout > TimeSpan.FromMinutes(2))
        {
            throw new ArgumentOutOfRangeException(nameof(timeout));
        }

        _run = run;
        _epoch = epoch;
        _requests = requests;
        _responses = responses;
        _timeout = timeout;
        PredictorId = modelId;
    }

    public string PredictorId { get; }
    public string ProviderName => PredictorId;
    public ScoringBackendKind BackendKind => ScoringBackendKind.LocalModel;
    public bool IsClosed => Volatile.Read(ref _state) == Closed;

    public async ValueTask<LocalModelWeightOutput?> ScoreAsync(
        TemporalScoringInput input, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(input);
        cancellationToken.ThrowIfCancellationRequested();
        if (input.Run != _run || input.Epoch != _epoch ||
            input.ContractVersion != ExperimentalScoringOptions.CurrentContractVersion ||
            input.ContiguousWindow is not { Count: >= 1 and <= 32 } ||
            input.CurrentSliceIndex != input.CurrentSlice?.Index ||
            input.CurrentSlice.Hooks?.IsValid(input.CurrentSlice.ApiCalls) == false ||
            input.ContiguousWindow.Any(static row => row is null || row.Hooks?.IsValid(row.ApiCalls) == false) ||
            !HookSummary.Equivalent(input.CurrentSlice.Hooks, input.ContiguousWindow[^1].Hooks))
        {
            return null;
        }

        var request = new InferenceRequest(Header("score"), input, null);
        InferenceReply? reply = await ExchangeAsync(request, 1024, cancellationToken).ConfigureAwait(false);
        if (reply is not { Advisor: null } || (reply.Weights is null) == (reply.Logits is null))
        {
            return null;
        }
        double[]? vector = reply.Weights ?? reply.Logits;
        if (vector is not [double a, double b, double c] ||
            !double.IsFinite(a) || !double.IsFinite(b) || !double.IsFinite(c))
        {
            return null;
        }

        if (reply.Logits != null)
        {
            // Stable softmax keeps large finite model logits in range.
            double max = Math.Max(a, Math.Max(b, c));
            a = Math.Exp(a - max);
            b = Math.Exp(b - max);
            c = Math.Exp(c - max);
            double sum = a + b + c;
            a /= sum;
            b /= sum;
            c /= sum;
        }
        return BehaviorScoreWeights.IsValid(a, b, c) ? new LocalModelWeightOutput(a, b, c) : null;
    }

    public async Task<LocalAdvisorModelResponse?> GenerateAsync(
        LocalAdvisorModelRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        if (request.Run != _run || request.Epoch != _epoch ||
            request.SchemaVersion != AdvisorPromptFormatter.PromptSchemaVersion ||
            request.MaxResponseBytes is < 1 or > AdvisorOptions.HardMaxModelResponseBytes)
        {
            return null;
        }

        var message = new InferenceRequest(Header("advisor"), null, request);
        InferenceReply? reply = await ExchangeAsync(message, request.MaxResponseBytes, cancellationToken).ConfigureAwait(false);
        if (reply is not { Logits: null, Weights: null, Advisor: { ValueKind: JsonValueKind.Object } result })
        {
            return null;
        }

        // The Advisor validates the evidence IDs and prose before presenting any model text.
        string json = result.GetRawText();
        return Encoding.UTF8.GetByteCount(json) <= request.MaxResponseBytes ? new LocalAdvisorModelResponse(json) : null;
    }

    private InferenceHeader Header(string operation) =>
        new(1, _session, Guid.NewGuid(), _run, _epoch, PredictorId, operation);

    private async Task<InferenceReply?> ExchangeAsync(InferenceRequest message, int limit, CancellationToken token)
    {
        if (Interlocked.CompareExchange(ref _state, Busy, Idle) != Idle)
        {
            return null;
        }

        bool synchronized = false;
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(_timeout);
            // A stream implementation can ignore cancellation. Bound the caller's wait independently.
            CancellationToken bounded = deadline.Token;
            Task<InferenceReply?> pending = Task.Run(() => TransferAsync(message, limit, bounded), bounded);
            InferenceReply? reply = await pending.WaitAsync(bounded).ConfigureAwait(false);
            bounded.ThrowIfCancellationRequested();
            synchronized = reply?.Header == message.Header;
            return synchronized ? reply : null;
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            return null;
        }
        catch (Exception ex) when (ex is IOException or JsonException or ObjectDisposedException or NotSupportedException)
        {
            return null;
        }
        finally
        {
            // Never consume a late answer as the response to a later request.
            Volatile.Write(ref _state, synchronized ? Idle : Closed);
        }
    }

    private async Task<InferenceReply?> TransferAsync(InferenceRequest message, int limit, CancellationToken token)
    {
        byte[] frame = ArrayPool<byte>.Shared.Rent(MaxRequestBytes + sizeof(int));
        try
        {
            using var stream = new MemoryStream(frame, 0, MaxRequestBytes + sizeof(int)) { Position = sizeof(int) };
            JsonSerializer.Serialize(stream, message, InferenceJsonContext.Default.InferenceRequest);
            int written = (int)stream.Position;
            BinaryPrimitives.WriteInt32LittleEndian(frame, written - sizeof(int));
            await _requests.WriteAsync(frame.AsMemory(0, written), token).ConfigureAwait(false);
            await _requests.FlushAsync(token).ConfigureAwait(false);

            await _responses.ReadExactlyAsync(frame.AsMemory(0, sizeof(int)), token).ConfigureAwait(false);
            int length = BinaryPrimitives.ReadInt32LittleEndian(frame);
            if (length < 1 || length > limit + HeaderAllowance)
            {
                return null;
            }
            await _responses.ReadExactlyAsync(frame.AsMemory(0, length), token).ConfigureAwait(false);
            return JsonSerializer.Deserialize(frame.AsSpan(0, length), InferenceJsonContext.Default.InferenceReply);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(frame, clearArray: true);
        }
    }
}
