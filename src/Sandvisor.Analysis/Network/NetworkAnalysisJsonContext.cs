using System.Text.Json.Serialization;

namespace Sandvisor.Analysis;

/// <summary>Source-generated Native AOT JSON serialization context for network correlation contracts.</summary>
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    WriteIndented = false)]
[JsonSerializable(typeof(NetworkCorrelationScope))]
[JsonSerializable(typeof(NetworkCorrelationOptions))]
[JsonSerializable(typeof(CapturedFlowPacket))]
[JsonSerializable(typeof(NetworkCaptureBatch))]
[JsonSerializable(typeof(ProcessTupleEvidence))]
[JsonSerializable(typeof(ProcessNetworkTelemetry))]
[JsonSerializable(typeof(SuricataAlertRecord))]
[JsonSerializable(typeof(SuricataScanBatch))]
[JsonSerializable(typeof(SuricataEveParseResult))]
[JsonSerializable(typeof(CorrelatedFlow))]
[JsonSerializable(typeof(AttributedFlowAlert))]
[JsonSerializable(typeof(CaptureAlertSummary))]
[JsonSerializable(typeof(NetworkCorrelationResult))]
[JsonSerializable(typeof(ObservationSlice))]
[JsonSerializable(typeof(BehaviorSignal))]
public sealed partial class NetworkAnalysisJsonContext : JsonSerializerContext
{
}
