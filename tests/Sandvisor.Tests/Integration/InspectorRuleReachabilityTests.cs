using System.Globalization;
using System.Text.Json;
using Sandvisor.Analysis;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Matcher.OpenRules;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

/// <summary>Proves fixture reachability through the guest wire format, not live probe coverage.</summary>
public sealed class InspectorRuleReachabilityTests
{
    [Theory]
    [InlineData(false, 219, 21)]
    [InlineData(true, 233, 25)]
    public void BundledExamplesSurviveBinaryTransportAndHostProjection(bool enableAll, int enabled, int conditional)
    {
        RuleSource[] sources =
        [
            DetectionProfile.Bundle("community", enableAll),
            DetectionProfile.Bundle("system", enableAll),
            DetectionProfile.Bundle("monitoring", enableAll),
        ];
        OpenRuleSet.ValidateSelection(sources.Select(s => s.Rules));
        Assert.Equal(233, sources.Sum(s => s.Rules.TotalCount));
        Assert.Equal(enabled, sources.Sum(s => s.Rules.Count));
        Assert.Equal(conditional, sources.Sum(s => s.Rules.ConditionalInputCount));
        var profile = new DetectionProfile(sources) { CaptureBehaviorSlices = true };
        var mapped = new HashSet<string>(StringComparer.Ordinal);
        var techniques = new HashSet<string>(StringComparer.Ordinal);
        int reached = 0;
        foreach (RuleSource source in sources)
        {
            using var pack = JsonDocument.Parse(source.Rules.Export());
            foreach (JsonElement member in pack.RootElement.GetProperty("rules").EnumerateArray())
            {
                string id = member.GetProperty("id").GetString()!;
                OpenEvent[] trace = BundledOpenRuleTests.Trace(id, member);
                GuestTelemetryBatch page = GuestPage(trace);
                const TelemetryStreamFrameKind Kind = TelemetryStreamFrameKind.Batch;
                byte[] payload = TelemetryStreamProtocol.EncodePayload(new(Kind, Batch: page));
                GuestTelemetryBatch decoded = TelemetryStreamProtocol.DecodePayload(Kind, payload).Batch!;

                // Independent runs prevent an earlier example from satisfying a later sequence.
                var run = new OpenRuleRun(profile, Guid.NewGuid(), "fixture", null, null, 0);
                run.Observe(decoded, 0, false, null);
                BehaviorRuleSummary summary = run.Snapshot();
                Assert.False(summary.Truncated);
                bool matched = summary.Findings.Any(row => row.Source == source.Id && row.MemberIds.Contains(id));
                Assert.True(matched == member.GetProperty("enabled").GetBoolean(), id);
                if (matched)
                {
                    var window = Assert.IsType<ObservationWindow>(summary.Window);
                    Assert.True(window.IsValid(), id);
                    var interval = Assert.Single(window.Slices);
                    var hit = Assert.Single(interval.Signals, signal => signal.Code == id);
                    var report = BehaviorCategories.Predict([interval with { Signals = [hit] }],
                        TestContext.Current.CancellationToken);
                    Assert.True(report.RunSummary.InvalidSignalsRejected == 0, id);
                    if (hit.Techniques.Count > 0)
                    {
                        mapped.Add(id);
                        techniques.UnionWith(hit.Techniques);
                    }
                    reached++;
                }
            }
        }
        Assert.Equal(enabled, reached);
        Assert.Equal(BehaviorCategories.MappedTechniqueRuleCount, mapped.Count);
        Assert.Equal(13, techniques.Count);
    }

    // The guest assigns a sequence only to operations. Process starts share a revision.
    private static GuestTelemetryBatch GuestPage(OpenEvent[] trace)
    {
        var processes = new List<TelemetryProcessRecord>();
        var files = new List<TelemetryFileEvent>();
        var registry = new List<TelemetryRegistryEvent>();
        long sequence = 0;
        foreach (OpenEvent item in trace)
        {
            var fields = item.Fields;
            string? process = fields.GetValueOrDefault("process");
            if (item.Event == "process.start")
            {
                processes.Add(new(item.ProcessId, item.ParentProcessId, process ?? "example.exe",
                    fields.GetValueOrDefault("imagePath"), fields.GetValueOrDefault("commandLine"), item.TimestampUtc,
                    ProcessStartKey: item.ProcessStartKey, ParentProcessStartKey: item.ParentProcessStartKey));
            }
            else if (item.Event.StartsWith("file.", StringComparison.Ordinal))
            {
                string action = item.Event switch
                {
                    "file.read" => TelemetryFileEvent.ReadRequestAction,
                    "file.create" => "Created",
                    "file.write" => "Modified",
                    "file.delete" => "Deleted",
                    "file.rename" => "Renamed",
                    _ => throw new InvalidDataException(item.Event),
                };
                long size = fields.TryGetValue("sizeBytes", out string? value)
                    ? long.Parse(value, CultureInfo.InvariantCulture) : 0;
                // An origin-only rename example still needs a destination on the guest wire.
                string path = fields.GetValueOrDefault("path", @"C:\Reports\renamed.txt");
                files.Add(new(++sequence, item.TimestampUtc, action, path, process, item.ProcessId, size,
                    OldPath: fields.GetValueOrDefault("oldPath"), ProcessStartKey: item.ProcessStartKey));
            }
            else
            {
                string action = item.Event switch
                {
                    "registry.set" => "SetValue",
                    "registry.delete" => "DeleteValue",
                    "registry.createKey" => "CreateKey",
                    "registry.deleteKey" => "DeleteKey",
                    _ => throw new InvalidDataException(item.Event),
                };
                registry.Add(new(++sequence, item.TimestampUtc, action, fields["key"],
                    fields.GetValueOrDefault("value"), fields.GetValueOrDefault("data"), process, item.ProcessId,
                    ProcessStartKey: item.ProcessStartKey));
            }
        }
        return new(sequence, processes, files, registry, [], AgentInstanceId: "fixture");
    }
}
