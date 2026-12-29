using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class ScriptIngestionTests
{
    [Fact]
    public async Task CoordinatorOnlyForwardsCompleteVerifiedScriptFromOneProducer()
    {
        const string Id = "script-ingestion";
        string root = Directory.CreateTempSubdirectory().FullName;
        try
        {
            using var config = new SandvisorConfigStore(root);
            config.EnsureDirectoryStructure();
            var hcs = new HcsComputeManager();
            using var hcn = new HcnNetworkManager();
            var disks = new VhdxManager();
            await using var pool = new WarmStandbyPool(config, hcs, hcn, disks);
            var guest = new GuestControlClient();
            var runtime = new SandboxRuntimeCoordinator(config, hcs, hcn, disks, pool, guest, NullLogger.Instance);
            using var telemetry = new SandboxTelemetryCoordinator(config, guest, runtime);
            var at = DateTimeOffset.UnixEpoch.AddDays(21000);
            var actor = new TelemetryProcessRecord(610, 0, "private-marker", null, null, at,
                IsTrackedRoot: true, ProcessStartKey: 88);
            var batch = new GuestTelemetryBatch(1, [actor], [], [], []);
            telemetry.MergeGuestBatch(Id, Id, batch, Guid.NewGuid());
            SandboxDetectionPipeline pipeline = telemetry.GetOrCreatePipeline(Id);
            byte[] content = Encoding.UTF8.GetBytes("Get-Content 'private-marker'\n# " + new string('x', 4500));
            string hash = Convert.ToHexString(SHA256.HashData(content));
            var first = new TelemetryMemoryArtifactChunk("fixture01", 610, 88, 0, 7, hash,
                content.Length, 0, content[..4096], TimestampUtc: at.AddSeconds(1));
            TelemetryMemoryArtifactChunk last = first with { ChunkOffset = 4096, ChunkBytes = content[4096..] };

            foreach (TelemetryMemoryArtifactChunk invalid in new[]
            {
                last with { ProcessStartKey = 89 }, last with { ProcessId = 609 },
                last with { TimestampUtc = at }, last with { Reason = 1 },
                last with { ChunkBytes = new byte[content.Length - 4096] },
            })
            {
                Assert.Null(telemetry.IngestMemoryArtifactChunk(Id, Id, first));
                Assert.Null(telemetry.IngestMemoryArtifactChunk(Id, Id, invalid));
            }

            Assert.Null(telemetry.IngestMemoryArtifactChunk(Id, Id, first));
            Assert.NotNull(telemetry.IngestMemoryArtifactChunk(Id, Id, last));
            Assert.Null(telemetry.IngestMemoryArtifactChunk(Id, Id, first));
            Assert.Null(telemetry.IngestMemoryArtifactChunk(Id, Id, last));
            string text = pipeline.FinalizeSessionEvaluation(at.AddSeconds(2)).AsyncDecisionPlan!.ZeroGuestStringPrompt;
            Assert.Contains("AMSI p1 age_ms=1000 cmdlet-terms=content-read", text, StringComparison.Ordinal);
            Assert.Equal(2, text.Split("AMSI p", StringSplitOptions.None).Length);
            Assert.DoesNotContain(hash, text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("private-marker", text, StringComparison.Ordinal);
            Assert.DoesNotContain("Get-Content", text, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public async Task VerifiedDuplicateRebindsAfterMissingTimeRuntimeChangeOrGapWithoutAnotherFile()
    {
        const string Id = "script-retry";
        string root = Directory.CreateTempSubdirectory().FullName;
        try
        {
            using var config = new SandvisorConfigStore(root);
            config.EnsureDirectoryStructure();
            var hcs = new HcsComputeManager();
            using var hcn = new HcnNetworkManager();
            var disks = new VhdxManager();
            await using var pool = new WarmStandbyPool(config, hcs, hcn, disks);
            var guest = new GuestControlClient();
            var runtime = new SandboxRuntimeCoordinator(config, hcs, hcn, disks, pool, guest, NullLogger.Instance);
            var at = DateTimeOffset.UnixEpoch.AddDays(21000);
            var actor = new TelemetryProcessRecord(610, 0, "private-marker", null, null, at,
                IsTrackedRoot: true, ProcessStartKey: 88);
            var peer = actor with { ProcessId = 611, ProcessStartKey = 89, IsTrackedRoot = false };
            var batch = new GuestTelemetryBatch(1, [actor, peer], [], [], []);
            byte[] content = Encoding.UTF8.GetBytes("Get-Content 'private-marker'\n# " + new string('x', 300));
            var capture = new TelemetryMemoryArtifactChunk("copy01", actor.ProcessId, actor.ProcessStartKey,
                0, 7, Convert.ToHexString(SHA256.HashData(content)), content.Length, 0, content,
                TimestampUtc: at.AddSeconds(1));
            TelemetryMemoryArtifactChunk other = capture with
            {
                ArtifactId = "copy02", ProcessId = peer.ProcessId, ProcessStartKey = peer.ProcessStartKey,
                TimestampUtc = at.AddSeconds(2),
            };
            Guid first = Guid.NewGuid();
            Guid next = Guid.NewGuid();
            using (var telemetry = new SandboxTelemetryCoordinator(config, guest, runtime))
            {
                // No matching boot yet. The next complete capture must still be accepted.
                Assert.Null(telemetry.IngestMemoryArtifactChunk(Id, Id, capture, streamRuntime: first));
                telemetry.MergeGuestBatch(Id, Id, batch, first);
                Assert.NotNull(telemetry.IngestMemoryArtifactChunk(Id, Id,
                    capture with { TimestampUtc = null }, streamRuntime: first));

                // These repeat the stored digest but cannot establish the peer's observation.
                Assert.Null(telemetry.IngestMemoryArtifactChunk(Id, Id, other, streamRuntime: next));
                Assert.Null(telemetry.IngestMemoryArtifactChunk(Id, Id,
                    other with { ChunkBytes = new byte[content.Length] }, streamRuntime: first));
                Assert.Null(telemetry.IngestMemoryArtifactChunk(Id, Id, capture, streamRuntime: first));
                Assert.Null(telemetry.IngestMemoryArtifactChunk(Id, Id,
                    other with { TimestampUtc = at.AddSeconds(3) }, streamRuntime: first));
                SandboxDetectionPipeline pipeline = telemetry.GetOrCreatePipeline(Id);
                string firstText = pipeline.FinalizeSessionEvaluation(at.AddSeconds(4)).AsyncDecisionPlan!.ZeroGuestStringPrompt;
                Assert.Contains("AMSI p1 age_ms=1000", firstText, StringComparison.Ordinal);
                Assert.Contains("AMSI p2 age_ms=3000", firstText, StringComparison.Ordinal);
                Assert.DoesNotContain("AMSI p?", firstText, StringComparison.Ordinal);
                Assert.DoesNotContain("age_ms=2000", firstText, StringComparison.Ordinal);

                telemetry.MergeGuestBatch(Id, Id, batch, next);
                Assert.Equal(2, pipeline.BootSeq);
                Assert.Null(telemetry.IngestMemoryArtifactChunk(Id, Id, other, streamRuntime: next));
                telemetry.MergeGuestBatch(Id, Id, new GuestTelemetryBatch(2, [], [], [], [],
                    CategoryDropDelta: new(ApiDropped: 1)), next);
                telemetry.MergeGuestBatch(Id, Id, new GuestTelemetryBatch(3, [actor, peer], [], [], []), next);
                Assert.Null(telemetry.IngestMemoryArtifactChunk(Id, Id,
                    other with { TimestampUtc = at.AddSeconds(6) }, streamRuntime: next));
                string secondText = pipeline.FinalizeSessionEvaluation(at.AddSeconds(7)).AsyncDecisionPlan!.ZeroGuestStringPrompt;
                Assert.Contains("AMSI historical unlinked cmdlet-terms=content-read", secondText, StringComparison.Ordinal);
                Assert.Contains("AMSI p2 age_ms=6000", secondText, StringComparison.Ordinal);
                Assert.DoesNotContain("AMSI p1", secondText, StringComparison.Ordinal);
                Assert.Single(Directory.GetFiles(telemetry.GetSandboxMemoryCapturesDirectoryPath(Id)));
            }

            // No intervening batch in boot 1 could have checkpointed its script terms.
            string path = SandboxTelemetryDatabase.GetDatabasePath(config.DataRootPath, Id);
            using var reopened = new SandboxTelemetryDatabase(Id, Id, path, NullLogger.Instance);
            var saved = Assert.IsType<JuliusStateSnapshot>(reopened.LoadDetectionSessionState(1));
            Assert.True(saved.Checkpoint?.PendingSlice);
            Assert.Equal((int)ScriptArtifact.Capabilities.Read, saved.Checkpoint!.ScriptTerms);
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }
}
