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

public sealed class LaunchLifecycleTests
{
    [Fact]
    public async Task DeliveryWaitsForItsRuntimeAndExpiresOnAnotherBootOrAmbiguousDelivery()
    {
        const string Id = "sbx-launch-lifecycle";
        string root = Directory.CreateTempSubdirectory("SandvisorLaunch_").FullName;
        try
        {
            using var config = new SandvisorConfigStore(root);
            var hcs = new HcsComputeManager();
            using var hcn = new HcnNetworkManager();
            var disks = new VhdxManager();
            await using var standby = new WarmStandbyPool(config, hcs, hcn, disks);
            var guest = new GuestControlClient();
            var runtime = new SandboxRuntimeCoordinator(config, hcs, hcn, disks, standby, guest, NullLogger.Instance);
            using var telemetry = new SandboxTelemetryCoordinator(config, guest, runtime);
            var batch = new GuestTelemetryBatch(1, [], [], [], []);
            telemetry.MergeGuestBatch(Id, Id, batch, Guid.NewGuid());
            SandboxDetectionPipeline pipeline = telemetry.GetOrCreatePipeline(Id);
            var analysis = new DetectionAnalysisResponse(Id, 1, 1, true, false, 100, 100, 0,
                DetectionVerdict.Safe, 100, false, null, 0, [], [], [], [], [], "Offline Baseline", true);
            var evidence = new LaunchFileEvidence(LaunchImageKind.PeX64, LaunchSignature.ConfirmedUnsigned,
                1024, new string('A', 64), false);
            Guid second = Guid.NewGuid();
            var file = new CopiedInBaselineFile(@"C:\Drop\sample.exe", evidence.SizeBytes, DateTime.UtcNow,
                evidence.Sha256, evidence, second, DateTimeOffset.UtcNow);

            // An early hydration can still see the persistent database's previous VM.
            telemetry.RecordCopiedInFiles(Id, Id, null, [file]);
            telemetry.MergeGuestBatch(Id, Id, batch);
            Assert.Equal(1, pipeline.BootSeq);
            Assert.Null(pipeline.AttachLiveEvidence(analysis).LaunchFile);

            telemetry.MergeGuestBatch(Id, Id, batch, second);
            Assert.Equal(2, pipeline.BootSeq);
            Assert.Null(pipeline.AttachLiveEvidence(analysis).LaunchFile);
            analysis = analysis with { BootSeq = 2 };
            Assert.Equal(evidence, pipeline.AttachLiveEvidence(analysis).LaunchFile);

            telemetry.RecordCopiedInFiles(Id, Id, null, [file, file with { GuestPath = @"C:\Drop\other.exe" }]);
            Assert.Null(pipeline.AttachLiveEvidence(analysis).LaunchFile);
            telemetry.RecordCopiedInFiles(Id, Id, null, [file]);
            Assert.Equal(evidence, pipeline.AttachLiveEvidence(analysis).LaunchFile);
            telemetry.RecordCopiedInFiles(Id, Id, null, [file with { LaunchEvidence = null }]);
            Assert.Null(pipeline.AttachLiveEvidence(analysis).LaunchFile);

            // A stale metadata object must never ride a subsequent copy, even at the same path.
            telemetry.RecordCopiedInFiles(Id, Id, null, [file with { Sha256 = new string('B', 64) }]);
            Assert.Null(pipeline.AttachLiveEvidence(analysis).LaunchFile);
            telemetry.RecordCopiedInFiles(Id, Id, null, [file with { SizeBytes = file.SizeBytes + 1 }]);
            Assert.Null(pipeline.AttachLiveEvidence(analysis).LaunchFile);
            telemetry.RecordCopiedInFiles(Id, Id, null, [file with { LaunchDeliveredUtc = default }]);
            Assert.Null(pipeline.AttachLiveEvidence(analysis).LaunchConsumption);

            // Restoring a saved state changes the runtime ID but retains boot sequence 2.
            Guid resumed = Guid.NewGuid();
            telemetry.RecordCopiedInFiles(Id, Id, null, [file with { LaunchRuntimeVmId = resumed }]);
            telemetry.MergeGuestBatch(Id, Id, batch, resumed, isResumingSavedState: true);
            Assert.Equal(2, pipeline.BootSeq);
            Assert.Equal(evidence, pipeline.AttachLiveEvidence(analysis).LaunchFile);

            telemetry.MergeGuestBatch(Id, Id, batch, Guid.NewGuid());
            Assert.Equal(3, pipeline.BootSeq);
            Assert.Null(pipeline.AttachLiveEvidence(analysis with { BootSeq = 3 }).LaunchFile);

            // A mapped target can supersede a pending copy before the first guest poll.
            Guid next = Guid.NewGuid();
            telemetry.RecordCopiedInFiles(Id, Id, null, [file with { LaunchRuntimeVmId = next }]);
            telemetry.RecordCopiedInFiles(Id, Id, null, []);
            telemetry.MergeGuestBatch(Id, Id, batch, next);
            Assert.Equal(4, pipeline.BootSeq);
            Assert.Null(pipeline.AttachLiveEvidence(analysis with { BootSeq = 4 }).LaunchFile);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }
}
