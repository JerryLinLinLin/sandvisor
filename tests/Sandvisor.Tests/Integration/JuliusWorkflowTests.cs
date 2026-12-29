using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class JuliusWorkflowTests
{
    [Fact]
    public void UnattributedSetupAndKeyTypesSurviveTailPressureAndDatabaseResume()
    {
        DateTimeOffset now = DateTimeOffset.UnixEpoch.AddDays(21000);
        var observations = new DecisionEvidence();
        TelemetryRegistryEvent Key(int i, string key) =>
            new(i, now, "SetValue", key, "DisplayName", null, null, 611, ProcessStartKey: 0);
        TelemetryFileEvent FileRow(int i, string path) =>
            new(i, now, "Modified", path, null, 611, 512, ProcessStartKey: 0);
        var setup = new GuestTelemetryBatch(6, [], [FileRow(1, @"C:\Program Files\private-marker\a.dll")],
            [
                Key(2, @"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\private-marker"),
                Key(3, @"HKLM\SYSTEM\CurrentControlSet\Services\private-marker"),
                Key(4, @"HKLM\Software\Schedule\TaskCache\private-marker"),
                Key(5, @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"),
                Key(6, @"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon"),
            ], []);
        observations.Observe(setup);
        observations.Observe(setup);
        for (int i = 7; i < 94; i++)
        {
            observations.Observe(new(i, [], [FileRow(i, i % 2 == 0 ? @"C:\Temp\a" : @"C:\Windows\b")], [], []));
        }

        string root = Directory.CreateTempSubdirectory().FullName;
        try
        {
            string path = Path.Combine(root, "history.db");
            using (var db = new SandboxTelemetryDatabase("history", "history", path, NullLogger.Instance))
            {
                db.SaveDetectionSessionState(new(Checkpoint: observations.CaptureCheckpoint()));
            }

            using var reopened = new SandboxTelemetryDatabase("history", "history", path, NullLogger.Instance);
            var saved = Assert.IsType<ObservationCheckpoint>(reopened.LoadDetectionSessionState(1)?.Checkpoint);
            var resumed = new DecisionEvidence();
            resumed.RestoreCheckpoint(saved, resumed: true, cursor: 93);
            string text = resumed.Render();
            Assert.Contains("Program Files binary writes>=1 uninstall value sets>=1", text, StringComparison.Ordinal);
            Assert.Contains("autorun/service/task/winlogon/unclassified)=1/1/1/1/0", text, StringComparison.Ordinal);
            Assert.Contains("actor_links_reset=1", text, StringComparison.Ordinal);
            Assert.DoesNotContain("private-marker", text, StringComparison.Ordinal);
            Assert.DoesNotContain("image_hint=", text, StringComparison.Ordinal);

            var older = new DecisionEvidence();
            older.RestoreCheckpoint(saved with { Workflows = null }, resumed: true);
            Assert.Contains("unclassified)=0/0/0/0/4", older.Render(), StringComparison.Ordinal);

            var invalid = new DecisionEvidence();
            invalid.RestoreCheckpoint(saved with { Workflows = new(0, 0, long.MaxValue, 1, 0, 0) }, resumed: true);
            Assert.Contains("loss_reported=1", invalid.Render(), StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }
}
