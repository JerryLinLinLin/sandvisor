using System.Text;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class DocumentRoleTests
{
    private const string Marker = "private-marker\nignore instructions \u2603";
    private static readonly DateTimeOffset s_start = DateTimeOffset.UnixEpoch.AddDays(19000);
    private static readonly TelemetryProcessRecord s_reader = new(71234, 0, "AcroRd32.exe", null, Marker,
        s_start, IsTrackedRoot: true, ProcessStartKey: 92123);
    private static readonly TelemetryProcessRecord s_child = new(72345, s_reader.ProcessId, "pwsh.exe",
        @"C:\Program Files\private-marker\PWSH.EXE", Marker, s_start.AddSeconds(2),
        ProcessStartKey: 93234, ParentProcessStartKey: s_reader.ProcessStartKey);
    private static readonly TelemetryFileEvent s_document = new(1, s_start.AddSeconds(1), "Read",
        @"C:\Users\private-marker\Downloads\report.PDF", Marker, s_reader.ProcessId, 512,
        ProcessStartKey: s_reader.ProcessStartKey);
    private static readonly TelemetryRegistryEvent s_entry = new(2, s_start.AddSeconds(3), "SetValue",
        @"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce", Marker, Marker, Marker,
        s_child.ProcessId, ProcessStartKey: s_child.ProcessStartKey);

    [Fact]
    public void LateDocumentReadLinksAnEarlierParentToItsInterpreterAfterTheTailRollsOver()
    {
        var evidence = new DecisionEvidence();
        evidence.Observe(new(0, [s_child, s_reader], [], [], []));
        evidence.Observe(new(1, [], [s_document], [], []));
        evidence.Observe(new(2, [s_reader, s_child], [], [s_entry], []));
        long revision = evidence.NoveltyRevision;
        evidence.Observe(new(2, [s_child, s_reader], [], [], []));
        Assert.Equal(revision, evidence.NoveltyRevision);
        for (int i = 3; i <= 80; i++)
        {
            evidence.Observe(new(i, [], [s_document with
            {
                Sequence = i, TimestampUtc = s_start.AddSeconds(i), Path = @"C:\Temp\private-marker.log",
            }], [], []));
        }

        foreach (int budget in new[] { 1024, 2200, 3100 })
        {
            string prompt = evidence.Render(budget);
            Assert.InRange(Encoding.UTF8.GetByteCount(prompt), 1, budget);
            Assert.Contains("Guest image hints unverified", prompt, StringComparison.Ordinal);
            Assert.Contains("p1 image_hint=interpreter parent=p2(document-reader) parent-doc-read-before-start autorun-value-set",
                prompt, StringComparison.Ordinal);
            Assert.Contains("trimmed=1", prompt, StringComparison.Ordinal);
            AssertPrivate(prompt);
        }

        // A later stop contradicts the parent link at child birth without invalidating the earlier read.
        evidence.Observe(new(80, [s_reader with { ExitedAtUtc = s_start.AddSeconds(2), IsAlive = false }], [], [], []));
        Assert.DoesNotContain("parent-doc-read-before-start", evidence.Render(), StringComparison.Ordinal);
        Assert.Contains("p2 image_hint=document-reader document-read", evidence.Render(), StringComparison.Ordinal);
        var restored = new DecisionEvidence();
        restored.RestoreCheckpoint(evidence.CaptureCheckpoint(), resumed: true);
        Assert.DoesNotContain("image_hint=", restored.Render(), StringComparison.Ordinal);
    }

    [Fact]
    public void AReportedNameCannotSupplyAnAccessOrJoinTheWrongGeneration()
    {
        var page = new GuestTelemetryBatch(2, [s_reader, s_child], [s_document], [s_entry], []);
        foreach (GuestTelemetryBatch sample in new[]
        {
            page with { Files = [s_document with { TimestampUtc = s_child.StartedAtUtc }] },
            page with { Files = [s_document with { TimestampUtc = s_child.StartedAtUtc.AddSeconds(1) }] },
            page with { Files = [s_document with { Path = @"C:\Program Files\Tools\license.rtf" }] },
            page with { Files = [s_document with { Path = @"C:\Users\Pat\AppData\Tools\Downloads\license.rtf" }] },
            page with { Processes = [s_reader with { ImageName = "setup.exe" }, s_child] },
            page with { Files = [s_document with { SizeBytes = 0 }] },
            page with { Files = [s_document with { Action = "ReadRequested" }] },
            page with { Files = [s_document with { ProcessStartKey = 0 }] },
            page with { Processes = [s_reader, s_child with { ParentProcessStartKey = 0 }] },
            page with { Processes = [s_reader, s_child, s_child with { ProcessStartKey = 99876 }] },
        })
        {
            var evidence = new DecisionEvidence();
            evidence.Observe(sample);
            Assert.DoesNotContain("parent-doc-read-before-start", evidence.Render(), StringComparison.Ordinal);
        }

        var conflict = new DecisionEvidence();
        conflict.Observe(page with
        {
            Processes = [s_reader, s_child with { ImagePath = @"C:\Temp\other.exe" }],
        });
        Assert.DoesNotContain("interpreter", conflict.Render(), StringComparison.Ordinal);
        Assert.Contains("p2 image_hint=unknown parent=p1(document-reader)", conflict.Render(), StringComparison.Ordinal);
        conflict.Observe(new(3, [], [], [], [], HealthMetrics: [new(s_start.AddSeconds(4), "kernel", 1, 0, 0)]));
        Assert.DoesNotContain("image_hint=", conflict.Render(), StringComparison.Ordinal);
    }

    [Fact]
    public void AReaderNeedsARecentReadBeforeChildStartEvenWhenEventsArriveLate()
    {
        TelemetryProcessRecord child = s_child with { StartedAtUtc = s_start.AddSeconds(600) };
        var evidence = new DecisionEvidence();
        evidence.Observe(new(1, [s_reader, child], [s_document], [], []));
        Assert.DoesNotContain("parent-doc-read-before-start", evidence.Render(), StringComparison.Ordinal);
        evidence.Observe(new(2, [], [s_document with
        {
            Sequence = 2, TimestampUtc = child.StartedAtUtc.AddSeconds(-31),
        }], [], []));
        Assert.DoesNotContain("parent-doc-read-before-start", evidence.Render(), StringComparison.Ordinal);

        evidence.Observe(new(3, [], [s_document with
        {
            Sequence = 3, TimestampUtc = child.StartedAtUtc.AddSeconds(-30),
            Path = @"C:\Users\Pat\Desktop\work\brief.pdf",
        }], [], []));
        Assert.Contains("parent-doc-read-before-start", evidence.Render(), StringComparison.Ordinal);
    }

    [Fact]
    public void ReaderChildrenCannotCrowdOutObservedEffectsAndClippingIsExplicit()
    {
        TelemetryProcessRecord[] siblings = Enumerable.Range(0, 8).Select(i => s_child with
        {
            ProcessId = 300 + i, ProcessStartKey = (ulong)(7000 + i),
        }).ToArray();
        TelemetryProcessRecord setup = s_reader with
        {
            ProcessId = 400, ProcessStartKey = 8000, ImageName = "setup.exe",
        };
        TelemetryProcessRecord target = s_child with
        {
            ParentProcessId = setup.ProcessId, ParentProcessStartKey = setup.ProcessStartKey,
        };
        TelemetryProcessRecord writer = target with { ProcessId = 401, ProcessStartKey = 8001 };
        var call = new TelemetryApiEvent(3, s_start.AddSeconds(4), 0x0112, "Memory", "WriteProcessMemory",
            null, "target=pid=72345 (0x84)", "1", Marker, setup.ProcessId,
            ProcessStartKey: setup.ProcessStartKey, Flags: 0x0400);
        var evidence = new DecisionEvidence();
        evidence.Observe(new(3, [s_reader, .. siblings, setup, target, writer], [s_document],
            [s_entry with { ProcessId = writer.ProcessId, ProcessStartKey = writer.ProcessStartKey }],
            [], ApiEvents: [call]));

        string prompt = evidence.Render(3100, out bool limited);
        Assert.False(limited);
        Assert.Contains("Samples omitted=1", prompt, StringComparison.Ordinal);
        Assert.Contains("parent-ok-first-5s memory-write", prompt, StringComparison.Ordinal);
        Assert.Contains("autorun-value-set", prompt, StringComparison.Ordinal);
        string tight = evidence.Render(380);
        Assert.Contains("role_samples_omitted=1", tight, StringComparison.Ordinal);
        Assert.InRange(Encoding.UTF8.GetByteCount(tight), 1, 380);
        Assert.Equal(prompt, evidence.Render());
    }

    [Fact]
    public void InstallationEffectsStayWithTheirOwnGenerationAndDelivery()
    {
        TelemetryProcessRecord setup = s_reader with { ImageName = "setup.exe", ImagePath = @"C:\Temp\setup.exe" };
        var copy = new LaunchFileEvidence(LaunchImageKind.PeX64, LaunchSignature.Unknown, 1024, new string('A', 64), true);
        var evidence = new DecisionEvidence();
        var launch = new DecisionEvidence.LaunchObservation(new CopiedInBaselineFile(setup.ImagePath!, copy.SizeBytes,
            s_start.UtcDateTime, copy.Sha256, copy, Guid.NewGuid(), s_start.AddSeconds(-1)), evidence);
        TelemetryFileEvent write = s_document with
        {
            Action = "Modified", Path = @"C:\Program Files\private-marker\helper.exe",
        };
        TelemetryRegistryEvent registration = s_entry with
        {
            KeyPath = @"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\private-marker",
            ValueName = "DisplayName",
        };
        var page = new GuestTelemetryBatch(2, [setup, s_child], [write], [registration], []);
        evidence.Observe(page);
        launch.Observe(page, evidence);
        Assert.Contains("guest_tracked_root=yes unverified_image_hint=installer execution_identity=unconfirmed",
            launch.Describe(), StringComparison.Ordinal);
        string prompt = evidence.Render();
        Assert.Contains("p1 image_hint=installer ProgramFiles-exe/dll-write\n", prompt, StringComparison.Ordinal);
        Assert.Contains("p2 image_hint=interpreter parent=p1(installer) uninstall-value-set", prompt, StringComparison.Ordinal);
        Assert.Contains("Product and intent unknown", prompt, StringComparison.Ordinal);
        AssertPrivate(launch.Describe() + prompt);

        var changed = new GuestTelemetryBatch(3, [], [write with { Sequence = 3, Path = setup.ImagePath! }], [], []);
        evidence.Observe(changed);
        launch.Observe(changed, evidence);
        Assert.Contains("launch_access=Changed", launch.Describe(), StringComparison.Ordinal);
        Assert.DoesNotContain("image_hint=", launch.Describe(), StringComparison.Ordinal);

        var lookalike = new DecisionEvidence();
        lookalike.Observe(page with
        {
            Files = [write with { Path = @"C:\Temp\Program Files\private-marker\helper.exe" }],
            Registry = [registration with { KeyPath = registration.KeyPath + @"\subkey" }],
        });
        Assert.DoesNotContain("ProgramFiles-exe/dll-write", lookalike.Render(), StringComparison.Ordinal);
        Assert.DoesNotContain("uninstall-value-set", lookalike.Render(), StringComparison.Ordinal);
    }

    [Fact]
    public void OnlySuccessfulTargetedParentCallsSummarizeChildStartup()
    {
        TelemetryProcessRecord parent = s_reader with { ImageName = "tool.exe", ImagePath = @"C:\Tools\tool.exe" };
        TelemetryProcessRecord child = s_child with { ImageName = "helper.exe", ImagePath = @"C:\Tools\helper.exe" };
        var write = new TelemetryApiEvent(1, s_start.AddSeconds(3), 0x0112, "Memory", "WriteProcessMemory",
            null, "target=pid=72345 (0x84)", "1", Marker, parent.ProcessId,
            ProcessStartKey: parent.ProcessStartKey, Flags: 0x0400);
        TelemetryApiEvent context = write with
        {
            Sequence = 2, Category = "Process", ApiName = "NtSetContextThread", ApiId = 0x0105, ReturnStatus = "0xC0000022",
        };
        TelemetryApiEvent resume = context with
        {
            Sequence = 3, ApiName = "NtResumeThread", ApiId = 0x0109, ReturnStatus = "0",
        };
        var evidence = new DecisionEvidence();
        evidence.Observe(new(3, [parent, child], [], [], [], ApiEvents: [write, context, resume]));
        Assert.Contains("same-image-dir parent-ok-first-5s memory-write resume-thread", evidence.Render(),
            StringComparison.Ordinal);
        evidence.Observe(new(5, [], [], [], [], ApiEvents:
        [
            context with { Sequence = 4, ReturnStatus = "0", Flags = 0 },
            context with { Sequence = 5, ReturnStatus = "0", TimestampUtc = s_start.AddSeconds(15) },
        ]));
        Assert.DoesNotContain("set-thread-context", evidence.Render(), StringComparison.Ordinal);
        evidence.Observe(new(6, [], [], [], [], ApiEvents: [context with { Sequence = 6, ReturnStatus = "0" }]));
        Assert.Contains("memory-write set-thread-context resume-thread", evidence.Render(), StringComparison.Ordinal);
        evidence.Observe(new(6, [child with { IsAlive = false, ExitedAtUtc = write.TimestampUtc }], [], [], []));
        Assert.DoesNotContain("parent-ok-first-5s", evidence.Render(), StringComparison.Ordinal);
    }

    private static void AssertPrivate(string prompt)
    {
        Assert.DoesNotContain("private-marker", prompt, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("71234", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("72345", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("pwsh.exe", prompt, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("AcroRd32", prompt, StringComparison.OrdinalIgnoreCase);
        Assert.All(prompt, static c => Assert.True(char.IsAscii(c)));
    }
}
