using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class LaunchStaticEvidenceTests : IAsyncDisposable
{
    private const int PeOffset = 128;
    private const int OptionalOffset = PeOffset + 24;
    private readonly string _root = Directory.CreateTempSubdirectory("SandvisorStatic-").FullName;

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PeDeclarationsSurviveLocalIpcWithoutPublishingNamesOrAssumingExecution(bool plus)
    {
        LaunchFileEvidence file = await InspectAsync("private-note.pdf", PeHeaders(plus));
        Assert.Equal(plus ? LaunchImageKind.PeX64 : LaunchImageKind.PeX86, file.ImageKind);
        Assert.Equal(new LaunchPeLayout(2, 1, plus ? 1 : 0, plus, plus, plus ? null : true), file.StaticEvidence?.Pe);
        var analysis = new DetectionAnalysisResponse("fixture", 1, 1, true, false, 100, 100, 0,
            DetectionVerdict.Safe, 100, false, null, 0, [], [], [], [], [], "fixture", true, LaunchFile: file);
        var contract = SandvisorIpcJsonContext.Default.DetectionAnalysisResponse;
        byte[] message = JsonSerializer.SerializeToUtf8Bytes(analysis, contract);
        LaunchFileEvidence restored = Assert.IsType<LaunchFileEvidence>(JsonSerializer.Deserialize(message, contract)?.LaunchFile);
        string prompt = ModelProtocolClients.DescribeLaunch(restored);
        Assert.Contains("suffix_hint=Pdf header_hint=Pe scope=SectionTable", prompt, StringComparison.Ordinal);
        Assert.Contains(plus ? "clr_directory=1 entry_in_executable_section=?" :
            "clr_directory=0 entry_in_executable_section=1", prompt, StringComparison.Ordinal);
        Assert.Contains("execution_identity=unconfirmed", prompt, StringComparison.Ordinal);
        AssertPrivate(prompt, file);
    }

    [Fact]
    public async Task OversizedTruncatedAndInconsistentTablesPublishNoPartialPeSummary()
    {
        byte[] oversized = PeHeaders(plus: true);
        BinaryPrimitives.WriteUInt16LittleEndian(oversized.AsSpan(PeOffset + 6), ushort.MaxValue);
        byte[] badSection = PeHeaders(plus: true);
        BinaryPrimitives.WriteUInt32LittleEndian(badSection.AsSpan(OptionalOffset + 240 + 40 + 20), uint.MaxValue);
        byte[] badDirectories = PeHeaders(plus: false);
        BinaryPrimitives.WriteUInt32LittleEndian(badDirectories.AsSpan(OptionalOffset + 92), uint.MaxValue);
        await CheckAsync(oversized, LaunchInspectionStatus.LimitExceeded);
        await CheckAsync(badSection, LaunchInspectionStatus.Unsupported);
        await CheckAsync(badDirectories, LaunchInspectionStatus.Unsupported);
        await CheckAsync(PeHeaders(plus: false)[..(OptionalOffset + 4)], LaunchInspectionStatus.Incomplete);

        async Task CheckAsync(byte[] data, LaunchInspectionStatus expected)
        {
            LaunchFileEvidence file = await InspectAsync("private-file.exe", data);
            Assert.Equal(expected, file.StaticEvidence?.Status);
            Assert.Null(file.StaticEvidence?.Pe);
            string prompt = ModelProtocolClients.DescribeLaunch(file);
            Assert.DoesNotContain("declared_sections=", prompt, StringComparison.Ordinal);
            AssertPrivate(prompt, file);
        }
    }

    [Fact]
    public async Task StaticPowerShellTermsFollowOnlyTheObservedCopyAndStaySeparateFromAmsi()
    {
        const string Source = """
            # Start-Process private-tool
            $note = 'Invoke-WebRequest private-site'
            Get-Content private-report | Set-Content private-copy
            """;
        byte[] content = [.. Encoding.Unicode.Preamble, .. Encoding.Unicode.GetBytes(Source)];
        LaunchFileEvidence file = await InspectAsync("private-note.Ps1", content);
        string metadata = ModelProtocolClients.DescribeLaunch(file);
        Assert.Contains("literal_terms_only content_read=1 content_write=1 web_request=0 process_start=0 archive=0",
            metadata, StringComparison.Ordinal);
        Assert.DoesNotContain("Get-Content", metadata, StringComparison.OrdinalIgnoreCase);
        AssertPrivate(metadata, file);

        string reader = Prepare("Read");
        Assert.Contains(metadata, reader, StringComparison.Ordinal);
        Assert.DoesNotContain("AMSI p", reader, StringComparison.Ordinal);
        AssertPrivate(reader, file);
        string replaced = Prepare("Modified");
        Assert.Contains("launch_access=Changed", replaced, StringComparison.Ordinal);
        Assert.DoesNotContain("host_static", replaced, StringComparison.Ordinal);

        string Prepare(string action)
        {
            const string Destination = @"C:\Drop\private-note.ps1";
            DateTimeOffset delivery = DateTimeOffset.UnixEpoch.AddDays(20000);
            Guid runtime = Guid.NewGuid();
            var clients = new ModelProtocolClients();
            var pipeline = new SandboxDetectionPipeline("fixture", "fixture", null, new RulePackManager(_root),
                new ModelVaultStore(_root, clients), clients, new NeroReportEngine(clients));
            pipeline.RecordLaunchDelivery(runtime, 1, runtime,
                new(Destination, file.SizeBytes, delivery.UtcDateTime, file.Sha256, file, runtime, delivery));
            var editor = new TelemetryProcessRecord(405, 0, "private-editor.exe", null, Destination,
                delivery.AddMinutes(-1), ProcessStartKey: 451);
            var access = new TelemetryFileEvent(10, delivery.AddSeconds(2), action, Destination,
                editor.ImageName, editor.ProcessId, file.SizeBytes, ProcessStartKey: editor.ProcessStartKey);
            DetectionBatchOutput output = pipeline.EvaluateGuestBatch(new(10, [editor], [access], [], []));
            return Assert.IsType<AsyncDecisionDispatchPlan>(output.AsyncDecisionPlan).ZeroGuestStringPrompt;
        }
    }

    [Fact]
    public async Task NonPowerShellUnsupportedIncompleteAndOversizedSourcesCannotPublishPartialTerms()
    {
        byte[] prefix = "Get-Content private-report"u8.ToArray();
        await CheckAsync(".js", prefix, LaunchInspectionStatus.HeaderOnly);
        await CheckAsync(".ps1", [.. prefix, .. "\n'private-note"u8], LaunchInspectionStatus.Incomplete);
        await CheckAsync(".ps1", [.. prefix, .. new byte[ScriptArtifact.MaxBytes]], LaunchInspectionStatus.Unsupported);
        await CheckAsync(".ps1", [.. prefix, .. Encoding.UTF8.GetBytes(new string(' ', ScriptArtifact.MaxBytes))],
            LaunchInspectionStatus.LimitExceeded);

        async Task CheckAsync(string suffix, byte[] data, LaunchInspectionStatus expected)
        {
            LaunchFileEvidence file = await InspectAsync("private-note" + suffix, data);
            Assert.Equal(expected, file.StaticEvidence?.Status);
            Assert.Null(file.StaticEvidence?.Script);
            string prompt = ModelProtocolClients.DescribeLaunch(file);
            Assert.DoesNotContain("literal_terms_only", prompt, StringComparison.Ordinal);
            AssertPrivate(prompt, file);
        }
    }

    [Fact]
    public async Task NonPeMarkersAreIndependentOfSuffixAndDoNotExposeContent()
    {
        byte[] compound = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, .. "private-body"u8];
        await CheckAsync("private-note.doc", compound, "LegacyOffice header_hint=CompoundFile");
        await CheckAsync("private-note.msi", compound, "InstallerDatabase header_hint=CompoundFile");
        await CheckAsync("private-note.docm", "PK\x03\x04private-body"u8.ToArray(), "OfficeMacroEnabled header_hint=Zip");
        await CheckAsync("private-note.ps1", "%PDF-1.7\nprivate-body"u8.ToArray(), "PowerShell header_hint=Pdf");
        await CheckAsync("private-note.rtf", @"{\rtf1 private-body}"u8.ToArray(), "RichText header_hint=RichText");

        async Task CheckAsync(string path, byte[] data, string expected)
        {
            LaunchFileEvidence file = await InspectAsync(path, data);
            Assert.Equal(LaunchImageKind.Unknown, file.ImageKind);
            string prompt = ModelProtocolClients.DescribeLaunch(file);
            Assert.Contains("suffix_hint=" + expected + " scope=HeaderOnly", prompt, StringComparison.Ordinal);
            Assert.DoesNotContain("guest_metadata", prompt, StringComparison.Ordinal);
            AssertPrivate(prompt, file);
        }
    }

    public ValueTask DisposeAsync()
    {
        Directory.Delete(_root, recursive: true);
        return ValueTask.CompletedTask;
    }

    private async Task<LaunchFileEvidence> InspectAsync(string leaf, byte[] bytes)
    {
        string path = Path.Combine(_root, leaf);
        await File.WriteAllBytesAsync(path, bytes, TestContext.Current.CancellationToken);
        using FileStream stream = File.OpenRead(path);
        string digest = Convert.ToHexStringLower(SHA256.HashData(bytes));
        return Assert.IsType<LaunchFileEvidence>(
            LaunchFileInspector.Inspect(stream.SafeFileHandle, path, bytes.Length, digest));
    }

    private static void AssertPrivate(string prompt, LaunchFileEvidence file)
    {
        Assert.DoesNotContain("private-", prompt, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(file.Sha256, prompt, StringComparison.OrdinalIgnoreCase);
        Assert.InRange(Encoding.UTF8.GetByteCount(prompt), 1, JuliusScoringEngine.MaxDecisionPromptUtf8Bytes);
    }

    // Synthetic declarations only. No machine instructions, metadata streams or loadable payload.
    private static byte[] PeHeaders(bool plus)
    {
        byte[] bytes = new byte[1536];
        "MZ"u8.CopyTo(bytes);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(60), PeOffset);
        Span<byte> coff = bytes.AsSpan(PeOffset);
        "PE\0\0"u8.CopyTo(coff);
        BinaryPrimitives.WriteUInt16LittleEndian(coff[4..], plus ? (ushort)0x8664 : (ushort)0x14c);
        BinaryPrimitives.WriteUInt16LittleEndian(coff[6..], 2);
        ushort optionalBytes = plus ? (ushort)240 : (ushort)224;
        BinaryPrimitives.WriteUInt16LittleEndian(coff[20..], optionalBytes);
        BinaryPrimitives.WriteUInt16LittleEndian(coff[22..], plus ? (ushort)0x2002 : (ushort)2);
        Span<byte> optional = bytes.AsSpan(OptionalOffset);
        BinaryPrimitives.WriteUInt16LittleEndian(optional, plus ? (ushort)0x20b : (ushort)0x10b);
        BinaryPrimitives.WriteUInt32LittleEndian(optional[16..], plus ? 0u : 0x1000u);
        BinaryPrimitives.WriteUInt32LittleEndian(optional[56..], 0x3000);
        BinaryPrimitives.WriteUInt32LittleEndian(optional[60..], 512);
        BinaryPrimitives.WriteUInt32LittleEndian(optional[(plus ? 108 : 92)..], 16);
        if (plus)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(optional[224..], 0x2040);
            BinaryPrimitives.WriteUInt32LittleEndian(optional[228..], 72);
        }

        for (int i = 0; i < 2; i++)
        {
            Span<byte> section = optional[(optionalBytes + 40 * i)..];
            "private-"u8.CopyTo(section);
            BinaryPrimitives.WriteUInt32LittleEndian(section[8..], 512);
            BinaryPrimitives.WriteUInt32LittleEndian(section[12..], (uint)(0x1000 * (i + 1)));
            BinaryPrimitives.WriteUInt32LittleEndian(section[16..], 512);
            BinaryPrimitives.WriteUInt32LittleEndian(section[20..], (uint)(512 * (i + 1)));
            uint flags = i == 1 ? 0x40000000u : plus ? 0xe0000000u : 0x60000000u;
            BinaryPrimitives.WriteUInt32LittleEndian(section[36..], flags);
        }

        return bytes;
    }
}
