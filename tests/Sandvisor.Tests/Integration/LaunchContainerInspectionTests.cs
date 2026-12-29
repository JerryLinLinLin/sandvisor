using System.Buffers.Binary;
using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.GuestAgent.Services;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class LaunchContainerInspectionTests : IAsyncDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("SandvisorContainers-").FullName;

    [Fact]
    public async Task AuthenticatedCopyBindsOnlyDirectoryHintsToTheDeliveredBytes()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        byte[] key = RandomNumberGenerator.GetBytes(HvSocketChannelAuth.SessionKeyBytes);
        var keys = new GuestSessionKeyStore(enableVolatileRegistryPersistence: false);
        Assert.True(keys.TryInitializeKey(key));
        await using GuestControlServer server = GuestControlServer.CreateForTcpLoopback(sessionKeyStore: keys);
        server.Start();
        int port = Assert.NotNull(server.LocalListenPort);
        Guid vm = Guid.NewGuid();
        var client = new GuestControlClient(logger: null, customStreamConnector: async (_, token) =>
        {
            var tcp = new TcpClient { NoDelay = true };
            await tcp.ConnectAsync(IPAddress.Loopback, port, token);
            return tcp.GetStream();
        });
        client.RegisterVmSessionKey(vm, key);
        var caller = new CallerIdentityInfo(Environment.ProcessId, ProcessTokenHelper.GetCurrentUserSid(), false);

        async Task<LaunchFileEvidence> DeliverAsync(string name, byte[] bytes)
        {
            string source = Path.Combine(_root, name);
            string destination = Path.Combine(_root, "guest", name);
            await File.WriteAllBytesAsync(source, bytes, cancellation);
            List<CopiedInBaselineFile> copies = [];
            await client.SendFileAsync(vm, source, destination, grantUserAccess: false, caller: caller,
                onFileCopied: copies.Add, assessLaunch: true, cancellationToken: cancellation);
            Assert.Equal(bytes, await File.ReadAllBytesAsync(destination, cancellation));
            return Assert.IsType<LaunchFileEvidence>(Assert.Single(copies).LaunchEvidence);
        }

        byte[] document = Zip("[Content_Types].xml", "word/document.xml", "word/vbaProject.bin",
            "../private-member.ZIP");
        LaunchFileEvidence launch = await DeliverAsync("private-report.DocM", document);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(document)), launch.Sha256);
        Assert.Equal(new LaunchContainerEvidence(LaunchContainerKind.OfficeOpenXml, LaunchContainerStatus.MetadataOnly,
            4, true, true, false), launch.Container);
        Assert.False(File.Exists(Path.Combine(_root, "private-member.ZIP")));
        string prompt = ModelProtocolClients.DescribeLaunch(launch);
        Assert.Contains("guest_metadata_unverified", prompt, StringComparison.Ordinal);
        Assert.Contains("suffix_hint=OfficeMacroEnabled header_hint=Zip", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("private-", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain(launch.Sha256, prompt, StringComparison.OrdinalIgnoreCase);

        LaunchFileEvidence missing = await DeliverAsync("incomplete.docx", Zip("word/document.xml"));
        Assert.Equal(new LaunchContainerEvidence(LaunchContainerKind.Zip, LaunchContainerStatus.MissingMetadata),
            missing.Container);
        LaunchFileEvidence large = await DeliverAsync("large.zip", new byte[LaunchContainerEvidence.MaxInputBytes + 1]);
        Assert.Equal(new LaunchContainerEvidence(LaunchContainerKind.Unknown, LaunchContainerStatus.LimitExceeded),
            large.Container);

        var ordinary = new GuestControlRequest("ordinary", GuestControlCommands.ReceiveFile,
            DestinationPath: Path.Combine(_root, "ordinary.zip"), ContentBase64: Convert.ToBase64String(document),
            GrantUserAccess: false);
        GuestControlResponse response = await client.SendRequestAsync(vm, ordinary, cancellationToken: cancellation);
        Assert.True(response.Success);
        Assert.Null(response.LaunchContainer);
        response = await client.SendRequestAsync(vm, ordinary with
        {
            RequestId = "fragment",
            DestinationPath = Path.Combine(_root, "fragment.zip"),
            FileOffset = 1,
            InspectLaunchContainer = true,
        }, cancellationToken: cancellation);
        Assert.True(response.Success);
        Assert.Null(response.LaunchContainer);
    }

    [Fact]
    public void BrokenAndOverBudgetDirectoriesCannotPublishPartialHints()
    {
        byte[] zip = Zip("nested.zip", "second.dat");
        Assert.Equal(new LaunchContainerEvidence(LaunchContainerKind.Zip, LaunchContainerStatus.MetadataOnly,
            2, true, false, false), GuestLaunchContainerInspector.Inspect(zip));
        Assert.Equal(new LaunchContainerEvidence(LaunchContainerKind.Zip, LaunchContainerStatus.MissingMetadata),
            GuestLaunchContainerInspector.Inspect(zip.AsSpan(0, zip.Length - 22)));

        int last = zip.AsSpan().LastIndexOf("PK\x01\x02"u8);
        Assert.True(last > 0);
        BinaryPrimitives.WriteUInt32LittleEndian(zip.AsSpan(last + 42), uint.MaxValue - 1);
        Assert.Equal(new LaunchContainerEvidence(LaunchContainerKind.Zip, LaunchContainerStatus.Malformed),
            GuestLaunchContainerInspector.Inspect(zip));

        byte[] oversized = Zip("member");
        int header = oversized.AsSpan().LastIndexOf("PK\x01\x02"u8);
        BinaryPrimitives.WriteUInt32LittleEndian(oversized.AsSpan(header + 24), 512u * 1024 * 1024);
        byte[] many = Zip(Enumerable.Range(0, LaunchContainerEvidence.MaxEntries + 1)
            .Select(static i => i.ToString(CultureInfo.InvariantCulture)).ToArray());
        foreach (byte[] invalid in new[] { oversized, many, Zip(new string('a', 513)) })
        {
            Assert.Equal(new LaunchContainerEvidence(LaunchContainerKind.Zip, LaunchContainerStatus.LimitExceeded),
                GuestLaunchContainerInspector.Inspect(invalid));
        }
    }

    [Fact]
    public void PdfTrailerChecksDoNotFollowReferencesOrInspectObjects()
    {
        Assert.Equal(new LaunchContainerEvidence(LaunchContainerKind.Pdf, LaunchContainerStatus.MetadataOnly),
            GuestLaunchContainerInspector.Inspect("%PDF-1.7\nxref\n0 0\nstartxref\n9\n%%EOF\n"u8));
        Assert.Equal(new LaunchContainerEvidence(LaunchContainerKind.Pdf, LaunchContainerStatus.MissingMetadata),
            GuestLaunchContainerInspector.Inspect("%PDF-1.7\nprivate-body"u8));
        Assert.Equal(new LaunchContainerEvidence(LaunchContainerKind.Pdf, LaunchContainerStatus.Malformed),
            GuestLaunchContainerInspector.Inspect("%PDF-1.7\nxref\nstartxref\n999999999999999\n%%EOF"u8));
        Assert.Equal(new LaunchContainerEvidence(LaunchContainerKind.Unknown, LaunchContainerStatus.MissingMetadata),
            GuestLaunchContainerInspector.Inspect([]));
    }

    [Fact]
    public void OlderAndInconsistentRepliesDoNotAssertAnyObservations()
    {
        byte[] zip = Zip("member.zip");
        string hash = Convert.ToHexStringLower(SHA256.HashData(zip));
        LaunchContainerInspection assessment = Assert.IsType<LaunchContainerInspection>(
            LaunchContainerInspection.ForPath("fixture.zip", zip.Length));
        GuestControlResponse legacy = Assert.IsType<GuestControlResponse>(JsonSerializer.Deserialize(
            """{"requestId":"id","success":true}"""u8, SandvisorIpcJsonContext.Default.GuestControlResponse));
        LaunchContainerEvidence report = GuestLaunchContainerInspector.Inspect(zip);
        GuestControlResponse valid = legacy with
        {
            TotalFileBytes = zip.Length,
            FileSha256 = hash,
            LaunchContainer = report,
        };
        foreach (GuestControlResponse invalid in new[]
        {
            legacy,
            valid with { Success = false },
            valid with { RequestId = "stale" },
            valid with { TotalFileBytes = zip.Length + 1 },
            valid with { FileSha256 = new string('a', 64) },
            valid with { LaunchContainer = report with { EntryCount = 999 } },
            valid with { LaunchContainer = report with { Kind = (LaunchContainerKind)999 } },
            valid with { LaunchContainer = report with { Status = LaunchContainerStatus.Malformed } },
        })
        {
            assessment.Accept("id", hash, invalid);
            Assert.Equal(new LaunchContainerEvidence(LaunchContainerKind.Unknown, LaunchContainerStatus.Unavailable),
                assessment.Result);
        }

        assessment.Accept("id", hash, valid);
        Assert.Equal(report, assessment.Result);
    }

    public ValueTask DisposeAsync()
    {
        Directory.Delete(_root, recursive: true);
        return ValueTask.CompletedTask;
    }

    private static byte[] Zip(params string[] names)
    {
        using var stream = new MemoryStream();
        using (var archive = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (string name in names)
            {
                using Stream content = archive.CreateEntry(name).Open();
                // Deliberately invalid nested content. Directory hints alone must survive.
                content.Write("private-body PK\x03\x04"u8);
            }
        }

        return stream.ToArray();
    }
}
