using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Service.Orchestration;
using Sandvisor.Tests.Helpers;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class Plan9ProtocolIntegrationTests : IAsyncDisposable
{
    private sealed class LoopbackPlan9Session : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _serverCts;
        private readonly Task _serverTask;
        private readonly TcpClient _clientTcp;

        private LoopbackPlan9Session(
            TcpListener listener,
            CancellationTokenSource serverCts,
            Task serverTask,
            TcpClient clientTcp,
            Plan9Client client)
        {
            _listener = listener;
            _serverCts = serverCts;
            _serverTask = serverTask;
            _clientTcp = clientTcp;
            Client = client;
        }

        public Plan9Client Client { get; }

        public static async Task<LoopbackPlan9Session> StartAsync(
            string rootDirectory,
            bool readOnly,
            string? expectedShareName,
            CancellationToken cancellationToken)
        {
            var server = new Plan9LocalServer(rootDirectory, readOnly, expectedShareName);
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();

            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var serverCts = new CancellationTokenSource();

            Task serverTask = Task.Run(
                async () =>
                {
                    try
                    {
                        using TcpClient accepted = await listener.AcceptTcpClientAsync(serverCts.Token)
                            .ConfigureAwait(false);
                        accepted.NoDelay = true;
                        using NetworkStream serverStream = accepted.GetStream();
                        await server.ServeAsync(serverStream, serverCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        // Expected when test shuts down server.
                    }
                    catch (IOException)
                    {
                        // Expected when client closes TCP connection during teardown.
                    }
                    catch (SocketException)
                    {
                        // Expected when listener stops during teardown.
                    }
                    catch (ObjectDisposedException)
                    {
                        // Expected when listener is disposed.
                    }
                },
                CancellationToken.None);

            var clientTcp = new TcpClient { NoDelay = true };
            try
            {
                await clientTcp.ConnectAsync(IPAddress.Loopback, port, cancellationToken).ConfigureAwait(false);
                var client = new Plan9Client(clientTcp.GetStream(), leaveOpen: false);
                return new LoopbackPlan9Session(listener, serverCts, serverTask, clientTcp, client);
            }
            catch
            {
                clientTcp.Dispose();
                await serverCts.CancelAsync().ConfigureAwait(false);
                listener.Stop();
                listener.Dispose();
                serverCts.Dispose();
                throw;
            }
        }

        public async ValueTask DisposeAsync()
        {
            await Client.DisposeAsync().ConfigureAwait(false);
            _clientTcp.Dispose();
            await _serverCts.CancelAsync().ConfigureAwait(false);
            _listener.Stop();

            try
            {
                await _serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                // Best-effort wait on loopback server exit.
            }

            _listener.Dispose();
            _serverCts.Dispose();
        }
    }

    private const uint NegotiatedMSize = 65536;
    private const uint V9FsMagic = 0x01021997u;

    private readonly string _tempRoot;

    public Plan9ProtocolIntegrationTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorPlan9Tests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    [Fact]
    public async Task ReadWriteSessionRoundTripsFullPlan9LifecycleOverTcp()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string shareRoot = Path.Combine(_tempRoot, "rw-share");
        Directory.CreateDirectory(shareRoot);

        await using LoopbackPlan9Session session = await LoopbackPlan9Session.StartAsync(
            shareRoot,
            readOnly: false,
            expectedShareName: "workspace",
            ct);

        Plan9Client client = session.Client;

        P9VersionResult version = await client.NegotiateVersionAsync(NegotiatedMSize, Plan9Protocol.ProtocolVersion, ct);
        Assert.Equal(Plan9Protocol.ProtocolVersion, version.Version);
        Assert.Equal(NegotiatedMSize, version.MSize);

        uint rootFid = await client.AttachAsync("workspace", nUname: 0, ct);

        // MkDir and Walk into the newly created directory.
        P9Qid subDirQid = await client.MkDirAsync(rootFid, "sub", P9FileMode.DefaultDirectoryPermissions, gid: 0, ct);
        Assert.True(subDirQid.IsDirectory);
        Assert.True(Directory.Exists(Path.Combine(shareRoot, "sub")));

        P9WalkResult subWalk = await client.WalkAsync(rootFid, ["sub"], ct);
        uint subDirFid = subWalk.NewFid;
        Assert.Single(subWalk.Qids);
        Assert.True(subWalk.Qids[0].IsDirectory);

        // Clone directory fid before Create because Tlcreate binds the fid to the created file.
        P9WalkResult createTargetWalk = await client.WalkAsync(subDirFid, [], ct);
        uint fileFid = createTargetWalk.NewFid;

        P9OpenResult created = await client.CreateAsync(
            fileFid,
            "payload.bin",
            P9OpenFlags.O_RDWR | P9OpenFlags.O_CREAT | P9OpenFlags.O_EXCL,
            P9FileMode.DefaultFilePermissions,
            gid: 0,
            ct);
        Assert.False(created.Qid.IsDirectory);
        Assert.True(created.IoUnit > 0);

        // Write a payload larger than NegotiatedMSize to exercise multi-chunk wire framing.
        byte[] payload = CreateDeterministicPayload(90_000);
        uint written = await client.WriteAsync(fileFid, 0, payload, ct);
        Assert.Equal((uint)payload.Length, written);

        await client.FsyncAsync(fileFid, dataSync: 0, ct);

        byte[] readBack = await client.ReadAsync(fileFid, 0, (uint)payload.Length, ct);
        Assert.Equal(payload, readBack);

        string hostPayloadPath = Path.Combine(shareRoot, "sub", "payload.bin");
        Assert.Equal(payload, await ReadSharedFileBytesAsync(hostPayloadPath, ct));

        // GetAttr and SetAttr (truncate) verification.
        P9StatAttr attrBefore = await client.GetAttrAsync(fileFid, P9GetattrMask.All, ct);
        Assert.False(attrBefore.IsDirectory);
        Assert.Equal((ulong)payload.Length, attrBefore.Size);

        const ulong TruncatedSize = 512;
        await client.SetAttrAsync(
            fileFid,
            new P9SetAttrRequest(Valid: P9SetattrMask.Size, Size: TruncatedSize),
            ct);

        P9StatAttr attrAfter = await client.GetAttrAsync(fileFid, P9GetattrMask.Basic, ct);
        Assert.Equal(TruncatedSize, attrAfter.Size);

        byte[] truncatedBytes = await client.ReadAsync(fileFid, 0, 2048, ct);
        Assert.Equal(payload.AsSpan(0, (int)TruncatedSize).ToArray(), truncatedBytes);

        await client.ClunkAsync(fileFid, ct);

        // Populate multiple files in "sub" and verify paginated ReadDir with a small count buffer.
        const int ExtraFileCount = 10;
        var expectedNames = new HashSet<string>(StringComparer.Ordinal) { ".", "..", "payload.bin" };
        for (int i = 0; i < ExtraFileCount; i++)
        {
            string entryName = $"entry-{i:D2}.txt";
            expectedNames.Add(entryName);
            await File.WriteAllTextAsync(Path.Combine(shareRoot, "sub", entryName), entryName, ct);
        }

        P9WalkResult dirReadWalk = await client.WalkAsync(subDirFid, [], ct);
        uint openDirFid = dirReadWalk.NewFid;
        _ = await client.OpenAsync(openDirFid, P9OpenFlags.O_RDONLY | P9OpenFlags.O_DIRECTORY, ct);

        var discoveredNames = new List<string>();
        ulong dirOffset = 0;
        int pageCount = 0;
        while (true)
        {
            IReadOnlyList<P9DirEntry> page = await client.ReadDirAsync(openDirFid, dirOffset, count: 140, ct);
            if (page.Count == 0)
            {
                break;
            }

            pageCount++;
            foreach (P9DirEntry entry in page)
            {
                discoveredNames.Add(entry.Name);
            }

            dirOffset = page[^1].Offset;
        }

        Assert.True(pageCount >= 3, $"Expected paginated ReadDir across >= 3 pages, got {pageCount}.");
        Assert.Equal(expectedNames.Count, discoveredNames.Count);
        Assert.Equal(expectedNames, new HashSet<string>(discoveredNames, StringComparer.Ordinal));
        await client.ClunkAsync(openDirFid, ct);

        // RenameAt across directories (sub/payload.bin -> renamed.bin at root).
        await client.RenameAtAsync(subDirFid, "payload.bin", rootFid, "renamed.bin", ct);
        Assert.False(File.Exists(hostPayloadPath));
        Assert.True(File.Exists(Path.Combine(shareRoot, "renamed.bin")));

        P9Exception missingOld = await Assert.ThrowsAsync<P9Exception>(
            () => client.WalkAsync(subDirFid, ["payload.bin"], ct));
        Assert.Equal(P9Errno.ENOENT, missingOld.ErrorCode);

        P9WalkResult renamedWalk = await client.WalkAsync(rootFid, ["renamed.bin"], ct);
        _ = await client.OpenAsync(renamedWalk.NewFid, P9OpenFlags.O_RDONLY, ct);
        byte[] renamedBytes = await client.ReadAsync(renamedWalk.NewFid, 0, 1024, ct);
        Assert.Equal(truncatedBytes, renamedBytes);
        await client.ClunkAsync(renamedWalk.NewFid, ct);

        // StatFs reports real host capacity and V9FS magic.
        P9StatFs statFs = await client.StatFsAsync(rootFid, ct);
        Assert.Equal(V9FsMagic, statFs.Type);
        Assert.True(statFs.BlockSize > 0);
        Assert.True(statFs.Blocks > 0);
        Assert.Equal(255u, statFs.NameLen);

        // UnlinkAt removes files and then the empty directory with AT_REMOVEDIR.
        await client.UnlinkAtAsync(rootFid, "renamed.bin", flags: 0, ct);
        for (int i = 0; i < ExtraFileCount; i++)
        {
            await client.UnlinkAtAsync(subDirFid, $"entry-{i:D2}.txt", flags: 0, ct);
        }

        await client.ClunkAsync(subDirFid, ct);
        await client.UnlinkAtAsync(rootFid, "sub", P9UnlinkFlags.AT_REMOVEDIR, ct);

        Assert.False(File.Exists(Path.Combine(shareRoot, "renamed.bin")));
        Assert.False(Directory.Exists(Path.Combine(shareRoot, "sub")));

        await client.ClunkAsync(rootFid, ct);
    }

    [Fact]
    public async Task ReadOnlyServerPermitsReadsAndRejectsAllMutationsWithErofs()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string shareRoot = Path.Combine(_tempRoot, "ro-share");
        string nestedDir = Path.Combine(shareRoot, "nested");
        Directory.CreateDirectory(nestedDir);

        string hostFilePath = Path.Combine(shareRoot, "readme.txt");
        const string OriginalContent = "Sandvisor host read-only share payload";
        byte[] originalBytes = Encoding.UTF8.GetBytes(OriginalContent);
        await File.WriteAllBytesAsync(hostFilePath, originalBytes, ct);

        await using LoopbackPlan9Session session = await LoopbackPlan9Session.StartAsync(
            shareRoot,
            readOnly: true,
            expectedShareName: "ro-mount",
            ct);

        Plan9Client client = session.Client;

        _ = await client.NegotiateVersionAsync(NegotiatedMSize, Plan9Protocol.ProtocolVersion, ct);
        uint rootFid = await client.AttachAsync("ro-mount", nUname: 0, ct);

        // Reads, GetAttr, and ReadDir must succeed.
        P9WalkResult fileWalk = await client.WalkAsync(rootFid, ["readme.txt"], ct);
        uint roFileFid = fileWalk.NewFid;

        P9StatAttr fileAttr = await client.GetAttrAsync(roFileFid, P9GetattrMask.Basic, ct);
        Assert.Equal((ulong)Encoding.UTF8.GetByteCount(OriginalContent), fileAttr.Size);
        Assert.Equal(P9FileMode.RegularFile | P9FileMode.ReadOnlyFilePermissions, fileAttr.Mode);

        _ = await client.OpenAsync(roFileFid, P9OpenFlags.O_RDONLY, ct);
        byte[] contentBytes = await client.ReadAsync(roFileFid, 0, 1024, ct);
        Assert.Equal(OriginalContent, Encoding.UTF8.GetString(contentBytes));

        P9WalkResult dirWalk = await client.WalkAsync(rootFid, [], ct);
        _ = await client.OpenAsync(dirWalk.NewFid, P9OpenFlags.O_RDONLY | P9OpenFlags.O_DIRECTORY, ct);
        IReadOnlyList<P9DirEntry> entries = await client.ReadDirAsync(dirWalk.NewFid, offset: 0, count: 4096, ct);
        Assert.Contains(entries, entry => entry.Name == "readme.txt");
        Assert.Contains(entries, entry => entry.Name == "nested");
        await client.ClunkAsync(dirWalk.NewFid, ct);

        // Open for write, Create, Write, SetAttr, MkDir, UnlinkAt, and RenameAt must all fail with EROFS.
        P9WalkResult rwOpenWalk = await client.WalkAsync(rootFid, ["readme.txt"], ct);
        P9Exception openWriteError = await Assert.ThrowsAsync<P9Exception>(
            () => client.OpenAsync(rwOpenWalk.NewFid, P9OpenFlags.O_RDWR, ct));
        Assert.Equal(P9Errno.EROFS, openWriteError.ErrorCode);
        await client.ClunkAsync(rwOpenWalk.NewFid, ct);

        P9WalkResult createWalk = await client.WalkAsync(rootFid, [], ct);
        P9Exception createError = await Assert.ThrowsAsync<P9Exception>(
            () => client.CreateAsync(
                createWalk.NewFid,
                "blocked.txt",
                P9OpenFlags.O_RDWR | P9OpenFlags.O_CREAT,
                P9FileMode.DefaultFilePermissions,
                gid: 0,
                ct));
        Assert.Equal(P9Errno.EROFS, createError.ErrorCode);
        await client.ClunkAsync(createWalk.NewFid, ct);

        P9Exception writeError = await Assert.ThrowsAsync<P9Exception>(
            () => client.WriteAsync(roFileFid, 0, "mutated"u8.ToArray(), ct));
        Assert.Equal(P9Errno.EROFS, writeError.ErrorCode);

        P9Exception setAttrError = await Assert.ThrowsAsync<P9Exception>(
            () => client.SetAttrAsync(roFileFid, new P9SetAttrRequest(Valid: P9SetattrMask.Size, Size: 0), ct));
        Assert.Equal(P9Errno.EROFS, setAttrError.ErrorCode);

        P9Exception mkDirError = await Assert.ThrowsAsync<P9Exception>(
            () => client.MkDirAsync(rootFid, "blocked-dir", P9FileMode.DefaultDirectoryPermissions, gid: 0, ct));
        Assert.Equal(P9Errno.EROFS, mkDirError.ErrorCode);

        P9Exception unlinkError = await Assert.ThrowsAsync<P9Exception>(
            () => client.UnlinkAtAsync(rootFid, "readme.txt", flags: 0, ct));
        Assert.Equal(P9Errno.EROFS, unlinkError.ErrorCode);

        P9Exception renameError = await Assert.ThrowsAsync<P9Exception>(
            () => client.RenameAtAsync(rootFid, "readme.txt", rootFid, "tampered.txt", ct));
        Assert.Equal(P9Errno.EROFS, renameError.ErrorCode);

        await client.ClunkAsync(roFileFid, ct);
        await client.ClunkAsync(rootFid, ct);

        // Confirm host filesystem remained completely untouched.
        Assert.True(File.Exists(hostFilePath));
        Assert.Equal(originalBytes, await File.ReadAllBytesAsync(hostFilePath, ct));
        Assert.False(File.Exists(Path.Combine(shareRoot, "blocked.txt")));
        Assert.False(Directory.Exists(Path.Combine(shareRoot, "blocked-dir")));
    }

    [Fact]
    public async Task VirtualReadOnlyPlan9ServerEnforcesAuthServesPinnedFilesLiveAppendsAndBlocksWrites()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string hostDir = Path.Combine(_tempRoot, "virtual-ro-host");
        Directory.CreateDirectory(hostDir);

        string reportPath = Path.Combine(hostDir, "Report.txt");
        string notesPath = Path.Combine(hostDir, "Notes.md");
        string secretSiblingPath = Path.Combine(hostDir, "SecretSibling.txt");

        byte[] initialReportBytes = "Initial report line.\n"u8.ToArray();
        byte[] notesBytes = "# Notes\nPinned read-only.\n"u8.ToArray();
        await File.WriteAllBytesAsync(reportPath, initialReportBytes, ct);
        await File.WriteAllBytesAsync(notesPath, notesBytes, ct);
        await File.WriteAllTextAsync(secretSiblingPath, "MUST-NEVER-BE-EXPOSED", ct);

        byte[] sessionKey = RandomNumberGenerator.GetBytes(HvSocketChannelAuth.SessionKeyBytes);
        byte[] wrongKey = RandomNumberGenerator.GetBytes(HvSocketChannelAuth.SessionKeyBytes);

        await using VirtualReadOnlyPlan9Server server = VirtualReadOnlyPlan9Server.CreateForTcpLoopback(
            () => sessionKey,
            listenPort: 0);
        server.Start();
        Assert.NotNull(server.LocalListenPort);
        int serverPort = server.LocalListenPort.Value;
        Assert.True(serverPort > 0);

        var reportInfo = new FileInfo(reportPath);
        SafeFileHandle reportHandle = File.OpenHandle(
            reportPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete);
        server.AddOrAppendFile(
            "vmap-files",
            "entry-report",
            "Report.txt",
            reportPath,
            reportHandle,
            reportInfo.Length,
            reportInfo.CreationTimeUtc,
            reportInfo.LastWriteTimeUtc,
            reportInfo.LastAccessTimeUtc);

        // 1. Unauthenticated / wrong-key / wrong-channel handshakes MUST fail.
        using (var badKeyTcp = new TcpClient { NoDelay = true })
        {
            await badKeyTcp.ConnectAsync(IPAddress.Loopback, serverPort, ct);
            await Assert.ThrowsAnyAsync<Exception>(() => HvSocketChannelAuth.AuthenticateClientAsync(
                badKeyTcp.GetStream(),
                wrongKey,
                HvSocketAuthChannel.VirtualPlan9,
                cancellationToken: ct));
        }

        using (var badChannelTcp = new TcpClient { NoDelay = true })
        {
            await badChannelTcp.ConnectAsync(IPAddress.Loopback, serverPort, ct);
            await Assert.ThrowsAnyAsync<Exception>(() => HvSocketChannelAuth.AuthenticateClientAsync(
                badChannelTcp.GetStream(),
                sessionKey,
                HvSocketAuthChannel.Control,
                cancellationToken: ct));
        }

        // 2. Authenticated VirtualPlan9 session attaches, reads only pinned files (never siblings),
        //    reflects host appends, bumps root Qid.Version on live entry append, and rejects all writes with EROFS.
        using var clientTcp = new TcpClient { NoDelay = true };
        await clientTcp.ConnectAsync(IPAddress.Loopback, serverPort, ct);
        NetworkStream stream = clientTcp.GetStream();
        await HvSocketChannelAuth.AuthenticateClientAsync(
            stream,
            sessionKey,
            HvSocketAuthChannel.VirtualPlan9,
            cancellationToken: ct);

        await using var client = new Plan9Client(stream, leaveOpen: true);
        P9VersionResult version = await client.NegotiateVersionAsync(NegotiatedMSize, Plan9Protocol.ProtocolVersion, ct);
        Assert.Equal(Plan9Protocol.ProtocolVersion, version.Version);

        uint rootFid = await client.AttachAsync("vmap-files", nUname: 0, ct);
        P9StatAttr rootStatBefore = await client.GetAttrAsync(rootFid, P9GetattrMask.All, ct);
        uint rootVersionBefore = rootStatBefore.Qid.Version;

        // Walk case-insensitively to pinned Report.txt; secret sibling MUST return ENOENT.
        P9WalkResult reportWalk = await client.WalkAsync(rootFid, ["report.txt"], ct);
        Assert.Single(reportWalk.Qids);
        uint reportFid = reportWalk.NewFid;

        P9Exception siblingErr = await Assert.ThrowsAsync<P9Exception>(
            () => client.WalkAsync(rootFid, ["SecretSibling.txt"], ct));
        Assert.Equal(P9Errno.ENOENT, siblingErr.ErrorCode);

        _ = await client.OpenAsync(reportFid, P9OpenFlags.O_RDONLY, ct);
        byte[] readInitial = await client.ReadAsync(reportFid, offset: 0, count: 4096, ct);
        Assert.Equal(initialReportBytes, readInitial);

        // Append on host while pinned handle is open; GetAttr + Read must observe live growth.
        byte[] appendedSuffix = "Appended on host.\n"u8.ToArray();
        await using (var appendStream = new FileStream(
            reportPath,
            FileMode.Append,
            FileAccess.Write,
            FileShare.ReadWrite | FileShare.Delete))
        {
            await appendStream.WriteAsync(appendedSuffix, ct);
            await appendStream.FlushAsync(ct);
        }

        P9StatAttr grownStat = await client.GetAttrAsync(reportFid, P9GetattrMask.Size, ct);
        Assert.Equal((ulong)(initialReportBytes.Length + appendedSuffix.Length), grownStat.Size);
        byte[] readTail = await client.ReadAsync(reportFid, (ulong)initialReportBytes.Length, 4096, ct);
        Assert.Equal(appendedSuffix, readTail);

        // Fsync is a no-op success on read-only virtual files.
        await client.FsyncAsync(reportFid, cancellationToken: ct);

        // Live append of a second file bumps root Qid.Version and exposes both entries without remount.
        var notesInfo = new FileInfo(notesPath);
        SafeFileHandle notesHandle = File.OpenHandle(
            notesPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete);
        server.AddOrAppendFile(
            "vmap-files",
            "entry-notes",
            "Notes.md",
            notesPath,
            notesHandle,
            notesInfo.Length,
            notesInfo.CreationTimeUtc,
            notesInfo.LastWriteTimeUtc,
            notesInfo.LastAccessTimeUtc);

        P9StatAttr rootStatAfter = await client.GetAttrAsync(rootFid, P9GetattrMask.All, ct);
        Assert.True(rootStatAfter.Qid.Version > rootVersionBefore);

        P9WalkResult dirWalk = await client.WalkAsync(rootFid, [], ct);
        _ = await client.OpenAsync(dirWalk.NewFid, P9OpenFlags.O_RDONLY | P9OpenFlags.O_DIRECTORY, ct);
        IReadOnlyList<P9DirEntry> entries = await client.ReadDirAsync(dirWalk.NewFid, offset: 0, count: 8192, ct);
        Assert.Contains(entries, e => e.Name == "Report.txt");
        Assert.Contains(entries, e => e.Name == "Notes.md");
        Assert.DoesNotContain(entries, e => e.Name == "SecretSibling.txt");
        await client.ClunkAsync(dirWalk.NewFid, ct);

        // Every mutating operation MUST fail with EROFS.
        P9Exception writeErr = await Assert.ThrowsAsync<P9Exception>(
            () => client.WriteAsync(reportFid, 0, "mutate"u8.ToArray(), ct));
        Assert.Equal(P9Errno.EROFS, writeErr.ErrorCode);

        P9Exception mkdirErr = await Assert.ThrowsAsync<P9Exception>(
            () => client.MkDirAsync(rootFid, "sub", P9FileMode.DefaultDirectoryPermissions, gid: 0, ct));
        Assert.Equal(P9Errno.EROFS, mkdirErr.ErrorCode);

        P9Exception unlinkErr = await Assert.ThrowsAsync<P9Exception>(
            () => client.UnlinkAtAsync(rootFid, "Notes.md", flags: 0, ct));
        Assert.Equal(P9Errno.EROFS, unlinkErr.ErrorCode);

        // Removing Notes.md live immediately hides it and disposes its pinned handle so host file can be deleted.
        bool removed = server.RemoveEntry("vmap-files", "entry-notes", out bool shareIsNowEmpty);
        Assert.True(removed);
        Assert.False(shareIsNowEmpty);

        P9Exception removedWalkErr = await Assert.ThrowsAsync<P9Exception>(
            () => client.WalkAsync(rootFid, ["Notes.md"], ct));
        Assert.Equal(P9Errno.ENOENT, removedWalkErr.ErrorCode);

        File.Delete(notesPath);
        Assert.False(File.Exists(notesPath));

        await client.ClunkAsync(reportFid, ct);
        await client.ClunkAsync(rootFid, ct);
    }

    [Fact]
    public async Task Plan9DecoderAndVirtualServerRejectOverflowCountsAndNonRequestFramesWithoutLeakingHandles()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. F-14: Plan9Protocol.Decode must throw InvalidDataException (never OverflowException)
        //    on Rread (0x75), Rreaddir (0x29), and Twrite (0x76) frames with count >= 0x80000000.
        byte[] badRread = new byte[11];
        BinaryPrimitives.WriteUInt32LittleEndian(badRread.AsSpan(0, 4), 11u);
        badRread[4] = (byte)P9MessageType.Rread;
        BinaryPrimitives.WriteUInt16LittleEndian(badRread.AsSpan(5, 2), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(badRread.AsSpan(7, 4), 0x8000_0000u);
        Assert.Throws<InvalidDataException>(() => Plan9Protocol.Decode(badRread));

        byte[] badTwrite = new byte[23];
        BinaryPrimitives.WriteUInt32LittleEndian(badTwrite.AsSpan(0, 4), 23u);
        badTwrite[4] = (byte)P9MessageType.Twrite;
        BinaryPrimitives.WriteUInt16LittleEndian(badTwrite.AsSpan(5, 2), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(badTwrite.AsSpan(7, 4), 1u);
        BinaryPrimitives.WriteUInt64LittleEndian(badTwrite.AsSpan(11, 8), 0ul);
        BinaryPrimitives.WriteUInt32LittleEndian(badTwrite.AsSpan(19, 4), 0x8000_0000u);
        Assert.Throws<InvalidDataException>(() => Plan9Protocol.Decode(badTwrite));

        // 2. Live VirtualReadOnlyPlan9Server: malformed frames disconnect cleanly and DisposeAsync
        //    releases pinned host handles without propagating client faults.
        string pinnedFile = Path.Combine(_tempRoot, "f14-pinned.txt");
        File.WriteAllText(pinnedFile, "pinned-content");
        var pinnedInfo = new FileInfo(pinnedFile);
        byte[] sessionKey = RandomNumberGenerator.GetBytes(HvSocketChannelAuth.SessionKeyBytes);

        await using (VirtualReadOnlyPlan9Server server = VirtualReadOnlyPlan9Server.CreateForTcpLoopback(
            () => sessionKey,
            listenPort: 0))
        {
            SafeFileHandle pinnedHandle = File.OpenHandle(
                pinnedFile,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);
            server.AddOrAppendFile(
                "vmap-f14",
                "entry-1",
                "pinned.txt",
                pinnedFile,
                pinnedHandle,
                pinnedInfo.Length,
                pinnedInfo.CreationTimeUtc,
                pinnedInfo.LastWriteTimeUtc,
                pinnedInfo.LastAccessTimeUtc);
            server.Start();
            Assert.NotNull(server.LocalListenPort);
            int serverPort = server.LocalListenPort.Value;

            using var tcp1 = new TcpClient { NoDelay = true };
            await tcp1.ConnectAsync(IPAddress.Loopback, serverPort, ct);
            await using NetworkStream s1 = tcp1.GetStream();
            await HvSocketChannelAuth.AuthenticateClientAsync(
                s1,
                sessionKey,
                HvSocketAuthChannel.VirtualPlan9,
                cancellationToken: ct);
            await s1.WriteAsync(badRread, ct);
            await s1.FlushAsync(ct);

            byte[] probeBuf = new byte[16];
            int n1 = await s1.ReadAsync(probeBuf, ct);
            Assert.Equal(0, n1);

            using var tcp2 = new TcpClient { NoDelay = true };
            await tcp2.ConnectAsync(IPAddress.Loopback, serverPort, ct);
            await using NetworkStream s2 = tcp2.GetStream();
            await HvSocketChannelAuth.AuthenticateClientAsync(
                s2,
                sessionKey,
                HvSocketAuthChannel.VirtualPlan9,
                cancellationToken: ct);
            await s2.WriteAsync(badTwrite, ct);
            await s2.FlushAsync(ct);

            int n2 = await s2.ReadAsync(probeBuf, ct);
            Assert.Equal(0, n2);
        }

        // Verify pinned handle was released cleanly on DisposeAsync by deleting the file.
        File.Delete(pinnedFile);
        Assert.False(File.Exists(pinnedFile));
    }

    [Fact]
    public async Task Round3Plan9WalkDecodingRejectsOversizedCountsAndVirtualServerReadHandlesEofSafely()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. Twalk with nwname > MaxWalkElements (16) and nwname exceeding remaining buffer MUST throw InvalidDataException
        //    before allocating string[] arrays.
        byte[] hugeTwalk = new byte[7 + 4 + 4 + 2];
        BinaryPrimitives.WriteUInt32LittleEndian(hugeTwalk.AsSpan(0, 4), (uint)hugeTwalk.Length);
        hugeTwalk[4] = (byte)P9MessageType.Twalk;
        BinaryPrimitives.WriteUInt16LittleEndian(hugeTwalk.AsSpan(5, 2), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(hugeTwalk.AsSpan(7, 4), 1u);
        BinaryPrimitives.WriteUInt32LittleEndian(hugeTwalk.AsSpan(11, 4), 2u);
        BinaryPrimitives.WriteUInt16LittleEndian(hugeTwalk.AsSpan(15, 2), 65_535);
        Assert.Throws<InvalidDataException>(() => Plan9Protocol.Decode(hugeTwalk));

        // Truncated valid count (nwname = 10, but 0 bytes remaining) also fails before allocating.
        BinaryPrimitives.WriteUInt16LittleEndian(hugeTwalk.AsSpan(15, 2), 10);
        Assert.Throws<InvalidDataException>(() => Plan9Protocol.Decode(hugeTwalk));

        // 2. Rwalk with nwqid > MaxWalkElements or exceeding remaining buffer throws InvalidDataException before allocation.
        byte[] hugeRwalk = new byte[7 + 2];
        BinaryPrimitives.WriteUInt32LittleEndian(hugeRwalk.AsSpan(0, 4), (uint)hugeRwalk.Length);
        hugeRwalk[4] = (byte)P9MessageType.Rwalk;
        BinaryPrimitives.WriteUInt16LittleEndian(hugeRwalk.AsSpan(5, 2), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(hugeRwalk.AsSpan(7, 2), 65_535);
        Assert.Throws<InvalidDataException>(() => Plan9Protocol.Decode(hugeRwalk));

        BinaryPrimitives.WriteUInt16LittleEndian(hugeRwalk.AsSpan(7, 2), 8);
        Assert.Throws<InvalidDataException>(() => Plan9Protocol.Decode(hugeRwalk));

        // 3. VirtualReadOnlyPlan9Server.HandleRead past EOF returns empty Rread cleanly without renting large buffers.
        string sampleFile = Path.Combine(_tempRoot, "eof-read-test.bin");
        byte[] sampleBytes = "hello-eof"u8.ToArray();
        await File.WriteAllBytesAsync(sampleFile, sampleBytes, ct);
        byte[] sessionKey = HvSocketChannelAuth.CreateSessionKey();

        await using VirtualReadOnlyPlan9Server server = VirtualReadOnlyPlan9Server.CreateForTcpLoopback(
            () => sessionKey,
            listenPort: 0);
        SafeFileHandle pinnedHandle = File.OpenHandle(sampleFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var info = new FileInfo(sampleFile);
        server.AddOrAppendFile("eofshare", "entry-1", "eof-read-test.bin", sampleFile, pinnedHandle, info.Length, info.CreationTimeUtc, info.LastWriteTimeUtc, info.LastAccessTimeUtc);
        server.Start();

        using var tcp = new TcpClient { NoDelay = true };
        await tcp.ConnectAsync(IPAddress.Loopback, server.LocalListenPort!.Value, ct);
        await using NetworkStream stream = tcp.GetStream();
        await HvSocketChannelAuth.AuthenticateClientAsync(stream, sessionKey, HvSocketAuthChannel.VirtualPlan9, cancellationToken: ct);

        await using var client = new Plan9Client(stream, leaveOpen: true);
        _ = await client.NegotiateVersionAsync(NegotiatedMSize, Plan9Protocol.ProtocolVersion, ct);
        uint rootFid = await client.AttachAsync("eofshare", nUname: 0, ct);
        P9WalkResult fileWalk = await client.WalkAsync(rootFid, ["eof-read-test.bin"], ct);
        uint fileFid = fileWalk.NewFid;
        _ = await client.OpenAsync(fileFid, P9OpenFlags.O_RDONLY, ct);

        // Read strictly at EOF and far past EOF with huge requested count (1 MiB) -> empty payload, zero error.
        byte[] atEof = await client.ReadAsync(fileFid, (ulong)sampleBytes.Length, 1024 * 1024, ct);
        Assert.Empty(atEof);
        byte[] pastEof = await client.ReadAsync(fileFid, (ulong)(sampleBytes.Length + 1_000_000), 1024 * 1024, ct);
        Assert.Empty(pastEof);

        // Normal read before EOF still works identically.
        byte[] normalRead = await client.ReadAsync(fileFid, 0, 64, ct);
        Assert.Equal(sampleBytes, normalRead);
    }

    public ValueTask DisposeAsync()
    {
        if (Directory.Exists(_tempRoot))
        {
            try
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
            catch (IOException)
            {
                // Best-effort temp cleanup.
            }
        }

        return ValueTask.CompletedTask;
    }

    private static async Task<byte[]> ReadSharedFileBytesAsync(string path, CancellationToken cancellationToken)
    {
        await using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            bufferSize: 4096,
            useAsync: true);
        using var copy = new MemoryStream();
        await stream.CopyToAsync(copy, cancellationToken).ConfigureAwait(false);
        return copy.ToArray();
    }

    private static byte[] CreateDeterministicPayload(int length)
    {
        byte[] data = new byte[length];
        for (int i = 0; i < data.Length; i++)
        {
            data[i] = (byte)((i * 31 + 17) & 0xFF);
        }

        return data;
    }
}
