using System.Security.Cryptography;
using System.Text;
using Sandvisor.Analysis;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InspectorAdvisorStreamTests
{
    [Fact]
    public async Task DetectsKnownSignaturesAndComputesExactEntropyAndSha256()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // Empty stream
        using (var empty = new MemoryStream([]))
        {
            ArtifactStreamSummary summary = await ArtifactStreamAnalyzer.AnalyzeAsync("art-empty", empty, cancellationToken: ct);
            Assert.Equal(ArtifactSignatureKind.Empty, summary.Signature);
            Assert.Equal(ArtifactEntropyBand.Empty, summary.EntropyBand);
            Assert.Equal(0.0, summary.ShannonEntropy);
            Assert.Equal(0, summary.BytesInspected);
            Assert.False(summary.Truncated);
            Assert.True(summary.HashCoversEntireStream);
            Assert.Equal(Convert.ToHexStringLower(SHA256.HashData([])), summary.Sha256Hex);
        }

        // UTF-8 text (low entropy)
        byte[] utf8Bytes = Encoding.UTF8.GetBytes("Sandvisor benign test note line 1\nLine 2.\n");
        using (var textStream = new MemoryStream(utf8Bytes))
        {
            ArtifactStreamSummary summary = await ArtifactStreamAnalyzer.AnalyzeAsync("art-text", textStream, cancellationToken: ct);
            Assert.Equal(ArtifactSignatureKind.Utf8Text, summary.Signature);
            Assert.True(summary.EntropyBand is ArtifactEntropyBand.Low or ArtifactEntropyBand.Moderate);
            Assert.False(summary.Truncated);
            Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(utf8Bytes)), summary.Sha256Hex);
            Assert.Empty(summary.Caveats);
        }

        // Known binary headers
        (byte[] Payload, ArtifactSignatureKind Expected)[] magicCases =
        [
            ([(byte)'M', (byte)'Z', 0x90, 0x00, 0x03, 0x00, 0x00, 0x00], ArtifactSignatureKind.PeExecutable),
            ([0x7F, (byte)'E', (byte)'L', (byte)'F', 0x02, 0x01, 0x01, 0x00], ArtifactSignatureKind.ElfExecutable),
            ([(byte)'P', (byte)'K', 0x03, 0x04, 0x14, 0x00, 0x00, 0x00], ArtifactSignatureKind.ZipArchive),
            ("%PDF-1.7\n%test\n"u8.ToArray(), ArtifactSignatureKind.PdfDocument),
            ([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00], ArtifactSignatureKind.PngImage),
            ([0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10], ArtifactSignatureKind.JpegImage),
            ([0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00], ArtifactSignatureKind.GzipCompressed),
            ([0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, 0x00], ArtifactSignatureKind.OleCompound),
        ];

        for (int i = 0; i < magicCases.Length; i++)
        {
            using var stream = new MemoryStream(magicCases[i].Payload);
            ArtifactStreamSummary summary = await ArtifactStreamAnalyzer.AnalyzeAsync($"art-sig-{i}", stream, cancellationToken: ct);
            Assert.Equal(magicCases[i].Expected, summary.Signature);
        }

        // Exact entropy math: 2-symbol balanced stream => exactly 1.0 bits/byte
        byte[] balanced = new byte[512];
        for (int i = 0; i < balanced.Length; i++)
        {
            balanced[i] = (byte)(i % 2 == 0 ? 0x00 : 0xFF);
        }

        using (var balancedStream = new MemoryStream(balanced))
        {
            ArtifactStreamSummary summary = await ArtifactStreamAnalyzer.AnalyzeAsync("art-bal", balancedStream, cancellationToken: ct);
            Assert.Equal(1.0, summary.ShannonEntropy, precision: 4);
            Assert.Equal(ArtifactEntropyBand.Low, summary.EntropyBand);
            Assert.Equal(ArtifactSignatureKind.UnknownBinary, summary.Signature);
            Assert.Contains(ArtifactStreamAnalyzer.HighEntropyOrUnknownCaveat, summary.Caveats);
        }

        // Uniform 256-byte distribution => exactly 8.0 bits/byte (High), explicitly not proof of encryption
        byte[] uniform = new byte[2048];
        for (int i = 0; i < uniform.Length; i++)
        {
            uniform[i] = (byte)(i & 0xFF);
        }

        using (var uniformStream = new MemoryStream(uniform))
        {
            ArtifactStreamSummary summary = await ArtifactStreamAnalyzer.AnalyzeAsync("art-high", uniformStream, cancellationToken: ct);
            Assert.Equal(8.0, summary.ShannonEntropy, precision: 4);
            Assert.Equal(ArtifactEntropyBand.High, summary.EntropyBand);
            Assert.Equal(ArtifactSignatureKind.UnknownBinary, summary.Signature);
            Assert.Contains(ArtifactStreamAnalyzer.HighEntropyOrUnknownCaveat, summary.Caveats);
        }
    }

    [Fact]
    public async Task EnforcesBoundedReadsTruncationAndNonSeekableStreams()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        var options = new ArtifactStreamOptions(MaxBytesToInspect: 128);

        // Exact cap (128 bytes): NOT truncated
        byte[] exactData = Encoding.UTF8.GetBytes(new string('A', 128));
        using (var exactStream = new NonSeekableReadStream(exactData))
        {
            ArtifactStreamSummary exact = await ArtifactStreamAnalyzer.AnalyzeAsync("art-exact", exactStream, options, cancellationToken: ct);
            Assert.Equal(128, exact.BytesInspected);
            Assert.Equal(128, exact.KnownTotalLength);
            Assert.False(exact.Truncated);
            Assert.True(exact.HashCoversEntireStream);
            Assert.Equal(0.0, exact.ShannonEntropy);
        }

        // One byte over cap (129 bytes): truncated, hash covers prefix only, non-seekable length stays unknown
        byte[] overData = Encoding.UTF8.GetBytes(new string('A', 129));
        using (var overStream = new NonSeekableReadStream(overData))
        {
            ArtifactStreamSummary over = await ArtifactStreamAnalyzer.AnalyzeAsync("art-over", overStream, options, cancellationToken: ct);
            Assert.Equal(128, over.BytesInspected);
            Assert.Null(over.KnownTotalLength);
            Assert.True(over.Truncated);
            Assert.False(over.HashCoversEntireStream);
            Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(overData.AsSpan(0, 128))), over.Sha256Hex);
            Assert.Contains(ArtifactStreamAnalyzer.TruncationCaveat, over.Caveats);
        }
    }

    [Fact]
    public async Task ComputesBaselineDeltaAndMarksTwinTruncatedPrefixesInconclusive()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] baselineText = Encoding.UTF8.GetBytes(new string('A', 1024));
        byte[] modifiedUniform = new byte[1536];
        for (int i = 0; i < modifiedUniform.Length; i++)
        {
            modifiedUniform[i] = (byte)(i & 0xFF);
        }

        // Unchanged untruncated baseline comparison
        using (var a1 = new MemoryStream(baselineText))
        using (var a2 = new MemoryStream(baselineText))
        {
            ArtifactStreamSummary unchanged = await ArtifactStreamAnalyzer.AnalyzeWithBaselineAsync("doc-same", a1, a2, cancellationToken: ct);
            Assert.NotNull(unchanged.BaselineComparison);
            Assert.Equal(false, unchanged.BaselineComparison.ContentChanged);
            Assert.False(unchanged.BaselineComparison.ComparisonIncomplete);
            Assert.Equal(0, unchanged.BaselineComparison.SizeDeltaBytes);
            Assert.Equal(0.0, unchanged.BaselineComparison.EntropyDelta);
            Assert.False(unchanged.BaselineComparison.SignatureChanged);
        }

        // Changed text -> high-entropy unknown binary (records delta + non-encryption caveat)
        using (var cur = new MemoryStream(modifiedUniform))
        using (var prev = new MemoryStream(baselineText))
        {
            ArtifactStreamSummary changed = await ArtifactStreamAnalyzer.AnalyzeWithBaselineAsync("doc-changed", cur, prev, cancellationToken: ct);
            Assert.NotNull(changed.BaselineComparison);
            Assert.Equal(true, changed.BaselineComparison.ContentChanged);
            Assert.False(changed.BaselineComparison.ComparisonIncomplete);
            Assert.Equal(512, changed.BaselineComparison.SizeDeltaBytes);
            Assert.Equal(8.0, changed.BaselineComparison.EntropyDelta, precision: 4);
            Assert.True(changed.BaselineComparison.SignatureChanged);
            Assert.Equal(ArtifactSignatureKind.Utf8Text, changed.BaselineComparison.BaselineSignature);
            Assert.Contains(ArtifactStreamAnalyzer.HighEntropyOrUnknownCaveat, changed.Caveats);
        }

        // Twin truncated non-seekable streams with identical prefixes but different tails => ContentChanged == null (inconclusive!)
        var cap = new ArtifactStreamOptions(MaxBytesToInspect: 64);
        byte[] prefixA = [.. Enumerable.Repeat((byte)'X', 64), (byte)'1'];
        byte[] prefixB = [.. Enumerable.Repeat((byte)'X', 64), (byte)'2'];
        using (var s1 = new NonSeekableReadStream(prefixA))
        using (var s2 = new NonSeekableReadStream(prefixB))
        {
            ArtifactStreamSummary cmp = await ArtifactStreamAnalyzer.AnalyzeWithBaselineAsync("doc-trunc", s1, s2, cap, ct);
            Assert.NotNull(cmp.BaselineComparison);
            Assert.Null(cmp.BaselineComparison.ContentChanged);
            Assert.True(cmp.BaselineComparison.ComparisonIncomplete);
            Assert.Contains(cmp.Caveats, text => text.Contains("uninspected trailing bytes may differ", StringComparison.OrdinalIgnoreCase));
        }
    }

    [Fact]
    public async Task RejectsUnsafeArtifactIdsUnreadableStreamsInvalidBoundsAndHonorsCancellation()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var readable = new MemoryStream([1, 2, 3]);
        await Assert.ThrowsAsync<ArgumentException>(() =>
            ArtifactStreamAnalyzer.AnalyzeAsync(@"C:\Temp\bad.bin", readable, cancellationToken: ct));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            ArtifactStreamAnalyzer.AnalyzeAsync("../escape", readable, cancellationToken: ct));

        using var unreadable = new WriteOnlyStream();
        await Assert.ThrowsAsync<ArgumentException>(() =>
            ArtifactStreamAnalyzer.AnalyzeAsync("art-1", unreadable, cancellationToken: ct));

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            ArtifactStreamAnalyzer.AnalyzeAsync("art-1", readable, new ArtifactStreamOptions(MaxBytesToInspect: 16), cancellationToken: ct));

        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            ArtifactStreamAnalyzer.AnalyzeAsync("art-1", readable, cancellationToken: cts.Token));
    }

    private sealed class NonSeekableReadStream(byte[] data) : Stream
    {
        private int _position;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            int available = Math.Min(count, data.Length - _position);
            if (available <= 0)
            {
                return 0;
            }

            Array.Copy(data, _position, buffer, offset, available);
            _position += available;
            return available;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class WriteOnlyStream : Stream
    {
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => 0;
        public override long Position { get; set; }
        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count)
        {
        }
    }
}
