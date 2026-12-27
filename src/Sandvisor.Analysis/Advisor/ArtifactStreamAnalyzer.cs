using System.Security.Cryptography;
using System.Text;

namespace Sandvisor.Analysis;

/// <summary>Conservative format classification inferred solely from bounded header bytes.</summary>
public enum ArtifactSignatureKind
{
    Empty = 0,
    PeExecutable = 1,
    ElfExecutable = 2,
    ZipArchive = 3,
    PdfDocument = 4,
    PngImage = 5,
    JpegImage = 6,
    GzipCompressed = 7,
    OleCompound = 8,
    Utf8Text = 9,
    UnknownBinary = 10,
}

/// <summary>Coarse Shannon entropy band for an inspected byte prefix (never proof of encryption).</summary>
public enum ArtifactEntropyBand
{
    Empty = 0,
    Low = 1,
    Moderate = 2,
    High = 3,
}

/// <summary>Bounds controlling read-only stream inspection.</summary>
public sealed record ArtifactStreamOptions(
    int MaxBytesToInspect = ArtifactStreamOptions.DefaultMaxBytesToInspect)
{
    public const int DefaultMaxBytesToInspect = 1_048_576;
    public const int HardMaxBytesToInspect = 4_194_304;
    public const int MinBytesToInspect = 64;

    internal void Validate()
    {
        if (MaxBytesToInspect is < MinBytesToInspect or > HardMaxBytesToInspect)
        {
            throw new ArgumentOutOfRangeException(
                nameof(MaxBytesToInspect),
                $"MaxBytesToInspect must be between {MinBytesToInspect} and {HardMaxBytesToInspect}.");
        }
    }
}

/// <summary>Read-only delta comparing an inspected artifact stream against an approved baseline.</summary>
public sealed record ArtifactBaselineComparison(
    bool? ContentChanged,
    bool ComparisonIncomplete,
    long? SizeDeltaBytes,
    double EntropyDelta,
    bool SignatureChanged,
    ArtifactSignatureKind BaselineSignature,
    double BaselineEntropy);

/// <summary>
/// Bounded summary produced strictly from an already-approved read-only <see cref="Stream"/>.
/// High entropy or an unknown binary signature never proves encryption.
/// </summary>
public sealed record ArtifactStreamSummary(
    string ArtifactId,
    long BytesInspected,
    long? KnownTotalLength,
    bool Truncated,
    ArtifactSignatureKind Signature,
    double ShannonEntropy,
    ArtifactEntropyBand EntropyBand,
    string Sha256Hex,
    bool HashCoversEntireStream,
    ArtifactBaselineComparison? BaselineComparison,
    IReadOnlyList<string> Caveats);

/// <summary>
/// Bounded read-only stream analyzer for caller-approved artifact streams.
/// Never opens paths, enumerates directories, or acquires files on its own.
/// </summary>
public static class ArtifactStreamAnalyzer
{
    private const int ReadBufferSize = 16_384;
    private const int HeaderSampleSize = 512;
    private const double LowEntropyUpperBound = 4.5;
    private const double HighEntropyLowerBound = 7.2;

    private static ReadOnlySpan<byte> PngMagic => [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    private static ReadOnlySpan<byte> OleMagic => [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

    public const string HighEntropyOrUnknownCaveat =
        "High entropy or an unknown binary header does not prove encryption; compressed archives, media, installers, packed resources, and random data share similar byte distributions.";

    public const string TruncationCaveat =
        "Inspection stopped at the configured byte cap, so the SHA-256 digest and entropy describe only the inspected prefix rather than the full stream.";

    public static async Task<ArtifactStreamSummary> AnalyzeAsync(
        string artifactId,
        Stream approvedStream,
        ArtifactStreamOptions? options = null,
        ArtifactStreamSummary? baseline = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(approvedStream);
        if (!AdvisorValidation.IsSafeOpaqueAlias(artifactId))
        {
            throw new ArgumentException(
                "ArtifactId must be a non-empty opaque alias containing only ASCII letters, digits, '.', '_', or '-'.",
                nameof(artifactId));
        }

        if (!approvedStream.CanRead)
        {
            throw new ArgumentException("Approved stream must be readable.", nameof(approvedStream));
        }

        ArtifactStreamOptions effectiveOptions = options ?? new ArtifactStreamOptions();
        effectiveOptions.Validate();

        long? knownTotalLength = TryGetRemainingLength(approvedStream);
        long[] histogram = new long[256];
        byte[] headerSample = new byte[HeaderSampleSize];
        int headerLength = 0;
        byte[] buffer = new byte[ReadBufferSize];
        long totalRead = 0;
        bool truncated = false;
        int limit = effectiveOptions.MaxBytesToInspect;

        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();

            int toRead = totalRead < limit
                ? (int)Math.Min(buffer.Length, limit - totalRead)
                : 1;

            int bytesRead = await approvedStream
                .ReadAsync(buffer.AsMemory(0, toRead), cancellationToken)
                .ConfigureAwait(false);

            if (bytesRead == 0)
            {
                break;
            }

            if (totalRead >= limit)
            {
                truncated = true;
                break;
            }

            ReadOnlySpan<byte> span = buffer.AsSpan(0, bytesRead);
            hasher.AppendData(span);

            if (headerLength < HeaderSampleSize)
            {
                int copyCount = Math.Min(HeaderSampleSize - headerLength, bytesRead);
                span[..copyCount].CopyTo(headerSample.AsSpan(headerLength, copyCount));
                headerLength += copyCount;
            }

            foreach (byte value in span)
            {
                histogram[value]++;
            }

            totalRead += bytesRead;
        }

        byte[] digestBytes = hasher.GetHashAndReset();
        string sha256Hex = Convert.ToHexStringLower(digestBytes);
        double entropy = ComputeShannonEntropy(histogram, totalRead);
        ArtifactEntropyBand entropyBand = ClassifyEntropy(totalRead, entropy);
        ArtifactSignatureKind signature = DetectSignature(headerSample.AsSpan(0, headerLength), totalRead);

        if (!truncated && knownTotalLength is null)
        {
            knownTotalLength = totalRead;
        }

        ArtifactBaselineComparison? comparison = baseline is null
            ? null
            : CompareWithBaseline(
                totalRead,
                knownTotalLength,
                truncated,
                signature,
                entropy,
                sha256Hex,
                baseline);

        List<string> caveats = BuildCaveats(truncated, signature, entropyBand, comparison);

        return new ArtifactStreamSummary(
            ArtifactId: artifactId,
            BytesInspected: totalRead,
            KnownTotalLength: knownTotalLength,
            Truncated: truncated,
            Signature: signature,
            ShannonEntropy: Math.Round(entropy, 4, MidpointRounding.AwayFromZero),
            EntropyBand: entropyBand,
            Sha256Hex: sha256Hex,
            HashCoversEntireStream: !truncated,
            BaselineComparison: comparison,
            Caveats: caveats.AsReadOnly());
    }

    public static async Task<ArtifactStreamSummary> AnalyzeWithBaselineAsync(
        string artifactId,
        Stream approvedStream,
        Stream approvedBaselineStream,
        ArtifactStreamOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(approvedBaselineStream);
        if (!AdvisorValidation.IsSafeOpaqueAlias(artifactId))
        {
            throw new ArgumentException(
                "ArtifactId must be a non-empty opaque alias containing only ASCII letters, digits, '.', '_', or '-'.",
                nameof(artifactId));
        }

        string baselineId = artifactId.Length + 9 <= AdvisorValidation.MaxOpaqueAliasLength
            ? $"{artifactId}-baseline"
            : "baseline";

        ArtifactStreamSummary baselineSummary = await AnalyzeAsync(
            baselineId,
            approvedBaselineStream,
            options,
            baseline: null,
            cancellationToken).ConfigureAwait(false);

        return await AnalyzeAsync(
            artifactId,
            approvedStream,
            options,
            baselineSummary,
            cancellationToken).ConfigureAwait(false);
    }

    private static long? TryGetRemainingLength(Stream stream)
    {
        if (!stream.CanSeek)
        {
            return null;
        }

        try
        {
            long remaining = stream.Length - stream.Position;
            return remaining >= 0 ? remaining : null;
        }
        catch (NotSupportedException)
        {
            return null;
        }
        catch (ObjectDisposedException)
        {
            return null;
        }
    }

    private static double ComputeShannonEntropy(long[] histogram, long totalBytes)
    {
        if (totalBytes <= 0)
        {
            return 0.0;
        }

        double entropy = 0.0;
        double total = totalBytes;
        for (int i = 0; i < histogram.Length; i++)
        {
            long count = histogram[i];
            if (count == 0)
            {
                continue;
            }

            double probability = count / total;
            entropy -= probability * Math.Log2(probability);
        }

        return Math.Clamp(entropy, 0.0, 8.0);
    }

    private static ArtifactEntropyBand ClassifyEntropy(long totalBytes, double entropy)
    {
        if (totalBytes == 0)
        {
            return ArtifactEntropyBand.Empty;
        }

        if (entropy < LowEntropyUpperBound)
        {
            return ArtifactEntropyBand.Low;
        }

        return entropy >= HighEntropyLowerBound
            ? ArtifactEntropyBand.High
            : ArtifactEntropyBand.Moderate;
    }

    private static ArtifactSignatureKind DetectSignature(ReadOnlySpan<byte> header, long totalBytes)
    {
        if (totalBytes == 0 || header.IsEmpty)
        {
            return ArtifactSignatureKind.Empty;
        }

        if (header.Length >= 2 && header[0] == (byte)'M' && header[1] == (byte)'Z')
        {
            return ArtifactSignatureKind.PeExecutable;
        }

        if (header.Length >= 4 && header[0] == 0x7F && header[1] == (byte)'E' && header[2] == (byte)'L' && header[3] == (byte)'F')
        {
            return ArtifactSignatureKind.ElfExecutable;
        }

        if (header.Length >= 4 && header[0] == (byte)'P' && header[1] == (byte)'K'
            && ((header[2] == 0x03 && header[3] == 0x04)
                || (header[2] == 0x05 && header[3] == 0x06)
                || (header[2] == 0x07 && header[3] == 0x08)))
        {
            return ArtifactSignatureKind.ZipArchive;
        }

        if (header.Length >= 5 && header[..5].SequenceEqual("%PDF-"u8))
        {
            return ArtifactSignatureKind.PdfDocument;
        }

        if (header.Length >= 8 && header[..8].SequenceEqual(PngMagic))
        {
            return ArtifactSignatureKind.PngImage;
        }

        if (header.Length >= 3 && header[0] == 0xFF && header[1] == 0xD8 && header[2] == 0xFF)
        {
            return ArtifactSignatureKind.JpegImage;
        }

        if (header.Length >= 2 && header[0] == 0x1F && header[1] == 0x8B)
        {
            return ArtifactSignatureKind.GzipCompressed;
        }

        if (header.Length >= 8 && header[..8].SequenceEqual(OleMagic))
        {
            return ArtifactSignatureKind.OleCompound;
        }

        return LooksLikeUtf8Text(header)
            ? ArtifactSignatureKind.Utf8Text
            : ArtifactSignatureKind.UnknownBinary;
    }

    private static bool LooksLikeUtf8Text(ReadOnlySpan<byte> sample)
    {
        if (sample.IsEmpty)
        {
            return false;
        }

        ReadOnlySpan<byte> body = sample.Length >= 3
            && sample[0] == 0xEF && sample[1] == 0xBB && sample[2] == 0xBF
            ? sample[3..]
            : sample;

        if (body.IsEmpty)
        {
            return true;
        }

        foreach (byte value in body)
        {
            if (value == 0x00)
            {
                return false;
            }
        }

        int totalRunes = 0;
        int controlRunes = 0;
        ReadOnlySpan<byte> remaining = body;
        while (!remaining.IsEmpty)
        {
            System.Buffers.OperationStatus status = Rune.DecodeFromUtf8(remaining, out Rune rune, out int consumed);
            if (status == System.Buffers.OperationStatus.NeedMoreData)
            {
                // Trailing incomplete multi-byte sequence at the 512-byte sample boundary is acceptable.
                break;
            }

            if (status != System.Buffers.OperationStatus.Done)
            {
                return false;
            }

            totalRunes++;
            int scalar = rune.Value;
            if ((scalar < 0x20 && scalar is not (0x09 or 0x0A or 0x0D)) || scalar == 0x7F)
            {
                controlRunes++;
            }

            remaining = remaining[consumed..];
        }

        return totalRunes > 0 && controlRunes == 0;
    }

    private static ArtifactBaselineComparison CompareWithBaseline(
        long currentInspected,
        long? currentKnownLength,
        bool currentTruncated,
        ArtifactSignatureKind currentSignature,
        double currentEntropy,
        string currentSha256Hex,
        ArtifactStreamSummary baseline)
    {
        bool incomplete = currentTruncated || baseline.Truncated;
        long? sizeDelta = currentKnownLength.HasValue && baseline.KnownTotalLength.HasValue
            ? currentKnownLength.Value - baseline.KnownTotalLength.Value
            : null;
        double entropyDelta = Math.Round(currentEntropy - baseline.ShannonEntropy, 4, MidpointRounding.AwayFromZero);
        bool signatureChanged = currentSignature != baseline.Signature;

        // Separate inspections may use different byte limits. A truncated prefix also
        // proves the stream contains at least one more byte, even on a non-seekable stream.
        bool differentLength = sizeDelta is < 0 or > 0
            || (baseline.Truncated && currentKnownLength <= baseline.BytesInspected)
            || (currentTruncated && baseline.KnownTotalLength <= currentInspected);
        bool? contentChanged;
        if (differentLength || (currentInspected == baseline.BytesInspected
            && !string.Equals(currentSha256Hex, baseline.Sha256Hex, StringComparison.OrdinalIgnoreCase)))
        {
            contentChanged = true;
        }
        else if (!incomplete)
        {
            contentChanged = false;
        }
        else
        {
            // Matching or incomparable prefixes cannot establish equality of the full streams.
            contentChanged = null;
        }

        return new ArtifactBaselineComparison(
            ContentChanged: contentChanged,
            ComparisonIncomplete: incomplete,
            SizeDeltaBytes: sizeDelta,
            EntropyDelta: entropyDelta,
            SignatureChanged: signatureChanged,
            BaselineSignature: baseline.Signature,
            BaselineEntropy: baseline.ShannonEntropy);
    }

    private static List<string> BuildCaveats(
        bool truncated,
        ArtifactSignatureKind signature,
        ArtifactEntropyBand entropyBand,
        ArtifactBaselineComparison? comparison)
    {
        var caveats = new List<string>();
        if (truncated)
        {
            caveats.Add(TruncationCaveat);
        }

        if (entropyBand == ArtifactEntropyBand.High || signature == ArtifactSignatureKind.UnknownBinary)
        {
            caveats.Add(HighEntropyOrUnknownCaveat);
        }

        if (comparison is { ComparisonIncomplete: true })
        {
            caveats.Add(comparison.ContentChanged is null
                ? "The baseline comparison is incomplete. Uninspected trailing bytes may differ."
                : "Baseline comparison is partial because at least one stream exceeded the inspection byte cap.");
        }

        return caveats;
    }
}
