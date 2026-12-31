using System.Buffers;
using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;
using Sandvisor.Core.Models;
using Sandvisor.Core.StaticAnalysis;

namespace Sandvisor.Core.Protocols;

public enum TelemetryStreamFrameKind : byte
{
    Batch = 1,
    CreditAck = 2,
    Control = 3,
    Heartbeat = 4,
    DyingGasp = 5,
    MemoryArtifactChunk = 6,
}

[Flags]
public enum TelemetryStreamBatchFlags : byte
{
    None = 0,
    ContainsCriticalEvents = 1 << 0,
    DyingGasp = 1 << 1,
    OsShutdownPending = 1 << 2,
}

public sealed record TelemetryStreamCreditAck(
    long AckedSequence,
    int GrantedCredits,
    bool KillSwitchActive = false,
    bool ApiHookingEnabled = false);

public sealed record TelemetryStreamControlUpdate(
    bool TelemetryEnabled,
    bool ApiHookingEnabled,
    bool KillSwitchActive = false);

public sealed record TelemetryMemoryArtifactChunk(
    string ArtifactId,
    int ProcessId,
    ulong ProcessStartKey,
    ulong BaseAddress,
    uint Reason,
    string Sha256Hex,
    int TotalLength,
    int ChunkOffset,
    byte[] ChunkBytes,
    string? ProcessName = null,
    DateTimeOffset? TimestampUtc = null);

public sealed record TelemetryStreamFrame(
    TelemetryStreamFrameKind Kind,
    TelemetryStreamBatchFlags Flags = TelemetryStreamBatchFlags.None,
    GuestTelemetryBatch? Batch = null,
    TelemetryStreamCreditAck? CreditAck = null,
    TelemetryStreamControlUpdate? Control = null,
    TelemetryMemoryArtifactChunk? MemoryArtifactChunk = null);

/// <summary>
/// Native AOT-safe, zero-reflection, string-interned, DeflateFastest-compressed binary
/// wire protocol for persistent SVA1-authenticated HvSocket telemetry push streaming.
/// Preserves wire <see cref="ProtocolVersion"/> 1 compatibility via an optional self-describing
/// trailing extension block (<c>SVE2</c>) after <c>icons</c>.
/// All decoded counts and lengths are strictly bounded to prevent untrusted-guest OOM/DoS.
/// </summary>
public static class TelemetryStreamProtocol
{
    private enum ExtensionSubBlockKind : byte
    {
        CategoryDropDelta = 1,
        FileExtensions = 2,
        RegistryStartKeys = 3,
        NetworkStartKeys = 4,
        ProcessCpuDeltas = 5,
        ApiExtensions = 6,
        ProcessImageSignatures = 7,
        NetworkExtensions = 8,
        RegistryExtensions = 9,
        StructuredEtwEvents = 10,
        ScriptAndAmsiBlobs = 11,
        ImageSignatureExtensions = 12,
        ImageSignatureStaticMetrics = 13,
        ImageSignatureLiveHeaders = 14,
        PendingProcessStarts = 15,
    }

    public const int ProtocolVersion = 1;
    public const int DefaultMaxCredits = 8;
    public const int ReservedCriticalCredits = 1;
    public const int MaxCompressedFrameBytes = 8 * 1024 * 1024;
    public const int MaxDecompressedFrameBytes = 24 * 1024 * 1024;
    public const int MaxStringsPerBatch = 65_536;
    public const int MaxStringUtf8Bytes = 64 * 1024;
    private const int MaxStringTableUtf8Bytes = 6 * 1024 * 1024;
    public const int MaxProcessesPerBatch = 4_000;
    public const int MaxEventsPerCategoryPerBatch = 16_000;
    public const int MaxSignalsPerBatch = 4_000;
    public const int MaxHealthMetricsPerBatch = 512;
    public const int MaxIconsPerBatch = 256;
    public const int MaxImageSignaturesPerBatch = 256;
    public const int MaxImageSignatureCertBlobBytes = 256 * 1024;
    public const int MaxImageSignatureCertBytesPerBatch = 512 * 1024;
    public const int MaxImageSignatureSubBlockBytes = 1024 * 1024;
    public const int MaxStructuredEtwEventsPerBatch = 8_000;
    public const int MaxScriptBlobsPerBatch = 64;
    public const int MaxScriptBlobUtf8Bytes = 32 * 1024;
    public const int MaxScriptBlobTotalUtf8BytesPerBatch = 256 * 1024;
    public const int MaxScriptBlobSubBlockBytes = 384 * 1024;
    public const int MaxMemoryArtifactChunkBytes = 256 * 1024;
    public const int MaxMemoryArtifactFrameBytes = MaxMemoryArtifactChunkBytes + 4096;
    public const int MaxMemoryArtifactTotalBytes = 16 * 1024 * 1024;
    public const uint ExtensionTrailerMagic = 0x53564532u; // "SVE2"

    private const byte ExtensionTrailerVersion = 1;
    private const int MaxExtensionSubBlocks = 32;
    private const byte CompressionNone = 0;
    private const byte CompressionDeflate = 1;
    private const int CompressionThresholdBytes = 256;
    private const int FrameHeaderSize = 6; // version(1) + kind(1) + length(4)

    public static async Task WriteFrameAsync(
        Stream stream,
        TelemetryStreamFrame frame,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(frame);

        using var payloadWriter = new PooledBufferWriter(512);
        EncodePayloadToWriter(frame, payloadWriter);
        int payloadLength = payloadWriter.WrittenCount;
        if (payloadLength > MaxCompressedFrameBytes)
        {
            throw new InvalidOperationException(
                $"Encoded telemetry stream frame size {payloadLength} exceeds limit {MaxCompressedFrameBytes}.");
        }

        byte[] header = ArrayPool<byte>.Shared.Rent(FrameHeaderSize);
        try
        {
            header[0] = ProtocolVersion;
            header[1] = (byte)frame.Kind;
            BinaryPrimitives.WriteInt32LittleEndian(header.AsSpan(2, 4), payloadLength);

            await stream.WriteAsync(header.AsMemory(0, FrameHeaderSize), cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(header);
        }

        if (payloadLength > 0)
        {
            await stream.WriteAsync(payloadWriter.WrittenMemory, cancellationToken).ConfigureAwait(false);
        }

        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public static async Task<TelemetryStreamFrame?> ReadFrameAsync(
        Stream stream,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);

        TelemetryStreamFrameKind kind;
        int payloadLength;

        byte[] header = ArrayPool<byte>.Shared.Rent(FrameHeaderSize);
        try
        {
            if (!await ReadExactOrEofAsync(stream, header.AsMemory(0, FrameHeaderSize), cancellationToken).ConfigureAwait(false))
            {
                return null;
            }

            byte version = header[0];
            if (version != ProtocolVersion)
            {
                throw new InvalidDataException($"Unsupported telemetry stream protocol version {version}.");
            }

            kind = (TelemetryStreamFrameKind)header[1];
            payloadLength = BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(2, 4));
            if (payloadLength < 0 || payloadLength > MaxCompressedFrameBytes)
            {
                throw new InvalidDataException($"Invalid telemetry stream frame length {payloadLength}.");
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(header);
        }

        if (payloadLength == 0)
        {
            return DecodePayload(kind, ReadOnlySpan<byte>.Empty);
        }

        byte[] payload = ArrayPool<byte>.Shared.Rent(payloadLength);
        try
        {
            if (!await ReadExactOrEofAsync(stream, payload.AsMemory(0, payloadLength), cancellationToken).ConfigureAwait(false))
            {
                throw new EndOfStreamException("Telemetry stream ended mid-frame.");
            }

            return DecodePayload(kind, payload.AsSpan(0, payloadLength));
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(payload);
        }
    }

    public static byte[] EncodePayload(TelemetryStreamFrame frame)
    {
        ArgumentNullException.ThrowIfNull(frame);

        using var writer = new PooledBufferWriter(512);
        EncodePayloadToWriter(frame, writer);
        return writer.WrittenCount == 0 ? [] : writer.WrittenSpan.ToArray();
    }

    public static TelemetryStreamFrame DecodePayload(TelemetryStreamFrameKind kind, ReadOnlySpan<byte> payload)
    {
        switch (kind)
        {
            case TelemetryStreamFrameKind.Heartbeat:
                return new TelemetryStreamFrame(TelemetryStreamFrameKind.Heartbeat);

            case TelemetryStreamFrameKind.CreditAck:
            {
                if (payload.Length != 14)
                {
                    throw new InvalidDataException($"Invalid CreditAck frame size {payload.Length}.");
                }

                long ackedSeq = BinaryPrimitives.ReadInt64LittleEndian(payload[..8]);
                int credits = BinaryPrimitives.ReadInt32LittleEndian(payload.Slice(8, 4));
                bool killSwitch = payload[12] != 0;
                bool apiHooking = payload[13] != 0;
                return new TelemetryStreamFrame(
                    TelemetryStreamFrameKind.CreditAck,
                    CreditAck: new TelemetryStreamCreditAck(ackedSeq, credits, killSwitch, apiHooking));
            }

            case TelemetryStreamFrameKind.Control:
            {
                if (payload.Length != 3)
                {
                    throw new InvalidDataException($"Invalid Control frame size {payload.Length}.");
                }

                return new TelemetryStreamFrame(
                    TelemetryStreamFrameKind.Control,
                    Control: new TelemetryStreamControlUpdate(
                        payload[0] != 0,
                        payload[1] != 0,
                        payload[2] != 0));
            }

            case TelemetryStreamFrameKind.Batch:
            case TelemetryStreamFrameKind.DyingGasp:
            {
                if (payload.Length < 1)
                {
                    throw new InvalidDataException("Empty telemetry batch frame.");
                }

                byte compression = payload[0];
                if (compression == CompressionNone)
                {
                    (GuestTelemetryBatch batch, TelemetryStreamBatchFlags flags) = DecodeBatchBinary(payload[1..]);
                    return new TelemetryStreamFrame(kind, flags, Batch: batch);
                }

                if (compression == CompressionDeflate)
                {
                    using var decompressed = new PooledBufferWriter(Math.Min(Math.Max(payload.Length * 4, 4096), 256 * 1024));
                    DecompressBounded(payload[1..], MaxDecompressedFrameBytes, decompressed);
                    (GuestTelemetryBatch batch, TelemetryStreamBatchFlags flags) = DecodeBatchBinary(decompressed.WrittenSpan);
                    return new TelemetryStreamFrame(kind, flags, Batch: batch);
                }

                throw new InvalidDataException($"Unsupported telemetry compression mode {compression}.");
            }

            case TelemetryStreamFrameKind.MemoryArtifactChunk:
            {
                if (payload.Length < 1)
                {
                    throw new InvalidDataException("Empty memory artifact chunk frame.");
                }

                byte compression = payload[0];
                if (compression == CompressionNone)
                {
                    ReadOnlySpan<byte> rawSpan = payload[1..];
                    if (rawSpan.Length > MaxMemoryArtifactFrameBytes)
                    {
                        throw new InvalidDataException(
                            $"Uncompressed memory artifact chunk frame exceeded hard limit {MaxMemoryArtifactFrameBytes} bytes.");
                    }

                    TelemetryMemoryArtifactChunk chunk = DecodeMemoryArtifactChunkBinary(rawSpan);
                    return new TelemetryStreamFrame(kind, MemoryArtifactChunk: chunk);
                }

                if (compression == CompressionDeflate)
                {
                    using var decompressed = new PooledBufferWriter(Math.Min(Math.Max(payload.Length * 2, 4096), MaxMemoryArtifactFrameBytes));
                    DecompressBounded(payload[1..], MaxMemoryArtifactFrameBytes, decompressed);
                    TelemetryMemoryArtifactChunk chunk = DecodeMemoryArtifactChunkBinary(decompressed.WrittenSpan);
                    return new TelemetryStreamFrame(kind, MemoryArtifactChunk: chunk);
                }

                throw new InvalidDataException($"Unsupported telemetry compression mode {compression}.");
            }

            default:
                throw new InvalidDataException($"Unknown telemetry stream frame kind {(byte)kind}.");
        }
    }

    private static void EncodePayloadToWriter(TelemetryStreamFrame frame, PooledBufferWriter output)
    {
        switch (frame.Kind)
        {
            case TelemetryStreamFrameKind.Heartbeat:
                return;

            case TelemetryStreamFrameKind.CreditAck:
            {
                TelemetryStreamCreditAck ack = frame.CreditAck
                    ?? throw new ArgumentException("CreditAck payload is required.", nameof(frame));
                Span<byte> buf = output.GetSpan(14);
                BinaryPrimitives.WriteInt64LittleEndian(buf[..8], ack.AckedSequence);
                BinaryPrimitives.WriteInt32LittleEndian(buf.Slice(8, 4), ack.GrantedCredits);
                buf[12] = ack.KillSwitchActive ? (byte)1 : (byte)0;
                buf[13] = ack.ApiHookingEnabled ? (byte)1 : (byte)0;
                output.Advance(14);
                return;
            }

            case TelemetryStreamFrameKind.Control:
            {
                TelemetryStreamControlUpdate ctrl = frame.Control
                    ?? throw new ArgumentException("Control payload is required.", nameof(frame));
                Span<byte> buf = output.GetSpan(3);
                buf[0] = ctrl.TelemetryEnabled ? (byte)1 : (byte)0;
                buf[1] = ctrl.ApiHookingEnabled ? (byte)1 : (byte)0;
                buf[2] = ctrl.KillSwitchActive ? (byte)1 : (byte)0;
                output.Advance(3);
                return;
            }

            case TelemetryStreamFrameKind.Batch:
            case TelemetryStreamFrameKind.DyingGasp:
            {
                GuestTelemetryBatch batch = frame.Batch
                    ?? throw new ArgumentException("Batch payload is required.", nameof(frame));
                using var raw = new PooledBufferWriter(2048);
                EncodeBatchBinary(batch, frame.Flags, raw);
                WriteCompressedOrRaw(raw.WrittenSpan, output);
                return;
            }

            case TelemetryStreamFrameKind.MemoryArtifactChunk:
            {
                TelemetryMemoryArtifactChunk chunk = frame.MemoryArtifactChunk
                    ?? throw new ArgumentException("MemoryArtifactChunk payload is required.", nameof(frame));
                using var raw = new PooledBufferWriter((chunk.ChunkBytes?.Length ?? 0) + 256);
                EncodeMemoryArtifactChunkBinary(chunk, raw);
                WriteCompressedOrRaw(raw.WrittenSpan, output);
                return;
            }

            default:
                throw new InvalidDataException($"Unknown telemetry stream frame kind {(byte)frame.Kind}.");
        }
    }

    private static void WriteCompressedOrRaw(ReadOnlySpan<byte> raw, PooledBufferWriter output)
    {
        if (raw.Length < CompressionThresholdBytes)
        {
            WriteByte(output, CompressionNone);
            WriteRawBytes(output, raw);
            return;
        }

        using var compressed = new PooledBufferWriter(Math.Max(raw.Length / 3 + 32, 256));
        WriteByte(compressed, CompressionDeflate);
        using (var sink = new PooledBufferWriteStream(compressed))
        using (var deflate = new DeflateStream(sink, CompressionLevel.Fastest, leaveOpen: true))
        {
            deflate.Write(raw);
        }

        if (compressed.WrittenCount >= raw.Length + 1)
        {
            WriteByte(output, CompressionNone);
            WriteRawBytes(output, raw);
            return;
        }

        WriteRawBytes(output, compressed.WrittenSpan);
    }

    private static void DecompressBounded(
        ReadOnlySpan<byte> compressed,
        int maxDecompressedBytes,
        PooledBufferWriter destination)
    {
        byte[] rentedInput = ArrayPool<byte>.Shared.Rent(Math.Max(compressed.Length, 1));
        byte[] chunk = ArrayPool<byte>.Shared.Rent(16 * 1024);
        try
        {
            compressed.CopyTo(rentedInput);
            using var input = new MemoryStream(rentedInput, 0, compressed.Length, writable: false);
            using var deflate = new DeflateStream(input, CompressionMode.Decompress);

            int total = 0;
            while (true)
            {
                int read = deflate.Read(chunk, 0, chunk.Length);
                if (read == 0)
                {
                    break;
                }

                total += read;
                if (total > maxDecompressedBytes)
                {
                    throw new InvalidDataException(
                        $"Decompressed telemetry frame exceeded hard limit {maxDecompressedBytes} bytes.");
                }

                WriteRawBytes(destination, chunk.AsSpan(0, read));
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(chunk);
            ArrayPool<byte>.Shared.Return(rentedInput);
        }
    }

    private static void EncodeBatchBinary(
        GuestTelemetryBatch batch,
        TelemetryStreamBatchFlags flags,
        PooledBufferWriter output)
    {
        var stringIndex = new Dictionary<string, int>(StringComparer.Ordinal);
        var strings = new List<string>(256);

        int Intern(string? value)
        {
            if (value is null)
            {
                return -1;
            }

            if (stringIndex.TryGetValue(value, out int existing))
            {
                return existing;
            }

            int idx = strings.Count;
            strings.Add(value);
            stringIndex[value] = idx;
            return idx;
        }

        // Write body first so string table is complete, then prepend string table.
        using var body = new PooledBufferWriter(2048);

        WriteByte(body, (byte)flags);
        WriteInt64(body, batch.LastSequence);
        WriteInt32(body, Intern(batch.AgentInstanceId));
        WriteBool(body, batch.ProcessRevision.HasValue);
        WriteInt64(body, batch.ProcessRevision ?? 0);

        IReadOnlyList<TelemetryProcessRecord> processes = batch.Processes ?? [];
        WriteInt32(body, processes.Count);
        for (int i = 0; i < processes.Count; i++)
        {
            TelemetryProcessRecord p = processes[i];
            WriteInt32(body, p.ProcessId);
            WriteInt32(body, p.ParentProcessId);
            WriteInt32(body, Intern(p.ImageName));
            WriteInt32(body, Intern(p.ImagePath));
            WriteInt32(body, Intern(p.CommandLine));
            WriteInt64(body, p.StartedAtUtc.UtcTicks);
            WriteBool(body, p.ExitedAtUtc.HasValue);
            WriteInt64(body, p.ExitedAtUtc?.UtcTicks ?? 0);
            WriteBool(body, p.ExitCode.HasValue);
            WriteInt32(body, p.ExitCode ?? 0);
            WriteBool(body, p.IsAlive);
            WriteBool(body, p.IsTrackedRoot);
            WriteByte(body, (byte)p.Source);
            WriteUInt64(body, p.ProcessStartKey);
            WriteUInt64(body, p.ParentProcessStartKey);
            WriteInt32(body, p.CreatorProcessId);
            WriteInt32(body, Intern(p.CreationMethod));
        }

        IReadOnlyList<TelemetryFileEvent> files = batch.Files ?? [];
        bool hasFileExtensions = false;
        WriteInt32(body, files.Count);
        for (int i = 0; i < files.Count; i++)
        {
            TelemetryFileEvent f = files[i];
            if (!hasFileExtensions && (f.OldPath is not null || f.ProcessStartKey != 0))
            {
                hasFileExtensions = true;
            }

            WriteInt64(body, f.Sequence);
            WriteInt64(body, f.TimestampUtc.UtcTicks);
            WriteInt32(body, Intern(f.Action));
            WriteInt32(body, Intern(f.Path));
            WriteInt32(body, Intern(f.ProcessName));
            WriteInt32(body, f.ProcessId);
            WriteInt64(body, f.SizeBytes);
            WriteInt32(body, Intern(f.Sha256));
            WriteBool(body, f.CanExtract);
            WriteByte(body, (byte)f.Source);
        }

        IReadOnlyList<TelemetryRegistryEvent> registry = batch.Registry ?? [];
        bool hasRegistryStartKeys = false;
        WriteInt32(body, registry.Count);
        for (int i = 0; i < registry.Count; i++)
        {
            TelemetryRegistryEvent r = registry[i];
            if (!hasRegistryStartKeys && r.ProcessStartKey != 0)
            {
                hasRegistryStartKeys = true;
            }

            WriteInt64(body, r.Sequence);
            WriteInt64(body, r.TimestampUtc.UtcTicks);
            WriteInt32(body, Intern(r.Action));
            WriteInt32(body, Intern(r.KeyPath));
            WriteInt32(body, Intern(r.ValueName));
            WriteInt32(body, Intern(r.ValueData));
            WriteInt32(body, Intern(r.ProcessName));
            WriteInt32(body, r.ProcessId);
            WriteBool(body, r.IsPersistence);
            WriteByte(body, (byte)r.Source);
        }

        IReadOnlyList<TelemetryNetworkEvent> network = batch.Network ?? [];
        bool hasNetworkStartKeys = false;
        WriteInt32(body, network.Count);
        for (int i = 0; i < network.Count; i++)
        {
            TelemetryNetworkEvent n = network[i];
            if (!hasNetworkStartKeys && n.ProcessStartKey != 0)
            {
                hasNetworkStartKeys = true;
            }

            WriteInt64(body, n.Sequence);
            WriteInt64(body, n.TimestampUtc.UtcTicks);
            WriteInt32(body, Intern(n.Protocol));
            WriteInt32(body, Intern(n.RemoteEndpoint));
            WriteInt32(body, Intern(n.DomainName));
            WriteUInt16(body, n.RemotePort);
            WriteInt32(body, Intern(n.ProcessName));
            WriteInt32(body, n.ProcessId);
            WriteBool(body, n.IsBlocked);
            WriteInt64(body, n.BytesSent);
            WriteByte(body, (byte)n.Source);
        }

        IReadOnlyList<TelemetryApiEvent> apiEvents = batch.ApiEvents ?? [];
        WriteInt32(body, apiEvents.Count);
        for (int i = 0; i < apiEvents.Count; i++)
        {
            TelemetryApiEvent a = apiEvents[i];
            WriteInt64(body, a.Sequence);
            WriteInt64(body, a.TimestampUtc.UtcTicks);
            WriteUInt32(body, a.ApiId);
            WriteInt32(body, Intern(a.Category));
            WriteInt32(body, Intern(a.ApiName));
            WriteInt32(body, Intern(a.ModuleName));
            WriteInt32(body, Intern(a.ArgumentsSummary));
            WriteInt32(body, Intern(a.ReturnStatus));
            WriteInt32(body, Intern(a.ProcessName));
            WriteInt32(body, a.ProcessId);
            WriteInt32(body, a.ThreadId);
            WriteUInt64(body, a.ProcessStartKey);
            WriteUInt32(body, a.CallerTrustTier);
            WriteInt32(body, Intern(a.CallerModule));
            WriteUInt32(body, a.Flags);
            WriteInt32(body, Intern(a.Detail));
            WriteByte(body, (byte)a.Source);
        }

        IReadOnlyList<TelemetrySecuritySignal> signals = batch.SecuritySignals ?? [];
        WriteInt32(body, signals.Count);
        for (int i = 0; i < signals.Count; i++)
        {
            TelemetrySecuritySignal s = signals[i];
            WriteInt64(body, s.Sequence);
            WriteInt64(body, s.TimestampUtc.UtcTicks);
            WriteInt32(body, Intern(s.SignalCode));
            WriteInt32(body, Intern(s.Category));
            WriteByte(body, (byte)s.Severity);
            WriteByte(body, (byte)s.TrustLevel);
            WriteInt32(body, s.Score);
            WriteInt32(body, Intern(s.Summary));
            WriteInt32(body, Intern(s.Detail));
            WriteInt32(body, Intern(s.ProcessName));
            WriteInt32(body, s.ProcessId);
            WriteUInt64(body, s.ProcessStartKey);
            WriteByte(body, (byte)s.Source);
        }

        IReadOnlyList<TelemetryHealthMetric> health = batch.HealthMetrics ?? [];
        WriteInt32(body, health.Count);
        for (int i = 0; i < health.Count; i++)
        {
            TelemetryHealthMetric h = health[i];
            WriteInt64(body, h.TimestampUtc.UtcTicks);
            WriteInt32(body, Intern(h.SessionName));
            WriteInt64(body, h.EventsLost);
            WriteInt64(body, h.RealTimeBuffersLost);
            WriteInt64(body, h.RingDropped);
            WriteInt64(body, h.HookRingDropped);
            WriteBool(body, h.BulkSheddingActive);
            WriteInt32(body, Intern(h.Detail));
        }

        int iconCount = batch.ProcessIconsBase64?.Count ?? 0;
        WriteInt32(body, iconCount);
        if (batch.ProcessIconsBase64 is not null)
        {
            foreach (KeyValuePair<string, string> pair in batch.ProcessIconsBase64)
            {
                WriteInt32(body, Intern(pair.Key));
                WriteInt32(body, Intern(pair.Value));
            }
        }

        // Optional backward-compatible self-describing extension trailer ("SVE2") appended after icons.
        bool hasDropDelta = batch.CategoryDropDelta is not null;
        IReadOnlyList<TelemetryProcessCpuDelta>? cpuDeltas = batch.ProcessCpuDeltas;
        bool hasCpuDeltas = cpuDeltas is { Count: > 0 };
        bool hasApiExtensions = false;
        for (int i = 0; i < apiEvents.Count; i++)
        {
            if (apiEvents[i].TargetProcessId != 0 || apiEvents[i].AuxPort != 0)
            {
                hasApiExtensions = true;
                break;
            }
        }

        IReadOnlyList<GuestProcessImageSignatureEvent>? imageSignatures = batch.ProcessImageSignatures;
        bool hasImageSignatures = imageSignatures is { Count: > 0 };

        bool hasNetworkExtensions = false;
        for (int i = 0; i < network.Count; i++)
        {
            TelemetryNetworkEvent n = network[i];
            if (n.SourcePort != 0 || n.DnsQueryType != 0 || n.DnsStatus != 0 || n.Outcome is not null)
            {
                hasNetworkExtensions = true;
                break;
            }
        }

        bool hasRegistryExtensions = false;
        for (int i = 0; i < registry.Count; i++)
        {
            if (registry[i].DataSizeBytes != 0)
            {
                hasRegistryExtensions = true;
                break;
            }
        }

        IReadOnlyList<TelemetryStructuredEtwEvent>? structuredEtw = batch.StructuredEtwEvents;
        bool hasStructuredEtw = structuredEtw is { Count: > 0 };

        IReadOnlyList<TelemetryScriptBlobEvent>? scriptBlobs = batch.ScriptBlobs;
        bool hasScriptBlobs = scriptBlobs is { Count: > 0 };

        bool hasImageSignatureExtensions = false;
        bool hasImageSignatureStaticMetrics = false;
        int liveHeaderCount = 0;
        if (hasImageSignatures)
        {
            int sigCheckCount = Math.Min(imageSignatures!.Count, MaxImageSignaturesPerBatch);
            for (int i = 0; i < sigCheckCount; i++)
            {
                GuestProcessImageSignatureEvent sig = imageSignatures[i];
                if (sig.ImageKind != GuestImageKind.ProcessExe
                    || sig.StaticStructuralAnomalies != StaticStructuralAnomalies.None
                    || sig.StaticCapabilityBits != StaticCapabilityBits.None)
                {
                    hasImageSignatureExtensions = true;
                }

                if (sig.ArchitectureCode != 0
                    || sig.MaxEntropyCenti != 0
                    || sig.ImportCount != 0
                    || sig.StaticMetricsFlags != 0)
                {
                    hasImageSignatureStaticMetrics = true;
                }

                if (sig.MismatchedLiveHeader is not null)
                {
                    liveHeaderCount++;
                }
            }
        }

        int pendingStartCount = processes.Count(static process => process.IsStartPending);
        int subBlockCount = (hasDropDelta ? 1 : 0)
            + (hasFileExtensions ? 1 : 0)
            + (hasRegistryStartKeys ? 1 : 0)
            + (hasNetworkStartKeys ? 1 : 0)
            + (hasCpuDeltas ? 1 : 0)
            + (hasApiExtensions ? 1 : 0)
            + (hasImageSignatures ? 1 : 0)
            + (hasNetworkExtensions ? 1 : 0)
            + (hasRegistryExtensions ? 1 : 0)
            + (hasStructuredEtw ? 1 : 0)
            + (hasScriptBlobs ? 1 : 0)
            + (hasImageSignatureExtensions ? 1 : 0)
            + (hasImageSignatureStaticMetrics ? 1 : 0)
            + (liveHeaderCount > 0 ? 1 : 0)
            + (pendingStartCount > 0 ? 1 : 0);

        if (subBlockCount > 0)
        {
            WriteUInt32(body, ExtensionTrailerMagic);
            WriteByte(body, ExtensionTrailerVersion);
            WriteInt32(body, subBlockCount);

            if (hasDropDelta)
            {
                TelemetryCategoryDropDelta drops = batch.CategoryDropDelta!;
                WriteByte(body, (byte)ExtensionSubBlockKind.CategoryDropDelta);
                WriteInt32(body, 7 * sizeof(long));
                WriteInt64(body, drops.FileReadDropped);
                WriteInt64(body, drops.FileMutationDropped);
                WriteInt64(body, drops.RegistryDropped);
                WriteInt64(body, drops.NetworkDropped);
                WriteInt64(body, drops.ApiDropped);
                WriteInt64(body, drops.SignalDropped);
                WriteInt64(body, drops.ApiShed);
            }

            if (hasFileExtensions)
            {
                WriteByte(body, (byte)ExtensionSubBlockKind.FileExtensions);
                WriteInt32(body, sizeof(int) + (files.Count * (sizeof(int) + sizeof(ulong))));
                WriteInt32(body, files.Count);
                for (int i = 0; i < files.Count; i++)
                {
                    TelemetryFileEvent f = files[i];
                    WriteInt32(body, Intern(f.OldPath));
                    WriteUInt64(body, f.ProcessStartKey);
                }
            }

            if (hasRegistryStartKeys)
            {
                WriteByte(body, (byte)ExtensionSubBlockKind.RegistryStartKeys);
                WriteInt32(body, sizeof(int) + (registry.Count * sizeof(ulong)));
                WriteInt32(body, registry.Count);
                for (int i = 0; i < registry.Count; i++)
                {
                    WriteUInt64(body, registry[i].ProcessStartKey);
                }
            }

            if (hasNetworkStartKeys)
            {
                WriteByte(body, (byte)ExtensionSubBlockKind.NetworkStartKeys);
                WriteInt32(body, sizeof(int) + (network.Count * sizeof(ulong)));
                WriteInt32(body, network.Count);
                for (int i = 0; i < network.Count; i++)
                {
                    WriteUInt64(body, network[i].ProcessStartKey);
                }
            }

            if (hasCpuDeltas)
            {
                int cpuCount = Math.Min(cpuDeltas!.Count, MaxProcessesPerBatch);
                WriteByte(body, (byte)ExtensionSubBlockKind.ProcessCpuDeltas);
                WriteInt32(body, sizeof(int) + (cpuCount * 40));
                WriteInt32(body, cpuCount);
                for (int i = 0; i < cpuCount; i++)
                {
                    TelemetryProcessCpuDelta c = cpuDeltas[i];
                    WriteInt32(body, c.ProcessId);
                    WriteUInt64(body, c.ProcessStartKey);
                    WriteInt64(body, BitConverter.DoubleToInt64Bits(c.CpuPercent));
                    WriteInt64(body, c.KernelTicksDelta);
                    WriteInt64(body, c.UserTicksDelta);
                    WriteInt32(body, c.SampleWindowMs);
                }
            }

            if (hasApiExtensions)
            {
                WriteByte(body, (byte)ExtensionSubBlockKind.ApiExtensions);
                WriteInt32(body, sizeof(int) + (apiEvents.Count * (sizeof(int) + sizeof(ushort))));
                WriteInt32(body, apiEvents.Count);
                for (int i = 0; i < apiEvents.Count; i++)
                {
                    TelemetryApiEvent a = apiEvents[i];
                    WriteInt32(body, a.TargetProcessId);
                    WriteUInt16(body, a.AuxPort);
                }
            }

            if (hasImageSignatures)
            {
                // Write Tag 7 into a temporary PooledBufferWriter so raw length-prefixed PKCS#7 blobs
                // NEVER touch the 64 KiB string table while short metadata strings are still interned.
                int sigCount = Math.Min(imageSignatures!.Count, MaxImageSignaturesPerBatch);
                var rawBlobs = new List<byte[]>();
                var blobIndexByHash = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                int[] blobIndices = new int[sigCount];
                int totalRawCertBytes = 0;

                for (int i = 0; i < sigCount; i++)
                {
                    GuestProcessImageSignatureEvent sig = imageSignatures[i];
                    byte[]? der = sig.EmbeddedPkcs7Der;
                    if (der is not { Length: > 0 })
                    {
                        blobIndices[i] = -1;
                        continue;
                    }

                    if (der.Length > MaxImageSignatureCertBlobBytes)
                    {
                        throw new InvalidOperationException(
                            $"Image signature PKCS#7 blob length {der.Length} exceeds limit {MaxImageSignatureCertBlobBytes}.");
                    }

                    string? dedupeHash = sig.CertBlobSha256Hex;
                    if (!string.IsNullOrEmpty(dedupeHash) && blobIndexByHash.TryGetValue(dedupeHash, out int existingIdx))
                    {
                        blobIndices[i] = existingIdx;
                        continue;
                    }

                    totalRawCertBytes = checked(totalRawCertBytes + der.Length);
                    if (totalRawCertBytes > MaxImageSignatureCertBytesPerBatch)
                    {
                        throw new InvalidOperationException(
                            $"Image signature batch raw cert bytes {totalRawCertBytes} exceeds limit {MaxImageSignatureCertBytesPerBatch}.");
                    }

                    int newIdx = rawBlobs.Count;
                    rawBlobs.Add(der);
                    if (!string.IsNullOrEmpty(dedupeHash))
                    {
                        blobIndexByHash[dedupeHash] = newIdx;
                    }

                    blobIndices[i] = newIdx;
                }

                using var sigWriter = new PooledBufferWriter(Math.Max(1024, totalRawCertBytes + (sigCount * 96)));
                WriteInt32(sigWriter, rawBlobs.Count);
                for (int i = 0; i < rawBlobs.Count; i++)
                {
                    WriteInt32(sigWriter, rawBlobs[i].Length);
                    WriteRawBytes(sigWriter, rawBlobs[i]);
                }

                WriteInt32(sigWriter, sigCount);
                for (int i = 0; i < sigCount; i++)
                {
                    GuestProcessImageSignatureEvent sig = imageSignatures[i];
                    WriteInt32(sigWriter, sig.ProcessId);
                    WriteUInt64(sigWriter, sig.ProcessStartKey);
                    WriteInt32(sigWriter, Intern(sig.ImagePath));
                    WriteInt64(sigWriter, sig.FileSizeBytes);
                    WriteUInt32(sigWriter, sig.TimeDateStamp);
                    WriteUInt32(sigWriter, sig.SizeOfImage);
                    WriteUInt32(sigWriter, sig.CheckSum);
                    WriteByte(sigWriter, (byte)sig.LiveHeaderState);
                    WriteUInt32(sigWriter, (uint)sig.StaticFlags);
                    WriteByte(sigWriter, (byte)sig.Marker);
                    WriteInt32(sigWriter, Intern(sig.AuthentihashSha256Hex));
                    WriteInt32(sigWriter, Intern(sig.CertBlobSha256Hex));
                    WriteInt32(sigWriter, blobIndices[i]);
                    WriteInt32(sigWriter, Intern(sig.CompanyName));
                    WriteInt32(sigWriter, Intern(sig.ProductName));
                    WriteInt32(sigWriter, Intern(sig.OriginalFileName));
                    WriteInt64(sigWriter, sig.ObservedAtUtc.UtcTicks);
                }

                if (sigWriter.WrittenCount > MaxImageSignatureSubBlockBytes)
                {
                    throw new InvalidOperationException(
                        $"Encoded ProcessImageSignatures sub-block size {sigWriter.WrittenCount} exceeds limit {MaxImageSignatureSubBlockBytes}.");
                }

                WriteByte(body, (byte)ExtensionSubBlockKind.ProcessImageSignatures);
                WriteInt32(body, sigWriter.WrittenCount);
                WriteRawBytes(body, sigWriter.WrittenSpan);
            }

            if (hasNetworkExtensions)
            {
                WriteByte(body, (byte)ExtensionSubBlockKind.NetworkExtensions);
                WriteInt32(body, sizeof(int) + (network.Count * (sizeof(ushort) + sizeof(ushort) + sizeof(int) + sizeof(int))));
                WriteInt32(body, network.Count);
                for (int i = 0; i < network.Count; i++)
                {
                    TelemetryNetworkEvent n = network[i];
                    WriteUInt16(body, n.SourcePort);
                    WriteUInt16(body, n.DnsQueryType);
                    WriteInt32(body, n.DnsStatus);
                    WriteInt32(body, Intern(n.Outcome));
                }
            }

            if (hasRegistryExtensions)
            {
                WriteByte(body, (byte)ExtensionSubBlockKind.RegistryExtensions);
                WriteInt32(body, sizeof(int) + (registry.Count * sizeof(long)));
                WriteInt32(body, registry.Count);
                for (int i = 0; i < registry.Count; i++)
                {
                    WriteInt64(body, registry[i].DataSizeBytes);
                }
            }

            if (hasStructuredEtw)
            {
                int etwCount = Math.Min(structuredEtw!.Count, MaxStructuredEtwEventsPerBatch);
                using var etwWriter = new PooledBufferWriter(Math.Max(256, etwCount * 64));
                WriteInt32(etwWriter, etwCount);
                for (int i = 0; i < etwCount; i++)
                {
                    TelemetryStructuredEtwEvent e = structuredEtw[i];
                    WriteInt64(etwWriter, e.Sequence);
                    WriteInt64(etwWriter, e.TimestampUtc.UtcTicks);
                    WriteByte(etwWriter, (byte)e.Kind);
                    WriteInt32(etwWriter, e.ProcessId);
                    WriteUInt64(etwWriter, e.ProcessStartKey);
                    WriteInt32(etwWriter, Intern(e.ProcessName));
                    WriteInt32(etwWriter, Intern(e.Action));
                    WriteInt32(etwWriter, Intern(e.Target));
                    WriteInt32(etwWriter, Intern(e.Detail));
                    WriteInt32(etwWriter, Intern(e.Extra));
                    WriteInt32(etwWriter, e.TargetProcessId);
                    WriteUInt64(etwWriter, e.TargetProcessStartKey);
                    WriteUInt32(etwWriter, e.Flags);
                    WriteUInt16(etwWriter, e.AuxPort);
                    WriteByte(etwWriter, e.SignatureLevel);
                    WriteByte(etwWriter, e.SignatureType);
                }

                WriteByte(body, (byte)ExtensionSubBlockKind.StructuredEtwEvents);
                WriteInt32(body, etwWriter.WrittenCount);
                WriteRawBytes(body, etwWriter.WrittenSpan);
            }

            if (hasScriptBlobs)
            {
                // Raw length-prefixed UTF-8 content stays OUTSIDE the 64 KiB string table.
                int blobLimit = Math.Min(scriptBlobs!.Count, MaxScriptBlobsPerBatch);
                using var blobWriter = new PooledBufferWriter(4096);
                var encodedBlobs = new List<(TelemetryScriptBlobEvent Ev, byte[] ContentUtf8, bool Truncated)>(blobLimit);
                int totalContentBytes = 0;
                for (int i = 0; i < blobLimit; i++)
                {
                    TelemetryScriptBlobEvent b = scriptBlobs[i];
                    byte[] rawUtf8 = string.IsNullOrEmpty(b.Content)
                        ? []
                        : Encoding.UTF8.GetBytes(b.Content);
                    bool truncated = b.IsTruncated;
                    if (rawUtf8.Length > MaxScriptBlobUtf8Bytes)
                    {
                        rawUtf8 = TruncateUtf8Safe(rawUtf8, MaxScriptBlobUtf8Bytes);
                        truncated = true;
                    }

                    if (totalContentBytes + rawUtf8.Length > MaxScriptBlobTotalUtf8BytesPerBatch)
                    {
                        break;
                    }

                    totalContentBytes += rawUtf8.Length;
                    encodedBlobs.Add((b, rawUtf8, truncated));
                }

                WriteInt32(blobWriter, encodedBlobs.Count);
                for (int i = 0; i < encodedBlobs.Count; i++)
                {
                    (TelemetryScriptBlobEvent b, byte[] contentUtf8, bool truncated) = encodedBlobs[i];
                    WriteInt64(blobWriter, b.Sequence);
                    WriteInt64(blobWriter, b.TimestampUtc.UtcTicks);
                    WriteByte(blobWriter, (byte)b.Kind);
                    WriteInt32(blobWriter, b.ProcessId);
                    WriteUInt64(blobWriter, b.ProcessStartKey);
                    WriteInt32(blobWriter, Intern(b.ProcessName));
                    WriteInt32(blobWriter, Intern(b.ScriptId));
                    WriteInt32(blobWriter, Intern(b.ContentHashHex));
                    WriteInt32(blobWriter, Intern(b.PathOrAppName));
                    WriteBool(blobWriter, truncated);
                    WriteInt32(blobWriter, contentUtf8.Length);
                    if (contentUtf8.Length > 0)
                    {
                        WriteRawBytes(blobWriter, contentUtf8);
                    }
                }

                if (blobWriter.WrittenCount > MaxScriptBlobSubBlockBytes)
                {
                    throw new InvalidOperationException(
                        $"Encoded ScriptAndAmsiBlobs sub-block size {blobWriter.WrittenCount} exceeds limit {MaxScriptBlobSubBlockBytes}.");
                }

                WriteByte(body, (byte)ExtensionSubBlockKind.ScriptAndAmsiBlobs);
                WriteInt32(body, blobWriter.WrittenCount);
                WriteRawBytes(body, blobWriter.WrittenSpan);
            }

            if (hasImageSignatureExtensions)
            {
                int sigCount = Math.Min(imageSignatures!.Count, MaxImageSignaturesPerBatch);
                WriteByte(body, (byte)ExtensionSubBlockKind.ImageSignatureExtensions);
                WriteInt32(body, sizeof(int) + (sigCount * (sizeof(byte) + sizeof(uint) + sizeof(ulong))));
                WriteInt32(body, sigCount);
                for (int i = 0; i < sigCount; i++)
                {
                    GuestProcessImageSignatureEvent sig = imageSignatures[i];
                    WriteByte(body, (byte)sig.ImageKind);
                    WriteUInt32(body, (uint)sig.StaticStructuralAnomalies);
                    WriteUInt64(body, (ulong)sig.StaticCapabilityBits);
                }
            }

            if (hasImageSignatureStaticMetrics)
            {
                int sigCount = Math.Min(imageSignatures!.Count, MaxImageSignaturesPerBatch);
                WriteByte(body, (byte)ExtensionSubBlockKind.ImageSignatureStaticMetrics);
                WriteInt32(body, sizeof(int) + (sigCount * (sizeof(byte) + sizeof(byte) + sizeof(ushort) + sizeof(ushort))));
                WriteInt32(body, sigCount);
                for (int i = 0; i < sigCount; i++)
                {
                    GuestProcessImageSignatureEvent sig = imageSignatures[i];
                    WriteByte(body, sig.ArchitectureCode);
                    WriteByte(body, sig.StaticMetricsFlags);
                    WriteUInt16(body, sig.MaxEntropyCenti);
                    WriteUInt16(body, sig.ImportCount);
                }
            }

            if (liveHeaderCount > 0)
            {
                WriteByte(body, (byte)ExtensionSubBlockKind.ImageSignatureLiveHeaders);
                WriteInt32(body, sizeof(int) + (liveHeaderCount * (sizeof(int) + (3 * sizeof(uint)))));
                WriteInt32(body, liveHeaderCount);
                int sigCount = Math.Min(imageSignatures!.Count, MaxImageSignaturesPerBatch);
                for (int i = 0; i < sigCount; i++)
                {
                    if (imageSignatures[i].MismatchedLiveHeader is { } liveHeader)
                    {
                        WriteInt32(body, i);
                        WriteUInt32(body, liveHeader.TimeDateStamp);
                        WriteUInt32(body, liveHeader.SizeOfImage);
                        WriteUInt32(body, liveHeader.CheckSum);
                    }
                }
            }

            if (pendingStartCount > 0)
            {
                WriteByte(body, (byte)ExtensionSubBlockKind.PendingProcessStarts);
                WriteInt32(body, sizeof(int) + (pendingStartCount * sizeof(int)));
                WriteInt32(body, pendingStartCount);
                for (int i = 0; i < processes.Count; i++)
                {
                    if (processes[i].IsStartPending)
                    {
                        WriteInt32(body, i);
                    }
                }
            }
        }

        // Assemble final output: string table + body.
        int maxStringBytes = GetMaxStringBytes(strings);
        WriteInt32(output, strings.Count);
        for (int i = 0; i < strings.Count; i++)
        {
            WriteLengthPrefixedUtf8(output, strings[i], maxStringBytes);
        }

        WriteRawBytes(output, body.WrittenSpan);
    }

    /// <summary>
    /// Returns the length at which to cut the texts of a frame. Programs choose many of them, such as paths and command
    /// lines. A frame that exceeds a limit is lost as a whole and would be built again in the same way, so a program
    /// could stop the telemetry with a few long texts.
    /// </summary>
    private static int GetMaxStringBytes(List<string> strings)
    {
        int maxBytes = MaxStringUtf8Bytes;
        while (strings.Sum(value => (long)Math.Min(Encoding.UTF8.GetByteCount(value), maxBytes)) > MaxStringTableUtf8Bytes)
        {
            maxBytes /= 2;
        }

        return maxBytes;
    }

    private static (GuestTelemetryBatch Batch, TelemetryStreamBatchFlags Flags) DecodeBatchBinary(ReadOnlySpan<byte> data)
    {
        var reader = new BinarySpanReader(data);

        int stringCount = reader.ReadBoundedCount(MaxStringsPerBatch, "string table");
        string[] strings = new string[stringCount];
        for (int i = 0; i < stringCount; i++)
        {
            int utf8Len = reader.ReadBoundedCount(MaxStringUtf8Bytes, "string byte length");
            strings[i] = utf8Len == 0 ? string.Empty : Encoding.UTF8.GetString(reader.ReadBytes(utf8Len));
        }

        string? ResolveNullable(int idx)
        {
            if (idx == -1)
            {
                return null;
            }

            if ((uint)idx >= (uint)strings.Length)
            {
                throw new InvalidDataException($"Invalid string table index {idx}.");
            }

            return strings[idx];
        }

        string ResolveRequired(int idx) => ResolveNullable(idx) ?? string.Empty;

        var flags = (TelemetryStreamBatchFlags)reader.ReadByte();
        long lastSequence = reader.ReadInt64();
        string? agentInstanceId = ResolveNullable(reader.ReadInt32());
        bool hasProcessRevision = reader.ReadBool();
        long rawProcessRevision = reader.ReadInt64();
        long? processRevision = hasProcessRevision ? rawProcessRevision : null;

        int processCount = reader.ReadBoundedCount(MaxProcessesPerBatch, "processes");
        var processes = new List<TelemetryProcessRecord>(processCount);
        for (int i = 0; i < processCount; i++)
        {
            int pid = reader.ReadInt32();
            int ppid = reader.ReadInt32();
            string imageName = ResolveRequired(reader.ReadInt32());
            string? imagePath = ResolveNullable(reader.ReadInt32());
            string? cmdLine = ResolveNullable(reader.ReadInt32());
            DateTimeOffset startedAt = FromUtcTicksClamped(reader.ReadInt64());
            bool hasExited = reader.ReadBool();
            long exitedTicks = reader.ReadInt64();
            bool hasExitCode = reader.ReadBool();
            int exitCodeVal = reader.ReadInt32();
            bool isAlive = reader.ReadBool();
            bool isTrackedRoot = reader.ReadBool();
            var source = (TelemetrySource)reader.ReadByte();
            ulong startKey = reader.ReadUInt64();
            ulong parentStartKey = reader.ReadUInt64();
            int creatorPid = reader.ReadInt32();
            string? creationMethod = ResolveNullable(reader.ReadInt32());
            processes.Add(new TelemetryProcessRecord(
                pid,
                ppid,
                imageName,
                imagePath,
                cmdLine,
                startedAt,
                hasExited ? FromUtcTicksClamped(exitedTicks) : null,
                hasExitCode ? exitCodeVal : null,
                isAlive,
                isTrackedRoot,
                source,
                startKey,
                parentStartKey,
                creatorPid,
                creationMethod));
        }

        int fileCount = reader.ReadBoundedCount(MaxEventsPerCategoryPerBatch, "files");
        var files = new List<TelemetryFileEvent>(fileCount);
        for (int i = 0; i < fileCount; i++)
        {
            files.Add(new TelemetryFileEvent(
                reader.ReadInt64(),
                FromUtcTicksClamped(reader.ReadInt64()),
                ResolveRequired(reader.ReadInt32()),
                ResolveRequired(reader.ReadInt32()),
                ResolveNullable(reader.ReadInt32()),
                reader.ReadInt32(),
                reader.ReadInt64(),
                ResolveNullable(reader.ReadInt32()),
                reader.ReadBool(),
                (TelemetrySource)reader.ReadByte()));
        }

        int regCount = reader.ReadBoundedCount(MaxEventsPerCategoryPerBatch, "registry");
        var registry = new List<TelemetryRegistryEvent>(regCount);
        for (int i = 0; i < regCount; i++)
        {
            registry.Add(new TelemetryRegistryEvent(
                reader.ReadInt64(),
                FromUtcTicksClamped(reader.ReadInt64()),
                ResolveRequired(reader.ReadInt32()),
                ResolveRequired(reader.ReadInt32()),
                ResolveNullable(reader.ReadInt32()),
                ResolveNullable(reader.ReadInt32()),
                ResolveNullable(reader.ReadInt32()),
                reader.ReadInt32(),
                reader.ReadBool(),
                (TelemetrySource)reader.ReadByte()));
        }

        int netCount = reader.ReadBoundedCount(MaxEventsPerCategoryPerBatch, "network");
        var network = new List<TelemetryNetworkEvent>(netCount);
        for (int i = 0; i < netCount; i++)
        {
            network.Add(new TelemetryNetworkEvent(
                reader.ReadInt64(),
                FromUtcTicksClamped(reader.ReadInt64()),
                ResolveRequired(reader.ReadInt32()),
                ResolveRequired(reader.ReadInt32()),
                ResolveNullable(reader.ReadInt32()),
                reader.ReadUInt16(),
                ResolveNullable(reader.ReadInt32()),
                reader.ReadInt32(),
                reader.ReadBool(),
                reader.ReadInt64(),
                (TelemetrySource)reader.ReadByte()));
        }

        int apiCount = reader.ReadBoundedCount(MaxEventsPerCategoryPerBatch, "api");
        List<TelemetryApiEvent>? apiEvents = apiCount == 0 ? null : new List<TelemetryApiEvent>(apiCount);
        for (int i = 0; i < apiCount; i++)
        {
            apiEvents!.Add(new TelemetryApiEvent(
                reader.ReadInt64(),
                FromUtcTicksClamped(reader.ReadInt64()),
                reader.ReadUInt32(),
                ResolveRequired(reader.ReadInt32()),
                ResolveRequired(reader.ReadInt32()),
                ResolveNullable(reader.ReadInt32()),
                ResolveNullable(reader.ReadInt32()),
                ResolveNullable(reader.ReadInt32()),
                ResolveNullable(reader.ReadInt32()),
                reader.ReadInt32(),
                reader.ReadInt32(),
                reader.ReadUInt64(),
                reader.ReadUInt32(),
                ResolveNullable(reader.ReadInt32()),
                reader.ReadUInt32(),
                ResolveNullable(reader.ReadInt32()),
                (TelemetrySource)reader.ReadByte()));
        }

        int signalCount = reader.ReadBoundedCount(MaxSignalsPerBatch, "security_signals");
        List<TelemetrySecuritySignal>? signals = signalCount == 0 ? null : new List<TelemetrySecuritySignal>(signalCount);
        for (int i = 0; i < signalCount; i++)
        {
            signals!.Add(new TelemetrySecuritySignal(
                reader.ReadInt64(),
                FromUtcTicksClamped(reader.ReadInt64()),
                ResolveRequired(reader.ReadInt32()),
                ResolveRequired(reader.ReadInt32()),
                (TelemetrySignalSeverity)reader.ReadByte(),
                (TelemetryTrustLevel)reader.ReadByte(),
                reader.ReadInt32(),
                ResolveRequired(reader.ReadInt32()),
                ResolveNullable(reader.ReadInt32()),
                ResolveNullable(reader.ReadInt32()),
                reader.ReadInt32(),
                reader.ReadUInt64(),
                (TelemetrySource)reader.ReadByte()));
        }

        int healthCount = reader.ReadBoundedCount(MaxHealthMetricsPerBatch, "health_metrics");
        List<TelemetryHealthMetric>? health = healthCount == 0 ? null : new List<TelemetryHealthMetric>(healthCount);
        for (int i = 0; i < healthCount; i++)
        {
            health!.Add(new TelemetryHealthMetric(
                FromUtcTicksClamped(reader.ReadInt64()),
                ResolveRequired(reader.ReadInt32()),
                reader.ReadInt64(),
                reader.ReadInt64(),
                reader.ReadInt64(),
                reader.ReadInt64(),
                reader.ReadBool(),
                ResolveNullable(reader.ReadInt32())));
        }

        int iconCount = reader.ReadBoundedCount(MaxIconsPerBatch, "icons");
        Dictionary<string, string>? icons = iconCount == 0 ? null : new Dictionary<string, string>(iconCount, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < iconCount; i++)
        {
            string key = ResolveRequired(reader.ReadInt32());
            string val = ResolveRequired(reader.ReadInt32());
            if (!string.IsNullOrEmpty(key) && !string.IsNullOrEmpty(val))
            {
                icons![key] = val;
            }
        }

        TelemetryCategoryDropDelta? categoryDropDelta = null;
        List<TelemetryProcessCpuDelta>? cpuDeltas = null;
        List<GuestProcessImageSignatureEvent>? imageSignatures = null;
        List<TelemetryStructuredEtwEvent>? structuredEtw = null;
        List<TelemetryScriptBlobEvent>? scriptBlobs = null;

        if (!reader.IsAtEnd)
        {
            uint magic = reader.ReadUInt32();
            if (magic != ExtensionTrailerMagic)
            {
                throw new InvalidDataException(
                    $"Invalid telemetry stream extension trailer magic 0x{magic:X8}.");
            }

            _ = reader.ReadByte(); // extension trailer format version
            int subBlockCount = reader.ReadBoundedCount(MaxExtensionSubBlocks, "extension_sub_blocks");
            for (int s = 0; s < subBlockCount; s++)
            {
                var subKind = (ExtensionSubBlockKind)reader.ReadByte();
                int subLength = reader.ReadBoundedCount(MaxDecompressedFrameBytes, "extension_sub_block_length");
                ReadOnlySpan<byte> subSpan = reader.ReadBytes(subLength);
                var subReader = new BinarySpanReader(subSpan);

                switch (subKind)
                {
                    case ExtensionSubBlockKind.CategoryDropDelta:
                        categoryDropDelta = new TelemetryCategoryDropDelta(
                            FileReadDropped: subReader.ReadInt64(),
                            FileMutationDropped: subReader.ReadInt64(),
                            RegistryDropped: subReader.ReadInt64(),
                            NetworkDropped: subReader.ReadInt64(),
                            ApiDropped: subReader.ReadInt64(),
                            SignalDropped: subReader.ReadInt64(),
                            // Guests saved before ApiShed existed send a block that ends here.
                            ApiShed: subReader.IsAtEnd ? 0L : subReader.ReadInt64());
                        break;

                    case ExtensionSubBlockKind.FileExtensions:
                    {
                        int extCount = subReader.ReadBoundedCount(files.Count, "file_extensions");
                        for (int i = 0; i < extCount; i++)
                        {
                            string? oldPath = ResolveNullable(subReader.ReadInt32());
                            ulong startKey = subReader.ReadUInt64();
                            if (oldPath is not null || startKey != 0)
                            {
                                files[i] = files[i] with
                                {
                                    OldPath = oldPath,
                                    ProcessStartKey = startKey,
                                };
                            }
                        }

                        break;
                    }

                    case ExtensionSubBlockKind.RegistryStartKeys:
                    {
                        int extCount = subReader.ReadBoundedCount(registry.Count, "registry_start_keys");
                        for (int i = 0; i < extCount; i++)
                        {
                            ulong startKey = subReader.ReadUInt64();
                            if (startKey != 0)
                            {
                                registry[i] = registry[i] with { ProcessStartKey = startKey };
                            }
                        }

                        break;
                    }

                    case ExtensionSubBlockKind.NetworkStartKeys:
                    {
                        int extCount = subReader.ReadBoundedCount(network.Count, "network_start_keys");
                        for (int i = 0; i < extCount; i++)
                        {
                            ulong startKey = subReader.ReadUInt64();
                            if (startKey != 0)
                            {
                                network[i] = network[i] with { ProcessStartKey = startKey };
                            }
                        }

                        break;
                    }

                    case ExtensionSubBlockKind.ProcessCpuDeltas:
                    {
                        int cpuCount = subReader.ReadBoundedCount(MaxProcessesPerBatch, "process_cpu_deltas");
                        cpuDeltas = cpuCount == 0 ? null : new List<TelemetryProcessCpuDelta>(cpuCount);
                        for (int i = 0; i < cpuCount; i++)
                        {
                            int pid = subReader.ReadInt32();
                            ulong startKey = subReader.ReadUInt64();
                            double cpuPercent = BitConverter.Int64BitsToDouble(subReader.ReadInt64());
                            long kernelDelta = subReader.ReadInt64();
                            long userDelta = subReader.ReadInt64();
                            int windowMs = subReader.ReadInt32();
                            if (!double.IsFinite(cpuPercent) || cpuPercent < 0.0)
                            {
                                cpuPercent = 0.0;
                            }

                            cpuDeltas!.Add(new TelemetryProcessCpuDelta(
                                pid,
                                startKey,
                                cpuPercent,
                                kernelDelta,
                                userDelta,
                                windowMs));
                        }

                        break;
                    }

                    case ExtensionSubBlockKind.ApiExtensions:
                    {
                        int apiAvail = apiEvents?.Count ?? 0;
                        int extCount = subReader.ReadBoundedCount(apiAvail, "api_extensions");
                        for (int i = 0; i < extCount; i++)
                        {
                            int targetPid = subReader.ReadInt32();
                            ushort auxPort = subReader.ReadUInt16();
                            if (targetPid != 0 || auxPort != 0)
                            {
                                apiEvents![i] = apiEvents[i] with
                                {
                                    TargetProcessId = targetPid,
                                    AuxPort = auxPort,
                                };
                            }
                        }

                        break;
                    }

                    case ExtensionSubBlockKind.ProcessImageSignatures:
                    {
                        if (subLength > MaxImageSignatureSubBlockBytes)
                        {
                            throw new InvalidDataException(
                                $"Telemetry stream ProcessImageSignatures sub-block size {subLength} exceeds limit {MaxImageSignatureSubBlockBytes}.");
                        }

                        int blobCount = subReader.ReadBoundedCount(MaxImageSignaturesPerBatch, "image_signature_cert_blobs");
                        byte[][] certBlobs = blobCount == 0 ? [] : new byte[blobCount][];
                        int totalRawCertBytes = 0;
                        for (int i = 0; i < blobCount; i++)
                        {
                            int blobLen = subReader.ReadBoundedCount(
                                MaxImageSignatureCertBlobBytes,
                                "image_signature_cert_blob_length");
                            if (blobLen <= 0)
                            {
                                throw new InvalidDataException("Empty PKCS#7 cert blob in ProcessImageSignatures.");
                            }

                            totalRawCertBytes = checked(totalRawCertBytes + blobLen);
                            if (totalRawCertBytes > MaxImageSignatureCertBytesPerBatch)
                            {
                                throw new InvalidDataException(
                                    $"Telemetry stream ProcessImageSignatures raw cert bytes {totalRawCertBytes} exceeds limit {MaxImageSignatureCertBytesPerBatch}.");
                            }

                            certBlobs[i] = subReader.ReadBytes(blobLen).ToArray();
                        }

                        int sigCount = subReader.ReadBoundedCount(MaxImageSignaturesPerBatch, "image_signatures");
                        imageSignatures = sigCount == 0 ? null : new List<GuestProcessImageSignatureEvent>(sigCount);
                        for (int i = 0; i < sigCount; i++)
                        {
                            int pid = subReader.ReadInt32();
                            ulong startKey = subReader.ReadUInt64();
                            string imagePath = ResolveRequired(subReader.ReadInt32());
                            long fileSize = subReader.ReadInt64();
                            uint timeDateStamp = subReader.ReadUInt32();
                            uint sizeOfImage = subReader.ReadUInt32();
                            uint checkSum = subReader.ReadUInt32();
                            var liveState = (GuestImageHeaderMatchState)subReader.ReadByte();
                            var staticFlags = (PeStaticAnomalies)subReader.ReadUInt32();
                            var marker = (PeInstallerRuntimeMarker)subReader.ReadByte();
                            string? authentihash = ResolveNullable(subReader.ReadInt32());
                            string? certBlobHash = ResolveNullable(subReader.ReadInt32());
                            int blobIdx = subReader.ReadInt32();
                            byte[]? certBlob = null;
                            if (blobIdx != -1)
                            {
                                if ((uint)blobIdx >= (uint)certBlobs.Length)
                                {
                                    throw new InvalidDataException($"Invalid image signature cert blob index {blobIdx}.");
                                }

                                certBlob = certBlobs[blobIdx];
                            }

                            string? companyName = ResolveNullable(subReader.ReadInt32());
                            string? productName = ResolveNullable(subReader.ReadInt32());
                            string? originalFileName = ResolveNullable(subReader.ReadInt32());
                            DateTimeOffset observedAt = FromUtcTicksClamped(subReader.ReadInt64());

                            imageSignatures!.Add(new GuestProcessImageSignatureEvent(
                                ProcessId: pid,
                                ProcessStartKey: startKey,
                                ImagePath: imagePath,
                                FileSizeBytes: fileSize,
                                TimeDateStamp: timeDateStamp,
                                SizeOfImage: sizeOfImage,
                                CheckSum: checkSum,
                                LiveHeaderState: liveState,
                                StaticFlags: staticFlags,
                                Marker: marker,
                                AuthentihashSha256Hex: authentihash,
                                CertBlobSha256Hex: certBlobHash,
                                EmbeddedPkcs7Der: certBlob,
                                CompanyName: companyName,
                                ProductName: productName,
                                OriginalFileName: originalFileName,
                                ObservedAtUtc: observedAt));
                        }

                        break;
                    }

                    case ExtensionSubBlockKind.NetworkExtensions:
                    {
                        int extCount = subReader.ReadBoundedCount(network.Count, "network_extensions");
                        for (int i = 0; i < extCount; i++)
                        {
                            ushort sport = subReader.ReadUInt16();
                            ushort dnsType = subReader.ReadUInt16();
                            int dnsStatus = subReader.ReadInt32();
                            string? outcome = ResolveNullable(subReader.ReadInt32());
                            if (sport != 0 || dnsType != 0 || dnsStatus != 0 || outcome is not null)
                            {
                                network[i] = network[i] with
                                {
                                    SourcePort = sport,
                                    DnsQueryType = dnsType,
                                    DnsStatus = dnsStatus,
                                    Outcome = outcome,
                                };
                            }
                        }

                        break;
                    }

                    case ExtensionSubBlockKind.RegistryExtensions:
                    {
                        int extCount = subReader.ReadBoundedCount(registry.Count, "registry_extensions");
                        for (int i = 0; i < extCount; i++)
                        {
                            long dataSize = subReader.ReadInt64();
                            if (dataSize > 0)
                            {
                                registry[i] = registry[i] with { DataSizeBytes = dataSize };
                            }
                        }

                        break;
                    }

                    case ExtensionSubBlockKind.StructuredEtwEvents:
                    {
                        int etwCount = subReader.ReadBoundedCount(MaxStructuredEtwEventsPerBatch, "structured_etw_events");
                        structuredEtw = etwCount == 0 ? null : new List<TelemetryStructuredEtwEvent>(etwCount);
                        for (int i = 0; i < etwCount; i++)
                        {
                            long seq = subReader.ReadInt64();
                            DateTimeOffset ts = FromUtcTicksClamped(subReader.ReadInt64());
                            var kind = (TelemetryStructuredEtwKind)subReader.ReadByte();
                            int pid = subReader.ReadInt32();
                            ulong startKey = subReader.ReadUInt64();
                            string? procName = ResolveNullable(subReader.ReadInt32());
                            string? action = ResolveNullable(subReader.ReadInt32());
                            string? target = ResolveNullable(subReader.ReadInt32());
                            string? detail = ResolveNullable(subReader.ReadInt32());
                            string? extra = ResolveNullable(subReader.ReadInt32());
                            int targetPid = subReader.ReadInt32();
                            ulong targetStartKey = subReader.ReadUInt64();
                            uint evFlags = subReader.ReadUInt32();
                            ushort auxPort = subReader.ReadUInt16();
                            byte sigLevel = subReader.ReadByte();
                            byte sigType = subReader.ReadByte();
                            structuredEtw!.Add(new TelemetryStructuredEtwEvent(
                                Sequence: seq,
                                TimestampUtc: ts,
                                Kind: kind,
                                ProcessId: pid,
                                ProcessStartKey: startKey,
                                ProcessName: procName,
                                Action: action,
                                Target: target,
                                Detail: detail,
                                Extra: extra,
                                TargetProcessId: targetPid,
                                TargetProcessStartKey: targetStartKey,
                                Flags: evFlags,
                                AuxPort: auxPort,
                                SignatureLevel: sigLevel,
                                SignatureType: sigType));
                        }

                        break;
                    }

                    case ExtensionSubBlockKind.ScriptAndAmsiBlobs:
                    {
                        if (subLength > MaxScriptBlobSubBlockBytes)
                        {
                            throw new InvalidDataException(
                                $"Telemetry stream ScriptAndAmsiBlobs sub-block size {subLength} exceeds limit {MaxScriptBlobSubBlockBytes}.");
                        }

                        int blobCount = subReader.ReadBoundedCount(MaxScriptBlobsPerBatch, "script_blobs");
                        scriptBlobs = blobCount == 0 ? null : new List<TelemetryScriptBlobEvent>(blobCount);
                        int totalContentBytes = 0;
                        for (int i = 0; i < blobCount; i++)
                        {
                            long seq = subReader.ReadInt64();
                            DateTimeOffset ts = FromUtcTicksClamped(subReader.ReadInt64());
                            var kind = (TelemetryScriptBlobKind)subReader.ReadByte();
                            int pid = subReader.ReadInt32();
                            ulong startKey = subReader.ReadUInt64();
                            string? procName = ResolveNullable(subReader.ReadInt32());
                            string? scriptId = ResolveNullable(subReader.ReadInt32());
                            string? contentHash = ResolveNullable(subReader.ReadInt32());
                            string? pathOrApp = ResolveNullable(subReader.ReadInt32());
                            bool truncated = subReader.ReadBool();
                            int contentLen = subReader.ReadBoundedCount(MaxScriptBlobUtf8Bytes, "script_blob_content_length");
                            totalContentBytes = checked(totalContentBytes + contentLen);
                            if (totalContentBytes > MaxScriptBlobTotalUtf8BytesPerBatch)
                            {
                                throw new InvalidDataException(
                                    $"Telemetry stream ScriptAndAmsiBlobs total bytes {totalContentBytes} exceeds limit {MaxScriptBlobTotalUtf8BytesPerBatch}.");
                            }

                            string content = contentLen == 0
                                ? string.Empty
                                : Encoding.UTF8.GetString(subReader.ReadBytes(contentLen));
                            scriptBlobs!.Add(new TelemetryScriptBlobEvent(
                                Sequence: seq,
                                TimestampUtc: ts,
                                Kind: kind,
                                ProcessId: pid,
                                ProcessStartKey: startKey,
                                ProcessName: procName,
                                ScriptId: scriptId,
                                ContentHashHex: contentHash,
                                PathOrAppName: pathOrApp,
                                Content: content,
                                IsTruncated: truncated));
                        }

                        break;
                    }

                    case ExtensionSubBlockKind.ImageSignatureExtensions:
                    {
                        int sigAvail = imageSignatures?.Count ?? 0;
                        int extCount = subReader.ReadBoundedCount(sigAvail, "image_signature_extensions");
                        for (int i = 0; i < extCount; i++)
                        {
                            var imgKind = (GuestImageKind)subReader.ReadByte();
                            var structuralFlags = (StaticStructuralAnomalies)subReader.ReadUInt32();
                            var capBits = (StaticCapabilityBits)subReader.ReadUInt64();
                            if (imgKind != GuestImageKind.ProcessExe
                                || structuralFlags != StaticStructuralAnomalies.None
                                || capBits != StaticCapabilityBits.None)
                            {
                                imageSignatures![i] = imageSignatures[i] with
                                {
                                    ImageKind = imgKind,
                                    StaticStructuralAnomalies = structuralFlags,
                                    StaticCapabilityBits = capBits,
                                };
                            }
                        }

                        break;
                    }

                    case ExtensionSubBlockKind.ImageSignatureStaticMetrics:
                    {
                        int sigAvail = imageSignatures?.Count ?? 0;
                        int metricsCount = subReader.ReadBoundedCount(sigAvail, "image_signature_static_metrics");
                        for (int i = 0; i < metricsCount; i++)
                        {
                            byte archCode = subReader.ReadByte();
                            byte metricsFlags = subReader.ReadByte();
                            ushort maxEntropyCenti = subReader.ReadUInt16();
                            ushort importCount = subReader.ReadUInt16();
                            if (archCode != 0 || metricsFlags != 0 || maxEntropyCenti != 0 || importCount != 0)
                            {
                                imageSignatures![i] = imageSignatures[i] with
                                {
                                    ArchitectureCode = archCode,
                                    StaticMetricsFlags = metricsFlags,
                                    MaxEntropyCenti = maxEntropyCenti,
                                    ImportCount = importCount,
                                };
                            }
                        }

                        break;
                    }

                    case ExtensionSubBlockKind.ImageSignatureLiveHeaders:
                    {
                        int sigAvail = imageSignatures?.Count ?? 0;
                        int headerCount = subReader.ReadBoundedCount(sigAvail, "image_signature_live_headers");
                        for (int i = 0; i < headerCount; i++)
                        {
                            int sigIndex = subReader.ReadInt32();
                            if ((uint)sigIndex >= (uint)sigAvail)
                            {
                                throw new InvalidDataException($"Invalid image signature live header index {sigIndex}.");
                            }

                            imageSignatures![sigIndex] = imageSignatures[sigIndex] with
                            {
                                MismatchedLiveHeader = new PeHeaderIdentity(
                                    subReader.ReadUInt32(),
                                    subReader.ReadUInt32(),
                                    subReader.ReadUInt32()),
                            };
                        }

                        break;
                    }

                    case ExtensionSubBlockKind.PendingProcessStarts:
                    {
                        int pendingCount = subReader.ReadBoundedCount(processes.Count, "pending_process_starts");
                        for (int i = 0; i < pendingCount; i++)
                        {
                            int processIndex = subReader.ReadInt32();
                            if ((uint)processIndex >= (uint)processes.Count)
                            {
                                throw new InvalidDataException($"Invalid pending process start index {processIndex}.");
                            }

                            processes[processIndex] = processes[processIndex] with { IsStartPending = true };
                        }

                        break;
                    }

                    default:
                        // Forward-compatible: skip unrecognized sub-block kinds.
                        break;
                }
            }
        }

        var batch = new GuestTelemetryBatch(
            lastSequence,
            processes,
            files,
            registry,
            network,
            icons,
            agentInstanceId,
            processRevision,
            apiEvents,
            signals,
            health,
            categoryDropDelta,
            cpuDeltas,
            imageSignatures,
            structuredEtw,
            scriptBlobs);

        return (batch, flags);
    }

    private static byte[] TruncateUtf8Safe(byte[] utf8, int maxBytes)
    {
        if (utf8.Length <= maxBytes)
        {
            return utf8;
        }

        int len = maxBytes;
        // Back off UTF-8 continuation bytes (10xxxxxx) so we never split a multi-byte scalar.
        while (len > 0 && (utf8[len] & 0xC0) == 0x80)
        {
            len--;
        }

        byte[] sliced = new byte[len];
        Buffer.BlockCopy(utf8, 0, sliced, 0, len);
        return sliced;
    }

    private static void EncodeMemoryArtifactChunkBinary(
        TelemetryMemoryArtifactChunk chunk,
        PooledBufferWriter writer)
    {
        if (string.IsNullOrWhiteSpace(chunk.ArtifactId) || chunk.ArtifactId.Length > 128)
        {
            throw new ArgumentException("Invalid memory artifact ID.", nameof(chunk));
        }

        if (string.IsNullOrWhiteSpace(chunk.Sha256Hex) || chunk.Sha256Hex.Length > 128)
        {
            throw new ArgumentException("Invalid memory artifact SHA-256.", nameof(chunk));
        }

        if (chunk.TotalLength <= 0 || chunk.TotalLength > MaxMemoryArtifactTotalBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(chunk), "Memory artifact TotalLength out of bounds.");
        }

        byte[] chunkBytes = chunk.ChunkBytes ?? [];
        if (chunkBytes.Length <= 0
            || chunkBytes.Length > MaxMemoryArtifactChunkBytes
            || chunk.ChunkOffset < 0
            || chunk.ChunkOffset >= chunk.TotalLength
            || (long)chunk.ChunkOffset + chunkBytes.Length > chunk.TotalLength)
        {
            throw new ArgumentOutOfRangeException(nameof(chunk), "Memory artifact chunk slice out of bounds.");
        }

        WriteLengthPrefixedUtf8(writer, chunk.ArtifactId, maxBytes: 128);
        WriteInt32(writer, chunk.ProcessId);
        WriteUInt64(writer, chunk.ProcessStartKey);
        WriteUInt64(writer, chunk.BaseAddress);
        WriteUInt32(writer, chunk.Reason);
        WriteLengthPrefixedUtf8(writer, chunk.Sha256Hex, maxBytes: 128);
        WriteInt32(writer, chunk.TotalLength);
        WriteInt32(writer, chunk.ChunkOffset);
        WriteInt32(writer, chunkBytes.Length);
        if (chunkBytes.Length > 0)
        {
            WriteRawBytes(writer, chunkBytes);
        }

        if (chunk.ProcessName is null)
        {
            WriteInt32(writer, -1);
        }
        else
        {
            WriteLengthPrefixedUtf8(writer, chunk.ProcessName, maxBytes: 512);
        }

        WriteInt64(writer, chunk.TimestampUtc?.UtcTicks ?? 0L);
    }

    private static TelemetryMemoryArtifactChunk DecodeMemoryArtifactChunkBinary(ReadOnlySpan<byte> data)
    {
        var reader = new BinarySpanReader(data);

        int artifactIdLen = reader.ReadBoundedCount(128, "memory_artifact_id");
        if (artifactIdLen <= 0)
        {
            throw new InvalidDataException("Memory artifact chunk missing ArtifactId.");
        }

        string artifactId = Encoding.UTF8.GetString(reader.ReadBytes(artifactIdLen));
        int processId = reader.ReadInt32();
        ulong processStartKey = reader.ReadUInt64();
        ulong baseAddress = reader.ReadUInt64();
        uint reason = reader.ReadUInt32();

        int shaLen = reader.ReadBoundedCount(128, "memory_artifact_sha256");
        if (shaLen <= 0)
        {
            throw new InvalidDataException("Memory artifact chunk missing Sha256Hex.");
        }

        string sha256Hex = Encoding.UTF8.GetString(reader.ReadBytes(shaLen));
        int totalLength = reader.ReadInt32();
        if (totalLength <= 0 || totalLength > MaxMemoryArtifactTotalBytes)
        {
            throw new InvalidDataException($"Memory artifact TotalLength {totalLength} out of bounds.");
        }

        int chunkOffset = reader.ReadInt32();
        if (chunkOffset < 0 || chunkOffset >= totalLength)
        {
            throw new InvalidDataException($"Memory artifact ChunkOffset {chunkOffset} out of bounds.");
        }

        int chunkLen = reader.ReadInt32();
        if (chunkLen <= 0 || chunkLen > MaxMemoryArtifactChunkBytes)
        {
            throw new InvalidDataException($"Memory artifact chunk length {chunkLen} out of bounds.");
        }

        if ((long)chunkOffset + chunkLen > totalLength)
        {
            throw new InvalidDataException("Memory artifact chunk exceeds declared TotalLength.");
        }

        byte[] chunkBytes = reader.ReadBytes(chunkLen).ToArray();

        int procNameLen = reader.ReadInt32();
        string? processName;
        if (procNameLen == -1)
        {
            processName = null;
        }
        else if (procNameLen < 0 || procNameLen > 512)
        {
            throw new InvalidDataException($"Memory artifact process name length {procNameLen} out of bounds.");
        }
        else
        {
            processName = procNameLen == 0
                ? string.Empty
                : Encoding.UTF8.GetString(reader.ReadBytes(procNameLen));
        }

        long rawTicks = reader.ReadInt64();
        DateTimeOffset? timestampUtc = rawTicks == 0L ? null : FromUtcTicksClamped(rawTicks);

        if (!reader.IsAtEnd)
        {
            throw new InvalidDataException("Trailing unread bytes in MemoryArtifactChunk.");
        }

        return new TelemetryMemoryArtifactChunk(
            ArtifactId: artifactId,
            ProcessId: processId,
            ProcessStartKey: processStartKey,
            BaseAddress: baseAddress,
            Reason: reason,
            Sha256Hex: sha256Hex,
            TotalLength: totalLength,
            ChunkOffset: chunkOffset,
            ChunkBytes: chunkBytes,
            ProcessName: processName,
            TimestampUtc: timestampUtc);
    }

    private static void WriteLengthPrefixedUtf8(PooledBufferWriter writer, string value, int maxBytes)
    {
        int fullByteCount = Encoding.UTF8.GetByteCount(value);
        if (fullByteCount <= maxBytes)
        {
            WriteInt32(writer, fullByteCount);
            if (fullByteCount > 0)
            {
                Span<byte> dest = writer.GetSpan(fullByteCount);
                Encoding.UTF8.GetBytes(value, dest);
                writer.Advance(fullByteCount);
            }

            return;
        }

        byte[] rented = ArrayPool<byte>.Shared.Rent(fullByteCount);
        try
        {
            int encoded = Encoding.UTF8.GetBytes(value, rented);
            int copyLen = Math.Min(encoded, maxBytes);
            WriteInt32(writer, copyLen);
            if (copyLen > 0)
            {
                WriteRawBytes(writer, rented.AsSpan(0, copyLen));
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private static DateTimeOffset FromUtcTicksClamped(long ticks)
    {
        if (ticks < DateTime.MinValue.Ticks || ticks > DateTime.MaxValue.Ticks)
        {
            return DateTimeOffset.UtcNow;
        }

        return new DateTimeOffset(ticks, TimeSpan.Zero);
    }

    private static async Task<bool> ReadExactOrEofAsync(
        Stream stream,
        Memory<byte> buffer,
        CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer[offset..], cancellationToken)
                .ConfigureAwait(false);
            if (read == 0)
            {
                if (offset == 0)
                {
                    return false;
                }

                throw new EndOfStreamException("Unexpected EOF while reading telemetry stream frame.");
            }

            offset += read;
        }

        return true;
    }

    private static void WriteRawBytes(PooledBufferWriter writer, ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty)
        {
            return;
        }

        Span<byte> dest = writer.GetSpan(bytes.Length);
        bytes.CopyTo(dest);
        writer.Advance(bytes.Length);
    }

    private static void WriteByte(PooledBufferWriter writer, byte value)
    {
        Span<byte> span = writer.GetSpan(1);
        span[0] = value;
        writer.Advance(1);
    }

    private static void WriteBool(PooledBufferWriter writer, bool value) =>
        WriteByte(writer, value ? (byte)1 : (byte)0);

    private static void WriteUInt16(PooledBufferWriter writer, ushort value)
    {
        Span<byte> span = writer.GetSpan(2);
        BinaryPrimitives.WriteUInt16LittleEndian(span, value);
        writer.Advance(2);
    }

    private static void WriteInt32(PooledBufferWriter writer, int value)
    {
        Span<byte> span = writer.GetSpan(4);
        BinaryPrimitives.WriteInt32LittleEndian(span, value);
        writer.Advance(4);
    }

    private static void WriteUInt32(PooledBufferWriter writer, uint value)
    {
        Span<byte> span = writer.GetSpan(4);
        BinaryPrimitives.WriteUInt32LittleEndian(span, value);
        writer.Advance(4);
    }

    private static void WriteInt64(PooledBufferWriter writer, long value)
    {
        Span<byte> span = writer.GetSpan(8);
        BinaryPrimitives.WriteInt64LittleEndian(span, value);
        writer.Advance(8);
    }

    private static void WriteUInt64(PooledBufferWriter writer, ulong value)
    {
        Span<byte> span = writer.GetSpan(8);
        BinaryPrimitives.WriteUInt64LittleEndian(span, value);
        writer.Advance(8);
    }

    private sealed class PooledBufferWriter : IDisposable
    {
        private byte[] _buffer;
        private int _index;

        public PooledBufferWriter(int initialCapacity)
        {
            _buffer = ArrayPool<byte>.Shared.Rent(Math.Max(initialCapacity, 64));
        }

        public int WrittenCount => _index;

        public ReadOnlySpan<byte> WrittenSpan => _buffer.AsSpan(0, _index);

        public ReadOnlyMemory<byte> WrittenMemory => _buffer.AsMemory(0, _index);

        public Span<byte> GetSpan(int sizeHint)
        {
            EnsureCapacity(sizeHint);
            return _buffer.AsSpan(_index);
        }

        public void Advance(int count)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(count);
            int next = checked(_index + count);
            if (next > _buffer.Length)
            {
                throw new InvalidOperationException("Cannot advance past the end of the pooled buffer.");
            }

            _index = next;
        }

        public void Dispose()
        {
            byte[] toReturn = _buffer;
            _buffer = [];
            _index = 0;
            if (toReturn.Length > 0)
            {
                ArrayPool<byte>.Shared.Return(toReturn);
            }
        }

        private void EnsureCapacity(int sizeHint)
        {
            int required = checked(_index + Math.Max(sizeHint, 1));
            if (required <= _buffer.Length)
            {
                return;
            }

            long doubled = (long)_buffer.Length * 2L;
            int nextSize = (int)Math.Min(Math.Max(doubled, required), int.MaxValue);
            byte[] next = ArrayPool<byte>.Shared.Rent(nextSize);
            _buffer.AsSpan(0, _index).CopyTo(next);
            ArrayPool<byte>.Shared.Return(_buffer);
            _buffer = next;
        }
    }

    private sealed class PooledBufferWriteStream(PooledBufferWriter writer) : Stream
    {
        private readonly PooledBufferWriter _writer = writer;

        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => _writer.WrittenCount;

        public override long Position
        {
            get => _writer.WrittenCount;
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count)
        {
            ValidateBufferArguments(buffer, offset, count);
            Write(buffer.AsSpan(offset, count));
        }

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            if (buffer.IsEmpty)
            {
                return;
            }

            Span<byte> dest = _writer.GetSpan(buffer.Length);
            buffer.CopyTo(dest);
            _writer.Advance(buffer.Length);
        }
    }

    private ref struct BinarySpanReader(ReadOnlySpan<byte> data)
    {
        private readonly ReadOnlySpan<byte> _data = data;
        private int _offset = 0;

        public readonly bool IsAtEnd => _offset == _data.Length;

        public byte ReadByte()
        {
            EnsureAvailable(1);
            return _data[_offset++];
        }

        public bool ReadBool() => ReadByte() != 0;

        public ushort ReadUInt16()
        {
            EnsureAvailable(2);
            ushort value = BinaryPrimitives.ReadUInt16LittleEndian(_data.Slice(_offset, 2));
            _offset += 2;
            return value;
        }

        public int ReadInt32()
        {
            EnsureAvailable(4);
            int value = BinaryPrimitives.ReadInt32LittleEndian(_data.Slice(_offset, 4));
            _offset += 4;
            return value;
        }

        public uint ReadUInt32()
        {
            EnsureAvailable(4);
            uint value = BinaryPrimitives.ReadUInt32LittleEndian(_data.Slice(_offset, 4));
            _offset += 4;
            return value;
        }

        public long ReadInt64()
        {
            EnsureAvailable(8);
            long value = BinaryPrimitives.ReadInt64LittleEndian(_data.Slice(_offset, 8));
            _offset += 8;
            return value;
        }

        public ulong ReadUInt64()
        {
            EnsureAvailable(8);
            ulong value = BinaryPrimitives.ReadUInt64LittleEndian(_data.Slice(_offset, 8));
            _offset += 8;
            return value;
        }

        public int ReadBoundedCount(int maxAllowed, string fieldName)
        {
            int count = ReadInt32();
            if (count < 0 || count > maxAllowed)
            {
                throw new InvalidDataException($"Telemetry stream {fieldName} count {count} exceeds bound {maxAllowed}.");
            }

            return count;
        }

        public ReadOnlySpan<byte> ReadBytes(int length)
        {
            EnsureAvailable(length);
            ReadOnlySpan<byte> slice = _data.Slice(_offset, length);
            _offset += length;
            return slice;
        }

        private readonly void EnsureAvailable(int count)
        {
            if (count < 0 || _offset + count > _data.Length)
            {
                throw new InvalidDataException("Truncated telemetry stream binary payload.");
            }
        }
    }
}
