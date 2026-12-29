using System.Buffers;
using System.Buffers.Binary;
using System.IO.Compression;
using System.Net;
using System.Text;
using Sandvisor.Core.Models;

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
    private static readonly SearchValues<char> s_addressCharacters = SearchValues.Create("0123456789abcdefABCDEF:.");

    private enum ExtensionSubBlockKind : byte
    {
        CategoryDropDelta = 1,
        FileExtensions = 2,
        RegistryStartKeys = 3,
        NetworkStartKeys = 4,
        ProcessCpuDeltas = 5,
        ApiExtensions = 6,
        NetworkLocalEndpoints = 7,
        ProvisionalRootStarts = 8,
    }

    public const int ProtocolVersion = 1;
    public const int DefaultMaxCredits = 8;
    public const int ReservedCriticalCredits = 1;
    public const int MaxCompressedFrameBytes = 8 * 1024 * 1024;
    public const int MaxDecompressedFrameBytes = 24 * 1024 * 1024;
    public const int MaxStringsPerBatch = 65_536;
    public const int MaxStringUtf8Bytes = 64 * 1024;
    public const int MaxProcessesPerBatch = 4_000;
    public const int MaxEventsPerCategoryPerBatch = 16_000;
    public const int MaxSignalsPerBatch = 4_000;
    public const int MaxHealthMetricsPerBatch = 512;
    public const int MaxIconsPerBatch = 256;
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
        int promotionCount = 0;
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
            if (p.ProvisionalStartUtc.HasValue)
            {
                promotionCount++;
            }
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
        if (network.Count > MaxEventsPerCategoryPerBatch)
        {
            throw new InvalidDataException("Too many telemetry network events.");
        }

        using var endpoints = new PooledBufferWriter(64);
        int endpointCount = 0;
        bool hasNetworkStartKeys = false;
        WriteInt32(body, network.Count);
        for (int i = 0; i < network.Count; i++)
        {
            TelemetryNetworkEvent n = network[i];
            if (!hasNetworkStartKeys && n.ProcessStartKey != 0)
            {
                hasNetworkStartKeys = true;
            }

            if (TryWriteEndpoint(endpoints, i, n))
            {
                endpointCount++;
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
        if (apiEvents.Count > MaxEventsPerCategoryPerBatch)
        {
            throw new InvalidDataException("Too many telemetry API events.");
        }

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

        int subBlockCount = (hasDropDelta ? 1 : 0)
            + (hasFileExtensions ? 1 : 0)
            + (hasRegistryStartKeys ? 1 : 0)
            + (hasNetworkStartKeys ? 1 : 0)
            + (hasCpuDeltas ? 1 : 0)
            + (hasApiExtensions ? 1 : 0)
            + (endpointCount > 0 ? 1 : 0)
            + (promotionCount > 0 ? 1 : 0);

        if (subBlockCount > 0)
        {
            WriteUInt32(body, ExtensionTrailerMagic);
            WriteByte(body, ExtensionTrailerVersion);
            WriteInt32(body, subBlockCount);

            if (hasDropDelta)
            {
                TelemetryCategoryDropDelta drops = batch.CategoryDropDelta!;
                WriteByte(body, (byte)ExtensionSubBlockKind.CategoryDropDelta);
                WriteInt32(body, 6 * sizeof(long));
                WriteInt64(body, drops.FileReadDropped);
                WriteInt64(body, drops.FileMutationDropped);
                WriteInt64(body, drops.RegistryDropped);
                WriteInt64(body, drops.NetworkDropped);
                WriteInt64(body, drops.ApiDropped);
                WriteInt64(body, drops.SignalDropped);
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

            if (endpointCount > 0)
            {
                WriteByte(body, (byte)ExtensionSubBlockKind.NetworkLocalEndpoints);
                WriteInt32(body, sizeof(int) + endpoints.WrittenCount);
                WriteInt32(body, endpointCount);
                WriteRawBytes(body, endpoints.WrittenSpan);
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

            if (promotionCount > 0)
            {
                WriteByte(body, (byte)ExtensionSubBlockKind.ProvisionalRootStarts);
                WriteInt32(body, sizeof(int) + (promotionCount * (sizeof(ushort) + sizeof(long))));
                WriteInt32(body, promotionCount);
                for (int i = 0; i < processes.Count; i++)
                {
                    if (processes[i].ProvisionalStartUtc is { } start)
                    {
                        WriteUInt16(body, checked((ushort)i));
                        WriteInt64(body, start.UtcTicks);
                    }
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
        }

        // Assemble final output: string table + body.
        WriteInt32(output, strings.Count);
        for (int i = 0; i < strings.Count; i++)
        {
            int byteCount = Encoding.UTF8.GetByteCount(strings[i]);
            WriteInt32(output, byteCount);
            if (byteCount > 0)
            {
                Span<byte> dest = output.GetSpan(byteCount);
                Encoding.UTF8.GetBytes(strings[i], dest);
                output.Advance(byteCount);
            }
        }

        WriteRawBytes(output, body.WrittenSpan);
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

        if (!reader.IsAtEnd)
        {
            uint magic = reader.ReadUInt32();
            if (magic != ExtensionTrailerMagic)
            {
                throw new InvalidDataException(
                    $"Invalid telemetry stream extension trailer magic 0x{magic:X8}.");
            }

            byte trailerVersion = reader.ReadByte();
            bool sawEndpoints = false;
            bool sawApiExtensions = false;
            bool sawPromotions = false;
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
                            SignalDropped: subReader.ReadInt64());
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

                    case ExtensionSubBlockKind.NetworkLocalEndpoints when trailerVersion == ExtensionTrailerVersion:
                        if (sawEndpoints)
                        {
                            throw new InvalidDataException("Duplicate local endpoint block.");
                        }

                        sawEndpoints = true;
                        ReadEndpoints(subReader, network);
                        break;

                    case ExtensionSubBlockKind.ProvisionalRootStarts when trailerVersion == ExtensionTrailerVersion:
                        if (sawPromotions)
                        {
                            throw new InvalidDataException("Duplicate provisional root block.");
                        }

                        sawPromotions = true;
                        ReadProvisionalRootStarts(subReader, processes);
                        break;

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

                    case ExtensionSubBlockKind.ApiExtensions when trailerVersion == ExtensionTrailerVersion:
                    {
                        // Protocol v1 uses tag 6 for a dense API array. Older guests
                        // used it for sparse endpoints. The count disambiguates the layouts,
                        // even when the total byte lengths happen to be identical.
                        int extCount = subReader.ReadBoundedCount(Math.Max(apiCount, network.Count), "api_extensions");
                        int payload = subLength - sizeof(int);
                        int extra = payload - (9 * extCount); // IPv4 row = index, port, length, four bytes.
                        if (!sawEndpoints && !sawApiExtensions && extCount > 0 && extCount <= network.Count
                            && extra >= 0 && extra <= 12 * extCount && extra % 12 == 0)
                        {
                            ReadEndpoints(new BinarySpanReader(subSpan), network);
                            // Legacy endpoints cannot be paired with another block of kind 6 or 7.
                            sawEndpoints = true;
                            sawApiExtensions = true;
                            break;
                        }

                        if (sawApiExtensions || extCount == 0 || extCount != apiCount
                            || payload != extCount * (sizeof(int) + sizeof(ushort)))
                        {
                            throw new InvalidDataException("Invalid telemetry API extension block.");
                        }

                        sawApiExtensions = true;
                        for (int i = 0; i < extCount; i++)
                        {
                            int targetPid = subReader.ReadInt32();
                            ushort auxPort = subReader.ReadUInt16();
                            if (targetPid < 0)
                            {
                                throw new InvalidDataException("Invalid telemetry target process ID.");
                            }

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

                    default:
                        // Forward-compatible: skip unrecognized sub-block kinds.
                        break;
                }
            }

            if (trailerVersion == ExtensionTrailerVersion && !reader.IsAtEnd)
            {
                throw new InvalidDataException("Trailing data in telemetry extension trailer.");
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
            cpuDeltas);

        return (batch, flags);
    }

    // Sparse, ordered network row indices. Local addresses use raw bytes and never
    // enter the shared string table. Peers unaware of kind 7 skip the entire block.
    private static bool TryWriteEndpoint(PooledBufferWriter output, int index, TelemetryNetworkEvent row)
    {
        if (row.LocalPort == 0 || row.LocalAddress is not { Length: > 0 and <= 45 } text
            || text.AsSpan().ContainsAnyExcept(s_addressCharacters)
            || !IPAddress.TryParse(text, out IPAddress? address)
            || (!text.Contains(':') && text != address.ToString()))
        {
            return false;
        }

        Span<byte> bytes = stackalloc byte[16];
        if (!address.TryWriteBytes(bytes, out int size) || !ValidLocalAddress(bytes[..size]))
        {
            return false;
        }

        WriteUInt16(output, checked((ushort)index));
        WriteUInt16(output, row.LocalPort);
        WriteByte(output, (byte)size);
        WriteRawBytes(output, bytes[..size]);
        return true;
    }

    private static void ReadProvisionalRootStarts(BinarySpanReader reader, List<TelemetryProcessRecord> processes)
    {
        int count = reader.ReadBoundedCount(processes.Count, "provisional_root_starts");
        int previous = -1;
        for (int i = 0; i < count; i++)
        {
            int index = reader.ReadUInt16();
            long ticks = reader.ReadInt64();
            if (index <= previous || index >= processes.Count || ticks <= 0 || ticks > DateTimeOffset.MaxValue.UtcTicks)
            {
                throw new InvalidDataException("Invalid provisional root entry.");
            }

            // The receiving lifetime tracker still requires an exact match to its
            // pending start and checks both bounds of the corrected lifetime.
            processes[index] = processes[index] with { ProvisionalStartUtc = new DateTimeOffset(ticks, TimeSpan.Zero) };
            previous = index;
        }

        if (count == 0 || !reader.IsAtEnd)
        {
            throw new InvalidDataException("Invalid provisional root block length.");
        }
    }

    private static void ReadEndpoints(BinarySpanReader reader, List<TelemetryNetworkEvent> network)
    {
        int count = reader.ReadBoundedCount(network.Count, "network_local_endpoints");
        int previous = -1;
        for (int i = 0; i < count; i++)
        {
            int index = reader.ReadUInt16();
            ushort port = reader.ReadUInt16();
            int size = reader.ReadByte();
            if (index <= previous || index >= network.Count || port == 0 || size is not (4 or 16))
            {
                throw new InvalidDataException("Invalid telemetry local endpoint.");
            }

            ReadOnlySpan<byte> bytes = reader.ReadBytes(size);
            if (!ValidLocalAddress(bytes))
            {
                throw new InvalidDataException("Invalid telemetry local address.");
            }

            network[index] = network[index] with { LocalAddress = new IPAddress(bytes).ToString(), LocalPort = port };
            previous = index;
        }

        if (!reader.IsAtEnd)
        {
            throw new InvalidDataException("Trailing data in telemetry local endpoint block.");
        }
    }

    private static bool ValidLocalAddress(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length == 4)
        {
            return bytes[0] is > 0 and < 224 and not 127;
        }

        // Exclude multicast, ::/96 (unspecified, loopback, obsolete compatible
        // addresses) and IPv4-mapped IPv6. Never convert between address families.
        bool mapped = !bytes[..10].ContainsAnyExcept((byte)0) && bytes[10] == 0xff && bytes[11] == 0xff;
        return bytes[0] != 0xff && bytes[..12].ContainsAnyExcept((byte)0) && !mapped;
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
