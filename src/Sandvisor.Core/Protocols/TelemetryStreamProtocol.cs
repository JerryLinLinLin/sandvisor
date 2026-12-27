using System.Buffers;
using System.Buffers.Binary;
using System.IO.Compression;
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
/// All decoded counts and lengths are strictly bounded to prevent untrusted-guest OOM/DoS.
/// </summary>
public static class TelemetryStreamProtocol
{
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

    private const byte CompressionNone = 0;
    private const byte CompressionDeflate = 1;
    private const int CompressionThresholdBytes = 256;
    private const int FrameHeaderSize = 6; // version(1) + kind(1) + length(4)
    private static ReadOnlySpan<byte> EvidenceTrailer => "SVE1"u8;

    public static async Task WriteFrameAsync(
        Stream stream,
        TelemetryStreamFrame frame,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(frame);

        byte[] payload = EncodePayload(frame);
        if (payload.Length > MaxCompressedFrameBytes)
        {
            throw new InvalidOperationException(
                $"Encoded telemetry stream frame size {payload.Length} exceeds limit {MaxCompressedFrameBytes}.");
        }

        byte[] header = new byte[FrameHeaderSize];
        header[0] = ProtocolVersion;
        header[1] = (byte)frame.Kind;
        BinaryPrimitives.WriteInt32LittleEndian(header.AsSpan(2, 4), payload.Length);

        await stream.WriteAsync(header, cancellationToken).ConfigureAwait(false);
        if (payload.Length > 0)
        {
            await stream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
        }

        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public static async Task<TelemetryStreamFrame?> ReadFrameAsync(
        Stream stream,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);

        byte[] header = new byte[FrameHeaderSize];
        if (!await ReadExactOrEofAsync(stream, header, cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        byte version = header[0];
        if (version != ProtocolVersion)
        {
            throw new InvalidDataException($"Unsupported telemetry stream protocol version {version}.");
        }

        var kind = (TelemetryStreamFrameKind)header[1];
        int payloadLength = BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(2, 4));
        if (payloadLength < 0 || payloadLength > MaxCompressedFrameBytes)
        {
            throw new InvalidDataException($"Invalid telemetry stream frame length {payloadLength}.");
        }

        byte[] payload = payloadLength == 0 ? [] : new byte[payloadLength];
        if (payloadLength > 0 && !await ReadExactOrEofAsync(stream, payload, cancellationToken).ConfigureAwait(false))
        {
            throw new EndOfStreamException("Telemetry stream ended mid-frame.");
        }

        return DecodePayload(kind, payload);
    }

    public static byte[] EncodePayload(TelemetryStreamFrame frame)
    {
        var writer = new ArrayBufferWriter<byte>(512);
        switch (frame.Kind)
        {
            case TelemetryStreamFrameKind.Heartbeat:
                return [];

            case TelemetryStreamFrameKind.CreditAck:
            {
                TelemetryStreamCreditAck ack = frame.CreditAck
                    ?? throw new ArgumentException("CreditAck payload is required.", nameof(frame));
                Span<byte> buf = writer.GetSpan(14);
                BinaryPrimitives.WriteInt64LittleEndian(buf[..8], ack.AckedSequence);
                BinaryPrimitives.WriteInt32LittleEndian(buf.Slice(8, 4), ack.GrantedCredits);
                buf[12] = ack.KillSwitchActive ? (byte)1 : (byte)0;
                buf[13] = ack.ApiHookingEnabled ? (byte)1 : (byte)0;
                writer.Advance(14);
                return writer.WrittenSpan.ToArray();
            }

            case TelemetryStreamFrameKind.Control:
            {
                TelemetryStreamControlUpdate ctrl = frame.Control
                    ?? throw new ArgumentException("Control payload is required.", nameof(frame));
                return
                [
                    ctrl.TelemetryEnabled ? (byte)1 : (byte)0,
                    ctrl.ApiHookingEnabled ? (byte)1 : (byte)0,
                    ctrl.KillSwitchActive ? (byte)1 : (byte)0,
                ];
            }

            case TelemetryStreamFrameKind.Batch:
            case TelemetryStreamFrameKind.DyingGasp:
            {
                GuestTelemetryBatch batch = frame.Batch
                    ?? throw new ArgumentException("Batch payload is required.", nameof(frame));
                byte[] raw = EncodeBatchBinary(batch, frame.Flags);
                if (raw.Length < CompressionThresholdBytes)
                {
                    byte[] wrapped = new byte[1 + raw.Length];
                    wrapped[0] = CompressionNone;
                    Buffer.BlockCopy(raw, 0, wrapped, 1, raw.Length);
                    return wrapped;
                }

                using var ms = new MemoryStream(raw.Length / 3 + 32);
                ms.WriteByte(CompressionDeflate);
                using (var deflate = new DeflateStream(ms, CompressionLevel.Fastest, leaveOpen: true))
                {
                    deflate.Write(raw, 0, raw.Length);
                }

                if (ms.Length >= raw.Length + 1)
                {
                    byte[] wrapped = new byte[1 + raw.Length];
                    wrapped[0] = CompressionNone;
                    Buffer.BlockCopy(raw, 0, wrapped, 1, raw.Length);
                    return wrapped;
                }

                return ms.ToArray();
            }

            case TelemetryStreamFrameKind.MemoryArtifactChunk:
            {
                TelemetryMemoryArtifactChunk chunk = frame.MemoryArtifactChunk
                    ?? throw new ArgumentException("MemoryArtifactChunk payload is required.", nameof(frame));
                byte[] raw = EncodeMemoryArtifactChunkBinary(chunk);
                if (raw.Length < CompressionThresholdBytes)
                {
                    byte[] wrapped = new byte[1 + raw.Length];
                    wrapped[0] = CompressionNone;
                    Buffer.BlockCopy(raw, 0, wrapped, 1, raw.Length);
                    return wrapped;
                }

                using var ms = new MemoryStream(raw.Length / 2 + 32);
                ms.WriteByte(CompressionDeflate);
                using (var deflate = new DeflateStream(ms, CompressionLevel.Fastest, leaveOpen: true))
                {
                    deflate.Write(raw, 0, raw.Length);
                }

                if (ms.Length >= raw.Length + 1)
                {
                    byte[] wrapped = new byte[1 + raw.Length];
                    wrapped[0] = CompressionNone;
                    Buffer.BlockCopy(raw, 0, wrapped, 1, raw.Length);
                    return wrapped;
                }

                return ms.ToArray();
            }

            default:
                throw new InvalidDataException($"Unknown telemetry stream frame kind {(byte)frame.Kind}.");
        }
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
                ReadOnlySpan<byte> rawSpan;
                byte[]? rented = null;
                if (compression == CompressionNone)
                {
                    rawSpan = payload[1..];
                }
                else if (compression == CompressionDeflate)
                {
                    rented = DecompressBounded(payload[1..], MaxDecompressedFrameBytes);
                    rawSpan = rented;
                }
                else
                {
                    throw new InvalidDataException($"Unsupported telemetry compression mode {compression}.");
                }

                (GuestTelemetryBatch batch, TelemetryStreamBatchFlags flags) = DecodeBatchBinary(rawSpan);
                return new TelemetryStreamFrame(kind, flags, Batch: batch);
            }

            case TelemetryStreamFrameKind.MemoryArtifactChunk:
            {
                if (payload.Length < 1)
                {
                    throw new InvalidDataException("Empty memory artifact chunk frame.");
                }

                byte compression = payload[0];
                ReadOnlySpan<byte> rawSpan;
                byte[]? rented = null;
                if (compression == CompressionNone)
                {
                    rawSpan = payload[1..];
                    if (rawSpan.Length > MaxMemoryArtifactFrameBytes)
                    {
                        throw new InvalidDataException(
                            $"Uncompressed memory artifact chunk frame exceeded hard limit {MaxMemoryArtifactFrameBytes} bytes.");
                    }
                }
                else if (compression == CompressionDeflate)
                {
                    rented = DecompressBounded(payload[1..], MaxMemoryArtifactFrameBytes);
                    rawSpan = rented;
                }
                else
                {
                    throw new InvalidDataException($"Unsupported telemetry compression mode {compression}.");
                }

                TelemetryMemoryArtifactChunk chunk = DecodeMemoryArtifactChunkBinary(rawSpan);
                return new TelemetryStreamFrame(kind, MemoryArtifactChunk: chunk);
            }

            default:
                throw new InvalidDataException($"Unknown telemetry stream frame kind {(byte)kind}.");
        }
    }

    private static byte[] DecompressBounded(ReadOnlySpan<byte> compressed, int maxDecompressedBytes)
    {
        using var input = new MemoryStream(compressed.ToArray(), writable: false);
        using var deflate = new DeflateStream(input, CompressionMode.Decompress);
        using var output = new MemoryStream(Math.Min(compressed.Length * 4, 65_536));
        byte[] chunk = new byte[16 * 1024];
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

            output.Write(chunk, 0, read);
        }

        return output.ToArray();
    }

    private static byte[] EncodeBatchBinary(GuestTelemetryBatch batch, TelemetryStreamBatchFlags flags)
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
            if (idx >= MaxStringsPerBatch)
            {
                throw new InvalidDataException("Telemetry stream string table exceeded its limit.");
            }
            strings.Add(value);
            stringIndex[value] = idx;
            return idx;
        }

        // Write body first so string table is complete, then prepend string table.
        var body = new ArrayBufferWriter<byte>(2048);

        WriteByte(body, (byte)flags);
        WriteInt64(body, batch.LastSequence);
        WriteInt32(body, Intern(batch.AgentInstanceId));
        WriteBool(body, batch.ProcessRevision.HasValue);
        // Older readers ignore the revision word when the ACK bit is clear.
        if (batch.ProcessPrefixRevision is { } prefix && (prefix <= 0 || batch.ProcessRevision.HasValue))
        {
            throw new InvalidDataException("Invalid process prefix revision.");
        }
        WriteInt64(body, batch.ProcessRevision ?? batch.ProcessPrefixRevision ?? 0);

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

        bool hasEvidence = false;
        IReadOnlyList<TelemetryFileEvent> files = batch.Files ?? [];
        WriteInt32(body, files.Count);
        for (int i = 0; i < files.Count; i++)
        {
            TelemetryFileEvent f = files[i];
            hasEvidence |= f.ProcessStartKey != 0 || f.OldPath is not null;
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
        WriteInt32(body, registry.Count);
        for (int i = 0; i < registry.Count; i++)
        {
            TelemetryRegistryEvent r = registry[i];
            hasEvidence |= r.ProcessStartKey != 0;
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
        WriteInt32(body, network.Count);
        for (int i = 0; i < network.Count; i++)
        {
            TelemetryNetworkEvent n = network[i];
            hasEvidence |= n.ProcessStartKey != 0 || n.LocalAddress is not null
                || n.LocalPort.HasValue || n.Operation is not null;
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

        // The v1 decoder stops after the icon table and consumes a whole framed payload.
        // Append one fixed-width entry per existing row, in order. Never duplicate the
        // event stream or use a guest-provided sequence number to bind the extension.
        if (hasEvidence)
        {
            body.Write(EvidenceTrailer);
            for (int i = 0; i < files.Count; i++)
            {
                WriteUInt64(body, files[i].ProcessStartKey);
                WriteInt32(body, Intern(files[i].OldPath));
            }
            for (int i = 0; i < registry.Count; i++)
            {
                WriteUInt64(body, registry[i].ProcessStartKey);
            }
            for (int i = 0; i < network.Count; i++)
            {
                TelemetryNetworkEvent socket = network[i];
                WriteUInt64(body, socket.ProcessStartKey);
                WriteInt32(body, Intern(socket.LocalAddress));
                WriteInt32(body, socket.LocalPort is { } port ? port : -1);
                WriteInt32(body, Intern(socket.Operation));
            }
        }

        // Assemble final output: string table + body. Include the optional evidence
        // in the same limits as the reader, even when Deflate would hide its size.
        if (body.WrittenCount > MaxDecompressedFrameBytes - sizeof(int))
        {
            throw new InvalidDataException("Telemetry stream batch exceeded its limit.");
        }
        var output = new ArrayBufferWriter<byte>(body.WrittenCount + strings.Count * 32 + 16);
        WriteInt32(output, strings.Count);
        for (int i = 0; i < strings.Count; i++)
        {
            int byteCount = Encoding.UTF8.GetByteCount(strings[i]);
            if (byteCount > MaxStringUtf8Bytes
                || byteCount > MaxDecompressedFrameBytes - body.WrittenCount - output.WrittenCount - sizeof(int))
            {
                throw new InvalidDataException("Telemetry stream string or batch exceeded its limit.");
            }
            WriteInt32(output, byteCount);
            if (byteCount > 0)
            {
                Span<byte> dest = output.GetSpan(byteCount);
                Encoding.UTF8.GetBytes(strings[i], dest);
                output.Advance(byteCount);
            }
        }

        Span<byte> bodyDest = output.GetSpan(body.WrittenCount);
        body.WrittenSpan.CopyTo(bodyDest);
        output.Advance(body.WrittenCount);
        return output.WrittenSpan.ToArray();
    }

    private static (GuestTelemetryBatch Batch, TelemetryStreamBatchFlags Flags) DecodeBatchBinary(ReadOnlySpan<byte> data)
    {
        if (data.Length > MaxDecompressedFrameBytes)
        {
            throw new InvalidDataException("Telemetry stream batch exceeded its limit.");
        }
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

        // Older senders omit this section. Missing keys stay zero and missing sockets
        // remain unattributed. A malformed section must never yield a partial join.
        if (!reader.IsAtEnd)
        {
            if (!reader.ReadBytes(EvidenceTrailer.Length).SequenceEqual(EvidenceTrailer))
            {
                throw new InvalidDataException("Unknown telemetry stream evidence trailer.");
            }
            for (int i = 0; i < fileCount; i++)
            {
                files[i] = files[i] with
                {
                    ProcessStartKey = reader.ReadUInt64(),
                    OldPath = ResolveNullable(reader.ReadInt32()),
                };
            }
            for (int i = 0; i < regCount; i++)
            {
                registry[i] = registry[i] with { ProcessStartKey = reader.ReadUInt64() };
            }
            for (int i = 0; i < netCount; i++)
            {
                ulong key = reader.ReadUInt64();
                string? address = ResolveNullable(reader.ReadInt32());
                int port = reader.ReadInt32();
                if (port is < -1 or > ushort.MaxValue)
                {
                    throw new InvalidDataException("Invalid telemetry stream local port.");
                }
                network[i] = network[i] with
                {
                    ProcessStartKey = key,
                    LocalAddress = address,
                    LocalPort = port == -1 ? null : (ushort)port,
                    Operation = ResolveNullable(reader.ReadInt32()),
                };
            }
            if (!reader.IsAtEnd)
            {
                throw new InvalidDataException("Unexpected data after telemetry stream evidence.");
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
            health)
        {
            ProcessPrefixRevision = !hasProcessRevision && rawProcessRevision != 0 ? rawProcessRevision : null,
        };

        return (batch, flags);
    }

    private static byte[] EncodeMemoryArtifactChunkBinary(TelemetryMemoryArtifactChunk chunk)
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

        var writer = new ArrayBufferWriter<byte>(chunkBytes.Length + 192);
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
            Span<byte> dest = writer.GetSpan(chunkBytes.Length);
            chunkBytes.CopyTo(dest);
            writer.Advance(chunkBytes.Length);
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
        return writer.WrittenSpan.ToArray();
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

    private static void WriteLengthPrefixedUtf8(ArrayBufferWriter<byte> writer, string value, int maxBytes)
    {
        int byteCount = Encoding.UTF8.GetByteCount(value);
        if (byteCount > maxBytes)
        {
            byteCount = maxBytes;
        }

        WriteInt32(writer, byteCount);
        if (byteCount > 0)
        {
            byte[] utf8 = Encoding.UTF8.GetBytes(value);
            int copyLen = Math.Min(utf8.Length, byteCount);
            Span<byte> dest = writer.GetSpan(copyLen);
            utf8.AsSpan(0, copyLen).CopyTo(dest);
            writer.Advance(copyLen);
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
        byte[] buffer,
        CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), cancellationToken)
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

    private static void WriteByte(ArrayBufferWriter<byte> writer, byte value)
    {
        Span<byte> span = writer.GetSpan(1);
        span[0] = value;
        writer.Advance(1);
    }

    private static void WriteBool(ArrayBufferWriter<byte> writer, bool value) =>
        WriteByte(writer, value ? (byte)1 : (byte)0);

    private static void WriteUInt16(ArrayBufferWriter<byte> writer, ushort value)
    {
        Span<byte> span = writer.GetSpan(2);
        BinaryPrimitives.WriteUInt16LittleEndian(span, value);
        writer.Advance(2);
    }

    private static void WriteInt32(ArrayBufferWriter<byte> writer, int value)
    {
        Span<byte> span = writer.GetSpan(4);
        BinaryPrimitives.WriteInt32LittleEndian(span, value);
        writer.Advance(4);
    }

    private static void WriteUInt32(ArrayBufferWriter<byte> writer, uint value)
    {
        Span<byte> span = writer.GetSpan(4);
        BinaryPrimitives.WriteUInt32LittleEndian(span, value);
        writer.Advance(4);
    }

    private static void WriteInt64(ArrayBufferWriter<byte> writer, long value)
    {
        Span<byte> span = writer.GetSpan(8);
        BinaryPrimitives.WriteInt64LittleEndian(span, value);
        writer.Advance(8);
    }

    private static void WriteUInt64(ArrayBufferWriter<byte> writer, ulong value)
    {
        Span<byte> span = writer.GetSpan(8);
        BinaryPrimitives.WriteUInt64LittleEndian(span, value);
        writer.Advance(8);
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
