using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Diagnostics;

namespace Sandvisor.Service.Orchestration;

internal sealed partial class SandboxTelemetryCoordinator
{
    private const int MaxMemoryCaptureDotNetTagLength = 32;
    // Guest ABI SvMemoryPayloadReason.AmsiFullScript.
    private const uint ScriptCaptureReason = 7;

    internal sealed record MemoryArtifactIngestResult(
        string HostFilePath,
        string Sha256Hex,
        long WrittenBytes,
        bool IsPe,
        bool Is64Bit,
        bool IsDotNet,
        bool WasUnmapped,
        int SectionCount,
        string? DotNetAssemblyName = null,
        string? DotNetModuleName = null,
        string? DotNetRuntimeVersion = null);

    private sealed class InFlightMemoryArtifact : IDisposable
    {
        public required string ArtifactId;
        public required int ProcessId;
        public required ulong ProcessStartKey;
        public required string? ProcessName;
        public required ulong BaseAddress;
        public required uint Reason;
        public required string ExpectedSha256Hex;
        public required int TotalLength;
        public required MemoryStream Stream;
        public required DateTimeOffset? TimestampUtc;
        public required Guid? StreamRuntime;
        public required long LastActivityTimestamp;

        public void Dispose() => Stream.Dispose();
    }

    private sealed class SandboxMemoryArtifactState
    {
        public Lock SyncRoot { get; } = new();
        public Dictionary<string, InFlightMemoryArtifact> InFlight { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> CompletedSha256 { get; } = new(StringComparer.OrdinalIgnoreCase);
        public int CompletedCount;
        public long CompletedBytes;
        public int AttemptCount;
        public long IngestedChunkBytes;

        public void ClearInFlight()
        {
            lock (SyncRoot)
            {
                foreach (InFlightMemoryArtifact entry in InFlight.Values)
                {
                    entry.Dispose();
                }

                InFlight.Clear();
            }
        }
    }

    internal MemoryArtifactIngestResult? IngestMemoryArtifactChunk(
        string sandboxId,
        string sandboxName,
        TelemetryMemoryArtifactChunk chunk,
        string? ownerSid = null,
        Guid? streamRuntime = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);
        ArgumentNullException.ThrowIfNull(chunk);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        string trimmedId = sandboxId.Trim();
        string effectiveName = string.IsNullOrWhiteSpace(sandboxName) ? trimmedId : sandboxName.Trim();
        return IngestMemoryArtifactChunkInternal(trimmedId, effectiveName, chunk, ownerSid,
            preOpenGuard: null, streamRuntime: streamRuntime);
    }

    internal string GetSandboxMemoryCapturesDirectoryPath(string sandboxId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);
        return Path.Combine(
            Path.GetFullPath(_configStore.DataRootPath),
            "telemetry",
            MemoryCapturesDirectoryName,
            SandboxTelemetryDatabase.SanitizeId(sandboxId));
    }

    private MemoryArtifactIngestResult? IngestMemoryArtifactChunkInternal(
        string sandboxId,
        string sandboxName,
        TelemetryMemoryArtifactChunk chunk,
        string? ownerSid,
        Func<bool>? preOpenGuard,
        Guid? streamRuntime = null)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return null;
        }

        if (chunk.TotalLength <= 0
            || chunk.TotalLength > MaxHostMemoryArtifactBytes
            || chunk.ChunkOffset < 0
            || chunk.ChunkBytes is null
            || chunk.ChunkBytes.Length <= 0
            || chunk.ChunkBytes.Length > TelemetryStreamProtocol.MaxMemoryArtifactChunkBytes
            || (long)chunk.ChunkOffset + chunk.ChunkBytes.Length > chunk.TotalLength
            || !IsValidSha256Hex(chunk.Sha256Hex))
        {
            return null;
        }

        bool isFinalChunk = (long)chunk.ChunkOffset + chunk.ChunkBytes.Length == chunk.TotalLength;
        if (!isFinalChunk && chunk.ChunkBytes.Length < MinNonFinalMemoryArtifactChunkBytes)
        {
            return null;
        }

        string safeArtifactId = SanitizeHexOrAlnumId(chunk.ArtifactId);
        if (safeArtifactId.Length == 0)
        {
            return null;
        }

        SandboxMemoryArtifactState state = _memoryArtifactStates.GetOrAdd(
            sandboxId,
            CreateMemoryArtifactState);

        long nowTimestamp = Stopwatch.GetTimestamp();
        InFlightMemoryArtifact? completed = null;
        lock (state.SyncRoot)
        {
            PurgeExpiredInFlightLocked(state, nowTimestamp);

            // A second script submission can belong to a new actor or boot. Never
            // credit a guest-supplied hash alone. Charge the full verification to
            // the same byte, attempt and in-flight limits as a new capture.
            bool stored = state.CompletedSha256.Contains(chunk.Sha256Hex);
            if (stored && chunk.Reason != ScriptCaptureReason)
            {
                if (state.InFlight.Remove(safeArtifactId, out InFlightMemoryArtifact? duplicateEntry))
                {
                    duplicateEntry.Dispose();
                }

                return null;
            }

            if ((!stored && (state.CompletedCount >= MaxHostMemoryArtifactsPerSandbox
                    || state.CompletedBytes + chunk.TotalLength > MaxHostMemoryArtifactTotalBytesPerSandbox))
                || state.IngestedChunkBytes + chunk.ChunkBytes.Length > MaxHostMemoryArtifactIngestedBytesPerSandbox)
            {
                if (state.InFlight.Remove(safeArtifactId, out InFlightMemoryArtifact? overQuotaEntry))
                {
                    overQuotaEntry.Dispose();
                }

                return null;
            }

            if (!state.InFlight.TryGetValue(safeArtifactId, out InFlightMemoryArtifact? entry))
            {
                if (chunk.ChunkOffset != 0)
                {
                    return null;
                }

                if (state.AttemptCount >= MaxHostMemoryArtifactAttemptsPerSandbox
                    || state.InFlight.Count >= MaxInFlightMemoryArtifactsPerSandbox)
                {
                    return null;
                }

                state.AttemptCount++;
                entry = new InFlightMemoryArtifact
                {
                    ArtifactId = safeArtifactId,
                    ProcessId = chunk.ProcessId,
                    ProcessStartKey = chunk.ProcessStartKey,
                    ProcessName = chunk.ProcessName,
                    BaseAddress = chunk.BaseAddress,
                    Reason = chunk.Reason,
                    ExpectedSha256Hex = chunk.Sha256Hex,
                    TotalLength = chunk.TotalLength,
                    Stream = new MemoryStream(Math.Min(chunk.TotalLength, InitialMemoryArtifactStreamCapacityBytes)),
                    TimestampUtc = chunk.TimestampUtc,
                    StreamRuntime = streamRuntime,
                    LastActivityTimestamp = nowTimestamp,
                };
                state.InFlight[safeArtifactId] = entry;
            }
            else
            {
                // Bind the complete stream to a single producer. A matching
                // content digest alone says nothing about the caller or time.
                if (entry.StreamRuntime != streamRuntime || entry.TotalLength != chunk.TotalLength
                    || entry.ProcessId != chunk.ProcessId || entry.ProcessStartKey != chunk.ProcessStartKey
                    || entry.BaseAddress != chunk.BaseAddress || entry.Reason != chunk.Reason
                    || (entry.Reason == ScriptCaptureReason && entry.TimestampUtc != chunk.TimestampUtc)
                    || !string.Equals(entry.ExpectedSha256Hex, chunk.Sha256Hex, StringComparison.OrdinalIgnoreCase)
                    || chunk.ChunkOffset != entry.Stream.Length
                    || entry.Stream.Length + chunk.ChunkBytes.Length > entry.TotalLength)
                {
                    _ = state.InFlight.Remove(safeArtifactId);
                    entry.Dispose();
                    return null;
                }
            }

            entry.Stream.Write(chunk.ChunkBytes, 0, chunk.ChunkBytes.Length);
            state.IngestedChunkBytes += chunk.ChunkBytes.Length;
            entry.LastActivityTimestamp = nowTimestamp;

            if (entry.Stream.Length == entry.TotalLength)
            {
                _ = state.InFlight.Remove(safeArtifactId);
                completed = entry;
            }
        }

        if (completed is null)
        {
            return null;
        }

        byte[] rawBytes;
        using (completed)
        {
            rawBytes = completed.Stream.ToArray();
        }

        string actualRawSha256 = Convert.ToHexStringLower(SHA256.HashData(rawBytes));
        if (!string.Equals(actualRawSha256, completed.ExpectedSha256Hex, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        // AMSI can also submit a PE. Keep those on the existing image path.
        bool isScript = completed.Reason == ScriptCaptureReason && !rawBytes.AsSpan().StartsWith("MZ"u8);
        PeUnmapResult unmapped = isScript
            ? new PeUnmapResult(rawBytes, false, false, false, false, 0)
            : PeMemoryUnmapper.TryUnmap(rawBytes);
        byte[] finalBytes = unmapped.Bytes;
        string finalSha256 = unmapped.WasUnmapped
            ? Convert.ToHexStringLower(SHA256.HashData(finalBytes))
            : actualRawSha256;

        if ((preOpenGuard is not null && !preOpenGuard()) || !HasSufficientTelemetryDiskSpace())
        {
            return null;
        }

        // Refuse stale or pre-boot script frames before reserving a hash or
        // touching a capture path. Recheck under the ingest lock at commit.
        if (isScript && streamRuntime is { } runtime
            && (runtime == Guid.Empty || !TryExecuteWithDatabase(
                sandboxId, sandboxName, createIfMissing: false, preOpenGuard: preOpenGuard,
                static db => db.GetCurrentBoot().RuntimeVmId, out Guid current, ownerSid: ownerSid)
                || current != runtime))
        {
            return null;
        }

        // Keep legacy captures without a guest time available for local inspection.
        // A host receipt timestamp cannot serve as evidence of a guest lifetime.
        ScriptArtifact? script = isScript && completed.TimestampUtc is { } at && at != default
            ? ScriptArtifact.Create(completed.ProcessId, completed.ProcessStartKey, at, rawBytes)
            : null;
        bool duplicate;
        lock (state.SyncRoot)
        {
            duplicate = state.CompletedSha256.Contains(actualRawSha256);
            if (!duplicate)
            {
                if (state.CompletedCount >= MaxHostMemoryArtifactsPerSandbox
                    || state.CompletedBytes + finalBytes.Length > MaxHostMemoryArtifactTotalBytesPerSandbox)
                {
                    return null;
                }

                state.CompletedSha256.Add(actualRawSha256);
                state.CompletedCount++;
                state.CompletedBytes += finalBytes.Length;
            }
        }

        if (duplicate)
        {
            if (script is not null)
            {
                _ = PersistMemoryObservation(sandboxId, sandboxName, ownerSid, preOpenGuard,
                    streamRuntime, null, script);
            }

            return null;
        }

        string captureDir = GetSandboxMemoryCapturesDirectoryPath(sandboxId);
        string? dotNetTag = SanitizeMemoryCaptureDotNetTag(
            unmapped.DotNetAssemblyName ?? unmapped.DotNetModuleName);
        string? hostFilePath = TryWriteHostMemoryCaptureFile(
            captureDir,
            completed.ProcessId,
            completed.Reason,
            completed.BaseAddress,
            completed.ArtifactId,
            finalSha256,
            unmapped.IsPe,
            finalBytes,
            dotNetTag);
        if (string.IsNullOrWhiteSpace(hostFilePath))
        {
            RollbackCompletedMemoryArtifactQuota(state, actualRawSha256, finalBytes.Length);
            return null;
        }

        var fileEvent = new TelemetryFileEvent(
            Sequence: 0,
            TimestampUtc: completed.TimestampUtc ?? DateTimeOffset.UtcNow,
            Action: "MemoryCapture",
            Path: hostFilePath,
            ProcessName: completed.ProcessName,
            ProcessId: completed.ProcessId,
            SizeBytes: finalBytes.Length,
            Sha256: finalSha256,
            CanExtract: true,
            Source: TelemetrySource.UserApiHook,
            ProcessStartKey: completed.ProcessStartKey);

        if (!PersistMemoryObservation(sandboxId, sandboxName, ownerSid, preOpenGuard,
            isScript ? streamRuntime : null, fileEvent, script))
        {
            TryDeleteFileBestEffort(hostFilePath);
            RollbackCompletedMemoryArtifactQuota(state, actualRawSha256, finalBytes.Length);
            return null;
        }

        var result = new MemoryArtifactIngestResult(
            HostFilePath: hostFilePath,
            Sha256Hex: finalSha256,
            WrittenBytes: finalBytes.Length,
            IsPe: unmapped.IsPe,
            Is64Bit: unmapped.Is64Bit,
            IsDotNet: unmapped.IsDotNet,
            WasUnmapped: unmapped.WasUnmapped,
            SectionCount: unmapped.SectionCount,
            DotNetAssemblyName: unmapped.DotNetAssemblyName,
            DotNetModuleName: unmapped.DotNetModuleName,
            DotNetRuntimeVersion: unmapped.DotNetRuntimeVersion);

        if (result.IsPe)
        {
            RecordHostMemoryUnmappedPeDetectionSignal(
                sandboxId,
                sandboxName,
                ownerSid,
                completed.ProcessId,
                hostFilePath,
                result);
        }

        return result;
    }

    private bool PersistMemoryObservation(
        string sandboxId,
        string sandboxName,
        string? ownerSid,
        Func<bool>? preOpenGuard,
        Guid? streamRuntime,
        TelemetryFileEvent? fileEvent,
        ScriptArtifact? script)
    {
        lock (GetIngestLock(sandboxId))
        {
            return TryExecuteWithDatabase(
                sandboxId,
                sandboxName,
                createIfMissing: !streamRuntime.HasValue,
                preOpenGuard: preOpenGuard,
                db =>
                {
                    // A stream can deliver a capture before its first batch initializes
                    // the boot, or finish as the runtime changes. Leave it retryable.
                    if (streamRuntime is { } runtime
                        && (runtime == Guid.Empty || db.GetCurrentBoot().RuntimeVmId != runtime))
                    {
                        return false;
                    }

                    SandboxDetectionPipeline? pipeline = null;
                    try
                    {
                        JuliusStateSnapshot? snapshot = null;
                        if (script is not null)
                        {
                            pipeline = GetOrCreatePipeline(sandboxId, sandboxName, ownerSid ?? db.OwnerSid);
                            pipeline.EnsureHydrated(db);
                            snapshot = pipeline.ObserveScriptArtifact(script);
                        }

                        if (fileEvent is not null)
                        {
                            db.InsertHostMemoryCaptureEvent(fileEvent, Volatile.Read(ref _maxStorageBytes), snapshot);
                        }
                        else if (snapshot is not null)
                        {
                            db.SaveDetectionSessionState(snapshot);
                        }
                    }
                    catch
                    {
                        if (pipeline is not null)
                        {
                            InvalidatePipelineLocked(sandboxId, pipeline);
                        }

                        throw;
                    }

                    return true;
                },
                out bool accepted,
                ownerSid: ownerSid) && accepted;
        }
    }

    private static void PurgeExpiredInFlightLocked(SandboxMemoryArtifactState state, long nowTimestamp)
    {
        if (state.InFlight.Count == 0)
        {
            return;
        }

        List<string>? expiredKeys = null;
        foreach (KeyValuePair<string, InFlightMemoryArtifact> pair in state.InFlight)
        {
            if (Stopwatch.GetElapsedTime(pair.Value.LastActivityTimestamp, nowTimestamp) >= s_inFlightMemoryArtifactTtl)
            {
                expiredKeys ??= [];
                expiredKeys.Add(pair.Key);
            }
        }

        if (expiredKeys is null)
        {
            return;
        }

        for (int i = 0; i < expiredKeys.Count; i++)
        {
            if (state.InFlight.Remove(expiredKeys[i], out InFlightMemoryArtifact? expired))
            {
                expired.Dispose();
            }
        }
    }

    private static void RollbackCompletedMemoryArtifactQuota(
        SandboxMemoryArtifactState state,
        string rawSha256,
        int finalBytesLength)
    {
        lock (state.SyncRoot)
        {
            _ = state.CompletedSha256.Remove(rawSha256);
            state.CompletedCount = Math.Max(0, state.CompletedCount - 1);
            state.CompletedBytes = Math.Max(0L, state.CompletedBytes - finalBytesLength);
        }
    }

    private static void TryDeleteFileBestEffort(string filePath)
    {
        try
        {
            if (File.Exists(filePath))
            {
                File.Delete(filePath);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            // Best-effort cleanup of unpersisted host capture file.
        }
    }

    private static string? TryWriteHostMemoryCaptureFile(
        string captureDir,
        int processId,
        uint reason,
        ulong baseAddress,
        string safeArtifactId,
        string finalSha256,
        bool isPe,
        byte[] content,
        string? dotNetTag)
    {
        try
        {
            DirectoryInfo dirInfo = Directory.CreateDirectory(captureDir);
            if ((dirInfo.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                return null;
            }

            string reasonTag = FormatMemoryCaptureReasonTag(reason);
            string shortId = safeArtifactId.Length > 12 ? safeArtifactId[..12] : safeArtifactId;
            string shortSha = finalSha256.Length > 8 ? finalSha256[..8] : finalSha256;
            string ext = isPe ? ".pe.bin" : ".bin";
            string fileName = !string.IsNullOrEmpty(dotNetTag)
                ? string.Create(
                    CultureInfo.InvariantCulture,
                    $"mem_pid{Math.Max(0, processId)}_{reasonTag}_{dotNetTag}_0x{baseAddress:X}_{shortId}_{shortSha}{ext}")
                : string.Create(
                    CultureInfo.InvariantCulture,
                    $"mem_pid{Math.Max(0, processId)}_{reasonTag}_0x{baseAddress:X}_{shortId}_{shortSha}{ext}");
            string fullPath = Path.Combine(captureDir, fileName);
            if (!ResourceIdValidator.IsPathWithinDirectory(fullPath, captureDir))
            {
                return null;
            }

            if (File.Exists(fullPath) && (File.GetAttributes(fullPath) & FileAttributes.ReparsePoint) != 0)
            {
                return null;
            }

            using (var fs = new FileStream(fullPath, FileMode.Create, FileAccess.Write, FileShare.Read))
            {
                fs.Write(content, 0, content.Length);
            }

            return fullPath;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return null;
        }
    }

    internal static string? SanitizeMemoryCaptureDotNetTag(string? rawName)
    {
        if (string.IsNullOrWhiteSpace(rawName))
        {
            return null;
        }

        ReadOnlySpan<char> span = rawName.AsSpan().Trim();
        if (span.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)
            || span.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            span = span[..^4];
        }

        if (span.IsEmpty)
        {
            return null;
        }

        Span<char> buf = stackalloc char[MaxMemoryCaptureDotNetTagLength];
        int len = 0;
        bool prevSeparator = false;
        for (int i = 0; i < span.Length && len < buf.Length; i++)
        {
            char c = span[i];
            if (char.IsAsciiLetterOrDigit(c) || c == '-')
            {
                buf[len++] = c;
                prevSeparator = false;
            }
            else if (len > 0 && !prevSeparator)
            {
                buf[len++] = '_';
                prevSeparator = true;
            }
        }

        while (len > 0 && (buf[len - 1] == '_' || buf[len - 1] == '-'))
        {
            len--;
        }

        int start = 0;
        while (start < len && (buf[start] == '_' || buf[start] == '-'))
        {
            start++;
        }

        return start < len ? new string(buf[start..len]) : null;
    }

    private void ClearMemoryArtifactState(string sandboxId)
    {
        if (_memoryArtifactStates.TryRemove(sandboxId, out SandboxMemoryArtifactState? removedArtifactState))
        {
            removedArtifactState.ClearInFlight();
        }
    }

    private SandboxMemoryArtifactState CreateMemoryArtifactState(string sandboxId)
    {
        var state = new SandboxMemoryArtifactState();
        try
        {
            string dir = GetSandboxMemoryCapturesDirectoryPath(sandboxId);
            if (!Directory.Exists(dir) || HasReparsePointAttribute(dir))
            {
                return state;
            }

            foreach (string filePath in Directory.EnumerateFiles(dir, "*", SearchOption.TopDirectoryOnly))
            {
                try
                {
                    var info = new FileInfo(filePath);
                    if (!info.Exists || (info.Attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        continue;
                    }

                    state.CompletedCount++;
                    state.CompletedBytes += info.Length;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }

        return state;
    }

    private void TryDeleteSandboxMemoryCapturesDirectory(string sandboxId)
    {
        try
        {
            string dir = GetSandboxMemoryCapturesDirectoryPath(sandboxId);
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Best-effort cleanup on sandbox deletion.
        }
    }

    private static string FormatMemoryCaptureReasonTag(uint reason)
    {
        return reason switch
        {
            1u => "rw2rx",
            2u => "remotepe",
            3u => "hollowed",
            4u => "hollowdiff",
            5u => "ghosting",
            6u => "dotnetpe",
            7u => "amsi",
            8u => "earlycascade",
            _ => "memcap",
        };
    }

    private static bool IsValidSha256Hex(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length != 64)
        {
            return false;
        }

        for (int i = 0; i < value.Length; i++)
        {
            if (!Uri.IsHexDigit(value[i]))
            {
                return false;
            }
        }

        return true;
    }

    private static string SanitizeHexOrAlnumId(string? rawId)
    {
        if (string.IsNullOrWhiteSpace(rawId))
        {
            return string.Empty;
        }

        int maxLen = Math.Min(rawId.Length, 64);
        Span<char> buf = stackalloc char[maxLen];
        int written = 0;
        for (int i = 0; i < rawId.Length && written < maxLen; i++)
        {
            char c = rawId[i];
            if (char.IsAsciiLetterOrDigit(c) || c is '-' or '_')
            {
                buf[written++] = c;
            }
        }

        return written == 0 ? string.Empty : new string(buf[..written]);
    }

    private static bool TryValidateHostMemoryCaptureFile(
        string telemetryDirPath,
        string allMemoryCapturesRoot,
        string captureDir,
        string candidatePath,
        out string? verifiedHostPath,
        out string? rejectionReason)
    {
        verifiedHostPath = null;
        rejectionReason = null;

        if (candidatePath.IndexOf(':', 2) >= 0)
        {
            rejectionReason = "Blocked NTFS alternate data stream";
            return false;
        }

        string fullCandidate = Path.GetFullPath(candidatePath);
        string fullCaptureDir = Path.GetFullPath(captureDir);
        if (!ResourceIdValidator.IsPathWithinDirectory(fullCandidate, fullCaptureDir))
        {
            rejectionReason = "Blocked host data path";
            return false;
        }

        if (!Directory.Exists(fullCaptureDir))
        {
            rejectionReason = "Host memory capture directory not found";
            return false;
        }

        if (HasReparsePointAttribute(telemetryDirPath)
            || HasReparsePointAttribute(allMemoryCapturesRoot)
            || HasReparsePointAttribute(fullCaptureDir))
        {
            rejectionReason = "Blocked reparse point";
            return false;
        }

        string captureRootPrefix = Path.EndsInDirectorySeparator(fullCaptureDir)
            ? fullCaptureDir
            : fullCaptureDir + Path.DirectorySeparatorChar;
        string relativeTargetPath = fullCandidate[captureRootPrefix.Length..];
        if (VhdxOfflineDiffer.ContainsReparsePointInRelativePath(captureRootPrefix, relativeTargetPath))
        {
            rejectionReason = "Blocked reparse point";
            return false;
        }

        if (!File.Exists(fullCandidate))
        {
            rejectionReason = "Host memory capture file not found";
            return false;
        }

        if ((File.GetAttributes(fullCandidate) & FileAttributes.ReparsePoint) != 0)
        {
            rejectionReason = "Blocked reparse point";
            return false;
        }

        verifiedHostPath = fullCandidate;
        return true;
    }

    private static bool HasReparsePointAttribute(string path)
    {
        try
        {
            return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return false;
        }
    }
}
