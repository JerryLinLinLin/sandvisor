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
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.StaticAnalysis;
using Sandvisor.Core.Storage;
using Sandvisor.Service.Diagnostics;

namespace Sandvisor.Service.Orchestration;

internal sealed partial class SandboxTelemetryCoordinator
{
    private const int MaxMemoryCaptureDotNetTagLength = 32;
    // Partition the 64-artifact / 128-attempt / 128 MiB pool so low-priority DotNetAssembly & AmsiFullScript
    // captures can never consume more than half the quota, preserving 32 slots / 64 MiB strictly for
    // high-priority injection & unpack captures (RemotePeWrite, HollowedImage, RwToRxUnpack, EarlyCascade, etc.).
    private const int MaxLowPriorityMemoryArtifactsPerSandbox = 32;
    private const long MaxLowPriorityMemoryArtifactTotalBytesPerSandbox = 64L * 1024 * 1024;
    private const int MaxLowPriorityMemoryArtifactAttemptsPerSandbox = 64;
    private const long MaxLowPriorityMemoryArtifactIngestedBytesPerSandbox = 128L * 1024 * 1024;

    private static bool IsLowPriorityMemoryArtifactReason(uint reason) =>
        (SvMemoryPayloadReason)reason is SvMemoryPayloadReason.DotNetAssembly
            or SvMemoryPayloadReason.AmsiFullScript;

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
        string? DotNetRuntimeVersion = null,
        StaticCapabilityProfile? StaticProfile = null);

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
        public required DateTimeOffset TimestampUtc;
        public required long LastActivityTimestamp;

        public void Dispose() => Stream.Dispose();
    }

    private sealed class SandboxMemoryArtifactState
    {
        public Lock SyncRoot { get; } = new();
        public Dictionary<string, InFlightMemoryArtifact> InFlight { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<(string Sha256Hex, bool IsRemoteWrite)> CompletedCaptures { get; } = [];
        public int CompletedCount;
        public long CompletedBytes;
        public int LowPriorityCompletedCount;
        public long LowPriorityCompletedBytes;
        public int AttemptCount;
        public int LowPriorityAttemptCount;
        public long IngestedChunkBytes;
        public long LowPriorityIngestedChunkBytes;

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
        string? ownerSid = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);
        ArgumentNullException.ThrowIfNull(chunk);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        string trimmedId = sandboxId.Trim();
        string effectiveName = string.IsNullOrWhiteSpace(sandboxName) ? trimmedId : sandboxName.Trim();
        return IngestMemoryArtifactChunkInternal(trimmedId, effectiveName, chunk, ownerSid, preOpenGuard: null);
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
        Func<bool>? preOpenGuard)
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

            if (state.CompletedCaptures.Contains(GetCaptureKey(chunk.Sha256Hex, chunk.Reason)))
            {
                if (state.InFlight.Remove(safeArtifactId, out InFlightMemoryArtifact? duplicateEntry))
                {
                    duplicateEntry.Dispose();
                }

                return null;
            }

            bool isLowPriorityReason = IsLowPriorityMemoryArtifactReason(chunk.Reason);
            if (state.CompletedCount >= MaxHostMemoryArtifactsPerSandbox
                || state.CompletedBytes + chunk.TotalLength > MaxHostMemoryArtifactTotalBytesPerSandbox
                || state.IngestedChunkBytes + chunk.ChunkBytes.Length > MaxHostMemoryArtifactIngestedBytesPerSandbox
                || (isLowPriorityReason
                    && (state.LowPriorityCompletedCount >= MaxLowPriorityMemoryArtifactsPerSandbox
                        || state.LowPriorityCompletedBytes + chunk.TotalLength > MaxLowPriorityMemoryArtifactTotalBytesPerSandbox
                        || state.LowPriorityIngestedChunkBytes + chunk.ChunkBytes.Length > MaxLowPriorityMemoryArtifactIngestedBytesPerSandbox)))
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
                    || state.InFlight.Count >= MaxInFlightMemoryArtifactsPerSandbox
                    || (isLowPriorityReason && state.LowPriorityAttemptCount >= MaxLowPriorityMemoryArtifactAttemptsPerSandbox))
                {
                    return null;
                }

                state.AttemptCount++;
                if (isLowPriorityReason)
                {
                    state.LowPriorityAttemptCount++;
                }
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
                    TimestampUtc = chunk.TimestampUtc ?? DateTimeOffset.UtcNow,
                    LastActivityTimestamp = nowTimestamp,
                };
                state.InFlight[safeArtifactId] = entry;
            }
            else
            {
                if (entry.TotalLength != chunk.TotalLength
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
            if (isLowPriorityReason)
            {
                state.LowPriorityIngestedChunkBytes += chunk.ChunkBytes.Length;
            }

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

        PeUnmapResult unmapped = PeMemoryUnmapper.TryUnmap(rawBytes);
        byte[] finalBytes = unmapped.Bytes;
        string finalSha256 = unmapped.WasUnmapped
            ? Convert.ToHexStringLower(SHA256.HashData(finalBytes))
            : actualRawSha256;

        if ((preOpenGuard is not null && !preOpenGuard()) || !HasSufficientTelemetryDiskSpace())
        {
            return null;
        }

        bool completedIsLowPriority = IsLowPriorityMemoryArtifactReason(completed.Reason);
        lock (state.SyncRoot)
        {
            if (state.CompletedCount >= MaxHostMemoryArtifactsPerSandbox
                || state.CompletedBytes + finalBytes.Length > MaxHostMemoryArtifactTotalBytesPerSandbox
                || (completedIsLowPriority
                    && (state.LowPriorityCompletedCount >= MaxLowPriorityMemoryArtifactsPerSandbox
                        || state.LowPriorityCompletedBytes + finalBytes.Length > MaxLowPriorityMemoryArtifactTotalBytesPerSandbox))
                || !state.CompletedCaptures.Add(GetCaptureKey(actualRawSha256, completed.Reason)))
            {
                return null;
            }

            state.CompletedCount++;
            state.CompletedBytes += finalBytes.Length;
            if (completedIsLowPriority)
            {
                state.LowPriorityCompletedCount++;
                state.LowPriorityCompletedBytes += finalBytes.Length;
            }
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
            RollbackCompletedMemoryArtifactQuota(state, actualRawSha256, completed.Reason, finalBytes.Length, completedIsLowPriority);
            return null;
        }

        var fileEvent = new TelemetryFileEvent(
            Sequence: 0,
            TimestampUtc: completed.TimestampUtc,
            Action: "MemoryCapture",
            Path: hostFilePath,
            ProcessName: completed.ProcessName,
            ProcessId: completed.ProcessId,
            SizeBytes: finalBytes.Length,
            Sha256: finalSha256,
            CanExtract: true,
            Source: TelemetrySource.UserApiHook);

        bool persisted;
        lock (GetIngestLock(sandboxId))
        {
            persisted = TryExecuteWithDatabase(
                sandboxId,
                sandboxName,
                createIfMissing: true,
                preOpenGuard: preOpenGuard,
                db =>
                {
                    db.InsertHostMemoryCaptureEvent(fileEvent, Volatile.Read(ref _maxStorageBytes));
                    return true;
                },
                out _,
                ownerSid: ownerSid);
        }

        if (!persisted)
        {
            TryDeleteFileBestEffort(hostFilePath);
            RollbackCompletedMemoryArtifactQuota(state, actualRawSha256, completed.Reason, finalBytes.Length, completedIsLowPriority);
            return null;
        }

        StaticCapabilityProfile? staticProfile = AnalyzeReconstructedMemoryArtifactBestEffort(
            finalBytes,
            hostFilePath,
            completed.Reason,
            unmapped.IsPe,
            completed.ProcessId,
            completed.ProcessStartKey);
        if (staticProfile is not null)
        {
            RecordStaticCapabilityProfile(sandboxId, staticProfile, sandboxName, ownerSid);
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
            DotNetRuntimeVersion: unmapped.DotNetRuntimeVersion,
            StaticProfile: staticProfile);

        if (result.IsPe)
        {
            RecordHostMemoryUnmappedPeDetectionSignal(
                sandboxId,
                sandboxName,
                ownerSid,
                completed.ProcessId,
                completed.Reason,
                hostFilePath,
                result,
                staticProfile);
        }

        // Always evaluate Tier-2 shellcode/syscall/AMSI-script static signals even when IsPe == true
        // so prepending a fake/minimal PE header onto shellcode or mixed-mode payloads never silences
        // ShellcodeStaticPrimitives.
        if (staticProfile is not null)
        {
            RecordHostMemoryShellcodePrimitivesSignal(
                sandboxId,
                sandboxName,
                ownerSid,
                completed.ProcessId,
                completed.Reason,
                hostFilePath,
                result,
                staticProfile);
        }

        return result;
    }

    /// <summary>
    /// The same bytes are judged differently when they were written into another process, so a capture of such a
    /// write does not stand in for one of memory that was made executable.
    /// </summary>
    private static (string Sha256Hex, bool IsRemoteWrite) GetCaptureKey(string sha256Hex, uint reason) =>
        (sha256Hex.ToLowerInvariant(), IsRemoteWrite(reason));

    /// <summary>The hook captures a remote write under this reason unless it is a whole program.</summary>
    private static bool IsRemoteWrite(uint reason) => (SvMemoryPayloadReason)reason == SvMemoryPayloadReason.HollowedImage;

    private static StaticCapabilityProfile? AnalyzeReconstructedMemoryArtifactBestEffort(
        byte[] finalBytes,
        string hostFilePath,
        uint reason,
        bool isPe,
        int processId,
        ulong processStartKey)
    {
        if (finalBytes.Length == 0)
        {
            return null;
        }

        SvMemoryPayloadReason payloadReason = (SvMemoryPayloadReason)reason;
        StaticArtifactSourceKind sourceKind = payloadReason == SvMemoryPayloadReason.AmsiFullScript
            ? StaticArtifactSourceKind.MemoryCaptureAmsiScript
            : (isPe
                ? StaticArtifactSourceKind.MemoryCapturePe
                : StaticArtifactSourceKind.MemoryCaptureShellcode);

        try
        {
            return StaticIntentAnalyzer.Shared.AnalyzeMemoryBytes(
                finalBytes,
                Path.GetFileName(hostFilePath),
                sourceKind,
                linkedProcessId: processId > 0 ? processId : null,
                linkedProcessStartKey: processStartKey,
                isRemoteWrite: IsRemoteWrite(reason));
        }
        catch (Exception ex) when (ex is BadImageFormatException or IOException or InvalidDataException or ArgumentException)
        {
            return null;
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
        uint reason,
        int finalBytesLength,
        bool isLowPriority)
    {
        lock (state.SyncRoot)
        {
            _ = state.CompletedCaptures.Remove(GetCaptureKey(rawSha256, reason));
            state.CompletedCount = Math.Max(0, state.CompletedCount - 1);
            state.CompletedBytes = Math.Max(0L, state.CompletedBytes - finalBytesLength);
            if (isLowPriority)
            {
                state.LowPriorityCompletedCount = Math.Max(0, state.LowPriorityCompletedCount - 1);
                state.LowPriorityCompletedBytes = Math.Max(0L, state.LowPriorityCompletedBytes - finalBytesLength);
            }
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

            MemoryCaptureFile.Write(fullPath, content, FileMode.Create);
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
                    if (!info.Exists
                        || (info.Attributes & FileAttributes.ReparsePoint) != 0
                        || MemoryCaptureFile.IsConversionTempFile(filePath))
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

    /// <summary>
    /// Encrypts captures that releases before the encrypted container saved as plain files. Runs in the
    /// background after startup; an export converts its own sandbox first, so it never has to wait for this.
    /// </summary>
    internal async Task ConvertLegacyMemoryCapturesAsync(CancellationToken cancellationToken)
    {
        string root = Path.Combine(
            Path.GetFullPath(_configStore.DataRootPath),
            "telemetry",
            MemoryCapturesDirectoryName);
        try
        {
            if (!Directory.Exists(root) || HasReparsePointAttribute(root))
            {
                return;
            }

            foreach (string captureDir in Directory.GetDirectories(root, "*", SearchOption.TopDirectoryOnly))
            {
                string sandboxId = Path.GetFileName(captureDir);
                using IDisposable sandboxLock = await _runtime.AcquireSandboxLockAsync(sandboxId, cancellationToken)
                    .ConfigureAwait(false);
                try
                {
                    ConvertLegacyMemoryCapturesLocked(sandboxId);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    LogLegacyMemoryCaptureConversionFailed(_logger, captureDir, ex);
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // The service is stopping; the next start continues with the remaining files.
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogLegacyMemoryCaptureConversionFailed(_logger, root, ex);
        }
    }

    /// <summary>Converts one sandbox's plain capture files. The caller must hold the sandbox lock.</summary>
    private void ConvertLegacyMemoryCapturesLocked(string sandboxId)
    {
        string captureDir = GetSandboxMemoryCapturesDirectoryPath(sandboxId);
        if (!Directory.Exists(captureDir) || HasReparsePointAttribute(captureDir))
        {
            return;
        }

        foreach (string filePath in Directory.GetFiles(captureDir, "*", SearchOption.TopDirectoryOnly))
        {
            try
            {
                if (MemoryCaptureFile.IsConversionTempFile(filePath))
                {
                    File.Delete(filePath);
                }
                else if (!HasReparsePointAttribute(filePath))
                {
                    _ = MemoryCaptureFile.ConvertLegacyFile(filePath, MaxHostMemoryArtifactTotalBytesPerSandbox);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Host antivirus software may have removed or locked the plain file.
                LogLegacyMemoryCaptureConversionFailed(_logger, filePath, ex);
            }
        }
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
        return (SvMemoryPayloadReason)reason switch
        {
            SvMemoryPayloadReason.RwToRxUnpack => "rw2rx",
            SvMemoryPayloadReason.RemotePeWrite => "remotepe",
            SvMemoryPayloadReason.HollowedImage => "hollowed",
            SvMemoryPayloadReason.HollowResumeDiff => "hollowdiff",
            SvMemoryPayloadReason.GhostingImage => "ghosting",
            SvMemoryPayloadReason.DotNetAssembly => "dotnetpe",
            SvMemoryPayloadReason.AmsiFullScript => "amsi",
            SvMemoryPayloadReason.EarlyCascade => "earlycascade",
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
        out string? rejectionReason,
        out bool isMissing)
    {
        verifiedHostPath = null;
        rejectionReason = null;
        isMissing = false;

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
            isMissing = true;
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
            rejectionReason = "Host memory capture file not found; host security software may have removed it";
            isMissing = true;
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

    [LoggerMessage(
        EventId = 2330,
        Level = LogLevel.Warning,
        Message = "Could not encrypt the existing memory capture '{Path}'.")]
    private static partial void LogLegacyMemoryCaptureConversionFailed(ILogger logger, string path, Exception exception);
}
