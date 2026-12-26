using System.Buffers.Binary;
using System.Globalization;
using Microsoft.Data.Sqlite;

namespace Sandvisor.Service.Orchestration;

internal static class SqliteDatabaseSupport
{
    private const uint WalMagicLittleEndian = 0x377F0682u;
    private const uint WalMagicBigEndian = 0x377F0683u;

    private static readonly byte[] s_sqliteHeaderMagic = "SQLite format 3\0"u8.ToArray();
    private static readonly Lock s_sqliteInitLock = new();
    private static bool s_sqliteInitialized;

    internal static void EnsureSqliteInitialized()
    {
        if (Volatile.Read(ref s_sqliteInitialized))
        {
            return;
        }

        lock (s_sqliteInitLock)
        {
            if (!s_sqliteInitialized)
            {
                SQLitePCL.Batteries_V2.Init();
                s_sqliteInitialized = true;
            }
        }
    }

    internal static bool IsCorruptionError(SqliteException ex)
    {
        ArgumentNullException.ThrowIfNull(ex);
        return ex.SqliteErrorCode is SQLitePCL.raw.SQLITE_CORRUPT or SQLitePCL.raw.SQLITE_NOTADB;
    }

    internal static void EnsurePathsNotReparsePoints(string directoryPath, string dbPath, string databaseLabel)
    {
        if (Directory.Exists(directoryPath)
            && (File.GetAttributes(directoryPath) & FileAttributes.ReparsePoint) != 0)
        {
            throw new IOException($"{databaseLabel} directory '{directoryPath}' is a reparse point and cannot be opened.");
        }

        ThrowIfFileReparsePoint(dbPath, databaseLabel);
        ThrowIfFileReparsePoint(dbPath + "-wal", databaseLabel);
        ThrowIfFileReparsePoint(dbPath + "-shm", databaseLabel);
    }

    /// <summary>
    /// Probes SQLite <c>PRAGMA user_version</c> strictly read-only via <see cref="FileStream"/> without
    /// invoking SQLite, guaranteeing zero disk writes and zero <c>-wal</c>/<c>-shm</c> sidecar creation
    /// when a downgraded binary inspects a newer-schema WAL database.
    /// </summary>
    internal static bool TryProbeFutureSchemaVersion(
        string dbPath,
        int maxSupportedVersion,
        out int detectedUserVersion)
    {
        detectedUserVersion = 0;
        if (!File.Exists(dbPath))
        {
            return false;
        }

        int pageSize;
        using (var fs = new FileStream(dbPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        {
            if (fs.Length < 100)
            {
                return false;
            }

            Span<byte> header = stackalloc byte[100];
            if (!TryReadExact(fs, header))
            {
                return false;
            }

            if (!header[..16].SequenceEqual(s_sqliteHeaderMagic))
            {
                return false;
            }

            ushort rawPageSize = BinaryPrimitives.ReadUInt16BigEndian(header.Slice(16, 2));
            pageSize = rawPageSize == 1 ? 65536 : rawPageSize;
            if (pageSize < 512 || pageSize > 65536 || (pageSize & (pageSize - 1)) != 0)
            {
                return false;
            }

            int headerUserVersion = BinaryPrimitives.ReadInt32BigEndian(header.Slice(60, 4));
            if (headerUserVersion > maxSupportedVersion)
            {
                detectedUserVersion = headerUserVersion;
                return true;
            }
        }

        // Also scan committed WAL frames for page 1 in case a future version updated user_version
        // without checkpointing page 1 back into the main .db file.
        string walPath = dbPath + "-wal";
        if (File.Exists(walPath) && (File.GetAttributes(walPath) & FileAttributes.ReparsePoint) == 0)
        {
            if (TryReadCommittedWalPage1UserVersion(walPath, pageSize, out int walUserVersion)
                && walUserVersion > maxSupportedVersion)
            {
                detectedUserVersion = walUserVersion;
                return true;
            }
        }

        return false;
    }

    internal static string QuarantineDatabaseFiles(string dbPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dbPath);

        string fullPath = Path.GetFullPath(dbPath);
        string stamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
        string quarantineBase = $"{fullPath}.corrupt-{stamp}";
        if (File.Exists(quarantineBase))
        {
            quarantineBase = $"{quarantineBase}-{Guid.NewGuid().ToString("N")[..8]}";
        }

        TryMoveOrDeleteFileWithRetry(fullPath, quarantineBase);
        TryMoveOrDeleteFileWithRetry(fullPath + "-wal", quarantineBase + "-wal");
        TryMoveOrDeleteFileWithRetry(fullPath + "-shm", quarantineBase + "-shm");
        return quarantineBase;
    }

    internal static long GetFileLengthSafe(string filePath)
    {
        try
        {
            return File.Exists(filePath) ? new FileInfo(filePath).Length : 0L;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return 0L;
        }
    }

    internal static void TryMoveOrDeleteFileWithRetry(string sourcePath, string destinationPath)
    {
        const int MaxAttempts = 5;
        for (int attempt = 0; attempt < MaxAttempts; attempt++)
        {
            try
            {
                if (!File.Exists(sourcePath))
                {
                    return;
                }

                File.Move(sourcePath, destinationPath, overwrite: true);
                return;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (attempt + 1 < MaxAttempts)
                {
                    Thread.Sleep(25 * (attempt + 1));
                }
            }
        }

        TryDeleteFileWithRetry(sourcePath);
    }

    internal static void TryDeleteFileWithRetry(string filePath)
    {
        const int MaxAttempts = 5;
        const int RetryDelayMs = 20;

        for (int attempt = 0; attempt < MaxAttempts; attempt++)
        {
            try
            {
                if (!File.Exists(filePath))
                {
                    return;
                }

                File.Delete(filePath);
                return;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (attempt + 1 < MaxAttempts)
                {
                    Thread.Sleep(RetryDelayMs);
                }
            }
        }
    }

    private static void ThrowIfFileReparsePoint(string path, string databaseLabel)
    {
        if (Path.Exists(path) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
        {
            throw new IOException($"{databaseLabel} database file '{path}' is a reparse point and cannot be opened.");
        }
    }

    private static bool TryReadCommittedWalPage1UserVersion(string walPath, int pageSize, out int committedUserVersion)
    {
        committedUserVersion = 0;
        try
        {
            using var fs = new FileStream(walPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            if (fs.Length < 32 + 24 + pageSize)
            {
                return false;
            }

            Span<byte> walHeader = stackalloc byte[32];
            if (!TryReadExact(fs, walHeader))
            {
                return false;
            }

            uint magic = BinaryPrimitives.ReadUInt32BigEndian(walHeader.Slice(0, 4));
            bool bigEndianChecksum;
            if (magic == WalMagicLittleEndian)
            {
                bigEndianChecksum = false;
            }
            else if (magic == WalMagicBigEndian)
            {
                bigEndianChecksum = true;
            }
            else
            {
                return false;
            }

            uint walPageSize = BinaryPrimitives.ReadUInt32BigEndian(walHeader.Slice(8, 4));
            if (walPageSize != (uint)pageSize)
            {
                return false;
            }

            uint headerSalt1 = BinaryPrimitives.ReadUInt32BigEndian(walHeader.Slice(16, 4));
            uint headerSalt2 = BinaryPrimitives.ReadUInt32BigEndian(walHeader.Slice(20, 4));
            uint expectedHdrS0 = BinaryPrimitives.ReadUInt32BigEndian(walHeader.Slice(24, 4));
            uint expectedHdrS1 = BinaryPrimitives.ReadUInt32BigEndian(walHeader.Slice(28, 4));

            (uint s0, uint s1) = ComputeWalChecksum(walHeader[..24], 0u, 0u, bigEndianChecksum);
            if (s0 != expectedHdrS0 || s1 != expectedHdrS1)
            {
                return false;
            }

            byte[] frameBuffer = new byte[24 + pageSize];
            int? pendingPage1UserVersion = null;
            bool foundCommitted = false;

            while (TryReadExact(fs, frameBuffer))
            {
                ReadOnlySpan<byte> frameHeader = frameBuffer.AsSpan(0, 24);
                ReadOnlySpan<byte> frameData = frameBuffer.AsSpan(24, pageSize);

                uint frameSalt1 = BinaryPrimitives.ReadUInt32BigEndian(frameHeader.Slice(8, 4));
                uint frameSalt2 = BinaryPrimitives.ReadUInt32BigEndian(frameHeader.Slice(12, 4));
                if (frameSalt1 != headerSalt1 || frameSalt2 != headerSalt2)
                {
                    break;
                }

                uint expectedFrameS0 = BinaryPrimitives.ReadUInt32BigEndian(frameHeader.Slice(16, 4));
                uint expectedFrameS1 = BinaryPrimitives.ReadUInt32BigEndian(frameHeader.Slice(20, 4));

                (s0, s1) = ComputeWalChecksum(frameHeader[..8], s0, s1, bigEndianChecksum);
                (s0, s1) = ComputeWalChecksum(frameData, s0, s1, bigEndianChecksum);
                if (s0 != expectedFrameS0 || s1 != expectedFrameS1)
                {
                    break;
                }

                uint pageNumber = BinaryPrimitives.ReadUInt32BigEndian(frameHeader.Slice(0, 4));
                uint dbSizeAfterCommit = BinaryPrimitives.ReadUInt32BigEndian(frameHeader.Slice(4, 4));

                if (pageNumber == 1 && pageSize >= 100 && frameData[..16].SequenceEqual(s_sqliteHeaderMagic))
                {
                    pendingPage1UserVersion = BinaryPrimitives.ReadInt32BigEndian(frameData.Slice(60, 4));
                }

                if (dbSizeAfterCommit > 0 && pendingPage1UserVersion.HasValue)
                {
                    committedUserVersion = pendingPage1UserVersion.Value;
                    foundCommitted = true;
                    pendingPage1UserVersion = null;
                }
            }

            return foundCommitted;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static (uint S0, uint S1) ComputeWalChecksum(
        ReadOnlySpan<byte> data,
        uint s0,
        uint s1,
        bool bigEndian)
    {
        for (int i = 0; i + 8 <= data.Length; i += 8)
        {
            uint x0 = bigEndian
                ? BinaryPrimitives.ReadUInt32BigEndian(data.Slice(i, 4))
                : BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(i, 4));
            uint x1 = bigEndian
                ? BinaryPrimitives.ReadUInt32BigEndian(data.Slice(i + 4, 4))
                : BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(i + 4, 4));
            unchecked
            {
                s0 += x0 + s1;
                s1 += x1 + s0;
            }
        }

        return (s0, s1);
    }

    private static bool TryReadExact(Stream stream, Span<byte> destination)
    {
        int totalRead = 0;
        while (totalRead < destination.Length)
        {
            int read = stream.Read(destination[totalRead..]);
            if (read <= 0)
            {
                return false;
            }

            totalRead += read;
        }

        return true;
    }
}
