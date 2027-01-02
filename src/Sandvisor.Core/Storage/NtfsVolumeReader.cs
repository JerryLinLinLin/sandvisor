using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Interop;

namespace Sandvisor.Core.Storage;

/// <summary>
/// Reads files of a read-only NTFS volume through the volume handle. The files themselves are never opened, so
/// host antivirus software does not scan, block or quarantine guest malware while Sandvisor inspects it.
/// </summary>
/// <remarks>
/// Windows reports where a file's data is stored (<c>FSCTL_QUERY_FILE_LAYOUT</c>), and the data is then read from
/// those clusters. Files that NTFS has to transform while reading (compressed, sparse, encrypted or CompactOS
/// files) cannot be read this way and are opened normally.
/// </remarks>
public sealed unsafe class NtfsVolumeReader : IDisposable
{
    private const uint FileIdBothDirectoryInformation = 37;
    private const int StatusNoSuchFile = unchecked((int)0xC000000F);
    private const int StatusNoMoreFiles = unchecked((int)0x80000006);

    private const uint FsctlGetNtfsVolumeData = 0x00090064;
    private const uint FsctlGetNtfsFileRecord = 0x00090068;
    private const uint FsctlQueryFileLayout = 0x00090277;

    private const int ErrorInsufficientBuffer = 122;
    private const int ErrorMoreData = 234;

    private const int DirectoryBufferBytes = 4 * 1024;
    private const int InitialLayoutBufferBytes = 64 * 1024;
    private const int MaxLayoutBufferBytes = 16 * 1024 * 1024;

    /// <summary>The low 48 bits of a file ID are the file's record number in the master file table.</summary>
    private const ulong RecordNumberMask = 0x0000_FFFF_FFFF_FFFF;

    private const FileAttributes NormalOpenAttributes = FileAttributes.Compressed
        | FileAttributes.SparseFile
        | FileAttributes.Encrypted
        | FileAttributes.ReparsePoint;

    private readonly string _volumePath;
    private readonly string _volumeRootPath;
    private readonly Lock _lock = new();

    private OpenVolume? _openVolume;
    private byte[] _layoutBuffer = new byte[InitialLayoutBufferBytes];

    /// <summary>
    /// The volume is opened with the first file. If that fails, every file reports the error, and a scan can still
    /// list the files that it could not read.
    /// </summary>
    /// <param name="volumeRootPath">A <c>\\?\Volume{GUID}\</c> path. The volume must be mounted read-only.</param>
    public NtfsVolumeReader(string volumeRootPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(volumeRootPath);

        // Without the backslash at the end, the path names the volume and not its root directory.
        _volumePath = volumeRootPath.TrimEnd(Path.DirectorySeparatorChar);
        _volumeRootPath = _volumePath + Path.DirectorySeparatorChar;
    }

    /// <summary>Opens the main data stream of a file. The returned stream is readable and seekable.</summary>
    /// <exception cref="IOException">The file was not found, or its data could not be located.</exception>
    public Stream OpenRead(string fullPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fullPath);
        if (!fullPath.StartsWith(_volumeRootPath, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("The file is not on this volume.", nameof(fullPath));
        }

        lock (_lock)
        {
            OpenVolume volume = _openVolume ??= OpenVolumeHandle(_volumePath);
            ulong fileId = FindFileId(fullPath);
            NtfsDataLocation location = NtfsFileLayout.Parse(QueryLayout(volume, fileId), fileId, volume.BytesPerCluster);
            if ((location.FileAttributes & NormalOpenAttributes) != 0 || location.IsTransformed)
            {
                return OpenNormally(fullPath);
            }

            if (!location.IsResident)
            {
                return new NtfsExtentStream(volume.Handle, volume.BytesPerSector, location);
            }

            byte[] record = ReadFileRecord(volume, fileId);
            return NtfsFileRecord.TryGetResidentData(record, fileId, out byte[] content)
                ? content.LongLength == location.Length
                    ? new MemoryStream(content, writable: false)
                    : throw new IOException("The file's record does not match its reported size.")
                // The data moved to another record, because the file has many names or streams.
                : OpenNormally(fullPath);
        }
    }

    public void Dispose() => _openVolume?.Handle.Dispose();

    private static OpenVolume OpenVolumeHandle(string volumePath)
    {
        SafeFileHandle handle = File.OpenHandle(
            volumePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete);
        try
        {
            const int VolumeDataBytes = 128;
            Span<byte> volumeData = stackalloc byte[VolumeDataBytes];
            int error = Control(handle, FsctlGetNtfsVolumeData, [], volumeData, out _);
            if (error != 0)
            {
                throw CreateException("The volume's NTFS information could not be read", error);
            }

            int bytesPerSector = BinaryPrimitives.ReadInt32LittleEndian(volumeData[40..]);
            int bytesPerCluster = BinaryPrimitives.ReadInt32LittleEndian(volumeData[44..]);
            int bytesPerFileRecord = BinaryPrimitives.ReadInt32LittleEndian(volumeData[48..]);
            if (!int.IsPow2(bytesPerSector)
                || !int.IsPow2(bytesPerCluster)
                || bytesPerCluster < bytesPerSector
                || bytesPerFileRecord is < NtfsFileRecord.MinRecordBytes or > NtfsFileRecord.MaxRecordBytes)
            {
                throw new IOException("The volume reports an invalid NTFS geometry.");
            }

            return new OpenVolume(handle, bytesPerSector, bytesPerCluster, bytesPerFileRecord);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    private static FileStream OpenNormally(string fullPath)
    {
        // CompactOS files do not show up as links here, because Windows expands them itself.
        if ((File.GetAttributes(fullPath) & FileAttributes.ReparsePoint) != 0)
        {
            throw new IOException("Links are not followed on a guest disk.");
        }

        return new FileStream(
            fullPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete);
    }

    private static IOException CreateException(string message, int error) => new(
        $"{message}: {new Win32Exception(error).Message}",
        HResultFromWin32(error));

    private static int HResultFromWin32(int error) => unchecked((int)(0x80070000u | (uint)(error & 0xFFFF)));

    private static int Control(
        SafeFileHandle volume,
        uint controlCode,
        ReadOnlySpan<byte> input,
        Span<byte> output,
        out int bytesReturned)
    {
        fixed (byte* inputPointer = input, outputPointer = output)
        {
            bool succeeded = Kernel32.DeviceIoControl(
                volume,
                controlCode,
                inputPointer,
                (uint)input.Length,
                outputPointer,
                (uint)output.Length,
                out uint returned,
                lpOverlapped: nint.Zero);
            bytesReturned = (int)Math.Min(returned, (uint)output.Length);
            return succeeded ? 0 : Marshal.GetLastPInvokeError();
        }
    }

    /// <summary>
    /// Gets the file's ID from its directory entry, which does not open the file. NTFS looks up this one name, so
    /// a directory with millions of files costs no more than a small one.
    /// </summary>
    private static ulong FindFileId(string fullPath)
    {
        string directoryPath = Path.GetDirectoryName(fullPath)
            ?? throw new ArgumentException("The path does not name a file.", nameof(fullPath));
        string fileName = Path.GetFileName(fullPath);
        using SafeFileHandle directory = Kernel32.CreateFileW(
            directoryPath,
            Kernel32.FileListDirectory,
            Kernel32.FileShareRead | Kernel32.FileShareWrite | Kernel32.FileShareDelete,
            lpSecurityAttributes: nint.Zero,
            Kernel32.OpenExisting,
            Kernel32.FileFlagBackupSemantics | Kernel32.FileFlagOpenReparsePoint,
            hTemplateFile: nint.Zero);
        if (directory.IsInvalid)
        {
            throw CreateException("The guest directory could not be opened", Marshal.GetLastPInvokeError());
        }

        byte[] buffer = new byte[DirectoryBufferBytes];
        int status;
        fixed (char* namePointer = fileName)
        fixed (byte* bufferPointer = buffer)
        {
            var name = new UNICODE_STRING
            {
                Length = checked((ushort)(fileName.Length * sizeof(char))),
                MaximumLength = checked((ushort)(fileName.Length * sizeof(char))),
                Buffer = namePointer,
            };
            status = Kernel32.NtQueryDirectoryFile(
                directory,
                eventHandle: nint.Zero,
                apcRoutine: nint.Zero,
                apcContext: nint.Zero,
                out _,
                bufferPointer,
                (uint)buffer.Length,
                FileIdBothDirectoryInformation,
                returnSingleEntry: 0,
                &name,
                restartScan: 1);
        }

        if (status is StatusNoSuchFile or StatusNoMoreFiles)
        {
            throw new FileNotFoundException("The file does not exist on the guest disk.", fullPath);
        }

        if (status != 0)
        {
            throw CreateException("The guest directory could not be read", (int)Kernel32.RtlNtStatusToDosError(status));
        }

        return NtfsDirectoryListing.TryFindFile(buffer, fileName, out ulong fileId)
            ? fileId
            : throw new FileNotFoundException("The file does not exist on the guest disk.", fullPath);
    }

    private ReadOnlySpan<byte> QueryLayout(OpenVolume volume, ulong fileId)
    {
        // QUERY_FILE_LAYOUT_INPUT with one file ID range.
        const int InputBytes = 32;
        const uint FilterTypeFileId = 2;
        const uint Flags = 0x0001 // Restart
            | 0x0004 // Include streams
            | 0x0008 // Include extents
            | 0x0020 // Include streams without clusters
            | 0x0080 // Include stream information
            | 0x2000; // Include it for data streams, too
        Span<byte> input = stackalloc byte[InputBytes];
        input.Clear();
        BinaryPrimitives.WriteUInt32LittleEndian(input, 1);
        BinaryPrimitives.WriteUInt32LittleEndian(input[4..], Flags);
        BinaryPrimitives.WriteUInt32LittleEndian(input[8..], FilterTypeFileId);
        BinaryPrimitives.WriteUInt64LittleEndian(input[16..], fileId);
        BinaryPrimitives.WriteUInt64LittleEndian(input[24..], fileId);

        while (true)
        {
            int error = Control(volume.Handle, FsctlQueryFileLayout, input, _layoutBuffer, out int bytesReturned);
            if (error == 0)
            {
                return _layoutBuffer.AsSpan(0, bytesReturned);
            }

            // A badly fragmented file needs more room for its list of extents.
            if (error is not (ErrorInsufficientBuffer or ErrorMoreData) || _layoutBuffer.Length >= MaxLayoutBufferBytes)
            {
                throw CreateException("The file's location on the guest disk could not be read", error);
            }

            _layoutBuffer = new byte[_layoutBuffer.Length * 4];
        }
    }

    private static byte[] ReadFileRecord(OpenVolume volume, ulong fileId)
    {
        // NTFS_FILE_RECORD_OUTPUT_BUFFER: file ID (8), record length (4), record.
        const int OutputHeaderBytes = 12;
        ulong recordNumber = fileId & RecordNumberMask;
        Span<byte> input = stackalloc byte[sizeof(ulong)];
        BinaryPrimitives.WriteUInt64LittleEndian(input, recordNumber);
        byte[] output = new byte[OutputHeaderBytes + volume.BytesPerFileRecord];
        int error = Control(volume.Handle, FsctlGetNtfsFileRecord, input, output, out int bytesReturned);
        if (error != 0)
        {
            throw CreateException("The file's record could not be read", error);
        }

        // Windows returns the closest used record when the requested one is free.
        if (bytesReturned < output.Length
            || (BinaryPrimitives.ReadUInt64LittleEndian(output) & RecordNumberMask) != recordNumber
            || BinaryPrimitives.ReadInt32LittleEndian(output.AsSpan(8)) != volume.BytesPerFileRecord)
        {
            throw new IOException("Windows returned a different file record.");
        }

        return output[OutputHeaderBytes..];
    }

    private sealed record OpenVolume(
        SafeFileHandle Handle,
        int BytesPerSector,
        int BytesPerCluster,
        int BytesPerFileRecord);
}
