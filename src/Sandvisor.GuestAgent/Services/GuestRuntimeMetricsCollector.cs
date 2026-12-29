using System.Buffers;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Models;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// On-demand, zero-background-overhead Win32 runtime telemetry sampler for the guest OS.
/// Uses strictly documented Native-AOT-safe Win32 APIs with pooled buffers and transient handles.
/// </summary>
internal static unsafe partial class GuestRuntimeMetricsCollector
{
    private const string Kernel32Dll = "kernel32.dll";
    private const string IpHelperDll = "iphlpapi.dll";

    private const uint FileReadAttributes = 0x00000080u;
    private const uint FileShareAll = 0x00000007u;
    private const uint OpenExisting = 3u;
    private const uint FileFlagBackupSemantics = 0x02000000u;

    // CTL_CODE(FILE_DEVICE_FILE_SYSTEM (0x9), 227, METHOD_BUFFERED (0), FILE_ANY_ACCESS (0))
    private const uint FsctlFilesystemGetStatisticsEx = 0x0009038Cu;

    private const uint NoError = 0u;
    private const uint ErrorInsufficientBuffer = 122u;
    private const int ErrorMoreData = 234;

    private const uint MibTcpStateSynSent = 3u;
    private const uint MibTcpStateEstab = 5u;

    private const int InitialTcpTableBufferBytes = 16 * 1024;
    private const int MaxTcpTableBufferBytes = 256 * 1024;
    private const int InitialFsStatsBufferBytes = 4 * 1024;
    private const int MaxFsStatsBufferBytes = 64 * 1024;
    private const int MaxTableRetryAttempts = 2;

    [StructLayout(LayoutKind.Sequential)]
    private struct FileTime
    {
        public uint LowDateTime;
        public uint HighDateTime;

        public ulong ToUInt64() => ((ulong)HighDateTime << 32) | LowDateTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryStatusEx
    {
        public uint Length;
        public uint MemoryLoad;
        public ulong TotalPhys;
        public ulong AvailPhys;
        public ulong TotalPageFile;
        public ulong AvailPageFile;
        public ulong TotalVirtual;
        public ulong AvailVirtual;
        public ulong AvailExtendedVirtual;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PerformanceInformation
    {
        public uint Cb;
        public nuint CommitTotal;
        public nuint CommitLimit;
        public nuint CommitPeak;
        public nuint PhysicalTotal;
        public nuint PhysicalAvailable;
        public nuint SystemCache;
        public nuint KernelTotal;
        public nuint KernelPaged;
        public nuint KernelNonpaged;
        public nuint PageSize;
        public uint HandleCount;
        public uint ProcessCount;
        public uint ThreadCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FilesystemStatisticsEx
    {
        public ushort FileSystemType;
        public ushort Version;
        public uint SizeOfCompleteStructure;
        public ulong UserFileReads;
        public ulong UserFileReadBytes;
        public ulong UserDiskReads;
        public ulong UserFileWrites;
        public ulong UserFileWriteBytes;
        public ulong UserDiskWrites;
        public ulong MetaDataReads;
        public ulong MetaDataReadBytes;
        public ulong MetaDataDiskReads;
        public ulong MetaDataWrites;
        public ulong MetaDataWriteBytes;
        public ulong MetaDataDiskWrites;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcpRow
    {
        public uint State;
        public uint LocalAddr;
        public uint LocalPort;
        public uint RemoteAddr;
        public uint RemotePort;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcp6Row
    {
        public int State;
        public fixed byte LocalAddr[16];
        public uint LocalScopeId;
        public uint LocalPort;
        public fixed byte RemoteAddr[16];
        public uint RemoteScopeId;
        public uint RemotePort;
    }

    static GuestRuntimeMetricsCollector()
    {
        if (sizeof(MemoryStatusEx) != 64)
        {
            throw new InvalidOperationException($"MemoryStatusEx size mismatch: {sizeof(MemoryStatusEx)} != 64.");
        }

        if (sizeof(nint) == 8 && sizeof(PerformanceInformation) != 104)
        {
            throw new InvalidOperationException($"PerformanceInformation size mismatch: {sizeof(PerformanceInformation)} != 104.");
        }

        if (sizeof(FilesystemStatisticsEx) != 104)
        {
            throw new InvalidOperationException($"FilesystemStatisticsEx size mismatch: {sizeof(FilesystemStatisticsEx)} != 104.");
        }

        if (sizeof(MibTcpRow) != 20)
        {
            throw new InvalidOperationException($"MibTcpRow size mismatch: {sizeof(MibTcpRow)} != 20.");
        }

        if (sizeof(MibTcp6Row) != 52)
        {
            throw new InvalidOperationException($"MibTcp6Row size mismatch: {sizeof(MibTcp6Row)} != 52.");
        }
    }

    public static GuestRuntimeMetricsSnapshot Sample(bool skipNetworkConnections = false)
    {
        ulong cpuIdle = 0;
        ulong cpuKernel = 0;
        ulong cpuUser = 0;
        if (GetSystemTimes(out FileTime idleFt, out FileTime kernelFt, out FileTime userFt))
        {
            cpuIdle = idleFt.ToUInt64();
            cpuKernel = kernelFt.ToUInt64();
            cpuUser = userFt.ToUInt64();
        }

        ulong memUsed = 0;
        ulong memTotal = 0;
        var memStatus = new MemoryStatusEx
        {
            Length = (uint)sizeof(MemoryStatusEx),
        };
        if (GlobalMemoryStatusEx(ref memStatus))
        {
            memTotal = memStatus.TotalPhys;
            memUsed = memStatus.TotalPhys >= memStatus.AvailPhys
                ? memStatus.TotalPhys - memStatus.AvailPhys
                : 0UL;
        }

        int totalProcesses = 0;
        var perfInfo = new PerformanceInformation
        {
            Cb = (uint)sizeof(PerformanceInformation),
        };
        if (K32GetPerformanceInfo(ref perfInfo, perfInfo.Cb))
        {
            totalProcesses = (int)Math.Min(perfInfo.ProcessCount, 100_000u);
        }

        string systemRoot = ResolveSystemRootPath();
        ulong diskFree = 0;
        ulong diskTotal = 0;
        if (GetDiskFreeSpaceExW(systemRoot, out ulong freeToCaller, out ulong totalBytes, out _))
        {
            diskTotal = totalBytes;
            diskFree = Math.Min(freeToCaller, totalBytes);
        }

        TrySampleFilesystemIoBytes(systemRoot, out ulong diskReadBytes, out ulong diskWriteBytes);

        int activeConnections = skipNetworkConnections
            ? 0
            : CountActiveExternalTcpConnections();

        return new GuestRuntimeMetricsSnapshot(
            CpuIdleTicks: cpuIdle,
            CpuKernelTicks: cpuKernel,
            CpuUserTicks: cpuUser,
            MemoryUsedBytes: memUsed,
            MemoryTotalBytes: memTotal,
            TotalOsProcessCount: totalProcesses,
            ActiveNetworkConnections: activeConnections,
            GuestDiskFreeBytes: diskFree,
            GuestDiskTotalBytes: diskTotal,
            DiskReadBytesTotal: diskReadBytes,
            DiskWriteBytesTotal: diskWriteBytes);
    }

    private static string ResolveSystemRootPath()
    {
        string? root = Path.GetPathRoot(Environment.SystemDirectory);
        return string.IsNullOrWhiteSpace(root) ? @"C:\" : root;
    }

    private static void TrySampleFilesystemIoBytes(
        string systemRoot,
        out ulong totalReadBytes,
        out ulong totalWriteBytes)
    {
        totalReadBytes = 0;
        totalWriteBytes = 0;

        using SafeFileHandle rootHandle = CreateFileW(
            systemRoot,
            FileReadAttributes,
            FileShareAll,
            nint.Zero,
            OpenExisting,
            FileFlagBackupSemantics,
            nint.Zero);

        if (rootHandle.IsInvalid)
        {
            return;
        }

        int bufferSize = InitialFsStatsBufferBytes;
        for (int attempt = 0; attempt < MaxTableRetryAttempts; attempt++)
        {
            byte[] buffer = ArrayPool<byte>.Shared.Rent(bufferSize);
            try
            {
                fixed (byte* bufferPtr = buffer)
                {
                    bool ok = DeviceIoControl(
                        rootHandle,
                        FsctlFilesystemGetStatisticsEx,
                        null,
                        0,
                        bufferPtr,
                        (uint)buffer.Length,
                        out uint bytesReturned,
                        nint.Zero);

                    if (!ok)
                    {
                        int error = Marshal.GetLastPInvokeError();
                        if (error == ErrorMoreData && attempt + 1 < MaxTableRetryAttempts)
                        {
                            int nextSize = bufferSize * 2;
                            if (bytesReturned >= (uint)sizeof(FilesystemStatisticsEx))
                            {
                                var header = (FilesystemStatisticsEx*)bufferPtr;
                                uint alignedStride = AlignUp64(Math.Max(header->SizeOfCompleteStructure, (uint)sizeof(FilesystemStatisticsEx)));
                                ulong estimated = (ulong)alignedStride * (ulong)Math.Max(Environment.ProcessorCount, 1);
                                if (estimated > (ulong)nextSize)
                                {
                                    nextSize = (int)Math.Min(estimated, (ulong)MaxFsStatsBufferBytes);
                                }
                            }

                            bufferSize = Math.Min(nextSize, MaxFsStatsBufferBytes);
                            continue;
                        }

                        return;
                    }

                    if (bytesReturned < (uint)sizeof(FilesystemStatisticsEx))
                    {
                        return;
                    }

                    ulong readSum = 0;
                    ulong writeSum = 0;
                    uint offset = 0;

                    while (offset + (uint)sizeof(FilesystemStatisticsEx) <= bytesReturned)
                    {
                        var entry = (FilesystemStatisticsEx*)(bufferPtr + offset);
                        uint declaredSize = entry->SizeOfCompleteStructure;
                        uint stride = AlignUp64(Math.Max(declaredSize, (uint)sizeof(FilesystemStatisticsEx)));
                        if (stride == 0 || stride > bytesReturned - offset)
                        {
                            // Still include the current entry header when bytesReturned covers it, then stop.
                            readSum += entry->UserFileReadBytes + entry->MetaDataReadBytes;
                            writeSum += entry->UserFileWriteBytes + entry->MetaDataWriteBytes;
                            break;
                        }

                        readSum += entry->UserFileReadBytes + entry->MetaDataReadBytes;
                        writeSum += entry->UserFileWriteBytes + entry->MetaDataWriteBytes;

                        if (offset > uint.MaxValue - stride)
                        {
                            break;
                        }

                        offset += stride;
                    }

                    totalReadBytes = readSum;
                    totalWriteBytes = writeSum;
                    return;
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }
    }

    private static int CountActiveExternalTcpConnections()
    {
        int ipv4 = CountActiveExternalTcp4Connections();
        int ipv6 = CountActiveExternalTcp6Connections();
        long sum = (long)ipv4 + ipv6;
        return (int)Math.Min(sum, 100_000L);
    }

    private static int CountActiveExternalTcp4Connections()
    {
        int requestedSize = InitialTcpTableBufferBytes;
        for (int attempt = 0; attempt <= MaxTableRetryAttempts; attempt++)
        {
            byte[] buffer = ArrayPool<byte>.Shared.Rent(requestedSize);
            try
            {
                uint size = (uint)buffer.Length;
                fixed (byte* bufferPtr = buffer)
                {
                    uint status = GetTcpTable(bufferPtr, ref size, order: false);
                    if (status == ErrorInsufficientBuffer)
                    {
                        if (attempt == MaxTableRetryAttempts || size == 0 || size > MaxTcpTableBufferBytes)
                        {
                            return 0;
                        }

                        requestedSize = (int)Math.Min(size + 4096u, (uint)MaxTcpTableBufferBytes);
                        continue;
                    }

                    if (status != NoError || size < 4u)
                    {
                        return 0;
                    }

                    uint numEntries = *(uint*)bufferPtr;
                    uint maxRows = (Math.Min(size, (uint)buffer.Length) - 4u) / (uint)sizeof(MibTcpRow);
                    uint rowCount = Math.Min(numEntries, maxRows);
                    var rows = (MibTcpRow*)(bufferPtr + 4);

                    int activeCount = 0;
                    for (uint i = 0; i < rowCount; i++)
                    {
                        MibTcpRow row = rows[i];
                        if (row.State is not (MibTcpStateEstab or MibTcpStateSynSent))
                        {
                            continue;
                        }

                        if (IsIpv4LoopbackNetworkOrder(row.LocalAddr) || IsIpv4LoopbackNetworkOrder(row.RemoteAddr))
                        {
                            continue;
                        }

                        activeCount++;
                    }

                    return activeCount;
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }

        return 0;
    }

    private static int CountActiveExternalTcp6Connections()
    {
        int requestedSize = InitialTcpTableBufferBytes;
        for (int attempt = 0; attempt <= MaxTableRetryAttempts; attempt++)
        {
            byte[] buffer = ArrayPool<byte>.Shared.Rent(requestedSize);
            try
            {
                uint size = (uint)buffer.Length;
                fixed (byte* bufferPtr = buffer)
                {
                    uint status = GetTcp6Table(bufferPtr, ref size, order: false);
                    if (status == ErrorInsufficientBuffer)
                    {
                        if (attempt == MaxTableRetryAttempts || size == 0 || size > MaxTcpTableBufferBytes)
                        {
                            return 0;
                        }

                        requestedSize = (int)Math.Min(size + 4096u, (uint)MaxTcpTableBufferBytes);
                        continue;
                    }

                    if (status != NoError || size < 4u)
                    {
                        return 0;
                    }

                    uint numEntries = *(uint*)bufferPtr;
                    uint maxRows = (Math.Min(size, (uint)buffer.Length) - 4u) / (uint)sizeof(MibTcp6Row);
                    uint rowCount = Math.Min(numEntries, maxRows);
                    var rows = (MibTcp6Row*)(bufferPtr + 4);

                    int activeCount = 0;
                    for (uint i = 0; i < rowCount; i++)
                    {
                        MibTcp6Row* row = rows + i;
                        uint state = unchecked((uint)row->State);
                        if (state is not (MibTcpStateEstab or MibTcpStateSynSent))
                        {
                            continue;
                        }

                        if (IsIpv6OrMappedIpv4Loopback(row->LocalAddr) || IsIpv6OrMappedIpv4Loopback(row->RemoteAddr))
                        {
                            continue;
                        }

                        activeCount++;
                    }

                    return activeCount;
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }

        return 0;
    }

    internal static bool IsIpv4LoopbackNetworkOrder(uint networkOrderIpv4)
    {
        // Network byte order: first octet occupies the lowest byte on little-endian x64.
        return (networkOrderIpv4 & 0xFFu) == 127u;
    }

    internal static bool IsIpv6OrMappedIpv4Loopback(byte* addr)
    {
        // Check ::1 (first 15 bytes zero, last byte 1)
        bool firstTenZero = true;
        for (int i = 0; i < 10; i++)
        {
            if (addr[i] != 0)
            {
                firstTenZero = false;
                break;
            }
        }

        if (!firstTenZero)
        {
            return false;
        }

        if (addr[10] == 0 && addr[11] == 0 && addr[12] == 0 && addr[13] == 0 && addr[14] == 0 && addr[15] == 1)
        {
            return true;
        }

        // Check IPv4-mapped IPv6 loopback ::ffff:127.0.0.0/104
        return addr[10] == 0xFF && addr[11] == 0xFF && addr[12] == 127;
    }

    private static uint AlignUp64(uint value) => (value + 63u) & ~63u;

    [LibraryImport(Kernel32Dll, EntryPoint = "GetSystemTimes", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetSystemTimes(
        out FileTime lpIdleTime,
        out FileTime lpKernelTime,
        out FileTime lpUserTime);

    [LibraryImport(Kernel32Dll, EntryPoint = "GlobalMemoryStatusEx", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GlobalMemoryStatusEx(ref MemoryStatusEx lpBuffer);

    [LibraryImport(Kernel32Dll, EntryPoint = "K32GetPerformanceInfo", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool K32GetPerformanceInfo(
        ref PerformanceInformation pPerformanceInformation,
        uint cb);

    [LibraryImport(Kernel32Dll, EntryPoint = "GetDiskFreeSpaceExW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetDiskFreeSpaceExW(
        string lpDirectoryName,
        out ulong lpFreeBytesAvailableToCaller,
        out ulong lpTotalNumberOfBytes,
        out ulong lpTotalNumberOfFreeBytes);

    [LibraryImport(Kernel32Dll, EntryPoint = "CreateFileW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        nint lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        nint hTemplateFile);

    [LibraryImport(Kernel32Dll, EntryPoint = "DeviceIoControl", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DeviceIoControl(
        SafeFileHandle hDevice,
        uint dwIoControlCode,
        void* lpInBuffer,
        uint nInBufferSize,
        void* lpOutBuffer,
        uint nOutBufferSize,
        out uint lpBytesReturned,
        nint lpOverlapped);

    [LibraryImport(IpHelperDll, EntryPoint = "GetTcpTable")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint GetTcpTable(
        void* tcpTable,
        ref uint sizePointer,
        [MarshalAs(UnmanagedType.Bool)] bool order);

    [LibraryImport(IpHelperDll, EntryPoint = "GetTcp6Table")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint GetTcp6Table(
        void* tcpTable,
        ref uint sizePointer,
        [MarshalAs(UnmanagedType.Bool)] bool order);
}
