using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Sandvisor.Core.Interop;

public sealed class SafeKernelHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    public SafeKernelHandle()
        : base(ownsHandle: true)
    {
    }

    public SafeKernelHandle(nint preexistingHandle, bool ownsHandle)
        : base(ownsHandle)
    {
        SetHandle(preexistingHandle);
    }

    protected override bool ReleaseHandle()
    {
        return JobObjectNative.CloseHandle(handle);
    }
}

public sealed class ProcessTreeJobTracker : IAsyncDisposable, IDisposable
{
    private const nuint JobCompletionKey = 1;
    private const nuint WakeupCompletionKey = 2;

    private readonly SafeKernelHandle _jobHandle;
    private readonly SafeKernelHandle _completionPort;
    private readonly SemaphoreSlim _activeZeroSignal = new(0);
    private readonly Thread _iocpPumpThread;
    private int _disposed;

    public event Action<int>? ProcessAdded;

    public event Action<int>? ProcessExited;

    public SafeKernelHandle JobHandle => _jobHandle;

    public ProcessTreeJobTracker(string? jobName = null, bool killOnClose = true)
    {
        SafeKernelHandle? jobHandle = null;
        SafeKernelHandle? completionPort = null;
        bool initialized = false;

        try
        {
            jobHandle = JobObjectNative.CreateJobObjectW(nint.Zero, jobName);
            if (jobHandle.IsInvalid)
            {
                int error = Marshal.GetLastPInvokeError();
                throw new Win32Exception(error, $"CreateJobObjectW failed with Win32 error {error}.");
            }

            if (killOnClose)
            {
                ConfigureKillOnJobClose(jobHandle);
            }

            completionPort = JobObjectNative.CreateIoCompletionPort(
                JobObjectNative.s_invalidHandleValue,
                nint.Zero,
                nuint.Zero,
                1);

            if (completionPort.IsInvalid)
            {
                int error = Marshal.GetLastPInvokeError();
                throw new Win32Exception(error, $"CreateIoCompletionPort failed with Win32 error {error}.");
            }

            AssociateCompletionPort(jobHandle, completionPort);

            _jobHandle = jobHandle;
            _completionPort = completionPort;
            _iocpPumpThread = new Thread(RunCompletionPortPump)
            {
                Name = "JobIocpPump",
                IsBackground = true,
            };
            _iocpPumpThread.Start();
            initialized = true;
        }
        finally
        {
            if (!initialized)
            {
                completionPort?.Dispose();
                jobHandle?.Dispose();
            }
        }
    }

    public void AssignProcess(int processId)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(processId);

        using SafeKernelHandle processHandle = JobObjectNative.OpenProcess(
            JobObjectNative.ProcessSetQuota | JobObjectNative.ProcessTerminate,
            false,
            (uint)processId);

        if (processHandle.IsInvalid)
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(error, $"OpenProcess failed for PID {processId} with Win32 error {error}.");
        }

        if (!JobObjectNative.AssignProcessToJobObject(_jobHandle, processHandle))
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(
                error,
                $"AssignProcessToJobObject failed for PID {processId} with Win32 error {error}.");
        }
    }

    public void AssignProcessHandle(SafeKernelHandle processHandle)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(processHandle);

        if (processHandle.IsInvalid)
        {
            throw new ArgumentException("Process handle is invalid.", nameof(processHandle));
        }

        if (!JobObjectNative.AssignProcessToJobObject(_jobHandle, processHandle))
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(
                error,
                $"AssignProcessToJobObject failed with Win32 error {error}.");
        }
    }

    public unsafe int LaunchAndTrackProcess(
        string fileName,
        string? arguments = null,
        string? workingDirectory = null,
        bool createNoWindow = false)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(fileName);

        string commandLine = BuildCommandLine(fileName, arguments);
        char[] commandLineBuffer = new char[commandLine.Length + 1];
        commandLine.CopyTo(commandLineBuffer);

        string? resolvedWorkingDirectory = string.IsNullOrWhiteSpace(workingDirectory)
            ? null
            : workingDirectory;

        STARTUPINFOW startupInfo = default;
        startupInfo.cb = (uint)sizeof(STARTUPINFOW);
        if (createNoWindow)
        {
            startupInfo.dwFlags = JobObjectNative.StartfUseShowWindow;
            startupInfo.wShowWindow = JobObjectNative.SwHide;
        }

        uint creationFlags = JobObjectNative.CreateSuspended
            | (createNoWindow ? JobObjectNative.CreateNoWindow : 0u);

        PROCESS_INFORMATION processInfo;
        fixed (char* commandLinePtr = commandLineBuffer)
        {
            if (!JobObjectNative.CreateProcessW(
                    null,
                    commandLinePtr,
                    nint.Zero,
                    nint.Zero,
                    false,
                    creationFlags,
                    nint.Zero,
                    resolvedWorkingDirectory,
                    ref startupInfo,
                    out processInfo))
            {
                int error = Marshal.GetLastPInvokeError();
                throw new Win32Exception(
                    error,
                    $"CreateProcessW failed for '{fileName}' with Win32 error {error}.");
            }
        }

        using var processHandle = new SafeKernelHandle(processInfo.hProcess, ownsHandle: true);
        using var threadHandle = new SafeKernelHandle(processInfo.hThread, ownsHandle: true);

        bool resumed = false;
        try
        {
            if (!JobObjectNative.AssignProcessToJobObject(_jobHandle, processHandle))
            {
                int error = Marshal.GetLastPInvokeError();
                throw new Win32Exception(
                    error,
                    $"AssignProcessToJobObject failed for launched PID {processInfo.dwProcessId} with Win32 error {error}.");
            }

            if (JobObjectNative.ResumeThread(threadHandle) == uint.MaxValue)
            {
                int error = Marshal.GetLastPInvokeError();
                throw new Win32Exception(
                    error,
                    $"ResumeThread failed for launched PID {processInfo.dwProcessId} with Win32 error {error}.");
            }

            resumed = true;
            return (int)processInfo.dwProcessId;
        }
        finally
        {
            if (!resumed)
            {
                _ = JobObjectNative.TerminateProcess(processHandle, 1);
            }
        }
    }

    public int GetActiveProcessCount()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting = QueryAccountingInformation();
        return (int)accounting.ActiveProcesses;
    }

    public int GetTotalProcessCount()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting = QueryAccountingInformation();
        return (int)accounting.TotalProcesses;
    }

    public unsafe int[] GetActiveProcessIds()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        int capacity = 64;
        for (int attempt = 0; attempt < 5; attempt++)
        {
            int byteLength = sizeof(uint) * 2 + (capacity * sizeof(nuint));
            byte[] buffer = new byte[byteLength];
            fixed (byte* ptr = buffer)
            {
                if (JobObjectNative.QueryInformationJobObject(
                        _jobHandle,
                        JobObjectInfoClass.BasicProcessIdList,
                        ptr,
                        (uint)byteLength,
                        out _))
                {
                    uint assigned = *(uint*)ptr;
                    uint count = *((uint*)ptr + 1);
                    if (assigned > count && capacity < 4096)
                    {
                        capacity = Math.Min(4096, Math.Max(capacity * 2, (int)assigned + 16));
                        continue;
                    }

                    int[] pids = new int[count];
                    nuint* listPtr = (nuint*)(ptr + (sizeof(uint) * 2));
                    for (int i = 0; i < count; i++)
                    {
                        pids[i] = unchecked((int)(long)listPtr[i]);
                    }

                    return pids;
                }

                int error = Marshal.GetLastPInvokeError();
                if (error == JobObjectNative.ErrorMoreData && capacity < 4096)
                {
                    capacity = Math.Min(4096, capacity * 2);
                    continue;
                }

                return [];
            }
        }

        return [];
    }

    public async Task WaitForAllProcessesExitedAsync(
        TimeSpan gracePeriod,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentOutOfRangeException.ThrowIfLessThan(gracePeriod, TimeSpan.Zero);

        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting = QueryAccountingInformation();
            if (accounting.TotalProcesses > 0 && accounting.ActiveProcesses == 0)
            {
                DrainPendingCompletionMessages();
                if (gracePeriod > TimeSpan.Zero)
                {
                    await Task.Delay(gracePeriod, cancellationToken).ConfigureAwait(false);
                }

                if (GetActiveProcessCount() == 0)
                {
                    return;
                }

                continue;
            }

            bool reachedZero = await WaitForActiveProcessZeroMessageAsync(cancellationToken)
                .ConfigureAwait(false);

            if (!reachedZero)
            {
                cancellationToken.ThrowIfCancellationRequested();
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                continue;
            }

            if (gracePeriod > TimeSpan.Zero)
            {
                await Task.Delay(gracePeriod, cancellationToken).ConfigureAwait(false);
            }

            if (GetActiveProcessCount() == 0)
            {
                return;
            }
        }
    }

    public void TerminateAll(uint exitCode = 1)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (!JobObjectNative.TerminateJobObject(_jobHandle, exitCode))
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(error, $"TerminateJobObject failed with Win32 error {error}.");
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        PostWakeupSignal();
        try
        {
            _activeZeroSignal.Release();
        }
        catch (SemaphoreFullException)
        {
        }
        catch (ObjectDisposedException)
        {
        }

        if (_iocpPumpThread.IsAlive && !ReferenceEquals(Thread.CurrentThread, _iocpPumpThread))
        {
            _ = _iocpPumpThread.Join(1000);
        }

        _completionPort.Dispose();
        _jobHandle.Dispose();
    }

    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }

    private static unsafe void ConfigureKillOnJobClose(SafeKernelHandle jobHandle)
    {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limitInfo = default;
        limitInfo.BasicLimitInformation.LimitFlags = JobObjectNative.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        if (!JobObjectNative.SetInformationJobObject(
                jobHandle,
                JobObjectInfoClass.ExtendedLimitInformation,
                &limitInfo,
                (uint)sizeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION)))
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(
                error,
                $"SetInformationJobObject(ExtendedLimitInformation) failed with Win32 error {error}.");
        }
    }

    private static unsafe void AssociateCompletionPort(
        SafeKernelHandle jobHandle,
        SafeKernelHandle completionPort)
    {
        bool refAdded = false;
        try
        {
            completionPort.DangerousAddRef(ref refAdded);

            JOBOBJECT_ASSOCIATE_COMPLETION_PORT association = new()
            {
                CompletionKey = JobCompletionKey,
                CompletionPort = completionPort.DangerousGetHandle(),
            };

            if (!JobObjectNative.SetInformationJobObject(
                    jobHandle,
                    JobObjectInfoClass.AssociateCompletionPortInformation,
                    &association,
                    (uint)sizeof(JOBOBJECT_ASSOCIATE_COMPLETION_PORT)))
            {
                int error = Marshal.GetLastPInvokeError();
                throw new Win32Exception(
                    error,
                    $"SetInformationJobObject(AssociateCompletionPortInformation) failed with Win32 error {error}.");
            }
        }
        finally
        {
            if (refAdded)
            {
                completionPort.DangerousRelease();
            }
        }
    }

    private static string BuildCommandLine(string fileName, string? arguments)
    {
        string trimmedExecutable = fileName.Trim();
        string quotedExecutable = trimmedExecutable.StartsWith('"') && trimmedExecutable.EndsWith('"')
            ? trimmedExecutable
            : $"\"{trimmedExecutable}\"";

        return string.IsNullOrWhiteSpace(arguments)
            ? quotedExecutable
            : $"{quotedExecutable} {arguments}";
    }

    private unsafe JOBOBJECT_BASIC_ACCOUNTING_INFORMATION QueryAccountingInformation()
    {
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting = default;

        if (!JobObjectNative.QueryInformationJobObject(
                _jobHandle,
                JobObjectInfoClass.BasicAccountingInformation,
                &accounting,
                (uint)sizeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION),
                out _))
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(
                error,
                $"QueryInformationJobObject(BasicAccountingInformation) failed with Win32 error {error}.");
        }

        return accounting;
    }

    private async Task<bool> WaitForActiveProcessZeroMessageAsync(CancellationToken cancellationToken)
    {
        await _activeZeroSignal.WaitAsync(cancellationToken).ConfigureAwait(false);
        return Volatile.Read(ref _disposed) == 0;
    }

    private void RunCompletionPortPump()
    {
        while (Volatile.Read(ref _disposed) == 0)
        {
            bool dequeued = JobObjectNative.GetQueuedCompletionStatus(
                _completionPort,
                out uint messageId,
                out nuint completionKey,
                out nint overlapped,
                JobObjectNative.Infinite);

            if (!dequeued)
            {
                int error = Marshal.GetLastPInvokeError();
                if (error == JobObjectNative.ErrorWaitTimeout)
                {
                    continue;
                }

                if (Volatile.Read(ref _disposed) != 0
                    || error is JobObjectNative.ErrorInvalidHandle or JobObjectNative.ErrorAbandonedWait0)
                {
                    return;
                }

                return;
            }

            if (completionKey == WakeupCompletionKey)
            {
                if (Volatile.Read(ref _disposed) != 0)
                {
                    return;
                }

                continue;
            }

            if (completionKey != JobCompletionKey)
            {
                continue;
            }

            if (messageId == JobObjectNative.JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO)
            {
                try
                {
                    _activeZeroSignal.Release();
                }
                catch (SemaphoreFullException)
                {
                }
                catch (ObjectDisposedException)
                {
                }

                continue;
            }

            if (messageId == JobObjectNative.JOB_OBJECT_MSG_NEW_PROCESS)
            {
                int pid = unchecked((int)(long)overlapped);
                if (pid > 0)
                {
                    try
                    {
                        ProcessAdded?.Invoke(pid);
                    }
                    catch
                    {
                        // Never allow subscriber errors to tear down the IOCP pump.
                    }
                }

                continue;
            }

            if (messageId is JobObjectNative.JOB_OBJECT_MSG_EXIT_PROCESS
                or JobObjectNative.JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS)
            {
                int pid = unchecked((int)(long)overlapped);
                if (pid > 0)
                {
                    try
                    {
                        ProcessExited?.Invoke(pid);
                    }
                    catch
                    {
                        // Never allow subscriber errors to tear down the IOCP pump.
                    }
                }
            }
        }
    }

    private void DrainPendingCompletionMessages()
    {
        while (_activeZeroSignal.Wait(0))
        {
        }
    }

    private void PostWakeupSignal()
    {
        if (_completionPort.IsClosed || _completionPort.IsInvalid)
        {
            return;
        }

        bool refAdded = false;
        try
        {
            _completionPort.DangerousAddRef(ref refAdded);
            _ = JobObjectNative.PostQueuedCompletionStatus(
                _completionPort,
                0,
                WakeupCompletionKey,
                nint.Zero);
        }
        catch (ObjectDisposedException)
        {
            // Completion port has already been disposed.
        }
        finally
        {
            if (refAdded)
            {
                _completionPort.DangerousRelease();
            }
        }
    }
}

internal enum JobObjectInfoClass
{
    BasicAccountingInformation = 1,
    BasicLimitInformation = 2,
    BasicProcessIdList = 3,
    AssociateCompletionPortInformation = 7,
    ExtendedLimitInformation = 9,
}

[StructLayout(LayoutKind.Sequential)]
internal struct JOBOBJECT_BASIC_LIMIT_INFORMATION
{
    public long PerProcessUserTimeLimit;
    public long PerJobUserTimeLimit;
    public uint LimitFlags;
    public nuint MinimumWorkingSetSize;
    public nuint MaximumWorkingSetSize;
    public uint ActiveProcessLimit;
    public nuint Affinity;
    public uint PriorityClass;
    public uint SchedulingClass;
}

[StructLayout(LayoutKind.Sequential)]
internal struct IO_COUNTERS
{
    public ulong ReadOperationCount;
    public ulong WriteOperationCount;
    public ulong OtherOperationCount;
    public ulong ReadTransferCount;
    public ulong WriteTransferCount;
    public ulong OtherTransferCount;
}

[StructLayout(LayoutKind.Sequential)]
internal struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
{
    public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
    public IO_COUNTERS IoInfo;
    public nuint ProcessMemoryLimit;
    public nuint JobMemoryLimit;
    public nuint PeakProcessMemoryUsed;
    public nuint PeakJobMemoryUsed;
}

[StructLayout(LayoutKind.Sequential)]
internal struct JOBOBJECT_ASSOCIATE_COMPLETION_PORT
{
    public nuint CompletionKey;
    public nint CompletionPort;
}

[StructLayout(LayoutKind.Sequential)]
internal struct JOBOBJECT_BASIC_ACCOUNTING_INFORMATION
{
    public long TotalUserTime;
    public long TotalKernelTime;
    public long ThisPeriodTotalUserTime;
    public long ThisPeriodTotalKernelTime;
    public uint TotalPageFaultCount;
    public uint TotalProcesses;
    public uint ActiveProcesses;
    public uint TotalTerminatedProcesses;
}

[StructLayout(LayoutKind.Sequential)]
internal struct STARTUPINFOW
{
    public uint cb;
    public nint lpReserved;
    public nint lpDesktop;
    public nint lpTitle;
    public uint dwX;
    public uint dwY;
    public uint dwXSize;
    public uint dwYSize;
    public uint dwXCountChars;
    public uint dwYCountChars;
    public uint dwFillAttribute;
    public uint dwFlags;
    public ushort wShowWindow;
    public ushort cbReserved2;
    public nint lpReserved2;
    public nint hStdInput;
    public nint hStdOutput;
    public nint hStdError;
}

[StructLayout(LayoutKind.Sequential)]
internal struct PROCESS_INFORMATION
{
    public nint hProcess;
    public nint hThread;
    public uint dwProcessId;
    public uint dwThreadId;
}

internal static partial class JobObjectNative
{
    internal const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
    internal const uint JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO = 4;
    internal const uint JOB_OBJECT_MSG_NEW_PROCESS = 6;
    internal const uint JOB_OBJECT_MSG_EXIT_PROCESS = 7;
    internal const uint JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS = 8;

    internal const uint ProcessTerminate = 0x0001;
    internal const uint ProcessSetQuota = 0x0100;
    internal const uint CreateSuspended = 0x00000004;
    internal const uint CreateNoWindow = 0x08000000;
    internal const uint StartfUseShowWindow = 0x00000001;
    internal const ushort SwHide = 0;
    internal const uint Infinite = uint.MaxValue;

    internal const int ErrorInvalidHandle = 6;
    internal const int ErrorMoreData = 234;
    internal const int ErrorWaitTimeout = 258;
    internal const int ErrorAbandonedWait0 = 735;

    internal static readonly nint s_invalidHandleValue = new(-1);

    private const string Kernel32Dll = "kernel32.dll";

    [LibraryImport(Kernel32Dll, EntryPoint = "CreateJobObjectW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial SafeKernelHandle CreateJobObjectW(nint lpJobAttributes, string? lpName);

    [LibraryImport(Kernel32Dll, EntryPoint = "SetInformationJobObject", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool SetInformationJobObject(
        SafeKernelHandle hJob,
        JobObjectInfoClass jobObjectInformationClass,
        void* lpJobObjectInformation,
        uint cbJobObjectInformationLength);

    [LibraryImport(Kernel32Dll, EntryPoint = "AssignProcessToJobObject", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool AssignProcessToJobObject(
        SafeKernelHandle hJob,
        SafeKernelHandle hProcess);

    [LibraryImport(Kernel32Dll, EntryPoint = "QueryInformationJobObject", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool QueryInformationJobObject(
        SafeKernelHandle hJob,
        JobObjectInfoClass jobObjectInformationClass,
        void* lpJobObjectInformation,
        uint cbJobObjectInformationLength,
        out uint lpReturnLength);

    [LibraryImport(Kernel32Dll, EntryPoint = "TerminateJobObject", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool TerminateJobObject(SafeKernelHandle hJob, uint uExitCode);

    [LibraryImport(Kernel32Dll, EntryPoint = "CreateIoCompletionPort", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial SafeKernelHandle CreateIoCompletionPort(
        nint fileHandle,
        nint existingCompletionPort,
        nuint completionKey,
        uint numberOfConcurrentThreads);

    [LibraryImport(Kernel32Dll, EntryPoint = "GetQueuedCompletionStatus", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetQueuedCompletionStatus(
        SafeKernelHandle completionPort,
        out uint lpNumberOfBytesTransferred,
        out nuint lpCompletionKey,
        out nint lpOverlapped,
        uint dwMilliseconds);

    [LibraryImport(Kernel32Dll, EntryPoint = "PostQueuedCompletionStatus", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool PostQueuedCompletionStatus(
        SafeKernelHandle completionPort,
        uint dwNumberOfBytesTransferred,
        nuint dwCompletionKey,
        nint lpOverlapped);

    [LibraryImport(Kernel32Dll, EntryPoint = "OpenProcess", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial SafeKernelHandle OpenProcess(
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
        uint dwProcessId);

    [LibraryImport(Kernel32Dll, EntryPoint = "CloseHandle", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CloseHandle(nint hObject);

    [LibraryImport(Kernel32Dll, EntryPoint = "CreateProcessW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool CreateProcessW(
        string? lpApplicationName,
        char* lpCommandLine,
        nint lpProcessAttributes,
        nint lpThreadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
        uint dwCreationFlags,
        nint lpEnvironment,
        string? lpCurrentDirectory,
        ref STARTUPINFOW lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [LibraryImport(Kernel32Dll, EntryPoint = "ResumeThread", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint ResumeThread(SafeKernelHandle hThread);

    [LibraryImport(Kernel32Dll, EntryPoint = "TerminateProcess", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool TerminateProcess(SafeKernelHandle hProcess, uint uExitCode);
}
