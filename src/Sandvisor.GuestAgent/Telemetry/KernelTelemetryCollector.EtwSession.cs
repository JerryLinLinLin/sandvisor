using System.Buffers.Binary;
using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using Sandvisor.Core.Models;

namespace Sandvisor.GuestAgent.Services;

public sealed partial class KernelTelemetryCollector
{
    private const uint ErrorSuccess = 0u;
    private const uint ErrorAccessDenied = 5u;
    private const uint ErrorAlreadyExists = 183u;
    private const ulong InvalidProcessTraceHandle = ulong.MaxValue;

    private const uint WnodeFlagTracedGuid = 0x00020000u;
    private const uint WnodeClientContextSystemTime = 2u;
    private const uint EventTraceRealTimeMode = 0x00000100u;
    private const uint EventTraceControlQuery = 0u;
    private const uint EventTraceControlStop = 1u;
    private const uint EventControlCodeEnableProvider = 1u;
    private const byte TraceLevelInformation = 4;
    private const uint ProcessTraceModeRealTime = 0x00000100u;
    private const uint ProcessTraceModeEventRecord = 0x10000000u;
    private const ushort EventHeaderFlag32BitHeader = 0x0020;

    private const uint EnableTraceParametersVersion2 = 2u;
    private const uint EventFilterTypeEventId = 0x80000200u;

    private const ulong KeywordKernelProcess = 0x10ul | 0x20ul; // Process + Thread
    private const ulong KeywordKernelFile = 0x10ul | 0x80ul | 0x200ul | 0x400ul | 0x800ul | 0x1000ul;
    private const ulong KeywordKernelRegistry = 0x1ul | 0x100ul | 0x200ul | 0x1000ul | 0x2000ul | 0x4000ul;
    private const ulong KeywordKernelNetwork = 0x10ul | 0x20ul;
    private const ulong KeywordDnsClientAll = 0ul;
    private const ulong KeywordWmiActivityAll = 0ul;
    private const ulong KeywordServicesTracked = 0x00010000ul | 0x00100000ul | 0x00200000ul | 0x00400000ul;
    private const ulong KeywordTaskSchedulerAll = 0ul;
    private const ulong KeywordShellCoreExec = 0x04010000ul;
    private const ulong KeywordAppModelRuntimeProcess = 0x1ul;

    private const uint RegCreatedNewKeyDisposition = 1u;

    private static readonly Guid s_kernelProcessProviderId = new("22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716");
    private static readonly Guid s_kernelFileProviderId = new("EDD08927-9CC4-4E65-B970-C2560FB5C289");
    private static readonly Guid s_kernelRegistryProviderId = new("70EB4F03-C1DE-4F73-A051-33D13D5413BD");
    private static readonly Guid s_kernelNetworkProviderId = new("7DD42A49-5329-4832-8DFD-43D979153A88");
    private static readonly Guid s_dnsClientProviderId = new("1C95126E-7EEA-49A9-A3FE-A378B03DDB4D");
    private static readonly Guid s_wmiActivityProviderId = new("1418EF04-B0B4-4623-BF7E-D74AB47BBDAA");
    private static readonly Guid s_servicesProviderId = new("0063715B-EEDA-4007-9429-AD526F62696E");
    private static readonly Guid s_taskSchedulerProviderId = new("DE7B24EA-73C8-4A09-985D-5BDADCFA9017");
    private static readonly Guid s_shellCoreProviderId = new("30336ED4-E327-447C-9DE0-51B652C86108");
    private static readonly Guid s_appModelRuntimeProviderId = new("F1EF270A-0D32-4352-BA52-DBAB41E1D859");

    private static ReadOnlySpan<ushort> KernelProcessEventIds => [1, 2, 3];
    private static ReadOnlySpan<ushort> KernelFileEventIds => [10, 11, 12, 14, 16, 26, 27, 30];
    private static ReadOnlySpan<ushort> KernelFileReadEventIds => [10, 11, 12, 14, 15, 16, 26, 27, 30];
    private static ReadOnlySpan<ushort> KernelRegistryEventIds => [1, 2, 3, 5, 6, 13];
    private static ReadOnlySpan<ushort> KernelNetworkEventIds => [12, 28, 42, 58];
    private static ReadOnlySpan<ushort> DnsClientEventIds => [3008, 3020];
    private static ReadOnlySpan<ushort> WmiActivityEventIds => [23];
    private static ReadOnlySpan<ushort> ServicesEventIds => [105, 200, 201, 202, 203, 204, 205];
    private static ReadOnlySpan<ushort> TaskSchedulerEventIds => [106, 129, 140, 200];
    private static ReadOnlySpan<ushort> ShellCoreEventIds => [9707, 9708, 9709, 9710];
    private static ReadOnlySpan<ushort> AppModelRuntimeEventIds => [1];

    private static readonly string s_eventLogDirectory = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.Windows, Environment.SpecialFolderOption.DoNotVerify),
        @"System32\winevt\Logs") + Path.DirectorySeparatorChar;

    private volatile bool _captureFileReads;
    private volatile bool _observeEventLogAccess;

    private bool ReadsRequested => _captureFileReads || _observeEventLogAccess;

    private bool AllowsFileObservation(string action, string path)
    {
        if (path.StartsWith(s_eventLogDirectory, StringComparison.OrdinalIgnoreCase))
        {
            // Only direct access to an event log file. Exclude writes by logging services,
            // alternate streams, nested paths and unrelated files in the same directory.
            ReadOnlySpan<char> leaf = path.AsSpan(s_eventLogDirectory.Length);
            return _observeEventLogAccess && action is TelemetryFileEvent.ReadRequestAction or "Deleted"
                && leaf.Length > 5 && leaf.EndsWith(".evtx", StringComparison.OrdinalIgnoreCase)
                && !leaf.ContainsAny('\\', '/', ':');
        }

        return (action != TelemetryFileEvent.ReadRequestAction || _captureFileReads)
            && !ShouldFilterNoisyFilePath(path);
    }

    private void EnableFileProvider(ulong sessionHandle)
    {
        const ulong FileIO = 0x20ul;
        const ulong Read = 0x100ul;
        bool reads = ReadsRequested;
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_kernelFileProviderId,
            KeywordKernelFile | FileIO | (reads ? Read : 0),
            reads ? KernelFileReadEventIds : KernelFileEventIds,
            optionalProvider: false);
    }

    private unsafe bool StartEtwSessionCore()
    {
        // Stop any stale session left over from a prior abnormal termination.
        StopTraceSessionBestEffort(0ul, _sessionName);
        ResetSingleThreadEtwCaches();

        uint status = StartTraceSession(out ulong sessionHandle);
        if (status == ErrorAlreadyExists)
        {
            StopTraceSessionBestEffort(0ul, _sessionName);
            status = StartTraceSession(out sessionHandle);
        }

        if (status != ErrorSuccess)
        {
            if (_logger is not null)
            {
                if (status == ErrorAccessDenied)
                {
                    KernelTelemetryLog.EtwUnavailableInsufficientPrivileges(_logger, _sessionName);
                }
                else
                {
                    KernelTelemetryLog.EtwStartFailed(_logger, _sessionName, status);
                }
            }

            return false;
        }

        Volatile.Write(ref _sessionHandle, sessionHandle);

        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_kernelProcessProviderId,
            KeywordKernelProcess,
            KernelProcessEventIds,
            optionalProvider: false);
        EnableFileProvider(sessionHandle);
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_kernelRegistryProviderId,
            KeywordKernelRegistry,
            KernelRegistryEventIds,
            optionalProvider: false);
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_kernelNetworkProviderId,
            KeywordKernelNetwork,
            KernelNetworkEventIds,
            optionalProvider: false);
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_dnsClientProviderId,
            KeywordDnsClientAll,
            DnsClientEventIds,
            optionalProvider: false);

        // Low-volume public ETW breakaway & shell correlation providers degrade gracefully on older/stripped SKUs.
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_wmiActivityProviderId,
            KeywordWmiActivityAll,
            WmiActivityEventIds,
            optionalProvider: true);
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_servicesProviderId,
            KeywordServicesTracked,
            ServicesEventIds,
            optionalProvider: true);
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_taskSchedulerProviderId,
            KeywordTaskSchedulerAll,
            TaskSchedulerEventIds,
            optionalProvider: true);
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_shellCoreProviderId,
            KeywordShellCoreExec,
            ShellCoreEventIds,
            optionalProvider: true);
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_appModelRuntimeProviderId,
            KeywordAppModelRuntimeProcess,
            AppModelRuntimeEventIds,
            optionalProvider: true);

        GCHandle selfHandle = GCHandle.Alloc(this, GCHandleType.Normal);
        ulong consumerHandle = InvalidProcessTraceHandle;
        bool threadStarted = false;

        try
        {
            fixed (char* sessionNamePtr = _sessionName)
            {
                EtwNative.EventTraceLogfileW logfile = default;
                logfile.LoggerName = sessionNamePtr;
                logfile.ProcessTraceMode = ProcessTraceModeRealTime | ProcessTraceModeEventRecord;
                logfile.BufferCallback = &OnBufferCallback;
                logfile.EventRecordCallback = &OnEventRecordCallback;
                logfile.Context = GCHandle.ToIntPtr(selfHandle);

                consumerHandle = EtwNative.OpenTraceW(ref logfile);
            }

            if (consumerHandle == InvalidProcessTraceHandle)
            {
                int openError = Marshal.GetLastPInvokeError();
                if (_logger is not null)
                {
                    KernelTelemetryLog.EtwOpenTraceFailed(_logger, _sessionName, (uint)openError);
                }

                return false;
            }

            Volatile.Write(ref _consumerHandle, consumerHandle);
            Volatile.Write(ref _etwActive, 1);

            ulong capturedHandle = consumerHandle;
            var consumerThread = new Thread(() => RunProcessTraceLoop(capturedHandle, selfHandle))
            {
                IsBackground = true,
                Name = "SysTraceConsumer",
            };
            _consumerThread = consumerThread;
            consumerThread.Start();
            threadStarted = true;

            if (_logger is not null)
            {
                KernelTelemetryLog.EtwStarted(_logger, _sessionName);
            }

            return true;
        }
        finally
        {
            if (!threadStarted)
            {
                _consumerThread = null;
                Volatile.Write(ref _etwActive, 0);
                if (consumerHandle != InvalidProcessTraceHandle)
                {
                    ulong toClose = Interlocked.Exchange(ref _consumerHandle, InvalidProcessTraceHandle);
                    if (toClose != InvalidProcessTraceHandle)
                    {
                        _ = EtwNative.CloseTrace(toClose);
                    }
                }

                if (selfHandle.IsAllocated)
                {
                    selfHandle.Free();
                }

                ulong toStop = Interlocked.Exchange(ref _sessionHandle, 0ul);
                if (toStop != 0ul)
                {
                    StopTraceSessionBestEffort(toStop, _sessionName);
                }
            }
        }
    }

    private void StopEtwSessionCore()
    {
        Volatile.Write(ref _etwActive, 0);

        ulong sessionHandle = Interlocked.Exchange(ref _sessionHandle, 0ul);
        if (sessionHandle != 0ul)
        {
            StopTraceSessionBestEffort(sessionHandle, _sessionName);
        }

        ulong consumerHandle = Interlocked.Exchange(ref _consumerHandle, InvalidProcessTraceHandle);
        if (consumerHandle != InvalidProcessTraceHandle)
        {
            _ = EtwNative.CloseTrace(consumerHandle);
        }

        Thread? thread = _consumerThread;
        _consumerThread = null;
        if (thread is not null && thread.IsAlive && thread != Thread.CurrentThread)
        {
            _ = thread.Join(TimeSpan.FromSeconds(3));
        }

        ResetSingleThreadEtwCaches();
    }

    private void ResetSingleThreadEtwCaches()
    {
        _fileObjects.Clear();
        _fileKeys.Clear();
        _registryKeyObjects.Clear();
        _recentFileWriteTicks.Clear();
    }

    private unsafe void RunProcessTraceLoop(ulong consumerHandle, GCHandle selfHandle)
    {
        try
        {
            ulong handle = consumerHandle;
            _ = EtwNative.ProcessTrace(&handle, 1u, null, null);
        }
        finally
        {
            if (Interlocked.CompareExchange(ref _consumerHandle, InvalidProcessTraceHandle, consumerHandle) == consumerHandle)
            {
                Volatile.Write(ref _etwActive, 0);
                _ = EtwNative.CloseTrace(consumerHandle);
            }

            if (selfHandle.IsAllocated)
            {
                selfHandle.Free();
            }
        }
    }

    private unsafe uint StartTraceSession(out ulong sessionHandle)
    {
        uint propsSize = (uint)sizeof(EtwNative.EventTraceProperties);
        uint extraBytes = Math.Max(2048u, (uint)((_sessionName.Length + 1) * sizeof(char) * 2));
        uint totalBytes = propsSize + extraBytes;

        byte* buffer = (byte*)NativeMemory.AllocZeroed(totalBytes);
        try
        {
            EtwNative.EventTraceProperties* props = (EtwNative.EventTraceProperties*)buffer;
            props->Wnode.BufferSize = totalBytes;
            props->Wnode.Flags = WnodeFlagTracedGuid;
            props->Wnode.ClientContext = WnodeClientContextSystemTime;
            props->BufferSize = 128u;
            props->MinimumBuffers = 8u;
            props->MaximumBuffers = 96u;
            props->LogFileMode = EventTraceRealTimeMode;
            props->FlushTimer = 1u;
            props->LoggerNameOffset = propsSize;

            return EtwNative.StartTraceW(out sessionHandle, _sessionName, buffer);
        }
        finally
        {
            NativeMemory.Free(buffer);
        }
    }

    private unsafe void EnableProviderWithEventFilterBestEffort(
        ulong sessionHandle,
        Guid providerId,
        ulong matchAnyKeyword,
        ReadOnlySpan<ushort> eventIds,
        bool optionalProvider)
    {
        uint status;
        if (!eventIds.IsEmpty)
        {
            int filterSize = 4 + (eventIds.Length * sizeof(ushort));
            byte* filterBuffer = stackalloc byte[filterSize];
            filterBuffer[0] = 1; // FilterIn = TRUE
            filterBuffer[1] = 0; // Reserved
            BinaryPrimitives.WriteUInt16LittleEndian(
                new Span<byte>(filterBuffer + 2, sizeof(ushort)),
                checked((ushort)eventIds.Length));

            for (int i = 0; i < eventIds.Length; i++)
            {
                BinaryPrimitives.WriteUInt16LittleEndian(
                    new Span<byte>(filterBuffer + 4 + (i * sizeof(ushort)), sizeof(ushort)),
                    eventIds[i]);
            }

            var filterDescriptor = new EtwNative.EventFilterDescriptor
            {
                Ptr = (ulong)(nuint)filterBuffer,
                Size = (uint)filterSize,
                Type = EventFilterTypeEventId,
            };

            var enableParams = new EtwNative.EnableTraceParameters
            {
                Version = EnableTraceParametersVersion2,
                EnableProperty = 0u,
                ControlFlags = 0u,
                SourceId = Guid.Empty,
                EnableFilterDesc = (nint)(&filterDescriptor),
                FilterDescCount = 1u,
            };

            status = EtwNative.EnableTraceEx2(
                sessionHandle,
                in providerId,
                EventControlCodeEnableProvider,
                TraceLevelInformation,
                matchAnyKeyword,
                matchAllKeyword: 0ul,
                timeout: 0u,
                enableParameters: &enableParams);
        }
        else
        {
            status = EtwNative.EnableTraceEx2(
                sessionHandle,
                in providerId,
                EventControlCodeEnableProvider,
                TraceLevelInformation,
                matchAnyKeyword,
                matchAllKeyword: 0ul,
                timeout: 0u,
                enableParameters: null);
        }

        if (status != ErrorSuccess && _logger is not null)
        {
            if (optionalProvider)
            {
                KernelTelemetryLog.EtwOptionalProviderSkipped(_logger, providerId, status);
            }
            else
            {
                KernelTelemetryLog.EtwProviderEnableFailed(_logger, providerId, status);
            }
        }
    }

    public unsafe string BuildDiagnosticSummary()
    {
        bool enabled = IsTelemetryEnabled;
        ulong handle = Volatile.Read(ref _sessionHandle);
        if (handle == 0ul)
        {
            return string.Create(
                System.Globalization.CultureInfo.InvariantCulture,
                $"Enabled={enabled}, Session='{_sessionName}', Active=false, TrackShellChildren={TrackInteractiveShellChildren}");
        }

        uint propsSize = (uint)sizeof(EtwNative.EventTraceProperties);
        uint extraBytes = Math.Max(2048u, (uint)((_sessionName.Length + 1) * sizeof(char) * 2));
        uint totalBytes = propsSize + extraBytes;

        byte* buffer = (byte*)NativeMemory.AllocZeroed(totalBytes);
        try
        {
            EtwNative.EventTraceProperties* props = (EtwNative.EventTraceProperties*)buffer;
            props->Wnode.BufferSize = totalBytes;
            props->LoggerNameOffset = propsSize;

            uint status = EtwNative.ControlTraceW(handle, _sessionName, buffer, EventTraceControlQuery);
            if (status != ErrorSuccess)
            {
                return string.Create(
                    System.Globalization.CultureInfo.InvariantCulture,
                    $"Enabled={enabled}, Session='{_sessionName}', Active=true, QueryStatus={status}");
            }

            return string.Create(
                System.Globalization.CultureInfo.InvariantCulture,
                $"Enabled={enabled}, Session='{_sessionName}', Active=true, Buffers={props->NumberOfBuffers}, FreeBuffers={props->FreeBuffers}, BuffersWritten={props->BuffersWritten}, EventsLost={props->EventsLost}, LogBuffersLost={props->LogBuffersLost}, RealTimeBuffersLost={props->RealTimeBuffersLost}");
        }
        finally
        {
            NativeMemory.Free(buffer);
        }
    }

    private static unsafe void StopTraceSessionBestEffort(ulong sessionHandle, string sessionName)
    {
        uint propsSize = (uint)sizeof(EtwNative.EventTraceProperties);
        uint extraBytes = Math.Max(2048u, (uint)((sessionName.Length + 1) * sizeof(char) * 2));
        uint totalBytes = propsSize + extraBytes;

        byte* buffer = (byte*)NativeMemory.AllocZeroed(totalBytes);
        try
        {
            EtwNative.EventTraceProperties* props = (EtwNative.EventTraceProperties*)buffer;
            props->Wnode.BufferSize = totalBytes;
            props->LoggerNameOffset = propsSize;

            _ = EtwNative.ControlTraceW(sessionHandle, sessionName, buffer, EventTraceControlStop);
        }
        finally
        {
            NativeMemory.Free(buffer);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static unsafe uint OnBufferCallback(nint logfilePtr)
    {
        if (logfilePtr == nint.Zero)
        {
            return 0u;
        }

        EtwNative.EventTraceLogfileW* logfile = (EtwNative.EventTraceLogfileW*)logfilePtr;
        if (logfile->Context == nint.Zero)
        {
            return 0u;
        }

        GCHandle handle = GCHandle.FromIntPtr(logfile->Context);
        if (!handle.IsAllocated || handle.Target is not KernelTelemetryCollector collector)
        {
            return 0u;
        }

        return Volatile.Read(ref collector._disposed) == 0
            && Volatile.Read(ref collector._telemetryEnabled) != 0
            ? 1u
            : 0u;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static unsafe void OnEventRecordCallback(EtwNative.EventRecord* record)
    {
        if (record is null || record->UserContext == nint.Zero)
        {
            return;
        }

        GCHandle handle = GCHandle.FromIntPtr(record->UserContext);
        if (!handle.IsAllocated || handle.Target is not KernelTelemetryCollector collector)
        {
            return;
        }

        if (Volatile.Read(ref collector._disposed) != 0
            || Volatile.Read(ref collector._telemetryEnabled) == 0)
        {
            return;
        }

        try
        {
            collector.HandleEventRecord(record);
        }
        catch (Exception)
        {
            // Never allow managed exceptions to unwind across the native ETW callback boundary.
        }
    }

    private unsafe void HandleEventRecord(EtwNative.EventRecord* record)
    {
        Guid providerId = record->EventHeader.ProviderId;
        ushort eventId = record->EventHeader.EventDescriptor.Id;
        byte version = record->EventHeader.EventDescriptor.Version;
        int headerPid = unchecked((int)record->EventHeader.ProcessId);
        int pointerSize = (record->EventHeader.Flags & EventHeaderFlag32BitHeader) != 0 ? 4 : 8;
        long rawTimestamp = record->EventHeader.TimeStamp;

        ReadOnlySpan<byte> payload = record->UserData is not null && record->UserDataLength > 0
            ? new ReadOnlySpan<byte>(record->UserData, record->UserDataLength)
            : ReadOnlySpan<byte>.Empty;

        if (providerId == s_kernelProcessProviderId)
        {
            HandleKernelProcessEvent(eventId, version, headerPid, payload, rawTimestamp);
        }
        else if (providerId == s_kernelFileProviderId)
        {
            HandleKernelFileEvent(eventId, version, headerPid, pointerSize, payload, rawTimestamp);
        }
        else if (providerId == s_kernelRegistryProviderId)
        {
            HandleKernelRegistryEvent(eventId, version, headerPid, pointerSize, payload, rawTimestamp);
        }
        else if (providerId == s_kernelNetworkProviderId)
        {
            HandleKernelNetworkEvent(eventId, headerPid, payload, rawTimestamp);
        }
        else if (providerId == s_dnsClientProviderId)
        {
            HandleDnsClientEvent(eventId, payload);
        }
        else if (providerId == s_wmiActivityProviderId)
        {
            HandleWmiActivityEvent(eventId, payload);
        }
        else if (providerId == s_servicesProviderId)
        {
            HandleServicesEvent(eventId, headerPid, payload);
        }
        else if (providerId == s_taskSchedulerProviderId)
        {
            HandleTaskSchedulerEvent(eventId, version, headerPid, payload);
        }
        else if (providerId == s_shellCoreProviderId)
        {
            HandleShellCoreEvent(eventId, headerPid, payload);
        }
        else if (providerId == s_appModelRuntimeProviderId)
        {
            HandleAppModelRuntimeEvent(eventId, payload);
        }
    }

    internal void HandleKernelProcessEvent(
        ushort eventId,
        byte version,
        int headerPid,
        ReadOnlySpan<byte> payload,
        long rawTimestamp)
    {
        var reader = new EtwPayloadReader(payload);
        if (eventId == 1)
        {
            // Microsoft-Windows-Kernel-Process ProcessStart (versions 0..4)
            if (!reader.TryReadUInt32(out uint rawPid))
            {
                return;
            }

            ulong processStartKey = 0ul;
            ulong parentProcessStartKey = 0ul;
            ulong creationFileTime;
            uint rawParentPid;
            uint rawSessionId;

            if (version >= 3)
            {
                // ProcessSequenceNumber (8) + CreateTime (8)
                if (!reader.TryReadUInt64(out processStartKey)
                    || !reader.TryReadUInt64(out creationFileTime)
                    || !reader.TryReadUInt32(out rawParentPid))
                {
                    return;
                }

                // ParentProcessSequenceNumber (8) + SessionID (4) + Flags (4) + ElevationType (4) + IsElevated (4) + MandatoryLabel (SID)
                if (!reader.TryReadUInt64(out parentProcessStartKey)
                    || !reader.TryReadUInt32(out rawSessionId)
                    || !reader.TrySkip(12)
                    || !reader.TrySkipSid())
                {
                    return;
                }
            }
            else
            {
                // CreateTime (8)
                if (!reader.TryReadUInt64(out creationFileTime) || !reader.TryReadUInt32(out rawParentPid))
                {
                    return;
                }

                // SessionID (4) + optional Flags (4 for version >= 1)
                if (!reader.TryReadUInt32(out rawSessionId))
                {
                    return;
                }

                if (version >= 1 && !reader.TrySkip(4))
                {
                    return;
                }
            }

            _ = reader.TryReadUnicodeString(out string imageName);
            string? packageFullName = null;
            if (version >= 2 && reader.TrySkip(8))
            {
                _ = reader.TryReadUnicodeString(out packageFullName);
            }

            int processId = unchecked((int)rawPid);
            int parentProcessId = unchecked((int)rawParentPid);
            int sessionId = unchecked((int)rawSessionId);
            int creatorProcessId = headerPid > 0 ? headerPid : 0;

            RecordEtwProcessStart(
                processId,
                parentProcessId,
                imageName,
                packageFullName,
                sessionId,
                processStartKey,
                parentProcessStartKey,
                creatorProcessId,
                creationFileTime <= MaxValidFileTimeTicks ? (long)creationFileTime : 0,
                rawTimestamp);
        }
        else if (eventId == 2)
        {
            // Microsoft-Windows-Kernel-Process ProcessStop (versions 0..2)
            if (!reader.TryReadUInt32(out uint rawPid))
            {
                return;
            }

            ulong processStartKey = 0ul;
            if (version >= 2 && !reader.TryReadUInt64(out processStartKey))
            {
                return;
            }

            // A delayed stop must identify the same lifetime as any provisional job record.
            if (!reader.TryReadUInt64(out ulong creationFileTime) || !reader.TrySkip(8))
            {
                return;
            }

            int? exitCode = null;
            if (reader.TryReadUInt32(out uint rawExitCode))
            {
                exitCode = unchecked((int)rawExitCode);
            }

            RecordProcessStop(
                unchecked((int)rawPid),
                exitCode,
                ConvertFileTimeTimestamp(rawTimestamp),
                processStartKey,
                creationFileTime <= MaxValidFileTimeTicks ? (long)creationFileTime : 0);
        }
        else if (eventId == 3)
        {
            // Microsoft-Windows-Kernel-Process ThreadStart (versions 0..1)
            if (!reader.TryReadUInt32(out uint rawTargetPid))
            {
                return;
            }

            HandleRemoteThreadStart(headerPid, unchecked((int)rawTargetPid), ConvertFileTimeTimestamp(rawTimestamp));
        }
    }

    internal void HandleKernelFileEvent(
        ushort eventId,
        byte version,
        int headerPid,
        int pointerSize,
        ReadOnlySpan<byte> payload,
        long rawTimestamp)
    {
        if (version > 1 || pointerSize is not (4 or 8))
        {
            // Unknown layouts must not leave old pointer mappings valid.
            if (eventId is 10 or 11 or 12 or 14 or 26 or 27 or 30)
            {
                _fileObjects.Clear();
                _fileKeys.Clear();
            }
            return;
        }
        var reader = new EtwPayloadReader(payload);

        switch (eventId)
        {
            case 10: // NameCreate: FileKey (ptr) + FileName (UnicodeString)
                if (!reader.TryReadPointer(pointerSize, out ulong nameCreateKey))
                {
                    return;
                }
                _fileKeys.Remove(nameCreateKey);
                if (reader.TryReadUnicodeString(out string createdKeyName)
                    && !string.IsNullOrWhiteSpace(createdKeyName)
                    && !ShouldFilterRawDevicePrefix(createdKeyName))
                {
                    CacheFilePath(_fileKeys, nameCreateKey, createdKeyName);
                }

                break;

            case 11: // NameDelete: FileKey (ptr)
                if (reader.TryReadPointer(pointerSize, out ulong nameDeleteKey))
                {
                    _fileKeys.Remove(nameDeleteKey);
                }

                break;

            case 12: // Create
            case 30: // CreateNewFile
            {
                // v0: Irp(ptr), ThreadId(ptr), FileObject(ptr), CreateOptions(4), CreateAttributes(4), ShareAccess(4), FileName
                // v1: Irp(ptr), FileObject(ptr), IssuingThreadId(4), CreateOptions(4), CreateAttributes(4), ShareAccess(4), FileName
                if (!reader.TrySkip(pointerSize))
                {
                    return;
                }

                ulong fileObject;
                if (version == 0)
                {
                    if (!reader.TrySkip(pointerSize) || !reader.TryReadPointer(pointerSize, out fileObject))
                    {
                        return;
                    }
                }
                else
                {
                    if (!reader.TryReadPointer(pointerSize, out fileObject) || !reader.TrySkip(4))
                    {
                        return;
                    }
                }

                _fileObjects.Remove(fileObject);
                if (!reader.TryReadUInt32(out uint createOptions)
                    || !reader.TrySkip(8) // CreateAttributes + ShareAccess
                    || !reader.TryReadUnicodeString(out string rawFileName)
                    || string.IsNullOrWhiteSpace(rawFileName))
                {
                    return;
                }

                bool isNoisyPrefix = ShouldFilterRawDevicePrefix(rawFileName);
                if (!isNoisyPrefix)
                {
                    CacheFilePath(_fileObjects, fileObject, rawFileName);
                }

                if (isNoisyPrefix || headerPid <= 0 || IsExcludedProcessId(headerPid) || !_trackedPidSet.ContainsKey(headerPid))
                {
                    return;
                }

                bool isDirectory = (createOptions & 0x00000001u) != 0;
                if (isDirectory)
                {
                    return;
                }

                string? action = null;
                if (eventId == 30)
                {
                    action = "Created";
                }
                else
                {
                    uint disposition = (createOptions >> 24) & 0xFFu;
                    if (disposition == 2u) // FILE_CREATE
                    {
                        action = "Created";
                    }
                    else if (disposition is 0u or 4u or 5u) // FILE_SUPERSEDE / FILE_OVERWRITE / FILE_OVERWRITE_IF
                    {
                        action = "Modified";
                    }
                }

                if (action is null)
                {
                    return;
                }

                string normalizedPath = NormalizeDevicePath(rawFileName);
                CacheFilePath(_fileObjects, fileObject, normalizedPath);
                RecordFileEvent(action, normalizedPath, headerPid, timestampUtc: ConvertFileTimeTimestamp(rawTimestamp),
                    coalesce: true);

                break;
            }

            case 14: // Close. The file key can be shared by other open handles.
                if (reader.TrySkip(version == 0 ? 2 * pointerSize : pointerSize)
                    && reader.TryReadPointer(pointerSize, out ulong closedObject))
                {
                    _fileObjects.Remove(closedObject);
                }
                break;

            case 15: // Read request, not proof of a successful transfer.
            case 16: // Write
            {
                if ((eventId == 15 && !ReadsRequested) || headerPid <= 0 || IsExcludedProcessId(headerPid) || !_trackedPidSet.ContainsKey(headerPid))
                {
                    return;
                }

                // v0: ByteOffset(8), Irp(ptr), ThreadId(ptr), FileObject(ptr), FileKey(ptr), IOSize(4), IOFlags(4)
                // v1: ByteOffset(8), Irp(ptr), FileObject(ptr), FileKey(ptr), IssuingThreadId(4), IOSize(4), IOFlags(4), ExtraFlags(4)
                if (!reader.TrySkip(8 + pointerSize))
                {
                    return;
                }

                if (version == 0 && !reader.TrySkip(pointerSize))
                {
                    return;
                }

                if (!reader.TryReadPointer(pointerSize, out ulong writeFileObject)
                    || !reader.TryReadPointer(pointerSize, out ulong writeFileKey))
                {
                    return;
                }

                if (version >= 1 && !reader.TrySkip(4))
                {
                    return;
                }

                if (!reader.TryReadUInt32(out uint ioSize) || ioSize == 0)
                {
                    return;
                }

                bool fromObjectCache = _fileObjects.TryGetValue(writeFileObject, out string? resolvedPath);
                bool fromKeyCache = !fromObjectCache && _fileKeys.TryGetValue(writeFileKey, out resolvedPath);
                if ((!fromObjectCache && !fromKeyCache) || string.IsNullOrWhiteSpace(resolvedPath))
                {
                    return;
                }

                if (resolvedPath.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)
                    || resolvedPath.StartsWith(@"\??\", StringComparison.Ordinal))
                {
                    resolvedPath = NormalizeDevicePath(resolvedPath);
                    if (fromObjectCache)
                    {
                        _fileObjects.Set(writeFileObject, resolvedPath);
                    }
                    else
                    {
                        _fileKeys.Set(writeFileKey, resolvedPath);
                    }
                }

                string action = eventId == 15 ? TelemetryFileEvent.ReadRequestAction : "Modified";
                RecordFileEvent(action, resolvedPath, headerPid, ioSize, ConvertFileTimeTimestamp(rawTimestamp),
                    coalesce: true);

                break;
            }

            case 26: // DeletePath
            case 27: // RenamePath
            {
                // v0: Irp(ptr), ThreadId(ptr), FileObject(ptr), FileKey(ptr), ExtraInformation(ptr), InfoClass(4), FilePath
                // v1: Irp(ptr), FileObject(ptr), FileKey(ptr), ExtraInformation(ptr), IssuingThreadId(4), InfoClass(4), FilePath
                if (!reader.TrySkip(pointerSize))
                {
                    return;
                }

                if (version == 0 && !reader.TrySkip(pointerSize))
                {
                    return;
                }

                if (!reader.TryReadPointer(pointerSize, out ulong fileObject)
                    || !reader.TryReadPointer(pointerSize, out ulong fileKey)
                    || !reader.TrySkip(pointerSize))
                {
                    return;
                }

                int skipTail = version >= 1 ? 8 : 4;
                if (!reader.TrySkip(skipTail))
                {
                    return;
                }

                // Retire stale paths even when the rename was issued by an untracked actor.
                string? previous = _fileObjects.TryGetValue(fileObject, out string? byObject)
                    ? byObject
                    : (_fileKeys.TryGetValue(fileKey, out string? byKey) ? byKey : null);
                _fileObjects.Remove(fileObject);
                _fileKeys.Remove(fileKey);
                if (headerPid <= 0 || IsExcludedProcessId(headerPid) || !_trackedPidSet.ContainsKey(headerPid))
                {
                    return;
                }

                _ = reader.TryReadUnicodeString(out string rawPath);
                bool rename = eventId == 27;
                if (string.IsNullOrWhiteSpace(rawPath))
                {
                    if (rename || string.IsNullOrWhiteSpace(previous))
                    {
                        // A cached source path alone cannot establish the destination.
                        return;
                    }
                    rawPath = previous;
                }
                if (ShouldFilterRawDevicePrefix(rawPath))
                {
                    return;
                }

                string resolvedPath = NormalizeDevicePath(rawPath);
                string? oldPath = null;
                if (rename)
                {
                    CacheFilePath(_fileObjects, fileObject, resolvedPath);
                    CacheFilePath(_fileKeys, fileKey, resolvedPath);
                    if (!string.IsNullOrWhiteSpace(previous))
                    {
                        string prior = NormalizeDevicePath(previous);
                        if (!ShouldFilterNoisyFilePath(prior)
                            && !string.Equals(prior, resolvedPath, StringComparison.OrdinalIgnoreCase))
                        {
                            oldPath = prior;
                        }
                    }
                }

                RecordFileEvent(rename ? "Renamed" : "Deleted", resolvedPath, headerPid,
                    timestampUtc: ConvertFileTimeTimestamp(rawTimestamp), oldPath: oldPath);

                break;
            }
        }
    }

    internal void HandleKernelRegistryEvent(
        ushort eventId,
        byte version,
        int headerPid,
        int pointerSize,
        ReadOnlySpan<byte> payload,
        long rawTimestamp)
    {
        var reader = new EtwPayloadReader(payload);

        switch (eventId)
        {
            case 1: // CreateKey
            case 2: // OpenKey
            {
                if (!reader.TryReadPointer(pointerSize, out ulong baseObject)
                    || !reader.TryReadPointer(pointerSize, out ulong keyObject)
                    || !reader.TryReadUInt32(out uint status)
                    || !reader.TryReadUInt32(out uint disposition))
                {
                    return;
                }

                if (status != 0)
                {
                    return;
                }

                _ = reader.TryReadUnicodeString(out string baseName);
                _ = reader.TryReadUnicodeString(out string relativeName);

                string fullKeyPath = CombineRegistryKeyPath(baseObject, baseName, relativeName);
                if (keyObject != 0 && !string.IsNullOrEmpty(fullKeyPath))
                {
                    _registryKeyObjects.Set(keyObject, fullKeyPath);
                }

                if (eventId == 1
                    && disposition == RegCreatedNewKeyDisposition
                    && headerPid > 0
                    && !IsExcludedProcessId(headerPid)
                    && _trackedPidSet.ContainsKey(headerPid)
                    && !string.IsNullOrEmpty(fullKeyPath))
                {
                    RecordRegistryEvent(
                        "CreateKey",
                        fullKeyPath,
                        valueName: null,
                        valueData: null,
                        headerPid,
                        ConvertFileTimeTimestamp(rawTimestamp));
                }

                break;
            }

            case 3: // DeleteKey
            {
                if (!reader.TryReadPointer(pointerSize, out ulong keyObject)
                    || !reader.TryReadUInt32(out uint status))
                {
                    return;
                }

                if (status != 0)
                {
                    return;
                }

                if (headerPid <= 0 || IsExcludedProcessId(headerPid) || !_trackedPidSet.ContainsKey(headerPid))
                {
                    _registryKeyObjects.Remove(keyObject);
                    return;
                }

                _ = reader.TryReadUnicodeString(out string keyName);
                string resolvedKey = ResolveRegistryKeyPath(keyObject, keyName);
                _registryKeyObjects.Remove(keyObject);

                if (!string.IsNullOrEmpty(resolvedKey))
                {
                    RecordRegistryEvent(
                        "DeleteKey",
                        resolvedKey,
                        valueName: null,
                        valueData: null,
                        headerPid,
                        ConvertFileTimeTimestamp(rawTimestamp));
                }

                break;
            }

            case 5: // SetValueKey
            {
                if (headerPid <= 0 || IsExcludedProcessId(headerPid) || !_trackedPidSet.ContainsKey(headerPid))
                {
                    return;
                }

                if (!reader.TryReadPointer(pointerSize, out ulong keyObject)
                    || !reader.TryReadUInt32(out uint status)
                    || status != 0
                    || !reader.TryReadUInt32(out uint valueType)
                    || !reader.TryReadUInt32(out uint dataSize))
                {
                    return;
                }

                _ = reader.TryReadUnicodeString(out string keyName);
                _ = reader.TryReadUnicodeString(out string valueName);

                // SetValue v0 carries independent current and previous data. A missing
                // or malformed current capture cannot be recovered from the old value.
                string? valueData = null;
                if (version == 0 && reader.TryReadUInt16(out ushort capturedSize)
                    && capturedSize > 0 && capturedSize <= dataSize
                    && (valueType != RegTypeDword || dataSize == sizeof(uint) && capturedSize == sizeof(uint))
                    && (valueType != RegTypeQword || dataSize == sizeof(ulong) && capturedSize == sizeof(ulong))
                    && (valueType is not (RegTypeSz or RegTypeExpandSz or RegTypeMultiSz) || capturedSize % 2 == 0)
                    && reader.TryReadBytes(capturedSize, out ReadOnlySpan<byte> capturedData))
                {
                    valueData = FormatRegistryValueData(valueType, capturedData);
                }

                string resolvedKey = ResolveRegistryKeyPath(keyObject, keyName);
                if (!string.IsNullOrEmpty(resolvedKey))
                {
                    RecordRegistryEvent(
                        "SetValue",
                        resolvedKey,
                        valueName,
                        valueData,
                        headerPid,
                        ConvertFileTimeTimestamp(rawTimestamp));
                }

                break;
            }

            case 6: // DeleteValueKey
            {
                if (headerPid <= 0 || IsExcludedProcessId(headerPid) || !_trackedPidSet.ContainsKey(headerPid))
                {
                    return;
                }

                if (!reader.TryReadPointer(pointerSize, out ulong keyObject)
                    || !reader.TryReadUInt32(out uint status)
                    || status != 0)
                {
                    return;
                }

                _ = reader.TryReadUnicodeString(out string keyName);
                _ = reader.TryReadUnicodeString(out string valueName);

                string resolvedKey = ResolveRegistryKeyPath(keyObject, keyName);
                if (!string.IsNullOrEmpty(resolvedKey))
                {
                    RecordRegistryEvent(
                        "DeleteValue",
                        resolvedKey,
                        valueName,
                        valueData: null,
                        headerPid,
                        ConvertFileTimeTimestamp(rawTimestamp));
                }

                break;
            }

            case 13: // CloseKey
                if (reader.TryReadPointer(pointerSize, out ulong closedKeyObject))
                {
                    _registryKeyObjects.Remove(closedKeyObject);
                }

                break;
        }
    }

    private void HandleKernelNetworkEvent(
        ushort eventId,
        int headerPid,
        ReadOnlySpan<byte> payload,
        long rawTimestamp)
    {
        bool isIpv6;
        string protocol;
        switch (eventId)
        {
            case 12: // TCP IPv4 Connect
                isIpv6 = false;
                protocol = "TCP";
                break;
            case 28: // TCP IPv6 Connect
                isIpv6 = true;
                protocol = "TCP";
                break;
            case 42: // UDP IPv4 Send
                isIpv6 = false;
                protocol = "UDP";
                break;
            case 58: // UDP IPv6 Send
                isIpv6 = true;
                protocol = "UDP";
                break;
            default:
                return;
        }

        var reader = new EtwPayloadReader(payload);
        if (!reader.TryReadUInt32(out uint payloadPid)
            || !reader.TryReadUInt32(out uint sizeBytes))
        {
            return;
        }

        int effectivePid = payloadPid > 0 ? unchecked((int)payloadPid) : headerPid;
        if (effectivePid <= 0 || IsExcludedProcessId(effectivePid) || !_trackedPidSet.ContainsKey(effectivePid))
        {
            return;
        }

        int addressLength = isIpv6 ? 16 : 4;
        if (!reader.TryReadBytes(addressLength, out ReadOnlySpan<byte> destAddrBytes)
            || !reader.TrySkip(addressLength) // saddr
            || !reader.TryReadUInt16(out ushort rawDestPort))
        {
            return;
        }

        ushort destPort = BinaryPrimitives.ReverseEndianness(rawDestPort);
        var remoteIp = new IPAddress(destAddrBytes);
        if (remoteIp.IsIPv4MappedToIPv6)
        {
            remoteIp = remoteIp.MapToIPv4();
        }

        RecordNetworkEvent(
            protocol,
            remoteIp.ToString(),
            destPort,
            effectivePid,
            sizeBytes,
            ConvertFileTimeTimestamp(rawTimestamp));
    }

    private void HandleDnsClientEvent(ushort eventId, ReadOnlySpan<byte> payload)
    {
        var reader = new EtwPayloadReader(payload);
        if (eventId == 3008)
        {
            // QueryName (UnicodeString), QueryType (4), QueryOptions (8), QueryStatus (4), QueryResults (UnicodeString)
            if (!reader.TryReadUnicodeString(out string queryName)
                || !reader.TrySkip(16)
                || !reader.TryReadUnicodeString(out string queryResults))
            {
                return;
            }

            RecordDnsResolution(queryName, queryResults);
        }
        else if (eventId == 3020)
        {
            // QueryName (UnicodeString), QueryType (4), NetworkIndex (4), InterfaceIndex (4), Status (4), QueryResults (UnicodeString)
            if (!reader.TryReadUnicodeString(out string queryName)
                || !reader.TrySkip(16)
                || !reader.TryReadUnicodeString(out string queryResults))
            {
                return;
            }

            RecordDnsResolution(queryName, queryResults);
        }
    }

    private void HandleWmiActivityEvent(ushort eventId, ReadOnlySpan<byte> payload)
    {
        if (eventId != 23)
        {
            return;
        }

        // Event 23: CorrelationId(str), GroupOperationId(4), OperationId(4), Commandline(str),
        //           CreatedProcessId(4), CreatedProcessCreationTime(8), ClientMachine(str),
        //           ClientMachineFQDN(str), User(str), ClientProcessId(4)
        var reader = new EtwPayloadReader(payload);
        if (!reader.TryReadUnicodeString(out _)
            || !reader.TrySkip(8)
            || !reader.TryReadUnicodeString(out string commandLine)
            || !reader.TryReadUInt32(out uint rawCreatedPid)
            || !reader.TrySkip(8)
            || !reader.TryReadUnicodeString(out _)
            || !reader.TryReadUnicodeString(out _)
            || !reader.TryReadUnicodeString(out _)
            || !reader.TryReadUInt32(out uint rawClientPid))
        {
            return;
        }

        RecordWmiCreatedProcess(
            unchecked((int)rawClientPid),
            unchecked((int)rawCreatedPid),
            commandLine);
    }

    private void HandleServicesEvent(ushort eventId, int headerPid, ReadOnlySpan<byte> payload)
    {
        var reader = new EtwPayloadReader(payload);
        if (eventId == 105)
        {
            // Event 105: ExecutionPhase(4), CurrentState(4), StartType(4), PID(4), ServiceName(str), ImageName(str)
            if (!reader.TrySkip(12)
                || !reader.TryReadUInt32(out uint rawServicePid)
                || !reader.TryReadUnicodeString(out string serviceName))
            {
                return;
            }

            _ = reader.TryReadUnicodeString(out string imageName);
            HandleServiceStarted(unchecked((int)rawServicePid), serviceName, imageName);
            return;
        }

        string? clientServiceName = null;
        ulong clientStartKey = 0ul;
        uint rawClientPid = 0u;

        switch (eventId)
        {
            case 200:
                // ServiceName(str), DisplayName(str), ControlCode(4), ClientProcessStartKey(8), ClientProcessId(4)
                if (!reader.TryReadUnicodeString(out clientServiceName)
                    || !reader.TryReadUnicodeString(out _)
                    || !reader.TrySkip(4)
                    || !reader.TryReadUInt64(out clientStartKey)
                    || !reader.TryReadUInt32(out rawClientPid))
                {
                    return;
                }

                break;

            case 201:
                // ServiceName(str), NewStartType(4), ClientProcessStartKey(8), ClientProcessId(4)
                if (!reader.TryReadUnicodeString(out clientServiceName)
                    || !reader.TrySkip(4)
                    || !reader.TryReadUInt64(out clientStartKey)
                    || !reader.TryReadUInt32(out rawClientPid))
                {
                    return;
                }

                break;

            case 202:
            case 203:
            case 204:
                // ServiceName(str), NewValueName/ServiceHostName(str), ClientProcessStartKey(8), ClientProcessId(4)
                if (!reader.TryReadUnicodeString(out clientServiceName)
                    || !reader.TryReadUnicodeString(out _)
                    || !reader.TryReadUInt64(out clientStartKey)
                    || !reader.TryReadUInt32(out rawClientPid))
                {
                    return;
                }

                break;

            case 205:
                // ServiceName(str), LoadOrderGroup(str), SvchostGroup(str), 3*Boolean(12), ClientProcessStartKey(8), ClientProcessId(4)
                if (!reader.TryReadUnicodeString(out clientServiceName)
                    || !reader.TryReadUnicodeString(out _)
                    || !reader.TryReadUnicodeString(out _)
                    || !reader.TrySkip(12)
                    || !reader.TryReadUInt64(out clientStartKey)
                    || !reader.TryReadUInt32(out rawClientPid))
                {
                    return;
                }

                break;
        }

        int clientPid = rawClientPid > 0 ? unchecked((int)rawClientPid) : headerPid;
        if (!string.IsNullOrWhiteSpace(clientServiceName) && clientPid > 4)
        {
            RecordServiceClientAttribution(clientServiceName, clientPid, clientStartKey);
        }
    }

    private void HandleTaskSchedulerEvent(ushort eventId, byte version, int headerPid, ReadOnlySpan<byte> payload)
    {
        var reader = new EtwPayloadReader(payload);
        switch (eventId)
        {
            case 106: // TaskRegistered: TaskName(str), UserContext(str)
            case 140: // TaskUpdated: TaskName(str), UserName(str)
                if (reader.TryReadUnicodeString(out string registeredTaskName)
                    && !string.IsNullOrWhiteSpace(registeredTaskName))
                {
                    RecordScheduledTaskRegisteredOrUpdated(registeredTaskName, headerPid);
                }

                break;

            case 129: // CreatedTaskProcess: TaskName(str), Path(str), ProcessID(4), Priority(4)
                if (reader.TryReadUnicodeString(out string startedTaskName)
                    && reader.TryReadUnicodeString(out string actionPath)
                    && reader.TryReadUInt32(out uint rawTaskPid))
                {
                    HandleScheduledTaskProcessStarted(
                        startedTaskName,
                        actionPath,
                        unchecked((int)rawTaskPid));
                }

                break;

            case 200: // ActionStarted: TaskName(str), ActionName(str), TaskInstanceId(16), [EnginePID(4) in v1+]
                if (version >= 1
                    && reader.TryReadUnicodeString(out string actionTaskName)
                    && reader.TryReadUnicodeString(out string actionExe)
                    && reader.TrySkip(16)
                    && reader.TryReadUInt32(out uint rawEnginePid))
                {
                    _ = actionTaskName;
                    _ = actionExe;
                    _ = rawEnginePid;
                }

                break;
        }
    }

    private void HandleShellCoreEvent(ushort eventId, int headerPid, ReadOnlySpan<byte> payload)
    {
        var reader = new EtwPayloadReader(payload);
        if (eventId is 9707 or 9709)
        {
            if (reader.TryReadUnicodeString(out string command) && !string.IsNullOrWhiteSpace(command))
            {
                HandleShellCoreCommand(headerPid, targetPid: 0, command);
            }
        }
        else if (eventId is 9708 or 9710)
        {
            if (reader.TryReadUInt32(out uint rawPid) && reader.TryReadUnicodeString(out string command))
            {
                HandleShellCoreCommand(headerPid, unchecked((int)rawPid), command);
            }
        }
    }

    private void HandleAppModelRuntimeEvent(ushort eventId, ReadOnlySpan<byte> payload)
    {
        if (eventId != 1)
        {
            return;
        }

        // Event 1: ProcessID(4), CreateTime(8), ParentProcessID(4), PackageFullName(str), ImageName(str), PackageRelativeApplicationId(str)
        var reader = new EtwPayloadReader(payload);
        if (!reader.TryReadUInt32(out uint rawPid)
            || !reader.TrySkip(8)
            || !reader.TryReadUInt32(out uint rawParentPid)
            || !reader.TryReadUnicodeString(out string packageFullName))
        {
            return;
        }

        _ = reader.TryReadUnicodeString(out string imageName);
        _ = reader.TryReadUnicodeString(out string praid);

        HandleAppModelProcessStart(
            unchecked((int)rawPid),
            unchecked((int)rawParentPid),
            packageFullName,
            imageName,
            praid);
    }

    private static unsafe void VerifyEtwNativeStructSizes()
    {
        if (sizeof(EtwNative.WnodeHeader) != 48)
        {
            throw new InvalidOperationException($"WnodeHeader size mismatch: {sizeof(EtwNative.WnodeHeader)} != 48.");
        }

        if (sizeof(EtwNative.EventDescriptor) != 16)
        {
            throw new InvalidOperationException($"EventDescriptor size mismatch: {sizeof(EtwNative.EventDescriptor)} != 16.");
        }

        if (sizeof(EtwNative.EventHeader) != 80)
        {
            throw new InvalidOperationException($"EventHeader size mismatch: {sizeof(EtwNative.EventHeader)} != 80.");
        }

        if (sizeof(EtwNative.TimeZoneInformation) != 172)
        {
            throw new InvalidOperationException($"TimeZoneInformation size mismatch: {sizeof(EtwNative.TimeZoneInformation)} != 172.");
        }

        if (sizeof(EtwNative.EventFilterDescriptor) != 16)
        {
            throw new InvalidOperationException($"EventFilterDescriptor size mismatch: {sizeof(EtwNative.EventFilterDescriptor)} != 16.");
        }

        if (sizeof(nint) == 8)
        {
            if (sizeof(EtwNative.EnableTraceParameters) != 48)
            {
                throw new InvalidOperationException($"EnableTraceParameters size mismatch: {sizeof(EtwNative.EnableTraceParameters)} != 48.");
            }

            if (sizeof(EtwNative.EventTraceProperties) != 120)
            {
                throw new InvalidOperationException($"EventTraceProperties size mismatch: {sizeof(EtwNative.EventTraceProperties)} != 120.");
            }

            if (sizeof(EtwNative.EventRecord) != 112)
            {
                throw new InvalidOperationException($"EventRecord size mismatch: {sizeof(EtwNative.EventRecord)} != 112.");
            }

            if (sizeof(EtwNative.EventTrace) != 88)
            {
                throw new InvalidOperationException($"EventTrace size mismatch: {sizeof(EtwNative.EventTrace)} != 88.");
            }

            if (sizeof(EtwNative.TraceLogfileHeader) != 280)
            {
                throw new InvalidOperationException($"TraceLogfileHeader size mismatch: {sizeof(EtwNative.TraceLogfileHeader)} != 280.");
            }

            if (sizeof(EtwNative.EventTraceLogfileW) != 448)
            {
                throw new InvalidOperationException($"EventTraceLogfileW size mismatch: {sizeof(EtwNative.EventTraceLogfileW)} != 448.");
            }
        }
    }

    private ref struct EtwPayloadReader
    {
        private readonly ReadOnlySpan<byte> _data;
        private int _offset;

        public EtwPayloadReader(ReadOnlySpan<byte> data)
        {
            _data = data;
            _offset = 0;
        }

        public readonly int Remaining => _data.Length - _offset;

        public bool TrySkip(int byteCount)
        {
            if (byteCount < 0 || Remaining < byteCount)
            {
                return false;
            }

            _offset += byteCount;
            return true;
        }

        public bool TryReadUInt16(out ushort value)
        {
            if (Remaining < sizeof(ushort))
            {
                value = 0;
                return false;
            }

            value = BinaryPrimitives.ReadUInt16LittleEndian(_data.Slice(_offset, sizeof(ushort)));
            _offset += sizeof(ushort);
            return true;
        }

        public bool TryReadUInt32(out uint value)
        {
            if (Remaining < sizeof(uint))
            {
                value = 0;
                return false;
            }

            value = BinaryPrimitives.ReadUInt32LittleEndian(_data.Slice(_offset, sizeof(uint)));
            _offset += sizeof(uint);
            return true;
        }

        public bool TryReadUInt64(out ulong value)
        {
            if (Remaining < sizeof(ulong))
            {
                value = 0;
                return false;
            }

            value = BinaryPrimitives.ReadUInt64LittleEndian(_data.Slice(_offset, sizeof(ulong)));
            _offset += sizeof(ulong);
            return true;
        }

        public bool TryReadPointer(int pointerSize, out ulong value)
        {
            if (pointerSize == 4)
            {
                if (!TryReadUInt32(out uint raw32))
                {
                    value = 0;
                    return false;
                }

                value = raw32;
                return true;
            }

            return TryReadUInt64(out value);
        }

        public bool TryReadBytes(int count, out ReadOnlySpan<byte> slice)
        {
            if (count < 0 || Remaining < count)
            {
                slice = ReadOnlySpan<byte>.Empty;
                return false;
            }

            slice = _data.Slice(_offset, count);
            _offset += count;
            return true;
        }

        public bool TrySkipSid()
        {
            if (Remaining >= 8 && _data[_offset] == 1)
            {
                byte subAuthorityCount = _data[_offset + 1];
                int sidBytes = 8 + (subAuthorityCount * 4);
                if (subAuthorityCount <= 15 && Remaining >= sidBytes)
                {
                    _offset += sidBytes;
                    return true;
                }
            }

            if (Remaining >= 4 && BinaryPrimitives.ReadUInt32LittleEndian(_data.Slice(_offset, 4)) == 0)
            {
                _offset += 4;
                return true;
            }

            return false;
        }

        public bool TryReadUnicodeString(out string value)
        {
            if (Remaining < sizeof(char))
            {
                value = string.Empty;
                return false;
            }

            int start = _offset;
            int cursor = start;
            while (cursor + 1 < _data.Length)
            {
                if (_data[cursor] == 0 && _data[cursor + 1] == 0)
                {
                    int byteLength = cursor - start;
                    value = byteLength > 0
                        ? new string(MemoryMarshal.Cast<byte, char>(_data.Slice(start, byteLength)))
                        : string.Empty;
                    _offset = cursor + sizeof(char);
                    return true;
                }

                cursor += sizeof(char);
            }

            int remainingAligned = (_data.Length - start) & ~1;
            value = remainingAligned > 0
                ? new string(MemoryMarshal.Cast<byte, char>(_data.Slice(start, remainingAligned)))
                : string.Empty;
            _offset = _data.Length;
            return true;
        }
    }
}

internal static unsafe partial class EtwNative
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct EventFilterDescriptor
    {
        public ulong Ptr;
        public uint Size;
        public uint Type;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EnableTraceParameters
    {
        public uint Version;
        public uint EnableProperty;
        public uint ControlFlags;
        public Guid SourceId;
        public nint EnableFilterDesc;
        public uint FilterDescCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct WnodeHeader
    {
        public uint BufferSize;
        public uint ProviderId;
        public ulong HistoricalContext;
        public long TimeStamp;
        public Guid Guid;
        public uint ClientContext;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EventTraceProperties
    {
        public WnodeHeader Wnode;
        public uint BufferSize;
        public uint MinimumBuffers;
        public uint MaximumBuffers;
        public uint MaximumFileSize;
        public uint LogFileMode;
        public uint FlushTimer;
        public uint EnableFlags;
        public int AgeLimit;
        public uint NumberOfBuffers;
        public uint FreeBuffers;
        public uint EventsLost;
        public uint BuffersWritten;
        public uint LogBuffersLost;
        public uint RealTimeBuffersLost;
        public nint LoggerThreadId;
        public uint LogFileNameOffset;
        public uint LoggerNameOffset;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EventDescriptor
    {
        public ushort Id;
        public byte Version;
        public byte Channel;
        public byte Level;
        public byte Opcode;
        public ushort Task;
        public ulong Keyword;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EventHeader
    {
        public ushort Size;
        public ushort HeaderType;
        public ushort Flags;
        public ushort EventProperty;
        public uint ThreadId;
        public uint ProcessId;
        public long TimeStamp;
        public Guid ProviderId;
        public EventDescriptor EventDescriptor;
        public ulong ProcessorTime;
        public Guid ActivityId;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EtwBufferContext
    {
        public ushort ProcessorIndex;
        public ushort LoggerId;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EventRecord
    {
        public EventHeader EventHeader;
        public EtwBufferContext BufferContext;
        public ushort ExtendedDataCount;
        public ushort UserDataLength;
        public nint ExtendedData;
        public byte* UserData;
        public nint UserContext;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EventTraceHeader
    {
        public ushort Size;
        public ushort FieldTypeFlags;
        public uint Version;
        public uint ThreadId;
        public uint ProcessId;
        public long TimeStamp;
        public Guid Guid;
        public ulong ProcessorTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EventTrace
    {
        public EventTraceHeader Header;
        public uint InstanceId;
        public uint ParentInstanceId;
        public Guid ParentGuid;
        public nint MofData;
        public uint MofLength;
        public uint ClientContext;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct SystemTime
    {
        public ushort Year;
        public ushort Month;
        public ushort DayOfWeek;
        public ushort Day;
        public ushort Hour;
        public ushort Minute;
        public ushort Second;
        public ushort Milliseconds;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct TimeZoneInformation
    {
        public int Bias;
        public fixed char StandardName[32];
        public SystemTime StandardDate;
        public int StandardBias;
        public fixed char DaylightName[32];
        public SystemTime DaylightDate;
        public int DaylightBias;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct TraceLogfileHeader
    {
        public uint BufferSize;
        public uint Version;
        public uint ProviderVersion;
        public uint NumberOfProcessors;
        public long EndTime;
        public uint TimerResolution;
        public uint MaximumFileSize;
        public uint LogFileMode;
        public uint BuffersWritten;
        public Guid LogInstanceGuid;
        public nint LoggerName;
        public nint LogFileName;
        public TimeZoneInformation TimeZone;
        public long BootTime;
        public long PerfFreq;
        public long StartTime;
        public uint ReservedFlags;
        public uint BuffersLost;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EventTraceLogfileW
    {
        public char* LogFileName;
        public char* LoggerName;
        public long CurrentTime;
        public uint BuffersRead;
        public uint ProcessTraceMode;
        public EventTrace CurrentEvent;
        public TraceLogfileHeader LogfileHeader;
        public delegate* unmanaged[Stdcall]<nint, uint> BufferCallback;
        public uint BufferSize;
        public uint Filled;
        public uint EventsLost;
        public delegate* unmanaged[Stdcall]<EventRecord*, void> EventRecordCallback;
        public uint IsKernelTrace;
        public nint Context;
    }

    [LibraryImport("advapi32.dll", EntryPoint = "StartTraceW", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint StartTraceW(
        out ulong traceHandle,
        string instanceName,
        void* properties);

    [LibraryImport("advapi32.dll", EntryPoint = "ControlTraceW", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint ControlTraceW(
        ulong traceHandle,
        string? instanceName,
        void* properties,
        uint controlCode);

    [LibraryImport("advapi32.dll", EntryPoint = "EnableTraceEx2")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint EnableTraceEx2(
        ulong traceHandle,
        in Guid providerId,
        uint controlCode,
        byte level,
        ulong matchAnyKeyword,
        ulong matchAllKeyword,
        uint timeout,
        void* enableParameters);

    [LibraryImport("advapi32.dll", EntryPoint = "OpenTraceW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial ulong OpenTraceW(ref EventTraceLogfileW logfile);

    [LibraryImport("advapi32.dll", EntryPoint = "ProcessTrace")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint ProcessTrace(
        ulong* handleArray,
        uint handleCount,
        long* startTime,
        long* endTime);

    [LibraryImport("advapi32.dll", EntryPoint = "CloseTrace")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint CloseTrace(ulong traceHandle);
}
