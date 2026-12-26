using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

namespace Sandvisor.Core.Interop;

public enum HcsEventType : uint
{
    Invalid = 0x00000000,
    SystemExited = 0x00000001,
    SystemCrashInitiated = 0x00000002,
    SystemCrashReport = 0x00000003,
    SystemRdpEnhancedModeStateChanged = 0x00000004,
    SystemSiloJobCreated = 0x00000005,
    SystemGuestConnectionClosed = 0x00000006,
    ProcessExited = 0x00010000,
    OperationCallback = 0x01000000,
    ServiceDisconnect = 0x02000000,
    GroupVmLifecycle = 0x80000002,
    GroupLiveMigration = 0x80000003,
    GroupOperationInfo = 0xC0000001,
}

[Flags]
public enum HcsEventOptions : uint
{
    None = 0x00000000,
    EnableOperationCallbacks = 0x00000001,
    EnableVmLifecycle = 0x00000002,
    EnableLiveMigrationEvents = 0x00000004,
}

public sealed record HcsEventNotification(
    HcsEventType Type,
    string? EventData,
    nint OperationHandle);

public sealed class HcsOperationException : Exception
{
    public HcsOperationException()
        : base("An HCS operation failed.")
    {
        OperationName = string.Empty;
    }

    public HcsOperationException(string message)
        : base(message)
    {
        OperationName = string.Empty;
    }

    public HcsOperationException(string message, Exception innerException)
        : base(message, innerException)
    {
        OperationName = string.Empty;
    }

    public HcsOperationException(string operationName, int hResult, string? resultDocument)
        : base(FormatMessage(operationName, hResult, resultDocument, out string? parsedDetails))
    {
        HResult = hResult;
        OperationName = operationName;
        ResultDocument = resultDocument;
        ErrorDetails = parsedDetails;
    }

    public string OperationName { get; }

    public string? ResultDocument { get; }

    public string? ErrorDetails { get; }

    private static string FormatMessage(
        string operationName,
        int hResult,
        string? resultDocument,
        out string? parsedDetails)
    {
        parsedDetails = ParseErrorDocument(resultDocument);
        string hexCode = string.Create(CultureInfo.InvariantCulture, $"0x{unchecked((uint)hResult):X8}");

        if (!string.IsNullOrWhiteSpace(parsedDetails))
        {
            return $"HCS operation '{operationName}' failed with HRESULT {hexCode}: {parsedDetails}";
        }

        if (!string.IsNullOrWhiteSpace(resultDocument))
        {
            return $"HCS operation '{operationName}' failed with HRESULT {hexCode}. Result: {resultDocument}";
        }

        return $"HCS operation '{operationName}' failed with HRESULT {hexCode}.";
    }

    private static string? ParseErrorDocument(string? resultDocument)
    {
        if (string.IsNullOrWhiteSpace(resultDocument))
        {
            return null;
        }

        try
        {
            using JsonDocument doc = JsonDocument.Parse(resultDocument);
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return null;
            }

            var builder = new StringBuilder();

            if (root.TryGetProperty("ErrorMessage", out JsonElement errorMessageElement)
                && errorMessageElement.ValueKind == JsonValueKind.String)
            {
                string? errorMessage = errorMessageElement.GetString();
                if (!string.IsNullOrWhiteSpace(errorMessage))
                {
                    builder.Append(errorMessage.Trim());
                }
            }

            if (root.TryGetProperty("ErrorEvents", out JsonElement eventsElement)
                && eventsElement.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement eventElement in eventsElement.EnumerateArray())
                {
                    if (eventElement.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }

                    if (eventElement.TryGetProperty("Message", out JsonElement eventMessageElement)
                        && eventMessageElement.ValueKind == JsonValueKind.String)
                    {
                        string? eventMessage = eventMessageElement.GetString();
                        if (!string.IsNullOrWhiteSpace(eventMessage))
                        {
                            if (builder.Length > 0)
                            {
                                builder.Append(" | ");
                            }

                            builder.Append(eventMessage.Trim());
                        }
                    }
                }
            }

            return builder.Length > 0 ? builder.ToString() : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }
}

public sealed class SafeHcsSystemHandle : SafeHandle
{
    public SafeHcsSystemHandle()
        : base(nint.Zero, ownsHandle: true)
    {
    }

    internal SafeHcsSystemHandle(nint existingHandle, bool ownsHandle = true)
        : base(nint.Zero, ownsHandle)
    {
        SetHandle(existingHandle);
    }

    public override bool IsInvalid => handle == nint.Zero;

    protected override bool ReleaseHandle()
    {
        ComputeCore.CloseComputeSystemHandle(handle);
        return true;
    }
}

public sealed class SafeHcsOperationHandle : SafeHandle
{
    public SafeHcsOperationHandle()
        : base(nint.Zero, ownsHandle: true)
    {
    }

    internal SafeHcsOperationHandle(nint existingHandle, bool ownsHandle = true)
        : base(nint.Zero, ownsHandle)
    {
        SetHandle(existingHandle);
    }

    public override bool IsInvalid => handle == nint.Zero;

    protected override bool ReleaseHandle()
    {
        ComputeCore.CloseOperationHandle(handle);
        return true;
    }
}

public sealed class SafeHcsCallbackHandle : SafeHandle
{
    private readonly SafeHcsSystemHandle? _systemHandle;

    public SafeHcsCallbackHandle()
        : base(nint.Zero, ownsHandle: true)
    {
    }

    internal SafeHcsCallbackHandle(SafeHcsSystemHandle systemHandle, nint contextHandle)
        : base(nint.Zero, ownsHandle: true)
    {
        _systemHandle = systemHandle;
        SetHandle(contextHandle);
    }

    public override bool IsInvalid => handle == nint.Zero;

    protected override bool ReleaseHandle()
    {
        GCHandle gcHandle = GCHandle.FromIntPtr(handle);

        try
        {
            if (gcHandle.Target is ComputeCore.CallbackState callbackState)
            {
                callbackState.Deactivate();
            }

            if (_systemHandle is not null)
            {
                ComputeCore.ClearComputeSystemCallback(_systemHandle.DangerousGetHandle());
            }
        }
        finally
        {
            if (gcHandle.IsAllocated)
            {
                gcHandle.Free();
            }

            _systemHandle?.DangerousRelease();
        }

        return true;
    }
}

public static partial class ComputeCore
{
    [StructLayout(LayoutKind.Sequential)]
    private struct HcsEventNative
    {
        public HcsEventType Type;
        public nint EventData;
        public nint Operation;
    }

    private sealed class AsyncOperationState
    {
        private nint _operationHandle;
        private int _refCount;

        public AsyncOperationState(string operationName)
        {
            OperationName = operationName;
        }

        public string OperationName { get; }

        public TaskCompletionSource<string?> CompletionSource { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public void AttachOperation(nint operationHandle)
        {
            _operationHandle = operationHandle;
            Volatile.Write(ref _refCount, 1);
        }

        public void TryCancelOperation()
        {
            while (true)
            {
                int current = Volatile.Read(ref _refCount);
                if (current <= 0)
                {
                    return;
                }

                if (Interlocked.CompareExchange(ref _refCount, current + 1, current) == current)
                {
                    break;
                }
            }

            try
            {
                nint handle = _operationHandle;
                if (handle != nint.Zero)
                {
                    _ = NativeMethods.HcsCancelOperationRaw(handle);
                }
            }
            finally
            {
                ReleaseOperationReference();
            }
        }

        public void ReleaseOperationReference()
        {
            if (Interlocked.Decrement(ref _refCount) == 0)
            {
                nint handle = Interlocked.Exchange(ref _operationHandle, nint.Zero);
                if (handle != nint.Zero)
                {
                    NativeMethods.HcsCloseOperation(handle);
                }
            }
        }
    }

    internal sealed class CallbackState
    {
        private readonly Action<HcsEventNotification> _callback;
        private int _isActive = 1;

        public CallbackState(Action<HcsEventNotification> callback)
        {
            _callback = callback;
        }

        public void Deactivate()
        {
            Volatile.Write(ref _isActive, 0);
        }

        public void Invoke(HcsEventNotification notification)
        {
            if (Volatile.Read(ref _isActive) == 0)
            {
                return;
            }

            _callback(notification);
        }
    }

    private static unsafe partial class NativeMethods
    {
        private const string ComputeCoreDll = "computecore.dll";
        private const string Kernel32Dll = "kernel32.dll";

        [LibraryImport(ComputeCoreDll)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial nint HcsCreateOperation(
            nint context,
            delegate* unmanaged[Stdcall]<nint, nint, void> callback);

        [LibraryImport(ComputeCoreDll)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial void HcsCloseOperation(nint operation);

        [LibraryImport(ComputeCoreDll)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcsGetOperationResult(
            nint operation,
            out nint resultDocument);

        [LibraryImport(ComputeCoreDll)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcsWaitForOperationResult(
            SafeHcsOperationHandle operation,
            uint timeoutMs,
            out nint resultDocument);

        [LibraryImport(ComputeCoreDll)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcsCancelOperation(SafeHcsOperationHandle operation);

        [LibraryImport(ComputeCoreDll, EntryPoint = "HcsCancelOperation")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcsCancelOperationRaw(nint operation);

        [LibraryImport(ComputeCoreDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcsCreateComputeSystem(
            string id,
            string configuration,
            nint operation,
            nint securityDescriptor,
            out nint computeSystem);

        [LibraryImport(ComputeCoreDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcsOpenComputeSystem(
            string id,
            uint requestedAccess,
            out nint computeSystem);

        [LibraryImport(ComputeCoreDll)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial void HcsCloseComputeSystem(nint computeSystem);

        [LibraryImport(ComputeCoreDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcsStartComputeSystem(
            SafeHcsSystemHandle computeSystem,
            nint operation,
            string? options);

        [LibraryImport(ComputeCoreDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcsShutDownComputeSystem(
            SafeHcsSystemHandle computeSystem,
            nint operation,
            string? options);

        [LibraryImport(ComputeCoreDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcsTerminateComputeSystem(
            SafeHcsSystemHandle computeSystem,
            nint operation,
            string? options);

        [LibraryImport(ComputeCoreDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcsPauseComputeSystem(
            SafeHcsSystemHandle computeSystem,
            nint operation,
            string? options);

        [LibraryImport(ComputeCoreDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcsResumeComputeSystem(
            SafeHcsSystemHandle computeSystem,
            nint operation,
            string? options);

        [LibraryImport(ComputeCoreDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcsSaveComputeSystem(
            SafeHcsSystemHandle computeSystem,
            nint operation,
            string? options);

        [LibraryImport(ComputeCoreDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcsGetComputeSystemProperties(
            SafeHcsSystemHandle computeSystem,
            nint operation,
            string? propertyQuery);

        [LibraryImport(ComputeCoreDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcsModifyComputeSystem(
            SafeHcsSystemHandle computeSystem,
            nint operation,
            string configuration,
            nint identity);

        [LibraryImport(ComputeCoreDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcsEnumerateComputeSystems(
            string? query,
            nint operation);

        [LibraryImport(ComputeCoreDll)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcsWaitForComputeSystemExit(
            SafeHcsSystemHandle computeSystem,
            uint timeoutMs,
            out nint result);

        [LibraryImport(ComputeCoreDll)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcsSetComputeSystemCallback(
            nint computeSystem,
            HcsEventOptions callbackOptions,
            nint context,
            delegate* unmanaged[Stdcall]<HcsEventNative*, nint, void> callback);

        [LibraryImport(ComputeCoreDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcsCreateEmptyGuestStateFile(string guestStateFilePath);

        [LibraryImport(ComputeCoreDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcsCreateEmptyRuntimeStateFile(string runtimeStateFilePath);

        [LibraryImport(ComputeCoreDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcsGrantVmAccess(string vmId, string filePath);

        [LibraryImport(ComputeCoreDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcsRevokeVmAccess(string vmId, string filePath);

        [LibraryImport(ComputeCoreDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcsGrantVmGroupAccess(string filePath);

        [LibraryImport(Kernel32Dll)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial nint LocalFree(nint hMem);
    }

    public const uint GenericAllAccess = 0x10000000;
    public const uint InfiniteTimeout = uint.MaxValue;

    public const int HcsErrorTerminatedDuringStart = unchecked((int)0x80370100);
    public const int HcsErrorHyperVNotInstalled = unchecked((int)0x80370102);
    public const int HcsErrorInvalidState = unchecked((int)0x80370105);
    public const int HcsErrorTerminated = unchecked((int)0x80370107);
    public const int HcsErrorSystemNotFound = unchecked((int)0x8037010E);
    public const int HcsErrorSystemAlreadyStopped = unchecked((int)0x80370110);
    public const int HcsErrorOperationPending = unchecked((int)0x80370117);
    public const int HcsErrorOperationTimeout = unchecked((int)0x80370118);
    public const int Win32WaitTimeout = unchecked((int)0x80070102);
    public const int Win32ErrorTimeout = unchecked((int)0x800705B4);

    public static unsafe SafeHcsOperationHandle CreateOperation()
    {
        nint rawHandle = NativeMethods.HcsCreateOperation(nint.Zero, null);
        if (rawHandle == nint.Zero)
        {
            throw new InvalidOperationException("HcsCreateOperation returned a null handle.");
        }

        return new SafeHcsOperationHandle(rawHandle);
    }

    public static string? WaitForOperationResult(
        SafeHcsOperationHandle operation,
        uint timeoutMs = InfiniteTimeout,
        string operationName = nameof(NativeMethods.HcsWaitForOperationResult))
    {
        ArgumentNullException.ThrowIfNull(operation);

        int hr = NativeMethods.HcsWaitForOperationResult(operation, timeoutMs, out nint resultPtr);
        string? resultDocument = ConsumeLocalAllocString(resultPtr);

        if (hr < 0)
        {
            throw new HcsOperationException(operationName, hr, resultDocument);
        }

        return resultDocument;
    }

    public static int CancelOperation(SafeHcsOperationHandle operation)
    {
        ArgumentNullException.ThrowIfNull(operation);
        return NativeMethods.HcsCancelOperation(operation);
    }

    public static async Task<SafeHcsSystemHandle> CreateComputeSystemAsync(
        string id,
        string configurationJson,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(id);
        ArgumentException.ThrowIfNullOrWhiteSpace(configurationJson);
        cancellationToken.ThrowIfCancellationRequested();

        nint rawSystemHandle = nint.Zero;
        var state = new AsyncOperationState(nameof(NativeMethods.HcsCreateComputeSystem));
        GCHandle gcHandle = GCHandle.Alloc(state);
        nint operation = CreateAsyncOperationHandle(gcHandle);
        state.AttachOperation(operation);

        int hr = NativeMethods.HcsCreateComputeSystem(
            id,
            configurationJson,
            operation,
            nint.Zero,
            out rawSystemHandle);

        if (hr < 0)
        {
            if (rawSystemHandle != nint.Zero)
            {
                NativeMethods.HcsCloseComputeSystem(rawSystemHandle);
            }

            state.ReleaseOperationReference();
            gcHandle.Free();
            throw new HcsOperationException(nameof(NativeMethods.HcsCreateComputeSystem), hr, resultDocument: null);
        }

        var systemHandle = new SafeHcsSystemHandle(rawSystemHandle);

        try
        {
            _ = await AwaitOperationStateAsync(state, cancellationToken).ConfigureAwait(false);
            return systemHandle;
        }
        catch (OperationCanceledException)
        {
            try
            {
                using var terminateCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                await TerminateComputeSystemAsync(systemHandle, optionsJson: null, terminateCts.Token)
                    .ConfigureAwait(false);
            }
            catch (HcsOperationException)
            {
                // Best-effort cleanup if HCS created the compute system before cancellation took effect.
            }
            catch (OperationCanceledException)
            {
                // Best-effort cleanup timed out.
            }

            systemHandle.Dispose();
            throw;
        }
        catch
        {
            systemHandle.Dispose();
            throw;
        }
    }

    public static SafeHcsSystemHandle OpenComputeSystem(string id)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(id);

        int hr = NativeMethods.HcsOpenComputeSystem(id, GenericAllAccess, out nint rawSystemHandle);
        if (hr < 0)
        {
            throw new HcsOperationException(nameof(NativeMethods.HcsOpenComputeSystem), hr, resultDocument: null);
        }

        return new SafeHcsSystemHandle(rawSystemHandle);
    }

    public static async Task StartComputeSystemAsync(
        SafeHcsSystemHandle computeSystem,
        string? optionsJson = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(computeSystem);
        _ = await ExecuteAsyncOperationAsync(
            nameof(NativeMethods.HcsStartComputeSystem),
            operation => NativeMethods.HcsStartComputeSystem(computeSystem, operation, optionsJson),
            cancellationToken).ConfigureAwait(false);
    }

    public static async Task ShutDownComputeSystemAsync(
        SafeHcsSystemHandle computeSystem,
        string? optionsJson = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(computeSystem);
        _ = await ExecuteAsyncOperationAsync(
            nameof(NativeMethods.HcsShutDownComputeSystem),
            operation => NativeMethods.HcsShutDownComputeSystem(computeSystem, operation, optionsJson),
            cancellationToken).ConfigureAwait(false);
    }

    public static async Task TerminateComputeSystemAsync(
        SafeHcsSystemHandle computeSystem,
        string? optionsJson = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(computeSystem);
        _ = await ExecuteAsyncOperationAsync(
            nameof(NativeMethods.HcsTerminateComputeSystem),
            operation => NativeMethods.HcsTerminateComputeSystem(computeSystem, operation, optionsJson),
            cancellationToken).ConfigureAwait(false);
    }

    public static async Task PauseComputeSystemAsync(
        SafeHcsSystemHandle computeSystem,
        string? optionsJson = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(computeSystem);
        _ = await ExecuteAsyncOperationAsync(
            nameof(NativeMethods.HcsPauseComputeSystem),
            operation => NativeMethods.HcsPauseComputeSystem(computeSystem, operation, optionsJson),
            cancellationToken).ConfigureAwait(false);
    }

    public static async Task ResumeComputeSystemAsync(
        SafeHcsSystemHandle computeSystem,
        string? optionsJson = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(computeSystem);
        _ = await ExecuteAsyncOperationAsync(
            nameof(NativeMethods.HcsResumeComputeSystem),
            operation => NativeMethods.HcsResumeComputeSystem(computeSystem, operation, optionsJson),
            cancellationToken).ConfigureAwait(false);
    }

    public static async Task SaveComputeSystemAsync(
        SafeHcsSystemHandle computeSystem,
        string optionsJson,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(computeSystem);
        ArgumentException.ThrowIfNullOrWhiteSpace(optionsJson);
        _ = await ExecuteAsyncOperationAsync(
            nameof(NativeMethods.HcsSaveComputeSystem),
            operation => NativeMethods.HcsSaveComputeSystem(computeSystem, operation, optionsJson),
            cancellationToken).ConfigureAwait(false);
    }

    public static async Task<string> GetComputeSystemPropertiesAsync(
        SafeHcsSystemHandle computeSystem,
        string? propertyQueryJson = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(computeSystem);
        string? result = await ExecuteAsyncOperationAsync(
            nameof(NativeMethods.HcsGetComputeSystemProperties),
            operation => NativeMethods.HcsGetComputeSystemProperties(computeSystem, operation, propertyQueryJson),
            cancellationToken).ConfigureAwait(false);

        return result ?? string.Empty;
    }

    public static async Task ModifyComputeSystemAsync(
        SafeHcsSystemHandle computeSystem,
        string configurationJson,
        nint identityToken = 0,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(computeSystem);
        ArgumentException.ThrowIfNullOrWhiteSpace(configurationJson);
        _ = await ExecuteAsyncOperationAsync(
            nameof(NativeMethods.HcsModifyComputeSystem),
            operation => NativeMethods.HcsModifyComputeSystem(computeSystem, operation, configurationJson, identityToken),
            cancellationToken).ConfigureAwait(false);
    }

    public static async Task<string> EnumerateComputeSystemsAsync(
        string? queryJson = null,
        CancellationToken cancellationToken = default)
    {
        string? result = await ExecuteAsyncOperationAsync(
            nameof(NativeMethods.HcsEnumerateComputeSystems),
            operation => NativeMethods.HcsEnumerateComputeSystems(queryJson, operation),
            cancellationToken).ConfigureAwait(false);

        return result ?? "[]";
    }

    public static string? WaitForComputeSystemExit(
        SafeHcsSystemHandle computeSystem,
        uint timeoutMs = InfiniteTimeout)
    {
        ArgumentNullException.ThrowIfNull(computeSystem);

        int hr = NativeMethods.HcsWaitForComputeSystemExit(computeSystem, timeoutMs, out nint resultPtr);
        string? resultDocument = ConsumeLocalAllocString(resultPtr);

        if (hr < 0)
        {
            throw new HcsOperationException(nameof(NativeMethods.HcsWaitForComputeSystemExit), hr, resultDocument);
        }

        return resultDocument;
    }

    public static async Task<string?> WaitForComputeSystemExitAsync(
        SafeHcsSystemHandle computeSystem,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(computeSystem);
        cancellationToken.ThrowIfCancellationRequested();

        var exitCompletion = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);

        void OnEvent(HcsEventNotification notification)
        {
            if (notification.Type is HcsEventType.SystemExited or HcsEventType.ServiceDisconnect)
            {
                exitCompletion.TrySetResult(notification.EventData);
            }
        }

        SafeHcsCallbackHandle callbackHandle;
        try
        {
            callbackHandle = SetComputeSystemCallback(computeSystem, HcsEventOptions.None, OnEvent);
        }
        catch (HcsOperationException ex) when (ex.HResult is HcsErrorSystemAlreadyStopped or HcsErrorTerminated or HcsErrorInvalidState)
        {
            return TryProbeExitStatus(computeSystem, out string? immediateExit) ? immediateExit : null;
        }

        using (callbackHandle)
        {
            if (TryProbeExitStatus(computeSystem, out string? alreadyExitedResult))
            {
                return alreadyExitedResult;
            }

            using CancellationTokenRegistration registration = cancellationToken.Register(
                static state =>
                {
                    (TaskCompletionSource<string?> tcs, CancellationToken ct) =
                        ((TaskCompletionSource<string?>, CancellationToken))state!;
                    tcs.TrySetCanceled(ct);
                },
                (exitCompletion, cancellationToken));

            return await exitCompletion.Task.ConfigureAwait(false);
        }
    }

    public static unsafe SafeHcsCallbackHandle SetComputeSystemCallback(
        SafeHcsSystemHandle computeSystem,
        HcsEventOptions callbackOptions,
        Action<HcsEventNotification> callback)
    {
        ArgumentNullException.ThrowIfNull(computeSystem);
        ArgumentNullException.ThrowIfNull(callback);

        bool refAdded = false;
        computeSystem.DangerousAddRef(ref refAdded);

        var callbackState = new CallbackState(callback);
        GCHandle gcHandle = GCHandle.Alloc(callbackState);
        nint contextPtr = GCHandle.ToIntPtr(gcHandle);

        try
        {
            int hr = NativeMethods.HcsSetComputeSystemCallback(
                computeSystem.DangerousGetHandle(),
                callbackOptions,
                contextPtr,
                &OnSystemEvent);

            if (hr < 0)
            {
                throw new HcsOperationException(
                    nameof(NativeMethods.HcsSetComputeSystemCallback),
                    hr,
                    resultDocument: null);
            }

            return new SafeHcsCallbackHandle(computeSystem, contextPtr);
        }
        catch
        {
            if (gcHandle.IsAllocated)
            {
                gcHandle.Free();
            }

            if (refAdded)
            {
                computeSystem.DangerousRelease();
            }

            throw;
        }
    }

    public static void UnregisterComputeSystemCallback(SafeHcsCallbackHandle callbackHandle)
    {
        ArgumentNullException.ThrowIfNull(callbackHandle);
        callbackHandle.Dispose();
    }

    public static void UnregisterComputeSystemCallback(SafeHcsSystemHandle computeSystem)
    {
        ArgumentNullException.ThrowIfNull(computeSystem);

        bool refAdded = false;
        computeSystem.DangerousAddRef(ref refAdded);
        try
        {
            ClearComputeSystemCallback(computeSystem.DangerousGetHandle());
        }
        finally
        {
            if (refAdded)
            {
                computeSystem.DangerousRelease();
            }
        }
    }

    public static void CreateEmptyGuestStateFile(string guestStateFilePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(guestStateFilePath);

        int hr = NativeMethods.HcsCreateEmptyGuestStateFile(guestStateFilePath);
        if (hr < 0)
        {
            throw new HcsOperationException(
                nameof(NativeMethods.HcsCreateEmptyGuestStateFile),
                hr,
                resultDocument: null);
        }
    }

    public static void CreateEmptyRuntimeStateFile(string runtimeStateFilePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(runtimeStateFilePath);

        int hr = NativeMethods.HcsCreateEmptyRuntimeStateFile(runtimeStateFilePath);
        if (hr < 0)
        {
            throw new HcsOperationException(
                nameof(NativeMethods.HcsCreateEmptyRuntimeStateFile),
                hr,
                resultDocument: null);
        }
    }

    public static void GrantVmAccess(string vmId, string filePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vmId);
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);

        int hr = NativeMethods.HcsGrantVmAccess(vmId, filePath);
        if (hr < 0)
        {
            throw new HcsOperationException(nameof(NativeMethods.HcsGrantVmAccess), hr, resultDocument: null);
        }
    }

    public static void RevokeVmAccess(string vmId, string filePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vmId);
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);

        int hr = NativeMethods.HcsRevokeVmAccess(vmId, filePath);
        if (hr < 0)
        {
            throw new HcsOperationException(nameof(NativeMethods.HcsRevokeVmAccess), hr, resultDocument: null);
        }
    }

    public static void GrantVmGroupAccess(string filePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);

        int hr = NativeMethods.HcsGrantVmGroupAccess(filePath);
        if (hr < 0)
        {
            throw new HcsOperationException(nameof(NativeMethods.HcsGrantVmGroupAccess), hr, resultDocument: null);
        }
    }

    internal static void CloseComputeSystemHandle(nint computeSystem)
    {
        if (computeSystem != nint.Zero)
        {
            NativeMethods.HcsCloseComputeSystem(computeSystem);
        }
    }

    internal static void CloseOperationHandle(nint operation)
    {
        if (operation != nint.Zero)
        {
            NativeMethods.HcsCloseOperation(operation);
        }
    }

    internal static unsafe void ClearComputeSystemCallback(nint computeSystem)
    {
        if (computeSystem == nint.Zero)
        {
            return;
        }

        // HCS V2 (computecore.dll) clears callbacks via HcsSetComputeSystemCallback with null;
        // if a build rejects a null pointer, swap to a stateless no-op function pointer so the
        // previous GCHandle context can always be freed safely.
        int hr = NativeMethods.HcsSetComputeSystemCallback(
            computeSystem,
            HcsEventOptions.None,
            nint.Zero,
            null);

        if (hr < 0)
        {
            _ = NativeMethods.HcsSetComputeSystemCallback(
                computeSystem,
                HcsEventOptions.None,
                nint.Zero,
                &OnNoOpSystemEvent);
        }
    }

    private static bool TryProbeExitStatus(SafeHcsSystemHandle computeSystem, out string? exitDocument)
    {
        int hr = NativeMethods.HcsWaitForComputeSystemExit(computeSystem, timeoutMs: 0, out nint resultPtr);
        string? resultDocument = ConsumeLocalAllocString(resultPtr);

        if (hr >= 0)
        {
            exitDocument = resultDocument;
            return true;
        }

        if (hr is HcsErrorOperationTimeout or Win32ErrorTimeout or Win32WaitTimeout)
        {
            exitDocument = null;
            return false;
        }

        if (hr is HcsErrorSystemAlreadyStopped or HcsErrorTerminated or HcsErrorSystemNotFound)
        {
            exitDocument = resultDocument;
            return true;
        }

        throw new HcsOperationException(nameof(NativeMethods.HcsWaitForComputeSystemExit), hr, resultDocument);
    }

    private static async Task<string?> ExecuteAsyncOperationAsync(
        string operationName,
        Func<nint, int> startNativeCall,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var state = new AsyncOperationState(operationName);
        GCHandle gcHandle = GCHandle.Alloc(state);
        nint operation = CreateAsyncOperationHandle(gcHandle);
        state.AttachOperation(operation);

        int hr;
        try
        {
            hr = startNativeCall(operation);
        }
        catch
        {
            state.ReleaseOperationReference();
            gcHandle.Free();
            throw;
        }

        if (hr < 0)
        {
            state.ReleaseOperationReference();
            gcHandle.Free();
            throw new HcsOperationException(operationName, hr, resultDocument: null);
        }

        return await AwaitOperationStateAsync(state, cancellationToken).ConfigureAwait(false);
    }

    private static async Task<string?> AwaitOperationStateAsync(
        AsyncOperationState state,
        CancellationToken cancellationToken)
    {
        if (!cancellationToken.CanBeCanceled)
        {
            return await state.CompletionSource.Task.ConfigureAwait(false);
        }

        using CancellationTokenRegistration registration = cancellationToken.Register(
            static arg =>
            {
                (AsyncOperationState opState, CancellationToken ct) =
                    ((AsyncOperationState, CancellationToken))arg!;
                opState.TryCancelOperation();
                opState.CompletionSource.TrySetCanceled(ct);
            },
            (state, cancellationToken));

        return await state.CompletionSource.Task.ConfigureAwait(false);
    }

    private static unsafe nint CreateAsyncOperationHandle(GCHandle gcHandle)
    {
        nint operation = NativeMethods.HcsCreateOperation(
            GCHandle.ToIntPtr(gcHandle),
            &OnOperationCompleted);

        if (operation == nint.Zero)
        {
            gcHandle.Free();
            throw new InvalidOperationException("HcsCreateOperation returned a null handle.");
        }

        return operation;
    }

    private static string? ConsumeLocalAllocString(nint nativePtr)
    {
        if (nativePtr == nint.Zero)
        {
            return null;
        }

        try
        {
            return Marshal.PtrToStringUni(nativePtr);
        }
        finally
        {
            _ = NativeMethods.LocalFree(nativePtr);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static void OnOperationCompleted(nint operation, nint context)
    {
        AsyncOperationState? state = null;

        if (context != nint.Zero)
        {
            GCHandle gcHandle = GCHandle.FromIntPtr(context);
            state = gcHandle.Target as AsyncOperationState;
            gcHandle.Free();
        }

        int hr = NativeMethods.HcsGetOperationResult(operation, out nint resultPtr);
        string? resultDocument = ConsumeLocalAllocString(resultPtr);

        if (state is null)
        {
            NativeMethods.HcsCloseOperation(operation);
            return;
        }

        state.ReleaseOperationReference();

        if (hr >= 0)
        {
            state.CompletionSource.TrySetResult(resultDocument);
        }
        else
        {
            state.CompletionSource.TrySetException(
                new HcsOperationException(state.OperationName, hr, resultDocument));
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static unsafe void OnSystemEvent(HcsEventNative* eventPtr, nint context)
    {
        try
        {
            if (eventPtr is null || context == nint.Zero)
            {
                return;
            }

            GCHandle gcHandle = GCHandle.FromIntPtr(context);
            if (gcHandle.Target is not CallbackState callbackState)
            {
                return;
            }

            string? eventData = eventPtr->EventData != nint.Zero
                ? Marshal.PtrToStringUni(eventPtr->EventData)
                : null;

            var notification = new HcsEventNotification(
                eventPtr->Type,
                eventData,
                eventPtr->Operation);

            callbackState.Invoke(notification);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Never allow managed exceptions to unwind across the native HCS callback boundary.
            _ = ex;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static unsafe void OnNoOpSystemEvent(HcsEventNative* eventPtr, nint context)
    {
    }
}
