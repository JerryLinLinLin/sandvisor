using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

namespace Sandvisor.Core.Interop;

public sealed class HcnOperationException : Exception
{
    public HcnOperationException()
        : base("An HCN operation failed.")
    {
        OperationName = string.Empty;
    }

    public HcnOperationException(string message)
        : base(message)
    {
        OperationName = string.Empty;
    }

    public HcnOperationException(string message, Exception innerException)
        : base(message, innerException)
    {
        OperationName = string.Empty;
    }

    public HcnOperationException(string operationName, int hResult, string? errorRecord)
        : base(FormatMessage(operationName, hResult, errorRecord, out string? parsedDetails))
    {
        HResult = hResult;
        OperationName = operationName;
        ErrorRecord = errorRecord;
        ErrorDetails = parsedDetails;
    }

    public string OperationName { get; }

    public string? ErrorRecord { get; }

    public string? ErrorDetails { get; }

    private static string FormatMessage(
        string operationName,
        int hResult,
        string? errorRecord,
        out string? parsedDetails)
    {
        parsedDetails = ParseErrorRecord(errorRecord);
        string hexCode = string.Create(CultureInfo.InvariantCulture, $"0x{unchecked((uint)hResult):X8}");

        if (!string.IsNullOrWhiteSpace(parsedDetails))
        {
            return $"HCN operation '{operationName}' failed with HRESULT {hexCode}: {parsedDetails}";
        }

        if (!string.IsNullOrWhiteSpace(errorRecord))
        {
            return $"HCN operation '{operationName}' failed with HRESULT {hexCode}. ErrorRecord: {errorRecord}";
        }

        return $"HCN operation '{operationName}' failed with HRESULT {hexCode}.";
    }

    private static string? ParseErrorRecord(string? errorRecord)
    {
        if (string.IsNullOrWhiteSpace(errorRecord))
        {
            return null;
        }

        try
        {
            using JsonDocument doc = JsonDocument.Parse(errorRecord);
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return null;
            }

            var builder = new StringBuilder();

            AppendStringProperty(root, "Error", builder);
            AppendStringProperty(root, "ErrorMessage", builder);
            AppendStringProperty(root, "Message", builder);

            if (root.TryGetProperty("ErrorEvents", out JsonElement eventsElement)
                && eventsElement.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in eventsElement.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.Object)
                    {
                        AppendStringProperty(item, "Message", builder);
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

    private static void AppendStringProperty(JsonElement obj, string propertyName, StringBuilder builder)
    {
        if (!obj.TryGetProperty(propertyName, out JsonElement element)
            || element.ValueKind != JsonValueKind.String)
        {
            return;
        }

        string? value = element.GetString();
        if (string.IsNullOrWhiteSpace(value))
        {
            return;
        }

        if (builder.Length > 0)
        {
            builder.Append(" | ");
        }

        builder.Append(value.Trim());
    }
}

public sealed class SafeHcnNetworkHandle : SafeHandle
{
    public SafeHcnNetworkHandle()
        : base(nint.Zero, ownsHandle: true)
    {
    }

    internal SafeHcnNetworkHandle(nint existingHandle, bool ownsHandle = true)
        : base(nint.Zero, ownsHandle)
    {
        SetHandle(existingHandle);
    }

    public override bool IsInvalid => handle == nint.Zero;

    protected override bool ReleaseHandle()
    {
        return ComputeNetwork.CloseNetworkHandle(handle) >= 0;
    }
}

public sealed class SafeHcnEndpointHandle : SafeHandle
{
    public SafeHcnEndpointHandle()
        : base(nint.Zero, ownsHandle: true)
    {
    }

    internal SafeHcnEndpointHandle(nint existingHandle, bool ownsHandle = true)
        : base(nint.Zero, ownsHandle)
    {
        SetHandle(existingHandle);
    }

    public override bool IsInvalid => handle == nint.Zero;

    protected override bool ReleaseHandle()
    {
        return ComputeNetwork.CloseEndpointHandle(handle) >= 0;
    }
}

public static partial class ComputeNetwork
{
    private static partial class NativeMethods
    {
        private const string ComputeNetworkDll = "computenetwork.dll";

        [LibraryImport(ComputeNetworkDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcnEnumerateNetworks(
            string query,
            out nint networks,
            out nint errorRecord);

        [LibraryImport(ComputeNetworkDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcnCreateNetwork(
            in Guid id,
            string settings,
            out nint network,
            out nint errorRecord);

        [LibraryImport(ComputeNetworkDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcnOpenNetwork(
            in Guid id,
            out nint network,
            out nint errorRecord);

        [LibraryImport(ComputeNetworkDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcnModifyNetwork(
            SafeHcnNetworkHandle network,
            string settings,
            out nint errorRecord);

        [LibraryImport(ComputeNetworkDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcnQueryNetworkProperties(
            SafeHcnNetworkHandle network,
            string query,
            out nint properties,
            out nint errorRecord);

        [LibraryImport(ComputeNetworkDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcnDeleteNetwork(
            in Guid id,
            out nint errorRecord);

        [LibraryImport(ComputeNetworkDll)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcnCloseNetwork(nint network);

        [LibraryImport(ComputeNetworkDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcnEnumerateEndpoints(
            string query,
            out nint endpoints,
            out nint errorRecord);

        [LibraryImport(ComputeNetworkDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcnCreateEndpoint(
            SafeHcnNetworkHandle network,
            in Guid id,
            string settings,
            out nint endpoint,
            out nint errorRecord);

        [LibraryImport(ComputeNetworkDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcnOpenEndpoint(
            in Guid id,
            out nint endpoint,
            out nint errorRecord);

        [LibraryImport(ComputeNetworkDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcnModifyEndpoint(
            SafeHcnEndpointHandle endpoint,
            string settings,
            out nint errorRecord);

        [LibraryImport(ComputeNetworkDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcnQueryEndpointProperties(
            SafeHcnEndpointHandle endpoint,
            string query,
            out nint properties,
            out nint errorRecord);

        [LibraryImport(ComputeNetworkDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcnQueryEndpointStats(
            SafeHcnEndpointHandle endpoint,
            string query,
            out nint stats,
            out nint errorRecord);

        [LibraryImport(ComputeNetworkDll, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcnDeleteEndpoint(
            in Guid id,
            out nint errorRecord);

        [LibraryImport(ComputeNetworkDll)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int HcnCloseEndpoint(nint endpoint);
    }

    public const int HcnErrorNetworkNotFound = unchecked((int)0x803B0001);
    public const int HcnErrorEndpointNotFound = unchecked((int)0x803B0002);
    public const int HcnErrorNetworkAlreadyExists = unchecked((int)0x803B0010);
    public const int HcnErrorEndpointAlreadyAttached = unchecked((int)0x803B0014);
    public const int HcnErrorInvalidJson = unchecked((int)0x803B001B);
    public const int HcnErrorEntityHasReferences = unchecked((int)0x803B002C);

    public static string EnumerateNetworks(string queryJson)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(queryJson);

        int hr = NativeMethods.HcnEnumerateNetworks(queryJson, out nint networksPtr, out nint errorPtr);
        string? networksJson = ConsumeCoTaskMemString(networksPtr);
        string? errorRecord = ConsumeCoTaskMemString(errorPtr);

        if (hr < 0)
        {
            throw new HcnOperationException(nameof(NativeMethods.HcnEnumerateNetworks), hr, errorRecord);
        }

        return networksJson ?? "[]";
    }

    public static SafeHcnNetworkHandle CreateNetwork(Guid id, string settingsJson)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(settingsJson);

        int hr = NativeMethods.HcnCreateNetwork(in id, settingsJson, out nint networkHandle, out nint errorPtr);
        string? errorRecord = ConsumeCoTaskMemString(errorPtr);

        if (hr < 0)
        {
            if (networkHandle != nint.Zero)
            {
                _ = NativeMethods.HcnCloseNetwork(networkHandle);
            }

            throw new HcnOperationException(nameof(NativeMethods.HcnCreateNetwork), hr, errorRecord);
        }

        return new SafeHcnNetworkHandle(networkHandle);
    }

    public static SafeHcnNetworkHandle OpenNetwork(Guid id)
    {
        int hr = NativeMethods.HcnOpenNetwork(in id, out nint networkHandle, out nint errorPtr);
        string? errorRecord = ConsumeCoTaskMemString(errorPtr);

        if (hr < 0)
        {
            if (networkHandle != nint.Zero)
            {
                _ = NativeMethods.HcnCloseNetwork(networkHandle);
            }

            throw new HcnOperationException(nameof(NativeMethods.HcnOpenNetwork), hr, errorRecord);
        }

        return new SafeHcnNetworkHandle(networkHandle);
    }

    public static void ModifyNetwork(SafeHcnNetworkHandle network, string settingsJson)
    {
        ArgumentNullException.ThrowIfNull(network);
        ArgumentException.ThrowIfNullOrWhiteSpace(settingsJson);

        int hr = NativeMethods.HcnModifyNetwork(network, settingsJson, out nint errorPtr);
        string? errorRecord = ConsumeCoTaskMemString(errorPtr);

        if (hr < 0)
        {
            throw new HcnOperationException(nameof(NativeMethods.HcnModifyNetwork), hr, errorRecord);
        }
    }

    public static string QueryNetworkProperties(SafeHcnNetworkHandle network, string queryJson)
    {
        ArgumentNullException.ThrowIfNull(network);
        ArgumentException.ThrowIfNullOrWhiteSpace(queryJson);

        int hr = NativeMethods.HcnQueryNetworkProperties(
            network,
            queryJson,
            out nint propertiesPtr,
            out nint errorPtr);

        string? propertiesJson = ConsumeCoTaskMemString(propertiesPtr);
        string? errorRecord = ConsumeCoTaskMemString(errorPtr);

        if (hr < 0)
        {
            throw new HcnOperationException(nameof(NativeMethods.HcnQueryNetworkProperties), hr, errorRecord);
        }

        return propertiesJson ?? "{}";
    }

    public static void DeleteNetwork(Guid id)
    {
        int hr = NativeMethods.HcnDeleteNetwork(in id, out nint errorPtr);
        string? errorRecord = ConsumeCoTaskMemString(errorPtr);

        if (hr < 0)
        {
            throw new HcnOperationException(nameof(NativeMethods.HcnDeleteNetwork), hr, errorRecord);
        }
    }

    public static string EnumerateEndpoints(string queryJson)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(queryJson);

        int hr = NativeMethods.HcnEnumerateEndpoints(queryJson, out nint endpointsPtr, out nint errorPtr);
        string? endpointsJson = ConsumeCoTaskMemString(endpointsPtr);
        string? errorRecord = ConsumeCoTaskMemString(errorPtr);

        if (hr < 0)
        {
            throw new HcnOperationException(nameof(NativeMethods.HcnEnumerateEndpoints), hr, errorRecord);
        }

        return endpointsJson ?? "[]";
    }

    public static SafeHcnEndpointHandle CreateEndpoint(
        SafeHcnNetworkHandle network,
        Guid id,
        string settingsJson)
    {
        ArgumentNullException.ThrowIfNull(network);
        ArgumentException.ThrowIfNullOrWhiteSpace(settingsJson);

        int hr = NativeMethods.HcnCreateEndpoint(
            network,
            in id,
            settingsJson,
            out nint endpointHandle,
            out nint errorPtr);

        string? errorRecord = ConsumeCoTaskMemString(errorPtr);

        if (hr < 0)
        {
            if (endpointHandle != nint.Zero)
            {
                _ = NativeMethods.HcnCloseEndpoint(endpointHandle);
            }

            throw new HcnOperationException(nameof(NativeMethods.HcnCreateEndpoint), hr, errorRecord);
        }

        return new SafeHcnEndpointHandle(endpointHandle);
    }

    public static SafeHcnEndpointHandle OpenEndpoint(Guid id)
    {
        int hr = NativeMethods.HcnOpenEndpoint(in id, out nint endpointHandle, out nint errorPtr);
        string? errorRecord = ConsumeCoTaskMemString(errorPtr);

        if (hr < 0)
        {
            if (endpointHandle != nint.Zero)
            {
                _ = NativeMethods.HcnCloseEndpoint(endpointHandle);
            }

            throw new HcnOperationException(nameof(NativeMethods.HcnOpenEndpoint), hr, errorRecord);
        }

        return new SafeHcnEndpointHandle(endpointHandle);
    }

    public static void ModifyEndpoint(SafeHcnEndpointHandle endpoint, string settingsJson)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentException.ThrowIfNullOrWhiteSpace(settingsJson);

        int hr = NativeMethods.HcnModifyEndpoint(endpoint, settingsJson, out nint errorPtr);
        string? errorRecord = ConsumeCoTaskMemString(errorPtr);

        if (hr < 0)
        {
            throw new HcnOperationException(nameof(NativeMethods.HcnModifyEndpoint), hr, errorRecord);
        }
    }

    public static string QueryEndpointProperties(SafeHcnEndpointHandle endpoint, string queryJson)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentException.ThrowIfNullOrWhiteSpace(queryJson);

        int hr = NativeMethods.HcnQueryEndpointProperties(
            endpoint,
            queryJson,
            out nint propertiesPtr,
            out nint errorPtr);

        string? propertiesJson = ConsumeCoTaskMemString(propertiesPtr);
        string? errorRecord = ConsumeCoTaskMemString(errorPtr);

        if (hr < 0)
        {
            throw new HcnOperationException(nameof(NativeMethods.HcnQueryEndpointProperties), hr, errorRecord);
        }

        return propertiesJson ?? "{}";
    }

    public static string? TryQueryEndpointStats(SafeHcnEndpointHandle endpoint, string queryJson)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentException.ThrowIfNullOrWhiteSpace(queryJson);

        nint statsPtr = nint.Zero;
        nint errorPtr = nint.Zero;
        try
        {
            int hr = NativeMethods.HcnQueryEndpointStats(
                endpoint,
                queryJson,
                out statsPtr,
                out errorPtr);
            if (hr < 0 || statsPtr == nint.Zero)
            {
                return null;
            }

            return Marshal.PtrToStringUni(statsPtr);
        }
        catch (Exception ex) when (ex is EntryPointNotFoundException
            or DllNotFoundException
            or BadImageFormatException)
        {
            return null;
        }
        finally
        {
            if (statsPtr != nint.Zero)
            {
                Marshal.FreeCoTaskMem(statsPtr);
            }

            if (errorPtr != nint.Zero)
            {
                Marshal.FreeCoTaskMem(errorPtr);
            }
        }
    }

    public static void DeleteEndpoint(Guid id)
    {
        int hr = NativeMethods.HcnDeleteEndpoint(in id, out nint errorPtr);
        string? errorRecord = ConsumeCoTaskMemString(errorPtr);

        if (hr < 0)
        {
            throw new HcnOperationException(nameof(NativeMethods.HcnDeleteEndpoint), hr, errorRecord);
        }
    }

    internal static int CloseNetworkHandle(nint network)
    {
        return network == nint.Zero ? 0 : NativeMethods.HcnCloseNetwork(network);
    }

    internal static int CloseEndpointHandle(nint endpoint)
    {
        return endpoint == nint.Zero ? 0 : NativeMethods.HcnCloseEndpoint(endpoint);
    }

    private static string? ConsumeCoTaskMemString(nint nativePtr)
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
            Marshal.FreeCoTaskMem(nativePtr);
        }
    }
}
