using System.Runtime.InteropServices;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Interop;

public static partial class GpuDiscovery
{
    [StructLayout(LayoutKind.Sequential)]
    private struct DevPropKey
    {
        public Guid FormatId;
        public uint PropertyId;

        public DevPropKey(Guid formatId, uint propertyId)
        {
            FormatId = formatId;
            PropertyId = propertyId;
        }
    }

    private static unsafe partial class NativeMethods
    {
        private const string CfgMgr32Dll = "cfgmgr32.dll";
        private const string SetupApiDll = "setupapi.dll";

        [LibraryImport(
            CfgMgr32Dll,
            EntryPoint = "CM_Get_Device_Interface_List_SizeW",
            StringMarshalling = StringMarshalling.Utf16)]
        internal static partial uint CmGetDeviceInterfaceListSizeW(
            out uint pulLen,
            in Guid interfaceClassGuid,
            string? pDeviceId,
            uint ulFlags);

        [LibraryImport(
            CfgMgr32Dll,
            EntryPoint = "CM_Get_Device_Interface_ListW",
            StringMarshalling = StringMarshalling.Utf16)]
        internal static partial uint CmGetDeviceInterfaceListW(
            in Guid interfaceClassGuid,
            string? pDeviceId,
            char* buffer,
            uint bufferLen,
            uint ulFlags);

        [LibraryImport(
            CfgMgr32Dll,
            EntryPoint = "CM_Get_Device_Interface_PropertyW",
            StringMarshalling = StringMarshalling.Utf16)]
        internal static partial uint CmGetDeviceInterfacePropertyW(
            string pszDeviceInterface,
            in DevPropKey propertyKey,
            out uint propertyType,
            byte* propertyBuffer,
            ref uint propertyBufferSize,
            uint ulFlags);

        [LibraryImport(
            CfgMgr32Dll,
            EntryPoint = "CM_Locate_DevNodeW",
            StringMarshalling = StringMarshalling.Utf16)]
        internal static partial uint CmLocateDevNodeW(
            out uint pdnDevInst,
            string pDeviceId,
            uint ulFlags);

        [LibraryImport(
            CfgMgr32Dll,
            EntryPoint = "CM_Get_DevNode_PropertyW")]
        internal static partial uint CmGetDevNodePropertyW(
            uint dnDevInst,
            in DevPropKey propertyKey,
            out uint propertyType,
            byte* propertyBuffer,
            ref uint propertyBufferSize,
            uint ulFlags);

        [LibraryImport(
            SetupApiDll,
            EntryPoint = "SetupGetInfDriverStoreLocationW",
            SetLastError = true,
            StringMarshalling = StringMarshalling.Utf16)]
        internal static partial int SetupGetInfDriverStoreLocationW(
            string fileName,
            nint alternatePlatformInfo,
            string? localeName,
            char* returnBuffer,
            uint returnBufferSize,
            out uint requiredSize);
    }

    private const uint CrSuccess = 0x00000000;
    private const uint CrBufferSmall = 0x0000001A;
    private const uint CmGetDeviceInterfaceListPresent = 0x00000000;
    private const uint CmLocateDevNodeNormal = 0x00000000;
    private const uint DevPropTypeString = 0x00000012;
    private const int MaxEnumerationRetries = 4;

    // Win32 GUID_DEVINTERFACE_GPUPARAV
    public static readonly Guid GpuParavirtualizationInterfaceClass = new("064092b3-625e-43bf-9eb5-dc845897dd59");

    private static readonly DevPropKey s_devPropKeyInstanceId =
        new(new Guid("78c34fc8-104a-4aca-9ea4-524d52996e57"), 256);
    private static readonly DevPropKey s_devPropKeyName =
        new(new Guid("b725f130-47ef-101a-a5f1-02608c9eebac"), 10);
    private static readonly DevPropKey s_devPropKeyFriendlyName =
        new(new Guid("a45c254e-df1c-4efd-8020-67d146a850e0"), 14);
    private static readonly DevPropKey s_devPropKeyDeviceDesc =
        new(new Guid("a45c254e-df1c-4efd-8020-67d146a850e0"), 2);
    private static readonly DevPropKey s_devPropKeyDriverDesc =
        new(new Guid("a8b865dd-2e3d-4094-ad97-e593a70c75d6"), 4);
    private static readonly DevPropKey s_devPropKeyDriverInfPath =
        new(new Guid("a8b865dd-2e3d-4094-ad97-e593a70c75d6"), 5);

    public static string GetHostDriverStoreFileRepositoryPath()
    {
        return Path.Combine(Environment.SystemDirectory, "DriverStore", "FileRepository");
    }

    public static IReadOnlyList<HostGpuDeviceInfo> EnumeratePartitionableGpus()
    {
        List<string> interfacePaths = EnumerateDeviceInterfacePaths(GpuParavirtualizationInterfaceClass);
        if (interfacePaths.Count == 0)
        {
            return [];
        }

        string fileRepositoryRoot = GetHostDriverStoreFileRepositoryPath();
        var results = new List<HostGpuDeviceInfo>(interfacePaths.Count);

        foreach (string interfacePath in interfacePaths)
        {
            string? instanceId = TryGetDeviceInterfaceStringProperty(interfacePath, s_devPropKeyInstanceId);
            string adapterName = interfacePath;
            string? driverStoreFolder = null;

            if (!string.IsNullOrWhiteSpace(instanceId)
                && NativeMethods.CmLocateDevNodeW(out uint devInst, instanceId, CmLocateDevNodeNormal) == CrSuccess)
            {
                adapterName = ResolveAdapterFriendlyName(devInst, instanceId);

                string? infFileName = TryGetDevNodeStringProperty(devInst, s_devPropKeyDriverInfPath);
                if (!string.IsNullOrWhiteSpace(infFileName))
                {
                    driverStoreFolder = ResolveDriverStoreFolderPath(infFileName, fileRepositoryRoot);
                }
            }
            else if (!string.IsNullOrWhiteSpace(instanceId))
            {
                adapterName = instanceId;
            }

            results.Add(new HostGpuDeviceInfo(adapterName, interfacePath, driverStoreFolder));
        }

        return results;
    }

    public static HostGpuDeviceInfo? FindGpuByInterfacePath(string deviceInterfacePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(deviceInterfacePath);

        IReadOnlyList<HostGpuDeviceInfo> gpus = EnumeratePartitionableGpus();
        foreach (HostGpuDeviceInfo gpu in gpus)
        {
            if (string.Equals(gpu.DeviceInterfacePath, deviceInterfacePath, StringComparison.OrdinalIgnoreCase))
            {
                return gpu;
            }
        }

        return null;
    }

    private static unsafe List<string> EnumerateDeviceInterfacePaths(Guid interfaceClassGuid)
    {
        for (int attempt = 0; attempt < MaxEnumerationRetries; attempt++)
        {
            uint sizeResult = NativeMethods.CmGetDeviceInterfaceListSizeW(
                out uint requiredChars,
                in interfaceClassGuid,
                pDeviceId: null,
                CmGetDeviceInterfaceListPresent);

            if (sizeResult != CrSuccess || requiredChars <= 1)
            {
                return [];
            }

            char[] buffer = new char[requiredChars];
            uint listResult;
            fixed (char* bufferPtr = buffer)
            {
                listResult = NativeMethods.CmGetDeviceInterfaceListW(
                    in interfaceClassGuid,
                    pDeviceId: null,
                    bufferPtr,
                    requiredChars,
                    CmGetDeviceInterfaceListPresent);
            }

            if (listResult == CrBufferSmall)
            {
                continue;
            }

            if (listResult != CrSuccess)
            {
                return [];
            }

            return ParseMultiSz(buffer);
        }

        return [];
    }

    private static List<string> ParseMultiSz(ReadOnlySpan<char> buffer)
    {
        var entries = new List<string>();
        int start = 0;

        while (start < buffer.Length)
        {
            int nullOffset = buffer[start..].IndexOf('\0');
            if (nullOffset <= 0)
            {
                break;
            }

            string entry = new(buffer.Slice(start, nullOffset));
            if (!string.IsNullOrWhiteSpace(entry))
            {
                entries.Add(entry);
            }

            start += nullOffset + 1;
        }

        return entries;
    }

    private static string ResolveAdapterFriendlyName(uint devInst, string fallbackInstanceId)
    {
        string? name = TryGetDevNodeStringProperty(devInst, s_devPropKeyName);
        if (!string.IsNullOrWhiteSpace(name))
        {
            return name;
        }

        name = TryGetDevNodeStringProperty(devInst, s_devPropKeyFriendlyName);
        if (!string.IsNullOrWhiteSpace(name))
        {
            return name;
        }

        name = TryGetDevNodeStringProperty(devInst, s_devPropKeyDeviceDesc);
        if (!string.IsNullOrWhiteSpace(name))
        {
            return name;
        }

        name = TryGetDevNodeStringProperty(devInst, s_devPropKeyDriverDesc);
        if (!string.IsNullOrWhiteSpace(name))
        {
            return name;
        }

        return fallbackInstanceId;
    }

    private static unsafe string? TryGetDeviceInterfaceStringProperty(
        string deviceInterfacePath,
        DevPropKey propertyKey)
    {
        uint bufferSize = 0;
        uint probeResult = NativeMethods.CmGetDeviceInterfacePropertyW(
            deviceInterfacePath,
            in propertyKey,
            out uint propertyType,
            propertyBuffer: null,
            ref bufferSize,
            ulFlags: 0);

        if (probeResult != CrBufferSmall || bufferSize == 0 || propertyType != DevPropTypeString)
        {
            return null;
        }

        byte[] buffer = new byte[bufferSize];
        fixed (byte* bufferPtr = buffer)
        {
            uint readResult = NativeMethods.CmGetDeviceInterfacePropertyW(
                deviceInterfacePath,
                in propertyKey,
                out propertyType,
                bufferPtr,
                ref bufferSize,
                ulFlags: 0);

            if (readResult != CrSuccess || propertyType != DevPropTypeString || bufferSize == 0)
            {
                return null;
            }
        }

        return DecodeNullTerminatedUtf16(buffer.AsSpan(0, (int)bufferSize));
    }

    private static unsafe string? TryGetDevNodeStringProperty(uint devInst, DevPropKey propertyKey)
    {
        uint bufferSize = 0;
        uint probeResult = NativeMethods.CmGetDevNodePropertyW(
            devInst,
            in propertyKey,
            out uint propertyType,
            propertyBuffer: null,
            ref bufferSize,
            ulFlags: 0);

        if (probeResult != CrBufferSmall || bufferSize == 0 || propertyType != DevPropTypeString)
        {
            return null;
        }

        byte[] buffer = new byte[bufferSize];
        fixed (byte* bufferPtr = buffer)
        {
            uint readResult = NativeMethods.CmGetDevNodePropertyW(
                devInst,
                in propertyKey,
                out propertyType,
                bufferPtr,
                ref bufferSize,
                ulFlags: 0);

            if (readResult != CrSuccess || propertyType != DevPropTypeString || bufferSize == 0)
            {
                return null;
            }
        }

        return DecodeNullTerminatedUtf16(buffer.AsSpan(0, (int)bufferSize));
    }

    private static unsafe string? ResolveDriverStoreFolderPath(string infFileName, string fileRepositoryRoot)
    {
        _ = NativeMethods.SetupGetInfDriverStoreLocationW(
            infFileName,
            alternatePlatformInfo: nint.Zero,
            localeName: null,
            returnBuffer: null,
            returnBufferSize: 0,
            out uint requiredChars);

        if (requiredChars == 0)
        {
            return null;
        }

        char[] buffer = new char[requiredChars];
        int success;
        uint actualChars;
        fixed (char* bufferPtr = buffer)
        {
            success = NativeMethods.SetupGetInfDriverStoreLocationW(
                infFileName,
                alternatePlatformInfo: nint.Zero,
                localeName: null,
                bufferPtr,
                requiredChars,
                out actualChars);
        }

        if (success == 0)
        {
            return null;
        }

        int charLength = actualChars > 0 && actualChars <= (uint)buffer.Length
            ? (int)actualChars
            : buffer.Length;

        string infFullPath = new(buffer.AsSpan(0, charLength).TrimEnd('\0'));
        if (string.IsNullOrWhiteSpace(infFullPath))
        {
            return null;
        }

        string? folderPath = Path.GetDirectoryName(infFullPath);
        if (string.IsNullOrWhiteSpace(folderPath) || !Directory.Exists(folderPath))
        {
            return null;
        }

        string normalizedFolder = Path.GetFullPath(folderPath);
        string normalizedRepositoryRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(fileRepositoryRoot))
            + Path.DirectorySeparatorChar;
        if (!normalizedFolder.StartsWith(normalizedRepositoryRoot, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return normalizedFolder;
    }

    private static string? DecodeNullTerminatedUtf16(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < sizeof(char))
        {
            return null;
        }

        ReadOnlySpan<char> chars = MemoryMarshal.Cast<byte, char>(bytes).TrimEnd('\0');
        return chars.IsEmpty ? null : new string(chars);
    }
}
