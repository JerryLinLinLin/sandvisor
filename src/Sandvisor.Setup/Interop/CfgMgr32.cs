using System.Runtime.InteropServices;

namespace Sandvisor.Setup.Interop;

internal static partial class CfgMgr32
{
    public const uint CR_SUCCESS = 0x00000000;
    public const uint CR_BUFFER_SMALL = 0x0000001A;
    public const uint CM_GET_DEVICE_INTERFACE_LIST_PRESENT = 0x00000000;

    [LibraryImport("cfgmgr32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial uint CM_Get_Device_Interface_List_SizeW(
        out uint pulLen,
        in Guid interfaceClassGuid,
        string? pDeviceId,
        uint ulFlags);

    [LibraryImport("cfgmgr32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static unsafe partial uint CM_Get_Device_Interface_ListW(
        in Guid interfaceClassGuid,
        string? pDeviceId,
        char* buffer,
        uint bufferLen,
        uint ulFlags);
}
