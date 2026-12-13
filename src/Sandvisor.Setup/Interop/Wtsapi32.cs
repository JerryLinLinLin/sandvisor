using System.Runtime.InteropServices;
using Sandvisor.Core.Interop;

namespace Sandvisor.Setup.Interop;

internal static partial class Wtsapi32
{
    [LibraryImport("wtsapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool WTSQueryUserToken(
        uint sessionId,
        out SafeKernelHandle phToken);
}
