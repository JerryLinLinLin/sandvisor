using System.Runtime.InteropServices;

namespace Sandvisor.Core.Interop;

/// <summary>
/// Zero-dependency Native AOT COM vtable probe for Windows <c>INetworkCostManager</c>
/// (<c>netprofm</c>) to pause background update pre-downloads on metered networks.
/// </summary>
public static partial class MeteredNetworkDetector
{
    private const uint CoinitMultithreaded = 0x0u;
    private const uint ClsctxAll = 0x17u;
    private const int RpcEChangedMode = unchecked((int)0x80010106);

    // Windows SDK netlistmgr.h NLM_CONNECTION_COST flags
    private const uint NlmConnectionCostFixed = 0x00000002u;
    private const uint NlmConnectionCostVariable = 0x00000004u;
    private const uint NlmConnectionCostOverDataLimit = 0x00010000u;
    private const uint NlmConnectionCostRoaming = 0x00040000u;
    private const uint NlmConnectionCostApproachingDataLimit = 0x00080000u;

    private const uint MeteredCostMask = NlmConnectionCostFixed
        | NlmConnectionCostVariable
        | NlmConnectionCostOverDataLimit
        | NlmConnectionCostRoaming
        | NlmConnectionCostApproachingDataLimit;

    private static readonly Guid s_clsidNetworkListManager = new("DCB00C01-570F-4A9B-8D69-199FDBA5723B");
    private static readonly Guid s_iidNetworkCostManager = new("DCB00008-570F-4A9B-8D69-199FDBA5723B");

    /// <summary>
    /// Returns <c>true</c> when Windows reports an active metered/roaming/over-limit network cost.
    /// Treats <c>NLM_CONNECTION_COST_UNKNOWN</c> (common on VPN TUN and virtual switches) and
    /// <c>ERROR_NO_NETWORK</c> as non-metered so valid downloads are never spuriously blocked.
    /// </summary>
    public static unsafe bool IsMeteredConnection()
    {
        int initHr = CoInitializeEx(nint.Zero, CoinitMultithreaded);
        bool mustUninitialize = initHr >= 0;
        if (initHr < 0 && initHr != RpcEChangedMode)
        {
            return false;
        }

        nint costManagerPtr = nint.Zero;
        try
        {
            Guid clsid = s_clsidNetworkListManager;
            Guid iid = s_iidNetworkCostManager;
            int createHr = CoCreateInstance(in clsid, nint.Zero, ClsctxAll, in iid, out costManagerPtr);
            if (createHr < 0 || costManagerPtr == nint.Zero)
            {
                return false;
            }

            // INetworkCostManager vtable: [0] QI, [1] AddRef, [2] Release, [3] GetCost(this, out uint cost, nint destIp)
            nint* vtable = *(nint**)costManagerPtr;
            var getCost = (delegate* unmanaged[Stdcall]<nint, uint*, nint, int>)vtable[3];
            uint cost = 0;
            int costHr = getCost(costManagerPtr, &cost, nint.Zero);
            if (costHr < 0)
            {
                return false;
            }

            return (cost & MeteredCostMask) != 0;
        }
        finally
        {
            if (costManagerPtr != nint.Zero)
            {
                nint* vtable = *(nint**)costManagerPtr;
                var release = (delegate* unmanaged[Stdcall]<nint, uint>)vtable[2];
                _ = release(costManagerPtr);
            }

            if (mustUninitialize)
            {
                CoUninitialize();
            }
        }
    }

    [LibraryImport("ole32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int CoInitializeEx(nint pvReserved, uint dwCoInit);

    [LibraryImport("ole32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial void CoUninitialize();

    [LibraryImport("ole32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int CoCreateInstance(
        in Guid rclsid,
        nint pUnkOuter,
        uint dwClsContext,
        in Guid riid,
        out nint ppv);
}
