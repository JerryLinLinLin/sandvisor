using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;

namespace Sandvisor.ShellExt;

[GeneratedComClass]
public sealed partial class SandvisorClassFactory : IClassFactory
{
    private readonly bool _isBackgroundVerb;

    public SandvisorClassFactory(bool isBackgroundVerb = false)
    {
        _isBackgroundVerb = isBackgroundVerb;
    }

    public int CreateInstance(nint pUnkOuter, in Guid riid, out nint ppvObject)
    {
        ppvObject = 0;

        if (pUnkOuter != 0)
        {
            return HResult.ClassNoAggregation;
        }

        var command = new SandvisorRootExplorerCommand(_isBackgroundVerb);
        return ComExports.CreateInterfacePointer(command, in riid, out ppvObject);
    }

    public int LockServer(int fLock)
    {
        ComExports.UpdateServerLock(fLock != 0);
        return HResult.Ok;
    }
}

public static unsafe class ComExports
{
    private static readonly StrategyBasedComWrappers s_comWrappers = new();
    private static int s_serverLockCount;

    public static int ServerLockCount => Volatile.Read(ref s_serverLockCount);

    [UnmanagedCallersOnly(EntryPoint = "DllGetClassObject", CallConvs = [typeof(CallConvStdcall)])]
    public static int DllGetClassObject(Guid* rclsid, Guid* riid, void** ppv)
    {
        if (ppv is null)
        {
            return HResult.Pointer;
        }

        *ppv = null;

        if (rclsid is null || riid is null)
        {
            return HResult.InvalidArg;
        }

        bool isBackgroundVerb;
        if (*rclsid == SandvisorRootExplorerCommand.Clsid)
        {
            isBackgroundVerb = false;
        }
        else if (*rclsid == SandvisorRootExplorerCommand.BackgroundClsid)
        {
            isBackgroundVerb = true;
        }
        else
        {
            return HResult.ClassNotAvailable;
        }

        try
        {
            var factory = new SandvisorClassFactory(isBackgroundVerb);
            int hr = CreateInterfacePointer(factory, in *riid, out nint interfacePtr);
            if (hr < 0)
            {
                return hr;
            }

            *ppv = (void*)interfacePtr;
            return HResult.Ok;
        }
        catch (OutOfMemoryException)
        {
            *ppv = null;
            return HResult.OutOfMemory;
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "DllCanUnloadNow", CallConvs = [typeof(CallConvStdcall)])]
    public static int DllCanUnloadNow()
    {
        // A .NET Native AOT runtime library cannot be safely unmapped via FreeLibrary while
        // the host process remains alive. Return S_FALSE so COM keeps the module loaded until
        // the surrogate host (dllhost.exe) exits cleanly.
        return HResult.False;
    }

    internal static int CreateInterfacePointer(object managedObject, in Guid riid, out nint interfacePtr)
    {
        interfacePtr = 0;

        nint unknownPtr = s_comWrappers.GetOrCreateComInterfaceForObject(
            managedObject,
            CreateComInterfaceFlags.None);

        try
        {
            Guid targetIid = riid;
            int hr = Marshal.QueryInterface(unknownPtr, in targetIid, out interfacePtr);
            if (hr < 0)
            {
                interfacePtr = 0;
            }

            return hr;
        }
        finally
        {
            Marshal.Release(unknownPtr);
        }
    }

    internal static object WrapComInstance(nint comInterfacePtr)
    {
        return s_comWrappers.GetOrCreateObjectForComInstance(
            comInterfacePtr,
            CreateObjectFlags.UniqueInstance | CreateObjectFlags.Unwrap);
    }

    internal static void UpdateServerLock(bool increment)
    {
        if (increment)
        {
            Interlocked.Increment(ref s_serverLockCount);
        }
        else
        {
            Interlocked.Decrement(ref s_serverLockCount);
        }
    }
}
