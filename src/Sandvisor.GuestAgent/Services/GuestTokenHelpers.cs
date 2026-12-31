using System.ComponentModel;
using System.Runtime.InteropServices;
using Sandvisor.Core.Interop;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// Shared guest Win32 process-token privilege and user-SID extraction helpers.
/// Eliminates cross-subsystem dependencies between hardening, WTS helpers, GUI broker, and control server.
/// </summary>
internal static class GuestTokenHelpers
{
    private const uint TokenAdjustPrivileges = 0x0020;
    private const uint TokenQuery = 0x0008;
    private const uint SePrivilegeEnabled = 0x00000002;
    private const int TokenUserClass = 1;
    private const int ErrorNotAllAssigned = 1300;

    public static bool TryEnablePrivilege(string privilegeName)
    {
        try
        {
            EnablePrivilege(privilegeName);
            return true;
        }
        catch (Win32Exception)
        {
            return false;
        }
    }

    public static unsafe void EnablePrivilege(string privilegeName)
    {
        nint currentProcess = GuestSystemNative.GetCurrentProcess();
        if (!GuestSystemNative.OpenProcessToken(
                currentProcess,
                TokenAdjustPrivileges | TokenQuery,
                out SafeKernelHandle tokenHandle))
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(error, $"OpenProcessToken failed with Win32 error {error}.");
        }

        using (tokenHandle)
        {
            if (!GuestSystemNative.LookupPrivilegeValueW(null, privilegeName, out GuestSystemNative.Luid luid))
            {
                int error = Marshal.GetLastPInvokeError();
                throw new Win32Exception(
                    error,
                    $"LookupPrivilegeValueW('{privilegeName}') failed with Win32 error {error}.");
            }

            var privileges = new GuestSystemNative.TokenPrivileges
            {
                PrivilegeCount = 1,
                Privilege = new GuestSystemNative.LuidAndAttributes
                {
                    Luid = luid,
                    Attributes = SePrivilegeEnabled,
                },
            };

            if (!GuestSystemNative.AdjustTokenPrivileges(
                    tokenHandle,
                    disableAllPrivileges: false,
                    &privileges,
                    bufferLength: 0,
                    previousState: null,
                    returnLength: null))
            {
                int error = Marshal.GetLastPInvokeError();
                throw new Win32Exception(error, $"AdjustTokenPrivileges failed with Win32 error {error}.");
            }

            int lastError = Marshal.GetLastPInvokeError();
            if (lastError == ErrorNotAllAssigned)
            {
                throw new Win32Exception(
                    lastError,
                    $"Process token does not hold '{privilegeName}'.");
            }
        }
    }

    public static unsafe string ExtractTokenUserSid(SafeKernelHandle tokenHandle)
    {
        _ = GuestSystemNative.GetTokenInformation(tokenHandle, TokenUserClass, null, 0, out uint needed);
        if (needed == 0 || needed > 4096)
        {
            int err = Marshal.GetLastPInvokeError();
            throw new Win32Exception(err, $"GetTokenInformation(TokenUser) size query failed (Win32 error {err}).");
        }

        byte[] buffer = new byte[needed];
        fixed (byte* bufPtr = buffer)
        {
            if (!GuestSystemNative.GetTokenInformation(tokenHandle, TokenUserClass, bufPtr, needed, out _))
            {
                int err = Marshal.GetLastPInvokeError();
                throw new Win32Exception(err, $"GetTokenInformation(TokenUser) failed (Win32 error {err}).");
            }

            // TOKEN_USER layout starts with PSID (nint).
            void* sidPtr = *(void**)bufPtr;
            if (!GuestSystemNative.ConvertSidToStringSidW(sidPtr, out nint stringSidPtr) || stringSidPtr == nint.Zero)
            {
                int err = Marshal.GetLastPInvokeError();
                throw new Win32Exception(err, $"ConvertSidToStringSidW failed (Win32 error {err}).");
            }

            try
            {
                return Marshal.PtrToStringUni(stringSidPtr)
                    ?? throw new InvalidOperationException("ConvertSidToStringSidW returned an empty SID string.");
            }
            finally
            {
                _ = GuestSystemNative.LocalFree(stringSidPtr);
            }
        }
    }

    public static unsafe string? TryExtractTokenUserSid(SafeKernelHandle tokenHandle)
    {
        _ = GuestSystemNative.GetTokenInformation(tokenHandle, TokenUserClass, null, 0, out uint needed);
        if (needed == 0 || needed > 4096)
        {
            return null;
        }

        byte[] buffer = new byte[needed];
        fixed (byte* bufPtr = buffer)
        {
            if (!GuestSystemNative.GetTokenInformation(tokenHandle, TokenUserClass, bufPtr, needed, out _))
            {
                return null;
            }

            void* sidPtr = *(void**)bufPtr;
            if (!GuestSystemNative.ConvertSidToStringSidW(sidPtr, out nint stringSidPtr) || stringSidPtr == nint.Zero)
            {
                return null;
            }

            try
            {
                return Marshal.PtrToStringUni(stringSidPtr);
            }
            finally
            {
                _ = GuestSystemNative.LocalFree(stringSidPtr);
            }
        }
    }

    /// <summary>
    /// Whether the process runs as one of the accounts of Windows itself. One whose token cannot be read counts as such.
    /// </summary>
    public static bool MayRunAsSystem(SafeKernelHandle process)
    {
        if (!GuestSystemNative.OpenProcessToken(process, TokenQuery, out SafeKernelHandle token))
        {
            return true;
        }

        using (token)
        {
            return IsWindowsAccount(TryExtractTokenUserSid(token));
        }
    }

    internal static bool IsWindowsAccount(string? sid) => sid
        is null
        or "S-1-5-18" // SYSTEM
        or "S-1-5-19" // LOCAL SERVICE
        or "S-1-5-20"; // NETWORK SERVICE
}
