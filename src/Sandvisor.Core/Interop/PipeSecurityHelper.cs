using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Sandvisor.Core.Interop;

public sealed record CallerIdentityInfo(int ProcessId, string Sid)
{
    public SecurityIdentifier ToSecurityIdentifier()
    {
        return new SecurityIdentifier(Sid);
    }
}

public static class PipeSecurityHelper
{
    private const int DefaultBufferSize = 65536;

    public static PipeSecurity CreateRestrictedPipeSecurity(SecurityIdentifier? allowedUserSid = null)
    {
        var pipeSecurity = new PipeSecurity();
        pipeSecurity.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));

        pipeSecurity.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));

        var currentUserSid = new SecurityIdentifier(GetCurrentUserSid());
        if (allowedUserSid is not null)
        {
            PipeAccessRights allowedRights = allowedUserSid.Equals(currentUserSid)
                ? PipeAccessRights.FullControl
                : PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize;

            pipeSecurity.AddAccessRule(new PipeAccessRule(
                allowedUserSid,
                allowedRights,
                AccessControlType.Allow));
        }
        else
        {
            pipeSecurity.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.InteractiveSid, null),
                PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize,
                AccessControlType.Allow));

            if (!currentUserSid.IsWellKnown(WellKnownSidType.LocalSystemSid))
            {
                pipeSecurity.AddAccessRule(new PipeAccessRule(
                    currentUserSid,
                    PipeAccessRights.FullControl,
                    AccessControlType.Allow));
            }
        }

        return pipeSecurity;
    }

    public static NamedPipeServerStream CreateAuthenticatedServerPipe(
        string pipeName,
        SecurityIdentifier? allowedUserSid = null,
        int maxNumberOfServerInstances = NamedPipeServerStream.MaxAllowedServerInstances,
        int inBufferSize = DefaultBufferSize,
        int outBufferSize = DefaultBufferSize)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);

        PipeSecurity pipeSecurity = CreateRestrictedPipeSecurity(allowedUserSid);

        return NamedPipeServerStreamAcl.Create(
            pipeName,
            PipeDirection.InOut,
            maxNumberOfServerInstances,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous,
            inBufferSize,
            outBufferSize,
            pipeSecurity,
            HandleInheritability.None);
    }

    public static CallerIdentityInfo VerifyClientCaller(
        NamedPipeServerStream pipe,
        SecurityIdentifier? expectedUserSid = null)
    {
        ArgumentNullException.ThrowIfNull(pipe);

        if (!pipe.IsConnected)
        {
            throw new InvalidOperationException("The named pipe server stream is not connected to a client.");
        }

        if (!PipeSecurityNative.GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint clientProcessId))
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(error, $"GetNamedPipeClientProcessId failed with Win32 error {error}.");
        }

        string clientSid = GetProcessUserSid(checked((int)clientProcessId));

        if (expectedUserSid is not null &&
            !string.Equals(clientSid, expectedUserSid.Value, StringComparison.OrdinalIgnoreCase))
        {
            throw new UnauthorizedAccessException(
                $"Named pipe client PID {clientProcessId} has SID '{clientSid}', which does not match authorized SID '{expectedUserSid.Value}'.");
        }

        return new CallerIdentityInfo(checked((int)clientProcessId), clientSid);
    }

    public static string GetProcessUserSid(int processId)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(processId);

        using SafeKernelHandle processHandle = PipeSecurityNative.OpenProcess(
            PipeSecurityNative.ProcessQueryLimitedInformation,
            false,
            (uint)processId);

        if (processHandle.IsInvalid)
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(
                error,
                $"OpenProcess failed for PID {processId} with Win32 error {error}.");
        }

        bool tokenOpened = PipeSecurityNative.OpenProcessToken(
            processHandle,
            PipeSecurityNative.TokenQuery,
            out SafeKernelHandle tokenHandle);

        int tokenError = tokenOpened ? 0 : Marshal.GetLastPInvokeError();

        using (tokenHandle)
        {
            if (!tokenOpened || tokenHandle.IsInvalid)
            {
                throw new Win32Exception(
                    tokenError,
                    $"OpenProcessToken failed for PID {processId} with Win32 error {tokenError}.");
            }

            return ExtractUserSidFromToken(tokenHandle);
        }
    }

    public static string GetCurrentUserSid()
    {
        nint currentProcess = PipeSecurityNative.GetCurrentProcess();

        bool tokenOpened = PipeSecurityNative.OpenProcessTokenRaw(
            currentProcess,
            PipeSecurityNative.TokenQuery,
            out SafeKernelHandle tokenHandle);

        int tokenError = tokenOpened ? 0 : Marshal.GetLastPInvokeError();

        using (tokenHandle)
        {
            if (!tokenOpened || tokenHandle.IsInvalid)
            {
                throw new Win32Exception(
                    tokenError,
                    $"OpenProcessToken failed for current process with Win32 error {tokenError}.");
            }

            return ExtractUserSidFromToken(tokenHandle);
        }
    }

    private static unsafe string ExtractUserSidFromToken(SafeKernelHandle tokenHandle)
    {
        bool sizeQuerySucceeded = PipeSecurityNative.GetTokenInformation(
            tokenHandle,
            TokenInformationClass.TokenUser,
            null,
            0,
            out uint requiredLength);

        if (!sizeQuerySucceeded)
        {
            int sizeError = Marshal.GetLastPInvokeError();
            if (sizeError != PipeSecurityNative.ErrorInsufficientBuffer || requiredLength == 0)
            {
                throw new Win32Exception(
                    sizeError,
                    $"GetTokenInformation(TokenUser) size query failed with Win32 error {sizeError}.");
            }
        }

        byte[] buffer = new byte[requiredLength];
        fixed (byte* bufferPtr = buffer)
        {
            if (!PipeSecurityNative.GetTokenInformation(
                    tokenHandle,
                    TokenInformationClass.TokenUser,
                    bufferPtr,
                    requiredLength,
                    out _))
            {
                int error = Marshal.GetLastPInvokeError();
                throw new Win32Exception(
                    error,
                    $"GetTokenInformation(TokenUser) failed with Win32 error {error}.");
            }

            TOKEN_USER* tokenUser = (TOKEN_USER*)bufferPtr;
            nint sidPointer = tokenUser->User.Sid;
            if (sidPointer == nint.Zero)
            {
                throw new InvalidOperationException("TokenUser did not contain a valid SID pointer.");
            }

            if (!PipeSecurityNative.ConvertSidToStringSidW(sidPointer, out nint stringSidPtr))
            {
                int error = Marshal.GetLastPInvokeError();
                throw new Win32Exception(
                    error,
                    $"ConvertSidToStringSidW failed with Win32 error {error}.");
            }

            try
            {
                string? sid = Marshal.PtrToStringUni(stringSidPtr);
                if (string.IsNullOrEmpty(sid))
                {
                    throw new InvalidOperationException("ConvertSidToStringSidW returned an empty SID string.");
                }

                return sid;
            }
            finally
            {
                if (stringSidPtr != nint.Zero)
                {
                    _ = PipeSecurityNative.LocalFree(stringSidPtr);
                }
            }
        }
    }
}

internal enum TokenInformationClass
{
    TokenUser = 1,
}

[StructLayout(LayoutKind.Sequential)]
internal struct SID_AND_ATTRIBUTES
{
    public nint Sid;
    public uint Attributes;
}

[StructLayout(LayoutKind.Sequential)]
internal struct TOKEN_USER
{
    public SID_AND_ATTRIBUTES User;
}

internal static partial class PipeSecurityNative
{
    internal const uint ProcessQueryLimitedInformation = 0x1000;
    internal const uint TokenQuery = 0x0008;
    internal const int ErrorInsufficientBuffer = 122;

    private const string Kernel32Dll = "kernel32.dll";
    private const string Advapi32Dll = "advapi32.dll";

    [LibraryImport(Kernel32Dll, EntryPoint = "GetNamedPipeClientProcessId", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetNamedPipeClientProcessId(
        SafePipeHandle pipe,
        out uint clientProcessId);

    [LibraryImport(Kernel32Dll, EntryPoint = "OpenProcess", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial SafeKernelHandle OpenProcess(
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
        uint dwProcessId);

    [LibraryImport(Kernel32Dll, EntryPoint = "GetCurrentProcess")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint GetCurrentProcess();

    [LibraryImport(Kernel32Dll, EntryPoint = "LocalFree", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint LocalFree(nint hMem);

    [LibraryImport(Advapi32Dll, EntryPoint = "OpenProcessToken", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool OpenProcessToken(
        SafeKernelHandle processHandle,
        uint desiredAccess,
        out SafeKernelHandle tokenHandle);

    [LibraryImport(Advapi32Dll, EntryPoint = "OpenProcessToken", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool OpenProcessTokenRaw(
        nint processHandle,
        uint desiredAccess,
        out SafeKernelHandle tokenHandle);

    [LibraryImport(Advapi32Dll, EntryPoint = "GetTokenInformation", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool GetTokenInformation(
        SafeKernelHandle tokenHandle,
        TokenInformationClass tokenInformationClass,
        void* tokenInformation,
        uint tokenInformationLength,
        out uint returnLength);

    [LibraryImport(Advapi32Dll, EntryPoint = "ConvertSidToStringSidW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool ConvertSidToStringSidW(
        nint sid,
        out nint stringSid);
}
