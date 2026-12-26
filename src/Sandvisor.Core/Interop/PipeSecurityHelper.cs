using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Interop;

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

        var currentUserSid = new SecurityIdentifier(ProcessTokenHelper.GetCurrentUserSid());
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
        int outBufferSize = DefaultBufferSize,
        bool firstPipeInstance = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);

        PipeSecurity pipeSecurity = CreateRestrictedPipeSecurity(allowedUserSid);
        PipeOptions options = PipeOptions.Asynchronous;
        if (firstPipeInstance)
        {
            options |= PipeOptions.FirstPipeInstance;
        }

        return NamedPipeServerStreamAcl.Create(
            pipeName,
            PipeDirection.InOut,
            maxNumberOfServerInstances,
            PipeTransmissionMode.Byte,
            options,
            inBufferSize,
            outBufferSize,
            pipeSecurity,
            HandleInheritability.None);
    }

    /// <summary>
    /// Verifies that a connected client named pipe belongs to a legitimate Sandvisor control server
    /// before any request bytes are transmitted. Checks the pipe kernel object owner SID (LocalSystem or
    /// Builtin Administrators; also allowing the current user only on custom test pipe names in confirmed
    /// unsigned dev/test builds) and, for the production control pipe, verifies the server PID matches
    /// the running <c>SandvisorService</c> reported by SCM.
    /// </summary>
    public static void VerifyServerPipeIdentity(
        NamedPipeClientStream pipe,
        string pipeName,
        int? expectedServerProcessId = null)
    {
        ArgumentNullException.ThrowIfNull(pipe);
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);

        if (!pipe.IsConnected)
        {
            throw new InvalidOperationException("The named pipe client stream is not connected.");
        }

        string ownerSid = GetPipeObjectOwnerSid(pipe.SafePipeHandle);
        bool isDefaultProductionPipe = string.Equals(
            pipeName.Trim(),
            SandvisorConstants.PipeName,
            StringComparison.OrdinalIgnoreCase);

        bool ownerIsPrivileged = ProcessTokenHelper.IsAdminOrSystemSidString(ownerSid);
        if (!ownerIsPrivileged)
        {
            bool allowCustomDevPipe = !isDefaultProductionPipe
                && AuthenticodeVerifier.GetBinarySignatureState(Environment.ProcessPath)
                    == BinarySignatureState.ConfirmedUnsigned
                && string.Equals(ownerSid, ProcessTokenHelper.GetCurrentUserSid(), StringComparison.OrdinalIgnoreCase);

            if (!allowCustomDevPipe)
            {
                throw new UnauthorizedAccessException(
                    $"Named pipe '{pipeName}' is owned by untrusted SID '{ownerSid}'; refusing to send IPC requests.");
            }
        }

        if (expectedServerProcessId is int explicitExpectedPid)
        {
            if (explicitExpectedPid <= 0)
            {
                throw new ArgumentOutOfRangeException(nameof(expectedServerProcessId));
            }

            if (!Kernel32.GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint actualServerPid))
            {
                int err = Marshal.GetLastPInvokeError();
                throw new UnauthorizedAccessException(
                    $"Unable to verify server PID for named pipe '{pipeName}' (Win32 error {err}).");
            }

            if (actualServerPid != (uint)explicitExpectedPid)
            {
                throw new UnauthorizedAccessException(
                    $"Named pipe '{pipeName}' is hosted by unexpected PID {actualServerPid} (expected PID {explicitExpectedPid}).");
            }
        }

        if (isDefaultProductionPipe
            && Advapi32ServiceConfig.TryQueryWindowsServiceProcessId(
                SandvisorConstants.ServiceName,
                out uint serviceState,
                out int servicePid)
            && serviceState != 1u /* SERVICE_STOPPED */
            && servicePid > 0)
        {
            if (!Kernel32.GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint serverPid))
            {
                int err = Marshal.GetLastPInvokeError();
                throw new UnauthorizedAccessException(
                    $"Unable to verify server PID for named pipe '{pipeName}' (Win32 error {err}).");
            }

            if (serverPid != (uint)servicePid)
            {
                throw new UnauthorizedAccessException(
                    $"Named pipe '{pipeName}' is hosted by unexpected PID {serverPid} (expected SandvisorService PID {servicePid}).");
            }
        }
    }

    /// <summary>
    /// Verifies that a connected per-user named pipe (such as the single-instance App activation pipe)
    /// is owned by the current user (or Administrators/SYSTEM when the same user runs elevated) before
    /// granting foreground activation rights or sending command-line arguments.
    /// </summary>
    public static void VerifyServerPipeOwnedByCurrentUser(
        NamedPipeClientStream pipe,
        string pipeName,
        string? expectedUserSid = null,
        int? expectedServerProcessId = null)
    {
        ArgumentNullException.ThrowIfNull(pipe);
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);

        if (!pipe.IsConnected)
        {
            throw new InvalidOperationException("The named pipe client stream is not connected.");
        }

        string ownerSid = GetPipeObjectOwnerSid(pipe.SafePipeHandle);
        string targetSid = string.IsNullOrWhiteSpace(expectedUserSid)
            ? ProcessTokenHelper.GetCurrentUserSid()
            : expectedUserSid.Trim();

        if (!string.Equals(ownerSid, targetSid, StringComparison.OrdinalIgnoreCase)
            && !ProcessTokenHelper.IsAdminOrSystemSidString(ownerSid))
        {
            throw new UnauthorizedAccessException(
                $"Per-user named pipe '{pipeName}' is owned by unexpected SID '{ownerSid}' (expected '{targetSid}').");
        }

        if (expectedServerProcessId is int explicitExpectedPid)
        {
            if (explicitExpectedPid <= 0)
            {
                throw new ArgumentOutOfRangeException(nameof(expectedServerProcessId));
            }

            if (!Kernel32.GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint actualServerPid))
            {
                int err = Marshal.GetLastPInvokeError();
                throw new UnauthorizedAccessException(
                    $"Unable to verify server PID for named pipe '{pipeName}' (Win32 error {err}).");
            }

            if (actualServerPid != (uint)explicitExpectedPid)
            {
                throw new UnauthorizedAccessException(
                    $"Named pipe '{pipeName}' is hosted by unexpected PID {actualServerPid} (expected PID {explicitExpectedPid}).");
            }
        }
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

        if (!Kernel32.GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint clientProcessId))
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(error, $"GetNamedPipeClientProcessId failed with Win32 error {error}.");
        }

        CallerIdentityInfo identity = ProcessTokenHelper.InspectProcessIdentity(
            checked((int)clientProcessId),
            action => pipe.RunAsClient(() => action()));

        if (expectedUserSid is not null &&
            !string.Equals(identity.Sid, expectedUserSid.Value, StringComparison.OrdinalIgnoreCase))
        {
            throw new UnauthorizedAccessException(
                $"Named pipe client PID {clientProcessId} has SID '{identity.Sid}', which does not match authorized SID '{expectedUserSid.Value}'.");
        }

        return identity;
    }

    /// <summary>
    /// Synchronously checks whether a Windows <see cref="NamedPipeServerStream"/> client end is still
    /// connected via <c>NtQueryInformationFile(FilePipeLocalInformation)</c>. Unlike <c>PeekNamedPipe</c>,
    /// this detects client disconnects immediately even when unread bytes remain buffered in NPFS.
    /// </summary>
    public static unsafe bool IsNamedPipeServerConnected(NamedPipeServerStream pipeServer)
    {
        ArgumentNullException.ThrowIfNull(pipeServer);

        SafePipeHandle? handle = null;
        bool addedRef = false;
        try
        {
            handle = pipeServer.SafePipeHandle;
            if (handle.IsInvalid || handle.IsClosed)
            {
                return false;
            }

            handle.DangerousAddRef(ref addedRef);
            FILE_PIPE_LOCAL_INFORMATION info = default;
            int status = Kernel32.NtQueryInformationFile(
                handle.DangerousGetHandle(),
                out IO_STATUS_BLOCK _,
                &info,
                (uint)sizeof(FILE_PIPE_LOCAL_INFORMATION),
                Kernel32.FilePipeLocalInformationClass);
            return status == 0 && info.NamedPipeState == Kernel32.FilePipeConnectedState;
        }
        catch (Exception ex) when (ex is ObjectDisposedException or InvalidOperationException)
        {
            return false;
        }
        finally
        {
            if (addedRef && handle is not null)
            {
                handle.DangerousRelease();
            }
        }
    }

    private static string GetPipeObjectOwnerSid(SafePipeHandle pipeHandle)
    {
        nint securityDescriptor = nint.Zero;
        try
        {
            uint status = Advapi32.GetSecurityInfoPipe(
                pipeHandle,
                Advapi32.SeKernelObject,
                Advapi32.OwnerSecurityInformation,
                out nint ownerSidPtr,
                out _,
                out _,
                out _,
                out securityDescriptor);

            if (status != 0 || ownerSidPtr == nint.Zero)
            {
                throw new UnauthorizedAccessException(
                    $"Unable to query named pipe server owner security descriptor (Win32 error {status}).");
            }

            if (!Advapi32.ConvertSidToStringSidW(ownerSidPtr, out nint stringSidPtr)
                || stringSidPtr == nint.Zero)
            {
                int err = Marshal.GetLastPInvokeError();
                throw new UnauthorizedAccessException(
                    $"Unable to convert named pipe server owner SID (Win32 error {err}).");
            }

            try
            {
                return Marshal.PtrToStringUni(stringSidPtr)
                    ?? throw new UnauthorizedAccessException("Named pipe server owner SID resolved to null.");
            }
            finally
            {
                _ = Kernel32.LocalFree(stringSidPtr);
            }
        }
        finally
        {
            if (securityDescriptor != nint.Zero)
            {
                _ = Kernel32.LocalFree(securityDescriptor);
            }
        }
    }
}
