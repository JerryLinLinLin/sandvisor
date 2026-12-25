using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Interop;

public sealed class HostWriteDestinationExistsException : IOException
{
    public HostWriteDestinationExistsException(string path)
        : base($"Host destination path '{path}' already exists.")
    {
        DestinationPath = path;
    }

    public string DestinationPath { get; }
}

public sealed class HostWriteDestinationIsDirectoryException : IOException
{
    public HostWriteDestinationIsDirectoryException(string path)
        : base($"Host destination path '{path}' is an existing directory, not a file.")
    {
        DestinationPath = path;
    }

    public string DestinationPath { get; }
}

public sealed class SafeCallerWriteFileSession : IAsyncDisposable, IDisposable
{
    private readonly CallerIdentityInfo _caller;
    private readonly SafeKernelHandle? _callerPrimaryToken;
    private readonly SafeFileHandle _tempHandle;
    private readonly FileStream _stream;
    private readonly bool _overwrite;
    private bool _committed;
    private bool _disposed;

    internal SafeCallerWriteFileSession(
        CallerIdentityInfo caller,
        SafeKernelHandle? callerPrimaryToken,
        SafeFileHandle tempHandle,
        FileStream stream,
        string finalDestinationPath,
        int directoriesCreated,
        bool overwrite)
    {
        _caller = caller;
        _callerPrimaryToken = callerPrimaryToken;
        _tempHandle = tempHandle;
        _stream = stream;
        FinalDestinationPath = finalDestinationPath;
        DirectoriesCreated = directoriesCreated;
        _overwrite = overwrite;
    }

    public FileStream Stream => _stream;

    public string FinalDestinationPath { get; }

    public int DirectoriesCreated { get; }

    public async ValueTask CommitAsync(DateTime? lastWriteTimeUtc = null, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_committed)
        {
            return;
        }

        await _stream.FlushAsync(cancellationToken).ConfigureAwait(false);

        if (lastWriteTimeUtc is DateTime timestamp && timestamp > DateTime.UnixEpoch)
        {
            try
            {
                File.SetLastWriteTimeUtc(_tempHandle, timestamp);
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }

        PipeSecurityHelper.CommitTempWriteFileAsCaller(
            _caller,
            _callerPrimaryToken,
            _tempHandle,
            FinalDestinationPath,
            _overwrite);

        _committed = true;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        try
        {
            if (!_committed && !_tempHandle.IsInvalid && !_tempHandle.IsClosed)
            {
                PipeSecurityHelper.TryMarkHandleDeleteOnClose(_tempHandle);
            }
        }
        finally
        {
            _stream.Dispose();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        try
        {
            if (!_committed && !_tempHandle.IsInvalid && !_tempHandle.IsClosed)
            {
                PipeSecurityHelper.TryMarkHandleDeleteOnClose(_tempHandle);
            }
        }
        finally
        {
            await _stream.DisposeAsync().ConfigureAwait(false);
        }
    }
}

public sealed record CallerIdentityInfo(
    int ProcessId,
    string Sid,
    bool IsElevatedAdmin = false,
    int SessionId = -1,
    long ProcessCreationTimeUtcTicks = 0,
    string? ProcessImagePath = null,
    Action<Action>? RunImpersonated = null)
{
    public SecurityIdentifier ToSecurityIdentifier()
    {
        return new SecurityIdentifier(Sid);
    }
}

public static class PipeSecurityHelper
{
    private const int DefaultBufferSize = 65536;
    private const string LocalSystemSidValue = "S-1-5-18";

    private static readonly byte[] s_builtinAdministratorsSidBytes = CreateWellKnownSidBinaryForm(
        WellKnownSidType.BuiltinAdministratorsSid);
    private static readonly Guid s_folderIdDesktop = new("B4BFCC3A-DB2C-424C-B029-7FE99A87C641");
    private static readonly Guid s_folderIdProfile = new("5E6C858F-0E22-4760-9AFE-EA3317B67173");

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

        bool ownerIsPrivileged = IsAdminOrSystemSidString(ownerSid);
        if (!ownerIsPrivileged)
        {
            bool allowCustomDevPipe = !isDefaultProductionPipe
                && AuthenticodeVerifier.GetBinarySignatureState(Environment.ProcessPath)
                    == BinarySignatureState.ConfirmedUnsigned
                && string.Equals(ownerSid, GetCurrentUserSid(), StringComparison.OrdinalIgnoreCase);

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

            if (!PipeSecurityNative.GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint actualServerPid))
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
            && HostDiagnosticsSnapshot.TryQueryWindowsServiceProcessId(
                SandvisorConstants.ServiceName,
                out uint serviceState,
                out int servicePid)
            && serviceState != 1u /* SERVICE_STOPPED */
            && servicePid > 0)
        {
            if (!PipeSecurityNative.GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint serverPid))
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
            ? GetCurrentUserSid()
            : expectedUserSid.Trim();

        if (!string.Equals(ownerSid, targetSid, StringComparison.OrdinalIgnoreCase)
            && !IsAdminOrSystemSidString(ownerSid))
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

            if (!PipeSecurityNative.GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint actualServerPid))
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

    private static string GetPipeObjectOwnerSid(SafePipeHandle pipeHandle)
    {
        nint securityDescriptor = nint.Zero;
        try
        {
            uint status = PipeSecurityNative.GetSecurityInfoPipe(
                pipeHandle,
                PipeSecurityNative.SeKernelObject,
                PipeSecurityNative.OwnerSecurityInformation,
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

            if (!PipeSecurityNative.ConvertSidToStringSidW(ownerSidPtr, out nint stringSidPtr)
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
                _ = PipeSecurityNative.LocalFree(stringSidPtr);
            }
        }
        finally
        {
            if (securityDescriptor != nint.Zero)
            {
                _ = PipeSecurityNative.LocalFree(securityDescriptor);
            }
        }
    }

    private static bool IsAdminOrSystemSidString(string sid) =>
        string.Equals(sid, LocalSystemSidValue, StringComparison.OrdinalIgnoreCase)
        || string.Equals(sid, "S-1-5-32-544", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Returns <see langword="true"/> when <paramref name="sid"/> is null/whitespace or one of
    /// Windows' built-in service accounts (<c>LocalSystem</c>, <c>LocalService</c>, or
    /// <c>NetworkService</c>).
    /// </summary>
    public static bool IsSystemAccountSid(string? sid)
    {
        if (string.IsNullOrWhiteSpace(sid))
        {
            return true;
        }

        string trimmed = sid.Trim();
        return string.Equals(trimmed, LocalSystemSidValue, StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "S-1-5-19", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "S-1-5-20", StringComparison.OrdinalIgnoreCase);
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

        CallerIdentityInfo identity = InspectProcessIdentity(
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

    public static bool IsCurrentProcessElevatedAdmin()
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

            string userSid = ExtractUserSidFromToken(tokenHandle);
            return IsTokenElevatedAdmin(tokenHandle, userSid);
        }
    }

    public static bool TryOpenVerifiedCallerPrimaryToken(
        CallerIdentityInfo caller,
        out SafeKernelHandle tokenHandle)
    {
        ArgumentNullException.ThrowIfNull(caller);

        tokenHandle = new SafeKernelHandle(nint.Zero, ownsHandle: false);
        if (string.IsNullOrWhiteSpace(caller.Sid))
        {
            return false;
        }

        if (caller.RunImpersonated is not null
            && TryDuplicateImpersonatedCallerPrimaryToken(caller, out SafeKernelHandle impersonatedPrimary))
        {
            tokenHandle = impersonatedPrimary;
            return true;
        }

        if (caller.ProcessId <= 0)
        {
            return false;
        }

        using SafeKernelHandle processHandle = PipeSecurityNative.OpenProcess(
            PipeSecurityNative.ProcessQueryLimitedInformation,
            false,
            (uint)caller.ProcessId);
        if (processHandle.IsInvalid)
        {
            return false;
        }

        if (caller.ProcessCreationTimeUtcTicks > 0)
        {
            long observedCreationTicks = TryGetProcessCreationTimeUtcTicks(processHandle);
            if (observedCreationTicks != caller.ProcessCreationTimeUtcTicks)
            {
                return false;
            }
        }

        if (!PipeSecurityNative.OpenProcessToken(
                processHandle,
                PipeSecurityNative.CallerPrimaryTokenAccess,
                out SafeKernelHandle opened)
            || opened.IsInvalid)
        {
            opened.Dispose();
            return false;
        }

        try
        {
            string observedSid = ExtractUserSidFromToken(opened);
            if (!string.Equals(observedSid, caller.Sid, StringComparison.OrdinalIgnoreCase))
            {
                opened.Dispose();
                return false;
            }

            tokenHandle = opened;
            return true;
        }
        catch (Win32Exception)
        {
            opened.Dispose();
            return false;
        }
        catch (InvalidOperationException)
        {
            opened.Dispose();
            return false;
        }
    }

    /// <summary>
    /// Creates a privilege-stripped copy of a verified caller primary token using
    /// <c>CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)</c> for HCS Plan 9 folder shares.
    /// Keeps all user/group SIDs and <c>SeChangeNotifyPrivilege</c> intact for normal DACL access
    /// while removing elevated privileges such as <c>SeCreateSymbolicLinkPrivilege</c>,
    /// <c>SeBackupPrivilege</c>, and <c>SeRestorePrivilege</c>.
    /// </summary>
    public static bool TryCreatePrivilegeStrippedPlan9Token(
        SafeKernelHandle primaryToken,
        out SafeKernelHandle strippedToken)
    {
        ArgumentNullException.ThrowIfNull(primaryToken);

        strippedToken = new SafeKernelHandle(nint.Zero, ownsHandle: false);
        if (primaryToken.IsInvalid || primaryToken.IsClosed)
        {
            return false;
        }

        bool addedRef = false;
        try
        {
            primaryToken.DangerousAddRef(ref addedRef);
            if (!PipeSecurityNative.CreateRestrictedToken(
                    primaryToken.DangerousGetHandle(),
                    PipeSecurityNative.DisableMaxPrivilege,
                    disableSidCount: 0,
                    sidsToDisable: nint.Zero,
                    deletePrivilegeCount: 0,
                    privilegesToDelete: nint.Zero,
                    restrictedSidCount: 0,
                    sidsToRestrict: nint.Zero,
                    out SafeKernelHandle created)
                || created.IsInvalid)
            {
                created.Dispose();
                return false;
            }

            strippedToken = created;
            return true;
        }
        finally
        {
            if (addedRef)
            {
                primaryToken.DangerousRelease();
            }
        }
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
            int status = PipeSecurityNative.NtQueryInformationFile(
                handle.DangerousGetHandle(),
                out IO_STATUS_BLOCK _,
                &info,
                (uint)sizeof(FILE_PIPE_LOCAL_INFORMATION),
                PipeSecurityNative.FilePipeLocalInformationClass);
            return status == 0 && info.NamedPipeState == PipeSecurityNative.FilePipeConnectedState;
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

    public static string? TryResolveCallerDesktopDirectory(CallerIdentityInfo caller)
    {
        return TryResolveCallerKnownFolder(caller, s_folderIdDesktop, Environment.SpecialFolder.DesktopDirectory);
    }

    public static string? TryResolveCallerUserProfileDirectory(CallerIdentityInfo caller)
    {
        return TryResolveCallerKnownFolder(caller, s_folderIdProfile, Environment.SpecialFolder.UserProfile);
    }

    private static string? TryResolveCallerKnownFolder(
        CallerIdentityInfo caller,
        Guid folderId,
        Environment.SpecialFolder fallbackSpecialFolder)
    {
        ArgumentNullException.ThrowIfNull(caller);

        if (TryOpenVerifiedCallerPrimaryToken(caller, out SafeKernelHandle tokenHandle))
        {
            using (tokenHandle)
            {
                nint pathPtr = nint.Zero;
                try
                {
                    Guid knownFolderId = folderId;
                    int hr = PipeSecurityNative.SHGetKnownFolderPath(
                        ref knownFolderId,
                        dwFlags: 0u,
                        tokenHandle,
                        out pathPtr);

                    if (hr >= 0 && pathPtr != nint.Zero)
                    {
                        string? resolvedPath = Marshal.PtrToStringUni(pathPtr);
                        if (!string.IsNullOrWhiteSpace(resolvedPath))
                        {
                            return resolvedPath;
                        }
                    }
                }
                finally
                {
                    if (pathPtr != nint.Zero)
                    {
                        Marshal.FreeCoTaskMem(pathPtr);
                    }
                }
            }
        }

        if (caller.RunImpersonated is null)
        {
            string fallbackPath = Environment.GetFolderPath(fallbackSpecialFolder);
            return string.IsNullOrWhiteSpace(fallbackPath) ? null : fallbackPath;
        }

        if (folderId == s_folderIdProfile && !string.IsNullOrWhiteSpace(caller.Sid))
        {
            string? regProfile = TryResolveProfilePathFromRegistry(caller.Sid);
            if (!string.IsNullOrWhiteSpace(regProfile))
            {
                return regProfile;
            }
        }

        return null;
    }

    private static string? TryResolveProfilePathFromRegistry(string sid)
    {
        if (string.IsNullOrWhiteSpace(sid)
            || !sid.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase)
            || sid.Contains('\\', StringComparison.Ordinal)
            || sid.Contains('/', StringComparison.Ordinal))
        {
            return null;
        }

        try
        {
            using RegistryKey? profileKey = Registry.LocalMachine.OpenSubKey(
                $@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}",
                writable: false);
            string? rawPath = profileKey?.GetValue("ProfileImagePath") as string;
            if (string.IsNullOrWhiteSpace(rawPath))
            {
                return null;
            }

            string expanded = Environment.ExpandEnvironmentVariables(rawPath.Trim());
            return string.IsNullOrWhiteSpace(expanded) ? null : expanded;
        }
        catch (System.Security.SecurityException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
    }

    public static T RunWithCallerToken<T>(
        CallerIdentityInfo caller,
        SafeKernelHandle? verifiedPrimaryToken,
        Func<T> action)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentNullException.ThrowIfNull(action);

        if (verifiedPrimaryToken is not null && !verifiedPrimaryToken.IsInvalid)
        {
            if (!PipeSecurityNative.ImpersonateLoggedOnUser(verifiedPrimaryToken))
            {
                int error = Marshal.GetLastPInvokeError();
                throw new Win32Exception(
                    error,
                    $"ImpersonateLoggedOnUser failed with Win32 error {error}.");
            }

            try
            {
                return action();
            }
            finally
            {
                if (!PipeSecurityNative.RevertToSelf())
                {
                    int revertError = Marshal.GetLastPInvokeError();
                    Environment.FailFast(
                        $"RevertToSelf failed with Win32 error {revertError}; terminating to prevent caller token leak.");
                }
            }
        }

        return RunAsCaller(caller, action);
    }

    public static CallerIdentityInfo InspectProcessIdentity(
        int processId,
        Action<Action>? runImpersonated = null)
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

            string userSid = ExtractUserSidFromToken(tokenHandle);
            bool isElevatedAdmin = IsTokenElevatedAdmin(tokenHandle, userSid);
            int sessionId = ExtractSessionIdFromToken(tokenHandle);
            long creationTimeUtcTicks = TryGetProcessCreationTimeUtcTicks(processHandle);
            string? imagePath = TryGetProcessImagePath(processHandle);

            return new CallerIdentityInfo(
                ProcessId: processId,
                Sid: userSid,
                IsElevatedAdmin: isElevatedAdmin,
                SessionId: sessionId,
                ProcessCreationTimeUtcTicks: creationTimeUtcTicks,
                ProcessImagePath: imagePath,
                RunImpersonated: runImpersonated);
        }
    }

    public static bool TryInspectProcessIdentity(int processId, out CallerIdentityInfo? identity)
    {
        if (processId <= 0)
        {
            identity = null;
            return false;
        }

        try
        {
            identity = InspectProcessIdentity(processId);
            return true;
        }
        catch (Win32Exception)
        {
            identity = null;
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            identity = null;
            return false;
        }
        catch (InvalidOperationException)
        {
            identity = null;
            return false;
        }
        catch (ArgumentException)
        {
            identity = null;
            return false;
        }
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

    public static string ValidateCallerHostPathSyntax(string rawPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rawPath);

        string trimmed = rawPath.Trim();
        for (int i = 0; i < trimmed.Length; i++)
        {
            if (trimmed[i] < 0x20)
            {
                throw new ArgumentException("Host path contains an invalid control character.", nameof(rawPath));
            }
        }

        if (trimmed.StartsWith(@"\\", StringComparison.Ordinal)
            || trimmed.StartsWith("//", StringComparison.Ordinal)
            || trimmed.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            throw new ArgumentException(
                $"Host path '{rawPath}' must be a local drive path; UNC and Win32 device paths are not permitted.",
                nameof(rawPath));
        }

        if (trimmed.Length < 3
            || !char.IsAsciiLetter(trimmed[0])
            || trimmed[1] != ':'
            || (trimmed[2] != '\\' && trimmed[2] != '/'))
        {
            throw new ArgumentException(
                $"Host path '{rawPath}' must be an absolute local drive-letter path (for example, C:\\Folder\\File).",
                nameof(rawPath));
        }

        if (trimmed.AsSpan(2).Contains(':'))
        {
            throw new ArgumentException(
                $"Host path '{rawPath}' contains an invalid colon or NTFS alternate data stream syntax.",
                nameof(rawPath));
        }

        string fullPath = Path.GetFullPath(trimmed);
        if (fullPath.Length < 3
            || !char.IsAsciiLetter(fullPath[0])
            || fullPath[1] != ':'
            || fullPath[2] != '\\')
        {
            throw new ArgumentException(
                $"Host path '{rawPath}' did not normalize to an absolute local drive path.",
                nameof(rawPath));
        }

        return fullPath;
    }

    public static T RunAsCaller<T>(CallerIdentityInfo caller, Func<T> action)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentNullException.ThrowIfNull(action);

        if (caller.RunImpersonated is null)
        {
            return action();
        }

        T result = default!;
        caller.RunImpersonated(() =>
        {
            result = action();
        });

        return result;
    }

    public static void RunAsCaller(CallerIdentityInfo caller, Action action)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentNullException.ThrowIfNull(action);

        if (caller.RunImpersonated is null)
        {
            action();
            return;
        }

        caller.RunImpersonated(action);
    }

    public static FileStream OpenFileStreamAsCaller(
        CallerIdentityInfo caller,
        string hostPath,
        FileMode mode,
        FileAccess access,
        FileShare share,
        int bufferSize = DefaultBufferSize,
        FileOptions options = FileOptions.Asynchronous,
        bool createParentDirectory = false)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(bufferSize);

        string fullPath = ValidateCallerHostPathSyntax(hostPath);

        SafeFileHandle handle = RunAsCaller(caller, () =>
        {
            if (createParentDirectory)
            {
                string? parentDirectory = Path.GetDirectoryName(fullPath);
                if (!string.IsNullOrEmpty(parentDirectory))
                {
                    Directory.CreateDirectory(parentDirectory);
                }
            }

            return File.OpenHandle(fullPath, mode, access, share, options);
        });

        try
        {
            return new FileStream(
                handle,
                access,
                bufferSize,
                isAsync: (options & FileOptions.Asynchronous) != 0);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    public static (SafeFileHandle Handle, string FinalPath, long FileLength) OpenFileHandleExclusiveWriteLockedNoReparseAsCaller(
        CallerIdentityInfo caller,
        string hostPath)
    {
        ArgumentNullException.ThrowIfNull(caller);

        string fullPath = ValidateCallerHostPathSyntax(hostPath);

        return RunAsCaller(caller, () =>
        {
            SafeFileHandle handle = PipeSecurityNative.CreateFileW(
                fullPath,
                PipeSecurityNative.GenericRead,
                PipeSecurityNative.FileShareRead,
                nint.Zero,
                PipeSecurityNative.OpenExisting,
                PipeSecurityNative.FileAttributeNormal | PipeSecurityNative.FileFlagOpenReparsePoint,
                nint.Zero);

            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastPInvokeError();
                handle.Dispose();
                throw CreateOpenPathException(fullPath, isDirectory: false, error);
            }

            try
            {
                uint fileType = PipeSecurityNative.GetFileType(handle);
                if (fileType != PipeSecurityNative.FileTypeDisk)
                {
                    throw new UnauthorizedAccessException(
                        $"Host path '{fullPath}' does not refer to a regular disk file.");
                }

                if (!PipeSecurityNative.GetFileInformationByHandle(handle, out BY_HANDLE_FILE_INFORMATION fileInfo))
                {
                    int error = Marshal.GetLastPInvokeError();
                    throw new Win32Exception(
                        error,
                        $"GetFileInformationByHandle failed for '{fullPath}' with Win32 error {error}.");
                }

                if ((fileInfo.dwFileAttributes & PipeSecurityNative.FileAttributeDirectory) != 0)
                {
                    throw new UnauthorizedAccessException($"Host path '{fullPath}' is a directory, not a file.");
                }

                if ((fileInfo.dwFileAttributes & PipeSecurityNative.FileAttributeReparsePoint) != 0)
                {
                    throw new UnauthorizedAccessException(
                        $"Host path '{fullPath}' is a reparse point or symbolic link, which is not permitted.");
                }

                string finalPath = ResolveFinalPathByHandle(handle);
                if (!string.Equals(finalPath, fullPath, StringComparison.OrdinalIgnoreCase))
                {
                    throw new UnauthorizedAccessException(
                        $"Host path '{fullPath}' resolved through a link or junction to '{finalPath}', which is not permitted.");
                }

                long length = ((long)fileInfo.nFileSizeHigh << 32) | fileInfo.nFileSizeLow;
                return (handle, finalPath, length);
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        });
    }

    public static (SafeFileHandle Handle, string FinalPath) OpenPathHandleLockedForReadAsCaller(
        CallerIdentityInfo caller,
        string hostPath,
        bool isDirectory)
    {
        ArgumentNullException.ThrowIfNull(caller);

        string fullPath = ValidateCallerHostPathSyntax(hostPath);

        return RunAsCaller(caller, () =>
        {
            uint flagsAndAttributes = isDirectory
                ? PipeSecurityNative.FileFlagBackupSemantics
                : PipeSecurityNative.FileAttributeNormal;

            SafeFileHandle handle = PipeSecurityNative.CreateFileW(
                fullPath,
                PipeSecurityNative.GenericRead,
                PipeSecurityNative.FileShareRead | PipeSecurityNative.FileShareWrite,
                nint.Zero,
                PipeSecurityNative.OpenExisting,
                flagsAndAttributes,
                nint.Zero);

            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastPInvokeError();
                handle.Dispose();
                throw CreateOpenPathException(fullPath, isDirectory, error);
            }

            try
            {
                if (!PipeSecurityNative.GetFileInformationByHandle(handle, out BY_HANDLE_FILE_INFORMATION fileInfo))
                {
                    int error = Marshal.GetLastPInvokeError();
                    throw new Win32Exception(
                        error,
                        $"GetFileInformationByHandle failed for '{fullPath}' with Win32 error {error}.");
                }

                bool handleIsDirectory = (fileInfo.dwFileAttributes & PipeSecurityNative.FileAttributeDirectory) != 0;
                if (isDirectory && !handleIsDirectory)
                {
                    throw new DirectoryNotFoundException($"Host path '{fullPath}' is not a directory.");
                }

                if (!isDirectory && handleIsDirectory)
                {
                    throw new FileNotFoundException($"Host path '{fullPath}' is a directory, not a file.", fullPath);
                }

                string finalPath = ResolveFinalPathByHandle(handle);
                return (handle, finalPath);
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        });
    }

    public static (SafeFileHandle Handle, string FinalPath, long FileLength, DateTime LastWriteTimeUtc, DateTime CreationTimeUtc, DateTime LastAccessTimeUtc)
        OpenPinnedReadOnlyFileHandleNoReparseAsCaller(
            CallerIdentityInfo caller,
            string hostPath,
            SafeKernelHandle? callerPrimaryToken = null)
    {
        ArgumentNullException.ThrowIfNull(caller);

        string fullPath = ValidateCallerHostPathSyntax(hostPath);

        return RunWithCallerToken(caller, callerPrimaryToken, () =>
        {
            const uint ShareAll = PipeSecurityNative.FileShareRead
                | PipeSecurityNative.FileShareWrite
                | PipeSecurityNative.FileShareDelete;

            SafeFileHandle handle = PipeSecurityNative.CreateFileW(
                fullPath,
                PipeSecurityNative.GenericRead,
                ShareAll,
                nint.Zero,
                PipeSecurityNative.OpenExisting,
                PipeSecurityNative.FileAttributeNormal | PipeSecurityNative.FileFlagOpenReparsePoint,
                nint.Zero);

            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastPInvokeError();
                handle.Dispose();
                throw CreateOpenPathException(fullPath, isDirectory: false, error);
            }

            try
            {
                if (NeedsFilterHydrationReopen(handle, fullPath))
                {
                    if (!PipeSecurityNative.GetFileInformationByHandle(handle, out BY_HANDLE_FILE_INFORMATION initialInfo))
                    {
                        int error = Marshal.GetLastPInvokeError();
                        throw new Win32Exception(
                            error,
                            $"GetFileInformationByHandle failed for '{fullPath}' with Win32 error {error}.");
                    }

                    // Keep the initial FILE_FLAG_OPEN_REPARSE_POINT handle open across reopen and verify
                    // identical volume serial + file index so a swapped symlink/junction cannot escape detection.
                    SafeFileHandle hydratedHandle = PipeSecurityNative.CreateFileW(
                        fullPath,
                        PipeSecurityNative.GenericRead,
                        ShareAll,
                        nint.Zero,
                        PipeSecurityNative.OpenExisting,
                        PipeSecurityNative.FileAttributeNormal,
                        nint.Zero);

                    if (hydratedHandle.IsInvalid)
                    {
                        int error = Marshal.GetLastPInvokeError();
                        hydratedHandle.Dispose();
                        throw CreateOpenPathException(fullPath, isDirectory: false, error);
                    }

                    try
                    {
                        EnsureNoForbiddenReparseTag(hydratedHandle, fullPath);
                        if (!PipeSecurityNative.GetFileInformationByHandle(hydratedHandle, out BY_HANDLE_FILE_INFORMATION hydratedInfo))
                        {
                            int error = Marshal.GetLastPInvokeError();
                            throw new Win32Exception(
                                error,
                                $"GetFileInformationByHandle failed for '{fullPath}' with Win32 error {error}.");
                        }

                        if (!HasSameFileIdentity(initialInfo, hydratedInfo))
                        {
                            throw new UnauthorizedAccessException(
                                $"Host file '{fullPath}' changed identity during hydration reopen.");
                        }
                    }
                    catch
                    {
                        hydratedHandle.Dispose();
                        throw;
                    }

                    handle.Dispose();
                    handle = hydratedHandle;
                }

                uint fileType = PipeSecurityNative.GetFileType(handle);
                if (fileType != PipeSecurityNative.FileTypeDisk)
                {
                    throw new UnauthorizedAccessException(
                        $"Host path '{fullPath}' does not refer to a regular disk file.");
                }

                if (!PipeSecurityNative.GetFileInformationByHandle(handle, out BY_HANDLE_FILE_INFORMATION fileInfo))
                {
                    int error = Marshal.GetLastPInvokeError();
                    throw new Win32Exception(
                        error,
                        $"GetFileInformationByHandle failed for '{fullPath}' with Win32 error {error}.");
                }

                if ((fileInfo.dwFileAttributes & PipeSecurityNative.FileAttributeDirectory) != 0)
                {
                    throw new FileNotFoundException($"Host path '{fullPath}' is a directory, not a file.", fullPath);
                }

                string finalPath = ResolveFinalPathByHandle(handle);
                long length = ((long)fileInfo.nFileSizeHigh << 32) | fileInfo.nFileSizeLow;
                DateTime lastWriteUtc = FileTimeToDateTimeUtc(fileInfo.ftLastWriteTime);
                DateTime creationUtc = FileTimeToDateTimeUtc(fileInfo.ftCreationTime);
                DateTime lastAccessUtc = FileTimeToDateTimeUtc(fileInfo.ftLastAccessTime);
                return (handle, finalPath, length, lastWriteUtc, creationUtc, lastAccessUtc);
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        });
    }

    public static (SafeFileHandle Handle, string FinalPath) OpenDirectoryHandleLockedNoReparseAsCaller(
        CallerIdentityInfo caller,
        string hostPath,
        bool requireWriteAccess,
        SafeKernelHandle? callerPrimaryToken = null)
    {
        ArgumentNullException.ThrowIfNull(caller);

        string fullPath = ValidateCallerHostPathSyntax(hostPath);

        return RunWithCallerToken(caller, callerPrimaryToken, () =>
        {
            uint desiredAccess = requireWriteAccess
                ? PipeSecurityNative.FileListDirectory
                    | PipeSecurityNative.FileAddFile
                    | PipeSecurityNative.FileAddSubdirectory
                    | PipeSecurityNative.FileReadAttributes
                    | PipeSecurityNative.Synchronize
                : PipeSecurityNative.GenericRead;

            const uint ShareReadWrite = PipeSecurityNative.FileShareRead | PipeSecurityNative.FileShareWrite;

            SafeFileHandle handle = PipeSecurityNative.CreateFileW(
                fullPath,
                desiredAccess,
                ShareReadWrite,
                nint.Zero,
                PipeSecurityNative.OpenExisting,
                PipeSecurityNative.FileFlagBackupSemantics | PipeSecurityNative.FileFlagOpenReparsePoint,
                nint.Zero);

            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastPInvokeError();
                handle.Dispose();
                throw CreateOpenPathException(fullPath, isDirectory: true, error);
            }

            try
            {
                if (NeedsFilterHydrationReopen(handle, fullPath))
                {
                    if (!PipeSecurityNative.GetFileInformationByHandle(handle, out BY_HANDLE_FILE_INFORMATION initialInfo))
                    {
                        int error = Marshal.GetLastPInvokeError();
                        throw new Win32Exception(
                            error,
                            $"GetFileInformationByHandle failed for '{fullPath}' with Win32 error {error}.");
                    }

                    // Keep the initial delete-locked handle open across reopen and verify identical
                    // volume serial + file index so a swapped symlink/junction cannot bypass TOCTOU defense.
                    SafeFileHandle hydratedHandle = PipeSecurityNative.CreateFileW(
                        fullPath,
                        desiredAccess,
                        ShareReadWrite,
                        nint.Zero,
                        PipeSecurityNative.OpenExisting,
                        PipeSecurityNative.FileFlagBackupSemantics,
                        nint.Zero);

                    if (hydratedHandle.IsInvalid)
                    {
                        int error = Marshal.GetLastPInvokeError();
                        hydratedHandle.Dispose();
                        throw CreateOpenPathException(fullPath, isDirectory: true, error);
                    }

                    try
                    {
                        EnsureNoForbiddenReparseTag(hydratedHandle, fullPath);
                        if (!PipeSecurityNative.GetFileInformationByHandle(hydratedHandle, out BY_HANDLE_FILE_INFORMATION hydratedInfo))
                        {
                            int error = Marshal.GetLastPInvokeError();
                            throw new Win32Exception(
                                error,
                                $"GetFileInformationByHandle failed for '{fullPath}' with Win32 error {error}.");
                        }

                        if (!HasSameFileIdentity(initialInfo, hydratedInfo))
                        {
                            throw new UnauthorizedAccessException(
                                $"Host directory '{fullPath}' changed identity during hydration reopen.");
                        }
                    }
                    catch
                    {
                        hydratedHandle.Dispose();
                        throw;
                    }

                    handle.Dispose();
                    handle = hydratedHandle;
                }

                if (!PipeSecurityNative.GetFileInformationByHandle(handle, out BY_HANDLE_FILE_INFORMATION fileInfo))
                {
                    int error = Marshal.GetLastPInvokeError();
                    throw new Win32Exception(
                        error,
                        $"GetFileInformationByHandle failed for '{fullPath}' with Win32 error {error}.");
                }

                if ((fileInfo.dwFileAttributes & PipeSecurityNative.FileAttributeDirectory) == 0)
                {
                    throw new DirectoryNotFoundException($"Host path '{fullPath}' is not a directory.");
                }

                string finalPath = ResolveFinalPathByHandle(handle);
                return (handle, finalPath);
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        });
    }

    public static string GetHandleOwnerSid(SafeFileHandle handle)
    {
        ArgumentNullException.ThrowIfNull(handle);

        uint result = PipeSecurityNative.GetSecurityInfo(
            handle,
            PipeSecurityNative.SeFileObject,
            PipeSecurityNative.OwnerSecurityInformation,
            out nint ownerSidPtr,
            out _,
            out _,
            out _,
            out nint securityDescriptorPtr);

        if (result != 0)
        {
            throw new Win32Exception(
                unchecked((int)result),
                $"GetSecurityInfo failed with Win32 error {result}.");
        }

        try
        {
            if (ownerSidPtr == nint.Zero)
            {
                throw new InvalidOperationException("Security descriptor did not contain an owner SID.");
            }

            if (!PipeSecurityNative.ConvertSidToStringSidW(ownerSidPtr, out nint stringSidPtr))
            {
                int error = Marshal.GetLastPInvokeError();
                throw new Win32Exception(error, $"ConvertSidToStringSidW failed with Win32 error {error}.");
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
        finally
        {
            if (securityDescriptorPtr != nint.Zero)
            {
                _ = PipeSecurityNative.LocalFree(securityDescriptorPtr);
            }
        }
    }

    public static bool TryInspectLocalPathNoReparseAsCaller(
        CallerIdentityInfo caller,
        string hostPath,
        out bool exists,
        out bool isDirectory,
        out bool isReparsePoint,
        out string? canonicalFinalPath,
        out int win32Error,
        SafeKernelHandle? callerPrimaryToken = null)
    {
        ArgumentNullException.ThrowIfNull(caller);

        string fullPath = ValidateCallerHostPathSyntax(hostPath);
        bool localExists = false;
        bool localIsDirectory = false;
        bool localIsReparsePoint = false;
        string? localFinalPath = null;
        int localWin32Error = 0;

        bool result = RunWithCallerToken(caller, callerPrimaryToken, () =>
            TryInspectLocalPathNoReparse(
                fullPath,
                out localExists,
                out localIsDirectory,
                out localIsReparsePoint,
                out localFinalPath,
                out localWin32Error));

        exists = localExists;
        isDirectory = localIsDirectory;
        isReparsePoint = localIsReparsePoint;
        canonicalFinalPath = localFinalPath;
        win32Error = localWin32Error;
        return result;
    }

    public static string EnsureDirectoryPathNoReparseAsCaller(
        CallerIdentityInfo caller,
        string hostDirectoryPath,
        out int directoriesCreated,
        SafeKernelHandle? callerPrimaryToken = null,
        Action<string>? validateCanonicalTarget = null)
    {
        ArgumentNullException.ThrowIfNull(caller);

        string fullPath = ValidateCallerHostPathSyntax(hostDirectoryPath);
        int createdCount = 0;

        string finalDirectory = RunWithCallerToken(caller, callerPrimaryToken, () =>
            EnsureDirectoryChainNoReparseCore(fullPath, out createdCount, validateCanonicalTarget));

        directoriesCreated = createdCount;
        return finalDirectory;
    }

    public static unsafe string WriteLocalFileAtomicallyNoReparse(
        string hostFilePath,
        ReadOnlySpan<byte> content,
        bool overwrite,
        Action<string> validateCanonicalDestination)
    {
        ArgumentNullException.ThrowIfNull(validateCanonicalDestination);

        string fullPath = ValidateCallerHostPathSyntax(hostFilePath);
        string? parentPath = Path.GetDirectoryName(fullPath);
        string fileName = Path.GetFileName(fullPath);
        if (string.IsNullOrWhiteSpace(parentPath) || string.IsNullOrWhiteSpace(fileName))
        {
            throw new ArgumentException(
                $"Host destination path '{hostFilePath}' must include both a directory and a file name.",
                nameof(hostFilePath));
        }

        // Pin the entire parent directory chain (including drive root / subst resolution) without
        // FILE_SHARE_DELETE across temp creation, write, destination validation, and atomic rename.
        (string finalParentDir, List<SafeFileHandle> pinnedParents) = EnsureDirectoryChainNoReparsePinnedCore(
            parentPath,
            out _,
            projectedParent => validateCanonicalDestination(Path.Combine(projectedParent, fileName)));

        try
        {
            string canonicalDestPath = Path.Combine(finalParentDir, fileName);
            validateCanonicalDestination(canonicalDestPath);
            ValidateExistingDestinationForWrite(canonicalDestPath, overwrite);

            string tempFileName = $".sandvisor-shot-{Guid.NewGuid():N}.tmp";
            string tempFilePath = Path.Combine(finalParentDir, tempFileName);
            SafeFileHandle tempHandle = PipeSecurityNative.CreateFileW(
                ToWin32Path(tempFilePath),
                PipeSecurityNative.GenericWrite | PipeSecurityNative.DeleteAccess,
                dwShareMode: 0u,
                nint.Zero,
                PipeSecurityNative.CreateNew,
                PipeSecurityNative.FileAttributeNormal | PipeSecurityNative.FileFlagOpenReparsePoint,
                nint.Zero);

            if (tempHandle.IsInvalid)
            {
                int error = Marshal.GetLastPInvokeError();
                tempHandle.Dispose();
                throw CreateOpenPathException(tempFilePath, isDirectory: false, error);
            }

            bool committed = false;
            try
            {
                uint fileType = PipeSecurityNative.GetFileType(tempHandle);
                if (fileType != PipeSecurityNative.FileTypeDisk)
                {
                    throw new UnauthorizedAccessException(
                        $"Temporary host path '{tempFilePath}' does not refer to a regular disk file.");
                }

                EnsureNoForbiddenReparseTag(tempHandle, tempFilePath);
                string resolvedTempPath = ResolveFinalPathByHandle(tempHandle);
                string? resolvedTempParent = Path.GetDirectoryName(resolvedTempPath);
                if (string.IsNullOrEmpty(resolvedTempParent)
                    || !string.Equals(
                        resolvedTempParent.TrimEnd('\\'),
                        finalParentDir.TrimEnd('\\'),
                        StringComparison.OrdinalIgnoreCase))
                {
                    throw new UnauthorizedAccessException(
                        $"Temporary host path '{tempFilePath}' resolved outside '{finalParentDir}'.");
                }

                using var stream = new FileStream(tempHandle, FileAccess.Write, DefaultBufferSize, isAsync: false);
                try
                {
                    stream.Write(content);
                    stream.Flush(flushToDisk: true);

                    ValidateExistingDestinationForWrite(canonicalDestPath, overwrite);

                    string win32Target = ToWin32Path(canonicalDestPath);
                    int nameByteLength = checked(win32Target.Length * sizeof(char));
                    int headerSize = Marshal.OffsetOf<FILE_RENAME_INFO_LAYOUT>(nameof(FILE_RENAME_INFO_LAYOUT.FirstChar)).ToInt32();
                    int totalBytes = checked(headerSize + nameByteLength + sizeof(char));
                    byte[] buffer = new byte[totalBytes];

                    fixed (byte* bufferPtr = buffer)
                    {
                        FILE_RENAME_INFO_LAYOUT* info = (FILE_RENAME_INFO_LAYOUT*)bufferPtr;
                        info->ReplaceIfExists = overwrite ? 1u : 0u;
                        info->RootDirectory = nint.Zero;
                        info->FileNameLength = (uint)nameByteLength;
                        char* destChars = (char*)(bufferPtr + headerSize);
                        win32Target.AsSpan().CopyTo(new Span<char>(destChars, win32Target.Length));
                        destChars[win32Target.Length] = '\0';

                        if (!PipeSecurityNative.SetFileInformationByHandle(
                                tempHandle,
                                PipeSecurityNative.FileRenameInfoClass,
                                bufferPtr,
                                (uint)totalBytes))
                        {
                            int error = Marshal.GetLastPInvokeError();
                            if (error is PipeSecurityNative.ErrorFileExists or PipeSecurityNative.ErrorAlreadyExists)
                            {
                                throw new HostWriteDestinationExistsException(canonicalDestPath);
                            }

                            if (TryInspectLocalPathNoReparse(
                                    canonicalDestPath,
                                    out bool destExists,
                                    out bool destIsDir,
                                    out _,
                                    out _,
                                    out _)
                                && destExists
                                && destIsDir)
                            {
                                throw new HostWriteDestinationIsDirectoryException(canonicalDestPath);
                            }

                            throw new Win32Exception(
                                error,
                                $"Failed to finalize host file '{canonicalDestPath}' (Win32 error {error}).");
                        }
                    }

                    committed = true;
                    return canonicalDestPath;
                }
                finally
                {
                    if (!committed)
                    {
                        TryMarkHandleDeleteOnClose(tempHandle);
                    }
                }
            }
            catch
            {
                if (!committed && !tempHandle.IsClosed)
                {
                    TryMarkHandleDeleteOnClose(tempHandle);
                    tempHandle.Dispose();
                }

                throw;
            }
        }
        finally
        {
            for (int i = pinnedParents.Count - 1; i >= 0; i--)
            {
                pinnedParents[i].Dispose();
            }
        }
    }

    public static SafeCallerWriteFileSession OpenFileForWriteNoReparseAsCaller(
        CallerIdentityInfo caller,
        string hostFilePath,
        bool overwrite,
        Action<string> validateCanonicalDestination,
        SafeKernelHandle? callerPrimaryToken = null)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentNullException.ThrowIfNull(validateCanonicalDestination);

        string fullPath = ValidateCallerHostPathSyntax(hostFilePath);
        string? parentPath = Path.GetDirectoryName(fullPath);
        string fileName = Path.GetFileName(fullPath);
        if (string.IsNullOrWhiteSpace(parentPath) || string.IsNullOrWhiteSpace(fileName))
        {
            throw new ArgumentException(
                $"Host destination path '{hostFilePath}' must include both a directory and a file name.",
                nameof(hostFilePath));
        }

        int directoriesCreated = 0;
        string canonicalDestPath = string.Empty;

        SafeFileHandle tempHandle = RunWithCallerToken(caller, callerPrimaryToken, () =>
        {
            (string finalParentDir, List<SafeFileHandle> pinnedParents) = EnsureDirectoryChainNoReparsePinnedCore(
                parentPath,
                out directoriesCreated,
                projectedParent => validateCanonicalDestination(Path.Combine(projectedParent, fileName)));

            try
            {
                canonicalDestPath = Path.Combine(finalParentDir, fileName);
                validateCanonicalDestination(canonicalDestPath);
                ValidateExistingDestinationForWrite(canonicalDestPath, overwrite);

                string tempFileName = $".sandvisor-cp-{Guid.NewGuid():N}.tmp";
                string tempFilePath = Path.Combine(finalParentDir, tempFileName);
                SafeFileHandle handle = PipeSecurityNative.CreateFileW(
                    ToWin32Path(tempFilePath),
                    PipeSecurityNative.GenericWrite | PipeSecurityNative.DeleteAccess,
                    dwShareMode: 0u,
                    nint.Zero,
                    PipeSecurityNative.CreateNew,
                    PipeSecurityNative.FileAttributeNormal
                        | PipeSecurityNative.FileFlagOpenReparsePoint
                        | PipeSecurityNative.FileFlagOverlapped,
                    nint.Zero);

                if (handle.IsInvalid)
                {
                    int error = Marshal.GetLastPInvokeError();
                    handle.Dispose();
                    throw CreateOpenPathException(tempFilePath, isDirectory: false, error);
                }

                try
                {
                    uint fileType = PipeSecurityNative.GetFileType(handle);
                    if (fileType != PipeSecurityNative.FileTypeDisk)
                    {
                        throw new UnauthorizedAccessException(
                            $"Temporary host path '{tempFilePath}' does not refer to a regular disk file.");
                    }

                    EnsureNoForbiddenReparseTag(handle, tempFilePath);
                    string resolvedTempPath = ResolveFinalPathByHandle(handle);
                    string? resolvedTempParent = Path.GetDirectoryName(resolvedTempPath);
                    if (string.IsNullOrEmpty(resolvedTempParent)
                        || !string.Equals(
                            resolvedTempParent.TrimEnd('\\'),
                            finalParentDir.TrimEnd('\\'),
                            StringComparison.OrdinalIgnoreCase))
                    {
                        throw new UnauthorizedAccessException(
                            $"Temporary host path '{tempFilePath}' resolved outside '{finalParentDir}'.");
                    }

                    return handle;
                }
                catch
                {
                    TryMarkHandleDeleteOnClose(handle);
                    handle.Dispose();
                    throw;
                }
            }
            finally
            {
                for (int i = pinnedParents.Count - 1; i >= 0; i--)
                {
                    pinnedParents[i].Dispose();
                }
            }
        });

        try
        {
            var stream = new FileStream(tempHandle, FileAccess.Write, DefaultBufferSize, isAsync: true);
            return new SafeCallerWriteFileSession(
                caller,
                callerPrimaryToken,
                tempHandle,
                stream,
                canonicalDestPath,
                directoriesCreated,
                overwrite);
        }
        catch
        {
            TryMarkHandleDeleteOnClose(tempHandle);
            tempHandle.Dispose();
            throw;
        }
    }

    internal static unsafe void CommitTempWriteFileAsCaller(
        CallerIdentityInfo caller,
        SafeKernelHandle? callerPrimaryToken,
        SafeFileHandle tempHandle,
        string canonicalDestinationPath,
        bool overwrite)
    {
        RunWithCallerToken(caller, callerPrimaryToken, () =>
        {
            string? parentDir = Path.GetDirectoryName(canonicalDestinationPath);
            if (string.IsNullOrWhiteSpace(parentDir))
            {
                throw new UnauthorizedAccessException($"Invalid host destination '{canonicalDestinationPath}'.");
            }

            // Re-verify and pin the entire parent directory chain (without FILE_SHARE_DELETE) across atomic rename commit.
            (string verifiedParent, List<SafeFileHandle> pinnedParents) = EnsureDirectoryChainNoReparsePinnedCore(
                parentDir,
                out _,
                validateCanonicalTarget: null);

            try
            {
                if (!string.Equals(
                        verifiedParent.TrimEnd('\\'),
                        parentDir.TrimEnd('\\'),
                        StringComparison.OrdinalIgnoreCase))
                {
                    throw new UnauthorizedAccessException(
                        $"Host destination parent '{parentDir}' changed before commit.");
                }

                ValidateExistingDestinationForWrite(canonicalDestinationPath, overwrite);

                string win32Target = ToWin32Path(canonicalDestinationPath);
                int nameByteLength = checked(win32Target.Length * sizeof(char));
                int headerSize = Marshal.OffsetOf<FILE_RENAME_INFO_LAYOUT>(nameof(FILE_RENAME_INFO_LAYOUT.FirstChar)).ToInt32();
                int totalBytes = checked(headerSize + nameByteLength + sizeof(char));
                byte[] buffer = new byte[totalBytes];

                fixed (byte* bufferPtr = buffer)
                {
                    FILE_RENAME_INFO_LAYOUT* info = (FILE_RENAME_INFO_LAYOUT*)bufferPtr;
                    info->ReplaceIfExists = overwrite ? 1u : 0u;
                    info->RootDirectory = nint.Zero;
                    info->FileNameLength = (uint)nameByteLength;
                    char* destChars = (char*)(bufferPtr + headerSize);
                    win32Target.AsSpan().CopyTo(new Span<char>(destChars, win32Target.Length));
                    destChars[win32Target.Length] = '\0';

                    if (!PipeSecurityNative.SetFileInformationByHandle(
                            tempHandle,
                            PipeSecurityNative.FileRenameInfoClass,
                            bufferPtr,
                            (uint)totalBytes))
                    {
                        int error = Marshal.GetLastPInvokeError();
                        if (error is PipeSecurityNative.ErrorFileExists or PipeSecurityNative.ErrorAlreadyExists)
                        {
                            throw new HostWriteDestinationExistsException(canonicalDestinationPath);
                        }

                        throw new Win32Exception(
                            error,
                            $"Failed to finalize host file '{canonicalDestinationPath}' (Win32 error {error}).");
                    }
                }
            }
            finally
            {
                for (int i = pinnedParents.Count - 1; i >= 0; i--)
                {
                    pinnedParents[i].Dispose();
                }
            }

            return true;
        });
    }

    internal static unsafe void TryMarkHandleDeleteOnClose(SafeFileHandle handle)
    {
        if (handle.IsInvalid || handle.IsClosed)
        {
            return;
        }

        byte deleteFlag = 1;
        _ = PipeSecurityNative.SetFileInformationByHandle(
            handle,
            PipeSecurityNative.FileDispositionInfoClass,
            &deleteFlag,
            sizeof(byte));
    }

    private static string EnsureDirectoryChainNoReparseCore(
        string fullPath,
        out int directoriesCreated,
        Action<string>? validateCanonicalTarget = null)
    {
        (string finalPath, List<SafeFileHandle> pinnedHandles) = EnsureDirectoryChainNoReparsePinnedCore(
            fullPath,
            out directoriesCreated,
            validateCanonicalTarget);

        for (int i = pinnedHandles.Count - 1; i >= 0; i--)
        {
            pinnedHandles[i].Dispose();
        }

        return finalPath;
    }

    private static (string CanonicalPath, List<SafeFileHandle> PinnedHandles) EnsureDirectoryChainNoReparsePinnedCore(
        string fullPath,
        out int directoriesCreated,
        Action<string>? validateCanonicalTarget)
    {
        directoriesCreated = 0;
        string? root = Path.GetPathRoot(fullPath);
        if (string.IsNullOrEmpty(root))
        {
            throw new ArgumentException($"Host directory path '{fullPath}' has no drive root.", nameof(fullPath));
        }

        string normalizedRoot = root.EndsWith('\\') ? root : root + @"\";
        string trimmed = fullPath.TrimEnd('\\');

        var pinnedHandles = new List<SafeFileHandle>();
        try
        {
            // Verify and resolve drive root first (catches subst drive redirections before any directory creation).
            SafeFileHandle rootHandle = PipeSecurityNative.CreateFileW(
                normalizedRoot,
                PipeSecurityNative.FileReadAttributes,
                PipeSecurityNative.FileShareRead | PipeSecurityNative.FileShareWrite,
                nint.Zero,
                PipeSecurityNative.OpenExisting,
                PipeSecurityNative.FileFlagBackupSemantics | PipeSecurityNative.FileFlagOpenReparsePoint,
                nint.Zero);
            if (rootHandle.IsInvalid)
            {
                int error = Marshal.GetLastPInvokeError();
                rootHandle.Dispose();
                throw CreateOpenPathException(normalizedRoot, isDirectory: true, error);
            }

            pinnedHandles.Add(rootHandle);
            string resolvedRoot = ResolveFinalPathByHandle(rootHandle);
            string resolvedRootTrimmed = resolvedRoot.Length > 3 ? resolvedRoot.TrimEnd('\\') : resolvedRoot;

            if (trimmed.Length <= normalizedRoot.Length)
            {
                validateCanonicalTarget?.Invoke(resolvedRootTrimmed);
                return (resolvedRootTrimmed, pinnedHandles);
            }

            string relative = trimmed[normalizedRoot.Length..];
            string projectedTarget = Path.Combine(resolvedRootTrimmed, relative);
            validateCanonicalTarget?.Invoke(projectedTarget);

            string[] segments = relative.Split('\\', StringSplitOptions.RemoveEmptyEntries);
            string current = normalizedRoot.TrimEnd('\\');
            string previousFinalPath = resolvedRootTrimmed;

            foreach (string segment in segments)
            {
                current = current + @"\" + segment;
                string win32Current = ToWin32Path(current);
                bool openedExisting = TryOpenDirectorySegmentNoReparse(win32Current, current, out SafeFileHandle? segHandle, out int openError);
                if (!openedExisting)
                {
                    if (openError is PipeSecurityNative.ErrorFileNotFound or PipeSecurityNative.ErrorPathNotFound)
                    {
                        validateCanonicalTarget?.Invoke(Path.Combine(previousFinalPath, segment));
                        if (PipeSecurityNative.CreateDirectoryW(win32Current, nint.Zero))
                        {
                            directoriesCreated++;
                        }
                        else
                        {
                            int createError = Marshal.GetLastPInvokeError();
                            if (createError != PipeSecurityNative.ErrorAlreadyExists)
                            {
                                throw CreateOpenPathException(current, isDirectory: true, createError);
                            }
                        }

                        if (!TryOpenDirectorySegmentNoReparse(win32Current, current, out segHandle, out openError))
                        {
                            throw CreateOpenPathException(current, isDirectory: true, openError);
                        }
                    }
                    else
                    {
                        throw CreateOpenPathException(current, isDirectory: true, openError);
                    }
                }

                pinnedHandles.Add(segHandle!);
                EnsureNoForbiddenReparseTag(segHandle!, current);
                if (!PipeSecurityNative.GetFileInformationByHandle(segHandle!, out BY_HANDLE_FILE_INFORMATION info))
                {
                    int infoError = Marshal.GetLastPInvokeError();
                    throw new Win32Exception(
                        infoError,
                        $"GetFileInformationByHandle failed for '{current}' with Win32 error {infoError}.");
                }

                if ((info.dwFileAttributes & PipeSecurityNative.FileAttributeDirectory) == 0)
                {
                    throw new IOException($"Host path '{current}' already exists as a file, not a directory.");
                }

                string segFinal = ResolveFinalPathByHandle(segHandle!).TrimEnd('\\');
                string? segParent = Path.GetDirectoryName(segFinal);
                if (string.IsNullOrEmpty(segParent)
                    || !string.Equals(
                        segParent.TrimEnd('\\'),
                        previousFinalPath.TrimEnd('\\'),
                        StringComparison.OrdinalIgnoreCase))
                {
                    throw new UnauthorizedAccessException(
                        $"Host path '{current}' resolved outside its verified parent directory '{previousFinalPath}'.");
                }

                previousFinalPath = segFinal;
            }

            validateCanonicalTarget?.Invoke(previousFinalPath);
            return (previousFinalPath.TrimEnd('\\'), pinnedHandles);
        }
        catch
        {
            for (int i = pinnedHandles.Count - 1; i >= 0; i--)
            {
                pinnedHandles[i].Dispose();
            }

            throw;
        }
    }

    private static bool TryOpenDirectorySegmentNoReparse(
        string win32Path,
        string displayPath,
        out SafeFileHandle? handle,
        out int win32Error)
    {
        // Omit FILE_SHARE_DELETE so verified parent segments cannot be unlinked/replaced with a junction while pinned.
        SafeFileHandle candidate = PipeSecurityNative.CreateFileW(
            win32Path,
            PipeSecurityNative.FileReadAttributes,
            PipeSecurityNative.FileShareRead | PipeSecurityNative.FileShareWrite,
            nint.Zero,
            PipeSecurityNative.OpenExisting,
            PipeSecurityNative.FileFlagBackupSemantics | PipeSecurityNative.FileFlagOpenReparsePoint,
            nint.Zero);

        if (candidate.IsInvalid)
        {
            win32Error = Marshal.GetLastPInvokeError();
            candidate.Dispose();
            handle = null;
            return false;
        }

        _ = displayPath;
        win32Error = 0;
        handle = candidate;
        return true;
    }

    private static void ValidateExistingDestinationForWrite(string canonicalDestPath, bool overwrite)
    {
        using SafeFileHandle existing = PipeSecurityNative.CreateFileW(
            ToWin32Path(canonicalDestPath),
            PipeSecurityNative.FileReadAttributes,
            PipeSecurityNative.FileShareRead | PipeSecurityNative.FileShareWrite | PipeSecurityNative.FileShareDelete,
            nint.Zero,
            PipeSecurityNative.OpenExisting,
            PipeSecurityNative.FileFlagBackupSemantics | PipeSecurityNative.FileFlagOpenReparsePoint,
            nint.Zero);

        if (existing.IsInvalid)
        {
            int error = Marshal.GetLastPInvokeError();
            if (error is PipeSecurityNative.ErrorFileNotFound or PipeSecurityNative.ErrorPathNotFound)
            {
                return;
            }

            throw CreateOpenPathException(canonicalDestPath, isDirectory: false, error);
        }

        EnsureNoForbiddenReparseTag(existing, canonicalDestPath);
        if (!PipeSecurityNative.GetFileInformationByHandle(existing, out BY_HANDLE_FILE_INFORMATION info))
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(
                error,
                $"GetFileInformationByHandle failed for '{canonicalDestPath}' with Win32 error {error}.");
        }

        if ((info.dwFileAttributes & PipeSecurityNative.FileAttributeDirectory) != 0)
        {
            throw new HostWriteDestinationIsDirectoryException(canonicalDestPath);
        }

        if (!overwrite)
        {
            throw new HostWriteDestinationExistsException(canonicalDestPath);
        }
    }

    private static string ToWin32Path(string fullPath)
    {
        if (fullPath.Length >= 248 && !fullPath.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            return @"\\?\" + fullPath;
        }

        return fullPath;
    }

    public static bool TryInspectLocalPathNoReparse(
        string fullPath,
        out bool exists,
        out bool isDirectory,
        out bool isReparsePoint,
        out string? canonicalFinalPath,
        out int win32Error)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fullPath);

        exists = false;
        isDirectory = false;
        isReparsePoint = false;
        canonicalFinalPath = null;
        win32Error = 0;

        using SafeFileHandle handle = PipeSecurityNative.CreateFileW(
            fullPath,
            PipeSecurityNative.FileReadAttributes,
            PipeSecurityNative.FileShareRead | PipeSecurityNative.FileShareWrite | PipeSecurityNative.FileShareDelete,
            nint.Zero,
            PipeSecurityNative.OpenExisting,
            PipeSecurityNative.FileFlagBackupSemantics | PipeSecurityNative.FileFlagOpenReparsePoint,
            nint.Zero);

        if (handle.IsInvalid)
        {
            win32Error = Marshal.GetLastPInvokeError();
            if (win32Error is 2 or 3)
            {
                exists = false;
                win32Error = 0;
                return true;
            }

            return false;
        }

        exists = true;
        if (!PipeSecurityNative.GetFileInformationByHandle(handle, out BY_HANDLE_FILE_INFORMATION info))
        {
            win32Error = Marshal.GetLastPInvokeError();
            return false;
        }

        isDirectory = (info.dwFileAttributes & PipeSecurityNative.FileAttributeDirectory) != 0;
        if ((info.dwFileAttributes & PipeSecurityNative.FileAttributeReparsePoint) != 0)
        {
            isReparsePoint = IsForbiddenReparseTagHandle(handle);
        }
        else
        {
            isReparsePoint = false;
        }

        if (!isReparsePoint)
        {
            canonicalFinalPath = ResolveFinalPathByHandle(handle).TrimEnd('\\');
        }

        return true;
    }

    private static unsafe bool IsForbiddenReparseTagHandle(SafeFileHandle handle)
    {
        FILE_ATTRIBUTE_TAG_INFO tagInfo = default;
        if (!PipeSecurityNative.GetFileInformationByHandleEx(
                handle,
                PipeSecurityNative.FileAttributeTagInfoClass,
                &tagInfo,
                (uint)sizeof(FILE_ATTRIBUTE_TAG_INFO)))
        {
            return true;
        }

        if ((tagInfo.FileAttributes & PipeSecurityNative.FileAttributeReparsePoint) == 0)
        {
            return false;
        }

        return !IsSafeNonRedirectingFilterReparseTag(tagInfo.ReparseTag);
    }

    private static bool HasSameFileIdentity(
        in BY_HANDLE_FILE_INFORMATION left,
        in BY_HANDLE_FILE_INFORMATION right)
    {
        return left.dwVolumeSerialNumber == right.dwVolumeSerialNumber
            && left.nFileIndexHigh == right.nFileIndexHigh
            && left.nFileIndexLow == right.nFileIndexLow;
    }

    internal static unsafe bool NeedsFilterHydrationReopen(SafeFileHandle handle, string fullPath)
    {
        FILE_ATTRIBUTE_TAG_INFO tagInfo = default;
        if (!PipeSecurityNative.GetFileInformationByHandleEx(
                handle,
                PipeSecurityNative.FileAttributeTagInfoClass,
                &tagInfo,
                (uint)sizeof(FILE_ATTRIBUTE_TAG_INFO)))
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(
                error,
                $"GetFileInformationByHandleEx(FileAttributeTagInfo) failed for '{fullPath}' with Win32 error {error}.");
        }

        if ((tagInfo.FileAttributes & PipeSecurityNative.FileAttributeReparsePoint) == 0)
        {
            return false;
        }

        if (IsSafeNonRedirectingFilterReparseTag(tagInfo.ReparseTag))
        {
            return true;
        }

        throw new UnauthorizedAccessException(
            $"Host path '{fullPath}' is a symbolic link, junction, or unsupported reparse point (0x{tagInfo.ReparseTag:X8}).");
    }

    internal static unsafe void EnsureNoForbiddenReparseTag(SafeFileHandle handle, string fullPath)
    {
        FILE_ATTRIBUTE_TAG_INFO tagInfo = default;
        if (!PipeSecurityNative.GetFileInformationByHandleEx(
                handle,
                PipeSecurityNative.FileAttributeTagInfoClass,
                &tagInfo,
                (uint)sizeof(FILE_ATTRIBUTE_TAG_INFO)))
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(
                error,
                $"GetFileInformationByHandleEx(FileAttributeTagInfo) failed for '{fullPath}' with Win32 error {error}.");
        }

        if ((tagInfo.FileAttributes & PipeSecurityNative.FileAttributeReparsePoint) != 0
            && !IsSafeNonRedirectingFilterReparseTag(tagInfo.ReparseTag))
        {
            throw new UnauthorizedAccessException(
                $"Host path '{fullPath}' is a symbolic link, junction, or unsupported reparse point (0x{tagInfo.ReparseTag:X8}).");
        }
    }

    internal static bool IsSafeNonRedirectingFilterReparseTag(uint reparseTag)
    {
        if ((reparseTag & PipeSecurityNative.ReparseTagNameSurrogateBit) != 0)
        {
            return false;
        }

        return reparseTag is PipeSecurityNative.IoReparseTagWof or PipeSecurityNative.IoReparseTagDedup
            || (reparseTag & PipeSecurityNative.IoReparseTagCloudMask) == PipeSecurityNative.IoReparseTagCloudBase;
    }

    private static DateTime FileTimeToDateTimeUtc(FILETIME ft)
    {
        long raw = ((long)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
        if (raw <= 0)
        {
            return DateTime.UnixEpoch;
        }

        try
        {
            return DateTime.FromFileTimeUtc(raw);
        }
        catch (ArgumentOutOfRangeException)
        {
            return DateTime.UnixEpoch;
        }
    }

    private static bool TryDuplicateImpersonatedCallerPrimaryToken(
        CallerIdentityInfo caller,
        out SafeKernelHandle primaryToken)
    {
        primaryToken = new SafeKernelHandle(nint.Zero, ownsHandle: false);
        SafeKernelHandle? duplicated = null;

        try
        {
            caller.RunImpersonated!(() =>
            {
                nint currentThread = PipeSecurityNative.GetCurrentThread();
                if (!PipeSecurityNative.OpenThreadToken(
                        currentThread,
                        PipeSecurityNative.TokenDuplicate | PipeSecurityNative.TokenQuery,
                        openAsSelf: true,
                        out SafeKernelHandle impToken)
                    || impToken.IsInvalid)
                {
                    impToken.Dispose();
                    return;
                }

                using (impToken)
                {
                    if (!PipeSecurityNative.DuplicateTokenEx(
                            impToken,
                            PipeSecurityNative.CallerPrimaryTokenAccess,
                            nint.Zero,
                            SecurityImpersonationLevel.SecurityImpersonation,
                            TokenType.TokenPrimary,
                            out SafeKernelHandle candidate)
                        || candidate.IsInvalid)
                    {
                        candidate.Dispose();
                        return;
                    }

                    duplicated = candidate;
                }
            });

            if (duplicated is null || duplicated.IsInvalid)
            {
                duplicated?.Dispose();
                return false;
            }

            string observedSid = ExtractUserSidFromToken(duplicated);
            if (!string.Equals(observedSid, caller.Sid, StringComparison.OrdinalIgnoreCase))
            {
                duplicated.Dispose();
                return false;
            }

            primaryToken = duplicated;
            return true;
        }
        catch (Win32Exception)
        {
            duplicated?.Dispose();
            return false;
        }
        catch (IOException)
        {
            duplicated?.Dispose();
            return false;
        }
        catch (ObjectDisposedException)
        {
            duplicated?.Dispose();
            return false;
        }
        catch (InvalidOperationException)
        {
            duplicated?.Dispose();
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            duplicated?.Dispose();
            return false;
        }
    }

    private static byte[] CreateWellKnownSidBinaryForm(WellKnownSidType sidType)
    {
        var sid = new SecurityIdentifier(sidType, null);
        byte[] bytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bytes, 0);
        return bytes;
    }

    private static Exception CreateOpenPathException(string fullPath, bool isDirectory, int win32Error)
    {
        return win32Error switch
        {
            PipeSecurityNative.ErrorFileNotFound => isDirectory
                ? new DirectoryNotFoundException($"Host directory '{fullPath}' was not found.")
                : new FileNotFoundException($"Host file '{fullPath}' was not found.", fullPath),
            PipeSecurityNative.ErrorPathNotFound => new DirectoryNotFoundException(
                $"Host path '{fullPath}' was not found."),
            PipeSecurityNative.ErrorAccessDenied => new UnauthorizedAccessException(
                $"Access to host path '{fullPath}' was denied for the calling user."),
            _ => new Win32Exception(
                win32Error,
                $"CreateFileW failed for '{fullPath}' with Win32 error {win32Error}."),
        };
    }

    internal static unsafe string ResolveFinalPathByHandle(SafeFileHandle handle)
    {
        uint capacity = 512;
        for (int attempt = 0; attempt < 4; attempt++)
        {
            char[] buffer = new char[capacity];
            fixed (char* bufferPtr = buffer)
            {
                uint result = PipeSecurityNative.GetFinalPathNameByHandleW(
                    handle,
                    bufferPtr,
                    capacity,
                    PipeSecurityNative.VolumeNameDos);

                if (result == 0)
                {
                    int error = Marshal.GetLastPInvokeError();
                    throw new Win32Exception(
                        error,
                        $"GetFinalPathNameByHandleW failed with Win32 error {error}.");
                }

                if (result < capacity)
                {
                    return NormalizeFinalDosPath(new string(buffer, 0, (int)result));
                }

                if (result > 32768)
                {
                    throw new PathTooLongException(
                        $"Resolved final path length ({result} characters) exceeded maximum supported length.");
                }

                capacity = result + 1;
            }
        }

        throw new IOException("GetFinalPathNameByHandleW did not stabilize within retry limit.");
    }

    private static string NormalizeFinalDosPath(string rawFinalPath)
    {
        const string ExtendedPrefix = @"\\?\";
        const string ExtendedUncPrefix = @"\\?\UNC\";

        if (rawFinalPath.StartsWith(ExtendedUncPrefix, StringComparison.OrdinalIgnoreCase))
        {
            throw new UnauthorizedAccessException(
                "Host path resolved to a UNC network location, which is not permitted.");
        }

        if (rawFinalPath.StartsWith(ExtendedPrefix, StringComparison.Ordinal)
            && rawFinalPath.Length >= ExtendedPrefix.Length + 3
            && char.IsAsciiLetter(rawFinalPath[ExtendedPrefix.Length])
            && rawFinalPath[ExtendedPrefix.Length + 1] == ':'
            && rawFinalPath[ExtendedPrefix.Length + 2] == '\\')
        {
            return rawFinalPath[ExtendedPrefix.Length..];
        }

        return rawFinalPath;
    }

    private static unsafe bool IsTokenElevatedAdmin(SafeKernelHandle tokenHandle, string userSid)
    {
        if (string.Equals(userSid, LocalSystemSidValue, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        TOKEN_ELEVATION elevation = default;
        if (!PipeSecurityNative.GetTokenInformation(
                tokenHandle,
                TokenInformationClass.TokenElevation,
                &elevation,
                (uint)sizeof(TOKEN_ELEVATION),
                out _))
        {
            return false;
        }

        if (elevation.TokenIsElevated == 0)
        {
            return false;
        }

        return TokenContainsEnabledAdministratorsGroup(tokenHandle);
    }

    private static unsafe bool TokenContainsEnabledAdministratorsGroup(SafeKernelHandle tokenHandle)
    {
        bool sizeQuerySucceeded = PipeSecurityNative.GetTokenInformation(
            tokenHandle,
            TokenInformationClass.TokenGroups,
            null,
            0,
            out uint requiredLength);

        if (!sizeQuerySucceeded)
        {
            int sizeError = Marshal.GetLastPInvokeError();
            if (sizeError != PipeSecurityNative.ErrorInsufficientBuffer || requiredLength == 0)
            {
                return false;
            }
        }

        if (requiredLength < (uint)sizeof(uint))
        {
            return false;
        }

        byte[] buffer = new byte[requiredLength];
        fixed (byte* bufferPtr = buffer)
        fixed (byte* adminSidPtr = s_builtinAdministratorsSidBytes)
        {
            if (!PipeSecurityNative.GetTokenInformation(
                    tokenHandle,
                    TokenInformationClass.TokenGroups,
                    bufferPtr,
                    requiredLength,
                    out uint returnedLength)
                || returnedLength < (uint)sizeof(uint))
            {
                return false;
            }

            TOKEN_GROUPS_HEADER* groupsHeader = (TOKEN_GROUPS_HEADER*)bufferPtr;
            uint groupCount = groupsHeader->GroupCount;
            if (groupCount == 0)
            {
                return false;
            }

            nuint headerOffset = (nuint)((byte*)&groupsHeader->FirstGroup - bufferPtr);
            nuint requiredGroupBytes = headerOffset + ((nuint)groupCount * (nuint)sizeof(SID_AND_ATTRIBUTES));
            if (requiredGroupBytes > returnedLength)
            {
                return false;
            }

            SID_AND_ATTRIBUTES* groups = &groupsHeader->FirstGroup;
            for (uint i = 0; i < groupCount; i++)
            {
                uint attributes = groups[i].Attributes;
                if ((attributes & PipeSecurityNative.SeGroupEnabled) == 0
                    || (attributes & PipeSecurityNative.SeGroupUseForDenyOnly) != 0)
                {
                    continue;
                }

                if (groups[i].Sid != nint.Zero
                    && PipeSecurityNative.EqualSid(groups[i].Sid, (nint)adminSidPtr))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static unsafe int ExtractSessionIdFromToken(SafeKernelHandle tokenHandle)
    {
        uint sessionId = 0;
        if (!PipeSecurityNative.GetTokenInformation(
                tokenHandle,
                TokenInformationClass.TokenSessionId,
                &sessionId,
                sizeof(uint),
                out _))
        {
            return -1;
        }

        return unchecked((int)sessionId);
    }

    private static long TryGetProcessCreationTimeUtcTicks(SafeKernelHandle processHandle)
    {
        if (!PipeSecurityNative.GetProcessTimes(
                processHandle,
                out FILETIME creationTime,
                out _,
                out _,
                out _))
        {
            return 0;
        }

        long rawFileTime = ((long)creationTime.dwHighDateTime << 32) | creationTime.dwLowDateTime;
        if (rawFileTime <= 0)
        {
            return 0;
        }

        try
        {
            return DateTime.FromFileTimeUtc(rawFileTime).Ticks;
        }
        catch (ArgumentOutOfRangeException)
        {
            return 0;
        }
    }

    private static unsafe string? TryGetProcessImagePath(SafeKernelHandle processHandle)
    {
        uint capacity = 1024;
        for (int attempt = 0; attempt < 4; attempt++)
        {
            char[] buffer = new char[capacity];
            uint length = capacity;
            fixed (char* bufferPtr = buffer)
            {
                if (PipeSecurityNative.QueryFullProcessImageNameW(processHandle, 0, bufferPtr, ref length))
                {
                    return length > 0 ? new string(buffer, 0, (int)length) : null;
                }
            }

            int error = Marshal.GetLastPInvokeError();
            if (error != PipeSecurityNative.ErrorInsufficientBuffer || capacity >= 32768)
            {
                return null;
            }

            capacity = Math.Min(32768u, capacity * 2);
        }

        return null;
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
    TokenGroups = 2,
    TokenSessionId = 12,
    TokenElevation = 20,
}

internal enum SecurityImpersonationLevel
{
    SecurityAnonymous = 0,
    SecurityIdentification = 1,
    SecurityImpersonation = 2,
    SecurityDelegation = 3,
}

internal enum TokenType
{
    TokenPrimary = 1,
    TokenImpersonation = 2,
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

[StructLayout(LayoutKind.Sequential)]
internal struct TOKEN_GROUPS_HEADER
{
    public uint GroupCount;
    public SID_AND_ATTRIBUTES FirstGroup;
}

[StructLayout(LayoutKind.Sequential)]
internal struct TOKEN_ELEVATION
{
    public uint TokenIsElevated;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FILETIME
{
    public uint dwLowDateTime;
    public uint dwHighDateTime;
}

[StructLayout(LayoutKind.Sequential)]
internal struct BY_HANDLE_FILE_INFORMATION
{
    public uint dwFileAttributes;
    public FILETIME ftCreationTime;
    public FILETIME ftLastAccessTime;
    public FILETIME ftLastWriteTime;
    public uint dwVolumeSerialNumber;
    public uint nFileSizeHigh;
    public uint nFileSizeLow;
    public uint nNumberOfLinks;
    public uint nFileIndexHigh;
    public uint nFileIndexLow;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FILE_ATTRIBUTE_TAG_INFO
{
    public uint FileAttributes;
    public uint ReparseTag;
}

[StructLayout(LayoutKind.Sequential)]
internal struct IO_STATUS_BLOCK
{
    public nint StatusOrPointer;
    public nuint Information;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FILE_PIPE_LOCAL_INFORMATION
{
    public uint NamedPipeType;
    public uint NamedPipeConfiguration;
    public uint MaximumInstances;
    public uint CurrentInstances;
    public uint InboundQuota;
    public uint ReadDataAvailable;
    public uint OutboundQuota;
    public uint WriteQuotaAvailable;
    public uint NamedPipeState;
    public uint NamedPipeEnd;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FILE_RENAME_INFO_LAYOUT
{
    public uint ReplaceIfExists;
    public nint RootDirectory;
    public uint FileNameLength;
    public char FirstChar;
}

internal static partial class PipeSecurityNative
{
    internal const uint ProcessQueryLimitedInformation = 0x1000u;
    internal const uint TokenAssignPrimary = 0x0001u;
    internal const uint TokenDuplicate = 0x0002u;
    internal const uint TokenImpersonate = 0x0004u;
    internal const uint TokenQuery = 0x0008u;
    internal const uint CallerPrimaryTokenAccess = TokenAssignPrimary | TokenDuplicate | TokenImpersonate | TokenQuery;
    internal const uint SeGroupEnabled = 0x00000004u;
    internal const uint SeGroupUseForDenyOnly = 0x00000010u;

    internal const uint GenericRead = 0x80000000u;
    internal const uint GenericWrite = 0x40000000u;
    internal const uint DeleteAccess = 0x00010000u;
    internal const uint Synchronize = 0x00100000u;
    internal const uint FileListDirectory = 0x00000001u;
    internal const uint FileAddFile = 0x00000002u;
    internal const uint FileAddSubdirectory = 0x00000004u;
    internal const uint FileReadAttributes = 0x00000080u;
    internal const uint FileShareRead = 0x00000001u;
    internal const uint FileShareWrite = 0x00000002u;
    internal const uint FileShareDelete = 0x00000004u;
    internal const uint CreateNew = 1u;
    internal const uint OpenExisting = 3u;
    internal const uint FileAttributeDirectory = 0x00000010u;
    internal const uint FileAttributeNormal = 0x00000080u;
    internal const uint FileAttributeReparsePoint = 0x00000400u;
    internal const uint FileFlagOpenReparsePoint = 0x00200000u;
    internal const uint FileFlagBackupSemantics = 0x02000000u;
    internal const uint FileFlagDeleteOnClose = 0x04000000u;
    internal const uint FileFlagOverlapped = 0x40000000u;
    internal const uint FileTypeDisk = 0x0001u;
    internal const uint VolumeNameDos = 0x00000000u;
    internal const int FileRenameInfoClass = 3;
    internal const int FileDispositionInfoClass = 4;
    internal const int FileAttributeTagInfoClass = 9;
    internal const uint ReparseTagNameSurrogateBit = 0x20000000u;
    internal const uint IoReparseTagDedup = 0x80000013u;
    internal const uint IoReparseTagWof = 0x80000017u;
    internal const uint IoReparseTagCloudMask = 0xFFFF0FFFu;
    internal const uint IoReparseTagCloudBase = 0x9000001Au;
    internal const uint SeFileObject = 1u;
    internal const uint SeKernelObject = 6u;
    internal const uint OwnerSecurityInformation = 0x00000001u;

    internal const int ErrorFileNotFound = 2;
    internal const int ErrorPathNotFound = 3;
    internal const int ErrorAccessDenied = 5;
    internal const int ErrorFileExists = 80;
    internal const int ErrorInsufficientBuffer = 122;
    internal const int ErrorAlreadyExists = 183;

    internal const uint DisableMaxPrivilege = 0x00000001u;
    internal const uint FilePipeLocalInformationClass = 24u;
    internal const uint FilePipeConnectedState = 3u;

    private const string Kernel32Dll = "kernel32.dll";
    private const string Advapi32Dll = "advapi32.dll";
    private const string Shell32Dll = "shell32.dll";
    private const string NtdllDll = "ntdll.dll";

    [LibraryImport(Advapi32Dll, EntryPoint = "CreateRestrictedToken", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CreateRestrictedToken(
        nint existingTokenHandle,
        uint flags,
        uint disableSidCount,
        nint sidsToDisable,
        uint deletePrivilegeCount,
        nint privilegesToDelete,
        uint restrictedSidCount,
        nint sidsToRestrict,
        out SafeKernelHandle newTokenHandle);

    [LibraryImport(NtdllDll, EntryPoint = "NtQueryInformationFile")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static unsafe partial int NtQueryInformationFile(
        nint fileHandle,
        out IO_STATUS_BLOCK ioStatusBlock,
        void* fileInformation,
        uint length,
        uint fileInformationClass);

    [LibraryImport(Kernel32Dll, EntryPoint = "GetNamedPipeClientProcessId", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetNamedPipeClientProcessId(
        SafePipeHandle pipe,
        out uint clientProcessId);

    [LibraryImport(Kernel32Dll, EntryPoint = "GetNamedPipeServerProcessId", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetNamedPipeServerProcessId(
        SafePipeHandle pipe,
        out uint serverProcessId);

    [LibraryImport(Kernel32Dll, EntryPoint = "OpenProcess", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial SafeKernelHandle OpenProcess(
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
        uint dwProcessId);

    [LibraryImport(Kernel32Dll, EntryPoint = "GetCurrentProcess")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint GetCurrentProcess();

    [LibraryImport(Kernel32Dll, EntryPoint = "GetCurrentThread")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint GetCurrentThread();

    [LibraryImport(Kernel32Dll, EntryPoint = "LocalFree", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint LocalFree(nint hMem);

    [LibraryImport(Kernel32Dll, EntryPoint = "GetProcessTimes", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetProcessTimes(
        SafeKernelHandle hProcess,
        out FILETIME lpCreationTime,
        out FILETIME lpExitTime,
        out FILETIME lpKernelTime,
        out FILETIME lpUserTime);

    [LibraryImport(Kernel32Dll, EntryPoint = "QueryFullProcessImageNameW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool QueryFullProcessImageNameW(
        SafeKernelHandle hProcess,
        uint dwFlags,
        char* lpExeName,
        ref uint lpdwSize);

    [LibraryImport(Kernel32Dll, EntryPoint = "CreateFileW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        nint lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        nint hTemplateFile);

    [LibraryImport(Kernel32Dll, EntryPoint = "CreateDirectoryW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CreateDirectoryW(
        string lpPathName,
        nint lpSecurityAttributes);

    [LibraryImport(Kernel32Dll, EntryPoint = "GetFileType", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint GetFileType(SafeFileHandle hFile);

    [LibraryImport(Kernel32Dll, EntryPoint = "GetFileInformationByHandle", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetFileInformationByHandle(
        SafeFileHandle hFile,
        out BY_HANDLE_FILE_INFORMATION lpFileInformation);

    [LibraryImport(Kernel32Dll, EntryPoint = "GetFileInformationByHandleEx", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool GetFileInformationByHandleEx(
        SafeFileHandle hFile,
        int fileInformationClass,
        void* lpFileInformation,
        uint dwBufferSize);

    [LibraryImport(Kernel32Dll, EntryPoint = "SetFileInformationByHandle", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool SetFileInformationByHandle(
        SafeFileHandle hFile,
        int fileInformationClass,
        void* lpFileInformation,
        uint dwBufferSize);

    [LibraryImport(Kernel32Dll, EntryPoint = "GetFinalPathNameByHandleW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static unsafe partial uint GetFinalPathNameByHandleW(
        SafeFileHandle hFile,
        char* lpszFilePath,
        uint cchFilePath,
        uint dwFlags);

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

    [LibraryImport(Advapi32Dll, EntryPoint = "EqualSid", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool EqualSid(
        nint pSid1,
        nint pSid2);

    [LibraryImport(Advapi32Dll, EntryPoint = "OpenThreadToken", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool OpenThreadToken(
        nint threadHandle,
        uint desiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool openAsSelf,
        out SafeKernelHandle tokenHandle);

    [LibraryImport(Advapi32Dll, EntryPoint = "DuplicateTokenEx", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool DuplicateTokenEx(
        SafeKernelHandle existingToken,
        uint desiredAccess,
        nint tokenAttributes,
        SecurityImpersonationLevel impersonationLevel,
        TokenType tokenType,
        out SafeKernelHandle newToken);

    [LibraryImport(Advapi32Dll, EntryPoint = "ImpersonateLoggedOnUser", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool ImpersonateLoggedOnUser(SafeKernelHandle hToken);

    [LibraryImport(Advapi32Dll, EntryPoint = "RevertToSelf", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool RevertToSelf();

    [LibraryImport(Advapi32Dll, EntryPoint = "GetSecurityInfo")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint GetSecurityInfo(
        SafeFileHandle handle,
        uint objectType,
        uint securityInfo,
        out nint ppsidOwner,
        out nint ppsidGroup,
        out nint ppDacl,
        out nint ppSacl,
        out nint ppSecurityDescriptor);

    [LibraryImport(Advapi32Dll, EntryPoint = "GetSecurityInfo")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint GetSecurityInfoPipe(
        SafePipeHandle handle,
        uint objectType,
        uint securityInfo,
        out nint ppsidOwner,
        out nint ppsidGroup,
        out nint ppDacl,
        out nint ppSacl,
        out nint ppSecurityDescriptor);

    [LibraryImport(Shell32Dll, EntryPoint = "SHGetKnownFolderPath")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int SHGetKnownFolderPath(
        ref Guid rfid,
        uint dwFlags,
        SafeKernelHandle hToken,
        out nint ppszPath);
}
