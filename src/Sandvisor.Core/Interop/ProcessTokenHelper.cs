using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;

namespace Sandvisor.Core.Interop;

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

public static class ProcessTokenHelper
{
    private const string LocalSystemSidValue = "S-1-5-18";

    private static readonly byte[] s_builtinAdministratorsSidBytes = CreateWellKnownSidBinaryForm(
        WellKnownSidType.BuiltinAdministratorsSid);
    private static readonly Guid s_folderIdDesktop = new("B4BFCC3A-DB2C-424C-B029-7FE99A87C641");
    private static readonly Guid s_folderIdProfile = new("5E6C858F-0E22-4760-9AFE-EA3317B67173");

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

    public static bool IsCurrentProcessElevatedAdmin()
    {
        nint currentProcess = Kernel32.GetCurrentProcess();

        bool tokenOpened = Advapi32.OpenProcessTokenRaw(
            currentProcess,
            Advapi32.TokenQuery,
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

        using SafeKernelHandle processHandle = Kernel32.OpenProcess(
            Kernel32.ProcessQueryLimitedInformation,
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

        if (!Advapi32.OpenProcessToken(
                processHandle,
                Advapi32.CallerPrimaryTokenAccess,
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
            if (!Advapi32.CreateRestrictedToken(
                    primaryToken.DangerousGetHandle(),
                    Advapi32.DisableMaxPrivilege,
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

    public static string? TryResolveCallerDesktopDirectory(CallerIdentityInfo caller)
    {
        return TryResolveCallerKnownFolder(caller, s_folderIdDesktop, Environment.SpecialFolder.DesktopDirectory);
    }

    public static string? TryResolveCallerUserProfileDirectory(CallerIdentityInfo caller)
    {
        return TryResolveCallerKnownFolder(caller, s_folderIdProfile, Environment.SpecialFolder.UserProfile);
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
            if (!Advapi32.ImpersonateLoggedOnUser(verifiedPrimaryToken))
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
                if (!Advapi32.RevertToSelf())
                {
                    int revertError = Marshal.GetLastPInvokeError();
                    Environment.FailFast(
                        $"RevertToSelf failed with Win32 error {revertError}; terminating to prevent caller token leak.");
                }
            }
        }

        return RunAsCaller(caller, action);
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

    public static CallerIdentityInfo InspectProcessIdentity(
        int processId,
        Action<Action>? runImpersonated = null)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(processId);

        using SafeKernelHandle processHandle = Kernel32.OpenProcess(
            Kernel32.ProcessQueryLimitedInformation,
            false,
            (uint)processId);

        if (processHandle.IsInvalid)
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(
                error,
                $"OpenProcess failed for PID {processId} with Win32 error {error}.");
        }

        bool tokenOpened = Advapi32.OpenProcessToken(
            processHandle,
            Advapi32.TokenQuery,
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

        using SafeKernelHandle processHandle = Kernel32.OpenProcess(
            Kernel32.ProcessQueryLimitedInformation,
            false,
            (uint)processId);

        if (processHandle.IsInvalid)
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(
                error,
                $"OpenProcess failed for PID {processId} with Win32 error {error}.");
        }

        bool tokenOpened = Advapi32.OpenProcessToken(
            processHandle,
            Advapi32.TokenQuery,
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
        nint currentProcess = Kernel32.GetCurrentProcess();

        bool tokenOpened = Advapi32.OpenProcessTokenRaw(
            currentProcess,
            Advapi32.TokenQuery,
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

    internal static bool IsAdminOrSystemSidString(string sid) =>
        string.Equals(sid, LocalSystemSidValue, StringComparison.OrdinalIgnoreCase)
        || string.Equals(sid, "S-1-5-32-544", StringComparison.OrdinalIgnoreCase);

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
                    int hr = Advapi32.SHGetKnownFolderPath(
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
                nint currentThread = Kernel32.GetCurrentThread();
                if (!Advapi32.OpenThreadToken(
                        currentThread,
                        Advapi32.TokenDuplicate | Advapi32.TokenQuery,
                        openAsSelf: true,
                        out SafeKernelHandle impToken)
                    || impToken.IsInvalid)
                {
                    impToken.Dispose();
                    return;
                }

                using (impToken)
                {
                    if (!Advapi32.DuplicateTokenEx(
                            impToken,
                            Advapi32.CallerPrimaryTokenAccess,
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

    private static unsafe bool IsTokenElevatedAdmin(SafeKernelHandle tokenHandle, string userSid)
    {
        if (string.Equals(userSid, LocalSystemSidValue, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        TOKEN_ELEVATION elevation = default;
        if (!Advapi32.GetTokenInformation(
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
        bool sizeQuerySucceeded = Advapi32.GetTokenInformation(
            tokenHandle,
            TokenInformationClass.TokenGroups,
            null,
            0,
            out uint requiredLength);

        if (!sizeQuerySucceeded)
        {
            int sizeError = Marshal.GetLastPInvokeError();
            if (sizeError != Kernel32.ErrorInsufficientBuffer || requiredLength == 0)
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
            if (!Advapi32.GetTokenInformation(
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
                if ((attributes & Advapi32.SeGroupEnabled) == 0
                    || (attributes & Advapi32.SeGroupUseForDenyOnly) != 0)
                {
                    continue;
                }

                if (groups[i].Sid != nint.Zero
                    && Advapi32.EqualSid(groups[i].Sid, (nint)adminSidPtr))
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
        if (!Advapi32.GetTokenInformation(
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
        if (!Kernel32.GetProcessTimes(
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
                if (Kernel32.QueryFullProcessImageNameW(processHandle, 0, bufferPtr, ref length))
                {
                    return length > 0 ? new string(buffer, 0, (int)length) : null;
                }
            }

            int error = Marshal.GetLastPInvokeError();
            if (error != Kernel32.ErrorInsufficientBuffer || capacity >= 32768)
            {
                return null;
            }

            capacity = Math.Min(32768u, capacity * 2);
        }

        return null;
    }

    private static unsafe string ExtractUserSidFromToken(SafeKernelHandle tokenHandle)
    {
        bool sizeQuerySucceeded = Advapi32.GetTokenInformation(
            tokenHandle,
            TokenInformationClass.TokenUser,
            null,
            0,
            out uint requiredLength);

        if (!sizeQuerySucceeded)
        {
            int sizeError = Marshal.GetLastPInvokeError();
            if (sizeError != Kernel32.ErrorInsufficientBuffer || requiredLength == 0)
            {
                throw new Win32Exception(
                    sizeError,
                    $"GetTokenInformation(TokenUser) size query failed with Win32 error {sizeError}.");
            }
        }

        byte[] buffer = new byte[requiredLength];
        fixed (byte* bufferPtr = buffer)
        {
            if (!Advapi32.GetTokenInformation(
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

            if (!Advapi32.ConvertSidToStringSidW(sidPointer, out nint stringSidPtr))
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
                    _ = Kernel32.LocalFree(stringSidPtr);
                }
            }
        }
    }
}
