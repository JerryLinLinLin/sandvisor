using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using Sandvisor.Core.Interop;

namespace Sandvisor.GuestAgent.Services;

internal enum GuestProfileEnsureStatus
{
    NotApplicable = 0,
    AlreadyRegistered = 1,
    Initialized = 2,
    NotALocalUser = 3,
    Failed = 4,
}

internal readonly record struct GuestProfileEnsureResult(
    GuestProfileEnsureStatus Status,
    string? ProfileRootPath = null,
    int ErrorCode = 0);

internal static class GuestProfileInitializer
{
    internal delegate bool TryLookupUserSidDelegate(
        string username,
        out string? sidString,
        out int win32Error);

    internal delegate int InvokeCreateProfileDelegate(
        string userSid,
        string username,
        uint profilePathBufferChars,
        out string? profilePath);

    internal sealed record Operations(
        TryLookupUserSidDelegate TryLookupLocalUserSid,
        Func<string, string?> TryResolveRegisteredProfilePath,
        Func<string, bool> IsInitializedProfileDirectory,
        InvokeCreateProfileDelegate InvokeCreateProfile,
        Action<string, ILogger?> RemoveShortName,
        Action<string, ILogger?> EnsureStandardSubdirectories,
        Action<int> SleepMilliseconds);

    // Windows userenv.dll / profsvc.dll RPC proc 6 (CreateProfile) enforces MIDL [range(0, 260)]
    // on cchProfilePath; passing > MAX_PATH (260) is rejected with 0x800706F7 (RPC_X_BAD_STUB_DATA).
    internal const uint MaxProfilePathBufferChars = 260u;
    internal const int MaxCreateProfileAttempts = 4;
    internal const int CreateProfileRetryDelayMs = 250;

    private const string ExtendedPathPrefix = @"\\?\";
    private const string UsersSegmentPrefix = @"Users\";
    private const string ProfileListSubKeyPrefix = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\";
    private const string ProfileImagePathValueName = "ProfileImagePath";
    private const string NtUserDatFileName = "NTUSER.DAT";
    private const uint InitialSidBufferBytes = 68u;
    private const uint InitialDomainBufferChars = 256u;
    private const uint MaxLookupBufferSize = 4096u;

    private static readonly Operations s_defaultOperations = new(
        TryLookupLocalUserSid: TryLookupLocalUserSid,
        TryResolveRegisteredProfilePath: TryResolveRegisteredProfilePath,
        IsInitializedProfileDirectory: IsInitializedProfileDirectory,
        InvokeCreateProfile: InvokeNativeCreateProfile,
        RemoveShortName: RemoveShortNameBestEffort,
        EnsureStandardSubdirectories: EnsureStandardProfileSubdirectoriesBestEffort,
        SleepMilliseconds: Thread.Sleep);

    private static readonly ConcurrentDictionary<string, string> s_profileRootsByUsername =
        new(StringComparer.OrdinalIgnoreCase);
    private static readonly ConcurrentDictionary<string, byte> s_knownProfileRoots =
        new(StringComparer.OrdinalIgnoreCase);
    private static readonly Lock s_initializationLock = new();

    internal static string? TryExtractUserProfileNameFromPath(string? guestPath)
    {
        return TryExtractUserProfileRootFromPath(guestPath, out _, out string? folderSegment)
            ? folderSegment
            : null;
    }

    internal static bool TryExtractUserProfileRootFromPath(
        string? guestPath,
        out string? profileRoot,
        out string? folderSegment)
    {
        profileRoot = null;
        folderSegment = null;

        if (string.IsNullOrWhiteSpace(guestPath))
        {
            return false;
        }

        string candidate = guestPath.Trim().Trim('"');
        if (candidate.StartsWith(ExtendedPathPrefix, StringComparison.Ordinal))
        {
            candidate = candidate[ExtendedPathPrefix.Length..];
        }

        if (candidate.Length < 10
            || !char.IsAsciiLetter(candidate[0])
            || candidate[1] != ':'
            || (candidate[2] != '\\' && candidate[2] != '/'))
        {
            return false;
        }

        string normalized;
        try
        {
            normalized = Path.GetFullPath(candidate);
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch (NotSupportedException)
        {
            return false;
        }
        catch (PathTooLongException)
        {
            return false;
        }

        if (normalized.Length <= 3 + UsersSegmentPrefix.Length)
        {
            return false;
        }

        ReadOnlySpan<char> afterDrive = normalized.AsSpan(3);
        if (!afterDrive.StartsWith(UsersSegmentPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        ReadOnlySpan<char> afterUsers = afterDrive[UsersSegmentPrefix.Length..];
        if (afterUsers.IsEmpty)
        {
            return false;
        }

        int nextSeparator = afterUsers.IndexOf('\\');
        ReadOnlySpan<char> userSegment = nextSeparator >= 0
            ? afterUsers[..nextSeparator]
            : afterUsers;
        userSegment = userSegment.Trim();

        if (userSegment.IsEmpty
            || userSegment.Equals(".", StringComparison.Ordinal)
            || userSegment.Equals("..", StringComparison.Ordinal)
            || IsBuiltInNonUserProfileFolder(userSegment))
        {
            return false;
        }

        string segmentString = userSegment.ToString();
        folderSegment = segmentString;
        profileRoot = string.Concat(normalized.AsSpan(0, 3), UsersSegmentPrefix, segmentString);
        return true;
    }

    internal static GuestProfileEnsureResult EnsureUserProfileForPath(
        string? guestPath,
        ILogger? logger = null,
        Operations? operations = null)
    {
        if (!TryExtractUserProfileRootFromPath(guestPath, out string? profileRoot, out string? segment)
            || string.IsNullOrWhiteSpace(profileRoot)
            || string.IsNullOrWhiteSpace(segment))
        {
            return new GuestProfileEnsureResult(GuestProfileEnsureStatus.NotApplicable);
        }

        string normalizedRoot = NormalizeProfileRoot(profileRoot);
        if (s_knownProfileRoots.ContainsKey(normalizedRoot))
        {
            return new GuestProfileEnsureResult(GuestProfileEnsureStatus.AlreadyRegistered, normalizedRoot);
        }

        return EnsureUserProfileInitialized(segment, logger, operations);
    }

    internal static GuestProfileEnsureResult EnsureUserProfileInitialized(
        string username,
        ILogger? logger = null,
        Operations? operations = null)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(username))
        {
            return new GuestProfileEnsureResult(GuestProfileEnsureStatus.NotApplicable);
        }

        string normalizedUsername = username.Trim();
        if (s_profileRootsByUsername.TryGetValue(normalizedUsername, out string? cachedRoot))
        {
            return new GuestProfileEnsureResult(GuestProfileEnsureStatus.AlreadyRegistered, cachedRoot);
        }

        Operations ops = operations ?? s_defaultOperations;
        lock (s_initializationLock)
        {
            if (s_profileRootsByUsername.TryGetValue(normalizedUsername, out cachedRoot))
            {
                return new GuestProfileEnsureResult(GuestProfileEnsureStatus.AlreadyRegistered, cachedRoot);
            }

            return InitializeUserProfileCore(normalizedUsername, logger, ops);
        }
    }

    internal static string? TryGetResolvedProfilePath(
        string username,
        Operations? operations = null)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(username))
        {
            return null;
        }

        string normalizedUsername = username.Trim();
        if (s_profileRootsByUsername.TryGetValue(normalizedUsername, out string? cachedRoot))
        {
            return cachedRoot;
        }

        Operations ops = operations ?? s_defaultOperations;
        if (!ops.TryLookupLocalUserSid(normalizedUsername, out string? sidString, out _)
            || string.IsNullOrWhiteSpace(sidString))
        {
            return null;
        }

        string? registeredPath = ops.TryResolveRegisteredProfilePath(sidString);
        if (string.IsNullOrWhiteSpace(registeredPath))
        {
            return null;
        }

        string normalizedRoot = NormalizeProfileRoot(registeredPath);
        if (!ops.IsInitializedProfileDirectory(normalizedRoot))
        {
            return null;
        }

        CacheProfileRoot(normalizedUsername, normalizedRoot);
        return normalizedRoot;
    }

    internal static bool IsTransientCreateProfileError(int hresult) =>
        hresult is GuestSystemNative.HResultRpcServerUnavailable
            or GuestSystemNative.HResultRpcServerTooBusy
            or GuestSystemNative.HResultEptNotRegistered
            or GuestSystemNative.HResultRpcUnknownInterface
            or GuestSystemNative.HResultServiceNotActive;

    internal static unsafe bool TryLookupLocalUserSid(
        string username,
        out string? sidString,
        out int win32Error)
    {
        sidString = null;
        win32Error = 0;

        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(username))
        {
            return false;
        }

        string trimmedUsername = username.Trim();
        byte* stackSid = stackalloc byte[(int)InitialSidBufferBytes];
        char* stackDomain = stackalloc char[(int)InitialDomainBufferChars];
        uint sidBytes = InitialSidBufferBytes;
        uint domainChars = InitialDomainBufferChars;

        if (GuestSystemNative.LookupAccountNameW(
                systemName: null,
                trimmedUsername,
                stackSid,
                ref sidBytes,
                stackDomain,
                ref domainChars,
                out uint sidNameUse))
        {
            if (sidNameUse != GuestSystemNative.SidTypeUser)
            {
                return false;
            }

            return TryConvertSidPointerToString(stackSid, out sidString, out win32Error);
        }

        win32Error = Marshal.GetLastPInvokeError();
        if (win32Error != GuestSystemNative.ErrorInsufficientBuffer
            || sidBytes == 0
            || sidBytes > MaxLookupBufferSize
            || domainChars == 0
            || domainChars > MaxLookupBufferSize)
        {
            return false;
        }

        byte* heapSid = (byte*)NativeMemory.Alloc(sidBytes);
        char* heapDomain = (char*)NativeMemory.Alloc(domainChars, (nuint)sizeof(char));
        try
        {
            if (!GuestSystemNative.LookupAccountNameW(
                    systemName: null,
                    trimmedUsername,
                    heapSid,
                    ref sidBytes,
                    heapDomain,
                    ref domainChars,
                    out sidNameUse))
            {
                win32Error = Marshal.GetLastPInvokeError();
                return false;
            }

            if (sidNameUse != GuestSystemNative.SidTypeUser)
            {
                win32Error = 0;
                return false;
            }

            return TryConvertSidPointerToString(heapSid, out sidString, out win32Error);
        }
        finally
        {
            NativeMemory.Free(heapDomain);
            NativeMemory.Free(heapSid);
        }
    }

    internal static bool IsProfileCachedInitialized(string username) =>
        !string.IsNullOrWhiteSpace(username) && s_profileRootsByUsername.ContainsKey(username.Trim());

    internal static void ClearCacheForTesting()
    {
        lock (s_initializationLock)
        {
            s_profileRootsByUsername.Clear();
            s_knownProfileRoots.Clear();
        }
    }

    private static GuestProfileEnsureResult InitializeUserProfileCore(
        string username,
        ILogger? logger,
        Operations ops)
    {
        if (!ops.TryLookupLocalUserSid(username, out string? sidString, out int lookupError)
            || string.IsNullOrWhiteSpace(sidString))
        {
            if (lookupError == 0 || lookupError == GuestSystemNative.ErrorNoneMapped)
            {
                if (logger is not null)
                {
                    GuestProfileInitializerLog.PathNotALocalUser(logger, username, lookupError);
                }

                return new GuestProfileEnsureResult(GuestProfileEnsureStatus.NotALocalUser, ErrorCode: lookupError);
            }

            if (logger is not null)
            {
                GuestProfileInitializerLog.UserSidLookupFailed(logger, username, lookupError);
            }

            return new GuestProfileEnsureResult(GuestProfileEnsureStatus.Failed, ErrorCode: lookupError);
        }

        // Fast path: check ProfileList\<SID>\ProfileImagePath + NTUSER.DAT before issuing ProfSvc RPC.
        string? existingProfileRoot = ops.TryResolveRegisteredProfilePath(sidString);
        if (!string.IsNullOrWhiteSpace(existingProfileRoot))
        {
            string normalizedExisting = NormalizeProfileRoot(existingProfileRoot);
            if (ops.IsInitializedProfileDirectory(normalizedExisting))
            {
                ops.EnsureStandardSubdirectories(normalizedExisting, logger);
                CacheProfileRoot(username, normalizedExisting);

                if (logger is not null)
                {
                    GuestProfileInitializerLog.ProfileAlreadyExists(logger, username, normalizedExisting);
                }

                return new GuestProfileEnsureResult(GuestProfileEnsureStatus.AlreadyRegistered, normalizedExisting);
            }
        }

        int hresult = 0;
        string? createdPath = null;
        for (int attempt = 1; attempt <= MaxCreateProfileAttempts; attempt++)
        {
            try
            {
                hresult = ops.InvokeCreateProfile(
                    sidString,
                    username,
                    MaxProfilePathBufferChars,
                    out createdPath);
            }
            catch (DllNotFoundException)
            {
                return new GuestProfileEnsureResult(GuestProfileEnsureStatus.Failed);
            }
            catch (EntryPointNotFoundException)
            {
                return new GuestProfileEnsureResult(GuestProfileEnsureStatus.Failed);
            }

            if (hresult == 0 || hresult == GuestSystemNative.HResultAlreadyExists)
            {
                break;
            }

            if (attempt < MaxCreateProfileAttempts && IsTransientCreateProfileError(hresult))
            {
                if (logger is not null)
                {
                    GuestProfileInitializerLog.CreateProfileTransientRetry(
                        logger,
                        username,
                        hresult,
                        attempt,
                        MaxCreateProfileAttempts);
                }

                ops.SleepMilliseconds(CreateProfileRetryDelayMs);
                continue;
            }

            break;
        }

        string? resolvedRoot;
        GuestProfileEnsureStatus status;
        if (hresult == 0)
        {
            resolvedRoot = !string.IsNullOrWhiteSpace(createdPath)
                ? NormalizeProfileRoot(createdPath)
                : NormalizeProfileRootOrNull(ops.TryResolveRegisteredProfilePath(sidString));
            status = GuestProfileEnsureStatus.Initialized;

            if (logger is not null)
            {
                GuestProfileInitializerLog.ProfileCreated(logger, username, resolvedRoot ?? string.Empty);
            }

            if (!string.IsNullOrWhiteSpace(resolvedRoot))
            {
                ops.RemoveShortName(resolvedRoot, logger);
            }
        }
        else if (hresult == GuestSystemNative.HResultAlreadyExists)
        {
            resolvedRoot = !string.IsNullOrWhiteSpace(createdPath)
                ? NormalizeProfileRoot(createdPath)
                : NormalizeProfileRootOrNull(ops.TryResolveRegisteredProfilePath(sidString));
            status = GuestProfileEnsureStatus.AlreadyRegistered;

            if (logger is not null)
            {
                GuestProfileInitializerLog.ProfileAlreadyExists(logger, username, resolvedRoot ?? string.Empty);
            }
        }
        else
        {
            if (logger is not null)
            {
                GuestProfileInitializerLog.CreateProfileFailed(logger, username, hresult);
            }

            return new GuestProfileEnsureResult(GuestProfileEnsureStatus.Failed, ErrorCode: hresult);
        }

        if (!string.IsNullOrWhiteSpace(resolvedRoot))
        {
            ops.EnsureStandardSubdirectories(resolvedRoot, logger);
            CacheProfileRoot(username, resolvedRoot);
        }

        return new GuestProfileEnsureResult(status, resolvedRoot);
    }

    private static unsafe int InvokeNativeCreateProfile(
        string userSid,
        string username,
        uint profilePathBufferChars,
        out string? profilePath)
    {
        uint effectiveChars = Math.Clamp(profilePathBufferChars, 1u, MaxProfilePathBufferChars);
        char* profilePathBuffer = stackalloc char[(int)effectiveChars];
        profilePathBuffer[0] = '\0';

        int hresult = GuestSystemNative.CreateProfile(
            userSid,
            username,
            profilePathBuffer,
            effectiveChars);

        profilePath = ReadNullTerminatedString(profilePathBuffer, (int)effectiveChars);
        return hresult;
    }

    private static void CacheProfileRoot(string username, string normalizedProfileRoot)
    {
        s_profileRootsByUsername[username] = normalizedProfileRoot;
        s_knownProfileRoots[normalizedProfileRoot] = 1;
    }

    private static string NormalizeProfileRoot(string profileRoot) =>
        Path.TrimEndingDirectorySeparator(profileRoot.Trim());

    private static string? NormalizeProfileRootOrNull(string? profileRoot) =>
        string.IsNullOrWhiteSpace(profileRoot) ? null : NormalizeProfileRoot(profileRoot);

    private static unsafe bool TryConvertSidPointerToString(
        void* sidPointer,
        out string? sidString,
        out int win32Error)
    {
        sidString = null;
        win32Error = 0;

        if (!GuestSystemNative.ConvertSidToStringSidW(sidPointer, out nint stringSidPointer)
            || stringSidPointer == nint.Zero)
        {
            win32Error = Marshal.GetLastPInvokeError();
            return false;
        }

        try
        {
            sidString = Marshal.PtrToStringUni(stringSidPointer);
            return !string.IsNullOrWhiteSpace(sidString);
        }
        finally
        {
            _ = GuestSystemNative.LocalFree(stringSidPointer);
        }
    }

    private static string? TryResolveRegisteredProfilePath(string sidString)
    {
        try
        {
            using RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using RegistryKey? profileKey = hklm.OpenSubKey(ProfileListSubKeyPrefix + sidString, writable: false);
            if (profileKey?.GetValue(ProfileImagePathValueName) is string rawProfilePath
                && !string.IsNullOrWhiteSpace(rawProfilePath))
            {
                return Environment.ExpandEnvironmentVariables(rawProfilePath.Trim());
            }
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort profile path lookup.
        }
        catch (SecurityException)
        {
            // Best-effort profile path lookup.
        }
        catch (IOException)
        {
            // Best-effort profile path lookup.
        }

        return null;
    }

    private static bool IsInitializedProfileDirectory(string profileRoot)
    {
        try
        {
            return Directory.Exists(profileRoot)
                && File.Exists(Path.Combine(profileRoot, NtUserDatFileName));
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
    }

    /// <summary>
    /// Removes the 8.3 alias that NTFS gives a profile folder whose name does not fit 8.3. Windows would otherwise
    /// build <c>%TEMP%</c> from it (<c>C:\Users\CASEY~1.LON\...</c>), so the same file would be reported under two
    /// paths and setup programs that unpack there could not be matched to their own files. This must follow the
    /// creation directly, because Windows refuses the change while the profile is in use.
    /// </summary>
    internal static void RemoveShortNameBestEffort(string profileRoot, ILogger? logger)
    {
        using SafeKernelHandle folder = GuestSystemNative.CreateFileW(
            profileRoot,
            GuestSystemNative.DeleteAccess,
            GuestSystemNative.FileShareRead | GuestSystemNative.FileShareWrite | GuestSystemNative.FileShareDelete,
            securityAttributes: nint.Zero,
            GuestSystemNative.OpenExisting,
            GuestSystemNative.FileFlagBackupSemantics,
            templateFile: nint.Zero);
        if (folder.IsInvalid || !GuestSystemNative.SetFileShortNameW(folder, string.Empty))
        {
            int error = Marshal.GetLastPInvokeError();
            if (logger is not null)
            {
                GuestProfileInitializerLog.ShortNameRemovalFailed(logger, profileRoot, error);
            }
        }
    }

    private static void EnsureStandardProfileSubdirectoriesBestEffort(string profileRoot, ILogger? logger)
    {
        if (!Directory.Exists(profileRoot))
        {
            return;
        }

        // Newly created subdirectories inside a Windows-initialized user profile automatically
        // inherit the profile root DACL (Full Control for the profile owner, Administrators, and SYSTEM).
        EnsureSubdirectoryBestEffort(Path.Combine(profileRoot, "Desktop"), logger);
        EnsureSubdirectoryBestEffort(Path.Combine(profileRoot, "Downloads"), logger);
    }

    private static void EnsureSubdirectoryBestEffort(string directoryPath, ILogger? logger)
    {
        try
        {
            if (!Directory.Exists(directoryPath))
            {
                Directory.CreateDirectory(directoryPath);
            }
        }
        catch (UnauthorizedAccessException ex)
        {
            if (logger is not null)
            {
                GuestProfileInitializerLog.ProfileSubdirectoryFailed(logger, directoryPath, ex);
            }
        }
        catch (IOException ex)
        {
            if (logger is not null)
            {
                GuestProfileInitializerLog.ProfileSubdirectoryFailed(logger, directoryPath, ex);
            }
        }
    }

    private static bool IsBuiltInNonUserProfileFolder(ReadOnlySpan<char> folderName) =>
        folderName.Equals("Public", StringComparison.OrdinalIgnoreCase)
        || folderName.Equals("Default", StringComparison.OrdinalIgnoreCase)
        || folderName.Equals("Default User", StringComparison.OrdinalIgnoreCase)
        || folderName.Equals("All Users", StringComparison.OrdinalIgnoreCase)
        || folderName.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase);

    private static unsafe string? ReadNullTerminatedString(char* buffer, int maxChars)
    {
        if (buffer is null || maxChars <= 0)
        {
            return null;
        }

        int length = 0;
        while (length < maxChars && buffer[length] != '\0')
        {
            length++;
        }

        if (length == 0)
        {
            return null;
        }

        string value = new(buffer, 0, length);
        return string.IsNullOrWhiteSpace(value) ? null : value.Trim();
    }
}

internal static partial class GuestProfileInitializerLog
{
    [LoggerMessage(
        EventId = 7001,
        Level = LogLevel.Information,
        Message = "Initialized local user profile for '{Username}' at '{ProfilePath}'.")]
    internal static partial void ProfileCreated(ILogger logger, string username, string profilePath);

    [LoggerMessage(
        EventId = 7002,
        Level = LogLevel.Debug,
        Message = "Local user profile for '{Username}' already exists at '{ProfilePath}'.")]
    internal static partial void ProfileAlreadyExists(ILogger logger, string username, string profilePath);

    [LoggerMessage(
        EventId = 7003,
        Level = LogLevel.Warning,
        Message = "Failed to resolve local user SID for '{Username}' (Win32 error {ErrorCode}).")]
    internal static partial void UserSidLookupFailed(ILogger logger, string username, int errorCode);

    [LoggerMessage(
        EventId = 7004,
        Level = LogLevel.Warning,
        Message = "CreateProfile failed for user '{Username}' (HRESULT=0x{HResult:X8}).")]
    internal static partial void CreateProfileFailed(ILogger logger, string username, int hresult);

    [LoggerMessage(
        EventId = 7005,
        Level = LogLevel.Warning,
        Message = "Failed to ensure profile directory '{DirectoryPath}'.")]
    internal static partial void ProfileSubdirectoryFailed(ILogger logger, string directoryPath, Exception exception);

    [LoggerMessage(
        EventId = 7006,
        Level = LogLevel.Debug,
        Message = "Retrying CreateProfile for user '{Username}' after transient ProfSvc error HRESULT=0x{HResult:X8} (attempt {Attempt}/{MaxAttempts}).")]
    internal static partial void CreateProfileTransientRetry(
        ILogger logger,
        string username,
        int hresult,
        int attempt,
        int maxAttempts);

    [LoggerMessage(
        EventId = 7007,
        Level = LogLevel.Debug,
        Message = "Skipping profile pre-initialization for non-user folder segment '{FolderSegment}' (Win32 error {ErrorCode}).")]
    internal static partial void PathNotALocalUser(ILogger logger, string folderSegment, int errorCode);

    [LoggerMessage(
        EventId = 7008,
        Level = LogLevel.Warning,
        Message = "Could not remove the short name of profile folder '{ProfilePath}' (Win32 error {ErrorCode}).")]
    internal static partial void ShortNameRemovalFailed(ILogger logger, string profilePath, int errorCode);
}
