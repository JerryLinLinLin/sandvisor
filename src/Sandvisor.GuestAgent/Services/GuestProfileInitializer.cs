using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace Sandvisor.GuestAgent.Services;

internal static class GuestProfileInitializer
{
    private const string ExtendedPathPrefix = @"\\?\";
    private const string UsersSegmentPrefix = @"Users\";
    private const string ProfileListSubKeyPrefix = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\";
    private const string ProfileListRootSubKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    private const string ProfileImagePathValueName = "ProfileImagePath";
    private const string ProfilesDirectoryValueName = "ProfilesDirectory";
    private const uint InitialSidBufferBytes = 68u;
    private const uint InitialDomainBufferChars = 256u;
    private const uint MaxLookupBufferSize = 4096u;
    private const uint ProfilePathBufferChars = 1024u;

    private static readonly ConcurrentDictionary<string, byte> s_initializedProfiles =
        new(StringComparer.OrdinalIgnoreCase);
    private static readonly Lock s_initializationLock = new();

    internal static string? TryExtractUserProfileNameFromPath(string? guestPath)
    {
        if (string.IsNullOrWhiteSpace(guestPath))
        {
            return null;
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
            return null;
        }

        string normalized;
        try
        {
            normalized = Path.GetFullPath(candidate);
        }
        catch (ArgumentException)
        {
            return null;
        }
        catch (NotSupportedException)
        {
            return null;
        }
        catch (PathTooLongException)
        {
            return null;
        }

        if (normalized.Length <= 3 + UsersSegmentPrefix.Length)
        {
            return null;
        }

        ReadOnlySpan<char> afterDrive = normalized.AsSpan(3);
        if (!afterDrive.StartsWith(UsersSegmentPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        ReadOnlySpan<char> afterUsers = afterDrive[UsersSegmentPrefix.Length..];
        if (afterUsers.IsEmpty)
        {
            return null;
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
            return null;
        }

        return userSegment.ToString();
    }

    internal static bool EnsureUserProfileForPathBestEffort(string? guestPath, ILogger? logger = null)
    {
        string? username = TryExtractUserProfileNameFromPath(guestPath);
        if (string.IsNullOrWhiteSpace(username))
        {
            return false;
        }

        return EnsureUserProfileInitializedBestEffort(username, logger);
    }

    internal static bool EnsureUserProfileInitializedBestEffort(string username, ILogger? logger = null)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(username))
        {
            return false;
        }

        string normalizedUsername = username.Trim();
        if (s_initializedProfiles.ContainsKey(normalizedUsername))
        {
            return true;
        }

        lock (s_initializationLock)
        {
            if (s_initializedProfiles.ContainsKey(normalizedUsername))
            {
                return true;
            }

            if (!TryInitializeUserProfileCore(normalizedUsername, logger))
            {
                return false;
            }

            s_initializedProfiles[normalizedUsername] = 1;
            return true;
        }
    }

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
        !string.IsNullOrWhiteSpace(username) && s_initializedProfiles.ContainsKey(username.Trim());

    internal static void ClearCacheForTesting()
    {
        lock (s_initializationLock)
        {
            s_initializedProfiles.Clear();
        }
    }

    private static unsafe bool TryInitializeUserProfileCore(string username, ILogger? logger)
    {
        if (!TryLookupLocalUserSid(username, out string? sidString, out int lookupError)
            || string.IsNullOrWhiteSpace(sidString))
        {
            if (logger is not null)
            {
                GuestProfileInitializerLog.UserSidLookupFailed(logger, username, lookupError);
            }

            return false;
        }

        char* profilePathBuffer = stackalloc char[(int)ProfilePathBufferChars];
        profilePathBuffer[0] = '\0';

        int hresult;
        try
        {
            hresult = GuestSystemNative.CreateProfile(
                sidString,
                username,
                profilePathBuffer,
                ProfilePathBufferChars);
        }
        catch (DllNotFoundException)
        {
            return false;
        }
        catch (EntryPointNotFoundException)
        {
            return false;
        }

        string? profileRoot;
        if (hresult == 0)
        {
            profileRoot = ReadNullTerminatedString(profilePathBuffer, (int)ProfilePathBufferChars)
                ?? TryResolveExistingProfilePath(sidString, username);

            if (logger is not null)
            {
                GuestProfileInitializerLog.ProfileCreated(logger, username, profileRoot ?? string.Empty);
            }
        }
        else if (hresult == GuestSystemNative.HResultAlreadyExists)
        {
            profileRoot = ReadNullTerminatedString(profilePathBuffer, (int)ProfilePathBufferChars)
                ?? TryResolveExistingProfilePath(sidString, username);

            if (logger is not null)
            {
                GuestProfileInitializerLog.ProfileAlreadyExists(logger, username, profileRoot ?? string.Empty);
            }
        }
        else
        {
            if (logger is not null)
            {
                GuestProfileInitializerLog.CreateProfileFailed(logger, username, hresult);
            }

            return false;
        }

        if (!string.IsNullOrWhiteSpace(profileRoot) && Directory.Exists(profileRoot))
        {
            EnsureStandardProfileSubdirectoriesBestEffort(profileRoot, logger);
        }

        return true;
    }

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

    private static string? TryResolveExistingProfilePath(string sidString, string username)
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

            using RegistryKey? profileListKey = hklm.OpenSubKey(ProfileListRootSubKey, writable: false);
            if (profileListKey?.GetValue(ProfilesDirectoryValueName) is string rawProfilesDir
                && !string.IsNullOrWhiteSpace(rawProfilesDir))
            {
                string candidate = Path.Combine(
                    Environment.ExpandEnvironmentVariables(rawProfilesDir.Trim()),
                    username);
                if (Directory.Exists(candidate))
                {
                    return candidate;
                }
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

    private static void EnsureStandardProfileSubdirectoriesBestEffort(string profileRoot, ILogger? logger)
    {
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
}
