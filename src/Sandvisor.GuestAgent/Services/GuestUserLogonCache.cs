using System.Collections;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Sandvisor.Core.Interop;

namespace Sandvisor.GuestAgent.Services;

internal sealed class GuestLogonExecutionContext : IDisposable
{
    public GuestLogonExecutionContext(
        SafeKernelHandle? primaryToken,
        string profilePath,
        Dictionary<string, string> environmentVariables,
        string userContext,
        string? desktopName = null)
    {
        PrimaryToken = primaryToken;
        ProfilePath = profilePath;
        EnvironmentVariables = environmentVariables;
        UserContext = userContext;
        DesktopName = desktopName;
    }

    public SafeKernelHandle? PrimaryToken { get; }

    public string ProfilePath { get; }

    public Dictionary<string, string> EnvironmentVariables { get; }

    public string UserContext { get; }

    public string? DesktopName { get; }

    public void Dispose()
    {
        PrimaryToken?.Dispose();
    }
}

/// <summary>
/// Single-slot Session 0 interactive user token + loaded profile cache for headless guest command execution.
/// Never falls back to LocalSystem in production service mode.
/// </summary>
internal sealed class GuestUserLogonCache : IDisposable
{
    private readonly Lock _lock = new();

    private string? _cachedUsername;
    private byte[]? _passwordSalt;
    private byte[]? _passwordHmac;
    private SafeKernelHandle? _standardPrimaryToken;
    private SafeKernelHandle? _elevatedPrimaryToken;
    private nint _loadedProfileHandle;
    private string? _profilePath;
    private bool _disposed;

    public unsafe GuestLogonExecutionContext AcquireExecutionContext(
        string? username,
        string? password,
        bool elevated,
        bool isGuestServiceRuntime,
        string? defaultProfileFallback)
    {
        if (!isGuestServiceRuntime)
        {
            string fallbackProfile = !string.IsNullOrWhiteSpace(defaultProfileFallback)
                ? defaultProfileFallback
                : Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (string.IsNullOrWhiteSpace(fallbackProfile))
            {
                fallbackProfile = Environment.CurrentDirectory;
            }

            Dictionary<string, string> currentEnv = BuildCurrentProcessEnvironment();
            return new GuestLogonExecutionContext(
                primaryToken: null,
                profilePath: fallbackProfile,
                environmentVariables: currentEnv,
                userContext: elevated ? "elevated" : "standard");
        }

        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrEmpty(password))
        {
            throw new UnauthorizedAccessException(
                "Guest user credentials are required to execute commands in the guest user session.");
        }

        string trimmedUser = username.Trim();
        byte[] passwordBytes = Encoding.UTF8.GetBytes(password);

        try
        {
            lock (_lock)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);

                bool cacheHit = false;
                if (_cachedUsername is not null
                    && string.Equals(_cachedUsername, trimmedUser, StringComparison.OrdinalIgnoreCase)
                    && _passwordSalt is not null
                    && _passwordHmac is not null
                    && _standardPrimaryToken is { IsInvalid: false, IsClosed: false })
                {
                    byte[] candidateHmac = HMACSHA256.HashData(_passwordSalt, passwordBytes);
                    try
                    {
                        cacheHit = CryptographicOperations.FixedTimeEquals(_passwordHmac, candidateHmac);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(candidateHmac);
                    }
                }

                if (!cacheHit)
                {
                    PopulateSlotAtomicallyLocked(trimmedUser, password, passwordBytes, defaultProfileFallback);
                }

                SafeKernelHandle sourceToken;
                string userContext;
                if (elevated)
                {
                    if (_elevatedPrimaryToken is null || _elevatedPrimaryToken.IsInvalid || _elevatedPrimaryToken.IsClosed)
                    {
                        throw new UnauthorizedAccessException(
                            $"Guest account '{trimmedUser}' does not have an elevated administrator token available for --elevated.");
                    }

                    sourceToken = _elevatedPrimaryToken;
                    userContext = "elevated";
                }
                else
                {
                    if (_standardPrimaryToken is null || _standardPrimaryToken.IsInvalid || _standardPrimaryToken.IsClosed)
                    {
                        throw new InvalidOperationException("Guest standard user token is not initialized.");
                    }

                    sourceToken = _standardPrimaryToken;
                    userContext = "standard";
                }

                SafeKernelHandle duplicatedToken = DuplicateAsPrimaryToken(sourceToken);
                try
                {
                    Dictionary<string, string> env = CreateEnvironmentForToken(duplicatedToken);
                    string resolvedProfile = !string.IsNullOrWhiteSpace(_profilePath)
                        ? _profilePath
                        : (env.TryGetValue("USERPROFILE", out string? envProfile) && !string.IsNullOrWhiteSpace(envProfile)
                            ? envProfile
                            : (defaultProfileFallback ?? @"C:\Users\" + trimmedUser));

                    return new GuestLogonExecutionContext(
                        duplicatedToken,
                        resolvedProfile,
                        env,
                        userContext);
                }
                catch
                {
                    duplicatedToken.Dispose();
                    throw;
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    public void Dispose() => Dispose(skipProfileUnload: false);

    public void Dispose(bool skipProfileUnload)
    {
        lock (_lock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            ReleaseSlotLocked(skipProfileUnload);
        }
    }

    private unsafe void PopulateSlotAtomicallyLocked(
        string username,
        string password,
        byte[] passwordBytes,
        string? defaultProfileFallback)
    {
        if (!GuestSystemNative.LogonUserW(
                username,
                domain: ".",
                password,
                GuestSystemNative.Logon32LogonInteractive,
                GuestSystemNative.Logon32ProviderDefault,
                out SafeKernelHandle logonToken)
            || logonToken.IsInvalid)
        {
            int error = Marshal.GetLastPInvokeError();
            logonToken.Dispose();

            if (error is GuestSystemNative.ErrorLogonFailure or GuestSystemNative.ErrorAccountRestriction)
            {
                throw new UnauthorizedAccessException(
                    $"Failed to sign in as sandbox user '{username}' (Win32 error {error}). "
                    + "If the sandbox account password was changed inside the VM, restore it or reset the sandbox.");
            }

            throw new Win32Exception(
                error,
                $"LogonUserW failed for sandbox user '{username}' with Win32 error {error}.");
        }

        SafeKernelHandle? elevatedToken = null;
        nint loadedProfile = nint.Zero;
        try
        {
            fixed (char* userNamePtr = username)
            {
                GuestSystemNative.ProfileInfoW profileInfo = default;
                profileInfo.Size = (uint)sizeof(GuestSystemNative.ProfileInfoW);
                profileInfo.Flags = GuestSystemNative.PiNoUi;
                profileInfo.UserName = userNamePtr;

                if (!GuestSystemNative.LoadUserProfileW(logonToken, ref profileInfo))
                {
                    int profileError = Marshal.GetLastPInvokeError();
                    throw new Win32Exception(
                        profileError,
                        $"LoadUserProfileW failed for sandbox user '{username}' with Win32 error {profileError}.");
                }

                loadedProfile = profileInfo.ProfileHandle;
            }

            elevatedToken = TryResolveElevatedPrimaryToken(logonToken);

            byte[] salt = RandomNumberGenerator.GetBytes(32);
            byte[] hmac = HMACSHA256.HashData(salt, passwordBytes);
            string? resolvedProfilePath = GuestProfileInitializer.TryGetResolvedProfilePath(username)
                ?? defaultProfileFallback;

            // Swap new handles into the slot BEFORE unloading the previous slot so failed logons never
            // evict valid cached tokens and profile refcounts stay >= 1 across same-user replacement.
            SafeKernelHandle? oldElevated = _elevatedPrimaryToken;
            SafeKernelHandle? oldStandard = _standardPrimaryToken;
            nint oldProfile = _loadedProfileHandle;
            byte[]? oldSalt = _passwordSalt;
            byte[]? oldHmac = _passwordHmac;

            _cachedUsername = username;
            _passwordSalt = salt;
            _passwordHmac = hmac;
            _standardPrimaryToken = logonToken;
            _elevatedPrimaryToken = elevatedToken;
            _loadedProfileHandle = loadedProfile;
            _profilePath = resolvedProfilePath;

            ReleaseDetachedSlotResources(oldElevated, oldStandard, oldProfile, oldSalt, oldHmac);
        }
        catch
        {
            elevatedToken?.Dispose();
            if (loadedProfile != nint.Zero && !logonToken.IsInvalid && !logonToken.IsClosed)
            {
                _ = GuestSystemNative.UnloadUserProfile(logonToken, loadedProfile);
            }

            logonToken.Dispose();
            throw;
        }
    }

    internal static unsafe SafeKernelHandle? TryResolveElevatedPrimaryToken(SafeKernelHandle logonToken)
    {
        uint elevationType = 0;
        if (!GuestSystemNative.GetTokenInformation(
                logonToken,
                GuestSystemNative.TokenElevationTypeClass,
                &elevationType,
                sizeof(uint),
                out _))
        {
            return null;
        }

        if (elevationType == GuestSystemNative.TokenElevationTypeLimited)
        {
            GuestSystemNative.TokenLinkedToken linked = default;
            if (!GuestSystemNative.GetTokenInformation(
                    logonToken,
                    GuestSystemNative.TokenLinkedTokenClass,
                    &linked,
                    (uint)sizeof(GuestSystemNative.TokenLinkedToken),
                    out _)
                || linked.LinkedToken == nint.Zero)
            {
                return null;
            }

            using var rawLinkedHandle = new SafeKernelHandle(linked.LinkedToken, ownsHandle: true);
            SafeKernelHandle normalizedPrimary = DuplicateAsPrimaryToken(rawLinkedHandle);
            if (!IsTokenElevated(normalizedPrimary))
            {
                normalizedPrimary.Dispose();
                return null;
            }

            return normalizedPrimary;
        }

        if (elevationType == GuestSystemNative.TokenElevationTypeFull || IsTokenElevated(logonToken))
        {
            return DuplicateAsPrimaryToken(logonToken);
        }

        return null;
    }

    private static unsafe bool IsTokenElevated(SafeKernelHandle tokenHandle)
    {
        GuestSystemNative.TokenElevation elevation = default;
        if (!GuestSystemNative.GetTokenInformation(
                tokenHandle,
                GuestSystemNative.TokenElevationClass,
                &elevation,
                (uint)sizeof(GuestSystemNative.TokenElevation),
                out _))
        {
            return false;
        }

        return elevation.TokenIsElevated != 0;
    }

    internal static SafeKernelHandle DuplicateAsPrimaryToken(SafeKernelHandle sourceToken)
    {
        if (!GuestSystemNative.DuplicateTokenEx(
                sourceToken,
                GuestSystemNative.MaximumAllowed,
                nint.Zero,
                GuestSystemNative.SecurityImpersonation,
                GuestSystemNative.TokenPrimary,
                out SafeKernelHandle duplicated)
            || duplicated.IsInvalid)
        {
            int error = Marshal.GetLastPInvokeError();
            duplicated.Dispose();
            throw new Win32Exception(
                error,
                $"DuplicateTokenEx failed with Win32 error {error}.");
        }

        return duplicated;
    }

    internal static unsafe Dictionary<string, string> CreateEnvironmentForToken(SafeKernelHandle tokenHandle)
    {
        if (!GuestSystemNative.CreateEnvironmentBlock(out nint envBlock, tokenHandle, inherit: false)
            || envBlock == nint.Zero)
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(
                error,
                $"CreateEnvironmentBlock failed with Win32 error {error}.");
        }

        try
        {
            var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            char* cursor = (char*)envBlock;
            while (*cursor != '\0')
            {
                int length = 0;
                while (cursor[length] != '\0')
                {
                    length++;
                }

                string entry = new(cursor, 0, length);
                int equalsIndex = entry.IndexOf('=');
                if (equalsIndex > 0)
                {
                    string key = entry[..equalsIndex];
                    string value = entry[(equalsIndex + 1)..];
                    result[key] = value;
                }

                cursor += length + 1;
            }

            return result;
        }
        finally
        {
            _ = GuestSystemNative.DestroyEnvironmentBlock(envBlock);
        }
    }

    private static Dictionary<string, string> BuildCurrentProcessEnvironment()
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (DictionaryEntry entry in Environment.GetEnvironmentVariables())
        {
            if (entry.Key is string key && !string.IsNullOrEmpty(key))
            {
                result[key] = entry.Value as string ?? string.Empty;
            }
        }

        return result;
    }

    private void ReleaseSlotLocked(bool skipProfileUnload = false)
    {
        SafeKernelHandle? oldElevated = _elevatedPrimaryToken;
        SafeKernelHandle? oldStandard = _standardPrimaryToken;
        nint oldProfile = _loadedProfileHandle;
        byte[]? oldSalt = _passwordSalt;
        byte[]? oldHmac = _passwordHmac;

        _elevatedPrimaryToken = null;
        _loadedProfileHandle = nint.Zero;
        _standardPrimaryToken = null;
        _passwordSalt = null;
        _passwordHmac = null;
        _cachedUsername = null;
        _profilePath = null;

        ReleaseDetachedSlotResources(oldElevated, oldStandard, oldProfile, oldSalt, oldHmac, skipProfileUnload);
    }

    private static void ReleaseDetachedSlotResources(
        SafeKernelHandle? elevatedToken,
        SafeKernelHandle? standardToken,
        nint loadedProfileHandle,
        byte[]? passwordSalt,
        byte[]? passwordHmac,
        bool skipProfileUnload = false)
    {
        elevatedToken?.Dispose();

        // During Windows OS shutdown/preshutdown, ProfSvc is concurrently stopping in SCM
        // preshutdown; calling synchronous UnloadUserProfile ALPC RPC deadlocks until SCM aborts
        // our service after WaitHint (~16.5s). Skip profile unload during OS shutdown so the
        // kernel tears down all hives cleanly; keep UnloadUserProfile on normal service stops.
        if (!skipProfileUnload
            && loadedProfileHandle != nint.Zero
            && standardToken is { IsInvalid: false, IsClosed: false })
        {
            _ = GuestSystemNative.UnloadUserProfile(standardToken, loadedProfileHandle);
        }

        standardToken?.Dispose();

        if (passwordSalt is not null)
        {
            CryptographicOperations.ZeroMemory(passwordSalt);
        }

        if (passwordHmac is not null)
        {
            CryptographicOperations.ZeroMemory(passwordHmac);
        }
    }
}
