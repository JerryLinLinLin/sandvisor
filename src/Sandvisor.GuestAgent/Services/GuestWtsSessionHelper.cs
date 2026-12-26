using System.ComponentModel;
using System.Runtime.InteropServices;
using Sandvisor.Core.Interop;
using Sandvisor.GuestAgent.Gui;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.RemoteDesktop;

namespace Sandvisor.GuestAgent.Services;

internal readonly record struct WtsSessionCandidate(
    uint SessionId,
    bool IsActive,
    string Username);

/// <summary>
/// Discovers logged-on interactive Windows Terminal Services (WTS) user sessions inside the guest
/// VM and acquires their elevated or standard primary tokens for software management commands.
/// </summary>
internal static class GuestWtsSessionHelper
{
    private const uint WtsCurrentServerHandle = 0u;
    private const string InteractiveDesktopName = @"winsta0\default";

    internal static bool IsIgnoredSystemAccountName(string? username)
    {
        if (string.IsNullOrWhiteSpace(username))
        {
            return true;
        }

        string trimmed = username.Trim();
        return trimmed.Equals("SYSTEM", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("LOCAL SERVICE", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("NETWORK SERVICE", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("DWM-", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("UMFD-", StringComparison.OrdinalIgnoreCase);
    }

    internal static bool TrySelectLoggedOnUserSession(
        IReadOnlyList<WtsSessionCandidate> sessions,
        string? expectedUsername,
        out uint sessionId) =>
        TrySelectLoggedOnUserSession(sessions, expectedUsername, out sessionId, out _);

    internal static bool TrySelectLoggedOnUserSession(
        IReadOnlyList<WtsSessionCandidate> sessions,
        string? expectedUsername,
        out uint sessionId,
        out bool isActive)
    {
        sessionId = 0;
        isActive = false;
        if (sessions is null || sessions.Count == 0)
        {
            return false;
        }

        string? normalizedExpected = string.IsNullOrWhiteSpace(expectedUsername)
            ? null
            : expectedUsername.Trim();

        uint? disconnectedMatch = null;
        for (int i = 0; i < sessions.Count; i++)
        {
            WtsSessionCandidate candidate = sessions[i];
            if (candidate.SessionId == 0 || IsIgnoredSystemAccountName(candidate.Username))
            {
                continue;
            }

            string trimmedUser = candidate.Username.Trim();
            if (normalizedExpected is not null
                && !string.Equals(trimmedUser, normalizedExpected, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (candidate.IsActive)
            {
                sessionId = candidate.SessionId;
                isActive = true;
                return true;
            }

            disconnectedMatch ??= candidate.SessionId;
        }

        if (disconnectedMatch is uint fallbackSessionId)
        {
            sessionId = fallbackSessionId;
            isActive = false;
            return true;
        }

        return false;
    }

    internal static bool TryFindLoggedOnUserSession(
        string? expectedUsername,
        out uint sessionId) =>
        TryFindLoggedOnUserSession(expectedUsername, out sessionId, out _);

    internal static unsafe bool TryFindLoggedOnUserSession(
        string? expectedUsername,
        out uint sessionId,
        out bool isActive)
    {
        sessionId = 0;
        isActive = false;
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        WTS_SESSION_INFOW* sessions = null;
        uint count = 0;
        try
        {
            if (!PInvoke.WTSEnumerateSessions(
                    new HANDLE((nint)WtsCurrentServerHandle),
                    0u,
                    1u,
                    &sessions,
                    &count)
                || sessions is null
                || count == 0)
            {
                return false;
            }

            var candidates = new List<WtsSessionCandidate>(checked((int)count));
            for (uint i = 0; i < count; i++)
            {
                WTS_SESSION_INFOW info = sessions[i];
                if (info.SessionId == 0)
                {
                    continue;
                }

                if (info.State is not (WTS_CONNECTSTATE_CLASS.WTSActive or WTS_CONNECTSTATE_CLASS.WTSDisconnected))
                {
                    continue;
                }

                string? username = QuerySessionUsername(info.SessionId);
                if (string.IsNullOrWhiteSpace(username))
                {
                    continue;
                }

                candidates.Add(new WtsSessionCandidate(
                    SessionId: info.SessionId,
                    IsActive: info.State == WTS_CONNECTSTATE_CLASS.WTSActive,
                    Username: username));
            }

            return TrySelectLoggedOnUserSession(candidates, expectedUsername, out sessionId, out isActive);
        }
        catch (Exception ex) when (ex is Win32Exception or DllNotFoundException or EntryPointNotFoundException)
        {
            return false;
        }
        finally
        {
            if (sessions is not null)
            {
                PInvoke.WTSFreeMemory(sessions);
            }
        }
    }

    internal static unsafe bool TryAcquireInteractiveExecutionContext(
        string username,
        bool elevated,
        string? defaultProfileFallback,
        out GuestLogonExecutionContext? context)
    {
        context = null;
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(username))
        {
            return false;
        }

        string trimmedUser = username.Trim();
        if (!TryFindLoggedOnUserSession(trimmedUser, out uint sessionId))
        {
            return false;
        }

        if (!GuestProfileInitializer.TryLookupLocalUserSid(trimmedUser, out string? expectedSid, out _)
            || string.IsNullOrWhiteSpace(expectedSid))
        {
            return false;
        }

        HANDLE rawToken = default;
        if (!PInvoke.WTSQueryUserToken(sessionId, &rawToken) || rawToken.IsNull)
        {
            return false;
        }

        using var wtsToken = new SafeKernelHandle((nint)rawToken.Value, ownsHandle: true);
        SafeKernelHandle? primaryToken = null;
        try
        {
            string actualSid = GuestTokenHelpers.ExtractTokenUserSid(wtsToken);
            if (!string.Equals(actualSid, expectedSid, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            primaryToken = elevated
                ? GuestUserLogonCache.TryResolveElevatedPrimaryToken(wtsToken)
                : GuestUserLogonCache.DuplicateAsPrimaryToken(wtsToken);

            if (primaryToken is null || primaryToken.IsInvalid || primaryToken.IsClosed)
            {
                primaryToken?.Dispose();
                return false;
            }

            Dictionary<string, string> env = GuestUserLogonCache.CreateEnvironmentForToken(primaryToken);
            string resolvedProfile = GuestProfileInitializer.TryGetResolvedProfilePath(trimmedUser)
                ?? (env.TryGetValue("USERPROFILE", out string? envProfile) && !string.IsNullOrWhiteSpace(envProfile)
                    ? envProfile
                    : (defaultProfileFallback ?? @"C:\Users\" + trimmedUser));

            context = new GuestLogonExecutionContext(
                primaryToken: primaryToken,
                profilePath: resolvedProfile,
                environmentVariables: env,
                userContext: elevated ? "elevated" : "standard",
                desktopName: InteractiveDesktopName);
            primaryToken = null;
            return true;
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or UnauthorizedAccessException)
        {
            primaryToken?.Dispose();
            return false;
        }
    }

    internal static unsafe bool TryLaunchStandardUserProcessInSession(
        uint sessionId,
        string executablePath,
        string? workingDirectory = null)
    {
        if (!OperatingSystem.IsWindows()
            || sessionId == 0
            || string.IsNullOrWhiteSpace(executablePath)
            || !File.Exists(executablePath))
        {
            return false;
        }

        HANDLE rawToken = default;
        if (!PInvoke.WTSQueryUserToken(sessionId, &rawToken) || rawToken.IsNull)
        {
            return false;
        }

        using var wtsToken = new SafeKernelHandle((nint)rawToken.Value, ownsHandle: true);
        SafeKernelHandle? primaryToken = null;
        nint envBlock = nint.Zero;
        try
        {
            string actualSid = GuestTokenHelpers.ExtractTokenUserSid(wtsToken);
            if (ProcessTokenHelper.IsSystemAccountSid(actualSid))
            {
                return false;
            }

            primaryToken = GuestUserLogonCache.DuplicateAsPrimaryToken(wtsToken);
            if (primaryToken.IsInvalid || primaryToken.IsClosed)
            {
                return false;
            }

            if (!GuestSystemNative.CreateEnvironmentBlock(out envBlock, primaryToken, inherit: false)
                || envBlock == nint.Zero)
            {
                return false;
            }

            string commandLineText = $"\"{executablePath}\"";
            char[] cmdBuffer = new char[commandLineText.Length + 1];
            commandLineText.CopyTo(0, cmdBuffer, 0, commandLineText.Length);

            fixed (char* desktopPtr = InteractiveDesktopName)
            fixed (char* cmdPtr = cmdBuffer)
            {
                var startupInfo = new GuestSystemNative.StartupInfoW
                {
                    Cb = (uint)sizeof(GuestSystemNative.StartupInfoW),
                    Desktop = (nint)desktopPtr,
                };

                if (!GuestSystemNative.CreateProcessAsUserW(
                        primaryToken,
                        executablePath,
                        cmdPtr,
                        processAttributes: nint.Zero,
                        threadAttributes: nint.Zero,
                        inheritHandles: false,
                        GuestSystemNative.CreateUnicodeEnvironment | GuestSystemNative.CreateNoWindow,
                        envBlock,
                        workingDirectory,
                        ref startupInfo,
                        out GuestSystemNative.ProcessInformation processInfo))
                {
                    return false;
                }

                if (processInfo.ThreadHandle != nint.Zero)
                {
                    _ = GuestSystemNative.CloseHandle(processInfo.ThreadHandle);
                }

                if (processInfo.ProcessHandle != nint.Zero)
                {
                    _ = GuestSystemNative.CloseHandle(processInfo.ProcessHandle);
                }

                return true;
            }
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or UnauthorizedAccessException)
        {
            return false;
        }
        finally
        {
            if (envBlock != nint.Zero)
            {
                _ = GuestSystemNative.DestroyEnvironmentBlock(envBlock);
            }

            primaryToken?.Dispose();
        }
    }

    private static unsafe string? QuerySessionUsername(uint sessionId)
    {
        PWSTR buffer = default;
        uint bytesReturned = 0;
        if (!PInvoke.WTSQuerySessionInformation(
                new HANDLE((nint)WtsCurrentServerHandle),
                sessionId,
                WTS_INFO_CLASS.WTSUserName,
                &buffer,
                &bytesReturned)
            || buffer.Value is null)
        {
            return null;
        }

        try
        {
            if (bytesReturned < sizeof(char))
            {
                return null;
            }

            return Marshal.PtrToStringUni((nint)buffer.Value)?.Trim();
        }
        finally
        {
            PInvoke.WTSFreeMemory(buffer.Value);
        }
    }
}
