using System.ComponentModel;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Principal;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Shell;
using Sandvisor.Setup.Interop;

namespace Sandvisor.Setup.Engine;

internal sealed partial class InstallerEngine
{
    internal static string? TryGetInteractiveDesktopUserSid()
    {
        nint shellHwnd = User32.GetShellWindow();
        if (shellHwnd != nint.Zero)
        {
            _ = User32.GetWindowThreadProcessId(shellHwnd, out uint shellPid);
            if (shellPid > 0)
            {
                TryEnableCurrentProcessPrivilege(Advapi32.SE_DEBUG_NAME);
                try
                {
                    string shellSid = ProcessTokenHelper.GetProcessUserSid(checked((int)shellPid));
                    if (IsStandardUserSid(shellSid))
                    {
                        return shellSid;
                    }
                }
                catch (Exception ex) when (ex is Win32Exception or UnauthorizedAccessException or InvalidOperationException or ArgumentException)
                {
                    SetupDiagnosticLog.Warning(
                        $"Failed to query interactive desktop shell user SID from PID {shellPid}.",
                        ex);
                }
            }

            return null;
        }

        // Session 0 fallback (e.g. silent upgrade via winget/Intune/Task Scheduler running as SYSTEM):
        // query the active physical console user token via WTS APIs.
        string? consoleUserSid = TryGetActiveConsoleSessionUserSid();
        if (!string.IsNullOrEmpty(consoleUserSid))
        {
            return consoleUserSid;
        }

        // Only when no interactive desktop shell window or active console WTS token is available
        // (e.g. headless/silent admin session), record the current non-system user SID.
        try
        {
            string currentSid = ProcessTokenHelper.GetCurrentUserSid();
            if (IsStandardUserSid(currentSid))
            {
                return currentSid;
            }
        }
        catch (Exception ex) when (ex is Win32Exception or UnauthorizedAccessException or InvalidOperationException or ArgumentException)
        {
            SetupDiagnosticLog.Warning("Failed to query current process user SID for install-owner backfill.", ex);
        }

        return null;
    }

    internal static string? TryGetActiveConsoleSessionUserSid()
    {
        uint sessionId = Kernel32.WTSGetActiveConsoleSessionId();
        if (sessionId == Kernel32.INVALID_SESSION_ID)
        {
            return null;
        }

        TryEnableCurrentProcessPrivilege(Advapi32.SE_TCB_NAME);

        bool queried;
        SafeKernelHandle userToken;
        try
        {
            queried = Wtsapi32.WTSQueryUserToken(sessionId, out userToken);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return null;
        }

        using (userToken)
        {
            if (!queried || userToken.IsInvalid)
            {
                return null;
            }

            try
            {
                string? sid = TryExtractUserSidFromToken(userToken);
                return IsStandardUserSid(sid) ? sid : null;
            }
            catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or ArgumentException)
            {
                SetupDiagnosticLog.Warning(
                    $"Failed to extract user SID from active console session {sessionId} token.",
                    ex);
                return null;
            }
        }
    }

    private static unsafe bool TryLaunchDeElevatedProcess(
        string exePath,
        string? arguments,
        string resolvedWorkingDir,
        bool hideWindow,
        out ProcessWaitHandle? launchedProcess,
        out string? failureReason)
    {
        launchedProcess = null;
        failureReason = null;

        nint shellHwnd = User32.GetShellWindow();
        if (shellHwnd == nint.Zero)
        {
            failureReason = "no interactive desktop shell window found";
            return false;
        }

        _ = User32.GetWindowThreadProcessId(shellHwnd, out uint shellPid);
        if (shellPid == 0)
        {
            failureReason = "desktop shell window returned PID 0";
            return false;
        }

        TryEnableCurrentProcessPrivilege(Advapi32.SE_INCREASE_QUOTA_NAME);
        TryEnableCurrentProcessPrivilege(Advapi32.SE_DEBUG_NAME);

        nint rawShellProcess = Kernel32.OpenProcess(Kernel32.PROCESS_QUERY_INFORMATION, 0, shellPid);
        if (rawShellProcess == nint.Zero)
        {
            int error = Marshal.GetLastPInvokeError();
            failureReason = $"OpenProcess failed for desktop shell PID {shellPid} with Win32 error {error}";
            return false;
        }

        using var shellProcess = new SafeKernelHandle(rawShellProcess, ownsHandle: true);

        if (Advapi32.OpenProcessToken(
                shellProcess.DangerousGetHandle(),
                Advapi32.TOKEN_DUPLICATE,
                out nint rawShellToken) == 0)
        {
            int error = Marshal.GetLastPInvokeError();
            failureReason = $"OpenProcessToken failed for desktop shell PID {shellPid} with Win32 error {error}";
            return false;
        }

        using var shellToken = new SafeKernelHandle(rawShellToken, ownsHandle: true);

        const uint PrimaryTokenAccess = Advapi32.TOKEN_QUERY
            | Advapi32.TOKEN_ASSIGN_PRIMARY
            | Advapi32.TOKEN_DUPLICATE
            | Advapi32.TOKEN_ADJUST_DEFAULT
            | Advapi32.TOKEN_ADJUST_SESSIONID;

        if (Advapi32.DuplicateTokenEx(
                shellToken.DangerousGetHandle(),
                PrimaryTokenAccess,
                nint.Zero,
                Advapi32.SecurityImpersonation,
                Advapi32.TokenPrimary,
                out nint rawPrimaryToken) == 0)
        {
            int error = Marshal.GetLastPInvokeError();
            failureReason = $"DuplicateTokenEx failed with Win32 error {error}";
            return false;
        }

        using var primaryToken = new SafeKernelHandle(rawPrimaryToken, ownsHandle: true);

        string commandLine = string.IsNullOrWhiteSpace(arguments)
            ? $"\"{exePath}\""
            : $"\"{exePath}\" {arguments}";
        char[] commandLineBuffer = new char[commandLine.Length + 1];
        commandLine.CopyTo(commandLineBuffer);

        var startupInfo = new Advapi32.STARTUPINFOW
        {
            cb = (uint)sizeof(Advapi32.STARTUPINFOW),
            dwFlags = Advapi32.STARTF_USESHOWWINDOW,
            wShowWindow = hideWindow ? Advapi32.SW_HIDE : Advapi32.SW_SHOWNORMAL,
        };

        uint creationFlags = hideWindow ? Advapi32.CREATE_NO_WINDOW : 0u;
        bool isSilentTrayLaunch = !string.IsNullOrWhiteSpace(arguments)
            && string.Equals(arguments.Trim(), "--tray", StringComparison.OrdinalIgnoreCase);
        if (!hideWindow && !isSilentTrayLaunch)
        {
            _ = ForegroundWindowHelper.TryAllowAnySetForegroundWindow();
        }

        Advapi32.PROCESS_INFORMATION processInfo;
        fixed (char* commandLinePtr = commandLineBuffer)
        {
            if (Advapi32.CreateProcessWithTokenW(
                    primaryToken.DangerousGetHandle(),
                    Advapi32.LOGON_WITH_PROFILE,
                    exePath,
                    commandLinePtr,
                    dwCreationFlags: creationFlags,
                    lpEnvironment: nint.Zero,
                    lpCurrentDirectory: string.IsNullOrWhiteSpace(resolvedWorkingDir) ? null : resolvedWorkingDir,
                    ref startupInfo,
                    out processInfo) == 0)
            {
                int error = Marshal.GetLastPInvokeError();
                failureReason = $"CreateProcessWithTokenW failed for '{exePath}' with Win32 error {error}";
                return false;
            }
        }

        using var launchedThread = new SafeKernelHandle(processInfo.hThread, ownsHandle: true);
        launchedProcess = new ProcessWaitHandle(processInfo.hProcess);
        return true;
    }

    private static bool TryRunAsInteractiveNonElevatedUser(string expectedUserSid, Action action)
    {
        if (!TryAcquireInteractiveUserImpersonationToken(out SafeAccessTokenHandle? impToken, out string? tokenSid)
            || impToken is null)
        {
            return false;
        }

        using (impToken)
        {
            if (impToken.IsInvalid
                || !string.Equals(tokenSid, expectedUserSid, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            try
            {
                WindowsIdentity.RunImpersonated(impToken, action);
                return true;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or Win32Exception or IOException)
            {
                SetupDiagnosticLog.Warning(
                    $"Failed to impersonate interactive user '{expectedUserSid}' for local AppData cleanup.",
                    ex);
                return false;
            }
        }
    }

    private static bool TryRunAsCurrentProcessNonElevatedUser(Action action)
    {
        if (!TryAcquireCurrentProcessNonElevatedImpersonationToken(out SafeAccessTokenHandle? impToken, out _)
            || impToken is null)
        {
            return false;
        }

        using (impToken)
        {
            if (impToken.IsInvalid)
            {
                return false;
            }

            try
            {
                WindowsIdentity.RunImpersonated(impToken, action);
                return true;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or Win32Exception or IOException)
            {
                return false;
            }
        }
    }

    private static bool TryAcquireInteractiveUserImpersonationToken(
        out SafeAccessTokenHandle? impersonationToken,
        out string? interactiveUserSid)
    {
        impersonationToken = null;
        interactiveUserSid = null;

        nint shellHwnd = User32.GetShellWindow();
        if (shellHwnd != nint.Zero)
        {
            _ = User32.GetWindowThreadProcessId(shellHwnd, out uint shellPid);
            if (shellPid > 0)
            {
                TryEnableCurrentProcessPrivilege(Advapi32.SE_DEBUG_NAME);
                nint rawShellProcess = Kernel32.OpenProcess(Kernel32.PROCESS_QUERY_INFORMATION, 0, shellPid);
                if (rawShellProcess != nint.Zero)
                {
                    using var shellProcess = new SafeKernelHandle(rawShellProcess, ownsHandle: true);
                    if (Advapi32.OpenProcessToken(
                            shellProcess.DangerousGetHandle(),
                            Advapi32.TOKEN_DUPLICATE | Advapi32.TOKEN_QUERY,
                            out nint rawShellToken) != 0
                        && rawShellToken != nint.Zero)
                    {
                        using var shellToken = new SafeKernelHandle(rawShellToken, ownsHandle: true);
                        if (TryDuplicateAsNonElevatedImpersonationToken(
                                shellToken,
                                out impersonationToken,
                                out interactiveUserSid))
                        {
                            return true;
                        }
                    }
                }
            }
        }

        uint sessionId = Kernel32.WTSGetActiveConsoleSessionId();
        if (sessionId == Kernel32.INVALID_SESSION_ID)
        {
            return false;
        }

        TryEnableCurrentProcessPrivilege(Advapi32.SE_TCB_NAME);
        bool queried;
        SafeKernelHandle wtsToken;
        try
        {
            queried = Wtsapi32.WTSQueryUserToken(sessionId, out wtsToken);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return false;
        }

        using (wtsToken)
        {
            if (!queried || wtsToken.IsInvalid)
            {
                return false;
            }

            return TryDuplicateAsNonElevatedImpersonationToken(
                wtsToken,
                out impersonationToken,
                out interactiveUserSid);
        }
    }

    private static bool TryAcquireCurrentProcessNonElevatedImpersonationToken(
        out SafeAccessTokenHandle? impersonationToken,
        out string? currentUserSid)
    {
        impersonationToken = null;
        currentUserSid = null;

        if (Advapi32.OpenProcessToken(
                Kernel32.GetCurrentProcess(),
                Advapi32.TOKEN_DUPLICATE | Advapi32.TOKEN_QUERY,
                out nint rawSelfToken) == 0
            || rawSelfToken == nint.Zero)
        {
            return false;
        }

        using var selfToken = new SafeKernelHandle(rawSelfToken, ownsHandle: true);
        return TryDuplicateAsNonElevatedImpersonationToken(
            selfToken,
            out impersonationToken,
            out currentUserSid);
    }

    private static bool TryDuplicateAsNonElevatedImpersonationToken(
        SafeKernelHandle sourceToken,
        out SafeAccessTokenHandle? impersonationToken,
        out string? tokenUserSid)
    {
        impersonationToken = null;
        tokenUserSid = null;

        if (sourceToken.IsInvalid)
        {
            return false;
        }

        string? sid = TryExtractUserSidFromToken(sourceToken);
        if (!IsStandardUserSid(sid))
        {
            return false;
        }

        if (!TryIsTokenElevated(sourceToken, out bool isElevated))
        {
            return false;
        }

        if (!isElevated)
        {
            if (TryDuplicateAsImpersonationToken(sourceToken, out impersonationToken))
            {
                tokenUserSid = sid;
                return true;
            }

            return false;
        }

        SafeKernelHandle? linkedToken = null;
        SafeKernelHandle? luaToken = null;
        try
        {
            // 1. Prefer TokenLinkedToken when available at SecurityImpersonation level
            //    (succeeds under LocalSystem with SeTcbPrivilege for UAC split-token users).
            if (TryGetLinkedToken(sourceToken, out linkedToken)
                && linkedToken is not null
                && string.Equals(TryExtractUserSidFromToken(linkedToken), sid, StringComparison.OrdinalIgnoreCase)
                && TryIsTokenElevated(linkedToken, out bool linkedElevated)
                && !linkedElevated
                && TryDuplicateAsImpersonationToken(linkedToken, out impersonationToken))
            {
                tokenUserSid = sid;
                return true;
            }

            // 2. Fallback: CreateRestrictedToken(LUA_TOKEN) strips Administrators to DENY_ONLY and
            //    removes administrative privileges, returning a duplicable non-elevated primary token
            //    that works for elevated Admins without SeTcbPrivilege as well as Built-in Admin /
            //    UAC-disabled (EnableLUA=0) sessions.
            if (Advapi32.CreateRestrictedToken(
                    sourceToken.DangerousGetHandle(),
                    Advapi32.LUA_TOKEN,
                    disableSidCount: 0,
                    sidsToDisable: nint.Zero,
                    deletePrivilegeCount: 0,
                    privilegesToDelete: nint.Zero,
                    restrictedSidCount: 0,
                    sidsToRestrict: nint.Zero,
                    out nint rawLuaToken) != 0
                && rawLuaToken != nint.Zero)
            {
                luaToken = new SafeKernelHandle(rawLuaToken, ownsHandle: true);
                if (string.Equals(TryExtractUserSidFromToken(luaToken), sid, StringComparison.OrdinalIgnoreCase)
                    && TryIsTokenElevated(luaToken, out bool luaElevated)
                    && !luaElevated
                    && TryDuplicateAsImpersonationToken(luaToken, out impersonationToken))
                {
                    tokenUserSid = sid;
                    return true;
                }
            }

            return false;
        }
        finally
        {
            luaToken?.Dispose();
            linkedToken?.Dispose();
        }
    }

    private static bool TryDuplicateAsImpersonationToken(
        SafeKernelHandle tokenHandle,
        out SafeAccessTokenHandle? impersonationToken)
    {
        impersonationToken = null;
        if (Advapi32.DuplicateTokenEx(
                tokenHandle.DangerousGetHandle(),
                Advapi32.TOKEN_IMPERSONATE | Advapi32.TOKEN_QUERY,
                nint.Zero,
                Advapi32.SecurityImpersonation,
                Advapi32.TokenImpersonation,
                out nint rawImpersonationToken) == 0
            || rawImpersonationToken == nint.Zero)
        {
            return false;
        }

        impersonationToken = new SafeAccessTokenHandle(rawImpersonationToken);
        return true;
    }

    private static bool IsCurrentProcessElevatedFailClosed()
    {
        if (Advapi32.OpenProcessToken(
                Kernel32.GetCurrentProcess(),
                Advapi32.TOKEN_QUERY,
                out nint rawSelfToken) == 0
            || rawSelfToken == nint.Zero)
        {
            return true;
        }

        using var selfToken = new SafeKernelHandle(rawSelfToken, ownsHandle: true);
        return !TryIsTokenElevated(selfToken, out bool isElevated) || isElevated;
    }

    private static unsafe bool TryIsTokenElevated(SafeKernelHandle tokenHandle, out bool isElevated)
    {
        isElevated = true;
        uint elevation = 0;
        if (Advapi32.GetTokenInformation(
                tokenHandle,
                Advapi32.TokenElevation,
                &elevation,
                sizeof(uint),
                out uint returned) == 0
            || returned < sizeof(uint))
        {
            return false;
        }

        isElevated = elevation != 0;
        return true;
    }

    private static unsafe bool TryGetLinkedToken(SafeKernelHandle tokenHandle, out SafeKernelHandle? linkedToken)
    {
        linkedToken = null;
        nint rawLinked = nint.Zero;
        if (Advapi32.GetTokenInformation(
                tokenHandle,
                Advapi32.TokenLinkedToken,
                &rawLinked,
                (uint)sizeof(nint),
                out uint returned) == 0
            || returned < (uint)sizeof(nint)
            || rawLinked == nint.Zero)
        {
            return false;
        }

        linkedToken = new SafeKernelHandle(rawLinked, ownsHandle: true);
        return true;
    }

    private static string? TryResolveUserProfileImagePath(string userSid)
    {
        try
        {
            using RegistryKey? profileKey = Registry.LocalMachine.OpenSubKey(
                $@"{ProfileListRegistryPath}\{userSid.Trim()}",
                writable: false);
            string? rawPath = profileKey?.GetValue("ProfileImagePath") as string;
            if (string.IsNullOrWhiteSpace(rawPath))
            {
                return null;
            }

            return Environment.ExpandEnvironmentVariables(rawPath.Trim());
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            return null;
        }
    }

    private static void RegisterUninstallEntry(string installDir)
    {
        string setupExe = Path.Combine(installDir, InstalledSetupFileName);
        int estimatedSizeKb = ComputeDirectorySizeKb(installDir);

        using RegistryKey key = Registry.LocalMachine.CreateSubKey(UninstallRegistryPath, writable: true);
        key.SetValue("DisplayName", ProductName, RegistryValueKind.String);
        key.SetValue("DisplayVersion", CurrentVersion, RegistryValueKind.String);
        key.SetValue("Publisher", PublisherName, RegistryValueKind.String);
        key.SetValue("InstallLocation", installDir, RegistryValueKind.String);
        key.SetValue("DisplayIcon", $"{setupExe},0", RegistryValueKind.String);
        key.SetValue("UninstallString", $"\"{setupExe}\" --uninstall", RegistryValueKind.String);
        key.SetValue("QuietUninstallString", $"\"{setupExe}\" --uninstall --silent", RegistryValueKind.String);
        key.SetValue("URLInfoAbout", ProjectUrl, RegistryValueKind.String);
        key.SetValue("HelpLink", HelpUrl, RegistryValueKind.String);
        key.SetValue("InstallDate", DateTime.Now.ToString("yyyyMMdd", CultureInfo.InvariantCulture), RegistryValueKind.String);
        key.SetValue("EstimatedSize", estimatedSizeKb, RegistryValueKind.DWord);
        key.SetValue("NoModify", 1, RegistryValueKind.DWord);
    }

    private static void UnregisterUninstallEntry()
    {
        Registry.LocalMachine.DeleteSubKeyTree(UninstallRegistryPath, throwOnMissingSubKey: false);
    }

    private static void RegisterAppPaths(string installDir) =>
        RegisterAppPaths(installDir, Registry.LocalMachine, AppPathsBasePath);

    internal static void RegisterAppPaths(
        string installDir,
        RegistryKey rootHive,
        string appPathsBasePath = AppPathsBasePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(installDir);
        ArgumentNullException.ThrowIfNull(rootHive);
        ArgumentException.ThrowIfNullOrWhiteSpace(appPathsBasePath);

        RegisterSingleAppPath(rootHive, appPathsBasePath, CliExecutableFileName, Path.Combine(installDir, CliExecutableFileName), installDir);
        RegisterSingleAppPath(rootHive, appPathsBasePath, "Sandvisor.App.exe", Path.Combine(installDir, "Sandvisor.App.exe"), installDir);
        rootHive.DeleteSubKeyTree($@"{appPathsBasePath}\{LegacyCliFileName}", throwOnMissingSubKey: false);
    }

    private static void RegisterSingleAppPath(
        RegistryKey rootHive,
        string appPathsBasePath,
        string executableName,
        string fullPath,
        string installDir)
    {
        using RegistryKey key = rootHive.CreateSubKey($@"{appPathsBasePath}\{executableName}", writable: true);
        key.SetValue(string.Empty, fullPath, RegistryValueKind.String);
        key.SetValue("Path", installDir, RegistryValueKind.String);
    }

    private static void UnregisterAppPaths() =>
        UnregisterAppPaths(Registry.LocalMachine, AppPathsBasePath);

    internal static void UnregisterAppPaths(
        RegistryKey rootHive,
        string appPathsBasePath = AppPathsBasePath)
    {
        ArgumentNullException.ThrowIfNull(rootHive);
        ArgumentException.ThrowIfNullOrWhiteSpace(appPathsBasePath);

        rootHive.DeleteSubKeyTree($@"{appPathsBasePath}\{CliExecutableFileName}", throwOnMissingSubKey: false);
        rootHive.DeleteSubKeyTree($@"{appPathsBasePath}\{LegacyCliFileName}", throwOnMissingSubKey: false);
        rootHive.DeleteSubKeyTree($@"{appPathsBasePath}\Sandvisor.App.exe", throwOnMissingSubKey: false);
    }

    private static void RegisterToastIdentity(string installDir)
    {
        string appExePath = Path.Combine(installDir, "Sandvisor.App.exe");
        string? iconPath = WindowsToastIdentity.ResolveToastIconPath(appExePath);
        WindowsToastIdentity.UnregisterLoadedUsers();
        WindowsToastIdentity.Register(appExePath, iconPath, Registry.LocalMachine);
    }

    private static void RegisterAutoStartRunEntry(string installDir, bool isExistingInstall, bool enableAutoStart)
    {
        bool enableOnFreshInstall = enableAutoStart && ModernContextMenuRegistrar.IsSupportedOnCurrentOs;
        RegistryKey? ownedUserHive = null;
        try
        {
            RegistryKey? targetUserHive = TryResolveTargetUserRegistryHive(out ownedUserHive);
            AutoStartRegistryHelper.MigrateOrConfigureForUser(
                installDirectory: installDir,
                isExistingInstall: isExistingInstall,
                enableAutoStartOnFreshInstall: enableOnFreshInstall,
                userRootHive: targetUserHive);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            SetupDiagnosticLog.Warning("Failed to update per-user sign-in auto-start registration.", ex);
        }
        finally
        {
            ownedUserHive?.Dispose();
        }
    }

    private static void SyncShellLanguagePreferenceFromState()
    {
        RegistryKey? ownedUserHive = null;
        try
        {
            RegistryKey? targetUserHive = TryResolveTargetUserRegistryHive(out ownedUserHive);
            if (targetUserHive is null)
            {
                return;
            }

            string? existingServiceBinaryPathName = ServiceControlManager.TryQueryExistingServiceConfig(
                out _,
                out string? binaryPathName)
                ? binaryPathName
                : null;
            string? customServiceRoot = ExtractDataRootFromServiceBinaryPath(existingServiceBinaryPathName);
            string stateDataRoot = TryNormalizeCandidateDataRoot(customServiceRoot, out string normalizedCustomRoot)
                ? normalizedCustomRoot
                : DefaultDataRoot;

            _ = SyncShellLanguagePreferenceFromState(targetUserHive, stateDataRoot);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            SetupDiagnosticLog.Warning("Failed to synchronize per-user Explorer context menu language preference.", ex);
        }
        finally
        {
            ownedUserHive?.Dispose();
        }
    }

    internal static bool SyncShellLanguagePreferenceFromState(
        RegistryKey? userRootHive,
        string stateDataRoot,
        string registryKeyPath = ShellLanguageRegistryHelper.RegistryPath,
        string? targetUserSid = null)
    {
        if (userRootHive is null || string.IsNullOrWhiteSpace(stateDataRoot))
        {
            return false;
        }

        string? effectiveSid = string.IsNullOrWhiteSpace(targetUserSid)
            ? ResolveTargetUserSidForState()
            : targetUserSid.Trim();
        string? uiLanguage = TryReadUiLanguageFromStateFile(stateDataRoot, effectiveSid);
        if (string.IsNullOrWhiteSpace(uiLanguage))
        {
            return false;
        }

        ShellLanguageRegistryHelper.WriteConfiguredLanguage(uiLanguage, userRootHive, registryKeyPath);
        return true;
    }

    private static void UnregisterAutoStartRunEntry()
    {
        _ = AutoStartRegistryHelper.TryRemoveLegacyMachineEntry();
        AutoStartRegistryHelper.RemoveFromCurrentAndLoadedUsers(includeCurrentUser: IsCurrentProcessStandardUser());
    }

    private static void UnregisterShellLanguagePreference()
    {
        ShellLanguageRegistryHelper.RemoveFromCurrentAndLoadedUsers(includeCurrentUser: IsCurrentProcessStandardUser());
    }

    private static bool IsCurrentProcessStandardUser()
    {
        try
        {
            return IsStandardUserSid(ProcessTokenHelper.GetCurrentUserSid());
        }
        catch (Exception ex) when (ex is Win32Exception or UnauthorizedAccessException or InvalidOperationException)
        {
            return false;
        }
    }

    private static RegistryKey? TryResolveTargetUserRegistryHive(out RegistryKey? ownedHive)
    {
        ownedHive = null;

        string? interactiveSid = TryGetInteractiveDesktopUserSid();
        if (IsStandardUserSid(interactiveSid))
        {
            try
            {
                ownedHive = Registry.Users.OpenSubKey(interactiveSid!.Trim(), writable: true);
                if (ownedHive is not null)
                {
                    return ownedHive;
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
            {
                // Fall back to HKCU below if the current process belongs to a standard user.
            }
        }

        try
        {
            if (IsStandardUserSid(ProcessTokenHelper.GetCurrentUserSid()))
            {
                return Registry.CurrentUser;
            }
        }
        catch (Exception ex) when (ex is Win32Exception or UnauthorizedAccessException or InvalidOperationException)
        {
        }

        return null;
    }

    private static void UpdateMachinePath(string installDir, string? previousInstallDir)
    {
        using RegistryKey? key = Registry.LocalMachine.OpenSubKey(MachineEnvironmentRegistryPath, writable: true);
        if (key is null)
        {
            return;
        }

        string currentPath = key.GetValue("Path", string.Empty, RegistryValueOptions.DoNotExpandEnvironmentNames) as string
            ?? string.Empty;

        string normalizedTarget = installDir.Trim().TrimEnd('\\', '/');
        if (normalizedTarget.IndexOfAny([';', '%', '"']) >= 0)
        {
            throw new ArgumentException("Install path cannot contain PATH delimiters or environment expansion characters.");
        }

        string? normalizedPrevious = string.IsNullOrWhiteSpace(previousInstallDir)
            ? null
            : previousInstallDir.Trim().TrimEnd('\\', '/');

        string[] segments = currentPath.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var updatedSegments = new List<string>(segments.Length + 1);
        bool targetPresent = false;
        bool changed = false;

        for (int i = 0; i < segments.Length; i++)
        {
            string trimmedSegment = segments[i].TrimEnd('\\', '/');
            if (normalizedPrevious is not null
                && !string.Equals(normalizedPrevious, normalizedTarget, StringComparison.OrdinalIgnoreCase)
                && string.Equals(trimmedSegment, normalizedPrevious, StringComparison.OrdinalIgnoreCase))
            {
                changed = true;
                continue;
            }

            if (string.Equals(trimmedSegment, normalizedTarget, StringComparison.OrdinalIgnoreCase))
            {
                targetPresent = true;
            }

            updatedSegments.Add(segments[i]);
        }

        if (!targetPresent)
        {
            updatedSegments.Add(normalizedTarget);
            changed = true;
        }

        if (!changed)
        {
            return;
        }

        key.SetValue("Path", string.Join(';', updatedSegments), RegistryValueKind.ExpandString);
        BroadcastEnvironmentChange();
    }

    private static void RemoveFromMachinePath(string installDir)
    {
        using RegistryKey? key = Registry.LocalMachine.OpenSubKey(MachineEnvironmentRegistryPath, writable: true);
        if (key is null)
        {
            return;
        }

        string currentPath = key.GetValue("Path", string.Empty, RegistryValueOptions.DoNotExpandEnvironmentNames) as string
            ?? string.Empty;

        string normalizedTarget = installDir.Trim().TrimEnd('\\', '/');
        string[] segments = currentPath.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var kept = new List<string>(segments.Length);
        bool removed = false;

        for (int i = 0; i < segments.Length; i++)
        {
            if (string.Equals(segments[i].TrimEnd('\\', '/'), normalizedTarget, StringComparison.OrdinalIgnoreCase))
            {
                removed = true;
                continue;
            }

            kept.Add(segments[i]);
        }

        if (!removed)
        {
            return;
        }

        key.SetValue("Path", string.Join(';', kept), RegistryValueKind.ExpandString);
        BroadcastEnvironmentChange();
    }

    private static void BroadcastEnvironmentChange()
    {
        _ = User32.SendMessageTimeoutW(
            User32.HWND_BROADCAST,
            User32.WM_SETTINGCHANGE,
            0,
            "Environment",
            User32.SMTO_ABORTIFHUNG,
            3000,
            out _);
    }

    private static async Task RemoveModernContextMenuAllUsersBestEffortAsync(
        string installDir,
        CancellationToken cancellationToken)
    {
        await RunContextMenuCommandAsync(installDir, install: false, cancellationToken).ConfigureAwait(false);
        (bool allUsersRemoved, string? allUsersError) = await Task.Run(
            static () => new ModernContextMenuRegistrar().Uninstall(allUsers: true),
            cancellationToken).ConfigureAwait(false);
        if (!allUsersRemoved)
        {
            SetupDiagnosticLog.Warning(
                $"Machine-wide removal of {ModernContextMenuRegistrar.PackageName} sparse package reported an error: {allUsersError ?? "unknown error"}.");
        }
    }

    internal static string? ResolveContextMenuCliPath(string installDir, bool install)
    {
        string canonicalCli = Path.Combine(installDir, CliExecutableFileName);
        if (File.Exists(canonicalCli))
        {
            return canonicalCli;
        }

        // Cross-release uninstall migration boundary: allow vNext Setup to run uninstall-menu
        // cleanly against an existing v1.x installation that only has sandvisor-cli.exe.
        if (!install)
        {
            string legacyCli = Path.Combine(installDir, LegacyCliFileName);
            if (File.Exists(legacyCli))
            {
                return legacyCli;
            }
        }

        return null;
    }

    private static async Task RunContextMenuCommandAsync(
        string installDir,
        bool install,
        CancellationToken cancellationToken)
    {
        string? cliExe = ResolveContextMenuCliPath(installDir, install);
        if (cliExe is null)
        {
            return;
        }

        string formattedArguments = install ? "install-menu" : "uninstall-menu";
        TimeSpan timeout = TimeSpan.FromSeconds(35);

        // Launch strictly de-elevated under the interactive desktop shell token so per-user
        // sparse package registration and HKCU cleanup target the active desktop user and never
        // execute elevated as an OTS admin.
        if (TryLaunchDeElevatedProcess(
                cliExe,
                formattedArguments,
                installDir,
                hideWindow: true,
                out ProcessWaitHandle? deElevatedProcess,
                out string? failureReason))
        {
            using (deElevatedProcess)
            {
                if (deElevatedProcess is not null)
                {
                    await WaitForProcessHandleAsync(deElevatedProcess, timeout, cancellationToken)
                        .ConfigureAwait(false);
                }
            }

            return;
        }

        SetupDiagnosticLog.Warning(
            $"Skipping context menu {(install ? "registration" : "removal")} via '{cliExe}' because de-elevation via the interactive desktop shell token failed ({failureReason}). Refusing to run elevated.");
    }

    private static async Task WaitForProcessHandleAsync(
        WaitHandle waitHandle,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        RegisteredWaitHandle? registration = null;
        CancellationTokenRegistration cancellationRegistration = default;

        try
        {
            registration = ThreadPool.RegisterWaitForSingleObject(
                waitHandle,
                static (state, timedOut) =>
                {
                    var completionSource = (TaskCompletionSource<bool>)state!;
                    completionSource.TrySetResult(!timedOut);
                },
                tcs,
                timeout,
                executeOnlyOnce: true);

            cancellationRegistration = cancellationToken.Register(
                static state => ((TaskCompletionSource<bool>)state!).TrySetCanceled(),
                tcs);

            _ = await tcs.Task.ConfigureAwait(false);
        }
        finally
        {
            await cancellationRegistration.DisposeAsync().ConfigureAwait(false);
            registration?.Unregister(waitObject: null);
        }
    }

    private static unsafe string? TryExtractUserSidFromToken(SafeKernelHandle tokenHandle)
    {
        if (tokenHandle.IsInvalid)
        {
            return null;
        }

        int sizeResult = Advapi32.GetTokenInformation(
            tokenHandle,
            Advapi32.TokenUser,
            tokenInformation: null,
            tokenInformationLength: 0,
            out uint requiredLength);

        if (sizeResult == 0)
        {
            int sizeError = Marshal.GetLastPInvokeError();
            if (sizeError != Advapi32.ERROR_INSUFFICIENT_BUFFER || requiredLength == 0)
            {
                return null;
            }
        }

        if (requiredLength < (uint)sizeof(Advapi32.TOKEN_USER))
        {
            return null;
        }

        byte[] buffer = new byte[requiredLength];
        fixed (byte* bufferPtr = buffer)
        {
            if (Advapi32.GetTokenInformation(
                    tokenHandle,
                    Advapi32.TokenUser,
                    bufferPtr,
                    requiredLength,
                    out uint returnedLength) == 0
                || returnedLength < (uint)sizeof(Advapi32.TOKEN_USER))
            {
                return null;
            }

            Advapi32.TOKEN_USER* tokenUser = (Advapi32.TOKEN_USER*)bufferPtr;
            nint sidPointer = tokenUser->User.Sid;
            if (sidPointer == nint.Zero)
            {
                return null;
            }

            if (Advapi32.ConvertSidToStringSidW(sidPointer, out nint stringSidPtr) == 0
                || stringSidPtr == nint.Zero)
            {
                return null;
            }

            try
            {
                return Marshal.PtrToStringUni(stringSidPtr);
            }
            finally
            {
                _ = Kernel32.LocalFree(stringSidPtr);
            }
        }
    }

    private static bool IsStandardUserSid(string? sid)
    {
        if (string.IsNullOrWhiteSpace(sid))
        {
            return false;
        }

        try
        {
            var identifier = new SecurityIdentifier(sid.Trim());
            return !identifier.IsWellKnown(WellKnownSidType.LocalSystemSid)
                && !identifier.IsWellKnown(WellKnownSidType.LocalServiceSid)
                && !identifier.IsWellKnown(WellKnownSidType.NetworkServiceSid)
                && !identifier.IsWellKnown(WellKnownSidType.AnonymousSid);
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static unsafe void TryEnableCurrentProcessPrivilege(string privilegeName)
    {
        if (Advapi32.OpenProcessToken(
                Kernel32.GetCurrentProcess(),
                Advapi32.TOKEN_ADJUST_PRIVILEGES | Advapi32.TOKEN_QUERY,
                out nint rawCurrentToken) == 0)
        {
            return;
        }

        using var currentToken = new SafeKernelHandle(rawCurrentToken, ownsHandle: true);

        if (Advapi32.LookupPrivilegeValueW(null, privilegeName, out Advapi32.LUID luid) == 0)
        {
            return;
        }

        var privileges = new Advapi32.TOKEN_PRIVILEGES
        {
            PrivilegeCount = 1,
            Privilege = new Advapi32.LUID_AND_ATTRIBUTES
            {
                Luid = luid,
                Attributes = Advapi32.SE_PRIVILEGE_ENABLED,
            },
        };

        _ = Advapi32.AdjustTokenPrivileges(
            currentToken.DangerousGetHandle(),
            disableAllPrivileges: 0,
            &privileges,
            bufferLength: 0,
            previousState: null,
            returnLength: null);
    }
}
