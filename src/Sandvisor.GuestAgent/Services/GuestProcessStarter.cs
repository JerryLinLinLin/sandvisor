using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Shell;

namespace Sandvisor.GuestAgent.Services;

internal sealed class GuestProcessLaunchResult : IDisposable
{
    public GuestProcessLaunchResult(
        int processId,
        bool requiresElevatedAttach = false,
        SafeKernelHandle? elevatedProcessHandle = null)
    {
        ProcessId = processId;
        RequiresElevatedAttach = requiresElevatedAttach;
        ElevatedProcessHandle = elevatedProcessHandle;
    }

    public int ProcessId { get; }

    public bool RequiresElevatedAttach { get; }

    public SafeKernelHandle? ElevatedProcessHandle { get; }

    public void Dispose()
    {
        ElevatedProcessHandle?.Dispose();
    }
}

internal static class GuestProcessStarter
{
    private const int SwShowNormal = 1;
    private const uint SeeMaskNoCloseProcess = 0x00000040u;
    private const uint SeeMaskFlagNoUi = 0x00000400u;
    private const int ErrorAccessDenied = 5;
    private const int ErrorInvalidHandle = 6;
    private const int ErrorInvalidParameter = 87;
    private const int ErrorElevationRequired = 740;

    internal static string ResolveSystemShellHostPath(string extension)
    {
        string normalizedExtension = extension.Trim();
        if (normalizedExtension.Equals(".bat", StringComparison.OrdinalIgnoreCase)
            || normalizedExtension.Equals(".cmd", StringComparison.OrdinalIgnoreCase))
        {
            return Path.Combine(Environment.SystemDirectory, "cmd.exe");
        }

        if (normalizedExtension.Equals(".msi", StringComparison.OrdinalIgnoreCase))
        {
            return Path.Combine(Environment.SystemDirectory, "msiexec.exe");
        }

        if (normalizedExtension.Equals(".ps1", StringComparison.OrdinalIgnoreCase))
        {
            return Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        }

        throw new ArgumentOutOfRangeException(
            nameof(extension),
            extension,
            $"No system shell host mapping exists for extension '{extension}'.");
    }

    private static string ResolveExplorerExecutablePath()
    {
        string windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        return string.IsNullOrWhiteSpace(windowsDir)
            ? @"C:\Windows\explorer.exe"
            : Path.Combine(windowsDir, "explorer.exe");
    }

    public static int? TryFindInteractiveExplorerProcessId()
    {
        int currentSessionId;
        using (Process currentProcess = Process.GetCurrentProcess())
        {
            currentSessionId = currentProcess.SessionId;
        }

        Process[] candidates = Process.GetProcessesByName("explorer");
        int? selectedPid = null;
        try
        {
            for (int i = 0; i < candidates.Length; i++)
            {
                Process candidate = candidates[i];
                try
                {
                    if (candidate.SessionId == currentSessionId && candidate.Id > 0 && !candidate.HasExited)
                    {
                        selectedPid ??= candidate.Id;
                    }
                }
                catch (InvalidOperationException)
                {
                    // Process exited during enumeration.
                }
                catch (Win32Exception)
                {
                    // Process handle inaccessible.
                }
            }
        }
        finally
        {
            for (int i = 0; i < candidates.Length; i++)
            {
                candidates[i].Dispose();
            }
        }

        return selectedPid;
    }

    public static unsafe int LaunchAndTrackWithExplorerParent(
        ProcessTreeJobTracker? tracker,
        string fileName,
        string? arguments = null,
        string? workingDirectory = null,
        bool spoofExplorerParent = true,
        Action<int>? onProcessCreatedSuspended = null,
        bool createNoWindow = false,
        Action<int, nint, nint>? onProcessCreatedSuspendedWithHandles = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fileName);

        if (!spoofExplorerParent || IsExplorerExecutable(fileName))
        {
            return LaunchAndTrackDirect(
                tracker,
                fileName,
                arguments,
                workingDirectory,
                onProcessCreatedSuspended,
                createNoWindow,
                onProcessCreatedSuspendedWithHandles);
        }

        int? explorerPid = TryFindInteractiveExplorerProcessId();
        if (explorerPid is not int parentPid || parentPid <= 0)
        {
            return LaunchAndTrackDirect(
                tracker,
                fileName,
                arguments,
                workingDirectory,
                onProcessCreatedSuspended,
                createNoWindow,
                onProcessCreatedSuspendedWithHandles);
        }

        bool fallbackToDirectLaunch = false;
        using (SafeKernelHandle explorerHandle = GuestSystemNative.OpenProcess(
            GuestSystemNative.ProcessCreateProcess,
            inheritHandle: false,
            (uint)parentPid))
        {
            if (explorerHandle.IsInvalid)
            {
                fallbackToDirectLaunch = true;
            }
            else
            {
                nuint attributeListSize = 0;
                _ = GuestSystemNative.InitializeProcThreadAttributeList(
                    nint.Zero,
                    attributeCount: 1,
                    flags: 0,
                    ref attributeListSize);

                if (attributeListSize == 0)
                {
                    fallbackToDirectLaunch = true;
                }
                else
                {
                    nint attributeList = (nint)NativeMemory.AllocZeroed(attributeListSize);
                    bool attributeListInitialized = false;
                    bool refAdded = false;

                    try
                    {
                        if (!GuestSystemNative.InitializeProcThreadAttributeList(
                                attributeList,
                                attributeCount: 1,
                                flags: 0,
                                ref attributeListSize))
                        {
                            fallbackToDirectLaunch = true;
                        }
                        else
                        {
                            attributeListInitialized = true;
                            explorerHandle.DangerousAddRef(ref refAdded);
                            nint parentHandleValue = explorerHandle.DangerousGetHandle();

                            if (!GuestSystemNative.UpdateProcThreadAttribute(
                                    attributeList,
                                    flags: 0,
                                    GuestSystemNative.ProcThreadAttributeParentProcess,
                                    &parentHandleValue,
                                    (nuint)sizeof(nint),
                                    previousValue: null,
                                    returnSize: null))
                            {
                                fallbackToDirectLaunch = true;
                            }
                            else
                            {
                                string commandLine = BuildCommandLine(fileName, arguments);
                                char[] commandLineBuffer = new char[commandLine.Length + 1];
                                commandLine.CopyTo(commandLineBuffer);

                                string? resolvedWorkingDirectory = string.IsNullOrWhiteSpace(workingDirectory)
                                    ? null
                                    : workingDirectory;

                                GuestSystemNative.StartupInfoExW startupInfoEx = default;
                                startupInfoEx.StartupInfo.Cb = (uint)sizeof(GuestSystemNative.StartupInfoExW);
                                if (createNoWindow)
                                {
                                    // On Windows 11 with Windows Terminal as the default terminal host,
                                    // STARTF_USESHOWWINDOW + SW_HIDE is required alongside CREATE_NO_WINDOW
                                    // when PROC_THREAD_ATTRIBUTE_PARENT_PROCESS spoofs explorer.exe.
                                    startupInfoEx.StartupInfo.Flags = GuestSystemNative.StartfUseShowWindow;
                                    startupInfoEx.StartupInfo.ShowWindow = GuestSystemNative.SwHide;
                                }

                                startupInfoEx.AttributeList = attributeList;

                                GuestSystemNative.ProcessInformation processInfo;
                                bool created;
                                int createError = 0;

                                fixed (char* commandLinePtr = commandLineBuffer)
                                {
                                    created = GuestSystemNative.CreateProcessExW(
                                        applicationName: null,
                                        commandLine: commandLinePtr,
                                        processAttributes: nint.Zero,
                                        threadAttributes: nint.Zero,
                                        inheritHandles: false,
                                        creationFlags: GuestSystemNative.CreateSuspended
                                            | (createNoWindow ? GuestSystemNative.CreateNoWindow : GuestSystemNative.CreateNewConsole)
                                            | GuestSystemNative.ExtendedStartupInfoPresent,
                                        environment: nint.Zero,
                                        currentDirectory: resolvedWorkingDirectory,
                                        ref startupInfoEx,
                                        out processInfo);

                                    if (!created)
                                    {
                                        createError = Marshal.GetLastPInvokeError();
                                    }
                                }

                                if (!created)
                                {
                                    if (createError is ErrorAccessDenied or ErrorInvalidHandle)
                                    {
                                        fallbackToDirectLaunch = true;
                                    }
                                    else
                                    {
                                        throw new Win32Exception(
                                            createError,
                                            $"CreateProcessW failed for '{fileName}' with Win32 error {createError}.");
                                    }
                                }
                                else
                                {
                                    using var processHandle = new SafeKernelHandle(processInfo.ProcessHandle, ownsHandle: true);
                                    using var threadHandle = new SafeKernelHandle(processInfo.ThreadHandle, ownsHandle: true);

                                    bool resumed = false;
                                    try
                                    {
                                        int createdPid = checked((int)processInfo.ProcessId);
                                        tracker?.AssignProcess(createdPid);
                                        onProcessCreatedSuspended?.Invoke(createdPid);
                                        if (onProcessCreatedSuspendedWithHandles is not null)
                                        {
                                            InvokeSuspendedHandleCallbackFailOpen(
                                                onProcessCreatedSuspendedWithHandles,
                                                createdPid,
                                                processHandle,
                                                threadHandle);
                                        }

                                        if (GuestSystemNative.ResumeThread(threadHandle) == uint.MaxValue)
                                        {
                                            int resumeError = Marshal.GetLastPInvokeError();
                                            throw new Win32Exception(
                                                resumeError,
                                                $"ResumeThread failed for launched PID {processInfo.ProcessId} with Win32 error {resumeError}.");
                                        }

                                        resumed = true;
                                        return createdPid;
                                    }
                                    finally
                                    {
                                        if (!resumed)
                                        {
                                            _ = GuestSystemNative.TerminateProcess(processHandle, 1);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    finally
                    {
                        if (attributeListInitialized)
                        {
                            GuestSystemNative.DeleteProcThreadAttributeList(attributeList);
                        }

                        if (attributeList != nint.Zero)
                        {
                            NativeMemory.Free((void*)attributeList);
                        }

                        if (refAdded)
                        {
                            explorerHandle.DangerousRelease();
                        }
                    }
                }
            }
        }

        return fallbackToDirectLaunch
            ? LaunchAndTrackDirect(
                tracker,
                fileName,
                arguments,
                workingDirectory,
                onProcessCreatedSuspended,
                createNoWindow,
                onProcessCreatedSuspendedWithHandles)
            : throw new InvalidOperationException($"Unexpected process launch state for '{fileName}'.");
    }

    public static GuestProcessLaunchResult LaunchTarget(
        ProcessTreeJobTracker? tracker,
        string? executablePath,
        string? filePath,
        string? workingDirectory,
        string? arguments,
        bool forceSeparateExplorer,
        Action<int>? onProcessCreatedSuspended = null,
        bool createNoWindow = false,
        bool spoofExplorerParent = true,
        bool allowInteractiveUacPrompt = true,
        Action<int, nint, nint>? onProcessCreatedSuspendedWithHandles = null)
    {
        bool hasExecutable = !string.IsNullOrWhiteSpace(executablePath);
        bool hasFile = !string.IsNullOrWhiteSpace(filePath);
        if (!hasExecutable && !hasFile)
        {
            throw new ArgumentException("Either executablePath or filePath must be provided.");
        }

        string targetPath = hasExecutable ? executablePath!.Trim() : filePath!.Trim();
        string? resolvedWorkingDirectory = ResolveWorkingDirectory(workingDirectory, targetPath);

        if (hasExecutable)
        {
            string? effectiveArgs = arguments;
            if (forceSeparateExplorer && IsExplorerExecutable(targetPath))
            {
                effectiveArgs = BuildSeparateExplorerArguments(arguments, resolvedWorkingDirectory);
            }

            return LaunchExecutableWithElevationFallback(
                tracker,
                targetPath,
                effectiveArgs,
                resolvedWorkingDirectory,
                onProcessCreatedSuspended,
                createNoWindow,
                spoofExplorerParent,
                allowInteractiveUacPrompt,
                onProcessCreatedSuspendedWithHandles);
        }

        return LaunchOrShellOpenFile(
            tracker,
            targetPath,
            arguments,
            resolvedWorkingDirectory,
            forceSeparateExplorer,
            onProcessCreatedSuspended,
            createNoWindow,
            spoofExplorerParent,
            allowInteractiveUacPrompt,
            onProcessCreatedSuspendedWithHandles);
    }

    public static string? ResolveWorkingDirectory(string? explicitWorkingDirectory, string targetPath)
    {
        if (!string.IsNullOrWhiteSpace(explicitWorkingDirectory))
        {
            return explicitWorkingDirectory.Trim();
        }

        if (Directory.Exists(targetPath))
        {
            return targetPath;
        }

        if (Path.IsPathRooted(targetPath))
        {
            string? directory = Path.GetDirectoryName(targetPath);
            if (!string.IsNullOrEmpty(directory) && Directory.Exists(directory))
            {
                return directory;
            }
        }

        return null;
    }

    public static bool IsExplorerExecutable(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        string trimmed = path.Trim().Trim('"');
        string fileName = Path.GetFileName(trimmed);
        return string.Equals(fileName, "explorer.exe", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "explorer", StringComparison.OrdinalIgnoreCase);
    }

    public static string BuildSeparateExplorerArguments(string? rawArguments, string? workingDirectory)
    {
        if (!string.IsNullOrWhiteSpace(rawArguments))
        {
            string trimmed = rawArguments.Trim();
            if (trimmed.Contains("/separate", StringComparison.OrdinalIgnoreCase))
            {
                return trimmed;
            }

            return $"/separate,{trimmed}";
        }

        if (!string.IsNullOrWhiteSpace(workingDirectory) && Directory.Exists(workingDirectory))
        {
            return $"/separate,\"{workingDirectory}\"";
        }

        return "/separate";
    }

    internal static bool TryBuildCommandArgumentsFromAssocTemplate(
        string commandTemplate,
        string executablePath,
        string filePath,
        string? extraArguments,
        out string resolvedArguments)
    {
        resolvedArguments = string.Empty;
        if (string.IsNullOrWhiteSpace(commandTemplate)
            || string.IsNullOrWhiteSpace(executablePath)
            || string.IsNullOrWhiteSpace(filePath))
        {
            return false;
        }

        // Expand environment variables strictly on the registry command template BEFORE
        // substituting filePath so literal '%' characters in filenames are never expanded.
        string expandedTemplate = Environment.ExpandEnvironmentVariables(commandTemplate.Trim()).Trim();
        string normalizedExe = executablePath.Trim().Trim('"');
        string exeFileName = Path.GetFileName(normalizedExe);
        string exeNameWithoutExt = Path.GetFileNameWithoutExtension(normalizedExe);

        string remainder;
        if (expandedTemplate.StartsWith('"'))
        {
            int closingQuote = expandedTemplate.IndexOf('"', 1);
            if (closingQuote <= 1)
            {
                return false;
            }

            string templateExe = expandedTemplate[1..closingQuote].Trim();
            if (!TemplateMatchesExecutable(templateExe, normalizedExe, exeFileName, exeNameWithoutExt))
            {
                return false;
            }

            remainder = expandedTemplate[(closingQuote + 1)..].Trim();
        }
        else if (expandedTemplate.StartsWith(normalizedExe, StringComparison.OrdinalIgnoreCase)
            && (expandedTemplate.Length == normalizedExe.Length
                || char.IsWhiteSpace(expandedTemplate[normalizedExe.Length])))
        {
            // Handles unquoted paths containing spaces (e.g. C:\Program Files\Sublime Text\sublime_text.exe "%1").
            remainder = expandedTemplate[normalizedExe.Length..].Trim();
        }
        else
        {
            int firstSpace = expandedTemplate.IndexOfAny([' ', '\t']);
            string firstToken = firstSpace > 0 ? expandedTemplate[..firstSpace] : expandedTemplate;
            if (!TemplateMatchesExecutable(firstToken, normalizedExe, exeFileName, exeNameWithoutExt))
            {
                return false;
            }

            remainder = firstSpace > 0 ? expandedTemplate[(firstSpace + 1)..].Trim() : string.Empty;
        }

        if (string.IsNullOrEmpty(remainder))
        {
            return false;
        }

        var builder = new StringBuilder(remainder.Length + filePath.Length + 16);
        bool inQuotes = false;
        bool substitutedFile = false;
        bool substitutedExtra = false;
        bool isSingleArgumentMode = false;

        for (int i = 0; i < remainder.Length; i++)
        {
            char ch = remainder[i];
            if (ch == '"')
            {
                inQuotes = !inQuotes;
                builder.Append(ch);
                continue;
            }

            if (ch == '%' && i + 1 < remainder.Length)
            {
                char next = remainder[i + 1];
                if (next is '1' or 'L' or 'l')
                {
                    substitutedFile = true;
                    bool trailingSingleArg = !inQuotes
                        && i + 2 == remainder.Length
                        && EndsWithSingleArgumentFlag(builder);
                    if (trailingSingleArg)
                    {
                        isSingleArgumentMode = true;
                        builder.Append(filePath);
                    }
                    else if (inQuotes)
                    {
                        builder.Append(filePath);
                    }
                    else
                    {
                        builder.Append('"');
                        builder.Append(filePath);
                        builder.Append('"');
                    }

                    i++;
                    continue;
                }

                if (next == '*')
                {
                    substitutedExtra = true;
                    if (!string.IsNullOrWhiteSpace(extraArguments))
                    {
                        builder.Append(extraArguments.Trim());
                    }

                    i++;
                    continue;
                }

                if (next == '%')
                {
                    builder.Append('%');
                    i++;
                    continue;
                }

                // Unsupported shell placeholders (%I, %D, %H, %S, %W, %V, %u, %2..%9, etc.):
                // bail out cleanly so ShellExecuteExW performs full shell substitution.
                if (char.IsAsciiLetterOrDigit(next))
                {
                    return false;
                }
            }

            builder.Append(ch);
        }

        if (!substitutedFile || inQuotes)
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(extraArguments) && !substitutedExtra && !isSingleArgumentMode)
        {
            if (builder.Length > 0 && !char.IsWhiteSpace(builder[^1]))
            {
                builder.Append(' ');
            }

            builder.Append(extraArguments.Trim());
        }

        resolvedArguments = builder.ToString().Trim();
        return !string.IsNullOrEmpty(resolvedArguments);
    }

    private static bool TemplateMatchesExecutable(
        string candidateToken,
        string normalizedExe,
        string exeFileName,
        string exeNameWithoutExt)
    {
        if (string.IsNullOrWhiteSpace(candidateToken))
        {
            return false;
        }

        string trimmed = candidateToken.Trim().Trim('"');
        if (string.Equals(trimmed, normalizedExe, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string candidateFileName = Path.GetFileName(trimmed);
        return string.Equals(candidateFileName, exeFileName, StringComparison.OrdinalIgnoreCase)
            || string.Equals(candidateFileName, exeNameWithoutExt, StringComparison.OrdinalIgnoreCase);
    }

    private static bool EndsWithSingleArgumentFlag(StringBuilder builder)
    {
        const string Flag = "--single-argument";
        int end = builder.Length;
        while (end > 0 && char.IsWhiteSpace(builder[end - 1]))
        {
            end--;
        }

        if (end == builder.Length || end < Flag.Length)
        {
            return false;
        }

        int start = end - Flag.Length;
        if (start > 0 && !char.IsWhiteSpace(builder[start - 1]))
        {
            return false;
        }

        for (int i = 0; i < Flag.Length; i++)
        {
            if (char.ToLowerInvariant(builder[start + i]) != Flag[i])
            {
                return false;
            }
        }

        return true;
    }

    private static string BuildCommandLine(string fileName, string? arguments)
    {
        string trimmedExecutable = fileName.Trim();
        string quotedExecutable = trimmedExecutable.StartsWith('"') && trimmedExecutable.EndsWith('"')
            ? trimmedExecutable
            : $"\"{trimmedExecutable}\"";

        return string.IsNullOrWhiteSpace(arguments)
            ? quotedExecutable
            : $"{quotedExecutable} {arguments}";
    }

    private static unsafe int LaunchAndTrackDirect(
        ProcessTreeJobTracker? tracker,
        string fileName,
        string? arguments,
        string? workingDirectory,
        Action<int>? onProcessCreatedSuspended,
        bool createNoWindow,
        Action<int, nint, nint>? onProcessCreatedSuspendedWithHandles = null)
    {
        if (tracker is not null
            && onProcessCreatedSuspended is null
            && onProcessCreatedSuspendedWithHandles is null)
        {
            return tracker.LaunchAndTrackProcess(fileName, arguments, workingDirectory, createNoWindow);
        }

        string commandLine = BuildCommandLine(fileName, arguments);
        char[] commandLineBuffer = new char[commandLine.Length + 1];
        commandLine.CopyTo(commandLineBuffer);

        string? resolvedWorkingDirectory = string.IsNullOrWhiteSpace(workingDirectory)
            ? null
            : workingDirectory;

        GuestSystemNative.StartupInfoW startupInfo = default;
        startupInfo.Cb = (uint)sizeof(GuestSystemNative.StartupInfoW);
        if (createNoWindow)
        {
            startupInfo.Flags = GuestSystemNative.StartfUseShowWindow;
            startupInfo.ShowWindow = GuestSystemNative.SwHide;
        }

        uint creationFlags = GuestSystemNative.CreateSuspended
            | (createNoWindow ? GuestSystemNative.CreateNoWindow : 0u);

        GuestSystemNative.ProcessInformation processInfo;
        fixed (char* commandLinePtr = commandLineBuffer)
        {
            if (!GuestSystemNative.CreateProcessW(
                    applicationName: null,
                    commandLine: commandLinePtr,
                    processAttributes: nint.Zero,
                    threadAttributes: nint.Zero,
                    inheritHandles: false,
                    creationFlags: creationFlags,
                    environment: nint.Zero,
                    currentDirectory: resolvedWorkingDirectory,
                    ref startupInfo,
                    out processInfo))
            {
                int error = Marshal.GetLastPInvokeError();
                throw new Win32Exception(
                    error,
                    $"CreateProcessW failed for '{fileName}' with Win32 error {error}.");
            }
        }

        using var processHandle = new SafeKernelHandle(processInfo.ProcessHandle, ownsHandle: true);
        using var threadHandle = new SafeKernelHandle(processInfo.ThreadHandle, ownsHandle: true);

        bool resumed = false;
        try
        {
            int createdPid = checked((int)processInfo.ProcessId);
            tracker?.AssignProcess(createdPid);
            onProcessCreatedSuspended?.Invoke(createdPid);
            if (onProcessCreatedSuspendedWithHandles is not null)
            {
                InvokeSuspendedHandleCallbackFailOpen(
                    onProcessCreatedSuspendedWithHandles,
                    createdPid,
                    processHandle,
                    threadHandle);
            }

            if (GuestSystemNative.ResumeThread(threadHandle) == uint.MaxValue)
            {
                int resumeError = Marshal.GetLastPInvokeError();
                throw new Win32Exception(
                    resumeError,
                    $"ResumeThread failed for launched PID {processInfo.ProcessId} with Win32 error {resumeError}.");
            }

            resumed = true;
            return createdPid;
        }
        finally
        {
            if (!resumed)
            {
                _ = GuestSystemNative.TerminateProcess(processHandle, 1);
            }
        }
    }

    private static void InvokeSuspendedHandleCallbackFailOpen(
        Action<int, nint, nint> callback,
        int createdPid,
        SafeKernelHandle processHandle,
        SafeKernelHandle threadHandle)
    {
        bool procRef = false;
        bool threadRef = false;
        try
        {
            processHandle.DangerousAddRef(ref procRef);
            threadHandle.DangerousAddRef(ref threadRef);
            callback(createdPid, processHandle.DangerousGetHandle(), threadHandle.DangerousGetHandle());
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Fail-Open: suspended-window hook/attachment errors MUST NEVER fail process launch.
        }
        finally
        {
            if (threadRef)
            {
                threadHandle.DangerousRelease();
            }

            if (procRef)
            {
                processHandle.DangerousRelease();
            }
        }
    }

    private static GuestProcessLaunchResult LaunchExecutableWithElevationFallback(
        ProcessTreeJobTracker? tracker,
        string executablePath,
        string? arguments,
        string? workingDirectory,
        Action<int>? onProcessCreatedSuspended,
        bool createNoWindow,
        bool spoofExplorerParent,
        bool allowInteractiveUacPrompt,
        Action<int, nint, nint>? onProcessCreatedSuspendedWithHandles = null)
    {
        try
        {
            int pid = LaunchAndTrackWithExplorerParent(
                tracker,
                executablePath,
                arguments,
                workingDirectory,
                spoofExplorerParent: spoofExplorerParent,
                onProcessCreatedSuspended: onProcessCreatedSuspended,
                createNoWindow: createNoWindow,
                onProcessCreatedSuspendedWithHandles: onProcessCreatedSuspendedWithHandles);
            return new GuestProcessLaunchResult(pid);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorElevationRequired && allowInteractiveUacPrompt)
        {
            // Installers requesting UAC elevation cannot be started via CreateProcessW directly;
            // invoke ShellExecuteExW with verb "runas" and without SEE_MASK_FLAG_NO_UI so UAC
            // succeeds cleanly inside the interactive RAIL session.
            return ShellOpenAndAssignToTracker(
                tracker,
                executablePath,
                arguments,
                workingDirectory,
                requireElevation: true);
        }
    }

    private static GuestProcessLaunchResult LaunchOrShellOpenFile(
        ProcessTreeJobTracker? tracker,
        string filePath,
        string? arguments,
        string? workingDirectory,
        bool forceSeparateExplorer,
        Action<int>? onProcessCreatedSuspended,
        bool createNoWindow,
        bool spoofExplorerParent,
        bool allowInteractiveUacPrompt,
        Action<int, nint, nint>? onProcessCreatedSuspendedWithHandles = null)
    {
        if (filePath.StartsWith(@"shell:AppsFolder\", StringComparison.OrdinalIgnoreCase))
        {
            return ShellOpenAndAssignToTracker(
                tracker,
                filePath,
                arguments,
                workingDirectory,
                requireElevation: false);
        }

        if (Directory.Exists(filePath))
        {
            string trimmedDir = Path.TrimEndingDirectorySeparator(filePath);
            string escapedDir = trimmedDir.EndsWith('\\') ? $"{trimmedDir}\\" : trimmedDir;
            string explorerArgs = forceSeparateExplorer
                ? $"/separate,\"{escapedDir}\""
                : $"\"{escapedDir}\"";
            string? effectiveExplorerWorkingDir = string.Equals(
                    workingDirectory,
                    filePath,
                    StringComparison.OrdinalIgnoreCase)
                ? null
                : workingDirectory;

            return new GuestProcessLaunchResult(
                LaunchAndTrackWithExplorerParent(
                    tracker,
                    ResolveExplorerExecutablePath(),
                    explorerArgs,
                    effectiveExplorerWorkingDir,
                    spoofExplorerParent: false,
                    onProcessCreatedSuspended: onProcessCreatedSuspended,
                    createNoWindow: createNoWindow,
                    onProcessCreatedSuspendedWithHandles: onProcessCreatedSuspendedWithHandles));
        }

        string extension = Path.GetExtension(filePath);
        if (extension.Equals(".lnk", StringComparison.OrdinalIgnoreCase)
            && File.Exists(filePath)
            && ShellShortcutWriter.TryReadShortcut(filePath, out ShellShortcutInfo? shortcutInfo)
            && shortcutInfo is not null
            && !string.IsNullOrWhiteSpace(shortcutInfo.TargetPath))
        {
            string expandedTarget = Environment.ExpandEnvironmentVariables(shortcutInfo.TargetPath);
            if (expandedTarget.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                && File.Exists(expandedTarget))
            {
                string? mergedArgs = string.IsNullOrWhiteSpace(shortcutInfo.Arguments)
                    ? arguments
                    : string.IsNullOrWhiteSpace(arguments)
                        ? shortcutInfo.Arguments
                        : $"{shortcutInfo.Arguments} {arguments}";
                string? effectiveWorkDir = !string.IsNullOrWhiteSpace(workingDirectory)
                    ? workingDirectory
                    : !string.IsNullOrWhiteSpace(shortcutInfo.WorkingDirectory)
                        ? Environment.ExpandEnvironmentVariables(shortcutInfo.WorkingDirectory)
                        : Path.GetDirectoryName(expandedTarget);
                return LaunchExecutableWithElevationFallback(
                    tracker,
                    expandedTarget,
                    mergedArgs,
                    effectiveWorkDir,
                    onProcessCreatedSuspended,
                    createNoWindow,
                    spoofExplorerParent,
                    allowInteractiveUacPrompt,
                    onProcessCreatedSuspendedWithHandles);
            }
        }

        if (extension.Equals(".exe", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".com", StringComparison.OrdinalIgnoreCase))
        {
            string? effectiveArgs = forceSeparateExplorer && IsExplorerExecutable(filePath)
                ? BuildSeparateExplorerArguments(arguments, workingDirectory)
                : arguments;
            return LaunchExecutableWithElevationFallback(
                tracker,
                filePath,
                effectiveArgs,
                workingDirectory,
                onProcessCreatedSuspended,
                createNoWindow,
                spoofExplorerParent,
                allowInteractiveUacPrompt,
                onProcessCreatedSuspendedWithHandles);
        }

        if (extension.Equals(".bat", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".cmd", StringComparison.OrdinalIgnoreCase))
        {
            string cmdArgs = string.IsNullOrWhiteSpace(arguments)
                ? $"/c \"\"{filePath}\"\""
                : $"/c \"\"{filePath}\" {arguments}\"";
            return new GuestProcessLaunchResult(
                LaunchAndTrackWithExplorerParent(
                    tracker,
                    ResolveSystemShellHostPath(extension),
                    cmdArgs,
                    workingDirectory,
                    spoofExplorerParent: spoofExplorerParent,
                    onProcessCreatedSuspended: onProcessCreatedSuspended,
                    createNoWindow: createNoWindow,
                    onProcessCreatedSuspendedWithHandles: onProcessCreatedSuspendedWithHandles));
        }

        if (extension.Equals(".msi", StringComparison.OrdinalIgnoreCase))
        {
            string msiArgs = string.IsNullOrWhiteSpace(arguments)
                ? $"/i \"{filePath}\""
                : $"/i \"{filePath}\" {arguments}";
            return new GuestProcessLaunchResult(
                LaunchAndTrackWithExplorerParent(
                    tracker,
                    ResolveSystemShellHostPath(extension),
                    msiArgs,
                    workingDirectory,
                    spoofExplorerParent: spoofExplorerParent,
                    onProcessCreatedSuspended: onProcessCreatedSuspended,
                    createNoWindow: createNoWindow,
                    onProcessCreatedSuspendedWithHandles: onProcessCreatedSuspendedWithHandles));
        }

        if (extension.Equals(".ps1", StringComparison.OrdinalIgnoreCase))
        {
            string psArgs = string.IsNullOrWhiteSpace(arguments)
                ? $"-NoProfile -ExecutionPolicy Bypass -File \"{filePath}\""
                : $"-NoProfile -ExecutionPolicy Bypass -File \"{filePath}\" {arguments}";
            return new GuestProcessLaunchResult(
                LaunchAndTrackWithExplorerParent(
                    tracker,
                    ResolveSystemShellHostPath(extension),
                    psArgs,
                    workingDirectory,
                    spoofExplorerParent: spoofExplorerParent,
                    onProcessCreatedSuspended: onProcessCreatedSuspended,
                    createNoWindow: createNoWindow,
                    onProcessCreatedSuspendedWithHandles: onProcessCreatedSuspendedWithHandles));
        }

        if (!string.IsNullOrEmpty(extension)
            && Path.IsPathRooted(filePath)
            && File.Exists(filePath)
            && GuestSystemNative.TryResolveAssociatedOpenCommand(
                extension,
                out string handlerExecutablePath,
                out string handlerCommandTemplate)
            && !IsExplorerExecutable(handlerExecutablePath)
            && TryBuildCommandArgumentsFromAssocTemplate(
                handlerCommandTemplate,
                handlerExecutablePath,
                filePath,
                arguments,
                out string resolvedHandlerArguments))
        {
            try
            {
                return LaunchExecutableWithElevationFallback(
                    tracker,
                    handlerExecutablePath,
                    resolvedHandlerArguments,
                    workingDirectory,
                    onProcessCreatedSuspended,
                    createNoWindow,
                    spoofExplorerParent,
                    allowInteractiveUacPrompt,
                    onProcessCreatedSuspendedWithHandles);
            }
            catch (Win32Exception)
            {
                // Fail-Open: fall back to ShellExecuteExW if direct handler launch fails.
            }
        }

        try
        {
            return ShellOpenAndAssignToTracker(
                tracker,
                filePath,
                arguments,
                workingDirectory,
                requireElevation: false);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorElevationRequired && allowInteractiveUacPrompt)
        {
            return ShellOpenAndAssignToTracker(
                tracker,
                filePath,
                arguments,
                workingDirectory,
                requireElevation: true);
        }
    }

    private static unsafe GuestProcessLaunchResult ShellOpenAndAssignToTracker(
        ProcessTreeJobTracker? tracker,
        string filePath,
        string? arguments,
        string? workingDirectory,
        bool requireElevation)
    {
        string verb = requireElevation ? "runas" : "open";
        uint mask = requireElevation
            ? SeeMaskNoCloseProcess
            : SeeMaskNoCloseProcess | SeeMaskFlagNoUi;
        string? parameters = string.IsNullOrWhiteSpace(arguments) ? null : arguments;
        string? directory = string.IsNullOrWhiteSpace(workingDirectory) ? null : workingDirectory;

        fixed (char* verbPtr = verb)
        fixed (char* filePtr = filePath)
        fixed (char* paramsPtr = parameters)
        fixed (char* dirPtr = directory)
        {
            var executeInfo = new GuestSystemNative.ShellExecuteInfoW
            {
                Size = (uint)sizeof(GuestSystemNative.ShellExecuteInfoW),
                Mask = mask,
                Verb = verbPtr,
                File = filePtr,
                Parameters = paramsPtr,
                Directory = dirPtr,
                Show = SwShowNormal,
            };

            if (!GuestSystemNative.ShellExecuteExW(ref executeInfo))
            {
                int error = Marshal.GetLastPInvokeError();
                throw new Win32Exception(
                    error,
                    $"ShellExecuteExW(verb='{verb}') failed for '{filePath}' with Win32 error {error}.");
            }

            if (executeInfo.ProcessHandle == nint.Zero)
            {
                return new GuestProcessLaunchResult(processId: 0);
            }

            var processHandle = new SafeKernelHandle(executeInfo.ProcessHandle, ownsHandle: true);
            bool transferOwnership = false;
            try
            {
                uint rawProcessId = GuestSystemNative.GetProcessId(processHandle);
                if (rawProcessId == 0)
                {
                    return new GuestProcessLaunchResult(processId: 0);
                }

                int processId = checked((int)rawProcessId);
                if (tracker is null)
                {
                    return new GuestProcessLaunchResult(processId);
                }

                try
                {
                    tracker.AssignProcess(processId);
                    return new GuestProcessLaunchResult(processId);
                }
                catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorAccessDenied)
                {
                    // Non-elevated --rail-exec cannot assign a UAC-elevated process to its local Job Object.
                    // Hand ownership of hProcess back to the caller so it can ask Session 0 (LocalSystem) to
                    // attach the PID to the privileged Job Object and wait locally on hProcess until exit.
                    transferOwnership = true;
                    return new GuestProcessLaunchResult(
                        processId,
                        requiresElevatedAttach: true,
                        elevatedProcessHandle: processHandle);
                }
                catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorInvalidParameter)
                {
                    // Process exited before job assignment completed.
                    return new GuestProcessLaunchResult(processId);
                }
            }
            finally
            {
                if (!transferOwnership)
                {
                    processHandle.Dispose();
                }
            }
        }
    }
}
