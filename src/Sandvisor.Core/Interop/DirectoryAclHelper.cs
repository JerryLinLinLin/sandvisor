using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Sandvisor.Core.Interop;

public static class DirectoryAclHelper
{
    private sealed class ReparsePointDetectedException(string message) : UnauthorizedAccessException(message);

    private const InheritanceFlags InheritSubtree = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
    private const int MaxEnsureDirectoryAttempts = 2;
    private const int MinimumBinaryAclLength = 8;

    private static readonly byte[] s_builtinAdministratorsSidBytes = CreateBuiltinAdministratorsSidBinaryForm();
    private static readonly byte[] s_emptyInheritableAclBytes = CreateEmptyInheritableAclBinaryForm();

    public static byte[] CreateEmptyInheritableAclBinaryForm()
    {
        // Revision 2 (ACL_REVISION) with 0 explicit ACEs.
        // Never pass a NULL pDacl to SetSecurityInfo (a NULL DACL grants Everyone FullControl);
        // passing an empty ACL with UNPROTECTED_DACL_SECURITY_INFORMATION strips explicit ACEs,
        // clears SE_DACL_PROTECTED, and lets Windows inherit the hardened parent DACL.
        var emptyAcl = new RawAcl(GenericAcl.AclRevision, capacity: 0);
        byte[] buffer = new byte[emptyAcl.BinaryLength];
        emptyAcl.GetBinaryForm(buffer, 0);
        return buffer;
    }

    public static DirectorySecurity CreateAdminSystemOnlyDirectorySecurity()
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl,
            InheritSubtree,
            PropagationFlags.None,
            AccessControlType.Allow));

        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            FileSystemRights.FullControl,
            InheritSubtree,
            PropagationFlags.None,
            AccessControlType.Allow));

        return security;
    }

    public static DirectorySecurity CreateInstallDirectorySecurity()
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl,
            InheritSubtree,
            PropagationFlags.None,
            AccessControlType.Allow));

        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            FileSystemRights.FullControl,
            InheritSubtree,
            PropagationFlags.None,
            AccessControlType.Allow));

        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
            FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize,
            InheritSubtree,
            PropagationFlags.None,
            AccessControlType.Allow));

        return security;
    }

    public static bool IsDirectoryReparsePoint(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Directory.Exists(path))
        {
            return false;
        }

        string normalizedPath = NormalizePathWithoutTrailingSeparator(Path.GetFullPath(path));
        if (!Directory.Exists(normalizedPath))
        {
            return false;
        }

        return (File.GetAttributes(normalizedPath) & FileAttributes.ReparsePoint) != 0;
    }

    public static bool IsOwnedByAdminOrSystem(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Directory.Exists(path))
        {
            return false;
        }

        string normalizedPath = NormalizePathWithoutTrailingSeparator(Path.GetFullPath(path));
        if (!Directory.Exists(normalizedPath))
        {
            return false;
        }

        try
        {
            var directoryInfo = new DirectoryInfo(normalizedPath);
            DirectorySecurity security = directoryInfo.GetAccessControl(AccessControlSections.Owner);
            if (security.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier ownerSid)
            {
                return false;
            }

            return ownerSid.IsWellKnown(WellKnownSidType.LocalSystemSid)
                || ownerSid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid);
        }
        catch (DirectoryNotFoundException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }

    public static bool TryEnableOwnershipPrivileges()
    {
        if (!PipeSecurityHelper.IsCurrentProcessElevatedAdmin())
        {
            return false;
        }

        nint currentProcess = PipeSecurityNative.GetCurrentProcess();
        bool tokenOpened = PipeSecurityNative.OpenProcessTokenRaw(
            currentProcess,
            DirectoryAclNative.TokenAdjustPrivileges | PipeSecurityNative.TokenQuery,
            out SafeKernelHandle tokenHandle);

        using (tokenHandle)
        {
            if (!tokenOpened || tokenHandle.IsInvalid)
            {
                return false;
            }

            bool takeOwnershipEnabled = TryEnablePrivilege(tokenHandle, DirectoryAclNative.SeTakeOwnershipName);
            bool restoreEnabled = TryEnablePrivilege(tokenHandle, DirectoryAclNative.SeRestoreName);
            bool backupEnabled = TryEnablePrivilege(tokenHandle, DirectoryAclNative.SeBackupName);
            return takeOwnershipEnabled || restoreEnabled || backupEnabled;
        }
    }

    public static string? EnsureAdminOnlyDirectoryAtomically(
        string path,
        bool quarantineUntrustedExisting = true,
        bool enforceWhenNonElevated = false,
        bool takeOwnershipIfExistingRealDirectory = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        string fullPath = NormalizePathWithoutTrailingSeparator(Path.GetFullPath(path));
        bool isElevated = PipeSecurityHelper.IsCurrentProcessElevatedAdmin();
        bool canEnforceAcl = enforceWhenNonElevated || isElevated;

        if (!canEnforceAcl)
        {
            Directory.CreateDirectory(fullPath);
            return null;
        }

        string? quarantinedPath = null;
        for (int attempt = 0; attempt < MaxEnsureDirectoryAttempts; attempt++)
        {
            bool existsAsDirectory = Directory.Exists(fullPath);
            bool existsAsFile = File.Exists(fullPath);
            bool existsAny = existsAsDirectory || existsAsFile || Path.Exists(fullPath);

            if (existsAny)
            {
                bool shouldQuarantine = false;

                if (existsAsDirectory && !IsDirectoryReparsePoint(fullPath))
                {
                    if (IsOwnedByAdminOrSystem(fullPath))
                    {
                        try
                        {
                            EnsureNoReparsePointsInReadableSubtree(fullPath, ignoreUnreadableDirectories: isElevated);
                            TakeOwnershipAndApplySecurity(fullPath, CreateAdminSystemOnlyDirectorySecurity());
                            HardenExistingSubtreeNoReparse(fullPath, isElevated);

                            if (Directory.Exists(fullPath)
                                && !IsDirectoryReparsePoint(fullPath)
                                && IsOwnedByAdminOrSystem(fullPath))
                            {
                                return quarantinedPath;
                            }

                            continue;
                        }
                        catch (ReparsePointDetectedException ex)
                        {
                            if (!quarantineUntrustedExisting)
                            {
                                throw new UnauthorizedAccessException(ex.Message);
                            }

                            shouldQuarantine = true;
                        }
                    }
                    else if (takeOwnershipIfExistingRealDirectory)
                    {
                        try
                        {
                            EnsureNoReparsePointsInReadableSubtree(fullPath, ignoreUnreadableDirectories: isElevated);
                            TakeOwnershipAndApplySecurity(fullPath, CreateAdminSystemOnlyDirectorySecurity());
                            HardenExistingSubtreeNoReparse(fullPath, isElevated);

                            if (Directory.Exists(fullPath)
                                && !IsDirectoryReparsePoint(fullPath)
                                && IsOwnedByAdminOrSystem(fullPath))
                            {
                                return quarantinedPath;
                            }

                            throw new UnauthorizedAccessException(
                                $"Directory '{fullPath}' could not be verified as an administrator-owned non-reparse directory after taking ownership.");
                        }
                        catch (ReparsePointDetectedException ex)
                        {
                            if (!quarantineUntrustedExisting)
                            {
                                throw new UnauthorizedAccessException(ex.Message);
                            }

                            shouldQuarantine = true;
                        }
                    }
                    else
                    {
                        shouldQuarantine = true;
                    }
                }
                else
                {
                    shouldQuarantine = true;
                }

                if (shouldQuarantine)
                {
                    if (!quarantineUntrustedExisting)
                    {
                        throw new UnauthorizedAccessException(
                            $"Directory '{fullPath}' is untrusted (non-directory, reparse point, or not owned by SYSTEM/Administrators).");
                    }

                    string quarantinePath = $"{fullPath.TrimEnd('\\', '/')}.untrusted-{Guid.NewGuid():N}";
                    if (existsAsDirectory)
                    {
                        Directory.Move(fullPath, quarantinePath);
                    }
                    else
                    {
                        File.Move(fullPath, quarantinePath);
                    }

                    quarantinedPath ??= quarantinePath;
                }
            }
            else
            {
                string? parentDirectory = Path.GetDirectoryName(fullPath);
                if (!string.IsNullOrEmpty(parentDirectory) && !Directory.Exists(parentDirectory))
                {
                    Directory.CreateDirectory(parentDirectory);
                }
            }

            _ = FileSystemAclExtensions.CreateDirectory(CreateAdminSystemOnlyDirectorySecurity(), fullPath);

            bool createdSafely = Directory.Exists(fullPath)
                && !IsDirectoryReparsePoint(fullPath)
                && (isElevated
                    ? IsOwnedByAdminOrSystem(fullPath)
                    : (IsOwnedByAdminOrSystem(fullPath) || IsOwnedByCurrentUser(fullPath)));

            if (createdSafely)
            {
                if (isElevated)
                {
                    try
                    {
                        TakeOwnershipAndApplySecurity(fullPath, CreateAdminSystemOnlyDirectorySecurity());
                    }
                    catch (ReparsePointDetectedException ex)
                    {
                        if (attempt + 1 < MaxEnsureDirectoryAttempts)
                        {
                            continue;
                        }

                        throw new UnauthorizedAccessException(ex.Message);
                    }

                    if (!Directory.Exists(fullPath)
                        || IsDirectoryReparsePoint(fullPath)
                        || !IsOwnedByAdminOrSystem(fullPath))
                    {
                        continue;
                    }
                }

                return quarantinedPath;
            }
        }

        throw new UnauthorizedAccessException(
            $"Directory '{fullPath}' failed post-creation security verification (non-directory, reparse point, or untrusted owner).");
    }

    public static string CreateSecureAdminTempDirectory(string prefix, string? baseTempDirectory = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(prefix);

        bool isElevated = PipeSecurityHelper.IsCurrentProcessElevatedAdmin();
        string baseDir = !string.IsNullOrWhiteSpace(baseTempDirectory)
            ? Path.GetFullPath(baseTempDirectory)
            : (isElevated
                ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp")
                : Path.GetTempPath());

        if (!Directory.Exists(baseDir))
        {
            Directory.CreateDirectory(baseDir);
        }

        string dirPath = Path.Combine(baseDir, $"{prefix}-{Guid.NewGuid():N}");
        if (isElevated)
        {
            _ = FileSystemAclExtensions.CreateDirectory(CreateAdminSystemOnlyDirectorySecurity(), dirPath);
        }
        else
        {
            Directory.CreateDirectory(dirPath);
        }

        return dirPath;
    }

    public static void HardenInstallDirectoryAcl(string installDir)
    {
        HardenInstallDirectoryAclCore(installDir, recurseSubtree: true);
    }

    public static void EnsureInstallReadableDirectoryRootAtomically(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        string fullPath = NormalizePathWithoutTrailingSeparator(Path.GetFullPath(path));
        bool isElevated = PipeSecurityHelper.IsCurrentProcessElevatedAdmin();
        if (!isElevated)
        {
            Directory.CreateDirectory(fullPath);
            return;
        }

        for (int attempt = 0; attempt < MaxEnsureDirectoryAttempts; attempt++)
        {
            bool existsAsDirectory = Directory.Exists(fullPath);
            bool existsAny = existsAsDirectory || File.Exists(fullPath) || Path.Exists(fullPath);

            if (existsAny)
            {
                bool trustedExisting = existsAsDirectory
                    && !IsDirectoryReparsePoint(fullPath)
                    && IsOwnedByAdminOrSystem(fullPath);
                if (!trustedExisting)
                {
                    string quarantine = $"{fullPath}.untrusted-{Guid.NewGuid():N}";
                    if (existsAsDirectory)
                    {
                        Directory.Move(fullPath, quarantine);
                    }
                    else
                    {
                        File.Move(fullPath, quarantine);
                    }
                }
            }

            if (!Directory.Exists(fullPath))
            {
                _ = FileSystemAclExtensions.CreateDirectory(CreateInstallDirectorySecurity(), fullPath);
            }

            if (Directory.Exists(fullPath)
                && !IsDirectoryReparsePoint(fullPath)
                && IsOwnedByAdminOrSystem(fullPath))
            {
                // Harden only the root directory so protected Admin-only subfolders (e.g. '.tmp')
                // preserve their own protected DACL without any transient exposure window.
                HardenInstallDirectoryAclCore(fullPath, recurseSubtree: false);
                return;
            }
        }

        throw new UnauthorizedAccessException(
            $"Staging root directory '{fullPath}' could not be verified as an administrator-owned non-reparse directory.");
    }

    private static void HardenInstallDirectoryAclCore(string installDir, bool recurseSubtree)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(installDir);

        string fullPath = NormalizePathWithoutTrailingSeparator(Path.GetFullPath(installDir));
        if (IsDirectoryReparsePoint(fullPath))
        {
            throw new UnauthorizedAccessException(
                $"Install directory '{fullPath}' cannot be a reparse point or symbolic link.");
        }

        if (!PipeSecurityHelper.IsCurrentProcessElevatedAdmin()
            || !Directory.Exists(fullPath))
        {
            return;
        }

        try
        {
            if (recurseSubtree)
            {
                EnsureNoReparsePointsInReadableSubtree(fullPath, ignoreUnreadableDirectories: true);
            }

            TakeOwnershipAndApplySecurity(fullPath, CreateInstallDirectorySecurity());

            if (recurseSubtree)
            {
                HardenExistingSubtreeNoReparse(fullPath, isElevated: true);
            }
        }
        catch (ReparsePointDetectedException ex)
        {
            throw new UnauthorizedAccessException(ex.Message);
        }

        if (!Directory.Exists(fullPath)
            || IsDirectoryReparsePoint(fullPath)
            || !IsOwnedByAdminOrSystem(fullPath))
        {
            throw new UnauthorizedAccessException(
                $"Install directory '{fullPath}' could not be verified as an administrator-owned non-reparse directory.");
        }
    }

    private static byte[] CreateBuiltinAdministratorsSidBinaryForm()
    {
        var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        byte[] sidBytes = new byte[adminSid.BinaryLength];
        adminSid.GetBinaryForm(sidBytes, 0);
        return sidBytes;
    }

    private static byte[] ExtractDaclBinaryForm(DirectorySecurity targetSecurity)
    {
        byte[] sdBytes = targetSecurity.GetSecurityDescriptorBinaryForm();
        var rawSd = new RawSecurityDescriptor(sdBytes, 0);
        RawAcl dacl = rawSd.DiscretionaryAcl
            ?? throw new InvalidOperationException("Target DirectorySecurity did not contain a discretionary ACL.");
        byte[] daclBytes = new byte[dacl.BinaryLength];
        dacl.GetBinaryForm(daclBytes, 0);
        return daclBytes;
    }

    private static bool TryEnablePrivilege(SafeKernelHandle tokenHandle, string privilegeName)
    {
        if (!DirectoryAclNative.LookupPrivilegeValueW(lpSystemName: null, privilegeName, out LUID luid))
        {
            return false;
        }

        var privileges = new TOKEN_PRIVILEGES
        {
            PrivilegeCount = 1,
            Privileges = new LUID_AND_ATTRIBUTES
            {
                Luid = luid,
                Attributes = DirectoryAclNative.SePrivilegeEnabled,
            },
        };

        if (!DirectoryAclNative.AdjustTokenPrivileges(
                tokenHandle,
                disableAllPrivileges: false,
                in privileges,
                bufferLength: 0,
                previousState: nint.Zero,
                returnLength: nint.Zero))
        {
            return false;
        }

        return Marshal.GetLastPInvokeError() == DirectoryAclNative.ErrorSuccess;
    }

    private static void TakeOwnershipAndApplySecurity(string fullPath, DirectorySecurity targetSecurity)
    {
        _ = TryEnableOwnershipPrivileges();

        byte[] daclBytes = ExtractDaclBinaryForm(targetSecurity);
        ApplySecurityByHandle(
            fullPath,
            expectedIsDirectory: true,
            daclBytes,
            protectDacl: true);
    }

    private static void EnsureNoReparsePointsInReadableSubtree(string rootPath, bool ignoreUnreadableDirectories)
    {
        string normalizedRoot = NormalizePathWithoutTrailingSeparator(Path.GetFullPath(rootPath));
        if (IsDirectoryReparsePoint(normalizedRoot))
        {
            throw new ReparsePointDetectedException(
                $"Directory '{normalizedRoot}' is a reparse point and cannot be adopted in place.");
        }

        var pendingDirectories = new Queue<string>();
        pendingDirectories.Enqueue(normalizedRoot);

        while (pendingDirectories.Count > 0)
        {
            string currentDirectory = pendingDirectories.Dequeue();
            IEnumerable<string> entries;
            try
            {
                entries = Directory.EnumerateFileSystemEntries(currentDirectory);
            }
            catch (UnauthorizedAccessException) when (ignoreUnreadableDirectories)
            {
                continue;
            }
            catch (DirectoryNotFoundException)
            {
                continue;
            }

            using IEnumerator<string> enumerator = entries.GetEnumerator();
            while (true)
            {
                string entry;
                try
                {
                    if (!enumerator.MoveNext())
                    {
                        break;
                    }

                    entry = enumerator.Current;
                }
                catch (UnauthorizedAccessException) when (ignoreUnreadableDirectories)
                {
                    break;
                }
                catch (DirectoryNotFoundException)
                {
                    break;
                }

                FileAttributes attrs;
                try
                {
                    attrs = File.GetAttributes(entry);
                }
                catch (FileNotFoundException)
                {
                    continue;
                }
                catch (DirectoryNotFoundException)
                {
                    continue;
                }
                catch (UnauthorizedAccessException) when (ignoreUnreadableDirectories)
                {
                    continue;
                }

                if ((attrs & FileAttributes.ReparsePoint) != 0)
                {
                    throw new ReparsePointDetectedException(
                        $"Refusing to adopt directory '{normalizedRoot}' because child entry '{entry}' is a reparse point.");
                }

                if ((attrs & FileAttributes.Directory) != 0)
                {
                    pendingDirectories.Enqueue(entry);
                }
            }
        }
    }

    private static void HardenExistingSubtreeNoReparse(string rootPath, bool isElevated)
    {
        string normalizedRoot = NormalizePathWithoutTrailingSeparator(Path.GetFullPath(rootPath));
        if (IsDirectoryReparsePoint(normalizedRoot))
        {
            throw new ReparsePointDetectedException(
                $"Directory '{normalizedRoot}' is a reparse point and cannot be hardened in place.");
        }

        if (isElevated)
        {
            _ = TryEnableOwnershipPrivileges();
        }

        var pendingDirectories = new Queue<string>();
        pendingDirectories.Enqueue(normalizedRoot);

        while (pendingDirectories.Count > 0)
        {
            string currentDirectory = pendingDirectories.Dequeue();
            foreach (string entry in Directory.EnumerateFileSystemEntries(currentDirectory))
            {
                FileAttributes attrs;
                try
                {
                    attrs = File.GetAttributes(entry);
                }
                catch (FileNotFoundException)
                {
                    continue;
                }
                catch (DirectoryNotFoundException)
                {
                    continue;
                }

                if ((attrs & FileAttributes.ReparsePoint) != 0)
                {
                    throw new ReparsePointDetectedException(
                        $"Refusing to adopt directory '{normalizedRoot}' because child entry '{entry}' is a reparse point.");
                }

                bool isDirectory = (attrs & FileAttributes.Directory) != 0;
                if (isElevated)
                {
                    try
                    {
                        ApplySecurityByHandle(
                            entry,
                            expectedIsDirectory: isDirectory,
                            daclBytes: s_emptyInheritableAclBytes,
                            protectDacl: false);
                    }
                    catch (FileNotFoundException)
                    {
                        continue;
                    }
                    catch (DirectoryNotFoundException)
                    {
                        continue;
                    }
                }

                if (isDirectory)
                {
                    pendingDirectories.Enqueue(entry);
                }
            }
        }
    }

    private static unsafe void ApplySecurityByHandle(
        string fullPath,
        bool expectedIsDirectory,
        byte[] daclBytes,
        bool protectDacl)
    {
        if (daclBytes is null || daclBytes.Length < MinimumBinaryAclLength)
        {
            throw new InvalidOperationException("Security DACL binary form cannot be null or empty.");
        }

        const uint Flags = PipeSecurityNative.FileFlagBackupSemantics
            | DirectoryAclNative.FileFlagOpenReparsePoint;
        const uint ShareMode = PipeSecurityNative.FileShareRead | PipeSecurityNative.FileShareWrite;

        SafeFileHandle? ownerLockHandle = null;
        SafeFileHandle? handle = null;
        try
        {
            handle = PipeSecurityNative.CreateFileW(
                fullPath,
                DirectoryAclNative.SecurityWriteAccess,
                ShareMode,
                nint.Zero,
                PipeSecurityNative.OpenExisting,
                Flags,
                nint.Zero);

            if (handle.IsInvalid)
            {
                int openError = Marshal.GetLastPInvokeError();
                handle.Dispose();
                handle = null;

                if (openError != PipeSecurityNative.ErrorAccessDenied)
                {
                    throw CreateHandleSecurityException(fullPath, openError);
                }

                // Fallback when SeRestorePrivilege is unavailable and a hostile DACL denies WRITE_DAC:
                // hold a WRITE_OWNER handle without FILE_SHARE_DELETE, verify it is not a reparse point,
                // transfer ownership to Administrators (granting implicit WRITE_DAC), then reopen with
                // full security write access while holding the first handle to prevent path-swap TOCTOU.
                ownerLockHandle = PipeSecurityNative.CreateFileW(
                    fullPath,
                    DirectoryAclNative.WriteOwner | DirectoryAclNative.FileReadAttributes,
                    ShareMode,
                    nint.Zero,
                    PipeSecurityNative.OpenExisting,
                    Flags,
                    nint.Zero);

                if (ownerLockHandle.IsInvalid)
                {
                    int ownerOpenError = Marshal.GetLastPInvokeError();
                    throw CreateHandleSecurityException(fullPath, ownerOpenError);
                }

                BY_HANDLE_FILE_INFORMATION ownerFileInfo = VerifyHandleNotReparsePoint(
                    ownerLockHandle,
                    fullPath,
                    expectedIsDirectory);

                fixed (byte* ownerSidPtr = s_builtinAdministratorsSidBytes)
                {
                    uint ownerTransferResult = DirectoryAclNative.SetSecurityInfo(
                        ownerLockHandle,
                        DirectoryAclNative.SeFileObject,
                        DirectoryAclNative.OwnerSecurityInformation,
                        (nint)ownerSidPtr,
                        nint.Zero,
                        nint.Zero,
                        nint.Zero);
                    if (ownerTransferResult != DirectoryAclNative.ErrorSuccess)
                    {
                        throw CreateSetSecurityInfoException(fullPath, ownerTransferResult);
                    }
                }

                handle = PipeSecurityNative.CreateFileW(
                    fullPath,
                    DirectoryAclNative.SecurityWriteAccess,
                    ShareMode,
                    nint.Zero,
                    PipeSecurityNative.OpenExisting,
                    Flags,
                    nint.Zero);

                if (handle.IsInvalid)
                {
                    int reopenError = Marshal.GetLastPInvokeError();
                    throw CreateHandleSecurityException(fullPath, reopenError);
                }

                BY_HANDLE_FILE_INFORMATION reopenedInfo = VerifyHandleNotReparsePoint(
                    handle,
                    fullPath,
                    expectedIsDirectory);
                if (reopenedInfo.dwVolumeSerialNumber != ownerFileInfo.dwVolumeSerialNumber
                    || reopenedInfo.nFileIndexHigh != ownerFileInfo.nFileIndexHigh
                    || reopenedInfo.nFileIndexLow != ownerFileInfo.nFileIndexLow)
                {
                    throw new UnauthorizedAccessException(
                        $"Filesystem entry '{fullPath}' changed identity during ownership transfer.");
                }
            }
            else
            {
                _ = VerifyHandleNotReparsePoint(handle, fullPath, expectedIsDirectory);
            }

            fixed (byte* ownerSidPtr = s_builtinAdministratorsSidBytes)
            fixed (byte* daclPtr = daclBytes)
            {
                uint ownerResult = DirectoryAclNative.SetSecurityInfo(
                    handle,
                    DirectoryAclNative.SeFileObject,
                    DirectoryAclNative.OwnerSecurityInformation,
                    (nint)ownerSidPtr,
                    nint.Zero,
                    nint.Zero,
                    nint.Zero);
                if (ownerResult != DirectoryAclNative.ErrorSuccess)
                {
                    throw CreateSetSecurityInfoException(fullPath, ownerResult);
                }

                uint daclFlags = DirectoryAclNative.OwnerSecurityInformation
                    | DirectoryAclNative.DaclSecurityInformation
                    | (protectDacl
                        ? DirectoryAclNative.ProtectedDaclSecurityInformation
                        : DirectoryAclNative.UnprotectedDaclSecurityInformation);

                uint daclResult = DirectoryAclNative.SetSecurityInfo(
                    handle,
                    DirectoryAclNative.SeFileObject,
                    daclFlags,
                    (nint)ownerSidPtr,
                    nint.Zero,
                    (nint)daclPtr,
                    nint.Zero);
                if (daclResult != DirectoryAclNative.ErrorSuccess)
                {
                    throw CreateSetSecurityInfoException(fullPath, daclResult);
                }
            }
        }
        finally
        {
            handle?.Dispose();
            ownerLockHandle?.Dispose();
        }
    }

    private static BY_HANDLE_FILE_INFORMATION VerifyHandleNotReparsePoint(
        SafeFileHandle handle,
        string fullPath,
        bool expectedIsDirectory)
    {
        if (!PipeSecurityNative.GetFileInformationByHandle(handle, out BY_HANDLE_FILE_INFORMATION fileInfo))
        {
            int error = Marshal.GetLastPInvokeError();
            throw CreateHandleSecurityException(fullPath, error);
        }

        if ((fileInfo.dwFileAttributes & DirectoryAclNative.FileAttributeReparsePoint) != 0)
        {
            throw new ReparsePointDetectedException(
                $"Filesystem entry '{fullPath}' is a reparse point and cannot have security applied in place.");
        }

        bool isDirectory = (fileInfo.dwFileAttributes & PipeSecurityNative.FileAttributeDirectory) != 0;
        if (isDirectory != expectedIsDirectory)
        {
            throw new UnauthorizedAccessException(
                expectedIsDirectory
                    ? $"Filesystem entry '{fullPath}' is not a directory."
                    : $"Filesystem entry '{fullPath}' unexpectedly changed from a file to a directory.");
        }

        return fileInfo;
    }

    private static Exception CreateHandleSecurityException(string fullPath, int win32Error)
    {
        return win32Error switch
        {
            PipeSecurityNative.ErrorFileNotFound => new FileNotFoundException(
                $"Filesystem entry '{fullPath}' was not found.",
                fullPath),
            PipeSecurityNative.ErrorPathNotFound => new DirectoryNotFoundException(
                $"Filesystem path '{fullPath}' was not found."),
            PipeSecurityNative.ErrorAccessDenied
                or DirectoryAclNative.ErrorNotAllAssigned
                or DirectoryAclNative.ErrorInvalidOwner
                or DirectoryAclNative.ErrorPrivilegeNotHeld => new UnauthorizedAccessException(
                    $"Failed to open '{fullPath}' for handle-based security hardening (Win32 error {win32Error}).",
                    new Win32Exception(win32Error)),
            _ => new Win32Exception(
                win32Error,
                $"CreateFileW/GetFileInformationByHandle failed for '{fullPath}' with Win32 error {win32Error}."),
        };
    }

    private static Exception CreateSetSecurityInfoException(string fullPath, uint win32Error)
    {
        int error = unchecked((int)win32Error);
        return error switch
        {
            PipeSecurityNative.ErrorFileNotFound => new FileNotFoundException(
                $"Filesystem entry '{fullPath}' was not found.",
                fullPath),
            PipeSecurityNative.ErrorPathNotFound => new DirectoryNotFoundException(
                $"Filesystem path '{fullPath}' was not found."),
            PipeSecurityNative.ErrorAccessDenied
                or DirectoryAclNative.ErrorNotAllAssigned
                or DirectoryAclNative.ErrorInvalidOwner
                or DirectoryAclNative.ErrorPrivilegeNotHeld => new UnauthorizedAccessException(
                    $"SetSecurityInfo failed for '{fullPath}' with Win32 error {error}.",
                    new Win32Exception(error)),
            _ => new Win32Exception(
                error,
                $"SetSecurityInfo failed for '{fullPath}' with Win32 error {error}."),
        };
    }

    private static bool IsOwnedByCurrentUser(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Directory.Exists(path))
        {
            return false;
        }

        string normalizedPath = NormalizePathWithoutTrailingSeparator(Path.GetFullPath(path));
        if (!Directory.Exists(normalizedPath))
        {
            return false;
        }

        try
        {
            var directoryInfo = new DirectoryInfo(normalizedPath);
            DirectorySecurity security = directoryInfo.GetAccessControl(AccessControlSections.Owner);
            if (security.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier ownerSid)
            {
                return false;
            }

            return string.Equals(
                ownerSid.Value,
                PipeSecurityHelper.GetCurrentUserSid(),
                StringComparison.OrdinalIgnoreCase);
        }
        catch (DirectoryNotFoundException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static string NormalizePathWithoutTrailingSeparator(string fullPath)
    {
        string? root = Path.GetPathRoot(fullPath);
        if (!string.IsNullOrEmpty(root)
            && string.Equals(fullPath, root, StringComparison.OrdinalIgnoreCase))
        {
            return fullPath;
        }

        return fullPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
    }
}

[StructLayout(LayoutKind.Sequential)]
internal struct LUID
{
    public uint LowPart;
    public int HighPart;
}

[StructLayout(LayoutKind.Sequential)]
internal struct LUID_AND_ATTRIBUTES
{
    public LUID Luid;
    public uint Attributes;
}

[StructLayout(LayoutKind.Sequential)]
internal struct TOKEN_PRIVILEGES
{
    public uint PrivilegeCount;
    public LUID_AND_ATTRIBUTES Privileges;
}

internal static partial class DirectoryAclNative
{
    internal const uint TokenAdjustPrivileges = 0x0020u;
    internal const uint SePrivilegeEnabled = 0x00000002u;
    internal const int ErrorSuccess = 0;
    internal const int ErrorNotAllAssigned = 1300;
    internal const int ErrorInvalidOwner = 1307;
    internal const int ErrorPrivilegeNotHeld = 1314;

    internal const uint FileReadAttributes = 0x00000080u;
    internal const uint ReadControl = 0x00020000u;
    internal const uint WriteDac = 0x00040000u;
    internal const uint WriteOwner = 0x00080000u;
    internal const uint SecurityWriteAccess = WriteOwner | WriteDac | ReadControl | FileReadAttributes;
    internal const uint FileAttributeReparsePoint = 0x00000400u;
    internal const uint FileFlagOpenReparsePoint = 0x00200000u;

    internal const int SeFileObject = 1;
    internal const uint OwnerSecurityInformation = 0x00000001u;
    internal const uint DaclSecurityInformation = 0x00000004u;
    internal const uint UnprotectedDaclSecurityInformation = 0x20000000u;
    internal const uint ProtectedDaclSecurityInformation = 0x80000000u;

    internal const string SeTakeOwnershipName = "SeTakeOwnershipPrivilege";
    internal const string SeRestoreName = "SeRestorePrivilege";
    internal const string SeBackupName = "SeBackupPrivilege";

    private const string Advapi32Dll = "advapi32.dll";

    [LibraryImport(Advapi32Dll, EntryPoint = "LookupPrivilegeValueW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool LookupPrivilegeValueW(
        string? lpSystemName,
        string lpName,
        out LUID lpLuid);

    [LibraryImport(Advapi32Dll, EntryPoint = "AdjustTokenPrivileges", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool AdjustTokenPrivileges(
        SafeKernelHandle tokenHandle,
        [MarshalAs(UnmanagedType.Bool)] bool disableAllPrivileges,
        in TOKEN_PRIVILEGES newState,
        uint bufferLength,
        nint previousState,
        nint returnLength);

    [LibraryImport(Advapi32Dll, EntryPoint = "SetSecurityInfo")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint SetSecurityInfo(
        SafeFileHandle handle,
        int objectType,
        uint securityInfo,
        nint psidOwner,
        nint psidGroup,
        nint pDacl,
        nint pSacl);
}
