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
    private const string TrustedInstallerSidValue = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    private const uint Win32GenericAllMask = 0x10000000u;
    private const uint Win32GenericWriteMask = 0x40000000u;
    private const uint NonAdminWriteOrControlRightsMask =
        (uint)(FileSystemRights.WriteData
            | FileSystemRights.AppendData
            | FileSystemRights.WriteAttributes
            | FileSystemRights.WriteExtendedAttributes
            | FileSystemRights.Delete
            | FileSystemRights.DeleteSubdirectoriesAndFiles
            | FileSystemRights.ChangePermissions
            | FileSystemRights.TakeOwnership)
        | Win32GenericWriteMask
        | Win32GenericAllMask;
    private const uint DangerousRootAncestorRightsMask =
        (uint)(FileSystemRights.DeleteSubdirectoriesAndFiles
            | FileSystemRights.ChangePermissions
            | FileSystemRights.TakeOwnership)
        | Win32GenericAllMask;
    private const uint DangerousNonRootAncestorRightsMask =
        DangerousRootAncestorRightsMask | (uint)FileSystemRights.Delete;

    private static readonly Lock s_privilegeScopeLock = new();
    private static readonly byte[] s_builtinAdministratorsSidBytes = CreateBuiltinAdministratorsSidBinaryForm();
    private static readonly byte[] s_emptyInheritableAclBytes = CreateEmptyInheritableAclBinaryForm();

    private sealed class NoOpDisposable : IDisposable
    {
        public static readonly NoOpDisposable Instance = new();

        public void Dispose()
        {
        }
    }

    private sealed unsafe class OwnershipPrivilegeScope : IDisposable
    {
        private readonly SafeKernelHandle? _tokenHandle;
        private readonly TOKEN_PRIVILEGES[]? _previousStates;
        private readonly int _previousCount;
        private bool _disposed;

        public OwnershipPrivilegeScope()
        {
            s_privilegeScopeLock.Enter();
            try
            {
                nint currentProcess = Kernel32.GetCurrentProcess();
                bool tokenOpened = Advapi32.OpenProcessTokenRaw(
                    currentProcess,
                    Advapi32.TokenAdjustPrivileges | Advapi32.TokenQuery,
                    out SafeKernelHandle tokenHandle);

                if (!tokenOpened || tokenHandle.IsInvalid)
                {
                    tokenHandle.Dispose();
                    return;
                }

                _tokenHandle = tokenHandle;
                var previousStates = new TOKEN_PRIVILEGES[3];
                int count = 0;

                if (TryEnablePrivilegeWithPrevious(tokenHandle, DirectoryAclNative.SeTakeOwnershipName, out TOKEN_PRIVILEGES prevTakeOwnership))
                {
                    previousStates[count++] = prevTakeOwnership;
                }

                if (TryEnablePrivilegeWithPrevious(tokenHandle, DirectoryAclNative.SeRestoreName, out TOKEN_PRIVILEGES prevRestore))
                {
                    previousStates[count++] = prevRestore;
                }

                if (TryEnablePrivilegeWithPrevious(tokenHandle, DirectoryAclNative.SeBackupName, out TOKEN_PRIVILEGES prevBackup))
                {
                    previousStates[count++] = prevBackup;
                }

                _previousStates = previousStates;
                _previousCount = count;
            }
            catch
            {
                _tokenHandle?.Dispose();
                s_privilegeScopeLock.Exit();
                throw;
            }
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
                if (_tokenHandle is not null && !_tokenHandle.IsInvalid && _previousStates is not null)
                {
                    for (int i = _previousCount - 1; i >= 0; i--)
                    {
                        TOKEN_PRIVILEGES previous = _previousStates[i];
                        if (previous.PrivilegeCount > 0)
                        {
                            _ = Advapi32.AdjustTokenPrivileges(
                                _tokenHandle,
                                disableAllPrivileges: false,
                                in previous,
                                bufferLength: 0,
                                previousState: null,
                                returnLength: null);
                        }
                    }
                }
            }
            finally
            {
                _tokenHandle?.Dispose();
                s_privilegeScopeLock.Exit();
            }
        }
    }

    internal static IDisposable AcquireOwnershipPrivilegeScope(bool isElevated)
    {
        return isElevated && ProcessTokenHelper.IsCurrentProcessElevatedAdmin()
            ? new OwnershipPrivilegeScope()
            : NoOpDisposable.Instance;
    }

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

    public static void VerifyAdminOnlyDirectoryRoot(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        string fullPath = NormalizePathWithoutTrailingSeparator(Path.GetFullPath(path));
        EnsureNoNameSurrogateReparsePointsInAncestors(fullPath);

        if (!Directory.Exists(fullPath) || IsDirectoryReparsePoint(fullPath))
        {
            throw new UnauthorizedAccessException(
                $"Directory '{fullPath}' is missing or is a reparse point.");
        }

        if (ProcessTokenHelper.IsCurrentProcessElevatedAdmin() && !IsOwnedByAdminOrSystem(fullPath))
        {
            throw new UnauthorizedAccessException(
                $"Directory '{fullPath}' is not owned by SYSTEM or Administrators.");
        }
    }

    public static bool IsDirectoryProtectedFromNonAdminWrites(
        string path,
        bool requireAdminOnlyRead = false)
    {
        return IsDirectoryProtectedFromNonAdminWrites(path, requireAdminOnlyRead, out _);
    }

    public static bool IsDirectoryProtectedFromNonAdminWrites(
        string path,
        bool requireAdminOnlyRead,
        out string? failureReason)
    {
        failureReason = null;
        if (string.IsNullOrWhiteSpace(path))
        {
            failureReason = "Directory path is empty.";
            return false;
        }

        string fullPath;
        try
        {
            fullPath = NormalizePathWithoutTrailingSeparator(Path.GetFullPath(path.Trim().Trim('"')));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            failureReason = $"Invalid directory path '{path}': {ex.Message}";
            return false;
        }

        if (!Directory.Exists(fullPath))
        {
            failureReason = $"Directory '{fullPath}' does not exist.";
            return false;
        }

        if (IsDirectoryReparsePoint(fullPath))
        {
            failureReason = $"Directory '{fullPath}' is a reparse point.";
            return false;
        }

        try
        {
            string windowsTemp = NormalizePathWithoutTrailingSeparator(
                Path.GetFullPath(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp")));
            string? parentDir = Path.GetDirectoryName(fullPath);
            bool isDirectChildOfWindowsTemp = !string.IsNullOrEmpty(parentDir)
                && string.Equals(
                    NormalizePathWithoutTrailingSeparator(parentDir),
                    windowsTemp,
                    StringComparison.OrdinalIgnoreCase);

            if (isDirectChildOfWindowsTemp)
            {
                // Verify C:\Windows and the volume root are local NTFS/ReFS with trusted install-ancestor
                // ACLs, and confirm neither C:\Windows nor C:\Windows\Temp is a name-surrogate reparse point.
                EnsureSecureInstallDirectoryAncestors(windowsTemp);
                EnsureNoNameSurrogateReparsePointsInAncestors(fullPath);

                // %WINDIR%\Temp is a shared system temp directory that on Windows Server / CI runners and
                // some configured Windows hosts grants BUILTIN\Users Modify/FullControl. Verify it remains
                // owned by a privileged trustee with a non-NULL, non-empty DACL, and require the direct
                // child directory to carry a protected (non-inheriting) DACL below.
                DirectorySecurity winTempSecurity = new DirectoryInfo(windowsTemp).GetAccessControl(
                    AccessControlSections.Owner | AccessControlSections.Access);
                if (winTempSecurity.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier winTempOwner
                    || !IsPrivilegedInstallTrustee(winTempOwner))
                {
                    failureReason = $"System temp directory '{windowsTemp}' is not owned by SYSTEM, Administrators, or TrustedInstaller.";
                    return false;
                }

                var winTempRawSd = new RawSecurityDescriptor(winTempSecurity.GetSecurityDescriptorBinaryForm(), 0);
                if (winTempRawSd.DiscretionaryAcl is null || winTempRawSd.DiscretionaryAcl.Count == 0)
                {
                    failureReason = $"System temp directory '{windowsTemp}' has a NULL or empty discretionary ACL.";
                    return false;
                }
            }
            else
            {
                EnsureSecureInstallDirectoryAncestors(fullPath);
            }

            var directoryInfo = new DirectoryInfo(fullPath);
            DirectorySecurity security = directoryInfo.GetAccessControl(
                AccessControlSections.Owner | AccessControlSections.Access);
            return IsDirectorySecurityProtectedFromNonAdminWrites(
                security,
                fullPath,
                requireAdminOnlyRead,
                out failureReason,
                requireProtectedDacl: isDirectChildOfWindowsTemp);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or DirectoryNotFoundException or IOException or PrivilegeNotHeldException)
        {
            failureReason = ex.Message;
            return false;
        }
    }

    internal static bool IsDirectorySecurityProtectedFromNonAdminWrites(
        DirectorySecurity security,
        string displayPath,
        bool requireAdminOnlyRead,
        out string? failureReason,
        bool requireProtectedDacl = false)
    {
        ArgumentNullException.ThrowIfNull(security);
        failureReason = null;

        if (requireProtectedDacl && !security.AreAccessRulesProtected)
        {
            failureReason = $"Directory '{displayPath}' does not have a protected (non-inheriting) discretionary ACL.";
            return false;
        }

        if (security.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier ownerSid
            || !IsPrivilegedInstallTrustee(ownerSid))
        {
            failureReason = $"Directory '{displayPath}' is not owned by SYSTEM, Administrators, or TrustedInstaller.";
            return false;
        }

        // A NULL or empty DACL grants Everyone FullControl on Windows; always fail closed.
        var rawSd = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
        if (rawSd.DiscretionaryAcl is null || rawSd.DiscretionaryAcl.Count == 0)
        {
            failureReason = $"Directory '{displayPath}' has a NULL or empty discretionary ACL.";
            return false;
        }

        AuthorizationRuleCollection rules = security.GetAccessRules(
            includeExplicit: true,
            includeInherited: true,
            targetType: typeof(SecurityIdentifier));

        for (int i = 0; i < rules.Count; i++)
        {
            if (rules[i] is not FileSystemAccessRule rule
                || rule.AccessControlType != AccessControlType.Allow)
            {
                continue;
            }

            if (rule.IdentityReference is not SecurityIdentifier trusteeSid
                || IsPrivilegedInstallTrustee(trusteeSid))
            {
                continue;
            }

            if (requireAdminOnlyRead)
            {
                failureReason = $"Directory '{displayPath}' grants non-privileged access to '{trusteeSid.Value}'.";
                return false;
            }

            // On stock Windows install roots such as C:\Program Files, CREATOR OWNER (S-1-3-0)
            // carries an InheritOnly FullControl template that only applies to the creator of
            // new children (already restricted to privileged trustees). Never skip InheritOnly
            // for concrete non-privileged trustees (e.g. Users/Everyone), because children
            // created inside the directory would inherit non-admin write/control permissions.
            if ((rule.PropagationFlags & PropagationFlags.InheritOnly) != 0
                && trusteeSid.IsWellKnown(WellKnownSidType.CreatorOwnerSid))
            {
                continue;
            }

            uint rightsMask = unchecked((uint)rule.FileSystemRights);
            if ((rightsMask & NonAdminWriteOrControlRightsMask) != 0)
            {
                failureReason = $"Directory '{displayPath}' grants non-privileged write or control permissions to '{trusteeSid.Value}'.";
                return false;
            }
        }

        return true;
    }

    public static string? EnsureAdminOnlyDirectoryAtomically(
        string path,
        bool quarantineUntrustedExisting = true,
        bool enforceWhenNonElevated = false,
        bool takeOwnershipIfExistingRealDirectory = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        string fullPath = NormalizePathWithoutTrailingSeparator(Path.GetFullPath(path));
        bool isElevated = ProcessTokenHelper.IsCurrentProcessElevatedAdmin();
        bool canEnforceAcl = enforceWhenNonElevated || isElevated;

        if (!canEnforceAcl)
        {
            Directory.CreateDirectory(fullPath);
            return null;
        }

        EnsureNoNameSurrogateReparsePointsInAncestors(fullPath);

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
                            EnsureNoReparsePointsInReadableSubtree(fullPath);
                            using (AcquireOwnershipPrivilegeScope(isElevated))
                            {
                                TakeOwnershipAndApplySecurity(fullPath, CreateAdminSystemOnlyDirectorySecurity());
                                HardenExistingSubtreeNoReparse(fullPath, isElevated);
                            }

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
                            EnsureNoReparsePointsInReadableSubtree(fullPath);
                            using (AcquireOwnershipPrivilegeScope(isElevated))
                            {
                                TakeOwnershipAndApplySecurity(fullPath, CreateAdminSystemOnlyDirectorySecurity());
                                HardenExistingSubtreeNoReparse(fullPath, isElevated);
                            }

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
                        using (AcquireOwnershipPrivilegeScope(isElevated: true))
                        {
                            TakeOwnershipAndApplySecurity(fullPath, CreateAdminSystemOnlyDirectorySecurity());
                        }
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

        bool isElevated = ProcessTokenHelper.IsCurrentProcessElevatedAdmin();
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

    public static bool IsTrustedInstallAncestorDirectory(
        string directoryPath,
        bool isVolumeRoot,
        out string? failureReason)
    {
        failureReason = null;
        if (string.IsNullOrWhiteSpace(directoryPath))
        {
            failureReason = "Ancestor directory path is empty.";
            return false;
        }

        string queryPath = isVolumeRoot
            ? Path.GetFullPath(directoryPath)
            : NormalizePathWithoutTrailingSeparator(Path.GetFullPath(directoryPath));

        if (!Directory.Exists(queryPath))
        {
            failureReason = $"Ancestor directory '{queryPath}' does not exist.";
            return false;
        }

        try
        {
            var directoryInfo = new DirectoryInfo(queryPath);
            DirectorySecurity security = directoryInfo.GetAccessControl(
                AccessControlSections.Owner | AccessControlSections.Access);

            if (security.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier ownerSid
                || !IsPrivilegedInstallTrustee(ownerSid))
            {
                failureReason = $"Ancestor directory '{queryPath}' is not owned by SYSTEM, Administrators, or TrustedInstaller.";
                return false;
            }

            // A NULL or empty DACL grants Everyone FullControl on Windows; always fail closed.
            var rawSd = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
            if (rawSd.DiscretionaryAcl is null || rawSd.DiscretionaryAcl.Count == 0)
            {
                failureReason = $"Ancestor directory '{queryPath}' has a NULL or empty discretionary ACL.";
                return false;
            }

            uint dangerousMask = isVolumeRoot
                ? DangerousRootAncestorRightsMask
                : DangerousNonRootAncestorRightsMask;

            AuthorizationRuleCollection rules = security.GetAccessRules(
                includeExplicit: true,
                includeInherited: true,
                targetType: typeof(SecurityIdentifier));

            for (int i = 0; i < rules.Count; i++)
            {
                if (rules[i] is not FileSystemAccessRule rule
                    || rule.AccessControlType != AccessControlType.Allow)
                {
                    continue;
                }

                // Inherit-only ACEs (e.g., CREATOR OWNER or C:\ Authenticated Users:(IO)(M))
                // apply to newly created children, not to the ancestor directory itself.
                if ((rule.PropagationFlags & PropagationFlags.InheritOnly) != 0)
                {
                    continue;
                }

                if (rule.IdentityReference is not SecurityIdentifier trusteeSid
                    || IsPrivilegedInstallTrustee(trusteeSid))
                {
                    continue;
                }

                uint rightsMask = unchecked((uint)rule.FileSystemRights);
                if ((rightsMask & dangerousMask) != 0)
                {
                    failureReason = $"Ancestor directory '{queryPath}' grants non-privileged write/rename permissions to '{trusteeSid.Value}'.";
                    return false;
                }
            }

            return true;
        }
        catch (Exception ex) when (ex is DirectoryNotFoundException or UnauthorizedAccessException or IOException or PrivilegeNotHeldException)
        {
            failureReason = $"Unable to verify ancestor directory '{queryPath}' permissions: {ex.Message}";
            return false;
        }
    }

    public static void EnsureSecureInstallDirectoryAncestors(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        string trimmedInput = path.Trim().Trim('"');
        if (trimmedInput.StartsWith(@"\\", StringComparison.Ordinal)
            || trimmedInput.StartsWith("//", StringComparison.Ordinal))
        {
            throw new UnauthorizedAccessException(
                $"Install directory '{trimmedInput}' cannot be a UNC or device path.");
        }

        string fullPath = NormalizePathWithoutTrailingSeparator(Path.GetFullPath(trimmedInput));
        string? root = Path.GetPathRoot(fullPath);
        if (string.IsNullOrWhiteSpace(root)
            || root.Length < 3
            || !char.IsAsciiLetter(root[0])
            || root[1] != ':'
            || root[2] != '\\')
        {
            throw new UnauthorizedAccessException(
                $"Install directory '{fullPath}' must reside on a local drive path.");
        }

        try
        {
            var driveInfo = new DriveInfo(root);
            if (driveInfo.DriveType == DriveType.Network)
            {
                throw new UnauthorizedAccessException(
                    $"Install directory '{fullPath}' cannot reside on a network drive.");
            }

            if (driveInfo.IsReady
                && !string.Equals(driveInfo.DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase)
                && !string.Equals(driveInfo.DriveFormat, "ReFS", StringComparison.OrdinalIgnoreCase))
            {
                throw new UnauthorizedAccessException(
                    $"Install directory '{fullPath}' must reside on an NTFS or ReFS volume that enforces Windows ACLs (found '{driveInfo.DriveFormat}').");
            }
        }
        catch (Exception ex) when (ex is IOException or ArgumentException)
        {
            throw new UnauthorizedAccessException(
                $"Unable to verify local filesystem ACL support for install directory '{fullPath}': {ex.Message}",
                ex);
        }

        EnsureNoNameSurrogateReparsePointsInAncestors(fullPath);

        string normalizedRoot = root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string? current = Path.GetDirectoryName(fullPath);

        while (!string.IsNullOrEmpty(current))
        {
            string trimmedCurrent = current.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            bool isVolumeRoot = string.Equals(trimmedCurrent, normalizedRoot, StringComparison.OrdinalIgnoreCase);

            string checkPath = isVolumeRoot ? root : NormalizePathWithoutTrailingSeparator(current);
            if (Directory.Exists(checkPath))
            {
                if (!IsTrustedInstallAncestorDirectory(checkPath, isVolumeRoot, out string? failureReason))
                {
                    throw new UnauthorizedAccessException(
                        failureReason ?? $"Install directory '{fullPath}' has an insecure ancestor '{checkPath}'.");
                }
            }

            if (isVolumeRoot)
            {
                break;
            }

            current = Path.GetDirectoryName(checkPath);
        }
    }

    private static bool IsPrivilegedInstallTrustee(SecurityIdentifier sid)
    {
        return sid.IsWellKnown(WellKnownSidType.LocalSystemSid)
            || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)
            || string.Equals(sid.Value, TrustedInstallerSidValue, StringComparison.OrdinalIgnoreCase);
    }

    public static void HardenInstallDirectoryAcl(string installDir)
    {
        HardenInstallDirectoryAclCore(installDir, recurseSubtree: true);
    }

    public static void EnsureInstallReadableDirectoryRootAtomically(
        string path,
        bool recurseSubtree = false,
        bool requireProtectedAncestors = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        string fullPath = NormalizePathWithoutTrailingSeparator(Path.GetFullPath(path));
        bool isElevated = ProcessTokenHelper.IsCurrentProcessElevatedAdmin();
        if (!isElevated)
        {
            if (requireProtectedAncestors)
            {
                EnsureSecureInstallDirectoryAncestors(fullPath);
            }

            Directory.CreateDirectory(fullPath);
            return;
        }

        if (requireProtectedAncestors)
        {
            EnsureSecureInstallDirectoryAncestors(fullPath);
        }
        else
        {
            EnsureNoNameSurrogateReparsePointsInAncestors(fullPath);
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
                string? parentDirectory = Path.GetDirectoryName(fullPath);
                if (!string.IsNullOrEmpty(parentDirectory) && !Directory.Exists(parentDirectory))
                {
                    if (requireProtectedAncestors)
                    {
                        CreateMissingInstallParentDirectoriesProtected(parentDirectory);
                    }
                    else
                    {
                        Directory.CreateDirectory(parentDirectory);
                    }
                }

                _ = FileSystemAclExtensions.CreateDirectory(CreateInstallDirectorySecurity(), fullPath);
            }

            if (Directory.Exists(fullPath)
                && !IsDirectoryReparsePoint(fullPath)
                && IsOwnedByAdminOrSystem(fullPath))
            {
                // Default recurseSubtree: false hardens only the root directory so protected
                // Admin-only subfolders (e.g. 'SandvisorUpdates\.tmp') preserve their own DACL.
                // Installers pass recurseSubtree: true to verify/harden the full install tree.
                HardenInstallDirectoryAclCore(fullPath, recurseSubtree: recurseSubtree);
                if (requireProtectedAncestors)
                {
                    // Re-verify all ancestors after directory creation to close any pre-creation TOCTOU race.
                    EnsureSecureInstallDirectoryAncestors(fullPath);
                }

                return;
            }
        }

        throw new UnauthorizedAccessException(
            $"Staging root directory '{fullPath}' could not be verified as an administrator-owned non-reparse directory.");
    }

    private static void CreateMissingInstallParentDirectoriesProtected(string targetParentDirectory)
    {
        var missingStack = new Stack<string>();
        string? current = NormalizePathWithoutTrailingSeparator(Path.GetFullPath(targetParentDirectory));
        string? root = Path.GetPathRoot(current);
        string? normalizedRoot = string.IsNullOrWhiteSpace(root)
            ? null
            : root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        while (!string.IsNullOrEmpty(current) && !Directory.Exists(current))
        {
            if (!string.IsNullOrEmpty(normalizedRoot)
                && string.Equals(
                    current.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
                    normalizedRoot,
                    StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            missingStack.Push(current);
            current = Path.GetDirectoryName(current);
        }

        while (missingStack.Count > 0)
        {
            string dirToCreate = missingStack.Pop();
            _ = FileSystemAclExtensions.CreateDirectory(CreateInstallDirectorySecurity(), dirToCreate);

            // FileSystemAclExtensions.CreateDirectory silently succeeds if another process raced
            // to create the directory first (ERROR_ALREADY_EXISTS). Immediately verify ownership,
            // DACL, and non-reparse status on every created intermediate segment.
            string? failureReason = null;
            if (IsDirectoryReparsePoint(dirToCreate)
                || !IsTrustedInstallAncestorDirectory(dirToCreate, isVolumeRoot: false, out failureReason))
            {
                throw new UnauthorizedAccessException(
                    failureReason ?? $"Intermediate install directory '{dirToCreate}' failed post-creation security verification.");
            }
        }
    }

    private static void HardenInstallDirectoryAclCore(string installDir, bool recurseSubtree)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(installDir);

        string fullPath = NormalizePathWithoutTrailingSeparator(Path.GetFullPath(installDir));
        EnsureNoNameSurrogateReparsePointsInAncestors(fullPath);
        if (IsDirectoryReparsePoint(fullPath))
        {
            throw new UnauthorizedAccessException(
                $"Install directory '{fullPath}' cannot be a reparse point or symbolic link.");
        }

        if (!ProcessTokenHelper.IsCurrentProcessElevatedAdmin()
            || !Directory.Exists(fullPath))
        {
            return;
        }

        try
        {
            if (recurseSubtree)
            {
                EnsureNoReparsePointsInReadableSubtree(fullPath);
            }

            using (AcquireOwnershipPrivilegeScope(isElevated: true))
            {
                TakeOwnershipAndApplySecurity(fullPath, CreateInstallDirectorySecurity());

                if (recurseSubtree)
                {
                    HardenExistingSubtreeNoReparse(fullPath, isElevated: true);
                }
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

    public static unsafe void EnsureNoNameSurrogateReparsePointsInAncestors(string fullPath)
    {
        string? root = Path.GetPathRoot(fullPath);
        string? current = Path.GetDirectoryName(fullPath);

        while (!string.IsNullOrEmpty(current))
        {
            string normalized = NormalizePathWithoutTrailingSeparator(current);
            if (!string.IsNullOrEmpty(root)
                && string.Equals(
                    normalized.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
                    root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
                    StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            if (Directory.Exists(normalized))
            {
                FileAttributes attrs;
                try
                {
                    attrs = File.GetAttributes(normalized);
                }
                catch (DirectoryNotFoundException)
                {
                    current = Path.GetDirectoryName(normalized);
                    continue;
                }
                catch (FileNotFoundException)
                {
                    current = Path.GetDirectoryName(normalized);
                    continue;
                }

                if ((attrs & FileAttributes.ReparsePoint) != 0)
                {
                    using SafeFileHandle handle = Kernel32.CreateFileW(
                        normalized,
                        Kernel32.FileReadAttributes,
                        Kernel32.FileShareRead | Kernel32.FileShareWrite | Kernel32.FileShareDelete,
                        nint.Zero,
                        Kernel32.OpenExisting,
                        Kernel32.FileFlagBackupSemantics | Kernel32.FileFlagOpenReparsePoint,
                        nint.Zero);

                    if (handle.IsInvalid)
                    {
                        throw new UnauthorizedAccessException(
                            $"Ancestor directory '{normalized}' is a reparse point that could not be verified.");
                    }

                    FILE_ATTRIBUTE_TAG_INFO tagInfo = default;
                    if (!Kernel32.GetFileInformationByHandleEx(
                            handle,
                            Kernel32.FileAttributeTagInfoClass,
                            &tagInfo,
                            (uint)sizeof(FILE_ATTRIBUTE_TAG_INFO)))
                    {
                        throw new UnauthorizedAccessException(
                            $"Ancestor directory '{normalized}' is a reparse point whose tag could not be verified.");
                    }

                    if ((tagInfo.FileAttributes & Kernel32.FileAttributeReparsePoint) != 0
                        && !SafeHostFileAccess.IsSafeNonRedirectingFilterReparseTag(tagInfo.ReparseTag))
                    {
                        throw new UnauthorizedAccessException(
                            $"Ancestor directory '{normalized}' is a name-surrogate or unsupported reparse point (0x{tagInfo.ReparseTag:X8}).");
                    }
                }
            }

            current = Path.GetDirectoryName(normalized);
        }
    }

    private static byte[] CreateBuiltinAdministratorsSidBinaryForm()
    {
        var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        byte[] sidBytes = new byte[adminSid.BinaryLength];
        adminSid.GetBinaryForm(sidBytes, 0);
        return sidBytes;
    }

    internal static byte[] ExtractDaclBinaryForm(FileSystemSecurity targetSecurity)
    {
        byte[] sdBytes = targetSecurity.GetSecurityDescriptorBinaryForm();
        var rawSd = new RawSecurityDescriptor(sdBytes, 0);
        RawAcl dacl = rawSd.DiscretionaryAcl
            ?? throw new InvalidOperationException("Target FileSystemSecurity did not contain a discretionary ACL.");
        byte[] daclBytes = new byte[dacl.BinaryLength];
        dacl.GetBinaryForm(daclBytes, 0);
        return daclBytes;
    }

    private static unsafe bool TryEnablePrivilegeWithPrevious(
        SafeKernelHandle tokenHandle,
        string privilegeName,
        out TOKEN_PRIVILEGES previousState)
    {
        previousState = default;
        if (!Advapi32.LookupPrivilegeValueW(lpSystemName: null, privilegeName, out LUID luid))
        {
            return false;
        }

        var privileges = new TOKEN_PRIVILEGES
        {
            PrivilegeCount = 1,
            Privileges = new LUID_AND_ATTRIBUTES
            {
                Luid = luid,
                Attributes = Advapi32.SePrivilegeEnabled,
            },
        };

        TOKEN_PRIVILEGES previous = default;
        uint returnLength = 0;
        if (!Advapi32.AdjustTokenPrivileges(
                tokenHandle,
                disableAllPrivileges: false,
                in privileges,
                (uint)sizeof(TOKEN_PRIVILEGES),
                &previous,
                &returnLength))
        {
            return false;
        }

        if (Marshal.GetLastPInvokeError() != DirectoryAclNative.ErrorSuccess)
        {
            return false;
        }

        previousState = previous;
        return true;
    }

    private static void TakeOwnershipAndApplySecurity(string fullPath, DirectorySecurity targetSecurity)
    {
        byte[] daclBytes = ExtractDaclBinaryForm(targetSecurity);
        ApplySecurityByHandle(
            fullPath,
            expectedIsDirectory: true,
            daclBytes,
            protectDacl: true);
    }

    private static void EnsureNoReparsePointsInReadableSubtree(string rootPath)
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
            catch (UnauthorizedAccessException ex)
            {
                throw new ReparsePointDetectedException(
                    $"Refusing to adopt directory '{normalizedRoot}' because '{currentDirectory}' could not be enumerated: {ex.Message}");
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
                catch (UnauthorizedAccessException ex)
                {
                    throw new ReparsePointDetectedException(
                        $"Refusing to adopt directory '{normalizedRoot}' because '{currentDirectory}' could not be enumerated: {ex.Message}");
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
                catch (UnauthorizedAccessException ex)
                {
                    throw new ReparsePointDetectedException(
                        $"Refusing to adopt directory '{normalizedRoot}' because attributes of '{entry}' could not be inspected: {ex.Message}");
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

    internal static unsafe void ApplySecurityByHandle(
        string fullPath,
        bool expectedIsDirectory,
        byte[] daclBytes,
        bool protectDacl)
    {
        if (daclBytes is null || daclBytes.Length < MinimumBinaryAclLength)
        {
            throw new InvalidOperationException("Security DACL binary form cannot be null or empty.");
        }

        const uint Flags = Kernel32.FileFlagBackupSemantics
            | Kernel32.FileFlagOpenReparsePoint;
        const uint ShareMode = Kernel32.FileShareRead | Kernel32.FileShareWrite;

        SafeFileHandle? ownerLockHandle = null;
        SafeFileHandle? handle = null;
        try
        {
            handle = Kernel32.CreateFileW(
                fullPath,
                DirectoryAclNative.SecurityWriteAccess,
                ShareMode,
                nint.Zero,
                Kernel32.OpenExisting,
                Flags,
                nint.Zero);

            if (handle.IsInvalid)
            {
                int openError = Marshal.GetLastPInvokeError();
                handle.Dispose();
                handle = null;

                if (openError != Kernel32.ErrorAccessDenied)
                {
                    throw CreateHandleSecurityException(fullPath, openError);
                }

                // Fallback when SeRestorePrivilege is unavailable and a hostile DACL denies WRITE_DAC:
                // hold a WRITE_OWNER handle without FILE_SHARE_DELETE, verify it is not a reparse point,
                // transfer ownership to Administrators (granting implicit WRITE_DAC), then reopen with
                // full security write access while holding the first handle to prevent path-swap TOCTOU.
                ownerLockHandle = Kernel32.CreateFileW(
                    fullPath,
                    DirectoryAclNative.WriteOwner | Kernel32.FileReadAttributes,
                    ShareMode,
                    nint.Zero,
                    Kernel32.OpenExisting,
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
                    uint ownerTransferResult = Advapi32.SetSecurityInfo(
                        ownerLockHandle,
                        DirectoryAclNative.SeFileObject,
                        Advapi32.OwnerSecurityInformation,
                        (nint)ownerSidPtr,
                        nint.Zero,
                        nint.Zero,
                        nint.Zero);
                    if (ownerTransferResult != DirectoryAclNative.ErrorSuccess)
                    {
                        throw CreateSetSecurityInfoException(fullPath, ownerTransferResult);
                    }
                }

                handle = Kernel32.CreateFileW(
                    fullPath,
                    DirectoryAclNative.SecurityWriteAccess,
                    ShareMode,
                    nint.Zero,
                    Kernel32.OpenExisting,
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
                uint ownerResult = Advapi32.SetSecurityInfo(
                    handle,
                    DirectoryAclNative.SeFileObject,
                    Advapi32.OwnerSecurityInformation,
                    (nint)ownerSidPtr,
                    nint.Zero,
                    nint.Zero,
                    nint.Zero);
                if (ownerResult != DirectoryAclNative.ErrorSuccess)
                {
                    throw CreateSetSecurityInfoException(fullPath, ownerResult);
                }

                uint daclFlags = Advapi32.OwnerSecurityInformation
                    | DirectoryAclNative.DaclSecurityInformation
                    | (protectDacl
                        ? DirectoryAclNative.ProtectedDaclSecurityInformation
                        : DirectoryAclNative.UnprotectedDaclSecurityInformation);

                uint daclResult = Advapi32.SetSecurityInfo(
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
        if (!Kernel32.GetFileInformationByHandle(handle, out BY_HANDLE_FILE_INFORMATION fileInfo))
        {
            int error = Marshal.GetLastPInvokeError();
            throw CreateHandleSecurityException(fullPath, error);
        }

        if ((fileInfo.dwFileAttributes & Kernel32.FileAttributeReparsePoint) != 0)
        {
            throw new ReparsePointDetectedException(
                $"Filesystem entry '{fullPath}' is a reparse point and cannot have security applied in place.");
        }

        bool isDirectory = (fileInfo.dwFileAttributes & Kernel32.FileAttributeDirectory) != 0;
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
            Kernel32.ErrorFileNotFound => new FileNotFoundException(
                $"Filesystem entry '{fullPath}' was not found.",
                fullPath),
            Kernel32.ErrorPathNotFound => new DirectoryNotFoundException(
                $"Filesystem path '{fullPath}' was not found."),
            Kernel32.ErrorAccessDenied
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
            Kernel32.ErrorFileNotFound => new FileNotFoundException(
                $"Filesystem entry '{fullPath}' was not found.",
                fullPath),
            Kernel32.ErrorPathNotFound => new DirectoryNotFoundException(
                $"Filesystem path '{fullPath}' was not found."),
            Kernel32.ErrorAccessDenied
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
                ProcessTokenHelper.GetCurrentUserSid(),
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

internal static class DirectoryAclNative
{
    internal const int ErrorSuccess = 0;
    internal const int ErrorNotAllAssigned = 1300;
    internal const int ErrorInvalidOwner = 1307;
    internal const int ErrorPrivilegeNotHeld = 1314;

    internal const uint ReadControl = 0x00020000u;
    internal const uint WriteDac = 0x00040000u;
    internal const uint WriteOwner = 0x00080000u;
    internal const uint SecurityWriteAccess = WriteOwner | WriteDac | ReadControl | Kernel32.FileReadAttributes;

    internal const int SeFileObject = 1;
    internal const uint DaclSecurityInformation = 0x00000004u;
    internal const uint UnprotectedDaclSecurityInformation = 0x20000000u;
    internal const uint ProtectedDaclSecurityInformation = 0x80000000u;

    internal const string SeTakeOwnershipName = "SeTakeOwnershipPrivilege";
    internal const string SeRestoreName = "SeRestorePrivilege";
    internal const string SeBackupName = "SeBackupPrivilege";
}
