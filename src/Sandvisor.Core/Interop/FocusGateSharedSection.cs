using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;

namespace Sandvisor.Core.Interop;

/// <summary>
/// Policy flags stored in the per-sandbox read-only Focus Gate shared memory section.
/// </summary>
[Flags]
public enum FocusGatePolicyFlags
{
    None = 0,
    AlwaysKeepInBackground = 1 << 0,
}

/// <summary>
/// Cross-session, lock-free 64-byte kernel Section object written by <c>Sandvisor.Service</c>
/// and mapped strictly read-only (<c>FILE_MAP_READ</c>) by <c>Sandvisor.App.exe --rail-worker</c>.
/// Signals active GUI automation leases (via monotonic <see cref="Environment.TickCount64"/>)
/// and user background-focus preferences with sub-microsecond latency and zero Named Pipe overhead.
/// </summary>
public sealed partial class FocusGateSharedSection : IDisposable
{
    public const uint HeaderMagic = 0x47465653u; // "SVFG"
    public const uint HeaderVersion = 1u;
    public const int SectionSizeBytes = 64;
    public const int DefaultLeaseSeconds = 60;
    public const string SectionNameStem = "Sandvisor.FocusGate.";
    public const string GlobalNamespacePrefix = "Global\\";
    public const string LocalNamespacePrefix = "Local\\";

    private const uint PageReadWrite = 0x04u;
    private const uint FileMapWrite = 0x0002u;
    private const uint FileMapRead = 0x0004u;
    private const uint ReadControl = 0x00020000u;
    private const uint SddlRevision1 = 1u;
    private const uint SeKernelObject = 6u;
    private const uint OwnerSecurityInformation = 0x00000001u;
    private const int ErrorAccessDenied = 5;
    private const int ErrorAlreadyExists = 183;
    private const int MaxCollisionRetries = 4;
    private const int DisposedBit = unchecked((int)0x8000_0000);
    private const string LocalSystemSid = "S-1-5-18";

    private readonly SafeKernelHandle _mappingHandle;
    private readonly bool _isWritable;
    private nint _viewPointer;
    private int _readerState;

    private FocusGateSharedSection(
        string sectionName,
        SafeKernelHandle mappingHandle,
        nint viewPointer,
        bool isWritable)
    {
        SectionName = sectionName;
        _mappingHandle = mappingHandle;
        _viewPointer = viewPointer;
        _isWritable = isWritable;
    }

    public string SectionName { get; }

    public bool IsWritable => _isWritable;

    /// <summary>
    /// Creates a new writable server-side Focus Gate shared section with a 128-bit CSPRNG name,
    /// protected DACL granting read-only access strictly to <paramref name="authorizedUserSid"/>,
    /// and fail-closed anti-squatting verification (<c>ERROR_ALREADY_EXISTS</c>).
    /// </summary>
    public static unsafe FocusGateSharedSection CreateServer(
        string? authorizedUserSid,
        bool initialAlwaysKeepInBackground = false,
        long initialLeaseExpiryTickCount64 = 0,
        bool forceLocalNamespace = false)
    {
        string currentSid = ProcessTokenHelper.GetCurrentUserSid();
        bool isLocalSystem = string.Equals(currentSid, LocalSystemSid, StringComparison.OrdinalIgnoreCase);

        string? validatedAuthorizedSid = null;
        if (!string.IsNullOrWhiteSpace(authorizedUserSid))
        {
            validatedAuthorizedSid = new SecurityIdentifier(authorizedUserSid.Trim()).Value;
        }

        string sddl = BuildProtectedSddl(currentSid, isLocalSystem, validatedAuthorizedSid);
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl,
                SddlRevision1,
                out nint securityDescriptor,
                out _))
        {
            int err = Marshal.GetLastPInvokeError();
            throw new Win32Exception(err, $"Failed to construct Focus Gate security descriptor (Win32 error {err}).");
        }

        try
        {
            var securityAttributes = new SecurityAttributes
            {
                Length = (uint)sizeof(SecurityAttributes),
                SecurityDescriptor = securityDescriptor,
                InheritHandle = 0,
            };

            string preferredPrefix = !forceLocalNamespace
                ? GlobalNamespacePrefix
                : LocalNamespacePrefix;

            SafeKernelHandle? createdHandle = null;
            string? createdName = null;

            for (int attempt = 0; attempt < MaxCollisionRetries; attempt++)
            {
                string token = GenerateRandomHexToken();
                string candidateName = preferredPrefix + SectionNameStem + token;

                SafeKernelHandle handle = CreateFileMappingW(
                    new nint(-1),
                    in securityAttributes,
                    PageReadWrite,
                    0u,
                    SectionSizeBytes,
                    candidateName);

                int lastError = Marshal.GetLastPInvokeError();

                if (handle.IsInvalid)
                {
                    handle.Dispose();
                    if (!isLocalSystem
                        && string.Equals(preferredPrefix, GlobalNamespacePrefix, StringComparison.Ordinal)
                        && lastError == ErrorAccessDenied)
                    {
                        preferredPrefix = LocalNamespacePrefix;
                        attempt--;
                        continue;
                    }

                    throw new Win32Exception(
                        lastError,
                        $"CreateFileMappingW failed for Focus Gate section '{candidateName}' (Win32 error {lastError}).");
                }

                if (lastError == ErrorAlreadyExists)
                {
                    // Fail closed against object name squatting; never reuse a pre-existing section.
                    handle.Dispose();
                    continue;
                }

                createdHandle = handle;
                createdName = candidateName;
                break;
            }

            if (createdHandle is null || createdName is null)
            {
                throw new InvalidOperationException(
                    "Unable to allocate a unique Focus Gate shared section after collision retries.");
            }

            nint viewPtr = MapViewOfFile(createdHandle, FileMapWrite | FileMapRead, 0u, 0u, SectionSizeBytes);
            if (viewPtr == nint.Zero)
            {
                int mapErr = Marshal.GetLastPInvokeError();
                createdHandle.Dispose();
                throw new Win32Exception(
                    mapErr,
                    $"MapViewOfFile failed for Focus Gate server section '{createdName}' (Win32 error {mapErr}).");
            }

            try
            {
                var layout = (FocusGateSharedMemoryLayout*)viewPtr;
                *layout = default;
                int initialFlags = initialAlwaysKeepInBackground
                    ? (int)FocusGatePolicyFlags.AlwaysKeepInBackground
                    : (int)FocusGatePolicyFlags.None;

                Volatile.Write(ref layout->LeaseExpiryTickCount64, initialLeaseExpiryTickCount64);
                Volatile.Write(ref layout->PolicyFlags, initialFlags);
                Volatile.Write(ref layout->Sequence, 1u);
                Volatile.Write(ref layout->Version, HeaderVersion);
                Volatile.Write(ref layout->Magic, HeaderMagic);

                return new FocusGateSharedSection(createdName, createdHandle, viewPtr, isWritable: true);
            }
            catch
            {
                _ = UnmapViewOfFile(viewPtr);
                createdHandle.Dispose();
                throw;
            }
        }
        finally
        {
            if (securityDescriptor != nint.Zero)
            {
                _ = LocalFree(securityDescriptor);
            }
        }
    }

    /// <summary>
    /// Opens an existing Focus Gate shared section strictly read-only, verifying that its kernel
    /// object Owner SID is <c>LocalSystem</c> or <c>Administrators</c> (allowing the current user
    /// only in confirmed unsigned dev/test builds on the <c>Local\</c> namespace or when explicitly
    /// relaxed by unit tests).
    /// </summary>
    public static unsafe FocusGateSharedSection OpenReadOnly(
        string sectionName,
        bool requirePrivilegedOwner = true)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sectionName);
        string trimmedName = sectionName.Trim();

        bool isGlobal = trimmedName.StartsWith(GlobalNamespacePrefix + SectionNameStem, StringComparison.OrdinalIgnoreCase);
        bool isLocal = trimmedName.StartsWith(LocalNamespacePrefix + SectionNameStem, StringComparison.OrdinalIgnoreCase);
        if (!isGlobal && !isLocal)
        {
            throw new ArgumentException(
                $"Invalid Focus Gate section name '{trimmedName}'.",
                nameof(sectionName));
        }

        int stemLength = (isGlobal ? GlobalNamespacePrefix.Length : LocalNamespacePrefix.Length) + SectionNameStem.Length;
        ReadOnlySpan<char> tokenSpan = trimmedName.AsSpan(stemLength);
        if (tokenSpan.Length is < 16 or > 64 || !IsAsciiHex(tokenSpan))
        {
            throw new ArgumentException(
                $"Invalid Focus Gate section token '{trimmedName}'.",
                nameof(sectionName));
        }

        SafeKernelHandle handle = OpenFileMappingW(FileMapRead | ReadControl, inheritHandle: false, trimmedName);
        if (handle.IsInvalid)
        {
            int err = Marshal.GetLastPInvokeError();
            handle.Dispose();
            throw new Win32Exception(
                err,
                $"OpenFileMappingW failed for Focus Gate section '{trimmedName}' (Win32 error {err}).");
        }

        try
        {
            VerifySectionObjectOwner(handle, trimmedName, isLocal, requirePrivilegedOwner);

            nint viewPtr = MapViewOfFile(handle, FileMapRead, 0u, 0u, SectionSizeBytes);
            if (viewPtr == nint.Zero)
            {
                int mapErr = Marshal.GetLastPInvokeError();
                throw new Win32Exception(
                    mapErr,
                    $"MapViewOfFile(FILE_MAP_READ) failed for Focus Gate section '{trimmedName}' (Win32 error {mapErr}).");
            }

            var layout = (FocusGateSharedMemoryLayout*)viewPtr;
            uint magic = Volatile.Read(ref layout->Magic);
            uint version = Volatile.Read(ref layout->Version);
            if (magic != HeaderMagic || version != HeaderVersion)
            {
                _ = UnmapViewOfFile(viewPtr);
                throw new InvalidDataException(
                    $"Focus Gate section '{trimmedName}' has invalid header (magic=0x{magic:X8}, version={version}).");
            }

            return new FocusGateSharedSection(trimmedName, handle, viewPtr, isWritable: false);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Monotonically advances the sliding Focus Gate lease deadline using
    /// <see cref="Environment.TickCount64"/> (never shrinking an already longer deadline).
    /// </summary>
    public unsafe long RefreshLease(TimeSpan duration)
    {
        EnsureWritable();
        long durationMs = Math.Clamp((long)duration.TotalMilliseconds, 1000L, 3_600_000L);
        long candidateExpiry = unchecked(Environment.TickCount64 + durationMs);
        if (candidateExpiry == 0)
        {
            candidateExpiry = 1;
        }

        if (!TryEnterView(out nint viewPtr))
        {
            return 0;
        }

        try
        {
            var layout = (FocusGateSharedMemoryLayout*)viewPtr;
            while (true)
            {
                long current = Volatile.Read(ref layout->LeaseExpiryTickCount64);
                if (current != 0 && unchecked(current - candidateExpiry) >= 0)
                {
                    return current;
                }

                if (Interlocked.CompareExchange(ref layout->LeaseExpiryTickCount64, candidateExpiry, current) == current)
                {
                    Interlocked.Increment(ref layout->Sequence);
                    return candidateExpiry;
                }
            }
        }
        finally
        {
            ExitView();
        }
    }

    public unsafe void SetAlwaysKeepInBackground(bool enabled)
    {
        EnsureWritable();
        if (!TryEnterView(out nint viewPtr))
        {
            return;
        }

        try
        {
            var layout = (FocusGateSharedMemoryLayout*)viewPtr;
            while (true)
            {
                int current = Volatile.Read(ref layout->PolicyFlags);
                int updated = enabled
                    ? current | (int)FocusGatePolicyFlags.AlwaysKeepInBackground
                    : current & ~(int)FocusGatePolicyFlags.AlwaysKeepInBackground;

                if (updated == current)
                {
                    return;
                }

                if (Interlocked.CompareExchange(ref layout->PolicyFlags, updated, current) == current)
                {
                    Interlocked.Increment(ref layout->Sequence);
                    return;
                }
            }
        }
        finally
        {
            ExitView();
        }
    }

    public unsafe long ReadLeaseExpiryTickCount64()
    {
        if (!TryEnterView(out nint viewPtr))
        {
            return 0;
        }

        try
        {
            var layout = (FocusGateSharedMemoryLayout*)viewPtr;
            return Volatile.Read(ref layout->LeaseExpiryTickCount64);
        }
        finally
        {
            ExitView();
        }
    }

    public unsafe FocusGatePolicyFlags ReadPolicyFlags()
    {
        if (!TryEnterView(out nint viewPtr))
        {
            return FocusGatePolicyFlags.None;
        }

        try
        {
            var layout = (FocusGateSharedMemoryLayout*)viewPtr;
            return (FocusGatePolicyFlags)Volatile.Read(ref layout->PolicyFlags);
        }
        finally
        {
            ExitView();
        }
    }

    public unsafe uint ReadSequence()
    {
        if (!TryEnterView(out nint viewPtr))
        {
            return 0;
        }

        try
        {
            var layout = (FocusGateSharedMemoryLayout*)viewPtr;
            return Volatile.Read(ref layout->Sequence);
        }
        finally
        {
            ExitView();
        }
    }

    /// <summary>
    /// Lock-free, zero-syscall hot-path query returning <see langword="true"/> if either
    /// <see cref="FocusGatePolicyFlags.AlwaysKeepInBackground"/> is set or a monotonic lease is active.
    /// </summary>
    public unsafe bool IsFocusGateActive()
    {
        if (!TryEnterView(out nint viewPtr))
        {
            return false;
        }

        try
        {
            var layout = (FocusGateSharedMemoryLayout*)viewPtr;
            int flags = Volatile.Read(ref layout->PolicyFlags);
            if ((flags & (int)FocusGatePolicyFlags.AlwaysKeepInBackground) != 0)
            {
                return true;
            }

            long expiry = Volatile.Read(ref layout->LeaseExpiryTickCount64);
            return expiry != 0 && unchecked(expiry - Environment.TickCount64) > 0;
        }
        finally
        {
            ExitView();
        }
    }

    public void Dispose()
    {
        int prev;
        while (true)
        {
            prev = Volatile.Read(ref _readerState);
            if ((prev & DisposedBit) != 0)
            {
                return;
            }

            if (Interlocked.CompareExchange(ref _readerState, prev | DisposedBit, prev) == prev)
            {
                break;
            }
        }

        var spinner = default(SpinWait);
        while ((Volatile.Read(ref _readerState) & ~DisposedBit) != 0)
        {
            spinner.SpinOnce();
        }

        nint viewPtr = Interlocked.Exchange(ref _viewPointer, nint.Zero);
        if (viewPtr != nint.Zero)
        {
            _ = UnmapViewOfFile(viewPtr);
        }

        _mappingHandle.Dispose();
    }

    private void EnsureWritable()
    {
        if (!_isWritable)
        {
            throw new InvalidOperationException("Cannot modify a read-only Focus Gate shared section.");
        }
    }

    private bool TryEnterView(out nint viewPtr)
    {
        while (true)
        {
            int current = Volatile.Read(ref _readerState);
            if ((current & DisposedBit) != 0)
            {
                viewPtr = nint.Zero;
                return false;
            }

            if (Interlocked.CompareExchange(ref _readerState, current + 1, current) == current)
            {
                viewPtr = Volatile.Read(ref _viewPointer);
                if (viewPtr == nint.Zero)
                {
                    Interlocked.Decrement(ref _readerState);
                    return false;
                }

                return true;
            }
        }
    }

    private void ExitView()
    {
        Interlocked.Decrement(ref _readerState);
    }

    private static string BuildProtectedSddl(string currentSid, bool isLocalSystem, string? authorizedUserSid)
    {
        if (isLocalSystem)
        {
            if (string.IsNullOrWhiteSpace(authorizedUserSid)
                || string.Equals(authorizedUserSid, LocalSystemSid, StringComparison.OrdinalIgnoreCase))
            {
                return "D:P(A;;GA;;;SY)(A;;GR;;;BA)";
            }

            return $"D:P(A;;GA;;;SY)(A;;GR;;;BA)(A;;GR;;;{authorizedUserSid})";
        }

        // Non-LocalSystem (elevated console service or unit/integration test): allow full control to
        // SYSTEM/Administrators/creator and read-only to authorizedUserSid if distinct.
        string baseSddl = $"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{currentSid})";
        if (!string.IsNullOrWhiteSpace(authorizedUserSid)
            && !string.Equals(authorizedUserSid, currentSid, StringComparison.OrdinalIgnoreCase)
            && !string.Equals(authorizedUserSid, LocalSystemSid, StringComparison.OrdinalIgnoreCase))
        {
            return $"{baseSddl}(A;;GR;;;{authorizedUserSid})";
        }

        return baseSddl;
    }

    private static string GenerateRandomHexToken()
    {
        Span<byte> bytes = stackalloc byte[16];
        RandomNumberGenerator.Fill(bytes);
        return Convert.ToHexStringLower(bytes);
    }

    private static void VerifySectionObjectOwner(
        SafeKernelHandle sectionHandle,
        string sectionName,
        bool isLocalNamespace,
        bool requirePrivilegedOwner)
    {
        uint status = GetSecurityInfo(
            sectionHandle,
            SeKernelObject,
            OwnerSecurityInformation,
            out nint ownerSidPtr,
            out _,
            out _,
            out _,
            out nint securityDescriptor);

        if (status != 0u)
        {
            throw new UnauthorizedAccessException(
                $"Unable to verify owner SID of Focus Gate section '{sectionName}' (Win32 error {status}).");
        }

        try
        {
            if (ownerSidPtr == nint.Zero
                || !ConvertSidToStringSidW(ownerSidPtr, out nint sidStringPtr)
                || sidStringPtr == nint.Zero)
            {
                int err = Marshal.GetLastPInvokeError();
                throw new UnauthorizedAccessException(
                    $"Unable to decode owner SID of Focus Gate section '{sectionName}' (Win32 error {err}).");
            }

            string ownerSid;
            try
            {
                ownerSid = Marshal.PtrToStringUni(sidStringPtr) ?? string.Empty;
            }
            finally
            {
                _ = LocalFree(sidStringPtr);
            }

            if (ProcessTokenHelper.IsAdminOrSystemSidString(ownerSid))
            {
                return;
            }

            bool isCurrentUserOwner = string.Equals(
                ownerSid,
                ProcessTokenHelper.GetCurrentUserSid(),
                StringComparison.OrdinalIgnoreCase);

            bool allowDevLocalSection = isCurrentUserOwner
                && (!requirePrivilegedOwner
                    || (isLocalNamespace
                        && AuthenticodeVerifier.GetBinarySignatureState(Environment.ProcessPath)
                            == BinarySignatureState.ConfirmedUnsigned));

            if (!allowDevLocalSection)
            {
                throw new UnauthorizedAccessException(
                    $"Focus Gate section '{sectionName}' is owned by untrusted SID '{ownerSid}'; refusing to map.");
            }
        }
        finally
        {
            if (securityDescriptor != nint.Zero)
            {
                _ = LocalFree(securityDescriptor);
            }
        }
    }

    private static bool IsAsciiHex(ReadOnlySpan<char> value)
    {
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            if (!char.IsAsciiHexDigit(c))
            {
                return false;
            }
        }

        return true;
    }

    [StructLayout(LayoutKind.Explicit, Size = SectionSizeBytes)]
    private struct FocusGateSharedMemoryLayout
    {
        [FieldOffset(0)]
        public uint Magic;

        [FieldOffset(4)]
        public uint Version;

        [FieldOffset(8)]
        public long LeaseExpiryTickCount64;

        [FieldOffset(16)]
        public int PolicyFlags;

        [FieldOffset(20)]
        public uint Sequence;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public uint Length;
        public nint SecurityDescriptor;
        public int InheritHandle;
    }

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial SafeKernelHandle CreateFileMappingW(
        nint hFile,
        in SecurityAttributes lpFileMappingAttributes,
        uint flProtect,
        uint dwMaximumSizeHigh,
        uint dwMaximumSizeLow,
        string lpName);

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial SafeKernelHandle OpenFileMappingW(
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandle,
        string lpName);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint MapViewOfFile(
        SafeKernelHandle hFileMappingObject,
        uint dwDesiredAccess,
        uint dwFileOffsetHigh,
        uint dwFileOffsetLow,
        nuint dwNumberOfBytesToMap);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool UnmapViewOfFile(nint lpBaseAddress);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint LocalFree(nint hMem);

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string stringSecurityDescriptor,
        uint stringSDRevision,
        out nint securityDescriptor,
        out uint securityDescriptorSize);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ConvertSidToStringSidW(nint sid, out nint stringSid);

    [LibraryImport("advapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint GetSecurityInfo(
        SafeKernelHandle handle,
        uint objectType,
        uint securityInfo,
        out nint ppsidOwner,
        out nint ppsidGroup,
        out nint ppDacl,
        out nint ppSacl,
        out nint ppSecurityDescriptor);
}
