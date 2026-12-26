using System.ComponentModel;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Interop;

namespace Sandvisor.Core.Storage;

/// <summary>
/// Applies offline registry policies directly to trusted, freshly created or freshly
/// specialized Windows 11 template VHDX hives (<c>SOFTWARE</c> and <c>SYSTEM</c>).
/// Uses <c>RegLoadKeyW</c> + <c>REG_OPTION_BACKUP_RESTORE</c> (with <c>SeBackupPrivilege</c>
/// and <c>SeRestorePrivilege</c>) so multi-DACL OS hives and TrustedInstaller-owned
/// Microsoft Defender keys can be updated cleanly without mutating ACLs or leaking handles.
/// NEVER call on untrusted sandbox differencing disks.
/// </summary>
internal static partial class OfflineTemplateHiveConfigurator
{
    internal static readonly nint HkeyLocalMachine = new(unchecked((int)0x80000002));
    private static readonly Lock s_offlineHiveLoadLock = new();

    private const int MaxUnloadAttempts = 5;
    private const int UnloadRetryDelayMs = 100;

    private const uint KeyRead = 0x00020019u;
    private const uint KeyWrite = 0x00020006u;
    private const uint KeyReadWrite = KeyRead | KeyWrite;
    private const uint RegOptionBackupRestore = 0x00000004u;
    private const uint RegDword = 4u;

    internal static void ApplyOfflineTemplatePolicies(
        string windowsRoot,
        TemplateProvisioningOptions options)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(windowsRoot);
        ArgumentNullException.ThrowIfNull(options);

        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        string configDir = Path.Combine(windowsRoot, "Windows", "System32", "config");
        string softwareHivePath = Path.Combine(configDir, "SOFTWARE");
        if (!File.Exists(softwareHivePath))
        {
            throw new FileNotFoundException(
                $"Offline template SOFTWARE registry hive was not found at '{softwareHivePath}'.",
                softwareHivePath);
        }

        string systemHivePath = Path.Combine(configDir, "SYSTEM");
        if (options.DisableSmartAppControl && !File.Exists(systemHivePath))
        {
            throw new FileNotFoundException(
                $"Offline template SYSTEM registry hive was not found at '{systemHivePath}'.",
                systemHivePath);
        }

        EnableProcessPrivilege("SeBackupPrivilege");
        EnableProcessPrivilege("SeRestorePrivilege");

        // Always unlock Microsoft Defender Tamper Protection (= 4, user-disabled) on clean
        // templates while keeping Defender real-time protection active by default, so sandboxes
        // can dynamically apply or remove official Defender Group Policy at runtime.
        WithLoadedMachineHive(
            softwareHivePath,
            static rootHandle => WriteDwordValue(
                rootHandle,
                GuestBackgroundOptimizationPolicy.OfflineDefenderFeaturesSubKey,
                GuestBackgroundOptimizationPolicy.TamperProtectionValueName,
                GuestBackgroundOptimizationPolicy.TamperProtectionDisabledValue));

        if (options.DisableSmartAppControl)
        {
            WithLoadedMachineHive(
                systemHivePath,
                static rootHandle =>
                {
                    uint currentControlSet = ReadCurrentControlSetIndex(rootHandle);
                    string ciPolicySubKey = string.Create(
                        CultureInfo.InvariantCulture,
                        $"ControlSet{currentControlSet:D3}\\{GuestBackgroundOptimizationPolicy.CiPolicyControlSetRelativeSubKey}");
                    WriteDwordValue(
                        rootHandle,
                        ciPolicySubKey,
                        GuestBackgroundOptimizationPolicy.SmartAppControlValueName,
                        GuestBackgroundOptimizationPolicy.SmartAppControlOffValue);
                });
        }
    }

    internal static void WithLoadedMachineHive(string hivePath, Action<SafeRegistryHandle> action)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(hivePath);
        ArgumentNullException.ThrowIfNull(action);

        string tempSubKeyName = $"SandvisorTplHive_{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(6))}";

        lock (s_offlineHiveLoadLock)
        {
            int loadRc = RegLoadKeyW(HkeyLocalMachine, tempSubKeyName, hivePath);
            if (loadRc != 0)
            {
                throw new Win32Exception(
                    loadRc,
                    $"RegLoadKeyW failed for offline template hive '{hivePath}' (Win32 error {loadRc}).");
            }

            int unloadRc = 0;
            try
            {
                int openRc = RegOpenKeyExW(
                    HkeyLocalMachine,
                    tempSubKeyName,
                    ulOptions: 0u,
                    KeyRead,
                    out SafeRegistryHandle rootHandle);

                using (rootHandle)
                {
                    if (openRc != 0 || rootHandle.IsInvalid)
                    {
                        throw new Win32Exception(
                            openRc,
                            $"RegOpenKeyExW failed for loaded offline template hive '{hivePath}' (Win32 error {openRc}).");
                    }

                    action(rootHandle);
                    _ = RegFlushKey(rootHandle);
                }
            }
            finally
            {
                unloadRc = RegUnLoadKeyW(HkeyLocalMachine, tempSubKeyName);
                for (int attempt = 1; unloadRc != 0 && attempt < MaxUnloadAttempts; attempt++)
                {
                    // Collect any stray native wrappers and allow transient host AV/EDR handles to close.
                    GC.Collect();
                    GC.WaitForPendingFinalizers();
                    Thread.Sleep(UnloadRetryDelayMs);
                    unloadRc = RegUnLoadKeyW(HkeyLocalMachine, tempSubKeyName);
                }
            }

            if (unloadRc != 0)
            {
                throw new Win32Exception(
                    unloadRc,
                    $"RegUnLoadKeyW failed for offline template hive '{hivePath}' (Win32 error {unloadRc}).");
            }
        }
    }

    internal static uint ReadCurrentControlSetIndex(SafeRegistryHandle systemHiveRoot)
    {
        int openRc = RegOpenKeyExW(
            systemHiveRoot,
            "Select",
            ulOptions: 0u,
            KeyRead,
            out SafeRegistryHandle selectKey);
        using (selectKey)
        {
            if (openRc != 0 || selectKey.IsInvalid)
            {
                return 1u;
            }

            uint valueType = 0;
            uint data = 0;
            uint dataSize = sizeof(uint);
            int queryRc = RegQueryValueExW(
                selectKey,
                "Current",
                lpReserved: nint.Zero,
                out valueType,
                out data,
                ref dataSize);

            if (queryRc == 0 && valueType == RegDword && data is >= 1u and <= 999u)
            {
                return data;
            }

            return 1u;
        }
    }

    internal static void WriteDwordValue(
        SafeRegistryHandle hiveRoot,
        string subKeyPath,
        string valueName,
        uint value)
    {
        int createRc = RegCreateKeyExW(
            hiveRoot,
            subKeyPath,
            reserved: 0,
            lpClass: null,
            RegOptionBackupRestore,
            KeyReadWrite,
            lpSecurityAttributes: nint.Zero,
            out SafeRegistryHandle targetKey,
            out _);

        using (targetKey)
        {
            if (createRc != 0 || targetKey.IsInvalid)
            {
                throw new Win32Exception(
                    createRc,
                    $"RegCreateKeyExW('{subKeyPath}') failed on offline template hive (Win32 error {createRc}).");
            }

            uint data = value;
            int setRc = RegSetValueExW(targetKey, valueName, reserved: 0, RegDword, ref data, cbData: sizeof(uint));
            if (setRc != 0)
            {
                throw new Win32Exception(
                    setRc,
                    $"RegSetValueExW('{subKeyPath}\\{valueName}') failed on offline template hive (Win32 error {setRc}).");
            }

            _ = RegFlushKey(targetKey);
        }
    }

    internal static unsafe void EnableProcessPrivilege(string privilegeName)
    {
        if (!Advapi32.OpenProcessTokenRaw(
                Kernel32.GetCurrentProcess(),
                Advapi32.TokenAdjustPrivileges | Advapi32.TokenQuery,
                out SafeKernelHandle tokenHandle))
        {
            tokenHandle.Dispose();
            return;
        }

        using (tokenHandle)
        {
            if (tokenHandle.IsInvalid
                || !Advapi32.LookupPrivilegeValueW(lpSystemName: null, privilegeName, out LUID luid))
            {
                return;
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

            _ = Advapi32.AdjustTokenPrivileges(
                tokenHandle,
                disableAllPrivileges: false,
                in privileges,
                bufferLength: 0,
                previousState: null,
                returnLength: null);
        }
    }

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int RegLoadKeyW(
        nint hKey,
        string lpSubKey,
        string lpFile);

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int RegUnLoadKeyW(
        nint hKey,
        string lpSubKey);

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int RegOpenKeyExW(
        nint hKey,
        string lpSubKey,
        uint ulOptions,
        uint samDesired,
        out SafeRegistryHandle phkResult);

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int RegOpenKeyExW(
        SafeRegistryHandle hKey,
        string lpSubKey,
        uint ulOptions,
        uint samDesired,
        out SafeRegistryHandle phkResult);

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int RegCreateKeyExW(
        SafeRegistryHandle hKey,
        string lpSubKey,
        uint reserved,
        string? lpClass,
        uint dwOptions,
        uint samDesired,
        nint lpSecurityAttributes,
        out SafeRegistryHandle phkResult,
        out uint lpdwDisposition);

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int RegQueryValueExW(
        SafeRegistryHandle hKey,
        string lpValueName,
        nint lpReserved,
        out uint lpType,
        out uint lpData,
        ref uint lpcbData);

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int RegSetValueExW(
        SafeRegistryHandle hKey,
        string lpValueName,
        uint reserved,
        uint dwType,
        ref uint lpData,
        uint cbData);

    [LibraryImport("advapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int RegFlushKey(SafeRegistryHandle hKey);
}
