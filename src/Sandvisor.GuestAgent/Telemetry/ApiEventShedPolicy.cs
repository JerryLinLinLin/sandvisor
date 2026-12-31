using System.Collections.Frozen;
using System.Globalization;
using Sandvisor.Core.Models;
using Sandvisor.GuestAgent.Hooks;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// Decides which API call records the guest may decline on purpose while the API queue is full or
/// the host reads too slowly. The guest holds no rule packs at run time, so this table is its only
/// statement of what the host does not need. A name that is not listed is never declined. If such a
/// record cannot be kept, it counts as lost telemetry.
/// </summary>
/// <remarks>
/// The table errs toward keeping. Each check only has to prove that no host consumer can use the
/// record, and unreadable arguments prove nothing. The test suite compares the table with the
/// built-in rule packs and fails when a rule starts to use a record that is declined here.
/// </remarks>
internal static class ApiEventShedPolicy
{
    private const int MaxProcessIdsPerRecord = 8;

    /// <summary>STATUS_INVALID_CID: no process has this ID.</summary>
    internal const string InvalidClientId = "0xC000000B";

    // These flags mark records that carry security evidence by themselves.
    private const uint HighSignalFlags =
        HookAbiConstants.EventFlagAntiRdpProbe
        | HookAbiConstants.EventFlagRootDeviceProbe
        | HookAbiConstants.EventFlagUnhookSuspicious
        | HookAbiConstants.EventFlagChildCreatedSuspended
        | HookAbiConstants.EventFlagChildInjectTimedOut
        | HookAbiConstants.EventFlagTlsSecretCaptured
        | HookAbiConstants.EventFlagMemoryPayloadExtracted
        | HookAbiConstants.EventFlagHwbpContext;

    private delegate bool NeedCheck(TelemetryApiEvent apiEvent, KnownProcesses processes);

    /// <summary>What the guest knows about the processes that a record names.</summary>
    /// <param name="Names">Known process image names by process ID.</param>
    /// <param name="IsMonitoringProcess">Tells whether a process ID belongs to the guest agent or its helpers.</param>
    internal readonly record struct KnownProcesses(
        IReadOnlyDictionary<int, string?> Names,
        Func<int, bool> IsMonitoringProcess);

    /// <summary>States when the host may need a record, by who made the call.</summary>
    private readonly record struct Entry(NeedCheck SystemCaller, NeedCheck AppCaller);

    // No rule and no host correlation reads these calls, whoever makes them.
    private static readonly string[] s_unusedApis =
    [
        // Registry writes reach the rules through kernel registry events.
        "NtCreateKey", "NtSetValueKey", "NtDeleteValueKey", "NtDeleteKey", "RegSetValueExW",

        // File and module plumbing. File changes reach the rules through kernel file events.
        "NtSetInformationFile", "NtCreateMutant", "NtOpenMutant", "MoveFileWithProgressW", "CreatePipe",
        "GetModuleHandleW", "GetProcAddress", "LdrGetProcedureAddress", "SHGetSpecialFolderPathW",
        "RmGetList", "RmEndSession",

        // Hashing, key setup and the receiving side of TLS libraries.
        "BCryptHashData", "BCryptKeyDerivation", "BCryptDeriveKey", "BCryptDecrypt", "BCryptGenerateSymmetricKey",
        "SslEncryptPacket", "SslDecryptPacket", "NCryptOpenKey", "NCryptProtectSecret",
        "CryptDecrypt", "CryptProtectData", "CryptAcquireContextW", "CryptHashData", "CryptImportKey",
        "CertOpenSystemStoreW", "CertEnumSystemStore",
        "SSL_read", "SSL_read_ex", "SSL_write_ex", "SSL_connect", "SSL_set_tlsext_host_name",
        "EVP_EncryptUpdate", "EVP_DecryptUpdate", "PR_Read", "PR_Recv", "SSL_ImportFD", "PK11_Encrypt",
        "VaultOpenVault", "VaultEnumerateVaults",
        "EncryptMessage", "DecryptMessage", "InitializeSecurityContextW",

        // Receiving, name lookups and request setup.
        "recv", "WSARecv", "InternetReadFile", "HttpQueryInfoW",
        "getaddrinfo", "GetAddrInfoW", "DnsQuery_W", "DnsQueryEx",
        "WinHttpReadData", "WinHttpReceiveResponse", "WinHttpQueryHeaders", "WinHttpSetOption",
        "WinHttpWebSocketReceive", "MsQuicOpenVersion", "MsQuicOpen2",

        "RoActivateInstance", "RoGetActivationFactory", "WbemExecQuery",

        // Timers, thread pool work and object queries that busy applications repeat constantly.
        "NtCreateTimer2", "NtSetTimer2", "NtSetIoCompletion", "NtSetIoCompletionEx",
        "NtCreateWaitCompletionPacket", "NtAssociateWaitCompletionPacket",
        "TpAllocWork", "TpPostWork", "TpAllocTimer", "TpAllocWait",
        "NtQueryObject", "GetSystemInfo", "GetSystemMetrics",
    ];

    // These calls matter only when an application makes them. Windows components make them all day.
    private static readonly string[] s_appCallerOnlyApis =
    [
        "CoCreateInstance", "CoCreateInstanceEx", "CoGetObject",
        "NtAdjustPrivilegesToken", "NtDuplicateToken", "SetThreadToken", "OpenProcessToken", "LookupPrivilegeValueW",
        "NtCreateNamedPipeFile", "NtUnmapViewOfSection", "SetFileAttributesW",
        "NtContinue", "NtContinueEx", "SwitchToFiber", "RtlAddVectoredExceptionHandler",
        "RtlDecompressBuffer", "RtlDecompressBufferEx",
        "BitBlt", "GetAsyncKeyState", "GetClipboardData",
        "GetCursorPos", "GetForegroundWindow", "GetLastInputInfo", "GetEnvironmentVariableW",
        "NtSetInformationThread", "NtSetInformationProcess", "NtQuerySystemInformation", "NtQueryInformationProcess",
        "NtDelayExecution", "NtAlpcCreatePort", "NtAlpcSetInformation", "NtAlpcConnectPort",
    ];

    // The file names of browser credential stores. The host also checks the folder and the caller.
    private static readonly string[] s_browserCredentialStoreNames =
        ["Login Data", "Local State", "Cookies", "logins.json", "key4.db"];

    private static readonly string[] s_accountHiveNames = ["SAM", "SECURITY"];

    // Volume lock, dismount, raw access, layout, change journal removal, and pipe impersonation.
    private static readonly string[] s_volumeAndPipeControlCodes =
        ["FSCTL_", "IOCTL_", "900F8", "90018", "90020", "90083", "7C010", "11001C"];

    private static readonly string[] s_userDocumentFolders =
        [@"\Desktop\", @"\Documents\", @"\Downloads\", @"\OneDrive\", @"\Pictures\"];

    private static readonly string[] s_scriptScannerNames = ["amsi"];

    private static readonly FrozenDictionary<string, Entry> s_entries = BuildEntries();

    internal static IReadOnlyCollection<string> ListedApis => s_entries.Keys;

    /// <summary>
    /// Returns <see langword="true"/> only when no host consumer can use the record.
    /// </summary>
    /// <param name="apiEvent">The record that is about to be queued.</param>
    /// <param name="processes">What is known about the processes that the record names.</param>
    internal static bool MayDecline(TelemetryApiEvent apiEvent, KnownProcesses processes)
    {
        if (apiEvent.CallerTrustTier >= (uint)SvCallerTrustTier.UnbackedExec
            || (apiEvent.Flags & HighSignalFlags) != 0u
            || !s_entries.TryGetValue(apiEvent.ApiName, out Entry entry))
        {
            return false;
        }

        NeedCheck mayNeed = apiEvent.CallerTrustTier == (uint)SvCallerTrustTier.SystemUi
            ? entry.SystemCaller
            : entry.AppCaller;
        return !mayNeed(apiEvent, processes);
    }

    private static FrozenDictionary<string, Entry> BuildEntries()
    {
        NeedCheck never = static (_, _) => false;
        NeedCheck always = static (_, _) => true;
        NeedCheck credentialStore = static (apiEvent, _) => MayMention(apiEvent, s_browserCredentialStoreNames);
        NeedCheck accountHive = static (apiEvent, _) => MayMention(apiEvent, s_accountHiveNames);
        NeedCheck controlCode = static (apiEvent, _) => MayMention(apiEvent, s_volumeAndPipeControlCodes);
        NeedCheck userDocument = static (apiEvent, _) => MayMention(apiEvent, s_userDocumentFolders);
        NeedCheck scriptScanner = static (apiEvent, _) => MayMention(apiEvent, s_scriptScannerNames);

        var entries = new Dictionary<string, Entry>(StringComparer.Ordinal)
        {
            ["NtCreateFile"] = new(credentialStore, credentialStore),
            ["NtOpenFile"] = new(credentialStore, credentialStore),
            ["DeleteFileW"] = new(never, userDocument),
            ["NtDeleteFile"] = new(never, userDocument),
            ["NtFsControlFile"] = new(controlCode, controlCode),
            ["NtDeviceIoControlFile"] = new(never, controlCode),
            ["NtOpenKey"] = new(never, accountHive),
            ["NtOpenKeyEx"] = new(never, accountHive),
            ["RegOpenKeyExW"] = new(never, accountHive),
            ["NtProtectVirtualMemory"] = new(scriptScanner, scriptScanner),
            ["NtOpenProcess"] = new(MayOpenGuardedProcess, MayOpenGuardedProcess),
            ["NtReadVirtualMemory"] = new(MayTargetGuardedProcess, MayTargetGuardedProcess),
            ["NtDuplicateObject"] = new(MayGainHandleRights, MayGainHandleRights),
            ["NtMapViewOfSection"] = new(MayTargetAnotherProcess, MayTargetAnotherProcess),
            ["NtMapViewOfSectionEx"] = new(MayTargetAnotherProcess, MayTargetAnotherProcess),
            ["NtAllocateVirtualMemory"] = new(MayTargetAnotherProcess, MayTargetAnotherProcess),
            ["NtAllocateVirtualMemoryEx"] = new(MayTargetAnotherProcess, MayTargetAnotherProcess),
        };

        foreach (string apiName in s_unusedApis)
        {
            entries.Add(apiName, new Entry(never, never));
        }

        foreach (string apiName in s_appCallerOnlyApis)
        {
            entries.Add(apiName, new Entry(never, always));
        }

        return entries.ToFrozenDictionary(StringComparer.Ordinal);
    }

    private static bool MayMention(TelemetryApiEvent apiEvent, string[] names)
    {
        if (string.IsNullOrWhiteSpace(apiEvent.ArgumentsSummary))
        {
            return true;
        }

        for (int i = 0; i < names.Length; i++)
        {
            if (apiEvent.ArgumentsSummary.Contains(names[i], StringComparison.OrdinalIgnoreCase)
                || apiEvent.Detail?.Contains(names[i], StringComparison.OrdinalIgnoreCase) == true)
            {
                return true;
            }
        }

        return false;
    }

    private static bool MayTargetAnotherProcess(TelemetryApiEvent apiEvent, KnownProcesses processes)
    {
        Span<int> processIds = stackalloc int[MaxProcessIdsPerRecord];
        if (!TryReadProcessIds(apiEvent, processIds, out int count))
        {
            return true;
        }

        return processIds[..count].ContainsAnyExcept(apiEvent.ProcessId);
    }

    /// <summary>
    /// Only a zero-access copy from another process into the caller is free of evidence: tools that
    /// list open handles make thousands of them. A record that names the caller as its own source
    /// shows that such a copy was raised to real rights, and no other record shows that step.
    /// </summary>
    private static bool MayGainHandleRights(TelemetryApiEvent apiEvent, KnownProcesses processes) =>
        ReadLabelledNumber(apiEvent.ArgumentsSummary, "access=") != 0u
        || ReadLabelledNumber(apiEvent.ArgumentsSummary, "options=") != 0u
        || ReadLabelledNumber(apiEvent.ArgumentsSummary, "dst=pid=") != (uint)apiEvent.ProcessId
        || ReadLabelledNumber(apiEvent.ArgumentsSummary, "src=pid=") is not { } source
        || source == (uint)apiEvent.ProcessId
        || MayTargetGuardedProcess(apiEvent, processes);

    /// <summary>
    /// The host uses a refused open like a successful one, because Windows refuses to let programs read a
    /// protected lsass. The guest learns the name of every process that runs, so an unknown name is rare,
    /// unless a tool tries process IDs that do not exist. Such a call names no process at all.
    /// </summary>
    private static bool MayOpenGuardedProcess(TelemetryApiEvent apiEvent, KnownProcesses processes) =>
        apiEvent.ReturnStatus != InvalidClientId && MayTargetGuardedProcess(apiEvent, processes);

    /// <summary>Guarded processes are the credential store (lsass) and the monitoring agent.</summary>
    private static bool MayTargetGuardedProcess(TelemetryApiEvent apiEvent, KnownProcesses processes)
    {
        const string LsassName = "lsass";
        if (apiEvent.ArgumentsSummary?.Contains(LsassName, StringComparison.OrdinalIgnoreCase) == true
            || apiEvent.Detail?.Contains(LsassName, StringComparison.OrdinalIgnoreCase) == true)
        {
            return true;
        }

        Span<int> processIds = stackalloc int[MaxProcessIdsPerRecord];
        if (!TryReadProcessIds(apiEvent, processIds, out int count))
        {
            return true;
        }

        for (int i = 0; i < count; i++)
        {
            if (processes.IsMonitoringProcess(processIds[i])
                || !processes.Names.TryGetValue(processIds[i], out string? name)
                || string.IsNullOrEmpty(name)
                || name.Contains(LsassName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Collects every process ID that the record names. Fails when there is none, when one cannot be
    /// read, or when there are too many, because then nothing is proven about the target.
    /// </summary>
    private static bool TryReadProcessIds(TelemetryApiEvent apiEvent, Span<int> processIds, out int count)
    {
        count = 0;
        if (apiEvent.TargetProcessId > 0)
        {
            processIds[count++] = apiEvent.TargetProcessId;
        }

        return TryAppendProcessIds(apiEvent.ArgumentsSummary, processIds, ref count)
            && TryAppendProcessIds(apiEvent.Detail, processIds, ref count)
            && count > 0;
    }

    private static bool TryAppendProcessIds(ReadOnlySpan<char> text, Span<int> processIds, ref int count)
    {
        // Covers both "pid=" and "targetPid=".
        const string Marker = "pid=";
        int found;
        while ((found = text.IndexOf(Marker, StringComparison.OrdinalIgnoreCase)) >= 0)
        {
            text = text[(found + Marker.Length)..];
            if (count == processIds.Length || ReadNumber(text) is not { } processId || processId > int.MaxValue)
            {
                return false;
            }

            processIds[count++] = (int)processId;
        }

        return true;
    }

    private static uint? ReadLabelledNumber(ReadOnlySpan<char> text, ReadOnlySpan<char> label)
    {
        int found = text.IndexOf(label, StringComparison.Ordinal);
        return found < 0 ? null : ReadNumber(text[(found + label.Length)..]);
    }

    private static uint? ReadNumber(ReadOnlySpan<char> text)
    {
        const string HexPrefix = "0x";
        bool isHex = text.StartsWith(HexPrefix, StringComparison.OrdinalIgnoreCase);
        ReadOnlySpan<char> digits = isHex ? text[HexPrefix.Length..] : text;
        int length = 0;
        while (length < digits.Length && (isHex ? char.IsAsciiHexDigit(digits[length]) : char.IsAsciiDigit(digits[length])))
        {
            length++;
        }

        NumberStyles style = isHex ? NumberStyles.AllowHexSpecifier : NumberStyles.None;
        return uint.TryParse(digits[..length], style, CultureInfo.InvariantCulture, out uint value) ? value : null;
    }
}
