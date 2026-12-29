using System.Globalization;
using Sandvisor.Core.Models;

namespace Sandvisor.Service.Detection;

/// <summary>
/// Closed vocabulary for the ABI v2 observations consumed by decision evidence and hook
/// coincidences. Match the generated ID and name, and the category actually emitted by
/// sv_hooks_*.c (e.g. WriteProcessMemory uses Memory). Never infer a return type by prefix.
/// </summary>
internal readonly record struct HookApiObservation(string Symbol, string Category, string Outcome)
{
    private enum ResultKind
    {
        Placeholder,
        Status,
        Dword,
        Boolean,
        ByteCount,
        SocketStatus,
    }

    private readonly record struct Contract(string Name, string Category, ResultKind Result, bool ProcessTarget = false);

    public static HookApiObservation Decode(TelemetryApiEvent api)
    {
        if (Lookup(api) is not { } contract)
        {
            return new("other", "other", "unknown");
        }

        return new(contract.Name, contract.Category, DecodeOutcome(contract, api.ReturnStatus));
    }

    internal static bool HasProcessTarget(TelemetryApiEvent api) => Lookup(api) is { ProcessTarget: true };

    private static Contract? Lookup(TelemetryApiEvent api)
    {
        if (api.Source != TelemetrySource.UserApiHook)
        {
            return null;
        }

        Contract? contract = ContractFor(api.ApiId);
        return contract is { } known && api.ApiName == known.Name && api.Category == known.Category
            ? known : null;
    }

    internal static string? SymbolFor(uint apiId) => ContractFor(apiId)?.Name;

    private static Contract? ContractFor(uint apiId) =>
        apiId switch
        {
            0x0101 => new("NtCreateUserProcess", "Process", ResultKind.Status),
            0x0102 => new("CreateProcessInternalW", "Process", ResultKind.Boolean),
            0x0103 => new("NtOpenProcess", "Process", ResultKind.Status, ProcessTarget: true),
            0x0104 => new("NtTerminateProcess", "Process", ResultKind.Placeholder),
            0x0105 => new("NtSetContextThread", "Process", ResultKind.Status, ProcessTarget: true),
            0x0107 => new("NtQueueApcThread", "Process", ResultKind.Status, ProcessTarget: true),
            0x0108 => new("NtQueueApcThreadEx", "Process", ResultKind.Status, ProcessTarget: true),
            0x0109 => new("NtResumeThread", "Process", ResultKind.Status, ProcessTarget: true),
            0x010A => new("NtCreateThreadEx", "Process", ResultKind.Status, ProcessTarget: true),
            0x0112 => new("WriteProcessMemory", "Memory", ResultKind.Boolean, ProcessTarget: true),
            0x0113 => new("VirtualAllocEx", "Memory", ResultKind.Boolean, ProcessTarget: true),
            0x0114 => new("CreateRemoteThread", "Process", ResultKind.Boolean, ProcessTarget: true),
            0x0115 => new("CreateRemoteThreadEx", "Process", ResultKind.Boolean, ProcessTarget: true),
            0x012B => new("NtOpenThread", "Process", ResultKind.Status),
            0x0138 => new("NtLoadDriver", "Process", ResultKind.Status),
            0x0201 => new("NtCreateFile", "File", ResultKind.Status),
            0x0202 => new("NtOpenFile", "File", ResultKind.Status),
            0x0204 => new("NtDeleteFile", "File", ResultKind.Status),
            0x0209 => new("DeleteFileW", "File", ResultKind.Boolean),
            0x020A => new("MoveFileWithProgressW", "File", ResultKind.Boolean),
            0x020B => new("CopyFileExW", "File", ResultKind.Boolean),
            0x020E => new("LoadLibraryExW", "Memory", ResultKind.Boolean),
            0x0211 => new("ShellExecuteExW", "Process", ResultKind.Boolean),
            0x0212 => new("URLDownloadToFileW", "Network", ResultKind.Status),
            0x0216 => new("RmStartSession", "File", ResultKind.Dword),
            0x0217 => new("RmRegisterResources", "File", ResultKind.Dword),
            0x0218 => new("RmGetList", "File", ResultKind.Dword),
            0x0219 => new("RmShutdown", "File", ResultKind.Dword),
            0x021A => new("RmEndSession", "File", ResultKind.Dword),
            0x021C => new("VssDeleteSnapshots", "File", ResultKind.Status),
            0x021D => new("NtFsControlFile", "File", ResultKind.Status),
            0x0304 => new("NtSetValueKey", "Registry", ResultKind.Status),
            0x0401 => new("NtAllocateVirtualMemory", "Memory", ResultKind.Status, ProcessTarget: true),
            0x0402 => new("NtAllocateVirtualMemoryEx", "Memory", ResultKind.Status, ProcessTarget: true),
            0x0403 => new("NtWriteVirtualMemory", "Memory", ResultKind.Status, ProcessTarget: true),
            0x0404 => new("NtReadVirtualMemory", "Memory", ResultKind.Status, ProcessTarget: true),
            0x0405 => new("NtProtectVirtualMemory", "Memory", ResultKind.Status, ProcessTarget: true),
            0x0406 => new("NtMapViewOfSection", "Memory", ResultKind.Status, ProcessTarget: true),
            0x0407 => new("NtUnmapViewOfSection", "Memory", ResultKind.Status, ProcessTarget: true),
            0x040A => new("LdrLoadDll", "Memory", ResultKind.Status),
            0x0501 => new("BCryptHashData", "CryptoTls", ResultKind.Status),
            0x0504 => new("BCryptEncrypt", "CryptoTls", ResultKind.Status),
            0x0505 => new("BCryptDecrypt", "CryptoTls", ResultKind.Status),
            0x0507 => new("SslEncryptPacket", "CryptoTls", ResultKind.Status),
            0x0508 => new("SslDecryptPacket", "CryptoTls", ResultKind.Status),
            0x050A => new("NCryptDecrypt", "CryptoTls", ResultKind.Status),
            0x050B => new("CryptEncrypt", "CryptoTls", ResultKind.Boolean),
            0x050C => new("CryptDecrypt", "CryptoTls", ResultKind.Boolean),
            0x050D => new("CryptUnprotectData", "CryptoTls", ResultKind.Boolean),
            0x050E => new("CryptProtectData", "CryptoTls", ResultKind.Boolean),
            0x0514 => new("SSL_write", "CryptoTls", ResultKind.ByteCount),
            0x051A => new("EVP_EncryptUpdate", "CryptoTls", ResultKind.Boolean),
            0x051B => new("EVP_DecryptUpdate", "CryptoTls", ResultKind.Boolean),
            0x0522 => new("PK11_Decrypt", "CryptoTls", ResultKind.Status),
            0x0526 => new("VaultGetItem", "CryptoTls", ResultKind.Dword),
            0x0527 => new("NCryptUnprotectSecret", "CryptoTls", ResultKind.Status),
            0x0529 => new("CredReadW", "CryptoTls", ResultKind.Boolean),
            0x052A => new("CredReadDomainCredentialsW", "CryptoTls", ResultKind.Boolean),
            0x052B => new("EncryptMessage", "CryptoTls", ResultKind.Status),
            0x052C => new("DecryptMessage", "CryptoTls", ResultKind.Status),
            0x0603 => new("WinHttpSendRequest", "Network", ResultKind.Boolean),
            0x0607 => new("HttpSendRequestW", "Network", ResultKind.Boolean),
            0x060B => new("WSAConnect", "Network", ResultKind.SocketStatus),
            0x060C => new("WSASend", "Network", ResultKind.SocketStatus),
            0x060E => new("connect", "Network", ResultKind.SocketStatus),
            0x060F => new("send", "Network", ResultKind.ByteCount),
            0x0616 => new("WinHttpWriteData", "Network", ResultKind.Boolean),
            // These hooks publish before the original routine runs. A zero placeholder
            // says nothing about the scan result or whether any code executed.
            0x0701 => new("AmsiScanBuffer", "Script", ResultKind.Placeholder),
            0x0702 => new("AmsiScanString", "Script", ResultKind.Placeholder),
            0x0706 => new("ActiveScriptParseText", "Script", ResultKind.Placeholder),
            0x0707 => new("JsRunScript", "Script", ResultKind.Placeholder),
            0x0708 => new("JsParseScript", "Script", ResultKind.Placeholder),
            0x0709 => new("JsRunSerializedScript", "Script", ResultKind.Placeholder),
            0x0904 => new("EtwEventWrite", "Integrity", ResultKind.Placeholder),
            0x0A02 => new("MiniDumpWriteDump", "ComWmi", ResultKind.Boolean, ProcessTarget: true),
            0x0C03 => new("CreateServiceW", "Service", ResultKind.Boolean),
            0x0C04 => new("ChangeServiceConfigW", "Service", ResultKind.Boolean),
            0x0C05 => new("StartServiceW", "Service", ResultKind.Boolean),
            0x0C07 => new("ControlTraceW", "Service", ResultKind.Dword),
            0x0C08 => new("StopTraceW", "Service", ResultKind.Dword),
            _ => null,
        };

    private static string DecodeOutcome(Contract contract, string? status)
    {
        if (contract.Result == ResultKind.Placeholder || status is not { Length: > 0 and <= 10 }
            || status.Contains('\0', StringComparison.Ordinal))
        {
            return "unknown";
        }

        bool hex = status.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
        if (!uint.TryParse(status.AsSpan(hex ? 2 : 0), hex ? NumberStyles.AllowHexSpecifier : NumberStyles.None,
            CultureInfo.InvariantCulture, out uint value))
        {
            return "unknown";
        }

        // Nonzero informational statuses (including STATUS_PENDING) cannot prove completion.
        // WSASend reports a status, not a byte count. A socket error can also mean pending I/O.
        return contract.Result switch
        {
            ResultKind.Status => value == 0 ? "ok" : value >= 0x8000_0000u ? "failed" : "nonzero",
            ResultKind.Dword when contract.Name == "RmGetList" && value == 234 => "more-data",
            ResultKind.Dword => value == 0 ? "ok" : "failed",
            ResultKind.Boolean => value switch { 0 => "failed", 1 => "ok", _ => "unknown" },
            ResultKind.ByteCount when value is > 0 and <= int.MaxValue => "ok",
            ResultKind.ByteCount when value == uint.MaxValue && contract.Name == "send" => "failed",
            ResultKind.SocketStatus when value == 0 => "ok",
            _ => "unknown",
        };
    }
}
