#ifndef SANDVISOR_HOOK_INCLUDE_SV_HOOK_ABI_H_
#define SANDVISOR_HOOK_INCLUDE_SV_HOOK_ABI_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Cross-bitness (x64 & x86 WoW64) binary ABI shared between Sandvisor.Hook DLLs,
// native test harnesses, and the C# GuestAgent telemetry consumer.
//
// Invariants:
// - Fixed-width integers only (no pointers, size_t, or ULONG_PTR in shared memory).
// - Explicit padding and compile-time _Static_assert checks on sizeof and offsetof.
// - Little-endian Windows layout.

enum {
  kSvHookAbiVersion = 1u,
  kSvControlPageMagic = 0x53564350u,  // 'SVCP'
  kSvDataRingMagic = 0x53564452u,     // 'SVDR'
  kSvBootstrapMagic = 0x53564253u,    // 'SVBS'
  kSvControlPageSizeBytes = 4096u,
  kSvDataRingHeaderSizeBytes = 4096u,
  kSvDefaultRingCapacityBytes = 1048576u,  // 1 MiB (must be power of 2)
  kSvMaxRecordBytes = 2048u,
  kSvMaxArgBytes = 512u,
  kSvMaxMemoryPayloadChunkBytes = 32768u,   // 32 KiB max per memory payload chunk
  kSvMaxMemoryPayloadRecordBytes = 36864u,  // Header + body + up to 32 KiB payload
  kSvMaxMemorySnapshotsPerProcess = 4u,
  kSvBootstrapMaxPathChars = 260u,
  kSvChildInjectTimeoutMs = 1500u,
};

typedef enum SvApiCategory {
  kSvApiCatLifecycle = 0,
  kSvApiCatProcess = 1,
  kSvApiCatFile = 2,
  kSvApiCatRegistry = 3,
  kSvApiCatMemory = 4,
  kSvApiCatCryptoTls = 5,
  kSvApiCatNetwork = 6,
  kSvApiCatScript = 7,
  kSvApiCatAntiEvasion = 8,
  kSvApiCatUnhook = 9,
  kSvApiCatComWmi = 10,
  kSvApiCatInput = 11,
  kSvApiCatService = 12,
} SvApiCategory;

enum {
  kSvCategoryMaskAll = 0x7FFFFFFFu,
};

// Grouped API identifiers covering Lifecycle + Full Phase 3 & Phase 4 CAPE-grade catalog.
typedef enum SvApiId {
  // Lifecycle (0x0000)
  kSvApiHookInitialized = 0x0001u,
  kSvApiHookDegraded = 0x0002u,

  // Process & Thread (0x0100)
  kSvApiNtCreateUserProcess = 0x0101u,
  kSvApiCreateProcessInternalW = 0x0102u,
  kSvApiNtOpenProcess = 0x0103u,
  kSvApiNtTerminateProcess = 0x0104u,
  kSvApiNtSetContextThread = 0x0105u,
  kSvApiRtlWow64SetThreadContext = 0x0106u,
  kSvApiNtQueueApcThread = 0x0107u,
  kSvApiNtQueueApcThreadEx = 0x0108u,
  kSvApiNtResumeThread = 0x0109u,
  kSvApiNtCreateThreadEx = 0x010Au,
  kSvApiNtSuspendThread = 0x010Bu,
  kSvApiNtDuplicateObject = 0x010Cu,
  kSvApiNtAdjustPrivilegesToken = 0x010Du,
  kSvApiTpAllocWork = 0x010Eu,
  kSvApiTpPostWork = 0x010Fu,
  kSvApiTpAllocTimer = 0x0110u,
  kSvApiTpAllocWait = 0x0111u,
  kSvApiWriteProcessMemory = 0x0112u,
  kSvApiVirtualAllocEx = 0x0113u,
  kSvApiCreateRemoteThread = 0x0114u,
  kSvApiCreateRemoteThreadEx = 0x0115u,
  kSvApiCreateToolhelp32Snapshot = 0x0116u,
  kSvApiOpenProcessToken = 0x0117u,
  kSvApiLookupPrivilegeValueW = 0x0118u,

  // File, Pipe, Mutant & Shell (0x0200)
  kSvApiNtCreateFile = 0x0201u,
  kSvApiNtOpenFile = 0x0202u,
  kSvApiNtSetInformationFile = 0x0203u,
  kSvApiNtDeleteFile = 0x0204u,
  kSvApiNtDeviceIoControlFile = 0x0205u,
  kSvApiNtCreateNamedPipeFile = 0x0206u,
  kSvApiNtCreateMutant = 0x0207u,
  kSvApiNtOpenMutant = 0x0208u,
  kSvApiDeleteFileW = 0x0209u,
  kSvApiMoveFileWithProgressW = 0x020Au,
  kSvApiCopyFileExW = 0x020Bu,
  kSvApiSetFileAttributesW = 0x020Cu,
  kSvApiCreatePipe = 0x020Du,
  kSvApiLoadLibraryExW = 0x020Eu,
  kSvApiGetModuleHandleW = 0x020Fu,
  kSvApiGetProcAddress = 0x0210u,
  kSvApiShellExecuteExW = 0x0211u,
  kSvApiUrlDownloadToFileW = 0x0212u,
  kSvApiShGetSpecialFolderPathW = 0x0213u,

  // Registry (0x0300)
  kSvApiNtCreateKey = 0x0301u,
  kSvApiNtOpenKey = 0x0302u,
  kSvApiNtOpenKeyEx = 0x0303u,
  kSvApiNtSetValueKey = 0x0304u,
  kSvApiNtDeleteValueKey = 0x0305u,
  kSvApiNtDeleteKey = 0x0306u,
  kSvApiRegOpenKeyExW = 0x0307u,
  kSvApiRegSetValueExW = 0x0308u,

  // Memory, Sections & Loader (0x0400)
  kSvApiNtAllocateVirtualMemory = 0x0401u,
  kSvApiNtAllocateVirtualMemoryEx = 0x0402u,
  kSvApiNtWriteVirtualMemory = 0x0403u,
  kSvApiNtReadVirtualMemory = 0x0404u,
  kSvApiNtProtectVirtualMemory = 0x0405u,
  kSvApiNtMapViewOfSection = 0x0406u,
  kSvApiNtUnmapViewOfSection = 0x0407u,
  kSvApiNtCreateSection = 0x0408u,
  kSvApiNtOpenSection = 0x0409u,
  kSvApiLdrLoadDll = 0x040Au,
  kSvApiLdrGetProcedureAddress = 0x040Bu,

  // Crypto & TLS (Schannel / CNG / CAPI / DPAPI / OpenSSL / NSS) (0x0500)
  kSvApiBCryptHashData = 0x0501u,
  kSvApiBCryptKeyDerivation = 0x0502u,
  kSvApiBCryptDeriveKey = 0x0503u,
  kSvApiBCryptEncrypt = 0x0504u,
  kSvApiBCryptDecrypt = 0x0505u,
  kSvApiBCryptGenerateSymmetricKey = 0x0506u,
  kSvApiSslEncryptPacket = 0x0507u,
  kSvApiSslDecryptPacket = 0x0508u,
  kSvApiNCryptOpenKey = 0x0509u,
  kSvApiNCryptDecrypt = 0x050Au,
  kSvApiCryptEncrypt = 0x050Bu,
  kSvApiCryptDecrypt = 0x050Cu,
  kSvApiCryptUnprotectData = 0x050Du,
  kSvApiCryptProtectData = 0x050Eu,
  kSvApiCryptAcquireContextW = 0x050Fu,
  kSvApiCryptHashData = 0x0510u,
  kSvApiCryptImportKey = 0x0511u,
  kSvApiCertOpenSystemStoreW = 0x0512u,
  kSvApiCertAddEncodedCertificateToStore = 0x0513u,
  kSvApiOpenSslWrite = 0x0514u,
  kSvApiOpenSslRead = 0x0515u,
  kSvApiOpenSslWriteEx = 0x0516u,
  kSvApiOpenSslReadEx = 0x0517u,
  kSvApiOpenSslConnect = 0x0518u,
  kSvApiOpenSslSetSni = 0x0519u,
  kSvApiOpenSslEvpEncryptUpdate = 0x051Au,
  kSvApiOpenSslEvpDecryptUpdate = 0x051Bu,
  kSvApiNssPrWrite = 0x051Cu,
  kSvApiNssPrRead = 0x051Du,
  kSvApiNssPrSend = 0x051Eu,
  kSvApiNssPrRecv = 0x051Fu,
  kSvApiNssSslImportFd = 0x0520u,
  kSvApiNssPk11Encrypt = 0x0521u,
  kSvApiNssPk11Decrypt = 0x0522u,

  // Network & DNS (0x0600)
  kSvApiWinHttpConnect = 0x0601u,
  kSvApiWinHttpOpenRequest = 0x0602u,
  kSvApiWinHttpSendRequest = 0x0603u,
  kSvApiWinHttpReadData = 0x0604u,
  kSvApiInternetConnectW = 0x0605u,
  kSvApiHttpOpenRequestW = 0x0606u,
  kSvApiHttpSendRequestW = 0x0607u,
  kSvApiInternetOpenUrlW = 0x0608u,
  kSvApiInternetReadFile = 0x0609u,
  kSvApiHttpQueryInfoW = 0x060Au,
  kSvApiWsaConnect = 0x060Bu,
  kSvApiWsaSend = 0x060Cu,
  kSvApiWsaRecv = 0x060Du,
  kSvApiSocketConnect = 0x060Eu,
  kSvApiSocketSend = 0x060Fu,
  kSvApiSocketRecv = 0x0610u,
  kSvApiGetAddrInfoA = 0x0611u,
  kSvApiGetAddrInfoW = 0x0612u,
  kSvApiDnsQueryW = 0x0613u,
  kSvApiDnsQueryEx = 0x0614u,
  kSvApiWNetAddConnection2W = 0x0615u,

  // Script, JIT & Decompression (0x0700)
  kSvApiAmsiScanBuffer = 0x0701u,
  kSvApiAmsiScanString = 0x0702u,
  kSvApiClrJitCompileMethod = 0x0703u,
  kSvApiRtlDecompressBuffer = 0x0704u,
  kSvApiRtlDecompressBufferEx = 0x0705u,

  // Anti-Evasion & Reverse Monitoring (0x0800)
  kSvApiNtQuerySystemInformation = 0x0801u,
  kSvApiNtQueryInformationProcess = 0x0802u,
  kSvApiNtSetInformationThread = 0x0803u,
  kSvApiNtDelayExecution = 0x0804u,
  kSvApiGetSystemFirmwareTable = 0x0805u,
  kSvApiIsDebuggerPresent = 0x0806u,
  kSvApiCheckRemoteDebuggerPresent = 0x0807u,
  kSvApiOutputDebugStringW = 0x0808u,
  kSvApiGetEnvironmentVariableW = 0x0809u,
  kSvApiGetVolumeInformationW = 0x080Au,
  kSvApiGetDiskFreeSpaceExW = 0x080Bu,
  kSvApiGetSystemInfo = 0x080Cu,
  kSvApiGlobalMemoryStatusEx = 0x080Du,
  kSvApiGetSystemMetrics = 0x080Eu,
  kSvApiEnumDisplayDevicesW = 0x080Fu,
  kSvApiGetLastInputInfo = 0x0810u,
  kSvApiGetCursorPos = 0x0811u,
  kSvApiFindWindowW = 0x0812u,
  kSvApiGetForegroundWindow = 0x0813u,
  kSvApiWtsQuerySessionInformationW = 0x0814u,
  kSvApiGetAdaptersAddresses = 0x0815u,

  // Unhook & Tamper Detection (0x0900)
  kSvApiUnhookAttempt = 0x0901u,
  kSvApiUnhookIntegrityViolation = 0x0902u,
  kSvApiNtOpenSectionKnownDlls = 0x0903u,
  kSvApiEtwEventWritePatched = 0x0904u,

  // COM, WMI & Credential Dump (0x0A00)
  kSvApiCoCreateInstance = 0x0A01u,
  kSvApiMiniDumpWriteDump = 0x0A02u,
  kSvApiNetUserAdd = 0x0A03u,
  kSvApiNetLocalGroupAddMembers = 0x0A04u,

  // Input, Clipboard & Screen Capture (0x0B00)
  kSvApiSetWindowsHookExW = 0x0B01u,
  kSvApiGetAsyncKeyState = 0x0B02u,
  kSvApiGetClipboardData = 0x0B03u,
  kSvApiSetClipboardData = 0x0B04u,
  kSvApiBitBlt = 0x0B05u,

  // Service, ETW Control & Privilege/Logon (0x0C00)
  kSvApiOpenSCManagerW = 0x0C01u,
  kSvApiOpenServiceW = 0x0C02u,
  kSvApiCreateServiceW = 0x0C03u,
  kSvApiChangeServiceConfigW = 0x0C04u,
  kSvApiStartServiceW = 0x0C05u,
  kSvApiDeleteService = 0x0C06u,
  kSvApiControlTraceW = 0x0C07u,
  kSvApiStopTraceW = 0x0C08u,
  kSvApiCredEnumerateW = 0x0C09u,
  kSvApiImpersonateLoggedOnUser = 0x0C0Au,
  kSvApiCreateProcessWithLogonW = 0x0C0Bu,
  kSvApiCreateProcessAsUserW = 0x0C0Cu,
} SvApiId;

typedef enum SvCallerTrustTier {
  kSvCallerTrustSystemUi = 0u,      // 0.0x: Microsoft system/UI framework DLL
  kSvCallerTrustApp = 1u,           // 1.0x: Application or third-party image
  kSvCallerTrustUnbackedExec = 2u,  // 2.0x: Unbacked MEM_PRIVATE/MEM_MAPPED executable code
} SvCallerTrustTier;

typedef enum SvRecordKind {
  kSvRecordKindPadWrap = 1u,
  kSvRecordKindApiEvent = 2u,
  kSvRecordKindMemoryPayload = 3u,
  kSvRecordKindSecuritySignal = 4u,
} SvRecordKind;

typedef enum SvMemoryPayloadReason {
  kSvMemReasonRwToRxUnpack = 1u,
  kSvMemReasonRemotePeWrite = 2u,
  kSvMemReasonHollowedImage = 3u,
} SvMemoryPayloadReason;

typedef enum SvSignalSeverity {
  kSvSeverityInfo = 1u,
  kSvSeverityLow = 2u,
  kSvSeverityMedium = 3u,
  kSvSeverityHigh = 4u,
  kSvSeverityCritical = 5u,
} SvSignalSeverity;

typedef enum SvSignalCode {
  kSvSignalAntiRdpProbe = 1u,
  kSvSignalAntiVmRootDevice = 2u,
  kSvSignalAntiVmFirmware = 3u,
  kSvSignalAntiDebugHideThread = 4u,
  kSvSignalAntiDebugQuery = 5u,
  kSvSignalEvasiveLongSleep = 6u,
  kSvSignalUnhookProtectText = 7u,
  kSvSignalKnownDllsNtdllOpen = 8u,
  kSvSignalHookTamperedOrUnhooked = 9u,
  kSvSignalEtwEventWritePatched = 10u,
  kSvSignalRemotePeInjection = 11u,
  kSvSignalRwToRxUnpack = 12u,
  kSvSignalRogueRootCertInstall = 13u,
  kSvSignalCredentialDump = 14u,
  kSvSignalEtwSessionTamper = 15u,
  kSvSignalComWmiLateralOrExec = 16u,
  kSvSignalScreenCapture = 17u,
  kSvSignalKeyloggerOrHook = 18u,
  kSvSignalAntiVmAdapterProbe = 19u,
  kSvSignalProcessHollowing = 20u,
} SvSignalCode;

enum {
  kSvEventFlagNone = 0u,
  kSvEventFlagAntiRdpProbe = 0x0001u,
  kSvEventFlagRootDeviceProbe = 0x0002u,
  kSvEventFlagUnhookSuspicious = 0x0004u,
  kSvEventFlagChildCreatedSuspended = 0x0008u,
  kSvEventFlagChildInjectTimedOut = 0x0010u,
  kSvEventFlagBadPointerRecovered = 0x0020u,
  kSvEventFlagTruncated = 0x0040u,
  kSvEventFlagTlsSecretCaptured = 0x0080u,
  kSvEventFlagMemoryPayloadExtracted = 0x0100u,
};

enum {
  kSvControlFlagNone = 0u,
  kSvControlFlagEnableUser32Hook = 0x0001u,
};

enum {
  kSvBootstrapFlagNone = 0u,
};

// Mapped GuestAgent RW / Target PAGE_READONLY (4096 bytes).
typedef struct SvControlPage {
  uint32_t magic;                    // kSvControlPageMagic
  uint32_t version;                  // kSvHookAbiVersion
  uint32_t target_pid;               // Bound target PID
  uint32_t flags;                    // kSvControlFlag*
  uint64_t process_start_key;        // Unique kernel process start key
  uint64_t read_cursor;              // Consumer monotonic byte cursor (release-stored)
  uint32_t kill_switch;              // Non-zero => immediate pass-through
  uint32_t enabled_categories_mask;  // Bitmask of (1u << SvApiCategory)
  uint32_t last_inject_ack_seq;      // Last acknowledged ChildInjectSlot sequence
  uint32_t reserved0;
  uint8_t reserved[kSvControlPageSizeBytes - 48u];
} SvControlPage;

// Mapped GuestAgent PAGE_READONLY / Target PAGE_READWRITE (4096 bytes header
// followed immediately by ring_capacity bytes of ring payload).
typedef struct SvDataRingHeader {
  // Cache line 0: immutable header metadata.
  uint32_t magic;          // kSvDataRingMagic
  uint32_t version;        // kSvHookAbiVersion
  uint32_t ring_capacity;  // Power of 2 (e.g. 1048576)
  uint32_t target_arch;    // 64 for x64, 32 for x86 WoW64
  uint8_t pad_line0[48];

  // Cache line 1 (offset 64): producer MPSC hot counters.
  uint64_t write_reserve;          // Monotonic byte offset reserved via CAS
  uint64_t committed_seq;          // Monotonic committed event counter
  uint64_t dropped_events;         // Dropped events when ring is full
  uint32_t unhook_detected_count;  // Integrity violations detected
  int32_t init_status;             // NTSTATUS from SvHookInit
  uint32_t hooks_installed_count;  // Active hooks count
  uint32_t reserved1;
  uint8_t pad_line1[24];

  // Cache line 2 (offset 128): serialized ChildInjectSlot.
  uint32_t child_lock;            // Atomic spinlock (0=free, 1=busy)
  uint32_t child_request_seq;     // Monotonic request sequence (release-stored last)
  uint32_t child_pid;             // Child process ID
  uint32_t child_tid;             // Child primary thread ID
  uint32_t child_is_wow64;        // 1 if child is WoW64 x86, else 0
  uint32_t child_flags;           // Caller flags (bit 0 = caller_wanted_suspended)
  uint64_t child_process_handle;  // Raw handle value in parent process
  uint64_t child_thread_handle;   // Raw handle value in parent process
  uint8_t pad_tail[kSvDataRingHeaderSizeBytes - 168u];
} SvDataRingHeader;

// 8-byte aligned record framing header inside the MPSC ring buffer.
// Producer writes all header/body bytes FIRST, then release-stores
// commit_pos = (record_monotonic_offset + 1).
// Consumer at monotonic `cursor` reads commit_pos with acquire semantics:
// the record is ready if and only if commit_pos == (cursor + 1).
// This eliminates stale-lap races while keeping DataRing PAGE_READONLY in consumer.
typedef struct SvRingRecordHeader {
  uint32_t total_size;    // Total 8-byte aligned bytes (header + payload)
  uint16_t record_kind;   // SvRecordKind
  uint16_t header_flags;  // Reserved / flags
  uint64_t sequence;      // Monotonic event sequence (0 for pad_wrap)
  uint64_t commit_pos;    // Release-stored (record_pos + 1) when committed
} SvRingRecordHeader;

// Fixed body for kSvRecordKindApiEvent, immediately followed by UTF-8 payload:
// [arg1_bytes (arg1_len)][arg2_bytes (arg2_len)][detail_bytes (detail_len)]
// padded with zero bytes up to total_size.
typedef struct SvApiEventRecord {
  uint64_t timestamp_filetime;  // UTC FILETIME from NtQuerySystemTime
  uint32_t tid;                 // Calling thread ID
  uint32_t api_id;              // SvApiId
  uint16_t category;            // SvApiCategory
  uint16_t event_flags;         // kSvEventFlag*
  int32_t ntstatus_or_ret;      // NTSTATUS or Win32/int return value
  uint32_t caller_trust_tier;   // SvCallerTrustTier
  uint32_t caller_rva;          // RVA inside caller image (0 if unbacked)
  uint16_t arg1_len;            // UTF-8 byte length of arg1
  uint16_t arg2_len;            // UTF-8 byte length of arg2
  uint16_t detail_len;          // UTF-8 byte length of detail
  uint16_t reserved;
  uint64_t aux_value;  // API-specific numeric attribute
} SvApiEventRecord;

// Fixed body for kSvRecordKindMemoryPayload, immediately followed by
// `captured_bytes` (<= kSvMaxMemoryPayloadChunkBytes) raw payload bytes.
typedef struct SvMemoryPayloadRecord {
  uint64_t timestamp_filetime;  // UTC FILETIME from NtQuerySystemTime
  uint32_t tid;                 // Calling thread ID
  uint32_t reason;              // SvMemoryPayloadReason
  uint64_t base_address;        // Base VA of extracted memory region
  uint64_t region_size;         // Full size of memory region
  uint32_t captured_bytes;      // Raw byte count following this struct (<= 32768)
  uint32_t target_pid;          // Owning PID (current or remote target)
  uint32_t caller_trust_tier;   // SvCallerTrustTier
  uint32_t caller_rva;          // Caller RVA inside image (0 if unbacked)
} SvMemoryPayloadRecord;

// Fixed body for kSvRecordKindSecuritySignal, immediately followed by
// `detail_len` UTF-8 bytes of signal summary/detail.
typedef struct SvSecuritySignalRecord {
  uint64_t timestamp_filetime;  // UTC FILETIME from NtQuerySystemTime
  uint32_t tid;                 // Calling thread ID
  uint32_t signal_code_id;      // SvSignalCode
  uint16_t severity;            // SvSignalSeverity
  uint16_t score;               // Confidence/risk score (0..100)
  uint32_t caller_trust_tier;   // SvCallerTrustTier
  uint32_t caller_rva;          // Caller RVA inside image (0 if unbacked)
  uint16_t detail_len;          // UTF-8 byte length of detail text
  uint16_t reserved;
  uint64_t aux_value;  // Signal-specific numeric value
} SvSecuritySignalRecord;

// Passed by the 3-arg PPS_APC_ROUTINE bootstrap stub to SvHookInit(block).
// Uses fixed-width uint64_t handles/addresses so the layout is identical across
// x64 injector and both x64 and x86 WoW64 targets.
typedef struct SvBootstrapBlock {
  uint32_t magic;                                   // kSvBootstrapMagic
  uint32_t version;                                 // kSvHookAbiVersion
  uint32_t struct_size;                             // sizeof(SvBootstrapBlock)
  uint32_t init_flags;                              // kSvBootstrapFlag*
  uint64_t control_section_handle;                  // Duplicated RO section handle
  uint64_t data_section_handle;                     // Duplicated RW section handle
  uint64_t data_ready_event_handle;                 // Duplicated EVENT_MODIFY_STATE handle
  uint64_t inject_ack_event_handle;                 // Duplicated SYNCHRONIZE handle
  uint64_t fn_ldr_load_dll;                         // Target-arch ntdll!LdrLoadDll address
  uint64_t fn_ldr_get_procedure_address;            // Target-arch ntdll!LdrGetProcedureAddress
  uint64_t out_module_base;                         // Filled by APC stub after LdrLoadDll
  int32_t out_status;                               // Filled by APC stub / SvHookInit
  uint32_t dll_path_length_bytes;                   // Byte length of dll_path_buf (excl. NUL)
  char init_export_name[32];                        // ASCII "SvHookInit"
  uint16_t dll_path_buf[kSvBootstrapMaxPathChars];  // UTF-16LE absolute DLL path
  uint32_t reserved_tail;
} SvBootstrapBlock;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(SvControlPage) == kSvControlPageSizeBytes,
               "SvControlPage must be exactly 4096 bytes");
_Static_assert(offsetof(SvControlPage, read_cursor) == 24u,
               "SvControlPage.read_cursor offset mismatch");
_Static_assert(offsetof(SvControlPage, kill_switch) == 32u,
               "SvControlPage.kill_switch offset mismatch");
_Static_assert(offsetof(SvControlPage, last_inject_ack_seq) == 40u,
               "SvControlPage.last_inject_ack_seq offset mismatch");

_Static_assert(sizeof(SvDataRingHeader) == kSvDataRingHeaderSizeBytes,
               "SvDataRingHeader must be exactly 4096 bytes");
_Static_assert(offsetof(SvDataRingHeader, write_reserve) == 64u,
               "SvDataRingHeader.write_reserve must start on cache line 1");
_Static_assert(offsetof(SvDataRingHeader, child_lock) == 128u,
               "SvDataRingHeader.child_lock must start on cache line 2");
_Static_assert(offsetof(SvDataRingHeader, child_process_handle) == 152u,
               "SvDataRingHeader.child_process_handle offset mismatch");

_Static_assert(sizeof(SvRingRecordHeader) == 24u, "SvRingRecordHeader must be 24 bytes");
_Static_assert(offsetof(SvRingRecordHeader, commit_pos) == 16u,
               "SvRingRecordHeader.commit_pos offset mismatch");

_Static_assert(sizeof(SvApiEventRecord) == 48u, "SvApiEventRecord must be 48 bytes");
_Static_assert(offsetof(SvApiEventRecord, aux_value) == 40u,
               "SvApiEventRecord.aux_value offset mismatch");

_Static_assert(sizeof(SvMemoryPayloadRecord) == 48u, "SvMemoryPayloadRecord must be 48 bytes");
_Static_assert(offsetof(SvMemoryPayloadRecord, base_address) == 16u,
               "SvMemoryPayloadRecord.base_address offset mismatch");
_Static_assert(offsetof(SvMemoryPayloadRecord, captured_bytes) == 32u,
               "SvMemoryPayloadRecord.captured_bytes offset mismatch");

_Static_assert(sizeof(SvSecuritySignalRecord) == 40u, "SvSecuritySignalRecord must be 40 bytes");
_Static_assert(offsetof(SvSecuritySignalRecord, signal_code_id) == 12u,
               "SvSecuritySignalRecord.signal_code_id offset mismatch");
_Static_assert(offsetof(SvSecuritySignalRecord, aux_value) == 32u,
               "SvSecuritySignalRecord.aux_value offset mismatch");

_Static_assert(sizeof(SvBootstrapBlock) == 640u, "SvBootstrapBlock must be exactly 640 bytes");
_Static_assert(offsetof(SvBootstrapBlock, control_section_handle) == 16u,
               "SvBootstrapBlock.control_section_handle offset mismatch");
_Static_assert(offsetof(SvBootstrapBlock, fn_ldr_load_dll) == 48u,
               "SvBootstrapBlock.fn_ldr_load_dll offset mismatch");
_Static_assert(offsetof(SvBootstrapBlock, out_module_base) == 64u,
               "SvBootstrapBlock.out_module_base offset mismatch");
_Static_assert(offsetof(SvBootstrapBlock, init_export_name) == 80u,
               "SvBootstrapBlock.init_export_name offset mismatch");
_Static_assert(offsetof(SvBootstrapBlock, dll_path_buf) == 112u,
               "SvBootstrapBlock.dll_path_buf offset mismatch");
#endif

#ifdef __cplusplus
}
#endif

#endif  // SANDVISOR_HOOK_INCLUDE_SV_HOOK_ABI_H_
