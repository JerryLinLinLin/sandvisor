#ifndef SANDVISOR_HOOK_SRC_SV_MODULE_HOOKS_H_
#define SANDVISOR_HOOK_SRC_SV_MODULE_HOOKS_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <sal.h>
#include <winternl.h>

#include "../include/sv_hook_abi.h"
#include "sv_caller.h"
#include "sv_tlv_encoder.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum SvModuleId {
  kSvModUnknown = 0,
  kSvModNtdll = 1,
  kSvModKernelBase = 2,
  kSvModKernel32 = 3,
  kSvModUser32 = 4,
  kSvModGdi32 = 5,
  kSvModAdvapi32 = 6,
  kSvModSechost = 7,
  kSvModBcrypt = 8,
  kSvModNcrypt = 9,
  kSvModCrypt32 = 10,
  kSvModCryptsp = 11,
  kSvModWinHttp = 12,
  kSvModWinInet = 13,
  kSvModWs2_32 = 14,
  kSvModDnsApi = 15,
  kSvModShell32 = 16,
  kSvModUrlmon = 17,
  kSvModWtsApi32 = 18,
  kSvModIphlpApi = 19,
  kSvModAmsi = 20,
  kSvModClrJit = 21,
  kSvModOle32 = 22,
  kSvModCombase = 23,
  kSvModDbghelp = 24,
  kSvModNetApi32 = 25,
  kSvModMpr = 26,
  kSvModOpenSsl = 27,
  kSvModNss = 28,
  kSvModRstrtMgr = 29,
  kSvModVssApi = 30,
  kSvModVaultCli = 31,
  kSvModSspiCli = 32,
  kSvModMsQuic = 33,
  kSvModSetupApi = 34,
  kSvModPowrProf = 35,
  kSvModDxgi = 36,
  kSvModJscript9Legacy = 37,
  kSvModJscript9 = 38,
  kSvModJscript = 39,
  kSvModVbscript = 40,
  kSvModMscoree = 41,
  kSvModCoreClr = 42,
  kSvModHostFxr = 43,
} SvModuleId;

enum {
  kSvMaxEtwGuardSlots = 5u,   // EtwEventWrite, Full, Ex, Transfer, NtTraceEvent
  kSvMaxAmsiGuardSlots = 4u,  // AmsiScanBuffer, AmsiScanString, AmsiOpenSession, AmsiInitialize
  kSvMaxGuardSnapBytes = 32u,
};

typedef struct SvIntegrityGuardSlot {
  const char* name;
  PVOID addr;
  uint32_t generation;
  uint8_t snap_len;    // Valid prefix length in orig_bytes (8 for ETW, 32 for AMSI)
  uint8_t span_bytes;  // Function span in bytes for HWBP range matching
  bool valid;
  uint8_t reserved;
  uint8_t orig_bytes[kSvMaxGuardSnapBytes];
} SvIntegrityGuardSlot;

typedef struct SvAmsiGuardSnapshot {
  uint32_t generation;
  uint32_t slot_count;
  uintptr_t amsi_base;
  uintptr_t amsi_end;
  SvIntegrityGuardSlot slots[kSvMaxAmsiGuardSlots];
} SvAmsiGuardSnapshot;

typedef struct SvHookSpec {
  const char* export_name;
  const char* display_name;
  void* detour_fn;
  void** orig_slot;
  bool defer_last;
} SvHookSpec;

typedef struct SvPeExportInfo {
  uint32_t size_of_image;
  uint32_t export_dir_rva;
  uint32_t export_dir_size;
  uint32_t num_names;
  uint32_t num_functions;
  uint32_t addr_of_functions;
  uint32_t addr_of_names;
  uint32_t addr_of_ordinals;
  size_t dll_name_len;
  char dll_name[64];
} SvPeExportInfo;

// Records our own DLL instance handle (called from SvDllMain on DLL_PROCESS_ATTACH).
void SvModuleHooksSetSelfModule(_In_opt_ PVOID module_base);

// Returns our own DLL base address (NULL if not recorded).
_Ret_maybenull_ PVOID SvModuleHooksGetSelfModule(void);

// Returns our own DLL [start, end) image range (0, 0 if not recorded).
void SvModuleHooksGetSelfRange(_Out_ uintptr_t* start, _Out_ uintptr_t* end);

// Walks already-loaded PEB->Ldr->InMemoryOrderModuleList, installs all matching hooks
// in one immutable W^X startup batch slab, and registers LdrRegisterDllNotification
// for dynamically loaded DLLs. Must be called from SvHookInit outside LdrpLoaderLock.
NTSTATUS SvHooksInstallAll(_Out_ uint32_t* out_installed_count);

// Serialized dynamic installation of a single non-exported hook (e.g. clrjit compileMethod).
_Success_(NT_SUCCESS(return)) NTSTATUS
    SvModuleInstallSingleDynamicHook(_In_z_ const char* name, _In_opt_ void* module_base,
                                     _In_ void* target_addr, _In_ void* detour_addr,
                                     _Outptr_ void** out_trampoline);

// Same as SvModuleInstallSingleDynamicHook, but atomically verifies *guard_gen == expected_gen
// after acquiring g_batch_lock (closing concurrent DLL-unload TOCTOU with OnLdrDllNotification).
_Success_(NT_SUCCESS(return)) NTSTATUS SvModuleInstallSingleDynamicHookGuarded(
    _In_z_ const char* name, _In_opt_ void* module_base, _In_ void* target_addr,
    _In_ void* detour_addr, _Outptr_ void** out_trampoline,
    _In_opt_ volatile const uint32_t* guard_gen, _In_ uint32_t expected_gen);

// SEH-protected PE Export Directory helpers (safe under Loader Lock, detects forwarders).
_Success_(return) bool SvPeGetExportInfo(_In_ PVOID module_base, _Out_ SvPeExportInfo* out_info);

_Ret_maybenull_ PVOID SvPeResolveExport(_In_ PVOID module_base, _In_ const SvPeExportInfo* exp_info,
                                        _In_z_ const char* func_name);

// Checks whether an address falls within ntdll.dll, kernel32.dll, or kernelbase.dll.
bool SvModuleIsSystemCoreAddress(_In_opt_ const void* addr,
                                 _Outptr_opt_result_maybenull_ const char** out_dll_name,
                                 _Out_opt_ uint16_t* out_name_len);

// Checks whether an address falls within a non-executable data section (.mrdata / .data)
// of ntdll.dll (Early Cascade targets g_ShimsEnabled / g_pfnSE_DllLoaded in data sections,
// whereas Chromium sandbox patches executable .text stubs).
bool SvModuleIsNtdllDataAddress(_In_opt_ const void* addr);

// Retrieves captured ntdll!EtwEventWrite address and initial 8-byte prologue snapshot.
bool SvModuleGetEtwEventWriteInfo(_Outptr_result_maybenull_ PVOID* out_addr,
                                  _Out_writes_bytes_(8) uint8_t out_orig_bytes[8]);

// Retrieves all captured ntdll ETW integrity guard slots
// (EtwEventWrite/Full/Ex/Transfer/NtTraceEvent).
void SvModuleGetEtwGuardSlots(_Outptr_result_buffer_(*out_count)
                                  const SvIntegrityGuardSlot** out_slots,
                              _Out_ uint32_t* out_count);

// Retrieves all captured amsi.dll integrity guard slots (32-byte snapshots across
// AmsiScanBuffer, AmsiScanString, AmsiOpenSession, AmsiInitialize) and loaded image range.
bool SvModuleGetAmsiGuardSnapshot(_Out_ SvAmsiGuardSnapshot* out_snapshot);

// Retrieves the loaded amsi.dll [start, end) image range (returns false if not loaded).
bool SvModuleGetAmsiImageRange(_Out_ uintptr_t* start, _Out_ uintptr_t* end);

// Shared bounded SEH string & preview helpers (keep all hook frames < 1024 bytes).
uint16_t SvHookReadWideToUtf8(_In_opt_ const uint16_t* wide_ptr,
                              _Out_writes_bytes_to_(out_cap, return) char* out_buf,
                              _In_ size_t out_cap, _Inout_opt_ uint16_t* io_flags);

uint16_t SvHookReadUsToUtf8(_In_opt_ const UNICODE_STRING* us_ptr,
                            _Out_writes_bytes_to_(out_cap, return) char* out_buf,
                            _In_ size_t out_cap, _Inout_opt_ uint16_t* io_flags);

uint16_t SvHookReadObjAttrPath(_In_opt_ const OBJECT_ATTRIBUTES* oa_ptr,
                               _Out_writes_bytes_to_(out_cap, return) char* out_buf,
                               _In_ size_t out_cap, _Inout_opt_ uint16_t* io_flags);

uint16_t SvHookReadAnsiToUtf8(_In_opt_ const char* ansi_ptr,
                              _Out_writes_bytes_to_(out_cap, return) char* out_buf,
                              _In_ size_t out_cap, _Inout_opt_ uint16_t* io_flags);

uint16_t SvHookReadBufferPreview(_In_opt_ const void* buf_ptr, _In_ size_t buf_len,
                                 _Out_writes_bytes_to_(out_cap, return) char* out_buf,
                                 _In_ size_t out_cap);

uint32_t SvHookQueryPidFromProcessHandle(_In_opt_ HANDLE process_handle);

void SvHookQueryPidTidFromThreadHandle(_In_opt_ HANDLE thread_handle, _Out_ uint32_t* out_pid,
                                       _Out_ uint32_t* out_tid);

// Returns true when token is NULL, an AppContainer token, a restricted sandbox token
// (CreateRestrictedToken / Chromium renderer sandbox), or below Medium integrity.
bool SvHookIsSandboxDowngradeToken(_In_opt_ HANDLE token);

// Returns true when a thread that takes token stays who the process is: the same user in the same
// logon session, with the same groups and integrity level, and with no privilege that the process
// token lacks. Whether a privilege is switched on does not matter. Returns false when a query
// fails, such as for a handle without TOKEN_QUERY.
bool SvHookIsOwnLogonToken(_In_ HANDLE token);

// Publishes an API event with caller provenance (defaults detail to caller_module if NULL)
// and periodically triggers throttled hook & ETW integrity verification.
void SvHookPublishWithCaller(
    _In_ SvApiId api_id, _In_ SvApiCategory category, _In_ uint16_t event_flags,
    _In_ int32_t ntstatus_or_ret, _In_ const SvCallerInfo* caller, _In_ uint64_t aux_value,
    _In_reads_bytes_opt_(arg1_len) const void* arg1, _In_ uint16_t arg1_len,
    _In_reads_bytes_opt_(arg2_len) const void* arg2, _In_ uint16_t arg2_len,
    _In_reads_bytes_opt_(detail_len) const void* detail, _In_ uint16_t detail_len);

// Publishes a Compact Binary TLV v2 API event with caller module provenance and throttled
// hook & ETW integrity verification.
void SvHookPublishTlvWithCaller(_In_ SvApiId api_id, _In_ SvApiCategory category,
                                _In_ uint16_t event_flags, _In_ int32_t ntstatus_or_ret,
                                _In_ const SvCallerInfo* caller, _In_ uint64_t aux_value,
                                _In_ const SvTlvBuilder* tlv);

// Per-category hook catalog providers (implemented across the 6 modular .c files).
void SvHooksProcessGetSpecs(_In_ SvModuleId mod_id,
                            _Outptr_result_buffer_maybenull_(*out_count)
                                const SvHookSpec** out_specs,
                            _Out_ size_t* out_count);

void SvHooksFileRegGetSpecs(_In_ SvModuleId mod_id,
                            _Outptr_result_buffer_maybenull_(*out_count)
                                const SvHookSpec** out_specs,
                            _Out_ size_t* out_count);

void SvHooksCryptoTlsGetSpecs(_In_ SvModuleId mod_id,
                              _Outptr_result_buffer_maybenull_(*out_count)
                                  const SvHookSpec** out_specs,
                              _Out_ size_t* out_count);

void SvHooksNetworkGetSpecs(_In_ SvModuleId mod_id,
                            _Outptr_result_buffer_maybenull_(*out_count)
                                const SvHookSpec** out_specs,
                            _Out_ size_t* out_count);

void SvHooksEvasionUnhookGetSpecs(_In_ SvModuleId mod_id,
                                  _Outptr_result_buffer_maybenull_(*out_count)
                                      const SvHookSpec** out_specs,
                                  _Out_ size_t* out_count);

void SvHooksScriptComGetSpecs(_In_ SvModuleId mod_id,
                              _Outptr_result_buffer_maybenull_(*out_count)
                                  const SvHookSpec** out_specs,
                              _Out_ size_t* out_count);

// Unhook, ETW, AMSI & HWBP integrity verifiers implemented in sv_hooks_evasion_unhook.c.
void SvVerifyHookIntegrity(_In_ const SvCallerInfo* caller, _In_ bool force);

// Time-paced / cooldown-deduped integrity sweep triggers implemented in sv_module_hooks.c.
void SvHookTriggerIntegrityCheck(_In_ const SvCallerInfo* caller);

void SvHookTriggerIntegrityCheckSysRelock(_In_ const SvCallerInfo* caller);

bool SvHookIsExitIntegrityChecked(void);

void SvHookTriggerIntegrityCheckBeforeExit(_In_ const SvCallerInfo* caller);

void SvCheckContextHwbpTamper(_In_opt_ const CONTEXT* context, _In_ bool is_self_proc,
                              _In_ const void* ret_addr);

bool SvMarkAmsiProtectTamperOnce(void);

// Multi-CLR JIT & .NET mapped-cache helpers implemented in sv_hooks_script_com.c.
void SvHooksClrJitStageModuleLocked(_In_ PVOID module_base, _In_ const SvPeExportInfo* exp);
void SvHooksClrJitAttachExistingSlots(void);
void SvHooksClrJitNotifyModuleUnloaded(_In_ PVOID unloaded_base);
bool SvHooksClrJitHasActiveHook(void);
void SvHooksClrInvalidateCodeHeapCache(_In_opt_ const void* alloc_base);
bool SvHooksDotNetHasMappedCache(void);
void SvHooksDotNetInvalidateMappedCache(_In_opt_ const void* alloc_base);

#ifdef __cplusplus
}
#endif

#endif  // SANDVISOR_HOOK_SRC_SV_MODULE_HOOKS_H_
