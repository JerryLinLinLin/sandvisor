#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <intrin.h>
#include <sal.h>

#include "../include/sv_hook_abi.h"
#include "sv_atomics.h"
#include "sv_caller.h"
#include "sv_crt_runtime.h"
#include "sv_module_hooks.h"
#include "sv_ntapi.h"
#include "sv_rate_limit.h"
#include "sv_reentrancy.h"
#include "sv_ring.h"
#include "sv_seh.h"
#include "sv_syscall_ic.h"
#include "sv_tlv_encoder.h"
#include "sv_trampoline.h"

// Minimal CLR CORINFO_METHOD_INFO stable prefix (first 4 fields across .NET 4.8 and .NET 6-10).
typedef struct SvCorInfoMethodPrefix {
  PVOID ftn;
  PVOID scope;
  uint8_t* il_code;
  uint32_t il_code_size;
} SvCorInfoMethodPrefix;

// Minimal NETRESOURCEW prefix for WNetAddConnection2W.
typedef struct SvNetResourceWPrefix {
  DWORD scope;
  DWORD type;
  DWORD display_type;
  DWORD usage;
  LPWSTR local_name;
  LPWSTR remote_name;
} SvNetResourceWPrefix;

// Minimal COM structs matching Windows SDK objidlbase.h (zero COM header/import deps).
typedef struct SvCoServerInfo {
  DWORD reserved1;
  LPWSTR name;
  PVOID auth_info;
  DWORD reserved2;
} SvCoServerInfo;

typedef struct SvMultiQi {
  const GUID* iid;
  PVOID itf;
  HRESULT hr;
} SvMultiQi;

// 8-slot address-keyed dynamic inline hook table for in-proc COM implementations.
// NEVER mutates .rdata COM vtables and NEVER hooks oleaut32/combase/rpcrt4 stubless proxies.
enum {
  kSvAmsiCacheSize = 64u,
  kSvAmsiInlineDumpThreshold = 256u,
  kSvAmsiMaxStringMeasureChars = 1048576u,  // Up to 2 MiB UTF-16LE AMSI string scan
  kSvClrJitSlots = 4u,
  kSvClrCodeHeapCacheSlots = 8u,
  kSvClrJitImageMethodCap = 64u,
  kSvDotNetPeCacheSize = 64u,
  kSvDotNetMappedCacheSize = 4u,
  kSvDotNetJitRateLimitSlot = 13u,
  kSvDotNetJitRateCapPerWindow = 32u,
  kSvDotNetScanMaxPages = 1024u,  // Up to 4 MiB backward within allocation
  kSvDotNetSubPageMaxPages = 256u,
  kSvDotNetPeMaxSize = 64u * 1024u * 1024u,
  kSvDotNetMaxSections = 96u,
  kSvComDynSlots = 8u,
  kSvVssDeleteSnapshotsVtblSlot = 39u,
  kSvWbemConnectServerVtblSlot = 3u,
  kSvWbemExecQueryVtblSlot = 20u,
  kSvWbemExecMethodVtblSlot = 24u,
  kSvActiveScriptParseTextVtblSlot = 5u,
};

typedef struct SvClrJitSlot {
  void* module_base;
  void* get_jit_export;
  void* orig_get_jit;
  void* orig_compile_method;
  void* vtable_slot_addr;
  uint8_t is_coreclr_x86;
  uint8_t compile_hooked;
  uint16_t reserved;
  volatile uint32_t compile_hook_in_progress;
  volatile uint32_t generation;
} SvClrJitSlot;

typedef struct SvClrCodeHeapRange {
  volatile uint32_t seq;
  uintptr_t alloc_base;
  uintptr_t start;
  uintptr_t end;
} SvClrCodeHeapRange;

typedef struct SvComDynSlot {
  void* target_fn;
  void* orig_trampoline;
} SvComDynSlot;

typedef struct SvDotNetPeCacheEntry {
  volatile uint64_t base_va;
  volatile uint32_t pe_size;
  uint32_t reserved;
} SvDotNetPeCacheEntry;

typedef struct SvDotNetNegCacheEntry {
  volatile uint64_t scope_key;
} SvDotNetNegCacheEntry;

_Static_assert((kSvDotNetPeCacheSize & (kSvDotNetPeCacheSize - 1u)) == 0u,
               "kSvDotNetPeCacheSize must be a power of two");
_Static_assert((kSvDotNetMappedCacheSize & (kSvDotNetMappedCacheSize - 1u)) == 0u,
               "kSvDotNetMappedCacheSize must be a power of two");
_Static_assert((kSvClrCodeHeapCacheSlots & (kSvClrCodeHeapCacheSlots - 1u)) == 0u,
               "kSvClrCodeHeapCacheSlots must be a power of two");

static volatile uint64_t g_amsi_hashes[kSvAmsiCacheSize];
static SvClrJitSlot g_clr_jit_slots[kSvClrJitSlots];
static volatile uint32_t g_clr_jit_lock = 0u;
static volatile uint32_t g_clrjit_active_hooks = 0u;
static volatile uint32_t g_clrjit_image_log_count = 0u;
static SvClrCodeHeapRange g_clr_code_heap_cache[kSvClrCodeHeapCacheSlots];
static volatile uint32_t g_clr_code_heap_cursor = 0u;
static volatile uint32_t g_clr_code_heap_lock = 0u;
static volatile uint32_t g_clr_code_heap_count = 0u;
static SvDotNetPeCacheEntry g_dotnet_pe_cache[kSvDotNetPeCacheSize];
static SvDotNetNegCacheEntry g_dotnet_neg_cache[kSvDotNetPeCacheSize];
static volatile uint64_t g_dotnet_mapped_cache[kSvDotNetMappedCacheSize];
static volatile uint32_t g_dotnet_mapped_cache_cursor = 0u;
static volatile uint32_t g_dotnet_mapped_cache_count = 0u;
static volatile uint32_t g_dotnet_mapped_cache_lock = 0u;
static uint32_t g_dotnet_pe_next_idx = 0u;
static uint32_t g_dotnet_neg_next_idx = 0u;
static volatile uint32_t g_dotnet_pe_lock = 0u;
static volatile uint32_t g_com_dyn_lock = 0u;
static void* volatile g_fn_winrt_get_string_raw_buf = NULL;

#if defined(_M_IX86)
extern void __cdecl SvClrCompileMethodThiscallSlot0X86(void);
extern void __cdecl SvClrCompileMethodThiscallSlot1X86(void);
extern void __cdecl SvClrCompileMethodThiscallSlot2X86(void);
extern void __cdecl SvClrCompileMethodThiscallSlot3X86(void);
extern int __stdcall SvCallThiscall5X86(_In_ void* fn, _In_ PVOID this_ptr, _In_ PVOID comp_hnd,
                                        _In_ PVOID method_info, _In_ unsigned int flags,
                                        _Out_opt_ uint8_t** entry_address,
                                        _Out_opt_ uint32_t* native_size_of_code);
int __stdcall SvClrCompileMethodCoreClrSlotX86(_In_ uint32_t slot_idx, _In_ PVOID this_ptr,
                                               _In_ PVOID comp_hnd, _In_ PVOID method_info,
                                               _In_ unsigned int flags,
                                               _Out_opt_ uint8_t** entry_address,
                                               _Out_opt_ uint32_t* native_size_of_code,
                                               _In_ const void* ret_addr);
#endif

static SvComDynSlot g_vss_delete_slots[kSvComDynSlots];
static SvComDynSlot g_wbem_connect_slots[kSvComDynSlots];
static SvComDynSlot g_wbem_exec_query_slots[kSvComDynSlots];
static SvComDynSlot g_wbem_exec_method_slots[kSvComDynSlots];
static SvComDynSlot g_active_script_parse_slots[kSvComDynSlots];

// High-interest COM CLSIDs and IIDs.
static const GUID kSvClsidWbemLocator = {
    0x4590F811u, 0x1D3Au, 0x11D0u, {0x89u, 0x1Fu, 0x00u, 0xAAu, 0x00u, 0x4Bu, 0x2Eu, 0x24u}};
static const GUID kSvClsidTaskScheduler = {
    0x0F87369Fu, 0xA4E5u, 0x4CFCu, {0xBDu, 0x3Eu, 0x73u, 0xE6u, 0x15u, 0x45u, 0x72u, 0xDDu}};
static const GUID kSvClsidShellLink = {
    0x00021401u, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}};
static const GUID kSvClsidShellWindows = {
    0x9BA05972u, 0xF6A8u, 0x11CFu, {0xA4u, 0x42u, 0x00u, 0xA0u, 0xC9u, 0x0Au, 0x8Fu, 0x39u}};
static const GUID kSvClsidJScript = {
    0xF414C260u, 0x6AC0u, 0x11CFu, {0xB6u, 0xD1u, 0x00u, 0xAAu, 0x00u, 0xBBu, 0xBBu, 0x58u}};
static const GUID kSvClsidVBScript = {
    0xB54F3741u, 0x5B07u, 0x11CFu, {0xA4u, 0xB0u, 0x00u, 0xAAu, 0x00u, 0x4Au, 0x55u, 0xE8u}};

// Chromium/Edge/Brave App-Bound Encryption IElevator CLSIDs (signal-only; never patch proxies!).
static const GUID kSvClsidChromeElevator = {
    0x708860E0u, 0xF641u, 0x4611u, {0x88u, 0x95u, 0x7Du, 0x86u, 0x7Du, 0xD3u, 0x67u, 0x5Bu}};
static const GUID kSvClsidEdgeElevator1 = {
    0x1FCBE96Cu, 0x1697u, 0x43AFu, {0x91u, 0x40u, 0x28u, 0x97u, 0xC7u, 0xC6u, 0x97u, 0x67u}};
static const GUID kSvClsidEdgeElevator2 = {
    0xC9C2B807u, 0x7731u, 0x4F34u, {0x81u, 0xB7u, 0x44u, 0xFFu, 0x77u, 0x79u, 0x52u, 0x2Bu}};
static const GUID kSvClsidBraveElevator = {
    0x576B31AFu, 0x6369u, 0x4B6Bu, {0x85u, 0x60u, 0xE4u, 0xB2u, 0x03u, 0xA9u, 0x7Au, 0x8Bu}};

// COM interface IIDs for safe in-proc resolution.
static const GUID kSvIidWbemLocator = {
    0xDC12A687u, 0x737Fu, 0x11CFu, {0x88u, 0x4Du, 0x00u, 0xAAu, 0x00u, 0x4Bu, 0x2Eu, 0x24u}};
#if defined(_M_AMD64)
static const GUID kSvIidActiveScriptParse = {
    0xC7EF7658u, 0xE1EEu, 0x480Eu, {0x97u, 0xEAu, 0xD5u, 0x2Cu, 0xB4u, 0xD7u, 0x6Du, 0x17u}};
#else
static const GUID kSvIidActiveScriptParse = {
    0xBB1A2AE2u, 0xA4F9u, 0x11CFu, {0x8Fu, 0x20u, 0x00u, 0x80u, 0x5Fu, 0x2Cu, 0xD0u, 0x64u}};
#endif

// ---------------------------------------------------------------------------
// Function Pointer Typedefs & Orig Slots
// ---------------------------------------------------------------------------

typedef HRESULT(WINAPI* SvAmsiScanBufferFn)(_In_ PVOID amsi_ctx, _In_ PVOID buffer,
                                            _In_ ULONG length, _In_opt_ LPCWSTR content_name,
                                            _In_opt_ PVOID amsi_session, _Out_ PULONG result);

typedef HRESULT(WINAPI* SvAmsiScanStringFn)(_In_ PVOID amsi_ctx, _In_ LPCWSTR string,
                                            _In_opt_ LPCWSTR content_name,
                                            _In_opt_ PVOID amsi_session, _Out_ PULONG result);

typedef PVOID(WINAPI* SvClrGetJitFn)(void);

typedef int(WINAPI* SvClrCompileMethodFn)(_In_ PVOID this_ptr, _In_ PVOID comp_hnd,
                                          _In_ PVOID method_info, _In_ unsigned int flags,
                                          _Out_ uint8_t** entry_address,
                                          _Out_ uint32_t* native_size_of_code);

typedef HRESULT(WINAPI* SvClrCreateInstanceFn)(_In_ const GUID* clsid, _In_ const GUID* riid,
                                               _Out_ PVOID* pp_interface);

typedef HRESULT(WINAPI* SvCorBindToRuntimeExFn)(_In_opt_ LPCWSTR version,
                                                _In_opt_ LPCWSTR build_flavor,
                                                _In_ DWORD startup_flags, _In_ const GUID* rclsid,
                                                _In_ const GUID* riid, _Out_ PVOID* ppv);

typedef int(WINAPI* SvCoreClrInitializeFn)(_In_opt_ const char* exe_path,
                                           _In_opt_ const char* app_domain_friendly_name,
                                           _In_ int property_count,
                                           _In_reads_opt_(property_count) const char** prop_keys,
                                           _In_reads_opt_(property_count) const char** prop_values,
                                           _Out_ PVOID* host_handle, _Out_ uint32_t* domain_id);

typedef int32_t(__cdecl* SvHostFxrInitForRuntimeConfigFn)(_In_opt_ LPCWSTR runtime_config_path,
                                                          _In_opt_ const void* parameters,
                                                          _Out_ PVOID* host_context_handle);

typedef int32_t(__cdecl* SvHostFxrInitForCommandLineFn)(_In_ int argc,
                                                        _In_reads_opt_(argc) const LPCWSTR* argv,
                                                        _In_opt_ const void* parameters,
                                                        _Out_ PVOID* host_context_handle);

typedef HRESULT(WINAPI* SvCoCreateInstanceFn)(_In_ const GUID* rclsid, _In_opt_ PVOID unk_outer,
                                              _In_ DWORD cls_context, _In_ const GUID* riid,
                                              _Out_ PVOID* ppv);

typedef HRESULT(WINAPI* SvCoCreateInstanceExFn)(_In_ const GUID* clsid, _In_opt_ PVOID unk_outer,
                                                _In_ DWORD cls_ctx,
                                                _In_opt_ SvCoServerInfo* server_info,
                                                _In_ DWORD count,
                                                _Inout_updates_(count) SvMultiQi* results);

typedef HRESULT(WINAPI* SvCoGetObjectFn)(_In_ LPCWSTR name, _In_opt_ PVOID bind_options,
                                         _In_ const GUID* riid, _Out_ PVOID* ppv);

typedef HRESULT(WINAPI* SvRoActivateInstanceFn)(_In_opt_ PVOID activatable_class_id,
                                                _Out_ PVOID* instance);

typedef HRESULT(WINAPI* SvRoGetActivationFactoryFn)(_In_opt_ PVOID activatable_class_id,
                                                    _In_ const GUID* iid, _Out_ PVOID* factory);

typedef PCWSTR(WINAPI* SvWindowsGetStringRawBufferFn)(_In_opt_ PVOID hstring,
                                                      _Out_opt_ UINT32* length);

typedef HRESULT(WINAPI* SvCreateVssBackupComponentsInternalFn)(_Out_ PVOID* pp_backup);

typedef HRESULT(WINAPI* SvVssDeleteSnapshotsFn)(_In_ PVOID this_ptr, _In_ GUID source_object_id,
                                                _In_ int32_t source_object_type,
                                                _In_ BOOL force_delete,
                                                _Out_ LONG* deleted_snapshots,
                                                _Out_ GUID* nondeleted_snapshot_id);

typedef HRESULT(WINAPI* SvComQueryInterfaceFn)(_In_ PVOID this_ptr, _In_ const GUID* riid,
                                               _Out_ PVOID* ppv);

typedef ULONG(WINAPI* SvComReleaseFn)(_In_ PVOID this_ptr);

typedef HRESULT(WINAPI* SvWbemConnectServerFn)(_In_ PVOID this_ptr, _In_ LPCWSTR network_resource,
                                               _In_opt_ LPCWSTR user, _In_opt_ LPCWSTR password,
                                               _In_opt_ LPCWSTR locale, _In_ LONG security_flags,
                                               _In_opt_ LPCWSTR authority, _In_opt_ PVOID ctx,
                                               _Out_ PVOID* out_namespace);

typedef HRESULT(WINAPI* SvWbemExecQueryFn)(_In_ PVOID this_ptr, _In_ LPCWSTR query_language,
                                           _In_ LPCWSTR query, _In_ LONG flags, _In_opt_ PVOID ctx,
                                           _Out_opt_ PVOID* out_enum);

typedef HRESULT(WINAPI* SvWbemExecMethodFn)(_In_ PVOID this_ptr, _In_ LPCWSTR object_path,
                                            _In_ LPCWSTR method_name, _In_ LONG flags,
                                            _In_opt_ PVOID ctx, _In_opt_ PVOID in_params,
                                            _Inout_opt_ PVOID* out_params,
                                            _Inout_opt_ PVOID* call_result);

typedef HRESULT(WINAPI* SvActiveScriptParseTextFn)(
    _In_ PVOID this_ptr, _In_ LPCWSTR code, _In_opt_ LPCWSTR item_name, _In_opt_ PVOID context,
    _In_opt_ LPCWSTR delimiter, _In_ uintptr_t source_context_cookie,
    _In_ ULONG starting_line_number, _In_ DWORD flags, _Out_opt_ PVOID var_result,
    _Out_opt_ PVOID excep_info);

typedef uint32_t(WINAPI* SvJsRunOrParseScriptFn)(_In_ LPCWSTR script, _In_ uintptr_t source_context,
                                                 _In_opt_ LPCWSTR source_url,
                                                 _Out_opt_ PVOID* result);

typedef uint32_t(WINAPI* SvJsRunSerializedScriptFn)(_In_ LPCWSTR script, _In_ uint8_t* buffer,
                                                    _In_ uintptr_t source_context,
                                                    _In_opt_ LPCWSTR source_url,
                                                    _Out_opt_ PVOID* result);

typedef BOOL(WINAPI* SvMiniDumpWriteDumpFn)(_In_ HANDLE process, _In_ DWORD process_id,
                                            _In_ HANDLE file, _In_ DWORD dump_type,
                                            _In_opt_ PVOID exc_param, _In_opt_ PVOID user_stream,
                                            _In_opt_ PVOID callback);

typedef DWORD(WINAPI* SvNetUserAddFn)(_In_opt_ LPCWSTR server_name, _In_ DWORD level,
                                      _In_ LPBYTE buf, _Out_opt_ LPDWORD parm_err);

typedef DWORD(WINAPI* SvNetLocalGroupAddMembersFn)(_In_opt_ LPCWSTR server_name,
                                                   _In_ LPCWSTR group_name, _In_ DWORD level,
                                                   _In_ LPBYTE buf, _In_ DWORD total_entries);

typedef DWORD(WINAPI* SvWNetAddConnection2WFn)(_In_ SvNetResourceWPrefix* net_res,
                                               _In_opt_ LPCWSTR password, _In_opt_ LPCWSTR username,
                                               _In_ DWORD flags);

static void* g_orig_amsi_scan_buffer = NULL;
static void* g_orig_amsi_scan_string = NULL;
static void* g_orig_clr_create_instance = NULL;
static void* g_orig_cor_bind_to_runtime_ex = NULL;
static void* g_orig_coreclr_initialize = NULL;
static void* g_orig_hostfxr_init_config = NULL;
static void* g_orig_hostfxr_init_cmdline = NULL;
static void* g_orig_co_create_instance = NULL;
static void* g_orig_co_create_instance_ex = NULL;
static void* g_orig_co_get_object = NULL;
static void* g_orig_ro_activate_instance = NULL;
static void* g_orig_ro_get_activation_factory = NULL;
static void* g_orig_create_vss_backup_components = NULL;
static void* g_orig_js9legacy_run_script = NULL;
static void* g_orig_js9legacy_parse_script = NULL;
static void* g_orig_js9legacy_run_serialized = NULL;
static void* g_orig_js9_run_script = NULL;
static void* g_orig_js9_parse_script = NULL;
static void* g_orig_js9_run_serialized = NULL;
static void* g_orig_minidump_write_dump = NULL;
static void* g_orig_net_user_add = NULL;
static void* g_orig_net_local_group_add = NULL;
static void* g_orig_wnet_add_connection2_w = NULL;

// ---------------------------------------------------------------------------
// Utility & SEH Leaf Helpers
// ---------------------------------------------------------------------------

static LONG ScriptComSehFilter(_In_ DWORD code) {
  if (code == EXCEPTION_ACCESS_VIOLATION || code == EXCEPTION_IN_PAGE_ERROR ||
      code == EXCEPTION_DATATYPE_MISALIGNMENT) {
    return EXCEPTION_EXECUTE_HANDLER;
  }
  return EXCEPTION_CONTINUE_SEARCH;
}

static bool GuidEquals(_In_ const GUID* a, _In_ const GUID* b) {
  return memcmp(a, b, sizeof(GUID)) == 0;
}

static bool IsChromiumAbeClsid(_In_ const GUID* clsid) {
  return GuidEquals(clsid, &kSvClsidChromeElevator) || GuidEquals(clsid, &kSvClsidEdgeElevator1) ||
         GuidEquals(clsid, &kSvClsidEdgeElevator2) || GuidEquals(clsid, &kSvClsidBraveElevator);
}

static bool AmsiIsDuplicateHash(_In_ uint64_t hash) {
  if (hash == 0u) {
    hash = 1u;
  }
  const uint32_t idx = (uint32_t)(hash & (uint64_t)(kSvAmsiCacheSize - 1u));
  if (SvAtomicLoadU64(&g_amsi_hashes[idx]) == hash) {
    return true;
  }
  SvAtomicStoreU64(&g_amsi_hashes[idx], hash);
  return false;
}

static void LockComDyn(void) {
  while (SvAtomicCompareExchangeU32(&g_com_dyn_lock, 1u, 0u) != 0u) {
    SvCpuRelax();
  }
}

static void UnlockComDyn(void) {
  SvAtomicStoreU32(&g_com_dyn_lock, 0u);
}

// Extracts memory payloads <= 32 KiB inline via the MPSC ring, and offloads larger buffers
// (> 32 KiB, up to 16 MiB) asynchronously to the 8-slot lock-free SvMemorySnapshotRing so
// MemorySnapshotWorker reads the full image out-of-process without bloating the MPSC ring.
__declspec(noinline) static bool PublishOrEnqueueMemoryPayload(_In_ SvMemoryPayloadReason reason,
                                                               _In_opt_ const void* base_ptr,
                                                               _In_ uint32_t total_bytes,
                                                               _In_ uint32_t target_pid,
                                                               _In_ const SvCallerInfo* caller) {
  if (base_ptr == NULL || total_bytes == 0u || caller == NULL) {
    return false;
  }
  if (total_bytes <= kSvMaxMemoryPayloadChunkBytes) {
    return SvRingPublishMemoryPayload(reason, (uint64_t)(uintptr_t)base_ptr, (uint64_t)total_bytes,
                                      target_pid, caller->trust_tier, caller->caller_rva, base_ptr,
                                      total_bytes);
  }
  return SvRingRequestMemorySnapshot(target_pid, (uint64_t)(uintptr_t)base_ptr,
                                     (uint64_t)total_bytes, (uint32_t)reason, kSvSnapFlagNone, 0u,
                                     0u);
}

// Leaf SEH helper measuring bounded byte length of a NUL-terminated UTF-16LE string.
__declspec(noinline) static uint32_t SafeMeasureWideBytes(_In_opt_ const uint16_t* str,
                                                          _In_ uint32_t max_chars) {
  if (str == NULL || max_chars == 0u) {
    return 0u;
  }
  uint32_t chars = 0u;
  bool faulted = false;
  __try {
    const volatile uint16_t* p = (const volatile uint16_t*)str;
    while (chars < max_chars && p[chars] != 0u) {
      ++chars;
    }
  } __except (ScriptComSehFilter(GetExceptionCode())) {
    faulted = true;
  }
  (void)faulted;
  return chars * (uint32_t)sizeof(uint16_t);
}

// Verifies fn_addr resides inside one of the explicit allowed in-proc implementation DLLs
// and strictly rejects oleaut32.dll, combase.dll, ole32.dll, rpcrt4.dll, and TaskSchdPS.dll.
__declspec(noinline) _Success_(return) static bool VerifyComImplInAllowedModules(
    _In_opt_ PVOID fn_addr, _In_z_ const char* allowed_a, _In_opt_z_ const char* allowed_b,
    _In_opt_z_ const char* allowed_c, _Outptr_ PVOID* out_mod_base) {
  *out_mod_base = NULL;
  if (fn_addr == NULL || allowed_a == NULL) {
    return false;
  }

  PVOID mod_base = NULL;
  if (RtlPcToFileHeader(fn_addr, &mod_base) == NULL || mod_base == NULL) {
    return false;
  }

  char basename[64] = {0};
  size_t base_len = 0u;

  struct {
    UNICODE_STRING name;
    uint16_t chars[260];
  } mapped = {0};
  SIZE_T ret_len = 0u;

  if (NT_SUCCESS(NtQueryVirtualMemory(SV_NT_CURRENT_PROCESS, fn_addr,
                                      kSvMemoryMappedFilenameInformation, &mapped, sizeof(mapped),
                                      &ret_len)) &&
      mapped.name.Buffer != NULL && mapped.name.Length > 0u) {
    const size_t total_chars = (size_t)(mapped.name.Length / sizeof(uint16_t));
    const uint16_t* wide = (const uint16_t*)mapped.name.Buffer;
    size_t last_sep = 0u;
    bool found_sep = false;
    for (size_t i = 0u; i < total_chars; ++i) {
      if (wide[i] == L'\\' || wide[i] == L'/') {
        last_sep = i;
        found_sep = true;
      }
    }
    const uint16_t* leaf = found_sep ? (wide + last_sep + 1u) : wide;
    const size_t leaf_chars = found_sep ? (total_chars - last_sep - 1u) : total_chars;
    base_len = SvUtf16ToUtf8(leaf, leaf_chars, basename, sizeof(basename) - 1u, NULL);
  } else {
    SvPeExportInfo exp = {0};
    if (SvPeGetExportInfo(mod_base, &exp) && exp.dll_name_len > 0u) {
      base_len = (exp.dll_name_len < sizeof(basename)) ? exp.dll_name_len : (sizeof(basename) - 1u);
      memcpy(basename, exp.dll_name, base_len);
    }
  }

  if (base_len == 0u) {
    return false;
  }

  // Hard denylist: NEVER hook COM/RPC/OLE stubless proxy DLLs.
  if (SvAsciiEqualsIgnoreCase(basename, base_len, "oleaut32.dll", 12u) ||
      SvAsciiEqualsIgnoreCase(basename, base_len, "combase.dll", 11u) ||
      SvAsciiEqualsIgnoreCase(basename, base_len, "ole32.dll", 9u) ||
      SvAsciiEqualsIgnoreCase(basename, base_len, "rpcrt4.dll", 10u) ||
      SvAsciiEqualsIgnoreCase(basename, base_len, "taskschdps.dll", 14u) ||
      SvAsciiEqualsIgnoreCase(basename, base_len, "coml2.dll", 9u)) {
    return false;
  }

  const size_t len_a = SvAsciiLen(allowed_a, 64u);
  bool matched = SvAsciiEqualsIgnoreCase(basename, base_len, allowed_a, len_a);
  if (!matched && allowed_b != NULL) {
    const size_t len_b = SvAsciiLen(allowed_b, 64u);
    matched = SvAsciiEqualsIgnoreCase(basename, base_len, allowed_b, len_b);
  }
  if (!matched && allowed_c != NULL) {
    const size_t len_c = SvAsciiLen(allowed_c, 64u);
    matched = SvAsciiEqualsIgnoreCase(basename, base_len, allowed_c, len_c);
  }

  if (!matched) {
    return false;
  }

  *out_mod_base = mod_base;
  return true;
}

// Registers a target COM implementation address into an 8-slot address-keyed dispatch table.
__declspec(noinline) static void InstallComDynamicSlot(
    _Inout_updates_(kSvComDynSlots) SvComDynSlot slots[kSvComDynSlots],
    _In_reads_(kSvComDynSlots) void* const detours[kSvComDynSlots], _In_z_ const char* name,
    _In_opt_ PVOID mod_base, _In_opt_ PVOID target_fn) {
  if (target_fn == NULL || mod_base == NULL) {
    return;
  }

  // Lock-free fast path: already hooked and active.
  for (uint32_t i = 0u; i < kSvComDynSlots; ++i) {
    if (SvAtomicLoadPtr(&slots[i].target_fn) == target_fn &&
        SvAtomicLoadPtr(&slots[i].orig_trampoline) != NULL) {
      return;
    }
  }

  LockComDyn();

  uint32_t free_idx = kSvComDynSlots;
  for (uint32_t i = 0u; i < kSvComDynSlots; ++i) {
    void* cur_target = SvAtomicLoadPtr(&slots[i].target_fn);
    void* cur_orig = SvAtomicLoadPtr(&slots[i].orig_trampoline);
    if (cur_target == target_fn && cur_orig != NULL) {
      UnlockComDyn();
      return;
    }
    if (cur_target == target_fn && cur_orig == NULL) {
      free_idx = i;
      break;
    }
    if (free_idx == kSvComDynSlots && cur_orig == NULL) {
      free_idx = i;
    }
  }

  if (free_idx < kSvComDynSlots) {
    SvAtomicStorePtr(&slots[free_idx].target_fn, target_fn);
    const NTSTATUS st = SvModuleInstallSingleDynamicHook(
        name, mod_base, target_fn, detours[free_idx], &slots[free_idx].orig_trampoline);
    if (!NT_SUCCESS(st)) {
      SvAtomicStorePtr(&slots[free_idx].target_fn, NULL);
    }
  }

  UnlockComDyn();
}

// ---------------------------------------------------------------------------
// Full Pre-orig() AMSI Script & Assembly Capture (with 256 KiB Chunked Dump)
// ---------------------------------------------------------------------------

__declspec(noinline) static uint64_t ComputeAmsiBufferHash(_In_ const void* buffer,
                                                           _In_ uint32_t length) {
  uint8_t head[256] = {0};
  const size_t head_len = (length < sizeof(head)) ? length : sizeof(head);
  if (!SvSafeCopyBytes(head, buffer, head_len)) {
    return 0u;
  }
  uint64_t hash = SvFnv1a64(head, head_len) ^ ((uint64_t)length << 1);
  if (length > 512u) {
    uint8_t tail[128] = {0};
    const uint32_t tail_off = length - (uint32_t)sizeof(tail);
    if (SvSafeCopyBytes(tail, ((const uint8_t*)buffer) + tail_off, sizeof(tail))) {
      uint64_t pair[2];
      pair[0] = hash;
      pair[1] = SvFnv1a64(tail, sizeof(tail));
      hash = SvFnv1a64(pair, sizeof(pair));
    }
  }
  return hash;
}

__declspec(noinline) static void CaptureAmsiBufferPreOrig(_In_ const void* ret_addr,
                                                          _In_ PVOID buffer, _In_ ULONG length,
                                                          _In_opt_ LPCWSTR content_name) {
  uint32_t slot = 0u;
  if (buffer == NULL || length == 0u || !SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return;
  }

  const uint64_t hash = ComputeAmsiBufferHash(buffer, length);
  if (hash != 0u && !AmsiIsDuplicateHash(hash)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);

    uint16_t event_flags = 0u;
    if (length > kSvAmsiInlineDumpThreshold) {
      if (PublishOrEnqueueMemoryPayload(kSvMemReasonAmsiFullScript, buffer, (uint32_t)length,
                                        SvGetCurrentProcessId(), &caller)) {
        event_flags |= (uint16_t)kSvEventFlagMemoryPayloadExtracted;
      }
    }

    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddWideString(&tlv, 0u, (const uint16_t*)content_name, 128u);

    // Detect NUL-interleaved UTF-16LE PowerShell/script buffers vs raw binary/PE payloads.
    uint8_t probe[160] = {0};
    const size_t probe_len = (length < sizeof(probe)) ? length : sizeof(probe);
    if (SvSafeCopyBytes(probe, buffer, probe_len)) {
      if (probe_len >= 4u && probe[1] == 0u && probe[3] == 0u) {
        char utf8_preview[160] = {0};
        const size_t ulen = SvUtf16ToUtf8((const uint16_t*)probe, probe_len / 2u, utf8_preview,
                                          sizeof(utf8_preview), NULL);
        if (ulen > 0u) {
          (void)SvTlvAddUtf8(&tlv, 1u, utf8_preview, ulen);
        }
      } else {
        (void)SvTlvAddBytesPreview(&tlv, 1u, buffer, (uint32_t)length, 160u);
      }
    }

    SvHookPublishTlvWithCaller(kSvApiAmsiScanBuffer, kSvApiCatScript, event_flags, 0, &caller,
                               (uint64_t)length, &tlv);
  }

  SvReentrancyLeave(slot);
}

__declspec(noinline) static void CaptureAmsiStringPreOrig(_In_ const void* ret_addr,
                                                          _In_ LPCWSTR string,
                                                          _In_opt_ LPCWSTR content_name) {
  uint32_t slot = 0u;
  if (string == NULL || !SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return;
  }

  const uint32_t byte_len =
      SafeMeasureWideBytes((const uint16_t*)string, kSvAmsiMaxStringMeasureChars);
  if (byte_len > 0u) {
    const uint64_t hash = ComputeAmsiBufferHash(string, byte_len);
    if (hash != 0u && !AmsiIsDuplicateHash(hash)) {
      SvCallerInfo caller = {0};
      SvClassifyCallerAddress(ret_addr, &caller);

      uint16_t event_flags = 0u;
      if (byte_len > kSvAmsiInlineDumpThreshold) {
        if (PublishOrEnqueueMemoryPayload(kSvMemReasonAmsiFullScript, string, byte_len,
                                          SvGetCurrentProcessId(), &caller)) {
          event_flags |= (uint16_t)kSvEventFlagMemoryPayloadExtracted;
        }
      }

      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddWideString(&tlv, 0u, (const uint16_t*)content_name, 128u);
      (void)SvTlvAddWideString(&tlv, 1u, (const uint16_t*)string, 180u);
      SvHookPublishTlvWithCaller(kSvApiAmsiScanString, kSvApiCatScript, event_flags, 0, &caller,
                                 (uint64_t)byte_len, &tlv);
    }
  }

  SvReentrancyLeave(slot);
}

static HRESULT WINAPI HookAmsiScanBuffer(_In_ PVOID amsi_ctx, _In_ PVOID buffer, _In_ ULONG length,
                                         _In_opt_ LPCWSTR content_name, _In_opt_ PVOID amsi_session,
                                         _Out_ PULONG result) {
  SvAmsiScanBufferFn orig = (SvAmsiScanBufferFn)g_orig_amsi_scan_buffer;
  const void* ret_addr = _ReturnAddress();

  // Capture BEFORE orig() so scripts and assemblies are recorded even if AMSI is bypassed.
  CaptureAmsiBufferPreOrig(ret_addr, buffer, length, content_name);
  return orig(amsi_ctx, buffer, length, content_name, amsi_session, result);
}

static HRESULT WINAPI HookAmsiScanString(_In_ PVOID amsi_ctx, _In_ LPCWSTR string,
                                         _In_opt_ LPCWSTR content_name, _In_opt_ PVOID amsi_session,
                                         _Out_ PULONG result) {
  SvAmsiScanStringFn orig = (SvAmsiScanStringFn)g_orig_amsi_scan_string;
  const void* ret_addr = _ReturnAddress();

  // Capture BEFORE orig() so scripts are recorded even if AMSI is bypassed.
  CaptureAmsiStringPreOrig(ret_addr, string, content_name);
  return orig(amsi_ctx, string, content_name, amsi_session, result);
}

// ---------------------------------------------------------------------------
// Deep .NET Assembly.Load(byte[]) In-Memory PE Extraction (clrjit!compileMethod)
// ---------------------------------------------------------------------------

// Checks whether il_va already falls within a previously extracted dynamic .NET assembly.
static bool DotNetPeCacheContainsAddress(_In_ uintptr_t il_va) {
  for (uint32_t i = 0u; i < kSvDotNetPeCacheSize; ++i) {
    const uint64_t base1 = SvAtomicLoadU64(&g_dotnet_pe_cache[i].base_va);
    if (base1 == 0u) {
      continue;
    }
    const uint32_t sz = SvAtomicLoadU32(&g_dotnet_pe_cache[i].pe_size);
    const uint64_t base2 = SvAtomicLoadU64(&g_dotnet_pe_cache[i].base_va);
    if (base1 != base2) {
      continue;
    }
    if ((uint64_t)il_va >= base1 && ((uint64_t)il_va - base1) < (uint64_t)sz) {
      return true;
    }
  }
  return false;
}

// Registers (pe_base, pe_size) serialized on insert with FIFO ring eviction so more than 16
// distinct dynamic assemblies can be tracked while lock-free readers stay race-free.
// Returns true if newly inserted.
static bool DotNetPeCacheTryInsert(_In_ uintptr_t pe_base, _In_ uint32_t pe_size) {
  const uint64_t key = (uint64_t)pe_base;
  if (key == 0u || pe_size == 0u) {
    return false;
  }

  while (SvAtomicCompareExchangeU32(&g_dotnet_pe_lock, 1u, 0u) != 0u) {
    SvCpuRelax();
  }

  bool duplicate = false;
  uint32_t empty_idx = kSvDotNetPeCacheSize;
  for (uint32_t i = 0u; i < kSvDotNetPeCacheSize; ++i) {
    const uint64_t existing = SvAtomicLoadU64(&g_dotnet_pe_cache[i].base_va);
    if (existing == key) {
      duplicate = true;
      break;
    }
    if (empty_idx == kSvDotNetPeCacheSize && existing == 0u) {
      empty_idx = i;
    }
  }

  bool inserted = false;
  if (!duplicate) {
    const uint32_t target_idx = (empty_idx < kSvDotNetPeCacheSize)
                                    ? empty_idx
                                    : (g_dotnet_pe_next_idx & (kSvDotNetPeCacheSize - 1u));
    g_dotnet_pe_next_idx = (target_idx + 1u) & (kSvDotNetPeCacheSize - 1u);
    SvAtomicStoreU64(&g_dotnet_pe_cache[target_idx].base_va, 0u);
    SvAtomicMemoryBarrier();
    SvAtomicStoreU32(&g_dotnet_pe_cache[target_idx].pe_size, pe_size);
    SvAtomicMemoryBarrier();
    SvAtomicStoreU64(&g_dotnet_pe_cache[target_idx].base_va, key);
    inserted = true;
  }

  SvAtomicStoreU32(&g_dotnet_pe_lock, 0u);
  return inserted;
}

// Lock-free lookup in the 16-entry bounded negative cache keyed on CORINFO_MODULE_HANDLE
// (info.scope, or il_code page when NULL) so a DynamicMethod negative hit never poisons an
// Assembly.Load(byte[]) PE sharing the same committed MEM_PRIVATE heap segment.
static bool DotNetNegCacheContains(_In_ uintptr_t scope_key) {
  const uint64_t key = (uint64_t)scope_key;
  if (key == 0u) {
    return false;
  }
  for (uint32_t i = 0u; i < kSvDotNetPeCacheSize; ++i) {
    if (SvAtomicLoadU64(&g_dotnet_neg_cache[i].scope_key) == key) {
      return true;
    }
  }
  return false;
}

// Serialized FIFO ring insert into the 16-entry scope-keyed negative cache.
static void DotNetNegCacheInsert(_In_ uintptr_t scope_key) {
  const uint64_t key = (uint64_t)scope_key;
  if (key == 0u) {
    return;
  }

  while (SvAtomicCompareExchangeU32(&g_dotnet_pe_lock, 1u, 0u) != 0u) {
    SvCpuRelax();
  }

  bool duplicate = false;
  uint32_t empty_idx = kSvDotNetPeCacheSize;
  for (uint32_t i = 0u; i < kSvDotNetPeCacheSize; ++i) {
    const uint64_t existing = SvAtomicLoadU64(&g_dotnet_neg_cache[i].scope_key);
    if (existing == key) {
      duplicate = true;
      break;
    }
    if (empty_idx == kSvDotNetPeCacheSize && existing == 0u) {
      empty_idx = i;
    }
  }

  if (!duplicate) {
    const uint32_t target_idx = (empty_idx < kSvDotNetPeCacheSize)
                                    ? empty_idx
                                    : (g_dotnet_neg_next_idx & (kSvDotNetPeCacheSize - 1u));
    g_dotnet_neg_next_idx = (target_idx + 1u) & (kSvDotNetPeCacheSize - 1u);
    SvAtomicStoreU64(&g_dotnet_neg_cache[target_idx].scope_key, key);
  }

  SvAtomicStoreU32(&g_dotnet_pe_lock, 0u);
}

static bool IsDotNetScanRegionReadable(_In_ const MEMORY_BASIC_INFORMATION* region) {
  if (region == NULL || region->State != MEM_COMMIT || region->RegionSize == 0u) {
    return false;
  }
  if ((region->Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0u) {
    return false;
  }
  const DWORD base_prot = region->Protect & 0xFFu;
  return base_prot == PAGE_READONLY || base_prot == PAGE_READWRITE || base_prot == PAGE_WRITECOPY ||
         base_prot == PAGE_EXECUTE_READ || base_prot == PAGE_EXECUTE_READWRITE ||
         base_prot == PAGE_EXECUTE_WRITECOPY;
}

// Verifies whether page_va lies in a committed, non-guard readable region without touching it.
// Returns the containing VAD region's [out_region_base, out_region_end) bounds so callers can
// skip entire unreadable/guard/reserved regions in O(1).
static bool QueryDotNetPageRegion(_In_ uintptr_t page_va,
                                  _In_ const MEMORY_BASIC_INFORMATION* il_mbi,
                                  _Out_ uintptr_t* out_region_base,
                                  _Out_ uintptr_t* out_region_end) {
  const uintptr_t il_base = (uintptr_t)il_mbi->BaseAddress;
  const uintptr_t il_end = il_base + (uintptr_t)il_mbi->RegionSize;
  if (il_end > il_base && page_va >= il_base && page_va < il_end) {
    *out_region_base = il_base;
    *out_region_end = il_end;
    return IsDotNetScanRegionReadable(il_mbi);
  }

  MEMORY_BASIC_INFORMATION sub_mbi = {0};
  SIZE_T ret_len = 0u;
  if (!NT_SUCCESS(NtQueryVirtualMemory(SV_NT_CURRENT_PROCESS, (PVOID)page_va,
                                       kSvMemoryBasicInformation, &sub_mbi, sizeof(sub_mbi),
                                       &ret_len)) ||
      sub_mbi.RegionSize == 0u) {
    const uintptr_t aligned = page_va & ~(uintptr_t)0xFFFu;
    *out_region_base = aligned;
    *out_region_end = aligned;
    return false;
  }

  const uintptr_t sub_base = (uintptr_t)sub_mbi.BaseAddress;
  const uintptr_t sub_end = sub_base + (uintptr_t)sub_mbi.RegionSize;
  *out_region_base = sub_base;
  *out_region_end = (sub_end > sub_base) ? sub_end : sub_base;
  return IsDotNetScanRegionReadable(&sub_mbi);
}

static void LockClrJit(void) {
  while (SvAtomicCompareExchangeU32(&g_clr_jit_lock, 1u, 0u) != 0u) {
    SvCpuRelax();
  }
}

static void UnlockClrJit(void) {
  SvAtomicStoreU32(&g_clr_jit_lock, 0u);
}

static bool IsFileBackedMappedCached(_In_ uint64_t alloc_base) {
  if (alloc_base == 0u || SvAtomicLoadU32(&g_dotnet_mapped_cache_count) == 0u) {
    return false;
  }
  for (uint32_t i = 0u; i < kSvDotNetMappedCacheSize; ++i) {
    if (SvAtomicLoadU64(&g_dotnet_mapped_cache[i]) == alloc_base) {
      return true;
    }
  }
  return false;
}

static void CacheFileBackedMappedAllocBase(_In_ uint64_t alloc_base) {
  if (alloc_base < 0x10000ULL) {
    return;
  }
  while (SvAtomicCompareExchangeU32(&g_dotnet_mapped_cache_lock, 1u, 0u) != 0u) {
    SvCpuRelax();
  }
  uint32_t empty_idx = kSvDotNetMappedCacheSize;
  bool exists = false;
  for (uint32_t i = 0u; i < kSvDotNetMappedCacheSize; ++i) {
    const uint64_t cur = SvAtomicLoadU64(&g_dotnet_mapped_cache[i]);
    if (cur == alloc_base) {
      exists = true;
      break;
    }
    if (empty_idx == kSvDotNetMappedCacheSize && cur == 0u) {
      empty_idx = i;
    }
  }
  if (!exists) {
    if (empty_idx < kSvDotNetMappedCacheSize) {
      (void)SvAtomicIncrementU32(&g_dotnet_mapped_cache_count);
      SvAtomicMemoryBarrier();
      SvAtomicStoreU64(&g_dotnet_mapped_cache[empty_idx], alloc_base);
    } else {
      const uint32_t slot = (SvAtomicIncrementU32(&g_dotnet_mapped_cache_cursor) - 1u) &
                            (kSvDotNetMappedCacheSize - 1u);
      SvAtomicStoreU64(&g_dotnet_mapped_cache[slot], alloc_base);
    }
  }
  SvAtomicStoreU32(&g_dotnet_mapped_cache_lock, 0u);
}

bool SvHooksDotNetHasMappedCache(void) {
  return SvAtomicLoadU32(&g_dotnet_mapped_cache_count) != 0u;
}

_Use_decl_annotations_ void SvHooksDotNetInvalidateMappedCache(const void* alloc_base) {
  const uint64_t base_va = (uint64_t)(uintptr_t)alloc_base;
  if (base_va < 0x10000ULL || SvAtomicLoadU32(&g_dotnet_mapped_cache_count) == 0u) {
    return;
  }
  while (SvAtomicCompareExchangeU32(&g_dotnet_mapped_cache_lock, 1u, 0u) != 0u) {
    SvCpuRelax();
  }
  for (uint32_t i = 0u; i < kSvDotNetMappedCacheSize; ++i) {
    if (SvAtomicLoadU64(&g_dotnet_mapped_cache[i]) == base_va) {
      SvAtomicStoreU64(&g_dotnet_mapped_cache[i], 0u);
      SvAtomicMemoryBarrier();
      (void)SvAtomicDecrementU32(&g_dotnet_mapped_cache_count);
    }
  }
  SvAtomicStoreU32(&g_dotnet_mapped_cache_lock, 0u);
}

// Distinguishes file-backed MEM_MAPPED views (such as uncompressed .NET single-file bundles
// mapped from the main .exe) from anonymous pagefile-backed NtCreateSection mappings.
// Uses a tiny 32-byte stack buffer: file-backed mappings return STATUS_SUCCESS or
// STATUS_BUFFER_OVERFLOW (0x80000005), whereas anonymous sections return STATUS_FILE_INVALID.
__declspec(noinline) static bool IsFileBackedMappedRegion(_In_ const void* addr,
                                                          _In_opt_ const void* alloc_base) {
  const uint64_t key = (uint64_t)(uintptr_t)alloc_base;
  if (key != 0u && IsFileBackedMappedCached(key)) {
    return true;
  }
  struct {
    UNICODE_STRING name;
    uint16_t chars[8];
  } probe = {0};
  SIZE_T ret_len = 0u;
  const NTSTATUS st =
      NtQueryVirtualMemory(SV_NT_CURRENT_PROCESS, (PVOID)addr, kSvMemoryMappedFilenameInformation,
                           &probe, sizeof(probe), &ret_len);
  const bool file_backed =
      (NT_SUCCESS(st) && probe.name.Length > 0u) || (st == STATUS_BUFFER_OVERFLOW);
  if (file_backed && key != 0u) {
    CacheFileBackedMappedAllocBase(key);
  }
  return file_backed;
}

static bool HasNonZeroBytesBounded(_In_ uintptr_t va, _In_ uint32_t length) {
  if (va < 0x10000ULL || length == 0u) {
    return false;
  }
  uint8_t probe[128] = {0};
  uint32_t checked = 0u;
  const uint32_t cap = (length < 512u) ? length : 512u;
  while (checked < cap) {
    const uint32_t n = ((cap - checked) < (uint32_t)sizeof(probe)) ? (cap - checked)
                                                                   : (uint32_t)sizeof(probe);
    if (!SvSafeCopyBytes(probe, (const void*)(va + (uintptr_t)checked), n)) {
      break;
    }
    for (uint32_t i = 0u; i < n; ++i) {
      if (probe[i] != 0u) {
        return true;
      }
    }
    checked += n;
  }
  return false;
}

// Validates that cand points to a valid PE32 (AnyCPU/x86) or PE32+ (x64) .NET assembly
// containing a non-zero COM descriptor (DataDirectory[14]) covering il_va, without ever
// reading past readable_end into an unverified or PAGE_GUARD region. Computes exact flat
// file size vs SizeOfImage so small flat Assembly.Load(byte[]) payloads are not inflated.
__declspec(noinline) _Success_(return) static bool TryValidateDotNetPeHeader(
    _In_ const void* cand, _In_ uintptr_t il_va, _In_ uintptr_t readable_end,
    _Out_ uint32_t* out_pe_size) {
  *out_pe_size = 0u;
  const uintptr_t cand_va = (uintptr_t)cand;
  if (cand == NULL || cand_va > il_va || readable_end <= cand_va ||
      (readable_end - cand_va) < sizeof(IMAGE_DOS_HEADER)) {
    return false;
  }

  IMAGE_DOS_HEADER dos = {0};
  if (!SvSafeCopyBytes(&dos, cand, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) {
    return false;
  }
  if (dos.e_lfanew < (LONG)sizeof(IMAGE_DOS_HEADER) || dos.e_lfanew > 0x1000) {
    return false;
  }

  const uintptr_t nt_va = cand_va + (uintptr_t)dos.e_lfanew;
  // Peek Signature (4) + FileHeader (20) + OptionalHeader.Magic (2) = 26 bytes.
  struct {
    uint32_t signature;
    IMAGE_FILE_HEADER file_header;
    uint16_t opt_magic;
  } nt_head = {0};

  if (nt_va < cand_va || nt_va >= readable_end || (readable_end - nt_va) < sizeof(nt_head)) {
    return false;
  }

  const void* nt_ptr = (const void*)nt_va;
  if (!SvSafeCopyBytes(&nt_head, nt_ptr, sizeof(nt_head)) ||
      nt_head.signature != IMAGE_NT_SIGNATURE) {
    return false;
  }

  const uint16_t machine = nt_head.file_header.Machine;
  if (machine != IMAGE_FILE_MACHINE_I386 && machine != IMAGE_FILE_MACHINE_AMD64 &&
      machine != IMAGE_FILE_MACHINE_ARM64) {
    return false;
  }
  const uint16_t num_sections = nt_head.file_header.NumberOfSections;
  const uint16_t opt_size = nt_head.file_header.SizeOfOptionalHeader;
  if (num_sections > kSvDotNetMaxSections || opt_size < 96u) {
    return false;
  }

  uint32_t com_rva = 0u;
  uint32_t img_size = 0u;
  uint32_t sec_dir_off = 0u;
  uint32_t sec_dir_size = 0u;

  if (nt_head.opt_magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
    if ((readable_end - nt_va) < sizeof(IMAGE_NT_HEADERS32)) {
      return false;
    }
    IMAGE_NT_HEADERS32 nt32 = {0};
    if (!SvSafeCopyBytes(&nt32, nt_ptr, sizeof(nt32))) {
      return false;
    }
    if (nt32.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR) {
      return false;
    }
    com_rva =
        nt32.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress;
    img_size = nt32.OptionalHeader.SizeOfImage;
    if (nt32.OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_SECURITY) {
      sec_dir_off =
          nt32.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress;
      sec_dir_size = nt32.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].Size;
    }
  } else if (nt_head.opt_magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
    if ((readable_end - nt_va) < sizeof(IMAGE_NT_HEADERS64)) {
      return false;
    }
    IMAGE_NT_HEADERS64 nt64 = {0};
    if (!SvSafeCopyBytes(&nt64, nt_ptr, sizeof(nt64))) {
      return false;
    }
    if (nt64.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR) {
      return false;
    }
    com_rva =
        nt64.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress;
    img_size = nt64.OptionalHeader.SizeOfImage;
    if (nt64.OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_SECURITY) {
      sec_dir_off =
          nt64.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress;
      sec_dir_size = nt64.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].Size;
    }
  } else {
    return false;
  }

  if (com_rva == 0u || img_size < 0x200u || img_size > kSvDotNetPeMaxSize) {
    return false;
  }

  uint64_t eff_size = (uint64_t)img_size;
  const uint64_t sec_table_rel =
      (uint64_t)(uint32_t)dos.e_lfanew + 24ULL + (uint64_t)opt_size;
  const uint64_t sec_table_end =
      sec_table_rel + ((uint64_t)num_sections * (uint64_t)sizeof(IMAGE_SECTION_HEADER));

  if (num_sections > 0u && sec_table_end <= (uint64_t)(readable_end - cand_va)) {
    uint32_t first_sec_va = 0xFFFFFFFFu;
    uint32_t first_sec_raw_ptr = 0u;
    uint64_t max_raw_end = 0u;

    for (uint16_t i = 0u; i < num_sections; ++i) {
      IMAGE_SECTION_HEADER sec = {0};
      const uintptr_t sec_va =
          cand_va + (uintptr_t)sec_table_rel + ((uintptr_t)i * sizeof(IMAGE_SECTION_HEADER));
      if (!SvSafeCopyBytes(&sec, (const void*)sec_va, sizeof(sec))) {
        max_raw_end = 0u;
        break;
      }
      if (sec.VirtualAddress > 0u && sec.VirtualAddress < first_sec_va) {
        first_sec_va = sec.VirtualAddress;
        first_sec_raw_ptr = sec.PointerToRawData;
      }
      const uint64_t raw_end = (uint64_t)sec.PointerToRawData + (uint64_t)sec.SizeOfRawData;
      if (raw_end > max_raw_end) {
        max_raw_end = raw_end;
      }
    }

    if (max_raw_end >= 0x200ULL && max_raw_end <= (uint64_t)kSvDotNetPeMaxSize &&
        first_sec_va != 0xFFFFFFFFu && (uint64_t)first_sec_raw_ptr >= sec_table_end &&
        first_sec_raw_ptr < first_sec_va) {
      const uintptr_t raw_probe_va = cand_va + (uintptr_t)first_sec_raw_ptr;
      const uint32_t gap = first_sec_va - first_sec_raw_ptr;
      if (raw_probe_va >= cand_va && raw_probe_va < readable_end) {
        const uint64_t avail_gap = (uint64_t)(readable_end - raw_probe_va);
        const uint32_t check_len = ((uint64_t)gap < avail_gap) ? gap : (uint32_t)avail_gap;
        bool is_flat = HasNonZeroBytesBounded(raw_probe_va, check_len);
        if (is_flat && sec_dir_off != 0u && sec_dir_size != 0u) {
          const uint64_t sec_end = (uint64_t)sec_dir_off + (uint64_t)sec_dir_size;
          if (sec_end > max_raw_end && sec_end <= (uint64_t)kSvDotNetPeMaxSize) {
            max_raw_end = sec_end;
          }
        }
        // Self-correction: if il_va lies past max_raw_end, the PE is virtually mapped.
        if (is_flat && (uint64_t)(il_va - cand_va) >= max_raw_end) {
          is_flat = false;
        }
        if (is_flat) {
          eff_size = max_raw_end;
        }
      }
    }
  }

  if (eff_size < 0x200ULL || eff_size > (uint64_t)kSvDotNetPeMaxSize) {
    return false;
  }
  if ((uint64_t)(il_va - cand_va) >= eff_size) {
    return false;
  }

  *out_pe_size = (uint32_t)eff_size;
  return true;
}

// Leaf SEH helper scanning one committed page (8-byte steps) backward for 'MZ' signatures.
__declspec(noinline) static uint32_t ScanPageForMzOffsets(_In_opt_ const uint8_t* page_ptr,
                                                          _In_ uint32_t max_offset_inclusive,
                                                          _Out_writes_to_(16, return)
                                                              uint16_t out_offsets[16]) {
  if (page_ptr == NULL) {
    return 0u;
  }
  uint32_t found = 0u;
  uint32_t limit = max_offset_inclusive;
  if (limit > 4096u - 64u) {
    limit = 4096u - 64u;
  }
  limit &= ~7u;

  bool faulted = false;
  __try {
    const volatile uint8_t* p = (const volatile uint8_t*)page_ptr;
    for (int32_t off = (int32_t)limit; off >= 0 && found < 16u; off -= 8) {
      if (p[off] == 'M' && p[off + 1] == 'Z') {
        out_offsets[found++] = (uint16_t)off;
      }
    }
  } __except (ScriptComSehFilter(GetExceptionCode())) {
    faulted = true;
  }
  (void)faulted;
  return found;
}

// Forward page scan from +0x00 up to min(4096-64, il_va - page) in 8-byte steps.
// Catches > 512 KiB NT Heap virtual allocations (HEAP_VIRTUAL_ALLOC_ENTRY puts 'MZ' at
// AllocationBase + 0x40 on x64 / + 0x20 on x86) in O(1) without backward 16-hit truncation.
__declspec(noinline) _Success_(return) static bool TryScanPageForwardForDotNetPe(
    _In_ uintptr_t page_va, _In_ uintptr_t il_va, _In_ uintptr_t readable_end,
    _Out_ uintptr_t* out_base, _Out_ uint32_t* out_size) {
  *out_base = 0u;
  *out_size = 0u;
  if (page_va == 0u || page_va > il_va || readable_end <= page_va) {
    return false;
  }

  uint32_t limit = 4096u - 64u;
  const uintptr_t dist_to_il = il_va - page_va;
  if (dist_to_il < (uintptr_t)limit) {
    limit = (uint32_t)dist_to_il;
  }
  const uintptr_t dist_to_end = readable_end - page_va;
  if (dist_to_end < 64u) {
    return false;
  }
  if ((dist_to_end - 64u) < (uintptr_t)limit) {
    limit = (uint32_t)(dist_to_end - 64u);
  }
  limit &= ~7u;

  for (uint32_t off = 0u; off <= limit; off += 8u) {
    uint8_t sig[2] = {0};
    const uintptr_t cand = page_va + (uintptr_t)off;
    if (!SvSafeCopyBytes(sig, (const void*)cand, sizeof(sig))) {
      break;
    }
    if (sig[0] == 'M' && sig[1] == 'Z') {
      uint32_t sz = 0u;
      if (TryValidateDotNetPeHeader((const void*)cand, il_va, readable_end, &sz)) {
        *out_base = cand;
        *out_size = sz;
        return true;
      }
    }
  }
  return false;
}

// Guard-safe bounded backward PE scan from info->ILCode within [mbi.AllocationBase, il_code].
// Verifies every sub-region below mbi->BaseAddress via NtQueryVirtualMemory before reading so
// PAGE_GUARD or MEM_RESERVE pages are never touched.
__declspec(noinline) static bool TryFindAndDumpDotNetPe(_In_ const uint8_t* il_code,
                                                        _In_ uintptr_t scope_handle,
                                                        _In_ const MEMORY_BASIC_INFORMATION* mbi,
                                                        _In_ const SvCallerInfo* caller) {
  const uintptr_t il_va = (uintptr_t)il_code;
  if (il_va == 0u || mbi == NULL || caller == NULL) {
    return false;
  }
  if (!IsDotNetScanRegionReadable(mbi)) {
    return false;
  }
  if (DotNetPeCacheContainsAddress(il_va)) {
    return false;
  }

  const uintptr_t alloc_base = (uintptr_t)mbi->AllocationBase;
  const uintptr_t region_base = (uintptr_t)mbi->BaseAddress;
  const uintptr_t region_end = region_base + (uintptr_t)mbi->RegionSize;
  const uintptr_t floor_va = (alloc_base != 0u && alloc_base <= il_va) ? alloc_base : region_base;
  if (floor_va == 0u || floor_va > il_va || region_end <= region_base) {
    return false;
  }

  const uintptr_t scope_key = (scope_handle != 0u) ? scope_handle : (il_va & ~(uintptr_t)0xFFFu);
  if (DotNetNegCacheContains(scope_key)) {
    return false;
  }

  uintptr_t found_base = 0u;
  uint32_t found_size = 0u;

  // 1. Fast forward scan of page 0 at mbi.AllocationBase (guard-checked if below mbi.BaseAddress)
  //    and mbi.BaseAddress: recovers +0x00 mappings AND >512 KiB NT Heap allocations (+0x20/+0x40).
  if (alloc_base != 0u && alloc_base <= il_va) {
    uintptr_t alloc_sub_base = 0u;
    uintptr_t alloc_sub_end = 0u;
    if (QueryDotNetPageRegion(alloc_base, mbi, &alloc_sub_base, &alloc_sub_end)) {
      (void)TryScanPageForwardForDotNetPe(alloc_base, il_va, alloc_sub_end, &found_base,
                                          &found_size);
    }
  }
  if (found_base == 0u && region_base != 0u && region_base != alloc_base && region_base <= il_va) {
    (void)TryScanPageForwardForDotNetPe(region_base, il_va, region_end, &found_base, &found_size);
  }

  // 2. Guard-safe page-aligned backward scan (4 KiB steps, up to 1024 pages / 4 MiB).
  if (found_base == 0u) {
    uintptr_t cur_sub_base = region_base;
    uintptr_t cur_sub_end = region_end;
    bool cur_sub_readable = true;

    uintptr_t page = il_va & ~(uintptr_t)0xFFFu;
    for (uint32_t step = 0u; step < kSvDotNetScanMaxPages && page != 0u && page >= floor_va;
         ++step) {
      if (page < cur_sub_base || page >= cur_sub_end) {
        cur_sub_readable = QueryDotNetPageRegion(page, mbi, &cur_sub_base, &cur_sub_end);
        if (!cur_sub_readable) {
          // Skip cleanly below the entire unreadable/reserved/PAGE_GUARD region without reading it.
          if (cur_sub_base < 0x1000u || cur_sub_base <= floor_va) {
            break;
          }
          page = cur_sub_base - 0x1000u;
          continue;
        }
      }

      if (cur_sub_readable &&
          TryValidateDotNetPeHeader((const void*)page, il_va, cur_sub_end, &found_size)) {
        found_base = page;
        break;
      }
      if (page < 0x1000u) {
        break;
      }
      page -= 0x1000u;
    }
  }

  // 3. Sub-page 8/16-byte aligned backward scan strictly within the verified committed region.
  if (found_base == 0u && region_base != 0u && region_base <= il_va) {
    uintptr_t page = il_va & ~(uintptr_t)0xFFFu;
    for (uint32_t step = 0u; step < kSvDotNetSubPageMaxPages && page != 0u && page >= region_base;
         ++step) {
      const uint32_t max_off = (step == 0u) ? (uint32_t)(il_va - page) : (4096u - 64u);
      uint16_t offsets[16] = {0};
      const uint32_t count = ScanPageForMzOffsets((const uint8_t*)page, max_off, offsets);
      for (uint32_t i = 0u; i < count; ++i) {
        const uintptr_t cand = page + (uintptr_t)offsets[i];
        if (TryValidateDotNetPeHeader((const void*)cand, il_va, region_end, &found_size)) {
          found_base = cand;
          break;
        }
      }
      if (found_base != 0u || page < 0x1000u) {
        break;
      }
      page -= 0x1000u;
    }
  }

  if (found_base == 0u || found_size == 0u) {
    DotNetNegCacheInsert(scope_key);
    return false;
  }

  if (!DotNetPeCacheTryInsert(found_base, found_size)) {
    return false;
  }

  // Emit High (82) DotNetInMemoryAssembly signal + extract assembly bytes (<= 32 KiB inline,
  // > 32 KiB up to 16 MiB asynchronously via SvMemorySnapshotRing).
  (void)SvRingPublishSecuritySignal(kSvSignalDotNetInMemoryAssembly, kSvSeverityHigh, 82u,
                                    caller->trust_tier, caller->caller_rva, (uint64_t)found_size,
                                    NULL, 0u);

  return PublishOrEnqueueMemoryPayload(kSvMemReasonDotNetAssembly, (const void*)found_base,
                                       found_size, SvGetCurrentProcessId(), caller);
}

__declspec(noinline) static void PublishClrCompileMethodTlv(_In_ const SvCallerInfo* caller,
                                                            _In_ int32_t res,
                                                            _In_ uint16_t event_flags,
                                                            _In_ const uint8_t* il_code,
                                                            _In_ uint32_t il_size) {
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddU32(&tlv, 0u, il_size);
  (void)SvTlvAddBytesPreview(&tlv, 1u, il_code, il_size, 64u);
  SvHookPublishTlvWithCaller(kSvApiClrJitCompileMethod, kSvApiCatScript, event_flags, res, caller,
                             (uint64_t)il_size, &tlv);
}

static bool IsClrCodeHeapRangeCached(_In_ uintptr_t va) {
  for (uint32_t i = 0u; i < kSvClrCodeHeapCacheSlots; ++i) {
    const SvClrCodeHeapRange* e = &g_clr_code_heap_cache[i];
    const uint32_t seq1 = SvAtomicLoadU32(&e->seq);
    if ((seq1 & 1u) != 0u) {
      continue;
    }
    const uintptr_t s = e->start;
    const uintptr_t end = e->end;
    SvAtomicMemoryBarrier();
    if (SvAtomicLoadU32(&e->seq) == seq1 && s != 0u && va >= s && va < end) {
      return true;
    }
  }
  return false;
}

static void CacheClrCodeHeapRange(_In_ uintptr_t alloc_base, _In_ uintptr_t start,
                                  _In_ uintptr_t end) {
  if (alloc_base == 0u || start == 0u || end <= start) {
    return;
  }
  while (SvAtomicCompareExchangeU32(&g_clr_code_heap_lock, 1u, 0u) != 0u) {
    SvCpuRelax();
  }
  uint32_t target = kSvClrCodeHeapCacheSlots;
  for (uint32_t i = 0u; i < kSvClrCodeHeapCacheSlots; ++i) {
    if (g_clr_code_heap_cache[i].start == start) {
      target = i;
      break;
    }
    if (target == kSvClrCodeHeapCacheSlots && g_clr_code_heap_cache[i].start == 0u) {
      target = i;
    }
  }
  if (target >= kSvClrCodeHeapCacheSlots) {
    target = (SvAtomicIncrementU32(&g_clr_code_heap_cursor) - 1u) &
             (kSvClrCodeHeapCacheSlots - 1u);
  }
  SvClrCodeHeapRange* e = &g_clr_code_heap_cache[target];
  const bool was_empty = (e->start == 0u);
  if (was_empty) {
    (void)SvAtomicIncrementU32(&g_clr_code_heap_count);
  }
  const uint32_t seq = SvAtomicLoadU32(&e->seq);
  SvAtomicStoreU32(&e->seq, seq + 1u);
  SvAtomicMemoryBarrier();
  e->alloc_base = alloc_base;
  e->start = start;
  e->end = end;
  SvAtomicStoreU32(&e->seq, seq + 2u);
  SvAtomicStoreU32(&g_clr_code_heap_lock, 0u);
}

_Use_decl_annotations_ void SvHooksClrInvalidateCodeHeapCache(const void* alloc_base) {
  const uintptr_t base_va = (uintptr_t)alloc_base;
  if (base_va < 0x10000u || SvAtomicLoadU32(&g_clr_code_heap_count) == 0u) {
    return;
  }
  while (SvAtomicCompareExchangeU32(&g_clr_code_heap_lock, 1u, 0u) != 0u) {
    SvCpuRelax();
  }
  for (uint32_t i = 0u; i < kSvClrCodeHeapCacheSlots; ++i) {
    SvClrCodeHeapRange* e = &g_clr_code_heap_cache[i];
    if (e->start != 0u && (e->alloc_base == base_va || (base_va >= e->start && base_va < e->end))) {
      const uint32_t seq = SvAtomicLoadU32(&e->seq);
      SvAtomicStoreU32(&e->seq, seq + 1u);
      SvAtomicMemoryBarrier();
      e->alloc_base = 0u;
      e->start = 0u;
      e->end = 0u;
      SvAtomicStoreU32(&e->seq, seq + 2u);
      (void)SvAtomicDecrementU32(&g_clr_code_heap_count);
    }
  }
  SvAtomicStoreU32(&g_clr_code_heap_lock, 0u);
}

// Registers the JIT-compiled method's MEM_PRIVATE / MEM_MAPPED AllocationBase cross-architecture
// unconditionally (before the 64-method sampling cap) so managed JIT frames classify as App
// (never UnbackedExec) and x64 Syscall IC Layer 2 recognizes managed P/Invoke stubs.
__declspec(noinline) static void RegisterCompiledMethodCodeHeap(
    _In_opt_ uint8_t* const* entry_address) {
  if (entry_address == NULL) {
    return;
  }
  PVOID code_ptr = NULL;
  if (!SvSafeReadPtr((const void*)entry_address, &code_ptr) || code_ptr == NULL) {
    return;
  }
  const uintptr_t code_va = (uintptr_t)code_ptr;
  if (IsClrCodeHeapRangeCached(code_va)) {
    return;
  }
  MEMORY_BASIC_INFORMATION code_mbi = {0};
  SIZE_T ret_len = 0u;
  if (NT_SUCCESS(NtQueryVirtualMemory(SV_NT_CURRENT_PROCESS, code_ptr, kSvMemoryBasicInformation,
                                      &code_mbi, sizeof(code_mbi), &ret_len)) &&
      (code_mbi.Type == MEM_PRIVATE || code_mbi.Type == MEM_MAPPED) &&
      code_mbi.AllocationBase != NULL) {
    SvCallerRegisterClrJitAllocBase(code_mbi.AllocationBase);
    const uintptr_t reg_start = (uintptr_t)code_mbi.BaseAddress;
    const uintptr_t reg_end = reg_start + (uintptr_t)code_mbi.RegionSize;
    if (reg_end > reg_start) {
      CacheClrCodeHeapRange((uintptr_t)code_mbi.AllocationBase, reg_start, reg_end);
    }
  }
}

__declspec(noinline) static void OnClrCompileMethodCompleted(
    _In_ const void* ret_addr, _In_ int res, _In_opt_ PVOID method_info,
    _In_opt_ uint8_t* const* entry_address) {
  uint32_t slot = 0u;
  if (res != 0 || !SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return;
  }

  // Always register the JIT code heap AllocationBase before any telemetry sampling cap.
  RegisterCompiledMethodCodeHeap(entry_address);

  if (method_info != NULL) {
    SvCorInfoMethodPrefix info = {0};
    if (SvSafeCopyBytes(&info, method_info, sizeof(info)) && info.il_code != NULL &&
        info.il_code_size > 0u) {
      MEMORY_BASIC_INFORMATION mbi = {0};
      SIZE_T ret_len = 0u;
      const bool has_mbi =
          NT_SUCCESS(NtQueryVirtualMemory(SV_NT_CURRENT_PROCESS, info.il_code,
                                          kSvMemoryBasicInformation, &mbi, sizeof(mbi), &ret_len));
      bool is_image_backed = has_mbi && (mbi.Type == MEM_IMAGE);
      if (!is_image_backed && has_mbi && mbi.Type == MEM_MAPPED &&
          IsFileBackedMappedRegion(info.il_code, mbi.AllocationBase)) {
        // Uncompressed .NET single-file bundle mapped from the main .exe on disk.
        is_image_backed = true;
      }

      if (is_image_backed) {
        // Light startup sampling cap for normal disk-backed / single-file-mapped BCL methods.
        if (SvAtomicLoadU32(&g_clrjit_image_log_count) < kSvClrJitImageMethodCap &&
            SvAtomicIncrementU32(&g_clrjit_image_log_count) <= kSvClrJitImageMethodCap) {
          SvCallerInfo caller = {0};
          SvClassifyCallerAddressNoWalk(ret_addr, &caller);
          PublishClrCompileMethodTlv(&caller, (int32_t)res, 0u, info.il_code, info.il_code_size);
        }
      } else if (has_mbi) {
        // Always attempt PE extraction BEFORE rate-limiting so newly loaded Assembly.Load(byte[])
        // payloads are never dropped during DynamicMethod / PowerShell bursts.
        SvCallerInfo caller = {0};
        SvClassifyCallerAddressNoWalk(ret_addr, &caller);

        uint16_t event_flags = 0u;
        const bool extracted =
            TryFindAndDumpDotNetPe(info.il_code, (uintptr_t)info.scope, &mbi, &caller);
        if (extracted) {
          event_flags |= (uint16_t)kSvEventFlagMemoryPayloadExtracted;
          PublishClrCompileMethodTlv(&caller, (int32_t)res, event_flags, info.il_code,
                                     info.il_code_size);
        } else {
          uint32_t suppressed = 0u;
          if (SvRateLimitAllow(kSvDotNetJitRateLimitSlot, kSvDotNetJitRateCapPerWindow,
                               &suppressed)) {
            if (suppressed > 0u) {
              event_flags |= (uint16_t)kSvEventFlagRateLimited;
            }
            PublishClrCompileMethodTlv(&caller, (int32_t)res, event_flags, info.il_code,
                                       info.il_code_size);
          }
        }
      }
    }
  }
  SvReentrancyLeave(slot);
}

// ---------------------------------------------------------------------------
// 4-Slot Multi-CLR JIT Hook Engine (clrjit / mscorjit / compatjit, Early + Late-Attach)
// ---------------------------------------------------------------------------

static int CommonHookClrCompileMethod(_In_ uint32_t slot_idx, _In_ const void* ret_addr,
                                      _In_ PVOID this_ptr, _In_ PVOID comp_hnd,
                                      _In_ PVOID method_info, _In_ unsigned int flags,
                                      _Out_ uint8_t** entry_address,
                                      _Out_ uint32_t* native_size_of_code) {
  SvClrCompileMethodFn orig =
      (slot_idx < kSvClrJitSlots)
          ? (SvClrCompileMethodFn)SvAtomicLoadPtr(&g_clr_jit_slots[slot_idx].orig_compile_method)
          : NULL;
  if (orig == NULL) {
    *entry_address = NULL;
    *native_size_of_code = 0u;
    return 1;  // CORJIT_INTERNALERROR
  }
  const int res = orig(this_ptr, comp_hnd, method_info, flags, entry_address, native_size_of_code);
  OnClrCompileMethodCompleted(ret_addr, res, method_info, entry_address);
  return res;
}

#define SV_DEFINE_CLR_COMPILE_SLOT(idx)                                                            \
  static int WINAPI HookClrCompileMethodSlot##idx(                                                 \
      _In_ PVOID this_ptr, _In_ PVOID comp_hnd, _In_ PVOID method_info, _In_ unsigned int flags,   \
      _Out_ uint8_t** entry_address, _Out_ uint32_t* native_size_of_code) {                        \
    return CommonHookClrCompileMethod(idx##u, _ReturnAddress(), this_ptr, comp_hnd, method_info,   \
                                      flags, entry_address, native_size_of_code);                  \
  }

SV_DEFINE_CLR_COMPILE_SLOT(0)
SV_DEFINE_CLR_COMPILE_SLOT(1)
SV_DEFINE_CLR_COMPILE_SLOT(2)
SV_DEFINE_CLR_COMPILE_SLOT(3)

#undef SV_DEFINE_CLR_COMPILE_SLOT

static void* const kSvClrCompileDetours[kSvClrJitSlots] = {
    (void*)HookClrCompileMethodSlot0,
    (void*)HookClrCompileMethodSlot1,
    (void*)HookClrCompileMethodSlot2,
    (void*)HookClrCompileMethodSlot3,
};

#if defined(_M_IX86)
static void* const kSvClrThiscallDetoursX86[kSvClrJitSlots] = {
    (void*)SvClrCompileMethodThiscallSlot0X86,
    (void*)SvClrCompileMethodThiscallSlot1X86,
    (void*)SvClrCompileMethodThiscallSlot2X86,
    (void*)SvClrCompileMethodThiscallSlot3X86,
};

// Called by SvClrCompileMethodThiscallSlot{0..3}X86 (sv_rt_x86.asm) for x86 CoreCLR __thiscall.
_Use_decl_annotations_ int __stdcall SvClrCompileMethodCoreClrSlotX86(
    uint32_t slot_idx, PVOID this_ptr, PVOID comp_hnd, PVOID method_info, unsigned int flags,
    uint8_t** entry_address, uint32_t* native_size_of_code, const void* ret_addr) {
  void* orig = (slot_idx < kSvClrJitSlots)
                   ? SvAtomicLoadPtr(&g_clr_jit_slots[slot_idx].orig_compile_method)
                   : NULL;
  if (orig == NULL) {
    if (entry_address != NULL) {
      *entry_address = NULL;
    }
    if (native_size_of_code != NULL) {
      *native_size_of_code = 0u;
    }
    return 1;  // CORJIT_INTERNALERROR
  }
  const int res = SvCallThiscall5X86(orig, this_ptr, comp_hnd, method_info, flags, entry_address,
                                     native_size_of_code);
  OnClrCompileMethodCompleted(ret_addr, res, method_info, entry_address);
  return res;
}
#endif

__declspec(noinline) static bool SafeCasVtablePtr(_Inout_ void* volatile* vtable_slot,
                                                  _In_ void* new_val, _In_ void* expected_val) {
  bool ok = false;
  __try {
    ok = (SvAtomicCompareExchangePtr(vtable_slot, new_val, expected_val) == expected_val);
  } __except (ScriptComSehFilter(GetExceptionCode())) {
    ok = false;
  }
  return ok;
}

static bool IsVtablePageExecutable(_In_ DWORD prot) {
  const DWORD base = prot & 0xFFu;
  return base == PAGE_EXECUTE || base == PAGE_EXECUTE_READ || base == PAGE_EXECUTE_READWRITE ||
         base == PAGE_EXECUTE_WRITECOPY;
}

// Atomic vtable[0] CAS fallback strictly for Late-Attach when inline hooking compileMethod is
// rejected by the single-instruction live-patch rule (e.g. x86 1-byte `push ebp`).
__declspec(noinline) static bool TryPatchClrJitVtableSlotAtomic(
    _In_ uint32_t slot_idx, _In_ uint32_t expected_gen, _In_ PVOID clrjit_base, _In_ PVOID vtable,
    _In_ PVOID compile_fn, _In_ void* detour_fn) {
  if (slot_idx >= kSvClrJitSlots || clrjit_base == NULL || vtable == NULL || compile_fn == NULL ||
      detour_fn == NULL || compile_fn == detour_fn ||
      (((uintptr_t)vtable & (sizeof(void*) - 1u)) != 0u)) {
    return false;
  }

  // Verify the vtable itself resides inside the same clrjit module image before touching protection.
  PVOID vtable_mod = NULL;
  if (RtlPcToFileHeader(vtable, &vtable_mod) == NULL || vtable_mod != clrjit_base) {
    return false;
  }

  uint32_t rslot = 0u;
  const bool entered = SvReentrancyEnter(&rslot);

  SvClrJitSlot* s = &g_clr_jit_slots[slot_idx];
  LockClrJit();
  const bool still_valid = (s->generation == expected_gen && s->module_base == clrjit_base);
  if (still_valid) {
    // Publish orig_compile_method BEFORE swapping vtable[0] so concurrent JIT threads never see
    // NULL.
    SvAtomicStorePtr(&s->orig_compile_method, compile_fn);
  }
  UnlockClrJit();
  if (!still_valid) {
    if (entered) {
      SvReentrancyLeave(rslot);
    }
    return false;
  }
  SvAtomicMemoryBarrier();

  // Preserve Execute permission if the vtable shares an executable page; otherwise use
  // PAGE_READWRITE (ACG-safe for standard .rdata vtables).
  ULONG desired_prot = PAGE_READWRITE;
  MEMORY_BASIC_INFORMATION vtbl_mbi = {0};
  SIZE_T mbi_len = 0u;
  if (NT_SUCCESS(NtQueryVirtualMemory(SV_NT_CURRENT_PROCESS, vtable, kSvMemoryBasicInformation,
                                      &vtbl_mbi, sizeof(vtbl_mbi), &mbi_len)) &&
      IsVtablePageExecutable(vtbl_mbi.Protect)) {
    desired_prot = PAGE_EXECUTE_READWRITE;
  }

  PVOID prot_base = (PVOID)((uintptr_t)vtable & ~(uintptr_t)0xFFFu);
  SIZE_T prot_size = 0x1000u;
  ULONG old_prot = 0u;
  bool patched = false;

  if (NT_SUCCESS(NtProtectVirtualMemory(SV_NT_CURRENT_PROCESS, &prot_base, &prot_size,
                                        desired_prot, &old_prot))) {
    if (SvAtomicLoadU32(&s->generation) == expected_gen) {
      patched = SafeCasVtablePtr((void* volatile*)vtable, detour_fn, compile_fn);
    }

    PVOID restore_base = (PVOID)((uintptr_t)vtable & ~(uintptr_t)0xFFFu);
    SIZE_T restore_size = 0x1000u;
    ULONG unused_prot = 0u;
    (void)NtProtectVirtualMemory(SV_NT_CURRENT_PROCESS, &restore_base, &restore_size, old_prot,
                                 &unused_prot);
  }

  LockClrJit();
  if (s->generation == expected_gen && s->module_base == clrjit_base) {
    if (patched) {
      SvAtomicStorePtr(&s->vtable_slot_addr, vtable);
    } else {
      SvAtomicStorePtr(&s->orig_compile_method, NULL);
    }
  } else {
    patched = false;
  }
  UnlockClrJit();

  if (entered) {
    SvReentrancyLeave(rslot);
  }
  return patched;
}

__declspec(noinline) static void TryHookClrJitCompileMethodForSlot(_In_ uint32_t slot_idx,
                                                                   _In_opt_ PVOID jit) {
  if (slot_idx >= kSvClrJitSlots || jit == NULL) {
    return;
  }
  SvClrJitSlot* s = &g_clr_jit_slots[slot_idx];
  if (SvAtomicLoadPtr(&s->orig_compile_method) != NULL) {
    return;
  }
  if (SvAtomicCompareExchangeU32(&s->compile_hook_in_progress, 1u, 0u) != 0u) {
    return;
  }

  LockClrJit();
  const uint32_t captured_gen = s->generation;
  PVOID expected_mod = s->module_base;
  UnlockClrJit();

  if (expected_mod != NULL && SvAtomicLoadPtr(&s->orig_compile_method) == NULL) {
    PVOID vtable = NULL;
    PVOID compile_fn = NULL;
    if (SvSafeReadPtr(jit, &vtable) && vtable != NULL && SvSafeReadPtr(vtable, &compile_fn) &&
        compile_fn != NULL) {
      PVOID clrjit_base = NULL;
      if (RtlPcToFileHeader(compile_fn, &clrjit_base) != NULL && clrjit_base == expected_mod) {
        void* detour_fn = kSvClrCompileDetours[slot_idx];
#if defined(_M_IX86)
        bool is_coreclr = (s->is_coreclr_x86 != 0u);
        if (!is_coreclr) {
          SvPeExportInfo exp = {0};
          if (SvPeGetExportInfo(clrjit_base, &exp) &&
              SvPeResolveExport(clrjit_base, &exp, "jitStartup") != NULL) {
            is_coreclr = true;
            s->is_coreclr_x86 = 1u;
          }
        }
        if (is_coreclr) {
          detour_fn = kSvClrThiscallDetoursX86[slot_idx];
        }
#endif
        bool hooked = false;
        if (SvAtomicLoadU32(&s->generation) == captured_gen) {
          NTSTATUS st = SvModuleInstallSingleDynamicHookGuarded(
              "clrjit!compileMethod", clrjit_base, compile_fn, detour_fn, &s->orig_compile_method,
              &s->generation, captured_gen);
          hooked = NT_SUCCESS(st) && SvAtomicLoadPtr(&s->orig_compile_method) != NULL;
          if (!hooked && st == STATUS_NOT_SUPPORTED) {
            hooked = TryPatchClrJitVtableSlotAtomic(slot_idx, captured_gen, clrjit_base, vtable,
                                                    compile_fn, detour_fn);
          }
        }
        if (hooked) {
          LockClrJit();
          if (s->generation == captured_gen && s->module_base == clrjit_base) {
            if (s->compile_hooked == 0u) {
              s->compile_hooked = 1u;
              (void)SvAtomicIncrementU32(&g_clrjit_active_hooks);
            }
          } else if (s->module_base == NULL) {
            SvAtomicStorePtr(&s->orig_compile_method, NULL);
            SvAtomicStorePtr(&s->vtable_slot_addr, NULL);
          }
          UnlockClrJit();
        }
      }
    }
  }

  SvAtomicStoreU32(&s->compile_hook_in_progress, 0u);
}

static PVOID CommonHookClrGetJit(_In_ uint32_t slot_idx) {
  if (slot_idx >= kSvClrJitSlots) {
    return NULL;
  }
  SvClrGetJitFn orig = (SvClrGetJitFn)SvAtomicLoadPtr(&g_clr_jit_slots[slot_idx].orig_get_jit);
  if (orig == NULL) {
    return NULL;
  }
  PVOID jit = orig();
  if (jit != NULL && SvAtomicLoadPtr(&g_clr_jit_slots[slot_idx].orig_compile_method) == NULL) {
    TryHookClrJitCompileMethodForSlot(slot_idx, jit);
  }
  return jit;
}

#define SV_DEFINE_CLR_GET_JIT_SLOT(idx)                \
  static PVOID WINAPI HookClrGetJitSlot##idx(void) {   \
    return CommonHookClrGetJit(idx##u);                \
  }

SV_DEFINE_CLR_GET_JIT_SLOT(0)
SV_DEFINE_CLR_GET_JIT_SLOT(1)
SV_DEFINE_CLR_GET_JIT_SLOT(2)
SV_DEFINE_CLR_GET_JIT_SLOT(3)

#undef SV_DEFINE_CLR_GET_JIT_SLOT

static void* const kSvClrGetJitDetours[kSvClrJitSlots] = {
    (void*)HookClrGetJitSlot0,
    (void*)HookClrGetJitSlot1,
    (void*)HookClrGetJitSlot2,
    (void*)HookClrGetJitSlot3,
};

// Called inside StageSpecsForModuleLocked (under g_batch_lock and an open trampoline batch)
// for every loaded clrjit.dll, mscorjit.dll, or compatjit.dll instance.
_Use_decl_annotations_ void SvHooksClrJitStageModuleLocked(PVOID module_base,
                                                           const SvPeExportInfo* exp) {
  if (module_base == NULL || exp == NULL) {
    return;
  }
  PVOID get_jit_fn = SvPeResolveExport(module_base, exp, "getJit");
  if (get_jit_fn == NULL) {
    return;
  }
  const bool is_coreclr_x86 = (SvPeResolveExport(module_base, exp, "jitStartup") != NULL);

  LockClrJit();
  uint32_t slot_idx = kSvClrJitSlots;
  for (uint32_t i = 0u; i < kSvClrJitSlots; ++i) {
    if (g_clr_jit_slots[i].module_base == module_base) {
      slot_idx = i;
      break;
    }
    if (slot_idx == kSvClrJitSlots && g_clr_jit_slots[i].module_base == NULL &&
        SvAtomicLoadU32(&g_clr_jit_slots[i].compile_hook_in_progress) == 0u) {
      slot_idx = i;
    }
  }
  if (slot_idx < kSvClrJitSlots) {
    SvClrJitSlot* s = &g_clr_jit_slots[slot_idx];
    const bool claiming_empty = (s->module_base == NULL);
    (void)SvAtomicIncrementU32(&s->generation);
    if (claiming_empty) {
      s->compile_hooked = 0u;
      SvAtomicStorePtr(&s->orig_get_jit, NULL);
      SvAtomicStorePtr(&s->orig_compile_method, NULL);
      SvAtomicStorePtr(&s->vtable_slot_addr, NULL);
    }
    s->module_base = module_base;
    s->get_jit_export = get_jit_fn;
    s->is_coreclr_x86 = is_coreclr_x86 ? 1u : 0u;
  }
  UnlockClrJit();

  if (slot_idx < kSvClrJitSlots) {
    (void)SvTrampolineInstall("clrjit!getJit", module_base, false, get_jit_fn,
                              kSvClrGetJitDetours[slot_idx],
                              &g_clr_jit_slots[slot_idx].orig_get_jit);
  }
}

__declspec(noinline) static PVOID SafeInvokeGetJit(_In_ SvClrGetJitFn fn) {
  if (fn == NULL) {
    return NULL;
  }
  PVOID jit = NULL;
  __try {
    jit = fn();
  } __except (ScriptComSehFilter(GetExceptionCode())) {
    jit = NULL;
  }
  return jit;
}

// Invoked strictly AFTER UnlockBatches() and LdrRegisterDllNotification in SvHooksInstallAll
// (still under SvReentrancyEnter) so already-initialized Late-Attach .NET processes attach
// compileMethod immediately without waiting for a second getJit() call that never arrives.
void SvHooksClrJitAttachExistingSlots(void) {
  PVOID probes[kSvClrJitSlots] = {NULL};

  LockClrJit();
  for (uint32_t i = 0u; i < kSvClrJitSlots; ++i) {
    SvClrJitSlot* s = &g_clr_jit_slots[i];
    if (s->module_base != NULL && SvAtomicLoadPtr(&s->orig_compile_method) == NULL) {
      PVOID orig_gj = SvAtomicLoadPtr(&s->orig_get_jit);
      probes[i] = (orig_gj != NULL) ? orig_gj : s->get_jit_export;
    }
  }
  UnlockClrJit();

  for (uint32_t i = 0u; i < kSvClrJitSlots; ++i) {
    if (probes[i] == NULL) {
      continue;
    }
    PVOID jit = SafeInvokeGetJit((SvClrGetJitFn)probes[i]);
    if (jit != NULL) {
      TryHookClrJitCompileMethodForSlot(i, jit);
    }
  }
}

_Use_decl_annotations_ void SvHooksClrJitNotifyModuleUnloaded(PVOID unloaded_base) {
  if (unloaded_base == NULL) {
    return;
  }
  LockClrJit();
  for (uint32_t i = 0u; i < kSvClrJitSlots; ++i) {
    SvClrJitSlot* s = &g_clr_jit_slots[i];
    if (s->module_base == unloaded_base) {
      (void)SvAtomicIncrementU32(&s->generation);
      if (s->compile_hooked != 0u) {
        s->compile_hooked = 0u;
        (void)SvAtomicDecrementU32(&g_clrjit_active_hooks);
      }
      s->module_base = NULL;
      s->get_jit_export = NULL;
      SvAtomicStorePtr(&s->orig_get_jit, NULL);
      SvAtomicStorePtr(&s->orig_compile_method, NULL);
      SvAtomicStorePtr(&s->vtable_slot_addr, NULL);
      s->is_coreclr_x86 = 0u;
    }
  }
  UnlockClrJit();
}

bool SvHooksClrJitHasActiveHook(void) {
  return SvAtomicLoadU32(&g_clrjit_active_hooks) != 0u;
}

// ---------------------------------------------------------------------------
// Unmanaged CLR Hosting Hooks (mscoree.dll, coreclr.dll, hostfxr.dll)
// ---------------------------------------------------------------------------

static HRESULT WINAPI HookClrCreateInstance(_In_ const GUID* clsid, _In_ const GUID* riid,
                                            _Out_ PVOID* pp_interface) {
  SvClrCreateInstanceFn orig = (SvClrCreateInstanceFn)g_orig_clr_create_instance;
  const void* ret_addr = _ReturnAddress();
  const HRESULT hr = orig(clsid, riid, pp_interface);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      GUID g_clsid = {0};
      GUID g_riid = {0};
      if (clsid != NULL && SvSafeCopyBytes(&g_clsid, clsid, sizeof(g_clsid))) {
        (void)SvTlvAddGuid(&tlv, 0u, &g_clsid);
      }
      if (riid != NULL && SvSafeCopyBytes(&g_riid, riid, sizeof(g_riid))) {
        (void)SvTlvAddGuid(&tlv, 1u, &g_riid);
      }
      SvHookPublishTlvWithCaller(kSvApiClrCreateInstance, kSvApiCatScript, 0u, (int32_t)hr, &caller,
                                 0u, &tlv);
      if (caller.trust_tier == kSvCallerTrustUnbackedExec) {
        (void)SvRingPublishSecuritySignal(kSvSignalDotNetInMemoryAssembly, kSvSeverityHigh, 88u,
                                          caller.trust_tier, caller.caller_rva, 0u,
                                          "CLRCreateInstance", 17u);
      }
    }
    SvReentrancyLeave(slot);
  }
  return hr;
}

static HRESULT WINAPI HookCorBindToRuntimeEx(_In_opt_ LPCWSTR version,
                                             _In_opt_ LPCWSTR build_flavor,
                                             _In_ DWORD startup_flags, _In_ const GUID* rclsid,
                                             _In_ const GUID* riid, _Out_ PVOID* ppv) {
  SvCorBindToRuntimeExFn orig = (SvCorBindToRuntimeExFn)g_orig_cor_bind_to_runtime_ex;
  const void* ret_addr = _ReturnAddress();
  const HRESULT hr = orig(version, build_flavor, startup_flags, rclsid, riid, ppv);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      if (version != NULL) {
        (void)SvTlvAddWideString(&tlv, 0u, (const uint16_t*)version, 64u);
      }
      if (build_flavor != NULL) {
        (void)SvTlvAddWideString(&tlv, 1u, (const uint16_t*)build_flavor, 64u);
      }
      (void)SvTlvAddU32(&tlv, 2u, (uint32_t)startup_flags);
      SvHookPublishTlvWithCaller(kSvApiCorBindToRuntimeEx, kSvApiCatScript, 0u, (int32_t)hr,
                                 &caller, (uint64_t)startup_flags, &tlv);
      if (caller.trust_tier == kSvCallerTrustUnbackedExec) {
        (void)SvRingPublishSecuritySignal(kSvSignalDotNetInMemoryAssembly, kSvSeverityHigh, 88u,
                                          caller.trust_tier, caller.caller_rva,
                                          (uint64_t)startup_flags, "CorBindToRuntimeEx", 18u);
      }
    }
    SvReentrancyLeave(slot);
  }
  return hr;
}

static int WINAPI HookCoreClrInitialize(_In_opt_ const char* exe_path,
                                        _In_opt_ const char* app_domain_friendly_name,
                                        _In_ int property_count,
                                        _In_reads_opt_(property_count) const char** prop_keys,
                                        _In_reads_opt_(property_count) const char** prop_values,
                                        _Out_ PVOID* host_handle, _Out_ uint32_t* domain_id) {
  SvCoreClrInitializeFn orig = (SvCoreClrInitializeFn)g_orig_coreclr_initialize;
  const void* ret_addr = _ReturnAddress();
  const int hr = orig(exe_path, app_domain_friendly_name, property_count, prop_keys, prop_values,
                      host_handle, domain_id);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      if (exe_path != NULL) {
        char exe_buf[180] = {0};
        const uint16_t elen =
            SvHookReadAnsiToUtf8(exe_path, exe_buf, sizeof(exe_buf), &tlv.flags);
        if (elen > 0u) {
          (void)SvTlvAddUtf8(&tlv, 0u, exe_buf, elen);
        }
      }
      if (app_domain_friendly_name != NULL) {
        char dom_buf[128] = {0};
        const uint16_t dlen = SvHookReadAnsiToUtf8(app_domain_friendly_name, dom_buf,
                                                   sizeof(dom_buf), &tlv.flags);
        if (dlen > 0u) {
          (void)SvTlvAddUtf8(&tlv, 1u, dom_buf, dlen);
        }
      }
      (void)SvTlvAddU32(&tlv, 2u, (property_count > 0) ? (uint32_t)property_count : 0u);
      SvHookPublishTlvWithCaller(kSvApiCoreClrInitialize, kSvApiCatScript, 0u, (int32_t)hr, &caller,
                                 (property_count > 0) ? (uint64_t)(uint32_t)property_count : 0u,
                                 &tlv);
      if (caller.trust_tier == kSvCallerTrustUnbackedExec) {
        (void)SvRingPublishSecuritySignal(kSvSignalDotNetInMemoryAssembly, kSvSeverityHigh, 88u,
                                          caller.trust_tier, caller.caller_rva, 0u,
                                          "coreclr_initialize", 18u);
      }
    }
    SvReentrancyLeave(slot);
  }
  return hr;
}

static int32_t __cdecl HookHostFxrInitForRuntimeConfig(_In_opt_ LPCWSTR runtime_config_path,
                                                       _In_opt_ const void* parameters,
                                                       _Out_ PVOID* host_context_handle) {
  SvHostFxrInitForRuntimeConfigFn orig =
      (SvHostFxrInitForRuntimeConfigFn)g_orig_hostfxr_init_config;
  const void* ret_addr = _ReturnAddress();
  const int32_t rc = orig(runtime_config_path, parameters, host_context_handle);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      if (runtime_config_path != NULL) {
        (void)SvTlvAddWideString(&tlv, 0u, (const uint16_t*)runtime_config_path, 180u);
      }
      SvHookPublishTlvWithCaller(kSvApiHostFxrInitForRuntimeConfig, kSvApiCatScript, 0u, rc,
                                 &caller, 0u, &tlv);
      if (caller.trust_tier == kSvCallerTrustUnbackedExec) {
        (void)SvRingPublishSecuritySignal(kSvSignalDotNetInMemoryAssembly, kSvSeverityHigh, 88u,
                                          caller.trust_tier, caller.caller_rva, 0u,
                                          "hostfxr_init_config", 19u);
      }
    }
    SvReentrancyLeave(slot);
  }
  return rc;
}

static int32_t __cdecl HookHostFxrInitForCommandLine(_In_ int argc,
                                                     _In_reads_opt_(argc) const LPCWSTR* argv,
                                                     _In_opt_ const void* parameters,
                                                     _Out_ PVOID* host_context_handle) {
  SvHostFxrInitForCommandLineFn orig = (SvHostFxrInitForCommandLineFn)g_orig_hostfxr_init_cmdline;
  const void* ret_addr = _ReturnAddress();
  const int32_t rc = orig(argc, argv, parameters, host_context_handle);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      const uint32_t safe_argc = (argc > 0) ? (uint32_t)argc : 0u;
      (void)SvTlvAddU32(&tlv, 0u, safe_argc);
      if (safe_argc > 0u && argv != NULL) {
        PVOID arg0 = NULL;
        if (SvSafeReadPtr((const void*)argv, &arg0) && arg0 != NULL) {
          (void)SvTlvAddWideString(&tlv, 1u, (const uint16_t*)arg0, 180u);
        }
      }
      SvHookPublishTlvWithCaller(kSvApiHostFxrInitForCommandLine, kSvApiCatScript, 0u, rc, &caller,
                                 (uint64_t)safe_argc, &tlv);
      if (caller.trust_tier == kSvCallerTrustUnbackedExec) {
        (void)SvRingPublishSecuritySignal(kSvSignalDotNetInMemoryAssembly, kSvSeverityHigh, 88u,
                                          caller.trust_tier, caller.caller_rva, (uint64_t)safe_argc,
                                          "hostfxr_init_cmdline", 20u);
      }
    }
    SvReentrancyLeave(slot);
  }
  return rc;
}

// ---------------------------------------------------------------------------
// Dynamic In-Proc COM Method Hooks (8-Slot Address-Keyed Dispatch Tables)
// ---------------------------------------------------------------------------

// --- IVssBackupComponents::DeleteSnapshots (vssapi.dll vtable slot 39) ---

__declspec(noinline) static HRESULT CommonHookVssDeleteSnapshots(
    _In_ uint32_t slot_idx, _In_ const void* ret_addr, _In_ PVOID this_ptr,
    _In_ GUID source_object_id, _In_ int32_t source_object_type, _In_ BOOL force_delete,
    _Out_ LONG* deleted_snapshots, _Out_ GUID* nondeleted_snapshot_id) {
  SvVssDeleteSnapshotsFn orig =
      (SvVssDeleteSnapshotsFn)SvAtomicLoadPtr(&g_vss_delete_slots[slot_idx].orig_trampoline);
  if (orig == NULL) {
    return E_UNEXPECTED;
  }

  uint32_t rslot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&rslot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    (void)SvRingPublishSecuritySignal(
        kSvSignalVssShadowCopyDelete, kSvSeverityCritical, 95u, caller.trust_tier,
        caller.caller_rva, ((uint64_t)(uint32_t)source_object_type << 1) | (force_delete ? 1u : 0u),
        NULL, 0u);
    SvReentrancyLeave(rslot);
  }

  const HRESULT hr = orig(this_ptr, source_object_id, source_object_type, force_delete,
                          deleted_snapshots, nondeleted_snapshot_id);

  if (SvRingIsActive() && SvReentrancyEnter(&rslot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddGuid(&tlv, 0u, &source_object_id);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)source_object_type);
    (void)SvTlvAddU32(&tlv, 2u, force_delete ? 1u : 0u);
    SvHookPublishTlvWithCaller(kSvApiVssDeleteSnapshots, kSvApiCatFile, 0u, (int32_t)hr, &caller,
                               (uint64_t)(uint32_t)source_object_type, &tlv);
    SvReentrancyLeave(rslot);
  }
  return hr;
}

#define SV_DEFINE_VSS_DELETE_SLOT(idx)                                                             \
  static HRESULT WINAPI HookVssDeleteSnapshotsSlot##idx(                                           \
      _In_ PVOID this_ptr, _In_ GUID source_object_id, _In_ int32_t source_object_type,            \
      _In_ BOOL force_delete, _Out_ LONG* deleted_snapshots, _Out_ GUID* nondeleted_snapshot_id) { \
    return CommonHookVssDeleteSnapshots(idx##u, _ReturnAddress(), this_ptr, source_object_id,      \
                                        source_object_type, force_delete, deleted_snapshots,       \
                                        nondeleted_snapshot_id);                                   \
  }

SV_DEFINE_VSS_DELETE_SLOT(0)
SV_DEFINE_VSS_DELETE_SLOT(1)
SV_DEFINE_VSS_DELETE_SLOT(2)
SV_DEFINE_VSS_DELETE_SLOT(3)
SV_DEFINE_VSS_DELETE_SLOT(4)
SV_DEFINE_VSS_DELETE_SLOT(5)
SV_DEFINE_VSS_DELETE_SLOT(6)
SV_DEFINE_VSS_DELETE_SLOT(7)

static void* const kSvVssDeleteDetours[kSvComDynSlots] = {
    (void*)HookVssDeleteSnapshotsSlot0, (void*)HookVssDeleteSnapshotsSlot1,
    (void*)HookVssDeleteSnapshotsSlot2, (void*)HookVssDeleteSnapshotsSlot3,
    (void*)HookVssDeleteSnapshotsSlot4, (void*)HookVssDeleteSnapshotsSlot5,
    (void*)HookVssDeleteSnapshotsSlot6, (void*)HookVssDeleteSnapshotsSlot7,
};

static HRESULT WINAPI HookCreateVssBackupComponentsInternal(_Out_ PVOID* pp_backup) {
  SvCreateVssBackupComponentsInternalFn orig =
      (SvCreateVssBackupComponentsInternalFn)g_orig_create_vss_backup_components;
  const void* ret_addr = _ReturnAddress();
  const HRESULT hr = orig(pp_backup);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    PVOID vss_obj = NULL;
    if (SUCCEEDED(hr) && pp_backup != NULL) {
      (void)SvSafeReadPtr(pp_backup, &vss_obj);
    }

    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, vss_obj);
    SvHookPublishTlvWithCaller(kSvApiCreateVssBackupComponentsInternal, kSvApiCatFile, 0u,
                               (int32_t)hr, &caller, (uint64_t)(uintptr_t)vss_obj, &tlv);

    if (vss_obj != NULL) {
      PVOID vtable = NULL;
      PVOID del_fn = NULL;
      if (SvSafeReadPtr(vss_obj, &vtable) && vtable != NULL &&
          SvSafeReadPtr(((PVOID*)vtable) + kSvVssDeleteSnapshotsVtblSlot, &del_fn) &&
          del_fn != NULL) {
        PVOID vss_mod_base = NULL;
        if (VerifyComImplInAllowedModules(del_fn, "vssapi.dll", NULL, NULL, &vss_mod_base)) {
          InstallComDynamicSlot(g_vss_delete_slots, kSvVssDeleteDetours,
                                "vssapi!IVssBackupComponents::DeleteSnapshots", vss_mod_base,
                                del_fn);
        }
      }
    }
    SvReentrancyLeave(slot);
  }
  return hr;
}

// --- IWbemServices::ExecQuery (fastprox.dll slot 20) & ExecMethod (slot 24) ---

__declspec(noinline) static HRESULT CommonHookWbemExecQuery(
    _In_ uint32_t slot_idx, _In_ const void* ret_addr, _In_ PVOID this_ptr,
    _In_ LPCWSTR query_language, _In_ LPCWSTR query, _In_ LONG flags, _In_opt_ PVOID ctx,
    _Out_opt_ PVOID* out_enum) {
  SvWbemExecQueryFn orig =
      (SvWbemExecQueryFn)SvAtomicLoadPtr(&g_wbem_exec_query_slots[slot_idx].orig_trampoline);
  if (orig == NULL) {
    return E_UNEXPECTED;
  }

  const HRESULT hr = orig(this_ptr, query_language, query, flags, ctx, out_enum);

  uint32_t rslot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&rslot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddWideString(&tlv, 0u, (const uint16_t*)query_language, 64u);
    (void)SvTlvAddWideString(&tlv, 1u, (const uint16_t*)query, 180u);
    SvHookPublishTlvWithCaller(kSvApiWbemExecQuery, kSvApiCatComWmi, 0u, (int32_t)hr, &caller,
                               (uint64_t)(uint32_t)flags, &tlv);

    (void)SvRingPublishSecuritySignal(kSvSignalComWmiLateralOrExec, kSvSeverityHigh, 85u,
                                      caller.trust_tier, caller.caller_rva,
                                      (uint64_t)(uint32_t)flags, NULL, 0u);
    SvReentrancyLeave(rslot);
  }
  return hr;
}

#define SV_DEFINE_WBEM_EXEC_QUERY_SLOT(idx)                                                   \
  static HRESULT WINAPI HookWbemExecQuerySlot##idx(                                           \
      _In_ PVOID this_ptr, _In_ LPCWSTR query_language, _In_ LPCWSTR query, _In_ LONG flags,  \
      _In_opt_ PVOID ctx, _Out_opt_ PVOID* out_enum) {                                        \
    return CommonHookWbemExecQuery(idx##u, _ReturnAddress(), this_ptr, query_language, query, \
                                   flags, ctx, out_enum);                                     \
  }

SV_DEFINE_WBEM_EXEC_QUERY_SLOT(0)
SV_DEFINE_WBEM_EXEC_QUERY_SLOT(1)
SV_DEFINE_WBEM_EXEC_QUERY_SLOT(2)
SV_DEFINE_WBEM_EXEC_QUERY_SLOT(3)
SV_DEFINE_WBEM_EXEC_QUERY_SLOT(4)
SV_DEFINE_WBEM_EXEC_QUERY_SLOT(5)
SV_DEFINE_WBEM_EXEC_QUERY_SLOT(6)
SV_DEFINE_WBEM_EXEC_QUERY_SLOT(7)

static void* const kSvWbemExecQueryDetours[kSvComDynSlots] = {
    (void*)HookWbemExecQuerySlot0, (void*)HookWbemExecQuerySlot1, (void*)HookWbemExecQuerySlot2,
    (void*)HookWbemExecQuerySlot3, (void*)HookWbemExecQuerySlot4, (void*)HookWbemExecQuerySlot5,
    (void*)HookWbemExecQuerySlot6, (void*)HookWbemExecQuerySlot7,
};

__declspec(noinline) static HRESULT CommonHookWbemExecMethod(
    _In_ uint32_t slot_idx, _In_ const void* ret_addr, _In_ PVOID this_ptr,
    _In_ LPCWSTR object_path, _In_ LPCWSTR method_name, _In_ LONG flags, _In_opt_ PVOID ctx,
    _In_opt_ PVOID in_params, _Inout_opt_ PVOID* out_params, _Inout_opt_ PVOID* call_result) {
  SvWbemExecMethodFn orig =
      (SvWbemExecMethodFn)SvAtomicLoadPtr(&g_wbem_exec_method_slots[slot_idx].orig_trampoline);
  if (orig == NULL) {
    return E_UNEXPECTED;
  }

  const HRESULT hr =
      orig(this_ptr, object_path, method_name, flags, ctx, in_params, out_params, call_result);

  uint32_t rslot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&rslot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddWideString(&tlv, 0u, (const uint16_t*)object_path, 160u);
    (void)SvTlvAddWideString(&tlv, 1u, (const uint16_t*)method_name, 128u);
    SvHookPublishTlvWithCaller(kSvApiWbemExecMethod, kSvApiCatComWmi, 0u, (int32_t)hr, &caller,
                               (uint64_t)(uint32_t)flags, &tlv);

    (void)SvRingPublishSecuritySignal(kSvSignalComWmiLateralOrExec, kSvSeverityHigh, 88u,
                                      caller.trust_tier, caller.caller_rva,
                                      (uint64_t)(uint32_t)flags, NULL, 0u);
    SvReentrancyLeave(rslot);
  }
  return hr;
}

#define SV_DEFINE_WBEM_EXEC_METHOD_SLOT(idx)                                                      \
  static HRESULT WINAPI HookWbemExecMethodSlot##idx(                                              \
      _In_ PVOID this_ptr, _In_ LPCWSTR object_path, _In_ LPCWSTR method_name, _In_ LONG flags,   \
      _In_opt_ PVOID ctx, _In_opt_ PVOID in_params, _Inout_opt_ PVOID* out_params,                \
      _Inout_opt_ PVOID* call_result) {                                                           \
    return CommonHookWbemExecMethod(idx##u, _ReturnAddress(), this_ptr, object_path, method_name, \
                                    flags, ctx, in_params, out_params, call_result);              \
  }

SV_DEFINE_WBEM_EXEC_METHOD_SLOT(0)
SV_DEFINE_WBEM_EXEC_METHOD_SLOT(1)
SV_DEFINE_WBEM_EXEC_METHOD_SLOT(2)
SV_DEFINE_WBEM_EXEC_METHOD_SLOT(3)
SV_DEFINE_WBEM_EXEC_METHOD_SLOT(4)
SV_DEFINE_WBEM_EXEC_METHOD_SLOT(5)
SV_DEFINE_WBEM_EXEC_METHOD_SLOT(6)
SV_DEFINE_WBEM_EXEC_METHOD_SLOT(7)

static void* const kSvWbemExecMethodDetours[kSvComDynSlots] = {
    (void*)HookWbemExecMethodSlot0, (void*)HookWbemExecMethodSlot1, (void*)HookWbemExecMethodSlot2,
    (void*)HookWbemExecMethodSlot3, (void*)HookWbemExecMethodSlot4, (void*)HookWbemExecMethodSlot5,
    (void*)HookWbemExecMethodSlot6, (void*)HookWbemExecMethodSlot7,
};

// --- IWbemLocator::ConnectServer (wbemprox.dll / fastprox.dll vtable slot 3) ---

__declspec(noinline) static HRESULT CommonHookWbemConnectServer(
    _In_ uint32_t slot_idx, _In_ PVOID this_ptr, _In_ LPCWSTR network_resource,
    _In_opt_ LPCWSTR user, _In_opt_ LPCWSTR password, _In_opt_ LPCWSTR locale,
    _In_ LONG security_flags, _In_opt_ LPCWSTR authority, _In_opt_ PVOID ctx,
    _Out_ PVOID* out_namespace) {
  SvWbemConnectServerFn orig =
      (SvWbemConnectServerFn)SvAtomicLoadPtr(&g_wbem_connect_slots[slot_idx].orig_trampoline);
  if (orig == NULL) {
    return E_UNEXPECTED;
  }

  const HRESULT hr = orig(this_ptr, network_resource, user, password, locale, security_flags,
                          authority, ctx, out_namespace);

  uint32_t rslot = 0u;
  if (SUCCEEDED(hr) && out_namespace != NULL && SvRingIsActive() && SvReentrancyEnter(&rslot)) {
    PVOID svc = NULL;
    PVOID vtable = NULL;
    if (SvSafeReadPtr(out_namespace, &svc) && svc != NULL && SvSafeReadPtr(svc, &vtable) &&
        vtable != NULL) {
      PVOID exec_query_fn = NULL;
      if (SvSafeReadPtr(((PVOID*)vtable) + kSvWbemExecQueryVtblSlot, &exec_query_fn) &&
          exec_query_fn != NULL) {
        PVOID mod_base = NULL;
        if (VerifyComImplInAllowedModules(exec_query_fn, "fastprox.dll", NULL, NULL, &mod_base)) {
          InstallComDynamicSlot(g_wbem_exec_query_slots, kSvWbemExecQueryDetours,
                                "fastprox!IWbemServices::ExecQuery", mod_base, exec_query_fn);
        }
      }

      PVOID exec_method_fn = NULL;
      if (SvSafeReadPtr(((PVOID*)vtable) + kSvWbemExecMethodVtblSlot, &exec_method_fn) &&
          exec_method_fn != NULL) {
        PVOID mod_base = NULL;
        if (VerifyComImplInAllowedModules(exec_method_fn, "fastprox.dll", NULL, NULL, &mod_base)) {
          InstallComDynamicSlot(g_wbem_exec_method_slots, kSvWbemExecMethodDetours,
                                "fastprox!IWbemServices::ExecMethod", mod_base, exec_method_fn);
        }
      }
    }
    SvReentrancyLeave(rslot);
  }
  return hr;
}

#define SV_DEFINE_WBEM_CONNECT_SLOT(idx)                                                           \
  static HRESULT WINAPI HookWbemConnectServerSlot##idx(                                            \
      _In_ PVOID this_ptr, _In_ LPCWSTR network_resource, _In_opt_ LPCWSTR user,                   \
      _In_opt_ LPCWSTR password, _In_opt_ LPCWSTR locale, _In_ LONG security_flags,                \
      _In_opt_ LPCWSTR authority, _In_opt_ PVOID ctx, _Out_ PVOID* out_namespace) {                \
    return CommonHookWbemConnectServer(idx##u, this_ptr, network_resource, user, password, locale, \
                                       security_flags, authority, ctx, out_namespace);             \
  }

SV_DEFINE_WBEM_CONNECT_SLOT(0)
SV_DEFINE_WBEM_CONNECT_SLOT(1)
SV_DEFINE_WBEM_CONNECT_SLOT(2)
SV_DEFINE_WBEM_CONNECT_SLOT(3)
SV_DEFINE_WBEM_CONNECT_SLOT(4)
SV_DEFINE_WBEM_CONNECT_SLOT(5)
SV_DEFINE_WBEM_CONNECT_SLOT(6)
SV_DEFINE_WBEM_CONNECT_SLOT(7)

static void* const kSvWbemConnectDetours[kSvComDynSlots] = {
    (void*)HookWbemConnectServerSlot0, (void*)HookWbemConnectServerSlot1,
    (void*)HookWbemConnectServerSlot2, (void*)HookWbemConnectServerSlot3,
    (void*)HookWbemConnectServerSlot4, (void*)HookWbemConnectServerSlot5,
    (void*)HookWbemConnectServerSlot6, (void*)HookWbemConnectServerSlot7,
};

// --- IActiveScriptParse::ParseScriptText (jscript.dll / vbscript.dll vtable slot 5) ---

__declspec(noinline) static HRESULT CommonHookActiveScriptParseText(
    _In_ uint32_t slot_idx, _In_ const void* ret_addr, _In_ PVOID this_ptr, _In_ LPCWSTR code,
    _In_opt_ LPCWSTR item_name, _In_opt_ PVOID context, _In_opt_ LPCWSTR delimiter,
    _In_ uintptr_t source_context_cookie, _In_ ULONG starting_line_number, _In_ DWORD flags,
    _Out_opt_ PVOID var_result, _Out_opt_ PVOID excep_info) {
  SvActiveScriptParseTextFn orig = (SvActiveScriptParseTextFn)SvAtomicLoadPtr(
      &g_active_script_parse_slots[slot_idx].orig_trampoline);
  if (orig == NULL) {
    return E_UNEXPECTED;
  }

  uint32_t rslot = 0u;
  if (code != NULL && SvRingIsActive() && SvReentrancyEnter(&rslot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddWideString(&tlv, 0u, (const uint16_t*)code, 180u);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)flags);
    SvHookPublishTlvWithCaller(kSvApiActiveScriptParseText, kSvApiCatScript, 0u, 0, &caller,
                               (uint64_t)flags, &tlv);
    SvReentrancyLeave(rslot);
  }

  return orig(this_ptr, code, item_name, context, delimiter, source_context_cookie,
              starting_line_number, flags, var_result, excep_info);
}

#define SV_DEFINE_ACTIVE_SCRIPT_PARSE_SLOT(idx)                                                   \
  static HRESULT WINAPI HookActiveScriptParseTextSlot##idx(                                       \
      _In_ PVOID this_ptr, _In_ LPCWSTR code, _In_opt_ LPCWSTR item_name, _In_opt_ PVOID context, \
      _In_opt_ LPCWSTR delimiter, _In_ uintptr_t source_context_cookie,                           \
      _In_ ULONG starting_line_number, _In_ DWORD flags, _Out_opt_ PVOID var_result,              \
      _Out_opt_ PVOID excep_info) {                                                               \
    return CommonHookActiveScriptParseText(idx##u, _ReturnAddress(), this_ptr, code, item_name,   \
                                           context, delimiter, source_context_cookie,             \
                                           starting_line_number, flags, var_result, excep_info);  \
  }

SV_DEFINE_ACTIVE_SCRIPT_PARSE_SLOT(0)
SV_DEFINE_ACTIVE_SCRIPT_PARSE_SLOT(1)
SV_DEFINE_ACTIVE_SCRIPT_PARSE_SLOT(2)
SV_DEFINE_ACTIVE_SCRIPT_PARSE_SLOT(3)
SV_DEFINE_ACTIVE_SCRIPT_PARSE_SLOT(4)
SV_DEFINE_ACTIVE_SCRIPT_PARSE_SLOT(5)
SV_DEFINE_ACTIVE_SCRIPT_PARSE_SLOT(6)
SV_DEFINE_ACTIVE_SCRIPT_PARSE_SLOT(7)

static void* const kSvActiveScriptParseDetours[kSvComDynSlots] = {
    (void*)HookActiveScriptParseTextSlot0, (void*)HookActiveScriptParseTextSlot1,
    (void*)HookActiveScriptParseTextSlot2, (void*)HookActiveScriptParseTextSlot3,
    (void*)HookActiveScriptParseTextSlot4, (void*)HookActiveScriptParseTextSlot5,
    (void*)HookActiveScriptParseTextSlot6, (void*)HookActiveScriptParseTextSlot7,
};

// Safe in-proc dynamic hook helper for CLSID_WbemLocator and CLSID_JScript/CLSID_VBScript.
__declspec(noinline) static void TryHookInProcComObject(_In_ const GUID* clsid,
                                                        _In_opt_ const GUID* riid,
                                                        _In_opt_ PVOID obj) {
  if (clsid == NULL || obj == NULL) {
    return;
  }

  if (GuidEquals(clsid, &kSvClsidWbemLocator)) {
    PVOID locator = NULL;
    bool release_locator = false;
    if (riid != NULL && GuidEquals(riid, &kSvIidWbemLocator)) {
      locator = obj;
    } else {
      PVOID vtable = NULL;
      PVOID qi_fn = NULL;
      PVOID mod_base = NULL;
      if (SvSafeReadPtr(obj, &vtable) && vtable != NULL && SvSafeReadPtr(vtable, &qi_fn) &&
          VerifyComImplInAllowedModules(qi_fn, "wbemprox.dll", "fastprox.dll", NULL, &mod_base)) {
        if (SUCCEEDED(((SvComQueryInterfaceFn)qi_fn)(obj, &kSvIidWbemLocator, &locator)) &&
            locator != NULL) {
          release_locator = true;
        }
      }
    }

    if (locator != NULL) {
      PVOID loc_vtbl = NULL;
      PVOID connect_fn = NULL;
      if (SvSafeReadPtr(locator, &loc_vtbl) && loc_vtbl != NULL &&
          SvSafeReadPtr(((PVOID*)loc_vtbl) + kSvWbemConnectServerVtblSlot, &connect_fn) &&
          connect_fn != NULL) {
        PVOID mod_base = NULL;
        if (VerifyComImplInAllowedModules(connect_fn, "wbemprox.dll", "fastprox.dll", NULL,
                                          &mod_base)) {
          InstallComDynamicSlot(g_wbem_connect_slots, kSvWbemConnectDetours,
                                "wbemprox!IWbemLocator::ConnectServer", mod_base, connect_fn);
        }
      }
      if (release_locator) {
        PVOID rel_fn = NULL;
        PVOID rel_mod = NULL;
        if (loc_vtbl != NULL && SvSafeReadPtr(((PVOID*)loc_vtbl) + 2u, &rel_fn) &&
            VerifyComImplInAllowedModules(rel_fn, "wbemprox.dll", "fastprox.dll", NULL, &rel_mod)) {
          (void)((SvComReleaseFn)rel_fn)(locator);
        }
      }
    }
    return;
  }

  if (GuidEquals(clsid, &kSvClsidJScript) || GuidEquals(clsid, &kSvClsidVBScript)) {
    PVOID parse_obj = NULL;
    bool release_parse = false;
    if (riid != NULL && GuidEquals(riid, &kSvIidActiveScriptParse)) {
      parse_obj = obj;
    } else {
      PVOID vtable = NULL;
      PVOID qi_fn = NULL;
      PVOID mod_base = NULL;
      if (SvSafeReadPtr(obj, &vtable) && vtable != NULL && SvSafeReadPtr(vtable, &qi_fn) &&
          VerifyComImplInAllowedModules(qi_fn, "jscript.dll", "vbscript.dll", "jscript9legacy.dll",
                                        &mod_base)) {
        if (SUCCEEDED(((SvComQueryInterfaceFn)qi_fn)(obj, &kSvIidActiveScriptParse, &parse_obj)) &&
            parse_obj != NULL) {
          release_parse = true;
        }
      }
    }

    if (parse_obj != NULL) {
      PVOID parse_vtbl = NULL;
      PVOID parse_fn = NULL;
      if (SvSafeReadPtr(parse_obj, &parse_vtbl) && parse_vtbl != NULL &&
          SvSafeReadPtr(((PVOID*)parse_vtbl) + kSvActiveScriptParseTextVtblSlot, &parse_fn) &&
          parse_fn != NULL) {
        PVOID mod_base = NULL;
        if (VerifyComImplInAllowedModules(parse_fn, "jscript.dll", "vbscript.dll",
                                          "jscript9legacy.dll", &mod_base)) {
          InstallComDynamicSlot(g_active_script_parse_slots, kSvActiveScriptParseDetours,
                                "activescript!IActiveScriptParse::ParseScriptText", mod_base,
                                parse_fn);
        }
      }
      if (release_parse) {
        PVOID rel_fn = NULL;
        PVOID rel_mod = NULL;
        if (parse_vtbl != NULL && SvSafeReadPtr(((PVOID*)parse_vtbl) + 2u, &rel_fn) &&
            VerifyComImplInAllowedModules(rel_fn, "jscript.dll", "vbscript.dll",
                                          "jscript9legacy.dll", &rel_mod)) {
          (void)((SvComReleaseFn)rel_fn)(parse_obj);
        }
      }
    }
  }
}

// ---------------------------------------------------------------------------
// JScript9Legacy & JScript9 (JsRunScript / JsParseScript / JsRunSerializedScript)
// ---------------------------------------------------------------------------

__declspec(noinline) static void PublishJScriptApiTlv(_In_ SvApiId api_id,
                                                      _In_ const void* ret_addr,
                                                      _In_opt_ LPCWSTR source_url,
                                                      _In_opt_ LPCWSTR script) {
  uint32_t slot = 0u;
  if (script == NULL || !SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return;
  }

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddWideString(&tlv, 0u, (const uint16_t*)source_url, 128u);
  (void)SvTlvAddWideString(&tlv, 1u, (const uint16_t*)script, 180u);
  SvHookPublishTlvWithCaller(api_id, kSvApiCatScript, 0u, 0, &caller, 0u, &tlv);
  SvReentrancyLeave(slot);
}

static uint32_t WINAPI HookJs9LegacyRunScript(_In_ LPCWSTR script, _In_ uintptr_t source_context,
                                              _In_opt_ LPCWSTR source_url,
                                              _Out_opt_ PVOID* result) {
  SvJsRunOrParseScriptFn orig = (SvJsRunOrParseScriptFn)g_orig_js9legacy_run_script;
  PublishJScriptApiTlv(kSvApiJsRunScript, _ReturnAddress(), source_url, script);
  return orig(script, source_context, source_url, result);
}

static uint32_t WINAPI HookJs9LegacyParseScript(_In_ LPCWSTR script, _In_ uintptr_t source_context,
                                                _In_opt_ LPCWSTR source_url,
                                                _Out_opt_ PVOID* result) {
  SvJsRunOrParseScriptFn orig = (SvJsRunOrParseScriptFn)g_orig_js9legacy_parse_script;
  PublishJScriptApiTlv(kSvApiJsParseScript, _ReturnAddress(), source_url, script);
  return orig(script, source_context, source_url, result);
}

static uint32_t WINAPI HookJs9LegacyRunSerializedScript(_In_ LPCWSTR script, _In_ uint8_t* buffer,
                                                        _In_ uintptr_t source_context,
                                                        _In_opt_ LPCWSTR source_url,
                                                        _Out_opt_ PVOID* result) {
  SvJsRunSerializedScriptFn orig = (SvJsRunSerializedScriptFn)g_orig_js9legacy_run_serialized;
  PublishJScriptApiTlv(kSvApiJsRunSerializedScript, _ReturnAddress(), source_url, script);
  return orig(script, buffer, source_context, source_url, result);
}

static uint32_t WINAPI HookJs9RunScript(_In_ LPCWSTR script, _In_ uintptr_t source_context,
                                        _In_opt_ LPCWSTR source_url, _Out_opt_ PVOID* result) {
  SvJsRunOrParseScriptFn orig = (SvJsRunOrParseScriptFn)g_orig_js9_run_script;
  PublishJScriptApiTlv(kSvApiJsRunScript, _ReturnAddress(), source_url, script);
  return orig(script, source_context, source_url, result);
}

static uint32_t WINAPI HookJs9ParseScript(_In_ LPCWSTR script, _In_ uintptr_t source_context,
                                          _In_opt_ LPCWSTR source_url, _Out_opt_ PVOID* result) {
  SvJsRunOrParseScriptFn orig = (SvJsRunOrParseScriptFn)g_orig_js9_parse_script;
  PublishJScriptApiTlv(kSvApiJsParseScript, _ReturnAddress(), source_url, script);
  return orig(script, source_context, source_url, result);
}

static uint32_t WINAPI HookJs9RunSerializedScript(_In_ LPCWSTR script, _In_ uint8_t* buffer,
                                                  _In_ uintptr_t source_context,
                                                  _In_opt_ LPCWSTR source_url,
                                                  _Out_opt_ PVOID* result) {
  SvJsRunSerializedScriptFn orig = (SvJsRunSerializedScriptFn)g_orig_js9_run_serialized;
  PublishJScriptApiTlv(kSvApiJsRunSerializedScript, _ReturnAddress(), source_url, script);
  return orig(script, buffer, source_context, source_url, result);
}

// ---------------------------------------------------------------------------
// COM & WinRT Hooks (combase.dll & ole32.dll)
// ---------------------------------------------------------------------------

// Managed COM and WinRT interop in PowerShell 5.1 / .NET invokes combase!CoCreateInstance(Ex),
// CoGetObject, and RoGetActivationFactory / RoActivateInstance directly from clr.dll / coreclr.dll
// (trust_tier == kSvCallerTrustSystemUi, clr_engine_kind != kSvClrEngineNone), so treat CLR engine
// callers as app-initiated for COM and WinRT activation.
static bool IsAppOrClrCaller(_In_ const SvCallerInfo* caller) {
  return caller->trust_tier >= kSvCallerTrustApp ||
         caller->clr_engine_kind != (uint8_t)kSvClrEngineNone;
}

__declspec(noinline) static void EmitComClsidSignals(_In_ const GUID* clsid, _In_ DWORD cls_context,
                                                     _In_ const SvCallerInfo* caller,
                                                     _In_opt_ const void* ret_addr,
                                                     _In_ bool has_remote_server) {
  if (IsChromiumAbeClsid(clsid)) {
    // Legitimate Edge/Chrome/WebView2 executables in OS Program Files routinely instantiate their
    // own IElevator COM service to decrypt their own profile; verify BOTH the host process AND
    // that the caller return address lives inside a committed MEM_IMAGE backed by OS System32 /
    // SysWOW64 or the trusted Chromium install tree (so injected shellcode or rogue DLLs inside
    // Edge/Chrome still fire ChromiumAbeAttempt).
    if (caller->trust_tier == kSvCallerTrustUnbackedExec ||
        !SvSyscallIcIsTrustedChromiumCaller(ret_addr)) {
      (void)SvRingPublishSecuritySignal(kSvSignalChromiumAbeAttempt, kSvSeverityCritical, 92u,
                                        caller->trust_tier, caller->caller_rva, (uint64_t)cls_context,
                                        NULL, 0u);
    }
    return;
  }

  if (GuidEquals(clsid, &kSvClsidTaskScheduler)) {
    (void)SvRingPublishSecuritySignal(kSvSignalComTaskScheduler, kSvSeverityHigh, 78u,
                                      caller->trust_tier, caller->caller_rva, (uint64_t)cls_context,
                                      NULL, 0u);
    return;
  }

  // Exclude CLSID_ShellLink (benign .lnk shortcut reading/writing) from WMI lateral-movement
  // alerts, and require app/unbacked/CLR caller trust tier for local CLSID_WbemLocator /
  // CLSID_ShellWindows so internal OS COM initialization does not false-positive.
  const bool is_wbem = GuidEquals(clsid, &kSvClsidWbemLocator);
  const bool is_shell_windows = GuidEquals(clsid, &kSvClsidShellWindows);
  if (has_remote_server || ((is_wbem || is_shell_windows) && IsAppOrClrCaller(caller))) {
    char guid_str[40] = {0};
    const uint16_t dlen = (uint16_t)SvFormatGuid(clsid, guid_str, sizeof(guid_str));
    const SvSignalSeverity sev =
        (has_remote_server || is_wbem) ? kSvSeverityHigh : kSvSeverityMedium;
    const uint16_t score = has_remote_server ? 88u : (is_wbem ? 85u : 70u);
    (void)SvRingPublishSecuritySignal(kSvSignalComWmiLateralOrExec, sev, score, caller->trust_tier,
                                      caller->caller_rva, (uint64_t)cls_context,
                                      (dlen > 0u) ? guid_str : NULL, dlen);
  }
}

static const char* GetKnownClsidTag(_In_ const GUID* clsid) {
  if (GuidEquals(clsid, &kSvClsidWbemLocator)) {
    return "wbem";
  }
  if (GuidEquals(clsid, &kSvClsidTaskScheduler)) {
    return "task";
  }
  if (IsChromiumAbeClsid(clsid)) {
    return "elev";
  }
  if (GuidEquals(clsid, &kSvClsidJScript)) {
    return "js";
  }
  if (GuidEquals(clsid, &kSvClsidVBScript)) {
    return "vbs";
  }
  if (GuidEquals(clsid, &kSvClsidShellLink) || GuidEquals(clsid, &kSvClsidShellWindows)) {
    return "shell";
  }
  return NULL;
}

static HRESULT WINAPI HookCoCreateInstance(_In_ const GUID* rclsid, _In_opt_ PVOID unk_outer,
                                           _In_ DWORD cls_context, _In_ const GUID* riid,
                                           _Out_ PVOID* ppv) {
  SvCoCreateInstanceFn orig = (SvCoCreateInstanceFn)g_orig_co_create_instance;
  const void* ret_addr = _ReturnAddress();
  const HRESULT hr = orig(rclsid, unk_outer, cls_context, riid, ppv);

  uint32_t slot = 0u;
  if (rclsid != NULL && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    GUID clsid = {0};
    if (SvSafeCopyBytes(&clsid, rclsid, sizeof(clsid))) {
      const char* tag = GetKnownClsidTag(&clsid);
      SvCallerInfo caller = {0};
      SvClassifyCallerAddress(ret_addr, &caller);

      if (tag != NULL || IsAppOrClrCaller(&caller)) {
        SvTlvBuilder tlv;
        SvTlvInit(&tlv);
        (void)SvTlvAddGuid(&tlv, 0u, &clsid);
        (void)SvTlvAddU32(&tlv, 1u, (uint32_t)cls_context);
        if (tag != NULL) {
          (void)SvTlvAddUtf8(&tlv, 2u, tag, SvAsciiLen(tag, 32u));
        }
        SvHookPublishTlvWithCaller(kSvApiCoCreateInstance, kSvApiCatComWmi, 0u, (int32_t)hr,
                                   &caller, (uint64_t)cls_context, &tlv);
        EmitComClsidSignals(&clsid, cls_context, &caller, ret_addr, false);
      }

      if (SUCCEEDED(hr) && ppv != NULL) {
        PVOID obj = NULL;
        GUID local_riid = {0};
        const bool has_riid = (riid != NULL && SvSafeCopyBytes(&local_riid, riid, sizeof(GUID)));
        if (SvSafeReadPtr(ppv, &obj) && obj != NULL) {
          TryHookInProcComObject(&clsid, has_riid ? &local_riid : NULL, obj);
        }
      }
    }
    SvReentrancyLeave(slot);
  }
  return hr;
}

static HRESULT WINAPI HookCoCreateInstanceEx(_In_ const GUID* rclsid, _In_opt_ PVOID unk_outer,
                                             _In_ DWORD cls_ctx,
                                             _In_opt_ SvCoServerInfo* server_info, _In_ DWORD count,
                                             _Inout_updates_(count) SvMultiQi* results) {
  SvCoCreateInstanceExFn orig = (SvCoCreateInstanceExFn)g_orig_co_create_instance_ex;
  const void* ret_addr = _ReturnAddress();
  const HRESULT hr = orig(rclsid, unk_outer, cls_ctx, server_info, count, results);

  uint32_t slot = 0u;
  if (rclsid != NULL && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    GUID clsid = {0};
    if (SvSafeCopyBytes(&clsid, rclsid, sizeof(clsid))) {
      LPWSTR remote_host = NULL;
      bool has_remote = false;
      if (server_info != NULL) {
        SvCoServerInfo local_si = {0};
        if (SvSafeCopyBytes(&local_si, server_info, sizeof(local_si)) && local_si.name != NULL) {
          uint16_t first_char = 0u;
          if (SvSafeCopyBytes(&first_char, local_si.name, sizeof(first_char)) && first_char != 0u) {
            remote_host = local_si.name;
            has_remote = true;
          }
        }
      }
      const char* tag = GetKnownClsidTag(&clsid);
      SvCallerInfo caller = {0};
      SvClassifyCallerAddress(ret_addr, &caller);

      if (has_remote || tag != NULL || IsAppOrClrCaller(&caller)) {
        SvTlvBuilder tlv;
        SvTlvInit(&tlv);
        (void)SvTlvAddGuid(&tlv, 0u, &clsid);
        (void)SvTlvAddU32(&tlv, 1u, (uint32_t)cls_ctx);
        if (remote_host != NULL) {
          (void)SvTlvAddWideString(&tlv, 2u, (const uint16_t*)remote_host, 128u);
        }
        SvHookPublishTlvWithCaller(kSvApiCoCreateInstanceEx, kSvApiCatComWmi, 0u, (int32_t)hr,
                                   &caller, (uint64_t)cls_ctx, &tlv);
        EmitComClsidSignals(&clsid, cls_ctx, &caller, ret_addr, has_remote);
      }

      if (SUCCEEDED(hr) && results != NULL && count > 0u) {
        const uint32_t max_qi = (count <= 8u) ? (uint32_t)count : 8u;
        for (uint32_t i = 0u; i < max_qi; ++i) {
          SvMultiQi mq = {0};
          if (SvSafeCopyBytes(&mq, &results[i], sizeof(mq)) && SUCCEEDED(mq.hr) && mq.itf != NULL) {
            GUID local_iid = {0};
            const bool has_iid =
                (mq.iid != NULL && SvSafeCopyBytes(&local_iid, mq.iid, sizeof(GUID)));
            TryHookInProcComObject(&clsid, has_iid ? &local_iid : NULL, mq.itf);
          }
        }
      }
    }
    SvReentrancyLeave(slot);
  }
  return hr;
}

__declspec(noinline) static bool IsSuspiciousCoGetObjectMoniker(_In_opt_ LPCWSTR name) {
  if (name == NULL) {
    return false;
  }
  uint16_t wide[160] = {0};
  size_t chars = 0u;
  if (!SvSafeReadWideString((const uint16_t*)name, wide, 160u, &chars, NULL) || chars == 0u) {
    return false;
  }
  return SvWideContainsAsciiIgnoreCase(wide, chars, "elevation:", 10u) ||
         SvWideContainsAsciiIgnoreCase(wide, chars, "winmgmts:", 9u) ||
         SvWideContainsAsciiIgnoreCase(wide, chars, "script:", 7u) ||
         SvWideContainsAsciiIgnoreCase(wide, chars, "!new:", 5u);
}

static HRESULT WINAPI HookCoGetObject(_In_ LPCWSTR name, _In_opt_ PVOID bind_options,
                                      _In_ const GUID* riid, _Out_ PVOID* ppv) {
  SvCoGetObjectFn orig = (SvCoGetObjectFn)g_orig_co_get_object;
  const void* ret_addr = _ReturnAddress();
  const HRESULT hr = orig(name, bind_options, riid, ppv);

  uint32_t slot = 0u;
  if (name != NULL && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const bool suspicious = IsSuspiciousCoGetObjectMoniker(name);

    if (suspicious || IsAppOrClrCaller(&caller)) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddWideString(&tlv, 0u, (const uint16_t*)name, 180u);
      GUID local_riid = {0};
      if (riid != NULL && SvSafeCopyBytes(&local_riid, riid, sizeof(local_riid))) {
        (void)SvTlvAddGuid(&tlv, 1u, &local_riid);
      }
      SvHookPublishTlvWithCaller(kSvApiCoGetObject, kSvApiCatComWmi, 0u, (int32_t)hr, &caller, 0u,
                                 &tlv);

      if (suspicious) {
        (void)SvRingPublishSecuritySignal(kSvSignalComWmiLateralOrExec, kSvSeverityHigh, 85u,
                                          caller.trust_tier, caller.caller_rva, 0u, NULL, 0u);
      }
    }
    SvReentrancyLeave(slot);
  }
  return hr;
}

// Lazily resolves combase!WindowsGetStringRawBuffer without adding any DLL import.
__declspec(noinline) static SvWindowsGetStringRawBufferFn ResolveWinRtGetStringRawBuffer(void) {
  void* cached = SvAtomicLoadPtr(&g_fn_winrt_get_string_raw_buf);
  if (cached != NULL) {
    return (SvWindowsGetStringRawBufferFn)cached;
  }

  UNICODE_STRING combase_us = {0};
  RtlInitUnicodeString(&combase_us, L"combase.dll");
  PVOID combase_base = NULL;
  if (NT_SUCCESS(LdrGetDllHandle(NULL, NULL, &combase_us, &combase_base)) && combase_base != NULL) {
    SvPeExportInfo exp = {0};
    if (SvPeGetExportInfo(combase_base, &exp)) {
      PVOID fn = SvPeResolveExport(combase_base, &exp, "WindowsGetStringRawBuffer");
      if (fn != NULL) {
        SvAtomicStorePtr(&g_fn_winrt_get_string_raw_buf, fn);
        return (SvWindowsGetStringRawBufferFn)fn;
      }
    }
  }
  return NULL;
}

// Leaf SEH helper extracting a bounded UTF-16LE HSTRING preview via WindowsGetStringRawBuffer.
__declspec(noinline) static bool SafeAddHstringToTlv(_Inout_ SvTlvBuilder* tlv, _In_ uint8_t slot,
                                                     _In_opt_ PVOID hstring) {
  if (tlv == NULL || hstring == NULL) {
    return false;
  }
  SvWindowsGetStringRawBufferFn fn = ResolveWinRtGetStringRawBuffer();
  if (fn == NULL) {
    return false;
  }

  PCWSTR raw_ptr = NULL;
  UINT32 raw_len = 0u;
  bool ok = false;
  __try {
    raw_ptr = fn(hstring, &raw_len);
    ok = (raw_ptr != NULL && raw_len > 0u);
  } __except (ScriptComSehFilter(GetExceptionCode())) {
    ok = false;
  }

  if (!ok) {
    return false;
  }
  const size_t cap = (raw_len < 160u) ? (size_t)raw_len : 160u;
  return SvTlvAddWideString(tlv, slot, (const uint16_t*)raw_ptr, cap);
}

static HRESULT WINAPI HookRoActivateInstance(_In_opt_ PVOID activatable_class_id,
                                             _Out_ PVOID* instance) {
  SvRoActivateInstanceFn orig = (SvRoActivateInstanceFn)g_orig_ro_activate_instance;
  const void* ret_addr = _ReturnAddress();
  const HRESULT hr = orig(activatable_class_id, instance);

  uint32_t slot = 0u;
  if (activatable_class_id != NULL && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (IsAppOrClrCaller(&caller)) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SafeAddHstringToTlv(&tlv, 0u, activatable_class_id);
      SvHookPublishTlvWithCaller(kSvApiRoActivateInstance, kSvApiCatComWmi, 0u, (int32_t)hr,
                                 &caller, 0u, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return hr;
}

static HRESULT WINAPI HookRoGetActivationFactory(_In_opt_ PVOID activatable_class_id,
                                                 _In_ const GUID* iid, _Out_ PVOID* factory) {
  SvRoGetActivationFactoryFn orig = (SvRoGetActivationFactoryFn)g_orig_ro_get_activation_factory;
  const void* ret_addr = _ReturnAddress();
  const HRESULT hr = orig(activatable_class_id, iid, factory);

  uint32_t slot = 0u;
  if (activatable_class_id != NULL && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (IsAppOrClrCaller(&caller)) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SafeAddHstringToTlv(&tlv, 0u, activatable_class_id);
      GUID local_iid = {0};
      if (iid != NULL && SvSafeCopyBytes(&local_iid, iid, sizeof(local_iid))) {
        (void)SvTlvAddGuid(&tlv, 1u, &local_iid);
      }
      SvHookPublishTlvWithCaller(kSvApiRoGetActivationFactory, kSvApiCatComWmi, 0u, (int32_t)hr,
                                 &caller, 0u, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return hr;
}

// ---------------------------------------------------------------------------
// Credential Dump, Account & Lateral Movement Hooks
// ---------------------------------------------------------------------------

static LONG BadHandleSehFilter(_In_ DWORD code) {
  return (code == EXCEPTION_INVALID_HANDLE) ? EXCEPTION_EXECUTE_HANDLER : ScriptComSehFilter(code);
}

// A process with strict handle checks gets an exception instead of a status for a value that is no
// handle. The program did not make this call, so the exception must not end it.
__declspec(noinline) static NTSTATUS QueryProcessOfDumpHandle(
    _In_ HANDLE process, _Out_ PROCESS_BASIC_INFORMATION* info) {
  memset(info, 0, sizeof(*info));
  NTSTATUS status = STATUS_INVALID_HANDLE;
  __try {
    status = NtQueryInformationProcess(process, (PROCESSINFOCLASS)kSvProcessBasicInformationClass,
                                       info, (ULONG)sizeof(*info), NULL);
  } __except (BadHandleSehFilter(GetExceptionCode())) {
    status = STATUS_INVALID_HANDLE;
  }
  return status;
}

// Returns the process that holds the memory of a process snapshot, or NULL if `snapshot` is none or
// has no memory.
__declspec(noinline) static HANDLE QuerySnapshotClone(_In_ HANDLE snapshot) {
  HANDLE clone = NULL;
  NTSTATUS status = STATUS_INVALID_HANDLE;
  __try {
    status = PssNtQuerySnapshot(snapshot, kSvPssQueryVaCloneInformation, &clone,
                                (ULONG)sizeof(clone));
  } __except (BadHandleSehFilter(GetExceptionCode())) {
    status = STATUS_INVALID_HANDLE;
  }
  return NT_SUCCESS(status) ? clone : NULL;
}

// Returns the process that a dump handle belongs to, or 0 when it cannot be identified: the handle
// is invalid, has no query rights, or is a snapshot of another process.
//
// A snapshot is a structure in the memory of the program, which can write to it. So it only says
// which process to ask the kernel about. The parent of a clone is the process it was made from, and
// both have their PEB at the same address. A child that was started has another PEB.
static uint32_t QueryDumpTargetPid(_In_opt_ HANDLE process) {
  if (process == NULL) {
    return 0u;
  }
  PROCESS_BASIC_INFORMATION info = {0};
  const NTSTATUS status = QueryProcessOfDumpHandle(process, &info);
  if (status != STATUS_INVALID_HANDLE) {
    return NT_SUCCESS(status) ? (uint32_t)info.UniqueProcessId : 0u;
  }

  const uint32_t own_pid = SvGetCurrentProcessId();
  const HANDLE clone = QuerySnapshotClone(process);
  const bool is_own_clone = clone != NULL && NT_SUCCESS(QueryProcessOfDumpHandle(clone, &info)) &&
                            (uint32_t)(uintptr_t)info.Reserved3 /* parent */ == own_pid &&
                            info.PebBaseAddress == NtCurrentTeb()->ProcessEnvironmentBlock;
  return is_own_clone ? own_pid : 0u;
}

// Writes the signal text for a dump whose process ID argument was not confirmed by the handle.
static uint16_t DescribeUnconfirmedDump(_In_ uint32_t handle_pid, _In_ uint32_t process_id,
                                        _Out_writes_(cap) char* dst, _In_ size_t cap) {
  memset(dst, 0, cap);
  size_t pos = SvAppendAscii(dst, cap, 0u, "Process memory dump: the caller named process ");
  pos += SvFormatU32Dec(process_id, dst + pos, cap - pos);
  if (handle_pid != 0u) {
    pos = SvAppendAscii(dst, cap, pos, " but passed a handle to process ");
    pos += SvFormatU32Dec(handle_pid, dst + pos, cap - pos);
  } else {
    pos = SvAppendAscii(dst, cap, pos, " but the target of its handle is unknown");
  }
  return (uint16_t)pos;
}

// The handle decides what is dumped; `process_id` is only what the caller claims. The aux value of
// both records carries the process ID of the handle, or 0 when it is unknown, and never falls back
// to the claim. A signal has detail text exactly when the claim is not confirmed by the handle. An
// unknown target is always signaled: a handle with nothing but PROCESS_VM_READ cannot be
// identified, yet can be dumped.
static BOOL WINAPI HookMiniDumpWriteDump(_In_ HANDLE process, _In_ DWORD process_id,
                                         _In_ HANDLE file, _In_ DWORD dump_type,
                                         _In_opt_ PVOID exc_param, _In_opt_ PVOID user_stream,
                                         _In_opt_ PVOID callback) {
  SvMiniDumpWriteDumpFn orig = (SvMiniDumpWriteDumpFn)g_orig_minidump_write_dump;
  const void* ret_addr = _ReturnAddress();
  uint32_t slot = 0u;
  uint32_t handle_pid = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    handle_pid = QueryDumpTargetPid(process);
    SvReentrancyLeave(slot);
  }
  const BOOL ok = orig(process, process_id, file, dump_type, exc_param, user_stream, callback);

  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    // The dump runs callbacks of the caller, which can put another process behind the same handle
    // value. If the two answers differ, neither proves what was dumped.
    if (QueryDumpTargetPid(process) != handle_pid) {
      handle_pid = 0u;
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const uint64_t aux = ((uint64_t)handle_pid << 32) | (uint64_t)dump_type;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    // The host looks for lsass in this field, so with an unknown handle a claim that names another
    // process stays visible here: it can only add suspicion. A claim to be harmless (the caller
    // itself) is dropped. The signal below says that the target is unknown.
    uint32_t shown_pid = handle_pid;
    if (handle_pid == 0u && (uint32_t)process_id != SvGetCurrentProcessId()) {
      shown_pid = (uint32_t)process_id;
    }
    (void)SvTlvAddU32(&tlv, 0u, shown_pid);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)dump_type);
    (void)SvTlvAddPtr(&tlv, 2u, file);
    SvHookPublishTlvWithCaller(kSvApiMiniDumpWriteDump, kSvApiCatComWmi, 0u, ok ? 1 : 0, &caller,
                               aux, &tlv);
    // An ID of 0 names no process, so it does not contradict the handle.
    const bool unconfirmed =
        handle_pid == 0u || (process_id != 0u && (uint32_t)process_id != handle_pid);
    if (unconfirmed || handle_pid != SvGetCurrentProcessId()) {
      char detail[128];
      const uint16_t detail_len =
          unconfirmed
              ? DescribeUnconfirmedDump(handle_pid, (uint32_t)process_id, detail, sizeof(detail))
              : 0u;
      (void)SvRingPublishSecuritySignal(kSvSignalCredentialDump, kSvSeverityCritical, 95u,
                                        caller.trust_tier, caller.caller_rva, aux,
                                        unconfirmed ? detail : NULL, detail_len);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static DWORD WINAPI HookNetUserAdd(_In_opt_ LPCWSTR server_name, _In_ DWORD level, _In_ LPBYTE buf,
                                   _Out_opt_ LPDWORD parm_err) {
  SvNetUserAddFn orig = (SvNetUserAddFn)g_orig_net_user_add;
  const void* ret_addr = _ReturnAddress();
  const DWORD res = orig(server_name, level, buf, parm_err);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    PVOID name_ptr = NULL;
    if (buf != NULL) {
      (void)SvSafeReadPtr(buf, &name_ptr);
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddWideString(&tlv, 0u, (const uint16_t*)name_ptr, 96u);
    (void)SvTlvAddWideString(&tlv, 1u, (const uint16_t*)server_name, 96u);
    (void)SvTlvAddU32(&tlv, 2u, (uint32_t)level);
    SvHookPublishTlvWithCaller(kSvApiNetUserAdd, kSvApiCatComWmi, 0u, (int32_t)res, &caller,
                               (uint64_t)level, &tlv);
    SvReentrancyLeave(slot);
  }
  return res;
}

static DWORD WINAPI HookNetLocalGroupAddMembers(_In_opt_ LPCWSTR server_name,
                                                _In_ LPCWSTR group_name, _In_ DWORD level,
                                                _In_ LPBYTE buf, _In_ DWORD total_entries) {
  SvNetLocalGroupAddMembersFn orig = (SvNetLocalGroupAddMembersFn)g_orig_net_local_group_add;
  const void* ret_addr = _ReturnAddress();
  const DWORD res = orig(server_name, group_name, level, buf, total_entries);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddWideString(&tlv, 0u, (const uint16_t*)group_name, 96u);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)level);
    (void)SvTlvAddU32(&tlv, 2u, (uint32_t)total_entries);
    SvHookPublishTlvWithCaller(kSvApiNetLocalGroupAddMembers, kSvApiCatComWmi, 0u, (int32_t)res,
                               &caller, ((uint64_t)level << 32) | (uint64_t)total_entries, &tlv);
    SvReentrancyLeave(slot);
  }
  return res;
}

static DWORD WINAPI HookWNetAddConnection2W(_In_ SvNetResourceWPrefix* net_res,
                                            _In_opt_ LPCWSTR password, _In_opt_ LPCWSTR username,
                                            _In_ DWORD flags) {
  SvWNetAddConnection2WFn orig = (SvWNetAddConnection2WFn)g_orig_wnet_add_connection2_w;
  const void* ret_addr = _ReturnAddress();
  const DWORD res = orig(net_res, password, username, flags);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    LPWSTR remote_name = NULL;
    if (net_res != NULL) {
      SvNetResourceWPrefix nr = {0};
      if (SvSafeCopyBytes(&nr, net_res, sizeof(nr))) {
        remote_name = nr.remote_name;
      }
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddWideString(&tlv, 0u, (const uint16_t*)remote_name, 180u);
    (void)SvTlvAddWideString(&tlv, 1u, (const uint16_t*)username, 96u);
    (void)SvTlvAddU32(&tlv, 2u, (uint32_t)flags);
    SvHookPublishTlvWithCaller(kSvApiWNetAddConnection2W, kSvApiCatNetwork, 0u, (int32_t)res,
                               &caller, (uint64_t)flags, &tlv);
    SvReentrancyLeave(slot);
  }
  return res;
}

// ---------------------------------------------------------------------------
// Catalog Registration Tables
// ---------------------------------------------------------------------------

static const SvHookSpec kSvAmsiSpecs[] = {
    {"AmsiScanBuffer", "amsi!AmsiScanBuffer", (void*)HookAmsiScanBuffer, &g_orig_amsi_scan_buffer,
     false},
    {"AmsiScanString", "amsi!AmsiScanString", (void*)HookAmsiScanString, &g_orig_amsi_scan_string,
     false},
};

static const SvHookSpec kSvMscoreeSpecs[] = {
    {"CLRCreateInstance", "mscoree!CLRCreateInstance", (void*)HookClrCreateInstance,
     &g_orig_clr_create_instance, false},
    {"CorBindToRuntimeEx", "mscoree!CorBindToRuntimeEx", (void*)HookCorBindToRuntimeEx,
     &g_orig_cor_bind_to_runtime_ex, false},
};

static const SvHookSpec kSvCoreClrSpecs[] = {
    {"coreclr_initialize", "coreclr!coreclr_initialize", (void*)HookCoreClrInitialize,
     &g_orig_coreclr_initialize, false},
};

static const SvHookSpec kSvHostFxrSpecs[] = {
    {"hostfxr_initialize_for_runtime_config", "hostfxr!hostfxr_initialize_for_runtime_config",
     (void*)HookHostFxrInitForRuntimeConfig, &g_orig_hostfxr_init_config, false},
    {"hostfxr_initialize_for_dotnet_command_line",
     "hostfxr!hostfxr_initialize_for_dotnet_command_line", (void*)HookHostFxrInitForCommandLine,
     &g_orig_hostfxr_init_cmdline, false},
};

static const SvHookSpec kSvCombaseSpecs[] = {
    {"CoCreateInstance", "combase!CoCreateInstance", (void*)HookCoCreateInstance,
     &g_orig_co_create_instance, false},
    {"CoCreateInstanceEx", "combase!CoCreateInstanceEx", (void*)HookCoCreateInstanceEx,
     &g_orig_co_create_instance_ex, false},
    {"RoActivateInstance", "combase!RoActivateInstance", (void*)HookRoActivateInstance,
     &g_orig_ro_activate_instance, false},
    {"RoGetActivationFactory", "combase!RoGetActivationFactory", (void*)HookRoGetActivationFactory,
     &g_orig_ro_get_activation_factory, false},
};

static const SvHookSpec kSvOle32Specs[] = {
    {"CoGetObject", "ole32!CoGetObject", (void*)HookCoGetObject, &g_orig_co_get_object, false},
    {"CoCreateInstance", "ole32!CoCreateInstance", (void*)HookCoCreateInstance,
     &g_orig_co_create_instance, false},
    {"CoCreateInstanceEx", "ole32!CoCreateInstanceEx", (void*)HookCoCreateInstanceEx,
     &g_orig_co_create_instance_ex, false},
};

static const SvHookSpec kSvVssApiSpecs[] = {
    {"CreateVssBackupComponentsInternal", "vssapi!CreateVssBackupComponentsInternal",
     (void*)HookCreateVssBackupComponentsInternal, &g_orig_create_vss_backup_components, false},
};

static const SvHookSpec kSvJscript9LegacySpecs[] = {
    {"JsRunScript", "jscript9legacy!JsRunScript", (void*)HookJs9LegacyRunScript,
     &g_orig_js9legacy_run_script, false},
    {"JsParseScript", "jscript9legacy!JsParseScript", (void*)HookJs9LegacyParseScript,
     &g_orig_js9legacy_parse_script, false},
    {"JsRunSerializedScript", "jscript9legacy!JsRunSerializedScript",
     (void*)HookJs9LegacyRunSerializedScript, &g_orig_js9legacy_run_serialized, false},
};

static const SvHookSpec kSvJscript9Specs[] = {
    {"JsRunScript", "jscript9!JsRunScript", (void*)HookJs9RunScript, &g_orig_js9_run_script, false},
    {"JsParseScript", "jscript9!JsParseScript", (void*)HookJs9ParseScript, &g_orig_js9_parse_script,
     false},
    {"JsRunSerializedScript", "jscript9!JsRunSerializedScript", (void*)HookJs9RunSerializedScript,
     &g_orig_js9_run_serialized, false},
};

static const SvHookSpec kSvDbghelpSpecs[] = {
    {"MiniDumpWriteDump", "dbghelp!MiniDumpWriteDump", (void*)HookMiniDumpWriteDump,
     &g_orig_minidump_write_dump, false},
};

static const SvHookSpec kSvNetApiSpecs[] = {
    {"NetUserAdd", "netapi32!NetUserAdd", (void*)HookNetUserAdd, &g_orig_net_user_add, false},
    {"NetLocalGroupAddMembers", "netapi32!NetLocalGroupAddMembers",
     (void*)HookNetLocalGroupAddMembers, &g_orig_net_local_group_add, false},
};

static const SvHookSpec kSvMprSpecs[] = {
    {"WNetAddConnection2W", "mpr!WNetAddConnection2W", (void*)HookWNetAddConnection2W,
     &g_orig_wnet_add_connection2_w, false},
};

_Use_decl_annotations_ void SvHooksScriptComGetSpecs(SvModuleId mod_id,
                                                     const SvHookSpec** out_specs,
                                                     size_t* out_count) {
  *out_specs = NULL;
  *out_count = 0u;
  if (mod_id == kSvModAmsi) {
    *out_specs = kSvAmsiSpecs;
    *out_count = sizeof(kSvAmsiSpecs) / sizeof(kSvAmsiSpecs[0]);
  } else if (mod_id == kSvModMscoree) {
    *out_specs = kSvMscoreeSpecs;
    *out_count = sizeof(kSvMscoreeSpecs) / sizeof(kSvMscoreeSpecs[0]);
  } else if (mod_id == kSvModCoreClr) {
    *out_specs = kSvCoreClrSpecs;
    *out_count = sizeof(kSvCoreClrSpecs) / sizeof(kSvCoreClrSpecs[0]);
  } else if (mod_id == kSvModHostFxr) {
    *out_specs = kSvHostFxrSpecs;
    *out_count = sizeof(kSvHostFxrSpecs) / sizeof(kSvHostFxrSpecs[0]);
  } else if (mod_id == kSvModCombase) {
    *out_specs = kSvCombaseSpecs;
    *out_count = sizeof(kSvCombaseSpecs) / sizeof(kSvCombaseSpecs[0]);
  } else if (mod_id == kSvModOle32) {
    *out_specs = kSvOle32Specs;
    *out_count = sizeof(kSvOle32Specs) / sizeof(kSvOle32Specs[0]);
  } else if (mod_id == kSvModVssApi) {
    *out_specs = kSvVssApiSpecs;
    *out_count = sizeof(kSvVssApiSpecs) / sizeof(kSvVssApiSpecs[0]);
  } else if (mod_id == kSvModJscript9Legacy) {
    *out_specs = kSvJscript9LegacySpecs;
    *out_count = sizeof(kSvJscript9LegacySpecs) / sizeof(kSvJscript9LegacySpecs[0]);
  } else if (mod_id == kSvModJscript9) {
    *out_specs = kSvJscript9Specs;
    *out_count = sizeof(kSvJscript9Specs) / sizeof(kSvJscript9Specs[0]);
  } else if (mod_id == kSvModDbghelp) {
    *out_specs = kSvDbghelpSpecs;
    *out_count = sizeof(kSvDbghelpSpecs) / sizeof(kSvDbghelpSpecs[0]);
  } else if (mod_id == kSvModNetApi32) {
    *out_specs = kSvNetApiSpecs;
    *out_count = sizeof(kSvNetApiSpecs) / sizeof(kSvNetApiSpecs[0]);
  } else if (mod_id == kSvModMpr) {
    *out_specs = kSvMprSpecs;
    *out_count = sizeof(kSvMprSpecs) / sizeof(kSvMprSpecs[0]);
  }
}
