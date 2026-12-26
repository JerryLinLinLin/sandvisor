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
#include "sv_reentrancy.h"
#include "sv_ring.h"
#include "sv_seh.h"
#include "sv_tlv_encoder.h"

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
  kSvClrJitImageMethodCap = 64u,
  kSvDotNetPeCacheSize = 16u,
  kSvDotNetScanMaxPages = 1024u,  // Up to 4 MiB backward within allocation
  kSvDotNetSubPageMaxPages = 256u,
  kSvDotNetPeMaxSize = 64u * 1024u * 1024u,
  kSvComDynSlots = 8u,
  kSvVssDeleteSnapshotsVtblSlot = 39u,
  kSvWbemConnectServerVtblSlot = 3u,
  kSvWbemExecQueryVtblSlot = 20u,
  kSvWbemExecMethodVtblSlot = 24u,
  kSvActiveScriptParseTextVtblSlot = 5u,
};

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

static volatile uint64_t g_amsi_hashes[kSvAmsiCacheSize];
static volatile uint32_t g_clrjit_vtable_hooked = 0u;
static volatile uint32_t g_clrjit_image_log_count = 0u;
static SvDotNetPeCacheEntry g_dotnet_pe_cache[kSvDotNetPeCacheSize];
static SvDotNetNegCacheEntry g_dotnet_neg_cache[kSvDotNetPeCacheSize];
static uint32_t g_dotnet_pe_next_idx = 0u;
static uint32_t g_dotnet_neg_next_idx = 0u;
static volatile uint32_t g_dotnet_pe_lock = 0u;
static volatile uint32_t g_com_dyn_lock = 0u;
static void* volatile g_fn_winrt_get_string_raw_buf = NULL;

#if defined(_M_IX86)
extern void __cdecl SvClrCompileMethodThiscallX86(void);
extern int __stdcall SvCallThiscall5X86(_In_ void* fn, _In_ PVOID this_ptr, _In_ PVOID comp_hnd,
                                        _In_ PVOID method_info, _In_ unsigned int flags,
                                        _Out_opt_ uint8_t** entry_address,
                                        _Out_opt_ uint32_t* native_size_of_code);
int __stdcall SvClrCompileMethodCoreClrX86(_In_ PVOID this_ptr, _In_ PVOID comp_hnd,
                                           _In_ PVOID method_info, _In_ unsigned int flags,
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
static void* g_orig_clr_get_jit = NULL;
static void* g_orig_clr_compile_method = NULL;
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

// Validates that cand points to a valid PE32 (AnyCPU/x86) or PE32+ (x64) .NET assembly
// containing a non-zero COM descriptor (DataDirectory[14]) covering il_va, without ever
// reading past readable_end into an unverified or PAGE_GUARD region.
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

  uint32_t com_rva = 0u;
  uint32_t img_size = 0u;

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
  } else {
    return false;
  }

  if (com_rva == 0u || img_size < 0x200u || img_size > kSvDotNetPeMaxSize) {
    return false;
  }
  if ((il_va - cand_va) >= (uintptr_t)img_size) {
    return false;
  }

  *out_pe_size = img_size;
  return true;
}

// Leaf SEH helper scanning one committed page (8-byte steps) for 'MZ' header signatures.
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

  // 1. Fast check: mbi.AllocationBase (guard-checked if below mbi.BaseAddress) and mbi.BaseAddress.
  if (alloc_base != 0u && alloc_base <= il_va) {
    uintptr_t alloc_sub_base = 0u;
    uintptr_t alloc_sub_end = 0u;
    if (QueryDotNetPageRegion(alloc_base, mbi, &alloc_sub_base, &alloc_sub_end) &&
        TryValidateDotNetPeHeader((const void*)alloc_base, il_va, alloc_sub_end, &found_size)) {
      found_base = alloc_base;
    }
  }
  if (found_base == 0u && region_base != 0u && region_base != alloc_base && region_base <= il_va &&
      TryValidateDotNetPeHeader((const void*)region_base, il_va, region_end, &found_size)) {
    found_base = region_base;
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
  static const char kDetail[] = "In-memory .NET PE assembly (Assembly.Load)";
  (void)SvRingPublishSecuritySignal(kSvSignalDotNetInMemoryAssembly, kSvSeverityHigh, 82u,
                                    caller->trust_tier, caller->caller_rva, (uint64_t)found_size,
                                    kDetail, (uint16_t)(sizeof(kDetail) - 1u));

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

__declspec(noinline) static void OnClrCompileMethodCompleted(_In_ const void* ret_addr,
                                                             _In_ int res,
                                                             _In_opt_ PVOID method_info) {
  uint32_t slot = 0u;
  if (res != 0 || method_info == NULL || !SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return;
  }

  SvCorInfoMethodPrefix info = {0};
  if (SvSafeCopyBytes(&info, method_info, sizeof(info)) && info.il_code != NULL &&
      info.il_code_size > 0u) {
    MEMORY_BASIC_INFORMATION mbi = {0};
    SIZE_T ret_len = 0u;
    const bool has_mbi =
        NT_SUCCESS(NtQueryVirtualMemory(SV_NT_CURRENT_PROCESS, info.il_code,
                                        kSvMemoryBasicInformation, &mbi, sizeof(mbi), &ret_len));
    const bool is_image_backed = has_mbi && (mbi.Type == MEM_IMAGE);

    bool should_trace = false;
    if (is_image_backed) {
      // Light startup sampling cap for normal disk-backed BCL methods.
      if (SvAtomicLoadU32(&g_clrjit_image_log_count) < kSvClrJitImageMethodCap) {
        should_trace = (SvAtomicIncrementU32(&g_clrjit_image_log_count) <= kSvClrJitImageMethodCap);
      }
    } else if (has_mbi) {
      // MEM_PRIVATE or MEM_MAPPED IL: fileless / dynamic in-memory .NET assembly -> ALWAYS trace.
      should_trace = true;
    }

    if (should_trace) {
      SvCallerInfo caller = {0};
      SvClassifyCallerAddressNoWalk(ret_addr, &caller);

      uint16_t event_flags = 0u;
      if (!is_image_backed) {
        if (TryFindAndDumpDotNetPe(info.il_code, (uintptr_t)info.scope, &mbi, &caller)) {
          event_flags |= (uint16_t)kSvEventFlagMemoryPayloadExtracted;
        }
      }
      PublishClrCompileMethodTlv(&caller, (int32_t)res, event_flags, info.il_code,
                                 info.il_code_size);
    }
  }
  SvReentrancyLeave(slot);
}

static int WINAPI HookClrCompileMethod(_In_ PVOID this_ptr, _In_ PVOID comp_hnd,
                                       _In_ PVOID method_info, _In_ unsigned int flags,
                                       _Out_ uint8_t** entry_address,
                                       _Out_ uint32_t* native_size_of_code) {
  SvClrCompileMethodFn orig = (SvClrCompileMethodFn)SvAtomicLoadPtr(&g_orig_clr_compile_method);
  const void* ret_addr = _ReturnAddress();
  const int res = orig(this_ptr, comp_hnd, method_info, flags, entry_address, native_size_of_code);
  OnClrCompileMethodCompleted(ret_addr, res, method_info);
  return res;
}

#if defined(_M_IX86)
// Called by SvClrCompileMethodThiscallX86 (sv_rt_x86.asm) for x86 CoreCLR __thiscall compileMethod.
_Use_decl_annotations_ int __stdcall SvClrCompileMethodCoreClrX86(
    PVOID this_ptr, PVOID comp_hnd, PVOID method_info, unsigned int flags, uint8_t** entry_address,
    uint32_t* native_size_of_code, const void* ret_addr) {
  void* orig = SvAtomicLoadPtr(&g_orig_clr_compile_method);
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
  OnClrCompileMethodCompleted(ret_addr, res, method_info);
  return res;
}
#endif

static PVOID WINAPI HookClrGetJit(void) {
  SvClrGetJitFn orig = (SvClrGetJitFn)g_orig_clr_get_jit;
  PVOID jit = orig();

  // Safely hook ICorJitCompiler::compileMethod (vtable slot 0) once outside Loader Lock.
  if (jit != NULL && SvAtomicLoadPtr(&g_orig_clr_compile_method) == NULL &&
      SvAtomicCompareExchangeU32(&g_clrjit_vtable_hooked, 1u, 0u) == 0u) {
    PVOID vtable = NULL;
    PVOID compile_fn = NULL;
    if (SvSafeReadPtr(jit, &vtable) && vtable != NULL && SvSafeReadPtr(vtable, &compile_fn) &&
        compile_fn != NULL) {
      PVOID clrjit_base = NULL;
      (void)RtlPcToFileHeader(compile_fn, &clrjit_base);

      void* detour_fn = (void*)HookClrCompileMethod;
#if defined(_M_IX86)
      // CoreCLR x86 clrjit.dll exports jitStartup and uses __thiscall (ret 14h) for compileMethod,
      // whereas .NET Framework 4.x x86 clrjit.dll omits jitStartup and uses __stdcall (ret 18h).
      if (clrjit_base != NULL) {
        SvPeExportInfo exp = {0};
        if (SvPeGetExportInfo(clrjit_base, &exp) &&
            SvPeResolveExport(clrjit_base, &exp, "jitStartup") != NULL) {
          detour_fn = (void*)SvClrCompileMethodThiscallX86;
        }
      }
#endif
      (void)SvModuleInstallSingleDynamicHook("clrjit!compileMethod", clrjit_base, compile_fn,
                                             detour_fn, &g_orig_clr_compile_method);
    }
    SvAtomicStoreU32(&g_clrjit_vtable_hooked, 0u);
  }
  return jit;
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
    static const char kVssDetail[] = "IVssBackupComponents::DeleteSnapshots";
    (void)SvRingPublishSecuritySignal(
        kSvSignalVssShadowCopyDelete, kSvSeverityCritical, 95u, caller.trust_tier,
        caller.caller_rva, ((uint64_t)(uint32_t)source_object_type << 1) | (force_delete ? 1u : 0u),
        kVssDetail, (uint16_t)(sizeof(kVssDetail) - 1u));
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

    static const char kSigDetail[] = "IWbemServices::ExecQuery";
    (void)SvRingPublishSecuritySignal(
        kSvSignalComWmiLateralOrExec, kSvSeverityHigh, 85u, caller.trust_tier, caller.caller_rva,
        (uint64_t)(uint32_t)flags, kSigDetail, (uint16_t)(sizeof(kSigDetail) - 1u));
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

    static const char kSigDetail[] = "IWbemServices::ExecMethod";
    (void)SvRingPublishSecuritySignal(
        kSvSignalComWmiLateralOrExec, kSvSeverityHigh, 88u, caller.trust_tier, caller.caller_rva,
        (uint64_t)(uint32_t)flags, kSigDetail, (uint16_t)(sizeof(kSigDetail) - 1u));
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

__declspec(noinline) static void EmitComClsidSignals(_In_ const GUID* clsid, _In_ DWORD cls_context,
                                                     _In_ const SvCallerInfo* caller,
                                                     _In_ bool has_remote_server) {
  if (IsChromiumAbeClsid(clsid)) {
    static const char kAbeDetail[] = "Chromium/Edge/Brave App-Bound Encryption IElevator CLSID";
    (void)SvRingPublishSecuritySignal(kSvSignalChromiumAbeAttempt, kSvSeverityCritical, 92u,
                                      caller->trust_tier, caller->caller_rva, (uint64_t)cls_context,
                                      kAbeDetail, (uint16_t)(sizeof(kAbeDetail) - 1u));
    return;
  }

  if (GuidEquals(clsid, &kSvClsidTaskScheduler)) {
    static const char kTaskDetail[] = "CLSID_TaskScheduler";
    (void)SvRingPublishSecuritySignal(kSvSignalComTaskScheduler, kSvSeverityHigh, 78u,
                                      caller->trust_tier, caller->caller_rva, (uint64_t)cls_context,
                                      kTaskDetail, (uint16_t)(sizeof(kTaskDetail) - 1u));
    return;
  }

  const bool is_wbem = GuidEquals(clsid, &kSvClsidWbemLocator);
  const bool is_shell =
      GuidEquals(clsid, &kSvClsidShellLink) || GuidEquals(clsid, &kSvClsidShellWindows);
  if (is_wbem || is_shell || has_remote_server) {
    char guid_str[40] = {0};
    const char* detail = has_remote_server ? "DCOM remote CoCreateInstanceEx"
                                           : (is_wbem ? "CLSID_WbemLocator"
                                                      : (is_shell ? "CLSID_ShellObject" : NULL));
    uint16_t dlen = (detail != NULL) ? (uint16_t)SvAsciiLen(detail, 48u) : 0u;
    if (dlen == 0u) {
      dlen = (uint16_t)SvFormatGuid(clsid, guid_str, sizeof(guid_str));
      detail = guid_str;
    }
    const SvSignalSeverity sev =
        (has_remote_server || is_wbem) ? kSvSeverityHigh : kSvSeverityMedium;
    const uint16_t score = has_remote_server ? 88u : (is_wbem ? 85u : 70u);
    (void)SvRingPublishSecuritySignal(kSvSignalComWmiLateralOrExec, sev, score, caller->trust_tier,
                                      caller->caller_rva, (uint64_t)cls_context, detail, dlen);
  }
}

static const char* GetKnownClsidTag(_In_ const GUID* clsid) {
  if (GuidEquals(clsid, &kSvClsidWbemLocator)) {
    return "CLSID_WbemLocator";
  }
  if (GuidEquals(clsid, &kSvClsidTaskScheduler)) {
    return "CLSID_TaskScheduler";
  }
  if (IsChromiumAbeClsid(clsid)) {
    return "CLSID_ChromiumIElevator";
  }
  if (GuidEquals(clsid, &kSvClsidJScript)) {
    return "CLSID_JScript";
  }
  if (GuidEquals(clsid, &kSvClsidVBScript)) {
    return "CLSID_VBScript";
  }
  if (GuidEquals(clsid, &kSvClsidShellLink) || GuidEquals(clsid, &kSvClsidShellWindows)) {
    return "CLSID_ShellObject";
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

      if (tag != NULL || caller.trust_tier >= kSvCallerTrustApp) {
        SvTlvBuilder tlv;
        SvTlvInit(&tlv);
        (void)SvTlvAddGuid(&tlv, 0u, &clsid);
        (void)SvTlvAddU32(&tlv, 1u, (uint32_t)cls_context);
        if (tag != NULL) {
          (void)SvTlvAddUtf8(&tlv, 2u, tag, SvAsciiLen(tag, 32u));
        }
        SvHookPublishTlvWithCaller(kSvApiCoCreateInstance, kSvApiCatComWmi, 0u, (int32_t)hr,
                                   &caller, (uint64_t)cls_context, &tlv);
        EmitComClsidSignals(&clsid, cls_context, &caller, false);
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

      if (has_remote || tag != NULL || caller.trust_tier >= kSvCallerTrustApp) {
        SvTlvBuilder tlv;
        SvTlvInit(&tlv);
        (void)SvTlvAddGuid(&tlv, 0u, &clsid);
        (void)SvTlvAddU32(&tlv, 1u, (uint32_t)cls_ctx);
        if (remote_host != NULL) {
          (void)SvTlvAddWideString(&tlv, 2u, (const uint16_t*)remote_host, 128u);
        }
        SvHookPublishTlvWithCaller(kSvApiCoCreateInstanceEx, kSvApiCatComWmi, 0u, (int32_t)hr,
                                   &caller, (uint64_t)cls_ctx, &tlv);
        EmitComClsidSignals(&clsid, cls_ctx, &caller, has_remote);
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

    if (suspicious || caller.trust_tier >= kSvCallerTrustApp) {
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
        static const char kMonikerDetail[] = "Suspicious COM moniker via CoGetObject";
        (void)SvRingPublishSecuritySignal(kSvSignalComWmiLateralOrExec, kSvSeverityHigh, 85u,
                                          caller.trust_tier, caller.caller_rva, 0u, kMonikerDetail,
                                          (uint16_t)(sizeof(kMonikerDetail) - 1u));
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
    if (caller.trust_tier >= kSvCallerTrustApp) {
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
    if (caller.trust_tier >= kSvCallerTrustApp) {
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

static BOOL WINAPI HookMiniDumpWriteDump(_In_ HANDLE process, _In_ DWORD process_id,
                                         _In_ HANDLE file, _In_ DWORD dump_type,
                                         _In_opt_ PVOID exc_param, _In_opt_ PVOID user_stream,
                                         _In_opt_ PVOID callback) {
  SvMiniDumpWriteDumpFn orig = (SvMiniDumpWriteDumpFn)g_orig_minidump_write_dump;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(process, process_id, file, dump_type, exc_param, user_stream, callback);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const uint64_t aux = ((uint64_t)process_id << 32) | (uint64_t)dump_type;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddU32(&tlv, 0u, (uint32_t)process_id);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)dump_type);
    (void)SvTlvAddPtr(&tlv, 2u, file);
    SvHookPublishTlvWithCaller(kSvApiMiniDumpWriteDump, kSvApiCatComWmi, 0u, ok ? 1 : 0, &caller,
                               aux, &tlv);
    (void)SvRingPublishSecuritySignal(kSvSignalCredentialDump, kSvSeverityCritical, 95u,
                                      caller.trust_tier, caller.caller_rva, aux,
                                      "MiniDumpWriteDump process memory dump", 37u);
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

static const SvHookSpec kSvClrJitSpecs[] = {
    {"compileMethod", "clrjit!compileMethod", (void*)HookClrCompileMethod,
     &g_orig_clr_compile_method, false},
    {"getJit", "clrjit!getJit", (void*)HookClrGetJit, &g_orig_clr_get_jit, false},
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
  } else if (mod_id == kSvModClrJit) {
    *out_specs = kSvClrJitSpecs;
    *out_count = sizeof(kSvClrJitSpecs) / sizeof(kSvClrJitSpecs[0]);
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
