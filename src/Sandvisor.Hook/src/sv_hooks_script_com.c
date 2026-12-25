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

// Minimal CLR CORINFO_METHOD_INFO stable prefix (first 4 fields across all .NET runtimes).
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

// Lock-free 64-slot FNV-1a dedup cache for AMSI script captures.
enum {
  kSvAmsiCacheSize = 64u,
};

static volatile uint64_t g_amsi_hashes[kSvAmsiCacheSize];
static volatile uint32_t g_clrjit_vtable_hooked = 0u;
static volatile uint32_t g_clrjit_log_count = 0u;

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

// High-interest COM CLSIDs for lateral movement / WMI / persistence detection.
static const GUID kSvClsidWbemLocator = {
    0x4590F811u, 0x1D3Au, 0x11D0u, {0x89u, 0x1Fu, 0x00u, 0xAAu, 0x00u, 0x4Bu, 0x2Eu, 0x24u}};
static const GUID kSvClsidTaskScheduler = {
    0x0F87369Fu, 0xA4E5u, 0x4CFCu, {0xBDu, 0x3Eu, 0x73u, 0xE6u, 0x15u, 0x45u, 0x72u, 0xDDu}};
static const GUID kSvClsidShellLink = {
    0x00021401u, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}};
static const GUID kSvClsidShellWindows = {
    0x9BA05972u, 0xF6A8u, 0x11CFu, {0xA4u, 0x42u, 0x00u, 0xA0u, 0xC9u, 0x0Au, 0x8Fu, 0x39u}};

static bool GuidEquals(_In_ const GUID* a, _In_ const GUID* b) {
  return memcmp(a, b, sizeof(GUID)) == 0;
}

// ---------------------------------------------------------------------------
// Function Pointer Typedefs & Slots (8 Script, JIT, COM, Dump, Lateral Hooks)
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
static void* g_orig_minidump_write_dump = NULL;
static void* g_orig_net_user_add = NULL;
static void* g_orig_net_local_group_add = NULL;
static void* g_orig_wnet_add_connection2_w = NULL;

// ---------------------------------------------------------------------------
// AMSI Script Hooks (with FNV-1a Dedup Cache)
// ---------------------------------------------------------------------------

static HRESULT WINAPI HookAmsiScanBuffer(_In_ PVOID amsi_ctx, _In_ PVOID buffer, _In_ ULONG length,
                                         _In_opt_ LPCWSTR content_name, _In_opt_ PVOID amsi_session,
                                         _Out_ PULONG result) {
  SvAmsiScanBufferFn orig = (SvAmsiScanBufferFn)g_orig_amsi_scan_buffer;
  const void* ret_addr = _ReturnAddress();
  const HRESULT hr = orig(amsi_ctx, buffer, length, content_name, amsi_session, result);

  uint32_t slot = 0u;
  if (buffer != NULL && length > 0u && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    uint8_t sample[256] = {0};
    const size_t sample_len = (length < sizeof(sample)) ? length : sizeof(sample);
    if (SvSafeCopyBytes(sample, buffer, sample_len)) {
      const uint64_t hash = SvFnv1a64(sample, sample_len) ^ ((uint64_t)length << 1);
      if (!AmsiIsDuplicateHash(hash)) {
        char content_utf8[128] = {0};
        char script_utf8[256] = {0};
        const uint16_t clen = SvHookReadWideToUtf8((const uint16_t*)content_name, content_utf8,
                                                   sizeof(content_utf8), NULL);
        // PowerShell AMSI buffers are typically UTF-16LE; detect NUL-interleaved ASCII cleanly.
        uint16_t slen = 0u;
        if (sample_len >= 4u && sample[1] == 0u && sample[3] == 0u) {
          slen = (uint16_t)SvUtf16ToUtf8((const uint16_t*)sample, sample_len / 2u, script_utf8,
                                         sizeof(script_utf8), NULL);
        } else {
          slen = SvHookReadBufferPreview(sample, sample_len, script_utf8, sizeof(script_utf8));
        }
        SvCallerInfo caller = {0};
        SvClassifyCallerAddress(ret_addr, &caller);
        SvHookPublishWithCaller(kSvApiAmsiScanBuffer, kSvApiCatScript, 0u, (int32_t)hr, &caller,
                                (uint64_t)length, content_utf8, clen, script_utf8, slen, NULL, 0u);
      }
    }
    SvReentrancyLeave(slot);
  }
  return hr;
}

static HRESULT WINAPI HookAmsiScanString(_In_ PVOID amsi_ctx, _In_ LPCWSTR string,
                                         _In_opt_ LPCWSTR content_name, _In_opt_ PVOID amsi_session,
                                         _Out_ PULONG result) {
  SvAmsiScanStringFn orig = (SvAmsiScanStringFn)g_orig_amsi_scan_string;
  const void* ret_addr = _ReturnAddress();
  const HRESULT hr = orig(amsi_ctx, string, content_name, amsi_session, result);

  uint32_t slot = 0u;
  if (string != NULL && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char script_utf8[256] = {0};
    const uint16_t slen =
        SvHookReadWideToUtf8((const uint16_t*)string, script_utf8, sizeof(script_utf8), NULL);
    if (slen > 0u) {
      const uint64_t hash = SvFnv1a64(script_utf8, slen);
      if (!AmsiIsDuplicateHash(hash)) {
        char content_utf8[128] = {0};
        const uint16_t clen = SvHookReadWideToUtf8((const uint16_t*)content_name, content_utf8,
                                                   sizeof(content_utf8), NULL);
        SvCallerInfo caller = {0};
        SvClassifyCallerAddress(ret_addr, &caller);
        SvHookPublishWithCaller(kSvApiAmsiScanString, kSvApiCatScript, 0u, (int32_t)hr, &caller,
                                (uint64_t)slen, content_utf8, clen, script_utf8, slen, NULL, 0u);
      }
    }
    SvReentrancyLeave(slot);
  }
  return hr;
}

// ---------------------------------------------------------------------------
// CLR JIT MSIL Metadata Hook (clrjit!getJit -> vtable[0] compileMethod)
// ---------------------------------------------------------------------------

static int WINAPI HookClrCompileMethod(_In_ PVOID this_ptr, _In_ PVOID comp_hnd,
                                       _In_ PVOID method_info, _In_ unsigned int flags,
                                       _Out_ uint8_t** entry_address,
                                       _Out_ uint32_t* native_size_of_code) {
  SvClrCompileMethodFn orig = (SvClrCompileMethodFn)SvAtomicLoadPtr(&g_orig_clr_compile_method);
  const void* ret_addr = _ReturnAddress();
  const int res = orig(this_ptr, comp_hnd, method_info, flags, entry_address, native_size_of_code);

  // Sample/cap CLR JIT method metadata logging cleanly without touching managed stack frames.
  uint32_t slot = 0u;
  if (res == 0 && method_info != NULL && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    const uint32_t seen = SvAtomicIncrementU32(&g_clrjit_log_count);
    if (seen <= 256u) {
      SvCorInfoMethodPrefix info = {0};
      if (SvSafeCopyBytes(&info, method_info, sizeof(info)) && info.il_code != NULL &&
          info.il_code_size > 0u) {
        char il_hex[64] = {0};
        uint8_t il_raw[32] = {0};
        const size_t n = (info.il_code_size < sizeof(il_raw)) ? info.il_code_size : sizeof(il_raw);
        uint16_t hlen = 0u;
        if (SvSafeCopyBytes(il_raw, info.il_code, n)) {
          hlen = (uint16_t)SvHexEncode(il_raw, n, il_hex, sizeof(il_hex));
        }
        SvCallerInfo caller = {0};
        SvClassifyCallerAddressNoWalk(ret_addr, &caller);
        SvHookPublishWithCaller(kSvApiClrJitCompileMethod, kSvApiCatScript, 0u, (int32_t)res,
                                &caller, (uint64_t)info.il_code_size, il_hex, hlen, NULL, 0u, NULL,
                                0u);
      }
    }
    SvReentrancyLeave(slot);
  }
  return res;
}

static PVOID WINAPI HookClrGetJit(void) {
  SvClrGetJitFn orig = (SvClrGetJitFn)g_orig_clr_get_jit;
  PVOID jit = orig();

  // Safely hook ICorJitCompiler::compileMethod (vtable slot 0) once outside Loader Lock!
  // Pass &g_orig_clr_compile_method directly as out_trampoline so SvTrampolineInstall publishes
  // the trampoline pointer BEFORE SvTrampolineCommitBatch patches clrjit!compileMethod.
  if (jit != NULL && SvAtomicLoadPtr(&g_orig_clr_compile_method) == NULL &&
      SvAtomicCompareExchangeU32(&g_clrjit_vtable_hooked, 1u, 0u) == 0u) {
    PVOID vtable = NULL;
    PVOID compile_fn = NULL;
    if (SvSafeReadPtr(jit, &vtable) && vtable != NULL && SvSafeReadPtr(vtable, &compile_fn) &&
        compile_fn != NULL) {
      PVOID clrjit_base = NULL;
      (void)RtlPcToFileHeader(compile_fn, &clrjit_base);
      if (NT_SUCCESS(SvModuleInstallSingleDynamicHook("clrjit!compileMethod", clrjit_base,
                                                      compile_fn, (void*)HookClrCompileMethod,
                                                      &g_orig_clr_compile_method))) {
        SvAtomicStoreU32(&g_clrjit_vtable_hooked, 0u);
      }
    }
  }
  return jit;
}

// ---------------------------------------------------------------------------
// COM, Credential Dump, Account & Lateral Movement Hooks
// ---------------------------------------------------------------------------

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
      const bool is_wbem = GuidEquals(&clsid, &kSvClsidWbemLocator);
      const bool is_task = GuidEquals(&clsid, &kSvClsidTaskScheduler);
      const bool is_shell =
          GuidEquals(&clsid, &kSvClsidShellLink) || GuidEquals(&clsid, &kSvClsidShellWindows);

      SvCallerInfo caller = {0};
      SvClassifyCallerAddress(ret_addr, &caller);
      if (is_wbem || is_task || is_shell || caller.trust_tier >= kSvCallerTrustApp) {
        char guid_str[40] = {0};
        const uint16_t glen = (uint16_t)SvFormatGuid(&clsid, guid_str, sizeof(guid_str));
        const char* tag =
            is_wbem ? "CLSID_WbemLocator"
                    : (is_task ? "CLSID_TaskScheduler" : (is_shell ? "CLSID_ShellObject" : NULL));
        const uint16_t tlen = (tag != NULL) ? (uint16_t)SvAsciiLen(tag, 32u) : 0u;
        SvHookPublishWithCaller(kSvApiCoCreateInstance, kSvApiCatComWmi, 0u, (int32_t)hr, &caller,
                                (uint64_t)cls_context, guid_str, glen, tag, tlen, NULL, 0u);
        if (is_wbem || is_task || is_shell) {
          (void)SvRingPublishSecuritySignal(
              kSvSignalComWmiLateralOrExec, is_wbem ? kSvSeverityHigh : kSvSeverityMedium,
              is_wbem ? 85u : 70u, caller.trust_tier, caller.caller_rva, (uint64_t)cls_context,
              (tag != NULL) ? tag : guid_str, (tag != NULL) ? tlen : glen);
        }
      }
    }
    SvReentrancyLeave(slot);
  }
  return hr;
}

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
    SvHookPublishWithCaller(kSvApiMiniDumpWriteDump, kSvApiCatComWmi, 0u, ok ? 1 : 0, &caller, aux,
                            NULL, 0u, NULL, 0u, NULL, 0u);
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
    char srv[96] = {0};
    char user[96] = {0};
    const uint16_t slen =
        SvHookReadWideToUtf8((const uint16_t*)server_name, srv, sizeof(srv), NULL);
    uint16_t ulen = 0u;
    PVOID name_ptr = NULL;
    if (buf != NULL && SvSafeReadPtr(buf, &name_ptr) && name_ptr != NULL) {
      ulen = SvHookReadWideToUtf8((const uint16_t*)name_ptr, user, sizeof(user), NULL);
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiNetUserAdd, kSvApiCatComWmi, 0u, (int32_t)res, &caller,
                            (uint64_t)level, user, ulen, srv, slen, NULL, 0u);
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
    char grp[96] = {0};
    const uint16_t glen = SvHookReadWideToUtf8((const uint16_t*)group_name, grp, sizeof(grp), NULL);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiNetLocalGroupAddMembers, kSvApiCatComWmi, 0u, (int32_t)res,
                            &caller, ((uint64_t)level << 32) | (uint64_t)total_entries, grp, glen,
                            NULL, 0u, NULL, 0u);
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
    char remote[192] = {0};
    char user[96] = {0};
    uint16_t rlen = 0u;
    if (net_res != NULL) {
      SvNetResourceWPrefix nr = {0};
      if (SvSafeCopyBytes(&nr, net_res, sizeof(nr))) {
        rlen = SvHookReadWideToUtf8((const uint16_t*)nr.remote_name, remote, sizeof(remote), NULL);
      }
    }
    const uint16_t ulen = SvHookReadWideToUtf8((const uint16_t*)username, user, sizeof(user), NULL);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiWNetAddConnection2W, kSvApiCatNetwork, 0u, (int32_t)res, &caller,
                            (uint64_t)flags, remote, rlen, user, ulen, NULL, 0u);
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

static const SvHookSpec kSvComSpecs[] = {
    {"CoCreateInstance", "combase!CoCreateInstance", (void*)HookCoCreateInstance,
     &g_orig_co_create_instance, false},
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
  } else if (mod_id == kSvModCombase || mod_id == kSvModOle32) {
    *out_specs = kSvComSpecs;
    *out_count = sizeof(kSvComSpecs) / sizeof(kSvComSpecs[0]);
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
