#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <intrin.h>
#include <sal.h>
#include <winternl.h>

#include "../include/sv_hook_abi.h"
#include "sv_atomics.h"
#include "sv_caller.h"
#include "sv_crt_runtime.h"
#include "sv_module_hooks.h"
#include "sv_ntapi.h"
#include "sv_reentrancy.h"
#include "sv_ring.h"
#include "sv_seh.h"
#include "sv_trampoline.h"

// ---------------------------------------------------------------------------
// Unhook & ETW Integrity Verifier (Zero Dedicated Thread, Throttled or Forced)
// ---------------------------------------------------------------------------

static volatile uint32_t g_last_reported_tampered_hooks = 0u;
static volatile uint32_t g_etw_tamper_reported = 0u;

static bool LooksLikePatchedEtwPrologue(_In_reads_bytes_(8) const uint8_t live[8],
                                        _In_reads_bytes_(8) const uint8_t orig[8]) {
  if (memcmp(live, orig, 8u) == 0) {
    return false;
  }
  // Classic ETW bypass patches: `ret` (0xC3), `ret imm16` (0xC2),
  // `xor eax, eax; ret` (33 C0 C3 / 31 C0 C3), `xor rax, rax; ret` (48 33 C0 C3).
  if (live[0] == 0xC3u || live[0] == 0xC2u) {
    return true;
  }
  if ((live[0] == 0x33u || live[0] == 0x31u) && live[1] == 0xC0u && live[2] == 0xC3u) {
    return true;
  }
  if (live[0] == 0x48u && (live[1] == 0x33u || live[1] == 0x31u) && live[2] == 0xC0u &&
      live[3] == 0xC3u) {
    return true;
  }
  return true;  // Any live modification to ntdll!EtwEventWrite entry is suspicious.
}

_Use_decl_annotations_ void SvVerifyHookIntegrity(const SvCallerInfo* caller, bool force) {
  if (!SvRingIsActive()) {
    return;
  }

  // 1. Verify critical ntdll hook prologues.
  const char* tampered_name = NULL;
  const uint32_t tampered = SvTrampolineVerifyIntegrity(true, &tampered_name);
  if (tampered > 0u) {
    const uint32_t prev = SvAtomicLoadU32(&g_last_reported_tampered_hooks);
    if (force || tampered != prev) {
      SvAtomicStoreU32(&g_last_reported_tampered_hooks, tampered);
      SvRingIncrementUnhookDetected();
      const char* detail = (tampered_name != NULL) ? tampered_name : "ntdll hook tampered";
      const uint16_t dlen = (uint16_t)SvAsciiLen(detail, 64u);
      (void)SvRingPublishEvent(kSvApiUnhookIntegrityViolation, kSvApiCatUnhook,
                               (uint16_t)kSvEventFlagUnhookSuspicious, (int32_t)tampered,
                               caller->trust_tier, caller->caller_rva, (uint64_t)tampered, detail,
                               dlen, NULL, 0u, NULL, 0u);
      (void)SvRingPublishSecuritySignal(kSvSignalHookTamperedOrUnhooked, kSvSeverityCritical, 95u,
                                        caller->trust_tier, caller->caller_rva, (uint64_t)tampered,
                                        detail, dlen);
    }
  }

  // 2. Verify ntdll!EtwEventWrite entry bytes against startup snapshot.
  PVOID etw_addr = NULL;
  uint8_t orig_etw[8] = {0};
  if (SvModuleGetEtwEventWriteInfo(&etw_addr, orig_etw) && etw_addr != NULL) {
    uint8_t live_etw[8] = {0};
    if (SvSafeCopyBytes(live_etw, etw_addr, sizeof(live_etw)) &&
        LooksLikePatchedEtwPrologue(live_etw, orig_etw)) {
      if (force || SvAtomicCompareExchangeU32(&g_etw_tamper_reported, 1u, 0u) == 0u) {
        SvRingIncrementUnhookDetected();
        char hex[24] = {0};
        const uint16_t hlen = (uint16_t)SvHexEncode(live_etw, 8u, hex, sizeof(hex));
        (void)SvRingPublishEvent(kSvApiEtwEventWritePatched, kSvApiCatUnhook,
                                 (uint16_t)kSvEventFlagUnhookSuspicious, 1, caller->trust_tier,
                                 caller->caller_rva, (uint64_t)live_etw[0], "ntdll!EtwEventWrite",
                                 19u, hex, hlen, NULL, 0u);
        (void)SvRingPublishSecuritySignal(
            kSvSignalEtwEventWritePatched, kSvSeverityCritical, 95u, caller->trust_tier,
            caller->caller_rva, (uint64_t)live_etw[0], "ntdll!EtwEventWrite patched", 27u);
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Function Pointer Typedefs & Slots (40 Anti-Evasion, Input, Service, ETW APIs)
// ---------------------------------------------------------------------------

typedef NTSTATUS(NTAPI* SvLdrLoadDllFn)(_In_opt_ PWSTR path, _In_opt_ PULONG flags,
                                        _In_ PUNICODE_STRING module_name, _Out_ PVOID* handle);

typedef NTSTATUS(NTAPI* SvLdrGetProcAddrFn)(_In_ PVOID module, _In_opt_ PANSI_STRING name,
                                            _In_ ULONG ordinal, _Out_ PVOID* proc_addr);

typedef NTSTATUS(NTAPI* SvNtQuerySysInfoFn)(_In_ ULONG info_class, _Out_ PVOID info,
                                            _In_ ULONG length, _Out_opt_ PULONG ret_len);

typedef NTSTATUS(NTAPI* SvNtQueryInfoProcFn)(_In_ HANDLE proc, _In_ ULONG info_class,
                                             _Out_ PVOID info, _In_ ULONG length,
                                             _Out_opt_ PULONG ret_len);

typedef NTSTATUS(NTAPI* SvNtSetInfoThreadFn)(_In_ HANDLE thread, _In_ ULONG info_class,
                                             _In_ PVOID info, _In_ ULONG length);

typedef NTSTATUS(NTAPI* SvNtDelayExecFn)(_In_ BOOLEAN alertable,
                                         _In_ PLARGE_INTEGER delay_interval);

typedef UINT(WINAPI* SvGetSysFirmwareTableFn)(_In_ DWORD provider, _In_ DWORD table_id,
                                              _Out_opt_ PVOID buffer, _In_ DWORD buffer_size);

typedef BOOL(WINAPI* SvIsDebuggerPresentFn)(void);

typedef BOOL(WINAPI* SvCheckRemoteDebuggerFn)(_In_ HANDLE process, _Out_ PBOOL present);

typedef VOID(WINAPI* SvOutputDebugStringWFn)(_In_opt_ LPCWSTR output_str);

typedef DWORD(WINAPI* SvGetEnvVarWFn)(_In_opt_ LPCWSTR name, _Out_opt_ LPWSTR buffer,
                                      _In_ DWORD size);

typedef BOOL(WINAPI* SvGetVolumeInfoWFn)(_In_opt_ LPCWSTR root_path, _Out_opt_ LPWSTR vol_name,
                                         _In_ DWORD vol_size, _Out_opt_ LPDWORD serial_num,
                                         _Out_opt_ LPDWORD max_comp_len, _Out_opt_ LPDWORD fs_flags,
                                         _Out_opt_ LPWSTR fs_name, _In_ DWORD fs_size);

typedef BOOL(WINAPI* SvGetDiskFreeSpaceExWFn)(_In_opt_ LPCWSTR dir_name,
                                              _Out_opt_ PULARGE_INTEGER free_avail,
                                              _Out_opt_ PULARGE_INTEGER total_bytes,
                                              _Out_opt_ PULARGE_INTEGER total_free);

typedef VOID(WINAPI* SvGetSystemInfoFn)(_Out_ LPSYSTEM_INFO sys_info);

typedef BOOL(WINAPI* SvGlobalMemStatusExFn)(_Inout_ LPMEMORYSTATUSEX buffer);

typedef int(WINAPI* SvGetSystemMetricsFn)(_In_ int index);

typedef BOOL(WINAPI* SvEnumDisplayDevicesWFn)(_In_opt_ LPCWSTR device, _In_ DWORD dev_num,
                                              _Inout_ PVOID display_device, _In_ DWORD flags);

typedef BOOL(WINAPI* SvGetLastInputInfoFn)(_Inout_ PVOID plii);

typedef BOOL(WINAPI* SvGetCursorPosFn)(_Out_ LPPOINT pt);

typedef HWND(WINAPI* SvFindWindowWFn)(_In_opt_ LPCWSTR class_name, _In_opt_ LPCWSTR window_name);

typedef HWND(WINAPI* SvGetForegroundWindowFn)(void);

typedef HHOOK(WINAPI* SvSetWindowsHookExWFn)(_In_ int id_hook, _In_ HOOKPROC fn,
                                             _In_opt_ HINSTANCE mod, _In_ DWORD thread_id);

typedef SHORT(WINAPI* SvGetAsyncKeyStateFn)(_In_ int vkey);

typedef HANDLE(WINAPI* SvGetClipboardDataFn)(_In_ UINT format);

typedef HANDLE(WINAPI* SvSetClipboardDataFn)(_In_ UINT format, _In_opt_ HANDLE mem);

typedef BOOL(WINAPI* SvBitBltFn)(_In_ HDC hdc, _In_ int x, _In_ int y, _In_ int cx, _In_ int cy,
                                 _In_opt_ HDC hdc_src, _In_ int x1, _In_ int y1, _In_ DWORD rop);

typedef BOOL(WINAPI* SvWtsQuerySessionInfoWFn)(_In_ HANDLE server, _In_ DWORD session_id,
                                               _In_ ULONG info_class, _Out_ LPWSTR* buffer,
                                               _Out_ DWORD* bytes_returned);

typedef ULONG(WINAPI* SvGetAdaptersAddressesFn)(_In_ ULONG family, _In_ ULONG flags,
                                                _In_opt_ PVOID reserved,
                                                _Out_opt_ PVOID adapter_addrs,
                                                _Inout_ PULONG size_ptr);

typedef PVOID(WINAPI* SvOpenSCManagerWFn)(_In_opt_ LPCWSTR machine, _In_opt_ LPCWSTR database,
                                          _In_ DWORD desired_access);

typedef PVOID(WINAPI* SvOpenServiceWFn)(_In_ PVOID sc_manager, _In_ LPCWSTR service_name,
                                        _In_ DWORD desired_access);

typedef PVOID(WINAPI* SvCreateServiceWFn)(_In_ PVOID sc_manager, _In_ LPCWSTR service_name,
                                          _In_opt_ LPCWSTR display_name, _In_ DWORD desired_access,
                                          _In_ DWORD service_type, _In_ DWORD start_type,
                                          _In_ DWORD error_control, _In_opt_ LPCWSTR binary_path,
                                          _In_opt_ LPCWSTR load_order_group,
                                          _Out_opt_ LPDWORD tag_id, _In_opt_ LPCWSTR dependencies,
                                          _In_opt_ LPCWSTR start_name, _In_opt_ LPCWSTR password);

typedef BOOL(WINAPI* SvChangeServiceConfigWFn)(
    _In_ PVOID service, _In_ DWORD service_type, _In_ DWORD start_type, _In_ DWORD error_control,
    _In_opt_ LPCWSTR binary_path, _In_opt_ LPCWSTR load_order_group, _Out_opt_ LPDWORD tag_id,
    _In_opt_ LPCWSTR dependencies, _In_opt_ LPCWSTR start_name, _In_opt_ LPCWSTR password,
    _In_opt_ LPCWSTR display_name);

typedef BOOL(WINAPI* SvStartServiceWFn)(_In_ PVOID service, _In_ DWORD num_args,
                                        _In_opt_ LPCWSTR* args);

typedef BOOL(WINAPI* SvDeleteServiceFn)(_In_ PVOID service);

typedef ULONG(WINAPI* SvControlTraceWFn)(_In_ ULONG64 trace_handle, _In_opt_ LPCWSTR instance_name,
                                         _Inout_ PVOID properties, _In_ ULONG control_code);

typedef ULONG(WINAPI* SvStopTraceWFn)(_In_ ULONG64 trace_handle, _In_opt_ LPCWSTR instance_name,
                                      _Inout_ PVOID properties);

typedef BOOL(WINAPI* SvCredEnumerateWFn)(_In_opt_ LPCWSTR filter, _In_ DWORD flags,
                                         _Out_ DWORD* count, _Out_ PVOID* credentials);

typedef BOOL(WINAPI* SvImpersonateLoggedOnUserFn)(_In_ HANDLE token);

typedef BOOL(WINAPI* SvCreateProcessWithLogonWFn)(
    _In_ LPCWSTR username, _In_opt_ LPCWSTR domain, _In_ LPCWSTR password, _In_ DWORD logon_flags,
    _In_opt_ LPCWSTR app_name, _Inout_opt_ LPWSTR cmd_line, _In_ DWORD creation_flags,
    _In_opt_ LPVOID env, _In_opt_ LPCWSTR current_dir, _In_ LPSTARTUPINFOW si,
    _Out_ LPPROCESS_INFORMATION pi);

typedef BOOL(WINAPI* SvCreateProcessAsUserWFn)(
    _In_opt_ HANDLE token, _In_opt_ LPCWSTR app_name, _Inout_opt_ LPWSTR cmd_line,
    _In_opt_ LPSECURITY_ATTRIBUTES proc_attrs, _In_opt_ LPSECURITY_ATTRIBUTES thread_attrs,
    _In_ BOOL inherit_handles, _In_ DWORD creation_flags, _In_opt_ LPVOID env,
    _In_opt_ LPCWSTR current_dir, _In_ LPSTARTUPINFOW si, _Out_ LPPROCESS_INFORMATION pi);

static void* g_orig_ldr_load_dll = NULL;
static void* g_orig_ldr_get_proc_addr = NULL;
static void* g_orig_nt_query_sys_info = NULL;
static void* g_orig_nt_query_info_proc = NULL;
static void* g_orig_nt_set_info_thread = NULL;
static void* g_orig_nt_delay_exec = NULL;
static void* g_orig_get_sys_firmware_table = NULL;
static void* g_orig_is_debugger_present = NULL;
static void* g_orig_check_remote_debugger = NULL;
static void* g_orig_output_debug_string_w = NULL;
static void* g_orig_get_env_var_w = NULL;
static void* g_orig_get_volume_info_w = NULL;
static void* g_orig_get_disk_free_space_ex_w = NULL;
static void* g_orig_get_system_info = NULL;
static void* g_orig_global_mem_status_ex = NULL;
static void* g_orig_get_system_metrics = NULL;
static void* g_orig_enum_display_devices_w = NULL;
static void* g_orig_get_last_input_info = NULL;
static void* g_orig_get_cursor_pos = NULL;
static void* g_orig_find_window_w = NULL;
static void* g_orig_get_foreground_window = NULL;
static void* g_orig_set_windows_hook_ex_w = NULL;
static void* g_orig_get_async_key_state = NULL;
static void* g_orig_get_clipboard_data = NULL;
static void* g_orig_set_clipboard_data = NULL;
static void* g_orig_bitblt = NULL;
static void* g_orig_wts_query_session_info_w = NULL;
static void* g_orig_get_adapters_addresses = NULL;
static void* g_orig_open_sc_manager_w = NULL;
static void* g_orig_open_service_w = NULL;
static void* g_orig_create_service_w = NULL;
static void* g_orig_change_service_config_w = NULL;
static void* g_orig_start_service_w = NULL;
static void* g_orig_delete_service = NULL;
static void* g_orig_control_trace_w = NULL;
static void* g_orig_stop_trace_w = NULL;
static void* g_orig_cred_enumerate_w = NULL;
static void* g_orig_impersonate_logged_on_user = NULL;
static void* g_orig_create_process_with_logon_w = NULL;
static void* g_orig_create_process_as_user_w = NULL;

// ---------------------------------------------------------------------------
// ntdll Loader & Anti-Evasion Hooks
// ---------------------------------------------------------------------------

static NTSTATUS NTAPI HookLdrLoadDll(_In_opt_ PWSTR path, _In_opt_ PULONG flags,
                                     _In_ PUNICODE_STRING module_name, _Out_ PVOID* handle) {
  SvLdrLoadDllFn orig = (SvLdrLoadDllFn)g_orig_ldr_load_dll;
  const void* ret_addr = _ReturnAddress();

  char mod_utf8[224] = {0};
  uint16_t mod_len = 0u;
  uint16_t ev_flags = 0u;
  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    mod_len = SvHookReadUsToUtf8(module_name, mod_utf8, sizeof(mod_utf8), &ev_flags);
    SvReentrancyLeave(slot);
  }

  // Call original WITHOUT holding reentrancy so LdrRegisterDllNotification hooks the DLL cleanly.
  const NTSTATUS status = orig(path, flags, module_name, handle);

  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiLdrLoadDll, kSvApiCatMemory, ev_flags, (int32_t)status, &caller,
                            0u, mod_utf8, mod_len, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return status;
}

static NTSTATUS NTAPI HookLdrGetProcedureAddress(_In_ PVOID module, _In_opt_ PANSI_STRING name,
                                                 _In_ ULONG ordinal, _Out_ PVOID* proc_addr) {
  SvLdrGetProcAddrFn orig = (SvLdrGetProcAddrFn)g_orig_ldr_get_proc_addr;
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status = orig(module, name, ordinal, proc_addr);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      char proc_name[128] = {0};
      uint16_t plen = 0u;
      if (name != NULL) {
        ANSI_STRING local_as = {0};
        if (SvSafeCopyBytes(&local_as, name, sizeof(local_as)) && local_as.Buffer != NULL &&
            local_as.Length > 0u) {
          const size_t n =
              (local_as.Length < sizeof(proc_name)) ? local_as.Length : sizeof(proc_name);
          if (SvSafeCopyBytes(proc_name, local_as.Buffer, n)) {
            plen = (uint16_t)n;
          }
        }
      }
      SvHookPublishWithCaller(kSvApiLdrGetProcedureAddress, kSvApiCatMemory, 0u, (int32_t)status,
                              &caller, (uint64_t)ordinal, proc_name, plen, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return status;
}

static NTSTATUS NTAPI HookNtQuerySystemInformation(_In_ ULONG info_class, _Out_ PVOID info,
                                                   _In_ ULONG length, _Out_opt_ PULONG ret_len) {
  SvNtQuerySysInfoFn orig = (SvNtQuerySysInfoFn)g_orig_nt_query_sys_info;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(info_class, info, length, ret_len);
  }
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status = orig(info_class, info, length, ret_len);

  // 5=ProcessInfo, 11=ModuleInfo, 35=KernelDebuggerInfo, 76=FirmwareTableInfo, 103=CodeIntegrity
  if (info_class == 5u || info_class == 11u || info_class == 35u || info_class == 76u ||
      info_class == 103u) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (info_class == 35u || caller.trust_tier >= kSvCallerTrustApp) {
      SvHookPublishWithCaller(kSvApiNtQuerySystemInformation, kSvApiCatAntiEvasion, 0u,
                              (int32_t)status, &caller, (uint64_t)info_class, NULL, 0u, NULL, 0u,
                              NULL, 0u);
      if (info_class == 35u) {
        (void)SvRingPublishSecuritySignal(
            kSvSignalAntiDebugQuery, kSvSeverityHigh, 80u, caller.trust_tier, caller.caller_rva,
            (uint64_t)info_class, "SystemKernelDebuggerInformation", 31u);
      }
    }
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtQueryInformationProcess(_In_ HANDLE proc, _In_ ULONG info_class,
                                                    _Out_ PVOID info, _In_ ULONG length,
                                                    _Out_opt_ PULONG ret_len) {
  SvNtQueryInfoProcFn orig = (SvNtQueryInfoProcFn)g_orig_nt_query_info_proc;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(proc, info_class, info, length, ret_len);
  }
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status = orig(proc, info_class, info, length, ret_len);

  // 7=ProcessDebugPort, 30=ProcessDebugObjectHandle, 31=ProcessDebugFlags
  if (info_class == 7u || info_class == 30u || info_class == 31u) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiNtQueryInformationProcess, kSvApiCatAntiEvasion, 0u,
                            (int32_t)status, &caller, (uint64_t)info_class, NULL, 0u, NULL, 0u,
                            NULL, 0u);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      (void)SvRingPublishSecuritySignal(kSvSignalAntiDebugQuery, kSvSeverityHigh, 85u,
                                        caller.trust_tier, caller.caller_rva, (uint64_t)info_class,
                                        "NtQueryInformationProcess anti-debug", 36u);
    }
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtSetInformationThread(_In_ HANDLE thread, _In_ ULONG info_class,
                                                 _In_ PVOID info, _In_ ULONG length) {
  SvNtSetInfoThreadFn orig = (SvNtSetInfoThreadFn)g_orig_nt_set_info_thread;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(thread, info_class, info, length);
  }
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status = orig(thread, info_class, info, length);

  // 17 = ThreadHideFromDebugger, 5 = ThreadImpersonationToken
  if (info_class == 17u || info_class == 5u) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiNtSetInformationThread, kSvApiCatAntiEvasion, 0u, (int32_t)status,
                            &caller, (uint64_t)info_class, NULL, 0u, NULL, 0u, NULL, 0u);
    if (info_class == 17u) {
      (void)SvRingPublishSecuritySignal(kSvSignalAntiDebugHideThread, kSvSeverityCritical, 95u,
                                        caller.trust_tier, caller.caller_rva, (uint64_t)info_class,
                                        "ThreadHideFromDebugger", 22u);
    }
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtDelayExecution(_In_ BOOLEAN alertable,
                                           _In_ PLARGE_INTEGER delay_interval) {
  SvNtDelayExecFn orig = (SvNtDelayExecFn)g_orig_nt_delay_exec;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(alertable, delay_interval);
  }
  const void* ret_addr = _ReturnAddress();
  LARGE_INTEGER li = {0};
  const bool have_delay =
      (delay_interval != NULL) && SvSafeCopyBytes(&li, delay_interval, sizeof(li));

  // Only log relative sleeps >= 5 seconds (-50,000,000 * 100ns); signal >= 30 seconds.
  if (have_delay && li.QuadPart <= -50000000LL) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const uint64_t abs_100ns = (uint64_t)(-li.QuadPart);
    SvHookPublishWithCaller(kSvApiNtDelayExecution, kSvApiCatAntiEvasion, 0u, 0, &caller, abs_100ns,
                            NULL, 0u, NULL, 0u, NULL, 0u);
    if (li.QuadPart <= -300000000LL && caller.trust_tier >= kSvCallerTrustApp) {
      (void)SvRingPublishSecuritySignal(kSvSignalEvasiveLongSleep, kSvSeverityMedium, 75u,
                                        caller.trust_tier, caller.caller_rva, abs_100ns,
                                        "EvasiveLongSleep (>=30s)", 24u);
    }
  }
  SvReentrancyLeave(slot);
  return orig(alertable, delay_interval);
}

// ---------------------------------------------------------------------------
// kernelbase / kernel32 Anti-VM, Anti-Debug & Anti-RDP Hooks
// ---------------------------------------------------------------------------

static UINT WINAPI HookGetSystemFirmwareTable(_In_ DWORD provider, _In_ DWORD table_id,
                                              _Out_opt_ PVOID buffer, _In_ DWORD buffer_size) {
  SvGetSysFirmwareTableFn orig = (SvGetSysFirmwareTableFn)g_orig_get_sys_firmware_table;
  const void* ret_addr = _ReturnAddress();
  const UINT res = orig(provider, table_id, buffer, buffer_size);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    char sig_ascii[4];
    sig_ascii[0] = (char)((provider >> 24) & 0xFFu);
    sig_ascii[1] = (char)((provider >> 16) & 0xFFu);
    sig_ascii[2] = (char)((provider >> 8) & 0xFFu);
    sig_ascii[3] = (char)(provider & 0xFFu);

    const uint64_t aux = ((uint64_t)provider << 32) | (uint64_t)table_id;
    SvHookPublishWithCaller(kSvApiGetSystemFirmwareTable, kSvApiCatAntiEvasion, 0u, (int32_t)res,
                            &caller, aux, sig_ascii, 4u, NULL, 0u, NULL, 0u);

    if (provider == 0x52534D42u || provider == 0x41435049u) {  // 'RSMB' or 'ACPI'
      (void)SvRingPublishSecuritySignal(kSvSignalAntiVmFirmware, kSvSeverityHigh, 85u,
                                        caller.trust_tier, caller.caller_rva, aux, sig_ascii, 4u);
    }
    SvReentrancyLeave(slot);
  }
  return res;
}

static BOOL WINAPI HookIsDebuggerPresent(void) {
  SvIsDebuggerPresentFn orig = (SvIsDebuggerPresentFn)g_orig_is_debugger_present;
  const void* ret_addr = _ReturnAddress();
  const BOOL present = orig();

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvHookPublishWithCaller(kSvApiIsDebuggerPresent, kSvApiCatAntiEvasion, 0u, present ? 1 : 0,
                              &caller, 0u, NULL, 0u, NULL, 0u, NULL, 0u);
      (void)SvRingPublishSecuritySignal(kSvSignalAntiDebugQuery, kSvSeverityMedium, 70u,
                                        caller.trust_tier, caller.caller_rva, 0u,
                                        "IsDebuggerPresent", 17u);
    }
    SvReentrancyLeave(slot);
  }
  return present;
}

static BOOL WINAPI HookCheckRemoteDebuggerPresent(_In_ HANDLE process, _Out_ PBOOL present) {
  SvCheckRemoteDebuggerFn orig = (SvCheckRemoteDebuggerFn)g_orig_check_remote_debugger;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(process, present);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvHookPublishWithCaller(kSvApiCheckRemoteDebuggerPresent, kSvApiCatAntiEvasion, 0u,
                              ok ? 1 : 0, &caller, 0u, NULL, 0u, NULL, 0u, NULL, 0u);
      (void)SvRingPublishSecuritySignal(kSvSignalAntiDebugQuery, kSvSeverityHigh, 80u,
                                        caller.trust_tier, caller.caller_rva, 0u,
                                        "CheckRemoteDebuggerPresent", 26u);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static VOID WINAPI HookOutputDebugStringW(_In_opt_ LPCWSTR output_str) {
  SvOutputDebugStringWFn orig = (SvOutputDebugStringWFn)g_orig_output_debug_string_w;
  const void* ret_addr = _ReturnAddress();
  orig(output_str);

  uint32_t slot = 0u;
  if (output_str != NULL && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      char msg[192] = {0};
      const uint16_t mlen =
          SvHookReadWideToUtf8((const uint16_t*)output_str, msg, sizeof(msg), NULL);
      SvHookPublishWithCaller(kSvApiOutputDebugStringW, kSvApiCatAntiEvasion, 0u, 0, &caller, 0u,
                              msg, mlen, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
}

static DWORD WINAPI HookGetEnvironmentVariableW(_In_opt_ LPCWSTR name, _Out_opt_ LPWSTR buffer,
                                                _In_ DWORD size) {
  SvGetEnvVarWFn orig = (SvGetEnvVarWFn)g_orig_get_env_var_w;
  const void* ret_addr = _ReturnAddress();
  const DWORD res = orig(name, buffer, size);

  uint32_t slot = 0u;
  if (name != NULL && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char var_utf8[64] = {0};
    const uint16_t vlen =
        SvHookReadWideToUtf8((const uint16_t*)name, var_utf8, sizeof(var_utf8), NULL);
    const bool is_rdp_env = SvAsciiEqualsIgnoreCase(var_utf8, vlen, "SESSIONNAME", 11u) ||
                            SvAsciiEqualsIgnoreCase(var_utf8, vlen, "CLIENTNAME", 10u);
    if (is_rdp_env) {
      SvCallerInfo caller = {0};
      SvClassifyCallerAddress(ret_addr, &caller);
      SvHookPublishWithCaller(kSvApiGetEnvironmentVariableW, kSvApiCatAntiEvasion,
                              (uint16_t)kSvEventFlagAntiRdpProbe, (int32_t)res, &caller, 0u,
                              var_utf8, vlen, NULL, 0u, NULL, 0u);
      if (caller.trust_tier >= kSvCallerTrustApp) {
        (void)SvRingPublishSecuritySignal(kSvSignalAntiRdpProbe, kSvSeverityHigh, 80u,
                                          caller.trust_tier, caller.caller_rva, 0u, var_utf8, vlen);
      }
    }
    SvReentrancyLeave(slot);
  }
  return res;
}

static BOOL WINAPI HookGetVolumeInformationW(_In_opt_ LPCWSTR root_path, _Out_opt_ LPWSTR vol_name,
                                             _In_ DWORD vol_size, _Out_opt_ LPDWORD serial_num,
                                             _Out_opt_ LPDWORD max_comp_len,
                                             _Out_opt_ LPDWORD fs_flags, _Out_opt_ LPWSTR fs_name,
                                             _In_ DWORD fs_size) {
  SvGetVolumeInfoWFn orig = (SvGetVolumeInfoWFn)g_orig_get_volume_info_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok =
      orig(root_path, vol_name, vol_size, serial_num, max_comp_len, fs_flags, fs_name, fs_size);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      char root[64] = {0};
      const uint16_t rlen =
          SvHookReadWideToUtf8((const uint16_t*)root_path, root, sizeof(root), NULL);
      SvHookPublishWithCaller(kSvApiGetVolumeInformationW, kSvApiCatAntiEvasion, 0u, ok ? 1 : 0,
                              &caller, 0u, root, rlen, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookGetDiskFreeSpaceExW(_In_opt_ LPCWSTR dir_name,
                                           _Out_opt_ PULARGE_INTEGER free_avail,
                                           _Out_opt_ PULARGE_INTEGER total_bytes,
                                           _Out_opt_ PULARGE_INTEGER total_free) {
  SvGetDiskFreeSpaceExWFn orig = (SvGetDiskFreeSpaceExWFn)g_orig_get_disk_free_space_ex_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(dir_name, free_avail, total_bytes, total_free);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      char dir[128] = {0};
      const uint16_t dlen = SvHookReadWideToUtf8((const uint16_t*)dir_name, dir, sizeof(dir), NULL);
      SvHookPublishWithCaller(kSvApiGetDiskFreeSpaceExW, kSvApiCatAntiEvasion, 0u, ok ? 1 : 0,
                              &caller, 0u, dir, dlen, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static VOID WINAPI HookGetSystemInfo(_Out_ LPSYSTEM_INFO sys_info) {
  SvGetSystemInfoFn orig = (SvGetSystemInfoFn)g_orig_get_system_info;
  const void* ret_addr = _ReturnAddress();
  orig(sys_info);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvHookPublishWithCaller(kSvApiGetSystemInfo, kSvApiCatAntiEvasion, 0u, 1, &caller, 0u, NULL,
                              0u, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
}

static BOOL WINAPI HookGlobalMemoryStatusEx(_Inout_ LPMEMORYSTATUSEX buffer) {
  SvGlobalMemStatusExFn orig = (SvGlobalMemStatusExFn)g_orig_global_mem_status_ex;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(buffer);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvHookPublishWithCaller(kSvApiGlobalMemoryStatusEx, kSvApiCatAntiEvasion, 0u, ok ? 1 : 0,
                              &caller, 0u, NULL, 0u, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

// ---------------------------------------------------------------------------
// user32 / gdi32 / wtsapi32 / iphlpapi Hooks
// ---------------------------------------------------------------------------

static int WINAPI HookGetSystemMetrics(_In_ int index) {
  SvGetSystemMetricsFn orig = (SvGetSystemMetricsFn)g_orig_get_system_metrics;
  const void* ret_addr = _ReturnAddress();
  const int result = orig(index);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);

    const bool is_rdp = (index == SM_REMOTESESSION || index == SM_REMOTECONTROL);
    const uint16_t event_flags = is_rdp ? (uint16_t)kSvEventFlagAntiRdpProbe : 0u;

    if (is_rdp || caller.trust_tier >= kSvCallerTrustApp) {
      SvHookPublishWithCaller(kSvApiGetSystemMetrics, kSvApiCatAntiEvasion, event_flags, result,
                              &caller, (uint64_t)(uint32_t)index, NULL, 0u, NULL, 0u, NULL, 0u);
    }

    if (is_rdp && caller.trust_tier >= kSvCallerTrustApp) {
      (void)SvRingPublishSecuritySignal(
          kSvSignalAntiRdpProbe, kSvSeverityHigh, 85u, caller.trust_tier, caller.caller_rva,
          (uint64_t)(uint32_t)index, "GetSystemMetrics(SM_REMOTESESSION)", 34u);
      SvVerifyHookIntegrity(&caller, true);
    }
    SvReentrancyLeave(slot);
  }
  return result;
}

static BOOL WINAPI HookEnumDisplayDevicesW(_In_opt_ LPCWSTR device, _In_ DWORD dev_num,
                                           _Inout_ PVOID display_device, _In_ DWORD flags) {
  SvEnumDisplayDevicesWFn orig = (SvEnumDisplayDevicesWFn)g_orig_enum_display_devices_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(device, dev_num, display_device, flags);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvHookPublishWithCaller(kSvApiEnumDisplayDevicesW, kSvApiCatAntiEvasion, 0u, ok ? 1 : 0,
                              &caller, (uint64_t)dev_num, NULL, 0u, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookGetLastInputInfo(_Inout_ PVOID plii) {
  SvGetLastInputInfoFn orig = (SvGetLastInputInfoFn)g_orig_get_last_input_info;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(plii);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvHookPublishWithCaller(kSvApiGetLastInputInfo, kSvApiCatAntiEvasion, 0u, ok ? 1 : 0, &caller,
                              0u, NULL, 0u, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookGetCursorPos(_Out_ LPPOINT pt) {
  SvGetCursorPosFn orig = (SvGetCursorPosFn)g_orig_get_cursor_pos;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(pt);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvHookPublishWithCaller(kSvApiGetCursorPos, kSvApiCatAntiEvasion, 0u, ok ? 1 : 0, &caller, 0u,
                              NULL, 0u, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static HWND WINAPI HookFindWindowW(_In_opt_ LPCWSTR class_name, _In_opt_ LPCWSTR window_name) {
  SvFindWindowWFn orig = (SvFindWindowWFn)g_orig_find_window_w;
  const void* ret_addr = _ReturnAddress();
  HWND hwnd = orig(class_name, window_name);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      char cls[96] = {0};
      char wnd[128] = {0};
      const uint16_t clen =
          ((uintptr_t)class_name > 0xFFFFu)
              ? SvHookReadWideToUtf8((const uint16_t*)class_name, cls, sizeof(cls), NULL)
              : 0u;
      const uint16_t wlen =
          SvHookReadWideToUtf8((const uint16_t*)window_name, wnd, sizeof(wnd), NULL);
      SvHookPublishWithCaller(kSvApiFindWindowW, kSvApiCatAntiEvasion, 0u, (hwnd != NULL) ? 1 : 0,
                              &caller, 0u, cls, clen, wnd, wlen, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return hwnd;
}

static HWND WINAPI HookGetForegroundWindow(void) {
  SvGetForegroundWindowFn orig = (SvGetForegroundWindowFn)g_orig_get_foreground_window;
  const void* ret_addr = _ReturnAddress();
  HWND hwnd = orig();

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvHookPublishWithCaller(kSvApiGetForegroundWindow, kSvApiCatAntiEvasion, 0u,
                              (hwnd != NULL) ? 1 : 0, &caller, 0u, NULL, 0u, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return hwnd;
}

static HHOOK WINAPI HookSetWindowsHookExW(_In_ int id_hook, _In_ HOOKPROC fn,
                                          _In_opt_ HINSTANCE mod, _In_ DWORD thread_id) {
  SvSetWindowsHookExWFn orig = (SvSetWindowsHookExWFn)g_orig_set_windows_hook_ex_w;
  const void* ret_addr = _ReturnAddress();
  HHOOK h = orig(id_hook, fn, mod, thread_id);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const uint64_t aux = ((uint64_t)(uint32_t)id_hook << 32) | (uint64_t)thread_id;
    SvHookPublishWithCaller(kSvApiSetWindowsHookExW, kSvApiCatInput, 0u, (h != NULL) ? 1 : 0,
                            &caller, aux, NULL, 0u, NULL, 0u, NULL, 0u);
    if ((id_hook == 13 || id_hook == 14 || id_hook == 2) &&
        caller.trust_tier >= kSvCallerTrustApp) {
      (void)SvRingPublishSecuritySignal(kSvSignalKeyloggerOrHook, kSvSeverityHigh, 85u,
                                        caller.trust_tier, caller.caller_rva, aux,
                                        "SetWindowsHookExW keyboard/mouse hook", 37u);
    }
    SvReentrancyLeave(slot);
  }
  return h;
}

static SHORT WINAPI HookGetAsyncKeyState(_In_ int vkey) {
  SvGetAsyncKeyStateFn orig = (SvGetAsyncKeyStateFn)g_orig_get_async_key_state;
  const void* ret_addr = _ReturnAddress();
  const SHORT res = orig(vkey);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvHookPublishWithCaller(kSvApiGetAsyncKeyState, kSvApiCatInput, 0u, (int32_t)res, &caller,
                              (uint64_t)(uint32_t)vkey, NULL, 0u, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return res;
}

static HANDLE WINAPI HookGetClipboardData(_In_ UINT format) {
  SvGetClipboardDataFn orig = (SvGetClipboardDataFn)g_orig_get_clipboard_data;
  const void* ret_addr = _ReturnAddress();
  HANDLE h = orig(format);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvHookPublishWithCaller(kSvApiGetClipboardData, kSvApiCatInput, 0u, (h != NULL) ? 1 : 0,
                              &caller, (uint64_t)format, NULL, 0u, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return h;
}

static HANDLE WINAPI HookSetClipboardData(_In_ UINT format, _In_opt_ HANDLE mem) {
  SvSetClipboardDataFn orig = (SvSetClipboardDataFn)g_orig_set_clipboard_data;
  const void* ret_addr = _ReturnAddress();
  HANDLE h = orig(format, mem);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvHookPublishWithCaller(kSvApiSetClipboardData, kSvApiCatInput, 0u, (h != NULL) ? 1 : 0,
                              &caller, (uint64_t)format, NULL, 0u, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return h;
}

static BOOL WINAPI HookBitBlt(_In_ HDC hdc, _In_ int x, _In_ int y, _In_ int cx, _In_ int cy,
                              _In_opt_ HDC hdc_src, _In_ int x1, _In_ int y1, _In_ DWORD rop) {
  SvBitBltFn orig = (SvBitBltFn)g_orig_bitblt;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(hdc, x, y, cx, cy, hdc_src, x1, y1, rop);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      const uint64_t aux = ((uint64_t)(uint32_t)cx << 32) | (uint64_t)(uint32_t)cy;
      SvHookPublishWithCaller(kSvApiBitBlt, kSvApiCatInput, 0u, ok ? 1 : 0, &caller, aux, NULL, 0u,
                              NULL, 0u, NULL, 0u);
      if (cx >= 320 && cy >= 200) {
        (void)SvRingPublishSecuritySignal(kSvSignalScreenCapture, kSvSeverityMedium, 70u,
                                          caller.trust_tier, caller.caller_rva, aux,
                                          "BitBlt screen capture", 21u);
      }
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookWtsQuerySessionInformationW(_In_ HANDLE server, _In_ DWORD session_id,
                                                   _In_ ULONG info_class, _Out_ LPWSTR* buffer,
                                                   _Out_ DWORD* bytes_returned) {
  SvWtsQuerySessionInfoWFn orig = (SvWtsQuerySessionInfoWFn)g_orig_wts_query_session_info_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(server, session_id, info_class, buffer, bytes_returned);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiWtsQuerySessionInformationW, kSvApiCatAntiEvasion,
                            (uint16_t)kSvEventFlagAntiRdpProbe, ok ? 1 : 0, &caller,
                            (uint64_t)info_class, NULL, 0u, NULL, 0u, NULL, 0u);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      (void)SvRingPublishSecuritySignal(kSvSignalAntiRdpProbe, kSvSeverityHigh, 80u,
                                        caller.trust_tier, caller.caller_rva, (uint64_t)info_class,
                                        "WTSQuerySessionInformationW", 27u);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static ULONG WINAPI HookGetAdaptersAddresses(_In_ ULONG family, _In_ ULONG flags,
                                             _In_opt_ PVOID reserved, _Out_opt_ PVOID adapter_addrs,
                                             _Inout_ PULONG size_ptr) {
  SvGetAdaptersAddressesFn orig = (SvGetAdaptersAddressesFn)g_orig_get_adapters_addresses;
  const void* ret_addr = _ReturnAddress();
  const ULONG res = orig(family, flags, reserved, adapter_addrs, size_ptr);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvHookPublishWithCaller(kSvApiGetAdaptersAddresses, kSvApiCatAntiEvasion, 0u, (int32_t)res,
                              &caller, ((uint64_t)family << 32) | (uint64_t)flags, NULL, 0u, NULL,
                              0u, NULL, 0u);
      (void)SvRingPublishSecuritySignal(kSvSignalAntiVmAdapterProbe, kSvSeverityLow, 55u,
                                        caller.trust_tier, caller.caller_rva, (uint64_t)family,
                                        "GetAdaptersAddresses", 20u);
    }
    SvReentrancyLeave(slot);
  }
  return res;
}

// ---------------------------------------------------------------------------
// advapi32 / sechost Service, ETW Control, Credential & Logon Hooks
// ---------------------------------------------------------------------------

static PVOID WINAPI HookOpenSCManagerW(_In_opt_ LPCWSTR machine, _In_opt_ LPCWSTR database,
                                       _In_ DWORD desired_access) {
  SvOpenSCManagerWFn orig = (SvOpenSCManagerWFn)g_orig_open_sc_manager_w;
  const void* ret_addr = _ReturnAddress();
  PVOID res = orig(machine, database, desired_access);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char mach[96] = {0};
    const uint16_t mlen = SvHookReadWideToUtf8((const uint16_t*)machine, mach, sizeof(mach), NULL);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiOpenSCManagerW, kSvApiCatService, 0u, (res != NULL) ? 1 : 0,
                            &caller, (uint64_t)desired_access, mach, mlen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static PVOID WINAPI HookOpenServiceW(_In_ PVOID sc_manager, _In_ LPCWSTR service_name,
                                     _In_ DWORD desired_access) {
  SvOpenServiceWFn orig = (SvOpenServiceWFn)g_orig_open_service_w;
  const void* ret_addr = _ReturnAddress();
  PVOID res = orig(sc_manager, service_name, desired_access);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char svc[128] = {0};
    const uint16_t slen =
        SvHookReadWideToUtf8((const uint16_t*)service_name, svc, sizeof(svc), NULL);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiOpenServiceW, kSvApiCatService, 0u, (res != NULL) ? 1 : 0,
                            &caller, (uint64_t)desired_access, svc, slen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static PVOID WINAPI HookCreateServiceW(_In_ PVOID sc_manager, _In_ LPCWSTR service_name,
                                       _In_opt_ LPCWSTR display_name, _In_ DWORD desired_access,
                                       _In_ DWORD service_type, _In_ DWORD start_type,
                                       _In_ DWORD error_control, _In_opt_ LPCWSTR binary_path,
                                       _In_opt_ LPCWSTR load_order_group, _Out_opt_ LPDWORD tag_id,
                                       _In_opt_ LPCWSTR dependencies, _In_opt_ LPCWSTR start_name,
                                       _In_opt_ LPCWSTR password) {
  SvCreateServiceWFn orig = (SvCreateServiceWFn)g_orig_create_service_w;
  const void* ret_addr = _ReturnAddress();
  PVOID res = orig(sc_manager, service_name, display_name, desired_access, service_type, start_type,
                   error_control, binary_path, load_order_group, tag_id, dependencies, start_name,
                   password);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char svc[128] = {0};
    char bin[224] = {0};
    const uint16_t slen =
        SvHookReadWideToUtf8((const uint16_t*)service_name, svc, sizeof(svc), NULL);
    const uint16_t blen =
        SvHookReadWideToUtf8((const uint16_t*)binary_path, bin, sizeof(bin), NULL);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiCreateServiceW, kSvApiCatService, 0u, (res != NULL) ? 1 : 0,
                            &caller, ((uint64_t)service_type << 32) | (uint64_t)start_type, svc,
                            slen, bin, blen, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static BOOL WINAPI HookChangeServiceConfigW(_In_ PVOID service, _In_ DWORD service_type,
                                            _In_ DWORD start_type, _In_ DWORD error_control,
                                            _In_opt_ LPCWSTR binary_path,
                                            _In_opt_ LPCWSTR load_order_group,
                                            _Out_opt_ LPDWORD tag_id, _In_opt_ LPCWSTR dependencies,
                                            _In_opt_ LPCWSTR start_name, _In_opt_ LPCWSTR password,
                                            _In_opt_ LPCWSTR display_name) {
  SvChangeServiceConfigWFn orig = (SvChangeServiceConfigWFn)g_orig_change_service_config_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(service, service_type, start_type, error_control, binary_path,
                       load_order_group, tag_id, dependencies, start_name, password, display_name);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char bin[224] = {0};
    const uint16_t blen =
        SvHookReadWideToUtf8((const uint16_t*)binary_path, bin, sizeof(bin), NULL);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiChangeServiceConfigW, kSvApiCatService, 0u, ok ? 1 : 0, &caller,
                            ((uint64_t)service_type << 32) | (uint64_t)start_type, bin, blen, NULL,
                            0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookStartServiceW(_In_ PVOID service, _In_ DWORD num_args,
                                     _In_opt_ LPCWSTR* args) {
  SvStartServiceWFn orig = (SvStartServiceWFn)g_orig_start_service_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(service, num_args, args);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiStartServiceW, kSvApiCatService, 0u, ok ? 1 : 0, &caller,
                            (uint64_t)num_args, NULL, 0u, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookDeleteService(_In_ PVOID service) {
  SvDeleteServiceFn orig = (SvDeleteServiceFn)g_orig_delete_service;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(service);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiDeleteService, kSvApiCatService, 0u, ok ? 1 : 0, &caller, 0u,
                            NULL, 0u, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static ULONG WINAPI HookControlTraceW(_In_ ULONG64 trace_handle, _In_opt_ LPCWSTR instance_name,
                                      _Inout_ PVOID properties, _In_ ULONG control_code) {
  SvControlTraceWFn orig = (SvControlTraceWFn)g_orig_control_trace_w;
  const void* ret_addr = _ReturnAddress();
  const ULONG res = orig(trace_handle, instance_name, properties, control_code);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char inst[128] = {0};
    const uint16_t ilen =
        SvHookReadWideToUtf8((const uint16_t*)instance_name, inst, sizeof(inst), NULL);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiControlTraceW, kSvApiCatService, 0u, (int32_t)res, &caller,
                            (uint64_t)control_code, inst, ilen, NULL, 0u, NULL, 0u);
    if (control_code == 1u) {  // EVENT_TRACE_CONTROL_STOP
      (void)SvRingPublishSecuritySignal(kSvSignalEtwSessionTamper, kSvSeverityCritical, 95u,
                                        caller.trust_tier, caller.caller_rva,
                                        (uint64_t)control_code, inst, ilen);
    }
    SvReentrancyLeave(slot);
  }
  return res;
}

static ULONG WINAPI HookStopTraceW(_In_ ULONG64 trace_handle, _In_opt_ LPCWSTR instance_name,
                                   _Inout_ PVOID properties) {
  SvStopTraceWFn orig = (SvStopTraceWFn)g_orig_stop_trace_w;
  const void* ret_addr = _ReturnAddress();
  const ULONG res = orig(trace_handle, instance_name, properties);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char inst[128] = {0};
    const uint16_t ilen =
        SvHookReadWideToUtf8((const uint16_t*)instance_name, inst, sizeof(inst), NULL);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiStopTraceW, kSvApiCatService, 0u, (int32_t)res, &caller,
                            trace_handle, inst, ilen, NULL, 0u, NULL, 0u);
    (void)SvRingPublishSecuritySignal(kSvSignalEtwSessionTamper, kSvSeverityCritical, 95u,
                                      caller.trust_tier, caller.caller_rva, trace_handle, inst,
                                      ilen);
    SvReentrancyLeave(slot);
  }
  return res;
}

static BOOL WINAPI HookCredEnumerateW(_In_opt_ LPCWSTR filter, _In_ DWORD flags, _Out_ DWORD* count,
                                      _Out_ PVOID* credentials) {
  SvCredEnumerateWFn orig = (SvCredEnumerateWFn)g_orig_cred_enumerate_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(filter, flags, count, credentials);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char flt[128] = {0};
    const uint16_t flen = SvHookReadWideToUtf8((const uint16_t*)filter, flt, sizeof(flt), NULL);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiCredEnumerateW, kSvApiCatService, 0u, ok ? 1 : 0, &caller,
                            (uint64_t)flags, flt, flen, NULL, 0u, NULL, 0u);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      (void)SvRingPublishSecuritySignal(kSvSignalCredentialDump, kSvSeverityHigh, 85u,
                                        caller.trust_tier, caller.caller_rva, (uint64_t)flags,
                                        "CredEnumerateW", 14u);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookImpersonateLoggedOnUser(_In_ HANDLE token) {
  SvImpersonateLoggedOnUserFn orig = (SvImpersonateLoggedOnUserFn)g_orig_impersonate_logged_on_user;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(token);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvHookPublishWithCaller(kSvApiImpersonateLoggedOnUser, kSvApiCatService, 0u, ok ? 1 : 0,
                              &caller, 0u, NULL, 0u, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookCreateProcessWithLogonW(_In_ LPCWSTR username, _In_opt_ LPCWSTR domain,
                                               _In_ LPCWSTR password, _In_ DWORD logon_flags,
                                               _In_opt_ LPCWSTR app_name,
                                               _Inout_opt_ LPWSTR cmd_line,
                                               _In_ DWORD creation_flags, _In_opt_ LPVOID env,
                                               _In_opt_ LPCWSTR current_dir, _In_ LPSTARTUPINFOW si,
                                               _Out_ LPPROCESS_INFORMATION pi) {
  SvCreateProcessWithLogonWFn orig =
      (SvCreateProcessWithLogonWFn)g_orig_create_process_with_logon_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(username, domain, password, logon_flags, app_name, cmd_line, creation_flags,
                       env, current_dir, si, pi);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char user[96] = {0};
    char cmd[224] = {0};
    const uint16_t ulen = SvHookReadWideToUtf8((const uint16_t*)username, user, sizeof(user), NULL);
    const uint16_t clen = SvHookReadWideToUtf8((const uint16_t*)cmd_line, cmd, sizeof(cmd), NULL);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiCreateProcessWithLogonW, kSvApiCatService, 0u, ok ? 1 : 0,
                            &caller, (uint64_t)logon_flags, user, ulen, cmd, clen, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookCreateProcessAsUserW(
    _In_opt_ HANDLE token, _In_opt_ LPCWSTR app_name, _Inout_opt_ LPWSTR cmd_line,
    _In_opt_ LPSECURITY_ATTRIBUTES proc_attrs, _In_opt_ LPSECURITY_ATTRIBUTES thread_attrs,
    _In_ BOOL inherit_handles, _In_ DWORD creation_flags, _In_opt_ LPVOID env,
    _In_opt_ LPCWSTR current_dir, _In_ LPSTARTUPINFOW si, _Out_ LPPROCESS_INFORMATION pi) {
  SvCreateProcessAsUserWFn orig = (SvCreateProcessAsUserWFn)g_orig_create_process_as_user_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(token, app_name, cmd_line, proc_attrs, thread_attrs, inherit_handles,
                       creation_flags, env, current_dir, si, pi);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char app[160] = {0};
    char cmd[224] = {0};
    const uint16_t alen = SvHookReadWideToUtf8((const uint16_t*)app_name, app, sizeof(app), NULL);
    const uint16_t clen = SvHookReadWideToUtf8((const uint16_t*)cmd_line, cmd, sizeof(cmd), NULL);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiCreateProcessAsUserW, kSvApiCatService, 0u, ok ? 1 : 0, &caller,
                            (uint64_t)creation_flags, app, alen, cmd, clen, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return ok;
}

// ---------------------------------------------------------------------------
// Catalog Registration Tables
// ---------------------------------------------------------------------------

static const SvHookSpec kSvEvasionNtdllSpecs[] = {
    {"LdrLoadDll", "ntdll!LdrLoadDll", (void*)HookLdrLoadDll, &g_orig_ldr_load_dll, false},
    {"LdrGetProcedureAddress", "ntdll!LdrGetProcedureAddress", (void*)HookLdrGetProcedureAddress,
     &g_orig_ldr_get_proc_addr, false},
    {"NtQuerySystemInformation", "ntdll!NtQuerySystemInformation",
     (void*)HookNtQuerySystemInformation, &g_orig_nt_query_sys_info, false},
    {"NtQueryInformationProcess", "ntdll!NtQueryInformationProcess",
     (void*)HookNtQueryInformationProcess, &g_orig_nt_query_info_proc, false},
    {"NtSetInformationThread", "ntdll!NtSetInformationThread", (void*)HookNtSetInformationThread,
     &g_orig_nt_set_info_thread, false},
    {"NtDelayExecution", "ntdll!NtDelayExecution", (void*)HookNtDelayExecution,
     &g_orig_nt_delay_exec, false},
};

static const SvHookSpec kSvEvasionKernelSpecs[] = {
    {"GetSystemFirmwareTable", "kernel32!GetSystemFirmwareTable", (void*)HookGetSystemFirmwareTable,
     &g_orig_get_sys_firmware_table, false},
    {"IsDebuggerPresent", "kernelbase!IsDebuggerPresent", (void*)HookIsDebuggerPresent,
     &g_orig_is_debugger_present, false},
    {"CheckRemoteDebuggerPresent", "kernelbase!CheckRemoteDebuggerPresent",
     (void*)HookCheckRemoteDebuggerPresent, &g_orig_check_remote_debugger, false},
    {"OutputDebugStringW", "kernelbase!OutputDebugStringW", (void*)HookOutputDebugStringW,
     &g_orig_output_debug_string_w, false},
    {"GetEnvironmentVariableW", "kernelbase!GetEnvironmentVariableW",
     (void*)HookGetEnvironmentVariableW, &g_orig_get_env_var_w, false},
    {"GetVolumeInformationW", "kernelbase!GetVolumeInformationW", (void*)HookGetVolumeInformationW,
     &g_orig_get_volume_info_w, false},
    {"GetDiskFreeSpaceExW", "kernelbase!GetDiskFreeSpaceExW", (void*)HookGetDiskFreeSpaceExW,
     &g_orig_get_disk_free_space_ex_w, false},
    {"GetSystemInfo", "kernelbase!GetSystemInfo", (void*)HookGetSystemInfo, &g_orig_get_system_info,
     false},
    {"GlobalMemoryStatusEx", "kernelbase!GlobalMemoryStatusEx", (void*)HookGlobalMemoryStatusEx,
     &g_orig_global_mem_status_ex, false},
    {"ImpersonateLoggedOnUser", "kernelbase!ImpersonateLoggedOnUser",
     (void*)HookImpersonateLoggedOnUser, &g_orig_impersonate_logged_on_user, false},
    {"CreateProcessAsUserW", "kernelbase!CreateProcessAsUserW", (void*)HookCreateProcessAsUserW,
     &g_orig_create_process_as_user_w, false},
};

static const SvHookSpec kSvEvasionUser32Specs[] = {
    {"GetSystemMetrics", "user32!GetSystemMetrics", (void*)HookGetSystemMetrics,
     &g_orig_get_system_metrics, false},
    {"EnumDisplayDevicesW", "user32!EnumDisplayDevicesW", (void*)HookEnumDisplayDevicesW,
     &g_orig_enum_display_devices_w, false},
    {"GetLastInputInfo", "user32!GetLastInputInfo", (void*)HookGetLastInputInfo,
     &g_orig_get_last_input_info, false},
    {"GetCursorPos", "user32!GetCursorPos", (void*)HookGetCursorPos, &g_orig_get_cursor_pos, false},
    {"FindWindowW", "user32!FindWindowW", (void*)HookFindWindowW, &g_orig_find_window_w, false},
    {"GetForegroundWindow", "user32!GetForegroundWindow", (void*)HookGetForegroundWindow,
     &g_orig_get_foreground_window, false},
    {"SetWindowsHookExW", "user32!SetWindowsHookExW", (void*)HookSetWindowsHookExW,
     &g_orig_set_windows_hook_ex_w, false},
    {"GetAsyncKeyState", "user32!GetAsyncKeyState", (void*)HookGetAsyncKeyState,
     &g_orig_get_async_key_state, false},
    {"GetClipboardData", "user32!GetClipboardData", (void*)HookGetClipboardData,
     &g_orig_get_clipboard_data, false},
    {"SetClipboardData", "user32!SetClipboardData", (void*)HookSetClipboardData,
     &g_orig_set_clipboard_data, false},
};

static const SvHookSpec kSvEvasionGdi32Specs[] = {
    {"BitBlt", "gdi32!BitBlt", (void*)HookBitBlt, &g_orig_bitblt, false},
};

static const SvHookSpec kSvEvasionWtsSpecs[] = {
    {"WTSQuerySessionInformationW", "wtsapi32!WTSQuerySessionInformationW",
     (void*)HookWtsQuerySessionInformationW, &g_orig_wts_query_session_info_w, false},
};

static const SvHookSpec kSvEvasionIphlpSpecs[] = {
    {"GetAdaptersAddresses", "iphlpapi!GetAdaptersAddresses", (void*)HookGetAdaptersAddresses,
     &g_orig_get_adapters_addresses, false},
};

static const SvHookSpec kSvServiceSpecs[] = {
    {"OpenSCManagerW", "sechost!OpenSCManagerW", (void*)HookOpenSCManagerW,
     &g_orig_open_sc_manager_w, false},
    {"OpenServiceW", "sechost!OpenServiceW", (void*)HookOpenServiceW, &g_orig_open_service_w,
     false},
    {"CreateServiceW", "sechost!CreateServiceW", (void*)HookCreateServiceW,
     &g_orig_create_service_w, false},
    {"ChangeServiceConfigW", "sechost!ChangeServiceConfigW", (void*)HookChangeServiceConfigW,
     &g_orig_change_service_config_w, false},
    {"StartServiceW", "sechost!StartServiceW", (void*)HookStartServiceW, &g_orig_start_service_w,
     false},
    {"DeleteService", "sechost!DeleteService", (void*)HookDeleteService, &g_orig_delete_service,
     false},
    {"ControlTraceW", "sechost!ControlTraceW", (void*)HookControlTraceW, &g_orig_control_trace_w,
     false},
    {"StopTraceW", "sechost!StopTraceW", (void*)HookStopTraceW, &g_orig_stop_trace_w, false},
    {"CredEnumerateW", "sechost!CredEnumerateW", (void*)HookCredEnumerateW,
     &g_orig_cred_enumerate_w, false},
    {"ImpersonateLoggedOnUser", "advapi32!ImpersonateLoggedOnUser",
     (void*)HookImpersonateLoggedOnUser, &g_orig_impersonate_logged_on_user, false},
    {"CreateProcessWithLogonW", "advapi32!CreateProcessWithLogonW",
     (void*)HookCreateProcessWithLogonW, &g_orig_create_process_with_logon_w, false},
    {"CreateProcessAsUserW", "advapi32!CreateProcessAsUserW", (void*)HookCreateProcessAsUserW,
     &g_orig_create_process_as_user_w, false},
};

_Use_decl_annotations_ void SvHooksEvasionUnhookGetSpecs(SvModuleId mod_id,
                                                         const SvHookSpec** out_specs,
                                                         size_t* out_count) {
  *out_specs = NULL;
  *out_count = 0u;
  if (mod_id == kSvModNtdll) {
    *out_specs = kSvEvasionNtdllSpecs;
    *out_count = sizeof(kSvEvasionNtdllSpecs) / sizeof(kSvEvasionNtdllSpecs[0]);
  } else if (mod_id == kSvModKernelBase || mod_id == kSvModKernel32) {
    *out_specs = kSvEvasionKernelSpecs;
    *out_count = sizeof(kSvEvasionKernelSpecs) / sizeof(kSvEvasionKernelSpecs[0]);
  } else if (mod_id == kSvModUser32) {
    *out_specs = kSvEvasionUser32Specs;
    *out_count = sizeof(kSvEvasionUser32Specs) / sizeof(kSvEvasionUser32Specs[0]);
  } else if (mod_id == kSvModGdi32) {
    *out_specs = kSvEvasionGdi32Specs;
    *out_count = sizeof(kSvEvasionGdi32Specs) / sizeof(kSvEvasionGdi32Specs[0]);
  } else if (mod_id == kSvModWtsApi32) {
    *out_specs = kSvEvasionWtsSpecs;
    *out_count = sizeof(kSvEvasionWtsSpecs) / sizeof(kSvEvasionWtsSpecs[0]);
  } else if (mod_id == kSvModIphlpApi) {
    *out_specs = kSvEvasionIphlpSpecs;
    *out_count = sizeof(kSvEvasionIphlpSpecs) / sizeof(kSvEvasionIphlpSpecs[0]);
  } else if (mod_id == kSvModSechost || mod_id == kSvModAdvapi32) {
    *out_specs = kSvServiceSpecs;
    *out_count = sizeof(kSvServiceSpecs) / sizeof(kSvServiceSpecs[0]);
  }
}
