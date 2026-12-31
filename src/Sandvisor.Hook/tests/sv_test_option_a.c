// Sandvisor.Hook Option A + Phase 4 + Phase 5 Comprehensive Verification Target (x64 & x86 WoW64).
//
// Safely exercises all Option A, Phase 4, and Phase 5 hook surfaces with ZERO destructive side
// effects on the host:
//   1. PoolParty primitives (JobObject, WaitCompletionPacket, Timer2, IoCompletion, TpAlloc*).
//   2. Fiber & Callback probes (ConvertThreadToFiber/CreateFiber/SwitchToFiber, EnumWindows,
//      CertEnumSystemStore, CopyFile2 on temp files).
//   3. Ransomware precursors & FSCTL (rstrtmgr RmStart/Register/GetList/End on our own temp file,
//      vssapi CreateVssBackupComponentsInternal with immediate Release, NtFsControlFile
//      FSCTL_SET_SPARSE on our temp file, NtCreateTransaction + NtRollbackTransaction).
//   4. Credentials, Schannel & WinHTTP (vaultcli VaultEnumerateVaults, advapi32/sechost CredReadW,
//      ncrypt NCryptProtectSecret/UnprotectSecret, winhttp Open/Connect/OpenRequest/SetOption,
//      sspicli AcquireCredentialsHandleW + InitializeSecurityContextW).
//   5. Safe COM, WMI & Script Engines (CLSID_WbemLocator -> ConnectServer -> ExecQuery,
//      CLSID_TaskScheduler, Chromium IElevator CLSID, CoGetObject("winmgmts:root\\cimv2"),
//      jscript9legacy JsRunScript, amsi AmsiScanBuffer with 48 KiB script buffer).
//   6. Modern Anti-VM & Anti-Debug probes (NtQueryLicenseValue, NtQueryObject, SetupDi*,
//      CallNtPowerInformation, GetPwrCapabilities, CreateDXGIFactory1,
//      GetPhysicallyInstalledSystemMemory, RtlGetVersion).
//   7. Concurrent 8-thread RW->RX stress + 128 KiB synthetic PE unpack via SvMemorySnapshotRing.
//   8. x64 only: 3 real SEH AVs (zero-FP check), direct syscall stub, Layer-1 hooked indirect
//      syscall (NtQueryObject gadget), and Layer-2 unbacked indirect syscall (MEM_PRIVATE ->
//      NtGetCurrentProcessorNumber gadget).

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define COBJMACROS
#define SECURITY_WIN32

#include <windows.h>

#include <objbase.h>
#include <oleauto.h>
#include <schannel.h>
#include <sspi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wbemcli.h>
#include <wincred.h>
#include <winternl.h>

// ---------------------------------------------------------------------------
// Minimal Local Typedefs for Dynamically Loaded / Native APIs
// ---------------------------------------------------------------------------

typedef struct SvT2SetParameters {
  ULONG version;
  ULONG reserved;
  LONGLONG no_wake_tolerance;
} SvT2SetParameters;

typedef struct SvSpDevInfoData {
  DWORD cb_size;
  GUID class_guid;
  DWORD dev_inst;
  ULONG_PTR reserved;
} SvSpDevInfoData;

typedef NTSTATUS(NTAPI* OptNtCloseFn)(HANDLE handle);
typedef NTSTATUS(NTAPI* OptNtCreateJobObjectFn)(PHANDLE job_handle, ACCESS_MASK desired_access,
                                                POBJECT_ATTRIBUTES object_attributes);
typedef NTSTATUS(NTAPI* OptNtSetInfoJobObjectFn)(HANDLE job_handle, ULONG info_class,
                                                 PVOID job_info, ULONG length);
typedef NTSTATUS(NTAPI* OptNtCreateWaitCompletionPacketFn)(PHANDLE packet_handle,
                                                           ACCESS_MASK desired_access,
                                                           POBJECT_ATTRIBUTES object_attributes);
typedef NTSTATUS(NTAPI* OptNtAssociateWaitCompletionPacketFn)(
    HANDLE wait_packet, HANDLE io_completion, HANDLE target_object, PVOID key_ctx, PVOID apc_ctx,
    NTSTATUS io_status, ULONG_PTR io_status_info, PBOOLEAN already_signaled);
typedef NTSTATUS(NTAPI* OptNtCreateTimer2Fn)(PHANDLE timer_handle, PVOID reserved1,
                                             POBJECT_ATTRIBUTES object_attributes, ULONG attributes,
                                             ACCESS_MASK desired_access);
typedef NTSTATUS(NTAPI* OptNtSetTimer2Fn)(HANDLE timer_handle, PLARGE_INTEGER due_time,
                                          PLARGE_INTEGER period, PVOID params);
typedef NTSTATUS(NTAPI* OptNtSetIoCompletionFn)(HANDLE io_completion, PVOID key_ctx, PVOID apc_ctx,
                                                NTSTATUS io_status, ULONG_PTR io_status_info);
typedef NTSTATUS(NTAPI* OptTpAllocWorkFn)(PVOID* work_return, PVOID callback, PVOID context,
                                          PVOID environ);
typedef VOID(NTAPI* OptTpPostWorkFn)(PVOID work);
typedef VOID(NTAPI* OptTpReleaseWorkFn)(PVOID work);
typedef NTSTATUS(NTAPI* OptTpAllocIoCompletionFn)(PVOID* io_return, HANDLE file_handle,
                                                  PVOID callback, PVOID context, PVOID environ);
typedef VOID(NTAPI* OptTpReleaseIoCompletionFn)(PVOID io);
typedef NTSTATUS(NTAPI* OptNtFsControlFileFn)(HANDLE file_handle, HANDLE event, PVOID apc_routine,
                                              PVOID apc_context, PIO_STATUS_BLOCK io_status_block,
                                              ULONG fs_control_code, PVOID input_buffer,
                                              ULONG input_buffer_length, PVOID output_buffer,
                                              ULONG output_buffer_length);
typedef NTSTATUS(NTAPI* OptNtCreateTransactionFn)(PHANDLE tx_handle, ACCESS_MASK desired_access,
                                                  POBJECT_ATTRIBUTES object_attributes, LPGUID uow,
                                                  HANDLE tm_handle, ULONG create_options,
                                                  ULONG isolation_level, ULONG isolation_flags,
                                                  PLARGE_INTEGER timeout,
                                                  PUNICODE_STRING description);
typedef NTSTATUS(NTAPI* OptNtRollbackTransactionFn)(HANDLE tx_handle, BOOLEAN wait);
typedef NTSTATUS(NTAPI* OptNtQueryLicenseValueFn)(PUNICODE_STRING value_name, PULONG type,
                                                  PVOID data, ULONG data_size,
                                                  PULONG result_data_size);
typedef NTSTATUS(NTAPI* OptNtQueryObjectFn)(HANDLE handle, ULONG info_class, PVOID object_info,
                                            ULONG object_info_len, PULONG ret_len);
typedef NTSTATUS(NTAPI* OptRtlGetVersionFn)(PRTL_OSVERSIONINFOW version_info);

typedef BOOL(WINAPI* OptCertEnumSystemStoreFn)(DWORD flags, PVOID sys_store_location_para,
                                               PVOID arg, PVOID pfn_enum);
typedef DWORD(WINAPI* OptRmStartSessionFn)(DWORD* session_handle, DWORD session_flags,
                                           LPWSTR session_key);
typedef DWORD(WINAPI* OptRmRegisterResourcesFn)(DWORD session_handle, UINT num_files,
                                                LPCWSTR* file_names, UINT num_apps,
                                                PVOID applications, UINT num_services,
                                                LPCWSTR* service_names);
typedef DWORD(WINAPI* OptRmGetListFn)(DWORD session_handle, UINT* proc_info_needed, UINT* proc_info,
                                      PVOID affected_apps, LPDWORD reboot_reasons);
typedef DWORD(WINAPI* OptRmEndSessionFn)(DWORD session_handle);
typedef HRESULT(WINAPI* OptCreateVssBackupComponentsInternalFn)(PVOID* pp_backup);
typedef ULONG(WINAPI* OptComReleaseFn)(PVOID this_ptr);
typedef DWORD(WINAPI* OptVaultEnumerateVaultsFn)(DWORD flags, DWORD* count, GUID** vaults);
typedef DWORD(WINAPI* OptVaultFreeFn)(PVOID memory);
typedef LONG(WINAPI* OptNCryptProtectSecretFn)(PVOID h_descriptor, DWORD flags, const BYTE* data,
                                               ULONG cb_data, const void* mem_para, HWND hwnd,
                                               BYTE** ppb_protected_blob,
                                               ULONG* pcb_protected_blob);
typedef LONG(WINAPI* OptNCryptUnprotectSecretFn)(PVOID* ph_descriptor, DWORD flags,
                                                 const BYTE* protected_blob,
                                                 ULONG cb_protected_blob, const void* mem_para,
                                                 HWND hwnd, BYTE** ppb_data, ULONG* pcb_data);
typedef PVOID(WINAPI* OptWinHttpOpenFn)(LPCWSTR agent, DWORD access_type, LPCWSTR proxy,
                                        LPCWSTR proxy_bypass, DWORD flags);
typedef PVOID(WINAPI* OptWinHttpConnectFn)(PVOID session, LPCWSTR server_name, WORD server_port,
                                           DWORD reserved);
typedef PVOID(WINAPI* OptWinHttpOpenRequestFn)(PVOID connect, LPCWSTR verb, LPCWSTR object_name,
                                               LPCWSTR version, LPCWSTR referrer,
                                               LPCWSTR* accept_types, DWORD flags);
typedef BOOL(WINAPI* OptWinHttpSetOptionFn)(PVOID h_internet, DWORD option, LPVOID buffer,
                                            DWORD buffer_len);
typedef BOOL(WINAPI* OptWinHttpCloseHandleFn)(PVOID h_internet);

typedef SECURITY_STATUS(SEC_ENTRY* OptAcquireCredentialsHandleWFn)(
    LPWSTR principal, LPWSTR package, unsigned long cred_use, void* logon_id, void* auth_data,
    SEC_GET_KEY_FN get_key_fn, void* get_key_arg, PCredHandle credential, PTimeStamp expiry);
typedef SECURITY_STATUS(SEC_ENTRY* OptInitializeSecurityContextWFn)(
    PCredHandle credential, PCtxtHandle context, LPWSTR target_name, unsigned long context_req,
    unsigned long reserved1, unsigned long target_data_rep, PSecBufferDesc input,
    unsigned long reserved2, PCtxtHandle new_context, PSecBufferDesc output,
    unsigned long* context_attr, PTimeStamp expiry);
typedef SECURITY_STATUS(SEC_ENTRY* OptFreeCredentialsHandleFn)(PCredHandle credential);
typedef SECURITY_STATUS(SEC_ENTRY* OptDeleteSecurityContextFn)(PCtxtHandle context);
typedef SECURITY_STATUS(SEC_ENTRY* OptFreeContextBufferFn)(PVOID context_buffer);

typedef HRESULT(WINAPI* OptAmsiInitializeFn)(LPCWSTR app_name, PVOID* amsi_context);
typedef HRESULT(WINAPI* OptAmsiScanBufferFn)(PVOID amsi_context, PVOID buffer, ULONG length,
                                             LPCWSTR content_name, PVOID amsi_session,
                                             ULONG* result);
typedef VOID(WINAPI* OptAmsiUninitializeFn)(PVOID amsi_context);

typedef unsigned int(WINAPI* OptJsCreateRuntimeFn)(unsigned int attributes, unsigned int version,
                                                   PVOID thread_service, PVOID* runtime);
typedef unsigned int(WINAPI* OptJsCreateContextFn)(PVOID runtime, PVOID debug_app,
                                                   PVOID* new_context);
typedef unsigned int(WINAPI* OptJsSetCurrentContextFn)(PVOID context);
typedef unsigned int(WINAPI* OptJsRunScriptFn)(LPCWSTR script, uintptr_t source_context,
                                               LPCWSTR source_url, PVOID* result);
typedef unsigned int(WINAPI* OptJsDisposeRuntimeFn)(PVOID runtime);

typedef PVOID(WINAPI* OptSetupDiGetClassDevsWFn)(const GUID* class_guid, PCWSTR enumerator,
                                                 HWND hwnd_parent, DWORD flags);
typedef BOOL(WINAPI* OptSetupDiEnumDeviceInfoFn)(PVOID dev_info_set, DWORD member_index,
                                                 SvSpDevInfoData* dev_info_data);
typedef BOOL(WINAPI* OptSetupDiDestroyDeviceInfoListFn)(PVOID dev_info_set);
typedef NTSTATUS(WINAPI* OptCallNtPowerInformationFn)(ULONG info_level, PVOID in_buf, ULONG in_len,
                                                      PVOID out_buf, ULONG out_len);
typedef BOOLEAN(WINAPI* OptGetPwrCapabilitiesFn)(PSYSTEM_POWER_CAPABILITIES spc);
typedef HRESULT(WINAPI* OptCreateDxgiFactory1Fn)(const GUID* riid, PVOID* pp_factory);
typedef BOOL(WINAPI* OptGetPhysicallyInstalledSystemMemoryFn)(PULONGLONG total_memory_kb);
typedef BOOL(WINAPI* OptMiniDumpWriteDumpFn)(HANDLE h_process, DWORD process_id, HANDLE h_file,
                                             DWORD dump_type, PVOID exception_param,
                                             PVOID user_stream_param, PVOID callback_param);
typedef HDC(WINAPI* OptCreateCompatibleDcFn)(HDC hdc);
typedef HBITMAP(WINAPI* OptCreateCompatibleBitmapFn)(HDC hdc, int cx, int cy);
typedef HGDIOBJ(WINAPI* OptSelectObjectFn)(HDC hdc, HGDIOBJ h);
typedef BOOL(WINAPI* OptBitBltFn)(HDC hdc, int x, int y, int cx, int cy, HDC hdc_src, int x1,
                                  int y1, DWORD rop);
typedef BOOL(WINAPI* OptDeleteObjectFn)(HGDIOBJ ho);
typedef BOOL(WINAPI* OptDeleteDcFn)(HDC hdc);

#if defined(_M_AMD64)
typedef ULONG(NTAPI* OptDirectProcNumFn)(void);
typedef NTSTATUS(NTAPI* OptIndirectQueryObjFn)(HANDLE handle, ULONG info_class, PVOID info,
                                               ULONG info_len, PULONG ret_len);
#endif

// ---------------------------------------------------------------------------
// Well-Known GUID Constants (Zero External UUID Library Dependencies)
// ---------------------------------------------------------------------------

static const GUID kClsidWbemLocator = {
    0x4590F811u, 0x1D3Au, 0x11D0u, {0x89u, 0x1Fu, 0x00u, 0xAAu, 0x00u, 0x4Bu, 0x2Eu, 0x24u}};
static const GUID kIidWbemLocator = {
    0xDC12A687u, 0x737Fu, 0x11CFu, {0x88u, 0x4Du, 0x00u, 0xAAu, 0x00u, 0x4Bu, 0x2Eu, 0x24u}};
static const GUID kClsidTaskScheduler = {
    0x0F87369Fu, 0xA4E5u, 0x4CFCu, {0xBDu, 0x3Eu, 0x73u, 0xE6u, 0x15u, 0x45u, 0x72u, 0xDDu}};
static const GUID kClsidChromeElevator = {
    0x708860E0u, 0xF641u, 0x4611u, {0x88u, 0x95u, 0x7Du, 0x86u, 0x7Du, 0xD3u, 0x67u, 0x5Bu}};
static const GUID kIidIUnknownLocal = {
    0x00000000u, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}};
static const GUID kIidDxgiFactory1 = {
    0x770AAE78u, 0xF26Fu, 0x4DBAu, {0xA8u, 0x29u, 0x25u, 0x3Cu, 0x83u, 0xD1u, 0xB3u, 0x87u}};

// ---------------------------------------------------------------------------
// Deferred Cleanup State (Keep Async Snapshot Buffers Alive Until Process End)
// ---------------------------------------------------------------------------

enum {
  kStressThreadCount = 8,
  kSyntheticPeSizeBytes = 128 * 1024,
  kAmsiBufferBytes = 48 * 1024,
};

static uint8_t* g_amsi_buffer = NULL;
static uint8_t* g_pe_buffers[kStressThreadCount] = {0};

static bool CreateTempProbeFile(const wchar_t* tag, wchar_t out_path[MAX_PATH]) {
  wchar_t temp_dir[MAX_PATH] = {0};
  if (GetTempPathW(MAX_PATH, temp_dir) == 0u) {
    return false;
  }
  if (swprintf_s(out_path, MAX_PATH, L"%ssv_opt_a_%lu_%s.tmp", temp_dir,
                 (unsigned long)GetCurrentProcessId(), tag) <= 0) {
    return false;
  }
  HANDLE hf = CreateFileW(out_path, GENERIC_WRITE | GENERIC_READ,
                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                          CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  if (hf == INVALID_HANDLE_VALUE) {
    return false;
  }
  const char body[] = "Sandvisor Option A harmless temp probe file.\r\n";
  DWORD written = 0u;
  (void)WriteFile(hf, body, (DWORD)(sizeof(body) - 1u), &written, NULL);
  CloseHandle(hf);
  return true;
}

// ---------------------------------------------------------------------------
// Stage 1: PoolParty Primitives (Safe Self-Handles, Closed Cleanly)
// ---------------------------------------------------------------------------

static VOID NTAPI BenignTpWorkCallback(PVOID instance, PVOID context, PVOID work) {
  (void)instance;
  (void)work;
  HANDLE ev = (HANDLE)context;
  if (ev != NULL) {
    (void)SetEvent(ev);
  }
}

static VOID NTAPI BenignTpIoCallback(PVOID instance, PVOID context, PVOID overlapped,
                                     ULONG io_result, ULONG_PTR bytes_transferred, PVOID io) {
  (void)instance;
  (void)context;
  (void)overlapped;
  (void)io_result;
  (void)bytes_transferred;
  (void)io;
}

static void ExercisePoolPartyPrimitives(void) {
  HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  if (ntdll == NULL) {
    return;
  }

  OptNtCloseFn fn_nt_close = (OptNtCloseFn)(void*)GetProcAddress(ntdll, "NtClose");
  OptNtCreateJobObjectFn fn_create_job =
      (OptNtCreateJobObjectFn)(void*)GetProcAddress(ntdll, "NtCreateJobObject");
  OptNtSetInfoJobObjectFn fn_set_job =
      (OptNtSetInfoJobObjectFn)(void*)GetProcAddress(ntdll, "NtSetInformationJobObject");
  OptNtCreateWaitCompletionPacketFn fn_create_wait_pkt =
      (OptNtCreateWaitCompletionPacketFn)(void*)GetProcAddress(ntdll,
                                                               "NtCreateWaitCompletionPacket");
  OptNtAssociateWaitCompletionPacketFn fn_assoc_wait_pkt =
      (OptNtAssociateWaitCompletionPacketFn)(void*)GetProcAddress(
          ntdll, "NtAssociateWaitCompletionPacket");
  OptNtCreateTimer2Fn fn_create_timer2 =
      (OptNtCreateTimer2Fn)(void*)GetProcAddress(ntdll, "NtCreateTimer2");
  OptNtSetTimer2Fn fn_set_timer2 = (OptNtSetTimer2Fn)(void*)GetProcAddress(ntdll, "NtSetTimer2");
  OptNtSetIoCompletionFn fn_set_iocp =
      (OptNtSetIoCompletionFn)(void*)GetProcAddress(ntdll, "NtSetIoCompletion");
  OptTpAllocWorkFn fn_tp_alloc_work = (OptTpAllocWorkFn)(void*)GetProcAddress(ntdll, "TpAllocWork");
  OptTpPostWorkFn fn_tp_post_work = (OptTpPostWorkFn)(void*)GetProcAddress(ntdll, "TpPostWork");
  OptTpReleaseWorkFn fn_tp_release_work =
      (OptTpReleaseWorkFn)(void*)GetProcAddress(ntdll, "TpReleaseWork");
  OptTpAllocIoCompletionFn fn_tp_alloc_io =
      (OptTpAllocIoCompletionFn)(void*)GetProcAddress(ntdll, "TpAllocIoCompletion");
  OptTpReleaseIoCompletionFn fn_tp_release_io =
      (OptTpReleaseIoCompletionFn)(void*)GetProcAddress(ntdll, "TpReleaseIoCompletion");

  HANDLE h_iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0u, 1u);

  // 1a. NtCreateJobObject + NtSetInformationJobObject
  if (fn_create_job != NULL && fn_set_job != NULL && fn_nt_close != NULL) {
    HANDLE h_job = NULL;
    OBJECT_ATTRIBUTES oa = {0};
    oa.Length = sizeof(oa);
    if (fn_create_job(&h_job, JOB_OBJECT_ALL_ACCESS, &oa) >= 0 && h_job != NULL) {
      if (h_iocp != NULL) {
        JOBOBJECT_ASSOCIATE_COMPLETION_PORT port_info = {0};
        port_info.CompletionKey = (PVOID)(uintptr_t)0x5A17u;
        port_info.CompletionPort = h_iocp;
        (void)fn_set_job(h_job, (ULONG)JobObjectAssociateCompletionPortInformation, &port_info,
                         (ULONG)sizeof(port_info));
      } else {
        JOBOBJECT_BASIC_LIMIT_INFORMATION basic = {0};
        (void)fn_set_job(h_job, (ULONG)JobObjectBasicLimitInformation, &basic,
                         (ULONG)sizeof(basic));
      }
      (void)fn_nt_close(h_job);
    }
  }

  // 1b. NtCreateWaitCompletionPacket + NtAssociateWaitCompletionPacket
  if (fn_create_wait_pkt != NULL && fn_assoc_wait_pkt != NULL && fn_nt_close != NULL &&
      h_iocp != NULL) {
    HANDLE h_pkt = NULL;
    HANDLE h_evt = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (h_evt != NULL) {
      if (fn_create_wait_pkt(&h_pkt, MAXIMUM_ALLOWED, NULL) >= 0 && h_pkt != NULL) {
        BOOLEAN already = FALSE;
        (void)fn_assoc_wait_pkt(h_pkt, h_iocp, h_evt, (PVOID)(uintptr_t)0x1111u, NULL, 0, 0u,
                                &already);
        (void)fn_nt_close(h_pkt);
      }
      CloseHandle(h_evt);
    }
  }

  // 1c. NtCreateTimer2 + NtSetTimer2
  if (fn_create_timer2 != NULL && fn_set_timer2 != NULL && fn_nt_close != NULL) {
    HANDLE h_timer = NULL;
    if (fn_create_timer2(&h_timer, NULL, NULL, 0u, TIMER_ALL_ACCESS) >= 0 && h_timer != NULL) {
      LARGE_INTEGER due = {.QuadPart = -100000000LL};  // 10s relative (closed immediately)
      SvT2SetParameters params = {0};
      (void)fn_set_timer2(h_timer, &due, NULL, &params);
      (void)fn_nt_close(h_timer);
    }
  }

  // 1d. NtSetIoCompletion
  if (fn_set_iocp != NULL && h_iocp != NULL) {
    (void)fn_set_iocp(h_iocp, (PVOID)(uintptr_t)0x2222u, NULL, 0, 0u);
  }

  if (h_iocp != NULL) {
    CloseHandle(h_iocp);
  }

  // 1e. TpAllocWork / TpPostWork
  if (fn_tp_alloc_work != NULL && fn_tp_post_work != NULL && fn_tp_release_work != NULL) {
    HANDLE h_done = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (h_done != NULL) {
      PVOID work = NULL;
      if (fn_tp_alloc_work(&work, (PVOID)(uintptr_t)BenignTpWorkCallback, h_done, NULL) >= 0 &&
          work != NULL) {
        fn_tp_post_work(work);
        (void)WaitForSingleObject(h_done, 5000u);
        fn_tp_release_work(work);
      }
      CloseHandle(h_done);
    }
  }

  // 1f. TpAllocIoCompletion on our own overlapped temp file
  if (fn_tp_alloc_io != NULL && fn_tp_release_io != NULL) {
    wchar_t io_tmp[MAX_PATH] = {0};
    if (CreateTempProbeFile(L"tpio", io_tmp)) {
      HANDLE hf = CreateFileW(io_tmp, GENERIC_READ | GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
      if (hf != INVALID_HANDLE_VALUE) {
        PVOID tp_io = NULL;
        if (fn_tp_alloc_io(&tp_io, hf, (PVOID)(uintptr_t)BenignTpIoCallback, NULL, NULL) >= 0 &&
            tp_io != NULL) {
          fn_tp_release_io(tp_io);
        }
        CloseHandle(hf);
      }
      (void)DeleteFileW(io_tmp);
    }
  }

  // 1g. PoolParty V1 WorkerFactory probe (safe invalid handle — exercises hook cleanly; must NOT
  //     emit PoolPartyInjection because the handle is not a remote-duplicated TpWorkerFactory).
  typedef NTSTATUS(NTAPI * OptNtQueryWorkerFactoryFn)(HANDLE worker_factory, ULONG info_class,
                                                      PVOID info, ULONG info_len, PULONG ret_len);
  OptNtQueryWorkerFactoryFn fn_query_wf =
      (OptNtQueryWorkerFactoryFn)(void*)GetProcAddress(ntdll, "NtQueryInformationWorkerFactory");
  if (fn_query_wf != NULL) {
    uint8_t wf_buf[64] = {0};
    ULONG wf_ret = 0u;
    (void)fn_query_wf((HANDLE)(uintptr_t)0xBAD0u, 7u, wf_buf, (ULONG)sizeof(wf_buf), &wf_ret);
  }
}

// ---------------------------------------------------------------------------
// Stage 1b: Positive Remote-Handle PoolParty + Cross-Process MiniDump Probes
// ---------------------------------------------------------------------------

static void ExerciseMiniDumpAgainstTarget(HANDLE target_process, DWORD target_pid,
                                          const wchar_t* tag) {
  HMODULE dbghelp = LoadLibraryW(L"dbghelp.dll");
  if (dbghelp == NULL) {
    return;
  }
  OptMiniDumpWriteDumpFn fn_minidump =
      (OptMiniDumpWriteDumpFn)(void*)GetProcAddress(dbghelp, "MiniDumpWriteDump");
  if (fn_minidump == NULL) {
    return;
  }

  wchar_t dump_tmp[MAX_PATH] = {0};
  if (!CreateTempProbeFile(tag, dump_tmp)) {
    return;
  }
  HANDLE h_file = CreateFileW(dump_tmp, GENERIC_READ | GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  if (h_file != INVALID_HANDLE_VALUE) {
    (void)fn_minidump(target_process, target_pid, h_file, 0u /* MiniDumpNormal */, NULL, NULL,
                      NULL);
    CloseHandle(h_file);
  }
  (void)DeleteFileW(dump_tmp);
}

static void ExerciseRemotePoolPartyAndCrossProcessMiniDump(void) {
  wchar_t self_path[MAX_PATH] = {0};
  const DWORD path_len = GetModuleFileNameW(NULL, self_path, MAX_PATH);
  if (path_len == 0u || path_len >= MAX_PATH) {
    return;
  }

  const DWORD self_pid = GetCurrentProcessId();
  wchar_t ready_name[96] = {0};
  wchar_t stop_name[96] = {0};
  if (swprintf_s(ready_name, 96, L"Local\\SvOptAReady_%lu", (unsigned long)self_pid) <= 0 ||
      swprintf_s(stop_name, 96, L"Local\\SvOptAStop_%lu", (unsigned long)self_pid) <= 0) {
    return;
  }

  HANDLE h_ready = CreateEventW(NULL, TRUE, FALSE, ready_name);
  HANDLE h_stop = CreateEventW(NULL, TRUE, FALSE, stop_name);
  if (h_ready == NULL || h_stop == NULL) {
    if (h_ready != NULL) {
      CloseHandle(h_ready);
    }
    if (h_stop != NULL) {
      CloseHandle(h_stop);
    }
    return;
  }

  wchar_t cmd_line[MAX_PATH + 256] = {0};
  if (swprintf_s(cmd_line, MAX_PATH + 256, L"\"%s\" --dummy-child %s %s", self_path, ready_name,
                 stop_name) <= 0) {
    CloseHandle(h_ready);
    CloseHandle(h_stop);
    return;
  }

  STARTUPINFOW si = {0};
  si.cb = (DWORD)sizeof(si);
  PROCESS_INFORMATION pi = {0};
  if (CreateProcessW(self_path, cmd_line, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si,
                     &pi)) {
    (void)WaitForSingleObject(h_ready, 5000u);

    // 1. Positive remote-handle PoolParty probe: duplicate an IoCompletion handle into the
    //    dummy child and back via NtDuplicateObject, then invoke NtSetIoCompletion on it.
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    OptNtSetIoCompletionFn fn_set_iocp =
        (ntdll != NULL) ? (OptNtSetIoCompletionFn)(void*)GetProcAddress(ntdll, "NtSetIoCompletion")
                        : NULL;
    HANDLE h_local_iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0u, 1u);
    if (fn_set_iocp != NULL && h_local_iocp != NULL) {
      HANDLE h_in_child = NULL;
      if (DuplicateHandle(GetCurrentProcess(), h_local_iocp, pi.hProcess, &h_in_child, 0u, FALSE,
                          DUPLICATE_SAME_ACCESS) &&
          h_in_child != NULL) {
        HANDLE h_remote_dup = NULL;
        if (DuplicateHandle(pi.hProcess, h_in_child, GetCurrentProcess(), &h_remote_dup, 0u, FALSE,
                            DUPLICATE_SAME_ACCESS) &&
            h_remote_dup != NULL) {
          (void)fn_set_iocp(h_remote_dup, (PVOID)(uintptr_t)0x3333u, NULL, 0, 0u);
          CloseHandle(h_remote_dup);
        }
        (void)DuplicateHandle(pi.hProcess, h_in_child, NULL, NULL, 0u, FALSE,
                              DUPLICATE_CLOSE_SOURCE);
      }
      CloseHandle(h_local_iocp);
    }

    // 2. Positive cross-process MiniDumpWriteDump probe against the benign dummy child.
    ExerciseMiniDumpAgainstTarget(pi.hProcess, pi.dwProcessId, L"minidump_remote");

    (void)SetEvent(h_stop);
    if (WaitForSingleObject(pi.hProcess, 5000u) != WAIT_OBJECT_0) {
      (void)TerminateProcess(pi.hProcess, 0u);
      (void)WaitForSingleObject(pi.hProcess, 2000u);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
  }

  CloseHandle(h_ready);
  CloseHandle(h_stop);
}

// ---------------------------------------------------------------------------
// Negative BitBlt Probe (Window DC <-> MemDC Double-Buffering, Zero ScreenCapture FP)
// ---------------------------------------------------------------------------

static void ExerciseDoubleBufferedWindowBitBlt(void) {
  HMODULE gdi32 = LoadLibraryW(L"gdi32.dll");
  if (gdi32 == NULL) {
    return;
  }
  OptCreateCompatibleDcFn fn_compat_dc =
      (OptCreateCompatibleDcFn)(void*)GetProcAddress(gdi32, "CreateCompatibleDC");
  OptCreateCompatibleBitmapFn fn_compat_bmp =
      (OptCreateCompatibleBitmapFn)(void*)GetProcAddress(gdi32, "CreateCompatibleBitmap");
  OptSelectObjectFn fn_select_obj =
      (OptSelectObjectFn)(void*)GetProcAddress(gdi32, "SelectObject");
  OptBitBltFn fn_bitblt = (OptBitBltFn)(void*)GetProcAddress(gdi32, "BitBlt");
  OptDeleteObjectFn fn_delete_obj =
      (OptDeleteObjectFn)(void*)GetProcAddress(gdi32, "DeleteObject");
  OptDeleteDcFn fn_delete_dc = (OptDeleteDcFn)(void*)GetProcAddress(gdi32, "DeleteDC");
  if (fn_compat_dc == NULL || fn_compat_bmp == NULL || fn_select_obj == NULL || fn_bitblt == NULL ||
      fn_delete_obj == NULL || fn_delete_dc == NULL) {
    return;
  }

  HWND hwnd = CreateWindowExW(0u, L"STATIC", L"SvOptADoubleBuffer", WS_POPUP, 0, 0, 400, 300, NULL,
                              NULL, GetModuleHandleW(NULL), NULL);
  if (hwnd == NULL) {
    return;
  }

  HDC hdc_win = GetDC(hwnd);
  if (hdc_win != NULL) {
    HDC hdc_mem = fn_compat_dc(hdc_win);
    if (hdc_mem != NULL) {
      HBITMAP hbmp = fn_compat_bmp(hdc_win, 400, 300);
      if (hbmp != NULL) {
        HGDIOBJ prev_obj = fn_select_obj(hdc_mem, hbmp);
        // Both directions with 400x300 SRCCOPY against an app window DC (not desktop DC):
        // must log BitBlt API events and emit ZERO ScreenCapture signals.
        (void)fn_bitblt(hdc_mem, 0, 0, 400, 300, hdc_win, 0, 0, 0x00CC0020u /* SRCCOPY */);
        (void)fn_bitblt(hdc_win, 0, 0, 400, 300, hdc_mem, 0, 0, 0x00CC0020u /* SRCCOPY */);
        (void)fn_select_obj(hdc_mem, prev_obj);
        (void)fn_delete_obj(hbmp);
      }
      (void)fn_delete_dc(hdc_mem);
    }
    (void)ReleaseDC(hwnd, hdc_win);
  }
  (void)DestroyWindow(hwnd);
}

// ---------------------------------------------------------------------------
// Stage 2: Fiber & Callback Probes
// ---------------------------------------------------------------------------

static VOID WINAPI BenignWorkerFiberProc(LPVOID param) {
  if (param != NULL) {
    SwitchToFiber(param);
  }
}

static BOOL CALLBACK BenignEnumWindowsProc(HWND hwnd, LPARAM l_param) {
  (void)hwnd;
  (void)l_param;
  return FALSE;  // Stop immediately on first window.
}

static BOOL WINAPI BenignCertEnumSystemStoreCallback(const void* system_store, DWORD flags,
                                                     PVOID store_info, PVOID reserved, PVOID arg) {
  (void)system_store;
  (void)flags;
  (void)store_info;
  (void)reserved;
  (void)arg;
  return FALSE;  // Stop immediately on first store.
}

static COPYFILE2_MESSAGE_ACTION CALLBACK BenignCopyFile2Progress(const COPYFILE2_MESSAGE* message,
                                                                 PVOID callback_context) {
  (void)message;
  (void)callback_context;
  return COPYFILE2_PROGRESS_CONTINUE;
}

static void ExerciseFibersAndCallbacks(void) {
  // 2a. ConvertThreadToFiber + CreateFiber + SwitchToFiber
  LPVOID main_fiber = ConvertThreadToFiber(NULL);
  if (main_fiber != NULL) {
    LPVOID worker_fiber = CreateFiber(0u, BenignWorkerFiberProc, main_fiber);
    if (worker_fiber != NULL) {
      SwitchToFiber(worker_fiber);
      DeleteFiber(worker_fiber);
    }
    (void)ConvertFiberToThread();
  }

  // 2b. EnumWindows
  (void)EnumWindows(BenignEnumWindowsProc, (LPARAM)0x5A17);

  // 2c. CertEnumSystemStore
  HMODULE crypt32 = LoadLibraryW(L"crypt32.dll");
  if (crypt32 != NULL) {
    OptCertEnumSystemStoreFn fn_cert_enum =
        (OptCertEnumSystemStoreFn)(void*)GetProcAddress(crypt32, "CertEnumSystemStore");
    if (fn_cert_enum != NULL) {
      const DWORD kCertSystemStoreCurrentUser = 0x00010000u;
      (void)fn_cert_enum(kCertSystemStoreCurrentUser, NULL, NULL,
                         (PVOID)(uintptr_t)BenignCertEnumSystemStoreCallback);
    }
  }

  // 2d. CopyFile2 on temp files in %TEMP%
  wchar_t src_tmp[MAX_PATH] = {0};
  wchar_t dst_tmp[MAX_PATH] = {0};
  wchar_t temp_dir[MAX_PATH] = {0};
  if (GetTempPathW(MAX_PATH, temp_dir) > 0u && CreateTempProbeFile(L"copy2_src", src_tmp) &&
      swprintf_s(dst_tmp, MAX_PATH, L"%ssv_opt_a_%lu_copy2_dst.tmp", temp_dir,
                 (unsigned long)GetCurrentProcessId()) > 0) {
    COPYFILE2_EXTENDED_PARAMETERS ext = {0};
    ext.dwSize = sizeof(ext);
    ext.pProgressRoutine = BenignCopyFile2Progress;
    (void)CopyFile2(src_tmp, dst_tmp, &ext);
    (void)DeleteFileW(dst_tmp);
    (void)DeleteFileW(src_tmp);
  }
}

// ---------------------------------------------------------------------------
// Stage 3: Ransomware Precursors & FSCTL (Strictly Non-Destructive)
// ---------------------------------------------------------------------------

static void ExerciseRansomwarePrecursorsAndFsctl(void) {
  // 3a. rstrtmgr.dll: RmStartSession -> RmRegisterResources -> RmGetList -> RmEndSession
  wchar_t rm_tmp[MAX_PATH] = {0};
  if (CreateTempProbeFile(L"rstrtmgr", rm_tmp)) {
    HMODULE rstrtmgr = LoadLibraryW(L"rstrtmgr.dll");
    if (rstrtmgr != NULL) {
      OptRmStartSessionFn fn_start =
          (OptRmStartSessionFn)(void*)GetProcAddress(rstrtmgr, "RmStartSession");
      OptRmRegisterResourcesFn fn_reg =
          (OptRmRegisterResourcesFn)(void*)GetProcAddress(rstrtmgr, "RmRegisterResources");
      OptRmGetListFn fn_get_list = (OptRmGetListFn)(void*)GetProcAddress(rstrtmgr, "RmGetList");
      typedef DWORD(WINAPI* OptRmShutdownLocalFn)(DWORD, ULONG, PVOID);
      OptRmShutdownLocalFn fn_shutdown =
          (OptRmShutdownLocalFn)(void*)GetProcAddress(rstrtmgr, "RmShutdown");
      OptRmEndSessionFn fn_end = (OptRmEndSessionFn)(void*)GetProcAddress(rstrtmgr, "RmEndSession");
      if (fn_start != NULL && fn_reg != NULL && fn_get_list != NULL && fn_end != NULL) {
        DWORD session_handle = 0u;
        wchar_t session_key[64] = {0};
        if (fn_start(&session_handle, 0u, session_key) == ERROR_SUCCESS) {
          LPCWSTR files[1] = {rm_tmp};
          (void)fn_reg(session_handle, 1u, files, 0u, NULL, 0u, NULL);
          UINT needed = 0u;
          UINT count = 0u;
          DWORD reboot_reasons = 0u;
          (void)fn_get_list(session_handle, &needed, &count, NULL, &reboot_reasons);
          if (fn_shutdown != NULL && needed == 0u) {
            (void)fn_shutdown(session_handle, 0u, NULL);
          }
          (void)fn_end(session_handle);
        }
      }
    }
    (void)DeleteFileW(rm_tmp);
  }

  // 3b. vssapi.dll: CreateVssBackupComponentsInternal (immediate Release; NEVER delete snapshots!)
  HMODULE vssapi = LoadLibraryW(L"vssapi.dll");
  if (vssapi != NULL) {
    OptCreateVssBackupComponentsInternalFn fn_create_vss =
        (OptCreateVssBackupComponentsInternalFn)(void*)GetProcAddress(
            vssapi, "CreateVssBackupComponentsInternal");
    if (fn_create_vss != NULL) {
      PVOID vss_obj = NULL;
      const HRESULT hr = fn_create_vss(&vss_obj);
      if (SUCCEEDED(hr) && vss_obj != NULL) {
        PVOID* vtable = *(PVOID**)vss_obj;
        if (vtable != NULL && vtable[2] != NULL) {
          OptComReleaseFn fn_rel = (OptComReleaseFn)(void*)vtable[2];
          (void)fn_rel(vss_obj);
        }
      }
    }
  }

  // 3c. NtFsControlFile (FSCTL_SET_SPARSE = 0x000900C4) on our own temp file
  HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  if (ntdll != NULL) {
    OptNtFsControlFileFn fn_fsctl =
        (OptNtFsControlFileFn)(void*)GetProcAddress(ntdll, "NtFsControlFile");
    if (fn_fsctl != NULL) {
      wchar_t sparse_tmp[MAX_PATH] = {0};
      if (CreateTempProbeFile(L"fsctl_sparse", sparse_tmp)) {
        HANDLE hf = CreateFileW(sparse_tmp, GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
          IO_STATUS_BLOCK iosb = {0};
          const ULONG kFsctlSetSparse = 0x000900C4u;
          (void)fn_fsctl(hf, NULL, NULL, NULL, &iosb, kFsctlSetSparse, NULL, 0u, NULL, 0u);
          CloseHandle(hf);
        }
        (void)DeleteFileW(sparse_tmp);
      }
    }

    // 3d. NtCreateTransaction + NtRollbackTransaction
    OptNtCreateTransactionFn fn_create_tx =
        (OptNtCreateTransactionFn)(void*)GetProcAddress(ntdll, "NtCreateTransaction");
    OptNtRollbackTransactionFn fn_rollback_tx =
        (OptNtRollbackTransactionFn)(void*)GetProcAddress(ntdll, "NtRollbackTransaction");
    OptNtCloseFn fn_nt_close = (OptNtCloseFn)(void*)GetProcAddress(ntdll, "NtClose");
    if (fn_create_tx != NULL && fn_rollback_tx != NULL && fn_nt_close != NULL) {
      OBJECT_ATTRIBUTES oa = {0};
      oa.Length = sizeof(oa);
      wchar_t desc_buf[] = L"SandvisorOptionATx";
      UNICODE_STRING desc = {0};
      desc.Buffer = desc_buf;
      desc.Length = (USHORT)(wcslen(desc_buf) * sizeof(wchar_t));
      desc.MaximumLength = (USHORT)(desc.Length + sizeof(wchar_t));
      HANDLE h_tx = NULL;
      if (fn_create_tx(&h_tx, 0x0012003Fu /* TRANSACTION_ALL_ACCESS */, &oa, NULL, NULL, 0u, 0u, 0u,
                       NULL, &desc) >= 0 &&
          h_tx != NULL) {
        (void)fn_rollback_tx(h_tx, TRUE);
        (void)fn_nt_close(h_tx);
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Stage 4: Credentials, Client-Process Schannel & WinHTTP
// ---------------------------------------------------------------------------

static void ExerciseCredentialsSchannelAndWinHttp(void) {
  // 4a. vaultcli.dll: VaultEnumerateVaults (read-only)
  HMODULE vaultcli = LoadLibraryW(L"vaultcli.dll");
  if (vaultcli != NULL) {
    OptVaultEnumerateVaultsFn fn_enum_vaults =
        (OptVaultEnumerateVaultsFn)(void*)GetProcAddress(vaultcli, "VaultEnumerateVaults");
    OptVaultFreeFn fn_vault_free = (OptVaultFreeFn)(void*)GetProcAddress(vaultcli, "VaultFree");
    if (fn_enum_vaults != NULL) {
      DWORD vault_count = 0u;
      GUID* vaults = NULL;
      if (fn_enum_vaults(0u, &vault_count, &vaults) == ERROR_SUCCESS && vaults != NULL &&
          fn_vault_free != NULL) {
        (void)fn_vault_free(vaults);
      }
    }
  }

  // 4b. sechost / advapi32: CredReadW on non-existent dummy target
  PCREDENTIALW cred = NULL;
  if (CredReadW(L"SandvisorTestDummyCred_000", CRED_TYPE_GENERIC, 0u, &cred) && cred != NULL) {
    CredFree(cred);
  }

  // 4c. ncrypt.dll: NCryptProtectSecret + NCryptUnprotectSecret (harmless invalid params)
  HMODULE ncrypt = LoadLibraryW(L"ncrypt.dll");
  if (ncrypt != NULL) {
    OptNCryptProtectSecretFn fn_prot =
        (OptNCryptProtectSecretFn)(void*)GetProcAddress(ncrypt, "NCryptProtectSecret");
    OptNCryptUnprotectSecretFn fn_unprot =
        (OptNCryptUnprotectSecretFn)(void*)GetProcAddress(ncrypt, "NCryptUnprotectSecret");
    const BYTE dummy_data[16] = {'S', 'V', 'N', 'C', 'R', 'Y', 'P', 'T',
                                 'T', 'E', 'S', 'T', '0', '0', '0', '1'};
    if (fn_prot != NULL) {
      BYTE* out_blob = NULL;
      ULONG out_len = 0u;
      if (fn_prot(NULL, 0u, dummy_data, sizeof(dummy_data), NULL, NULL, &out_blob, &out_len) == 0 &&
          out_blob != NULL) {
        LocalFree(out_blob);
      }
    }
    if (fn_unprot != NULL) {
      BYTE* out_plain = NULL;
      ULONG out_len = 0u;
      if (fn_unprot(NULL, 0u, dummy_data, sizeof(dummy_data), NULL, NULL, &out_plain, &out_len) ==
              0 &&
          out_plain != NULL) {
        LocalFree(out_plain);
      }
    }
  }

  // 4d. winhttp.dll: WinHttpOpen -> WinHttpConnect(127.0.0.1) -> OpenRequest -> SetOption
  HMODULE winhttp = LoadLibraryW(L"winhttp.dll");
  if (winhttp != NULL) {
    OptWinHttpOpenFn fn_open = (OptWinHttpOpenFn)(void*)GetProcAddress(winhttp, "WinHttpOpen");
    OptWinHttpConnectFn fn_conn =
        (OptWinHttpConnectFn)(void*)GetProcAddress(winhttp, "WinHttpConnect");
    OptWinHttpOpenRequestFn fn_req =
        (OptWinHttpOpenRequestFn)(void*)GetProcAddress(winhttp, "WinHttpOpenRequest");
    OptWinHttpSetOptionFn fn_set_opt =
        (OptWinHttpSetOptionFn)(void*)GetProcAddress(winhttp, "WinHttpSetOption");
    OptWinHttpCloseHandleFn fn_close =
        (OptWinHttpCloseHandleFn)(void*)GetProcAddress(winhttp, "WinHttpCloseHandle");
    if (fn_open != NULL && fn_conn != NULL && fn_req != NULL && fn_set_opt != NULL &&
        fn_close != NULL) {
      PVOID h_sess =
          fn_open(L"SandvisorOptionA/1.0", 1u /* WINHTTP_ACCESS_TYPE_NO_PROXY */, NULL, NULL, 0u);
      if (h_sess != NULL) {
        PVOID h_conn = fn_conn(h_sess, L"127.0.0.1", 443u, 0u);
        if (h_conn != NULL) {
          PVOID h_req = fn_req(h_conn, L"GET", L"/sandvisor-option-a", NULL, NULL, NULL,
                               0x00800000u /* WINHTTP_FLAG_SECURE */);
          if (h_req != NULL) {
            DWORD sec_flags = 0x3300u;
            (void)fn_set_opt(h_req, 31u /* WINHTTP_OPTION_SECURITY_FLAGS */, &sec_flags,
                             sizeof(sec_flags));
            (void)fn_close(h_req);
          }
          (void)fn_close(h_conn);
        }
        (void)fn_close(h_sess);
      }
    }
  }

  // 4e. sspicli.dll: AcquireCredentialsHandleW (Schannel) + InitializeSecurityContextW
  HMODULE sspicli = LoadLibraryW(L"sspicli.dll");
  if (sspicli != NULL) {
    OptAcquireCredentialsHandleWFn fn_acq =
        (OptAcquireCredentialsHandleWFn)(void*)GetProcAddress(sspicli, "AcquireCredentialsHandleW");
    OptInitializeSecurityContextWFn fn_isc = (OptInitializeSecurityContextWFn)(void*)GetProcAddress(
        sspicli, "InitializeSecurityContextW");
    OptFreeCredentialsHandleFn fn_free_cred =
        (OptFreeCredentialsHandleFn)(void*)GetProcAddress(sspicli, "FreeCredentialsHandle");
    OptDeleteSecurityContextFn fn_del_ctx =
        (OptDeleteSecurityContextFn)(void*)GetProcAddress(sspicli, "DeleteSecurityContext");
    OptFreeContextBufferFn fn_free_buf =
        (OptFreeContextBufferFn)(void*)GetProcAddress(sspicli, "FreeContextBuffer");
    if (fn_acq != NULL && fn_isc != NULL && fn_free_cred != NULL && fn_del_ctx != NULL &&
        fn_free_buf != NULL) {
      SCHANNEL_CRED sch_cred = {0};
      sch_cred.dwVersion = SCHANNEL_CRED_VERSION;
      sch_cred.dwFlags = SCH_CRED_NO_DEFAULT_CREDS | SCH_CRED_MANUAL_CRED_VALIDATION;
      CredHandle cred_h = {0};
      TimeStamp expiry = {0};
      wchar_t pkg_name[] = L"Microsoft Unified Security Protocol Provider";
      if (fn_acq(NULL, pkg_name, SECPKG_CRED_OUTBOUND, NULL, &sch_cred, NULL, NULL, &cred_h,
                 &expiry) == SEC_E_OK) {
        SecBuffer out_buf = {0};
        out_buf.BufferType = SECBUFFER_TOKEN;
        SecBufferDesc out_desc = {0};
        out_desc.ulVersion = SECBUFFER_VERSION;
        out_desc.cBuffers = 1u;
        out_desc.pBuffers = &out_buf;
        CtxtHandle ctxt_h = {0};
        unsigned long ctxt_attr = 0u;
        wchar_t sni_target[] = L"schannel.sandvisor.local";
        const SECURITY_STATUS st =
            fn_isc(&cred_h, NULL, sni_target,
                   ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM | ISC_REQ_CONFIDENTIALITY, 0u, 0u, NULL,
                   0u, &ctxt_h, &out_desc, &ctxt_attr, &expiry);
        if (out_buf.pvBuffer != NULL) {
          (void)fn_free_buf(out_buf.pvBuffer);
        }
        if (st == SEC_I_CONTINUE_NEEDED || st == SEC_E_OK) {
          (void)fn_del_ctx(&ctxt_h);
        }
        (void)fn_free_cred(&cred_h);
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Stage 5: Safe COM, WMI, JScript9Legacy & 48 KiB AMSI Capture
// ---------------------------------------------------------------------------

static void ExerciseSafeComAndScriptEngines(void) {
  const HRESULT hr_init = CoInitializeEx(NULL, COINIT_MULTITHREADED);
  if (SUCCEEDED(hr_init)) {
    // 5a. CoCreateInstanceEx(CLSID_WbemLocator) -> ConnectServer -> ExecQuery
    MULTI_QI mqi = {0};
    mqi.pIID = &kIidWbemLocator;
    if (SUCCEEDED(
            CoCreateInstanceEx(&kClsidWbemLocator, NULL, CLSCTX_INPROC_SERVER, NULL, 1u, &mqi)) &&
        SUCCEEDED(mqi.hr) && mqi.pItf != NULL) {
      IWbemLocator* locator = (IWbemLocator*)mqi.pItf;
      BSTR ns_bstr = SysAllocString(L"ROOT\\CIMV2");
      IWbemServices* services = NULL;
      if (ns_bstr != NULL) {
        if (SUCCEEDED(IWbemLocator_ConnectServer(locator, ns_bstr, NULL, NULL, NULL, 0L, NULL, NULL,
                                                 &services)) &&
            services != NULL) {
          (void)CoSetProxyBlanket((IUnknown*)services, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL,
                                  RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL,
                                  EOAC_NONE);
          BSTR lang_bstr = SysAllocString(L"WQL");
          BSTR query_bstr = SysAllocString(L"SELECT Caption FROM Win32_OperatingSystem");
          IEnumWbemClassObject* enumerator = NULL;
          if (lang_bstr != NULL && query_bstr != NULL) {
            if (SUCCEEDED(IWbemServices_ExecQuery(
                    services, lang_bstr, query_bstr,
                    WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &enumerator)) &&
                enumerator != NULL) {
              (void)IEnumWbemClassObject_Release(enumerator);
            }
          }
          if (query_bstr != NULL) {
            SysFreeString(query_bstr);
          }
          if (lang_bstr != NULL) {
            SysFreeString(lang_bstr);
          }
          (void)IWbemServices_Release(services);
        }
        SysFreeString(ns_bstr);
      }
      (void)IWbemLocator_Release(locator);
    }

    // 5b. CoCreateInstance(CLSID_TaskScheduler) -> signal kSvSignalComTaskScheduler
    PVOID p_task = NULL;
    if (SUCCEEDED(CoCreateInstance(&kClsidTaskScheduler, NULL, CLSCTX_INPROC_SERVER,
                                   &kIidIUnknownLocal, &p_task)) &&
        p_task != NULL) {
      (void)IUnknown_Release((IUnknown*)p_task);
    }

    // 5c. CoCreateInstance(Chromium IElevator CLSID) -> signal kSvSignalChromiumAbeAttempt
    PVOID p_elev = NULL;
    if (SUCCEEDED(CoCreateInstance(&kClsidChromeElevator, NULL, CLSCTX_LOCAL_SERVER,
                                   &kIidIUnknownLocal, &p_elev)) &&
        p_elev != NULL) {
      (void)IUnknown_Release((IUnknown*)p_elev);
    }

    // 5d. ole32!CoGetObject(L"winmgmts:root\\cimv2", ...) -> kSvApiCoGetObject
    PVOID p_moniker = NULL;
    if (SUCCEEDED(CoGetObject(L"winmgmts:root\\cimv2", NULL, &kIidIUnknownLocal, &p_moniker)) &&
        p_moniker != NULL) {
      (void)IUnknown_Release((IUnknown*)p_moniker);
    }

    CoUninitialize();
  }

  // 5e. jscript9legacy.dll: JsCreateRuntime + JsRunScript (if available)
  HMODULE js9 = LoadLibraryW(L"jscript9legacy.dll");
  if (js9 != NULL) {
    OptJsCreateRuntimeFn fn_create_rt =
        (OptJsCreateRuntimeFn)(void*)GetProcAddress(js9, "JsCreateRuntime");
    OptJsCreateContextFn fn_create_ctx =
        (OptJsCreateContextFn)(void*)GetProcAddress(js9, "JsCreateContext");
    OptJsSetCurrentContextFn fn_set_ctx =
        (OptJsSetCurrentContextFn)(void*)GetProcAddress(js9, "JsSetCurrentContext");
    OptJsRunScriptFn fn_run_script = (OptJsRunScriptFn)(void*)GetProcAddress(js9, "JsRunScript");
    OptJsDisposeRuntimeFn fn_dispose_rt =
        (OptJsDisposeRuntimeFn)(void*)GetProcAddress(js9, "JsDisposeRuntime");
    if (fn_create_rt != NULL && fn_create_ctx != NULL && fn_set_ctx != NULL &&
        fn_run_script != NULL && fn_dispose_rt != NULL) {
      PVOID rt = NULL;
      if (fn_create_rt(0u, 1u /* JsRuntimeVersion11 */, NULL, &rt) == 0u && rt != NULL) {
        PVOID ctx = NULL;
        if (fn_create_ctx(rt, NULL, &ctx) == 0u && ctx != NULL) {
          if (fn_set_ctx(ctx) == 0u) {
            PVOID res = NULL;
            (void)fn_run_script(L"var sv_sum = 40 + 2; sv_sum;", 0u, L"sandvisor_option_a.js",
                                &res);
            (void)fn_set_ctx(NULL);
          }
        }
        (void)fn_dispose_rt(rt);
      }
    }
  }

  // 5f. amsi.dll: AmsiInitialize + AmsiScanBuffer with 48 KiB UTF-16LE PowerShell script
  HMODULE amsi = LoadLibraryW(L"amsi.dll");
  if (amsi != NULL) {
    OptAmsiInitializeFn fn_amsi_init =
        (OptAmsiInitializeFn)(void*)GetProcAddress(amsi, "AmsiInitialize");
    OptAmsiScanBufferFn fn_amsi_scan =
        (OptAmsiScanBufferFn)(void*)GetProcAddress(amsi, "AmsiScanBuffer");
    OptAmsiUninitializeFn fn_amsi_uninit =
        (OptAmsiUninitializeFn)(void*)GetProcAddress(amsi, "AmsiUninitialize");

    g_amsi_buffer =
        (uint8_t*)VirtualAlloc(NULL, kAmsiBufferBytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (fn_amsi_init != NULL && fn_amsi_scan != NULL && fn_amsi_uninit != NULL &&
        g_amsi_buffer != NULL) {
      wchar_t* wbuf = (wchar_t*)g_amsi_buffer;
      const size_t total_chars = kAmsiBufferBytes / sizeof(wchar_t);
      const wchar_t header[] = L"Write-Host 'SANDVISOR_AMSI_FULL_48K_TEST'\r\n";
      const wchar_t pad_line[] = L"# sandvisor-amsi-padding-0123456789abcdef\r\n";
      const wchar_t tail[] = L"# SANDVISOR_AMSI_48K_TAIL_END\r\n";
      const size_t hdr_len = wcslen(header);
      const size_t pad_len = wcslen(pad_line);
      const size_t tail_len = wcslen(tail);

      size_t pos = 0u;
      memcpy(wbuf + pos, header, hdr_len * sizeof(wchar_t));
      pos += hdr_len;
      while (pos + pad_len + tail_len + 1u < total_chars) {
        memcpy(wbuf + pos, pad_line, pad_len * sizeof(wchar_t));
        pos += pad_len;
      }
      while (pos + tail_len + 1u < total_chars) {
        wbuf[pos++] = L' ';
      }
      memcpy(wbuf + pos, tail, tail_len * sizeof(wchar_t));
      pos += tail_len;
      while (pos < total_chars) {
        wbuf[pos++] = L'\0';
      }

      PVOID amsi_ctx = NULL;
      if (SUCCEEDED(fn_amsi_init(L"SandvisorOptionATest", &amsi_ctx)) && amsi_ctx != NULL) {
        ULONG amsi_res = 0u;
        (void)fn_amsi_scan(amsi_ctx, g_amsi_buffer, (ULONG)kAmsiBufferBytes,
                           L"sandvisor_48k_test.ps1", NULL, &amsi_res);
        fn_amsi_uninit(amsi_ctx);
      }
      // Give MemorySnapshotWorker a brief moment to claim slot 0 before Stage 7 blasts 8 slots.
      Sleep(80u);
    }
  }
}

// ---------------------------------------------------------------------------
// Stage 6: Modern Anti-VM / Anti-Debug Probes
// ---------------------------------------------------------------------------

static void ExerciseModernAntiVmAndAntiDebugProbes(void) {
  HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  if (ntdll != NULL) {
    // 6a. NtQueryLicenseValue("Kernel-VMDetection-Private")
    OptNtQueryLicenseValueFn fn_lic =
        (OptNtQueryLicenseValueFn)(void*)GetProcAddress(ntdll, "NtQueryLicenseValue");
    if (fn_lic != NULL) {
      wchar_t name_buf[] = L"Kernel-VMDetection-Private";
      UNICODE_STRING lic_name = {0};
      lic_name.Buffer = name_buf;
      lic_name.Length = (USHORT)(wcslen(name_buf) * sizeof(wchar_t));
      lic_name.MaximumLength = (USHORT)(lic_name.Length + sizeof(wchar_t));
      ULONG val_type = 0u;
      DWORD val_data = 0u;
      ULONG out_size = 0u;
      (void)fn_lic(&lic_name, &val_type, &val_data, sizeof(val_data), &out_size);
    }

    // 6b. NtQueryObject(ObjectTypesInformation = 3)
    OptNtQueryObjectFn fn_qobj = (OptNtQueryObjectFn)(void*)GetProcAddress(ntdll, "NtQueryObject");
    if (fn_qobj != NULL) {
      uint8_t obj_buf[256] = {0};
      ULONG ret_len = 0u;
      (void)fn_qobj(NULL, 3u /* ObjectTypesInformation */, obj_buf, sizeof(obj_buf), &ret_len);
    }

    // 6c. RtlGetVersion
    OptRtlGetVersionFn fn_ver = (OptRtlGetVersionFn)(void*)GetProcAddress(ntdll, "RtlGetVersion");
    if (fn_ver != NULL) {
      RTL_OSVERSIONINFOW osvi = {0};
      osvi.dwOSVersionInfoSize = sizeof(osvi);
      (void)fn_ver(&osvi);
    }
  }

  // 6d. SetupDiGetClassDevsW + SetupDiEnumDeviceInfo
  HMODULE setupapi = LoadLibraryW(L"setupapi.dll");
  if (setupapi != NULL) {
    OptSetupDiGetClassDevsWFn fn_get_devs =
        (OptSetupDiGetClassDevsWFn)(void*)GetProcAddress(setupapi, "SetupDiGetClassDevsW");
    OptSetupDiEnumDeviceInfoFn fn_enum_dev =
        (OptSetupDiEnumDeviceInfoFn)(void*)GetProcAddress(setupapi, "SetupDiEnumDeviceInfo");
    OptSetupDiDestroyDeviceInfoListFn fn_destroy =
        (OptSetupDiDestroyDeviceInfoListFn)(void*)GetProcAddress(setupapi,
                                                                 "SetupDiDestroyDeviceInfoList");
    if (fn_get_devs != NULL && fn_enum_dev != NULL && fn_destroy != NULL) {
      // DIGCF_PRESENT (0x2) | DIGCF_ALLCLASSES (0x4)
      PVOID dev_set = fn_get_devs(NULL, NULL, NULL, 0x00000006u);
      if (dev_set != INVALID_HANDLE_VALUE && dev_set != NULL) {
        SvSpDevInfoData dev_data = {0};
        dev_data.cb_size = (DWORD)sizeof(dev_data);
        (void)fn_enum_dev(dev_set, 0u, &dev_data);
        (void)fn_destroy(dev_set);
      }
    }
  }

  // 6e. CallNtPowerInformation + GetPwrCapabilities
  HMODULE powrprof = LoadLibraryW(L"powrprof.dll");
  if (powrprof != NULL) {
    OptCallNtPowerInformationFn fn_call_pwr =
        (OptCallNtPowerInformationFn)(void*)GetProcAddress(powrprof, "CallNtPowerInformation");
    OptGetPwrCapabilitiesFn fn_get_pwr =
        (OptGetPwrCapabilitiesFn)(void*)GetProcAddress(powrprof, "GetPwrCapabilities");
    SYSTEM_POWER_CAPABILITIES spc = {0};
    if (fn_get_pwr != NULL) {
      (void)fn_get_pwr(&spc);
    }
    if (fn_call_pwr != NULL) {
      (void)fn_call_pwr(4u /* SystemPowerCapabilities */, NULL, 0u, &spc, sizeof(spc));
    }
  }

  // 6f. CreateDXGIFactory1
  HMODULE dxgi = LoadLibraryW(L"dxgi.dll");
  if (dxgi != NULL) {
    OptCreateDxgiFactory1Fn fn_dxgi =
        (OptCreateDxgiFactory1Fn)(void*)GetProcAddress(dxgi, "CreateDXGIFactory1");
    if (fn_dxgi != NULL) {
      PVOID factory = NULL;
      if (SUCCEEDED(fn_dxgi(&kIidDxgiFactory1, &factory)) && factory != NULL) {
        PVOID* vtable = *(PVOID**)factory;
        if (vtable != NULL && vtable[2] != NULL) {
          OptComReleaseFn fn_rel = (OptComReleaseFn)(void*)vtable[2];
          (void)fn_rel(factory);
        }
      }
    }
  }

  // 6g. GetPhysicallyInstalledSystemMemory
  HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
  if (kernel32 != NULL) {
    OptGetPhysicallyInstalledSystemMemoryFn fn_phys =
        (OptGetPhysicallyInstalledSystemMemoryFn)(void*)GetProcAddress(
            kernel32, "GetPhysicallyInstalledSystemMemory");
    if (fn_phys != NULL) {
      ULONGLONG mem_kb = 0u;
      (void)fn_phys(&mem_kb);
    }
  }
}

// ---------------------------------------------------------------------------
// Stage 7: Concurrent 8-Thread RW->RX Stress + 128 KiB Synthetic PE Unpack
// ---------------------------------------------------------------------------

static void PopulateSyntheticVirtualPe(uint8_t* buf, size_t total_size, const char* rdata_marker,
                                       const char* tail_marker) {
  memset(buf, 0, total_size);
  const uint32_t kLfaNew = 0x80u;
  IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)buf;
  dos->e_magic = IMAGE_DOS_SIGNATURE;
  dos->e_lfanew = (LONG)kLfaNew;

#if defined(_M_AMD64)
  IMAGE_NT_HEADERS64* nt = (IMAGE_NT_HEADERS64*)(buf + kLfaNew);
  nt->Signature = IMAGE_NT_SIGNATURE;
  nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
  nt->FileHeader.NumberOfSections = 2u;
  nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
  nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE;
  nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
  nt->OptionalHeader.AddressOfEntryPoint = 0x1000u;
  nt->OptionalHeader.ImageBase = 0x0000000140000000ULL;
  nt->OptionalHeader.SectionAlignment = 0x1000u;
  nt->OptionalHeader.FileAlignment = 0x0200u;
  nt->OptionalHeader.SizeOfImage = (DWORD)total_size;
  nt->OptionalHeader.SizeOfHeaders = 0x0400u;
  nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
  nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
  IMAGE_SECTION_HEADER* secs = IMAGE_FIRST_SECTION(nt);
#else
  IMAGE_NT_HEADERS32* nt = (IMAGE_NT_HEADERS32*)(buf + kLfaNew);
  nt->Signature = IMAGE_NT_SIGNATURE;
  nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
  nt->FileHeader.NumberOfSections = 2u;
  nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER32);
  nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_32BIT_MACHINE;
  nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
  nt->OptionalHeader.AddressOfEntryPoint = 0x1000u;
  nt->OptionalHeader.ImageBase = 0x00400000u;
  nt->OptionalHeader.SectionAlignment = 0x1000u;
  nt->OptionalHeader.FileAlignment = 0x0200u;
  nt->OptionalHeader.SizeOfImage = (DWORD)total_size;
  nt->OptionalHeader.SizeOfHeaders = 0x0400u;
  nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
  nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
  IMAGE_SECTION_HEADER* secs = IMAGE_FIRST_SECTION(nt);
#endif

  // Section 0: .text (virtual aligned @ 0x1000, stale on-disk PointerToRawData = 0x400)
  memcpy(secs[0].Name, ".text", 5u);
  secs[0].Misc.VirtualSize = 0x1000u;
  secs[0].VirtualAddress = 0x1000u;
  secs[0].SizeOfRawData = 0x0400u;
  secs[0].PointerToRawData = 0x0400u;
  secs[0].Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;

  // Section 1: .rdata (virtual aligned @ 0x2000, stale on-disk PointerToRawData = 0x800)
  memcpy(secs[1].Name, ".rdata", 6u);
  secs[1].Misc.VirtualSize = (DWORD)(total_size - 0x2000u);
  secs[1].VirtualAddress = 0x2000u;
  secs[1].SizeOfRawData = 0x0400u;
  secs[1].PointerToRawData = 0x0800u;
  secs[1].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

  // Place benign ret stub at VA 0x1000 and markers inside .rdata at VA 0x2000 + near tail.
  buf[0x1000] = 0xC3u;
  const size_t rdata_len = strlen(rdata_marker);
  memcpy(buf + 0x2000, rdata_marker, rdata_len);
  const size_t tail_len = strlen(tail_marker);
  if (total_size > 0x100u + tail_len) {
    memcpy(buf + total_size - 0x100u, tail_marker, tail_len);
  }
}

typedef struct RwRxWorkerContext {
  uint32_t worker_id;
  HANDLE start_event;
  uint8_t* pe_buffer;
} RwRxWorkerContext;

static DWORD WINAPI RwToRxStressWorkerProc(LPVOID param) {
  RwRxWorkerContext* ctx = (RwRxWorkerContext*)param;
  if (ctx == NULL || ctx->pe_buffer == NULL) {
    return 1u;
  }
  (void)WaitForSingleObject(ctx->start_event, 10000u);
  DWORD old_prot = 0u;
  (void)VirtualProtect(ctx->pe_buffer, kSyntheticPeSizeBytes, PAGE_EXECUTE_READ, &old_prot);
  return 0u;
}

static void ExerciseConcurrentRwToRxUnpackStress(void) {
  HANDLE start_event = CreateEventW(NULL, TRUE, FALSE, NULL);
  if (start_event == NULL) {
    return;
  }

  HANDLE threads[kStressThreadCount] = {0};
  RwRxWorkerContext contexts[kStressThreadCount] = {0};

  for (uint32_t i = 0u; i < kStressThreadCount; ++i) {
    g_pe_buffers[i] = (uint8_t*)VirtualAlloc(NULL, kSyntheticPeSizeBytes, MEM_RESERVE | MEM_COMMIT,
                                             PAGE_READWRITE);
    if (g_pe_buffers[i] == NULL) {
      continue;
    }
    if (i == 0u) {
      PopulateSyntheticVirtualPe(g_pe_buffers[i], kSyntheticPeSizeBytes,
                                 "SANDVISOR_OPTION_A_128K_PE_UNPACK_MARKER",
                                 "SANDVISOR_OPTION_A_128K_PE_TAIL");
    } else {
      // Threads 1..7 share identical synthetic PE bytes so all 8 lock-free snapshot slots fire
      // simultaneously while SHA-256 deduplication in MemorySnapshotWorker keeps process budget
      // well below MaxDumpsPerProcess (8).
      PopulateSyntheticVirtualPe(g_pe_buffers[i], kSyntheticPeSizeBytes,
                                 "SANDVISOR_OPTION_A_STRESS_PE_COMMON",
                                 "SANDVISOR_OPTION_A_STRESS_TAIL");
    }

    contexts[i].worker_id = i;
    contexts[i].start_event = start_event;
    contexts[i].pe_buffer = g_pe_buffers[i];
    threads[i] = CreateThread(NULL, 0u, RwToRxStressWorkerProc, &contexts[i], 0u, NULL);
  }

  Sleep(25u);  // Let all 8 threads block on start_event before blasting simultaneously.
  (void)SetEvent(start_event);
  (void)WaitForMultipleObjects(kStressThreadCount, threads, TRUE, 15000u);

  for (uint32_t i = 0u; i < kStressThreadCount; ++i) {
    if (threads[i] != NULL) {
      CloseHandle(threads[i]);
    }
  }
  CloseHandle(start_event);
}

// ---------------------------------------------------------------------------
// Stage 8 (x64 only): Real SEH Zero-FP + Direct & Indirect Syscall Tests
// ---------------------------------------------------------------------------

#if defined(_M_AMD64)

static bool ReadCleanStubSsn(const uint8_t* fn_addr, uint32_t* out_ssn) {
  if (fn_addr == NULL || out_ssn == NULL) {
    return false;
  }
  if (fn_addr[0] == 0x4Cu && fn_addr[1] == 0x8Bu && fn_addr[2] == 0xD1u && fn_addr[3] == 0xB8u) {
    uint32_t ssn = 0u;
    memcpy(&ssn, fn_addr + 4, sizeof(ssn));
    if (ssn < 0x2000u) {
      *out_ssn = ssn;
      return true;
    }
  }
  return false;
}

// Resolves SSN for a hooked ntdll!Nt* stub via Halo's Gate bidirectional neighbor verification.
static bool ResolveHookedNtdllSsn(const uint8_t* fn_addr, uint32_t* out_ssn) {
  if (ReadCleanStubSsn(fn_addr, out_ssn)) {
    return true;
  }

  int down_delta = 0;
  uint32_t down_ssn = 0u;
  for (int d = 1; d <= 32; ++d) {
    uint32_t cand = 0u;
    if (ReadCleanStubSsn(fn_addr - ((size_t)d * 32u), &cand)) {
      down_delta = d;
      down_ssn = cand;
      break;
    }
  }

  int up_delta = 0;
  uint32_t up_ssn = 0u;
  for (int d = 1; d <= 32; ++d) {
    uint32_t cand = 0u;
    if (ReadCleanStubSsn(fn_addr + ((size_t)d * 32u), &cand)) {
      up_delta = d;
      up_ssn = cand;
      break;
    }
  }

  if (down_delta > 0 && up_delta > 0 && up_ssn > down_ssn &&
      (up_ssn - down_ssn) == (uint32_t)(down_delta + up_delta)) {
    *out_ssn = down_ssn + (uint32_t)down_delta;
    return true;
  }
  if (down_delta > 0) {
    *out_ssn = down_ssn + (uint32_t)down_delta;
    return true;
  }
  if (up_delta > 0 && up_ssn >= (uint32_t)up_delta) {
    *out_ssn = up_ssn - (uint32_t)up_delta;
    return true;
  }
  return false;
}

static const uint8_t* FindSyscallRetGadget(const uint8_t* fn_addr) {
  if (fn_addr == NULL) {
    return NULL;
  }
  for (size_t i = 0u; i + 2u < 32u; ++i) {
    if (fn_addr[i] == 0x0Fu && fn_addr[i + 1u] == 0x05u && fn_addr[i + 2u] == 0xC3u) {
      return fn_addr + i;
    }
  }
  return NULL;
}

static LONG AccessViolationOnlyFilter(DWORD code) {
  return (code == EXCEPTION_ACCESS_VIOLATION) ? EXCEPTION_EXECUTE_HANDLER
                                              : EXCEPTION_CONTINUE_SEARCH;
}

__declspec(noinline) static int TriggerSingleRealSehAv(void) {
  volatile int* bad_ptr = NULL;
  __try {
    *bad_ptr = 1;
    return 0;
  } __except (AccessViolationOnlyFilter(GetExceptionCode())) {
    return 1;
  }
}

__declspec(noinline) __declspec(guard(nocf)) static ULONG InvokeDynamicProcNumStub(
    OptDirectProcNumFn fn) {
  return fn();
}

__declspec(noinline) __declspec(guard(nocf)) static NTSTATUS InvokeDynamicQueryObjStub(
    OptIndirectQueryObjFn fn) {
  return fn(NULL, 0u, NULL, 0u, NULL);
}

static bool ExerciseX64SyscallAndSehDetection(void) {
  // 8a. Trigger 3 real SEH AVs -> proves 0 false-positive DirectSyscall alerts from NtContinue!
  int caught_count = 0;
  for (int i = 0; i < 3; ++i) {
    caught_count += TriggerSingleRealSehAv();
  }
  printf("[OPT-A] seh_caught=%d\n", caught_count);
  fflush(stdout);
  if (caught_count != 3) {
    printf("[OPT-A] Expected 3 caught SEH AVs, got %d\n", caught_count);
    return false;
  }

  HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  if (ntdll == NULL) {
    return false;
  }

  const uint8_t* fn_proc_num =
      (const uint8_t*)(void*)GetProcAddress(ntdll, "NtGetCurrentProcessorNumber");
  const uint8_t* fn_query_obj = (const uint8_t*)(void*)GetProcAddress(ntdll, "NtQueryObject");
  if (fn_proc_num == NULL || fn_query_obj == NULL) {
    return false;
  }

  uint32_t ssn_proc_num = 0u;
  uint32_t ssn_query_obj = 0u;
  if (!ReadCleanStubSsn(fn_proc_num, &ssn_proc_num) ||
      !ResolveHookedNtdllSsn(fn_query_obj, &ssn_query_obj)) {
    printf("[OPT-A] Failed to resolve x64 SSNs (proc_num=%u query_obj=%u)\n", ssn_proc_num,
           ssn_query_obj);
    return false;
  }

  const uint8_t* gadget_proc_num = FindSyscallRetGadget(fn_proc_num);
  const uint8_t* gadget_query_obj = FindSyscallRetGadget(fn_query_obj);
  if (gadget_proc_num == NULL || gadget_query_obj == NULL) {
    printf("[OPT-A] Failed to locate ntdll syscall;ret gadgets.\n");
    return false;
  }

  uint8_t* stub_page =
      (uint8_t*)VirtualAlloc(NULL, 4096u, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
  if (stub_page == NULL) {
    return false;
  }

  // Stub 1 @ +0x00: Raw Direct Syscall -> NtGetCurrentProcessorNumber
  //   4C 8B D1           mov r10, rcx
  //   B8 <ssn32>         mov eax, ssn_proc_num
  //   0F 05              syscall
  //   C3                 ret
  uint8_t* s_direct = stub_page + 0x00;
  s_direct[0] = 0x4Cu;
  s_direct[1] = 0x8Bu;
  s_direct[2] = 0xD1u;
  s_direct[3] = 0xB8u;
  memcpy(s_direct + 4, &ssn_proc_num, sizeof(ssn_proc_num));
  s_direct[8] = 0x0Fu;
  s_direct[9] = 0x05u;
  s_direct[10] = 0xC3u;

  // Stub 2 @ +0x40: Layer-1 Indirect Syscall -> hooked ntdll!NtQueryObject syscall;ret gadget
  //   4C 8B D1           mov r10, rcx
  //   B8 <ssn32>         mov eax, ssn_query_obj
  //   49 BB <imm64>      mov r11, gadget_query_obj
  //   41 FF E3           jmp r11
  uint8_t* s_indirect_l1 = stub_page + 0x40;
  const uint64_t g_qobj_va = (uint64_t)(uintptr_t)gadget_query_obj;
  s_indirect_l1[0] = 0x4Cu;
  s_indirect_l1[1] = 0x8Bu;
  s_indirect_l1[2] = 0xD1u;
  s_indirect_l1[3] = 0xB8u;
  memcpy(s_indirect_l1 + 4, &ssn_query_obj, sizeof(ssn_query_obj));
  s_indirect_l1[8] = 0x49u;
  s_indirect_l1[9] = 0xBBu;
  memcpy(s_indirect_l1 + 10, &g_qobj_va, sizeof(g_qobj_va));
  s_indirect_l1[18] = 0x41u;
  s_indirect_l1[19] = 0xFFu;
  s_indirect_l1[20] = 0xE3u;

  // Stub 3 @ +0x80: Layer-2 Unbacked Indirect Syscall -> unhooked NtGetCurrentProcessorNumber
  //   48 83 EC 28        sub rsp, 0x28
  //   4C 8B D1           mov r10, rcx
  //   B8 <ssn32>         mov eax, ssn_proc_num
  //   49 BB <imm64>      mov r11, gadget_proc_num
  //   41 FF D3           call r11       ; pushes MEM_PRIVATE return RIP onto [orig_rsp]!
  //   48 83 C4 28        add rsp, 0x28
  //   C3                 ret
  uint8_t* s_indirect_l2 = stub_page + 0x80;
  const uint64_t g_proc_va = (uint64_t)(uintptr_t)gadget_proc_num;
  s_indirect_l2[0] = 0x48u;
  s_indirect_l2[1] = 0x83u;
  s_indirect_l2[2] = 0xECu;
  s_indirect_l2[3] = 0x28u;
  s_indirect_l2[4] = 0x4Cu;
  s_indirect_l2[5] = 0x8Bu;
  s_indirect_l2[6] = 0xD1u;
  s_indirect_l2[7] = 0xB8u;
  memcpy(s_indirect_l2 + 8, &ssn_proc_num, sizeof(ssn_proc_num));
  s_indirect_l2[12] = 0x49u;
  s_indirect_l2[13] = 0xBBu;
  memcpy(s_indirect_l2 + 14, &g_proc_va, sizeof(g_proc_va));
  s_indirect_l2[22] = 0x41u;
  s_indirect_l2[23] = 0xFFu;
  s_indirect_l2[24] = 0xD3u;
  s_indirect_l2[25] = 0x48u;
  s_indirect_l2[26] = 0x83u;
  s_indirect_l2[27] = 0xC4u;
  s_indirect_l2[28] = 0x28u;
  s_indirect_l2[29] = 0xC3u;

  (void)FlushInstructionCache(GetCurrentProcess(), stub_page, 256u);

  // Register stub offsets with CFG via direct IAT import (SetProcessValidCallTargets is a
  // CFG-suppressed export in kernelbase.dll and must not be called via GetProcAddress!).
  CFG_CALL_TARGET_INFO targets[3] = {
      {0x00u, CFG_CALL_TARGET_VALID},
      {0x40u, CFG_CALL_TARGET_VALID},
      {0x80u, CFG_CALL_TARGET_VALID},
  };
  (void)SetProcessValidCallTargets(GetCurrentProcess(), stub_page, 4096u, 3u, targets);

  volatile ULONG direct_cpu = InvokeDynamicProcNumStub((OptDirectProcNumFn)(void*)s_direct);
  volatile NTSTATUS l1_status =
      InvokeDynamicQueryObjStub((OptIndirectQueryObjFn)(void*)s_indirect_l1);
  volatile ULONG l2_cpu = InvokeDynamicProcNumStub((OptDirectProcNumFn)(void*)s_indirect_l2);
  (void)direct_cpu;
  (void)l1_status;
  (void)l2_cpu;

  VirtualFree(stub_page, 0u, MEM_RELEASE);
  return true;
}

#endif  // defined(_M_AMD64)

static void ExerciseNegativeFpOnlyProbes(void) {
  // 1. Local-handle PoolParty primitives -> MUST NOT emit PoolPartyInjection.
  ExercisePoolPartyPrimitives();

  // 2. Self-process MiniDumpWriteDump -> MUST NOT emit CredentialDump.
  ExerciseMiniDumpAgainstTarget(GetCurrentProcess(), GetCurrentProcessId(), L"minidump_self");

  // 3. VaultEnumerateVaults + CredEnumerateW + NCryptUnprotectSecret -> MUST NOT emit
  //    CredentialDump.
  HMODULE vaultcli = LoadLibraryW(L"vaultcli.dll");
  if (vaultcli != NULL) {
    OptVaultEnumerateVaultsFn fn_enum_vaults =
        (OptVaultEnumerateVaultsFn)(void*)GetProcAddress(vaultcli, "VaultEnumerateVaults");
    OptVaultFreeFn fn_vault_free = (OptVaultFreeFn)(void*)GetProcAddress(vaultcli, "VaultFree");
    if (fn_enum_vaults != NULL) {
      DWORD vault_count = 0u;
      GUID* vaults = NULL;
      if (fn_enum_vaults(0u, &vault_count, &vaults) == ERROR_SUCCESS && vaults != NULL &&
          fn_vault_free != NULL) {
        (void)fn_vault_free(vaults);
      }
    }
  }

  DWORD cred_count = 0u;
  PCREDENTIALW* creds = NULL;
  if (CredEnumerateW(NULL, 0u, &cred_count, &creds) && creds != NULL) {
    CredFree(creds);
  }

  HMODULE ncrypt = LoadLibraryW(L"ncrypt.dll");
  if (ncrypt != NULL) {
    OptNCryptUnprotectSecretFn fn_unprot =
        (OptNCryptUnprotectSecretFn)(void*)GetProcAddress(ncrypt, "NCryptUnprotectSecret");
    const BYTE dummy_data[16] = {'S', 'V', 'N', 'E', 'G', 'F', 'P', 'T',
                                 'E', 'S', 'T', '0', '0', '0', '0', '1'};
    if (fn_unprot != NULL) {
      BYTE* out_plain = NULL;
      ULONG out_len = 0u;
      if (fn_unprot(NULL, 0u, dummy_data, sizeof(dummy_data), NULL, NULL, &out_plain, &out_len) ==
              0 &&
          out_plain != NULL) {
        LocalFree(out_plain);
      }
    }
  }

  // 4. Double-buffered window BitBlt (windowDC <-> memDC) -> MUST NOT emit ScreenCapture.
  ExerciseDoubleBufferedWindowBitBlt();
}

// ---------------------------------------------------------------------------
// Entry Point
// ---------------------------------------------------------------------------

int wmain(int argc, wchar_t** argv) {
  if (argc >= 4 && wcscmp(argv[1], L"--dummy-child") == 0) {
    HANDLE h_ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, argv[2]);
    HANDLE h_stop = OpenEventW(SYNCHRONIZE, FALSE, argv[3]);
    if (h_ready != NULL) {
      (void)SetEvent(h_ready);
      CloseHandle(h_ready);
    }
    if (h_stop != NULL) {
      (void)WaitForSingleObject(h_stop, 8000u);
      CloseHandle(h_stop);
    } else {
      Sleep(500u);
    }
    return 0;
  }

  if (argc >= 2 && wcscmp(argv[1], L"--negative-fp-only") == 0) {
    printf("[OPT-A pid=%lu arch=%u] starting negative-FP verification...\n",
           (unsigned long)GetCurrentProcessId(), (unsigned)(sizeof(void*) * 8u));
    fflush(stdout);
    ExerciseNegativeFpOnlyProbes();
    Sleep(100u);
    printf("[OPT-A pid=%lu arch=%u] NEGATIVE_FP_ONLY_OK\n", (unsigned long)GetCurrentProcessId(),
           (unsigned)(sizeof(void*) * 8u));
    fflush(stdout);
    return 0;
  }

  printf("[OPT-A pid=%lu arch=%u] starting Option A + Phase 4/5 verification...\n",
         (unsigned long)GetCurrentProcessId(), (unsigned)(sizeof(void*) * 8u));
  fflush(stdout);

  printf("[OPT-A] stage: poolparty\n");
  fflush(stdout);
  ExercisePoolPartyPrimitives();
  printf("[OPT-A] stage: remote_poolparty_and_minidump\n");
  fflush(stdout);
  ExerciseRemotePoolPartyAndCrossProcessMiniDump();
  printf("[OPT-A] stage: fibers_callbacks\n");
  fflush(stdout);
  ExerciseFibersAndCallbacks();
  printf("[OPT-A] stage: double_buffered_bitblt\n");
  fflush(stdout);
  ExerciseDoubleBufferedWindowBitBlt();
  printf("[OPT-A] stage: ransomware_fsctl\n");
  fflush(stdout);
  ExerciseRansomwarePrecursorsAndFsctl();
  printf("[OPT-A] stage: creds_schannel_winhttp\n");
  fflush(stdout);
  ExerciseCredentialsSchannelAndWinHttp();
  printf("[OPT-A] stage: com_script_amsi\n");
  fflush(stdout);
  ExerciseSafeComAndScriptEngines();
  printf("[OPT-A] stage: anti_vm_debug\n");
  fflush(stdout);
  ExerciseModernAntiVmAndAntiDebugProbes();
  printf("[OPT-A] stage: rw_to_rx_8t\n");
  fflush(stdout);
  ExerciseConcurrentRwToRxUnpackStress();

#if defined(_M_AMD64)
  printf("[OPT-A] stage: x64_syscalls_seh\n");
  fflush(stdout);
  if (!ExerciseX64SyscallAndSehDetection()) {
    return 3;
  }
#endif

  // Keep 48 KiB AMSI and 128 KiB synthetic PE buffers mapped until MemorySnapshotWorker drains
  // all asynchronous 8-slot snapshot requests cleanly.
  Sleep(350u);

  if (g_amsi_buffer != NULL) {
    VirtualFree(g_amsi_buffer, 0u, MEM_RELEASE);
    g_amsi_buffer = NULL;
  }
  for (uint32_t i = 0u; i < kStressThreadCount; ++i) {
    if (g_pe_buffers[i] != NULL) {
      VirtualFree(g_pe_buffers[i], 0u, MEM_RELEASE);
      g_pe_buffers[i] = NULL;
    }
  }

  printf("[OPT-A pid=%lu arch=%u] ALL_OPTION_A_STAGES_OK\n", (unsigned long)GetCurrentProcessId(),
         (unsigned)(sizeof(void*) * 8u));
  fflush(stdout);
  return 0;
}
