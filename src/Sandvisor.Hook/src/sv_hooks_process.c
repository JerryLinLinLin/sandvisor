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

// ---------------------------------------------------------------------------
// Lock-Free Hollowing Tracker (tracks remote PIDs unmapped or written with PE)
// ---------------------------------------------------------------------------

enum {
  kSvHollowTrackerSlots = 16u,
};

static volatile uint32_t g_hollow_pids[kSvHollowTrackerSlots];
static volatile uint32_t g_hollow_cursor = 0u;

static void RecordHollowSuspectPid(_In_ uint32_t pid) {
  if (pid == 0u || pid == SvGetCurrentProcessId()) {
    return;
  }
  const uint32_t idx = (SvAtomicIncrementU32(&g_hollow_cursor) - 1u) & (kSvHollowTrackerSlots - 1u);
  SvAtomicStoreU32(&g_hollow_pids[idx], pid);
}

static bool IsHollowSuspectPid(_In_ uint32_t pid) {
  if (pid == 0u || pid == SvGetCurrentProcessId()) {
    return false;
  }
  for (uint32_t i = 0u; i < kSvHollowTrackerSlots; ++i) {
    if (SvAtomicLoadU32(&g_hollow_pids[i]) == pid) {
      return true;
    }
  }
  return false;
}

static bool IsWriteProtection(_In_ ULONG protect) {
  const ULONG base = protect & 0xFFu;
  return base == PAGE_READWRITE || base == PAGE_WRITECOPY || base == PAGE_EXECUTE_READWRITE ||
         base == PAGE_EXECUTE_WRITECOPY;
}

static bool IsExecProtection(_In_ ULONG protect) {
  const ULONG base = protect & 0xFFu;
  return base == PAGE_EXECUTE || base == PAGE_EXECUTE_READ || base == PAGE_EXECUTE_READWRITE ||
         base == PAGE_EXECUTE_WRITECOPY;
}

// ---------------------------------------------------------------------------
// Original Function Pointer Typedefs & Slots (33 Process/Memory/Thread APIs)
// ---------------------------------------------------------------------------

typedef NTSTATUS(NTAPI* SvNtCreateUserProcessFn)(
    _Out_ PHANDLE process_handle, _Out_ PHANDLE thread_handle,
    _In_ ACCESS_MASK process_desired_access, _In_ ACCESS_MASK thread_desired_access,
    _In_opt_ POBJECT_ATTRIBUTES process_object_attributes,
    _In_opt_ POBJECT_ATTRIBUTES thread_object_attributes, _In_ ULONG process_flags,
    _In_ ULONG thread_flags, _In_opt_ PVOID process_parameters, _Inout_ PVOID create_info,
    _In_opt_ PVOID attribute_list);

typedef NTSTATUS(NTAPI* SvNtOpenProcessFn)(_Out_ PHANDLE process_handle,
                                           _In_ ACCESS_MASK desired_access,
                                           _In_ POBJECT_ATTRIBUTES object_attributes,
                                           _In_opt_ CLIENT_ID* client_id);

typedef NTSTATUS(NTAPI* SvNtTerminateProcessFn)(_In_opt_ HANDLE process_handle,
                                                _In_ NTSTATUS exit_status);

typedef NTSTATUS(NTAPI* SvNtAllocateVirtualMemoryFn)(
    _In_ HANDLE process_handle, _Inout_ PVOID* base_address, _In_ ULONG_PTR zero_bits,
    _Inout_ PSIZE_T region_size, _In_ ULONG allocation_type, _In_ ULONG protect);

typedef NTSTATUS(NTAPI* SvNtAllocateVirtualMemoryExFn)(
    _In_ HANDLE process_handle, _Inout_ PVOID* base_address, _Inout_ PSIZE_T region_size,
    _In_ ULONG allocation_type, _In_ ULONG page_protection, _Inout_opt_ PVOID extended_parameters,
    _In_ ULONG extended_parameter_count);

typedef NTSTATUS(NTAPI* SvNtWriteVirtualMemoryFn)(_In_ HANDLE process_handle,
                                                  _In_opt_ PVOID base_address, _In_ PVOID buffer,
                                                  _In_ SIZE_T number_of_bytes_to_write,
                                                  _Out_opt_ PSIZE_T number_of_bytes_written);

typedef NTSTATUS(NTAPI* SvNtReadVirtualMemoryFn)(_In_ HANDLE process_handle,
                                                 _In_opt_ PVOID base_address, _Out_ PVOID buffer,
                                                 _In_ SIZE_T number_of_bytes_to_read,
                                                 _Out_opt_ PSIZE_T number_of_bytes_read);

typedef NTSTATUS(NTAPI* SvNtProtectVirtualMemoryFn)(_In_opt_ HANDLE process_handle,
                                                    _Inout_opt_ PVOID* base_address,
                                                    _Inout_opt_ PSIZE_T region_size,
                                                    _In_ ULONG new_protect,
                                                    _Out_opt_ PULONG old_protect);

typedef NTSTATUS(NTAPI* SvNtMapViewOfSectionFn)(
    _In_ HANDLE section_handle, _In_ HANDLE process_handle, _Inout_ PVOID* base_address,
    _In_ ULONG_PTR zero_bits, _In_ SIZE_T commit_size, _Inout_opt_ PLARGE_INTEGER section_offset,
    _Inout_ PSIZE_T view_size, _In_ ULONG inherit_disposition, _In_ ULONG allocation_type,
    _In_ ULONG win32_protect);

typedef NTSTATUS(NTAPI* SvNtUnmapViewOfSectionFn)(_In_ HANDLE process_handle,
                                                  _In_opt_ PVOID base_address);

typedef NTSTATUS(NTAPI* SvNtCreateSectionFn)(_Out_ PHANDLE section_handle,
                                             _In_ ACCESS_MASK desired_access,
                                             _In_opt_ POBJECT_ATTRIBUTES object_attributes,
                                             _In_opt_ PLARGE_INTEGER maximum_size,
                                             _In_ ULONG section_page_protection,
                                             _In_ ULONG allocation_attributes,
                                             _In_opt_ HANDLE file_handle);

typedef NTSTATUS(NTAPI* SvNtOpenSectionFn)(_Out_ PHANDLE section_handle,
                                           _In_ ACCESS_MASK desired_access,
                                           _In_ POBJECT_ATTRIBUTES object_attributes);

typedef NTSTATUS(NTAPI* SvNtSetContextThreadFn)(_In_ HANDLE thread_handle,
                                                _In_ const CONTEXT* context);

#if defined(_M_AMD64)
typedef NTSTATUS(NTAPI* SvRtlWow64SetThreadContextFn)(_In_ HANDLE thread_handle,
                                                      _In_ const WOW64_CONTEXT* context);
#endif

typedef NTSTATUS(NTAPI* SvNtQueueApcThreadFn)(_In_ HANDLE thread_handle, _In_ PVOID apc_routine,
                                              _In_opt_ PVOID apc_arg1, _In_opt_ PVOID apc_arg2,
                                              _In_opt_ PVOID apc_arg3);

typedef NTSTATUS(NTAPI* SvNtQueueApcThreadExFn)(_In_ HANDLE thread_handle,
                                                _In_opt_ HANDLE reserve_handle,
                                                _In_ PVOID apc_routine, _In_opt_ PVOID apc_arg1,
                                                _In_opt_ PVOID apc_arg2, _In_opt_ PVOID apc_arg3);

typedef NTSTATUS(NTAPI* SvNtResumeThreadFn)(_In_ HANDLE thread_handle,
                                            _Out_opt_ PULONG previous_suspend_count);

typedef NTSTATUS(NTAPI* SvNtCreateThreadExFn)(_Out_ PHANDLE thread_handle,
                                              _In_ ACCESS_MASK desired_access,
                                              _In_opt_ POBJECT_ATTRIBUTES object_attributes,
                                              _In_ HANDLE process_handle, _In_ PVOID start_routine,
                                              _In_opt_ PVOID argument, _In_ ULONG create_flags,
                                              _In_ SIZE_T zero_bits, _In_ SIZE_T stack_size,
                                              _In_ SIZE_T max_stack_size,
                                              _In_opt_ PVOID attribute_list);

typedef NTSTATUS(NTAPI* SvNtSuspendThreadFn)(_In_ HANDLE thread_handle,
                                             _Out_opt_ PULONG previous_suspend_count);

typedef NTSTATUS(NTAPI* SvNtDuplicateObjectFn)(_In_ HANDLE src_process, _In_ HANDLE src_handle,
                                               _In_opt_ HANDLE dst_process,
                                               _Out_opt_ PHANDLE dst_handle,
                                               _In_ ACCESS_MASK desired_access,
                                               _In_ ULONG handle_attributes, _In_ ULONG options);

typedef NTSTATUS(NTAPI* SvNtAdjustPrivilegesTokenFn)(_In_ HANDLE token_handle,
                                                     _In_ BOOLEAN disable_all,
                                                     _In_opt_ PTOKEN_PRIVILEGES new_state,
                                                     _In_ ULONG buffer_length,
                                                     _Out_opt_ PTOKEN_PRIVILEGES prev_state,
                                                     _Out_opt_ PULONG return_length);

typedef NTSTATUS(NTAPI* SvTpAllocWorkFn)(_Out_ PVOID* work_return, _In_ PVOID callback,
                                         _Inout_opt_ PVOID context, _In_opt_ PVOID environ);

typedef VOID(NTAPI* SvTpPostWorkFn)(_Inout_ PVOID work);

typedef NTSTATUS(NTAPI* SvTpAllocTimerFn)(_Out_ PVOID* timer_return, _In_ PVOID callback,
                                          _Inout_opt_ PVOID context, _In_opt_ PVOID environ);

typedef NTSTATUS(NTAPI* SvTpAllocWaitFn)(_Out_ PVOID* wait_return, _In_ PVOID callback,
                                         _Inout_opt_ PVOID context, _In_opt_ PVOID environ);

typedef BOOL(WINAPI* SvCreateProcessInternalWFn)(
    _In_opt_ HANDLE token, _In_opt_ LPCWSTR app_name, _Inout_opt_ LPWSTR cmd_line,
    _In_opt_ LPSECURITY_ATTRIBUTES proc_attrs, _In_opt_ LPSECURITY_ATTRIBUTES thread_attrs,
    _In_ BOOL inherit_handles, _In_ DWORD creation_flags, _In_opt_ LPVOID env,
    _In_opt_ LPCWSTR current_dir, _In_ LPSTARTUPINFOW startup_info,
    _Out_ LPPROCESS_INFORMATION proc_info, _In_opt_ PHANDLE new_token);

typedef BOOL(WINAPI* SvWriteProcessMemoryFn)(_In_ HANDLE process, _In_ LPVOID base_address,
                                             _In_ LPCVOID buffer, _In_ SIZE_T size,
                                             _Out_opt_ SIZE_T* written);

typedef LPVOID(WINAPI* SvVirtualAllocExFn)(_In_ HANDLE process, _In_opt_ LPVOID address,
                                           _In_ SIZE_T size, _In_ DWORD alloc_type,
                                           _In_ DWORD protect);

typedef HANDLE(WINAPI* SvCreateRemoteThreadFn)(_In_ HANDLE process,
                                               _In_opt_ LPSECURITY_ATTRIBUTES thread_attrs,
                                               _In_ SIZE_T stack_size,
                                               _In_ LPTHREAD_START_ROUTINE start_addr,
                                               _In_opt_ LPVOID parameter, _In_ DWORD creation_flags,
                                               _Out_opt_ LPDWORD thread_id);

typedef HANDLE(WINAPI* SvCreateRemoteThreadExFn)(
    _In_ HANDLE process, _In_opt_ LPSECURITY_ATTRIBUTES thread_attrs, _In_ SIZE_T stack_size,
    _In_ LPTHREAD_START_ROUTINE start_addr, _In_opt_ LPVOID parameter, _In_ DWORD creation_flags,
    _In_opt_ LPPROC_THREAD_ATTRIBUTE_LIST attr_list, _Out_opt_ LPDWORD thread_id);

typedef HANDLE(WINAPI* SvCreateToolhelp32SnapshotFn)(_In_ DWORD flags, _In_ DWORD pid);

typedef BOOL(WINAPI* SvOpenProcessTokenFn)(_In_ HANDLE process_handle, _In_ DWORD desired_access,
                                           _Out_ PHANDLE token_handle);

typedef BOOL(WINAPI* SvLookupPrivilegeValueWFn)(_In_opt_ LPCWSTR system_name, _In_ LPCWSTR name,
                                                _Out_ PLUID luid);

static void* g_orig_nt_create_user_process = NULL;
static void* g_orig_nt_open_process = NULL;
static void* g_orig_nt_terminate_process = NULL;
static void* g_orig_nt_alloc_vm = NULL;
static void* g_orig_nt_alloc_vm_ex = NULL;
static void* g_orig_nt_write_vm = NULL;
static void* g_orig_nt_read_vm = NULL;
static void* g_orig_nt_protect_vm = NULL;
static void* g_orig_nt_map_view = NULL;
static void* g_orig_nt_unmap_view = NULL;
static void* g_orig_nt_create_section = NULL;
static void* g_orig_nt_open_section = NULL;
static void* g_orig_nt_set_context = NULL;
#if defined(_M_AMD64)
static void* g_orig_rtl_wow64_set_context = NULL;
#endif
static void* g_orig_nt_queue_apc = NULL;
static void* g_orig_nt_queue_apc_ex = NULL;
static void* g_orig_nt_resume_thread = NULL;
static void* g_orig_nt_create_thread_ex = NULL;
static void* g_orig_nt_suspend_thread = NULL;
static void* g_orig_nt_duplicate_object = NULL;
static void* g_orig_nt_adjust_privileges = NULL;
static void* g_orig_tp_alloc_work = NULL;
static void* g_orig_tp_post_work = NULL;
static void* g_orig_tp_alloc_timer = NULL;
static void* g_orig_tp_alloc_wait = NULL;
static void* g_orig_create_process_internal_w = NULL;
static void* g_orig_write_process_memory = NULL;
static void* g_orig_virtual_alloc_ex = NULL;
static void* g_orig_create_remote_thread = NULL;
static void* g_orig_create_remote_thread_ex = NULL;
static void* g_orig_create_toolhelp32 = NULL;
static void* g_orig_open_process_token = NULL;
static void* g_orig_lookup_privilege_w = NULL;

// ---------------------------------------------------------------------------
// ntdll!NtCreateUserProcess — Strict B2 Child Handoff (ONLY handoff site!)
// ---------------------------------------------------------------------------

static NTSTATUS NTAPI HookNtCreateUserProcess(
    _Out_ PHANDLE process_handle, _Out_ PHANDLE thread_handle,
    _In_ ACCESS_MASK process_desired_access, _In_ ACCESS_MASK thread_desired_access,
    _In_opt_ POBJECT_ATTRIBUTES process_object_attributes,
    _In_opt_ POBJECT_ATTRIBUTES thread_object_attributes, _In_ ULONG process_flags,
    _In_ ULONG thread_flags, _In_opt_ PVOID process_parameters, _Inout_ PVOID create_info,
    _In_opt_ PVOID attribute_list) {
  SvNtCreateUserProcessFn orig = (SvNtCreateUserProcessFn)g_orig_nt_create_user_process;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(process_handle, thread_handle, process_desired_access, thread_desired_access,
                process_object_attributes, thread_object_attributes, process_flags, thread_flags,
                process_parameters, create_info, attribute_list);
  }

  const void* ret_addr = _ReturnAddress();
  const bool caller_wanted_suspended = (thread_flags & 0x1u) != 0u;
  const ULONG effective_thread_flags = thread_flags | 0x1u;

  char utf8_image[256] = {0};
  uint16_t utf8_image_len = 0u;
  uint16_t event_flags = caller_wanted_suspended ? (uint16_t)kSvEventFlagChildCreatedSuspended : 0u;
  if (process_parameters != NULL) {
    RTL_USER_PROCESS_PARAMETERS local_params = {0};
    if (SvSafeCopyBytes(&local_params, process_parameters, sizeof(local_params))) {
      utf8_image_len = SvHookReadUsToUtf8(&local_params.ImagePathName, utf8_image,
                                          sizeof(utf8_image), &event_flags);
    }
  }

  const NTSTATUS status =
      orig(process_handle, thread_handle, process_desired_access, thread_desired_access,
           process_object_attributes, thread_object_attributes, process_flags,
           effective_thread_flags, process_parameters, create_info, attribute_list);

  if (NT_SUCCESS(status)) {
    HANDLE child_proc = NULL;
    HANDLE child_thread = NULL;
    (void)SvSafeReadPtr(process_handle, &child_proc);
    (void)SvSafeReadPtr(thread_handle, &child_thread);

    uint32_t child_pid = SvHookQueryPidFromProcessHandle(child_proc);
    uint32_t child_tid = 0u;
    uint32_t unused_pid = 0u;
    SvHookQueryPidTidFromThreadHandle(child_thread, &unused_pid, &child_tid);

    bool child_is_wow64 = false;
    if (child_proc != NULL) {
      ULONG_PTR wow64_peb = 0u;
      ULONG ret_len = 0u;
      if (NT_SUCCESS(NtQueryInformationProcess(child_proc,
                                               (PROCESSINFOCLASS)kSvProcessWow64InformationClass,
                                               &wow64_peb, (ULONG)sizeof(wow64_peb), &ret_len))) {
        child_is_wow64 = (wow64_peb != 0u);
      }
    }

    if (child_pid != 0u && child_tid != 0u) {
      const bool acked = SvRingNotifyChildProcess(
          child_pid, child_tid, child_is_wow64, caller_wanted_suspended ? 1u : 0u,
          (uint64_t)(uintptr_t)child_proc, (uint64_t)(uintptr_t)child_thread);
      if (!acked) {
        event_flags |= (uint16_t)kSvEventFlagChildInjectTimedOut;
      }
    }

    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const uint64_t aux = ((uint64_t)child_pid << 32) | (uint64_t)child_tid;
    SvHookPublishWithCaller(kSvApiNtCreateUserProcess, kSvApiCatProcess, event_flags,
                            (int32_t)status, &caller, aux, utf8_image, utf8_image_len, NULL, 0u,
                            NULL, 0u);

    // Resume ONLY if the direct caller did NOT ask for suspended creation.
    if (!caller_wanted_suspended && child_thread != NULL) {
      SvNtResumeThreadFn orig_resume = (SvNtResumeThreadFn)g_orig_nt_resume_thread;
      if (orig_resume != NULL) {
        (void)orig_resume(child_thread, NULL);
      } else {
        (void)NtResumeThread(child_thread, NULL);
      }
    }
  }

  SvReentrancyLeave(slot);
  return status;
}

// ---------------------------------------------------------------------------
// ntdll!NtOpenProcess & NtTerminateProcess
// ---------------------------------------------------------------------------

static NTSTATUS NTAPI HookNtOpenProcess(_Out_ PHANDLE process_handle,
                                        _In_ ACCESS_MASK desired_access,
                                        _In_ POBJECT_ATTRIBUTES object_attributes,
                                        _In_opt_ CLIENT_ID* client_id) {
  SvNtOpenProcessFn orig = (SvNtOpenProcessFn)g_orig_nt_open_process;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(process_handle, desired_access, object_attributes, client_id);
  }
  const void* ret_addr = _ReturnAddress();
  uint32_t target_pid = 0u;
  if (client_id != NULL) {
    CLIENT_ID cid = {0};
    if (SvSafeCopyBytes(&cid, client_id, sizeof(cid))) {
      target_pid = (uint32_t)(uintptr_t)cid.UniqueProcess;
    }
  }

  const NTSTATUS status = orig(process_handle, desired_access, object_attributes, client_id);
  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if (caller.trust_tier >= kSvCallerTrustApp || target_pid != SvGetCurrentProcessId()) {
    const uint64_t aux = ((uint64_t)target_pid << 32) | (uint64_t)desired_access;
    SvHookPublishWithCaller(kSvApiNtOpenProcess, kSvApiCatProcess, 0u, (int32_t)status, &caller,
                            aux, NULL, 0u, NULL, 0u, NULL, 0u);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtTerminateProcess(_In_opt_ HANDLE process_handle,
                                             _In_ NTSTATUS exit_status) {
  SvNtTerminateProcessFn orig = (SvNtTerminateProcessFn)g_orig_nt_terminate_process;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(process_handle, exit_status);
  }
  const void* ret_addr = _ReturnAddress();
  const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process_handle);
  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if (target_pid != 0u && target_pid != SvGetCurrentProcessId()) {
    const uint64_t aux = ((uint64_t)target_pid << 32) | (uint64_t)(uint32_t)exit_status;
    SvHookPublishWithCaller(kSvApiNtTerminateProcess, kSvApiCatProcess, 0u, 0, &caller, aux, NULL,
                            0u, NULL, 0u, NULL, 0u);
  }
  SvReentrancyLeave(slot);
  return orig(process_handle, exit_status);
}

// ---------------------------------------------------------------------------
// ntdll!NtAllocateVirtualMemory & NtAllocateVirtualMemoryEx
// ---------------------------------------------------------------------------

static NTSTATUS NTAPI HookNtAllocateVirtualMemory(_In_ HANDLE process_handle,
                                                  _Inout_ PVOID* base_address,
                                                  _In_ ULONG_PTR zero_bits,
                                                  _Inout_ PSIZE_T region_size,
                                                  _In_ ULONG allocation_type, _In_ ULONG protect) {
  SvNtAllocateVirtualMemoryFn orig = (SvNtAllocateVirtualMemoryFn)g_orig_nt_alloc_vm;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(process_handle, base_address, zero_bits, region_size, allocation_type, protect);
  }
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status =
      orig(process_handle, base_address, zero_bits, region_size, allocation_type, protect);

  const bool is_remote = (process_handle != SV_NT_CURRENT_PROCESS);
  const bool is_exec = IsExecProtection(protect);
  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);

  if (is_remote || is_exec || caller.trust_tier >= kSvCallerTrustApp) {
    SIZE_T sz = 0u;
    if (region_size != NULL) {
      (void)SvSafeCopyBytes(&sz, region_size, sizeof(sz));
    }
    const uint64_t aux = ((uint64_t)protect << 32) | (uint64_t)(sz & 0xFFFFFFFFu);
    SvHookPublishWithCaller(kSvApiNtAllocateVirtualMemory, kSvApiCatMemory, 0u, (int32_t)status,
                            &caller, aux, NULL, 0u, NULL, 0u, NULL, 0u);
  }

  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtAllocateVirtualMemoryEx(
    _In_ HANDLE process_handle, _Inout_ PVOID* base_address, _Inout_ PSIZE_T region_size,
    _In_ ULONG allocation_type, _In_ ULONG page_protection, _Inout_opt_ PVOID extended_parameters,
    _In_ ULONG extended_parameter_count) {
  SvNtAllocateVirtualMemoryExFn orig = (SvNtAllocateVirtualMemoryExFn)g_orig_nt_alloc_vm_ex;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(process_handle, base_address, region_size, allocation_type, page_protection,
                extended_parameters, extended_parameter_count);
  }
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status = orig(process_handle, base_address, region_size, allocation_type,
                               page_protection, extended_parameters, extended_parameter_count);

  const bool is_remote = (process_handle != SV_NT_CURRENT_PROCESS);
  const bool is_exec = IsExecProtection(page_protection);
  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);

  if (is_remote || is_exec || caller.trust_tier >= kSvCallerTrustApp) {
    SIZE_T sz = 0u;
    if (region_size != NULL) {
      (void)SvSafeCopyBytes(&sz, region_size, sizeof(sz));
    }
    const uint64_t aux = ((uint64_t)page_protection << 32) | (uint64_t)(sz & 0xFFFFFFFFu);
    SvHookPublishWithCaller(kSvApiNtAllocateVirtualMemoryEx, kSvApiCatMemory, 0u, (int32_t)status,
                            &caller, aux, NULL, 0u, NULL, 0u, NULL, 0u);
  }

  SvReentrancyLeave(slot);
  return status;
}

// ---------------------------------------------------------------------------
// ntdll!NtWriteVirtualMemory (Remote MZ/PE Payload Extraction!) & NtReadVirtualMemory
// ---------------------------------------------------------------------------

static NTSTATUS NTAPI HookNtWriteVirtualMemory(_In_ HANDLE process_handle,
                                               _In_opt_ PVOID base_address, _In_ PVOID buffer,
                                               _In_ SIZE_T number_of_bytes_to_write,
                                               _Out_opt_ PSIZE_T number_of_bytes_written) {
  SvNtWriteVirtualMemoryFn orig = (SvNtWriteVirtualMemoryFn)g_orig_nt_write_vm;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(process_handle, base_address, buffer, number_of_bytes_to_write,
                number_of_bytes_written);
  }
  const void* ret_addr = _ReturnAddress();
  const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process_handle);
  const bool is_remote = (target_pid != 0u && target_pid != SvGetCurrentProcessId());

  uint8_t header_probe[64] = {0};
  bool looks_like_pe = false;
  if (is_remote && buffer != NULL && number_of_bytes_to_write >= 64u &&
      SvSafeCopyBytes(header_probe, buffer, sizeof(header_probe))) {
    if (header_probe[0] == 'M' && header_probe[1] == 'Z') {
      looks_like_pe = true;
    }
  }

  const NTSTATUS status =
      orig(process_handle, base_address, buffer, number_of_bytes_to_write, number_of_bytes_written);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  uint16_t flags = 0u;

  if (is_remote && NT_SUCCESS(status)) {
    const bool already_hollow_suspect = IsHollowSuspectPid(target_pid);
    if (looks_like_pe) {
      RecordHollowSuspectPid(target_pid);
    }
    if (looks_like_pe || (already_hollow_suspect && number_of_bytes_to_write >= 256u)) {
      const uint32_t cap_sz = (number_of_bytes_to_write > kSvMaxMemoryPayloadChunkBytes)
                                  ? kSvMaxMemoryPayloadChunkBytes
                                  : (uint32_t)number_of_bytes_to_write;
      const SvMemoryPayloadReason reason =
          looks_like_pe ? kSvMemReasonRemotePeWrite : kSvMemReasonHollowedImage;
      if (SvRingPublishMemoryPayload(reason, (uint64_t)(uintptr_t)base_address,
                                     (uint64_t)number_of_bytes_to_write, target_pid,
                                     caller.trust_tier, caller.caller_rva, buffer, cap_sz)) {
        flags |= (uint16_t)kSvEventFlagMemoryPayloadExtracted;
      }
      if (looks_like_pe) {
        (void)SvRingPublishSecuritySignal(
            kSvSignalRemotePeInjection, kSvSeverityHigh, 90u, caller.trust_tier, caller.caller_rva,
            ((uint64_t)target_pid << 32) | (uint64_t)(number_of_bytes_to_write & 0xFFFFFFFFu),
            "Remote MZ/PE write via NtWriteVirtualMemory", 43u);
      }
    }
  }

  if (is_remote || caller.trust_tier >= kSvCallerTrustApp) {
    const uint64_t aux =
        ((uint64_t)target_pid << 32) | (uint64_t)(number_of_bytes_to_write & 0xFFFFFFFFu);
    SvHookPublishWithCaller(kSvApiNtWriteVirtualMemory, kSvApiCatMemory, flags, (int32_t)status,
                            &caller, aux, NULL, 0u, NULL, 0u, NULL, 0u);
  }

  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtReadVirtualMemory(_In_ HANDLE process_handle,
                                              _In_opt_ PVOID base_address, _Out_ PVOID buffer,
                                              _In_ SIZE_T number_of_bytes_to_read,
                                              _Out_opt_ PSIZE_T number_of_bytes_read) {
  SvNtReadVirtualMemoryFn orig = (SvNtReadVirtualMemoryFn)g_orig_nt_read_vm;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(process_handle, base_address, buffer, number_of_bytes_to_read,
                number_of_bytes_read);
  }
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status =
      orig(process_handle, base_address, buffer, number_of_bytes_to_read, number_of_bytes_read);

  const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process_handle);
  if (target_pid != 0u && target_pid != SvGetCurrentProcessId()) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const uint64_t aux =
        ((uint64_t)target_pid << 32) | (uint64_t)(number_of_bytes_to_read & 0xFFFFFFFFu);
    SvHookPublishWithCaller(kSvApiNtReadVirtualMemory, kSvApiCatMemory, 0u, (int32_t)status,
                            &caller, aux, NULL, 0u, NULL, 0u, NULL, 0u);
  }
  SvReentrancyLeave(slot);
  return status;
}

// ---------------------------------------------------------------------------
// ntdll!NtProtectVirtualMemory (RW->RX Unpack Payload + System Core Unhook Detection)
// ---------------------------------------------------------------------------

static NTSTATUS NTAPI HookNtProtectVirtualMemory(_In_opt_ HANDLE process_handle,
                                                 _Inout_opt_ PVOID* base_address,
                                                 _Inout_opt_ PSIZE_T region_size,
                                                 _In_ ULONG new_protect,
                                                 _Out_opt_ PULONG old_protect) {
  SvNtProtectVirtualMemoryFn orig = (SvNtProtectVirtualMemoryFn)g_orig_nt_protect_vm;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(process_handle, base_address, region_size, new_protect, old_protect);
  }

  const void* ret_addr = _ReturnAddress();
  uint16_t event_flags = 0u;
  PVOID captured_base = NULL;
  SIZE_T captured_size = 0u;

  if (base_address != NULL && !SvSafeReadPtr(base_address, &captured_base)) {
    event_flags |= (uint16_t)kSvEventFlagBadPointerRecovered;
  }
  if (region_size != NULL && !SvSafeCopyBytes(&captured_size, region_size, sizeof(captured_size))) {
    event_flags |= (uint16_t)kSvEventFlagBadPointerRecovered;
  }

  MEMORY_BASIC_INFORMATION pre_mbi = {0};
  bool have_pre_mbi = false;
  if (process_handle == SV_NT_CURRENT_PROCESS && captured_base != NULL) {
    SIZE_T mbi_len = 0u;
    if (NT_SUCCESS(NtQueryVirtualMemory(SV_NT_CURRENT_PROCESS, captured_base,
                                        kSvMemoryBasicInformation, &pre_mbi, sizeof(pre_mbi),
                                        &mbi_len))) {
      have_pre_mbi = true;
    }
  }

  const NTSTATUS status = orig(process_handle, base_address, region_size, new_protect, old_protect);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);

  // 1. Detect write-enable on ntdll.dll / kernel32.dll / kernelbase.dll .text (unhooking prelude).
  // Skip ntdll's own internal non-executable .mrdata toggles (LdrpProtectMrdata).
  const bool is_code_page = have_pre_mbi && IsExecProtection(pre_mbi.Protect);
  if (process_handle == SV_NT_CURRENT_PROCESS && IsWriteProtection(new_protect) &&
      (is_code_page || caller.trust_tier >= kSvCallerTrustApp)) {
    const char* core_dll = NULL;
    uint16_t core_len = 0u;
    if (SvModuleIsSystemCoreAddress(captured_base, &core_dll, &core_len) && core_dll != NULL) {
      event_flags |= (uint16_t)kSvEventFlagUnhookSuspicious;
      SvRingIncrementUnhookDetected();
      SvHookPublishWithCaller(kSvApiUnhookAttempt, kSvApiCatUnhook, event_flags, (int32_t)status,
                              &caller, (uint64_t)new_protect, core_dll, core_len, NULL, 0u, NULL,
                              0u);
      (void)SvRingPublishSecuritySignal(kSvSignalUnhookProtectText, kSvSeverityHigh, 88u,
                                        caller.trust_tier, caller.caller_rva, (uint64_t)new_protect,
                                        core_dll, core_len);
    }
  }

  // 2. Detect RW -> RX transition on MEM_PRIVATE memory (in-memory unpacker / shellcode!).
  if (NT_SUCCESS(status) && process_handle == SV_NT_CURRENT_PROCESS && have_pre_mbi &&
      pre_mbi.Type == MEM_PRIVATE && !IsExecProtection(pre_mbi.Protect) &&
      IsExecProtection(new_protect) && captured_base != NULL) {
    uint8_t probe[64] = {0};
    const SIZE_T eff_size = (captured_size > 0u) ? captured_size : pre_mbi.RegionSize;
    if (eff_size >= 64u && SvSafeCopyBytes(probe, captured_base, sizeof(probe))) {
      const bool is_mz = (probe[0] == 'M' && probe[1] == 'Z');
      if (is_mz || (caller.trust_tier >= kSvCallerTrustApp && eff_size >= 256u)) {
        const uint32_t cap_sz = (eff_size > kSvMaxMemoryPayloadChunkBytes)
                                    ? kSvMaxMemoryPayloadChunkBytes
                                    : (uint32_t)eff_size;
        if (SvRingPublishMemoryPayload(kSvMemReasonRwToRxUnpack, (uint64_t)(uintptr_t)captured_base,
                                       (uint64_t)eff_size, SvGetCurrentProcessId(),
                                       caller.trust_tier, caller.caller_rva, captured_base,
                                       cap_sz)) {
          event_flags |= (uint16_t)kSvEventFlagMemoryPayloadExtracted;
        }
        (void)SvRingPublishSecuritySignal(
            kSvSignalRwToRxUnpack, is_mz ? kSvSeverityHigh : kSvSeverityMedium, is_mz ? 90u : 70u,
            caller.trust_tier, caller.caller_rva, (uint64_t)(eff_size & 0xFFFFFFFFu),
            is_mz ? "Private RW->RX MZ/PE unpack detected" : "Private RW->RX code transition",
            is_mz ? 36u : 30u);
      }
    }
  }

  const uint64_t aux = ((uint64_t)new_protect << 32) | (uint64_t)(captured_size & 0xFFFFFFFFu);
  SvHookPublishWithCaller(kSvApiNtProtectVirtualMemory, kSvApiCatMemory, event_flags,
                          (int32_t)status, &caller, aux, NULL, 0u, NULL, 0u, NULL, 0u);

  SvReentrancyLeave(slot);
  return status;
}

// ---------------------------------------------------------------------------
// Sections: NtMapViewOfSection, NtUnmapViewOfSection, NtCreateSection, NtOpenSection
// ---------------------------------------------------------------------------

static NTSTATUS NTAPI HookNtMapViewOfSection(_In_ HANDLE section_handle, _In_ HANDLE process_handle,
                                             _Inout_ PVOID* base_address, _In_ ULONG_PTR zero_bits,
                                             _In_ SIZE_T commit_size,
                                             _Inout_opt_ PLARGE_INTEGER section_offset,
                                             _Inout_ PSIZE_T view_size,
                                             _In_ ULONG inherit_disposition,
                                             _In_ ULONG allocation_type, _In_ ULONG win32_protect) {
  SvNtMapViewOfSectionFn orig = (SvNtMapViewOfSectionFn)g_orig_nt_map_view;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(section_handle, process_handle, base_address, zero_bits, commit_size,
                section_offset, view_size, inherit_disposition, allocation_type, win32_protect);
  }
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status =
      orig(section_handle, process_handle, base_address, zero_bits, commit_size, section_offset,
           view_size, inherit_disposition, allocation_type, win32_protect);

  const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process_handle);
  const bool is_remote = (target_pid != 0u && target_pid != SvGetCurrentProcessId());
  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if (is_remote || IsExecProtection(win32_protect) || caller.trust_tier >= kSvCallerTrustApp) {
    if (is_remote) {
      RecordHollowSuspectPid(target_pid);
    }
    const uint64_t aux = ((uint64_t)target_pid << 32) | (uint64_t)win32_protect;
    SvHookPublishWithCaller(kSvApiNtMapViewOfSection, kSvApiCatMemory, 0u, (int32_t)status, &caller,
                            aux, NULL, 0u, NULL, 0u, NULL, 0u);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtUnmapViewOfSection(_In_ HANDLE process_handle,
                                               _In_opt_ PVOID base_address) {
  SvNtUnmapViewOfSectionFn orig = (SvNtUnmapViewOfSectionFn)g_orig_nt_unmap_view;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(process_handle, base_address);
  }
  const void* ret_addr = _ReturnAddress();
  const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process_handle);
  const bool is_remote = (target_pid != 0u && target_pid != SvGetCurrentProcessId());
  const NTSTATUS status = orig(process_handle, base_address);

  if (is_remote) {
    RecordHollowSuspectPid(target_pid);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiNtUnmapViewOfSection, kSvApiCatMemory, 0u, (int32_t)status,
                            &caller, (uint64_t)target_pid, NULL, 0u, NULL, 0u, NULL, 0u);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtCreateSection(_Out_ PHANDLE section_handle,
                                          _In_ ACCESS_MASK desired_access,
                                          _In_opt_ POBJECT_ATTRIBUTES object_attributes,
                                          _In_opt_ PLARGE_INTEGER maximum_size,
                                          _In_ ULONG section_page_protection,
                                          _In_ ULONG allocation_attributes,
                                          _In_opt_ HANDLE file_handle) {
  SvNtCreateSectionFn orig = (SvNtCreateSectionFn)g_orig_nt_create_section;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(section_handle, desired_access, object_attributes, maximum_size,
                section_page_protection, allocation_attributes, file_handle);
  }
  const void* ret_addr = _ReturnAddress();
  char name[192] = {0};
  uint16_t flags = 0u;
  const uint16_t name_len = SvHookReadObjAttrPath(object_attributes, name, sizeof(name), &flags);

  const NTSTATUS status = orig(section_handle, desired_access, object_attributes, maximum_size,
                               section_page_protection, allocation_attributes, file_handle);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if (caller.trust_tier >= kSvCallerTrustApp || IsExecProtection(section_page_protection) ||
      name_len > 0u) {
    const uint64_t aux =
        ((uint64_t)section_page_protection << 32) | (uint64_t)allocation_attributes;
    SvHookPublishWithCaller(kSvApiNtCreateSection, kSvApiCatMemory, flags, (int32_t)status, &caller,
                            aux, name, name_len, NULL, 0u, NULL, 0u);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtOpenSection(_Out_ PHANDLE section_handle,
                                        _In_ ACCESS_MASK desired_access,
                                        _In_ POBJECT_ATTRIBUTES object_attributes) {
  SvNtOpenSectionFn orig = (SvNtOpenSectionFn)g_orig_nt_open_section;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(section_handle, desired_access, object_attributes);
  }
  const void* ret_addr = _ReturnAddress();
  char name[192] = {0};
  uint16_t flags = 0u;
  const uint16_t name_len = SvHookReadObjAttrPath(object_attributes, name, sizeof(name), &flags);

  const NTSTATUS status = orig(section_handle, desired_access, object_attributes);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);

  const bool is_known_dlls_ntdll = name_len > 0u &&
                                   SvAsciiContainsIgnoreCase(name, name_len, "KnownDlls", 9u) &&
                                   SvAsciiContainsIgnoreCase(name, name_len, "ntdll.dll", 9u);

  if (is_known_dlls_ntdll) {
    flags |= (uint16_t)kSvEventFlagUnhookSuspicious;
    SvRingIncrementUnhookDetected();
    SvHookPublishWithCaller(kSvApiNtOpenSectionKnownDlls, kSvApiCatUnhook, flags, (int32_t)status,
                            &caller, (uint64_t)desired_access, name, name_len, NULL, 0u, NULL, 0u);
    (void)SvRingPublishSecuritySignal(kSvSignalKnownDllsNtdllOpen, kSvSeverityHigh, 90u,
                                      caller.trust_tier, caller.caller_rva,
                                      (uint64_t)desired_access, name, name_len);
    SvVerifyHookIntegrity(&caller, true);
  } else if (caller.trust_tier >= kSvCallerTrustApp && name_len > 0u) {
    SvHookPublishWithCaller(kSvApiNtOpenSection, kSvApiCatMemory, flags, (int32_t)status, &caller,
                            (uint64_t)desired_access, name, name_len, NULL, 0u, NULL, 0u);
  }

  SvReentrancyLeave(slot);
  return status;
}

// ---------------------------------------------------------------------------
// Thread Context, APC, Resume (Hollowing Checkpoint), Thread Creation, DuplicateObject
// ---------------------------------------------------------------------------

static NTSTATUS NTAPI HookNtSetContextThread(_In_ HANDLE thread_handle,
                                             _In_ const CONTEXT* context) {
  SvNtSetContextThreadFn orig = (SvNtSetContextThreadFn)g_orig_nt_set_context;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(thread_handle, context);
  }
  const void* ret_addr = _ReturnAddress();
  uint32_t pid = 0u;
  uint32_t tid = 0u;
  SvHookQueryPidTidFromThreadHandle(thread_handle, &pid, &tid);
  const NTSTATUS status = orig(thread_handle, context);

  if (pid != 0u && pid != SvGetCurrentProcessId()) {
    RecordHollowSuspectPid(pid);
  }
  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  const uint64_t aux = ((uint64_t)pid << 32) | (uint64_t)tid;
  SvHookPublishWithCaller(kSvApiNtSetContextThread, kSvApiCatProcess, 0u, (int32_t)status, &caller,
                          aux, NULL, 0u, NULL, 0u, NULL, 0u);
  SvReentrancyLeave(slot);
  return status;
}

#if defined(_M_AMD64)
static NTSTATUS NTAPI HookRtlWow64SetThreadContext(_In_ HANDLE thread_handle,
                                                   _In_ const WOW64_CONTEXT* context) {
  SvRtlWow64SetThreadContextFn orig = (SvRtlWow64SetThreadContextFn)g_orig_rtl_wow64_set_context;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(thread_handle, context);
  }
  const void* ret_addr = _ReturnAddress();
  uint32_t pid = 0u;
  uint32_t tid = 0u;
  SvHookQueryPidTidFromThreadHandle(thread_handle, &pid, &tid);
  const NTSTATUS status = orig(thread_handle, context);

  if (pid != 0u && pid != SvGetCurrentProcessId()) {
    RecordHollowSuspectPid(pid);
  }
  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  const uint64_t aux = ((uint64_t)pid << 32) | (uint64_t)tid;
  SvHookPublishWithCaller(kSvApiRtlWow64SetThreadContext, kSvApiCatProcess, 0u, (int32_t)status,
                          &caller, aux, NULL, 0u, NULL, 0u, NULL, 0u);
  SvReentrancyLeave(slot);
  return status;
}
#endif

static NTSTATUS NTAPI HookNtQueueApcThread(_In_ HANDLE thread_handle, _In_ PVOID apc_routine,
                                           _In_opt_ PVOID apc_arg1, _In_opt_ PVOID apc_arg2,
                                           _In_opt_ PVOID apc_arg3) {
  SvNtQueueApcThreadFn orig = (SvNtQueueApcThreadFn)g_orig_nt_queue_apc;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(thread_handle, apc_routine, apc_arg1, apc_arg2, apc_arg3);
  }
  const void* ret_addr = _ReturnAddress();
  uint32_t pid = 0u;
  uint32_t tid = 0u;
  SvHookQueryPidTidFromThreadHandle(thread_handle, &pid, &tid);
  const NTSTATUS status = orig(thread_handle, apc_routine, apc_arg1, apc_arg2, apc_arg3);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  const uint64_t aux = ((uint64_t)pid << 32) | (uint64_t)tid;
  SvHookPublishWithCaller(kSvApiNtQueueApcThread, kSvApiCatProcess, 0u, (int32_t)status, &caller,
                          aux, NULL, 0u, NULL, 0u, NULL, 0u);
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtQueueApcThreadEx(_In_ HANDLE thread_handle,
                                             _In_opt_ HANDLE reserve_handle, _In_ PVOID apc_routine,
                                             _In_opt_ PVOID apc_arg1, _In_opt_ PVOID apc_arg2,
                                             _In_opt_ PVOID apc_arg3) {
  SvNtQueueApcThreadExFn orig = (SvNtQueueApcThreadExFn)g_orig_nt_queue_apc_ex;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(thread_handle, reserve_handle, apc_routine, apc_arg1, apc_arg2, apc_arg3);
  }
  const void* ret_addr = _ReturnAddress();
  uint32_t pid = 0u;
  uint32_t tid = 0u;
  SvHookQueryPidTidFromThreadHandle(thread_handle, &pid, &tid);
  const NTSTATUS status =
      orig(thread_handle, reserve_handle, apc_routine, apc_arg1, apc_arg2, apc_arg3);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  const uint64_t aux = ((uint64_t)pid << 32) | (uint64_t)tid;
  SvHookPublishWithCaller(kSvApiNtQueueApcThreadEx, kSvApiCatProcess, 0u, (int32_t)status, &caller,
                          aux, NULL, 0u, NULL, 0u, NULL, 0u);
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtResumeThread(_In_ HANDLE thread_handle,
                                         _Out_opt_ PULONG previous_suspend_count) {
  SvNtResumeThreadFn orig = (SvNtResumeThreadFn)g_orig_nt_resume_thread;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(thread_handle, previous_suspend_count);
  }

  const void* ret_addr = _ReturnAddress();
  uint32_t target_pid = 0u;
  uint32_t target_tid = 0u;
  SvHookQueryPidTidFromThreadHandle(thread_handle, &target_pid, &target_tid);

  const NTSTATUS status = orig(thread_handle, previous_suspend_count);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  const uint64_t aux = ((uint64_t)target_pid << 32) | (uint64_t)target_tid;
  SvHookPublishWithCaller(kSvApiNtResumeThread, kSvApiCatProcess, 0u, (int32_t)status, &caller, aux,
                          NULL, 0u, NULL, 0u, NULL, 0u);

  if (NT_SUCCESS(status) && IsHollowSuspectPid(target_pid)) {
    (void)SvRingPublishSecuritySignal(kSvSignalProcessHollowing, kSvSeverityCritical, 95u,
                                      caller.trust_tier, caller.caller_rva, aux,
                                      "NtResumeThread on remotely modified/hollowed process", 52u);
  }

  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtCreateThreadEx(_Out_ PHANDLE thread_handle,
                                           _In_ ACCESS_MASK desired_access,
                                           _In_opt_ POBJECT_ATTRIBUTES object_attributes,
                                           _In_ HANDLE process_handle, _In_ PVOID start_routine,
                                           _In_opt_ PVOID argument, _In_ ULONG create_flags,
                                           _In_ SIZE_T zero_bits, _In_ SIZE_T stack_size,
                                           _In_ SIZE_T max_stack_size,
                                           _In_opt_ PVOID attribute_list) {
  SvNtCreateThreadExFn orig = (SvNtCreateThreadExFn)g_orig_nt_create_thread_ex;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(thread_handle, desired_access, object_attributes, process_handle, start_routine,
                argument, create_flags, zero_bits, stack_size, max_stack_size, attribute_list);
  }
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status =
      orig(thread_handle, desired_access, object_attributes, process_handle, start_routine,
           argument, create_flags, zero_bits, stack_size, max_stack_size, attribute_list);

  const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process_handle);
  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if ((target_pid != 0u && target_pid != SvGetCurrentProcessId()) ||
      caller.trust_tier >= kSvCallerTrustApp) {
    const uint64_t aux = ((uint64_t)target_pid << 32) | (uint64_t)create_flags;
    SvHookPublishWithCaller(kSvApiNtCreateThreadEx, kSvApiCatProcess, 0u, (int32_t)status, &caller,
                            aux, NULL, 0u, NULL, 0u, NULL, 0u);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtSuspendThread(_In_ HANDLE thread_handle,
                                          _Out_opt_ PULONG previous_suspend_count) {
  SvNtSuspendThreadFn orig = (SvNtSuspendThreadFn)g_orig_nt_suspend_thread;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(thread_handle, previous_suspend_count);
  }
  const void* ret_addr = _ReturnAddress();
  uint32_t pid = 0u;
  uint32_t tid = 0u;
  SvHookQueryPidTidFromThreadHandle(thread_handle, &pid, &tid);
  const NTSTATUS status = orig(thread_handle, previous_suspend_count);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if (caller.trust_tier >= kSvCallerTrustApp || (pid != 0u && pid != SvGetCurrentProcessId())) {
    const uint64_t aux = ((uint64_t)pid << 32) | (uint64_t)tid;
    SvHookPublishWithCaller(kSvApiNtSuspendThread, kSvApiCatProcess, 0u, (int32_t)status, &caller,
                            aux, NULL, 0u, NULL, 0u, NULL, 0u);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtDuplicateObject(_In_ HANDLE src_process, _In_ HANDLE src_handle,
                                            _In_opt_ HANDLE dst_process,
                                            _Out_opt_ PHANDLE dst_handle,
                                            _In_ ACCESS_MASK desired_access,
                                            _In_ ULONG handle_attributes, _In_ ULONG options) {
  SvNtDuplicateObjectFn orig = (SvNtDuplicateObjectFn)g_orig_nt_duplicate_object;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(src_process, src_handle, dst_process, dst_handle, desired_access, handle_attributes,
                options);
  }
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status = orig(src_process, src_handle, dst_process, dst_handle, desired_access,
                               handle_attributes, options);

  const bool cross_proc = (src_process != SV_NT_CURRENT_PROCESS) ||
                          (dst_process != NULL && dst_process != SV_NT_CURRENT_PROCESS);
  if (cross_proc) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiNtDuplicateObject, kSvApiCatProcess, 0u, (int32_t)status, &caller,
                            (uint64_t)desired_access, NULL, 0u, NULL, 0u, NULL, 0u);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtAdjustPrivilegesToken(_In_ HANDLE token_handle,
                                                  _In_ BOOLEAN disable_all,
                                                  _In_opt_ PTOKEN_PRIVILEGES new_state,
                                                  _In_ ULONG buffer_length,
                                                  _Out_opt_ PTOKEN_PRIVILEGES prev_state,
                                                  _Out_opt_ PULONG return_length) {
  SvNtAdjustPrivilegesTokenFn orig = (SvNtAdjustPrivilegesTokenFn)g_orig_nt_adjust_privileges;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(token_handle, disable_all, new_state, buffer_length, prev_state, return_length);
  }
  const void* ret_addr = _ReturnAddress();
  uint32_t priv_count = 0u;
  uint32_t first_luid = 0u;
  if (new_state != NULL) {
    TOKEN_PRIVILEGES tp = {0};
    if (SvSafeCopyBytes(&tp, new_state, sizeof(tp))) {
      priv_count = tp.PrivilegeCount;
      if (priv_count > 0u) {
        first_luid = tp.Privileges[0].Luid.LowPart;
      }
    }
  }
  const NTSTATUS status =
      orig(token_handle, disable_all, new_state, buffer_length, prev_state, return_length);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  const uint64_t aux = ((uint64_t)priv_count << 32) | (uint64_t)first_luid;
  SvHookPublishWithCaller(kSvApiNtAdjustPrivilegesToken, kSvApiCatProcess, 0u, (int32_t)status,
                          &caller, aux, NULL, 0u, NULL, 0u, NULL, 0u);
  SvReentrancyLeave(slot);
  return status;
}

// ---------------------------------------------------------------------------
// Threadpool Injection Hooks: TpAllocWork, TpPostWork, TpAllocTimer, TpAllocWait
// ---------------------------------------------------------------------------

static NTSTATUS NTAPI HookTpAllocWork(_Out_ PVOID* work_return, _In_ PVOID callback,
                                      _Inout_opt_ PVOID context, _In_opt_ PVOID environ) {
  SvTpAllocWorkFn orig = (SvTpAllocWorkFn)g_orig_tp_alloc_work;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(work_return, callback, context, environ);
  }
  const void* ret_addr = _ReturnAddress();
  SvReentrancyLeave(slot);

  const NTSTATUS status = orig(work_return, callback, context, environ);

  if (SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvHookPublishWithCaller(kSvApiTpAllocWork, kSvApiCatProcess, 0u, (int32_t)status, &caller,
                              (uint64_t)(uintptr_t)callback, NULL, 0u, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return status;
}

static VOID NTAPI HookTpPostWork(_Inout_ PVOID work) {
  SvTpPostWorkFn orig = (SvTpPostWorkFn)g_orig_tp_post_work;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    orig(work);
    return;
  }
  const void* ret_addr = _ReturnAddress();
  SvReentrancyLeave(slot);

  orig(work);

  if (SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvHookPublishWithCaller(kSvApiTpPostWork, kSvApiCatProcess, 0u, 0, &caller,
                              (uint64_t)(uintptr_t)work, NULL, 0u, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
}

static NTSTATUS NTAPI HookTpAllocTimer(_Out_ PVOID* timer_return, _In_ PVOID callback,
                                       _Inout_opt_ PVOID context, _In_opt_ PVOID environ) {
  SvTpAllocTimerFn orig = (SvTpAllocTimerFn)g_orig_tp_alloc_timer;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(timer_return, callback, context, environ);
  }
  const void* ret_addr = _ReturnAddress();
  SvReentrancyLeave(slot);

  const NTSTATUS status = orig(timer_return, callback, context, environ);

  if (SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvHookPublishWithCaller(kSvApiTpAllocTimer, kSvApiCatProcess, 0u, (int32_t)status, &caller,
                              (uint64_t)(uintptr_t)callback, NULL, 0u, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return status;
}

static NTSTATUS NTAPI HookTpAllocWait(_Out_ PVOID* wait_return, _In_ PVOID callback,
                                      _Inout_opt_ PVOID context, _In_opt_ PVOID environ) {
  SvTpAllocWaitFn orig = (SvTpAllocWaitFn)g_orig_tp_alloc_wait;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(wait_return, callback, context, environ);
  }
  const void* ret_addr = _ReturnAddress();
  SvReentrancyLeave(slot);

  const NTSTATUS status = orig(wait_return, callback, context, environ);

  if (SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvHookPublishWithCaller(kSvApiTpAllocWait, kSvApiCatProcess, 0u, (int32_t)status, &caller,
                              (uint64_t)(uintptr_t)callback, NULL, 0u, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return status;
}

// ---------------------------------------------------------------------------
// kernelbase / kernel32 Process & Memory Wrappers (Release Guard Around Orig!)
// ---------------------------------------------------------------------------

// Logging-only — B2 contract forbids double-injecting here (NtCreateUserProcess owns handoff).
static BOOL WINAPI HookCreateProcessInternalW(
    _In_opt_ HANDLE token, _In_opt_ LPCWSTR app_name, _Inout_opt_ LPWSTR cmd_line,
    _In_opt_ LPSECURITY_ATTRIBUTES proc_attrs, _In_opt_ LPSECURITY_ATTRIBUTES thread_attrs,
    _In_ BOOL inherit_handles, _In_ DWORD creation_flags, _In_opt_ LPVOID env,
    _In_opt_ LPCWSTR current_dir, _In_ LPSTARTUPINFOW startup_info,
    _Out_ LPPROCESS_INFORMATION proc_info, _In_opt_ PHANDLE new_token) {
  SvCreateProcessInternalWFn orig = (SvCreateProcessInternalWFn)g_orig_create_process_internal_w;
  const void* ret_addr = _ReturnAddress();

  char app_utf8[192] = {0};
  char cmd_utf8[256] = {0};
  uint16_t app_len = 0u;
  uint16_t cmd_len = 0u;
  uint16_t flags = 0u;

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    app_len = SvHookReadWideToUtf8((const uint16_t*)app_name, app_utf8, sizeof(app_utf8), &flags);
    cmd_len = SvHookReadWideToUtf8((const uint16_t*)cmd_line, cmd_utf8, sizeof(cmd_utf8), &flags);
    SvReentrancyLeave(slot);
  }

  // Call original WITHOUT holding reentrancy so ntdll!NtCreateUserProcess performs B2 handoff!
  const BOOL ok = orig(token, app_name, cmd_line, proc_attrs, thread_attrs, inherit_handles,
                       creation_flags, env, current_dir, startup_info, proc_info, new_token);

  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    uint32_t child_pid = 0u;
    if (ok && proc_info != NULL) {
      PROCESS_INFORMATION pi = {0};
      if (SvSafeCopyBytes(&pi, proc_info, sizeof(pi))) {
        child_pid = pi.dwProcessId;
      }
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const uint64_t aux = ((uint64_t)child_pid << 32) | (uint64_t)creation_flags;
    SvHookPublishWithCaller(kSvApiCreateProcessInternalW, kSvApiCatProcess, flags, ok ? 1 : 0,
                            &caller, aux, app_utf8, app_len, cmd_utf8, cmd_len, NULL, 0u);
    SvReentrancyLeave(slot);
  }

  return ok;
}

static BOOL WINAPI HookWriteProcessMemory(_In_ HANDLE process, _In_ LPVOID base_address,
                                          _In_ LPCVOID buffer, _In_ SIZE_T size,
                                          _Out_opt_ SIZE_T* written) {
  SvWriteProcessMemoryFn orig = (SvWriteProcessMemoryFn)g_orig_write_process_memory;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(process, base_address, buffer, size, written);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const uint64_t aux = ((uint64_t)target_pid << 32) | (uint64_t)(size & 0xFFFFFFFFu);
    SvHookPublishWithCaller(kSvApiWriteProcessMemory, kSvApiCatMemory, 0u, ok ? 1 : 0, &caller, aux,
                            NULL, 0u, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static LPVOID WINAPI HookVirtualAllocEx(_In_ HANDLE process, _In_opt_ LPVOID address,
                                        _In_ SIZE_T size, _In_ DWORD alloc_type,
                                        _In_ DWORD protect) {
  SvVirtualAllocExFn orig = (SvVirtualAllocExFn)g_orig_virtual_alloc_ex;
  const void* ret_addr = _ReturnAddress();
  LPVOID res = orig(process, address, size, alloc_type, protect);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process);
    if (target_pid != SvGetCurrentProcessId() || IsExecProtection(protect)) {
      SvCallerInfo caller = {0};
      SvClassifyCallerAddress(ret_addr, &caller);
      const uint64_t aux = ((uint64_t)target_pid << 32) | (uint64_t)protect;
      SvHookPublishWithCaller(kSvApiVirtualAllocEx, kSvApiCatMemory, 0u, (res != NULL) ? 1 : 0,
                              &caller, aux, NULL, 0u, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return res;
}

static HANDLE WINAPI HookCreateRemoteThread(_In_ HANDLE process,
                                            _In_opt_ LPSECURITY_ATTRIBUTES thread_attrs,
                                            _In_ SIZE_T stack_size,
                                            _In_ LPTHREAD_START_ROUTINE start_addr,
                                            _In_opt_ LPVOID parameter, _In_ DWORD creation_flags,
                                            _Out_opt_ LPDWORD thread_id) {
  SvCreateRemoteThreadFn orig = (SvCreateRemoteThreadFn)g_orig_create_remote_thread;
  const void* ret_addr = _ReturnAddress();
  HANDLE h =
      orig(process, thread_attrs, stack_size, start_addr, parameter, creation_flags, thread_id);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const uint64_t aux = ((uint64_t)target_pid << 32) | (uint64_t)creation_flags;
    SvHookPublishWithCaller(kSvApiCreateRemoteThread, kSvApiCatProcess, 0u, (h != NULL) ? 1 : 0,
                            &caller, aux, NULL, 0u, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return h;
}

static HANDLE WINAPI HookCreateRemoteThreadEx(
    _In_ HANDLE process, _In_opt_ LPSECURITY_ATTRIBUTES thread_attrs, _In_ SIZE_T stack_size,
    _In_ LPTHREAD_START_ROUTINE start_addr, _In_opt_ LPVOID parameter, _In_ DWORD creation_flags,
    _In_opt_ LPPROC_THREAD_ATTRIBUTE_LIST attr_list, _Out_opt_ LPDWORD thread_id) {
  SvCreateRemoteThreadExFn orig = (SvCreateRemoteThreadExFn)g_orig_create_remote_thread_ex;
  const void* ret_addr = _ReturnAddress();
  HANDLE h = orig(process, thread_attrs, stack_size, start_addr, parameter, creation_flags,
                  attr_list, thread_id);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const uint64_t aux = ((uint64_t)target_pid << 32) | (uint64_t)creation_flags;
    SvHookPublishWithCaller(kSvApiCreateRemoteThreadEx, kSvApiCatProcess, 0u, (h != NULL) ? 1 : 0,
                            &caller, aux, NULL, 0u, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return h;
}

static HANDLE WINAPI HookCreateToolhelp32Snapshot(_In_ DWORD flags, _In_ DWORD pid) {
  SvCreateToolhelp32SnapshotFn orig = (SvCreateToolhelp32SnapshotFn)g_orig_create_toolhelp32;
  const void* ret_addr = _ReturnAddress();
  HANDLE h = orig(flags, pid);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const uint64_t aux = ((uint64_t)flags << 32) | (uint64_t)pid;
    SvHookPublishWithCaller(kSvApiCreateToolhelp32Snapshot, kSvApiCatProcess, 0u,
                            (h != INVALID_HANDLE_VALUE) ? 1 : 0, &caller, aux, NULL, 0u, NULL, 0u,
                            NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return h;
}

static BOOL WINAPI HookOpenProcessToken(_In_ HANDLE process_handle, _In_ DWORD desired_access,
                                        _Out_ PHANDLE token_handle) {
  SvOpenProcessTokenFn orig = (SvOpenProcessTokenFn)g_orig_open_process_token;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(process_handle, desired_access, token_handle);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process_handle);
      const uint64_t aux = ((uint64_t)target_pid << 32) | (uint64_t)desired_access;
      SvHookPublishWithCaller(kSvApiOpenProcessToken, kSvApiCatProcess, 0u, ok ? 1 : 0, &caller,
                              aux, NULL, 0u, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookLookupPrivilegeValueW(_In_opt_ LPCWSTR system_name, _In_ LPCWSTR name,
                                             _Out_ PLUID luid) {
  SvLookupPrivilegeValueWFn orig = (SvLookupPrivilegeValueWFn)g_orig_lookup_privilege_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(system_name, name, luid);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char priv_utf8[96] = {0};
    uint16_t flags = 0u;
    const uint16_t priv_len =
        SvHookReadWideToUtf8((const uint16_t*)name, priv_utf8, sizeof(priv_utf8), &flags);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp || priv_len > 0u) {
      SvHookPublishWithCaller(kSvApiLookupPrivilegeValueW, kSvApiCatProcess, flags, ok ? 1 : 0,
                              &caller, 0u, priv_utf8, priv_len, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

// ---------------------------------------------------------------------------
// Catalog Registration Tables
// ---------------------------------------------------------------------------

static const SvHookSpec kSvProcessNtdllSpecs[] = {
    {"NtResumeThread", "ntdll!NtResumeThread", (void*)HookNtResumeThread, &g_orig_nt_resume_thread,
     false},
    {"NtCreateUserProcess", "ntdll!NtCreateUserProcess", (void*)HookNtCreateUserProcess,
     &g_orig_nt_create_user_process, false},
    {"NtOpenProcess", "ntdll!NtOpenProcess", (void*)HookNtOpenProcess, &g_orig_nt_open_process,
     false},
    {"NtTerminateProcess", "ntdll!NtTerminateProcess", (void*)HookNtTerminateProcess,
     &g_orig_nt_terminate_process, false},
    {"NtAllocateVirtualMemory", "ntdll!NtAllocateVirtualMemory", (void*)HookNtAllocateVirtualMemory,
     &g_orig_nt_alloc_vm, false},
    {"NtAllocateVirtualMemoryEx", "ntdll!NtAllocateVirtualMemoryEx",
     (void*)HookNtAllocateVirtualMemoryEx, &g_orig_nt_alloc_vm_ex, false},
    {"NtWriteVirtualMemory", "ntdll!NtWriteVirtualMemory", (void*)HookNtWriteVirtualMemory,
     &g_orig_nt_write_vm, false},
    {"NtReadVirtualMemory", "ntdll!NtReadVirtualMemory", (void*)HookNtReadVirtualMemory,
     &g_orig_nt_read_vm, false},
    {"NtMapViewOfSection", "ntdll!NtMapViewOfSection", (void*)HookNtMapViewOfSection,
     &g_orig_nt_map_view, false},
    {"NtUnmapViewOfSection", "ntdll!NtUnmapViewOfSection", (void*)HookNtUnmapViewOfSection,
     &g_orig_nt_unmap_view, false},
    {"NtCreateSection", "ntdll!NtCreateSection", (void*)HookNtCreateSection,
     &g_orig_nt_create_section, false},
    {"NtOpenSection", "ntdll!NtOpenSection", (void*)HookNtOpenSection, &g_orig_nt_open_section,
     false},
    {"NtSetContextThread", "ntdll!NtSetContextThread", (void*)HookNtSetContextThread,
     &g_orig_nt_set_context, false},
#if defined(_M_AMD64)
    {"RtlWow64SetThreadContext", "ntdll!RtlWow64SetThreadContext",
     (void*)HookRtlWow64SetThreadContext, &g_orig_rtl_wow64_set_context, false},
#endif
    {"NtQueueApcThread", "ntdll!NtQueueApcThread", (void*)HookNtQueueApcThread,
     &g_orig_nt_queue_apc, false},
    {"NtQueueApcThreadEx", "ntdll!NtQueueApcThreadEx", (void*)HookNtQueueApcThreadEx,
     &g_orig_nt_queue_apc_ex, false},
    {"NtCreateThreadEx", "ntdll!NtCreateThreadEx", (void*)HookNtCreateThreadEx,
     &g_orig_nt_create_thread_ex, false},
    {"NtSuspendThread", "ntdll!NtSuspendThread", (void*)HookNtSuspendThread,
     &g_orig_nt_suspend_thread, false},
    {"NtDuplicateObject", "ntdll!NtDuplicateObject", (void*)HookNtDuplicateObject,
     &g_orig_nt_duplicate_object, false},
    {"NtAdjustPrivilegesToken", "ntdll!NtAdjustPrivilegesToken", (void*)HookNtAdjustPrivilegesToken,
     &g_orig_nt_adjust_privileges, false},
    {"TpAllocWork", "ntdll!TpAllocWork", (void*)HookTpAllocWork, &g_orig_tp_alloc_work, false},
    {"TpPostWork", "ntdll!TpPostWork", (void*)HookTpPostWork, &g_orig_tp_post_work, false},
    {"TpAllocTimer", "ntdll!TpAllocTimer", (void*)HookTpAllocTimer, &g_orig_tp_alloc_timer, false},
    {"TpAllocWait", "ntdll!TpAllocWait", (void*)HookTpAllocWait, &g_orig_tp_alloc_wait, false},
    // Deferred LAST so all earlier patches run with NtProtectVirtualMemory unhooked!
    {"NtProtectVirtualMemory", "ntdll!NtProtectVirtualMemory", (void*)HookNtProtectVirtualMemory,
     &g_orig_nt_protect_vm, true},
};

static const SvHookSpec kSvProcessKernelSpecs[] = {
    {"CreateProcessInternalW", "kernelbase!CreateProcessInternalW",
     (void*)HookCreateProcessInternalW, &g_orig_create_process_internal_w, false},
    {"WriteProcessMemory", "kernelbase!WriteProcessMemory", (void*)HookWriteProcessMemory,
     &g_orig_write_process_memory, false},
    {"VirtualAllocEx", "kernelbase!VirtualAllocEx", (void*)HookVirtualAllocEx,
     &g_orig_virtual_alloc_ex, false},
    {"CreateRemoteThread", "kernelbase!CreateRemoteThread", (void*)HookCreateRemoteThread,
     &g_orig_create_remote_thread, false},
    {"CreateRemoteThreadEx", "kernelbase!CreateRemoteThreadEx", (void*)HookCreateRemoteThreadEx,
     &g_orig_create_remote_thread_ex, false},
    {"CreateToolhelp32Snapshot", "kernel32!CreateToolhelp32Snapshot",
     (void*)HookCreateToolhelp32Snapshot, &g_orig_create_toolhelp32, false},
    {"OpenProcessToken", "kernelbase!OpenProcessToken", (void*)HookOpenProcessToken,
     &g_orig_open_process_token, false},
    {"LookupPrivilegeValueW", "sechost!LookupPrivilegeValueW", (void*)HookLookupPrivilegeValueW,
     &g_orig_lookup_privilege_w, false},
};

_Use_decl_annotations_ void SvHooksProcessGetSpecs(SvModuleId mod_id, const SvHookSpec** out_specs,
                                                   size_t* out_count) {
  *out_specs = NULL;
  *out_count = 0u;
  if (mod_id == kSvModNtdll) {
    *out_specs = kSvProcessNtdllSpecs;
    *out_count = sizeof(kSvProcessNtdllSpecs) / sizeof(kSvProcessNtdllSpecs[0]);
  } else if (mod_id == kSvModKernelBase || mod_id == kSvModKernel32 || mod_id == kSvModSechost ||
             mod_id == kSvModAdvapi32) {
    *out_specs = kSvProcessKernelSpecs;
    *out_count = sizeof(kSvProcessKernelSpecs) / sizeof(kSvProcessKernelSpecs[0]);
  }
}
