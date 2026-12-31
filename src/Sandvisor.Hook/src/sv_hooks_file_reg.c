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
#include "sv_tlv_encoder.h"

// Minimal SHELLEXECUTEINFOW prefix needed to safely inspect lpVerb / lpFile / lpParameters
// without pulling in <shellapi.h>.
typedef struct SvShellExecuteInfoWPrefix {
  DWORD cbSize;
  ULONG fMask;
  HWND hwnd;
  LPCWSTR lpVerb;
  LPCWSTR lpFile;
  LPCWSTR lpParameters;
  LPCWSTR lpDirectory;
  int nShow;
} SvShellExecuteInfoWPrefix;

typedef struct SvCopyFile2ExtParamsPrefix {
  DWORD dw_size;
  DWORD dw_copy_flags;
  BOOL* pf_cancel;
  PVOID progress_routine;
  PVOID callback_context;
} SvCopyFile2ExtParamsPrefix;

_Static_assert(offsetof(SvCopyFile2ExtParamsPrefix, progress_routine) ==
                   (sizeof(void*) == 8u ? 16u : 12u),
               "SvCopyFile2ExtParamsPrefix layout must match COPYFILE2_EXTENDED_PARAMETERS");

enum {
  kSvFsctlLockVolume = 0x00090018u,
  kSvFsctlDismountVolume = 0x00090020u,
  kSvFsctlAllowExtendedDasdIo = 0x00090083u,
  kSvFsctlSetSparse = 0x000900C4u,
  kSvFsctlDeleteUsnJournal = 0x000900F8u,
  kSvFsctlPipeImpersonate = 0x0011001Cu,
};

static bool IsSuspiciousFsctl(_In_ ULONG code) {
  return code == kSvFsctlDeleteUsnJournal || code == kSvFsctlLockVolume ||
         code == kSvFsctlDismountVolume || code == kSvFsctlAllowExtendedDasdIo ||
         code == kSvFsctlSetSparse || code == kSvFsctlPipeImpersonate;
}

__declspec(noinline) static bool IsCallbackUnbackedExec(_In_opt_ const void* addr) {
  if (addr == NULL) {
    return false;
  }
  SvCallerInfo info = {0};
  SvClassifyCallerAddressNoWalk(addr, &info);
  return info.trust_tier == kSvCallerTrustUnbackedExec;
}

static volatile uint32_t g_unbacked_ntdll_open_signaled = 0u;

static bool AsciiEndsWithPathSuffixIgnoreCase(_In_reads_(len) const char* path, _In_ size_t len,
                                              _In_reads_(suffix_len) const char* suffix,
                                              _In_ size_t suffix_len) {
  if (path == NULL || suffix == NULL || len < suffix_len) {
    return false;
  }
  const size_t start = len - suffix_len;
  for (size_t i = 0u; i < suffix_len; ++i) {
    char a = path[start + i];
    const char b = suffix[i];
    if (a == '/') {
      a = '\\';
    }
    if (a >= 'A' && a <= 'Z') {
      a = (char)(a + ('a' - 'A'));
    }
    if (a != b) {
      return false;
    }
  }
  return true;
}

static bool IsDiskNtdllReadPath(_In_reads_(len) const char* path, _In_ size_t len) {
  return AsciiEndsWithPathSuffixIgnoreCase(path, len, "\\system32\\ntdll.dll", 19u) ||
         AsciiEndsWithPathSuffixIgnoreCase(path, len, "\\syswow64\\ntdll.dll", 19u);
}

static bool IsRootDeviceAntiVmProbe(_In_reads_(len) const char* path, _In_ size_t len) {
  return SvAsciiContainsIgnoreCase(path, len, "VBoxGuest", 9u) ||
         SvAsciiContainsIgnoreCase(path, len, "VBoxMiniRdrDN", 13u) ||
         SvAsciiContainsIgnoreCase(path, len, "SbieDrv", 7u) ||
         SvAsciiContainsIgnoreCase(path, len, "\\HGFS", 5u);
}

// ---------------------------------------------------------------------------
// Function Pointer Typedefs & Slots (30 File, Mutant, Registry, Loader, Shell APIs)
// ---------------------------------------------------------------------------

typedef NTSTATUS(NTAPI* SvNtCreateFileFn)(
    _Out_ PHANDLE file_handle, _In_ ACCESS_MASK desired_access,
    _In_ POBJECT_ATTRIBUTES object_attributes, _Out_ PIO_STATUS_BLOCK io_status_block,
    _In_opt_ PLARGE_INTEGER allocation_size, _In_ ULONG file_attributes, _In_ ULONG share_access,
    _In_ ULONG create_disposition, _In_ ULONG create_options,
    _In_reads_bytes_opt_(ea_length) PVOID ea_buffer, _In_ ULONG ea_length);

typedef NTSTATUS(NTAPI* SvNtOpenFileFn)(_Out_ PHANDLE file_handle, _In_ ACCESS_MASK desired_access,
                                        _In_ POBJECT_ATTRIBUTES object_attributes,
                                        _Out_ PIO_STATUS_BLOCK io_status_block,
                                        _In_ ULONG share_access, _In_ ULONG open_options);

typedef NTSTATUS(NTAPI* SvNtSetInformationFileFn)(_In_ HANDLE file_handle,
                                                  _Out_ PIO_STATUS_BLOCK io_status_block,
                                                  _In_ PVOID file_information, _In_ ULONG length,
                                                  _In_ ULONG file_information_class);

typedef NTSTATUS(NTAPI* SvNtDeleteFileFn)(_In_ POBJECT_ATTRIBUTES object_attributes);

typedef NTSTATUS(NTAPI* SvNtDeviceIoControlFileFn)(
    _In_ HANDLE file_handle, _In_opt_ HANDLE event, _In_opt_ PVOID apc_routine,
    _In_opt_ PVOID apc_context, _Out_ PIO_STATUS_BLOCK io_status_block, _In_ ULONG io_control_code,
    _In_opt_ PVOID input_buffer, _In_ ULONG input_buffer_length, _Out_opt_ PVOID output_buffer,
    _In_ ULONG output_buffer_length);

typedef NTSTATUS(NTAPI* SvNtCreateNamedPipeFileFn)(
    _Out_ PHANDLE pipe_handle, _In_ ULONG desired_access, _In_ POBJECT_ATTRIBUTES object_attributes,
    _Out_ PIO_STATUS_BLOCK io_status_block, _In_ ULONG share_access, _In_ ULONG create_disposition,
    _In_ ULONG create_options, _In_ ULONG named_pipe_type, _In_ ULONG read_mode,
    _In_ ULONG completion_mode, _In_ ULONG max_instances, _In_ ULONG inbound_quota,
    _In_ ULONG outbound_quota, _In_opt_ PLARGE_INTEGER default_timeout);

typedef NTSTATUS(NTAPI* SvNtCreateMutantFn)(_Out_ PHANDLE mutant_handle,
                                            _In_ ACCESS_MASK desired_access,
                                            _In_opt_ POBJECT_ATTRIBUTES object_attributes,
                                            _In_ BOOLEAN initial_owner);

typedef NTSTATUS(NTAPI* SvNtOpenMutantFn)(_Out_ PHANDLE mutant_handle,
                                          _In_ ACCESS_MASK desired_access,
                                          _In_ POBJECT_ATTRIBUTES object_attributes);

typedef NTSTATUS(NTAPI* SvNtCreateKeyFn)(_Out_ PHANDLE key_handle, _In_ ACCESS_MASK desired_access,
                                         _In_ POBJECT_ATTRIBUTES object_attributes,
                                         _In_ ULONG title_index, _In_opt_ PUNICODE_STRING class_str,
                                         _In_ ULONG create_options, _Out_opt_ PULONG disposition);

typedef NTSTATUS(NTAPI* SvNtOpenKeyFn)(_Out_ PHANDLE key_handle, _In_ ACCESS_MASK desired_access,
                                       _In_ POBJECT_ATTRIBUTES object_attributes);

typedef NTSTATUS(NTAPI* SvNtOpenKeyExFn)(_Out_ PHANDLE key_handle, _In_ ACCESS_MASK desired_access,
                                         _In_ POBJECT_ATTRIBUTES object_attributes,
                                         _In_ ULONG open_options);

typedef NTSTATUS(NTAPI* SvNtSetValueKeyFn)(_In_ HANDLE key_handle, _In_ PUNICODE_STRING value_name,
                                           _In_ ULONG title_index, _In_ ULONG type,
                                           _In_opt_ PVOID data, _In_ ULONG data_size);

typedef NTSTATUS(NTAPI* SvNtDeleteValueKeyFn)(_In_ HANDLE key_handle,
                                              _In_ PUNICODE_STRING value_name);

typedef NTSTATUS(NTAPI* SvNtDeleteKeyFn)(_In_ HANDLE key_handle);

typedef NTSTATUS(NTAPI* SvRtlDecompressBufferFn)(_In_ USHORT format, _Out_ PUCHAR uncompressed,
                                                 _In_ ULONG uncompressed_size,
                                                 _In_ PUCHAR compressed, _In_ ULONG compressed_size,
                                                 _Out_ PULONG final_size);

typedef NTSTATUS(NTAPI* SvRtlDecompressBufferExFn)(_In_ USHORT format, _Out_ PUCHAR uncompressed,
                                                   _In_ ULONG uncompressed_size,
                                                   _In_ PUCHAR compressed,
                                                   _In_ ULONG compressed_size,
                                                   _Out_ PULONG final_size, _In_ PVOID workspace);

typedef BOOL(WINAPI* SvDeleteFileWFn)(_In_ LPCWSTR file_name);

typedef BOOL(WINAPI* SvMoveFileWithProgressWFn)(_In_ LPCWSTR existing_name,
                                                _In_opt_ LPCWSTR new_name,
                                                _In_opt_ PVOID progress_routine,
                                                _In_opt_ LPVOID data, _In_ DWORD flags);

typedef BOOL(WINAPI* SvCopyFileExWFn)(_In_ LPCWSTR existing_name, _In_ LPCWSTR new_name,
                                      _In_opt_ PVOID progress_routine, _In_opt_ LPVOID data,
                                      _Inout_opt_ LPBOOL cancel, _In_ DWORD copy_flags);

typedef BOOL(WINAPI* SvSetFileAttributesWFn)(_In_ LPCWSTR file_name, _In_ DWORD file_attributes);

typedef BOOL(WINAPI* SvCreatePipeFn)(_Out_ PHANDLE read_pipe, _Out_ PHANDLE write_pipe,
                                     _In_opt_ LPSECURITY_ATTRIBUTES pipe_attrs, _In_ DWORD size);

typedef LSTATUS(WINAPI* SvRegOpenKeyExWFn)(_In_ HKEY key, _In_opt_ LPCWSTR sub_key,
                                           _In_ DWORD options, _In_ REGSAM desired,
                                           _Out_ PHKEY result);

typedef LSTATUS(WINAPI* SvRegSetValueExWFn)(_In_ HKEY key, _In_opt_ LPCWSTR value_name,
                                            _In_ DWORD reserved, _In_ DWORD type,
                                            _In_opt_ const BYTE* data, _In_ DWORD cb_data);

typedef HMODULE(WINAPI* SvLoadLibraryExWFn)(_In_ LPCWSTR lib_file_name, _In_opt_ HANDLE file,
                                            _In_ DWORD flags);

typedef HMODULE(WINAPI* SvGetModuleHandleWFn)(_In_opt_ LPCWSTR module_name);

typedef FARPROC(WINAPI* SvGetProcAddressFn)(_In_ HMODULE module, _In_ LPCSTR proc_name);

typedef BOOL(WINAPI* SvShellExecuteExWFn)(_Inout_ SvShellExecuteInfoWPrefix* exec_info);

typedef HRESULT(WINAPI* SvUrlDownloadToFileWFn)(_In_opt_ PVOID caller, _In_ LPCWSTR url,
                                                _In_opt_ LPCWSTR file_name, _In_ DWORD reserved,
                                                _In_opt_ PVOID callback);

typedef HRESULT(WINAPI* SvUrlDownloadToFileAFn)(_In_opt_ PVOID caller, _In_ LPCSTR url,
                                                _In_opt_ LPCSTR file_name, _In_ DWORD reserved,
                                                _In_opt_ PVOID callback);

typedef BOOL(WINAPI* SvShGetSpecialFolderPathWFn)(_In_opt_ HWND hwnd, _Out_ LPWSTR path,
                                                  _In_ int csidl, _In_ BOOL create);

typedef NTSTATUS(NTAPI* SvNtCreateTransactionFn)(
    _Out_ PHANDLE tx_handle, _In_ ACCESS_MASK desired_access,
    _In_opt_ POBJECT_ATTRIBUTES object_attributes, _In_opt_ LPGUID uow, _In_opt_ HANDLE tm_handle,
    _In_ ULONG create_options, _In_ ULONG isolation_level, _In_ ULONG isolation_flags,
    _In_opt_ PLARGE_INTEGER timeout, _In_opt_ PUNICODE_STRING description);

typedef NTSTATUS(NTAPI* SvNtRollbackTransactionFn)(_In_ HANDLE tx_handle, _In_ BOOLEAN wait);

typedef NTSTATUS(NTAPI* SvNtFsControlFileFn)(
    _In_ HANDLE file_handle, _In_opt_ HANDLE event, _In_opt_ PVOID apc_routine,
    _In_opt_ PVOID apc_context, _Out_ PIO_STATUS_BLOCK io_status_block, _In_ ULONG fs_control_code,
    _In_opt_ PVOID input_buffer, _In_ ULONG input_buffer_length, _Out_opt_ PVOID output_buffer,
    _In_ ULONG output_buffer_length);

typedef HRESULT(WINAPI* SvCopyFile2Fn)(_In_ PCWSTR existing_file, _In_ PCWSTR new_file,
                                       _In_opt_ SvCopyFile2ExtParamsPrefix* extended_params);

typedef DWORD(WINAPI* SvRmStartSessionFn)(_Out_ DWORD* session_handle, _In_ DWORD session_flags,
                                          _Out_ LPWSTR session_key);

typedef DWORD(WINAPI* SvRmRegisterResourcesFn)(_In_ DWORD session_handle, _In_ UINT num_files,
                                               _In_opt_ LPCWSTR* file_names, _In_ UINT num_apps,
                                               _In_opt_ PVOID applications, _In_ UINT num_services,
                                               _In_opt_ LPCWSTR* service_names);

typedef DWORD(WINAPI* SvRmGetListFn)(_In_ DWORD session_handle, _Out_ UINT* proc_info_needed,
                                     _Inout_ UINT* proc_info, _Inout_opt_ PVOID affected_apps,
                                     _Out_ LPDWORD reboot_reasons);

typedef DWORD(WINAPI* SvRmShutdownFn)(_In_ DWORD session_handle, _In_ ULONG action_flags,
                                      _In_opt_ PVOID status_callback);

typedef DWORD(WINAPI* SvRmEndSessionFn)(_In_ DWORD session_handle);

static void* g_orig_nt_create_file = NULL;
static void* g_orig_nt_open_file = NULL;
static void* g_orig_nt_set_info_file = NULL;
static void* g_orig_nt_delete_file = NULL;
static void* g_orig_nt_device_io_ctrl = NULL;
static void* g_orig_nt_create_named_pipe = NULL;
static void* g_orig_nt_create_mutant = NULL;
static void* g_orig_nt_open_mutant = NULL;
static void* g_orig_nt_create_key = NULL;
static void* g_orig_nt_open_key = NULL;
static void* g_orig_nt_open_key_ex = NULL;
static void* g_orig_nt_set_value_key = NULL;
static void* g_orig_nt_delete_value_key = NULL;
static void* g_orig_nt_delete_key = NULL;
static void* g_orig_rtl_decompress = NULL;
static void* g_orig_rtl_decompress_ex = NULL;
static void* g_orig_delete_file_w = NULL;
static void* g_orig_move_file_w = NULL;
static void* g_orig_copy_file_ex_w = NULL;
static void* g_orig_set_file_attrs_w = NULL;
static void* g_orig_create_pipe = NULL;
static void* g_orig_reg_open_key_ex_w = NULL;
static void* g_orig_reg_set_value_ex_w = NULL;
static void* g_orig_load_library_ex_w = NULL;
static void* g_orig_get_module_handle_w = NULL;
static void* g_orig_get_proc_address = NULL;
static void* g_orig_shell_execute_ex_w = NULL;
static void* g_orig_url_download_to_file_w = NULL;
static void* g_orig_url_download_to_file_a = NULL;
static void* g_orig_sh_get_special_folder_w = NULL;
static void* g_orig_nt_create_transaction = NULL;
static void* g_orig_nt_rollback_transaction = NULL;
static void* g_orig_nt_fs_control_file = NULL;
static void* g_orig_copy_file2 = NULL;
static void* g_orig_rm_start_session = NULL;
static void* g_orig_rm_register_resources = NULL;
static void* g_orig_rm_get_list = NULL;
static void* g_orig_rm_shutdown = NULL;
static void* g_orig_rm_end_session = NULL;

// ---------------------------------------------------------------------------
// ntdll File, Pipe, Mutant Hooks
// ---------------------------------------------------------------------------

static NTSTATUS NTAPI HookNtCreateFile(_Out_ PHANDLE file_handle, _In_ ACCESS_MASK desired_access,
                                       _In_ POBJECT_ATTRIBUTES object_attributes,
                                       _Out_ PIO_STATUS_BLOCK io_status_block,
                                       _In_opt_ PLARGE_INTEGER allocation_size,
                                       _In_ ULONG file_attributes, _In_ ULONG share_access,
                                       _In_ ULONG create_disposition, _In_ ULONG create_options,
                                       _In_reads_bytes_opt_(ea_length) PVOID ea_buffer,
                                       _In_ ULONG ea_length) {
  SvNtCreateFileFn orig = (SvNtCreateFileFn)g_orig_nt_create_file;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(
        file_handle, desired_access, object_attributes, io_status_block, allocation_size,
        file_attributes, share_access, create_disposition, create_options, ea_buffer, ea_length);
    return passthrough_status;
  }

  const void* ret_addr = _ReturnAddress();
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  const bool have_path = SvTlvAddObjAttrPath(&tlv, 0u, object_attributes, 180u);
  const char* path_ascii = NULL;
  uint16_t path_ascii_len = 0u;
  if (have_path && tlv.len >= 4u && tlv.buf[0] == 0u && tlv.buf[1] == (uint8_t)kSvTlvUtf8) {
    path_ascii_len = (uint16_t)((uint16_t)tlv.buf[2] | ((uint16_t)tlv.buf[3] << 8));
    if ((size_t)4u + (size_t)path_ascii_len <= (size_t)tlv.len) {
      path_ascii = (const char*)(tlv.buf + 4);
    } else {
      path_ascii_len = 0u;
    }
  }

  uint16_t event_flags = 0u;
  const bool is_root_probe = (path_ascii != NULL && path_ascii_len > 0u) &&
                             IsRootDeviceAntiVmProbe(path_ascii, path_ascii_len);
  if (is_root_probe) {
    event_flags |= (uint16_t)kSvEventFlagRootDeviceProbe;
  }

  const NTSTATUS status =
      orig(file_handle, desired_access, object_attributes, io_status_block, allocation_size,
           file_attributes, share_access, create_disposition, create_options, ea_buffer, ea_length);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);

  const uint64_t aux = ((uint64_t)create_disposition << 32) | (uint64_t)desired_access;
  const bool is_mutating_file_open =
      create_disposition != 1u /* FILE_OPEN */ ||
      (desired_access & (FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE | GENERIC_ALL | DELETE |
                         WRITE_DAC | WRITE_OWNER)) != 0u;
  if (is_root_probe || event_flags != 0u || is_mutating_file_open ||
      caller.trust_tier >= kSvCallerTrustApp) {
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)desired_access);
    (void)SvTlvAddU32(&tlv, 2u, (uint32_t)share_access);
    (void)SvTlvAddU32(&tlv, 3u, (uint32_t)create_disposition);
    if (file_attributes != 0u) {
      (void)SvTlvAddU32(&tlv, 4u, (uint32_t)file_attributes);
    }
    SvHookPublishTlvWithCaller(kSvApiNtCreateFile, kSvApiCatFile, event_flags, (int32_t)status,
                               &caller, aux, &tlv);
  }

  if (is_root_probe) {
    (void)SvRingPublishSecuritySignal(kSvSignalAntiVmRootDevice, kSvSeverityHigh, 85u,
                                      caller.trust_tier, caller.caller_rva, aux, path_ascii,
                                      path_ascii_len);
  }
  if ((desired_access & (FILE_READ_DATA | GENERIC_READ | GENERIC_EXECUTE | GENERIC_ALL |
                         FILE_EXECUTE | MAXIMUM_ALLOWED)) != 0u &&
      caller.trust_tier == kSvCallerTrustUnbackedExec && path_ascii != NULL &&
      path_ascii_len > 0u && IsDiskNtdllReadPath(path_ascii, path_ascii_len) &&
      SvAtomicCompareExchangeU32(&g_unbacked_ntdll_open_signaled, 1u, 0u) == 0u) {
    SvRingIncrementUnhookDetected();
    (void)SvRingPublishSecuritySignal(kSvSignalKnownDllsNtdllOpen, kSvSeverityHigh, 90u,
                                      caller.trust_tier, caller.caller_rva,
                                      (uint64_t)desired_access, path_ascii, path_ascii_len);
  }

  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtOpenFile(_Out_ PHANDLE file_handle, _In_ ACCESS_MASK desired_access,
                                     _In_ POBJECT_ATTRIBUTES object_attributes,
                                     _Out_ PIO_STATUS_BLOCK io_status_block,
                                     _In_ ULONG share_access, _In_ ULONG open_options) {
  SvNtOpenFileFn orig = (SvNtOpenFileFn)g_orig_nt_open_file;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(file_handle, desired_access, object_attributes,
                                                io_status_block, share_access, open_options);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  uint16_t flags = 0u;
  char utf8_path[256] = {0};
  const uint16_t utf8_len =
      SvHookReadObjAttrPath(object_attributes, utf8_path, sizeof(utf8_path), &flags);

  const NTSTATUS status = orig(file_handle, desired_access, object_attributes, io_status_block,
                               share_access, open_options);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  const bool is_root_probe = (utf8_len > 0u) && IsRootDeviceAntiVmProbe(utf8_path, utf8_len);
  if (is_root_probe) {
    flags |= (uint16_t)kSvEventFlagRootDeviceProbe;
  }
  if (is_root_probe || caller.trust_tier >= kSvCallerTrustApp) {
    SvHookPublishWithCaller(kSvApiNtOpenFile, kSvApiCatFile, flags, (int32_t)status, &caller,
                            (uint64_t)desired_access, utf8_path, utf8_len, NULL, 0u, NULL, 0u);
    if (is_root_probe) {
      (void)SvRingPublishSecuritySignal(kSvSignalAntiVmRootDevice, kSvSeverityHigh, 85u,
                                        caller.trust_tier, caller.caller_rva,
                                        (uint64_t)desired_access, utf8_path, utf8_len);
    }
    if ((desired_access & (FILE_READ_DATA | GENERIC_READ | GENERIC_EXECUTE | GENERIC_ALL |
                           FILE_EXECUTE | MAXIMUM_ALLOWED)) != 0u &&
        caller.trust_tier == kSvCallerTrustUnbackedExec && utf8_len > 0u &&
        IsDiskNtdllReadPath(utf8_path, utf8_len) &&
        SvAtomicCompareExchangeU32(&g_unbacked_ntdll_open_signaled, 1u, 0u) == 0u) {
      SvRingIncrementUnhookDetected();
      (void)SvRingPublishSecuritySignal(kSvSignalKnownDllsNtdllOpen, kSvSeverityHigh, 90u,
                                        caller.trust_tier, caller.caller_rva,
                                        (uint64_t)desired_access, utf8_path, utf8_len);
    }
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtSetInformationFile(_In_ HANDLE file_handle,
                                               _Out_ PIO_STATUS_BLOCK io_status_block,
                                               _In_ PVOID file_information, _In_ ULONG length,
                                               _In_ ULONG file_information_class) {
  SvNtSetInformationFileFn orig = (SvNtSetInformationFileFn)g_orig_nt_set_info_file;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(file_handle, io_status_block, file_information, length, file_information_class);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status =
      orig(file_handle, io_status_block, file_information, length, file_information_class);

  // Focus on delete/rename/link classes (10=Rename, 11=Link, 13=Disposition, 64=DispEx, 65=RenEx).
  if (file_information_class == 10u || file_information_class == 11u ||
      file_information_class == 13u || file_information_class == 64u ||
      file_information_class == 65u) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const uint64_t aux = ((uint64_t)file_information_class << 32) | (uint64_t)length;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, file_handle);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)file_information_class);
    (void)SvTlvAddU32(&tlv, 2u, (uint32_t)length);
    SvHookPublishTlvWithCaller(kSvApiNtSetInformationFile, kSvApiCatFile, 0u, (int32_t)status,
                               &caller, aux, &tlv);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtDeleteFile(_In_ POBJECT_ATTRIBUTES object_attributes) {
  SvNtDeleteFileFn orig = (SvNtDeleteFileFn)g_orig_nt_delete_file;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(object_attributes);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  uint16_t flags = 0u;
  char path[256] = {0};
  const uint16_t len = SvHookReadObjAttrPath(object_attributes, path, sizeof(path), &flags);
  const NTSTATUS status = orig(object_attributes);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  SvHookPublishWithCaller(kSvApiNtDeleteFile, kSvApiCatFile, flags, (int32_t)status, &caller, 0u,
                          path, len, NULL, 0u, NULL, 0u);
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtDeviceIoControlFile(
    _In_ HANDLE file_handle, _In_opt_ HANDLE event, _In_opt_ PVOID apc_routine,
    _In_opt_ PVOID apc_context, _Out_ PIO_STATUS_BLOCK io_status_block, _In_ ULONG io_control_code,
    _In_opt_ PVOID input_buffer, _In_ ULONG input_buffer_length, _Out_opt_ PVOID output_buffer,
    _In_ ULONG output_buffer_length) {
  SvNtDeviceIoControlFileFn orig = (SvNtDeviceIoControlFileFn)g_orig_nt_device_io_ctrl;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(file_handle, event, apc_routine, apc_context, io_status_block, io_control_code,
             input_buffer, input_buffer_length, output_buffer, output_buffer_length);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status =
      orig(file_handle, event, apc_routine, apc_context, io_status_block, io_control_code,
           input_buffer, input_buffer_length, output_buffer, output_buffer_length);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if (caller.trust_tier >= kSvCallerTrustApp) {
    const uint64_t aux = ((uint64_t)io_control_code << 32) | (uint64_t)input_buffer_length;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, file_handle);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)io_control_code);
    (void)SvTlvAddU32(&tlv, 2u, (uint32_t)input_buffer_length);
    (void)SvTlvAddU32(&tlv, 3u, (uint32_t)output_buffer_length);
    SvHookPublishTlvWithCaller(kSvApiNtDeviceIoControlFile, kSvApiCatFile, 0u, (int32_t)status,
                               &caller, aux, &tlv);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtCreateNamedPipeFile(
    _Out_ PHANDLE pipe_handle, _In_ ULONG desired_access, _In_ POBJECT_ATTRIBUTES object_attributes,
    _Out_ PIO_STATUS_BLOCK io_status_block, _In_ ULONG share_access, _In_ ULONG create_disposition,
    _In_ ULONG create_options, _In_ ULONG named_pipe_type, _In_ ULONG read_mode,
    _In_ ULONG completion_mode, _In_ ULONG max_instances, _In_ ULONG inbound_quota,
    _In_ ULONG outbound_quota, _In_opt_ PLARGE_INTEGER default_timeout) {
  SvNtCreateNamedPipeFileFn orig = (SvNtCreateNamedPipeFileFn)g_orig_nt_create_named_pipe;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(pipe_handle, desired_access, object_attributes, io_status_block, share_access,
             create_disposition, create_options, named_pipe_type, read_mode, completion_mode,
             max_instances, inbound_quota, outbound_quota, default_timeout);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  uint16_t flags = 0u;
  char path[256] = {0};
  const uint16_t len = SvHookReadObjAttrPath(object_attributes, path, sizeof(path), &flags);

  const NTSTATUS status =
      orig(pipe_handle, desired_access, object_attributes, io_status_block, share_access,
           create_disposition, create_options, named_pipe_type, read_mode, completion_mode,
           max_instances, inbound_quota, outbound_quota, default_timeout);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  SvHookPublishWithCaller(kSvApiNtCreateNamedPipeFile, kSvApiCatFile, flags, (int32_t)status,
                          &caller, (uint64_t)desired_access, path, len, NULL, 0u, NULL, 0u);
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtCreateMutant(_Out_ PHANDLE mutant_handle,
                                         _In_ ACCESS_MASK desired_access,
                                         _In_opt_ POBJECT_ATTRIBUTES object_attributes,
                                         _In_ BOOLEAN initial_owner) {
  SvNtCreateMutantFn orig = (SvNtCreateMutantFn)g_orig_nt_create_mutant;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(mutant_handle, desired_access, object_attributes, initial_owner);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  uint16_t flags = 0u;
  char name[192] = {0};
  const uint16_t len = SvHookReadObjAttrPath(object_attributes, name, sizeof(name), &flags);
  const NTSTATUS status = orig(mutant_handle, desired_access, object_attributes, initial_owner);

  if (len > 0u) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiNtCreateMutant, kSvApiCatFile, flags, (int32_t)status, &caller,
                            (uint64_t)initial_owner, name, len, NULL, 0u, NULL, 0u);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtOpenMutant(_Out_ PHANDLE mutant_handle, _In_ ACCESS_MASK desired_access,
                                       _In_ POBJECT_ATTRIBUTES object_attributes) {
  SvNtOpenMutantFn orig = (SvNtOpenMutantFn)g_orig_nt_open_mutant;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(mutant_handle, desired_access, object_attributes);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  uint16_t flags = 0u;
  char name[192] = {0};
  const uint16_t len = SvHookReadObjAttrPath(object_attributes, name, sizeof(name), &flags);
  const NTSTATUS status = orig(mutant_handle, desired_access, object_attributes);

  if (len > 0u) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiNtOpenMutant, kSvApiCatFile, flags, (int32_t)status, &caller,
                            (uint64_t)desired_access, name, len, NULL, 0u, NULL, 0u);
  }
  SvReentrancyLeave(slot);
  return status;
}

// ---------------------------------------------------------------------------
// ntdll Registry & Decompression Hooks
// ---------------------------------------------------------------------------

static NTSTATUS NTAPI HookNtCreateKey(_Out_ PHANDLE key_handle, _In_ ACCESS_MASK desired_access,
                                      _In_ POBJECT_ATTRIBUTES object_attributes,
                                      _In_ ULONG title_index, _In_opt_ PUNICODE_STRING class_str,
                                      _In_ ULONG create_options, _Out_opt_ PULONG disposition) {
  SvNtCreateKeyFn orig = (SvNtCreateKeyFn)g_orig_nt_create_key;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(key_handle, desired_access, object_attributes, title_index, class_str, create_options,
             disposition);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  uint16_t flags = 0u;
  char key_path[256] = {0};
  const uint16_t len = SvHookReadObjAttrPath(object_attributes, key_path, sizeof(key_path), &flags);
  const NTSTATUS status = orig(key_handle, desired_access, object_attributes, title_index,
                               class_str, create_options, disposition);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  SvHookPublishWithCaller(kSvApiNtCreateKey, kSvApiCatRegistry, flags, (int32_t)status, &caller,
                          (uint64_t)desired_access, key_path, len, NULL, 0u, NULL, 0u);
  SvReentrancyLeave(slot);
  return status;
}

// Whether the key is named like the event tracing sessions of the event log. The caller has the list
// of sessions open already, so the name starts with this.
static bool IsEventLogSessionName(_In_opt_ const OBJECT_ATTRIBUTES* object_attributes) {
  static const char kPrefix[] = "EventLog-";
  enum { kPrefixChars = sizeof(kPrefix) - 1u };
  OBJECT_ATTRIBUTES attributes = {0};
  UNICODE_STRING name = {0};
  uint16_t start[kPrefixChars] = {0};
  return object_attributes != NULL &&
         SvSafeCopyBytes(&attributes, object_attributes, sizeof(attributes)) &&
         attributes.ObjectName != NULL &&
         SvSafeCopyBytes(&name, attributes.ObjectName, sizeof(name)) && name.Buffer != NULL &&
         name.Length >= sizeof(start) && SvSafeCopyBytes(start, name.Buffer, sizeof(start)) &&
         SvWideStartsWithAsciiIgnoreCase(start, kPrefixChars, kPrefix, kPrefixChars);
}

// Windows DLLs read the registry all the time, and nothing follows from it. The reads of the
// program itself are needed, also when the program is a part of Windows, like reg.exe: only they
// tell the guest that an open of the agent's key, which the kernel reports without the access, was
// harmless. The same goes for the sessions of the event log, which a Windows DLL reads when
// wevtutil.exe removes an event source.
static bool IsKeyOpenPublished(_In_ const SvCallerInfo* caller, _In_ ACCESS_MASK desired_access,
                               _In_opt_ const OBJECT_ATTRIBUTES* object_attributes) {
  return (desired_access & (KEY_SET_VALUE | KEY_CREATE_SUB_KEY)) != 0u ||
         caller->trust_tier >= kSvCallerTrustApp ||
         caller->module_base == (uintptr_t)SvGetMainImageBase() ||
         IsEventLogSessionName(object_attributes);
}

static NTSTATUS NTAPI HookNtOpenKey(_Out_ PHANDLE key_handle, _In_ ACCESS_MASK desired_access,
                                    _In_ POBJECT_ATTRIBUTES object_attributes) {
  SvNtOpenKeyFn orig = (SvNtOpenKeyFn)g_orig_nt_open_key;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(key_handle, desired_access, object_attributes);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status = orig(key_handle, desired_access, object_attributes);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if (IsKeyOpenPublished(&caller, desired_access, object_attributes)) {
    uint16_t flags = 0u;
    char key_path[256] = {0};
    const uint16_t len =
        SvHookReadObjAttrPath(object_attributes, key_path, sizeof(key_path), &flags);
    SvHookPublishWithCaller(kSvApiNtOpenKey, kSvApiCatRegistry, flags, (int32_t)status, &caller,
                            (uint64_t)desired_access, key_path, len, NULL, 0u, NULL, 0u);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtOpenKeyEx(_Out_ PHANDLE key_handle, _In_ ACCESS_MASK desired_access,
                                      _In_ POBJECT_ATTRIBUTES object_attributes,
                                      _In_ ULONG open_options) {
  SvNtOpenKeyExFn orig = (SvNtOpenKeyExFn)g_orig_nt_open_key_ex;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(key_handle, desired_access, object_attributes, open_options);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status = orig(key_handle, desired_access, object_attributes, open_options);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if (IsKeyOpenPublished(&caller, desired_access, object_attributes)) {
    uint16_t flags = 0u;
    char key_path[256] = {0};
    const uint16_t len =
        SvHookReadObjAttrPath(object_attributes, key_path, sizeof(key_path), &flags);
    SvHookPublishWithCaller(kSvApiNtOpenKeyEx, kSvApiCatRegistry, flags, (int32_t)status, &caller,
                            (uint64_t)desired_access, key_path, len, NULL, 0u, NULL, 0u);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtSetValueKey(_In_ HANDLE key_handle, _In_ PUNICODE_STRING value_name,
                                        _In_ ULONG title_index, _In_ ULONG type,
                                        _In_opt_ PVOID data, _In_ ULONG data_size) {
  SvNtSetValueKeyFn orig = (SvNtSetValueKeyFn)g_orig_nt_set_value_key;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(key_handle, value_name, title_index, type, data, data_size);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  uint16_t flags = 0u;
  char name_utf8[160] = {0};
  char val_preview[160] = {0};
  const uint16_t name_len = SvHookReadUsToUtf8(value_name, name_utf8, sizeof(name_utf8), &flags);
  uint16_t val_len = 0u;
  if (data != NULL && data_size > 0u) {
    if (type == REG_SZ || type == REG_EXPAND_SZ) {
      val_len = SvHookReadWideToUtf8((const uint16_t*)data, val_preview, sizeof(val_preview), NULL);
    } else {
      val_len = SvHookReadBufferPreview(data, data_size, val_preview, sizeof(val_preview));
    }
  }
  const NTSTATUS status = orig(key_handle, value_name, title_index, type, data, data_size);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  const uint64_t aux = ((uint64_t)type << 32) | (uint64_t)data_size;
  SvHookPublishWithCaller(kSvApiNtSetValueKey, kSvApiCatRegistry, flags, (int32_t)status, &caller,
                          aux, name_utf8, name_len, val_preview, val_len, NULL, 0u);
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtDeleteValueKey(_In_ HANDLE key_handle,
                                           _In_ PUNICODE_STRING value_name) {
  SvNtDeleteValueKeyFn orig = (SvNtDeleteValueKeyFn)g_orig_nt_delete_value_key;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(key_handle, value_name);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  uint16_t flags = 0u;
  char name_utf8[160] = {0};
  const uint16_t name_len = SvHookReadUsToUtf8(value_name, name_utf8, sizeof(name_utf8), &flags);
  const NTSTATUS status = orig(key_handle, value_name);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  SvHookPublishWithCaller(kSvApiNtDeleteValueKey, kSvApiCatRegistry, flags, (int32_t)status,
                          &caller, 0u, name_utf8, name_len, NULL, 0u, NULL, 0u);
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtDeleteKey(_In_ HANDLE key_handle) {
  SvNtDeleteKeyFn orig = (SvNtDeleteKeyFn)g_orig_nt_delete_key;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(key_handle);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status = orig(key_handle);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddPtr(&tlv, 0u, key_handle);
  SvHookPublishTlvWithCaller(kSvApiNtDeleteKey, kSvApiCatRegistry, 0u, (int32_t)status, &caller,
                             (uint64_t)(uintptr_t)key_handle, &tlv);
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookRtlDecompressBuffer(_In_ USHORT format, _Out_ PUCHAR uncompressed,
                                              _In_ ULONG uncompressed_size, _In_ PUCHAR compressed,
                                              _In_ ULONG compressed_size, _Out_ PULONG final_size) {
  SvRtlDecompressBufferFn orig = (SvRtlDecompressBufferFn)g_orig_rtl_decompress;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(format, uncompressed, uncompressed_size, compressed, compressed_size, final_size);
  }
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status =
      orig(format, uncompressed, uncompressed_size, compressed, compressed_size, final_size);

  uint32_t out_sz = 0u;
  if (final_size != NULL) {
    (void)SvSafeReadU32(final_size, &out_sz);
  }
  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  const uint64_t aux = ((uint64_t)format << 32) | (uint64_t)out_sz;
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddU32(&tlv, 0u, (uint32_t)format);
  (void)SvTlvAddU32(&tlv, 1u, (uint32_t)compressed_size);
  (void)SvTlvAddU32(&tlv, 2u, out_sz);
  if (NT_SUCCESS(status) && uncompressed != NULL && out_sz > 0u) {
    (void)SvTlvAddBytesPreview(&tlv, 3u, uncompressed, out_sz, 128u);
  }
  SvHookPublishTlvWithCaller(kSvApiRtlDecompressBuffer, kSvApiCatScript, 0u, (int32_t)status,
                             &caller, aux, &tlv);
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookRtlDecompressBufferEx(_In_ USHORT format, _Out_ PUCHAR uncompressed,
                                                _In_ ULONG uncompressed_size,
                                                _In_ PUCHAR compressed, _In_ ULONG compressed_size,
                                                _Out_ PULONG final_size, _In_ PVOID workspace) {
  SvRtlDecompressBufferExFn orig = (SvRtlDecompressBufferExFn)g_orig_rtl_decompress_ex;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(format, uncompressed, uncompressed_size, compressed, compressed_size, final_size,
                workspace);
  }
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status = orig(format, uncompressed, uncompressed_size, compressed, compressed_size,
                               final_size, workspace);

  uint32_t out_sz = 0u;
  if (final_size != NULL) {
    (void)SvSafeReadU32(final_size, &out_sz);
  }
  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  const uint64_t aux = ((uint64_t)format << 32) | (uint64_t)out_sz;
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddU32(&tlv, 0u, (uint32_t)format);
  (void)SvTlvAddU32(&tlv, 1u, (uint32_t)compressed_size);
  (void)SvTlvAddU32(&tlv, 2u, out_sz);
  if (NT_SUCCESS(status) && uncompressed != NULL && out_sz > 0u) {
    (void)SvTlvAddBytesPreview(&tlv, 3u, uncompressed, out_sz, 128u);
  }
  SvHookPublishTlvWithCaller(kSvApiRtlDecompressBufferEx, kSvApiCatScript, 0u, (int32_t)status,
                             &caller, aux, &tlv);
  SvReentrancyLeave(slot);
  return status;
}

// ---------------------------------------------------------------------------
// kernelbase / kernel32 / shell32 / urlmon Wrappers (No Guard Held Across Orig!)
// ---------------------------------------------------------------------------

static BOOL WINAPI HookDeleteFileW(_In_ LPCWSTR file_name) {
  SvDeleteFileWFn orig = (SvDeleteFileWFn)g_orig_delete_file_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(file_name);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char path[256] = {0};
    uint16_t flags = 0u;
    const uint16_t len =
        SvHookReadWideToUtf8((const uint16_t*)file_name, path, sizeof(path), &flags);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiDeleteFileW, kSvApiCatFile, flags, ok ? 1 : 0, &caller, 0u, path,
                            len, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookMoveFileWithProgressW(_In_ LPCWSTR existing_name, _In_opt_ LPCWSTR new_name,
                                             _In_opt_ PVOID progress_routine, _In_opt_ LPVOID data,
                                             _In_ DWORD flags) {
  SvMoveFileWithProgressWFn orig = (SvMoveFileWithProgressWFn)g_orig_move_file_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(existing_name, new_name, progress_routine, data, flags);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char src[192] = {0};
    char dst[192] = {0};
    uint16_t ev_flags = 0u;
    const uint16_t slen =
        SvHookReadWideToUtf8((const uint16_t*)existing_name, src, sizeof(src), &ev_flags);
    const uint16_t dlen =
        SvHookReadWideToUtf8((const uint16_t*)new_name, dst, sizeof(dst), &ev_flags);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiMoveFileWithProgressW, kSvApiCatFile, ev_flags, ok ? 1 : 0,
                            &caller, (uint64_t)flags, src, slen, dst, dlen, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookCopyFileExW(_In_ LPCWSTR existing_name, _In_ LPCWSTR new_name,
                                   _In_opt_ PVOID progress_routine, _In_opt_ LPVOID data,
                                   _Inout_opt_ LPBOOL cancel, _In_ DWORD copy_flags) {
  SvCopyFileExWFn orig = (SvCopyFileExWFn)g_orig_copy_file_ex_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(existing_name, new_name, progress_routine, data, cancel, copy_flags);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char src[192] = {0};
    char dst[192] = {0};
    uint16_t ev_flags = 0u;
    const uint16_t slen =
        SvHookReadWideToUtf8((const uint16_t*)existing_name, src, sizeof(src), &ev_flags);
    const uint16_t dlen =
        SvHookReadWideToUtf8((const uint16_t*)new_name, dst, sizeof(dst), &ev_flags);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiCopyFileExW, kSvApiCatFile, ev_flags, ok ? 1 : 0, &caller,
                            (uint64_t)copy_flags, src, slen, dst, dlen, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookSetFileAttributesW(_In_ LPCWSTR file_name, _In_ DWORD file_attributes) {
  SvSetFileAttributesWFn orig = (SvSetFileAttributesWFn)g_orig_set_file_attrs_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(file_name, file_attributes);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char path[224] = {0};
    uint16_t flags = 0u;
    const uint16_t len =
        SvHookReadWideToUtf8((const uint16_t*)file_name, path, sizeof(path), &flags);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiSetFileAttributesW, kSvApiCatFile, flags, ok ? 1 : 0, &caller,
                            (uint64_t)file_attributes, path, len, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookCreatePipe(_Out_ PHANDLE read_pipe, _Out_ PHANDLE write_pipe,
                                  _In_opt_ LPSECURITY_ATTRIBUTES pipe_attrs, _In_ DWORD size) {
  SvCreatePipeFn orig = (SvCreatePipeFn)g_orig_create_pipe;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(read_pipe, write_pipe, pipe_attrs, size);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      HANDLE r_pipe = NULL;
      HANDLE w_pipe = NULL;
      if (ok && read_pipe != NULL) {
        (void)SvSafeReadPtr(read_pipe, &r_pipe);
      }
      if (ok && write_pipe != NULL) {
        (void)SvSafeReadPtr(write_pipe, &w_pipe);
      }
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddU32(&tlv, 0u, (uint32_t)size);
      (void)SvTlvAddPtr(&tlv, 1u, r_pipe);
      (void)SvTlvAddPtr(&tlv, 2u, w_pipe);
      SvHookPublishTlvWithCaller(kSvApiCreatePipe, kSvApiCatFile, 0u, ok ? 1 : 0, &caller,
                                 (uint64_t)size, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static LSTATUS WINAPI HookRegOpenKeyExW(_In_ HKEY key, _In_opt_ LPCWSTR sub_key, _In_ DWORD options,
                                        _In_ REGSAM desired, _Out_ PHKEY result) {
  SvRegOpenKeyExWFn orig = (SvRegOpenKeyExWFn)g_orig_reg_open_key_ex_w;
  const void* ret_addr = _ReturnAddress();
  const LSTATUS st = orig(key, sub_key, options, desired, result);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    // No read by a Windows program here: its call of NtOpenKeyEx tells the same.
    if (caller.trust_tier >= kSvCallerTrustApp ||
        (desired & (KEY_SET_VALUE | KEY_CREATE_SUB_KEY)) != 0u) {
      char sub[224] = {0};
      uint16_t flags = 0u;
      const uint16_t len = SvHookReadWideToUtf8((const uint16_t*)sub_key, sub, sizeof(sub), &flags);
      SvHookPublishWithCaller(kSvApiRegOpenKeyExW, kSvApiCatRegistry, flags, (int32_t)st, &caller,
                              (uint64_t)desired, sub, len, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return st;
}

static LSTATUS WINAPI HookRegSetValueExW(_In_ HKEY key, _In_opt_ LPCWSTR value_name,
                                         _In_ DWORD reserved, _In_ DWORD type,
                                         _In_opt_ const BYTE* data, _In_ DWORD cb_data) {
  SvRegSetValueExWFn orig = (SvRegSetValueExWFn)g_orig_reg_set_value_ex_w;
  const void* ret_addr = _ReturnAddress();
  const LSTATUS st = orig(key, value_name, reserved, type, data, cb_data);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char name[160] = {0};
    char preview[160] = {0};
    uint16_t flags = 0u;
    const uint16_t nlen =
        SvHookReadWideToUtf8((const uint16_t*)value_name, name, sizeof(name), &flags);
    uint16_t plen = 0u;
    if (data != NULL && cb_data > 0u) {
      if (type == REG_SZ || type == REG_EXPAND_SZ) {
        plen = SvHookReadWideToUtf8((const uint16_t*)data, preview, sizeof(preview), NULL);
      } else {
        plen = SvHookReadBufferPreview(data, cb_data, preview, sizeof(preview));
      }
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const uint64_t aux = ((uint64_t)type << 32) | (uint64_t)cb_data;
    SvHookPublishWithCaller(kSvApiRegSetValueExW, kSvApiCatRegistry, flags, (int32_t)st, &caller,
                            aux, name, nlen, preview, plen, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return st;
}

static HMODULE WINAPI HookLoadLibraryExW(_In_ LPCWSTR lib_file_name, _In_opt_ HANDLE file,
                                         _In_ DWORD flags) {
  SvLoadLibraryExWFn orig = (SvLoadLibraryExWFn)g_orig_load_library_ex_w;
  const void* ret_addr = _ReturnAddress();
  // Call original without holding reentrancy so LdrRegisterDllNotification hooks the new DLL!
  HMODULE mod = orig(lib_file_name, file, flags);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    char path[224] = {0};
    uint16_t ev_flags = 0u;
    const uint16_t len =
        SvHookReadWideToUtf8((const uint16_t*)lib_file_name, path, sizeof(path), &ev_flags);
    if (ev_flags != 0u || caller.trust_tier >= kSvCallerTrustApp) {
      SvHookPublishWithCaller(kSvApiLoadLibraryExW, kSvApiCatMemory, ev_flags,
                              (mod != NULL) ? 1 : 0, &caller, (uint64_t)flags, path, len, NULL, 0u,
                              NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return mod;
}

static HMODULE WINAPI HookGetModuleHandleW(_In_opt_ LPCWSTR module_name) {
  SvGetModuleHandleWFn orig = (SvGetModuleHandleWFn)g_orig_get_module_handle_w;
  const void* ret_addr = _ReturnAddress();
  HMODULE mod = orig(module_name);

  uint32_t slot = 0u;
  if (module_name != NULL && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      char name[160] = {0};
      uint16_t flags = 0u;
      const uint16_t len =
          SvHookReadWideToUtf8((const uint16_t*)module_name, name, sizeof(name), &flags);
      SvHookPublishWithCaller(kSvApiGetModuleHandleW, kSvApiCatMemory, flags, (mod != NULL) ? 1 : 0,
                              &caller, 0u, name, len, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return mod;
}

static FARPROC WINAPI HookGetProcAddress(_In_ HMODULE module, _In_ LPCSTR proc_name) {
  SvGetProcAddressFn orig = (SvGetProcAddressFn)g_orig_get_proc_address;
  const void* ret_addr = _ReturnAddress();
  FARPROC fn = orig(module, proc_name);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      char name[128] = {0};
      uint16_t len = 0u;
      uint16_t flags = 0u;
      const uintptr_t raw = (uintptr_t)proc_name;
      if (raw > 0xFFFFu) {
        len = SvHookReadAnsiToUtf8(proc_name, name, sizeof(name), &flags);
      }
      SvHookPublishWithCaller(kSvApiGetProcAddress, kSvApiCatMemory, flags, (fn != NULL) ? 1 : 0,
                              &caller, (raw <= 0xFFFFu) ? (uint64_t)raw : 0u, name, len, NULL, 0u,
                              NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return fn;
}

static BOOL WINAPI HookShellExecuteExW(_Inout_ SvShellExecuteInfoWPrefix* exec_info) {
  SvShellExecuteExWFn orig = (SvShellExecuteExWFn)g_orig_shell_execute_ex_w;
  const void* ret_addr = _ReturnAddress();

  char file_utf8[192] = {0};
  char params_utf8[192] = {0};
  uint16_t file_len = 0u;
  uint16_t params_len = 0u;
  uint16_t flags = 0u;
  uint32_t slot = 0u;
  if (exec_info != NULL && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvShellExecuteInfoWPrefix info = {0};
    if (SvSafeCopyBytes(&info, exec_info, sizeof(info))) {
      file_len =
          SvHookReadWideToUtf8((const uint16_t*)info.lpFile, file_utf8, sizeof(file_utf8), &flags);
      params_len = SvHookReadWideToUtf8((const uint16_t*)info.lpParameters, params_utf8,
                                        sizeof(params_utf8), &flags);
    }
    SvReentrancyLeave(slot);
  }

  const BOOL ok = orig(exec_info);

  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiShellExecuteExW, kSvApiCatProcess, flags, ok ? 1 : 0, &caller, 0u,
                            file_utf8, file_len, params_utf8, params_len, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static HRESULT WINAPI HookUrlDownloadToFileW(_In_opt_ PVOID caller_unk, _In_ LPCWSTR url,
                                             _In_opt_ LPCWSTR file_name, _In_ DWORD reserved,
                                             _In_opt_ PVOID callback) {
  SvUrlDownloadToFileWFn orig = (SvUrlDownloadToFileWFn)g_orig_url_download_to_file_w;
  const void* ret_addr = _ReturnAddress();
  const HRESULT hr = orig(caller_unk, url, file_name, reserved, callback);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char url_utf8[224] = {0};
    char file_utf8[192] = {0};
    uint16_t flags = 0u;
    const uint16_t ulen =
        SvHookReadWideToUtf8((const uint16_t*)url, url_utf8, sizeof(url_utf8), &flags);
    const uint16_t flen =
        SvHookReadWideToUtf8((const uint16_t*)file_name, file_utf8, sizeof(file_utf8), &flags);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiUrlDownloadToFileW, kSvApiCatNetwork, flags, (int32_t)hr, &caller,
                            0u, url_utf8, ulen, file_utf8, flen, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return hr;
}

static HRESULT WINAPI HookUrlDownloadToFileA(_In_opt_ PVOID caller_unk, _In_ LPCSTR url,
                                             _In_opt_ LPCSTR file_name, _In_ DWORD reserved,
                                             _In_opt_ PVOID callback) {
  SvUrlDownloadToFileAFn orig = (SvUrlDownloadToFileAFn)g_orig_url_download_to_file_a;
  const void* ret_addr = _ReturnAddress();
  const HRESULT hr = orig(caller_unk, url, file_name, reserved, callback);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddAnsiString(&tlv, 0u, url, 224u);
    (void)SvTlvAddAnsiString(&tlv, 1u, file_name, 192u);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishTlvWithCaller(kSvApiUrlDownloadToFileA, kSvApiCatNetwork, 0u, (int32_t)hr, &caller,
                               0u, &tlv);
    SvReentrancyLeave(slot);
  }
  return hr;
}

static BOOL WINAPI HookShGetSpecialFolderPathW(_In_opt_ HWND hwnd, _Out_ LPWSTR path,
                                               _In_ int csidl, _In_ BOOL create) {
  SvShGetSpecialFolderPathWFn orig = (SvShGetSpecialFolderPathWFn)g_orig_sh_get_special_folder_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(hwnd, path, csidl, create);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char path_utf8[192] = {0};
    uint16_t plen = 0u;
    if (ok && path != NULL) {
      plen = SvHookReadWideToUtf8((const uint16_t*)path, path_utf8, sizeof(path_utf8), NULL);
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiShGetSpecialFolderPathW, kSvApiCatFile, 0u, ok ? 1 : 0, &caller,
                            (uint64_t)(uint32_t)csidl, path_utf8, plen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return ok;
}

// ---------------------------------------------------------------------------
// Transaction, FSCTL, CopyFile2 & Ransomware Restart Manager Hooks (9 APIs)
// ---------------------------------------------------------------------------

static NTSTATUS NTAPI HookNtCreateTransaction(
    _Out_ PHANDLE tx_handle, _In_ ACCESS_MASK desired_access,
    _In_opt_ POBJECT_ATTRIBUTES object_attributes, _In_opt_ LPGUID uow, _In_opt_ HANDLE tm_handle,
    _In_ ULONG create_options, _In_ ULONG isolation_level, _In_ ULONG isolation_flags,
    _In_opt_ PLARGE_INTEGER timeout, _In_opt_ PUNICODE_STRING description) {
  SvNtCreateTransactionFn orig = (SvNtCreateTransactionFn)g_orig_nt_create_transaction;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(tx_handle, desired_access, object_attributes, uow, tm_handle, create_options,
             isolation_level, isolation_flags, timeout, description);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddUnicodeString(&tlv, 0u, description, 160u);
  (void)SvTlvAddU32(&tlv, 1u, (uint32_t)desired_access);

  volatile NTSTATUS status =
      orig(tx_handle, desired_access, object_attributes, uow, tm_handle, create_options,
           isolation_level, isolation_flags, timeout, description);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  SvHookPublishTlvWithCaller(kSvApiNtCreateTransaction, kSvApiCatFile, 0u, (int32_t)status, &caller,
                             (uint64_t)desired_access, &tlv);
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtRollbackTransaction(_In_ HANDLE tx_handle, _In_ BOOLEAN wait) {
  SvNtRollbackTransactionFn orig = (SvNtRollbackTransactionFn)g_orig_nt_rollback_transaction;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(tx_handle, wait);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  volatile NTSTATUS status = orig(tx_handle, wait);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddPtr(&tlv, 0u, tx_handle);
  (void)SvTlvAddU32(&tlv, 1u, wait ? 1u : 0u);
  SvHookPublishTlvWithCaller(kSvApiNtRollbackTransaction, kSvApiCatFile, 0u, (int32_t)status,
                             &caller, (uint64_t)(uintptr_t)tx_handle, &tlv);
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtFsControlFile(_In_ HANDLE file_handle, _In_opt_ HANDLE event,
                                          _In_opt_ PVOID apc_routine, _In_opt_ PVOID apc_context,
                                          _Out_ PIO_STATUS_BLOCK io_status_block,
                                          _In_ ULONG fs_control_code, _In_opt_ PVOID input_buffer,
                                          _In_ ULONG input_buffer_length,
                                          _Out_opt_ PVOID output_buffer,
                                          _In_ ULONG output_buffer_length) {
  SvNtFsControlFileFn orig = (SvNtFsControlFileFn)g_orig_nt_fs_control_file;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(file_handle, event, apc_routine, apc_context, io_status_block, fs_control_code,
             input_buffer, input_buffer_length, output_buffer, output_buffer_length);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  volatile NTSTATUS status =
      orig(file_handle, event, apc_routine, apc_context, io_status_block, fs_control_code,
           input_buffer, input_buffer_length, output_buffer, output_buffer_length);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  const bool flagged = IsSuspiciousFsctl(fs_control_code);
  if (flagged || caller.trust_tier >= kSvCallerTrustApp) {
    const uint64_t aux = ((uint64_t)fs_control_code << 32) | (uint64_t)input_buffer_length;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, file_handle);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)fs_control_code);
    (void)SvTlvAddU32(&tlv, 2u, (uint32_t)input_buffer_length);
    (void)SvTlvAddU32(&tlv, 3u, (uint32_t)output_buffer_length);
    SvHookPublishTlvWithCaller(kSvApiNtFsControlFile, kSvApiCatFile, 0u, (int32_t)status, &caller,
                               aux, &tlv);
  }
  SvReentrancyLeave(slot);
  return status;
}

static HRESULT WINAPI HookCopyFile2(_In_ PCWSTR existing_file, _In_ PCWSTR new_file,
                                    _In_opt_ SvCopyFile2ExtParamsPrefix* extended_params) {
  SvCopyFile2Fn orig = (SvCopyFile2Fn)g_orig_copy_file2;
  const void* ret_addr = _ReturnAddress();

  PVOID callback_fn = NULL;
  uint32_t slot = 0u;
  if (extended_params != NULL && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCopyFile2ExtParamsPrefix ext = {0};
    if (SvSafeCopyBytes(&ext, extended_params, sizeof(ext))) {
      callback_fn = ext.progress_routine;
    }
    if (callback_fn != NULL && IsCallbackUnbackedExec(callback_fn)) {
      SvCallerInfo caller = {0};
      SvClassifyCallerAddress(ret_addr, &caller);
      (void)SvRingPublishSecuritySignal(kSvSignalRwToRxUnpack, kSvSeverityHigh, 88u,
                                        caller.trust_tier, caller.caller_rva,
                                        (uint64_t)(uintptr_t)callback_fn, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }

  const HRESULT hr = orig(existing_file, new_file, extended_params);

  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddWideString(&tlv, 0u, (const uint16_t*)existing_file, 180u);
    (void)SvTlvAddWideString(&tlv, 1u, (const uint16_t*)new_file, 180u);
    SvHookPublishTlvWithCaller(kSvApiCopyFile2, kSvApiCatFile, 0u, (int32_t)hr, &caller,
                               (uint64_t)(uintptr_t)callback_fn, &tlv);
    SvReentrancyLeave(slot);
  }
  return hr;
}

static DWORD WINAPI HookRmStartSession(_Out_ DWORD* session_handle, _In_ DWORD session_flags,
                                       _Out_ LPWSTR session_key) {
  SvRmStartSessionFn orig = (SvRmStartSessionFn)g_orig_rm_start_session;
  const void* ret_addr = _ReturnAddress();
  const DWORD res = orig(session_handle, session_flags, session_key);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    uint32_t handle_val = 0u;
    if (res == 0u && session_handle != NULL) {
      (void)SvSafeReadU32(session_handle, &handle_val);
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddU32(&tlv, 0u, handle_val);
    if (res == 0u && session_key != NULL) {
      (void)SvTlvAddWideString(&tlv, 1u, (const uint16_t*)session_key, 64u);
    }
    SvHookPublishTlvWithCaller(kSvApiRmStartSession, kSvApiCatFile, 0u, (int32_t)res, &caller,
                               (uint64_t)handle_val, &tlv);
    SvReentrancyLeave(slot);
  }
  return res;
}

static DWORD WINAPI HookRmRegisterResources(_In_ DWORD session_handle, _In_ UINT num_files,
                                            _In_opt_ LPCWSTR* file_names, _In_ UINT num_apps,
                                            _In_opt_ PVOID applications, _In_ UINT num_services,
                                            _In_opt_ LPCWSTR* service_names) {
  SvRmRegisterResourcesFn orig = (SvRmRegisterResourcesFn)g_orig_rm_register_resources;
  const void* ret_addr = _ReturnAddress();
  const DWORD res = orig(session_handle, num_files, file_names, num_apps, applications,
                         num_services, service_names);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddU32(&tlv, 0u, (uint32_t)session_handle);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)num_files);
    if (num_files > 0u && file_names != NULL) {
      PVOID first_file = NULL;
      if (SvSafeReadPtr((const void*)file_names, &first_file) && first_file != NULL) {
        (void)SvTlvAddWideString(&tlv, 2u, (const uint16_t*)first_file, 180u);
      }
    }
    const uint64_t aux = ((uint64_t)session_handle << 32) | (uint64_t)num_files;
    SvHookPublishTlvWithCaller(kSvApiRmRegisterResources, kSvApiCatFile, 0u, (int32_t)res, &caller,
                               aux, &tlv);
    SvReentrancyLeave(slot);
  }
  return res;
}

static DWORD WINAPI HookRmGetList(_In_ DWORD session_handle, _Out_ UINT* proc_info_needed,
                                  _Inout_ UINT* proc_info, _Inout_opt_ PVOID affected_apps,
                                  _Out_ LPDWORD reboot_reasons) {
  SvRmGetListFn orig = (SvRmGetListFn)g_orig_rm_get_list;
  const void* ret_addr = _ReturnAddress();
  const DWORD res =
      orig(session_handle, proc_info_needed, proc_info, affected_apps, reboot_reasons);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    uint32_t proc_count = 0u;
    if (proc_info_needed != NULL) {
      (void)SvSafeReadU32(proc_info_needed, &proc_count);
    }
    if (proc_count == 0u && proc_info != NULL) {
      (void)SvSafeReadU32(proc_info, &proc_count);
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddU32(&tlv, 0u, (uint32_t)session_handle);
    (void)SvTlvAddU32(&tlv, 1u, proc_count);
    SvHookPublishTlvWithCaller(kSvApiRmGetList, kSvApiCatFile, 0u, (int32_t)res, &caller,
                               ((uint64_t)session_handle << 32) | (uint64_t)proc_count, &tlv);
    SvReentrancyLeave(slot);
  }
  return res;
}

static DWORD WINAPI HookRmShutdown(_In_ DWORD session_handle, _In_ ULONG action_flags,
                                   _In_opt_ PVOID status_callback) {
  SvRmShutdownFn orig = (SvRmShutdownFn)g_orig_rm_shutdown;
  const void* ret_addr = _ReturnAddress();
  const DWORD res = orig(session_handle, action_flags, status_callback);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const uint64_t aux = ((uint64_t)session_handle << 32) | (uint64_t)action_flags;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddU32(&tlv, 0u, (uint32_t)session_handle);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)action_flags);
    SvHookPublishTlvWithCaller(kSvApiRmShutdown, kSvApiCatFile, 0u, (int32_t)res, &caller, aux,
                               &tlv);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      (void)SvRingPublishSecuritySignal(kSvSignalRansomwareRestartManager, kSvSeverityCritical, 95u,
                                        caller.trust_tier, caller.caller_rva, aux, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return res;
}

static DWORD WINAPI HookRmEndSession(_In_ DWORD session_handle) {
  SvRmEndSessionFn orig = (SvRmEndSessionFn)g_orig_rm_end_session;
  const void* ret_addr = _ReturnAddress();
  const DWORD res = orig(session_handle);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddU32(&tlv, 0u, (uint32_t)session_handle);
    SvHookPublishTlvWithCaller(kSvApiRmEndSession, kSvApiCatFile, 0u, (int32_t)res, &caller,
                               (uint64_t)session_handle, &tlv);
    SvReentrancyLeave(slot);
  }
  return res;
}

// ---------------------------------------------------------------------------
// Catalog Registration Tables
// ---------------------------------------------------------------------------

static const SvHookSpec kSvFileRegNtdllSpecs[] = {
    {"NtCreateFile", "ntdll!NtCreateFile", (void*)HookNtCreateFile, &g_orig_nt_create_file, false},
    {"NtOpenFile", "ntdll!NtOpenFile", (void*)HookNtOpenFile, &g_orig_nt_open_file, false},
    {"NtSetInformationFile", "ntdll!NtSetInformationFile", (void*)HookNtSetInformationFile,
     &g_orig_nt_set_info_file, false},
    {"NtDeleteFile", "ntdll!NtDeleteFile", (void*)HookNtDeleteFile, &g_orig_nt_delete_file, false},
    {"NtDeviceIoControlFile", "ntdll!NtDeviceIoControlFile", (void*)HookNtDeviceIoControlFile,
     &g_orig_nt_device_io_ctrl, false},
    {"NtFsControlFile", "ntdll!NtFsControlFile", (void*)HookNtFsControlFile,
     &g_orig_nt_fs_control_file, false},
    {"NtCreateTransaction", "ntdll!NtCreateTransaction", (void*)HookNtCreateTransaction,
     &g_orig_nt_create_transaction, false},
    {"NtRollbackTransaction", "ntdll!NtRollbackTransaction", (void*)HookNtRollbackTransaction,
     &g_orig_nt_rollback_transaction, false},
    {"NtCreateNamedPipeFile", "ntdll!NtCreateNamedPipeFile", (void*)HookNtCreateNamedPipeFile,
     &g_orig_nt_create_named_pipe, false},
    {"NtCreateMutant", "ntdll!NtCreateMutant", (void*)HookNtCreateMutant, &g_orig_nt_create_mutant,
     false},
    {"NtOpenMutant", "ntdll!NtOpenMutant", (void*)HookNtOpenMutant, &g_orig_nt_open_mutant, false},
    {"NtCreateKey", "ntdll!NtCreateKey", (void*)HookNtCreateKey, &g_orig_nt_create_key, false},
    {"NtOpenKey", "ntdll!NtOpenKey", (void*)HookNtOpenKey, &g_orig_nt_open_key, false},
    {"NtOpenKeyEx", "ntdll!NtOpenKeyEx", (void*)HookNtOpenKeyEx, &g_orig_nt_open_key_ex, false},
    {"NtSetValueKey", "ntdll!NtSetValueKey", (void*)HookNtSetValueKey, &g_orig_nt_set_value_key,
     false},
    {"NtDeleteValueKey", "ntdll!NtDeleteValueKey", (void*)HookNtDeleteValueKey,
     &g_orig_nt_delete_value_key, false},
    {"NtDeleteKey", "ntdll!NtDeleteKey", (void*)HookNtDeleteKey, &g_orig_nt_delete_key, false},
    {"RtlDecompressBuffer", "ntdll!RtlDecompressBuffer", (void*)HookRtlDecompressBuffer,
     &g_orig_rtl_decompress, false},
    {"RtlDecompressBufferEx", "ntdll!RtlDecompressBufferEx", (void*)HookRtlDecompressBufferEx,
     &g_orig_rtl_decompress_ex, false},
};

static const SvHookSpec kSvFileRegKernelSpecs[] = {
    {"DeleteFileW", "kernelbase!DeleteFileW", (void*)HookDeleteFileW, &g_orig_delete_file_w, false},
    {"MoveFileWithProgressW", "kernelbase!MoveFileWithProgressW", (void*)HookMoveFileWithProgressW,
     &g_orig_move_file_w, false},
    {"CopyFileExW", "kernelbase!CopyFileExW", (void*)HookCopyFileExW, &g_orig_copy_file_ex_w,
     false},
    {"CopyFile2", "kernelbase!CopyFile2", (void*)HookCopyFile2, &g_orig_copy_file2, false},
    {"SetFileAttributesW", "kernelbase!SetFileAttributesW", (void*)HookSetFileAttributesW,
     &g_orig_set_file_attrs_w, false},
    {"CreatePipe", "kernelbase!CreatePipe", (void*)HookCreatePipe, &g_orig_create_pipe, false},
    {"RegOpenKeyExW", "kernelbase!RegOpenKeyExW", (void*)HookRegOpenKeyExW,
     &g_orig_reg_open_key_ex_w, false},
    {"RegSetValueExW", "kernelbase!RegSetValueExW", (void*)HookRegSetValueExW,
     &g_orig_reg_set_value_ex_w, false},
    {"LoadLibraryExW", "kernelbase!LoadLibraryExW", (void*)HookLoadLibraryExW,
     &g_orig_load_library_ex_w, false},
    {"GetModuleHandleW", "kernelbase!GetModuleHandleW", (void*)HookGetModuleHandleW,
     &g_orig_get_module_handle_w, false},
    {"GetProcAddress", "kernelbase!GetProcAddress", (void*)HookGetProcAddress,
     &g_orig_get_proc_address, false},
};

static const SvHookSpec kSvFileRegRstrtMgrSpecs[] = {
    {"RmStartSession", "rstrtmgr!RmStartSession", (void*)HookRmStartSession,
     &g_orig_rm_start_session, false},
    {"RmRegisterResources", "rstrtmgr!RmRegisterResources", (void*)HookRmRegisterResources,
     &g_orig_rm_register_resources, false},
    {"RmGetList", "rstrtmgr!RmGetList", (void*)HookRmGetList, &g_orig_rm_get_list, false},
    {"RmShutdown", "rstrtmgr!RmShutdown", (void*)HookRmShutdown, &g_orig_rm_shutdown, false},
    {"RmEndSession", "rstrtmgr!RmEndSession", (void*)HookRmEndSession, &g_orig_rm_end_session,
     false},
};

static const SvHookSpec kSvFileRegShell32Specs[] = {
    {"ShellExecuteExW", "shell32!ShellExecuteExW", (void*)HookShellExecuteExW,
     &g_orig_shell_execute_ex_w, false},
    {"SHGetSpecialFolderPathW", "shell32!SHGetSpecialFolderPathW",
     (void*)HookShGetSpecialFolderPathW, &g_orig_sh_get_special_folder_w, false},
};

static const SvHookSpec kSvFileRegUrlmonSpecs[] = {
    {"URLDownloadToFileW", "urlmon!URLDownloadToFileW", (void*)HookUrlDownloadToFileW,
     &g_orig_url_download_to_file_w, false},
    {"URLDownloadToFileA", "urlmon!URLDownloadToFileA", (void*)HookUrlDownloadToFileA,
     &g_orig_url_download_to_file_a, false},
};

_Use_decl_annotations_ void SvHooksFileRegGetSpecs(SvModuleId mod_id, const SvHookSpec** out_specs,
                                                   size_t* out_count) {
  *out_specs = NULL;
  *out_count = 0u;
  if (mod_id == kSvModNtdll) {
    *out_specs = kSvFileRegNtdllSpecs;
    *out_count = sizeof(kSvFileRegNtdllSpecs) / sizeof(kSvFileRegNtdllSpecs[0]);
  } else if (mod_id == kSvModKernelBase || mod_id == kSvModKernel32 || mod_id == kSvModAdvapi32) {
    *out_specs = kSvFileRegKernelSpecs;
    *out_count = sizeof(kSvFileRegKernelSpecs) / sizeof(kSvFileRegKernelSpecs[0]);
  } else if (mod_id == kSvModRstrtMgr) {
    *out_specs = kSvFileRegRstrtMgrSpecs;
    *out_count = sizeof(kSvFileRegRstrtMgrSpecs) / sizeof(kSvFileRegRstrtMgrSpecs[0]);
  } else if (mod_id == kSvModShell32) {
    *out_specs = kSvFileRegShell32Specs;
    *out_count = sizeof(kSvFileRegShell32Specs) / sizeof(kSvFileRegShell32Specs[0]);
  } else if (mod_id == kSvModUrlmon) {
    *out_specs = kSvFileRegUrlmonSpecs;
    *out_count = sizeof(kSvFileRegUrlmonSpecs) / sizeof(kSvFileRegUrlmonSpecs[0]);
  }
}
