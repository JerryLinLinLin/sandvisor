#ifndef SANDVISOR_HOOK_SRC_SV_NTAPI_H_
#define SANDVISOR_HOOK_SRC_SV_NTAPI_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <sal.h>
#include <winternl.h>

#ifdef __cplusplus
extern "C" {
#endif

// Zero-CRT ntdll.dll native API declarations used across Sandvisor.Hook.
// Never link kernel32.lib or UCRT in the injected hook DLL.

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_UNSUCCESSFUL
#define STATUS_UNSUCCESSFUL ((NTSTATUS)0xC0000001L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#endif
#ifndef STATUS_NO_MEMORY
#define STATUS_NO_MEMORY ((NTSTATUS)0xC0000017L)
#endif
#ifndef STATUS_BUFFER_TOO_SMALL
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023L)
#endif
#ifndef STATUS_BUFFER_OVERFLOW
#define STATUS_BUFFER_OVERFLOW ((NTSTATUS)0x80000005L)
#endif
#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED ((NTSTATUS)0xC0000022L)
#endif
#ifndef STATUS_OBJECT_TYPE_MISMATCH
#define STATUS_OBJECT_TYPE_MISMATCH ((NTSTATUS)0xC0000024L)
#endif
#ifndef STATUS_OBJECT_NAME_NOT_FOUND
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034L)
#endif
#ifndef STATUS_TIMEOUT
#define STATUS_TIMEOUT ((NTSTATUS)0x00000102L)
#endif
#ifndef STATUS_ALREADY_INITIALIZED
#define STATUS_ALREADY_INITIALIZED ((NTSTATUS)0x40000000L)
#endif
#ifndef STATUS_NOT_SUPPORTED
#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xC00000BBL)
#endif

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

#define SV_NT_CURRENT_PROCESS ((HANDLE)(LONG_PTR) - 1)
#define SV_NT_CURRENT_THREAD ((HANDLE)(LONG_PTR) - 2)

// Official NT_TIB-anchored TEB prefix giving ClientId without hardcoded byte offsets.
typedef struct SvTebPrefix {
  NT_TIB nt_tib;
  PVOID environment_pointer;
  CLIENT_ID client_id;
  PVOID active_rpc_handle;
  PVOID thread_local_storage_pointer;
  PPEB process_environment_block;
} SvTebPrefix;

_Static_assert(offsetof(SvTebPrefix, process_environment_block) ==
                   offsetof(TEB, ProcessEnvironmentBlock),
               "SvTebPrefix layout must match Windows SDK TEB");
_Static_assert(offsetof(PEB, Reserved3) + sizeof(PVOID) == 2u * sizeof(PVOID),
               "PEB ImageBaseAddress must be the second pointer-sized field");

static inline uint32_t SvGetCurrentThreadId(void) {
  const SvTebPrefix* teb = (const SvTebPrefix*)NtCurrentTeb();
  return (uint32_t)(uintptr_t)teb->client_id.UniqueThread;
}

static inline uint32_t SvGetCurrentProcessId(void) {
  const SvTebPrefix* teb = (const SvTebPrefix*)NtCurrentTeb();
  return (uint32_t)(uintptr_t)teb->client_id.UniqueProcess;
}

// Where the executable that the process was started from is loaded.
static inline PVOID SvGetMainImageBase(void) {
  const SvTebPrefix* teb = (const SvTebPrefix*)NtCurrentTeb();
  return teb->process_environment_block->Reserved3[1];
}

typedef enum SvMemoryInformationClass {
  kSvMemoryBasicInformation = 0,
  kSvMemoryMappedFilenameInformation = 2,
} SvMemoryInformationClass;

typedef enum SvSectionInherit {
  kSvViewShare = 1,
  kSvViewUnmap = 2,
} SvSectionInherit;

typedef enum SvVirtualMemoryInformationClass {
  kSvVmPrefetchInformation = 0,
  kSvVmPagePriorityInformation = 1,
  kSvVmCfgCallTargetInformation = 2,
} SvVirtualMemoryInformationClass;

typedef struct SvMemoryRangeEntry {
  PVOID virtual_address;
  SIZE_T number_of_bytes;
} SvMemoryRangeEntry;

typedef struct SvVmInformationCfgCallTarget {
  ULONG number_of_entries;
  ULONG flags;
  PULONG output_number_of_entries_processed;
  PCFG_CALL_TARGET_INFO offset_information;
  PVOID section;
  ULONGLONG file_offset;
} SvVmInformationCfgCallTarget;

_Static_assert(
    sizeof(SvVmInformationCfgCallTarget) == (sizeof(void*) == 8u ? 0x28u : 0x20u),
    "SvVmInformationCfgCallTarget size must match kernelbase!SetProcessValidCallTargets");

typedef struct SvThreadBasicInformation {
  NTSTATUS exit_status;
  PVOID teb_base_address;
  CLIENT_ID client_id;
  KAFFINITY affinity_mask;
  KPRIORITY priority;
  KPRIORITY base_priority;
} SvThreadBasicInformation;

enum {
  kSvProcessBasicInformationClass = 0,
  kSvProcessWow64InformationClass = 26,
  kSvProcessImageFileNameClass = 27,
  kSvThreadBasicInformationClass = 0,
  kSvPssQueryVaCloneInformation = 1,
  kSvLdrDllNotificationReasonLoaded = 1,
  kSvLdrDllNotificationReasonUnloaded = 2,
};

typedef struct SvLdrDllLoadedNotificationData {
  ULONG flags;
  PCUNICODE_STRING full_dll_name;
  PCUNICODE_STRING base_dll_name;
  PVOID dll_base;
  ULONG size_of_image;
} SvLdrDllLoadedNotificationData;

typedef struct SvLdrDllUnloadedNotificationData {
  ULONG flags;
  PCUNICODE_STRING full_dll_name;
  PCUNICODE_STRING base_dll_name;
  PVOID dll_base;
  ULONG size_of_image;
} SvLdrDllUnloadedNotificationData;

typedef union SvLdrDllNotificationData {
  SvLdrDllLoadedNotificationData loaded;
  SvLdrDllUnloadedNotificationData unloaded;
} SvLdrDllNotificationData;

typedef VOID(CALLBACK* SvLdrDllNotificationFn)(_In_ ULONG notification_reason,
                                               _In_ const SvLdrDllNotificationData* data,
                                               _In_opt_ PVOID context);

typedef NTSTATUS(NTAPI* SvLdrRegisterDllNotificationFn)(
    _In_ ULONG flags, _In_ SvLdrDllNotificationFn notification_function, _In_opt_ PVOID context,
    _Out_ PVOID* cookie);

typedef NTSTATUS(NTAPI* SvLdrUnregisterDllNotificationFn)(_In_ PVOID cookie);

typedef NTSTATUS(NTAPI* SvLdrAddRefDllFn)(_In_ ULONG flags, _In_ PVOID dll_handle);

// ntdll.lib imported functions.
NTSYSAPI NTSTATUS NTAPI LdrDisableThreadCalloutsForDll(_In_ PVOID dll_handle);

NTSYSAPI NTSTATUS NTAPI LdrGetDllHandle(_In_opt_ PWSTR dll_path,
                                        _In_opt_ PULONG dll_characteristics,
                                        _In_ PUNICODE_STRING dll_name, _Out_ PVOID* dll_handle);

NTSYSAPI NTSTATUS NTAPI LdrGetProcedureAddress(_In_ PVOID dll_handle,
                                               _In_opt_ PANSI_STRING procedure_name,
                                               _In_ ULONG procedure_number,
                                               _Out_ PVOID* procedure_address);

NTSYSAPI NTSTATUS NTAPI LdrLoadDll(_In_opt_ PWSTR path_to_file, _In_opt_ PULONG flags,
                                   _In_ PUNICODE_STRING module_file_name,
                                   _Out_ PVOID* module_handle);

#ifndef MEM_EXTENDED_PARAMETER_TYPE_BITS
typedef enum MEM_EXTENDED_PARAMETER_TYPE {
  MemExtendedParameterInvalidType = 0,
  MemExtendedParameterAddressRequirements = 1,
} MEM_EXTENDED_PARAMETER_TYPE, *PMEM_EXTENDED_PARAMETER_TYPE;

#define MEM_EXTENDED_PARAMETER_TYPE_BITS 8

typedef struct DECLSPEC_ALIGN(8) MEM_EXTENDED_PARAMETER {
  struct {
    DWORD64 Type : MEM_EXTENDED_PARAMETER_TYPE_BITS;
    DWORD64 Reserved : 64 - MEM_EXTENDED_PARAMETER_TYPE_BITS;
  } DUMMYSTRUCTNAME;
  union {
    DWORD64 ULong64;
    PVOID Pointer;
    SIZE_T Size;
    HANDLE Handle;
    DWORD ULong;
  } DUMMYUNIONNAME;
} MEM_EXTENDED_PARAMETER, *PMEM_EXTENDED_PARAMETER;

typedef struct _MEM_ADDRESS_REQUIREMENTS {
  PVOID LowestStartingAddress;
  PVOID HighestEndingAddress;
  SIZE_T Alignment;
} MEM_ADDRESS_REQUIREMENTS, *PMEM_ADDRESS_REQUIREMENTS;
#endif

NTSYSAPI NTSTATUS NTAPI NtAllocateVirtualMemory(_In_ HANDLE process_handle,
                                                _Inout_ PVOID* base_address,
                                                _In_ ULONG_PTR zero_bits,
                                                _Inout_ PSIZE_T region_size,
                                                _In_ ULONG allocation_type, _In_ ULONG protect);

NTSYSAPI NTSTATUS NTAPI NtAllocateVirtualMemoryEx(
    _In_ HANDLE process_handle, _Inout_ PVOID* base_address, _Inout_ PSIZE_T region_size,
    _In_ ULONG allocation_type, _In_ ULONG page_protection,
    _Inout_updates_opt_(extended_parameter_count) PMEM_EXTENDED_PARAMETER extended_parameters,
    _In_ ULONG extended_parameter_count);

NTSYSAPI NTSTATUS NTAPI NtFreeVirtualMemory(_In_ HANDLE process_handle, _Inout_ PVOID* base_address,
                                            _Inout_ PSIZE_T region_size, _In_ ULONG free_type);

NTSYSAPI NTSTATUS NTAPI NtProtectVirtualMemory(_In_ HANDLE process_handle,
                                               _Inout_ PVOID* base_address,
                                               _Inout_ PSIZE_T region_size, _In_ ULONG new_protect,
                                               _Out_ PULONG old_protect);

NTSYSAPI NTSTATUS NTAPI NtFlushInstructionCache(_In_ HANDLE process_handle,
                                                _In_opt_ PVOID base_address, _In_ SIZE_T length);

NTSYSAPI NTSTATUS NTAPI NtQueryVirtualMemory(
    _In_ HANDLE process_handle, _In_opt_ PVOID base_address, _In_ ULONG memory_information_class,
    _Out_writes_bytes_(memory_information_length) PVOID memory_information,
    _In_ SIZE_T memory_information_length, _Out_opt_ PSIZE_T return_length);

NTSYSAPI NTSTATUS NTAPI NtSetInformationVirtualMemory(
    _In_ HANDLE process_handle, _In_ ULONG vm_information_class, _In_ ULONG_PTR number_of_entries,
    _In_reads_(number_of_entries) SvMemoryRangeEntry* virtual_addresses,
    _In_reads_bytes_(vm_information_length) PVOID vm_information, _In_ ULONG vm_information_length);

NTSYSAPI NTSTATUS NTAPI NtMapViewOfSection(_In_ HANDLE section_handle, _In_ HANDLE process_handle,
                                           _Inout_ PVOID* base_address, _In_ ULONG_PTR zero_bits,
                                           _In_ SIZE_T commit_size,
                                           _Inout_opt_ PLARGE_INTEGER section_offset,
                                           _Inout_ PSIZE_T view_size,
                                           _In_ ULONG inherit_disposition,
                                           _In_ ULONG allocation_type, _In_ ULONG win32_protect);

NTSYSAPI NTSTATUS NTAPI NtUnmapViewOfSection(_In_ HANDLE process_handle,
                                             _In_opt_ PVOID base_address);

NTSYSAPI NTSTATUS NTAPI NtCompareObjects(_In_ HANDLE first_object_handle,
                                         _In_ HANDLE second_object_handle);

NTSYSAPI NTSTATUS NTAPI NtDuplicateObject(_In_ HANDLE source_process_handle,
                                          _In_ HANDLE source_handle,
                                          _In_opt_ HANDLE target_process_handle,
                                          _Out_opt_ PHANDLE target_handle,
                                          _In_ ACCESS_MASK desired_access,
                                          _In_ ULONG handle_attributes, _In_ ULONG options);

NTSYSAPI NTSTATUS NTAPI NtSetEvent(_In_ HANDLE event_handle, _Out_opt_ PLONG previous_state);

NTSYSAPI NTSTATUS NTAPI NtResumeThread(_In_ HANDLE thread_handle,
                                       _Out_opt_ PULONG previous_suspend_count);

NTSYSAPI NTSTATUS NTAPI NtDelayExecution(_In_ BOOLEAN alertable,
                                         _In_ PLARGE_INTEGER delay_interval);

NTSYSAPI NTSTATUS NTAPI NtQueryInformationToken(
    _In_ HANDLE token_handle, _In_ TOKEN_INFORMATION_CLASS token_information_class,
    _Out_writes_bytes_to_opt_(token_information_length, *return_length) PVOID token_information,
    _In_ ULONG token_information_length, _Out_ PULONG return_length);

NTSYSAPI NTSTATUS NTAPI NtQueryPerformanceCounter(_Out_ PLARGE_INTEGER performance_counter,
                                                  _Out_opt_ PLARGE_INTEGER performance_frequency);

NTSYSAPI NTSTATUS NTAPI PssNtQuerySnapshot(_In_ HANDLE snapshot_handle, _In_ ULONG info_class,
                                           _Out_writes_bytes_(length) PVOID info,
                                           _In_ ULONG length);

NTSYSAPI PVOID NTAPI RtlPcToFileHeader(_In_ PVOID pc_value, _Out_ PVOID* base_of_image);

#ifdef __cplusplus
}
#endif

#endif  // SANDVISOR_HOOK_SRC_SV_NTAPI_H_
