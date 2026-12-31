// Sandvisor.Hook PoC x64 Injector & Zero-Trust MPSC Telemetry Consumer.
//
// Capabilities verified:
// - Launches x64 or x86 (WoW64) target CREATE_SUSPENDED with optional --cfg or --acg.
// - Creates unnamed ControlSection (RO in target), DataSection (RW in target, RO in consumer),
//   DataReadyEvent (EVENT_MODIFY_STATE in target), InjectAckEvent (SYNCHRONIZE in target).
// - Allocates 1-page W^X (RW -> RX) 3-arg PPS_APC_ROUTINE bootstrap stub (x64 or x86 ret 0Ch),
//   registers stub with SetProcessValidCallTargets (CFG), and queues via NtQueueApcThread (x64)
//   or RtlQueueApcWow64Thread (WoW64).
// - Under --acg, gracefully detects ACG dynamic-code block, cleans up, Fail-Opens target to exit 0.
// - Drains MPSC ring with zero-trust bounds/snapshot/private-copy validation (never trusts
// producer).
// - Handles ChildInjectSlot for grandchildren WITHOUT ever calling ResumeThread on grandchildren.
// - Includes an adversarial/malformed ring fuzz suite verifying zero consumer crashes/hangs.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <memoryapi.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winternl.h>

#include "../include/sv_hook_abi.h"

NTSYSAPI NTSTATUS NTAPI NtQueueApcThread(HANDLE thread_handle, PVOID apc_routine, PVOID apc_arg1,
                                         PVOID apc_arg2, PVOID apc_arg3);

NTSYSAPI NTSTATUS NTAPI RtlQueueApcWow64Thread(HANDLE thread_handle, PVOID apc_routine,
                                               PVOID apc_arg1, PVOID apc_arg2, PVOID apc_arg3);

#ifndef PROCESS_CREATION_MITIGATION_POLICY_CONTROL_FLOW_GUARD_ALWAYS_ON
#define PROCESS_CREATION_MITIGATION_POLICY_CONTROL_FLOW_GUARD_ALWAYS_ON (0x00000001ULL << 40)
#endif
#ifndef PROCESS_CREATION_MITIGATION_POLICY_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON
#define PROCESS_CREATION_MITIGATION_POLICY_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON (0x00000001ULL << 36)
#endif
#ifndef ERROR_DYNAMIC_CODE_BLOCKED
#define ERROR_DYNAMIC_CODE_BLOCKED 1655L
#endif

typedef NTSTATUS(NTAPI* InjNtQueueApcThreadFn)(HANDLE thread_handle, PVOID apc_routine,
                                               PVOID apc_arg1, PVOID apc_arg2, PVOID apc_arg3);

typedef NTSTATUS(NTAPI* InjRtlQueueApcWow64ThreadFn)(HANDLE thread_handle, PVOID apc_routine,
                                                     PVOID apc_arg1, PVOID apc_arg2,
                                                     PVOID apc_arg3);

typedef BOOL(WINAPI* InjSetProcessValidCallTargetsFn)(HANDLE process, PVOID virtual_address,
                                                      SIZE_T region_size, ULONG number_of_offsets,
                                                      PCFG_CALL_TARGET_INFO offset_info);

typedef BOOL(WINAPI* InjIsWow64Process2Fn)(HANDLE process, USHORT* process_machine,
                                           USHORT* native_machine);

typedef struct InjStats {
  uint64_t total_events;
  uint64_t tlv_events;
  uint64_t pad_wraps;
  uint64_t memory_payloads;
  uint64_t memory_payload_mz_verified;
  uint64_t security_signals;
  uint64_t hook_init_events;
  uint64_t nt_create_file_events;
  uint64_t registry_events;
  uint64_t nt_protect_vm_events;
  uint64_t nt_create_user_process_events;
  uint64_t create_process_internal_events;
  uint64_t nt_resume_thread_events;
  uint64_t cng_hash_events;
  uint64_t cng_encrypt_events;
  uint64_t cng_gen_key_events;
  uint64_t openssl_sni_events;
  uint64_t openssl_write_events;
  uint64_t openssl_read_events;
  uint64_t nss_write_events;
  uint64_t nss_read_events;
  uint64_t get_system_metrics_events;
  uint64_t firmware_table_events;
  uint64_t is_debugger_present_events;
  uint64_t known_dlls_unhook_events;
  uint64_t sig_anti_rdp;
  uint64_t sig_anti_vm_root_dev;
  uint64_t sig_anti_vm_firmware;
  uint64_t sig_anti_debug;
  uint64_t sig_known_dlls;
  uint64_t sig_rw_to_rx;
  uint64_t sig_hook_tampered;
  uint64_t anti_rdp_probes;
  uint64_t root_device_probes;
  uint64_t bad_pointer_recoveries;
  uint64_t ring_tamper_rejects;
  uint64_t v4_veh_app_events;
  uint64_t v4_veh_unbacked_events;
  uint64_t v4_nt_unload_driver_events;
  uint64_t v4_nt_duplicate_token_events;
  uint64_t v4_set_thread_token_events;
  uint64_t v4_create_proc_token_w_events;
  uint64_t v4_set_windows_hook_a_events;
  uint64_t v4_create_service_a_events;
  uint64_t v4_url_download_a_events;
  uint64_t v4_internet_connect_a_events;
  uint64_t v4_http_send_req_a_events;
  uint64_t raised_handle_events;
  uint32_t raised_handle_pids[2];
  bool saw_grandchild_marker;
  bool saw_openssl_sni_value;
  bool saw_v4_unload_driver_path;
  bool saw_v4_cpwt_path;
  bool saw_v4_create_service_a_name;
  bool saw_v4_url_download_a_url;
  bool saw_v4_internet_connect_a_port;
  bool saw_v4_http_send_req_a_hdr;
} InjStats;

typedef struct MonitoredProcess {
  bool active;
  bool is_root;
  bool is_wow64;
  DWORD pid;
  HANDLE h_process;
  HANDLE h_control_sec;
  HANDLE h_data_sec;
  HANDLE h_data_ready_evt;
  HANDLE h_inject_ack_evt;
  SvControlPage* control_view;
  const SvDataRingHeader* data_hdr_view;  // Mapped PAGE_READONLY in consumer!
  const uint8_t* ring_view;               // Mapped PAGE_READONLY in consumer!
  uint32_t ring_capacity;
  uint64_t read_cursor;
  uint32_t last_child_seq_handled;
  void* remote_stub;
  void* remote_block;
  bool remote_block_freed;
  bool remote_stub_freed;
  uint64_t fn_ldr_load;
  uint64_t fn_ldr_getp;
  InjStats stats;
} MonitoredProcess;

enum {
  kMaxMonitoredProcesses = 16,
};

static wchar_t g_dll_x64_path[MAX_PATH] = {0};
static wchar_t g_dll_x86_path[MAX_PATH] = {0};

static bool IsTargetWow64(HANDLE h_process) {
  USHORT proc_machine = 0u;
  USHORT native_machine = 0u;
  if (IsWow64Process2(h_process, &proc_machine, &native_machine)) {
    return proc_machine != IMAGE_FILE_MACHINE_UNKNOWN;
  }
  BOOL wow64 = FALSE;
  if (IsWow64Process(h_process, &wow64)) {
    return wow64 != FALSE;
  }
  return false;
}

// Parses a PE32 or PE32+ image on disk to obtain an export RVA by ASCII name.
static uint32_t FindPeExportRvaFromFile(const wchar_t* file_path, const char* export_name) {
  HANDLE hf = CreateFileW(file_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                          FILE_ATTRIBUTE_NORMAL, NULL);
  if (hf == INVALID_HANDLE_VALUE) {
    return 0u;
  }
  HANDLE hm = CreateFileMappingW(hf, NULL, PAGE_READONLY | SEC_IMAGE_NO_EXECUTE, 0u, 0u, NULL);
  if (hm == NULL) {
    hm = CreateFileMappingW(hf, NULL, PAGE_READONLY | SEC_IMAGE, 0u, 0u, NULL);
  }
  CloseHandle(hf);
  if (hm == NULL) {
    return 0u;
  }

  const uint8_t* base = (const uint8_t*)MapViewOfFile(hm, FILE_MAP_READ, 0u, 0u, 0u);
  CloseHandle(hm);
  if (base == NULL) {
    return 0u;
  }

  uint32_t found_rva = 0u;
  const IMAGE_DOS_HEADER* dos = (const IMAGE_DOS_HEADER*)base;
  if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
    const IMAGE_NT_HEADERS32* nt32 = (const IMAGE_NT_HEADERS32*)(base + dos->e_lfanew);
    if (nt32->Signature == IMAGE_NT_SIGNATURE) {
      DWORD exp_rva = 0u;
      if (nt32->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        exp_rva = nt32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
      } else if (nt32->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        const IMAGE_NT_HEADERS64* nt64 = (const IMAGE_NT_HEADERS64*)(base + dos->e_lfanew);
        exp_rva = nt64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
      }

      if (exp_rva != 0u) {
        const IMAGE_EXPORT_DIRECTORY* exp = (const IMAGE_EXPORT_DIRECTORY*)(base + exp_rva);
        const DWORD* names = (const DWORD*)(base + exp->AddressOfNames);
        const WORD* ordinals = (const WORD*)(base + exp->AddressOfNameOrdinals);
        const DWORD* funcs = (const DWORD*)(base + exp->AddressOfFunctions);
        for (DWORD i = 0u; i < exp->NumberOfNames; ++i) {
          const char* name = (const char*)(base + names[i]);
          if (strcmp(name, export_name) == 0) {
            found_rva = funcs[ordinals[i]];
            break;
          }
        }
      }
    }
  }

  UnmapViewOfFile(base);
  return found_rva;
}

// Locates SysWOW64\ntdll.dll base inside a suspended WoW64 process by scanning MEM_IMAGE
// regions below 4 GiB (works even before PEB32->Ldr is populated!).
static uint64_t FindWow64NtdllBaseInProcess(HANDLE h_process) {
  uintptr_t addr = 0x10000u;
  while (addr < 0x7FFF0000u) {
    MEMORY_BASIC_INFORMATION mbi = {0};
    if (VirtualQueryEx(h_process, (LPCVOID)addr, &mbi, sizeof(mbi)) == 0u) {
      break;
    }
    if (mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE &&
        (uintptr_t)mbi.AllocationBase == (uintptr_t)mbi.BaseAddress) {
      wchar_t mapped_name[MAX_PATH] = {0};
      if (GetMappedFileNameW(h_process, mbi.AllocationBase, mapped_name, MAX_PATH) > 0u) {
        size_t len = wcslen(mapped_name);
        const wchar_t* suffix = L"\\SysWOW64\\ntdll.dll";
        size_t slen = wcslen(suffix);
        if (len >= slen && _wcsicmp(mapped_name + (len - slen), suffix) == 0) {
          return (uint64_t)(uintptr_t)mbi.AllocationBase;
        }
      }
    }
    uintptr_t next = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
    if (next <= addr) {
      break;
    }
    addr = next;
  }
  return 0u;
}

static bool ResolveTargetNtdllExports(HANDLE h_process, bool is_wow64, uint64_t* out_ldr_load_dll,
                                      uint64_t* out_ldr_get_proc) {
  if (!is_wow64) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == NULL) {
      return false;
    }
    *out_ldr_load_dll = (uint64_t)(uintptr_t)GetProcAddress(ntdll, "LdrLoadDll");
    *out_ldr_get_proc = (uint64_t)(uintptr_t)GetProcAddress(ntdll, "LdrGetProcedureAddress");
    return (*out_ldr_load_dll != 0u && *out_ldr_get_proc != 0u);
  }

  uint64_t wow_ntdll_base = FindWow64NtdllBaseInProcess(h_process);
  if (wow_ntdll_base == 0u) {
    return false;
  }

  wchar_t syswow64_ntdll[MAX_PATH] = {0};
  UINT dir_len = GetSystemWow64DirectoryW(syswow64_ntdll, MAX_PATH);
  if (dir_len == 0u) {
    return false;
  }
  wcscat_s(syswow64_ntdll, MAX_PATH, L"\\ntdll.dll");

  uint32_t rva_load = FindPeExportRvaFromFile(syswow64_ntdll, "LdrLoadDll");
  uint32_t rva_getp = FindPeExportRvaFromFile(syswow64_ntdll, "LdrGetProcedureAddress");
  if (rva_load == 0u || rva_getp == 0u) {
    return false;
  }

  *out_ldr_load_dll = wow_ntdll_base + (uint64_t)rva_load;
  *out_ldr_get_proc = wow_ntdll_base + (uint64_t)rva_getp;
  return true;
}

// ---------------------------------------------------------------------------
// CET-Safe 3-Arg PPS_APC_ROUTINE Bootstrap Stub Builders (x64 & x86 ret 0Ch)
// ---------------------------------------------------------------------------

typedef struct StubBuilder {
  uint8_t code[256];
  size_t len;
} StubBuilder;

static void EmitBytes(StubBuilder* b, const uint8_t* bytes, size_t count) {
  memcpy(b->code + b->len, bytes, count);
  b->len += count;
}

static size_t BuildApcBootstrapStubX64(uint8_t out_code[256]) {
  StubBuilder b = {0};

  // push rbx; sub rsp, 0x50; mov rbx, rcx
  const uint8_t prolog[] = {0x53, 0x48, 0x83, 0xEC, 0x50, 0x48, 0x89, 0xCB};
  EmitBytes(&b, prolog, sizeof(prolog));

  // Build UNICODE_STRING at [rsp+0x20]: Length=[rbx+0x4C], MaxLen=520, Buffer=&[rbx+0x70]
  const uint8_t build_us[] = {
      0x8B, 0x43, 0x4C,                          // mov eax, [rbx+0x4C]
      0x66, 0x89, 0x44, 0x24, 0x20,              // mov [rsp+0x20], ax
      0x66, 0xC7, 0x44, 0x24, 0x22, 0x08, 0x02,  // mov word ptr [rsp+0x22], 0x0208
      0x48, 0x8D, 0x43, 0x70,                    // lea rax, [rbx+0x70]
      0x48, 0x89, 0x44, 0x24, 0x28,              // mov [rsp+0x28], rax
  };
  EmitBytes(&b, build_us, sizeof(build_us));

  // LdrLoadDll(NULL, NULL, &dll_us, &block->out_module_base)
  const uint8_t call_load[] = {
      0x31, 0xC9,                    // xor ecx, ecx
      0x31, 0xD2,                    // xor edx, edx
      0x4C, 0x8D, 0x44, 0x24, 0x20,  // lea r8, [rsp+0x20]
      0x4C, 0x8D, 0x4B, 0x40,        // lea r9, [rbx+0x40]
      0xFF, 0x53, 0x30,              // call qword ptr [rbx+0x30]
      0x89, 0x43, 0x48,              // mov [rbx+0x48], eax
      0x85, 0xC0,                    // test eax, eax
      0x78, 0x00,                    // js done (patched below)
  };
  EmitBytes(&b, call_load, sizeof(call_load));
  const size_t js1_patch_off = b.len - 1u;

  // LdrGetProcedureAddress(out_module_base, NULL, 1, &[rsp+0x40]) (ordinal-only @1)
  const uint8_t call_getproc[] = {
      0x48, 0x8B, 0x4B, 0x40,              // mov rcx, [rbx+0x40]
      0x31, 0xD2,                          // xor edx, edx
      0x41, 0xB8, 0x01, 0x00, 0x00, 0x00,  // mov r8d, 1
      0x4C, 0x8D, 0x4C, 0x24, 0x40,        // lea r9, [rsp+0x40]
      0xFF, 0x53, 0x38,                    // call qword ptr [rbx+0x38]
      0x89, 0x43, 0x48,                    // mov [rbx+0x48], eax
      0x85, 0xC0,                          // test eax, eax
      0x78, 0x00,                          // js done (patched below)
  };
  EmitBytes(&b, call_getproc, sizeof(call_getproc));
  const size_t js2_patch_off = b.len - 1u;

  // Call ordinal @1 init(block) strictly outside LdrpLoaderLock.
  // Do NOT touch [rbx] after return: SvHookInit zeroes and frees remote_block before returning.
  const uint8_t call_init[] = {
      0x48, 0x89, 0xD9,        // mov rcx, rbx
      0xFF, 0x54, 0x24, 0x40,  // call qword ptr [rsp+0x40]
  };
  EmitBytes(&b, call_init, sizeof(call_init));

  const size_t done_off = b.len;
  const uint8_t epilog[] = {0x48, 0x83, 0xC4, 0x50, 0x5B, 0xC3};  // add rsp, 0x50; pop rbx; ret
  EmitBytes(&b, epilog, sizeof(epilog));

  b.code[js1_patch_off] = (uint8_t)(done_off - (js1_patch_off + 1u));
  b.code[js2_patch_off] = (uint8_t)(done_off - (js2_patch_off + 1u));

  memcpy(out_code, b.code, b.len);
  return b.len;
}

static size_t BuildApcBootstrapStubX86(uint8_t out_code[256]) {
  StubBuilder b = {0};

  // push ebp; mov ebp, esp; push ebx; sub esp, 0x20; mov ebx, [ebp+0x08]
  const uint8_t prolog[] = {
      0x55,              // push ebp
      0x89, 0xE5,        // mov ebp, esp
      0x53,              // push ebx
      0x83, 0xEC, 0x20,  // sub esp, 0x20
      0x8B, 0x5D, 0x08,  // mov ebx, [ebp+8]
  };
  EmitBytes(&b, prolog, sizeof(prolog));

  // Build UNICODE_STRING32 at [ebp-0x0C]
  const uint8_t build_us[] = {
      0x8B, 0x43, 0x4C,                    // mov eax, [ebx+0x4C]
      0x66, 0x89, 0x45, 0xF4,              // mov [ebp-0x0C], ax
      0x66, 0xC7, 0x45, 0xF6, 0x08, 0x02,  // mov word ptr [ebp-0x0A], 0x0208
      0x8D, 0x43, 0x70,                    // lea eax, [ebx+0x70]
      0x89, 0x45, 0xF8,                    // mov [ebp-0x08], eax
  };
  EmitBytes(&b, build_us, sizeof(build_us));

  // LdrLoadDll(NULL, NULL, &dll_us, &mod_base_32) (__stdcall)
  const uint8_t call_load[] = {
      0x8D, 0x45, 0xE4,  // lea eax, [ebp-0x1C] (&mod_base_32)
      0x50,              // push eax
      0x8D, 0x45, 0xF4,  // lea eax, [ebp-0x0C] (&dll_us)
      0x50,              // push eax
      0x6A, 0x00,        // push 0
      0x6A, 0x00,        // push 0
      0xFF, 0x53, 0x30,  // call dword ptr [ebx+0x30]
      0x89, 0x43, 0x48,  // mov [ebx+0x48], eax
      0x85, 0xC0,        // test eax, eax
      0x78, 0x00,        // js done (patched below)
  };
  EmitBytes(&b, call_load, sizeof(call_load));
  const size_t js1_patch_off = b.len - 1u;

  const uint8_t store_mod[] = {
      0x8B, 0x45, 0xE4,                          // mov eax, [ebp-0x1C]
      0x89, 0x43, 0x40,                          // mov [ebx+0x40], eax
      0xC7, 0x43, 0x44, 0x00, 0x00, 0x00, 0x00,  // mov dword ptr [ebx+0x44], 0
  };
  EmitBytes(&b, store_mod, sizeof(store_mod));

  // LdrGetProcedureAddress(mod_base_32, NULL, 1, &fn_init) (__stdcall, ordinal-only @1)
  const uint8_t call_getproc[] = {
      0x8D, 0x45, 0xE8,  // lea eax, [ebp-0x18] (&fn_init)
      0x50,              // push eax
      0x6A, 0x01,        // push 1
      0x6A, 0x00,        // push 0
      0xFF, 0x75, 0xE4,  // push dword ptr [ebp-0x1C]
      0xFF, 0x53, 0x38,  // call dword ptr [ebx+0x38]
      0x89, 0x43, 0x48,  // mov [ebx+0x48], eax
      0x85, 0xC0,        // test eax, eax
      0x78, 0x00,        // js done (patched below)
  };
  EmitBytes(&b, call_getproc, sizeof(call_getproc));
  const size_t js2_patch_off = b.len - 1u;

  // Call ordinal @1 init(block) (__stdcall).
  // Do NOT touch [ebx] after return: SvHookInit zeroes and frees remote_block before returning.
  const uint8_t call_init[] = {
      0x53,  // push ebx
      0xFF,
      0x55,
      0xE8,  // call dword ptr [ebp-0x18]
  };
  EmitBytes(&b, call_init, sizeof(call_init));

  const size_t done_off = b.len;
  // lea esp, [ebp-4]; pop ebx; pop ebp; ret 0x0C (balances 3-arg WoW64 APC!)
  const uint8_t epilog[] = {0x8D, 0x65, 0xFC, 0x5B, 0x5D, 0xC2, 0x0C, 0x00};
  EmitBytes(&b, epilog, sizeof(epilog));

  b.code[js1_patch_off] = (uint8_t)(done_off - (js1_patch_off + 1u));
  b.code[js2_patch_off] = (uint8_t)(done_off - (js2_patch_off + 1u));

  memcpy(out_code, b.code, b.len);
  return b.len;
}

// ---------------------------------------------------------------------------
// Zero-Trust MPSC Ring Consumer (strictly PAGE_READONLY on DataRing)
// ---------------------------------------------------------------------------

static bool ContainsAsciiBytes(const uint8_t* haystack, size_t haystack_len, const char* needle) {
  const size_t needle_len = strlen(needle);
  if (haystack == NULL || needle_len == 0u || haystack_len < needle_len) {
    return false;
  }
  for (size_t i = 0u; i + needle_len <= haystack_len; ++i) {
    if (memcmp(haystack + i, needle, needle_len) == 0) {
      return true;
    }
  }
  return false;
}

static bool ValidateAndConsumeRecord(const uint8_t* ring_view, uint32_t ring_capacity,
                                     uint64_t* io_cursor, uint64_t write_reserve_snapshot,
                                     InjStats* stats, bool* out_tampered) {
  *out_tampered = false;
  const uint64_t cursor = *io_cursor;
  if (cursor >= write_reserve_snapshot) {
    return false;
  }
  if ((write_reserve_snapshot - cursor) > (uint64_t)ring_capacity) {
    // Untrusted producer corrupted write_reserve beyond capacity!
    stats->ring_tamper_rejects++;
    *out_tampered = true;
    return false;
  }

  const uint32_t mask = ring_capacity - 1u;
  const uint32_t offset = (uint32_t)(cursor & (uint64_t)mask);
  const uint32_t tail_avail = ring_capacity - offset;
  if (tail_avail < sizeof(SvRingRecordHeader)) {
    stats->ring_tamper_rejects++;
    *out_tampered = true;
    return false;
  }

  // Acquire-load commit_pos: ready iff commit_pos == (cursor + 1).
  const SvRingRecordHeader* live_hdr = (const SvRingRecordHeader*)(ring_view + offset);
  const uint64_t commit_pos =
      (uint64_t)ReadAcquire64((volatile const LONG64*)&live_hdr->commit_pos);
  if (commit_pos != cursor + 1u) {
    // Producer has not finished writing this frame yet (or crashed mid-write).
    return false;
  }

  // Snapshot header to private memory (anti-TOCTOU).
  SvRingRecordHeader hdr_copy = {0};
  memcpy(&hdr_copy, live_hdr, sizeof(hdr_copy));

  if (hdr_copy.total_size < sizeof(SvRingRecordHeader) || (hdr_copy.total_size & 7u) != 0u ||
      hdr_copy.total_size > tail_avail ||
      cursor + (uint64_t)hdr_copy.total_size > write_reserve_snapshot) {
    stats->ring_tamper_rejects++;
    *out_tampered = true;
    return false;
  }

  if (hdr_copy.record_kind == (uint16_t)kSvRecordKindPadWrap) {
    if (hdr_copy.total_size != tail_avail) {
      stats->ring_tamper_rejects++;
      *out_tampered = true;
      return false;
    }
    stats->pad_wraps++;
    *io_cursor = cursor + (uint64_t)hdr_copy.total_size;
    return true;
  }

  if (hdr_copy.record_kind == (uint16_t)kSvRecordKindMemoryPayload) {
    if (hdr_copy.total_size > kSvMaxMemoryPayloadRecordBytes ||
        hdr_copy.total_size < sizeof(SvRingRecordHeader) + sizeof(SvMemoryPayloadRecord)) {
      stats->ring_tamper_rejects++;
      *out_tampered = true;
      return false;
    }

    uint8_t* private_mem = (uint8_t*)malloc(hdr_copy.total_size);
    if (private_mem == NULL) {
      return false;
    }
    memcpy(private_mem, ring_view + offset, hdr_copy.total_size);

    const SvMemoryPayloadRecord* mem_rec =
        (const SvMemoryPayloadRecord*)(private_mem + sizeof(SvRingRecordHeader));
    const size_t payload_avail =
        (size_t)hdr_copy.total_size - sizeof(SvRingRecordHeader) - sizeof(SvMemoryPayloadRecord);
    if (mem_rec->captured_bytes > kSvMaxMemoryPayloadChunkBytes ||
        (size_t)mem_rec->captured_bytes > payload_avail) {
      free(private_mem);
      stats->ring_tamper_rejects++;
      *out_tampered = true;
      return false;
    }

    const uint8_t* raw_bytes =
        private_mem + sizeof(SvRingRecordHeader) + sizeof(SvMemoryPayloadRecord);
    stats->memory_payloads++;
    if (mem_rec->reason == (uint32_t)kSvMemReasonRwToRxUnpack && mem_rec->captured_bytes >= 64u &&
        raw_bytes[0] == 'M' && raw_bytes[1] == 'Z' && raw_bytes[2] == 0x90u &&
        raw_bytes[3] == 0x00u) {
      stats->memory_payload_mz_verified++;
    }
    free(private_mem);
    *io_cursor = cursor + (uint64_t)hdr_copy.total_size;
    return true;
  }

  if (hdr_copy.record_kind == (uint16_t)kSvRecordKindSecuritySignal) {
    if (hdr_copy.total_size > kSvMaxRecordBytes ||
        hdr_copy.total_size < sizeof(SvRingRecordHeader) + sizeof(SvSecuritySignalRecord)) {
      stats->ring_tamper_rejects++;
      *out_tampered = true;
      return false;
    }

    uint8_t private_sig[kSvMaxRecordBytes] = {0};
    memcpy(private_sig, ring_view + offset, hdr_copy.total_size);

    const SvSecuritySignalRecord* sig =
        (const SvSecuritySignalRecord*)(private_sig + sizeof(SvRingRecordHeader));
    const size_t detail_avail =
        (size_t)hdr_copy.total_size - sizeof(SvRingRecordHeader) - sizeof(SvSecuritySignalRecord);
    if ((size_t)sig->detail_len > detail_avail) {
      stats->ring_tamper_rejects++;
      *out_tampered = true;
      return false;
    }

    stats->security_signals++;
    switch ((SvSignalCode)sig->signal_code_id) {
      case kSvSignalAntiRdpProbe:
        stats->sig_anti_rdp++;
        break;
      case kSvSignalAntiVmRootDevice:
        stats->sig_anti_vm_root_dev++;
        break;
      case kSvSignalAntiVmFirmware:
        stats->sig_anti_vm_firmware++;
        break;
      case kSvSignalAntiDebugQuery:
      case kSvSignalAntiDebugHideThread:
        stats->sig_anti_debug++;
        break;
      case kSvSignalKnownDllsNtdllOpen:
        stats->sig_known_dlls++;
        break;
      case kSvSignalRwToRxUnpack:
        stats->sig_rw_to_rx++;
        break;
      case kSvSignalHookTamperedOrUnhooked:
      case kSvSignalEtwEventWritePatched:
        stats->sig_hook_tampered++;
        break;
      default:
        break;
    }

    *io_cursor = cursor + (uint64_t)hdr_copy.total_size;
    return true;
  }

  if (hdr_copy.record_kind != (uint16_t)kSvRecordKindApiEvent ||
      hdr_copy.total_size > kSvMaxRecordBytes ||
      hdr_copy.total_size < sizeof(SvRingRecordHeader) + sizeof(SvApiEventRecord)) {
    stats->ring_tamper_rejects++;
    *out_tampered = true;
    return false;
  }

  // Copy full frame to private stack buffer before parsing (zero TOCTOU).
  uint8_t private_frame[kSvMaxRecordBytes] = {0};
  memcpy(private_frame, ring_view + offset, hdr_copy.total_size);

  const SvApiEventRecord* rec =
      (const SvApiEventRecord*)(private_frame + sizeof(SvRingRecordHeader));
  const size_t payload_avail =
      (size_t)hdr_copy.total_size - sizeof(SvRingRecordHeader) - sizeof(SvApiEventRecord);
  const size_t payload_needed =
      (size_t)rec->arg1_len + (size_t)rec->arg2_len + (size_t)rec->detail_len;
  if (payload_needed > payload_avail) {
    stats->ring_tamper_rejects++;
    *out_tampered = true;
    return false;
  }

  const uint8_t* arg1_bytes = private_frame + sizeof(SvRingRecordHeader) + sizeof(SvApiEventRecord);

  stats->total_events++;
  if ((rec->event_flags & kSvEventFlagTlvPayload) != 0u) {
    stats->tlv_events++;
  }
  if (rec->category == (uint16_t)kSvApiCatRegistry) {
    stats->registry_events++;
  }

  switch ((SvApiId)rec->api_id) {
    case kSvApiHookInitialized:
      stats->hook_init_events++;
      break;
    case kSvApiNtCreateFile:
      stats->nt_create_file_events++;
      if (rec->arg1_len > 0u &&
          ContainsAsciiBytes(arg1_bytes, rec->arg1_len, "sv_grandchild_probe_marker")) {
        stats->saw_grandchild_marker = true;
      }
      break;
    case kSvApiNtProtectVirtualMemory:
      stats->nt_protect_vm_events++;
      break;
    case kSvApiNtDuplicateObject: {
      const uint32_t target_pid = (uint32_t)(rec->aux_value >> 32);
      if (target_pid != 0u) {
        if (stats->raised_handle_events < 2u) {
          stats->raised_handle_pids[stats->raised_handle_events] = target_pid;
        }
        stats->raised_handle_events++;
      }
      break;
    }
    case kSvApiNtCreateUserProcess:
      stats->nt_create_user_process_events++;
      break;
    case kSvApiCreateProcessInternalW:
      stats->create_process_internal_events++;
      break;
    case kSvApiNtResumeThread:
      stats->nt_resume_thread_events++;
      break;
    case kSvApiBCryptHashData:
      stats->cng_hash_events++;
      break;
    case kSvApiBCryptEncrypt:
      stats->cng_encrypt_events++;
      break;
    case kSvApiBCryptGenerateSymmetricKey:
      stats->cng_gen_key_events++;
      break;
    case kSvApiOpenSslSetSni:
      stats->openssl_sni_events++;
      if (rec->arg1_len > 0u &&
          ContainsAsciiBytes(arg1_bytes, rec->arg1_len, "api.sandvisor.test")) {
        stats->saw_openssl_sni_value = true;
      }
      break;
    case kSvApiOpenSslWrite:
      stats->openssl_write_events++;
      break;
    case kSvApiOpenSslRead:
      stats->openssl_read_events++;
      break;
    case kSvApiNssPrWrite:
      stats->nss_write_events++;
      break;
    case kSvApiNssPrRead:
      stats->nss_read_events++;
      break;
    case kSvApiGetSystemMetrics:
      stats->get_system_metrics_events++;
      break;
    case kSvApiGetSystemFirmwareTable:
      stats->firmware_table_events++;
      break;
    case kSvApiIsDebuggerPresent:
      stats->is_debugger_present_events++;
      break;
    case kSvApiNtOpenSectionKnownDlls:
      stats->known_dlls_unhook_events++;
      break;
    case kSvApiRtlAddVectoredExceptionHandler:
      if (rec->caller_trust_tier == kSvCallerTrustUnbackedExec) {
        stats->v4_veh_unbacked_events++;
      } else if (rec->caller_trust_tier == kSvCallerTrustApp) {
        stats->v4_veh_app_events++;
      }
      break;
    case kSvApiNtUnloadDriver:
      stats->v4_nt_unload_driver_events++;
      if (rec->arg1_len > 0u &&
          ContainsAsciiBytes(arg1_bytes, rec->arg1_len, "SvNoSuchDriverProbe")) {
        stats->saw_v4_unload_driver_path = true;
      }
      break;
    case kSvApiNtDuplicateToken:
      stats->v4_nt_duplicate_token_events++;
      break;
    case kSvApiSetThreadToken:
      stats->v4_set_thread_token_events++;
      break;
    case kSvApiCreateProcessWithTokenW:
      stats->v4_create_proc_token_w_events++;
      if (rec->arg1_len > 0u &&
          ContainsAsciiBytes(arg1_bytes, rec->arg1_len, "sv_cpwt_probe.exe")) {
        stats->saw_v4_cpwt_path = true;
      }
      break;
    case kSvApiSetWindowsHookExA:
      stats->v4_set_windows_hook_a_events++;
      break;
    case kSvApiCreateServiceA:
      stats->v4_create_service_a_events++;
      if (rec->arg1_len > 0u &&
          ContainsAsciiBytes(arg1_bytes, rec->arg1_len, "SvProbeServiceA")) {
        stats->saw_v4_create_service_a_name = true;
      }
      break;
    case kSvApiUrlDownloadToFileA:
      stats->v4_url_download_a_events++;
      if (rec->arg1_len > 0u &&
          ContainsAsciiBytes(arg1_bytes, rec->arg1_len, "sv-probe.invalid")) {
        stats->saw_v4_url_download_a_url = true;
      }
      break;
    case kSvApiInternetConnectA:
      stats->v4_internet_connect_a_events++;
      if ((rec->aux_value & 0xFFFFULL) == 8443ULL && rec->arg1_len > 0u &&
          ContainsAsciiBytes(arg1_bytes, rec->arg1_len, "sv-probe.invalid")) {
        stats->saw_v4_internet_connect_a_port = true;
      }
      break;
    case kSvApiHttpSendRequestA:
      stats->v4_http_send_req_a_events++;
      if (rec->aux_value == 9ULL && rec->arg1_len > 0u &&
          ContainsAsciiBytes(arg1_bytes, rec->arg1_len, "X-Sv-Probe: 1")) {
        stats->saw_v4_http_send_req_a_hdr = true;
      }
      break;
    default:
      break;
  }

  if ((rec->event_flags & kSvEventFlagAntiRdpProbe) != 0u) {
    stats->anti_rdp_probes++;
  }
  if ((rec->event_flags & kSvEventFlagRootDeviceProbe) != 0u) {
    stats->root_device_probes++;
  }
  if ((rec->event_flags & kSvEventFlagBadPointerRecovered) != 0u) {
    stats->bad_pointer_recoveries++;
  }

  *io_cursor = cursor + (uint64_t)hdr_copy.total_size;
  return true;
}

static void DrainProcessRing(MonitoredProcess* mp) {
  if (!mp->active || mp->data_hdr_view == NULL || mp->control_view == NULL) {
    return;
  }

  // Snapshot write_reserve once per tick; cap per-tick work to prevent DoS.
  const uint64_t write_reserve =
      (uint64_t)ReadAcquire64((volatile const LONG64*)&mp->data_hdr_view->write_reserve);

  for (uint32_t i = 0u; i < 4096u; ++i) {
    bool tampered = false;
    if (!ValidateAndConsumeRecord(mp->ring_view, mp->ring_capacity, &mp->read_cursor, write_reserve,
                                  &mp->stats, &tampered)) {
      if (tampered) {
        // Zero-trust circuit breaker: flip KillSwitch immediately!
        WriteRelease((volatile LONG*)&mp->control_view->kill_switch, 1);
      }
      break;
    }
  }

  WriteRelease64((volatile LONG64*)&mp->control_view->read_cursor, (LONG64)mp->read_cursor);
}

// ---------------------------------------------------------------------------
// Injection Engine (shared for both Root Target and Grandchildren)
// ---------------------------------------------------------------------------

typedef enum InjectOutcome {
  kInjectOk = 0,
  kInjectBlockedByAcg = 1,
  kInjectFailed = 2,
} InjectOutcome;

static void CleanupMonitoredProcess(MonitoredProcess* mp) {
  if (mp->control_view != NULL) {
    UnmapViewOfFile(mp->control_view);
    mp->control_view = NULL;
  }
  if (mp->data_hdr_view != NULL) {
    UnmapViewOfFile((LPCVOID)mp->data_hdr_view);
    mp->data_hdr_view = NULL;
    mp->ring_view = NULL;
  }
  if (mp->h_control_sec != NULL) {
    CloseHandle(mp->h_control_sec);
    mp->h_control_sec = NULL;
  }
  if (mp->h_data_sec != NULL) {
    CloseHandle(mp->h_data_sec);
    mp->h_data_sec = NULL;
  }
  if (mp->h_data_ready_evt != NULL) {
    CloseHandle(mp->h_data_ready_evt);
    mp->h_data_ready_evt = NULL;
  }
  if (mp->h_inject_ack_evt != NULL) {
    CloseHandle(mp->h_inject_ack_evt);
    mp->h_inject_ack_evt = NULL;
  }
  if (mp->h_process != NULL) {
    CloseHandle(mp->h_process);
    mp->h_process = NULL;
  }
  mp->active = false;
}

static uint32_t g_control_flags = kSvControlFlagEnableUser32Hook;

static InjectOutcome InjectIntoSuspendedProcess(HANDLE h_process, HANDLE h_thread, DWORD pid,
                                                bool is_root, MonitoredProcess* mp) {
  memset(mp, 0, sizeof(*mp));

  // Proactively honor target ACG (ProhibitDynamicCode) policy and Fail-Open cleanly
  // before allocating any remote stub pages.
  PROCESS_MITIGATION_DYNAMIC_CODE_POLICY acg_pol = {0};
  if (GetProcessMitigationPolicy(h_process, ProcessDynamicCodePolicy, &acg_pol, sizeof(acg_pol)) &&
      acg_pol.ProhibitDynamicCode != 0u) {
    return kInjectBlockedByAcg;
  }

  const bool is_wow64 = IsTargetWow64(h_process);
  const wchar_t* dll_path = is_wow64 ? g_dll_x86_path : g_dll_x64_path;

  uint64_t fn_ldr_load = 0u;
  uint64_t fn_ldr_getp = 0u;
  if (!ResolveTargetNtdllExports(h_process, is_wow64, &fn_ldr_load, &fn_ldr_getp)) {
    printf("[INJECTOR] Failed to resolve target ntdll exports (pid=%lu wow64=%d)\n",
           (unsigned long)pid, (int)is_wow64);
    return kInjectFailed;
  }

  // Allocate remote W^X bootstrap stub page (RW -> write -> RX) FIRST so ACG
  // fails cleanly before creating shared sections/handles.
  void* remote_stub =
      VirtualAllocEx(h_process, NULL, 4096u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
  if (remote_stub == NULL) {
    DWORD err = GetLastError();
    return (err == ERROR_DYNAMIC_CODE_BLOCKED) ? kInjectBlockedByAcg : kInjectFailed;
  }

  uint8_t stub_code[256] = {0};
  size_t stub_len =
      is_wow64 ? BuildApcBootstrapStubX86(stub_code) : BuildApcBootstrapStubX64(stub_code);
  SIZE_T written = 0u;
  if (!WriteProcessMemory(h_process, remote_stub, stub_code, stub_len, &written) ||
      written != stub_len) {
    VirtualFreeEx(h_process, remote_stub, 0u, MEM_RELEASE);
    return kInjectFailed;
  }

  // W^X transition RW -> RX (blocks cleanly under ACG with ERROR_DYNAMIC_CODE_BLOCKED).
  DWORD old_prot = 0u;
  if (!VirtualProtectEx(h_process, remote_stub, 4096u, PAGE_EXECUTE_READ, &old_prot)) {
    DWORD err = GetLastError();
    VirtualFreeEx(h_process, remote_stub, 0u, MEM_RELEASE);
    if (err == ERROR_DYNAMIC_CODE_BLOCKED || err == ERROR_ACCESS_DENIED) {
      return kInjectBlockedByAcg;
    }
    printf("[INJECTOR] VirtualProtectEx RW->RX failed err=%lu\n", (unsigned long)err);
    return kInjectFailed;
  }
  FlushInstructionCache(h_process, remote_stub, stub_len);

  // Register APC bootstrap stub entry out-of-process as a valid CFG call target!
  {
    CFG_CALL_TARGET_INFO cfg_info = {0};
    cfg_info.Offset = 0u;
    cfg_info.Flags = CFG_CALL_TARGET_VALID;
    if (!SetProcessValidCallTargets(h_process, remote_stub, 4096u, 1u, &cfg_info)) {
      DWORD err = GetLastError();
      if (err == ERROR_DYNAMIC_CODE_BLOCKED) {
        VirtualFreeEx(h_process, remote_stub, 0u, MEM_RELEASE);
        return kInjectBlockedByAcg;
      }
      // ERROR_INVALID_PARAMETER is expected when CFG is not enabled on the target.
    }
  }

  // Create unnamed ControlSection (4 KiB) and DataSection (4 KiB + 1 MiB).
  const uint32_t ring_cap = kSvDefaultRingCapacityBytes;
  const uint32_t data_total_bytes = kSvDataRingHeaderSizeBytes + ring_cap;

  HANDLE h_ctrl_sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0u,
                                         kSvControlPageSizeBytes, NULL);
  HANDLE h_data_sec =
      CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0u, data_total_bytes, NULL);
  HANDLE h_ready_evt = CreateEventW(NULL, FALSE, FALSE, NULL);
  HANDLE h_ack_evt = CreateEventW(NULL, FALSE, FALSE, NULL);
  if (h_ctrl_sec == NULL || h_data_sec == NULL || h_ready_evt == NULL || h_ack_evt == NULL) {
    if (h_ctrl_sec != NULL)
      CloseHandle(h_ctrl_sec);
    if (h_data_sec != NULL)
      CloseHandle(h_data_sec);
    if (h_ready_evt != NULL)
      CloseHandle(h_ready_evt);
    if (h_ack_evt != NULL)
      CloseHandle(h_ack_evt);
    VirtualFreeEx(h_process, remote_stub, 0u, MEM_RELEASE);
    return kInjectFailed;
  }

  // Initialize ControlPage (RW in consumer) and DataRingHeader (init RW, then re-map RO in
  // consumer!).
  SvControlPage* ctrl_view =
      (SvControlPage*)MapViewOfFile(h_ctrl_sec, FILE_MAP_WRITE, 0u, 0u, kSvControlPageSizeBytes);
  SvDataRingHeader* data_init_view =
      (SvDataRingHeader*)MapViewOfFile(h_data_sec, FILE_MAP_WRITE, 0u, 0u, data_total_bytes);
  if (ctrl_view == NULL || data_init_view == NULL) {
    if (ctrl_view != NULL)
      UnmapViewOfFile(ctrl_view);
    if (data_init_view != NULL)
      UnmapViewOfFile(data_init_view);
    CloseHandle(h_ctrl_sec);
    CloseHandle(h_data_sec);
    CloseHandle(h_ready_evt);
    CloseHandle(h_ack_evt);
    VirtualFreeEx(h_process, remote_stub, 0u, MEM_RELEASE);
    return kInjectFailed;
  }

  memset(ctrl_view, 0, sizeof(*ctrl_view));
  ctrl_view->magic = kSvControlPageMagic;
  ctrl_view->version = kSvHookAbiVersion;
  ctrl_view->target_pid = (uint32_t)pid;
  ctrl_view->flags = g_control_flags;
  ctrl_view->enabled_categories_mask = kSvCategoryMaskAll;

  memset(data_init_view, 0, kSvDataRingHeaderSizeBytes);
  data_init_view->magic = kSvDataRingMagic;
  data_init_view->version = kSvHookAbiVersion;
  data_init_view->ring_capacity = ring_cap;
  data_init_view->target_arch = is_wow64 ? 32u : 64u;

  // Unmap RW init view and re-map DataRing strictly PAGE_READONLY in consumer!
  UnmapViewOfFile(data_init_view);
  const SvDataRingHeader* data_ro_view =
      (const SvDataRingHeader*)MapViewOfFile(h_data_sec, FILE_MAP_READ, 0u, 0u, data_total_bytes);
  if (data_ro_view == NULL) {
    UnmapViewOfFile(ctrl_view);
    CloseHandle(h_ctrl_sec);
    CloseHandle(h_data_sec);
    CloseHandle(h_ready_evt);
    CloseHandle(h_ack_evt);
    VirtualFreeEx(h_process, remote_stub, 0u, MEM_RELEASE);
    return kInjectFailed;
  }

  // Duplicate minimal-access non-inheritable handles into target process.
  HANDLE remote_ctrl_sec = NULL;
  HANDLE remote_data_sec = NULL;
  HANDLE remote_ready_evt = NULL;
  HANDLE remote_ack_evt = NULL;
  const HANDLE self = GetCurrentProcess();

  bool dup_ok =
      DuplicateHandle(self, h_ctrl_sec, h_process, &remote_ctrl_sec, FILE_MAP_READ, FALSE, 0u) &&
      DuplicateHandle(self, h_data_sec, h_process, &remote_data_sec, FILE_MAP_READ | FILE_MAP_WRITE,
                      FALSE, 0u) &&
      DuplicateHandle(self, h_ready_evt, h_process, &remote_ready_evt, EVENT_MODIFY_STATE, FALSE,
                      0u) &&
      DuplicateHandle(self, h_ack_evt, h_process, &remote_ack_evt, SYNCHRONIZE, FALSE, 0u);
  if (!dup_ok) {
    UnmapViewOfFile(ctrl_view);
    UnmapViewOfFile((LPCVOID)data_ro_view);
    CloseHandle(h_ctrl_sec);
    CloseHandle(h_data_sec);
    CloseHandle(h_ready_evt);
    CloseHandle(h_ack_evt);
    VirtualFreeEx(h_process, remote_stub, 0u, MEM_RELEASE);
    return kInjectFailed;
  }

  // Allocate and populate remote SvBootstrapBlock (RW data page).
  void* remote_block =
      VirtualAllocEx(h_process, NULL, 4096u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
  if (remote_block == NULL) {
    UnmapViewOfFile(ctrl_view);
    UnmapViewOfFile((LPCVOID)data_ro_view);
    CloseHandle(h_ctrl_sec);
    CloseHandle(h_data_sec);
    CloseHandle(h_ready_evt);
    CloseHandle(h_ack_evt);
    VirtualFreeEx(h_process, remote_stub, 0u, MEM_RELEASE);
    return kInjectFailed;
  }

  SvBootstrapBlock block = {0};
  block.magic = kSvBootstrapMagic;
  block.version = kSvHookAbiVersion;
  block.struct_size = (uint32_t)sizeof(SvBootstrapBlock);
  block.init_flags = kSvBootstrapFlagNone;
  block.control_section_handle = (uint64_t)(uintptr_t)remote_ctrl_sec;
  block.data_section_handle = (uint64_t)(uintptr_t)remote_data_sec;
  block.data_ready_event_handle = (uint64_t)(uintptr_t)remote_ready_evt;
  block.inject_ack_event_handle = (uint64_t)(uintptr_t)remote_ack_evt;
  block.fn_ldr_load_dll = fn_ldr_load;
  block.fn_ldr_get_procedure_address = fn_ldr_getp;
  block.self_stub_base = (uint64_t)(uintptr_t)remote_stub;

  const size_t path_chars = wcslen(dll_path);
  block.dll_path_length_bytes = (uint32_t)(path_chars * sizeof(uint16_t));
  memcpy(block.dll_path_buf, dll_path, (path_chars + 1u) * sizeof(uint16_t));

  if (!WriteProcessMemory(h_process, remote_block, &block, sizeof(block), &written) ||
      written != sizeof(block)) {
    VirtualFreeEx(h_process, remote_block, 0u, MEM_RELEASE);
    VirtualFreeEx(h_process, remote_stub, 0u, MEM_RELEASE);
    UnmapViewOfFile(ctrl_view);
    UnmapViewOfFile((LPCVOID)data_ro_view);
    CloseHandle(h_ctrl_sec);
    CloseHandle(h_data_sec);
    CloseHandle(h_ready_evt);
    CloseHandle(h_ack_evt);
    return kInjectFailed;
  }

  // Queue Early-Bird APC via NtQueueApcThread (x64) or RtlQueueApcWow64Thread (WoW64).
  NTSTATUS apc_st = is_wow64
                        ? RtlQueueApcWow64Thread(h_thread, remote_stub, remote_block, NULL, NULL)
                        : NtQueueApcThread(h_thread, remote_stub, remote_block, NULL, NULL);
  if (apc_st < 0) {
    printf("[INJECTOR] QueueApc failed status=0x%08lX (wow64=%d)\n", (unsigned long)apc_st,
           (int)is_wow64);
    VirtualFreeEx(h_process, remote_block, 0u, MEM_RELEASE);
    VirtualFreeEx(h_process, remote_stub, 0u, MEM_RELEASE);
    UnmapViewOfFile(ctrl_view);
    UnmapViewOfFile((LPCVOID)data_ro_view);
    CloseHandle(h_ctrl_sec);
    CloseHandle(h_data_sec);
    CloseHandle(h_ready_evt);
    CloseHandle(h_ack_evt);
    return kInjectFailed;
  }

  // Retain a duplicated handle to monitor process exit.
  HANDLE dup_proc = NULL;
  (void)DuplicateHandle(self, h_process, self, &dup_proc, PROCESS_ALL_ACCESS, FALSE, 0u);

  mp->active = true;
  mp->is_root = is_root;
  mp->is_wow64 = is_wow64;
  mp->pid = pid;
  mp->h_process = dup_proc;
  mp->h_control_sec = h_ctrl_sec;
  mp->h_data_sec = h_data_sec;
  mp->h_data_ready_evt = h_ready_evt;
  mp->h_inject_ack_evt = h_ack_evt;
  mp->control_view = ctrl_view;
  mp->data_hdr_view = data_ro_view;
  mp->ring_view = ((const uint8_t*)data_ro_view) + kSvDataRingHeaderSizeBytes;
  mp->ring_capacity = ring_cap;
  mp->read_cursor = 0u;
  mp->last_child_seq_handled = 0u;
  mp->remote_stub = remote_stub;
  mp->remote_block = remote_block;
  mp->fn_ldr_load = fn_ldr_load;
  mp->fn_ldr_getp = fn_ldr_getp;
  return kInjectOk;
}

// Handles ChildInjectSlot for a parent process.
// CRITICAL B2 COMPLIANCE: NEVER calls ResumeThread on the grandchild!
static void HandleChildInjectSlot(MonitoredProcess* parent,
                                  MonitoredProcess pool[kMaxMonitoredProcesses]) {
  if (!parent->active || parent->data_hdr_view == NULL || parent->control_view == NULL) {
    return;
  }

  const uint32_t req_seq =
      (uint32_t)ReadAcquire((volatile const LONG*)&parent->data_hdr_view->child_request_seq);
  const uint32_t lock_before =
      (uint32_t)ReadAcquire((volatile const LONG*)&parent->data_hdr_view->child_lock);
  if (req_seq == 0u || (req_seq & 1u) != 0u || lock_before == 0u ||
      (int32_t)(req_seq - parent->last_child_seq_handled) <= 0) {
    return;
  }

  const uint32_t child_pid = parent->data_hdr_view->child_pid;
  const uint32_t child_tid = parent->data_hdr_view->child_tid;
  const uint32_t child_is_wow64 = parent->data_hdr_view->child_is_wow64;
  const uint64_t raw_child_proc = parent->data_hdr_view->child_process_handle;
  const uint64_t raw_child_thread = parent->data_hdr_view->child_thread_handle;

  MemoryBarrier();
  const uint32_t req_seq_after =
      (uint32_t)ReadAcquire((volatile const LONG*)&parent->data_hdr_view->child_request_seq);
  const uint32_t lock_after =
      (uint32_t)ReadAcquire((volatile const LONG*)&parent->data_hdr_view->child_lock);
  if (req_seq_after != req_seq || lock_after == 0u) {
    return;
  }
  (void)child_is_wow64;

  HANDLE h_child_proc = NULL;
  HANDLE h_child_thread = NULL;

  // Duplicate child handles from parent process (or open by PID/TID as fallback).
  if (parent->h_process != NULL && raw_child_proc != 0u && raw_child_thread != 0u) {
    (void)DuplicateHandle(parent->h_process, (HANDLE)(uintptr_t)raw_child_proc, GetCurrentProcess(),
                          &h_child_proc, PROCESS_ALL_ACCESS, FALSE, 0u);
    (void)DuplicateHandle(parent->h_process, (HANDLE)(uintptr_t)raw_child_thread,
                          GetCurrentProcess(), &h_child_thread, THREAD_ALL_ACCESS, FALSE, 0u);
  }
  if (h_child_proc == NULL && child_pid != 0u) {
    h_child_proc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, child_pid);
  }
  if (h_child_thread == NULL && child_tid != 0u) {
    h_child_thread = OpenThread(THREAD_ALL_ACCESS, FALSE, child_tid);
  }

  if (h_child_proc != NULL && h_child_thread != NULL) {
    for (int i = 0; i < kMaxMonitoredProcesses; ++i) {
      if (!pool[i].active) {
        InjectOutcome out =
            InjectIntoSuspendedProcess(h_child_proc, h_child_thread, child_pid, false, &pool[i]);
        printf(
            "[INJECTOR] Grandchild pid=%u tid=%u wow64=%u inject_outcome=%d (NO ResumeThread!)\n",
            child_pid, child_tid, parent->data_hdr_view->child_is_wow64, (int)out);
        fflush(stdout);
        break;
      }
    }
  }

  if (h_child_thread != NULL) {
    CloseHandle(h_child_thread);
  }
  if (h_child_proc != NULL) {
    CloseHandle(h_child_proc);
  }

  // Acknowledge monotonic sequence in RO-to-target ControlPage and pulse InjectAckEvent.
  parent->last_child_seq_handled = req_seq;
  WriteRelease((volatile LONG*)&parent->control_view->last_inject_ack_seq, (LONG)req_seq);
  (void)SetEvent(parent->h_inject_ack_evt);
}

// ---------------------------------------------------------------------------
// Untrusted Ring Consumer Adversarial Fuzz Tests
// ---------------------------------------------------------------------------

static bool RunUntrustedRingFuzzTests(void) {
  const uint32_t cap = 4096u;
  uint8_t* buf = (uint8_t*)calloc(1u, cap);
  if (buf == NULL) {
    return false;
  }

  // Case 1: total_size = 0 (infinite loop attack).
  {
    SvRingRecordHeader* hdr = (SvRingRecordHeader*)buf;
    hdr->total_size = 0u;
    hdr->record_kind = (uint16_t)kSvRecordKindApiEvent;
    hdr->commit_pos = 1u;
    uint64_t cur = 0u;
    InjStats st = {0};
    bool tampered = false;
    if (ValidateAndConsumeRecord(buf, cap, &cur, 128u, &st, &tampered) || !tampered) {
      free(buf);
      return false;
    }
  }

  // Case 2: total_size = UINT32_MAX (integer overflow / OOB read attack).
  {
    SvRingRecordHeader* hdr = (SvRingRecordHeader*)buf;
    hdr->total_size = UINT32_MAX;
    hdr->record_kind = (uint16_t)kSvRecordKindApiEvent;
    hdr->commit_pos = 1u;
    uint64_t cur = 0u;
    InjStats st = {0};
    bool tampered = false;
    if (ValidateAndConsumeRecord(buf, cap, &cur, 128u, &st, &tampered) || !tampered) {
      free(buf);
      return false;
    }
  }

  // Case 3: arg1_len exceeds record tail (buffer over-read attack).
  {
    memset(buf, 0, cap);
    SvRingRecordHeader* hdr = (SvRingRecordHeader*)buf;
    SvApiEventRecord* body = (SvApiEventRecord*)(buf + sizeof(SvRingRecordHeader));
    hdr->total_size = 80u;
    hdr->record_kind = (uint16_t)kSvRecordKindApiEvent;
    hdr->commit_pos = 1u;
    body->arg1_len = 500u;  // Exceeds 80 - 24 - 48 = 8 bytes!
    uint64_t cur = 0u;
    InjStats st = {0};
    bool tampered = false;
    if (ValidateAndConsumeRecord(buf, cap, &cur, 128u, &st, &tampered) || !tampered) {
      free(buf);
      return false;
    }
  }

  // Case 4: write_reserve ahead by > capacity (cursor wrap forgery).
  {
    uint64_t cur = 0u;
    InjStats st = {0};
    bool tampered = false;
    if (ValidateAndConsumeRecord(buf, cap, &cur, (uint64_t)cap + 64u, &st, &tampered) ||
        !tampered) {
      free(buf);
      return false;
    }
  }

  // Case 5: stale-lap commit_pos mismatch (must NOT consume, must NOT flag tamper).
  {
    memset(buf, 0, cap);
    SvRingRecordHeader* hdr = (SvRingRecordHeader*)buf;
    hdr->total_size = 80u;
    hdr->record_kind = (uint16_t)kSvRecordKindApiEvent;
    hdr->commit_pos = 1u;  // From lap 0, while consumer expects lap 1 (4096 + 1)!
    uint64_t cur = 4096u;
    InjStats st = {0};
    bool tampered = false;
    if (ValidateAndConsumeRecord(buf, cap, &cur, 4200u, &st, &tampered) || tampered) {
      free(buf);
      return false;
    }
  }

  // Case 6: malformed MemoryPayloadRecord claiming captured_bytes > available tail.
  {
    memset(buf, 0, cap);
    SvRingRecordHeader* hdr = (SvRingRecordHeader*)buf;
    SvMemoryPayloadRecord* mem = (SvMemoryPayloadRecord*)(buf + sizeof(SvRingRecordHeader));
    hdr->total_size = 96u;
    hdr->record_kind = (uint16_t)kSvRecordKindMemoryPayload;
    hdr->commit_pos = 1u;
    mem->captured_bytes = 2048u;  // Exceeds 96 - 24 - 48 = 24 bytes!
    uint64_t cur = 0u;
    InjStats st = {0};
    bool tampered = false;
    if (ValidateAndConsumeRecord(buf, cap, &cur, 128u, &st, &tampered) || !tampered) {
      free(buf);
      return false;
    }
  }

  // Case 7: malformed SecuritySignalRecord claiming detail_len > available tail.
  {
    memset(buf, 0, cap);
    SvRingRecordHeader* hdr = (SvRingRecordHeader*)buf;
    SvSecuritySignalRecord* sig = (SvSecuritySignalRecord*)(buf + sizeof(SvRingRecordHeader));
    hdr->total_size = 72u;
    hdr->record_kind = (uint16_t)kSvRecordKindSecuritySignal;
    hdr->commit_pos = 1u;
    sig->detail_len = 256u;  // Exceeds 72 - 24 - 40 = 8 bytes!
    uint64_t cur = 0u;
    InjStats st = {0};
    bool tampered = false;
    if (ValidateAndConsumeRecord(buf, cap, &cur, 128u, &st, &tampered) || !tampered) {
      free(buf);
      return false;
    }
  }

  free(buf);
  printf("[FUZZ] Untrusted ring consumer fuzz tests (7 adversarial cases): PASS\n");
  return true;
}

static bool DeriveHookDllPaths(void) {
  wchar_t self_path[MAX_PATH] = {0};
  if (GetModuleFileNameW(NULL, self_path, MAX_PATH) == 0u) {
    return false;
  }
  wchar_t* slash = wcsrchr(self_path, L'\\');
  if (slash == NULL) {
    return false;
  }
  *(slash + 1) = L'\0';
  (void)swprintf_s(g_dll_x64_path, MAX_PATH, L"%sSandvisor.Hook.x64.dll", self_path);
  (void)swprintf_s(g_dll_x86_path, MAX_PATH, L"%sSandvisor.Hook.x86.dll", self_path);
  return true;
}

int wmain(int argc, wchar_t* argv[]) {
  setvbuf(stdout, NULL, _IONBF, 0);
  if (!DeriveHookDllPaths()) {
    printf("[INJECTOR] Initialization failed.\n");
    return 1;
  }

  if (argc < 2) {
    printf(
        "Usage: sv_poc_injector.exe <target_exe> [--cfg] [--acg] [--fuzz-only] [--v4-hooks] "
        "[--no-user32]\n");
    return 2;
  }

  bool enable_cfg = false;
  bool enable_acg = false;
  bool fuzz_only = false;
  bool v4_hooks = false;
  bool no_user32 = false;
  const wchar_t* target_exe = NULL;

  for (int i = 1; i < argc; ++i) {
    if (wcscmp(argv[i], L"--cfg") == 0) {
      enable_cfg = true;
    } else if (wcscmp(argv[i], L"--acg") == 0) {
      enable_acg = true;
    } else if (wcscmp(argv[i], L"--fuzz-only") == 0) {
      fuzz_only = true;
    } else if (wcscmp(argv[i], L"--v4-hooks") == 0) {
      v4_hooks = true;
    } else if (wcscmp(argv[i], L"--no-user32") == 0) {
      no_user32 = true;
    } else if (target_exe == NULL) {
      target_exe = argv[i];
    }
  }
  g_control_flags = no_user32 ? kSvControlFlagNone : kSvControlFlagEnableUser32Hook;

  if (!RunUntrustedRingFuzzTests()) {
    printf("[INJECTOR] FAIL: Untrusted ring fuzz tests failed!\n");
    return 1;
  }
  if (fuzz_only) {
    return 0;
  }
  if (target_exe == NULL) {
    printf("[INJECTOR] Missing target_exe.\n");
    return 2;
  }

  wchar_t cmd_line[MAX_PATH + 64] = {0};
  if (v4_hooks) {
    (void)swprintf_s(cmd_line, MAX_PATH + 64, L"\"%s\" --v4-hooks", target_exe);
  } else if (enable_acg) {
    (void)swprintf_s(cmd_line, MAX_PATH + 64, L"\"%s\" --quick", target_exe);
  } else {
    (void)swprintf_s(cmd_line, MAX_PATH + 64, L"\"%s\"", target_exe);
  }

  STARTUPINFOEXW siex = {0};
  siex.StartupInfo.cb = sizeof(siex);
  SIZE_T attr_size = 0u;
  DWORD64 mitigation_policy = 0u;
  if (enable_cfg) {
    mitigation_policy |= PROCESS_CREATION_MITIGATION_POLICY_CONTROL_FLOW_GUARD_ALWAYS_ON;
  }
  if (enable_acg) {
    mitigation_policy |= PROCESS_CREATION_MITIGATION_POLICY_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON;
  }

  LPPROC_THREAD_ATTRIBUTE_LIST attr_list = NULL;
  if (mitigation_policy != 0u) {
    (void)InitializeProcThreadAttributeList(NULL, 1u, 0u, &attr_size);
    attr_list = (LPPROC_THREAD_ATTRIBUTE_LIST)malloc(attr_size);
    if (attr_list == NULL || !InitializeProcThreadAttributeList(attr_list, 1u, 0u, &attr_size) ||
        !UpdateProcThreadAttribute(attr_list, 0u, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
                                   &mitigation_policy, sizeof(mitigation_policy), NULL, NULL)) {
      printf("[INJECTOR] Failed to configure mitigation policy attribute list.\n");
      free(attr_list);
      return 1;
    }
    siex.lpAttributeList = attr_list;
  }

  PROCESS_INFORMATION pi = {0};
  const DWORD creation_flags = CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT;
  if (!CreateProcessW(target_exe, cmd_line, NULL, NULL, FALSE, creation_flags, NULL, NULL,
                      &siex.StartupInfo, &pi)) {
    printf("[INJECTOR] CreateProcessW failed err=%lu\n", (unsigned long)GetLastError());
    if (attr_list != NULL) {
      DeleteProcThreadAttributeList(attr_list);
      free(attr_list);
    }
    return 1;
  }

  if (attr_list != NULL) {
    DeleteProcThreadAttributeList(attr_list);
    free(attr_list);
  }

  MonitoredProcess pool[kMaxMonitoredProcesses];
  memset(pool, 0, sizeof(pool));

  InjectOutcome outcome =
      InjectIntoSuspendedProcess(pi.hProcess, pi.hThread, pi.dwProcessId, true, &pool[0]);

  if (enable_acg) {
    // Under strict ACG, dynamic W^X stub creation must fail cleanly and Fail-Open!
    (void)ResumeThread(pi.hThread);
    DWORD wr = WaitForSingleObject(pi.hProcess, 15000u);
    DWORD exit_code = 0xFFFFFFFFu;
    if (wr == WAIT_OBJECT_0) {
      (void)GetExitCodeProcess(pi.hProcess, &exit_code);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CleanupMonitoredProcess(&pool[0]);

    const bool pass = (outcome == kInjectBlockedByAcg && wr == WAIT_OBJECT_0 && exit_code == 0u);
    printf("[INJECTOR] ACG mode: outcome=%d (expected %d=BlockedByAcg) target_exit=%lu => %s\n",
           (int)outcome, (int)kInjectBlockedByAcg, (unsigned long)exit_code,
           pass ? "PASS" : "FAIL");
    return pass ? 0 : 1;
  }

  if (outcome != kInjectOk) {
    printf("[INJECTOR] FAIL: Injection failed outcome=%d\n", (int)outcome);
    TerminateProcess(pi.hProcess, 99u);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 1;
  }

  // Resume initial root process (root only! Never resume grandchildren!).
  (void)ResumeThread(pi.hThread);
  CloseHandle(pi.hThread);

  // Event loop draining MPSC rings and servicing ChildInjectSlot until all monitored processes
  // exit.
  const ULONGLONG start_ms = GetTickCount64();
  for (;;) {
    bool any_alive = false;
    HANDLE wait_handles[kMaxMonitoredProcesses * 2];
    DWORD wait_count = 0u;

    for (int i = 0; i < kMaxMonitoredProcesses; ++i) {
      if (!pool[i].active) {
        continue;
      }
      DrainProcessRing(&pool[i]);
      HandleChildInjectSlot(&pool[i], pool);

      if (pool[i].h_process != NULL && WaitForSingleObject(pool[i].h_process, 0u) == WAIT_TIMEOUT) {
        any_alive = true;
        if (pool[i].stats.hook_init_events >= 1u) {
          if (!pool[i].remote_block_freed && pool[i].remote_block != NULL) {
            MEMORY_BASIC_INFORMATION mbi = {0};
            if (VirtualQueryEx(pool[i].h_process, pool[i].remote_block, &mbi, sizeof(mbi)) > 0u &&
                mbi.State == MEM_FREE) {
              pool[i].remote_block_freed = true;
            }
          }
          if (!pool[i].remote_stub_freed && pool[i].remote_stub != NULL) {
            MEMORY_BASIC_INFORMATION mbi = {0};
            if (VirtualQueryEx(pool[i].h_process, pool[i].remote_stub, &mbi, sizeof(mbi)) > 0u &&
                mbi.State == MEM_FREE) {
              pool[i].remote_stub_freed = true;
            }
          }
        }
        if (pool[i].h_data_ready_evt != NULL && wait_count < (kMaxMonitoredProcesses * 2)) {
          wait_handles[wait_count++] = pool[i].h_data_ready_evt;
        }
        if (wait_count < (kMaxMonitoredProcesses * 2)) {
          wait_handles[wait_count++] = pool[i].h_process;
        }
      }
    }

    if (!any_alive) {
      break;
    }
    if (GetTickCount64() - start_ms > 30000u) {
      printf("[INJECTOR] TIMEOUT waiting for monitored processes.\n");
      for (int i = 0; i < kMaxMonitoredProcesses; ++i) {
        if (pool[i].active && pool[i].h_process != NULL) {
          (void)TerminateProcess(pool[i].h_process, 0xDEADu);
        }
      }
      break;
    }

    if (wait_count > 0u) {
      (void)WaitForMultipleObjects(wait_count, wait_handles, FALSE, 25u);
    } else {
      Sleep(5u);
    }
  }

  // Final drain after exit.
  for (int i = 0; i < kMaxMonitoredProcesses; ++i) {
    if (pool[i].active) {
      DrainProcessRing(&pool[i]);
    }
  }

  DWORD root_exit = 0xFFFFFFFFu;
  (void)GetExitCodeProcess(pi.hProcess, &root_exit);
  CloseHandle(pi.hProcess);

  const MonitoredProcess* root = &pool[0];
  int grandchild_count = 0;
  bool raised_handles_match = false;
  InjStats gc_totals = {0};
  for (int i = 1; i < kMaxMonitoredProcesses; ++i) {
    if (pool[i].active) {
      grandchild_count++;
      if (root->stats.raised_handle_events == 2u &&
          root->stats.raised_handle_pids[0] == pool[i].pid &&
          root->stats.raised_handle_pids[1] == pool[i].pid) {
        raised_handles_match = true;
      }
      gc_totals.total_events += pool[i].stats.total_events;
      gc_totals.hook_init_events += pool[i].stats.hook_init_events;
      gc_totals.nt_create_file_events += pool[i].stats.nt_create_file_events;
      gc_totals.nt_protect_vm_events += pool[i].stats.nt_protect_vm_events;
      gc_totals.get_system_metrics_events += pool[i].stats.get_system_metrics_events;
      gc_totals.anti_rdp_probes += pool[i].stats.anti_rdp_probes;
      if (pool[i].stats.saw_grandchild_marker) {
        gc_totals.saw_grandchild_marker = true;
      }
    }
  }

  const uint64_t root_dropped =
      (root->data_hdr_view != NULL) ? root->data_hdr_view->dropped_events : 0u;
  const uint32_t root_hooks =
      (root->data_hdr_view != NULL) ? root->data_hdr_view->hooks_installed_count : 0u;
  const uint64_t root_abi_hash =
      (root->data_hdr_view != NULL) ? root->data_hdr_view->generated_abi_hash : 0u;
  const bool abi_hash_match = (root_abi_hash == kSvGeneratedAbiHash);
  if (root_exit != 0u) {
    printf(
        "[DIAG] stub=%p(freed=%d) block=%p(freed=%d) ldrLoad=0x%llX ldrGetP=0x%llX "
        "hdrInitStatus=0x%08lX\n",
        root->remote_stub, (int)root->remote_stub_freed, root->remote_block,
        (int)root->remote_block_freed, (unsigned long long)root->fn_ldr_load,
        (unsigned long long)root->fn_ldr_getp,
        (unsigned long)((root->data_hdr_view != NULL) ? root->data_hdr_view->init_status : 0));
  }

  if (v4_hooks) {
    const bool user32_ok =
        no_user32 ? (root->stats.v4_set_windows_hook_a_events == 0u)
                  : (root->stats.v4_set_windows_hook_a_events >= 1u);
    const bool v4_pass =
        (root_exit == 0u) && abi_hash_match && root->remote_block_freed &&
        root->remote_stub_freed && (root->stats.ring_tamper_rejects == 0u) &&
        (root->stats.hook_init_events >= 1u) && (root->stats.v4_veh_app_events >= 1u) &&
        (root->stats.v4_veh_unbacked_events >= 1u) && (root->stats.sig_rw_to_rx >= 1u) &&
        (root->stats.v4_nt_unload_driver_events >= 2u) && root->stats.saw_v4_unload_driver_path &&
        (root->stats.bad_pointer_recoveries >= 1u) &&
        (root->stats.v4_nt_duplicate_token_events >= 1u) &&
        (root->stats.v4_set_thread_token_events >= 2u) &&
        (root->stats.v4_create_proc_token_w_events >= 1u) && root->stats.saw_v4_cpwt_path &&
        user32_ok && (root->stats.v4_create_service_a_events >= 1u) &&
        root->stats.saw_v4_create_service_a_name && (root->stats.v4_url_download_a_events >= 1u) &&
        root->stats.saw_v4_url_download_a_url &&
        (root->stats.v4_internet_connect_a_events >= 1u) &&
        root->stats.saw_v4_internet_connect_a_port &&
        (root->stats.v4_http_send_req_a_events >= 1u) && root->stats.saw_v4_http_send_req_a_hdr;
    printf(
        "\n=== Sandvisor.Hook Detection v4 10-Hook Verification (%s%s) ===\n"
        "Root PID=%lu Exit=%lu ActiveHooks=%u AbiHash=0x%016llX(match=%d) Tamper=%llu\n"
        "  VEH: app=%llu unbacked=%llu RwToRxSig=%llu\n"
        "  NtUnloadDriver=%llu(path=%d,badPtr=%llu) NtDuplicateToken=%llu SetThreadToken=%llu\n"
        "  CreateProcessWithTokenW=%llu(path=%d) SetWindowsHookExA=%llu(user32=%d) "
        "CreateServiceA=%llu(name=%d)\n"
        "  URLDownloadToFileA=%llu(url=%d) InternetConnectA=%llu(host+port=%d) "
        "HttpSendRequestA=%llu(hdr+len=%d)\n"
        "VERDICT: %s\n",
        root->is_wow64 ? "x86-WoW64" : "x64", no_user32 ? " [no-user32]" : "",
        (unsigned long)root->pid, (unsigned long)root_exit, root_hooks,
        (unsigned long long)root_abi_hash, (int)abi_hash_match,
        (unsigned long long)root->stats.ring_tamper_rejects,
        (unsigned long long)root->stats.v4_veh_app_events,
        (unsigned long long)root->stats.v4_veh_unbacked_events,
        (unsigned long long)root->stats.sig_rw_to_rx,
        (unsigned long long)root->stats.v4_nt_unload_driver_events,
        (int)root->stats.saw_v4_unload_driver_path,
        (unsigned long long)root->stats.bad_pointer_recoveries,
        (unsigned long long)root->stats.v4_nt_duplicate_token_events,
        (unsigned long long)root->stats.v4_set_thread_token_events,
        (unsigned long long)root->stats.v4_create_proc_token_w_events,
        (int)root->stats.saw_v4_cpwt_path,
        (unsigned long long)root->stats.v4_set_windows_hook_a_events, no_user32 ? 0 : 1,
        (unsigned long long)root->stats.v4_create_service_a_events,
        (int)root->stats.saw_v4_create_service_a_name,
        (unsigned long long)root->stats.v4_url_download_a_events,
        (int)root->stats.saw_v4_url_download_a_url,
        (unsigned long long)root->stats.v4_internet_connect_a_events,
        (int)root->stats.saw_v4_internet_connect_a_port,
        (unsigned long long)root->stats.v4_http_send_req_a_events,
        (int)root->stats.saw_v4_http_send_req_a_hdr, v4_pass ? "PASS" : "FAIL");
    for (int i = 0; i < kMaxMonitoredProcesses; ++i) {
      if (pool[i].active) {
        CleanupMonitoredProcess(&pool[i]);
      }
    }
    return v4_pass ? 0 : 1;
  }

  printf(
      "\n=== Sandvisor.Hook Phase 3/4 Verification Summary (%s%s) ===\n"
      "Root PID=%lu Exit=%lu ActiveHooks=%u AbiHash=0x%016llX(match=%d) "
      "BlockFreed=%d StubFreed=%d TotalEvents=%llu "
      "TlvEvents=%llu MemPayloads=%llu(MZ=%llu) "
      "Signals=%llu PadWraps=%llu Dropped=%llu Tamper=%llu\n"
      "  Process:  HookInit=%llu NtCreateUserProcess=%llu CreateProcessInternalW=%llu "
      "NtResumeThread=%llu\n"
      "  File/Reg: NtCreateFile=%llu Registry=%llu RootDevProbes=%llu SehBadPtrRecovered=%llu\n"
      "  Memory:   NtProtectVM=%llu RwToRxSignals=%llu\n"
      "  Crypto:   BCryptHash=%llu BCryptGenKey=%llu BCryptEncrypt=%llu\n"
      "  OpenSSL:  SNI=%llu(matched=%d) SSL_write=%llu SSL_read=%llu\n"
      "  NSS:      PR_Write=%llu PR_Read=%llu\n"
      "  Evasion:  GetSystemMetrics=%llu AntiRdpSig=%llu FirmwareTable=%llu AntiVmFwSig=%llu "
      "AntiVmRootSig=%llu IsDebuggerPresent=%llu AntiDbgSig=%llu\n"
      "  Unhook:   KnownDllsOpen=%llu KnownDllsSig=%llu HookTamperSig=%llu\n"
      "Grandchildren=%d TotalEvents=%llu HookInit=%llu NtCreateFile=%llu NtProtectVM=%llu "
      "GetSystemMetrics=%llu SawMarker=%d RaisedHandles=%llu(matched=%d)\n",
      root->is_wow64 ? "x86-WoW64" : "x64", enable_cfg ? " + CFG-STRICT" : "",
      (unsigned long)root->pid, (unsigned long)root_exit, root_hooks,
      (unsigned long long)root_abi_hash, (int)abi_hash_match, (int)root->remote_block_freed,
      (int)root->remote_stub_freed, (unsigned long long)root->stats.total_events,
      (unsigned long long)root->stats.tlv_events, (unsigned long long)root->stats.memory_payloads,
      (unsigned long long)root->stats.memory_payload_mz_verified,
      (unsigned long long)root->stats.security_signals, (unsigned long long)root->stats.pad_wraps,
      (unsigned long long)root_dropped, (unsigned long long)root->stats.ring_tamper_rejects,
      (unsigned long long)root->stats.hook_init_events,
      (unsigned long long)root->stats.nt_create_user_process_events,
      (unsigned long long)root->stats.create_process_internal_events,
      (unsigned long long)root->stats.nt_resume_thread_events,
      (unsigned long long)root->stats.nt_create_file_events,
      (unsigned long long)root->stats.registry_events,
      (unsigned long long)root->stats.root_device_probes,
      (unsigned long long)root->stats.bad_pointer_recoveries,
      (unsigned long long)root->stats.nt_protect_vm_events,
      (unsigned long long)root->stats.sig_rw_to_rx, (unsigned long long)root->stats.cng_hash_events,
      (unsigned long long)root->stats.cng_gen_key_events,
      (unsigned long long)root->stats.cng_encrypt_events,
      (unsigned long long)root->stats.openssl_sni_events, (int)root->stats.saw_openssl_sni_value,
      (unsigned long long)root->stats.openssl_write_events,
      (unsigned long long)root->stats.openssl_read_events,
      (unsigned long long)root->stats.nss_write_events,
      (unsigned long long)root->stats.nss_read_events,
      (unsigned long long)root->stats.get_system_metrics_events,
      (unsigned long long)root->stats.sig_anti_rdp,
      (unsigned long long)root->stats.firmware_table_events,
      (unsigned long long)root->stats.sig_anti_vm_firmware,
      (unsigned long long)root->stats.sig_anti_vm_root_dev,
      (unsigned long long)root->stats.is_debugger_present_events,
      (unsigned long long)root->stats.sig_anti_debug,
      (unsigned long long)root->stats.known_dlls_unhook_events,
      (unsigned long long)root->stats.sig_known_dlls,
      (unsigned long long)root->stats.sig_hook_tampered, grandchild_count,
      (unsigned long long)gc_totals.total_events, (unsigned long long)gc_totals.hook_init_events,
      (unsigned long long)gc_totals.nt_create_file_events,
      (unsigned long long)gc_totals.nt_protect_vm_events,
      (unsigned long long)gc_totals.get_system_metrics_events, (int)gc_totals.saw_grandchild_marker,
      (unsigned long long)root->stats.raised_handle_events, (int)raised_handles_match);

  const bool all_pass =
      (root_exit == 0u) && abi_hash_match && root->remote_block_freed && root->remote_stub_freed &&
      (root->stats.tlv_events >= 100u) && (root->stats.ring_tamper_rejects == 0u) &&
      (root->stats.hook_init_events >= 1u) && (root->stats.nt_create_file_events >= 1000u) &&
      (root->stats.registry_events >= 1u) && (root->stats.nt_protect_vm_events >= 100u) &&
      (root->stats.memory_payload_mz_verified >= 1u) && (root->stats.sig_rw_to_rx >= 1u) &&
      (root->stats.cng_hash_events >= 1u) && (root->stats.cng_gen_key_events >= 1u) &&
      (root->stats.cng_encrypt_events >= 1u) && (root->stats.openssl_sni_events >= 1u) &&
      (root->stats.saw_openssl_sni_value) && (root->stats.openssl_write_events >= 1u) &&
      (root->stats.openssl_read_events >= 1u) && (root->stats.nss_write_events >= 1u) &&
      (root->stats.nss_read_events >= 1u) && (root->stats.nt_create_user_process_events >= 1u) &&
      (root->stats.create_process_internal_events >= 1u) &&
      (root->stats.nt_resume_thread_events >= 1u) &&
      (root->stats.get_system_metrics_events >= 1u) && (root->stats.sig_anti_rdp >= 1u) &&
      (root->stats.firmware_table_events >= 1u) && (root->stats.sig_anti_vm_firmware >= 1u) &&
      (root->stats.sig_anti_vm_root_dev >= 1u) && (root->stats.is_debugger_present_events >= 1u) &&
      (root->stats.sig_anti_debug >= 1u) && (root->stats.known_dlls_unhook_events >= 1u) &&
      (root->stats.sig_known_dlls >= 1u) && (root->stats.sig_hook_tampered == 0u) &&
      (root->stats.bad_pointer_recoveries >= 2u) && (root->stats.pad_wraps >= 1u) &&
      (grandchild_count >= 1) && (gc_totals.hook_init_events >= 1u) &&
      (gc_totals.saw_grandchild_marker) && (gc_totals.get_system_metrics_events >= 1u) &&
      raised_handles_match;

  for (int i = 0; i < kMaxMonitoredProcesses; ++i) {
    if (pool[i].active) {
      CleanupMonitoredProcess(&pool[i]);
    }
  }

  printf("VERDICT: %s\n", all_pass ? "PASS" : "FAIL");
  return all_pass ? 0 : 1;
}
