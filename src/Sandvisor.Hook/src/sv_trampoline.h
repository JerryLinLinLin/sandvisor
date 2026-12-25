#ifndef SANDVISOR_HOOK_SRC_SV_TRAMPOLINE_H_
#define SANDVISOR_HOOK_SRC_SV_TRAMPOLINE_H_

#include <stdbool.h>
#include <stdint.h>

#include <windows.h>

#include <sal.h>
#include <winternl.h>

#ifdef __cplusplus
extern "C" {
#endif

// Zydis v4.1-backed W^X inline hook trampoline engine (x64 & x86 WoW64).
//
// Properties:
// - Strict W^X: trampoline slabs are allocated PAGE_READWRITE, flipped to
//   PAGE_EXECUTE_READ once per batch, and never flipped back to RW.
// - CET Shadow Stack safe: zero `call $+0; pop` and zero `push/ret` jumps.
// - CFG safe: 16-byte-aligned trampoline entries registered via
//   NtSetInformationVirtualMemory(VmCfgCallTargetInformation).
// - Preserves ntdll!Nt* SSN prefix (+8 on x64, +5 on x86) when target is an
//   unpatched syscall stub.
// - Records original and expected patched 16-byte snapshots for unhook checks.

enum {
  kSvMaxInstalledHooks = 256u,
};

typedef struct SvHookEntry {
  void* target_addr;
  void* patch_addr;
  void* detour_addr;
  void* trampoline_addr;
  void* module_base;
  void** orig_slot;
  uint32_t patch_len;
  uint32_t stolen_len;
  uint32_t ssn_prefix_len;
  uint32_t is_critical;
  volatile uint32_t active;
  uint8_t original_bytes[16];
  uint8_t expected_bytes[16];
  const char* name;
} SvHookEntry;

NTSTATUS SvTrampolineEngineInit(void);

// Begins a hook installation batch sharing one RW slab transitioned one-way RW -> RX
// (permanently immutable) on SvTrampolineCommitBatch.
void SvTrampolineBeginBatch(void);

// Finalizes all hooks queued since SvTrampolineBeginBatch: freezes slabs one-way
// RW -> RX, registers CFG call targets, and atomically patches target prologues.
NTSTATUS SvTrampolineCommitBatch(void);

// Installs (or stages if inside a batch) an inline hook on target_addr
// redirecting to detour_addr. `out_trampoline` must point to the persistent
// static `orig_slot` variable; SvTrampolineInstall publishes `*out_trampoline`
// BEFORE patching target_addr and clears it atomically if module_base unloads.
_Success_(NT_SUCCESS(return)) NTSTATUS
    SvTrampolineInstall(_In_z_ const char* name, _In_opt_ void* module_base, _In_ bool is_critical,
                        _In_ void* target_addr, _In_ void* detour_addr,
                        _Outptr_ void** out_trampoline);

// Marks all hooks belonging to module_base inactive upon DLL unload and atomically
// clears each hook's *orig_slot = NULL so reloaded DLLs are cleanly re-hooked.
void SvTrampolineMarkModuleUnloaded(_In_opt_ void* module_base);

// Verifies installed hook prologues against expected_bytes.
// If critical_only is true, inspects only critical (ntdll) hooks.
// Writes the name of the first tampered hook to *out_first_name (if non-NULL).
uint32_t SvTrampolineVerifyIntegrity(_In_ bool critical_only,
                                     _Outptr_opt_result_maybenull_ const char** out_first_name);

// Returns the number of currently active hooks.
uint32_t SvTrampolineGetInstalledCount(void);

#ifdef __cplusplus
}
#endif

#endif  // SANDVISOR_HOOK_SRC_SV_TRAMPOLINE_H_
