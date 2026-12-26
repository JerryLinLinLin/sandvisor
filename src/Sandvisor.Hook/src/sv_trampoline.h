#ifndef SANDVISOR_HOOK_SRC_SV_TRAMPOLINE_H_
#define SANDVISOR_HOOK_SRC_SV_TRAMPOLINE_H_

#include <stdbool.h>
#include <stddef.h>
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
//   PAGE_EXECUTE_READ once per batch, and never flipped back to RW or freed mid-process.
// - Tiered slabs: 16 KiB slabs during initial startup batch, 4 KiB slabs (capped at 64 / 256 KiB)
//   for post-init lazy DLL batches.
// - CET Shadow Stack safe: zero `call $+0; pop` and zero `push/ret` jumps.
// - CFG safe: 16-byte-aligned trampoline entries registered in batches (up to 64/call) via
//   NtSetInformationVirtualMemory(VmCfgCallTargetInformation).
// - Supports same-page -5 hotpatch cave (EB F9) + lock-free chaining when EB F9 is present.
// - Preserves ntdll!Nt* SSN prefix (+8 on x64, +5 on x86) when target is an unpatched syscall
//   stub, and enforces strict 16-byte aligned LOCK CMPXCHG16B on x64 14-byte far jumps.
// - Records original and expected patched 16-byte snapshots for unhook checks.

enum {
  kSvMaxInstalledHooks = 1024u,
};

typedef enum SvHookSlotState {
  kSvHookStateFree = 0u,
  kSvHookStateActive = 1u,
  kSvHookStateUnloaded = 2u,
} SvHookSlotState;

typedef struct SvHookEntry {
  volatile uint32_t seq;    // Per-slot seqlock: even = stable, odd = writer active
  volatile uint32_t state;  // SvHookSlotState: 0=Free, 1=Active, 2=Unloaded
  void* target_addr;
  void* patch_addr;
  void* detour_addr;
  void* trampoline_addr;
  void* module_base;
  void** orig_slot;
  const char* name;
  uint16_t patch_len;
  uint16_t stolen_len;
  uint8_t ssn_prefix_len;
  uint8_t is_critical;
  uint8_t is_hotpatch;
  uint8_t verify_len;
  uint8_t original_bytes[16];
  uint8_t expected_bytes[16];
} SvHookEntry;

NTSTATUS SvTrampolineEngineInit(void);

// Enables or disables live Late-Attach patching guards (single-instruction overwrite check
// so peer threads executing in already-loaded modules can never resume mid-instruction).
void SvTrampolineSetLateAttachMode(_In_ bool late_attach);

// Returns whether live Late-Attach single-instruction patching guards are currently active.
bool SvTrampolineGetLateAttachMode(void);

// Transitions slab allocation from 16 KiB initial startup slabs to 4 KiB lazy slabs
// (capped at 64 lazy slabs / 256 KiB per process).
void SvTrampolineMarkInitialPhaseComplete(void);

// Begins a hook installation batch sharing one RW slab transitioned one-way RW -> RX
// (permanently immutable) on SvTrampolineCommitBatch.
void SvTrampolineBeginBatch(void);

// Finalizes all hooks queued since SvTrampolineBeginBatch: freezes slabs one-way
// RW -> RX, registers CFG call targets in batches, and atomically patches target prologues
// with page-coalesced NtProtectVirtualMemory.
NTSTATUS SvTrampolineCommitBatch(void);

// Installs (or stages if inside a batch) an inline hook on target_addr
// redirecting to detour_addr. `out_trampoline` must point to the persistent
// static `orig_slot` variable; SvTrampolineInstall publishes `*out_trampoline`
// BEFORE patching target_addr and clears it atomically if module_base unloads.
_Success_(NT_SUCCESS(return)) NTSTATUS
    SvTrampolineInstall(_In_z_ const char* name, _In_opt_ void* module_base, _In_ bool is_critical,
                        _In_ void* target_addr, _In_ void* detour_addr,
                        _Outptr_ void** out_trampoline);

// Marks all hooks belonging to module_base unloaded upon DLL unload, atomically
// clears each hook's *orig_slot = NULL, and makes their slots recyclable.
void SvTrampolineMarkModuleUnloaded(_In_opt_ void* module_base);

// Verifies installed hook prologues against expected_bytes.
// If critical_only is true, inspects only critical (ntdll) hooks.
// Writes the name of the first tampered hook to *out_first_name (if non-NULL).
uint32_t SvTrampolineVerifyIntegrity(_In_ bool critical_only,
                                     _Outptr_opt_result_maybenull_ const char** out_first_name);

// Returns the number of currently active hooks.
uint32_t SvTrampolineGetInstalledCount(void);

// Lock-free page-rounded overlap check against all allocated trampoline slabs.
// Treats req_size == 0 as point-in-range.
bool SvTrampolineOverlapsAnySlab(_In_ uintptr_t req_start, _In_ size_t req_size);

#ifdef __cplusplus
}
#endif

#endif  // SANDVISOR_HOOK_SRC_SV_TRAMPOLINE_H_
