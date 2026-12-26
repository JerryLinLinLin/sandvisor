#ifndef SANDVISOR_HOOK_SRC_SV_REENTRANCY_H_
#define SANDVISOR_HOOK_SRC_SV_REENTRANCY_H_

#include <stdbool.h>
#include <stdint.h>

#include <windows.h>

#include <sal.h>

#ifdef __cplusplus
extern "C" {
#endif

// Lock-free per-thread re-entrancy guard keyed by TEB ClientId.UniqueThread.
// Uses zero static TLS (__declspec(thread) is forbidden to preserve
// LdrDisableThreadCalloutsForDll and Early-Bird safety).

void SvReentrancyInit(void);

// Arms one-shot release of the bootstrap shellcode page on a subsequent hook entry:
// - Early-Bird APC (`late_boot_thread == NULL`): released on the next hook entry by `init_tid`
//   (strictly after `init_tid` has returned out of the stub).
// - Late-Attach (`late_boot_thread != NULL`): takes ownership of a duplicated SYNCHRONIZE handle
//   to the ephemeral bootstrap thread so any hooked thread can release the stub page once the
//   bootstrap thread has signaled exit (zero-blocking poll, immune to TID reuse).
void SvArmPendingFreeStub(_In_opt_ PVOID stub_base, _In_ uint32_t init_tid,
                          _In_opt_ HANDLE late_boot_thread);

// Attempts to enter a hook scope for the current thread.
// Returns true and writes the claimed slot index to *out_slot if the thread
// was NOT already inside a hook; the caller MUST pair with SvReentrancyLeave(*out_slot).
// Returns false if the current thread is already inside a hook (re-entrant) or
// the guard table is saturated; caller MUST pass through directly without calling Leave.
_Success_(return) bool SvReentrancyEnter(_Out_ uint32_t* out_slot);

// Releases the slot previously acquired by SvReentrancyEnter.
void SvReentrancyLeave(_In_ uint32_t slot);

#ifdef __cplusplus
}
#endif

#endif  // SANDVISOR_HOOK_SRC_SV_REENTRANCY_H_
