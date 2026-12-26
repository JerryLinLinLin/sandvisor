#include "sv_reentrancy.h"

#include <stdbool.h>
#include <stdint.h>

#include <windows.h>

#include <sal.h>

#include "sv_atomics.h"
#include "sv_ntapi.h"

enum {
  kSvReentrancyTableSize = 512u,
  kSvReentrancyTableMask = kSvReentrancyTableSize - 1u,
};

// Fixed open-addressed table of active hooked TIDs (0 == free slot).
static volatile uint32_t g_active_tids[kSvReentrancyTableSize];
static volatile uint32_t g_max_probe_dist = 1u;
static void* volatile g_pending_free_stub = NULL;
static volatile uint32_t g_pending_free_stub_tid = 0u;
static void* volatile g_pending_free_boot_thread = NULL;

static uint32_t HashTid(_In_ uint32_t tid) {
  uint32_t x = tid;
  x ^= x >> 16;
  x *= 0x7FEB352Du;
  x ^= x >> 15;
  x *= 0x846CA68Bu;
  x ^= x >> 16;
  return x & kSvReentrancyTableMask;
}

static void RecordMaxProbeDist(_In_ uint32_t dist_inclusive) {
  for (;;) {
    const uint32_t cur = SvAtomicLoadU32(&g_max_probe_dist);
    if (dist_inclusive <= cur) {
      return;
    }
    if (SvAtomicCompareExchangeU32(&g_max_probe_dist, dist_inclusive, cur) == cur) {
      return;
    }
  }
}

void SvReentrancyInit(void) {
  for (uint32_t i = 0u; i < kSvReentrancyTableSize; ++i) {
    SvAtomicStoreU32(&g_active_tids[i], 0u);
  }
  SvAtomicStoreU32(&g_max_probe_dist, 1u);
  SvAtomicStorePtr(&g_pending_free_stub, NULL);
  SvAtomicStoreU32(&g_pending_free_stub_tid, 0u);
  SvAtomicStorePtr(&g_pending_free_boot_thread, NULL);
}

_Use_decl_annotations_ void SvArmPendingFreeStub(PVOID stub_base, uint32_t init_tid,
                                                 HANDLE late_boot_thread) {
  if (stub_base == NULL || init_tid == 0u) {
    if (late_boot_thread != NULL) {
      (void)NtClose(late_boot_thread);
    }
    return;
  }
  SvAtomicStoreU32(&g_pending_free_stub_tid, init_tid);
  SvAtomicStorePtr(&g_pending_free_boot_thread, (void*)late_boot_thread);
  SvAtomicMemoryBarrier();
  SvAtomicStorePtr(&g_pending_free_stub, stub_base);
}

// Releases the one-shot bootstrap shellcode page ONLY while the caller holds a re-entrancy slot
// (so NtWaitForSingleObject / NtFreeVirtualMemory / NtClose never recurse into hooks) and ONLY
// after proving the bootstrap thread can no longer be executing inside `pending_stub`.
static void TryReleasePendingStub(_In_ uint32_t current_tid) {
  PVOID pending_stub = SvAtomicLoadPtr(&g_pending_free_stub);
  if (pending_stub == NULL) {
    return;
  }

  if (current_tid == SvAtomicLoadU32(&g_pending_free_stub_tid)) {
    if (SvAtomicCompareExchangePtr(&g_pending_free_stub, NULL, pending_stub) == pending_stub) {
      SIZE_T zero_size = 0u;
      (void)NtFreeVirtualMemory(SV_NT_CURRENT_PROCESS, &pending_stub, &zero_size, MEM_RELEASE);
      HANDLE leftover = (HANDLE)SvAtomicExchangePtr(&g_pending_free_boot_thread, NULL);
      if (leftover != NULL) {
        (void)NtClose(leftover);
      }
    }
    return;
  }

  // Late-Attach path: claim exclusive ownership of the duplicated bootstrap thread handle before
  // polling so two concurrent threads can never wait on or double-close the same handle.
  HANDLE boot_thread = (HANDLE)SvAtomicExchangePtr(&g_pending_free_boot_thread, NULL);
  if (boot_thread == NULL) {
    return;
  }

  LARGE_INTEGER zero_timeout = {0};
  const NTSTATUS wait_status = NtWaitForSingleObject(boot_thread, FALSE, &zero_timeout);
  if (wait_status == STATUS_SUCCESS) {
    (void)NtClose(boot_thread);
    if (SvAtomicCompareExchangePtr(&g_pending_free_stub, NULL, pending_stub) == pending_stub) {
      SIZE_T zero_size = 0u;
      (void)NtFreeVirtualMemory(SV_NT_CURRENT_PROCESS, &pending_stub, &zero_size, MEM_RELEASE);
    }
    return;
  }

  if (wait_status == STATUS_TIMEOUT) {
    // Bootstrap thread is still exiting; restore handle and Dekker-recheck g_pending_free_stub
    // so the handle cannot leak if init_tid itself concurrently freed the stub.
    SvAtomicStorePtr(&g_pending_free_boot_thread, (void*)boot_thread);
    SvAtomicMemoryBarrier();
    if (SvAtomicLoadPtr(&g_pending_free_stub) == NULL) {
      HANDLE leftover = (HANDLE)SvAtomicExchangePtr(&g_pending_free_boot_thread, NULL);
      if (leftover != NULL) {
        (void)NtClose(leftover);
      }
    }
    return;
  }

  // Unexpected wait error: close the handle and fail-safe by leaving the stub mapped.
  (void)NtClose(boot_thread);
}

_Use_decl_annotations_ bool SvReentrancyEnter(uint32_t* out_slot) {
  if (out_slot == NULL) {
    return false;
  }
  *out_slot = kSvReentrancyTableSize;

  const uint32_t tid = SvGetCurrentThreadId();
  if (tid == 0u) {
    return false;
  }

  const uint32_t start = HashTid(tid);
  const uint32_t max_dist = SvAtomicLoadU32(&g_max_probe_dist);
  const uint32_t scan_limit =
      (max_dist <= kSvReentrancyTableSize) ? max_dist : kSvReentrancyTableSize;

  // Phase 1: check whether this thread already holds a slot.
  // Because a thread updates g_max_probe_dist before returning from its outer Enter,
  // scanning [0, max_dist) is guaranteed to find any active re-entrant entry.
  uint32_t first_free_dist = kSvReentrancyTableSize;
  for (uint32_t d = 0u; d < scan_limit; ++d) {
    const uint32_t idx = (start + d) & kSvReentrancyTableMask;
    const uint32_t val = SvAtomicLoadU32(&g_active_tids[idx]);
    if (val == tid) {
      return false;
    }
    if (val == 0u && first_free_dist == kSvReentrancyTableSize) {
      first_free_dist = d;
    }
  }

  // Phase 2: claim the first available empty slot starting at first_free_dist (or scan_limit).
  const uint32_t claim_begin = (first_free_dist < kSvReentrancyTableSize) ? first_free_dist : 0u;
  for (uint32_t step = 0u; step < kSvReentrancyTableSize; ++step) {
    const uint32_t d = (claim_begin + step) & kSvReentrancyTableMask;
    const uint32_t idx = (start + d) & kSvReentrancyTableMask;
    if (SvAtomicCompareExchangeU32(&g_active_tids[idx], tid, 0u) == 0u) {
      RecordMaxProbeDist(d + 1u);
      *out_slot = idx;

      if (SvAtomicLoadPtr(&g_pending_free_stub) != NULL) {
        TryReleasePendingStub(tid);
      }
      return true;
    }
  }

  // Table saturated: fail-open by skipping hook telemetry for this call.
  return false;
}

_Use_decl_annotations_ void SvReentrancyLeave(uint32_t slot) {
  if (slot < kSvReentrancyTableSize) {
    SvAtomicStoreU32(&g_active_tids[slot], 0u);
  }
}
