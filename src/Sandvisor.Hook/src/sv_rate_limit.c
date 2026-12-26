#include "sv_rate_limit.h"

#include <stdbool.h>
#include <stdint.h>

#include <windows.h>

#include <sal.h>

#include "sv_atomics.h"
#include "sv_ntapi.h"

typedef struct SvRateLimitSlot {
  volatile uint64_t window_and_count;  // High 32 bits = window_id, low 32 bits = count_in_window
  volatile uint32_t suppressed;        // Atomic dropped count since last allowed drain
  uint32_t reserved;                   // Pads slot to exactly 16 bytes
} SvRateLimitSlot;

_Static_assert(sizeof(SvRateLimitSlot) == 16u, "SvRateLimitSlot must be 16 bytes");

static SvRateLimitSlot g_rate_slots[kSvRateLimitMaxSlots];

_Static_assert(sizeof(g_rate_slots) == 512u, "Rate limiter .bss footprint must be 512 bytes");

_Use_decl_annotations_ bool SvRateLimitAllow(uint32_t slot_idx, uint32_t cap_per_window,
                                             uint32_t* out_suppressed) {
  if (out_suppressed != NULL) {
    *out_suppressed = 0u;
  }
  if (slot_idx >= kSvRateLimitMaxSlots) {
    return true;
  }

  SvRateLimitSlot* slot = &g_rate_slots[slot_idx];

  if (cap_per_window == 0u) {
    if (SvAtomicLoadU32(&slot->suppressed) != 0u) {
      const uint32_t drained = SvAtomicExchangeU32(&slot->suppressed, 0u);
      if (out_suppressed != NULL) {
        *out_suppressed = drained;
      }
    }
    return true;
  }

  LARGE_INTEGER sys_time = {0};
  (void)NtQuerySystemTime(&sys_time);
  const uint32_t now_window = (uint32_t)((uint64_t)sys_time.QuadPart >> 23);

  for (uint32_t attempt = 0u; attempt < 32u; ++attempt) {
    const uint64_t cur = SvAtomicLoadU64(&slot->window_and_count);
    const uint32_t cur_window = (uint32_t)(cur >> 32);
    const uint32_t cur_count = (uint32_t)(cur & 0xFFFFFFFFULL);

    uint32_t next_count = 0u;
    if (cur_window != now_window) {
      next_count = 1u;
    } else {
      if (cur_count >= cap_per_window) {
        (void)SvAtomicIncrementU32(&slot->suppressed);
        return false;
      }
      next_count = cur_count + 1u;
    }

    const uint64_t desired = ((uint64_t)now_window << 32) | (uint64_t)next_count;
    if (SvAtomicCompareExchangeU64(&slot->window_and_count, desired, cur) == cur) {
      if (SvAtomicLoadU32(&slot->suppressed) != 0u) {
        const uint32_t drained = SvAtomicExchangeU32(&slot->suppressed, 0u);
        if (out_suppressed != NULL) {
          *out_suppressed = drained;
        }
      }
      return true;
    }
    SvCpuRelax();
  }

  (void)SvAtomicIncrementU32(&slot->suppressed);
  return false;
}
