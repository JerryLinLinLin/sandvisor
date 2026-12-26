#ifndef SANDVISOR_HOOK_SRC_SV_RATE_LIMIT_H_
#define SANDVISOR_HOOK_SRC_SV_RATE_LIMIT_H_

#include <stdbool.h>
#include <stdint.h>

#include <sal.h>

#ifdef __cplusplus
extern "C" {
#endif

// Lock-free 32-slot coarse-window rate limiter (512 bytes .bss, zero CRT).
// Uses NtQuerySystemTime >> 23 (~0.84s coarse windows, zero undocumented offsets).

enum {
  kSvRateLimitMaxSlots = 32u,
};

// Checks whether an event on `slot_idx` is permitted under `cap_per_window`.
// - If `cap_per_window == 0u`, always allows and drains any previously suppressed count.
// - If allowed, drains the slot's accumulated suppressed count into `*out_suppressed` (if non-NULL)
//   and returns true.
// - If rate-limited, atomically increments the slot's suppressed count and returns false.
bool SvRateLimitAllow(_In_ uint32_t slot_idx, _In_ uint32_t cap_per_window,
                      _Out_opt_ uint32_t* out_suppressed);

#ifdef __cplusplus
}
#endif

#endif  // SANDVISOR_HOOK_SRC_SV_RATE_LIMIT_H_
