#include "sv_dup_merge.h"

#include <stdbool.h>
#include <stdint.h>

#include <windows.h>

#include <sal.h>

#include "../include/sv_hook_abi.h"
#include "sv_atomics.h"
#include "sv_caller.h"
#include "sv_module_hooks.h"
#include "sv_ntapi.h"
#include "sv_ring.h"
#include "sv_tlv_encoder.h"

enum {
  kSvDupMergeSetCount = 8u,
  kSvDupMergeWayCount = 8u,
  kSvDupMergeCasAttempts = 64u,
};

_Static_assert((kSvDupMergeSetCount & (kSvDupMergeSetCount - 1u)) == 0u,
               "kSvDupMergeSetCount must be a power of 2");

static const uint64_t kSvDupMergeWindowTicks = 10000000ULL;  // 1 s (100 ns ticks)

// Slot state word: [batch number:32][being rewritten:1][held calls:31].
static const uint64_t kSvDupMergeBatchUnit = 1ULL << 32;
static const uint64_t kSvDupMergeBusyBit = 1ULL << 31;
static const uint64_t kSvDupMergeHeldMask = (1ULL << 31) - 1ULL;

// `opened_at` and `first` are written only by the thread that moved `state` to busy, and never
// change while a batch is open. Whoever reads them must then compare-exchange `state` from the
// value loaded before the read: every rewrite takes a new batch number, so success proves the copy
// belongs to that batch, and the exchange itself hands the held count to exactly one thread.
typedef struct SvDupMergeSlot {
  __declspec(align(8)) volatile uint64_t state;
  uint64_t opened_at;
  SvDupObjectCall first;
} SvDupMergeSlot;

static SvDupMergeSlot g_dup_slots[kSvDupMergeSetCount][kSvDupMergeWayCount];
static volatile uint32_t g_dup_any_held = 0u;  // Tells the periodic sweep whether to look at all
__declspec(align(8)) static volatile uint64_t g_dup_last_sweep = 0u;

static uint64_t QueryNowTicks(void) {
  LARGE_INTEGER now = {0};
  (void)NtQuerySystemTime(&now);
  return (uint64_t)now.QuadPart;
}

// Distance rather than difference, so setting the clock back closes a batch instead of freezing it.
static bool IsWindowOver(_In_ uint64_t now, _In_ uint64_t then) {
  return ((now >= then) ? (now - then) : (then - now)) >= kSvDupMergeWindowTicks;
}

static uint32_t HeldCount(_In_ uint64_t state) {
  return (uint32_t)(state & kSvDupMergeHeldMask);
}

static uint64_t NextBatchState(_In_ uint64_t state) {
  return (state & ~(kSvDupMergeBusyBit | kSvDupMergeHeldMask)) + kSvDupMergeBatchUnit;
}

static void EncodeCall(_Out_ SvTlvBuilder* tlv, _In_ const SvDupObjectCall* call,
                       _In_ uint32_t repeat) {
  SvTlvInit(tlv);
  (void)SvTlvAddHandlePid(tlv, 0u, call->src_process, call->src_pid);
  (void)SvTlvAddPtr(tlv, 1u, call->src_handle);
  (void)SvTlvAddHandlePid(tlv, 2u, call->dst_process, call->dst_pid);
  (void)SvTlvAddU32(tlv, 3u, call->desired_access);
  (void)SvTlvAddU32(tlv, 4u, call->options);
  if (repeat > 1u) {
    (void)SvTlvAddU32(tlv, 5u, repeat);
  }
  if (call->raises_access || call->raises_process_rights) {
    (void)SvTlvAddU32(tlv, 6u, 1u);
  }
}

static uint64_t AuxValue(_In_ const SvDupObjectCall* call) {
  return ((uint64_t)call->target_pid << 32) | (uint64_t)call->desired_access;
}

__declspec(noinline) static void PublishCall(_In_ const SvDupObjectCall* call,
                                             _In_ uint32_t repeat) {
  SvTlvBuilder tlv;
  EncodeCall(&tlv, call, repeat);
  SvHookPublishTlvWithCaller(kSvApiNtDuplicateObject, kSvApiCatProcess, 0u, call->status,
                             &call->caller, AuxValue(call), &tlv);
}

// Goes straight to the ring because SvHookPublishTlvWithCaller itself flushes held counts.
__declspec(noinline) static void PublishHeld(_In_ const SvDupObjectCall* call,
                                             _In_ uint32_t repeat) {
  SvTlvBuilder tlv;
  EncodeCall(&tlv, call, repeat);
  (void)SvRingPublishApiEventTlv(kSvApiNtDuplicateObject, kSvApiCatProcess, tlv.flags, call->status,
                                 call->caller.trust_tier, call->caller.caller_rva, AuxValue(call),
                                 tlv.buf, tlv.len, call->caller.caller_module,
                                 call->caller.module_len);
}

static bool IsMergeable(_In_ const SvDupObjectCall* call) {
  const uint32_t cur_pid = SvGetCurrentProcessId();
  return call->desired_access == 0u && call->options == 0u && call->handle_attributes == 0u &&
         call->src_pid != cur_pid && call->dst_pid == cur_pid &&
         // Table handles are positive; the process, thread and token pseudo-handles are negative.
         (LONG_PTR)call->src_process > 0 && (LONG_PTR)call->src_handle > 0 &&
         call->caller.trust_tier < (uint32_t)kSvCallerTrustUnbackedExec &&
         call->caller.module_base != 0u &&
         // Nothing runs after exit has begun that could still publish a held count.
         !SvHookIsExitIntegrityChecked();
}

static bool IsSameBatch(_In_ const SvDupObjectCall* a, _In_ const SvDupObjectCall* b) {
  return a->src_pid == b->src_pid && (a->src_pid != 0u || a->src_process == b->src_process) &&
         a->status == b->status && a->caller.trust_tier == b->caller.trust_tier &&
         a->caller.module_base == b->caller.module_base &&
         a->caller.caller_rva == b->caller.caller_rva;
}

static SvDupMergeSlot* SlotsForSource(_In_ const SvDupObjectCall* call) {
  const uintptr_t source = (call->src_pid != 0u) ? call->src_pid : (uintptr_t)call->src_process;
  return g_dup_slots[(source >> 2) & (kSvDupMergeSetCount - 1u)];  // Both are multiples of 4
}

// Counts `call` into an open batch and returns true, or returns false with `*out_repeat` set to the
// number of calls the record for `call` has to stand for.
static bool TryHoldCall(_In_ const SvDupObjectCall* call, _Out_ uint32_t* out_repeat) {
  *out_repeat = 1u;
  SvDupMergeSlot* ways = SlotsForSource(call);
  const uint64_t now = QueryNowTicks();

  for (uint32_t attempt = 0u; attempt < kSvDupMergeCasAttempts; ++attempt) {
    SvDupMergeSlot* slot = NULL;
    uint64_t state = 0u;
    uint64_t oldest = UINT64_MAX;
    bool matched = false;
    for (uint32_t i = 0u; i < kSvDupMergeWayCount && !matched; ++i) {
      const uint64_t way_state = SvAtomicLoadU64(&ways[i].state);
      if ((way_state & kSvDupMergeBusyBit) != 0u) {
        continue;
      }
      matched = IsSameBatch(&ways[i].first, call);
      // A slot that was never used has opened_at 0 and is therefore the oldest.
      if (matched || ways[i].opened_at < oldest) {
        oldest = ways[i].opened_at;
        slot = &ways[i];
        state = way_state;
      }
    }
    if (slot == NULL) {
      return false;
    }

    const uint32_t held = HeldCount(state);
    if (matched && held + 1u < kSvDupMergeMaxRepeat && !IsWindowOver(now, slot->opened_at)) {
      if (SvAtomicCompareExchangeU64(&slot->state, state + 1u, state) == state) {
        if (SvAtomicLoadU32(&g_dup_any_held) == 0u) {
          SvAtomicStoreU32(&g_dup_any_held, 1u);
        }
        return true;
      }
    } else {
      const uint64_t next_state = NextBatchState(state);
      if (SvAtomicCompareExchangeU64(&slot->state, next_state | kSvDupMergeBusyBit, state) ==
          state) {
        const SvDupObjectCall evicted = slot->first;
        slot->opened_at = now;
        slot->first = *call;
        SvAtomicStoreU64(&slot->state, next_state);
        if (matched) {
          *out_repeat = held + 1u;
        } else if (held != 0u) {
          PublishHeld(&evicted, held);
        }
        return false;
      }
    }
    SvCpuRelax();
  }
  // Other threads won every exchange. This call is reported on its own; nothing held is affected.
  return false;
}

// Publishes what `slot` holds if it can come from process `src_pid`, which any count with an
// unknown source can. 0 stands for every process. Leaves the batch open: its source stays known to
// the consumer.
static void FlushSlot(_Inout_ SvDupMergeSlot* slot, _In_ uint32_t src_pid, _In_ bool only_expired,
                      _In_ uint64_t now) {
  for (uint32_t attempt = 0u; attempt < kSvDupMergeCasAttempts; ++attempt) {
    const uint64_t state = SvAtomicLoadU64(&slot->state);
    const uint32_t held = HeldCount(state);
    if (held == 0u) {
      return;
    }
    const uint32_t held_src_pid = slot->first.src_pid;
    if (src_pid != 0u && held_src_pid != 0u && held_src_pid != src_pid) {
      return;
    }
    if (only_expired && !IsWindowOver(now, slot->opened_at)) {
      break;
    }
    const SvDupObjectCall first = slot->first;
    if (SvAtomicCompareExchangeU64(&slot->state, state - held, state) == state) {
      PublishHeld(&first, held);
      return;
    }
    SvCpuRelax();
  }
  SvAtomicStoreU32(&g_dup_any_held, 1u);  // Still held: keep later sweeps looking at it.
}

static void FlushSlots(_In_ uint32_t src_pid, _In_ bool only_expired, _In_ uint64_t now) {
  for (uint32_t set = 0u; set < kSvDupMergeSetCount; ++set) {
    for (uint32_t way = 0u; way < kSvDupMergeWayCount; ++way) {
      FlushSlot(&g_dup_slots[set][way], src_pid, only_expired, now);
    }
  }
}

void SvDupMergeFlushAll(void) {
  FlushSlots(0u, false, 0u);
}

void SvDupMergeFlushExpired(void) {
  if (SvAtomicLoadU32(&g_dup_any_held) == 0u) {
    return;
  }
  const uint64_t now = QueryNowTicks();
  const uint64_t last_sweep = SvAtomicLoadU64(&g_dup_last_sweep);
  if (!IsWindowOver(now, last_sweep) ||
      SvAtomicCompareExchangeU64(&g_dup_last_sweep, now, last_sweep) != last_sweep) {
    return;
  }
  // Cleared before the scan, so a call held behind the scan sets it again.
  SvAtomicStoreU32(&g_dup_any_held, 0u);
  SvAtomicMemoryBarrier();
  FlushSlots(0u, true, now);
}

_Use_decl_annotations_ void SvDupMergeReport(const SvDupObjectCall* call) {
  uint32_t repeat = 1u;
  if (IsMergeable(call)) {
    if (TryHoldCall(call, &repeat)) {
      return;
    }
  } else {
    // A copy of an own handle can raise the rights of a copy from any process.
    const bool from_self = call->src_pid == SvGetCurrentProcessId();
    FlushSlots(from_self ? 0u : call->src_pid, false, 0u);
  }
  PublishCall(call, repeat);
}
