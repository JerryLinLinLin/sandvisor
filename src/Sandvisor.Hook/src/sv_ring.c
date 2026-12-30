#include "sv_ring.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <intrin.h>
#include <sal.h>

#include "../include/sv_hook_abi.h"
#include "sv_atomics.h"
#include "sv_ntapi.h"
#include "sv_seh.h"

static volatile const SvControlPage* g_control_page = NULL;
static SvDataRingHeader* g_data_header = NULL;
static uint8_t* g_ring_base = NULL;
static uint32_t g_ring_capacity = 0u;
static uint32_t g_ring_mask = 0u;
static HANDLE g_data_ready_event = NULL;
static HANDLE g_inject_ack_event = NULL;
static volatile uint32_t g_ring_ready = 0u;
static volatile uint32_t g_memory_snapshots_emitted = 0u;
__declspec(align(8)) static volatile uint64_t g_last_ring_timestamp_filetime = 0u;

// Returns a strictly monotonic UTC FILETIME (100 ns resolution) across all records emitted by this
// process's ring buffer so rapid same-tick api.call -> api.signal (and api.signal -> api.call)
// pairs preserve exact causal ordering despite NtQuerySystemTime's 15.625 ms tick granularity.
static uint64_t QueryMonotonicRingFiletime(void) {
  LARGE_INTEGER sys_time = {0};
  (void)NtQuerySystemTime(&sys_time);
  const uint64_t raw = (sys_time.QuadPart > 0) ? (uint64_t)sys_time.QuadPart : 1u;

  for (;;) {
    const uint64_t prev = SvAtomicLoadU64(&g_last_ring_timestamp_filetime);
    const uint64_t next = (raw > prev) ? raw : (prev + 1u);
    if (SvAtomicCompareExchangeU64(&g_last_ring_timestamp_filetime, next, prev) == prev) {
      return next;
    }
  }
}

static uint32_t AlignUp8(_In_ uint32_t value) {
  return (value + 7u) & ~7u;
}

static bool IsValidRingCapacity(_In_ uint32_t value) {
  return value >= kSvMinRingCapacityBytes && value <= kSvMaxRingCapacityBytes &&
         (value & (value - 1u)) == 0u;
}

static HANDLE HandleFromU64(_In_ uint64_t raw) {
  return (HANDLE)(uintptr_t)raw;
}

static int64_t ComputeSyncWaitTicks(_In_ int64_t qpc_freq, _In_ uint32_t timeout_ms) {
  if (qpc_freq <= 0) {
    return (int64_t)__emulu(timeout_ms, 10000u);
  }
#if defined(_M_AMD64)
  return (int64_t)(((uint64_t)qpc_freq * (uint64_t)timeout_ms) >> 10);
#else
  const uint32_t freq_lo = (uint32_t)(uint64_t)qpc_freq;
  const uint32_t freq_hi = (uint32_t)((uint64_t)qpc_freq >> 32);
  if (freq_hi == 0u) {
    return (int64_t)(__emulu(freq_lo, timeout_ms) >> 10);
  }
  const uint32_t ticks_per_ms = (uint32_t)((uint64_t)qpc_freq >> 10);
  return (int64_t)__emulu(ticks_per_ms, timeout_ms);
#endif
}

// 3-tier MPSC ring priority watermarks (anti-ring-flooding starvation defense):
// - Bulk API events yield at capacity - 48 KiB (or capacity - 16 KiB on 64 KiB rings).
// - Inline forensic MemoryPayload dumps (<= 32 KiB) yield at capacity - 16 KiB.
// - Critical SecuritySignals can always claim the final 16 KiB emergency lane.
enum {
  kSvSignalReservedHeadroomBytes = 16384u,
  kSvApiReservedHeadroomBytes = 49152u,
};

// Reserves an 8-byte aligned record slot of `record_size` bytes in the MPSC ring,
// emitting and committing a kSvRecordKindPadWrap frame if wrapping around the tail.
// `reserved_headroom` leaves space at the top of the ring for higher-priority records.
static bool ReserveRingSlot(_In_ uint32_t record_size, _In_ uint32_t reserved_headroom,
                            _Out_ uint64_t* out_record_pos) {
  *out_record_pos = 0u;
  if (g_data_header == NULL || g_ring_base == NULL || g_control_page == NULL ||
      record_size > g_ring_capacity) {
    return false;
  }

  const uint32_t capacity = g_ring_capacity;
  const uint32_t mask = g_ring_mask;
  const uint32_t min_pad_size = (uint32_t)sizeof(SvRingRecordHeader);
  const uint64_t effective_limit = (reserved_headroom > 0u && reserved_headroom < capacity)
                                       ? ((uint64_t)capacity - (uint64_t)reserved_headroom)
                                       : (uint64_t)capacity;

  uint64_t pad_pos = 0u;
  uint32_t pad_size = 0u;
  uint64_t record_pos = 0u;
  bool reserved = false;

  for (uint32_t attempt = 0u; attempt < 64u; ++attempt) {
    const uint64_t cur_read = SvAtomicLoadU64(&g_control_page->read_cursor);
    const uint64_t cur_reserve = SvAtomicLoadU64(&g_data_header->write_reserve);
    if (cur_reserve < cur_read) {
      SvCpuRelax();
      continue;
    }
    const uint32_t offset = (uint32_t)(cur_reserve & (uint64_t)mask);
    const uint32_t tail_space = capacity - offset;

    uint64_t new_reserve = 0u;
    if (tail_space >= record_size) {
      const uint32_t after_tail = tail_space - record_size;
      if (after_tail > 0u && after_tail < min_pad_size) {
        pad_pos = cur_reserve;
        pad_size = tail_space;
        record_pos = cur_reserve + (uint64_t)pad_size;
        new_reserve = record_pos + (uint64_t)record_size;
      } else {
        pad_pos = 0u;
        pad_size = 0u;
        record_pos = cur_reserve;
        new_reserve = cur_reserve + (uint64_t)record_size;
      }
    } else {
      pad_pos = cur_reserve;
      pad_size = tail_space;
      record_pos = cur_reserve + (uint64_t)pad_size;
      new_reserve = record_pos + (uint64_t)record_size;
    }

    if (new_reserve < cur_read || (new_reserve - cur_read) > effective_limit) {
      (void)SvAtomicIncrementU64(&g_data_header->dropped_events);
      return false;
    }

    if (SvAtomicCompareExchangeU64(&g_data_header->write_reserve, new_reserve, cur_reserve) ==
        cur_reserve) {
      reserved = true;
      break;
    }
    SvCpuRelax();
  }

  if (!reserved) {
    (void)SvAtomicIncrementU64(&g_data_header->dropped_events);
    return false;
  }

  if (pad_size > 0u) {
    const uint32_t pad_off = (uint32_t)(pad_pos & (uint64_t)mask);
    SvRingRecordHeader* pad_hdr = (SvRingRecordHeader*)(g_ring_base + pad_off);
    pad_hdr->total_size = pad_size;
    pad_hdr->record_kind = (uint16_t)kSvRecordKindPadWrap;
    pad_hdr->header_flags = 0u;
    pad_hdr->sequence = 0u;
    SvAtomicStoreU64(&pad_hdr->commit_pos, pad_pos + 1u);
  }

  *out_record_pos = record_pos;
  return true;
}

static void CloseHandleIfValid(_In_opt_ HANDLE handle) {
  if (handle != NULL && handle != INVALID_HANDLE_VALUE) {
    (void)NtClose(handle);
  }
}

// Opt-in Dekker edge-triggered wakeup for bulk API and inline memory payload publishes.
// Caller MUST have release-stored `commit_pos` immediately before invoking this helper.
static void MaybeSignalDataReady(void) {
  if (g_data_ready_event == NULL) {
    return;
  }
  SvAtomicMemoryBarrier();
  if (g_control_page != NULL &&
      (SvAtomicLoadU32(&g_control_page->flags) & kSvControlFlagEdgeWakeup) != 0u &&
      SvAtomicLoadU32(&g_control_page->consumer_sleeping) == 0u) {
    return;
  }
  (void)NtSetEvent(g_data_ready_event, NULL);
}

_Use_decl_annotations_ NTSTATUS SvRingInit(const SvBootstrapBlock* block) {
  if (block == NULL) {
    return STATUS_INVALID_PARAMETER;
  }

  HANDLE control_sec = HandleFromU64(block->control_section_handle);
  HANDLE data_sec = HandleFromU64(block->data_section_handle);
  HANDLE data_ready_evt = HandleFromU64(block->data_ready_event_handle);
  HANDLE inject_ack_evt = HandleFromU64(block->inject_ack_event_handle);

  if (control_sec == NULL || data_sec == NULL) {
    CloseHandleIfValid(control_sec);
    CloseHandleIfValid(data_sec);
    CloseHandleIfValid(data_ready_evt);
    CloseHandleIfValid(inject_ack_evt);
    return STATUS_INVALID_PARAMETER;
  }

  // Map ControlPage strictly PAGE_READONLY inside target process.
  PVOID control_view = NULL;
  SIZE_T control_size = kSvControlPageSizeBytes;
  NTSTATUS status = NtMapViewOfSection(control_sec, SV_NT_CURRENT_PROCESS, &control_view, 0u, 0u,
                                       NULL, &control_size, kSvViewUnmap, 0u, PAGE_READONLY);
  // Active mapped view retains a kernel reference to the section object; close handle immediately.
  CloseHandleIfValid(control_sec);
  control_sec = NULL;

  if (!NT_SUCCESS(status) || control_view == NULL || control_size < kSvControlPageSizeBytes) {
    if (control_view != NULL) {
      (void)NtUnmapViewOfSection(SV_NT_CURRENT_PROCESS, control_view);
    }
    CloseHandleIfValid(data_sec);
    CloseHandleIfValid(data_ready_evt);
    CloseHandleIfValid(inject_ack_evt);
    return NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status;
  }

  const SvControlPage* ctrl = (const SvControlPage*)control_view;
  if (ctrl->magic != kSvControlPageMagic || ctrl->version != kSvHookAbiVersion) {
    (void)NtUnmapViewOfSection(SV_NT_CURRENT_PROCESS, control_view);
    CloseHandleIfValid(data_sec);
    CloseHandleIfValid(data_ready_evt);
    CloseHandleIfValid(inject_ack_evt);
    return STATUS_INVALID_PARAMETER;
  }

  // Map DataRing header + payload PAGE_READWRITE inside target process.
  PVOID data_view = NULL;
  SIZE_T data_size = 0u;
  status = NtMapViewOfSection(data_sec, SV_NT_CURRENT_PROCESS, &data_view, 0u, 0u, NULL, &data_size,
                              kSvViewUnmap, 0u, PAGE_READWRITE);
  // Active mapped view retains a kernel reference to the section object; close handle immediately.
  CloseHandleIfValid(data_sec);
  data_sec = NULL;

  if (!NT_SUCCESS(status) || data_view == NULL ||
      data_size < (SIZE_T)(kSvDataRingHeaderSizeBytes + kSvMinRingCapacityBytes)) {
    if (data_view != NULL) {
      (void)NtUnmapViewOfSection(SV_NT_CURRENT_PROCESS, data_view);
    }
    (void)NtUnmapViewOfSection(SV_NT_CURRENT_PROCESS, control_view);
    CloseHandleIfValid(data_ready_evt);
    CloseHandleIfValid(inject_ack_evt);
    return NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status;
  }

  SvDataRingHeader* data_hdr = (SvDataRingHeader*)data_view;
  const uint32_t capacity = data_hdr->ring_capacity;
  if (data_hdr->magic != kSvDataRingMagic || data_hdr->version != kSvHookAbiVersion ||
      !IsValidRingCapacity(capacity) ||
      data_size < (SIZE_T)kSvDataRingHeaderSizeBytes + (SIZE_T)capacity) {
    (void)NtUnmapViewOfSection(SV_NT_CURRENT_PROCESS, data_view);
    (void)NtUnmapViewOfSection(SV_NT_CURRENT_PROCESS, control_view);
    CloseHandleIfValid(data_ready_evt);
    CloseHandleIfValid(inject_ack_evt);
    return STATUS_INVALID_PARAMETER;
  }

  data_hdr->target_arch = (sizeof(void*) == 8u) ? 64u : 32u;
  SvAtomicStoreU64(&data_hdr->generated_abi_hash, kSvGeneratedAbiHash);

  g_control_page = ctrl;
  g_data_header = data_hdr;
  g_ring_base = ((uint8_t*)data_view) + kSvDataRingHeaderSizeBytes;
  g_ring_capacity = capacity;
  g_ring_mask = capacity - 1u;
  g_data_ready_event = data_ready_evt;
  g_inject_ack_event = inject_ack_evt;
  SvAtomicStoreU32(&g_memory_snapshots_emitted, 0u);

  SvAtomicStoreU32(&g_ring_ready, 1u);
  return STATUS_SUCCESS;
}

bool SvRingIsActive(void) {
  if (SvAtomicLoadU32(&g_ring_ready) == 0u || g_control_page == NULL) {
    return false;
  }
  return SvAtomicLoadU32(&g_control_page->kill_switch) == 0u;
}

_Use_decl_annotations_ bool SvRingIsCategoryEnabled(SvApiCategory category) {
  if (!SvRingIsActive()) {
    return false;
  }
  const uint32_t bit = (uint32_t)category;
  if (bit >= 32u) {
    return false;
  }
  const uint32_t mask = SvAtomicLoadU32(&g_control_page->enabled_categories_mask);
  return (mask & (1u << bit)) != 0u;
}

uint32_t SvRingGetControlFlags(void) {
  if (SvAtomicLoadU32(&g_ring_ready) == 0u || g_control_page == NULL) {
    return 0u;
  }
  return SvAtomicLoadU32(&g_control_page->flags);
}

uint32_t SvRingGetProfileTier(void) {
  if (SvAtomicLoadU32(&g_ring_ready) == 0u || g_control_page == NULL) {
    return 0u;
  }
  return SvAtomicLoadU32(&g_control_page->profile_tier);
}

uint32_t SvRingGetNoisePolicyFlags(void) {
  if (SvAtomicLoadU32(&g_ring_ready) == 0u || g_control_page == NULL) {
    return 0u;
  }
  return SvAtomicLoadU32(&g_control_page->noise_policy_flags);
}

uint32_t SvRingGetRateCapPerSec(void) {
  if (SvAtomicLoadU32(&g_ring_ready) == 0u || g_control_page == NULL) {
    return 0u;
  }
  return SvAtomicLoadU32(&g_control_page->hot_api_rate_cap_per_sec);
}

uint64_t SvRingGetHookGroupDisableMask(void) {
  if (SvAtomicLoadU32(&g_ring_ready) == 0u || g_control_page == NULL) {
    return 0u;
  }
  return SvAtomicLoadU64(&g_control_page->hook_group_disable_mask);
}

_Use_decl_annotations_ void SvRingGetControlPageRange(uintptr_t* start, uintptr_t* end) {
  *start = 0u;
  *end = 0u;
  if (SvAtomicLoadU32(&g_ring_ready) == 0u || g_control_page == NULL) {
    return;
  }
  const uintptr_t base = (uintptr_t)g_control_page;
  const uintptr_t limit = base + (uintptr_t)kSvControlPageSizeBytes;
  if (limit > base) {
    *start = base;
    *end = limit;
  }
}

_Use_decl_annotations_ void SvRingGetDataRingRange(uintptr_t* start, uintptr_t* end) {
  *start = 0u;
  *end = 0u;
  if (SvAtomicLoadU32(&g_ring_ready) == 0u || g_data_header == NULL || g_ring_capacity == 0u) {
    return;
  }
  const uintptr_t base = (uintptr_t)g_data_header;
  const size_t total_size = (size_t)kSvDataRingHeaderSizeBytes + (size_t)g_ring_capacity;
  const uintptr_t limit = base + (uintptr_t)total_size;
  if (limit > base) {
    *start = base;
    *end = limit;
  }
}

static bool PublishApiEventInternal(
    _In_ SvApiId api_id, _In_ SvApiCategory category, _In_ uint16_t clamped_flags,
    _In_ int32_t ntstatus_or_ret, _In_ uint32_t caller_trust_tier, _In_ uint32_t caller_rva,
    _In_ uint64_t aux_value, _In_reads_bytes_opt_(arg1_len) const void* arg1,
    _In_ uint16_t arg1_len, _In_reads_bytes_opt_(arg2_len) const void* arg2, _In_ uint16_t arg2_len,
    _In_reads_bytes_opt_(detail_len) const void* detail, _In_ uint16_t detail_len) {
  const uint32_t raw_size = (uint32_t)sizeof(SvRingRecordHeader) +
                            (uint32_t)sizeof(SvApiEventRecord) + (uint32_t)arg1_len +
                            (uint32_t)arg2_len + (uint32_t)detail_len;
  const uint32_t record_size = AlignUp8(raw_size);
  if (record_size > kSvMaxRecordBytes) {
    (void)SvAtomicIncrementU64(&g_data_header->dropped_events);
    return false;
  }

  uint64_t record_pos = 0u;
  const uint32_t api_headroom = (g_ring_capacity >= 131072u)
                                    ? (uint32_t)kSvApiReservedHeadroomBytes
                                    : (uint32_t)kSvSignalReservedHeadroomBytes;
  if (!ReserveRingSlot(record_size, api_headroom, &record_pos)) {
    return false;
  }

  const uint32_t rec_off = (uint32_t)(record_pos & (uint64_t)g_ring_mask);
  uint8_t* slot_bytes = g_ring_base + rec_off;
  SvRingRecordHeader* rec_hdr = (SvRingRecordHeader*)slot_bytes;
  SvApiEventRecord* body = (SvApiEventRecord*)(slot_bytes + sizeof(SvRingRecordHeader));
  uint8_t* payload = slot_bytes + sizeof(SvRingRecordHeader) + sizeof(SvApiEventRecord);

  const uint64_t timestamp_filetime = QueryMonotonicRingFiletime();
  const uint64_t seq = SvAtomicIncrementU64(&g_data_header->committed_seq);

  body->timestamp_filetime = timestamp_filetime;
  body->tid = SvGetCurrentThreadId();
  body->api_id = (uint32_t)api_id;
  body->category = (uint16_t)category;
  body->event_flags = clamped_flags;
  body->ntstatus_or_ret = ntstatus_or_ret;
  body->caller_trust_tier = caller_trust_tier;
  body->caller_rva = caller_rva;
  body->arg1_len = arg1_len;
  body->arg2_len = arg2_len;
  body->detail_len = detail_len;
  body->reserved = 0u;
  body->aux_value = aux_value;

  size_t write_off = 0u;
  if (arg1_len > 0u && arg1 != NULL) {
    memcpy(payload + write_off, arg1, arg1_len);
    write_off += arg1_len;
  }
  if (arg2_len > 0u && arg2 != NULL) {
    memcpy(payload + write_off, arg2, arg2_len);
    write_off += arg2_len;
  }
  if (detail_len > 0u && detail != NULL) {
    memcpy(payload + write_off, detail, detail_len);
    write_off += detail_len;
  }

  const uint32_t written_total = (uint32_t)sizeof(SvRingRecordHeader) +
                                 (uint32_t)sizeof(SvApiEventRecord) + (uint32_t)write_off;
  if (record_size > written_total) {
    memset(slot_bytes + written_total, 0, record_size - written_total);
  }

  rec_hdr->total_size = record_size;
  rec_hdr->record_kind = (uint16_t)kSvRecordKindApiEvent;
  rec_hdr->header_flags = 0u;
  rec_hdr->sequence = seq;

  SvAtomicStoreU64(&rec_hdr->commit_pos, record_pos + 1u);
  MaybeSignalDataReady();
  return true;
}

_Use_decl_annotations_ bool SvRingPublishEvent(SvApiId api_id, SvApiCategory category,
                                               uint16_t event_flags, int32_t ntstatus_or_ret,
                                               uint32_t caller_trust_tier, uint32_t caller_rva,
                                               uint64_t aux_value, const void* arg1,
                                               uint16_t arg1_len, const void* arg2,
                                               uint16_t arg2_len, const void* detail,
                                               uint16_t detail_len) {
  if (!SvRingIsCategoryEnabled(category) || g_data_header == NULL || g_ring_base == NULL) {
    return false;
  }

  uint16_t clamped_flags = event_flags;
  if (arg1 == NULL) {
    arg1_len = 0u;
  } else if (arg1_len > kSvMaxArgBytes) {
    arg1_len = kSvMaxArgBytes;
    clamped_flags |= kSvEventFlagTruncated;
  }
  if (arg2 == NULL) {
    arg2_len = 0u;
  } else if (arg2_len > kSvMaxArgBytes) {
    arg2_len = kSvMaxArgBytes;
    clamped_flags |= kSvEventFlagTruncated;
  }
  if (detail == NULL) {
    detail_len = 0u;
  } else if (detail_len > kSvMaxArgBytes) {
    detail_len = kSvMaxArgBytes;
    clamped_flags |= kSvEventFlagTruncated;
  }

  return PublishApiEventInternal(api_id, category, clamped_flags, ntstatus_or_ret,
                                 caller_trust_tier, caller_rva, aux_value, arg1, arg1_len, arg2,
                                 arg2_len, detail, detail_len);
}

_Use_decl_annotations_ bool SvRingPublishApiEventTlv(SvApiId api_id, SvApiCategory category,
                                                     uint16_t event_flags, int32_t ntstatus_or_ret,
                                                     uint32_t caller_trust_tier,
                                                     uint32_t caller_rva, uint64_t aux_value,
                                                     const uint8_t* tlv_bytes, uint16_t tlv_len,
                                                     const void* detail, uint16_t detail_len) {
  if (!SvRingIsCategoryEnabled(category) || g_data_header == NULL || g_ring_base == NULL) {
    return false;
  }

  uint16_t clamped_flags = (uint16_t)(event_flags | kSvEventFlagTlvPayload);
  if (tlv_bytes == NULL) {
    tlv_len = 0u;
  } else if (tlv_len > kSvTlvMaxPayloadBytes) {
    (void)SvAtomicIncrementU64(&g_data_header->dropped_events);
    return false;
  }
  if (detail == NULL) {
    detail_len = 0u;
  } else if (detail_len > kSvMaxArgBytes) {
    detail_len = kSvMaxArgBytes;
    clamped_flags |= kSvEventFlagTruncated;
  }

  return PublishApiEventInternal(api_id, category, clamped_flags, ntstatus_or_ret,
                                 caller_trust_tier, caller_rva, aux_value, tlv_bytes, tlv_len, NULL,
                                 0u, detail, detail_len);
}

_Use_decl_annotations_ bool SvRingPublishMemoryPayload(SvMemoryPayloadReason reason,
                                                       uint64_t base_address, uint64_t region_size,
                                                       uint32_t target_pid,
                                                       uint32_t caller_trust_tier,
                                                       uint32_t caller_rva, const void* source_ptr,
                                                       uint32_t source_bytes) {
  if (!SvRingIsCategoryEnabled(kSvApiCatMemory) || g_data_header == NULL || g_ring_base == NULL ||
      source_ptr == NULL || source_bytes == 0u) {
    return false;
  }

  // Enforce per-process snapshot budget atomically (uses ControlPage->max_memory_snapshots if set).
  uint32_t max_snapshots = SvAtomicLoadU32(&g_control_page->max_memory_snapshots);
  if (max_snapshots == 0u) {
    max_snapshots = kSvMaxMemorySnapshotsPerProcess;
  } else if (max_snapshots > 32u) {
    max_snapshots = 32u;
  }
  for (;;) {
    const uint32_t cur = SvAtomicLoadU32(&g_memory_snapshots_emitted);
    if (cur >= max_snapshots) {
      return false;
    }
    if (SvAtomicCompareExchangeU32(&g_memory_snapshots_emitted, cur + 1u, cur) == cur) {
      break;
    }
  }

  const uint32_t max_chunk =
      (g_ring_capacity < 131072u) ? 16384u : (uint32_t)kSvMaxMemoryPayloadChunkBytes;
  uint32_t cap_bytes = source_bytes;
  if (cap_bytes > max_chunk) {
    cap_bytes = max_chunk;
  }

  const uint32_t raw_size =
      (uint32_t)sizeof(SvRingRecordHeader) + (uint32_t)sizeof(SvMemoryPayloadRecord) + cap_bytes;
  const uint32_t record_size = AlignUp8(raw_size);
  if (record_size > kSvMaxMemoryPayloadRecordBytes) {
    (void)SvAtomicDecrementU32(&g_memory_snapshots_emitted);
    (void)SvAtomicIncrementU64(&g_data_header->dropped_events);
    return false;
  }

  uint64_t record_pos = 0u;
  if (!ReserveRingSlot(record_size, kSvSignalReservedHeadroomBytes, &record_pos)) {
    (void)SvAtomicDecrementU32(&g_memory_snapshots_emitted);
    return false;
  }

  const uint32_t rec_off = (uint32_t)(record_pos & (uint64_t)g_ring_mask);
  uint8_t* slot_bytes = g_ring_base + rec_off;
  SvRingRecordHeader* rec_hdr = (SvRingRecordHeader*)slot_bytes;
  SvMemoryPayloadRecord* body = (SvMemoryPayloadRecord*)(slot_bytes + sizeof(SvRingRecordHeader));
  uint8_t* payload = slot_bytes + sizeof(SvRingRecordHeader) + sizeof(SvMemoryPayloadRecord);

  // Copy source memory in 512-byte SEH-guarded chunks directly into the ring slot
  // so no large stack buffer is required and partial uncommitted tails terminate cleanly.
  uint32_t actual_copied = 0u;
  const uint8_t* src_bytes = (const uint8_t*)source_ptr;
  while (actual_copied < cap_bytes) {
    const uint32_t remain = cap_bytes - actual_copied;
    const uint32_t chunk = (remain < 512u) ? remain : 512u;
    if (!SvSafeCopyBytes(payload + actual_copied, src_bytes + actual_copied, chunk)) {
      break;
    }
    actual_copied += chunk;
  }

  const uint32_t written_total = (uint32_t)sizeof(SvRingRecordHeader) +
                                 (uint32_t)sizeof(SvMemoryPayloadRecord) + actual_copied;
  if (record_size > written_total) {
    memset(slot_bytes + written_total, 0, record_size - written_total);
  }

  const uint64_t timestamp_filetime = QueryMonotonicRingFiletime();
  const uint64_t seq = SvAtomicIncrementU64(&g_data_header->committed_seq);

  body->timestamp_filetime = timestamp_filetime;
  body->tid = SvGetCurrentThreadId();
  body->reason = (uint32_t)reason;
  body->base_address = base_address;
  body->region_size = region_size;
  body->captured_bytes = actual_copied;
  body->target_pid = target_pid;
  body->caller_trust_tier = caller_trust_tier;
  body->caller_rva = caller_rva;

  rec_hdr->total_size = record_size;
  rec_hdr->record_kind = (uint16_t)kSvRecordKindMemoryPayload;
  rec_hdr->header_flags = 0u;
  rec_hdr->sequence = seq;

  SvAtomicStoreU64(&rec_hdr->commit_pos, record_pos + 1u);
  MaybeSignalDataReady();
  return true;
}

_Use_decl_annotations_ bool SvRingRequestMemorySnapshot(uint32_t target_pid, uint64_t base_address,
                                                        uint64_t region_size, uint32_t reason,
                                                        uint32_t flags, uint64_t aux_handle,
                                                        uint32_t sync_timeout_ms) {
  if (!SvRingIsActive() || g_data_header == NULL || g_control_page == NULL) {
    return false;
  }

  uint64_t capped_size = region_size;
  if (capped_size > (uint64_t)kSvMaxMemorySnapshotBytes) {
    capped_size = (uint64_t)kSvMaxMemorySnapshotBytes;
  }

  uint32_t ticket = SvAtomicIncrementU32(&g_data_header->snap_head_seq);
  if (ticket == 0u) {
    ticket = SvAtomicIncrementU32(&g_data_header->snap_head_seq);
  }
  const uint32_t start_idx = (ticket - 1u) & (kSvMemorySnapshotRingSlots - 1u);

  uint32_t claimed_idx = kSvMemorySnapshotRingSlots;
  uint64_t ready_seq = 0u;

  for (uint32_t offset = 0u; offset < kSvMemorySnapshotRingSlots; ++offset) {
    const uint32_t idx = (start_idx + offset) & (kSvMemorySnapshotRingSlots - 1u);
    SvMemorySnapshotRequest* slot = &g_data_header->snap_slots[idx];

    const uint64_t cur_seq = SvAtomicLoadU64(&slot->seq);
    if ((cur_seq & 1ULL) != 0ULL) {
      // Another producer thread is currently writing this slot.
      continue;
    }

    if (cur_seq != 0ULL) {
      const uint64_t worker_claimed = SvAtomicLoadU64(&g_control_page->snap_slot_claimed_seq[idx]);
      if (worker_claimed != cur_seq) {
        // Worker has not yet claimed the previous request in this slot.
        continue;
      }
    }

    const uint64_t writing_seq = cur_seq + 1ULL;
    if (SvAtomicCompareExchangeU64(&slot->seq, writing_seq, cur_seq) == cur_seq) {
      claimed_idx = idx;
      ready_seq = cur_seq + 2ULL;
      break;
    }
  }

  if (claimed_idx >= kSvMemorySnapshotRingSlots) {
    (void)SvAtomicIncrementU32(&g_data_header->snap_dropped);
    return false;
  }

  const uint64_t timestamp_filetime = QueryMonotonicRingFiletime();

  SvMemorySnapshotRequest* slot = &g_data_header->snap_slots[claimed_idx];
  slot->base_address = base_address;
  slot->region_size = capped_size;
  slot->aux_handle = aux_handle;
  slot->target_pid = target_pid;
  slot->reason = reason;
  slot->flags = flags;
  slot->caller_tid = SvGetCurrentThreadId();
  slot->timestamp_filetime = timestamp_filetime;
  slot->reserved0 = (uint64_t)ticket;

  // Release-store even ready_seq so MemorySnapshotWorker observes all fields before claiming.
  SvAtomicStoreU64(&slot->seq, ready_seq);

  if (g_data_ready_event != NULL) {
    (void)NtSetEvent(g_data_ready_event, NULL);
  }

  if ((flags & kSvSnapFlagSyncWait) != 0u && sync_timeout_ms > 0u) {
    const uint32_t capped_timeout = (sync_timeout_ms > kSvMaxSyncSnapshotTimeoutMs)
                                        ? kSvMaxSyncSnapshotTimeoutMs
                                        : sync_timeout_ms;
    LARGE_INTEGER freq = {0};
    LARGE_INTEGER start_qpc = {0};
    (void)NtQueryPerformanceCounter(&start_qpc, &freq);
    const int64_t timeout_ticks = ComputeSyncWaitTicks(freq.QuadPart, capped_timeout);

    for (uint32_t step = 0u; step < 100u; ++step) {
      if (SvAtomicLoadU32(&g_control_page->kill_switch) != 0u) {
        break;
      }
      if (SvAtomicLoadU64(&g_control_page->snap_slot_done_seq[claimed_idx]) >= ready_seq) {
        break;
      }

      LARGE_INTEGER now_qpc = {0};
      (void)NtQueryPerformanceCounter(&now_qpc, NULL);
      if ((now_qpc.QuadPart - start_qpc.QuadPart) >= timeout_ticks) {
        break;
      }

      LARGE_INTEGER delay_2ms = {.QuadPart = -20000};
      (void)NtDelayExecution(FALSE, &delay_2ms);
    }
  }

  return true;
}

_Use_decl_annotations_ bool SvRingPublishSecuritySignal(SvSignalCode signal_code,
                                                        SvSignalSeverity severity, uint16_t score,
                                                        uint32_t caller_trust_tier,
                                                        uint32_t caller_rva, uint64_t aux_value,
                                                        const void* detail, uint16_t detail_len) {
  if (!SvRingIsActive() || g_data_header == NULL || g_ring_base == NULL) {
    return false;
  }

  if (detail == NULL) {
    detail_len = 0u;
  } else if (detail_len > kSvMaxArgBytes) {
    detail_len = kSvMaxArgBytes;
  }

  const uint32_t raw_size = (uint32_t)sizeof(SvRingRecordHeader) +
                            (uint32_t)sizeof(SvSecuritySignalRecord) + (uint32_t)detail_len;
  const uint32_t record_size = AlignUp8(raw_size);
  if (record_size > kSvMaxRecordBytes) {
    (void)SvAtomicIncrementU64(&g_data_header->dropped_events);
    return false;
  }

  uint64_t record_pos = 0u;
  if (!ReserveRingSlot(record_size, 0u, &record_pos)) {
    return false;
  }

  const uint32_t rec_off = (uint32_t)(record_pos & (uint64_t)g_ring_mask);
  uint8_t* slot_bytes = g_ring_base + rec_off;
  SvRingRecordHeader* rec_hdr = (SvRingRecordHeader*)slot_bytes;
  SvSecuritySignalRecord* body = (SvSecuritySignalRecord*)(slot_bytes + sizeof(SvRingRecordHeader));
  uint8_t* payload = slot_bytes + sizeof(SvRingRecordHeader) + sizeof(SvSecuritySignalRecord);

  const uint64_t timestamp_filetime = QueryMonotonicRingFiletime();
  const uint64_t seq = SvAtomicIncrementU64(&g_data_header->committed_seq);

  body->timestamp_filetime = timestamp_filetime;
  body->tid = SvGetCurrentThreadId();
  body->signal_code_id = (uint32_t)signal_code;
  body->severity = (uint16_t)severity;
  body->score = score;
  body->caller_trust_tier = caller_trust_tier;
  body->caller_rva = caller_rva;
  body->detail_len = detail_len;
  body->reserved = 0u;
  body->aux_value = aux_value;

  if (detail_len > 0u && detail != NULL) {
    memcpy(payload, detail, detail_len);
  }

  const uint32_t written_total = (uint32_t)sizeof(SvRingRecordHeader) +
                                 (uint32_t)sizeof(SvSecuritySignalRecord) + (uint32_t)detail_len;
  if (record_size > written_total) {
    memset(slot_bytes + written_total, 0, record_size - written_total);
  }

  rec_hdr->total_size = record_size;
  rec_hdr->record_kind = (uint16_t)kSvRecordKindSecuritySignal;
  rec_hdr->header_flags = 0u;
  rec_hdr->sequence = seq;

  SvAtomicStoreU64(&rec_hdr->commit_pos, record_pos + 1u);

  if (g_data_ready_event != NULL) {
    (void)NtSetEvent(g_data_ready_event, NULL);
  }
  return true;
}

_Use_decl_annotations_ bool SvRingNotifyChildProcess(uint32_t child_pid, uint32_t child_tid,
                                                     bool child_is_wow64, uint32_t child_flags,
                                                     uint64_t child_process_handle,
                                                     uint64_t child_thread_handle) {
  if (!SvRingIsActive() || g_data_header == NULL || g_inject_ack_event == NULL) {
    return false;
  }

  LARGE_INTEGER freq = {0};
  LARGE_INTEGER start_qpc = {0};
  (void)NtQueryPerformanceCounter(&start_qpc, &freq);
  const int64_t timeout_ticks =
      (freq.QuadPart > 0) ? (freq.QuadPart + (freq.QuadPart >> 1)) : 15000000;

  bool locked = false;
  for (uint32_t spin = 0u; spin < 200000u; ++spin) {
    if (SvAtomicCompareExchangeU32(&g_data_header->child_lock, 1u, 0u) == 0u) {
      locked = true;
      break;
    }
    if ((spin & 0xFFu) == 0xFFu) {
      LARGE_INTEGER now_qpc = {0};
      (void)NtQueryPerformanceCounter(&now_qpc, NULL);
      if ((now_qpc.QuadPart - start_qpc.QuadPart) >= timeout_ticks) {
        break;
      }
      LARGE_INTEGER short_delay = {.QuadPart = -10000};
      (void)NtDelayExecution(FALSE, &short_delay);
    } else {
      SvCpuRelax();
    }
  }

  if (!locked) {
    return false;
  }

  // Seqlock write protocol under child_lock:
  // 1. Advance child_request_seq to an odd generation + full barrier BEFORE touching payload
  //    fields so any concurrent consumer sees a sequence change and aborts.
  // 2. Write payload fields, then release-store the next even generation (ready_seq) to publish.
  // 3. On timeout/abort (!acked), advance child_request_seq to the next odd generation before
  //    releasing child_lock so a late consumer cannot race with a resumed child or next writer.
  const uint32_t cur_seq = SvAtomicLoadU32(&g_data_header->child_request_seq);
  uint32_t writing_seq = cur_seq + 1u;
  if ((writing_seq & 1u) == 0u) {
    ++writing_seq;
  }
  uint32_t ready_seq = writing_seq + 1u;
  if (ready_seq == 0u) {
    writing_seq = 1u;
    ready_seq = 2u;
  }

  SvAtomicStoreU32(&g_data_header->child_request_seq, writing_seq);
  SvAtomicMemoryBarrier();

  g_data_header->child_pid = child_pid;
  g_data_header->child_tid = child_tid;
  g_data_header->child_is_wow64 = child_is_wow64 ? 1u : 0u;
  g_data_header->child_flags = child_flags;
  g_data_header->child_process_handle = child_process_handle;
  g_data_header->child_thread_handle = child_thread_handle;

  SvAtomicStoreU32(&g_data_header->child_request_seq, ready_seq);

  if (g_data_ready_event != NULL) {
    (void)NtSetEvent(g_data_ready_event, NULL);
  }

  bool acked = false;
  for (;;) {
    if (SvAtomicLoadU32(&g_control_page->kill_switch) != 0u) {
      break;
    }
    const uint32_t ack_seq = SvAtomicLoadU32(&g_control_page->last_inject_ack_seq);
    if ((int32_t)(ack_seq - ready_seq) >= 0) {
      acked = true;
      break;
    }

    LARGE_INTEGER now_qpc = {0};
    (void)NtQueryPerformanceCounter(&now_qpc, NULL);
    const int64_t elapsed_ticks = now_qpc.QuadPart - start_qpc.QuadPart;
    if (elapsed_ticks >= timeout_ticks) {
      break;
    }

    LARGE_INTEGER wait_interval = {.QuadPart = -500000};
    (void)NtWaitForSingleObject(g_inject_ack_event, FALSE, &wait_interval);
  }

  if (!acked) {
    SvAtomicStoreU32(&g_data_header->child_request_seq, ready_seq + 1u);
    SvAtomicMemoryBarrier();
  }

  SvAtomicStoreU32(&g_data_header->child_lock, 0u);
  return acked;
}

_Use_decl_annotations_ void SvRingSetInitResult(NTSTATUS status, uint32_t hooks_installed_count) {
  if (g_data_header != NULL) {
    SvAtomicStore32(&g_data_header->init_status, (int32_t)status);
    SvAtomicStoreU32(&g_data_header->hooks_installed_count, hooks_installed_count);
  }
}

_Use_decl_annotations_ void SvRingUpdateHooksInstalledCount(uint32_t hooks_installed_count) {
  if (g_data_header != NULL) {
    SvAtomicStoreU32(&g_data_header->hooks_installed_count, hooks_installed_count);
  }
}

void SvRingIncrementUnhookDetected(void) {
  if (g_data_header != NULL) {
    (void)SvAtomicIncrementU32(&g_data_header->unhook_detected_count);
  }
}
