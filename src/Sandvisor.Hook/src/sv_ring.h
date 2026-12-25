#ifndef SANDVISOR_HOOK_SRC_SV_RING_H_
#define SANDVISOR_HOOK_SRC_SV_RING_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <sal.h>
#include <winternl.h>

#include "../include/sv_hook_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

// Lock-free MPSC shared-memory telemetry ring producer + serialized ChildInjectSlot.
//
// Thread safety:
// - SvRingInit must be called once from SvHookInit outside LdrpLoaderLock.
// - SvRingPublish* functions are lock-free, wait-free bounded, and safe from any hooked thread.
// - SvRingNotifyChildProcess serializes concurrent child launches via atomic spinlock.

NTSTATUS SvRingInit(_In_ const SvBootstrapBlock* block);

// Returns true iff ring is initialized and ControlPage->kill_switch == 0.
bool SvRingIsActive(void);

// Returns true iff ring is active and the category bit is enabled in ControlPage.
bool SvRingIsCategoryEnabled(_In_ SvApiCategory category);

// Returns ControlPage->flags (0 if not initialized).
uint32_t SvRingGetControlFlags(void);

// Publishes an API event into the MPSC ring without blocking.
// Increments dropped_events and returns false if the ring is full or inactive.
bool SvRingPublishEvent(_In_ SvApiId api_id, _In_ SvApiCategory category, _In_ uint16_t event_flags,
                        _In_ int32_t ntstatus_or_ret, _In_ uint32_t caller_trust_tier,
                        _In_ uint32_t caller_rva, _In_ uint64_t aux_value,
                        _In_reads_bytes_opt_(arg1_len) const void* arg1, _In_ uint16_t arg1_len,
                        _In_reads_bytes_opt_(arg2_len) const void* arg2, _In_ uint16_t arg2_len,
                        _In_reads_bytes_opt_(detail_len) const void* detail,
                        _In_ uint16_t detail_len);

// Publishes a bounded raw memory payload extraction snapshot (<= 32 KiB, capped at
// kSvMaxMemorySnapshotsPerProcess per process). Copies directly from source_ptr via
// SEH-protected 512-byte chunks so callers never need large stack buffers.
bool SvRingPublishMemoryPayload(_In_ SvMemoryPayloadReason reason, _In_ uint64_t base_address,
                                _In_ uint64_t region_size, _In_ uint32_t target_pid,
                                _In_ uint32_t caller_trust_tier, _In_ uint32_t caller_rva,
                                _In_opt_ const void* source_ptr, _In_ uint32_t source_bytes);

// Publishes a high-confidence Tier B security/anti-evasion/unhook signal record.
bool SvRingPublishSecuritySignal(_In_ SvSignalCode signal_code, _In_ SvSignalSeverity severity,
                                 _In_ uint16_t score, _In_ uint32_t caller_trust_tier,
                                 _In_ uint32_t caller_rva, _In_ uint64_t aux_value,
                                 _In_reads_bytes_opt_(detail_len) const void* detail,
                                 _In_ uint16_t detail_len);

// Serializes a suspended child process handoff to the external injector/GuestAgent
// and waits up to kSvChildInjectTimeoutMs for InjectAckEvent + monotonic ack sequence.
// Returns true if acknowledged before timeout, false on timeout/error (Fail-Open).
bool SvRingNotifyChildProcess(_In_ uint32_t child_pid, _In_ uint32_t child_tid,
                              _In_ bool child_is_wow64, _In_ uint32_t child_flags,
                              _In_ uint64_t child_process_handle,
                              _In_ uint64_t child_thread_handle);

void SvRingSetInitResult(_In_ NTSTATUS status, _In_ uint32_t hooks_installed_count);

void SvRingUpdateHooksInstalledCount(_In_ uint32_t hooks_installed_count);

void SvRingIncrementUnhookDetected(void);

#ifdef __cplusplus
}
#endif

#endif  // SANDVISOR_HOOK_SRC_SV_RING_H_
