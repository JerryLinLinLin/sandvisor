#ifndef SANDVISOR_HOOK_INCLUDE_SV_HOOK_ABI_H_
#define SANDVISOR_HOOK_INCLUDE_SV_HOOK_ABI_H_

#include <stddef.h>
#include <stdint.h>

#include "sv_hook_ids_gen.h"

#ifdef __cplusplus
extern "C" {
#endif

// Cross-bitness (x64 & x86 WoW64) binary ABI shared between Sandvisor.Hook DLLs,
// native test harnesses, and the C# GuestAgent telemetry consumer.
//
// Invariants:
// - Fixed-width integers only (no pointers, size_t, or ULONG_PTR in shared memory).
// - Explicit padding and compile-time _Static_assert checks on sizeof and offsetof.
// - Little-endian Windows layout.

// Opaque non-ASCII 32-bit shared-memory magics (high bit set, so typed as uint32_t macros
// rather than ISO C17 int-typed enumerators to avoid MSVC C4245 signed/unsigned warnings).
#define kSvControlPageMagic ((uint32_t)0x8A3F1C92u)
#define kSvDataRingMagic ((uint32_t)0xB4D17E29u)
#define kSvBootstrapMagic ((uint32_t)0xE71A54C3u)

enum {
  kSvHookAbiVersion = 2u,
  kSvControlPageSizeBytes = 4096u,
  kSvDataRingHeaderSizeBytes = 4096u,
  kSvMinRingCapacityBytes = 65536u,        // 64 KiB minimum (must be power of 2)
  kSvMaxRingCapacityBytes = 4194304u,      // 4 MiB maximum (must be power of 2)
  kSvDefaultRingCapacityBytes = 1048576u,  // 1 MiB (must be power of 2)
  kSvMaxRecordBytes = 2048u,
  kSvMaxArgBytes = 512u,
  kSvTlvMaxPayloadBytes = 1024u,
  kSvMaxMemoryPayloadChunkBytes = 32768u,   // 32 KiB max per memory payload chunk
  kSvMaxMemoryPayloadRecordBytes = 36864u,  // Header + body + up to 32 KiB payload
  kSvMaxMemorySnapshotsPerProcess = 4u,
  kSvDefaultMaxMemorySnapshots = 8u,
  kSvMaxMemorySnapshotBytes = 16777216u,  // 16 MiB max out-of-process memory snapshot
  kSvMemorySnapshotRingSlots = 8u,
  kSvMaxSyncSnapshotTimeoutMs = 150u,
  kSvDefaultHotApiRateCapPerSec = 64u,
  kSvBootstrapMaxPathChars = 260u,
  kSvChildInjectTimeoutMs = 1500u,
};

enum {
  kSvCategoryMaskAll = 0x7FFFFFFFu,
};

typedef enum SvCallerTrustTier {
  kSvCallerTrustSystemUi = 0u,      // 0.0x: Microsoft system/UI framework DLL
  kSvCallerTrustApp = 1u,           // 1.0x: Application or third-party image
  kSvCallerTrustUnbackedExec = 2u,  // 2.0x: Unbacked MEM_PRIVATE/MEM_MAPPED executable code
} SvCallerTrustTier;

typedef enum SvRecordKind {
  kSvRecordKindPadWrap = 1u,
  kSvRecordKindApiEvent = 2u,
  kSvRecordKindMemoryPayload = 3u,
  kSvRecordKindSecuritySignal = 4u,
} SvRecordKind;

typedef enum SvMemoryPayloadReason {
  kSvMemReasonRwToRxUnpack = 1u,
  kSvMemReasonRemotePeWrite = 2u,
  kSvMemReasonHollowedImage = 3u,
  kSvMemReasonHollowResumeDiff = 4u,
  kSvMemReasonGhostingImage = 5u,
  kSvMemReasonDotNetAssembly = 6u,
  kSvMemReasonAmsiFullScript = 7u,
  kSvMemReasonEarlyCascade = 8u,
} SvMemoryPayloadReason;

enum {
  kSvSnapFlagNone = 0u,
  kSvSnapFlagSyncWait = 1u,
  kSvSnapFlagResolveHandlePid = 2u,
  kSvSnapFlagCheckBackingFile = 4u,
  kSvSnapFlagLowConfidenceCheck = 8u,
  kSvSnapFlagAuxIsSetPc = 16u,
  kSvSnapFlagBaseIsSetRcx = 32u,
};

typedef enum SvSignalSeverity {
  kSvSeverityInfo = 1u,
  kSvSeverityLow = 2u,
  kSvSeverityMedium = 3u,
  kSvSeverityHigh = 4u,
  kSvSeverityCritical = 5u,
} SvSignalSeverity;

enum {
  kSvEventFlagNone = 0u,
  kSvEventFlagAntiRdpProbe = 0x0001u,
  kSvEventFlagRootDeviceProbe = 0x0002u,
  kSvEventFlagUnhookSuspicious = 0x0004u,
  kSvEventFlagChildCreatedSuspended = 0x0008u,
  kSvEventFlagChildInjectTimedOut = 0x0010u,
  kSvEventFlagBadPointerRecovered = 0x0020u,
  kSvEventFlagTruncated = 0x0040u,
  kSvEventFlagTlsSecretCaptured = 0x0080u,
  kSvEventFlagMemoryPayloadExtracted = 0x0100u,
  kSvEventFlagRateLimited = 0x0200u,
  kSvEventFlagTlvPayload = 0x0400u,
  kSvEventFlagHwbpContext = 0x0800u,
};

enum {
  kSvControlFlagNone = 0u,
  kSvControlFlagEnableUser32Hook = 0x0001u,
  kSvControlFlagEnableSyscallInstrumentation = 0x0002u,
  kSvControlFlagEdgeWakeup = 0x0004u,
};

typedef enum SvHookProfileTier {
  kSvProfileTierCore = 0u,
  kSvProfileTierBalanced = 1u,
  kSvProfileTierForensic = 2u,
} SvHookProfileTier;

enum {
  kSvNoisePolicyNone = 0u,
  kSvNoisePolicySuppressSystemUi = 0x0001u,
  kSvNoisePolicyRateLimitHotApis = 0x0002u,
  kSvNoisePolicyDedupAmsi = 0x0004u,
};

enum {
  kSvBootstrapFlagNone = 0u,
  kSvBootstrapFlagLateAttach = 0x0001u,
};

// Mapped GuestAgent RW / Target PAGE_READONLY (4096 bytes).
typedef struct SvControlPage {
  uint32_t magic;                    // kSvControlPageMagic
  uint32_t version;                  // kSvHookAbiVersion
  uint32_t target_pid;               // Bound target PID
  uint32_t flags;                    // kSvControlFlag*
  uint64_t process_start_key;        // Unique kernel process start key
  uint64_t read_cursor;              // Consumer monotonic byte cursor (release-stored)
  uint32_t kill_switch;              // Non-zero => immediate pass-through
  uint32_t enabled_categories_mask;  // Bitmask of (1u << SvApiCategory)
  uint32_t last_inject_ack_seq;      // Last acknowledged ChildInjectSlot sequence
  uint32_t reserved0;
  uint32_t profile_tier;              // SvHookProfileTier (0=Core, 1=Balanced, 2=Forensic)
  uint32_t noise_policy_flags;        // kSvNoisePolicy*
  uint32_t hot_api_rate_cap_per_sec;  // Default 64; 0 = unlimited
  uint32_t max_memory_snapshots;      // Default 8
  uint64_t hook_group_disable_mask;   // Bitmask disabling specific hook groups
  uint32_t snap_ack_seq;  // Latest completed snapshot ticket written by MemorySnapshotWorker
  uint32_t snap_ctrl_reserved;
  uint64_t snap_slot_claimed_seq[kSvMemorySnapshotRingSlots];  // Offset 80: per-slot claimed seq
  uint64_t snap_slot_done_seq[kSvMemorySnapshotRingSlots];     // Offset 144: per-slot completed seq
  uint32_t consumer_sleeping;  // Offset 208: 1 when HookRingConsumer is asleep (opt-in edge wakeup)
  uint8_t reserved[kSvControlPageSizeBytes - 212u];
} SvControlPage;

// 64-byte (1 cache line) lock-free out-of-process memory snapshot request slot.
typedef struct SvMemorySnapshotRequest {
  uint64_t seq;                 // 0 = free; odd = writing; even > 0 = ready for worker
  uint64_t base_address;        // Base VA to dump (0 => resolve PEB ImageBaseAddress)
  uint64_t region_size;         // Requested bytes (0 => auto PE SizeOfImage; capped at 16 MiB)
  uint64_t aux_handle;          // Thread handle for PID resolution or OEP VA
  uint32_t target_pid;          // Target PID (0 => self or resolve from aux_handle)
  uint32_t reason;              // SvMemoryPayloadReason
  uint32_t flags;               // kSvSnapFlag*
  uint32_t caller_tid;          // Producer thread ID
  uint64_t timestamp_filetime;  // UTC FILETIME from NtQuerySystemTime
  uint64_t reserved0;           // Monotonic snap_head_seq ticket
} SvMemorySnapshotRequest;

// Mapped GuestAgent PAGE_READONLY / Target PAGE_READWRITE (4096 bytes header
// followed immediately by ring_capacity bytes of ring payload).
typedef struct SvDataRingHeader {
  // Cache line 0: immutable header metadata.
  uint32_t magic;               // kSvDataRingMagic
  uint32_t version;             // kSvHookAbiVersion
  uint32_t ring_capacity;       // Power of 2 (e.g. 1048576)
  uint32_t target_arch;         // 64 for x64, 32 for x86 WoW64
  uint8_t reserved0[24];        // Padding to offset 40
  uint64_t generated_abi_hash;  // FNV-1a 64-bit HookGen spec ABI hash
  uint8_t pad_line0[16];        // Padding to cache line 1 (offset 64)

  // Cache line 1 (offset 64): producer MPSC hot counters.
  uint64_t write_reserve;          // Monotonic byte offset reserved via CAS
  uint64_t committed_seq;          // Monotonic committed event counter
  uint64_t dropped_events;         // Dropped events when ring is full
  uint32_t unhook_detected_count;  // Integrity violations detected
  int32_t init_status;             // NTSTATUS from SvHookInit
  uint32_t hooks_installed_count;  // Active hooks count
  uint32_t reserved1;
  uint8_t pad_line1[24];

  // Cache line 2 (offset 128): serialized ChildInjectSlot.
  uint32_t child_lock;            // Atomic spinlock (0=free, 1=busy)
  uint32_t child_request_seq;     // Monotonic request sequence (release-stored last)
  uint32_t child_pid;             // Child process ID
  uint32_t child_tid;             // Child primary thread ID
  uint32_t child_is_wow64;        // 1 if child is WoW64 x86, else 0
  uint32_t child_flags;           // Caller flags (bit 0 = caller_wanted_suspended)
  uint64_t child_process_handle;  // Raw handle value in parent process
  uint64_t child_thread_handle;   // Raw handle value in parent process
  uint8_t pad_line2[24];          // Padding to cache line 3 (offset 192)

  // Cache line 3 (offset 192): 8-slot lock-free SvMemorySnapshotRing metadata.
  uint32_t snap_head_seq;  // Offset 192: monotonic producer ticket counter
  uint32_t snap_ack_seq;   // Offset 196: reserved (live worker ack is in RO ControlPage)
  uint32_t snap_dropped;   // Offset 200: dropped snapshot requests when all 8 slots full
  uint32_t snap_reserved;  // Offset 204
  uint64_t snap_pad[6];    // Offsets 208..255 -> aligns snap_slots[8] to offset 256

  // Cache lines 4..11 (offsets 256..767): 8 lock-free 64-byte snapshot request slots.
  SvMemorySnapshotRequest snap_slots[kSvMemorySnapshotRingSlots];
  uint8_t pad_tail[kSvDataRingHeaderSizeBytes - 768u];
} SvDataRingHeader;

// 8-byte aligned record framing header inside the MPSC ring buffer.
// Producer writes all header/body bytes FIRST, then release-stores
// commit_pos = (record_monotonic_offset + 1).
// Consumer at monotonic `cursor` reads commit_pos with acquire semantics:
// the record is ready if and only if commit_pos == (cursor + 1).
// This eliminates stale-lap races while keeping DataRing PAGE_READONLY in consumer.
typedef struct SvRingRecordHeader {
  uint32_t total_size;    // Total 8-byte aligned bytes (header + payload)
  uint16_t record_kind;   // SvRecordKind
  uint16_t header_flags;  // Reserved / flags
  uint64_t sequence;      // Monotonic event sequence (0 for pad_wrap)
  uint64_t commit_pos;    // Release-stored (record_pos + 1) when committed
} SvRingRecordHeader;

// Fixed body for kSvRecordKindApiEvent, immediately followed by UTF-8 payload:
// [arg1_bytes (arg1_len)][arg2_bytes (arg2_len)][detail_bytes (detail_len)]
// padded with zero bytes up to total_size.
typedef struct SvApiEventRecord {
  uint64_t timestamp_filetime;  // UTC FILETIME from NtQuerySystemTime
  uint32_t tid;                 // Calling thread ID
  uint32_t api_id;              // SvApiId
  uint16_t category;            // SvApiCategory
  uint16_t event_flags;         // kSvEventFlag*
  int32_t ntstatus_or_ret;      // NTSTATUS or Win32/int return value
  uint32_t caller_trust_tier;   // SvCallerTrustTier
  uint32_t caller_rva;          // RVA inside caller image (0 if unbacked)
  uint16_t arg1_len;            // UTF-8 byte length of arg1
  uint16_t arg2_len;            // UTF-8 byte length of arg2
  uint16_t detail_len;          // UTF-8 byte length of detail
  uint16_t reserved;
  uint64_t aux_value;  // API-specific numeric attribute
} SvApiEventRecord;

// Fixed body for kSvRecordKindMemoryPayload, immediately followed by
// `captured_bytes` (<= kSvMaxMemoryPayloadChunkBytes) raw payload bytes.
typedef struct SvMemoryPayloadRecord {
  uint64_t timestamp_filetime;  // UTC FILETIME from NtQuerySystemTime
  uint32_t tid;                 // Calling thread ID
  uint32_t reason;              // SvMemoryPayloadReason
  uint64_t base_address;        // Base VA of extracted memory region
  uint64_t region_size;         // Full size of memory region
  uint32_t captured_bytes;      // Raw byte count following this struct (<= 32768)
  uint32_t target_pid;          // Owning PID (current or remote target)
  uint32_t caller_trust_tier;   // SvCallerTrustTier
  uint32_t caller_rva;          // Caller RVA inside image (0 if unbacked)
} SvMemoryPayloadRecord;

// Fixed body for kSvRecordKindSecuritySignal, immediately followed by
// `detail_len` UTF-8 bytes of signal summary/detail.
typedef struct SvSecuritySignalRecord {
  uint64_t timestamp_filetime;  // UTC FILETIME from NtQuerySystemTime
  uint32_t tid;                 // Calling thread ID
  uint32_t signal_code_id;      // SvSignalCode
  uint16_t severity;            // SvSignalSeverity
  uint16_t score;               // Confidence/risk score (0..100)
  uint32_t caller_trust_tier;   // SvCallerTrustTier
  uint32_t caller_rva;          // Caller RVA inside image (0 if unbacked)
  uint16_t detail_len;          // UTF-8 byte length of detail text
  uint16_t reserved;
  uint64_t aux_value;  // Signal-specific numeric value
} SvSecuritySignalRecord;

// Passed by the 3-arg PPS_APC_ROUTINE bootstrap stub to SvHookInit(block).
// Uses fixed-width uint64_t handles/addresses so the layout is identical across
// x64 injector and both x64 and x86 WoW64 targets.
typedef struct SvBootstrapBlock {
  uint32_t magic;                         // kSvBootstrapMagic
  uint32_t version;                       // kSvHookAbiVersion
  uint32_t struct_size;                   // sizeof(SvBootstrapBlock)
  uint32_t init_flags;                    // kSvBootstrapFlag*
  uint64_t control_section_handle;        // Duplicated RO section handle
  uint64_t data_section_handle;           // Duplicated RW section handle
  uint64_t data_ready_event_handle;       // Duplicated EVENT_MODIFY_STATE handle
  uint64_t inject_ack_event_handle;       // Duplicated SYNCHRONIZE handle
  uint64_t fn_ldr_load_dll;               // Target-arch ntdll!LdrLoadDll address
  uint64_t fn_ldr_get_procedure_address;  // Target-arch ntdll!LdrGetProcedureAddress
  uint64_t out_module_base;               // Filled by APC stub after LdrLoadDll
  int32_t out_status;                     // Filled by APC stub / SvHookInit
  uint32_t dll_path_length_bytes;         // Byte length of dll_path_buf (excl. NUL)
  uint64_t self_stub_base;  // Base of APC bootstrap shellcode page to release after return
  uint8_t reserved_pad[24];
  uint16_t dll_path_buf[kSvBootstrapMaxPathChars];  // UTF-16LE absolute DLL path
  uint32_t reserved_tail;
} SvBootstrapBlock;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(SvControlPage) == kSvControlPageSizeBytes,
               "SvControlPage must be exactly 4096 bytes");
_Static_assert(offsetof(SvControlPage, read_cursor) == 24u,
               "SvControlPage.read_cursor offset mismatch");
_Static_assert(offsetof(SvControlPage, kill_switch) == 32u,
               "SvControlPage.kill_switch offset mismatch");
_Static_assert(offsetof(SvControlPage, last_inject_ack_seq) == 40u,
               "SvControlPage.last_inject_ack_seq offset mismatch");
_Static_assert(offsetof(SvControlPage, profile_tier) == 48u,
               "SvControlPage.profile_tier offset mismatch");
_Static_assert(offsetof(SvControlPage, noise_policy_flags) == 52u,
               "SvControlPage.noise_policy_flags offset mismatch");
_Static_assert(offsetof(SvControlPage, hot_api_rate_cap_per_sec) == 56u,
               "SvControlPage.hot_api_rate_cap_per_sec offset mismatch");
_Static_assert(offsetof(SvControlPage, max_memory_snapshots) == 60u,
               "SvControlPage.max_memory_snapshots offset mismatch");
_Static_assert(offsetof(SvControlPage, hook_group_disable_mask) == 64u,
               "SvControlPage.hook_group_disable_mask offset mismatch");
_Static_assert(offsetof(SvControlPage, snap_ack_seq) == 72u,
               "SvControlPage.snap_ack_seq offset mismatch");
_Static_assert(offsetof(SvControlPage, snap_slot_claimed_seq) == 80u,
               "SvControlPage.snap_slot_claimed_seq offset mismatch");
_Static_assert(offsetof(SvControlPage, snap_slot_done_seq) == 144u,
               "SvControlPage.snap_slot_done_seq offset mismatch");
_Static_assert(offsetof(SvControlPage, consumer_sleeping) == 208u,
               "SvControlPage.consumer_sleeping offset mismatch");
_Static_assert(offsetof(SvControlPage, reserved) == 212u, "SvControlPage.reserved offset mismatch");

_Static_assert(sizeof(SvMemorySnapshotRequest) == 64u,
               "SvMemorySnapshotRequest must be exactly 64 bytes");
_Static_assert(offsetof(SvMemorySnapshotRequest, base_address) == 8u,
               "SvMemorySnapshotRequest.base_address offset mismatch");
_Static_assert(offsetof(SvMemorySnapshotRequest, target_pid) == 32u,
               "SvMemorySnapshotRequest.target_pid offset mismatch");
_Static_assert(offsetof(SvMemorySnapshotRequest, timestamp_filetime) == 48u,
               "SvMemorySnapshotRequest.timestamp_filetime offset mismatch");
_Static_assert(offsetof(SvMemorySnapshotRequest, reserved0) == 56u,
               "SvMemorySnapshotRequest.reserved0 offset mismatch");

_Static_assert(sizeof(SvDataRingHeader) == kSvDataRingHeaderSizeBytes,
               "SvDataRingHeader must be exactly 4096 bytes");
_Static_assert(offsetof(SvDataRingHeader, generated_abi_hash) == 40u,
               "SvDataRingHeader.generated_abi_hash must reside at offset 40");
_Static_assert(offsetof(SvDataRingHeader, write_reserve) == 64u,
               "SvDataRingHeader.write_reserve must start on cache line 1");
_Static_assert(offsetof(SvDataRingHeader, child_lock) == 128u,
               "SvDataRingHeader.child_lock must start on cache line 2");
_Static_assert(offsetof(SvDataRingHeader, child_process_handle) == 152u,
               "SvDataRingHeader.child_process_handle offset mismatch");
_Static_assert(offsetof(SvDataRingHeader, snap_head_seq) == 192u,
               "SvDataRingHeader.snap_head_seq must start on cache line 3");
_Static_assert(offsetof(SvDataRingHeader, snap_ack_seq) == 196u,
               "SvDataRingHeader.snap_ack_seq offset mismatch");
_Static_assert(offsetof(SvDataRingHeader, snap_dropped) == 200u,
               "SvDataRingHeader.snap_dropped offset mismatch");
_Static_assert(offsetof(SvDataRingHeader, snap_slots) == 256u,
               "SvDataRingHeader.snap_slots must start on cache line 4 (offset 256)");
_Static_assert(offsetof(SvDataRingHeader, pad_tail) == 768u,
               "SvDataRingHeader.pad_tail offset mismatch");

_Static_assert(sizeof(SvRingRecordHeader) == 24u, "SvRingRecordHeader must be 24 bytes");
_Static_assert(offsetof(SvRingRecordHeader, commit_pos) == 16u,
               "SvRingRecordHeader.commit_pos offset mismatch");

_Static_assert(sizeof(SvApiEventRecord) == 48u, "SvApiEventRecord must be 48 bytes");
_Static_assert(offsetof(SvApiEventRecord, aux_value) == 40u,
               "SvApiEventRecord.aux_value offset mismatch");

_Static_assert(sizeof(SvMemoryPayloadRecord) == 48u, "SvMemoryPayloadRecord must be 48 bytes");
_Static_assert(offsetof(SvMemoryPayloadRecord, base_address) == 16u,
               "SvMemoryPayloadRecord.base_address offset mismatch");
_Static_assert(offsetof(SvMemoryPayloadRecord, captured_bytes) == 32u,
               "SvMemoryPayloadRecord.captured_bytes offset mismatch");

_Static_assert(sizeof(SvSecuritySignalRecord) == 40u, "SvSecuritySignalRecord must be 40 bytes");
_Static_assert(offsetof(SvSecuritySignalRecord, signal_code_id) == 12u,
               "SvSecuritySignalRecord.signal_code_id offset mismatch");
_Static_assert(offsetof(SvSecuritySignalRecord, aux_value) == 32u,
               "SvSecuritySignalRecord.aux_value offset mismatch");

_Static_assert(sizeof(SvBootstrapBlock) == 640u, "SvBootstrapBlock must be exactly 640 bytes");
_Static_assert(offsetof(SvBootstrapBlock, control_section_handle) == 16u,
               "SvBootstrapBlock.control_section_handle offset mismatch");
_Static_assert(offsetof(SvBootstrapBlock, fn_ldr_load_dll) == 48u,
               "SvBootstrapBlock.fn_ldr_load_dll offset mismatch");
_Static_assert(offsetof(SvBootstrapBlock, out_module_base) == 64u,
               "SvBootstrapBlock.out_module_base offset mismatch");
_Static_assert(offsetof(SvBootstrapBlock, self_stub_base) == 80u,
               "SvBootstrapBlock.self_stub_base offset mismatch");
_Static_assert(offsetof(SvBootstrapBlock, dll_path_buf) == 112u,
               "SvBootstrapBlock.dll_path_buf offset mismatch");
#endif

#ifdef __cplusplus
}
#endif

#endif  // SANDVISOR_HOOK_INCLUDE_SV_HOOK_ABI_H_
