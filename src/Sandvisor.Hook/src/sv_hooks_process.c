#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <intrin.h>
#include <sal.h>
#include <winternl.h>

#include "../include/sv_hook_abi.h"
#include "sv_atomics.h"
#include "sv_caller.h"
#include "sv_crt_runtime.h"
#include "sv_dup_merge.h"
#include "sv_module_hooks.h"
#include "sv_ntapi.h"
#include "sv_reentrancy.h"
#include "sv_ring.h"
#include "sv_seh.h"
#include "sv_syscall_ic.h"
#include "sv_tlv_encoder.h"
#include "sv_trampoline.h"

// ---------------------------------------------------------------------------
// Lock-Free Trackers (Hollowing Reasons, Ghosting, PoolParty Handles, WTH RSP)
// ---------------------------------------------------------------------------

enum {
  kSvHollowTrackerSlots = 16u,
  kSvGhostTrackerSlots = 16u,
  kSvRemoteDupHandleSlots = 32u,
  kSvWthTrackerSlots = 16u,
  kSvTrackerSpinLimit = 8192u,
  kSvMaxPrivilegeEntries = 64u,  // Windows defines about 36 privileges
  kSvProcessInstrumentationCallbackClass = 40u,
  kSvAlpcAssociateCompletionPortClass = 2u,
  kSvJobObjectAssociateCompletionPortClass = 7u,

  kSvHollowReasonNone = 0u,
  kSvHollowReasonRemoteProtExec = 1u << 0,
  kSvHollowReasonRemoteUnmapImage = 1u << 1,
  kSvHollowReasonRemotePeWrite = 1u << 2,
  kSvHollowReasonRemoteSecImageMap = 1u << 3,
  kSvHollowReasonRemoteSetContext = 1u << 4,
  kSvHollowHighConfidenceMask = kSvHollowReasonRemoteUnmapImage | kSvHollowReasonRemotePeWrite |
                                kSvHollowReasonRemoteSecImageMap,
};

#if defined(_M_AMD64)
enum {
  kSvWow64ContextControl = 0x00010001u,
  kSvWow64ContextInteger = 0x00010002u,
  kSvWow64ContextDebugRegisters = 0x00010010u,
};
_Static_assert(kSvWow64ContextControl == WOW64_CONTEXT_CONTROL,
               "kSvWow64ContextControl must match WOW64_CONTEXT_CONTROL");
_Static_assert(kSvWow64ContextInteger == WOW64_CONTEXT_INTEGER,
               "kSvWow64ContextInteger must match WOW64_CONTEXT_INTEGER");
_Static_assert(kSvWow64ContextDebugRegisters == WOW64_CONTEXT_DEBUG_REGISTERS,
               "kSvWow64ContextDebugRegisters must match WOW64_CONTEXT_DEBUG_REGISTERS");
#endif

enum {
  kSvCreateProcSlots = 64u,
  kSvMaxOsCreateProcInitWriteBytes = 65536u,
};
static const uint32_t kSvCreateProcSlotInvalid = 0xFFFFFFFFu;

typedef struct SvCreateProcSlot {
  volatile uint32_t tid;
  volatile uint32_t child_pid;
  volatile uint32_t depth;
} SvCreateProcSlot;

static SvCreateProcSlot g_create_proc_slots[kSvCreateProcSlots];

static uint32_t CreateProcSlotEnter(_In_ uint32_t tid, _Out_ uint32_t* out_prev_child_pid) {
  *out_prev_child_pid = 0u;
  if (tid == 0u) {
    return kSvCreateProcSlotInvalid;
  }
  for (uint32_t i = 0u; i < kSvCreateProcSlots; ++i) {
    if (SvAtomicLoadU32(&g_create_proc_slots[i].tid) == tid) {
      *out_prev_child_pid = SvAtomicLoadU32(&g_create_proc_slots[i].child_pid);
      SvAtomicStoreU32(&g_create_proc_slots[i].child_pid, 0u);
      const uint32_t d = SvAtomicLoadU32(&g_create_proc_slots[i].depth);
      SvAtomicStoreU32(&g_create_proc_slots[i].depth, d + 1u);
      return i;
    }
  }
  for (uint32_t i = 0u; i < kSvCreateProcSlots; ++i) {
    if (SvAtomicCompareExchangeU32(&g_create_proc_slots[i].tid, tid, 0u) == 0u) {
      SvAtomicStoreU32(&g_create_proc_slots[i].child_pid, 0u);
      SvAtomicStoreU32(&g_create_proc_slots[i].depth, 1u);
      return i;
    }
  }
  return kSvCreateProcSlotInvalid;
}

static void CreateProcSlotSetChildPid(_In_ uint32_t tid, _In_ uint32_t child_pid) {
  if (tid == 0u || child_pid == 0u) {
    return;
  }
  for (uint32_t i = 0u; i < kSvCreateProcSlots; ++i) {
    if (SvAtomicLoadU32(&g_create_proc_slots[i].tid) == tid) {
      SvAtomicStoreU32(&g_create_proc_slots[i].child_pid, child_pid);
      return;
    }
  }
}

static bool CreateProcSlotMatchesChild(_In_ uint32_t tid, _In_ uint32_t target_pid) {
  if (tid == 0u || target_pid == 0u) {
    return false;
  }
  for (uint32_t i = 0u; i < kSvCreateProcSlots; ++i) {
    if (SvAtomicLoadU32(&g_create_proc_slots[i].tid) == tid &&
        SvAtomicLoadU32(&g_create_proc_slots[i].child_pid) == target_pid) {
      return true;
    }
  }
  return false;
}

static void CreateProcSlotLeave(_In_ uint32_t slot_idx, _In_ uint32_t prev_child_pid) {
  if (slot_idx >= kSvCreateProcSlots) {
    return;
  }
  const uint32_t d = SvAtomicLoadU32(&g_create_proc_slots[slot_idx].depth);
  if (d > 1u) {
    SvAtomicStoreU32(&g_create_proc_slots[slot_idx].child_pid, prev_child_pid);
    SvAtomicStoreU32(&g_create_proc_slots[slot_idx].depth, d - 1u);
    return;
  }
  SvAtomicStoreU32(&g_create_proc_slots[slot_idx].child_pid, 0u);
  SvAtomicStoreU32(&g_create_proc_slots[slot_idx].depth, 0u);
  SvAtomicMemoryBarrier();
  SvAtomicStoreU32(&g_create_proc_slots[slot_idx].tid, 0u);
}

typedef enum SvPoolPartyObjectType {
  kSvPoolPartyObjNone = 0u,
  kSvPoolPartyObjWorkerFactory = 1u,
  kSvPoolPartyObjIoCompletion = 2u,
  kSvPoolPartyObjIrTimer = 3u,
  kSvPoolPartyObjJob = 4u,
  kSvPoolPartyObjAlpcPort = 5u,
} SvPoolPartyObjectType;

typedef struct SvHollowTrackerEntry {
  volatile uint32_t seq;
  volatile uint32_t pid;
  volatile uint32_t reason_mask;
  volatile uint32_t reserved;
  volatile uint64_t set_pc_rip;
  volatile uint64_t set_pc_rcx;
} SvHollowTrackerEntry;

typedef struct SvRemoteDupHandleEntry {
  volatile uint32_t seq;
  volatile uint32_t object_type;
  volatile uint64_t raw_handle;
} SvRemoteDupHandleEntry;

typedef struct SvWthTrackerEntry {
  volatile uint32_t seq;
  volatile uint32_t pid;
  volatile uint64_t rsp;
} SvWthTrackerEntry;

static SvHollowTrackerEntry g_hollow_entries[kSvHollowTrackerSlots];
static volatile uint32_t g_hollow_cursor = 0u;
static volatile uint32_t g_hollow_write_lock = 0u;
static volatile uint32_t g_ghost_pids[kSvGhostTrackerSlots];
static volatile uint32_t g_ghost_cursor = 0u;
static SvRemoteDupHandleEntry g_remote_dup_entries[kSvRemoteDupHandleSlots];
static volatile uint32_t g_remote_dup_cursor = 0u;
static volatile uint32_t g_remote_dup_write_lock = 0u;
// Set once this process closed a handle inside another process that may be to one of these objects.
static volatile uint32_t g_remote_source_closed = 0u;
static SvWthTrackerEntry g_wth_entries[kSvWthTrackerSlots];
static volatile uint32_t g_wth_cursor = 0u;
static volatile uint32_t g_wth_write_lock = 0u;

static bool TryAcquireBoundedTrackerLock(_Inout_ volatile uint32_t* lock) {
  for (uint32_t spin = 0u; spin < kSvTrackerSpinLimit; ++spin) {
    if (SvAtomicCompareExchangeU32(lock, 1u, 0u) == 0u) {
      return true;
    }
    SvCpuRelax();
  }
  return false;
}

static void ReleaseBoundedTrackerLock(_Inout_ volatile uint32_t* lock) {
  SvAtomicStoreU32(lock, 0u);
}

static void RecordHollowSuspect(_In_ uint32_t pid, _In_ uint32_t reason_bit,
                                _In_ uint64_t set_pc_rip, _In_ uint64_t set_pc_rcx) {
  if (pid == 0u || pid == SvGetCurrentProcessId() || reason_bit == 0u) {
    return;
  }
  if (!TryAcquireBoundedTrackerLock(&g_hollow_write_lock)) {
    return;
  }

  uint32_t target_idx = kSvHollowTrackerSlots;
  for (uint32_t i = 0u; i < kSvHollowTrackerSlots; ++i) {
    if (SvAtomicLoadU32(&g_hollow_entries[i].pid) == pid) {
      target_idx = i;
      break;
    }
  }

  const bool updating_existing = (target_idx < kSvHollowTrackerSlots);
  if (!updating_existing) {
    target_idx = (SvAtomicIncrementU32(&g_hollow_cursor) - 1u) & (kSvHollowTrackerSlots - 1u);
  }

  SvHollowTrackerEntry* entry = &g_hollow_entries[target_idx];
  const uint32_t prev_mask = updating_existing ? SvAtomicLoadU32(&entry->reason_mask) : 0u;
  const uint64_t prev_rip = updating_existing ? SvAtomicLoadU64(&entry->set_pc_rip) : 0u;
  const uint64_t prev_rcx = updating_existing ? SvAtomicLoadU64(&entry->set_pc_rcx) : 0u;

  const uint32_t seq = SvAtomicLoadU32(&entry->seq);
  SvAtomicStoreU32(&entry->seq, seq + 1u);
  SvAtomicMemoryBarrier();
  SvAtomicStoreU32(&entry->pid, pid);
  SvAtomicStoreU32(&entry->reason_mask, prev_mask | reason_bit);
  SvAtomicStoreU64(&entry->set_pc_rip, (set_pc_rip != 0u) ? set_pc_rip : prev_rip);
  SvAtomicStoreU64(&entry->set_pc_rcx, (set_pc_rcx != 0u) ? set_pc_rcx : prev_rcx);
  SvAtomicMemoryBarrier();
  SvAtomicStoreU32(&entry->seq, seq + 2u);

  ReleaseBoundedTrackerLock(&g_hollow_write_lock);
}

static bool QueryHollowSuspect(_In_ uint32_t pid, _Out_opt_ uint32_t* out_reason_mask,
                               _Out_opt_ uint64_t* out_set_pc_rip,
                               _Out_opt_ uint64_t* out_set_pc_rcx) {
  if (out_reason_mask != NULL) {
    *out_reason_mask = 0u;
  }
  if (out_set_pc_rip != NULL) {
    *out_set_pc_rip = 0u;
  }
  if (out_set_pc_rcx != NULL) {
    *out_set_pc_rcx = 0u;
  }
  if (pid == 0u || pid == SvGetCurrentProcessId()) {
    return false;
  }

  for (uint32_t i = 0u; i < kSvHollowTrackerSlots; ++i) {
    SvHollowTrackerEntry* entry = &g_hollow_entries[i];
    for (uint32_t attempt = 0u; attempt < 4u; ++attempt) {
      const uint32_t seq1 = SvAtomicLoadU32(&entry->seq);
      if ((seq1 & 1u) != 0u) {
        SvCpuRelax();
        continue;
      }
      SvAtomicMemoryBarrier();
      const uint32_t entry_pid = SvAtomicLoadU32(&entry->pid);
      if (entry_pid != pid) {
        break;
      }
      const uint32_t mask = SvAtomicLoadU32(&entry->reason_mask);
      const uint64_t rip = SvAtomicLoadU64(&entry->set_pc_rip);
      const uint64_t rcx = SvAtomicLoadU64(&entry->set_pc_rcx);
      SvAtomicMemoryBarrier();
      const uint32_t seq2 = SvAtomicLoadU32(&entry->seq);
      if (seq1 == seq2) {
        if (mask == 0u) {
          return false;
        }
        if (out_reason_mask != NULL) {
          *out_reason_mask = mask;
        }
        if (out_set_pc_rip != NULL) {
          *out_set_pc_rip = rip;
        }
        if (out_set_pc_rcx != NULL) {
          *out_set_pc_rcx = rcx;
        }
        return true;
      }
    }
  }
  return false;
}

__declspec(noinline) static bool LooksLikeValidPeWriteBuffer(_In_opt_ const void* buffer,
                                                             _In_ SIZE_T byte_count) {
  if (buffer == NULL || byte_count < 0x44u) {
    return false;
  }
  uint8_t dos_hdr[64] = {0};
  if (!SvSafeCopyBytes(dos_hdr, buffer, sizeof(dos_hdr))) {
    return false;
  }
  if (dos_hdr[0] != 'M' || dos_hdr[1] != 'Z') {
    return false;
  }
  const uint32_t e_lfanew = (uint32_t)dos_hdr[0x3C] | ((uint32_t)dos_hdr[0x3D] << 8) |
                            ((uint32_t)dos_hdr[0x3E] << 16) | ((uint32_t)dos_hdr[0x3F] << 24);
  if (e_lfanew < 0x40u || e_lfanew > 0x1000u || ((SIZE_T)e_lfanew + 4u) > byte_count) {
    return false;
  }
  uint32_t nt_sig = 0u;
  if (!SvSafeReadU32((const uint8_t*)buffer + e_lfanew, &nt_sig)) {
    return false;
  }
  return nt_sig == IMAGE_NT_SIGNATURE;
}

static void RecordGhostSuspectPid(_In_ uint32_t pid) {
  if (pid == 0u || pid == SvGetCurrentProcessId()) {
    return;
  }
  const uint32_t idx = (SvAtomicIncrementU32(&g_ghost_cursor) - 1u) & (kSvGhostTrackerSlots - 1u);
  SvAtomicStoreU32(&g_ghost_pids[idx], pid);
}

static bool IsGhostSuspectPid(_In_ uint32_t pid) {
  if (pid == 0u || pid == SvGetCurrentProcessId()) {
    return false;
  }
  for (uint32_t i = 0u; i < kSvGhostTrackerSlots; ++i) {
    if (SvAtomicLoadU32(&g_ghost_pids[i]) == pid) {
      return true;
    }
  }
  return false;
}

// Queries the live kernel object type for a handle and maps strictly to the 5 kernel object types
// abused by PoolParty (TpWorkerFactory, IoCompletion, IRTimer, Job, ALPC Port). Calling this at
// both NtDuplicateObject record time AND PoolParty API check time detects a handle value that was
// recycled for an object of another type after CloseHandle, without ever hooking NtClose.
__declspec(noinline) static SvPoolPartyObjectType QueryPoolPartyObjectTypeTag(
    _In_opt_ HANDLE handle) {
  if (handle == NULL || handle == INVALID_HANDLE_VALUE) {
    return kSvPoolPartyObjNone;
  }
  // PUBLIC_OBJECT_TYPE_INFORMATION is 104 bytes on x64 (96 on x86) before the appended
  // UTF-16LE type name string; reserve 64 extra WCHARs (128 bytes) so all 5 type names fit.
  struct {
    PUBLIC_OBJECT_TYPE_INFORMATION info;
    uint16_t name_storage[64];
  } type_info = {0};
  ULONG ret_len = 0u;
  if (!NT_SUCCESS(NtQueryObject(handle, (OBJECT_INFORMATION_CLASS)2 /* ObjectTypeInformation */,
                                &type_info, (ULONG)sizeof(type_info), &ret_len))) {
    return kSvPoolPartyObjNone;
  }
  uint16_t wide_type[48] = {0};
  size_t wide_chars = 0u;
  if (!SvSafeReadUnicodeString(&type_info.info.TypeName, wide_type, 48u, &wide_chars, NULL) ||
      wide_chars == 0u) {
    return kSvPoolPartyObjNone;
  }
  if (SvWideEqualsAsciiIgnoreCase(wide_type, wide_chars, "TpWorkerFactory", 15u)) {
    return kSvPoolPartyObjWorkerFactory;
  }
  if (SvWideEqualsAsciiIgnoreCase(wide_type, wide_chars, "IoCompletion", 12u)) {
    return kSvPoolPartyObjIoCompletion;
  }
  if (SvWideEqualsAsciiIgnoreCase(wide_type, wide_chars, "IRTimer", 7u)) {
    return kSvPoolPartyObjIrTimer;
  }
  if (SvWideEqualsAsciiIgnoreCase(wide_type, wide_chars, "Job", 3u)) {
    return kSvPoolPartyObjJob;
  }
  if (SvWideEqualsAsciiIgnoreCase(wide_type, wide_chars, "ALPC Port", 9u)) {
    return kSvPoolPartyObjAlpcPort;
  }
  return kSvPoolPartyObjNone;
}

// The kernel ignores the two lowest bits of a handle, so they must not hide one from the table.
static uint64_t RemoteDupKey(_In_opt_ HANDLE handle) {
  return (uint64_t)(uintptr_t)handle & ~3ULL;
}

// The caller holds g_remote_dup_write_lock.
static void WriteRemoteDupEntry(_Inout_ SvRemoteDupHandleEntry* entry, _In_ uint64_t key,
                                _In_ SvPoolPartyObjectType object_type) {
  const uint32_t seq = SvAtomicLoadU32(&entry->seq);
  SvAtomicStoreU32(&entry->seq, seq + 1u);
  SvAtomicMemoryBarrier();
  SvAtomicStoreU64(&entry->raw_handle, key);
  SvAtomicStoreU32(&entry->object_type, (uint32_t)object_type);
  SvAtomicMemoryBarrier();
  SvAtomicStoreU32(&entry->seq, seq + 2u);
}

static void RecordRemoteDupHandle(_In_opt_ HANDLE handle, _In_ SvPoolPartyObjectType object_type) {
  if (handle == NULL || handle == INVALID_HANDLE_VALUE || object_type == kSvPoolPartyObjNone) {
    return;
  }
  if (!TryAcquireBoundedTrackerLock(&g_remote_dup_write_lock)) {
    return;
  }
  const uint64_t key = RemoteDupKey(handle);
  uint32_t target_idx = kSvRemoteDupHandleSlots;
  for (uint32_t i = 0u; i < kSvRemoteDupHandleSlots; ++i) {
    if (SvAtomicLoadU64(&g_remote_dup_entries[i].raw_handle) == key) {
      target_idx = i;
      break;
    }
  }
  if (target_idx >= kSvRemoteDupHandleSlots) {
    target_idx = (SvAtomicIncrementU32(&g_remote_dup_cursor) - 1u) & (kSvRemoteDupHandleSlots - 1u);
  }
  WriteRemoteDupEntry(&g_remote_dup_entries[target_idx], key, object_type);
  ReleaseBoundedTrackerLock(&g_remote_dup_write_lock);
}

static void ForgetRemoteDupHandle(_In_ HANDLE handle) {
  if (!TryAcquireBoundedTrackerLock(&g_remote_dup_write_lock)) {
    return;
  }
  const uint64_t key = RemoteDupKey(handle);
  for (uint32_t i = 0u; i < kSvRemoteDupHandleSlots; ++i) {
    if (SvAtomicLoadU64(&g_remote_dup_entries[i].raw_handle) == key) {
      WriteRemoteDupEntry(&g_remote_dup_entries[i], 0u, kSvPoolPartyObjNone);
    }
  }
  ReleaseBoundedTrackerLock(&g_remote_dup_write_lock);
}

// Returns the type recorded for `handle`, or kSvPoolPartyObjNone. Makes no system call. The entry
// can be stale: nothing tells the table that a handle was closed.
static SvPoolPartyObjectType LookUpRemoteDupHandle(_In_opt_ HANDLE handle) {
  const uint64_t key = RemoteDupKey(handle);
  if (key == 0u || handle == INVALID_HANDLE_VALUE || SvAtomicLoadU32(&g_remote_dup_cursor) == 0u) {
    return kSvPoolPartyObjNone;
  }
  for (uint32_t i = 0u; i < kSvRemoteDupHandleSlots; ++i) {
    SvRemoteDupHandleEntry* entry = &g_remote_dup_entries[i];
    if (SvAtomicLoadU64(&entry->raw_handle) != key) {
      continue;  // Spares the barriers below for every entry but one.
    }
    for (uint32_t attempt = 0u; attempt < 4u; ++attempt) {
      const uint32_t seq1 = SvAtomicLoadU32(&entry->seq);
      if ((seq1 & 1u) != 0u) {
        SvCpuRelax();
        continue;
      }
      SvAtomicMemoryBarrier();
      const uint64_t entry_key = SvAtomicLoadU64(&entry->raw_handle);
      const uint32_t entry_type = SvAtomicLoadU32(&entry->object_type);
      SvAtomicMemoryBarrier();
      if (SvAtomicLoadU32(&entry->seq) == seq1) {
        if (entry_key == key) {
          return (SvPoolPartyObjectType)entry_type;
        }
        break;
      }
    }
  }
  return kSvPoolPartyObjNone;
}

// True when the recorded handle was closed and its value now names an object of this process. Such
// an object has another type than the `tracked` one, or no handles but the `own_handles` ones that
// the caller knows of, while the process a tracked object was taken from still holds one.
//
// If this process closed a handle there itself, the count proves nothing and is not used. A count
// that cannot be read proves nothing either.
//
// Accepted limit: if the other process, or a third one, closed that handle before the object is
// used, the tracked object looks like an own one and is missed. Without this check, every program
// that copied such a handle once would sooner or later be reported for using its own thread pool.
static bool IsValueReusedByOwnObject(_In_ HANDLE handle, _In_ SvPoolPartyObjectType tracked,
                                     _In_ uint32_t own_handles) {
  if (QueryPoolPartyObjectTypeTag(handle) != tracked) {
    return true;
  }
  PUBLIC_OBJECT_BASIC_INFORMATION info = {0};
  return SvAtomicLoadU32(&g_remote_source_closed) == 0u &&
         NT_SUCCESS(
             NtQueryObject(handle, ObjectBasicInformation, &info, (ULONG)sizeof(info), NULL)) &&
         info.HandleCount <= own_handles;
}

// Makes system calls only when `handle` is in the table with the expected type.
//
// Ask before the call that uses the handle. That call can wake the other process, which may close
// its own handle at once, and then the handle count makes the object look like one of this process.
static bool IsRemoteDupHandleOfType(_In_opt_ HANDLE handle,
                                    _In_ SvPoolPartyObjectType expected_type) {
  if (handle == NULL || expected_type == kSvPoolPartyObjNone ||
      LookUpRemoteDupHandle(handle) != expected_type) {
    return false;
  }
  if (IsValueReusedByOwnObject(handle, expected_type, 1u)) {
    ForgetRemoteDupHandle(handle);
    return false;
  }
  return true;
}

// Keeps the table right when this process copies one of its own handles, with rights, to `copy`.
// Makes system calls only when one of the two values is in the table.
__declspec(noinline) static void FollowOwnHandleCopy(_In_ HANDLE src_handle, _In_ HANDLE copy,
                                                     _In_ bool closes_source) {
  const SvPoolPartyObjectType tracked = LookUpRemoteDupHandle(src_handle);
  if (tracked == kSvPoolPartyObjNone) {
    // A new handle that has the value of an entry proves that the entry's handle was closed. `copy`
    // was read from memory that other threads can write, so check that it is the new handle.
    if (!closes_source && LookUpRemoteDupHandle(copy) != kSvPoolPartyObjNone &&
        NtCompareObjects(copy, src_handle) == STATUS_SUCCESS) {
      ForgetRemoteDupHandle(copy);
    }
    return;
  }

  if (closes_source) {
    if (!IsValueReusedByOwnObject(copy, tracked, 1u)) {
      RecordRemoteDupHandle(copy, tracked);
    }
  } else if (!IsValueReusedByOwnObject(src_handle, tracked, 2u)) {
    RecordRemoteDupHandle(copy, tracked);
  } else {
    ForgetRemoteDupHandle(src_handle);
  }
}

static void RecordWthContextRsp(_In_ uint32_t pid, _In_ uint64_t rsp) {
  if (pid == 0u || pid == SvGetCurrentProcessId() || rsp == 0u) {
    return;
  }
  if (!TryAcquireBoundedTrackerLock(&g_wth_write_lock)) {
    return;
  }
  const uint32_t idx = (SvAtomicIncrementU32(&g_wth_cursor) - 1u) & (kSvWthTrackerSlots - 1u);
  SvWthTrackerEntry* entry = &g_wth_entries[idx];
  const uint32_t seq = SvAtomicLoadU32(&entry->seq);
  SvAtomicStoreU32(&entry->seq, seq + 1u);
  SvAtomicMemoryBarrier();
  SvAtomicStoreU32(&entry->pid, pid);
  SvAtomicStoreU64(&entry->rsp, rsp);
  SvAtomicMemoryBarrier();
  SvAtomicStoreU32(&entry->seq, seq + 2u);
  ReleaseBoundedTrackerLock(&g_wth_write_lock);
}

static bool IsWthStackWriteAddress(_In_ uint32_t pid, _In_ uint64_t write_addr) {
  if (pid == 0u || pid == SvGetCurrentProcessId() || write_addr == 0u) {
    return false;
  }
  for (uint32_t i = 0u; i < kSvWthTrackerSlots; ++i) {
    SvWthTrackerEntry* entry = &g_wth_entries[i];
    for (uint32_t attempt = 0u; attempt < 4u; ++attempt) {
      const uint32_t seq1 = SvAtomicLoadU32(&entry->seq);
      if ((seq1 & 1u) != 0u) {
        SvCpuRelax();
        continue;
      }
      SvAtomicMemoryBarrier();
      const uint32_t entry_pid = SvAtomicLoadU32(&entry->pid);
      const uint64_t entry_rsp = SvAtomicLoadU64(&entry->rsp);
      SvAtomicMemoryBarrier();
      const uint32_t seq2 = SvAtomicLoadU32(&entry->seq);
      if (seq1 == seq2) {
        if (entry_pid == pid && entry_rsp != 0u) {
          const uint64_t lo = (entry_rsp >= 0x100u) ? (entry_rsp - 0x100u) : 0u;
          const uint64_t hi =
              (entry_rsp <= (UINT64_MAX - 0x2000u)) ? (entry_rsp + 0x2000u) : UINT64_MAX;
          if (write_addr >= lo && write_addr <= hi) {
            return true;
          }
        }
        break;
      }
    }
  }
  return false;
}

// Sets *out_hollow_reasons to what was done to the target if that is enough for a signal, else 0.
static void RequestHollowOrGhostResumeSnapshot(_In_opt_ HANDLE thread_handle,
                                               _In_ uint32_t target_pid,
                                               _In_ const SvCallerInfo* caller,
                                               _Out_ uint32_t* out_hollow_reasons) {
  *out_hollow_reasons = kSvHollowReasonNone;
  const uint32_t cur_pid = SvGetCurrentProcessId();
  if (target_pid != 0u && target_pid != cur_pid) {
    if (IsGhostSuspectPid(target_pid)) {
      (void)SvRingRequestMemorySnapshot(target_pid, 0u, 0u, (uint32_t)kSvMemReasonGhostingImage,
                                        kSvSnapFlagSyncWait | kSvSnapFlagCheckBackingFile, 0u,
                                        150u);
      return;
    }

    uint32_t reason_mask = 0u;
    uint64_t set_pc_rip = 0u;
    uint64_t set_pc_rcx = 0u;
    if (QueryHollowSuspect(target_pid, &reason_mask, &set_pc_rip, &set_pc_rcx)) {
      const bool high_conf = (reason_mask & kSvHollowHighConfidenceMask) != 0u;
      uint32_t snap_flags = kSvSnapFlagSyncWait | kSvSnapFlagCheckBackingFile;
      uint64_t base_addr_slot = 0u;
      uint64_t aux_slot = 0u;
      if (!high_conf) {
        snap_flags |= kSvSnapFlagLowConfidenceCheck;
      }
      if ((reason_mask & kSvHollowReasonRemoteSetContext) != 0u) {
        if (set_pc_rip != 0u) {
          snap_flags |= kSvSnapFlagAuxIsSetPc;
          aux_slot = set_pc_rip;
        }
        if (set_pc_rcx != 0u) {
          snap_flags |= kSvSnapFlagBaseIsSetRcx;
          base_addr_slot = set_pc_rcx;
        }
      }
      (void)SvRingRequestMemorySnapshot(target_pid, base_addr_slot, 0u,
                                        (uint32_t)kSvMemReasonHollowResumeDiff, snap_flags,
                                        aux_slot, 150u);
      if (high_conf) {
        *out_hollow_reasons = reason_mask;
      }
      return;
    }
  } else if (target_pid == 0u && caller->trust_tier >= kSvCallerTrustApp &&
             thread_handle != NULL && thread_handle != SV_NT_CURRENT_THREAD) {
    // THREAD_SUSPEND_RESUME-only handle: ask LocalSystem worker to duplicate & resolve target PID.
    (void)SvRingRequestMemorySnapshot(
        0u, 0u, 0u, (uint32_t)kSvMemReasonHollowResumeDiff,
        kSvSnapFlagResolveHandlePid | kSvSnapFlagCheckBackingFile | kSvSnapFlagSyncWait |
            kSvSnapFlagLowConfidenceCheck,
        (uint64_t)(uintptr_t)thread_handle, 100u);
  }
}

// Publishes the hollowing signal with the steps that led to it, so a report shows whether code was
// written or only mapped. The text stays free of technique names, like the rest of this DLL.
__declspec(noinline) static void PublishHollowSignal(_In_ uint32_t reasons,
                                                     _In_ const SvCallerInfo* caller,
                                                     _In_ uint64_t aux) {
  static const struct {
    uint32_t reason;
    const char* text;
  } kSteps[] = {
      {kSvHollowReasonRemoteUnmapImage, "image unmapped"},
      {kSvHollowReasonRemoteSecImageMap, "executable view mapped"},
      {kSvHollowReasonRemotePeWrite, "PE image written"},
      {kSvHollowReasonRemoteProtExec, "memory made executable"},
      {kSvHollowReasonRemoteSetContext, "thread context set"},
  };
  char text[192] = {0};
  size_t len = SvAppendAscii(text, sizeof(text), 0u,
                             "Another process was changed before its thread was resumed");
  const char* separator = ": ";
  for (size_t i = 0u; i < sizeof(kSteps) / sizeof(kSteps[0]); ++i) {
    if ((reasons & kSteps[i].reason) != 0u) {
      len = SvAppendAscii(text, sizeof(text), len, separator);
      len = SvAppendAscii(text, sizeof(text), len, kSteps[i].text);
      separator = ", ";
    }
  }
  (void)SvRingPublishSecuritySignal(kSvSignalProcessHollowing, kSvSeverityCritical, 95u,
                                    caller->trust_tier, caller->caller_rva, aux, text,
                                    (uint16_t)len);
}

__declspec(noinline) static bool IsAddressUnbackedExec(_In_opt_ const void* addr) {
  if (addr == NULL) {
    return false;
  }
  SvCallerInfo info = {0};
  SvClassifyCallerAddressNoWalk(addr, &info);
  return info.trust_tier == kSvCallerTrustUnbackedExec;
}

static PVOID ReadContextPc(_In_opt_ const CONTEXT* context) {
  if (context == NULL) {
    return NULL;
  }
#if defined(_M_AMD64)
  uint64_t rip = 0u;
  if (SvSafeReadU64(&context->Rip, &rip)) {
    return (PVOID)(uintptr_t)rip;
  }
#else
  uint32_t eip = 0u;
  if (SvSafeReadU32(&context->Eip, &eip)) {
    return (PVOID)(uintptr_t)eip;
  }
#endif
  return NULL;
}

typedef struct SvAssociateCompletionPortPair {
  PVOID completion_key;
  HANDLE completion_port;
} SvAssociateCompletionPortPair;

static bool IsWriteProtection(_In_ ULONG protect) {
  const ULONG base = protect & 0xFFu;
  return base == PAGE_READWRITE || base == PAGE_WRITECOPY || base == PAGE_EXECUTE_READWRITE ||
         base == PAGE_EXECUTE_WRITECOPY;
}

static bool IsExecProtection(_In_ ULONG protect) {
  const ULONG base = protect & 0xFFu;
  return base == PAGE_EXECUTE || base == PAGE_EXECUTE_READ || base == PAGE_EXECUTE_READWRITE ||
         base == PAGE_EXECUTE_WRITECOPY;
}

static bool IsCurrentProcessHandle(_In_opt_ HANDLE process_handle) {
  if (process_handle == SV_NT_CURRENT_PROCESS) {
    return true;
  }
  if (process_handle == NULL) {
    return false;
  }
  return NtCompareObjects(process_handle, SV_NT_CURRENT_PROCESS) == STATUS_SUCCESS;
}

static bool RangesOverlapPageRounded(_In_ uintptr_t req_base, _In_ size_t req_size,
                                     _In_ uintptr_t guard_start, _In_ uintptr_t guard_end) {
  if (req_base == 0u || guard_start == 0u || guard_end <= guard_start) {
    return false;
  }
  if (req_size == 0u) {
    return req_base >= guard_start && req_base < guard_end;
  }
  const uintptr_t page_mask = ~(uintptr_t)0xFFFu;
  const uintptr_t req_first = req_base & page_mask;
  const uintptr_t max_addr = ~(uintptr_t)0u;
  uintptr_t req_last_page = max_addr & page_mask;
  if ((req_size - 1u) <= (max_addr - req_base)) {
    req_last_page = (req_base + (req_size - 1u)) & page_mask;
  }
  const uintptr_t req_last = req_last_page | (uintptr_t)0xFFFu;
  const uintptr_t guard_first = guard_start & page_mask;
  const uintptr_t guard_last = ((guard_end - 1u) & page_mask) | (uintptr_t)0xFFFu;
  return req_first <= guard_last && guard_first <= req_last;
}

static bool ShouldBlockSelfProtect(_In_ uintptr_t req_base, _In_ size_t req_size,
                                   _In_ ULONG new_protect) {
  if (req_base == 0u) {
    return false;
  }

  uintptr_t ctrl_start = 0u;
  uintptr_t ctrl_end = 0u;
  SvRingGetControlPageRange(&ctrl_start, &ctrl_end);
  if (RangesOverlapPageRounded(req_base, req_size, ctrl_start, ctrl_end)) {
    return true;
  }

  uintptr_t data_start = 0u;
  uintptr_t data_end = 0u;
  SvRingGetDataRingRange(&data_start, &data_end);
  if (RangesOverlapPageRounded(req_base, req_size, data_start, data_end)) {
    return true;
  }

  uintptr_t self_start = 0u;
  uintptr_t self_end = 0u;
  SvModuleHooksGetSelfRange(&self_start, &self_end);
  if (RangesOverlapPageRounded(req_base, req_size, self_start, self_end)) {
    return true;
  }

  const ULONG base_prot = new_protect & 0xFFu;
  const bool destructive_self = IsWriteProtection(new_protect) || base_prot == PAGE_NOACCESS ||
                                ((new_protect & PAGE_GUARD) != 0u);

  if ((destructive_self || !IsExecProtection(new_protect)) &&
      SvTrampolineOverlapsAnySlab(req_base, req_size)) {
    return true;
  }

  return false;
}

static bool ShouldBlockSelfUnmap(_In_ uintptr_t base_va) {
  if (base_va == 0u) {
    return false;
  }

  uintptr_t self_start = 0u;
  uintptr_t self_end = 0u;
  SvModuleHooksGetSelfRange(&self_start, &self_end);
  if (RangesOverlapPageRounded(base_va, 0u, self_start, self_end)) {
    return true;
  }

  uintptr_t ctrl_start = 0u;
  uintptr_t ctrl_end = 0u;
  SvRingGetControlPageRange(&ctrl_start, &ctrl_end);
  if (RangesOverlapPageRounded(base_va, 0u, ctrl_start, ctrl_end)) {
    return true;
  }

  uintptr_t data_start = 0u;
  uintptr_t data_end = 0u;
  SvRingGetDataRingRange(&data_start, &data_end);
  if (RangesOverlapPageRounded(base_va, 0u, data_start, data_end)) {
    return true;
  }

  return false;
}

// ---------------------------------------------------------------------------
// Original Function Pointer Typedefs & Slots (33 Process/Memory/Thread APIs)
// ---------------------------------------------------------------------------

typedef NTSTATUS(NTAPI* SvNtCreateUserProcessFn)(
    _Out_ PHANDLE process_handle, _Out_ PHANDLE thread_handle,
    _In_ ACCESS_MASK process_desired_access, _In_ ACCESS_MASK thread_desired_access,
    _In_opt_ POBJECT_ATTRIBUTES process_object_attributes,
    _In_opt_ POBJECT_ATTRIBUTES thread_object_attributes, _In_ ULONG process_flags,
    _In_ ULONG thread_flags, _In_opt_ PVOID process_parameters, _Inout_ PVOID create_info,
    _In_opt_ PVOID attribute_list);

typedef NTSTATUS(NTAPI* SvNtOpenProcessFn)(_Out_ PHANDLE process_handle,
                                           _In_ ACCESS_MASK desired_access,
                                           _In_ POBJECT_ATTRIBUTES object_attributes,
                                           _In_opt_ CLIENT_ID* client_id);

typedef NTSTATUS(NTAPI* SvNtTerminateProcessFn)(_In_opt_ HANDLE process_handle,
                                                _In_ NTSTATUS exit_status);

typedef NTSTATUS(NTAPI* SvNtAllocateVirtualMemoryFn)(
    _In_ HANDLE process_handle, _Inout_ PVOID* base_address, _In_ ULONG_PTR zero_bits,
    _Inout_ PSIZE_T region_size, _In_ ULONG allocation_type, _In_ ULONG protect);

typedef NTSTATUS(NTAPI* SvNtAllocateVirtualMemoryExFn)(
    _In_ HANDLE process_handle, _Inout_ PVOID* base_address, _Inout_ PSIZE_T region_size,
    _In_ ULONG allocation_type, _In_ ULONG page_protection, _Inout_opt_ PVOID extended_parameters,
    _In_ ULONG extended_parameter_count);

typedef NTSTATUS(NTAPI* SvNtWriteVirtualMemoryFn)(_In_ HANDLE process_handle,
                                                  _In_opt_ PVOID base_address, _In_ PVOID buffer,
                                                  _In_ SIZE_T number_of_bytes_to_write,
                                                  _Out_opt_ PSIZE_T number_of_bytes_written);

typedef NTSTATUS(NTAPI* SvNtReadVirtualMemoryFn)(_In_ HANDLE process_handle,
                                                 _In_opt_ PVOID base_address, _Out_ PVOID buffer,
                                                 _In_ SIZE_T number_of_bytes_to_read,
                                                 _Out_opt_ PSIZE_T number_of_bytes_read);

typedef NTSTATUS(NTAPI* SvNtProtectVirtualMemoryFn)(_In_opt_ HANDLE process_handle,
                                                    _Inout_opt_ PVOID* base_address,
                                                    _Inout_opt_ PSIZE_T region_size,
                                                    _In_ ULONG new_protect,
                                                    _Out_opt_ PULONG old_protect);

typedef NTSTATUS(NTAPI* SvNtMapViewOfSectionFn)(
    _In_ HANDLE section_handle, _In_ HANDLE process_handle, _Inout_ PVOID* base_address,
    _In_ ULONG_PTR zero_bits, _In_ SIZE_T commit_size, _Inout_opt_ PLARGE_INTEGER section_offset,
    _Inout_ PSIZE_T view_size, _In_ ULONG inherit_disposition, _In_ ULONG allocation_type,
    _In_ ULONG win32_protect);

typedef NTSTATUS(NTAPI* SvNtUnmapViewOfSectionFn)(_In_ HANDLE process_handle,
                                                  _In_opt_ PVOID base_address);

typedef NTSTATUS(NTAPI* SvNtUnmapViewOfSectionExFn)(_In_ HANDLE process_handle,
                                                    _In_opt_ PVOID base_address, _In_ ULONG flags);

typedef NTSTATUS(NTAPI* SvNtCreateSectionFn)(_Out_ PHANDLE section_handle,
                                             _In_ ACCESS_MASK desired_access,
                                             _In_opt_ POBJECT_ATTRIBUTES object_attributes,
                                             _In_opt_ PLARGE_INTEGER maximum_size,
                                             _In_ ULONG section_page_protection,
                                             _In_ ULONG allocation_attributes,
                                             _In_opt_ HANDLE file_handle);

typedef NTSTATUS(NTAPI* SvNtOpenSectionFn)(_Out_ PHANDLE section_handle,
                                           _In_ ACCESS_MASK desired_access,
                                           _In_ POBJECT_ATTRIBUTES object_attributes);

typedef NTSTATUS(NTAPI* SvNtSetContextThreadFn)(_In_ HANDLE thread_handle,
                                                _In_ const CONTEXT* context);

#if defined(_M_AMD64)
typedef NTSTATUS(NTAPI* SvRtlWow64SetThreadContextFn)(_In_ HANDLE thread_handle,
                                                      _In_ const WOW64_CONTEXT* context);
#endif

typedef NTSTATUS(NTAPI* SvNtQueueApcThreadFn)(_In_ HANDLE thread_handle, _In_ PVOID apc_routine,
                                              _In_opt_ PVOID apc_arg1, _In_opt_ PVOID apc_arg2,
                                              _In_opt_ PVOID apc_arg3);

typedef NTSTATUS(NTAPI* SvNtQueueApcThreadExFn)(_In_ HANDLE thread_handle,
                                                _In_opt_ HANDLE reserve_handle,
                                                _In_ PVOID apc_routine, _In_opt_ PVOID apc_arg1,
                                                _In_opt_ PVOID apc_arg2, _In_opt_ PVOID apc_arg3);

typedef NTSTATUS(NTAPI* SvNtResumeThreadFn)(_In_opt_ HANDLE thread_handle,
                                            _Out_opt_ PULONG previous_suspend_count);

typedef NTSTATUS(NTAPI* SvNtCreateThreadExFn)(_Out_ PHANDLE thread_handle,
                                              _In_ ACCESS_MASK desired_access,
                                              _In_opt_ POBJECT_ATTRIBUTES object_attributes,
                                              _In_ HANDLE process_handle, _In_ PVOID start_routine,
                                              _In_opt_ PVOID argument, _In_ ULONG create_flags,
                                              _In_ SIZE_T zero_bits, _In_ SIZE_T stack_size,
                                              _In_ SIZE_T max_stack_size,
                                              _In_opt_ PVOID attribute_list);

typedef NTSTATUS(NTAPI* SvNtSuspendThreadFn)(_In_ HANDLE thread_handle,
                                             _Out_opt_ PULONG previous_suspend_count);

typedef NTSTATUS(NTAPI* SvNtDuplicateObjectFn)(_In_ HANDLE src_process, _In_ HANDLE src_handle,
                                               _In_opt_ HANDLE dst_process,
                                               _Out_opt_ PHANDLE dst_handle,
                                               _In_ ACCESS_MASK desired_access,
                                               _In_ ULONG handle_attributes, _In_ ULONG options);

typedef NTSTATUS(NTAPI* SvNtAdjustPrivilegesTokenFn)(_In_ HANDLE token_handle,
                                                     _In_ BOOLEAN disable_all,
                                                     _In_opt_ PTOKEN_PRIVILEGES new_state,
                                                     _In_ ULONG buffer_length,
                                                     _Out_opt_ PTOKEN_PRIVILEGES prev_state,
                                                     _Out_opt_ PULONG return_length);

typedef NTSTATUS(NTAPI* SvTpAllocWorkFn)(_Out_ PVOID* work_return, _In_ PVOID callback,
                                         _Inout_opt_ PVOID context, _In_opt_ PVOID environ);

typedef VOID(NTAPI* SvTpPostWorkFn)(_Inout_ PVOID work);

typedef NTSTATUS(NTAPI* SvTpAllocTimerFn)(_Out_ PVOID* timer_return, _In_ PVOID callback,
                                          _Inout_opt_ PVOID context, _In_opt_ PVOID environ);

typedef NTSTATUS(NTAPI* SvTpAllocWaitFn)(_Out_ PVOID* wait_return, _In_ PVOID callback,
                                         _Inout_opt_ PVOID context, _In_opt_ PVOID environ);

typedef BOOL(WINAPI* SvCreateProcessInternalWFn)(
    _In_opt_ HANDLE token, _In_opt_ LPCWSTR app_name, _Inout_opt_ LPWSTR cmd_line,
    _In_opt_ LPSECURITY_ATTRIBUTES proc_attrs, _In_opt_ LPSECURITY_ATTRIBUTES thread_attrs,
    _In_ BOOL inherit_handles, _In_ DWORD creation_flags, _In_opt_ LPVOID env,
    _In_opt_ LPCWSTR current_dir, _In_ LPSTARTUPINFOW startup_info,
    _Out_ LPPROCESS_INFORMATION proc_info, _In_opt_ PHANDLE new_token);

typedef BOOL(WINAPI* SvWriteProcessMemoryFn)(_In_ HANDLE process, _In_ LPVOID base_address,
                                             _In_ LPCVOID buffer, _In_ SIZE_T size,
                                             _Out_opt_ SIZE_T* written);

typedef LPVOID(WINAPI* SvVirtualAllocExFn)(_In_ HANDLE process, _In_opt_ LPVOID address,
                                           _In_ SIZE_T size, _In_ DWORD alloc_type,
                                           _In_ DWORD protect);

typedef HANDLE(WINAPI* SvCreateRemoteThreadFn)(_In_ HANDLE process,
                                               _In_opt_ LPSECURITY_ATTRIBUTES thread_attrs,
                                               _In_ SIZE_T stack_size,
                                               _In_ LPTHREAD_START_ROUTINE start_addr,
                                               _In_opt_ LPVOID parameter, _In_ DWORD creation_flags,
                                               _Out_opt_ LPDWORD thread_id);

typedef HANDLE(WINAPI* SvCreateRemoteThreadExFn)(
    _In_ HANDLE process, _In_opt_ LPSECURITY_ATTRIBUTES thread_attrs, _In_ SIZE_T stack_size,
    _In_ LPTHREAD_START_ROUTINE start_addr, _In_opt_ LPVOID parameter, _In_ DWORD creation_flags,
    _In_opt_ LPPROC_THREAD_ATTRIBUTE_LIST attr_list, _Out_opt_ LPDWORD thread_id);

typedef HANDLE(WINAPI* SvCreateToolhelp32SnapshotFn)(_In_ DWORD flags, _In_ DWORD pid);

typedef BOOL(WINAPI* SvOpenProcessTokenFn)(_In_ HANDLE process_handle, _In_ DWORD desired_access,
                                           _Out_ PHANDLE token_handle);

typedef BOOL(WINAPI* SvLookupPrivilegeValueWFn)(_In_opt_ LPCWSTR system_name, _In_ LPCWSTR name,
                                                _Out_ PLUID luid);

typedef NTSTATUS(NTAPI* SvNtQueryInfoWorkerFactoryFn)(_In_ HANDLE worker_factory,
                                                      _In_ ULONG info_class, _Out_ PVOID info,
                                                      _In_ ULONG length, _Out_opt_ PULONG ret_len);

typedef NTSTATUS(NTAPI* SvNtSetInfoWorkerFactoryFn)(_In_ HANDLE worker_factory,
                                                    _In_ ULONG info_class, _In_ PVOID info,
                                                    _In_ ULONG length);

typedef NTSTATUS(NTAPI* SvNtSetIoCompletionFn)(_In_ HANDLE io_completion, _In_opt_ PVOID key_ctx,
                                               _In_opt_ PVOID apc_ctx, _In_ NTSTATUS io_status,
                                               _In_ ULONG_PTR io_status_info);

typedef NTSTATUS(NTAPI* SvNtSetIoCompletionExFn)(_In_ HANDLE io_completion,
                                                 _In_ HANDLE reserve_handle, _In_opt_ PVOID key_ctx,
                                                 _In_opt_ PVOID apc_ctx, _In_ NTSTATUS io_status,
                                                 _In_ ULONG_PTR io_status_info);

typedef NTSTATUS(NTAPI* SvNtCreateWaitCompletionPacketFn)(
    _Out_ PHANDLE packet_handle, _In_ ACCESS_MASK desired_access,
    _In_opt_ POBJECT_ATTRIBUTES object_attributes);

typedef NTSTATUS(NTAPI* SvNtAssociateWaitCompletionPacketFn)(
    _In_ HANDLE wait_packet, _In_ HANDLE io_completion, _In_ HANDLE target_object,
    _In_opt_ PVOID key_ctx, _In_opt_ PVOID apc_ctx, _In_ NTSTATUS io_status,
    _In_ ULONG_PTR io_status_info, _Out_opt_ PBOOLEAN already_signaled);

typedef NTSTATUS(NTAPI* SvNtAlpcCreatePortFn)(_Out_ PHANDLE port_handle,
                                              _In_opt_ POBJECT_ATTRIBUTES object_attributes,
                                              _In_opt_ PVOID port_attributes);

typedef NTSTATUS(NTAPI* SvNtAlpcSetInfoFn)(_In_ HANDLE port_handle, _In_ ULONG info_class,
                                           _In_opt_ PVOID port_info, _In_ ULONG length);

typedef NTSTATUS(NTAPI* SvNtAlpcConnectPortFn)(
    _Out_ PHANDLE port_handle, _In_ PUNICODE_STRING port_name,
    _In_opt_ POBJECT_ATTRIBUTES object_attributes, _In_opt_ PVOID port_attributes, _In_ ULONG flags,
    _In_opt_ PVOID required_server_sid, _Inout_opt_ PVOID connection_message,
    _Inout_opt_ PULONG buffer_length, _Inout_opt_ PVOID out_msg_attrs,
    _Inout_opt_ PVOID in_msg_attrs, _In_opt_ PLARGE_INTEGER timeout);

typedef NTSTATUS(NTAPI* SvNtCreateJobObjectFn)(_Out_ PHANDLE job_handle,
                                               _In_ ACCESS_MASK desired_access,
                                               _In_opt_ POBJECT_ATTRIBUTES object_attributes);

typedef NTSTATUS(NTAPI* SvNtSetInfoJobObjectFn)(_In_ HANDLE job_handle, _In_ ULONG info_class,
                                                _In_ PVOID job_info, _In_ ULONG length);

typedef NTSTATUS(NTAPI* SvNtAssignProcessToJobObjectFn)(_In_ HANDLE job_handle,
                                                        _In_ HANDLE process_handle);

typedef NTSTATUS(NTAPI* SvNtCreateTimer2Fn)(_Out_ PHANDLE timer_handle, _In_opt_ PVOID reserved1,
                                            _In_opt_ POBJECT_ATTRIBUTES object_attributes,
                                            _In_ ULONG attributes, _In_ ACCESS_MASK desired_access);

typedef NTSTATUS(NTAPI* SvNtSetTimer2Fn)(_In_ HANDLE timer_handle, _In_ PLARGE_INTEGER due_time,
                                         _In_opt_ PLARGE_INTEGER period, _In_opt_ PVOID params);

typedef NTSTATUS(NTAPI* SvTpAllocIoCompletionFn)(_Out_ PVOID* io_return, _In_ HANDLE file_handle,
                                                 _In_ PVOID callback, _Inout_opt_ PVOID context,
                                                 _In_opt_ PVOID environ);

typedef NTSTATUS(NTAPI* SvTpAllocAlpcCompletionFn)(_Out_ PVOID* alpc_return, _In_ HANDLE alpc_port,
                                                   _In_ PVOID callback, _Inout_opt_ PVOID context,
                                                   _In_opt_ PVOID environ);

typedef NTSTATUS(NTAPI* SvTpAllocJobNotificationFn)(_Out_ PVOID* job_return, _In_ HANDLE job_handle,
                                                    _In_ PVOID callback, _Inout_opt_ PVOID context,
                                                    _In_opt_ PVOID environ);

typedef NTSTATUS(NTAPI* SvNtOpenThreadFn)(_Out_ PHANDLE thread_handle,
                                          _In_ ACCESS_MASK desired_access,
                                          _In_ POBJECT_ATTRIBUTES object_attributes,
                                          _In_opt_ CLIENT_ID* client_id);

typedef NTSTATUS(NTAPI* SvNtGetContextThreadFn)(_In_ HANDLE thread_handle,
                                                _Inout_ PCONTEXT context);

typedef NTSTATUS(NTAPI* SvNtCreateProcessExFn)(_Out_ PHANDLE process_handle,
                                               _In_ ACCESS_MASK desired_access,
                                               _In_opt_ POBJECT_ATTRIBUTES object_attributes,
                                               _In_ HANDLE parent_process, _In_ ULONG flags,
                                               _In_opt_ HANDLE section_handle,
                                               _In_opt_ HANDLE debug_port,
                                               _In_opt_ HANDLE token_handle, _In_ ULONG reserved);

typedef NTSTATUS(NTAPI* SvNtCreateProcessFn)(
    _Out_ PHANDLE process_handle, _In_ ACCESS_MASK desired_access,
    _In_opt_ POBJECT_ATTRIBUTES object_attributes, _In_ HANDLE parent_process,
    _In_ BOOLEAN inherit_object_table, _In_opt_ HANDLE section_handle, _In_opt_ HANDLE debug_port,
    _In_opt_ HANDLE exception_port);

typedef NTSTATUS(NTAPI* SvNtCreateSectionExFn)(
    _Out_ PHANDLE section_handle, _In_ ACCESS_MASK desired_access,
    _In_opt_ POBJECT_ATTRIBUTES object_attributes, _In_opt_ PLARGE_INTEGER maximum_size,
    _In_ ULONG section_page_protection, _In_ ULONG allocation_attributes,
    _In_opt_ HANDLE file_handle, _Inout_opt_ PVOID extended_parameters,
    _In_ ULONG extended_parameter_count);

typedef NTSTATUS(NTAPI* SvNtMapViewOfSectionExFn)(
    _In_ HANDLE section_handle, _In_ HANDLE process_handle, _Inout_ PVOID* base_address,
    _Inout_opt_ PLARGE_INTEGER section_offset, _Inout_ PSIZE_T view_size,
    _In_ ULONG allocation_type, _In_ ULONG win32_protect, _Inout_opt_ PVOID extended_parameters,
    _In_ ULONG extended_parameter_count);

typedef NTSTATUS(NTAPI* SvNtQueueApcThreadEx2Fn)(_In_ HANDLE thread_handle,
                                                 _In_opt_ HANDLE reserve_handle,
                                                 _In_ ULONG apc_flags, _In_ PVOID apc_routine,
                                                 _In_opt_ PVOID apc_arg1, _In_opt_ PVOID apc_arg2,
                                                 _In_opt_ PVOID apc_arg3);

typedef NTSTATUS(NTAPI* SvNtContinueFn)(_In_ PCONTEXT context_record, _In_ BOOLEAN test_alert);

typedef NTSTATUS(NTAPI* SvNtContinueExFn)(_In_ PCONTEXT context_record,
                                          _In_opt_ PVOID continue_arg);

typedef NTSTATUS(NTAPI* SvNtTestAlertFn)(void);

typedef NTSTATUS(NTAPI* SvNtAlertResumeThreadFn)(_In_opt_ HANDLE thread_handle,
                                                 _Out_opt_ PULONG previous_suspend_count);

typedef NTSTATUS(NTAPI* SvNtDebugActiveProcessFn)(_In_ HANDLE process_handle,
                                                  _In_ HANDLE debug_object_handle);

typedef NTSTATUS(NTAPI* SvNtCreateProcessStateChangeFn)(
    _Out_ PHANDLE state_change_handle, _In_ ACCESS_MASK desired_access,
    _In_opt_ POBJECT_ATTRIBUTES object_attributes, _In_ HANDLE process_handle,
    _In_ ULONG_PTR reserved);

typedef NTSTATUS(NTAPI* SvNtChangeProcessStateFn)(_In_ HANDLE state_change_handle,
                                                  _In_ HANDLE process_handle, _In_ ULONG state_type,
                                                  _In_opt_ PVOID ext_info, _In_ SIZE_T ext_info_len,
                                                  _In_ ULONG_PTR reserved);

typedef PVOID(NTAPI* SvRtlEncodeSystemPointerFn)(_In_opt_ PVOID ptr);

typedef PVOID(NTAPI* SvRtlAddVectoredExceptionHandlerFn)(_In_ ULONG first_handler,
                                                         _In_opt_ PVOID handler);

typedef NTSTATUS(NTAPI* SvNtLoadDriverFn)(_In_ PUNICODE_STRING driver_service_name);

typedef NTSTATUS(NTAPI* SvNtUnloadDriverFn)(_In_ PUNICODE_STRING driver_service_name);

typedef NTSTATUS(NTAPI* SvNtDuplicateTokenFn)(_In_ HANDLE existing_token_handle,
                                              _In_ ACCESS_MASK desired_access,
                                              _In_opt_ POBJECT_ATTRIBUTES object_attributes,
                                              _In_ BOOLEAN effective_only,
                                              _In_ TOKEN_TYPE token_type,
                                              _Out_ PHANDLE new_token_handle);

typedef BOOL(WINAPI* SvSetThreadTokenFn)(_In_opt_ PHANDLE thread, _In_opt_ HANDLE token);

typedef NTSTATUS(NTAPI* SvNtSetInformationProcessFn)(_In_ HANDLE process_handle,
                                                     _In_ ULONG info_class, _In_ PVOID info,
                                                     _In_ ULONG length);

typedef LPVOID(WINAPI* SvCreateFiberFn)(_In_ SIZE_T stack_size, _In_ PVOID start_address,
                                        _In_opt_ LPVOID parameter);

typedef VOID(WINAPI* SvSwitchToFiberFn)(_In_ LPVOID fiber);

typedef LPVOID(WINAPI* SvConvertThreadToFiberFn)(_In_opt_ LPVOID parameter);

static void* g_orig_nt_create_user_process = NULL;
static void* g_orig_nt_open_process = NULL;
static void* g_orig_nt_terminate_process = NULL;
static void* g_orig_nt_alloc_vm = NULL;
static void* g_orig_nt_alloc_vm_ex = NULL;
static void* g_orig_nt_write_vm = NULL;
static void* g_orig_nt_read_vm = NULL;
static void* g_orig_nt_protect_vm = NULL;
static void* g_orig_nt_map_view = NULL;
static void* g_orig_nt_unmap_view = NULL;
static void* g_orig_nt_unmap_view_ex = NULL;
static void* g_orig_nt_create_section = NULL;
static void* g_orig_nt_open_section = NULL;
static void* g_orig_nt_set_context = NULL;
#if defined(_M_AMD64)
static void* g_orig_rtl_wow64_set_context = NULL;
#endif
static void* g_orig_nt_queue_apc = NULL;
static void* g_orig_nt_queue_apc_ex = NULL;
static void* g_orig_nt_resume_thread = NULL;
static void* g_orig_nt_create_thread_ex = NULL;
static void* g_orig_nt_suspend_thread = NULL;
static void* g_orig_nt_duplicate_object = NULL;
static void* g_orig_nt_adjust_privileges = NULL;
static void* g_orig_tp_alloc_work = NULL;
static void* g_orig_tp_post_work = NULL;
static void* g_orig_tp_alloc_timer = NULL;
static void* g_orig_tp_alloc_wait = NULL;
static void* g_orig_create_process_internal_w = NULL;
static void* g_orig_write_process_memory = NULL;
static void* g_orig_virtual_alloc_ex = NULL;
static void* g_orig_create_remote_thread = NULL;
static void* g_orig_create_remote_thread_ex = NULL;
static void* g_orig_create_toolhelp32 = NULL;
static void* g_orig_open_process_token = NULL;
static void* g_orig_lookup_privilege_w = NULL;
static void* g_orig_nt_query_info_worker_factory = NULL;
static void* g_orig_nt_set_info_worker_factory = NULL;
static void* g_orig_nt_set_io_completion = NULL;
static void* g_orig_nt_set_io_completion_ex = NULL;
static void* g_orig_nt_create_wait_completion_packet = NULL;
static void* g_orig_nt_associate_wait_completion_packet = NULL;
static void* g_orig_nt_alpc_create_port = NULL;
static void* g_orig_nt_alpc_set_info = NULL;
static void* g_orig_nt_alpc_connect_port = NULL;
static void* g_orig_nt_create_job_object = NULL;
static void* g_orig_nt_set_info_job_object = NULL;
static void* g_orig_nt_assign_process_to_job_object = NULL;
static void* g_orig_nt_create_timer2 = NULL;
static void* g_orig_nt_set_timer2 = NULL;
static void* g_orig_tp_alloc_io_completion = NULL;
static void* g_orig_tp_alloc_alpc_completion = NULL;
static void* g_orig_tp_alloc_alpc_completion_ex = NULL;
static void* g_orig_tp_alloc_job_notification = NULL;
static void* g_orig_nt_open_thread = NULL;
static void* g_orig_nt_get_context_thread = NULL;
static void* g_orig_nt_create_process_ex = NULL;
static void* g_orig_nt_create_process = NULL;
static void* g_orig_nt_create_section_ex = NULL;
static void* g_orig_nt_map_view_ex = NULL;
static void* g_orig_nt_queue_apc_ex2 = NULL;
static void* g_orig_nt_continue = NULL;
static void* g_orig_nt_continue_ex = NULL;
static void* g_orig_nt_test_alert = NULL;
static void* g_orig_nt_alert_resume_thread = NULL;
static void* g_orig_nt_debug_active_process = NULL;
static void* g_orig_nt_create_process_state_change = NULL;
static void* g_orig_nt_change_process_state = NULL;
static void* g_orig_rtl_encode_system_pointer = NULL;
static void* g_orig_rtl_add_veh = NULL;
static void* g_orig_nt_load_driver = NULL;
static void* g_orig_nt_unload_driver = NULL;
static void* g_orig_nt_duplicate_token = NULL;
static void* g_orig_set_thread_token = NULL;
static void* g_orig_nt_set_info_process = NULL;
static void* g_orig_create_fiber = NULL;
static void* g_orig_switch_to_fiber = NULL;
static void* g_orig_convert_thread_to_fiber = NULL;

// ---------------------------------------------------------------------------
// ntdll!NtCreateUserProcess — Strict B2 Child Handoff (ONLY handoff site!)
// ---------------------------------------------------------------------------

static NTSTATUS NTAPI HookNtCreateUserProcess(
    _Out_ PHANDLE process_handle, _Out_ PHANDLE thread_handle,
    _In_ ACCESS_MASK process_desired_access, _In_ ACCESS_MASK thread_desired_access,
    _In_opt_ POBJECT_ATTRIBUTES process_object_attributes,
    _In_opt_ POBJECT_ATTRIBUTES thread_object_attributes, _In_ ULONG process_flags,
    _In_ ULONG thread_flags, _In_opt_ PVOID process_parameters, _Inout_ PVOID create_info,
    _In_opt_ PVOID attribute_list) {
  SvNtCreateUserProcessFn orig = (SvNtCreateUserProcessFn)g_orig_nt_create_user_process;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(process_handle, thread_handle, process_desired_access, thread_desired_access,
             process_object_attributes, thread_object_attributes, process_flags, thread_flags,
             process_parameters, create_info, attribute_list);
    return passthrough_status;
  }

  const void* ret_addr = _ReturnAddress();
  const bool caller_wanted_suspended = (thread_flags & 0x1u) != 0u;
  const ULONG effective_thread_flags = thread_flags | 0x1u;

  char utf8_image[256] = {0};
  uint16_t utf8_image_len = 0u;
  uint16_t event_flags = caller_wanted_suspended ? (uint16_t)kSvEventFlagChildCreatedSuspended : 0u;
  if (process_parameters != NULL) {
    RTL_USER_PROCESS_PARAMETERS local_params = {0};
    if (SvSafeCopyBytes(&local_params, process_parameters, sizeof(local_params))) {
      utf8_image_len = SvHookReadUsToUtf8(&local_params.ImagePathName, utf8_image,
                                          sizeof(utf8_image), &event_flags);
    }
  }

  const NTSTATUS status =
      orig(process_handle, thread_handle, process_desired_access, thread_desired_access,
           process_object_attributes, thread_object_attributes, process_flags,
           effective_thread_flags, process_parameters, create_info, attribute_list);

  if (NT_SUCCESS(status)) {
    HANDLE child_proc = NULL;
    HANDLE child_thread = NULL;
    (void)SvSafeReadPtr(process_handle, &child_proc);
    (void)SvSafeReadPtr(thread_handle, &child_thread);

    uint32_t child_pid = SvHookQueryPidFromProcessHandle(child_proc);
    if (child_pid != 0u) {
      CreateProcSlotSetChildPid(SvGetCurrentThreadId(), child_pid);
    }
    uint32_t child_tid = 0u;
    uint32_t unused_pid = 0u;
    SvHookQueryPidTidFromThreadHandle(child_thread, &unused_pid, &child_tid);

    bool child_is_wow64 = false;
    if (child_proc != NULL) {
      ULONG_PTR wow64_peb = 0u;
      ULONG ret_len = 0u;
      if (NT_SUCCESS(NtQueryInformationProcess(child_proc,
                                               (PROCESSINFOCLASS)kSvProcessWow64InformationClass,
                                               &wow64_peb, (ULONG)sizeof(wow64_peb), &ret_len))) {
        child_is_wow64 = (wow64_peb != 0u);
      }
    }

    if (child_pid != 0u && child_tid != 0u) {
      const bool acked = SvRingNotifyChildProcess(
          child_pid, child_tid, child_is_wow64, caller_wanted_suspended ? 1u : 0u,
          (uint64_t)(uintptr_t)child_proc, (uint64_t)(uintptr_t)child_thread);
      if (!acked) {
        event_flags |= (uint16_t)kSvEventFlagChildInjectTimedOut;
      }
    }

    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const uint64_t aux = ((uint64_t)child_pid << 32) | (uint64_t)child_tid;
    SvHookPublishWithCaller(kSvApiNtCreateUserProcess, kSvApiCatProcess, event_flags,
                            (int32_t)status, &caller, aux, utf8_image, utf8_image_len, NULL, 0u,
                            NULL, 0u);

    // Resume ONLY if the direct caller did NOT ask for suspended creation.
    if (!caller_wanted_suspended && child_thread != NULL) {
      SvNtResumeThreadFn orig_resume = (SvNtResumeThreadFn)g_orig_nt_resume_thread;
      if (orig_resume != NULL) {
        (void)orig_resume(child_thread, NULL);
      } else {
        (void)NtResumeThread(child_thread, NULL);
      }
    }
  }

  SvReentrancyLeave(slot);
  return status;
}

// ---------------------------------------------------------------------------
// ntdll!NtOpenProcess & NtTerminateProcess
// ---------------------------------------------------------------------------

static NTSTATUS NTAPI HookNtOpenProcess(_Out_ PHANDLE process_handle,
                                        _In_ ACCESS_MASK desired_access,
                                        _In_ POBJECT_ATTRIBUTES object_attributes,
                                        _In_opt_ CLIENT_ID* client_id) {
  SvNtOpenProcessFn orig = (SvNtOpenProcessFn)g_orig_nt_open_process;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(process_handle, desired_access, object_attributes, client_id);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  uint32_t target_pid = 0u;
  if (client_id != NULL) {
    CLIENT_ID cid = {0};
    if (SvSafeCopyBytes(&cid, client_id, sizeof(cid))) {
      target_pid = (uint32_t)(uintptr_t)cid.UniqueProcess;
    }
  }

  const NTSTATUS status = orig(process_handle, desired_access, object_attributes, client_id);
  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if (caller.trust_tier >= kSvCallerTrustApp || target_pid != SvGetCurrentProcessId()) {
    const uint64_t aux = ((uint64_t)target_pid << 32) | (uint64_t)desired_access;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddU32(&tlv, 0u, target_pid);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)desired_access);
    SvHookPublishTlvWithCaller(kSvApiNtOpenProcess, kSvApiCatProcess, 0u, (int32_t)status, &caller,
                               aux, &tlv);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtTerminateProcess(_In_opt_ HANDLE process_handle,
                                             _In_ NTSTATUS exit_status) {
  SvNtTerminateProcessFn orig = (SvNtTerminateProcessFn)g_orig_nt_terminate_process;
  if ((process_handle == NULL || process_handle == SV_NT_CURRENT_PROCESS) &&
      SvHookIsExitIntegrityChecked()) {
    volatile NTSTATUS passthrough_status = orig(process_handle, exit_status);
    return passthrough_status;
  }
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(process_handle, exit_status);
    return passthrough_status;
  }
  const bool is_self = (process_handle == NULL || IsCurrentProcessHandle(process_handle));
  if (is_self && SvHookIsExitIntegrityChecked()) {
    SvReentrancyLeave(slot);
    volatile NTSTATUS passthrough_status = orig(process_handle, exit_status);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if (is_self) {
    // Perform final integrity verification before terminating self (never inside
    // DLL_PROCESS_DETACH under Loader Lock).
    SvHookTriggerIntegrityCheckBeforeExit(&caller);
    // After the check, whose flag stops further calls from being held.
    SvDupMergeFlushAll();
  } else {
    const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process_handle);
    if (target_pid != 0u && target_pid != SvGetCurrentProcessId()) {
      const uint64_t aux = ((uint64_t)target_pid << 32) | (uint64_t)(uint32_t)exit_status;
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddHandlePid(&tlv, 0u, process_handle, target_pid);
      (void)SvTlvAddNtStatus(&tlv, 1u, (int32_t)exit_status);
      SvHookPublishTlvWithCaller(kSvApiNtTerminateProcess, kSvApiCatProcess, 0u, 0, &caller, aux,
                                 &tlv);
    }
  }
  SvReentrancyLeave(slot);
  volatile NTSTATUS status = orig(process_handle, exit_status);
  return status;
}

// ---------------------------------------------------------------------------
// ntdll!NtAllocateVirtualMemory & NtAllocateVirtualMemoryEx
// ---------------------------------------------------------------------------

static NTSTATUS NTAPI HookNtAllocateVirtualMemory(_In_ HANDLE process_handle,
                                                  _Inout_ PVOID* base_address,
                                                  _In_ ULONG_PTR zero_bits,
                                                  _Inout_ PSIZE_T region_size,
                                                  _In_ ULONG allocation_type, _In_ ULONG protect) {
  SvNtAllocateVirtualMemoryFn orig = (SvNtAllocateVirtualMemoryFn)g_orig_nt_alloc_vm;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(process_handle, base_address, zero_bits, region_size, allocation_type, protect);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status =
      orig(process_handle, base_address, zero_bits, region_size, allocation_type, protect);

  const bool is_self_proc = IsCurrentProcessHandle(process_handle);
  const bool is_remote = !is_self_proc;
  const bool is_exec = IsExecProtection(protect);
  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);

  PVOID out_base = NULL;
  SIZE_T sz = 0u;
  if (base_address != NULL) {
    (void)SvSafeReadPtr(base_address, &out_base);
  }
  if (region_size != NULL) {
    (void)SvSafeCopyBytes(&sz, region_size, sizeof(sz));
  }

  if (NT_SUCCESS(status) && is_self_proc && out_base != NULL) {
    if ((allocation_type & MEM_RESERVE) != 0u) {
      if (SvCallerHasClrJitAllocBases()) {
        SvCallerRevokeClrJitAllocBase(out_base);
      }
      SvHooksClrInvalidateCodeHeapCache(out_base);
    }
    if (is_exec && caller.clr_engine_kind == (uint8_t)kSvClrEngineTrustedPath) {
      PVOID alloc_base = out_base;
      if ((allocation_type & MEM_RESERVE) == 0u) {
        MEMORY_BASIC_INFORMATION mbi = {0};
        SIZE_T mbi_len = 0u;
        if (NT_SUCCESS(NtQueryVirtualMemory(SV_NT_CURRENT_PROCESS, out_base,
                                            kSvMemoryBasicInformation, &mbi, sizeof(mbi),
                                            &mbi_len)) &&
            mbi.AllocationBase != NULL) {
          alloc_base = mbi.AllocationBase;
        }
      }
      SvCallerRegisterClrJitAllocBase(alloc_base);
    }
  }

  if (is_remote || is_exec || caller.trust_tier >= kSvCallerTrustApp) {
    const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process_handle);
    const uint64_t aux = ((uint64_t)protect << 32) | (uint64_t)(sz & 0xFFFFFFFFu);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddHandlePid(&tlv, 0u, process_handle, target_pid);
    (void)SvTlvAddPtr(&tlv, 1u, out_base);
    (void)SvTlvAddU64(&tlv, 2u, (uint64_t)sz);
    (void)SvTlvAddU32(&tlv, 3u, (uint32_t)allocation_type);
    (void)SvTlvAddU32(&tlv, 4u, (uint32_t)protect);
    SvHookPublishTlvWithCaller(kSvApiNtAllocateVirtualMemory, kSvApiCatMemory, 0u, (int32_t)status,
                               &caller, aux, &tlv);
  }

  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtAllocateVirtualMemoryEx(
    _In_ HANDLE process_handle, _Inout_ PVOID* base_address, _Inout_ PSIZE_T region_size,
    _In_ ULONG allocation_type, _In_ ULONG page_protection, _Inout_opt_ PVOID extended_parameters,
    _In_ ULONG extended_parameter_count) {
  SvNtAllocateVirtualMemoryExFn orig = (SvNtAllocateVirtualMemoryExFn)g_orig_nt_alloc_vm_ex;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(process_handle, base_address, region_size, allocation_type, page_protection,
             extended_parameters, extended_parameter_count);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status = orig(process_handle, base_address, region_size, allocation_type,
                               page_protection, extended_parameters, extended_parameter_count);

  const bool is_self_proc = IsCurrentProcessHandle(process_handle);
  const bool is_remote = !is_self_proc;
  const bool is_exec = IsExecProtection(page_protection);
  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);

  PVOID out_base = NULL;
  SIZE_T sz = 0u;
  if (base_address != NULL) {
    (void)SvSafeReadPtr(base_address, &out_base);
  }
  if (region_size != NULL) {
    (void)SvSafeCopyBytes(&sz, region_size, sizeof(sz));
  }

  if (NT_SUCCESS(status) && is_self_proc && out_base != NULL) {
    if ((allocation_type & MEM_RESERVE) != 0u) {
      if (SvCallerHasClrJitAllocBases()) {
        SvCallerRevokeClrJitAllocBase(out_base);
      }
      SvHooksClrInvalidateCodeHeapCache(out_base);
    }
    if (is_exec && caller.clr_engine_kind == (uint8_t)kSvClrEngineTrustedPath) {
      PVOID alloc_base = out_base;
      if ((allocation_type & MEM_RESERVE) == 0u) {
        MEMORY_BASIC_INFORMATION mbi = {0};
        SIZE_T mbi_len = 0u;
        if (NT_SUCCESS(NtQueryVirtualMemory(SV_NT_CURRENT_PROCESS, out_base,
                                            kSvMemoryBasicInformation, &mbi, sizeof(mbi),
                                            &mbi_len)) &&
            mbi.AllocationBase != NULL) {
          alloc_base = mbi.AllocationBase;
        }
      }
      SvCallerRegisterClrJitAllocBase(alloc_base);
    }
  }

  if (is_remote || is_exec || caller.trust_tier >= kSvCallerTrustApp) {
    const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process_handle);
    const uint64_t aux = ((uint64_t)page_protection << 32) | (uint64_t)(sz & 0xFFFFFFFFu);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddHandlePid(&tlv, 0u, process_handle, target_pid);
    (void)SvTlvAddPtr(&tlv, 1u, out_base);
    (void)SvTlvAddU64(&tlv, 2u, (uint64_t)sz);
    (void)SvTlvAddU32(&tlv, 3u, (uint32_t)allocation_type);
    (void)SvTlvAddU32(&tlv, 4u, (uint32_t)page_protection);
    SvHookPublishTlvWithCaller(kSvApiNtAllocateVirtualMemoryEx, kSvApiCatMemory, 0u,
                               (int32_t)status, &caller, aux, &tlv);
  }

  SvReentrancyLeave(slot);
  return status;
}

// ---------------------------------------------------------------------------
// ntdll!NtWriteVirtualMemory (Remote MZ/PE Payload Extraction!) & NtReadVirtualMemory
// ---------------------------------------------------------------------------

static NTSTATUS NTAPI HookNtWriteVirtualMemory(_In_ HANDLE process_handle,
                                               _In_opt_ PVOID base_address, _In_ PVOID buffer,
                                               _In_ SIZE_T number_of_bytes_to_write,
                                               _Out_opt_ PSIZE_T number_of_bytes_written) {
  SvNtWriteVirtualMemoryFn orig = (SvNtWriteVirtualMemoryFn)g_orig_nt_write_vm;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(process_handle, base_address, buffer,
                                                number_of_bytes_to_write, number_of_bytes_written);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process_handle);
  const bool is_remote = (target_pid != 0u && target_pid != SvGetCurrentProcessId());
  const bool is_early_cascade = is_remote && SvModuleIsNtdllDataAddress(base_address);

  const bool looks_like_pe =
      is_remote && LooksLikeValidPeWriteBuffer(buffer, number_of_bytes_to_write);

  const NTSTATUS status =
      orig(process_handle, base_address, buffer, number_of_bytes_to_write, number_of_bytes_written);

  SvCallerInfo caller = {0};
  bool is_os_create_proc_init = false;
  if (is_remote && target_pid != 0u && !looks_like_pe && !is_early_cascade &&
      number_of_bytes_to_write <= kSvMaxOsCreateProcInitWriteBytes &&
      CreateProcSlotMatchesChild(SvGetCurrentThreadId(), target_pid)) {
    SvCallerInfo direct_caller = {0};
    SvClassifyCallerAddressNoWalk(ret_addr, &direct_caller);
    if (direct_caller.trust_tier == kSvCallerTrustSystemUi) {
      caller = direct_caller;
      is_os_create_proc_init = true;
    }
  }
  if (!is_os_create_proc_init) {
    SvClassifyCallerAddress(ret_addr, &caller);
  }
  uint16_t flags = 0u;
  bool payload_dumped = false;

  if (is_early_cascade && NT_SUCCESS(status) && caller.trust_tier >= kSvCallerTrustApp) {
    const uint64_t ec_aux =
        ((uint64_t)target_pid << 32) | (uint64_t)(number_of_bytes_to_write & 0xFFFFFFFFu);
    (void)SvRingPublishSecuritySignal(kSvSignalEarlyCascadeInjection, kSvSeverityCritical, 96u,
                                      caller.trust_tier, caller.caller_rva, ec_aux, NULL, 0u);
    if (buffer != NULL && number_of_bytes_to_write > 0u) {
      if (number_of_bytes_to_write <= kSvMaxMemoryPayloadChunkBytes) {
        if (SvRingPublishMemoryPayload(kSvMemReasonEarlyCascade, (uint64_t)(uintptr_t)base_address,
                                       (uint64_t)number_of_bytes_to_write, target_pid,
                                       caller.trust_tier, caller.caller_rva, buffer,
                                       (uint32_t)number_of_bytes_to_write)) {
          flags |= (uint16_t)kSvEventFlagMemoryPayloadExtracted;
          payload_dumped = true;
        }
      } else {
        if (SvRingRequestMemorySnapshot(target_pid, (uint64_t)(uintptr_t)base_address,
                                        (uint64_t)number_of_bytes_to_write,
                                        (uint32_t)kSvMemReasonEarlyCascade, kSvSnapFlagNone, 0u,
                                        0u)) {
          flags |= (uint16_t)kSvEventFlagMemoryPayloadExtracted;
          payload_dumped = true;
        }
      }
    }
  }

  if (is_remote && NT_SUCCESS(status)) {
    uint32_t prev_hollow_mask = 0u;
    (void)QueryHollowSuspect(target_pid, &prev_hollow_mask, NULL, NULL);
    const bool already_hollow_suspect = (prev_hollow_mask & kSvHollowHighConfidenceMask) != 0u;
    if (looks_like_pe) {
      RecordHollowSuspect(target_pid, kSvHollowReasonRemotePeWrite, 0u, 0u);
    }
    if (!payload_dumped &&
        (looks_like_pe || (already_hollow_suspect && number_of_bytes_to_write >= 256u))) {
      const SvMemoryPayloadReason reason =
          looks_like_pe ? kSvMemReasonRemotePeWrite : kSvMemReasonHollowedImage;
      if (number_of_bytes_to_write <= kSvMaxMemoryPayloadChunkBytes) {
        if (SvRingPublishMemoryPayload(reason, (uint64_t)(uintptr_t)base_address,
                                       (uint64_t)number_of_bytes_to_write, target_pid,
                                       caller.trust_tier, caller.caller_rva, buffer,
                                       (uint32_t)number_of_bytes_to_write)) {
          flags |= (uint16_t)kSvEventFlagMemoryPayloadExtracted;
        }
      } else {
        if (SvRingRequestMemorySnapshot(target_pid, (uint64_t)(uintptr_t)base_address,
                                        (uint64_t)number_of_bytes_to_write, (uint32_t)reason,
                                        kSvSnapFlagNone, 0u, 0u)) {
          flags |= (uint16_t)kSvEventFlagMemoryPayloadExtracted;
        }
      }
      if (looks_like_pe) {
        (void)SvRingPublishSecuritySignal(
            kSvSignalRemotePeInjection, kSvSeverityHigh, 90u, caller.trust_tier, caller.caller_rva,
            ((uint64_t)target_pid << 32) | (uint64_t)(number_of_bytes_to_write & 0xFFFFFFFFu), NULL,
            0u);
      }
    }

    // Waiting Thread Hijacking (WTH): cross-process write into a remote thread's saved stack
    // window [rsp - 0x100, rsp + 0x2000] observed via NtGetContextThread(CONTEXT_CONTROL).
    if (caller.trust_tier >= kSvCallerTrustApp && base_address != NULL &&
        IsWthStackWriteAddress(target_pid, (uint64_t)(uintptr_t)base_address)) {
      (void)SvRingPublishSecuritySignal(
          kSvSignalWaitingThreadHijacking, kSvSeverityCritical, 94u, caller.trust_tier,
          caller.caller_rva,
          ((uint64_t)target_pid << 32) | (uint64_t)(number_of_bytes_to_write & 0xFFFFFFFFu), NULL,
          0u);
    }
  }

  if ((is_remote && !is_os_create_proc_init) || caller.trust_tier >= kSvCallerTrustApp) {
    const uint64_t aux =
        ((uint64_t)target_pid << 32) | (uint64_t)(number_of_bytes_to_write & 0xFFFFFFFFu);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddHandlePid(&tlv, 0u, process_handle, target_pid);
    (void)SvTlvAddPtr(&tlv, 1u, base_address);
    (void)SvTlvAddU64(&tlv, 2u, (uint64_t)number_of_bytes_to_write);
    if (buffer != NULL && number_of_bytes_to_write > 0u) {
      const uint32_t tot32 = (number_of_bytes_to_write > 0xFFFFFFFFu)
                                 ? 0xFFFFFFFFu
                                 : (uint32_t)number_of_bytes_to_write;
      (void)SvTlvAddBytesPreview(&tlv, 3u, buffer, tot32, 64u);
    }
    SvHookPublishTlvWithCaller(kSvApiNtWriteVirtualMemory, kSvApiCatMemory, flags, (int32_t)status,
                               &caller, aux, &tlv);
  }

  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtReadVirtualMemory(_In_ HANDLE process_handle,
                                              _In_opt_ PVOID base_address, _Out_ PVOID buffer,
                                              _In_ SIZE_T number_of_bytes_to_read,
                                              _Out_opt_ PSIZE_T number_of_bytes_read) {
  SvNtReadVirtualMemoryFn orig = (SvNtReadVirtualMemoryFn)g_orig_nt_read_vm;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(process_handle, base_address, buffer, number_of_bytes_to_read, number_of_bytes_read);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status =
      orig(process_handle, base_address, buffer, number_of_bytes_to_read, number_of_bytes_read);

  const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process_handle);
  if (target_pid != 0u && target_pid != SvGetCurrentProcessId()) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const uint64_t aux =
        ((uint64_t)target_pid << 32) | (uint64_t)(number_of_bytes_to_read & 0xFFFFFFFFu);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddHandlePid(&tlv, 0u, process_handle, target_pid);
    (void)SvTlvAddPtr(&tlv, 1u, base_address);
    (void)SvTlvAddU64(&tlv, 2u, (uint64_t)number_of_bytes_to_read);
    SvHookPublishTlvWithCaller(kSvApiNtReadVirtualMemory, kSvApiCatMemory, 0u, (int32_t)status,
                               &caller, aux, &tlv);
  }
  SvReentrancyLeave(slot);
  return status;
}

// ---------------------------------------------------------------------------
// ntdll!NtProtectVirtualMemory (RW->RX Unpack Payload + System Core Unhook Detection)
// ---------------------------------------------------------------------------

static NTSTATUS NTAPI HookNtProtectVirtualMemory(_In_opt_ HANDLE process_handle,
                                                 _Inout_opt_ PVOID* base_address,
                                                 _Inout_opt_ PSIZE_T region_size,
                                                 _In_ ULONG new_protect,
                                                 _Out_opt_ PULONG old_protect) {
  SvNtProtectVirtualMemoryFn orig = (SvNtProtectVirtualMemoryFn)g_orig_nt_protect_vm;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(process_handle, base_address, region_size, new_protect, old_protect);
    return passthrough_status;
  }

  const void* ret_addr = _ReturnAddress();
  uint16_t event_flags = 0u;
  PVOID captured_base = NULL;
  SIZE_T captured_size = 0u;

  if (base_address != NULL && !SvSafeReadPtr(base_address, &captured_base)) {
    event_flags |= (uint16_t)kSvEventFlagBadPointerRecovered;
  }
  if (region_size != NULL && !SvSafeCopyBytes(&captured_size, region_size, sizeof(captured_size))) {
    event_flags |= (uint16_t)kSvEventFlagBadPointerRecovered;
  }

  const bool is_self_proc = IsCurrentProcessHandle(process_handle);
  if (is_self_proc && captured_base != NULL &&
      ShouldBlockSelfProtect((uintptr_t)captured_base, (size_t)captured_size, new_protect)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvRingIncrementUnhookDetected();
    (void)SvRingPublishSecuritySignal(kSvSignalHookTamperedOrUnhooked, kSvSeverityCritical, 98u,
                                      caller.trust_tier, caller.caller_rva,
                                      (uint64_t)(uintptr_t)captured_base, NULL, 0u);
    SvReentrancyLeave(slot);
    return STATUS_ACCESS_DENIED;
  }

  MEMORY_BASIC_INFORMATION pre_mbi = {0};
  bool have_pre_mbi = false;
  if (is_self_proc && captured_base != NULL) {
    SIZE_T mbi_len = 0u;
    if (NT_SUCCESS(NtQueryVirtualMemory(SV_NT_CURRENT_PROCESS, captured_base,
                                        kSvMemoryBasicInformation, &pre_mbi, sizeof(pre_mbi),
                                        &mbi_len))) {
      have_pre_mbi = true;
    }
  }

  volatile NTSTATUS status =
      orig(process_handle, base_address, region_size, new_protect, old_protect);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);

  // 1. Detect write-enable on ntdll.dll / kernel32.dll / kernelbase.dll .text (unhooking prelude)
  //    or amsi.dll .text (closes the short-lived-process AMSI patching race).
  //    Skip ntdll's own internal non-executable .mrdata toggles (LdrpProtectMrdata).
  const bool is_code_page = have_pre_mbi && IsExecProtection(pre_mbi.Protect);
  const char* core_dll = NULL;
  uint16_t core_len = 0u;
  const bool in_core_dll = is_self_proc && captured_base != NULL &&
                           SvModuleIsSystemCoreAddress(captured_base, &core_dll, &core_len) &&
                           core_dll != NULL;
  uintptr_t amsi_start = 0u;
  uintptr_t amsi_end = 0u;
  const bool in_amsi_dll =
      is_self_proc && captured_base != NULL && SvModuleGetAmsiImageRange(&amsi_start, &amsi_end) &&
      RangesOverlapPageRounded((uintptr_t)captured_base, (size_t)captured_size, amsi_start,
                               amsi_end);

  if (is_self_proc && IsWriteProtection(new_protect) && is_code_page && in_core_dll) {
    const void* resolved_caller_addr =
        (caller.module_base != 0u)
            ? (const void*)(caller.module_base + (uintptr_t)caller.caller_rva)
            : NULL;
    if (!SvSyscallIcIsTrustedChromiumCaller(resolved_caller_addr)) {
      event_flags |= (uint16_t)kSvEventFlagUnhookSuspicious;
      SvRingIncrementUnhookDetected();
      SvHookPublishWithCaller(kSvApiUnhookAttempt, kSvApiCatUnhook, event_flags, (int32_t)status,
                              &caller, (uint64_t)new_protect, core_dll, core_len, NULL, 0u, NULL,
                              0u);
      (void)SvRingPublishSecuritySignal(kSvSignalUnhookProtectText, kSvSeverityHigh, 88u,
                                        caller.trust_tier, caller.caller_rva, (uint64_t)new_protect,
                                        core_dll, core_len);
    }
  }

  if (is_self_proc && IsWriteProtection(new_protect) && in_amsi_dll &&
      (is_code_page || caller.trust_tier >= kSvCallerTrustApp)) {
    event_flags |= (uint16_t)kSvEventFlagUnhookSuspicious;
    if (SvMarkAmsiProtectTamperOnce()) {
      SvRingIncrementUnhookDetected();
      (void)SvRingPublishSecuritySignal(kSvSignalAmsiTampered, kSvSeverityCritical, 96u,
                                        caller.trust_tier, caller.caller_rva,
                                        (uint64_t)new_protect, "amsi.dll", 8u);
    }
  }

  // Post-call immediate integrity sweep (10 ms dedup cooldown) when NtProtectVirtualMemory
  // succeeds on a system module (ntdll/kernel32/kernelbase/amsi) or executable memory.
  if (NT_SUCCESS(status) && is_self_proc && captured_base != NULL &&
      (in_core_dll || in_amsi_dll || is_code_page || IsExecProtection(new_protect))) {
    const bool is_sys_code_relock =
        (in_core_dll || in_amsi_dll) && have_pre_mbi && IsWriteProtection(pre_mbi.Protect) &&
        !IsWriteProtection(new_protect) &&
        (is_code_page || IsExecProtection(new_protect) ||
         !SvModuleIsNtdllDataAddress(captured_base));
    if (is_sys_code_relock) {
      SvHookTriggerIntegrityCheckSysRelock(&caller);
    } else {
      SvHookTriggerIntegrityCheck(&caller);
    }
  }

  // 2. Detect RW -> RX transition on MEM_PRIVATE memory (in-memory unpacker / shellcode!),
  //    and track verified CLR engine JIT W^X promotions for Syscall IC Layer 2.
  if (NT_SUCCESS(status) && is_self_proc && have_pre_mbi &&
      (pre_mbi.Type == MEM_PRIVATE || pre_mbi.Type == MEM_MAPPED) &&
      !IsExecProtection(pre_mbi.Protect) && IsExecProtection(new_protect) &&
      captured_base != NULL) {
    uint8_t probe[64] = {0};
    const SIZE_T eff_size = (captured_size > 0u) ? captured_size : pre_mbi.RegionSize;
    const bool have_probe =
        (eff_size >= 64u && SvSafeCopyBytes(probe, captured_base, sizeof(probe)));
    const bool is_mz = have_probe && (probe[0] == 'M' && probe[1] == 'Z');

    const bool is_trusted_clr = (caller.clr_engine_kind == (uint8_t)kSvClrEngineTrustedPath);
    const bool allow_ic_track =
        is_trusted_clr || (pre_mbi.Type == MEM_MAPPED &&
                           caller.clr_engine_kind != (uint8_t)kSvClrEngineNone);
    if (!is_mz && allow_ic_track && pre_mbi.AllocationBase != NULL) {
      SvCallerRegisterClrJitAllocBase(pre_mbi.AllocationBase);
    }

    const bool suppress_clr_wx_fp = (!is_mz && is_trusted_clr && SvHooksClrJitHasActiveHook());
    if (pre_mbi.Type == MEM_PRIVATE && have_probe && !suppress_clr_wx_fp) {
      if (is_mz ||
          ((caller.trust_tier >= kSvCallerTrustApp || is_trusted_clr) && eff_size >= 256u)) {
        if (eff_size <= kSvMaxMemoryPayloadChunkBytes) {
          if (SvRingPublishMemoryPayload(kSvMemReasonRwToRxUnpack,
                                         (uint64_t)(uintptr_t)captured_base, (uint64_t)eff_size,
                                         SvGetCurrentProcessId(), caller.trust_tier,
                                         caller.caller_rva, captured_base, (uint32_t)eff_size)) {
            event_flags |= (uint16_t)kSvEventFlagMemoryPayloadExtracted;
          }
        } else {
          if (SvRingRequestMemorySnapshot(
                  SvGetCurrentProcessId(), (uint64_t)(uintptr_t)captured_base, (uint64_t)eff_size,
                  (uint32_t)kSvMemReasonRwToRxUnpack, kSvSnapFlagNone, 0u, 0u)) {
            event_flags |= (uint16_t)kSvEventFlagMemoryPayloadExtracted;
          }
        }
        (void)SvRingPublishSecuritySignal(
            kSvSignalRwToRxUnpack, is_mz ? kSvSeverityHigh : kSvSeverityMedium, is_mz ? 90u : 70u,
            caller.trust_tier, caller.caller_rva, (uint64_t)(eff_size & 0xFFFFFFFFu), NULL, 0u);
      }
    }
  }

  if (event_flags != 0u || !is_self_proc || IsExecProtection(new_protect) ||
      caller.trust_tier >= kSvCallerTrustApp) {
    uint32_t out_old_protect = have_pre_mbi ? (uint32_t)pre_mbi.Protect : 0u;
    if (old_protect != NULL) {
      uint32_t captured_old = 0u;
      if (SvSafeReadU32(old_protect, &captured_old)) {
        out_old_protect = captured_old;
      }
    }
    const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process_handle);
    if (!is_self_proc && NT_SUCCESS(status) && target_pid != 0u && IsExecProtection(new_protect)) {
      // Track two-stage remote exec protect as low-confidence hollowing suspect (verified on
      // resume via backing-file diff; never emits ProcessHollowing directly to avoid browser FPs).
      RecordHollowSuspect(target_pid, kSvHollowReasonRemoteProtExec, 0u, 0u);
    }
    const uint64_t aux = ((uint64_t)new_protect << 32) | (uint64_t)(captured_size & 0xFFFFFFFFu);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddHandlePid(&tlv, 0u, process_handle, target_pid);
    (void)SvTlvAddPtr(&tlv, 1u, captured_base);
    (void)SvTlvAddU64(&tlv, 2u, (uint64_t)captured_size);
    (void)SvTlvAddU32(&tlv, 3u, (uint32_t)new_protect);
    if (out_old_protect != 0u) {
      (void)SvTlvAddU32(&tlv, 4u, out_old_protect);
    }
    SvHookPublishTlvWithCaller(kSvApiNtProtectVirtualMemory, kSvApiCatMemory, event_flags,
                               (int32_t)status, &caller, aux, &tlv);
  }

  SvReentrancyLeave(slot);
  return status;
}

// ---------------------------------------------------------------------------
// Sections: NtMapViewOfSection, NtUnmapViewOfSection, NtCreateSection, NtOpenSection
// ---------------------------------------------------------------------------

// Distinguishes suspicious remote section mappings (executable views OR SEC_IMAGE PE mappings
// such as Transacted Hollowing / Process Doppelganging, which pass PAGE_READONLY and map as
// MEM_IMAGE) from routine non-executable MEM_MAPPED IPC shared memory (Chromium Mojo, UWP/MSIX
// AppActivation, COM).
__declspec(noinline) static bool IsRemoteSectionMapHollowSuspect(_In_ HANDLE process_handle,
                                                                 _In_opt_ PVOID mapped_base,
                                                                 _In_ ULONG win32_protect) {
  if (IsExecProtection(win32_protect)) {
    return true;
  }
  if (mapped_base == NULL) {
    return false;
  }
  MEMORY_BASIC_INFORMATION mbi = {0};
  SIZE_T ret_len = 0u;
  return NT_SUCCESS(NtQueryVirtualMemory(process_handle, mapped_base, kSvMemoryBasicInformation,
                                         &mbi, sizeof(mbi), &ret_len)) &&
         mbi.Type == MEM_IMAGE;
}

static NTSTATUS NTAPI HookNtMapViewOfSection(_In_ HANDLE section_handle, _In_ HANDLE process_handle,
                                             _Inout_ PVOID* base_address, _In_ ULONG_PTR zero_bits,
                                             _In_ SIZE_T commit_size,
                                             _Inout_opt_ PLARGE_INTEGER section_offset,
                                             _Inout_ PSIZE_T view_size,
                                             _In_ ULONG inherit_disposition,
                                             _In_ ULONG allocation_type, _In_ ULONG win32_protect) {
  SvNtMapViewOfSectionFn orig = (SvNtMapViewOfSectionFn)g_orig_nt_map_view;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(section_handle, process_handle, base_address, zero_bits, commit_size, section_offset,
             view_size, inherit_disposition, allocation_type, win32_protect);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status =
      orig(section_handle, process_handle, base_address, zero_bits, commit_size, section_offset,
           view_size, inherit_disposition, allocation_type, win32_protect);

  const bool is_self_proc = IsCurrentProcessHandle(process_handle);
  const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process_handle);
  const bool is_remote = (!is_self_proc && target_pid != 0u && target_pid != SvGetCurrentProcessId());
  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  PVOID mapped_base = NULL;
  SIZE_T mapped_size = 0u;
  if (base_address != NULL) {
    (void)SvSafeReadPtr(base_address, &mapped_base);
  }
  if (view_size != NULL) {
    (void)SvSafeCopyBytes(&mapped_size, view_size, sizeof(mapped_size));
  }

  if (NT_SUCCESS(status) && is_self_proc && mapped_base != NULL) {
    if (SvCallerHasClrJitAllocBases()) {
      SvCallerRevokeClrJitAllocBase(mapped_base);
    }
    SvHooksClrInvalidateCodeHeapCache(mapped_base);
    if (SvHooksDotNetHasMappedCache()) {
      SvHooksDotNetInvalidateMappedCache(mapped_base);
    }
    if (IsExecProtection(win32_protect) && caller.clr_engine_kind != (uint8_t)kSvClrEngineNone) {
      SvCallerRegisterClrJitAllocBase(mapped_base);
    }
    MEMORY_BASIC_INFORMATION mapped_mbi = {0};
    SIZE_T mapped_mbi_len = 0u;
    if (NT_SUCCESS(NtQueryVirtualMemory(SV_NT_CURRENT_PROCESS, mapped_base,
                                        kSvMemoryBasicInformation, &mapped_mbi, sizeof(mapped_mbi),
                                        &mapped_mbi_len)) &&
        mapped_mbi.Type == MEM_IMAGE) {
      SvHookTriggerIntegrityCheck(&caller);
    }
  }

  if (is_remote || (win32_protect & 0xFFu) == PAGE_EXECUTE_READWRITE ||
      caller.trust_tier >= kSvCallerTrustApp) {
    if (is_remote && NT_SUCCESS(status) &&
        IsRemoteSectionMapHollowSuspect(process_handle, mapped_base, win32_protect)) {
      RecordHollowSuspect(target_pid, kSvHollowReasonRemoteSecImageMap, 0u, 0u);
    }
    const uint64_t aux = ((uint64_t)target_pid << 32) | (uint64_t)win32_protect;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddHandlePid(&tlv, 0u, process_handle, target_pid);
    (void)SvTlvAddPtr(&tlv, 1u, section_handle);
    (void)SvTlvAddPtr(&tlv, 2u, mapped_base);
    (void)SvTlvAddU64(&tlv, 3u, (uint64_t)mapped_size);
    (void)SvTlvAddU32(&tlv, 4u, (uint32_t)win32_protect);
    SvHookPublishTlvWithCaller(kSvApiNtMapViewOfSection, kSvApiCatMemory, 0u, (int32_t)status,
                               &caller, aux, &tlv);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtUnmapViewOfSection(_In_ HANDLE process_handle,
                                               _In_opt_ PVOID base_address) {
  SvNtUnmapViewOfSectionFn orig = (SvNtUnmapViewOfSectionFn)g_orig_nt_unmap_view;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(process_handle, base_address);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  const bool is_self_proc = IsCurrentProcessHandle(process_handle);
  if (is_self_proc && base_address != NULL && ShouldBlockSelfUnmap((uintptr_t)base_address)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvRingIncrementUnhookDetected();
    (void)SvRingPublishSecuritySignal(kSvSignalHookTamperedOrUnhooked, kSvSeverityCritical, 98u,
                                      caller.trust_tier, caller.caller_rva,
                                      (uint64_t)(uintptr_t)base_address, NULL, 0u);
    SvReentrancyLeave(slot);
    return STATUS_ACCESS_DENIED;
  }

  PVOID unmap_alloc_base = NULL;
  if (is_self_proc && base_address != NULL &&
      (SvCallerHasClrJitAllocBases() || SvHooksDotNetHasMappedCache())) {
    MEMORY_BASIC_INFORMATION mbi = {0};
    SIZE_T mbi_len = 0u;
    if (NT_SUCCESS(NtQueryVirtualMemory(SV_NT_CURRENT_PROCESS, base_address,
                                        kSvMemoryBasicInformation, &mbi, sizeof(mbi), &mbi_len)) &&
        mbi.AllocationBase != NULL) {
      unmap_alloc_base = mbi.AllocationBase;
    } else {
      unmap_alloc_base = base_address;
    }
  }

  const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process_handle);
  const bool is_remote =
      (!is_self_proc && target_pid != 0u && target_pid != SvGetCurrentProcessId());
  bool pre_is_image = false;
  if (is_remote && base_address != NULL) {
    MEMORY_BASIC_INFORMATION pre_mbi = {0};
    SIZE_T pre_mbi_len = 0u;
    if (NT_SUCCESS(NtQueryVirtualMemory(process_handle, base_address, kSvMemoryBasicInformation,
                                        &pre_mbi, sizeof(pre_mbi), &pre_mbi_len)) &&
        pre_mbi.Type == MEM_IMAGE) {
      pre_is_image = true;
    }
  }

  volatile NTSTATUS status = orig(process_handle, base_address);

  if (NT_SUCCESS(status) && unmap_alloc_base != NULL) {
    SvCallerRevokeClrJitAllocBase(unmap_alloc_base);
    SvHooksClrInvalidateCodeHeapCache(unmap_alloc_base);
    SvHooksDotNetInvalidateMappedCache(unmap_alloc_base);
  }

  if (is_remote) {
    if (pre_is_image && NT_SUCCESS(status)) {
      RecordHollowSuspect(target_pid, kSvHollowReasonRemoteUnmapImage, 0u, 0u);
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddHandlePid(&tlv, 0u, process_handle, target_pid);
    (void)SvTlvAddPtr(&tlv, 1u, base_address);
    (void)SvTlvAddU32(&tlv, 2u, pre_is_image ? 1u : 0u);
    SvHookPublishTlvWithCaller(kSvApiNtUnmapViewOfSection, kSvApiCatMemory, 0u, (int32_t)status,
                               &caller, (uint64_t)target_pid, &tlv);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtUnmapViewOfSectionEx(_In_ HANDLE process_handle,
                                                 _In_opt_ PVOID base_address, _In_ ULONG flags) {
  SvNtUnmapViewOfSectionExFn orig = (SvNtUnmapViewOfSectionExFn)g_orig_nt_unmap_view_ex;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(process_handle, base_address, flags);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  const bool is_self_proc = IsCurrentProcessHandle(process_handle);
  if (is_self_proc && base_address != NULL && ShouldBlockSelfUnmap((uintptr_t)base_address)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvRingIncrementUnhookDetected();
    (void)SvRingPublishSecuritySignal(kSvSignalHookTamperedOrUnhooked, kSvSeverityCritical, 98u,
                                      caller.trust_tier, caller.caller_rva,
                                      (uint64_t)(uintptr_t)base_address, NULL, 0u);
    SvReentrancyLeave(slot);
    return STATUS_ACCESS_DENIED;
  }

  PVOID unmap_alloc_base = NULL;
  if (is_self_proc && base_address != NULL &&
      (SvCallerHasClrJitAllocBases() || SvHooksDotNetHasMappedCache())) {
    MEMORY_BASIC_INFORMATION mbi = {0};
    SIZE_T mbi_len = 0u;
    if (NT_SUCCESS(NtQueryVirtualMemory(SV_NT_CURRENT_PROCESS, base_address,
                                        kSvMemoryBasicInformation, &mbi, sizeof(mbi), &mbi_len)) &&
        mbi.AllocationBase != NULL) {
      unmap_alloc_base = mbi.AllocationBase;
    } else {
      unmap_alloc_base = base_address;
    }
  }

  const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process_handle);
  const bool is_remote =
      (!is_self_proc && target_pid != 0u && target_pid != SvGetCurrentProcessId());
  bool pre_is_image = false;
  if (is_remote && base_address != NULL) {
    MEMORY_BASIC_INFORMATION pre_mbi = {0};
    SIZE_T pre_mbi_len = 0u;
    if (NT_SUCCESS(NtQueryVirtualMemory(process_handle, base_address, kSvMemoryBasicInformation,
                                        &pre_mbi, sizeof(pre_mbi), &pre_mbi_len)) &&
        pre_mbi.Type == MEM_IMAGE) {
      pre_is_image = true;
    }
  }

  volatile NTSTATUS status = orig(process_handle, base_address, flags);

  if (NT_SUCCESS(status) && unmap_alloc_base != NULL) {
    SvCallerRevokeClrJitAllocBase(unmap_alloc_base);
    SvHooksClrInvalidateCodeHeapCache(unmap_alloc_base);
    SvHooksDotNetInvalidateMappedCache(unmap_alloc_base);
  }

  if (is_remote) {
    if (pre_is_image && NT_SUCCESS(status)) {
      RecordHollowSuspect(target_pid, kSvHollowReasonRemoteUnmapImage, 0u, 0u);
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddHandlePid(&tlv, 0u, process_handle, target_pid);
    (void)SvTlvAddPtr(&tlv, 1u, base_address);
    (void)SvTlvAddU32(&tlv, 2u, pre_is_image ? 1u : 0u);
    SvHookPublishTlvWithCaller(kSvApiNtUnmapViewOfSection, kSvApiCatMemory, 0u, (int32_t)status,
                               &caller, (uint64_t)target_pid, &tlv);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtCreateSection(_Out_ PHANDLE section_handle,
                                          _In_ ACCESS_MASK desired_access,
                                          _In_opt_ POBJECT_ATTRIBUTES object_attributes,
                                          _In_opt_ PLARGE_INTEGER maximum_size,
                                          _In_ ULONG section_page_protection,
                                          _In_ ULONG allocation_attributes,
                                          _In_opt_ HANDLE file_handle) {
  SvNtCreateSectionFn orig = (SvNtCreateSectionFn)g_orig_nt_create_section;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(section_handle, desired_access, object_attributes, maximum_size,
             section_page_protection, allocation_attributes, file_handle);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  char name[192] = {0};
  uint16_t flags = 0u;
  const uint16_t name_len = SvHookReadObjAttrPath(object_attributes, name, sizeof(name), &flags);

  const NTSTATUS status = orig(section_handle, desired_access, object_attributes, maximum_size,
                               section_page_protection, allocation_attributes, file_handle);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if (caller.trust_tier >= kSvCallerTrustApp || IsExecProtection(section_page_protection) ||
      name_len > 0u) {
    const uint64_t aux =
        ((uint64_t)section_page_protection << 32) | (uint64_t)allocation_attributes;
    SvHookPublishWithCaller(kSvApiNtCreateSection, kSvApiCatMemory, flags, (int32_t)status, &caller,
                            aux, name, name_len, NULL, 0u, NULL, 0u);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtOpenSection(_Out_ PHANDLE section_handle,
                                        _In_ ACCESS_MASK desired_access,
                                        _In_ POBJECT_ATTRIBUTES object_attributes) {
  SvNtOpenSectionFn orig = (SvNtOpenSectionFn)g_orig_nt_open_section;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(section_handle, desired_access, object_attributes);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  char name[192] = {0};
  uint16_t flags = 0u;
  const uint16_t name_len = SvHookReadObjAttrPath(object_attributes, name, sizeof(name), &flags);

  const NTSTATUS status = orig(section_handle, desired_access, object_attributes);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);

  const bool is_known_dlls_ntdll = name_len > 0u &&
                                   SvAsciiContainsIgnoreCase(name, name_len, "KnownDlls", 9u) &&
                                   SvAsciiContainsIgnoreCase(name, name_len, "ntdll.dll", 9u);

  if (is_known_dlls_ntdll) {
    flags |= (uint16_t)kSvEventFlagUnhookSuspicious;
    SvRingIncrementUnhookDetected();
    SvHookPublishWithCaller(kSvApiNtOpenSectionKnownDlls, kSvApiCatUnhook, flags, (int32_t)status,
                            &caller, (uint64_t)desired_access, name, name_len, NULL, 0u, NULL, 0u);
    (void)SvRingPublishSecuritySignal(kSvSignalKnownDllsNtdllOpen, kSvSeverityHigh, 90u,
                                      caller.trust_tier, caller.caller_rva,
                                      (uint64_t)desired_access, name, name_len);
    SvVerifyHookIntegrity(&caller, true);
  } else if (caller.trust_tier >= kSvCallerTrustApp && name_len > 0u) {
    SvHookPublishWithCaller(kSvApiNtOpenSection, kSvApiCatMemory, flags, (int32_t)status, &caller,
                            (uint64_t)desired_access, name, name_len, NULL, 0u, NULL, 0u);
  }

  SvReentrancyLeave(slot);
  return status;
}

// ---------------------------------------------------------------------------
// Thread Context, APC, Resume (Hollowing Checkpoint), Thread Creation, DuplicateObject
// ---------------------------------------------------------------------------

static NTSTATUS NTAPI HookNtSetContextThread(_In_ HANDLE thread_handle,
                                             _In_ const CONTEXT* context) {
  SvNtSetContextThreadFn orig = (SvNtSetContextThreadFn)g_orig_nt_set_context;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(thread_handle, context);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  uint32_t pid = 0u;
  uint32_t tid = 0u;
  SvHookQueryPidTidFromThreadHandle(thread_handle, &pid, &tid);
  const bool is_self_proc = (pid == 0u || pid == SvGetCurrentProcessId());
  SvCheckContextHwbpTamper(context, is_self_proc, ret_addr);
  uint32_t ctx_flags = 0u;
  uint64_t set_pc_rip = 0u;
  uint64_t set_pc_rcx = 0u;
  bool has_active_hwbp = false;
  if (context != NULL && SvSafeReadU32(&context->ContextFlags, &ctx_flags)) {
#if defined(_M_AMD64)
    if ((ctx_flags & CONTEXT_CONTROL) == CONTEXT_CONTROL) {
      (void)SvSafeReadU64(&context->Rip, &set_pc_rip);
    }
    if ((ctx_flags & CONTEXT_INTEGER) == CONTEXT_INTEGER) {
      (void)SvSafeReadU64(&context->Rcx, &set_pc_rcx);
    }
    if ((ctx_flags & (uint32_t)CONTEXT_DEBUG_REGISTERS) == (uint32_t)CONTEXT_DEBUG_REGISTERS) {
      uint64_t dr7 = 0u;
      if (SvSafeReadU64(&context->Dr7, &dr7) && (dr7 & 0xFFULL) != 0ULL) {
        has_active_hwbp = true;
      }
    }
#else
    if ((ctx_flags & CONTEXT_CONTROL) == CONTEXT_CONTROL) {
      uint32_t eip = 0u;
      if (SvSafeReadU32(&context->Eip, &eip)) {
        set_pc_rip = (uint64_t)eip;
      }
    }
    if ((ctx_flags & CONTEXT_INTEGER) == CONTEXT_INTEGER) {
      uint32_t eax = 0u;
      if (SvSafeReadU32(&context->Eax, &eax)) {
        set_pc_rcx = (uint64_t)eax;
      }
    }
    if ((ctx_flags & (uint32_t)CONTEXT_DEBUG_REGISTERS) == (uint32_t)CONTEXT_DEBUG_REGISTERS) {
      uint32_t dr7_32 = 0u;
      if (SvSafeReadU32(&context->Dr7, &dr7_32) && (dr7_32 & 0xFFu) != 0u) {
        has_active_hwbp = true;
      }
    }
#endif
  }
  const NTSTATUS status = orig(thread_handle, context);

  if (NT_SUCCESS(status) && pid != 0u && pid != SvGetCurrentProcessId() &&
      (set_pc_rip != 0u || set_pc_rcx != 0u)) {
    RecordHollowSuspect(pid, kSvHollowReasonRemoteSetContext, set_pc_rip, set_pc_rcx);
  }
  PVOID pc = (PVOID)(uintptr_t)set_pc_rip;
  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  const uint16_t event_flags = has_active_hwbp ? (uint16_t)kSvEventFlagHwbpContext : 0u;
  const uint64_t aux = ((uint64_t)pid << 32) | (uint64_t)tid;
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddHandlePid(&tlv, 0u, thread_handle, pid);
  (void)SvTlvAddU32(&tlv, 1u, tid);
  (void)SvTlvAddPtr(&tlv, 2u, pc);
  SvHookPublishTlvWithCaller(kSvApiNtSetContextThread, kSvApiCatProcess, event_flags,
                             (int32_t)status, &caller, aux, &tlv);
  SvReentrancyLeave(slot);
  return status;
}

#if defined(_M_AMD64)
static NTSTATUS NTAPI HookRtlWow64SetThreadContext(_In_ HANDLE thread_handle,
                                                   _In_ const WOW64_CONTEXT* context) {
  SvRtlWow64SetThreadContextFn orig = (SvRtlWow64SetThreadContextFn)g_orig_rtl_wow64_set_context;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(thread_handle, context);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  uint32_t pid = 0u;
  uint32_t tid = 0u;
  SvHookQueryPidTidFromThreadHandle(thread_handle, &pid, &tid);
  uint32_t ctx_flags = 0u;
  uint32_t eip = 0u;
  uint32_t eax = 0u;
  bool has_active_hwbp = false;
  if (context != NULL && SvSafeReadU32(&context->ContextFlags, &ctx_flags)) {
    if ((ctx_flags & kSvWow64ContextControl) == kSvWow64ContextControl) {
      (void)SvSafeReadU32(&context->Eip, &eip);
    }
    if ((ctx_flags & kSvWow64ContextInteger) == kSvWow64ContextInteger) {
      (void)SvSafeReadU32(&context->Eax, &eax);
    }
    if ((ctx_flags & kSvWow64ContextDebugRegisters) == kSvWow64ContextDebugRegisters) {
      uint32_t dr7_32 = 0u;
      if (SvSafeReadU32(&context->Dr7, &dr7_32) && (dr7_32 & 0xFFu) != 0u) {
        has_active_hwbp = true;
      }
    }
  }
  const NTSTATUS status = orig(thread_handle, context);

  if (NT_SUCCESS(status) && pid != 0u && pid != SvGetCurrentProcessId() &&
      (eip != 0u || eax != 0u)) {
    RecordHollowSuspect(pid, kSvHollowReasonRemoteSetContext, (uint64_t)eip, (uint64_t)eax);
  }
  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  const uint16_t event_flags = has_active_hwbp ? (uint16_t)kSvEventFlagHwbpContext : 0u;
  const uint64_t aux = ((uint64_t)pid << 32) | (uint64_t)tid;
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddHandlePid(&tlv, 0u, thread_handle, pid);
  (void)SvTlvAddU32(&tlv, 1u, tid);
  (void)SvTlvAddU32(&tlv, 2u, eip);
  SvHookPublishTlvWithCaller(kSvApiRtlWow64SetThreadContext, kSvApiCatProcess, event_flags,
                             (int32_t)status, &caller, aux, &tlv);
  SvReentrancyLeave(slot);
  return status;
}
#endif

static NTSTATUS NTAPI HookNtQueueApcThread(_In_ HANDLE thread_handle, _In_ PVOID apc_routine,
                                           _In_opt_ PVOID apc_arg1, _In_opt_ PVOID apc_arg2,
                                           _In_opt_ PVOID apc_arg3) {
  SvNtQueueApcThreadFn orig = (SvNtQueueApcThreadFn)g_orig_nt_queue_apc;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(thread_handle, apc_routine, apc_arg1, apc_arg2, apc_arg3);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  uint32_t pid = 0u;
  uint32_t tid = 0u;
  SvHookQueryPidTidFromThreadHandle(thread_handle, &pid, &tid);
  const NTSTATUS status = orig(thread_handle, apc_routine, apc_arg1, apc_arg2, apc_arg3);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  const uint64_t aux = ((uint64_t)pid << 32) | (uint64_t)tid;
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddHandlePid(&tlv, 0u, thread_handle, pid);
  (void)SvTlvAddU32(&tlv, 1u, tid);
  (void)SvTlvAddPtr(&tlv, 2u, apc_routine);
  (void)SvTlvAddPtr(&tlv, 3u, apc_arg1);
  SvHookPublishTlvWithCaller(kSvApiNtQueueApcThread, kSvApiCatProcess, 0u, (int32_t)status, &caller,
                             aux, &tlv);
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtQueueApcThreadEx(_In_ HANDLE thread_handle,
                                             _In_opt_ HANDLE reserve_handle, _In_ PVOID apc_routine,
                                             _In_opt_ PVOID apc_arg1, _In_opt_ PVOID apc_arg2,
                                             _In_opt_ PVOID apc_arg3) {
  SvNtQueueApcThreadExFn orig = (SvNtQueueApcThreadExFn)g_orig_nt_queue_apc_ex;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(thread_handle, reserve_handle, apc_routine, apc_arg1, apc_arg2, apc_arg3);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  uint32_t pid = 0u;
  uint32_t tid = 0u;
  SvHookQueryPidTidFromThreadHandle(thread_handle, &pid, &tid);
  const NTSTATUS status =
      orig(thread_handle, reserve_handle, apc_routine, apc_arg1, apc_arg2, apc_arg3);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  const uint64_t aux = ((uint64_t)pid << 32) | (uint64_t)tid;
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddHandlePid(&tlv, 0u, thread_handle, pid);
  (void)SvTlvAddU32(&tlv, 1u, tid);
  (void)SvTlvAddPtr(&tlv, 2u, apc_routine);
  (void)SvTlvAddPtr(&tlv, 3u, reserve_handle);
  (void)SvTlvAddPtr(&tlv, 4u, apc_arg1);
  SvHookPublishTlvWithCaller(kSvApiNtQueueApcThreadEx, kSvApiCatProcess, 0u, (int32_t)status,
                             &caller, aux, &tlv);
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtResumeThread(_In_opt_ HANDLE thread_handle,
                                         _Out_opt_ PULONG previous_suspend_count) {
  SvNtResumeThreadFn orig = (SvNtResumeThreadFn)g_orig_nt_resume_thread;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(thread_handle, previous_suspend_count);
    return passthrough_status;
  }

  const void* ret_addr = _ReturnAddress();
  uint32_t target_pid = 0u;
  uint32_t target_tid = 0u;
  SvHookQueryPidTidFromThreadHandle(thread_handle, &target_pid, &target_tid);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);

  // Fire hollowing/ghosting snapshot BEFORE orig() so we never race the newly resumed thread.
  uint32_t hollow_reasons = kSvHollowReasonNone;
  RequestHollowOrGhostResumeSnapshot(thread_handle, target_pid, &caller, &hollow_reasons);

  const NTSTATUS status = orig(thread_handle, previous_suspend_count);

  const uint64_t aux = ((uint64_t)target_pid << 32) | (uint64_t)target_tid;
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddHandlePid(&tlv, 0u, thread_handle, target_pid);
  (void)SvTlvAddU32(&tlv, 1u, target_tid);
  if (previous_suspend_count != NULL) {
    uint32_t prev_cnt = 0u;
    if (SvSafeReadU32(previous_suspend_count, &prev_cnt)) {
      (void)SvTlvAddU32(&tlv, 2u, prev_cnt);
    }
  }
  SvHookPublishTlvWithCaller(kSvApiNtResumeThread, kSvApiCatProcess, 0u, (int32_t)status, &caller,
                             aux, &tlv);

  if (NT_SUCCESS(status) && hollow_reasons != kSvHollowReasonNone) {
    PublishHollowSignal(hollow_reasons, &caller, aux);
  }

  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtCreateThreadEx(_Out_ PHANDLE thread_handle,
                                           _In_ ACCESS_MASK desired_access,
                                           _In_opt_ POBJECT_ATTRIBUTES object_attributes,
                                           _In_ HANDLE process_handle, _In_ PVOID start_routine,
                                           _In_opt_ PVOID argument, _In_ ULONG create_flags,
                                           _In_ SIZE_T zero_bits, _In_ SIZE_T stack_size,
                                           _In_ SIZE_T max_stack_size,
                                           _In_opt_ PVOID attribute_list) {
  SvNtCreateThreadExFn orig = (SvNtCreateThreadExFn)g_orig_nt_create_thread_ex;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(thread_handle, desired_access, object_attributes, process_handle, start_routine,
             argument, create_flags, zero_bits, stack_size, max_stack_size, attribute_list);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process_handle);
  const uint32_t cur_pid = SvGetCurrentProcessId();
  const bool creates_suspended = (create_flags & 0x1u) != 0u;

  // Before starting an unsuspended remote initial thread on a Ghosted/Hollowed target, capture
  // its live PE image and check its backing file synchronously (Fail-Open <= 150 ms).
  if (!creates_suspended && target_pid != 0u && target_pid != cur_pid) {
    if (IsGhostSuspectPid(target_pid)) {
      (void)SvRingRequestMemorySnapshot(target_pid, 0u, 0u, (uint32_t)kSvMemReasonGhostingImage,
                                        kSvSnapFlagCheckBackingFile | kSvSnapFlagSyncWait, 0u,
                                        150u);
    } else {
      uint32_t reason_mask = 0u;
      uint64_t set_pc_rip = 0u;
      uint64_t set_pc_rcx = 0u;
      if (QueryHollowSuspect(target_pid, &reason_mask, &set_pc_rip, &set_pc_rcx)) {
        const bool high_conf = (reason_mask & kSvHollowHighConfidenceMask) != 0u;
        uint32_t snap_flags = kSvSnapFlagCheckBackingFile | kSvSnapFlagSyncWait;
        uint64_t base_slot = 0u;
        uint64_t aux_slot = 0u;
        if (!high_conf) {
          snap_flags |= kSvSnapFlagLowConfidenceCheck;
        }
        if ((reason_mask & kSvHollowReasonRemoteSetContext) != 0u) {
          if (set_pc_rip != 0u) {
            snap_flags |= kSvSnapFlagAuxIsSetPc;
            aux_slot = set_pc_rip;
          }
          if (set_pc_rcx != 0u) {
            snap_flags |= kSvSnapFlagBaseIsSetRcx;
            base_slot = set_pc_rcx;
          }
        }
        (void)SvRingRequestMemorySnapshot(target_pid, base_slot, 0u,
                                          (uint32_t)kSvMemReasonHollowResumeDiff, snap_flags,
                                          aux_slot, 150u);
      }
    }
  }

  const NTSTATUS status =
      orig(thread_handle, desired_access, object_attributes, process_handle, start_routine,
           argument, create_flags, zero_bits, stack_size, max_stack_size, attribute_list);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if ((target_pid != 0u && target_pid != cur_pid) || caller.trust_tier >= kSvCallerTrustApp) {
    const uint64_t aux = ((uint64_t)target_pid << 32) | (uint64_t)create_flags;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddHandlePid(&tlv, 0u, process_handle, target_pid);
    (void)SvTlvAddPtr(&tlv, 1u, start_routine);
    (void)SvTlvAddPtr(&tlv, 2u, argument);
    (void)SvTlvAddU32(&tlv, 3u, (uint32_t)create_flags);
    (void)SvTlvAddU32(&tlv, 4u, (uint32_t)desired_access);
    SvHookPublishTlvWithCaller(kSvApiNtCreateThreadEx, kSvApiCatProcess, 0u, (int32_t)status,
                               &caller, aux, &tlv);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtSuspendThread(_In_ HANDLE thread_handle,
                                          _Out_opt_ PULONG previous_suspend_count) {
  SvNtSuspendThreadFn orig = (SvNtSuspendThreadFn)g_orig_nt_suspend_thread;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(thread_handle, previous_suspend_count);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  uint32_t pid = 0u;
  uint32_t tid = 0u;
  SvHookQueryPidTidFromThreadHandle(thread_handle, &pid, &tid);
  const NTSTATUS status = orig(thread_handle, previous_suspend_count);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if (caller.trust_tier >= kSvCallerTrustApp || (pid != 0u && pid != SvGetCurrentProcessId())) {
    const uint64_t aux = ((uint64_t)pid << 32) | (uint64_t)tid;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddHandlePid(&tlv, 0u, thread_handle, pid);
    (void)SvTlvAddU32(&tlv, 1u, tid);
    if (previous_suspend_count != NULL) {
      uint32_t prev_cnt = 0u;
      if (SvSafeReadU32(previous_suspend_count, &prev_cnt)) {
        (void)SvTlvAddU32(&tlv, 2u, prev_cnt);
      }
    }
    SvHookPublishTlvWithCaller(kSvApiNtSuspendThread, kSvApiCatProcess, 0u, (int32_t)status,
                               &caller, aux, &tlv);
  }
  SvReentrancyLeave(slot);
  return status;
}

// A process with strict handle checks gets an exception instead of a status when a value that is no
// handle is queried. NtDuplicateObject itself never does that for its source handle, so the
// exception must not end the program.
static LONG BadHandleSehFilter(_In_ DWORD code) {
  return (code == EXCEPTION_INVALID_HANDLE) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH;
}

// True when `handle` is for a process or a thread. `*out_pid` is that process, or the one that the
// thread belongs to, and 0 when the handle does not allow asking for it.
__declspec(noinline) static bool QueryProcessBehindHandle(_In_ HANDLE handle,
                                                          _Out_ uint32_t* out_pid) {
  *out_pid = 0u;
  NTSTATUS status = STATUS_INVALID_HANDLE;
  __try {
    // The type of the object is checked before the rights of the handle.
    PROCESS_BASIC_INFORMATION process = {0};
    status = NtQueryInformationProcess(handle, (PROCESSINFOCLASS)kSvProcessBasicInformationClass,
                                       &process, (ULONG)sizeof(process), NULL);
    if (NT_SUCCESS(status)) {
      *out_pid = (uint32_t)process.UniqueProcessId;
    } else if (status == STATUS_OBJECT_TYPE_MISMATCH) {
      SvThreadBasicInformation thread = {0};
      status = NtQueryInformationThread(handle, (THREADINFOCLASS)kSvThreadBasicInformationClass,
                                        &thread, (ULONG)sizeof(thread), NULL);
      if (NT_SUCCESS(status)) {
        *out_pid = (uint32_t)(uintptr_t)thread.client_id.UniqueProcess;
      }
    }
  } __except (BadHandleSehFilter(GetExceptionCode())) {
    status = STATUS_INVALID_HANDLE;
  }
  return NT_SUCCESS(status) || status == STATUS_ACCESS_DENIED;
}

// What a copy of a handle of this process, into any process, adds to the rights of that handle.
typedef struct SvRaisedRights {
  // The handle has no rights at all. The kernel lets a copy have some for every object without a
  // security descriptor of its own (unnamed ports, timers, jobs, worker factories, sections), so
  // this turns a zero-access copy of another process's handle into a working one.
  bool from_none;
  // The handle is for a process or a thread and lacks a right that is asked for. The kernel then
  // checks the target again, so this turns a handle that allows little into full control.
  bool over_process;
  uint32_t target_pid;  // Process behind that handle, 0 when unknown
} SvRaisedRights;

// Ask before the call: it can close the handle, and so can another thread as soon as it returns. A
// copy that asks for nothing new costs one query, and one that keeps the rights costs none.
__declspec(noinline) static void QueryRaisedRights(_In_ HANDLE src_process, _In_ HANDLE src_handle,
                                                   _In_opt_ HANDLE dst_process,
                                                   _In_ ACCESS_MASK desired_access,
                                                   _In_ ULONG options,
                                                   _Out_ SvRaisedRights* raised) {
  memset(raised, 0, sizeof(*raised));
  // The pseudo-handles have all rights, and are for this process.
  if (desired_access == 0u || (options & DUPLICATE_SAME_ACCESS) != 0u || dst_process == NULL ||
      src_handle == SV_NT_CURRENT_PROCESS || src_handle == SV_NT_CURRENT_THREAD) {
    return;
  }
  ACCESS_MASK missing = 0u;
  __try {
    PUBLIC_OBJECT_BASIC_INFORMATION info = {0};
    if (IsCurrentProcessHandle(src_process) &&
        NT_SUCCESS(
            NtQueryObject(src_handle, ObjectBasicInformation, &info, (ULONG)sizeof(info), NULL))) {
      raised->from_none = info.GrantedAccess == 0u;
      // Generic rights and MAXIMUM_ALLOWED are never among the granted ones, so they count as more.
      missing = desired_access & ~info.GrantedAccess;
    }
  } __except (BadHandleSehFilter(GetExceptionCode())) {
    missing = 0u;
  }
  if (missing != 0u) {
    raised->over_process = QueryProcessBehindHandle(src_handle, &raised->target_pid);
  }
}

// True when `process_handle`, whose process ID was queried as `pid`, is this process. A handle that
// allows nothing but copying does not tell its ID (0), so that one is compared instead, which costs
// a system call. If that fails too, the answer is no, so that the copy is tracked.
static bool IsOwnProcess(_In_opt_ HANDLE process_handle, _In_ uint32_t pid) {
  return (pid != 0u) ? pid == SvGetCurrentProcessId() : IsCurrentProcessHandle(process_handle);
}

// Remembers a handle to another process's object that `call` gave to this process, for the
// PoolParty checks. A copy without rights is not remembered: every API they cover refuses it, and
// by the time its value works again it names an unrelated local handle. The handle to remember is
// the one it is raised to.
static void TrackCopiedHandle(_In_ const SvDupObjectCall* call, _In_opt_ const HANDLE* dst_handle) {
  const bool closes_source = (call->options & DUPLICATE_CLOSE_SOURCE) != 0u;
  const bool copies_rights =
      call->desired_access != 0u || (call->options & DUPLICATE_SAME_ACCESS) != 0u;
  if (!copies_rights && !closes_source) {
    return;
  }
  const bool from_self = call->raises_access || IsOwnProcess(call->src_process, call->src_pid);
  if (from_self && !call->raises_access && SvAtomicLoadU32(&g_remote_dup_cursor) == 0u) {
    return;  // Nothing is tracked, so there is nothing to follow.
  }
  HANDLE copy = NULL;
  if (NT_SUCCESS(call->status) && dst_handle != NULL &&
      IsOwnProcess(call->dst_process, call->dst_pid)) {
    (void)SvSafeReadPtr(dst_handle, &copy);
  }

  if (from_self) {
    if (call->raises_access) {
      RecordRemoteDupHandle(copy, QueryPoolPartyObjectTypeTag(copy));
    } else if (copies_rights && copy != NULL) {
      FollowOwnHandleCopy(call->src_handle, copy, closes_source);
    }
    return;
  }
  const SvPoolPartyObjectType object_type = QueryPoolPartyObjectTypeTag(copy);
  if (copies_rights) {
    RecordRemoteDupHandle(copy, object_type);
  }
  // The kernel can close the source even when the copy fails.
  if (closes_source && (copy == NULL || object_type != kSvPoolPartyObjNone)) {
    SvAtomicStoreU32(&g_remote_source_closed, 1u);
  }
}

static NTSTATUS NTAPI HookNtDuplicateObject(_In_ HANDLE src_process, _In_ HANDLE src_handle,
                                            _In_opt_ HANDLE dst_process,
                                            _Out_opt_ PHANDLE dst_handle,
                                            _In_ ACCESS_MASK desired_access,
                                            _In_ ULONG handle_attributes, _In_ ULONG options) {
  SvNtDuplicateObjectFn orig = (SvNtDuplicateObjectFn)g_orig_nt_duplicate_object;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(src_process, src_handle, dst_process, dst_handle,
                                                desired_access, handle_attributes, options);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  SvRaisedRights raised;
  QueryRaisedRights(src_process, src_handle, dst_process, desired_access, options, &raised);
  const NTSTATUS status = orig(src_process, src_handle, dst_process, dst_handle, desired_access,
                               handle_attributes, options);

  const bool cross_proc = (src_process != SV_NT_CURRENT_PROCESS) ||
                          (dst_process != NULL && dst_process != SV_NT_CURRENT_PROCESS);
  SvDupObjectCall call = {0};
  call.src_process = src_process;
  call.src_handle = src_handle;
  call.dst_process = dst_process;
  // Neither query makes a system call for the pseudo-handle of this process.
  call.src_pid = SvHookQueryPidFromProcessHandle(src_process);
  call.dst_pid = (dst_process != NULL) ? SvHookQueryPidFromProcessHandle(dst_process) : 0u;
  call.desired_access = (uint32_t)desired_access;
  call.handle_attributes = (uint32_t)handle_attributes;
  call.options = (uint32_t)options;
  call.status = (int32_t)status;
  if (NT_SUCCESS(status)) {
    call.raises_access = raised.from_none;
    call.raises_process_rights = raised.over_process;
    call.target_pid = raised.target_pid;
    HANDLE copy = NULL;
    if (raised.over_process && raised.target_pid == 0u && IsOwnProcess(dst_process, call.dst_pid) &&
        SvSafeReadPtr(dst_handle, &copy)) {
      // The copy may allow what its source did not: asking which process this is.
      (void)QueryProcessBehindHandle(copy, &call.target_pid);
    }
  }
  TrackCopiedHandle(&call, dst_handle);
  // More rights over this process itself give it nothing.
  if (cross_proc || call.raises_access ||
      (call.raises_process_rights && call.target_pid != SvGetCurrentProcessId())) {
    SvClassifyCallerAddress(ret_addr, &call.caller);
    SvDupMergeReport(&call);
  }
  SvReentrancyLeave(slot);
  return status;
}

static bool IsHighValuePrivilegeLuid(_In_ uint32_t luid_low) {
  return luid_low == 20u || luid_low == 7u || luid_low == 10u || luid_low == 17u ||
         luid_low == 18u || luid_low == 9u || luid_low == 29u || luid_low == 3u;
}

typedef struct SvPrivilegeRequest {
  uint32_t count;
  uint32_t first_luid;  // First enabled high-value privilege, else first enabled one, else entry 0
  uint32_t first_attrs;
  uint32_t enabled_mask;  // Bit n: privilege n is being enabled. Privileges above 31 have no bit.
  bool mask_known;
} SvPrivilegeRequest;

// Reads what an NtAdjustPrivilegesToken call asks for. `mask_known` is set only when every entry
// was read, so a mask that is reported never hides a privilege. The caller can still change its
// buffer between this read and the kernel's own.
__declspec(noinline) static void ReadPrivilegeRequest(_In_opt_ const TOKEN_PRIVILEGES* new_state,
                                                      _In_ bool disable_all,
                                                      _Out_ SvPrivilegeRequest* request) {
  memset(request, 0, sizeof(*request));
  request->mask_known = disable_all;  // The kernel ignores the list then and enables nothing.
  TOKEN_PRIVILEGES head = {0};
  if (new_state == NULL || !SvSafeCopyBytes(&head, new_state, sizeof(head))) {
    return;
  }
  request->count = head.PrivilegeCount;
  if (head.PrivilegeCount == 0u) {
    request->mask_known = true;
    return;
  }
  request->first_luid = head.Privileges[0].Luid.LowPart;
  request->first_attrs = head.Privileges[0].Attributes;
  if (disable_all) {
    return;
  }

  const uint32_t limit =
      (request->count < kSvMaxPrivilegeEntries) ? request->count : kSvMaxPrivilegeEntries;
  bool have_enabled = false;
  bool have_high_value = false;
  for (uint32_t i = 0u; i < limit; ++i) {
    LUID_AND_ATTRIBUTES entry = {0};
    if (!SvSafeCopyBytes(&entry, &new_state->Privileges[i], sizeof(entry))) {
      return;
    }
    if ((entry.Attributes & (uint32_t)SE_PRIVILEGE_ENABLED) == 0u) {
      continue;
    }
    if (entry.Luid.HighPart == 0 && entry.Luid.LowPart < 32u) {
      request->enabled_mask |= 1u << entry.Luid.LowPart;
    }
    const bool is_high_value = IsHighValuePrivilegeLuid(entry.Luid.LowPart);
    if (!have_enabled || (is_high_value && !have_high_value)) {
      request->first_luid = entry.Luid.LowPart;
      request->first_attrs = entry.Attributes;
    }
    have_enabled = true;
    have_high_value = have_high_value || is_high_value;
  }
  request->mask_known = (limit == request->count);
}

static NTSTATUS NTAPI HookNtAdjustPrivilegesToken(_In_ HANDLE token_handle,
                                                  _In_ BOOLEAN disable_all,
                                                  _In_opt_ PTOKEN_PRIVILEGES new_state,
                                                  _In_ ULONG buffer_length,
                                                  _Out_opt_ PTOKEN_PRIVILEGES prev_state,
                                                  _Out_opt_ PULONG return_length) {
  SvNtAdjustPrivilegesTokenFn orig = (SvNtAdjustPrivilegesTokenFn)g_orig_nt_adjust_privileges;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(token_handle, disable_all, new_state, buffer_length, prev_state, return_length);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  SvPrivilegeRequest request;
  ReadPrivilegeRequest(new_state, disable_all != FALSE, &request);
  const NTSTATUS status =
      orig(token_handle, disable_all, new_state, buffer_length, prev_state, return_length);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  const uint64_t aux = ((uint64_t)request.count << 32) | (uint64_t)request.first_luid;
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddPtr(&tlv, 0u, token_handle);
  (void)SvTlvAddU32(&tlv, 1u, disable_all ? 1u : 0u);
  (void)SvTlvAddU32(&tlv, 2u, request.count);
  (void)SvTlvAddU32(&tlv, 3u, request.first_luid);
  (void)SvTlvAddU32(&tlv, 4u, request.first_attrs);
  if (request.mask_known) {
    (void)SvTlvAddU32(&tlv, 5u, request.enabled_mask);
  }
  SvHookPublishTlvWithCaller(kSvApiNtAdjustPrivilegesToken, kSvApiCatProcess, 0u, (int32_t)status,
                             &caller, aux, &tlv);
  SvReentrancyLeave(slot);
  return status;
}

// ---------------------------------------------------------------------------
// Threadpool Injection Hooks: TpAllocWork, TpPostWork, TpAllocTimer, TpAllocWait
// ---------------------------------------------------------------------------

static NTSTATUS NTAPI HookTpAllocWork(_Out_ PVOID* work_return, _In_ PVOID callback,
                                      _Inout_opt_ PVOID context, _In_opt_ PVOID environ) {
  SvTpAllocWorkFn orig = (SvTpAllocWorkFn)g_orig_tp_alloc_work;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(work_return, callback, context, environ);
  }
  const void* ret_addr = _ReturnAddress();
  SvReentrancyLeave(slot);

  const NTSTATUS status = orig(work_return, callback, context, environ);

  if (SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddPtr(&tlv, 0u, callback);
      (void)SvTlvAddPtr(&tlv, 1u, context);
      SvHookPublishTlvWithCaller(kSvApiTpAllocWork, kSvApiCatProcess, 0u, (int32_t)status, &caller,
                                 (uint64_t)(uintptr_t)callback, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return status;
}

static VOID NTAPI HookTpPostWork(_Inout_ PVOID work) {
  SvTpPostWorkFn orig = (SvTpPostWorkFn)g_orig_tp_post_work;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    orig(work);
    return;
  }
  const void* ret_addr = _ReturnAddress();
  SvReentrancyLeave(slot);

  orig(work);

  if (SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddPtr(&tlv, 0u, work);
      SvHookPublishTlvWithCaller(kSvApiTpPostWork, kSvApiCatProcess, 0u, 0, &caller,
                                 (uint64_t)(uintptr_t)work, &tlv);
    }
    SvReentrancyLeave(slot);
  }
}

static NTSTATUS NTAPI HookTpAllocTimer(_Out_ PVOID* timer_return, _In_ PVOID callback,
                                       _Inout_opt_ PVOID context, _In_opt_ PVOID environ) {
  SvTpAllocTimerFn orig = (SvTpAllocTimerFn)g_orig_tp_alloc_timer;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(timer_return, callback, context, environ);
  }
  const void* ret_addr = _ReturnAddress();
  SvReentrancyLeave(slot);

  const NTSTATUS status = orig(timer_return, callback, context, environ);

  if (SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddPtr(&tlv, 0u, callback);
      (void)SvTlvAddPtr(&tlv, 1u, context);
      SvHookPublishTlvWithCaller(kSvApiTpAllocTimer, kSvApiCatProcess, 0u, (int32_t)status, &caller,
                                 (uint64_t)(uintptr_t)callback, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return status;
}

static NTSTATUS NTAPI HookTpAllocWait(_Out_ PVOID* wait_return, _In_ PVOID callback,
                                      _Inout_opt_ PVOID context, _In_opt_ PVOID environ) {
  SvTpAllocWaitFn orig = (SvTpAllocWaitFn)g_orig_tp_alloc_wait;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(wait_return, callback, context, environ);
  }
  const void* ret_addr = _ReturnAddress();
  SvReentrancyLeave(slot);

  const NTSTATUS status = orig(wait_return, callback, context, environ);

  if (SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddPtr(&tlv, 0u, callback);
      (void)SvTlvAddPtr(&tlv, 1u, context);
      SvHookPublishTlvWithCaller(kSvApiTpAllocWait, kSvApiCatProcess, 0u, (int32_t)status, &caller,
                                 (uint64_t)(uintptr_t)callback, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return status;
}

// ---------------------------------------------------------------------------
// kernelbase / kernel32 Process & Memory Wrappers (Release Guard Around Orig!)
// ---------------------------------------------------------------------------

// Logging-only — B2 contract forbids double-injecting here (NtCreateUserProcess owns handoff).
static BOOL WINAPI HookCreateProcessInternalW(
    _In_opt_ HANDLE token, _In_opt_ LPCWSTR app_name, _Inout_opt_ LPWSTR cmd_line,
    _In_opt_ LPSECURITY_ATTRIBUTES proc_attrs, _In_opt_ LPSECURITY_ATTRIBUTES thread_attrs,
    _In_ BOOL inherit_handles, _In_ DWORD creation_flags, _In_opt_ LPVOID env,
    _In_opt_ LPCWSTR current_dir, _In_ LPSTARTUPINFOW startup_info,
    _Out_ LPPROCESS_INFORMATION proc_info, _In_opt_ PHANDLE new_token) {
  SvCreateProcessInternalWFn orig = (SvCreateProcessInternalWFn)g_orig_create_process_internal_w;
  const void* ret_addr = _ReturnAddress();

  char app_utf8[192] = {0};
  char cmd_utf8[256] = {0};
  uint16_t app_len = 0u;
  uint16_t cmd_len = 0u;
  uint16_t flags = 0u;

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    app_len = SvHookReadWideToUtf8((const uint16_t*)app_name, app_utf8, sizeof(app_utf8), &flags);
    cmd_len = SvHookReadWideToUtf8((const uint16_t*)cmd_line, cmd_utf8, sizeof(cmd_utf8), &flags);
    SvReentrancyLeave(slot);
  }

  // Call original WITHOUT holding reentrancy so ntdll!NtCreateUserProcess performs B2 handoff!
  // Track this thread's active CreateProcessInternalW child PID under SEH __try/__finally so
  // caller access violations or VEH unwinds never leak or arm stale per-TID suppression slots.
  uint32_t prev_cp_child_pid = 0u;
  const uint32_t cp_slot = CreateProcSlotEnter(SvGetCurrentThreadId(), &prev_cp_child_pid);
  BOOL ok = FALSE;
  __try {
    ok = orig(token, app_name, cmd_line, proc_attrs, thread_attrs, inherit_handles,
              creation_flags, env, current_dir, startup_info, proc_info, new_token);
  } __finally {
    CreateProcSlotLeave(cp_slot, prev_cp_child_pid);
  }

  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    uint32_t child_pid = 0u;
    if (ok && proc_info != NULL) {
      PROCESS_INFORMATION pi = {0};
      if (SvSafeCopyBytes(&pi, proc_info, sizeof(pi))) {
        child_pid = pi.dwProcessId;
      }
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const uint64_t aux = ((uint64_t)child_pid << 32) | (uint64_t)creation_flags;
    SvHookPublishWithCaller(kSvApiCreateProcessInternalW, kSvApiCatProcess, flags, ok ? 1 : 0,
                            &caller, aux, app_utf8, app_len, cmd_utf8, cmd_len, NULL, 0u);
    SvReentrancyLeave(slot);
  }

  return ok;
}

static BOOL WINAPI HookWriteProcessMemory(_In_ HANDLE process, _In_ LPVOID base_address,
                                          _In_ LPCVOID buffer, _In_ SIZE_T size,
                                          _Out_opt_ SIZE_T* written) {
  SvWriteProcessMemoryFn orig = (SvWriteProcessMemoryFn)g_orig_write_process_memory;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(process, base_address, buffer, size, written);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const uint64_t aux = ((uint64_t)target_pid << 32) | (uint64_t)(size & 0xFFFFFFFFu);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddHandlePid(&tlv, 0u, process, target_pid);
    (void)SvTlvAddPtr(&tlv, 1u, base_address);
    (void)SvTlvAddU64(&tlv, 2u, (uint64_t)size);
    SvHookPublishTlvWithCaller(kSvApiWriteProcessMemory, kSvApiCatMemory, 0u, ok ? 1 : 0, &caller,
                               aux, &tlv);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static LPVOID WINAPI HookVirtualAllocEx(_In_ HANDLE process, _In_opt_ LPVOID address,
                                        _In_ SIZE_T size, _In_ DWORD alloc_type,
                                        _In_ DWORD protect) {
  SvVirtualAllocExFn orig = (SvVirtualAllocExFn)g_orig_virtual_alloc_ex;
  const void* ret_addr = _ReturnAddress();
  LPVOID res = orig(process, address, size, alloc_type, protect);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process);
    if (target_pid != SvGetCurrentProcessId() || IsExecProtection(protect)) {
      SvCallerInfo caller = {0};
      SvClassifyCallerAddress(ret_addr, &caller);
      const uint64_t aux = ((uint64_t)target_pid << 32) | (uint64_t)protect;
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddHandlePid(&tlv, 0u, process, target_pid);
      (void)SvTlvAddPtr(&tlv, 1u, (res != NULL) ? res : address);
      (void)SvTlvAddU64(&tlv, 2u, (uint64_t)size);
      (void)SvTlvAddU32(&tlv, 3u, (uint32_t)alloc_type);
      (void)SvTlvAddU32(&tlv, 4u, (uint32_t)protect);
      SvHookPublishTlvWithCaller(kSvApiVirtualAllocEx, kSvApiCatMemory, 0u, (res != NULL) ? 1 : 0,
                                 &caller, aux, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return res;
}

static HANDLE WINAPI HookCreateRemoteThread(_In_ HANDLE process,
                                            _In_opt_ LPSECURITY_ATTRIBUTES thread_attrs,
                                            _In_ SIZE_T stack_size,
                                            _In_ LPTHREAD_START_ROUTINE start_addr,
                                            _In_opt_ LPVOID parameter, _In_ DWORD creation_flags,
                                            _Out_opt_ LPDWORD thread_id) {
  SvCreateRemoteThreadFn orig = (SvCreateRemoteThreadFn)g_orig_create_remote_thread;
  const void* ret_addr = _ReturnAddress();
  HANDLE h =
      orig(process, thread_attrs, stack_size, start_addr, parameter, creation_flags, thread_id);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const uint64_t aux = ((uint64_t)target_pid << 32) | (uint64_t)creation_flags;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddHandlePid(&tlv, 0u, process, target_pid);
    (void)SvTlvAddPtr(&tlv, 1u, (const void*)start_addr);
    (void)SvTlvAddPtr(&tlv, 2u, parameter);
    (void)SvTlvAddU32(&tlv, 3u, (uint32_t)creation_flags);
    SvHookPublishTlvWithCaller(kSvApiCreateRemoteThread, kSvApiCatProcess, 0u, (h != NULL) ? 1 : 0,
                               &caller, aux, &tlv);
    SvReentrancyLeave(slot);
  }
  return h;
}

static HANDLE WINAPI HookCreateRemoteThreadEx(
    _In_ HANDLE process, _In_opt_ LPSECURITY_ATTRIBUTES thread_attrs, _In_ SIZE_T stack_size,
    _In_ LPTHREAD_START_ROUTINE start_addr, _In_opt_ LPVOID parameter, _In_ DWORD creation_flags,
    _In_opt_ LPPROC_THREAD_ATTRIBUTE_LIST attr_list, _Out_opt_ LPDWORD thread_id) {
  SvCreateRemoteThreadExFn orig = (SvCreateRemoteThreadExFn)g_orig_create_remote_thread_ex;
  const void* ret_addr = _ReturnAddress();
  HANDLE h = orig(process, thread_attrs, stack_size, start_addr, parameter, creation_flags,
                  attr_list, thread_id);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const uint64_t aux = ((uint64_t)target_pid << 32) | (uint64_t)creation_flags;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddHandlePid(&tlv, 0u, process, target_pid);
    (void)SvTlvAddPtr(&tlv, 1u, (const void*)start_addr);
    (void)SvTlvAddPtr(&tlv, 2u, parameter);
    (void)SvTlvAddU32(&tlv, 3u, (uint32_t)creation_flags);
    SvHookPublishTlvWithCaller(kSvApiCreateRemoteThreadEx, kSvApiCatProcess, 0u,
                               (h != NULL) ? 1 : 0, &caller, aux, &tlv);
    SvReentrancyLeave(slot);
  }
  return h;
}

static HANDLE WINAPI HookCreateToolhelp32Snapshot(_In_ DWORD flags, _In_ DWORD pid) {
  SvCreateToolhelp32SnapshotFn orig = (SvCreateToolhelp32SnapshotFn)g_orig_create_toolhelp32;
  const void* ret_addr = _ReturnAddress();
  HANDLE h = orig(flags, pid);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const uint64_t aux = ((uint64_t)flags << 32) | (uint64_t)pid;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddU32(&tlv, 0u, (uint32_t)flags);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)pid);
    SvHookPublishTlvWithCaller(kSvApiCreateToolhelp32Snapshot, kSvApiCatProcess, 0u,
                               (h != INVALID_HANDLE_VALUE) ? 1 : 0, &caller, aux, &tlv);
    SvReentrancyLeave(slot);
  }
  return h;
}

static BOOL WINAPI HookOpenProcessToken(_In_ HANDLE process_handle, _In_ DWORD desired_access,
                                        _Out_ PHANDLE token_handle) {
  SvOpenProcessTokenFn orig = (SvOpenProcessTokenFn)g_orig_open_process_token;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(process_handle, desired_access, token_handle);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process_handle);
      const uint64_t aux = ((uint64_t)target_pid << 32) | (uint64_t)desired_access;
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddHandlePid(&tlv, 0u, process_handle, target_pid);
      (void)SvTlvAddU32(&tlv, 1u, (uint32_t)desired_access);
      SvHookPublishTlvWithCaller(kSvApiOpenProcessToken, kSvApiCatProcess, 0u, ok ? 1 : 0, &caller,
                                 aux, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookLookupPrivilegeValueW(_In_opt_ LPCWSTR system_name, _In_ LPCWSTR name,
                                             _Out_ PLUID luid) {
  SvLookupPrivilegeValueWFn orig = (SvLookupPrivilegeValueWFn)g_orig_lookup_privilege_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(system_name, name, luid);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char priv_utf8[96] = {0};
    uint16_t flags = 0u;
    const uint16_t priv_len =
        SvHookReadWideToUtf8((const uint16_t*)name, priv_utf8, sizeof(priv_utf8), &flags);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp || priv_len > 0u) {
      SvHookPublishWithCaller(kSvApiLookupPrivilegeValueW, kSvApiCatProcess, flags, ok ? 1 : 0,
                              &caller, 0u, priv_utf8, priv_len, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

// ---------------------------------------------------------------------------
// PoolParty V1-V8 Thread Pool & IPC Injection Hooks (18 APIs)
// ---------------------------------------------------------------------------

static NTSTATUS NTAPI HookNtQueryInformationWorkerFactory(_In_ HANDLE worker_factory,
                                                          _In_ ULONG info_class, _Out_ PVOID info,
                                                          _In_ ULONG length,
                                                          _Out_opt_ PULONG ret_len) {
  SvNtQueryInfoWorkerFactoryFn orig =
      (SvNtQueryInfoWorkerFactoryFn)g_orig_nt_query_info_worker_factory;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(worker_factory, info_class, info, length, ret_len);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  const bool remote_dup = IsRemoteDupHandleOfType(worker_factory, kSvPoolPartyObjWorkerFactory);
  volatile NTSTATUS status = orig(worker_factory, info_class, info, length, ret_len);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  const bool suspicious = remote_dup || caller.trust_tier == kSvCallerTrustUnbackedExec;
  if (suspicious || caller.trust_tier >= kSvCallerTrustApp) {
    const uint64_t aux = ((uint64_t)info_class << 32) | (uint64_t)length;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, worker_factory);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)info_class);
    (void)SvTlvAddU32(&tlv, 2u, (uint32_t)length);
    SvHookPublishTlvWithCaller(kSvApiNtQueryInformationWorkerFactory, kSvApiCatProcess, 0u,
                               (int32_t)status, &caller, aux, &tlv);
    if (suspicious) {
      (void)SvRingPublishSecuritySignal(kSvSignalPoolPartyInjection, kSvSeverityCritical, 95u,
                                        caller.trust_tier, caller.caller_rva, aux, NULL, 0u);
    }
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtSetInformationWorkerFactory(_In_ HANDLE worker_factory,
                                                        _In_ ULONG info_class, _In_ PVOID info,
                                                        _In_ ULONG length) {
  SvNtSetInfoWorkerFactoryFn orig = (SvNtSetInfoWorkerFactoryFn)g_orig_nt_set_info_worker_factory;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(worker_factory, info_class, info, length);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  const bool remote_dup = IsRemoteDupHandleOfType(worker_factory, kSvPoolPartyObjWorkerFactory);
  volatile NTSTATUS status = orig(worker_factory, info_class, info, length);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  const bool suspicious = remote_dup || caller.trust_tier == kSvCallerTrustUnbackedExec;
  if (suspicious || caller.trust_tier >= kSvCallerTrustApp) {
    const uint64_t aux = ((uint64_t)info_class << 32) | (uint64_t)length;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, worker_factory);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)info_class);
    (void)SvTlvAddU32(&tlv, 2u, (uint32_t)length);
    SvHookPublishTlvWithCaller(kSvApiNtSetInformationWorkerFactory, kSvApiCatProcess, 0u,
                               (int32_t)status, &caller, aux, &tlv);
    if (suspicious) {
      (void)SvRingPublishSecuritySignal(kSvSignalPoolPartyInjection, kSvSeverityCritical, 95u,
                                        caller.trust_tier, caller.caller_rva, aux, NULL, 0u);
    }
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtSetIoCompletion(_In_ HANDLE io_completion, _In_opt_ PVOID key_ctx,
                                            _In_opt_ PVOID apc_ctx, _In_ NTSTATUS io_status,
                                            _In_ ULONG_PTR io_status_info) {
  SvNtSetIoCompletionFn orig = (SvNtSetIoCompletionFn)g_orig_nt_set_io_completion;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(io_completion, key_ctx, apc_ctx, io_status, io_status_info);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  const bool remote_dup = IsRemoteDupHandleOfType(io_completion, kSvPoolPartyObjIoCompletion);
  volatile NTSTATUS status = orig(io_completion, key_ctx, apc_ctx, io_status, io_status_info);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  const bool suspicious = remote_dup || caller.trust_tier == kSvCallerTrustUnbackedExec;
  if (suspicious || caller.trust_tier >= kSvCallerTrustApp) {
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, io_completion);
    (void)SvTlvAddPtr(&tlv, 1u, key_ctx);
    (void)SvTlvAddPtr(&tlv, 2u, apc_ctx);
    SvHookPublishTlvWithCaller(kSvApiNtSetIoCompletion, kSvApiCatProcess, 0u, (int32_t)status,
                               &caller, (uint64_t)(uintptr_t)key_ctx, &tlv);
    if (suspicious) {
      (void)SvRingPublishSecuritySignal(kSvSignalPoolPartyInjection, kSvSeverityCritical, 95u,
                                        caller.trust_tier, caller.caller_rva,
                                        (uint64_t)(uintptr_t)io_completion, NULL, 0u);
    }
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtSetIoCompletionEx(_In_ HANDLE io_completion, _In_ HANDLE reserve_handle,
                                              _In_opt_ PVOID key_ctx, _In_opt_ PVOID apc_ctx,
                                              _In_ NTSTATUS io_status,
                                              _In_ ULONG_PTR io_status_info) {
  SvNtSetIoCompletionExFn orig = (SvNtSetIoCompletionExFn)g_orig_nt_set_io_completion_ex;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(io_completion, reserve_handle, key_ctx, apc_ctx, io_status, io_status_info);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  const bool remote_dup = IsRemoteDupHandleOfType(io_completion, kSvPoolPartyObjIoCompletion);
  volatile NTSTATUS status =
      orig(io_completion, reserve_handle, key_ctx, apc_ctx, io_status, io_status_info);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  const bool suspicious = remote_dup || caller.trust_tier == kSvCallerTrustUnbackedExec;
  if (suspicious || caller.trust_tier >= kSvCallerTrustApp) {
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, io_completion);
    (void)SvTlvAddPtr(&tlv, 1u, reserve_handle);
    (void)SvTlvAddPtr(&tlv, 2u, key_ctx);
    (void)SvTlvAddPtr(&tlv, 3u, apc_ctx);
    SvHookPublishTlvWithCaller(kSvApiNtSetIoCompletionEx, kSvApiCatProcess, 0u, (int32_t)status,
                               &caller, (uint64_t)(uintptr_t)key_ctx, &tlv);
    if (suspicious) {
      (void)SvRingPublishSecuritySignal(kSvSignalPoolPartyInjection, kSvSeverityCritical, 95u,
                                        caller.trust_tier, caller.caller_rva,
                                        (uint64_t)(uintptr_t)io_completion, NULL, 0u);
    }
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI
HookNtCreateWaitCompletionPacket(_Out_ PHANDLE packet_handle, _In_ ACCESS_MASK desired_access,
                                 _In_opt_ POBJECT_ATTRIBUTES object_attributes) {
  SvNtCreateWaitCompletionPacketFn orig =
      (SvNtCreateWaitCompletionPacketFn)g_orig_nt_create_wait_completion_packet;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(packet_handle, desired_access, object_attributes);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  volatile NTSTATUS status = orig(packet_handle, desired_access, object_attributes);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if (caller.trust_tier >= kSvCallerTrustApp) {
    HANDLE out_h = NULL;
    if (NT_SUCCESS(status) && packet_handle != NULL) {
      (void)SvSafeReadPtr(packet_handle, &out_h);
    }
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddU32(&tlv, 0u, (uint32_t)desired_access);
    (void)SvTlvAddPtr(&tlv, 1u, out_h);
    SvHookPublishTlvWithCaller(kSvApiNtCreateWaitCompletionPacket, kSvApiCatProcess, 0u,
                               (int32_t)status, &caller, (uint64_t)desired_access, &tlv);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtAssociateWaitCompletionPacket(
    _In_ HANDLE wait_packet, _In_ HANDLE io_completion, _In_ HANDLE target_object,
    _In_opt_ PVOID key_ctx, _In_opt_ PVOID apc_ctx, _In_ NTSTATUS io_status,
    _In_ ULONG_PTR io_status_info, _Out_opt_ PBOOLEAN already_signaled) {
  SvNtAssociateWaitCompletionPacketFn orig =
      (SvNtAssociateWaitCompletionPacketFn)g_orig_nt_associate_wait_completion_packet;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(wait_packet, io_completion, target_object, key_ctx, apc_ctx, io_status, io_status_info,
             already_signaled);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  const bool remote_dup = IsRemoteDupHandleOfType(io_completion, kSvPoolPartyObjIoCompletion);
  volatile NTSTATUS status = orig(wait_packet, io_completion, target_object, key_ctx, apc_ctx,
                                  io_status, io_status_info, already_signaled);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  const bool suspicious = remote_dup || caller.trust_tier == kSvCallerTrustUnbackedExec;
  if (suspicious || caller.trust_tier >= kSvCallerTrustApp) {
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, wait_packet);
    (void)SvTlvAddPtr(&tlv, 1u, io_completion);
    (void)SvTlvAddPtr(&tlv, 2u, target_object);
    (void)SvTlvAddPtr(&tlv, 3u, key_ctx);
    SvHookPublishTlvWithCaller(kSvApiNtAssociateWaitCompletionPacket, kSvApiCatProcess, 0u,
                               (int32_t)status, &caller, (uint64_t)(uintptr_t)io_completion, &tlv);
    if (suspicious) {
      (void)SvRingPublishSecuritySignal(kSvSignalPoolPartyInjection, kSvSeverityCritical, 95u,
                                        caller.trust_tier, caller.caller_rva,
                                        (uint64_t)(uintptr_t)io_completion, NULL, 0u);
    }
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtAlpcCreatePort(_Out_ PHANDLE port_handle,
                                           _In_opt_ POBJECT_ATTRIBUTES object_attributes,
                                           _In_opt_ PVOID port_attributes) {
  SvNtAlpcCreatePortFn orig = (SvNtAlpcCreatePortFn)g_orig_nt_alpc_create_port;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(port_handle, object_attributes, port_attributes);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  volatile NTSTATUS status = orig(port_handle, object_attributes, port_attributes);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if (caller.trust_tier >= kSvCallerTrustApp) {
    HANDLE out_port = NULL;
    if (NT_SUCCESS(status) && port_handle != NULL) {
      (void)SvSafeReadPtr(port_handle, &out_port);
    }
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddObjAttrPath(&tlv, 0u, object_attributes, 160u);
    (void)SvTlvAddPtr(&tlv, 1u, out_port);
    SvHookPublishTlvWithCaller(kSvApiNtAlpcCreatePort, kSvApiCatProcess, 0u, (int32_t)status,
                               &caller, (uint64_t)(uintptr_t)out_port, &tlv);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtAlpcSetInformation(_In_ HANDLE port_handle, _In_ ULONG info_class,
                                               _In_opt_ PVOID port_info, _In_ ULONG length) {
  SvNtAlpcSetInfoFn orig = (SvNtAlpcSetInfoFn)g_orig_nt_alpc_set_info;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(port_handle, info_class, port_info, length);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  HANDLE assoc_port = NULL;
  if (info_class == kSvAlpcAssociateCompletionPortClass && port_info != NULL &&
      length >= (ULONG)sizeof(SvAssociateCompletionPortPair)) {
    SvAssociateCompletionPortPair pair = {0};
    if (SvSafeCopyBytes(&pair, port_info, sizeof(pair))) {
      assoc_port = pair.completion_port;
    }
  }
  const bool remote_dup = IsRemoteDupHandleOfType(assoc_port, kSvPoolPartyObjIoCompletion) ||
                          IsRemoteDupHandleOfType(port_handle, kSvPoolPartyObjAlpcPort);
  volatile NTSTATUS status = orig(port_handle, info_class, port_info, length);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  const bool suspicious = (info_class == kSvAlpcAssociateCompletionPortClass) &&
                          (remote_dup || caller.trust_tier == kSvCallerTrustUnbackedExec);
  if (suspicious || info_class == kSvAlpcAssociateCompletionPortClass ||
      caller.trust_tier >= kSvCallerTrustApp) {
    const uint64_t aux = ((uint64_t)info_class << 32) | (uint64_t)length;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, port_handle);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)info_class);
    (void)SvTlvAddU32(&tlv, 2u, (uint32_t)length);
    SvHookPublishTlvWithCaller(kSvApiNtAlpcSetInformation, kSvApiCatProcess, 0u, (int32_t)status,
                               &caller, aux, &tlv);
    if (suspicious) {
      (void)SvRingPublishSecuritySignal(kSvSignalPoolPartyInjection, kSvSeverityCritical, 95u,
                                        caller.trust_tier, caller.caller_rva, aux, NULL, 0u);
    }
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtAlpcConnectPort(
    _Out_ PHANDLE port_handle, _In_ PUNICODE_STRING port_name,
    _In_opt_ POBJECT_ATTRIBUTES object_attributes, _In_opt_ PVOID port_attributes, _In_ ULONG flags,
    _In_opt_ PVOID required_server_sid, _Inout_opt_ PVOID connection_message,
    _Inout_opt_ PULONG buffer_length, _Inout_opt_ PVOID out_msg_attrs,
    _Inout_opt_ PVOID in_msg_attrs, _In_opt_ PLARGE_INTEGER timeout) {
  SvNtAlpcConnectPortFn orig = (SvNtAlpcConnectPortFn)g_orig_nt_alpc_connect_port;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(port_handle, port_name, object_attributes, port_attributes, flags, required_server_sid,
             connection_message, buffer_length, out_msg_attrs, in_msg_attrs, timeout);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  volatile NTSTATUS status =
      orig(port_handle, port_name, object_attributes, port_attributes, flags, required_server_sid,
           connection_message, buffer_length, out_msg_attrs, in_msg_attrs, timeout);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if (caller.trust_tier >= kSvCallerTrustApp) {
    HANDLE out_port = NULL;
    if (NT_SUCCESS(status) && port_handle != NULL) {
      (void)SvSafeReadPtr(port_handle, &out_port);
    }
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddUnicodeString(&tlv, 0u, port_name, 160u);
    (void)SvTlvAddPtr(&tlv, 1u, out_port);
    SvHookPublishTlvWithCaller(kSvApiNtAlpcConnectPort, kSvApiCatProcess, 0u, (int32_t)status,
                               &caller, (uint64_t)(uintptr_t)out_port, &tlv);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtCreateJobObject(_Out_ PHANDLE job_handle,
                                            _In_ ACCESS_MASK desired_access,
                                            _In_opt_ POBJECT_ATTRIBUTES object_attributes) {
  SvNtCreateJobObjectFn orig = (SvNtCreateJobObjectFn)g_orig_nt_create_job_object;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(job_handle, desired_access, object_attributes);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  volatile NTSTATUS status = orig(job_handle, desired_access, object_attributes);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if (caller.trust_tier >= kSvCallerTrustApp) {
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddObjAttrPath(&tlv, 0u, object_attributes, 160u);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)desired_access);
    SvHookPublishTlvWithCaller(kSvApiNtCreateJobObject, kSvApiCatProcess, 0u, (int32_t)status,
                               &caller, (uint64_t)desired_access, &tlv);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtSetInformationJobObject(_In_ HANDLE job_handle, _In_ ULONG info_class,
                                                    _In_ PVOID job_info, _In_ ULONG length) {
  SvNtSetInfoJobObjectFn orig = (SvNtSetInfoJobObjectFn)g_orig_nt_set_info_job_object;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(job_handle, info_class, job_info, length);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  HANDLE assoc_port = NULL;
  if (info_class == kSvJobObjectAssociateCompletionPortClass && job_info != NULL &&
      length >= (ULONG)sizeof(SvAssociateCompletionPortPair)) {
    SvAssociateCompletionPortPair pair = {0};
    if (SvSafeCopyBytes(&pair, job_info, sizeof(pair))) {
      assoc_port = pair.completion_port;
    }
  }
  const bool remote_dup = IsRemoteDupHandleOfType(assoc_port, kSvPoolPartyObjIoCompletion) ||
                          IsRemoteDupHandleOfType(job_handle, kSvPoolPartyObjJob);
  volatile NTSTATUS status = orig(job_handle, info_class, job_info, length);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  const bool suspicious = (info_class == kSvJobObjectAssociateCompletionPortClass) &&
                          (remote_dup || caller.trust_tier == kSvCallerTrustUnbackedExec);
  if (suspicious || caller.trust_tier >= kSvCallerTrustApp) {
    const uint64_t aux = ((uint64_t)info_class << 32) | (uint64_t)length;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, job_handle);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)info_class);
    (void)SvTlvAddU32(&tlv, 2u, (uint32_t)length);
    SvHookPublishTlvWithCaller(kSvApiNtSetInformationJobObject, kSvApiCatProcess, 0u,
                               (int32_t)status, &caller, aux, &tlv);
    if (suspicious) {
      (void)SvRingPublishSecuritySignal(kSvSignalPoolPartyInjection, kSvSeverityCritical, 95u,
                                        caller.trust_tier, caller.caller_rva, aux, NULL, 0u);
    }
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtAssignProcessToJobObject(_In_ HANDLE job_handle,
                                                     _In_ HANDLE process_handle) {
  SvNtAssignProcessToJobObjectFn orig =
      (SvNtAssignProcessToJobObjectFn)g_orig_nt_assign_process_to_job_object;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(job_handle, process_handle);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  volatile NTSTATUS status = orig(job_handle, process_handle);

  const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process_handle);
  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if ((target_pid != 0u && target_pid != SvGetCurrentProcessId()) ||
      caller.trust_tier >= kSvCallerTrustApp) {
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, job_handle);
    (void)SvTlvAddHandlePid(&tlv, 1u, process_handle, target_pid);
    SvHookPublishTlvWithCaller(kSvApiNtAssignProcessToJobObject, kSvApiCatProcess, 0u,
                               (int32_t)status, &caller, (uint64_t)target_pid, &tlv);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtCreateTimer2(_Out_ PHANDLE timer_handle, _In_opt_ PVOID reserved1,
                                         _In_opt_ POBJECT_ATTRIBUTES object_attributes,
                                         _In_ ULONG attributes, _In_ ACCESS_MASK desired_access) {
  SvNtCreateTimer2Fn orig = (SvNtCreateTimer2Fn)g_orig_nt_create_timer2;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(timer_handle, reserved1, object_attributes, attributes, desired_access);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  volatile NTSTATUS status =
      orig(timer_handle, reserved1, object_attributes, attributes, desired_access);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if (caller.trust_tier >= kSvCallerTrustApp) {
    HANDLE out_timer = NULL;
    if (NT_SUCCESS(status) && timer_handle != NULL) {
      (void)SvSafeReadPtr(timer_handle, &out_timer);
    }
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, out_timer);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)attributes);
    (void)SvTlvAddU32(&tlv, 2u, (uint32_t)desired_access);
    SvHookPublishTlvWithCaller(kSvApiNtCreateTimer2, kSvApiCatProcess, 0u, (int32_t)status, &caller,
                               ((uint64_t)attributes << 32) | (uint64_t)desired_access, &tlv);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtSetTimer2(_In_ HANDLE timer_handle, _In_ PLARGE_INTEGER due_time,
                                      _In_opt_ PLARGE_INTEGER period, _In_opt_ PVOID params) {
  SvNtSetTimer2Fn orig = (SvNtSetTimer2Fn)g_orig_nt_set_timer2;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(timer_handle, due_time, period, params);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  LARGE_INTEGER due = {0};
  LARGE_INTEGER per = {0};
  if (due_time != NULL) {
    (void)SvSafeCopyBytes(&due, due_time, sizeof(due));
  }
  if (period != NULL) {
    (void)SvSafeCopyBytes(&per, period, sizeof(per));
  }
  const bool remote_dup = IsRemoteDupHandleOfType(timer_handle, kSvPoolPartyObjIrTimer);
  volatile NTSTATUS status = orig(timer_handle, due_time, period, params);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  const bool suspicious = remote_dup || caller.trust_tier == kSvCallerTrustUnbackedExec;
  if (suspicious || caller.trust_tier >= kSvCallerTrustApp) {
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, timer_handle);
    (void)SvTlvAddI64(&tlv, 1u, (int64_t)due.QuadPart);
    (void)SvTlvAddI64(&tlv, 2u, (int64_t)per.QuadPart);
    SvHookPublishTlvWithCaller(kSvApiNtSetTimer2, kSvApiCatProcess, 0u, (int32_t)status, &caller,
                               (uint64_t)due.QuadPart, &tlv);
    if (suspicious) {
      (void)SvRingPublishSecuritySignal(kSvSignalPoolPartyInjection, kSvSeverityCritical, 95u,
                                        caller.trust_tier, caller.caller_rva,
                                        (uint64_t)(uintptr_t)timer_handle, NULL, 0u);
    }
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookTpAllocIoCompletion(_Out_ PVOID* io_return, _In_ HANDLE file_handle,
                                              _In_ PVOID callback, _Inout_opt_ PVOID context,
                                              _In_opt_ PVOID environ) {
  SvTpAllocIoCompletionFn orig = (SvTpAllocIoCompletionFn)g_orig_tp_alloc_io_completion;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(io_return, file_handle, callback, context, environ);
  }
  const void* ret_addr = _ReturnAddress();
  const bool remote_dup = IsRemoteDupHandleOfType(file_handle, kSvPoolPartyObjIoCompletion);
  SvReentrancyLeave(slot);

  const NTSTATUS status = orig(io_return, file_handle, callback, context, environ);

  if (SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const bool unbacked_cb = IsAddressUnbackedExec(callback);
    const bool suspicious =
        remote_dup || caller.trust_tier == kSvCallerTrustUnbackedExec || unbacked_cb;
    if (suspicious || caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddPtr(&tlv, 0u, file_handle);
      (void)SvTlvAddPtr(&tlv, 1u, callback);
      (void)SvTlvAddPtr(&tlv, 2u, context);
      SvHookPublishTlvWithCaller(kSvApiTpAllocIoCompletion, kSvApiCatProcess, 0u, (int32_t)status,
                                 &caller, (uint64_t)(uintptr_t)callback, &tlv);
      if (suspicious) {
        (void)SvRingPublishSecuritySignal(kSvSignalPoolPartyInjection, kSvSeverityCritical, 95u,
                                          caller.trust_tier, caller.caller_rva,
                                          (uint64_t)(uintptr_t)callback, NULL, 0u);
      }
    }
    SvReentrancyLeave(slot);
  }
  return status;
}

static NTSTATUS NTAPI HookTpAllocAlpcCompletion(_Out_ PVOID* alpc_return, _In_ HANDLE alpc_port,
                                                _In_ PVOID callback, _Inout_opt_ PVOID context,
                                                _In_opt_ PVOID environ) {
  SvTpAllocAlpcCompletionFn orig = (SvTpAllocAlpcCompletionFn)g_orig_tp_alloc_alpc_completion;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(alpc_return, alpc_port, callback, context, environ);
  }
  const void* ret_addr = _ReturnAddress();
  const bool remote_dup = IsRemoteDupHandleOfType(alpc_port, kSvPoolPartyObjAlpcPort);
  SvReentrancyLeave(slot);

  const NTSTATUS status = orig(alpc_return, alpc_port, callback, context, environ);

  if (SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const bool unbacked_cb = IsAddressUnbackedExec(callback);
    const bool suspicious =
        remote_dup || caller.trust_tier == kSvCallerTrustUnbackedExec || unbacked_cb;
    if (suspicious || caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddPtr(&tlv, 0u, alpc_port);
      (void)SvTlvAddPtr(&tlv, 1u, callback);
      (void)SvTlvAddPtr(&tlv, 2u, context);
      SvHookPublishTlvWithCaller(kSvApiTpAllocAlpcCompletion, kSvApiCatProcess, 0u, (int32_t)status,
                                 &caller, (uint64_t)(uintptr_t)callback, &tlv);
      if (suspicious) {
        (void)SvRingPublishSecuritySignal(kSvSignalPoolPartyInjection, kSvSeverityCritical, 95u,
                                          caller.trust_tier, caller.caller_rva,
                                          (uint64_t)(uintptr_t)callback, NULL, 0u);
      }
    }
    SvReentrancyLeave(slot);
  }
  return status;
}

static NTSTATUS NTAPI HookTpAllocAlpcCompletionEx(_Out_ PVOID* alpc_return, _In_ HANDLE alpc_port,
                                                  _In_ PVOID callback, _Inout_opt_ PVOID context,
                                                  _In_opt_ PVOID environ) {
  SvTpAllocAlpcCompletionFn orig = (SvTpAllocAlpcCompletionFn)g_orig_tp_alloc_alpc_completion_ex;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(alpc_return, alpc_port, callback, context, environ);
  }
  const void* ret_addr = _ReturnAddress();
  const bool remote_dup = IsRemoteDupHandleOfType(alpc_port, kSvPoolPartyObjAlpcPort);
  SvReentrancyLeave(slot);

  const NTSTATUS status = orig(alpc_return, alpc_port, callback, context, environ);

  if (SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const bool unbacked_cb = IsAddressUnbackedExec(callback);
    const bool suspicious =
        remote_dup || caller.trust_tier == kSvCallerTrustUnbackedExec || unbacked_cb;
    if (suspicious || caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddPtr(&tlv, 0u, alpc_port);
      (void)SvTlvAddPtr(&tlv, 1u, callback);
      (void)SvTlvAddPtr(&tlv, 2u, context);
      SvHookPublishTlvWithCaller(kSvApiTpAllocAlpcCompletionEx, kSvApiCatProcess, 0u,
                                 (int32_t)status, &caller, (uint64_t)(uintptr_t)callback, &tlv);
      if (suspicious) {
        (void)SvRingPublishSecuritySignal(kSvSignalPoolPartyInjection, kSvSeverityCritical, 95u,
                                          caller.trust_tier, caller.caller_rva,
                                          (uint64_t)(uintptr_t)callback, NULL, 0u);
      }
    }
    SvReentrancyLeave(slot);
  }
  return status;
}

static NTSTATUS NTAPI HookTpAllocJobNotification(_Out_ PVOID* job_return, _In_ HANDLE job_handle,
                                                 _In_ PVOID callback, _Inout_opt_ PVOID context,
                                                 _In_opt_ PVOID environ) {
  SvTpAllocJobNotificationFn orig = (SvTpAllocJobNotificationFn)g_orig_tp_alloc_job_notification;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(job_return, job_handle, callback, context, environ);
  }
  const void* ret_addr = _ReturnAddress();
  const bool remote_dup = IsRemoteDupHandleOfType(job_handle, kSvPoolPartyObjJob);
  SvReentrancyLeave(slot);

  const NTSTATUS status = orig(job_return, job_handle, callback, context, environ);

  if (SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const bool unbacked_cb = IsAddressUnbackedExec(callback);
    const bool suspicious =
        remote_dup || caller.trust_tier == kSvCallerTrustUnbackedExec || unbacked_cb;
    if (suspicious || caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddPtr(&tlv, 0u, job_handle);
      (void)SvTlvAddPtr(&tlv, 1u, callback);
      (void)SvTlvAddPtr(&tlv, 2u, context);
      SvHookPublishTlvWithCaller(kSvApiTpAllocJobNotification, kSvApiCatProcess, 0u,
                                 (int32_t)status, &caller, (uint64_t)(uintptr_t)callback, &tlv);
      if (suspicious) {
        (void)SvRingPublishSecuritySignal(kSvSignalPoolPartyInjection, kSvSeverityCritical, 95u,
                                          caller.trust_tier, caller.caller_rva,
                                          (uint64_t)(uintptr_t)callback, NULL, 0u);
      }
    }
    SvReentrancyLeave(slot);
  }
  return status;
}

// ---------------------------------------------------------------------------
// Waiting Thread Hijacking, Ghosting/Herpaderping, APC2, Continue, Driver & Fiber Hooks
// ---------------------------------------------------------------------------

static NTSTATUS NTAPI HookNtOpenThread(_Out_ PHANDLE thread_handle, _In_ ACCESS_MASK desired_access,
                                       _In_ POBJECT_ATTRIBUTES object_attributes,
                                       _In_opt_ CLIENT_ID* client_id) {
  SvNtOpenThreadFn orig = (SvNtOpenThreadFn)g_orig_nt_open_thread;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(thread_handle, desired_access, object_attributes, client_id);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  uint32_t target_pid = 0u;
  uint32_t target_tid = 0u;
  if (client_id != NULL) {
    CLIENT_ID cid = {0};
    if (SvSafeCopyBytes(&cid, client_id, sizeof(cid))) {
      target_pid = (uint32_t)(uintptr_t)cid.UniqueProcess;
      target_tid = (uint32_t)(uintptr_t)cid.UniqueThread;
    }
  }
  volatile NTSTATUS status = orig(thread_handle, desired_access, object_attributes, client_id);

  if (NT_SUCCESS(status) && target_pid == 0u && thread_handle != NULL) {
    HANDLE opened = NULL;
    if (SvSafeReadPtr(thread_handle, &opened) && opened != NULL) {
      uint32_t q_pid = 0u;
      uint32_t q_tid = 0u;
      SvHookQueryPidTidFromThreadHandle(opened, &q_pid, &q_tid);
      if (q_pid != 0u) {
        target_pid = q_pid;
      }
      if (target_tid == 0u && q_tid != 0u) {
        target_tid = q_tid;
      }
    }
  }

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if ((target_pid != 0u && target_pid != SvGetCurrentProcessId()) ||
      caller.trust_tier >= kSvCallerTrustApp) {
    const uint64_t aux = ((uint64_t)target_pid << 32) | (uint64_t)target_tid;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddU32(&tlv, 0u, target_pid);
    (void)SvTlvAddU32(&tlv, 1u, target_tid);
    (void)SvTlvAddU32(&tlv, 2u, (uint32_t)desired_access);
    SvHookPublishTlvWithCaller(kSvApiNtOpenThread, kSvApiCatProcess, 0u, (int32_t)status, &caller,
                               aux, &tlv);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtGetContextThread(_In_ HANDLE thread_handle, _Inout_ PCONTEXT context) {
  SvNtGetContextThreadFn orig = (SvNtGetContextThreadFn)g_orig_nt_get_context_thread;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(thread_handle, context);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  uint32_t ctx_flags = 0u;
  if (context != NULL) {
    (void)SvSafeReadU32(&context->ContextFlags, &ctx_flags);
  }
  uint32_t pid = 0u;
  uint32_t tid = 0u;
  SvHookQueryPidTidFromThreadHandle(thread_handle, &pid, &tid);
  volatile NTSTATUS status = orig(thread_handle, context);

  const bool is_remote = (pid != 0u && pid != SvGetCurrentProcessId());
  if (is_remote && NT_SUCCESS(status) && context != NULL &&
      (ctx_flags & CONTEXT_CONTROL) == CONTEXT_CONTROL) {
    uint64_t remote_rsp = 0u;
#if defined(_M_AMD64)
    (void)SvSafeReadU64(&context->Rsp, &remote_rsp);
#else
    uint32_t remote_esp = 0u;
    if (SvSafeReadU32(&context->Esp, &remote_esp)) {
      remote_rsp = (uint64_t)remote_esp;
    }
#endif
    if (remote_rsp != 0u) {
      RecordWthContextRsp(pid, remote_rsp);
    }
  }

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if (is_remote || caller.trust_tier >= kSvCallerTrustApp) {
    const uint64_t aux = ((uint64_t)pid << 32) | (uint64_t)tid;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddHandlePid(&tlv, 0u, thread_handle, pid);
    (void)SvTlvAddU32(&tlv, 1u, tid);
    (void)SvTlvAddU32(&tlv, 2u, ctx_flags);
    SvHookPublishTlvWithCaller(kSvApiNtGetContextThread, kSvApiCatProcess, 0u, (int32_t)status,
                               &caller, aux, &tlv);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtCreateProcessEx(_Out_ PHANDLE process_handle,
                                            _In_ ACCESS_MASK desired_access,
                                            _In_opt_ POBJECT_ATTRIBUTES object_attributes,
                                            _In_ HANDLE parent_process, _In_ ULONG flags,
                                            _In_opt_ HANDLE section_handle,
                                            _In_opt_ HANDLE debug_port,
                                            _In_opt_ HANDLE token_handle, _In_ ULONG reserved) {
  SvNtCreateProcessExFn orig = (SvNtCreateProcessExFn)g_orig_nt_create_process_ex;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(process_handle, desired_access, object_attributes, parent_process, flags,
             section_handle, debug_port, token_handle, reserved);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  volatile NTSTATUS status = orig(process_handle, desired_access, object_attributes, parent_process,
                                  flags, section_handle, debug_port, token_handle, reserved);

  const uint32_t parent_pid = SvHookQueryPidFromProcessHandle(parent_process);
  uint32_t created_pid = 0u;
  if (NT_SUCCESS(status) && process_handle != NULL) {
    HANDLE created_proc = NULL;
    if (SvSafeReadPtr(process_handle, &created_proc) && created_proc != NULL) {
      created_pid = SvHookQueryPidFromProcessHandle(created_proc);
    }
  }
  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddHandlePid(&tlv, 0u, parent_process, parent_pid);
  (void)SvTlvAddPtr(&tlv, 1u, section_handle);
  (void)SvTlvAddU32(&tlv, 2u, (uint32_t)flags);
  SvHookPublishTlvWithCaller(kSvApiNtCreateProcessEx, kSvApiCatProcess, 0u, (int32_t)status,
                             &caller, (uint64_t)flags, &tlv);
  if (NT_SUCCESS(status) && section_handle != NULL && created_pid != 0u &&
      created_pid != SvGetCurrentProcessId()) {
    RecordGhostSuspectPid(created_pid);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      (void)SvRingRequestMemorySnapshot(created_pid, 0u, 0u, (uint32_t)kSvMemReasonGhostingImage,
                                        kSvSnapFlagCheckBackingFile | kSvSnapFlagSyncWait, 0u,
                                        150u);
    }
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI
HookNtCreateProcess(_Out_ PHANDLE process_handle, _In_ ACCESS_MASK desired_access,
                    _In_opt_ POBJECT_ATTRIBUTES object_attributes, _In_ HANDLE parent_process,
                    _In_ BOOLEAN inherit_object_table, _In_opt_ HANDLE section_handle,
                    _In_opt_ HANDLE debug_port, _In_opt_ HANDLE exception_port) {
  SvNtCreateProcessFn orig = (SvNtCreateProcessFn)g_orig_nt_create_process;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(process_handle, desired_access, object_attributes, parent_process,
             inherit_object_table, section_handle, debug_port, exception_port);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  volatile NTSTATUS status = orig(process_handle, desired_access, object_attributes, parent_process,
                                  inherit_object_table, section_handle, debug_port, exception_port);

  const uint32_t parent_pid = SvHookQueryPidFromProcessHandle(parent_process);
  uint32_t created_pid = 0u;
  if (NT_SUCCESS(status) && process_handle != NULL) {
    HANDLE created_proc = NULL;
    if (SvSafeReadPtr(process_handle, &created_proc) && created_proc != NULL) {
      created_pid = SvHookQueryPidFromProcessHandle(created_proc);
    }
  }
  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddHandlePid(&tlv, 0u, parent_process, parent_pid);
  (void)SvTlvAddPtr(&tlv, 1u, section_handle);
  (void)SvTlvAddU32(&tlv, 2u, (uint32_t)desired_access);
  SvHookPublishTlvWithCaller(kSvApiNtCreateProcess, kSvApiCatProcess, 0u, (int32_t)status, &caller,
                             (uint64_t)desired_access, &tlv);
  if (NT_SUCCESS(status) && section_handle != NULL && created_pid != 0u &&
      created_pid != SvGetCurrentProcessId()) {
    RecordGhostSuspectPid(created_pid);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      (void)SvRingRequestMemorySnapshot(created_pid, 0u, 0u, (uint32_t)kSvMemReasonGhostingImage,
                                        kSvSnapFlagCheckBackingFile | kSvSnapFlagSyncWait, 0u,
                                        150u);
    }
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI
HookNtCreateSectionEx(_Out_ PHANDLE section_handle, _In_ ACCESS_MASK desired_access,
                      _In_opt_ POBJECT_ATTRIBUTES object_attributes,
                      _In_opt_ PLARGE_INTEGER maximum_size, _In_ ULONG section_page_protection,
                      _In_ ULONG allocation_attributes, _In_opt_ HANDLE file_handle,
                      _Inout_opt_ PVOID extended_parameters, _In_ ULONG extended_parameter_count) {
  SvNtCreateSectionExFn orig = (SvNtCreateSectionExFn)g_orig_nt_create_section_ex;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(
        section_handle, desired_access, object_attributes, maximum_size, section_page_protection,
        allocation_attributes, file_handle, extended_parameters, extended_parameter_count);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  volatile NTSTATUS status =
      orig(section_handle, desired_access, object_attributes, maximum_size, section_page_protection,
           allocation_attributes, file_handle, extended_parameters, extended_parameter_count);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if (caller.trust_tier >= kSvCallerTrustApp || IsExecProtection(section_page_protection)) {
    const uint64_t aux =
        ((uint64_t)section_page_protection << 32) | (uint64_t)allocation_attributes;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddObjAttrPath(&tlv, 0u, object_attributes, 180u);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)section_page_protection);
    (void)SvTlvAddU32(&tlv, 2u, (uint32_t)allocation_attributes);
    (void)SvTlvAddPtr(&tlv, 3u, file_handle);
    SvHookPublishTlvWithCaller(kSvApiNtCreateSectionEx, kSvApiCatMemory, 0u, (int32_t)status,
                               &caller, aux, &tlv);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtMapViewOfSectionEx(
    _In_ HANDLE section_handle, _In_ HANDLE process_handle, _Inout_ PVOID* base_address,
    _Inout_opt_ PLARGE_INTEGER section_offset, _Inout_ PSIZE_T view_size,
    _In_ ULONG allocation_type, _In_ ULONG win32_protect, _Inout_opt_ PVOID extended_parameters,
    _In_ ULONG extended_parameter_count) {
  SvNtMapViewOfSectionExFn orig = (SvNtMapViewOfSectionExFn)g_orig_nt_map_view_ex;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(section_handle, process_handle, base_address, section_offset, view_size,
             allocation_type, win32_protect, extended_parameters, extended_parameter_count);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  volatile NTSTATUS status =
      orig(section_handle, process_handle, base_address, section_offset, view_size, allocation_type,
           win32_protect, extended_parameters, extended_parameter_count);

  const bool is_self_proc = IsCurrentProcessHandle(process_handle);
  const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process_handle);
  const bool is_remote = (!is_self_proc && target_pid != 0u && target_pid != SvGetCurrentProcessId());
  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  PVOID mapped_base = NULL;
  SIZE_T mapped_size = 0u;
  if (base_address != NULL) {
    (void)SvSafeReadPtr(base_address, &mapped_base);
  }
  if (view_size != NULL) {
    (void)SvSafeCopyBytes(&mapped_size, view_size, sizeof(mapped_size));
  }

  if (NT_SUCCESS(status) && is_self_proc && mapped_base != NULL) {
    if (SvCallerHasClrJitAllocBases()) {
      SvCallerRevokeClrJitAllocBase(mapped_base);
    }
    SvHooksClrInvalidateCodeHeapCache(mapped_base);
    if (SvHooksDotNetHasMappedCache()) {
      SvHooksDotNetInvalidateMappedCache(mapped_base);
    }
    if (IsExecProtection(win32_protect) && caller.clr_engine_kind != (uint8_t)kSvClrEngineNone) {
      SvCallerRegisterClrJitAllocBase(mapped_base);
    }
    MEMORY_BASIC_INFORMATION mapped_mbi = {0};
    SIZE_T mapped_mbi_len = 0u;
    if (NT_SUCCESS(NtQueryVirtualMemory(SV_NT_CURRENT_PROCESS, mapped_base,
                                        kSvMemoryBasicInformation, &mapped_mbi, sizeof(mapped_mbi),
                                        &mapped_mbi_len)) &&
        mapped_mbi.Type == MEM_IMAGE) {
      SvHookTriggerIntegrityCheck(&caller);
    }
  }

  if (is_remote || (win32_protect & 0xFFu) == PAGE_EXECUTE_READWRITE ||
      caller.trust_tier >= kSvCallerTrustApp) {
    if (is_remote && NT_SUCCESS(status) &&
        IsRemoteSectionMapHollowSuspect(process_handle, mapped_base, win32_protect)) {
      RecordHollowSuspect(target_pid, kSvHollowReasonRemoteSecImageMap, 0u, 0u);
    }
    const uint64_t aux = ((uint64_t)target_pid << 32) | (uint64_t)win32_protect;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddHandlePid(&tlv, 0u, process_handle, target_pid);
    (void)SvTlvAddPtr(&tlv, 1u, section_handle);
    (void)SvTlvAddPtr(&tlv, 2u, mapped_base);
    (void)SvTlvAddU64(&tlv, 3u, (uint64_t)mapped_size);
    (void)SvTlvAddU32(&tlv, 4u, (uint32_t)win32_protect);
    SvHookPublishTlvWithCaller(kSvApiNtMapViewOfSectionEx, kSvApiCatMemory, 0u, (int32_t)status,
                               &caller, aux, &tlv);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtQueueApcThreadEx2(_In_ HANDLE thread_handle,
                                              _In_opt_ HANDLE reserve_handle, _In_ ULONG apc_flags,
                                              _In_ PVOID apc_routine, _In_opt_ PVOID apc_arg1,
                                              _In_opt_ PVOID apc_arg2, _In_opt_ PVOID apc_arg3) {
  SvNtQueueApcThreadEx2Fn orig = (SvNtQueueApcThreadEx2Fn)g_orig_nt_queue_apc_ex2;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(thread_handle, reserve_handle, apc_flags, apc_routine, apc_arg1, apc_arg2, apc_arg3);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  uint32_t pid = 0u;
  uint32_t tid = 0u;
  SvHookQueryPidTidFromThreadHandle(thread_handle, &pid, &tid);
  volatile NTSTATUS status =
      orig(thread_handle, reserve_handle, apc_flags, apc_routine, apc_arg1, apc_arg2, apc_arg3);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  const uint64_t aux = ((uint64_t)pid << 32) | (uint64_t)apc_flags;
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddHandlePid(&tlv, 0u, thread_handle, pid);
  (void)SvTlvAddU32(&tlv, 1u, tid);
  (void)SvTlvAddU32(&tlv, 2u, (uint32_t)apc_flags);
  (void)SvTlvAddPtr(&tlv, 3u, apc_routine);
  SvHookPublishTlvWithCaller(kSvApiNtQueueApcThreadEx2, kSvApiCatProcess, 0u, (int32_t)status,
                             &caller, aux, &tlv);
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtContinue(_In_ PCONTEXT context_record, _In_ BOOLEAN test_alert) {
  SvNtContinueFn orig = (SvNtContinueFn)g_orig_nt_continue;
  const void* ret_addr = _ReturnAddress();
  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    // Inspect HWBP debug registers unconditionally BEFORE orig() because VEH handlers resume via
    // ntdll!KiUserExceptionDispatcher -> NtContinue (caller trust_tier == 0).
    SvCheckContextHwbpTamper(context_record, true, ret_addr);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    PVOID pc = ReadContextPc(context_record);
    if (caller.trust_tier >= kSvCallerTrustApp || IsAddressUnbackedExec(pc)) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddPtr(&tlv, 0u, pc);
      (void)SvTlvAddU32(&tlv, 1u, test_alert ? 1u : 0u);
      SvHookPublishTlvWithCaller(kSvApiNtContinue, kSvApiCatProcess, 0u, 0, &caller,
                                 (uint64_t)(uintptr_t)pc, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  volatile NTSTATUS status = orig(context_record, test_alert);
  return status;
}

static NTSTATUS NTAPI HookNtContinueEx(_In_ PCONTEXT context_record, _In_opt_ PVOID continue_arg) {
  SvNtContinueExFn orig = (SvNtContinueExFn)g_orig_nt_continue_ex;
  const void* ret_addr = _ReturnAddress();
  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCheckContextHwbpTamper(context_record, true, ret_addr);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    PVOID pc = ReadContextPc(context_record);
    if (caller.trust_tier >= kSvCallerTrustApp || IsAddressUnbackedExec(pc)) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddPtr(&tlv, 0u, pc);
      (void)SvTlvAddPtr(&tlv, 1u, continue_arg);
      SvHookPublishTlvWithCaller(kSvApiNtContinueEx, kSvApiCatProcess, 0u, 0, &caller,
                                 (uint64_t)(uintptr_t)pc, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  volatile NTSTATUS status = orig(context_record, continue_arg);
  return status;
}

static NTSTATUS NTAPI HookNtTestAlert(void) {
  SvNtTestAlertFn orig = (SvNtTestAlertFn)g_orig_nt_test_alert;
  const void* ret_addr = _ReturnAddress();
  volatile NTSTATUS status = orig();

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      const uint32_t tid = SvGetCurrentThreadId();
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddU32(&tlv, 0u, tid);
      SvHookPublishTlvWithCaller(kSvApiNtTestAlert, kSvApiCatProcess, 0u, (int32_t)status, &caller,
                                 (uint64_t)tid, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return status;
}

static NTSTATUS NTAPI HookNtAlertResumeThread(_In_opt_ HANDLE thread_handle,
                                              _Out_opt_ PULONG previous_suspend_count) {
  SvNtAlertResumeThreadFn orig = (SvNtAlertResumeThreadFn)g_orig_nt_alert_resume_thread;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(thread_handle, previous_suspend_count);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  uint32_t target_pid = 0u;
  uint32_t target_tid = 0u;
  SvHookQueryPidTidFromThreadHandle(thread_handle, &target_pid, &target_tid);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);

  uint32_t hollow_reasons = kSvHollowReasonNone;
  RequestHollowOrGhostResumeSnapshot(thread_handle, target_pid, &caller, &hollow_reasons);

  volatile NTSTATUS status = orig(thread_handle, previous_suspend_count);

  const uint64_t aux = ((uint64_t)target_pid << 32) | (uint64_t)target_tid;
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddHandlePid(&tlv, 0u, thread_handle, target_pid);
  (void)SvTlvAddU32(&tlv, 1u, target_tid);
  SvHookPublishTlvWithCaller(kSvApiNtAlertResumeThread, kSvApiCatProcess, 0u, (int32_t)status,
                             &caller, aux, &tlv);
  if (NT_SUCCESS(status) && hollow_reasons != kSvHollowReasonNone) {
    PublishHollowSignal(hollow_reasons, &caller, aux);
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtDebugActiveProcess(_In_ HANDLE process_handle,
                                               _In_ HANDLE debug_object_handle) {
  SvNtDebugActiveProcessFn orig = (SvNtDebugActiveProcessFn)g_orig_nt_debug_active_process;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(process_handle, debug_object_handle);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process_handle);
  volatile NTSTATUS status = orig(process_handle, debug_object_handle);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddHandlePid(&tlv, 0u, process_handle, target_pid);
  (void)SvTlvAddPtr(&tlv, 1u, debug_object_handle);
  SvHookPublishTlvWithCaller(kSvApiNtDebugActiveProcess, kSvApiCatProcess, 0u, (int32_t)status,
                             &caller, (uint64_t)target_pid, &tlv);
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtCreateProcessStateChange(_Out_ PHANDLE state_change_handle,
                                                     _In_ ACCESS_MASK desired_access,
                                                     _In_opt_ POBJECT_ATTRIBUTES object_attributes,
                                                     _In_ HANDLE process_handle,
                                                     _In_ ULONG_PTR reserved) {
  SvNtCreateProcessStateChangeFn orig =
      (SvNtCreateProcessStateChangeFn)g_orig_nt_create_process_state_change;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(state_change_handle, desired_access, object_attributes, process_handle, reserved);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process_handle);
  volatile NTSTATUS status =
      orig(state_change_handle, desired_access, object_attributes, process_handle, reserved);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddHandlePid(&tlv, 0u, process_handle, target_pid);
  (void)SvTlvAddU32(&tlv, 1u, (uint32_t)desired_access);
  SvHookPublishTlvWithCaller(kSvApiNtCreateProcessStateChange, kSvApiCatProcess, 0u,
                             (int32_t)status, &caller, (uint64_t)target_pid, &tlv);
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtChangeProcessState(_In_ HANDLE state_change_handle,
                                               _In_ HANDLE process_handle, _In_ ULONG state_type,
                                               _In_opt_ PVOID ext_info, _In_ SIZE_T ext_info_len,
                                               _In_ ULONG_PTR reserved) {
  SvNtChangeProcessStateFn orig = (SvNtChangeProcessStateFn)g_orig_nt_change_process_state;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(state_change_handle, process_handle, state_type, ext_info, ext_info_len, reserved);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process_handle);
  volatile NTSTATUS status =
      orig(state_change_handle, process_handle, state_type, ext_info, ext_info_len, reserved);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddPtr(&tlv, 0u, state_change_handle);
  (void)SvTlvAddHandlePid(&tlv, 1u, process_handle, target_pid);
  (void)SvTlvAddU32(&tlv, 2u, (uint32_t)state_type);
  SvHookPublishTlvWithCaller(kSvApiNtChangeProcessState, kSvApiCatProcess, 0u, (int32_t)status,
                             &caller, ((uint64_t)target_pid << 32) | (uint64_t)state_type, &tlv);
  SvReentrancyLeave(slot);
  return status;
}

static PVOID NTAPI HookRtlEncodeSystemPointer(_In_opt_ PVOID ptr) {
  SvRtlEncodeSystemPointerFn orig = (SvRtlEncodeSystemPointerFn)g_orig_rtl_encode_system_pointer;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    return orig(ptr);
  }
  const void* ret_addr = _ReturnAddress();
  PVOID encoded = orig(ptr);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if (caller.trust_tier >= kSvCallerTrustApp || IsAddressUnbackedExec(ptr)) {
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, ptr);
    SvHookPublishTlvWithCaller(kSvApiRtlEncodeSystemPointer, kSvApiCatProcess, 0u, 0, &caller,
                               (uint64_t)(uintptr_t)ptr, &tlv);
  }
  SvReentrancyLeave(slot);
  return encoded;
}

static NTSTATUS NTAPI HookNtLoadDriver(_In_ PUNICODE_STRING driver_service_name) {
  SvNtLoadDriverFn orig = (SvNtLoadDriverFn)g_orig_nt_load_driver;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(driver_service_name);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddUnicodeString(&tlv, 0u, driver_service_name, 180u);

  volatile NTSTATUS status = orig(driver_service_name);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  SvHookPublishTlvWithCaller(kSvApiNtLoadDriver, kSvApiCatProcess, 0u, (int32_t)status, &caller, 1u,
                             &tlv);
  SvReentrancyLeave(slot);
  return status;
}

static PVOID NTAPI HookRtlAddVectoredExceptionHandler(_In_ ULONG first_handler,
                                                      _In_opt_ PVOID handler) {
  SvRtlAddVectoredExceptionHandlerFn orig =
      (SvRtlAddVectoredExceptionHandlerFn)g_orig_rtl_add_veh;
  const void* ret_addr = _ReturnAddress();
  PVOID veh_handle = orig(first_handler, handler);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);

    // Classify the VEH handler callback address directly without stack-walking so unbacked
    // shellcode handlers are distinguished cleanly from OS/CLR/UI-framework handlers.
    SvCallerInfo handler_info = {0};
    if (handler != NULL) {
      SvClassifyCallerAddressNoWalk(handler, &handler_info);
    }

    const bool unbacked_handler =
        (handler != NULL && handler_info.trust_tier == kSvCallerTrustUnbackedExec);
    // Only suppress VEH callbacks backed by trusted OS/SystemUi modules (including inbox
    // .NET / Program Files dotnet engines). Never suppress kSvClrEngineSelfContainedDll
    // because its basename+export heuristic performs no Authenticode verification.
    const bool benign_runtime_handler =
        (handler != NULL && handler_info.trust_tier == kSvCallerTrustSystemUi);

    if (unbacked_handler || (caller.trust_tier >= kSvCallerTrustApp && !benign_runtime_handler)) {
      SvCallerInfo publish_caller = caller;
      if (unbacked_handler && publish_caller.trust_tier < kSvCallerTrustUnbackedExec) {
        publish_caller.trust_tier = (uint32_t)kSvCallerTrustUnbackedExec;
      }

      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddU32(&tlv, 0u, (first_handler != 0u) ? 1u : 0u);
      (void)SvTlvAddPtr(&tlv, 1u, handler);
      (void)SvTlvAddU32(&tlv, 2u, (handler != NULL) ? handler_info.trust_tier : 0u);
      if (handler != NULL && handler_info.module_len > 0u) {
        (void)SvTlvAddUtf8(&tlv, 3u, handler_info.caller_module, handler_info.module_len);
      }

      SvHookPublishTlvWithCaller(kSvApiRtlAddVectoredExceptionHandler, kSvApiCatProcess, 0u,
                                 (veh_handle != NULL) ? 1 : 0, &publish_caller,
                                 (uint64_t)(uintptr_t)handler, &tlv);
      if (unbacked_handler) {
        static const char kVehUnbackedTag[] = "veh:unbacked";
        (void)SvRingPublishSecuritySignal(kSvSignalRwToRxUnpack, kSvSeverityHigh, 90u,
                                          publish_caller.trust_tier, publish_caller.caller_rva,
                                          (uint64_t)(uintptr_t)handler, kVehUnbackedTag,
                                          (uint16_t)(sizeof(kVehUnbackedTag) - 1u));
      }
    }
    SvReentrancyLeave(slot);
  }
  return veh_handle;
}

static NTSTATUS NTAPI HookNtUnloadDriver(_In_ PUNICODE_STRING driver_service_name) {
  SvNtUnloadDriverFn orig = (SvNtUnloadDriverFn)g_orig_nt_unload_driver;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(driver_service_name);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddUnicodeString(&tlv, 0u, driver_service_name, 180u);

  volatile NTSTATUS status = orig(driver_service_name);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  SvHookPublishTlvWithCaller(kSvApiNtUnloadDriver, kSvApiCatProcess, 0u, (int32_t)status, &caller,
                             1u, &tlv);
  SvReentrancyLeave(slot);
  return status;
}

__declspec(noinline) bool SvHookIsSandboxDowngradeToken(_In_opt_ HANDLE token) {
  if (token == NULL) {
    return true;
  }

  ULONG is_app_container = 0u;
  ULONG ret_len = 0u;
  NTSTATUS st = NtQueryInformationToken(token, TokenIsAppContainer, &is_app_container,
                                        sizeof(is_app_container), &ret_len);
  if (NT_SUCCESS(st) && is_app_container != 0u) {
    return true;
  }

  uint64_t buf[16] = {0};
  ret_len = 0u;
  st = NtQueryInformationToken(token, TokenRestrictedSids, buf, (ULONG)sizeof(buf), &ret_len);
  if ((NT_SUCCESS(st) && ret_len >= sizeof(DWORD) && ((const TOKEN_GROUPS*)buf)->GroupCount > 0u) ||
      (st == STATUS_BUFFER_TOO_SMALL && ret_len > sizeof(DWORD))) {
    return true;
  }

  memset(buf, 0, sizeof(buf));
  ret_len = 0u;
  st = NtQueryInformationToken(token, TokenIntegrityLevel, buf, (ULONG)sizeof(buf), &ret_len);
  if (NT_SUCCESS(st) && ret_len >= sizeof(TOKEN_MANDATORY_LABEL) && ret_len <= sizeof(buf)) {
    const TOKEN_MANDATORY_LABEL* tml = (const TOKEN_MANDATORY_LABEL*)buf;
    const uintptr_t buf_start = (uintptr_t)buf;
    const uintptr_t buf_end = buf_start + (uintptr_t)ret_len;
    const uintptr_t sid_addr = (uintptr_t)tml->Label.Sid;
    if (tml->Label.Sid != NULL && sid_addr >= buf_start &&
        sid_addr + offsetof(SID, SubAuthority) <= buf_end) {
      const SID* sid = (const SID*)tml->Label.Sid;
      const uint32_t sub_count = (uint32_t)sid->SubAuthorityCount;
      if (sub_count > 0u && sub_count <= 15u &&
          (uintptr_t)&sid->SubAuthority[sub_count - 1u] + sizeof(DWORD) <= buf_end) {
        const DWORD rid = sid->SubAuthority[sub_count - 1u];
        if (rid < (DWORD)SECURITY_MANDATORY_MEDIUM_RID) {
          return true;
        }
      }
    }
  }

  return false;
}

typedef struct SvTokenRights {
  LUID logon_id;
  uint64_t members;     // Hash of the user and groups with their states, and the integrity label
  uint64_t privileges;  // One bit for each privilege, also when it is switched off
} SvTokenRights;

static uint64_t HashSid(_In_ PSID sid) {
  const size_t sub_count = ((const SID*)sid)->SubAuthorityCount;
  return SvFnv1a64(sid, offsetof(SID, SubAuthority) + sub_count * sizeof(DWORD));
}

__declspec(noinline) static bool ReadTokenRights(_In_ HANDLE token, _Out_ SvTokenRights* out) {
  memset(out, 0, sizeof(*out));
  ULONG ret_len = 0u;
  TOKEN_STATISTICS statistics = {0};
  if (!NT_SUCCESS(NtQueryInformationToken(token, TokenStatistics, &statistics, sizeof(statistics),
                                          &ret_len))) {
    return false;
  }
  out->logon_id = statistics.AuthenticationId;

  // Room for about 30 groups. A token with more fails the query.
  uint64_t buf[128] = {0};
  if (!NT_SUCCESS(NtQueryInformationToken(token, TokenUser, buf, (ULONG)sizeof(buf), &ret_len))) {
    return false;
  }
  const SID_AND_ATTRIBUTES* user = &((const TOKEN_USER*)buf)->User;
  const uint64_t user_member[2] = {HashSid(user->Sid), user->Attributes};
  out->members = SvFnv1a64(user_member, sizeof(user_member));

  if (!NT_SUCCESS(NtQueryInformationToken(token, TokenGroups, buf, (ULONG)sizeof(buf), &ret_len))) {
    return false;
  }
  const TOKEN_GROUPS* groups = (const TOKEN_GROUPS*)buf;
  for (DWORD i = 0u; i < groups->GroupCount; ++i) {
    const uint64_t member[3] = {out->members, HashSid(groups->Groups[i].Sid),
                                groups->Groups[i].Attributes};
    out->members = SvFnv1a64(member, sizeof(member));
  }

  if (!NT_SUCCESS(
          NtQueryInformationToken(token, TokenPrivileges, buf, (ULONG)sizeof(buf), &ret_len))) {
    return false;
  }
  const TOKEN_PRIVILEGES* privileges = (const TOKEN_PRIVILEGES*)buf;
  for (DWORD i = 0u; i < privileges->PrivilegeCount; ++i) {
    const LUID privilege = privileges->Privileges[i].Luid;
    if (privilege.HighPart != 0 || privilege.LowPart >= 64u) {
      return false;
    }
    out->privileges |= 1ULL << privilege.LowPart;
  }
  return true;
}

__declspec(noinline) bool SvHookIsOwnLogonToken(_In_ HANDLE token) {
  // This pseudo handle is the token of the process, whatever the calling thread impersonates.
  const HANDLE process_token = GetCurrentProcessToken();
  SvTokenRights given;
  SvTokenRights own;
  // The logon and the user are not enough. Every SYSTEM process shares them, and what sets
  // TrustedInstaller apart is one of its groups. What holds a sandboxed process back is not in
  // SvTokenRights at all, so such a process is left out.
  return !SvHookIsSandboxDowngradeToken(process_token) && ReadTokenRights(token, &given) &&
         ReadTokenRights(process_token, &own) && given.logon_id.LowPart == own.logon_id.LowPart &&
         given.logon_id.HighPart == own.logon_id.HighPart && given.members == own.members &&
         (given.privileges & ~own.privileges) == 0u;
}

__declspec(noinline) static bool ReadObjAttrImpersonationLevel(
    _In_opt_ const OBJECT_ATTRIBUTES* oa_ptr, _Out_ uint32_t* out_level,
    _Inout_ uint16_t* io_flags) {
  *out_level = 0u;
  if (oa_ptr == NULL) {
    return false;
  }
  OBJECT_ATTRIBUTES local_oa = {0};
  if (!SvSafeCopyBytes(&local_oa, oa_ptr, sizeof(local_oa))) {
    *io_flags |= (uint16_t)kSvEventFlagBadPointerRecovered;
    return false;
  }
  if (local_oa.SecurityQualityOfService == NULL) {
    return false;
  }
  SECURITY_QUALITY_OF_SERVICE sqos = {0};
  if (!SvSafeCopyBytes(&sqos, local_oa.SecurityQualityOfService, sizeof(sqos))) {
    *io_flags |= (uint16_t)kSvEventFlagBadPointerRecovered;
    return false;
  }
  const DWORD min_len = (DWORD)(offsetof(SECURITY_QUALITY_OF_SERVICE, ImpersonationLevel) +
                                sizeof(sqos.ImpersonationLevel));
  if (sqos.Length < min_len) {
    return false;
  }
  *out_level = (uint32_t)sqos.ImpersonationLevel;
  return true;
}

static NTSTATUS NTAPI HookNtDuplicateToken(_In_ HANDLE existing_token_handle,
                                           _In_ ACCESS_MASK desired_access,
                                           _In_opt_ POBJECT_ATTRIBUTES object_attributes,
                                           _In_ BOOLEAN effective_only, _In_ TOKEN_TYPE token_type,
                                           _Out_ PHANDLE new_token_handle) {
  SvNtDuplicateTokenFn orig = (SvNtDuplicateTokenFn)g_orig_nt_duplicate_token;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(existing_token_handle, desired_access,
                                                object_attributes, effective_only, token_type,
                                                new_token_handle);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();

  uint32_t imp_level = 0u;
  uint16_t ev_flags = 0u;
  const bool has_imp_level =
      ReadObjAttrImpersonationLevel(object_attributes, &imp_level, &ev_flags);

  volatile NTSTATUS status = orig(existing_token_handle, desired_access, object_attributes,
                                  effective_only, token_type, new_token_handle);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if (caller.trust_tier >= kSvCallerTrustApp) {
    HANDLE dup_tok = NULL;
    if (NT_SUCCESS(status) && new_token_handle != NULL) {
      if (!SvSafeReadPtr((const void*)new_token_handle, &dup_tok)) {
        ev_flags |= (uint16_t)kSvEventFlagBadPointerRecovered;
        dup_tok = NULL;
      }
    }
    const bool is_sandbox_downgrade =
        SvHookIsSandboxDowngradeToken(existing_token_handle) ||
        (dup_tok != NULL && SvHookIsSandboxDowngradeToken(dup_tok));
    if (!is_sandbox_downgrade) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddPtr(&tlv, 0u, existing_token_handle);
      (void)SvTlvAddU32(&tlv, 1u, (uint32_t)desired_access);
      (void)SvTlvAddU32(&tlv, 2u, (uint32_t)token_type);
      if (has_imp_level) {
        (void)SvTlvAddU32(&tlv, 3u, imp_level);
      }
      if (dup_tok != NULL) {
        (void)SvTlvAddPtr(&tlv, 4u, dup_tok);
      }
      const uint64_t aux = ((uint64_t)(has_imp_level ? (imp_level & 0xFFFFu) : 0u) << 48) |
                           ((uint64_t)((uint32_t)token_type & 0xFFFFu) << 32) |
                           (uint64_t)(uint32_t)desired_access;
      SvHookPublishTlvWithCaller(kSvApiNtDuplicateToken, kSvApiCatProcess, ev_flags,
                                 (int32_t)status, &caller, aux, &tlv);
    }
  }
  SvReentrancyLeave(slot);
  return status;
}

static BOOL WINAPI HookSetThreadToken(_In_opt_ PHANDLE thread, _In_opt_ HANDLE token) {
  SvSetThreadTokenFn orig = (SvSetThreadTokenFn)g_orig_set_thread_token;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(thread, token);

  uint32_t slot = 0u;
  if (token != NULL && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp && !SvHookIsSandboxDowngradeToken(token)) {
      HANDLE thread_handle = NULL;
      uint32_t target_pid = 0u;
      uint32_t target_tid = 0u;
      uint16_t ev_flags = 0u;
      if (thread == NULL) {
        thread_handle = SV_NT_CURRENT_THREAD;
        target_pid = SvGetCurrentProcessId();
        target_tid = SvGetCurrentThreadId();
      } else if (SvSafeReadPtr((const void*)thread, &thread_handle)) {
        SvHookQueryPidTidFromThreadHandle(thread_handle, &target_pid, &target_tid);
      } else {
        ev_flags |= (uint16_t)kSvEventFlagBadPointerRecovered;
      }

      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddHandlePid(&tlv, 0u, thread_handle, target_pid);
      (void)SvTlvAddU32(&tlv, 1u, target_tid);
      (void)SvTlvAddPtr(&tlv, 2u, token);
      if (ok && target_pid == SvGetCurrentProcessId() && SvHookIsOwnLogonToken(token)) {
        (void)SvTlvAddU32(&tlv, 3u, 1u);
      }
      SvHookPublishTlvWithCaller(kSvApiSetThreadToken, kSvApiCatProcess, ev_flags, ok ? 1 : 0,
                                 &caller, (uint64_t)(uintptr_t)token, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static NTSTATUS NTAPI HookNtSetInformationProcess(_In_ HANDLE process_handle, _In_ ULONG info_class,
                                                  _In_ PVOID info, _In_ ULONG length) {
  SvNtSetInformationProcessFn orig = (SvNtSetInformationProcessFn)g_orig_nt_set_info_process;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(process_handle, info_class, info, length);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  volatile NTSTATUS status = orig(process_handle, info_class, info, length);

  const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process_handle);
  const bool is_ic_tamper = (info_class == kSvProcessInstrumentationCallbackClass);
  const bool is_remote = (target_pid != 0u && target_pid != SvGetCurrentProcessId());
  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if (is_ic_tamper || is_remote || info_class == 29u || info_class == 52u ||
      caller.trust_tier >= kSvCallerTrustApp) {
    const uint64_t aux = ((uint64_t)info_class << 32) | (uint64_t)length;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddHandlePid(&tlv, 0u, process_handle, target_pid);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)info_class);
    (void)SvTlvAddU32(&tlv, 2u, (uint32_t)length);
    SvHookPublishTlvWithCaller(kSvApiNtSetInformationProcess, kSvApiCatProcess, 0u, (int32_t)status,
                               &caller, aux, &tlv);
    if (is_ic_tamper) {
      (void)SvRingPublishSecuritySignal(kSvSignalInstrumentationCallbackTampered,
                                        kSvSeverityCritical, 98u, caller.trust_tier,
                                        caller.caller_rva, aux, NULL, 0u);
    }
  }
  SvReentrancyLeave(slot);
  return status;
}

static LPVOID WINAPI HookCreateFiber(_In_ SIZE_T stack_size, _In_ PVOID start_address,
                                     _In_opt_ LPVOID parameter) {
  SvCreateFiberFn orig = (SvCreateFiberFn)g_orig_create_fiber;
  const void* ret_addr = _ReturnAddress();
  LPVOID fiber = orig(stack_size, start_address, parameter);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const bool unbacked_start = IsAddressUnbackedExec(start_address);
    if (unbacked_start || caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddU64(&tlv, 0u, (uint64_t)stack_size);
      (void)SvTlvAddPtr(&tlv, 1u, start_address);
      (void)SvTlvAddPtr(&tlv, 2u, parameter);
      SvHookPublishTlvWithCaller(kSvApiCreateFiber, kSvApiCatProcess, 0u, (fiber != NULL) ? 1 : 0,
                                 &caller, (uint64_t)(uintptr_t)start_address, &tlv);
      if (unbacked_start) {
        (void)SvRingPublishSecuritySignal(kSvSignalRwToRxUnpack, kSvSeverityHigh, 88u,
                                          caller.trust_tier, caller.caller_rva,
                                          (uint64_t)(uintptr_t)start_address, NULL, 0u);
      }
    }
    SvReentrancyLeave(slot);
  }
  return fiber;
}

static VOID WINAPI HookSwitchToFiber(_In_ LPVOID fiber) {
  SvSwitchToFiberFn orig = (SvSwitchToFiberFn)g_orig_switch_to_fiber;
  const void* ret_addr = _ReturnAddress();

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddPtr(&tlv, 0u, fiber);
      SvHookPublishTlvWithCaller(kSvApiSwitchToFiber, kSvApiCatProcess, 0u, 0, &caller,
                                 (uint64_t)(uintptr_t)fiber, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  orig(fiber);
}

static LPVOID WINAPI HookConvertThreadToFiber(_In_opt_ LPVOID parameter) {
  SvConvertThreadToFiberFn orig = (SvConvertThreadToFiberFn)g_orig_convert_thread_to_fiber;
  const void* ret_addr = _ReturnAddress();
  LPVOID fiber = orig(parameter);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddPtr(&tlv, 0u, parameter);
      SvHookPublishTlvWithCaller(kSvApiConvertThreadToFiber, kSvApiCatProcess, 0u,
                                 (fiber != NULL) ? 1 : 0, &caller, (uint64_t)(uintptr_t)fiber,
                                 &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return fiber;
}

// ---------------------------------------------------------------------------
// Catalog Registration Tables
// ---------------------------------------------------------------------------

static const SvHookSpec kSvProcessNtdllSpecs[] = {
    {"NtResumeThread", "ntdll!NtResumeThread", (void*)HookNtResumeThread, &g_orig_nt_resume_thread,
     false},
    {"NtCreateUserProcess", "ntdll!NtCreateUserProcess", (void*)HookNtCreateUserProcess,
     &g_orig_nt_create_user_process, false},
    {"NtOpenProcess", "ntdll!NtOpenProcess", (void*)HookNtOpenProcess, &g_orig_nt_open_process,
     false},
    {"NtTerminateProcess", "ntdll!NtTerminateProcess", (void*)HookNtTerminateProcess,
     &g_orig_nt_terminate_process, false},
    {"NtAllocateVirtualMemory", "ntdll!NtAllocateVirtualMemory", (void*)HookNtAllocateVirtualMemory,
     &g_orig_nt_alloc_vm, false},
    {"NtAllocateVirtualMemoryEx", "ntdll!NtAllocateVirtualMemoryEx",
     (void*)HookNtAllocateVirtualMemoryEx, &g_orig_nt_alloc_vm_ex, false},
    {"NtWriteVirtualMemory", "ntdll!NtWriteVirtualMemory", (void*)HookNtWriteVirtualMemory,
     &g_orig_nt_write_vm, false},
    {"NtReadVirtualMemory", "ntdll!NtReadVirtualMemory", (void*)HookNtReadVirtualMemory,
     &g_orig_nt_read_vm, false},
    {"NtMapViewOfSection", "ntdll!NtMapViewOfSection", (void*)HookNtMapViewOfSection,
     &g_orig_nt_map_view, false},
    {"NtUnmapViewOfSection", "ntdll!NtUnmapViewOfSection", (void*)HookNtUnmapViewOfSection,
     &g_orig_nt_unmap_view, false},
    {"NtUnmapViewOfSectionEx", "ntdll!NtUnmapViewOfSectionEx", (void*)HookNtUnmapViewOfSectionEx,
     &g_orig_nt_unmap_view_ex, false},
    {"NtCreateSection", "ntdll!NtCreateSection", (void*)HookNtCreateSection,
     &g_orig_nt_create_section, false},
    {"NtOpenSection", "ntdll!NtOpenSection", (void*)HookNtOpenSection, &g_orig_nt_open_section,
     false},
    {"NtCreateSectionEx", "ntdll!NtCreateSectionEx", (void*)HookNtCreateSectionEx,
     &g_orig_nt_create_section_ex, false},
    {"NtMapViewOfSectionEx", "ntdll!NtMapViewOfSectionEx", (void*)HookNtMapViewOfSectionEx,
     &g_orig_nt_map_view_ex, false},
    {"NtSetContextThread", "ntdll!NtSetContextThread", (void*)HookNtSetContextThread,
     &g_orig_nt_set_context, false},
#if defined(_M_AMD64)
    {"RtlWow64SetThreadContext", "ntdll!RtlWow64SetThreadContext",
     (void*)HookRtlWow64SetThreadContext, &g_orig_rtl_wow64_set_context, false},
#endif
    {"NtQueueApcThread", "ntdll!NtQueueApcThread", (void*)HookNtQueueApcThread,
     &g_orig_nt_queue_apc, false},
    {"NtQueueApcThreadEx", "ntdll!NtQueueApcThreadEx", (void*)HookNtQueueApcThreadEx,
     &g_orig_nt_queue_apc_ex, false},
    {"NtQueueApcThreadEx2", "ntdll!NtQueueApcThreadEx2", (void*)HookNtQueueApcThreadEx2,
     &g_orig_nt_queue_apc_ex2, false},
    {"NtCreateThreadEx", "ntdll!NtCreateThreadEx", (void*)HookNtCreateThreadEx,
     &g_orig_nt_create_thread_ex, false},
    {"NtSuspendThread", "ntdll!NtSuspendThread", (void*)HookNtSuspendThread,
     &g_orig_nt_suspend_thread, false},
    {"NtDuplicateObject", "ntdll!NtDuplicateObject", (void*)HookNtDuplicateObject,
     &g_orig_nt_duplicate_object, false},
    {"NtAdjustPrivilegesToken", "ntdll!NtAdjustPrivilegesToken", (void*)HookNtAdjustPrivilegesToken,
     &g_orig_nt_adjust_privileges, false},
    {"TpAllocWork", "ntdll!TpAllocWork", (void*)HookTpAllocWork, &g_orig_tp_alloc_work, false},
    {"TpPostWork", "ntdll!TpPostWork", (void*)HookTpPostWork, &g_orig_tp_post_work, false},
    {"TpAllocTimer", "ntdll!TpAllocTimer", (void*)HookTpAllocTimer, &g_orig_tp_alloc_timer, false},
    {"TpAllocWait", "ntdll!TpAllocWait", (void*)HookTpAllocWait, &g_orig_tp_alloc_wait, false},
    {"NtQueryInformationWorkerFactory", "ntdll!NtQueryInformationWorkerFactory",
     (void*)HookNtQueryInformationWorkerFactory, &g_orig_nt_query_info_worker_factory, false},
    {"NtSetInformationWorkerFactory", "ntdll!NtSetInformationWorkerFactory",
     (void*)HookNtSetInformationWorkerFactory, &g_orig_nt_set_info_worker_factory, false},
    {"NtSetIoCompletion", "ntdll!NtSetIoCompletion", (void*)HookNtSetIoCompletion,
     &g_orig_nt_set_io_completion, false},
    {"NtSetIoCompletionEx", "ntdll!NtSetIoCompletionEx", (void*)HookNtSetIoCompletionEx,
     &g_orig_nt_set_io_completion_ex, false},
    {"NtCreateWaitCompletionPacket", "ntdll!NtCreateWaitCompletionPacket",
     (void*)HookNtCreateWaitCompletionPacket, &g_orig_nt_create_wait_completion_packet, false},
    {"NtAssociateWaitCompletionPacket", "ntdll!NtAssociateWaitCompletionPacket",
     (void*)HookNtAssociateWaitCompletionPacket, &g_orig_nt_associate_wait_completion_packet,
     false},
    {"NtAlpcCreatePort", "ntdll!NtAlpcCreatePort", (void*)HookNtAlpcCreatePort,
     &g_orig_nt_alpc_create_port, false},
    {"NtAlpcSetInformation", "ntdll!NtAlpcSetInformation", (void*)HookNtAlpcSetInformation,
     &g_orig_nt_alpc_set_info, false},
    {"NtAlpcConnectPort", "ntdll!NtAlpcConnectPort", (void*)HookNtAlpcConnectPort,
     &g_orig_nt_alpc_connect_port, false},
    {"NtCreateJobObject", "ntdll!NtCreateJobObject", (void*)HookNtCreateJobObject,
     &g_orig_nt_create_job_object, false},
    {"NtSetInformationJobObject", "ntdll!NtSetInformationJobObject",
     (void*)HookNtSetInformationJobObject, &g_orig_nt_set_info_job_object, false},
    {"NtAssignProcessToJobObject", "ntdll!NtAssignProcessToJobObject",
     (void*)HookNtAssignProcessToJobObject, &g_orig_nt_assign_process_to_job_object, false},
    {"NtCreateTimer2", "ntdll!NtCreateTimer2", (void*)HookNtCreateTimer2, &g_orig_nt_create_timer2,
     false},
    {"NtSetTimer2", "ntdll!NtSetTimer2", (void*)HookNtSetTimer2, &g_orig_nt_set_timer2, false},
    {"TpAllocIoCompletion", "ntdll!TpAllocIoCompletion", (void*)HookTpAllocIoCompletion,
     &g_orig_tp_alloc_io_completion, false},
    {"TpAllocAlpcCompletion", "ntdll!TpAllocAlpcCompletion", (void*)HookTpAllocAlpcCompletion,
     &g_orig_tp_alloc_alpc_completion, false},
    {"TpAllocAlpcCompletionEx", "ntdll!TpAllocAlpcCompletionEx", (void*)HookTpAllocAlpcCompletionEx,
     &g_orig_tp_alloc_alpc_completion_ex, false},
    {"TpAllocJobNotification", "ntdll!TpAllocJobNotification", (void*)HookTpAllocJobNotification,
     &g_orig_tp_alloc_job_notification, false},
    {"NtOpenThread", "ntdll!NtOpenThread", (void*)HookNtOpenThread, &g_orig_nt_open_thread, false},
    {"NtGetContextThread", "ntdll!NtGetContextThread", (void*)HookNtGetContextThread,
     &g_orig_nt_get_context_thread, false},
    {"NtCreateProcessEx", "ntdll!NtCreateProcessEx", (void*)HookNtCreateProcessEx,
     &g_orig_nt_create_process_ex, false},
    {"NtCreateProcess", "ntdll!NtCreateProcess", (void*)HookNtCreateProcess,
     &g_orig_nt_create_process, false},
    {"NtContinue", "ntdll!NtContinue", (void*)HookNtContinue, &g_orig_nt_continue, false},
    {"NtContinueEx", "ntdll!NtContinueEx", (void*)HookNtContinueEx, &g_orig_nt_continue_ex, false},
    {"NtTestAlert", "ntdll!NtTestAlert", (void*)HookNtTestAlert, &g_orig_nt_test_alert, false},
    {"NtAlertResumeThread", "ntdll!NtAlertResumeThread", (void*)HookNtAlertResumeThread,
     &g_orig_nt_alert_resume_thread, false},
    {"NtDebugActiveProcess", "ntdll!NtDebugActiveProcess", (void*)HookNtDebugActiveProcess,
     &g_orig_nt_debug_active_process, false},
    {"NtCreateProcessStateChange", "ntdll!NtCreateProcessStateChange",
     (void*)HookNtCreateProcessStateChange, &g_orig_nt_create_process_state_change, false},
    {"NtChangeProcessState", "ntdll!NtChangeProcessState", (void*)HookNtChangeProcessState,
     &g_orig_nt_change_process_state, false},
    {"RtlEncodeSystemPointer", "ntdll!RtlEncodeSystemPointer", (void*)HookRtlEncodeSystemPointer,
     &g_orig_rtl_encode_system_pointer, false},
    {"RtlAddVectoredExceptionHandler", "ntdll!RtlAddVectoredExceptionHandler",
     (void*)HookRtlAddVectoredExceptionHandler, &g_orig_rtl_add_veh, false},
    {"NtLoadDriver", "ntdll!NtLoadDriver", (void*)HookNtLoadDriver, &g_orig_nt_load_driver, false},
    {"NtUnloadDriver", "ntdll!NtUnloadDriver", (void*)HookNtUnloadDriver, &g_orig_nt_unload_driver,
     false},
    {"NtDuplicateToken", "ntdll!NtDuplicateToken", (void*)HookNtDuplicateToken,
     &g_orig_nt_duplicate_token, false},
    {"NtSetInformationProcess", "ntdll!NtSetInformationProcess", (void*)HookNtSetInformationProcess,
     &g_orig_nt_set_info_process, false},
    // Deferred LAST so all earlier patches run with NtProtectVirtualMemory unhooked!
    {"NtProtectVirtualMemory", "ntdll!NtProtectVirtualMemory", (void*)HookNtProtectVirtualMemory,
     &g_orig_nt_protect_vm, true},
};

static const SvHookSpec kSvProcessKernelSpecs[] = {
    {"CreateProcessInternalW", "kernelbase!CreateProcessInternalW",
     (void*)HookCreateProcessInternalW, &g_orig_create_process_internal_w, false},
    {"WriteProcessMemory", "kernelbase!WriteProcessMemory", (void*)HookWriteProcessMemory,
     &g_orig_write_process_memory, false},
    {"VirtualAllocEx", "kernelbase!VirtualAllocEx", (void*)HookVirtualAllocEx,
     &g_orig_virtual_alloc_ex, false},
    {"CreateRemoteThread", "kernelbase!CreateRemoteThread", (void*)HookCreateRemoteThread,
     &g_orig_create_remote_thread, false},
    {"CreateRemoteThreadEx", "kernelbase!CreateRemoteThreadEx", (void*)HookCreateRemoteThreadEx,
     &g_orig_create_remote_thread_ex, false},
    {"CreateToolhelp32Snapshot", "kernel32!CreateToolhelp32Snapshot",
     (void*)HookCreateToolhelp32Snapshot, &g_orig_create_toolhelp32, false},
    {"OpenProcessToken", "kernelbase!OpenProcessToken", (void*)HookOpenProcessToken,
     &g_orig_open_process_token, false},
    {"SetThreadToken", "kernelbase!SetThreadToken", (void*)HookSetThreadToken,
     &g_orig_set_thread_token, false},
    {"LookupPrivilegeValueW", "sechost!LookupPrivilegeValueW", (void*)HookLookupPrivilegeValueW,
     &g_orig_lookup_privilege_w, false},
    {"CreateFiber", "kernelbase!CreateFiber", (void*)HookCreateFiber, &g_orig_create_fiber, false},
    {"SwitchToFiber", "kernelbase!SwitchToFiber", (void*)HookSwitchToFiber, &g_orig_switch_to_fiber,
     false},
    {"ConvertThreadToFiber", "kernelbase!ConvertThreadToFiber", (void*)HookConvertThreadToFiber,
     &g_orig_convert_thread_to_fiber, false},
};

_Use_decl_annotations_ void SvHooksProcessGetSpecs(SvModuleId mod_id, const SvHookSpec** out_specs,
                                                   size_t* out_count) {
  *out_specs = NULL;
  *out_count = 0u;
  if (mod_id == kSvModNtdll) {
    *out_specs = kSvProcessNtdllSpecs;
    *out_count = sizeof(kSvProcessNtdllSpecs) / sizeof(kSvProcessNtdllSpecs[0]);
  } else if (mod_id == kSvModKernelBase || mod_id == kSvModKernel32 || mod_id == kSvModSechost ||
             mod_id == kSvModAdvapi32) {
    *out_specs = kSvProcessKernelSpecs;
    *out_count = sizeof(kSvProcessKernelSpecs) / sizeof(kSvProcessKernelSpecs[0]);
  }
}
